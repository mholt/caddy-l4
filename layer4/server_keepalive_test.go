package layer4

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

func provisionServer(t *testing.T, s *Server) {
	t.Helper()
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	t.Cleanup(cancel)
	if err := s.Provision(ctx, zap.NewNop()); err != nil {
		t.Fatalf("failed to provision | %s", err)
	}
}

func TestServer_ProvisionKeepAliveConfig(t *testing.T) {
	for _, tc := range []struct {
		name   string
		server Server
		want   *net.KeepAliveConfig
	}{
		{name: "nothing set keeps the default", server: Server{}, want: nil},
		{
			name:   "all set",
			server: Server{KeepAliveIdle: caddy.Duration(5 * time.Minute), KeepAliveInterval: caddy.Duration(time.Minute), KeepAliveCount: 3},
			want:   &net.KeepAliveConfig{Enable: true, Idle: 5 * time.Minute, Interval: time.Minute, Count: 3},
		},
		{
			name:   "only idle set",
			server: Server{KeepAliveIdle: caddy.Duration(2 * time.Minute)},
			want:   &net.KeepAliveConfig{Enable: true, Idle: 2 * time.Minute},
		},
		{
			name:   "negative interval disables probes",
			server: Server{KeepAliveInterval: caddy.Duration(-1)},
			want:   &net.KeepAliveConfig{Enable: false, Interval: -1},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := tc.server
			provisionServer(t, &s)
			if tc.want == nil {
				if s.keepAliveConfig != nil {
					t.Fatalf("expected no keepalive config, got %+v", *s.keepAliveConfig)
				}
				return
			}
			if s.keepAliveConfig == nil || *s.keepAliveConfig != *tc.want {
				t.Fatalf("expected keepalive config %+v, got %+v", *tc.want, s.keepAliveConfig)
			}
		})
	}
}

// keepAliveConn records the keepalive config set on it.
type keepAliveConn struct {
	net.Conn // nil: the methods the server uses are implemented below
	mu       sync.Mutex
	config   *net.KeepAliveConfig
	err      error
}

func (c *keepAliveConn) SetKeepAliveConfig(config net.KeepAliveConfig) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.config = &config
	return c.err
}

func (c *keepAliveConn) recorded() *net.KeepAliveConfig {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.config
}

func (c *keepAliveConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 4711}
}
func (c *keepAliveConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 443}
}
func (c *keepAliveConn) Read([]byte) (int, error) {
	return 0, errors.New("closed")
}
func (c *keepAliveConn) Close() error                     { return nil }
func (c *keepAliveConn) Write(b []byte) (int, error)      { return len(b), nil }
func (c *keepAliveConn) SetDeadline(time.Time) error      { return nil }
func (c *keepAliveConn) SetReadDeadline(time.Time) error  { return nil }
func (c *keepAliveConn) SetWriteDeadline(time.Time) error { return nil }

func TestServer_SetKeepAlive(t *testing.T) {
	s := Server{KeepAliveIdle: caddy.Duration(2 * time.Minute), KeepAliveInterval: caddy.Duration(15 * time.Second)}
	provisionServer(t, &s)

	conn := &keepAliveConn{}
	s.setKeepAlive(conn)
	want := net.KeepAliveConfig{Enable: true, Idle: 2 * time.Minute, Interval: 15 * time.Second}
	if got := conn.recorded(); got == nil || *got != want {
		t.Fatalf("expected keepalive config %+v, got %+v", want, got)
	}

	// without keepalive options, the connection isn't touched
	unset := Server{}
	provisionServer(t, &unset)
	untouched := &keepAliveConn{}
	unset.setKeepAlive(untouched)
	if got := untouched.recorded(); got != nil {
		t.Fatalf("expected no keepalive config to be set, got %+v", *got)
	}
}

func TestServer_SetKeepAliveLogsFailure(t *testing.T) {
	core, logs := observer.New(zapcore.WarnLevel)
	s := Server{KeepAliveInterval: caddy.Duration(time.Minute)}
	provisionServer(t, &s)
	s.logger = zap.New(core)

	s.setKeepAlive(&keepAliveConn{err: errors.New("not supported")})
	if logs.FilterMessage("unable to set keepalive for connection").Len() != 1 {
		t.Fatalf("expected a warning, got %v", logs.All())
	}
}

// singleConnListener accepts one connection, then fails.
type singleConnListener struct {
	conn net.Conn
	once sync.Once
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	var conn net.Conn
	l.once.Do(func() { conn = l.conn })
	if conn != nil {
		return conn, nil
	}
	return nil, net.ErrClosed
}
func (l *singleConnListener) Close() error { return nil }
func (l *singleConnListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 443}
}

func TestServer_ServeSetsKeepAlive(t *testing.T) {
	s := Server{KeepAliveIdle: caddy.Duration(5 * time.Minute), KeepAliveCount: 3}
	provisionServer(t, &s)

	conn := &keepAliveConn{}
	if err := s.serve(&singleConnListener{conn: conn}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected the listener error, got %v", err)
	}
	want := net.KeepAliveConfig{Enable: true, Idle: 5 * time.Minute, Count: 3}
	if got := conn.recorded(); got == nil || *got != want {
		t.Fatalf("expected keepalive config %+v, got %+v", want, got)
	}
}

// TestServer_SetKeepAliveOnTCPConnection sets the options on a real TCP connection, which must
// succeed on every platform.
func TestServer_SetKeepAliveOnTCPConnection(t *testing.T) {
	for _, s := range []Server{
		{KeepAliveIdle: caddy.Duration(2 * time.Minute), KeepAliveInterval: caddy.Duration(15 * time.Second), KeepAliveCount: 4},
		{KeepAliveInterval: caddy.Duration(-1)},
	} {
		core, logs := observer.New(zapcore.WarnLevel)
		provisionServer(t, &s)
		s.logger = zap.New(core)

		server, _ := tcpPair(t)
		s.setKeepAlive(server)
		if logs.Len() != 0 {
			t.Fatalf("expected no warnings, got %v", logs.All())
		}
	}
}

// tcpPair returns both ends of a TCP connection over the loopback interface.
func tcpPair(t *testing.T) (server, client net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	client, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	server, err = ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	return server, client
}

func TestServer_UnmarshalCaddyfileKeepAlive(t *testing.T) {
	d := caddyfile.NewTestDispenser(`:443 {
		keepalive_interval 1m
		keepalive_idle 5m
		keepalive_count 3
	}`)
	d.Next()
	s := Server{}
	if err := s.UnmarshalCaddyfile(d); err != nil {
		t.Fatalf("failed to parse | %s", err)
	}
	if s.KeepAliveInterval != caddy.Duration(time.Minute) || s.KeepAliveIdle != caddy.Duration(5*time.Minute) || s.KeepAliveCount != 3 {
		t.Fatalf("unexpected keepalive options: interval %v, idle %v, count %d", s.KeepAliveInterval, s.KeepAliveIdle, s.KeepAliveCount)
	}

	d = caddyfile.NewTestDispenser(`:443 {
		keepalive_interval -1s
	}`)
	d.Next()
	s = Server{}
	if err := s.UnmarshalCaddyfile(d); err != nil {
		t.Fatalf("failed to parse | %s", err)
	}
	if s.KeepAliveInterval != caddy.Duration(-time.Second) {
		t.Fatalf("expected a negative interval, got %v", s.KeepAliveInterval)
	}
}

func TestServer_UnmarshalCaddyfileKeepAliveErrors(t *testing.T) {
	for _, tc := range []struct {
		name, options, wantErr string
	}{
		{name: "missing interval", options: "keepalive_interval", wantErr: "wrong argument count"},
		{name: "missing idle", options: "keepalive_idle", wantErr: "wrong argument count"},
		{name: "missing count", options: "keepalive_count", wantErr: "wrong argument count"},
		{name: "two values", options: "keepalive_idle 1m 2m", wantErr: "wrong argument count"},
		{name: "invalid duration", options: "keepalive_interval often", wantErr: "parsing option 'keepalive_interval' duration"},
		{name: "invalid count", options: "keepalive_count many", wantErr: "parsing option 'keepalive_count' count"},
		{name: "duplicate", options: "keepalive_idle 1m\nkeepalive_idle 2m", wantErr: "duplicate option 'keepalive_idle'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := caddyfile.NewTestDispenser(":443 {\n" + tc.options + "\n}")
			d.Next()
			err := (&Server{}).UnmarshalCaddyfile(d)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected an error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

// TestListenerWrapper_UnmarshalCaddyfileRejectsKeepAlive makes sure that the keepalive options are
// only accepted by a layer4 server: a listener wrapper is configured by the options of the HTTP server.
func TestListenerWrapper_UnmarshalCaddyfileRejectsKeepAlive(t *testing.T) {
	d := caddyfile.NewTestDispenser(`layer4 {
		keepalive_idle 5m
	}`)
	// UnmarshalCaddyfile consumes the wrapper name itself
	if err := (&ListenerWrapper{}).UnmarshalCaddyfile(d); err == nil {
		t.Fatal("expected an error")
	}
}
