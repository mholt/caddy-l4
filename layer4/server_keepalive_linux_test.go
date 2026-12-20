//go:build linux

package layer4

import (
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"go.uber.org/zap"
)

// TestServer_KeepAliveSocketOptions reads the keepalive options of an accepted connection back
// from the socket.
func TestServer_KeepAliveSocketOptions(t *testing.T) {
	for _, tc := range []struct {
		name                            string
		server                          Server
		enabled, idle, interval, probes int
	}{
		{
			name:    "configured",
			server:  Server{KeepAliveIdle: caddy.Duration(2 * time.Minute), KeepAliveInterval: caddy.Duration(15 * time.Second), KeepAliveCount: 4},
			enabled: 1, idle: 120, interval: 15, probes: 4,
		},
		{
			name:    "go defaults for unset options",
			server:  Server{KeepAliveIdle: caddy.Duration(5 * time.Minute)},
			enabled: 1, idle: 300, interval: 15, probes: 9,
		},
		{
			name:    "disabled",
			server:  Server{KeepAliveInterval: caddy.Duration(-1)},
			enabled: 0, idle: -1, interval: -1, probes: -1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := tc.server
			provisionServer(t, &s)
			s.logger = zap.NewNop()

			server, _ := tcpPair(t)
			s.setKeepAlive(server)

			raw, err := server.(*net.TCPConn).SyscallConn()
			if err != nil {
				t.Fatal(err)
			}
			get := func(level, option int) int {
				var value int
				var serr error
				if err := raw.Control(func(fd uintptr) {
					value, serr = syscall.GetsockoptInt(int(fd), level, option)
				}); err != nil {
					t.Fatal(err)
				}
				if serr != nil {
					t.Fatal(serr)
				}
				return value
			}
			if got := get(syscall.SOL_SOCKET, syscall.SO_KEEPALIVE); got != tc.enabled {
				t.Fatalf("SO_KEEPALIVE: expected %d, got %d", tc.enabled, got)
			}
			if tc.enabled == 0 {
				return
			}
			if got := get(syscall.IPPROTO_TCP, syscall.TCP_KEEPIDLE); got != tc.idle {
				t.Fatalf("TCP_KEEPIDLE: expected %d, got %d", tc.idle, got)
			}
			if got := get(syscall.IPPROTO_TCP, syscall.TCP_KEEPINTVL); got != tc.interval {
				t.Fatalf("TCP_KEEPINTVL: expected %d, got %d", tc.interval, got)
			}
			if got := get(syscall.IPPROTO_TCP, syscall.TCP_KEEPCNT); got != tc.probes {
				t.Fatalf("TCP_KEEPCNT: expected %d, got %d", tc.probes, got)
			}
		})
	}
}
