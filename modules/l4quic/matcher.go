// Copyright 2024 VNXME
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package l4quic

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddytls"
	"github.com/quic-go/quic-go"
	"go.uber.org/zap"

	"github.com/mholt/caddy-l4/layer4"
	"github.com/mholt/caddy-l4/modules/l4tls"
)

func init() {
	caddy.RegisterModule(&MatchQUIC{})
}

var isTesting bool

// MatchQUIC is able to match QUIC connections. Its structure
// is different from the auto-generated documentation. This
// value should be a map of matcher names to their values.
type MatchQUIC struct {
	MatchersRaw caddy.ModuleMap `json:"-" caddy:"namespace=tls.handshake_match"`

	matchers []caddytls.ConnectionMatcher
	quicConf *quic.Config
	tlsConf  *tls.Config
}

// CaddyModule returns the Caddy module information.
func (m *MatchQUIC) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "layer4.matchers.quic",
		New: func() caddy.Module { return new(MatchQUIC) },
	}
}

// quicPipeWriter checks the length of the passed in buffer before writing
type quicPipeWriter struct {
	io.Writer
}

func (q quicPipeWriter) Write(p []byte) (int, error) {
	if len(p) < QUICPacketBytesMin || len(p) > QUICPacketBytesMax {
		return 0, errors.New("invalid length for quic packet")
	}
	return q.Writer.Write(p)
}

// Match returns true if the connection looks like QUIC.
func (m *MatchQUIC) Match(cx *layer4.Connection) (bool, error) {
	// Check if the protocol is UDP
	if _, isUDP := cx.LocalAddr().(*net.UDPAddr); !isUDP {
		return false, nil
	}

	// Read one byte
	n := 1
	buf := make([]byte, n)
	_, err := io.ReadAtLeast(cx, buf, n)
	if err != nil {
		return false, err
	}

	// Ensure the second bit of the first byte is set, i.e. continue if
	// github.com/quic-go/quic-go/internal/wire.IsPotentialQUICPacket(buf[0]).
	qFirstByte := buf[0]
	if qFirstByte&QUICMagicBitValue == 0 {
		return false, nil
	}

	// Ensure the first bit of the first byte is set, i.e. continue if
	// github.com/quic-go/quic-go/internal/wire.IsLongHeaderPacket(buf[0]).
	// Note: this behaviour may be changed in the future if there are packets
	// that should be considered valid despite having the first bit unset.
	if qFirstByte&QUICLongHeaderBitValue == 0 {
		return false, nil
	}

	// Read the remaining bytes
	buf = make([]byte, QUICPacketBytesMax+1)
	buf[0] = qFirstByte
	n, err = io.ReadAtLeast(cx, buf[1:], 1)
	if err != nil || n < QUICPacketBytesMin-1 || n == QUICPacketBytesMax {
		return false, err
	}

	// Use a workaround to match ALPNs. This way quic.EarlyListener.Accept() exits on deadline
	// if it receives a packet having an ALPN other than those present in tls.Config.NextProtos.
	repl := cx.Replacer()
	tlsConf := &tls.Config{Certificates: m.tlsConf.Certificates, MinVersion: tls.VersionTLS13}
	for _, matcher := range m.matchers {
		if alpnMatcher, ok := matcher.(*l4tls.MatchALPN); ok {
			for _, alpnValue := range *alpnMatcher {
				alpnValue = repl.ReplaceAll(alpnValue, "")
				if len(alpnValue) > 0 {
					tlsConf.NextProtos = append(tlsConf.NextProtos, alpnValue)
				}
			}
		}
	}

	// Create a new fakePacketConn pipe
	serverFPC, clientFPC := newFakePacketConnPipe(&fakePipeAddr{ID: newRand(), TS: time.Now()}, nil)

	// Discard whatever the QUIC server sends, e.g. the ACK of a first Initial packet that doesn't carry
	// the whole ClientHello. The pipe is synchronous, and quic-go (since v0.64) writes such packets
	// on the connection's run loop, so an unread write would block the loop before it processes
	// the next Initial packets, and Accept would time out. The goroutine returns once the pipe is closed.
	go func() { _, _ = io.Copy(io.Discard, clientFPC) }()

	// Create a new quic.Transport
	qTransport := quic.Transport{
		Conn: serverFPC,
	}

	// Launch a new quic.EarlyListener
	var qListener *quic.EarlyListener
	qListener, err = qTransport.ListenEarly(tlsConf, m.quicConf)
	if err != nil {
		_ = serverFPC.Close()
		_ = clientFPC.Close()
		return false, err
	}
	// Single combined cleanup so qListener.Close() always runs (closes the
	// upstream-leaked listener on Accept-error paths) and the fakePacketConn
	// pipes close BEFORE the listener — closing the listener triggers the
	// QUIC server's connection-close goroutine to write a CLOSE frame, which
	// would otherwise deadlock on an unread pipe in the Accept-timeout case.
	defer func() {
		_ = serverFPC.Close()
		_ = clientFPC.Close()
		_ = qListener.Close()
	}()

	// Write the buffered bytes into the pipe
	_, err = clientFPC.WriteTo(buf[:n+1], nil)
	if err != nil {
		return false, nil
	}

	// Write more buffered bytes into the pipe, the writer here ensures all frames are likely quic frames based on their lengths
	_, err = io.CopyBuffer(quicPipeWriter{clientFPC}, cx, buf)
	if err != nil && !errors.Is(err, layer4.ErrConsumedAllPrefetchedBytes) {
		return false, err
	}

	// return if there are more data to be read, usually there will be frames buffered at the start of a connection.
	if cx.HasMore() {
		return false, layer4.ErrConsumedAllPrefetchedBytes
	}

	// Prepare a context with a deadline
	qContext, qCancel := context.WithDeadline(context.Background(), time.Now().Add(QUICAcceptTimeout))

	// spawn a new go routine to monitor new data. It's possible the available data is enough to determine the quic connection and the context is wrongly canceled.
	done := make(chan struct{})
	go func() {
		// close(done) lives in a deferred recovery so a future refactor
		// that breaks the cx.isPacketConn invariant (or any other panic
		// inside WaitForMore) cannot leave Match() blocked forever at
		// the <-done wait below. Logs the panic + remote addr so
		// operators can attribute the symptom.
		defer func() {
			if r := recover(); r != nil {
				cx.Logger.Error("panic in quic matcher WaitForMore goroutine",
					zap.String("network", cx.LocalAddr().Network()),
					zap.String("local", cx.LocalAddr().String()),
					zap.String("remote", cx.RemoteAddr().String()),
					zap.Any("panic", r),
				)
			}
			close(done)
		}()
		// during testing the connection is not a packet conn
		if isTesting {
			return
		}
		_ = cx.WaitForMore(qContext)
		qCancel()
	}()

	// Accept a new quic.EarlyConnection
	var qConn *quic.Conn
	qConn, err = qListener.Accept(qContext)
	qCancel()
	<-done
	if err != nil {
		// Log unexpected error classes at WARN; expected timeout/cancel
		// races at DEBUG. Field order follows vnxme's review: network,
		// local, remote, then the diagnostic value.
		if !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
			cx.Logger.Warn("quic matcher: unexpected Accept() error",
				zap.String("network", cx.LocalAddr().Network()),
				zap.String("local", cx.LocalAddr().String()),
				zap.String("remote", cx.RemoteAddr().String()),
				zap.Error(err))
		} else {
			cx.Logger.Debug("quic matcher: Accept() timeout or cancel",
				zap.String("network", cx.LocalAddr().Network()),
				zap.String("local", cx.LocalAddr().String()),
				zap.String("remote", cx.RemoteAddr().String()),
				zap.Error(err))
		}
		// Discriminate qContext exit (from #413 / merged): DeadlineExceeded
		// returns (false, nil) so layer4 marks NotMatched and falls through;
		// Canceled (WaitForMore fired) returns ErrConsumedAllPrefetchedBytes
		// so the next prefetch round can complete the handshake.
		if errors.Is(qContext.Err(), context.DeadlineExceeded) {
			return false, nil
		}
		return false, layer4.ErrConsumedAllPrefetchedBytes
	}

	// Obtain a quic.ConnectionState
	qState := qConn.ConnectionState()

	// Add values to the replacer
	repl.Set(quicTLSServerNameReplKey, qState.TLS.ServerName)
	repl.Set(quicTLSVersionReplKey, caddytls.ProtocolName(qState.TLS.Version))
	repl.Set(quicVersionReplKey, qState.Version.String())

	// Fill a tls.ClientHelloInfo structure
	chi := &tls.ClientHelloInfo{
		CipherSuites:      []uint16{qState.TLS.CipherSuite},
		ServerName:        qState.TLS.ServerName,
		SupportedCurves:   nil,
		SupportedPoints:   nil,
		SignatureSchemes:  nil,
		SupportedProtos:   []string{qState.TLS.NegotiatedProtocol}, // Empty if no ALPNs are provided
		SupportedVersions: []uint16{tls.VersionTLS13},              // Presumed to always be TLS 1.3
		Conn:              cx,
	}

	// Check TLS matchers if any
	for _, matcher := range m.matchers {
		// ALPN matching is implicitly done above when the QUIC listener is initialised,
		// as quic.EarlyConnection.ConnectionState().TLS.NegotiatedProtocol is only filled
		// when the client's ALPN matches one of the values set in tls.Config.NextProtos.
		if _, isMatchALPN := matcher.(*l4tls.MatchALPN); isMatchALPN {
			continue
		}

		// TODO: even though we have more data than the standard lib's
		// ClientHelloInfo lets us fill, the matcher modules we use do
		// not accept our own type; but the advantage of this is that
		// we can reuse TLS connection matchers from the tls app - but
		// it would be nice if we found a way to give matchers all
		// the information
		if !matcher.Match(chi) {
			return false, nil
		}
	}

	return true, nil
}

// Provision prepares m's internal structures.
func (m *MatchQUIC) Provision(ctx caddy.Context) error {
	// Load TLS matchers
	mods, err := ctx.LoadModule(m, "MatchersRaw")
	if err != nil {
		return fmt.Errorf("loading TLS matchers: %v", err)
	}
	for _, modAny := range mods.(map[string]any) {
		m.matchers = append(m.matchers, modAny.(caddytls.ConnectionMatcher))
	}

	// Generate a new private key
	var key *ecdsa.PrivateKey
	key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generating a private key: %v", err)
	}

	// Compose a new x509 certificate template
	template := &x509.Certificate{
		SerialNumber: newRand(),
		Subject: pkix.Name{
			CommonName:   QUICCertificateCommonName,
			Organization: []string{QUICCertificateOrganization},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(QUICCertificateValidityPeriod),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{QUICCertificateSubjectAltName},
	}

	// Create a new x509 certificate
	var cert []byte
	cert, err = x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return fmt.Errorf("generating a x509 certificate: %v", err)
	}

	// Initialize a new TLS config
	m.tlsConf = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{cert}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS13,
	}

	// Initialize a new QUIC config
	m.quicConf = &quic.Config{}

	return nil
}

// UnmarshalCaddyfile sets up the MatchQUIC from Caddyfile tokens. Syntax:
//
//	quic {
//		<matcher> [<args...>]
//		<matcher> [<args...>]
//	}
//	quic <matcher> [<args...>]
//	quic
func (m *MatchQUIC) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next() // consume wrapper name

	matcherSet, err := l4tls.ParseCaddyfileNestedMatcherSet(d)
	if err != nil {
		return err
	}
	m.MatchersRaw = matcherSet

	return nil
}

// UnmarshalJSON satisfies the json.Unmarshaler interface.
func (m *MatchQUIC) UnmarshalJSON(b []byte) error {
	return json.Unmarshal(b, &m.MatchersRaw)
}

// MarshalJSON satisfies the json.Marshaler interface.
func (m *MatchQUIC) MarshalJSON() ([]byte, error) {
	return json.Marshal(m.MatchersRaw)
}

// fakePipeAddr satisfies net.Addr and uses a random number and a timestamp
// to avoid panic in quic.connMultiplexer.AddConn() due to the same local address.
type fakePipeAddr struct {
	ID *big.Int
	TS time.Time
}

func (fpa fakePipeAddr) Network() string {
	return "pipe"
}

func (fpa fakePipeAddr) String() string {
	return fmt.Sprintf("fake_%v_%v", fpa.ID.String(), fpa.TS.UnixNano())
}

// fakePacketConn wraps around net.Conn and satisfies net.PacketConn.
type fakePacketConn struct {
	net.Conn

	Local  net.Addr
	Remote net.Addr
}

func (fpc *fakePacketConn) LocalAddr() net.Addr {
	if fpc.Local != nil {
		return fpc.Local
	}
	return fpc.Conn.LocalAddr()
}

func (fpc *fakePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := fpc.Read(p)
	return n, fpc.RemoteAddr(), err
}

func (fpc *fakePacketConn) RemoteAddr() net.Addr {
	if fpc.Remote != nil {
		return fpc.Remote
	}
	return fpc.Conn.RemoteAddr()
}

func (fpc *fakePacketConn) SetReadBuffer(_ int) error {
	return nil
}

func (fpc *fakePacketConn) SetWriteBuffer(_ int) error {
	return nil
}

func (fpc *fakePacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return fpc.Write(p)
}

// Interface guards
var (
	_ caddy.Provisioner     = (*MatchQUIC)(nil)
	_ caddyfile.Unmarshaler = (*MatchQUIC)(nil)
	_ layer4.ConnMatcher    = (*MatchQUIC)(nil)

	_ net.Addr = (*fakePipeAddr)(nil)

	_ net.PacketConn                         = (*fakePacketConn)(nil)
	_ interface{ SetReadBuffer(int) error }  = (*fakePacketConn)(nil)
	_ interface{ SetWriteBuffer(int) error } = (*fakePacketConn)(nil)
)

// Replacer prefixes and keys; names of context variables
const (
	quicReplPrefix = layer4.AppReplPrefix + "quic."

	quicTLSServerNameReplKey = quicReplPrefix + "tls.server_name"
	quicTLSVersionReplKey    = quicReplPrefix + "tls.version"
	quicVersionReplKey       = quicReplPrefix + "version"
)

const (
	QUICAcceptTimeout = 100 * time.Millisecond

	QUICCertificateCommonName     = "layer4"
	QUICCertificateOrganization   = "caddy"
	QUICCertificateSubjectAltName = "*"
	QUICCertificateValidityPeriod = time.Hour * 24 * 365 * 20

	QUICLongHeaderBitValue uint8 = 0x80 // github.com/quic-go/quic-go/internal/wire.IsLongHeaderPacket()
	QUICMagicBitValue      uint8 = 0x40 // github.com/quic-go/quic-go/internal/wire.IsPotentialQUICPacket()

	QUICPacketBytesMax = 1452 // github.com/quic-go/quic-go/internal/protocol.MaxPacketBufferSize
	QUICPacketBytesMin = 1200 // github.com/quic-go/quic-go/internal/protocol.MinInitialPacketSize
)

func newFakePacketConnPipe(local, remote net.Addr) (*fakePacketConn, *fakePacketConn) {
	server, client := net.Pipe()
	serverFPC, clientFPC := &fakePacketConn{Conn: server}, &fakePacketConn{Conn: client}
	if local != nil || remote != nil {
		if local == nil {
			local = remote
		}
		if remote == nil {
			remote = local
		}
		serverFPC.Local, clientFPC.Remote = local, local
		serverFPC.Remote, clientFPC.Local = remote, remote
	}
	return serverFPC, clientFPC
}

func newRand() *big.Int {
	rnd, _ := rand.Int(rand.Reader, big.NewInt(math.MaxInt64))
	return rnd
}
