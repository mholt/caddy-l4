// Copyright 2020 Matthew Holt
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

package layer4

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/caddy/v2"
	"go.uber.org/zap"
)

// WrapConnection wraps an underlying connection into a layer4 connection that
// supports recording and rewinding, as well as adding context with a replacer
// and variable table. This function is intended for use at the start of a
// connection handler chain where the underlying connection is not yet a layer4
// Connection value.
func WrapConnection(underlying net.Conn, buf []byte, logger *zap.Logger) *Connection {
	repl := caddy.NewReplacer()
	repl.Set(connRemoteAddrReplKey, underlying.RemoteAddr())
	repl.Set(connLocalAddrReplKey, underlying.LocalAddr())
	repl.Set(ConnWrapTimeReplKey, time.Now().UTC())

	vars := make(map[string]any)

	ctx := context.Background()
	ctx = context.WithValue(ctx, VarsCtxKey, vars)
	ctx = context.WithValue(ctx, ReplacerCtxKey, repl)

	_, isPacketConn := underlying.(*packetConn)

	cx := &Connection{
		Conn:         underlying,
		Context:      ctx,
		Logger:       logger,
		buf:          buf,
		isPacketConn: isPacketConn,
		repl:         repl,
		vars:         vars,
	}

	repl.Map(func(key string) (any, bool) {
		// custom variables
		if strings.HasPrefix(key, varsReplPrefix) {
			// variables can be dynamic, so always return true
			// even when it may not be set; treat as empty then
			return cx.GetVar(key[len(varsReplPrefix):]), true
		}

		return nil, false
	})

	return cx
}

// Connection contains information about the connection as it
// passes through various handlers. It also has the capability
// of recording and rewinding when necessary.
//
// A Connection can be used as a net.Conn because it embeds a
// net.Conn; but when wrapping underlying connections, usually
// you want to be careful to replace the embedded Conn, not
// this entire Connection value.
//
// Connection structs are NOT safe for concurrent use.
type Connection struct {
	// The underlying connection.
	net.Conn

	// The context for the connection.
	Context context.Context

	Logger *zap.Logger

	buf          []byte // stores matching data
	offset       int
	frozenOffset int
	matching     bool

	bytesRead, bytesWritten uint64

	// record frame boundaries for packet conns
	isPacketConn bool
	frameSizes   []int

	// set once a route has matched, before its handlers are executed
	routed bool

	// shortcuts for key elements of the context
	repl *caddy.Replacer
	vars map[string]any
}

var (
	ErrConsumedAllPrefetchedBytes = errors.New("consumed all prefetched bytes")
	ErrMatchingBufferFull         = errors.New("matching buffer is full")
)

// GetContext returns cx.Context,
// so that caddytls.MatchServerNameRE.Match() could obtain this context without importing layer4.
func (cx *Connection) GetContext() context.Context {
	return cx.Context
}

// Read implements io.Reader in such a way that reads first
// deplete any associated buffer from the prior recording,
// and once depleted (or if there isn't one), it continues
// reading from the underlying connection.
func (cx *Connection) Read(p []byte) (n int, err error) {
	// if we are matching and consumed the buffer exit with error
	if cx.matching && (len(cx.buf) == 0 || len(cx.buf) == cx.offset) {
		return 0, ErrConsumedAllPrefetchedBytes
	}

	// if there is a buffer we should read from, start
	// with that; we only read from the underlying conn
	// after the buffer has been "depleted"
	if len(cx.buf) > 0 && cx.offset < len(cx.buf) {
		// for packet conns, do not read past frame boundaries
		if cx.isPacketConn {
			// find the end of the frame that should be read from, the rest of the buffer
			// being a frame prefetched in part, whose size isn't recorded yet
			frameEnd, partial := len(cx.buf), true
			var frameOffset int
			for _, size := range cx.frameSizes {
				frameOffset += size
				if cx.offset < frameOffset {
					frameEnd, partial = min(frameOffset, len(cx.buf)), false
					break
				}
			}
			n = copy(p, cx.buf[cx.offset:frameEnd])
			cx.offset += n
			// once not matching, read the rest of a frame prefetched in part along with it,
			// so that the frame is read whole, as a packet conn is expected to read it
			if partial && !cx.matching && cx.offset == len(cx.buf) && n < len(p) {
				if pc, ok := cx.Conn.(*packetConn); ok && pc.lastPacket != nil {
					m, _ := pc.Read(p[n:])
					n += m
					cx.bytesRead += uint64(m) //nolint:gosec // disable G115
				}
			}
		} else {
			n = copy(p, cx.buf[cx.offset:])
			cx.offset += n
		}
		if !cx.matching && cx.offset == len(cx.buf) {
			// if we are not in matching mode reset buf automatically after it was consumed
			cx.offset = 0
			cx.buf = cx.buf[:0]
		}
		return n, nil
	}

	// reset the frame sizes for packet conns, it's safe to do even if not a packet conn
	cx.frameSizes = cx.frameSizes[:0]
	// buffer has been "depleted" so read from
	// underlying connection
	n, err = cx.Conn.Read(p)
	cx.bytesRead += uint64(n) //nolint:gosec // disable G115

	return
}

func (cx *Connection) Write(p []byte) (n int, err error) {
	n, err = cx.Conn.Write(p)
	cx.bytesWritten += uint64(n) //nolint:gosec // disable G115
	return
}

// TrafficSnapshot returns the number of bytes handed to the handler chain so far
// (read) and written to the connection so far (written). It enables handlers
// (e.g. a metrics handler) to measure the traffic of a stage as the difference
// between two snapshots.
//
// Bytes prefetched during matching are counted when they are read from the
// socket, not when a handler later replays them from the buffer, so the bytes
// still buffered and not yet replayed are subtracted from read.
//
// It is not safe to call concurrently with active reads or writes; call it
// before and after next.Handle, when the connection is not in use by this goroutine.
func (cx *Connection) TrafficSnapshot() (read, written uint64) {
	read = cx.bytesRead
	if pending := len(cx.buf) - cx.offset; pending > 0 {
		if p := uint64(pending); p < read { //nolint:gosec // disable G115
			read -= p
		} else {
			read = 0
		}
	}
	return read, cx.bytesWritten
}

// Wrap wraps conn in a new Connection based on cx (reusing
// cx's existing buffer and context). This is useful after
// a connection is wrapped by a package that does not support
// our Connection type (for example, `tls.Server()`).
func (cx *Connection) Wrap(conn net.Conn) *Connection {
	return &Connection{
		Conn:         conn,
		Context:      cx.Context,
		Logger:       cx.Logger,
		buf:          cx.buf,
		offset:       cx.offset,
		matching:     cx.matching,
		bytesRead:    cx.bytesRead,
		bytesWritten: cx.bytesWritten,
		repl:         cx.repl,
		vars:         cx.vars,
	}
}

// WrapWithEmptyBuffer is like Wrap, but the returned Connection starts with an
// empty prefetch buffer instead of inheriting cx's. Use it when conn already
// reads through cx — and therefore already delivers any bytes cx previously
// prefetched — so that those bytes are not also served directly from the
// returned Connection's buffer, bypassing conn. This is required by the packet
// (e.g. UDP) PROXY protocol reader, which must strip a header from every
// datagram: letting the prefetched datagrams leak through the buffer unwrapped
// would forward them with their PROXY headers still attached.
func (cx *Connection) WrapWithEmptyBuffer(conn net.Conn) *Connection {
	wrapped := cx.Wrap(conn)
	wrapped.buf, wrapped.offset = nil, 0
	return wrapped
}

// IsPacketConn reports whether the underlying connection is a packet
// (datagram) connection, such as UDP. Datagram connections preserve message
// boundaries, which some handlers must account for.
func (cx *Connection) IsPacketConn() bool {
	return cx.isPacketConn
}

// prefetch tries to read all bytes that a client initially sent us without blocking.
func (cx *Connection) prefetch() (err error) {
	var n int

	// read once
	if len(cx.buf) < MaxMatchingBytes {
		free := cap(cx.buf) - len(cx.buf)
		if free >= prefetchChunkSize {
			n, err = cx.Conn.Read(cx.buf[len(cx.buf) : len(cx.buf)+prefetchChunkSize])
			cx.buf = cx.buf[:len(cx.buf)+n]
		} else {
			var tmp []byte
			tmp = bufPool.Get().([]byte)
			tmp = tmp[:prefetchChunkSize]
			defer bufPool.Put(tmp)

			n, err = cx.Conn.Read(tmp)
			cx.buf = append(cx.buf, tmp[:n]...)
		}

		cx.bytesRead += uint64(n) //nolint:gosec // disable G115

		if err != nil {
			return err
		}

		if cx.isPacketConn {
			// packet conn doesn't read across boundaries, only record the size if it's done
			size, done := cx.Conn.(*packetConn).lastFrameStat()
			if done {
				cx.frameSizes = append(cx.frameSizes, size)
			}
		}

		if cx.Logger.Core().Enabled(zap.DebugLevel) {
			cx.Logger.Debug("prefetched",
				zap.String("remote", cx.RemoteAddr().String()),
				zap.Int("bytes", len(cx.buf)),
			)
		}

		return nil
	}

	return ErrMatchingBufferFull
}

// prefetchedPackets returns the packets prefetched in full, as views of the buffer, which must be intact,
// i.e. not consumed by any handler. A packet prefetched in part isn't returned. Only for packet conns.
func (cx *Connection) prefetchedPackets() [][]byte {
	pkts := make([][]byte, 0, len(cx.frameSizes))
	var offset int
	for _, size := range cx.frameSizes {
		pkts = append(pkts, cx.buf[offset:offset+size])
		offset += size
	}
	return pkts
}

// HasMore means there is more data available for reading. Only for packet conns.
func (cx *Connection) HasMore() bool {
	return cx.isPacketConn && len(cx.Conn.(*packetConn).readCh) > 0
}

// WaitForMore returns when context is done, or if new data is available for reading. Only for packet conns.
// Shouldn't be called concurrently with Read.
func (cx *Connection) WaitForMore(ctx context.Context) error {
	if cx.isPacketConn {
		pc := cx.Conn.(*packetConn)
		if pc.lastPacket != nil {
			return nil
		}
		select {
		case pkt := <-pc.readCh:
			if pkt == nil {
				return nil
			}
			buf := bytes.NewReader(pkt.pooledBuf[:pkt.n])
			pc.lastPacket = pkt
			pc.lastBuf = buf
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return errors.New("WaitForMore is only for packet conns")
}

// freeze activates the matching mode that only reads from cx.buf.
func (cx *Connection) freeze() {
	cx.matching = true
	cx.frozenOffset = cx.offset
}

// unfreeze stops the matching mode and resets the buffer offset
// so that the next reads come from the buffer first.
func (cx *Connection) unfreeze() {
	cx.matching = false
	cx.offset = cx.frozenOffset
}

// SetVar sets a value in the context's variable table with
// the given key. It overwrites any previous value with the
// same key.
func (cx *Connection) SetVar(key string, value any) {
	cx.vars[key] = value
}

// GetVar gets a value from the context's variable table with
// the given key. It returns the value if found, and true if
// it found a value with that key; false otherwise.
func (cx *Connection) GetVar(key string) any {
	return cx.vars[key]
}

// Replacer returns a pointer to the replacer in the connection context
func (cx *Connection) Replacer() *caddy.Replacer {
	return cx.repl
}

// MatchingBytes returns all bytes currently available for matching. This is only intended for reading.
// Do not write into the slice. It's a view of the internal buffer, and you will likely mess up the connection.
// Use of this for matching purpose should be accompanied by corresponding error value,
// ErrConsumedAllPrefetchedBytes and ErrMatchingBufferFull, if not matched.
func (cx *Connection) MatchingBytes() []byte {
	return cx.buf[cx.offset:]
}

var (
	// VarsCtxKey is the key used to store the variables table
	// in a Connection's context.
	VarsCtxKey caddy.CtxKey = "vars"

	// ReplacerCtxKey is the key used to store the replacer.
	ReplacerCtxKey caddy.CtxKey = "replacer"

	// listenerCtxKey is the key used to get the listener from a handler
	listenerCtxKey caddy.CtxKey = "listener"
)

// Replacer prefixes and keys; names of context variables
const (
	AppReplPrefix    = "l4."
	connReplPrefix   = AppReplPrefix + "conn."
	regexpReplPrefix = AppReplPrefix + "regexp."
	varsReplPrefix   = AppReplPrefix + "vars."

	connLocalAddrReplKey  = connReplPrefix + "local_addr"
	connRemoteAddrReplKey = connReplPrefix + "remote_addr"
	ConnWrapTimeReplKey   = connReplPrefix + "wrap_time"

	TLSConnectionStatesVarName = "tls_connection_states"
)

// the prefetch chunk size is a very large 2kb, in order to completely fetch the ~1.7kb X25519Kyber768Draft00 based TLS ClientHello. https://pq.cloudflareresearch.com/
const prefetchChunkSize = 2048

// MaxMatchingBytes is the amount of bytes that are at most prefetched during matching.
// This is probably most relevant for the http matcher since http requests do not have a size limit.
// 16 KiB should cover most use-cases and is similar to popular webservers.
const MaxMatchingBytes = 16 * 1024

// MaxBufLen is a safe rounded-up upper bound on Connection.buf length after
// all prefetch operations. prefetch() checks `len(cx.buf) < MaxMatchingBytes`
// before reading, and a single read can append up to prefetchChunkSize
// bytes on top — so cx.buf can end up at MaxMatchingBytes - 1 +
// prefetchChunkSize bytes. MaxBufLen intentionally rounds that exact bound
// up by one byte. Handlers that wrap cx in a buffered reader (e.g.
// proxyproto.Conn via WithBufferSize) should size that buffer to at least
// this value to guarantee a single Read drains cx.buf in one call, firing
// cx.Read's reset branch and leaving cx.buf cleanly empty for the wrapped
// chain. Sizing only to MaxMatchingBytes leaves a 2 KiB-wide hole where
// cx.buf can outrun the wrapper's internal buffer and produce a misaligned
// post-wrap byte stream.
const MaxBufLen = MaxMatchingBytes + prefetchChunkSize

var bufPool = sync.Pool{
	New: func() any {
		return make([]byte, 0, prefetchChunkSize)
	},
}
