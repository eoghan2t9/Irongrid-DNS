package dnsserver

import (
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"time"

	"codeberg.org/miekg/dns"
	"github.com/quic-go/quic-go"

	"github.com/eoghan2t9/Irongrid-DNS/internal/dnswire"
)

// startDoQ launches the RFC 9250 DNS-over-QUIC listener.
func (m *Manager) startDoQ(addr string) error {
	tlsConf := m.tlsConf.Clone()
	// RFC 9250 requires the "doq" ALPN token.
	tlsConf.NextProtos = []string{"doq"}

	quicConf := &quic.Config{
		MaxIdleTimeout:       60 * time.Second,
		KeepAlivePeriod:      20 * time.Second,
		HandshakeIdleTimeout: 8 * time.Second,
		// 0-RTT lets a returning client (one we issued a session ticket to)
		// send its query in the very first flight instead of waiting a full
		// round trip for the handshake to finish — the exact cost DoQ exists
		// to avoid. Safe for DNS specifically: unlike a payment or mutating
		// API, replaying a 0-RTT query at most causes it to be answered
		// twice, which is already possible over plain UDP.
		Allow0RTT: true,
		// DoQ uses only client-initiated bidirectional streams (RFC 9250
		// §4.2).
		MaxIncomingUniStreams: -1,
	}
	// Listen on our own UDP sockets so the kernel receive/send buffers are
	// raised (quic.ListenAddr dials its own socket with the OS defaults).
	// Where the platform supports it, the address is bound from several
	// SO_REUSEPORT sockets (same count as the plain UDP listener): the
	// kernel hashes each QUIC connection's 4-tuple to one socket, so every
	// packet of a connection reaches the listener that accepted it while
	// receive processing spreads across per-socket read goroutines. On
	// platforms without reuseport it falls back to a single socket (see
	// newUDPListeners). Caveat: because the listeners are independent, a
	// connection that migrates (changes its 4-tuple) would be re-hashed to
	// a different socket and dropped — acceptable for DoQ, whose clients
	// don't migrate mid-connection.
	pcs, err := newUDPListeners(addr, m.udpSocketCount())
	if err != nil {
		return err
	}
	lns := make([]*quic.Listener, 0, len(pcs))
	for _, pc := range pcs {
		ln, err := quic.Listen(pc, tlsConf, quicConf)
		if err != nil {
			// Close everything this call opened: successfully-wrapped
			// listeners (which own their packet conns) plus the unwrapped
			// tail of sockets. Nothing was registered in m.doqLns yet.
			for _, l := range lns {
				_ = l.Close()
			}
			for _, p := range pcs[len(lns):] {
				_ = p.Close()
			}
			return err
		}
		lns = append(lns, ln)
	}
	m.mu.Lock()
	m.doqLns = append(m.doqLns, lns...)
	m.doqBound = len(lns)
	m.mu.Unlock()
	noun := "sockets"
	if len(lns) == 1 {
		noun = "socket"
	}
	slog.Info("DoQ listener started", "addr", addr, "sockets", len(lns), "socket_noun", noun)
	for _, ln := range lns {
		go func() {
			for {
				conn, err := ln.Accept(context.Background())
				if err != nil {
					slog.Error("DoQ listener stopped", "addr", addr, "error", err)
					m.results <- Listener{Proto: "doq", Addr: addr, Err: err}
					return
				}
				go m.handleDoQConn(conn)
			}
		}()
	}
	return nil
}

// DoQAddr returns the bound address of the DoQ listener (useful when
// binding to port 0 for tests or dynamic ports).
func (m *Manager) DoQAddr() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.doqLns) == 0 {
		return ""
	}
	return m.doqLns[len(m.doqLns)-1].Addr().String()
}

func (m *Manager) handleDoQConn(conn *quic.Conn) {
	defer func() { _ = conn.CloseWithError(0, "") }()
	defer recoverPanic("DoQ connection handler")
	for {
		stream, err := conn.AcceptStream(context.Background())
		if err != nil {
			return
		}
		go m.handleDoQStream(conn, stream)
	}
}

// doqServerStreamTimeout bounds a single DoQ stream's read/write so a client
// that opens a stream and stalls mid-frame cannot hold a goroutine until the
// connection's 60s MaxIdleTimeout expires.
const doqServerStreamTimeout = 10 * time.Second

// DoQ error codes (RFC 9250 §4.3).
const (
	doqInternalError = 0x1
	doqProtocolError = 0x2
)

func (m *Manager) handleDoQStream(conn *quic.Conn, stream *quic.Stream) {
	remote := conn.RemoteAddr()
	// A protocol error is fatal to the whole connection.
	abort := func(reason string) { _ = conn.CloseWithError(doqProtocolError, reason) }
	defer stream.Close()
	// Handler.serve recovers panics from the handler call below, but
	// req.Unpack runs before that — this covers the gap the same way the
	// UDP worker's handleRecovered does.
	defer recoverPanic("DoQ stream handler")
	_ = stream.SetDeadline(time.Now().Add(doqServerStreamTimeout))
	// RFC 9250: each message is prefixed with a 2-byte length field.
	var lenBuf [2]byte
	if _, err := io.ReadFull(stream, lenBuf[:]); err != nil {
		return
	}
	msgLen := binary.BigEndian.Uint16(lenBuf[:])
	// msgLen is already uint16, so it can't exceed 65535 — only the zero
	// (empty message) case is worth rejecting (staticcheck SA4003).
	if msgLen == 0 {
		abort("empty message")
		return
	}
	msgBuf := make([]byte, msgLen)
	if _, err := io.ReadFull(stream, msgBuf); err != nil {
		return
	}
	req := dnswire.NewMsg(msgBuf)
	if err := req.Unpack(); err != nil {
		abort("malformed message")
		return
	}
	if req.ID != 0 {
		abort("message ID must be 0")
		return
	}
	for _, rr := range req.Pseudo {
		if _, ok := rr.(*dns.TCPKEEPALIVE); ok {
			abort("edns-tcp-keepalive is not allowed")
			return
		}
	}

	clientIP := ""
	if remote != nil {
		if host, _, err := net.SplitHostPort(remote.String()); err == nil {
			clientIP = host
		}
	}
	w := &doqResponseWriter{stream: stream, clientIP: clientIP}
	m.handler.ServeDNSFromContext(w, req, clientIP, "doq")
	if !w.wrote {
		// Abandon the transaction rather than closing with an empty reply.
		stream.CancelWrite(doqInternalError)
	}
}

// doqResponseWriter adapts dns.ResponseWriter to a QUIC stream.
type doqResponseWriter struct {
	stream   *quic.Stream
	clientIP string
	wrote    bool
}

func (w *doqResponseWriter) Write(b []byte) (int, error) {
	w.wrote = true
	// RFC 9250: each message is prefixed with its 2-byte length. Write is
	// the raw-byte path the handler's pack-once write uses, so the framing
	// lives here; send length + payload in a single stream.Write.
	total := 2 + len(b)
	buf := getPackBuf()
	if total > cap(buf) {
		putPackBuf(buf)
		buf = make([]byte, total)
		binary.BigEndian.PutUint16(buf[:2], uint16(len(b)))
		copy(buf[2:], b)
		n, err := w.stream.Write(buf)
		if n > 2 {
			return n - 2, err
		}
		return 0, err
	}
	buf = buf[:total]
	binary.BigEndian.PutUint16(buf[:2], uint16(len(b)))
	copy(buf[2:], b)
	n, err := w.stream.Write(buf)
	putPackBuf(buf)
	if n > 2 {
		return n - 2, err
	}
	return 0, err
}

func (w *doqResponseWriter) LocalAddr() net.Addr   { return addrOnly("") }
func (w *doqResponseWriter) RemoteAddr() net.Addr  { return addrOnly(w.clientIP) }
func (w *doqResponseWriter) Conn() net.Conn        { return nil }
func (w *doqResponseWriter) Close() error          { return nil }
func (w *doqResponseWriter) Session() *dns.Session { return nil }
func (w *doqResponseWriter) Hijack()               {}
