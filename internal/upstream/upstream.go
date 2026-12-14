// Package upstream implements DNS forwarders supporting UDP, TCP, DNS-over-
// TLS and DNS-over-HTTPS upstream servers.
package upstream

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"codeberg.org/miekg/dns"
	"github.com/quic-go/quic-go"

	"github.com/eoghan2t9/Irongrid-DNS/internal/dnswire"
	"github.com/eoghan2t9/Irongrid-DNS/internal/recursive"
	"github.com/eoghan2t9/Irongrid-DNS/internal/tuning"
)

// upstreamPoolSize bounds the number of warm TCP/DoT connections kept per
// upstream. It's a cache of ready-to-reuse connections, not a hard
// concurrency limit — a query that finds the pool empty just dials fresh,
// same as before pooling existed. Derived from the tuned core count
// (tuning.ScaleByCores): a busier box has more concurrent in-flight queries
// per upstream, so a fixed small pool would force far more needless re-dials
// (a full TLS handshake, for DoT) than this pool exists to amortize.
var upstreamPoolSize = tuning.ScaleByCores(2, 8, 256)

// poolMaxIdle bounds how long a pooled connection may sit idle before it is
// presumed stale and evicted. Resolvers close idle TCP/DoT connections after
// a timeout of their own (measured ~45s for Quad9 DoT), and reusing a
// connection past that point guarantees an EOF on the first query — which
// pooledExchange would recover from with a fresh dial, but only after paying
// the failed exchange, counting a circuit-breaker failure, and logging a
// scary "upstream failed" line. Evicting pre-emptively turns that
// guaranteed failure into an ordinary fresh dial. A variable so tests can
// shrink it.
var poolMaxIdle = 20 * time.Second

// pooledConn is a warm connection tagged with the moment it was returned to
// the pool, so getConn can evict connections that sat idle too long.
type pooledConn struct {
	conn     net.Conn
	pooledAt time.Time
}

// tunedDialer returns a net.Dialer whose sockets get the same SocketBufferSize
// boost as the listeners, so outbound upstream traffic (UDP, TCP and DoT) has
// matching receive/send buffers under bursts. miekg/dns copies this Dialer and
// dials through it, Control hook and all.
func tunedDialer() *net.Dialer {
	return &net.Dialer{Timeout: 8 * time.Second, Control: tuning.SocketControl}
}

func newDNSClient(tlsConf *tls.Config) *dns.Client {
	return &dns.Client{
		Transport: &dns.Transport{
			Dialer:       tunedDialer(),
			ReadTimeout:  8 * time.Second,
			WriteTimeout: 8 * time.Second,
			TLSConfig:    tlsConf,
		},
	}
}

// Circuit breaker: after circuitOpenFails consecutive failures an upstream
// is skipped for roughly circuitCooldown instead of letting every query burn
// its full timeout against a dead or unreachable server. The cooldown
// carries random jitter (see markResult) on top of the base duration: race
// mode queries every upstream on every query, so a blip touching the shared
// network path (an uplink hiccup, a route flap) can trip every configured
// upstream's breaker within the same handful of queries — without jitter
// they'd all reopen in lockstep too, immediately re-tripping on whatever's
// left of the same blip and leaving every query dark for a flat window
// (queryUpstreams logs when that happens, throttled, so it's no longer
// silent — but it's still better avoided). Decorrelating reopen times means
// at least one upstream is likely to probe successfully even if the others
// are still recovering. The first query after an upstream's own cooldown
// elapses probes it again; any success closes the circuit and resets the
// failure count.
const (
	circuitOpenFails      = 3
	circuitCooldown       = 20 * time.Second
	circuitCooldownJitter = 8 * time.Second // applied as +/- this much
)

// dialTimeout bounds a fresh TCP/TLS dial in pooledExchange independently of
// the query's own remaining deadline. Without it, a dead or firewalled
// upstream that never completes its handshake (seen live as "dial tcp
// ...:853: i/o timeout") burns the query's entire remaining timeout_sec on
// one dial before markResult even sees a failure — turning one bad upstream
// into a multi-second stall, and delaying how fast circuitOpenFails
// consecutive failures can accumulate to open the breaker. Ordinary TLS/TCP
// handshakes complete in well under this on any reachable server; it only
// ever binds a genuinely stuck dial, and still yields to ctx's own deadline
// if that's shorter.
const dialTimeout = 2 * time.Second

// Transport identifies the wire protocol used to reach an upstream.
type Transport string

const (
	UDP       Transport = "udp"
	TCP       Transport = "tcp"
	TLS       Transport = "tls"
	HTTPS     Transport = "https"
	QUIC      Transport = "quic"
	Recursive Transport = "recursive"
)

// Upstream is a configured forwarder.
type Upstream struct {
	Transport Transport
	Addr      string // host:port
	Host      string // hostname only (for SNI / Host header)
	URL       *url.URL
	client    *http.Client // for DoH (its own internal connection pool)
	tlsConf   *tls.Config  // for DoT/DoH/DoQ

	// fails is the consecutive-failure count driving the circuit breaker;
	// cooldownUntil (unix nanos, 0 = closed) is when an open circuit re-arms.
	fails         atomic.Int64
	cooldownUntil atomic.Int64

	// poolHits/poolMisses count how often a query reused a warm pooled
	// connection (TCP/DoT connPool, UDP udpPool, or the DoQ persistent
	// quicConn) versus had to pay for a fresh dial — the connection-
	// observability metric exposed via Metrics(): a low hit rate on a busy
	// upstream means the pooling isn't actually saving the handshake/dial
	// cost it exists to save, which a single aggregate latency number can't
	// distinguish from the upstream itself just being slow.
	poolHits   atomic.Int64
	poolMisses atomic.Int64

	// Reusable transport clients. dns.Client is safe for concurrent use
	// (each Exchange dials its own connection), so one per transport avoids
	// allocating a fresh client on every query. nil for transports that
	// don't use them (Recursive, and HTTPS which has its own http.Client).
	udpClient *dns.Client
	tcpClient *dns.Client
	dotClient *dns.Client

	// connPool holds warm TCP/DoT connections (nil for other transports).
	// TCP and — worse — DoT pay for a full connection setup (a TLS
	// handshake, for DoT) on every query without this; miekg/dns's
	// Client.Exchange has no pooling of its own. Each entry carries the
	// time it was pooled so stale connections can be evicted before reuse.
	connPool chan *pooledConn

	// udpPool holds warm connected UDP sockets (nil for non-UDP
	// transports). UDP has no handshake to amortize, but every query still
	// pays socket/connect/close syscalls without one. Each socket is used
	// by exactly one exchange at a time (get → exchange → put), so a reply
	// can never be misread as the answer to a later query on the same
	// socket. Entries carry the pool time like the TCP pool so a socket a
	// NAT may have dropped while idle is closed rather than reused.
	udpPool chan *pooledConn

	// DoQ keeps a single persistent QUIC connection and opens a new stream
	// per query instead of a new connection — that's the entire point of
	// QUIC's multiplexing, which a fresh quic.DialAddr per query (the
	// previous behavior) completely wasted, on top of paying for a fresh
	// QUIC+TLS 1.3 handshake every time. quicPc is the UDP socket backing
	// the connection: quic-go's Dial doesn't own a caller-provided packet
	// conn, so Irongrid closes it alongside the connection.
	quicMu   sync.Mutex
	quicConn *quic.Conn
	quicPc   net.PacketConn

	// resolver performs the walk for Transport == Recursive; nil for every
	// other transport.
	resolver *recursive.Resolver

	// name caches Name()'s result: Transport/Addr/URL never change after
	// construction, so recomputing the same string on every query (Name is
	// called on every successful query to record which upstream answered,
	// plus failure logging and health probes) was pure allocation waste —
	// measured at 6% of all allocations on the cache-miss path.
	nameOnce sync.Once
	name     string
}

// Parse builds an Upstream from a spec string:
//
//	udp://1.1.1.1:53        tcp://8.8.8.8:53
//	tls://1.1.1.1:853       https://cloudflare-dns.com/dns-query
//	quic://dns.adguard-dns.com:853
//	recursive://            iterative resolution from the root servers,
//	                        no forwarder involved
func Parse(spec string) (*Upstream, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, fmt.Errorf("empty upstream")
	}
	u := &Upstream{}
	if !strings.Contains(spec, "://") {
		// Bare address defaults to UDP with the standard port.
		spec = "udp://" + spec
	}
	parsed, err := url.Parse(spec)
	if err != nil {
		return nil, fmt.Errorf("parse upstream %q: %w", spec, err)
	}
	u.URL = parsed
	switch parsed.Scheme {
	case "recursive":
		// No host to dial — resolution starts at the root servers and walks
		// referrals itself. "recursive://" (or "recursive://root", any host
		// part is ignored) is the whole spec.
		u.Transport = Recursive
		u.resolver = recursive.New(nil)
		return u, nil
	case "udp", "tcp", "tls", "quic":
		u.Transport = Transport(parsed.Scheme)
		u.Host = parsed.Hostname()
		host := parsed.Host
		if parsed.Port() == "" {
			host = net.JoinHostPort(parsed.Hostname(), "53")
		}
		if u.Transport == TLS && parsed.Port() == "" {
			host = net.JoinHostPort(parsed.Hostname(), "853")
		}
		if u.Transport == QUIC && parsed.Port() == "" {
			host = net.JoinHostPort(parsed.Hostname(), "853")
		}
		u.Addr = host
	case "https":
		u.Transport = HTTPS
		u.Host = parsed.Hostname()
		u.Addr = parsed.Host
	default:
		return nil, fmt.Errorf("unsupported upstream scheme %q", parsed.Scheme)
	}

	switch u.Transport {
	case TLS, HTTPS, QUIC:
		u.tlsConf = &tls.Config{ServerName: u.Host, MinVersion: tls.VersionTLS12}
	}
	if u.Transport == TLS {
		// RFC 7858 §9.2: a DoT client SHOULD indicate support via the "dot"
		// ALPN identifier. HTTPS/QUIC upstreams set their own ALPN
		// elsewhere (h2/http1.1 for DoH, "doq" for DoQ).
		u.tlsConf.NextProtos = []string{"dot"}
	}
	switch u.Transport {
	case TCP, TLS:
		u.connPool = make(chan *pooledConn, upstreamPoolSize)
	case UDP:
		u.udpPool = make(chan *pooledConn, upstreamPoolSize)
	}
	switch u.Transport {
	case UDP:
		u.udpClient = newDNSClient(nil)
	case TCP:
		u.tcpClient = newDNSClient(nil)
	case TLS:
		u.dotClient = newDNSClient(u.tlsConf)
	}
	if u.Transport == HTTPS {
		path := parsed.Path
		if path == "" {
			path = "/dns-query"
		}
		u.URL.Path = path
		u.client = &http.Client{Transport: newDoHTransport(u.tlsConf), Timeout: 10 * time.Second}
	}
	return u, nil
}

// NewWithTLS builds an upstream from explicit fields, using the provided TLS
// config (used by tests and programmatic callers).
func NewWithTLS(transport Transport, addr, host string, tlsConf *tls.Config) *Upstream {
	u := &Upstream{Transport: transport, Addr: addr, Host: host, tlsConf: tlsConf}
	switch u.Transport {
	case UDP:
		u.udpPool = make(chan *pooledConn, upstreamPoolSize)
		u.udpClient = newDNSClient(nil)
	case TCP:
		u.connPool = make(chan *pooledConn, upstreamPoolSize)
		u.tcpClient = newDNSClient(nil)
	case TLS:
		u.connPool = make(chan *pooledConn, upstreamPoolSize)
		u.dotClient = newDNSClient(tlsConf)
	case HTTPS:
		u.client = &http.Client{Timeout: 10 * time.Second}
	}
	return u
}

// NewRecursive builds a Recursive-transport Upstream seeded with the given
// root hints instead of the real root servers — for tests that need an
// iterative resolver pointed at a local fake root/TLD/authoritative chain.
func NewRecursive(rootHints []string) *Upstream {
	return &Upstream{Transport: Recursive, resolver: recursive.New(rootHints)}
}

// IsRecursiveSpec reports whether spec names the recursive transport,
// mirroring the scheme check Parse performs — so startup code can decide
// whether a recursive upstream is configured (and fetch authoritative root
// hints for it) without parsing the spec into a full Upstream.
func IsRecursiveSpec(spec string) bool {
	spec = strings.TrimSpace(spec)
	i := strings.Index(spec, "://")
	return i > 0 && strings.EqualFold(spec[:i], "recursive")
}

// Address returns the dial address.
func (u *Upstream) Address() string { return u.Addr }

// Name returns a human-readable identifier, computed once and cached.
func (u *Upstream) Name() string {
	u.nameOnce.Do(func() {
		if u.URL != nil {
			u.name = u.URL.String()
		} else {
			u.name = fmt.Sprintf("%s://%s", u.Transport, u.Addr)
		}
	})
	return u.name
}

// Query forwards a single DNS message and returns the response.
func (u *Upstream) Query(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	switch u.Transport {
	case UDP, TCP:
		return u.queryClassic(ctx, m, u.Transport == TCP)
	case TLS:
		return u.queryDoT(ctx, m)
	case HTTPS:
		return u.queryDoH(ctx, m)
	case QUIC:
		return u.queryDoQ(ctx, m)
	case Recursive:
		resp, err := u.resolver.Resolve(ctx, m)
		// The circuit breaker used to be blind to the recursive transport:
		// a resolver with no reachable path to the root servers failed on
		// every query without ever opening its circuit, so in race mode it
		// kept burning its full per-query timeout and in sequential mode it
		// blocked failover — every other transport's errors trip the
		// breaker, so a dead recursive:// upstream should be skipped (and
		// re-probed after its cooldown) exactly like a dead forwarder.
		u.markResult(err)
		return resp, err
	}
	return nil, fmt.Errorf("unknown transport %s", u.Transport)
}

func (u *Upstream) queryClassic(ctx context.Context, m *dns.Msg, tcp bool) (*dns.Msg, error) {
	if !tcp {
		// UDP is connectionless — there's no handshake to amortize — but a
		// fresh "dial" is still three syscalls (socket, connect, close) per
		// query. A small pool of connected sockets amortizes them: each
		// socket is used by one exchange at a time (get → exchange → put),
		// so replies can never cross between queries.
		c := u.udpClient
		if c == nil {
			c = newDNSClient(nil)
		}
		var (
			r   *dns.Msg
			err error
		)
		if conn := u.udpGetConn(); conn != nil {
			r, err = exchangeWithConn(ctx, c, m, conn)
			if err != nil {
				// The pooled socket may have gone stale while idle (a NAT
				// dropped it, the server restarted): close it and retry on a
				// fresh dial rather than failing the query over a warm-socket
				// hiccup — the same recovery the TCP pool uses.
				conn.Close()
			} else {
				u.udpPutConn(conn)
			}
		}
		if (err != nil || r == nil) && ctx.Err() == nil {
			// Pool empty (no pooled attempt happened), or the pooled socket
			// failed: dial a socket, exchange on it, and — on success — put
			// it in the pool so the next query reuses it. (A plain
			// Exchange would dial and immediately close its own socket, which
			// is exactly the per-query syscall churn the pool exists to avoid.)
			conn, derr := c.Dialer.DialContext(ctx, "udp", u.Addr)
			if derr != nil {
				err = derr
			} else {
				r, err = exchangeWithConn(ctx, c, m, conn)
				if err != nil {
					conn.Close()
				} else {
					u.udpPutConn(conn)
				}
			}
		}
		if err == nil && r != nil && !r.Truncated {
			u.markResult(nil)
			return r, nil
		}
		if cerr := ctx.Err(); cerr != nil {
			return nil, cerr
		}
		// A truncated UDP reply (the answer outgrew the negotiated EDNS
		// buffer) or a UDP failure (packet loss, an oversized answer
		// dropped as a fragment) is exactly what a TCP retry fixes —
		// dnsmasq and unbound both fall back this way. Retry the same
		// server over TCP instead of failing the query. A UDP timeout is
		// not counted as a failure on its own: only if the TCP retry also
		// fails does the query actually fail (pooledExchange marks that
		// error for the breaker).
		c = u.tcpClient
		if c == nil {
			c = newDNSClient(nil)
		}
		tr, terr := u.pooledExchange(ctx, m, c)
		if terr == nil {
			return tr, nil
		}
		if err != nil {
			terr = fmt.Errorf("udp: %v; tcp retry: %w", err, terr)
		}
		return nil, terr
	}
	c := u.tcpClient
	if c == nil {
		c = newDNSClient(nil)
	}
	return u.pooledExchange(ctx, m, c)
}

func (u *Upstream) queryDoT(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	c := u.dotClient
	if c == nil {
		c = newDNSClient(u.tlsConf)
	}
	p, err := padded(m)
	if err != nil {
		return nil, err
	}
	return u.pooledExchange(ctx, p, c)
}

// pooledExchange runs m over client, reusing a warm connection from the
// upstream's pool when one is available and dialing fresh otherwise. For
// DoT in particular this avoids a full TLS handshake per query. Success and
// failure are fed to the circuit breaker (markResult) so a warm-connection
// hiccup that ultimately recovers on a fresh dial still counts as one
// failure, and a fully recovered upstream resets its counter.
func (u *Upstream) pooledExchange(ctx context.Context, m *dns.Msg, client *dns.Client) (*dns.Msg, error) {
	if conn := u.getConn(); conn != nil {
		r, err := exchangeWithConn(ctx, client, m, conn)
		if err == nil {
			u.markResult(nil)
			u.putConn(conn)
			return r, nil
		}
		conn.Close()
		u.markResult(err)
		// The pooled connection may have gone stale while idle (the
		// upstream closed it, a NAT dropped it, a restart on their end) —
		// fall through to a fresh dial rather than failing the query over
		// a warm-connection hiccup.
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// dialTimeout bounds the dial itself rather than letting it inherit
	// whatever's left of ctx's full query deadline — see dialTimeout's doc.
	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	var (
		conn net.Conn
		err  error
	)
	if client.TLSConfig != nil {
		dialer := tls.Dialer{NetDialer: client.Dialer, Config: client.TLSConfig}
		conn, err = dialer.DialContext(dialCtx, "tcp", u.Addr)
	} else {
		conn, err = client.Dialer.DialContext(dialCtx, "tcp", u.Addr)
	}
	cancel()
	if err != nil {
		u.markResult(err)
		return nil, err
	}
	r, err := exchangeWithConn(ctx, client, m, conn)
	if err != nil {
		u.markResult(err)
		conn.Close()
		return nil, err
	}
	u.markResult(nil)
	u.putConn(conn)
	return r, nil
}

// exchangeWithConn wraps dns.Client.ExchangeWithConn so that ctx cancellation
// or deadline expiry immediately unblocks any in-flight socket I/O.
func exchangeWithConn(ctx context.Context, c *dns.Client, m *dns.Msg, conn net.Conn) (*dns.Msg, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	done := make(chan struct{})
	var wg sync.WaitGroup
	var deadlineTripped atomic.Bool
	if ctxDone := ctx.Done(); ctxDone != nil {
		wg.Go(func() {
			select {
			case <-ctxDone:
				deadlineTripped.Store(true)
				_ = conn.SetDeadline(time.Now())
			case <-done:
			}
		})
	}
	r, _, err := c.ExchangeWithConn(ctx, m, conn)
	close(done)
	wg.Wait()
	if err != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err == nil && !sameQuestion(m, r) {
		return nil, fmt.Errorf("reply answers a different question")
	}
	// If the watcher tripped conn.SetDeadline(time.Now()) right as the
	// exchange finished, clear the deadline before the caller can return conn
	// to the pool (ExchangeWithConn only resets ReadDeadline, not WriteDeadline).
	if err == nil && deadlineTripped.Load() {
		_ = conn.SetDeadline(time.Time{})
	}
	return r, err
}

// markResult feeds the circuit breaker: a success closes the circuit and
// resets the consecutive-failure count; a failure increments it and, once it
// crosses circuitOpenFails, opens the circuit until circuitCooldown elapses.
//
// context.Canceled is not counted as a failure. Race mode queries every
// upstream concurrently and cancels the shared context for the losers once
// one wins (see raceUpstreams); for a transport that honors ctx cancellation
// mid-flight (queryDoH's http.Client does — the classic/DoT path does not,
// since ExchangeWithConnContext only reads ctx.Deadline() once and never
// watches ctx.Done()), that abort surfaces here as context.Canceled. That's
// not a sign of an unhealthy upstream, just one that came in second on that
// particular query — counting it let an upstream that is a little slower
// than its siblings (e.g. a DoH lookup over HTTPS racing two DoT upstreams)
// accumulate "failures" purely from losing races back-to-back
// and get pushed into cooldown while perfectly healthy. A real timeout
// still counts: the per-query deadline expiring produces
// context.DeadlineExceeded (or a transport-level timeout error), not
// context.Canceled, so genuinely unresponsive upstreams still trip the
// breaker.
func (u *Upstream) markResult(err error) {
	if err == nil {
		u.fails.Store(0)
		u.cooldownUntil.Store(0)
		return
	}
	if errors.Is(err, context.Canceled) {
		return
	}
	if u.fails.Add(1) >= circuitOpenFails {
		// +/- circuitCooldownJitter: see the const block's doc comment for
		// why decorrelating this matters.
		//nolint:gosec // G404: jitter only spreads out cooldown reopen
		// times so upstreams that tripped together don't retry in
		// lockstep — not security-sensitive, crypto/rand would just add a
		// blocking entropy pull to a failure path for no benefit.
		jitter := time.Duration(rand.Int64N(int64(2*circuitCooldownJitter))) - circuitCooldownJitter
		u.cooldownUntil.Store(time.Now().Add(circuitCooldown + jitter).UnixNano())
	}
}

// Available reports whether the upstream should be tried for a query: it is
// unavailable only while its circuit is open (circuitOpenFails+ consecutive
// failures inside the cooldown window). The first query after the cooldown
// elapses probes it again; a success closes the circuit.
func (u *Upstream) Available() bool {
	if u.fails.Load() < circuitOpenFails {
		return true
	}
	return time.Now().UnixNano() >= u.cooldownUntil.Load()
}

// getConn pops a warm connection from the pool, or returns nil if none are
// available (including when connPool is nil, so this degrades cleanly for
// transports/constructors that don't set one up). A connection that sat
// idle in the pool longer than poolMaxIdle is presumed stale — the upstream
// almost certainly closed it server-side — and is closed instead of
// returned, so reuse never wastes a query on a guaranteed EOF.
func (u *Upstream) getConn() net.Conn {
	for {
		select {
		case pc := <-u.connPool:
			if time.Since(pc.pooledAt) > poolMaxIdle {
				pc.conn.Close()
				continue
			}
			u.poolHits.Add(1)
			return pc.conn
		default:
			u.poolMisses.Add(1)
			return nil
		}
	}
}

// putConn returns a connection to the pool, closing it instead if the pool
// is full (or nil).
func (u *Upstream) putConn(c net.Conn) {
	select {
	case u.connPool <- &pooledConn{conn: c, pooledAt: time.Now()}:
	default:
		c.Close()
	}
}

// udpGetConn pops a warm connected socket from the UDP pool, or nil when
// none are available (including when the pool isn't configured). A socket
// that sat idle in the pool past poolMaxIdle is presumed dead — a NAT may
// have dropped it — and is closed instead of returned, so reuse never
// wastes a query on a socket that can't deliver.
func (u *Upstream) udpGetConn() net.Conn {
	for {
		select {
		case pc := <-u.udpPool:
			if time.Since(pc.pooledAt) > poolMaxIdle {
				pc.conn.Close()
				continue
			}
			u.poolHits.Add(1)
			return pc.conn
		default:
			u.poolMisses.Add(1)
			return nil
		}
	}
}

// udpPutConn returns a socket to the UDP pool, closing it instead when the
// pool is full (or unconfigured).
func (u *Upstream) udpPutConn(c net.Conn) {
	select {
	case u.udpPool <- &pooledConn{conn: c, pooledAt: time.Now()}:
	default:
		c.Close()
	}
}

// Close releases any pooled/persistent connections this upstream holds.
// Called when a config reload replaces the upstream list — without it, the
// TCP/DoT pool and DoQ's persistent QUIC connection would leak sockets on
// every reload for the lifetime of the process.
func (u *Upstream) Close() {
	if u.connPool != nil {
	drain:
		for {
			select {
			case pc := <-u.connPool:
				pc.conn.Close()
			default:
				break drain
			}
		}
	}
	if u.udpPool != nil {
	drainUDP:
		for {
			select {
			case pc := <-u.udpPool:
				pc.conn.Close()
			default:
				break drainUDP
			}
		}
	}
	u.quicMu.Lock()
	if u.quicConn != nil {
		_ = u.quicConn.CloseWithError(0, "")
		u.quicConn = nil
	}
	if u.quicPc != nil {
		_ = u.quicPc.Close()
		u.quicPc = nil
	}
	u.quicMu.Unlock()
	// DoH's http.Client keeps its own pool of idle keep-alive connections;
	// release them so a replaced upstream (config reload) or a finished
	// benchmark run doesn't leave sockets lingering until IdleConnTimeout.
	if u.client != nil {
		u.client.CloseIdleConnections()
	}
	if u.resolver != nil {
		u.resolver.Close()
	}
}

func (u *Upstream) queryDoH(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	packed, err := encryptedQuery(m)
	if err != nil {
		return nil, err
	}
	// Go's http.Transport never retries POST requests, so a query that lands
	// on a keep-alive connection the server closed while idle dies with a
	// transport error even though a fresh connection would answer fine (this
	// showed up in production as a stream of "unexpected EOF" failures on
	// an idle-period first query). The body is a replayable in-memory
	// buffer, so retry exactly once on a stale-connection failure. Not
	// counted as an upstream failure: the retry proves the server itself is
	// fine, and counting it would let idle traffic trip the circuit breaker
	// on a healthy upstream.
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.URL.String(), bytes.NewReader(packed))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, err := u.client.Do(req)
		if err != nil {
			if attempt == 0 && isStaleConnError(err) {
				continue
			}
			u.markResult(err)
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			// An HTTP error status is a real upstream failure and must feed
			// the circuit breaker: without it a DoH endpoint that's up but
			// misbehaving (a 5xx storm) never tripped, unlike every other
			// transport's transport-level errors.
			err := fmt.Errorf("DoH upstream returned HTTP %d", resp.StatusCode)
			u.markResult(err)
			return nil, err
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
		resp.Body.Close()
		if err != nil {
			// The same stale-connection death, one step later: headers
			// arrived but the body never did.
			if attempt == 0 && isStaleConnError(err) {
				continue
			}
			u.markResult(err)
			return nil, err
		}
		r := dnswire.NewMsg(body)
		if err := r.Unpack(); err != nil {
			u.markResult(err)
			return nil, err
		}
		r.ID = m.ID
		u.markResult(nil)
		return r, nil
	}
}

// isStaleConnError reports whether err looks like a request that died on a
// reused keep-alive connection — the server closed it while idle — rather
// than a genuine upstream problem. These are exactly the errors one retry on
// a fresh connection fixes: an unexpected/plain EOF mid-response, or a
// connection reset / broken pipe on write. Dial failures (refused, no
// route) and timeouts are deliberately not included — retrying those would
// just double the failure latency.
func isStaleConnError(err error) bool {
	if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
		return true
	}
	return errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)
}

func (u *Upstream) queryDoQ(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	// Delegated to the DoQ client in internal/doq to keep upstream simple;
	// a bare DoQ implementation lives alongside the server.
	return queryDoQClient(ctx, u, m)
}

// Fails returns the consecutive failure counter (reset on every success).
func (u *Upstream) Fails() int64 { return u.fails.Load() }

// PoolStats returns how many queries reused a warm pooled/persistent
// connection versus paid for a fresh dial, since restart.
func (u *Upstream) PoolStats() (hits, misses int64) {
	return u.poolHits.Load(), u.poolMisses.Load()
}

// CooldownUntil returns when an open circuit re-arms, or nil when the
// circuit is closed (no cooldown scheduled). Exposed for the dashboard's
// upstream-health view.
func (u *Upstream) CooldownUntil() *time.Time {
	ns := u.cooldownUntil.Load()
	if ns == 0 {
		return nil
	}
	t := time.Unix(0, ns)
	return &t
}

// newDoHTransport builds the HTTP transport for a DoH upstream.
func newDoHTransport(tlsConf *tls.Config) *http.Transport {
	// Derived from the tuned core count (tuning.ScaleByCores) rather than a
	// fixed value, same reasoning as upstreamPoolSize above.
	maxIdle := tuning.ScaleByCores(4, 32, 1024)
	transport := &http.Transport{
		TLSClientConfig: tlsConf,
		MaxIdleConns:    maxIdle,
		// MaxIdleConnsPerHost defaults to 2, which silently dominates over
		// MaxIdleConns with one host per upstream — a busy DoH forwarder
		// would churn connections instead of reusing the idle pool.
		MaxIdleConnsPerHost: maxIdle,
		// Keep idle connections only briefly: DoH servers close them
		// on their own schedule (often ~30-60s), and a conn the server
		// already closed would fail the next POST with "unexpected
		// EOF" — queryDoH retries that, but dropping stale conns here
		// first keeps the retry path rare.
		IdleConnTimeout: 30 * time.Second,
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
			// The DoH endpoint's sockets get the same buffer boost.
			Control: tuning.SocketControl,
		}).DialContext,
	}
	// Request HTTP/2 explicitly. With a custom DialContext/TLSClientConfig Go
	// leaves HTTP/2 off and silently speaks HTTP/1.1 unless this is set; DoH
	// still works over HTTP/1.1 if the server doesn't offer h2.
	transport.ForceAttemptHTTP2 = true
	return transport
}
