package dnsserver

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"codeberg.org/miekg/dns"

	"github.com/eoghan2t9/Irongrid-DNS/internal/cache"
	"github.com/eoghan2t9/Irongrid-DNS/internal/dnsname"
	"github.com/eoghan2t9/Irongrid-DNS/internal/dnswire"
	"github.com/eoghan2t9/Irongrid-DNS/internal/filter"
	"github.com/eoghan2t9/Irongrid-DNS/internal/upstream"
)

// signingUpstream answers like a DNSSEC-aware resolver: the RRSIG is only
// included when the query carries the DO bit.
func signingUpstream(t *testing.T) string {
	t.Helper()
	handler := dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) {
		if err := r.Unpack(); err != nil {
			return
		}
		name := r.Question[0].Header().Name
		m := new(dns.Msg)
		dnsname.SetReply(m, r)
		m.UDPSize = ednsUDPSize
		m.Security = r.Security
		m.Answer = []dns.RR{&dns.A{
			Hdr:  dns.Header{Name: name, Class: dns.ClassINET, TTL: 300},
			Addr: netip.MustParseAddr("5.6.7.8"),
		}}
		if r.Security {
			sig := &dns.RRSIG{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 300}}
			sig.TypeCovered, sig.Algorithm, sig.Labels, sig.OrigTTL = dns.TypeA, dns.ECDSAP256SHA256, 2, 300
			sig.Expiration, sig.Inception, sig.KeyTag = 2000000000, 1700000000, 12345
			sig.SignerName, sig.Signature = name, "AAAA"
			m.Answer = append(m.Answer, sig)
		}
		if err := m.Pack(); err != nil {
			return
		}
		_, _ = m.WriteTo(w)
	})
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	started := make(chan struct{})
	srv := &dns.Server{PacketConn: pc, Handler: handler, NotifyStartedFunc: func(context.Context) { close(started) }}
	go func() { _ = srv.ListenAndServe() }()
	<-started
	t.Cleanup(func() { srv.Shutdown(context.Background()) })
	return pc.LocalAddr().String()
}

func newSigningHandler(t *testing.T) (*Handler, *cache.Cache) {
	t.Helper()
	c := cache.NewLocalOnly(6*time.Hour, time.Minute, 4096, 5*time.Minute)
	h := NewHandler(filter.NewEngine(), c, []*upstream.Upstream{
		{Transport: upstream.UDP, Addr: signingUpstream(t)},
	}, nil, "nxdomain", 600, 5*time.Second)
	return h, c
}

func signatureCount(m *dns.Msg) (n int) {
	for _, rr := range m.Answer {
		if _, ok := rr.(*dns.RRSIG); ok {
			n++
		}
	}
	return n
}

func askDO(t *testing.T, h *Handler, name string, do bool) *dns.Msg {
	t.Helper()
	m := dns.NewMsg(name, dns.TypeA)
	m.UDPSize = ednsUDPSize
	m.Security = do
	if err := m.Pack(); err != nil {
		t.Fatalf("pack: %v", err)
	}
	w := &fakeWriter{}
	h.ServeDNS(context.Background(), w, m)
	if w.msg == nil {
		t.Fatalf("no reply for %s (DO=%v)", name, do)
	}
	return w.msg
}

func waitCached(t *testing.T, c *cache.Cache, name string, do bool) {
	t.Helper()
	q := dnsname.Question{Name: name, Qtype: dns.TypeA, Qclass: dns.ClassINET, DO: do}
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if c.Lookup(q).Msg() != nil {
			return
		}
	}
	t.Fatalf("%s (DO=%v) never cached", name, do)
}

// A validating client must get signatures even with dnssec.enabled off, and
// signed and unsigned answers must not overwrite each other in the cache.
func TestClientDOBitHonouredAndCachedSeparately(t *testing.T) {
	h, c := newSigningHandler(t)
	for _, tc := range []struct {
		name  string
		order []bool
	}{
		{"plain-first.example.", []bool{false, true, false, true}},
		{"signed-first.example.", []bool{true, false, true, false}},
	} {
		for i, do := range tc.order {
			want := 0
			if do {
				want = 1
			}
			if got := signatureCount(askDO(t, h, tc.name, do)); got != want {
				t.Errorf("%s query %d (DO=%v): %d RRSIGs, want %d", tc.name, i, do, got, want)
			}
			waitCached(t, c, tc.name, do)
		}
	}
}

// Prefetch refreshes a cached question in the background; a signed entry must
// be refreshed signed.
func TestRefreshKeepsSignatures(t *testing.T) {
	h, c := newSigningHandler(t)
	q := dnsname.Question{Name: "refresh.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET, DO: true}
	h.Refresh(t.Context(), q)
	waitCached(t, c, q.Name, true)
	if got := signatureCount(c.Lookup(q).Msg()); got != 1 {
		t.Fatalf("refreshed entry has %d RRSIGs, want 1", got)
	}
}

// The raw UDP fast path keys the cache itself, so it must read DO from the
// wire.
func TestParseUDPFastQueryReadsDOBit(t *testing.T) {
	for _, do := range []bool{false, true} {
		m := dns.NewMsg("example.com.", dns.TypeA)
		m.UDPSize = ednsUDPSize
		m.Security = do
		if err := m.Pack(); err != nil {
			t.Fatalf("pack: %v", err)
		}
		_, q, _, ok := parseUDPFastQuery(dnswire.Bytes(m), false)
		if !ok || q.DO != do {
			t.Errorf("ok=%v DO=%v, want DO=%v", ok, q.DO, do)
		}
	}
}
