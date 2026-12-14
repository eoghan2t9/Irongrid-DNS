package dnsserver

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"codeberg.org/miekg/dns"

	"github.com/eoghan2t9/Irongrid-DNS/internal/cache"
	"github.com/eoghan2t9/Irongrid-DNS/internal/dnswire"
	"github.com/eoghan2t9/Irongrid-DNS/internal/filter"
	"github.com/eoghan2t9/Irongrid-DNS/internal/upstream"
)

// paddingUpstream behaves like a public DoT resolver: every reply carries an
// OPT record with a large PADDING option, whether or not it is wanted.
// Names starting "nx" get NXDOMAIN with a SOA.
func paddingUpstream(t *testing.T, hits *atomic.Int32) string {
	t.Helper()
	handler := dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) {
		if err := r.Unpack(); err != nil {
			return
		}
		hits.Add(1)
		name := r.Question[0].Header().Name
		m := new(dns.Msg)
		m.ID, m.Response, m.RecursionDesired, m.RecursionAvailable = r.ID, true, true, true
		m.Question = r.Question
		m.UDPSize = ednsUDPSize
		m.Pseudo = []dns.RR{&dns.PADDING{Padding: strings.Repeat("00", 200)}}
		if strings.HasPrefix(strings.ToLower(name), "nx") {
			m.Rcode = dns.RcodeNameError
			soa, _ := dns.New("test. 300 IN SOA ns.test. admin.test. 1 3600 900 604800 300")
			m.Ns = []dns.RR{soa}
		} else {
			m.Answer = []dns.RR{&dns.A{
				Hdr:  dns.Header{Name: name, Class: dns.ClassINET, TTL: 300},
				Addr: netip.MustParseAddr("5.6.7.8"),
			}}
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

func conformHandler(t *testing.T) (*Handler, *atomic.Int32) {
	t.Helper()
	hits := new(atomic.Int32)
	c := cache.NewLocalOnly(6*time.Hour, time.Minute, 4096, 5*time.Minute)
	h := NewHandler(filter.NewEngine(), c, []*upstream.Upstream{
		{Transport: upstream.UDP, Addr: paddingUpstream(t, hits)},
	}, nil, "nxdomain", 600, 5*time.Second)
	return h, hits
}

func conformQuery(t *testing.T, name string, qtype uint16, edns bool, edit func(*dns.Msg)) *dns.Msg {
	t.Helper()
	m := dns.NewMsg(name, qtype)
	m.RecursionDesired = true
	if edns {
		m.UDPSize = ednsUDPSize
	}
	if edit != nil {
		edit(m)
	}
	if err := m.Pack(); err != nil {
		t.Fatalf("pack: %v", err)
	}
	return m
}

func ask(h *Handler, m *dns.Msg) *dns.Msg {
	w := &fakeWriter{}
	h.ServeDNS(context.Background(), w, m)
	return w.msg
}

// askRaw goes through the UDP cache fast path and fails if it declines.
func askRaw(t *testing.T, h *Handler, m *dns.Msg) *dns.Msg {
	t.Helper()
	w := &fakeWriter{}
	if !h.ServeUDPRaw(w, dnswire.Bytes(m)) {
		t.Fatal("fast path declined a cached question")
	}
	return w.msg
}

func waitForCache(t *testing.T, h *Handler, m *dns.Msg) {
	t.Helper()
	q := questionOf(m.Question[0])
	c := h.settings.Load().Cache
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if len(c.Lookup(q).Raw) > 0 {
			return
		}
	}
	t.Fatalf("%s never cached", q.Name)
}

// checkShape asserts the reply fits the request: question spelled as sent,
// OPT only for EDNS clients, and nothing borrowed from the upstream's OPT.
func checkShape(t *testing.T, label string, req, resp *dns.Msg, edns bool) {
	t.Helper()
	if resp == nil {
		t.Errorf("%s: no reply", label)
		return
	}
	if got, want := resp.Question[0].Header().Name, req.Question[0].Header().Name; got != want {
		t.Errorf("%s: question %q, want %q", label, got, want)
	}
	if hasOPT := resp.UDPSize > 0; hasOPT != edns {
		t.Errorf("%s: OPT present=%v, want %v", label, hasOPT, edns)
	}
	for _, rr := range resp.Pseudo {
		if _, ok := rr.(*dns.PADDING); ok {
			t.Errorf("%s: padded reply on plain UDP", label)
		}
	}
	if resp.RecursionDesired != req.RecursionDesired {
		t.Errorf("%s: RD=%v not copied", label, resp.RecursionDesired)
	}
}

func TestReplyMatchesRequestColdAndCached(t *testing.T) {
	h, _ := conformHandler(t)
	for _, name := range []string{"Good.ExAmple.", "NX.ExAmple."} {
		for _, edns := range []bool{false, true} {
			// A distinct name per EDNS flavour so each gets a cold lookup.
			n := name
			if edns {
				n = "e" + name
				if strings.HasPrefix(name, "NX") {
					n = "NXe.ExAmple."
				}
			}
			cold := conformQuery(t, n, dns.TypeA, edns, nil)
			checkShape(t, n+" cold", cold, ask(h, cold), edns)
			waitForCache(t, h, cold)
			// Ask again with different capitals, from both kinds of client.
			for _, again := range []bool{false, true} {
				for _, spelled := range []string{strings.ToLower(n), strings.ToUpper(n)} {
					req := conformQuery(t, spelled, dns.TypeA, again, nil)
					raw := askRaw(t, h, req)
					checkShape(t, spelled+" raw", req, raw, again)
					req = conformQuery(t, spelled, dns.TypeA, again, nil)
					checkShape(t, spelled+" cached", req, ask(h, req), again)
				}
			}
		}
	}
}

func TestNonQueriesAreNotResolved(t *testing.T) {
	h, hits := conformHandler(t)
	prime := conformQuery(t, "primed.example.", dns.TypeA, false, nil)
	ask(h, prime)
	waitForCache(t, h, prime)
	before := hits.Load()

	response := conformQuery(t, "primed.example.", dns.TypeA, false, func(m *dns.Msg) { m.Response = true })
	if got := ask(h, response); got != nil {
		t.Errorf("a response packet was answered: %v", got)
	}
	for _, name := range []string{"primed.example.", "uncached.example."} {
		notify := conformQuery(t, name, dns.TypeA, false, func(m *dns.Msg) { m.Opcode = dns.OpcodeNotify })
		if got := ask(h, notify); got == nil || got.Rcode != dns.RcodeNotImplemented {
			t.Errorf("NOTIFY %s: got %v, want NOTIMP", name, got)
		}
	}
	// The library will not pack two questions, so build the datagram by hand.
	data := dnswire.Bytes(conformQuery(t, "primed.example.", dns.TypeA, false, nil))
	data = append(append([]byte(nil), data...), data[12:]...)
	data[5] = 2
	two := dnswire.NewMsg(data)
	if err := two.Unpack(); err != nil {
		t.Fatalf("unpack two questions: %v", err)
	}
	if got := ask(h, two); got == nil || got.Rcode != dns.RcodeFormatError {
		t.Errorf("two questions: got %v, want FORMERR", got)
	}
	if hits.Load() != before {
		t.Errorf("upstream was queried for a non-query")
	}
}

func TestSpecialUseNamesStayLocal(t *testing.T) {
	h, hits := conformHandler(t)
	a := ask(h, conformQuery(t, "LocalHost.", dns.TypeA, false, nil))
	if a == nil || len(a.Answer) != 1 || a.Answer[0].(*dns.A).Addr.String() != "127.0.0.1" {
		t.Errorf("localhost A: %v", a)
	}
	aaaa := ask(h, conformQuery(t, "api.localhost.", dns.TypeAAAA, false, nil))
	if aaaa == nil || len(aaaa.Answer) != 1 || aaaa.Answer[0].(*dns.AAAA).Addr.String() != "::1" {
		t.Errorf("api.localhost AAAA: %v", aaaa)
	}
	mx := ask(h, conformQuery(t, "localhost.", dns.TypeMX, false, nil))
	if mx == nil || mx.Rcode != dns.RcodeSuccess || len(mx.Answer) != 0 || len(mx.Ns) != 1 {
		t.Errorf("localhost MX should be NODATA with SOA: %v", mx)
	}
	onion := ask(h, conformQuery(t, "abc.onion.", dns.TypeA, false, nil))
	if onion == nil || onion.Rcode != dns.RcodeNameError || len(onion.Ns) != 1 {
		t.Errorf("onion: %v", onion)
	}
	invalid := ask(h, conformQuery(t, "x.invalid.", dns.TypeA, false, nil))
	if invalid == nil || invalid.Rcode != dns.RcodeNameError {
		t.Errorf("invalid: %v", invalid)
	}
	if err := h.resolveAndCache(t.Context(), questionOf(conformQuery(t, "abc.onion.", dns.TypeA, false, nil).Question[0])); err != nil {
		t.Errorf("refresh: %v", err)
	}
	if hits.Load() != 0 {
		t.Errorf("special-use names reached the upstream %d times", hits.Load())
	}
}

// RFC 6891 §6.1.1: more than one OPT record is a format error.
func TestFormErrForDuplicateOPT(t *testing.T) {
	q := dnswire.Bytes(conformQuery(t, "example.com.", dns.TypeA, true, nil))
	opt := []byte{0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0}
	pkt := append(append([]byte(nil), q...), opt...)
	binary.BigEndian.PutUint16(pkt[10:12], 2)
	err := dnswire.NewMsg(pkt).Unpack()
	if err == nil {
		t.Fatal("duplicate OPT unpacked cleanly")
	}
	got := formErrReply(pkt, err)
	if len(got) != 12 || got[0] != pkt[0] || got[1] != pkt[1] || got[2]&0x80 == 0 || got[3]&0x0f != 1 {
		t.Fatalf("reply = %x", got)
	}
	// TCP and DoT hand the handler a message parsed only up to the question.
	h, hits := conformHandler(t)
	stream := dnswire.NewMsg(pkt)
	stream.Options = dns.MsgOptionUnpackQuestion
	if err := stream.Unpack(); err != nil {
		t.Fatalf("question unpack: %v", err)
	}
	stream.Options = dns.MsgOptionUnpack
	reply := ask(h, stream)
	if reply == nil || reply.Rcode != dns.RcodeFormatError || reply.ID != stream.ID || hits.Load() != 0 {
		t.Fatalf("stream duplicate OPT: %v", reply)
	}
	pkt[2] |= 0x80 // a response must never be answered
	if formErrReply(pkt, err) != nil {
		t.Fatal("replied to a response")
	}
}
