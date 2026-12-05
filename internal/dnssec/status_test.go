package dnssec

import (
	"context"
	"crypto"
	"encoding/base64"
	"net"
	"net/netip"
	"testing"

	"codeberg.org/miekg/dns"
	"github.com/eoghan2t9/Irongrid-DNS/internal/dnsname"
	"github.com/eoghan2t9/Irongrid-DNS/internal/upstream"
)

func generateAlgKey(t *testing.T, zone string, alg uint8) zoneKey {
	t.Helper()
	k := &dns.DNSKEY{
		Hdr:       dns.Header{Name: zone, Class: dns.ClassINET, TTL: 3600},
		Flags:     257,
		Protocol:  3,
		Algorithm: alg,
	}
	priv, err := k.Generate(256)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return zoneKey{zone: zone, dnsk: k, priv: priv.(crypto.Signer)}
}

func aRecord(name, ip string) *dns.A {
	return &dns.A{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr(ip)}
}

type section struct{ answer, ns []dns.RR }

// tableUpstream serves fixed sections keyed by "name TYPE"; anything else
// gets an empty NOERROR. Replies over 1232 bytes are truncated on UDP and
// served in full over TCP, as a real server would.
func tableUpstream(t *testing.T, table map[string]section) *upstream.Upstream {
	t.Helper()
	handler := dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) {
		q := r.Question[0]
		m := new(dns.Msg)
		dnsname.SetReply(m, r)
		s := table[q.Header().Name+" "+dns.TypeToString[dns.RRToType(q)]]
		m.Answer, m.Ns = s.answer, s.ns
		if _, udp := w.RemoteAddr().(*net.UDPAddr); udp && m.Len() > 1232 {
			m.Answer, m.Ns, m.Truncated = nil, nil, true
		}
		m.Data = nil
		_, _ = m.WriteTo(w)
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	for _, srv := range []*dns.Server{{PacketConn: pc, Handler: handler}, {Listener: ln, Handler: handler}} {
		started := make(chan struct{})
		srv.NotifyStartedFunc = func(context.Context) { close(started) }
		go func() { _ = srv.ListenAndServe() }()
		<-started
		t.Cleanup(func() { srv.Shutdown(context.Background()) })
	}
	return &upstream.Upstream{Transport: upstream.UDP, Addr: pc.LocalAddr().String()}
}

type world struct {
	root  zoneKey
	table map[string]section
}

func newWorld(t *testing.T) world {
	w := world{root: generateAlgKey(t, ".", dns.ECDSAP256SHA256), table: map[string]section{}}
	w.publishKeys(t, w.root)
	return w
}

func (w world) publishKeys(t *testing.T, keys ...zoneKey) {
	var set []dns.RR
	for _, k := range keys {
		set = append(set, k.dnsk)
	}
	answer := append([]dns.RR{}, set...)
	for _, k := range keys {
		answer = append(answer, sign(t, k, set))
	}
	w.table[keys[0].zone+" DNSKEY"] = section{answer: answer}
}

// delegate publishes child's DNSKEYs and the root-signed DS set for them.
func (w world) delegate(t *testing.T, keys ...zoneKey) {
	w.publishKeys(t, keys...)
	var set []dns.RR
	for _, k := range keys {
		ds := k.dnsk.ToDS(dns.SHA256)
		ds.Hdr = dns.Header{Name: k.zone, Class: dns.ClassINET, TTL: 3600}
		set = append(set, ds)
	}
	w.table[keys[0].zone+" DS"] = section{answer: append(set, sign(t, w.root, set))}
}

func (w world) validator() *Validator {
	ds := w.root.dnsk.ToDS(dns.SHA256)
	return NewValidator(testAnchorManager(TrustAnchor{Zone: ".", KeyTag: ds.KeyTag, Algorithm: ds.Algorithm, DigestType: ds.DigestType, Digest: ds.Digest}))
}

func expectStatus(t *testing.T, v *Validator, up *upstream.Upstream, want Status, answer ...dns.RR) {
	t.Helper()
	resp := new(dns.Msg)
	resp.Answer = answer
	got, err := v.Validate(context.Background(), up, resp)
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if got != want {
		t.Fatalf("status = %v, want %v", got, want)
	}
}

func TestUnsupportedAlgorithmIsInsecure(t *testing.T) {
	w := newWorld(t)
	leaf := generateAlgKey(t, "pq.", dns.MLDSA44)
	w.delegate(t, leaf)
	up := tableUpstream(t, w.table)
	a := aRecord("pq.", "192.0.2.1")
	expectStatus(t, w.validator(), up, Insecure, a, sign(t, leaf, []dns.RR{a}))
}

func TestExperimentalMLDSAVerifiesOverTCPFallback(t *testing.T) {
	w := newWorld(t)
	leaf := generateAlgKey(t, "pq.", dns.MLDSA44)
	w.delegate(t, leaf)
	up := tableUpstream(t, w.table)
	v := w.validator()
	a := aRecord("pq.", "192.0.2.1")
	sig := sign(t, leaf, []dns.RR{a})

	expectStatus(t, v, up, Insecure, a, sig)
	v.SetExperimentalMLDSA(true) // must not reuse the cached Insecure verdict
	expectStatus(t, v, up, Secure, a, sig)
	expectStatus(t, v, up, Bogus, aRecord("pq.", "198.51.100.1"), sig)
}

func TestDualSignedZoneNeedsOnlyOneSupportedSignature(t *testing.T) {
	w := newWorld(t)
	classic := generateAlgKey(t, "dual.", dns.ECDSAP256SHA256)
	pq := generateAlgKey(t, "dual.", dns.MLDSA44)
	w.delegate(t, classic, pq)
	up := tableUpstream(t, w.table)
	a := aRecord("dual.", "192.0.2.1")
	expectStatus(t, w.validator(), up, Secure, a, sign(t, pq, []dns.RR{a}), sign(t, classic, []dns.RR{a}))
}

func TestMissingDSNeedsProof(t *testing.T) {
	w := newWorld(t)
	leaf := generateAlgKey(t, "island.", dns.ECDSAP256SHA256)
	w.publishKeys(t, leaf)
	a := aRecord("island.", "192.0.2.1")
	sig := sign(t, leaf, []dns.RR{a})

	t.Run("no proof", func(t *testing.T) {
		expectStatus(t, w.validator(), tableUpstream(t, w.table), Bogus, a, sig)
	})
	t.Run("proven unsigned delegation", func(t *testing.T) {
		n, nsig := nsecRR(t, w.root, "island.", "z.", dns.TypeNS, dns.TypeRRSIG, dns.TypeNSEC)
		w.table["island. DS"] = section{ns: []dns.RR{n, nsig}}
		up := tableUpstream(t, w.table)
		expectStatus(t, w.validator(), up, Insecure, a, sig)
		// Unsigned data below that delegation is fine too.
		b := aRecord("www.island.", "192.0.2.2")
		expectStatus(t, w.validator(), up, Insecure, a, sig, b)
	})
}

func TestSignedAliasToUnsignedTarget(t *testing.T) {
	w := newWorld(t)
	signed := generateAlgKey(t, "signed.", dns.ECDSAP256SHA256)
	w.delegate(t, signed)
	n, nsig := nsecRR(t, w.root, "cdn.", "z.", dns.TypeNS, dns.TypeRRSIG, dns.TypeNSEC)
	w.table["cdn. DS"] = section{ns: []dns.RR{n, nsig}}
	up := tableUpstream(t, w.table)

	alias := &dns.CNAME{Hdr: dns.Header{Name: "signed.", Class: dns.ClassINET, TTL: 300}}
	alias.Target = "cdn."
	sig := sign(t, signed, []dns.RR{alias})
	expectStatus(t, w.validator(), up, Insecure, alias, sig, aRecord("cdn.", "192.0.2.3"))
	// An unsigned record inside a signed zone is still rejected.
	expectStatus(t, w.validator(), up, Bogus, alias, sig, aRecord("signed.", "192.0.2.4"))
}

func TestLoadableKeyRejectsOversizedRSAExponent(t *testing.T) {
	key := func(wire ...byte) *dns.DNSKEY {
		k := &dns.DNSKEY{Algorithm: dns.RSASHA256}
		k.PublicKey = base64.StdEncoding.EncodeToString(wire)
		return k
	}
	if !loadableKey(key(3, 1, 0, 1, 0xff)) {
		t.Fatal("exponent 65537 must be loadable")
	}
	if loadableKey(key(5, 1, 0, 0, 0, 1, 0xff)) {
		t.Fatal("exponent 2^32+1 must not be loadable")
	}
}

func TestStrippedSignaturesAreBogus(t *testing.T) {
	w := newWorld(t)
	signed := generateAlgKey(t, "signed.", dns.ECDSAP256SHA256)
	w.delegate(t, signed)
	n, nsig := nsecRR(t, w.root, "plain.", "z.", dns.TypeNS, dns.TypeRRSIG, dns.TypeNSEC)
	w.table["plain. DS"] = section{ns: []dns.RR{n, nsig}}
	up := tableUpstream(t, w.table)

	expectStatus(t, w.validator(), up, Bogus, aRecord("signed.", "198.51.100.1"))
	expectStatus(t, w.validator(), up, Insecure, aRecord("plain.", "192.0.2.1"))

	for name, want := range map[string]Status{"signed.": Bogus, "plain.": Insecure} {
		for _, rcode := range []uint16{dns.RcodeSuccess, dns.RcodeNameError} {
			resp := new(dns.Msg)
			resp.Rcode = rcode
			resp.Question = []dns.RR{aRecord(name, "0.0.0.0")}
			got, err := w.validator().Validate(context.Background(), up, resp)
			if err != nil || got != want {
				t.Errorf("bare negative for %s rcode %d = %v, %v; want %v", name, rcode, got, err, want)
			}
		}
	}
}
