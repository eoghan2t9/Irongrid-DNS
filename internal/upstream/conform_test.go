package upstream

import (
	"testing"

	"codeberg.org/miekg/dns"
)

// RFC 9250 §4.2.1 and RFC 8484 §4.1: the ID is zero on the wire, and the
// caller's message is left alone. RFC 8467 §4.1: queries are padded to 128.
func TestEncryptedQueryWireForm(t *testing.T) {
	m := dns.NewMsg("example.com.", dns.TypeA)
	m.ID, m.UDPSize = 0x4242, 1232
	wire, err := encryptedQuery(m)
	if err != nil {
		t.Fatal(err)
	}
	if wire[0] != 0 || wire[1] != 0 {
		t.Errorf("wire ID = %x", wire[:2])
	}
	if len(wire)%128 != 0 {
		t.Errorf("wire length %d is not a multiple of 128", len(wire))
	}
	if m.ID != 0x4242 || len(m.Pseudo) != 0 {
		t.Errorf("caller's message changed: id=%x pseudo=%v", m.ID, m.Pseudo)
	}
}

// RFC 5452 §9.1: a reply must answer the question that was asked.
func TestSameQuestion(t *testing.T) {
	ask := dns.NewMsg("Example.COM.", dns.TypeA)
	same := dns.NewMsg("example.com.", dns.TypeA)
	if !sameQuestion(ask, same) {
		t.Error("case difference rejected")
	}
	for _, other := range []*dns.Msg{dns.NewMsg("evil.com.", dns.TypeA), dns.NewMsg("example.com.", dns.TypeAAAA), {}} {
		if sameQuestion(ask, other) {
			t.Errorf("accepted %v", other.Question)
		}
	}
	refused := &dns.Msg{}
	refused.Rcode = dns.RcodeRefused
	if !sameQuestion(ask, refused) {
		t.Error("an error reply without a question must be accepted")
	}
}
