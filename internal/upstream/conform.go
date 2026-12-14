package upstream

// Protocol conformance for queries sent to upstream resolvers.

import (
	"strings"

	"codeberg.org/miekg/dns"

	"github.com/eoghan2t9/Irongrid-DNS/internal/dnswire"
)

// queryPadBlock is the block size RFC 8467 §4.1 recommends for queries.
const queryPadBlock = 128

// padded returns a copy of m carrying a PADDING option that brings it to a
// multiple of queryPadBlock, for encrypted transports. A message without
// EDNS cannot carry one and is returned unchanged. m is never modified: race
// mode hands the same message to several upstreams.
func padded(m *dns.Msg) (*dns.Msg, error) {
	if m.UDPSize == 0 {
		return m, nil
	}
	c := m.Copy()
	c.Pseudo = append([]dns.RR(nil), c.Pseudo...)
	c.Data = nil
	if err := c.Pack(); err != nil {
		return nil, err
	}
	// 4 bytes of option framing, then the padding itself.
	need := (queryPadBlock - (len(dnswire.Bytes(c))+4)%queryPadBlock) % queryPadBlock
	c.Pseudo = append(c.Pseudo, &dns.PADDING{Padding: strings.Repeat("00", need)})
	c.Data = nil
	return c, nil
}

// encryptedQuery is the wire form of m for DoH and DoQ: padded, with message
// ID zero (RFC 8484 §4.1, RFC 9250 §4.2.1).
func encryptedQuery(m *dns.Msg) ([]byte, error) {
	p, err := padded(m)
	if err != nil {
		return nil, err
	}
	c := p.Copy()
	c.Data = nil
	if err := c.Pack(); err != nil {
		return nil, err
	}
	b := dnswire.Bytes(c)
	b[0], b[1] = 0, 0
	return b, nil
}

// sameQuestion reports whether reply r answers the question in q (RFC 5452
// §9.1). Error replies may omit the question section.
func sameQuestion(q, r *dns.Msg) bool {
	if len(r.Question) == 0 {
		return r.Rcode != dns.RcodeSuccess && r.Rcode != dns.RcodeNameError
	}
	if len(q.Question) != 1 || len(r.Question) != 1 {
		return false
	}
	a, b := q.Question[0], r.Question[0]
	return dns.RRToType(a) == dns.RRToType(b) && a.Header().Class == b.Header().Class &&
		strings.EqualFold(a.Header().Name, b.Header().Name)
}
