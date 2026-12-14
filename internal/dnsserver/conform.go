package dnsserver

// Protocol conformance: shaping replies to the request that asked for them,
// and the names and packets this resolver must answer itself.

import (
	"net/netip"
	"strings"

	"codeberg.org/miekg/dns"

	"github.com/eoghan2t9/Irongrid-DNS/internal/dnsname"
)

// fitReply returns m shaped for the request r without modifying m, which the
// caller may be about to cache. The question is echoed as the client spelled
// it (0x20 clients compare it byte for byte), RD and CD are the client's, and
// the OPT record exists only if the client sent one (RFC 6891 §7). Only
// Extended DNS Errors survive from an upstream's OPT: padding, NSID, client
// subnet and the like belong to that hop alone.
func fitReply(m, r *dns.Msg) *dns.Msg {
	if r == nil || len(r.Question) != 1 {
		return m
	}
	// Built field by field: dns.Msg must not be copied by value.
	c := &dns.Msg{MsgHeader: m.MsgHeader, Question: r.Question, Answer: m.Answer, Ns: m.Ns, Extra: m.Extra}
	c.RecursionDesired = r.RecursionDesired
	c.CheckingDisabled = r.CheckingDisabled
	c.CompactAnswers, c.Delegation, c.Flags = false, false, 0
	if r.UDPSize == 0 {
		c.UDPSize, c.Security = 0, false
		return c
	}
	c.UDPSize, c.Security = ednsUDPSize, r.Security
	for _, rr := range m.Pseudo {
		if ede, ok := rr.(*dns.EDE); ok {
			c.Pseudo = append(c.Pseudo, ede)
		}
	}
	return c
}

// responsePadBlock is the block size RFC 8467 §4.1 recommends for replies.
const responsePadBlock = 468

// shouldPad reports whether the reply to r is padded. Only EDNS clients on
// encrypted transports can be (RFC 7830). It is mandatory when the query was
// padded, and on DoQ (RFC 9250 §5.4); otherwise the setting decides.
func (h *Handler) shouldPad(r *dns.Msg, proto string) bool {
	if r == nil || r.UDPSize == 0 {
		return false
	}
	switch proto {
	case "doq":
		return true
	case "dot", "doh", "doh3":
	default:
		return false
	}
	for _, rr := range r.Pseudo {
		if _, ok := rr.(*dns.PADDING); ok {
			return true
		}
	}
	return h.Padding.Load()
}

// optRecordLen is the size of an OPT record with no options.
const optRecordLen = 11

// appendOPT adds an empty OPT record to a packed message that has none,
// advertising ednsUDPSize and echoing the client's DO bit.
func appendOPT(msg []byte, do bool) []byte {
	var flags byte
	if do {
		flags = 0x80
	}
	// root name, TYPE 41, payload size, ext-rcode, version, flags, RDLENGTH.
	msg = append(msg, 0, 0, 41, byte(ednsUDPSize>>8), byte(ednsUDPSize&0xff), 0, 0, flags, 0, 0, 0)
	ar := uint16(msg[10])<<8 | uint16(msg[11])
	ar++
	msg[10], msg[11] = byte(ar>>8), byte(ar)
	return msg
}

// wireNameLen returns the length of the uncompressed name starting at off,
// or 0 if there is none.
func wireNameLen(msg []byte, off int) int {
	for i := off; i < len(msg); {
		n := int(msg[i])
		if n == 0 {
			return i + 1 - off
		}
		if n > 63 {
			return 0
		}
		i += n + 1
	}
	return 0
}

// nameToWireCase rewrites the capitals of a packed question name to match
// name. It reports false when it cannot (escaped names, or a mismatch), in
// which case the caller must take the decoding path.
func nameToWireCase(wire []byte, name string) bool {
	if strings.IndexByte(name, '\\') >= 0 {
		return false
	}
	for i, j := 0, 0; i < len(wire); {
		n := int(wire[i])
		i++
		if n == 0 {
			return true
		}
		if i+n > len(wire) || j+n > len(name) || !strings.EqualFold(string(wire[i:i+n]), name[j:j+n]) {
			return false
		}
		copy(wire[i:i+n], name[j:j+n])
		i += n
		j += n + 1
	}
	return false
}

// specialUse reports whether qname (canonical: lower case, no trailing dot)
// is a name this resolver must answer itself and never forward: localhost
// and .invalid (RFC 6761 §6.3, §6.4) and .onion (RFC 7686 §2).
func specialUse(qname string) bool {
	return isUnder(qname, "localhost") || isUnder(qname, "onion") || isUnder(qname, "invalid") ||
		isUnder(qname, "resolver.arpa")
}

// acceptAll lets every parsed message reach the handler on TCP and DoT, which
// then applies the same rules as UDP. The library's default would swallow a
// two-question query without answering.
func acceptAll(*dns.Msg) dns.MsgAcceptAction { return dns.MsgAccept }

func isUnder(qname, zone string) bool {
	return qname == zone || (strings.HasSuffix(qname, zone) && qname[len(qname)-len(zone)-1] == '.')
}

// specialUseReply answers a specialUse name: loopback addresses for
// localhost, NXDOMAIN for .onion and .invalid.
func specialUseReply(r *dns.Msg, q dnsname.Question, qname string) *dns.Msg {
	m := newReply(r)
	m.Authoritative = true
	zone := "onion."
	if isUnder(qname, "resolver.arpa") {
		zone = "resolver.arpa." // NODATA (RFC 9462 §6.4)
	} else if isUnder(qname, "localhost") {
		zone = "localhost."
		hdr := dns.Header{Name: q.Name, Class: dns.ClassINET, TTL: specialUseTTL}
		switch q.Qtype {
		case dns.TypeA:
			m.Answer = append(m.Answer, &dns.A{Hdr: hdr, Addr: netip.AddrFrom4([4]byte{127, 0, 0, 1})})
			return m
		case dns.TypeAAAA:
			m.Answer = append(m.Answer, &dns.AAAA{Hdr: hdr, Addr: netip.IPv6Loopback()})
			return m
		}
	} else {
		if isUnder(qname, "invalid") {
			zone = "invalid."
		}
		m.Rcode = dns.RcodeNameError
	}
	// A negative answer carries a SOA so clients can cache it (RFC 2308).
	if soa, err := dns.New(zone + " 300 IN SOA localhost. nobody.invalid. 1 3600 900 604800 300"); err == nil {
		m.Ns = append(m.Ns, soa)
	}
	return m
}

const specialUseTTL = 300

// formErrReply returns the header-only FORMERR owed to a query that could not
// be parsed because it carries more than one OPT record (RFC 6891 §6.1.1),
// or nil for anything else. Other unparseable datagrams stay unanswered. The
// reply is shorter than the query, so it offers no amplification.
func formErrReply(pkt []byte, err error) []byte {
	if len(pkt) < 12 || pkt[2]&0x80 != 0 || err == nil || !strings.Contains(err.Error(), "multiple OPT") {
		return nil
	}
	out := make([]byte, 12)
	copy(out, pkt[:2])
	out[2] = 0x80 | pkt[2]&0x79 // QR, the query's opcode and RD
	out[3] = byte(dns.RcodeFormatError)
	return out
}
