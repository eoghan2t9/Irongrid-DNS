package dnssec

import (
	"context"
	"slices"
	"strings"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"github.com/eoghan2t9/Irongrid-DNS/internal/upstream"
)

// validateDenial checks whether resp's Authority section (NSEC or NSEC3
// records) cryptographically proves the negative result it's returning:
// NXDOMAIN or NODATA (RFC 2308). A signed zone's negative answer that doesn't
// cleanly fit RFC 4035 §5.4 or RFC 5155 §8 is Bogus.
func (v *Validator) validateDenial(ctx context.Context, up *upstream.Upstream, resp *dns.Msg) (Status, error) {
	if len(resp.Question) == 0 {
		return Unsigned, nil
	}
	q := resp.Question[0]
	qname := canonicalName(q.Header().Name)
	qtype := dns.RRToType(q)

	var nsecs []*dns.NSEC
	var nsec3s []*dns.NSEC3
	var records []dns.RR
	sigs := make(map[rrsetKey][]*dns.RRSIG)
	for _, rr := range resp.Ns {
		switch t := rr.(type) {
		case *dns.NSEC:
			nsecs = append(nsecs, t)
			records = append(records, t)
		case *dns.NSEC3:
			nsec3s = append(nsec3s, t)
			records = append(records, t)
		case *dns.RRSIG:
			k := rrsetKey{canonicalName(t.Header().Name), t.TypeCovered}
			sigs[k] = append(sigs[k], t)
		}
	}
	if len(records) == 0 {
		// No proof at all: fine for an unsigned zone, Bogus for a signed one.
		return v.unverifiedStatus(ctx, up, qname, qtype)
	}

	// Every NSEC/NSEC3 record must itself carry a verified signature before
	// its content is trusted. Each is its own single-RR RRset.
	for _, rr := range records {
		owner := canonicalName(rr.Header().Name)
		ok, err := v.verifyRRset(ctx, up, owner, []dns.RR{rr}, sigs[rrsetKey{owner, dns.RRToType(rr)}])
		if err != nil {
			return Unsigned, err
		}
		if !ok {
			return v.unverifiedStatus(ctx, up, qname, qtype)
		}
	}

	if len(nsec3s) > 0 {
		if proveNSEC3(resp.Rcode, qname, qtype, nsec3s) {
			return Secure, nil
		}
		// An opt-out span says nothing about unsigned delegations in it.
		if optOutCovers(nsec3s, qname) {
			return Insecure, nil
		}
	} else if proveNSEC(resp.Rcode, qname, qtype, nsecs) {
		return Secure, nil
	}
	return v.unverifiedStatus(ctx, up, qname, qtype)
}

// optOutCovers reports whether an opt-out NSEC3 covers name or one of its
// ancestors (RFC 5155 §6).
func optOutCovers(nsec3s []*dns.NSEC3, name string) bool {
	labels := splitLabels(name)
	for i := range labels {
		candidate := dnsutil.Fqdn(strings.Join(labels[i:], "."))
		for _, n := range nsec3s {
			if n.Flags&1 != 0 && nsec3Cover(n, candidate) {
				return true
			}
		}
	}
	return false
}

type dsProof uint8

const (
	unprovenDS         dsProof = iota // nothing shows the DS is really absent
	unsignedDelegation                // name is delegated without a DS
	notDelegation                     // name isn't a zone cut at all
)

// proveNoDS checks the authority section of an empty DS answer against the
// parent zone's keys (RFC 4035 §5.2, RFC 5155 §8.6). Without this, stripping
// a DS record would silently downgrade a signed zone.
func (v *Validator) proveNoDS(parent zoneNode, name string, authority []dns.RR) dsProof {
	sigs := make(map[rrsetKey][]*dns.RRSIG)
	for _, rr := range authority {
		if sig, ok := rr.(*dns.RRSIG); ok {
			k := rrsetKey{canonicalName(sig.Header().Name), sig.TypeCovered}
			sigs[k] = append(sigs[k], sig)
		}
	}
	verified := func(rr dns.RR) bool {
		k := rrsetKey{canonicalName(rr.Header().Name), dns.RRToType(rr)}
		return v.verifyWith(parent, sigs[k], []dns.RR{rr})
	}
	// fromBitmap judges a record that names `name` itself.
	fromBitmap := func(types []uint16) dsProof {
		switch {
		case bitmapHasType(types, dns.TypeDS), bitmapHasType(types, dns.TypeSOA):
			return unprovenDS // a DS exists, or this is the child's own record
		case bitmapHasType(types, dns.TypeNS):
			return unsignedDelegation
		}
		return notDelegation
	}

	var nsec3s []*dns.NSEC3
	for _, rr := range authority {
		switch n := rr.(type) {
		case *dns.NSEC:
			if !verified(n) {
				continue
			}
			owner := canonicalName(n.Header().Name)
			if owner == name {
				return fromBitmap(n.TypeBitMap)
			}
			if nsecCovers(owner, canonicalName(n.NextDomain), name) {
				return notDelegation // nonexistent or an empty non-terminal
			}
		case *dns.NSEC3:
			if verified(n) {
				nsec3s = append(nsec3s, n)
			}
		}
	}
	for _, n := range nsec3s {
		if nsec3Match(n, name) {
			return fromBitmap(n.TypeBitMap)
		}
	}
	for _, n := range nsec3s {
		if nsec3Cover(n, name) {
			if n.Flags&1 != 0 {
				return unsignedDelegation
			}
			return notDelegation
		}
	}
	return unprovenDS
}

// bitmapHasType reports whether t is present in an NSEC/NSEC3 type bitmap
// (miekg/dns decodes the wire bitmap into a plain list of present types).
func bitmapHasType(bitmap []uint16, t uint16) bool {
	return slices.Contains(bitmap, t)
}

// proveNSEC applies RFC 4035 §5.4's NSEC denial-of-existence proof.
func proveNSEC(rcode uint16, qname string, qtype uint16, nsecs []*dns.NSEC) bool {
	if rcode == dns.RcodeSuccess {
		// NODATA: an NSEC record owned exactly by qname, with qtype's (and
		// CNAME's — a CNAME would mean this is actually a redirect, not a
		// true NODATA) bit absent from its type bitmap, proves the name
		// exists but this type doesn't.
		for _, n := range nsecs {
			if strings.EqualFold(strings.ToLower(dnsutil.Fqdn(n.Header().Name)), qname) {
				return !bitmapHasType(n.TypeBitMap, qtype) && !bitmapHasType(n.TypeBitMap, dns.TypeCNAME)
			}
		}
		return false
	}
	if rcode != dns.RcodeNameError {
		return false
	}

	// NXDOMAIN needs two things proven: (1) no exact match for qname, and
	// (2) no wildcard could have synthesized an answer either.
	if !nsecCoversAny(nsecs, qname) {
		return false
	}
	// Compact denial of existence: a single NSEC record whose owner is
	// exactly qname (the same synthesis nsecCoversAny's doc comment
	// describes) already proves the whole NXDOMAIN case by itself — an
	// online-signing resolver generating this minimally-covering record
	// would have returned the wildcard's real data instead had a wildcard
	// applied, so no separate wildcard-non-existence proof is expected.
	if nsecOwnerExists(nsecs, qname) {
		return true
	}
	// Closest encloser: walk qname's ancestors from most to least specific
	// until one is proven to exist (some NSEC's owner name matches it
	// exactly) — that's the closest encloser, since it's the longest
	// ancestor known to be present. Then a wildcard beneath it must be
	// covered (proven absent) too.
	labels := splitLabels(qname)
	for i := 1; i < len(labels); i++ {
		ancestor := dnsutil.Fqdn(strings.Join(labels[i:], "."))
		if !nsecOwnerExists(nsecs, ancestor) {
			continue
		}
		return nsecCoversAny(nsecs, "*."+ancestor)
	}
	return false
}

// nsecCoversAny reports whether any NSEC in nsecs covers name (RFC 4035
// §5.4: name falls strictly between the NSEC's owner and its Next Domain
// Name in canonical DNS order, wrapping at the end of the zone) — with one
// deliberate relaxation: the owner side is inclusive (owner <= name), not
// strictly less. This is required to recognize "compact denial of
// existence" / minimally-covering NSEC synthesis (deployed by Cloudflare
// and others, verified against a live cloudflare.com NXDOMAIN response):
// the synthesized NSEC's owner name is set to the queried name itself, with
// Next Domain Name one label longer, proving nothing between qname
// (inclusive) and just-past-qname exists. A classic, non-synthesized NSEC
// chain never has owner == a genuinely nonexistent name in the first place
// (an NSEC's owner always names something that really exists), so this
// relaxation never weakens the classic case — it only additionally accepts
// the synthesized one.
func nsecCoversAny(nsecs []*dns.NSEC, name string) bool {
	for _, n := range nsecs {
		owner := strings.ToLower(dnsutil.Fqdn(n.Header().Name))
		next := strings.ToLower(dnsutil.Fqdn(n.NextDomain))
		if nsecCovers(owner, next, name) {
			return true
		}
	}
	return false
}

func nsecCovers(owner, next, name string) bool {
	if !canonicalLess(owner, next) {
		// Wrap-around: this NSEC is the last in the chain, covering
		// owner..end-of-zone plus start-of-zone..next.
		return !canonicalLess(name, owner) || canonicalLess(name, next)
	}
	return !canonicalLess(name, owner) && canonicalLess(name, next)
}

// nsecOwnerExists reports whether some NSEC's owner name exactly equals
// name — used for the closest-encloser step, where the apex's own NSEC
// (which always exists in any signed zone) guarantees the walk terminates.
func nsecOwnerExists(nsecs []*dns.NSEC, name string) bool {
	for _, n := range nsecs {
		if strings.EqualFold(strings.ToLower(dnsutil.Fqdn(n.Header().Name)), name) {
			return true
		}
	}
	return false
}

// canonicalLess reports whether a sorts strictly before b in RFC 4034 §6.1
// canonical DNS name order: compared label-by-label from the rightmost
// (most significant) label inward, each label byte-compared after
// ASCII-lowercasing; a name that's a strict prefix of another (from the
// right) sorts first. Scoped to ASCII labels — real-world domain names are
// effectively always ASCII/punycode, and this package never needs to order
// arbitrary binary label content.
func canonicalLess(a, b string) bool {
	la := splitLabels(dnsutil.Fqdn(a))
	lb := splitLabels(dnsutil.Fqdn(b))
	for i, j := len(la)-1, len(lb)-1; i >= 0 && j >= 0; i, j = i-1, j-1 {
		c := strings.Compare(strings.ToLower(la[i]), strings.ToLower(lb[j]))
		if c != 0 {
			return c < 0
		}
	}
	return len(la) < len(lb)
}

// proveNSEC3 applies RFC 5155 §8's NSEC3 denial-of-existence proof, using
// miekg/dns's own NSEC3.Cover/Match — which hash the candidate name with
// the record's own algorithm/iterations/salt internally — rather than
// reimplementing RFC 5155's iterated salted hashing by hand. Verified
// against live NXDOMAIN responses from verisign.com and iana.org.
//
// Opt-out (NSEC3 Flags bit 0) isn't special-cased: it means the covering
// record doesn't prove there's no *unsigned delegation* hiding in its
// range, a claim this function never makes for a plain name's own
// existence — Cover/Match's interval math is unaffected by the flag.
func proveNSEC3(rcode uint16, qname string, qtype uint16, nsec3s []*dns.NSEC3) bool {
	if rcode == dns.RcodeSuccess {
		for _, n := range nsec3s {
			if nsec3Match(n, qname) {
				return !bitmapHasType(n.TypeBitMap, qtype) && !bitmapHasType(n.TypeBitMap, dns.TypeCNAME)
			}
		}
		return false
	}
	if rcode != dns.RcodeNameError {
		return false
	}

	if !nsec3CoversAny(nsec3s, qname) {
		return false
	}
	labels := splitLabels(qname)
	for i := 1; i < len(labels); i++ {
		ancestor := dnsutil.Fqdn(strings.Join(labels[i:], "."))
		matched := false
		for _, n := range nsec3s {
			if nsec3Match(n, ancestor) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		return nsec3CoversAny(nsec3s, "*."+ancestor)
	}
	return false
}

func nsec3CoversAny(nsec3s []*dns.NSEC3, name string) bool {
	for _, n := range nsec3s {
		if nsec3Cover(n, name) {
			return true
		}
	}
	return false
}

func nsec3HashForZone(n *dns.NSEC3, name string) (owner, next, h string, ok bool) {
	if n.Hash != 1 {
		return "", "", "", false
	}
	owner, zone, hasDot := strings.Cut(strings.ToLower(dnsutil.Fqdn(n.Header().Name)), ".")
	if !hasDot || owner == "" {
		return "", "", "", false
	}
	q := strings.ToLower(dnsutil.Fqdn(name))
	if q != zone && !strings.HasSuffix(q, "."+zone) {
		return "", "", "", false
	}
	h = strings.ToLower(dnsutil.NSEC3Name(q, n.Salt, n.Iterations))
	if h == "" {
		return "", "", "", false
	}
	return owner, strings.ToLower(n.NextDomain), h, true
}

func nsec3Match(n *dns.NSEC3, name string) bool {
	owner, _, h, ok := nsec3HashForZone(n, name)
	return ok && h == owner
}

func nsec3Cover(n *dns.NSEC3, name string) bool {
	owner, next, h, ok := nsec3HashForZone(n, name)
	if !ok {
		return false
	}
	if owner < next {
		return owner < h && h < next
	}
	return h > owner || h < next
}

func splitLabels(s string) []string {
	if s == "." {
		return nil
	}
	return dnsutil.Split(s)
}
