package dnssec

import (
	"context"
	"encoding/base64"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"github.com/eoghan2t9/Irongrid-DNS/internal/upstream"
	"golang.org/x/sync/singleflight"
)

const (
	// minZoneKeyTTL/maxZoneKeyTTL bound how long a validated (or
	// known-insecure) zone's DNSKEY set is cached, regardless of what TTL
	// the zone itself published — a very short TTL would re-validate (and
	// re-query DNSKEY/DS) far too often, a very long one would delay
	// picking up a real key rollover.
	minZoneKeyTTL = 5 * time.Minute
	maxZoneKeyTTL = 24 * time.Hour

	// queryTimeout bounds each extra DNSKEY/DS lookup the chain walk
	// issues; independent of the caller's own query budget.
	queryTimeout = 5 * time.Second

	// maxChainDepth bounds the walk against a pathological name. The walk
	// visits every label of an unsigned owner name, so it has to allow for
	// deep ones (ip6.arpa reverse names run to 34 labels).
	maxChainDepth = 40

	// maxVerifyAttempts bounds the signature/key combinations tried for one
	// RRset, so a response stuffed with colliding key tags can't burn CPU
	// (CVE-2023-50387, "KeyTrap").
	maxVerifyAttempts = 8
)

// Status is the outcome of validating one response (RFC 4035 §4.3).
type Status uint8

const (
	// Unsigned means the response carried nothing to check.
	Unsigned Status = iota
	// Insecure means there is proof that no chain of trust this validator
	// can follow covers the data: an unsigned delegation, or a zone signed
	// only with unsupported algorithms. It is treated like unsigned data.
	Insecure
	// Secure means every RRset verified up to a trust anchor.
	Secure
	// Bogus means the data should have verified and didn't.
	Bogus
)

func (s Status) String() string {
	switch s {
	case Insecure:
		return "insecure"
	case Secure:
		return "secure"
	case Bogus:
		return "bogus"
	default:
		return "unsigned"
	}
}

// zoneNode is what the chain walk knows about one name: the closest
// enclosing zone, that zone's state, and its keys when Secure.
type zoneNode struct {
	zone   string
	keys   []*dns.DNSKEY
	status Status
}

type zoneCacheEntry struct {
	zoneNode
	mldsa   bool // the ML-DSA setting the entry was computed under
	expires time.Time
}

// Validator performs local DNSSEC chain-of-trust validation. It is safe for
// concurrent use and holds its own per-name cache, so one Validator should be
// shared across every query rather than built per request.
type Validator struct {
	anchors *AnchorManager
	mldsa   atomic.Bool

	mu    sync.Mutex
	cache map[string]zoneCacheEntry

	// flight coalesces concurrent walks of the same name: a cold-cache
	// burst would otherwise spawn one DNSKEY/DS chain walk per query.
	flight singleflight.Group
}

// NewValidator creates a Validator backed by anchors for its root of trust.
func NewValidator(anchors *AnchorManager) *Validator {
	return &Validator{anchors: anchors, cache: make(map[string]zoneCacheEntry)}
}

// SetExperimentalMLDSA turns on verification of ML-DSA-44 signatures
// (algorithm 18, draft-westerbaan-dnssec-mldsa). While off, a zone signed
// only with it is Insecure, like any other unsupported algorithm.
func (v *Validator) SetExperimentalMLDSA(enabled bool) { v.mldsa.Store(enabled) }

func (v *Validator) supportedAlgorithm(alg uint8) bool {
	switch alg {
	case dns.RSASHA1, dns.RSASHA1NSEC3SHA1, dns.RSASHA256, dns.RSASHA512,
		dns.ECDSAP256SHA256, dns.ECDSAP384SHA384, dns.ED25519:
		return true
	case dns.MLDSA44:
		return v.mldsa.Load()
	}
	return false
}

func supportedDigest(d uint8) bool {
	return d == dns.SHA1 || d == dns.SHA256 || d == dns.SHA384
}

// isSubdomainOrEqual reports whether child is equal to or a subdomain of parent
// (case-insensitive, FQDN-normalized).
func isSubdomainOrEqual(child, parent string) bool {
	c := canonicalName(child)
	p := canonicalName(parent)
	if p == "." {
		return c != ""
	}
	return c == p || strings.HasSuffix(c, "."+p)
}

func canonicalName(name string) string { return strings.ToLower(dnsutil.Fqdn(name)) }

type rrsetKey struct {
	name  string
	rtype uint16
}

// Validate checks resp, as returned by an upstream that was queried with the
// DO bit set. Missing signatures are judged too: data without them is only
// accepted where the chain of trust proves none are expected, so stripping
// RRSIGs doesn't turn a signed zone into an unsigned one. err means the chain walk could not be completed (a DNSKEY/DS
// query failed), which is "couldn't check" and distinct from Bogus.
//
// One verifying signature per RRset is enough, whatever other signatures
// accompany it (RFC 6840 §5.11), so a zone signed with both a classical and a
// newer algorithm validates through whichever this validator supports.
func (v *Validator) Validate(ctx context.Context, up *upstream.Upstream, resp *dns.Msg) (Status, error) {
	if resp == nil {
		return Unsigned, nil
	}
	byRRset := make(map[rrsetKey][]dns.RR)
	sigs := make(map[rrsetKey][]*dns.RRSIG)
	for _, rr := range resp.Answer {
		name := canonicalName(rr.Header().Name)
		if sig, ok := rr.(*dns.RRSIG); ok {
			k := rrsetKey{name, sig.TypeCovered}
			sigs[k] = append(sigs[k], sig)
			continue
		}
		k := rrsetKey{name, dns.RRToType(rr)}
		byRRset[k] = append(byRRset[k], rr)
	}
	if resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError {
		return Unsigned, nil // an error reply asserts nothing
	}
	if len(resp.Answer) == 0 {
		return v.validateDenial(ctx, up, resp)
	}
	if len(byRRset) == 0 {
		return Unsigned, nil // only RRSIGs, e.g. an RRSIG query
	}

	result := Secure
	for k, rrset := range byRRset {
		ok, err := v.verifyRRset(ctx, up, k.name, rrset, sigs[k])
		if err != nil {
			return Unsigned, err
		}
		if ok || synthesizedFromDNAME(rrset, byRRset) {
			continue
		}
		status, err := v.unverifiedStatus(ctx, up, k.name, k.rtype)
		if err != nil {
			return Unsigned, err
		}
		if status == Bogus {
			return Bogus, nil
		}
		result = Insecure
	}
	return result, nil
}

// verifyRRset reports whether any of sigs verifies rrset under a Secure zone.
func (v *Validator) verifyRRset(ctx context.Context, up *upstream.Upstream, owner string, rrset []dns.RR, sigs []*dns.RRSIG) (bool, error) {
	attempts := 0
	for _, sig := range sigs {
		// RFC 4035 §5.3.1: SignerName must be the zone containing the RRset.
		if !v.supportedAlgorithm(sig.Algorithm) || !isSubdomainOrEqual(owner, sig.SignerName) {
			continue
		}
		n, err := v.node(ctx, up, sig.SignerName, 0)
		if err != nil {
			return false, err
		}
		if n.status != Secure || n.zone != canonicalName(sig.SignerName) {
			continue
		}
		if v.verifySigned(sig, rrset, n.keys, &attempts) {
			return true, nil
		}
	}
	return false, nil
}

// unverifiedStatus decides what an RRset nothing verified means: Insecure
// when its name provably sits outside any chain of trust we can follow,
// Bogus when it sits inside one.
func (v *Validator) unverifiedStatus(ctx context.Context, up *upstream.Upstream, owner string, rtype uint16) (Status, error) {
	if rtype == dns.TypeDS {
		owner = parentZone(owner) // DS is the parent zone's data
	}
	n, err := v.node(ctx, up, owner, 0)
	if err != nil {
		return Unsigned, err
	}
	if n.status == Insecure {
		return Insecure, nil
	}
	return Bogus, nil
}

// synthesizedFromDNAME reports whether rrset is the unsigned CNAME a server
// synthesizes from a DNAME in the same answer (RFC 6672 §5.3.1). The DNAME
// is validated as its own RRset.
func synthesizedFromDNAME(rrset []dns.RR, all map[rrsetKey][]dns.RR) bool {
	if len(rrset) != 1 {
		return false
	}
	c, ok := rrset[0].(*dns.CNAME)
	if !ok {
		return false
	}
	owner := canonicalName(c.Header().Name)
	for k, set := range all {
		if k.rtype != dns.TypeDNAME || k.name == owner || !isSubdomainOrEqual(owner, k.name) {
			continue
		}
		if d, ok := set[0].(*dns.DNAME); ok {
			prefix := strings.TrimSuffix(owner, k.name)
			if canonicalName(c.Target) == prefix+strings.TrimPrefix(canonicalName(d.Target), ".") {
				return true
			}
		}
	}
	return false
}

// node walks the chain of trust from the root down to name, cached at every
// level. Concurrent walks of the same name are coalesced.
func (v *Validator) node(ctx context.Context, up *upstream.Upstream, name string, depth int) (zoneNode, error) {
	name = canonicalName(name)
	if cached, ok := v.cached(name); ok {
		return cached.zoneNode, nil
	}
	res, err, _ := v.flight.Do(name, func() (any, error) {
		if cached, ok := v.cached(name); ok {
			return cached.zoneNode, nil
		}
		mldsa := v.mldsa.Load()
		n, ttl, err := v.fetchNode(ctx, up, name, depth)
		if err != nil {
			return nil, err
		}
		v.store(name, n, mldsa, ttl)
		return n, nil
	})
	if err != nil {
		return zoneNode{}, err
	}
	return res.(zoneNode), nil
}

// lookup issues a chain-walk query. A server failure is an infrastructure
// problem, not evidence about the zone.
func lookup(ctx context.Context, up *upstream.Upstream, name string, qtype uint16) (*dns.Msg, error) {
	m, err := queryZone(ctx, up, name, qtype)
	if err != nil {
		return nil, fmt.Errorf("dnssec: %s query for %s: %w", dnsutil.TypeToString(qtype), name, err)
	}
	if m.Rcode != dns.RcodeSuccess && m.Rcode != dns.RcodeNameError {
		return nil, fmt.Errorf("dnssec: %s query for %s returned %s", dnsutil.TypeToString(qtype), name, dnsutil.RcodeToString(m.Rcode))
	}
	return m, nil
}

func (v *Validator) fetchNode(ctx context.Context, up *upstream.Upstream, name string, depth int) (zoneNode, time.Duration, error) {
	bogus := zoneNode{zone: name, status: Bogus}
	if depth > maxChainDepth {
		return zoneNode{}, 0, fmt.Errorf("dnssec: chain depth exceeded validating %s", name)
	}
	if name == "." {
		msg, err := lookup(ctx, up, name, dns.TypeDNSKEY)
		if err != nil {
			return zoneNode{}, 0, err
		}
		keys, rrset, sigs := splitAnswer[*dns.DNSKEY](msg.Answer, dns.TypeDNSKEY)
		if !v.verifyAgainstAnchors(keys, sigs, rrset, v.anchors.Anchors()) {
			return bogus, minZoneKeyTTL, nil
		}
		return zoneNode{zone: name, keys: keys, status: Secure}, cacheTTL(rrset), nil
	}

	parent, err := v.node(ctx, up, parentZone(name), depth+1)
	if err != nil {
		return zoneNode{}, 0, err
	}
	if parent.status != Secure {
		return parent, minZoneKeyTTL, nil
	}

	dsMsg, err := lookup(ctx, up, name, dns.TypeDS)
	if err != nil {
		return zoneNode{}, 0, err
	}
	var dsRecords []*dns.DS
	var dsRRset []dns.RR
	var dsSigs []*dns.RRSIG
	alias := false
	for _, rr := range dsMsg.Answer {
		if canonicalName(rr.Header().Name) != name {
			continue
		}
		switch t := rr.(type) {
		case *dns.DS:
			dsRecords = append(dsRecords, t)
			dsRRset = append(dsRRset, t)
		case *dns.RRSIG:
			if t.TypeCovered == dns.TypeDS {
				dsSigs = append(dsSigs, t)
			}
		case *dns.CNAME:
			alias = true
		}
	}

	if len(dsRecords) == 0 {
		if alias {
			// An alias can't also be a delegation (RFC 2181 §10.1).
			return parent, minZoneKeyTTL, nil
		}
		switch v.proveNoDS(parent, name, dsMsg.Ns) {
		case unsignedDelegation:
			return zoneNode{zone: name, status: Insecure}, cacheTTL(dsMsg.Ns), nil
		case notDelegation:
			return parent, cacheTTL(dsMsg.Ns), nil
		}
		return bogus, minZoneKeyTTL, nil
	}

	if !v.verifyWith(parent, dsSigs, dsRRset) {
		return bogus, minZoneKeyTTL, nil
	}
	usable := dsRecords[:0:0]
	for _, ds := range dsRecords {
		if v.supportedAlgorithm(ds.Algorithm) && supportedDigest(ds.DigestType) {
			usable = append(usable, ds)
		}
	}
	if len(usable) == 0 {
		// RFC 4035 §5.2: a delegation we have no way to follow is treated
		// as unsigned, not as broken.
		return zoneNode{zone: name, status: Insecure}, cacheTTL(dsRRset), nil
	}

	keyMsg, err := lookup(ctx, up, name, dns.TypeDNSKEY)
	if err != nil {
		return zoneNode{}, 0, err
	}
	keys, keyRRset, keySigs := splitAnswer[*dns.DNSKEY](keyMsg.Answer, dns.TypeDNSKEY)
	matched := zoneNode{zone: name, keys: matchDS(keys, usable), status: Secure}
	if len(matched.keys) > 0 && !slices.ContainsFunc(matched.keys, loadableKey) {
		// The parent vouches for these keys but we can't use any of them:
		// same standing as an unsupported algorithm.
		return zoneNode{zone: name, status: Insecure}, cacheTTL(keyRRset), nil
	}
	if !v.verifyWith(matched, keySigs, keyRRset) {
		return bogus, minZoneKeyTTL, nil
	}
	return zoneNode{zone: name, keys: keys, status: Secure}, cacheTTL(keyRRset), nil
}

// loadableKey reports false for an RSA key whose public exponent is too large
// for Go's crypto (pir.org's KSK uses 2^32+1), which can never verify here.
func loadableKey(k *dns.DNSKEY) bool {
	switch k.Algorithm {
	case dns.RSASHA1, dns.RSASHA1NSEC3SHA1, dns.RSASHA256, dns.RSASHA512:
	default:
		return true
	}
	b, err := base64.StdEncoding.DecodeString(k.PublicKey)
	if err != nil || len(b) < 3 {
		return true // malformed: let verification fail
	}
	n, off := int(b[0]), 1
	if n == 0 {
		n, off = int(b[1])<<8|int(b[2]), 3
	}
	if off+n > len(b) {
		return true
	}
	e := new(big.Int).SetBytes(b[off : off+n])
	return e.BitLen() <= 31
}

// verifyWith reports whether any signature by n's zone verifies rrset.
func (v *Validator) verifyWith(n zoneNode, sigs []*dns.RRSIG, rrset []dns.RR) bool {
	attempts := 0
	for _, sig := range sigs {
		if canonicalName(sig.SignerName) == n.zone && v.verifySigned(sig, rrset, n.keys, &attempts) {
			return true
		}
	}
	return false
}

const maxZoneCacheEntries = 4096

func (v *Validator) cached(name string) (zoneCacheEntry, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	e, ok := v.cache[name]
	if !ok {
		return zoneCacheEntry{}, false
	}
	if time.Now().After(e.expires) || e.mldsa != v.mldsa.Load() {
		delete(v.cache, name)
		return zoneCacheEntry{}, false
	}
	return e, true
}

func (v *Validator) store(name string, n zoneNode, mldsa bool, ttl time.Duration) {
	now := time.Now()
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.cache) >= maxZoneCacheEntries {
		for k, e := range v.cache {
			if now.After(e.expires) {
				delete(v.cache, k)
			}
		}
		for k := range v.cache {
			if len(v.cache) < maxZoneCacheEntries {
				break
			}
			delete(v.cache, k)
		}
	}
	v.cache[name] = zoneCacheEntry{zoneNode: n, mldsa: mldsa, expires: now.Add(ttl)}
}

// queryZone issues one DO-bit query for name/qtype through up — the same
// upstream that answered the original client query, so the extra DNSKEY/DS
// lookups get the same trust properties (encrypted transport, etc.) as the
// query being validated.
func queryZone(ctx context.Context, up *upstream.Upstream, name string, qtype uint16) (*dns.Msg, error) {
	m := dnsutil.SetQuestion(new(dns.Msg), dnsutil.Fqdn(name), qtype)
	m.Security = true
	// DNS Flag Day 2020 size: larger answers (big keys and signatures) come
	// back truncated and are retried over TCP instead of being fragmented.
	m.UDPSize = 1232
	qctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	return up.Query(qctx, m)
}

// splitAnswer pulls every T-typed record plus the RRSIGs covering
// typeCovered out of an Answer section, returning the typed records (for
// matching/inspection), the same records as a plain []dns.RR (as
// RRSIG.Verify wants), and their covering signatures.
func splitAnswer[T dns.RR](answer []dns.RR, typeCovered uint16) (typed []T, rrset []dns.RR, sigs []*dns.RRSIG) {
	for _, rr := range answer {
		switch t := rr.(type) {
		case T:
			typed = append(typed, t)
			rrset = append(rrset, rr)
		case *dns.RRSIG:
			if t.TypeCovered == typeCovered {
				sigs = append(sigs, t)
			}
		}
	}
	return typed, rrset, sigs
}

func validSignatureWindow(sig *dns.RRSIG, t time.Time) bool {
	utc := uint32(t.Unix())
	return int32(utc-sig.Inception) >= 0 && int32(sig.Expiration-utc) >= 0
}

// verifySigned reports whether sig — within its validity window — verifies
// rrset against some key in keys matching its tag and algorithm.
func (v *Validator) verifySigned(sig *dns.RRSIG, rrset []dns.RR, keys []*dns.DNSKEY, attempts *int) bool {
	if len(rrset) == 0 || !v.supportedAlgorithm(sig.Algorithm) || !validSignatureWindow(sig, time.Now()) {
		return false
	}
	for _, k := range keys {
		if k.Algorithm != sig.Algorithm || k.KeyTag() != sig.KeyTag {
			continue
		}
		if *attempts >= maxVerifyAttempts {
			return false
		}
		*attempts++
		if err := sig.Verify(k, rrset, new(dns.SignOption)); err == nil {
			return true
		}
	}
	return false
}

// matchDS returns the DNSKEYs whose computed digest matches one of dsRecords.
func matchDS(keys []*dns.DNSKEY, dsRecords []*dns.DS) []*dns.DNSKEY {
	var out []*dns.DNSKEY
	for _, k := range keys {
		for _, ds := range dsRecords {
			cand := k.ToDS(ds.DigestType)
			if cand != nil && cand.KeyTag == ds.KeyTag && cand.Algorithm == ds.Algorithm && strings.EqualFold(cand.Digest, ds.Digest) {
				out = append(out, k)
				break
			}
		}
	}
	return out
}

// verifyAgainstAnchors is matchDS + verifyWith for the root: the configured
// trust anchors take the place of a parent's DS records.
func (v *Validator) verifyAgainstAnchors(keys []*dns.DNSKEY, sigs []*dns.RRSIG, rrset []dns.RR, anchors []TrustAnchor) bool {
	records := make([]*dns.DS, 0, len(anchors))
	for _, a := range anchors {
		ds := new(dns.DS)
		ds.KeyTag, ds.Algorithm, ds.DigestType, ds.Digest = a.KeyTag, a.Algorithm, a.DigestType, a.Digest
		records = append(records, ds)
	}
	return v.verifyWith(zoneNode{zone: ".", keys: matchDS(keys, records)}, sigs, rrset)
}

// parentZone strips the leftmost label from zone ("example.com." ->
// "com."); the root's own parent is itself, since the chain walk's
// zone == "." branch handles the root specially and never calls this on it.
func parentZone(zone string) string {
	zone = dnsutil.Fqdn(zone)
	if zone == "." {
		return "."
	}
	labels := dnsutil.Split(zone)
	if len(labels) <= 1 {
		return "."
	}
	return dnsutil.Fqdn(strings.Join(labels[1:], "."))
}

// cacheTTL derives a cache lifetime from the records a decision rests on,
// bounded to [minZoneKeyTTL, maxZoneKeyTTL].
func cacheTTL(rrs []dns.RR) time.Duration {
	var lowest uint32
	for _, rr := range rrs {
		if ttl := rr.Header().TTL; lowest == 0 || ttl < lowest {
			lowest = ttl
		}
	}
	return min(max(time.Duration(lowest)*time.Second, minZoneKeyTTL), maxZoneKeyTTL)
}
