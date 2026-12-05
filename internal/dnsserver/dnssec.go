package dnsserver

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/eoghan2t9/Irongrid-DNS/internal/upstream"
)

// dnssecValidateTimeout bounds one local DNSSEC chain-of-trust validation
// (see Handler.serve's step 6a) independent of the original query's own
// timeout budget — the extra DNSKEY/DS lookups it issues are new round
// trips the client's own deadline never accounted for. A cold cache (a
// zone/TLD never validated before) can need several of these; once cached,
// subsequent queries under the same zone are effectively free.
const dnssecValidateTimeout = 8 * time.Second

// privateSuffixes are names that only exist on the local network. The public
// chain of trust denies them, so validating a local router's answer for one
// would reject it.
var privateSuffixes = func() []string {
	s := []string{
		"local", "localdomain", "lan", "home", "internal", "home.arpa", "test", "invalid", "onion",
		// Locally served reverse zones (RFC 6303, RFC 7793): public
		// resolvers answer these themselves, without any denial proof.
		"0.in-addr.arpa", "10.in-addr.arpa", "127.in-addr.arpa", "254.169.in-addr.arpa", "168.192.in-addr.arpa",
		"d.f.ip6.arpa", "8.e.f.ip6.arpa", "9.e.f.ip6.arpa", "a.e.f.ip6.arpa", "b.e.f.ip6.arpa",
	}
	for i := 16; i <= 31; i++ {
		s = append(s, strconv.Itoa(i)+".172.in-addr.arpa")
	}
	for i := 64; i <= 127; i++ {
		s = append(s, strconv.Itoa(i)+".100.in-addr.arpa")
	}
	return s
}()

// canValidate reports whether local DNSSEC validation applies. The built-in
// recursive resolver doesn't request DNSSEC records, so it can't supply the
// chain.
func canValidate(up *upstream.Upstream, qname string) bool {
	if up.Transport == upstream.Recursive {
		return false
	}
	name := strings.ToLower(strings.TrimSuffix(qname, "."))
	return !slices.ContainsFunc(privateSuffixes, func(s string) bool {
		return name == s || strings.HasSuffix(name, "."+s)
	})
}

// upstreamByName returns the upstream in ups matching name (as returned by
// resolveUpstreams' usedUp), or nil if none matches — e.g. usedUp is empty
// because every upstream failed.
func upstreamByName(ups []*upstream.Upstream, name string) *upstream.Upstream {
	for _, up := range ups {
		if up.Name() == name {
			return up
		}
	}
	return nil
}
