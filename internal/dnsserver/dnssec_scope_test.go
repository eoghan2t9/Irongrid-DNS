package dnsserver

import (
	"testing"

	"github.com/eoghan2t9/Irongrid-DNS/internal/upstream"
)

func TestCanValidate(t *testing.T) {
	udp := &upstream.Upstream{Transport: upstream.UDP}
	for name, want := range map[string]bool{
		"example.com.": true, "mylan.example.": true, ".": true,
		"nas.lan.": false, "LAN": false, "printer.home.arpa.": false,
		"1.1.168.192.in-addr.arpa.": false, "5.0.20.172.in-addr.arpa.": false, "8.8.8.8.in-addr.arpa.": true,
	} {
		if got := canValidate(udp, name); got != want {
			t.Errorf("canValidate(%q) = %v, want %v", name, got, want)
		}
	}
	if canValidate(&upstream.Upstream{Transport: upstream.Recursive}, "example.com.") {
		t.Error("the recursive resolver can't supply DNSSEC records")
	}
}
