package api

import (
	"testing"

	"github.com/eoghan2t9/Irongrid-DNS/internal/config"
)

func TestCarryOverKeepsFileOnlyDNSSECOptions(t *testing.T) {
	running := &config.Config{DNSSEC: config.DNSSECConfig{ValidateLocally: true, ExperimentalMLDSA: true}}
	cfg := &config.Config{DNSSEC: config.DNSSECConfig{Enabled: true}}
	carryOverUneditable(cfg, running)
	if !cfg.DNSSEC.Enabled || !cfg.DNSSEC.ValidateLocally || !cfg.DNSSEC.ExperimentalMLDSA {
		t.Fatalf("dnssec after carry-over = %+v", cfg.DNSSEC)
	}
}
