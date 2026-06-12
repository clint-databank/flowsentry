package policy

import (
	"net/netip"
	"testing"
)

func TestValidateRTBHRefusesWideV4(t *testing.T) {
	target := netip.MustParsePrefix("203.0.113.0/24")
	if err := ValidateRTBH(target, SafetyConfig{}); err == nil {
		t.Fatalf("expected wide RTBH refusal")
	}
}

func TestValidateRTBHRefusesInfrastructure(t *testing.T) {
	target := netip.MustParsePrefix("10.0.0.5/32")
	infra := netip.MustParsePrefix("10.0.0.0/24")
	if err := ValidateRTBH(target, SafetyConfig{InfrastructurePrefixes: []netip.Prefix{infra}}); err == nil {
		t.Fatalf("expected infrastructure refusal")
	}
}
