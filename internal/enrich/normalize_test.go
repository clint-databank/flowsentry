package enrich

import (
	"testing"

	"github.com/flowsentry/flowsentry/internal/ingest"
)

func TestNormalizeSampling(t *testing.T) {
	flow, stats, err := Normalize(ingest.RawFlow{Packets: 10, Bytes: 100, SamplingRate: 8})
	if err != nil {
		t.Fatalf("Normalize returned error: %v", err)
	}
	if flow.Packets != 80 || flow.Bytes != 800 || flow.SamplingRate != 8 {
		t.Fatalf("unexpected normalized flow: %+v", flow)
	}
	if stats.ZeroSamplingRates != 0 || stats.OverflowDrops != 0 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestNormalizeZeroSamplingRate(t *testing.T) {
	flow, stats, err := Normalize(ingest.RawFlow{Packets: 10, Bytes: 100})
	if err != nil {
		t.Fatalf("Normalize returned error: %v", err)
	}
	if flow.Packets != 10 || flow.Bytes != 100 || flow.SamplingRate != 1 {
		t.Fatalf("unexpected normalized flow: %+v", flow)
	}
	if stats.ZeroSamplingRates != 1 {
		t.Fatalf("expected zero sampling stat, got %+v", stats)
	}
}
