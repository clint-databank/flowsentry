package enrich

import (
	"fmt"
	"math"

	"github.com/flowsentry/flowsentry/internal/ingest"
)

func Normalize(raw ingest.RawFlow) (Flow, NormalizeStats, error) {
	stats := NormalizeStats{}
	rate := raw.SamplingRate
	if rate == 0 {
		rate = 1
		stats.ZeroSamplingRates = 1
	}
	packets, ok := multiply(raw.Packets, uint64(rate))
	if !ok {
		stats.OverflowDrops = 1
		return Flow{}, stats, fmt.Errorf("normalize packets overflow")
	}
	bytes, ok := multiply(raw.Bytes, uint64(rate))
	if !ok {
		stats.OverflowDrops = 1
		return Flow{}, stats, fmt.Errorf("normalize bytes overflow")
	}
	return Flow{
		Time: raw.Time, Exporter: raw.Exporter, FlowType: raw.FlowType,
		Direction: DirectionUnknown, InIf: raw.InIf, OutIf: raw.OutIf,
		SrcAddr: raw.SrcAddr, DstAddr: raw.DstAddr, SrcPort: raw.SrcPort, DstPort: raw.DstPort,
		Proto: raw.Proto, TCPFlags: raw.TCPFlags, Packets: packets, Bytes: bytes, SamplingRate: rate,
	}, stats, nil
}

func multiply(value, rate uint64) (uint64, bool) {
	if value != 0 && rate > math.MaxUint64/value {
		return 0, false
	}
	return value * rate, true
}
