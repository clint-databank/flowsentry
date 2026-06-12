package enrich

import (
	"net/netip"
	"time"

	"github.com/flowsentry/flowsentry/internal/ingest"
)

type Direction string

const (
	DirectionUnknown Direction = "unknown"
	DirectionIngress Direction = "ingress"
	DirectionEgress  Direction = "egress"
)

type Flow struct {
	Time         time.Time
	Exporter     netip.Addr
	FlowType     ingest.FlowType
	Direction    Direction
	InIf         uint32
	OutIf        uint32
	InIfName     string
	OutIfName    string
	SrcAddr      netip.Addr
	DstAddr      netip.Addr
	SrcPort      uint16
	DstPort      uint16
	Proto        uint8
	TCPFlags     uint8
	Packets      uint64
	Bytes        uint64
	SamplingRate uint32
	SrcASN       uint32
	DstASN       uint32
	SrcCountry   string
	DstCountry   string
	CustomerID   uint32
	ResellerID   uint32
}

type NormalizeStats struct {
	ZeroSamplingRates uint64
	OverflowDrops     uint64
}
