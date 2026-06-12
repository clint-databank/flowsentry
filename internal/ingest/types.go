package ingest

import (
	"net/netip"
	"time"
)

type FlowType string

const (
	FlowTypeNetFlowV5 FlowType = "netflow_v5"
	FlowTypeNetFlowV9 FlowType = "netflow_v9"
	FlowTypeIPFIX     FlowType = "ipfix"
	FlowTypeSFlow     FlowType = "sflow"
)

type RawFlow struct {
	Time         time.Time
	Exporter     netip.Addr
	FlowType     FlowType
	InIf         uint32
	OutIf        uint32
	SrcAddr      netip.Addr
	DstAddr      netip.Addr
	SrcPort      uint16
	DstPort      uint16
	Proto        uint8
	TCPFlags     uint8
	Packets      uint64
	Bytes        uint64
	SamplingRate uint32
}
