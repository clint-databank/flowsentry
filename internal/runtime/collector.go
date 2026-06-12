package runtime

import (
	"context"
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/flowsentry/flowsentry/internal/config"
	"github.com/flowsentry/flowsentry/internal/enrich"
	"github.com/flowsentry/flowsentry/internal/ingest"
	"github.com/rs/zerolog"
	"golang.org/x/sync/errgroup"
)

type Collector struct {
	cfg       config.IngestConfig
	writer    *FlowWriter
	templates *TemplateCache
	log       zerolog.Logger
}

type wireFlow struct {
	Time         string `json:"time"`
	Exporter     string `json:"exporter"`
	FlowType     string `json:"flow_type"`
	InIf         uint32 `json:"in_if"`
	OutIf        uint32 `json:"out_if"`
	InIfName     string `json:"in_if_name"`
	OutIfName    string `json:"out_if_name"`
	SrcAddr      string `json:"src_addr"`
	DstAddr      string `json:"dst_addr"`
	SrcPort      uint16 `json:"src_port"`
	DstPort      uint16 `json:"dst_port"`
	Proto        uint8  `json:"proto"`
	TCPFlags     uint8  `json:"tcp_flags"`
	Packets      uint64 `json:"packets"`
	Bytes        uint64 `json:"bytes"`
	SamplingRate uint32 `json:"sampling_rate"`
}

func NewCollector(cfg config.IngestConfig, writer *FlowWriter, log zerolog.Logger) *Collector {
	return &Collector{cfg: cfg, writer: writer, templates: NewTemplateCache(), log: log}
}

func (c *Collector) Run(ctx context.Context) error {
	group, ctx := errgroup.WithContext(ctx)
	if c.cfg.NetFlow.Enabled {
		group.Go(func() error { return c.listen(ctx, c.cfg.NetFlow.Listen, ingest.FlowTypeNetFlowV9) })
	}
	if c.cfg.SFlow.Enabled {
		group.Go(func() error { return c.listen(ctx, c.cfg.SFlow.Listen, ingest.FlowTypeSFlow) })
	}
	return group.Wait()
}

func (c *Collector) listen(ctx context.Context, addr string, fallbackType ingest.FlowType) error {
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	c.log.Info().Str("listen", addr).Str("flow_type", string(fallbackType)).Msg("flow collector started")
	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()
	buf := make([]byte, 64*1024)
	for {
		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			c.log.Warn().Err(err).Msg("flow collector read failed")
			continue
		}
		exporter := remoteAddr(remote)
		flows, err := c.parseDatagram(buf[:n], remote, fallbackType)
		if err != nil {
			c.writer.RecordCollectorDatagram(ctx, exporter, 1, 0, err)
			c.log.Debug().Err(err).Str("remote", remote.String()).Msg("dropped undecodable flow datagram")
			continue
		}
		written := 0
		for _, flow := range flows {
			if err := c.writer.Write(ctx, flow); err != nil {
				c.log.Warn().Err(err).Str("remote", remote.String()).Msg("flow write failed")
				continue
			}
			written++
		}
		c.writer.RecordCollectorDatagram(ctx, exporter, 1, written, nil)
	}
}

func (c *Collector) parseDatagram(payload []byte, remote *net.UDPAddr, fallbackType ingest.FlowType) ([]enrich.Flow, error) {
	if len(payload) >= 2 {
		switch binary.BigEndian.Uint16(payload[:2]) {
		case 5:
			return DecodeNetFlowV5(payload, remoteAddr(remote))
		case 9:
			return DecodeNetFlowV9(payload, remoteAddr(remote), c.templates)
		case 10:
			return DecodeIPFIX(payload, remoteAddr(remote), c.templates)
		}
	}
	if fallbackType == ingest.FlowTypeSFlow && len(payload) >= 4 && binary.BigEndian.Uint32(payload[:4]) == 5 {
		return DecodeSFlow(payload, remoteAddr(remote))
	}
	flow, err := parseWireFlow(payload, remote, fallbackType)
	if err != nil {
		return nil, err
	}
	return []enrich.Flow{flow}, nil
}

func parseWireFlow(payload []byte, remote *net.UDPAddr, fallbackType ingest.FlowType) (enrich.Flow, error) {
	trimmed := strings.TrimSpace(string(payload))
	if trimmed == "" {
		return enrich.Flow{}, fmt.Errorf("empty payload")
	}
	if strings.HasPrefix(trimmed, "{") {
		return parseJSONFlow([]byte(trimmed), remote, fallbackType)
	}
	return parseCSVFlow(trimmed, remote, fallbackType)
}

func parseJSONFlow(payload []byte, remote *net.UDPAddr, fallbackType ingest.FlowType) (enrich.Flow, error) {
	var wf wireFlow
	if err := json.Unmarshal(payload, &wf); err != nil {
		return enrich.Flow{}, err
	}
	return wf.toFlow(remote, fallbackType)
}

func parseCSVFlow(payload string, remote *net.UDPAddr, fallbackType ingest.FlowType) (enrich.Flow, error) {
	record, err := csv.NewReader(strings.NewReader(payload)).Read()
	if err != nil {
		return enrich.Flow{}, err
	}
	if len(record) < 7 {
		return enrich.Flow{}, fmt.Errorf("csv flow requires src,dst,proto,src_port,dst_port,packets,bytes")
	}
	proto, _ := strconv.ParseUint(record[2], 10, 8)
	srcPort, _ := strconv.ParseUint(record[3], 10, 16)
	dstPort, _ := strconv.ParseUint(record[4], 10, 16)
	packets, _ := strconv.ParseUint(record[5], 10, 64)
	bytes, _ := strconv.ParseUint(record[6], 10, 64)
	sampling := uint64(1)
	if len(record) > 7 {
		sampling, _ = strconv.ParseUint(record[7], 10, 32)
	}
	wf := wireFlow{
		SrcAddr: record[0], DstAddr: record[1], Proto: uint8(proto), SrcPort: uint16(srcPort), DstPort: uint16(dstPort),
		Packets: packets, Bytes: bytes, SamplingRate: uint32(sampling),
	}
	return wf.toFlow(remote, fallbackType)
}

func (wf wireFlow) toFlow(remote *net.UDPAddr, fallbackType ingest.FlowType) (enrich.Flow, error) {
	exporter := remoteAddr(remote)
	if wf.Exporter != "" {
		parsed, err := netip.ParseAddr(wf.Exporter)
		if err != nil {
			return enrich.Flow{}, err
		}
		exporter = parsed
	}
	src, err := netip.ParseAddr(wf.SrcAddr)
	if err != nil {
		return enrich.Flow{}, err
	}
	dst, err := netip.ParseAddr(wf.DstAddr)
	if err != nil {
		return enrich.Flow{}, err
	}
	flowTime := time.Now().UTC()
	if wf.Time != "" {
		parsed, err := time.Parse(time.RFC3339, wf.Time)
		if err != nil {
			return enrich.Flow{}, err
		}
		flowTime = parsed.UTC()
	}
	flowType := fallbackType
	if wf.FlowType != "" {
		flowType = ingest.FlowType(wf.FlowType)
	}
	if wf.Packets == 0 {
		wf.Packets = 1
	}
	if wf.Bytes == 0 {
		wf.Bytes = wf.Packets * 64
	}
	if wf.SamplingRate == 0 {
		wf.SamplingRate = 1
	}
	return enrich.Flow{
		Time: flowTime, Exporter: exporter, FlowType: flowType, Direction: enrich.DirectionUnknown,
		InIf: wf.InIf, OutIf: wf.OutIf, InIfName: wf.InIfName, OutIfName: wf.OutIfName,
		SrcAddr: src, DstAddr: dst, SrcPort: wf.SrcPort, DstPort: wf.DstPort, Proto: wf.Proto,
		TCPFlags: wf.TCPFlags, Packets: wf.Packets * uint64(wf.SamplingRate), Bytes: wf.Bytes * uint64(wf.SamplingRate),
		SamplingRate: wf.SamplingRate,
	}, nil
}

func remoteAddr(remote *net.UDPAddr) netip.Addr {
	if remote == nil {
		return netip.Addr{}
	}
	addr, ok := netip.AddrFromSlice(remote.IP)
	if !ok {
		return netip.Addr{}
	}
	return addr.Unmap()
}
