package runtime

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/flowsentry/flowsentry/internal/enrich"
	"github.com/flowsentry/flowsentry/internal/ingest"
)

type TemplateCache struct {
	mu        sync.RWMutex
	templates map[string]flowTemplate
}

type flowTemplate struct {
	id     uint16
	fields []templateField
}

type templateField struct {
	id     uint16
	length uint16
}

func NewTemplateCache() *TemplateCache {
	return &TemplateCache{templates: map[string]flowTemplate{}}
}

func (c *TemplateCache) Set(exporter netip.Addr, sourceID uint32, template flowTemplate) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.templates[templateKey(exporter, sourceID, template.id)] = template
}

func (c *TemplateCache) Get(exporter netip.Addr, sourceID uint32, templateID uint16) (flowTemplate, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	template, ok := c.templates[templateKey(exporter, sourceID, templateID)]
	return template, ok
}

func templateKey(exporter netip.Addr, sourceID uint32, templateID uint16) string {
	return fmt.Sprintf("%s/%d/%d", exporter.String(), sourceID, templateID)
}

func DecodeNetFlowV5(payload []byte, exporter netip.Addr) ([]enrich.Flow, error) {
	if len(payload) < 24 {
		return nil, fmt.Errorf("netflow v5 packet too short")
	}
	count := int(binary.BigEndian.Uint16(payload[2:4]))
	if count < 0 || count > 30 {
		return nil, fmt.Errorf("netflow v5 invalid count %d", count)
	}
	offset := 24
	out := make([]enrich.Flow, 0, count)
	for i := 0; i < count; i++ {
		if len(payload) < offset+48 {
			return nil, fmt.Errorf("netflow v5 truncated record")
		}
		record := payload[offset : offset+48]
		out = append(out, enrich.Flow{
			Time: time.Now().UTC(), Exporter: exporter, FlowType: ingest.FlowTypeNetFlowV5,
			Direction: enrich.DirectionUnknown,
			SrcAddr:   ipv4(record[0:4]), DstAddr: ipv4(record[4:8]),
			InIf:     binary.BigEndian.Uint32([]byte{0, 0, record[12], record[13]}),
			OutIf:    binary.BigEndian.Uint32([]byte{0, 0, record[14], record[15]}),
			Packets:  uint64(binary.BigEndian.Uint32(record[16:20])),
			Bytes:    uint64(binary.BigEndian.Uint32(record[20:24])),
			SrcPort:  binary.BigEndian.Uint16(record[32:34]),
			DstPort:  binary.BigEndian.Uint16(record[34:36]),
			TCPFlags: record[37], Proto: record[38], SamplingRate: 1,
		})
		offset += 48
	}
	return out, nil
}

func DecodeNetFlowV9(payload []byte, exporter netip.Addr, cache *TemplateCache) ([]enrich.Flow, error) {
	if len(payload) < 20 {
		return nil, fmt.Errorf("netflow v9 packet too short")
	}
	sourceID := binary.BigEndian.Uint32(payload[16:20])
	offset := 20
	var out []enrich.Flow
	for offset+4 <= len(payload) {
		flowSetID := binary.BigEndian.Uint16(payload[offset : offset+2])
		length := int(binary.BigEndian.Uint16(payload[offset+2 : offset+4]))
		if length < 4 || offset+length > len(payload) {
			return out, fmt.Errorf("netflow v9 invalid flowset length")
		}
		body := payload[offset+4 : offset+length]
		switch {
		case flowSetID == 0:
			parseTemplates(body, exporter, sourceID, cache)
		case flowSetID >= 256:
			template, ok := cache.Get(exporter, sourceID, flowSetID)
			if !ok {
				return out, fmt.Errorf("netflow v9 missing template %d", flowSetID)
			}
			flows, err := decodeTemplateRecords(body, exporter, ingest.FlowTypeNetFlowV9, template)
			if err != nil {
				return out, err
			}
			out = append(out, flows...)
		}
		offset += length
	}
	return out, nil
}

func DecodeIPFIX(payload []byte, exporter netip.Addr, cache *TemplateCache) ([]enrich.Flow, error) {
	if len(payload) < 16 {
		return nil, fmt.Errorf("ipfix packet too short")
	}
	odid := binary.BigEndian.Uint32(payload[12:16])
	offset := 16
	var out []enrich.Flow
	for offset+4 <= len(payload) {
		setID := binary.BigEndian.Uint16(payload[offset : offset+2])
		length := int(binary.BigEndian.Uint16(payload[offset+2 : offset+4]))
		if length < 4 || offset+length > len(payload) {
			return out, fmt.Errorf("ipfix invalid set length")
		}
		body := payload[offset+4 : offset+length]
		switch {
		case setID == 2:
			parseTemplates(body, exporter, odid, cache)
		case setID >= 256:
			template, ok := cache.Get(exporter, odid, setID)
			if !ok {
				return out, fmt.Errorf("ipfix missing template %d", setID)
			}
			flows, err := decodeTemplateRecords(body, exporter, ingest.FlowTypeIPFIX, template)
			if err != nil {
				return out, err
			}
			out = append(out, flows...)
		}
		offset += length
	}
	return out, nil
}

func parseTemplates(body []byte, exporter netip.Addr, sourceID uint32, cache *TemplateCache) {
	offset := 0
	for offset+4 <= len(body) {
		id := binary.BigEndian.Uint16(body[offset : offset+2])
		count := int(binary.BigEndian.Uint16(body[offset+2 : offset+4]))
		offset += 4
		if id < 256 || count <= 0 || offset+(count*4) > len(body) {
			return
		}
		template := flowTemplate{id: id, fields: make([]templateField, 0, count)}
		for i := 0; i < count; i++ {
			template.fields = append(template.fields, templateField{
				id:     binary.BigEndian.Uint16(body[offset : offset+2]),
				length: binary.BigEndian.Uint16(body[offset+2 : offset+4]),
			})
			offset += 4
		}
		cache.Set(exporter, sourceID, template)
	}
}

func decodeTemplateRecords(body []byte, exporter netip.Addr, flowType ingest.FlowType, template flowTemplate) ([]enrich.Flow, error) {
	recordLen := 0
	for _, field := range template.fields {
		recordLen += int(field.length)
	}
	if recordLen <= 0 {
		return nil, fmt.Errorf("template %d has no fields", template.id)
	}
	var out []enrich.Flow
	for offset := 0; offset+recordLen <= len(body); offset += recordLen {
		record := body[offset : offset+recordLen]
		flow := enrich.Flow{Time: time.Now().UTC(), Exporter: exporter, FlowType: flowType, Direction: enrich.DirectionUnknown, SamplingRate: 1}
		cursor := 0
		for _, field := range template.fields {
			value := record[cursor : cursor+int(field.length)]
			applyTemplateField(&flow, field.id, value)
			cursor += int(field.length)
		}
		if flow.SrcAddr.IsValid() && flow.DstAddr.IsValid() {
			if flow.Packets == 0 {
				flow.Packets = 1
			}
			if flow.Bytes == 0 {
				flow.Bytes = flow.Packets * 64
			}
			out = append(out, flow)
		}
	}
	return out, nil
}

func applyTemplateField(flow *enrich.Flow, id uint16, value []byte) {
	switch id {
	case 1:
		flow.Bytes = readUint(value)
	case 2:
		flow.Packets = readUint(value)
	case 4:
		flow.Proto = uint8(readUint(value))
	case 6:
		flow.TCPFlags = uint8(readUint(value))
	case 7:
		flow.SrcPort = uint16(readUint(value))
	case 8:
		if len(value) == 4 {
			flow.SrcAddr = ipv4(value)
		}
	case 10:
		flow.InIf = uint32(readUint(value))
	case 11:
		flow.DstPort = uint16(readUint(value))
	case 12:
		if len(value) == 4 {
			flow.DstAddr = ipv4(value)
		}
	case 14:
		flow.OutIf = uint32(readUint(value))
	case 27:
		if len(value) == 16 {
			var addr [16]byte
			copy(addr[:], value)
			flow.SrcAddr = netip.AddrFrom16(addr)
		}
	case 28:
		if len(value) == 16 {
			var addr [16]byte
			copy(addr[:], value)
			flow.DstAddr = netip.AddrFrom16(addr)
		}
	case 152, 153:
		if len(value) >= 8 {
			flow.Time = time.UnixMilli(int64(binary.BigEndian.Uint64(value))).UTC()
		}
	}
}

func DecodeSFlow(payload []byte, exporter netip.Addr) ([]enrich.Flow, error) {
	if len(payload) < 28 || binary.BigEndian.Uint32(payload[:4]) != 5 {
		return nil, fmt.Errorf("sflow v5 packet too short")
	}
	addrType := binary.BigEndian.Uint32(payload[4:8])
	offset := 8
	switch addrType {
	case 1:
		offset += 4
	case 2:
		offset += 16
	default:
		return nil, fmt.Errorf("sflow unsupported agent address type")
	}
	if len(payload) < offset+16 {
		return nil, fmt.Errorf("sflow truncated header")
	}
	offset += 12
	samples := int(binary.BigEndian.Uint32(payload[offset : offset+4]))
	offset += 4
	var out []enrich.Flow
	for i := 0; i < samples && offset+8 <= len(payload); i++ {
		sampleType := binary.BigEndian.Uint32(payload[offset : offset+4])
		sampleLen := int(binary.BigEndian.Uint32(payload[offset+4 : offset+8]))
		offset += 8
		if sampleLen < 0 || offset+sampleLen > len(payload) {
			return out, fmt.Errorf("sflow invalid sample length")
		}
		if sampleType&0x0fff == 1 || sampleType&0x0fff == 3 {
			flows := decodeSFlowSample(payload[offset:offset+sampleLen], exporter)
			out = append(out, flows...)
		}
		offset += sampleLen
	}
	return out, nil
}

func decodeSFlowSample(sample []byte, exporter netip.Addr) []enrich.Flow {
	if len(sample) < 32 {
		return nil
	}
	offset := 32
	records := int(binary.BigEndian.Uint32(sample[28:32]))
	var out []enrich.Flow
	for i := 0; i < records && offset+8 <= len(sample); i++ {
		recordType := binary.BigEndian.Uint32(sample[offset : offset+4])
		recordLen := int(binary.BigEndian.Uint32(sample[offset+4 : offset+8]))
		offset += 8
		if recordLen < 0 || offset+recordLen > len(sample) {
			return out
		}
		if recordType&0x0fff == 1 {
			if flow, ok := decodeRawPacketRecord(sample[offset:offset+recordLen], exporter); ok {
				out = append(out, flow)
			}
		}
		offset += recordLen
	}
	return out
}

func decodeRawPacketRecord(record []byte, exporter netip.Addr) (enrich.Flow, bool) {
	if len(record) < 16 {
		return enrich.Flow{}, false
	}
	headerLen := int(binary.BigEndian.Uint32(record[12:16]))
	if len(record) < 16+headerLen {
		return enrich.Flow{}, false
	}
	header := record[16 : 16+headerLen]
	if len(header) < 34 {
		return enrich.Flow{}, false
	}
	etherType := binary.BigEndian.Uint16(header[12:14])
	if etherType != 0x0800 || len(header) < 34 {
		return enrich.Flow{}, false
	}
	ip := header[14:]
	ihl := int(ip[0]&0x0f) * 4
	if len(ip) < ihl+4 || ihl < 20 {
		return enrich.Flow{}, false
	}
	proto := ip[9]
	src := ipv4(ip[12:16])
	dst := ipv4(ip[16:20])
	flow := enrich.Flow{Time: time.Now().UTC(), Exporter: exporter, FlowType: ingest.FlowTypeSFlow, Direction: enrich.DirectionUnknown, SrcAddr: src, DstAddr: dst, Proto: proto, Packets: 1, Bytes: uint64(len(header)), SamplingRate: 1}
	if (proto == 6 || proto == 17) && len(ip) >= ihl+4 {
		flow.SrcPort = binary.BigEndian.Uint16(ip[ihl : ihl+2])
		flow.DstPort = binary.BigEndian.Uint16(ip[ihl+2 : ihl+4])
	}
	if proto == 6 && len(ip) >= ihl+14 {
		flow.TCPFlags = ip[ihl+13]
	}
	return flow, true
}

func readUint(value []byte) uint64 {
	switch len(value) {
	case 1:
		return uint64(value[0])
	case 2:
		return uint64(binary.BigEndian.Uint16(value))
	case 4:
		return uint64(binary.BigEndian.Uint32(value))
	case 8:
		return binary.BigEndian.Uint64(value)
	default:
		var out uint64
		for _, b := range value {
			out = (out << 8) | uint64(b)
		}
		return out
	}
}

func ipv4(value []byte) netip.Addr {
	return netip.AddrFrom4([4]byte(value[:4]))
}
