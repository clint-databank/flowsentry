package runtime

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/flowsentry/flowsentry/internal/enrich"
)

func TestDecodeNetFlowV5(t *testing.T) {
	flows, err := DecodeNetFlowV5(netflowV5Packet(), netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		t.Fatalf("decode v5: %v", err)
	}
	if len(flows) != 1 {
		t.Fatalf("flows = %d, want 1", len(flows))
	}
	flow := flows[0]
	if flow.SrcAddr.String() != "20.30.40.60" || flow.DstAddr.String() != "203.0.113.252" {
		t.Fatalf("addresses = %s -> %s", flow.SrcAddr, flow.DstAddr)
	}
	if flow.Packets != 150000 || flow.Bytes != 120000000 || flow.SrcPort != 53 || flow.DstPort != 443 || flow.Proto != 17 {
		t.Fatalf("unexpected flow: %+v", flow)
	}
}

func TestDecodeNetFlowV9TemplateData(t *testing.T) {
	cache := NewTemplateCache()
	flows, err := DecodeNetFlowV9(netflowV9Packet(), netip.MustParseAddr("127.0.0.1"), cache)
	if err != nil {
		t.Fatalf("decode v9: %v", err)
	}
	assertTemplateFlow(t, flows, "203.0.113.253", 160000, 130000000)
}

func TestDecodeIPFIXTemplateData(t *testing.T) {
	cache := NewTemplateCache()
	flows, err := DecodeIPFIX(ipfixPacket(), netip.MustParseAddr("127.0.0.1"), cache)
	if err != nil {
		t.Fatalf("decode ipfix: %v", err)
	}
	assertTemplateFlow(t, flows, "203.0.113.254", 170000, 140000000)
}

func TestDecodeSFlowRawPacket(t *testing.T) {
	flows, err := DecodeSFlow(sflowPacket(), netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		t.Fatalf("decode sflow: %v", err)
	}
	if len(flows) != 1 {
		t.Fatalf("flows = %d, want 1", len(flows))
	}
	flow := flows[0]
	if flow.SrcAddr.String() != "20.30.40.63" || flow.DstAddr.String() != "203.0.113.249" || flow.SrcPort != 53 || flow.DstPort != 443 {
		t.Fatalf("unexpected sflow flow: %+v", flow)
	}
}

func assertTemplateFlow(t *testing.T, flows []enrich.Flow, dst string, packets uint64, bytes uint64) {
	t.Helper()
	if len(flows) != 1 {
		t.Fatalf("flows = %d, want 1", len(flows))
	}
	flow := flows[0]
	if flow.DstAddr.String() != dst || flow.Packets != packets || flow.Bytes != bytes || flow.SrcPort != 53 || flow.DstPort != 443 || flow.Proto != 17 {
		t.Fatalf("unexpected template flow: %+v", flow)
	}
}

func netflowV5Packet() []byte {
	header := appendU16(nil, 5)
	header = appendU16(header, 1)
	header = appendU32(header, 0)
	header = appendU32(header, uint32(time.Now().Unix()))
	header = appendU32(header, 0)
	header = appendU32(header, 10)
	header = append(header, 0, 0)
	header = appendU16(header, 0)
	record := make([]byte, 48)
	copy(record[0:4], ipv4Bytes("20.30.40.60"))
	copy(record[4:8], ipv4Bytes("203.0.113.252"))
	binary.BigEndian.PutUint16(record[12:14], 10)
	binary.BigEndian.PutUint16(record[14:16], 20)
	binary.BigEndian.PutUint32(record[16:20], 150000)
	binary.BigEndian.PutUint32(record[20:24], 120000000)
	binary.BigEndian.PutUint16(record[32:34], 53)
	binary.BigEndian.PutUint16(record[34:36], 443)
	record[37] = 0x10
	record[38] = 17
	return append(header, record...)
}

func netflowV9Packet() []byte {
	fields := []templateField{{8, 4}, {12, 4}, {4, 1}, {7, 2}, {11, 2}, {2, 4}, {1, 4}, {10, 4}, {14, 4}}
	template := templatePayload(256, fields)
	templateSet := appendU16(nil, 0)
	templateSet = appendU16(templateSet, uint16(4+len(template)))
	templateSet = append(templateSet, template...)
	record := templateRecord("20.30.40.61", "203.0.113.253", 160000, 130000000, 11, 21)
	dataSet := appendU16(nil, 256)
	dataSet = appendU16(dataSet, uint16(4+len(record)))
	dataSet = append(dataSet, record...)
	packet := appendU16(nil, 9)
	packet = appendU16(packet, 2)
	packet = appendU32(packet, 0)
	packet = appendU32(packet, uint32(time.Now().Unix()))
	packet = appendU32(packet, 11)
	packet = appendU32(packet, 42)
	packet = append(packet, templateSet...)
	return append(packet, dataSet...)
}

func ipfixPacket() []byte {
	fields := []templateField{{8, 4}, {12, 4}, {4, 1}, {7, 2}, {11, 2}, {2, 4}, {1, 4}, {10, 4}, {14, 4}}
	template := templatePayload(256, fields)
	templateSet := appendU16(nil, 2)
	templateSet = appendU16(templateSet, uint16(4+len(template)))
	templateSet = append(templateSet, template...)
	record := templateRecord("20.30.40.62", "203.0.113.254", 170000, 140000000, 12, 22)
	dataSet := appendU16(nil, 256)
	dataSet = appendU16(dataSet, uint16(4+len(record)))
	dataSet = append(dataSet, record...)
	length := uint16(16 + len(templateSet) + len(dataSet))
	packet := appendU16(nil, 10)
	packet = appendU16(packet, length)
	packet = appendU32(packet, uint32(time.Now().Unix()))
	packet = appendU32(packet, 12)
	packet = appendU32(packet, 43)
	packet = append(packet, templateSet...)
	return append(packet, dataSet...)
}

func templatePayload(id uint16, fields []templateField) []byte {
	out := appendU16(nil, id)
	out = appendU16(out, uint16(len(fields)))
	for _, field := range fields {
		out = appendU16(out, field.id)
		out = appendU16(out, field.length)
	}
	return out
}

func templateRecord(src string, dst string, packets uint32, bytes uint32, inIf uint32, outIf uint32) []byte {
	out := append([]byte{}, ipv4Bytes(src)...)
	out = append(out, ipv4Bytes(dst)...)
	out = append(out, 17)
	out = appendU16(out, 53)
	out = appendU16(out, 443)
	out = appendU32(out, packets)
	out = appendU32(out, bytes)
	out = appendU32(out, inIf)
	return appendU32(out, outIf)
}

func sflowPacket() []byte {
	frame := append([]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66}, 0x08, 0x00)
	ipHeader := []byte{0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0}
	ipHeader = append(ipHeader, ipv4Bytes("20.30.40.63")...)
	ipHeader = append(ipHeader, ipv4Bytes("203.0.113.249")...)
	udp := []byte{0, 53, 1, 187, 0, 8, 0, 0}
	frame = append(frame, ipHeader...)
	frame = append(frame, udp...)
	raw := appendU32(nil, 1)
	raw = appendU32(raw, uint32(len(frame)))
	raw = appendU32(raw, 0)
	raw = appendU32(raw, uint32(len(frame)))
	raw = append(raw, frame...)
	record := appendU32(nil, 1)
	record = appendU32(record, uint32(len(raw)))
	record = append(record, raw...)
	sampleBody := appendU32(nil, 1)
	sampleBody = appendU32(sampleBody, 0)
	sampleBody = appendU32(sampleBody, 1)
	sampleBody = appendU32(sampleBody, 1)
	sampleBody = appendU32(sampleBody, 0)
	sampleBody = appendU32(sampleBody, 0)
	sampleBody = appendU32(sampleBody, 0)
	sampleBody = appendU32(sampleBody, 1)
	sampleBody = append(sampleBody, record...)
	sample := appendU32(nil, 1)
	sample = appendU32(sample, uint32(len(sampleBody)))
	sample = append(sample, sampleBody...)
	packet := appendU32(nil, 5)
	packet = appendU32(packet, 1)
	packet = append(packet, ipv4Bytes("127.0.0.1")...)
	packet = appendU32(packet, 0)
	packet = appendU32(packet, 2)
	packet = appendU32(packet, 0)
	packet = appendU32(packet, 1)
	return append(packet, sample...)
}

func appendU16(out []byte, value uint16) []byte {
	return binary.BigEndian.AppendUint16(out, value)
}

func appendU32(out []byte, value uint32) []byte {
	return binary.BigEndian.AppendUint32(out, value)
}

func ipv4Bytes(value string) []byte {
	addr := netip.MustParseAddr(value).As4()
	return addr[:]
}
