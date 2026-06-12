package runtime

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"time"

	"github.com/flowsentry/flowsentry/internal/enrich"
)

type FlowWriter struct {
	clickhouse *sql.DB
	postgres   *sql.DB
	prefixes   *PrefixCache
}

func NewFlowWriter(clickhouse *sql.DB, postgres *sql.DB, prefixes *PrefixCache) *FlowWriter {
	return &FlowWriter{clickhouse: clickhouse, postgres: postgres, prefixes: prefixes}
}

func (w *FlowWriter) Write(ctx context.Context, flow enrich.Flow) error {
	if flow.Time.IsZero() {
		flow.Time = time.Now().UTC()
	}
	if flow.SamplingRate == 0 {
		flow.SamplingRate = 1
	}
	if w.prefixes != nil {
		customerID, resellerID, infra := w.prefixes.Match(flow.DstAddr)
		flow.CustomerID = customerID
		flow.ResellerID = resellerID
		if customerID != 0 && !infra {
			flow.Direction = enrich.DirectionIngress
		}
	}
	if flow.Direction == "" {
		flow.Direction = enrich.DirectionUnknown
	}
	if flow.SrcCountry == "" {
		flow.SrcCountry = "ZZ"
	}
	if flow.DstCountry == "" {
		flow.DstCountry = "ZZ"
	}
	_, err := w.clickhouse.ExecContext(ctx, `
		INSERT INTO flowsentry.flows
		(time, exporter_ip, flow_type, direction, in_if, out_if, in_if_name, out_if_name,
		 src_addr, dst_addr, src_port, dst_port, proto, tcp_flags, packets, bytes, sampling_rate,
		 src_asn, dst_asn, src_country, dst_country, customer_id, reseller_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		flow.Time.UTC(), clickhouseIP(flow.Exporter), flow.FlowType, flow.Direction, flow.InIf, flow.OutIf, flow.InIfName, flow.OutIfName,
		clickhouseIP(flow.SrcAddr), clickhouseIP(flow.DstAddr), flow.SrcPort, flow.DstPort, flow.Proto, flow.TCPFlags,
		flow.Packets, flow.Bytes, flow.SamplingRate, flow.SrcASN, flow.DstASN, flow.SrcCountry, flow.DstCountry, flow.CustomerID, flow.ResellerID,
	)
	if err != nil {
		return err
	}
	if flow.Exporter.IsValid() {
		_, _ = w.postgres.ExecContext(ctx, `
			UPDATE exporters
			SET last_seen_at = GREATEST(COALESCE(last_seen_at, to_timestamp(0)), $1), status = CASE WHEN enabled THEN 'up' ELSE 'disabled' END, status_error = ''
			WHERE address = $2::inet`, flow.Time.UTC(), flow.Exporter.String())
		if flow.InIf != 0 || flow.InIfName != "" {
			_, _ = w.postgres.ExecContext(ctx, `
				INSERT INTO interfaces (exporter_id, if_index, name, updated_at)
				SELECT id, $2, NULLIF($3, ''), now() FROM exporters WHERE address = $1::inet
				ON CONFLICT (exporter_id, if_index) DO UPDATE SET
					name = COALESCE(NULLIF(EXCLUDED.name, ''), interfaces.name),
					updated_at = now()`,
				flow.Exporter.String(), flow.InIf, flow.InIfName)
		}
		if flow.OutIf != 0 || flow.OutIfName != "" {
			_, _ = w.postgres.ExecContext(ctx, `
				INSERT INTO interfaces (exporter_id, if_index, name, updated_at)
				SELECT id, $2, NULLIF($3, ''), now() FROM exporters WHERE address = $1::inet
				ON CONFLICT (exporter_id, if_index) DO UPDATE SET
					name = COALESCE(NULLIF(EXCLUDED.name, ''), interfaces.name),
					updated_at = now()`,
				flow.Exporter.String(), flow.OutIf, flow.OutIfName)
		}
	}
	return nil
}

func (w *FlowWriter) RecordCollectorDatagram(ctx context.Context, exporter netip.Addr, packets int, flows int, decodeErr error) {
	if !exporter.IsValid() {
		return
	}
	if decodeErr != nil {
		_, _ = w.postgres.ExecContext(ctx, `
			UPDATE exporters
			SET collector_packets = collector_packets + $2,
			    collector_errors = collector_errors + 1,
			    last_packet_at = now(),
			    last_error_at = now(),
			    last_error = $3,
			    status = CASE WHEN enabled THEN status ELSE 'disabled' END,
			    status_error = $3
			WHERE address = $1::inet`, exporter.String(), packets, decodeErr.Error())
		return
	}
	_, _ = w.postgres.ExecContext(ctx, `
		UPDATE exporters
		SET collector_packets = collector_packets + $2,
		    collector_flows = collector_flows + $3,
		    last_packet_at = now(),
		    last_error = '',
		    status_error = ''
		WHERE address = $1::inet`, exporter.String(), packets, flows)
}

func clickhouseIP(addr netip.Addr) string {
	if !addr.IsValid() {
		return "::"
	}
	if addr.Is4() {
		return fmt.Sprintf("::ffff:%s", addr.String())
	}
	return addr.String()
}
