package runtime

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/netip"
	"time"

	"github.com/flowsentry/flowsentry/internal/config"
	"github.com/flowsentry/flowsentry/internal/detect/signature"
	"github.com/flowsentry/flowsentry/internal/mitigate/policy"
	"github.com/rs/zerolog"
)

type Detector struct {
	cfg        config.Config
	postgres   *sql.DB
	clickhouse *sql.DB
	prefixes   *PrefixCache
	log        zerolog.Logger
}

type detectionCandidate struct {
	victim          string
	customerID      uint32
	pps             uint64
	bps             uint64
	fps             uint64
	uniqSources     uint64
	udpPPS          uint64
	icmpPPS         uint64
	synCount        uint64
	ackCount        uint64
	dominantSrcPort uint16
	dominantPortPPS uint64
}

func NewDetector(cfg config.Config, postgres *sql.DB, clickhouse *sql.DB, prefixes *PrefixCache, log zerolog.Logger) *Detector {
	return &Detector{cfg: cfg, postgres: postgres, clickhouse: clickhouse, prefixes: prefixes, log: log}
}

func (d *Detector) Run(ctx context.Context) error {
	if !d.cfg.Detect.Enabled {
		<-ctx.Done()
		return ctx.Err()
	}
	interval := d.cfg.Detect.EvalInterval
	if interval <= 0 {
		interval = 5 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	if err := d.evaluate(ctx); err != nil {
		d.log.Warn().Err(err).Msg("initial detection evaluation failed")
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if err := d.evaluate(ctx); err != nil {
				d.log.Warn().Err(err).Msg("detection evaluation failed")
			}
		}
	}
}

func (d *Detector) evaluate(ctx context.Context) error {
	candidates, err := d.candidates(ctx)
	if err != nil {
		return err
	}
	seen := map[string]struct{}{}
	for _, candidate := range candidates {
		snapshot := signature.Snapshot{
			PPS: candidate.pps, UDPPS: candidate.udpPPS, ICMPPS: candidate.icmpPPS,
			SYNCount: candidate.synCount, ACKCount: candidate.ackCount,
			DominantSrcPort: candidate.dominantSrcPort, DominantPortPPS: candidate.dominantPortPPS,
			ThresholdBreached: candidate.pps >= uint64(d.cfg.Detect.MinAttackPPS),
			MinAttackPPS:      uint64(d.cfg.Detect.MinAttackPPS),
			SYNRatio:          5,
		}
		vector, ok := signature.Classify(snapshot)
		if !ok {
			continue
		}
		seen[candidate.victim] = struct{}{}
		attackID, created, err := d.upsertAttack(ctx, candidate, string(vector))
		if err != nil {
			return err
		}
		if created {
			d.log.Info().Int64("attack_id", attackID).Str("victim", candidate.victim).Str("vector", string(vector)).Msg("attack detected")
			if err := d.ensureDryRunMitigation(ctx, attackID, candidate, string(vector)); err != nil {
				d.log.Warn().Err(err).Int64("attack_id", attackID).Msg("dry-run mitigation creation failed")
			}
		}
	}
	return d.endStaleAttacks(ctx, seen)
}

func (d *Detector) candidates(ctx context.Context) ([]detectionCandidate, error) {
	windowSeconds := int(d.cfg.Detect.WindowShort.Seconds())
	if windowSeconds <= 0 {
		windowSeconds = 10
	}
	rows, err := d.clickhouse.QueryContext(ctx, fmt.Sprintf(`
		SELECT
			toString(dst_addr) AS victim,
			customer_id,
			toUInt64(sum(packets) / %d) AS pps,
			toUInt64(sum(bytes) * 8 / %d) AS bps,
			toUInt64(count() / %d) AS fps,
			toUInt64(uniqCombined(12)(src_addr)) AS uniq_sources,
			toUInt64(sumIf(packets, proto = 17) / %d) AS udp_pps,
			toUInt64(sumIf(packets, proto = 1 OR proto = 58) / %d) AS icmp_pps,
			toUInt64(sumIf(packets, proto = 6 AND bitAnd(tcp_flags, 2) = 2) / %d) AS syn_count,
			toUInt64(sumIf(packets, proto = 6 AND bitAnd(tcp_flags, 16) = 16) / %d) AS ack_count,
			argMax(src_port, packets) AS dominant_src_port,
			toUInt64(max(packets) / %d) AS dominant_port_pps
		FROM flowsentry.flows
		WHERE time >= now() - INTERVAL %d SECOND
		GROUP BY dst_addr, customer_id
		HAVING pps >= %d
		ORDER BY pps DESC
		LIMIT 50`,
		windowSeconds, windowSeconds, windowSeconds, windowSeconds, windowSeconds, windowSeconds, windowSeconds, windowSeconds, windowSeconds, d.cfg.Detect.MinAttackPPS))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []detectionCandidate
	for rows.Next() {
		var candidate detectionCandidate
		if err := rows.Scan(
			&candidate.victim, &candidate.customerID, &candidate.pps, &candidate.bps, &candidate.fps, &candidate.uniqSources,
			&candidate.udpPPS, &candidate.icmpPPS, &candidate.synCount, &candidate.ackCount,
			&candidate.dominantSrcPort, &candidate.dominantPortPPS,
		); err != nil {
			return nil, err
		}
		candidate.victim = normalizeIPString(candidate.victim)
		out = append(out, candidate)
	}
	return out, rows.Err()
}

func (d *Detector) upsertAttack(ctx context.Context, candidate detectionCandidate, vector string) (int64, bool, error) {
	evidence, err := json.Marshal(map[string]any{
		"source":            "detector",
		"window":            d.cfg.Detect.WindowShort.String(),
		"dominant_src_port": candidate.dominantSrcPort,
		"dominant_port_pps": candidate.dominantPortPPS,
		"udp_pps":           candidate.udpPPS,
		"syn_packets":       candidate.synCount,
		"ack_packets":       candidate.ackCount,
	})
	if err != nil {
		return 0, false, err
	}
	targetPrefix := hostPrefix(candidate.victim)
	var existingID int64
	err = d.postgres.QueryRowContext(ctx, `
		SELECT id FROM attack_events
		WHERE victim = $1::inet AND state = 'active'
		ORDER BY started_at DESC LIMIT 1`, candidate.victim).Scan(&existingID)
	if err == nil {
		_, err = d.postgres.ExecContext(ctx, `
			UPDATE attack_events
			SET peak_pps = GREATEST(COALESCE(peak_pps, 0), $2),
			    peak_bps = GREATEST(COALESCE(peak_bps, 0), $3),
			    peak_fps = GREATEST(COALESCE(peak_fps, 0), $4),
			    uniq_sources = GREATEST(COALESCE(uniq_sources, 0), $5),
			    evidence = $6::jsonb
			WHERE id = $1`, existingID, candidate.pps, candidate.bps, candidate.fps, candidate.uniqSources, string(evidence))
		return existingID, false, err
	}
	if err != sql.ErrNoRows {
		return 0, false, err
	}
	var id int64
	err = d.postgres.QueryRowContext(ctx, `
		INSERT INTO attack_events
		(started_at, state, victim, victim_prefix, customer_id, vector, severity,
		 peak_pps, peak_bps, peak_fps, uniq_sources, evidence)
		VALUES (now(), 'active', $1::inet, $2::cidr, NULLIF($3, 0), $4, $5, $6, $7, $8, $9, $10::jsonb)
		RETURNING id`,
		candidate.victim, targetPrefix, candidate.customerID, vector, severity(candidate.bps), candidate.pps, candidate.bps, candidate.fps, candidate.uniqSources, string(evidence),
	).Scan(&id)
	return id, true, err
}

func (d *Detector) ensureDryRunMitigation(ctx context.Context, attackID int64, candidate detectionCandidate, vector string) error {
	var exists bool
	if err := d.postgres.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM mitigations WHERE attack_event_id = $1)`, attackID).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return nil
	}
	target, err := netip.ParsePrefix(hostPrefix(candidate.victim))
	if err != nil {
		return err
	}
	active, err := activeBlackholes(ctx, d.postgres)
	if err != nil {
		return err
	}
	if err := policy.ValidateRTBH(target, policy.SafetyConfig{
		MaxConcurrentBlackholes: d.cfg.Mitigate.RTBH.MaxConcurrent,
		ActiveBlackholes:        active,
		InfrastructurePrefixes:  d.prefixes.InfrastructurePrefixes(),
	}); err != nil {
		_, _ = d.postgres.ExecContext(ctx, `
			INSERT INTO audit_log (actor, action, object_type, object_id, detail)
			VALUES ('auto:detector', 'mitigation.blocked', 'attack_event', $1, $2::jsonb)`,
			fmt.Sprint(attackID), fmt.Sprintf(`{"reason":%q}`, err.Error()))
		return err
	}
	state := "dry_run"
	if d.cfg.Mitigate.Enabled && !d.cfg.Mitigate.DryRun {
		state = "pending"
	}
	payload, err := json.Marshal(map[string]any{
		"router_id": d.cfg.Mitigate.RouterID,
		"community": d.cfg.Mitigate.RTBH.Community,
		"reason":    vector,
		"dry_run":   state == "dry_run",
	})
	if err != nil {
		return err
	}
	_, err = d.postgres.ExecContext(ctx, `
		INSERT INTO mitigations
		(attack_event_id, kind, state, target, flowspec_match, flowspec_action, communities, ttl, expires_at, created_by)
		VALUES ($1, 'rtbh', $2, $3::cidr, NULL, $4::jsonb, ARRAY[$5], $6::interval, now() + $6::interval, 'auto:detector')`,
		attackID, state, target.String(), string(payload), d.cfg.Mitigate.RTBH.Community, intervalLiteral(d.cfg.Mitigate.RTBH.DefaultTTL),
	)
	if err != nil {
		return err
	}
	_, _ = d.postgres.ExecContext(ctx, `
		INSERT INTO audit_log (actor, action, object_type, object_id, detail)
		VALUES ('auto:detector', 'mitigation.dry_run', 'attack_event', $1, $2::jsonb)`,
		fmt.Sprint(attackID), string(payload))
	return nil
}

func (d *Detector) endStaleAttacks(ctx context.Context, seen map[string]struct{}) error {
	rows, err := d.postgres.QueryContext(ctx, `SELECT id, victim::text FROM attack_events WHERE state = 'active'`)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	hold := d.cfg.Detect.EndHold
	if hold <= 0 {
		hold = 2 * time.Minute
	}
	for rows.Next() {
		var id int64
		var victim string
		if err := rows.Scan(&id, &victim); err != nil {
			return err
		}
		if _, ok := seen[victim]; ok {
			continue
		}
		_, err := d.postgres.ExecContext(ctx, `
			UPDATE attack_events
			SET state = 'ended', ended_at = now()
			WHERE id = $1
			  AND started_at < now() - $2::interval
			  AND state = 'active'`, id, hold.String())
		if err != nil {
			return err
		}
	}
	return rows.Err()
}

func activeBlackholes(ctx context.Context, db *sql.DB) (int, error) {
	var count int
	err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM mitigations WHERE kind = 'rtbh' AND state IN ('pending', 'active', 'dry_run')`).Scan(&count)
	return count, err
}

func severity(bps uint64) string {
	switch {
	case bps >= 1_000_000_000:
		return "critical"
	case bps >= 100_000_000:
		return "warning"
	default:
		return "info"
	}
}

func intervalLiteral(duration time.Duration) string {
	if duration <= 0 {
		duration = time.Hour
	}
	return fmt.Sprintf("%d seconds", int64(duration.Seconds()))
}

func hostPrefix(addr string) string {
	parsed, err := netip.ParseAddr(addr)
	if err != nil {
		return addr + "/32"
	}
	parsed = parsed.Unmap()
	if parsed.Is4() {
		return parsed.String() + "/32"
	}
	return parsed.String() + "/128"
}

func normalizeIPString(addr string) string {
	parsed, err := netip.ParseAddr(addr)
	if err != nil {
		return addr
	}
	return parsed.Unmap().String()
}
