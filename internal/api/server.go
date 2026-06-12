package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	_ "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/flowsentry/flowsentry/internal/auth"
	"github.com/flowsentry/flowsentry/internal/config"
	"github.com/flowsentry/flowsentry/internal/mitigate/policy"
	"github.com/go-chi/chi/v5"
	_ "github.com/jackc/pgx/v5/stdlib"
)

type Server struct {
	server     *http.Server
	postgres   *sql.DB
	clickhouse *sql.DB
	jwtSecret  []byte
	sessionTTL time.Duration
	mitigate   config.MitigateConfig
}

func NewServer(addr string, postgresDSN string, clickhouseDSN string, jwtSecret []byte, sessionTTL time.Duration, mitigate config.MitigateConfig) *Server {
	router := chi.NewRouter()
	postgres, _ := sql.Open("pgx", postgresDSN)
	clickhouse, _ := sql.Open("clickhouse", clickhouseDSN)
	api := &Server{
		postgres:   postgres,
		clickhouse: clickhouse,
		jwtSecret:  jwtSecret,
		sessionTTL: sessionTTL,
		mitigate:   mitigate,
	}
	router.Route("/api/v1", func(r chi.Router) {
		r.Post("/auth/login", api.login)
		r.Get("/auth/me", api.me)
		r.Get("/system/health", api.systemHealth)
		r.Get("/system/exporters/status", api.exporterStatus)
		r.Get("/system/onboarding", api.onboardingStatus)
		r.Get("/flows/top", api.topFlows)
		r.Get("/flows/timeseries", api.flowTimeseries)
		r.Get("/attacks", api.attacks)
		r.Get("/attacks/{id}", api.attackDetail)
		r.With(api.requireRole("operator")).Post("/attacks/{id}/ack", api.ackAttack)
		r.Get("/mitigations", api.mitigations)
		r.Get("/mitigations/{id}", api.mitigationDetail)
		r.Post("/attacks/{id}/mitigation-preview", api.attackMitigationPreview)
		r.Get("/mitigation/peers", api.mitigationPeers)
		r.With(api.requireRole("operator")).Post("/mitigations/{id}/execute", api.executeMitigation)
		r.With(api.requireRole("operator")).Delete("/mitigations/{id}", api.withdrawMitigation)
		r.Get("/customers", api.customers)
		r.With(api.requireRole("admin")).Post("/customers", api.createCustomer)
		r.With(api.requireRole("admin")).Delete("/customers/{id}", api.deleteCustomer)
		r.Get("/customers/{id}/prefixes", api.prefixes)
		r.With(api.requireRole("admin")).Post("/customers/{id}/prefixes", api.createPrefix)
		r.With(api.requireRole("admin")).Delete("/prefixes/{id}", api.deletePrefix)
		r.Get("/exporters", api.exporters)
		r.Get("/exporters/{id}", api.exporterDetail)
		r.Get("/exporters/{id}/interfaces", api.exporterInterfaces)
		r.With(api.requireRole("admin")).Post("/exporters", api.createExporter)
		r.With(api.requireRole("admin")).Delete("/exporters/{id}", api.deleteExporter)
		r.Get("/policies", api.policies)
		r.With(api.requireRole("admin")).Post("/policies", api.createPolicy)
		r.With(api.requireRole("admin")).Delete("/policies/{id}", api.deletePolicy)
		r.With(api.requireRole("operator")).Post("/dev/scenario", api.runScenario)
	})
	api.server = &http.Server{
		Addr:              addr,
		Handler:           router,
		ReadHeaderTimeout: 5 * time.Second,
	}
	return api
}

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	var id int64
	var email, passwordHash, role string
	err := s.postgres.QueryRowContext(r.Context(), `SELECT id, email, password_hash, role FROM users WHERE email = $1`, req.Email).
		Scan(&id, &email, &passwordHash, &role)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
		return
	}
	ok, err := auth.VerifyPassword(passwordHash, req.Password)
	if err != nil || !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
		return
	}
	token, expiresAt, err := auth.IssueToken(s.jwtSecret, s.sessionTTL, id, email, role)
	if err != nil {
		writeError(w, err)
		return
	}
	_, _ = s.postgres.ExecContext(r.Context(), `
		INSERT INTO audit_log (actor, action, object_type, object_id)
		VALUES ($1, 'login', 'user', $2)`, fmt.Sprintf("user:%d", id), fmt.Sprint(id))
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": token,
		"expires_at":   expiresAt.Format(time.RFC3339),
		"user":         map[string]any{"id": id, "email": email, "role": role},
	})
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	claims, ok := s.claimsFromRequest(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": claims.UserID, "email": claims.Email, "role": claims.Role})
}

func (s *Server) ListenAndServe(ctx context.Context) error {
	errCh := make(chan error, 1)
	go func() {
		errCh <- s.server.ListenAndServe()
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-errCh:
		return err
	}
}

func (s *Server) Shutdown(ctx context.Context) error {
	if s.postgres != nil {
		_ = s.postgres.Close()
	}
	if s.clickhouse != nil {
		_ = s.clickhouse.Close()
	}
	return s.server.Shutdown(ctx)
}

func (s *Server) systemHealth(w http.ResponseWriter, r *http.Request) {
	checks := map[string]string{"api": "ok"}
	status := "ok"
	if err := s.postgres.PingContext(r.Context()); err != nil {
		checks["postgres"] = err.Error()
		status = "degraded"
	} else {
		checks["postgres"] = "ok"
	}
	if err := s.clickhouse.PingContext(r.Context()); err != nil {
		checks["clickhouse"] = err.Error()
		status = "degraded"
	} else {
		checks["clickhouse"] = "ok"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":     status,
		"subsystems": checks,
	})
}

func (s *Server) exporterStatus(w http.ResponseWriter, r *http.Request) {
	rows, err := s.postgres.QueryContext(r.Context(), `
		SELECT e.name, e.address::text, e.enabled, e.status, COALESCE(e.status_error, ''),
		       e.last_seen_at, e.last_poll_at, e.collector_packets, e.collector_flows, e.collector_errors, COUNT(i.if_index) AS interfaces
		FROM exporters e
		LEFT JOIN interfaces i ON i.exporter_id = e.id
		GROUP BY e.id
		ORDER BY e.name`)
	if err != nil {
		writeError(w, err)
		return
	}
	defer func() { _ = rows.Close() }()
	var out []map[string]any
	for rows.Next() {
		var name, address, status, statusError string
		var enabled bool
		var interfaces int
		var collectorPackets, collectorFlows, collectorErrors int64
		var lastSeen, lastPoll sql.NullTime
		if err := rows.Scan(&name, &address, &enabled, &status, &statusError, &lastSeen, &lastPoll, &collectorPackets, &collectorFlows, &collectorErrors, &interfaces); err != nil {
			writeError(w, err)
			return
		}
		item := map[string]any{
			"name": name, "address": address, "enabled": enabled, "status": status,
			"status_error": statusError, "interfaces": interfaces,
			"collector_packets": collectorPackets, "collector_flows": collectorFlows, "collector_errors": collectorErrors,
		}
		if lastSeen.Valid {
			item["last_seen_at"] = lastSeen.Time.Format(time.RFC3339)
		}
		if lastPoll.Valid {
			item["last_poll_at"] = lastPoll.Time.Format(time.RFC3339)
		}
		out = append(out, item)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) topFlows(w http.ResponseWriter, r *http.Request) {
	by := r.URL.Query().Get("by")
	if by == "" {
		by = "dst"
	}
	limit := parseLimit(r, 20)
	expr, label := topExpression(by)
	query := fmt.Sprintf(`
		SELECT %s AS label, sum(bytes) AS bytes, sum(packets) AS packets, count() AS flows
		FROM flowsentry.flows
		WHERE time >= now() - INTERVAL 1 HOUR
		GROUP BY label
		ORDER BY bytes DESC
		LIMIT %d`, expr, limit)
	rows, err := s.clickhouse.QueryContext(r.Context(), query)
	if err != nil {
		writeError(w, err)
		return
	}
	defer func() { _ = rows.Close() }()
	var out []map[string]any
	for rows.Next() {
		var item string
		var bytes, packets, flows uint64
		if err := rows.Scan(&item, &bytes, &packets, &flows); err != nil {
			writeError(w, err)
			return
		}
		out = append(out, map[string]any{label: item, "bytes": bytes, "packets": packets, "flows": flows})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) flowTimeseries(w http.ResponseWriter, r *http.Request) {
	rows, err := s.clickhouse.QueryContext(r.Context(), `
		SELECT toStartOfMinute(time) AS minute, sum(bytes) * 8 / 60 AS bps, sum(packets) / 60 AS pps, count() / 60 AS fps
		FROM flowsentry.flows
		WHERE time >= now() - INTERVAL 1 HOUR
		GROUP BY minute
		ORDER BY minute`)
	if err != nil {
		writeError(w, err)
		return
	}
	defer func() { _ = rows.Close() }()
	var out []map[string]any
	for rows.Next() {
		var minute time.Time
		var bps, pps, fps float64
		if err := rows.Scan(&minute, &bps, &pps, &fps); err != nil {
			writeError(w, err)
			return
		}
		out = append(out, map[string]any{"time": minute.Format(time.RFC3339), "bps": bps, "pps": pps, "fps": fps})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) attacks(w http.ResponseWriter, r *http.Request) {
	rows, err := s.postgres.QueryContext(r.Context(), `
		SELECT id, started_at, ended_at, state, victim::text, vector, severity,
		       COALESCE(peak_pps, 0), COALESCE(peak_bps, 0), COALESCE(peak_fps, 0), COALESCE(uniq_sources, 0)
		FROM attack_events
		ORDER BY started_at DESC
		LIMIT 100`)
	if err != nil {
		writeError(w, err)
		return
	}
	defer func() { _ = rows.Close() }()
	writeAttackRows(w, rows)
}

func (s *Server) attackDetail(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.Atoi(chi.URLParam(r, "id"))
	row := s.postgres.QueryRowContext(r.Context(), `
		SELECT id, started_at, ended_at, state, victim::text, vector, severity,
		       COALESCE(peak_pps, 0), COALESCE(peak_bps, 0), COALESCE(peak_fps, 0), COALESCE(uniq_sources, 0), evidence::text
		FROM attack_events
		WHERE id = $1`, id)
	var ended sql.NullTime
	var item = map[string]any{}
	var started time.Time
	var evidence string
	var peakPPS, peakBPS, peakFPS, uniq int64
	var attackID int64
	var state, victim, vector, severity string
	if err := row.Scan(&attackID, &started, &ended, &state, &victim, &vector, &severity, &peakPPS, &peakBPS, &peakFPS, &uniq, &evidence); err != nil {
		writeError(w, err)
		return
	}
	item["id"] = attackID
	item["started_at"] = started.Format(time.RFC3339)
	if ended.Valid {
		item["ended_at"] = ended.Time.Format(time.RFC3339)
	}
	item["state"] = state
	item["victim"] = victim
	item["vector"] = vector
	item["severity"] = severity
	item["peak_pps"] = peakPPS
	item["peak_bps"] = peakBPS
	item["peak_fps"] = peakFPS
	item["uniq_sources"] = uniq
	item["evidence"] = json.RawMessage(evidence)
	writeJSON(w, http.StatusOK, item)
}

func (s *Server) ackAttack(w http.ResponseWriter, r *http.Request) {
	claims, _ := s.claimsFromRequest(r)
	id, _ := strconv.Atoi(chi.URLParam(r, "id"))
	result, err := s.postgres.ExecContext(r.Context(), `
		UPDATE attack_events
		SET state = 'acknowledged', acked_by = $1, acked_at = now()
		WHERE id = $2`, claims.UserID, id)
	if err != nil {
		writeError(w, err)
		return
	}
	affected, _ := result.RowsAffected()
	if affected == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "attack not found"})
		return
	}
	_, _ = s.postgres.ExecContext(r.Context(), `
		INSERT INTO audit_log (actor, action, object_type, object_id)
		VALUES ($1, 'attack.ack', 'attack_event', $2)`, fmt.Sprintf("user:%d", claims.UserID), fmt.Sprint(id))
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "state": "acknowledged"})
}

func (s *Server) mitigations(w http.ResponseWriter, r *http.Request) {
	rows, err := s.postgres.QueryContext(r.Context(), `
		SELECT id, COALESCE(attack_event_id, 0), kind, state, target::text, ttl::text, expires_at, created_by, created_at,
		       COALESCE(flowspec_match::text, '{}'), COALESCE(flowspec_action::text, '{}'),
		       COALESCE(array_to_json(communities)::text, '[]'), COALESCE(error, '')
		FROM mitigations
		ORDER BY created_at DESC
		LIMIT 100`)
	if err != nil {
		writeError(w, err)
		return
	}
	defer func() { _ = rows.Close() }()
	var out []map[string]any
	for rows.Next() {
		var id, attackID int64
		var kind, state, target, ttl, createdBy, match, action, communities, mitigationError string
		var expiresAt, createdAt time.Time
		if err := rows.Scan(&id, &attackID, &kind, &state, &target, &ttl, &expiresAt, &createdBy, &createdAt, &match, &action, &communities, &mitigationError); err != nil {
			writeError(w, err)
			return
		}
		out = append(out, map[string]any{
			"id": id, "attack_event_id": attackID, "kind": kind, "state": state, "target": target,
			"ttl": ttl, "expires_at": expiresAt.Format(time.RFC3339), "created_by": createdBy, "created_at": createdAt.Format(time.RFC3339),
			"flowspec_match": json.RawMessage(match), "flowspec_action": json.RawMessage(action), "communities": json.RawMessage(communities), "error": mitigationError,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) mitigationDetail(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.Atoi(chi.URLParam(r, "id"))
	row := s.postgres.QueryRowContext(r.Context(), `
		SELECT m.id, COALESCE(m.attack_event_id, 0), m.kind, m.state, m.target::text, m.ttl::text, m.expires_at,
		       m.created_by, m.created_at, m.withdrawn_at, COALESCE(m.flowspec_match::text, '{}'),
		       COALESCE(m.flowspec_action::text, '{}'), COALESCE(array_to_json(m.communities)::text, '[]'), COALESCE(m.error, ''),
		       COALESCE(a.victim::text, ''), COALESCE(a.vector, ''), COALESCE(a.severity, ''), COALESCE(a.evidence::text, '{}')
		FROM mitigations m
		LEFT JOIN attack_events a ON a.id = m.attack_event_id
		WHERE m.id = $1`, id)
	var mitigationID, attackID int64
	var kind, state, target, ttl, createdBy, match, action, communities, mitigationError string
	var victim, vector, severity, evidence string
	var expiresAt, createdAt time.Time
	var withdrawnAt sql.NullTime
	if err := row.Scan(&mitigationID, &attackID, &kind, &state, &target, &ttl, &expiresAt, &createdBy, &createdAt, &withdrawnAt, &match, &action, &communities, &mitigationError, &victim, &vector, &severity, &evidence); err != nil {
		writeError(w, err)
		return
	}
	item := map[string]any{
		"id": mitigationID, "attack_event_id": attackID, "kind": kind, "state": state, "target": target,
		"ttl": ttl, "expires_at": expiresAt.Format(time.RFC3339), "created_by": createdBy, "created_at": createdAt.Format(time.RFC3339),
		"flowspec_match": json.RawMessage(match), "flowspec_action": json.RawMessage(action), "communities": json.RawMessage(communities), "error": mitigationError,
		"attack": map[string]any{"victim": victim, "vector": vector, "severity": severity, "evidence": json.RawMessage(evidence)},
		"safety": s.mitigationSafety(r.Context(), target),
		"peers":  s.peerStatus(),
	}
	if withdrawnAt.Valid {
		item["withdrawn_at"] = withdrawnAt.Time.Format(time.RFC3339)
	}
	writeJSON(w, http.StatusOK, item)
}

func (s *Server) attackMitigationPreview(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.Atoi(chi.URLParam(r, "id"))
	row := s.postgres.QueryRowContext(r.Context(), `
		SELECT id, victim::text, vector, severity, COALESCE(peak_pps, 0), COALESCE(peak_bps, 0)
		FROM attack_events
		WHERE id = $1`, id)
	var attackID int64
	var peakPPS, peakBPS int64
	var victim, vector, severity string
	if err := row.Scan(&attackID, &victim, &vector, &severity, &peakPPS, &peakBPS); err != nil {
		writeError(w, err)
		return
	}
	target := hostPrefixForIP(victim)
	writeJSON(w, http.StatusOK, map[string]any{
		"attack_id": attackID, "target": target, "vector": vector, "severity": severity,
		"rtbh": s.routePayload(target, vector, peakPPS, peakBPS), "flowspec": s.flowspecPreview(victim, vector),
		"safety": s.mitigationSafety(r.Context(), target),
		"peers":  s.peerStatus(),
	})
}

func (s *Server) mitigationPeers(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled": s.mitigate.Enabled, "dry_run": s.mitigate.DryRun, "router_id": s.mitigate.RouterID,
		"local_asn": s.mitigate.LocalASN, "peers": s.peerStatus(),
	})
}

func (s *Server) executeMitigation(w http.ResponseWriter, r *http.Request) {
	claims, _ := s.claimsFromRequest(r)
	id, _ := strconv.Atoi(chi.URLParam(r, "id"))
	row := s.postgres.QueryRowContext(r.Context(), `
		SELECT m.target::text, m.kind, m.state, COALESCE(a.vector, ''), COALESCE(a.peak_pps, 0), COALESCE(a.peak_bps, 0)
		FROM mitigations m
		LEFT JOIN attack_events a ON a.id = m.attack_event_id
		WHERE m.id = $1`, id)
	var target, kind, state, vector string
	var peakPPS, peakBPS int64
	if err := row.Scan(&target, &kind, &state, &vector, &peakPPS, &peakBPS); err != nil {
		writeError(w, err)
		return
	}
	if state != "pending" && state != "dry_run" {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "mitigation is not executable from current state"})
		return
	}
	safety := s.mitigationSafety(r.Context(), target)
	if ok, _ := safety["ok"].(bool); !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "safety checks failed", "safety": safety})
		return
	}
	nextState := "dry_run"
	action := "mitigation.dry_run"
	if s.mitigate.Enabled && !s.mitigate.DryRun {
		nextState = "active"
		action = "mitigation.execute"
	}
	payload := s.routePayload(target, vector, peakPPS, peakBPS)
	encodedPayload, err := json.Marshal(payload)
	if err != nil {
		writeError(w, err)
		return
	}
	_, err = s.postgres.ExecContext(r.Context(), `
		UPDATE mitigations
		SET state = $2, flowspec_action = $3::jsonb, error = NULL
		WHERE id = $1`, id, nextState, string(encodedPayload))
	if err != nil {
		writeError(w, err)
		return
	}
	_, _ = s.postgres.ExecContext(r.Context(), `
		INSERT INTO audit_log (actor, action, object_type, object_id, detail)
		VALUES ($1, $2, 'mitigation', $3, $4::jsonb)`,
		fmt.Sprintf("user:%d", claims.UserID), action, fmt.Sprint(id), string(encodedPayload))
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "kind": kind, "state": nextState, "payload": payload, "peers": s.peerStatus()})
}

func (s *Server) withdrawMitigation(w http.ResponseWriter, r *http.Request) {
	claims, _ := s.claimsFromRequest(r)
	id, _ := strconv.Atoi(chi.URLParam(r, "id"))
	result, err := s.postgres.ExecContext(r.Context(), `
		UPDATE mitigations
		SET state = 'withdrawn', withdrawn_at = now()
		WHERE id = $1 AND state IN ('pending', 'active', 'dry_run')`, id)
	if err != nil {
		writeError(w, err)
		return
	}
	affected, _ := result.RowsAffected()
	if affected == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "mitigation not found or already closed"})
		return
	}
	_, _ = s.postgres.ExecContext(r.Context(), `
		INSERT INTO audit_log (actor, action, object_type, object_id)
		VALUES ($1, 'mitigation.withdraw', 'mitigation', $2)`, fmt.Sprintf("user:%d", claims.UserID), fmt.Sprint(id))
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "state": "withdrawn"})
}

func (s *Server) customers(w http.ResponseWriter, r *http.Request) {
	rows, err := s.postgres.QueryContext(r.Context(), `
		SELECT c.id, c.name, COALESCE(c.external_id, ''), COUNT(p.id) AS prefixes
		FROM customers c
		LEFT JOIN prefixes p ON p.customer_id = c.id
		GROUP BY c.id
		ORDER BY c.id`)
	if err != nil {
		writeError(w, err)
		return
	}
	defer func() { _ = rows.Close() }()
	var out []map[string]any
	for rows.Next() {
		var id int64
		var name, externalID string
		var prefixes int
		if err := rows.Scan(&id, &name, &externalID, &prefixes); err != nil {
			writeError(w, err)
			return
		}
		out = append(out, map[string]any{"id": id, "name": name, "external_id": externalID, "prefixes": prefixes})
	}
	writeJSON(w, http.StatusOK, out)
}

func writeAttackRows(w http.ResponseWriter, rows *sql.Rows) {
	var out []map[string]any
	for rows.Next() {
		var id int64
		var started time.Time
		var ended sql.NullTime
		var state, victim, vector, severity string
		var peakPPS, peakBPS, peakFPS, uniq int64
		if err := rows.Scan(&id, &started, &ended, &state, &victim, &vector, &severity, &peakPPS, &peakBPS, &peakFPS, &uniq); err != nil {
			writeError(w, err)
			return
		}
		item := map[string]any{
			"id": id, "started_at": started.Format(time.RFC3339), "state": state, "victim": victim, "vector": vector,
			"severity": severity, "peak_pps": peakPPS, "peak_bps": peakBPS, "peak_fps": peakFPS, "uniq_sources": uniq,
		}
		if ended.Valid {
			item["ended_at"] = ended.Time.Format(time.RFC3339)
		}
		out = append(out, item)
	}
	writeJSON(w, http.StatusOK, out)
}

func topExpression(by string) (string, string) {
	switch by {
	case "src":
		return "toString(src_addr)", "src"
	case "dst_port":
		return "toString(dst_port)", "dst_port"
	case "customer":
		return "toString(customer_id)", "customer"
	case "asn":
		return "toString(src_asn)", "asn"
	default:
		return "toString(dst_addr)", "dst"
	}
}

func (s *Server) peerStatus() []map[string]any {
	out := make([]map[string]any, 0, len(s.mitigate.Peers))
	for _, peer := range s.mitigate.Peers {
		state := "disabled"
		lastError := "mitigation disabled"
		if s.mitigate.Enabled && s.mitigate.DryRun {
			state = "dry_run"
			lastError = "dry-run mode: no BGP session opened"
		}
		if s.mitigate.Enabled && !s.mitigate.DryRun {
			state = "configured"
			lastError = "BGP execution adapter not connected in MVP"
		}
		out = append(out, map[string]any{
			"address": peer.Address, "asn": peer.ASN, "families": peer.Families,
			"state": state, "last_error": lastError,
		})
	}
	return out
}

func (s *Server) routePayload(target string, vector string, peakPPS int64, peakBPS int64) map[string]any {
	communities := []string{s.mitigate.RTBH.Community}
	communities = append(communities, s.mitigate.RTBH.UpstreamCommunities...)
	return map[string]any{
		"kind": "rtbh", "target": target, "next_hop": "discard",
		"communities": communities, "router_id": s.mitigate.RouterID, "local_asn": s.mitigate.LocalASN,
		"ttl_seconds": int64(s.mitigate.RTBH.DefaultTTL.Seconds()), "max_ttl_seconds": int64(s.mitigate.RTBH.MaxTTL.Seconds()),
		"dry_run": !s.mitigate.Enabled || s.mitigate.DryRun,
		"reason":  map[string]any{"vector": vector, "peak_pps": peakPPS, "peak_bps": peakBPS},
	}
}

func (s *Server) flowspecPreview(victim string, vector string) map[string]any {
	match := map[string]any{"dst_prefix": hostPrefixForIP(victim)}
	action := map[string]any{"traffic_rate": 0, "terminal": true}
	switch vector {
	case "udp_amp_dns":
		match["protocol"] = "udp"
		match["src_port"] = 53
	case "udp_amp_ntp":
		match["protocol"] = "udp"
		match["src_port"] = 123
	case "udp_amp_snmp":
		match["protocol"] = "udp"
		match["src_port"] = 161
	case "syn_flood":
		match["protocol"] = "tcp"
		match["tcp_flags"] = "syn"
	default:
		match["protocol"] = "any"
	}
	return map[string]any{"enabled": s.mitigate.Flowspec.Enabled, "match": match, "action": action, "dry_run": !s.mitigate.Enabled || s.mitigate.DryRun}
}

func (s *Server) mitigationSafety(ctx context.Context, target string) map[string]any {
	var active int
	_ = s.postgres.QueryRowContext(ctx, `SELECT COUNT(*) FROM mitigations WHERE kind = 'rtbh' AND state IN ('pending', 'active')`).Scan(&active)
	infra, _ := s.infrastructurePrefixes(ctx)
	parsed, err := netip.ParsePrefix(target)
	checks := []map[string]any{}
	ok := true
	if err != nil {
		return map[string]any{"ok": false, "checks": []map[string]any{{"name": "target_parse", "ok": false, "detail": err.Error()}}}
	}
	checks = append(checks, map[string]any{"name": "target_host_prefix", "ok": (parsed.Addr().Is4() && parsed.Bits() == 32) || (parsed.Addr().Is6() && parsed.Bits() == 128), "detail": target})
	checks = append(checks, map[string]any{"name": "max_concurrent", "ok": s.mitigate.RTBH.MaxConcurrent == 0 || active < s.mitigate.RTBH.MaxConcurrent, "detail": fmt.Sprintf("%d/%d active", active, s.mitigate.RTBH.MaxConcurrent)})
	err = policy.ValidateRTBH(parsed, policy.SafetyConfig{MaxConcurrentBlackholes: s.mitigate.RTBH.MaxConcurrent, ActiveBlackholes: active, InfrastructurePrefixes: infra})
	if err != nil {
		ok = false
		checks = append(checks, map[string]any{"name": "policy", "ok": false, "detail": err.Error()})
	} else {
		checks = append(checks, map[string]any{"name": "policy", "ok": true, "detail": "rtbh target accepted"})
	}
	return map[string]any{"ok": ok, "checks": checks}
}

func (s *Server) infrastructurePrefixes(ctx context.Context) ([]netip.Prefix, error) {
	rows, err := s.postgres.QueryContext(ctx, `SELECT cidr::text FROM prefixes WHERE is_infrastructure`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []netip.Prefix
	for rows.Next() {
		var cidr string
		if err := rows.Scan(&cidr); err != nil {
			return nil, err
		}
		prefix, err := netip.ParsePrefix(cidr)
		if err == nil {
			out = append(out, prefix)
		}
	}
	return out, rows.Err()
}

func hostPrefixForIP(value string) string {
	addr, err := netip.ParseAddr(value)
	if err != nil {
		if prefix, err := netip.ParsePrefix(value); err == nil {
			addr = prefix.Addr()
		} else {
			return value
		}
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return addr.String() + "/32"
	}
	return addr.String() + "/128"
}

func parseLimit(r *http.Request, fallback int) int {
	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil || limit <= 0 || limit > 100 {
		return fallback
	}
	return limit
}

func (s *Server) requireRole(role string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := s.claimsFromRequest(r)
			if !ok {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
			if !roleAllowed(claims.Role, role) {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func (s *Server) claimsFromRequest(r *http.Request) (auth.Claims, bool) {
	header := r.Header.Get("Authorization")
	tokenValue, ok := strings.CutPrefix(header, "Bearer ")
	if !ok || tokenValue == "" {
		return auth.Claims{}, false
	}
	claims, err := auth.ParseToken(s.jwtSecret, tokenValue)
	return claims, err == nil
}

func roleAllowed(actual string, required string) bool {
	order := map[string]int{"viewer": 1, "operator": 2, "admin": 3}
	return order[actual] >= order[required]
}

func writeError(w http.ResponseWriter, err error) {
	writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
