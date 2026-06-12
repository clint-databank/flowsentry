package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/flowsentry/flowsentry/internal/auth"
	"github.com/go-chi/chi/v5"
)

type customerRequest struct {
	Name       string `json:"name"`
	ExternalID string `json:"external_id"`
}

type prefixRequest struct {
	CIDR             string `json:"cidr"`
	Description      string `json:"description"`
	IsInfrastructure bool   `json:"is_infrastructure"`
}

type exporterRequest struct {
	Name          string            `json:"name"`
	Address       string            `json:"address"`
	Site          string            `json:"site"`
	Description   string            `json:"description"`
	FlowProtocol  string            `json:"flow_protocol"`
	FlowPort      int               `json:"flow_port"`
	SamplingRate  int               `json:"sampling_rate"`
	SNMPVersion   string            `json:"snmp_version"`
	SNMPPort      int               `json:"snmp_port"`
	SNMPCommunity string            `json:"snmp_community"`
	SNMPV3        map[string]string `json:"snmp_v3"`
	Enabled       bool              `json:"enabled"`
}

type policyRequest struct {
	Name       string         `json:"name"`
	Scope      string         `json:"scope"`
	CustomerID int64          `json:"customer_id"`
	Prefix     string         `json:"prefix"`
	Thresholds map[string]any `json:"thresholds"`
	Action     string         `json:"action"`
	Enabled    bool           `json:"enabled"`
}

func (s *Server) prefixes(w http.ResponseWriter, r *http.Request) {
	customerID, _ := strconv.Atoi(chi.URLParam(r, "id"))
	rows, err := s.postgres.QueryContext(r.Context(), `
		SELECT id, cidr::text, COALESCE(description, ''), is_infrastructure
		FROM prefixes
		WHERE customer_id = $1
		ORDER BY cidr`, customerID)
	if err != nil {
		writeError(w, err)
		return
	}
	defer func() { _ = rows.Close() }()
	var out []map[string]any
	for rows.Next() {
		var id int64
		var cidr, description string
		var infra bool
		if err := rows.Scan(&id, &cidr, &description, &infra); err != nil {
			writeError(w, err)
			return
		}
		out = append(out, map[string]any{"id": id, "cidr": cidr, "description": description, "is_infrastructure": infra})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) createCustomer(w http.ResponseWriter, r *http.Request) {
	claims, _ := s.claimsFromRequest(r)
	var req customerRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name is required"})
		return
	}
	var id int64
	err := s.postgres.QueryRowContext(r.Context(), `
		INSERT INTO customers (name, external_id)
		VALUES ($1, NULLIF($2, ''))
		RETURNING id`, req.Name, req.ExternalID).Scan(&id)
	if err != nil {
		writeError(w, err)
		return
	}
	s.audit(r, claims, "customer.create", "customer", id)
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "name": req.Name, "external_id": req.ExternalID})
}

func (s *Server) deleteCustomer(w http.ResponseWriter, r *http.Request) {
	claims, _ := s.claimsFromRequest(r)
	id := pathID(r)
	result, err := s.postgres.ExecContext(r.Context(), `DELETE FROM customers WHERE id = $1`, id)
	if err != nil {
		writeError(w, err)
		return
	}
	if !writeAffected(w, result, "customer not found") {
		return
	}
	s.audit(r, claims, "customer.delete", "customer", id)
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "deleted": true})
}

func (s *Server) createPrefix(w http.ResponseWriter, r *http.Request) {
	claims, _ := s.claimsFromRequest(r)
	customerID := pathID(r)
	var req prefixRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	var id int64
	err := s.postgres.QueryRowContext(r.Context(), `
		INSERT INTO prefixes (cidr, customer_id, description, is_infrastructure)
		VALUES ($1::cidr, $2, NULLIF($3, ''), $4)
		RETURNING id`, req.CIDR, customerID, req.Description, req.IsInfrastructure).Scan(&id)
	if err != nil {
		writeError(w, err)
		return
	}
	s.audit(r, claims, "prefix.create", "prefix", id)
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "cidr": req.CIDR})
}

func (s *Server) deletePrefix(w http.ResponseWriter, r *http.Request) {
	claims, _ := s.claimsFromRequest(r)
	id := pathID(r)
	result, err := s.postgres.ExecContext(r.Context(), `DELETE FROM prefixes WHERE id = $1`, id)
	if err != nil {
		writeError(w, err)
		return
	}
	if !writeAffected(w, result, "prefix not found") {
		return
	}
	s.audit(r, claims, "prefix.delete", "prefix", id)
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "deleted": true})
}

func (s *Server) exporters(w http.ResponseWriter, r *http.Request) {
	rows, err := s.postgres.QueryContext(r.Context(), `
		SELECT id, name, address::text, site, description, flow_protocol, flow_port, sampling_rate,
		       snmp_version, snmp_port, COALESCE(snmp_community, ''), COALESCE(snmp_v3::text, '{}'), enabled,
		       status, COALESCE(status_error, ''), last_seen_at, last_poll_at,
		       collector_packets, collector_flows, collector_errors, last_packet_at, last_error_at, COALESCE(last_error, '')
		FROM exporters
		ORDER BY name`)
	if err != nil {
		writeError(w, err)
		return
	}
	defer func() { _ = rows.Close() }()
	var out []map[string]any
	for rows.Next() {
		var id int64
		var collectorPackets, collectorFlows, collectorErrors int64
		var flowPort, samplingRate, snmpPort int
		var name, address, site, description, flowProtocol, version, community, snmpV3, status, statusError, lastError string
		var enabled bool
		var lastSeen, lastPoll, lastPacket, lastErrorAt sql.NullTime
		if err := rows.Scan(
			&id, &name, &address, &site, &description, &flowProtocol, &flowPort, &samplingRate,
			&version, &snmpPort, &community, &snmpV3, &enabled, &status, &statusError, &lastSeen, &lastPoll,
			&collectorPackets, &collectorFlows, &collectorErrors, &lastPacket, &lastErrorAt, &lastError,
		); err != nil {
			writeError(w, err)
			return
		}
		item := map[string]any{
			"id": id, "name": name, "address": address, "site": site, "description": description,
			"flow_protocol": flowProtocol, "flow_port": flowPort, "sampling_rate": samplingRate,
			"snmp_version": version, "snmp_port": snmpPort, "snmp_community": community,
			"snmp_v3": json.RawMessage(snmpV3), "enabled": enabled,
			"status": status, "status_error": statusError,
			"collector_packets": collectorPackets, "collector_flows": collectorFlows, "collector_errors": collectorErrors,
			"last_error": lastError,
		}
		if lastSeen.Valid {
			item["last_seen_at"] = lastSeen.Time.Format(time.RFC3339)
		}
		if lastPoll.Valid {
			item["last_poll_at"] = lastPoll.Time.Format(time.RFC3339)
		}
		if lastPacket.Valid {
			item["last_packet_at"] = lastPacket.Time.Format(time.RFC3339)
		}
		if lastErrorAt.Valid {
			item["last_error_at"] = lastErrorAt.Time.Format(time.RFC3339)
		}
		out = append(out, item)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) exporterDetail(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	row := s.postgres.QueryRowContext(r.Context(), `
		SELECT id, name, address::text, site, description, flow_protocol, flow_port, sampling_rate,
		       snmp_version, snmp_port, COALESCE(snmp_community, ''), COALESCE(snmp_v3::text, '{}'), enabled,
		       status, COALESCE(status_error, ''), last_seen_at, last_poll_at,
		       collector_packets, collector_flows, collector_errors, last_packet_at, last_error_at, COALESCE(last_error, '')
		FROM exporters
		WHERE id = $1`, id)
	var exporterID, collectorPackets, collectorFlows, collectorErrors int64
	var flowPort, samplingRate, snmpPort int
	var name, address, site, description, flowProtocol, version, community, snmpV3, status, statusError, lastError string
	var enabled bool
	var lastSeen, lastPoll, lastPacket, lastErrorAt sql.NullTime
	if err := row.Scan(
		&exporterID, &name, &address, &site, &description, &flowProtocol, &flowPort, &samplingRate,
		&version, &snmpPort, &community, &snmpV3, &enabled, &status, &statusError, &lastSeen, &lastPoll,
		&collectorPackets, &collectorFlows, &collectorErrors, &lastPacket, &lastErrorAt, &lastError,
	); err != nil {
		writeError(w, err)
		return
	}
	item := map[string]any{
		"id": exporterID, "name": name, "address": address, "site": site, "description": description,
		"flow_protocol": flowProtocol, "flow_port": flowPort, "sampling_rate": samplingRate,
		"snmp_version": version, "snmp_port": snmpPort, "snmp_community": community,
		"snmp_v3": json.RawMessage(snmpV3), "enabled": enabled,
		"status": status, "status_error": statusError,
		"collector_packets": collectorPackets, "collector_flows": collectorFlows, "collector_errors": collectorErrors,
		"last_error": lastError,
	}
	if lastSeen.Valid {
		item["last_seen_at"] = lastSeen.Time.Format(time.RFC3339)
	}
	if lastPoll.Valid {
		item["last_poll_at"] = lastPoll.Time.Format(time.RFC3339)
	}
	if lastPacket.Valid {
		item["last_packet_at"] = lastPacket.Time.Format(time.RFC3339)
	}
	if lastErrorAt.Valid {
		item["last_error_at"] = lastErrorAt.Time.Format(time.RFC3339)
	}
	writeJSON(w, http.StatusOK, item)
}

func (s *Server) exporterInterfaces(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	rows, err := s.postgres.QueryContext(r.Context(), `
		SELECT if_index, COALESCE(name, ''), COALESCE(alias, ''), COALESCE(speed_bps, 0), updated_at
		FROM interfaces
		WHERE exporter_id = $1
		ORDER BY if_index`, id)
	if err != nil {
		writeError(w, err)
		return
	}
	defer func() { _ = rows.Close() }()
	var out []map[string]any
	for rows.Next() {
		var ifIndex int
		var name, alias string
		var speed int64
		var updatedAt time.Time
		if err := rows.Scan(&ifIndex, &name, &alias, &speed, &updatedAt); err != nil {
			writeError(w, err)
			return
		}
		out = append(out, map[string]any{
			"if_index": ifIndex, "name": name, "alias": alias, "speed_bps": speed,
			"updated_at": updatedAt.Format(time.RFC3339),
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) onboardingStatus(w http.ResponseWriter, r *http.Request) {
	rows, err := s.postgres.QueryContext(r.Context(), `
		SELECT e.id, e.name, e.address::text, e.enabled, e.status, COALESCE(e.status_error, ''),
		       e.last_seen_at, e.last_poll_at, e.collector_packets, e.collector_flows, e.collector_errors,
		       e.last_packet_at, COALESCE(e.last_error, ''), COUNT(i.if_index) AS interfaces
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
		var id, collectorPackets, collectorFlows, collectorErrors int64
		var interfaces int
		var name, address, status, statusError, lastError string
		var enabled bool
		var lastSeen, lastPoll, lastPacket sql.NullTime
		if err := rows.Scan(
			&id, &name, &address, &enabled, &status, &statusError, &lastSeen, &lastPoll,
			&collectorPackets, &collectorFlows, &collectorErrors, &lastPacket, &lastError, &interfaces,
		); err != nil {
			writeError(w, err)
			return
		}
		checks := []map[string]any{
			{"name": "device_enabled", "ok": enabled, "detail": boolDetail(enabled, "enabled", "disabled")},
			{"name": "collector_reachable", "ok": collectorPackets > 0, "detail": fmt.Sprintf("%d datagrams received", collectorPackets)},
			{"name": "flows_decoded", "ok": collectorFlows > 0, "detail": fmt.Sprintf("%d flows decoded", collectorFlows)},
			{"name": "snmp_or_interfaces", "ok": interfaces > 0, "detail": fmt.Sprintf("%d interfaces learned", interfaces)},
			{"name": "decode_errors_clear", "ok": lastError == "", "detail": firstString(lastError, "no current decode error")},
		}
		item := map[string]any{
			"id": id, "name": name, "address": address, "enabled": enabled, "status": status,
			"status_error": statusError, "collector_packets": collectorPackets, "collector_flows": collectorFlows,
			"collector_errors": collectorErrors, "interfaces": interfaces, "last_error": lastError, "checks": checks,
		}
		if lastSeen.Valid {
			item["last_seen_at"] = lastSeen.Time.Format(time.RFC3339)
		}
		if lastPoll.Valid {
			item["last_poll_at"] = lastPoll.Time.Format(time.RFC3339)
		}
		if lastPacket.Valid {
			item["last_packet_at"] = lastPacket.Time.Format(time.RFC3339)
		}
		out = append(out, item)
	}
	writeJSON(w, http.StatusOK, out)
}

func boolDetail(ok bool, yes string, no string) string {
	if ok {
		return yes
	}
	return no
}

func firstString(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func (s *Server) createExporter(w http.ResponseWriter, r *http.Request) {
	claims, _ := s.claimsFromRequest(r)
	var req exporterRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Name == "" || req.Address == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name and address are required"})
		return
	}
	if req.FlowProtocol == "" {
		req.FlowProtocol = "netflow_v9"
	}
	if req.FlowPort == 0 {
		req.FlowPort = 2055
	}
	if req.SamplingRate == 0 {
		req.SamplingRate = 1
	}
	if req.SNMPVersion == "" {
		req.SNMPVersion = "2c"
	}
	if req.SNMPPort == 0 {
		req.SNMPPort = 161
	}
	snmpV3, err := json.Marshal(req.SNMPV3)
	if err != nil {
		writeError(w, err)
		return
	}
	var id int64
	err = s.postgres.QueryRowContext(r.Context(), `
		INSERT INTO exporters (
			name, address, site, description, flow_protocol, flow_port, sampling_rate,
			snmp_version, snmp_port, snmp_community, snmp_v3, enabled
		)
		VALUES ($1, $2::inet, $3, $4, $5, $6, $7, $8, $9, NULLIF($10, ''), $11::jsonb, $12)
		ON CONFLICT (address) DO UPDATE SET
			name = EXCLUDED.name,
			site = EXCLUDED.site,
			description = EXCLUDED.description,
			flow_protocol = EXCLUDED.flow_protocol,
			flow_port = EXCLUDED.flow_port,
			sampling_rate = EXCLUDED.sampling_rate,
			snmp_version = EXCLUDED.snmp_version,
			snmp_port = EXCLUDED.snmp_port,
			snmp_community = EXCLUDED.snmp_community,
			snmp_v3 = EXCLUDED.snmp_v3,
			enabled = EXCLUDED.enabled
		RETURNING id`,
		req.Name, req.Address, req.Site, req.Description, req.FlowProtocol, req.FlowPort, req.SamplingRate,
		req.SNMPVersion, req.SNMPPort, req.SNMPCommunity, string(snmpV3), req.Enabled,
	).Scan(&id)
	if err != nil {
		writeError(w, err)
		return
	}
	s.audit(r, claims, "exporter.upsert", "exporter", id)
	writeJSON(w, http.StatusCreated, map[string]any{"id": id})
}

func (s *Server) deleteExporter(w http.ResponseWriter, r *http.Request) {
	claims, _ := s.claimsFromRequest(r)
	id := pathID(r)
	result, err := s.postgres.ExecContext(r.Context(), `DELETE FROM exporters WHERE id = $1`, id)
	if err != nil {
		writeError(w, err)
		return
	}
	if !writeAffected(w, result, "exporter not found") {
		return
	}
	s.audit(r, claims, "exporter.delete", "exporter", id)
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "deleted": true})
}

func (s *Server) policies(w http.ResponseWriter, r *http.Request) {
	rows, err := s.postgres.QueryContext(r.Context(), `
		SELECT id, name, scope, COALESCE(customer_id, 0), COALESCE(prefix::text, ''), thresholds::text, action, enabled, updated_at
		FROM detection_policies
		ORDER BY id`)
	if err != nil {
		writeError(w, err)
		return
	}
	defer func() { _ = rows.Close() }()
	var out []map[string]any
	for rows.Next() {
		var id, customerID int64
		var name, scope, prefix, thresholds, action string
		var enabled bool
		var updatedAt time.Time
		if err := rows.Scan(&id, &name, &scope, &customerID, &prefix, &thresholds, &action, &enabled, &updatedAt); err != nil {
			writeError(w, err)
			return
		}
		out = append(out, map[string]any{
			"id": id, "name": name, "scope": scope, "customer_id": customerID, "prefix": prefix,
			"thresholds": json.RawMessage(thresholds), "action": action, "enabled": enabled, "updated_at": updatedAt.Format(time.RFC3339),
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) createPolicy(w http.ResponseWriter, r *http.Request) {
	claims, _ := s.claimsFromRequest(r)
	var req policyRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Scope == "" {
		req.Scope = "global"
	}
	if req.Action == "" {
		req.Action = "alert"
	}
	if req.Thresholds == nil {
		req.Thresholds = map[string]any{"pps": 100000, "bps": 2000000000, "fps": 20000, "uniq_src": 5000, "baseline_sigma": 4, "syn_ratio": 5}
	}
	thresholds, err := json.Marshal(req.Thresholds)
	if err != nil {
		writeError(w, err)
		return
	}
	var id int64
	err = s.postgres.QueryRowContext(r.Context(), `
		INSERT INTO detection_policies (name, scope, customer_id, prefix, thresholds, action, enabled, updated_at)
		VALUES ($1, $2, NULLIF($3, 0), NULLIF($4, '')::cidr, $5::jsonb, $6, $7, now())
		RETURNING id`, req.Name, req.Scope, req.CustomerID, req.Prefix, string(thresholds), req.Action, req.Enabled).Scan(&id)
	if err != nil {
		writeError(w, err)
		return
	}
	s.audit(r, claims, "policy.create", "policy", id)
	writeJSON(w, http.StatusCreated, map[string]any{"id": id})
}

func (s *Server) deletePolicy(w http.ResponseWriter, r *http.Request) {
	claims, _ := s.claimsFromRequest(r)
	id := pathID(r)
	result, err := s.postgres.ExecContext(r.Context(), `DELETE FROM detection_policies WHERE id = $1`, id)
	if err != nil {
		writeError(w, err)
		return
	}
	if !writeAffected(w, result, "policy not found") {
		return
	}
	s.audit(r, claims, "policy.delete", "policy", id)
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "deleted": true})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return false
	}
	return true
}

func pathID(r *http.Request) int64 {
	id, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	return id
}

func writeAffected(w http.ResponseWriter, result sql.Result, notFound string) bool {
	affected, _ := result.RowsAffected()
	if affected == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": notFound})
		return false
	}
	return true
}

func (s *Server) audit(r *http.Request, claims auth.Claims, action string, objectType string, objectID int64) {
	_, _ = s.postgres.ExecContext(r.Context(), `
		INSERT INTO audit_log (actor, action, object_type, object_id)
		VALUES ($1, $2, $3, $4)`, fmt.Sprintf("user:%d", claims.UserID), action, objectType, fmt.Sprint(objectID))
}
