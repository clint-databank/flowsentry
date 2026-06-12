package runtime

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"
	"github.com/rs/zerolog"
)

type DeviceStatusPoller struct {
	db  *sql.DB
	log zerolog.Logger
}

func NewDeviceStatusPoller(db *sql.DB, log zerolog.Logger) *DeviceStatusPoller {
	return &DeviceStatusPoller{db: db, log: log}
}

func (p *DeviceStatusPoller) Run(ctx context.Context, interval time.Duration) error {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	if err := p.poll(ctx); err != nil {
		p.log.Warn().Err(err).Msg("device status poll failed")
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if err := p.poll(ctx); err != nil {
				p.log.Warn().Err(err).Msg("device status poll failed")
			}
		}
	}
}

func (p *DeviceStatusPoller) poll(ctx context.Context) error {
	_, err := p.db.ExecContext(ctx, `
		UPDATE exporters
		SET last_poll_at = now(),
		    status = CASE
		      WHEN NOT enabled THEN 'disabled'
		      WHEN last_seen_at IS NULL THEN 'unknown'
		      WHEN last_seen_at >= now() - interval '10 minutes' THEN 'up'
		      ELSE 'down'
		    END,
		    status_error = CASE
		      WHEN NOT enabled THEN ''
		      WHEN last_seen_at IS NULL THEN 'waiting for flow data'
		      WHEN last_seen_at < now() - interval '10 minutes' THEN 'no recent flow data'
		      ELSE ''
		    END`)
	if err != nil {
		return err
	}
	return p.pollSNMP(ctx)
}

func (p *DeviceStatusPoller) pollSNMP(ctx context.Context) error {
	rows, err := p.db.QueryContext(ctx, `
		SELECT id, host(address), snmp_port, COALESCE(snmp_community, 'public'), snmp_version, COALESCE(snmp_v3::text, '{}')
		FROM exporters
		WHERE enabled AND snmp_version IN ('2c', '2', '3')`)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var exporter snmpExporter
		var snmpV3 string
		if err := rows.Scan(&exporter.id, &exporter.address, &exporter.port, &exporter.community, &exporter.version, &snmpV3); err != nil {
			return err
		}
		_ = json.Unmarshal([]byte(snmpV3), &exporter.v3)
		if err := p.pollExporterSNMP(ctx, exporter); err != nil {
			p.log.Debug().Err(err).Str("exporter", exporter.address).Msg("snmp poll failed")
			_, _ = p.db.ExecContext(ctx, `
				UPDATE exporters
				SET last_poll_at = now(),
				    status_error = CASE WHEN status = 'up' THEN status_error ELSE $2 END
				WHERE id = $1`, exporter.id, "snmp: "+err.Error())
		}
	}
	return rows.Err()
}

type snmpExporter struct {
	id        int64
	address   string
	port      uint16
	community string
	version   string
	v3        map[string]string
}

type snmpInterface struct {
	index int
	name  string
	alias string
	speed uint64
}

func (p *DeviceStatusPoller) pollExporterSNMP(ctx context.Context, exporter snmpExporter) error {
	client := snmpClient(exporter)
	if err := client.Connect(); err != nil {
		return err
	}
	defer func() { _ = client.Conn.Close() }()
	interfaces := map[int]*snmpInterface{}
	if err := walkString(client, ".1.3.6.1.2.1.31.1.1.1.1", interfaces, func(iface *snmpInterface, value string) { iface.name = value }); err != nil {
		return err
	}
	_ = walkString(client, ".1.3.6.1.2.1.31.1.1.1.18", interfaces, func(iface *snmpInterface, value string) { iface.alias = value })
	_ = walkUint(client, ".1.3.6.1.2.1.2.2.1.5", interfaces, func(iface *snmpInterface, value uint64) { iface.speed = value })
	for _, iface := range interfaces {
		if iface.index == 0 {
			continue
		}
		_, err := p.db.ExecContext(ctx, `
			INSERT INTO interfaces (exporter_id, if_index, name, alias, speed_bps, updated_at)
			VALUES ($1, $2, NULLIF($3, ''), NULLIF($4, ''), NULLIF($5, 0), now())
			ON CONFLICT (exporter_id, if_index) DO UPDATE SET
				name = COALESCE(NULLIF(EXCLUDED.name, ''), interfaces.name),
				alias = COALESCE(NULLIF(EXCLUDED.alias, ''), interfaces.alias),
				speed_bps = COALESCE(NULLIF(EXCLUDED.speed_bps, 0), interfaces.speed_bps),
				updated_at = now()`,
			exporter.id, iface.index, iface.name, iface.alias, iface.speed)
		if err != nil {
			return err
		}
	}
	_, _ = p.db.ExecContext(ctx, `UPDATE exporters SET last_poll_at = now() WHERE id = $1`, exporter.id)
	return nil
}

func snmpClient(exporter snmpExporter) *gosnmp.GoSNMP {
	client := &gosnmp.GoSNMP{
		Target:    exporter.address,
		Port:      exporter.port,
		Community: exporter.community,
		Version:   gosnmp.Version2c,
		Timeout:   800 * time.Millisecond,
		Retries:   0,
		MaxOids:   gosnmp.MaxOids,
	}
	if exporter.version != "3" {
		return client
	}
	authProtocol := snmpAuthProtocol(exporter.v3["auth_protocol"])
	privProtocol := snmpPrivacyProtocol(exporter.v3["privacy_protocol"])
	authPass := exporter.v3["auth_password"]
	privPass := exporter.v3["privacy_password"]
	flags := gosnmp.NoAuthNoPriv
	if authPass != "" {
		flags = gosnmp.AuthNoPriv
	}
	if authPass != "" && privPass != "" {
		flags = gosnmp.AuthPriv
	}
	client.Version = gosnmp.Version3
	client.MsgFlags = flags
	client.SecurityModel = gosnmp.UserSecurityModel
	client.SecurityParameters = &gosnmp.UsmSecurityParameters{
		UserName:                 firstNonEmpty(exporter.v3["username"], exporter.community),
		AuthenticationProtocol:   authProtocol,
		AuthenticationPassphrase: authPass,
		PrivacyProtocol:          privProtocol,
		PrivacyPassphrase:        privPass,
	}
	return client
}

func snmpAuthProtocol(value string) gosnmp.SnmpV3AuthProtocol {
	switch strings.ToUpper(strings.TrimSpace(value)) {
	case "MD5":
		return gosnmp.MD5
	case "SHA224":
		return gosnmp.SHA224
	case "SHA256":
		return gosnmp.SHA256
	case "SHA384":
		return gosnmp.SHA384
	case "SHA512":
		return gosnmp.SHA512
	case "", "NOAUTH", "NONE":
		return gosnmp.NoAuth
	default:
		return gosnmp.SHA
	}
}

func snmpPrivacyProtocol(value string) gosnmp.SnmpV3PrivProtocol {
	switch strings.ToUpper(strings.TrimSpace(value)) {
	case "DES":
		return gosnmp.DES
	case "AES192":
		return gosnmp.AES192
	case "AES256":
		return gosnmp.AES256
	case "AES192C":
		return gosnmp.AES192C
	case "AES256C":
		return gosnmp.AES256C
	case "", "NOPRIV", "NONE":
		return gosnmp.NoPriv
	default:
		return gosnmp.AES
	}
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func walkString(client *gosnmp.GoSNMP, oid string, interfaces map[int]*snmpInterface, apply func(*snmpInterface, string)) error {
	return client.BulkWalk(oid, func(pdu gosnmp.SnmpPDU) error {
		iface := snmpInterfaceFor(interfaces, pdu.Name)
		if iface == nil {
			return nil
		}
		switch value := pdu.Value.(type) {
		case string:
			apply(iface, value)
		case []byte:
			apply(iface, string(value))
		default:
			apply(iface, fmt.Sprint(value))
		}
		return nil
	})
}

func walkUint(client *gosnmp.GoSNMP, oid string, interfaces map[int]*snmpInterface, apply func(*snmpInterface, uint64)) error {
	return client.BulkWalk(oid, func(pdu gosnmp.SnmpPDU) error {
		iface := snmpInterfaceFor(interfaces, pdu.Name)
		if iface == nil {
			return nil
		}
		apply(iface, gosnmp.ToBigInt(pdu.Value).Uint64())
		return nil
	})
}

func snmpInterfaceFor(interfaces map[int]*snmpInterface, oid string) *snmpInterface {
	parts := strings.Split(strings.Trim(oid, "."), ".")
	if len(parts) == 0 {
		return nil
	}
	index, err := strconv.Atoi(parts[len(parts)-1])
	if err != nil || index <= 0 {
		return nil
	}
	iface := interfaces[index]
	if iface == nil {
		iface = &snmpInterface{index: index}
		interfaces[index] = iface
	}
	return iface
}
