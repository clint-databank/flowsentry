package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/knadh/koanf/parsers/yaml"
	"github.com/knadh/koanf/providers/confmap"
	"github.com/knadh/koanf/providers/env"
	"github.com/knadh/koanf/providers/file"
	"github.com/knadh/koanf/v2"
)

type Config struct {
	Log        LogConfig        `koanf:"log"`
	Ingest     IngestConfig     `koanf:"ingest"`
	SNMP       SNMPConfig       `koanf:"snmp"`
	Enrich     EnrichConfig     `koanf:"enrich"`
	ClickHouse ClickHouseConfig `koanf:"clickhouse"`
	Postgres   PostgresConfig   `koanf:"postgres"`
	Detect     DetectConfig     `koanf:"detect"`
	Mitigate   MitigateConfig   `koanf:"mitigate"`
	API        APIConfig        `koanf:"api"`
}

type LogConfig struct {
	Level  string `koanf:"level"`
	Format string `koanf:"format"`
}

type IngestConfig struct {
	NetFlow             ListenerConfig `koanf:"netflow"`
	SFlow               ListenerConfig `koanf:"sflow"`
	QueueSize           int            `koanf:"queue_size"`
	TemplatePersistPath string         `koanf:"template_persist_path"`
}

type ListenerConfig struct {
	Enabled bool   `koanf:"enabled"`
	Listen  string `koanf:"listen"`
	Workers int    `koanf:"workers"`
}

type SNMPConfig struct {
	Enabled         bool          `koanf:"enabled"`
	PollInterval    time.Duration `koanf:"poll_interval"`
	CounterInterval time.Duration `koanf:"counter_interval"`
	Exporters       []string      `koanf:"exporters"`
}

type EnrichConfig struct {
	GeoIPMMDB            string        `koanf:"geoip_mmdb"`
	ASNMMDB              string        `koanf:"asn_mmdb"`
	PrefixReloadInterval time.Duration `koanf:"prefix_reload_interval"`
}

type ClickHouseConfig struct {
	DSN           string        `koanf:"dsn"`
	BatchSize     int           `koanf:"batch_size"`
	BatchInterval time.Duration `koanf:"batch_interval"`
	MaxInflight   int           `koanf:"max_inflight"`
}

type PostgresConfig struct {
	DSN string `koanf:"dsn"`
}

type DetectConfig struct {
	Enabled      bool          `koanf:"enabled"`
	WindowShort  time.Duration `koanf:"window_short"`
	WindowLong   time.Duration `koanf:"window_long"`
	EvalInterval time.Duration `koanf:"eval_interval"`
	MinAttackPPS int           `koanf:"min_attack_pps"`
	EndHold      time.Duration `koanf:"end_hold"`
}

type MitigateConfig struct {
	Enabled  bool            `koanf:"enabled"`
	DryRun   bool            `koanf:"dry_run"`
	RouterID string          `koanf:"router_id"`
	LocalASN uint32          `koanf:"local_asn"`
	Peers    []BGPPeerConfig `koanf:"peers"`
	RTBH     RTBHConfig      `koanf:"rtbh"`
	Flowspec FlowspecConfig  `koanf:"flowspec"`
}

type BGPPeerConfig struct {
	Address  string   `koanf:"address"`
	ASN      uint32   `koanf:"asn"`
	Families []string `koanf:"families"`
}

type RTBHConfig struct {
	Community           string        `koanf:"community"`
	UpstreamCommunities []string      `koanf:"upstream_communities"`
	DefaultTTL          time.Duration `koanf:"default_ttl"`
	MaxTTL              time.Duration `koanf:"max_ttl"`
	MaxConcurrent       int           `koanf:"max_concurrent"`
}

type FlowspecConfig struct {
	Enabled    bool          `koanf:"enabled"`
	DefaultTTL time.Duration `koanf:"default_ttl"`
	MaxRules   int           `koanf:"max_rules"`
}

type APIConfig struct {
	Listen         string        `koanf:"listen"`
	InternalListen string        `koanf:"internal_listen"`
	CORSOrigins    []string      `koanf:"cors_origins"`
	JWTSecret      string        `koanf:"jwt_secret"`
	SessionTTL     time.Duration `koanf:"session_ttl"`
}

func Load(path string) (Config, error) {
	k := koanf.New(".")
	if err := k.Load(confmap.Provider(defaults(), "."), nil); err != nil {
		return Config{}, fmt.Errorf("load defaults: %w", err)
	}
	if _, err := os.Stat(path); err == nil {
		if err := k.Load(file.Provider(path), yaml.Parser()); err != nil {
			return Config{}, fmt.Errorf("load file: %w", err)
		}
	}
	if err := k.Load(env.Provider("FS_", ".", func(s string) string {
		return strings.ToLower(strings.ReplaceAll(strings.TrimPrefix(s, "FS_"), "__", "."))
	}), nil); err != nil {
		return Config{}, fmt.Errorf("load env: %w", err)
	}

	var cfg Config
	if err := k.Unmarshal("", &cfg); err != nil {
		return Config{}, fmt.Errorf("unmarshal config: %w", err)
	}
	return cfg, cfg.Validate()
}

func (c Config) Validate() error {
	var errs []error
	if !oneOf(c.Log.Level, "debug", "info", "warn", "error") {
		errs = append(errs, fmt.Errorf("log.level must be debug|info|warn|error"))
	}
	if !oneOf(c.Log.Format, "json", "console") {
		errs = append(errs, fmt.Errorf("log.format must be json|console"))
	}
	errs = append(errs, validateListener("ingest.netflow", c.Ingest.NetFlow))
	errs = append(errs, validateListener("ingest.sflow", c.Ingest.SFlow))
	if c.Ingest.QueueSize <= 0 {
		errs = append(errs, fmt.Errorf("ingest.queue_size must be > 0"))
	}
	if c.Ingest.TemplatePersistPath == "" {
		errs = append(errs, fmt.Errorf("ingest.template_persist_path is required"))
	}
	if c.SNMP.PollInterval <= 0 || c.SNMP.CounterInterval <= 0 {
		errs = append(errs, fmt.Errorf("snmp intervals must be > 0"))
	}
	if c.Enrich.PrefixReloadInterval <= 0 {
		errs = append(errs, fmt.Errorf("enrich.prefix_reload_interval must be > 0"))
	}
	if c.ClickHouse.DSN == "" {
		errs = append(errs, fmt.Errorf("clickhouse.dsn is required"))
	}
	if c.ClickHouse.BatchSize <= 0 || c.ClickHouse.BatchInterval <= 0 || c.ClickHouse.MaxInflight <= 0 {
		errs = append(errs, fmt.Errorf("clickhouse batch settings must be > 0"))
	}
	if c.Postgres.DSN == "" {
		errs = append(errs, fmt.Errorf("postgres.dsn is required"))
	}
	if c.Detect.WindowShort <= 0 || c.Detect.WindowLong <= 0 || c.Detect.EvalInterval <= 0 || c.Detect.EndHold <= 0 {
		errs = append(errs, fmt.Errorf("detect durations must be > 0"))
	}
	if c.Detect.WindowShort > c.Detect.WindowLong {
		errs = append(errs, fmt.Errorf("detect.window_short must be <= detect.window_long"))
	}
	if c.Detect.MinAttackPPS < 0 {
		errs = append(errs, fmt.Errorf("detect.min_attack_pps must be >= 0"))
	}
	if c.Mitigate.Enabled {
		if net.ParseIP(c.Mitigate.RouterID) == nil {
			errs = append(errs, fmt.Errorf("mitigate.router_id must be an IP address"))
		}
		if c.Mitigate.LocalASN == 0 {
			errs = append(errs, fmt.Errorf("mitigate.local_asn is required when mitigation is enabled"))
		}
	}
	if c.Mitigate.RTBH.Community == "" || c.Mitigate.RTBH.DefaultTTL <= 0 || c.Mitigate.RTBH.MaxTTL <= 0 || c.Mitigate.RTBH.MaxConcurrent <= 0 {
		errs = append(errs, fmt.Errorf("mitigate.rtbh settings are invalid"))
	}
	if c.Mitigate.RTBH.DefaultTTL > c.Mitigate.RTBH.MaxTTL {
		errs = append(errs, fmt.Errorf("mitigate.rtbh.default_ttl must be <= max_ttl"))
	}
	if c.Mitigate.Flowspec.DefaultTTL <= 0 || c.Mitigate.Flowspec.MaxRules <= 0 {
		errs = append(errs, fmt.Errorf("mitigate.flowspec settings are invalid"))
	}
	if _, _, err := net.SplitHostPort(c.API.Listen); err != nil {
		errs = append(errs, fmt.Errorf("api.listen must be host:port: %w", err))
	}
	if _, _, err := net.SplitHostPort(c.API.InternalListen); err != nil {
		errs = append(errs, fmt.Errorf("api.internal_listen must be host:port: %w", err))
	}
	if len(c.API.JWTSecret) < 32 {
		errs = append(errs, fmt.Errorf("api.jwt_secret must be at least 32 bytes"))
	}
	if c.API.SessionTTL <= 0 {
		errs = append(errs, fmt.Errorf("api.session_ttl must be > 0"))
	}
	return errors.Join(errs...)
}

func validateListener(name string, cfg ListenerConfig) error {
	if !cfg.Enabled {
		return nil
	}
	if _, _, err := net.SplitHostPort(cfg.Listen); err != nil {
		return fmt.Errorf("%s.listen must be host:port: %w", name, err)
	}
	if cfg.Workers <= 0 {
		return fmt.Errorf("%s.workers must be > 0", name)
	}
	return nil
}

func oneOf(value string, allowed ...string) bool {
	for _, item := range allowed {
		if value == item {
			return true
		}
	}
	return false
}

func defaults() map[string]any {
	return map[string]any{
		"log.level": "info", "log.format": "json",
		"ingest.netflow.enabled": true, "ingest.netflow.listen": "0.0.0.0:2055", "ingest.netflow.workers": 4,
		"ingest.sflow.enabled": true, "ingest.sflow.listen": "0.0.0.0:6343", "ingest.sflow.workers": 2,
		"ingest.queue_size": 65536, "ingest.template_persist_path": "/var/lib/flowsentry/templates.json",
		"snmp.enabled": true, "snmp.poll_interval": "60s", "snmp.counter_interval": "30s",
		"enrich.prefix_reload_interval": "30s",
		"clickhouse.batch_size":         20000, "clickhouse.batch_interval": "2s", "clickhouse.max_inflight": 4,
		"detect.enabled": true, "detect.window_short": "10s", "detect.window_long": "60s", "detect.eval_interval": "5s", "detect.min_attack_pps": 5000, "detect.end_hold": "120s",
		"mitigate.enabled": false, "mitigate.dry_run": true, "mitigate.router_id": "10.0.0.250", "mitigate.local_asn": 65010,
		"mitigate.rtbh.community": "65010:666", "mitigate.rtbh.default_ttl": "1h", "mitigate.rtbh.max_ttl": "24h", "mitigate.rtbh.max_concurrent": 50,
		"mitigate.flowspec.enabled": true, "mitigate.flowspec.default_ttl": "2h", "mitigate.flowspec.max_rules": 200,
		"api.listen": "0.0.0.0:8080", "api.internal_listen": "127.0.0.1:9090", "api.session_ttl": "12h",
	}
}
