# FlowSentry — Build Specification v1.0

> **Canonical build prompt for Claude Code / Codex.** This document is the single source of truth.
> Work through the phases in §11 **in order**. Do not skip ahead. Do not invent features not in this spec.
> Every phase ends with acceptance criteria that MUST pass before the next phase begins.
> If a decision is not covered here, choose the simplest option consistent with §13 (NEVER DO) and leave a `// DECISION:` comment explaining it.

---

## 1. What we are building

**FlowSentry** is a self-hosted NetFlow/jFlow/IPFIX/sFlow collector with SNMP enrichment, real-time DDoS and traffic-anomaly detection, and automated mitigation via BGP RTBH and BGP Flowspec announced to upstream/edge routers. It ships with a full REST + WebSocket API and a first-class web UI.

Target operator: a managed-hosting / datacenter network team running Juniper (MX/QFX) edge, with customer prefixes mapped in an IPAM. Flow volume target: **sustain 200k flows/sec ingest on a single node**, burst 500k/sec with graceful degradation.

Core loop:

```
routers ──(jFlow/IPFIX/sFlow UDP)──▶ ingest ──▶ enrich ──▶ ┬─▶ ClickHouse (analytics)
routers ──(SNMP poll)───────────────▶ ifIndex cache ───────┘ └─▶ detection (in-memory)
detection ──events──▶ policy engine ──▶ gobgp ──(RTBH /32, Flowspec)──▶ edge routers
everything ──▶ REST/WS API ──▶ Nuxt 3 UI
```

Two deployables:

| Binary / app | Language | Role |
|---|---|---|
| `flowsentryd` | Go 1.23+ | Single binary: ingest, SNMP, enrichment, ClickHouse writer, detection, mitigation, REST/WS API. Subsystems are goroutine "services" toggled by config — the same binary can run all-in-one (default) or role-split later. |
| `web` | Nuxt 3 (Bun) | SPA/SSR UI consuming the API. Served by Traefik in prod, `bun dev` in dev. |

---

## 2. Tech stack (pinned — do not substitute)

### Backend (Go)

| Concern | Choice | Notes |
|---|---|---|
| Language | Go ≥ 1.23 | modules, `GOTOOLCHAIN=auto` |
| Flow decoding | `github.com/netsampler/goflow2/v2` | use as a **library** (producer interface), not the bundled binary. Handles NetFlow v5/v9, IPFIX, sFlow. jFlow = NetFlow v9/IPFIX. |
| BGP | `github.com/osrg/gobgp/v3` | embedded as a library (`pkg/server`), NOT a sidecar daemon |
| SNMP | `github.com/gosnmp/gosnmp` | v2c + v3 |
| LPM / prefix trie | `github.com/kentik/patricia` | customer prefix → metadata lookups |
| ClickHouse client | `github.com/ClickHouse/clickhouse-go/v2` | native protocol, batch inserts |
| Postgres | `github.com/jackc/pgx/v5` + `sqlc` | typed queries; NO ORM |
| Migrations | `github.com/golang-migrate/migrate/v4` | separate dirs for CH and PG |
| HTTP router | `github.com/go-chi/chi/v5` | |
| OpenAPI | `github.com/oapi-codegen/oapi-codegen/v2` | **spec-first**: `api/openapi.yaml` is hand-written, server stubs generated |
| WebSocket | `github.com/coder/websocket` | |
| Logging | `github.com/rs/zerolog` | structured JSON, `FS_LOG_FORMAT=console` for dev |
| Metrics | `github.com/prometheus/client_golang` | `/metrics` on internal port |
| Config | `github.com/knadh/koanf/v2` | YAML file + `FS_*` env overrides |
| GeoIP/ASN | `github.com/oschwald/maxminddb-golang` | MaxMind GeoLite2 mmdb, optional at runtime |
| Auth | `github.com/golang-jwt/jwt/v5` + `golang.org/x/crypto/argon2` | JWT sessions, argon2id password hashing, static API keys |
| Hot reload (dev) | `air` | |

### Storage

| Store | Version | Role |
|---|---|---|
| ClickHouse | 24.8 LTS+ | flow records, rollups, attack forensics. **Analytics only.** |
| PostgreSQL | 16 | config, customers/prefixes, policies, attack events, mitigations, users, audit log. **System of record.** |

### Frontend

| Concern | Choice |
|---|---|
| Framework | Nuxt 3 (latest stable), Vue 3, TypeScript strict |
| Runtime / pkg manager | Bun ≥ 1.1 |
| Styling | Tailwind CSS 4 + DaisyUI v5 |
| Charts | Apache ECharts via `vue-echarts` (time series, sankey for talkers) |
| Data fetching | Nuxt `$fetch` + a thin typed client generated from `api/openapi.yaml` (`openapi-typescript`) |
| State | Pinia |

### Infra

Docker + Docker Compose (dev and prod), Traefik v3 (prod TLS via Let's Encrypt), Prometheus + Grafana (optional prod observability profile).

---

## 3. Repository layout

Monorepo. Create exactly this tree (files appear as their phase requires them):

```
flowsentry/
├── BUILD-SPEC.md                  # this document
├── Makefile
├── go.mod  go.sum
├── .air.toml
├── .golangci.yml
├── api/
│   └── openapi.yaml               # hand-written OpenAPI 3.1 spec — source of truth for API
├── cmd/
│   └── flowsentryd/main.go        # wiring only: config → services → run group
├── internal/
│   ├── config/                    # koanf load + validation, typed Config struct
│   ├── ingest/                    # UDP listeners, goflow2 decode, template store
│   ├── snmp/                      # pollers, ifIndex cache
│   ├── enrich/                    # sampling normalization, LPM customer map, geo/asn
│   ├── store/
│   │   ├── ch/                    # ClickHouse batch writer + query layer (read API)
│   │   └── pg/                    # sqlc output + repositories
│   ├── detect/
│   │   ├── window/                # ring-buffer sliding windows, per-key counters
│   │   ├── baseline/              # EWMA / seasonal baselines
│   │   ├── signature/             # amplification, SYN-flood, carpet-bomb checks
│   │   └── engine.go              # evaluation loop, attack event lifecycle
│   ├── mitigate/
│   │   ├── bgp/                   # embedded gobgp, RTBH + Flowspec path builders
│   │   └── policy/                # auto/manual rules, TTLs, safety rails, denylist
│   ├── api/                       # chi server, generated stubs, handlers, ws hub
│   ├── auth/                      # JWT, API keys, RBAC middleware
│   └── obs/                       # zerolog setup, prometheus registry, health
├── migrations/
│   ├── clickhouse/                # 0001_flows.up.sql ...
│   └── postgres/                  # 0001_init.up.sql ...
├── web/                           # Nuxt 3 app (own package.json, Bun)
│   ├── nuxt.config.ts
│   ├── app/
│   │   ├── pages/                 # see §7.8
│   │   ├── components/
│   │   ├── composables/           # useApi, useLiveStream (WS)
│   │   └── stores/
│   └── lib/api/                   # generated TS types from openapi.yaml
├── deploy/
│   ├── dev/
│   │   ├── docker-compose.dev.yml
│   │   ├── clickhouse/config.d/   # dev overrides
│   │   ├── gobgp-peer/            # simulated upstream router (gobgpd + config)
│   │   └── seed/                  # SQL + scripts: demo customers, prefixes, policies
│   ├── prod/
│   │   ├── docker-compose.prod.yml
│   │   ├── traefik/
│   │   ├── .env.example
│   │   └── sysctl.d/99-flowsentry.conf
│   └── grafana/dashboards/        # JSON dashboards for collector self-metrics
├── scripts/
│   ├── flowgen/                   # Go flow generator: normal traffic + attack scenarios
│   └── dev-attack.sh              # convenience wrapper: launch an attack scenario
└── test/
    ├── integration/               # docker-compose backed tests (build tag: integration)
    └── pcaps/                     # captured NetFlow/IPFIX/sFlow packets as fixtures
```

Rules:
- `internal/` packages may not import `api/` handlers. Dependency direction: `api → {detect, mitigate, store, enrich}` and `detect → store/ch (cold path) + mitigate (events)`. No cycles — enforce with `golangci-lint` `depguard`.
- All cross-service communication inside the binary uses typed Go channels or direct interfaces — no internal HTTP.
- `cmd/flowsentryd/main.go` ≤ 150 lines: parse config, build services, run with errgroup, handle SIGTERM with ≤ 10s graceful drain.

---

## 4. Configuration

Single YAML file (`/etc/flowsentry/config.yaml`) with `FS_` env overrides (koanf, `__` as nesting delimiter, e.g. `FS_CLICKHOUSE__DSN`). Every value below MUST be validated at startup; fail fast with a clear message.

```yaml
log:
  level: info            # debug|info|warn|error
  format: json           # json|console

ingest:
  netflow:               # NetFlow v5/v9 + IPFIX + jFlow
    enabled: true
    listen: "0.0.0.0:2055"
    workers: 4           # decode goroutines (SO_REUSEPORT sockets)
  sflow:
    enabled: true
    listen: "0.0.0.0:6343"
    workers: 2
  queue_size: 65536      # decoded-flow channel depth per stage
  template_persist_path: /var/lib/flowsentry/templates.json   # v9/IPFIX template cache, flushed every 60s

snmp:
  enabled: true
  poll_interval: 60s     # ifTable/ifXTable
  counter_interval: 30s  # ifHCInOctets/ifHCOutOctets sanity counters
  exporters: []          # managed via API/DB; this key only seeds dev

enrich:
  geoip_mmdb: ""         # path to GeoLite2-City.mmdb, empty = disabled
  asn_mmdb: ""           # GeoLite2-ASN.mmdb
  prefix_reload_interval: 30s   # re-pull customer prefixes from Postgres

clickhouse:
  dsn: "clickhouse://flowsentry:***@localhost:9000/flowsentry"
  batch_size: 20000      # rows per insert
  batch_interval: 2s     # flush even if batch not full
  max_inflight: 4        # concurrent insert batches

postgres:
  dsn: "postgres://flowsentry:***@localhost:5432/flowsentry?sslmode=disable"

detect:
  enabled: true
  window_short: 10s
  window_long: 60s
  eval_interval: 5s
  min_attack_pps: 5000       # global floor — below this never alert
  end_hold: 120s             # attack "ended" after metrics below threshold this long

mitigate:
  enabled: false             # SAFETY: ships disabled; enable per-deployment
  dry_run: true              # SAFETY: log-only until explicitly false
  router_id: "10.0.0.250"
  local_asn: 65010
  peers:                     # edge routers / route reflectors
    - address: "10.0.0.1"
      asn: 65010
      families: [ipv4-unicast, ipv6-unicast, ipv4-flowspec]
  rtbh:
    community: "65010:666"       # internal trigger community
    upstream_communities: []      # e.g. ["174:9999"] appended for transit blackhole
    default_ttl: 1h
    max_ttl: 24h
    max_concurrent: 50           # hard cap on active blackholes
  flowspec:
    enabled: true
    default_ttl: 2h
    max_rules: 200

api:
  listen: "0.0.0.0:8080"
  internal_listen: "127.0.0.1:9090"   # /metrics, /debug/pprof, /healthz
  cors_origins: ["http://localhost:3000"]
  jwt_secret: ""                       # required, ≥ 32 bytes
  session_ttl: 12h
```

---

## 5. Architecture invariants

1. **Hot path never blocks on slow consumers.** Ingest → enrich → fan-out uses bounded channels. Under pressure, shed in this order: (a) ClickHouse writes are sampled down (1:2, 1:4 … recorded in `degraded_sampling` metric), (b) enrichment GeoIP lookups skipped, (c) raw decode is the last thing dropped. Detection counters are fed **before** the ClickHouse queue split so detection survives storage backpressure.
2. **Sampling normalization happens exactly once**, in enrich. After enrich, `packets`/`bytes` are real (multiplied by sampling rate); `sampling_rate` is retained on the record for audit.
3. **Postgres is the system of record** for anything mutable (customers, policies, mitigations, attack events). ClickHouse rows are immutable and disposable.
4. **Every mitigation state change** (announce, withdraw, expire, dry-run skip) writes an `audit_log` row in the same transaction as the `mitigations` row update — before the BGP call for announces, after for confirmations. Crash-safe: on startup, reconcile gobgp RIB against `mitigations WHERE state='active'` and re-announce/withdraw to converge.
5. **The collector must remain healthy during an attack.** All per-key state (windows, baselines) is bounded with LRU eviction; max tracked keys configurable (default 1M dst keys). Memory ceiling enforced, never OOM by design.
6. IPv4 and IPv6 are first-class everywhere (storage as IPv6, v4-mapped).

---

## 6. Data model

### 6.1 ClickHouse (`migrations/clickhouse/`)

```sql
-- 0001_flows.up.sql
CREATE TABLE flows
(
    time            DateTime CODEC(DoubleDelta, LZ4),
    exporter_ip     IPv6,
    flow_type       Enum8('netflow_v5'=1,'netflow_v9'=2,'ipfix'=3,'sflow'=4),
    direction       Enum8('unknown'=0,'ingress'=1,'egress'=2),
    in_if           UInt32,
    out_if          UInt32,
    in_if_name      LowCardinality(String),
    out_if_name     LowCardinality(String),
    src_addr        IPv6,
    dst_addr        IPv6,
    src_port        UInt16,
    dst_port        UInt16,
    proto           UInt8,
    tcp_flags       UInt8,
    packets         UInt64,          -- sampling-normalized
    bytes           UInt64,          -- sampling-normalized
    sampling_rate   UInt32,
    src_asn         UInt32,
    dst_asn         UInt32,
    src_country     LowCardinality(FixedString(2)),
    dst_country     LowCardinality(FixedString(2)),
    customer_id     UInt32,          -- 0 = unmapped
    reseller_id     UInt32
)
ENGINE = MergeTree
PARTITION BY toDate(time)
ORDER BY (toStartOfFiveMinutes(time), exporter_ip, dst_addr, src_addr)
TTL time + INTERVAL 7 DAY
SETTINGS index_granularity = 8192, ttl_only_drop_parts = 1;

-- Secondary skip indexes for ad-hoc victim lookups outside the sort key
ALTER TABLE flows ADD INDEX idx_dst dst_addr TYPE bloom_filter(0.01) GRANULARITY 4;
ALTER TABLE flows ADD INDEX idx_customer customer_id TYPE set(1000) GRANULARITY 4;
```

```sql
-- 0002_rollup_1m.up.sql — per-minute per-customer/dst rollup, kept 90 days
CREATE TABLE flows_1m
(
    minute        DateTime,
    customer_id   UInt32,
    dst_addr      IPv6,
    proto         UInt8,
    dst_port      UInt16,
    packets       UInt64,
    bytes         UInt64,
    flows         UInt64,
    uniq_src      AggregateFunction(uniqCombined(12), IPv6)
)
ENGINE = AggregatingMergeTree
PARTITION BY toStartOfWeek(minute)
ORDER BY (minute, customer_id, dst_addr, proto, dst_port)
TTL minute + INTERVAL 90 DAY;

CREATE MATERIALIZED VIEW flows_1m_mv TO flows_1m AS
SELECT toStartOfMinute(time) AS minute, customer_id, dst_addr, proto, dst_port,
       sum(packets) AS packets, sum(bytes) AS bytes, count() AS flows,
       uniqCombinedState(12)(src_addr) AS uniq_src
FROM flows GROUP BY minute, customer_id, dst_addr, proto, dst_port;
```

```sql
-- 0003_rollup_1h.up.sql — hourly per-customer/interface, kept 2 years (billing/capacity)
CREATE TABLE flows_1h
(
    hour         DateTime,
    customer_id  UInt32,
    exporter_ip  IPv6,
    in_if        UInt32,
    direction    Enum8('unknown'=0,'ingress'=1,'egress'=2),
    packets      UInt64,
    bytes        UInt64,
    flows        UInt64
)
ENGINE = SummingMergeTree
PARTITION BY toStartOfMonth(hour)
ORDER BY (hour, customer_id, exporter_ip, in_if, direction)
TTL hour + INTERVAL 730 DAY;

CREATE MATERIALIZED VIEW flows_1h_mv TO flows_1h AS
SELECT toStartOfHour(time) AS hour, customer_id, exporter_ip, in_if, direction,
       sum(packets) AS packets, sum(bytes) AS bytes, count() AS flows
FROM flows GROUP BY hour, customer_id, exporter_ip, in_if, direction;
```

Query layer (`internal/store/ch/queries.go`) must expose, each as a typed function with context + timeout (default 10s):
`TopTalkers(by src|dst|asn|port|customer, window, limit)`, `TimeSeries(filters, step)`, `FlowSearch(filters, limit, cursor)`, `AttackForensics(dst, from, to)` (vector breakdown: per src-port, per proto, per src-/24, uniq sources), `InterfaceUtilization(exporter, ifindex, range)`.

### 6.2 Postgres (`migrations/postgres/`) — abbreviated DDL; implement exactly with FKs + indexes

```sql
-- 0001_init.up.sql
CREATE TABLE users (
  id BIGSERIAL PRIMARY KEY,
  email TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,                 -- argon2id
  role TEXT NOT NULL CHECK (role IN ('admin','operator','viewer')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE api_keys (
  id BIGSERIAL PRIMARY KEY,
  name TEXT NOT NULL,
  key_hash TEXT NOT NULL,                      -- sha256 of "fs_" prefixed token
  role TEXT NOT NULL CHECK (role IN ('admin','operator','viewer')),
  last_used_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  revoked_at TIMESTAMPTZ
);

CREATE TABLE customers (
  id BIGSERIAL PRIMARY KEY,
  external_id TEXT,                            -- WHMCS / Platform DataBank client id
  name TEXT NOT NULL,
  reseller_id BIGINT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE prefixes (
  id BIGSERIAL PRIMARY KEY,
  cidr CIDR NOT NULL,
  customer_id BIGINT REFERENCES customers(id) ON DELETE CASCADE,
  description TEXT,
  is_infrastructure BOOLEAN NOT NULL DEFAULT false,  -- TRUE = NEVER auto-mitigate
  UNIQUE (cidr)
);
CREATE INDEX prefixes_cidr_gist ON prefixes USING gist (cidr inet_ops);

CREATE TABLE exporters (
  id BIGSERIAL PRIMARY KEY,
  name TEXT NOT NULL,
  address INET NOT NULL UNIQUE,
  snmp_version TEXT NOT NULL DEFAULT '2c',
  snmp_community TEXT,                         -- encrypted at rest (pgcrypto)
  snmp_v3 JSONB,
  enabled BOOLEAN NOT NULL DEFAULT true
);

CREATE TABLE interfaces (                       -- persisted SNMP cache
  exporter_id BIGINT REFERENCES exporters(id) ON DELETE CASCADE,
  if_index INT NOT NULL,
  name TEXT, alias TEXT, speed_bps BIGINT,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (exporter_id, if_index)
);

CREATE TABLE detection_policies (
  id BIGSERIAL PRIMARY KEY,
  name TEXT NOT NULL,
  scope TEXT NOT NULL CHECK (scope IN ('global','customer','prefix')),
  customer_id BIGINT REFERENCES customers(id),
  prefix CIDR,
  thresholds JSONB NOT NULL,
  -- {"pps": 100000, "bps": 2000000000, "fps": 20000, "uniq_src": 5000,
  --  "baseline_sigma": 4.0, "syn_ratio": 0.8}
  action TEXT NOT NULL CHECK (action IN ('alert','auto_rtbh','auto_flowspec')),
  enabled BOOLEAN NOT NULL DEFAULT true,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE attack_events (
  id BIGSERIAL PRIMARY KEY,
  started_at TIMESTAMPTZ NOT NULL,
  ended_at TIMESTAMPTZ,
  state TEXT NOT NULL CHECK (state IN ('active','ended','acknowledged')),
  victim INET NOT NULL,
  victim_prefix CIDR,
  customer_id BIGINT REFERENCES customers(id),
  vector TEXT NOT NULL,        -- 'udp_amp_ntp','udp_amp_dns','syn_flood','udp_flood','icmp_flood','carpet_bomb','volumetric','anomaly'
  severity TEXT NOT NULL CHECK (severity IN ('info','warning','critical')),
  peak_pps BIGINT, peak_bps BIGINT, peak_fps BIGINT, uniq_sources BIGINT,
  evidence JSONB NOT NULL,     -- snapshot of window metrics + top src ports/prefixes at trigger
  policy_id BIGINT REFERENCES detection_policies(id),
  acked_by BIGINT REFERENCES users(id),
  acked_at TIMESTAMPTZ
);
CREATE INDEX attack_events_active ON attack_events (state) WHERE state = 'active';

CREATE TABLE mitigations (
  id BIGSERIAL PRIMARY KEY,
  attack_event_id BIGINT REFERENCES attack_events(id),
  kind TEXT NOT NULL CHECK (kind IN ('rtbh','flowspec')),
  state TEXT NOT NULL CHECK (state IN ('pending','active','withdrawing','withdrawn','expired','failed','dry_run')),
  target CIDR NOT NULL,                        -- /32 or /128 for RTBH
  flowspec_match JSONB,                        -- {proto, dst_port, src_port, packet_len, frag}
  flowspec_action JSONB,                       -- {type:"discard"} | {type:"rate", bps: N}
  communities TEXT[],
  ttl INTERVAL NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  created_by TEXT NOT NULL,                    -- 'auto:policy:<id>' | 'user:<id>' | 'api_key:<id>'
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  withdrawn_at TIMESTAMPTZ,
  error TEXT
);
CREATE INDEX mitigations_active ON mitigations (state) WHERE state IN ('pending','active');

CREATE TABLE audit_log (
  id BIGSERIAL PRIMARY KEY,
  at TIMESTAMPTZ NOT NULL DEFAULT now(),
  actor TEXT NOT NULL,
  action TEXT NOT NULL,        -- 'mitigation.announce','mitigation.withdraw','policy.update','login', ...
  object_type TEXT, object_id TEXT,
  detail JSONB NOT NULL DEFAULT '{}'
);

CREATE TABLE notification_channels (
  id BIGSERIAL PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('webhook','slack','email')),
  name TEXT NOT NULL,
  config JSONB NOT NULL,       -- {url} | {webhook_url} | {smtp..., to:[]}
  min_severity TEXT NOT NULL DEFAULT 'warning',
  enabled BOOLEAN NOT NULL DEFAULT true
);
```

---

## 7. Component specifications

### 7.1 Ingest (`internal/ingest`)

- One `net.ListenUDP` socket **per worker** with `SO_REUSEPORT` (via `golang.org/x/sys/unix` control func) so the kernel load-balances across decode goroutines. Set socket read buffer to 16 MB; log a warning if the kernel clamps it (points operator at sysctl, §10.4).
- Each worker: read datagram → goflow2 decode → produce `[]RawFlow` onto the bounded ingest channel. Decode errors increment `fs_ingest_decode_errors_total{type}` and are sampled-logged (1 in 100), never log-flooded.
- **Template store**: NetFlow v9/IPFIX templates keyed by (exporter, obs domain, template id). Persist to `template_persist_path` every 60s and on shutdown; load at boot. Until a template arrives, data records for it are counted (`fs_ingest_missing_template_total`) and dropped.
- `RawFlow` is a plain struct (no goflow2 types leak past this package): time, exporter, in/out ifIndex, 5-tuple, tcp flags, packets, bytes, sampling rate, flow_type.
- Exporter allowlist: only accept datagrams from addresses in `exporters` table (cache, refreshed 30s). Unknown exporters counted + dropped (prevents junk/poison).

### 7.2 SNMP (`internal/snmp`)

- Per-exporter poller goroutine. Every `poll_interval`: walk ifTable/ifXTable → upsert `interfaces` rows → publish snapshot to an atomic in-memory map consumed by enrich (`map[exporterIP]map[ifIndex]IfMeta`).
- Every `counter_interval`: read ifHCInOctets/ifHCOutOctets, export as gauges `fs_snmp_if_bps{exporter,ifname,dir}` — used by UI for the flow-vs-SNMP sanity overlay.
- Timeouts 5s, 1 retry, exporter marked `unreachable` (metric + UI badge) after 3 consecutive failures. Never block enrich on SNMP.

### 7.3 Enrichment (`internal/enrich`)

Pipeline stage, pure function per flow + shared read-only caches:
1. Normalize: `packets *= sampling_rate`, `bytes *= sampling_rate` (guard overflow; sampling_rate 0 → treat as 1, count metric).
2. ifIndex → names via SNMP snapshot.
3. Direction: dst in any customer/infrastructure prefix → `ingress`; src in → `egress`; else `unknown`.
4. Customer mapping: patricia trie over `prefixes` (separate v4/v6 trees), rebuilt every `prefix_reload_interval` from Postgres and atomically swapped. Longest-prefix wins.
5. GeoIP + ASN if mmdb configured (skip silently under shed level ≥ b).
Output `Flow` struct fans out to: detection intake channel (never blocked — if full, increment `fs_detect_dropped_total` and continue) and ClickHouse writer channel.

### 7.4 ClickHouse writer (`internal/store/ch`)

- Accumulate into column-oriented batches; flush at `batch_size` or `batch_interval`. Up to `max_inflight` concurrent inserts; on error retry 3× with backoff, then drop batch + `fs_ch_dropped_rows_total` (flows are disposable; never apply backpressure upstream of detection).
- Adaptive shedding: if channel > 80% full, write only every Nth flow (N doubles each step, halves on recovery), record N in `fs_ch_degraded_sampling`.

### 7.5 Detection engine (`internal/detect`)

**Keys tracked** (each in its own keyed window set, LRU-bounded):
- `dst /32 (or /128)` — primary victim detection
- `dst /24 (or /48)` — carpet-bomb detection
- per-customer aggregate

**Windows**: ring buffers of `eval_interval` buckets covering `window_short` and `window_long`. Per bucket per key: packets, bytes, flows, HLL-ish unique src (use 14-bit linear-counting sketch; exact map up to 4096 then sketch), SYN count, ACK count, per-proto counters, top-8 src ports (space-saving sketch).

**Evaluators**, run every `eval_interval` against each *active* key (a key is active if it received traffic in the last long window):
1. **Static thresholds** from matched `detection_policy` (most-specific scope wins: prefix > customer > global): pps, bps, fps, uniq_src over the short window.
2. **Baseline**: EWMA mean + variance per key over the long window history (α=0.1, persisted to Postgres hourly for warm restarts). Trigger when short-window rate > mean + `baseline_sigma`·σ AND above `min_attack_pps` floor.
3. **Signatures** (evaluate on the short window):
   - `udp_amp_*`: ≥ 80% of pps is UDP with src_port ∈ {53, 123, 161, 389, 1900, 11211, 19, 17, 0} → vector per dominant port.
   - `syn_flood`: SYN/(ACK+1) ratio > policy `syn_ratio` (default 5.0) AND pps floor met.
   - `icmp_flood`: proto 1/58 ≥ 90% of pps.
   - `carpet_bomb`: /24 key triggers volumetrically while no single /32 inside exceeds 30% of it.
   - `udp_flood` / `volumetric`: thresholds breached without a more specific signature.

**Attack lifecycle**: first trigger → insert `attack_events` row (state `active`, evidence JSONB = full metric snapshot + top src ports + top src /24s), publish event to: WS hub, notification dispatcher, mitigation policy engine. While active, update peaks every eval. When all evaluators quiet for `end_hold` → state `ended`, set `ended_at`, publish end event. Re-trigger within 5 min of end reopens the same event.

### 7.6 Mitigation (`internal/mitigate`)

**BGP layer** (`bgp/`): embedded gobgp server started with `local_asn`/`router_id`, one neighbor per configured peer, families negotiated per config. Expose: `AnnounceRTBH(prefix, communities, nextHop=192.0.2.1)` (next-hop discard convention; communities = internal + upstream lists), `AnnounceFlowspec(match, action)` building RFC 8955 NLRI via gobgp apipb, `Withdraw(id)`, `ListRIB()`. All announcements tagged with NO_EXPORT unless upstream communities are set.

**Policy engine** (`policy/`):
- Consumes attack events. Decision order: (1) victim prefix `is_infrastructure` → NEVER auto-mitigate, emit `critical` notification instead; (2) matched policy `action` is `auto_rtbh`/`auto_flowspec` and global `mitigate.enabled` → create mitigation; (3) otherwise create a **suggested** mitigation (state `pending`) for one-click operator approval in UI.
- `dry_run: true` → walk the full path, write `mitigations` row with state `dry_run`, log what WOULD be announced, make no BGP call.
- Safety rails (hard, not configurable above caps): refuse RTBH wider than /32 (v4) or /128 (v6); refuse when active blackholes ≥ `max_concurrent`; refuse targets matching infrastructure prefixes; clamp TTL to `max_ttl`.
- TTL expiry loop (10s tick): withdraw expired, mark `expired`, audit. Auto-mitigations whose attack ends are withdrawn after `end_hold` + 5 min grace.
- Startup reconcile per §5.4.

For auto-flowspec, derive match from evidence: dominant vector → `{proto: udp, src_port: 123}`-style rule with `discard`; never generate a flowspec rule matching less than {proto} + one port.

### 7.7 API (`internal/api` + `api/openapi.yaml`)

Spec-first. Base path `/api/v1`. JWT bearer (login) or `X-API-Key`. RBAC: `viewer` (GET), `operator` (+ mitigations, acks), `admin` (+ users, keys, policies, exporters, channels). Rate limit: 60 req/min per principal on mutating routes. All list endpoints: cursor pagination, `?from/to` RFC3339.

| Method & path | Role | Purpose |
|---|---|---|
| POST `/auth/login` · POST `/auth/refresh` | — | JWT session |
| GET `/flows` | viewer | flow search (filters: src, dst, port, proto, customer, exporter, if) |
| GET `/flows/top` | viewer | top talkers `?by=src\|dst\|asn\|dst_port\|customer&window=` |
| GET `/flows/timeseries` | viewer | bps/pps/fps series `?step=&filters…` |
| GET `/attacks` · GET `/attacks/{id}` | viewer | list/detail incl. evidence + forensics |
| POST `/attacks/{id}/ack` | operator | acknowledge |
| GET `/mitigations` · GET `/mitigations/{id}` | viewer | incl. live RIB state cross-check |
| POST `/mitigations` | operator | manual RTBH/Flowspec `{kind, target, ttl, flowspec_match?, flowspec_action?, attack_event_id?}` |
| POST `/mitigations/{id}/approve` | operator | activate a `pending` suggestion |
| DELETE `/mitigations/{id}` | operator | withdraw now |
| CRUD `/policies`, `/exporters`, `/customers`, `/customers/{id}/prefixes`, `/channels`, `/users`, `/api-keys` | admin | config |
| GET `/system/health` | viewer | per-subsystem status (ingest rate, CH lag, BGP peer states, SNMP reachability, shed level) |
| GET `/system/exporters/status` | viewer | last-seen, flow rate, template count per exporter |
| WS `/stream` | viewer | see below |

WebSocket hub: client subscribes `{"subscribe": ["attacks","mitigations","toptalkers","health"]}`. Server pushes `attack.start|update|end`, `mitigation.state`, `toptalkers.snapshot` (every 5s, top 20 by bps), `health.snapshot` (10s). One goroutine per client, 256-msg send buffer, slow clients disconnected.

### 7.8 UI (`web/`) — Nuxt 3 + DaisyUI v5

Dark-first theme (DaisyUI custom theme: near-black base, restrained accent; clean ops-console aesthetic — no gradients). Pages:

| Route | Content |
|---|---|
| `/login` | email/password |
| `/` Dashboard | live bps/pps sparkline wall (per exporter), active attacks banner, active mitigations count, top talkers table (live via WS), system health strip |
| `/attacks` | timeline list (active pinned), severity badges, filters |
| `/attacks/[id]` | evidence panel: vector, peaks, src-port breakdown chart, top source /24s, traffic series before/during, linked mitigations, ack + “mitigate now” buttons (pre-filled from evidence) |
| `/mitigations` | active/pending/history tabs; pending suggestions show diff-style preview of exact BGP announcement; approve/withdraw with confirm modal showing blast radius |
| `/explore` | flow query builder over `/flows` + `/flows/timeseries`: filter chips, grouped time series, top-N, CSV export |
| `/network` | exporters + interfaces, flow-vs-SNMP utilization overlay, exporter health |
| `/customers` | customers + prefixes CRUD, per-customer traffic mini-chart, infrastructure flag prominent |
| `/policies` | detection policy CRUD with live “what would this have caught in the last 24h” preview (calls a dry-eval endpoint variant of `/flows/timeseries`) |
| `/settings` | users, API keys (shown once), notification channels with test button, mitigation global toggles (enabled/dry-run) behind admin + typed-confirmation |

Composables: `useApi()` (typed client, auth header, 401 → login), `useLiveStream()` (WS with backoff reconnect, Pinia-fed). ECharts wrapped in one `<TimeSeriesChart>` + `<BreakdownBar>` component pair — no per-page chart config sprawl.

### 7.9 Observability (`internal/obs`)

- zerolog: every log line has `service` (ingest/enrich/detect/…), hot-path logs sampled.
- Prometheus on internal listener. Mandatory metrics: `fs_ingest_flows_total{type,exporter}`, `fs_ingest_decode_errors_total`, `fs_enrich_unmapped_total`, `fs_ch_insert_rows_total`, `fs_ch_insert_duration_seconds`, `fs_ch_dropped_rows_total`, `fs_ch_degraded_sampling`, `fs_detect_active_keys`, `fs_detect_eval_duration_seconds`, `fs_attacks_active`, `fs_mitigations_active{kind}`, `fs_bgp_peer_state{peer}`, `fs_ws_clients`, plus Go runtime defaults.
- `/healthz` (liveness: process up) and `/readyz` (readiness: CH ping, PG ping, ≥1 BGP peer established if mitigation enabled).
- pprof on internal listener only.
- Ship Grafana dashboard JSON in `deploy/grafana/dashboards/flowsentry.json` covering all the above.

---

## 8. Running in development

Goal: `make dev` brings up the full stack on one machine, generates synthetic flows (normal + attacks), and lets you watch detection + dry-run mitigation end to end with **no real routers**.

### 8.1 Dev compose (`deploy/dev/docker-compose.dev.yml`)

Services:
- `clickhouse` — `clickhouse/clickhouse-server:24.8`, ports 9000/8123, dev config in `config.d/`, volume for data. Healthcheck on 8123/ping.
- `postgres` — `postgres:16`, port 5432, healthcheck `pg_isready`.
- `gobgp-peer` — `jauderho/gobgp` (or build): a **simulated upstream router** running `gobgpd` that accepts FlowSentry's peering, so RTBH/Flowspec announcements are visible via `gobgp global rib` without touching production gear. Config peers back to the host as ASN 65010.
- `prometheus` + `grafana` — optional, behind compose profile `obs`.
- (FlowSentry backend and Nuxt run **on the host** via `air` and `bun dev` for fast reload — not in compose during dev. Compose is just the stateful deps.)

Migrations run via `make migrate-up` (golang-migrate against both CH and PG) after deps are healthy.

### 8.2 Seed data (`deploy/dev/seed/`)

`make seed` loads: an admin user (`admin@local` / `changeme`), 1 reseller, 3 customers with prefixes (`203.0.113.0/24`, `198.51.100.0/24`, `2001:db8:100::/48`), 1 infrastructure prefix (`10.0.0.0/24`, `is_infrastructure=true`), one simulated exporter (`127.0.0.1`), a global alert policy + one `auto_rtbh` policy scoped to customer 1.

### 8.3 Flow generator (`scripts/flowgen/`)

A Go program that emits NetFlow v9 / IPFIX / sFlow packets to the collector's listen ports. Scenarios via `--scenario`:
- `baseline` — steady mixed traffic across the seeded prefixes (web, DNS, mixed ports) at ~5k flows/s. Always run this under everything else.
- `ntp-amp` — UDP src-port 123 flood toward `203.0.113.10`, ramps to 800k pps.
- `dns-amp` — UDP src-port 53 flood, large packets.
- `syn-flood` — TCP SYN storm, spoofed sources, toward `198.51.100.5`.
- `carpet-bomb` — low-rate flood spread across all of `198.51.100.0/24`.
- `udp-flood-v6` — volumetric toward the v6 prefix.
- `flash-crowd` — legitimate-looking spike (high uniq_src entropy, normal ports) — MUST NOT trigger (false-positive guard).

`scripts/dev-attack.sh <scenario>` wraps it. Generator must respect a `--sampling N` flag and set the NetFlow sampling field so you can verify enrich normalization.

### 8.4 Makefile dev targets

```
make deps           # docker compose -f deploy/dev/docker-compose.dev.yml up -d (waits for healthy)
make migrate-up     # apply CH + PG migrations
make seed           # load demo data
make gen            # oapi-codegen + sqlc + openapi-typescript
make dev            # deps + migrate + seed + run backend (air) + web (bun dev) via a process runner
make dev-backend    # air only
make dev-web        # cd web && bun install && bun dev
make attack S=ntp-amp   # ./scripts/dev-attack.sh ntp-amp
make down           # tear down deps
```

### 8.5 Dev workflow (document this in README)

1. `make deps && make migrate-up && make seed`
2. `make dev` → backend on :8080 (API), :9090 (metrics/health), Nuxt on :3000.
3. In another shell: `make attack S=baseline &` then `make attack S=ntp-amp`.
4. Watch `/attacks` light up; with the seeded `auto_rtbh` policy + `dry_run:true` (default), a `dry_run` mitigation row appears showing the exact RTBH that would be sent. Set `FS_MITIGATE__DRY_RUN=false FS_MITIGATE__ENABLED=true` and re-run to see it announced to `gobgp-peer` (`docker compose exec gobgp-peer gobgp global rib`).

---

## 9. Production stack

Single-node reference (scales to role-split later). Everything behind Traefik with Let's Encrypt. **Mitigation peers with real edge routers / route reflectors and ships disabled + dry-run; operator enables deliberately.**

### 9.1 Prod compose (`deploy/prod/docker-compose.prod.yml`)

```
services:
  traefik:        # v3, :80/:443, ACME TLS-ALPN, dashboard on internal only
  flowsentryd:    # built from repo (multi-stage Dockerfile, distroless/static, non-root)
                  #   - UDP 2055/6343 published on host (network_mode considerations below)
                  #   - reads /etc/flowsentry/config.yaml (mounted), secrets via env_file
                  #   - depends_on clickhouse+postgres healthy
  web:            # Nuxt 3 built (bun run build), node/bun runtime, behind traefik
  clickhouse:     # 24.8, persistent volume, tuned config.d (see 9.3), NOT exposed publicly
  postgres:       # 16, persistent volume, daily pg_dump sidecar/cron, NOT exposed publicly
  prometheus:     # scrapes flowsentryd internal metrics (profile: obs)
  grafana:        # dashboards (profile: obs)
```

Networking notes that MUST be honored:
- Flow UDP must reach `flowsentryd` with **original source IP intact** (exporter allowlist + per-exporter attribution depend on it). Publish UDP ports directly (`ports: ["2055:2055/udp","6343:6343/udp"]`) — Docker's userland proxy preserves source IP for UDP via the host; verify on deploy and document the `iptables`/`--userland-proxy=false` caveat. For high pps, prefer `network_mode: host` for `flowsentryd` and bind it to the host interface, keeping Traefik/web/db on the bridge network. Document both options; default the compose to host-network for `flowsentryd`.
- BGP (TCP 179) from `flowsentryd` to edge routers: with host networking this is direct; otherwise expose 179 outbound (it's client-initiated so usually fine on bridge).
- Only Traefik (80/443) and the flow UDP ports are reachable from outside. API/UI only via Traefik. ClickHouse/Postgres never published.

### 9.2 Dockerfiles

- Backend: multi-stage. Stage 1 `golang:1.23` builds static binary (`CGO_ENABLED=0`, `-trimpath`, version ldflags). Stage 2 `gcr.io/distroless/static:nonroot`. Copy binary + migrations. Healthcheck hits `/healthz` on internal port.
- Web: stage 1 `oven/bun:1` `bun install --frozen-lockfile && bun run build`; stage 2 runtime serving `.output` (Nitro node-server) as non-root.
- `.dockerignore` excludes `web/node_modules`, build caches, pcaps.

### 9.3 ClickHouse prod tuning (`deploy/prod` config.d)

`max_server_memory_usage_to_ram_ratio` set for the box; `background_pool_size` raised; async inserts **off** (we batch in-app); `merge_tree` `parts_to_throw_insert` raised; enforce the TTLs from §6.1. Provide a `users.d/flowsentry.xml` with a least-privilege user (DML + DDL on `flowsentry` db only). Document expected disk: budget bytes/day = sustained_flows_per_sec × ~60 bytes × 86400 × retention_days; size the volume for 7-day raw + rollups with 40% headroom.

### 9.4 Postgres prod

Tuned `shared_buffers`/`work_mem` for the box; `pgcrypto` for SNMP community encryption; nightly `pg_dump` to a mounted backup volume (cron sidecar) with 14-day rotation; document PITR option (WAL archiving) as the upgrade path. Connection pool via pgx (max 20).

### 9.5 `deploy/prod/.env.example`

```
FS_JWT_SECRET=                 # openssl rand -base64 48
FS_CLICKHOUSE__DSN=clickhouse://flowsentry:CHANGE@clickhouse:9000/flowsentry
FS_POSTGRES__DSN=postgres://flowsentry:CHANGE@postgres:5432/flowsentry?sslmode=disable
FS_MITIGATE__ENABLED=false     # leave false until BGP peering verified
FS_MITIGATE__DRY_RUN=true      # flip to false only after dry-run RIB looks correct
FS_MITIGATE__LOCAL_ASN=
FS_MITIGATE__ROUTER_ID=
ACME_EMAIL=
DOMAIN=flowsentry.example.net
CH_PASSWORD=
PG_PASSWORD=
GRAFANA_ADMIN_PASSWORD=
```

### 9.6 Prod runbook (put in `deploy/prod/README.md`)

1. Provision host (§10.4 sysctl applied, Docker + compose plugin installed).
2. `cp .env.example .env`, fill secrets, set `DOMAIN`/`ACME_EMAIL`.
3. Write `/etc/flowsentry/config.yaml` from the §4 template; list real `peers`, `rtbh.community`, upstream communities.
4. `docker compose -f docker-compose.prod.yml up -d clickhouse postgres` → wait healthy → `make migrate-up` (point DSNs at prod) → create the admin user (one-shot `flowsentryd --create-admin`).
5. `docker compose up -d` (all). Confirm TLS, login, exporters reporting flows.
6. Point one router's flow export + a single SNMP community at FlowSentry; confirm flows + interface names appear.
7. Configure BGP peering on the router(s) toward `router_id`; keep `FS_MITIGATE__ENABLED=true FS_MITIGATE__DRY_RUN=true`. Trigger (or wait for) an event; inspect the `dry_run` mitigation and confirm the prefix/communities are exactly what you'd announce.
8. Only then set `DRY_RUN=false`. Verify a withdraw cycle works (`DELETE /mitigations/{id}` → gone from router RIB).
9. Set up Prometheus alerts: ingest rate drops to 0, CH dropped rows > 0 sustained, BGP peer down, active attacks, disk > 80%.

### 9.7 HA notes (document, implement later)

Dual collectors fed by per-router dual flow export; mitigation leader-election via Postgres advisory lock so only one node announces; both ingest, both detect, only leader mitigates. ClickHouse can stay single-node initially (flows are disposable) or go to a 2-shard cluster. Not in scope for v1 build — leave interface seams (the mitigation engine already centralizes all announce calls, which is the only thing that must be singleton).

---

## 10. Cross-cutting requirements

### 10.1 Testing

- **Unit**: enrich normalization (sampling math, overflow), LPM correctness (v4/v6, longest-prefix, infrastructure flag), each signature evaluator with crafted window snapshots, policy decision matrix (incl. infra refusal, dry-run, caps), flowspec NLRI builder, RTBH community attachment, JWT/RBAC.
- **Golden decode**: replay `test/pcaps/*.pcap` (real NetFlow v9, IPFIX, sFlow captures) through ingest, assert exact parsed `RawFlow`s. Ship at least one pcap per protocol.
- **Integration** (build tag `integration`, uses dev compose): full pipeline — flowgen `ntp-amp` → assert `attack_events` row with vector `udp_amp_ntp` within 15s, assert `dry_run` mitigation created with correct /32 target; `flash-crowd` → assert NO attack created (false-positive guard); withdraw lifecycle against `gobgp-peer` RIB.
- Detection evaluators must have table-driven tests; target ≥ 80% coverage on `internal/detect` and `internal/mitigate`.
- CI: `golangci-lint`, `go test ./...`, `go build`, `bun run typecheck` + `bun run build` in `web/`.

### 10.2 Security

- argon2id for passwords; API keys are `fs_` + 32 random bytes base62, stored as sha256, shown once.
- JWT HS256 with `jwt_secret`; short access TTL + refresh.
- RBAC enforced in middleware AND re-checked in handlers for mutations.
- All mitigation + config mutations audited (§5.4).
- SNMP communities and SMTP creds encrypted at rest (pgcrypto).
- No secrets in logs; redact DSNs. CORS locked to configured origins. Security headers via Traefik middleware.
- Exporter allowlist prevents flow injection; BGP accepts no inbound routes by default (we only announce).

### 10.3 Performance budget

- Decode + enrich: ≤ 5 µs/flow median on the reference box; verify with a `go test -bench` over the generator.
- Detection eval loop: ≤ 50 ms per `eval_interval` at 1M active keys.
- ClickHouse insert: sustain 200k rows/s with `batch_size=20000`.
- Memory: hard ceiling via key LRU; document measured RSS at 200k flows/s + 1M keys.

### 10.4 Host sysctl (`deploy/prod/sysctl.d/99-flowsentry.conf`)

```
net.core.rmem_max=33554432
net.core.rmem_default=33554432
net.core.netdev_max_backlog=10000
```
README must instruct applying these and raising file descriptors (`LimitNOFILE` in the unit / compose `ulimits`).

---

## 11. Build phases (execute in order; each gate MUST pass)

> After each phase: run `golangci-lint run`, `go build ./...`, the phase's tests, and commit. Do not start the next phase with a failing gate.

**Phase 0 — Scaffold.** Repo tree (§3), `go.mod`, Makefile skeleton, `.golangci.yml` (with depguard import rules §3), `.air.toml`, empty `config.yaml`, dev compose with clickhouse+postgres+gobgp-peer, both migration dirs with the §6 DDL, `make deps`/`migrate-up` working. `cmd/flowsentryd/main.go` loads+validates config and logs "started". **Gate**: `make deps && make migrate-up` succeeds; binary boots and connects to CH+PG (readiness OK); compose healthchecks green.

**Phase 1 — Ingest + storage.** goflow2 UDP listeners (SO_REUSEPORT), template store w/ persistence, `RawFlow`, exporter allowlist, ClickHouse batch writer + the `flows` table (no rollups yet). Minimal enrich (sampling normalize only). flowgen `baseline` scenario. **Gate**: golden-decode tests pass for v9/IPFIX/sFlow pcaps; `flowgen baseline` produces rows in `flows` with correct normalized bytes/packets; `fs_ingest_flows_total` increments; survives generator at 50k flows/s without dropping decode.

**Phase 2 — Full enrichment + rollups + read queries.** SNMP pollers + ifIndex cache + `interfaces` table; patricia customer/prefix map with hot reload; geo/asn; direction; rollup MVs (`flows_1m`,`flows_1h`); CH query layer (§6.1 functions). **Gate**: seeded prefixes attribute flows to correct customers (incl. v6 + longest-prefix + infra flag); SNMP populates interface names for the sim exporter; `TopTalkers`/`TimeSeries` return correct numbers vs a known generated load.

**Phase 3 — Detection.** Windows/sketches, baselines, all signature evaluators, attack-event lifecycle, Postgres `attack_events`, event bus + WS hub skeleton. **Gate**: integration — `ntp-amp`→`udp_amp_ntp`, `syn-flood`→`syn_flood`, `carpet-bomb`→`carpet_bomb`, each within 15s with correct evidence; `flash-crowd` triggers nothing; eval loop within perf budget at 1M keys (bench).

**Phase 4 — Mitigation.** Embedded gobgp, RTBH + Flowspec builders, policy engine (auto/suggested/dry-run, safety rails, infra refusal, caps), TTL expiry, startup reconcile, `mitigations` + `audit_log`, peer with dev `gobgp-peer`. **Gate**: integration — auto_rtbh policy + dry_run produces correct `dry_run` row; with dry_run off, `/32` appears in `gobgp-peer` RIB with right communities; withdraw removes it; infra prefix is refused + audited; exceeding `max_concurrent` is refused; restart reconciles RIB to DB.

**Phase 5 — API + auth.** Finalize `api/openapi.yaml`; generate stubs; implement all handlers (§7.7), JWT + API keys + RBAC, rate limiting, WS subscriptions, audit on mutations, `--create-admin`. **Gate**: OpenAPI validates; generated client compiles; auth + RBAC tests pass (viewer can't mutate, operator can't admin); manual RTBH via API reaches dev peer; WS streams attack + toptalker events.

**Phase 6 — UI.** Nuxt 3 app, typed client from spec, all pages (§7.8), live WS dashboard, mitigation approve/withdraw with blast-radius confirm, explore query builder, policy "what-would-it-catch" preview. **Gate**: `bun run typecheck && bun run build` clean; full manual e2e in dev — login → see baseline traffic → launch `ntp-amp` → attack appears live → approve suggested mitigation → see dry_run/announcement → withdraw.

**Phase 7 — Observability + prod packaging.** All metrics (§7.9), Grafana dashboard JSON, `/healthz` `/readyz`, both Dockerfiles, prod compose + Traefik + ACME, `.env.example`, sysctl file, prod README runbook (§9.6), pg_dump backup sidecar, CI workflow. **Gate**: `docker compose -f deploy/prod/docker-compose.prod.yml up -d` on a clean host brings up TLS UI + API; metrics scraped; a flow from a real/simulated exporter over the published UDP port is attributed and visible; dry-run mitigation path verified against a test BGP peer.

**Phase 8 — Hardening.** Backpressure/shed tests under overload, FD/buffer limits, redaction audit, load test to perf budgets (§10.3) with documented results, HA seams documented (§9.7). **Gate**: sustained 200k flows/s for 30 min with bounded memory and zero detection drops; shed levels engage and recover as designed; documented RSS/CPU/disk figures committed to `deploy/prod/README.md`.

---

## 12. Coding conventions

- Go: standard layout, `context.Context` first arg on anything I/O; wrap errors `fmt.Errorf("...: %w", err)`; no `panic` in library code; `errgroup` for service lifecycle; table-driven tests. Public funcs documented. No global mutable state except metric registries.
- SQL: sqlc for Postgres (no hand-rolled scanning, no ORM); migrations are append-only and reversible.
- API: spec-first always — change `openapi.yaml`, regenerate, then implement. Never hand-edit generated files.
- TS/Vue: `<script setup lang="ts">`, strict mode, no `any`; API types come only from the generated client; components ≤ 200 lines.
- Commits: conventional commits, one phase = a series of small commits, never a single mega-commit.
- Comments explain *why*; mark deviations `// DECISION:`.

---

## 13. NEVER DO

1. **Never** announce a BGP route while `mitigate.enabled=false` or `dry_run=true`. Dry-run writes DB + logs only.
2. **Never** auto-mitigate a prefix flagged `is_infrastructure`, or any RTBH wider than /32 (v4) / /128 (v6).
3. **Never** exceed `rtbh.max_concurrent` / `flowspec.max_rules` — refuse and alert instead.
4. **Never** apply backpressure from ClickHouse/storage onto ingest or detection — flows are disposable, detection must survive storage loss. Shed per §5.1 only.
5. **Never** block the hot path on SNMP, GeoIP, Postgres, or a slow WS client.
6. **Never** let per-key detection state grow unbounded — LRU evict, enforce the memory ceiling.
7. **Never** trust an exporter not in the allowlist; never accept inbound BGP routes.
8. **Never** hand-edit generated code (oapi-codegen, sqlc, openapi-typescript). Change the source and regenerate.
9. **Never** put secrets in logs or commit real secrets/`.env`; redact DSNs and SNMP communities.
10. **Never** use an ORM, an internal HTTP hop between in-process services, or Postgres for flow analytics.
11. **Never** skip a phase gate or merge with a failing `golangci-lint`/test.
12. **Never** expose ClickHouse/Postgres/pprof/metrics on a public interface.

---

## 14. Definition of done

`make dev` runs the whole stack from clean; `make attack S=ntp-amp` produces a detected, classified attack visible live in the UI with a correct dry-run mitigation; `docker compose -f deploy/prod/docker-compose.prod.yml up -d` stands up a TLS-secured production instance that ingests real exporter flows, attributes them to customers, detects attacks, and can announce + withdraw RTBH/Flowspec against a peered router after the operator disables dry-run. All phase gates green; load + perf figures documented; NEVER-DO list honored throughout.
