CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE users (
  id BIGSERIAL PRIMARY KEY,
  email TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('admin','operator','viewer')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE api_keys (
  id BIGSERIAL PRIMARY KEY,
  name TEXT NOT NULL,
  key_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('admin','operator','viewer')),
  last_used_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  revoked_at TIMESTAMPTZ
);

CREATE TABLE customers (
  id BIGSERIAL PRIMARY KEY,
  external_id TEXT,
  name TEXT NOT NULL,
  reseller_id BIGINT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE prefixes (
  id BIGSERIAL PRIMARY KEY,
  cidr CIDR NOT NULL,
  customer_id BIGINT REFERENCES customers(id) ON DELETE CASCADE,
  description TEXT,
  is_infrastructure BOOLEAN NOT NULL DEFAULT false,
  UNIQUE (cidr)
);
CREATE INDEX prefixes_cidr_gist ON prefixes USING gist (cidr inet_ops);

CREATE TABLE exporters (
  id BIGSERIAL PRIMARY KEY,
  name TEXT NOT NULL,
  address INET NOT NULL UNIQUE,
  snmp_version TEXT NOT NULL DEFAULT '2c',
  snmp_community TEXT,
  snmp_v3 JSONB,
  enabled BOOLEAN NOT NULL DEFAULT true
);

CREATE TABLE interfaces (
  exporter_id BIGINT REFERENCES exporters(id) ON DELETE CASCADE,
  if_index INT NOT NULL,
  name TEXT,
  alias TEXT,
  speed_bps BIGINT,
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
  vector TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('info','warning','critical')),
  peak_pps BIGINT,
  peak_bps BIGINT,
  peak_fps BIGINT,
  uniq_sources BIGINT,
  evidence JSONB NOT NULL,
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
  target CIDR NOT NULL,
  flowspec_match JSONB,
  flowspec_action JSONB,
  communities TEXT[],
  ttl INTERVAL NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  created_by TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  withdrawn_at TIMESTAMPTZ,
  error TEXT
);
CREATE INDEX mitigations_active ON mitigations (state) WHERE state IN ('pending','active');

CREATE TABLE audit_log (
  id BIGSERIAL PRIMARY KEY,
  at TIMESTAMPTZ NOT NULL DEFAULT now(),
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  object_type TEXT,
  object_id TEXT,
  detail JSONB NOT NULL DEFAULT '{}'
);

CREATE TABLE notification_channels (
  id BIGSERIAL PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('webhook','slack','email')),
  name TEXT NOT NULL,
  config JSONB NOT NULL,
  min_severity TEXT NOT NULL DEFAULT 'warning',
  enabled BOOLEAN NOT NULL DEFAULT true
);
