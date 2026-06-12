INSERT INTO users (email, password_hash, role)
VALUES ('admin@local', '$argon2id$v=19$m=65536,t=3,p=4$mYSDlS+WLTJe44Nd7wGDbQ$yxpljVoZ/3IRdHGfVrmrroorfPij2HB2MoHiO0cUS4Y', 'admin')
ON CONFLICT (email) DO UPDATE
SET password_hash = EXCLUDED.password_hash,
    role = EXCLUDED.role;

INSERT INTO customers (id, external_id, name, reseller_id) VALUES
  (1, 'demo-1', 'Acme Hosting', NULL),
  (2, 'demo-2', 'Northwind Apps', NULL),
  (3, 'demo-3', 'Example IPv6 Tenant', NULL)
ON CONFLICT (id) DO NOTHING;

INSERT INTO prefixes (cidr, customer_id, description, is_infrastructure) VALUES
  ('203.0.113.0/24', 1, 'Acme demo v4', false),
  ('198.51.100.0/24', 2, 'Northwind demo v4', false),
  ('2001:db8:100::/48', 3, 'Example demo v6', false),
  ('10.0.0.0/24', 1, 'Infrastructure', true)
ON CONFLICT (cidr) DO NOTHING;

INSERT INTO exporters (
  name, address, site, description, flow_protocol, flow_port, sampling_rate,
  snmp_version, snmp_port, snmp_community, snmp_v3, enabled
)
VALUES (
  'local-sim', '127.0.0.1', 'lab', 'Synthetic local flow source',
  'netflow_v9', 2055, 1, '2c', 161, 'public', '{}', true
)
ON CONFLICT (address) DO NOTHING;

INSERT INTO detection_policies (name, scope, thresholds, action, enabled)
SELECT 'global-alert', 'global', '{"pps": 100000, "bps": 2000000000, "fps": 20000, "uniq_src": 5000, "baseline_sigma": 4.0, "syn_ratio": 5.0}', 'alert', true
WHERE NOT EXISTS (SELECT 1 FROM detection_policies WHERE name = 'global-alert');

INSERT INTO detection_policies (name, scope, customer_id, thresholds, action, enabled)
SELECT 'customer-1-auto-rtbh', 'customer', 1, '{"pps": 500000, "bps": 5000000000, "fps": 50000, "uniq_src": 10000, "baseline_sigma": 4.0, "syn_ratio": 5.0}', 'auto_rtbh', true
WHERE NOT EXISTS (SELECT 1 FROM detection_policies WHERE name = 'customer-1-auto-rtbh');

SELECT setval(pg_get_serial_sequence('users', 'id'), COALESCE((SELECT max(id) FROM users), 1), true);
SELECT setval(pg_get_serial_sequence('customers', 'id'), COALESCE((SELECT max(id) FROM customers), 1), true);
SELECT setval(pg_get_serial_sequence('prefixes', 'id'), COALESCE((SELECT max(id) FROM prefixes), 1), true);
SELECT setval(pg_get_serial_sequence('exporters', 'id'), COALESCE((SELECT max(id) FROM exporters), 1), true);
SELECT setval(pg_get_serial_sequence('detection_policies', 'id'), COALESCE((SELECT max(id) FROM detection_policies), 1), true);
