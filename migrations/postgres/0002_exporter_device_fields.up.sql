ALTER TABLE exporters
  ADD COLUMN site TEXT NOT NULL DEFAULT '',
  ADD COLUMN description TEXT NOT NULL DEFAULT '',
  ADD COLUMN flow_protocol TEXT NOT NULL DEFAULT 'netflow_v9'
    CHECK (flow_protocol IN ('netflow_v5', 'netflow_v9', 'ipfix', 'sflow')),
  ADD COLUMN flow_port INT NOT NULL DEFAULT 2055 CHECK (flow_port > 0 AND flow_port <= 65535),
  ADD COLUMN sampling_rate INT NOT NULL DEFAULT 1 CHECK (sampling_rate > 0),
  ADD COLUMN snmp_port INT NOT NULL DEFAULT 161 CHECK (snmp_port > 0 AND snmp_port <= 65535);
