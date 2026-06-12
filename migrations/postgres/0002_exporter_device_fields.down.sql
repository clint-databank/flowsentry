ALTER TABLE exporters
  DROP COLUMN IF EXISTS snmp_port,
  DROP COLUMN IF EXISTS sampling_rate,
  DROP COLUMN IF EXISTS flow_port,
  DROP COLUMN IF EXISTS flow_protocol,
  DROP COLUMN IF EXISTS description,
  DROP COLUMN IF EXISTS site;
