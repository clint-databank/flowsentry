ALTER TABLE exporters
  DROP COLUMN IF EXISTS last_error,
  DROP COLUMN IF EXISTS last_error_at,
  DROP COLUMN IF EXISTS last_packet_at,
  DROP COLUMN IF EXISTS collector_errors,
  DROP COLUMN IF EXISTS collector_flows,
  DROP COLUMN IF EXISTS collector_packets;
