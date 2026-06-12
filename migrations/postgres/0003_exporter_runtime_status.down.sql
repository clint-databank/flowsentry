ALTER TABLE exporters
  DROP COLUMN IF EXISTS status_error,
  DROP COLUMN IF EXISTS status,
  DROP COLUMN IF EXISTS last_poll_at,
  DROP COLUMN IF EXISTS last_seen_at;
