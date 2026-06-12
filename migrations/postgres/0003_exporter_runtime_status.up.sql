ALTER TABLE exporters
  ADD COLUMN last_seen_at TIMESTAMPTZ,
  ADD COLUMN last_poll_at TIMESTAMPTZ,
  ADD COLUMN status TEXT NOT NULL DEFAULT 'unknown'
    CHECK (status IN ('unknown', 'up', 'down', 'disabled')),
  ADD COLUMN status_error TEXT NOT NULL DEFAULT '';
