-- create_commands: apply. Order columns per .claude/rules/postgres-column-alignment.md.
-- Changes sent to devices and their states (ADR-010). Each state change is also written to
-- audit_log, which keeps the history after a device and its commands are deleted.

CREATE TABLE commands (
  created_at   timestamptz NOT NULL,
  approved_at  timestamptz,
  sent_at      timestamptz,
  finished_at  timestamptz,
  -- While a command runs: when it expires waiting, or shows No Result once sent.
  expires_at   timestamptz,
  id           uuid        PRIMARY KEY,
  device_id    uuid        NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
  -- Account ids stay after the account is deleted, like audit_log's, so they carry no foreign key.
  requested_by uuid        NOT NULL,
  approved_by  uuid,
  state        text        NOT NULL CHECK (state IN ('awaiting_owner', 'queued', 'sent', 'applied',
                 'failed', 'refused', 'expired', 'no_result', 'cancelled')),
  capability   text        NOT NULL,
  -- Why it was refused (a refusal id), failed (the agent's words) or cancelled.
  reason       text,
  arguments    jsonb       NOT NULL,
  CHECK ((expires_at IS NULL) = (state NOT IN ('awaiting_owner', 'queued', 'sent')))
);

CREATE INDEX commands_device_id_idx ON commands (device_id, created_at);
-- The expiry job reads the commands still running.
CREATE INDEX commands_expires_at_idx ON commands (expires_at)
  WHERE state IN ('awaiting_owner', 'queued', 'sent');
