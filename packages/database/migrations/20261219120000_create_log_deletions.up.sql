-- create_log_deletions: apply. Order columns per .claude/rules/postgres-column-alignment.md.
-- Deletions of stored log lines that a sharing change or a device deletion asked for (ADR-011,
-- "Consent Deletion"). The log store (VictoriaLogs) cannot share a PostgreSQL transaction, so the
-- hub records each deletion with the change and runs it until the store reports it finished. The
-- device id carries no foreign key: a deleted device's lines are deleted after it.

CREATE TABLE log_deletions (
  created_at timestamptz NOT NULL,
  id         uuid        PRIMARY KEY,
  device_id  uuid        NOT NULL,
  -- Log field ids and file patterns; empty for every line of the device.
  keys       text[]      NOT NULL,
  -- The log store's task while it runs.
  task_id    text
);

CREATE INDEX log_deletions_created_at_idx ON log_deletions (created_at);
