-- create_alerts: apply. Order columns per .claude/rules/postgres-column-alignment.md.
-- Alerts (#167, ADR-019): what a rule found wrong with a device, what each channel was told about
-- it, and the times messages are held back. The rules themselves are built in or come from the
-- hub's rules file, so a rule key carries no foreign key.

CREATE TABLE alerts (
  fired_at        timestamptz NOT NULL,
  acknowledged_at timestamptz,
  resolved_at     timestamptz,
  id              uuid        PRIMARY KEY,
  device_id       uuid        NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
  acknowledged_by uuid        REFERENCES auth.users (id) ON DELETE SET NULL,
  rule            text        NOT NULL,
  severity        text        NOT NULL CHECK (severity IN ('warning', 'critical')),
  -- The field the alert came from, deleted with the field's data; null for a silent device.
  field           text,
  -- The mount, sensor, disk, service or container; empty when there is only one.
  instance        text        NOT NULL,
  summary         text        NOT NULL,
  resolution      text        CHECK (resolution IN ('recovered', 'unwatched')),
  CHECK ((resolved_at IS NULL) = (resolution IS NULL))
);

-- One open alert for each thing that is wrong.
CREATE UNIQUE INDEX alerts_open_idx ON alerts (device_id, rule, instance)
  WHERE resolved_at IS NULL;
CREATE INDEX alerts_device_id_idx ON alerts (device_id, fired_at);
CREATE INDEX alerts_resolved_at_idx ON alerts (resolved_at);

-- The last message a channel sent about an alert.
CREATE TABLE alert_notices (
  sent_at  timestamptz NOT NULL,
  alert_id uuid        NOT NULL REFERENCES alerts (id) ON DELETE CASCADE,
  -- It said that the alert ended.
  resolved boolean     NOT NULL,
  channel  text        NOT NULL,
  PRIMARY KEY (alert_id, channel)
);

CREATE TABLE alert_silences (
  created_at timestamptz NOT NULL,
  ends_at    timestamptz NOT NULL,
  id         uuid        PRIMARY KEY,
  -- Null for every device.
  device_id  uuid        REFERENCES devices (id) ON DELETE CASCADE,
  created_by uuid        REFERENCES auth.users (id) ON DELETE SET NULL,
  -- Null for every rule.
  rule       text
);

CREATE INDEX alert_silences_ends_at_idx ON alert_silences (ends_at);
