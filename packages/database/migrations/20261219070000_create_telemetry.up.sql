-- create_telemetry: apply. Order columns per .claude/rules/postgres-column-alignment.md.
-- What devices report (ADR-011): the latest value per device and field, raw samples of numeric
-- gauges in day partitions (kept 48 hours; the hub creates and drops the partitions), and hourly
-- rollups kept for each field's history. Keyed by device and field, so turning a field off is a
-- few keyed deletes.

CREATE TABLE telemetry_latest (
  sampled_at  timestamptz NOT NULL,
  received_at timestamptz NOT NULL,
  device_id   uuid        NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
  field       text        NOT NULL,
  -- The value as protocol JSON: a number, text, a list, gauges or records.
  value       jsonb       NOT NULL,
  PRIMARY KEY (device_id, field)
);

-- One row per sample of a number, or per instance (mount, sensor) of a gauge; `instance` is empty
-- for a single number. Partitions are named telemetry_samples_YYYYMMDD and cover one UTC day.
CREATE TABLE telemetry_samples (
  sampled_at  timestamptz      NOT NULL,
  received_at timestamptz      NOT NULL,
  value       double precision NOT NULL,
  device_id   uuid             NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
  field       text             NOT NULL,
  instance    text             NOT NULL,
  PRIMARY KEY (device_id, field, instance, sampled_at)
) PARTITION BY RANGE (sampled_at);

-- The rollup job reads the hours that received samples since its last run.
CREATE INDEX telemetry_samples_received_at_idx ON telemetry_samples (received_at);

-- The mounts and sensors each field has samples of in an hour, to hold their number without
-- reading the samples. Kept as long as the samples.
CREATE TABLE telemetry_instances (
  hour      timestamptz NOT NULL,
  device_id uuid        NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
  field     text        NOT NULL,
  instance  text        NOT NULL,
  PRIMARY KEY (device_id, field, hour, instance)
);

CREATE TABLE telemetry_hourly (
  hour      timestamptz      NOT NULL,
  minimum   double precision NOT NULL,
  maximum   double precision NOT NULL,
  average   double precision NOT NULL,
  samples   integer          NOT NULL CHECK (samples > 0),
  device_id uuid             NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
  field     text             NOT NULL,
  instance  text             NOT NULL,
  PRIMARY KEY (device_id, field, instance, hour)
);
