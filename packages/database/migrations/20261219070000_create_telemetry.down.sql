-- create_telemetry: revert everything the .up.sql file does.

DROP TABLE telemetry_hourly;
DROP TABLE telemetry_instances;
DROP TABLE telemetry_samples;
DROP TABLE telemetry_latest;
