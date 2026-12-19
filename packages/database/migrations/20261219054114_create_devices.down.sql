-- create_devices: revert everything the .up.sql file does.

DROP TABLE audit_log;
DROP TABLE enrollment_tokens;
DROP TABLE retired_keys;
DROP TABLE devices;
