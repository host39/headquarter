-- create_alerts: revert everything the .up.sql file does.

DROP TABLE alert_silences;
DROP TABLE alert_notices;
DROP TABLE alerts;
