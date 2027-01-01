-- create_firewall_read_grants: revert everything the .up.sql file does.

DROP TRIGGER devices_clear_firewall_grants ON devices;
DROP FUNCTION clear_firewall_grants_on_device_change();
DROP TABLE firewall_read_grants;
DROP FUNCTION bump_firewall_grant_revision();
ALTER TABLE devices DROP COLUMN firewall_grant_revision;
