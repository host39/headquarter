DROP INDEX audit_log_owner_at_write_idx;
ALTER TABLE audit_log DROP COLUMN owner_at_write;
