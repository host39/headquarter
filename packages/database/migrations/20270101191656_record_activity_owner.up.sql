-- An owner can read only entries recorded for their account. The current device owner is
-- not evidence of who owned it when an older entry was written, so leave those rows NULL.
ALTER TABLE audit_log
  ADD COLUMN owner_at_write uuid REFERENCES auth.users (id) ON DELETE SET NULL;

CREATE INDEX audit_log_owner_at_write_idx ON audit_log (owner_at_write, created_at, id)
  WHERE owner_at_write IS NOT NULL;
