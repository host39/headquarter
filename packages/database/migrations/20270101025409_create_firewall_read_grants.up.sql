-- create_firewall_read_grants: apply. Order columns per .claude/rules/postgres-column-alignment.md.

ALTER TABLE devices
  ADD COLUMN firewall_grant_revision bigint NOT NULL DEFAULT 0
    CHECK (firewall_grant_revision >= 0);

CREATE TABLE firewall_read_grants (
  issued_at           timestamptz NOT NULL,
  expires_at          timestamptz,
  device_id           uuid        NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
  grantee_id          uuid        NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
  policy_read         boolean     NOT NULL,
  activity_read       boolean     NOT NULL,
  destinations        boolean     NOT NULL,
  policy_destinations boolean     NOT NULL DEFAULT false,
  management_consent  boolean     NOT NULL DEFAULT false,
  PRIMARY KEY (device_id, grantee_id),
  CHECK (policy_read OR activity_read OR management_consent),
  CHECK (NOT destinations OR activity_read),
  CHECK (NOT policy_destinations OR policy_read),
  CHECK (expires_at IS NULL OR expires_at > issued_at)
);

CREATE INDEX firewall_read_grants_grantee_idx ON firewall_read_grants (grantee_id);

-- Account deletion also advances the device's revision through the foreign-key cascade.
CREATE FUNCTION bump_firewall_grant_revision() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public AS $$
BEGIN
  UPDATE public.devices
    SET firewall_grant_revision = firewall_grant_revision + 1
    WHERE id = CASE WHEN TG_OP = 'DELETE' THEN OLD.device_id ELSE NEW.device_id END;
  IF TG_OP = 'UPDATE' AND NEW.device_id IS DISTINCT FROM OLD.device_id THEN
    UPDATE public.devices
      SET firewall_grant_revision = firewall_grant_revision + 1
      WHERE id = OLD.device_id;
  END IF;
  RETURN NULL;
END;
$$;

CREATE TRIGGER firewall_read_grants_revision
  AFTER INSERT OR UPDATE OR DELETE ON firewall_read_grants
  FOR EACH ROW EXECUTE FUNCTION bump_firewall_grant_revision();

-- Ownership can also change through the owner account's ON DELETE SET NULL.
CREATE FUNCTION clear_firewall_grants_on_device_change() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public AS $$
BEGIN
  DELETE FROM public.firewall_read_grants WHERE device_id = NEW.id;
  -- The owner or availability changed even if the device had no delegated grants.
  UPDATE public.devices
    SET firewall_grant_revision = firewall_grant_revision + 1
    WHERE id = NEW.id;
  RETURN NULL;
END;
$$;

CREATE TRIGGER devices_clear_firewall_grants
  AFTER UPDATE OF owner_id, state ON devices
  FOR EACH ROW
  WHEN (OLD.owner_id IS DISTINCT FROM NEW.owner_id OR
        (OLD.state = 'active' AND NEW.state IS DISTINCT FROM OLD.state))
  EXECUTE FUNCTION clear_firewall_grants_on_device_change();
