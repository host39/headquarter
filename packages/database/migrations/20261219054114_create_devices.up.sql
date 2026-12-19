-- create_devices: apply. Order columns per .claude/rules/postgres-column-alignment.md.
-- Devices, their enrollment tokens and the audit log (ADR-009, ADR-010).

CREATE TABLE devices (
  created_at    timestamptz NOT NULL,
  updated_at    timestamptz NOT NULL,
  last_seen_at  timestamptz NOT NULL,
  approved_at   timestamptz,
  -- When the device was rejected or revoked.
  archived_at   timestamptz,
  revision      integer     NOT NULL,
  id            uuid        PRIMARY KEY,
  -- Cleared when the owner's account is deleted, until an administrator assigns a new owner.
  owner_id      uuid        REFERENCES auth.users (id) ON DELETE SET NULL,
  -- The device this pending enrollment replaces; on approval it takes over that device's record.
  replaces      uuid        REFERENCES devices (id) ON DELETE CASCADE,
  read_only     boolean     NOT NULL,
  state         text        NOT NULL CHECK (state IN ('pending', 'active', 'rejected', 'revoked')),
  platform      text        NOT NULL CHECK (platform IN ('linux', 'openwrt')),
  name          text        NOT NULL,
  hostname      text        NOT NULL,
  agent_version text        NOT NULL,
  address       text,
  key_algorithm text        NOT NULL DEFAULT 'ed25519' CHECK (key_algorithm = 'ed25519'),
  -- SHA-256 of the device key's Subject Public Key Info.
  key_hash      bytea       NOT NULL UNIQUE CHECK (octet_length(key_hash) = 32),
  CHECK (replaces IS NULL OR state = 'pending'),
  CHECK ((archived_at IS NOT NULL) = (state IN ('rejected', 'revoked')))
);

CREATE INDEX devices_owner_id_idx ON devices (owner_id);
CREATE INDEX devices_replaces_idx ON devices (replaces);

-- Keys of deleted or replaced devices, which may never enroll again.
CREATE TABLE retired_keys (
  retired_at timestamptz NOT NULL,
  key_hash   bytea       PRIMARY KEY CHECK (octet_length(key_hash) = 32)
);

CREATE TABLE enrollment_tokens (
  created_at       timestamptz NOT NULL,
  expires_at       timestamptz NOT NULL,
  used_at          timestamptz,
  created_by       uuid        NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
  owner_id         uuid        NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
  replaces         uuid        REFERENCES devices (id) ON DELETE CASCADE,
  read_only        boolean     NOT NULL,
  require_approval boolean     NOT NULL,
  -- The token's lookup handle (base64url); not secret.
  id               text        PRIMARY KEY,
  platform         text        NOT NULL CHECK (platform IN ('linux', 'openwrt')),
  name             text        NOT NULL,
  -- SHA-256 of the token secret; the secret itself is never stored.
  secret_hash      bytea       NOT NULL CHECK (octet_length(secret_hash) = 32),
  CHECK (replaces IS NULL OR require_approval)
);

CREATE INDEX enrollment_tokens_expires_at_idx ON enrollment_tokens (expires_at);
CREATE INDEX enrollment_tokens_replaces_idx ON enrollment_tokens (replaces);

-- Append-only: no route updates or deletes entries. Device and actor ids stay after the device or
-- account is deleted, so they carry no foreign key.
CREATE TABLE audit_log (
  created_at timestamptz NOT NULL,
  id         uuid        PRIMARY KEY,
  actor_id   uuid,
  device_id  uuid,
  action     text        NOT NULL,
  details    jsonb       NOT NULL
);

CREATE INDEX audit_log_created_at_idx ON audit_log (created_at);
CREATE INDEX audit_log_device_id_idx ON audit_log (device_id, created_at);
