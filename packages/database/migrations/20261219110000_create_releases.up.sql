-- create_releases: apply. Order columns per .claude/rules/postgres-column-alignment.md.
-- Signed agent releases the hub mirrors for its agents (ADR-012). The hub verified each manifest
-- against the release keys on import; agents verify it again, so these rows need no trust.

CREATE TABLE releases (
  imported_at timestamptz NOT NULL,
  version     text        PRIMARY KEY,
  -- The signed bytes of release.json, served as they are.
  manifest    bytea       NOT NULL,
  -- The text of release.json.minisig.
  signature   text        NOT NULL
);

-- The artifacts of a release the operator imported; platforms no device uses can be left out.
CREATE TABLE release_files (
  version text  NOT NULL REFERENCES releases (version) ON DELETE CASCADE,
  file    text  NOT NULL,
  bytes   bytea NOT NULL,
  PRIMARY KEY (version, file)
);
