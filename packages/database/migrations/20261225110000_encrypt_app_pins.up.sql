-- A revision serializes legacy pin writes with the opt-in migration and subsequent sealed edits.
-- A staged envelope may coexist with legacy pins until its owner verifies a readback.
CREATE TABLE app_pin_preferences (
  revision   bigint  NOT NULL DEFAULT 0 CHECK (revision >= 0),
  epoch      bigint  CHECK (epoch > 0),
  version    integer CHECK (version = 1),
  account_id uuid    PRIMARY KEY REFERENCES auth.users (id) ON DELETE CASCADE,
  vault_id   uuid    REFERENCES auth.vaults (user_id) ON DELETE CASCADE,
  encrypted  boolean NOT NULL DEFAULT false,
  kid        text,
  sealed     text,
  CHECK (num_nonnulls(vault_id, epoch, version, kid, sealed) IN (0, 5)),
  CHECK (vault_id IS NULL OR vault_id = account_id),
  CHECK (NOT encrypted OR sealed IS NOT NULL)
);
