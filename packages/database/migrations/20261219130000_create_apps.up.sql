-- create_apps: apply. Order columns per .claude/rules/postgres-column-alignment.md.
-- Apps come from the hub's apps file (#39), not the database. The hub keeps each app's access
-- level as of the last good load, so a reload after a restart still writes the Activity log entry
-- for a changed level (#35), and each person's pinned apps. App keys carry no foreign key: an app
-- removed from the file keeps its pins until it is back or the account goes.

CREATE TABLE app_levels (
  app_key text PRIMARY KEY,
  -- public, signed-in, managers or administrators.
  access  text NOT NULL CHECK (access IN ('public', 'signed-in', 'managers', 'administrators'))
);

CREATE TABLE app_pins (
  created_at timestamptz NOT NULL,
  account_id uuid        NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
  app_key    text        NOT NULL,
  PRIMARY KEY (account_id, app_key)
);
