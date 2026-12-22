# ADR-002: Database Migrations and Local Seed

## Status

Accepted

## Context

The database package owns schema changes, seed data and optional reporting grants. A single-server deployment should be able to apply reviewed migrations at startup. Operators who separate deployment credentials from application credentials need a read-only startup check.

## Decision

### Migrations

- Scaffold a reversible SQL pair (`<timestamp>_<name>.up.sql` and `.down.sql`) with `make migrations name=<name>`. Cargo watches the migrations directory and embeds the SQL in both `server` and `migrate`.
- Review the SQL before deploying. Before 1.0, editing a baseline requires recreating disposable databases that used it. From 1.0, add a migration for each change. sqlx rejects altered checksums.
- Startup defaults to `AUTO_MIGRATE=true`. sqlx takes a PostgreSQL advisory lock, checks history and applies pending migrations before the server listens. No seed or role changes run at startup.
- With `AUTO_MIGRATE=false`, run `server migrate` before deployment. Startup only reads `_sqlx_migrations` and requires exactly the successful versions and checksums of the embedded up migrations. The manual step creates the history table even for an empty schema.
- `make migrate` and `server migrate` share one command. It applies migrations regardless of `AUTO_MIGRATE`. Supplying both `DB_READONLY_USER=readonly` and `DB_READONLY_PASSWORD` also creates or updates the reporting role, sets read-only transactions by default and limits statement time.
- Register tables and sensitive column exclusions in `packages/database/src/operations/describe/mod.rs`. The manual command grants table access explicitly. Rerun it after changing the registry to refresh those grants.

### Local Seed (SQL)

- Seed data lives in the database package under `seed/<folder>/` (`local/` for `make seed`, `dev/` for a shared development database), applied in byte-wise filename order.
- The `seed` binary refuses to run when `ENVIRONMENT=production`. To skip populated databases, set `SEED_SKIP_IF_POPULATED=1` and `SEED_SKIP_QUERY`.
- `make setup` runs migrate, then seed. Seed files are idempotent.

### Code Boundaries

| Concern | Consumed by |
| --- | --- |
| Migrations | Server startup, `server migrate` and the local `migrate` binary |
| Readonly grants and schema registry | Manual commands only |
| Seed SQL | `seed` binary (`make seed`) |
| Request handlers | Read and write through services and repositories |

## Consequences

### Positive

- Clear split between schema (migrations), fixtures (seed), and runtime (repositories).
- Operators can deploy a single image with or without schema privileges for the API account.
- The binaries share the API's `DB_*` variables and work without `psql` or the sqlx CLI.

### Negative

- Migration SQL is written by hand, so column order and reversibility depend on review (see the `postgres-column-alignment` rule).
- PostgreSQL must be reachable before the HTTP listener starts. Automatic migration requires an account allowed to change the schema.

### Neutral

- Tests that need Postgres are marked `#[ignore]` and run with the [Postgres test command](../../CLAUDE.md#local-checks).

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| Diesel with schema-diff generation | Closest to a generated workflow, but sync-first, heavier compile times, and the CLI needs `libpq` |
| SeaORM migrations in Rust code | Migrations as code are still hand-written and add an ORM layer the template does not need |
| Always require a separate migration job | Adds an extra step for a single-server deployment |

## References

- [Container deployment](../deployment-container.md)
- [env.md](../env.md)
- [ADR-001: Domain-Driven Design](./001-domain-driven-design.md)
- [sqlx migrations](https://docs.rs/sqlx/latest/sqlx/macro.migrate.html)
