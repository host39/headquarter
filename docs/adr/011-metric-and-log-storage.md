# ADR-011: Metric and Log Storage and Retention

## Status

Accepted (recommended default from the #22 research; the owner may still change it). Two points are marked **Awaiting the owner** below.

## Context

The hub must show each device's current facts at a glance, keep history only where it is useful (RAM, CPU, disk, battery, not addresses), and store device and app logs with day-based retention and a total size cap. Issue #22 asks for the schema approach, retention, downsampling and a load estimate that a Raspberry Pi class hub can handle.

Constraints from earlier decisions and from the owner:

- The hub is Rust, axum and sqlx on PostgreSQL from the template ([ADR-002](./002-database-migrations-and-seed.md), [ADR-003](./003-rust-backend-stack.md)). The compose file runs the stock `postgres` image. The template ships no SQLite support today.
- Agents report every 15 minutes by default, never more often than once a minute; samples carry their own time and arrive in batches after an outage from a bounded buffer of 64 KiB on OpenWrt and 1 MiB on Linux ([ADR-008](./008-agent-transport-and-wire-protocol.md)).
- Each field has an owner-chosen history of Latest Only, 7, 30 or 90 days; each log source has its own retention and minimum level; apps can override log retention; the Activity log keeps 1 year or forever (#21, #36, #46, design notes on #22).
- Fields that are not shared are never collected, and turning a field off deletes its stored history ([ADR-010](./010-consent-and-permission-model.md)).
- Decided by the owner (2026-12-18): log storage has a configurable total size cap on top of day-based retention; when it is reached, the oldest lines are deleted first (#46). The on-device log buffer has its own cap (#52), outside this ADR.
- Pre-1.0.0: no code that is not needed yet, no compatibility paths.

## Decision

### Summary

- **Plain PostgreSQL, no extension.** Native range partitioning by day for raw samples and logs, B-tree indexes, and a hub job that creates and drops partitions. No TimescaleDB, no pg_partman, no second database engine.
- **Three kinds of data, three tables:** latest state per device and field, numeric history (raw samples plus hourly rollups), and log lines. The audit log from ADR-010 is a fourth, append-only table outside the size cap.
- **History only for numeric gauges.** Text and list fields (addresses, DNS servers, versions) keep their latest value only; when they change, the change is visible through last seen and the Activity log, not a chart.
- **Raw samples for 48 hours, hourly rollups for the field's retention.** Charts of 24 hours read raw samples; 7, 30 and 90 day charts read hourly rollups.
- **Logs: day partitions, per-source retention, and a total size cap** that removes the oldest whole days first, then the oldest lines of the oldest remaining day.
- **Narrow rows keyed by device and field,** so consent deletion is one `DELETE` per table and leaves nothing behind in rollups.

### Latest State

One row per device and field: the value (JSON, so text, lists and numbers share one table), the sample time and the receive time. Each report upserts its fields. The device page, the Home list and the stale rule in ADR-008 (a value is stale when older than twice the report interval) read only this table, by primary key.

A field set to Latest Only writes here and nowhere else.

### Numeric History

**Raw samples** are one row per device, field and sample time, with a `float8` value, partitioned by day and indexed on (device, field, time). Every numeric field with history above Latest Only writes them. Partitions for today and the next two days are created ahead; the hub drops partitions older than the raw window, which is **48 hours** (a hub setting). Dropping a partition frees its disk space at once and costs no vacuum.

**Hourly rollups** hold minimum, maximum, average and count per device, field and hour. A job every few minutes rolls up the hours that received samples since its last run, with an idempotent upsert, so late samples from an agent's buffer correct their hour. Samples older than the raw window are dropped at ingest and counted per device; with ADR-008's buffer caps, an outage long enough to hit this has already lost samples on the device.

**Retention per field** applies to rollups: a daily job deletes rollup rows older than each device's chosen history for that field. Rollups are small (one row per series per hour), so deletes by row are cheap; they are not partitioned.

**Catalog defaults** (the protocol crate, #25, fixes the list): CPU, memory, load, disk use per mount, temperature and battery default to 30 days. Network counters and every non-numeric field default to Latest Only. The owner may pick any of Latest Only, 7, 30 or 90 days; nothing longer is offered in the first release.

**Chart queries** read one series at a time by index: 24 hours from raw samples (up to 1,440 points at a 1 minute interval), 7 days from rollups (168 points), 30 and 90 days from rollups grouped into 6 hour buckets in the query (120 and 360 points). No chart reads more than one week of raw data.

### Logs

**Lines** are one row each: device, source (journal unit, container, file or app), time, level, message, and optional extra fields as JSON. They are partitioned by day and indexed on (device, source, time); the Logs screen's volume chart groups by hour within the selected range (#44).

**Retention** is in days per source, per app (#46) or the hub default (**default 14 days**). Partitions older than the longest retention in use are dropped; a daily job deletes lines of sources with a shorter retention from the partitions that remain. Lowering a level or retention applies to new lines, and the next daily run removes stored lines past the new retention (ADR-010).

**Total size cap** (a hub setting in Settings, **default 1 GiB**), checked every 10 minutes and after the daily retention run:

1. The hub sums the on-disk size of every log partition, the same number Settings shows as storage used.
2. While the sum is over the cap and more than one day partition exists, it drops the oldest day.
3. If only the current day remains and it is still over the cap, it deletes the oldest lines of that day in batches until a running count of deleted bytes brings the day under the cap. PostgreSQL reuses that space for new lines but does not return it to the disk, so the reported size stays near the cap until the day is dropped.

Dropping whole days removes the oldest lines first, as decided, and frees disk at once; the cost is that the cap is met to within one day of logs. The minimum allowed cap is 100 MiB. Settings shows the cap next to logs and history used separately.

### Audit Log

The Activity log from ADR-010 keeps **1 year by default**, with Forever as the other choice. It is never counted against the log cap and never deleted by consent changes, since it records who did what rather than device data. A daily job removes entries past the retention.

### Consent Deletion

Rollups and latest state are keyed by device and field, and there are no cross-device aggregates in storage, so deleting a field's history is complete:

- **Turning a field off** deletes, in one transaction, its latest state row, raw samples and rollups for that device. Partitions are not dropped; the rows go through `DELETE` and vacuum reclaims the space.
- **Turning a log source off** deletes that device's lines for that source the same way.
- **Revoking a device** keeps its latest state and audit entries under Archived; its history and logs keep expiring under their retention. An administrator can delete the device, which removes everything but the audit entries. (**Awaiting the owner**: ADR-009 says history is kept under Archived. The alternative is to stop retention for archived devices until an administrator deletes them.)

Deleted rows stay in backups until those backups age out, and in PostgreSQL's data files until vacuum reuses the pages. This ADR does not promise secure erasure; the deployment guide should say so and recommend backup retention of 30 days or less.

### Backups

One `pg_dump` (or a volume snapshot) covers state, history, logs and audit, so a restore is consistent. Operators who want small backups can exclude the log and raw sample tables with `pg_dump --exclude-table-data`; latest state, rollups and audit are what is worth keeping. The deployment guide (#32) carries the commands.

### SQLite

Not supported. The template has only the PostgreSQL adapter, and a second engine would double every repository and migration for a hub that already runs PostgreSQL in its compose file. If SQLite is ever wanted for a single-board hub, the same schema works with these differences, measured below: no partitions (retention becomes `DELETE` plus `incremental_vacuum`), deleted space is not returned to the disk without `VACUUM`, and about a quarter of PostgreSQL's size per sample. (**Awaiting the owner**: confirm that PostgreSQL only is fine for Raspberry Pi hubs.)

### Load Estimate and Measurements

Measured on PostgreSQL 16.15 with default settings (128 MB shared buffers, synchronous commit on), on a 4 core x86 container, not on a Raspberry Pi.

| Measurement | Result |
| --- | --- |
| Raw sample row with its index (`int4` device, `int2` field, time, `float8`) | 94 bytes |
| Same with a `uuid` device id | 118 bytes |
| Hourly rollup row with its primary key | 117 bytes |
| Log line with two indexes, 122 byte average message, half with a PID field | 228 bytes |
| One report (25 samples plus 25 latest state upserts) in its own transaction, one connection | 0.52 ms, about 1,900 reports per second |
| 24 hour chart of one series from raw (1,440 points among 3.6 million rows) | 8.5 ms |
| Consent delete of one field for one device | 15 ms (metrics), 13 ms (logs, 500,000 lines) |
| Drop one day partition of 500,000 log lines | 22 ms |
| SQLite 3.53 (`WITHOUT ROWID`, WAL), same raw sample | 25 bytes; file size unchanged after deleting half the rows |

| Scenario | Typical lab | Stress |
| --- | --- | --- |
| Devices, numeric series each, interval | 20, 25, 15 minutes | 100, 25, 1 minute |
| Reports per second | 0.02 | 1.7 |
| Raw samples per day | 48,000 | 3.6 million |
| Raw storage (48 hours) | 9 MB | 680 MB |
| Rollups (90 days, every series) | 126 MB | 632 MB |
| Log cap (default) | 1 GiB, about 4.7 million lines | 1 GiB |

The stress case needs about 1.7 reports per second against 1,900 measured, a margin of about 1,000 times. A Raspberry Pi on an SD card was not measured; even if it is 100 times slower on fsync-bound inserts, the stress case keeps a tenfold margin. Storage, not write rate, is the constraint on small hubs, which is why raw samples are kept 48 hours and logs are capped.

## Consequences

### Positive

- Nothing to install beyond the stock PostgreSQL image, no extension license, and one migration path.
- Partition drops make retention and the log cap cheap and free disk at once.
- Consent deletion is a few keyed deletes with nothing left in rollups.
- Charts read at most a few hundred points from an index, whatever the range.

### Negative

- The hub owns partition creation, rollups and cleanup jobs that TimescaleDB would provide; about four small scheduled jobs.
- Narrow rows cost about 94 bytes per sample, an estimated ten times a wide row per report (not measured). Accepted for per-field deletion and the per-mount and per-interface fields whose count varies by device.
- The log cap is met to within one day of logs, and within the current day the reported size does not fall until the day is dropped.
- Late samples older than 48 hours are dropped.

### Neutral

- Raw window, rollup interval, log default retention and cap are hub settings that can change without a schema change.
- The same partition and cap mechanism can cover raw samples later if a size cap for history is wanted.

## Risks

- **Raspberry Pi and SD card behaviour was not measured.** Write amplification and fsync latency on SD cards vary widely; #32 should measure on real hardware and recommend an SSD for busy labs.
- **Log volume is the unknown.** A chatty journal or container can fill the 1 GiB cap in hours, so retention in days becomes meaningless for that hub. The Logs screen should say when the cap, not retention, removed lines.
- **Deleted is not erased.** Backups, WAL archives and unvacuumed pages keep deleted rows for a while (see Consent Deletion).
- **Partition creation must not fall behind.** If the job stops, inserts for a day without a partition fail. Creating two days ahead and reporting job failures on `/health/ready` covers this; #7 should test it.
- **Clock skew.** Sample times far in the future would need partitions that do not exist; the hub rejects samples more than 5 minutes ahead after the ADR-008 offset correction.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| TimescaleDB hypertables, compression and continuous aggregates | Not in the stock `postgres` image; compression and continuous aggregates are under the Timescale License, whose terms for software distributed to others need legal review; official arm64 images for Raspberry Pi were not confirmed; the needed features are a few jobs of plain SQL |
| pg_partman | An extension for what two SQL statements a day do; not in the stock image |
| Embedded time-series store (for example a Prometheus TSDB or a Rust TSDB crate) beside PostgreSQL | A second storage engine to back up and keep consistent with consent deletion |
| SQLite as an option | Doubles every repository and migration; no partitions for cheap retention; see SQLite above |
| One wide row per report with a column per field | An estimated ten times smaller, but consent deletion becomes an update of every row, and per-mount and per-interface fields do not fit fixed columns |
| JSON document per report | Same deletion problem as wide rows, and charts must parse JSON per point |
| Keep raw samples for the full retention | 90 days of raw samples at a 1 minute interval is 30 GB in the stress case |
| History for text fields (addresses, DNS) | The requirements ask for history only where useful; changes show through the Activity log |
| Log cap by deleting oldest lines only, no partitions | Deleted space is not returned to the disk, so the measured size never falls below the cap and the cap cannot be checked against disk use |
| Hourly log partitions | Finer cap control, but up to 2,160 partitions at 90 days adds planning cost to every query |

## References

- Issue #22 and its design notes; #7, #36, #44, #45, #46, #52, #32
- [ADR-002](./002-database-migrations-and-seed.md), [ADR-008](./008-agent-transport-and-wire-protocol.md), [ADR-009](./009-device-enrollment-identity-and-trust.md), [ADR-010](./010-consent-and-permission-model.md)
- [Product requirements](../product/requirements.md)
- [PostgreSQL table partitioning](https://www.postgresql.org/docs/current/ddl-partitioning.html)
- [Timescale License](https://github.com/timescale/timescaledb/blob/main/tsl/LICENSE-TIMESCALE)
