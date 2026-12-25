# ADR-011: Metric and Log Storage and Retention

## Status

Accepted (recommended default from the #22 research; the owner may still change it). Two points are marked **Awaiting the owner** below.

Revisited on 2026-12-19 after the owner said a separate time-series database is allowed when it performs better (see [Time-Series Engines Revisited](#time-series-engines-revisited)). Metrics stay on PostgreSQL. **Logs move to VictoriaLogs**, decided by the owner on 2026-12-19; the Logs section below describes that design.

## Context

The hub must show each device's current facts at a glance, keep history only where it is useful (RAM, CPU, disk, battery, not addresses), and store device and app logs with day-based retention and a total size cap. Issue #22 asks for the schema approach, retention, downsampling and a load estimate that a Raspberry Pi class hub can handle.

Constraints from earlier decisions and from the owner:

- The hub is Rust, axum and sqlx on PostgreSQL from the template ([ADR-002](./002-database-migrations-and-seed.md), [ADR-003](./003-rust-backend-stack.md)). The compose file runs the stock `postgres` image. The template ships no SQLite support today.
- Agents report every 15 minutes by default, never more often than once a minute; samples carry their own time and arrive in batches after an outage from a bounded buffer of 64 KiB on OpenWrt and 1 MiB on Linux ([ADR-008](./008-agent-transport-and-wire-protocol.md)).
- Each field has an owner-chosen history of Latest Only, 7, 30 or 90 days; each log source has its own retention and minimum level; apps can override log retention; the Activity log is not deleted.
- Fields that are not shared are never collected, and turning a field off deletes its stored history ([ADR-010](./010-consent-and-permission-model.md)).
- Decided by the owner (2026-12-18): log storage has a configurable total size cap on top of day-based retention; when it is reached, the oldest lines are deleted first (#46). The on-device log buffer has its own cap (#52), outside this ADR.
- Pre-1.0.0: no code that is not needed yet, no compatibility paths.

## Decision

### Summary

- **Metrics in plain PostgreSQL, no extension.** Native range partitioning by day for raw samples, B-tree indexes, and a hub job that creates and drops partitions. No TimescaleDB, no pg_partman.
- **Logs in VictoriaLogs, and optional.** A second service beside PostgreSQL that the hub writes to and reads from over HTTP (decided 2026-12-19, see Time-Series Engines Revisited). A hub without it runs with log collection off; metrics, charts and everything else work the same.
- **Two kinds of metric data in PostgreSQL:** latest state per device and field, and numeric history (raw samples plus hourly rollups). The audit log from ADR-010 stays in PostgreSQL, append-only and outside the log cap.
- **History only for numeric gauges.** Text and list fields (addresses, DNS servers, versions) keep their latest value only; when they change, the change is visible through last seen and the Activity log, not a chart.
- **Raw samples for 48 hours, hourly rollups for the field's retention.** Charts of 24 hours read raw samples; 7, 30 and 90 day charts read hourly rollups.
- **Logs: per-source retention and a total size cap** that removes the oldest days first, on VictoriaLogs' day partitions.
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

Logs live in VictoriaLogs, not in PostgreSQL. Logs are an optional feature: the hub enables them only when the operator configures a VictoriaLogs address, and otherwise reports log collection as unavailable, so agents are never asked for log sources and the Logs screen and device Logs tab show that logs are off (#36, #44, #45). The hub is the only client: agents keep sending lines to the hub (ADR-008), and the hub checks sharing (ADR-010) before it forwards them. VictoriaLogs listens only on the compose network and is never exposed.

**Lines** are one entry each: the message, time and level, with `device` and `source` (journal unit, container, file or app) as stream fields, so every device and source is its own stream, and optional extra fields (such as the PID) as plain fields. The hub writes them with the JSON lines insert endpoint and reads them with LogsQL; the Logs screen's volume chart groups by hour within the selected range (#44).

**Retention** is in days per source, per app (#46) or the hub default (**default 14 days**). VictoriaLogs has one global retention, so it is set to the longest retention the hub offers (90 days) and the hub enforces shorter ones: a daily job runs one delete task per distinct retention in use, filtered to the sources and apps that have it and to lines older than it. Lowering a level or retention applies to new lines, and the next daily run removes stored lines past the new retention (ADR-010).

**Total size cap** (a hub setting in Settings, **default 1 GiB**, minimum 100 MiB), checked every 10 minutes and after the daily retention run:

1. The hub reads the storage size VictoriaLogs reports on its metrics endpoint, the same number Settings shows as log storage used.
2. While it is over the cap and more than the current day is stored, the hub deletes the oldest stored day with a delete task.
3. As a backstop, the operator sets `-retention.maxDiskSpaceUsageBytes` on the VictoriaLogs service (the deployment guide, #32, gives a value above the largest cap they intend to use), so the disk never fills even if the hub is down.

Deleting whole days removes the oldest lines first, as decided; the cost is that the cap is met to within one day of logs. Settings shows the cap next to logs and history used separately.

**Memory** is capped with `-memory.allowedBytes` (the deployment guide gives a value for 1 GB boards), since VictoriaLogs otherwise sizes its caches from the machine's total memory.

**As built (#36, 2026-12-19).** `VICTORIALOGS_URL` turns logs on; `LOGS_RETENTION_DAYS` sets the hub default and `LOGS_MAX_MB` the cap (an environment variable until Settings exists). Stream fields are `device` and `source` (`journal`, `docker`, `podman`, `logread` or `file`); `name`, `level`, `path`, `app` and the other extras are plain fields. Retention is chosen per log source and per file path (1 to 90 days). The compose service sets `-memory.allowedPercent=20` rather than a byte count, and its `-retention.maxDiskSpaceUsageBytes` backstop is `LOGS_STORE_MAX_MB` (2 GiB by default), so VictoriaLogs drops whole days itself only if the hub's job stops. Over `LOGS_MAX_MB` the hub removes the oldest day of the device that uses most, and Activity names the device. History keeps one sample of each field a minute and at most 64 mounts or sensors of a field each hour, and a change of the device policy is one Activity entry for each device and hour. Activity is not deleted. Consent deletions go through the `log_deletions` table and are started and retried every 10 minutes; a device deletion records one for the whole device. Per-app retention (#46) is not built. The device Logs tab (#45) shows the storage of that device's lines, read with LogsQL's `block_stats` over the device's streams; on 250,000 synthetic lines its sum was within 0.1% of `vl_data_size_bytes`, and it answers in milliseconds since it reads block headers only.

### Old and Low-Power Hardware

The owner's requirement (2026-12-19) is that RAM, CPU and similar gauges are always shown as graphs over time, that the hub performs well, and that heavier features are optional so the whole stack runs on old or low-power machines. The minimal hub is the server binary and PostgreSQL. It keeps latest state, raw samples and hourly rollups, so CPU, memory, load, disk, temperature and battery charts work with no other service; the load estimate above leaves about a thousandfold margin on writes. Logs add VictoriaLogs and its memory, and the operator turns them on only when the machine has room. Every scheduled job named here (partitions, rollups, retention, log cap) is light enough to run on the minimal hub, and the deployment guide (#32) gives a low-power example with logs off and the smallest PostgreSQL settings.

### Audit Log

The Activity log from ADR-010 is **not deleted**; a time limit can come later if the operator needs one. It is never counted against the log cap and never deleted by consent changes, since it records who did what rather than device data.

### Consent Deletion

Rollups and latest state are keyed by device and field, and there are no cross-device aggregates in storage, so deleting a field's history is complete:

- **Turning a field off** deletes, in one transaction, its latest state row, raw samples and rollups for that device. Partitions are not dropped; the rows go through `DELETE` and vacuum reclaims the space.
- **Turning a log source off** starts a VictoriaLogs delete task for that device and source. It cannot share the PostgreSQL transaction, so the hub records the pending deletion in PostgreSQL in the same transaction as the sharing change and retries the task until VictoriaLogs reports it finished; the lines stop showing at once because the hub filters reads by the current sharing.
- **Revoking a device** keeps its latest state and audit entries under Archived; its history and logs keep expiring under their retention. An administrator can delete the device, which removes everything but the audit entries; its logs go through a pending delete task the same way. (**Awaiting the owner**: ADR-009 says history is kept under Archived. The alternative is to stop retention for archived devices until an administrator deletes them.)

Deleted rows stay in backups until those backups age out, in PostgreSQL's data files until vacuum reuses the pages, and in VictoriaLogs parts until its delete task rewrites them. This ADR does not promise secure erasure; the deployment guide should say so and recommend backup retention of 30 days or less.

### Backups

One `pg_dump` (or a volume snapshot) covers state, history and audit, so their restore is consistent. Operators who want small backups can exclude the raw sample tables with `pg_dump --exclude-table-data`. Logs are a second backup of the VictoriaLogs volume (its snapshot endpoint), and many operators will skip it: a restore without logs loses only logs. A restored log volume can hold lines the hub had deleted: a finished deletion is not kept, so nothing runs it again. The hub's backups therefore leave the log volume out; an operator who does restore it deletes those lines by hand. Deletions still pending in a restored database run again. The deployment guide (#32) carries the commands.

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

## Time-Series Engines Revisited

The first pass leaned on the shared guidance that every service uses PostgreSQL. The owner clarified on 2026-12-19 that Headquarter may run a separate time-series database when it is the better tool. This section compares the options on the same data and against the same requirements, and says where each one wins.

### What Was Measured

All engines ran side by side in Docker on one 4 core x86 container with 16 GB of RAM, not on a Raspberry Pi. Versions were PostgreSQL 18.1 (the compose image), TimescaleDB 2.32.3 on PostgreSQL 18, VictoriaMetrics v1.131.0, VictoriaLogs v1.56.0 and QuestDB 10.4.0, each with default settings.

- **Metrics:** the stress scenario above (100 devices, 25 numeric series each, one sample a minute) for three days, 10.8 million samples. Values are random walks shaped like the catalog (CPU percent with one decimal, memory and disk in 4 KiB steps, load with two decimals, temperatures, network rates), and sample times carry up to 900 ms of jitter as agent samples do. PostgreSQL and TimescaleDB used the shipped `telemetry_samples` schema from #7 (`uuid` device, `text` field and instance, `received_at` and its index).
- **Logs:** one million journal-like lines over one day from 100 devices and 8 sources (sshd, nginx access, Docker, kernel firewall, cron, resolved, an app and dnsmasq), 105 byte average message, half with a PID. PostgreSQL used the table this ADR describes (day partition, index on device, source and time, extra fields as `jsonb`).

The data is synthetic. Random identifiers in the log lines make them compress worse than typical journals, so the log ratios are conservative.

### Metrics

| Engine | Bytes per sample | 24 h chart, one series | Delete one field of one device | Notes |
| --- | --- | --- | --- | --- |
| PostgreSQL, shipped schema | 200 (heap 86, primary key 106, `received_at` index 8) | 2 ms | 65 ms | ADR estimate was 94 with integer keys |
| PostgreSQL, hourly rollup row | 178 per row | Not measured | Not measured | One row per series and hour |
| TimescaleDB, row store | 206 | Not measured | Not measured | Same as PostgreSQL before compression |
| TimescaleDB, columnstore (segment by device, field, instance) | 9.9 | 3 ms | 2 ms | Delete removed whole compressed segments |
| VictoriaMetrics single node | 1.6 (after a forced merge) | 1 to 4 ms | 2 ms, disk freed only by a later merge | Whole series only |
| QuestDB, native partitions | 71 | 3 ms | Not possible | No `DELETE` in SQL |
| QuestDB, partition converted to Parquet | 4.3 | Not measured | Not possible | Not measured |

Projected for the stress scenario, with the retention this ADR sets (raw 48 hours, hourly rollups 90 days, every series):

| Engine | Storage |
| --- | --- |
| PostgreSQL as shipped | 1.4 GB raw plus 0.96 GB rollups, about 2.4 GB (the ADR table estimated 1.3 GB with integer keys) |
| TimescaleDB columnstore | About 3.2 GB for 90 days of every raw sample, or under 0.2 GB keeping this ADR's raw window and rollups |
| VictoriaMetrics | About 0.5 GB for 90 days of every raw sample, no rollups needed |
| QuestDB | About 23 GB native, 1.4 GB as Parquet |

The typical lab (20 devices, 15 minute reports) stores about 19 MB of raw samples and under 200 MB of rollups on PostgreSQL as shipped; every engine handles it with room to spare, and the write rate was never the constraint (see the load estimate above).

### Logs

| Engine | Bytes per line | Lines in the 1 GiB default cap | Search "failed password" over 1M lines | Delete one source of one device |
| --- | --- | --- | --- | --- |
| PostgreSQL (this ADR's table) | 300 | About 3.6 million | 280 ms (sequential scan, no trigram index) | Keyed `DELETE` |
| TimescaleDB columnstore (segment by device, source) | 40 | About 27 million | Not measured | `DELETE` on compressed chunks |
| VictoriaLogs (streams by device and source) | 29 | About 37 million | 65 ms | Delete task by LogsQL filter, finished within 5 s |

### Footprint and Operations

| Engine | Idle memory | After the load above | Image | Architectures | License |
| --- | --- | --- | --- | --- | --- |
| PostgreSQL | 24 MiB | 155 MiB (shared buffers) | `postgres` (already required) | All | PostgreSQL |
| TimescaleDB | 40 MiB | 296 MiB (tuned to 1 GB) | Replaces the stock `postgres` image | amd64, arm64, armv7, armv6 | Apache 2.0 core; compression and continuous aggregates under the Timescale License |
| VictoriaMetrics | 10 MiB | 57 to 250 MiB (caches, capped by `-memory.allowedBytes`) | 51 MB, one static binary | amd64, arm64, armv7 | Apache 2.0 |
| VictoriaLogs | 3 MiB | 160 to 175 MiB (caches, same flag) | 46 MB, one static binary | amd64, arm64, armv7 | Apache 2.0 |
| QuestDB | 440 MiB (JVM) | 500 to 700 MiB | 469 MB | amd64, arm64 only | Apache 2.0 |

PostgreSQL is required in every option, because accounts (RSAuth), devices, sharing settings, commands and the Activity log are relational. Every other engine is an addition, except TimescaleDB, which replaces the image.

### Fit With Headquarter's Requirements

| Requirement | PostgreSQL | TimescaleDB | VictoriaMetrics | VictoriaLogs | QuestDB |
| --- | --- | --- | --- | --- | --- |
| Per-field history (Latest Only, 7, 30, 90 days) | Daily keyed `DELETE` on rollups | Same, on compressed data | One retention per process; retention filters and downsampling are Enterprise only (absent from the open source binary) | Not applicable | Drop whole day partitions only |
| Turning a field or source off deletes its history (ADR-010) | One transaction | One transaction | `delete_series` hides at once, disk freed by background merges | Delete task by filter (`-delete.enable`) | Not possible without rewriting the table |
| Log size cap, oldest first (#46) | Hub job drops day partitions, then deletes lines | Same with chunks | Not applicable | Built in: `-retention.maxDiskSpaceUsageBytes` drops the oldest days | Not applicable |
| Per-source and per-app log retention (#46) | Daily `DELETE` | Daily `DELETE` | Not applicable | One global retention; shorter ones need a daily delete task per source | Not applicable |
| Device deletion | `ON DELETE CASCADE` | `ON DELETE CASCADE` | Separate delete call | Separate delete task | Not applicable |
| One backup and consistent restore | Yes | Yes (with the Timescale restore steps) | Second backup (`vmbackup` or snapshots) | Second backup (snapshots) | Second backup |
| Stock image, no extension upgrades | Yes | No: Timescale image, `ALTER EXTENSION` on upgrades | Yes | Yes | Yes |

### Corrections to the First Pass

- The Timescale License allows free internal use, and each operator self-hosting Headquarter is using it internally. The open question is narrower than the first pass said, but still one to review before depending on it.
- Official TimescaleDB images for arm64 and armv7 exist (checked on Docker Hub on 2026-12-19).
- The shipped schema from #7 stores about 200 bytes per raw sample, twice the 94 bytes this ADR measured with integer keys, because the primary key carries a `uuid` and two `text` columns. The storage table above is therefore about 1.8 times too low for the shipped code.

### Recommendation

**Metrics stay on PostgreSQL.** At the volumes Headquarter targets the write rate has a thousandfold margin and charts read a few hundred points from an index. The things a time-series engine does better (density, full-resolution history) are not requirements, while the things Headquarter requires (per-field history lengths, immediate and complete consent deletion, device deletion by cascade, one backup) are what the open source time-series engines do worst. VictoriaMetrics is 100 times denser but cannot keep 7 and 30 day fields beside 90 day ones without Enterprise retention filters or one process per retention. QuestDB cannot delete rows, needs about 0.5 GiB for its JVM, and has no armv7 image, so it is ruled out for Raspberry Pi hubs.

If raw history ever must be kept for the full retention, or storage on small hubs becomes the complaint, **TimescaleDB is the upgrade path**: the same SQL and repository, a measured 20 times smaller storage, and deletes on compressed data in milliseconds. The cost is a non-stock image and the Timescale License review. A cheaper first step is to key raw samples by small integers (a per-hub series id) instead of `uuid` and `text`, which this ADR measured at 94 bytes and would halve the shipped storage. Neither change is proposed now.

**Logs: VictoriaLogs instead of PostgreSQL tables (decided by the owner on 2026-12-19).** Logs are where storage is the real limit on a small hub, and VictoriaLogs stores about ten times more lines in the same cap (29 against 300 bytes per line), searches about four times faster without an extra index, and implements the owner's rule of a total size cap that drops the oldest days first as one flag. It is a 46 MB Apache 2.0 binary with arm64 and armv7 images and a few MiB of idle memory. Logs are not built yet (#36, #44, #45, #46), so the switch costs no rework. What the hub still owns is in the Logs section above: shorter retentions as delete tasks, the Settings cap, consent and device deletion as retried delete tasks, and a second service with its volume, memory cap and backup.

### Not Measured

- Raspberry Pi hardware and SD cards for any engine.
- VictoriaLogs and VictoriaMetrics memory under `-memory.allowedBytes` on a 1 GB board.
- How quickly a VictoriaLogs delete task returns disk space on real data. #36 measured only synthetic lines on x86_64 (VictoriaLogs 1.56.0, 2026-12-19): 300,000 lines in 0.9 MB of storage were gone from `vl_data_size_bytes` within 3 seconds of the task.
- Real journals instead of synthetic lines.

## Consequences

### Positive

- No PostgreSQL extension and no extension license; metrics have one migration path.
- Partition drops make metric retention cheap and free disk at once.
- Logs take about a tenth of the disk they would in PostgreSQL (29 against 300 bytes per line measured), so the default cap holds about 37 million lines, and log search needs no extra index.
- Consent deletion is a few keyed deletes with nothing left in rollups.
- Charts read at most a few hundred points from an index, whatever the range.

### Negative

- The hub owns partition creation, rollups and cleanup jobs that TimescaleDB would provide; about four small scheduled jobs.
- Narrow rows cost about 94 bytes per sample, an estimated ten times a wide row per report (not measured). Accepted for per-field deletion and the per-mount and per-interface fields whose count varies by device.
- The log cap is met to within one day of logs.
- A second service to run, upgrade, cap in memory and back up, and log deletions that are retried tasks instead of a transaction.
- Late samples older than 48 hours are dropped.

### Neutral

- Raw window, rollup interval, log default retention and cap are hub settings that can change without a schema change.

## Risks

- **Raspberry Pi and SD card behaviour was not measured.** Write amplification and fsync latency on SD cards vary widely; #32 should measure on real hardware and recommend an SSD for busy labs.
- **Log volume is the unknown.** A chatty journal or container can fill the 1 GiB cap in hours, so retention in days becomes meaningless for that hub. The Logs screen should say when the cap, not retention, removed lines.
- **Deleted is not erased.** Backups, WAL archives, unvacuumed pages and unrewritten VictoriaLogs parts keep deleted rows for a while (see Consent Deletion).
- **Two stores can disagree.** A log deletion that VictoriaLogs never finishes would leave lines the owner turned off; the hub filters reads by sharing, keeps the deletion pending and reports it on `/health/ready` until it finishes.
- **Partition creation must not fall behind.** If the job stops, inserts for a day without a partition fail. Creating two days ahead and reporting job failures on `/health/ready` covers this; #7 should test it.
- **Clock skew.** Sample times far in the future would need partitions that do not exist; the hub rejects samples more than 5 minutes ahead after the ADR-008 offset correction.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| TimescaleDB hypertables, compression and continuous aggregates | Not in the stock `postgres` image; compression and continuous aggregates are under the Timescale License; the needed features are a few jobs of plain SQL. Measured 20 times smaller on 2026-12-19 and kept as the upgrade path (see Time-Series Engines Revisited) |
| VictoriaMetrics for metrics | One retention per process and no downsampling in the open source edition, so per-field history needs Enterprise or several processes; consent and device deletion leave the PostgreSQL transaction (see Time-Series Engines Revisited) |
| QuestDB | No row deletes for consent, a JVM of about 0.5 GiB, no armv7 image |
| pg_partman | An extension for what two SQL statements a day do; not in the stock image |
| Embedded time-series store (for example a Rust TSDB crate) inside the hub | A storage engine to build and maintain in the hub itself |
| SQLite as an option | Doubles every repository and migration; no partitions for cheap retention; see SQLite above |
| One wide row per report with a column per field | An estimated ten times smaller, but consent deletion becomes an update of every row, and per-mount and per-interface fields do not fit fixed columns |
| JSON document per report | Same deletion problem as wide rows, and charts must parse JSON per point |
| Keep raw samples for the full retention | 90 days of raw samples at a 1 minute interval is 30 GB in the stress case |
| History for text fields (addresses, DNS) | The requirements ask for history only where useful; changes show through the Activity log |
| Logs in PostgreSQL day partitions (the first pass of this ADR) | About ten times the disk per line (300 against 29 bytes measured), slower search without a trigram index, and a hand-built cap; kept only one database, which the owner chose to give up for logs on 2026-12-19 |
| Logs in TimescaleDB with a columnstore | 40 bytes per line in one database, but needs the Timescale image and license for logs alone |

## References

- Issue #22 and its design notes; #7, #36, #44, #45, #46, #52, #32
- [ADR-002](./002-database-migrations-and-seed.md), [ADR-008](./008-agent-transport-and-wire-protocol.md), [ADR-009](./009-device-enrollment-identity-and-trust.md), [ADR-010](./010-consent-and-permission-model.md)
- [Product requirements](../product/requirements.md)
- [PostgreSQL table partitioning](https://www.postgresql.org/docs/current/ddl-partitioning.html)
- [Timescale License](https://github.com/timescale/timescaledb/blob/main/tsl/LICENSE-TIMESCALE)
- [VictoriaMetrics](https://github.com/VictoriaMetrics/VictoriaMetrics) and [VictoriaLogs](https://github.com/VictoriaMetrics/VictoriaLogs), retention and delete flags as listed by `-help` in v1.131.0 and v1.56.0
- [QuestDB data retention](https://questdb.com/docs/operations/data-retention/) and [modifying data](https://questdb.com/docs/operations/modifying-data/)
