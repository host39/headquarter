# Palladium Read Fixtures

The fixtures are selected read-only examples from Palladium's local API v2 contract. They verify the agent's Linux socket adapter for #208. The included license applies to the copied examples. [Contract at `528efb0`](https://github.com/atb00ker/palladium/blob/528efb0e9f7afc578b024973a453dca80e41425d165ccc01a498e34cf83de6a8/spec/firewall/local-api-v2.json)

Keep the same `ActivitySession` and filter when following an older cursor, and close the session when the view ends. Filters support an optional event kind and search text of up to 256 UTF-8 bytes. Keep the initial page's `changes_cursor` while paging older history. The daemon may send null on older pages. When `activity_changes` is advertised, use the initial cursor with the same session and apply upserts and deletions by record ID. A cursor reset requires a fresh authorized read. [Palladium Activity contract](https://github.com/atb00ker/palladium/blob/528efb0e9f7afc578b024973a453dca80e41425d165ccc01a498e34cf83de6a8/docs/firewall-local-api.md#activity-and-consumer-caches)

The local policy snapshot tests follow the scoped session and rule and workload projections in Palladium `b43656a`. The snapshot checks policy, status and inventory revisions before returning the daemon's saved mode, effective mode and coverage. It requests `policy.read` alone. [Palladium policy read contract](https://github.com/atb00ker/palladium/blob/b43656ad5b0fc7bbb0f17c76271d6e2d55927e7a895a9c70c1a14000ef710b41/docs/firewall-local-api.md#workloads-and-changes)

The typed `ActivityView` uses the scoped session operation from Palladium `b43656a` with the retained history and change feed from the linked Activity contract. It requests `activity.read` and adds `destinations.read` only for an explicitly selected destination projection. Its socket tests cover paging, folded records, deletion, cursor reset and redaction. Close the view when finished and retain the initial changes cursor while paging older history.

The Linux agent keeps the adapter behind the `palladium` feature. The hub's live status request returns only the status projection. The Activity, workloads and rules examples exercise the local adapter.
