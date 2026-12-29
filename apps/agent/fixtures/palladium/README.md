# Palladium Read Fixtures

The fixtures are selected read-only examples from Palladium's local API v2 contract. They verify the agent's Linux socket adapter for #208. The included license applies to the copied examples. [Contract at `528efb0`](https://github.com/atb00ker/palladium/blob/528efb0e9f7afc578b024973a453dca80e41425d165ccc01a498e34cf83de6a8/spec/firewall/local-api-v2.json)

Keep the same `ActivitySession` and filter when following an older cursor, and close the session when the view ends. Filters support an optional event kind and search text of up to 256 UTF-8 bytes. Keep the initial page's `changes_cursor` while paging older history. The daemon may send null on older pages. When `activity_changes` is advertised, use the initial cursor with the same session and apply upserts and deletions by record ID. A cursor reset requires a fresh authorized read. [Palladium Activity contract](https://github.com/atb00ker/palladium/blob/528efb0e9f7afc578b024973a453dca80e41425d165ccc01a498e34cf83de6a8/docs/firewall-local-api.md#activity-and-consumer-caches)

The agent build keeps this adapter behind the `palladium` feature. There is no hub request path yet. The Palladium service contract and integrated authorization still need verification before deploying live reads.
