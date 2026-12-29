# Palladium Read Fixtures

The fixtures are the read-only examples from Palladium's [local API v2 proposal](https://github.com/atb00ker/palladium/blob/69cb279cf5b5ccd7946bfa037a0074ce4b298338087d8823b603c2617922d138/spec/firewall/local-api-v2.json). They are used to verify the agent's Linux socket adapter for #208. The included license applies to the copied examples.

The offline container has a null incarnation, as shown in the [supervised inventory proposal at `ca1ef60`](https://github.com/atb00ker/palladium/blob/ca1ef60fffeaf06f219b540e0780e110670308a6896bd44cc5d629b19ed608f0/spec/firewall/local-api-v2.json).

The [Palladium daemon at `12716e7`](https://github.com/atb00ker/palladium/commit/12716e7dea3d114118f46396774972895bdcf3bb5ac401e675db56427e8fdef7) requires a session for Activity reads. Keep the same `ActivitySession` and filter when following an older cursor, and close the session when the view ends. Filters support an optional event kind and search text of up to 256 UTF-8 bytes. A null `changes_cursor` means the daemon offers paginated history only.

The agent build keeps this adapter behind the `palladium` feature. There is no hub request path yet. The Palladium service contract and integrated authorization still need verification before deploying live reads.
