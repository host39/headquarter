# Palladium Read Fixtures

The fixtures are the read-only examples from Palladium's [local API v2 proposal](https://github.com/atb00ker/palladium/blob/69cb279cf5b5ccd7946bfa037a0074ce4b298338087d8823b603c2617922d138/spec/firewall/local-api-v2.json). They are used to verify the agent's Linux socket adapter for #208. The included license applies to the copied examples.

The [Palladium daemon draft at `75563bb`](https://github.com/atb00ker/palladium/commit/75563bbd7fd394178de0f34e4432ee8c066412e03a8765bbbdca04897fd3a0e2) requires a session for Activity reads. Keep one `ActivitySession` for all pages of that view and close it when the view ends. A null `changes_cursor` means the daemon offers paginated history only. The client preserves that distinction so callers can use the daemon's advertised capabilities.

The agent build keeps this adapter behind the `palladium` feature. There is no hub request path yet. The Palladium service contract and integrated authorization still need verification before deploying live reads.
