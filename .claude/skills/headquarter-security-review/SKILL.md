---
name: headquarter-security-review
description: Review Headquarter-specific security boundaries when changing or reviewing sensitive behavior.
---

# Headquarter Security Review

Use this for changes to enrollment, sessions, roles, sharing, commands, the device listener, the MCP server, the agent or the deployment. The trust model is [ADR-009](../../../docs/adr/009-device-enrollment-identity-and-trust.md) and [ADR-010](../../../docs/adr/010-consent-and-permission-model.md).

Answer each question for the change, and name the test that holds the answer.

1. Which state survives when a key, an owner or a role changes? Sessions, held polls, open streams, waiting changes, stored data and log lines.
2. What happens to a request, a change or a token that was started before access ended?
3. What does one bad item do to the rest of its batch, and one bad device to a job for all?
4. Who else may create the file, the folder or the link that this code opens, above all as root?
5. What does the agent's one thread wait for, and who can make it wait longer?
6. Does the screen show every value that the person approves?
7. Does a missing or old answer look different from good news?

## Tests That Hold the Line

- `apps/api/src/routes/access.txt` says who may call every route. A new route fails the test until it has a row; read the whole row before adding it.
- The `broken_requests_are_refused_and_never_fail_the_hub` tests send what no client sends to both listeners and expect no `5xx`.
- `scripts/test-mcp-browser.sh`, `scripts/portal-browser.mjs` and `scripts/deploy-check.sh` check what the Rust tests cannot.
