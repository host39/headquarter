---
paths:
  - "apps/api/Dockerfile"
  - "apps/api/src/bin/server.rs"
  - "packages/database/src/operations/**"
  - "**/*compose*.yml"
  - "docs/deployment-container.md"
---

# Container Runtime

Apply [DotMCP deployment guidance](https://github.com/atb00ker/dotmcp/blob/main/development/skills/homelab-deploy/SKILL.md) to the [API image](../../apps/api/Dockerfile) and [server entry point](../../apps/api/src/bin/server.rs).

Keep the [operator commands](../../docs/deployment-container.md) and [environment reference](../../docs/env.md) aligned with the binary. Verify `AUTO_MIGRATE` and `server migrate` against the shared [SQLx path](migrations.md).
