# Headquarter Portal

## Roadmap

| Step | Work | Owner | Depends On | Check |
| --- | --- | --- | --- | --- |
| hq.1 | [x] Align with template 7f8d61b and preserve the existing kit | Lead | [#3](https://github.com/host39/headquarter/issues/3) | Workspace checks |
| hq.2 | [x] Build the responsive shell, device pages and sample service | Frontend | hq.1 | Type checks and sample service tests |
| hq.3 | [x] Build the launcher, access controls and editor | Lead | hq.2 | Browser interaction tests |
| hq.4 | [x] Review the sample boundary and verify desktop and mobile | Lead | hq.3 | Build and browser checks |

## How to Resume

Run the web preview described in the [README](../README.md#getting-started). Work down the unchecked steps. Compare against the [portal](https://github.com/host39/headquarter/issues/10) and [mobile](https://github.com/host39/headquarter/issues/11) references on `design-assets`. Keep those screenshots on their original branch.

The bootstrap used `--skip-git-init --no-native` in a clean directory. The portal shares the React, Rsbuild and contract boundaries of Taskies and Milestones. A future Tauri 2 shell can consume `apps/web/dist` after the real API is available. Android packaging remains open in #11.

## Trying the Preview

Use Node 22.18 or newer in the Node 22 line for the TypeScript tests. Run `pnpm install --frozen-lockfile`, then `make dev-web`. For a production build with the same sample service, run `pnpm --filter @headquarter/web build` followed by `pnpm --filter @headquarter/web preview`.

- Start on Home as the sample administrator. Use Ctrl/Cmd+K to find C02, or open Devices and use J, K and Enter. C copies the SSH command for a supported device.
- On Gateway, open Host Entries and press N. A new sample entry stays Queued. Only the historical sample events include agent-confirmed results.
- Pin an app, then return Home. Use Manage Apps to add, edit or delete sample apps, change access and inspect the signed-out page. Settings → Users And Roles previews the launcher records available to each audience.
- Open Logs, filter by source or message and expand a row. Live replays sample records. Download exports the filtered lines. Source and sharing switches, theme and density are preferences saved in this browser.
- Sign Out in the account menu shows the public launcher. Sign In resumes the sample administrator view. There is no account creation or credential prompt in the preview.

Use fictional data only. The preview server holds one sample lab in memory, shared by its visitors. Restarting the server resets app changes and pins. Reloading resets device actions and local activity. Browser preferences persist. App links navigate to the displayed addresses. The lab.home examples need a matching network to resolve.

## Service Boundary

`apps/web/demo/` runs in the Rsbuild dev and preview servers. Its cookie selects a sample scenario. It provides no authentication and must never host real data. A public launch requests only `/__demo/public`. The server selects Public records and projects just the public fields. The same projection applies to signed-out portal requests. The server denies signed-out changes, management requests and log reads. App icons and fonts are static assets. A static file host alone cannot run this demo.

The client validates sample responses in `apps/web/src/api/demo.ts` against `src/model.ts`. To try the hub's existing health contract, set `PUBLIC_API_URL` in `apps/web/.env.local`, restart the dev server and open Settings → Device Connections → Check Health. The check uses `@headquarter/contracts`. Other screens keep their sample labels.

Replace the sample adapter with authenticated HTTP calls as the Rust routes land. Add shared DTOs in `packages/contracts`, regenerate with `make contracts` and validate responses using the matching Zod schemas. Keep domain rules in core and database access in the server adapters. Never fall back to samples after a hub error.

| Area | Server Work |
| --- | --- |
| Identity and access | [#24](https://github.com/host39/headquarter/issues/24) and [ADR-005](adr/005-authentication-with-rsauth.md) cover rsauth sign-in, guard and roles. Scope all lists, detail requests, searches and mutations on the server. |
| Devices | [#21](https://github.com/host39/headquarter/issues/21), [#25](https://github.com/host39/headquarter/issues/25), [#26](https://github.com/host39/headquarter/issues/26) and [#27](https://github.com/host39/headquarter/issues/27) cover owner consent, protocol, device API and agent. [#8](https://github.com/host39/headquarter/issues/8) covers results and audit. [#37](https://github.com/host39/headquarter/issues/37) covers discovered containers. |
| Apps | [#35](https://github.com/host39/headquarter/issues/35) supplies scoped app records, personal pins and health. [#38](https://github.com/host39/headquarter/issues/38) requires a public projection. [#39](https://github.com/host39/headquarter/issues/39) and [#40](https://github.com/host39/headquarter/issues/40) need persisted admin edits and image handling. |
| Logs | [#36](https://github.com/host39/headquarter/issues/36) and [#22](https://github.com/host39/headquarter/issues/22) supply collection and retention for [#44](https://github.com/host39/headquarter/issues/44), [#45](https://github.com/host39/headquarter/issues/45) and [#46](https://github.com/host39/headquarter/issues/46). Enforce visibility, apply source policies, stream new lines and expire old data on the server. |

## Verification

Run `make check` from the root. The database and Bruno checks require the configured PostgreSQL instance. For browser tests, run `pnpm --filter @headquarter/web exec playwright install chromium` once or set `CHROMIUM_PATH` to a local Chromium executable. Run `pnpm --filter @headquarter/web test:browser` to build and test against an isolated preview on port 4173.
