# Headquarter Portal

## Roadmap

| Step | Work | Owner | Depends On | Check |
| --- | --- | --- | --- | --- |
| hq.1 | [x] Align with template 7f8d61b and preserve the existing kit | Lead | [#3](https://github.com/host39/headquarter/issues/3) | Workspace checks |
| hq.2 | [ ] Build the responsive shell, device pages and sample service | Frontend | hq.1 | Type checks and sample service tests |
| hq.3 | [ ] Build the launcher, access controls and editor | Lead | hq.2 | Browser interaction tests |
| hq.4 | [ ] Review the sample boundary and verify desktop and mobile | Lead | hq.3 | Build and browser checks |

## How to Resume

Run the web preview described in the [README](../README.md#getting-started). Work down the unchecked steps. Compare against the [portal](https://github.com/host39/headquarter/issues/10) and [mobile](https://github.com/host39/headquarter/issues/11) references on `design-assets`. Keep those screenshots on their original branch.

The bootstrap used `--skip-git-init --no-native` in a clean directory. The portal shares the React, Rsbuild and contract boundaries of Taskies and Milestones. A future Tauri 2 shell can consume `apps/web/dist` after the real API is available. Android packaging remains open in #11.
