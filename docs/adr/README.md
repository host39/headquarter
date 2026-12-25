# Architecture Decision Records

This directory captures significant technical decisions for the project. Each ADR records **why** a choice was made, not how it is implemented today.

To add a new ADR:

1. Copy `000-template.md` to a new file with the next number in sequence (for example `006-my-decision.md`).
2. Fill in the sections and set the status.
3. Update the status of any ADRs this one supersedes.

## Index

- [001 - Domain-Driven Design and Clean Architecture](./001-domain-driven-design.md)
- [002 - Database Migrations and Local Seed](./002-database-migrations-and-seed.md)
- [003 - Rust Backend Stack](./003-rust-backend-stack.md)
- [004 - Contracts and Type Sharing](./004-contracts-and-type-sharing.md)
- [005 - Authentication With rsauth](./005-authentication-with-rsauth.md)
- [006 - Shared Device Component With ZTNET](./006-shared-device-component-with-ztnet.md)
- [007 - Agent Language and Router Footprint](./007-agent-language-and-footprint.md)
- [008 - Agent Transport and Wire Protocol](./008-agent-transport-and-wire-protocol.md)
- [009 - Device Enrollment, Identity, and Trust](./009-device-enrollment-identity-and-trust.md)
- [010 - Consent and Permission Model](./010-consent-and-permission-model.md)
- [011 - Metric and Log Storage and Retention](./011-metric-and-log-storage.md)
- [012 - Agent Packaging, Signing, and Updates](./012-agent-packaging-signing-and-updates.md)
- [013 - The Android Agent Without a UI](./013-android-agent-without-ui.md)
- [014 - No Network Traffic Logs](./014-no-traffic-logs.md)
- [015 - One Android App With Screens](./015-android-app-screens.md)
- [016 - No iOS App, the Portal in Safari Instead](./016-ios-scope.md)
- [017 - The Windows Agent](./017-windows-agent.md)
- [018 - The macOS Agent](./018-macos-agent.md)
- [019 - Alerts](./019-alerts.md)
