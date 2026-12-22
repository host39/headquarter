# ADR-013: The Android Agent Without a UI

## Status

Accepted (recommended default from the #85 research; the owner may still change it). The points marked **Awaiting the owner** below are listed again in [Open Choices for the Owner](#open-choices-for-the-owner). [ADR-015](./015-android-app-screens.md) puts the screens on top and settles choice 5 with one app.

## Context

The owner set the scope on 2026-12-19: the agent backend and system data collection for Android, macOS and Windows, with **no UI of any kind**. Android comes first. The screens of the Android app (#11, designed in #10) come later and must sit on top of what this ADR describes without changing it.

Earlier decisions set these constraints:

- One agent core in Rust: identity, TLS with pinned keys, the protocol, the consent filter and the buffer, with no async runtime and no HTTP client crate ([ADR-007](./007-agent-language-and-footprint.md), [ADR-008](./008-agent-transport-and-wire-protocol.md)).
- Phones use a poll wait of 0, so the loop becomes plain periodic polling, at a cadence of 15 or 60 minutes (ADR-008, #11). Headquarter talks only to the hub: no Google push service.
- The device keeps an Ed25519 key made at enrollment and pins the hub's key ([ADR-009](./009-device-enrollment-identity-and-trust.md)).
- The device policy on the device is the ceiling, the owner policy on the hub is what the owner switches, and only fields with a catalog id can travel. Location is Sensitive and not in the catalog; call logs are never collected ([ADR-010](./010-consent-and-permission-model.md)).
- Agent updates are verified on the device against an offline minisign release key, never against anything the hub says ([ADR-012](./012-agent-packaging-signing-and-updates.md)).

An Android device component must ship as an APK, runs inside the app sandbox, and is scheduled by the system, not by itself. The questions are in issue #85.

## Decision

### Shape: The Rust Core as a Library in a Thin Kotlin Shell

- **The agent core builds as a `cdylib`** (`libheadquarter_agent.so`) for `aarch64-linux-android` (arm64-v8a), `armv7-linux-androideabi` (armeabi-v7a) and `x86_64-linux-android` (x86_64, for the emulator in CI), with `cargo-ndk` and the NDK's clang as linker. It reuses identity, TLS, the hub client, the consent filter, the buffer and the update verifier as they are. A Kotlin reimplementation would duplicate the security-relevant code (pinning, the policy intersection, minisign checks) in a second language and keep two copies in step forever.
- **The boundary is small and coarse.** Kotlin gathers the Android fields through framework APIs (Rust cannot call them without JNI round trips) and hands Rust one JSON snapshot per run. Rust runs one cycle (send the due report, fetch settings and commands, return results) and hands back JSON: what to schedule next, and any command Kotlin must carry out (only `agent.update`). The JNI surface is two or three `extern "C"` functions over `jni-sys`, not a general binding.
- **The shell uses the platform APIs only:** `JobScheduler`, `ConnectivityManager`, `BatteryManager`, `PackageInstaller`, the Keystore. No AndroidX, no WorkManager, no Kotlin coroutines, no Google Play services. WorkManager only wraps `JobScheduler` and would add its library, a Room database and a dependency tree for scheduling one periodic job.
- **No activity.** The manifest declares a `JobService`, a boot receiver, and the control provider below. Android 10 and later may show a generated launcher entry that opens the system's App Info page; that is the system's screen, not ours.
- **16 KB pages.** Android 15 and newer devices may use 16 KB memory pages, so the library links with `-z max-page-size=16384` and is stored uncompressed and 16 KB aligned in the APK.

**Size. Not measured.** The NDK download host is outside this research environment's network allowlist, so the `.so` per ABI was not built. The closest measured builds are the static musl release binaries of the same agent (#29, #31): aarch64 1702 KiB, armv7 1415 KiB, x86_64 2135 KiB stripped. The Android library drops the static libc and the Linux collectors and adds the JNI glue, so it is expected near or below those numbers. #89 measures it per ABI and sets a size budget in `scripts/agent-size.sh` like the other targets.

### Background Execution: One Periodic Job

- **A persisted periodic `JobScheduler` job** at the device's cadence (15 or 60 minutes; 15 is the platform's floor), with a network constraint and `setPersisted(true)`, which reschedules it after reboot (needs `RECEIVE_BOOT_COMPLETED`). Each run does one cycle on a background thread and finishes in seconds. The poll wait is 0.
- **No foreground service.** None of the types fits: `dataSync` is limited to 6 hours a day from Android 15 and may not start from `BOOT_COMPLETED`; `specialUse` would need a permanent notification (a UI) and keeps the process alive for no gain at a 15 minute cadence. A foreground service also does not keep a job from Android 16's runtime quotas.
- **What the system still does to the job:**
  - **Doze** defers jobs and network access to maintenance windows, which grow further apart the longer a phone lies still. A phone on a desk overnight reports at the windows, not every 15 minutes. The hub shows it as Offline in between (ADR-008's Online rule assumes the poll cadence; #88 bases a phone's Online window on its cadence instead).
  - **App Standby buckets** throttle jobs by how recently the user used the app. An app with no activity is never promoted by use, and from Android 13 an app the user has not interacted with for 8 days goes to the **restricted** bucket: jobs once a day, in a 10 minute batch. That would break a headless agent.
  - **OEM battery managers** (Samsung, Xiaomi, Huawei, OnePlus and others) stop background work beyond what Android requires.
- **Therefore enrollment sets battery use to Unrestricted.** Apps on the battery optimization exemption list are exempt from the standby bucket restrictions, and an app the user sets to Unrestricted is exempt from the restricted bucket. Enrollment by `adb` runs `dumpsys deviceidle whitelist +com.host39.headquarter`; without a computer the owner sets App Info, Battery, Unrestricted by hand. The agent reports its bucket and whether it is exempt as operational data (always shared, ADR-010), so the portal can say "Limited by battery settings" instead of guessing. OEM steps are documented per brand from [dontkillmyapp.com](https://dontkillmyapp.com).
- **Force stop** cancels the job until the app is started again; the next `adb` control call or a reboot does not restart it. The portal shows the device as Offline.

### Collectors

Mapped to the [catalog](../../packages/protocol/src/catalog.rs). Every source below needs only normal (install-time) permissions: `ACCESS_NETWORK_STATE` and `RECEIVE_BOOT_COMPLETED`. No dangerous (runtime) permission is requested.

| Field | Source on Android | Notes |
| --- | --- | --- |
| `device.hostname` | `Settings.Global.DEVICE_NAME` (the name set by the user), else `Build.MODEL` | Android has no settable host name |
| `device.os` | `Android <release> (API <level>), patch <Build.VERSION.SECURITY_PATCH>` | The security patch level is the useful part |
| `device.kernel` | `uname` release, read in Rust | |
| `device.model` | `Build.MANUFACTURER` and `Build.MODEL` | |
| `device.uptime` | `SystemClock.elapsedRealtime()` | Includes deep sleep |
| `health.cpu` | **Not Supported** | Apps cannot read `/proc/stat` since Android 8; `HardwarePropertiesManager.getCpuUsages()` needs device owner or system rights. No supported system-wide source |
| `health.memory` | `ActivityManager.getMemoryInfo()`: `1 - availMem / totalMem` | |
| `health.load` | **Not Supported** | No supported source; `/proc/loadavg` is not part of the app contract. Never estimated |
| `health.disk` | `StatFs` on the data partition, gauge `data` | Shared storage lives on the same partition on current phones |
| `health.battery` | `BatteryManager.BATTERY_PROPERTY_CAPACITY` | |
| `health.temperature` | Battery temperature from the sticky `ACTION_BATTERY_CHANGED` intent, gauge `battery` | `PowerManager.getCurrentThermalStatus()` is a level, not Celsius; left out until the catalog has a field for it |
| `net.addresses` | `LinkProperties` of each network from a `ConnectivityManager` callback; kind `vpn` when `NetworkCapabilities` has `TRANSPORT_VPN`, else `wifi`, `cellular`, `ethernet` | The address outside the VPN as the hub sees it is operational data already |
| `net.dns` | `LinkProperties.getDnsServers()` of the active network, plus the Private DNS host name when Private DNS is active | |
| `apps.host39` | `PackageManager.getPackageInfo()` per package name listed in the manifest's `<queries>` | Package visibility (Android 11+) hides every other app; nothing beyond the list can be seen |
| `device.lock` (new) | `KeyguardManager.isDeviceSecure()`: `Secured` or `Not Secured` | See below |
| `containers.list`, `router.*` | Not Supported | |

- **Location stays out.** No catalog id, no permission in the manifest. Adding it later is an ADR change (ADR-010).
- **`apps.host39` needs the package names at build time.** The host39 Android apps use different prefixes today (`app.taskies`, `com.host39.copilot`, `app.habits`, `app.milestones`). The agent lists the known names in `<queries>`; a new host39 app needs an agent release before it shows. **Awaiting the owner:** move every host39 Android app under one prefix (for example `com.host39.<app>`), which makes the list easy to keep.

### Phone Lock Status (R09)

- **Add `device.lock`** to the catalog: category Device, class **Standard** (it describes the phone's protection, not what a person does), kind Text with the values `Secured` and `Not Secured`, no history. Android only in #88; ADRs 014 and 015 decide whether macOS and Windows report it.
- `isDeviceSecure()` says whether a PIN, pattern, password or SIM lock is set. Whether the screen is locked at this moment changes constantly and says nothing useful at a 15 minute cadence; it is not collected.

### Identity

- **The Ed25519 device key stays in the app's private storage,** in `noBackupFilesDir`, **wrapped by a Keystore key:** an AES-256-GCM key made in the Android Keystore (hardware-backed where the phone has it), non-exportable, encrypts the key file. Copying the app's files to another phone (a root backup tool, a device-to-device transfer, a forensic image) yields a file that cannot be opened without that phone's Keystore. Rust receives the unwrapped key bytes for each run and signs as on Linux.
- **Not a Keystore-held signing key, for now.** A rustls `SigningKey` that signs through the Keystore over JNI would keep the private key out of the process, but Ed25519 in the Keystore depends on the phone's KeyMint version and is not available on every phone at the minimum API level; ECDSA P-256 is, but ADR-009 and the protocol use Ed25519 everywhere. Revisit after 1.0.0 if the wrapped key proves insufficient.
- **Backups exclude everything.** `android:allowBackup="false"` and `dataExtractionRules` that exclude every domain for both cloud backup and device-to-device transfer (`allowBackup` alone no longer stops device-to-device transfer for apps targeting Android 12+). A restored or migrated phone enrolls again, which ADR-009's "Replaces device" token supports.

### Enrollment and Consent Without Screens

- **Control is a content provider that only `adb` can reach.** `com.host39.headquarter.control` is exported but requires `android.permission.DUMP`, which the shell user holds and no installed app can get. The owner runs, for example, `adb shell content call --uri content://com.host39.headquarter.control --method enroll --arg <hub address> --extra token:s:<token>` and reads the result printed by the command. Methods: `enroll`, `status`, `policy-get`, `policy-set`, `report-now`. An intent, as #85 suggested, would also work but returns nothing to the caller and is easier to send from another app.
- **The device policy is a JSON file** in the app's private storage with ADR-010's install defaults (every Standard and Personal field allowed, Sensitive not allowed, no write capability). Only the phone's user changes it, through `policy-set` from `adb` now and from the app's screens in #11 later. The hub never writes it.
- **Read Only** is a flag in that policy, as on Linux.

### Write Capabilities

- **Only `agent.update` applies.** `dns.servers`, `hosts.entries` and `routes.static` are Not Supported: an ordinary app cannot change them.
- **Self-update through `PackageInstaller`, silent only when Android allows it.** Since Android 12 an installer can update **itself** without a prompt when it declares `UPDATE_PACKAGES_WITHOUT_USER_ACTION`, holds the user's "Install unknown apps" grant (`REQUEST_INSTALL_PACKAGES`), passes `USER_ACTION_NOT_REQUIRED`, and the new APK targets a recent API level (34+ on Android 16, 35+ on Android 17, rising each year). The owner grants "Install unknown apps" once at enrollment (`adb shell appops set com.host39.headquarter REQUEST_INSTALL_PACKAGES allow`, or in Settings).
- **When Android asks for confirmation anyway** (`STATUS_PENDING_USER_ACTION`), the agent abandons the session and reports Failed with "Needs confirmation on the phone". Showing the system's prompt from the background would need a notification, which is UI and out of scope.
- **Verification before install:** the minisign signature of `release.json` and the APK's SHA-256 as on every platform (ADR-012), plus the APK's signing certificate, which must equal the installed one. Android enforces the certificate too; checking first gives a clear error instead of an install failure.
- **No rollback.** Android refuses downgrades without uninstalling, and uninstalling deletes the device key. The health gate stays: the new version reports Applied after its first authenticated poll; the hub's No Result timer marks a silent failure.
- **Store alternative. Awaiting the owner.** Leaving updates to [Obtainium](https://github.com/ImranR98/Obtainium) (which installs from GitHub Releases) or an F-Droid repository is the other option. It needs no install permission in the agent, but the hub then only sees the version and `agent.update` reports Not Supported. Recommended default: self-update as above, because it keeps hub-driven updates on every platform and Obtainium can still be used alongside it.

### Packaging, Signing and Publishing

- **Package name `com.host39.headquarter`.** Minimum API level **31** (Android 12, October 2021): it is the first with `setRequireUserAction`, `dataExtractionRules` and the restricted bucket rules this design relies on. Target the newest released API level, since the silent update condition follows it.
- **One APK per ABI** (arm64-v8a, armeabi-v7a, x86_64) rather than one universal APK, so a phone downloads one library. `release.json` (ADR-012) lists them with kind `android` (`apk` already names OpenWrt packages) and the ABI in `arch`; the agent picks the first entry of `Build.SUPPORTED_ABIS` it finds.
- **Signing key kept for life.** One release key, made by the owner, stored like the minisign key as a secret of the protected GitHub `release` environment (#29). APKs carry APK Signature Scheme v2 and v3 signatures; v3 allows a later key rotation with a signed lineage (`apksigner rotate`) on Android 9 and newer. Losing the key means every phone must uninstall, which also deletes its device key. **Awaiting the owner:** create the key (#90) and keep an offline copy.
- **Reproducible builds.** The library builds with the same pinned nightly, path remapping and `SOURCE_DATE_EPOCH` as the other targets; the APK with pinned Gradle, Android Gradle Plugin and build tools. #90 builds twice and compares the unsigned APKs, like #29 does for binaries; the signature is the only expected difference, which is also what F-Droid's reproducible check compares.
- **Published on GitHub Releases** with the other targets, mirrored by the hub at `/agent/update` (ADR-012). No Play Store: the agent needs battery exemption, a self-update permission and no Google services, which Play policy discourages for this kind of app.
- **Android developer verification. Awaiting the owner.** From September 30, 2026, certified Android phones in Brazil, Indonesia, Singapore and Thailand block installs of apps from unverified developers outside `adb` and a new advanced flow; Google plans the rest of the world from 2027. `adb install` keeps working, and this ADR's enrollment uses `adb` anyway. Before the global rollout the owner decides whether to register (a free limited-distribution account covers a small number of devices) or to stay with `adb` installs.

### Battery Measurement

Issue #11's acceptance criterion "measured battery impact" is measured on a real phone, not the emulator, which has no real battery:

1. Charge, unplug, `adb shell dumpsys batterystats --reset`.
2. 24 hours of normal idle use at a 15 minute cadence, then `adb shell dumpsys batterystats com.host39.headquarter` for the app's estimated mAh, wakeups, network bytes and job count, plus a [Battery Historian](https://github.com/google/battery-historian) capture of the same run.
3. Repeat at 60 minutes, and once with the agent force-stopped as the baseline.
4. Record phone model, Android version, bucket, exemption state and the three results on #89.

Target: under 1% of a typical phone battery per day at 15 minutes. A run does one TLS handshake and two or three small requests; most of the cost is waking the radio.

### One App or Two (#11, R16)

- **The background component owns the package name and the device key.** If #11 ships one role-aware app, the screens are added to `com.host39.headquarter` and read the same policy file and status. If #11 ships two apps, the second (the administrator's portal app) gets its own package name and holds no device key: people sign in with RSAuth sessions (ADR-005), devices with their own key (ADR-009), and the two never mix.
- Either way this ADR's agent does not change. Recommended default for #11: one app, so a phone has one install, one battery exemption and one update path.

### Buffer

- The process exits between runs, so the in-memory buffer of ADR-008 would lose every unsent sample. On Android the buffer is written to a small file in private storage at the end of each run (cap 64 KiB, oldest samples dropped first, as on OpenWrt). Flash wear is not a concern on a phone at this rate.

## Consequences

### Positive

- One implementation of identity, pinning, consent and update verification across Linux, OpenWrt and Android.
- No Google services, no push, no permanent notification, no dangerous permission; the phone reports only what the owner shares.
- The design works the same whether #11 ships one app or two, and needs no screen today.
- Platform APIs only keep the APK small and its build reproducible.

### Negative

- The agent relies on the owner setting battery use to Unrestricted; without it, Android throttles it to about one report a day after 8 days.
- Doze makes a still phone report only at maintenance windows, so phones show Offline more than other devices.
- Enrollment and policy changes need `adb` until #11's screens exist.
- No rollback after an update, and an update the system wants confirmed fails instead of prompting.
- Android-only code in Kotlin and JNI to maintain, and the NDK in CI.

### Neutral

- `health.cpu` and `health.load` are Not Supported on Android; the portal shows them as such.
- The poll wait of 0 means commands reach a phone only at its next run, up to the cadence later.
- `device.lock` is a new catalog field (#88).

## Risks

- **OEM battery managers** can still stop the job despite the exemption; per-brand steps help but cannot be enforced. The reported bucket and last-seen time make it visible.
- **Android tightens background rules every year.** Android 16 already changed job runtime quotas; the silent update's target API floor rises yearly, so an agent that is not rebuilt falls back to "Needs confirmation on the phone".
- **Developer verification** may make sideloading harder from 2027 beyond what is known today.
- **Wrapped key, not a Keystore key:** malware with root on the phone can read the unwrapped key while the agent runs. Root beats everything, as ADR-010 states.
- **Not verified here:** whether a content provider call reaches an app in the stopped state on every Android version (#89 confirms on the emulator), the `.so` size per ABI, battery numbers, and the behaviour of `DEVICE_NAME` on each OEM.

## Open Choices for the Owner

1. Self-update through `PackageInstaller` (default) or updates through Obtainium or F-Droid only.
2. Create the APK release key and keep an offline copy (#90).
3. Register for Android developer verification before 2027, or keep to `adb` installs.
4. Move every host39 Android app under one package prefix.
5. One app or two in #11 (default one; this ADR works with both).

## Changes in the Build (#89)

- **The Keystore key wraps a seal key, not the device key alone.** A 32-byte seal key, encrypted by the non-exportable Keystore AES-256-GCM key, seals every file of the state directory (device key, next key, settings, buffer) in the core. The protection is the same (nothing opens without that phone's Keystore), and key rotation and enrollment stay in the core with no call back into Kotlin.
- **No boot receiver.** The persisted job comes back after a reboot by itself.
- **`device.kernel` comes from Kotlin** (`os.version`, which is `uname`'s release), like every other field.
- **`agent.update` is not offered.** The owner's later rule for app distribution (GitHub Actions builds and GitHub releases, no app signing or store work) leaves no stable signing key, and Android updates an app only with an APK signed by the same key. The self-update above waits for that rule to change; until then a newer APK installs after an uninstall and a new enrollment (`apps/agent-android/README.md`, "Updates").

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| Kotlin reimplementation of the agent | Two copies of the security-relevant code to keep in step; Rust core is shared with Linux and OpenWrt |
| WorkManager | Wraps the same `JobScheduler`; adds AndroidX, a database and dependency weight for one periodic job |
| Foreground service (`dataSync` or `specialUse`) | `dataSync` is capped at 6 hours a day and cannot start at boot; any foreground service needs a permanent notification (UI) |
| Exact alarms (`setExactAndAllowWhileIdle`) | Needs `USE_EXACT_ALARM` or the user's exact alarm grant, meant for user-facing alarms; wakes the phone more than a batched job |
| Push through Firebase Cloud Messaging | Adds Google services and a third party between hub and phone; against the self-hosted model |
| Device owner (Android Enterprise) provisioning | Gives system-wide CPU and stronger control, but requires a factory reset and takes over the phone; too much for a personal phone |
| `QUERY_ALL_PACKAGES` for host39 apps | Sees every installed app, far more than needed |
| Ed25519 key held in the Keystore | Not on every phone at API 31; a P-256 Keystore key would split the protocol's key type |
| Enrollment by an exported broadcast intent | Returns nothing to the caller and any app could send it unless protected the same way |
| One universal APK | Ships three libraries to every phone |
| Play Store distribution | Play policy limits battery exemptions and self-updates; Headquarter is self-hosted |

## References

- Issue #85; build issues #88, #89, #90; Android app #11; design #10
- [ADR-007](./007-agent-language-and-footprint.md), [ADR-008](./008-agent-transport-and-wire-protocol.md), [ADR-009](./009-device-enrollment-identity-and-trust.md), [ADR-010](./010-consent-and-permission-model.md), [ADR-012](./012-agent-packaging-signing-and-updates.md)
- [Doze and App Standby](https://developer.android.com/training/monitoring-device-state/doze-standby) and [App Standby Buckets](https://developer.android.com/topic/performance/appstandby), including the restricted bucket and its exemptions
- [Android 15 behavior changes](https://developer.android.com/about/versions/15/behavior-changes-15): `dataSync` timeout and `BOOT_COMPLETED` foreground service restrictions
- [Android 16 behavior changes](https://developer.android.com/about/versions/16/behavior-changes-all): job runtime quotas
- [`PackageInstaller.SessionParams.setRequireUserAction`](https://developer.android.com/reference/android/content/pm/PackageInstaller.SessionParams#setRequireUserAction(int)): conditions for updates without user action
- [Update ownership](https://source.android.com/docs/setup/create/app-ownership) (Android 14)
- [Android developer verification](https://android-developers.googleblog.com/2026/03/android-developer-verification-rolling-out-to-all-developers.html) and [its guides](https://developer.android.com/developer-verification/guides)
- [F-Droid: reproducible builds, signing keys, and binary repos](https://f-droid.org/2023/09/03/reproducible-builds-signing-keys-and-binary-repos.html)
- [Don't kill my app](https://dontkillmyapp.com) for OEM background restrictions
