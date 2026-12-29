# Headquarter for Android

The Headquarter app on an Android phone: the agent that reports the phone ([ADR-013](../../docs/adr/013-android-agent-without-ui.md)), a screen for what it shares, and the web portal ([ADR-015](../../docs/adr/015-android-app-screens.md)). The agent core ([`apps/agent`](../agent/README.md)) builds as `libheadquarter.so` behind one JNI call (`src/`); a Kotlin Android library using platform APIs (`agent/`) gathers the fields, keeps the seal key in the Keystore and runs one cycle per period.

## Layout

| Path | Role |
| --- | --- |
| `src/lib.rs` | The request methods (`enroll`, `cycle`, `status`, `policy-get`, `policy-set`, `disconnect`) over the agent core |
| `src/jni.rs` | `Native.call(ByteArray): ByteArray`, the only unsafe code |
| `src/snapshot.rs` | The fields the app read, as a collector for the core |
| `agent/` | The reusable Android agent, JNI library, report job, adb control provider, collectors and Keystore |
| `sample/` | A second application ID for testing embedded enrollment alongside Headquarter |
| `app/src/main/kotlin/com/host39/headquarter/` | `Main` (the window), `Enroll`, `Phone` and `Portal` (its screens) |
| `app/src/main/res/` | Layouts, colors for light and dark, strings, icons and fonts |
| `app/src/main/AndroidManifest.xml` | One activity, with backups off. The library adds reporting permissions and components. |

## Build

```sh
scripts/agent-android.sh aarch64-linux-android     # also armv7-linux-androideabi, x86_64-linux-android
cd apps/agent-android && ./gradlew :app:assembleRelease
```

The script needs the Android NDK (`ANDROID_NDK_ROOT`) and leaves the library in `agent/build/jniLibs/<abi>/`; Gradle needs the Android SDK (`ANDROID_HOME`) and JDK 17. Each ABI gets its own APK in `app/build/outputs/apk/release/`. CI builds all three, runs Android lint, and enrolls the x86_64 APK and a separate sample APK side by side on an emulator against a stand-in hub (`scripts/agent-android-emulator.sh`, `scripts/agent-android-smoke.sh`). The run keeps pictures of the screens as the artifact `agent-android-screens`.

## Include the Agent in Another App

Add the `:agent` library as an Android app dependency. Build the JNI library for each ABI the host supports, using the same build command as the standalone app. On a worker thread, use `com.host39.headquarter.Agent` with the host's context. Call `enroll(hub, token, policy)` after the person opts in and use `status()`, `policy()`, `setPolicy(change)`, `lastReport()`, `reportNow()` and `disconnect()` from the host's own screens. Use the app's default process for these calls. The operation replies have the same JSON shape as the adb calls below. `lastReport()` returns an `Agent.Report` snapshot.

The merged manifest adds the job and the control provider at `content://<applicationId>.control`. The library reserves JobScheduler ID `0x48510001` in the host and keeps config and sealed state under `noBackupFilesDir/headquarter-agent`. See [ADR-006](../../docs/adr/006-shared-device-component-with-ztnet.md) for the ZTNET integration.

## Enroll a Phone

Install the APK for the phone's processor (almost always `app-arm64-v8a-release.apk`), then:

1. In the portal choose Enroll Device and the type Android. The token appears with a code.
2. Scan the code with the phone's camera and press Open The App. The form is filled in; without a camera, type the hub address and the token. The address is the hub's name, with a port when it is not 3443.
3. Press Enroll This Phone, compare the key it shows with the one in the portal, and approve the device there.
4. When This Phone says that Android may hold reports back, open the app settings and set battery use to Unrestricted. Without it Android limits the app to about one report a day after 8 days.

On phones whose maker adds its own battery manager, also follow the steps for that brand on [dontkillmyapp.com](https://dontkillmyapp.com).

## This Phone and the Portal

- **This Phone** shows the hub, the last report and why one failed. It sets how often the phone reports (15 or 60 minutes; the hub can ask for less often, never more) and which fields it shares. A field that is on here but off in the portal says so.
- **Home, Devices, Apps and Settings** are the hub's web portal over HTTPS. The first enrollment takes its address from the code when it is on the hub's host, and else uses the hub's host; a certificate from your own authority works once the authority is installed on the phone (Settings, Security, Install a Certificate). Security keys and passkeys do not work inside the app, so sign in with a password there.
- **Never asked for:** location, call logs, camera, notifications. Nothing pushes to the phone.

## Enroll Through adb

With USB debugging on and the phone connected:

```sh
adb install app-arm64-v8a-release.apk
# Battery use Unrestricted.
adb shell dumpsys deviceidle whitelist +com.host39.headquarter
adb shell content call --uri content://com.host39.headquarter.control \
  --method enroll --arg 192.168.1.10:3443 --extra token:s:hq1.XXXX
```

The answer prints the device id and the key fingerprint to compare in the portal. Approve the device there; the phone reports at its next run.

Every control call answers JSON in the bundle's `result`:

| Method | Arguments | Does |
| --- | --- | --- |
| `enroll` | `--arg <host:port> --extra token:s:<token>` | Writes the hub address, redeems the token, schedules the job |
| `status` | none | Device id, key fingerprint, hub, settings version, report interval |
| `policy-get` | none | The device policy: `fields`, `read_only`, `interval`, what it allows on this phone, the fields the app can read and those the hub asks for |
| `policy-set` | `--arg "'{\"fields\": [\"device.uptime\"], \"read_only\": true}'"` (adb hands the line to the phone's shell, so quote it twice) | Narrows the device policy; `null` sets a key back to its default |
| `report-now` | none | One cycle now |
| `disconnect` | none | Stops reporting and discards local enrollment |

The provider is exported but every call needs `android.permission.DUMP`, which only the adb shell holds.

## How It Runs

- One persisted periodic `JobScheduler` job at the hub's report interval (at least 15 minutes) with a network constraint. Each run takes a sample, then reports, fetches settings and commands, and ends; the hub gives phones a poll wait of 0. Doze moves runs into its maintenance windows.
- Samples that could not be sent stay in `buffer.json` (64 KiB) for the next run.
- The state directory is `noBackupFilesDir`. Every file in it (the device key, the settings, the buffer) is sealed with AES-256-GCM under a seal key that is itself encrypted by a non-exportable Keystore key, so a copy of the app's files is useless on another phone. Backups and device-to-device transfer exclude everything.
- The capabilities sent to the hub carry the App Standby bucket and the battery exemption.
- Commands: none applies on a phone. `agent.update` is refused as unsupported (see Updates).

## Fields

| Field | Source |
| --- | --- |
| `device.hostname` | The phone's name (`Settings.Global.DEVICE_NAME`), else the model |
| `device.os` | Android release, API level and security patch |
| `device.kernel` | Kernel release (`os.version`) |
| `device.model` | Maker and model |
| `device.uptime` | Time since boot, deep sleep included |
| `device.lock` | `Secured` when a PIN, pattern, password or SIM lock is set |
| `health.memory` | `ActivityManager.getMemoryInfo()` |
| `health.disk` | The data partition (`StatFs`) |
| `health.battery`, `health.temperature` | `BatteryManager` and the battery intent; unavailable without a battery |
| `net.addresses` | Every address of every network, kind `vpn`, `wifi`, `cellular`, `ethernet` or `other` |
| `net.dns` | The active network's DNS servers and the Private DNS host |
| `apps.host39` | Versions of the host39 apps named in the manifest's `<queries>` |

`health.cpu` and `health.load` have no source an app may read and show as Not Supported.

## Updates

Android installs only signed APKs and updates an app only with an APK signed by the same key. The [app distribution policy](../../.claude/skills/ship-change/PLATFORMS.md#app-distribution) uses GitHub Actions builds and GitHub releases only, with app signing out of scope. Release builds carry the build machine's throwaway debug key, so an APK from one build cannot update the install of another. Until that changes:

- `agent.update` is not offered on Android, and the hub cannot update a phone.
- A newer build installs only after `adb uninstall com.host39.headquarter`, which deletes the device key; the phone then enrolls again with a "Replaces device" token.

## Credits

| Part | Source |
| --- | --- |
| Fonts | [Inter](https://github.com/rsms/inter) and [Outfit](https://github.com/Outfitio/Outfit-Fonts), SIL Open Font License 1.1 ([licenses](licenses/)) |
| Icons | [Lucide](https://lucide.dev), ISC License ([license](licenses/lucide.txt)) |
