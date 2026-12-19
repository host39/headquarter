# Headquarter Agent for Android

The Headquarter agent on an Android phone, with no screens ([ADR-013](../../docs/adr/013-android-agent-without-ui.md)). The agent core ([`apps/agent`](../agent/README.md)) builds as `libheadquarter.so` behind one JNI call (`src/`); a small Kotlin app on platform APIs only (`app/`) gathers the fields, keeps the seal key in the Keystore and runs one cycle per period. The screens of the Android app (#11) come later on top of this.

## Layout

| Path | Role |
| --- | --- |
| `src/lib.rs` | The request methods (`enroll`, `cycle`, `status`, `policy-get`, `policy-set`) over the agent core |
| `src/jni.rs` | `Native.call(ByteArray): ByteArray`, the only unsafe code |
| `src/snapshot.rs` | The fields the app read, as a collector for the core |
| `app/src/main/kotlin/com/host39/headquarter/` | `ReportJob` (the periodic job), `Control` (the adb control provider), `Fields` (collectors), `Seal` (Keystore), `Agent` (requests) |
| `app/src/main/AndroidManifest.xml` | No activity; `INTERNET`, `ACCESS_NETWORK_STATE`, `RECEIVE_BOOT_COMPLETED` only; backups off |

## Build

```sh
scripts/agent-android.sh aarch64-linux-android     # also armv7-linux-androideabi, x86_64-linux-android
cd apps/agent-android && ./gradlew :app:assembleRelease
```

The script needs the Android NDK (`ANDROID_NDK_ROOT`) and leaves the library in `app/build/jniLibs/<abi>/`; Gradle needs the Android SDK (`ANDROID_HOME`) and JDK 17. Each ABI gets its own APK in `app/build/outputs/apk/release/`. CI builds all three, runs Android lint, and enrolls the x86_64 APK on an emulator against a stand-in hub (`scripts/agent-android-emulator.sh`, `scripts/agent-android-smoke.sh`).

## Enroll a Phone

With USB debugging on and the phone connected:

```sh
adb install app-arm64-v8a-release.apk
# Battery use Unrestricted: without it Android limits the job to about once a day after 8 days.
adb shell dumpsys deviceidle whitelist +com.host39.headquarter
adb shell content call --uri content://com.host39.headquarter.control \
  --method enroll --arg 192.168.1.10:3443 --extra token:s:hq1.XXXX
```

The answer prints the device id and the key fingerprint to compare in the portal. Approve the device there; the phone reports at its next run. On phones whose maker adds its own battery manager, also follow the steps for that brand on [dontkillmyapp.com](https://dontkillmyapp.com).

Every control call answers JSON in the bundle's `result`:

| Method | Arguments | Does |
| --- | --- | --- |
| `enroll` | `--arg <host:port> --extra token:s:<token>` | Writes the hub address, redeems the token, schedules the job |
| `status` | none | Device id, key fingerprint, hub, settings version, report interval |
| `policy-get` | none | The device policy: `fields`, `read_only`, `interval`, and what it allows on this phone |
| `policy-set` | `--arg "'{\"fields\": [\"device.uptime\"], \"read_only\": true}'"` (adb hands the line to the phone's shell, so quote it twice) | Narrows the device policy; `null` sets a key back to its default |
| `report-now` | none | One cycle now |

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

Android installs only signed APKs and updates an app only with an APK signed by the same key. App signing is out of scope for host39 (DotMCP app distribution: GitHub Actions builds and GitHub releases only), so release builds carry the build machine's throwaway debug key, and an APK from one build cannot update the install of another. Until that changes:

- `agent.update` is not offered on Android, and the hub cannot update a phone.
- A newer build installs only after `adb uninstall com.host39.headquarter`, which deletes the device key; the phone then enrolls again with a "Replaces device" token.
