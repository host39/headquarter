//! Health fields from `/proc` and `/sys`, without starting a process: CPU use, memory and swap use,
//! load, disk and inode use per mount, temperatures where sensors exist, and battery only where a system battery
//! exists.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use headquarter_protocol::limits::VALUE_ITEMS;
use headquarter_protocol::{FieldId, Platform, Value};

use crate::modules::Collector;
use crate::system::{clean, entries, percent, read_line, read_number, round};

/// Filesystems that hold data on a local disk or flash. Pseudo filesystems, tmpfs, read-only
/// images (squashfs), overlays (container layers, the OpenWrt root over `/overlay`) and network
/// filesystems are left out; a hung network mount would block the agent's only thread.
const DISK_FILESYSTEMS: &[&str] = &[
    "btrfs",
    "exfat",
    "ext2",
    "ext3",
    "ext4",
    "f2fs",
    "fuse.mergerfs",
    "fuseblk",
    "jffs2",
    "ntfs",
    "ntfs3",
    "ubifs",
    "vfat",
    "xfs",
    "zfs",
];

/// Readings outside this range in degrees Celsius come from absent or broken sensors.
const PLAUSIBLE_CELSIUS: std::ops::RangeInclusive<f64> = -60.0..=200.0;

/// How much of the filesystem at a mount point is in use, in percent.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Used {
    /// As `df` shows it.
    pub space: f64,
    /// `None` on a filesystem without a fixed number of inodes, such as btrfs or vfat.
    pub inodes: Option<f64>,
}

pub type Usage = fn(&Path) -> Option<Used>;

/// The used share of the filesystem at `path`: used blocks over the blocks a normal user can
/// reach, so reserved blocks count as neither. Inodes count the same way.
pub fn usage(path: &Path) -> Option<Used> {
    let stats = rustix::fs::statvfs(path).ok()?;
    let share = |total: u64, free: u64, available: u64| {
        let used = total.checked_sub(free)?;
        let reachable = used.checked_add(available)?;
        (reachable > 0).then(|| percent(used as f64 / reachable as f64))
    };
    Some(Used {
        space: share(stats.f_blocks, stats.f_bfree, stats.f_bavail)?,
        inodes: share(stats.f_files, stats.f_ffree, stats.f_favail),
    })
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Ticks {
    busy: u64,
    total: u64,
}

pub struct Health {
    root: PathBuf,
    usage: Usage,
    /// The CPU counters at the last reading; CPU use is the share of busy time since then.
    ticks: Option<Ticks>,
}

impl Health {
    /// Reads under `root`, normally `/`, with `usage` for disk use. The CPU counters are taken
    /// now, so the first sample shows the use since the agent started.
    pub fn new(root: impl Into<PathBuf>, usage: Usage) -> Self {
        let mut health = Self {
            root: root.into(),
            usage,
            ticks: None,
        };
        health.ticks = health.ticks();
        health
    }

    fn path(&self, path: &str) -> PathBuf {
        self.root.join(path)
    }

    fn read(&mut self, field: FieldId) -> Option<Value> {
        match field {
            FieldId::Cpu => self.cpu().map(Value::Number),
            FieldId::Memory => self.memory().map(Value::Number),
            FieldId::Load => self.load(0).map(Value::Number),
            FieldId::Load5 => self.load(1).map(Value::Number),
            FieldId::Swap => self.swap().map(Value::Number),
            FieldId::Disk => self.mounted(|used| Some(used.space)).map(Value::Gauges),
            FieldId::Inodes => self.mounted(|used| used.inodes).map(Value::Gauges),
            FieldId::Temperature => self.temperature().map(Value::Gauges),
            FieldId::Battery => self.battery().map(Value::Number),
            _ => None,
        }
    }

    /// The aggregate `cpu` line of `/proc/stat`. Busy is everything but idle and I/O wait; guest
    /// time is already inside user time.
    fn ticks(&self) -> Option<Ticks> {
        let text = fs::read_to_string(self.path("proc/stat")).ok()?;
        let line = text.lines().find(|line| line.starts_with("cpu "))?;
        let counters: Vec<u64> = line
            .split_whitespace()
            .skip(1)
            .take(8)
            .map(str::parse)
            .collect::<Result<_, _>>()
            .ok()?;
        if counters.len() < 4 {
            return None;
        }
        let total: u64 = counters.iter().sum();
        let idle = counters[3] + counters.get(4).copied().unwrap_or(0);
        Some(Ticks {
            busy: total - idle,
            total,
        })
    }

    /// Busy share since the last reading. Left out when no time has passed or the counters went
    /// backwards (a CPU taken offline).
    fn cpu(&mut self) -> Option<f64> {
        let now = self.ticks()?;
        let before = self.ticks.replace(now)?;
        let total = now.total.checked_sub(before.total)?;
        let busy = now.busy.checked_sub(before.busy)?;
        (total > 0).then(|| percent(busy as f64 / total as f64))
    }

    /// Memory in use: total less what the kernel says is available without swapping. Kernels
    /// without `MemAvailable` (before 3.14) give nothing rather than a guess.
    fn memory(&self) -> Option<f64> {
        self.occupied("MemTotal", "MemAvailable")
    }

    /// Swap in use; `None` on a machine without swap.
    fn swap(&self) -> Option<f64> {
        self.occupied("SwapTotal", "SwapFree")
    }

    /// The share of `total` that is not `free`, two keys of `/proc/meminfo`.
    fn occupied(&self, total: &str, free: &str) -> Option<f64> {
        let text = fs::read_to_string(self.path("proc/meminfo")).ok()?;
        let kilobytes = |key: &str| {
            text.lines()
                .find_map(|line| line.strip_prefix(key)?.strip_prefix(':'))
                .and_then(|rest| rest.split_whitespace().next())
                .and_then(|number| number.parse::<u64>().ok())
        };
        let (total, free) = (kilobytes(total)?, kilobytes(free)?);
        (total > 0).then(|| percent(total.saturating_sub(free) as f64 / total as f64))
    }

    /// The load average at `position` in `/proc/loadavg`: over 1, 5 or 15 minutes.
    fn load(&self, position: usize) -> Option<f64> {
        read_line(&self.path("proc/loadavg"))?
            .split_whitespace()
            .nth(position)?
            .parse::<f64>()
            .ok()
            .filter(|load| load.is_finite() && *load >= 0.0)
    }

    /// `share` of the use per mount point of each local filesystem, the first mount of each source only (bind
    /// mounts and btrfs subvolumes repeat it).
    fn mounted(&self, share: fn(Used) -> Option<f64>) -> Option<BTreeMap<String, f64>> {
        let mounts = self.mounts()?;
        let mut sources = BTreeSet::new();
        let mut gauges = BTreeMap::new();
        for (source, mount) in mounts {
            if gauges.len() == VALUE_ITEMS || !sources.insert(source) {
                continue;
            }
            let path = self.root.join(mount.trim_start_matches('/'));
            if let Some(used) = (self.usage)(&path).and_then(share)
                && let Some(key) = clean(&mount)
            {
                gauges.insert(key, used);
            }
        }
        (!gauges.is_empty()).then_some(gauges)
    }

    /// Source and mount point of each local filesystem in the mount table.
    fn mounts(&self) -> Option<Vec<(String, String)>> {
        let text = fs::read_to_string(self.path("proc/mounts")).ok()?;
        Some(
            text.lines()
                .filter_map(|line| {
                    let mut parts = line.split_whitespace();
                    let source = parts.next()?;
                    let mount = parts.next()?;
                    let filesystem = parts.next()?;
                    DISK_FILESYSTEMS
                        .contains(&filesystem)
                        .then(|| (unescape(source), unescape(mount)))
                })
                .collect(),
        )
    }

    /// Every hwmon temperature input (CPU packages and cores, NVMe drives), or the thermal zones
    /// when no hwmon sensor reports one (many routers). Keyed by sensor name and label.
    fn temperature(&self) -> Option<BTreeMap<String, f64>> {
        let mut gauges = BTreeMap::new();
        for sensor in entries(&self.path("sys/class/hwmon")) {
            let Some(name) = read_line(&sensor.join("name")) else {
                continue;
            };
            let inputs: Vec<_> = entries(&sensor)
                .into_iter()
                .filter(|path| {
                    path.file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| name.starts_with("temp") && name.ends_with("_input"))
                })
                .collect();
            for input in &inputs {
                let Some(celsius) = celsius(input) else {
                    continue;
                };
                let label = input
                    .to_str()
                    .and_then(|path| path.strip_suffix("_input"))
                    .and_then(|stem| read_line(Path::new(&format!("{stem}_label"))));
                let key = match label {
                    Some(label) => format!("{name} {label}"),
                    None if inputs.len() > 1 => {
                        let file = input.file_name().and_then(|name| name.to_str());
                        let number = file
                            .and_then(|file| file.strip_prefix("temp"))
                            .and_then(|rest| rest.strip_suffix("_input"))
                            .unwrap_or_default();
                        format!("{name} {number}")
                    }
                    None => name.clone(),
                };
                insert(&mut gauges, &key, celsius);
            }
        }
        if gauges.is_empty() {
            for zone in entries(&self.path("sys/class/thermal")) {
                if let Some(kind) = read_line(&zone.join("type"))
                    && let Some(celsius) = celsius(&zone.join("temp"))
                {
                    insert(&mut gauges, &kind, celsius);
                }
            }
        }
        (!gauges.is_empty()).then_some(gauges)
    }

    /// Charge of the system batteries, averaged when there are several. Peripheral batteries
    /// (mice, headsets: scope `Device`) and empty bays do not count, so a desktop on mains
    /// reports none rather than a made-up value.
    fn battery(&self) -> Option<f64> {
        let levels: Vec<f64> = entries(&self.path("sys/class/power_supply"))
            .into_iter()
            .filter(|supply| read_line(&supply.join("type")).as_deref() == Some("Battery"))
            .filter(|supply| {
                read_line(&supply.join("scope"))
                    .is_none_or(|scope| !scope.eq_ignore_ascii_case("device"))
            })
            .filter(|supply| read_number::<u8>(&supply.join("present")) != Some(0))
            .filter_map(|supply| charge(&supply))
            .collect();
        (!levels.is_empty()).then(|| round(levels.iter().sum::<f64>() / levels.len() as f64))
    }
}

/// A battery's charge: `capacity`, else energy or charge now over full.
fn charge(supply: &Path) -> Option<f64> {
    if let Some(capacity) = read_number::<f64>(&supply.join("capacity")) {
        return Some(capacity.clamp(0.0, 100.0));
    }
    ["energy", "charge"].iter().find_map(|kind| {
        let now = read_number::<f64>(&supply.join(format!("{kind}_now")))?;
        let full = read_number::<f64>(&supply.join(format!("{kind}_full")))?;
        (full > 0.0).then(|| percent(now / full))
    })
}

/// Millidegrees in a sysfs file as degrees, if plausible.
fn celsius(path: &Path) -> Option<f64> {
    let celsius = read_number::<f64>(path)? / 1000.0;
    PLAUSIBLE_CELSIUS.contains(&celsius).then(|| round(celsius))
}

/// Inserts under `key`, or `key 2`, `key 3` when two sensors share a name.
fn insert(gauges: &mut BTreeMap<String, f64>, key: &str, value: f64) {
    if gauges.len() == VALUE_ITEMS {
        return;
    }
    let Some(key) = clean(key) else {
        return;
    };
    let mut candidate = key.clone();
    let mut number = 2;
    while gauges.contains_key(&candidate) {
        candidate = format!("{key} {number}");
        number += 1;
    }
    gauges.insert(candidate, value);
}

/// The mount table's octal escapes (`\040` for a space) decoded.
fn unescape(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let octal = bytes
            .get(index + 1..index + 4)
            .filter(|digits| {
                bytes[index] == b'\\' && digits.iter().all(|d| (b'0'..=b'7').contains(d))
            })
            .and_then(|digits| u8::from_str_radix(std::str::from_utf8(digits).ok()?, 8).ok());
        match octal {
            Some(byte) => {
                out.push(byte);
                index += 4;
            }
            None => {
                out.push(bytes[index]);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

const FIELDS: [FieldId; 9] = [
    FieldId::Cpu,
    FieldId::Memory,
    FieldId::Load,
    FieldId::Load5,
    FieldId::Swap,
    FieldId::Disk,
    FieldId::Inodes,
    FieldId::Temperature,
    FieldId::Battery,
];

impl Collector for Health {
    fn fields(&self, _platform: Platform) -> Vec<FieldId> {
        FIELDS.to_vec()
    }

    fn unavailable(&self, _platform: Platform) -> Vec<FieldId> {
        let mut missing = Vec::new();
        if self.ticks().is_none() {
            missing.push(FieldId::Cpu);
        }
        if self.memory().is_none() {
            missing.push(FieldId::Memory);
        }
        if self.load(0).is_none() {
            missing.push(FieldId::Load);
        }
        if self.load(1).is_none() {
            missing.push(FieldId::Load5);
        }
        if self.swap().is_none() {
            missing.push(FieldId::Swap);
        }
        if self.mounted(|used| Some(used.space)).is_none() {
            missing.push(FieldId::Disk);
        }
        if self.mounted(|used| used.inodes).is_none() {
            missing.push(FieldId::Inodes);
        }
        if self.temperature().is_none() {
            missing.push(FieldId::Temperature);
        }
        if self.battery().is_none() {
            missing.push(FieldId::Battery);
        }
        missing
    }

    fn collect(&mut self, wanted: &BTreeSet<FieldId>, values: &mut BTreeMap<FieldId, Value>) {
        for field in FIELDS {
            if wanted.contains(&field)
                && let Some(value) = self.read(field)
            {
                values.insert(field, value);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::fixture;

    /// Disk use by mount point, standing in for `statvfs` on fixture paths. The boot partition
    /// is vfat, which has no inodes.
    fn fake(path: &Path) -> Option<Used> {
        let name = path.to_str()?;
        let used = |space, inodes| Some(Used { space, inodes });
        if name.ends_with("/home") {
            used(71.5, Some(9.5))
        } else if name.ends_with("/overlay") {
            used(12.0, None)
        } else if name.ends_with("/media/USB Disk") {
            used(40.0, Some(1.0))
        } else if name.ends_with("/boot/efi") {
            used(33.3, None)
        } else {
            used(33.3, Some(20.0))
        }
    }

    fn collect(health: &mut Health) -> BTreeMap<FieldId, Value> {
        let mut values = BTreeMap::new();
        health.collect(&FieldId::ALL.iter().copied().collect(), &mut values);
        values
    }

    #[test]
    fn reads_a_laptop() {
        let mut health = Health::new(fixture("laptop"), fake);
        health.ticks = Some(Ticks {
            busy: 90_000,
            total: 1_000_000,
        });
        let values = collect(&mut health);
        // 10 000 busy of 40 000 ticks since the last reading.
        assert_eq!(values.get(&FieldId::Cpu), Some(&Value::Number(25.0)));
        // 16 GiB total, 6 GiB available.
        assert_eq!(values.get(&FieldId::Memory), Some(&Value::Number(62.5)));
        assert_eq!(values.get(&FieldId::Load), Some(&Value::Number(0.42)));
        assert_eq!(values.get(&FieldId::Load5), Some(&Value::Number(0.35)));
        assert_eq!(values.get(&FieldId::Swap), Some(&Value::Number(0.0)));
        // No boot partition: vfat has no inodes.
        assert_eq!(
            values.get(&FieldId::Inodes),
            Some(&Value::Gauges(BTreeMap::from([
                ("/".to_owned(), 20.0),
                ("/home".to_owned(), 9.5),
                ("/media/USB Disk".to_owned(), 1.0),
            ])))
        );
        assert_eq!(
            values.get(&FieldId::Disk),
            Some(&Value::Gauges(BTreeMap::from([
                ("/".to_owned(), 33.3),
                ("/boot/efi".to_owned(), 33.3),
                ("/home".to_owned(), 71.5),
                ("/media/USB Disk".to_owned(), 40.0),
            ])))
        );
        assert_eq!(
            values.get(&FieldId::Temperature),
            Some(&Value::Gauges(BTreeMap::from([
                ("coretemp Core 0".to_owned(), 48.0),
                ("coretemp Package id 0".to_owned(), 52.5),
                ("nvme Composite".to_owned(), 38.9),
                ("nvme Sensor 1".to_owned(), 38.9),
            ])))
        );
        // The system battery only, not the mouse.
        assert_eq!(values.get(&FieldId::Battery), Some(&Value::Number(87.0)));
        assert!(health.unavailable(Platform::Linux).is_empty());
        // The second reading saw no new ticks: no CPU value rather than 0.
        let again = collect(&mut health);
        assert!(!again.contains_key(&FieldId::Cpu));
    }

    #[test]
    fn reads_a_router() {
        let mut health = Health::new(fixture("router"), fake);
        let values = collect(&mut health);
        assert_eq!(
            values.get(&FieldId::Disk),
            Some(&Value::Gauges(BTreeMap::from([(
                "/overlay".to_owned(),
                12.0
            )])))
        );
        assert_eq!(
            values.get(&FieldId::Temperature),
            Some(&Value::Gauges(BTreeMap::from([(
                "cpu-thermal".to_owned(),
                61.2
            )])))
        );
        assert!(!values.contains_key(&FieldId::Battery));
        assert_eq!(
            health.unavailable(Platform::OpenWrt),
            vec![FieldId::Swap, FieldId::Inodes, FieldId::Battery]
        );
    }

    #[test]
    fn marks_missing_sources_unavailable() {
        let health = Health::new(fixture("server"), fake);
        assert_eq!(
            health.unavailable(Platform::Linux),
            vec![
                FieldId::Memory,
                FieldId::Swap,
                FieldId::Temperature,
                FieldId::Battery
            ]
        );
    }

    #[test]
    fn decodes_mount_escapes() {
        assert_eq!(unescape(r"/media/USB\040Disk"), "/media/USB Disk");
        assert_eq!(unescape(r"/a\\b"), r"/a\\b");
        assert_eq!(unescape(r"/odd\04"), r"/odd\04");
    }

    #[test]
    fn numbers_twin_sensors() {
        let mut gauges = BTreeMap::new();
        insert(&mut gauges, "acpitz", 40.0);
        insert(&mut gauges, "acpitz", 41.0);
        insert(&mut gauges, "acpitz", 42.0);
        assert_eq!(
            gauges.keys().cloned().collect::<Vec<_>>(),
            ["acpitz", "acpitz 2", "acpitz 3"]
        );
    }

    #[test]
    fn reads_the_real_machine() {
        let mut health = Health::new("/", usage);
        let values = collect(&mut health);
        assert!(values.contains_key(&FieldId::Memory));
        assert!(values.contains_key(&FieldId::Load));
    }
}
