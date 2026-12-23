//! The fields of a Mac ([ADR-018]), through the system calls of `headquarter-os` and three files
//! macOS keeps readable for everyone. No process starts, and nothing asks for a privacy
//! permission.
//!
//! [ADR-018]: https://github.com/host39/headquarter/blob/main/docs/adr/018-macos-agent.md

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use headquarter_os::macos::{self as os, Address, Ticks};
use headquarter_protocol::limits::VALUE_ITEMS;
use headquarter_protocol::{FieldId, Platform, Value};

use crate::modules::Collector;
use crate::system::{clean, entries, link_local, percent, round, servers, tailscale};

/// Bundle ids of host39 apps start with one of these.
const APPS: [&str; 4] = ["com.host39.", "app.taskies", "app.habits", "app.milestones"];

/// The collectors of the enabled features.
pub fn collectors() -> Vec<Box<dyn Collector>> {
    let mut fields = Vec::new();
    if cfg!(feature = "device") {
        fields.extend([
            FieldId::Hostname,
            FieldId::Os,
            FieldId::Kernel,
            FieldId::Model,
            FieldId::Uptime,
        ]);
    }
    if cfg!(feature = "health") {
        fields.extend([
            FieldId::Cpu,
            FieldId::Memory,
            FieldId::Load,
            FieldId::Disk,
            FieldId::Battery,
        ]);
    }
    if cfg!(feature = "network") {
        fields.extend([FieldId::Addresses, FieldId::Dns]);
    }
    if cfg!(feature = "apps") {
        fields.push(FieldId::Apps);
    }
    vec![Box::new(Mac::new("/", fields))]
}

struct Mac {
    root: PathBuf,
    fields: Vec<FieldId>,
    /// Processor time at the last reading; CPU use is the busy share since then.
    ticks: Option<Ticks>,
    /// Fields this Mac has no source for, checked once at start: no battery, no DNS server.
    missing: Vec<FieldId>,
}

impl Mac {
    fn new(root: impl Into<PathBuf>, fields: Vec<FieldId>) -> Self {
        let mut mac = Self {
            root: root.into(),
            fields,
            ticks: os::ticks(),
            missing: Vec::new(),
        };
        mac.missing = mac
            .fields
            .clone()
            .into_iter()
            .filter(|field| match field {
                // Its first value needs time to pass.
                FieldId::Cpu => mac.ticks.is_none(),
                field => mac.read(*field).is_none(),
            })
            .collect();
        mac
    }

    fn read(&mut self, field: FieldId) -> Option<Value> {
        match field {
            FieldId::Hostname => Some(Value::Text(crate::system::hostname())),
            // `macOS 26.2 (25C56)`: the version and its build.
            FieldId::Os => {
                let version = os::text("kern.osproductversion")?;
                let build = os::text("kern.osversion")?;
                clean(&format!("macOS {version} ({build})")).map(Value::Text)
            }
            FieldId::Kernel => clean(&os::text("kern.osrelease")?).map(Value::Text),
            FieldId::Model => clean(&os::text("hw.model")?).map(Value::Text),
            FieldId::Uptime => Some(Value::Number(os::uptime()?.as_secs() as f64)),
            FieldId::Cpu => self.cpu().map(Value::Number),
            FieldId::Memory => {
                let memory = os::memory()?;
                share(memory.used, memory.total).map(Value::Number)
            }
            FieldId::Load => Some(Value::Number(round(os::load()?))),
            FieldId::Disk => disks().map(Value::Gauges),
            FieldId::Battery => Some(Value::Number(os::battery()?.into())),
            FieldId::Addresses => {
                let sockets = self.root.join("var/run/wireguard");
                Some(Value::Records(addresses(os::addresses()?, &sockets)))
            }
            // macOS writes the servers of the main network there.
            FieldId::Dns => servers(&self.root.join("etc/resolv.conf")).map(Value::List),
            FieldId::Apps => Some(Value::Records(apps(&self.root.join("Applications")))),
            _ => None,
        }
    }

    fn cpu(&mut self) -> Option<f64> {
        let now = os::ticks()?;
        let (busy, total) = now.since(self.ticks.replace(now)?);
        share(busy, total)
    }
}

impl Collector for Mac {
    fn fields(&self, _platform: Platform) -> Vec<FieldId> {
        self.fields.clone()
    }

    fn unavailable(&self, _platform: Platform) -> Vec<FieldId> {
        self.missing.clone()
    }

    fn collect(&mut self, wanted: &BTreeSet<FieldId>, values: &mut BTreeMap<FieldId, Value>) {
        for field in self.fields.clone() {
            if wanted.contains(&field)
                && let Some(value) = self.read(field)
            {
                values.insert(field, value);
            }
        }
    }
}

fn share(part: u64, total: u64) -> Option<f64> {
    (total > 0).then(|| percent(part as f64 / total as f64))
}

/// Use of each volume, keyed by its path.
fn disks() -> Option<BTreeMap<String, f64>> {
    let gauges: BTreeMap<_, _> = os::volumes()
        .into_iter()
        .filter_map(|volume| {
            let used = volume.total.checked_sub(volume.free)?;
            Some((clean(&volume.path)?, share(used, volume.total)?))
        })
        .take(VALUE_ITEMS)
        .collect();
    (!gauges.is_empty()).then_some(gauges)
}

/// One row per address, loopback and IPv6 link-local addresses left out, sorted by interface.
fn addresses(addresses: Vec<Address>, sockets: &Path) -> Vec<BTreeMap<String, String>> {
    let mut rows: Vec<_> = addresses
        .into_iter()
        .filter(|address| !address.ip.is_loopback() && !link_local(address.ip))
        .filter_map(|address| {
            let kind = kind(&address, sockets);
            Some(BTreeMap::from([
                ("interface".to_owned(), clean(&address.interface)?),
                (
                    "address".to_owned(),
                    format!("{}/{}", address.ip, address.prefix),
                ),
                ("kind".to_owned(), kind.to_owned()),
            ]))
        })
        .collect();
    rows.sort_by(|a, b| (&a["interface"], &a["address"]).cmp(&(&b["interface"], &b["address"])));
    rows.truncate(VALUE_ITEMS);
    rows
}

/// Every VPN on macOS is a `utun` interface: Tailscale is told apart by its address ranges, and
/// `wg-quick` by the control socket it keeps. The WireGuard app leaves no trace, so it is `vpn`
/// like any other.
fn kind(address: &Address, sockets: &Path) -> &'static str {
    if !address.interface.starts_with("utun") {
        "local"
    } else if tailscale(address.ip) {
        "tailscale"
    } else if sockets.join(format!("{}.sock", address.interface)).exists() {
        "wireguard"
    } else {
        "vpn"
    }
}

/// Installed host39 apps, by the bundle id in their `Info.plist`.
fn apps(folder: &Path) -> Vec<BTreeMap<String, String>> {
    let found: BTreeMap<_, _> = entries(folder)
        .into_iter()
        .filter(|app| app.extension().is_some_and(|extension| extension == "app"))
        .filter_map(|app| {
            // The apps' build tools write it as XML; the binary form is not text and is skipped.
            let plist = fs::read_to_string(app.join("Contents/Info.plist")).ok()?;
            let id = property(&plist, "CFBundleIdentifier")?;
            APPS.iter().any(|ours| id.starts_with(ours)).then_some(())?;
            Some((
                clean(app.file_stem()?.to_str()?)?,
                clean(property(&plist, "CFBundleShortVersionString")?)?,
            ))
        })
        .collect();
    found
        .into_iter()
        .take(VALUE_ITEMS)
        .map(|(name, version)| {
            BTreeMap::from([("name".to_owned(), name), ("version".to_owned(), version)])
        })
        .collect()
}

/// A text value of an XML property list.
fn property<'a>(plist: &'a str, key: &str) -> Option<&'a str> {
    let (_, after) = plist.split_once(&format!("<key>{key}</key>"))?;
    let (value, _) = after
        .trim_start()
        .strip_prefix("<string>")?
        .split_once("</string>")?;
    Some(value)
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    fn folder() -> PathBuf {
        let folder = std::env::temp_dir().join(format!("hq-mac-{}", Uuid::now_v7()));
        fs::create_dir_all(&folder).expect("folder");
        folder
    }

    #[test]
    fn tells_vpn_interfaces_apart() {
        let sockets = folder();
        fs::write(sockets.join("utun5.sock"), "").expect("socket");
        let address = |interface: &str, ip: &str| Address {
            interface: interface.to_owned(),
            ip: ip.parse().expect("address"),
            prefix: 24,
        };
        let rows = addresses(
            vec![
                address("lo0", "127.0.0.1"),
                address("utun6", "198.51.100.9"),
                address("en0", "192.0.2.7"),
                address("en0", "fe80::1"),
                address("utun4", "100.100.1.2"),
                address("utun5", "198.51.100.2"),
            ],
            &sockets,
        );
        let kinds: Vec<_> = rows
            .iter()
            .map(|row| (row["interface"].as_str(), row["kind"].as_str()))
            .collect();
        assert_eq!(
            kinds,
            [
                ("en0", "local"),
                ("utun4", "tailscale"),
                ("utun5", "wireguard"),
                ("utun6", "vpn"),
            ]
        );
        fs::remove_dir_all(&sockets).expect("cleanup");
    }

    #[test]
    fn lists_host39_apps_only() {
        let applications = folder();
        for (name, id) in [("Copilot", "com.host39.copilot"), ("Other", "com.example")] {
            let contents = applications.join(format!("{name}.app/Contents"));
            fs::create_dir_all(&contents).expect("bundle");
            let plist = format!(
                "<dict>\n  <key>CFBundleIdentifier</key>\n  <string>{id}</string>\n  \
                 <key>CFBundleShortVersionString</key>\n  <string>0.1.0</string>\n</dict>"
            );
            fs::write(contents.join("Info.plist"), plist).expect("plist");
        }
        let row = BTreeMap::from([
            ("name".to_owned(), "Copilot".to_owned()),
            ("version".to_owned(), "0.1.0".to_owned()),
        ]);
        assert_eq!(apps(&applications), [row]);
        fs::remove_dir_all(&applications).expect("cleanup");
    }

    #[test]
    fn reads_this_mac() {
        let mut collectors = collectors();
        let mac = &mut collectors[0];
        let fields = mac.fields(Platform::MacOs);
        let missing = mac.unavailable(Platform::MacOs);
        std::thread::sleep(std::time::Duration::from_millis(200));
        let mut values = BTreeMap::new();
        mac.collect(&fields.iter().copied().collect(), &mut values);
        for field in fields {
            let value = values.get(&field);
            assert_eq!(value.is_none(), missing.contains(&field), "{field:?}");
            assert!(
                value.is_none_or(|value| value.check(field).is_ok()),
                "{value:?}"
            );
        }
        // Virtual Macs have no battery; everything else has a source.
        assert!(
            missing.iter().all(|field| *field == FieldId::Battery),
            "{missing:?}"
        );
    }
}
