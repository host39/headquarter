//! The fields of a Windows computer ([ADR-017]), through the Win32 calls of `headquarter-os` and
//! the registry: no WMI, no PowerShell, no process.
//!
//! [ADR-017]: https://github.com/host39/headquarter/blob/main/docs/adr/017-windows-agent.md

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use headquarter_os::windows::{self as os, Adapter, Times};
use headquarter_protocol::limits::VALUE_ITEMS;
use headquarter_protocol::{FieldId, Platform, Value};

use crate::modules::{Collector, HOMEPAGE, real_name};
use crate::system::{clean, link_local, percent, tailscale};

const VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
const BIOS: &str = r"HARDWARE\DESCRIPTION\System\BIOS";
/// Where installers list programs: the 64-bit and the 32-bit ones.
const UNINSTALL: [&str; 2] = [
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
];
/// The first build of Windows 11, whose registry still says Windows 10.
const ELEVEN: u32 = 22_000;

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
    vec![Box::new(Windows::new(fields))]
}

struct Windows {
    fields: Vec<FieldId>,
    /// Processor time at the last reading; CPU use is the busy share since then.
    times: Option<Times>,
    /// Fields this computer has no source for, checked once at start: no battery, no model.
    missing: Vec<FieldId>,
}

impl Windows {
    fn new(fields: Vec<FieldId>) -> Self {
        let mut windows = Self {
            fields,
            times: os::times(),
            missing: Vec::new(),
        };
        windows.missing = windows
            .fields
            .clone()
            .into_iter()
            .filter(|field| match field {
                // Its first value needs time to pass.
                FieldId::Cpu => windows.times.is_none(),
                field => windows.read(*field).is_none(),
            })
            .collect();
        windows
    }

    fn read(&mut self, field: FieldId) -> Option<Value> {
        match field {
            FieldId::Hostname => clean(&os::hostname()?).map(Value::Text),
            FieldId::Os => system().map(Value::Text),
            FieldId::Kernel => kernel().map(Value::Text),
            FieldId::Model => model().map(Value::Text),
            FieldId::Uptime => Some(Value::Number(os::uptime().as_secs() as f64)),
            FieldId::Cpu => self.cpu().map(Value::Number),
            FieldId::Memory => {
                let memory = os::memory()?;
                share(memory.total.checked_sub(memory.available)?, memory.total).map(Value::Number)
            }
            FieldId::Disk => disks().map(Value::Gauges),
            FieldId::Battery => os::battery().map(|charge| Value::Number(charge.into())),
            FieldId::Addresses => Some(Value::Records(addresses(&os::adapters()?))),
            FieldId::Dns => servers(os::adapters()?).map(Value::List),
            FieldId::Apps => Some(Value::Records(apps())),
            _ => None,
        }
    }

    fn cpu(&mut self) -> Option<f64> {
        let now = os::times()?;
        let before = self.times.replace(now)?;
        let total = now.total.checked_sub(before.total)?;
        let idle = now.idle.checked_sub(before.idle)?;
        share(total.checked_sub(idle)?, total)
    }
}

impl Collector for Windows {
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

/// `Windows 11 Pro 24H2`.
fn system() -> Option<String> {
    let product = os::text(VERSION, "ProductName")?;
    let build = os::text(VERSION, "CurrentBuildNumber").and_then(|build| build.parse().ok());
    let name = product_name(&product, build.unwrap_or(0));
    match os::text(VERSION, "DisplayVersion") {
        Some(version) => clean(&format!("{name} {version}")),
        None => clean(&name),
    }
}

fn product_name(product: &str, build: u32) -> String {
    match product.strip_prefix("Windows 10") {
        Some(edition) if build >= ELEVEN => format!("Windows 11{edition}"),
        _ => product.to_owned(),
    }
}

/// `10.0.26100.4652`: the version, the build and its update, as `winver` shows them.
fn kernel() -> Option<String> {
    let major = os::number(VERSION, "CurrentMajorVersionNumber")?;
    let minor = os::number(VERSION, "CurrentMinorVersionNumber")?;
    let build = os::text(VERSION, "CurrentBuildNumber")?;
    let update = os::number(VERSION, "UBR").unwrap_or(0);
    clean(&format!("{major}.{minor}.{build}.{update}"))
}

fn model() -> Option<String> {
    let value = |name| os::text(BIOS, name).as_deref().and_then(real_name);
    let product = value("SystemProductName")?;
    match value("SystemManufacturer") {
        Some(maker) if !product.starts_with(&maker) => clean(&format!("{maker} {product}")),
        _ => Some(product),
    }
}

/// Use of each fixed drive, keyed `C:`.
fn disks() -> Option<BTreeMap<String, f64>> {
    let gauges: BTreeMap<_, _> = os::drives()
        .into_iter()
        .filter_map(|drive| {
            let used = drive.total.checked_sub(drive.free)?;
            Some((drive.name, share(used, drive.total)?))
        })
        .collect();
    (!gauges.is_empty()).then_some(gauges)
}

/// One row per address, loopback and IPv6 link-local addresses left out, sorted by adapter.
fn addresses(adapters: &[Adapter]) -> Vec<BTreeMap<String, String>> {
    let mut rows: Vec<_> = adapters
        .iter()
        .flat_map(|adapter| {
            let shown = |(ip, _): &&(IpAddr, u8)| !ip.is_loopback() && !link_local(*ip);
            let rows = adapter.addresses.iter().filter(shown);
            rows.filter_map(move |(ip, prefix)| {
                Some(BTreeMap::from([
                    ("interface".to_owned(), clean(&adapter.name)?),
                    ("address".to_owned(), format!("{ip}/{prefix}")),
                    ("kind".to_owned(), kind(adapter, *ip).to_owned()),
                ]))
            })
        })
        .collect();
    rows.sort_by(|a, b| (&a["interface"], &a["address"]).cmp(&(&b["interface"], &b["address"])));
    rows.truncate(VALUE_ITEMS);
    rows
}

/// Both VPNs name their driver; Tailscale is also known by its address ranges.
fn kind(adapter: &Adapter, ip: IpAddr) -> &'static str {
    if adapter.description.contains("WireGuard") {
        "wireguard"
    } else if adapter.description.contains("Tailscale")
        || (adapter.name.starts_with("Tailscale") && tailscale(ip))
    {
        "tailscale"
    } else {
        "local"
    }
}

/// The DNS servers of every connected adapter, the preferred adapter's first, without repeats.
fn servers(mut adapters: Vec<Adapter>) -> Option<Vec<String>> {
    adapters.sort_by_key(|adapter| adapter.metric);
    let mut servers = Vec::new();
    for ip in adapters.into_iter().flat_map(|adapter| adapter.dns) {
        let server = ip.to_string();
        if !placeholder(ip) && !servers.contains(&server) && servers.len() < VALUE_ITEMS {
            servers.push(server);
        }
    }
    (!servers.is_empty()).then_some(servers)
}

/// `fec0:0:0:ffff::1` to `::3`, which Windows lists on an adapter without IPv6 DNS servers.
fn placeholder(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(ip) if ip.segments()[..4] == [0xfec0, 0, 0, 0xffff])
}

/// Installed programs whose installer names a `github.com/host39/` page. Programs installed for
/// one user only are in that user's part of the registry, which the service cannot read.
fn apps() -> Vec<BTreeMap<String, String>> {
    let mut found = BTreeMap::new();
    for root in UNINSTALL {
        for program in os::keys(root) {
            let key = format!(r"{root}\{program}");
            let ours = ["URLInfoAbout", "HelpLink", "URLUpdateInfo"]
                .iter()
                .any(|value| os::text(&key, value).is_some_and(|url| url.contains(HOMEPAGE)));
            if ours
                && let Some(name) = os::text(&key, "DisplayName").as_deref().and_then(clean)
                && let Some(version) = os::text(&key, "DisplayVersion").as_deref().and_then(clean)
            {
                found.insert(name, version);
            }
        }
    }
    found
        .into_iter()
        .take(VALUE_ITEMS)
        .map(|(name, version)| {
            BTreeMap::from([("name".to_owned(), name), ("version".to_owned(), version)])
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adapter(name: &str, description: &str, metric: u32, ip: &str, dns: &[&str]) -> Adapter {
        Adapter {
            name: name.to_owned(),
            description: description.to_owned(),
            metric,
            addresses: vec![
                (ip.parse().expect("address"), 24),
                ("fe80::1".parse().expect("address"), 64),
            ],
            dns: dns.iter().map(|ip| ip.parse().expect("server")).collect(),
        }
    }

    #[test]
    fn names_adapters_and_orders_dns_servers() {
        let adapters = vec![
            adapter(
                "Wi-Fi",
                "Intel(R) Wi-Fi 6E",
                35,
                "192.0.2.7",
                &["192.0.2.1"],
            ),
            adapter(
                "Tailscale",
                "Tailscale Tunnel",
                5,
                "100.100.1.2",
                &["100.100.100.100"],
            ),
            adapter(
                "home",
                "WireGuard Tunnel",
                6,
                "198.51.100.2",
                &["fec0:0:0:ffff::1", "192.0.2.1"],
            ),
        ];
        let rows = addresses(&adapters);
        let kinds: Vec<_> = rows
            .iter()
            .map(|row| {
                (
                    row["interface"].as_str(),
                    row["address"].as_str(),
                    row["kind"].as_str(),
                )
            })
            .collect();
        assert_eq!(
            kinds,
            [
                ("Tailscale", "100.100.1.2/24", "tailscale"),
                ("Wi-Fi", "192.0.2.7/24", "local"),
                ("home", "198.51.100.2/24", "wireguard"),
            ]
        );
        assert_eq!(
            servers(adapters),
            Some(vec!["100.100.100.100".to_owned(), "192.0.2.1".to_owned()])
        );
    }

    #[test]
    fn windows_11_is_named_as_such() {
        assert_eq!(product_name("Windows 10 Pro", 26_100), "Windows 11 Pro");
        assert_eq!(product_name("Windows 10 Pro", 19_045), "Windows 10 Pro");
        assert_eq!(
            product_name("Windows Server 2025 Datacenter", 26_100),
            "Windows Server 2025 Datacenter"
        );
    }

    #[test]
    fn reads_the_real_computer() {
        let mut collector = collectors().remove(0);
        let wanted = FieldId::ALL.iter().copied().collect();
        let mut values = BTreeMap::new();
        collector.collect(&wanted, &mut values);
        for field in [
            FieldId::Hostname,
            FieldId::Os,
            FieldId::Kernel,
            FieldId::Uptime,
            FieldId::Memory,
            FieldId::Disk,
            FieldId::Addresses,
            FieldId::Apps,
        ] {
            assert!(values.contains_key(&field), "{field} is missing");
        }
        for (field, value) in &values {
            assert!(value.check(*field).is_ok(), "{field}: {value:?}");
        }
    }
}
