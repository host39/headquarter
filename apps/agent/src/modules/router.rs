//! OpenWrt's router state: DHCP leases, static host names, the routing table, WireGuard peers
//! and firewall zones. Everything is read from files (UCI config under `/etc/config`, the lease
//! files of dnsmasq and odhcpd, `/proc/net`) and from the kernel over netlink; no process is
//! started and no ubus call is made.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use headquarter_protocol::limits::VALUE_ITEMS;
use headquarter_protocol::{FieldId, Platform, Value};

use crate::modules::Collector;
use crate::private;
use crate::system::{clean, entries};
use crate::uci::{self, Section};
use crate::wireguard::Peer;

/// The WireGuard peers of the named interfaces, normally [`crate::wireguard::peers`].
pub type Peers = fn(&[String]) -> Option<Vec<Peer>>;

type Row = BTreeMap<String, String>;

const FIELDS: [FieldId; 5] = [
    FieldId::Hosts,
    FieldId::Routes,
    FieldId::Leases,
    FieldId::Peers,
    FieldId::Firewall,
];

/// dnsmasq's lease file unless its section sets `leasefile`.
const DNSMASQ_LEASES: &str = "/tmp/dhcp.leases";
/// odhcpd's lease file (OpenWrt 25.12) unless its section sets `leasefile`.
const ODHCPD_LEASES: &str = "/tmp/odhcpd.leases";
/// Largest lease file read; a few thousand leases fit.
const LEASE_BYTES: usize = 512 * 1024;

pub struct Router {
    root: PathBuf,
    peers: Peers,
}

impl Router {
    /// Reads under `root`, normally `/`, with `peers` for the WireGuard peers.
    pub fn new(root: impl Into<PathBuf>, peers: Peers) -> Self {
        Self {
            root: root.into(),
            peers,
        }
    }

    fn path(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }

    fn config(&self, package: &str) -> Option<Vec<Section>> {
        uci::load(&self.path(&format!("etc/config/{package}")))
    }

    /// Static names: `host` and `domain` sections of the DHCP config with a name and an address.
    fn hosts(&self) -> Option<Vec<Row>> {
        let sections = self.config("dhcp")?;
        let rows = sections
            .iter()
            .filter(|section| matches!(section.kind.as_str(), "host" | "domain"))
            .flat_map(|section| {
                let name = section.option("name").and_then(clean);
                let addresses: Vec<&str> = section
                    .option("ip")
                    .into_iter()
                    .chain(section.list("ip").iter().map(String::as_str))
                    .collect();
                addresses.into_iter().filter_map(move |address| {
                    let address = address.parse::<IpAddr>().ok()?;
                    Some(row([
                        ("name", name.clone()?),
                        ("address", address.to_string()),
                    ]))
                })
            })
            .collect();
        Some(sorted(rows, &["address", "name"]))
    }

    /// The main routing table from `/proc/net/route` and `/proc/net/ipv6_route`.
    fn routes(&self) -> Option<Vec<Row>> {
        let v4 = fs::read_to_string(self.path("proc/net/route")).ok();
        let v6 = fs::read_to_string(self.path("proc/net/ipv6_route")).ok();
        if v4.is_none() && v6.is_none() {
            return None;
        }
        let mut rows: Vec<Row> = v4.as_deref().map(routes_v4).unwrap_or_default();
        rows.extend(v6.as_deref().map(routes_v6).unwrap_or_default());
        Some(sorted(rows, &["target", "interface", "gateway"]))
    }

    /// DHCP leases of dnsmasq and odhcpd, one row per address.
    fn leases(&self) -> Option<Vec<Row>> {
        let sections = self.config("dhcp")?;
        let mut rows = Vec::new();
        for section in &sections {
            match section.kind.as_str() {
                "dnsmasq" => {
                    let file = section.option("leasefile").unwrap_or(DNSMASQ_LEASES);
                    if let Some(text) = lease_file(&self.path(file)) {
                        rows.extend(text.lines().filter_map(dnsmasq_lease));
                    }
                }
                "odhcpd" => {
                    let mut files =
                        vec![self.path(section.option("leasefile").unwrap_or(ODHCPD_LEASES))];
                    if let Some(directory) = section.option("leasedir") {
                        files.extend(entries(&self.path(directory)).into_iter().filter(|file| {
                            file.file_name()
                                .and_then(|name| name.to_str())
                                .is_some_and(|name| name.starts_with("odhcpd.leases"))
                        }));
                    }
                    for file in files {
                        if let Some(text) = lease_file(&file) {
                            rows.extend(text.lines().flat_map(odhcpd_lease));
                        }
                    }
                }
                _ => {}
            }
        }
        let mut seen = BTreeSet::new();
        rows.retain(|row| seen.insert(row["address"].clone()));
        Some(sorted(rows, &["address"]))
    }

    /// WireGuard interfaces by their `DEVTYPE` in `/sys/class/net`.
    fn wireguard(&self) -> Vec<String> {
        entries(&self.path("sys/class/net"))
            .into_iter()
            .filter(|link| {
                fs::read_to_string(link.join("uevent"))
                    .is_ok_and(|uevent| uevent.lines().any(|line| line == "DEVTYPE=wireguard"))
            })
            .filter_map(|link| Some(link.file_name()?.to_str()?.to_owned()))
            .collect()
    }

    fn peers(&self) -> Option<Vec<Row>> {
        let peers = (self.peers)(&self.wireguard())?;
        let rows = peers
            .into_iter()
            .filter_map(|peer| {
                let mut row = row([("interface", clean(&peer.interface)?), ("key", peer.key)]);
                if let Some(endpoint) = peer.endpoint {
                    row.insert("endpoint".to_owned(), endpoint.to_string());
                }
                if let Some(handshake) = peer.handshake {
                    row.insert("handshake".to_owned(), handshake.to_string());
                }
                Some(row)
            })
            .collect();
        Some(sorted(rows, &["interface", "key"]))
    }

    /// The default policies of each firewall zone.
    fn firewall(&self) -> Option<Vec<Row>> {
        let rows = self
            .config("firewall")?
            .iter()
            .filter(|section| section.kind == "zone")
            .filter_map(|section| {
                let mut row = row([("zone", section.option("name").and_then(clean)?)]);
                for chain in ["input", "output", "forward"] {
                    if let Some(policy) = section.option(chain).and_then(clean) {
                        row.insert(chain.to_owned(), policy);
                    }
                }
                Some(row)
            })
            .collect();
        Some(sorted(rows, &["zone"]))
    }
}

/// The text of a lease file. The default ones are in `/tmp`, where any local user can put a FIFO,
/// a link or a huge file at a name the daemon has not taken.
fn lease_file(path: &Path) -> Option<String> {
    String::from_utf8(private::bounded(path, LEASE_BYTES).ok()?).ok()
}

fn row<const N: usize>(cells: [(&str, String); N]) -> Row {
    cells
        .into_iter()
        .map(|(column, cell)| (column.to_owned(), cell))
        .collect()
}

/// Sorts by `keys`, drops repeats and keeps the first [`VALUE_ITEMS`] rows.
fn sorted(mut rows: Vec<Row>, keys: &[&str]) -> Vec<Row> {
    let key = |row: &Row| -> Vec<String> {
        keys.iter()
            .map(|key| row.get(*key).cloned().unwrap_or_default())
            .collect()
    };
    rows.sort_by_cached_key(key);
    rows.dedup();
    rows.truncate(VALUE_ITEMS);
    rows
}

const RTF_UP: u32 = 0x1;
const RTF_REJECT: u32 = 0x200;
/// IPv6 routes to the machine's own addresses and cached clones are not routes anyone set.
const RTF_LOCAL: u32 = 0x8000_0000;
const RTF_CACHE: u32 = 0x0100_0000;

/// `Iface Destination Gateway Flags RefCnt Use Metric Mask ...`; addresses are the raw 32 bit
/// values in hex, so their bytes in memory order are the address on any endianness.
pub(crate) fn routes_v4(text: &str) -> Vec<Row> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            let [interface, destination, gateway, flags, _, _, _, mask, ..] = words.as_slice()
            else {
                return None;
            };
            let flags = u32::from_str_radix(flags, 16).ok()?;
            if flags & RTF_UP == 0 || flags & RTF_REJECT != 0 {
                return None;
            }
            let ip = |hex: &str| {
                u32::from_str_radix(hex, 16)
                    .ok()
                    .map(|value| Ipv4Addr::from(value.to_ne_bytes()))
            };
            let prefix = u32::from_str_radix(mask, 16).ok()?.count_ones();
            let mut row = row([
                ("target", format!("{}/{prefix}", ip(destination)?)),
                ("interface", clean(interface)?),
            ]);
            if let Some(gateway) = ip(gateway).filter(|gateway| !gateway.is_unspecified()) {
                row.insert("gateway".to_owned(), gateway.to_string());
            }
            Some(row)
        })
        .collect()
}

/// `destination prefix source prefix next-hop metric refcount use flags interface`, addresses
/// as 32 hex digits in network order. Loopback, link-local and multicast routes are left out.
pub(crate) fn routes_v6(text: &str) -> Vec<Row> {
    text.lines()
        .filter_map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            let [
                destination,
                prefix,
                _,
                _,
                gateway,
                _,
                _,
                _,
                flags,
                interface,
            ] = words.as_slice()
            else {
                return None;
            };
            let flags = u32::from_str_radix(flags, 16).ok()?;
            if flags & RTF_UP == 0 || flags & (RTF_REJECT | RTF_LOCAL | RTF_CACHE) != 0 {
                return None;
            }
            let ip = |hex: &str| u128::from_str_radix(hex, 16).ok().map(Ipv6Addr::from);
            let target = ip(destination)?;
            if *interface == "lo" || target.is_multicast() || target.is_unicast_link_local() {
                return None;
            }
            let prefix = u8::from_str_radix(prefix, 16).ok()?;
            let mut row = row([
                ("target", format!("{target}/{prefix}")),
                ("interface", clean(interface)?),
            ]);
            if let Some(gateway) = ip(gateway).filter(|gateway| !gateway.is_unspecified()) {
                row.insert("gateway".to_owned(), gateway.to_string());
            }
            Some(row)
        })
        .collect()
}

/// `expiry mac address hostname client-id`; IPv6 lines carry the IAID where the MAC is and
/// `duid` lines name the server.
fn dnsmasq_lease(line: &str) -> Option<Row> {
    let words: Vec<&str> = line.split_whitespace().collect();
    let [_, mac, address, hostname, ..] = words.as_slice() else {
        return None;
    };
    let address: IpAddr = address.parse().ok()?;
    let mut row = row([("address", address.to_string())]);
    if address.is_ipv4()
        && let Some(mac) = mac_address(mac)
    {
        row.insert("mac".to_owned(), mac);
    }
    if let Some(hostname) = hostname_cell(hostname, "*") {
        row.insert("hostname".to_owned(), hostname);
    }
    Some(row)
}

/// `# iface hwaddr ipv4 hostname valid hexaddr 32 address/32` for DHCPv4 and
/// `# iface duid iaid hostname valid id length address/length...` for DHCPv6.
fn odhcpd_lease(line: &str) -> Vec<Row> {
    let words: Vec<&str> = line.split_whitespace().collect();
    let ["#", _, client, kind, hostname, _, _, _, addresses @ ..] = words.as_slice() else {
        return Vec::new();
    };
    let mac = (*kind == "ipv4").then(|| mac_address(client)).flatten();
    let hostname = hostname_cell(hostname, "-");
    addresses
        .iter()
        .filter_map(|address| {
            let address: IpAddr = address.split('/').next()?.parse().ok()?;
            let mut row = row([("address", address.to_string())]);
            if let Some(mac) = &mac {
                row.insert("mac".to_owned(), mac.clone());
            }
            if let Some(hostname) = &hostname {
                row.insert("hostname".to_owned(), hostname.clone());
            }
            Some(row)
        })
        .collect()
}

fn hostname_cell(hostname: &str, none: &str) -> Option<String> {
    (hostname != none).then(|| clean(hostname)).flatten()
}

/// A MAC address as six two-digit lowercase hex groups; `ether_ntoa` drops leading zeros.
fn mac_address(text: &str) -> Option<String> {
    let groups: Vec<u8> = text
        .split(':')
        .map(|group| u8::from_str_radix(group, 16).ok())
        .collect::<Option<_>>()?;
    if groups.len() != 6
        || text
            .split(':')
            .any(|group| group.is_empty() || group.len() > 2)
    {
        return None;
    }
    Some(
        groups
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join(":"),
    )
}

impl Collector for Router {
    fn fields(&self, platform: Platform) -> Vec<FieldId> {
        match platform {
            Platform::OpenWrt => FIELDS.to_vec(),
            _ => Vec::new(),
        }
    }

    fn unavailable(&self, platform: Platform) -> Vec<FieldId> {
        if platform != Platform::OpenWrt {
            return Vec::new();
        }
        let dhcp = self.config("dhcp").is_some();
        let routes = self.routes().is_some();
        let peers = (self.peers)(&[]).is_some();
        let firewall = self.config("firewall").is_some();
        FIELDS
            .into_iter()
            .filter(|field| match field {
                FieldId::Hosts | FieldId::Leases => !dhcp,
                FieldId::Routes => !routes,
                FieldId::Peers => !peers,
                _ => !firewall,
            })
            .collect()
    }

    fn collect(&mut self, wanted: &BTreeSet<FieldId>, values: &mut BTreeMap<FieldId, Value>) {
        for field in FIELDS {
            if !wanted.contains(&field) {
                continue;
            }
            let rows = match field {
                FieldId::Hosts => self.hosts(),
                FieldId::Routes => self.routes(),
                FieldId::Leases => self.leases(),
                FieldId::Peers => self.peers(),
                FieldId::Firewall => self.firewall(),
                _ => None,
            };
            if let Some(rows) = rows {
                values.insert(field, Value::Records(rows));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::fixture;

    fn peers(interfaces: &[String]) -> Option<Vec<Peer>> {
        Some(
            interfaces
                .iter()
                .map(|interface| Peer {
                    interface: interface.clone(),
                    key: "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=".to_owned(),
                    endpoint: Some("198.51.100.4:51820".parse().expect("address")),
                    handshake: Some(1_766_100_000),
                })
                .collect(),
        )
    }

    fn collect(router: &mut Router) -> BTreeMap<FieldId, Value> {
        let mut values = BTreeMap::new();
        router.collect(&FieldId::ALL.iter().copied().collect(), &mut values);
        values
    }

    fn records(values: &BTreeMap<FieldId, Value>, field: FieldId) -> Vec<Vec<(&str, &str)>> {
        let Some(Value::Records(rows)) = values.get(&field) else {
            panic!("{field} missing");
        };
        rows.iter()
            .map(|row| {
                row.iter()
                    .map(|(column, cell)| (column.as_str(), cell.as_str()))
                    .collect()
            })
            .collect()
    }

    #[test]
    fn reads_a_router() {
        let mut router = Router::new(fixture("router"), peers);
        assert!(router.unavailable(Platform::OpenWrt).is_empty());
        let values = collect(&mut router);
        for (field, value) in &values {
            assert!(value.check(*field).is_ok(), "{field}");
        }
        assert_eq!(
            records(&values, FieldId::Hosts),
            vec![
                vec![("address", "192.168.8.20"), ("name", "printer")],
                vec![("address", "192.168.8.30"), ("name", "nas.lan")],
                vec![("address", "fd00:8::30"), ("name", "nas.lan")],
            ]
        );
        assert_eq!(
            records(&values, FieldId::Leases),
            vec![
                vec![
                    ("address", "192.168.8.101"),
                    ("hostname", "phone"),
                    ("mac", "02:1a:2b:3c:4d:5e")
                ],
                vec![("address", "192.168.8.102"), ("mac", "02:00:00:00:00:07")],
                vec![
                    ("address", "192.168.8.150"),
                    ("hostname", "tv"),
                    ("mac", "0a:0b:0c:0d:0e:0f")
                ],
                vec![("address", "fd00:8::1a2"), ("hostname", "laptop")],
            ]
        );
        assert_eq!(
            records(&values, FieldId::Routes),
            vec![
                vec![
                    ("gateway", "203.0.113.1"),
                    ("interface", "wan"),
                    ("target", "0.0.0.0/0")
                ],
                vec![("interface", "wg0"), ("target", "10.39.0.0/24")],
                vec![("interface", "br-lan"), ("target", "192.168.8.0/24")],
                vec![("interface", "wan"), ("target", "203.0.113.0/24")],
                vec![
                    ("gateway", "fe80::1"),
                    ("interface", "wan"),
                    ("target", "::/0")
                ],
                vec![("interface", "br-lan"), ("target", "fd00:8::/64")],
            ]
        );
        assert_eq!(
            records(&values, FieldId::Peers),
            vec![vec![
                ("endpoint", "198.51.100.4:51820"),
                ("handshake", "1766100000"),
                ("interface", "wg0"),
                ("key", "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="),
            ]]
        );
        assert_eq!(
            records(&values, FieldId::Firewall),
            vec![
                vec![
                    ("forward", "ACCEPT"),
                    ("input", "ACCEPT"),
                    ("output", "ACCEPT"),
                    ("zone", "lan")
                ],
                vec![
                    ("forward", "REJECT"),
                    ("input", "REJECT"),
                    ("output", "ACCEPT"),
                    ("zone", "wan")
                ],
            ]
        );
    }

    #[test]
    fn plain_linux_has_no_router_fields() {
        let router = Router::new(fixture("laptop"), peers);
        assert!(router.fields(Platform::Linux).is_empty());
        assert!(router.unavailable(Platform::Linux).is_empty());
    }

    #[test]
    fn missing_sources_are_unavailable() {
        let mut router = Router::new(fixture("server"), |_| None);
        assert_eq!(router.unavailable(Platform::OpenWrt), FIELDS.to_vec());
        assert!(collect(&mut router).is_empty());
    }

    #[test]
    fn parses_lease_lines() {
        assert_eq!(dnsmasq_lease("duid 00:01:00:01:2c:aa"), None);
        assert_eq!(
            mac_address("a:b:c:d:e:f"),
            Some("0a:0b:0c:0d:0e:0f".to_owned())
        );
        assert_eq!(mac_address("a:b:c:d:e"), None);
        assert_eq!(mac_address("a:b:c:d:e:fff"), None);
        assert!(odhcpd_lease("not a lease").is_empty());
    }

    #[test]
    fn a_lease_file_that_is_no_small_regular_file_is_not_read() {
        let directory =
            std::env::temp_dir().join(format!("headquarter-leases-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).expect("directory");
        let fifo = directory.join("fifo");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        assert!(made.is_ok_and(|status| status.success()));
        let large = directory.join("large");
        fs::write(&large, vec![b'x'; LEASE_BYTES + 1]).expect("write");
        let file = directory.join("file");
        fs::write(&file, "text").expect("write");
        let link = directory.join("link");
        std::os::unix::fs::symlink(&file, &link).expect("link");
        for refused in [fifo, large, link] {
            assert_eq!(lease_file(&refused), None);
        }
        assert_eq!(lease_file(&file).as_deref(), Some("text"));
        let _ = fs::remove_dir_all(&directory);
    }
}
