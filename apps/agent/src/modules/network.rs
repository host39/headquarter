//! Network identity: every interface address with its kind (local, WireGuard, Tailscale), and the
//! DNS servers the machine resolves with.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use headquarter_protocol::limits::VALUE_ITEMS;
use headquarter_protocol::{FieldId, Platform, Value};

use crate::modules::Collector;
use crate::netlink::Address;
use crate::system::{clean, entries, read_number};

/// The interface addresses, normally [`crate::netlink::addresses`].
pub type Addresses = fn() -> Option<Vec<Address>>;

/// Where resolv.conf files with upstream servers live when `/etc/resolv.conf` points at a local
/// resolver: systemd-resolved's list, then OpenWrt's dnsmasq upstreams.
const UPSTREAM: &[&str] = &[
    "run/systemd/resolve/resolv.conf",
    "tmp/resolv.conf.d/resolv.conf.auto",
];

pub struct Network {
    root: PathBuf,
    addresses: Addresses,
}

impl Network {
    /// Reads under `root`, normally `/`, with `addresses` for the interface addresses.
    pub fn new(root: impl Into<PathBuf>, addresses: Addresses) -> Self {
        Self {
            root: root.into(),
            addresses,
        }
    }

    /// Interface names by index, from `/sys/class/net`.
    fn names(&self) -> BTreeMap<u32, String> {
        entries(&self.root.join("sys/class/net"))
            .into_iter()
            .filter_map(|link| {
                let index = read_number::<u32>(&link.join("ifindex"))?;
                let name = link.file_name()?.to_str()?.to_owned();
                Some((index, name))
            })
            .collect()
    }

    /// One row per address, loopback and IPv6 link-local addresses left out, sorted by
    /// interface and address.
    fn rows(&self) -> Option<Vec<BTreeMap<String, String>>> {
        let addresses = (self.addresses)()?;
        let names = self.names();
        let mut rows: Vec<_> = addresses
            .into_iter()
            .filter(|address| !address.ip.is_loopback() && !link_local(address.ip))
            .filter_map(|address| {
                let name = names.get(&address.index)?;
                let kind = kind(
                    &self.root.join("sys/class/net").join(name),
                    name,
                    address.ip,
                );
                Some(BTreeMap::from([
                    ("interface".to_owned(), clean(name)?),
                    (
                        "address".to_owned(),
                        format!("{}/{}", address.ip, address.prefix),
                    ),
                    ("kind".to_owned(), kind.to_owned()),
                ]))
            })
            .collect();
        rows.sort_by(|a, b| {
            (&a["interface"], &a["address"]).cmp(&(&b["interface"], &b["address"]))
        });
        rows.truncate(VALUE_ITEMS);
        Some(rows)
    }

    /// The servers of `/etc/resolv.conf`; when they are all local (systemd-resolved's stub,
    /// OpenWrt's dnsmasq), the upstream servers behind them where those can be found.
    fn dns(&self) -> Option<Vec<String>> {
        let listed = servers(&self.root.join("etc/resolv.conf"));
        let local = listed
            .as_ref()
            .is_some_and(|servers| servers.iter().all(|server| loopback(server)));
        if listed.is_none() || local {
            let upstream = UPSTREAM
                .iter()
                .filter_map(|path| servers(&self.root.join(path)))
                .find(|servers| servers.iter().any(|server| !loopback(server)));
            if upstream.is_some() {
                return upstream;
            }
        }
        listed
    }
}

/// `wireguard` for a WireGuard link, `tailscale` for Tailscale's interface, `local` otherwise.
/// Tailscale runs a TUN device, so it is told apart by name or by its address ranges.
fn kind(link: &Path, name: &str, ip: IpAddr) -> &'static str {
    let wireguard = fs::read_to_string(link.join("uevent"))
        .is_ok_and(|uevent| uevent.lines().any(|line| line == "DEVTYPE=wireguard"));
    let tun = link.join("tun_flags").exists();
    if wireguard {
        "wireguard"
    } else if name.starts_with("tailscale") || (tun && tailscale(ip)) {
        "tailscale"
    } else {
        "local"
    }
}

/// Tailscale's CGNAT range `100.64.0.0/10` and its ULA prefix `fd7a:115c:a1e0::/48`.
fn tailscale(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            a == 100 && (64..128).contains(&b)
        }
        IpAddr::V6(ip) => ip.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
    }
}

fn link_local(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(ip) if ip.is_unicast_link_local())
}

fn loopback(server: &str) -> bool {
    server
        .split('%')
        .next()
        .and_then(|address| address.parse::<IpAddr>().ok())
        .is_some_and(|ip| ip.is_loopback())
}

/// The `nameserver` entries of a resolv.conf file, in order, without repeats; `None` when the
/// file is missing or lists none.
fn servers(path: &Path) -> Option<Vec<String>> {
    let text = fs::read_to_string(path).ok()?;
    let mut servers = Vec::new();
    for line in text.lines() {
        let mut words = line.split_whitespace();
        if words.next() == Some("nameserver")
            && let Some(server) = words.next().and_then(clean)
            && !servers.contains(&server)
            && servers.len() < VALUE_ITEMS
        {
            servers.push(server);
        }
    }
    (!servers.is_empty()).then_some(servers)
}

const FIELDS: [FieldId; 2] = [FieldId::Addresses, FieldId::Dns];

impl Collector for Network {
    fn fields(&self, _platform: Platform) -> Vec<FieldId> {
        FIELDS.to_vec()
    }

    fn unavailable(&self, _platform: Platform) -> Vec<FieldId> {
        if self.dns().is_none() {
            vec![FieldId::Dns]
        } else {
            Vec::new()
        }
    }

    fn collect(&mut self, wanted: &BTreeSet<FieldId>, values: &mut BTreeMap<FieldId, Value>) {
        if wanted.contains(&FieldId::Addresses)
            && let Some(rows) = self.rows()
        {
            values.insert(FieldId::Addresses, Value::Records(rows));
        }
        if wanted.contains(&FieldId::Dns)
            && let Some(servers) = self.dns()
        {
            values.insert(FieldId::Dns, Value::List(servers));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::fixture;

    fn address(index: u32, ip: &str, prefix: u8) -> Address {
        Address {
            index,
            ip: ip.parse().expect("ip"),
            prefix,
        }
    }

    fn laptop() -> Option<Vec<Address>> {
        Some(vec![
            address(1, "127.0.0.1", 8),
            address(1, "::1", 128),
            address(2, "192.168.1.23", 24),
            address(2, "fe80::1c2b:3cff:fe4d:5e6f", 64),
            address(2, "2001:db8:1::23", 64),
            address(3, "10.39.0.4", 32),
            address(4, "100.101.102.103", 32),
            address(4, "fd7a:115c:a1e0::4501:6667", 128),
            address(9, "172.17.0.1", 16),
        ])
    }

    fn row(interface: &str, address: &str, kind: &str) -> BTreeMap<String, String> {
        BTreeMap::from([
            ("interface".to_owned(), interface.to_owned()),
            ("address".to_owned(), address.to_owned()),
            ("kind".to_owned(), kind.to_owned()),
        ])
    }

    fn collect(network: &mut Network) -> BTreeMap<FieldId, Value> {
        let mut values = BTreeMap::new();
        network.collect(&FieldId::ALL.iter().copied().collect(), &mut values);
        values
    }

    #[test]
    fn reads_a_laptop() {
        let mut network = Network::new(fixture("laptop"), laptop);
        let values = collect(&mut network);
        assert_eq!(
            values.get(&FieldId::Addresses),
            Some(&Value::Records(vec![
                row("tailscale0", "100.101.102.103/32", "tailscale"),
                row("tailscale0", "fd7a:115c:a1e0::4501:6667/128", "tailscale"),
                row("wg0", "10.39.0.4/32", "wireguard"),
                row("wlp2s0", "192.168.1.23/24", "local"),
                row("wlp2s0", "2001:db8:1::23/64", "local"),
            ]))
        );
        // Behind systemd-resolved's stub: the upstream servers.
        assert_eq!(
            values.get(&FieldId::Dns),
            Some(&Value::List(vec![
                "192.168.1.1".to_owned(),
                "2001:db8:1::1".to_owned(),
            ]))
        );
        assert!(network.unavailable(Platform::Linux).is_empty());
    }

    #[test]
    fn reads_a_router() {
        let mut network = Network::new(fixture("router"), || {
            Some(vec![
                address(5, "192.168.8.1", 24),
                address(6, "203.0.113.7", 24),
            ])
        });
        let values = collect(&mut network);
        assert_eq!(
            values.get(&FieldId::Addresses),
            Some(&Value::Records(vec![
                row("br-lan", "192.168.8.1/24", "local"),
                row("wan", "203.0.113.7/24", "local"),
            ]))
        );
        // Behind dnsmasq: the uplink's servers.
        assert_eq!(
            values.get(&FieldId::Dns),
            Some(&Value::List(vec!["203.0.113.53".to_owned()]))
        );
    }

    #[test]
    fn leaves_out_what_cannot_be_read() {
        let mut network = Network::new(fixture("server"), || None);
        let values = collect(&mut network);
        assert!(values.is_empty());
        assert_eq!(network.unavailable(Platform::Linux), vec![FieldId::Dns]);
    }

    #[test]
    fn tells_tailscale_ranges() {
        assert!(tailscale("100.64.0.1".parse().expect("ip")));
        assert!(!tailscale("100.128.0.1".parse().expect("ip")));
        assert!(tailscale("fd7a:115c:a1e0:ab12::1".parse().expect("ip")));
        assert!(!tailscale("fd00::1".parse().expect("ip")));
        assert!(loopback("127.0.0.53") && loopback("::1") && !loopback("fe80::1%eth0"));
    }

    #[test]
    fn reads_the_real_machine() {
        let mut network = Network::new("/", crate::netlink::addresses);
        let values = collect(&mut network);
        assert!(values.contains_key(&FieldId::Addresses));
    }
}
