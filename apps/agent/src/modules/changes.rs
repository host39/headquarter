//! OpenWrt's write capabilities (#30): `dns.servers`, `hosts.entries` and `routes.static`.
//!
//! Every change goes through the `uci` command line, never by editing files behind uci's back.
//! The agent stages its edits in its own save directory, so another user's staged edits are never
//! reverted, and refuses to change a package that has edits staged in uci's shared save directory
//! (`/tmp/.uci`), because `uci commit` would commit those as well. A failed edit reverts the staged
//! ones, so nothing is committed half done. After `uci commit` the matching service reloads
//! (`/etc/init.d/dnsmasq reload` for `dhcp`, `ubus call network reload` for `network`), and the
//! committed file is read back. A static route is also looked for in the kernel's routing table,
//! which netifd fills a moment after its reload. netifd's reload only touches what changed, so
//! interfaces (WireGuard included) stay up.
//!
//! - `dns.servers` replaces the plain upstream `server` entries of the first `dnsmasq` section
//!   and sets `noresolv`, so dnsmasq stops using the uplink's servers; domain-specific entries
//!   (`/example.com/10.0.0.1`) stay. An empty list removes the upstream entries and `noresolv`.
//! - `hosts.entries` keeps `domain` sections of `/etc/config/dhcp` (LuCI's Hostnames): one per
//!   name and address family. A name that belongs to a static DHCP lease (a `host` section) is
//!   left to the lease.
//! - `routes.static` keeps `route` (IPv4) and `route6` (IPv6) sections of
//!   `/etc/config/network`: one per target. The interface is an OpenWrt interface name (`lan`)
//!   or the Linux device of one (`br-lan`); without one, the interface whose subnet holds the
//!   gateway is taken from `ubus call network.interface dump`.

use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use headquarter_protocol::{Action, CapabilityId, DnsServers, HostChange, Network, RouteChange};

use crate::modules::Actuator;
use crate::modules::router::{routes_v4, routes_v6};
use crate::uci::{self, Section};
use crate::{private, process};

/// The agent's own uci save directory.
/// Below `/var/run`, which root makes at boot, so no other account can put anything there first.
const RUN: &str = "var/run/headquarter-agent";
const SAVE: &str = "var/run/headquarter-agent/uci";
/// uci's shared save directory, where `uci set` without `commit` leaves its edits.
const SHARED: &str = "tmp/.uci";
/// How long a route may take to show in the kernel's table after netifd's reload.
const SETTLE: Duration = Duration::from_secs(5);
const STEP: Duration = Duration::from_millis(250);

/// Runs programs and waits. The binary uses [`Shell`]; tests use a stand-in.
pub trait Host {
    /// Runs `program` and returns its standard output, or the reason it failed in one line.
    fn run(&mut self, program: &str, arguments: &[&str]) -> Result<String, String>;

    fn pause(&mut self, duration: Duration);
}

/// Runs the real programs.
pub struct Shell;

impl Host for Shell {
    fn run(&mut self, program: &str, arguments: &[&str]) -> Result<String, String> {
        process::run(program, arguments, process::TIMEOUT)
    }

    fn pause(&mut self, duration: Duration) {
        std::thread::sleep(duration);
    }
}

/// One staged uci edit.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Edit {
    /// `uci set <path>=<value>`.
    Set(String, String),
    /// `uci delete <path>`.
    Delete(String),
    /// `uci add_list <path>=<value>`.
    AddList(String, String),
    /// `uci add <package> <kind>`, then `set` of each option on the new section.
    Add(&'static str, &'static str, Vec<(&'static str, String)>),
}

/// The actuator of one OpenWrt write capability.
pub struct Changes {
    capability: CapabilityId,
    root: PathBuf,
    host: Box<dyn Host>,
}

impl Changes {
    /// Carries out `capability` on the machine under `root`, normally `/`, through `host`.
    pub fn new(capability: CapabilityId, root: impl Into<PathBuf>, host: Box<dyn Host>) -> Self {
        Self {
            capability,
            root: root.into(),
            host,
        }
    }

    /// The three capabilities on the real machine.
    pub fn builtin() -> Vec<Self> {
        [
            CapabilityId::DnsServers,
            CapabilityId::HostsEntries,
            CapabilityId::RoutesStatic,
        ]
        .into_iter()
        .map(|capability| Self::new(capability, "/", Box::new(Shell)))
        .collect()
    }

    fn path(&self, path: &str) -> PathBuf {
        self.root.join(path)
    }

    fn sections(&self, package: &str) -> Result<Vec<Section>, String> {
        uci::load(&self.path(&format!("etc/config/{package}")))
            .ok_or_else(|| format!("/etc/config/{package} cannot be read"))
    }

    fn uci(&mut self, arguments: &[&str]) -> Result<String, String> {
        let config = self.path("etc/config");
        let save = self.path(SAVE);
        for directory in [&self.path(RUN), &save] {
            private::own_directory(directory, 0o700).map_err(|error| error.to_string())?;
        }
        let (Some(config), Some(save)) = (config.to_str(), save.to_str()) else {
            return Err("the uci paths are not text".to_owned());
        };
        let mut full = vec!["-q", "-c", config, "-t", save];
        full.extend_from_slice(arguments);
        self.host.run("uci", &full)
    }

    /// Stages `edits` and commits them, or reverts them all at the first failure.
    fn commit(&mut self, package: &'static str, edits: &[Edit]) -> Result<(), String> {
        let shared = self.path(&format!("{SHARED}/{package}"));
        if fs::metadata(&shared).is_ok_and(|file| file.len() > 0) {
            return Err(format!(
                "{package} has uncommitted uci changes; commit or revert them first"
            ));
        }
        self.uci(&["revert", package])?;
        for edit in edits {
            if let Err(reason) = self.stage(package, edit) {
                let _ = self.uci(&["revert", package]);
                return Err(reason);
            }
        }
        self.uci(&["commit", package])
            .map(|_| ())
            .map_err(|reason| format!("uci commit failed: {reason}"))
    }

    fn stage(&mut self, package: &str, edit: &Edit) -> Result<(), String> {
        let staged = match edit {
            Edit::Set(path, value) => self.uci(&["set", &format!("{path}={value}")]).map(drop),
            Edit::Delete(path) => self.uci(&["delete", path]).map(drop),
            Edit::AddList(path, value) => self
                .uci(&["add_list", &format!("{path}={value}")])
                .map(drop),
            Edit::Add(package, kind, options) => self.add(package, kind, options),
        };
        staged.map_err(|reason| format!("uci edit of {package} failed: {reason}"))
    }

    fn add(
        &mut self,
        package: &str,
        kind: &str,
        options: &[(&'static str, String)],
    ) -> Result<(), String> {
        let id = self.uci(&["add", package, kind])?.trim().to_owned();
        if id.is_empty() || !id.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
            return Err(format!("uci add returned no section id for {kind}"));
        }
        for (key, value) in options {
            self.uci(&["set", &format!("{package}.{id}.{key}={value}")])?;
        }
        Ok(())
    }

    fn dns(&mut self, dns: &DnsServers) -> Result<(), String> {
        let sections = self.sections("dhcp")?;
        let Some(dnsmasq) = sections.iter().find(|section| section.kind == "dnsmasq") else {
            return Err("/etc/config/dhcp has no dnsmasq section".to_owned());
        };
        let edits = dns_edits(dnsmasq, &dns.servers);
        if !edits.is_empty() {
            self.commit("dhcp", &edits)?;
            self.reload_dnsmasq()?;
        }
        let sections = self.sections("dhcp")?;
        let dnsmasq = sections.iter().find(|section| section.kind == "dnsmasq");
        if dnsmasq.is_some_and(|section| upstream(section) == dns.servers) {
            Ok(())
        } else {
            Err("the DNS servers read back differ from the change".to_owned())
        }
    }

    fn hosts(&mut self, change: &HostChange) -> Result<(), String> {
        let sections = self.sections("dhcp")?;
        let edits = host_edits(&sections, change)?;
        if !edits.is_empty() {
            self.commit("dhcp", &edits)?;
            self.reload_dnsmasq()?;
        }
        if host_applied(&self.sections("dhcp")?, change) {
            Ok(())
        } else {
            Err("the host entries read back differ from the change".to_owned())
        }
    }

    fn routes(&mut self, change: &RouteChange) -> Result<(), String> {
        let sections = self.sections("network")?;
        let (target, gateway) = match change {
            RouteChange::Put {
                target,
                gateway,
                interface,
            } => {
                let interface = match interface {
                    Some(name) => logical(&sections, name)
                        .ok_or_else(|| format!("no OpenWrt interface is named {name}"))?,
                    None => self.reaching(*gateway)?,
                };
                (*target, Some((*gateway, interface)))
            }
            RouteChange::Remove { target } => (*target, None),
        };
        let target = masked(target);
        let kind = route_kind(target);
        let old = sections
            .iter()
            .filter(|section| section.kind == kind && route_target(section) == Some(target))
            .find_map(|section| section.option("gateway")?.parse::<IpAddr>().ok());
        let edits = route_edits(&sections, target, gateway.as_ref());
        if !edits.is_empty() {
            self.commit("network", &edits)?;
            self.host
                .run("ubus", &["call", "network", "reload"])
                .map_err(|reason| format!("saved, but the network reload failed: {reason}"))?;
        }
        if !route_applied(&self.sections("network")?, target, gateway.as_ref()) {
            return Err("the routes read back differ from the change".to_owned());
        }
        // The kernel's table: the route with its gateway after a put, gone after a remove.
        let wanted = gateway.as_ref().map(|(gateway, _)| *gateway);
        let Some(looked_for) = wanted.or(old) else {
            return Ok(());
        };
        let mut waited = Duration::ZERO;
        loop {
            if self.in_kernel(target, looked_for) == wanted.is_some() {
                return Ok(());
            }
            if waited >= SETTLE {
                return Err(match &gateway {
                    Some((_, interface)) => format!(
                        "saved, but the route is not in the routing table; is {interface} up?"
                    ),
                    None => "saved, but the route is still in the routing table".to_owned(),
                });
            }
            self.host.pause(STEP);
            waited += STEP;
        }
    }

    fn reload_dnsmasq(&mut self) -> Result<(), String> {
        self.host
            .run("/etc/init.d/dnsmasq", &["reload"])
            .map(|_| ())
            .map_err(|reason| format!("saved, but reloading dnsmasq failed: {reason}"))
    }

    /// The interface that is up and has `gateway` on one of its subnets.
    fn reaching(&mut self, gateway: IpAddr) -> Result<String, String> {
        let dump = self
            .host
            .run("ubus", &["call", "network.interface", "dump"])
            .map_err(|reason| format!("the interfaces cannot be listed: {reason}"))?;
        let dump: serde_json::Value = serde_json::from_str(&dump)
            .map_err(|_| "ubus returned an interface list that does not parse".to_owned())?;
        reaching(&dump, gateway).ok_or_else(|| {
            format!("no interface that is up has {gateway} on its subnet; name the interface")
        })
    }

    fn in_kernel(&self, target: Network, gateway: IpAddr) -> bool {
        let rows = match target.address {
            IpAddr::V4(_) => fs::read_to_string(self.path("proc/net/route"))
                .map(|text| routes_v4(&text))
                .unwrap_or_default(),
            IpAddr::V6(_) => fs::read_to_string(self.path("proc/net/ipv6_route"))
                .map(|text| routes_v6(&text))
                .unwrap_or_default(),
        };
        let target = target.to_string();
        let gateway = gateway.to_string();
        rows.iter()
            .any(|row| row.get("target") == Some(&target) && row.get("gateway") == Some(&gateway))
    }
}

impl Actuator for Changes {
    fn capability(&self) -> CapabilityId {
        self.capability
    }

    fn apply(&mut self, action: &Action) -> Result<(), String> {
        let result = match action {
            Action::DnsServers(dns) => self.dns(dns),
            Action::HostsEntries(change) => self.hosts(change),
            Action::RoutesStatic(change) => self.routes(change),
            Action::AgentUpdate(_) | Action::TailnetRefresh(_) => Err(format!(
                "this module does not carry out {}",
                action.capability()
            )),
        };
        match &result {
            Ok(()) => tracing::info!(capability = %self.capability, "agent.change.applied"),
            Err(reason) => {
                tracing::warn!(capability = %self.capability, reason = %reason, "agent.change.failed");
            }
        }
        result
    }
}

/// `@<kind>[<index>]` of the `position`th section of `sections`, counting only that kind.
fn address(package: &str, sections: &[Section], position: usize) -> String {
    let kind = &sections[position].kind;
    let index = sections[..position]
        .iter()
        .filter(|section| &section.kind == kind)
        .count();
    format!("{package}.@{kind}[{index}]")
}

/// Plain upstream servers of a `dnsmasq` section: `server` entries that are an address, with
/// or without `#port`. Domain-specific entries hold a `/`.
fn upstream(section: &Section) -> Vec<IpAddr> {
    if section.enabled("noresolv") != Some(true) {
        return Vec::new();
    }
    section
        .list("server")
        .iter()
        .filter_map(|server| server.split('#').next()?.parse().ok())
        .collect()
}

fn dns_edits(dnsmasq: &Section, servers: &[IpAddr]) -> Vec<Edit> {
    let path = "dhcp.@dnsmasq[0]";
    let wanted: Vec<String> = dnsmasq
        .list("server")
        .iter()
        .filter(|server| server.contains('/'))
        .cloned()
        .chain(servers.iter().map(IpAddr::to_string))
        .collect();
    let noresolv = !servers.is_empty();
    let mut edits = Vec::new();
    if dnsmasq.list("server") != wanted.as_slice() {
        if !dnsmasq.list("server").is_empty() {
            edits.push(Edit::Delete(format!("{path}.server")));
        }
        edits.extend(
            wanted
                .into_iter()
                .map(|server| Edit::AddList(format!("{path}.server"), server)),
        );
    }
    match (noresolv, dnsmasq.option("noresolv")) {
        (true, _) if dnsmasq.enabled("noresolv") != Some(true) => {
            edits.push(Edit::Set(format!("{path}.noresolv"), "1".to_owned()));
        }
        (false, Some(_)) => edits.push(Edit::Delete(format!("{path}.noresolv"))),
        _ => {}
    }
    edits
}

fn named(section: &Section, name: &str) -> bool {
    section
        .option("name")
        .is_some_and(|own| own.eq_ignore_ascii_case(name))
}

fn same_family(section: &Section, address: IpAddr) -> bool {
    section
        .option("ip")
        .and_then(|ip| ip.parse::<IpAddr>().ok())
        .is_none_or(|ip| ip.is_ipv4() == address.is_ipv4())
}

fn host_edits(sections: &[Section], change: &HostChange) -> Result<Vec<Edit>, String> {
    let (HostChange::Put { name, .. } | HostChange::Remove { name }) = change;
    if sections
        .iter()
        .any(|section| section.kind == "host" && named(section, name))
    {
        return Err(format!(
            "{name} belongs to a static DHCP lease; change the lease instead"
        ));
    }
    let matching: Vec<usize> = sections
        .iter()
        .enumerate()
        .filter(|(_, section)| section.kind == "domain" && named(section, name))
        .filter(|(_, section)| match change {
            HostChange::Put { address, .. } => same_family(section, *address),
            HostChange::Remove { .. } => true,
        })
        .map(|(position, _)| position)
        .collect();
    let mut edits = Vec::new();
    let mut removed = matching.as_slice();
    if let HostChange::Put { name, address } = change {
        match matching.split_first() {
            Some((&first, rest)) => {
                let section = &sections[first];
                let current = section
                    .option("ip")
                    .and_then(|ip| ip.parse::<IpAddr>().ok());
                if current != Some(*address) || !section.list("ip").is_empty() {
                    edits.push(Edit::Set(
                        format!("{}.ip", address_of(sections, first)),
                        address.to_string(),
                    ));
                }
                removed = rest;
            }
            None => edits.push(Edit::Add(
                "dhcp",
                "domain",
                vec![("name", name.clone()), ("ip", address.to_string())],
            )),
        }
    }
    // Highest index first, so the indexes of the sections still to delete stay valid.
    for &position in removed.iter().rev() {
        edits.push(Edit::Delete(address_of(sections, position)));
    }
    Ok(edits)
}

fn address_of(sections: &[Section], position: usize) -> String {
    address("dhcp", sections, position)
}

fn host_applied(sections: &[Section], change: &HostChange) -> bool {
    let domains = sections.iter().filter(|section| section.kind == "domain");
    match change {
        HostChange::Put { name, address } => {
            let same: Vec<&Section> = domains
                .filter(|section| named(section, name) && same_family(section, *address))
                .collect();
            same.len() == 1 && same[0].option("ip") == Some(address.to_string().as_str())
        }
        HostChange::Remove { name } => !domains.into_iter().any(|section| named(section, name)),
    }
}

/// `target` with its host bits cleared, as the kernel lists it.
fn masked(target: Network) -> Network {
    let address = match target.address {
        IpAddr::V4(address) => {
            let bits = u32::from(address);
            let mask = u32::MAX
                .checked_shl(32 - u32::from(target.prefix))
                .unwrap_or(0);
            IpAddr::V4((bits & mask).into())
        }
        IpAddr::V6(address) => {
            let bits = u128::from(address);
            let mask = u128::MAX
                .checked_shl(128 - u32::from(target.prefix))
                .unwrap_or(0);
            IpAddr::V6((bits & mask).into())
        }
    };
    Network {
        address,
        prefix: target.prefix,
    }
}

fn route_kind(target: Network) -> &'static str {
    if target.address.is_ipv4() {
        "route"
    } else {
        "route6"
    }
}

/// The target of a `route` or `route6` section: CIDR, or an address with `netmask`.
fn route_target(section: &Section) -> Option<Network> {
    let target = section.option("target")?;
    let network = if target.contains('/') {
        target.parse().ok()?
    } else {
        let address: IpAddr = target.parse().ok()?;
        let prefix = match (address, section.option("netmask")) {
            (IpAddr::V4(_), Some(mask)) => {
                u8::try_from(u32::from(mask.parse::<std::net::Ipv4Addr>().ok()?).count_ones())
                    .ok()?
            }
            (IpAddr::V4(_), None) => 32,
            (IpAddr::V6(_), _) => 128,
        };
        Network { address, prefix }
    };
    Some(masked(network))
}

/// The OpenWrt interface called `name`, or the one whose device is `name`.
fn logical(sections: &[Section], name: &str) -> Option<String> {
    let interfaces = sections
        .iter()
        .filter(|section| section.kind == "interface");
    interfaces
        .clone()
        .find(|section| section.name.as_deref() == Some(name))
        .or_else(|| {
            interfaces
                .clone()
                .find(|section| section.option("device") == Some(name))
        })
        .and_then(|section| section.name.clone())
}

fn route_edits(
    sections: &[Section],
    target: Network,
    gateway: Option<&(IpAddr, String)>,
) -> Vec<Edit> {
    let kind = route_kind(target);
    let matching: Vec<usize> = sections
        .iter()
        .enumerate()
        .filter(|(_, section)| section.kind == kind && route_target(section) == Some(target))
        .map(|(position, _)| position)
        .collect();
    let mut edits = Vec::new();
    let mut removed = matching.as_slice();
    if let Some((gateway, interface)) = gateway {
        let options = [
            ("target", target.to_string()),
            ("gateway", gateway.to_string()),
            ("interface", interface.clone()),
        ];
        match matching.split_first() {
            Some((&first, rest)) => {
                let section = &sections[first];
                let path = address("network", sections, first);
                for (key, value) in options {
                    if section.option(key) != Some(value.as_str()) {
                        edits.push(Edit::Set(format!("{path}.{key}"), value));
                    }
                }
                if section.option("netmask").is_some() {
                    edits.push(Edit::Delete(format!("{path}.netmask")));
                }
                removed = rest;
            }
            None => edits.push(Edit::Add("network", kind, options.into())),
        }
    }
    for &position in removed.iter().rev() {
        edits.push(Edit::Delete(address("network", sections, position)));
    }
    edits
}

fn route_applied(
    sections: &[Section],
    target: Network,
    gateway: Option<&(IpAddr, String)>,
) -> bool {
    let kind = route_kind(target);
    let same: Vec<&Section> = sections
        .iter()
        .filter(|section| section.kind == kind && route_target(section) == Some(target))
        .collect();
    match gateway {
        Some((gateway, interface)) => {
            same.len() == 1
                && same[0].option("gateway") == Some(gateway.to_string().as_str())
                && same[0].option("interface") == Some(interface.as_str())
        }
        None => same.is_empty(),
    }
}

/// The name of the first interface in a `network.interface dump` that is up and has `gateway`
/// inside one of its address ranges.
fn reaching(dump: &serde_json::Value, gateway: IpAddr) -> Option<String> {
    let interfaces = dump.get("interface")?.as_array()?;
    interfaces.iter().find_map(|interface| {
        if interface.get("up").and_then(serde_json::Value::as_bool) != Some(true) {
            return None;
        }
        let key = if gateway.is_ipv4() {
            "ipv4-address"
        } else {
            "ipv6-address"
        };
        let holds = interface
            .get(key)?
            .as_array()?
            .iter()
            .filter_map(|entry| {
                let address: IpAddr = entry.get("address")?.as_str()?.parse().ok()?;
                let prefix = u8::try_from(entry.get("mask")?.as_u64()?).ok()?;
                Some(Network { address, prefix })
            })
            .any(|network| {
                masked(network)
                    == masked(Network {
                        address: gateway,
                        prefix: network.prefix,
                    })
            });
        holds
            .then(|| interface.get("interface")?.as_str().map(str::to_owned))
            .flatten()
    })
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;

    use super::*;
    use crate::modules::fixture;

    /// Calls the stand-in saw, and the routing table netifd would write after its reload.
    #[derive(Default)]
    struct Seen {
        calls: Vec<String>,
        table: Option<String>,
        fail: Option<&'static str>,
    }

    /// A stand-in for `uci`, `ubus` and the dnsmasq init script that edits the files under its
    /// root the way they would. Sections it adds get a `cfg<n>` name.
    struct Fake {
        root: PathBuf,
        seen: Rc<RefCell<Seen>>,
        staged: Vec<Vec<String>>,
    }

    impl Fake {
        fn file(&self, package: &str) -> PathBuf {
            self.root.join("etc/config").join(package)
        }

        /// Applies the staged edits of `package` to its committed file.
        fn commit(&mut self, package: &str) -> Result<(), String> {
            let mut sections = uci::load(&self.file(package)).unwrap_or_default();
            for edit in std::mem::take(&mut self.staged) {
                match edit
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .as_slice()
                {
                    ["add", kind, id] => sections.push(Section {
                        kind: (*kind).to_owned(),
                        name: Some((*id).to_owned()),
                        ..Section::default()
                    }),
                    ["set", path] => {
                        let (path, value) = path.split_once('=').expect("value");
                        let (section, key) = locate(&mut sections, path)?;
                        let section = section.ok_or("no section")?;
                        let key = key.ok_or("no key")?;
                        section.lists.remove(key);
                        section.options.insert(key.to_owned(), value.to_owned());
                    }
                    ["add_list", path] => {
                        let (path, value) = path.split_once('=').expect("value");
                        let (section, key) = locate(&mut sections, path)?;
                        let section = section.ok_or("no section")?;
                        section
                            .lists
                            .entry(key.ok_or("no key")?.to_owned())
                            .or_default()
                            .push(value.to_owned());
                    }
                    ["delete", path] => {
                        let (index, key) = position(&sections, path)?;
                        match key {
                            None => {
                                sections.remove(index);
                            }
                            Some(key) => {
                                let section = &mut sections[index];
                                let had = section.options.remove(key).is_some()
                                    | section.lists.remove(key).is_some();
                                if !had {
                                    return Err("no such option".to_owned());
                                }
                            }
                        }
                    }
                    other => return Err(format!("unexpected {other:?}")),
                }
            }
            fs::write(self.file(package), write(&sections)).map_err(|error| error.to_string())
        }
    }

    /// The section index and key of `<package>.<@kind[i] or name>[.<key>]`.
    fn position<'a>(
        sections: &[Section],
        path: &'a str,
    ) -> Result<(usize, Option<&'a str>), String> {
        let mut parts = path.splitn(3, '.');
        let _package = parts.next();
        let selector = parts.next().ok_or("no section")?;
        let key = parts.next();
        let index = if let Some(rest) = selector.strip_prefix('@') {
            let (kind, index) = rest
                .trim_end_matches(']')
                .split_once('[')
                .ok_or("selector")?;
            let index: usize = index.parse().map_err(|_| "index")?;
            sections
                .iter()
                .enumerate()
                .filter(|(_, section)| section.kind == kind)
                .nth(index)
                .map(|(position, _)| position)
        } else {
            sections
                .iter()
                .position(|section| section.name.as_deref() == Some(selector))
        };
        Ok((index.ok_or_else(|| format!("no section {selector}"))?, key))
    }

    fn locate<'s, 'a>(
        sections: &'s mut [Section],
        path: &'a str,
    ) -> Result<(Option<&'s mut Section>, Option<&'a str>), String> {
        let (index, key) = position(sections, path)?;
        Ok((sections.get_mut(index), key))
    }

    fn write(sections: &[Section]) -> String {
        let mut text = String::new();
        for section in sections {
            match &section.name {
                Some(name) => text.push_str(&format!("config {} '{name}'\n", section.kind)),
                None => text.push_str(&format!("config {}\n", section.kind)),
            }
            for (key, value) in &section.options {
                text.push_str(&format!("\toption {key} '{value}'\n"));
            }
            for (key, values) in &section.lists {
                for value in values {
                    text.push_str(&format!("\tlist {key} '{value}'\n"));
                }
            }
            text.push('\n');
        }
        text
    }

    impl Host for Fake {
        fn run(&mut self, program: &str, arguments: &[&str]) -> Result<String, String> {
            let call = format!("{program} {}", arguments.join(" "));
            let call = call.replace(&format!("{}/", self.root.display()), "/");
            self.seen.borrow_mut().calls.push(call);
            if let Some(fail) = self.seen.borrow().fail
                && arguments.contains(&fail)
            {
                return Err(format!("{fail} failed"));
            }
            match (program, arguments) {
                ("uci", [_, _, _, _, _, command, rest @ ..]) => match (*command, rest) {
                    ("revert", [_]) => {
                        self.staged.clear();
                        Ok(String::new())
                    }
                    ("commit", [package]) => self.commit(package).map(|()| String::new()),
                    ("add", [_, kind]) => {
                        let id = format!("cfg{}", self.staged.len());
                        self.staged
                            .push(vec!["add".to_owned(), (*kind).to_owned(), id.clone()]);
                        Ok(format!("{id}\n"))
                    }
                    (command, [path]) => {
                        self.staged
                            .push(vec![command.to_owned(), (*path).to_owned()]);
                        Ok(String::new())
                    }
                    other => Err(format!("unexpected uci {other:?}")),
                },
                ("ubus", ["call", "network", "reload"]) => {
                    if let Some(table) = self.seen.borrow().table.clone() {
                        fs::write(self.root.join("proc/net/route"), table)
                            .map_err(|error| error.to_string())?;
                    }
                    Ok(String::new())
                }
                ("ubus", ["call", "network.interface", "dump"]) => Ok(DUMP.to_owned()),
                ("/etc/init.d/dnsmasq", ["reload"]) => Ok(String::new()),
                other => Err(format!("unexpected {other:?}")),
            }
        }

        fn pause(&mut self, _duration: Duration) {}
    }

    const DUMP: &str = r#"{"interface": [
        {"interface": "wan", "up": true, "ipv4-address": [{"address": "203.0.113.2", "mask": 24}]},
        {"interface": "guest", "up": false, "ipv4-address": [{"address": "192.168.9.1", "mask": 24}]},
        {"interface": "lan", "up": true, "ipv4-address": [{"address": "192.168.8.1", "mask": 24}],
         "ipv6-address": [{"address": "fd00:8::1", "mask": 64}]}
    ]}"#;

    const NETWORK: &str = "\
config interface 'loopback'
\toption device 'lo'

config interface 'lan'
\toption device 'br-lan'

config interface 'wg0'
\toption proto 'wireguard'

config route
\toption interface 'lan'
\toption target '10.20.0.0'
\toption netmask '255.255.0.0'
\toption gateway '192.168.8.2'
";

    /// A copy of the router fixture with a network config, in its own directory.
    fn machine(name: &str) -> (PathBuf, Rc<RefCell<Seen>>, Changes, Changes, Changes) {
        let root =
            std::env::temp_dir().join(format!("headquarter-changes-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        copy(&fixture("router"), &root);
        fs::write(root.join("etc/config/network"), NETWORK).expect("network");
        let seen = Rc::new(RefCell::new(Seen::default()));
        let changes = |capability| {
            Changes::new(
                capability,
                &root,
                Box::new(Fake {
                    root: root.clone(),
                    seen: seen.clone(),
                    staged: Vec::new(),
                }),
            )
        };
        (
            root.clone(),
            seen.clone(),
            changes(CapabilityId::DnsServers),
            changes(CapabilityId::HostsEntries),
            changes(CapabilityId::RoutesStatic),
        )
    }

    fn copy(from: &std::path::Path, to: &std::path::Path) {
        fs::create_dir_all(to).expect("directory");
        for entry in fs::read_dir(from).expect("fixture").flatten() {
            let target = to.join(entry.file_name());
            if entry.file_type().expect("type").is_dir() {
                copy(&entry.path(), &target);
            } else {
                fs::copy(entry.path(), target).expect("copy");
            }
        }
    }

    fn uci_calls(seen: &Rc<RefCell<Seen>>) -> Vec<String> {
        seen.borrow()
            .calls
            .iter()
            .map(|call| {
                call.replace(
                    "uci -q -c /etc/config -t /var/run/headquarter-agent/uci ",
                    "uci ",
                )
            })
            .collect()
    }

    fn domains(root: &std::path::Path) -> Vec<(String, String)> {
        uci::load(&root.join("etc/config/dhcp"))
            .expect("dhcp")
            .into_iter()
            .filter(|section| section.kind == "domain")
            .map(|section| {
                (
                    section.option("name").unwrap_or_default().to_owned(),
                    section.option("ip").unwrap_or_default().to_owned(),
                )
            })
            .collect()
    }

    fn host(name: &str, address: &str) -> Action {
        Action::HostsEntries(HostChange::Put {
            name: name.to_owned(),
            address: address.parse().expect("address"),
        })
    }

    #[test]
    fn adds_changes_and_removes_host_entries() {
        let (root, seen, _, mut hosts, _) = machine("hosts");
        assert_eq!(hosts.apply(&host("tv.lan", "192.168.8.40")), Ok(()));
        assert_eq!(
            uci_calls(&seen),
            [
                "uci revert dhcp",
                "uci add dhcp domain",
                "uci set dhcp.cfg0.name=tv.lan",
                "uci set dhcp.cfg0.ip=192.168.8.40",
                "uci commit dhcp",
                "/etc/init.d/dnsmasq reload",
            ]
        );
        // The IPv4 entry of nas.lan changes; its IPv6 entry stays.
        assert_eq!(hosts.apply(&host("NAS.lan", "192.168.8.31")), Ok(()));
        assert_eq!(
            domains(&root),
            [
                ("nas.lan".to_owned(), "192.168.8.31".to_owned()),
                ("nas.lan".to_owned(), "fd00:8::30".to_owned()),
                ("tv.lan".to_owned(), "192.168.8.40".to_owned()),
            ]
        );
        // The same change again changes nothing and still reads back as applied.
        seen.borrow_mut().calls.clear();
        assert_eq!(hosts.apply(&host("tv.lan", "192.168.8.40")), Ok(()));
        assert!(uci_calls(&seen).is_empty());

        let remove = Action::HostsEntries(HostChange::Remove {
            name: "nas.lan".to_owned(),
        });
        assert_eq!(hosts.apply(&remove), Ok(()));
        let calls = uci_calls(&seen);
        assert_eq!(
            calls[1..3],
            ["uci delete dhcp.@domain[1]", "uci delete dhcp.@domain[0]"]
        );
        assert_eq!(
            domains(&root),
            [("tv.lan".to_owned(), "192.168.8.40".to_owned())]
        );
        // A lease's name is left to the lease.
        assert_eq!(
            hosts.apply(&host("printer", "192.168.8.21")),
            Err("printer belongs to a static DHCP lease; change the lease instead".to_owned())
        );
    }

    #[test]
    fn refuses_to_commit_other_staged_changes_and_reverts_a_failed_edit() {
        let (root, seen, _, mut hosts, _) = machine("staged");
        fs::create_dir_all(root.join("tmp/.uci")).expect("directory");
        fs::write(root.join("tmp/.uci/dhcp"), "dhcp.lan.start='50'\n").expect("staged");
        let before = fs::read_to_string(root.join("etc/config/dhcp")).expect("dhcp");
        assert_eq!(
            hosts.apply(&host("tv.lan", "192.168.8.40")),
            Err("dhcp has uncommitted uci changes; commit or revert them first".to_owned())
        );
        assert!(seen.borrow().calls.is_empty());
        fs::remove_file(root.join("tmp/.uci/dhcp")).expect("unstage");

        seen.borrow_mut().fail = Some("dhcp.cfg0.ip=192.168.8.40");
        let result = hosts.apply(&host("tv.lan", "192.168.8.40"));
        assert!(result.is_err_and(|reason| reason.starts_with("uci edit of dhcp failed")));
        assert_eq!(
            uci_calls(&seen).last().map(String::as_str),
            Some("uci revert dhcp")
        );
        assert_eq!(
            fs::read_to_string(root.join("etc/config/dhcp")).expect("dhcp"),
            before
        );
    }

    #[test]
    fn refuses_a_save_directory_another_could_control() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        for name in ["writable", "link", "pipe"] {
            let (root, seen, _, mut hosts, _) = machine(name);
            fs::create_dir_all(root.join("var/run")).expect("run");
            let taken = root.join(RUN);
            match name {
                "writable" => {
                    fs::create_dir(&taken).expect("created");
                    fs::set_permissions(&taken, fs::Permissions::from_mode(0o777)).expect("mode");
                }
                "link" => symlink(root.join("etc"), &taken).expect("link"),
                _ => {
                    let made = std::process::Command::new("mkfifo").arg(&taken).status();
                    assert!(made.is_ok_and(|status| status.success()));
                }
            }
            let result = hosts.apply(&host("tv.lan", "192.168.8.40"));
            assert!(result.is_err_and(|reason| reason.ends_with("directory of this user")));
            assert!(seen.borrow().calls.is_empty());
        }
    }

    #[test]
    fn replaces_the_upstream_dns_servers() {
        let (root, seen, mut dns, _, _) = machine("dns");
        let servers = |list: &[&str]| {
            Action::DnsServers(DnsServers {
                servers: list
                    .iter()
                    .map(|server| server.parse().expect("ip"))
                    .collect(),
            })
        };
        // A domain-specific entry stays.
        let mut sections = uci::load(&root.join("etc/config/dhcp")).expect("dhcp");
        sections[0].lists.insert(
            "server".to_owned(),
            vec!["/corp.example/10.1.1.1".to_owned()],
        );
        fs::write(root.join("etc/config/dhcp"), write(&sections)).expect("dhcp");

        assert_eq!(dns.apply(&servers(&["9.9.9.9", "2620:fe::fe"])), Ok(()));
        let dnsmasq = &uci::load(&root.join("etc/config/dhcp")).expect("dhcp")[0];
        assert_eq!(
            dnsmasq.list("server"),
            ["/corp.example/10.1.1.1", "9.9.9.9", "2620:fe::fe"]
        );
        assert_eq!(dnsmasq.enabled("noresolv"), Some(true));
        assert!(uci_calls(&seen).contains(&"/etc/init.d/dnsmasq reload".to_owned()));

        seen.borrow_mut().calls.clear();
        assert_eq!(dns.apply(&servers(&["9.9.9.9", "2620:fe::fe"])), Ok(()));
        assert!(uci_calls(&seen).is_empty());

        assert_eq!(dns.apply(&servers(&[])), Ok(()));
        let dnsmasq = &uci::load(&root.join("etc/config/dhcp")).expect("dhcp")[0];
        assert_eq!(dnsmasq.list("server"), ["/corp.example/10.1.1.1"]);
        assert_eq!(dnsmasq.option("noresolv"), None);
    }

    const TABLE: &str = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
br-lan\t0008A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
br-lan\t00000A0A\t0508A8C0\t0003\t0\t0\t0\t0000FFFF\t0\t0\t0
";

    fn route(target: &str, gateway: &str, interface: Option<&str>) -> Action {
        Action::RoutesStatic(RouteChange::Put {
            target: target.parse().expect("target"),
            gateway: gateway.parse().expect("gateway"),
            interface: interface.map(str::to_owned),
        })
    }

    fn routes(root: &std::path::Path) -> Vec<Vec<(String, String)>> {
        uci::load(&root.join("etc/config/network"))
            .expect("network")
            .into_iter()
            .filter(|section| section.kind.starts_with("route"))
            .map(|section| section.options.into_iter().collect())
            .collect()
    }

    #[test]
    fn adds_a_static_route_and_waits_for_the_kernel() {
        let (root, seen, _, _, mut routes_module) = machine("routes");
        seen.borrow_mut().table = Some(TABLE.to_owned());
        // No interface named: the one whose subnet holds the gateway; host bits are cleared.
        assert_eq!(
            routes_module.apply(&route("10.10.3.4/16", "192.168.8.5", None)),
            Ok(())
        );
        assert_eq!(
            uci_calls(&seen),
            [
                "ubus call network.interface dump",
                "uci revert network",
                "uci add network route",
                "uci set network.cfg0.target=10.10.0.0/16",
                "uci set network.cfg0.gateway=192.168.8.5",
                "uci set network.cfg0.interface=lan",
                "uci commit network",
                "ubus call network reload",
            ]
        );
        // The device name works too; the old netmask form is rewritten.
        seen.borrow_mut().table = None;
        let result = routes_module.apply(&route("10.20.0.0/16", "192.168.8.3", Some("br-lan")));
        assert_eq!(
            result,
            Err("saved, but the route is not in the routing table; is lan up?".to_owned())
        );
        assert_eq!(
            routes(&root)[0],
            [
                ("gateway".to_owned(), "192.168.8.3".to_owned()),
                ("interface".to_owned(), "lan".to_owned()),
                ("target".to_owned(), "10.20.0.0/16".to_owned()),
            ]
        );
        assert_eq!(
            routes_module.apply(&route("10.30.0.0/16", "192.168.8.3", Some("eth9"))),
            Err("no OpenWrt interface is named eth9".to_owned())
        );
        assert_eq!(
            routes_module.apply(&route("10.30.0.0/16", "192.168.9.3", None)),
            Err(
                "no interface that is up has 192.168.9.3 on its subnet; name the interface"
                    .to_owned()
            )
        );
    }

    #[test]
    fn removes_a_static_route() {
        let (root, seen, _, _, mut routes_module) = machine("remove");
        // The kernel still lists the route until netifd's reload removes it.
        fs::write(
            root.join("proc/net/route"),
            TABLE
                .replace("0508A8C0", "0208A8C0")
                .replace("00000A0A", "0000140A"),
        )
        .expect("table");
        seen.borrow_mut().table = Some(TABLE.to_owned());
        let remove = Action::RoutesStatic(RouteChange::Remove {
            target: "10.20.0.0/16".parse().expect("target"),
        });
        assert_eq!(routes_module.apply(&remove), Ok(()));
        assert!(routes(&root).is_empty());
        assert!(uci_calls(&seen).contains(&"uci delete network.@route[0]".to_owned()));
    }

    #[test]
    fn finds_the_interface_of_a_gateway() {
        let dump: serde_json::Value = serde_json::from_str(DUMP).expect("dump");
        let ip = |text: &str| text.parse::<IpAddr>().expect("ip");
        assert_eq!(reaching(&dump, ip("192.168.8.77")).as_deref(), Some("lan"));
        assert_eq!(reaching(&dump, ip("fd00:8::9")).as_deref(), Some("lan"));
        assert_eq!(reaching(&dump, ip("203.0.113.1")).as_deref(), Some("wan"));
        assert_eq!(reaching(&dump, ip("192.168.9.5")), None);
        let network = |text: &str| text.parse::<Network>().expect("network");
        assert_eq!(masked(network("10.1.2.3/8")), network("10.0.0.0/8"));
        assert_eq!(masked(network("10.1.2.3/0")), network("0.0.0.0/0"));
        assert_eq!(masked(network("fd00:1::5/64")), network("fd00:1::/64"));
    }
}
