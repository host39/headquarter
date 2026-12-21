//! Validation failures of command arguments and messages.

use std::collections::BTreeSet;

use headquarter_protocol::{
    Action, CapabilityId, DevicePolicy, Enroll, HostChange, Invalid, KeyHash, Network, Platform,
    Policy, Refresh, RouteChange, Secret, Settings, TokenId, Update,
};
use serde_json::json;

fn address(text: &str) -> std::net::IpAddr {
    text.parse().expect("address")
}

#[test]
fn host_names_follow_dns_rules() {
    for name in ["nas", "nas.lan", "a-b.c1", &"a".repeat(63)] {
        let action = Action::HostsEntries(HostChange::Remove {
            name: name.to_owned(),
        });
        assert_eq!(action.validate(), Ok(()), "{name}");
    }
    for name in [
        "",
        "-nas",
        "nas-",
        "nas..lan",
        "n_as",
        "nas lan",
        &"a".repeat(64),
    ] {
        let action = Action::HostsEntries(HostChange::Put {
            name: name.to_owned(),
            address: address("10.0.0.2"),
        });
        assert_eq!(action.validate(), Err(Invalid::Hostname("name")), "{name}");
    }
}

#[test]
fn routes_keep_one_address_family_and_a_valid_interface() {
    let route = |gateway: &str, interface: Option<&str>| {
        Action::RoutesStatic(RouteChange::Put {
            target: "10.8.0.0/24".parse().expect("network"),
            gateway: address(gateway),
            interface: interface.map(str::to_owned),
        })
    };
    assert_eq!(route("10.0.0.1", None).validate(), Ok(()));
    assert_eq!(
        route("fe80::1", None).validate(),
        Err(Invalid::Family("gateway"))
    );
    assert_eq!(
        route("10.0.0.1", Some("a-very-long-ifname")).validate(),
        Err(Invalid::Interface("interface"))
    );
    assert_eq!(
        route("10.0.0.1", Some("wg0;reboot")).validate(),
        Err(Invalid::Interface("interface"))
    );
}

#[test]
fn networks_parse_cidr_only() {
    assert_eq!(
        "fd00::/8".parse::<Network>(),
        Ok(Network {
            address: address("fd00::"),
            prefix: 8
        })
    );
    for bad in [
        "10.0.0.0",
        "10.0.0.0/33",
        "fd00::/129",
        "nas/24",
        "10.0.0.0/-1",
    ] {
        assert!(bad.parse::<Network>().is_err(), "{bad}");
    }
}

#[test]
fn update_versions_are_plain() {
    let update = |version: &str| {
        Action::AgentUpdate(Update {
            version: version.to_owned(),
        })
    };
    assert_eq!(update("1.2.3-rc.1+build").validate(), Ok(()));
    assert_eq!(update("").validate(), Err(Invalid::Version("version")));
    assert_eq!(
        update("1.0; rm -rf /").validate(),
        Err(Invalid::Version("version"))
    );
}

#[test]
fn settings_stay_in_range() {
    let settings = |interval, wait, pins: usize| Settings {
        version: 1,
        interval,
        wait,
        policy: Policy::default(),
        pins: vec![KeyHash([0; 32]); pins],
    };
    assert_eq!(settings(60, 0, 1).validate(), Ok(()));
    assert_eq!(
        settings(59, 45, 1).validate(),
        Err(Invalid::Range("interval"))
    );
    assert_eq!(
        settings(900, 601, 1).validate(),
        Err(Invalid::Range("wait"))
    );
    assert_eq!(settings(900, 45, 0).validate(), Err(Invalid::Range("pins")));
    assert_eq!(settings(900, 45, 3).validate(), Err(Invalid::Range("pins")));
}

#[test]
fn enroll_checks_its_platform() {
    let enroll = Enroll {
        token: TokenId([0; 9]),
        secret: Secret([0; 16]),
        platform: Platform::Linux,
        hostname: "server".to_owned(),
        agent: "0.1.0".to_owned(),
        supported: BTreeSet::from([CapabilityId::RoutesStatic]),
        policy: DevicePolicy::default(),
        sent: 0,
    };
    assert_eq!(
        enroll.validate(),
        Err(Invalid::CapabilityPlatform(
            CapabilityId::RoutesStatic,
            Platform::Linux
        ))
    );
    let nameless = Enroll {
        hostname: String::new(),
        supported: BTreeSet::new(),
        ..enroll
    };
    assert_eq!(nameless.validate(), Err(Invalid::Text("hostname")));
}

#[test]
fn a_tailnet_refresh_takes_only_an_empty_object() {
    assert_eq!(
        Action::parse(CapabilityId::TailnetRefresh, json!({})).expect("empty"),
        Action::TailnetRefresh(Refresh {})
    );
    assert!(Action::parse(CapabilityId::TailnetRefresh, json!({ "now": true })).is_err());
    assert!(!CapabilityId::TailnetRefresh.supports(Platform::Linux));
    assert!(CapabilityId::TailnetRefresh.supports(Platform::OpenWrt));
}
