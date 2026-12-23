//! The field catalog, capabilities and the two policy layers.

use std::collections::BTreeSet;

use headquarter_protocol::{
    CapabilityId, Class, DevicePolicy, FieldId, Invalid, Kind, Platform, Policy, Refusal, Value,
};

#[test]
fn ids_are_unique_dotted_and_parse_back() {
    let fields = FieldId::ALL.iter().map(|field| field.id());
    let capabilities = CapabilityId::ALL.iter().map(|capability| capability.id());
    let ids: Vec<&str> = fields.chain(capabilities).collect();
    let unique: BTreeSet<&str> = ids.iter().copied().collect();
    assert_eq!(unique.len(), ids.len());
    for id in ids {
        let (group, name) = id.split_once('.').expect("dotted id");
        assert!(!group.is_empty() && !name.is_empty(), "{id}");
        assert!(
            id.bytes().all(|byte| byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || byte == b'.'
                || byte == b'_'),
            "{id}"
        );
    }
    for field in FieldId::ALL {
        assert_eq!(FieldId::parse(field.id()), Some(*field));
        assert_eq!(field.field().id, *field);
    }
    for capability in CapabilityId::ALL {
        assert_eq!(CapabilityId::parse(capability.id()), Some(*capability));
    }
}

#[test]
fn history_only_for_numeric_fields() {
    for field in FieldId::ALL.iter().map(|id| id.field()) {
        if field.history {
            assert!(
                matches!(field.kind, Kind::Number(_) | Kind::Gauges(_)),
                "{}",
                field.id
            );
        }
    }
}

#[test]
fn personal_fields_start_shared_only_for_the_token_owner() {
    assert!(Class::Standard.shared_by_default(false));
    assert!(Class::Personal.shared_by_default(true));
    assert!(!Class::Personal.shared_by_default(false));
    assert_eq!(FieldId::Leases.field().class, Class::Personal);
    assert_eq!(FieldId::Dns.field().class, Class::Standard);
    assert_eq!(FieldId::Tailnet.field().class, Class::Standard);
    assert!(FieldId::Tailnet.field().supports(Platform::OpenWrt));
    assert!(!FieldId::Tailnet.field().supports(Platform::Android));
}

#[test]
fn router_fields_and_writes_are_openwrt_only() {
    assert!(FieldId::Routes.field().supports(Platform::OpenWrt));
    assert!(!FieldId::Routes.field().supports(Platform::Linux));
    assert!(!FieldId::Containers.field().supports(Platform::OpenWrt));
    assert!(CapabilityId::AgentUpdate.supports(Platform::Linux));
    assert!(!CapabilityId::DnsServers.supports(Platform::Linux));
}

#[test]
fn phones_have_no_cpu_or_load_and_report_their_lock() {
    let android = |field: FieldId| field.field().supports(Platform::Android);
    assert!(!android(FieldId::Cpu) && !android(FieldId::Load));
    assert!(android(FieldId::Memory) && android(FieldId::Battery) && android(FieldId::Apps));
    assert!(!android(FieldId::Containers) && !android(FieldId::Leases));
    assert!(android(FieldId::Lock));
    assert!(!FieldId::Lock.field().supports(Platform::Linux));
    assert_eq!(FieldId::Lock.field().class, Class::Standard);
    assert!(!FieldId::Lock.field().history);
    assert!(CapabilityId::AgentUpdate.supports(Platform::Android));
    assert!(!CapabilityId::RoutesStatic.supports(Platform::Android));
    assert!(!Platform::Android.long_polls());
    assert!(Platform::Linux.long_polls() && Platform::OpenWrt.long_polls());
    assert_eq!(Platform::parse("android"), Some(Platform::Android));
}

#[test]
fn computers_report_what_their_system_gives() {
    let windows = |field: FieldId| field.field().supports(Platform::Windows);
    let macos = |field: FieldId| field.field().supports(Platform::MacOs);
    for field in [FieldId::Cpu, FieldId::Memory, FieldId::Disk, FieldId::Dns] {
        assert!(windows(field) && macos(field));
    }
    assert!(!windows(FieldId::Load) && macos(FieldId::Load));
    assert!(!windows(FieldId::Temperature) && !macos(FieldId::Temperature));
    assert!(!windows(FieldId::Lock) && !macos(FieldId::Journal));
    assert!(!Platform::Windows.log_files() && Platform::MacOs.log_files());
    assert!(CapabilityId::AgentUpdate.supports(Platform::Windows));
    assert!(CapabilityId::AgentUpdate.supports(Platform::MacOs));
    assert_eq!(Platform::parse("windows"), Some(Platform::Windows));
    assert_eq!(Platform::parse("macos"), Some(Platform::MacOs));
}

#[test]
fn values_are_checked_against_the_catalog() {
    assert_eq!(Value::Number(100.0).check(FieldId::Cpu), Ok(()));
    assert_eq!(
        Value::Number(100.5).check(FieldId::Cpu),
        Err(Invalid::Range("health.cpu"))
    );
    assert_eq!(
        Value::Number(f64::NAN).check(FieldId::Load),
        Err(Invalid::Range("health.load"))
    );
    assert_eq!(
        Value::Number(-1.0).check(FieldId::Uptime),
        Err(Invalid::Range("device.uptime"))
    );
    assert_eq!(
        Value::Number(1.0).check(FieldId::Hostname),
        Err(Invalid::Kind(FieldId::Hostname))
    );
    assert_eq!(
        Value::Text(String::new()).check(FieldId::Os),
        Err(Invalid::Text("device.os"))
    );
    assert_eq!(
        Value::Text("a\nb".to_owned()).check(FieldId::Os),
        Err(Invalid::Text("device.os"))
    );
    assert_eq!(Value::List(Vec::new()).check(FieldId::Leases), Ok(()));
    assert_eq!(
        Value::List(vec!["x".to_owned(); 513]).check(FieldId::Dns),
        Err(Invalid::TooMany("net.dns"))
    );
    let row = [("password".to_owned(), "x".to_owned())]
        .into_iter()
        .collect();
    assert_eq!(
        Value::Records(vec![row]).check(FieldId::Hosts),
        Err(Invalid::Column {
            field: FieldId::Hosts,
            column: "password".to_owned()
        })
    );
}

#[test]
fn the_effective_policy_is_the_intersection() {
    let device = DevicePolicy {
        read_only: false,
        unavailable: Default::default(),
        fields: BTreeSet::from([FieldId::Cpu, FieldId::Leases]),
        capabilities: BTreeSet::from([CapabilityId::DnsServers, CapabilityId::HostsEntries]),
        ..Default::default()
    };
    let owner = Policy {
        fields: BTreeSet::from([FieldId::Cpu, FieldId::Dns]),
        capabilities: BTreeSet::from([CapabilityId::DnsServers, CapabilityId::RoutesStatic]),
        ..Default::default()
    };
    let effective = device.effective(&owner);
    assert_eq!(effective.fields, BTreeSet::from([FieldId::Cpu]));
    assert_eq!(
        effective.capabilities,
        BTreeSet::from([CapabilityId::DnsServers])
    );

    assert_eq!(device.permit(&owner, CapabilityId::DnsServers), Ok(()));
    assert_eq!(
        device.permit(&owner, CapabilityId::RoutesStatic),
        Err(Refusal::DeviceOff)
    );
    assert_eq!(
        device.permit(&owner, CapabilityId::HostsEntries),
        Err(Refusal::OwnerOff)
    );

    let read_only = DevicePolicy {
        read_only: true,
        capabilities: BTreeSet::new(),
        ..device
    };
    assert!(read_only.effective(&owner).capabilities.is_empty());
    assert_eq!(
        read_only.permit(&owner, CapabilityId::DnsServers),
        Err(Refusal::ReadOnly)
    );
}

#[test]
fn a_device_policy_must_fit_its_platform() {
    let policy = DevicePolicy {
        read_only: false,
        unavailable: Default::default(),
        fields: BTreeSet::from([FieldId::Leases]),
        capabilities: BTreeSet::new(),
        ..Default::default()
    };
    assert_eq!(policy.validate(Platform::OpenWrt), Ok(()));
    assert_eq!(
        policy.validate(Platform::Linux),
        Err(Invalid::FieldPlatform(FieldId::Leases, Platform::Linux))
    );
    let read_only = DevicePolicy {
        read_only: true,
        unavailable: Default::default(),
        fields: BTreeSet::new(),
        capabilities: BTreeSet::from([CapabilityId::AgentUpdate]),
        ..Default::default()
    };
    assert_eq!(read_only.validate(Platform::Linux), Err(Invalid::ReadOnly));
    let hurried = DevicePolicy {
        interval: Some(1),
        ..Default::default()
    };
    assert_eq!(
        hurried.validate(Platform::Android),
        Err(Invalid::Range("interval"))
    );
    let battery = DevicePolicy {
        read_only: false,
        unavailable: BTreeSet::from([FieldId::Battery]),
        fields: BTreeSet::from([FieldId::Cpu]),
        capabilities: BTreeSet::new(),
        ..Default::default()
    };
    assert_eq!(battery.validate(Platform::Linux), Ok(()));
    let both = DevicePolicy {
        fields: BTreeSet::from([FieldId::Battery]),
        ..battery.clone()
    };
    assert_eq!(
        both.validate(Platform::Linux),
        Err(Invalid::Unavailable(FieldId::Battery))
    );
    let router = DevicePolicy {
        unavailable: BTreeSet::from([FieldId::Leases]),
        ..battery
    };
    assert_eq!(
        router.validate(Platform::Linux),
        Err(Invalid::FieldPlatform(FieldId::Leases, Platform::Linux))
    );
}
