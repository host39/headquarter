//! Every message survives a JSON round trip, and its JSON shape is the documented one.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;

#[cfg(feature = "firewall-activity")]
use headquarter_protocol::firewall_activity::{
    ActivityFilter, ActivityProjection, ActivityQuery, ActivityViewId, FirewallActivityOffer,
};
use headquarter_protocol::firewall_policy::{FirewallPolicyReply, FirewallPolicyResult};
use headquarter_protocol::limits::MAX_RESULTS;
use headquarter_protocol::{
    Action, Capabilities, CapabilityId, Command, CommandResult, DevicePolicy, DnsServers, Enroll,
    Enrolled, FieldId, HostChange, Invalid, KeyHash, Outcome, Policy, Poll, PollAnswer, Refresh,
    Refusal, Report, Results, Rotate, RouteChange, Sample, Secret, Settings, State, TokenId,
    Update, Value, VersionMismatch,
};
use headquarter_protocol::{
    FirewallRead, FirewallStatus, FirewallStatusReply, FirewallStatusResult, LivePoll,
    LivePollAnswer,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use uuid::Uuid;

fn round_trip<T>(message: &T) -> serde_json::Value
where
    T: Serialize + DeserializeOwned + PartialEq + Debug,
{
    let json = serde_json::to_value(message).expect("serializes");
    let back: T = serde_json::from_value(json.clone()).expect("deserializes");
    assert_eq!(&back, message);
    json
}

fn device_policy() -> DevicePolicy {
    DevicePolicy {
        read_only: false,
        unavailable: Default::default(),
        fields: BTreeSet::from([FieldId::Hostname, FieldId::Cpu, FieldId::Hosts]),
        capabilities: BTreeSet::from([CapabilityId::AgentUpdate, CapabilityId::HostsEntries]),
        ..Default::default()
    }
}

fn settings() -> Settings {
    Settings {
        version: 7,
        interval: 900,
        wait: 45,
        policy: Policy {
            fields: BTreeSet::from([FieldId::Hostname, FieldId::Cpu]),
            capabilities: BTreeSet::from([CapabilityId::AgentUpdate]),
            ..Default::default()
        },
        pins: vec![KeyHash([7; 32])],
    }
}

#[test]
fn enroll() {
    let enroll = Enroll {
        token: TokenId([1; 9]),
        secret: Secret([2; 16]),
        platform: headquarter_protocol::Platform::OpenWrt,
        hostname: "router".to_owned(),
        agent: "0.1.0".to_owned(),
        supported: BTreeSet::from([CapabilityId::AgentUpdate, CapabilityId::HostsEntries]),
        policy: device_policy(),
        sent: 1_766_120_000_000,
    };
    let json = round_trip(&enroll);
    assert_eq!(json["token"], "AQEBAQEBAQEB");
    assert_eq!(json["platform"], "openwrt");
    assert_eq!(json["supported"], json!(["agent.update", "hosts.entries"]));
    assert_eq!(enroll.validate(), Ok(()));
}

#[test]
fn enrolled() {
    let json = round_trip(&Enrolled {
        device: Uuid::from_u128(1),
        state: State::Pending,
        read_only: true,
        settings: settings(),
    });
    assert_eq!(json["state"], "pending");
}

#[test]
fn poll() {
    let json = round_trip(&Poll {
        settings: 7,
        wait: None,
        sent: 5,
    });
    assert_eq!(json, json!({ "settings": 7, "sent": 5 }));
    let json = round_trip(&Poll {
        settings: 7,
        wait: Some(12),
        sent: 5,
    });
    assert_eq!(json, json!({ "settings": 7, "wait": 12, "sent": 5 }));
}

#[test]
fn poll_answer() {
    let json = round_trip(&PollAnswer {
        state: State::Active,
        settings: 8,
        commands: vec![Command::new(
            Uuid::from_u128(2),
            &Action::AgentUpdate(Update {
                version: "0.2.0".to_owned(),
            }),
        )],
        rotate: true,
    });
    assert_eq!(json["rotate"], true);
    assert_eq!(json["commands"][0]["capability"], "agent.update");
    assert_eq!(
        json["commands"][0]["arguments"],
        json!({ "version": "0.2.0" })
    );
}

#[test]
fn poll_answer_without_rotate() {
    let answer: PollAnswer =
        serde_json::from_value(json!({ "state": "pending", "settings": 1, "commands": [] }))
            .expect("rotate defaults to false");
    assert!(!answer.rotate);
}

#[test]
fn live_poll_extensions_are_compatible_with_plain_v1_peers() {
    let poll = Poll {
        settings: 7,
        wait: Some(12),
        sent: 5,
    };
    let old = round_trip(&poll);
    let compatible: LivePoll = serde_json::from_value(old.clone()).unwrap();
    assert_eq!(
        compatible,
        LivePoll {
            poll,
            firewall_status: false,
            #[cfg(feature = "firewall-policy-cache")]
            firewall_status_conditional: false,
            firewall_policy: false,
            firewall_policy_preview: false,
            #[cfg(feature = "firewall-policy-cache")]
            firewall_policy_conditional: false,
            #[cfg(feature = "firewall-policy-cache")]
            firewall_policy_destinations: false,
            #[cfg(feature = "firewall-activity")]
            firewall_activity: false,
            #[cfg(feature = "firewall-activity")]
            firewall_activity_repeat: false,
        }
    );
    assert_eq!(round_trip(&compatible), old);
    assert_eq!(
        serde_json::to_vec(&compatible).unwrap(),
        serde_json::to_vec(&poll).unwrap()
    );
    let opted_in = round_trip(&LivePoll {
        poll,
        firewall_status: true,
        #[cfg(feature = "firewall-policy-cache")]
        firewall_status_conditional: false,
        firewall_policy: false,
        firewall_policy_preview: false,
        #[cfg(feature = "firewall-policy-cache")]
        firewall_policy_conditional: false,
        #[cfg(feature = "firewall-policy-cache")]
        firewall_policy_destinations: false,
        #[cfg(feature = "firewall-activity")]
        firewall_activity: false,
        #[cfg(feature = "firewall-activity")]
        firewall_activity_repeat: false,
    });
    assert_eq!(opted_in["firewall_status"], true);
    assert_eq!(serde_json::from_value::<Poll>(opted_in).unwrap(), poll);
    let policy_only = round_trip(&LivePoll {
        poll,
        firewall_status: false,
        #[cfg(feature = "firewall-policy-cache")]
        firewall_status_conditional: false,
        firewall_policy: true,
        firewall_policy_preview: false,
        #[cfg(feature = "firewall-policy-cache")]
        firewall_policy_conditional: false,
        #[cfg(feature = "firewall-policy-cache")]
        firewall_policy_destinations: false,
        #[cfg(feature = "firewall-activity")]
        firewall_activity: false,
        #[cfg(feature = "firewall-activity")]
        firewall_activity_repeat: false,
    });
    assert_eq!(policy_only["firewall_policy"], true);
    assert!(policy_only.get("firewall_status").is_none());
    assert_eq!(serde_json::from_value::<Poll>(policy_only).unwrap(), poll);
    let answer = PollAnswer {
        state: State::Active,
        settings: 8,
        rotate: false,
        commands: vec![Command::new(
            Uuid::from_u128(2),
            &Action::AgentUpdate(Update {
                version: "0.2.0".into(),
            }),
        )],
    };
    let old = round_trip(&answer);
    let mut old_without_rotate = old.clone();
    old_without_rotate.as_object_mut().unwrap().remove("rotate");
    let compatible: LivePollAnswer = serde_json::from_value(old_without_rotate).unwrap();
    assert_eq!(compatible.answer, answer);
    assert_eq!(compatible.firewall_status, None);
    #[cfg(feature = "firewall-activity")]
    assert!(compatible.firewall_activity.is_none());
    assert_eq!(round_trip(&compatible), old);
    assert_eq!(
        serde_json::to_vec(&compatible).unwrap(),
        serde_json::to_vec(&answer).unwrap()
    );
    let offer = FirewallRead {
        nonce: Secret([7; 16]),
        budget_ms: 1000,
    };
    let extended = round_trip(&LivePollAnswer {
        answer: answer.clone(),
        firewall_status: Some(offer),
        #[cfg(feature = "firewall-policy-cache")]
        firewall_status_conditional: None,
        firewall_policy: None,
        firewall_policy_preview: None,
        #[cfg(feature = "firewall-policy-cache")]
        firewall_policy_conditional: None,
        #[cfg(feature = "firewall-activity")]
        firewall_activity: None,
    });
    assert_eq!(
        extended["firewall_status"],
        json!({"nonce":offer.nonce,"budget_ms":1000})
    );
    assert_eq!(
        serde_json::from_value::<PollAnswer>(extended).unwrap(),
        answer
    );
    let policy_offer = round_trip(&LivePollAnswer {
        answer: answer.clone(),
        firewall_status: None,
        #[cfg(feature = "firewall-policy-cache")]
        firewall_status_conditional: None,
        firewall_policy: Some(offer),
        firewall_policy_preview: None,
        #[cfg(feature = "firewall-policy-cache")]
        firewall_policy_conditional: None,
        #[cfg(feature = "firewall-activity")]
        firewall_activity: None,
    });
    assert!(policy_offer.get("firewall_status").is_none());
    assert_eq!(policy_offer["firewall_policy"]["nonce"], json!(offer.nonce));
    assert_eq!(
        serde_json::from_value::<PollAnswer>(policy_offer).unwrap(),
        answer
    );
}

#[cfg(feature = "firewall-activity")]
#[test]
fn activity_poll_extensions_require_explicit_opt_in() {
    let poll = Poll {
        settings: 7,
        wait: Some(12),
        sent: 5,
    };
    let activity_only = round_trip(&LivePoll {
        poll,
        firewall_status: false,
        #[cfg(feature = "firewall-policy-cache")]
        firewall_status_conditional: false,
        firewall_policy: false,
        firewall_policy_preview: false,
        #[cfg(feature = "firewall-policy-cache")]
        firewall_policy_conditional: false,
        #[cfg(feature = "firewall-policy-cache")]
        firewall_policy_destinations: false,
        firewall_activity: true,
        #[cfg(feature = "firewall-activity")]
        firewall_activity_repeat: false,
    });
    assert_eq!(activity_only["firewall_activity"], true);
    assert!(activity_only.get("firewall_policy").is_none());
    assert_eq!(serde_json::from_value::<Poll>(activity_only).unwrap(), poll);
    let answer = PollAnswer {
        state: State::Active,
        settings: 8,
        rotate: false,
        commands: vec![],
    };
    let activity_offer = FirewallActivityOffer {
        read: FirewallRead {
            nonce: Secret([7; 16]),
            budget_ms: 1000,
        },
        view: ActivityViewId::new([1; 16]),
        replay: false,
        query: ActivityQuery::Start {
            filter: ActivityFilter {
                kind: None,
                search: Some("example.test".to_owned()),
            },
            projection: ActivityProjection::Redacted,
            limit: 30,
        },
    };
    assert!(!format!("{activity_offer:?}").contains("example.test"));
    let activity = round_trip(&LivePollAnswer {
        answer: answer.clone(),
        firewall_status: None,
        #[cfg(feature = "firewall-policy-cache")]
        firewall_status_conditional: None,
        firewall_policy: None,
        firewall_policy_preview: None,
        #[cfg(feature = "firewall-policy-cache")]
        firewall_policy_conditional: None,
        firewall_activity: Some(activity_offer),
    });
    assert_eq!(activity["firewall_activity"]["query"]["op"], "start");
    assert!(activity.get("firewall_status").is_none());
    assert_eq!(
        serde_json::from_value::<PollAnswer>(activity).unwrap(),
        answer
    );
}

#[test]
fn policy_preview_poll_extension_does_not_expose_sites_in_debug() {
    let poll = json!({"settings":7,"sent":3,"firewall_policy_preview":true});
    let parsed: LivePoll = serde_json::from_value(poll.clone()).unwrap();
    assert!(parsed.firewall_policy_preview);
    assert!(!parsed.firewall_policy);
    assert_eq!(round_trip(&parsed), poll);

    let offer = json!({"read":{"nonce":Secret([8; 16]),"budget_ms":2000},
        "preview":{"target":{"kind":"application","id":"/opt/my-app"},
            "expected_revision":"rule:7","expected_incarnation":null,
            "rule":{"mode":"limit","sites":["private.example.test"]}}});
    let parsed: headquarter_protocol::firewall_management::PolicyPreviewOffer =
        serde_json::from_value(offer.clone()).unwrap();
    assert!(parsed.preview.valid());
    assert_eq!(round_trip(&parsed), offer);
    assert!(!format!("{parsed:?}").contains("private.example.test"));
}

#[test]
fn policy_preview_limit_counts_json_escaping() {
    use headquarter_protocol::firewall_management::{MAX_POLICY_PREVIEW_BYTES, PolicyRulePreview};

    let mut preview: PolicyRulePreview = serde_json::from_value(json!({
        "target":{"kind":"application","id":"/opt/my-app"},
        "expected_revision":"rule:7","expected_incarnation":null,
        "rule":{"mode":"limit","sites":["example.test"]}
    }))
    .unwrap();
    preview.rule.sites = vec!["a".repeat(240); 200];
    assert!(preview.valid());
    preview.rule.sites = vec!["\"".repeat(240); 200];
    assert!(preview.rule.sites.iter().map(String::len).sum::<usize>() < MAX_POLICY_PREVIEW_BYTES);
    assert!(!preview.valid());
}

#[test]
fn policy_callback_accepts_only_the_bounded_projection() {
    let target = json!({"kind":"application", "id":"/usr/bin/example"});
    let mut reply = json!({"nonce":Secret([7;16]),"sent":1,"result":{"state":"available","snapshot":{
        "policy_version":2,"saved_policy_version":1,
        "revisions":{"rules_revision":"r:1","status_revision":"s:1","inventory_revision":null},
        "rules":[{"target":target,"saved_mode":"limit","effective_mode":null,"coverage":"inactive","pending":false}],
        "workloads":[{"target":target,"display_name":"example","incarnation":null}]
    }}});
    let typed: FirewallPolicyReply = serde_json::from_value(reply.clone()).unwrap();
    let FirewallPolicyResult::Available(snapshot) = typed.result else {
        panic!("available policy");
    };
    assert!(snapshot.validate().is_ok());
    let mut malformed = reply.clone();
    malformed["result"]["snapshot"]["rules"][0]["sites"] = json!(["private.example"]);
    assert!(serde_json::from_value::<FirewallPolicyReply>(malformed).is_err());
    reply["result"]["snapshot"]["workloads"][0]
        .as_object_mut()
        .unwrap()
        .remove("incarnation");
    assert!(serde_json::from_value::<FirewallPolicyReply>(reply).is_err());
}

#[test]
fn accepts_only_the_typed_firewall_status_projection() {
    let nonce = Secret([7; 16]);
    let offer = FirewallRead {
        nonce,
        budget_ms: 4_000,
    };
    assert_eq!(
        round_trip(&offer),
        json!({"nonce": nonce, "budget_ms": 4_000})
    );
    assert!(offer.validate().is_ok());
    assert!(
        FirewallRead {
            budget_ms: 0,
            ..offer
        }
        .validate()
        .is_err()
    );
    let reply = FirewallStatusReply {
        nonce,
        result: FirewallStatusResult::Available(
            FirewallStatus::new(true, false, "epoch:status:2:false".into()).unwrap(),
        ),
        sent: 9,
        #[cfg(feature = "firewall-policy-cache")]
        cache_proof: None,
    };
    let json = round_trip(&reply);
    assert_eq!(
        json["result"],
        json!({"state":"available", "status":{
            "on":true, "enforcing":false, "status_revision":"epoch:status:2:false"
        }})
    );
    let mut malformed = json.clone();
    malformed["result"]["status"]["status_revision"] = json!("a".repeat(129));
    assert!(serde_json::from_value::<FirewallStatusReply>(malformed).is_err());
    let mut extra = json;
    extra["result"]["status"]["activity"] = json!([]);
    assert!(serde_json::from_value::<FirewallStatusReply>(extra).is_err());
}

#[test]
fn rotate() {
    let json = round_trip(&Rotate {
        key: KeyHash([1; 32]),
        sent: 9,
    });
    assert_eq!(
        json,
        json!({ "key": KeyHash([1; 32]).to_string(), "sent": 9 })
    );
}

#[test]
fn settings_round_trip() {
    let json = round_trip(&settings());
    assert_eq!(
        json["policy"]["fields"],
        json!(["device.hostname", "health.cpu"])
    );
    assert_eq!(settings().validate(), Ok(()));
}

#[test]
fn capabilities() {
    let capabilities = Capabilities {
        agent: "0.1.0".to_owned(),
        supported: BTreeSet::from([CapabilityId::AgentUpdate]),
        policy: DevicePolicy {
            read_only: true,
            unavailable: Default::default(),
            fields: BTreeSet::from([FieldId::Hostname]),
            capabilities: BTreeSet::new(),
            ..Default::default()
        },
        background: None,
        sent: 9,
    };
    let json = round_trip(&capabilities);
    assert!(json.get("background").is_none());
    assert_eq!(
        capabilities.validate(headquarter_protocol::Platform::Linux),
        Ok(())
    );
}

#[test]
fn background_limits_are_android_only() {
    use headquarter_protocol::{Background, Bucket, Invalid, Platform};

    let capabilities = Capabilities {
        agent: "0.1.0".to_owned(),
        supported: BTreeSet::from([CapabilityId::AgentUpdate]),
        policy: DevicePolicy {
            read_only: false,
            unavailable: BTreeSet::from([FieldId::Lock]),
            fields: BTreeSet::from([FieldId::Hostname]),
            capabilities: BTreeSet::new(),
            ..Default::default()
        },
        background: Some(Background {
            bucket: Bucket::Restricted,
            exempt: false,
        }),
        sent: 9,
    };
    let json = round_trip(&capabilities);
    assert_eq!(
        json["background"],
        json!({ "bucket": "restricted", "exempt": false })
    );
    assert_eq!(capabilities.validate(Platform::Android), Ok(()));
    assert_eq!(
        capabilities.validate(Platform::Linux),
        Err(Invalid::Background(Platform::Linux))
    );
}

#[test]
fn report() {
    let report = Report {
        samples: vec![Sample {
            time: 1,
            values: BTreeMap::from([
                (FieldId::Hostname, Value::Text("router".to_owned())),
                (FieldId::Cpu, Value::Number(12.5)),
                (FieldId::Dns, Value::List(vec!["9.9.9.9".to_owned()])),
                (
                    FieldId::Disk,
                    Value::Gauges(BTreeMap::from([("/".to_owned(), 40.0)])),
                ),
                (
                    FieldId::Hosts,
                    Value::Records(vec![BTreeMap::from([
                        ("name".to_owned(), "nas".to_owned()),
                        ("address".to_owned(), "10.0.0.2".to_owned()),
                    ])]),
                ),
            ]),
        }],
        sent: 2,
    };
    let json = round_trip(&report);
    assert_eq!(json["samples"][0]["values"]["health.cpu"], 12.5);
    assert_eq!(
        json["samples"][0]["values"]["health.disk"],
        json!({ "/": 40.0 })
    );
    assert_eq!(report.validate(), Ok(()));
}

#[test]
fn every_action_round_trips_through_a_command() {
    let actions = [
        Action::AgentUpdate(Update {
            version: "0.2.0".to_owned(),
        }),
        Action::DnsServers(DnsServers {
            servers: vec![
                "9.9.9.9".parse().expect("address"),
                "2620:fe::fe".parse().expect("address"),
            ],
        }),
        Action::HostsEntries(HostChange::Put {
            name: "nas.lan".to_owned(),
            address: "10.0.0.2".parse().expect("address"),
        }),
        Action::HostsEntries(HostChange::Remove {
            name: "nas.lan".to_owned(),
        }),
        Action::RoutesStatic(RouteChange::Put {
            target: "10.8.0.0/24".parse().expect("network"),
            gateway: "10.0.0.1".parse().expect("address"),
            interface: Some("wg0".to_owned()),
        }),
        Action::RoutesStatic(RouteChange::Remove {
            target: "10.8.0.0/24".parse().expect("network"),
        }),
        Action::TailnetRefresh(Refresh {}),
    ];
    for action in actions {
        let command = round_trip(&Command::new(Uuid::from_u128(3), &action));
        let command: Command = serde_json::from_value(command).expect("command");
        assert_eq!(
            command.action(headquarter_protocol::Platform::OpenWrt),
            Ok(action)
        );
    }
}

#[test]
fn results() {
    let results = Results {
        results: vec![
            CommandResult {
                id: Uuid::from_u128(4),
                outcome: Outcome::Applied,
            },
            CommandResult {
                id: Uuid::from_u128(5),
                outcome: Outcome::Failed {
                    reason: "uci commit failed".to_owned(),
                },
            },
            CommandResult {
                id: Uuid::from_u128(6),
                outcome: Outcome::Refused {
                    reason: Refusal::OwnerOff,
                },
            },
        ],
        sent: 3,
    };
    let json = round_trip(&results);
    assert_eq!(
        json["results"][2],
        json!({ "id": Uuid::from_u128(6), "outcome": "refused", "reason": "policy.owner_off" })
    );
    assert_eq!(
        json["results"][0],
        json!({ "id": Uuid::from_u128(4), "outcome": "applied" })
    );
    assert_eq!(results.validate(), Ok(()));
    let applied = CommandResult {
        id: Uuid::from_u128(7),
        outcome: Outcome::Applied,
    };
    let full = Results {
        results: vec![applied.clone(); MAX_RESULTS],
        sent: 3,
    };
    assert_eq!(full.validate(), Ok(()));
    let over = Results {
        results: vec![applied; MAX_RESULTS + 1],
        sent: 3,
    };
    assert_eq!(over.validate(), Err(Invalid::TooMany("results")));
}

#[test]
fn version_mismatch() {
    let json = round_trip(&VersionMismatch { version: 1 });
    assert_eq!(json, json!({ "version": 1 }));
}
