#![cfg(feature = "firewall-policy-cache")]

use headquarter_protocol::firewall_policy::PolicyCacheSettings;
use headquarter_protocol::firewall_status::{StatusCacheStamp, StatusConditional};
use headquarter_protocol::{
    FirewallRead, FirewallStatus, FirewallStatusReply, FirewallStatusResult, LivePoll,
    LivePollAnswer, Poll, PollAnswer, Secret,
};
use serde_json::json;

fn stamp() -> StatusCacheStamp {
    StatusCacheStamp {
        device: "palladium:one".to_owned(),
        grant_generation: "grants:4".to_owned(),
        cache: PolicyCacheSettings {
            enabled: true,
            generation: "cache:6".to_owned(),
            status_ttl_seconds: 30,
            rules_ttl_seconds: 0,
            activity_ttl_seconds: 0,
            max_memory_mb: 1,
        },
        status_revision: "status:7".to_owned(),
    }
}

fn reply(
    result: FirewallStatusResult,
    cache_proof: Option<StatusCacheStamp>,
) -> FirewallStatusReply {
    FirewallStatusReply {
        nonce: Secret([42; 16]),
        result,
        sent: 2,
        cache_proof,
    }
}

#[test]
fn conditional_status_poll_is_additive() {
    let old = r#"{"settings":1,"wait":5,"sent":2,"firewall_status":true}"#;
    let mut poll: LivePoll = serde_json::from_str(old).unwrap();
    assert!(!poll.firewall_status_conditional);
    assert_eq!(
        serde_json::to_value(poll).unwrap(),
        serde_json::from_str::<serde_json::Value>(old).unwrap()
    );
    poll.firewall_status_conditional = true;
    let decoded = serde_json::to_value(poll).unwrap();
    assert_eq!(decoded["firewall_status_conditional"], true);
    assert_eq!(serde_json::from_value::<Poll>(decoded).unwrap(), poll.poll);

    let old = r#"{"state":"active","settings":2,"commands":[]}"#;
    let answer: LivePollAnswer = serde_json::from_str(old).unwrap();
    assert!(answer.firewall_status_conditional.is_none());
    let offer = LivePollAnswer {
        firewall_status: Some(FirewallRead {
            nonce: Secret([42; 16]),
            budget_ms: 100,
        }),
        firewall_status_conditional: Some(StatusConditional {
            known: Some(stamp()),
        }),
        ..answer
    };
    let extensions = serde_json::to_value(&offer).unwrap();
    assert_eq!(
        serde_json::from_value::<LivePollAnswer>(extensions.clone()).unwrap(),
        offer
    );
    assert_eq!(
        serde_json::from_value::<PollAnswer>(extensions).unwrap(),
        offer.answer
    );
}

#[test]
fn status_replies_require_a_current_matching_proof_for_unchanged() {
    let mut stamp = stamp();
    let known = StatusConditional {
        known: Some(stamp.clone()),
    };
    let full = StatusConditional { known: None };
    let available = || {
        FirewallStatusResult::Available(
            FirewallStatus::new(true, false, "status:7".to_owned()).unwrap(),
        )
    };
    let unchanged = || reply(FirewallStatusResult::Unchanged, Some(stamp.clone()));

    assert!(unchanged().validate_cache_proof(Some(&known)));
    assert!(!unchanged().validate_cache_proof(Some(&full)));
    assert!(!unchanged().validate_cache_proof(None));
    assert!(!reply(FirewallStatusResult::Unchanged, None).validate_cache_proof(Some(&known)));
    assert!(reply(available(), Some(stamp.clone())).validate_cache_proof(Some(&full)));
    assert!(!reply(available(), Some(stamp.clone())).validate_cache_proof(None));
    assert!(
        !reply(FirewallStatusResult::Denied, Some(stamp.clone())).validate_cache_proof(Some(&full))
    );
    let legacy = reply(available(), None);
    assert!(legacy.validate_cache_proof(None));
    let wire = serde_json::to_value(&legacy).unwrap();
    assert!(wire.get("cache_proof").is_none());
    assert_eq!(
        serde_json::from_value::<FirewallStatusReply>(wire).unwrap(),
        legacy
    );
    stamp.status_revision = "status:8".to_owned();
    assert!(!reply(available(), Some(stamp)).validate_cache_proof(Some(&full)));
}

#[test]
fn status_stamp_bounds_and_disables_reuse() {
    let edits: [fn(&mut StatusCacheStamp); 6] = [
        |stamp| stamp.device = "x".repeat(257),
        |stamp| stamp.grant_generation.push('\n'),
        |stamp| stamp.cache.enabled = false,
        |stamp| stamp.cache.status_ttl_seconds = 0,
        |stamp| stamp.cache.max_memory_mb = u64::MAX,
        |stamp| stamp.status_revision = "bad/revision".to_owned(),
    ];
    for edit in edits {
        let mut stamp = stamp();
        edit(&mut stamp);
        assert!(!stamp.can_reuse());
        let reply = reply(FirewallStatusResult::Unchanged, Some(stamp.clone()));
        assert!(!reply.validate_cache_proof(Some(&StatusConditional { known: Some(stamp) })));
    }
    let mut wire =
        serde_json::to_value(reply(FirewallStatusResult::Unchanged, Some(stamp()))).unwrap();
    wire["cache_proof"]["status_revision"] = json!("x".repeat(129));
    assert!(serde_json::from_value::<FirewallStatusReply>(wire).is_err());
}
