#![cfg(feature = "firewall-policy-cache")]

use headquarter_protocol::firewall_policy::{
    FirewallPolicyReply, FirewallPolicyResult, PolicyCacheProof, PolicyCacheSettings,
    PolicyCacheStamp, PolicyConditional, PolicyRevisions, PolicySnapshot,
};
use headquarter_protocol::{
    FirewallRead, LivePoll, LivePollAnswer, Poll, PollAnswer, Secret, State,
};
use serde_json::json;

const NONCE: Secret = Secret([2; 16]);

fn stamp() -> PolicyCacheStamp {
    PolicyCacheStamp {
        device: "palladium:device".to_owned(),
        grant_generation: "epoch:grants:4".to_owned(),
        cache: PolicyCacheSettings {
            enabled: true,
            generation: "cache:1".to_owned(),
            status_ttl_seconds: 300,
            rules_ttl_seconds: 900,
            activity_ttl_seconds: 600,
            max_memory_mb: 64,
        },
        revisions: PolicyRevisions {
            rules_revision: "rules:2".to_owned(),
            status_revision: "status:5".to_owned(),
            inventory_revision: Some("inventory:6".to_owned()),
        },
    }
}

fn reply(result: FirewallPolicyResult, stamp: Option<PolicyCacheStamp>) -> FirewallPolicyReply {
    FirewallPolicyReply {
        nonce: NONCE,
        result,
        sent: 7,
        proof: stamp.map(|stamp| PolicyCacheProof {
            version: PolicyCacheProof::VERSION,
            stamp,
        }),
    }
}

#[test]
fn conditional_offer_and_proof_extend_the_existing_policy_bytes_only_when_requested() {
    let poll = Poll {
        settings: 2,
        wait: Some(5),
        sent: 6,
    };
    let mut extended: LivePoll =
        serde_json::from_value(serde_json::to_value(poll).unwrap()).unwrap();
    assert!(!extended.firewall_policy_conditional);
    assert_eq!(
        serde_json::to_vec(&extended).unwrap(),
        serde_json::to_vec(&poll).unwrap()
    );
    extended.firewall_policy = true;
    extended.firewall_policy_conditional = true;
    assert_eq!(
        serde_json::to_value(extended).unwrap()["firewall_policy_conditional"],
        true
    );

    let answer = PollAnswer {
        state: State::Active,
        settings: 2,
        rotate: false,
        commands: vec![],
    };
    let read = FirewallRead {
        nonce: NONCE,
        budget_ms: 2_000,
    };
    let basic = LivePollAnswer {
        answer: answer.clone(),
        firewall_status: None,
        firewall_status_conditional: None,
        firewall_policy: Some(read),
        firewall_policy_preview: None,
        firewall_policy_conditional: None,
        #[cfg(feature = "firewall-activity")]
        firewall_activity: None,
    };
    let wire = serde_json::to_value(&basic).unwrap();
    assert_eq!(
        wire["firewall_policy"],
        json!({"nonce":NONCE,"budget_ms":2000})
    );
    assert!(wire.get("firewall_policy_conditional").is_none());
    let query = PolicyConditional {
        known: None,
        with_destinations: false,
    };
    let offered = serde_json::to_value(LivePollAnswer {
        firewall_policy_conditional: Some(query),
        ..basic
    })
    .unwrap();
    assert_eq!(offered["firewall_policy_conditional"], json!({}));
    assert_eq!(
        serde_json::from_value::<PollAnswer>(offered).unwrap(),
        answer
    );

    let old = format!(r#"{{"nonce":"{NONCE}","result":{{"state":"denied"}},"sent":7}}"#);
    let decoded: FirewallPolicyReply = serde_json::from_str(&old).unwrap();
    assert!(decoded.proof.is_none());
    assert_eq!(serde_json::to_string(&decoded).unwrap(), old);
}

#[test]
fn unchanged_proof_must_match_the_known_cache_and_protocol_version() {
    let stamp = stamp();
    let mut known = PolicyConditional {
        known: Some(stamp.clone()),
        with_destinations: false,
    };
    let mut reuse = reply(FirewallPolicyResult::Unchanged, Some(stamp.clone()));
    assert!(reuse.validate_cache_proof(Some(&known)));
    assert!(!reuse.validate_cache_proof(None));
    assert!(!reuse.validate_cache_proof(Some(&PolicyConditional {
        known: None,
        with_destinations: false
    })));
    assert!(!reply(FirewallPolicyResult::Unchanged, None).validate_cache_proof(Some(&known)));
    known.known.as_mut().unwrap().cache.max_memory_mb -= 1;
    assert!(!reuse.validate_cache_proof(Some(&known)));
    known.known = Some(stamp);
    reuse.proof.as_mut().unwrap().version += 1;
    assert!(!reuse.validate_cache_proof(Some(&known)));
}

#[test]
fn destination_reply_requires_the_requested_projection_and_coherent_sites() {
    let mut snapshot = json!({
        "revisions":stamp().revisions, "policy_version":2, "saved_policy_version":2,
        "with_destinations":true, "workloads":[],
        "rules":[{"target":{"kind":"application","id":"/opt/web"},"saved_mode":"limit",
            "effective_mode":"allow","coverage":"active","pending":true,
            "destinations":{"saved_sites":["saved.test"],"effective_sites":[],"saved_skip_exit":false}}]
    });
    let full: PolicySnapshot = serde_json::from_value(snapshot.clone()).unwrap();
    assert!(full.validate().is_ok());
    let result = reply(FirewallPolicyResult::Available(full), None);
    assert!(!result.validate_cache_proof(None));
    assert!(result.validate_cache_proof(Some(&PolicyConditional {
        known: None,
        with_destinations: true,
    })));

    snapshot["rules"][0]["destinations"]["effective_sites"] = json!(["unexpected.test"]);
    let invalid: PolicySnapshot = serde_json::from_value(snapshot).unwrap();
    assert!(invalid.validate().is_err());
}

#[test]
fn image_policy_preserves_projection_and_rejects_duplicate_repositories() {
    let rule = json!({"repository":"docker.io/library/nginx","saved_mode":"limit",
        "pending":false,"saved_sites":["fixture.test"]});
    let snapshot = json!({
        "revisions":stamp().revisions, "policy_version":2, "saved_policy_version":2,
        "with_destinations":true, "workloads":[], "rules":[], "image_rules":[rule]
    });
    let decode = |snapshot| serde_json::from_value::<PolicySnapshot>(snapshot).unwrap();
    assert!(decode(snapshot.clone()).validate().is_ok());

    let mut redacted = snapshot.clone();
    redacted["with_destinations"] = json!(false);
    assert!(decode(redacted).validate().is_err());

    let mut duplicate = snapshot;
    duplicate["image_rules"] = json!([rule, rule]);
    assert!(decode(duplicate).validate().is_err());
}

#[test]
fn a_full_reply_can_carry_only_a_coherent_usable_proof() {
    let stamp = stamp();
    let condition = PolicyConditional {
        known: None,
        with_destinations: false,
    };
    let snapshot = PolicySnapshot {
        revisions: stamp.revisions.clone(),
        policy_version: 2,
        saved_policy_version: 2,
        with_destinations: false,
        rules: vec![],
        workloads: vec![],
        image_rules: vec![],
    };
    let mut full = reply(
        FirewallPolicyResult::Available(snapshot),
        Some(stamp.clone()),
    );
    assert!(full.validate_cache_proof(Some(&condition)));
    assert!(!full.validate_cache_proof(None));
    full.proof
        .as_mut()
        .unwrap()
        .stamp
        .revisions
        .inventory_revision = None;
    assert!(!full.validate_cache_proof(Some(&condition)));
    full.proof = None;
    assert!(full.validate_cache_proof(Some(&condition)));
    assert!(
        !reply(FirewallPolicyResult::Denied, Some(stamp.clone()))
            .validate_cache_proof(Some(&condition))
    );

    let invalidate: [fn(&mut PolicyCacheStamp); 6] = [
        |stamp| stamp.cache.enabled = false,
        |stamp| stamp.cache.rules_ttl_seconds = 0,
        |stamp| stamp.cache.activity_ttl_seconds = u64::MAX,
        |stamp| stamp.cache.max_memory_mb = 0,
        |stamp| stamp.cache.max_memory_mb = u64::MAX,
        |stamp| stamp.cache.generation.clear(),
    ];
    for invalidate in invalidate {
        let mut unusable = stamp.clone();
        invalidate(&mut unusable);
        assert!(!unusable.can_reuse());
    }
}
