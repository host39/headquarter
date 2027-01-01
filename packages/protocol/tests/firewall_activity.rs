#![cfg(feature = "firewall-activity")]

use headquarter_protocol::firewall_activity::{
    ActivityFilter, ActivityKind, ActivityProjection, ActivityQuery, ActivityViewId,
    FirewallActivityOffer, FirewallActivityReply, InvalidActivityReply, MAX_ACTIVITY_REPLY_BYTES,
    MAX_ACTIVITY_ROWS, MAX_ACTIVITY_SEARCH_BYTES,
};
use headquarter_protocol::{FirewallRead, Invalid, Secret};
use serde_json::{Value, json};

const NONCE: Secret = Secret([2; 16]);
const VIEW: ActivityViewId = ActivityViewId::new([1; 16]);
const PROJECTION: ActivityProjection = ActivityProjection::Redacted;

fn offer(query: ActivityQuery) -> FirewallActivityOffer {
    FirewallActivityOffer {
        read: FirewallRead {
            nonce: NONCE,
            budget_ms: FirewallRead::MAX_BUDGET_MS,
        },
        view: VIEW,
        query,
        replay: false,
    }
}

fn start(search: Option<String>) -> FirewallActivityOffer {
    offer(ActivityQuery::Start {
        filter: ActivityFilter {
            kind: Some(ActivityKind::Blocked),
            search,
        },
        projection: PROJECTION,
        limit: MAX_ACTIVITY_ROWS,
    })
}

fn reply(result: Value) -> FirewallActivityReply {
    serde_json::from_value(json!({"nonce":NONCE, "view":VIEW, "result":result, "sent":7})).unwrap()
}

fn blocked(id: &str) -> Value {
    json!({"id":id,"kind":"blocked","target":{"kind":"application","id":"/opt/web"},
        "first":100,"last":110,"count":3,"reason":"sites"})
}

fn page(entries: Value, has_older: bool, can_read_changes: bool) -> Value {
    json!({"state":"page","activity":{"generation":"daemon:activity:12","entries":entries,
        "has_older":has_older,"can_read_changes":can_read_changes}})
}

fn changes(upserts: Value, deleted: Value, has_more: bool) -> Value {
    json!({"state":"changes","activity":{"generation":"daemon:activity:12",
        "upserts":upserts,"deleted":deleted,"has_more":has_more}})
}

#[test]
fn offers_use_a_separate_view_id_and_carry_only_the_next_operation() {
    let search = "é".repeat(MAX_ACTIVITY_SEARCH_BYTES / 2);
    let mut initial = start(Some(search.clone()));
    assert_eq!(initial.validate(), Ok(()));
    let serialized = serde_json::to_value(&initial).unwrap();
    assert_eq!(
        serialized,
        json!({"read":{"nonce":NONCE,"budget_ms":FirewallRead::MAX_BUDGET_MS}, "view":VIEW,
            "query":{"op":"start","projection":"redacted","filter":{"kind":"blocked",
                "search":search}, "limit":MAX_ACTIVITY_ROWS}})
    );
    assert!(serde_json::from_value::<FirewallActivityOffer>(serialized.clone()).is_ok());
    let mut invalid_id = serialized.clone();
    invalid_id["view"] = json!("short");
    assert!(serde_json::from_value::<FirewallActivityOffer>(invalid_id).is_err());
    assert_eq!(
        start(Some(format!("{search}a"))).validate(),
        Err(Invalid::Range("activity search"))
    );
    initial.view = ActivityViewId::new(NONCE.0);
    assert_eq!(initial.validate(), Err(Invalid::Range("activity view id")));
    initial.view = VIEW;
    initial.read.budget_ms = 0;
    assert_eq!(initial.validate(), Err(Invalid::Range("budget_ms")));

    for (query, expected) in [
        (
            ActivityQuery::OlderPage { limit: 1 },
            json!({"op":"older_page","limit":1}),
        ),
        (
            ActivityQuery::Incremental { limit: 2 },
            json!({"op":"incremental","limit":2}),
        ),
        (ActivityQuery::Close {}, json!({"op":"close"})),
    ] {
        let next = offer(query);
        assert_eq!(next.validate(), Ok(()));
        assert_eq!(serde_json::to_value(next).unwrap()["query"], expected);
    }
    for query in [
        json!({"op":"older_page","limit":1,"cursor":"socket cursor"}),
        json!({"op":"incremental","limit":1,"filter":{"search":"replacement"}}),
        json!({"op":"close","session":"socket session"}),
        json!({"op":"clear_activity"}),
    ] {
        let mut bad = serialized.clone();
        bad["query"] = query.clone();
        assert!(
            serde_json::from_value::<FirewallActivityOffer>(bad).is_err(),
            "{query}"
        );
    }
    assert_eq!(
        offer(ActivityQuery::OlderPage { limit: 0 }).validate(),
        Err(Invalid::Range("activity page limit"))
    );
    assert_eq!(
        offer(ActivityQuery::Incremental {
            limit: MAX_ACTIVITY_ROWS + 1
        })
        .validate(),
        Err(Invalid::Range("activity page limit"))
    );
}

#[test]
fn replies_match_the_offer_and_distinguish_older_pages_incremental_reads_and_closure() {
    let start = start(None);
    let older = offer(ActivityQuery::OlderPage { limit: 2 });
    let incremental = offer(ActivityQuery::Incremental { limit: 2 });
    let close = offer(ActivityQuery::Close {});
    let first = reply(page(json!([blocked("27")]), true, true));
    assert_eq!(first.validate_for(&start, PROJECTION), Ok(()));
    assert_eq!(
        first.validate_for(&older, PROJECTION),
        Err(InvalidActivityReply::Mismatched)
    );
    let older_page = reply(page(json!([blocked("25")]), false, false));
    assert_eq!(older_page.validate_for(&older, PROJECTION), Ok(()));
    let batch = reply(changes(json!([blocked("27")]), json!(["25"]), false));
    assert_eq!(batch.validate_for(&incremental, PROJECTION), Ok(()));
    assert_eq!(
        batch.validate_for(&older, PROJECTION),
        Err(InvalidActivityReply::Mismatched)
    );
    assert_eq!(
        reply(changes(json!([]), json!([]), true)).validate_for(&incremental, PROJECTION),
        Ok(())
    );
    let mut closed = reply(json!({"state":"closed"}));
    assert_eq!(closed.validate_for(&close, PROJECTION), Ok(()));
    assert_eq!(
        closed.validate_for(&incremental, PROJECTION),
        Err(InvalidActivityReply::Mismatched)
    );
    closed.view = ActivityViewId::new([3; 16]);
    assert_eq!(
        closed.validate_for(&close, PROJECTION),
        Err(InvalidActivityReply::Mismatched)
    );
    closed.view = VIEW;
    closed.nonce = Secret([3; 16]);
    assert_eq!(
        closed.validate_for(&close, PROJECTION),
        Err(InvalidActivityReply::Mismatched)
    );

    for state in ["cursor_reset", "denied", "unsupported", "unavailable"] {
        let result = reply(json!({"state":state}));
        assert_eq!(result.validate_for(&incremental, PROJECTION), Ok(()));
        assert_eq!(
            serde_json::to_value(result).unwrap()["result"],
            json!({"state":state})
        );
    }
}

#[test]
fn reply_admission_enforces_projection_row_limits_and_unique_ids() {
    let start = start(None);
    let incremental = offer(ActivityQuery::Incremental { limit: 2 });
    let mut sensitive = blocked("27");
    sensitive["destination"] = json!("203.0.113.8");
    sensitive["domain"] = json!("example.test");
    let data = reply(page(json!([sensitive.clone()]), false, true));
    assert_eq!(
        data.validate_for(&start, PROJECTION),
        Err(InvalidActivityReply::Projection)
    );
    assert_eq!(
        data.validate_for(&start, ActivityProjection::WithDestinations),
        Err(InvalidActivityReply::Projection)
    );
    let with_destinations = offer(ActivityQuery::Start {
        filter: ActivityFilter::default(),
        projection: ActivityProjection::WithDestinations,
        limit: 1,
    });
    assert_eq!(
        data.validate_for(&with_destinations, ActivityProjection::WithDestinations),
        Ok(())
    );
    assert_eq!(
        reply(changes(json!([sensitive]), json!([]), true)).validate_for(&incremental, PROJECTION),
        Err(InvalidActivityReply::Projection)
    );
    assert_eq!(
        reply(changes(json!([blocked("27")]), json!(["27"]), false))
            .validate_for(&incremental, PROJECTION),
        Err(InvalidActivityReply::Invalid)
    );
    assert_eq!(
        reply(changes(json!([blocked("27")]), json!(["25", "26"]), false))
            .validate_for(&incremental, PROJECTION),
        Err(InvalidActivityReply::Oversized)
    );
    assert_eq!(
        reply(page(json!([]), true, false)).validate_for(&start, PROJECTION),
        Err(InvalidActivityReply::Invalid)
    );
}

#[test]
fn callback_codecs_bound_the_complete_json_and_omit_absent_destination_details() {
    let data = reply(page(
        json!([blocked("27"), {"id":"26","kind":"change","change":"firewall_on",
            "first":97,"last":98,"count":2}]),
        false,
        true,
    ));
    let body = data.to_wire().unwrap();
    let decoded = FirewallActivityReply::from_wire(&body).unwrap();
    assert_eq!(decoded.validate_for(&start(None), PROJECTION), Ok(()));
    let wire: Value = serde_json::from_slice(&body).unwrap();
    let traffic = wire["result"]["activity"]["entries"][0]
        .as_object()
        .unwrap();
    assert!(!traffic.contains_key("destination"));
    assert!(!traffic.contains_key("domain"));
    assert!(!traffic.contains_key("incarnation"));
    assert!(
        reply(page(json!([]), false, false))
            .to_wire()
            .unwrap()
            .len()
            < MAX_ACTIVITY_REPLY_BYTES
    );
    assert_eq!(
        FirewallActivityReply::from_wire(&vec![b' '; MAX_ACTIVITY_REPLY_BYTES + 1]).err(),
        Some(InvalidActivityReply::Oversized)
    );
    let mut oversized = blocked("27");
    oversized["target"]["id"] = json!("x".repeat(MAX_ACTIVITY_REPLY_BYTES));
    assert_eq!(
        reply(page(json!([oversized]), false, false))
            .to_wire()
            .err(),
        Some(InvalidActivityReply::Oversized)
    );
}

#[test]
fn only_complete_opted_in_first_pages_and_their_replays_carry_proof() {
    use headquarter_protocol::firewall_activity::ActivityCacheStamp;
    use headquarter_protocol::firewall_policy::PolicyCacheSettings;

    let stamp = ActivityCacheStamp {
        device: "palladium:one".to_owned(),
        grant_generation: "grants:4".to_owned(),
        cache: PolicyCacheSettings {
            enabled: true,
            generation: "cache:6".to_owned(),
            status_ttl_seconds: 0,
            rules_ttl_seconds: 0,
            activity_ttl_seconds: 30,
            max_memory_mb: 1,
        },
        activity_generation: "daemon:activity:12".to_owned(),
        activity_sequence: "19".to_owned(),
    };
    let mut initial = start(None);
    let mut history = reply(page(json!([blocked("27")]), false, true));
    assert!(
        serde_json::to_value(&history)
            .unwrap()
            .get("cache_proof")
            .is_none()
    );
    history.cache_proof = Some(stamp.clone());
    assert!(history.validate_for(&initial, PROJECTION).is_err());
    initial.replay = true;
    assert_eq!(history.validate_for(&initial, PROJECTION), Ok(()));
    for (has_older, can_read_changes) in [(true, true), (false, false)] {
        let mut history = reply(page(json!([blocked("27")]), has_older, can_read_changes));
        history.cache_proof = Some(stamp.clone());
        assert!(history.validate_for(&initial, PROJECTION).is_err());
    }
    let mut repeat = offer(ActivityQuery::RepeatFirst {});
    assert!(repeat.validate().is_err());
    repeat.replay = true;
    assert_eq!(repeat.validate(), Ok(()));
    let wire = serde_json::to_value(&repeat).unwrap();
    assert_eq!(wire["replay"], true);
    assert_eq!(wire["query"], json!({"op":"repeat_first"}));
    let mut invalid_query = wire;
    invalid_query["query"]["limit"] = json!(1);
    assert!(serde_json::from_value::<FirewallActivityOffer>(invalid_query).is_err());

    let mut unchanged = reply(json!({"state":"unchanged"}));
    assert!(unchanged.validate_for(&repeat, PROJECTION).is_err());
    unchanged.cache_proof = Some(stamp.clone());
    assert_eq!(unchanged.validate_for(&repeat, PROJECTION), Ok(()));
    assert!(unchanged.validate_for(&initial, PROJECTION).is_err());
    assert!(history.validate_for(&repeat, PROJECTION).is_err());
    let mut wrong_generation = stamp.clone();
    wrong_generation.activity_generation = "daemon:activity:wrong".to_owned();
    history.cache_proof = Some(wrong_generation);
    assert!(history.validate_for(&initial, PROJECTION).is_err());

    let edits: [fn(&mut ActivityCacheStamp); 5] = [
        |stamp| stamp.cache.enabled = false,
        |stamp| stamp.cache.activity_ttl_seconds = 0,
        |stamp| stamp.cache.max_memory_mb = u64::MAX,
        |stamp| stamp.device = "x".repeat(257),
        |stamp| stamp.activity_sequence = "18446744073709551616".to_owned(),
    ];
    for edit in edits {
        let mut unusable = stamp.clone();
        edit(&mut unusable);
        unchanged.cache_proof = Some(unusable);
        assert!(unchanged.validate_for(&repeat, PROJECTION).is_err());
    }
}
