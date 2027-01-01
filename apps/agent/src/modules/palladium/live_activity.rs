//! Activity state owned by a single enrolled hub connection.

use std::collections::HashMap;
use std::path::Path;
use std::time::{Duration, Instant};

use headquarter_protocol::firewall_activity::{
    ACTIVITY_VIEW_SECONDS, ActivityCacheStamp, ActivityChangePage, ActivityFilter as OwnedFilter,
    ActivityHistoryPage, ActivityProjection, ActivityQuery, ActivityViewId, FirewallActivityOffer,
    FirewallActivityReply, FirewallActivityResult as Reply, InvalidActivityReply,
};

use crate::modules::palladium::activity::{
    ActivityChangesCursor, ActivityPage, ActivityPageCursor, ActivityView,
};
use crate::modules::palladium::{ActivityFilter, ReadError};
use crate::system::now;

const MAX_VIEWS: usize = 8;
const VIEW_LIFETIME: Duration = Duration::from_secs(ACTIVITY_VIEW_SECONDS);
/// Cleanup must not hold up the agent loop even when the daemon has stopped responding.
const CLOSE_BUDGET: Duration = Duration::from_millis(50);

struct LiveView {
    view: ActivityView,
    projection: ActivityProjection,
    expires: Instant,
    older: Option<ActivityPageCursor>,
    changes: Option<ActivityChangesCursor>,
    replay: Option<FirstPageReplay>,
}

struct FirstPageReplay {
    stamp: ActivityCacheStamp,
    expires: Instant,
}

type ResultWithProof = (Reply, Option<ActivityCacheStamp>);

#[derive(Default)]
pub(crate) struct ActivityViews {
    views: HashMap<ActivityViewId, LiveView>,
}

impl ActivityViews {
    pub(crate) fn next_expiry(&self) -> Option<Instant> {
        self.views.values().map(|view| view.expires).min()
    }

    pub(crate) fn expire(&mut self, now: Instant) {
        let deadline = Instant::now() + CLOSE_BUDGET;
        // Remove first so even an unresponsive daemon cannot leave a locally usable view.
        for (_, view) in self.views.extract_if(|_, view| view.expires <= now) {
            end(view.view, deadline);
        }
    }

    pub(crate) fn clear(&mut self) {
        let deadline = Instant::now() + CLOSE_BUDGET;
        for (_, view) in self.views.drain() {
            end(view.view, deadline);
        }
    }

    pub(crate) fn callback(
        &mut self,
        path: &Path,
        offer: &FirewallActivityOffer,
        deadline: Instant,
    ) -> Option<Vec<u8>> {
        offer.validate().ok()?;
        self.expire(Instant::now());
        let projection = match &offer.query {
            ActivityQuery::Start { projection, .. } => *projection,
            _ => self
                .views
                .get(&offer.view)
                .map_or(ActivityProjection::Redacted, |view| view.projection),
        };
        let (mut result, mut cache_proof) = self.execute(path, offer, deadline);
        if self
            .views
            .get(&offer.view)
            .is_some_and(|view| view.expires <= Instant::now())
        {
            self.discard(offer.view, deadline);
            result = Reply::CursorReset;
            cache_proof = None;
        }
        let mut reply = FirewallActivityReply {
            nonce: offer.read.nonce,
            view: offer.view,
            result,
            sent: now(),
            cache_proof,
        };
        let body = match encode_reply(&mut reply, offer, projection) {
            Ok(body) => body,
            Err(error) => {
                self.discard(offer.view, deadline);
                reply.cache_proof = None;
                reply.result = match error {
                    InvalidActivityReply::Oversized => Reply::Oversized,
                    InvalidActivityReply::Projection => Reply::Denied,
                    InvalidActivityReply::Invalid | InvalidActivityReply::Mismatched => {
                        Reply::Incompatible
                    }
                };
                reply.to_wire().ok()?
            }
        };
        if Instant::now() >= deadline {
            self.discard(offer.view, deadline);
            return None;
        }
        Some(body)
    }

    fn execute(
        &mut self,
        path: &Path,
        offer: &FirewallActivityOffer,
        deadline: Instant,
    ) -> ResultWithProof {
        if let ActivityQuery::Start {
            filter,
            projection,
            limit,
        } = &offer.query
        {
            if self.discard(offer.view, deadline) {
                return (Reply::CursorReset, None);
            }
            if self.views.len() == MAX_VIEWS {
                return (Reply::Unavailable, None);
            }
            return match LiveView::start(path, filter, *projection, *limit, offer.replay, deadline)
            {
                Ok((view, page)) => {
                    let stamp = view.replay.as_ref().map(|replay| replay.stamp.clone());
                    self.views.insert(offer.view, view);
                    (Reply::Page(page), stamp)
                }
                Err(error) => (read_error(error), None),
            };
        }

        let Some(mut view) = self.views.remove(&offer.view) else {
            return (Reply::CursorReset, None);
        };
        if matches!(offer.query, ActivityQuery::Close {}) {
            return (
                view.view
                    .close(deadline)
                    .map_or_else(read_error, |()| Reply::Closed),
                None,
            );
        }
        if matches!(offer.query, ActivityQuery::RepeatFirst {}) {
            return match view.repeat_first(deadline) {
                Ok(stamp) => {
                    self.views.insert(offer.view, view);
                    (Reply::Unchanged, Some(stamp))
                }
                Err(error) => {
                    end(view.view, deadline);
                    let result = if error == ReadError::PermissionDenied {
                        Reply::Denied
                    } else {
                        Reply::CursorReset
                    };
                    (result, None)
                }
            };
        }

        // Even an empty incremental result completes an advancement of the view.
        view.replay = None;
        match view.advance(&offer.query, deadline) {
            Ok(result) => {
                self.views.insert(offer.view, view);
                (result, None)
            }
            Err(error) => {
                end(view.view, deadline);
                (read_error(error), None)
            }
        }
    }

    fn discard(&mut self, id: ActivityViewId, deadline: Instant) -> bool {
        let Some(view) = self.views.remove(&id) else {
            return false;
        };
        end(view.view, deadline);
        true
    }
}

impl Drop for ActivityViews {
    fn drop(&mut self) {
        self.clear();
    }
}

impl LiveView {
    fn start(
        path: &Path,
        filter: &OwnedFilter,
        projection: ActivityProjection,
        limit: u16,
        replay: bool,
        deadline: Instant,
    ) -> Result<(Self, ActivityHistoryPage), ReadError> {
        let started = Instant::now();
        let expires = started + VIEW_LIFETIME;
        let filter = (filter.kind.is_some() || filter.search.is_some()).then_some(ActivityFilter {
            kind: filter.kind,
            search: filter.search.as_deref(),
        });
        let (view, before) =
            ActivityView::open_for_offer(path, filter, projection, replay, deadline.min(expires))?;
        let page = match view.read_page(None, limit, deadline.min(expires)) {
            Ok(page) => page,
            Err(error) => {
                end(view, deadline);
                return Err(error);
            }
        };
        let replay = match first_page_replay(&view, &page, before, started, deadline.min(expires)) {
            Ok(replay) => replay,
            Err(error) => {
                end(view, deadline);
                return Err(error);
            }
        };
        let (payload, older, changes) = history_page(page);
        Ok((
            Self {
                view,
                projection,
                expires,
                older,
                changes,
                replay,
            },
            payload,
        ))
    }

    fn repeat_first(&self, deadline: Instant) -> Result<ActivityCacheStamp, ReadError> {
        let replay = self.replay.as_ref().ok_or(ReadError::CursorReset)?;
        let cursor = self.changes.as_ref().ok_or(ReadError::CursorReset)?;
        if replay.expires <= Instant::now() {
            return Err(ReadError::CursorReset);
        }
        self.view
            .verify_replay(cursor, &replay.stamp, deadline.min(replay.expires))?;
        Ok(replay.stamp.clone())
    }

    fn advance(&mut self, query: &ActivityQuery, deadline: Instant) -> Result<Reply, ReadError> {
        let deadline = deadline.min(self.expires);
        if Instant::now() >= self.expires {
            return Err(ReadError::CursorReset);
        }
        match query {
            ActivityQuery::OlderPage { limit } => {
                let cursor = self.older.as_ref().ok_or(ReadError::CursorReset)?;
                let page = self.view.read_page(Some(cursor), *limit, deadline)?;
                let (payload, older, _) = history_page(page);
                self.older = older;
                Ok(Reply::Page(payload))
            }
            ActivityQuery::Incremental { limit } => {
                let cursor = self.changes.as_ref().ok_or(ReadError::Unsupported)?;
                let changes = self.view.read_changes(cursor, *limit, deadline)?;
                self.changes = Some(changes.changes_cursor);
                Ok(Reply::Changes(ActivityChangePage {
                    generation: changes.generation,
                    upserts: changes.upserts,
                    deleted: changes.deleted,
                    has_more: changes.has_more,
                }))
            }
            ActivityQuery::Start { .. }
            | ActivityQuery::RepeatFirst {}
            | ActivityQuery::Close {} => Err(ReadError::InvalidRequest),
        }
    }
}

fn first_page_replay(
    view: &ActivityView,
    page: &ActivityPage,
    before: Option<ActivityCacheStamp>,
    started: Instant,
    deadline: Instant,
) -> Result<Option<FirstPageReplay>, ReadError> {
    let Some(stamp) = before.filter(|stamp| {
        page.older_cursor.is_none()
            && page.changes_cursor.is_some()
            && page.generation == stamp.activity_generation
    }) else {
        return Ok(None);
    };
    let ttl = Duration::from_secs(stamp.cache.activity_ttl_seconds).min(VIEW_LIFETIME);
    let expires = started + ttl;
    let after = match view.cache_stamp(deadline) {
        Ok(after) => after,
        Err(ReadError::PermissionDenied) => return Err(ReadError::PermissionDenied),
        Err(_) => return Ok(None),
    };
    Ok((after.as_ref() == Some(&stamp) && Instant::now() < expires)
        .then_some(FirstPageReplay { stamp, expires }))
}

fn encode_reply(
    reply: &mut FirewallActivityReply,
    offer: &FirewallActivityOffer,
    projection: ActivityProjection,
) -> Result<Vec<u8>, InvalidActivityReply> {
    reply.validate_for(offer, projection)?;
    match reply.to_wire() {
        // A valid page can still be delivered if just the optional proof exceeds the frame.
        Err(InvalidActivityReply::Oversized)
            if matches!(reply.result, Reply::Page(_)) && reply.cache_proof.take().is_some() =>
        {
            reply.to_wire()
        }
        result => result,
    }
}

fn history_page(
    page: ActivityPage,
) -> (
    ActivityHistoryPage,
    Option<ActivityPageCursor>,
    Option<ActivityChangesCursor>,
) {
    let payload = ActivityHistoryPage {
        generation: page.generation,
        entries: page.entries,
        recovered: page.recovered,
        has_older: page.older_cursor.is_some(),
        can_read_changes: page.changes_cursor.is_some(),
    };
    (payload, page.older_cursor, page.changes_cursor)
}

fn end(view: ActivityView, deadline: Instant) {
    let _ = view.close(deadline.min(Instant::now() + CLOSE_BUDGET));
}

fn read_error(error: ReadError) -> Reply {
    match error {
        ReadError::CursorReset => Reply::CursorReset,
        ReadError::PermissionDenied => Reply::Denied,
        ReadError::Unsupported => Reply::Unsupported,
        ReadError::ServiceStopped => Reply::Stopped,
        ReadError::Oversized => Reply::Oversized,
        ReadError::Incompatible | ReadError::InvalidRequest => Reply::Incompatible,
        ReadError::TimedOut
        | ReadError::Rejected
        | ReadError::Transport
        | ReadError::StaleRevision
        | ReadError::StaleTarget => Reply::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use headquarter_protocol::{FirewallRead, Secret};
    use serde_json::{Value, json};

    use super::*;
    use crate::modules::palladium::tests::{wire, with_exchanges};

    const GENERATION: &str = "daemon:activity:12";

    fn offer(id: u8, nonce: u8, query: ActivityQuery) -> FirewallActivityOffer {
        FirewallActivityOffer {
            read: FirewallRead {
                nonce: Secret([nonce; 16]),
                budget_ms: 2_000,
            },
            view: ActivityViewId::new([id; 16]),
            query,
            replay: false,
        }
    }

    fn start(id: u8) -> FirewallActivityOffer {
        offer(
            id,
            50,
            ActivityQuery::Start {
                filter: OwnedFilter::default(),
                projection: ActivityProjection::Redacted,
                limit: 1,
            },
        )
    }

    fn run(views: &mut ActivityViews, path: &Path, offer: FirewallActivityOffer) -> Value {
        run_wire(views, path, offer)["result"].clone()
    }

    fn run_wire(views: &mut ActivityViews, path: &Path, offer: FirewallActivityOffer) -> Value {
        let body = views
            .callback(path, &offer, Instant::now() + Duration::from_secs(2))
            .unwrap();
        let response = FirewallActivityReply::from_wire(&body).unwrap();
        assert_eq!(response.nonce, offer.read.nonce);
        assert_eq!(response.view, offer.view);
        let decoded: Value = serde_json::from_slice(&body).unwrap();
        assert!(!String::from_utf8(body).unwrap().contains("local-"));
        decoded
    }

    fn success(token: &str, request: Value, result: Value) -> (Value, Vec<u8>) {
        scoped(token, request, json!({"ok":true,"result":result}))
    }

    fn scoped(token: &str, mut request: Value, response: Value) -> (Value, Vec<u8>) {
        request["version"] = json!(2);
        request["session"] = json!(token);
        wire(request, response)
    }

    fn opened(token: &str, first_page: Value) -> [(Value, Vec<u8>); 3] {
        [
            wire(
                json!({"version":2,"op":"open_scoped_session","grants":["activity.read"]}),
                json!({"ok":true,"result":{"session":token}}),
            ),
            success(
                token,
                json!({"op":"capabilities"}),
                json!({
                    "version":2,"device":"fixture","grant_generation":"grants:1",
                    "permissions":["activity.read"],"operations":["activity","activity_changes"],
                    "revisions":{"activity_generation":GENERATION},
                    "cache":{"enabled":false,"generation":"fixture","status_ttl_seconds":0,
                        "rules_ttl_seconds":0,"activity_ttl_seconds":0,"max_memory_mb":0}
                }),
            ),
            success(token, json!({"op":"activity","limit":1}), first_page),
        ]
    }

    fn page(id: &str, older: Option<&str>, changes: Option<&str>) -> Value {
        json!({"generation":GENERATION,"entries":[{"id":id,"kind":"change","change":"firewall_on",
            "first":100,"last":110,"count":3}], "older_cursor":older, "changes_cursor":changes})
    }

    fn closed(token: &str) -> (Value, Vec<u8>) {
        success(token, json!({"op":"close_session"}), json!({"closed":true}))
    }

    fn replay_capabilities(token: &str, sequence: &str) -> (Value, Vec<u8>) {
        success(
            token,
            json!({"op":"capabilities"}),
            json!({
                "version":2,"device":"fixture","grant_generation":"grants:1",
                "permissions":["activity.read"],"operations":["activity","activity_changes"],
                "revisions":{"activity_generation":GENERATION,"activity_sequence":sequence},
                "cache":{"enabled":true,"generation":"fixture","status_ttl_seconds":0,
                    "rules_ttl_seconds":0,"activity_ttl_seconds":30,"max_memory_mb":1}
            }),
        )
    }

    fn replay_start(
        token: &str,
        older: Option<&str>,
        after: Option<&str>,
    ) -> Vec<(Value, Vec<u8>)> {
        let first = page("5", older, Some("local-changes"));
        let [open, _, page] = opened(token, first);
        let mut exchanges = vec![open, replay_capabilities(token, "42"), page];
        if let Some(after) = after {
            exchanges.push(replay_capabilities(token, after));
        }
        exchanges
    }

    fn replay_offer(query: ActivityQuery, nonce: u8) -> FirewallActivityOffer {
        FirewallActivityOffer {
            replay: true,
            ..offer(1, nonce, query)
        }
    }

    fn repeat_offer(nonce: u8) -> FirewallActivityOffer {
        replay_offer(ActivityQuery::RepeatFirst {}, nonce)
    }

    fn opt_in_start() -> FirewallActivityOffer {
        FirewallActivityOffer {
            replay: true,
            ..start(1)
        }
    }

    fn probe(
        token: &str,
        next: &str,
        upserts: Value,
        deleted: Value,
        has_more: bool,
    ) -> (Value, Vec<u8>) {
        success(
            token,
            json!({"op":"activity_changes","cursor":"local-changes","limit":1}),
            json!({"generation":GENERATION,"upserts":upserts,"deleted":deleted,"changes_cursor":next,"has_more":has_more}),
        )
    }

    #[test]
    fn replays_only_the_original_complete_page_without_advancing_or_extending_it() {
        let token = "local-session-1";
        let mut exchanges = replay_start(token, None, Some("42"));
        for _ in 0..2 {
            exchanges.extend([
                probe(token, "local-changes", json!([]), json!([]), false),
                replay_capabilities(token, "42"),
            ]);
        }
        exchanges.extend([
            probe(token, "local-next", json!([]), json!([]), false),
            closed(token),
        ]);
        with_exchanges(exchanges, |path| {
            let mut views = ActivityViews::default();
            let start = run_wire(&mut views, path, opt_in_start());
            assert_eq!(start["result"]["state"], "page");
            let stamp = &start["cache_proof"];
            assert_eq!(stamp["activity_sequence"], "42");
            let id = repeat_offer(5).view;
            let expiry = views.next_expiry();
            let replay_expiry = views.views[&id].replay.as_ref().unwrap().expires;
            for nonce in [5, 6] {
                let repeated = run_wire(&mut views, path, repeat_offer(nonce));
                assert_eq!(repeated["result"], json!({"state":"unchanged"}));
                assert_eq!(&repeated["cache_proof"], stamp);
                assert_eq!(views.next_expiry(), expiry);
                assert_eq!(
                    views.views[&id].replay.as_ref().unwrap().expires,
                    replay_expiry
                );
            }
            let advanced = run_wire(
                &mut views,
                path,
                replay_offer(ActivityQuery::Incremental { limit: 1 }, 7),
            );
            assert_eq!(advanced["result"]["state"], "changes");
            assert!(advanced.get("cache_proof").is_none());
            assert_eq!(
                run(&mut views, path, repeat_offer(8))["state"],
                "cursor_reset"
            );
            assert!(views.views.is_empty());
        });
    }

    #[test]
    fn replay_misses_discard_the_view_even_if_no_visible_rows_changed() {
        let token = "local-session-1";
        let stable = || probe(token, "local-changes", json!([]), json!([]), false);
        for mut miss in [
            vec![probe(token, "local-next", json!([]), json!([]), false)],
            vec![probe(token, "local-next", json!([]), json!(["5"]), false)],
            vec![probe(token, "local-next", json!([]), json!([]), true)],
            vec![stable(), replay_capabilities(token, "43")],
        ] {
            let mut exchanges = replay_start(token, None, Some("42"));
            exchanges.append(&mut miss);
            exchanges.push(closed(token));
            with_exchanges(exchanges, |path| {
                let mut views = ActivityViews::default();
                assert_eq!(
                    run_wire(&mut views, path, opt_in_start())["cache_proof"]["activity_sequence"],
                    "42"
                );
                let response = run_wire(&mut views, path, repeat_offer(5));
                assert_eq!(response["result"]["state"], "cursor_reset");
                assert!(response.get("cache_proof").is_none());
                assert!(views.views.is_empty());
            });
        }
    }

    #[test]
    fn legacy_partial_or_changed_first_pages_do_not_return_a_proof() {
        let token = "local-session-1";
        for (request, older, after) in [
            (start(1), None, None),
            (opt_in_start(), Some("local-older"), None),
            (opt_in_start(), None, Some("43")),
        ] {
            let mut exchanges = replay_start(token, older, after);
            exchanges.push(closed(token));
            with_exchanges(exchanges, |path| {
                let mut views = ActivityViews::default();
                let response = run_wire(&mut views, path, request);
                assert_eq!(response["result"]["state"], "page");
                assert!(response.get("cache_proof").is_none());
                assert_eq!(
                    run(&mut views, path, repeat_offer(5))["state"],
                    "cursor_reset"
                );
                assert!(views.views.is_empty());
            });
        }
    }

    #[test]
    fn replay_with_revoked_local_access_returns_denied_and_closes_the_view() {
        let token = "local-session-1";
        let mut exchanges = replay_start(token, None, Some("42"));
        exchanges.extend([
            probe(token, "local-changes", json!([]), json!([]), false),
            scoped(
                token,
                json!({"op":"capabilities"}),
                json!({"ok":false,"error":{"code":"permission_denied"}}),
            ),
            closed(token),
        ]);
        with_exchanges(exchanges, |path| {
            let mut views = ActivityViews::default();
            assert_eq!(run(&mut views, path, opt_in_start())["state"], "page");
            let result = run_wire(&mut views, path, repeat_offer(5));
            assert_eq!(result["result"]["state"], "denied");
            assert!(result.get("cache_proof").is_none());
            assert!(views.views.is_empty());
        });
    }

    #[test]
    fn keeps_positions_only_on_the_connection_that_opened_the_view() {
        let token = "local-session-1";
        let mut exchanges = Vec::from(opened(
            token,
            page("5", Some("local-older"), Some("local-changes")),
        ));
        let mut recovered_page = page("4", None, None);
        recovered_page["recovered"] = json!(true);
        exchanges.extend([
            success(token, json!({"op":"activity","before":"local-older","limit":1}), recovered_page),
            success(token, json!({"op":"activity_changes","cursor":"local-changes","limit":2}), json!({
                "generation":GENERATION,"upserts":[],"deleted":["4"],"changes_cursor":"local-next","has_more":true
            })),
            success(token, json!({"op":"activity_changes","cursor":"local-next","limit":2}), json!({
                "generation":GENERATION,"upserts":[],"deleted":[],"changes_cursor":"local-next","has_more":false
            })),
            closed(token),
        ]);
        with_exchanges(exchanges, |path| {
            let mut active = ActivityViews::default();
            let mut another = ActivityViews::default();
            let initial = run(&mut active, path, start(1));
            assert_eq!(initial["activity"]["has_older"], true);
            assert_eq!(initial["activity"]["can_read_changes"], true);
            assert!(initial["activity"].get("recovered").is_none());
            let older = || offer(1, 51, ActivityQuery::OlderPage { limit: 1 });
            assert_eq!(run(&mut another, path, older())["state"], "cursor_reset");
            let older_page = run(&mut active, path, older());
            assert_eq!(older_page["activity"]["entries"][0]["id"], "4");
            assert_eq!(older_page["activity"]["can_read_changes"], false);
            assert_eq!(older_page["activity"]["recovered"], true);
            let update = run(
                &mut active,
                path,
                offer(1, 52, ActivityQuery::Incremental { limit: 2 }),
            );
            assert_eq!(update["activity"]["deleted"], json!(["4"]));
            assert_eq!(update["activity"]["has_more"], true);
            let next = run(
                &mut active,
                path,
                offer(1, 53, ActivityQuery::Incremental { limit: 2 }),
            );
            assert_eq!(next["activity"]["has_more"], false);
            assert_eq!(
                run(&mut active, path, offer(1, 54, ActivityQuery::Close {}))["state"],
                "closed"
            );
            assert_eq!(run(&mut active, path, older())["state"], "cursor_reset");
            assert!(active.next_expiry().is_none());
        });
    }

    #[test]
    fn closes_revoked_expired_and_disconnected_views() {
        let mut exchanges = Vec::from(opened(
            "local-revoked",
            page("5", None, Some("local-changes")),
        ));
        exchanges.extend([
            scoped(
                "local-revoked",
                json!({"op":"activity_changes","cursor":"local-changes","limit":1}),
                json!({"ok":false,"error":{"code":"permission_denied","message":"revoked"}}),
            ),
            closed("local-revoked"),
        ]);
        for token in ["local-expired", "local-disconnected"] {
            exchanges.extend(opened(token, page("5", None, Some("local-changes"))));
            exchanges.push(closed(token));
        }
        with_exchanges(exchanges, |path| {
            let mut active = ActivityViews::default();
            assert_eq!(run(&mut active, path, start(1))["state"], "page");
            let update = || offer(1, 51, ActivityQuery::Incremental { limit: 1 });
            assert_eq!(run(&mut active, path, update())["state"], "denied");
            assert_eq!(run(&mut active, path, update())["state"], "cursor_reset");
            assert_eq!(run(&mut active, path, start(2))["state"], "page");
            active.expire(active.next_expiry().unwrap());
            assert_eq!(
                run(&mut active, path, offer(2, 52, ActivityQuery::Close {}))["state"],
                "cursor_reset"
            );
            assert_eq!(run(&mut active, path, start(3))["state"], "page");
            drop(active);
        });
    }

    #[test]
    fn caps_open_views_without_evicting_an_existing_view() {
        let mut exchanges = Vec::new();
        for id in 0..MAX_VIEWS {
            exchanges.extend(opened(
                &format!("local-{id}"),
                page("5", None, Some("local-changes")),
            ));
        }
        for id in 0..MAX_VIEWS {
            exchanges.push(closed(&format!("local-{id}")));
        }
        with_exchanges(exchanges, |path| {
            let mut active = ActivityViews::default();
            let capacity = u8::try_from(MAX_VIEWS).unwrap();
            for id in 0..capacity {
                assert_eq!(run(&mut active, path, start(id))["state"], "page");
            }
            assert_eq!(
                run(&mut active, path, start(capacity))["state"],
                "unavailable"
            );
            for id in 0..capacity {
                assert_eq!(
                    run(&mut active, path, offer(id, 51, ActivityQuery::Close {}))["state"],
                    "closed"
                );
            }
        });
    }
}
