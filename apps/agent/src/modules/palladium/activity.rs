//! A live view of device-retained Activity over the local Palladium socket.

use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub use headquarter_protocol::firewall_activity::{
    ActivityBlockReason, ActivityChange, ActivityEvent, ActivityProjection, ActivityRecord,
    ActivityTarget, ActivityTargetKind, ActivityTraffic,
};
use headquarter_protocol::firewall_activity::{ActivityCacheStamp, ActivityFilter as OwnedFilter};
use headquarter_protocol::firewall_policy::PolicyCacheSettings;
use serde::Deserialize;
use serde_json::Value;

use crate::modules::palladium::{
    ActivityFilter, ActivitySession, MAX_WAIT, ReadError, ReadQuery, SESSION_LIFETIME,
    open_scoped_session, read_query, remaining, validate_activity_filter,
};

const ACTIVITY_READ: &str = "activity.read";
const DESTINATIONS_READ: &str = "destinations.read";

pub struct ActivityPage {
    pub generation: String,
    pub entries: Vec<ActivityRecord>,
    pub recovered: bool,
    pub older_cursor: Option<ActivityPageCursor>,
    /// Only returned on the initial page when the service advertises incremental reads.
    pub changes_cursor: Option<ActivityChangesCursor>,
}

pub struct ActivityChanges {
    pub generation: String,
    pub upserts: Vec<ActivityRecord>,
    pub deleted: Vec<String>,
    pub changes_cursor: ActivityChangesCursor,
    pub has_more: bool,
}

struct Cursor {
    view: Arc<()>,
    value: String,
    generation: String,
}

pub struct ActivityPageCursor(Cursor);
pub struct ActivityChangesCursor(Cursor);

#[derive(Deserialize)]
struct Capabilities {
    permissions: Vec<String>,
    operations: Vec<String>,
}

#[derive(Deserialize)]
struct PageReply {
    generation: String,
    entries: Vec<ActivityRecord>,
    #[serde(default)]
    recovered: bool,
    older_cursor: Option<String>,
    changes_cursor: Option<String>,
}

#[derive(Deserialize)]
struct ChangesReply {
    generation: String,
    upserts: Vec<ActivityRecord>,
    deleted: Vec<String>,
    changes_cursor: String,
    has_more: bool,
}

/// Keeps the filter and projection fixed for one authorized view. The caller owns all returned
/// records and should close the session when the view ends. Palladium owns cursor expiry.
pub struct ActivityView {
    identity: Arc<()>,
    session: ActivitySession,
    filter: Option<OwnedFilter>,
    projection: ActivityProjection,
    incremental: bool,
}

impl ActivityView {
    pub fn open(
        path: &Path,
        filter: Option<ActivityFilter<'_>>,
        projection: ActivityProjection,
        deadline: Instant,
    ) -> Result<Self, ReadError> {
        Self::open_for_offer(path, filter, projection, false, deadline).map(|(view, _)| view)
    }

    pub(crate) fn open_for_offer(
        path: &Path,
        filter: Option<ActivityFilter<'_>>,
        projection: ActivityProjection,
        replay: bool,
        deadline: Instant,
    ) -> Result<(Self, Option<ActivityCacheStamp>), ReadError> {
        validate_activity_filter(filter)?;
        let now = Instant::now();
        let deadline = deadline.min(now + MAX_WAIT);
        let close_budget =
            (deadline.saturating_duration_since(now) / 4).min(Duration::from_millis(250));
        let read_deadline = deadline - close_budget;
        let grants = grants_for(projection);
        let token = open_scoped_session(path, grants, read_deadline)?;
        let session = ActivitySession {
            socket_path: path.to_owned(),
            token,
            expires: now + SESSION_LIFETIME,
        };
        let (incremental, stamp) = match negotiate(&session, grants, replay, read_deadline) {
            Ok(capabilities) => capabilities,
            Err(error) => {
                let _ = session.close(deadline);
                return Err(error);
            }
        };
        Ok((
            Self {
                identity: Arc::new(()),
                session,
                filter: filter.map(|filter| OwnedFilter {
                    kind: filter.kind,
                    search: filter.search.map(str::to_owned),
                }),
                projection,
                incremental,
            },
            stamp,
        ))
    }

    pub(crate) fn cache_stamp(
        &self,
        deadline: Instant,
    ) -> Result<Option<ActivityCacheStamp>, ReadError> {
        let (_, stamp) = negotiate(&self.session, grants_for(self.projection), true, deadline)?;
        Ok(stamp)
    }

    pub(crate) fn verify_replay(
        &self,
        cursor: &ActivityChangesCursor,
        expected: &ActivityCacheStamp,
        deadline: Instant,
    ) -> Result<(), ReadError> {
        // This is a probe, not the view's next incremental read.
        let changes = self.read_changes(cursor, 1, deadline)?;
        if changes.changes_cursor.0.value != cursor.0.value
            || changes.has_more
            || !changes.upserts.is_empty()
            || !changes.deleted.is_empty()
            || self.cache_stamp(deadline)?.as_ref() != Some(expected)
        {
            return Err(ReadError::CursorReset);
        }
        Ok(())
    }

    pub fn read_page(
        &self,
        before: Option<&ActivityPageCursor>,
        limit: u16,
        deadline: Instant,
    ) -> Result<ActivityPage, ReadError> {
        if before.is_some_and(|cursor| !Arc::ptr_eq(&self.identity, &cursor.0.view)) {
            return Err(ReadError::CursorReset);
        }
        let deadline = deadline.min(Instant::now() + MAX_WAIT);
        let query = ReadQuery::Activity {
            filter: self.filter.as_ref().map(|filter| ActivityFilter {
                kind: filter.kind,
                search: filter.search.as_deref(),
            }),
            before: before.map(|cursor| cursor.0.value.as_str()),
            limit,
        };
        let reply: PageReply = serde_json::from_value(self.session.read(query, deadline)?)
            .map_err(|_| ReadError::Incompatible)?;
        if before.is_some_and(|cursor| cursor.0.generation != reply.generation) {
            return Err(ReadError::CursorReset);
        }
        if before.is_none() && self.incremental != reply.changes_cursor.is_some()
            || before.is_some_and(|cursor| reply.older_cursor.as_ref() == Some(&cursor.0.value))
        {
            return Err(ReadError::Incompatible);
        }
        self.validate_rows(&reply.entries, &[], limit)?;
        remaining(deadline)?;
        let cursor = |value| Cursor {
            view: self.identity.clone(),
            value,
            generation: reply.generation.clone(),
        };
        Ok(ActivityPage {
            older_cursor: reply
                .older_cursor
                .map(|value| ActivityPageCursor(cursor(value))),
            changes_cursor: reply
                .changes_cursor
                .filter(|_| before.is_none())
                .map(|value| ActivityChangesCursor(cursor(value))),
            generation: reply.generation,
            entries: reply.entries,
            recovered: reply.recovered,
        })
    }

    pub fn read_changes(
        &self,
        cursor: &ActivityChangesCursor,
        limit: u16,
        deadline: Instant,
    ) -> Result<ActivityChanges, ReadError> {
        if !Arc::ptr_eq(&self.identity, &cursor.0.view) {
            return Err(ReadError::CursorReset);
        }
        if !self.incremental {
            return Err(ReadError::Unsupported);
        }
        let deadline = deadline.min(Instant::now() + MAX_WAIT);
        let query = ReadQuery::ActivityChanges {
            cursor: &cursor.0.value,
            limit,
        };
        let reply: ChangesReply = serde_json::from_value(self.session.read(query, deadline)?)
            .map_err(|_| ReadError::Incompatible)?;
        if reply.generation != cursor.0.generation {
            return Err(ReadError::CursorReset);
        }
        if reply.changes_cursor == cursor.0.value
            && (reply.has_more || !reply.upserts.is_empty() || !reply.deleted.is_empty())
        {
            return Err(ReadError::Incompatible);
        }
        self.validate_rows(&reply.upserts, &reply.deleted, limit)?;
        remaining(deadline)?;
        Ok(ActivityChanges {
            changes_cursor: ActivityChangesCursor(Cursor {
                view: self.identity.clone(),
                value: reply.changes_cursor,
                generation: reply.generation.clone(),
            }),
            generation: reply.generation,
            upserts: reply.upserts,
            deleted: reply.deleted,
            has_more: reply.has_more,
        })
    }

    pub fn close(self, deadline: Instant) -> Result<(), ReadError> {
        self.session.close(deadline)
    }

    fn validate_rows(
        &self,
        upserts: &[ActivityRecord],
        deleted: &[String],
        limit: u16,
    ) -> Result<(), ReadError> {
        if upserts.len() + deleted.len() > usize::from(limit) {
            return Err(ReadError::Oversized);
        }
        let mut ids = HashSet::with_capacity(upserts.len() + deleted.len());
        if !upserts
            .iter()
            .map(|row| row.id.as_str())
            .chain(deleted.iter().map(String::as_str))
            .all(|id| !id.is_empty() && ids.insert(id))
        {
            return Err(ReadError::Incompatible);
        }
        for row in upserts {
            if row.count == 0 || row.first > row.last {
                return Err(ReadError::Incompatible);
            }
            if let ActivityEvent::Allowed { traffic } | ActivityEvent::Blocked { traffic, .. } =
                &row.event
            {
                if traffic.target.id.is_empty() {
                    return Err(ReadError::Incompatible);
                }
                if self.projection == ActivityProjection::Redacted
                    && (traffic.destination.is_some() || traffic.domain.is_some())
                {
                    return Err(ReadError::PermissionDenied);
                }
            }
        }
        Ok(())
    }
}

fn grants_for(projection: ActivityProjection) -> &'static [&'static str] {
    match projection {
        ActivityProjection::Redacted => &[ACTIVITY_READ],
        ActivityProjection::WithDestinations => &[ACTIVITY_READ, DESTINATIONS_READ],
    }
}

fn negotiate(
    session: &ActivitySession,
    grants: &[&str],
    replay: bool,
    deadline: Instant,
) -> Result<(bool, Option<ActivityCacheStamp>), ReadError> {
    session.check_lifetime()?;
    let value = read_query(
        &session.socket_path,
        ReadQuery::Capabilities,
        Some(&session.token),
        deadline.min(session.expires),
    )?;
    let reply = Capabilities::deserialize(&value).map_err(|_| ReadError::Incompatible)?;
    if reply.permissions.len() != grants.len()
        || !grants
            .iter()
            .all(|grant| reply.permissions.iter().any(|item| item == grant))
    {
        return Err(ReadError::PermissionDenied);
    }
    if !reply.operations.iter().any(|op| op == "activity") {
        return Err(ReadError::Unsupported);
    }
    remaining(deadline)?;
    let incremental = reply.operations.iter().any(|op| op == "activity_changes");
    let stamp = if replay && incremental {
        cache_stamp(&value)
    } else {
        None
    };
    Ok((incremental, stamp))
}

fn cache_stamp(value: &Value) -> Option<ActivityCacheStamp> {
    let stamp = ActivityCacheStamp {
        device: value["device"].as_str()?.to_owned(),
        grant_generation: value["grant_generation"].as_str()?.to_owned(),
        cache: PolicyCacheSettings::deserialize(value.get("cache")?).ok()?,
        activity_generation: value["revisions"]["activity_generation"]
            .as_str()?
            .to_owned(),
        activity_sequence: value["revisions"]["activity_sequence"].as_str()?.to_owned(),
    };
    stamp.can_reuse().then_some(stamp)
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::modules::palladium::ActivityKind;
    use crate::modules::palladium::tests::{wire, with_exchanges};

    const TOKEN: &str = "966d1a210a33f9d46967d90c14cb81bc";
    const GENERATION: &str = "daemon:activity:12";

    fn deadline() -> Instant {
        Instant::now() + MAX_WAIT
    }

    fn start(grants: &[&str], reported: &[&str], operations: &[&str]) -> Vec<(Value, Vec<u8>)> {
        vec![
            wire(
                json!({"version":2, "op":"open_scoped_session", "grants":grants}),
                json!({"ok":true, "result":{"session":TOKEN}}),
            ),
            response(
                json!({"op":"capabilities"}),
                json!({
                    "version":2, "device":"local", "grant_generation":"daemon:grant:1",
                    "permissions":reported, "operations":operations,
                    "revisions":{"activity_generation":GENERATION,"activity_sequence":"31"},
                    "cache":{"enabled":false,"generation":"daemon","status_ttl_seconds":0,
                        "rules_ttl_seconds":0,"activity_ttl_seconds":0,"max_memory_mb":0}
                }),
            ),
        ]
    }

    fn exchange(mut request: Value, response: Value) -> (Value, Vec<u8>) {
        request["version"] = json!(2);
        request["session"] = json!(TOKEN);
        wire(request, response)
    }

    fn response(request: Value, result: Value) -> (Value, Vec<u8>) {
        exchange(request, json!({"ok":true, "result":result}))
    }

    fn page(entries: Value, older: Option<&str>, changes: Option<&str>) -> Value {
        json!({"generation":GENERATION, "entries":entries, "older_cursor":older, "changes_cursor":changes})
    }

    fn delta(upserts: Value, deleted: Value, cursor: &str, has_more: bool) -> Value {
        json!({"generation":GENERATION, "upserts":upserts, "deleted":deleted,
            "changes_cursor":cursor, "has_more":has_more})
    }

    fn end() -> (Value, Vec<u8>) {
        response(json!({"op":"close_session"}), json!({"closed":true}))
    }

    #[test]
    fn pages_the_same_filtered_view_and_reads_folded_changes_in_order() {
        let grants = ["activity.read", "destinations.read"];
        let mut exchanges = start(
            &grants,
            &grants,
            &["capabilities", "activity", "activity_changes"],
        );
        let blocked = json!({
            "id":"27", "kind":"blocked", "target":{"kind":"application","id":"/opt/web"},
            "destination":"203.0.113.8", "domain":"example.test", "reason":"sites",
            "first":1799582400u64, "last":1799582410u64, "count":2
        });
        let mut older = blocked.clone();
        older["id"] = json!("13");
        let mut folded = blocked.clone();
        folded["count"] = json!(3);
        folded["last"] = json!(1799582460u64);
        let mut history =
            json!({"op":"activity","filter":{"kind":"blocked","search":"example.test"},"limit":1});
        exchanges.push(response(
            history.clone(),
            page(json!([blocked]), Some("snapshot:1"), Some("feed:31")),
        ));
        history["before"] = json!("snapshot:1");
        exchanges.push(response(history, page(json!([older]), None, None)));
        let changes = |cursor: &str| json!({"op":"activity_changes","cursor":cursor,"limit":2});
        exchanges.extend([
            response(changes("feed:31"), delta(json!([]), json!([]), "feed:33", true)),
            response(changes("feed:33"), delta(json!([folded]), json!(["13"]), "feed:35", false)),
            response(changes("feed:35"), delta(json!([]), json!([]), "feed:35", false)),
            exchange(changes("feed:35"), json!({"ok":false,"error":{"code":"cursor_reset","message":"reload"}})),
            exchange(changes("feed:35"), json!({"ok":false,"error":{"code":"permission_denied","message":"session revoked"}})),
            end(),
        ]);
        with_exchanges(exchanges, |path| {
            let view = ActivityView::open(
                path,
                Some(ActivityFilter {
                    kind: Some(ActivityKind::Blocked),
                    search: Some("example.test"),
                }),
                ActivityProjection::WithDestinations,
                deadline(),
            )
            .unwrap();
            assert_eq!(
                view.read_page(None, 0, deadline()).err(),
                Some(ReadError::InvalidRequest)
            );
            let first = view.read_page(None, 1, deadline()).unwrap();
            let ActivityEvent::Blocked { traffic, reason } = &first.entries[0].event else {
                panic!("expected blocked record");
            };
            assert_eq!(traffic.destination, Some("203.0.113.8".parse().unwrap()));
            assert_eq!(traffic.domain.as_deref(), Some("example.test"));
            assert_eq!(*reason, ActivityBlockReason::Sites);
            assert_eq!(first.entries[0].count, 2);
            let older = view
                .read_page(first.older_cursor.as_ref(), 1, deadline())
                .unwrap();
            assert_eq!(older.entries[0].id, "13");
            assert!(older.changes_cursor.is_none());
            assert!(older.older_cursor.is_none());
            let skipped = view
                .read_changes(first.changes_cursor.as_ref().unwrap(), 2, deadline())
                .unwrap();
            assert!(skipped.has_more && skipped.upserts.is_empty() && skipped.deleted.is_empty());
            let updated = view
                .read_changes(&skipped.changes_cursor, 2, deadline())
                .unwrap();
            assert_eq!(updated.generation, first.generation);
            assert_eq!(updated.upserts[0].id, first.entries[0].id);
            assert_eq!(updated.upserts[0].count, 3);
            assert_eq!(updated.deleted, ["13"]);
            let unchanged = view
                .read_changes(&updated.changes_cursor, 2, deadline())
                .unwrap();
            assert!(
                !unchanged.has_more && unchanged.upserts.is_empty() && unchanged.deleted.is_empty()
            );
            assert_eq!(
                view.read_changes(&unchanged.changes_cursor, 2, deadline())
                    .err(),
                Some(ReadError::CursorReset)
            );
            assert_eq!(
                view.read_changes(&unchanged.changes_cursor, 2, deadline())
                    .err(),
                Some(ReadError::PermissionDenied)
            );
            view.close(deadline()).unwrap();
        });
    }

    #[test]
    fn decodes_redacted_activity_without_incremental_support_and_rejects_bad_rows() {
        let grants = ["activity.read"];
        let mut exchanges = start(&grants, &grants, &["capabilities", "activity"]);
        let allowed = json!({
            "id":"27", "kind":"allowed", "target":{"kind":"application","id":"/opt/web"},
            "first":1799582400u64, "last":1799582410u64, "count":2
        });
        let change = json!({"id":"25","kind":"change","change":"firewall_on",
            "first":1799582300u64,"last":1799582300u64,"count":1});
        let history = json!({"op":"activity","limit":2});
        let mut with_destination = allowed.clone();
        with_destination["destination"] = json!("203.0.113.8");
        let mut malformed = change.clone();
        malformed["count"] = json!("1");
        exchanges.extend([
            response(
                history.clone(),
                page(json!([allowed.clone(), change.clone()]), None, None),
            ),
            response(history.clone(), page(json!([with_destination]), None, None)),
            response(history.clone(), page(json!([malformed]), None, None)),
            response(
                history.clone(),
                page(json!([allowed.clone(), allowed.clone()]), None, None),
            ),
            response(
                history,
                page(json!([allowed.clone(), allowed, change]), None, None),
            ),
            end(),
        ]);
        with_exchanges(exchanges, |path| {
            let view =
                ActivityView::open(path, None, ActivityProjection::Redacted, deadline()).unwrap();
            let page = view.read_page(None, 2, deadline()).unwrap();
            let ActivityEvent::Allowed { traffic } = &page.entries[0].event else {
                panic!("expected allowed record");
            };
            assert_eq!(traffic.target.id, "/opt/web");
            assert!(traffic.destination.is_none() && traffic.domain.is_none());
            assert!(matches!(
                page.entries[1].event,
                ActivityEvent::Change {
                    change: ActivityChange::FirewallOn
                }
            ));
            assert!(page.changes_cursor.is_none());
            for error in [
                ReadError::PermissionDenied,
                ReadError::Incompatible,
                ReadError::Incompatible,
                ReadError::Oversized,
            ] {
                assert_eq!(view.read_page(None, 2, deadline()).err(), Some(error));
            }
            view.close(deadline()).unwrap();
        });
    }

    #[test]
    fn rejects_cursors_from_another_view_before_a_socket_request() {
        let grants = ["activity.read"];
        let operations = ["capabilities", "activity", "activity_changes"];
        let mut first = start(&grants, &grants, &operations);
        first.push(response(
            json!({"op":"activity","limit":1}),
            page(json!([]), Some("snapshot:1"), Some("feed:31")),
        ));
        first.push(end());
        let page = with_exchanges(first, |path| {
            let view =
                ActivityView::open(path, None, ActivityProjection::Redacted, deadline()).unwrap();
            let page = view.read_page(None, 1, deadline()).unwrap();
            view.close(deadline()).unwrap();
            page
        });
        let mut second = start(&grants, &grants, &operations);
        second.push(end());
        with_exchanges(second, |path| {
            let view =
                ActivityView::open(path, None, ActivityProjection::Redacted, deadline()).unwrap();
            assert_eq!(
                view.read_page(page.older_cursor.as_ref(), 1, deadline())
                    .err(),
                Some(ReadError::CursorReset)
            );
            assert_eq!(
                view.read_changes(page.changes_cursor.as_ref().unwrap(), 1, deadline())
                    .err(),
                Some(ReadError::CursorReset)
            );
            view.close(deadline()).unwrap();
        });
    }

    #[test]
    fn closes_mis_scoped_or_unsupported_sessions() {
        let grants = ["activity.read"];
        for (reported, operations, error) in [
            (
                &["activity.read", "destinations.read"][..],
                &["activity"][..],
                ReadError::PermissionDenied,
            ),
            (&grants[..], &["capabilities"][..], ReadError::Unsupported),
        ] {
            let mut exchanges = start(&grants, reported, operations);
            exchanges.push(end());
            with_exchanges(exchanges, |path| {
                assert_eq!(
                    ActivityView::open(path, None, ActivityProjection::Redacted, deadline()).err(),
                    Some(error)
                );
            });
        }
    }
}
