//! What the owner shares from a device beyond the owner policy itself: how long each field keeps
//! history and how often the agent reports ([ADR-010], [ADR-011]).
//!
//! [ADR-010]: https://github.com/host39/headquarter/blob/main/docs/adr/010-consent-and-permission-model.md
//! [ADR-011]: https://github.com/host39/headquarter/blob/main/docs/adr/011-metric-and-log-storage.md

use std::collections::{BTreeMap, BTreeSet};

use headquarter_protocol::{FieldId, Platform};

/// How long the hub keeps a field's history. Only numeric gauges keep any; every other field
/// keeps its latest value only.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum History {
    /// The latest value only.
    Latest,
    Week,
    Month,
    Quarter,
}

impl History {
    pub const ALL: [Self; 4] = [Self::Latest, Self::Week, Self::Month, Self::Quarter];

    /// Days of hourly rollups kept; 0 for Latest Only.
    pub const fn days(self) -> u16 {
        match self {
            Self::Latest => 0,
            Self::Week => 7,
            Self::Month => 30,
            Self::Quarter => 90,
        }
    }

    pub fn parse(days: u16) -> Option<Self> {
        Self::ALL.into_iter().find(|history| history.days() == days)
    }
}

/// History a new device keeps: 30 days for every field of `platform` that can keep history.
/// Fields left out keep their latest value only.
pub(crate) fn default_history(platform: Platform) -> BTreeMap<FieldId, History> {
    FieldId::ALL
        .iter()
        .map(|id| id.field())
        .filter(|field| field.history && field.supports(platform))
        .map(|field| (field.id, History::Month))
        .collect()
}

/// Stored data a sharing change removes for good (ADR-010, "Revocation of Consent").
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Forget {
    /// Fields no longer shared: their latest value and their history.
    pub fields: BTreeSet<FieldId>,
    /// Fields still shared that now keep their latest value only: their history.
    pub history: BTreeSet<FieldId>,
}

impl Forget {
    pub fn is_empty(&self) -> bool {
        self.fields.is_empty() && self.history.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_round_trips_through_days() {
        for history in History::ALL {
            assert_eq!(History::parse(history.days()), Some(history));
        }
        assert_eq!(History::parse(14), None);
    }

    #[test]
    fn only_gauges_keep_history_by_default() {
        let history = default_history(Platform::Linux);
        assert_eq!(history.get(&FieldId::Cpu), Some(&History::Month));
        assert_eq!(history.get(&FieldId::Disk), Some(&History::Month));
        assert!(!history.contains_key(&FieldId::Dns));
        assert!(!history.contains_key(&FieldId::Uptime));
    }
}
