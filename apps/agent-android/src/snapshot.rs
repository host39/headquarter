//! The fields the app read through Android's APIs for this run ([ADR-013], "Collectors"), as one
//! collector for the agent core. The core still decides what leaves the phone: only fields in
//! both policies, checked against the catalog.
//!
//! [ADR-013]: https://github.com/host39/headquarter/blob/main/docs/adr/013-android-agent-without-ui.md

use std::collections::{BTreeMap, BTreeSet};

use headquarter_agent::Collector;
use headquarter_protocol::{FieldId, Platform, Value};
use serde::Deserialize;

/// The fields the app reads. `health.cpu` and `health.load` have no source an app may read, and
/// the container and router fields do not exist on a phone.
pub const FIELDS: &[FieldId] = &[
    FieldId::Hostname,
    FieldId::Os,
    FieldId::Kernel,
    FieldId::Model,
    FieldId::Uptime,
    FieldId::Lock,
    FieldId::Memory,
    FieldId::Disk,
    FieldId::Temperature,
    FieldId::Battery,
    FieldId::Addresses,
    FieldId::Dns,
    FieldId::Apps,
];

/// What the app read, as it sends it: values by field id, and the fields this phone has no
/// source for (no battery on some tablets and TV boxes).
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    #[serde(default)]
    pub values: BTreeMap<String, Value>,
    #[serde(default)]
    pub unavailable: Vec<String>,
}

impl Snapshot {
    /// A field id the app may send; anything else is skipped.
    fn field(id: &str) -> Option<FieldId> {
        FieldId::parse(id).filter(|field| FIELDS.contains(field))
    }
}

impl Collector for Snapshot {
    fn fields(&self, platform: Platform) -> Vec<FieldId> {
        FIELDS
            .iter()
            .copied()
            .filter(|field| field.field().supports(platform))
            .collect()
    }

    fn unavailable(&self, _platform: Platform) -> Vec<FieldId> {
        self.unavailable
            .iter()
            .filter_map(|id| Self::field(id))
            .collect()
    }

    fn collect(&mut self, wanted: &BTreeSet<FieldId>, values: &mut BTreeMap<FieldId, Value>) {
        for (id, value) in &self.values {
            if let Some(field) = Self::field(id)
                && wanted.contains(&field)
            {
                values.insert(field, value.clone());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn hands_over_only_wanted_known_fields() {
        let mut snapshot: Snapshot = serde_json::from_value(json!({
            "values": {
                "device.hostname": "Pixel of Sam",
                "health.battery": 81.0,
                "health.cpu": 12.0,
                "lights.on": 1.0,
            },
            "unavailable": ["health.temperature", "router.leases"],
        }))
        .expect("snapshot");
        let wanted = BTreeSet::from([FieldId::Hostname, FieldId::Cpu]);
        let mut values = BTreeMap::new();
        snapshot.collect(&wanted, &mut values);
        assert_eq!(
            values,
            BTreeMap::from([(FieldId::Hostname, Value::Text("Pixel of Sam".to_owned()))])
        );
        assert_eq!(
            snapshot.unavailable(Platform::Android),
            [FieldId::Temperature]
        );
        let android = snapshot.fields(Platform::Android);
        assert!(android.contains(&FieldId::Lock) && !android.contains(&FieldId::Cpu));
    }
}
