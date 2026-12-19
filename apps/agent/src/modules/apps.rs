//! Versions of installed host39 apps, read from the package databases: dpkg on Debian and
//! Ubuntu, apk on OpenWrt 25.12 and later. A package counts as a host39 app when its homepage is
//! under `github.com/host39/`, which every host39 package sets (#13, #14).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use headquarter_protocol::limits::VALUE_ITEMS;
use headquarter_protocol::{FieldId, Platform, Value};

use crate::modules::Collector;
use crate::system::clean;

/// The homepage prefix of host39 packages.
const HOMEPAGE: &str = "github.com/host39/";

const DPKG: &str = "var/lib/dpkg/status";
const APK: &[&str] = &["lib/apk/db/installed", "usr/lib/apk/db/installed"];

pub struct Apps {
    root: PathBuf,
}

impl Apps {
    /// Reads under `root`, normally `/`.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Name and version of each installed host39 package, sorted by name; `None` when the
    /// machine has no package database this agent reads.
    fn read(&self) -> Option<Vec<BTreeMap<String, String>>> {
        let mut found = None;
        if let Some(packages) = database(&self.root.join(DPKG), Format::Dpkg) {
            found.get_or_insert_with(BTreeMap::new).extend(packages);
        }
        for path in APK {
            if let Some(packages) = database(&self.root.join(path), Format::Apk) {
                found.get_or_insert_with(BTreeMap::new).extend(packages);
            }
        }
        Some(
            found?
                .into_iter()
                .take(VALUE_ITEMS)
                .map(|(name, version)| {
                    BTreeMap::from([("name".to_owned(), name), ("version".to_owned(), version)])
                })
                .collect(),
        )
    }
}

#[derive(Clone, Copy)]
enum Format {
    /// `Key: value` stanzas: `Package`, `Status`, `Version`, `Homepage`.
    Dpkg,
    /// `K:value` stanzas: `P` name, `V` version, `U` homepage.
    Apk,
}

#[derive(Default)]
struct Stanza {
    name: Option<String>,
    version: Option<String>,
    homepage: bool,
    installed: bool,
}

impl Stanza {
    fn finish(&mut self, packages: &mut BTreeMap<String, String>) {
        let stanza = std::mem::take(self);
        if stanza.homepage
            && stanza.installed
            && let (Some(name), Some(version)) = (stanza.name, stanza.version)
        {
            packages.insert(name, version);
        }
    }
}

/// The host39 packages in one database, read line by line so a large dpkg status file is never
/// held in memory.
fn database(path: &Path, format: Format) -> Option<BTreeMap<String, String>> {
    let reader = BufReader::new(File::open(path).ok()?);
    let mut packages = BTreeMap::new();
    let mut stanza = Stanza {
        installed: matches!(format, Format::Apk),
        ..Stanza::default()
    };
    for line in reader.lines() {
        let line = line.ok()?;
        if line.trim().is_empty() {
            stanza.finish(&mut packages);
            stanza.installed = matches!(format, Format::Apk);
            continue;
        }
        let (key, value) = match format {
            Format::Dpkg => line.split_once(": ").unwrap_or((&line, "")),
            Format::Apk => line.split_once(':').unwrap_or((&line, "")),
        };
        match (format, key) {
            (Format::Dpkg, "Package") | (Format::Apk, "P") => stanza.name = clean(value),
            (Format::Dpkg, "Version") | (Format::Apk, "V") => stanza.version = clean(value),
            (Format::Dpkg, "Homepage") | (Format::Apk, "U") => {
                stanza.homepage = value.contains(HOMEPAGE);
            }
            (Format::Dpkg, "Status") => {
                stanza.installed = value.split_whitespace().last() == Some("installed");
            }
            _ => {}
        }
    }
    stanza.finish(&mut packages);
    Some(packages)
}

impl Collector for Apps {
    fn fields(&self, _platform: Platform) -> Vec<FieldId> {
        vec![FieldId::Apps]
    }

    fn unavailable(&self, _platform: Platform) -> Vec<FieldId> {
        if self.read().is_none() {
            vec![FieldId::Apps]
        } else {
            Vec::new()
        }
    }

    fn collect(&mut self, wanted: &BTreeSet<FieldId>, values: &mut BTreeMap<FieldId, Value>) {
        if wanted.contains(&FieldId::Apps)
            && let Some(rows) = self.read()
        {
            values.insert(FieldId::Apps, Value::Records(rows));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::fixture;

    fn app(name: &str, version: &str) -> BTreeMap<String, String> {
        BTreeMap::from([
            ("name".to_owned(), name.to_owned()),
            ("version".to_owned(), version.to_owned()),
        ])
    }

    fn collect(root: &str) -> Option<Value> {
        let mut values = BTreeMap::new();
        Apps::new(fixture(root)).collect(&BTreeSet::from([FieldId::Apps]), &mut values);
        values.remove(&FieldId::Apps)
    }

    #[test]
    fn reads_dpkg() {
        // A removed package with config files left and a non-host39 `chisel` are not listed.
        assert_eq!(
            collect("laptop"),
            Some(Value::Records(vec![
                app("headquarter-agent", "0.1.0"),
                app("taskies", "0.3.1-1"),
            ]))
        );
    }

    #[test]
    fn reads_apk() {
        assert_eq!(
            collect("router"),
            Some(Value::Records(vec![app("headquarter-agent", "0.1.0-r1")]))
        );
    }

    #[test]
    fn no_database_is_unavailable() {
        assert_eq!(collect("server"), None);
        assert_eq!(
            Apps::new(fixture("server")).unavailable(Platform::Linux),
            vec![FieldId::Apps]
        );
    }
}
