//! The device fields every platform has: host name, OS, kernel release, model and uptime, read
//! from `/proc`, `/sys` and `/etc/os-release`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use headquarter_protocol::{FieldId, Platform, Value};

use crate::modules::Collector;
use crate::system::{clean, read_line};

/// DMI strings firmware vendors leave in place of a real name.
const PLACEHOLDERS: &[&str] = &[
    "To Be Filled By O.E.M.",
    "To be filled by O.E.M.",
    "System Product Name",
    "System manufacturer",
    "Default string",
    "Not Specified",
    "Not Applicable",
    "None",
    "Unknown",
    "OEM",
];

pub struct Device {
    root: PathBuf,
}

impl Device {
    /// Reads under `root`, normally `/`.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn read(&self, field: FieldId) -> Option<Value> {
        let line = |path: &str| read_line(&self.root.join(path));
        match field {
            FieldId::Hostname => line("proc/sys/kernel/hostname").map(Value::Text),
            FieldId::Kernel => line("proc/sys/kernel/osrelease").map(Value::Text),
            FieldId::Uptime => line("proc/uptime")
                .as_deref()
                .and_then(|line| line.split_whitespace().next())
                .and_then(|seconds| seconds.parse::<f64>().ok())
                .map(|seconds| Value::Number(seconds.floor())),
            FieldId::Os => self.os().map(Value::Text),
            FieldId::Model => self.model().map(Value::Text),
            _ => None,
        }
    }

    /// `PRETTY_NAME` of os-release, else its `NAME` and `VERSION_ID`.
    fn os(&self) -> Option<String> {
        let text = ["etc/os-release", "usr/lib/os-release"]
            .iter()
            .find_map(|path| fs::read_to_string(self.root.join(path)).ok())?;
        let mut keys = BTreeMap::new();
        for line in text.lines() {
            if let Some((key, value)) = line.split_once('=') {
                keys.insert(key.trim(), unquote(value));
            }
        }
        let pretty = keys.get("PRETTY_NAME").cloned();
        let named = keys.get("NAME").map(|name| match keys.get("VERSION_ID") {
            Some(version) => format!("{name} {version}"),
            None => name.clone(),
        });
        pretty.or(named).as_deref().and_then(clean)
    }

    /// The device tree model (routers, single-board computers), else the DMI vendor and product.
    fn model(&self) -> Option<String> {
        if let Some(model) = read_line(&self.root.join("sys/firmware/devicetree/base/model")) {
            return Some(model);
        }
        let dmi = |name: &str| {
            read_line(&self.root.join("sys/class/dmi/id").join(name))
                .filter(|value| !PLACEHOLDERS.contains(&value.as_str()))
        };
        let product = dmi("product_name")?;
        match dmi("sys_vendor") {
            Some(vendor) if !product.starts_with(&vendor) => clean(&format!("{vendor} {product}")),
            _ => Some(product),
        }
    }
}

/// An os-release value without its quotes and backslash escapes.
fn unquote(value: &str) -> String {
    let value = value.trim();
    let inner = value
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .or_else(|| {
            value
                .strip_prefix('\'')
                .and_then(|value| value.strip_suffix('\''))
        })
        .unwrap_or(value);
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            out.extend(chars.next());
        } else {
            out.push(c);
        }
    }
    out
}

const FIELDS: [FieldId; 5] = [
    FieldId::Hostname,
    FieldId::Os,
    FieldId::Kernel,
    FieldId::Model,
    FieldId::Uptime,
];

impl Collector for Device {
    fn fields(&self, _platform: Platform) -> Vec<FieldId> {
        FIELDS.to_vec()
    }

    fn unavailable(&self, _platform: Platform) -> Vec<FieldId> {
        FIELDS
            .into_iter()
            .filter(|field| self.read(*field).is_none())
            .collect()
    }

    fn collect(&mut self, wanted: &BTreeSet<FieldId>, values: &mut BTreeMap<FieldId, Value>) {
        for field in FIELDS {
            if wanted.contains(&field)
                && let Some(value) = self.read(field)
            {
                values.insert(field, value);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::fixture;

    fn all() -> BTreeSet<FieldId> {
        FieldId::ALL.iter().copied().collect()
    }

    fn text(value: &str) -> Value {
        Value::Text(value.to_owned())
    }

    #[test]
    fn reads_a_laptop() {
        let mut device = Device::new(fixture("laptop"));
        let mut values = BTreeMap::new();
        device.collect(&all(), &mut values);
        assert_eq!(
            values,
            BTreeMap::from([
                (FieldId::Hostname, text("ada-laptop")),
                (FieldId::Os, text("Debian GNU/Linux 13 (trixie)")),
                (FieldId::Kernel, text("6.12.48+deb13-amd64")),
                (FieldId::Model, text("LENOVO 21HD003LUS")),
                (FieldId::Uptime, Value::Number(93_784.0)),
            ])
        );
        assert!(device.unavailable(Platform::Linux).is_empty());
    }

    #[test]
    fn reads_a_router() {
        let mut device = Device::new(fixture("router"));
        let mut values = BTreeMap::new();
        device.collect(&BTreeSet::from([FieldId::Os, FieldId::Model]), &mut values);
        assert_eq!(
            values,
            BTreeMap::from([
                (FieldId::Os, text("OpenWrt 25.12.0")),
                (FieldId::Model, text("GL.iNet GL-MT6000")),
            ])
        );
    }

    #[test]
    fn leaves_out_what_a_bare_machine_lacks() {
        let device = Device::new(fixture("server"));
        assert_eq!(
            device.unavailable(Platform::Linux),
            vec![FieldId::Os, FieldId::Model]
        );
    }

    #[test]
    fn unquotes_os_release_values() {
        assert_eq!(unquote(r#""Fedora \"Linux\" 43""#), r#"Fedora "Linux" 43"#);
        assert_eq!(unquote("'OpenWrt'"), "OpenWrt");
        assert_eq!(unquote("arch"), "arch");
    }

    #[test]
    fn reads_the_real_machine() {
        let mut values = BTreeMap::new();
        Device::new("/").collect(&all(), &mut values);
        assert!(values.contains_key(&FieldId::Uptime));
    }
}
