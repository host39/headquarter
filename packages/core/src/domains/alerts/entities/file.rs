//! The alert rules file (#167): changes to the built-in rules, and rules of its own.
//!
//! ```yaml
//! rules:
//!   memory-high:                  # a built-in rule: only what changes
//!     above: 80
//!     minutes: 15
//!   container-stopped:
//!     skip: [backup, "init-*"]    # one-shot containers
//!   portable-offline:
//!     enabled: false
//!   backup-disk-full:             # a rule of your own
//!     watch: health.disk          # a field of numbers
//!     above: 95
//!     only: [/mnt/backup]
//!     severity: critical          # warning (default) or critical
//!     devices: [01937c1e-...]     # the device id
//! ```

use std::collections::BTreeMap;

use headquarter_protocol::{FieldId, Kind};
use jiff::Timestamp;
use serde::Deserialize;
use serde_saphyr::{RenderOptions, SnippetMode, Spanned, UserMessageFormatter};
use uuid::Uuid;

use crate::domains::alerts::entities::alert::Severity;
use crate::domains::alerts::entities::check::Check;
use crate::domains::alerts::entities::rule::{Rule, defaults};
use crate::domains::apps::FileError;

/// Bytes the file may hold.
const MAX_BYTES: usize = 1024 * 1024;

const MAX_RULES: usize = 200;

/// A week.
const MAX_MINUTES: u32 = 7 * 24 * 60;

/// The file the hub reads rules from, when it last loaded it, and its error since then.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RulesFile {
    /// `None` when the hub has no rules file and uses the built-in rules.
    pub path: Option<String>,
    pub loaded: Option<Timestamp>,
    /// The error of the last read; the last good rules stay meanwhile.
    pub error: Option<FileError>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    #[serde(default)]
    rules: BTreeMap<String, Spanned<Entry>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    watch: Option<String>,
    above: Option<f64>,
    restarts: Option<u32>,
    minutes: Option<u32>,
    severity: Option<String>,
    enabled: Option<bool>,
    devices: Option<Vec<String>>,
    skip_devices: Option<Vec<String>>,
    only: Option<Vec<String>>,
    skip: Option<Vec<String>>,
}

/// The built-in rules with the changes in `text`, and the rules it adds.
pub fn parse(text: &str) -> Result<Vec<Rule>, FileError> {
    if text.len() > MAX_BYTES {
        return Err(FileError::new("The file is larger than 1 MiB.", None));
    }
    let mut rules = defaults();
    if text.trim().is_empty() {
        return Ok(rules);
    }
    let document: Document = serde_saphyr::from_str(text).map_err(|error| {
        let formatter = UserMessageFormatter;
        let mut options = RenderOptions::new(&formatter);
        options.snippets = SnippetMode::Off;
        FileError::new(
            error.render_with_options(options),
            error.location().map(|location| location.line()),
        )
    })?;
    for (key, entry) in document.rules {
        let line = Some(entry.referenced.line());
        let failed = |message: String| FileError::new(format!("{key}: {message}"), line);
        match rules.iter_mut().find(|rule| rule.key == key) {
            Some(rule) if entry.value.watch.is_none() => {
                change(rule, entry.value).map_err(failed)?;
            }
            Some(_) => {
                return Err(failed(
                    "watch belongs to a rule of your own; this one is built in.".to_owned(),
                ));
            }
            None => rules.push(add(&key, entry.value).map_err(failed)?),
        }
    }
    if rules.len() > MAX_RULES {
        return Err(FileError::new(
            format!("There are more than {MAX_RULES} rules."),
            None,
        ));
    }
    Ok(rules)
}

fn add(key: &str, entry: Entry) -> Result<Rule, String> {
    let slug = (1..=64).contains(&key.len())
        && key
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
    if !slug {
        return Err("a rule's name is 1 to 64 lowercase letters, digits and dashes.".to_owned());
    }
    let watch = entry
        .watch
        .as_deref()
        .ok_or("no built-in rule has this name, and a rule of your own needs watch.")?;
    let field = FieldId::parse(watch)
        .filter(|field| {
            let kind = field.field().kind;
            matches!(kind, Kind::Number(_) | Kind::Gauges(_))
        })
        .ok_or_else(|| {
            format!("watch must be a field of numbers such as health.disk, not {watch}.")
        })?;
    let above = entry.above.ok_or("a rule of your own needs above.")?;
    let mut rule = Rule::new(key, Severity::Warning, Check::Above { field, above }, 0);
    change(&mut rule, entry)?;
    Ok(rule)
}

fn change(rule: &mut Rule, entry: Entry) -> Result<(), String> {
    if let Some(value) = entry.above {
        let Check::Above { above, .. } = &mut rule.check else {
            return Err("this rule has no above.".to_owned());
        };
        if !value.is_finite() {
            return Err("above must be a number.".to_owned());
        }
        *above = value;
    }
    if let Some(value) = entry.restarts {
        let Check::Restarts { count, .. } = &mut rule.check else {
            return Err("this rule has no restarts.".to_owned());
        };
        if value == 0 {
            return Err("restarts must be at least 1.".to_owned());
        }
        *count = value;
    }
    if let Some(minutes) = entry.minutes {
        if minutes > MAX_MINUTES {
            return Err(format!("minutes is at most {MAX_MINUTES}."));
        }
        rule.minutes = minutes;
    }
    if let Some(id) = entry.severity {
        rule.severity = Severity::parse(&id)
            .ok_or_else(|| format!("severity must be warning or critical, not {id}."))?;
    }
    rule.enabled = entry.enabled.unwrap_or(rule.enabled);
    if let Some(devices) = entry.devices {
        rule.devices = ids(&devices)?;
    }
    if let Some(devices) = entry.skip_devices {
        rule.skip_devices = ids(&devices)?;
    }
    rule.only = entry.only.unwrap_or_else(|| std::mem::take(&mut rule.only));
    rule.skip = entry.skip.unwrap_or_else(|| std::mem::take(&mut rule.skip));
    Ok(())
}

fn ids(devices: &[String]) -> Result<Vec<Uuid>, String> {
    devices
        .iter()
        .map(|id| Uuid::parse_str(id.trim()).map_err(|_| format!("{id} is not a device id.")))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule<'a>(rules: &'a [Rule], key: &str) -> &'a Rule {
        rules.iter().find(|rule| rule.key == key).expect("rule")
    }

    #[test]
    fn changes_built_in_rules_and_adds_new_ones() {
        assert_eq!(parse(" \n"), Ok(defaults()));
        let rules = parse(
            "rules:
  memory-high:
    above: 80
    minutes: 15
  container-stopped:
    skip: [backup, \"init-*\"]
  service-restarts:
    restarts: 3
  portable-offline:
    enabled: false
  backup-disk-full:
    watch: health.disk
    above: 95
    only: [/mnt/backup]
    severity: critical
    devices: [01937c1e-0000-7000-8000-000000000001]
",
        )
        .expect("parsed");
        assert_eq!(rules.len(), defaults().len() + 1);
        let memory = rule(&rules, "memory-high");
        assert_eq!(memory.minutes, 15);
        assert_eq!(
            memory.check,
            Check::Above {
                field: FieldId::Memory,
                above: 80.0
            }
        );
        assert_eq!(memory.severity, Severity::Warning, "kept");
        assert!(!rule(&rules, "container-stopped").includes("init-db"));
        assert!(!rule(&rules, "portable-offline").enabled);
        // The processor's sensors stay unless the file names others.
        assert!(!rule(&rules, "cpu-temperature").only.is_empty());
        let own = rule(&rules, "backup-disk-full");
        assert_eq!((own.severity, own.minutes), (Severity::Critical, 0));
        assert_eq!(own.devices.len(), 1);
    }

    #[test]
    fn errors_name_the_rule_and_line() {
        let error = parse("rules:\n  memory-high:\n    abov: 80\n").expect_err("typo");
        assert_eq!(error.line, Some(3), "{error:?}");
        for bad in [
            "  own:\n    above: 1\n",
            "  own:\n    watch: health.disk\n",
            "  own:\n    watch: device.os\n    above: 1\n",
            "  Own:\n    watch: health.disk\n    above: 1\n",
            "  memory-high:\n    watch: health.cpu\n",
            "  memory-high:\n    above: .nan\n",
            "  memory-high:\n    restarts: 2\n",
            "  disk-health:\n    above: 1\n",
            "  service-restarts:\n    restarts: 0\n",
            "  memory-high:\n    minutes: 20000\n",
            "  memory-high:\n    severity: loud\n",
            "  memory-high:\n    devices: [nas]\n",
        ] {
            let error = parse(&format!("rules:\n{bad}")).expect_err(bad);
            assert!(error.line.is_some(), "{bad}: {error:?}");
        }
    }
}
