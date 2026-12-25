//! `health.smart` (#167): what each disk says about itself. Asking a disk needs root, which the
//! agent does not have, so `headquarter-agent smart`, a root oneshot on a timer the owner turns
//! on, asks through `smartctl` and leaves the rows in a file the agent reads. Serial numbers are
//! not kept.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use headquarter_protocol::limits::VALUE_ITEMS;
use headquarter_protocol::{FieldId, Platform, Value};
use serde::Deserialize;

use crate::modules::Collector;
use crate::process;
use crate::system::clean;

type Record = BTreeMap<String, String>;

/// The state directory of `headquarter-agent-smart.service`.
const FILE: &str = "var/lib/headquarter-agent-smart/smart.json";

/// Older rows are not reported: an old `Passed` would look like good news.
const FRESH: Duration = Duration::from_secs(60 * 60);

/// A disk that waits for a command this long is stuck.
const TIMEOUT: Duration = Duration::from_secs(60);

const OUTPUT_BYTES: usize = 1024 * 1024;

/// ATA attributes that count sectors the disk could not read, with what to call them.
const SECTORS: [(u64, &str); 2] = [(197, "pending sectors"), (198, "unreadable sectors")];

pub struct Smart {
    file: PathBuf,
}

impl Smart {
    pub fn new(root: &Path) -> Self {
        Self {
            file: root.join(FILE),
        }
    }

    fn read(&self) -> Option<Vec<Record>> {
        let written = fs::metadata(&self.file).ok()?.modified().ok()?;
        // A time in the future comes from a clock that was set back.
        let age = SystemTime::now()
            .duration_since(written)
            .unwrap_or_default();
        (age <= FRESH).then(|| load(&self.file))?
    }
}

fn load(file: &Path) -> Option<Vec<Record>> {
    serde_json::from_slice(&fs::read(file).ok()?).ok()
}

impl Collector for Smart {
    fn fields(&self, _platform: Platform) -> Vec<FieldId> {
        vec![FieldId::Smart]
    }

    /// Until the timer ran for the first time.
    fn unavailable(&self, _platform: Platform) -> Vec<FieldId> {
        if self.file.exists() {
            Vec::new()
        } else {
            vec![FieldId::Smart]
        }
    }

    fn collect(&mut self, wanted: &BTreeSet<FieldId>, values: &mut BTreeMap<FieldId, Value>) {
        if wanted.contains(&FieldId::Smart)
            && let Some(rows) = self.read()
        {
            values.insert(FieldId::Smart, Value::Records(rows));
        }
    }
}

#[derive(Deserialize)]
struct Scan {
    #[serde(default)]
    devices: Vec<Found>,
}

#[derive(Deserialize)]
struct Found {
    name: String,
    #[serde(rename = "type")]
    kind: String,
}

/// The parts of `smartctl --json` output that are used.
#[derive(Deserialize)]
struct Answer {
    model_name: Option<String>,
    smart_status: Option<Verdict>,
    #[serde(default)]
    ata_smart_attributes: Attributes,
    #[serde(default)]
    smartctl: About,
}

#[derive(Deserialize)]
struct Verdict {
    passed: bool,
}

#[derive(Default, Deserialize)]
struct Attributes {
    #[serde(default)]
    table: Vec<Attribute>,
}

#[derive(Deserialize)]
struct Attribute {
    id: u64,
    raw: Raw,
}

#[derive(Deserialize)]
struct Raw {
    value: u64,
}

#[derive(Default, Deserialize)]
struct About {
    #[serde(default)]
    messages: Vec<Message>,
}

#[derive(Deserialize)]
struct Message {
    string: String,
}

/// Asks every disk and writes the rows: `headquarter-agent smart`, run as root by its timer.
/// Returns how many disks there are.
pub fn refresh() -> Result<usize, String> {
    let file = Path::new("/").join(FILE);
    let previous = load(&file).unwrap_or_default();
    let scan = process::run("smartctl", &["--scan-open", "--json"], TIMEOUT)?;
    let scan: Scan = serde_json::from_str(&scan)
        .map_err(|error| format!("smartctl listed the disks in a form not known: {error}"))?;
    let mut rows = Vec::new();
    for disk in scan.devices.iter().take(VALUE_ITEMS) {
        // `-n standby` leaves a sleeping disk asleep. The exit code has a bit for each thing
        // wrong with the disk, so the output decides, not the code.
        let arguments = [
            "--json", "-n", "standby", "-i", "-H", "-A", "-d", &disk.kind, &disk.name,
        ];
        let mut output = Vec::new();
        let _ = process::stream(
            "smartctl",
            &arguments,
            TIMEOUT,
            OUTPUT_BYTES,
            &mut |bytes| output.extend_from_slice(bytes),
        );
        let before = previous
            .iter()
            .find(|row| row.get("disk") == Some(&disk.name));
        rows.push(row(
            &disk.name,
            serde_json::from_slice(&output).ok(),
            before,
        ));
    }
    let text = serde_json::to_vec(&rows).map_err(|error| error.to_string())?;
    let new = file.with_extension("new");
    fs::write(&new, text)
        .and_then(|()| fs::rename(&new, &file))
        .map_err(|error| format!("{} could not be written: {error}", file.display()))?;
    Ok(rows.len())
}

/// The row of `disk` from its answer. `before` is its last row, which a sleeping disk keeps.
fn row(disk: &str, answer: Option<Answer>, before: Option<&Record>) -> Record {
    let asleep = answer.as_ref().is_some_and(|answer| {
        let mut messages = answer.smartctl.messages.iter();
        messages.any(|message| message.string.contains("mode, exit("))
    });
    if asleep && let Some(before) = before {
        return before.clone();
    }
    let passed = answer
        .as_ref()
        .and_then(|answer| Some(answer.smart_status.as_ref()?.passed));
    let (health, problem) = match (&answer, passed) {
        (_, Some(false)) => ("Failed", Some("The disk expects to fail".to_owned())),
        (Some(answer), Some(true)) => ("Passed", sectors(&answer.ata_smart_attributes)),
        // A disk that never answered has no SMART, such as many USB sticks.
        _ => {
            let answered =
                before.is_some_and(|row| row.contains_key("problem") || row["health"] != "Unknown");
            let silent = !asleep && answered;
            (
                "Unknown",
                silent.then(|| "The disk stopped answering".to_owned()),
            )
        }
    };
    let model = answer
        .and_then(|answer| clean(&answer.model_name?))
        .or_else(|| before?.get("model").cloned());
    [
        ("disk", clean(disk)),
        ("model", model),
        ("health", Some(health.to_owned())),
        ("problem", problem),
    ]
    .into_iter()
    .filter_map(|(key, value)| Some((key.to_owned(), value?)))
    .collect()
}

fn sectors(attributes: &Attributes) -> Option<String> {
    let found: Vec<String> = SECTORS
        .iter()
        .filter_map(|(id, name)| {
            let attribute = attributes.table.iter().find(|entry| entry.id == *id)?;
            (attribute.raw.value > 0).then(|| format!("{} {name}", attribute.raw.value))
        })
        .collect();
    (!found.is_empty()).then(|| found.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answered(json: &str, before: Option<&Record>) -> Record {
        row(
            "/dev/sda",
            Some(serde_json::from_str(json).expect("answer")),
            before,
        )
    }

    #[test]
    fn tells_a_healthy_disk_from_a_worn_a_failing_and_a_silent_one() {
        let healthy = answered(
            r#"{"model_name":"Example Disk","serial_number":"S3CRET","smart_status":{"passed":true},
                "ata_smart_attributes":{"table":[{"id":197,"raw":{"value":0,"string":"0"}}]}}"#,
            None,
        );
        assert_eq!(
            healthy,
            Record::from([
                ("disk".to_owned(), "/dev/sda".to_owned()),
                ("model".to_owned(), "Example Disk".to_owned()),
                ("health".to_owned(), "Passed".to_owned()),
            ])
        );
        assert!(
            Value::Records(vec![healthy.clone()])
                .check(FieldId::Smart)
                .is_ok()
        );
        let worn = answered(
            r#"{"smart_status":{"passed":true},"ata_smart_attributes":{"table":[
                {"id":197,"raw":{"value":8}},{"id":198,"raw":{"value":2}}]}}"#,
            None,
        );
        assert_eq!(worn["health"], "Passed");
        assert_eq!(worn["problem"], "8 pending sectors, 2 unreadable sectors");
        let failing = answered(r#"{"smart_status":{"passed":false}}"#, None);
        assert_eq!(failing["health"], "Failed");
        assert!(failing.contains_key("problem"));

        // A sleeping disk keeps what it said; one that stops answering is a problem, and stays one.
        let asleep = r#"{"smartctl":{"exit_status":2,"messages":[
            {"string":"Device is in STANDBY mode, exit(2)","severity":"information"}]}}"#;
        assert_eq!(answered(asleep, Some(&healthy)), healthy);
        assert_eq!(answered(asleep, None)["health"], "Unknown");
        let silent = row("/dev/sda", None, Some(&healthy));
        assert_eq!(silent["problem"], "The disk stopped answering");
        assert_eq!(silent["model"], "Example Disk");
        assert_eq!(row("/dev/sda", None, Some(&silent)), silent);
        // One that never had SMART is unknown, not broken.
        let stick = row("/dev/sda", None, None);
        assert_eq!(row("/dev/sda", None, Some(&stick)), stick);
        assert!(!stick.contains_key("problem"));
    }

    #[test]
    fn an_old_answer_is_not_reported() {
        let root = std::env::temp_dir().join(format!("hq-smart-{}", std::process::id()));
        let file = root.join(FILE);
        let mut smart = Smart::new(&root);
        assert_eq!(smart.unavailable(Platform::Linux), vec![FieldId::Smart]);
        fs::create_dir_all(file.parent().expect("directory")).expect("creates");
        fs::write(&file, r#"[{"disk":"/dev/sda","health":"Passed"}]"#).expect("writes");
        assert!(smart.unavailable(Platform::Linux).is_empty());
        let mut collect = || {
            let mut values = BTreeMap::new();
            smart.collect(&BTreeSet::from([FieldId::Smart]), &mut values);
            values.len()
        };
        assert_eq!(collect(), 1);
        let old = SystemTime::now() - FRESH - Duration::from_secs(60);
        fs::File::options()
            .write(true)
            .open(&file)
            .and_then(|file| file.set_modified(old))
            .expect("ages");
        assert_eq!(collect(), 0);
        fs::remove_dir_all(&root).expect("removes");
    }
}
