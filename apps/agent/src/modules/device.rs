//! The device fields every platform has: host name, kernel release and uptime, read from
//! `/proc`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use headquarter_protocol::{FieldId, Platform, Value};

use crate::modules::Collector;
use crate::system::read_line;

pub struct Device {
    proc: PathBuf,
}

impl Device {
    /// Reads under `proc`, normally `/proc`.
    pub fn new(proc: impl Into<PathBuf>) -> Self {
        Self { proc: proc.into() }
    }
}

impl Collector for Device {
    fn fields(&self, _platform: Platform) -> Vec<FieldId> {
        vec![FieldId::Hostname, FieldId::Kernel, FieldId::Uptime]
    }

    fn collect(&mut self, wanted: &BTreeSet<FieldId>, values: &mut BTreeMap<FieldId, Value>) {
        let read = |path: &str| read_line(&self.proc.join(path));
        if wanted.contains(&FieldId::Hostname)
            && let Some(name) = read("sys/kernel/hostname")
        {
            values.insert(FieldId::Hostname, Value::Text(name));
        }
        if wanted.contains(&FieldId::Kernel)
            && let Some(release) = read("sys/kernel/osrelease")
        {
            values.insert(FieldId::Kernel, Value::Text(release));
        }
        if wanted.contains(&FieldId::Uptime)
            && let Some(seconds) = read("uptime")
                .as_deref()
                .and_then(|line| line.split_whitespace().next())
                .and_then(|seconds| seconds.parse::<f64>().ok())
        {
            values.insert(FieldId::Uptime, Value::Number(seconds.floor()));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn reads_the_wanted_fields_from_proc() {
        let proc = std::env::temp_dir().join(format!("hq-agent-proc-{}", uuid::Uuid::now_v7()));
        fs::create_dir_all(proc.join("sys/kernel")).expect("directories");
        fs::write(proc.join("sys/kernel/hostname"), "router-1\n").expect("write");
        fs::write(proc.join("sys/kernel/osrelease"), "6.12.40\n").expect("write");
        fs::write(proc.join("uptime"), "3600.42 7000.00\n").expect("write");
        let mut device = Device::new(&proc);
        let mut values = BTreeMap::new();
        device.collect(
            &BTreeSet::from([FieldId::Hostname, FieldId::Uptime]),
            &mut values,
        );
        assert_eq!(
            values,
            BTreeMap::from([
                (FieldId::Hostname, Value::Text("router-1".to_owned())),
                (FieldId::Uptime, Value::Number(3600.0)),
            ])
        );
        fs::remove_dir_all(&proc).expect("cleanup");
    }

    #[test]
    fn reads_the_real_proc() {
        let mut values = BTreeMap::new();
        Device::new("/proc").collect(&FieldId::ALL.iter().copied().collect(), &mut values);
        assert!(values.contains_key(&FieldId::Uptime));
    }
}
