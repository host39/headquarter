//! The bounded offline buffers ([ADR-008], "Offline Buffer"; #52 for log lines): samples and log
//! lines wait in memory until the hub takes them, oldest first; when the cap is reached the
//! oldest are dropped. Not written to flash, so a reboot during an outage loses them, except on a
//! phone, whose process ends between runs: there the agent keeps its samples in a file
//! ([`crate::Agent::cycle`]).
//!
//! [ADR-008]: https://github.com/host39/headquarter/blob/main/docs/adr/008-agent-transport-and-wire-protocol.md

use std::collections::VecDeque;

use serde::Serialize;

/// A ring of items capped by the size of their JSON: samples or log lines.
pub struct Buffer<T> {
    samples: VecDeque<(T, usize)>,
    bytes: usize,
    cap: usize,
}

impl<T: Serialize + Clone> Buffer<T> {
    pub fn new(cap: usize) -> Self {
        Self {
            samples: VecDeque::new(),
            bytes: 0,
            cap,
        }
    }

    /// Adds an item and returns how many old items were dropped to make room.
    pub fn push(&mut self, sample: T) -> usize {
        let size = serde_json::to_vec(&sample).map_or(0, |json| json.len());
        self.samples.push_back((sample, size));
        self.bytes += size;
        let mut dropped = 0;
        while self.bytes > self.cap && self.samples.len() > 1 {
            if let Some((_, size)) = self.samples.pop_front() {
                self.bytes -= size;
                dropped += 1;
            }
        }
        dropped
    }

    /// The oldest items, at most `count`, whose JSON together stays within `bytes`; at least one
    /// when any wait.
    pub fn batch(&self, bytes: usize, count: usize) -> Vec<T> {
        let mut total = 0;
        let mut batch = Vec::new();
        for (sample, size) in &self.samples {
            total += size + 1;
            if (total > bytes || batch.len() == count) && !batch.is_empty() {
                break;
            }
            batch.push(sample.clone());
        }
        batch
    }

    /// Removes the oldest `count` items once the hub took them.
    pub fn remove(&mut self, count: usize) {
        for (_, size) in self.samples.drain(..count.min(self.samples.len())) {
            self.bytes -= size;
        }
    }

    /// Every waiting item, oldest first.
    pub fn items(&self) -> impl Iterator<Item = &T> {
        self.samples.iter().map(|(sample, _)| sample)
    }

    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use headquarter_protocol::{FieldId, Sample, Value};

    use super::*;

    fn sample(time: u64) -> Sample {
        Sample {
            time,
            values: BTreeMap::from([(FieldId::Cpu, Value::Number(1.0))]),
        }
    }

    fn size() -> usize {
        serde_json::to_vec(&sample(1000)).expect("json").len()
    }

    #[test]
    fn drops_the_oldest_samples_at_the_cap() {
        let mut buffer = Buffer::new(size() * 3);
        for time in 1000..1003 {
            assert_eq!(buffer.push(sample(time)), 0);
        }
        assert_eq!(buffer.push(sample(1003)), 1);
        let times: Vec<u64> = buffer
            .batch(usize::MAX, usize::MAX)
            .iter()
            .map(|s| s.time)
            .collect();
        assert_eq!(times, [1001, 1002, 1003]);
    }

    #[test]
    fn batches_oldest_first_within_the_size() {
        let mut buffer = Buffer::new(usize::MAX);
        for time in 1000..1005 {
            buffer.push(sample(time));
        }
        let batch = buffer.batch((size() + 1) * 2, usize::MAX);
        assert_eq!(
            batch.iter().map(|s| s.time).collect::<Vec<_>>(),
            [1000, 1001]
        );
        buffer.remove(batch.len());
        assert_eq!(
            buffer
                .batch(1, usize::MAX)
                .iter()
                .map(|s| s.time)
                .collect::<Vec<_>>(),
            [1002]
        );
        assert_eq!(buffer.batch(usize::MAX, 2).len(), 2);
        buffer.remove(10);
        assert!(buffer.is_empty() && buffer.batch(usize::MAX, usize::MAX).is_empty());
    }
}
