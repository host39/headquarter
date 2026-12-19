//! What the agent reads about the machine it runs on before any module does.

use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use headquarter_protocol::Platform;
use headquarter_protocol::limits::TEXT_BYTES;

/// OpenWrt when `/etc/openwrt_release` exists, plain Linux otherwise.
pub fn platform() -> Platform {
    if Path::new("/etc/openwrt_release").exists() {
        Platform::OpenWrt
    } else {
        Platform::Linux
    }
}

/// The kernel's host name, or `localhost` when it cannot be read.
pub fn hostname() -> String {
    read_line(Path::new("/proc/sys/kernel/hostname")).unwrap_or_else(|| "localhost".to_owned())
}

/// The first line of a small text file, trimmed, if it is valid message text (1 to 256 bytes
/// without control characters).
pub fn read_line(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let line = text.lines().next()?.trim();
    (!line.is_empty() && line.len() <= TEXT_BYTES && !line.chars().any(char::is_control))
        .then(|| line.to_owned())
}

/// The device clock in Unix milliseconds, as every message's `sent` carries it.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        })
}

/// Uniform random number in `0..=max` from the OS random generator; 0 if it fails.
pub fn random(max: u64) -> u64 {
    let mut bytes = [0; 8];
    if aws_lc_rs::rand::fill(&mut bytes).is_err() || max == 0 {
        return 0;
    }
    // The modulo bias is negligible for jitter.
    u64::from_le_bytes(bytes) % (max + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_one_clean_line() {
        let directory =
            std::env::temp_dir().join(format!("hq-agent-system-{}", uuid::Uuid::now_v7()));
        fs::create_dir_all(&directory).expect("directory");
        let file = directory.join("value");
        fs::write(&file, "  router-1 \nsecond\n").expect("write");
        assert_eq!(read_line(&file), Some("router-1".to_owned()));
        fs::write(&file, "\n").expect("write");
        assert_eq!(read_line(&file), None);
        assert_eq!(read_line(&directory.join("missing")), None);
        fs::remove_dir_all(&directory).expect("cleanup");
    }

    #[test]
    fn random_stays_in_range() {
        assert!((0..100).all(|_| random(9) <= 9));
        assert_eq!(random(0), 0);
    }
}
