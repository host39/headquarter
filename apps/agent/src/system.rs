//! What the agent reads about the machine it runs on before any module does.

use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use headquarter_protocol::Platform;
use headquarter_protocol::limits::{TEXT_BYTES, VALUE_ITEMS};

/// The platform of an Android, Windows or macOS build; otherwise OpenWrt when
/// `/etc/openwrt_release` exists, plain Linux when it does not.
pub fn platform() -> Platform {
    if cfg!(target_os = "android") {
        Platform::Android
    } else if cfg!(windows) {
        Platform::Windows
    } else if cfg!(target_os = "macos") {
        Platform::MacOs
    } else if Path::new("/etc/openwrt_release").exists() {
        Platform::OpenWrt
    } else {
        Platform::Linux
    }
}

/// The computer's name, or `localhost` when it cannot be read.
#[cfg(windows)]
pub fn hostname() -> String {
    headquarter_os::windows::hostname().unwrap_or_else(|| "localhost".to_owned())
}

/// The computer's name without the `.local` macOS adds for its own network discovery, or
/// `localhost` when it cannot be read.
#[cfg(target_os = "macos")]
pub fn hostname() -> String {
    headquarter_os::macos::text("kern.hostname")
        .and_then(|name| clean(name.strip_suffix(".local").unwrap_or(&name)))
        .unwrap_or_else(|| "localhost".to_owned())
}

/// The kernel's host name, or `localhost` when it cannot be read.
#[cfg(not(any(windows, target_os = "macos")))]
pub fn hostname() -> String {
    read_line(Path::new("/proc/sys/kernel/hostname")).unwrap_or_else(|| "localhost".to_owned())
}

/// The first line of a small text file, trimmed, if it is valid message text (1 to 256 bytes
/// without control characters). Trailing NUL bytes (device tree strings) are dropped.
pub fn read_line(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let line = text.lines().next()?.trim_end_matches('\0').trim();
    (!line.is_empty() && line.len() <= TEXT_BYTES && !line.chars().any(char::is_control))
        .then(|| line.to_owned())
}

/// `text` trimmed and cut to [`TEXT_BYTES`] at a character boundary, if it is not empty and has
/// no control characters.
pub fn clean(text: &str) -> Option<String> {
    let text = text.trim();
    if text.is_empty() || text.chars().any(char::is_control) {
        return None;
    }
    let mut end = text.len().min(TEXT_BYTES);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    Some(text[..end].to_owned())
}

/// The end of `text` in at most `bytes`, without control characters: the reason of a failure,
/// which says at its end what became of it.
pub fn end_of(text: &str, bytes: usize) -> String {
    let text: String = text
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect();
    let text = text.trim();
    if text.len() <= bytes {
        return text.to_owned();
    }
    let mut start = text.len() - bytes.saturating_sub("…".len());
    while !text.is_char_boundary(start) {
        start += 1;
    }
    format!("…{}", &text[start..])
}

/// A share as a percentage with one decimal, held to 0 to 100.
pub fn percent(share: f64) -> f64 {
    round(share * 100.0).clamp(0.0, 100.0)
}

/// One decimal.
pub fn round(value: f64) -> f64 {
    (value * 10.0).round() / 10.0
}

/// Tailscale's CGNAT range `100.64.0.0/10` and its ULA prefix `fd7a:115c:a1e0::/48`.
pub fn tailscale(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            a == 100 && (64..128).contains(&b)
        }
        IpAddr::V6(ip) => ip.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
    }
}

pub fn link_local(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(ip) if ip.is_unicast_link_local())
}

/// The `nameserver` entries of a resolv.conf file, in order, without repeats; `None` when the
/// file is missing or lists none.
pub fn servers(path: &Path) -> Option<Vec<String>> {
    let text = fs::read_to_string(path).ok()?;
    let mut servers = Vec::new();
    for line in text.lines() {
        let mut words = line.split_whitespace();
        if words.next() == Some("nameserver")
            && let Some(server) = words.next().and_then(clean)
            && !servers.contains(&server)
            && servers.len() < VALUE_ITEMS
        {
            servers.push(server);
        }
    }
    (!servers.is_empty()).then_some(servers)
}

/// A number read from the first line of a file.
pub fn read_number<T: std::str::FromStr>(path: &Path) -> Option<T> {
    read_line(path)?.parse().ok()
}

/// The entries of a directory, sorted by name so instance keys stay stable; empty when it
/// cannot be read.
pub fn entries(path: &Path) -> Vec<std::path::PathBuf> {
    let mut entries: Vec<_> = fs::read_dir(path)
        .map(|entries| entries.flatten().map(|entry| entry.path()).collect())
        .unwrap_or_default();
    entries.sort();
    entries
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
        fs::write(&file, "Raspberry Pi 4\0").expect("write");
        assert_eq!(read_line(&file), Some("Raspberry Pi 4".to_owned()));
        fs::remove_dir_all(&directory).expect("cleanup");
    }

    #[test]
    fn cleans_text() {
        assert_eq!(clean("  eth0 "), Some("eth0".to_owned()));
        assert_eq!(clean(" \t"), None);
        assert_eq!(clean("a\u{7}b"), None);
        let long = "é".repeat(200);
        let cut = clean(&long).expect("text");
        assert!(cut.len() <= TEXT_BYTES && cut.chars().all(|c| c == 'é'));
    }

    #[test]
    fn keeps_the_end_of_a_long_reason() {
        let long = format!("{}\nrolled back", "é".repeat(200));
        let cut = end_of(&long, 64);
        assert!(cut.len() <= 64 && cut.starts_with('…') && cut.ends_with(" rolled back"));
        assert_eq!(end_of("short\t", 64), "short");
        // The hub takes what comes out, however long the reason was.
        let results = headquarter_protocol::Results {
            results: vec![headquarter_protocol::CommandResult {
                id: uuid::Uuid::nil(),
                outcome: headquarter_protocol::Outcome::Failed {
                    reason: end_of(&"x\n".repeat(1000), TEXT_BYTES),
                },
            }],
            sent: 1,
        };
        assert_eq!(results.validate(), Ok(()));
    }

    #[test]
    fn random_stays_in_range() {
        assert!((0..100).all(|_| random(9) <= 9));
        assert_eq!(random(0), 0);
    }
}
