//! macOS: `sysctl`, the Mach host statistics, `getifaddrs` and IOKit's power sources.
#![expect(unsafe_code, reason = "calls into libSystem")]

mod battery;
mod health;
mod network;

use std::ffi::{CStr, CString};
use std::ptr;

pub use battery::battery;
pub use health::{Memory, Ticks, Volume, load, memory, ticks, uptime, volumes};
pub use network::{Address, addresses};

/// A text value of `sysctl`, such as `hw.model`.
pub fn text(name: &str) -> Option<String> {
    let name = CString::new(name).ok()?;
    let mut size = 0;
    // SAFETY: a NUL-terminated name; without a buffer the call only writes the size.
    let sized = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            ptr::null_mut(),
            &raw mut size,
            ptr::null_mut(),
            0,
        )
    };
    if sized != 0 {
        return None;
    }
    let mut buffer = vec![0_u8; size];
    // SAFETY: `buffer` holds `size` bytes and both live through the call.
    let read = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            buffer.as_mut_ptr().cast(),
            &raw mut size,
            ptr::null_mut(),
            0,
        )
    };
    if read != 0 {
        return None;
    }
    let text = CStr::from_bytes_until_nul(&buffer).ok()?.to_str().ok()?;
    (!text.is_empty()).then(|| text.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_this_computer() {
        assert!(text("kern.osproductversion").is_some_and(|version| version.contains('.')));
        assert_eq!(text("hw.no-such-name"), None);
        assert!(uptime().is_some_and(|uptime| uptime.as_secs() > 0));
        assert!(load().is_some_and(|load| load >= 0.0));
        let memory = memory().expect("memory");
        assert!(memory.used > 0 && memory.used <= memory.total, "{memory:?}");
        let ticks = ticks().expect("ticks");
        assert!(ticks.idle > 0);
        let volumes = volumes();
        let root = volumes.iter().find(|volume| volume.path == "/");
        assert!(root.is_some_and(|root| root.free > 0 && root.free < root.total));
        let addresses = addresses().expect("addresses");
        assert!(addresses.iter().any(|address| address.ip.is_loopback()));
        assert!(battery().is_none_or(|charge| charge <= 100));
    }
}
