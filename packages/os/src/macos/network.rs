//! Interface addresses.
#![expect(unsafe_code, reason = "calls into libSystem")]

use std::ffi::CStr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr;

/// An address of an interface that is up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub interface: String,
    pub ip: IpAddr,
    pub prefix: u8,
}

/// Every address of the interfaces that are up; `None` when they cannot be read.
pub fn addresses() -> Option<Vec<Address>> {
    let mut first = ptr::null_mut();
    // SAFETY: a valid out pointer, freed below.
    if unsafe { libc::getifaddrs(&raw mut first) } != 0 {
        return None;
    }
    let mut found = Vec::new();
    let mut next = first;
    // SAFETY: `next` is null or an entry of the list, which lives until it is freed.
    while let Some(entry) = unsafe { next.as_ref() } {
        next = entry.ifa_next;
        if entry.ifa_flags & libc::IFF_UP.cast_unsigned() == 0 {
            continue;
        }
        // SAFETY: both are null or a socket address of this entry.
        let (ip, mask) = unsafe { (ip(entry.ifa_addr), ip(entry.ifa_netmask)) };
        // SAFETY: the name ends with a NUL.
        let name = unsafe { CStr::from_ptr(entry.ifa_name) };
        if let (Some(ip), Ok(name)) = (ip, name.to_str()) {
            found.push(Address {
                interface: name.to_owned(),
                ip,
                prefix: prefix(mask, ip),
            });
        }
    }
    // SAFETY: the list from above, not used again.
    unsafe { libc::freeifaddrs(first) };
    Some(found)
}

/// # Safety
///
/// `address` is null or points to a socket address of the length its family has.
unsafe fn ip(address: *const libc::sockaddr) -> Option<IpAddr> {
    // SAFETY: as the caller promises.
    let family = i32::from(unsafe { address.as_ref() }?.sa_family);
    match family {
        libc::AF_INET => {
            // SAFETY: the family says which struct it is.
            let address = unsafe { address.cast::<libc::sockaddr_in>().read_unaligned() };
            Some(Ipv4Addr::from(u32::from_be(address.sin_addr.s_addr)).into())
        }
        libc::AF_INET6 => {
            // SAFETY: the family says which struct it is.
            let address = unsafe { address.cast::<libc::sockaddr_in6>().read_unaligned() };
            Some(Ipv6Addr::from(address.sin6_addr.s6_addr).into())
        }
        _ => None,
    }
}

/// The length of a network mask; the whole address without one.
fn prefix(mask: Option<IpAddr>, ip: IpAddr) -> u8 {
    let ones = match mask {
        Some(IpAddr::V4(mask)) => mask.to_bits().leading_ones(),
        Some(IpAddr::V6(mask)) => mask.to_bits().leading_ones(),
        None if ip.is_ipv4() => 32,
        None => 128,
    };
    u8::try_from(ones).unwrap_or(128)
}
