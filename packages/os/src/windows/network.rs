//! Network adapters with their addresses and DNS servers.
#![expect(unsafe_code, reason = "calls into iphlpapi and walks its linked lists")]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ADDRESS,
};
use windows_sys::core::PWSTR;

use crate::windows::narrow;

/// A connected adapter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Adapter {
    /// The name Windows shows: `Ethernet`, `Wi-Fi`.
    pub name: String,
    /// The driver's name for it: `WireGuard Tunnel`.
    pub description: String,
    /// Lower is preferred.
    pub metric: u32,
    /// Addresses with their prefix length.
    pub addresses: Vec<(IpAddr, u8)>,
    pub dns: Vec<IpAddr>,
}

/// The adapters that are up.
pub fn adapters() -> Option<Vec<Adapter>> {
    let mut size = 16 * 1024_u32;
    // The list can grow between two calls, so the size is asked for again a few times.
    for _ in 0..4 {
        // 8-byte units, for the alignment of the struct.
        let mut buffer = vec![0_u64; (size as usize).div_ceil(8)];
        let first = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: `first` points to at least `size` aligned bytes.
        let status = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
                ptr::null(),
                first,
                &raw mut size,
            )
        };
        match status {
            // SAFETY: the call filled the buffer, which outlives the walk.
            ERROR_SUCCESS => return Some(unsafe { walk(first) }),
            ERROR_BUFFER_OVERFLOW => {}
            _ => return None,
        }
    }
    None
}

/// # Safety
///
/// `next` is null or the head of a list `GetAdaptersAddresses` filled.
unsafe fn walk(mut next: *const IP_ADAPTER_ADDRESSES_LH) -> Vec<Adapter> {
    let mut adapters = Vec::new();
    // SAFETY: the list ends with null, and every pointer in it is null or points into its buffer.
    while let Some(adapter) = unsafe { next.as_ref() } {
        next = adapter.Next;
        if adapter.OperStatus != IfOperStatusUp {
            continue;
        }
        let mut addresses = Vec::new();
        let mut unicast = adapter.FirstUnicastAddress;
        // SAFETY: as above.
        while let Some(entry) = unsafe { unicast.as_ref() } {
            unicast = entry.Next;
            // SAFETY: as above.
            if let Some(ip) = unsafe { ip(&entry.Address) } {
                addresses.push((ip, entry.OnLinkPrefixLength));
            }
        }
        let mut dns = Vec::new();
        let mut server = adapter.FirstDnsServerAddress;
        // SAFETY: as above.
        while let Some(entry) = unsafe { server.as_ref() } {
            server = entry.Next;
            // SAFETY: as above.
            dns.extend(unsafe { ip(&entry.Address) });
        }
        adapters.push(Adapter {
            // SAFETY: both names are null or NUL-terminated.
            name: unsafe { string(adapter.FriendlyName) },
            // SAFETY: as above.
            description: unsafe { string(adapter.Description) },
            metric: adapter.Ipv4Metric.min(adapter.Ipv6Metric),
            addresses,
            dns,
        });
    }
    adapters
}

/// # Safety
///
/// `address` points to a socket address as long as it says, or to null.
unsafe fn ip(address: &SOCKET_ADDRESS) -> Option<IpAddr> {
    let length = usize::try_from(address.iSockaddrLength).ok()?;
    // SAFETY: the family is the first field of every socket address.
    let family = unsafe { address.lpSockaddr.as_ref() }?.sa_family;
    if family == AF_INET && length >= size_of::<SOCKADDR_IN>() {
        // SAFETY: the family and the length say it is a `SOCKADDR_IN`; any bytes are valid in it.
        let ip = unsafe {
            address
                .lpSockaddr
                .cast::<SOCKADDR_IN>()
                .read_unaligned()
                .sin_addr
                .S_un
                .S_addr
        };
        // Network byte order in memory.
        Some(Ipv4Addr::from(ip.to_ne_bytes()).into())
    } else if family == AF_INET6 && length >= size_of::<SOCKADDR_IN6>() {
        // SAFETY: as above, for a `SOCKADDR_IN6`.
        let ip = unsafe {
            address
                .lpSockaddr
                .cast::<SOCKADDR_IN6>()
                .read_unaligned()
                .sin6_addr
                .u
                .Byte
        };
        Some(Ipv6Addr::from(ip).into())
    } else {
        None
    }
}

/// # Safety
///
/// `text` is null or NUL-terminated.
unsafe fn string(text: PWSTR) -> String {
    if text.is_null() {
        return String::new();
    }
    let mut length = 0;
    // SAFETY: stops at the NUL.
    while unsafe { *text.add(length) } != 0 {
        length += 1;
    }
    // SAFETY: `length` units were just read.
    narrow(unsafe { std::slice::from_raw_parts(text, length) })
}
