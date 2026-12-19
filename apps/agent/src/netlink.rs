//! The interface addresses of the machine from one rtnetlink dump (`RTM_GETADDR`), over a plain
//! socket: no process, no C library call, no unsafe code. The framing helpers are shared with
//! [`crate::wireguard`].

use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};

pub(crate) const AF_NETLINK: i32 = 16;
const NETLINK_ROUTE: i32 = 0;
pub(crate) const AF_INET: u8 = 2;
pub(crate) const AF_INET6: u8 = 10;
pub(crate) const NLMSG_ERROR: u16 = 2;
pub(crate) const NLMSG_DONE: u16 = 3;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
pub(crate) const NLM_F_REQUEST: u16 = 0x1;
pub(crate) const NLM_F_DUMP: u16 = 0x300;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
/// Header of every netlink message: length, type, flags, sequence, port.
pub(crate) const HEADER: usize = 16;
/// `struct ifaddrmsg`: family, prefix length, flags, scope, interface index.
const IFADDRMSG: usize = 8;

/// One address of one interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    /// The interface index; `/sys/class/net/<name>/ifindex` names it.
    pub index: u32,
    pub ip: IpAddr,
    pub prefix: u8,
}

/// Every address of every interface, or `None` when the kernel cannot be asked.
pub fn addresses() -> Option<Vec<Address>> {
    let socket = Socket::new(
        Domain::from(AF_NETLINK),
        Type::RAW,
        Some(Protocol::from(NETLINK_ROUTE)),
    )
    .ok()?;
    socket.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    socket.send(&request()).ok()?;
    let mut addresses = Vec::new();
    let mut buffer = vec![0; 16 * 1024];
    loop {
        let read = (&socket).read(&mut buffer).ok()?;
        if read == 0 || parse(&buffer[..read], &mut addresses)? {
            return Some(addresses);
        }
    }
}

/// A dump request for the addresses of every family.
fn request() -> Vec<u8> {
    let length = u32::try_from(HEADER + IFADDRMSG).unwrap_or(u32::MAX);
    let mut request = Vec::with_capacity(HEADER + IFADDRMSG);
    request.extend(length.to_ne_bytes());
    request.extend(RTM_GETADDR.to_ne_bytes());
    request.extend((NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    request.extend(1_u32.to_ne_bytes());
    request.extend(0_u32.to_ne_bytes());
    request.extend([0; IFADDRMSG]);
    request
}

/// Adds the addresses in one datagram of the dump. `Some(true)` once the dump is done, `None`
/// when the kernel reported an error or a message is malformed.
pub fn parse(mut bytes: &[u8], addresses: &mut Vec<Address>) -> Option<bool> {
    while bytes.len() >= HEADER {
        let length = usize::try_from(u32_at(bytes, 0)?).ok()?;
        if length < HEADER || length > bytes.len() {
            return None;
        }
        let message = &bytes[..length];
        match u16_at(message, 4)? {
            NLMSG_DONE => return Some(true),
            NLMSG_ERROR => {
                return (i32::from_ne_bytes(array(message, HEADER)?) == 0).then_some(true);
            }
            RTM_NEWADDR => addresses.extend(address(&message[HEADER..])),
            _ => {}
        }
        bytes = bytes.get(align(length)..).unwrap_or_default();
    }
    Some(false)
}

/// The address in an `RTM_NEWADDR` body. `IFA_LOCAL` is the interface's own address on
/// point-to-point links, where `IFA_ADDRESS` is the peer.
fn address(body: &[u8]) -> Option<Address> {
    let family = *body.first()?;
    let prefix = *body.get(1)?;
    let index = u32_at(body, 4)?;
    let mut local = None;
    let mut any = None;
    let mut attributes = body.get(IFADDRMSG..)?;
    while attributes.len() >= 4 {
        let length = usize::from(u16_at(attributes, 0)?);
        if length < 4 || length > attributes.len() {
            break;
        }
        let data = &attributes[4..length];
        let ip = match (family, data.len()) {
            (AF_INET, 4) => Some(IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(data).ok()?))),
            (AF_INET6, 16) => Some(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(data).ok()?))),
            _ => None,
        };
        match u16_at(attributes, 2)? {
            IFA_LOCAL => local = ip.or(local),
            IFA_ADDRESS => any = ip.or(any),
            _ => {}
        }
        attributes = attributes.get(align(length)..).unwrap_or_default();
    }
    Some(Address {
        index,
        ip: local.or(any)?,
        prefix,
    })
}

pub(crate) fn align(length: usize) -> usize {
    (length + 3) & !3
}

pub(crate) fn array<const N: usize>(bytes: &[u8], at: usize) -> Option<[u8; N]> {
    bytes.get(at..at + N)?.try_into().ok()
}

pub(crate) fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    array(bytes, at).map(u16::from_ne_bytes)
}

pub(crate) fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    array(bytes, at).map(u32::from_ne_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attribute(kind: u16, data: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend(u16::try_from(4 + data.len()).expect("small").to_ne_bytes());
        bytes.extend(kind.to_ne_bytes());
        bytes.extend(data);
        bytes.resize(align(bytes.len()), 0);
        bytes
    }

    fn message(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend(
            u32::try_from(HEADER + body.len())
                .expect("small")
                .to_ne_bytes(),
        );
        bytes.extend(kind.to_ne_bytes());
        bytes.extend(2_u16.to_ne_bytes());
        bytes.extend(1_u32.to_ne_bytes());
        bytes.extend(0_u32.to_ne_bytes());
        bytes.extend(body);
        bytes.resize(align(bytes.len()), 0);
        bytes
    }

    fn new_address(family: u8, prefix: u8, index: u32, attributes: &[Vec<u8>]) -> Vec<u8> {
        let mut body = vec![family, prefix, 0, 0];
        body.extend(index.to_ne_bytes());
        attributes
            .iter()
            .for_each(|attribute| body.extend(attribute));
        message(RTM_NEWADDR, &body)
    }

    #[test]
    fn parses_a_dump() {
        let peer = [10, 0, 0, 2];
        let mut first = new_address(
            AF_INET,
            32,
            4,
            &[
                attribute(IFA_ADDRESS, &peer),
                attribute(IFA_LOCAL, &[10, 0, 0, 1]),
                attribute(3, b"wg0\0"),
            ],
        );
        first.extend(new_address(
            AF_INET6,
            64,
            2,
            &[attribute(
                IFA_ADDRESS,
                &"2001:db8::5".parse::<Ipv6Addr>().expect("ip").octets(),
            )],
        ));
        let mut addresses = Vec::new();
        assert_eq!(parse(&first, &mut addresses), Some(false));
        assert_eq!(
            parse(&message(NLMSG_DONE, &[0; 4]), &mut addresses),
            Some(true)
        );
        assert_eq!(
            addresses,
            vec![
                Address {
                    index: 4,
                    ip: "10.0.0.1".parse().expect("ip"),
                    prefix: 32
                },
                Address {
                    index: 2,
                    ip: "2001:db8::5".parse().expect("ip"),
                    prefix: 64
                },
            ]
        );
    }

    #[test]
    fn rejects_errors_and_garbage() {
        let mut addresses = Vec::new();
        assert_eq!(
            parse(
                &message(NLMSG_ERROR, &(-1_i32).to_ne_bytes()),
                &mut addresses
            ),
            None
        );
        let mut truncated = new_address(AF_INET, 24, 1, &[attribute(IFA_ADDRESS, &[1, 2, 3, 4])]);
        truncated.truncate(10);
        assert_eq!(parse(&truncated, &mut addresses), Some(false));
        let mut lying = new_address(AF_INET, 24, 1, &[]);
        lying[0] = 200;
        assert_eq!(parse(&lying, &mut addresses), None);
        // An address attribute of the wrong size is skipped, not misread.
        let odd = new_address(AF_INET, 24, 1, &[attribute(IFA_ADDRESS, &[1, 2, 3])]);
        assert_eq!(parse(&odd, &mut addresses), Some(false));
        assert!(addresses.is_empty());
    }

    #[test]
    fn asks_the_real_kernel() {
        let addresses = addresses().expect("rtnetlink answers");
        assert!(addresses.iter().any(|address| address.ip.is_loopback()));
    }
}
