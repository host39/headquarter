//! The peers of the machine's WireGuard interfaces, asked of the kernel over generic netlink
//! (`WG_CMD_GET_DEVICE`), the interface `wg show` uses, without the `wg` tool or ubus. The kernel
//! answers only `CAP_NET_ADMIN`, which the agent has as root on OpenWrt.
//!
//! The answer also carries the interface's private key and each peer's preshared key. They are
//! never parsed or copied, and the receive buffer is zeroed before it is freed.

use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};

use crate::netlink::{
    AF_INET, AF_INET6, AF_NETLINK, HEADER, NLM_F_DUMP, NLM_F_REQUEST, NLMSG_DONE, NLMSG_ERROR,
    align, array, u16_at, u32_at,
};

const NETLINK_GENERIC: i32 = 16;
const GENL_ID_CTRL: u16 = 0x10;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;
const WG_CMD_GET_DEVICE: u8 = 0;
const WG_GENL_VERSION: u8 = 1;
const WGDEVICE_A_IFNAME: u16 = 2;
const WGDEVICE_A_PEERS: u16 = 8;
const WGPEER_A_PUBLIC_KEY: u16 = 1;
const WGPEER_A_ENDPOINT: u16 = 4;
const WGPEER_A_LAST_HANDSHAKE_TIME: u16 = 6;
/// `struct genlmsghdr`: command, version, reserved.
const GENL_HEADER: usize = 4;
/// Clears `NLA_F_NESTED` and `NLA_F_NET_BYTEORDER` from an attribute type.
const TYPE_MASK: u16 = 0x3fff;
const NLM_F_MULTI: u16 = 0x2;

/// One peer of one WireGuard interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    pub interface: String,
    /// The peer's public key, base64 as `wg` prints it.
    pub key: String,
    pub endpoint: Option<SocketAddr>,
    /// Unix seconds of the latest handshake; `None` before the first.
    pub handshake: Option<u64>,
}

/// The peers of the named interfaces, or `None` when the kernel has no WireGuard or refuses the
/// question. With no names it only checks that WireGuard can be asked.
pub fn peers(interfaces: &[String]) -> Option<Vec<Peer>> {
    let socket = Socket::new(
        Domain::from(AF_NETLINK),
        Type::RAW,
        Some(Protocol::from(NETLINK_GENERIC)),
    )
    .ok()?;
    socket.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    let mut buffer = vec![0; 32 * 1024];
    let peers = ask(&socket, interfaces, &mut buffer);
    buffer.fill(0);
    std::hint::black_box(&buffer);
    peers
}

fn ask(socket: &Socket, interfaces: &[String], buffer: &mut [u8]) -> Option<Vec<Peer>> {
    let mut name = b"wireguard".to_vec();
    name.push(0);
    socket
        .send(&request(
            GENL_ID_CTRL,
            NLM_F_REQUEST,
            CTRL_CMD_GETFAMILY,
            1,
            &attribute(CTRL_ATTR_FAMILY_NAME, &name),
        ))
        .ok()?;
    let mut family = None;
    receive(socket, buffer, |kind, body| {
        if kind == GENL_ID_CTRL {
            family = attributes(body.get(GENL_HEADER..)?)
                .find(|(kind, _)| *kind == CTRL_ATTR_FAMILY_ID)
                .and_then(|(_, data)| u16_at(data, 0));
        }
        Some(())
    })?;
    let family = family?;
    let mut peers = Vec::new();
    for interface in interfaces {
        let mut name = interface.as_bytes().to_vec();
        name.push(0);
        socket
            .send(&request(
                family,
                NLM_F_REQUEST | NLM_F_DUMP,
                WG_CMD_GET_DEVICE,
                WG_GENL_VERSION,
                &attribute(WGDEVICE_A_IFNAME, &name),
            ))
            .ok()?;
        receive(socket, buffer, |kind, body| {
            if kind == family {
                device(body, interface, &mut peers);
            }
            Some(())
        })?;
    }
    Some(peers)
}

/// Reads datagrams until the answer to the last request is complete, handing each message's
/// type and body to `each`. `None` on an error answer, a timeout or a malformed message.
fn receive(
    socket: &Socket,
    buffer: &mut [u8],
    mut each: impl FnMut(u16, &[u8]) -> Option<()>,
) -> Option<()> {
    loop {
        let read = (&*socket).read(buffer).ok()?;
        if read == 0 {
            return None;
        }
        let mut bytes = &buffer[..read];
        let mut multipart = false;
        while bytes.len() >= HEADER {
            let length = usize::try_from(u32_at(bytes, 0)?).ok()?;
            if length < HEADER || length > bytes.len() {
                return None;
            }
            let kind = u16_at(bytes, 4)?;
            multipart |= u16_at(bytes, 6)? & NLM_F_MULTI != 0;
            match kind {
                NLMSG_DONE => return Some(()),
                NLMSG_ERROR => {
                    return (i32::from_ne_bytes(array(bytes, HEADER)?) == 0).then_some(());
                }
                _ => each(kind, &bytes[HEADER..length])?,
            }
            bytes = bytes.get(align(length)..).unwrap_or_default();
        }
        if !multipart {
            return Some(());
        }
    }
}

/// Adds the peers in one `WG_CMD_GET_DEVICE` answer. A device with many peers is split over
/// several answers, each with its own share of the peers.
fn device(body: &[u8], interface: &str, peers: &mut Vec<Peer>) {
    let Some(rest) = body.get(GENL_HEADER..) else {
        return;
    };
    for (kind, data) in attributes(rest) {
        if kind == WGDEVICE_A_PEERS {
            peers.extend(attributes(data).filter_map(|(_, data)| peer(data, interface)));
        }
    }
}

fn peer(data: &[u8], interface: &str) -> Option<Peer> {
    let mut key = None;
    let mut endpoint = None;
    let mut handshake = None;
    for (kind, value) in attributes(data) {
        match kind {
            WGPEER_A_PUBLIC_KEY => key = <[u8; 32]>::try_from(value).ok().map(base64),
            WGPEER_A_ENDPOINT => endpoint = socket_address(value),
            WGPEER_A_LAST_HANDSHAKE_TIME => {
                let seconds = i64::from_ne_bytes(array(value, 0)?);
                handshake = u64::try_from(seconds).ok().filter(|seconds| *seconds > 0);
            }
            // The preshared key and everything else is skipped unread.
            _ => {}
        }
    }
    Some(Peer {
        interface: interface.to_owned(),
        key: key?,
        endpoint,
        handshake,
    })
}

/// A `struct sockaddr_in` or `sockaddr_in6`; the port is in network order.
fn socket_address(data: &[u8]) -> Option<SocketAddr> {
    let family = u16_at(data, 0)?;
    let port = u16::from_be_bytes(array(data, 2)?);
    let ip = match u8::try_from(family).ok()? {
        AF_INET => IpAddr::V4(Ipv4Addr::from(array::<4>(data, 4)?)),
        AF_INET6 => IpAddr::V6(Ipv6Addr::from(array::<16>(data, 8)?)),
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

/// The attributes in `bytes` as type (flags cleared) and data; stops at the first malformed one.
fn attributes(mut bytes: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let length = usize::from(u16_at(bytes, 0)?);
        if length < 4 || length > bytes.len() {
            return None;
        }
        let kind = u16_at(bytes, 2)? & TYPE_MASK;
        let data = &bytes[4..length];
        bytes = bytes.get(align(length)..).unwrap_or_default();
        Some((kind, data))
    })
}

fn attribute(kind: u16, data: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(align(4 + data.len()));
    bytes.extend(
        u16::try_from(4 + data.len())
            .unwrap_or(u16::MAX)
            .to_ne_bytes(),
    );
    bytes.extend(kind.to_ne_bytes());
    bytes.extend(data);
    bytes.resize(align(bytes.len()), 0);
    bytes
}

fn request(kind: u16, flags: u16, command: u8, version: u8, attributes: &[u8]) -> Vec<u8> {
    let length = HEADER + GENL_HEADER + attributes.len();
    let mut request = Vec::with_capacity(length);
    request.extend(u32::try_from(length).unwrap_or(u32::MAX).to_ne_bytes());
    request.extend(kind.to_ne_bytes());
    request.extend(flags.to_ne_bytes());
    request.extend(1_u32.to_ne_bytes());
    request.extend(0_u32.to_ne_bytes());
    request.extend([command, version, 0, 0]);
    request.extend(attributes);
    request
}

/// Standard base64 with padding, as `wg` prints keys.
fn base64(key: [u8; 32]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::with_capacity(44);
    for chunk in key.chunks(3) {
        let bits = chunk.iter().enumerate().fold(0_u32, |bits, (index, byte)| {
            bits | u32::from(*byte) << (16 - 8 * index)
        });
        for index in 0..4 {
            if index <= chunk.len() {
                let six = usize::try_from(bits >> (18 - 6 * index) & 0x3f).unwrap_or(0);
                text.push(char::from(ALPHABET[six]));
            } else {
                text.push('=');
            }
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nested(kind: u16, children: &[Vec<u8>]) -> Vec<u8> {
        attribute(kind | 0x8000, &children.concat())
    }

    fn sockaddr_in(ip: [u8; 4], port: u16) -> Vec<u8> {
        let mut bytes = u16::from(AF_INET).to_ne_bytes().to_vec();
        bytes.extend(port.to_be_bytes());
        bytes.extend(ip);
        bytes.extend([0; 8]);
        bytes
    }

    fn sockaddr_in6(ip: Ipv6Addr, port: u16) -> Vec<u8> {
        let mut bytes = u16::from(AF_INET6).to_ne_bytes().to_vec();
        bytes.extend(port.to_be_bytes());
        bytes.extend([0; 4]);
        bytes.extend(ip.octets());
        bytes.extend([0; 4]);
        bytes
    }

    fn timespec(seconds: i64) -> Vec<u8> {
        let mut bytes = seconds.to_ne_bytes().to_vec();
        bytes.extend(5_i64.to_ne_bytes());
        bytes
    }

    #[test]
    fn reads_peers_and_skips_secrets() {
        let first = nested(
            0,
            &[
                attribute(WGPEER_A_PUBLIC_KEY, &[1; 32]),
                attribute(2, &[0xaa; 32]),
                attribute(WGPEER_A_ENDPOINT, &sockaddr_in([203, 0, 113, 9], 51820)),
                attribute(WGPEER_A_LAST_HANDSHAKE_TIME, &timespec(1_766_000_000)),
            ],
        );
        let second = nested(
            1,
            &[
                attribute(WGPEER_A_PUBLIC_KEY, &[0xff; 32]),
                attribute(
                    WGPEER_A_ENDPOINT,
                    &sockaddr_in6("2001:db8::9".parse().expect("ip"), 443),
                ),
                attribute(WGPEER_A_LAST_HANDSHAKE_TIME, &timespec(0)),
            ],
        );
        // A peer without a key is dropped.
        let broken = nested(2, &[attribute(WGPEER_A_ENDPOINT, &sockaddr_in([1; 4], 1))]);
        let mut body = vec![WG_CMD_GET_DEVICE, WG_GENL_VERSION, 0, 0];
        body.extend(attribute(3, &[0xbb; 32]));
        body.extend(attribute(WGDEVICE_A_IFNAME, b"wg0\0"));
        body.extend(nested(WGDEVICE_A_PEERS, &[first, second, broken]));
        let mut peers = Vec::new();
        device(&body, "wg0", &mut peers);
        assert_eq!(
            peers,
            vec![
                Peer {
                    interface: "wg0".to_owned(),
                    key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".to_owned(),
                    endpoint: Some("203.0.113.9:51820".parse().expect("address")),
                    handshake: Some(1_766_000_000),
                },
                Peer {
                    interface: "wg0".to_owned(),
                    key: "//////////////////////////////////////////8=".to_owned(),
                    endpoint: Some("[2001:db8::9]:443".parse().expect("address")),
                    handshake: None,
                },
            ]
        );
    }

    #[test]
    fn encodes_base64() {
        let mut key = [0; 32];
        key[..3].copy_from_slice(b"Man");
        assert!(base64(key).starts_with("TWFu"));
        assert_eq!(base64(key).len(), 44);
    }

    #[test]
    fn ignores_garbage() {
        let mut peers = Vec::new();
        device(&[0, 1], "wg0", &mut peers);
        device(&[0, 1, 0, 0, 200, 0, 8, 0], "wg0", &mut peers);
        assert!(peers.is_empty());
        assert_eq!(socket_address(&[9, 0, 0, 1]), None);
    }
}
