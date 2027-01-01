//! The fixed TCP forms of PROXY protocol v2. Read exactly one preface so the
//! TLS acceptor gets every byte of the ClientHello, even in the same packet.

use std::io;
use std::net::IpAddr;

use tokio::io::{AsyncRead, AsyncReadExt};

const SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
const PROXY_V2: u8 = 0x21;
const TCP4: u8 = 0x11;
const TCP6: u8 = 0x21;

pub(super) async fn source(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<IpAddr> {
    let mut header = [0; 16];
    stream.read_exact(&mut header).await?;
    if &header[..12] != SIGNATURE || header[12] != PROXY_V2 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // Source and destination IPs, followed by two ports. No optional TLVs.
    let length = u16::from_be_bytes([header[14], header[15]]);
    match (header[13], length) {
        (TCP4, 12) => {
            let mut source = [0; 4];
            stream.read_exact(&mut source).await?;
            stream.read_exact(&mut [0; 8]).await?;
            Ok(IpAddr::from(source))
        }
        (TCP6, 36) => {
            let mut source = [0; 16];
            stream.read_exact(&mut source).await?;
            stream.read_exact(&mut [0; 20]).await?;
            Ok(IpAddr::from(source).to_canonical())
        }
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reads_only_the_tcp_preface() {
        for (family, ip) in [
            (TCP4, "192.0.2.1"),
            (TCP6, "2001:db8::1"),
            (TCP6, "::ffff:192.0.2.1"),
        ] {
            let address: IpAddr = ip.parse().expect("address");
            let mut input = SIGNATURE.to_vec();
            input.extend([PROXY_V2, family]);
            match address {
                IpAddr::V4(ip) => {
                    input.extend(12_u16.to_be_bytes());
                    input.extend(ip.octets());
                    input.extend([192, 0, 2, 10]);
                }
                IpAddr::V6(ip) => {
                    input.extend(36_u16.to_be_bytes());
                    input.extend(ip.octets());
                    input.extend(std::net::Ipv6Addr::LOCALHOST.octets());
                }
            }
            input.extend(12345_u16.to_be_bytes());
            input.extend(3443_u16.to_be_bytes());
            input.extend(b"next");
            let mut stream = input.as_slice();
            assert_eq!(
                source(&mut stream).await.expect("source"),
                address.to_canonical()
            );
            assert_eq!(stream, b"next");
        }
    }

    #[tokio::test]
    async fn rejects_unsupported_headers_before_reading_the_body() {
        for suffix in [
            [0x20, TCP4, 0, 12],
            [PROXY_V2, 0x12, 0, 12],
            [PROXY_V2, TCP4, 0, 11],
            [PROXY_V2, TCP6, 0xff, 0xff],
        ] {
            let mut input = SIGNATURE.to_vec();
            input.extend(suffix);
            assert_eq!(
                source(&mut input.as_slice())
                    .await
                    .expect_err("invalid header")
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
    }
}
