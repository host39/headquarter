//! A small HTTP/1.1 client on one kept-alive TLS connection ([ADR-008], "Transport"): requests
//! are written by hand and answers read with `Content-Length` or chunked bodies, since a proxy
//! may rechunk. No HTTP client crate.
//!
//! [ADR-008]: https://github.com/host39/headquarter/blob/main/docs/adr/008-agent-transport-and-wire-protocol.md

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;
#[cfg(all(feature = "palladium", target_os = "linux"))]
use std::time::Instant;

use flate2::Compression;
use flate2::write::GzEncoder;
use headquarter_protocol::limits::{GZIP_ABOVE, POLL_BYTES};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use serde::Serialize;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::error::Failure;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest status or header line.
const LINE_BYTES: u64 = 8 * 1024;
const HEADERS: usize = 64;

/// Where the connection goes and how it leaves the device.
#[derive(Clone, Copy, Debug)]
pub struct Route<'a> {
    /// `host:port`.
    pub hub: &'a str,
    pub source: Option<IpAddr>,
    pub interface: Option<&'a str>,
}

/// One TLS connection to the hub's device listener.
pub struct Connection {
    stream: BufReader<StreamOwned<ClientConnection, TcpStream>>,
    host: String,
    /// Requests answered on this connection.
    answered: u32,
}

/// An answer from the hub.
#[derive(Debug, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
    /// `Retry-After` in seconds.
    pub retry_after: Option<Duration>,
    /// The hub closes the connection after this answer.
    pub close: bool,
}

impl Connection {
    /// Connects to the first address of the hub that answers and completes the TLS handshake,
    /// so a pin mismatch fails here.
    pub fn open(route: Route<'_>, tls: Arc<ClientConfig>) -> Result<Self, Failure> {
        let mut last = io::Error::new(io::ErrorKind::NotFound, "the hub name has no address");
        for address in route.hub.to_socket_addrs()? {
            match connect(address, route) {
                Ok(tcp) => return Self::handshake(tcp, tls, route.hub),
                Err(error) => last = error,
            }
        }
        Err(Failure::Network(last))
    }

    fn handshake(mut tcp: TcpStream, tls: Arc<ClientConfig>, host: &str) -> Result<Self, Failure> {
        tcp.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
        tcp.set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;
        tcp.set_nodelay(true)?;
        // Names are not checked (the hub is pinned) and SNI is off; rustls needs one anyway.
        let name = ServerName::try_from("headquarter").expect("a valid DNS name");
        let mut connection = ClientConnection::new(tls, name).map_err(io::Error::other)?;
        while connection.is_handshaking() {
            connection.complete_io(&mut tcp)?;
        }
        Ok(Self {
            stream: BufReader::new(StreamOwned::new(connection, tcp)),
            host: host.to_owned(),
            answered: 0,
        })
    }

    /// Sends a `POST` with a JSON body (already gzipped when `gzip` is set) and reads the answer,
    /// waiting at most `timeout` for it.
    pub fn post(
        &mut self,
        path: &str,
        body: &[u8],
        gzip: bool,
        timeout: Duration,
    ) -> Result<Response, Failure> {
        self.post_limited(path, body, gzip, timeout, POLL_BYTES)
    }

    /// [`Self::post`] with an answer body of at most `limit` bytes.
    pub fn post_limited(
        &mut self,
        path: &str,
        body: &[u8],
        gzip: bool,
        timeout: Duration,
        limit: usize,
    ) -> Result<Response, Failure> {
        let reused = self.answered > 0;
        let closed = |error: io::Error| {
            let gone = matches!(
                error.kind(),
                io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::UnexpectedEof
            );
            if reused && gone {
                Failure::Closed
            } else {
                Failure::Network(error)
            }
        };
        let tcp = &self.stream.get_ref().sock;
        tcp.set_read_timeout(Some(timeout))?;
        tcp.set_write_timeout(Some(WRITE_TIMEOUT))?;
        write_request(self.stream.get_mut(), &self.host, path, body, gzip).map_err(closed)?;
        match read_response(&mut self.stream, limit) {
            Ok(Some(response)) => {
                self.answered += 1;
                Ok(response)
            }
            Ok(None) => Err(closed(io::ErrorKind::UnexpectedEof.into())),
            Err(error) => Err(closed(error)),
        }
    }

    /// Makes one request on the existing TCP connection within an absolute deadline.
    /// The caller discards the connection on error, which can interrupt a partial frame.
    #[cfg(all(feature = "palladium", target_os = "linux"))]
    pub fn post_before(
        &mut self,
        path: &str,
        body: &[u8],
        gzip: bool,
        deadline: Instant,
        limit: usize,
    ) -> Result<Response, Failure> {
        remaining(deadline)?;
        if !self.stream.buffer().is_empty() {
            return Err(invalid("unexpected bytes before a live reply").into());
        }
        let tls = self.stream.get_mut();
        let mut socket = TimedSocket {
            tcp: &mut tls.sock,
            deadline,
        };
        let mut stream = rustls::Stream::new(&mut tls.conn, &mut socket);
        write_request(&mut stream, &self.host, path, body, gzip)?;
        let answer = read_response(&mut stream, limit)?
            .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
        remaining(deadline)?;
        self.answered += 1;
        Ok(answer)
    }
}

fn write_request(
    stream: &mut impl Write,
    host: &str,
    path: &str,
    body: &[u8],
    gzip: bool,
) -> io::Result<()> {
    let encoding = if gzip {
        "Content-Encoding: gzip\r\n"
    } else {
        ""
    };
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\n{encoding}Content-Length: {}\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

/// Applies the deadline below rustls so fragmented TLS records cannot restart the budget.
#[cfg(all(feature = "palladium", target_os = "linux"))]
struct TimedSocket<'a> {
    tcp: &'a mut TcpStream,
    deadline: Instant,
}

#[cfg(all(feature = "palladium", target_os = "linux"))]
impl Read for TimedSocket<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.tcp.set_read_timeout(Some(remaining(self.deadline)?))?;
        self.tcp.read(buf)
    }
}

#[cfg(all(feature = "palladium", target_os = "linux"))]
impl Write for TimedSocket<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.tcp
            .set_write_timeout(Some(remaining(self.deadline)?))?;
        self.tcp.write(buf)
    }

    fn write_vectored(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<usize> {
        self.tcp
            .set_write_timeout(Some(remaining(self.deadline)?))?;
        self.tcp.write_vectored(bufs)
    }

    fn flush(&mut self) -> io::Result<()> {
        remaining(self.deadline)?;
        self.tcp.flush()
    }
}

#[cfg(all(feature = "palladium", target_os = "linux"))]
fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|remaining| !remaining.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}

impl Response {
    /// The body of a success, or the failure the status means.
    pub fn into_body(self) -> Result<Vec<u8>, Failure> {
        if (200..300).contains(&self.status) {
            return Ok(self.body);
        }
        // The hub's error body is `{ "error": "<message>", "code": ... }`.
        let message = serde_json::from_slice::<serde_json::Value>(&self.body)
            .ok()
            .and_then(|body| body.get("error")?.as_str().map(str::to_owned))
            .unwrap_or_else(|| {
                String::from_utf8_lossy(&self.body[..self.body.len().min(200)]).into_owned()
            });
        Err(Failure::Status {
            status: self.status,
            retry_after: self.retry_after,
            message,
        })
    }
}

/// A message as a request body, gzipped above [`GZIP_ABOVE`] bytes, and whether it is gzipped.
pub fn encode(message: &impl Serialize) -> (Vec<u8>, bool) {
    let json = serde_json::to_vec(message).expect("protocol messages serialize to JSON");
    if json.len() <= GZIP_ABOVE {
        return (json, false);
    }
    let mut encoder = GzEncoder::new(Vec::with_capacity(json.len() / 4), Compression::default());
    // Writing to a vector cannot fail.
    let compressed = encoder.write_all(&json).and_then(|()| encoder.finish());
    compressed.map_or((json, false), |body| (body, true))
}

/// A TCP connection to `address`, from the configured source address and interface.
fn connect(address: SocketAddr, route: Route<'_>) -> io::Result<TcpStream> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    // The config refuses an interface elsewhere.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(interface) = route.interface {
        socket.bind_device(Some(interface.as_bytes()))?;
    }
    if let Some(source) = route.source {
        socket.bind(&SockAddr::from(SocketAddr::new(source, 0)))?;
    }
    socket.connect_timeout(&SockAddr::from(address), CONNECT_TIMEOUT)?;
    Ok(socket.into())
}

/// Reads one answer with a body of at most `limit` bytes. `None` when the connection closed
/// before the first byte.
pub fn read_response(reader: &mut impl BufRead, limit: usize) -> io::Result<Option<Response>> {
    let Some(status_line) = line(reader)? else {
        return Ok(None);
    };
    let status = status_line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| status_line.strip_prefix("HTTP/1.0 "))
        .and_then(|rest| rest.get(..3))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| invalid("malformed status line"))?;
    let (mut length, mut chunked, mut retry_after, mut close) = (None, false, None, false);
    for count in 0.. {
        let header = line(reader)?.ok_or_else(|| invalid("headers cut off"))?;
        if header.is_empty() {
            break;
        }
        if count == HEADERS {
            return Err(invalid("too many headers"));
        }
        let (name, value) = header
            .split_once(':')
            .ok_or_else(|| invalid("malformed header"))?;
        let value = value.trim();
        match name.to_ascii_lowercase().as_str() {
            "content-length" => {
                length = Some(
                    value
                        .parse::<usize>()
                        .map_err(|_| invalid("bad content length"))?,
                );
            }
            "transfer-encoding" => chunked = value.eq_ignore_ascii_case("chunked"),
            "retry-after" => retry_after = value.parse().ok().map(Duration::from_secs),
            "connection" => close = value.eq_ignore_ascii_case("close"),
            _ => {}
        }
    }
    let body = if chunked {
        chunks(reader, limit)?
    } else if let Some(length) = length {
        if length > limit {
            return Err(invalid("answer too large"));
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body)?;
        body
    } else if status == 204 || status == 304 || status < 200 {
        Vec::new()
    } else {
        // No length: the body runs to the end of the connection.
        close = true;
        let mut body = Vec::new();
        reader.take(limit as u64 + 1).read_to_end(&mut body)?;
        if body.len() > limit {
            return Err(invalid("answer too large"));
        }
        body
    };
    Ok(Some(Response {
        status,
        body,
        retry_after,
        close,
    }))
}

/// A chunked body.
fn chunks(reader: &mut impl BufRead, limit: usize) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let size_line = line(reader)?.ok_or_else(|| invalid("chunk cut off"))?;
        let size = size_line.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size, 16).map_err(|_| invalid("bad chunk size"))?;
        if size == 0 {
            // Trailers end with an empty line.
            while !line(reader)?
                .ok_or_else(|| invalid("trailers cut off"))?
                .is_empty()
            {}
            return Ok(body);
        }
        if body.len() + size > limit {
            return Err(invalid("answer too large"));
        }
        let start = body.len();
        body.resize(start + size, 0);
        reader.read_exact(&mut body[start..])?;
        if !line(reader)?.is_some_and(|end| end.is_empty()) {
            return Err(invalid("chunk not terminated"));
        }
    }
}

/// One line without its line ending, or `None` at the end of the stream.
fn line(reader: &mut impl BufRead) -> io::Result<Option<String>> {
    let mut bytes = Vec::new();
    reader.take(LINE_BYTES).read_until(b'\n', &mut bytes)?;
    if bytes.is_empty() {
        return Ok(None);
    }
    if bytes.pop() != Some(b'\n') {
        return Err(invalid("line too long or cut off"));
    }
    if bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| invalid("line is not UTF-8"))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[cfg(all(feature = "palladium", target_os = "linux"))]
    #[test]
    fn expired_live_deadline_rejects_later_socket_operations() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        peer.write_all(b"ab").unwrap();
        let mut socket = TimedSocket {
            tcp: &mut client,
            deadline: Instant::now() + Duration::from_secs(3),
        };
        let mut byte = [0];
        socket.read_exact(&mut byte).unwrap();
        assert_eq!(byte, [b'a']);
        socket.deadline = Instant::now();
        let errors = [
            socket.read(&mut byte).unwrap_err(),
            socket.write(b"x").unwrap_err(),
            socket
                .write_vectored(&[io::IoSlice::new(b"x")])
                .unwrap_err(),
            socket.flush().unwrap_err(),
        ];
        assert!(
            errors
                .iter()
                .all(|error| error.kind() == io::ErrorKind::TimedOut)
        );
    }

    fn read(text: &str) -> io::Result<Option<Response>> {
        read_response(&mut Cursor::new(text.as_bytes().to_vec()), 64)
    }

    #[test]
    fn reads_a_length_delimited_answer() {
        let response = read("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Other: a:b\r\n\r\n{}")
            .expect("reads")
            .expect("answer");
        assert_eq!(
            response,
            Response {
                status: 200,
                body: b"{}".to_vec(),
                retry_after: None,
                close: false,
            }
        );
    }

    #[test]
    fn reads_two_answers_from_one_stream() {
        let mut stream = Cursor::new(
            b"HTTP/1.1 204 No Content\r\n\r\nHTTP/1.1 429 Too Many\r\nRetry-After: 7\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        );
        let first = read_response(&mut stream, 64)
            .expect("reads")
            .expect("answer");
        assert_eq!((first.status, first.body.len()), (204, 0));
        let second = read_response(&mut stream, 64)
            .expect("reads")
            .expect("answer");
        assert_eq!(second.retry_after, Some(Duration::from_secs(7)));
        assert!(second.close);
        assert_eq!(read_response(&mut stream, 64).expect("reads"), None);
    }

    #[test]
    fn reads_a_rechunked_answer() {
        let response = read(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;ext=1\r\n{\"a\r\n4\r\n\":1}\r\n0\r\nTrailer: x\r\n\r\n",
        )
        .expect("reads")
        .expect("answer");
        assert_eq!(response.body, b"{\"a\":1}");
    }

    #[test]
    fn reads_a_body_that_runs_to_the_end() {
        let response = read("HTTP/1.0 200 OK\r\n\r\nhello")
            .expect("reads")
            .expect("answer");
        assert_eq!(
            (response.body.as_slice(), response.close),
            (&b"hello"[..], true)
        );
    }

    #[test]
    fn turns_error_statuses_into_failures() {
        let response = Response {
            status: 403,
            body: br#"{"error":"This device was revoked.","code":"FORBIDDEN"}"#.to_vec(),
            retry_after: None,
            close: false,
        };
        let failure = response.into_body().expect_err("refused");
        assert_eq!(failure.status(), Some(403));
        assert!(failure.to_string().contains("This device was revoked."));
    }

    #[test]
    fn gzips_only_large_bodies() {
        use std::io::Read as _;

        let (small, gzip) = encode(&"x".repeat(10));
        assert!(!gzip && small.len() == 12);
        let text = "y".repeat(5000);
        let (large, gzip) = encode(&text);
        assert!(gzip && large.len() < 200);
        let mut inflated = String::new();
        flate2::read::GzDecoder::new(large.as_slice())
            .read_to_string(&mut inflated)
            .expect("inflates");
        assert_eq!(inflated, format!("\"{text}\""));
    }

    #[test]
    fn refuses_malformed_or_oversized_answers() {
        for text in [
            "garbage\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n41\r\n",
            "HTTP/1.1 200 OK\r\nNo-Colon\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n",
        ] {
            assert!(read(text).is_err(), "{text:?}");
        }
        let many = format!("HTTP/1.1 200 OK\r\n{}\r\n", "A: b\r\n".repeat(65));
        assert!(read(&many).is_err());
    }
}
