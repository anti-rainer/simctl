// Copyright (c) 2026 anti-rainer
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Trojan outbound.
//!
//! Trojan hides a proxy inside an ordinary TLS session: the client completes a
//! real TLS handshake with a real certificate, then sends an authentication
//! header that doubles as the request line. To anything watching the wire it is
//! an HTTPS connection to a server that is serving something; to a reader who
//! knows the password it is a stream to any address.
//!
//! Wire format, per the protocol specification:
//!
//! ```text
//! +-----------------------+------+-----+------+----------+----------+------+
//! | hex(SHA224(password)) | CRLF | CMD | ATYP | DST.ADDR | DST.PORT | CRLF |
//! +-----------------------+------+-----+------+----------+----------+------+
//! ```
//!
//! `CMD` is `0x01` for CONNECT. `ATYP` is `0x01` IPv4, `0x03` domain, `0x04`
//! IPv6. Everything after the trailing CRLF is the payload, carried unchanged.
//!
//! Only CONNECT is implemented. UDP ASSOCIATE (`0x03`) would be needed to carry
//! IMS media, and until it exists [`Transport::supports_udp`] reports false so
//! the VoWiFi path can refuse an exit that cannot carry media before it tries.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use sha2::{Digest, Sha224};

use crate::tls::client_config_with_alpn;
use crate::{EgressStream, Transport, UdpAssociation, UdpSource, validate_target};

/// Trojan exit as the operator configured it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrojanConfig {
    /// Proxy server, a name or a literal address.
    pub host: String,
    pub port: u16,
    /// Shared secret. Never logged: it authenticates the whole tunnel.
    pub password: String,
    /// TLS server name. Empty means "use `host`".
    ///
    /// Kept separate because the certificate is often issued for a name that
    /// differs from the address the operator dials, and sending the dialled
    /// name instead would fail verification for reasons the operator cannot
    /// see.
    pub sni: String,
    /// WebSocket transport, when the share link names one.
    pub ws: Option<crate::ws::Options>,
    /// gRPC transport, when the share link names one.
    pub grpc: Option<crate::grpc::Options>,
    /// httpupgrade transport, when the share link names one.
    pub httpupgrade: Option<crate::httpupgrade::Options>,
    /// Plain HTTP/2 transport (a panel calls it `h2`), when the link names one.
    pub http2: Option<crate::grpc::HttpOptions>,
    /// Accept any certificate the server presents.
    ///
    /// Trojan exits are frequently self-hosted behind a self-signed certificate,
    /// and an operator who cannot connect has no way to tell that apart from a
    /// wrong password - both fail inside the TLS or auth step. The handshake
    /// signature is still verified, so this skips the chain and the name, not
    /// the proof that the peer holds the key it sent.
    ///
    /// This is the one flag here that trades security for reachability: with it
    /// on, anything that can answer on the exit's address can read the tunnel.
    pub skip_verify: bool,
}

impl TrojanConfig {
    /// The name to verify the certificate against.
    #[must_use]
    fn server_name(&self) -> &str {
        if self.sni.is_empty() {
            &self.host
        } else {
            &self.sni
        }
    }
}

/// Trojan outbound transport.
#[derive(Clone, Debug)]
pub struct Trojan {
    config: TrojanConfig,
    tls: Arc<ClientConfig>,
}

impl Trojan {
    /// Build a transport. Root certificates come from the bundled Mozilla set,
    /// the same source `celmux-notice` uses for HTTPS notifications, so this
    /// crate adds no platform trust-store dependency.
    #[must_use]
    pub fn new(config: TrojanConfig) -> Self {
        let alpn: &[&[u8]] = if config.grpc.is_some() || config.http2.is_some() {
            &[b"h2"]
        } else {
            &[]
        };
        let tls = client_config_with_alpn(config.skip_verify, alpn);
        Self {
            config,
            tls: Arc::new(tls),
        }
    }

    /// The configured exit, for logging and for the probe path.
    #[must_use]
    pub fn config(&self) -> &TrojanConfig {
        &self.config
    }

    /// Reach the exit far enough to say the address, the certificate and the
    /// authentication header are all acceptable.
    ///
    /// This is the strongest claim the protocol allows. A Trojan server answers
    /// nothing on a bad password - it simply stops forwarding - so a probe that
    /// "passes" here has proven the TLS session and that the frame went out, not
    /// that the password is right. Only a real IKE round trip through the exit
    /// can prove that, which is why the UI does not call this "VoWiFi works".
    /// Reports which stage failed, because the stages mean different things to
    /// the operator: an unreachable address is a network problem, a failed
    /// handshake is a certificate or SNI problem, and a failed associate is a
    /// framing problem. Collapsing them into one error makes all three read as
    /// "the exit is broken".
    pub fn probe(&self, timeout: Duration) -> Result<(), ProbeFailure> {
        let tcp = self.dial_tcp(timeout).map_err(ProbeFailure::Connect)?;
        let mut stream = self.wrap_tls(tcp).map_err(ProbeFailure::Tls)?;

        let placeholder = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
        let mut header = Vec::with_capacity(64);
        header.extend_from_slice(&password_digest(&self.config.password));
        header.extend_from_slice(b"\r\n");
        header.push(0x03); // CMD = UDP ASSOCIATE
        encode_address(&placeholder.ip().to_string(), 0, &mut header);
        header.extend_from_slice(b"\r\n");

        stream.write_all(&header).map_err(ProbeFailure::Associate)?;
        stream.flush().map_err(ProbeFailure::Associate)?;
        Ok(())
    }

    /// Dial the exit's own address and apply the deadlines.
    fn dial_tcp(&self, timeout: Duration) -> io::Result<TcpStream> {
        let tcp = dial(&self.config, timeout)?;
        tcp.set_read_timeout(Some(timeout))?;
        tcp.set_write_timeout(Some(timeout))?;
        Ok(tcp)
    }

    /// Wrap a dialled socket in the layers this exit asks for.
    ///
    /// Trojan always rides TLS; the transport (WebSocket, gRPC, httpupgrade) sits above it.
    /// The socket is cloned before the stream moves so deadlines can still reach the kernel.
    fn wrap_tls(&self, tcp: TcpStream) -> io::Result<crate::layered::Layered> {
        let socket = tcp.try_clone()?;
        let name = self.config.server_name();
        let server_name = ServerName::try_from(name.to_owned())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS server name"))?;
        let connection =
            ClientConnection::new(Arc::clone(&self.tls), server_name).map_err(io::Error::other)?;
        let layered = crate::layered::Layered::wrap(StreamOwned::new(connection, tcp), socket);
        let host = |option_host: &str| {
            crate::layered::websocket_host(
                &crate::ws::Options {
                    host: option_host.to_owned(),
                    ..crate::ws::Options::default()
                },
                self.config.server_name(),
                &self.config.host,
                self.config.port,
            )
        };
        if let Some(options) = &self.config.http2 {
            let host = crate::layered::websocket_host(
                &crate::ws::Options {
                    host: options.host.clone(),
                    ..crate::ws::Options::default()
                },
                self.config.server_name(),
                &self.config.host,
                self.config.port,
            );
            return layered.http2(&host, true, options.path(), &options.host);
        }
        if let Some(options) = &self.config.httpupgrade {
            return layered.httpupgrade(&host(&options.host), options);
        }
        if let Some(options) = &self.config.grpc {
            return layered.grpc(&host(&options.host), true, options);
        }
        match &self.config.ws {
            Some(options) => layered.websocket(&host(&options.host), options),
            None => Ok(layered),
        }
    }

    /// Dial the exit and complete the TLS handshake.
    ///
    /// Shared by CONNECT and UDP ASSOCIATE because both start with the same
    /// authenticated TLS session; only the request header that follows differs.
    fn open_tls(&self, timeout: Duration) -> io::Result<crate::layered::Layered> {
        self.wrap_tls(self.dial_tcp(timeout)?)
    }
}

impl Transport for Trojan {
    fn protocol(&self) -> &'static str {
        "trojan"
    }

    fn supports_udp(&self) -> bool {
        true
    }

    fn connect_tcp(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> io::Result<Box<dyn EgressStream>> {
        let target = validate_target(host, port)?;
        let header = request_header(&self.config.password, target, port);

        let mut stream = self.open_tls(timeout)?;
        // One write for the whole header: Trojan servers treat a split header as
        // a different request, and a coalesced write also keeps the request
        // inside the first TLS record, which is what the protocol assumes.
        stream.write_all(&header)?;
        stream.flush()?;

        Ok(Box::new(TrojanStream { inner: stream }))
    }

    fn associate_udp(&self, timeout: Duration) -> io::Result<Box<dyn UdpAssociation>> {
        // The associated address is a placeholder: a Trojan server relays to
        // whichever address each datagram names, so the association exists only
        // to authenticate and to keep one TLS session open.
        let placeholder = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
        let mut header = Vec::with_capacity(64);
        header.extend_from_slice(&password_digest(&self.config.password));
        header.extend_from_slice(b"\r\n");
        header.push(0x03); // CMD = UDP ASSOCIATE
        encode_address(&placeholder.ip().to_string(), 0, &mut header);
        header.extend_from_slice(b"\r\n");

        let mut stream = self.open_tls(timeout)?;
        stream.write_all(&header)?;
        stream.flush()?;

        let relay = stream.tcp().peer_addr()?;
        Ok(Box::new(TrojanUdp {
            stream: std::sync::Mutex::new(stream),
            relay,
            nonblocking: std::sync::atomic::AtomicBool::new(false),
            deadline: std::sync::Mutex::new(Some(timeout)),
        }))
    }
}

/// The authenticated stream. Reading and writing it is reading and writing the
/// tunnel; the proxy has already been asked for `host:port`.
#[derive(Debug)]
struct TrojanStream {
    inner: crate::layered::Layered,
}

impl EgressStream for TrojanStream {
    fn protocol(&self) -> &'static str {
        "trojan"
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.tcp().set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.tcp().set_write_timeout(timeout)
    }
}

impl Read for TrojanStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buffer)
    }
}

impl Write for TrojanStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.inner.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Resolve the proxy server and take the first address that answers.
///
/// The proxy's own host is resolved locally on purpose: reaching the proxy must
/// not depend on the proxy. The target address never is - it travels inside the
/// Trojan header so the exit resolves it.
fn dial(config: &TrojanConfig, timeout: Duration) -> io::Result<TcpStream> {
    let addresses: Vec<SocketAddr> = (config.host.as_str(), config.port)
        .to_socket_addrs()?
        .collect();
    if addresses.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "trojan proxy resolved to no address",
        ));
    }
    let mut last = None;
    for address in addresses {
        match TcpStream::connect_timeout(&address, timeout) {
            Ok(stream) => return Ok(stream),
            Err(error) => last = Some(error),
        }
    }
    Err(last.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "trojan proxy resolved to no reachable address",
        )
    }))
}

/// Build the authentication and request header for `host:port`.
///
/// Public so the wire format can be asserted without a server: the header is
/// the whole contract, and getting one byte wrong fails silently as "the proxy
/// dropped us" rather than as a parse error.
#[must_use]
pub fn request_header(password: &str, host: &str, port: u16) -> Vec<u8> {
    let mut header = Vec::with_capacity(56 + 2 + 1 + 1 + host.len() + 2 + 2);
    header.extend_from_slice(&password_digest(password));
    header.extend_from_slice(b"\r\n");
    header.push(0x01); // CMD = CONNECT
    encode_address(host, port, &mut header);
    header.extend_from_slice(b"\r\n");
    header
}

/// `hex(SHA224(password))` - the 56 characters a Trojan server compares.
fn password_digest(password: &str) -> [u8; 56] {
    let digest = Sha224::digest(password.as_bytes());
    let mut out = [0_u8; 56];
    for (index, byte) in digest.iter().enumerate() {
        out[index * 2] = hex_digit(byte >> 4);
        out[index * 2 + 1] = hex_digit(byte & 0x0f);
    }
    out
}

/// An open Trojan UDP association.
///
/// Trojan relays datagrams inside the TLS session that authenticated it, so
/// unlike SOCKS5 there is no second socket: every frame travels over `stream`,
/// each one naming its own destination. One association can therefore carry
/// IKE to one peer and ESP to another without any per-peer state here.
/// Which stage of reaching a Trojan exit failed.
///
/// The stages are not interchangeable, and a caller that only sees "probe failed"
/// cannot tell an operator which layer to fix.
#[derive(Debug)]
pub enum ProbeFailure {
    /// The exit's address could not be reached.
    Connect(io::Error),
    /// The TLS session could not be established.
    Tls(io::Error),
    /// The association header could not be written.
    Associate(io::Error),
}

impl std::fmt::Display for ProbeFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connect(error) => write!(formatter, "TCP connect failed: {error}"),
            Self::Tls(error) => write!(formatter, "TLS handshake failed: {error}"),
            Self::Associate(error) => write!(formatter, "UDP associate failed: {error}"),
        }
    }
}

/// How long a polled receive waits for the first byte of a frame.
///
/// Short enough that the IMS poll loop stays responsive, long enough that an
/// arriving datagram is not missed. The rest of the frame is then read with the
/// transport's own deadline, so a frame is never abandoned half-read.
const POLL_SLICE: Duration = Duration::from_millis(10);

#[derive(Debug)]
pub struct TrojanUdp {
    /// The authenticated session, behind a mutex because sending takes `&self`
    /// while writing a TLS record needs `&mut`. The IMS layer sends keepalives
    /// from a shared reference, so the exclusivity has to live here.
    stream: std::sync::Mutex<crate::layered::Layered>,
    /// The exit's own address, reported for diagnostics only.
    relay: SocketAddr,
    /// Whether the caller asked for non-blocking behaviour.
    ///
    /// Recorded, never applied to the socket. This association is a TLS session
    /// over TCP and a TCP socket cannot be half-non-blocking: a `read_exact`
    /// that hits EAGAIN mid-frame leaves the frame desynchronised, and a
    /// `write_all` that hits it puts half a TLS record on the wire. Both are
    /// worse than blocking. What the caller actually needs is not "never block"
    /// but "do not stall my poll loop", so a non-blocking request shortens the
    /// deadline for the first byte instead.
    nonblocking: std::sync::atomic::AtomicBool,
    /// The read deadline to fall back to between polled receives.
    deadline: std::sync::Mutex<Option<Duration>>,
}

impl UdpAssociation for TrojanUdp {
    fn send_to(&self, payload: &[u8], host: &str, port: u16) -> io::Result<usize> {
        let host = validate_target(host, port)?;
        let length = u16::try_from(payload.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "datagram exceeds Trojan's 16-bit frame length",
            )
        })?;
        let mut frame = Vec::with_capacity(7 + host.len() + payload.len());
        encode_address(host, port, &mut frame);
        frame.extend_from_slice(&length.to_be_bytes());
        frame.extend_from_slice(b"\r\n");
        frame.extend_from_slice(payload);
        let mut stream = self
            .stream
            .lock()
            .map_err(|_| io::Error::other("Trojan UDP session lock was poisoned"))?;
        stream.write_all(&frame)?;
        stream.flush()?;
        Ok(payload.len())
    }

    fn recv_from(&mut self, buffer: &mut [u8]) -> io::Result<(usize, UdpSource)> {
        let stream = self
            .stream
            .get_mut()
            .map_err(|_| io::Error::other("Trojan UDP session lock was poisoned"))?;

        let polled = self.nonblocking.load(std::sync::atomic::Ordering::Relaxed);
        let deadline = *self
            .deadline
            .lock()
            .map_err(|_| io::Error::other("Trojan UDP deadline lock was poisoned"))?;

        // Only the first byte is read on the short deadline. Once a frame has
        // started, the rest of it is read with the transport's own deadline: a
        // frame abandoned part-way would desynchronise every frame after it.
        if polled {
            stream.tcp().set_read_timeout(Some(POLL_SLICE))?;
        }
        let source = match read_frame_address(stream) {
            Ok(source) => {
                if polled {
                    stream.tcp().set_read_timeout(deadline)?;
                }
                source
            }
            Err(error) => {
                if polled {
                    let _ = stream.tcp().set_read_timeout(deadline);
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) {
                        // Nothing arrived. That is what the caller's poll loop
                        // expects to see, not an error to report.
                        return Err(io::Error::new(
                            io::ErrorKind::WouldBlock,
                            "no datagram waiting",
                        ));
                    }
                }
                return Err(error);
            }
        };
        let mut length_bytes = [0_u8; 2];
        stream.read_exact(&mut length_bytes)?;
        let length = usize::from(u16::from_be_bytes(length_bytes));
        let mut marker = [0_u8; 2];
        stream.read_exact(&mut marker)?;
        if &marker != b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Trojan UDP frame is missing its CRLF separator",
            ));
        }
        // The frame length is authoritative, so a payload larger than the
        // caller's buffer must be drained rather than left in the stream: the
        // next frame's address field would otherwise be read from its middle.
        let mut remaining = length;
        let mut written = 0;
        while remaining > 0 {
            let want = remaining.min(buffer.len() - written).max(1);
            if written < buffer.len() {
                let end = written + want.min(buffer.len() - written);
                let read = stream.read(&mut buffer[written..end])?;
                if read == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "Trojan UDP frame ended early",
                    ));
                }
                written += read;
                remaining -= read;
            } else {
                let mut sink = vec![0_u8; remaining.min(4096)];
                let read = stream.read(&mut sink)?;
                if read == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "Trojan UDP frame ended early",
                    ));
                }
                remaining -= read;
            }
        }
        Ok((written, source))
    }

    fn max_payload(&self) -> usize {
        // A frame names its destination with a domain at worst, which is the
        // longest address form.
        u16::MAX as usize - (3 + 1 + 255 + 2 + 2 + 2)
    }

    fn relay(&self) -> SocketAddr {
        self.relay
    }

    /// Trojan has no datagram socket of its own: frames travel inside the TLS
    /// session, so the address datagrams appear to leave from is that session's.
    fn local_addr(&self) -> io::Result<SocketAddr> {
        let stream = self
            .stream
            .lock()
            .map_err(|_| io::Error::other("Trojan UDP session lock was poisoned"))?;
        stream.tcp().local_addr()
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        if let Ok(mut deadline) = self.deadline.lock() {
            *deadline = timeout;
        }
        let stream = self
            .stream
            .lock()
            .map_err(|_| io::Error::other("Trojan UDP session lock was poisoned"))?;
        stream.tcp().set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        let stream = self
            .stream
            .lock()
            .map_err(|_| io::Error::other("Trojan UDP session lock was poisoned"))?;
        stream.tcp().set_write_timeout(timeout)
    }

    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        // Deliberately does not touch the socket; see the field's comment. The
        // request is honoured by shortening the deadline for the first byte of
        // each receive, which gives the caller the responsive poll it wants
        // without ever leaving a frame or a TLS record half-written.
        self.nonblocking
            .store(nonblocking, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    fn protocol(&self) -> &'static str {
        "trojan"
    }
}

/// Read ATYP + ADDR + PORT from an incoming frame.
///
/// A name stays a name: the IMS layer decides whether to pin to it, and turning
/// it into an address here would make that decision for it.
fn read_frame_address(stream: &mut crate::layered::Layered) -> io::Result<UdpSource> {
    let mut atyp = [0_u8; 1];
    stream.read_exact(&mut atyp)?;
    let source = match atyp[0] {
        0x01 => {
            let mut octets = [0_u8; 4];
            stream.read_exact(&mut octets)?;
            Some(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        0x04 => {
            let mut octets = [0_u8; 16];
            stream.read_exact(&mut octets)?;
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        0x03 => None,
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Trojan UDP frame used address type {other}"),
            ));
        }
    };
    let host = match source {
        Some(ip) => {
            let mut port = [0_u8; 2];
            stream.read_exact(&mut port)?;
            return Ok(UdpSource::Socket(SocketAddr::new(
                ip,
                u16::from_be_bytes(port),
            )));
        }
        None => {
            let mut size = [0_u8; 1];
            stream.read_exact(&mut size)?;
            let mut name = vec![0_u8; usize::from(size[0])];
            stream.read_exact(&mut name)?;
            std::str::from_utf8(&name)
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Trojan UDP source domain is not UTF-8",
                    )
                })?
                .to_owned()
        }
    };
    let mut port = [0_u8; 2];
    stream.read_exact(&mut port)?;
    Ok(UdpSource::Domain {
        host,
        port: u16::from_be_bytes(port),
    })
}

/// Encode ATYP + ADDR + PORT, the address field Trojan borrows from SOCKS5.
///
/// Shared by the CONNECT header and by every UDP frame, because both carry the
/// same field and a disagreement between them would work for TCP and silently
/// misroute datagrams.
fn encode_address(host: &str, port: u16, output: &mut Vec<u8>) {
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(address)) => {
            output.push(0x01);
            output.extend_from_slice(&address.octets());
        }
        Ok(IpAddr::V6(address)) => {
            output.push(0x04);
            output.extend_from_slice(&address.octets());
        }
        Err(_) => {
            output.push(0x03);
            // The length is a single byte; validate_target already bounds the
            // name to 255 so the cast cannot truncate.
            output.push(u8::try_from(host.len()).unwrap_or(u8::MAX));
            output.extend_from_slice(host.as_bytes());
        }
    }
    output.extend_from_slice(&port.to_be_bytes());
}

/// Lowercase hex, matching the protocol's `hex(SHA224(...))` exactly. The
/// server compares the string, so uppercase would be rejected.
const fn hex_digit(value: u8) -> u8 {
    if value < 10 {
        b'0' + value
    } else {
        b'a' + (value - 10)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A Trojan request header is the entire contract with the server, and a
    /// one-byte error fails as "the proxy dropped us" rather than as a parse
    /// error. Asserting the shape is the only check that needs no server.
    #[test]
    fn request_header_carries_the_password_digest_as_lowercase_hex() {
        let header = request_header("hunter2", "example.com", 443);
        // SHA224 is 28 bytes, hex is 56 characters.
        assert_eq!(&header[..56], header[..56].to_ascii_lowercase());
        assert!(
            header[..56]
                .iter()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        );
        assert_eq!(&header[56..58], b"\r\n");
    }
}
