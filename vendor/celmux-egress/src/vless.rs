//! VLESS exit.
//!
//! The request header is 26 bytes for an IPv4 target and the port comes *before*
//! the address type - the layout most human-readable descriptions get wrong.
//! Everything above the header is plain bytes; VLESS itself has no encryption and
//! relies on the TLS layer beneath it for confidentiality.
//!
//! Not implemented, deliberately: REALITY and `xtls-rprx-vision`. REALITY is a
//! hand-written TLS 1.3 client (custom ClientHello with per-browser fingerprint
//! tables, `session_id` sealing, HMAC-over-certificate authentication) because
//! rustls will not let a caller inject any of that; it is a separate TLS stack,
//! not a flag. Vision would additionally forbid carrying UDP by itself - a Vision
//! exit routes datagrams through Mux.Cool, so claiming UDP support while sending
//! `flow` would produce a tunnel that registers and then cannot carry media.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};

use crate::tls::client_config_with_alpn;
use crate::{EgressStream, Transport, UdpAssociation, UdpSource, validate_target};

/// Requests a TCP stream to the address that follows.
pub const COMMAND_TCP: u8 = 0x01;
/// Mux. Carries XUDP: a reference client opens its UDP-over-TCP association with this
/// command, not with `TCP`, and the exit treats the stream as a datagram carrier
/// instead of dialling TCP to the destination.
pub const COMMAND_MUX: u8 = 0x03;
/// Requests a UDP association to the address that follows.
///
/// Unlike Trojan and SOCKS5, a VLESS datagram frame carries no destination: the
/// target appears once, in this header, and the whole stream is then bound to it.
pub const COMMAND_UDP: u8 = 0x02;

const ATYP_IPV4: u8 = 0x01;
/// Domain, in VLESS, is `0x02` - not SOCKS5's `0x03`.
const ATYP_DOMAIN: u8 = 0x02;
const ATYP_IPV6: u8 = 0x03;

/// A domain's length prefix is one byte.
const MAX_DOMAIN: usize = u8::MAX as usize;

/// VLESS exit as the operator configured it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VlessConfig {
    /// Proxy server, a name or a literal address.
    pub host: String,
    pub port: u16,
    /// The 16-byte user id exactly as the share link spells it. Never logged: it
    /// is the entire authentication.
    pub uuid: [u8; 16],
    /// TLS server name. Empty means dial the configured host name.
    pub sni: String,
    /// Accept a certificate chain nothing vouches for, while still requiring the
    /// peer to prove it holds the key.
    pub skip_verify: bool,
    /// WebSocket transport, when the share link names one. `None` is plain TCP.
    pub ws: Option<crate::ws::Options>,
    /// gRPC transport, when the share link names one.
    pub grpc: Option<crate::grpc::Options>,
    /// httpupgrade transport, when the share link names one.
    pub httpupgrade: Option<crate::httpupgrade::Options>,
    /// Plain HTTP/2 transport (a panel calls it `h2`), when the link names one.
    pub http2: Option<crate::grpc::HttpOptions>,
    /// Whether the exit speaks TLS. A VLESS exit may be plain TCP, and a plain
    /// stream carries the user id in the clear - worth knowing when reading logs,
    /// not something to reject.
    pub tls: bool,
}

impl VlessConfig {
    #[must_use]
    pub fn server_name(&self) -> &str {
        if self.sni.trim().is_empty() {
            &self.host
        } else {
            &self.sni
        }
    }

    /// How this exit should be described to an operator.
    #[must_use]
    pub fn scheme(&self) -> &'static str {
        if self.tls { "vless+tls" } else { "vless" }
    }
}

/// A VLESS exit.
#[derive(Debug)]
pub struct Vless {
    config: VlessConfig,
    tls: Arc<ClientConfig>,
}

impl Vless {
    #[must_use]
    pub fn new(config: VlessConfig) -> Self {
        // gRPC needs `h2` in ALPN, or the exit answers HTTP/1.1 and every frame
        // after the preface reads as corrupt.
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

    #[must_use]
    pub fn config(&self) -> &VlessConfig {
        &self.config
    }

    /// Report which stage failed, because the stages point at different layers.
    pub fn probe(&self, timeout: Duration) -> Result<(), ProbeFailure> {
        let tcp = dial(&self.config, timeout).map_err(ProbeFailure::Connect)?;
        tcp.set_read_timeout(Some(timeout))
            .map_err(ProbeFailure::Connect)?;
        tcp.set_write_timeout(Some(timeout))
            .map_err(ProbeFailure::Connect)?;
        let mut stream = self.wrap(tcp).map_err(ProbeFailure::Tls)?;

        let header = request_header(&self.config.uuid, COMMAND_UDP, "0.0.0.0", 0, "")
            .map_err(ProbeFailure::Handshake)?;
        stream.write_all(&header).map_err(ProbeFailure::Handshake)?;
        stream.flush().map_err(ProbeFailure::Handshake)?;
        Ok(())
    }

    fn dial_tcp(&self, timeout: Duration) -> io::Result<TcpStream> {
        let tcp = dial(&self.config, timeout)?;
        tcp.set_read_timeout(Some(timeout))?;
        tcp.set_write_timeout(Some(timeout))?;
        Ok(tcp)
    }

    /// Wrap a dialled socket in the layers this exit asks for.
    ///
    /// TLS first, then the transport: a WebSocket is a transport, so it rides above the
    /// encryption rather than beside it. The socket handle is cloned before the stream is
    /// moved so deadlines can still reach the kernel.
    fn wrap(&self, tcp: TcpStream) -> io::Result<Inner> {
        let socket = tcp.try_clone()?;
        let stream: Box<dyn crate::layered::ReadWrite> = if self.config.tls {
            let server_name =
                ServerName::try_from(self.config.server_name().to_owned()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS server name")
                })?;
            let connection = ClientConnection::new(Arc::clone(&self.tls), server_name)
                .map_err(io::Error::other)?;
            Box::new(StreamOwned::new(connection, tcp))
        } else {
            Box::new(tcp)
        };
        let layered = crate::layered::Layered::wrap(stream, socket);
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
            return layered.http2(&host, self.config.tls, options.path(), &options.host);
        }
        if let Some(options) = &self.config.httpupgrade {
            let host = crate::layered::websocket_host(
                &crate::ws::Options {
                    host: options.host.clone(),
                    ..crate::ws::Options::default()
                },
                self.config.server_name(),
                &self.config.host,
                self.config.port,
            );
            return layered.httpupgrade(&host, options);
        }
        if let Some(options) = &self.config.grpc {
            let host = crate::layered::websocket_host(
                &crate::ws::Options {
                    host: options.host.clone(),
                    ..crate::ws::Options::default()
                },
                self.config.server_name(),
                &self.config.host,
                self.config.port,
            );
            return layered.grpc(&host, self.config.tls, options);
        }
        match &self.config.ws {
            Some(options) => {
                let host = crate::layered::websocket_host(
                    options,
                    self.config.server_name(),
                    &self.config.host,
                    self.config.port,
                );
                layered.websocket(&host, options)
            }
            None => Ok(layered),
        }
    }
}

/// Which stage of reaching a VLESS exit failed.
#[derive(Debug)]
pub enum ProbeFailure {
    Connect(io::Error),
    Tls(io::Error),
    Handshake(io::Error),
}

impl std::fmt::Display for ProbeFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connect(error) => write!(formatter, "TCP connect failed: {error}"),
            Self::Tls(error) => write!(formatter, "TLS handshake failed: {error}"),
            Self::Handshake(error) => write!(formatter, "request header failed: {error}"),
        }
    }
}

type Inner = crate::layered::Layered;

impl Transport for Vless {
    fn protocol(&self) -> &'static str {
        self.config.scheme()
    }

    fn supports_udp(&self) -> bool {
        // A VLESS exit carries datagrams as length-prefixed frames on the same
        // stream, bound to one target. That is all IKE and ESP need.
        true
    }

    fn connect_tcp(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> io::Result<Box<dyn EgressStream>> {
        let host = validate_target(host, port)?;
        let tcp = self.dial_tcp(timeout)?;
        let mut inner = self.wrap(tcp)?;
        let header = request_header(&self.config.uuid, COMMAND_TCP, host, port, "")?;
        inner.write_all(&header)?;
        inner.flush()?;
        Ok(Box::new(VlessStream {
            inner,
            // The exit answers with its own header only after it has reached the
            // target, so it is read on first use rather than here.
            response_pending: true,
        }))
    }

    fn associate_udp(&self, timeout: Duration) -> io::Result<Box<dyn UdpAssociation>> {
        let tcp = self.dial_tcp(timeout)?;
        // Read the peer before the socket is moved into the stream wrapper.
        let relay = tcp_peer(&tcp);
        let inner = self.wrap(tcp)?;
        Ok(Box::new(VlessUdp {
            inner: std::sync::Mutex::new(inner),
            uuid: self.config.uuid,
            relay,
            target: std::sync::Mutex::new(None),
            header_sent: std::sync::atomic::AtomicBool::new(false),
            response_pending: std::sync::atomic::AtomicBool::new(true),
            nonblocking: std::sync::atomic::AtomicBool::new(false),
            deadline: std::sync::Mutex::new(Some(timeout)),
        }))
    }
}

fn tcp_peer(stream: &TcpStream) -> SocketAddr {
    stream
        .peer_addr()
        .unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
}

/// Parse a VLESS user id.
///
/// Accepts the canonical `8-4-4-4-12` spelling and the bare 32-hex-digit form,
/// with or without a `{uuid}` wrapper - share links and panels spell it all three
/// ways. The bytes go on the wire in the order the groups appear, so this is a
/// plain hex decode, not an integer round-trip: assembling them through a `u128`
/// flips the order on a little-endian target and the exit then sees a different
/// user.
pub fn parse_uuid(text: &str) -> io::Result<[u8; 16]> {
    let text = text.trim().trim_start_matches('{').trim_end_matches('}');
    let mut digits = [0_u8; 32];
    let mut count = 0_usize;
    for byte in text.bytes() {
        if byte == b'-' {
            continue;
        }
        let value = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "user id must be hexadecimal",
                ));
            }
        };
        if count == digits.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "user id is longer than 32 hexadecimal digits",
            ));
        }
        digits[count] = value;
        count += 1;
    }
    if count != digits.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "user id must be exactly 32 hexadecimal digits",
        ));
    }
    let mut uuid = [0_u8; 16];
    for (index, slot) in uuid.iter_mut().enumerate() {
        *slot = (digits[index * 2] << 4) | digits[index * 2 + 1];
    }
    Ok(uuid)
}

/// The protobuf blob VLESS carries in its addon field to name a flow.
///
/// Field 1 of the `Addons` message is a length-delimited string: `0x0A` (field 1,
/// wire type 2), then the length, then the bytes. Hand-encoded because it is two
/// fixed bytes and a copy; pulling in protobuf for this would be absurd.
///
/// A server configured with a flow rejects a request that names none, and the
/// rejection is a plain close with no explanation.
pub fn flow_addon(flow: &str) -> Vec<u8> {
    if flow.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(2 + flow.len());
    out.push(0x0A);
    out.push(flow.len() as u8);
    out.extend_from_slice(flow.as_bytes());
    out
}

/// Encode a VLESS request header.
///
/// `0x00 | uuid(16) | addon_len(0) | command | port(u16 BE) | atyp | address`
///
/// The port precedes the address type. Writing them the other way round produces a
/// header the exit rejects at the first byte of the address.
pub fn request_header(
    uuid: &[u8; 16],
    command: u8,
    host: &str,
    port: u16,
    flow: &str,
) -> io::Result<Vec<u8>> {
    let host = host.trim().trim_end_matches('.');
    if host.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty target"));
    }
    let mut header = Vec::with_capacity(32);
    header.push(0x00); // version
    header.extend_from_slice(uuid);
    let addon = flow_addon(flow);
    header.push(addon.len() as u8);
    header.extend_from_slice(&addon);
    header.push(command);
    header.extend_from_slice(&port.to_be_bytes());

    if let Ok(address) = host.parse::<IpAddr>() {
        match address {
            IpAddr::V4(address) => {
                header.push(ATYP_IPV4);
                header.extend_from_slice(&address.octets());
            }
            IpAddr::V6(address) => {
                header.push(ATYP_IPV6);
                header.extend_from_slice(&address.octets());
            }
        }
        return Ok(header);
    }

    let name = host.as_bytes();
    if name.len() > MAX_DOMAIN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "host name is too long for a one-byte length prefix",
        ));
    }
    header.push(ATYP_DOMAIN);
    header.push(name.len() as u8);
    header.extend_from_slice(name);
    Ok(header)
}

/// Consume the exit's response header: `version(1) | addon_len(1) | addon`.
///
/// It arrives before any payload. Skipping it hands the caller two bytes of header
/// as data; for a UDP association that shifts every length prefix by two and nothing
/// parses again.
pub fn read_response_header(reader: &mut impl Read) -> io::Result<()> {
    let mut head = [0_u8; 2];
    reader.read_exact(&mut head)?;
    if head[0] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "exit answered with an unexpected VLESS version",
        ));
    }
    if head[1] > 0 {
        let mut discard = vec![0_u8; usize::from(head[1])];
        reader.read_exact(&mut discard)?;
    }
    Ok(())
}

/// Encode a VLESS request header that opens a datagram carrier rather than a stream.
///
/// `Mux` is the only command whose request carries **no destination**: the reference
/// encoder appends the address for every command except this one. The destination of
/// each datagram travels in its own XUDP frame instead, so writing one here does not
/// add redundancy - it appends bytes the exit never expects and the connection is
/// closed before the first datagram.
///
/// `version | uuid(16) | addon_len(0) | addon | 0x03`
pub fn mux_request_header(uuid: &[u8; 16], flow: &str) -> Vec<u8> {
    let addon = flow_addon(flow);
    let mut header = Vec::with_capacity(18 + addon.len());
    header.push(0x00);
    header.extend_from_slice(uuid);
    header.push(addon.len() as u8);
    header.extend_from_slice(&addon);
    header.push(COMMAND_MUX);
    header
}

/// A TCP stream opened through a VLESS exit.
#[derive(Debug)]
pub struct VlessStream {
    inner: Inner,
    /// The exit's own answer header has not been consumed yet.
    response_pending: bool,
}

impl VlessStream {
    /// Consume the exit's response header.
    fn finish_response(&mut self) -> io::Result<()> {
        read_response_header(&mut self.inner)?;
        self.response_pending = false;
        Ok(())
    }
}

impl EgressStream for VlessStream {
    fn protocol(&self) -> &'static str {
        "vless"
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.tcp().set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.tcp().set_write_timeout(timeout)
    }
}

impl Read for VlessStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.response_pending {
            self.finish_response()?;
        }
        self.inner.read(buffer)
    }
}

impl Write for VlessStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.inner.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// A UDP association through a VLESS exit.
///
/// VLESS binds the whole stream to one target, so the association is created on
/// the first datagram and refuses a second target afterwards. Refusing is the
/// honest answer: silently forwarding to a different address would deliver the
/// datagram somewhere the caller never asked for.
#[derive(Debug)]
pub struct VlessUdp {
    inner: std::sync::Mutex<Inner>,
    /// Needed to build the request header, which cannot be written until the
    /// first datagram names a target.
    uuid: [u8; 16],
    relay: SocketAddr,
    /// The target the header was built from, once one has been chosen.
    target: std::sync::Mutex<Option<(String, u16)>>,
    header_sent: std::sync::atomic::AtomicBool,
    response_pending: std::sync::atomic::AtomicBool,
    /// Whether the caller asked for non-blocking behaviour. Recorded, never
    /// applied: a frame is either written whole or not at all.
    nonblocking: std::sync::atomic::AtomicBool,
    deadline: std::sync::Mutex<Option<Duration>>,
}

impl VlessUdp {
    /// Write the request header once, binding the stream to `host`/`port`.
    fn bind_target(&self, host: &str, port: u16) -> io::Result<()> {
        let mut guard = self
            .target
            .lock()
            .map_err(|_| io::Error::other("VLESS UDP target lock was poisoned"))?;
        if let Some((bound_host, bound_port)) = guard.as_ref() {
            if bound_host != host || *bound_port != port {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!(
                        "VLESS binds one target per stream; already bound to {bound_host}:{bound_port}, \
                         asked for {host}:{port}"
                    ),
                ));
            }
            return Ok(());
        }
        let header = request_header(&self.uuid, COMMAND_UDP, host, port, "")?;
        let mut stream = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("VLESS UDP session lock was poisoned"))?;
        stream.write_all(&header)?;
        stream.flush()?;
        *guard = Some((host.to_owned(), port));
        self.header_sent
            .store(true, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    /// Consume the exit's response header, which arrives with the first datagram.
    fn finish_response(&self, stream: &mut Inner) -> io::Result<()> {
        let mut version = [0_u8; 1];
        stream.read_exact(&mut version)?;
        if version[0] != 0x00 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "exit answered with an unexpected VLESS version",
            ));
        }
        let mut length = [0_u8; 1];
        stream.read_exact(&mut length)?;
        if length[0] > 0 {
            let mut discard = vec![0_u8; length[0] as usize];
            stream.read_exact(&mut discard)?;
        }
        self.response_pending
            .store(false, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }
}

impl UdpAssociation for VlessUdp {
    fn send_to(&self, payload: &[u8], host: &str, port: u16) -> io::Result<usize> {
        let host = validate_target(host, port)?;
        if payload.len() > usize::from(u16::MAX) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "datagram is too large for a VLESS length prefix",
            ));
        }
        // The header cannot be written until a target is known, and only the
        // first datagram carries one. Later datagrams must agree with it.
        if !self.header_sent.load(std::sync::atomic::Ordering::Relaxed) {
            self.bind_target(host, port)?;
        }
        let mut stream = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("VLESS UDP session lock was poisoned"))?;
        stream.write_all(&(payload.len() as u16).to_be_bytes())?;
        stream.write_all(payload)?;
        stream.flush()?;
        drop(stream);
        Ok(payload.len())
    }

    fn recv_from(&mut self, buffer: &mut [u8]) -> io::Result<(usize, UdpSource)> {
        let deadline = *self
            .deadline
            .lock()
            .map_err(|_| io::Error::other("VLESS UDP deadline lock was poisoned"))?;
        let polled = self.nonblocking.load(std::sync::atomic::Ordering::Relaxed);

        let mut stream = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("VLESS UDP session lock was poisoned"))?;

        // Only the start of the exchange waits on the short deadline, so a poll
        // loop is not stalled; once a frame has started it is read to completion
        // on the transport's own deadline.
        if polled {
            stream
                .tcp()
                .set_read_timeout(Some(Duration::from_millis(10)))?;
        }
        // The exit's own answer header rides in front of the first frame and may
        // share a write with it, so it has to be consumed before the first length
        // prefix is read - not after.
        let pending = self
            .response_pending
            .load(std::sync::atomic::Ordering::Relaxed);
        let start = if pending {
            self.finish_response(&mut stream)
        } else {
            Ok(())
        };
        let mut length_bytes = [0_u8; 2];
        let first = start.and_then(|()| stream.read_exact(&mut length_bytes));
        if polled {
            stream.tcp().set_read_timeout(deadline)?;
        }
        if let Err(error) = first {
            if polled
                && matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                )
            {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "no datagram waiting",
                ));
            }
            return Err(error);
        }
        let length = usize::from(u16::from_be_bytes(length_bytes));
        if length > buffer.len() {
            // Drain the frame rather than leaving the stream mid-frame: the next
            // read would otherwise parse the remainder as a length prefix.
            let mut sink = vec![0_u8; length];
            stream.read_exact(&mut sink)?;
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "datagram is larger than the caller's buffer",
            ));
        }
        stream.read_exact(&mut buffer[..length])?;

        let target = self
            .target
            .lock()
            .map_err(|_| io::Error::other("VLESS UDP target lock was poisoned"))?
            .clone();
        let source = match target {
            Some((host, port)) => match host.parse::<IpAddr>() {
                Ok(address) => UdpSource::Socket(SocketAddr::new(address, port)),
                Err(_) => UdpSource::Domain { host, port },
            },
            None => UdpSource::Socket(self.relay),
        };
        Ok((length, source))
    }

    fn max_payload(&self) -> usize {
        // A frame length is a u16, and the frame header is two bytes.
        usize::from(u16::MAX) - 2
    }

    fn relay(&self) -> SocketAddr {
        self.relay
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner
            .lock()
            .map_err(|_| io::Error::other("VLESS UDP session lock was poisoned"))?
            .tcp()
            .local_addr()
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        if let Ok(mut deadline) = self.deadline.lock() {
            *deadline = timeout;
        }
        self.inner
            .lock()
            .map_err(|_| io::Error::other("VLESS UDP session lock was poisoned"))?
            .tcp()
            .set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner
            .lock()
            .map_err(|_| io::Error::other("VLESS UDP session lock was poisoned"))?
            .tcp()
            .set_write_timeout(timeout)
    }

    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.nonblocking
            .store(nonblocking, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    fn protocol(&self) -> &'static str {
        "vless"
    }
}

fn dial(config: &VlessConfig, timeout: Duration) -> io::Result<TcpStream> {
    let address = format!("{}:{}", config.host.trim(), config.port);
    let mut last = None;
    for candidate in address.to_socket_addrs()? {
        match TcpStream::connect_timeout(&candidate, timeout) {
            Ok(stream) => {
                stream.set_nodelay(true)?;
                return Ok(stream);
            }
            Err(error) => last = Some(error),
        }
    }
    Err(last.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "exit address resolved to nothing",
        )
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The user id from the reference vector: b831381d-6324-4d53-ad4f-8cda48b30811.
    const UUID: [u8; 16] = [
        0xb8, 0x31, 0x38, 0x1d, 0x63, 0x24, 0x4d, 0x53, 0xad, 0x4f, 0x8c, 0xda, 0x48, 0xb3, 0x08,
        0x11,
    ];

    #[test]
    fn an_ipv4_header_is_the_26_bytes_the_wire_expects() {
        let header = request_header(&UUID, COMMAND_TCP, "127.0.0.1", 443, "").expect("header");
        assert_eq!(
            header,
            vec![
                0x00, // version
                0xb8, 0x31, 0x38, 0x1d, 0x63, 0x24, 0x4d, 0x53, // uuid, first half
                0xad, 0x4f, 0x8c, 0xda, 0x48, 0xb3, 0x08, 0x11, // uuid, second half
                0x00, // addon length: no flow requested
                0x01, // command: TCP
                0x01, 0xbb, // port 443, before the address type
                0x01, // address type: IPv4
                0x7f, 0x00, 0x00, 0x01,
            ]
        );

        // A flow, when asked for, is a protobuf string in the addon field: field 1
        // wire type 2, then its length. A server configured for one rejects a
        // request that names none, and the only sign is a bare close.
        let vision = request_header(&UUID, COMMAND_TCP, "127.0.0.1", 443, "xtls-rprx-vision")
            .expect("header");
        assert_eq!(vision[17], 18, "addon length");
        assert_eq!(&vision[18..20], &[0x0A, 0x10], "field 1, string of 16");
        assert_eq!(&vision[20..36], b"xtls-rprx-vision");
        assert_eq!(vision[36], COMMAND_TCP);
        assert_eq!(vision.len(), header.len() + 18);
        assert_eq!(header.len(), 26);
    }

    #[test]
    fn a_user_id_is_decoded_in_the_order_the_groups_are_written() {
        for spelling in [
            "b831381d-6324-4d53-ad4f-8cda48b30811",
            "B831381D-6324-4D53-AD4F-8CDA48B30811",
            "b831381d63244d53ad4f8cda48b30811",
            "{b831381d-6324-4d53-ad4f-8cda48b30811}",
            "  b831381d-6324-4d53-ad4f-8cda48b30811  ",
        ] {
            assert_eq!(parse_uuid(spelling).expect("uuid"), UUID, "{spelling}");
        }
        // Assembling through a u128 would put the first group last on a
        // little-endian target; assert the first group really is first.
        assert_eq!(&UUID[..4], &[0xb8, 0x31, 0x38, 0x1d]);
    }
}
