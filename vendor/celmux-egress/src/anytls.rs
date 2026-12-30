//! AnyTLS exit.
//!
//! AnyTLS has no UDP command. Datagrams travel over a *convention*: a stream is
//! opened to the magic name `sp.v2.udp-over-tcp.arpa:0` and what flows inside it is
//! sing-box's UDP-over-TCP v2. A server that does not implement that interception
//! cannot carry UDP at all, and there is no fallback - which is why this is stated
//! here rather than discovered later.
//!
//! Two address family tables live in this file and must not be confused:
//!
//! - The **request** address (the magic name) uses the SOCKS5 table: `0x01` IPv4,
//!   `0x03` domain, `0x04` IPv6.
//! - Every **per-datagram** address uses the UoT table: `0x00` IPv4, `0x01` IPv6,
//!   `0x02` domain.
//!
//! Getting them the wrong way round produces a server that reads a length byte as a
//! family and drops the packet.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use sha2::{Digest as _, Sha256};

use crate::tls::client_config;
use crate::{EgressStream, Transport, UdpAssociation, UdpSource, validate_target};

/// Frame header: command, stream id, payload length.
const HEADER: usize = 7;

#[allow(dead_code)] // 协议表的一部分，收到时需要识别并忽略
const CMD_WASTE: u8 = 0;
const CMD_SYN: u8 = 1;
const CMD_PUSH: u8 = 2;
const CMD_FIN: u8 = 3;
const CMD_SETTINGS: u8 = 4;
const CMD_ALERT: u8 = 5;
#[allow(dead_code)] // 服务端推送 padding 方案；本客户端不填充，收到即忽略
const CMD_UPDATE_PADDING: u8 = 6;
#[allow(dead_code)] // v2 的应答帧；本客户端不等它
const CMD_SYN_ACK: u8 = 7;
const CMD_HEART_REQUEST: u8 = 8;
const CMD_HEART_RESPONSE: u8 = 9;
#[allow(dead_code)] // v2 的服务端设置帧；只需记录版本
const CMD_SERVER_SETTINGS: u8 = 10;

/// Control frames use stream id 0; a real stream starts at 1.
const CONTROL_STREAM: u32 = 0;
const FIRST_STREAM: u32 = 1;

/// The name that asks the server to hand this stream to its UDP-over-TCP bridge.
///
/// Port 0 is part of the convention: `is_uot_v2` requires both the exact name and
/// a zero port.
const UOT_MAGIC: &str = "sp.v2.udp-over-tcp.arpa";

/// Request address family (SOCKS5 table).
const REQ_ATYP_IPV4: u8 = 0x01;
const REQ_ATYP_DOMAIN: u8 = 0x03;
const REQ_ATYP_IPV6: u8 = 0x04;

/// Per-datagram address family (UoT table).
///
/// Unused by the Connect-mode path this client takes - the target is bound once, so
/// datagrams carry no address - but kept because Bind mode needs them and a server
/// that rejects Connect mode would send us here.
#[allow(dead_code)]
const UOT_ATYP_IPV4: u8 = 0x00;
#[allow(dead_code)]
const UOT_ATYP_IPV6: u8 = 0x01;
#[allow(dead_code)]
const UOT_ATYP_DOMAIN: u8 = 0x02;

/// `isConnect` is a Go boolean: any non-zero byte means connect.
/// The UoT "connect" bit. This client never sets it: an association that names one
/// destination cannot carry IKE, which moves ports as soon as NAT is detected.
#[allow(dead_code)]
const UOT_CONNECT: u8 = 0x01;

const MAX_DOMAIN: usize = u8::MAX as usize;

/// A minimal A query for example.com, id 0xabcd, used by [`Anytls::probe`].
const PROBE_QUERY: [u8; 29] = [
    0xab, 0xcd, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e', b'x', b'a',
    b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01,
];

/// AnyTLS exit as the operator configured it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AnytlsConfig {
    pub host: String,
    pub port: u16,
    /// Shared secret. Never logged.
    pub password: String,
    pub sni: String,
    pub skip_verify: bool,
}

impl AnytlsConfig {
    #[must_use]
    pub fn server_name(&self) -> &str {
        if self.sni.trim().is_empty() {
            &self.host
        } else {
            &self.sni
        }
    }
}

/// An AnyTLS exit.
#[derive(Debug)]
pub struct Anytls {
    config: AnytlsConfig,
    tls: Arc<ClientConfig>,
}

impl Anytls {
    #[must_use]
    pub fn new(config: AnytlsConfig) -> Self {
        let tls = client_config(config.skip_verify);
        Self {
            config,
            tls: Arc::new(tls),
        }
    }

    #[must_use]
    pub fn config(&self) -> &AnytlsConfig {
        &self.config
    }

    /// Prove the exit accepts our credentials and settings.
    ///
    /// There is no UDP handshake to probe: the UDP path is a stream to a magic
    /// name, so what can be confirmed is that authentication and the settings
    /// frame were accepted.
    pub fn probe(&self, timeout: Duration) -> Result<(), ProbeFailure> {
        let tcp = dial(&self.config, timeout).map_err(ProbeFailure::Connect)?;
        tcp.set_read_timeout(Some(timeout))
            .map_err(ProbeFailure::Connect)?;
        tcp.set_write_timeout(Some(timeout))
            .map_err(ProbeFailure::Connect)?;
        let mut stream = self.wrap(tcp).map_err(ProbeFailure::Tls)?;
        write_handshake(&mut stream, &self.config.password).map_err(ProbeFailure::Handshake)?;
        stream.flush().map_err(ProbeFailure::Handshake)?;
        drop(stream);

        // Authentication and the settings frame say nothing about whether the exit has a
        // UoT bridge behind the magic name, and UDP is the only traffic VoWiFi needs. A
        // DNS query is the smallest thing that proves the whole path: a reply carrying
        // the id we sent cannot be faked by a bridge that is not there.
        let mut association = self.associate_udp(timeout).map_err(ProbeFailure::Udp)?;
        association
            .send_to(&PROBE_QUERY, "1.1.1.1", 53)
            .map_err(ProbeFailure::Udp)?;
        let mut reply = [0_u8; 1500];
        let (read, _source) = association
            .recv_from(&mut reply)
            .map_err(ProbeFailure::Udp)?;
        let answered = read >= 12
            && reply[..2] == PROBE_QUERY[..2]
            && u16::from_be_bytes([reply[6], reply[7]]) > 0;
        if !answered {
            return Err(ProbeFailure::Udp(io::Error::new(
                io::ErrorKind::InvalidData,
                "the reply was not an answer to the query sent",
            )));
        }
        Ok(())
    }

    fn dial_tcp(&self, timeout: Duration) -> io::Result<TcpStream> {
        let tcp = dial(&self.config, timeout)?;
        tcp.set_read_timeout(Some(timeout))?;
        tcp.set_write_timeout(Some(timeout))?;
        Ok(tcp)
    }

    fn wrap(&self, tcp: TcpStream) -> io::Result<Inner> {
        let server_name = ServerName::try_from(self.config.server_name().to_owned())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS server name"))?;
        let connection =
            ClientConnection::new(Arc::clone(&self.tls), server_name).map_err(io::Error::other)?;
        Ok(Inner(StreamOwned::new(connection, tcp)))
    }
}

/// Which stage of reaching an AnyTLS exit failed.
#[derive(Debug)]
pub enum ProbeFailure {
    Connect(io::Error),
    Tls(io::Error),
    Handshake(io::Error),
    /// The exit authenticated but carried no datagram: either the deployment has no
    /// UoT bridge or the path drops UDP.
    Udp(io::Error),
}

impl std::fmt::Display for ProbeFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connect(error) => write!(formatter, "TCP connect failed: {error}"),
            Self::Tls(error) => write!(formatter, "TLS handshake failed: {error}"),
            Self::Handshake(error) => write!(formatter, "authentication failed: {error}"),
            Self::Udp(error) => write!(formatter, "the exit carried no datagram: {error}"),
        }
    }
}

#[derive(Debug)]
struct Inner(StreamOwned<ClientConnection, TcpStream>);

impl Inner {
    fn tcp(&self) -> &TcpStream {
        &self.0.sock
    }
}

impl Read for Inner {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.read(buffer)
    }
}

impl Write for Inner {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl Transport for Anytls {
    fn protocol(&self) -> &'static str {
        "anytls"
    }

    fn supports_udp(&self) -> bool {
        // Conditional on the server implementing the UoT bridge. Claiming it here
        // is the honest answer for this client; whether it works is a property of
        // the deployment, and the probe reports what it can.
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
        let mut stream = self.wrap(tcp)?;
        write_handshake(&mut stream, &self.config.password)?;
        // Open a stream and put the target address as its first data.
        stream.write_all(&frame(CMD_SYN, FIRST_STREAM, &[]))?;
        let mut address = Vec::new();
        encode_request_address(host, port, &mut address)?;
        stream.write_all(&frame(CMD_PUSH, FIRST_STREAM, &address))?;
        stream.flush()?;
        Ok(Box::new(AnytlsStream {
            inner: stream,
            stream_id: FIRST_STREAM,
        }))
    }

    fn associate_udp(&self, timeout: Duration) -> io::Result<Box<dyn UdpAssociation>> {
        let tcp = self.dial_tcp(timeout)?;
        // Read the peer before the socket is moved into the TLS wrapper.
        let relay = tcp
            .peer_addr()
            .unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
        let mut stream = self.wrap(tcp)?;
        write_handshake(&mut stream, &self.config.password)?;

        // One stream carries the whole association: open it, point it at the magic
        // name, then send the UoT request that names the real target.
        stream.write_all(&frame(CMD_SYN, FIRST_STREAM, &[]))?;
        let mut magic = Vec::new();
        encode_request_address(UOT_MAGIC, 0, &mut magic)?;
        stream.write_all(&frame(CMD_PUSH, FIRST_STREAM, &magic))?;
        stream.flush()?;

        Ok(Box::new(AnytlsUdp {
            inner: std::sync::Mutex::new(stream),
            relay,
            target: std::sync::Mutex::new(None),
            request_sent: std::sync::atomic::AtomicBool::new(false),
            nonblocking: std::sync::atomic::AtomicBool::new(false),
            deadline: std::sync::Mutex::new(Some(timeout)),
            pending: Vec::new(),
        }))
    }
}

/// Write the authentication record and the settings frame.
///
/// The auth record must leave as **one write**. It is `SHA256(password) ‖ padding
/// length ‖ padding`, and the reference server reads it with a single read of a
/// fixed-size buffer; split across two TLS records, its second read hits end of
/// file and the session dies before a single frame is exchanged.
fn write_handshake(stream: &mut impl Write, password: &str) -> io::Result<()> {
    let mut record = Vec::with_capacity(34);
    record.extend_from_slice(&Sha256::digest(password.as_bytes()));
    // Padding length zero: padding is optional and the server skips what it is told
    // to skip.
    record.extend_from_slice(&0_u16.to_be_bytes());
    stream.write_all(&record)?;

    // `v=2` opts into the v2 features; without any settings frame the server drops
    // the connection outright. The padding digest is deliberately omitted: a
    // mismatch only earns an UpdatePaddingScheme frame, which this client ignores
    // because it never pads.
    let settings = "v=2\nclient=celmux\n";
    stream.write_all(&frame(CMD_SETTINGS, CONTROL_STREAM, settings.as_bytes()))?;
    Ok(())
}

/// Build one frame.
fn frame(command: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER + payload.len());
    out.push(command);
    out.extend_from_slice(&stream_id.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Encode a target address in the SOCKS5 table AnyTLS uses for stream targets.
fn encode_request_address(host: &str, port: u16, out: &mut Vec<u8>) -> io::Result<()> {
    let host = host.trim().trim_end_matches('.');
    if host.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty target"));
    }
    if let Ok(address) = host.parse::<IpAddr>() {
        match address {
            IpAddr::V4(address) => {
                out.push(REQ_ATYP_IPV4);
                out.extend_from_slice(&address.octets());
            }
            IpAddr::V6(address) => {
                out.push(REQ_ATYP_IPV6);
                out.extend_from_slice(&address.octets());
            }
        }
    } else {
        let name = host.as_bytes();
        if name.len() > MAX_DOMAIN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "host name is too long for a one-byte length prefix",
            ));
        }
        out.push(REQ_ATYP_DOMAIN);
        out.push(name.len() as u8);
        out.extend_from_slice(name);
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(())
}

/// Encode the UoT request: `isConnect ‖ address(SOCKS5 table) ‖ port`.
/// Encode a per-datagram address in the **UoT** table.
#[allow(dead_code)] // Bind 模式用；见 UOT_ATYP_* 的注释
fn encode_uot_datagram_address(host: &str, port: u16) -> io::Result<Vec<u8>> {
    let host = host.trim().trim_end_matches('.');
    if host.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty target"));
    }
    let mut out = Vec::with_capacity(24);
    if let Ok(address) = host.parse::<IpAddr>() {
        match address {
            IpAddr::V4(address) => {
                out.push(UOT_ATYP_IPV4);
                out.extend_from_slice(&address.octets());
            }
            IpAddr::V6(address) => {
                out.push(UOT_ATYP_IPV6);
                out.extend_from_slice(&address.octets());
            }
        }
    } else {
        let name = host.as_bytes();
        if name.len() > MAX_DOMAIN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "host name is too long for a one-byte length prefix",
            ));
        }
        out.push(UOT_ATYP_DOMAIN);
        out.push(name.len() as u8);
        out.extend_from_slice(name);
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

/// Read the address a datagram carries: type, address, port - the same order the
/// encoder writes, and the **UoT** type table, not SOCKS.
///
/// Returns the address and how many bytes it occupied, so the caller can read the
/// length prefix that follows.
fn decode_uot_datagram(payload: &[u8]) -> Option<(String, u16, usize)> {
    let kind = *payload.first()?;
    match kind {
        UOT_ATYP_IPV4 if payload.len() >= 7 => {
            let octets = [payload[1], payload[2], payload[3], payload[4]];
            let port = u16::from_be_bytes([payload[5], payload[6]]);
            Some((IpAddr::V4(Ipv4Addr::from(octets)).to_string(), port, 7))
        }
        UOT_ATYP_IPV6 if payload.len() >= 19 => {
            let mut octets = [0_u8; 16];
            octets.copy_from_slice(&payload[1..17]);
            let port = u16::from_be_bytes([payload[17], payload[18]]);
            Some((
                IpAddr::V6(std::net::Ipv6Addr::from(octets)).to_string(),
                port,
                19,
            ))
        }
        UOT_ATYP_DOMAIN if payload.len() >= 4 => {
            let length = usize::from(payload[1]);
            if payload.len() < 2 + length + 2 {
                return None;
            }
            let host = String::from_utf8(payload[2..2 + length].to_vec()).ok()?;
            let port = u16::from_be_bytes([payload[2 + length], payload[3 + length]]);
            Some((host, port, 4 + length))
        }
        _ => None,
    }
}

/// Read one frame header.
fn read_header(stream: &mut impl Read) -> io::Result<(u8, u32, usize)> {
    let mut header = [0_u8; HEADER];
    stream.read_exact(&mut header)?;
    let command = header[0];
    let stream_id = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
    let length = u16::from_be_bytes([header[5], header[6]]);
    Ok((command, stream_id, usize::from(length)))
}

/// A TCP stream through an AnyTLS exit.
#[derive(Debug)]
pub struct AnytlsStream {
    inner: Inner,
    stream_id: u32,
}

impl EgressStream for AnytlsStream {
    fn protocol(&self) -> &'static str {
        "anytls"
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.tcp().set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.tcp().set_write_timeout(timeout)
    }
}

impl Read for AnytlsStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            let (command, stream_id, length) = read_header(&mut self.inner)?;
            let mut payload = vec![0_u8; length];
            if length > 0 {
                self.inner.read_exact(&mut payload)?;
            }
            match command {
                CMD_PUSH if stream_id == self.stream_id => {
                    if payload.is_empty() {
                        continue;
                    }
                    let taken = payload.len().min(buffer.len());
                    buffer[..taken].copy_from_slice(&payload[..taken]);
                    return Ok(taken);
                }
                CMD_FIN if stream_id == self.stream_id => return Ok(0),
                CMD_ALERT => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        format!("exit reported: {}", String::from_utf8_lossy(&payload)),
                    ));
                }
                CMD_HEART_REQUEST => {
                    // Answering keeps the control plane alive; the request is empty.
                    self.inner
                        .write_all(&frame(CMD_HEART_RESPONSE, CONTROL_STREAM, &[]))?;
                    self.inner.flush()?;
                    continue;
                }
                // Waste, settings, padding updates, heart responses: all ignorable.
                _ => continue,
            }
        }
    }
}

impl Write for AnytlsStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        // A frame payload is a u16.
        let take = buffer.len().min(usize::from(u16::MAX));
        self.inner
            .write_all(&frame(CMD_PUSH, self.stream_id, &buffer[..take]))?;
        Ok(take)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// A UDP association through an AnyTLS exit.
#[derive(Debug)]
pub struct AnytlsUdp {
    inner: std::sync::Mutex<Inner>,
    relay: SocketAddr,
    /// The target the UoT request named, once one has been chosen.
    target: std::sync::Mutex<Option<(String, u16)>>,
    /// The UoT request itself: written once, immediately ahead of the first datagram.
    /// It names a destination only for connect mode; with `isConnect` clear every
    /// datagram carries its own, which is what IKE needs.
    request_sent: std::sync::atomic::AtomicBool,
    nonblocking: std::sync::atomic::AtomicBool,
    deadline: std::sync::Mutex<Option<Duration>>,
    pending: Vec<u8>,
}

impl UdpAssociation for AnytlsUdp {
    fn send_to(&self, payload: &[u8], host: &str, port: u16) -> io::Result<usize> {
        let host = validate_target(host, port)?;
        if payload.is_empty() {
            // A zero-length UoT payload is a legal empty datagram, but there is
            // nothing to deliver and VMess-style terminators do not exist here; do
            // not put a frame on the wire for nothing.
            return Ok(0);
        }
        if payload.len() > usize::from(u16::MAX) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "datagram is too large for an AnyTLS frame",
            ));
        }
        // Every datagram carries its own address, in the UoT table rather than the
        // SOCKS one. A connect-mode association would bind a single target, and IKE
        // needs at least two: the exchange opens on one port and moves as soon as NAT
        // is detected.
        let mut body = encode_uot_datagram_address(host, port)?;
        body.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        body.extend_from_slice(payload);
        if let Ok(mut target) = self.target.lock() {
            *target = Some((host.to_owned(), port));
        }
        let mut stream = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("AnyTLS session lock was poisoned"))?;
        if !self.request_sent.load(std::sync::atomic::Ordering::SeqCst) {
            // `isConnect = 0` then the destination the reference encoder writes: one
            // byte, then a SOCKS-layout address. The destination here is nominal - with
            // the connect bit clear the far side reads an address from every datagram.
            let mut request = vec![0_u8];
            encode_request_address(host, port, &mut request)?;
            stream.write_all(&frame(CMD_PUSH, FIRST_STREAM, &request))?;
            self.request_sent
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        stream.write_all(&frame(CMD_PUSH, FIRST_STREAM, &body))?;
        stream.flush()?;
        Ok(payload.len())
    }

    fn recv_from(&mut self, buffer: &mut [u8]) -> io::Result<(usize, UdpSource)> {
        if !self.pending.is_empty() {
            let taken = self.pending.len().min(buffer.len());
            buffer[..taken].copy_from_slice(&self.pending[..taken]);
            self.pending.drain(..taken);
            return Ok((taken, self.source()));
        }
        let deadline = *self
            .deadline
            .lock()
            .map_err(|_| io::Error::other("AnyTLS deadline lock was poisoned"))?;
        let polled = self.nonblocking.load(std::sync::atomic::Ordering::Relaxed);

        let mut stream = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("AnyTLS session lock was poisoned"))?;
        if polled {
            stream
                .tcp()
                .set_read_timeout(Some(Duration::from_millis(10)))?;
        }
        // Only the frame header waits on the short deadline; once a frame has
        // started it is read whole. Control frames arrive on this stream too - the
        // exit sends its settings and its padding scheme unprompted, and may ask for a
        // heartbeat - so this loops until a datagram shows up rather than treating the
        // first non-datagram frame as a failure.
        loop {
            let header = read_header(&mut *stream);
            if polled {
                stream.tcp().set_read_timeout(deadline)?;
            }
            let (command, stream_id, length) = match header {
                Ok(value) => value,
                Err(error) => {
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
            };
            let mut payload = vec![0_u8; length];
            if length > 0 {
                stream.read_exact(&mut payload)?;
            }
            match command {
                CMD_PUSH if stream_id == FIRST_STREAM => {
                    // One datagram per frame: its own address, then the length of the
                    // payload, then the payload.
                    let (host, port, offset) = decode_uot_datagram(&payload).ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "UoT datagram carries no readable address",
                        )
                    })?;
                    let rest = &payload[offset..];
                    if rest.len() < 2 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "UoT datagram is shorter than its own length prefix",
                        ));
                    }
                    let body_len = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
                    let body = &rest[2..];
                    if body.len() < body_len {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "UoT datagram is truncated",
                        ));
                    }
                    let body = &body[..body_len];
                    let taken = body.len().min(buffer.len());
                    buffer[..taken].copy_from_slice(&body[..taken]);
                    if taken < body.len() {
                        self.pending.extend_from_slice(&body[taken..]);
                    }
                    let source = match host.parse::<IpAddr>() {
                        Ok(address) => UdpSource::Socket(SocketAddr::new(address, port)),
                        Err(_) => UdpSource::Domain { host, port },
                    };
                    return Ok((taken, source));
                }
                CMD_FIN if stream_id == FIRST_STREAM => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "exit closed the datagram stream",
                    ));
                }
                CMD_ALERT => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        format!("exit reported: {}", String::from_utf8_lossy(&payload)),
                    ));
                }
                CMD_HEART_REQUEST => {
                    stream.write_all(&frame(CMD_HEART_RESPONSE, CONTROL_STREAM, &[]))?;
                    stream.flush()?;
                }
                // Settings, padding schemes, acknowledgements and anything this client
                // does not know about are control traffic, not datagrams.
                _ => {}
            }
        }
    }

    fn max_payload(&self) -> usize {
        usize::from(u16::MAX) - 2
    }

    fn relay(&self) -> SocketAddr {
        self.relay
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner
            .lock()
            .map_err(|_| io::Error::other("AnyTLS session lock was poisoned"))?
            .tcp()
            .local_addr()
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        if let Ok(mut deadline) = self.deadline.lock() {
            *deadline = timeout;
        }
        self.inner
            .lock()
            .map_err(|_| io::Error::other("AnyTLS session lock was poisoned"))?
            .tcp()
            .set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner
            .lock()
            .map_err(|_| io::Error::other("AnyTLS session lock was poisoned"))?
            .tcp()
            .set_write_timeout(timeout)
    }

    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.nonblocking
            .store(nonblocking, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    fn protocol(&self) -> &'static str {
        "anytls"
    }
}

impl AnytlsUdp {
    /// The source reported for a datagram: the bound target, or the exit itself.
    fn source(&self) -> UdpSource {
        let target = self.target.lock().ok().and_then(|guard| guard.clone());
        match target {
            Some((host, port)) => match host.parse::<IpAddr>() {
                Ok(address) => UdpSource::Socket(SocketAddr::new(address, port)),
                Err(_) => UdpSource::Domain { host, port },
            },
            None => UdpSource::Socket(self.relay),
        }
    }
}

fn dial(config: &AnytlsConfig, timeout: Duration) -> io::Result<TcpStream> {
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

    /// The two address tables are the trap in this protocol.
    #[test]
    fn stream_targets_use_the_socks_table_and_datagrams_use_the_uot_table() {
        let mut request = Vec::new();
        encode_request_address("1.2.3.4", 80, &mut request).expect("address");
        assert_eq!(request[0], REQ_ATYP_IPV4);
        assert_eq!(&request[1..5], &[1, 2, 3, 4]);

        let datagram = encode_uot_datagram_address("1.2.3.4", 80).expect("address");
        assert_eq!(datagram[0], UOT_ATYP_IPV4);
        // The same IPv4 target carries a different family byte in each table.
        assert_ne!(request[0], datagram[0]);

        let mut named = Vec::new();
        encode_request_address("a.example", 1, &mut named).expect("address");
        assert_eq!(named[0], REQ_ATYP_DOMAIN);
        assert_eq!(
            encode_uot_datagram_address("a.example", 1).expect("address")[0],
            UOT_ATYP_DOMAIN
        );
        assert_ne!(REQ_ATYP_DOMAIN, UOT_ATYP_DOMAIN);
    }

    #[test]
    fn the_magic_name_is_requested_with_port_zero() {
        let mut magic = Vec::new();
        encode_request_address(UOT_MAGIC, 0, &mut magic).expect("address");
        assert_eq!(magic[0], REQ_ATYP_DOMAIN);
        assert_eq!(magic[1] as usize, UOT_MAGIC.len());
        assert_eq!(&magic[2..2 + UOT_MAGIC.len()], UOT_MAGIC.as_bytes());
        // is_uot_v2 requires exactly port 0.
        assert_eq!(&magic[2 + UOT_MAGIC.len()..], &[0, 0]);
    }
}
