// Copyright (c) 2026 anti-rainer
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! SOCKS5 outbound (RFC 1928), with the UDP association RFC 1928 section 7
//! describes.
//!
//! This is the exit Celmux supported before the protocol seam existed, moved
//! behind [`Transport`] unchanged in behaviour. The hostname form is used for
//! CONNECT rather than a locally resolved address, so the exit resolves the
//! target and the device does not leak it through its own resolver - the same
//! reason every other transport here keeps `host:port` rather than a
//! `SocketAddr`.
//!
//! The UDP association is what VoWiFi actually needs. A SOCKS5 UDP relay is a
//! datagram socket plus a framing header; the control channel that opened it
//! must stay open for the association's lifetime, which is why
//! [`Socks5Udp`] owns both and closes them together.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::Duration;

use crate::{EgressStream, Transport, UdpAssociation, UdpSource, validate_target};

/// SOCKS5 exit as the operator configured it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Socks5Config {
    /// Proxy host. Kept as a name so every consumer resolves and tries the same
    /// bounded candidate set at connect time instead of freezing one arbitrary
    /// DNS answer.
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
}

impl Socks5Config {
    /// A config pointing at a literal address, with no credentials.
    #[must_use]
    pub fn new(address: SocketAddr) -> Self {
        Self {
            host: address.ip().to_string(),
            port: address.port(),
            username: String::new(),
            password: String::new(),
        }
    }

    /// Build a config from a host and port, rejecting one that could never be
    /// dialled or encoded.
    pub fn from_host_port(host: impl Into<String>, port: u16) -> io::Result<Self> {
        let host = host.into();
        let normalized = host.trim().trim_end_matches('.');
        if port == 0 || normalized.is_empty() || normalized.len() > 255 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid SOCKS5 proxy address",
            ));
        }
        Ok(Self {
            host: normalized.to_owned(),
            port,
            username: String::new(),
            password: String::new(),
        })
    }

    /// `host:port`, with brackets when the host is a literal IPv6 address.
    #[must_use]
    pub fn display_address(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Resolve the proxy's own host into `output`, returning how many entries
    /// were written.
    ///
    /// Exposed because the VoWiFi test harness dials a proxy it started itself
    /// and needs the same candidate list the dial path uses, rather than a
    /// second resolver that could disagree about ordering.
    pub fn resolve_into(&self, output: &mut [SocketAddr]) -> io::Result<usize> {
        let mut count = 0;
        for address in (self.host.as_str(), self.port).to_socket_addrs()? {
            if count == output.len() {
                break;
            }
            output[count] = address;
            count += 1;
        }
        Ok(count)
    }

    /// Resolve and connect to the proxy itself.
    fn dial(&self, timeout: Duration) -> io::Result<TcpStream> {
        let addresses: Vec<SocketAddr> =
            (self.host.as_str(), self.port).to_socket_addrs()?.collect();
        if addresses.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "SOCKS5 proxy resolved to no address",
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
                "SOCKS5 proxy resolved to no reachable address",
            )
        }))
    }
}

/// SOCKS5 outbound transport.
#[derive(Clone, Debug)]
pub struct Socks5 {
    config: Socks5Config,
}

impl Socks5 {
    #[must_use]
    pub fn new(config: Socks5Config) -> Self {
        Self { config }
    }

    #[must_use]
    pub fn config(&self) -> &Socks5Config {
        &self.config
    }
}

impl Transport for Socks5 {
    fn protocol(&self) -> &'static str {
        "socks5"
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
        let mut stream = self.config.dial(timeout)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        negotiate(&mut stream, &self.config)?;

        let request = connect_request(target, port);
        stream.write_all(&request)?;
        read_reply(&mut stream)?;
        Ok(Box::new(Socks5Stream { inner: stream }))
    }

    fn associate_udp(&self, timeout: Duration) -> io::Result<Box<dyn UdpAssociation>> {
        let mut control = self.config.dial(timeout)?;
        control.set_read_timeout(Some(timeout))?;
        control.set_write_timeout(Some(timeout))?;
        negotiate(&mut control, &self.config)?;

        // Ask the proxy to pick the relay address; binding to 0.0.0.0:0 is what
        // every reference implementation does here.
        let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
        let mut request = Vec::with_capacity(10);
        request.push(5);
        request.push(3); // CMD = UDP ASSOCIATE
        request.push(0); // RSV
        encode_address(bind.ip(), 0, &mut request);
        control.write_all(&request)?;
        let relay = read_reply(&mut control)?;

        // RFC 1928 permits the server to answer with 0.0.0.0/:: when the relay
        // is colocated with the proxy. Most embedded relays do exactly that, and
        // connecting to the unspecified address would silently discard every
        // datagram, so substitute the proxy's own address.
        let proxy_address = control.peer_addr()?;
        let relay = if relay.ip().is_unspecified() {
            SocketAddr::new(proxy_address.ip(), relay.port())
        } else {
            relay
        };
        if relay.port() == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SOCKS5 proxy returned an unusable UDP relay",
            ));
        }

        let socket = UdpSocket::bind(unspecified_for(relay))?;
        socket.set_read_timeout(Some(timeout))?;
        socket.set_write_timeout(Some(timeout))?;
        // Deliberately not `connect`ed. A connected UDP socket accepts only
        // datagrams from the exact peer it was connected to and the kernel drops
        // every other one silently - no error reaches the caller. A SOCKS5 relay
        // is free to answer from a port other than the one it advertised, so a
        // connected socket would show the replies in a packet capture and never
        // deliver them, which reads as an ePDG that will not answer.

        Ok(Box::new(Socks5Udp {
            control,
            socket,
            relay,
        }))
    }
}

/// The relay's UDP socket family must match the relay, not the logical IKE
/// endpoint, or connected-mode sends fail with an address-family error.
fn unspecified_for(address: SocketAddr) -> SocketAddr {
    if address.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    }
}

#[derive(Debug)]
struct Socks5Stream {
    inner: TcpStream,
}

impl EgressStream for Socks5Stream {
    fn protocol(&self) -> &'static str {
        "socks5"
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.set_write_timeout(timeout)
    }
}

impl Read for Socks5Stream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buffer)
    }
}

impl Write for Socks5Stream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.inner.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// An open SOCKS5 UDP association.
///
/// `control` is not read from after the handshake, but it must stay alive: a
/// proxy drops the association when the TCP channel closes, and the relay
/// socket would then accept writes and deliver nothing.
#[derive(Debug)]
pub struct Socks5Udp {
    /// Held open, never read. A SOCKS5 relay drops the association when this
    /// channel closes, after which the socket below accepts writes and delivers
    /// nothing - a failure that looks like packet loss rather than a closed
    /// association. Dropping this struct closes both together.
    #[expect(
        dead_code,
        reason = "held open for the association's lifetime; closing it kills the relay"
    )]
    control: TcpStream,
    socket: UdpSocket,
    relay: SocketAddr,
}

impl UdpAssociation for Socks5Udp {
    fn send_to(&self, payload: &[u8], host: &str, port: u16) -> io::Result<usize> {
        let host = validate_target(host, port)?;
        let mut datagram = Vec::with_capacity(7 + host.len() + payload.len());
        datagram.extend_from_slice(&[0, 0, 0]); // RSV, FRAG = 0 (no fragmentation)
        encode_address(host, port, &mut datagram);
        datagram.extend_from_slice(payload);
        self.socket.send_to(&datagram, self.relay)?;
        Ok(payload.len())
    }

    fn recv_from(&mut self, buffer: &mut [u8]) -> io::Result<(usize, UdpSource)> {
        let mut datagram = vec![0_u8; buffer.len() + 262];
        let (received, peer) = self.socket.recv_from(&mut datagram)?;
        // The association only ever talks to the proxy host. A datagram from
        // anywhere else is not this relay's answer and is refused rather than
        // parsed as though it were. The port is not checked: the relay may
        // answer from one it never advertised, which is the reason the socket
        // above is left unconnected.
        if peer.ip() != self.relay.ip() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SOCKS5 datagram arrived from outside the association",
            ));
        }
        let (source, offset) = decode_address(&datagram[..received])?;
        let payload = &datagram[offset..received];
        let length = payload.len().min(buffer.len());
        buffer[..length].copy_from_slice(&payload[..length]);
        Ok((length, source))
    }

    fn max_payload(&self) -> usize {
        // A relay may answer with a domain-form source, which is the longest
        // possible header; sizing against it keeps every datagram intact.
        u16::MAX as usize - (3 + 1 + 255 + 2)
    }

    fn relay(&self) -> SocketAddr {
        self.relay
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.socket.set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.socket.set_write_timeout(timeout)
    }

    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.socket.set_nonblocking(nonblocking)
    }

    fn protocol(&self) -> &'static str {
        "socks5"
    }
}

/// Method negotiation and optional username/password authentication.
fn negotiate(stream: &mut TcpStream, config: &Socks5Config) -> io::Result<()> {
    let wants_auth = !config.username.is_empty() || !config.password.is_empty();
    if wants_auth {
        if config.username.len() > 255 || config.password.len() > 255 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SOCKS5 credentials exceed 255 bytes",
            ));
        }
        stream.write_all(&[5, 2, 0, 2])?;
    } else {
        stream.write_all(&[5, 1, 0])?;
    }

    let mut selected = [0_u8; 2];
    stream.read_exact(&mut selected)?;
    if selected[0] != 5 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SOCKS5 version mismatch",
        ));
    }
    match selected[1] {
        0 => Ok(()),
        2 => {
            let mut auth = Vec::with_capacity(3 + config.username.len() + config.password.len());
            auth.push(1);
            auth.push(u8::try_from(config.username.len()).unwrap_or(u8::MAX));
            auth.extend_from_slice(config.username.as_bytes());
            auth.push(u8::try_from(config.password.len()).unwrap_or(u8::MAX));
            auth.extend_from_slice(config.password.as_bytes());
            stream.write_all(&auth)?;
            let mut result = [0_u8; 2];
            stream.read_exact(&mut result)?;
            if result != [1, 0] {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "SOCKS5 authentication rejected",
                ));
            }
            Ok(())
        }
        _ => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SOCKS5 proxy accepted no offered authentication method",
        )),
    }
}

/// The CONNECT request. The target is sent as a name when it is one.
fn connect_request(host: &str, port: u16) -> Vec<u8> {
    let mut request = Vec::with_capacity(7 + host.len());
    request.extend_from_slice(&[5, 1, 0]); // VER, CMD = CONNECT, RSV
    encode_address(host, port, &mut request);
    request
}

/// Encode ATYP + ADDR + PORT for a name or a literal address.
fn encode_address<'a>(address: impl IntoAddress<'a>, port: u16, output: &mut Vec<u8>) {
    address.encode(port, output);
}

/// Anything a SOCKS5 address field can name.
trait IntoAddress<'a> {
    fn encode(self, port: u16, output: &mut Vec<u8>);
}

impl IntoAddress<'_> for IpAddr {
    fn encode(self, port: u16, output: &mut Vec<u8>) {
        match self {
            IpAddr::V4(address) => {
                output.push(1);
                output.extend_from_slice(&address.octets());
            }
            IpAddr::V6(address) => {
                output.push(4);
                output.extend_from_slice(&address.octets());
            }
        }
        output.extend_from_slice(&port.to_be_bytes());
    }
}

impl<'a> IntoAddress<'a> for &'a str {
    fn encode(self, port: u16, output: &mut Vec<u8>) {
        if let Ok(address) = self.parse::<IpAddr>() {
            address.encode(port, output);
            return;
        }
        output.push(3);
        // validate_target bounds the name to 255, so the cast cannot truncate.
        output.push(u8::try_from(self.len()).unwrap_or(u8::MAX));
        output.extend_from_slice(self.as_bytes());
        output.extend_from_slice(&port.to_be_bytes());
    }
}

/// Read a reply and return the address it carries.
///
/// CONNECT ignores the address, but UDP ASSOCIATE needs it: it is the relay
/// the caller must send to.
fn read_reply(stream: &mut TcpStream) -> io::Result<SocketAddr> {
    let mut header = [0_u8; 4];
    stream.read_exact(&mut header)?;
    if header[0] != 5 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SOCKS5 reply version mismatch",
        ));
    }
    if header[1] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("SOCKS5 proxy refused the request (code {})", header[1]),
        ));
    }
    let mut address = [0_u8; 16];
    let length = match header[3] {
        1 => {
            stream.read_exact(&mut address[..4])?;
            4
        }
        4 => {
            stream.read_exact(&mut address[..16])?;
            16
        }
        3 => {
            let mut size = [0_u8; 1];
            stream.read_exact(&mut size)?;
            // A domain-form reply is not something a relay should send here;
            // consume it so the stream stays aligned, and report it rather than
            // pretending to have an address.
            let mut name = vec![0_u8; usize::from(size[0]) + 2];
            stream.read_exact(&mut name)?;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SOCKS5 reply used a domain-form address",
            ));
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("SOCKS5 reply used address type {other}"),
            ));
        }
    };
    let mut port = [0_u8; 2];
    stream.read_exact(&mut port)?;
    let ip = if length == 4 {
        let mut octets = [0_u8; 4];
        octets.copy_from_slice(&address[..4]);
        IpAddr::V4(Ipv4Addr::from(octets))
    } else {
        IpAddr::V6(Ipv6Addr::from(address))
    };
    Ok(SocketAddr::new(ip, u16::from_be_bytes(port)))
}

/// Decode ATYP + ADDR + PORT, returning the source and where its payload starts.
///
/// A domain-form source keeps its name: the IMS layer pins its peer from the
/// first answer, and a name is not something to pin to. It stays a name here so
/// that decision is made where the context lives, not silently in the decoder.
fn decode_address(datagram: &[u8]) -> io::Result<(UdpSource, usize)> {
    if datagram.len() < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SOCKS5 datagram shorter than its header",
        ));
    }
    if datagram[2] != 0 {
        // Fragmentation is not implemented by any relay Celmux talks to; a
        // fragmented datagram must be reported rather than half-delivered.
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SOCKS5 datagram fragmentation is not supported",
        ));
    }
    let (ip, next) = match datagram[3] {
        1 => {
            if datagram.len() < 10 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated SOCKS5 IPv4 header",
                ));
            }
            let mut octets = [0_u8; 4];
            octets.copy_from_slice(&datagram[4..8]);
            (IpAddr::V4(Ipv4Addr::from(octets)), 8)
        }
        4 => {
            if datagram.len() < 22 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated SOCKS5 IPv6 header",
                ));
            }
            let mut octets = [0_u8; 16];
            octets.copy_from_slice(&datagram[4..20]);
            (IpAddr::V6(Ipv6Addr::from(octets)), 20)
        }
        3 => {
            let length = usize::from(datagram[4]);
            let end = 5 + length;
            if datagram.len() < end + 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated SOCKS5 domain header",
                ));
            }
            let name = std::str::from_utf8(&datagram[5..end]).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "SOCKS5 domain is not UTF-8")
            })?;
            let port = u16::from_be_bytes([datagram[end], datagram[end + 1]]);
            return Ok((
                UdpSource::Domain {
                    host: name.to_owned(),
                    port,
                },
                end + 2,
            ));
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("SOCKS5 datagram used address type {other}"),
            ));
        }
    };
    let port_at = next;
    if datagram.len() < port_at + 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated SOCKS5 port",
        ));
    }
    let port = u16::from_be_bytes([datagram[port_at], datagram[port_at + 1]]);
    Ok((UdpSource::Socket(SocketAddr::new(ip, port)), port_at + 2))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The UDP header is written and read by two separate functions, and a
    /// disagreement between them misroutes datagrams without any visible error.
    /// A round trip is the cheapest way to keep them in step.
    #[test]
    fn udp_frames_round_trip_for_every_address_form() {
        for (host, port) in [
            ("1.2.3.4", 500_u16),
            ("2001:db8::1", 4500),
            ("epdg.epc.mnc001.mcc001.pub.3gppnetwork.org", 5060),
        ] {
            let mut frame = vec![0_u8, 0, 0]; // RSV, FRAG
            encode_address(host, port, &mut frame);
            let mut payload = b"hello".to_vec();
            frame.append(&mut payload);

            let (source, offset) = decode_address(&frame).expect("frame decodes");
            assert_eq!(
                source.port(),
                port,
                "port survives the round trip for {host}"
            );
            assert_eq!(&frame[offset..], b"hello", "payload starts where reported");
        }
    }
}
