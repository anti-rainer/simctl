// Copyright (c) 2026 anti-rainer
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Outbound proxy transports for the roaming prefix exit.
//!
//! A VoWiFi tunnel leaves the device through an operator-chosen exit. Until
//! now that exit could only be a SOCKS5 proxy, and the transport layer knew it
//! by name: its error type carried a `Socks5` variant and the connect path
//! called the SOCKS5 handshake directly. Adding a second protocol that way
//! would mean a branch at every call site and an error variant per protocol.
//!
//! This crate is the seam instead. Each protocol implements [`Transport`],
//! which answers one question: open a byte stream to this host and port through
//! me. Everything above it - the DNS boundary, the VoWiFi transport, the IMS
//! layer - asks that question and never learns which protocol answered.
//!
//! Only outbound is implemented. Celmux is a client; it never accepts a tunnelled
//! connection, so the server halves of these protocols are deliberately absent
//! rather than stubbed.

use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::time::Duration;

pub mod anytls;
pub mod grpc;
pub mod httpupgrade;
pub mod hysteria2;
pub mod reality;
pub mod reality_transport;
pub mod shadowsocks;
pub mod shadowsocks2022;
pub mod socks5;
pub mod tls;
pub mod tls13;
pub mod trojan;
pub mod vision;
pub mod ws;

pub(crate) mod layered;
pub mod vless;
pub mod vmess;

/// A byte stream a proxy transport produced for a target address.
///
/// The concrete type differs per protocol - a SOCKS5 stream is the plain TCP
/// socket, a TLS-carrying protocol wraps it - so callers only ever see this.
pub trait EgressStream: Read + Write + Send {
    /// The negotiated protocol, for logging and error text.
    fn protocol(&self) -> &'static str;

    /// Bound how long a blocking read waits.
    ///
    /// Part of the stream rather than left to each caller: the concrete type is
    /// hidden here, and a caller that cannot set a deadline would either block
    /// forever or have to guess the timeout before dialling.
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;

    /// Bound how long a blocking write waits.
    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
}

/// Where a relayed datagram claims to have come from.
///
/// The two forms are not interchangeable. An IMS session pins itself to the
/// first concrete address the ePDG answers from, so that later ESP packets keep
/// going to the node that actually holds the CHILD SA; a relay that answers with
/// a name has told the caller nothing to pin to. Collapsing both into a
/// `SocketAddr` would silently turn the second case into `0.0.0.0` and lose
/// that distinction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UdpSource {
    /// A concrete address.
    Socket(SocketAddr),
    /// A name the relay resolved itself. `port` is always set; `host` may be a
    /// literal address in string form.
    Domain { host: String, port: u16 },
}

impl UdpSource {
    /// The port, whichever form the source took.
    #[must_use]
    pub fn port(&self) -> u16 {
        match self {
            Self::Socket(address) => address.port(),
            Self::Domain { port, .. } => *port,
        }
    }
}

/// A UDP association a proxy transport opened on the caller's behalf.
///
/// VoWiFi carries IKE and ESP over UDP; an exit that cannot relay datagrams can
/// carry the SIP signalling of a call but never its media. The association owns
/// both halves - the control channel that keeps it alive and the socket the
/// relay traffic arrives on - because a proxy that expires the control channel
/// leaves the socket useless and the two must fail together.
///
/// Addresses are `host:port` pairs rather than `SocketAddr` because the relay
/// may have to resolve the destination itself; resolving locally would leak the
/// target to the device's own resolver.
/// `Sync` because a session's transport lives inside the application state,
/// which is shared across the server's tasks; `Send` because the poll loop moves
/// it to a worker.
pub trait UdpAssociation: Send + Sync {
    /// Send one datagram to `host:port`, returning the payload bytes accepted.
    ///
    /// Takes `&self` because sending must not need exclusive access: the IMS
    /// layer fans keepalives out from a shared reference, and SOCKS5's relay
    /// socket is inherently usable that way. A transport whose channel does need
    /// mutation (a TLS session carrying framed datagrams) supplies its own
    /// interior mutability rather than forcing exclusivity on every caller.
    fn send_to(&self, payload: &[u8], host: &str, port: u16) -> io::Result<usize>;

    /// Receive one datagram, returning its length and the source it claims.
    fn recv_from(&mut self, buffer: &mut [u8]) -> io::Result<(usize, UdpSource)>;

    /// The largest payload that fits in one datagram once protocol framing is
    /// removed.
    ///
    /// IMS sizes its packets against this: offering more than the association
    /// can carry means a datagram silently truncated at the relay.
    fn max_payload(&self) -> usize;

    /// Where the relay lives, for diagnostics. Not a peer address - callers
    /// must not send to it directly.
    fn relay(&self) -> SocketAddr;

    /// The local address datagrams leave from.
    ///
    /// The IMS layer reports this as the outer endpoint and uses it to decide
    /// whether a migrated address actually changed, so an association that
    /// cannot answer it would break NAT traversal rather than just logging.
    fn local_addr(&self) -> io::Result<SocketAddr>;

    /// Bound how long a blocking receive waits.
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;

    /// Bound how long a blocking send waits.
    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;

    /// Switch between blocking and non-blocking, which the IMS poll loop does
    /// per session.
    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()>;

    /// Protocol name, matching the transport that opened this association.
    fn protocol(&self) -> &'static str;
}

/// An outbound proxy protocol.
///
/// Implementations are cheap to clone behind an `Arc` and hold no per-dial
/// state: a dial either produces a stream or an error, and nothing is cached
/// between them. A protocol that needs a session (multiplexing, UDP relay) has
/// to say so explicitly rather than smuggling it through here.
pub trait Transport: Send + Sync + std::fmt::Debug {
    /// Protocol name as the operator sees it in configuration and logs.
    fn protocol(&self) -> &'static str;

    /// Whether this transport can carry UDP datagrams, not just TCP.
    ///
    /// The VoWiFi path needs UDP for IMS media; a transport that cannot carry
    /// it must be reported as such up front instead of failing at media setup.
    fn supports_udp(&self) -> bool;

    /// Open a TCP stream to `host:port` through this proxy.
    ///
    /// `host` may be a name or a literal address. Name resolution, when the
    /// protocol supports it, happens at the proxy so the device does not leak
    /// the target through its own resolver.
    fn connect_tcp(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> io::Result<Box<dyn EgressStream>>;

    /// Open a UDP association through this proxy.
    ///
    /// Defaults to refusing, so a transport that has no UDP support cannot
    /// appear to have it: every caller above checks [`Self::supports_udp`]
    /// first, and this error is the backstop if one forgets.
    fn associate_udp(&self, timeout: Duration) -> io::Result<Box<dyn UdpAssociation>> {
        let _ = timeout;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("{} cannot relay UDP", self.protocol()),
        ))
    }
}

/// Reject a target the protocol cannot encode before any bytes are sent.
///
/// Kept in one place so every transport rejects the same inputs the same way;
/// a per-protocol copy would eventually disagree about what an empty host is.
pub(crate) fn validate_target(host: &str, port: u16) -> io::Result<&str> {
    if port == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TCP port must be non-zero",
        ));
    }
    let host = host.trim().trim_end_matches('.');
    if host.is_empty() || host.len() > 255 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid target host",
        ));
    }
    Ok(host)
}
