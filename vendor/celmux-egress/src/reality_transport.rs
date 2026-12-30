//! The REALITY transport: a ClientHello carrying the REALITY seal, driven by the
//! TLS 1.3 client in `tls13`.
//!
//! The hello is built here rather than by rustls because REALITY needs two things
//! no general-purpose client offers: a `session_id` we fill ourselves, and control
//! over which extensions appear. A REALITY server reads the seal out of that field;
//! everything else about the hello only has to be a well-formed ClientHello that a
//! middlebox would accept, since the server does not grade the fingerprint - it
//! either opens the seal or forwards the connection to the decoy site.
//!
//! That forwarding is why the seal is built against the **zeroed** hello: the
//! additional data is the ClientHello with `session_id` blank, so the seal has to be
//! computed before the field is filled in.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::reality::RealityKey;
use crate::tls13::{HelloRebuilder, KeyShares, Tls13, handshake_message, handshake_record};
use crate::vision::Vision;
use crate::{EgressStream, Transport, UdpAssociation, UdpSource, validate_target};

/// REALITY occupies the whole 32-byte session id field.
const SESSION_ID_LEN: usize = 32;

#[allow(dead_code)] // 记录类型，由 tls13 处理
const TLS_HANDSHAKE: u8 = 0x16;
const TLS_VERSION_12: u16 = 0x0303;
#[allow(dead_code)] // 由 supported_versions 扩展承载
const TLS_VERSION_13: u16 = 0x0304;

const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_SUPPORTED_GROUPS: u16 = 0x000A;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000D;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002B;
const EXT_KEY_SHARE: u16 = 0x0033;
const EXT_COOKIE: u16 = 0x002C;
const EXT_PSK_KEY_EXCHANGE_MODES: u16 = 0x002D;
const EXT_ALPN: u16 = 0x0010;
const EXT_ECLIPSE_PADDING: u16 = 0x0015;

const GROUP_SECP256R1: u16 = 0x0017;
const GROUP_X25519: u16 = 0x001D;
const CIPHER_TLS_AES_128_GCM_SHA256: u16 = 0x1301;
const CIPHER_TLS_AES_256_GCM_SHA384: u16 = 0x1302;
const CIPHER_TLS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;

/// The groups `supported_groups` lists, in Chrome's order.
///
/// The list is the preference order and says nothing about what the hello shares: a
/// server reads it to decide whether it may ask for another group in a
/// HelloRetryRequest, so it has to name every group this client can actually do - naming
/// one it cannot is how a server ends up asking for a group that cannot be answered.
const SUPPORTED_GROUPS: [u16; 2] = [GROUP_X25519, GROUP_SECP256R1];

/// VLESS inside the REALITY tunnel.
///
/// REALITY exit as the operator configured it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RealityConfig {
    pub host: String,
    pub port: u16,
    /// The 16-byte VLESS user id, sent inside the tunnel.
    pub uuid: [u8; 16],
    /// The server's REALITY public key, the share link's `pbk`.
    pub public_key: [u8; 32],
    /// The share link's `sid`, up to 8 bytes.
    pub short_id: Vec<u8>,
    /// The name presented in SNI and the one the decoy site owns.
    pub sni: String,
    /// VLESS flow. The share link's `flow`; `xtls-rprx-vision` is the common one
    /// and a server configured for it rejects a client that sends none.
    pub flow: String,
}

impl RealityConfig {
    #[must_use]
    pub fn server_name(&self) -> &str {
        if self.sni.trim().is_empty() {
            &self.host
        } else {
            &self.sni
        }
    }
}

/// A REALITY exit.
#[derive(Debug)]
pub struct Reality {
    config: RealityConfig,
}

impl Reality {
    #[must_use]
    pub fn new(config: RealityConfig) -> Self {
        Self { config }
    }

    #[must_use]
    pub fn config(&self) -> &RealityConfig {
        &self.config
    }

    /// Complete a REALITY handshake and confirm the server is really ours.
    ///
    /// The check is not a certificate chain: a REALITY server presents the decoy
    /// site's real certificate, and proves itself by signing the ECDH-derived auth
    /// key over the certificate's own key. Without this check a client that failed
    /// to open the seal would happily talk TLS to the decoy site.
    pub fn probe(&self, timeout: Duration) -> Result<(), ProbeFailure> {
        // `connect` now authenticates the peer's certificate against the handshake's
        // auth key, so a decoy site or a wrong public key fails here as a handshake
        // error that names the reason.
        let session = self.connect(timeout).map_err(ProbeFailure::Handshake)?;
        drop(session);

        // Then carry a datagram. A handshake alone says nothing about whether the exit
        // relays UDP, and UDP is the only traffic VoWiFi needs.
        let mut association = self.associate_udp(timeout).map_err(ProbeFailure::Udp)?;
        // A minimal A query for example.com.
        const QUERY: [u8; 29] = [
            0xab, 0xcd, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e',
            b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00,
            0x01,
        ];
        association
            .send_to(&QUERY, "1.1.1.1", 53)
            .map_err(ProbeFailure::Udp)?;
        let mut reply = [0_u8; 1500];
        let (read, _source) = association
            .recv_from(&mut reply)
            .map_err(ProbeFailure::Udp)?;
        // A DNS answer carries the same id and at least one record; anything else means
        // the tunnel is relaying something other than what was sent.
        let answered =
            read >= 12 && reply[..2] == QUERY[..2] && u16::from_be_bytes([reply[6], reply[7]]) > 0;
        if !answered {
            return Err(ProbeFailure::Udp(io::Error::new(
                io::ErrorKind::InvalidData,
                "the reply was not an answer to the query sent",
            )));
        }
        Ok(())
    }

    /// Dial, build the sealed hello, run the handshake, and add Vision framing when
    /// a flow asks for it.
    fn connect(&self, timeout: Duration) -> io::Result<RealityStream> {
        let mut tcp = dial(&self.config, timeout)?;
        tcp.set_read_timeout(Some(timeout))?;
        tcp.set_write_timeout(Some(timeout))?;

        let key = RealityKey::new(self.config.public_key);
        // X25519 first and P-256 behind it, so a server that would rather use P-256 has
        // a share to take instead of asking for one.
        let shares = KeyShares::new(key.secret_bytes())?;

        // Two passes: the first builds the hello with a zeroed session id, because
        // that is the additional data the seal covers; the second is identical but
        // with the field filled. Both must agree byte for byte outside those 32
        // bytes, so the second pass rebuilds rather than patching in place - a
        // length change anywhere else would silently break the seal.
        let hello_random = random32()?;
        let blank = build_client_hello(
            self.config.server_name(),
            &hello_random,
            &shares,
            &[0_u8; SESSION_ID_LEN],
            None,
        )?;

        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| io::Error::other("system clock is before the Unix epoch"))?
            .as_secs();
        let sealed = key.seal(&hello_random, &self.config.short_id, timestamp, &blank)?;
        let hello = build_client_hello(
            self.config.server_name(),
            &hello_random,
            &shares,
            &sealed,
            None,
        )?;

        tcp.write_all(&handshake_record(&hello))?;
        tcp.flush()?;

        // A HelloRetryRequest is answered with the same hello rebuilt around the share it
        // asked for. Everything the seal depends on - the random, the session id - comes
        // from the closure's captures and never moves, which is what lets a REALITY
        // server that did open the seal see a continuation rather than a second client.
        let server_name = self.config.server_name().to_owned();
        let rebuild: HelloRebuilder = Box::new(move |shares, cookie| {
            build_client_hello(&server_name, &hello_random, shares, &sealed, cookie)
        });

        let mut tls = Tls13::new(&hello, shares, rebuild);
        tls.handshake(&mut tcp)?;
        // The handshake alone proves nothing: a server that never opened the seal
        // forwards us to the decoy site, whose certificate verifies perfectly. The exit
        // proves itself by signing a certificate key with the auth key both sides
        // derived. Every connection is checked, not just a probe - an exit that cannot
        // prove itself must not carry a SIM's credentials.
        let certificate = tls.certificate().to_vec();
        crate::reality::verify_certificate(&certificate, &key.auth_key_for(&hello_random))
            .map_err(|reason| io::Error::new(io::ErrorKind::PermissionDenied, reason))?;
        Ok(RealityStream { tls, tcp })
    }
}

fn random32() -> io::Result<[u8; 32]> {
    let mut out = [0_u8; 32];
    getrandom::getrandom(&mut out)
        .map_err(|error| io::Error::other(format!("no randomness: {error}")))?;
    Ok(out)
}

/// Build a ClientHello.
///
/// `session_id` is written verbatim; passing zeros produces the form the REALITY
/// seal covers. `shares` decides what the `key_share` extension offers, and `cookie` is
/// echoed back when a HelloRetryRequest carried one; both are what the retry re-runs this
/// function with, which is why the rest of the hello has to be a pure function of the
/// other arguments - anything else that moved would make the second hello a different
/// one, which RFC 8446 and a REALITY seal both refuse.
pub fn build_client_hello(
    server_name: &str,
    hello_random: &[u8; 32],
    shares: &KeyShares,
    session_id: &[u8],
    cookie: Option<&[u8]>,
) -> io::Result<Vec<u8>> {
    let mut extensions = Vec::new();

    // server_name
    let name = server_name.trim().trim_end_matches('.').as_bytes();
    if name.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty server name",
        ));
    }
    let mut sni = Vec::new();
    sni.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
    sni.push(0x00); // host_name
    sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
    sni.extend_from_slice(name);
    push_extension(&mut extensions, EXT_SERVER_NAME, &sni);

    // supported_versions: TLS 1.3 only
    push_extension(&mut extensions, EXT_SUPPORTED_VERSIONS, &[0x02, 0x03, 0x04]);

    // psk_key_exchange_modes: RFC 8446 says it may be omitted when no PSK is
    // offered, but Go's crypto/tls - which the server's TLS stack derives from -
    // rejects a TLS 1.3 ClientHello without it. The single mode is psk_dhe_ke.
    push_extension(&mut extensions, EXT_PSK_KEY_EXCHANGE_MODES, &[0x01, 0x01]);

    // ALPN. Not needed by REALITY itself, but the decoy site is a real web server
    // and some CDNs drop a hello that offers no protocol they speak.
    push_extension(
        &mut extensions,
        EXT_ALPN,
        &[
            0x00, 0x0c, 0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1',
        ],
    );

    // supported_groups: the order this client would like them in, which is Chrome's.
    let mut groups = Vec::with_capacity(2 + SUPPORTED_GROUPS.len() * 2);
    groups.extend_from_slice(&((SUPPORTED_GROUPS.len() * 2) as u16).to_be_bytes());
    for group in SUPPORTED_GROUPS {
        groups.extend_from_slice(&group.to_be_bytes());
    }
    push_extension(&mut extensions, EXT_SUPPORTED_GROUPS, &groups);

    // signature_algorithms: the schemes a TLS 1.3 server may use
    let schemes: [u16; 8] = [
        0x0403, // ecdsa_secp256r1_sha256
        0x0503, // ecdsa_secp384r1_sha384
        0x0603, // ecdsa_secp521r1_sha512
        0x0804, // rsa_pss_rsae_sha256
        0x0805, // rsa_pss_rsae_sha384
        0x0806, // rsa_pss_rsae_sha512
        0x0401, // rsa_pkcs1_sha256
        0x0501, // rsa_pkcs1_sha384
    ];
    let mut signatures = Vec::new();
    signatures.extend_from_slice(&((schemes.len() * 2) as u16).to_be_bytes());
    for scheme in schemes {
        signatures.extend_from_slice(&scheme.to_be_bytes());
    }
    push_extension(&mut extensions, EXT_SIGNATURE_ALGORITHMS, &signatures);

    // key_share: one entry per share, in the order the shares were made.
    //
    // The leading length counts the client_shares entries only - group(2) + key
    // length(2) + key - and does not include itself. Writing the total here reads as
    // bytes of entries that do not exist, and the server answers `decode_error` before
    // any REALITY logic runs.
    //
    // Two entries, not one, because the server picks: a server that prefers P-256 would
    // otherwise have to spend a HelloRetryRequest asking for a share it could have had,
    // and the retry is a whole extra round trip on the one handshake this tunnel cannot
    // afford to make longer. X25519 comes first - a server that has no preference reads
    // the first share it can use.
    let mut entries = Vec::new();
    for (group, public) in shares.offers() {
        entries.extend_from_slice(&group.to_be_bytes());
        entries.extend_from_slice(&(public.len() as u16).to_be_bytes());
        entries.extend_from_slice(public);
    }
    let mut share = Vec::with_capacity(2 + entries.len());
    share.extend_from_slice(&(entries.len() as u16).to_be_bytes());
    share.extend_from_slice(&entries);
    push_extension(&mut extensions, EXT_KEY_SHARE, &share);

    // cookie: only in the hello that answers a HelloRetryRequest, and only when the
    // server sent one. RFC 8446 has it echoed byte for byte - it is how a stateless
    // server recognises the second hello as a continuation of the first.
    if let Some(cookie) = cookie {
        push_extension(&mut extensions, EXT_COOKIE, cookie);
    }

    // padding, to keep short hellos from looking distinguishable by size
    push_extension(&mut extensions, EXT_ECLIPSE_PADDING, &[0_u8; 32]);

    let mut body = Vec::new();
    body.extend_from_slice(&TLS_VERSION_12.to_be_bytes());
    body.extend_from_slice(hello_random);
    body.push(session_id.len() as u8);
    body.extend_from_slice(session_id);
    // All three suites a TLS 1.3 server may pick, in Chrome's order. Offering a suite we
    // cannot complete is worse than not offering it - the server picks what it likes, and a
    // pick we cannot honour leaves the connection dead with no way to negotiate down.
    body.extend_from_slice(&6_u16.to_be_bytes());
    body.extend_from_slice(&CIPHER_TLS_AES_128_GCM_SHA256.to_be_bytes());
    body.extend_from_slice(&CIPHER_TLS_AES_256_GCM_SHA384.to_be_bytes());
    body.extend_from_slice(&CIPHER_TLS_CHACHA20_POLY1305_SHA256.to_be_bytes());
    body.extend_from_slice(&[0x01, 0x00]); // one compression method: null
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    Ok(handshake_message(0x01, &body))
}

fn push_extension(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

/// Which stage failed.
#[derive(Debug)]
pub enum ProbeFailure {
    Connect(io::Error),
    Handshake(io::Error),
    /// The tunnel is up but did not carry a datagram.
    ///
    /// Checked because an exit that cannot relay UDP cannot carry VoWiFi: IKE and ESP
    /// are the only traffic that matters here, and an exit that answers TCP perfectly
    /// while dropping datagrams looks healthy right up to the first registration.
    Udp(io::Error),
    /// The handshake completed, but against the decoy site rather than the REALITY
    /// server.
    ///
    /// REALITY answers with a certificate it forged: an Ed25519 key whose signature is
    /// an HMAC of that key under the shared secret. A forwarded connection carries the
    /// decoy's real certificate, which is RSA or ECDSA because it belongs to a real
    /// public site. So the key type alone says which one we reached - and without this
    /// check a wrong public key looks exactly like a working exit.
    Decoy,
}

impl std::fmt::Display for ProbeFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connect(error) => write!(formatter, "TCP connect failed: {error}"),
            Self::Handshake(error) => write!(formatter, "REALITY handshake failed: {error}"),
            Self::Udp(error) => write!(formatter, "the tunnel carried no datagram: {error}"),
            Self::Decoy => write!(
                formatter,
                "the exit forwarded the connection to its decoy site: the certificate is \
                 not REALITY's, so the public key or short id does not match"
            ),
        }
    }
}

impl Transport for Reality {
    fn protocol(&self) -> &'static str {
        "reality"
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
        let host = validate_target(host, port)?;
        let session = self.connect(timeout)?;
        let header = crate::vless::request_header(
            &self.config.uuid,
            crate::vless::COMMAND_TCP,
            host,
            port,
            &self.config.flow,
        )?;
        let framed = if self.config.flow.is_empty() {
            Vision::passthrough(session)
        } else {
            Vision::new(session, self.config.uuid)
        };
        Ok(Box::new(VlessTcp::new(framed, header)))
    }

    fn associate_udp(&self, timeout: Duration) -> io::Result<Box<dyn UdpAssociation>> {
        let stream = self.connect(timeout)?;
        let framed = if self.config.flow.is_empty() {
            Vision::passthrough(stream)
        } else {
            Vision::new(stream, self.config.uuid)
        };
        framed.set_write_timeout(Some(timeout))?;
        framed.set_read_timeout(Some(timeout))?;
        let relay = framed
            .inner()
            .tcp
            .peer_addr()
            .unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
        Ok(Box::new(RealityUdp {
            config: self.config.clone(),
            session: std::sync::Mutex::new(Some(XudpSession {
                framed,
                request_sent: false,
                response_read: false,
                frames_written: 0,
            })),
            target: std::sync::Mutex::new(None),
            relay: std::sync::Mutex::new(relay),
            nonblocking: std::sync::atomic::AtomicBool::new(false),
            deadline: std::sync::Mutex::new(Some(timeout)),
            write_deadline: std::sync::Mutex::new(Some(timeout)),
            connect_timeout: timeout,
        }))
    }
}

/// A stream through a REALITY tunnel.
#[derive(Debug)]
pub struct RealityStream {
    tls: Tls13,
    tcp: TcpStream,
}

impl RealityStream {
    fn write(&mut self, payload: &[u8]) -> io::Result<()> {
        self.tls.write(&mut self.tcp, payload)
    }

    fn read_into(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.tls.read(&mut self.tcp, buffer)
    }

    /// The exit's leaf certificate, for telling REALITY from its decoy site.
    #[must_use]
    pub fn certificate(&self) -> &[u8] {
        self.tls.certificate()
    }
}

impl EgressStream for RealityStream {
    fn protocol(&self) -> &'static str {
        "reality"
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.tcp.set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.tcp.set_write_timeout(timeout)
    }
}

impl Read for RealityStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.read_into(buffer)
    }
}

impl Write for RealityStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.write(buffer)?;
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A TCP stream through a REALITY exit.
///
/// The first write carries the VLESS request header **and** the caller's payload in one
/// unframed write, and the first read consumes the exit's response header, also
/// unframed. Only what follows goes through Vision. This is what a working client does
/// (`Conn.Write` hands `header + payload` to the raw connection), and getting it wrong
/// is invisible: a header on its own makes the exit wait for data that never joins it.
#[derive(Debug)]
pub struct VlessTcp {
    inner: Vision<RealityStream>,
    header: Vec<u8>,
    request_sent: bool,
    response_read: bool,
}

impl VlessTcp {
    fn new(inner: Vision<RealityStream>, header: Vec<u8>) -> Self {
        Self {
            inner,
            header,
            request_sent: false,
            response_read: false,
        }
    }
}

impl Read for VlessTcp {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if !self.response_read {
            crate::vless::read_response_header(self.inner.inner_mut())?;
            self.response_read = true;
        }
        self.inner.read(out)
    }
}

impl Write for VlessTcp {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !self.request_sent {
            let inner = self.inner.inner_mut();
            inner.write_all(&self.header)?;
            inner.write_all(buf)?;
            self.request_sent = true;
            return Ok(buf.len());
        }
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl EgressStream for VlessTcp {
    fn protocol(&self) -> &'static str {
        self.inner.protocol()
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.set_write_timeout(timeout)
    }
}

/// UDP over TCP, as Xray's `xudp` and sing-box's `XUDPConn` define it.
///
/// A plain VLESS UDP request (`command = 0x02`) is refused by a server whose user has
/// `xtls-rprx-vision` configured; that combination requires this instead. The
/// connection is a VLESS **TCP** stream to the destination with Vision on top, and each
/// datagram is a frame inside it:
///
/// ```text
/// length(2 BE) = 5 + address length
/// 0x00 0x00            reserved
/// status(1)            1 new, 2 keep
/// option(1)            1 = carries data
/// network(1)           1 = UDP
/// address              atyp(1) then address then port(2)
/// data_len(2 BE)
/// data
/// ```
///
/// The `length` field counts the status, option and everything after them - that is,
/// five plus the address, not the whole frame. Only the destination's own frames use
/// status 1; every later datagram repeats the address under status 2.
#[derive(Debug)]
pub struct RealityUdp {
    config: RealityConfig,
    /// Built on the first datagram, because the VLESS request names its destination.
    session: std::sync::Mutex<Option<XudpSession>>,
    target: std::sync::Mutex<Option<(String, u16)>>,
    relay: std::sync::Mutex<SocketAddr>,
    nonblocking: std::sync::atomic::AtomicBool,
    deadline: std::sync::Mutex<Option<Duration>>,
    write_deadline: std::sync::Mutex<Option<Duration>>,
    /// Kept for the eager connect at association time; the session's own deadlines
    /// govern reads and writes afterwards.
    #[allow(dead_code)]
    connect_timeout: Duration,
}

#[derive(Debug)]
struct XudpSession {
    framed: Vision<RealityStream>,
    /// The VLESS request header names the first destination, so it cannot go out until
    /// the first datagram does. The transport itself is connected from the start: the
    /// VoWiFi runtime asks for the local address before it sends anything, and an
    /// association that only exists after the first write cannot answer that.
    request_sent: bool,
    /// The exit's answer header arrives before any frame and is not framed.
    response_read: bool,
    frames_written: usize,
}

/// How long an idle poll waits for the first byte of a frame.
///
/// The VoWiFi runtime switches the association to non-blocking and expects an empty
/// poll to return promptly; the rest of the frame then gets the caller's deadline. A
/// frame is never abandoned half-read, because the XUDP stream is not
/// self-synchronising: losing the boundary once desynchronises every datagram after it.
const POLL_SLICE: Duration = Duration::from_millis(10);

const XUDP_STATUS_NEW: u8 = 0x01;
const XUDP_STATUS_KEEP: u8 = 0x02;
const XUDP_OPTION_DATA: u8 = 0x01;
/// The datagram network byte a reference client writes. Not `1`: their network
/// enumeration puts TCP first, so UDP is `2`.
const XUDP_NETWORK_UDP: u8 = 0x02;

/// A `Socksaddr` in its own encoding: type, address, port.
fn xudp_address(host: &str, port: u16) -> io::Result<Vec<u8>> {
    let host = host.trim().trim_end_matches('.');
    if host.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty target"));
    }
    // Port first, then the address type, then the address: this frame does not use the
    // SOCKS order (type first, port last) that the stream targets use. Writing it the
    // SOCKS way shifts every field by two bytes and the exit closes the stream without
    // a word about framing.
    let mut out = Vec::with_capacity(2 + 1 + 16);
    out.extend_from_slice(&port.to_be_bytes());
    if let Ok(address) = host.parse::<IpAddr>() {
        match address {
            IpAddr::V4(address) => {
                out.push(0x01);
                out.extend_from_slice(&address.octets());
            }
            IpAddr::V6(address) => {
                out.push(0x04);
                out.extend_from_slice(&address.octets());
            }
        }
    } else {
        let name = host.as_bytes();
        if name.len() > u8::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "host name is too long for a one-byte length prefix",
            ));
        }
        out.push(0x03);
        out.push(name.len() as u8);
        out.extend_from_slice(name);
    }
    Ok(out)
}

fn xudp_frame(status: u8, address: &[u8], payload: &[u8]) -> Vec<u8> {
    let length = 5 + address.len();
    let mut frame = Vec::with_capacity(7 + address.len() + 2 + payload.len());
    frame.extend_from_slice(&(length as u16).to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x00, status, XUDP_OPTION_DATA, XUDP_NETWORK_UDP]);
    frame.extend_from_slice(address);
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

impl XudpSession {
    /// True once, immediately after the request went out, so the first frame is the
    /// one that opens the XUDP stream.
    fn sent_frames_first_unset(&mut self) -> bool {
        if self.frames_written == 0 {
            self.frames_written = 1;
            true
        } else {
            false
        }
    }

    fn ensure_response(&mut self) -> io::Result<()> {
        if !self.response_read {
            crate::vless::read_response_header(self.framed.inner_mut())?;
            self.response_read = true;
        }
        Ok(())
    }

    fn read_exact(&mut self, out: &mut [u8]) -> io::Result<()> {
        self.framed.read_exact(out)
    }
}

impl UdpAssociation for RealityUdp {
    fn send_to(&self, payload: &[u8], host: &str, port: u16) -> io::Result<usize> {
        let host = validate_target(host, port)?;
        if payload.len() > usize::from(u16::MAX) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "datagram is too large for an XUDP frame",
            ));
        }
        // Every frame carries its own destination, so a stream does not bind one. IKE
        // needs exactly this: the exchange opens on one port and moves to another as
        // soon as NAT is detected, and refusing the second target ends a session that
        // was seconds away from authenticating. The last target sent is remembered only
        // as the fallback source for a reply frame that repeats no address.
        let mut target = self
            .target
            .lock()
            .map_err(|_| io::Error::other("REALITY target lock was poisoned"))?;
        *target = Some((host.to_owned(), port));
        drop(target);

        let mut guard = self
            .session
            .lock()
            .map_err(|_| io::Error::other("REALITY session lock was poisoned"))?;
        let session = guard
            .as_mut()
            .ok_or_else(|| io::Error::other("XUDP session disappeared"))?;
        // The request is a TCP one - XUDP carries the datagram destination in each
        // frame - and it goes out with the first datagram, which is the first moment a
        // destination exists.
        if !session.request_sent {
            // `Mux` with no destination: the request header for a datagram carrier
            // names none, and each datagram carries its own address in the frame that
            // follows. Using `TCP` here makes the exit dial a TCP connection to the
            // destination instead of relaying datagrams, which works for a destination
            // that happens to answer over TCP and closes for one that does not.
            // `Mux` and nothing else: it is the only command whose request carries no
            // destination, because every datagram names its own. `TCP` here makes the
            // exit dial a TCP stream to the destination instead of relaying datagrams,
            // and `UDP` is refused outright by the exit this was verified against.
            let header = crate::vless::mux_request_header(&self.config.uuid, &self.config.flow);
            session.framed.inner_mut().write_all(&header)?;
            session.request_sent = true;
        }
        // The exit's answer header is not awaited here: a reference client sends its
        // first frame before reading anything, and waiting first leaves the exchange
        // half-open.
        // Resolve here rather than putting a name in the frame. The caller hands over
        // the ePDG's hostname on purpose, and a frame that carries a name is the one
        // shape this exit does not relay reliably - the reference encoder interleaves
        // the name with the payload it was prepended to. An address in the frame is
        // byte-for-byte understood, so resolve first and fall back to the name only if
        // resolution fails.
        let resolved;
        let host = match resolve_datagram_host(host, port) {
            Some(address) => {
                resolved = address.to_string();
                resolved.as_str()
            }
            None => host,
        };
        let address = xudp_address(host, port)?;
        let status = if session.sent_frames_first_unset() {
            XUDP_STATUS_NEW
        } else {
            XUDP_STATUS_KEEP
        };
        session
            .framed
            .write_all(&xudp_frame(status, &address, payload))?;
        Ok(payload.len())
    }

    fn recv_from(&mut self, buffer: &mut [u8]) -> io::Result<(usize, UdpSource)> {
        let deadline = *self
            .deadline
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let mut guard = self
            .session
            .lock()
            .map_err(|_| io::Error::other("REALITY session lock was poisoned"))?;
        let session = guard.as_mut().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotConnected,
                "no datagram has been sent, so there is no association to read from",
            )
        })?;
        session.ensure_response()?;

        // One frame per call, but a frame that carries no payload (a keepalive) is
        // skipped rather than reported as an error: the association is still healthy.
        let (payload_len, status, meta) = loop {
            // The first byte is the poll: an idle association returns here immediately
            // instead of holding the IMS loop for the whole deadline.
            let first_slice = if self.nonblocking.load(std::sync::atomic::Ordering::Relaxed) {
                Some(POLL_SLICE)
            } else {
                deadline
            };
            session.framed.set_read_timeout(first_slice)?;
            let mut first = [0_u8; 1];
            session.read_exact(&mut first)?;
            // The frame has started, so finish it under the caller's own deadline.
            session.framed.set_read_timeout(deadline)?;

            let mut rest = [0_u8; 5];
            session.read_exact(&mut rest)?;
            let length = usize::from(u16::from_be_bytes([first[0], rest[0]]));
            // `len(2) | 00 | 00 | status | option`. Indexing the reserved pair as
            // status and the real status as option makes every reply look like a
            // payload-free keepalive: the loop skips it and the association times out
            // with the stream perfectly healthy, which is a hard shape to read.
            let status = rest[3];
            let option = rest[4];
            // The bytes the length counts after the first four: network byte, address.
            let mut meta = vec![0_u8; length.saturating_sub(4)];
            session.read_exact(&mut meta)?;
            if option & XUDP_OPTION_DATA == 0 {
                continue;
            }
            let mut payload_len = [0_u8; 2];
            session.read_exact(&mut payload_len)?;
            break (usize::from(u16::from_be_bytes(payload_len)), status, meta);
        };

        if payload_len > buffer.len() {
            let mut sink = vec![0_u8; payload_len];
            session.read_exact(&mut sink)?;
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "datagram is larger than the caller's buffer",
            ));
        }
        session.read_exact(&mut buffer[..payload_len])?;

        // A `keep` frame repeats the destination after the network byte; a short one
        // relies on the bound target.
        let source = if status == XUDP_STATUS_KEEP && meta.len() > 1 {
            match parse_socksaddr(&meta[1..]) {
                Some((host, port)) => match host.parse::<IpAddr>() {
                    Ok(address) => UdpSource::Socket(SocketAddr::new(address, port)),
                    Err(_) => UdpSource::Domain { host, port },
                },
                None => UdpSource::Socket(*self.relay.lock().unwrap_or_else(|e| e.into_inner())),
            }
        } else {
            match self
                .target
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
            {
                Some((host, port)) => match host.parse::<IpAddr>() {
                    Ok(address) => UdpSource::Socket(SocketAddr::new(address, port)),
                    Err(_) => UdpSource::Domain { host, port },
                },
                None => UdpSource::Socket(*self.relay.lock().unwrap_or_else(|e| e.into_inner())),
            }
        };
        Ok((payload_len, source))
    }

    fn max_payload(&self) -> usize {
        usize::from(u16::MAX) - 7 - 19
    }

    fn relay(&self) -> SocketAddr {
        *self.relay.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        let guard = self
            .session
            .lock()
            .map_err(|_| io::Error::other("REALITY session lock was poisoned"))?;
        match guard.as_ref() {
            Some(session) => session.framed.inner().tcp.local_addr(),
            None => Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "the association was never established",
            )),
        }
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        if let Ok(mut deadline) = self.deadline.lock() {
            *deadline = timeout;
        }
        Ok(())
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        if let Ok(mut slot) = self.write_deadline.lock() {
            *slot = timeout;
        }
        if let Ok(guard) = self.session.lock()
            && let Some(session) = guard.as_ref()
        {
            session.framed.set_write_timeout(timeout)?;
        }
        Ok(())
    }

    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.nonblocking
            .store(nonblocking, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    fn protocol(&self) -> &'static str {
        "reality"
    }
}

/// Read a `Socksaddr`: type, address, port.
/// Public resolvers used when a datagram destination arrives as a name.
///
/// Cloudflare, not the Google pair: these deployments sit on mainland-China networks,
/// where the Google resolvers are the ones that get interfered with. A deployment whose
/// policy differs sets it here rather than in every call site. The system resolver is
/// still the last fallback, so a network that blocks both of these keeps working.
const DATAGRAM_RESOLVERS: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)),
];

/// Resolve a datagram destination to an IPv4 address.
///
/// An address is understood by the exit exactly; a name is not, and the exits in use for
/// VoWiFi are IPv4-only, so IPv6 answers are ignored rather than preferred.
fn resolve_datagram_host(host: &str, port: u16) -> Option<IpAddr> {
    let host = host.trim().trim_end_matches('.');
    if host.is_empty() || port == 0 {
        return None;
    }
    if let Ok(address) = host.parse::<IpAddr>() {
        return Some(address);
    }
    for server in DATAGRAM_RESOLVERS {
        let server = SocketAddr::new(server, 53);
        if let Ok(address) = query_a_record(host, server, Duration::from_millis(1500)) {
            return Some(IpAddr::V4(address));
        }
    }
    (host, port)
        .to_socket_addrs()
        .ok()
        .and_then(|mut addresses| addresses.find(|address| address.is_ipv4()).map(|a| a.ip()))
}

/// Ask one resolver for the first A record of `host`.
///
/// The `celmux-dns` crate owns the full resolver, but it depends on this one, so a
/// two-function query lives here instead of a cycle.
fn query_a_record(host: &str, server: SocketAddr, timeout: Duration) -> io::Result<Ipv4Addr> {
    let mut id = [0_u8; 2];
    getrandom::getrandom(&mut id).map_err(io::Error::other)?;
    let mut query = Vec::with_capacity(32 + host.len());
    query.extend_from_slice(&id);
    query.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad host name"));
        }
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);

    let socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
    socket.set_read_timeout(Some(timeout))?;
    socket.set_write_timeout(Some(timeout))?;
    socket.send_to(&query, server)?;
    let mut buffer = [0_u8; 1200];
    let (read, _) = socket.recv_from(&mut buffer)?;
    let message = &buffer[..read];
    if message.len() < 12 || message[..2] != id {
        return Err(io::Error::other("short or mismatched DNS reply"));
    }
    let answers = usize::from(u16::from_be_bytes([message[6], message[7]]));
    let mut at = 12;
    // Skip the question section, then walk the answers for the first A record.
    for _ in 0..usize::from(u16::from_be_bytes([message[4], message[5]])) {
        at = skip_dns_name(message, at)?;
        at += 4;
    }
    for _ in 0..answers {
        at = skip_dns_name(message, at)?;
        if at + 10 > message.len() {
            break;
        }
        let kind = u16::from_be_bytes([message[at], message[at + 1]]);
        let length = usize::from(u16::from_be_bytes([message[at + 8], message[at + 9]]));
        at += 10;
        if at + length > message.len() {
            break;
        }
        if kind == 1 && length == 4 {
            return Ok(Ipv4Addr::new(
                message[at],
                message[at + 1],
                message[at + 2],
                message[at + 3],
            ));
        }
        at += length;
    }
    Err(io::Error::other("no A record in the DNS reply"))
}

/// Step over a possibly compressed name.
fn skip_dns_name(message: &[u8], mut at: usize) -> io::Result<usize> {
    loop {
        let length = *message
            .get(at)
            .ok_or_else(|| io::Error::other("truncated DNS name"))?;
        match length {
            0x00 => return Ok(at + 1),
            0xC0 => return Ok(at + 2),
            _ => at += 1 + usize::from(length),
        }
        if at > message.len() {
            return Err(io::Error::other("truncated DNS name"));
        }
    }
}

/// The frame's `Socksaddr` is port first, then the address type, then the address -
/// the opposite of the SOCKS layout used for stream targets.
fn parse_socksaddr(data: &[u8]) -> Option<(String, u16)> {
    if data.len() < 3 {
        return None;
    }
    let port = u16::from_be_bytes([data[0], data[1]]);
    let kind = data[2];
    match kind {
        0x01 if data.len() >= 7 => {
            let address = IpAddr::V4(Ipv4Addr::new(data[3], data[4], data[5], data[6]));
            Some((address.to_string(), port))
        }
        0x04 if data.len() >= 19 => {
            let mut octets = [0_u8; 16];
            octets.copy_from_slice(&data[3..19]);
            Some((
                IpAddr::V6(std::net::Ipv6Addr::from(octets)).to_string(),
                port,
            ))
        }
        0x03 if data.len() >= 4 => {
            let name_len = usize::from(data[3]);
            if data.len() < 4 + name_len {
                return None;
            }
            let host = String::from_utf8(data[4..4 + name_len].to_vec()).ok()?;
            Some((host, port))
        }
        _ => None,
    }
}

fn dial(config: &RealityConfig, timeout: Duration) -> io::Result<TcpStream> {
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
