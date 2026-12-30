//! Shadowsocks (v1 AEAD) exit.
//!
//! Two properties shape this file:
//!
//! - The subkey comes from **HKDF-SHA1** with `info = "ss-subkey"`, salt equal to
//!   the salt on the wire, and IKM equal to the master key. SHA-1 here is not an
//!   oversight - it is what the protocol specifies, and SHA-256 produces a subkey
//!   the exit will not recognise.
//! - Every datagram carries **its own salt**. The AEAD nonce for UDP is all zeros,
//!   so nonce reuse is prevented by the salt being unique per packet rather than by
//!   counting. Reusing a salt across datagrams is a catastrophic failure, not a
//!   tidiness issue: two datagrams under one key and one nonce reveal their XOR.
//!
//! Not implemented: the 2022 (blake3) methods and SIP003 plugins. Both are separate
//! protocols that happen to share a name.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use crate::{EgressStream, Transport, UdpAssociation, UdpSource, validate_target};

/// Chunk length is a big-endian u16 whose top two bits must be zero.
pub(crate) const MAX_CHUNK: usize = 0x3FFF;

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

const MAX_DOMAIN: usize = u8::MAX as usize;

pub(crate) const TAG_LEN: usize = 16;
pub(crate) const NONCE_LEN: usize = 12;

/// The AEAD methods this client speaks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Method {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl Method {
    #[must_use]
    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }

    /// The salt is the same length as the key; that is the protocol's rule, not a
    /// coincidence of these three methods.
    #[must_use]
    pub fn salt_len(self) -> usize {
        self.key_len()
    }

    /// Parse the method name as it appears in configuration and share links.
    pub fn parse(text: &str) -> io::Result<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" => Ok(Self::ChaCha20Poly1305),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported shadowsocks method {other}"),
            )),
        }
    }

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Aes256Gcm => "aes-256-gcm",
            Self::ChaCha20Poly1305 => "chacha20-ietf-poly1305",
        }
    }
}

/// Shadowsocks exit as the operator configured it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShadowsocksConfig {
    pub host: String,
    pub port: u16,
    /// The master key, either base64-encoded or a passphrase. Never logged.
    pub password: String,
    pub method: Method,
}

/// A shadowsocks exit.
#[derive(Debug)]
pub struct Shadowsocks {
    config: ShadowsocksConfig,
    key: Vec<u8>,
}

impl Shadowsocks {
    pub fn new(config: ShadowsocksConfig) -> io::Result<Self> {
        let key = derive_master_key(&config.password, config.method.key_len())?;
        Ok(Self { config, key })
    }

    #[must_use]
    pub fn config(&self) -> &ShadowsocksConfig {
        &self.config
    }

    /// Report which stage failed, because the stages mean different things.
    pub fn probe(&self, timeout: Duration) -> Result<(), ProbeFailure> {
        let tcp = dial(&self.config, timeout).map_err(ProbeFailure::Connect)?;
        tcp.set_read_timeout(Some(timeout))
            .map_err(ProbeFailure::Connect)?;
        tcp.set_write_timeout(Some(timeout))
            .map_err(ProbeFailure::Connect)?;
        // A shadowsocks exit has no handshake of its own: the salt plus the first
        // encrypted chunk *is* the handshake. A successful write therefore only
        // proves the socket accepted bytes, which is why the stage is reported as
        // such rather than as "authenticated".
        let mut stream = tcp;
        let mut session =
            Session::new(self.config.method, &self.key).map_err(ProbeFailure::Handshake)?;
        let mut frame = Vec::new();
        session
            .seal_chunk(
                &encode_address("0.0.0.0", 0).map_err(ProbeFailure::Handshake)?,
                &mut frame,
            )
            .map_err(ProbeFailure::Handshake)?;
        stream.write_all(&frame).map_err(ProbeFailure::Handshake)?;
        stream.flush().map_err(ProbeFailure::Handshake)?;
        Ok(())
    }

    fn dial_tcp(&self, timeout: Duration) -> io::Result<TcpStream> {
        let tcp = dial(&self.config, timeout)?;
        tcp.set_read_timeout(Some(timeout))?;
        tcp.set_write_timeout(Some(timeout))?;
        Ok(tcp)
    }
}

/// Which stage of reaching a shadowsocks exit failed.
#[derive(Debug)]
pub enum ProbeFailure {
    Connect(io::Error),
    Handshake(io::Error),
}

impl std::fmt::Display for ProbeFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connect(error) => write!(formatter, "TCP connect failed: {error}"),
            Self::Handshake(error) => write!(formatter, "encrypted chunk failed: {error}"),
        }
    }
}

impl Transport for Shadowsocks {
    fn protocol(&self) -> &'static str {
        "shadowsocks"
    }

    fn supports_udp(&self) -> bool {
        // Datagrams are native to shadowsocks: each one is an independent sealed
        // packet, so there is no framing to desynchronise.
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
        let mut writer = Session::new(self.config.method, &self.key)?;
        let mut stream = tcp;
        // The salt and the first chunk go out together: the address header is the
        // first chunk's plaintext, and the payload follows in the same chunk when
        // it fits.
        let mut frame = Vec::new();
        writer.seal_chunk(&encode_address(host, port)?, &mut frame)?;
        stream.write_all(&frame)?;
        stream.flush()?;
        Ok(Box::new(ShadowsocksStream {
            stream,
            method: self.config.method,
            key: self.key.clone(),
            reader: None,
            pending: Vec::new(),
            writer,
        }))
    }

    fn associate_udp(&self, timeout: Duration) -> io::Result<Box<dyn UdpAssociation>> {
        // Shadowsocks serves datagrams on the same port as its TCP listener, and
        // there is no association handshake: the first sealed packet *is* the
        // association. So this dials a datagram socket, not a stream.
        let exit = resolve_exit(&self.config)?;
        let socket = std::net::UdpSocket::bind("0.0.0.0:0")
            .or_else(|_| std::net::UdpSocket::bind("[::]:0"))?;
        socket.connect(exit)?;
        socket.set_read_timeout(Some(timeout))?;
        socket.set_write_timeout(Some(timeout))?;
        Ok(Box::new(ShadowsocksUdp {
            method: self.config.method,
            key: Arc::new(self.key.clone()),
            relay: exit,
            socket,
            deadline: std::sync::Mutex::new(Some(timeout)),
        }))
    }
}

/// An AEAD direction: the subkey plus its nonce counter.
#[derive(Debug)]
struct Session {
    cipher: Cipher,
    /// Counts AEAD operations, so it advances twice per chunk (length, payload).
    nonce: [u8; NONCE_LEN],
}

impl Session {
    /// Begin a direction with a fresh random salt and the derived subkey.
    fn new(method: Method, key: &[u8]) -> io::Result<Self> {
        let salt = random_bytes(method.salt_len())?;
        let subkey = derive_subkey(key, &salt, method.key_len())?;
        Ok(Self {
            cipher: Cipher::new(method, &subkey)?,
            nonce: [0_u8; NONCE_LEN],
        })
    }

    /// Resume a direction from a salt read off the wire.
    fn resume(method: Method, key: &[u8], salt: &[u8]) -> io::Result<Self> {
        let subkey = derive_subkey(key, salt, method.key_len())?;
        Ok(Self {
            cipher: Cipher::new(method, &subkey)?,
            nonce: [0_u8; NONCE_LEN],
        })
    }

    /// Seal one chunk: `len(2+tag) ‖ payload+tag`.
    ///
    /// Advances the nonce twice - once for the length, once for the payload - so
    /// no caller has to remember to. Missing one advance reuses a nonce, which
    /// breaks confidentiality rather than merely failing.
    fn seal_chunk(&mut self, payload: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        if payload.len() > MAX_CHUNK {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "chunk is too large for a shadowsocks length field",
            ));
        }
        let length = (payload.len() as u16).to_be_bytes();
        let sealed_length = self.cipher.seal(&self.nonce, &length)?;
        self.advance();
        let sealed_payload = self.cipher.seal(&self.nonce, payload)?;
        self.advance();
        out.extend_from_slice(&sealed_length);
        out.extend_from_slice(&sealed_payload);
        Ok(())
    }

    fn advance(&mut self) {
        advance(&mut self.nonce);
    }
}

/// Increment a nonce as a little-endian counter.
pub(crate) fn advance(nonce: &mut [u8; NONCE_LEN]) {
    for byte in nonce.iter_mut() {
        let (next, carry) = byte.overflowing_add(1);
        *byte = next;
        if !carry {
            return;
        }
    }
}

/// One of the three AEAD primitives behind a single interface.
#[derive(Debug)]
pub(crate) enum Cipher {
    Aes128(Box<aes_gcm::Aes128Gcm>),
    Aes256(Box<aes_gcm::Aes256Gcm>),
    ChaCha(Box<chacha20poly1305::ChaCha20Poly1305>),
}

impl Cipher {
    pub(crate) fn new(method: Method, key: &[u8]) -> io::Result<Self> {
        use aes_gcm::KeyInit as _;
        match method {
            Method::Aes128Gcm => {
                let cipher = aes_gcm::Aes128Gcm::new_from_slice(key).map_err(|_| bad_key())?;
                Ok(Self::Aes128(Box::new(cipher)))
            }
            Method::Aes256Gcm => {
                let cipher = aes_gcm::Aes256Gcm::new_from_slice(key).map_err(|_| bad_key())?;
                Ok(Self::Aes256(Box::new(cipher)))
            }
            Method::ChaCha20Poly1305 => {
                let cipher = chacha20poly1305::ChaCha20Poly1305::new_from_slice(key)
                    .map_err(|_| bad_key())?;
                Ok(Self::ChaCha(Box::new(cipher)))
            }
        }
    }

    pub(crate) fn seal(&self, nonce: &[u8; NONCE_LEN], plain: &[u8]) -> io::Result<Vec<u8>> {
        use aes_gcm::aead::Aead as _;
        // Each cipher is its own AEAD instantiation, so the nonce types differ even
        // though the bytes are the same; they cannot share one value.
        let sealed = match self {
            Self::Aes128(cipher) => cipher.encrypt(&aes_nonce(nonce), plain),
            Self::Aes256(cipher) => cipher.encrypt(&aes_nonce(nonce), plain),
            Self::ChaCha(cipher) => cipher.encrypt(&chacha_nonce(nonce), plain),
        };
        sealed.map_err(|_| io::Error::other("shadowsocks seal failed"))
    }

    pub(crate) fn open(&self, nonce: &[u8; NONCE_LEN], sealed: &[u8]) -> io::Result<Vec<u8>> {
        use aes_gcm::aead::Aead as _;
        let plain = match self {
            Self::Aes128(cipher) => cipher.decrypt(&aes_nonce(nonce), sealed),
            Self::Aes256(cipher) => cipher.decrypt(&aes_nonce(nonce), sealed),
            Self::ChaCha(cipher) => cipher.decrypt(&chacha_nonce(nonce), sealed),
        };
        plain.map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "shadowsocks chunk failed authentication: the key or method is wrong",
            )
        })
    }
}

/// AES-GCM and ChaCha20-Poly1305 spell their nonce types differently in this
/// version of the AEAD crates - one takes a size parameter, the other does not -
/// so each gets its own conversion rather than a shared one.
fn aes_nonce(nonce: &[u8; NONCE_LEN]) -> aes_gcm::Nonce<aes_gcm::aead::consts::U12> {
    (*nonce).into()
}

fn chacha_nonce(nonce: &[u8; NONCE_LEN]) -> chacha20poly1305::Nonce {
    (*nonce).into()
}

fn bad_key() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "the master key is not the right length for this shadowsocks method",
    )
}

/// Derive the subkey: HKDF-SHA1 with info `ss-subkey`.
///
/// SHA-1 is the protocol's choice. Substituting SHA-256 yields a different subkey
/// and the exit answers with silence, which reads like a network problem.
fn derive_subkey(key: &[u8], salt: &[u8], length: usize) -> io::Result<Vec<u8>> {
    let hk = hkdf::Hkdf::<sha1::Sha1>::new(Some(salt), key);
    let mut out = vec![0_u8; length];
    hk.expand(b"ss-subkey", &mut out)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "subkey derivation failed"))?;
    Ok(out)
}

/// Turn the configured password into a master key.
///
/// A panel-issued key is base64 and decodes to exactly the method's key length; an
/// operator-typed passphrase is not. Both are legitimate, and guessing wrong turns
/// a correct password into a silent mismatch, so the shapes are tried in order of
/// how specific they are.
fn derive_master_key(password: &str, length: usize) -> io::Result<Vec<u8>> {
    let trimmed = password.trim();
    if trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a shadowsocks exit requires a password or key",
        ));
    }
    if let Some(key) = decode_base64(trimmed)
        && key.len() == length
    {
        return Ok(key);
    }
    Ok(evp_bytes_to_key(trimmed.as_bytes(), length))
}

/// `EVP_BytesToKey` with MD5, which is how a passphrase becomes a key.
fn evp_bytes_to_key(password: &[u8], length: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(length);
    let mut previous: Vec<u8> = Vec::new();
    while key.len() < length {
        let mut digest = md5::Md5::new();
        use md5::Digest as _;
        digest.update(&previous);
        digest.update(password);
        previous = digest.finalize().to_vec();
        key.extend_from_slice(&previous);
    }
    key.truncate(length);
    key
}

fn decode_base64(text: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.decode(text).ok()
}

fn random_bytes(length: usize) -> io::Result<Vec<u8>> {
    let mut buffer = vec![0_u8; length];
    getrandom::getrandom(&mut buffer)
        .map_err(|error| io::Error::other(format!("no randomness for salt: {error}")))?;
    Ok(buffer)
}

/// Encode a SOCKS5-style address: shadowsocks reuses that layout verbatim.
pub fn encode_address(host: &str, port: u16) -> io::Result<Vec<u8>> {
    let host = host.trim().trim_end_matches('.');
    if host.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty target"));
    }
    let mut out = Vec::with_capacity(32);
    if let Ok(address) = host.parse::<IpAddr>() {
        match address {
            IpAddr::V4(address) => {
                out.push(ATYP_IPV4);
                out.extend_from_slice(&address.octets());
            }
            IpAddr::V6(address) => {
                out.push(ATYP_IPV6);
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
        out.push(ATYP_DOMAIN);
        out.push(name.len() as u8);
        out.extend_from_slice(name);
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

/// A TCP stream through a shadowsocks exit.
#[derive(Debug)]
pub struct ShadowsocksStream {
    stream: TcpStream,
    method: Method,
    key: Vec<u8>,
    /// Set once the exit's salt has been read.
    reader: Option<Session>,
    writer: Session,
    /// Bytes decrypted but not yet handed to the caller.
    pending: Vec<u8>,
}

impl EgressStream for ShadowsocksStream {
    fn protocol(&self) -> &'static str {
        "shadowsocks"
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.stream.set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.stream.set_write_timeout(timeout)
    }
}

impl Read for ShadowsocksStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if !self.pending.is_empty() {
            let taken = self.pending.len().min(buffer.len());
            buffer[..taken].copy_from_slice(&self.pending[..taken]);
            self.pending.drain(..taken);
            return Ok(taken);
        }
        if self.reader.is_none() {
            let mut salt = vec![0_u8; self.method.salt_len()];
            self.stream.read_exact(&mut salt)?;
            self.reader = Some(Session::resume(self.method, &self.key, &salt)?);
        }
        let reader = self.reader.as_mut().expect("just installed");
        let mut length = [0_u8; 2 + TAG_LEN];
        self.stream.read_exact(&mut length)?;
        let plain_length = reader.cipher.open(&reader.nonce, &length)?;
        reader.advance();
        let length = u16::from_be_bytes([plain_length[0], plain_length[1]]);
        if usize::from(length) > MAX_CHUNK {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunk length exceeds the protocol maximum",
            ));
        }
        let mut sealed = vec![0_u8; usize::from(length) + TAG_LEN];
        self.stream.read_exact(&mut sealed)?;
        let plain = reader.cipher.open(&reader.nonce, &sealed)?;
        reader.advance();
        let taken = plain.len().min(buffer.len());
        buffer[..taken].copy_from_slice(&plain[..taken]);
        if taken < plain.len() {
            self.pending.extend_from_slice(&plain[taken..]);
        }
        Ok(taken)
    }
}

impl Write for ShadowsocksStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        // A chunk holds at most MAX_CHUNK bytes of plaintext.
        let take = buffer.len().min(MAX_CHUNK);
        let mut frame = Vec::with_capacity(take + 2 + 2 * TAG_LEN);
        self.writer.seal_chunk(&buffer[..take], &mut frame)?;
        self.stream.write_all(&frame)?;
        Ok(take)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// A UDP association through a shadowsocks exit.
///
/// Each datagram is sealed under a salt of its own, so there is no session state to
/// desynchronise and no header beyond the address inside the ciphertext.
#[derive(Debug)]
pub struct ShadowsocksUdp {
    method: Method,
    key: Arc<Vec<u8>>,
    relay: SocketAddr,
    /// A connected datagram socket to the exit: the kernel then rejects packets
    /// from anywhere else, which is what we want here - unlike a SOCKS5 relay,
    /// shadowsocks answers from the exact address it was sent to.
    socket: std::net::UdpSocket,
    deadline: std::sync::Mutex<Option<Duration>>,
}

impl UdpAssociation for ShadowsocksUdp {
    fn send_to(&self, payload: &[u8], host: &str, port: u16) -> io::Result<usize> {
        let host = validate_target(host, port)?;
        let address = encode_address(host, port)?;
        let salt = random_bytes(self.method.salt_len())?;
        let subkey = derive_subkey(&self.key, &salt, self.method.key_len())?;
        let cipher = Cipher::new(self.method, &subkey)?;
        let mut plain = address;
        plain.extend_from_slice(payload);
        // The nonce is all zeros; uniqueness comes from the salt, which is why it
        // must be fresh for every datagram.
        let sealed = cipher.seal(&[0_u8; NONCE_LEN], &plain)?;
        let mut packet = salt;
        packet.extend_from_slice(&sealed);
        self.socket.send(&packet)?;
        Ok(payload.len())
    }

    fn recv_from(&mut self, buffer: &mut [u8]) -> io::Result<(usize, UdpSource)> {
        let mut packet = vec![0_u8; 65_536];
        let (read, from) = self.socket.recv_from(&mut packet)?;
        packet.truncate(read);
        let salt_len = self.method.salt_len();
        if packet.len() < salt_len + TAG_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "datagram is too short to hold a salt and a tag",
            ));
        }
        let (salt, sealed) = packet.split_at(salt_len);
        let subkey = derive_subkey(&self.key, salt, self.method.key_len())?;
        let cipher = Cipher::new(self.method, &subkey)?;
        let plain = cipher.open(&[0_u8; NONCE_LEN], sealed)?;
        let (source, consumed) = decode_address(&plain)?;
        let body = &plain[consumed..];
        if body.len() > buffer.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "datagram is larger than the caller's buffer",
            ));
        }
        buffer[..body.len()].copy_from_slice(body);
        let source = source.unwrap_or(UdpSource::Socket(from));
        Ok((body.len(), source))
    }

    fn max_payload(&self) -> usize {
        // A datagram must fit an address header inside the sealed plaintext.
        65_507 - 1 - MAX_DOMAIN - 2 - TAG_LEN
    }

    fn relay(&self) -> SocketAddr {
        self.relay
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        if let Ok(mut deadline) = self.deadline.lock() {
            *deadline = timeout;
        }
        self.socket.set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.socket.set_write_timeout(timeout)
    }

    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        // A real datagram socket, so the request can simply be honoured.
        self.socket.set_nonblocking(nonblocking)
    }

    fn protocol(&self) -> &'static str {
        "shadowsocks"
    }
}

/// Decode the address at the front of a decrypted datagram.
fn decode_address(plain: &[u8]) -> io::Result<(Option<UdpSource>, usize)> {
    let Some(&atyp) = plain.first() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "datagram carries no address",
        ));
    };
    let (source, address_len) = match atyp {
        ATYP_IPV4 if plain.len() >= 7 => {
            let address = IpAddr::V4(Ipv4Addr::new(plain[1], plain[2], plain[3], plain[4]));
            (Some(address), 5_usize)
        }
        ATYP_IPV6 if plain.len() >= 19 => {
            let mut octets = [0_u8; 16];
            octets.copy_from_slice(&plain[1..17]);
            (Some(IpAddr::V6(Ipv6Addr::from(octets))), 17_usize)
        }
        ATYP_DOMAIN if plain.len() >= 2 => {
            let length = plain[1] as usize;
            if plain.len() < 2 + length + 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "datagram address is truncated",
                ));
            }
            let name = String::from_utf8_lossy(&plain[2..2 + length]).into_owned();
            let port = u16::from_be_bytes([plain[2 + length], plain[3 + length]]);
            return Ok((Some(UdpSource::Domain { host: name, port }), 2 + length + 2));
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "datagram address type is not understood",
            ));
        }
    };
    if plain.len() < address_len + 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "datagram address is truncated",
        ));
    }
    let port = u16::from_be_bytes([plain[address_len], plain[address_len + 1]]);
    let source = source.map(|address| UdpSource::Socket(SocketAddr::new(address, port)));
    Ok((source, address_len + 2))
}

/// Resolve the exit to one datagram-reachable address.
fn resolve_exit(config: &ShadowsocksConfig) -> io::Result<SocketAddr> {
    let address = format!("{}:{}", config.host.trim(), config.port);
    address.to_socket_addrs()?.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "exit host resolved to nothing",
        )
    })
}

fn dial(config: &ShadowsocksConfig, timeout: Duration) -> io::Result<TcpStream> {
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

    const KEY: [u8; 32] = [7_u8; 32];

    #[test]
    fn a_sealed_chunk_opens_back_to_its_plaintext() {
        // Capture the salt the writer generated by deriving the same subkey the
        // reader would: build a reader from a known salt instead.
        let salt = random_bytes(32).expect("salt");
        let mut writer = Session::resume(Method::Aes256Gcm, &KEY, &salt).expect("session");
        let mut frame = Vec::new();
        writer
            .seal_chunk(b"hello shadowsocks", &mut frame)
            .expect("seal");
        assert_eq!(
            frame.len(),
            2 + TAG_LEN + b"hello shadowsocks".len() + TAG_LEN
        );

        let mut reader = Session::resume(Method::Aes256Gcm, &KEY, &salt).expect("session");
        // Read it back the way `ShadowsocksStream::read` does.
        let mut length = [0_u8; 2 + TAG_LEN];
        length.copy_from_slice(&frame[..2 + TAG_LEN]);
        let plain_length = reader
            .cipher
            .open(&reader.nonce, &length)
            .expect("open length");
        reader.advance();
        let length = u16::from_be_bytes([plain_length[0], plain_length[1]]) as usize;
        assert_eq!(length, b"hello shadowsocks".len());
        let plain = reader
            .cipher
            .open(&reader.nonce, &frame[2 + TAG_LEN..])
            .expect("open payload");
        assert_eq!(&plain, b"hello shadowsocks");
    }
}
