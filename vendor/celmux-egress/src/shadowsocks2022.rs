//! Shadowsocks 2022: SIP022 ciphers, with SIP023 identity headers.
//!
//! The 2022 edition is not the older AEAD protocol with a different cipher name. Four
//! things are different, and each one fails silently if guessed:
//!
//! - The session subkey is `BLAKE3::derive_key(context, key ‖ salt)`, truncated to the
//!   key length. The salt is the key length too, not a fixed 16 or 32.
//! - A **request stream** opens with a salt and **two** header chunks - a fixed one
//!   (`type ‖ timestamp ‖ length`) and a variable one (`address ‖ padding_len ‖ padding
//!   ‖ initial payload`) - before the length/payload pair repeats. A response stream
//!   opens with a salt and **one** header chunk that doubles as the first length chunk.
//! - Datagrams are not "salt then ciphertext". A separate header of
//!   `session_id(8) ‖ packet_id(8)` is encrypted with the **AES block cipher** under the
//!   PSK, and the body's AEAD nonce comes out of that header's last 12 bytes.
//! - A PSK list (`iPSK:uPSK`) puts one 16-byte identity header - encrypted with the
//!   current layer's PSK - between the salt and the AEAD chunks, so a relay can route the
//!   connection without holding the user key.
//!
//! Timestamps are checked within 30 seconds in both directions; the response's request
//! salt is checked against ours, which is what tells us the reply belongs to this request.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// cipher 0.5 renamed the block traits: `BlockEncrypt` is `BlockCipherEncrypt` now, and
// the block type is a fixed array rather than a generic wrapper.
use aes::cipher::{BlockCipherDecrypt as _, BlockCipherEncrypt as _, KeyInit as _};
use base64::Engine as _;

use crate::shadowsocks::{Cipher, NONCE_LEN, TAG_LEN, advance, encode_address};

const SESSION_SUBKEY_CONTEXT: &str = "shadowsocks 2022 session subkey";
const IDENTITY_SUBKEY_CONTEXT: &str = "shadowsocks 2022 identity subkey";

/// Header types. A client stream/packet is 0, a server one is 1.
const TYPE_CLIENT: u8 = 0;
const TYPE_SERVER: u8 = 1;

/// Replay window for the timestamps both directions carry.
const TIMESTAMP_SKEW: u64 = 30;

/// A 2022 payload chunk may fill the length field; the 0x3FFF cap of the older
/// protocol does not apply here.
const MAX_PAYLOAD: usize = 0xFFFF;

/// Which 2022 cipher an exit speaks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Method {
    Blake3Aes128Gcm,
    Blake3Aes256Gcm,
    Blake3ChaCha20Poly1305,
}

impl Method {
    /// Parse the method name as configuration and share links spell it.
    pub fn parse(text: &str) -> io::Result<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "2022-blake3-aes-128-gcm" => Ok(Self::Blake3Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Ok(Self::Blake3Aes256Gcm),
            "2022-blake3-chacha20-poly1305" => Ok(Self::Blake3ChaCha20Poly1305),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported shadowsocks 2022 method: {other}"),
            )),
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Blake3Aes128Gcm => 16,
            Self::Blake3Aes256Gcm | Self::Blake3ChaCha20Poly1305 => 32,
        }
    }

    /// The AEAD primitive. The 2022 methods reuse the same three ciphers as the older
    /// ones; only the subkey derivation and the framing differ.
    fn primitive(self) -> crate::shadowsocks::Method {
        match self {
            Self::Blake3Aes128Gcm => crate::shadowsocks::Method::Aes128Gcm,
            Self::Blake3Aes256Gcm => crate::shadowsocks::Method::Aes256Gcm,
            Self::Blake3ChaCha20Poly1305 => crate::shadowsocks::Method::ChaCha20Poly1305,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Shadowsocks2022Config {
    pub host: String,
    pub port: u16,
    pub method: Method,
    /// One PSK for a plain server, `iPSK:uPSK` when a relay sits in front of it. The
    /// **last** one identifies the user and derives the session subkey; every one before
    /// it is an identity layer.
    pub psks: Vec<Vec<u8>>,
}

impl Shadowsocks2022Config {
    /// Build the key list from the password field of a share link: base64 PSKs joined
    /// with `:`.
    pub fn from_password(method: Method, password: &str) -> io::Result<Self> {
        let engine = base64::engine::general_purpose::STANDARD;
        let mut psks = Vec::new();
        for part in password.split(':') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let key = engine.decode(part).map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("shadowsocks 2022 pre-shared key is not base64: {error}"),
                )
            })?;
            if key.len() != method.key_len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "shadowsocks 2022 pre-shared key must be {} bytes for this method, got {}",
                        method.key_len(),
                        key.len()
                    ),
                ));
            }
            psks.push(key);
        }
        if psks.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "shadowsocks 2022 needs at least one pre-shared key",
            ));
        }
        Ok(Self {
            host: String::new(),
            port: 0,
            method,
            psks,
        })
    }
}

/// A Shadowsocks 2022 exit.
#[derive(Debug)]
pub struct Shadowsocks2022 {
    config: Shadowsocks2022Config,
}

impl Shadowsocks2022 {
    #[must_use]
    pub fn new(config: Shadowsocks2022Config) -> Self {
        Self { config }
    }

    #[must_use]
    pub fn config(&self) -> &Shadowsocks2022Config {
        &self.config
    }

    fn dial(&self, timeout: Duration) -> io::Result<TcpStream> {
        let host = self.config.host.trim();
        let mut last = io::Error::other("shadowsocks 2022 exit has no address");
        for candidate in (host, self.config.port).to_socket_addrs()? {
            match TcpStream::connect_timeout(&candidate, timeout) {
                Ok(stream) => {
                    stream.set_read_timeout(Some(timeout))?;
                    stream.set_write_timeout(Some(timeout))?;
                    return Ok(stream);
                }
                Err(error) => last = error,
            }
        }
        Err(last)
    }

    fn user_psk(&self) -> io::Result<&Vec<u8>> {
        self.config.psks.last().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "shadowsocks 2022 exit has no pre-shared key",
            )
        })
    }
}

/// Which stage of reaching a Shadowsocks 2022 exit failed.
#[derive(Debug)]
pub enum ProbeFailure {
    Connect(io::Error),
    /// The exit dialled but carried no datagram back.
    Udp(io::Error),
}

impl std::fmt::Display for ProbeFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connect(error) => write!(formatter, "TCP connect failed: {error}"),
            Self::Udp(error) => write!(formatter, "the exit carried no datagram: {error}"),
        }
    }
}

/// A minimal A query for example.com, id 0xabcd.
const PROBE_QUERY: [u8; 29] = [
    0xab, 0xcd, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e', b'x', b'a',
    b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01,
];

impl Shadowsocks2022 {
    /// Prove the exit carries a datagram.
    ///
    /// There is no handshake to observe: a 2022 request is just sealed traffic, and a
    /// wrong PSK produces a stream that is closed without a word. A DNS reply carrying
    /// the id we sent is the smallest proof that the keys, the framing and the relay are
    /// all right.
    pub fn probe(&self, timeout: Duration) -> Result<(), ProbeFailure> {
        let mut association =
            crate::Transport::associate_udp(self, timeout).map_err(ProbeFailure::Connect)?;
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
}

impl crate::Transport for Shadowsocks2022 {
    fn protocol(&self) -> &'static str {
        "shadowsocks-2022"
    }

    fn supports_udp(&self) -> bool {
        true
    }

    fn connect_tcp(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> io::Result<Box<dyn crate::EgressStream>> {
        let mut stream = self.dial(timeout)?;
        let key_len = self.config.method.key_len();
        let salt = random_bytes(key_len)?;
        let user_psk = self.user_psk()?.clone();
        let mut writer = Direction::new(self.config.method, &user_psk, &salt)?;

        let mut variable = encode_address(host, port)?;
        // A variable header that carries neither padding nor an initial payload is
        // rejected outright - the reference server answers "missing payload or padding",
        // because an empty one is exactly the shape a probe would send. A few random
        // bytes of padding make the request well-formed without opening a second write.
        let padding = random_bytes(8)?;
        variable.extend_from_slice(&(padding.len() as u16).to_be_bytes());
        variable.extend_from_slice(&padding);

        let mut fixed = Vec::with_capacity(11);
        fixed.push(TYPE_CLIENT);
        fixed.extend_from_slice(&now()?.to_be_bytes());
        fixed.extend_from_slice(&(variable.len() as u16).to_be_bytes());

        let mut frame = Vec::new();
        frame.extend_from_slice(&salt);
        frame.extend_from_slice(&identity_headers(&self.config.psks, &salt)?);
        frame.extend_from_slice(&writer.seal(&fixed)?);
        frame.extend_from_slice(&writer.seal(&variable)?);
        // One write: separate writes make the header sizes visible on the wire.
        stream.write_all(&frame)?;
        stream.flush()?;

        Ok(Box::new(Ss2022Stream {
            stream,
            method: self.config.method,
            key: user_psk,
            writer,
            reader: None,
            next_len: None,
            pending: Vec::new(),
            request_salt: salt,
        }))
    }

    fn associate_udp(&self, timeout: Duration) -> io::Result<Box<dyn crate::UdpAssociation>> {
        let relay = self
            .dial(timeout)
            .and_then(|stream| stream.peer_addr())
            .or_else(|_| {
                (self.config.host.trim(), self.config.port)
                    .to_socket_addrs()?
                    .next()
                    .ok_or_else(|| io::Error::other("shadowsocks 2022 exit has no address"))
            })?;
        let socket = UdpSocket::bind("0.0.0.0:0").or_else(|_| UdpSocket::bind("[::]:0"))?;
        socket.connect(relay)?;
        socket.set_read_timeout(Some(timeout))?;
        socket.set_write_timeout(Some(timeout))?;
        Ok(Box::new(Ss2022Udp {
            method: self.config.method,
            psks: self.config.psks.clone(),
            socket,
            relay,
            session_id: random_bytes(8)?.try_into().expect("8 bytes"),
            packet_id: std::sync::atomic::AtomicU64::new(0),
            deadline: Mutex::new(Some(timeout)),
            nonblocking: std::sync::atomic::AtomicBool::new(false),
        }))
    }
}

/// One AEAD direction: a session subkey and its own nonce counter.
#[derive(Debug)]
struct Direction {
    cipher: Cipher,
    nonce: [u8; NONCE_LEN],
}

impl Direction {
    fn new(method: Method, psk: &[u8], salt: &[u8]) -> io::Result<Self> {
        let mut material = Vec::with_capacity(psk.len() + salt.len());
        material.extend_from_slice(psk);
        material.extend_from_slice(salt);
        let subkey =
            blake3::derive_key(SESSION_SUBKEY_CONTEXT, &material)[..method.key_len()].to_vec();
        Ok(Self {
            cipher: Cipher::new(method.primitive(), &subkey)?,
            nonce: [0_u8; NONCE_LEN],
        })
    }

    fn seal(&mut self, plain: &[u8]) -> io::Result<Vec<u8>> {
        let sealed = self.cipher.seal(&self.nonce, plain)?;
        advance(&mut self.nonce);
        Ok(sealed)
    }

    fn open(&mut self, sealed: &[u8]) -> io::Result<Vec<u8>> {
        let plain = self.cipher.open(&self.nonce, sealed)?;
        advance(&mut self.nonce);
        Ok(plain)
    }
}

/// The identity headers that precede the AEAD chunks (SIP023), one per identity PSK.
///
/// Each layer encrypts the *next* PSK's hashed name with a key derived from itself, so a
/// relay can look the next hop up without being able to read the traffic.
fn identity_headers(psks: &[Vec<u8>], salt: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(psks.len().saturating_sub(1) * 16);
    for pair in psks.windows(2) {
        let current = &pair[0];
        let next = &pair[1];
        let mut material = Vec::with_capacity(current.len() + salt.len());
        material.extend_from_slice(current);
        material.extend_from_slice(salt);
        let subkey =
            blake3::derive_key(IDENTITY_SUBKEY_CONTEXT, &material)[..current.len()].to_vec();
        let mut block = [0_u8; 16];
        block.copy_from_slice(&blake3::hash(next).as_bytes()[..16]);
        aes_block_encrypt(&subkey, &mut block)?;
        out.extend_from_slice(&block);
    }
    Ok(out)
}

/// Encrypt a single 16-byte block with AES under `key`, in place.
fn aes_block_encrypt(key: &[u8], block: &mut [u8; 16]) -> io::Result<()> {
    match key.len() {
        16 => {
            let cipher = aes::Aes128::new_from_slice(key).map_err(|_| bad_key())?;
            cipher.encrypt_block(block.into());
            Ok(())
        }
        32 => {
            let cipher = aes::Aes256::new_from_slice(key).map_err(|_| bad_key())?;
            cipher.encrypt_block(block.into());
            Ok(())
        }
        _ => Err(bad_key()),
    }
}

fn aes_block_decrypt(key: &[u8], block: &mut [u8; 16]) -> io::Result<()> {
    match key.len() {
        16 => {
            let cipher = aes::Aes128::new_from_slice(key).map_err(|_| bad_key())?;
            cipher.decrypt_block(block.into());
            Ok(())
        }
        32 => {
            let cipher = aes::Aes256::new_from_slice(key).map_err(|_| bad_key())?;
            cipher.decrypt_block(block.into());
            Ok(())
        }
        _ => Err(bad_key()),
    }
}

/// A TCP stream through a Shadowsocks 2022 exit.
pub struct Ss2022Stream {
    stream: TcpStream,
    method: Method,
    key: Vec<u8>,
    writer: Direction,
    reader: Option<Direction>,
    /// The length the response header already carried, before the first length chunk.
    next_len: Option<usize>,
    pending: Vec<u8>,
    request_salt: Vec<u8>,
}

impl Ss2022Stream {
    /// Read and validate the response header, which doubles as the first length chunk.
    fn handshake_response(&mut self) -> io::Result<()> {
        let key_len = self.method.key_len();
        let mut salt = vec![0_u8; key_len];
        self.stream.read_exact(&mut salt)?;
        let mut reader = Direction::new(self.method, &self.key, &salt)?;
        let header_len = 1 + 8 + key_len + 2;
        let mut sealed = vec![0_u8; header_len + TAG_LEN];
        self.stream.read_exact(&mut sealed)?;
        let plain = reader.open(&sealed)?;
        if plain.len() != header_len || plain[0] != TYPE_SERVER {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "shadowsocks 2022 response is not a server header",
            ));
        }
        check_timestamp(&plain[1..9])?;
        if plain[9..9 + key_len] != self.request_salt[..] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "shadowsocks 2022 response does not name this request's salt",
            ));
        }
        let length = usize::from(u16::from_be_bytes([
            plain[9 + key_len],
            plain[10 + key_len],
        ]));
        self.next_len = Some(length);
        self.reader = Some(reader);
        Ok(())
    }
}

impl Read for Ss2022Stream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if !self.pending.is_empty() {
            let taken = self.pending.len().min(buffer.len());
            buffer[..taken].copy_from_slice(&self.pending[..taken]);
            self.pending.drain(..taken);
            return Ok(taken);
        }
        if self.reader.is_none() {
            self.handshake_response()?;
        }
        let reader = self.reader.as_mut().expect("just installed");
        let length = match self.next_len.take() {
            Some(length) => length,
            None => {
                let mut sealed = [0_u8; 2 + TAG_LEN];
                self.stream.read_exact(&mut sealed)?;
                let plain = reader.open(&sealed)?;
                usize::from(u16::from_be_bytes([plain[0], plain[1]]))
            }
        };
        let mut sealed = vec![0_u8; length + TAG_LEN];
        self.stream.read_exact(&mut sealed)?;
        let plain = reader.open(&sealed)?;
        let taken = plain.len().min(buffer.len());
        buffer[..taken].copy_from_slice(&plain[..taken]);
        if taken < plain.len() {
            self.pending.extend_from_slice(&plain[taken..]);
        }
        Ok(taken)
    }
}

impl Write for Ss2022Stream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let mut written = 0;
        while written < buffer.len() {
            let end = (written + MAX_PAYLOAD).min(buffer.len());
            let chunk = &buffer[written..end];
            let mut frame = Vec::with_capacity(chunk.len() + 2 + 2 * TAG_LEN);
            frame.extend_from_slice(&self.writer.seal(&(chunk.len() as u16).to_be_bytes())?);
            frame.extend_from_slice(&self.writer.seal(chunk)?);
            self.stream.write_all(&frame)?;
            written = end;
        }
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

impl crate::EgressStream for Ss2022Stream {
    fn protocol(&self) -> &'static str {
        "shadowsocks-2022"
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.stream.set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.stream.set_write_timeout(timeout)
    }
}

/// A Shadowsocks 2022 datagram association.
pub struct Ss2022Udp {
    method: Method,
    psks: Vec<Vec<u8>>,
    socket: UdpSocket,
    relay: SocketAddr,
    session_id: [u8; 8],
    packet_id: std::sync::atomic::AtomicU64,
    deadline: Mutex<Option<Duration>>,
    nonblocking: std::sync::atomic::AtomicBool,
}

impl Ss2022Udp {
    fn key_len(&self) -> usize {
        self.method.key_len()
    }

    fn user_psk(&self) -> &[u8] {
        self.psks.last().map(Vec::as_slice).unwrap_or(&[])
    }

    /// Encrypt the separate header and the identity headers that follow it.
    fn separate_headers(&self, packet_id: u64) -> io::Result<([u8; 16], Vec<u8>)> {
        let mut plain = [0_u8; 16];
        plain[..8].copy_from_slice(&self.session_id);
        plain[8..].copy_from_slice(&packet_id.to_be_bytes());
        let mut sealed = plain;
        // The separate header belongs to the first layer, which is the identity PSK when
        // there is one.
        let first = self.psks.first().map(Vec::as_slice).unwrap_or(&[]);
        aes_block_encrypt(first, &mut sealed)?;

        let mut layers = Vec::with_capacity(self.psks.len().saturating_sub(1) * 16);
        for pair in self.psks.windows(2) {
            let mut block = [0_u8; 16];
            block.copy_from_slice(&blake3::hash(&pair[1]).as_bytes()[..16]);
            for (index, byte) in block.iter_mut().enumerate() {
                *byte ^= plain[index];
            }
            aes_block_encrypt(&pair[0], &mut block)?;
            layers.extend_from_slice(&block);
        }
        Ok((sealed, layers))
    }

    fn session_cipher(&self, session_id: &[u8]) -> io::Result<(Cipher, [u8; NONCE_LEN])> {
        let mut material = Vec::with_capacity(self.key_len() + session_id.len());
        material.extend_from_slice(self.user_psk());
        material.extend_from_slice(session_id);
        let subkey =
            blake3::derive_key(SESSION_SUBKEY_CONTEXT, &material)[..self.key_len()].to_vec();
        Ok((
            Cipher::new(self.method.primitive(), &subkey)?,
            [0_u8; NONCE_LEN],
        ))
    }
}

impl crate::UdpAssociation for Ss2022Udp {
    fn send_to(&self, payload: &[u8], host: &str, port: u16) -> io::Result<usize> {
        let packet_id = self
            .packet_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (sealed_separate, layers) = self.separate_headers(packet_id)?;

        let mut body = Vec::with_capacity(16 + payload.len());
        body.push(TYPE_CLIENT);
        body.extend_from_slice(&now()?.to_be_bytes());
        body.extend_from_slice(&0_u16.to_be_bytes());
        body.extend_from_slice(&encode_address(host, port)?);
        body.extend_from_slice(payload);

        // The subkey and the AEAD nonce both come out of the *plaintext* separate
        // header: bytes 0..8 name the session, 4..16 are the nonce.
        let mut plain = [0_u8; 16];
        plain[..8].copy_from_slice(&self.session_id);
        plain[8..].copy_from_slice(&packet_id.to_be_bytes());
        let (cipher, _) = self.session_cipher(&plain[..8])?;
        let nonce: [u8; NONCE_LEN] = plain[4..16].try_into().expect("12 bytes");
        let sealed_body = cipher.seal(&nonce, &body)?;

        let mut packet = Vec::with_capacity(16 + layers.len() + sealed_body.len());
        packet.extend_from_slice(&sealed_separate);
        packet.extend_from_slice(&layers);
        packet.extend_from_slice(&sealed_body);
        self.socket.send(&packet)?;
        Ok(payload.len())
    }

    fn recv_from(&mut self, buffer: &mut [u8]) -> io::Result<(usize, crate::UdpSource)> {
        let mut packet = vec![0_u8; 1500 + 16 + 64];
        let read = self.socket.recv(&mut packet)?;
        if read < 16 + TAG_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "shadowsocks 2022 datagram is too short to carry a header",
            ));
        }
        let mut plain = [0_u8; 16];
        plain.copy_from_slice(&packet[..16]);
        // A reply comes from the server that already identified us, so its separate
        // header is under the **user** key and it carries no identity headers. Only the
        // request direction starts at the first layer.
        aes_block_decrypt(self.user_psk(), &mut plain)?;

        let (cipher, _) = self.session_cipher(&plain[..8])?;
        let nonce: [u8; NONCE_LEN] = plain[4..16].try_into().expect("12 bytes");
        let body = cipher.open(&nonce, &packet[16..read])?;
        if body.len() < 1 + 8 + 8 + 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "shadowsocks 2022 datagram body is too short",
            ));
        }
        if body[0] != TYPE_SERVER {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "shadowsocks 2022 datagram is not a server packet",
            ));
        }
        check_timestamp(&body[1..9])?;
        if body[9..17] != self.session_id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "shadowsocks 2022 datagram names another session",
            ));
        }
        let padding = usize::from(u16::from_be_bytes([body[17], body[18]]));
        let mut at = 19 + padding;
        let (host, port, consumed) = parse_address(&body[at..])?;
        at += consumed;
        let payload = &body[at..];
        let taken = payload.len().min(buffer.len());
        buffer[..taken].copy_from_slice(&payload[..taken]);
        let source = match host.parse::<IpAddr>() {
            Ok(address) => crate::UdpSource::Socket(SocketAddr::new(address, port)),
            Err(_) => crate::UdpSource::Domain { host, port },
        };
        Ok((taken, source))
    }

    fn max_payload(&self) -> usize {
        // One header's worth of room, and the AEAD tag.
        1400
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
        self.nonblocking
            .store(nonblocking, std::sync::atomic::Ordering::Relaxed);
        self.socket.set_nonblocking(nonblocking)
    }

    fn protocol(&self) -> &'static str {
        "shadowsocks-2022"
    }
}

/// Parse the SOCKS5 address a message header carries.
fn parse_address(data: &[u8]) -> io::Result<(String, u16, usize)> {
    let kind = *data
        .first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "address is missing its type"))?;
    match kind {
        0x01 if data.len() >= 7 => Ok((
            IpAddr::V4(std::net::Ipv4Addr::new(data[1], data[2], data[3], data[4])).to_string(),
            u16::from_be_bytes([data[5], data[6]]),
            7,
        )),
        0x04 if data.len() >= 19 => {
            let mut octets = [0_u8; 16];
            octets.copy_from_slice(&data[1..17]);
            Ok((
                IpAddr::V6(std::net::Ipv6Addr::from(octets)).to_string(),
                u16::from_be_bytes([data[17], data[18]]),
                19,
            ))
        }
        0x03 if data.len() >= 2 => {
            let length = usize::from(data[1]);
            if data.len() < 2 + length + 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "domain address is truncated",
                ));
            }
            let host = String::from_utf8(data[2..2 + length].to_vec()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "domain address is not UTF-8")
            })?;
            Ok((
                host,
                u16::from_be_bytes([data[2 + length], data[3 + length]]),
                4 + length,
            ))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported address type",
        )),
    }
}

fn check_timestamp(bytes: &[u8]) -> io::Result<()> {
    if bytes.len() < 8 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "timestamp is truncated",
        ));
    }
    let mut value = [0_u8; 8];
    value.copy_from_slice(&bytes[..8]);
    let stamp = u64::from_be_bytes(value);
    let now = now()?;
    if now.abs_diff(stamp) > TIMESTAMP_SKEW {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the exit's clock differs by more than 30 seconds",
        ));
    }
    Ok(())
}

fn now() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|_| io::Error::other("system clock is before the Unix epoch"))
}

fn random_bytes(length: usize) -> io::Result<Vec<u8>> {
    let mut out = vec![0_u8; length];
    getrandom::getrandom(&mut out).map_err(io::Error::other)?;
    Ok(out)
}

fn bad_key() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "the pre-shared key does not fit this cipher",
    )
}
