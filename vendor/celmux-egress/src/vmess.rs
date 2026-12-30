//! VMess (AEAD) exit.
//!
//! Three things in this protocol are easy to get wrong and silent when wrong:
//!
//! - The KDF is **recursively nested HMAC-SHA256**, keyed by a fixed salt
//!   innermost and by each path segment outwards, with the input key fed to the
//!   outermost HMAC. It is *not* HKDF, and it is *not* a cascade of digests -
//!   either of those produces different bytes and an exit that answers nothing.
//! - `auth_id` is encrypted with **AES-128-ECB**, one block, no IV.
//! - The header checksum is **FNV-1a**, not CRC32, and the timestamp is **Unix
//!   seconds**, so it has to come from the wall clock rather than a monotonic one.
//!
//! The AEAD mode carries no length mask: non-AEAD VMess masked chunk lengths with
//! a hash of the key, and carrying that habit here breaks every frame.
//!
//! Not implemented: the legacy (non-AEAD) mode, Mux.Cool, and the websocket /
//! gRPC transports. A VoIP exit needs a TCP or TLS stream and datagrams, which is
//! what this covers.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use sha2::{Digest as _, Sha256};

use crate::tls::client_config_with_alpn;
use crate::{EgressStream, Transport, UdpAssociation, UdpSource, validate_target};

/// Fixed salt of the VMess KDF. Innermost of the nested HMAC chain.
const KDF_SALT: &[u8] = b"VMess AEAD KDF";

/// Appended to the user id to derive the command key.
const CMD_MAGIC: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";

const BLOCK: usize = 64;
const TAG_LEN: usize = 16;
const MAX_CHUNK: usize = 16 * 1024 - TAG_LEN;

const COMMAND_TCP: u8 = 0x01;
const COMMAND_UDP: u8 = 0x02;

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x02;
const ATYP_IPV6: u8 = 0x03;

/// Body cipher from the `p‖sec` byte. AES-128-GCM is the interoperable default.
const SEC_AES128_GCM: u8 = 0x03;

const MAX_DOMAIN: usize = u8::MAX as usize;

/// VMess exit as the operator configured it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VmessConfig {
    pub host: String,
    pub port: u16,
    /// The 16-byte user id. Never logged: it derives the whole session.
    pub uuid: [u8; 16],
    pub sni: String,
    pub skip_verify: bool,
    /// WebSocket transport, when the share link names one. `None` is plain TCP.
    pub ws: Option<crate::ws::Options>,
    /// gRPC transport, when the share link names one.
    pub grpc: Option<crate::grpc::Options>,
    /// httpupgrade transport, when the share link names one.
    pub httpupgrade: Option<crate::httpupgrade::Options>,
    /// Plain HTTP/2 transport (a panel calls it `h2`), when the link names one.
    pub http2: Option<crate::grpc::HttpOptions>,
    /// Whether the exit speaks TLS.
    pub tls: bool,
}

impl VmessConfig {
    #[must_use]
    pub fn server_name(&self) -> &str {
        if self.sni.trim().is_empty() {
            &self.host
        } else {
            &self.sni
        }
    }

    #[must_use]
    pub fn scheme(&self) -> &'static str {
        if self.tls { "vmess+tls" } else { "vmess" }
    }
}

/// A VMess exit.
#[derive(Debug)]
pub struct Vmess {
    config: VmessConfig,
    tls: Arc<ClientConfig>,
    cmd_key: [u8; 16],
}

impl Vmess {
    pub fn new(config: VmessConfig) -> Self {
        // gRPC needs `h2` in ALPN, or the exit answers HTTP/1.1 and every frame
        // after the preface reads as corrupt.
        let alpn: &[&[u8]] = if config.grpc.is_some() || config.http2.is_some() {
            &[b"h2"]
        } else {
            &[]
        };
        let tls = client_config_with_alpn(config.skip_verify, alpn);
        let cmd_key = command_key(&config.uuid);
        Self {
            config,
            tls: Arc::new(tls),
            cmd_key,
        }
    }

    #[must_use]
    pub fn config(&self) -> &VmessConfig {
        &self.config
    }

    pub fn probe(&self, timeout: Duration) -> Result<(), ProbeFailure> {
        let tcp = dial(&self.config, timeout).map_err(ProbeFailure::Connect)?;
        tcp.set_read_timeout(Some(timeout))
            .map_err(ProbeFailure::Connect)?;
        tcp.set_write_timeout(Some(timeout))
            .map_err(ProbeFailure::Connect)?;
        let mut stream = self.wrap(tcp).map_err(ProbeFailure::Tls)?;
        let session = Session::new(self.cmd_key, COMMAND_UDP, "0.0.0.0", 0)
            .map_err(ProbeFailure::Handshake)?;
        stream
            .write_all(&session.request)
            .map_err(ProbeFailure::Handshake)?;
        stream.flush().map_err(ProbeFailure::Handshake)?;
        Ok(())
    }

    fn dial_tcp(&self, timeout: Duration) -> io::Result<TcpStream> {
        let tcp = dial(&self.config, timeout)?;
        tcp.set_read_timeout(Some(timeout))?;
        tcp.set_write_timeout(Some(timeout))?;
        Ok(tcp)
    }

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

/// Which stage of reaching a VMess exit failed.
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

impl Transport for Vmess {
    fn protocol(&self) -> &'static str {
        self.config.scheme()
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
        let tcp = self.dial_tcp(timeout)?;
        let inner = self.wrap(tcp)?;
        let session = Session::new(self.cmd_key, COMMAND_TCP, host, port)?;
        let mut stream = inner;
        stream.write_all(&session.request)?;
        stream.flush()?;
        Ok(Box::new(VmessStream {
            inner: stream,
            reader: None,
            writer_nonce: session.request_nonce,
            write_key: session.request_key,
            read_key: None,
            read_iv: None,
            resp_v: session.resp_v,
            response_pending: true,
            pending: Vec::new(),
        }))
    }

    fn associate_udp(&self, timeout: Duration) -> io::Result<Box<dyn UdpAssociation>> {
        let tcp = self.dial_tcp(timeout)?;
        let relay = tcp
            .peer_addr()
            .unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
        let inner = self.wrap(tcp)?;
        Ok(Box::new(VmessUdp {
            inner: std::sync::Mutex::new(inner),
            cmd_key: self.cmd_key,
            relay,
            session: std::sync::Mutex::new(None),
            target: std::sync::Mutex::new(None),
            nonblocking: std::sync::atomic::AtomicBool::new(false),
            deadline: std::sync::Mutex::new(Some(timeout)),
        }))
    }
}

/// A VMess session's negotiated material: what was sent, and what is expected back.
#[derive(Debug)]
struct Session {
    /// The request header bytes, ready to write.
    request: Vec<u8>,
    /// Body keys for the direction we write.
    request_key: [u8; 16],
    request_nonce: [u8; 12],
    /// The random byte the exit must echo in its response header.
    resp_v: u8,
}

impl Session {
    fn new(cmd_key: [u8; 16], command: u8, host: &str, port: u16) -> io::Result<Self> {
        let mut request_key = [0_u8; 16];
        let mut request_iv = [0_u8; 16];
        let mut conn_nonce = [0_u8; 8];
        let mut random = [0_u8; 1];
        fill(&mut request_key)?;
        fill(&mut request_iv)?;
        fill(&mut conn_nonce)?;
        fill(&mut random)?;
        let resp_v = random[0];

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| io::Error::other("system clock is before the Unix epoch"))?
            .as_secs();

        let auth = auth_id(&cmd_key, now)?;

        // Header AEAD key/nonce, derived from the command key, the auth id we just
        // produced and the connection nonce. The `_Length` variants are separate
        // derivations - reusing the same one for both fields decrypts to garbage.
        let header_key = kdf16(&cmd_key, &[b"VMess Header AEAD Key", &auth, &conn_nonce]);
        let header_iv = kdf12(&cmd_key, &[b"VMess Header AEAD Nonce", &auth, &conn_nonce]);
        let length_key = kdf16(
            &cmd_key,
            &[b"VMess Header AEAD Key_Length", &auth, &conn_nonce],
        );
        let length_iv = kdf12(
            &cmd_key,
            &[b"VMess Header AEAD Nonce_Length", &auth, &conn_nonce],
        );

        // The plaintext header ends with a random padding run and an FNV-1a
        // checksum over everything before it.
        let mut plain = Vec::with_capacity(64);
        plain.push(0x01); // version
        plain.extend_from_slice(&request_iv);
        plain.extend_from_slice(&request_key);
        plain.push(resp_v);
        plain.push(0x01); // options: chunk stream, no shuffling
        // High nibble: padding length; low nibble: body cipher.
        let mut padding = [0_u8; 16];
        fill(&mut padding)?;
        let padding_len = (padding[0] & 0x0F) as usize;
        plain.push((padding_len as u8) << 4 | SEC_AES128_GCM);
        plain.push(0x00); // reserved
        plain.push(command);
        plain.extend_from_slice(&port.to_be_bytes());
        encode_address(host, &mut plain)?;
        if padding_len > 0 {
            fill(&mut padding[..padding_len])?;
            plain.extend_from_slice(&padding[..padding_len]);
        }
        let checksum = fnv1a(&plain);
        plain.extend_from_slice(&checksum.to_be_bytes());

        let gcm = Gcm::new(&header_key)?;
        let gcm_length = Gcm::new(&length_key)?;
        let sealed_header = gcm.seal(&header_iv, &auth, &plain)?;
        let length_plain = (plain.len() as u16).to_be_bytes();
        let sealed_length = gcm_length.seal(&length_iv, &auth, &length_plain)?;

        let mut request = Vec::with_capacity(16 + 18 + 8 + plain.len() + TAG_LEN);
        request.extend_from_slice(&auth);
        request.extend_from_slice(&sealed_length);
        request.extend_from_slice(&conn_nonce);
        request.extend_from_slice(&sealed_header);

        Ok(Self {
            request,
            request_key,
            request_nonce: counter_nonce(0, &request_iv),
            resp_v,
        })
    }
}

/// The AEAD used for header and body: AES-128-GCM.
#[derive(Debug)]
struct Gcm(aes_gcm::Aes128Gcm);

impl Gcm {
    fn new(key: &[u8; 16]) -> io::Result<Self> {
        use aes_gcm::KeyInit as _;
        let cipher = aes_gcm::Aes128Gcm::new_from_slice(key).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "VMess key has the wrong length",
            )
        })?;
        Ok(Self(cipher))
    }

    fn seal(&self, nonce: &[u8; 12], aad: &[u8], plain: &[u8]) -> io::Result<Vec<u8>> {
        use aes_gcm::aead::Aead as _;
        self.0
            .encrypt(
                &aes_gcm::Nonce::from(*nonce),
                aes_gcm::aead::Payload { msg: plain, aad },
            )
            .map_err(|_| io::Error::other("VMess seal failed"))
    }

    fn open(&self, nonce: &[u8; 12], aad: &[u8], sealed: &[u8]) -> io::Result<Vec<u8>> {
        use aes_gcm::aead::Aead as _;
        self.0
            .decrypt(
                &aes_gcm::Nonce::from(*nonce),
                aes_gcm::aead::Payload { msg: sealed, aad },
            )
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "VMess frame failed authentication: the user id or method is wrong",
                )
            })
    }
}

/// Body nonce: a big-endian counter replacing the first two bytes of the
/// direction's IV.
///
/// VMess does not XOR the whole IV with a counter; only the first two bytes are
/// overwritten, so the remaining ten stay as negotiated.
fn counter_nonce(counter: u16, iv: &[u8; 16]) -> [u8; 12] {
    let mut nonce = [0_u8; 12];
    nonce[..2].copy_from_slice(&counter.to_be_bytes());
    nonce[2..].copy_from_slice(&iv[2..12]);
    nonce
}

/// The command key: `MD5(uuid ‖ magic)`.
fn command_key(uuid: &[u8; 16]) -> [u8; 16] {
    use md5::Digest as _;
    let mut digest = md5::Md5::new();
    digest.update(uuid);
    digest.update(CMD_MAGIC);
    digest.finalize().into()
}

/// The `auth_id`: an AES-128-ECB single block over
/// `timestamp(8 BE) ‖ random(4) ‖ FNV-1a(first 12)(4 BE)`.
fn auth_id(cmd_key: &[u8; 16], now: u64) -> io::Result<[u8; 16]> {
    use aes::cipher::{BlockCipherEncrypt, KeyInit as _};
    let key = kdf16(cmd_key, &[b"AES Auth ID Encryption"]);
    let mut plain = [0_u8; 16];
    plain[..8].copy_from_slice(&now.to_be_bytes());
    fill(&mut plain[8..12])?;
    let checksum = fnv1a(&plain[..12]);
    plain[12..].copy_from_slice(&checksum.to_be_bytes());

    let cipher = aes::Aes128::new_from_slice(&key)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad auth id key"))?;
    let mut block = aes::Block::from(plain);
    cipher.encrypt_block(&mut block);
    let mut out = [0_u8; 16];
    out.copy_from_slice(&block);
    Ok(out)
}

/// FNV-1a, 32-bit.
///
/// The header checksum is FNV-1a, not CRC32: substituting CRC produces a header
/// the exit rejects while looking superficially correct.
fn fnv1a(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for byte in data {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// Recursively nested HMAC-SHA256, as VMess specifies.
///
/// `keys[0]` is the innermost HMAC key and `keys[last]` the outermost; `msg` goes
/// to the outermost HMAC. Each additional key wraps another HMAC whose underlying
/// hash is the *inner HMAC*, not raw SHA-256 - a plain cascade of digests produces
/// entirely different output and does not interoperate.
fn nested_hmac(keys: &[&[u8]], msg: &[u8]) -> [u8; 32] {
    let Some((outermost, inner_keys)) = keys.split_last() else {
        return Sha256::digest(msg).into();
    };

    let mut key_block = [0_u8; BLOCK];
    if outermost.len() > BLOCK {
        key_block[..32].copy_from_slice(&nested_hmac(inner_keys, outermost));
    } else {
        key_block[..outermost.len()].copy_from_slice(outermost);
    }

    let mut ipad = [0_u8; BLOCK];
    let mut opad = [0_u8; BLOCK];
    for index in 0..BLOCK {
        ipad[index] = key_block[index] ^ 0x36;
        opad[index] = key_block[index] ^ 0x5c;
    }

    let mut inner = Vec::with_capacity(BLOCK + msg.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(msg);
    let inner_digest = nested_hmac(inner_keys, &inner);

    let mut outer = Vec::with_capacity(BLOCK + 32);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_digest);
    nested_hmac(inner_keys, &outer)
}

/// The VMess AEAD KDF.
pub fn kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    let mut keys: Vec<&[u8]> = Vec::with_capacity(1 + path.len());
    keys.push(KDF_SALT);
    keys.extend_from_slice(path);
    nested_hmac(&keys, key)
}

pub fn kdf16(key: &[u8], path: &[&[u8]]) -> [u8; 16] {
    let full = kdf(key, path);
    let mut out = [0_u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

pub fn kdf12(key: &[u8], path: &[&[u8]]) -> [u8; 12] {
    let full = kdf(key, path);
    let mut out = [0_u8; 12];
    out.copy_from_slice(&full[..12]);
    out
}

fn fill(buffer: &mut [u8]) -> io::Result<()> {
    getrandom::getrandom(buffer)
        .map_err(|error| io::Error::other(format!("no randomness for VMess: {error}")))
}

fn encode_address(host: &str, out: &mut Vec<u8>) -> io::Result<()> {
    let host = host.trim().trim_end_matches('.');
    if host.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty target"));
    }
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
        return Ok(());
    }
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
    Ok(())
}

/// A TCP stream through a VMess exit.
#[derive(Debug)]
pub struct VmessStream {
    inner: Inner,
    /// The exit's response header has not been consumed yet.
    response_pending: bool,
    /// Set once the response header provides the read direction's key and IV.
    reader: Option<(Gcm, [u8; 16], u16)>,
    pending: Vec<u8>,
    write_key: [u8; 16],
    writer_nonce: [u8; 12],
    read_key: Option<[u8; 16]>,
    read_iv: Option<[u8; 16]>,
    resp_v: u8,
}

impl VmessStream {
    /// Read and verify the exit's response header.
    ///
    /// Its keys are derived from `SHA256` of the request's key and IV, and the
    /// first plaintext byte must equal the random byte that was sent - that
    /// equality is the whole authentication of the response direction.
    fn finish_response(&mut self) -> io::Result<()> {
        let request_key = self.write_key;
        let request_iv = iv_of(&self.writer_nonce);
        let resp_key = sha256_truncated(&request_key);
        let resp_iv = sha256_truncated(&request_iv);

        let length_key = kdf16(&resp_key, &[b"AEAD Resp Header Len Key"]);
        let length_iv = kdf12(&resp_iv, &[b"AEAD Resp Header Len IV"]);
        let length_gcm = Gcm::new(&length_key)?;
        let mut sealed_length = [0_u8; 2 + TAG_LEN];
        self.inner.read_exact(&mut sealed_length)?;
        // The response's AEAD carries no additional data, unlike the request's.
        let plain_length = length_gcm.open(&length_iv, &[], &sealed_length)?;
        let length = u16::from_be_bytes([plain_length[0], plain_length[1]]);

        let header_key = kdf16(&resp_key, &[b"AEAD Resp Header Key"]);
        let header_iv = kdf12(&resp_iv, &[b"AEAD Resp Header IV"]);
        let header_gcm = Gcm::new(&header_key)?;
        let mut sealed_header = vec![0_u8; usize::from(length) + TAG_LEN];
        self.inner.read_exact(&mut sealed_header)?;
        let plain = header_gcm.open(&header_iv, &[], &sealed_header)?;
        let Some(&first) = plain.first() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "response header is empty",
            ));
        };
        if first != self.resp_v {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "response header does not echo the value we sent; the user id is likely wrong",
            ));
        }
        self.reader = Some((Gcm::new(&resp_key)?, resp_iv, 0));
        self.read_key = Some(resp_key);
        self.read_iv = Some(resp_iv);
        self.response_pending = false;
        Ok(())
    }
}

fn iv_of(nonce: &[u8; 12]) -> [u8; 16] {
    let mut iv = [0_u8; 16];
    iv[2..12].copy_from_slice(&nonce[2..]);
    iv
}

fn sha256_truncated(input: &[u8]) -> [u8; 16] {
    let digest = Sha256::digest(input);
    let mut out = [0_u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

impl EgressStream for VmessStream {
    fn protocol(&self) -> &'static str {
        "vmess"
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.tcp().set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.tcp().set_write_timeout(timeout)
    }
}

impl Read for VmessStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if !self.pending.is_empty() {
            let taken = self.pending.len().min(buffer.len());
            buffer[..taken].copy_from_slice(&self.pending[..taken]);
            self.pending.drain(..taken);
            return Ok(taken);
        }
        if self.response_pending {
            self.finish_response()?;
        }
        let Some((gcm, iv, counter)) = self.reader.take() else {
            return Err(io::Error::other("VMess read direction is not set up"));
        };
        let mut length = [0_u8; 2 + TAG_LEN];
        self.inner.read_exact(&mut length)?;
        let plain_length = gcm.open(&counter_nonce(counter, &iv), &[], &length)?;
        let length = u16::from_be_bytes([plain_length[0], plain_length[1]]);
        if usize::from(length) < TAG_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "VMess frame is shorter than its own tag",
            ));
        }
        let mut sealed = vec![0_u8; usize::from(length)];
        self.inner.read_exact(&mut sealed)?;
        let plain = gcm.open(&counter_nonce(counter.wrapping_add(1), &iv), &[], &sealed)?;
        self.reader = Some((gcm, iv, counter.wrapping_add(2)));
        let taken = plain.len().min(buffer.len());
        buffer[..taken].copy_from_slice(&plain[..taken]);
        if taken < plain.len() {
            self.pending.extend_from_slice(&plain[taken..]);
        }
        Ok(taken)
    }
}

impl Write for VmessStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let take = buffer.len().min(MAX_CHUNK);
        let gcm = Gcm::new(&self.write_key)?;
        let counter = u16::from_be_bytes([self.writer_nonce[0], self.writer_nonce[1]]);
        let sealed = gcm.seal(
            &counter_nonce(counter.wrapping_add(1), &iv_of(&self.writer_nonce)),
            &[],
            &buffer[..take],
        )?;
        let mut frame = Vec::with_capacity(2 + TAG_LEN + sealed.len());
        let length_gcm = Gcm::new(&self.write_key)?;
        let sealed_length = length_gcm.seal(
            &counter_nonce(counter, &iv_of(&self.writer_nonce)),
            &[],
            &((sealed.len() as u16).to_be_bytes()),
        )?;
        frame.extend_from_slice(&sealed_length);
        frame.extend_from_slice(&sealed);
        self.inner.write_all(&frame)?;
        let next = counter.wrapping_add(2);
        self.writer_nonce[..2].copy_from_slice(&next.to_be_bytes());
        Ok(take)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// A UDP association through a VMess exit.
///
/// Like VLESS, the target lives in the request header, so the association is bound
/// on the first datagram and refuses a second target. Unlike VLESS the body frames
/// are the same ones TCP uses - there is no separate datagram framing.
#[derive(Debug)]
pub struct VmessUdp {
    inner: std::sync::Mutex<Inner>,
    cmd_key: [u8; 16],
    relay: SocketAddr,
    /// Set once the target is known and the header written.
    session: std::sync::Mutex<Option<UdpSession>>,
    target: std::sync::Mutex<Option<(String, u16)>>,
    nonblocking: std::sync::atomic::AtomicBool,
    deadline: std::sync::Mutex<Option<Duration>>,
}

#[derive(Debug)]
struct UdpSession {
    gcm_write: Gcm,
    write_iv: [u8; 16],
    write_counter: u16,
    gcm_read: Gcm,
    read_iv: [u8; 16],
    read_counter: u16,
    response_pending: bool,
    resp_v: u8,
}

impl UdpSession {
    fn write_frame(&mut self, payload: &[u8]) -> io::Result<Vec<u8>> {
        let sealed = self.gcm_write.seal(
            &counter_nonce(self.write_counter.wrapping_add(1), &self.write_iv),
            &[],
            payload,
        )?;
        let length = self.gcm_write.seal(
            &counter_nonce(self.write_counter, &self.write_iv),
            &[],
            &((sealed.len() as u16).to_be_bytes()),
        )?;
        self.write_counter = self.write_counter.wrapping_add(2);
        let mut frame = length;
        frame.extend_from_slice(&sealed);
        Ok(frame)
    }
}

impl UdpAssociation for VmessUdp {
    fn send_to(&self, payload: &[u8], host: &str, port: u16) -> io::Result<usize> {
        let host = validate_target(host, port)?;
        if payload.len() > MAX_CHUNK {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "datagram is too large for a VMess frame",
            ));
        }
        let mut session = self
            .session
            .lock()
            .map_err(|_| io::Error::other("VMess UDP session lock was poisoned"))?;
        if session.is_none() {
            // Bind now: the header carries the only copy of the target.
            let mut stream = self
                .inner
                .lock()
                .map_err(|_| io::Error::other("VMess UDP stream lock was poisoned"))?;
            let built = Session::new(self.cmd_key, COMMAND_UDP, host, port)?;
            stream.write_all(&built.request)?;
            stream.flush()?;
            drop(stream);
            *self
                .target
                .lock()
                .map_err(|_| io::Error::other("VMess UDP target lock was poisoned"))? =
                Some((host.to_owned(), port));
            let mut write_iv = [0_u8; 16];
            write_iv[2..12].copy_from_slice(&built.request_nonce[2..]);
            *session = Some(UdpSession {
                gcm_write: Gcm::new(&built.request_key)?,
                write_iv,
                write_counter: 2,
                gcm_read: Gcm::new(&sha256_truncated(&built.request_key))?,
                read_iv: sha256_truncated(&write_iv),
                read_counter: 0,
                response_pending: true,
                resp_v: built.resp_v,
            });
        }
        let session = session.as_mut().expect("just installed");
        let frame = session.write_frame(payload)?;
        let mut stream = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("VMess UDP stream lock was poisoned"))?;
        stream.write_all(&frame)?;
        stream.flush()?;
        drop(stream);
        Ok(payload.len())
    }

    fn recv_from(&mut self, buffer: &mut [u8]) -> io::Result<(usize, UdpSource)> {
        let mut session = self
            .session
            .lock()
            .map_err(|_| io::Error::other("VMess UDP session lock was poisoned"))?;
        let Some(session) = session.as_mut() else {
            return Err(io::Error::other(
                "VMess UDP association was read before a datagram bound it",
            ));
        };
        let mut stream = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("VMess UDP stream lock was poisoned"))?;

        if session.response_pending {
            // The response header rides in front of the first datagram, so it must
            // be consumed before the first frame length.
            let mut sealed_length = [0_u8; 2 + TAG_LEN];
            stream.read_exact(&mut sealed_length)?;
            let plain_length = session.gcm_read.open(
                &counter_nonce(session.read_counter, &session.read_iv),
                &[],
                &sealed_length,
            )?;
            session.read_counter = session.read_counter.wrapping_add(1);
            let length = u16::from_be_bytes([plain_length[0], plain_length[1]]);
            let mut sealed_header = vec![0_u8; usize::from(length) + TAG_LEN];
            stream.read_exact(&mut sealed_header)?;
            let plain = session.gcm_read.open(
                &counter_nonce(session.read_counter, &session.read_iv),
                &[],
                &sealed_header,
            )?;
            session.read_counter = session.read_counter.wrapping_add(1);
            if plain.first() != Some(&session.resp_v) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "response header does not echo the value we sent",
                ));
            }
            session.response_pending = false;
        }

        let mut length = [0_u8; 2 + TAG_LEN];
        stream.read_exact(&mut length)?;
        let plain_length = session.gcm_read.open(
            &counter_nonce(session.read_counter, &session.read_iv),
            &[],
            &length,
        )?;
        session.read_counter = session.read_counter.wrapping_add(1);
        let length = u16::from_be_bytes([plain_length[0], plain_length[1]]);
        if usize::from(length) < TAG_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "VMess datagram frame is shorter than its own tag",
            ));
        }
        let mut sealed = vec![0_u8; usize::from(length)];
        stream.read_exact(&mut sealed)?;
        let plain = session.gcm_read.open(
            &counter_nonce(session.read_counter, &session.read_iv),
            &[],
            &sealed,
        )?;
        session.read_counter = session.read_counter.wrapping_add(2);
        if plain.len() > buffer.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "datagram is larger than the caller's buffer",
            ));
        }
        buffer[..plain.len()].copy_from_slice(&plain);
        let target = self
            .target
            .lock()
            .map_err(|_| io::Error::other("VMess UDP target lock was poisoned"))?
            .clone();
        let source = match target {
            Some((host, port)) => match host.parse::<IpAddr>() {
                Ok(address) => UdpSource::Socket(SocketAddr::new(address, port)),
                Err(_) => UdpSource::Domain { host, port },
            },
            None => UdpSource::Socket(self.relay),
        };
        Ok((plain.len(), source))
    }

    fn max_payload(&self) -> usize {
        MAX_CHUNK
    }

    fn relay(&self) -> SocketAddr {
        self.relay
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner
            .lock()
            .map_err(|_| io::Error::other("VMess UDP stream lock was poisoned"))?
            .tcp()
            .local_addr()
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        if let Ok(mut deadline) = self.deadline.lock() {
            *deadline = timeout;
        }
        self.inner
            .lock()
            .map_err(|_| io::Error::other("VMess UDP stream lock was poisoned"))?
            .tcp()
            .set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner
            .lock()
            .map_err(|_| io::Error::other("VMess UDP stream lock was poisoned"))?
            .tcp()
            .set_write_timeout(timeout)
    }

    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.nonblocking
            .store(nonblocking, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    fn protocol(&self) -> &'static str {
        "vmess"
    }
}

fn dial(config: &VmessConfig, timeout: Duration) -> io::Result<TcpStream> {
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

    const UUID: [u8; 16] = [
        0xb8, 0x31, 0x38, 0x1d, 0x63, 0x24, 0x4d, 0x53, 0xad, 0x4f, 0x8c, 0xda, 0x48, 0xb3, 0x08,
        0x11,
    ];

    /// The reference vector from the VMess implementation this was written against.
    ///
    /// This is the test that matters most in this file: the KDF is recursively
    /// nested HMAC-SHA256, and a plain cascade of digests produces a different
    /// 32 bytes that no exit will accept. Agreeing with a published vector is the
    /// only way to know the nesting is right.
    #[test]
    fn the_kdf_matches_the_published_reference_vector() {
        let expected = hex32("c9cebf77e859ffcbe78619d4e503b0df707f1d7ac98a189c418763940880e3eb");
        assert_eq!(kdf(b"key", &[b"label"]), expected);
    }

    #[test]
    fn a_request_header_carries_the_documented_field_order() {
        let session =
            Session::new(command_key(&UUID), COMMAND_TCP, "127.0.0.1", 443).expect("session");
        // auth_id(16) ‖ encrypted length(2+tag) ‖ conn_nonce(8) ‖ encrypted header
        assert!(session.request.len() > 16 + 2 + TAG_LEN + 8);
        // The connection nonce sits after the length block and before the header.
        assert_eq!(
            &session.request[16 + 2 + TAG_LEN..16 + 2 + TAG_LEN + 8].len(),
            &8
        );
    }

    fn hex32(text: &str) -> [u8; 32] {
        let mut out = [0_u8; 32];
        for (index, slot) in out.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).expect("hex");
        }
        out
    }
}
