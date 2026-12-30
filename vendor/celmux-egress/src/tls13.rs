//! A minimal TLS 1.3 client.
//!
//! rustls cannot serve REALITY: REALITY authenticates by sealing a record into the
//! ClientHello's `session_id`, and rustls does not let a caller set that field or
//! shape the rest of the hello. Everything here exists for that one requirement.
//!
//! Scope is deliberately narrow - the three suites Chrome's hello offers (`AES-128-GCM`,
//! `AES-256-GCM`, `ChaCha20-Poly1305`), two groups (X25519 and P-256), no PSK, no
//! resumption, no client certificate, no early data. A smaller surface means fewer
//! places to be subtly wrong about a security protocol.
//!
//! One exchange beyond the plain handshake is implemented because servers ask for it
//! unprompted: the HelloRetryRequest. A server that cannot use any key share the first
//! hello carried answers with one, and a client that reads that answer as a ServerHello
//! reports a malformed message against a server that is behaving correctly.
//!
//! The primitives are not reimplemented: HKDF, AES-GCM, X25519, P-256, SHA-256/SHA-384
//! and HMAC all come from their crates. What is written here is the framing and the key
//! schedule, which is exactly where TLS 1.3 differs from everything else - and the
//! schedule is unforgiving. Three details in it are easy to get wrong and fail as "bad
//! record MAC" with no hint which step was wrong:
//!
//! - `HkdfLabel` starts with the **output length** as a big-endian u16. Omitting it
//!   produces a well-formed HKDF call and a completely different key.
//! - `Derive-Secret` hashes the transcript first; the hash is the context.
//! - The handshake secret is `HKDF-Extract(salt=derived, ikm=ECDHE)`, not an expand.

use std::io::{self, Read, Write};

use aes_gcm::aead::Aead as _;
use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit};
use hkdf::Hkdf;
// `KeyInit` is `digest::KeyInit`, re-exported by both `aes-gcm` and `hmac`;
// importing it once covers both.
use hmac::{Hmac, Mac};
use p256::elliptic_curve::sec1::ToSec1Point as _;
use sha2::{Digest as _, Sha256, Sha384};
use x25519_dalek::{PublicKey, StaticSecret};

const TLS_AES_128_GCM_SHA256: u16 = 0x1301;
const TLS_AES_256_GCM_SHA384: u16 = 0x1302;
const TLS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;

/// The hash a suite's key schedule runs on.
///
/// TLS 1.3 ties the hash to the suite rather than to the handshake: `0x1301` and `0x1303`
/// run on SHA-256, `0x1302` on SHA-384. Secret widths, the transcript, and the Finished
/// MAC all follow from here, so this is the single parameter the whole schedule threads
/// through.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Hash {
    Sha256,
    Sha384,
}

impl Hash {
    fn len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            // SHA-384 is SHA-512's state truncated to 48 bytes, so its secrets are
            // neither 32 nor 64 bytes long.
            Self::Sha384 => 48,
        }
    }

    fn digest(self, bytes: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(bytes).to_vec(),
            Self::Sha384 => Sha384::digest(bytes).to_vec(),
        }
    }
}

/// The handshake transcript.
///
/// It cannot be started when the ClientHello is built: RFC 8446 hashes *every* handshake
/// message with the negotiated suite's hash, including the hello that went out before the
/// suite was chosen. So the running hash is created once ServerHello names the cipher,
/// and the buffered hello joins it then.
#[derive(Clone, Debug)]
enum Transcript {
    Sha256(Sha256),
    Sha384(Sha384),
}

impl Transcript {
    fn new(hash: Hash) -> Self {
        match hash {
            Hash::Sha256 => Self::Sha256(Sha256::new()),
            Hash::Sha384 => Self::Sha384(Sha384::new()),
        }
    }

    fn update(&mut self, bytes: &[u8]) {
        match self {
            Self::Sha256(hasher) => hasher.update(bytes),
            Self::Sha384(hasher) => hasher.update(bytes),
        }
    }

    /// The digest as it stands, leaving the running state usable - the schedule needs the
    /// same transcript at several points, and it keeps growing between them.
    fn finalize(&self) -> Vec<u8> {
        match self {
            Self::Sha256(hasher) => hasher.clone().finalize().to_vec(),
            Self::Sha384(hasher) => hasher.clone().finalize().to_vec(),
        }
    }
}

/// Which record protection and which hash the negotiated suite selects.
///
/// The suite fixes three things: the AEAD, its key length, and - through [`Suite::hash`] -
/// the entire key schedule. `0x1302` is not "AES with a bigger key": it runs on SHA-384,
/// so the transcript hash, every derived secret and the Finished MAC are a different
/// width. The ClientHello this client sends is Chrome's byte for byte, so it offers
/// `0x1302` and the server is free to pick it; refusing it turns a working exit into a
/// handshake that fails for no visible reason.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Suite {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl Suite {
    fn from_id(id: u16) -> io::Result<Self> {
        match id {
            TLS_AES_128_GCM_SHA256 => Ok(Self::Aes128Gcm),
            TLS_AES_256_GCM_SHA384 => Ok(Self::Aes256Gcm),
            TLS_CHACHA20_POLY1305_SHA256 => Ok(Self::ChaCha20Poly1305),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("server chose an unsupported cipher suite {other:#06x}"),
            )),
        }
    }

    fn hash(self) -> Hash {
        match self {
            Self::Aes128Gcm | Self::ChaCha20Poly1305 => Hash::Sha256,
            Self::Aes256Gcm => Hash::Sha384,
        }
    }

    fn hash_len(self) -> usize {
        self.hash().len()
    }

    fn key_len(self) -> usize {
        match self {
            // AES-256-GCM and ChaCha20-Poly1305 take a 256-bit key; AES-128-GCM a 128-bit one.
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }
}
const GROUP_SECP256R1: u16 = 0x0017;
const GROUP_X25519: u16 = 0x001D;

const EXT_KEY_SHARE: u16 = 0x0033;
const EXT_COOKIE: u16 = 0x002C;

/// The `random` a ServerHello carries when it is really a HelloRetryRequest: SHA-256 of
/// the ASCII string "HelloRetryRequest" (RFC 8446 §4.1.3).
///
/// A server that cannot use any of the key shares it was offered answers with this
/// instead of a ServerHello - there is no separate message type. Reading it as a
/// ServerHello yields a "malformed ServerHello" error against a server that did
/// nothing wrong, which is exactly what this client used to do.
const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// The handshake type of `message_hash`, the stand-in for ClientHello1 in a transcript
/// that took a retry. It is not a message any peer sends; RFC 8446 reserves the number
/// for exactly this use.
const HANDSHAKE_MESSAGE_HASH: u8 = 0xFE;

const RECORD_CHANGE_CIPHER_SPEC: u8 = 20;
const RECORD_ALERT: u8 = 21;
const RECORD_HANDSHAKE: u8 = 22;
const RECORD_APPLICATION: u8 = 23;

#[allow(dead_code)] // 客户端构造 hello，不由本模块解析
const HANDSHAKE_CLIENT_HELLO: u8 = 1;
const HANDSHAKE_SERVER_HELLO: u8 = 2;
#[allow(dead_code)] // 收到即跳过，只进 transcript
const HANDSHAKE_ENCRYPTED_EXTENSIONS: u8 = 8;
const HANDSHAKE_CERTIFICATE: u8 = 11;
#[allow(dead_code)] // 收到即跳过；REALITY 用证书签名做 HMAC 验证，走另一条路
const HANDSHAKE_CERTIFICATE_VERIFY: u8 = 15;
const HANDSHAKE_FINISHED: u8 = 20;

const VERSION_TLS12: u16 = 0x0303;
/// Legacy record version for the initial ClientHello only; see `handshake_record`.
const VERSION_TLS10: u16 = 0x0301;

const TAG_LEN: usize = 16;

/// `HKDF-Expand-Label` as RFC 8446 defines it.
///
/// The label structure begins with the output length. Leaving that out still
/// produces a valid HKDF expansion - just not the one TLS expects - so the mistake
/// surfaces much later as a record that will not decrypt.
///
/// The hash is a branch rather than a parameter because `Hkdf<Sha256>` and
/// `Hkdf<Sha384>` are distinct types; both arms do exactly the same thing to their own
/// type, which is the whole of the difference between the two schedules here.
fn expand_label(
    hash: Hash,
    secret: &[u8],
    text: &str,
    context: &[u8],
    length: usize,
) -> io::Result<Vec<u8>> {
    let full = format!("tls13 {text}");
    let mut info = Vec::with_capacity(4 + full.len() + context.len());
    info.extend_from_slice(&(length as u16).to_be_bytes());
    info.push(full.len() as u8);
    info.extend_from_slice(full.as_bytes());
    info.push(context.len() as u8);
    info.extend_from_slice(context);

    let mut out = vec![0_u8; length];
    match hash {
        Hash::Sha256 => Hkdf::<Sha256>::from_prk(secret)
            .map_err(|_| io::Error::other("traffic secret has the wrong length"))?
            .expand(&info, &mut out)
            .map_err(|_| io::Error::other("HKDF-Expand-Label failed"))?,
        Hash::Sha384 => Hkdf::<Sha384>::from_prk(secret)
            .map_err(|_| io::Error::other("traffic secret has the wrong length"))?
            .expand(&info, &mut out)
            .map_err(|_| io::Error::other("HKDF-Expand-Label failed"))?,
    }
    Ok(out)
}

/// `HKDF-Extract`, returning the PRK. Its width is the hash's, so the caller cannot
/// assume 32 bytes any more: a SHA-384 handshake extracts a 48-byte secret here.
fn extract(hash: Hash, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    match hash {
        Hash::Sha256 => Hkdf::<Sha256>::extract(Some(salt), ikm).0.to_vec(),
        Hash::Sha384 => Hkdf::<Sha384>::extract(Some(salt), ikm).0.to_vec(),
    }
}

/// `Derive-Secret`, taking the transcript **hash**, not the transcript.
///
/// RFC 8446 writes this as `Derive-Secret(Secret, Label, Messages)` where the
/// context is `Hash(Messages)`. The rolling hasher here already yields that digest,
/// so hashing inside this function would hash twice and produce a schedule that is
/// self-consistent but wrong - every record then fails to authenticate with no hint
/// which step diverged. Callers holding raw messages must hash first.
fn derive_secret(
    hash: Hash,
    secret: &[u8],
    text: &str,
    transcript_hash: &[u8],
) -> io::Result<Vec<u8>> {
    expand_label(hash, secret, text, transcript_hash, hash.len())
}

/// `Hash("")`, the context `Derive-Secret` uses when it names no messages.
fn empty_hash(hash: Hash) -> Vec<u8> {
    hash.digest(&[])
}

/// The all-zero string of the hash's width, which stands in for "no PSK" and for the
/// IKM of the master-secret extract.
fn zeros(hash: Hash) -> Vec<u8> {
    vec![0_u8; hash.len()]
}

/// The five-byte TLSCiphertext header, which doubles as the AEAD's additional data.
fn record_header(ciphertext_len: usize) -> [u8; 5] {
    let mut header = [0_u8; 5];
    header[0] = RECORD_APPLICATION;
    header[1..3].copy_from_slice(&VERSION_TLS12.to_be_bytes());
    header[3..5].copy_from_slice(&(ciphertext_len as u16).to_be_bytes());
    header
}

/// The AEAD a record is protected with. Each variant is boxed: the ChaCha one is much
/// larger than the AES ones, and this struct is held per direction.
#[derive(Debug)]
enum Aead {
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
    ChaCha(Box<chacha20poly1305::ChaCha20Poly1305>),
}

impl Aead {
    fn new(suite: Suite, key: &[u8]) -> io::Result<Self> {
        match suite {
            Suite::Aes128Gcm => Aes128Gcm::new_from_slice(key)
                .map(|cipher| Self::Aes128(Box::new(cipher)))
                .map_err(|_| io::Error::other("traffic key has the wrong length")),
            Suite::Aes256Gcm => Aes256Gcm::new_from_slice(key)
                .map(|cipher| Self::Aes256(Box::new(cipher)))
                .map_err(|_| io::Error::other("traffic key has the wrong length")),
            Suite::ChaCha20Poly1305 => chacha20poly1305::ChaCha20Poly1305::new_from_slice(key)
                .map(|cipher| Self::ChaCha(Box::new(cipher)))
                .map_err(|_| io::Error::other("traffic key has the wrong length")),
        }
    }

    fn encrypt(&self, nonce: &[u8; 12], plain: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
        match self {
            Self::Aes128(cipher) => cipher
                .encrypt(
                    &aes_gcm::Nonce::from(*nonce),
                    aes_gcm::aead::Payload { msg: plain, aad },
                )
                .ok(),
            Self::Aes256(cipher) => cipher
                .encrypt(
                    &aes_gcm::Nonce::from(*nonce),
                    aes_gcm::aead::Payload { msg: plain, aad },
                )
                .ok(),
            Self::ChaCha(cipher) => cipher
                .encrypt(
                    &(*nonce).into(),
                    chacha20poly1305::aead::Payload { msg: plain, aad },
                )
                .ok(),
        }
    }

    fn decrypt(&self, nonce: &[u8; 12], body: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
        match self {
            Self::Aes128(cipher) => cipher
                .decrypt(
                    &aes_gcm::Nonce::from(*nonce),
                    aes_gcm::aead::Payload { msg: body, aad },
                )
                .ok(),
            Self::Aes256(cipher) => cipher
                .decrypt(
                    &aes_gcm::Nonce::from(*nonce),
                    aes_gcm::aead::Payload { msg: body, aad },
                )
                .ok(),
            Self::ChaCha(cipher) => cipher
                .decrypt(
                    &(*nonce).into(),
                    chacha20poly1305::aead::Payload { msg: body, aad },
                )
                .ok(),
        }
    }
}

/// One direction's record protection.
#[derive(Debug)]
struct RecordKeys {
    cipher: Aead,
    iv: [u8; 12],
    sequence: u64,
}

impl RecordKeys {
    fn from_secret(secret: &[u8], suite: Suite) -> io::Result<Self> {
        let hash = suite.hash();
        let key = expand_label(hash, secret, "key", &[], suite.key_len())?;
        let iv_bytes = expand_label(hash, secret, "iv", &[], 12)?;
        let mut iv = [0_u8; 12];
        iv.copy_from_slice(&iv_bytes);
        let cipher = Aead::new(suite, &key)?;
        Ok(Self {
            cipher,
            iv,
            sequence: 0,
        })
    }

    /// The per-record nonce: the static IV with the sequence number XORed into the
    /// low eight bytes, big-endian.
    fn nonce(&self) -> [u8; 12] {
        let mut nonce = self.iv;
        let sequence = self.sequence.to_be_bytes();
        for (index, byte) in sequence.iter().enumerate() {
            nonce[4 + index] ^= byte;
        }
        nonce
    }

    fn seal(&mut self, inner_type: u8, payload: &[u8]) -> io::Result<Vec<u8>> {
        let mut plain = Vec::with_capacity(1 + payload.len());
        plain.extend_from_slice(payload);
        plain.push(inner_type);
        // RFC 8446 5.2: the additional data is the whole TLSCiphertext header,
        // length included - five bytes, not three. The length is the ciphertext's,
        // which is the inner plaintext plus the tag.
        let header = record_header(plain.len() + TAG_LEN);
        let sealed = self
            .cipher
            .encrypt(&self.nonce(), &plain, &header)
            .ok_or_else(|| io::Error::other("record sealing failed"))?;
        self.sequence = self.sequence.wrapping_add(1);
        let mut record = header.to_vec();
        record.extend_from_slice(&sealed);
        Ok(record)
    }

    /// Open a record body (header already consumed).
    fn open(&mut self, body: &[u8]) -> io::Result<(u8, Vec<u8>)> {
        if body.len() < TAG_LEN + 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "encrypted record is too short",
            ));
        }
        let plain = self
            .cipher
            .decrypt(&self.nonce(), body, &record_header(body.len()))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "record failed authentication: the key schedule or the handshake transcript differs",
                )
            })?;
        self.sequence = self.sequence.wrapping_add(1);
        // TLS 1.3 puts the real content type *last*, after any zero padding: scan
        // from the end for the first non-zero byte. Reading from the front would
        // take a content byte for the type and truncate every payload that happens
        // to start with zero.
        let type_at = plain.iter().rposition(|byte| *byte != 0).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "decrypted record is all padding",
            )
        })?;
        Ok((plain[type_at], plain[..type_at].to_vec()))
    }
}

/// Fresh bytes from the OS.
///
/// Reported rather than swallowed: a key share built without entropy is not a share.
fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0_u8; N];
    getrandom::getrandom(&mut bytes)
        .map_err(|error| io::Error::other(format!("no randomness: {error}")))?;
    Ok(bytes)
}

/// A group's name, for an error a reader can act on. The number is what the wire
/// carries, so it is kept alongside the name.
fn group_name(group: u16) -> String {
    let name = match group {
        GROUP_X25519 => "x25519",
        GROUP_SECP256R1 => "secp256r1",
        0x0018 => "secp384r1",
        0x0019 => "secp521r1",
        0x001E => "x448",
        0x0100 => "ffdhe2048",
        other => return format!("group {other:#06x}"),
    };
    format!("{name} ({group:#06x})")
}

/// One group's key share: the public bytes the hello carries, and the private half the
/// handshake needs if the server chooses that group.
#[derive(Debug)]
struct KeyShare {
    group: u16,
    /// As the hello writes it: 32 bytes for X25519, the 65-byte uncompressed SEC1 point
    /// for P-256 (`0x04 ‖ x ‖ y`).
    public: Vec<u8>,
    secret: ShareSecret,
}

#[derive(Debug)]
enum ShareSecret {
    X25519([u8; 32]),
    P256(Box<p256::SecretKey>),
}

impl KeyShare {
    fn x25519(secret: [u8; 32]) -> Self {
        let public = PublicKey::from(&StaticSecret::from(secret))
            .to_bytes()
            .to_vec();
        Self {
            group: GROUP_X25519,
            public,
            secret: ShareSecret::X25519(secret),
        }
    }

    fn secp256r1() -> io::Result<Self> {
        // `from_slice` rejects a value at or above the curve order, which a uniform
        // 256-bit draw is with probability about 2^-32. Drawing again makes that
        // negligible, and unlike a retry loop it cannot spin.
        let secret = match p256::SecretKey::from_slice(&random::<32>()?) {
            Ok(secret) => secret,
            Err(_) => p256::SecretKey::from_slice(&random::<32>()?).map_err(|_| {
                io::Error::other("two P-256 scalars in a row were outside the curve order")
            })?,
        };
        let public = secret.public_key().to_sec1_point(false).as_bytes().to_vec();
        Ok(Self {
            group: GROUP_SECP256R1,
            public,
            secret: ShareSecret::P256(Box::new(secret)),
        })
    }

    /// The ECDHE shared secret against the server's share.
    ///
    /// Both groups produce a bare x coordinate, 32 bytes, and TLS takes it as-is - which
    /// is why the two arms differ in how they get there and not in what they return.
    fn agree(&self, server_public: &[u8]) -> io::Result<Vec<u8>> {
        match &self.secret {
            ShareSecret::X25519(secret) => {
                let peer: [u8; 32] = server_public.try_into().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "an {} key share is 32 bytes, not {}",
                            group_name(GROUP_X25519),
                            server_public.len()
                        ),
                    )
                })?;
                Ok(StaticSecret::from(*secret)
                    .diffie_hellman(&PublicKey::from(peer))
                    .to_bytes()
                    .to_vec())
            }
            ShareSecret::P256(secret) => {
                // SEC1, not raw: the server sends the same uncompressed point form this
                // client sends, `0x04` followed by x and y.
                let peer = p256::PublicKey::from_sec1_bytes(server_public).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "the server's {} key share is not a point on the curve ({} bytes)",
                            group_name(GROUP_SECP256R1),
                            server_public.len()
                        ),
                    )
                })?;
                let shared =
                    p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
                Ok(shared.raw_secret_bytes().to_vec())
            }
        }
    }
}

/// The key shares a ClientHello offers, with the private halves the handshake needs.
///
/// More than one group because the choice is the server's: a server configured to prefer
/// P-256 answers a hello that shares only X25519 with a HelloRetryRequest, and that costs
/// a whole extra round trip before the handshake starts - on a link whose first flight
/// has already paid for a TCP and a TLS round trip, that is the difference between a
/// session that opens and one that times out. Offering a share for each group removes it.
///
/// X25519 comes first because that is the order Chrome offers them in, and this hello
/// exists to look like a browser's.
#[derive(Debug)]
pub struct KeyShares {
    shares: Vec<KeyShare>,
}

impl KeyShares {
    /// The shares a first ClientHello offers: X25519, whose private half REALITY also
    /// derives its own keys from, and a fresh P-256 share.
    pub fn new(x25519_secret: [u8; 32]) -> io::Result<Self> {
        Ok(Self {
            shares: vec![KeyShare::x25519(x25519_secret), KeyShare::secp256r1()?],
        })
    }

    /// A single share for one group, from a key pair that has never been on the wire.
    ///
    /// This is what answers a HelloRetryRequest: RFC 8446 has the second hello carry
    /// exactly one share, for the group the server named. It is also how a test produces
    /// a hello that provokes one, which is the only way to exercise the retry against a
    /// real server.
    pub fn only(group: u16) -> io::Result<Self> {
        let share = match group {
            GROUP_X25519 => KeyShare::x25519(random()?),
            GROUP_SECP256R1 => KeyShare::secp256r1()?,
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "{} is not a group this client implements (x25519 and secp256r1 are)",
                        group_name(other)
                    ),
                ));
            }
        };
        Ok(Self {
            shares: vec![share],
        })
    }

    /// The shares in the order the hello lists them.
    pub fn offers(&self) -> impl Iterator<Item = (u16, &[u8])> {
        self.shares
            .iter()
            .map(|share| (share.group, share.public.as_slice()))
    }

    /// The ECDHE shared secret under the group the server picked.
    ///
    /// An error rather than a guess when the group was never offered: the server is
    /// required to choose from that list, and the message names the group it asked for
    /// instead of leaving a reader to decode a hex id.
    fn shared_secret(&self, group: u16, server_public: &[u8]) -> io::Result<Vec<u8>> {
        self.shares
            .iter()
            .find(|share| share.group == group)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "the server chose {}, which this hello did not offer",
                        group_name(group)
                    ),
                )
            })?
            .agree(server_public)
    }
}

/// `message_hash`, the stand-in for ClientHello1 in a transcript that took a retry:
/// `0xfe ‖ u24(len) ‖ Hash(ClientHello1)` (RFC 8446 §4.4.1).
///
/// A retry cannot just append: ClientHello1 went out before the suite - and so the hash -
/// was known, and by the time the transcript is built the hello's own bytes are the only
/// record of it. Hashing it here gives the server the same view it has, because it
/// applied the same rewrite to the hello it received.
///
/// The length field is the **digest's** length, not zero. RFC 8446's pseudo-struct writes
/// `uint24 length = 0` there, but the synthetic message is the one message whose header
/// every implementation fills in for real - OpenSSL's `create_synthetic_message_hash`
/// writes `synmsg[3] = hashlen`, Go writes the same three bytes - and a server that
/// writes 32 where this client writes 0 hashes a different transcript, derives different
/// handshake keys, and fails every record afterwards with no hint why.
fn message_hash(hash: Hash, client_hello: &[u8]) -> Vec<u8> {
    let digest = hash.digest(client_hello);
    let mut out = Vec::with_capacity(4 + digest.len());
    out.push(HANDSHAKE_MESSAGE_HASH);
    let length = digest.len();
    out.extend_from_slice(&[(length >> 16) as u8, (length >> 8) as u8, length as u8]);
    out.extend_from_slice(&digest);
    out
}

/// Rebuilds the ClientHello that answers a HelloRetryRequest.
///
/// The second hello may differ from the first only in its key share, the cookie it
/// echoes, and its padding (RFC 8446 §4.1.2) - so it cannot be patched in place: a
/// different share changes lengths. Its shape also belongs to whoever built the first
/// one, which here is `reality_transport`, whose REALITY seal sits in the session id and
/// must survive unchanged. So the caller hands over a builder, and tls13 hands it the new
/// shares and the cookie.
///
/// `Send` because the client outlives the handshake inside a stream that moves between
/// threads, and the builder travels with it.
pub type HelloRebuilder = Box<dyn FnMut(&KeyShares, Option<&[u8]>) -> io::Result<Vec<u8>> + Send>;

/// A TLS 1.3 client whose ClientHello the caller supplies.
pub struct Tls13 {
    /// The shares the current hello offered, with their private halves. Replaced whole
    /// when a retry asks for another group.
    shares: KeyShares,
    /// The ClientHello exactly as it went on the wire. It is buffered rather than hashed
    /// into the transcript here because the transcript's hash is not known yet: RFC 8446
    /// hashes every message with the hash of the suite the server eventually picks, the
    /// ClientHello included, so the hello has to wait for ServerHello's cipher.
    hello: Vec<u8>,
    /// The running transcript, absent until ServerHello fixes its hash.
    transcript: Option<Transcript>,
    /// Builds the retry hello; see [`HelloRebuilder`].
    rebuild: HelloRebuilder,
    handshake: Option<HandshakeKeys>,
    client_app: Option<RecordKeys>,
    server_app: Option<RecordKeys>,
    pending: Vec<u8>,
    handshake_buffer: Vec<u8>,
    certificate: Vec<u8>,
    retried: bool,
    established: bool,
}

/// Written by hand rather than derived because [`HelloRebuilder`] is a closure, and a
/// closure has nothing to print.
impl std::fmt::Debug for Tls13 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Tls13")
            .field("shares", &self.shares)
            .field("hello", &self.hello.len())
            .field("handshake", &self.handshake)
            .field("retried", &self.retried)
            .field("established", &self.established)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct HandshakeKeys {
    /// The suite the server picked here, which also decides the application keys derived
    /// later in the middle of the Finished exchange.
    suite: Suite,
    client: RecordKeys,
    server: RecordKeys,
    client_finished: Vec<u8>,
    server_finished: Vec<u8>,
    handshake_secret: Vec<u8>,
}

impl Tls13 {
    /// Start a handshake from a ClientHello that has already been built and sent.
    #[must_use]
    pub fn new(hello: &[u8], shares: KeyShares, rebuild: HelloRebuilder) -> Self {
        Self {
            shares,
            hello: hello.to_vec(),
            transcript: None,
            rebuild,
            handshake: None,
            client_app: None,
            server_app: None,
            pending: Vec::new(),
            handshake_buffer: Vec::new(),
            certificate: Vec::new(),
            retried: false,
            established: false,
        }
    }

    #[must_use]
    pub fn is_established(&self) -> bool {
        self.established
    }

    /// Whether a HelloRetryRequest was answered before the handshake went through.
    ///
    /// Worth reporting because the retry hello is the one place a caller's own bytes are
    /// rebuilt under it: a REALITY seal covers the hello it was computed over, so a
    /// handshake that took a retry is one whose seal a REALITY server may no longer
    /// open - it would answer with its decoy site, which the certificate check catches
    /// but cannot name.
    #[must_use]
    pub fn retried(&self) -> bool {
        self.retried
    }

    /// The server's leaf certificate, once the handshake has carried it.
    #[must_use]
    pub fn certificate(&self) -> &[u8] {
        &self.certificate
    }

    /// The handshake transcript hash, for REALITY's certificate check.
    ///
    /// `None` until ServerHello has been read: before that the suite is unknown, so the
    /// hash is unknown, so there is no transcript to report.
    #[must_use]
    pub fn transcript_hash(&self) -> Option<Vec<u8>> {
        self.transcript.as_ref().map(Transcript::finalize)
    }

    /// Feed one whole handshake message to the transcript.
    ///
    /// An error rather than a panic when the transcript is missing: the only way to get
    /// here is a record that arrived before the ServerHello that would have created it.
    fn transcript_update(&mut self, message: &[u8]) -> io::Result<()> {
        self.transcript
            .as_mut()
            .ok_or_else(|| io::Error::other("handshake message before the suite was negotiated"))?
            .update(message);
        Ok(())
    }

    /// Run the handshake to completion.
    pub fn handshake<S: Read + Write>(&mut self, stream: &mut S) -> io::Result<()> {
        while !self.established {
            let (kind, body) = read_record(stream)?;
            match kind {
                RECORD_CHANGE_CIPHER_SPEC => continue,
                RECORD_HANDSHAKE if self.handshake.is_none() => {
                    self.server_hello(stream, &body)?;
                }
                RECORD_APPLICATION => {
                    let keys = self
                        .handshake
                        .as_mut()
                        .ok_or_else(|| io::Error::other("encrypted record before keys exist"))?;
                    let (inner, payload) = keys.server.open(&body)?;
                    match inner {
                        RECORD_HANDSHAKE => self.encrypted_handshake(stream, &payload)?,
                        RECORD_APPLICATION => self.pending.extend_from_slice(&payload),
                        RECORD_ALERT => return Err(alert(&payload)),
                        _ => {}
                    }
                }
                RECORD_ALERT => return Err(alert(&body)),
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected record type {other}"),
                    ));
                }
            }
        }
        Ok(())
    }

    fn server_hello<S: Write>(&mut self, stream: &mut S, body: &[u8]) -> io::Result<()> {
        if body.len() < 4 || body[0] != HANDSHAKE_SERVER_HELLO {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected a ServerHello",
            ));
        }
        let length = u24(&body[1..4]);
        if body.len() < 4 + length {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ServerHello is truncated",
            ));
        }
        let hello = &body[4..4 + length];
        let message = &body[..4 + length];

        // legacy_version(2) random(32) session_id_len(1) session_id cipher(2)
        if hello.len() < 35 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ServerHello is too short",
            ));
        }
        let session_len = hello[34] as usize;
        let mut offset = 35 + session_len;
        if hello.len() < offset + 3 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ServerHello has no extensions",
            ));
        }
        // `offset` already points at the cipher suite: legacy_version(2) +
        // random(32) + session_id_len(1) + session_id(n).
        let cipher = u16::from_be_bytes([hello[offset], hello[offset + 1]]);
        // The ClientHello is Chrome's, so it offers 0x1301/0x1302/0x1303 and the server is
        // free to pick any of them. Refusing one it picked turns a working exit into
        // "handshake failed" for no reason a caller can see, so all three are implemented.
        let suite = Suite::from_id(cipher)?;
        let hash = suite.hash();
        // One compression method follows the cipher, then the extension block.
        let extensions_len = u16::from_be_bytes([hello[offset + 3], hello[offset + 4]]) as usize;
        offset += 5;
        let end = (offset + extensions_len).min(hello.len());
        // A HelloRetryRequest is a ServerHello with a fixed random and no key exchange, so
        // it arrives here and is told apart by that random alone.
        let retry_request = hello[2..34] == HELLO_RETRY_REQUEST_RANDOM;

        let mut server_share = None;
        let mut cookie = None;
        while offset + 4 <= end {
            let kind = u16::from_be_bytes([hello[offset], hello[offset + 1]]);
            let size = u16::from_be_bytes([hello[offset + 2], hello[offset + 3]]) as usize;
            offset += 4;
            if offset + size > end {
                break;
            }
            let data = &hello[offset..offset + size];
            // A ServerHello carries a single KeyShareEntry - group(2) ‖ key
            // length(2) ‖ key - with no list length in front. Only the ClientHello
            // wraps entries in a length-prefixed list; reading this the ClientHello
            // way shifts everything by two bytes and finds no key at all.
            //
            // A HelloRetryRequest's key_share is shorter than that: it names the group it
            // wants and carries no key, because the client is the one that will supply
            // one.
            if kind == EXT_KEY_SHARE && retry_request && data.len() >= 2 {
                server_share = Some((u16::from_be_bytes([data[0], data[1]]), &data[2..]));
            } else if kind == EXT_KEY_SHARE && !retry_request && data.len() >= 4 {
                let group = u16::from_be_bytes([data[0], data[1]]);
                let key_len = u16::from_be_bytes([data[2], data[3]]) as usize;
                if data.len() >= 4 + key_len {
                    server_share = Some((group, &data[4..4 + key_len]));
                }
            }
            // Only a retry carries a cookie, and it goes back to the server verbatim in
            // ClientHello2 so a stateless server can tell the second hello from a new one.
            if kind == EXT_COOKIE && retry_request {
                cookie = Some(data);
            }
            offset += size;
        }

        if retry_request {
            return self.hello_retry(
                stream,
                message,
                hash,
                server_share.map(|share| share.0),
                cookie,
            );
        }

        let (group, server_public) = server_share.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "ServerHello carries no key share",
            )
        })?;
        let shared = self.shares.shared_secret(group, server_public)?;

        // Only now can the transcript start: the cipher above decides its hash, and the
        // buffered ClientHello has to be hashed with that same function to match what the
        // server did with the hello it received.
        let mut transcript = match self.transcript.take() {
            // After a HelloRetryRequest the transcript already holds
            // `message_hash ‖ HRR ‖ ClientHello2` and this ServerHello only extends it.
            // Rebuilding it from `self.hello` here would drop both the retry messages and
            // the rewrite of ClientHello1, and every key derived below would be wrong.
            Some(existing) => existing,
            None => {
                let mut started = Transcript::new(hash);
                started.update(&self.hello);
                started
            }
        };
        transcript.update(message);
        // `c hs traffic` and `s hs traffic` cover ClientHello..ServerHello, which is
        // exactly what the transcript holds at this point.
        let through_server_hello = transcript.finalize();
        self.transcript = Some(transcript);

        // Key schedule for a handshake without a PSK. Every secret is as wide as the
        // suite's hash, and every extract/expand below runs on that hash too.
        let early = extract(hash, &zeros(hash), &zeros(hash));
        let derived = derive_secret(hash, &early, "derived", &empty_hash(hash))?;
        let handshake_secret = extract(hash, &derived, &shared);
        let client_secret = derive_secret(
            hash,
            &handshake_secret,
            "c hs traffic",
            &through_server_hello,
        )?;
        let server_secret = derive_secret(
            hash,
            &handshake_secret,
            "s hs traffic",
            &through_server_hello,
        )?;

        self.handshake = Some(HandshakeKeys {
            suite,
            client: RecordKeys::from_secret(&client_secret, suite)?,
            server: RecordKeys::from_secret(&server_secret, suite)?,
            client_finished: expand_label(hash, &client_secret, "finished", &[], suite.hash_len())?,
            server_finished: expand_label(hash, &server_secret, "finished", &[], suite.hash_len())?,
            handshake_secret,
        });
        Ok(())
    }

    /// Answer a HelloRetryRequest: one more ClientHello carrying the group it asked for.
    ///
    /// This is not a second handshake; it is the same one continued. The server could not
    /// use any share the first hello carried, so the client supplies one for the group it
    /// named and the exchange resumes where it left off - same suite, same session id,
    /// same everything except the key share and the echoed cookie. The transcript records
    /// that history as `message_hash ‖ HRR ‖ ClientHello2`, because the first hello has to
    /// stay hashed with a function it could not have known about.
    fn hello_retry<S: Write>(
        &mut self,
        stream: &mut S,
        hrr: &[u8],
        hash: Hash,
        group: Option<u16>,
        cookie: Option<&[u8]>,
    ) -> io::Result<()> {
        // RFC 8446 allows exactly one retry. A second one means the server is not
        // converging on a group, and honouring it would loop until the connection's
        // deadline with nothing said about why.
        if self.retried {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the server sent a second HelloRetryRequest",
            ));
        }
        let group = group.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "the HelloRetryRequest names no group, so there is no share to send",
            )
        })?;
        // A group this client cannot do is the one dead end worth naming: the handshake
        // cannot continue, and "no key share" would leave an operator guessing whether
        // the server or the client was the one at fault.
        let shares = KeyShares::only(group).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("the server's HelloRetryRequest cannot be answered: {error}"),
            )
        })?;
        let hello = (self.rebuild)(&shares, cookie)?;
        stream.write_all(&retry_record(&hello))?;
        stream.flush()?;

        // The suite is fixed and the hash with it: a HelloRetryRequest repeats the cipher
        // it selected, and `message_hash` has to be built with that same hash or the
        // server's own transcript rewrite will not match.
        let mut transcript = Transcript::new(hash);
        transcript.update(&message_hash(hash, &self.hello));
        transcript.update(hrr);
        transcript.update(&hello);
        self.transcript = Some(transcript);
        self.shares = shares;
        self.hello = hello;
        self.retried = true;
        Ok(())
    }

    fn encrypted_handshake<S: Write>(&mut self, stream: &mut S, payload: &[u8]) -> io::Result<()> {
        self.handshake_buffer.extend_from_slice(payload);
        loop {
            if self.handshake_buffer.len() < 4 {
                return Ok(());
            }
            let kind = self.handshake_buffer[0];
            let length = u24(&self.handshake_buffer[1..4]);
            if self.handshake_buffer.len() < 4 + length {
                return Ok(());
            }
            let message: Vec<u8> = self.handshake_buffer.drain(..4 + length).collect();
            let body = message[4..].to_vec();

            match kind {
                HANDSHAKE_CERTIFICATE => {
                    self.certificate = extract_leaf(&body)?;
                    self.transcript_update(&message)?;
                }
                HANDSHAKE_FINISHED => {
                    // The server's verify data covers the transcript *before* this
                    // message; ours covers the transcript including it.
                    let keys = self
                        .handshake
                        .as_mut()
                        .ok_or_else(|| io::Error::other("Finished before keys exist"))?;
                    let hash = keys.suite.hash();
                    // Separate field from `handshake`, so the two borrows can coexist.
                    let before = self
                        .transcript
                        .as_ref()
                        .ok_or_else(|| {
                            io::Error::other("Finished before the suite was negotiated")
                        })?
                        .finalize();
                    let expected = verify_data(hash, &keys.server_finished, &before);
                    if expected != body {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "the server's Finished did not verify",
                        ));
                    }
                    let transcript = self.transcript.as_mut().ok_or_else(|| {
                        io::Error::other("Finished before the suite was negotiated")
                    })?;
                    transcript.update(&message);
                    let ours = transcript.finalize();
                    let client_finished = handshake_message(
                        HANDSHAKE_FINISHED,
                        &verify_data(hash, &keys.client_finished, &ours),
                    );
                    transcript.update(&client_finished);
                    let record = keys.client.seal(RECORD_HANDSHAKE, &client_finished)?;
                    stream.write_all(&record)?;
                    stream.flush()?;

                    // Application keys cover the transcript through the server's
                    // Finished, which `ours` already captured.
                    let through = ours;
                    let derived =
                        derive_secret(hash, &keys.handshake_secret, "derived", &empty_hash(hash))?;
                    let master = extract(hash, &derived, &zeros(hash));
                    let client_app = derive_secret(hash, &master, "c ap traffic", &through)?;
                    let server_app = derive_secret(hash, &master, "s ap traffic", &through)?;
                    let suite = keys.suite;
                    self.client_app = Some(RecordKeys::from_secret(&client_app, suite)?);
                    self.server_app = Some(RecordKeys::from_secret(&server_app, suite)?);
                    self.established = true;
                    return Ok(());
                }
                // EncryptedExtensions and CertificateVerify carry nothing this
                // client needs beyond the transcript.
                _ => self.transcript_update(&message)?,
            }
        }
    }

    /// Read application data, decrypting as needed.
    pub fn read<S: Read>(&mut self, stream: &mut S, buffer: &mut [u8]) -> io::Result<usize> {
        if !self.pending.is_empty() {
            let taken = self.pending.len().min(buffer.len());
            buffer[..taken].copy_from_slice(&self.pending[..taken]);
            self.pending.drain(..taken);
            return Ok(taken);
        }
        loop {
            let (kind, body) = read_record(stream)?;
            match kind {
                RECORD_CHANGE_CIPHER_SPEC => continue,
                RECORD_APPLICATION => {
                    let keys = self
                        .server_app
                        .as_mut()
                        .ok_or_else(|| io::Error::other("read before the handshake finished"))?;
                    let (inner, payload) = keys.open(&body)?;
                    match inner {
                        RECORD_APPLICATION => {
                            let taken = payload.len().min(buffer.len());
                            buffer[..taken].copy_from_slice(&payload[..taken]);
                            if taken < payload.len() {
                                self.pending.extend_from_slice(&payload[taken..]);
                            }
                            return Ok(taken);
                        }
                        RECORD_ALERT => return Err(alert(&payload)),
                        // A post-handshake NewSessionTicket needs no action.
                        _ => continue,
                    }
                }
                RECORD_ALERT => return Err(alert(&body)),
                _ => continue,
            }
        }
    }

    /// Encrypt and write application data.
    pub fn write<S: Write>(&mut self, stream: &mut S, payload: &[u8]) -> io::Result<()> {
        let keys = self
            .client_app
            .as_mut()
            .ok_or_else(|| io::Error::other("write before the handshake finished"))?;
        let record = keys.seal(RECORD_APPLICATION, payload)?;
        stream.write_all(&record)?;
        stream.flush()
    }
}

/// The Finished MAC: HMAC over the transcript hash, keyed with the finished key.
///
/// The HMAC's own hash is the suite's, so a SHA-384 handshake produces 48 bytes of verify
/// data where a SHA-256 one produces 32 - a width the server checks.
fn verify_data(hash: Hash, key: &[u8], transcript: &[u8]) -> Vec<u8> {
    match hash {
        Hash::Sha256 => {
            let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key)
                .expect("HMAC accepts any key length");
            mac.update(transcript);
            mac.finalize().into_bytes().to_vec()
        }
        Hash::Sha384 => {
            let mut mac = <Hmac<Sha384> as KeyInit>::new_from_slice(key)
                .expect("HMAC accepts any key length");
            mac.update(transcript);
            mac.finalize().into_bytes().to_vec()
        }
    }
}

fn alert(body: &[u8]) -> io::Error {
    let level = body.first().copied().unwrap_or(0);
    let description = body.get(1).copied().unwrap_or(0);
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        format!("TLS alert level {level} description {description}"),
    )
}

fn u24(bytes: &[u8]) -> usize {
    ((bytes[0] as usize) << 16) | ((bytes[1] as usize) << 8) | bytes[2] as usize
}

fn read_record(stream: &mut impl Read) -> io::Result<(u8, Vec<u8>)> {
    let mut header = [0_u8; 5];
    stream.read_exact(&mut header)?;
    let length = u16::from_be_bytes([header[3], header[4]]);
    let mut body = vec![0_u8; usize::from(length)];
    stream.read_exact(&mut body)?;
    Ok((header[0], body))
}

/// Wrap a handshake message in its 4-byte header.
#[must_use]
pub fn handshake_message(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(kind);
    let length = body.len();
    out.extend_from_slice(&[(length >> 16) as u8, (length >> 8) as u8, length as u8]);
    out.extend_from_slice(body);
    out
}

/// Build a plaintext handshake record.
///
/// The record-layer version here is `0x0301` (TLS 1.0), not TLS 1.2 and not TLS
/// 1.3. RFC 8446 requires the *initial* ClientHello to use `0x0301` for
/// compatibility with middleboxes that predate TLS 1.3, and servers do check it: a
/// hello sent as `0x0303` is answered with `decode_error` by common TLS stacks.
/// Later records - and every encrypted one - use `0x0303`.
#[must_use]
pub fn handshake_record(payload: &[u8]) -> Vec<u8> {
    record(VERSION_TLS10, payload)
}

/// The record the retry hello goes out in.
///
/// `0x0301` is reserved for the *initial* ClientHello; RFC 8446 has every later record -
/// ClientHello2 included - carry `0x0303`. It reads like a cosmetic difference and is
/// not: a middlebox that rewrites or drops the retry sees the version it expects.
fn retry_record(payload: &[u8]) -> Vec<u8> {
    record(VERSION_TLS12, payload)
}

fn record(version: u16, payload: &[u8]) -> Vec<u8> {
    let mut record = Vec::with_capacity(5 + payload.len());
    record.push(RECORD_HANDSHAKE);
    record.extend_from_slice(&version.to_be_bytes());
    record.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    record.extend_from_slice(payload);
    record
}

fn extract_leaf(body: &[u8]) -> io::Result<Vec<u8>> {
    // certificate_request_context(1) ‖ list_length(3) ‖ [cert_length(3) ‖ cert]…
    let context_len = *body
        .first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Certificate message is empty"))?
        as usize;
    let mut offset = 1 + context_len + 3;
    if body.len() < offset + 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Certificate entry is truncated",
        ));
    }
    let cert_len = u24(&body[offset..offset + 3]);
    offset += 3;
    if body.len() < offset + cert_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Certificate bytes are truncated",
        ));
    }
    Ok(body[offset..offset + cert_len].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reality_transport::build_client_hello;

    /// Split a ClientHello into its session id and its extensions.
    fn client_hello_parts(hello: &[u8]) -> (Vec<u8>, Vec<(u16, Vec<u8>)>) {
        let body = &hello[4..];
        let session_len = body[34] as usize;
        let session_id = body[35..35 + session_len].to_vec();
        let mut offset = 35 + session_len;
        let suites = u16::from_be_bytes([body[offset], body[offset + 1]]) as usize;
        offset += 2 + suites;
        let compression = body[offset] as usize;
        offset += 1 + compression;
        let total = u16::from_be_bytes([body[offset], body[offset + 1]]) as usize;
        offset += 2;
        let end = offset + total;
        let mut extensions = Vec::new();
        while offset + 4 <= end {
            let kind = u16::from_be_bytes([body[offset], body[offset + 1]]);
            let size = u16::from_be_bytes([body[offset + 2], body[offset + 3]]) as usize;
            offset += 4;
            extensions.push((kind, body[offset..offset + size].to_vec()));
            offset += size;
        }
        (session_id, extensions)
    }

    /// A HelloRetryRequest as a server sends one: a ServerHello with the fixed random, the
    /// cipher it selected, and a `key_share` that names a group and carries no key.
    fn hello_retry_request(session_id: &[u8], group: u16, cookie: Option<&[u8]>) -> Vec<u8> {
        let mut extensions = Vec::new();
        extensions.extend_from_slice(&0x002B_u16.to_be_bytes());
        extensions.extend_from_slice(&2_u16.to_be_bytes());
        extensions.extend_from_slice(&[0x03, 0x04]);
        extensions.extend_from_slice(&EXT_KEY_SHARE.to_be_bytes());
        extensions.extend_from_slice(&2_u16.to_be_bytes());
        extensions.extend_from_slice(&group.to_be_bytes());
        if let Some(cookie) = cookie {
            extensions.extend_from_slice(&EXT_COOKIE.to_be_bytes());
            extensions.extend_from_slice(&(cookie.len() as u16).to_be_bytes());
            extensions.extend_from_slice(cookie);
        }

        let mut body = Vec::new();
        body.extend_from_slice(&VERSION_TLS12.to_be_bytes());
        body.extend_from_slice(&HELLO_RETRY_REQUEST_RANDOM);
        body.push(session_id.len() as u8);
        body.extend_from_slice(session_id);
        body.extend_from_slice(&TLS_AES_128_GCM_SHA256.to_be_bytes());
        body.push(0x00); // the one compression method: null
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);
        handshake_message(HANDSHAKE_SERVER_HELLO, &body)
    }

    /// The hello offers both groups, X25519 first, and the P-256 share travels as the
    /// uncompressed SEC1 point a server expects - not compressed, not two bare
    /// coordinates.
    #[test]
    fn the_hello_offers_both_groups_with_x25519_first() {
        let shares = KeyShares::new([7_u8; 32]).expect("two fresh shares");
        let offered: Vec<(u16, Vec<u8>)> = shares
            .offers()
            .map(|(group, public)| (group, public.to_vec()))
            .collect();
        assert_eq!(offered.len(), 2);
        assert_eq!(offered[0].0, GROUP_X25519);
        assert_eq!(offered[0].1.len(), 32);
        // The X25519 half is the caller's secret, so the hello advertises exactly the
        // public the caller holds - REALITY derives its own keys from that same secret.
        assert_eq!(
            offered[0].1,
            PublicKey::from(&StaticSecret::from([7_u8; 32]))
                .to_bytes()
                .to_vec()
        );
        assert_eq!(offered[1].0, GROUP_SECP256R1);
        assert_eq!(offered[1].1.len(), 65);
        assert_eq!(
            offered[1].1[0], 0x04,
            "a P-256 share is an uncompressed point: 0x04, then x, then y"
        );
        // A retry offers exactly the group the server named, and nothing else.
        let retry = KeyShares::only(GROUP_SECP256R1).expect("a P-256 share");
        assert_eq!(retry.offers().count(), 1);
        assert_eq!(retry.offers().next().expect("one share").0, GROUP_SECP256R1);
        assert_eq!(
            KeyShares::only(GROUP_X25519)
                .expect("x25519")
                .offers()
                .count(),
            1
        );
    }

    /// Both halves of a P-256 exchange have to land on the same x coordinate, which is
    /// what the key schedule consumes. Both sides here run the same code with the roles
    /// swapped, which is enough to catch a compressed point, a swapped coordinate, or a
    /// missing tag - each of which yields a well-formed 32-byte secret that is wrong.
    #[test]
    fn the_p256_shared_secret_agrees_on_both_sides() {
        let client = KeyShares::only(GROUP_SECP256R1).expect("a client share");
        let peer = KeyShares::only(GROUP_SECP256R1).expect("a peer share");
        let client_public = client.offers().next().expect("one share").1.to_vec();
        let peer_public = peer.offers().next().expect("one share").1.to_vec();
        let from_client = client
            .shared_secret(GROUP_SECP256R1, &peer_public)
            .expect("the client's half");
        let from_peer = peer
            .shared_secret(GROUP_SECP256R1, &client_public)
            .expect("the peer's half");
        assert_eq!(
            from_client.len(),
            32,
            "the secret is the x coordinate, 32 bytes"
        );
        assert_eq!(from_client, from_peer);
        // A group this hello never offered is refused rather than guessed at, and the
        // error names it.
        let error = client
            .shared_secret(GROUP_X25519, &peer_public)
            .expect_err("x25519 was never offered");
        assert!(error.to_string().contains("x25519"), "{error}");
    }

    /// A retry for a group this client cannot do is named in the error, and a second
    /// retry is refused: one is a dead end an operator has to see named, the other would
    /// otherwise loop until the connection's deadline with nothing said.
    #[test]
    fn an_unanswerable_hello_retry_request_is_reported() {
        let hello_random = [0x11_u8; 32];
        let session_id = [0x22_u8; 32];
        let shares = KeyShares::new([0x44_u8; 32]).expect("two fresh shares");
        let hello1 =
            build_client_hello("test", &hello_random, &shares, &session_id, None).expect("hello");
        let rebuild: HelloRebuilder = Box::new(move |shares, cookie| {
            build_client_hello("test", &hello_random, shares, &session_id, cookie)
        });
        let mut tls = Tls13::new(&hello1, shares, rebuild);

        // P-384 is a group servers do ask for and this client does not implement.
        let p384 = hello_retry_request(&session_id, 0x0018, None);
        let error = tls
            .server_hello(&mut Vec::<u8>::new(), &p384)
            .expect_err("P-384 cannot be answered");
        let text = error.to_string();
        assert!(
            text.contains("secp384r1"),
            "the error must name the group: {text}"
        );
        assert!(text.contains("0x0018"), "and its wire id: {text}");

        // The same client still answers a request it can serve...
        let p256 = hello_retry_request(&session_id, GROUP_SECP256R1, None);
        tls.server_hello(&mut Vec::<u8>::new(), &p256)
            .expect("P-256 can be answered");
        // ...but only once.
        let error = tls
            .server_hello(&mut Vec::<u8>::new(), &p256)
            .expect_err("a second retry must be refused");
        assert!(
            error.to_string().contains("second HelloRetryRequest"),
            "{error}"
        );
    }

    /// The retry path without a socket: ClientHello1 goes out with two shares, the server
    /// answers with a HelloRetryRequest for P-256, and the client has to send a second
    /// hello that differs from the first only where RFC 8446 allows - then rewrite the
    /// transcript to `message_hash ‖ HRR ‖ ClientHello2`.
    #[test]
    fn a_hello_retry_request_rebuilds_the_hello_and_rewrites_the_transcript() {
        let hello_random = [0x11_u8; 32];
        let session_id = [0x22_u8; 32];
        let cookie = [0x33_u8; 7];
        let shares = KeyShares::new([0x44_u8; 32]).expect("two fresh shares");
        let hello1 =
            build_client_hello("test", &hello_random, &shares, &session_id, None).expect("hello");
        let rebuild: HelloRebuilder = Box::new(move |shares, cookie| {
            build_client_hello("test", &hello_random, shares, &session_id, cookie)
        });
        let mut tls = Tls13::new(&hello1, shares, rebuild);

        let hrr = hello_retry_request(&session_id, GROUP_SECP256R1, Some(&cookie));
        let mut wire = Vec::new();
        tls.server_hello(&mut wire, &hrr)
            .expect("the retry must be answered");

        // The second hello is a record at 0x0303 - 0x0301 belongs to the first
        // ClientHello alone - and the record holds exactly that one message.
        assert_eq!(&wire[..3], &[RECORD_HANDSHAKE, 0x03, 0x03]);
        assert_eq!(
            u16::from_be_bytes([wire[3], wire[4]]) as usize,
            wire.len() - 5,
            "one ClientHello per record"
        );
        let hello2 = wire[5..].to_vec();
        assert_eq!(hello2[0], HANDSHAKE_CLIENT_HELLO);

        let (session1, extensions1) = client_hello_parts(&hello1);
        let (session2, extensions2) = client_hello_parts(&hello2);
        assert_eq!(session1, session_id.to_vec());
        assert_eq!(
            session2, session1,
            "the session id must not move: a REALITY seal lives in it"
        );
        // Everything except the key share and the cookie has to be byte-identical;
        // that is the whole of what a retry is allowed to change.
        let unchanged = |extensions: &[(u16, Vec<u8>)]| -> Vec<(u16, Vec<u8>)> {
            extensions
                .iter()
                .filter(|(kind, _)| *kind != EXT_KEY_SHARE && *kind != EXT_COOKIE)
                .cloned()
                .collect()
        };
        assert_eq!(unchanged(&extensions1), unchanged(&extensions2));

        // One share, the requested group, uncompressed.
        let share = extensions2
            .iter()
            .find(|(kind, _)| *kind == EXT_KEY_SHARE)
            .expect("the retry must carry a key share")
            .1
            .clone();
        assert_eq!(
            u16::from_be_bytes([share[0], share[1]]) as usize,
            4 + 65,
            "the list length counts the entry, not itself"
        );
        assert_eq!(u16::from_be_bytes([share[2], share[3]]), GROUP_SECP256R1);
        assert_eq!(u16::from_be_bytes([share[4], share[5]]), 65);
        assert_eq!(share[6], 0x04);

        // The cookie comes back byte for byte; it is how a stateless server recognises
        // the second hello as a continuation.
        let echoed = extensions2
            .iter()
            .find(|(kind, _)| *kind == EXT_COOKIE)
            .expect("the cookie must be echoed");
        assert_eq!(echoed.1, cookie.to_vec());

        // `message_hash` is a synthetic handshake message, and its header carries the
        // digest's length - 0x20 here, not the zero RFC 8446's pseudo-struct shows.
        let mut expected = Vec::new();
        expected.extend_from_slice(&[0xfe, 0x00, 0x00, 0x20]);
        expected.extend_from_slice(&Sha256::digest(&hello1));
        expected.extend_from_slice(&hrr);
        expected.extend_from_slice(&hello2);
        let expected = Sha256::digest(&expected).to_vec();
        assert_eq!(
            tls.transcript
                .as_ref()
                .expect("the retry starts the transcript")
                .finalize(),
            expected
        );
        assert!(tls.retried());
    }

    /// The ClientHello advertises 0x1302 (it is Chrome's), so a server may pick it and the
    /// client has to know what it means: AES-256-GCM, 32-byte keys, and - the part that
    /// changes everything downstream - SHA-384 rather than SHA-256.
    #[test]
    fn the_aes_256_suite_is_recognised_with_its_wider_hash() {
        let suite = Suite::from_id(0x1302).expect("0x1302 must be accepted");
        assert_eq!(suite, Suite::Aes256Gcm);
        assert_eq!(suite.key_len(), 32);
        assert_eq!(suite.hash(), Hash::Sha384);
        assert_eq!(suite.hash_len(), 48);
        // The two SHA-256 suites keep their 32-byte secrets; only 0x1302 is wider.
        assert_eq!(Suite::from_id(0x1301).expect("0x1301").hash_len(), 32);
        assert_eq!(Suite::from_id(0x1303).expect("0x1303").hash_len(), 32);
        assert_eq!(Suite::from_id(0x1301).expect("0x1301").key_len(), 16);
        assert_eq!(Suite::from_id(0x1303).expect("0x1303").key_len(), 32);
        // Anything else is still refused rather than guessed at.
        assert!(Suite::from_id(0x1304).is_err());
    }

    /// A fixed vector for `HKDF-Expand-Label` under SHA-384, computed independently
    /// (`HKDF-Expand(HMAC-SHA384)` over the RFC 8446 label structure). It pins the two
    /// details that are invisible when wrong: the output length as a big-endian u16 at the
    /// head of the info, and the 48-byte expansion rather than 32.
    #[test]
    fn the_sha384_schedule_matches_a_fixed_vector() {
        let secret = [0x42_u8; 48];
        let expanded = expand_label(
            Hash::Sha384,
            &secret,
            "c ap traffic",
            b"c hs traffic context",
            48,
        )
        .expect("expanding a 48-byte PRK with SHA-384");
        assert_eq!(
            expanded.len(),
            48,
            "a SHA-384 traffic secret is 48 bytes wide"
        );
        assert_eq!(
            expanded,
            [
                0x55, 0xb1, 0xc8, 0x5b, 0xcd, 0xb0, 0xa3, 0x89, 0x89, 0xee, 0x23, 0xc5, 0x82, 0x5f,
                0x17, 0x14, 0xdc, 0x4b, 0x7c, 0xfb, 0xa6, 0xf6, 0x27, 0x47, 0x76, 0xff, 0x09, 0x21,
                0xf0, 0xaa, 0xaf, 0x92, 0x74, 0x5e, 0x0f, 0x66, 0x6f, 0x09, 0x58, 0x5c, 0xa1, 0x16,
                0xba, 0x4e, 0x35, 0xc9, 0x1b, 0x39,
            ],
            "the SHA-384 expansion drifted from the published label structure"
        );
        // The transcript and the extract follow the same hash: an empty SHA-384 digest is
        // 48 bytes, and so is the PRK that comes out of an extract.
        assert_eq!(empty_hash(Hash::Sha384).len(), 48);
        assert_eq!(
            extract(Hash::Sha384, &zeros(Hash::Sha384), &secret).len(),
            48
        );
        assert_eq!(verify_data(Hash::Sha384, &secret, b"transcript").len(), 48);
        assert_eq!(empty_hash(Hash::Sha256).len(), 32);
    }
}
