//! REALITY's client-side cryptography.
//!
//! REALITY hides its authentication inside the TLS ClientHello: the `session_id`
//! field, which a normal client fills with random bytes, instead carries a sealed
//! record of the client version, a timestamp and a short id. A REALITY server
//! opens it with a key only it and the client can derive; everything else sees a
//! ClientHello indistinguishable from a browser's and is forwarded to the real
//! site named by SNI.
//!
//! The derivation, read off the server's side of the protocol:
//!
//! ```text
//! shared   = X25519(client_private, server_public)
//! auth_key = HKDF-SHA256(secret = shared, salt = ClientHello.random[0..20], info = "REALITY")
//! plain    = ver(3) ‖ 0x00 ‖ timestamp(4 BE) ‖ short_id(8) ‖ zeros(16)
//! sealed   = AES-256-GCM(key = auth_key, nonce = ClientHello.random[20..32], aad = ClientHello)
//! ```
//!
//! Two details are easy to get wrong and produce a silent fallback to the decoy
//! site rather than an error: the HKDF salt is the **first 20 bytes** of the
//! ClientHello random while the GCM nonce is the **last 12**, and the additional
//! data is the ClientHello **with `session_id` zeroed**, not as sent.

use std::io;

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::Aead as _;
use hkdf::Hkdf;
use hmac::{Hmac, Mac as _};
// `new_from_slice` lives on `KeyInit`, which both `aes-gcm` and `hmac` re-export from
// `digest`; importing it once here covers the AES cipher and the HMAC below.
use hmac::digest::KeyInit as _;
use sha2::{Sha256, Sha512};
use x25519_dalek::{PublicKey, StaticSecret};

/// Check that the leaf certificate came from the exit this handshake addressed.
///
/// A REALITY server proves it opened the seal by presenting a certificate it made on
/// the spot: an Ed25519 key whose signature is `HMAC-SHA512(auth_key, that public key)`.
/// Both sides derived `auth_key` from the same ECDH secret, so nobody else can produce
/// it. A decoy site's own certificate is RSA or ECDSA and fails here - which is the
/// point. Without this check a client whose seal did not open (wrong short id, wrong
/// public key, a middlebox) completes a perfectly valid TLS handshake with the **decoy
/// site** and then believes it is talking to the exit.
///
/// All three reference clients do this check; meow refuses the connection outright and
/// mihomo falls back to ordinary chain verification for a non-REALITY peer. Refusing is
/// the right answer here: an exit that cannot prove itself is not an exit we should send
/// VoWiFi traffic through.
pub(crate) fn verify_certificate(certificate: &[u8], auth_key: &[u8; 32]) -> Result<(), String> {
    const ED25519_OID: [u8; 3] = [0x2B, 0x65, 0x70];
    let (public_key, signature) =
        extract_certificate_parts(certificate, &ED25519_OID).ok_or_else(|| {
            "the exit presented a certificate it did not make itself (not Ed25519), so the \
             seal never opened: the public key or short id is wrong, or the peer is the \
             decoy site"
                .to_owned()
        })?;
    let mut mac = <Hmac<Sha512> as hmac::digest::KeyInit>::new_from_slice(auth_key)
        .map_err(|_| "HMAC-SHA512 rejected the auth key length".to_owned())?;
    mac.update(&public_key);
    mac.verify_slice(&signature).map_err(|_| {
        "the certificate signature was not made with this handshake's auth key: the short \
         id or public key is wrong, or something in the path is impersonating the exit"
            .to_owned()
    })
}

/// Pull the subject public key (for the given key algorithm OID) and the certificate's
/// own signature out of a DER certificate.
fn extract_certificate_parts(certificate: &[u8], algorithm: &[u8]) -> Option<([u8; 32], Vec<u8>)> {
    let mut position = 0;
    let outer = der_read(certificate, &mut position)?;
    if outer.tag != 0x30 {
        return None;
    }
    let mut inner = 0;
    let body = der_read(outer.value, &mut inner)?;
    let _algorithm = der_read(outer.value, &mut inner)?;
    let signature = der_read(outer.value, &mut inner)?;
    // A BIT STRING whose first byte is the unused-bit count, zero for a signature.
    if body.tag != 0x30 || signature.tag != 0x03 || *signature.value.first()? != 0 {
        return None;
    }

    let mut children = Vec::new();
    let mut at = 0;
    while at < body.value.len() {
        children.push(der_read(body.value, &mut at)?);
    }
    // An explicit version field shifts every other member by one.
    let base = usize::from(children.first().is_some_and(|node| node.tag == 0xA0));
    let spki = children.get(base + 5).copied()?;
    let public_key = extract_spki_key(spki.value, algorithm)?;
    Some((public_key, signature.value[1..].to_vec()))
}

fn extract_spki_key(spki: &[u8], algorithm: &[u8]) -> Option<[u8; 32]> {
    let mut at = 0;
    let identifier = der_read(spki, &mut at)?;
    let bits = der_read(spki, &mut at)?;
    if identifier.tag != 0x30 || bits.tag != 0x03 {
        return None;
    }
    let mut inner = 0;
    let oid = der_read(identifier.value, &mut inner)?;
    if oid.tag != 0x06 || oid.value != algorithm {
        return None;
    }
    if bits.value.len() != 33 || bits.value[0] != 0 {
        return None;
    }
    let mut key = [0_u8; 32];
    key.copy_from_slice(&bits.value[1..]);
    Some(key)
}

#[derive(Clone, Copy)]
struct Der<'a> {
    tag: u8,
    value: &'a [u8],
}

fn der_read<'a>(data: &'a [u8], position: &mut usize) -> Option<Der<'a>> {
    let tag = *data.get(*position)?;
    *position += 1;
    let first = *data.get(*position)?;
    *position += 1;
    let length = if first & 0x80 == 0 {
        usize::from(first)
    } else {
        let count = usize::from(first & 0x7F);
        if count == 0 || count > 4 {
            return None;
        }
        let mut length = 0_usize;
        for _ in 0..count {
            length = (length << 8) | usize::from(*data.get(*position)?);
            *position += 1;
        }
        length
    };
    let end = position.checked_add(length)?;
    let value = data.get(*position..end)?;
    let value = if value.is_empty() && length > 0 {
        return None;
    } else {
        value
    };
    *position = end;
    Some(Der { tag, value })
}

/// The `session_id` REALITY occupies: 32 bytes.
///
/// Sixteen of those are the GCM tag, so the sealed plaintext is the other sixteen:
/// `ver(3) ‖ 0x00 ‖ timestamp(4 BE) ‖ short_id(8)`. Sizing the plaintext at 32
/// produces a 48-byte field, which does not fit and cannot be sent.
pub const SESSION_ID_LEN: usize = 32;

/// The plaintext that fits inside `SESSION_ID_LEN` once the tag is accounted for.
const PLAINTEXT_LEN: usize = SESSION_ID_LEN - 16;

/// The client version REALITY reports. Servers may enforce a minimum; this is the
/// value the reference clients send.
/// Decode a share link's `pbk`: 32 bytes of X25519 public key in base64url.
///
/// A REALITY key is not a string the operator can retype - it is exactly 32 bytes, and
/// a key that decodes to anything else would silently authenticate against nothing.
/// Decoded here rather than in the caller so the wire format stays in one place.
pub fn parse_public_key(text: &str) -> io::Result<[u8; 32]> {
    let trimmed = text.trim();
    let mut out = [0_u8; 32];
    let decoded = decode_base64url(trimmed)?;
    if decoded.len() != 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "a REALITY public key is 32 bytes; {trimmed} decodes to {}",
                decoded.len()
            ),
        ));
    }
    out.copy_from_slice(&decoded);
    Ok(out)
}

/// Decode a share link's `sid`: up to eight bytes of hex, left-aligned in the field.
pub fn parse_short_id(text: &str) -> io::Result<Vec<u8>> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.len() > 16 || !trimmed.len().is_multiple_of(2) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a REALITY short id is at most 8 bytes of hexadecimal",
        ));
    }
    (0..trimmed.len())
        .step_by(2)
        .map(|index| {
            u8::from_str_radix(&trimmed[index..index + 2], 16).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{trimmed} is not hexadecimal"),
                )
            })
        })
        .collect()
}

/// base64url without padding, which is what share links carry.
///
/// Hand-rolled rather than pulling a dependency in for one 43-character string.
fn decode_base64url(text: &str) -> io::Result<Vec<u8>> {
    let bytes = text.trim_end_matches('=').as_bytes();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut accumulator: u32 = 0;
    let mut bits = 0;
    for byte in bytes {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{:?} is not base64url", *other as char),
                ));
            }
        };
        accumulator = (accumulator << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((accumulator >> bits) as u8);
        }
    }
    Ok(out)
}

/// The three version bytes REALITY's records carry.
///
/// These are not this project's version. Clients send the version of the tool whose
/// behaviour they imitate, and the server compares it against `minClientVer` /
/// `maxClientVer` when those are set - a fabricated high value silently exceeds the
/// maximum and the connection is treated as an unauthenticated probe. sing-box sends
/// `1.8.2`; matching a real client is the only safe choice.
pub const CLIENT_VERSION: [u8; 3] = [1, 8, 2];

/// HKDF info string. Not a label with a length prefix - the literal bytes.
const INFO: &[u8] = b"REALITY";

/// Everything the client needs to seal one handshake.
///
/// No `Debug`: the struct holds a private key, and a derived `Debug` would put it
/// in a log line the moment anyone formatted a transport.
pub struct RealityKey {
    /// Our X25519 secret, kept for the whole handshake.
    secret: StaticSecret,
    /// The server's public key, from the share link's `pbk`.
    peer: PublicKey,
}

impl RealityKey {
    /// Build from the server's public key.
    ///
    /// `server_public` is the 32-byte X25519 key a share link carries as `pbk`
    /// (base64url, 43 characters).
    #[must_use]
    pub fn new(server_public: [u8; 32]) -> Self {
        Self {
            secret: random_secret(),
            peer: PublicKey::from(server_public),
        }
    }

    /// The private scalar, for the TLS 1.3 key exchange.
    ///
    /// Crate-internal on purpose: the same bytes must reach both the REALITY seal
    /// and the handshake's ECDH, and there is no way to derive one from the other
    /// after the fact.
    pub(crate) fn secret_bytes(&self) -> [u8; 32] {
        self.secret.to_bytes()
    }

    /// The public half, for diagnostics. Never the secret.
    #[must_use]
    pub fn public_bytes(&self) -> [u8; 32] {
        PublicKey::from(&self.secret).to_bytes()
    }

    /// Derive the auth key from the ECDH secret and the ClientHello random.
    ///
    /// The salt is the ClientHello's first 20 random bytes, which is what ties this
    /// key to one specific handshake: a sealed session id cannot be replayed into a
    /// different ClientHello.
    /// The same key, for the certificate check: it is what the server signs with.
    pub(crate) fn auth_key_for(&self, hello_random: &[u8; 32]) -> [u8; 32] {
        self.auth_key(hello_random)
    }

    fn auth_key(&self, hello_random: &[u8; 32]) -> [u8; 32] {
        let shared = self.secret.diffie_hellman(&self.peer);
        let hk = Hkdf::<Sha256>::new(Some(&hello_random[..20]), shared.as_bytes());
        let mut key = [0_u8; 32];
        // 32 bytes is well inside HKDF-SHA256's output limit, so this cannot fail.
        hk.expand(INFO, &mut key)
            .expect("32 bytes is a valid HKDF output");
        key
    }

    /// Seal the session id for a ClientHello.
    ///
    /// `hello` must be the complete ClientHello **as it will be sent**, with the
    /// session id field already zeroed; the returned bytes go into that field.
    pub fn seal(
        &self,
        hello_random: &[u8; 32],
        short_id: &[u8],
        timestamp: u64,
        hello: &[u8],
    ) -> io::Result<[u8; SESSION_ID_LEN]> {
        let key = self.auth_key(hello_random);
        let cipher = Aes256Gcm::new_from_slice(&key)
            .map_err(|_| io::Error::other("REALITY auth key has the wrong length"))?;

        let mut plain = [0_u8; PLAINTEXT_LEN];
        plain[..3].copy_from_slice(&CLIENT_VERSION);
        plain[3] = 0x00;
        // A 32-bit Unix timestamp; the server compares it against its own clock.
        let seconds = u32::try_from(timestamp).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "timestamp does not fit REALITY's 32-bit field",
            )
        })?;
        plain[4..8].copy_from_slice(&seconds.to_be_bytes());
        // The field is eight bytes; a four-byte `sid` is left-padded into it.
        let short_len = short_id.len().min(8);
        plain[8..8 + short_len].copy_from_slice(&short_id[..short_len]);

        let sealed = cipher
            .encrypt(
                // The nonce is the last 12 bytes of the same random.
                &aes_gcm::Nonce::from(slice12(&hello_random[20..32])),
                aes_gcm::aead::Payload {
                    msg: &plain,
                    aad: hello,
                },
            )
            .map_err(|_| io::Error::other("REALITY session id sealing failed"))?;
        let mut out = [0_u8; SESSION_ID_LEN];
        if sealed.len() != SESSION_ID_LEN {
            return Err(io::Error::other(
                "REALITY session id sealed to an unexpected length",
            ));
        }
        out.copy_from_slice(&sealed);
        Ok(out)
    }
}

fn slice12(bytes: &[u8]) -> [u8; 12] {
    let mut out = [0_u8; 12];
    out.copy_from_slice(&bytes[..12]);
    out
}

/// Open a sealed session id, exactly as a REALITY server does.
///
/// Present so the sealing can be verified against the server's own procedure rather
/// than against itself: a test that seals and then re-implements the inverse can
/// agree with a wrong understanding.
pub fn open(
    server_secret: &[u8; 32],
    client_public: &[u8; 32],
    hello_random: &[u8; 32],
    hello: &[u8],
    sealed: &[u8; SESSION_ID_LEN],
) -> io::Result<(Vec<u8>, u64, Vec<u8>)> {
    let secret = StaticSecret::from(*server_secret);
    let shared = secret.diffie_hellman(&PublicKey::from(*client_public));
    let hk = Hkdf::<Sha256>::new(Some(&hello_random[..20]), shared.as_bytes());
    let mut key = [0_u8; 32];
    hk.expand(INFO, &mut key)
        .map_err(|_| io::Error::other("HKDF expand failed"))?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|_| io::Error::other("auth key has the wrong length"))?;
    let plain = cipher
        .decrypt(
            &aes_gcm::Nonce::from(slice12(&hello_random[20..32])),
            aes_gcm::aead::Payload {
                msg: sealed,
                aad: hello,
            },
        )
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "session id did not open: the key, the short id or the ClientHello differ",
            )
        })?;
    let version = plain[..3].to_vec();
    let timestamp = u64::from(u32::from_be_bytes([plain[4], plain[5], plain[6], plain[7]]));
    let short_id = plain[8..16].to_vec();
    Ok((version, timestamp, short_id))
}

impl std::fmt::Debug for RealityKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("RealityKey(<private key withheld>)")
    }
}

/// A fresh X25519 scalar.
///
/// Generated through `getrandom` rather than `x25519-dalek`'s own RNG hook, because
/// that hook is bound to whichever `rand_core` the crate was built against and a
/// mismatch is a build failure with a confusing trait error.
fn random_secret() -> StaticSecret {
    let mut bytes = [0_u8; 32];
    getrandom::getrandom(&mut bytes).expect("the system random source is unavailable");
    StaticSecret::from(bytes)
}
