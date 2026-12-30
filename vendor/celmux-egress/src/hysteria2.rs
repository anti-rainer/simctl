//! Hysteria2's own layer: the part that is not QUIC.
//!
//! Everything here was read off `SagerNet/sing-quic/hysteria2`, and four details are worth
//! stating because each one is a silent failure when guessed:
//!
//! - A TCP request opens a QUIC stream with a **varint frame type** (`0x401`), then the
//!   destination as a **length-prefixed string** - `example.com:80`, not a SOCKS5 address
//!   block. Writing an ATYP byte where the length belongs costs the whole stream.
//! - The reply to that request is a status line on the same stream: one status byte, then two
//!   varint-length-prefixed blobs (message, padding). Reading it as data hands the caller
//!   three bytes of protocol as if they were payload.
//! - UDP rides QUIC **datagrams**, not streams: `session_id(4) ‖ packet_id(2) ‖ varint(len)
//!   ‖ address ‖ payload`, with the two identifiers fixed-width big-endian - the only place in
//!   this protocol that is not a varint.
//! - Authentication is an **HTTP/3** request carrying `Hysteria-Auth`; the server answers with
//!   `Hysteria-UDP` and its receive rate. Without HTTP/3 there is no way in.
//!
//! What is *not* here: QUIC. That is the transport this layer sits on, and it is the reason
//! this module stops where it does.

use std::io::{self, Read};

/// Frame type that opens a proxied TCP stream.
pub const FRAME_TYPE_TCP_REQUEST: u64 = 0x401;

/// Salt length of the salamander obfuscation.
const SALAMANDER_SALT: usize = 8;

/// Header names, exactly as the reference spells them.
pub const HEADER_AUTH: &str = "Hysteria-Auth";
pub const HEADER_CC_RX: &str = "Hysteria-CC-RX";
pub const HEADER_PADDING: &str = "Hysteria-Padding";
pub const HEADER_UDP_ENABLED: &str = "Hysteria-UDP";

/// Encode a QUIC variable-length integer (RFC 9000 §16).
pub fn put_varint(out: &mut Vec<u8>, value: u64) {
    match value {
        0..=63 => out.push(value as u8),
        64..=16_383 => {
            let bytes = (value as u16 | 0x4000).to_be_bytes();
            out.extend_from_slice(&bytes);
        }
        16_384..=1_073_741_823 => {
            let bytes = (value as u32 | 0x8000_0000).to_be_bytes();
            out.extend_from_slice(&bytes);
        }
        _ => {
            let bytes = (value | 0xC000_0000_0000_0000).to_be_bytes();
            out.extend_from_slice(&bytes);
        }
    }
}

/// How many bytes `value` occupies as a QUIC varint.
#[must_use]
pub fn varint_len(value: u64) -> usize {
    match value {
        0..=63 => 1,
        64..=16_383 => 2,
        16_384..=1_073_741_823 => 4,
        _ => 8,
    }
}

/// Read a QUIC varint from a reader.
pub fn read_varint<R: Read>(reader: &mut R) -> io::Result<u64> {
    let mut first = [0_u8; 1];
    reader.read_exact(&mut first)?;
    let length = match first[0] >> 6 {
        0 => 1,
        1 => 2,
        2 => 4,
        _ => 8,
    };
    let mut value = u64::from(first[0] & 0x3F);
    if length > 1 {
        let mut rest = [0_u8; 7];
        reader.read_exact(&mut rest[..length - 1])?;
        for byte in &rest[..length - 1] {
            value = (value << 8) | u64::from(*byte);
        }
    }
    Ok(value)
}

/// Parse a varint already in a buffer, returning the value and how many bytes it took.
pub fn parse_varint(data: &[u8]) -> io::Result<(u64, usize)> {
    let first = *data
        .first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "a varint is truncated"))?;
    let length = match first >> 6 {
        0 => 1,
        1 => 2,
        2 => 4,
        _ => 8,
    };
    if data.len() < length {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "a varint is truncated",
        ));
    }
    let mut value = u64::from(first & 0x3F);
    for byte in &data[1..length] {
        value = (value << 8) | u64::from(*byte);
    }
    Ok((value, length))
}

/// The opening of a proxied TCP stream.
///
/// The payload rides in the same buffer as the header: the reference appends the caller's
/// first write, because a request that arrives as two packets is a request some middleboxes
/// split.
#[must_use]
pub fn tcp_request(destination: &str, payload: &[u8]) -> Vec<u8> {
    let address = destination.as_bytes();
    let mut out = Vec::with_capacity(16 + address.len() + payload.len());
    put_varint(&mut out, FRAME_TYPE_TCP_REQUEST);
    put_varint(&mut out, address.len() as u64);
    out.extend_from_slice(address);
    // No padding: the field is mandatory, its content is not.
    put_varint(&mut out, 0);
    out.extend_from_slice(payload);
    out
}

/// The server's answer to a TCP request, read before any payload.
pub fn read_tcp_response<R: Read>(reader: &mut R) -> io::Result<(bool, String)> {
    let mut status = [0_u8; 1];
    reader.read_exact(&mut status)?;
    let message_len = read_varint(reader)?;
    let mut message = vec![0_u8; usize::try_from(message_len).unwrap_or(0)];
    reader.read_exact(&mut message)?;
    // Padding follows the message and is discarded: its length is the last field.
    let padding_len = read_varint(reader)?;
    if padding_len > 0 {
        let mut padding = vec![0_u8; usize::try_from(padding_len).unwrap_or(0)];
        reader.read_exact(&mut padding)?;
    }
    Ok((
        status[0] == 0,
        String::from_utf8_lossy(&message).into_owned(),
    ))
}

/// One UDP datagram, as QUIC carries it.
///
/// The two fragment fields sit between the identifiers and the address, and they are not
/// optional: an unfragmented message still carries `fragment_total = 1`. Leaving them out
/// makes the exit read the address length from the wrong offset, and it answers
/// `decode UDP message: unexpected EOF` - a framing complaint that reads like a truncation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UdpDatagram {
    pub session_id: u32,
    pub packet_id: u16,
    /// Which fragment this is, `0` when the message was not split.
    pub fragment_id: u8,
    /// How many fragments the message was split into, `1` when it was not.
    pub fragment_total: u8,
    pub destination: String,
    pub payload: Vec<u8>,
}

impl UdpDatagram {
    /// Encode for a QUIC datagram frame.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let address = self.destination.as_bytes();
        let mut out = Vec::with_capacity(
            8 + varint_len(address.len() as u64) + address.len() + self.payload.len(),
        );
        out.extend_from_slice(&self.session_id.to_be_bytes());
        out.extend_from_slice(&self.packet_id.to_be_bytes());
        out.push(self.fragment_id);
        out.push(self.fragment_total);
        put_varint(&mut out, address.len() as u64);
        out.extend_from_slice(address);
        out.extend_from_slice(&self.payload);
        out
    }

    /// Decode a datagram frame body.
    pub fn decode(data: &[u8]) -> io::Result<Self> {
        if data.len() < 8 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "a hysteria2 datagram is shorter than its identifiers",
            ));
        }
        let session_id = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        let packet_id = u16::from_be_bytes([data[4], data[5]]);
        let fragment_id = data[6];
        let fragment_total = data[7];
        let (address_len, used) = parse_varint(&data[8..])?;
        let start = 8 + used;
        let end = start
            .checked_add(usize::try_from(address_len).unwrap_or(usize::MAX))
            .filter(|end| *end <= data.len())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "a datagram address is truncated",
                )
            })?;
        let destination = String::from_utf8(data[start..end].to_vec())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "an address is not UTF-8"))?;
        Ok(Self {
            session_id,
            packet_id,
            fragment_id,
            fragment_total,
            destination,
            payload: data[end..].to_vec(),
        })
    }
}

/// The salamander obfuscation: `salt(8) ‖ payload ⊕ blake2b256(password ‖ salt)`.
///
/// The keystream is the digest repeated, which is what `salamanderXOR` does with its key
/// offset - the effect is the same and there is no state to carry between packets.
#[must_use]
pub fn salamander(shift: bool, password: &[u8], packet: &[u8]) -> Vec<u8> {
    use blake2::digest::consts::U32;
    use blake2::{Blake2b, Digest as _};

    let mut out = Vec::with_capacity(SALAMANDER_SALT + packet.len());
    let salt = if shift {
        // A fresh salt for the sending direction; the receiver reads the one on the wire.
        let mut salt = [0_u8; SALAMANDER_SALT];
        getrandom::getrandom(&mut salt).unwrap_or_default();
        salt
    } else {
        let mut salt = [0_u8; SALAMANDER_SALT];
        let take = packet.len().min(SALAMANDER_SALT);
        salt[..take].copy_from_slice(&packet[..take]);
        salt
    };
    let body = if shift {
        packet
    } else {
        &packet[SALAMANDER_SALT.min(packet.len())..]
    };
    if shift {
        out.extend_from_slice(&salt);
    }
    let mut hasher = Blake2b::<U32>::new();
    hasher.update(password);
    hasher.update(salt);
    let key = hasher.finalize();
    out.extend(
        body.iter()
            .enumerate()
            .map(|(index, byte)| byte ^ key[index % key.len()]),
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The request opens with the frame type and a length-prefixed string address.
    #[test]
    fn a_tcp_request_names_its_destination_as_a_string() {
        let request = tcp_request("example.com:80", b"hi");
        assert_eq!(
            &request[..3],
            &[0x44, 0x01, 14],
            "0x401, then the address length"
        );
        assert_eq!(&request[3..17], b"example.com:80");
        assert_eq!(request[17], 0, "padding length");
        assert_eq!(&request[18..], b"hi");
    }

    /// A datagram carries fixed-width identifiers, then the address, then payload.
    #[test]
    fn a_datagram_round_trips() {
        let datagram = UdpDatagram {
            session_id: 0x1122_3344,
            packet_id: 0x5566,
            fragment_id: 0,
            fragment_total: 1,
            destination: "1.1.1.1:53".to_owned(),
            payload: b"query".to_vec(),
        };
        let encoded = datagram.encode();
        assert_eq!(&encoded[..4], &[0x11, 0x22, 0x33, 0x44]);
        assert_eq!(&encoded[4..6], &[0x55, 0x66]);
        // The fragment pair is part of the fixed header; without it the exit reads the
        // address length two bytes early and reports a truncated message.
        assert_eq!(&encoded[6..8], &[0, 1], "fragment id 0 of 1");
        assert_eq!(UdpDatagram::decode(&encoded).ok(), Some(datagram));
    }

    /// The status line is two varint blobs after the status byte, and padding is skipped.
    #[test]
    fn a_refusal_carries_its_message() {
        let mut body = vec![1_u8, 5];
        body.extend_from_slice(b"nope!");
        body.push(2);
        body.extend_from_slice(&[0, 0]);
        let (ok, message) = read_tcp_response(&mut &body[..]).expect("response");
        assert!(!ok);
        assert_eq!(message, "nope!");
    }
}
