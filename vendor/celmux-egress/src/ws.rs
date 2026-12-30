//! WebSocket as a transport for a proxy protocol (RFC 6455).
//!
//! This is not a general WebSocket client: it is the byte pipe a VLESS, VMess or trojan
//! exit is spoken through when the share link says `type=ws`. The distinction matters,
//! because the reference implementations do not put a WebSocket library in the middle of
//! their proxy protocols either - they put a frames-in, frames-out adapter with three
//! rules:
//!
//! - Every frame a client sends **must** be masked (RFC 6455 §5.3). A server is required
//!   to close the connection on an unmasked client frame, so getting this wrong looks like
//!   a TLS problem rather than a framing one.
//! - Control frames (ping, close) may arrive between data frames at any time, including in
//!   the middle of a fragmented message. They are answered here and never surface to the
//!   protocol above, which expects a stream.
//! - A message may be fragmented; `read` reassembles fragments and returns bytes, so the
//!   caller sees a stream and not messages.

use std::io::{self, Read, Write};

use base64::Engine as _;
use sha1::{Digest as _, Sha1};

/// The handshake GUID from RFC 6455 §1.3.
const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

const OPCODE_CONTINUATION: u8 = 0x0;
const OPCODE_TEXT: u8 = 0x1;
const OPCODE_BINARY: u8 = 0x2;
const OPCODE_CLOSE: u8 = 0x8;
const OPCODE_PING: u8 = 0x9;
const OPCODE_PONG: u8 = 0xA;

/// Options a share link can carry for the WebSocket transport.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Options {
    /// Request path, `/` when the link says nothing.
    pub path: String,
    /// Value for the `Host` header. Empty means the exit's own address, which is what a
    /// server behind a CDN rejects - it is routing on the name, not on the address.
    pub host: String,
    /// `Sec-WebSocket-Protocol`, used by some panels to select a path without a URL.
    pub protocol: String,
}

impl Options {
    #[must_use]
    pub fn path(&self) -> &str {
        if self.path.is_empty() {
            "/"
        } else {
            &self.path
        }
    }
}

/// A WebSocket connection that reads and writes binary frames.
pub struct WebSocket<S> {
    inner: S,
    /// Bytes of the current message that did not fit in the caller's buffer.
    pending: Vec<u8>,
}

impl<S: Read + Write> WebSocket<S> {
    /// Upgrade `inner` to a WebSocket connection.
    ///
    /// The upgrade is a single HTTP/1.1 request; the response must be `101` and must echo
    /// our key through the accept hash, which is the only thing that distinguishes a real
    /// WebSocket server from a web server answering on the same port.
    pub fn connect(mut inner: S, host_header: &str, options: &Options) -> io::Result<Self> {
        let key = random_key()?;
        let mut request = Vec::with_capacity(256);
        request.extend_from_slice(b"GET ");
        request.extend_from_slice(options.path().as_bytes());
        request.extend_from_slice(b" HTTP/1.1\r\nHost: ");
        request.extend_from_slice(host_header.as_bytes());
        request.extend_from_slice(
            b"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n",
        );
        request.extend_from_slice(b"Sec-WebSocket-Key: ");
        request.extend_from_slice(key.as_bytes());
        request.extend_from_slice(b"\r\n");
        if !options.protocol.is_empty() {
            request.extend_from_slice(b"Sec-WebSocket-Protocol: ");
            request.extend_from_slice(options.protocol.as_bytes());
            request.extend_from_slice(b"\r\n");
        }
        request.extend_from_slice(b"\r\n");
        inner.write_all(&request)?;
        inner.flush()?;

        let response = read_response_head(&mut inner)?;
        let expected = accept_for(&key);
        if !response.contains(" 101 ") || !response.contains(&expected) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "the exit refused the WebSocket upgrade: {}",
                    response.lines().next().unwrap_or_default().trim()
                ),
            ));
        }
        Ok(Self {
            inner,
            pending: Vec::new(),
        })
    }

    /// Write one masked binary frame.
    fn write_frame(&mut self, opcode: u8, payload: &[u8]) -> io::Result<()> {
        // Masking is mandatory in this direction (RFC 6455 §5.3): a server must close the
        // connection on an unmasked client frame.
        let mut header = Vec::with_capacity(14);
        header.push(0x80 | opcode);
        let length = payload.len();
        // The mask bit is part of the same byte as the 7-bit length.
        if length < 126 {
            header.push(0x80 | length as u8);
        } else if let Ok(small) = u16::try_from(length) {
            header.push(0x80 | 126);
            header.extend_from_slice(&small.to_be_bytes());
        } else {
            header.push(0x80 | 127);
            header.extend_from_slice(&(length as u64).to_be_bytes());
        }
        // Exactly four bytes. The key generator is 16, and appending all of it makes the
        // server read the trailing twelve as payload - the first byte it sees is then a
        // mask byte rather than the protocol's own version field.
        let mask: [u8; 4] = random_key_bytes()?[..4].try_into().expect("four bytes");
        header.extend_from_slice(&mask);
        let mut body = Vec::with_capacity(payload.len());
        body.extend(
            payload
                .iter()
                .enumerate()
                .map(|(index, byte)| byte ^ mask[index % 4]),
        );
        // One write per frame: a header and a body sent separately is a shape middleboxes
        // like to sit on between.
        header.extend_from_slice(&body);
        self.inner.write_all(&header)?;
        self.inner.flush()
    }

    /// Read one frame, answering control frames until a data frame arrives.
    fn read_data_frame(&mut self) -> io::Result<Option<Vec<u8>>> {
        let mut message = Vec::new();
        loop {
            let (fin, opcode, payload) = self.read_frame()?;
            match opcode {
                OPCODE_BINARY | OPCODE_TEXT | OPCODE_CONTINUATION => {
                    message.extend_from_slice(&payload);
                    if fin {
                        return Ok(Some(message));
                    }
                }
                OPCODE_PING => self.write_frame(OPCODE_PONG, &payload)?,
                OPCODE_PONG => {}
                OPCODE_CLOSE => return Ok(None),
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected WebSocket opcode {opcode:#x}"),
                    ));
                }
            }
        }
    }

    fn read_frame(&mut self) -> io::Result<(bool, u8, Vec<u8>)> {
        let mut head = [0_u8; 2];
        self.inner.read_exact(&mut head)?;
        let fin = head[0] & 0x80 != 0;
        let opcode = head[0] & 0x0F;
        let masked = head[1] & 0x80 != 0;
        let mut length = u64::from(head[1] & 0x7F);
        if length == 126 {
            let mut wide = [0_u8; 2];
            self.inner.read_exact(&mut wide)?;
            length = u64::from(u16::from_be_bytes(wide));
        } else if length == 127 {
            let mut wide = [0_u8; 8];
            self.inner.read_exact(&mut wide)?;
            length = u64::from_be_bytes(wide);
        }
        let mut mask = [0_u8; 4];
        if masked {
            // A server must not mask, but a peer that does is still readable.
            self.inner.read_exact(&mut mask)?;
        }
        // A control frame is at most 125 bytes; anything larger on the data path is capped
        // so a bogus length cannot make us allocate a gigabyte.
        if length > 16 * 1024 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("WebSocket frame of {length} bytes is beyond what this transport accepts"),
            ));
        }
        let mut payload = vec![0_u8; usize::try_from(length).unwrap_or(0)];
        self.inner.read_exact(&mut payload)?;
        if masked {
            for (index, byte) in payload.iter_mut().enumerate() {
                *byte ^= mask[index % 4];
            }
        }
        Ok((fin, opcode, payload))
    }
}

impl<S: Read + Write> Read for WebSocket<S> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        if !self.pending.is_empty() {
            let taken = self.pending.len().min(buffer.len());
            buffer[..taken].copy_from_slice(&self.pending[..taken]);
            self.pending.drain(..taken);
            return Ok(taken);
        }
        match self.read_data_frame()? {
            None => Ok(0),
            Some(message) => {
                let taken = message.len().min(buffer.len());
                buffer[..taken].copy_from_slice(&message[..taken]);
                if taken < message.len() {
                    self.pending.extend_from_slice(&message[taken..]);
                }
                Ok(taken)
            }
        }
    }
}

impl<S: Read + Write> Write for WebSocket<S> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        self.write_frame(OPCODE_BINARY, buffer)?;
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Read the response head, stopping at the blank line.
fn read_response_head<S: Read>(inner: &mut S) -> io::Result<String> {
    let mut head = Vec::with_capacity(256);
    let mut byte = [0_u8; 1];
    while head.len() < 8192 {
        let read = inner.read(&mut byte)?;
        if read == 0 {
            break;
        }
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    if head.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "the exit closed the connection instead of answering the WebSocket upgrade",
        ));
    }
    Ok(String::from_utf8_lossy(&head).into_owned())
}

/// `base64(sha1(key ‖ GUID))`, the value the server must echo in `Sec-WebSocket-Accept`.
fn accept_for(key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(GUID.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(hasher.finalize())
}

/// A fresh 16-byte key, base64 as the handshake spells it.
fn random_key() -> io::Result<String> {
    Ok(base64::engine::general_purpose::STANDARD.encode(random_key_bytes()?))
}

fn random_key_bytes() -> io::Result<[u8; 16]> {
    let mut bytes = [0_u8; 16];
    getrandom::getrandom(&mut bytes).map_err(io::Error::other)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The accept value from RFC 6455 §1.3, which a browser and every server agree on.
    #[test]
    fn the_accept_hash_matches_the_rfc_example() {
        assert_eq!(
            accept_for("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    /// A client frame is masked, and the mask is part of the same byte as a short length.
    /// A sink that reads as empty, so the frame writer can be exercised alone.
    struct Sink(Vec<u8>);

    impl Read for Sink {
        fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }

    impl Write for Sink {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            self.0.extend_from_slice(buffer);
            Ok(buffer.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_short_client_frame_sets_the_mask_bit_beside_its_length() {
        let mut socket = WebSocket {
            inner: Sink(Vec::new()),
            pending: Vec::new(),
        };
        socket
            .write_frame(OPCODE_BINARY, b"hello")
            .unwrap_or_default();
        let sink = &socket.inner.0;
        assert_eq!(sink[0], 0x82, "fin + binary");
        assert_eq!(sink[1] & 0x80, 0x80, "mask bit set");
        assert_eq!(sink[1] & 0x7F, 5, "length in the same byte");
        assert_eq!(sink.len(), 2 + 4 + 5, "header, four mask bytes, payload");
    }
}
