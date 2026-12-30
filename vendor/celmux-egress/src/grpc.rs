//! gRPC as a transport for a proxy protocol, over an HTTP/2 client written here.
//!
//! Every reference implementation of this transport - v2ray's `gun`, Qv2ray's `gun-lite`,
//! sing-box's `v2raygrpclite` - is an HTTP/2 client wearing a gRPC frame. sing-box's "lite"
//! variant still imports `golang.org/x/net/http2`; there is no smaller shape than a real
//! HTTP/2 implementation, so this module is one.
//!
//! What is deliberately small: exactly one request, exactly one stream, no HPACK dynamic
//! table. Request headers are encoded as HPACK literals *without* indexing (no Huffman, no
//! table), and header blocks that arrive from the server are skipped rather than decoded -
//! a header block is length-delimited and self-contained, so a client that does not need
//! the values can ignore it without losing sync. The data path, flow control and the frame
//! loop are complete, because those are what a tunnel actually depends on.
//!
//! The gRPC framing over that stream is v2ray's, byte for byte:
//!
//! ```text
//! 00 | len(4, big endian) | 0a | uvarint(payload len) | payload
//! ```
//!
//! The `0a` is protobuf field 1 with wire type 2 - a `bytes` field - and the uvarint inside
//! it repeats the length. A peer that omits either one answers with a gRPC status this
//! client cannot read, which is why the shape is spelled out rather than guessed.

use std::io::{self, Read, Write};

/// The HTTP/2 connection preface from RFC 9113 §3.4.
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

const FRAME_DATA: u8 = 0x0;
const FRAME_HEADERS: u8 = 0x1;
const FRAME_RST_STREAM: u8 = 0x3;
const FRAME_SETTINGS: u8 = 0x4;
const FRAME_PING: u8 = 0x6;
const FRAME_GOAWAY: u8 = 0x7;
const FRAME_WINDOW_UPDATE: u8 = 0x8;
const FRAME_CONTINUATION: u8 = 0x9;

const FLAG_END_STREAM: u8 = 0x1;
const FLAG_ACK: u8 = 0x1;
const FLAG_END_HEADERS: u8 = 0x4;
const FLAG_PADDED: u8 = 0x8;

/// The one stream this connection ever opens: client streams are odd and start at 1.
const STREAM_ID: u32 = 1;

const DEFAULT_WINDOW: i64 = 65_535;
const MAX_FRAME_PAYLOAD: usize = 16_384;

const SETTINGS_INITIAL_WINDOW_SIZE: u16 = 0x4;

/// What a share link says about the gRPC transport.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Options {
    /// `serviceName` from the link. Empty means v2ray's default, `GunService`.
    pub service_name: String,
    /// The `:authority` value. Empty means the exit's TLS server name.
    pub host: String,
}

impl Options {
    #[must_use]
    pub fn service_name(&self) -> &str {
        if self.service_name.trim().is_empty() {
            "GunService"
        } else {
            &self.service_name
        }
    }

    #[must_use]
    pub fn path(&self) -> String {
        format!("/{}/Tun", self.service_name())
    }
}

/// What a share link says about the plain HTTP/2 transport: where the call goes.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HttpOptions {
    pub path: String,
    pub host: String,
}

impl HttpOptions {
    #[must_use]
    pub fn path(&self) -> &str {
        if self.path.is_empty() {
            "/"
        } else {
            &self.path
        }
    }
}

/// The gRPC-named view of the HTTP/2 connection, for the callers that speak gRPC.
pub type Grpc<S> = H2<S>;

/// An HTTP/2 connection carrying one call, framed as gRPC or as raw bytes.
pub struct H2<S> {
    inner: S,
    /// Bytes of the current gRPC message that the caller has not consumed yet.
    pending: Vec<u8>,
    /// How much of the current message body is still to be read off the wire.
    read_remaining: u64,
    /// Connection-level send window.
    send_window: i64,
    /// Stream-level send window, seeded from the peer's SETTINGS.
    stream_send_window: i64,
    /// Bytes received on this connection since the last WINDOW_UPDATE we sent.
    received_since_update: i64,
    /// The peer ended the stream, or the connection failed.
    finished: bool,
    /// Whether payloads carry the gRPC envelope. The plain HTTP/2 transport uses this
    /// connection with the envelope off: same framing, same flow control, raw bytes.
    envelope: bool,
}

impl<S: Read + Write> H2<S> {
    /// Open the connection and start the gRPC call.
    pub fn connect(inner: S, host: &str, tls: bool, options: &Options) -> io::Result<Self> {
        Self::connect_with(
            inner,
            host,
            tls,
            &options.path(),
            &options.host,
            "POST",
            &[
                ("content-type", "application/grpc"),
                // gRPC requires the client to accept trailers.
                ("te", "trailers"),
                ("user-agent", "grpc-go/1.48.0"),
            ],
            true,
        )
    }

    /// Open the connection, send the preface and the one request head.
    #[allow(clippy::too_many_arguments)]
    fn connect_with(
        inner: S,
        host: &str,
        tls: bool,
        path: &str,
        host_header: &str,
        method: &str,
        headers: &[(&str, &str)],
        envelope: bool,
    ) -> io::Result<Self> {
        let mut stream = Self {
            inner,
            pending: Vec::new(),
            read_remaining: 0,
            send_window: DEFAULT_WINDOW,
            stream_send_window: DEFAULT_WINDOW,
            received_since_update: 0,
            finished: false,
            envelope,
        };
        stream.inner.write_all(PREFACE)?;
        stream.send_frame(FRAME_SETTINGS, 0, 0, &[])?;

        // The peer's INITIAL_WINDOW_SIZE is our starting stream window, so its SETTINGS must
        // be read before the call begins.
        loop {
            let (kind, flags, id, payload) = stream.read_frame()?;
            if kind == FRAME_SETTINGS && flags & FLAG_ACK == 0 {
                stream.apply_settings(&payload)?;
                stream.send_frame(FRAME_SETTINGS, FLAG_ACK, 0, &[])?;
                break;
            }
            stream.handle_control(kind, flags, id, &payload)?;
        }

        let authority = if host_header.is_empty() {
            host
        } else {
            host_header
        };
        let scheme = if tls { "https" } else { "http" };
        let mut block = Vec::with_capacity(256);
        hpack_literal(&mut block, ":method", method);
        hpack_literal(&mut block, ":scheme", scheme);
        hpack_literal(&mut block, ":path", path);
        hpack_literal(&mut block, ":authority", authority);
        for (name, value) in headers {
            hpack_literal(&mut block, name, value);
        }
        stream.send_frame(FRAME_HEADERS, FLAG_END_HEADERS, STREAM_ID, &block)?;
        stream.inner.flush()?;
        Ok(stream)
    }

    /// Open an HTTP/2 connection whose body is the tunnel itself.
    ///
    /// This is v2ray's `http` transport (what the panel calls h2): the same connection as a
    /// gRPC exit, one header set different - method `PUT`, no gRPC content type - and no
    /// per-message envelope. Data flows as request body up and response body down.
    pub fn connect_plain(
        inner: S,
        host: &str,
        tls: bool,
        path: &str,
        host_header: &str,
        alpn_h2: bool,
    ) -> io::Result<Self> {
        let mut stream = Self::connect_with(
            inner,
            host,
            tls,
            path,
            host_header,
            "PUT",
            &[
                ("content-type", "application/octet-stream"),
                ("user-agent", "celmux"),
            ],
            alpn_h2,
        )?;
        stream.envelope = false;
        Ok(stream)
    }

    fn send_frame(&mut self, kind: u8, flags: u8, id: u32, payload: &[u8]) -> io::Result<()> {
        let length = u32::try_from(payload.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame too large"))?;
        let mut head = [0_u8; 9];
        head[0] = (length >> 16) as u8;
        head[1] = (length >> 8) as u8;
        head[2] = length as u8;
        head[3] = kind;
        head[4] = flags;
        head[5..9].copy_from_slice(&(id & 0x7FFF_FFFF).to_be_bytes());
        self.inner.write_all(&head)?;
        self.inner.write_all(payload)
    }

    fn read_frame(&mut self) -> io::Result<(u8, u8, u32, Vec<u8>)> {
        let mut head = [0_u8; 9];
        self.inner.read_exact(&mut head)?;
        let length =
            (usize::from(head[0]) << 16) | (usize::from(head[1]) << 8) | usize::from(head[2]);
        // A frame larger than the RFC default is a protocol error we refuse rather than
        // allocate for.
        if length > 1 << 20 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("HTTP/2 frame of {length} bytes is larger than this client accepts"),
            ));
        }
        let kind = head[3];
        let flags = head[4];
        let id = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7FFF_FFFF;
        let mut payload = vec![0_u8; length];
        self.inner.read_exact(&mut payload)?;
        Ok((kind, flags, id, payload))
    }

    fn apply_settings(&mut self, payload: &[u8]) -> io::Result<()> {
        for entry in payload.chunks_exact(6) {
            let identifier = u16::from_be_bytes([entry[0], entry[1]]);
            let value = u32::from_be_bytes([entry[2], entry[3], entry[4], entry[5]]);
            if identifier == SETTINGS_INITIAL_WINDOW_SIZE {
                // The peer's value replaces ours; the difference applies to open streams.
                let window = i64::from(value);
                self.stream_send_window += window - DEFAULT_WINDOW;
            }
        }
        Ok(())
    }

    /// Reply to what the peer needs answered and note what ends the stream.
    fn handle_control(&mut self, kind: u8, flags: u8, id: u32, payload: &[u8]) -> io::Result<()> {
        match kind {
            FRAME_SETTINGS => {
                if flags & FLAG_ACK == 0 {
                    self.apply_settings(payload)?;
                    self.send_frame(FRAME_SETTINGS, FLAG_ACK, 0, &[])?;
                }
            }
            FRAME_PING => {
                if flags & FLAG_ACK == 0 {
                    self.send_frame(FRAME_PING, FLAG_ACK, 0, payload)?;
                }
            }
            FRAME_WINDOW_UPDATE => {
                if payload.len() >= 4 {
                    let increment = i64::from(
                        u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                            & 0x7FFF_FFFF,
                    );
                    if id == 0 {
                        self.send_window += increment;
                    } else if id == STREAM_ID {
                        self.stream_send_window += increment;
                    }
                }
            }
            FRAME_GOAWAY => {
                let code = if payload.len() >= 8 {
                    u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]])
                } else {
                    0
                };
                // NO_ERROR is a graceful shutdown: a server that has sent everything then
                // says goodbye. Treating it as a failure turns every completed transfer
                // that ends with a close into an error.
                if code == 0 {
                    self.finished = true;
                    return Ok(());
                }
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    format!("the exit closed the HTTP/2 connection (code {code})"),
                ));
            }
            FRAME_RST_STREAM if id == STREAM_ID => {
                let code = if payload.len() >= 4 {
                    u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                } else {
                    0
                };
                // The same for a stream reset: code 0 is how a gRPC call completes when the
                // server has no message left to send. Only a non-zero code is a fault.
                if code == 0 {
                    self.finished = true;
                    return Ok(());
                }
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    format!("the exit reset the gRPC stream (code {code})"),
                ));
            }
            _ => {}
        }
        Ok(())
    }

    /// Read one frame and take whatever the gRPC layer needs from it.
    fn pump(&mut self) -> io::Result<()> {
        loop {
            let (kind, flags, id, payload) = self.read_frame()?;
            match kind {
                FRAME_DATA if id == STREAM_ID => {
                    let body = data_body(flags, &payload)?;
                    self.pending.extend_from_slice(body);
                    self.received_since_update += body.len() as i64;
                    // Give the window back as we consume: a tunnel that never returns it
                    // stalls after 64 KiB, which reads as the exit going quiet.
                    if self.received_since_update >= DEFAULT_WINDOW / 2 {
                        let increment = self.received_since_update as u32;
                        self.received_since_update = 0;
                        self.send_frame(FRAME_WINDOW_UPDATE, 0, 0, &increment.to_be_bytes())?;
                        self.send_frame(
                            FRAME_WINDOW_UPDATE,
                            0,
                            STREAM_ID,
                            &increment.to_be_bytes(),
                        )?;
                        self.inner.flush()?;
                    }
                    if flags & FLAG_END_STREAM != 0 {
                        self.finished = true;
                    }
                    if !self.pending.is_empty() {
                        return Ok(());
                    }
                }
                FRAME_HEADERS if id == STREAM_ID => {
                    // A header block is skipped, not decoded: it is self-contained, and this
                    // client has no use for the values. END_STREAM on it is the trailers,
                    // which end the call.
                    if flags & FLAG_END_HEADERS == 0 {
                        loop {
                            let (next_kind, next_flags, _, _) = self.read_frame()?;
                            if next_kind != FRAME_CONTINUATION || next_flags & FLAG_END_HEADERS != 0
                            {
                                break;
                            }
                        }
                    }
                    if flags & FLAG_END_STREAM != 0 {
                        self.finished = true;
                        return Ok(());
                    }
                }
                _ => self.handle_control(kind, flags, id, &payload)?,
            }
            if self.finished && self.pending.is_empty() {
                return Ok(());
            }
        }
    }
}

/// Wrap one payload in the gRPC message envelope v2ray uses.
fn encode_message(payload: &[u8]) -> Vec<u8> {
    let mut varint = [0_u8; 10];
    let varint_len = put_uvarint(&mut varint, payload.len() as u64);
    let body_len = 1 + varint_len + payload.len();
    let mut message = Vec::with_capacity(5 + body_len);
    message.push(0);
    message.extend_from_slice(&(body_len as u32).to_be_bytes());
    // Protobuf field 1, wire type 2, then the length repeated as a uvarint.
    message.push(0x0A);
    message.extend_from_slice(&varint[..varint_len]);
    message.extend_from_slice(payload);
    message
}

impl<S: Read + Write> Read for H2<S> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        if self.pending.is_empty() {
            if self.finished {
                return Ok(0);
            }
            self.pump()?;
            if self.pending.is_empty() {
                return Ok(0);
            }
        }
        if !self.envelope {
            // The HTTP/2 transport hands the response body up as it is.
            let take = buffer.len().min(self.pending.len());
            buffer[..take].copy_from_slice(&self.pending[..take]);
            self.pending.drain(..take);
            return Ok(take);
        }
        // Strip the six-byte envelope of a message before handing bytes up: flag, length,
        // and the protobuf tag that precedes the inner length.
        if self.read_remaining == 0 {
            if self.pending.len() < 6 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "a gRPC message is shorter than its own envelope",
                ));
            }
            if self.pending[5] != 0x0A {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "the exit framed its gRPC message with {:#04x} instead of a bytes field",
                        self.pending[5]
                    ),
                ));
            }
            let mut cursor = 6;
            let length = read_uvarint(&self.pending, &mut cursor)?;
            self.pending.drain(..cursor);
            self.read_remaining = length;
            if self.read_remaining == 0 {
                return Ok(0);
            }
        }
        let take = buffer.len().min(self.pending.len());
        buffer[..take].copy_from_slice(&self.pending[..take]);
        self.pending.drain(..take);
        self.read_remaining -= take as u64;
        Ok(take)
    }
}

impl<S: Read + Write> Write for H2<S> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let message = if self.envelope {
            encode_message(buffer)
        } else {
            buffer.to_vec()
        };
        let mut sent = 0;
        while sent < message.len() {
            // Flow control is per connection and per stream; the smaller window decides.
            while self.send_window <= 0 || self.stream_send_window <= 0 {
                if self.finished {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "the exit ended the gRPC stream while a message was being sent",
                    ));
                }
                // Nothing to send until the peer returns window: only window updates and
                // control frames can arrive here.
                let (kind, flags, id, payload) = self.read_frame()?;
                if kind == FRAME_DATA || kind == FRAME_HEADERS {
                    self.handle_control(kind, flags, id, &payload).ok();
                    continue;
                }
                self.handle_control(kind, flags, id, &payload)?;
            }
            let window = self.send_window.min(self.stream_send_window);
            let chunk = (message.len() - sent)
                .min(MAX_FRAME_PAYLOAD)
                .min(window as usize);
            // No END_STREAM on any of these: the call is a tunnel and stays open until the
            // session closes.
            self.send_frame(FRAME_DATA, 0, STREAM_ID, &message[sent..sent + chunk])?;
            self.send_window -= chunk as i64;
            self.stream_send_window -= chunk as i64;
            sent += chunk;
        }
        self.inner.flush()?;
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// The body of a DATA frame, with padding and the pad-length byte removed.
fn data_body(flags: u8, payload: &[u8]) -> io::Result<&[u8]> {
    if flags & FLAG_PADDED == 0 {
        return Ok(payload);
    }
    let pad = *payload.first().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "a padded DATA frame is empty")
    })?;
    let end = payload.len().checked_sub(usize::from(pad)).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "padding exceeds the frame body")
    })?;
    if end < 1 {
        return Ok(&[]);
    }
    Ok(&payload[1..end])
}

/// HPACK literal header field without indexing, new name, no Huffman.
///
/// Indexing is not used because a dynamic table would then have to be tracked on both
/// sides for one request; literals are a few bytes larger and stateless.
fn hpack_literal(block: &mut Vec<u8>, name: &str, value: &str) {
    block.push(0x00);
    put_hpack_string(block, name);
    put_hpack_string(block, value);
}

fn put_hpack_string(block: &mut Vec<u8>, text: &str) {
    let bytes = text.as_bytes();
    debug_assert!(
        bytes.len() < 127,
        "header values here are short by construction"
    );
    block.push(bytes.len() as u8);
    block.extend_from_slice(bytes);
}

fn put_uvarint(out: &mut [u8; 10], mut value: u64) -> usize {
    let mut index = 0;
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out[index] = byte;
        index += 1;
        if value == 0 {
            return index;
        }
    }
}

fn read_uvarint(data: &[u8], cursor: &mut usize) -> io::Result<u64> {
    let mut value = 0_u64;
    let mut shift = 0;
    loop {
        let byte = *data.get(*cursor).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "a gRPC length is truncated")
        })?;
        *cursor += 1;
        value |= u64::from(byte & 0x7F) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        shift += 7;
        if shift >= 64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "a gRPC length does not fit in 64 bits",
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The envelope v2ray uses: zero flag, big-endian length, bytes field, uvarint, payload.
    /// A padded DATA frame yields its body without the pad byte or the padding.
    #[test]
    fn the_grpc_envelope_matches_the_reference_bytes() {
        let message = encode_message(b"abc");
        assert_eq!(message[0], 0x00);
        assert_eq!(&message[1..5], &5_u32.to_be_bytes(), "1 + 1 + 3");
        assert_eq!(message[5], 0x0A, "protobuf field 1, wire type 2");
        assert_eq!(message[6], 3, "uvarint repeats the length");
        assert_eq!(&message[7..], b"abc");
        let body = data_body(FLAG_PADDED, &[2, b'a', b'b', b'c', 0, 0]);
        assert_eq!(body.ok(), Some(&b"abc"[..]));
    }

    /// A literal header block starts with 0x00 and both strings length-prefixed.
    #[test]
    fn a_literal_header_carries_its_own_lengths() {
        let mut block = Vec::new();
        hpack_literal(&mut block, ":method", "POST");
        assert_eq!(block[0], 0x00);
        assert_eq!(block[1], 7);
        assert_eq!(&block[2..9], b":method");
        assert_eq!(block[9], 4);
        assert_eq!(&block[10..14], b"POST");
    }
}
