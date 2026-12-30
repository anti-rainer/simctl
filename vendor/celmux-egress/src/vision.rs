//! XTLS-Vision padding, following sing-box's `sing-vmess/vless/vision.go`.
//!
//! Vision wraps the *payload* of a VLESS stream in a padding envelope so no stable
//! length or timing fingerprint remains, and stops wrapping once it has seen enough
//! traffic to know what it carries.
//!
//! Two structural facts decide where this sits in the stack, and both are easy to get
//! backwards:
//!
//! - **The VLESS request and response headers are not framed.** sing-box's client
//!   writes the request header straight to the raw connection (`remoteConn.Write(nil)`
//!   reaches `c.ExtendedConn`, the TLS stream) and reads the response header the same
//!   way; only the payload passes through Vision. Sending a framed header makes the
//!   server read a frame where it expects a request, and it closes.
//! - **The first frame is `CONTINUE`, not `END`.** Padding stops only once the packet
//!   filter is spent - `numberOfPacketToFilter` starts at 8 and drops by one per buffer
//!   seen in either direction - without TLS having been recognised. Ending on the very
//!   first write leaves the peer's parser mid-protocol.
//!
//! A frame is:
//!
//! ```text
//! [uuid(16)] command(1) content_len(2 BE) padding_len(2 BE) content padding
//! ```
//!
//! The uuid appears only on the first frame *this side* sends, so a peer expects a
//! 21-byte header once and 5-byte headers after. Commands: `0x00` continue, `0x01` end,
//! `0x02` switch to direct. After END or DIRECT the rest of the connection is raw bytes
//! in both directions.
//!
//! Not implemented: the DIRECT switch. It fires only when the inner stream is TLS 1.3
//! *and* the transport can hand back the raw socket. Traffic carried here - IKE and ESP
//! datagrams, or a plain TCP request - never looks like TLS, so this side always ends
//! padding with END, which is also what sing-box sends when it cannot switch.

use std::io::{self, Read, Write};
use std::time::Duration;

use crate::EgressStream;

const UUID_LEN: usize = 16;
const HEADER_LEN: usize = UUID_LEN + 5;
const SHORT_HEADER_LEN: usize = 5;

const COMMAND_CONTINUE: u8 = 0x00;
const COMMAND_END: u8 = 0x01;
const COMMAND_DIRECT: u8 = 0x02;

/// Xray's own chunk size, which also keeps the u16 length fields honest.
const CHUNK_LIMIT: usize = 8192 - HEADER_LEN;
/// How many buffers are inspected before framing stops on its own.
const FILTER_BUDGET: i32 = 8;

const TLS_HANDSHAKE: u8 = 0x16;
const TLS_APPLICATION_DATA: u8 = 0x17;
const TLS_MAJOR: u8 = 0x03;
const TLS_CLIENT_HELLO: u8 = 0x01;
const TLS_SERVER_HELLO: u8 = 0x02;

/// A stream whose payload is wrapped in Vision padding.
#[derive(Debug)]
pub struct Vision<S> {
    inner: S,
    uuid: [u8; UUID_LEN],

    // ── write side ──
    write_padding: bool,
    write_uuid_sent: bool,
    seen_client_hello: bool,
    seen_server_hello: bool,

    // ── read side ──
    /// Bytes read from the inner stream that have not been handed out yet.
    pending: Vec<u8>,
    /// The peer stopped framing; everything after is raw.
    read_through: bool,
    /// A frame header has been parsed and its content/padding are being consumed.
    read_framed: bool,
    framing_started: bool,
    header_want: usize,
    remaining_content: usize,
    remaining_padding: usize,
    current_command: u8,

    packets_to_filter: i32,
}

impl<S> Vision<S>
where
    S: Read + Write,
{
    /// Frame everything this side writes; the first frame carries the uuid.
    #[must_use]
    pub fn new(inner: S, uuid: [u8; UUID_LEN]) -> Self {
        Self {
            inner,
            uuid,
            write_padding: true,
            write_uuid_sent: false,
            seen_client_hello: false,
            seen_server_hello: false,
            pending: Vec::new(),
            read_through: false,
            read_framed: false,
            framing_started: false,
            header_want: HEADER_LEN,
            remaining_content: 0,
            remaining_padding: 0,
            current_command: COMMAND_CONTINUE,
            packets_to_filter: FILTER_BUDGET,
        }
    }

    /// Wrap a stream that carries no flow. One type covers both cases so callers never
    /// branch on "is Vision on": an exit without a flow returns the same type and every
    /// read and write is a straight delegation.
    #[must_use]
    pub fn passthrough(inner: S) -> Self {
        Self {
            inner,
            uuid: [0_u8; UUID_LEN],
            write_padding: false,
            write_uuid_sent: true,
            seen_client_hello: false,
            seen_server_hello: false,
            pending: Vec::new(),
            read_through: true,
            read_framed: false,
            framing_started: false,
            header_want: HEADER_LEN,
            remaining_content: 0,
            remaining_padding: 0,
            current_command: COMMAND_CONTINUE,
            packets_to_filter: 0,
        }
    }

    /// The wrapped stream. The VLESS headers travel on it directly, outside the
    /// framing - see the module comment.
    #[must_use]
    pub fn inner(&self) -> &S {
        &self.inner
    }

    /// Mutable access, for writing the request header unframed.
    pub fn inner_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    fn fill(&mut self) -> io::Result<()> {
        let mut chunk = [0_u8; 8192];
        let read = self.inner.read(&mut chunk)?;
        self.pending.extend_from_slice(&chunk[..read]);
        Ok(())
    }

    /// One buffer seen. The reference drops this counter per buffer in both directions,
    /// and recognising a TLS hello marks the stream.
    fn observe(&mut self, buffer: &[u8]) {
        if self.packets_to_filter <= 0 {
            return;
        }
        self.packets_to_filter -= 1;
        if buffer.len() > 6 && buffer[0] == TLS_HANDSHAKE && buffer[1] == TLS_MAJOR {
            if buffer[5] == TLS_CLIENT_HELLO {
                self.seen_client_hello = true;
            } else if buffer[5] == TLS_SERVER_HELLO {
                self.seen_server_hello = true;
            }
        }
    }

    fn build_frame(&self, command: u8, content: &[u8]) -> Vec<u8> {
        // Short TLS-shaped frames are padded into the 900..1400 range so their length
        // carries nothing; anything else gets a random length below 256.
        let padding_len = if content.len() < 900 && self.seen_client_hello {
            (random_u32() as usize % 500) + 900 - content.len()
        } else if content.len() < 900 {
            random_u32() as usize % 256
        } else {
            0
        };

        let mut frame = Vec::with_capacity(HEADER_LEN + content.len() + padding_len);
        if !self.write_uuid_sent {
            frame.extend_from_slice(&self.uuid);
        }
        frame.push(command);
        frame.extend_from_slice(&(content.len() as u16).to_be_bytes());
        frame.extend_from_slice(&(padding_len as u16).to_be_bytes());
        frame.extend_from_slice(content);
        frame.resize(frame.len() + padding_len, 0);
        frame
    }
}

impl<S: Read + Write> Write for Vision<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let chunk = buf.len().min(CHUNK_LIMIT);

        if self.packets_to_filter > 0 {
            self.observe(&buf[..chunk]);
        }
        if !self.write_padding {
            return self.inner.write(&buf[..chunk]);
        }

        // Padding ends once the filter budget is spent and no TLS hello was seen.
        let starts_application_data = chunk >= 3
            && buf[0] == TLS_APPLICATION_DATA
            && buf[1] == TLS_MAJOR
            && self.seen_client_hello;
        let command = if starts_application_data
            || (!self.seen_server_hello && self.packets_to_filter <= 1)
        {
            self.write_padding = false;
            COMMAND_END
        } else {
            COMMAND_CONTINUE
        };

        let frame = self.build_frame(command, &buf[..chunk]);
        self.inner.write_all(&frame)?;
        self.write_uuid_sent = true;
        Ok(chunk)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl<S: Read + Write> Read for Vision<S> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if self.read_through {
                if !self.pending.is_empty() {
                    let take = self.pending.len().min(out.len());
                    out[..take].copy_from_slice(&self.pending[..take]);
                    self.pending.drain(..take);
                    return Ok(take);
                }
                return self.inner.read(out);
            }

            if self.pending.is_empty() {
                self.fill()?;
                if self.pending.is_empty() {
                    return Ok(0);
                }
            }

            if !self.framing_started {
                // A peer frames only if its stream opens with our uuid. A raw response
                // header arrives here, and anything not starting with the uuid is
                // passed through untouched.
                if self.pending.len() < self.header_want {
                    self.fill()?;
                    continue;
                }
                if self.pending[..UUID_LEN] != self.uuid {
                    self.read_through = true;
                    continue;
                }
                self.framing_started = true;
            }

            if !self.read_framed {
                if self.pending.len() < self.header_want {
                    self.fill()?;
                    continue;
                }
                let offset = if self.header_want == HEADER_LEN {
                    UUID_LEN
                } else {
                    0
                };
                self.current_command = self.pending[offset];
                self.remaining_content = usize::from(u16::from_be_bytes([
                    self.pending[offset + 1],
                    self.pending[offset + 2],
                ]));
                self.remaining_padding = usize::from(u16::from_be_bytes([
                    self.pending[offset + 3],
                    self.pending[offset + 4],
                ]));
                self.pending.drain(..self.header_want);
                self.header_want = SHORT_HEADER_LEN;
                self.read_framed = true;
            }

            if self.remaining_content > 0 {
                if self.pending.is_empty() {
                    self.fill()?;
                    if self.pending.is_empty() {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "vision frame ended before its content did",
                        ));
                    }
                }
                let take = self
                    .remaining_content
                    .min(self.pending.len())
                    .min(out.len());
                out[..take].copy_from_slice(&self.pending[..take]);
                self.pending.drain(..take);
                self.remaining_content -= take;
                return Ok(take);
            }

            if self.remaining_padding > 0 {
                let take = self.remaining_padding.min(self.pending.len());
                self.pending.drain(..take);
                self.remaining_padding -= take;
                continue;
            }

            // Frame complete: the command says what follows.
            self.read_framed = false;
            match self.current_command {
                COMMAND_CONTINUE => self.framing_started = true,
                COMMAND_END | COMMAND_DIRECT => self.read_through = true,
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("vision frame carried an unknown command {other:#04x}"),
                    ));
                }
            }
        }
    }
}

impl<S: EgressStream> EgressStream for Vision<S> {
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

fn random_u32() -> u32 {
    let mut bytes = [0_u8; 4];
    if getrandom::getrandom(&mut bytes).is_err() {
        // Fixed padding is fine: this is length camouflage, not a key.
        return 0;
    }
    u32::from_le_bytes(bytes)
}
