//! v2ray's `httpupgrade` transport: an HTTP/1.1 upgrade to a raw byte stream.
//!
//! It looks like WebSocket and deliberately is not: the handshake reuses the same headers
//! (`Connection: Upgrade`, `Upgrade: websocket`) so it passes the same middleboxes, but after
//! the `101` there are **no frames** - the connection carries the protocol's bytes directly.
//! A client that keeps framing after the upgrade talks to nobody.
//!
//! The reference implementation sends no `Sec-WebSocket-Key` and does not check for an accept
//! hash, so neither does this: what it verifies is the status and the two upgrade headers.
//!
//! One detail that only shows up against a fast server: the reader may already hold bytes of
//! the tunnel when the response head ends. Those are payload, not leftovers - dropping them
//! truncates the first message.

use std::io::{self, Read, Write};

/// What a share link says about the transport.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Options {
    /// Request path, `/` when the link says nothing.
    pub path: String,
    /// `Host` header. Empty means the exit's TLS server name.
    pub host: String,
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

/// A stream that has been upgraded and now passes bytes through unchanged.
pub struct HttpUpgrade<S> {
    inner: S,
    /// Bytes the handshake read past the response head, which belong to the tunnel.
    pending: Vec<u8>,
}

impl<S: Read + Write> HttpUpgrade<S> {
    pub fn connect(mut inner: S, host_header: &str, options: &Options) -> io::Result<Self> {
        let mut request = Vec::with_capacity(192);
        request.extend_from_slice(b"GET ");
        request.extend_from_slice(options.path().as_bytes());
        request.extend_from_slice(b" HTTP/1.1\r\nHost: ");
        request.extend_from_slice(host_header.as_bytes());
        // The same two headers WebSocket uses, without the WebSocket key or version: this
        // transport wants the middlebox treatment, not the framing.
        request.extend_from_slice(b"\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n");
        inner.write_all(&request)?;
        inner.flush()?;

        let (head, pending) = read_head(&mut inner)?;
        let status_ok = head
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .is_some_and(|code| code == "101");
        let connection_ok = header_value(&head, "connection")
            .is_some_and(|value| value.eq_ignore_ascii_case("upgrade"));
        let upgrade_ok = header_value(&head, "upgrade")
            .is_some_and(|value| value.eq_ignore_ascii_case("websocket"));
        if !status_ok || !connection_ok || !upgrade_ok {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "the exit refused the httpupgrade handshake: {}",
                    head.lines().next().unwrap_or_default().trim()
                ),
            ));
        }
        Ok(Self { inner, pending })
    }
}

impl<S: Read + Write> Read for HttpUpgrade<S> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if !self.pending.is_empty() {
            let taken = self.pending.len().min(buffer.len());
            buffer[..taken].copy_from_slice(&self.pending[..taken]);
            self.pending.drain(..taken);
            return Ok(taken);
        }
        self.inner.read(buffer)
    }
}

impl<S: Read + Write> Write for HttpUpgrade<S> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.inner.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Read the response head and return it with whatever arrived after it.
fn read_head<S: Read>(inner: &mut S) -> io::Result<(String, Vec<u8>)> {
    let mut raw = Vec::with_capacity(256);
    let mut chunk = [0_u8; 1024];
    loop {
        let read = inner.read(&mut chunk)?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the exit closed the connection during the httpupgrade handshake",
            ));
        }
        raw.extend_from_slice(&chunk[..read]);
        if let Some(end) = find_head_end(&raw) {
            let head = String::from_utf8_lossy(&raw[..end]).into_owned();
            // Everything past the blank line is already tunnel payload.
            return Ok((head, raw[end..].to_vec()));
        }
        if raw.len() > 16 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the httpupgrade response head never ended",
            ));
        }
    }
}

fn find_head_end(data: &[u8]) -> Option<usize> {
    data.windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|at| at + 4)
}

fn header_value(head: &str, name: &str) -> Option<String> {
    head.lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .find(|(key, _)| key.trim().eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_head_ends_at_the_blank_line_and_the_rest_is_payload() {
        let (head, pending) = read_head(
            &mut &b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\nBYTES"[..],
        )
        .expect("head");
        assert!(head.starts_with("HTTP/1.1 101"));
        assert_eq!(pending, b"BYTES");
    }
}
