//! The stream under a proxy session, with the transport layers stacked on it.
//!
//! Every protocol here is spoken over a byte stream that may be plain TCP, TLS over TCP, or
//! a WebSocket inside either. Which one is a property of the exit, not of the protocol, so
//! the layering lives in one place instead of an enum per protocol - three copies of the
//! same `Plain | Tls` enum is what made adding WebSocket mean editing three files twice.
//!
//! The socket is kept beside the stream because a wrapped stream cannot answer
//! `set_read_timeout`: once TLS or framing sits on top, the only handle that reaches the
//! socket is the one saved before it was moved.

use std::io::{self, Read, Write};
use std::net::TcpStream;

use crate::ws;

/// Anything that reads and writes bytes: the shape every layer here shares.
///
/// `Send` is part of the contract because a session is moved onto the thread that runs the
/// IMS exchange.
pub trait ReadWrite: Read + Write + Send {}
impl<T: Read + Write + Send + ?Sized> ReadWrite for T {}

/// A proxy session's stream plus the socket beneath it.
pub struct Layered {
    stream: Box<dyn ReadWrite>,
    socket: TcpStream,
}

impl Layered {
    /// Wrap a stream that is already built, keeping a socket handle for timeouts.
    #[must_use]
    pub fn wrap(stream: impl ReadWrite + 'static, socket: TcpStream) -> Self {
        Self {
            stream: Box::new(stream),
            socket,
        }
    }

    /// Stack a WebSocket on top of the current stream.
    ///
    /// The caller has already done TLS if the exit wants it: WebSocket is a transport, so it
    /// sits above the encryption rather than beside it.
    pub fn websocket(self, host_header: &str, options: &ws::Options) -> io::Result<Self> {
        let socket = self.socket;
        let stream = ws::WebSocket::connect(self.stream, host_header, options)?;
        Ok(Self {
            stream: Box::new(stream),
            socket,
        })
    }

    /// Stack the gRPC transport on top of the current stream.
    ///
    /// The TLS layer underneath must have negotiated `h2`: an exit that falls back to
    /// HTTP/1.1 makes the first frame look corrupt rather than unsupported.
    pub fn grpc(self, host: &str, tls: bool, options: &crate::grpc::Options) -> io::Result<Self> {
        let socket = self.socket;
        let stream = crate::grpc::Grpc::connect(self.stream, host, tls, options)?;
        Ok(Self {
            stream: Box::new(stream),
            socket,
        })
    }

    /// Stack the httpupgrade transport on top of the current stream.
    ///
    /// After the upgrade this is a plain byte pipe: no framing, no messages.
    pub fn httpupgrade(
        self,
        host_header: &str,
        options: &crate::httpupgrade::Options,
    ) -> io::Result<Self> {
        let socket = self.socket;
        let stream = crate::httpupgrade::HttpUpgrade::connect(self.stream, host_header, options)?;
        Ok(Self {
            stream: Box::new(stream),
            socket,
        })
    }

    /// Stack the plain HTTP/2 transport (what a panel calls `h2`) on the current stream.
    ///
    /// Same connection as a gRPC exit, one header set different and no per-message
    /// envelope: the request body *is* the tunnel.
    pub fn http2(self, host: &str, tls: bool, path: &str, host_header: &str) -> io::Result<Self> {
        let socket = self.socket;
        let stream =
            crate::grpc::H2::connect_plain(self.stream, host, tls, path, host_header, tls)?;
        Ok(Self {
            stream: Box::new(stream),
            socket,
        })
    }

    /// The socket, for deadlines that have to reach past the wrapping layers.
    #[must_use]
    pub fn tcp(&self) -> &TcpStream {
        &self.socket
    }
}

impl std::fmt::Debug for Layered {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The stream itself has no useful debug shape, and dialling details belong in the
        // log the caller writes - name the socket, which is what a support question asks.
        write!(formatter, "Layered({:?})", self.socket.peer_addr().ok())
    }
}

impl Read for Layered {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.stream.read(buffer)
    }
}

impl Write for Layered {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.stream.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// The `Host` header a WebSocket handshake should carry.
///
/// A CDN routes on the name, so the exit's address is the last choice and only when the
/// link gives nothing better. An explicit `host=` wins over the TLS server name, which wins
/// over `address:port`.
#[must_use]
pub fn websocket_host(options: &ws::Options, server_name: &str, host: &str, port: u16) -> String {
    if !options.host.is_empty() {
        return options.host.clone();
    }
    if !server_name.trim().is_empty() {
        return server_name.to_owned();
    }
    format!("{host}:{port}")
}
