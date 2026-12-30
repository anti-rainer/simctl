//! Small HTTPS-capable HTTP client for notifications.
//!
//! - Validates certificates against the bundled Mozilla root store by default.
//! - Supports an explicit per-channel opt-out for self-hosted HTTPS endpoints.
//! - Can route the TCP connection through an upstream HTTP or SOCKS5 proxy
//!   (the proxy resolves the destination hostname when using SOCKS5).

use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;

use crate::proxy::{self, ProxyEntry};

const MAX_RESPONSE_BYTES: usize = 640 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(12);

#[derive(Debug, Clone)]
pub struct HttpResult {
    pub status: u16,
    pub status_line: String,
    pub body: String,
    /// Raw `Date:` response header, used to calibrate devices without an RTC.
    pub date: Option<String>,
}

pub async fn post_json(
    url: &str,
    payload: &Value,
    proxy_entry: Option<&ProxyEntry>,
    allow_invalid_certs: bool,
) -> Result<HttpResult, String> {
    let body = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    request(
        "POST",
        url,
        &[("Content-Type", "application/json")],
        Some(&body),
        proxy_entry,
        allow_invalid_certs,
    )
    .await
}

pub struct RawResponse {
    pub status: u16,
    pub status_line: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub date: Option<String>,
}

impl RawResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

pub enum HttpStream {
    Plain(tokio::net::TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>),
}

pub struct PersistentHttp {
    stream: HttpStream,
}

impl PersistentHttp {
    pub async fn open(
        parsed: &ParsedUrl,
        proxy_entry: Option<&ProxyEntry>,
        allow_invalid_certs: bool,
    ) -> Result<Self, String> {
        let stream = tokio::time::timeout(
            IO_TIMEOUT,
            proxy::connect_tcp(&parsed.host, parsed.port, proxy_entry),
        )
        .await
        .map_err(|_| format!("连接 {}:{} 超时", parsed.host, parsed.port))?
        .map_err(|e| format!("直连 {}:{} 失败: {}", parsed.host, parsed.port, e))?;
        if parsed.https {
            let tls_cfg = build_tls_config(allow_invalid_certs)?;
            let connector = TlsConnector::from(Arc::new(tls_cfg));
            let sni = ServerName::try_from(parsed.host.clone())
                .map_err(|_| format!("无效的 TLS 主机名: {}", parsed.host))?;
            let tls = tokio::time::timeout(IO_TIMEOUT, connector.connect(sni, stream))
                .await
                .map_err(|_| "TLS 握手超时".to_string())?
                .map_err(|e| format!("TLS 握手失败: {}", e))?;
            Ok(Self {
                stream: HttpStream::Tls(Box::new(tls)),
            })
        } else {
            Ok(Self {
                stream: HttpStream::Plain(stream),
            })
        }
    }

    pub async fn send(
        &mut self,
        method: &str,
        parsed: &ParsedUrl,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<RawResponse, String> {
        let has_header = |name: &str| headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(name));
        let mut request = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\n",
            method,
            parsed.path,
            parsed.host_header()
        );
        if !has_header("user-agent") {
            request.push_str("User-Agent: simctl/1\r\n");
        }
        if !has_header("accept") {
            request.push_str("Accept: */*\r\n");
        }
        if !has_header("connection") {
            request.push_str("Connection: close\r\n");
        }
        for (k, v) in headers {
            if k.eq_ignore_ascii_case("host") {
                continue;
            }
            request.push_str(k);
            request.push_str(": ");
            request.push_str(v);
            request.push_str("\r\n");
        }
        let body_len = body.map(|b| b.len()).unwrap_or(0);
        if body.is_some() {
            request.push_str(&format!("Content-Length: {}\r\n", body_len));
        }
        request.push_str("\r\n");
        let mut wire = request.into_bytes();
        if let Some(b) = body {
            wire.extend_from_slice(b);
        }
        let mut resp = Vec::new();
        match &mut self.stream {
            HttpStream::Tls(tls) => {
                tokio::time::timeout(IO_TIMEOUT, tls.write_all(&wire))
                    .await
                    .map_err(|_| "发送请求超时".to_string())?
                    .map_err(|e| format!("发送请求失败: {}", e))?;
                read_response(tls, &mut resp).await?;
            }
            HttpStream::Plain(stream) => {
                tokio::time::timeout(IO_TIMEOUT, stream.write_all(&wire))
                    .await
                    .map_err(|_| "发送请求超时".to_string())?
                    .map_err(|e| format!("发送请求失败: {}", e))?;
                read_response(stream, &mut resp).await?;
            }
        }
        parse_response(&resp)
    }
}

fn parse_response(resp: &[u8]) -> Result<RawResponse, String> {
    let split = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "HTTP 响应头不完整".to_string())?;
    let head = String::from_utf8_lossy(&resp[..split]).to_string();
    let raw_body = &resp[split + 4..];
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("").trim().to_string();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("HTTP 响应状态行无效: {}", status_line))?;
    let mut header_list = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            header_list.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let chunked = header_list.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    });
    let date = header_list
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("date"))
        .map(|(_, v)| v.clone());
    let body = if chunked {
        decode_chunked(raw_body)
    } else {
        raw_body.to_vec()
    };
    Ok(RawResponse {
        status,
        status_line,
        headers: header_list,
        body,
        date,
    })
}

pub async fn request_raw(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    proxy_entry: Option<&ProxyEntry>,
    allow_invalid_certs: bool,
) -> Result<RawResponse, String> {
    let parsed = ParsedUrl::parse(url)?;
    let mut conn = PersistentHttp::open(&parsed, proxy_entry, allow_invalid_certs).await?;
    conn.send(method, &parsed, headers, body).await
}

pub async fn request(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    proxy_entry: Option<&ProxyEntry>,
    allow_invalid_certs: bool,
) -> Result<HttpResult, String> {
    let raw = request_raw(method, url, headers, body, proxy_entry, allow_invalid_certs).await?;
    Ok(HttpResult {
        status: raw.status,
        status_line: raw.status_line,
        body: String::from_utf8_lossy(&raw.body).to_string(),
        date: raw.date,
    })
}

fn decode_chunked(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = data.windows(2).position(|w| w == b"\r\n") {
        let size_line = String::from_utf8_lossy(&data[..pos]);
        let size_token = size_line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_token, 16) else {
            break;
        };
        data = &data[pos + 2..];
        if size == 0 {
            break;
        }
        let take = size.min(data.len());
        out.extend_from_slice(&data[..take]);
        data = &data[take..];
        if data.starts_with(b"\r\n") {
            data = &data[2..];
        }
    }
    out
}

async fn read_response<S: AsyncReadExt + Unpin>(
    stream: &mut S,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let mut buf = [0u8; 4096];
    let mut content_length: Option<usize> = None;
    let mut body_start: Option<usize> = None;
    loop {
        let n = match tokio::time::timeout(IO_TIMEOUT, stream.read(&mut buf)).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(format!("读取响应失败: {}", e)),
            Err(_) => {
                if out.is_empty() {
                    return Err("读取响应超时".into());
                }
                break;
            }
        };
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
        if body_start.is_none() {
            if let Some(pos) = out.windows(4).position(|w| w == b"\r\n\r\n") {
                body_start = Some(pos + 4);
                let head = String::from_utf8_lossy(&out[..pos]);
                for line in head.lines() {
                    let lower = line.to_ascii_lowercase();
                    if let Some(value) = lower.strip_prefix("content-length:") {
                        content_length = value.trim().parse::<usize>().ok();
                    }
                }
            }
        }
        if let (Some(start), Some(length)) = (body_start, content_length) {
            if out.len() >= start + length {
                out.truncate(start + length);
                break;
            }
        }
        if out.len() >= MAX_RESPONSE_BYTES {
            out.truncate(MAX_RESPONSE_BYTES);
            break;
        }
    }
    if out.is_empty() {
        return Err("服务器无响应".into());
    }
    Ok(())
}

fn build_tls_config(allow_invalid_certs: bool) -> Result<ClientConfig, String> {
    let provider = Arc::new(rustls_rustcrypto::provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?;
    if allow_invalid_certs {
        return Ok(builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PermissiveVerifier))
            .with_no_client_auth());
    }
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Ok(builder.with_root_certificates(roots).with_no_client_auth())
}

#[derive(Debug)]
struct PermissiveVerifier;

impl ServerCertVerifier for PermissiveVerifier {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::ED25519,
        ]
    }
}

pub struct ParsedUrl {
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl ParsedUrl {
    pub fn parse(url: &str) -> Result<Self, String> {
        let url = url.trim();
        let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = url.strip_prefix("http://") {
            (false, r)
        } else {
            return Err("URL 必须以 http:// 或 https:// 开头".into());
        };
        if rest.is_empty() || rest.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err("URL 格式无效".into());
        }
        let (authority, path): (&str, String) = match rest.find('/') {
            Some(i) => (&rest[..i], rest[i..].to_string()),
            None => match rest.find('?') {
                Some(i) => (&rest[..i], format!("/{}", &rest[i..])),
                None => (rest, "/".to_string()),
            },
        };
        if authority.is_empty() || authority.contains('@') {
            return Err("URL 主机部分无效".into());
        }
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let end = v6.find(']').ok_or("URL 的 IPv6 地址缺少 ]")?;
            let host = &v6[..end];
            if host.parse::<std::net::Ipv6Addr>().is_err() {
                return Err("URL 的 IPv6 地址无效".into());
            }
            let tail = &v6[end + 1..];
            let port = if let Some(p) = tail.strip_prefix(':') {
                p.parse::<u16>().map_err(|_| "URL 端口无效".to_string())?
            } else if tail.is_empty() {
                if https {
                    443
                } else {
                    80
                }
            } else {
                return Err("URL 主机格式无效".into());
            };
            (host.to_string(), port)
        } else if let Some((h, p)) = authority.rsplit_once(':') {
            if h.contains(':') {
                return Err("IPv6 地址需写成 [addr]".into());
            }
            (
                h.to_string(),
                p.parse::<u16>().map_err(|_| "URL 端口无效".to_string())?,
            )
        } else {
            (authority.to_string(), if https { 443 } else { 80 })
        };
        if host.is_empty() || host.len() > 253 || port == 0 {
            return Err("URL 主机或端口无效".into());
        }
        if !host.parse::<std::net::IpAddr>().is_ok()
            && !host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
        {
            return Err("URL 主机名无效".into());
        }
        Ok(Self {
            https,
            host,
            port,
            path: if path.is_empty() {
                "/".into()
            } else {
                path.to_string()
            },
        })
    }

    pub fn host_header(&self) -> String {
        let default_port = if self.https { 443 } else { 80 };
        let host = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == default_port {
            host
        } else {
            format!("{}:{}", host, self.port)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_parsing_and_host_header() {
        let u = ParsedUrl::parse("https://api.telegram.org/bot123/sendMessage?x=1").unwrap();
        assert!(u.https);
        assert_eq!(u.host, "api.telegram.org");
        assert_eq!(u.port, 443);
        assert_eq!(u.path, "/bot123/sendMessage?x=1");
        assert_eq!(u.host_header(), "api.telegram.org");

        let u = ParsedUrl::parse("http://192.168.1.2:8080/hook").unwrap();
        assert!(!u.https);
        assert_eq!(u.port, 8080);
        assert_eq!(u.host_header(), "192.168.1.2:8080");
        assert!(ParsedUrl::parse("ftp://x/").is_err());
        assert!(ParsedUrl::parse("https://user@host/").is_err());
        let u = ParsedUrl::parse("http://[::1]:9000/a").unwrap();
        assert_eq!(u.host, "::1");
        assert_eq!(u.host_header(), "[::1]:9000");
    }

    #[test]
    fn decodes_chunked_bodies() {
        let raw = b"1c\r\nversion: 2\r\nplmn: \"310280\"\r\n\r\n0\r\n\r\n";
        let decoded = decode_chunked(raw);
        assert_eq!(
            String::from_utf8_lossy(&decoded),
            "version: 2\r\nplmn: \"310280\"\r\n"
        );
        assert!(decode_chunked(b"not-chunked").is_empty());
    }
}
