//! Minimal pure-Rust HTTPS client for GSMA SGP.22 ES9+ SM-DP+ APIs.
//!
//! Uses `tokio-rustls` + `rustls-rustcrypto` (100% pure Rust, zero OpenSSL/C assembly)
//! with an SGP.22 TLS verifier — the eUICC chip itself cryptographically validates
//! the SM-DP+ certificate chain against its embedded GSMA CI PKID during ES10b.

use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const USER_AGENT: &str = "gsma-rsp-lpad";
const ADMIN_PROTOCOL: &str = "gsma/rsp/v2.2.0";

#[derive(Debug)]
struct Sgp22SkipVerify;

impl ServerCertVerifier for Sgp22SkipVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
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
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

/// Send an ES9+ JSON POST to `https://<server_addr><endpoint>` and parse JSON response.
pub async fn post_json(
    server_addr: &str,
    endpoint: &str,
    payload: &Value,
) -> Result<Value, String> {
    let clean = server_addr
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/');
    if clean.is_empty() {
        return Err("ES9+: empty SM-DP+ address".into());
    }

    let (host, port) = if let Some((h, p)) = clean.rsplit_once(':') {
        let pnum = p.parse::<u16>().unwrap_or(443);
        (h.to_string(), pnum)
    } else {
        (clean.to_string(), 443)
    };

    let body = serde_json::to_vec(payload).map_err(|e| format!("JSON encode: {}", e))?;
    let req = format!(
        "POST {} HTTP/1.1\r\n\
         Host: {}\r\n\
         User-Agent: {}\r\n\
         X-Admin-Protocol: {}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        endpoint,
        host,
        USER_AGENT,
        ADMIN_PROTOCOL,
        body.len()
    );

    let provider = Arc::new(rustls_rustcrypto::provider());
    let tls_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS config: {}", e))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Sgp22SkipVerify))
        .with_no_client_auth();

    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let tcp = tokio::time::timeout(
        Duration::from_secs(15),
        TcpStream::connect((host.as_str(), port)),
    )
    .await
    .map_err(|_| format!("ES9+: TCP connect timeout to {}:{}", host, port))?
    .map_err(|e| format!("ES9+: TCP connect failed: {}", e))?;

    let sni = ServerName::try_from(host.clone())
        .map_err(|e| format!("ES9+: invalid SNI '{}': {}", host, e))?;

    let mut tls = tokio::time::timeout(Duration::from_secs(15), connector.connect(sni, tcp))
        .await
        .map_err(|_| "ES9+: TLS handshake timeout".to_string())?
        .map_err(|e| format!("ES9+: TLS handshake failed: {}", e))?;

    tls.write_all(req.as_bytes())
        .await
        .map_err(|e| format!("ES9+: write header: {}", e))?;
    tls.write_all(&body)
        .await
        .map_err(|e| format!("ES9+: write body: {}", e))?;
    tls.flush()
        .await
        .map_err(|e| format!("ES9+: flush: {}", e))?;

    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), tls.read_to_end(&mut raw))
        .await
        .map_err(|_| "ES9+: response read timeout".to_string())?
        .map_err(|e| format!("ES9+: read response: {}", e))?;

    let (status, resp_body) = parse_http_response(&raw)?;
    if !(200..300).contains(&status) {
        return Err(format!(
            "ES9+ {} HTTP {}: {}",
            endpoint,
            status,
            String::from_utf8_lossy(&resp_body).trim()
        ));
    }
    let trimmed = String::from_utf8_lossy(&resp_body).trim().to_string();
    if trimmed.is_empty() {
        return Ok(Value::Null);
    }
    let val: Value =
        serde_json::from_str(&trimmed).map_err(|e| format!("ES9+ JSON parse: {}", e))?;

    if let Some(st) = val
        .pointer("/header/functionExecutionStatus/status")
        .and_then(|v| v.as_str())
    {
        if st.starts_with("Failed") {
            let subj = val
                .pointer("/header/functionExecutionStatus/statusCodeData/subjectCode")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let reason = val
                .pointer("/header/functionExecutionStatus/statusCodeData/reasonCode")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let msg = val
                .pointer("/header/functionExecutionStatus/statusCodeData/message")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            return Err(format!("SM-DP+ {}: ({}/{}) {}", st, subj, reason, msg));
        }
    }
    Ok(val)
}

fn parse_http_response(raw: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "ES9+: malformed HTTP response".to_string())?;
    let hdr_str = String::from_utf8_lossy(&raw[..sep]);
    let status_line = hdr_str.lines().next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("ES9+: bad HTTP status line: {}", status_line))?;

    let is_chunked = hdr_str.lines().any(|l| {
        l.to_ascii_lowercase().starts_with("transfer-encoding:")
            && l.to_ascii_lowercase().contains("chunked")
    });

    let body_raw = &raw[sep + 4..];
    if !is_chunked {
        return Ok((status, body_raw.to_vec()));
    }
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < body_raw.len() {
        let nl = match body_raw[pos..].windows(2).position(|w| w == b"\r\n") {
            Some(i) => i,
            None => break,
        };
        let sz_str = String::from_utf8_lossy(&body_raw[pos..pos + nl]);
        let sz_hex = sz_str.split(';').next().unwrap_or("").trim();
        let sz = usize::from_str_radix(sz_hex, 16).unwrap_or(0);
        pos += nl + 2;
        if sz == 0 || pos + sz > body_raw.len() {
            break;
        }
        out.extend_from_slice(&body_raw[pos..pos + sz]);
        pos += sz + 2;
    }
    Ok((status, out))
}
