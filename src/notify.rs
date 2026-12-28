//! Pure-Rust HTTP/HTTPS multi-channel SMS forwarder for ZTE U10S.
//!
//! Supports Bark, Feishu/Lark, Telegram Bot, WeCom, DingTalk, PushPlus, and Generic JSON Webhook
//! over both HTTP and HTTPS using the existing `tokio-rustls` + `rustls-rustcrypto` stack.

use std::fs;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::config::Config;
use crate::sms::{self, SmsMessage};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotifyConfig {
    pub enabled: bool,
    pub channel: String, // "webhook" | "bark" | "feishu" | "telegram" | "wecom" | "dingtalk" | "pushplus"
    pub url: String,
    pub token: String,   // Telegram bot token / PushPlus token / optional Bearer
    pub target: String,  // Telegram chat_id / Bark group
    pub title_prefix: String,
}

impl Default for NotifyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            channel: "feishu".into(),
            url: String::new(),
            token: String::new(),
            target: String::new(),
            title_prefix: "[U10S SMS]".into(),
        }
    }
}

pub fn load_config(cfg: &Config) -> NotifyConfig {
    fs::read_to_string(&cfg.notify_config_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_config(cfg: &Config, nc: &NotifyConfig) -> Result<(), String> {
    let data = serde_json::to_string_pretty(nc).map_err(|e| e.to_string())?;
    fs::write(&cfg.notify_config_path, data).map_err(|e| format!("save notify config: {}", e))
}

/// Spawn lightweight background SMS watcher (polls `vowifi_sms.log` every 4s for new lines).
pub fn spawn_sms_watcher(cfg: Arc<Config>) {
    if cfg.demo {
        return;
    }
    tokio::spawn(async move {
        let mut last_count = sms::list_messages(&cfg)
            .into_iter()
            .filter(|m| m.direction == "in")
            .count();

        loop {
            tokio::time::sleep(Duration::from_secs(4)).await;
            let nc = load_config(&cfg);
            let incoming: Vec<SmsMessage> = sms::list_messages(&cfg)
                .into_iter()
                .filter(|m| m.direction == "in")
                .collect();
            if incoming.len() > last_count {
                let new_n = incoming.len() - last_count;
                last_count = incoming.len();
                if nc.enabled {
                    // list_messages is sorted newest-first
                    for msg in incoming.iter().take(new_n).rev() {
                        if let Err(e) = forward_sms(&nc, msg).await {
                            eprintln!("[notify] forward failed: {}", e);
                        }
                    }
                }
            } else if incoming.len() < last_count {
                last_count = incoming.len();
            }
        }
    });
}

pub async fn forward_sms(nc: &NotifyConfig, msg: &SmsMessage) -> Result<String, String> {
    let prefix = if nc.title_prefix.trim().is_empty() {
        "[U10S SMS]"
    } else {
        nc.title_prefix.trim()
    };
    let title = format!("{} 来自 {}", prefix, msg.peer);
    let body_text = if let Some(otp) = &msg.otp {
        format!(
            "验证码: {}\n发件人: {}\n接收号: {}\n时间: {}\n\n{}",
            otp, msg.peer, msg.local, msg.timestamp, msg.text
        )
    } else {
        format!(
            "发件人: {}\n接收号: {}\n时间: {}\n\n{}",
            msg.peer, msg.local, msg.timestamp, msg.text
        )
    };

    let (url, payload) = match nc.channel.as_str() {
        "bark" => {
            let u = nc.url.trim().trim_end_matches('/');
            if u.is_empty() {
                return Err("Bark URL is required (e.g. https://api.day.app/<key>)".into());
            }
            let target_url = if u.ends_with("/push") {
                u.to_string()
            } else {
                u.to_string()
            };
            (
                target_url,
                json!({
                    "title": title,
                    "body": body_text,
                    "group": if nc.target.is_empty() { "SimCtl" } else { nc.target.as_str() },
                }),
            )
        }
        "feishu" => {
            if nc.url.trim().is_empty() {
                return Err("Feishu webhook URL is required".into());
            }
            (
                nc.url.trim().to_string(),
                json!({
                    "msg_type": "text",
                    "content": { "text": format!("{}\n{}", title, body_text) }
                }),
            )
        }
        "wecom" => {
            if nc.url.trim().is_empty() {
                return Err("WeCom webhook URL is required".into());
            }
            (
                nc.url.trim().to_string(),
                json!({
                    "msgtype": "text",
                    "text": { "content": format!("{}\n{}", title, body_text) }
                }),
            )
        }
        "dingtalk" => {
            if nc.url.trim().is_empty() {
                return Err("DingTalk webhook URL is required".into());
            }
            (
                nc.url.trim().to_string(),
                json!({
                    "msgtype": "text",
                    "text": { "content": format!("{}\n{}", title, body_text) }
                }),
            )
        }
        "telegram" => {
            if nc.token.trim().is_empty() || nc.target.trim().is_empty() {
                return Err("Telegram Bot Token and Chat ID are required".into());
            }
            let base = if nc.url.trim().is_empty() {
                "https://api.telegram.org".to_string()
            } else {
                nc.url.trim().trim_end_matches('/').to_string()
            };
            (
                format!("{}/bot{}/sendMessage", base, nc.token.trim()),
                json!({
                    "chat_id": nc.target.trim(),
                    "text": format!("{}\n{}", title, body_text),
                }),
            )
        }
        "pushplus" => {
            if nc.token.trim().is_empty() {
                return Err("PushPlus Token is required".into());
            }
            (
                "https://www.pushplus.plus/send".to_string(),
                json!({
                    "token": nc.token.trim(),
                    "title": title,
                    "content": body_text,
                }),
            )
        }
        _ => {
            if nc.url.trim().is_empty() {
                return Err("Webhook URL is required".into());
            }
            (
                nc.url.trim().to_string(),
                json!({
                    "source": "simctl",
                    "title": title,
                    "from": msg.peer,
                    "to": msg.local,
                    "timestamp": msg.timestamp,
                    "otp": msg.otp,
                    "text": msg.text,
                }),
            )
        }
    };

    post_json_url(&url, &payload).await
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

async fn post_json_url(url: &str, payload: &Value) -> Result<String, String> {
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err("URL must start with http:// or https://".into());
    };

    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().unwrap_or(if https { 443 } else { 80 })),
        None => (host_port.to_string(), if https { 443 } else { 80 }),
    };

    let body = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    let req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        path,
        host_port,
        body.len()
    );

    let tcp = tokio::time::timeout(
        Duration::from_secs(10),
        TcpStream::connect((host.as_str(), port)),
    )
    .await
    .map_err(|_| format!("Connect timeout to {}:{}", host, port))?
    .map_err(|e| format!("Connect failed: {}", e))?;

    let mut resp = Vec::new();
    if https {
        let provider = Arc::new(rustls_rustcrypto::provider());
        let tls_cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PermissiveVerifier))
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let sni = ServerName::try_from(host.clone()).map_err(|e| e.to_string())?;
        let mut tls = tokio::time::timeout(Duration::from_secs(10), connector.connect(sni, tcp))
            .await
            .map_err(|_| "TLS handshake timeout".to_string())?
            .map_err(|e| format!("TLS failed: {}", e))?;
        tls.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
        tls.write_all(&body).await.map_err(|e| e.to_string())?;
        let _ = tokio::time::timeout(Duration::from_secs(10), tls.read_to_end(&mut resp)).await;
    } else {
        let mut tcp = tcp;
        tcp.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
        tcp.write_all(&body).await.map_err(|e| e.to_string())?;
        let _ = tokio::time::timeout(Duration::from_secs(10), tcp.read_to_end(&mut resp)).await;
    }

    let text = String::from_utf8_lossy(&resp);
    let first = text.lines().next().unwrap_or("").to_string();
    if first.contains(" 200") || first.contains(" 201") || first.contains(" 204") {
        Ok(first)
    } else {
        Err(format!("Forward failed: {}", first))
    }
}
