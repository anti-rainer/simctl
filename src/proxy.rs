//! Proxy center: named upstream HTTP/SOCKS5 exits plus an optional LAN-local
//! HTTP/SOCKS5 outbound proxy. The single-device build stores everything in
//! `/mnt/userdata/simctl_proxy.json` and never exposes credentials publicly.

use std::fs;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use crate::config::Config;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProxyEntry {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    /// `socks5` or `http` (HTTP CONNECT).
    #[serde(default = "default_kind")]
    pub kind: String,
    /// `host:port` or `[ipv6]:port`.
    #[serde(default)]
    pub addr: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub method: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sni: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub flow: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub public_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub short_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub transport: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub transport_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub transport_host: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub transport_service: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub obfs_password: String,
    #[serde(default)]
    pub skip_verify: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl Default for ProxyEntry {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            kind: default_kind(),
            addr: String::new(),
            username: String::new(),
            password: String::new(),
            method: String::new(),
            sni: String::new(),
            flow: String::new(),
            public_key: String::new(),
            short_id: String::new(),
            transport: String::new(),
            transport_path: String::new(),
            transport_host: String::new(),
            transport_service: String::new(),
            obfs_password: String::new(),
            skip_verify: false,
            enabled: true,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionTraffic {
    #[serde(default)]
    pub upload: u64,
    #[serde(default)]
    pub download: u64,
    #[serde(default)]
    pub total: u64,
    #[serde(default)]
    pub expires_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AirportSubscription {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub user_agent: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub node_count: u64,
    #[serde(default)]
    pub traffic: Option<SubscriptionTraffic>,
    #[serde(default)]
    pub fetched_at: Option<i64>,
    #[serde(default)]
    pub last_error: Option<String>,
}

impl Default for AirportSubscription {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            url: String::new(),
            user_agent: String::new(),
            enabled: true,
            node_count: 0,
            traffic: None,
            fetched_at: None,
            last_error: None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CountryRule {
    #[serde(default)]
    pub country_code: String,
    #[serde(default)]
    pub upstream_proxy_id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl Default for CountryRule {
    fn default() -> Self {
        Self {
            country_code: String::new(),
            upstream_proxy_id: String::new(),
            enabled: true,
        }
    }
}

fn default_kind() -> String {
    "socks5".into()
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LocalProxyConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_listen_addr")]
    pub listen_addr: String,
    #[serde(default = "default_listen_port")]
    pub listen_port: u16,
    #[serde(default)]
    pub auth_enabled: bool,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
}

fn default_listen_addr() -> String {
    "0.0.0.0".into()
}

fn default_listen_port() -> u16 {
    1080
}

impl Default for LocalProxyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_addr: default_listen_addr(),
            listen_port: default_listen_port(),
            auth_enabled: false,
            username: String::new(),
            password: String::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ProxyConfig {
    #[serde(default)]
    pub proxies: Vec<ProxyEntry>,
    /// Optional fallback exit for notifications and other outbound HTTP.
    #[serde(default)]
    pub default_id: String,
    #[serde(default)]
    pub subscriptions: Vec<AirportSubscription>,
    #[serde(default)]
    pub country_rules: Vec<CountryRule>,
    /// Explicit exit for the VoWiFi tunnel; country rules apply when empty.
    #[serde(default)]
    pub vowifi_proxy_id: String,
    #[serde(default)]
    pub local: LocalProxyConfig,
}

pub fn load_config(cfg: &Config) -> ProxyConfig {
    fs::read_to_string(&cfg.proxy_config_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .map(normalize_config)
        .unwrap_or_default()
}

pub fn save_config(cfg: &Config, mut pc: ProxyConfig) -> Result<ProxyConfig, String> {
    normalize_config_in_place(&mut pc);
    validate_config(&pc)?;
    let data = serde_json::to_string_pretty(&pc).map_err(|e| e.to_string())?;
    fs::write(&cfg.proxy_config_path, data).map_err(|e| format!("save proxy config: {}", e))?;
    Ok(pc)
}

pub fn normalize_config(mut pc: ProxyConfig) -> ProxyConfig {
    normalize_config_in_place(&mut pc);
    pc
}

fn normalize_config_in_place(pc: &mut ProxyConfig) {
    pc.default_id = pc.default_id.trim().to_string();
    for (idx, p) in pc.proxies.iter_mut().enumerate() {
        p.id = p.id.trim().to_string();
        if p.id.is_empty() {
            p.id = format!("proxy-{}", idx + 1);
        }
        p.name = p.name.trim().to_string();
        p.kind = p.kind.trim().to_ascii_lowercase();
        if p.kind == "socks5h" || p.kind == "socks" {
            p.kind = "socks5".into();
        }
        p.addr = p.addr.trim().to_string();
        p.username = p.username.trim().to_string();
        if p.kind == "ss" {
            p.kind = "shadowsocks".into();
        }
        if p.kind == "reality" {
            p.kind = "vless".into();
        }
        p.method = p.method.trim().to_ascii_lowercase();
        p.sni = p.sni.trim().to_string();
        p.transport = p.transport.trim().to_ascii_lowercase();
        if p.transport == "tcp" || p.transport == "raw" {
            p.transport.clear();
        }
        p.transport_path = p.transport_path.trim().to_string();
        p.transport_host = p.transport_host.trim().to_string();
        p.transport_service = p.transport_service.trim().to_string();
        p.flow = p.flow.trim().to_string();
        p.public_key = p.public_key.trim().to_string();
        p.short_id = p.short_id.trim().to_string();
    }
    for (idx, sub) in pc.subscriptions.iter_mut().enumerate() {
        sub.id = sub.id.trim().to_string();
        if sub.id.is_empty() {
            sub.id = format!("sub-{}", idx + 1);
        }
        sub.name = sub.name.trim().to_string();
        sub.url = sub.url.trim().to_string();
        sub.user_agent = sub.user_agent.trim().to_string();
    }
    for rule in pc.country_rules.iter_mut() {
        rule.country_code = rule.country_code.trim().to_ascii_uppercase();
        rule.upstream_proxy_id = rule.upstream_proxy_id.trim().to_string();
    }
    pc.vowifi_proxy_id = pc.vowifi_proxy_id.trim().to_string();
    pc.local.listen_addr = pc.local.listen_addr.trim().to_string();
    pc.local.username = pc.local.username.trim().to_string();
}

pub fn validate_config(pc: &ProxyConfig) -> Result<(), String> {
    if pc.proxies.len() > 32 {
        return Err("最多 32 个上游代理".into());
    }
    let mut ids = std::collections::BTreeSet::new();
    for p in &pc.proxies {
        validate_entry(p)?;
        if !ids.insert(p.id.as_str()) {
            return Err(format!("代理 id 重复: {}", p.id));
        }
    }
    if !pc.default_id.is_empty() && !ids.contains(pc.default_id.as_str()) {
        return Err("默认代理不存在".into());
    }
    if !pc.vowifi_proxy_id.is_empty() && !ids.contains(pc.vowifi_proxy_id.as_str()) {
        return Err("VoWiFi 出站代理不存在".into());
    }
    if pc.subscriptions.len() > 32 {
        return Err("最多 32 个机场订阅".into());
    }
    let mut sub_ids = std::collections::BTreeSet::new();
    for sub in &pc.subscriptions {
        if sub.id.is_empty() || sub.id.len() > 64 || sub.id.chars().any(|c| c.is_control()) {
            return Err("订阅 id 不合法".into());
        }
        if !sub_ids.insert(sub.id.as_str()) {
            return Err(format!("订阅 id 重复: {}", sub.id));
        }
        if sub.url.is_empty()
            || !(sub.url.starts_with("http://") || sub.url.starts_with("https://"))
        {
            return Err(format!("订阅 {} 的链接无效", sub.id));
        }
    }
    let mut rule_countries = std::collections::BTreeSet::new();
    for rule in &pc.country_rules {
        let code = rule.country_code.as_str();
        if code.len() != 2 || !code.bytes().all(|b| b.is_ascii_alphabetic()) {
            return Err("国家规则必须使用两位 ISO 国家代码".into());
        }
        if !rule_countries.insert(code) {
            return Err(format!("国家规则重复: {}", code));
        }
        if !ids.contains(rule.upstream_proxy_id.as_str()) {
            return Err(format!("国家规则 {} 指向的代理不存在", code));
        }
    }
    validate_local(&pc.local)
}

pub fn validate_entry(p: &ProxyEntry) -> Result<(), String> {
    if p.id.is_empty() || p.id.len() > 64 || p.id.chars().any(|c| c.is_control()) {
        return Err("代理 id 不合法".into());
    }
    if p.name.chars().count() > 64 {
        return Err("代理名称过长".into());
    }
    if !crate::egress::SUPPORTED_KINDS.contains(&p.kind.as_str()) {
        return Err(format!("不支持的代理类型: {}", p.kind));
    }
    let (_host, port) = split_host_port(&p.addr)?;
    if port == 0 {
        return Err("代理端口不能为 0".into());
    }
    if p.username.len() > 255 || p.password.len() > 512 {
        return Err("代理认证信息过长".into());
    }
    if (p.kind == "socks5" || p.kind == "http") && p.username.is_empty() && !p.password.is_empty() {
        return Err("填写代理密码时必须同时填写用户名".into());
    }
    if p.kind != "socks5"
        && p.kind != "http"
        && p.password.trim().is_empty()
        && p.kind != "vless"
        && p.kind != "vmess"
    {
        return Err("该协议需要填写密码/UUID".into());
    }
    if !matches!(
        p.transport.as_str(),
        "" | "ws" | "grpc" | "http" | "h2" | "httpupgrade"
    ) {
        return Err(format!("不支持的传输方式: {}", p.transport));
    }
    Ok(())
}

/// Resolve the exit used for the VoWiFi tunnel: explicit choice, then the
/// country rule for the SIM's home country. Without either, VoWiFi goes direct
/// (the panel default proxy is for notifications, not for IMS transport).
pub fn resolve_vowifi_proxy(pc: &ProxyConfig, country_code: &str) -> Option<ProxyEntry> {
    if !pc.vowifi_proxy_id.trim().is_empty() {
        return find_proxy(pc, &pc.vowifi_proxy_id)
            .filter(|proxy| proxy.enabled)
            .cloned();
    }
    let country = country_code.trim().to_ascii_uppercase();
    if !country.is_empty() {
        if let Some(rule) = pc
            .country_rules
            .iter()
            .find(|rule| rule.enabled && rule.country_code.eq_ignore_ascii_case(&country))
        {
            if let Some(proxy) = find_proxy(pc, &rule.upstream_proxy_id) {
                if proxy.enabled {
                    return Some(proxy.clone());
                }
            }
        }
    }
    None
}

pub fn validate_local(local: &LocalProxyConfig) -> Result<(), String> {
    if local.listen_addr.is_empty() {
        return Err("本地代理监听地址不能为空".into());
    }
    if local.listen_addr.parse::<IpAddr>().is_err() {
        return Err("本地代理监听地址必须是 IP 地址".into());
    }
    if local.listen_port == 0 {
        return Err("本地代理端口不能为 0".into());
    }
    if local.auth_enabled {
        if local.username.is_empty() {
            return Err("启用认证时本地代理用户名不能为空".into());
        }
        if local.password.len() > 255 || local.username.len() > 255 {
            return Err("本地代理认证信息过长".into());
        }
    }
    Ok(())
}

/// Split `host:port` / `[v6]:port`. IPv6 literals require brackets.
pub fn split_host_port(addr: &str) -> Result<(String, u16), String> {
    let addr = addr.trim();
    if addr.is_empty()
        || addr.len() > 255
        || addr.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("代理地址必须为 host:port".into());
    }
    let (host, port_str) = if let Some(rest) = addr.strip_prefix('[') {
        let end = rest.find(']').ok_or("IPv6 地址缺少 ]")?;
        let host = &rest[..end];
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("IPv6 地址不合法".into());
        }
        let tail = &rest[end + 1..];
        let port = tail.strip_prefix(':').ok_or("代理地址缺少端口")?;
        (host.to_string(), port)
    } else {
        let (host, port) = addr.rsplit_once(':').ok_or("代理地址必须包含端口")?;
        if host.is_empty() || host.contains(':') {
            return Err("IPv6 地址请写成 [addr]:port".into());
        }
        if host.len() > 253
            || host
                .chars()
                .any(|c| !(c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_'))
        {
            return Err("代理主机名不合法".into());
        }
        (host.to_string(), port)
    };
    let port: u16 = port_str.parse().map_err(|_| "代理端口不合法".to_string())?;
    if port == 0 {
        return Err("代理端口不能为 0".into());
    }
    Ok((host, port))
}

pub fn find_proxy<'a>(pc: &'a ProxyConfig, id: &str) -> Option<&'a ProxyEntry> {
    if id.trim().is_empty() {
        return None;
    }
    pc.proxies.iter().find(|p| p.id == id.trim() && p.enabled)
}

/// Resolve the exit a notification should use: explicit id, else the panel default.
pub fn resolve_for_notification(pc: &ProxyConfig, channel_proxy_id: &str) -> Option<ProxyEntry> {
    let wanted = if channel_proxy_id.trim().is_empty() {
        pc.default_id.as_str()
    } else {
        channel_proxy_id.trim()
    };
    find_proxy(pc, wanted).cloned()
}

fn proxy_addr(entry: &ProxyEntry) -> Result<(String, u16), String> {
    split_host_port(&entry.addr)
}

/// Connect to `host:port` either directly or through an upstream proxy.
/// Returns a stream on which the caller can perform TLS/HTTP.
pub async fn connect_tcp(
    host: &str,
    port: u16,
    proxy: Option<&ProxyEntry>,
) -> Result<TcpStream, String> {
    match proxy {
        None => TcpStream::connect((host, port))
            .await
            .map_err(|e| format!("直连 {}:{} 失败: {}", host, port, e)),
        Some(p) => connect_via_proxy(p, host, port).await,
    }
}

async fn connect_via_proxy(p: &ProxyEntry, host: &str, port: u16) -> Result<TcpStream, String> {
    validate_entry(p)?;
    let (phost, pport) = proxy_addr(p)?;
    let mut stream = TcpStream::connect((phost.as_str(), pport))
        .await
        .map_err(|e| format!("连接代理 {}:{} 失败: {}", phost, pport, e))?;
    match p.kind.as_str() {
        "http" => http_connect(&mut stream, p, host, port).await?,
        "socks5" => socks5_connect(&mut stream, p, host, port).await?,
        _ => return Err("不支持的代理类型".into()),
    }
    Ok(stream)
}

async fn http_connect(
    stream: &mut TcpStream,
    p: &ProxyEntry,
    host: &str,
    port: u16,
) -> Result<(), String> {
    let target = format_host_port(host, port);
    let mut req =
        format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Connection: Keep-Alive\r\n");
    if !p.username.is_empty() {
        let token = base64::engine::general_purpose::STANDARD
            .encode(format!("{}:{}", p.username, p.password));
        req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("代理 HTTP CONNECT 写入失败: {}", e))?;
    let head = read_header_block(stream, 16 * 1024).await?;
    let first = head.lines().next().unwrap_or("");
    if !first.contains(" 200") {
        return Err(format!("HTTP 代理 CONNECT 被拒绝: {}", first.trim()));
    }
    Ok(())
}

async fn socks5_connect(
    stream: &mut TcpStream,
    p: &ProxyEntry,
    host: &str,
    port: u16,
) -> Result<(), String> {
    let need_auth = !p.username.is_empty();
    let greeting: &[u8] = if need_auth {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    stream
        .write_all(greeting)
        .await
        .map_err(|e| format!("SOCKS5 握手写入失败: {}", e))?;
    let mut sel = [0u8; 2];
    stream
        .read_exact(&mut sel)
        .await
        .map_err(|e| format!("SOCKS5 握手读取失败: {}", e))?;
    if sel[0] != 0x05 {
        return Err("SOCKS5 版本错误".into());
    }
    match sel[1] {
        0x00 => {}
        0x02 => {
            if p.username.is_empty() {
                return Err("SOCKS5 代理要求认证但未配置用户名".into());
            }
            let user = p.username.as_bytes();
            let pass = p.password.as_bytes();
            if user.len() > 255 || pass.len() > 255 {
                return Err("SOCKS5 认证信息过长".into());
            }
            let mut auth = Vec::with_capacity(3 + user.len() + pass.len());
            auth.push(0x01);
            auth.push(user.len() as u8);
            auth.extend_from_slice(user);
            auth.push(pass.len() as u8);
            auth.extend_from_slice(pass);
            stream
                .write_all(&auth)
                .await
                .map_err(|e| format!("SOCKS5 认证写入失败: {}", e))?;
            let mut ar = [0u8; 2];
            stream
                .read_exact(&mut ar)
                .await
                .map_err(|e| format!("SOCKS5 认证读取失败: {}", e))?;
            if ar[1] != 0x00 {
                return Err("SOCKS5 用户名或密码错误".into());
            }
        }
        0xff => return Err("SOCKS5 代理不接受认证方式".into()),
        other => return Err(format!("SOCKS5 选择了不支持的认证方式 0x{other:02x}")),
    }

    let mut req = vec![0x05, 0x01, 0x00];
    encode_socks5_addr(&mut req, host)?;
    req.extend_from_slice(&port.to_be_bytes());
    stream
        .write_all(&req)
        .await
        .map_err(|e| format!("SOCKS5 CONNECT 写入失败: {}", e))?;
    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .await
        .map_err(|e| format!("SOCKS5 CONNECT 读取失败: {}", e))?;
    if head[0] != 0x05 {
        return Err("SOCKS5 响应版本错误".into());
    }
    if head[1] != 0x00 {
        return Err(format!(
            "SOCKS5 CONNECT 失败: {}",
            socks5_reply_text(head[1])
        ));
    }
    // Consume BND.ADDR + BND.PORT.
    match head[3] {
        0x01 => {
            let mut b = [0u8; 4 + 2];
            stream.read_exact(&mut b).await.map_err(|e| e.to_string())?;
        }
        0x04 => {
            let mut b = [0u8; 16 + 2];
            stream.read_exact(&mut b).await.map_err(|e| e.to_string())?;
        }
        0x03 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).await.map_err(|e| e.to_string())?;
            let mut b = vec![0u8; l[0] as usize + 2];
            stream.read_exact(&mut b).await.map_err(|e| e.to_string())?;
        }
        _ => return Err("SOCKS5 响应地址类型错误".into()),
    }
    Ok(())
}

fn socks5_reply_text(code: u8) -> &'static str {
    match code {
        0x01 => "general failure",
        0x02 => "connection not allowed",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unknown error",
    }
}

fn encode_socks5_addr(out: &mut Vec<u8>, host: &str) -> Result<(), String> {
    if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
        out.push(0x01);
        out.extend_from_slice(&v4.octets());
    } else if let Ok(v6) = host.parse::<std::net::Ipv6Addr>() {
        out.push(0x04);
        out.extend_from_slice(&v6.octets());
    } else {
        let bytes = host.as_bytes();
        if bytes.is_empty() || bytes.len() > 255 {
            return Err("SOCKS5 目标主机名长度不合法".into());
        }
        out.push(0x03);
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    Ok(())
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{}]:{}", host, port)
    } else {
        format!("{}:{}", host, port)
    }
}

async fn read_header_block(stream: &mut TcpStream, limit: usize) -> Result<String, String> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 512];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut tmp))
            .await
            .map_err(|_| "读取代理响应超时".to_string())?
            .map_err(|e| format!("读取代理响应失败: {}", e))?;
        if n == 0 {
            return Err("代理提前断开连接".into());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_bytes(&buf, b"\r\n\r\n") {
            return Ok(String::from_utf8_lossy(&buf[..pos + 4]).into_owned());
        }
        if buf.len() > limit {
            return Err("代理响应头过大".into());
        }
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

// ---------------------------------------------------------------------------
// Optional LAN-local outbound proxy (HTTP CONNECT + SOCKS5 on one listener)
// ---------------------------------------------------------------------------

const MAX_LOCAL_CONNECTIONS: u64 = 64;

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct LocalProxyStatus {
    pub running: bool,
    pub listen: String,
    pub connections: u64,
    pub active_connections: u64,
    pub last_error: String,
}

pub struct LocalProxyController {
    handle: Mutex<Option<JoinHandle<()>>>,
    listen: Mutex<String>,
    last_error: Mutex<String>,
    connections: AtomicU64,
    active: AtomicU64,
}

impl LocalProxyController {
    pub fn new() -> Self {
        Self {
            handle: Mutex::new(None),
            listen: Mutex::new(String::new()),
            last_error: Mutex::new(String::new()),
            connections: AtomicU64::new(0),
            active: AtomicU64::new(0),
        }
    }

    pub fn stop(&self) {
        if let Some(handle) = self.handle.lock().unwrap().take() {
            handle.abort();
        }
        self.listen.lock().unwrap().clear();
        self.active.store(0, Ordering::Relaxed);
    }

    pub fn status(&self) -> LocalProxyStatus {
        let running = self.handle.lock().unwrap().is_some();
        LocalProxyStatus {
            running,
            listen: self.listen.lock().unwrap().clone(),
            connections: self.connections.load(Ordering::Relaxed),
            active_connections: self.active.load(Ordering::Relaxed),
            last_error: self.last_error.lock().unwrap().clone(),
        }
    }
}

impl Default for LocalProxyController {
    fn default() -> Self {
        Self::new()
    }
}

/// Start, stop or restart the local outbound proxy to match `cfg`.
pub async fn reconcile_local(ctrl: &Arc<LocalProxyController>, cfg: &ProxyConfig) {
    ctrl.stop();
    let local = &cfg.local;
    if !local.enabled {
        return;
    }
    if let Err(e) = validate_local(local) {
        *ctrl.last_error.lock().unwrap() = e;
        return;
    }
    let addr = format!("{}:{}", local.listen_addr, local.listen_port);
    let listener = match TcpListener::bind(&addr).await {
        Ok(l) => l,
        Err(e) => {
            *ctrl.last_error.lock().unwrap() = format!("绑定 {} 失败: {}", addr, e);
            return;
        }
    };
    let actual = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| addr.clone());
    *ctrl.listen.lock().unwrap() = actual;
    ctrl.last_error.lock().unwrap().clear();
    let auth = if local.auth_enabled {
        Some((local.username.clone(), local.password.clone()))
    } else {
        None
    };
    let ctrl_task = Arc::clone(ctrl);
    let handle = tokio::spawn(async move {
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(v) => v,
                Err(e) => {
                    *ctrl_task.last_error.lock().unwrap() = format!("accept 失败: {}", e);
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                }
            };
            if !crate::lan::is_lan_ip(peer.ip()) {
                continue;
            }
            if ctrl_task.active.load(Ordering::Relaxed) >= MAX_LOCAL_CONNECTIONS {
                continue;
            }
            ctrl_task.connections.fetch_add(1, Ordering::Relaxed);
            ctrl_task.active.fetch_add(1, Ordering::Relaxed);
            let auth_c = auth.clone();
            let ctrl_conn = Arc::clone(&ctrl_task);
            tokio::spawn(async move {
                let _ = serve_local_client(stream, auth_c).await;
                ctrl_conn.active.fetch_sub(1, Ordering::Relaxed);
            });
        }
    });
    *ctrl.handle.lock().unwrap() = Some(handle);
}

async fn serve_local_client(
    mut stream: TcpStream,
    auth: Option<(String, String)>,
) -> Result<(), String> {
    let mut first = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(10), stream.peek(&mut first))
        .await
        .map_err(|_| "read timeout".to_string())?
        .map_err(|e| e.to_string())?;
    if n == 0 {
        return Ok(());
    }
    if first[0] == 0x05 {
        socks5_local(&mut stream, auth.as_ref()).await
    } else {
        http_local(&mut stream, auth.as_ref()).await
    }
}

async fn socks5_local(
    stream: &mut TcpStream,
    auth: Option<&(String, String)>,
) -> Result<(), String> {
    let mut h = [0u8; 2];
    stream.read_exact(&mut h).await.map_err(|e| e.to_string())?;
    if h[0] != 0x05 {
        return Err("bad version".into());
    }
    let mut methods = vec![0u8; h[1] as usize];
    if !methods.is_empty() {
        stream
            .read_exact(&mut methods)
            .await
            .map_err(|e| e.to_string())?;
    }
    let wanted: u8 = if auth.is_some() { 0x02 } else { 0x00 };
    if !methods.contains(&wanted) {
        let _ = stream.write_all(&[0x05, 0xff]).await;
        return Ok(());
    }
    stream
        .write_all(&[0x05, wanted])
        .await
        .map_err(|e| e.to_string())?;
    if let Some((user, pass)) = auth {
        let mut vh = [0u8; 2];
        stream
            .read_exact(&mut vh)
            .await
            .map_err(|e| e.to_string())?;
        if vh[0] != 0x01 {
            return Err("bad auth version".into());
        }
        let mut ul = [0u8; 1];
        stream
            .read_exact(&mut ul)
            .await
            .map_err(|e| e.to_string())?;
        let mut u = vec![0u8; ul[0] as usize];
        stream.read_exact(&mut u).await.map_err(|e| e.to_string())?;
        let mut pl = [0u8; 1];
        stream
            .read_exact(&mut pl)
            .await
            .map_err(|e| e.to_string())?;
        let mut pw = vec![0u8; pl[0] as usize];
        stream
            .read_exact(&mut pw)
            .await
            .map_err(|e| e.to_string())?;
        let ok = u == user.as_bytes() && pw == pass.as_bytes();
        stream
            .write_all(&[0x01, if ok { 0x00 } else { 0x01 }])
            .await
            .map_err(|e| e.to_string())?;
        if !ok {
            return Ok(());
        }
    }
    let mut req = [0u8; 4];
    stream
        .read_exact(&mut req)
        .await
        .map_err(|e| e.to_string())?;
    if req[0] != 0x05 || req[1] != 0x01 {
        let _ = stream
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Ok(());
    }
    let host = match req[3] {
        0x01 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await.map_err(|e| e.to_string())?;
            std::net::Ipv4Addr::from(b).to_string()
        }
        0x04 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await.map_err(|e| e.to_string())?;
            std::net::Ipv6Addr::from(b).to_string()
        }
        0x03 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).await.map_err(|e| e.to_string())?;
            let mut b = vec![0u8; l[0] as usize];
            stream.read_exact(&mut b).await.map_err(|e| e.to_string())?;
            String::from_utf8_lossy(&b).into_owned()
        }
        _ => {
            let _ = stream
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Ok(());
        }
    };
    let mut pb = [0u8; 2];
    stream
        .read_exact(&mut pb)
        .await
        .map_err(|e| e.to_string())?;
    let port = u16::from_be_bytes(pb);
    match tokio::time::timeout(
        Duration::from_secs(10),
        TcpStream::connect((host.as_str(), port)),
    )
    .await
    {
        Ok(Ok(mut upstream)) => {
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .map_err(|e| e.to_string())?;
            let _ = tokio::io::copy_bidirectional(stream, &mut upstream).await;
        }
        _ => {
            let _ = stream
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
        }
    }
    Ok(())
}

async fn http_local(stream: &mut TcpStream, auth: Option<&(String, String)>) -> Result<(), String> {
    let head = read_header_block(stream, 32 * 1024).await?;
    let header_end = find_bytes(head.as_bytes(), b"\r\n\r\n").unwrap_or(head.len());
    let head_lines: Vec<&str> = head[..header_end].split("\r\n").collect();
    let first = head_lines.first().copied().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("HTTP/1.1");
    if method.is_empty() || target.is_empty() {
        let _ = stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        return Ok(());
    }
    if let Some((user, pass)) = auth {
        let token = base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", user, pass));
        let expected = format!("Basic {token}");
        let given = head_lines.iter().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("Proxy-Authorization") {
                Some(v.trim().to_string())
            } else {
                None
            }
        });
        if given.as_deref() != Some(expected.as_str()) {
            let _ = stream
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"simctl\"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                .await;
            return Ok(());
        }
    }
    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = split_host_port(target).map_err(|e| e.to_string())?;
        match tokio::time::timeout(
            Duration::from_secs(10),
            TcpStream::connect((host.as_str(), port)),
        )
        .await
        {
            Ok(Ok(mut upstream)) => {
                stream
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .map_err(|e| e.to_string())?;
                let _ = tokio::io::copy_bidirectional(stream, &mut upstream).await;
            }
            _ => {
                let _ = stream
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        }
        return Ok(());
    }

    let rest = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
        .ok_or_else(|| "HTTP 代理需要绝对 URL".to_string())?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().unwrap_or(80)),
        None => (hostport.to_string(), 80),
    };
    let mut upstream = match tokio::time::timeout(
        Duration::from_secs(10),
        TcpStream::connect((host.as_str(), port)),
    )
    .await
    {
        Ok(Ok(s)) => s,
        _ => {
            let _ = stream
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .await;
            return Ok(());
        }
    };
    let mut out = format!("{} {} {}\r\n", method, path, version);
    for line in head_lines.iter().skip(1) {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("proxy-authorization:") || lower.starts_with("proxy-connection:") {
            continue;
        }
        if lower.starts_with("host:") {
            out.push_str(&format!("Host: {}\r\n", format_host_port(&host, port)));
        } else {
            out.push_str(line);
            out.push_str("\r\n");
        }
    }
    out.push_str("\r\n");
    upstream
        .write_all(out.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let _ = tokio::io::copy_bidirectional(stream, &mut upstream).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_entry_validation_and_hostport() {
        assert_eq!(
            split_host_port("127.0.0.1:1080").unwrap(),
            ("127.0.0.1".into(), 1080)
        );
        assert_eq!(split_host_port("[::1]:7890").unwrap(), ("::1".into(), 7890));
        assert!(split_host_port("host").is_err());
        assert!(split_host_port("::1:7890").is_err());
        assert!(split_host_port("host:0").is_err());

        let good = ProxyEntry {
            id: "home".into(),
            name: "Home".into(),
            kind: "socks5".into(),
            addr: "10.0.0.2:1080".into(),
            username: "u".into(),
            password: "p".into(),
            ..Default::default()
        };
        assert!(validate_entry(&good).is_ok());
        let mut bad = good.clone();
        bad.kind = "ftp".into();
        assert!(validate_entry(&bad).is_err());
        bad = good.clone();
        bad.password = "secret".into();
        bad.username.clear();
        assert!(validate_entry(&bad).is_err());
        let mut pc = ProxyConfig {
            proxies: vec![good.clone()],
            default_id: "home".into(),
            ..Default::default()
        };
        assert!(validate_config(&pc).is_ok());
        pc.default_id = "missing".into();
        assert!(validate_config(&pc).is_err());
        assert!(resolve_for_notification(&pc, "missing").is_none());
        assert_eq!(resolve_for_notification(&pc, "home").unwrap().id, "home");
    }

    #[test]
    fn default_proxy_falls_back_to_panel_default() {
        let entry = ProxyEntry {
            id: "p1".into(),
            kind: "http".into(),
            addr: "192.168.1.9:8080".into(),
            ..Default::default()
        };
        let pc = ProxyConfig {
            proxies: vec![entry],
            default_id: "p1".into(),
            ..Default::default()
        };
        assert_eq!(resolve_for_notification(&pc, "").unwrap().id, "p1");
        assert_eq!(resolve_for_notification(&pc, "p1").unwrap().id, "p1");
        assert!(resolve_for_notification(&pc, "other").is_none());
    }

    #[test]
    fn vowifi_proxy_uses_country_rule_or_direct() {
        let entry = ProxyEntry {
            id: "us".into(),
            kind: "socks5".into(),
            addr: "10.0.0.9:1080".into(),
            ..Default::default()
        };
        let pc = ProxyConfig {
            proxies: vec![entry],
            default_id: "us".into(),
            country_rules: vec![CountryRule {
                country_code: "US".into(),
                upstream_proxy_id: "us".into(),
                enabled: true,
            }],
            ..Default::default()
        };
        assert_eq!(resolve_vowifi_proxy(&pc, "us").unwrap().id, "us");
        assert!(resolve_vowifi_proxy(&pc, "JP").is_none());
        let mut explicit = pc.clone();
        explicit.vowifi_proxy_id = "us".into();
        assert_eq!(resolve_vowifi_proxy(&explicit, "JP").unwrap().id, "us");
        explicit.vowifi_proxy_id.clear();
        explicit.country_rules[0].enabled = false;
        assert!(resolve_vowifi_proxy(&explicit, "US").is_none());
    }

    #[test]
    fn local_proxy_config_validation() {
        let mut l = LocalProxyConfig::default();
        assert!(validate_local(&l).is_ok());
        l.listen_addr = "not-an-ip".into();
        assert!(validate_local(&l).is_err());
        l.listen_addr = "127.0.0.1".into();
        l.listen_port = 0;
        assert!(validate_local(&l).is_err());
        l.listen_port = 1080;
        l.auth_enabled = true;
        assert!(validate_local(&l).is_err());
        l.username = "u".into();
        assert!(validate_local(&l).is_ok());
    }
}
