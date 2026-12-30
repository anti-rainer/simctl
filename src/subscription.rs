// Copyright (c) 2026 anti-rainer
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Airport subscriptions: fetching a provider's link and reading what it offers.
//!
//! Two separate steps, deliberately. **Format detection** turns the answer into
//! entries - either a whole-base64 list of share links, or a Clash/mihomo
//! `proxies:` array - and **mapping** turns each entry into a draft of an
//! upstream proxy, in the field names [`celmux_config::UpstreamProxyConfig`]
//! uses. That is Sub-Store's preprocessor/producer split with the producer left
//! to the caller: the panel hands the draft to the exit form instead of asking
//! the operator (or a second parser) to go back through a share link.
//!
//! A node this build cannot dial is still reported, with `supported: false` and
//! the reason. A list that silently dropped the nodes it could not use would be
//! worse than useless: the operator would count thirty nodes on the provider's
//! site and twenty in the panel with no way to find out why.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use serde_json::Value as JsonValue;

const DEFAULT_SUBSCRIPTION_USER_AGENT: &str = "mihomo";

/// The one message an unrecognised payload produces.
const UNRECOGNIZED: &str = "能读到的内容既不是 base64 节点列表也不是 Clash YAML";
/// The schemes a base64 payload's lines may carry. The unsupported ones are here
/// on purpose: they are nodes the operator should see listed as unusable rather
/// than a payload that "failed to parse".
const SHARE_SCHEMES: [&str; 12] = [
    "ss://",
    "ssr://",
    "vmess://",
    "vless://",
    "trojan://",
    "hysteria2://",
    "hy2://",
    "hysteria://",
    "anytls://",
    "tuic://",
    "socks://",
    "socks5://",
];
/// The protocols this build dials. Anything else is reported as unsupported
/// rather than mapped into a shape that would fail at dial time.
const SUPPORTED_PROTOCOLS: [&str; 6] = ["ss", "trojan", "vless", "vmess", "socks5", "anytls"];
/// The one reason a node gets when the protocol itself is what this build cannot
/// dial. The console shows it verbatim.
const UNSUPPORTED_PROTOCOL: &str = "simctl 不支持该协议";
/// Shadowsocks methods the egress crate implements. A node with any other one
/// accepts the connection and answers nothing, so it is refused by name here.
const SUPPORTED_METHODS: [&str; 6] = [
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
];

/// One node a subscription offered, as the panel hands it over.
#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub struct SubscriptionNode {
    /// Display name, taken from the link's fragment or the YAML `name`.
    pub name: String,
    /// The protocol as the subscription spelled it: `ss`, `trojan`, `tuic`, ...
    pub protocol: String,
    /// Whether this build can dial the node at all.
    pub supported: bool,
    /// Why not, when `supported` is false.
    pub unsupported_reason: Option<String>,
    /// The exit this node would become, when it can be one.
    pub draft: Option<UpstreamProxyDraft>,
}

/// A node expressed in the fields an upstream proxy is actually configured with.
///
/// Field-for-field what [`celmux_config::UpstreamProxyConfig`] takes (minus the
/// identity and the enabled flag, which belong to the operator's choice), so the
/// form is filled from this without another parse step.
#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub struct UpstreamProxyDraft {
    pub addr: String,
    pub kind: String,
    pub username: String,
    pub password: String,
    /// Shadowsocks cipher. Empty for every other protocol.
    pub method: String,
    pub sni: String,
    /// Whether to accept any certificate. Self-signed subscriptions are the
    /// norm, so this defaults to true unless the subscription says otherwise.
    pub skip_verify: bool,
    pub flow: String,
    pub public_key: String,
    pub short_id: String,
    pub transport: String,
    pub transport_path: String,
    pub transport_host: String,
    pub transport_service: String,
    pub obfs_password: String,
}

/// The subscriber's quota, from the `subscription-userinfo` header.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub struct SubscriptionTraffic {
    pub upload: u64,
    pub download: u64,
    pub total: u64,
    /// The provider's expiry as a unix timestamp, 0 when it names none.
    pub expires_at: i64,
}

/// A summary a client reports after fetching the link itself.
///
/// The desktop pulls its own subscriptions (it is not a browser, so a provider's
/// CORS rules do not apply to it) and parses them with this module's rules. The
/// panel it draws is the one the operator acts on, so the numbers on it have to
/// be the ones the service's own cards show: the client hands back what it
/// found, and [`SubscriptionReport::snapshot`] turns that into the same shape a
/// fetch here would have produced.
#[allow(dead_code)]
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SubscriptionReport {
    pub node_count: usize,
    pub upload: u64,
    pub download: u64,
    pub total: u64,
    /// The provider's expiry as a unix timestamp, 0 when it named none.
    pub expires_at: i64,
    /// What went wrong, when the fetch produced a summary rather than a list.
    pub error: Option<String>,
}

impl SubscriptionReport {
    /// What this report says about the subscription, as of `fetched_at`.
    ///
    /// A report with no traffic at all answers `None` rather than four zeroes:
    /// a provider that sent no `subscription-userinfo` header is not a provider
    /// that said the quota is empty, and a card reading "0 B / 0 B" is a claim
    /// the header never made. The rule is the one the stored state is read back
    /// with, so a summary survives a restart unchanged.
    #[must_use]
    #[allow(dead_code)]
    pub fn snapshot(&self, fetched_at: i64) -> SubscriptionSnapshot {
        let traffic = SubscriptionTraffic {
            upload: self.upload,
            download: self.download,
            total: self.total,
            expires_at: self.expires_at,
        };
        SubscriptionSnapshot {
            node_count: self.node_count,
            nodes: Vec::new(),
            traffic: (traffic.upload > 0
                || traffic.download > 0
                || traffic.total > 0
                || traffic.expires_at > 0)
                .then_some(traffic),
            fetched_at,
            error: self
                .error
                .clone()
                .map(|error| error.trim().to_owned())
                .filter(|error| !error.is_empty()),
        }
    }
}

/// What one fetch produced. Cached in the process, never written to the config.
#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub struct SubscriptionSnapshot {
    /// Number of nodes the last fetch returned. Kept separately because a snapshot
    /// restored from the database carries the count but not the nodes themselves.
    pub node_count: usize,
    pub nodes: Vec<SubscriptionNode>,
    pub traffic: Option<SubscriptionTraffic>,
    /// When this was pulled, in unix seconds.
    pub fetched_at: i64,
    pub error: Option<String>,
}

/// What a subscription said about one node, before it is mapped onto the fields
/// this build dials with. Both formats fill this same shape.
#[derive(Clone, Debug, Default)]
struct Entry {
    name: String,
    /// Lowercase protocol name in this module's spelling (`ss`, `hysteria2`, ...).
    protocol: String,
    server: String,
    port: u16,
    username: String,
    password: String,
    method: String,
    sni: String,
    /// `None` unless the subscription said so explicitly.
    insecure: Option<bool>,
    flow: String,
    public_key: String,
    short_id: String,
    /// `""` is a plain stream; the four names are ws, grpc, http, httpupgrade.
    transport: String,
    path: String,
    host: String,
    service: String,
    obfs_password: String,
    /// Set when the entry names something this build cannot carry at all, such
    /// as an unknown transport. Checked before the fields are mapped.
    reason: Option<String>,
}

/// The user agent a fetch presents: the operator's, or the documented default.
#[must_use]
pub(crate) fn resolve_user_agent(value: &str) -> &str {
    let value = value.trim();
    if value.is_empty() {
        DEFAULT_SUBSCRIPTION_USER_AGENT
    } else {
        value
    }
}

/// Read a subscription body into nodes.
///
/// The two formats are told apart before either is decoded: a whole-base64
/// payload is decoded once and kept only when it decodes to share links, so a
/// YAML document is never mangled by a base64 guess, and a base64 payload is
/// never handed to a YAML parser that would answer "not YAML" for the wrong
/// reason.
pub(crate) fn parse_content(text: &str) -> Result<Vec<SubscriptionNode>, String> {
    let text = text.trim().trim_start_matches('\u{feff}').trim();
    if text.is_empty() {
        return Err(UNRECOGNIZED.to_owned());
    }
    if let Some(decoded) = decode_base64_text(text) {
        let links = share_links_of(&decoded);
        if !links.is_empty() {
            return Ok(nodes_of_links(&links));
        }
    }
    // Some panels answer with the links verbatim rather than base64, which is
    // the same list by another road.
    let links = share_links_of(text);
    if !links.is_empty() {
        return Ok(nodes_of_links(&links));
    }
    if let Some(nodes) = clash_nodes(text) {
        return Ok(nodes);
    }
    Err(UNRECOGNIZED.to_owned())
}

/// Read the `subscription-userinfo` header.
///
/// `upload=1; download=2; total=3; expire=1735689600`. A field the header leaves
/// out is zero; a value that is not a number is zero too, because the rest of
/// the header is still worth having. A header holding none of the four keys is
/// not traffic information at all, and answers `None`.
#[must_use]
pub(crate) fn parse_traffic_header(value: &str) -> Option<SubscriptionTraffic> {
    let mut traffic = SubscriptionTraffic::default();
    let mut seen = false;
    for part in value.split(';') {
        let Some((key, raw)) = part.split_once('=') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let raw = raw.trim().trim_matches('"');
        let number = raw.parse::<i64>().unwrap_or(0);
        match key.as_str() {
            "upload" => {
                traffic.upload = number.max(0).unsigned_abs();
                seen = true;
            }
            "download" => {
                traffic.download = number.max(0).unsigned_abs();
                seen = true;
            }
            "total" => {
                traffic.total = number.max(0).unsigned_abs();
                seen = true;
            }
            "expire" => {
                traffic.expires_at = number;
                seen = true;
            }
            _ => {}
        }
    }
    seen.then_some(traffic)
}

fn nodes_of_links(links: &[String]) -> Vec<SubscriptionNode> {
    links
        .iter()
        .enumerate()
        .map(|(index, link)| match entry_of_link(link) {
            Some(entry) => node_of(entry, index),
            None => SubscriptionNode {
                name: link_name(link).unwrap_or_else(|| format!("节点{}", index + 1)),
                protocol: normalize_protocol(
                    link.split_once("://").map_or("", |(scheme, _)| scheme),
                ),
                supported: false,
                unsupported_reason: Some("订阅中的该链接无法解析".to_owned()),
                draft: None,
            },
        })
        .collect()
}

/// Map one entry onto the exit fields, or say why it cannot be dialled.
fn node_of(entry: Entry, index: usize) -> SubscriptionNode {
    let name = if entry.name.trim().is_empty() {
        format!("节点{}", index + 1)
    } else {
        entry.name.trim().to_owned()
    };
    let unsupported = |reason: &str, name: String, protocol: String| SubscriptionNode {
        name,
        protocol,
        supported: false,
        unsupported_reason: Some(reason.to_owned()),
        draft: None,
    };
    if let Some(reason) = entry.reason.clone() {
        return unsupported(&reason, name, entry.protocol);
    }
    if !SUPPORTED_PROTOCOLS.contains(&entry.protocol.as_str()) {
        return unsupported(UNSUPPORTED_PROTOCOL, name, entry.protocol);
    }
    if entry.server.trim().is_empty() || entry.port == 0 {
        return unsupported("节点缺少服务器地址或端口", name, entry.protocol);
    }
    let kind = if entry.protocol == "ss" {
        "shadowsocks".to_owned()
    } else {
        entry.protocol.clone()
    };
    match kind.as_str() {
        "shadowsocks" => {
            if entry.password.is_empty() {
                return unsupported("shadowsocks 节点缺少密码", name, entry.protocol);
            }
            if !entry.method.is_empty() && !SUPPORTED_METHODS.contains(&entry.method.as_str()) {
                return unsupported("不支持该 shadowsocks 加密方式", name, entry.protocol);
            }
        }
        // The user id is the whole of the authentication, and this build takes a
        // 32-digit hexadecimal one. Refusing it here says which node and why,
        // instead of saving a row the configuration validator then rejects.
        "vless" | "vmess" => {
            if !is_user_id(&entry.password) {
                return unsupported("需要 32 位十六进制用户 ID", name, entry.protocol);
            }
        }
        _ => {
            if entry.password.is_empty() {
                return unsupported("节点缺少密码", name, entry.protocol);
            }
        }
    }
    // A transport only belongs to the protocols that carry a stream.
    let transport = if matches!(kind.as_str(), "vless" | "vmess" | "trojan") {
        entry.transport.clone()
    } else {
        String::new()
    };
    // Read before the protocol is moved into the node below.
    let method = if entry.protocol == "ss" {
        entry.method.clone()
    } else {
        String::new()
    };
    let obfs_password = if entry.protocol == "hysteria2" {
        entry.obfs_password.clone()
    } else {
        String::new()
    };
    SubscriptionNode {
        name,
        protocol: entry.protocol,
        supported: true,
        unsupported_reason: None,
        draft: Some(UpstreamProxyDraft {
            addr: format_addr(&entry.server, entry.port),
            kind,
            username: entry.username,
            password: entry.password,
            method,
            sni: entry.sni,
            skip_verify: entry.insecure.unwrap_or(true),
            flow: entry.flow,
            public_key: entry.public_key,
            short_id: entry.short_id,
            transport,
            transport_path: entry.path,
            transport_host: entry.host,
            transport_service: entry.service,
            obfs_password,
        }),
    }
}

fn format_addr(server: &str, port: u16) -> String {
    let server = server.trim().trim_matches(['[', ']']);
    if server.contains(':') {
        format!("[{server}]:{port}")
    } else {
        format!("{server}:{port}")
    }
}

fn is_user_id(value: &str) -> bool {
    let value = value.trim();
    let digits = value
        .trim_start_matches('{')
        .trim_end_matches('}')
        .chars()
        .filter(|character| *character != '-')
        .count();
    digits == 32
        && value.chars().all(|character| {
            character.is_ascii_hexdigit() || character == '-' || matches!(character, '{' | '}')
        })
}

/// One link out of a payload, read into an entry.
fn entry_of_link(link: &str) -> Option<Entry> {
    let link = link.trim();
    let (scheme, rest) = link.split_once("://")?;
    let protocol = normalize_protocol(scheme);
    if protocol == "vmess" {
        if let Some(entry) = entry_of_vmess(rest) {
            return Some(entry);
        }
        // Not the usual base64 JSON: fall through to the authority form so a
        // panel's own vmess spelling still produces something usable.
    }
    // `ss://base64(method:password@host:port)` - the form older panels emit,
    // which is not a URL at all because it has no `@` outside the encoding.
    if protocol == "ss" && !rest.contains('@') {
        return entry_of_legacy_ss(link);
    }
    entry_of_authority(link, &protocol)
}

fn entry_of_authority(link: &str, protocol: &str) -> Option<Entry> {
    let url = url::Url::parse(link).ok()?;
    let server = url.host_str()?.to_owned();
    let port = url.port().unwrap_or(0);
    let mut entry = Entry {
        name: percent_decode(url.fragment().unwrap_or_default()),
        protocol: protocol.to_owned(),
        server,
        port,
        username: percent_decode(url.username()),
        password: percent_decode(url.password().unwrap_or_default()),
        ..Entry::default()
    };
    for (key, value) in url.query_pairs() {
        match key.trim().to_ascii_lowercase().as_str() {
            "type" | "network" | "net" => match transport_of(&value) {
                Some(transport) => entry.transport = transport,
                None => entry.reason = Some("不支持该传输方式".to_owned()),
            },
            "path" => entry.path = value.trim().to_owned(),
            "host" => entry.host = value.trim().to_owned(),
            "servicename" | "service_name" => entry.service = value.trim().to_owned(),
            "sni" | "peer" | "servername" => entry.sni = value.trim().to_owned(),
            "flow" => entry.flow = value.trim().to_owned(),
            "pbk" | "public-key" | "public_key" => entry.public_key = value.trim().to_owned(),
            "sid" | "short-id" | "short_id" => entry.short_id = value.trim().to_owned(),
            "allowinsecure" | "insecure" | "skip-cert-verify" => {
                entry.insecure = Some(truthy(&value));
            }
            "obfs-password" | "obfspassword" => entry.obfs_password = value.trim().to_owned(),
            // Hysteria2 puts its password in `auth` about half the time.
            "auth" if entry.password.is_empty() => entry.password = value.trim().to_owned(),
            _ => {}
        }
    }
    if protocol == "ss" {
        // SIP002: the user info is base64 of `method:password`. A value that
        // already contains the colon was never encoded.
        let mut decoded_user = None;
        if !entry.username.contains(':') {
            if let Some(decoded) = decode_base64_text(&entry.username) {
                if let Some(pair) = decoded.split_once(':') {
                    decoded_user = Some((pair.0.to_owned(), pair.1.to_owned()));
                }
            }
        }
        if let Some((method, password)) = decoded_user {
            entry.method = method.trim().to_owned();
            entry.password = password;
            entry.username = String::new();
        } else if let Some((method, password)) = entry.username.clone().split_once(':') {
            entry.method = method.trim().to_owned();
            entry.password = password.to_owned();
            entry.username = String::new();
        }
    }
    // Every protocol but shadowsocks puts its whole credential in the user info
    // with no colon - `vless://<uuid>@`, `trojan://<password>@` - which a URL
    // parser reports as a user name and no password at all.
    if protocol != "ss" && entry.password.is_empty() && !entry.username.is_empty() {
        entry.password = std::mem::take(&mut entry.username);
    }
    Some(entry)
}

fn entry_of_vmess(rest: &str) -> Option<Entry> {
    let payload = rest.split('#').next()?.trim();
    let decoded = decode_base64_text(payload)?;
    let value: JsonValue = serde_json::from_str(&decoded).ok()?;
    let object = value.as_object()?;
    let mut entry = Entry {
        name: json_string(object, "ps"),
        protocol: "vmess".to_owned(),
        server: json_string(object, "add"),
        port: json_string(object, "port").parse::<u16>().unwrap_or(0),
        password: json_string(object, "id"),
        sni: json_string(object, "sni"),
        ..Entry::default()
    };
    if entry.server.is_empty() {
        return None;
    }
    let network = json_string(object, "net");
    if !network.is_empty() {
        match transport_of(&network) {
            Some(transport) => entry.transport = transport,
            None => entry.reason = Some("不支持该传输方式".to_owned()),
        }
    }
    let path = json_string(object, "path");
    if !path.is_empty() {
        entry.path = path;
    }
    let host = json_string(object, "host");
    if !host.is_empty() {
        entry.host = host;
    }
    // `allowInsecure` is a number in most links and a boolean in some.
    let insecure = json_string(object, "allowInsecure");
    if !insecure.is_empty() {
        entry.insecure = Some(truthy(&insecure));
    }
    Some(entry)
}

fn entry_of_legacy_ss(link: &str) -> Option<Entry> {
    let (_, rest) = link.trim().split_once("://")?;
    let (body, name) = match rest.split_once('#') {
        Some((body, name)) => (body, percent_decode(name)),
        None => (rest, String::new()),
    };
    let decoded = decode_base64_text(body.trim_end_matches('/'))?;
    let (userinfo, authority) = decoded.split_once('@')?;
    let (method, password) = userinfo.split_once(':')?;
    let (server, port) = authority.rsplit_once(':')?;
    Some(Entry {
        name,
        protocol: "ss".to_owned(),
        server: server.trim().to_owned(),
        port: port.trim().parse::<u16>().unwrap_or(0),
        password: password.to_owned(),
        method: method.trim().to_owned(),
        ..Entry::default()
    })
}

fn link_name(link: &str) -> Option<String> {
    let (_, fragment) = link.split_once('#')?;
    let name = percent_decode(fragment);
    (!name.trim().is_empty()).then(|| name.trim().to_owned())
}

/// The share links a payload holds, one per line.
fn share_links_of(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| {
            let lower = line.to_ascii_lowercase();
            SHARE_SCHEMES.iter().any(|scheme| lower.starts_with(scheme))
        })
        .map(ToOwned::to_owned)
        .collect()
}

/// Read a Clash/mihomo document's `proxies:` array.
///
/// `None` means "not a Clash document", which is a different answer from "a
/// Clash document with no proxies in it".
fn clash_nodes(text: &str) -> Option<Vec<SubscriptionNode>> {
    let document: serde_yaml_ng::Value = serde_yaml_ng::from_str(text).ok()?;
    let proxies = document.get("proxies")?.as_sequence()?;
    Some(
        proxies
            .iter()
            .enumerate()
            .map(|(index, item)| match entry_of_clash(item) {
                Some(entry) => node_of(entry, index),
                None => SubscriptionNode {
                    name: format!("节点{}", index + 1),
                    protocol: String::new(),
                    supported: false,
                    unsupported_reason: Some("Clash 代理项无法解析".to_owned()),
                    draft: None,
                },
            })
            .collect(),
    )
}

fn entry_of_clash(item: &serde_yaml_ng::Value) -> Option<Entry> {
    let map = item.as_mapping()?;
    let mut entry = Entry {
        name: yaml_string(map, &["name"]),
        protocol: normalize_protocol(&yaml_string(map, &["type"])),
        server: yaml_string(map, &["server"]),
        port: yaml_u64(map, &["port"])
            .and_then(|port| u16::try_from(port).ok())
            .unwrap_or(0),
        username: yaml_string(map, &["username"]),
        password: yaml_string(map, &["password", "uuid", "auth", "auth-str", "auth_str"]),
        method: yaml_string(map, &["cipher"]),
        sni: yaml_string(map, &["sni", "servername", "peer"]),
        insecure: yaml_bool(map, &["skip-cert-verify", "skip_cert_verify"]),
        flow: yaml_string(map, &["flow"]),
        obfs_password: yaml_string(map, &["obfs-password", "obfs_password"]),
        ..Entry::default()
    };
    let network = yaml_string(map, &["network"]);
    if !network.is_empty() {
        match transport_of(&network) {
            Some(transport) => entry.transport = transport,
            None => entry.reason = Some("不支持该传输方式".to_owned()),
        }
    }
    // `tls: true` with no server name means the transport's own host is the one
    // to verify against, which is what an empty `sni` already means here.
    if entry.sni.is_empty() && yaml_bool(map, &["tls"]) == Some(true) {
        entry.sni = yaml_string(map, &["servername", "sni"]);
    }
    if let Some(options) = yaml_mapping(map, &["ws-opts", "ws_opts"]) {
        entry.path = yaml_string(options, &["path"]);
        if let Some(headers) = yaml_mapping(options, &["headers"]) {
            entry.host = yaml_string(headers, &["Host", "host"]);
        }
    }
    if let Some(options) = yaml_mapping(map, &["grpc-opts", "grpc_opts"]) {
        entry.service = yaml_string(options, &["grpc-service-name", "grpc_service_name"]);
    }
    if let Some(options) = yaml_mapping(map, &["h2-opts", "h2_opts"]) {
        entry.path = yaml_string(options, &["path"]);
        entry.host = yaml_string(options, &["host"]);
        if entry.host.starts_with('[') {
            // A sequence of hosts: the first one is the one a client sends.
            entry.host = yaml_first_string(options, &["host"]);
        }
    }
    if let Some(options) = yaml_mapping(map, &["reality-opts", "reality_opts"]) {
        entry.public_key = yaml_string(options, &["public-key", "public_key"]);
        entry.short_id = yaml_string(options, &["short-id", "short_id"]);
    }
    Some(entry)
}

/// The transport name this build dials, if it is one it dials at all.
///
/// `None` is "a transport this build has no name for", which the callers turn
/// into an unsupported node: mapping an unknown one onto a plain stream would
/// produce a node that connects and answers nothing.
fn transport_of(value: &str) -> Option<String> {
    let value = value.trim().to_ascii_lowercase();
    match value.as_str() {
        "" | "tcp" | "none" | "raw" => Some(String::new()),
        "ws" | "websocket" => Some("ws".to_owned()),
        "grpc" => Some("grpc".to_owned()),
        "h2" | "http" => Some("http".to_owned()),
        "httpupgrade" => Some("httpupgrade".to_owned()),
        _ => None,
    }
}

fn normalize_protocol(value: &str) -> String {
    match value.trim().to_ascii_lowercase().as_str() {
        "hy2" | "hysteria-2" | "hysteria2" => "hysteria2".to_owned(),
        "shadowsocks" | "ss" => "ss".to_owned(),
        "shadowsocksr" | "ssr" => "ssr".to_owned(),
        "socks" => "socks5".to_owned(),
        other => other.to_owned(),
    }
}

fn truthy(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes"
    )
}

fn json_string(object: &serde_json::Map<String, JsonValue>, key: &str) -> String {
    match object.get(key) {
        Some(JsonValue::String(value)) => value.trim().to_owned(),
        Some(JsonValue::Number(value)) => value.to_string(),
        Some(JsonValue::Bool(value)) => value.to_string(),
        _ => String::new(),
    }
}

fn yaml_value_of<'a>(
    map: &'a serde_yaml_ng::Mapping,
    keys: &[&str],
) -> Option<&'a serde_yaml_ng::Value> {
    for key in keys {
        if let Some(value) = map.get(serde_yaml_ng::Value::String((*key).to_owned())) {
            return Some(value);
        }
    }
    None
}

fn yaml_scalar(value: &serde_yaml_ng::Value) -> String {
    match value {
        serde_yaml_ng::Value::String(text) => text.trim().to_owned(),
        serde_yaml_ng::Value::Number(number) => number.to_string(),
        serde_yaml_ng::Value::Bool(flag) => flag.to_string(),
        _ => String::new(),
    }
}

fn yaml_string(map: &serde_yaml_ng::Mapping, keys: &[&str]) -> String {
    yaml_value_of(map, keys)
        .map(yaml_scalar)
        .unwrap_or_default()
}

fn yaml_first_string(map: &serde_yaml_ng::Mapping, keys: &[&str]) -> String {
    match yaml_value_of(map, keys) {
        Some(serde_yaml_ng::Value::Sequence(items)) => {
            items.first().map(yaml_scalar).unwrap_or_default()
        }
        Some(value) => yaml_scalar(value),
        None => String::new(),
    }
}

fn yaml_u64(map: &serde_yaml_ng::Mapping, keys: &[&str]) -> Option<u64> {
    match yaml_value_of(map, keys)? {
        serde_yaml_ng::Value::Number(number) => number.as_u64(),
        serde_yaml_ng::Value::String(text) => text.trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn yaml_bool(map: &serde_yaml_ng::Mapping, keys: &[&str]) -> Option<bool> {
    match yaml_value_of(map, keys)? {
        serde_yaml_ng::Value::Bool(flag) => Some(*flag),
        serde_yaml_ng::Value::String(text) => Some(truthy(text)),
        serde_yaml_ng::Value::Number(number) => Some(number.as_u64().unwrap_or(0) != 0),
        _ => None,
    }
}

fn yaml_mapping<'a>(
    map: &'a serde_yaml_ng::Mapping,
    keys: &[&str],
) -> Option<&'a serde_yaml_ng::Mapping> {
    yaml_value_of(map, keys)?.as_mapping()
}

/// Decode a whole-base64 payload, tolerating missing padding and line breaks.
fn decode_base64_text(value: &str) -> Option<String> {
    let compact: String = value
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect();
    if compact.is_empty() {
        return None;
    }
    let config = base64::engine::GeneralPurposeConfig::new()
        .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true);
    let engines = [
        base64::engine::GeneralPurpose::new(&base64::alphabet::STANDARD, config),
        base64::engine::GeneralPurpose::new(&base64::alphabet::URL_SAFE, config),
    ];
    for engine in engines {
        if let Ok(bytes) = engine.decode(&compact) {
            if let Ok(text) = String::from_utf8(bytes) {
                return Some(text);
            }
        }
    }
    None
}

fn percent_decode(value: &str) -> String {
    if !value.contains('%') {
        return value.to_owned();
    }
    let bytes = value.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let (Some(high), Some(low)) =
                (hex_value(bytes[index + 1]), hex_value(bytes[index + 2]))
            {
                output.push((high << 4) | low);
                index += 3;
                continue;
            }
        }
        output.push(bytes[index]);
        index += 1;
    }
    String::from_utf8(output).unwrap_or_else(|_| value.to_owned())
}

const fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Fetch and parse an airport subscription with the panel's HTTP client.
pub async fn fetch_remote(url: &str, user_agent: &str) -> SubscriptionSnapshot {
    let mut snapshot = SubscriptionSnapshot {
        fetched_at: now_unix(),
        ..SubscriptionSnapshot::default()
    };
    let url = url.trim();
    if url.is_empty() {
        snapshot.error = Some("订阅链接为空".into());
        return snapshot;
    }
    let ua = resolve_user_agent(user_agent).to_string();
    let headers = [("User-Agent", ua.as_str()), ("Accept", "*/*")];
    match crate::http_client::request_raw("GET", url, &headers, None, None, false).await {
        Ok(response) => {
            snapshot.traffic = response
                .header("subscription-userinfo")
                .and_then(parse_traffic_header);
            if !(200..300).contains(&response.status) {
                snapshot.error = Some(format!("订阅返回状态码 {}", response.status));
                return snapshot;
            }
            let text = String::from_utf8_lossy(&response.body);
            match parse_content(&text) {
                Ok(nodes) => {
                    snapshot.node_count = nodes.len();
                    snapshot.nodes = nodes;
                }
                Err(message) => {
                    snapshot.error = Some(message);
                    snapshot.node_count = 0;
                }
            }
        }
        Err(error) => {
            snapshot.error = Some(format!("订阅拉取失败：{error}"));
        }
    }
    snapshot
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_clash_yaml_proxies() {
        let document = r#"
proxies:
  - name: "香港 01"
    type: ss
    server: 1.2.3.4
    port: 8388
    cipher: aes-128-gcm
    password: ss-pass
  - name: "日本 ws"
    type: vless
    server: jp.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    network: ws
    tls: true
    servername: cdn.example.com
    skip-cert-verify: false
    flow: xtls-rprx-vision
    ws-opts:
      path: /ws
      headers:
        Host: cdn.example.com
  - name: "tuic 01"
    type: tuic
    server: tuic.example.com
    port: 443
    uuid: 22222222-3333-4444-5555-666666666666
    password: t
"#;

        let nodes = parse_content(document).expect("Clash YAML 应能解析");
        assert_eq!(nodes.len(), 3);

        let draft = nodes[0].draft.as_ref().expect("ss 节点必须带 draft");
        assert_eq!(draft.addr, "1.2.3.4:8388");
        assert_eq!(draft.kind, "shadowsocks");
        assert_eq!(draft.method, "aes-128-gcm");
        assert_eq!(draft.password, "ss-pass");

        let draft = nodes[1].draft.as_ref().expect("vless 节点必须带 draft");
        assert_eq!(draft.kind, "vless");
        assert_eq!(draft.addr, "jp.example.com:443");
        assert_eq!(draft.transport, "ws");
        assert_eq!(draft.transport_path, "/ws");
        assert_eq!(draft.transport_host, "cdn.example.com");
        assert_eq!(draft.sni, "cdn.example.com");
        assert!(!draft.skip_verify, "写明的 skip-cert-verify 要照办");
        assert_eq!(draft.flow, "xtls-rprx-vision");

        assert!(!nodes[2].supported);
        assert_eq!(nodes[2].draft, None);

        // Payloads this parser cannot recognise share one fixed message, while
        // an empty Clash proxy list is a valid document with no entries.
        for payload in [
            "",
            "   ",
            "# 这不是订阅",
            "not base64 at all!",
            "proxies: 42",
        ] {
            assert_eq!(
                parse_content(payload),
                Err("能读到的内容既不是 base64 节点列表也不是 Clash YAML".to_owned()),
                "无法识别的内容必须给出固定文案：{payload:?}"
            );
        }
        assert_eq!(parse_content("proxies: []"), Ok(Vec::new()));
    }
}
