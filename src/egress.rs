//! Protocol-aware outbound transports, UDP probe and the local UDP relay used
//! by the VoWiFi engine. The protocol implementations come from celmux-egress
//! (vendored under `vendor/celmux-egress`).

use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use celmux_egress::Transport;
use celmux_egress::UdpAssociation;
use serde::Serialize;

use crate::proxy::{split_host_port, ProxyEntry};

pub const SUPPORTED_KINDS: &[&str] = &[
    "",
    "socks5",
    "http",
    "trojan",
    "vless",
    "vmess",
    "shadowsocks",
    "anytls",
];

fn transport_options(
    proxy: &ProxyEntry,
) -> (
    Option<celmux_egress::ws::Options>,
    Option<celmux_egress::grpc::Options>,
    Option<celmux_egress::httpupgrade::Options>,
    Option<celmux_egress::grpc::HttpOptions>,
) {
    let kind = proxy.transport.trim().to_ascii_lowercase();
    let path = proxy.transport_path.trim().to_owned();
    let host = proxy.transport_host.trim().to_owned();
    let ws = (kind == "ws").then(|| celmux_egress::ws::Options {
        path: path.clone(),
        host: host.clone(),
        protocol: String::new(),
    });
    let grpc = (kind == "grpc").then(|| celmux_egress::grpc::Options {
        service_name: if proxy.transport_service.trim().is_empty() {
            path.clone()
        } else {
            proxy.transport_service.trim().to_owned()
        },
        host: host.clone(),
    });
    let httpupgrade = (kind == "httpupgrade").then(|| celmux_egress::httpupgrade::Options {
        path: path.clone(),
        host: host.clone(),
    });
    let http2 = matches!(kind.as_str(), "http" | "h2").then(|| celmux_egress::grpc::HttpOptions {
        path: path.clone(),
        host,
    });
    (ws, grpc, httpupgrade, http2)
}

fn shadowsocks_2022(
    proxy: &ProxyEntry,
    host: String,
    port: u16,
) -> Result<celmux_egress::shadowsocks2022::Shadowsocks2022, String> {
    let method = celmux_egress::shadowsocks2022::Method::parse(&proxy.method)
        .map_err(|error| format!("invalid shadowsocks method: {error}"))?;
    let mut config = celmux_egress::shadowsocks2022::Shadowsocks2022Config::from_password(
        method,
        &proxy.password,
    )
    .map_err(|error| format!("invalid shadowsocks 2022 key: {error}"))?;
    config.host = host;
    config.port = port;
    Ok(celmux_egress::shadowsocks2022::Shadowsocks2022::new(config))
}

fn reality_exit(
    proxy: &ProxyEntry,
    host: String,
    port: u16,
) -> Result<celmux_egress::reality_transport::Reality, String> {
    let uuid = celmux_egress::vless::parse_uuid(&proxy.password)
        .map_err(|error| format!("invalid reality user id: {error}"))?;
    let public_key = celmux_egress::reality::parse_public_key(&proxy.public_key)
        .map_err(|error| format!("invalid REALITY public key: {error}"))?;
    let short_id = celmux_egress::reality::parse_short_id(&proxy.short_id)
        .map_err(|error| format!("invalid REALITY short id: {error}"))?;
    Ok(celmux_egress::reality_transport::Reality::new(
        celmux_egress::reality_transport::RealityConfig {
            host,
            port,
            uuid,
            public_key,
            short_id,
            sni: proxy.sni.clone(),
            flow: proxy.flow.clone(),
        },
    ))
}

pub fn build_transport(entry: &ProxyEntry) -> Result<Arc<dyn Transport>, String> {
    let (host, port) = split_host_port(&entry.addr)?;
    let transports = transport_options(entry);
    let kind = entry.kind.trim().to_ascii_lowercase();
    let transport: Arc<dyn Transport> = match kind.as_str() {
        "" | "socks5" => {
            let mut config = celmux_egress::socks5::Socks5Config::from_host_port(host, port)
                .map_err(|error| format!("invalid socks5 address: {error}"))?;
            config.username.clone_from(&entry.username);
            config.password.clone_from(&entry.password);
            Arc::new(celmux_egress::socks5::Socks5::new(config))
        }
        "trojan" => Arc::new(celmux_egress::trojan::Trojan::new(
            celmux_egress::trojan::TrojanConfig {
                host,
                port,
                password: entry.password.clone(),
                sni: entry.sni.clone(),
                skip_verify: entry.skip_verify,
                ws: transports.0,
                grpc: transports.1,
                httpupgrade: transports.2,
                http2: transports.3,
            },
        )),
        "anytls" => Arc::new(celmux_egress::anytls::Anytls::new(
            celmux_egress::anytls::AnytlsConfig {
                host,
                port,
                password: entry.password.clone(),
                sni: entry.sni.clone(),
                skip_verify: entry.skip_verify,
            },
        )),
        "vmess" => {
            let uuid = celmux_egress::vless::parse_uuid(&entry.password)
                .map_err(|error| format!("invalid vmess user id: {error}"))?;
            Arc::new(celmux_egress::vmess::Vmess::new(
                celmux_egress::vmess::VmessConfig {
                    host,
                    port,
                    uuid,
                    sni: entry.sni.clone(),
                    skip_verify: entry.skip_verify,
                    tls: true,
                    ws: transports.0,
                    grpc: transports.1,
                    httpupgrade: transports.2,
                    http2: transports.3,
                },
            ))
        }
        "shadowsocks"
            if entry
                .method
                .trim()
                .to_ascii_lowercase()
                .starts_with("2022-") =>
        {
            Arc::new(shadowsocks_2022(entry, host, port)?)
        }
        "shadowsocks" => {
            let method = if entry.method.trim().is_empty() {
                celmux_egress::shadowsocks::Method::Aes256Gcm
            } else {
                celmux_egress::shadowsocks::Method::parse(&entry.method)
                    .map_err(|error| format!("invalid shadowsocks method: {error}"))?
            };
            Arc::new(
                celmux_egress::shadowsocks::Shadowsocks::new(
                    celmux_egress::shadowsocks::ShadowsocksConfig {
                        host,
                        port,
                        password: entry.password.clone(),
                        method,
                    },
                )
                .map_err(|error| format!("invalid shadowsocks key: {error}"))?,
            )
        }
        "vless" => {
            if !entry.public_key.trim().is_empty() {
                Arc::new(reality_exit(entry, host, port)?)
            } else {
                let uuid = celmux_egress::vless::parse_uuid(&entry.password)
                    .map_err(|error| format!("invalid vless user id: {error}"))?;
                Arc::new(celmux_egress::vless::Vless::new(
                    celmux_egress::vless::VlessConfig {
                        host,
                        port,
                        uuid,
                        sni: entry.sni.clone(),
                        skip_verify: entry.skip_verify,
                        tls: true,
                        ws: transports.0,
                        grpc: transports.1,
                        httpupgrade: transports.2,
                        http2: transports.3,
                    },
                ))
            }
        }
        "http" => return Err("HTTP CONNECT 代理不支持 UDP/VoWiFi".into()),
        "hysteria2" => return Err("当前构建暂不支持 hysteria2".into()),
        other => return Err(format!("不支持的代理协议: {other}")),
    };
    Ok(transport)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EgressProbeResult {
    pub ok: bool,
    pub latency_ms: u64,
    pub stage: String,
    pub tcp_ok: bool,
    pub udp_ok: bool,
    pub error: String,
}

fn dns_query(id: u16) -> Vec<u8> {
    let mut query = Vec::with_capacity(29);
    query.extend_from_slice(&id.to_be_bytes());
    query.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in ["example", "com"] {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    query
}

fn probe_blocking(entry: &ProxyEntry) -> EgressProbeResult {
    let started = Instant::now();
    let mut out = EgressProbeResult {
        ok: false,
        latency_ms: 0,
        stage: "transport".into(),
        tcp_ok: false,
        udp_ok: false,
        error: String::new(),
    };
    let transport = match build_transport(entry) {
        Ok(transport) => transport,
        Err(error) => {
            out.error = error;
            out.latency_ms = started.elapsed().as_millis() as u64;
            return out;
        }
    };
    out.stage = "tcp_connect".into();
    match transport.connect_tcp("www.gstatic.com", 443, Duration::from_secs(8)) {
        Ok(stream) => {
            out.tcp_ok = true;
            drop(stream);
        }
        Err(error) => {
            out.error = format!("TCP 连接失败: {error}");
            out.latency_ms = started.elapsed().as_millis() as u64;
            return out;
        }
    }
    if !transport.supports_udp() {
        out.stage = "udp_unsupported".into();
        out.error = "该协议不支持 UDP 中继".into();
        out.latency_ms = started.elapsed().as_millis() as u64;
        return out;
    }
    out.stage = "udp_associate".into();
    let mut association = match transport.associate_udp(Duration::from_secs(8)) {
        Ok(association) => association,
        Err(error) => {
            out.error = format!("UDP ASSOCIATE 失败: {error}");
            out.latency_ms = started.elapsed().as_millis() as u64;
            return out;
        }
    };
    out.stage = "udp_echo".into();
    let id: u16 = 0x5A17;
    let query = dns_query(id);
    if let Err(error) = association.send_to(&query, "1.1.1.1", 53) {
        out.error = format!("UDP 探测发送失败: {error}");
        out.latency_ms = started.elapsed().as_millis() as u64;
        return out;
    }
    let _ = association.set_read_timeout(Some(Duration::from_secs(4)));
    let mut buffer = vec![0u8; 2048];
    match association.recv_from(&mut buffer) {
        Ok((len, _source)) if len >= 2 && buffer[..2] == id.to_be_bytes() => {
            out.udp_ok = true;
            out.ok = true;
            out.stage = "ok".into();
            out.latency_ms = started.elapsed().as_millis() as u64;
            out
        }
        Ok((len, _)) => {
            out.error = format!("UDP 探测收到无关响应（{} 字节）", len);
            out.latency_ms = started.elapsed().as_millis() as u64;
            out
        }
        Err(error) => {
            out.error = format!("UDP 探测无响应: {error}");
            out.latency_ms = started.elapsed().as_millis() as u64;
            out
        }
    }
}

pub async fn probe(entry: &ProxyEntry) -> EgressProbeResult {
    let entry = entry.clone();
    match tokio::task::spawn_blocking(move || probe_blocking(&entry)).await {
        Ok(result) => result,
        Err(error) => EgressProbeResult {
            ok: false,
            latency_ms: 0,
            stage: "internal".into(),
            tcp_ok: false,
            udp_ok: false,
            error: format!("探测任务失败: {error}"),
        },
    }
}

/// Local UDP relay that carries the IKE (port 500) and NAT-T/ESP (port 4500)
/// sockets of `u10s-ims` through one egress UDP association.
pub struct UdpRelay {
    pub ike_port: u16,
    pub esp_port: u16,
    stop: Arc<AtomicBool>,
}

impl Drop for UdpRelay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

pub fn start_udp_relay(entry: &ProxyEntry, epdg_host: &str) -> Result<UdpRelay, String> {
    let transport = build_transport(entry)?;
    if !transport.supports_udp() {
        return Err("该代理协议不支持 UDP".into());
    }
    let association = transport
        .associate_udp(Duration::from_secs(10))
        .map_err(|error| format!("UDP ASSOCIATE 失败: {error}"))?;
    let association: Arc<Mutex<Box<dyn UdpAssociation>>> = Arc::new(Mutex::new(association));
    let ike_sock = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("bind ike relay: {e}"))?;
    let esp_sock = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("bind esp relay: {e}"))?;
    ike_sock
        .set_read_timeout(Some(Duration::from_millis(100)))
        .ok();
    esp_sock
        .set_read_timeout(Some(Duration::from_millis(100)))
        .ok();
    let ike_port = ike_sock.local_addr().map_err(|e| e.to_string())?.port();
    let esp_port = esp_sock.local_addr().map_err(|e| e.to_string())?.port();
    let ike_sock = Arc::new(ike_sock);
    let esp_sock = Arc::new(esp_sock);
    let stop = Arc::new(AtomicBool::new(false));
    let epdg = epdg_host.trim().to_string();
    let ike_engine = Arc::new(Mutex::new(None::<SocketAddr>));
    let esp_engine = Arc::new(Mutex::new(None::<SocketAddr>));

    for (sock, target_port, holder) in [
        (ike_sock.clone(), 500u16, ike_engine.clone()),
        (esp_sock.clone(), 4500u16, esp_engine.clone()),
    ] {
        let stop = stop.clone();
        let epdg = epdg.clone();
        let association = association.clone();
        thread::Builder::new()
            .name("simctl-udp-relay-tx".into())
            .spawn(move || {
                let mut buf = [0u8; 2048];
                while !stop.load(Ordering::Relaxed) {
                    if let Ok((len, from)) = sock.recv_from(&mut buf) {
                        if let Ok(mut slot) = holder.lock() {
                            *slot = Some(from);
                        }
                        if let Ok(assoc) = association.lock() {
                            let _ = assoc.send_to(&buf[..len], &epdg, target_port);
                        }
                    }
                }
            })
            .map_err(|e| format!("spawn udp relay tx: {e}"))?;
    }

    {
        let stop = stop.clone();
        let ike_sock = ike_sock.clone();
        let esp_sock = esp_sock.clone();
        let ike_engine = ike_engine.clone();
        let esp_engine = esp_engine.clone();
        thread::Builder::new()
            .name("simctl-udp-relay-rx".into())
            .spawn(move || {
                let mut buf = [0u8; 2048];
                while !stop.load(Ordering::Relaxed) {
                    let received = {
                        match association.lock() {
                            Ok(mut assoc) => {
                                let _ = assoc.set_read_timeout(Some(Duration::from_millis(200)));
                                match assoc.recv_from(&mut buf) {
                                    Ok((len, source)) => Some((len, source)),
                                    Err(_) => None,
                                }
                            }
                            Err(_) => None,
                        }
                    };
                    let Some((len, source)) = received else {
                        continue;
                    };
                    if source.port() == 500 {
                        if let Ok(engine) = ike_engine.lock() {
                            if let Some(addr) = *engine {
                                let _ = ike_sock.send_to(&buf[..len], addr);
                            }
                        }
                    } else if let Ok(engine) = esp_engine.lock() {
                        if let Some(addr) = *engine {
                            let _ = esp_sock.send_to(&buf[..len], addr);
                        }
                    }
                }
            })
            .map_err(|e| format!("spawn udp relay rx: {e}"))?;
    }

    Ok(UdpRelay {
        ike_port,
        esp_port,
        stop,
    })
}
