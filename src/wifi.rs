//! ZTE U10S Wi-Fi AP & client manager (`nv`, `/etc_rw/wifi/hostapd.conf`, `/etc_rw/udhcpd.leases`).

use std::collections::HashMap;
use std::fs;
use std::process::Command;

use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::config::Config;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WifiConfig {
    pub enabled: bool,
    pub ssid: String,
    pub password: String,
    pub auth_mode: String, // "WPA2PSK" | "OPEN"
    pub channel: u8,       // 0 = Auto, 1..13
    pub hide_ssid: bool,
    pub max_clients: u8,
    pub wifi6_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WifiClient {
    pub ip: String,
    pub mac: String,
    pub hostname: String,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WifiStatus {
    pub config: WifiConfig,
    pub clients: Vec<WifiClient>,
}

pub fn get_status(cfg: &Config) -> WifiStatus {
    let mut wc = WifiConfig {
        enabled: nv_get("wifiEnabled").unwrap_or_else(|| "1".into()) == "1",
        ssid: nv_get("SSID1").unwrap_or_else(|| "ZTE_U10S".into()),
        password: nv_get("WPAPSK1").unwrap_or_default(),
        auth_mode: nv_get("AuthMode").unwrap_or_else(|| "WPA2PSK".into()),
        channel: nv_get("Channel").and_then(|s| s.parse().ok()).unwrap_or(0),
        hide_ssid: nv_get("HideSSID").unwrap_or_else(|| "0".into()) == "1",
        max_clients: nv_get("MAX_Access_num")
            .and_then(|s| s.parse().ok())
            .unwrap_or(16),
        wifi6_enabled: true,
    };

    if let Ok(conf) = fs::read_to_string(&cfg.hostapd_conf_path) {
        for line in conf.lines() {
            if let Some((k, v)) = line.split_once('=') {
                match k.trim() {
                    "ssid" => wc.ssid = v.trim().to_string(),
                    "wpa_passphrase" => wc.password = v.trim().to_string(),
                    "channel" => {
                        if let Ok(c) = v.trim().parse::<u8>() {
                            wc.channel = c;
                        }
                    }
                    "ignore_broadcast_ssid" => wc.hide_ssid = v.trim() == "1",
                    "max_num_sta" => {
                        if let Ok(m) = v.trim().parse::<u8>() {
                            wc.max_clients = m;
                        }
                    }
                    "ieee80211ax" => wc.wifi6_enabled = v.trim() == "1",
                    _ => {}
                }
            }
        }
    }

    WifiStatus {
        config: wc,
        clients: list_clients(cfg),
    }
}

pub fn apply_config(cfg: &Config, req: &WifiConfig) -> Result<WifiStatus, String> {
    if req.ssid.trim().is_empty() || req.ssid.len() > 32 {
        return Err("SSID must be 1..32 characters".into());
    }
    let is_open = req.auth_mode.eq_ignore_ascii_case("OPEN");
    if !is_open && (req.password.len() < 8 || req.password.len() > 63) {
        return Err("WPA2 password must be 8..63 characters".into());
    }
    if req.channel > 13 {
        return Err("Channel must be 0 (Auto) or 1..13".into());
    }

    let auth = if is_open { "OPEN" } else { "WPA2PSK" };
    let b64_pass = base64::engine::general_purpose::STANDARD.encode(req.password.as_bytes());
    let _ = nv_set("wifiEnabled", if req.enabled { "1" } else { "0" });
    let _ = nv_set("SSID1", req.ssid.trim());
    let _ = nv_set("WPAPSK1", &req.password);
    let _ = nv_set("WPAPSK1_encode", &b64_pass);
    let _ = nv_set("AuthMode", auth);
    let _ = nv_set("Channel", &req.channel.to_string());
    let _ = nv_set("HideSSID", if req.hide_ssid { "1" } else { "0" });
    let _ = nv_set("MAX_Access_num", &req.max_clients.clamp(1, 32).to_string());
    let _ = Command::new("nv").arg("save").status();

    if let Ok(orig) = fs::read_to_string(&cfg.hostapd_conf_path) {
        let updated = patch_hostapd_conf(&orig, req, is_open);
        fs::write(&cfg.hostapd_conf_path, updated)
            .map_err(|e| format!("Failed to update hostapd.conf: {}", e))?;
    }

    // Apply immediately via hostapd restart / radio toggle
    let _ = Command::new("sh")
        .arg("-c")
        .arg("killall hostapd 2>/dev/null; sleep 1")
        .status();

    if req.enabled {
        let _ = Command::new("sh")
            .arg("-c")
            .arg(format!(
                "ifconfig wlan0 up 2>/dev/null; /bin/hostapd -B {} >/dev/null 2>&1 &",
                cfg.hostapd_conf_path
            ))
            .status();
    } else {
        let _ = Command::new("ifconfig").args(["wlan0", "down"]).status();
    }

    Ok(get_status(cfg))
}

fn patch_hostapd_conf(orig: &str, req: &WifiConfig, is_open: bool) -> String {
    let mut lines = Vec::new();
    let mut saw_wpa = false;
    let mut saw_pass = false;

    for line in orig.lines() {
        let key = line.split_once('=').map(|(k, _)| k.trim()).unwrap_or("");
        match key {
            "ssid" => lines.push(format!("ssid={}", req.ssid.trim())),
            "channel" => lines.push(format!("channel={}", req.channel)),
            "ignore_broadcast_ssid" => {
                lines.push(format!("ignore_broadcast_ssid={}", if req.hide_ssid { 1 } else { 0 }))
            }
            "max_num_sta" => lines.push(format!("max_num_sta={}", req.max_clients.clamp(1, 32))),
            "ieee80211ax" => {
                lines.push(format!("ieee80211ax={}", if req.wifi6_enabled { 1 } else { 0 }))
            }
            "wpa" => {
                saw_wpa = true;
                if !is_open {
                    lines.push("wpa=2".into());
                }
            }
            "wpa_passphrase" => {
                saw_pass = true;
                if !is_open {
                    lines.push(format!("wpa_passphrase={}", req.password));
                }
            }
            "wpa_key_mgmt" | "wpa_pairwise" | "rsn_pairwise" if is_open => {}
            _ => lines.push(line.to_string()),
        }
    }

    if !is_open && !saw_wpa {
        lines.push("wpa=2".into());
        lines.push("wpa_key_mgmt=WPA-PSK".into());
        lines.push("rsn_pairwise=CCMP".into());
    }
    if !is_open && !saw_pass {
        lines.push(format!("wpa_passphrase={}", req.password));
    }

    lines.join("\n") + "\n"
}

fn list_clients(cfg: &Config) -> Vec<WifiClient> {
    let mut by_mac: HashMap<String, WifiClient> = HashMap::new();

    // Parse BusyBox udhcpd binary leases (struct dyn_lease: 4B expires, 4B ip, 6B mac, 20B hostname, 2B pad = 36B; plus 8B timestamp header)
    if let Ok(raw) = fs::read(&cfg.udhcpd_leases_path) {
        let mut off = if raw.len() >= 8 { 8 } else { 0 };
        while off + 36 <= raw.len() {
            let ip = format!("{}.{}.{}.{}", raw[off + 4], raw[off + 5], raw[off + 6], raw[off + 7]);
            let mac = format!(
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                raw[off + 8], raw[off + 9], raw[off + 10], raw[off + 11], raw[off + 12], raw[off + 13]
            );
            let hslice = &raw[off + 14..off + 34];
            let hlen = hslice.iter().position(|&b| b == 0).unwrap_or(hslice.len());
            let hostname = String::from_utf8_lossy(&hslice[..hlen]).trim().to_string();
            if mac != "00:00:00:00:00:00" {
                by_mac.insert(
                    mac.clone(),
                    WifiClient {
                        ip,
                        mac,
                        hostname,
                        active: false,
                    },
                );
            }
            off += 36;
        }
    }

    // Merge live ARP table
    if let Ok(arp) = fs::read_to_string("/proc/net/arp") {
        for line in arp.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 6 && cols[2] != "0x0" {
                let ip = cols[0].to_string();
                let mac = cols[3].to_ascii_lowercase();
                if mac == "00:00:00:00:00:00" {
                    continue;
                }
                by_mac
                    .entry(mac.clone())
                    .and_modify(|c| {
                        c.ip = ip.clone();
                        c.active = true;
                    })
                    .or_insert(WifiClient {
                        ip,
                        mac,
                        hostname: String::new(),
                        active: true,
                    });
            }
        }
    }

    let mut list: Vec<WifiClient> = by_mac.into_values().collect();
    list.sort_by(|a, b| a.ip.cmp(&b.ip));
    list
}

pub fn nv_get(key: &str) -> Option<String> {
    let out = Command::new("nv").args(["get", key]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if let Some((_, v)) = s.split_once('=') {
        Some(v.trim().to_string())
    } else if !s.is_empty() {
        Some(s)
    } else {
        None
    }
}

pub fn nv_set(key: &str, val: &str) -> Result<(), String> {
    let st = Command::new("nv")
        .args(["set", &format!("{}={}", key, val)])
        .status()
        .map_err(|e| format!("nv set failed: {}", e))?;
    if st.success() {
        Ok(())
    } else {
        Err(format!("nv set {} returned {}", key, st))
    }
}
