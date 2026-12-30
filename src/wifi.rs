//! ZTE U10S Wi-Fi AP & client manager (`nv`, `/etc_rw/wifi/hostapd.conf`, `/etc_rw/udhcpd.leases`).

use std::collections::HashMap;
use std::fs;
use std::net::Ipv6Addr;
use std::os::unix::fs::PermissionsExt;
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

    // Apply immediately via hostapd restart / radio toggle.
    // AIC8800 has one channel context: while the repeater STA is associated the
    // AP must use the STA channel, and a fresh hostapd start is also what
    // restores beacons after a STA scan/assoc stopped them.
    restart_ap_hostapd(cfg, req.enabled)?;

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
            // ACS must stay inside the channels every client scans. The stock
            // `chanlist=6-13` let ACS settle on channel 13, which is invisible to
            // phones restricted to 1-11.
            "chanlist" => lines.push(format!(
                "chanlist={}",
                if req.channel == 0 {
                    "1-11"
                } else {
                    line.split_once('=')
                        .map(|(_, v)| v.trim())
                        .unwrap_or("1-11")
                }
            )),
            "ignore_broadcast_ssid" => lines.push(format!(
                "ignore_broadcast_ssid={}",
                if req.hide_ssid { 1 } else { 0 }
            )),
            "max_num_sta" => lines.push(format!("max_num_sta={}", req.max_clients.clamp(1, 32))),
            "ieee80211ax" => lines.push(format!(
                "ieee80211ax={}",
                if req.wifi6_enabled { 1 } else { 0 }
            )),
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

const RUNTIME_HOSTAPD_CONF: &str = "/tmp/simctl_hostapd.conf";

fn sta_channel() -> Option<u8> {
    let raw = wpa_cli(&["status"]).ok()?;
    if !raw.lines().any(|l| l.trim() == "wpa_state=COMPLETED") {
        return None;
    }
    let freq = raw
        .lines()
        .find_map(|l| l.trim().strip_prefix("freq="))?
        .trim()
        .parse::<u32>()
        .ok()?;
    if (2412..=2472).contains(&freq) && (freq - 2407) % 5 == 0 {
        Some(((freq - 2407) / 5) as u8)
    } else {
        None
    }
}

fn write_runtime_hostapd_conf(cfg: &Config, channel: Option<u8>) -> Result<String, String> {
    let Some(ch) = channel else {
        let _ = fs::remove_file(RUNTIME_HOSTAPD_CONF);
        return Ok(cfg.hostapd_conf_path.clone());
    };
    let orig = fs::read_to_string(&cfg.hostapd_conf_path)
        .map_err(|e| format!("read hostapd.conf: {}", e))?;
    let mut out = String::new();
    let mut saw_channel = false;
    for line in orig.lines() {
        if line.trim_start().starts_with("channel=") {
            out.push_str(&format!("channel={}\n", ch));
            saw_channel = true;
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    if !saw_channel {
        out.push_str(&format!("channel={}\n", ch));
    }
    fs::write(RUNTIME_HOSTAPD_CONF, out)
        .map_err(|e| format!("write runtime hostapd.conf: {}", e))?;
    Ok(RUNTIME_HOSTAPD_CONF.to_string())
}

fn restart_ap_hostapd(cfg: &Config, enabled: bool) -> Result<(), String> {
    let _ = Command::new("killall").arg("hostapd").status();
    std::thread::sleep(std::time::Duration::from_millis(400));
    if !enabled {
        let _ = Command::new("ifconfig").args(["wlan0", "down"]).status();
        return Ok(());
    }
    let conf_path = write_runtime_hostapd_conf(cfg, sta_channel())?;
    let cmd = format!(
        "ifconfig wlan0 up 2>/dev/null; /bin/hostapd -B {} >/dev/null 2>&1 &",
        conf_path
    );
    let _ = Command::new("sh").arg("-c").arg(cmd).status();
    std::thread::sleep(std::time::Duration::from_millis(600));
    Ok(())
}

/// Restore AP beacons and channel alignment after any STA scan/connect event.
fn resync_ap_after_sta_event(cfg: &Config) {
    let enabled = nv_get("wifiEnabled").map(|v| v == "1").unwrap_or(true);
    if !enabled {
        return;
    }
    let has_ssid = fs::read_to_string(&cfg.hostapd_conf_path)
        .map(|conf| {
            conf.lines().any(|l| {
                l.trim_start()
                    .strip_prefix("ssid=")
                    .is_some_and(|v| !v.trim().is_empty())
            })
        })
        .unwrap_or(false);
    if !has_ssid {
        return;
    }
    if let Err(e) = restart_ap_hostapd(cfg, true) {
        eprintln!("[simctl wifi] resync AP failed: {}", e);
    }
}

fn hostapd_process_alive() -> bool {
    let Ok(entries) = fs::read_dir("/proc") else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str() else {
            continue;
        };
        if !pid.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let comm = fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
        if comm.trim() != "hostapd" {
            continue;
        }
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        let state = stat
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().next())
            .unwrap_or("");
        if !matches!(state, "Z" | "X" | "x") {
            return true;
        }
    }
    false
}

fn hostapd_conf_channel() -> Option<u8> {
    let raw = fs::read_to_string(RUNTIME_HOSTAPD_CONF)
        .or_else(|_| fs::read_to_string("/etc_rw/wifi/hostapd.conf"))
        .ok()?;
    raw.lines().find_map(|line| {
        line.trim()
            .strip_prefix("channel=")
            .and_then(|value| value.trim().parse::<u8>().ok())
    })
}

/// Keep the hotspot alive after boot and after STA association changed the
/// single radio channel. Called by the startup watchdog.
pub fn ensure_ap_running(cfg: &Config) {
    let enabled = nv_get("wifiEnabled").map(|v| v == "1").unwrap_or(true);
    if !enabled {
        return;
    }
    let has_ssid = fs::read_to_string(&cfg.hostapd_conf_path)
        .map(|conf| {
            conf.lines().any(|line| {
                line.trim_start()
                    .strip_prefix("ssid=")
                    .is_some_and(|value| !value.trim().is_empty())
            })
        })
        .unwrap_or(false);
    if !has_ssid {
        return;
    }
    let sta = sta_channel();
    if hostapd_process_alive() {
        if let Some(channel) = sta {
            let current = hostapd_conf_channel().unwrap_or(0);
            if current != channel {
                let _ = restart_ap_hostapd(cfg, true);
            }
        }
        return;
    }
    // Dead or zombie hostapd: start a fresh one on the STA channel.
    let _ = restart_ap_hostapd(cfg, true);
}

const RADVD_CONF_PATH: &str = "/etc_rw/simctl_radvd.conf";
const RADVD_PID_PATH: &str = "/tmp/simctl_radvd.pid";
const IPV6_ROUTE_PREFIX_PATH: &str = "/tmp/simctl_ipv6_route_prefix";
const IPV6_CLIENT_ROUTES_PATH: &str = "/tmp/simctl_ipv6_clients";
const DHCP6S_CONF_PATH: &str = "/etc_rw/simctl_dhcp6s.conf";
const BR0_DNS_ADDR_PATH: &str = "/tmp/simctl_ipv6_dns_addr";

#[derive(Clone, Debug, PartialEq, Eq)]
struct IfInet6 {
    addr: String,
    prefix_len: u8,
    scope: String,
    flags: u8,
    dev: String,
}

fn parse_if_inet6(raw: &str) -> Vec<IfInet6> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 6 {
            continue;
        }
        let Some(addr) = ipv6_from_hex(parts[0]) else {
            continue;
        };
        let prefix_len = u8::from_str_radix(parts[2], 16).unwrap_or(0);
        let flags = u8::from_str_radix(parts[4], 16).unwrap_or(0);
        out.push(IfInet6 {
            addr,
            prefix_len,
            scope: parts[3].to_ascii_lowercase(),
            flags,
            dev: parts[5].to_string(),
        });
    }
    out
}

fn ipv6_from_hex(hex: &str) -> Option<String> {
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut groups = [0u16; 8];
    for (idx, group) in groups.iter_mut().enumerate() {
        *group = u16::from_str_radix(&hex[idx * 4..idx * 4 + 4], 16).ok()?;
    }
    Some(
        Ipv6Addr::new(
            groups[0], groups[1], groups[2], groups[3], groups[4], groups[5], groups[6], groups[7],
        )
        .to_string(),
    )
}

fn prefix_64(addr: &str) -> Option<String> {
    let ip: Ipv6Addr = addr.parse().ok()?;
    let s = ip.segments();
    Some(format!(
        "{}/64",
        Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0)
    ))
}

fn upstream_ipv6_prefix(entries: &[IfInet6]) -> Option<String> {
    // A stale prefix can stay on the interface with IFA_F_DEPRECATED (0x20)
    // after the upstream router rotates its RA prefix. Advertising that /64 to
    // hotspot clients gives them addresses nobody upstream will route back, so
    // only a preferred, non-tentative global prefix may be used.
    const IFA_F_TENTATIVE: u8 = 0x40;
    const IFA_F_DEPRECATED: u8 = 0x20;
    const IFA_F_DADFAILED: u8 = 0x08;
    entries
        .iter()
        .find(|entry| {
            entry.dev == REPEATER_IFACE
                && entry.scope == "00"
                && entry.prefix_len == 64
                && entry.flags & (IFA_F_DEPRECATED | IFA_F_TENTATIVE | IFA_F_DADFAILED) == 0
        })
        .and_then(|entry| prefix_64(&entry.addr))
}

fn br0_link_local(entries: &[IfInet6]) -> Option<String> {
    entries
        .iter()
        .find(|entry| entry.dev == "br0" && entry.scope == "20")
        .map(|entry| entry.addr.clone())
}

fn br0_dns_address(prefix: &str, link_local: &str) -> Option<String> {
    let prefix_ip: Ipv6Addr = prefix.trim_end_matches("/64").parse().ok()?;
    let ll: Ipv6Addr = link_local.parse().ok()?;
    let p = prefix_ip.segments();
    let l = ll.segments();
    Some(Ipv6Addr::new(p[0], p[1], p[2], p[3], l[4], l[5], l[6], l[7]).to_string())
}

fn radvd_config(prefix: &str, rdnss: Option<&str>) -> String {
    let mut out = format!(
        "interface br0 {{\n    AdvSendAdvert on;\n    IgnoreIfMissing on;\n    AdvManagedFlag off;\n    AdvOtherConfigFlag on;\n    AdvDefaultLifetime 1800;\n    MinRtrAdvInterval 30;\n    MaxRtrAdvInterval 100;\n    prefix {prefix} {{\n        AdvOnLink on;\n        AdvAutonomous on;\n        AdvRouterAddr off;\n        AdvValidLifetime 300;\n        AdvPreferredLifetime 120;\n    }};\n"
    );
    if let Some(dns) = rdnss {
        out.push_str(&format!(
            "    RDNSS {dns} {{\n        AdvRDNSSPreference 8;\n        AdvRDNSSOpen off;\n        AdvRDNSSLifetime 300;\n    }};\n"
        ));
    }
    out.push_str("};\n");
    out
}

/// Stateless DHCPv6: clients keep their SLAAC address and only ask for other
/// configuration (DNS). Windows does not consume RDNSS, so the RA O flag plus
/// this server are what make IPv6 DNS work there.
fn dhcp6s_config(dns: &str) -> String {
    format!("option dns_servers {dns};\ninterface br0 {{\n    link br0 {{\n    }};\n}};\n")
}

fn read_pid(path: &str) -> Option<u32> {
    fs::read_to_string(path)
        .ok()
        .and_then(|text| text.trim().parse::<u32>().ok())
}

fn pid_alive(pid: u32, expected_comm: &str) -> bool {
    let comm = fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
    if comm.trim() != expected_comm {
        return false;
    }
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    let state = stat
        .rsplit_once(')')
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .unwrap_or("");
    !matches!(state, "Z" | "X" | "x")
}

fn our_radvd_pids() -> Vec<u32> {
    let mut pids = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return pids;
    };
    if let Some(pid) = read_pid(RADVD_PID_PATH) {
        if pid_alive(pid, "radvd") {
            pids.push(pid);
        }
    }
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid_text) = name.to_str() else {
            continue;
        };
        if !pid_text.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = pid_text.parse::<u32>() else {
            continue;
        };
        if pids.contains(&pid) || !pid_alive(pid, "radvd") {
            continue;
        }
        let cmdline = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        let cmdline = String::from_utf8_lossy(&cmdline);
        if cmdline.contains("simctl_radvd.conf") {
            pids.push(pid);
        }
    }
    pids
}

fn our_radvd_alive() -> bool {
    !our_radvd_pids().is_empty()
}

fn other_radvd_running() -> bool {
    let Ok(entries) = fs::read_dir("/proc") else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str() else {
            continue;
        };
        if !pid.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(pid_num) = pid.parse::<u32>() else {
            continue;
        };
        if !pid_alive(pid_num, "radvd") {
            continue;
        }
        let cmdline = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        let cmdline = String::from_utf8_lossy(&cmdline);
        if !cmdline.contains("simctl_radvd.conf") {
            return true;
        }
    }
    false
}

fn write_proc(path: &str, value: &str) {
    let _ = fs::write(path, format!("{value}\n"));
}

fn remove_legacy_prefix_route() {
    let previous = fs::read_to_string(IPV6_ROUTE_PREFIX_PATH)
        .unwrap_or_default()
        .trim()
        .to_string();
    if !previous.is_empty() {
        let _ = Command::new("ip")
            .args(["-6", "route", "del", &previous, "dev", "br0"])
            .status();
    }
    let _ = fs::remove_file(IPV6_ROUTE_PREFIX_PATH);
}

fn br0_global_neighbors() -> Vec<String> {
    let Ok(output) = Command::new("ip")
        .args(["-6", "neigh", "show", "dev", "br0"])
        .output()
    else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let mut out = Vec::new();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let Some(addr) = fields.next() else {
            continue;
        };
        // A FAILED/INCOMPLETE entry is a dead attempt, not a client; keeping a
        // route and proxy entry for it would outlive the client forever.
        let state = fields.last().unwrap_or("");
        let usable = matches!(
            state,
            "REACHABLE" | "STALE" | "DELAY" | "PROBE" | "PERMANENT"
        );
        if !usable
            || !addr.contains(':')
            || addr.starts_with("fe80")
            || addr.starts_with("ff")
            || addr == "any"
            || out.iter().any(|held| held == addr)
        {
            continue;
        }
        out.push(addr.to_string());
    }
    out
}

/// Keep one host route and one proxy-NDP entry per discovered br0 client.
///
/// A prefix route on br0 would fight the kernel's own prefix route on
/// wlan0-vxd (same /64, lower metric wins) and return traffic would leave the
/// STA interface again; a /128 per client is unambiguous and only covers
/// addresses that really exist behind the hotspot.
fn sync_ndp_and_routes() {
    let current = br0_global_neighbors();
    let previous: Vec<String> = fs::read_to_string(IPV6_CLIENT_ROUTES_PATH)
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect();
    for old in previous.iter().filter(|old| !current.contains(old)) {
        let _ = Command::new("ip")
            .args(["-6", "neigh", "del", "proxy", old, "dev", REPEATER_IFACE])
            .status();
        let _ = Command::new("ip")
            .args(["-6", "route", "del", &format!("{old}/128"), "dev", "br0"])
            .status();
    }
    for addr in &current {
        let _ = Command::new("ip")
            .args(["-6", "neigh", "add", "proxy", addr, "dev", REPEATER_IFACE])
            .status();
        let _ = Command::new("ip")
            .args([
                "-6",
                "route",
                "replace",
                &format!("{addr}/128"),
                "dev",
                "br0",
                "metric",
                "0",
            ])
            .status();
    }
    if current.is_empty() {
        let _ = fs::remove_file(IPV6_CLIENT_ROUTES_PATH);
    } else {
        let _ = fs::write(IPV6_CLIENT_ROUTES_PATH, format!("{}\n", current.join("\n")));
    }
}

fn flush_ipv6_client_routes() {
    if let Ok(previous) = fs::read_to_string(IPV6_CLIENT_ROUTES_PATH) {
        for addr in previous.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let _ = Command::new("ip")
                .args(["-6", "neigh", "del", "proxy", addr, "dev", REPEATER_IFACE])
                .status();
            let _ = Command::new("ip")
                .args(["-6", "route", "del", &format!("{addr}/128"), "dev", "br0"])
                .status();
        }
    }
    let _ = fs::remove_file(IPV6_CLIENT_ROUTES_PATH);
}

fn flush_ndp_proxy_entries() {
    let Ok(output) = Command::new("ip")
        .args(["-6", "neigh", "show", "proxy", "dev", REPEATER_IFACE])
        .output()
    else {
        return;
    };
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        let Some(addr) = line.split_whitespace().next() else {
            continue;
        };
        if !addr.contains(':') {
            continue;
        }
        let _ = Command::new("ip")
            .args(["-6", "neigh", "del", "proxy", addr, "dev", REPEATER_IFACE])
            .status();
    }
}

fn cleanup_our_radvd() {
    for pid in our_radvd_pids() {
        let _ = Command::new("kill").arg(pid.to_string()).status();
    }
    let _ = fs::remove_file(RADVD_PID_PATH);
    let _ = fs::remove_file(RADVD_CONF_PATH);
}

fn pids_with_cmdline(comm: &str, needle: &str) -> Vec<u32> {
    let mut pids = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return pids;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid_text) = name.to_str() else {
            continue;
        };
        if !pid_text.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = pid_text.parse::<u32>() else {
            continue;
        };
        if !pid_alive(pid, comm) {
            continue;
        }
        let cmdline = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        let cmdline = String::from_utf8_lossy(&cmdline);
        if cmdline.contains(needle) {
            pids.push(pid);
        }
    }
    pids
}

fn our_dhcp6s_pids() -> Vec<u32> {
    pids_with_cmdline("dhcp6s", "simctl_dhcp6s.conf")
}

fn our_dhcp6s_alive() -> bool {
    !our_dhcp6s_pids().is_empty()
}

fn other_dhcp6s_running() -> bool {
    let Ok(entries) = fs::read_dir("/proc") else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid_text) = name.to_str() else {
            continue;
        };
        if !pid_text.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = pid_text.parse::<u32>() else {
            continue;
        };
        if !pid_alive(pid, "dhcp6s") {
            continue;
        }
        let cmdline = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        if !String::from_utf8_lossy(&cmdline).contains("simctl_dhcp6s.conf") {
            return true;
        }
    }
    false
}

fn cleanup_our_dhcp6s() {
    for pid in our_dhcp6s_pids() {
        let _ = Command::new("kill").arg(pid.to_string()).status();
    }
    let _ = fs::remove_file(DHCP6S_CONF_PATH);
}

fn set_br0_dns_address(addr: Option<&str>) {
    let previous = fs::read_to_string(BR0_DNS_ADDR_PATH)
        .unwrap_or_default()
        .trim()
        .to_string();
    if let Some(next) = addr {
        if !previous.is_empty() && previous != next {
            let _ = Command::new("ip")
                .args([
                    "-6",
                    "addr",
                    "del",
                    &format!("{previous}/128"),
                    "dev",
                    "br0",
                ])
                .status();
        }
        let _ = Command::new("ip")
            .args([
                "-6",
                "addr",
                "replace",
                &format!("{next}/128"),
                "dev",
                "br0",
                "nodad",
            ])
            .status();
        let _ = fs::write(BR0_DNS_ADDR_PATH, next);
    } else if !previous.is_empty() {
        let _ = Command::new("ip")
            .args([
                "-6",
                "addr",
                "del",
                &format!("{previous}/128"),
                "dev",
                "br0",
            ])
            .status();
        let _ = fs::remove_file(BR0_DNS_ADDR_PATH);
    }
}

fn ensure_dhcp6s(dns: &str) {
    let conf = dhcp6s_config(dns);
    let current = fs::read_to_string(DHCP6S_CONF_PATH).unwrap_or_default();
    if our_dhcp6s_alive() && current == conf {
        return;
    }
    if other_dhcp6s_running() {
        return;
    }
    cleanup_our_dhcp6s();
    if fs::write(DHCP6S_CONF_PATH, &conf).is_err() {
        return;
    }
    let _ = fs::set_permissions(DHCP6S_CONF_PATH, fs::Permissions::from_mode(0o644));
    let cmd = format!(
        "/bin/dhcp6s -dDf -c {} br0 >/dev/null 2>&1 &",
        DHCP6S_CONF_PATH
    );
    let _ = Command::new("sh").arg("-c").arg(cmd).status();
    std::thread::sleep(std::time::Duration::from_millis(300));
}

/// Bridge the repeater's upstream IPv6 prefix to hotspot clients.
///
/// The stock kernel has IPv6 forwarding but no NAT66; clients get SLAAC
/// addresses from the upstream /64 via radvd, and the proxy-NDP entries on the
/// STA interface make the upstream router resolve those addresses to this
/// device. `accept_ra=2` is required because Linux ignores Router
/// Advertisements while forwarding is enabled.
pub fn ensure_ipv6_passthrough(cfg: &Config) {
    let rcfg = load_repeater_config(cfg);
    if !rcfg.enabled || rcfg.ssid.trim().is_empty() || !get_repeater_status(cfg).connected {
        cleanup_our_radvd();
        cleanup_our_dhcp6s();
        set_br0_dns_address(None);
        remove_legacy_prefix_route();
        flush_ipv6_client_routes();
        flush_ndp_proxy_entries();
        return;
    }
    write_proc(
        &format!("/proc/sys/net/ipv6/conf/{REPEATER_IFACE}/accept_ra"),
        "2",
    );
    write_proc(
        &format!("/proc/sys/net/ipv6/conf/{REPEATER_IFACE}/forwarding"),
        "1",
    );
    write_proc("/proc/sys/net/ipv6/conf/br0/forwarding", "1");
    write_proc("/proc/sys/net/ipv6/conf/all/forwarding", "1");
    let Ok(raw) = fs::read_to_string("/proc/net/if_inet6") else {
        return;
    };
    let entries = parse_if_inet6(&raw);
    remove_legacy_prefix_route();
    let Some(prefix) = upstream_ipv6_prefix(&entries) else {
        cleanup_our_radvd();
        cleanup_our_dhcp6s();
        set_br0_dns_address(None);
        flush_ndp_proxy_entries();
        flush_ipv6_client_routes();
        return;
    };
    let br0_ll = br0_link_local(&entries);
    let dns_addr = br0_ll
        .as_deref()
        .and_then(|link_local| br0_dns_address(&prefix, link_local));
    set_br0_dns_address(dns_addr.as_deref());
    let rdnss = dns_addr.as_deref().or(br0_ll.as_deref());
    let conf = radvd_config(&prefix, rdnss);
    let current = fs::read_to_string(RADVD_CONF_PATH).unwrap_or_default();
    let ours = our_radvd_alive();
    if !ours || current != conf {
        if other_radvd_running() {
            return;
        }
        cleanup_our_radvd();
        if fs::write(RADVD_CONF_PATH, &conf).is_err() {
            return;
        }
        // radvd refuses a config file writable by group/other; /tmp is umask 0.
        let _ = fs::set_permissions(RADVD_CONF_PATH, fs::Permissions::from_mode(0o644));
        let cmd = format!(
            "/bin/radvd -d 3 -C {} -p {} >/dev/null 2>&1 &",
            RADVD_CONF_PATH, RADVD_PID_PATH
        );
        let _ = Command::new("sh").arg("-c").arg(cmd).status();
        std::thread::sleep(std::time::Duration::from_millis(400));
    }
    if let Some(dns) = rdnss {
        ensure_dhcp6s(dns);
    } else {
        cleanup_our_dhcp6s();
    }
    write_proc(
        &format!("/proc/sys/net/ipv6/conf/{REPEATER_IFACE}/proxy_ndp"),
        "1",
    );
    sync_ndp_and_routes();
}

/// Stop the IPv6 repeater pieces when the uplink is disconnected.
pub fn cleanup_ipv6_passthrough() {
    cleanup_our_radvd();
    cleanup_our_dhcp6s();
    set_br0_dns_address(None);
    remove_legacy_prefix_route();
    flush_ipv6_client_routes();
    flush_ndp_proxy_entries();
}

fn list_clients(cfg: &Config) -> Vec<WifiClient> {
    let mut by_mac: HashMap<String, WifiClient> = HashMap::new();

    // Parse BusyBox udhcpd binary leases (struct dyn_lease: 4B expires, 4B ip, 6B mac, 20B hostname, 2B pad = 36B; plus 8B timestamp header)
    if let Ok(raw) = fs::read(&cfg.udhcpd_leases_path) {
        let mut off = if raw.len() >= 8 { 8 } else { 0 };
        while off + 36 <= raw.len() {
            let ip = format!(
                "{}.{}.{}.{}",
                raw[off + 4],
                raw[off + 5],
                raw[off + 6],
                raw[off + 7]
            );
            let mac = format!(
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                raw[off + 8],
                raw[off + 9],
                raw[off + 10],
                raw[off + 11],
                raw[off + 12],
                raw[off + 13]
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

// ---------------------------------------------------------------------------
// Wi-Fi Repeater (STA+AP bridge via hardware virtual interface `wlan0-vxd`)
// ---------------------------------------------------------------------------

const REPEATER_IFACE: &str = "wlan0-vxd";
const WPA_CTRL_DIR: &str = "/etc_rw/wifi/sockets";
const WPA_CONF_PATH: &str = "/tmp/simctl_wpa.conf";
const WPA_PID_PATH: &str = "/tmp/simctl_wpa_vxd.pid";
const UDHCPC_PID_PATH: &str = "/tmp/simctl_udhcpc_vxd.pid";
// The hook is exec()'d by udhcpc. F32 Pro mounts /tmp as noexec, so keep the
// hook on the writable persistent partition (which is mounted exec).
const UDHCPC_HOOK_PATH: &str = "/mnt/userdata/simctl_vxd_dhcp.sh";
const LEASE_JSON_PATH: &str = "/tmp/simctl_vxd_lease.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepeaterConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub ssid: String,
    #[serde(default)]
    pub password: String,
    #[serde(default = "default_true")]
    pub prefer_wifi: bool,
}

fn default_true() -> bool {
    true
}

impl Default for RepeaterConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ssid: String::new(),
            password: String::new(),
            prefer_wifi: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScannedAp {
    pub bssid: String,
    pub ssid: String,
    pub freq_mhz: u32,
    pub channel: u8,
    pub rssi_dbm: i32,
    pub signal_pct: u8,
    pub security: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepeaterStatus {
    pub enabled: bool,
    pub connected: bool,
    pub wpa_state: String,
    pub ssid: String,
    pub bssid: String,
    pub freq_mhz: u32,
    pub channel: u8,
    pub rssi_dbm: Option<i32>,
    pub ip: String,
    pub netmask: String,
    pub gateway: String,
    pub dns: Vec<String>,
    pub iface: String,
    pub subnet_conflict: bool,
    pub config: RepeaterConfig,
}

#[derive(Debug, Default, Deserialize)]
struct VxdLease {
    #[serde(default)]
    ip: String,
    #[serde(default)]
    netmask: String,
    #[serde(default)]
    gateway: String,
    #[serde(default)]
    dns: Vec<String>,
}

pub fn load_repeater_config(cfg: &Config) -> RepeaterConfig {
    fs::read_to_string(&cfg.repeater_config_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_repeater_config(cfg: &Config, rcfg: &RepeaterConfig) -> Result<(), String> {
    let body = serde_json::to_string_pretty(rcfg).map_err(|e| e.to_string())?;
    fs::write(&cfg.repeater_config_path, body).map_err(|e| format!("save repeater config: {}", e))
}

fn wpa_cli(args: &[&str]) -> Result<String, String> {
    let out = Command::new("/bin/wpa_cli")
        .args(["-p", WPA_CTRL_DIR, "-i", REPEATER_IFACE])
        .args(args)
        .output()
        .map_err(|e| format!("wpa_cli failed: {}", e))?;
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn wpa_is_alive() -> bool {
    wpa_cli(&["ping"])
        .map(|s| s.trim() == "PONG")
        .unwrap_or(false)
}

fn kill_pid_file(path: &str) {
    if let Ok(s) = fs::read_to_string(path) {
        if let Ok(pid) = s.trim().parse::<u32>() {
            let _ = Command::new("kill").arg(pid.to_string()).status();
            std::thread::sleep(std::time::Duration::from_millis(150));
            let _ = Command::new("kill").args(["-9", &pid.to_string()]).status();
        }
    }
    let _ = fs::remove_file(path);
}

fn stop_wpa_only() {
    kill_pid_file(WPA_PID_PATH);
    let _ = Command::new("killall").arg("wpa_supplicant").status();
}

fn ensure_vxd_ready() -> Result<(), String> {
    let _ = fs::create_dir_all(WPA_CTRL_DIR);
    let iface_path = format!("/sys/class/net/{}", REPEATER_IFACE);
    let mut present = false;
    for _ in 0..40 {
        if std::path::Path::new(&iface_path).exists() {
            present = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    if !present {
        return Err(format!(
            "网卡 {} 尚未就绪（Wi-Fi 驱动仍在初始化）",
            REPEATER_IFACE
        ));
    }
    // Replace placeholder 00:11:22:33:44:55 MAC with a deterministic locally-administered MAC
    if let Ok(mac) = fs::read_to_string(format!("/sys/class/net/{}/address", REPEATER_IFACE)) {
        if mac.trim().eq_ignore_ascii_case("00:11:22:33:44:55") {
            let base = nv_get("wifi_mac").unwrap_or_else(|| "02:00:00:00:00:10".into());
            if let Some(derived) = derive_vxd_mac(&base) {
                let _ = Command::new("ifconfig")
                    .args([REPEATER_IFACE, "down"])
                    .status();
                let _ = Command::new("ifconfig")
                    .args([REPEATER_IFACE, "hw", "ether", &derived])
                    .status();
            }
        }
    }
    let _ = Command::new("ifconfig")
        .args([REPEATER_IFACE, "up"])
        .status();
    std::thread::sleep(std::time::Duration::from_millis(200));
    Ok(())
}

fn derive_vxd_mac(ap_mac: &str) -> Option<String> {
    let parts: Vec<u8> = ap_mac
        .trim()
        .split(':')
        .filter_map(|h| u8::from_str_radix(h, 16).ok())
        .collect();
    if parts.len() != 6 {
        return None;
    }
    let b0 = (parts[0] | 0x02) & 0xFE; // locally-administered unicast
    let b5 = parts[5] ^ 0x02;
    Some(format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        b0, parts[1], parts[2], parts[3], parts[4], b5
    ))
}

pub fn get_repeater_status(cfg: &Config) -> RepeaterStatus {
    let rcfg = load_repeater_config(cfg);
    let mut st = RepeaterStatus {
        enabled: rcfg.enabled,
        connected: false,
        wpa_state: "DISCONNECTED".into(),
        ssid: String::new(),
        bssid: String::new(),
        freq_mhz: 0,
        channel: 0,
        rssi_dbm: None,
        ip: String::new(),
        netmask: String::new(),
        gateway: String::new(),
        dns: Vec::new(),
        iface: REPEATER_IFACE.into(),
        subnet_conflict: false,
        config: rcfg,
    };

    if wpa_is_alive() {
        if let Ok(raw) = wpa_cli(&["status"]) {
            for line in raw.lines() {
                if let Some((k, v)) = line.split_once('=') {
                    match k.trim() {
                        "wpa_state" => st.wpa_state = v.trim().to_string(),
                        "ssid" => st.ssid = unescape_wpa_ssid(v.trim()),
                        "bssid" => st.bssid = v.trim().to_string(),
                        "freq" => {
                            if let Ok(f) = v.trim().parse::<u32>() {
                                st.freq_mhz = f;
                                st.channel = freq_to_channel(f);
                            }
                        }
                        "ip_address" => st.ip = v.trim().to_string(),
                        _ => {}
                    }
                }
            }
        }
        if let Ok(sig) = wpa_cli(&["signal_poll"]) {
            for line in sig.lines() {
                if let Some((k, v)) = line.split_once('=') {
                    if k.trim() == "RSSI" {
                        if let Ok(r) = v.trim().parse::<i32>() {
                            if r < 0 && r > -120 {
                                st.rssi_dbm = Some(r);
                            }
                        }
                    }
                }
            }
        }
    }

    if let Ok(lease_raw) = fs::read_to_string(LEASE_JSON_PATH) {
        if let Ok(l) = serde_json::from_str::<VxdLease>(&lease_raw) {
            if !l.ip.is_empty() {
                st.ip = l.ip;
            }
            st.netmask = l.netmask;
            st.gateway = l.gateway;
            st.dns = l.dns;
        }
    }

    if st.ip.is_empty() {
        if let Ok(out) = Command::new("ifconfig").arg(REPEATER_IFACE).output() {
            let s = String::from_utf8_lossy(&out.stdout);
            for line in s.lines() {
                if let Some(p) = line.find("inet addr:") {
                    st.ip = line[p + 10..]
                        .split_whitespace()
                        .next()
                        .unwrap_or("")
                        .to_string();
                }
            }
        }
    }

    st.connected = st.wpa_state == "COMPLETED" && !st.ip.is_empty();
    st.subnet_conflict = st.ip.starts_with("192.168.0.");
    st
}

pub fn scan_repeater(cfg: &Config) -> Result<Vec<ScannedAp>, String> {
    let was_running = wpa_is_alive();
    if !was_running {
        ensure_vxd_ready()?;
        let conf = format!("ctrl_interface={}\nap_scan=1\n", WPA_CTRL_DIR);
        fs::write(WPA_CONF_PATH, conf).map_err(|e| format!("write temp wpa.conf: {}", e))?;
        let st = Command::new("/bin/wpa_supplicant")
            .args([
                "-i",
                REPEATER_IFACE,
                "-Dnl80211",
                "-c",
                WPA_CONF_PATH,
                "-B",
                "-P",
                WPA_PID_PATH,
            ])
            .status()
            .map_err(|e| format!("start wpa_supplicant: {}", e))?;
        if !st.success() {
            return Err("Failed to start wpa_supplicant for scan".into());
        }
        std::thread::sleep(std::time::Duration::from_millis(800));
    }

    let _ = wpa_cli(&["scan"]);
    std::thread::sleep(std::time::Duration::from_millis(2600));
    let raw = wpa_cli(&["scan_results"])?;

    if !was_running {
        stop_wpa_only();
        let _ = Command::new("ifconfig")
            .args([REPEATER_IFACE, "down"])
            .status();
    }

    // A scan on this radio stops the AP beacons; bring the AP back on the right channel.
    resync_ap_after_sta_event(cfg);

    Ok(parse_scan_results(&raw))
}

pub fn connect_repeater(cfg: &Config, req: &RepeaterConfig) -> Result<RepeaterStatus, String> {
    let ssid = req.ssid.trim();
    if ssid.is_empty() || ssid.len() > 32 {
        return Err("SSID must be 1..32 bytes".into());
    }
    if !req.password.is_empty() && (req.password.len() < 8 || req.password.len() > 63) {
        return Err("WPA/WPA2 password must be 8..63 characters (or empty for Open Wi-Fi)".into());
    }

    let saved = RepeaterConfig {
        enabled: true,
        ssid: ssid.to_string(),
        password: req.password.clone(),
        prefer_wifi: req.prefer_wifi,
    };
    save_repeater_config(cfg, &saved)?;

    // Clean previous STA session
    kill_pid_file(UDHCPC_PID_PATH);
    stop_wpa_only();
    let _ = fs::remove_file(LEASE_JSON_PATH);

    ensure_vxd_ready()?;
    let wpa_conf = format_wpa_conf(ssid, &req.password);
    fs::write(WPA_CONF_PATH, wpa_conf).map_err(|e| format!("write wpa.conf: {}", e))?;

    write_udhcpc_hook(req.prefer_wifi)?;

    let st = Command::new("/bin/wpa_supplicant")
        .args([
            "-i",
            REPEATER_IFACE,
            "-Dnl80211",
            "-c",
            WPA_CONF_PATH,
            "-B",
            "-P",
            WPA_PID_PATH,
        ])
        .status()
        .map_err(|e| format!("spawn wpa_supplicant: {}", e))?;
    if !st.success() {
        return Err("wpa_supplicant exited with error".into());
    }

    // Wait up to ~10 seconds for 802.11 + 4-way handshake completion
    let mut associated = false;
    for _ in 0..20 {
        std::thread::sleep(std::time::Duration::from_millis(500));
        if let Ok(raw) = wpa_cli(&["status"]) {
            if raw.lines().any(|l| l.trim() == "wpa_state=COMPLETED") {
                associated = true;
                break;
            }
        }
    }
    if !associated {
        let cur = get_repeater_status(cfg);
        return Err(format!(
            "Failed to associate with '{}' (state={}). Check password or signal.",
            ssid, cur.wpa_state
        ));
    }

    // Launch udhcpc in background with our BusyBox-safe hook script
    let _ = Command::new("/sbin/udhcpc")
        .args([
            "-i",
            REPEATER_IFACE,
            "-b",
            "-p",
            UDHCPC_PID_PATH,
            "-s",
            UDHCPC_HOOK_PATH,
        ])
        .status();

    // Wait up to 6 seconds for DHCP lease file
    for _ in 0..12 {
        std::thread::sleep(std::time::Duration::from_millis(500));
        if fs::metadata(LEASE_JSON_PATH).is_ok() {
            break;
        }
    }

    // The STA association stops AP beacons and forces the single radio channel;
    // restart hostapd on the same channel so the hotspot is visible again.
    resync_ap_after_sta_event(cfg);
    ensure_ipv6_passthrough(cfg);

    Ok(get_repeater_status(cfg))
}

pub fn disconnect_repeater(cfg: &Config) -> Result<RepeaterStatus, String> {
    let mut rcfg = load_repeater_config(cfg);
    rcfg.enabled = false;
    let _ = save_repeater_config(cfg, &rcfg);

    kill_pid_file(UDHCPC_PID_PATH);
    stop_wpa_only();
    let _ = fs::remove_file(LEASE_JSON_PATH);

    let cleanup = format!(
        "iptables -t nat -D POSTROUTING -o {ifn} -j MASQUERADE 2>/dev/null || true; \
         ip route del default dev {ifn} 2>/dev/null || true; \
         ifconfig {ifn} 0.0.0.0 down 2>/dev/null || true; \
         if ifconfig wan1 2>/dev/null | grep -q 'inet addr:'; then \
           ip route del default dev wan1 2>/dev/null || true; \
           ip route add default dev wan1 2>/dev/null || true; \
         fi",
        ifn = REPEATER_IFACE
    );
    let _ = Command::new("sh").args(["-c", &cleanup]).status();

    resync_ap_after_sta_event(cfg);
    cleanup_ipv6_passthrough();

    Ok(get_repeater_status(cfg))
}

fn render_udhcpc_hook(prefer_wifi: bool, lease_path: &str) -> String {
    let pref = if prefer_wifi { "1" } else { "0" };
    format!(
        "#!/bin/sh\n\
         # simctl Wi-Fi repeater DHCP hook (kept outside /tmp because F32 Pro mounts /tmp noexec)\n\
         case \"$1\" in\n\
           deconfig)\n\
             ifconfig \"$interface\" 0.0.0.0 2>/dev/null\n\
             rm -f {lease}\n\
             ip route del default dev \"$interface\" 2>/dev/null || true\n\
             if ifconfig wan1 2>/dev/null | grep -q 'inet addr:'; then\n\
               ip route del default dev wan1 2>/dev/null || true\n\
               ip route add default dev wan1 2>/dev/null || true\n\
             fi\n\
             ;;\n\
           bound|renew)\n\
             [ -n \"$subnet\" ] && NM=\"netmask $subnet\"\n\
             ifconfig \"$interface\" \"$ip\" $NM up\n\
             echo 1 > /proc/sys/net/ipv4/ip_forward 2>/dev/null || true\n\
             echo 2 > /proc/sys/net/ipv6/conf/\"$interface\"/accept_ra 2>/dev/null || true\n\
             echo 1 > /proc/sys/net/ipv6/conf/all/forwarding 2>/dev/null || true\n\
             iptables -t nat -D POSTROUTING -o \"$interface\" -j MASQUERADE 2>/dev/null || true\n\
             iptables -t nat -A POSTROUTING -o \"$interface\" -j MASQUERADE\n\
             GW=\"\"\n\
             for r in $router; do GW=\"$r\"; break; done\n\
             if [ \"{pref}\" = \"1\" ] && [ -n \"$GW\" ]; then\n\
               ip route del default dev \"$interface\" 2>/dev/null || true\n\
               ip route del default dev wan1 2>/dev/null || true\n\
               ip route add default via \"$GW\" dev \"$interface\" metric 0 2>/dev/null || true\n\
               if ifconfig wan1 2>/dev/null | grep -q 'inet addr:'; then\n\
                 ip route add default dev wan1 metric 20 2>/dev/null || true\n\
               fi\n\
             fi\n\
             DNS_JSON=\"\"\n\
             if [ -n \"$dns\" ]; then\n\
               RESOLV_TMP=/tmp/simctl_resolv.$$\n\
               : > \"$RESOLV_TMP\"\n\
               for d in $dns; do\n\
                 echo \"nameserver $d\" >> \"$RESOLV_TMP\"\n\
               done\n\
               echo \"nameserver 223.5.5.5\" >> \"$RESOLV_TMP\"\n\
               cat \"$RESOLV_TMP\" > /etc_rw/resolv.conf 2>/dev/null || true\n\
               if [ -e /etc_rw/dnsmasq.conf ] || [ -L /etc_rw/dnsmasq.conf ]; then\n\
                 cat \"$RESOLV_TMP\" > /etc_rw/dnsmasq.conf 2>/dev/null || true\n\
               fi\n\
               rm -f \"$RESOLV_TMP\"\n\
               killall -HUP dnsmasq 2>/dev/null || true\n\
             fi\n\
             for d in $dns; do\n\
               if [ -n \"$DNS_JSON\" ]; then DNS_JSON=\"$DNS_JSON,\\\"$d\\\"\"; else DNS_JSON=\"\\\"$d\\\"\"; fi\n\
             done\n\
             printf '{{\"ip\":\"%s\",\"netmask\":\"%s\",\"gateway\":\"%s\",\"dns\":[%s]}}\\n' \"$ip\" \"$subnet\" \"$GW\" \"$DNS_JSON\" > {lease}\n\
             ;;\n\
         esac\n\
         exit 0\n",
        lease = lease_path,
        pref = pref
    )
}

fn write_udhcpc_hook(prefer_wifi: bool) -> Result<(), String> {
    let hook_path = std::path::Path::new(UDHCPC_HOOK_PATH);
    if let Some(parent) = hook_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let script = render_udhcpc_hook(prefer_wifi, LEASE_JSON_PATH);
    fs::write(UDHCPC_HOOK_PATH, script).map_err(|e| format!("write dhcp hook: {}", e))?;
    let _ = Command::new("chmod")
        .args(["+x", UDHCPC_HOOK_PATH])
        .status();
    Ok(())
}

fn format_wpa_conf(ssid: &str, password: &str) -> String {
    // Hex-encoded SSID handles UTF-8 / Chinese / spaces / quotes cleanly without escaping issues
    let mut ssid_hex = String::with_capacity(ssid.len() * 2);
    for b in ssid.as_bytes() {
        ssid_hex.push_str(&format!("{:02x}", b));
    }
    let mut out = format!(
        "ctrl_interface={}\nap_scan=1\npmf=1\nnetwork={{\n    ssid={}\n    scan_ssid=1\n",
        WPA_CTRL_DIR, ssid_hex
    );
    if password.is_empty() {
        out.push_str("    key_mgmt=NONE\n");
    } else {
        let escaped = password.replace('\\', "\\\\").replace('"', "\\\"");
        out.push_str("    key_mgmt=WPA-PSK\n");
        out.push_str(&format!("    psk=\"{}\"\n", escaped));
    }
    out.push_str("}\n");
    out
}

fn parse_scan_results(raw: &str) -> Vec<ScannedAp> {
    let mut by_ssid: HashMap<String, ScannedAp> = HashMap::new();
    for line in raw.lines().skip(1) {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 5 {
            continue;
        }
        let bssid = cols[0].trim().to_string();
        let freq_mhz: u32 = cols[1].trim().parse().unwrap_or(0);
        let rssi_dbm: i32 = cols[2].trim().parse().unwrap_or(-100);
        let flags = cols[3].trim();
        let ssid = unescape_wpa_ssid(cols[4..].join("\t").trim());
        if ssid.is_empty() || ssid.chars().all(|c| c == '\0') {
            continue;
        }
        let security = if flags.contains("SAE") {
            "WPA3".to_string()
        } else if flags.contains("WPA2") && flags.contains("WPA-") {
            "WPA/WPA2".to_string()
        } else if flags.contains("WPA2") {
            "WPA2".to_string()
        } else if flags.contains("WPA") {
            "WPA".to_string()
        } else if flags.contains("WEP") {
            "WEP".to_string()
        } else {
            "OPEN".to_string()
        };
        let signal_pct = ((rssi_dbm + 95).clamp(0, 60) * 100 / 60) as u8;
        let ap = ScannedAp {
            bssid,
            ssid: ssid.clone(),
            freq_mhz,
            channel: freq_to_channel(freq_mhz),
            rssi_dbm,
            signal_pct,
            security,
        };
        match by_ssid.get(&ssid) {
            Some(prev) if prev.rssi_dbm >= ap.rssi_dbm => {}
            _ => {
                by_ssid.insert(ssid, ap);
            }
        }
    }
    let mut list: Vec<ScannedAp> = by_ssid.into_values().collect();
    list.sort_by_key(|a| std::cmp::Reverse(a.rssi_dbm));
    list
}

fn unescape_wpa_ssid(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() && bytes[i + 1] == b'x' {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 2..i + 4]) {
                if let Ok(v) = u8::from_str_radix(hex_str, 16) {
                    out.push(v);
                    i += 4;
                    continue;
                }
            }
        } else if bytes[i] == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'\\' => {
                    out.push(b'\\');
                    i += 2;
                    continue;
                }
                b'"' => {
                    out.push(b'"');
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn freq_to_channel(freq: u32) -> u8 {
    match freq {
        2412..=2472 => ((freq - 2407) / 5) as u8,
        2484 => 14,
        5180..=5825 => ((freq - 5000) / 5) as u8,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeater_scan_and_utf8_ssid_parsing() {
        let sample = "bssid / frequency / signal level / flags / ssid\n\
            aa:bb:cc:dd:ee:01\t2412\t-48\t[WPA2-PSK-CCMP][ESS]\tHomeWiFi\n\
            aa:bb:cc:dd:ee:02\t2437\t-65\t[WPA-PSK-CCMP][WPA2-PSK-CCMP][ESS]\t\\xe5\\xae\\xb6\n\
            aa:bb:cc:dd:ee:03\t2462\t-72\t[ESS]\tCafeFree\n";
        let aps = parse_scan_results(sample);
        assert_eq!(aps.len(), 3);
        assert_eq!(aps[0].ssid, "HomeWiFi");
        assert_eq!(aps[0].channel, 1);
        assert_eq!(aps[0].security, "WPA2");
        assert_eq!(aps[1].ssid, "家");
        assert_eq!(aps[1].security, "WPA/WPA2");
        assert_eq!(aps[2].ssid, "CafeFree");
        assert_eq!(aps[2].security, "OPEN");
    }

    #[test]
    fn repeater_wpa_conf_and_mac() {
        let conf = format_wpa_conf("My WiFi", "pass\"1234");
        assert!(conf.contains("ssid=4d792057694669"));
        assert!(conf.contains("psk=\"pass\\\"1234\""));
        assert_eq!(
            derive_vxd_mac("02:00:00:00:00:10").as_deref(),
            Some("02:00:00:00:00:12")
        );
    }

    #[test]
    fn parses_upstream_ipv6_prefix_and_builds_radvd_config() {
        let sample = "20010db8010000000000000000000001 03 40 00 20 wlan0-vxd\n\
20010db8000100020000000000000001 03 40 00 00 wlan0-vxd\n\
fe8000000000000000000000000000ab 03 40 20 80 wlan0-vxd\n\
fe800000000000005c7daefffe91bfb7 04 40 20 80 br0\n";
        let entries = parse_if_inet6(sample);
        assert_eq!(entries.len(), 4);
        let prefix = upstream_ipv6_prefix(&entries).expect("global prefix");
        assert_eq!(prefix, "2001:db8:1:2::/64");
        let br0_ll = br0_link_local(&entries).expect("br0 link-local");
        assert_eq!(br0_ll, "fe80::5c7d:aeff:fe91:bfb7");
        let dns = br0_dns_address(&prefix, &br0_ll).expect("br0 dns address");
        assert_eq!(dns, "2001:db8:1:2:5c7d:aeff:fe91:bfb7");
        let conf = radvd_config(&prefix, Some(&dns));
        assert!(conf.contains("prefix 2001:db8:1:2::/64"));
        assert!(conf.contains("AdvAutonomous on"));
        assert!(conf.contains("AdvOtherConfigFlag on"));
        assert!(conf.contains("AdvManagedFlag off"));
        assert!(conf.contains("RDNSS 2001:db8:1:2:5c7d:aeff:fe91:bfb7"));
        assert!(conf.contains("interface br0"));
        let d6 = dhcp6s_config(&dns);
        assert!(d6.contains("interface br0"));
        assert!(d6.contains("option dns_servers 2001:db8:1:2:5c7d:aeff:fe91:bfb7;"));
        assert!(d6.find("option dns_servers").unwrap() < d6.find("interface br0").unwrap());
        assert!(upstream_ipv6_prefix(&entries[2..]).is_none());
    }

    #[test]
    fn dhcp_hook_lives_on_exec_path_and_enables_forwarding_and_dns() {
        assert!(!UDHCPC_HOOK_PATH.starts_with("/tmp/"));
        let hook = render_udhcpc_hook(true, "/tmp/simctl_vxd_lease.json");
        assert!(hook.starts_with("#!/bin/sh\n"));
        assert!(hook.contains("echo 1 > /proc/sys/net/ipv4/ip_forward"));
        assert!(hook.contains("accept_ra"));
        assert!(hook.contains("/proc/sys/net/ipv6/conf/all/forwarding"));
        assert!(hook.contains("> /etc_rw/resolv.conf"));
        assert!(hook.contains("> /etc_rw/dnsmasq.conf"));
        assert!(hook.contains("nameserver 223.5.5.5"));
        assert!(!hook.contains("nameserver 1.1.1.1"));
        assert!(hook.contains("iptables -t nat -A POSTROUTING -o \"$interface\" -j MASQUERADE"));
        assert!(hook.contains("\"ip\":\"%s\""));
        // ACS must stay within the channels every client scans.
        let conf = "interface=wlan0\nssid=Old\nchannel=0\nchanlist=6-13\nwpa=2\nwpa_passphrase=password123\n";
        let req = WifiConfig {
            enabled: true,
            ssid: "ZTE_TEST".into(),
            password: "password123".into(),
            auth_mode: "WPA2PSK".into(),
            channel: 0,
            hide_ssid: false,
            max_clients: 16,
            wifi6_enabled: true,
        };
        let patched = patch_hostapd_conf(conf, &req, false);
        assert!(patched.contains("chanlist=1-11"));
        assert!(!patched.contains("chanlist=6-13"));
        assert!(patched.contains("ssid=ZTE_TEST"));
    }
}
