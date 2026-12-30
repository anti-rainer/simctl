//! ZTE U10S hardware telemetry, operator scan/switch, APN, DNS, band lock, and live traffic stats.

use std::fs;
use std::process::Command;
use std::sync::Mutex;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::at::AtClient;
use crate::wifi::nv_get;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatteryInfo {
    pub capacity_pct: i32,
    pub voltage_mv: i32,
    pub charging: bool,
    pub status: String,
    pub temp_c: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryInfo {
    pub total_kb: u64,
    pub free_kb: u64,
    pub cached_kb: u64,
    pub swap_total_kb: u64,
    pub swap_free_kb: u64,
    pub self_rss_kb: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficInfo {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub wan_ipv4: String,
    pub wan_ipv6: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CellularInfo {
    pub imsi: String,
    pub iccid: String,
    pub imei: String,
    pub plmn: String,
    pub operator_name: String,
    pub cops_mode: u8, // 0=auto, 1=manual
    pub tac: String,
    pub cell_id: String,
    pub rsrp_dbm: i32,
    pub rsrq_db: i32,
    pub sinr_db: i32,
    pub signal_pct: u8,
    pub band_mask: String,
    pub active_bands: Vec<u8>,
    pub net_type: String,
    pub roaming: bool,
    pub data_enabled: bool,
    pub flight_mode: bool,
    pub apn: String,
    pub dns_servers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OperatorEntry {
    pub status: String, // "current" | "available" | "forbidden" | "unknown"
    pub long_name: String,
    pub short_name: String,
    pub display_name: String,
    pub plmn: String,
    pub act: u8,
    pub act_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemInfo {
    pub model: String,
    pub uptime_sec: u64,
    pub battery: BatteryInfo,
    pub memory: MemoryInfo,
    pub traffic: TrafficInfo,
    pub cellular: CellularInfo,
}

static LAST_NET: Mutex<Option<(Instant, u64, u64)>> = Mutex::new(None);

pub fn plmn_display_name(plmn: &str, fallback: &str) -> String {
    let mapped = match plmn.trim() {
        "46000" | "46002" | "46004" | "46007" | "46008" => "中国移动 (CMCC)",
        "46001" | "46006" | "46009" => "中国联通 (CUCC)",
        "46003" | "46005" | "46011" => "中国电信 (CTCC)",
        "46015" => "中国广电 (CBN)",
        "45400" | "45402" | "45410" | "45418" => "CSL HK",
        "45403" | "45404" => "3 HK",
        "45406" => "SmarTone HK",
        "45412" | "45413" => "CMHK",
        "45500" | "45507" => "CTM Macau",
        "46692" => "中华电信 (CHT)",
        "46697" => "台湾大哥大",
        "46601" => "远传电信",
        "52501" | "52502" => "Singtel SG",
        "52503" => "M1 SG",
        "52505" => "StarHub SG",
        "23430" | "23433" | "23434" => "EE UK",
        "23415" => "Vodafone UK",
        "23410" => "O2 UK",
        "23420" => "Three UK",
        "23201" => "A1 Austria",
        "44010" => "NTT Docomo",
        "44020" => "SoftBank JP",
        "44050" | "44051" => "au KDDI",
        "310260" => "T-Mobile US",
        "310410" => "AT&T US",
        "311480" => "Verizon US",
        _ => "",
    };
    if !mapped.is_empty() {
        mapped.to_string()
    } else if !fallback.trim().is_empty() {
        fallback.trim().to_string()
    } else if !plmn.is_empty() {
        format!("PLMN {}", plmn)
    } else {
        "未驻网".to_string()
    }
}

pub fn read_system(at: &AtClient) -> SystemInfo {
    let battery = read_battery();
    let model = if battery.status.eq_ignore_ascii_case("no battery") {
        "ZTE F32 Pro (ZX297520V3)".to_string()
    } else {
        "ZTE U10S (ZX297520V3)".to_string()
    };
    SystemInfo {
        model,
        uptime_sec: read_uptime(),
        battery,
        memory: read_memory(),
        traffic: read_traffic("wan1"),
        cellular: read_cellular(at),
    }
}

fn read_uptime() -> u64 {
    fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.split('.').next()?.parse().ok())
        .unwrap_or(0)
}

fn read_sys_str(path: &str) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

fn read_battery() -> BatteryInfo {
    let base = "/sys/class/power/zte_power";
    let cap = read_sys_str(&format!("{}/capacity", base))
        .and_then(|s| s.parse::<i32>().ok())
        .unwrap_or(-1);
    let volt = read_sys_str(&format!("{}/adc1", base))
        .or_else(|| read_sys_str(&format!("{}/voltage_now", base)))
        .and_then(|s| s.parse::<i32>().ok())
        .map(|v| if v > 10000 { v / 1000 } else { v })
        .unwrap_or(0);
    let status = read_sys_str(&format!("{}/status", base)).unwrap_or_else(|| "Unknown".into());
    let temp = read_sys_str(&format!("{}/temp", base))
        .and_then(|s| s.parse::<f32>().ok())
        .map(|t| if t > 100.0 { t / 10.0 } else { t })
        .unwrap_or(0.0);
    let charging = status.eq_ignore_ascii_case("charging") || status.eq_ignore_ascii_case("full");
    BatteryInfo {
        capacity_pct: cap,
        voltage_mv: volt,
        charging,
        status,
        temp_c: temp,
    }
}

fn read_memory() -> MemoryInfo {
    let mut mem = MemoryInfo {
        total_kb: 0,
        free_kb: 0,
        cached_kb: 0,
        swap_total_kb: 0,
        swap_free_kb: 0,
        self_rss_kb: crate::ims::read_vm_rss_kb(std::process::id()),
    };
    if let Ok(s) = fs::read_to_string("/proc/meminfo") {
        for line in s.lines() {
            let mut parts = line.split_whitespace();
            let k = parts.next().unwrap_or("");
            let v: u64 = parts.next().and_then(|n| n.parse().ok()).unwrap_or(0);
            match k {
                "MemTotal:" => mem.total_kb = v,
                "MemFree:" => mem.free_kb = v,
                "Cached:" => mem.cached_kb = v,
                "SwapTotal:" => mem.swap_total_kb = v,
                "SwapFree:" => mem.swap_free_kb = v,
                _ => {}
            }
        }
    }
    mem
}

fn read_traffic(iface: &str) -> TrafficInfo {
    let mut rx_bytes = 0u64;
    let mut tx_bytes = 0u64;
    if let Ok(dev) = fs::read_to_string("/proc/net/dev") {
        for line in dev.lines() {
            if let Some((name, rest)) = line.split_once(':') {
                if name.trim() == iface {
                    let cols: Vec<u64> = rest
                        .split_whitespace()
                        .filter_map(|s| s.parse::<u64>().ok())
                        .collect();
                    if cols.len() >= 9 {
                        rx_bytes = cols[0];
                        tx_bytes = cols[8];
                    }
                    break;
                }
            }
        }
    }

    let (mut rx_bps, mut tx_bps) = (0u64, 0u64);
    let now = Instant::now();
    if let Ok(mut guard) = LAST_NET.lock() {
        if let Some((prev_t, prev_rx, prev_tx)) = *guard {
            let dt = now.duration_since(prev_t).as_secs_f64();
            if dt >= 0.4 {
                rx_bps = ((rx_bytes.saturating_sub(prev_rx)) as f64 / dt) as u64;
                tx_bps = ((tx_bytes.saturating_sub(prev_tx)) as f64 / dt) as u64;
                *guard = Some((now, rx_bytes, tx_bytes));
            }
        } else {
            *guard = Some((now, rx_bytes, tx_bytes));
        }
    }

    let (wan_ipv4, wan_ipv6) = read_iface_ips(iface);
    TrafficInfo {
        rx_bytes,
        tx_bytes,
        rx_bps,
        tx_bps,
        wan_ipv4,
        wan_ipv6,
    }
}

fn read_iface_ips(iface: &str) -> (String, String) {
    let mut ipv4 = String::new();
    let mut ipv6 = String::new();
    if let Ok(out) = Command::new("ifconfig").arg(iface).output() {
        let s = String::from_utf8_lossy(&out.stdout);
        for line in s.lines() {
            let t = line.trim();
            if let Some(p) = t.find("inet addr:") {
                ipv4 = t[p + 10..]
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_string();
            }
            if t.contains("inet6 addr:") && t.contains("Scope:Global") {
                if let Some(p) = t.find("inet6 addr:") {
                    let raw = t[p + 11..].split_whitespace().next().unwrap_or("");
                    ipv6 = raw.split('/').next().unwrap_or("").to_string();
                }
            }
        }
    }
    (ipv4, ipv6)
}

pub fn read_dns_servers() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(s) = fs::read_to_string("/etc_rw/dnsmasq.conf") {
        for line in s.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("nameserver") {
                let ip = rest.trim();
                if !ip.is_empty() {
                    out.push(ip.to_string());
                }
            }
        }
    }
    out
}

pub fn set_dns_servers(servers: &[String]) -> Result<Vec<String>, String> {
    let valid: Vec<String> = servers
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s.len() <= 64 && !s.contains('\n'))
        .collect();
    if valid.is_empty() {
        return Err("At least one DNS server IP is required".into());
    }
    let mut body = String::new();
    for ip in &valid {
        body.push_str(&format!("nameserver {}\n", ip));
    }
    fs::write("/etc_rw/dnsmasq.conf", body)
        .map_err(|e| format!("Failed to write /etc_rw/dnsmasq.conf: {}", e))?;
    let _ = Command::new("sh")
        .arg("-c")
        .arg("killall -HUP dnsmasq 2>/dev/null || kill -HUP $(ps | awk '/dnsmasq/{print $1; exit}') 2>/dev/null")
        .status();
    Ok(valid)
}

pub fn decode_band_mask(mask: &str) -> Vec<u8> {
    let nums: Vec<u8> = mask
        .split(',')
        .filter_map(|s| s.trim().parse::<u8>().ok())
        .collect();
    let mut bands = Vec::new();
    if let Some(&b0) = nums.first() {
        for bit in 0..8u8 {
            if (b0 & (1 << bit)) != 0 {
                bands.push(bit + 1);
            }
        }
    }
    if let Some(&b4) = nums.get(4) {
        for bit in 0..8u8 {
            if (b4 & (1 << bit)) != 0 {
                bands.push(33 + bit);
            }
        }
    }
    if let Some(&b5) = nums.get(5) {
        if (b5 & 1) != 0 {
            bands.push(41);
        }
    }
    bands
}

fn read_cellular(at: &AtClient) -> CellularInfo {
    let imsi = nv_get("sim_imsi").unwrap_or_default();
    let nv_rsrp = nv_get("lte_rsrp").and_then(|s| s.parse::<i32>().ok());
    let mut cell = CellularInfo {
        imsi: imsi.clone(),
        iccid: nv_get("sim_iccid").unwrap_or_default(),
        imei: nv_get("imei").unwrap_or_default(),
        plmn: String::new(),
        operator_name: nv_get("network_provider").unwrap_or_default(),
        cops_mode: 0,
        tac: String::new(),
        cell_id: String::new(),
        rsrp_dbm: nv_rsrp.unwrap_or(-120),
        rsrq_db: -15,
        sinr_db: 0,
        signal_pct: 0,
        band_mask: String::new(),
        active_bands: Vec::new(),
        net_type: nv_get("network_type").unwrap_or_else(|| "LTE".into()),
        roaming: false,
        data_enabled: nv_get("ppp_status")
            .map(|s| s == "ppp_connected")
            .unwrap_or(false),
        flight_mode: false,
        apn: String::new(),
        dns_servers: read_dns_servers(),
    };

    if let Ok(sess) = at.session() {
        if let Ok(r) = sess.exec("AT+COPS?", 1500) {
            if let Some(p) = r.find("+COPS:") {
                let line = r[p + 6..].lines().next().unwrap_or("").trim();
                let parts: Vec<&str> = line.split(',').collect();
                if let Some(m) = parts.first().and_then(|s| s.trim().parse::<u8>().ok()) {
                    cell.cops_mode = m;
                }
                if let Some(q1) = line.find('"') {
                    if let Some(q2) = line[q1 + 1..].find('"') {
                        cell.plmn = line[q1 + 1..q1 + 1 + q2].to_string();
                    }
                }
            }
        }
        if let Ok(r) = sess.exec("AT+CEREG?", 1500) {
            if let Some(p) = r.find("+CEREG:") {
                let line = r[p + 7..].lines().next().unwrap_or("");
                let parts: Vec<&str> = line.split(',').collect();
                if parts.get(1).map(|s| s.trim()) == Some("5") {
                    cell.roaming = true;
                }
                let quoted: Vec<&str> = line.split('"').collect();
                if quoted.len() >= 4 {
                    cell.tac = quoted[1].to_string();
                    cell.cell_id = quoted[3].to_string();
                }
            }
        }
        if let Ok(r) = sess.exec("AT+CESQ", 1500) {
            if let Some(p) = r.find("+CESQ:") {
                let nums: Vec<i32> = r[p + 6..]
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split(',')
                    .filter_map(|t| t.trim().parse::<i32>().ok())
                    .collect();
                if nums.len() >= 6 {
                    // 3GPP TS 27.007: rsrq = -19.5 + 0.5*n, rsrp = -140 + n
                    if (0..=34).contains(&nums[4]) {
                        cell.rsrq_db = -20 + (nums[4] / 2);
                    }
                    if (0..=97).contains(&nums[5]) {
                        cell.rsrp_dbm = -140 + nums[5];
                    }
                }
            }
        }
        if let Ok(r) = sess.exec("AT+ZLTEBAND?", 1500) {
            if let Some(p) = r.find("+ZLTEBAND:") {
                let mask = r[p + 10..].lines().next().unwrap_or("").trim().to_string();
                cell.active_bands = decode_band_mask(&mask);
                cell.band_mask = mask;
            }
        }
        if let Ok(r) = sess.exec("AT+CGDCONT?", 1500) {
            for line in r.lines() {
                if let Some(p) = line.find("+CGDCONT: 1,") {
                    let quoted: Vec<&str> = line[p..].split('"').collect();
                    if quoted.len() >= 4 {
                        cell.apn = quoted[3].to_string();
                    }
                }
            }
        }
        if let Ok(r) = sess.exec("AT+CGACT?", 1500) {
            for line in r.lines() {
                if let Some(p) = line.find("+CGACT:") {
                    let rest = line[p + 7..].trim();
                    if rest.starts_with("1,") {
                        cell.data_enabled = rest.ends_with(",1");
                    }
                }
            }
        }
        if let Ok(r) = sess.exec("AT+CFUN?", 1200) {
            if let Some(p) = r.find("+CFUN:") {
                let v = r[p + 6..].trim().chars().next().unwrap_or('1');
                cell.flight_mode = v == '0' || v == '4';
            }
        }
    }

    if !cell.plmn.is_empty()
        && imsi.len() >= 5
        && !imsi.starts_with(&cell.plmn[..5.min(cell.plmn.len())])
    {
        cell.roaming = true;
    }
    cell.operator_name = plmn_display_name(&cell.plmn, &cell.operator_name);
    // Map RSRP (-120..-70 dBm) -> 0..100%
    let pct = ((cell.rsrp_dbm + 120) * 2).clamp(0, 100) as u8;
    cell.signal_pct = pct;
    cell
}

/// Scan nearby PLMNs via `AT+COPS=?` (can take 15-40 seconds on 4G modems).
pub fn scan_operators(at: &AtClient) -> Result<Vec<OperatorEntry>, String> {
    let resp = at.exec("AT+COPS=?", 45000)?;
    if resp.contains("ERROR") {
        return Err(format!("AT+COPS=? failed: {}", resp.trim()));
    }
    let start = resp
        .find("+COPS:")
        .ok_or_else(|| format!("Unexpected AT+COPS=? output: {}", resp.trim()))?;
    let body = &resp[start + 6..];
    Ok(parse_cops_list(body))
}

pub fn parse_cops_list(body: &str) -> Vec<OperatorEntry> {
    let mut out = Vec::new();
    let mut rest = body;
    while let Some(open) = rest.find('(') {
        rest = &rest[open + 1..];
        let close = match rest.find(')') {
            Some(c) => c,
            None => break,
        };
        let chunk = &rest[..close];
        rest = &rest[close + 1..];

        // Format: stat,"long","short","plmn",act
        let parts: Vec<&str> = chunk.split(',').collect();
        if parts.len() < 4 {
            continue;
        }
        let stat_num: u8 = match parts[0].trim().parse() {
            Ok(v) if v <= 3 => v,
            _ => continue,
        };
        let long_name = parts[1].trim().trim_matches('"').to_string();
        let short_name = parts[2].trim().trim_matches('"').to_string();
        let plmn = parts[3].trim().trim_matches('"').to_string();
        if plmn.len() < 5 || !plmn.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let act: u8 = parts
            .get(4)
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(7);
        let status = match stat_num {
            1 => "available",
            2 => "current",
            3 => "forbidden",
            _ => "unknown",
        }
        .to_string();
        let act_name = match act {
            7 => "4G LTE",
            11..=13 => "5G NR",
            2 | 4 | 5 | 6 => "3G",
            _ => "2G",
        }
        .to_string();
        let display_name = plmn_display_name(&plmn, &long_name);
        out.push(OperatorEntry {
            status,
            long_name,
            short_name,
            display_name,
            plmn,
            act,
            act_name,
        });
    }
    out
}

pub fn select_operator(
    at: &AtClient,
    mode: &str,
    plmn: Option<&str>,
    act: u8,
) -> Result<String, String> {
    let sess = at.session()?;
    let cmd = if mode.eq_ignore_ascii_case("auto") {
        "AT+COPS=0".to_string()
    } else {
        let p = plmn
            .map(|s| s.trim())
            .filter(|s| s.len() >= 5 && s.chars().all(|c| c.is_ascii_digit()))
            .ok_or_else(|| "Valid 5-6 digit PLMN required for manual selection".to_string())?;
        format!("AT+COPS=1,2,\"{}\",{}", p, act)
    };
    let resp = sess.exec(&cmd, 25000)?;
    if resp.contains("ERROR") {
        return Err(format!("Operator selection rejected: {}", resp.trim()));
    }
    Ok(resp.trim().to_string())
}

pub fn set_lte_bands(at: &AtClient, bands: &[u8], apply_now: bool) -> Result<String, String> {
    let mut b0 = 0u8;
    let mut b4 = 0u8;
    let mut b5 = 0u8;
    for &b in bands {
        match b {
            1..=8 => b0 |= 1u8 << (b - 1),
            33..=40 => b4 |= 1u8 << (b - 33),
            41 => b5 |= 1,
            _ => {}
        }
    }
    let cmd = if bands.is_empty() {
        "AT+ZLTEBAND=149,0,0,0,224,1,0,0,0".to_string()
    } else {
        format!("AT+ZLTEBAND={},0,0,0,{},{},0,0,0", b0, b4, b5)
    };
    let sess = at.session()?;
    let resp = sess.exec(&cmd, 3000)?;
    if resp.contains("ERROR") {
        return Err(format!("AT+ZLTEBAND failed: {}", resp.trim()));
    }
    if apply_now {
        let _ = sess.exec("AT+CFUN=0", 5000);
        std::thread::sleep(std::time::Duration::from_millis(1200));
        let _ = sess.exec("AT+CFUN=1", 6000);
    }
    Ok(resp.trim().to_string())
}

pub fn set_data_enabled(at: &AtClient, enabled: bool) -> Result<String, String> {
    let cmd = if enabled {
        "AT+CGACT=1,1"
    } else {
        "AT+CGACT=0,1"
    };
    at.exec(cmd, 8000)
}

pub fn set_flight_mode(at: &AtClient, flight: bool) -> Result<String, String> {
    let cmd = if flight { "AT+CFUN=4" } else { "AT+CFUN=1" };
    at.exec(cmd, 8000)
}

pub fn reboot_modem(at: &AtClient) -> Result<String, String> {
    let sess = at.session()?;
    let _ = sess.exec("AT+CFUN=0", 5000);
    std::thread::sleep(std::time::Duration::from_millis(1500));
    sess.exec("AT+CFUN=1", 8000)
}

pub fn set_apn(at: &AtClient, apn: &str, pdp_type: &str) -> Result<String, String> {
    let clean = apn.trim();
    let pdp = match pdp_type.to_ascii_uppercase().as_str() {
        "IP" => "IP",
        "IPV6" => "IPV6",
        _ => "IPV4V6",
    };
    let sess = at.session()?;
    let cmd = format!("AT+CGDCONT=1,\"{}\",\"{}\"", pdp, clean);
    let resp = sess.exec(&cmd, 4000)?;
    if resp.contains("ERROR") {
        return Err(format!("Set APN failed: {}", resp.trim()));
    }
    let _ = sess.exec("AT+CGACT=0,1", 5000);
    std::thread::sleep(std::time::Duration::from_millis(800));
    let _ = sess.exec("AT+CGACT=1,1", 8000);
    Ok(resp.trim().to_string())
}

pub fn tune_tcp_buffers() -> Result<(), String> {
    let _ = fs::write("/proc/sys/net/core/rmem_max", "524288\n");
    let _ = fs::write("/proc/sys/net/core/wmem_max", "524288\n");
    let _ = fs::write("/proc/sys/net/ipv4/tcp_rmem", "4096 131072 524288\n");
    let _ = fs::write("/proc/sys/net/ipv4/tcp_wmem", "4096 65536 524288\n");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cops_scan_output() {
        let raw = r#" (2,"CHN-CT","CT","46011",7),(1,"CHN-UNICOM","UNICOM","46001",7),(3,"CHINA MOBILE","CMCC","46000",7),,(0,1,2,3,4),(0,1,2)"#;
        let ops = parse_cops_list(raw);
        assert_eq!(ops.len(), 3);
        assert_eq!(ops[0].plmn, "46011");
        assert_eq!(ops[0].status, "current");
        assert_eq!(ops[1].plmn, "46001");
        assert_eq!(ops[2].status, "forbidden");
    }

    #[test]
    fn decode_band_mask_bits() {
        assert_eq!(decode_band_mask("5,0,0,0,0,0,0,0,0"), vec![1, 3]);
        assert_eq!(
            decode_band_mask("149,0,0,0,224,1,0,0,0"),
            vec![1, 3, 5, 8, 38, 39, 40, 41]
        );
    }
}
