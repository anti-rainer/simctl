//! ZTE U10S hardware telemetry: battery (UPM6910), RAM/zram, LTE RF, band lock.

use std::fs;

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
pub struct CellularInfo {
    pub imsi: String,
    pub iccid: String,
    pub plmn: String,
    pub tac: String,
    pub cell_id: String,
    pub rsrp_dbm: i32,
    pub rsrq_db: i32,
    pub sinr_db: i32,
    pub band_mask: String,
    pub net_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemInfo {
    pub model: String,
    pub uptime_sec: u64,
    pub battery: BatteryInfo,
    pub memory: MemoryInfo,
    pub cellular: CellularInfo,
}

pub fn read_system(at: &AtClient) -> SystemInfo {
    SystemInfo {
        model: "ZTE U10S (ZX297520V3)".into(),
        uptime_sec: read_uptime(),
        battery: read_battery(),
        memory: read_memory(),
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

fn read_cellular(at: &AtClient) -> CellularInfo {
    let mut cell = CellularInfo {
        imsi: nv_get("sim_imsi").unwrap_or_default(),
        iccid: nv_get("sim_iccid").unwrap_or_default(),
        plmn: String::new(),
        tac: String::new(),
        cell_id: String::new(),
        rsrp_dbm: -120,
        rsrq_db: -20,
        sinr_db: 0,
        band_mask: String::new(),
        net_type: "LTE".into(),
    };

    if let Ok(r) = at.exec("AT+COPS?", 1500) {
        if let Some(p) = r.find("+COPS:") {
            let rest = &r[p..];
            if let Some(q1) = rest.find('"') {
                if let Some(q2) = rest[q1 + 1..].find('"') {
                    cell.plmn = rest[q1 + 1..q1 + 1 + q2].to_string();
                }
            }
        }
    }
    if let Ok(r) = at.exec("AT+CEREG?", 1500) {
        if let Some(p) = r.find("+CEREG:") {
            let quoted: Vec<&str> = r[p..].split('"').collect();
            if quoted.len() >= 4 {
                cell.tac = quoted[1].to_string();
                cell.cell_id = quoted[3].to_string();
            }
        }
    }
    if let Ok(r) = at.exec("AT+ZRSSI", 1500) {
        if let Some(p) = r.find("+ZRSSI:") {
            let line = r[p + 7..].lines().next().unwrap_or("").trim();
            let nums: Vec<i32> = line
                .split(',')
                .filter_map(|t| t.trim().parse::<i32>().ok())
                .collect();
            if !nums.is_empty() {
                cell.rsrp_dbm = nums[0];
            }
            if nums.len() >= 2 {
                cell.rsrq_db = nums[1];
            }
            if nums.len() >= 3 {
                cell.sinr_db = nums[2];
            }
        }
    }
    if let Ok(r) = at.exec("AT+ZLTEBAND?", 1500) {
        if let Some(p) = r.find("+ZLTEBAND:") {
            cell.band_mask = r[p + 10..].lines().next().unwrap_or("").trim().to_string();
        }
    }
    cell
}

pub fn set_lte_bands(at: &AtClient, bands: &[u8]) -> Result<String, String> {
    let mut b0 = 0u8;
    let mut b4 = 0u8;
    for &b in bands {
        match b {
            1..=8 => b0 |= 1u8 << (b - 1),
            33..=40 => b4 |= 1u8 << (b - 33),
            41 => b4 |= 0x80,
            _ => {}
        }
    }
    let cmd = if bands.is_empty() {
        // Restore default full FDD+TDD band mask
        "AT+ZLTEBAND=149,0,0,0,224,1,0,0,0".to_string()
    } else {
        format!("AT+ZLTEBAND={},0,0,0,{},0,0,0,0", b0, b4)
    };
    at.exec(&cmd, 3000)
}
