//! Controller for the pure-C VoLTE / VoWiFi IMS daemon (`u10s-ims`).

use std::fs;
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::config::Config;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImsConfig {
    pub mode: String, // "auto" | "volte" | "vowifi" | "off"
    pub apn: String,
    pub cid: u8,
    pub iface: String,
    pub epdg: String,
    pub webhook: String,
}

impl Default for ImsConfig {
    fn default() -> Self {
        Self {
            mode: "auto".into(),
            apn: "ims".into(),
            cid: 2,
            iface: "wan2".into(),
            epdg: String::new(),
            webhook: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImsStatus {
    pub running: bool,
    pub pid: Option<u32>,
    pub rss_kb: u64,
    pub mode: String,
    pub state: String,
    pub msisdn: String,
    pub ipv6: String,
    pub pcscf: String,
    pub sms_count: u64,
    pub updated_ts: u64,
    pub config: ImsConfig,
    pub log_tail: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct RawImsStatus {
    #[serde(default)]
    mode: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    msisdn: String,
    #[serde(default)]
    ipv6: String,
    #[serde(default)]
    pcscf: String,
    #[serde(default)]
    sms_count: u64,
    #[serde(default)]
    ts: u64,
}

pub fn load_config(cfg: &Config) -> ImsConfig {
    fs::read_to_string(&cfg.ims_config_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_config(cfg: &Config, ims_cfg: &ImsConfig) -> Result<(), String> {
    let data = serde_json::to_string_pretty(ims_cfg).map_err(|e| e.to_string())?;
    fs::write(&cfg.ims_config_path, data).map_err(|e| format!("save ims config: {}", e))
}

pub fn read_status(cfg: &Config) -> ImsStatus {
    let ims_cfg = load_config(cfg);
    let (pid, rss_kb) = find_ims_process();
    let running = pid.is_some();

    let raw = fs::read_to_string(&cfg.ims_status_path)
        .ok()
        .and_then(|s| serde_json::from_str::<RawImsStatus>(&s).ok());

    let log_tail = fs::read_to_string(&cfg.ims_log_path)
        .map(|s| {
            let lines: Vec<String> = s.lines().map(|l| l.to_string()).collect();
            let start = lines.len().saturating_sub(30);
            lines[start..].to_vec()
        })
        .unwrap_or_default();

    match raw {
        Some(r) => ImsStatus {
            running,
            pid,
            rss_kb,
            mode: if r.mode.is_empty() { ims_cfg.mode.clone() } else { r.mode },
            state: if running { r.state } else { "stopped".into() },
            msisdn: r.msisdn,
            ipv6: r.ipv6,
            pcscf: r.pcscf,
            sms_count: r.sms_count,
            updated_ts: r.ts,
            config: ims_cfg,
            log_tail,
        },
        None => ImsStatus {
            running,
            pid,
            rss_kb,
            mode: ims_cfg.mode.clone(),
            state: if running { "starting".into() } else { "stopped".into() },
            msisdn: String::new(),
            ipv6: String::new(),
            pcscf: String::new(),
            sms_count: 0,
            updated_ts: 0,
            config: ims_cfg,
            log_tail,
        },
    }
}

pub fn stop_daemon(cfg: &Config) {
    if let (Some(pid), _) = find_ims_process() {
        let _ = Command::new("kill").arg(pid.to_string()).status();
        std::thread::sleep(std::time::Duration::from_millis(400));
        if find_ims_process().0.is_some() {
            let _ = Command::new("kill").args(["-9", &pid.to_string()]).status();
        }
    }
    let _ = fs::remove_file(&cfg.ims_status_path);
}

pub fn apply_and_restart(cfg: &Config, ims_cfg: &ImsConfig) -> Result<ImsStatus, String> {
    let mode = ims_cfg.mode.as_str();
    if !matches!(mode, "auto" | "volte" | "vowifi" | "off") {
        return Err("Invalid IMS mode (expected auto|volte|vowifi|off)".into());
    }
    save_config(cfg, ims_cfg)?;
    stop_daemon(cfg);

    if mode == "off" {
        return Ok(read_status(cfg));
    }

    let bin = if fs::metadata(&cfg.ims_bin).is_ok() {
        cfg.ims_bin.clone()
    } else if fs::metadata("/zfota/u10s-vowifi").is_ok() {
        "/zfota/u10s-vowifi".into()
    } else {
        return Err(format!("IMS engine binary not found at {}", cfg.ims_bin));
    };

    let mut args = vec![
        "--mode".to_string(),
        ims_cfg.mode.clone(),
        "--at".to_string(),
        cfg.ims_at_dev.clone(),
        "--apn".to_string(),
        if ims_cfg.apn.is_empty() { "ims".into() } else { ims_cfg.apn.clone() },
        "--cid".to_string(),
        ims_cfg.cid.to_string(),
        "--iface".to_string(),
        if ims_cfg.iface.is_empty() { "wan2".into() } else { ims_cfg.iface.clone() },
        "--log".to_string(),
        cfg.ims_sms_log_path.clone(),
        "--status".to_string(),
        cfg.ims_status_path.clone(),
        "--outbox".to_string(),
        cfg.ims_outbox_path.clone(),
        "--daemon".to_string(),
    ];
    if !ims_cfg.epdg.trim().is_empty() {
        args.push("--epdg".into());
        args.push(ims_cfg.epdg.trim().into());
    }
    if !ims_cfg.webhook.trim().is_empty() {
        args.push("--webhook".into());
        args.push(ims_cfg.webhook.trim().into());
    }

    let log_file = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&cfg.ims_log_path)
        .map_err(|e| format!("open ims log: {}", e))?;
    let log_err = log_file.try_clone().map_err(|e| e.to_string())?;

    Command::new(&bin)
        .args(&args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(log_file))
        .stderr(std::process::Stdio::from(log_err))
        .status()
        .map_err(|e| format!("spawn {} failed: {}", bin, e))?;

    std::thread::sleep(std::time::Duration::from_millis(600));
    Ok(read_status(cfg))
}

fn find_ims_process() -> (Option<u32>, u64) {
    let entries = match fs::read_dir("/proc") {
        Ok(e) => e,
        Err(_) => return (None, 0),
    };
    for ent in entries.flatten() {
        let name = ent.file_name();
        let s = name.to_string_lossy();
        let pid: u32 = match s.parse() {
            Ok(p) => p,
            Err(_) => continue,
        };
        let cmdline = match fs::read_to_string(format!("/proc/{}/cmdline", pid)) {
            Ok(c) => c,
            Err(_) => continue,
        };
        if cmdline.contains("u10s-ims") || cmdline.contains("u10s-vowifi") {
            let rss = read_vm_rss_kb(pid);
            return (Some(pid), rss);
        }
    }
    (None, 0)
}

pub fn read_vm_rss_kb(pid: u32) -> u64 {
    let status = match fs::read_to_string(format!("/proc/{}/status", pid)) {
        Ok(s) => s,
        Err(_) => return 0,
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            if let Some(tok) = rest.split_whitespace().next() {
                return tok.parse().unwrap_or(0);
            }
        }
    }
    0
}
