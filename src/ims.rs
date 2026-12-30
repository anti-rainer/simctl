//! Controller for the pure-C VoLTE / VoWiFi IMS daemon (`u10s-ims`).

use std::fs;
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::config::Config;

static IMS_OP_LOCK: Mutex<()> = Mutex::new(());
static LAST_RESTART_ATTEMPT: Mutex<Option<Instant>> = Mutex::new(None);
static UDP_RELAY: Mutex<Option<crate::egress::UdpRelay>> = Mutex::new(None);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ImsConfig {
    pub mode: String, // "auto" | "volte" | "vowifi" | "off"
    /// Internal defaults; the panel no longer exposes APN, ePDG or PDN fields.
    pub cid: u8,
    pub iface: String,
}

impl Default for ImsConfig {
    fn default() -> Self {
        Self {
            mode: "auto".into(),
            cid: 2,
            iface: "wan2".into(),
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
    pub stage: String,
    pub error: String,
    pub retry: u64,
    pub msisdn: String,
    pub ipv6: String,
    pub pcscf: String,
    pub sms_count: u64,
    pub updated_ts: u64,
    pub config: ImsConfig,
    pub log_tail: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
struct RawImsStatus {
    #[serde(default)]
    mode: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    stage: String,
    #[serde(default)]
    error: String,
    #[serde(default)]
    retry: u64,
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

pub fn validate_config(ic: &ImsConfig) -> Result<(), String> {
    if !matches!(ic.mode.as_str(), "auto" | "volte" | "vowifi" | "off") {
        return Err("Invalid IMS mode (expected auto|volte|vowifi|off)".into());
    }
    if ic.cid == 0 || ic.cid > 8 {
        return Err("IMS PDN CID 必须在 1..8".into());
    }
    let iface = ic.iface.trim();
    if iface.is_empty()
        || iface.len() > 15
        || !iface
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err("IMS 网卡名不合法".into());
    }
    Ok(())
}

pub fn load_config(cfg: &Config) -> ImsConfig {
    fs::read_to_string(&cfg.ims_config_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_config(cfg: &Config, ims_cfg: &ImsConfig) -> Result<(), String> {
    validate_config(ims_cfg)?;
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
            mode: if r.mode.is_empty() {
                ims_cfg.mode.clone()
            } else {
                r.mode
            },
            state: if running { r.state } else { "stopped".into() },
            stage: r.stage,
            error: if running { r.error } else { String::new() },
            retry: r.retry,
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
            state: if running {
                "starting".into()
            } else {
                "stopped".into()
            },
            stage: if running {
                "starting".into()
            } else {
                "stopped".into()
            },
            error: String::new(),
            retry: 0,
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

fn stop_daemon_inner(cfg: &Config) {
    // Dropping the relay stops its worker threads with the engine.
    *UDP_RELAY.lock().unwrap_or_else(|e| e.into_inner()) = None;
    let pids = find_ims_pids();
    for &pid in &pids {
        let _ = Command::new("kill").arg(pid.to_string()).status();
    }
    if !pids.is_empty() {
        std::thread::sleep(Duration::from_millis(400));
        for pid in find_ims_pids() {
            let _ = Command::new("kill").args(["-9", &pid.to_string()]).status();
        }
    }
    let _ = fs::remove_file(&cfg.ims_status_path);
}

pub fn stop_daemon(cfg: &Config) {
    let _guard = IMS_OP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    stop_daemon_inner(cfg);
}

fn apply_inner(cfg: &Config, ims_cfg: &ImsConfig) -> Result<ImsStatus, String> {
    validate_config(ims_cfg)?;
    save_config(cfg, ims_cfg)?;
    stop_daemon_inner(cfg);

    if ims_cfg.mode == "off" {
        return Ok(read_status(cfg));
    }

    let bin = if fs::metadata(&cfg.ims_bin).is_ok() {
        cfg.ims_bin.clone()
    } else if fs::metadata("/zfota/u10s-vowifi").is_ok() {
        "/zfota/u10s-vowifi".into()
    } else {
        return Err(format!("IMS engine binary not found at {}", cfg.ims_bin));
    };

    // APN, ePDG and PLMN come from the resolved carrier profile, never from
    // hand-typed panel values. Without a snapshot the engine's standard
    // derivation still applies.
    let carrier = crate::carrier::load_resolution(cfg);
    let apn = carrier
        .as_ref()
        .map(|c| c.apn.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "ims".to_string());
    let effective_mode = crate::device_state::effective_ims_mode(cfg, &ims_cfg.mode);
    let mut args = vec![
        "--mode".to_string(),
        effective_mode.clone(),
        "--at".to_string(),
        cfg.ims_at_dev.clone(),
        "--apn".to_string(),
        apn,
        "--cid".to_string(),
        ims_cfg.cid.to_string(),
        "--iface".to_string(),
        ims_cfg.iface.trim().to_string(),
        "--log".to_string(),
        cfg.ims_sms_log_path.clone(),
        "--call-log".to_string(),
        cfg.call_log_path.clone(),
        "--status".to_string(),
        cfg.ims_status_path.clone(),
        "--outbox".to_string(),
        cfg.ims_outbox_path.clone(),
        "--daemon".to_string(),
    ];
    if let Some(res) = &carrier {
        if !res.mcc.trim().is_empty() && !res.mnc.trim().is_empty() {
            args.push("--mcc".into());
            args.push(res.mcc.trim().into());
            args.push("--mnc".into());
            args.push(res.mnc.trim().into());
        }
        if !res.epdg.trim().is_empty() {
            args.push("--epdg".into());
            args.push(res.epdg.trim().into());
        }
        if !res.imsi_override.trim().is_empty() {
            args.push("--imsi".into());
            args.push(res.imsi_override.trim().into());
        }
    }

    if effective_mode != "volte" {
        let proxy_cfg = crate::proxy::load_config(cfg);
        let country = carrier
            .as_ref()
            .map(|res| res.iso.clone())
            .unwrap_or_default();
        if let Some(proxy_entry) = crate::proxy::resolve_vowifi_proxy(&proxy_cfg, &country) {
            let epdg_host = carrier
                .as_ref()
                .map(|res| res.epdg.trim().to_string())
                .filter(|value| !value.is_empty())
                .or_else(|| {
                    carrier.as_ref().map(|res| {
                        format!(
                            "epdg.epc.mnc{:0>3}.mcc{}.pub.3gppnetwork.org",
                            res.mnc.trim(),
                            res.mcc.trim()
                        )
                    })
                })
                .unwrap_or_default();
            if epdg_host.is_empty() {
                return Err("未解析到 ePDG，无法启用 VoWiFi 出站代理".into());
            }
            let relay = crate::egress::start_udp_relay(&proxy_entry, &epdg_host)
                .map_err(|e| format!("VoWiFi 出站代理 {} 不可用: {}", proxy_entry.id, e))?;
            args.push("--ike-relay".into());
            args.push(format!("127.0.0.1:{}", relay.ike_port));
            args.push("--esp-relay".into());
            args.push(format!("127.0.0.1:{}", relay.esp_port));
            *UDP_RELAY.lock().unwrap_or_else(|e| e.into_inner()) = Some(relay);
        }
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

    std::thread::sleep(Duration::from_millis(600));
    Ok(read_status(cfg))
}

pub fn apply_and_restart(cfg: &Config, ims_cfg: &ImsConfig) -> Result<ImsStatus, String> {
    let _guard = IMS_OP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    apply_inner(cfg, ims_cfg)
}

/// Supervisor entry: restart the IMS daemon if it died while mode is enabled.
/// Rate-limited so a missing binary does not cause a tight spawn loop.
pub fn ensure_running(cfg: &Config) {
    if cfg.demo {
        return;
    }
    let mut last = LAST_RESTART_ATTEMPT
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(prev) = *last {
        if prev.elapsed() < Duration::from_secs(15) {
            return;
        }
    }
    let _guard = IMS_OP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let icfg = load_config(cfg);
    if icfg.mode == "off" {
        return;
    }
    if find_ims_process().0.is_some() {
        return;
    }
    *last = Some(Instant::now());
    if let Err(e) = apply_inner(cfg, &icfg) {
        eprintln!("[simctl] IMS supervisor restart failed: {}", e);
    }
}

fn is_ims_cmdline(cmdline: &str) -> bool {
    let argv0 = cmdline.split('\0').next().unwrap_or("");
    let base = argv0.rsplit('/').next().unwrap_or(argv0);
    base == "u10s-ims" || base == "u10s-vowifi"
}

fn find_ims_pids() -> Vec<u32> {
    let self_pid = std::process::id();
    let entries = match fs::read_dir("/proc") {
        Ok(e) => e,
        Err(_) => return Vec::new(),
    };
    let mut pids = Vec::new();
    for ent in entries.flatten() {
        let name = ent.file_name();
        let s = name.to_string_lossy();
        let pid: u32 = match s.parse() {
            Ok(p) if p != self_pid => p,
            _ => continue,
        };
        let cmdline = match fs::read_to_string(format!("/proc/{}/cmdline", pid)) {
            Ok(c) => c,
            Err(_) => continue,
        };
        if is_ims_cmdline(&cmdline) {
            pids.push(pid);
        }
    }
    pids
}

fn find_ims_process() -> (Option<u32>, u64) {
    if let Some(&pid) = find_ims_pids().first() {
        let rss = read_vm_rss_kb(pid);
        return (Some(pid), rss);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn match_only_ims_argv0() {
        assert!(is_ims_cmdline("/zfota/u10s-ims\0--mode\0auto\0"));
        assert!(is_ims_cmdline("u10s-vowifi\0--daemon\0"));
        // Must NEVER match simctl launched with `--ims-bin /zfota/u10s-ims`!
        assert!(!is_ims_cmdline(concat!(
            "/zfota/simctl\0",
            "--listen\0",
            "0.0.0.0:9090\0",
            "--ims-bin\0",
            "/zfota/u10s-ims\0",
            "--daemon\0"
        )));
    }

    #[test]
    fn ims_config_validation() {
        let mut c = ImsConfig::default();
        assert!(validate_config(&c).is_ok());
        c.mode = "bogus".into();
        assert!(validate_config(&c).is_err());
        c.mode = "volte".into();
        c.cid = 0;
        assert!(validate_config(&c).is_err());
        c.cid = 2;
        c.iface = "wan2 / bad".into();
        assert!(validate_config(&c).is_err());
        c.iface = "wan2".into();
        assert!(validate_config(&c).is_ok());
    }
}
