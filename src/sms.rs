//! Unified SMS inbox & sender for ZTE U10S.
//!
//! - Reads incoming VoLTE/VoWiFi IMS SMS from `vowifi_sms.log`
//! - Tracks outgoing SMS in `simctl_sent.log`
//! - Sends SMS via either:
//!   1. `ims`: writes a job to `/tmp/u10s-ims.outbox` consumed by the pure-C `u10s-ims` VoLTE/VoWiFi daemon
//!   2. `modem`: encodes a 3GPP TS 23.040 SMS-SUBMIT PDU (GSM-7 or UCS-2) and transmits via `AT+CMGS`
//! - Includes SysV IPC hot-reinit (`key=0x1009`) to revive stock `zte_mifi` SMS service after hot eSIM switches.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::at::AtClient;
use crate::config::Config;
use crate::euicc::der::bytes_to_hex;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SmsMessage {
    pub id: String,
    pub direction: String, // "in" | "out"
    pub channel: String,   // "ims" | "modem"
    pub peer: String,
    pub local: String,
    pub timestamp: String,
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub otp: Option<String>,
}

/// Extract a likely 4-8 digit verification code (OTP) from SMS text.
pub fn extract_otp(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let has_hint = lower.contains("code")
        || lower.contains("otp")
        || lower.contains("pin")
        || lower.contains("verify")
        || text.contains("验证码")
        || text.contains("校验码")
        || text.contains("动态码")
        || text.contains("認證碼")
        || text.contains("驗證碼");
    if !has_hint {
        return None;
    }
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_ascii_digit() {
            cur.push(ch);
        } else {
            if (4..=8).contains(&cur.len()) {
                return Some(cur);
            }
            cur.clear();
        }
    }
    if (4..=8).contains(&cur.len()) {
        Some(cur)
    } else {
        None
    }
}

pub fn clear_messages(cfg: &Config) -> Result<(), String> {
    let _ = fs::write(&cfg.ims_sms_log_path, "");
    let _ = fs::write(&cfg.sent_sms_log_path, "");
    Ok(())
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendSmsRequest {
    pub to: String,
    pub text: String,
    #[serde(default = "default_channel")]
    pub channel: String, // "auto" | "ims" | "modem"
}

fn default_channel() -> String {
    "auto".into()
}

pub fn list_messages(cfg: &Config) -> Vec<SmsMessage> {
    let mut msgs = Vec::new();

    if let Ok(content) = fs::read_to_string(&cfg.ims_sms_log_path) {
        for (idx, line) in content.lines().enumerate() {
            if let Some(m) = parse_log_line(line, idx, "in", "ims") {
                msgs.push(m);
            }
        }
    }

    if let Ok(content) = fs::read_to_string(&cfg.sent_sms_log_path) {
        for (idx, line) in content.lines().enumerate() {
            if let Some(m) = parse_log_line(line, idx, "out", "ims") {
                msgs.push(m);
            }
        }
    }

    msgs.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
    msgs
}

/// Parse lines formatted as: `[2026-12-28 13:35:18] to=+1000... from=+1000... text=...`
fn parse_log_line(line: &str, idx: usize, dir: &str, default_ch: &str) -> Option<SmsMessage> {
    let line = line.trim();
    if !line.starts_with('[') {
        return None;
    }
    let close = line.find(']')?;
    let ts = line[1..close].trim().to_string();
    let rest = line[close + 1..].trim();

    let text_pos = rest.find("text=")?;
    let meta = rest[..text_pos].trim();
    let text = rest[text_pos + 5..].replace("\\n", "\n");

    let mut to = String::new();
    let mut from = String::new();
    let mut ch = default_ch.to_string();
    for tok in meta.split_whitespace() {
        if let Some(v) = tok.strip_prefix("to=") {
            to = v.to_string();
        } else if let Some(v) = tok.strip_prefix("from=") {
            from = v.to_string();
        } else if let Some(v) = tok.strip_prefix("ch=") {
            ch = v.to_string();
        }
    }

    let (peer, local) = if dir == "in" { (from, to) } else { (to, from) };
    let otp = if dir == "in" { extract_otp(&text) } else { None };
    Some(SmsMessage {
        id: format!("{}-{}", dir, idx + 1),
        direction: dir.into(),
        channel: ch,
        peer,
        local,
        timestamp: ts,
        text,
        otp,
    })
}

pub fn send_sms(cfg: &Config, at: &AtClient, req: &SendSmsRequest) -> Result<SmsMessage, String> {
    let to = req.to.trim();
    let text = req.text.trim();
    if to.is_empty() || text.is_empty() {
        return Err("Recipient and message body are required".into());
    }

    let ims_registered = crate::ims::read_status(cfg).state == "registered";
    let use_ims = match req.channel.as_str() {
        "ims" => true,
        "modem" => false,
        _ => ims_registered,
    };

    let channel_used = if use_ims {
        send_via_ims_outbox(cfg, to, text)?;
        "ims"
    } else {
        send_via_at_pdu(at, to, text)?;
        "modem"
    };

    let ts = now_utc_string();
    let single_line = text.replace('\n', "\\n");
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&cfg.sent_sms_log_path)
    {
        let _ = writeln!(
            f,
            "[{}] ch={} to={} from=local text={}",
            ts, channel_used, to, single_line
        );
    }

    Ok(SmsMessage {
        id: format!("out-{}", unix_ts()),
        direction: "out".into(),
        channel: channel_used.into(),
        peer: to.into(),
        local: "local".into(),
        timestamp: ts,
        text: text.into(),
        otp: None,
    })
}

/// Queue an MO SMS for `u10s-ims` (`<recipient>\t<text>\n` in `/tmp/u10s-ims.outbox`).
fn send_via_ims_outbox(cfg: &Config, to: &str, text: &str) -> Result<(), String> {
    if crate::ims::read_status(cfg).state != "registered" {
        return Err("IMS VoLTE/VoWiFi is not currently registered".into());
    }
    let clean_text = text.replace(['\r', '\n'], " ");
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&cfg.ims_outbox_path)
        .map_err(|e| format!("Failed to open IMS outbox: {}", e))?;
    writeln!(f, "{}\t{}", to, clean_text)
        .map_err(|e| format!("Failed to write IMS outbox: {}", e))?;
    Ok(())
}

/// Encode a 3GPP TS 23.040 SMS-SUBMIT PDU (auto GSM-7 or UCS-2) and send via `AT+CMGS`.
fn send_via_at_pdu(at: &AtClient, to: &str, text: &str) -> Result<(), String> {
    let _ = at.exec("AT+CMGF=0", 2000)?;
    let (tpdu, tpdu_len) = encode_sms_submit_pdu(to, text)?;
    let cmd = format!("AT+CMGS={}", tpdu_len);
    let resp = at.exec_with_prompt(&cmd, &tpdu, 15000)?;
    if resp.contains("ERROR") {
        return Err(format!("Modem AT+CMGS failed: {}", resp.trim()));
    }
    Ok(())
}

/// Build full SMS-SUBMIT hex PDU with 0x00 (use SIM SMSC) prefix. Returns `(hex_pdu, tpdu_octets)`.
pub fn encode_sms_submit_pdu(recipient: &str, text: &str) -> Result<(String, usize), String> {
    let international = recipient.starts_with('+');
    let digits: Vec<u8> = recipient
        .bytes()
        .filter(|b| b.is_ascii_digit())
        .map(|b| b - b'0')
        .collect();
    if digits.is_empty() || digits.len() > 20 {
        return Err("Invalid destination phone number".into());
    }

    let mut tpdu = Vec::with_capacity(160);
    tpdu.push(0x11); // SMS-SUBMIT + relative validity period
    tpdu.push(0x00); // TP-MR (modem assigns)
    tpdu.push(digits.len() as u8);
    tpdu.push(if international { 0x91 } else { 0x81 });
    for chunk in digits.chunks(2) {
        let lo = chunk[0];
        let hi = if chunk.len() > 1 { chunk[1] } else { 0x0F };
        tpdu.push((hi << 4) | lo);
    }
    tpdu.push(0x00); // TP-PID

    let is_ascii_gsm = text.bytes().all(|b| (0x20..=0x7E).contains(&b) || b == b'\n' || b == b'\r');
    if is_ascii_gsm && text.len() <= 160 {
        tpdu.push(0x00); // DCS: GSM 7-bit default alphabet
        tpdu.push(0xAA); // TP-VP: 4 days
        let septets: Vec<u8> = text.bytes().map(ascii_to_gsm7).collect();
        tpdu.push(septets.len() as u8);
        tpdu.extend_from_slice(&pack_gsm7(&septets));
    } else {
        // UCS-2 (UTF-16BE), max 70 UTF-16 code units per single SMS
        let utf16: Vec<u16> = text.encode_utf16().take(70).collect();
        tpdu.push(0x08); // DCS: UCS-2
        tpdu.push(0xAA); // TP-VP
        tpdu.push((utf16.len() * 2) as u8);
        for u in utf16 {
            tpdu.push((u >> 8) as u8);
            tpdu.push((u & 0xFF) as u8);
        }
    }

    let tpdu_len = tpdu.len();
    let mut full = Vec::with_capacity(1 + tpdu_len);
    full.push(0x00); // SMSC length = 0 (use default from SIM)
    full.extend_from_slice(&tpdu);
    Ok((bytes_to_hex(&full), tpdu_len))
}

fn ascii_to_gsm7(b: u8) -> u8 {
    match b {
        b'@' => 0x00,
        b'$' => 0x02,
        b'\n' => 0x0A,
        b'\r' => 0x0D,
        b'_' => 0x11,
        0x20..=0x5A | 0x61..=0x7A => b,
        _ => b'?',
    }
}

fn pack_gsm7(septets: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut bit_pos = 0usize;
    for &s in septets {
        let byte_idx = bit_pos / 8;
        let shift = bit_pos % 8;
        while out.len() <= byte_idx {
            out.push(0);
        }
        out[byte_idx] |= (s & 0x7F) << shift;
        if shift > 1 {
            if out.len() <= byte_idx + 1 {
                out.push(0);
            }
            out[byte_idx + 1] |= (s & 0x7F) >> (8 - shift);
        }
        bit_pos += 7;
    }
    out
}

/// Send the U10S SysV IPC trigger (`key=0x1009`) to hot-reinitialize `zte_mifi`'s SMS service.
#[cfg(target_os = "linux")]
pub fn trigger_u10s_sms_hot_reinit() -> Result<(), String> {
    #[repr(C)]
    struct ZteMsg {
        mtype: libc::c_long,
        sender_id: u32,
        cmd: u32,
        payload: [u32; 2],
    }
    unsafe {
        let msqid = libc::msgget(0x1009, 0);
        if msqid < 0 {
            return Err(format!("msgget(0x1009) failed: {}", std::io::Error::last_os_error()));
        }
        let msg = ZteMsg {
            mtype: 1,
            sender_id: 0x1008,
            cmd: 0x154b,
            payload: [1, 0],
        };
        let sz = std::mem::size_of::<ZteMsg>() - std::mem::size_of::<libc::c_long>();
        let rc = libc::msgsnd(
            msqid,
            &msg as *const ZteMsg as *const libc::c_void,
            sz,
            libc::IPC_NOWAIT,
        );
        if rc != 0 {
            return Err(format!("msgsnd(0x1009) failed: {}", std::io::Error::last_os_error()));
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn trigger_u10s_sms_hot_reinit() -> Result<(), String> {
    Err("SysV SMS re-init is only supported on Linux U10S".into())
}

fn unix_ts() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_utc_string() -> String {
    // Lightweight civil UTC timestamp without pulling chrono (~150KB saved)
    let secs = unix_ts() as i64;
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let h = rem / 3600;
    let m = (rem % 3600) / 60;
    let s = rem % 60;
    let (y, mo, d) = civil_from_days(days);
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", y, mo, d, h, m, s)
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (y + if m <= 2 { 1 } else { 0 }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sms_submit_pdu_gsm7_and_ucs2() {
        let (pdu_en, len_en) = encode_sms_submit_pdu("+10005550199", "Hello").unwrap();
        assert!(pdu_en.starts_with("0011000B91"));
        assert_eq!(pdu_en.len(), (len_en + 1) * 2);

        let (pdu_zh, len_zh) = encode_sms_submit_pdu("+10005550199", "你好").unwrap();
        assert!(pdu_zh.contains("0008AA044F60597D"));
        assert_eq!(pdu_zh.len(), (len_zh + 1) * 2);
    }

    #[test]
    fn parse_ims_sms_line() {
        let line = "[2026-12-28 13:35:18] to=+10005550100 from=+10005550199 text=Test VoLTE";
        let m = parse_log_line(line, 0, "in", "ims").unwrap();
        assert_eq!(m.peer, "+10005550199");
        assert_eq!(m.text, "Test VoLTE");
    }
}
