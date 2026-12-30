//! Call center storage: reads IMS call events written by `u10s-ims`.
//!
//! The 24MB IMS engine has no audio path, so incoming INVITEs are rejected and
//! recorded as missed calls; this module provides history, deletion and
//! notification events for those records.

use std::fs;

use serde::{Deserialize, Serialize};

use crate::config::Config;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallRecord {
    pub id: String,
    pub direction: String, // "in" | "out"
    pub state: String,     // "missed" | "rejected" | "answered" | "dialed"
    pub peer: String,
    pub channel: String, // "ims" | "modem"
    pub timestamp: String,
    pub duration_sec: u32,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CallsState {
    #[serde(default)]
    deleted: Vec<String>,
}

fn load_state(cfg: &Config) -> CallsState {
    fs::read_to_string(&cfg.calls_state_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_state(cfg: &Config, state: &CallsState) -> Result<(), String> {
    let data = serde_json::to_string(state).map_err(|e| e.to_string())?;
    fs::write(&cfg.calls_state_path, data).map_err(|e| format!("save calls state: {}", e))
}

fn parse_call_line(line: &str, idx: usize) -> Option<CallRecord> {
    let line = line.trim();
    if !line.starts_with('[') {
        return None;
    }
    let close = line.find(']')?;
    let ts = line[1..close].trim().to_string();
    let mut direction = String::new();
    let mut state = String::new();
    let mut peer = String::new();
    let mut channel = "ims".to_string();
    let mut duration = 0u32;
    for tok in line[close + 1..].split_whitespace() {
        if let Some(v) = tok.strip_prefix("dir=") {
            direction = v.to_string();
        } else if let Some(v) = tok.strip_prefix("state=") {
            state = v.to_string();
        } else if let Some(v) = tok.strip_prefix("peer=") {
            peer = v.to_string();
        } else if let Some(v) = tok.strip_prefix("ch=") {
            channel = v.to_string();
        } else if let Some(v) = tok.strip_prefix("duration=") {
            duration = v.parse().unwrap_or(0);
        }
    }
    if direction.is_empty() || state.is_empty() {
        return None;
    }
    Some(CallRecord {
        id: format!("call-{}", idx + 1),
        direction,
        state,
        peer,
        channel,
        timestamp: ts,
        duration_sec: duration,
    })
}

pub fn list_calls(cfg: &Config) -> Vec<CallRecord> {
    let state = load_state(cfg);
    let mut calls = Vec::new();
    if let Ok(content) = fs::read_to_string(&cfg.call_log_path) {
        for (idx, line) in content.lines().enumerate() {
            if let Some(call) = parse_call_line(line, idx) {
                if !state.deleted.contains(&call.id) {
                    calls.push(call);
                }
            }
        }
    }
    calls.sort_by(|a, b| b.timestamp.cmp(&a.timestamp).then_with(|| b.id.cmp(&a.id)));
    calls
}

pub fn clear_calls(cfg: &Config) -> Result<(), String> {
    fs::write(&cfg.call_log_path, "").map_err(|e| format!("clear call log: {}", e))?;
    let _ = fs::remove_file(&cfg.calls_state_path);
    Ok(())
}

pub fn delete_calls(cfg: &Config, ids: &[String]) -> Result<(), String> {
    let mut state = load_state(cfg);
    for id in ids {
        if !state.deleted.contains(id) {
            state.deleted.push(id.clone());
        }
    }
    if state.deleted.len() > 2000 {
        let keep = state.deleted.split_off(state.deleted.len() - 2000);
        state.deleted = keep;
    }
    save_state(cfg, &state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_delete_calls() {
        let pid = std::process::id();
        let cfg = Config {
            call_log_path: format!("/tmp/simctl-test-calls-{pid}.log"),
            calls_state_path: format!("/tmp/simctl-test-calls-state-{pid}.json"),
            ..Default::default()
        };
        fs::write(
            &cfg.call_log_path,
            "[2026-12-30 12:00:00] dir=in state=missed peer=+10005550199 ch=ims duration=0\n[2026-12-30 12:01:00] dir=in state=rejected peer=+8613800000000 ch=ims duration=0\n",
        )
        .unwrap();
        let calls = list_calls(&cfg);
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].peer, "+8613800000000");
        assert_eq!(calls[1].state, "missed");
        delete_calls(&cfg, &[calls[0].id.clone()]).unwrap();
        assert_eq!(list_calls(&cfg).len(), 1);
        clear_calls(&cfg).unwrap();
        assert!(list_calls(&cfg).is_empty());
        let _ = fs::remove_file(&cfg.call_log_path);
        let _ = fs::remove_file(&cfg.calls_state_path);
    }
}
