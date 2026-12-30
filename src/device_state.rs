//! Persisted device-mode state (flight mode / cellular data).
//!
//! The modem does not retain CFUN / PDP activation across a reboot, so the
//! console's choices are stored here and re-applied once the AT channel is
//! ready. Auto IMS mode consults flight mode so a radio-off device registers
//! VoWiFi instead of attempting a cellular VoLTE attach.

use std::fs;

use serde::{Deserialize, Serialize};

use crate::at::AtClient;
use crate::config::Config;
use crate::system;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct DeviceState {
    pub flight_mode: bool,
    pub data_enabled: bool,
}

impl Default for DeviceState {
    fn default() -> Self {
        Self {
            flight_mode: false,
            data_enabled: true,
        }
    }
}

pub fn load(cfg: &Config) -> DeviceState {
    fs::read_to_string(&cfg.device_state_path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

pub fn exists(cfg: &Config) -> bool {
    fs::metadata(&cfg.device_state_path).is_ok()
}

pub fn save(cfg: &Config, state: &DeviceState) -> Result<(), String> {
    let data = serde_json::to_string_pretty(state).map_err(|e| e.to_string())?;
    fs::write(&cfg.device_state_path, data).map_err(|e| format!("保存设备模式失败: {}", e))
}

/// Effective transport mode for the IMS engine. Flight mode forces the radio
/// off, so `auto` must pick VoWiFi only rather than try a cellular attach.
pub fn effective_ims_mode(cfg: &Config, requested: &str) -> String {
    if requested == "auto" && load(cfg).flight_mode {
        "vowifi".into()
    } else {
        requested.to_string()
    }
}

/// Re-apply the persisted mode once at boot, but only when a state file was
/// saved before (a fresh install keeps the modem's default).
pub fn apply_at_startup(at: &AtClient, cfg: &Config) -> Result<(), String> {
    if !exists(cfg) {
        return Ok(());
    }
    let state = load(cfg);
    if state.flight_mode {
        system::set_flight_mode(at, true)?;
    } else if !state.data_enabled {
        system::set_data_enabled(at, false)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_state_roundtrip_and_flight_mode_ims_choice() {
        let dir = std::path::PathBuf::from("/tmp/simctl-device-state-test");
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        let cfg = Config {
            device_state_path: dir.join("simctl_device.json").to_string_lossy().into(),
            ..Config::default()
        };
        assert!(!exists(&cfg));
        assert_eq!(effective_ims_mode(&cfg, "auto"), "auto");
        save(
            &cfg,
            &DeviceState {
                flight_mode: true,
                data_enabled: false,
            },
        )
        .unwrap();
        let loaded = load(&cfg);
        assert!(loaded.flight_mode);
        assert!(!loaded.data_enabled);
        assert_eq!(effective_ims_mode(&cfg, "auto"), "vowifi");
        assert_eq!(effective_ims_mode(&cfg, "volte"), "volte");
        assert_eq!(effective_ims_mode(&cfg, "off"), "off");
    }
}
