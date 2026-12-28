//! Fully interactive synthetic Demo state for local macOS/Linux preview (`--demo`).
//! Contains ZERO real SIM/device identifiers.

use crate::euicc::es10::{EuiccChipInfo, NotificationInfo, ProfileInfo};
use crate::euicc::{parse_activation_code, DownloadOutcome, DownloadRequest};
use crate::ims::{ImsConfig, ImsStatus};
use crate::sms::{SendSmsRequest, SmsMessage};
use crate::system::{BatteryInfo, CellularInfo, MemoryInfo, SystemInfo};
use crate::wifi::{WifiClient, WifiConfig, WifiStatus};

pub struct DemoState {
    pub chip: EuiccChipInfo,
    pub profiles: Vec<ProfileInfo>,
    pub notifications: Vec<NotificationInfo>,
    pub messages: Vec<SmsMessage>,
    pub wifi: WifiStatus,
    pub ims: ImsStatus,
    pub band_mask: String,
    pub seq_counter: u64,
}

impl DemoState {
    pub fn new() -> Self {
        Self {
            chip: EuiccChipInfo {
                eid: "89000000000000000000000000000001".into(),
                profile_version: "2.2.0".into(),
                svn: "2.2.0".into(),
                firmware_version: "25.6.1".into(),
                free_nvram_bytes: 126_976,
                free_ram_bytes: 14_336,
                installed_apps: 3,
                default_smdp: "smdp.example.net".into(),
                root_smds: "lpa.ds.gsma.com".into(),
                ci_pkids: vec!["81370F5125D0B1D408D4C3B232E6D25E795BEBFB".into()],
            },
            profiles: vec![
                ProfileInfo {
                    iccid: "8901000000000000001".into(),
                    isdp_aid: "A0000005591010FFFFFFFF8900001001".into(),
                    state: "enabled".into(),
                    class: "operational".into(),
                    nickname: "Primary Roaming".into(),
                    provider: "Example Mobile".into(),
                    name: "Example UK eSIM".into(),
                },
                ProfileInfo {
                    iccid: "8901000000000000002".into(),
                    isdp_aid: "A0000005591010FFFFFFFF8900001002".into(),
                    state: "disabled".into(),
                    class: "operational".into(),
                    nickname: "Backup Data".into(),
                    provider: "Demo Telecom".into(),
                    name: "Global Travel 4G".into(),
                },
                ProfileInfo {
                    iccid: "8901000000000000003".into(),
                    isdp_aid: "A0000005591010FFFFFFFF8900001003".into(),
                    state: "disabled".into(),
                    class: "operational".into(),
                    nickname: "IoT Reserve".into(),
                    provider: "Sample Wireless".into(),
                    name: "Sample IoT".into(),
                },
            ],
            notifications: vec![NotificationInfo {
                seq_number: 42,
                operation: "enable".into(),
                address: "smdp.example.net".into(),
                iccid: "8901000000000000001".into(),
            }],
            messages: vec![
                SmsMessage {
                    id: "in-1".into(),
                    direction: "in".into(),
                    channel: "ims".into(),
                    peer: "+10005550199".into(),
                    local: "+10005550100".into(),
                    timestamp: "2026-12-28 13:35:18".into(),
                    text: "Test VoLTE — pure user-space Gm ESP on wan2 works!".into(),
                },
                SmsMessage {
                    id: "in-2".into(),
                    direction: "in".into(),
                    channel: "ims".into(),
                    peer: "555".into(),
                    local: "+10005550100".into(),
                    timestamp: "2026-12-28 11:20:05".into(),
                    text: "Your verification code is 482910. Valid for 5 minutes.".into(),
                },
            ],
            wifi: WifiStatus {
                config: WifiConfig {
                    enabled: true,
                    ssid: "U10S_SIMCTL".into(),
                    password: "changeme1234".into(),
                    auth_mode: "WPA2PSK".into(),
                    channel: 6,
                    hide_ssid: false,
                    max_clients: 16,
                    wifi6_enabled: true,
                },
                clients: vec![
                    WifiClient {
                        ip: "192.168.0.2".into(),
                        mac: "02:00:00:00:00:02".into(),
                        hostname: "workstation".into(),
                        active: true,
                    },
                    WifiClient {
                        ip: "192.168.0.3".into(),
                        mac: "02:00:00:00:00:03".into(),
                        hostname: "phone".into(),
                        active: true,
                    },
                ],
            },
            ims: ImsStatus {
                running: true,
                pid: Some(715),
                rss_kb: 172,
                mode: "volte".into(),
                state: "registered".into(),
                msisdn: "+10005550100".into(),
                ipv6: "2001:db8:ims::100".into(),
                pcscf: "2001:db8:pcscf::2".into(),
                sms_count: 2,
                updated_ts: 1798464920,
                config: ImsConfig::default(),
                log_tail: vec![
                    "[MAIN] u10s-ims starting: mode=auto iface=wan2(cid=2) AT=/dev/rpm1".into(),
                    "[CELL] IMS PDN UP on wan2 (cid=2)! IPv6=2001:db8:ims::100 P-CSCF[1/2]=2001:db8:pcscf::2".into(),
                    "[SIP] IMS USIM AUTH OK (RES=8B)".into(),
                    "[Gm ESP] spi-s=661402785 port-s=5063 ealg_null=1".into(),
                    "[SIP] REGISTERED 200 OK!! MSISDN=+10005550100 expires=2400s".into(),
                    "[SMS RECEIVED!!] from=+10005550199 -> Sent 200 OK + RP-ACK -> 202 Accepted".into(),
                ],
            },
            band_mask: "5,0,0,0,0,0,0,0,0".into(),
            seq_counter: 43,
        }
    }

    pub fn system_info(&self) -> SystemInfo {
        let active_iccid = self
            .profiles
            .iter()
            .find(|p| p.state == "enabled")
            .map(|p| p.iccid.clone())
            .unwrap_or_default();
        SystemInfo {
            model: "ZTE U10S (Demo Mode)".into(),
            uptime_sec: 81420,
            battery: BatteryInfo {
                capacity_pct: 84,
                voltage_mv: 4120,
                charging: true,
                status: "Charging".into(),
                temp_c: 32.5,
            },
            memory: MemoryInfo {
                total_kb: 24196,
                free_kb: 3120,
                cached_kb: 2840,
                swap_total_kb: 12284,
                swap_free_kb: 11200,
                self_rss_kb: 1840,
            },
            cellular: CellularInfo {
                imsi: "001010000000001".into(),
                iccid: active_iccid,
                plmn: "00101".into(),
                tac: "1A2B".into(),
                cell_id: "0123456".into(),
                rsrp_dbm: -86,
                rsrq_db: -9,
                sinr_db: 18,
                band_mask: self.band_mask.clone(),
                net_type: "4G LTE".into(),
            },
        }
    }

    pub fn enable_profile(&mut self, iccid: &str) -> Result<(), String> {
        if !self.profiles.iter().any(|p| p.iccid == iccid) {
            return Err("Profile not found".into());
        }
        for p in &mut self.profiles {
            p.state = if p.iccid == iccid {
                "enabled".into()
            } else {
                "disabled".into()
            };
        }
        Ok(())
    }

    pub fn disable_profile(&mut self, iccid: &str) -> Result<(), String> {
        let p = self
            .profiles
            .iter_mut()
            .find(|p| p.iccid == iccid)
            .ok_or_else(|| "Profile not found".to_string())?;
        p.state = "disabled".into();
        Ok(())
    }

    pub fn delete_profile(&mut self, iccid: &str) -> Result<(), String> {
        let idx = self
            .profiles
            .iter()
            .position(|p| p.iccid == iccid)
            .ok_or_else(|| "Profile not found".to_string())?;
        if self.profiles[idx].state == "enabled" {
            return Err("Disable profile before deleting".into());
        }
        self.profiles.remove(idx);
        Ok(())
    }

    pub fn set_nickname(&mut self, iccid: &str, nick: &str) -> Result<(), String> {
        let p = self
            .profiles
            .iter_mut()
            .find(|p| p.iccid == iccid)
            .ok_or_else(|| "Profile not found".to_string())?;
        p.nickname = nick.to_string();
        Ok(())
    }

    pub fn download_profile(&mut self, req: &DownloadRequest) -> Result<DownloadOutcome, String> {
        let ac = parse_activation_code(&req.activation_code)?;
        self.seq_counter += 1;
        let new_iccid = format!("890100000000000{:04}", self.seq_counter);
        self.profiles.push(ProfileInfo {
            iccid: new_iccid,
            isdp_aid: format!("A0000005591010FFFFFFFF890000{:04}", self.seq_counter),
            state: "disabled".into(),
            class: "operational".into(),
            nickname: ac.matching_id.clone(),
            provider: ac.smdp.clone(),
            name: format!("eSIM {}", self.seq_counter),
        });
        Ok(DownloadOutcome {
            ok: true,
            smdp: ac.smdp,
            seq_number: self.seq_counter,
            notification_sent: true,
            message: "Demo profile installed".into(),
        })
    }

    pub fn send_sms(&mut self, req: &SendSmsRequest) -> Result<SmsMessage, String> {
        if req.to.trim().is_empty() || req.text.trim().is_empty() {
            return Err("Recipient and text required".into());
        }
        let msg = SmsMessage {
            id: format!("out-{}", self.messages.len() + 1),
            direction: "out".into(),
            channel: if req.channel == "modem" { "modem".into() } else { "ims".into() },
            peer: req.to.trim().into(),
            local: self.ims.msisdn.clone(),
            timestamp: "2026-12-28 22:15:00".into(),
            text: req.text.trim().into(),
        };
        self.messages.insert(0, msg.clone());
        Ok(msg)
    }
}
