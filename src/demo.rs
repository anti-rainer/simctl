//! Fully interactive synthetic Demo state for local macOS/Linux preview (`--demo`).
//! Contains ZERO real SIM/device identifiers.

use crate::calls::CallRecord;
use crate::euicc::es10::{EuiccChipInfo, NotificationInfo, ProfileInfo};
use crate::euicc::{parse_activation_code, DownloadOutcome, DownloadRequest};
use crate::ims::{ImsConfig, ImsStatus};
use crate::notify::NotifyConfig;
use crate::sms::{extract_otp, SendSmsRequest, SmsMessage, SmsThread};
use crate::system::{
    plmn_display_name, BatteryInfo, CellularInfo, MemoryInfo, OperatorEntry, SystemInfo,
    TrafficInfo,
};
use crate::wifi::{RepeaterConfig, RepeaterStatus, ScannedAp, WifiClient, WifiConfig, WifiStatus};

pub struct DemoState {
    pub chip: EuiccChipInfo,
    pub profiles: Vec<ProfileInfo>,
    pub notifications: Vec<NotificationInfo>,
    pub messages: Vec<SmsMessage>,
    pub calls: Vec<CallRecord>,
    pub wifi: WifiStatus,
    pub repeater: RepeaterStatus,
    pub ims: ImsStatus,
    pub notify: NotifyConfig,
    pub plmn: String,
    pub cops_mode: u8,
    pub apn: String,
    pub dns_servers: Vec<String>,
    pub data_enabled: bool,
    pub flight_mode: bool,
    pub active_bands: Vec<u8>,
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
                    text: "Your verification code is 482910. Valid for 5 minutes.".into(),
                    otp: Some("482910".into()),
                    read: false,
                },
                SmsMessage {
                    id: "in-2".into(),
                    direction: "in".into(),
                    channel: "ims".into(),
                    peer: "555".into(),
                    local: "+10005550100".into(),
                    timestamp: "2026-12-28 11:20:05".into(),
                    text: "Test VoLTE — pure user-space Gm ESP on wan2 works!".into(),
                    otp: None,
                    read: false,
                },
            ],
            calls: vec![
                CallRecord {
                    id: "call-1".into(),
                    direction: "in".into(),
                    state: "missed".into(),
                    peer: "+10005550199".into(),
                    channel: "ims".into(),
                    timestamp: "2026-12-28 13:30:00".into(),
                    duration_sec: 0,
                },
                CallRecord {
                    id: "call-2".into(),
                    direction: "in".into(),
                    state: "rejected".into(),
                    peer: "+8613800000000".into(),
                    channel: "ims".into(),
                    timestamp: "2026-12-28 12:05:11".into(),
                    duration_sec: 0,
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
            repeater: RepeaterStatus {
                enabled: false,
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
                iface: "wlan0-vxd".into(),
                subnet_conflict: false,
                config: RepeaterConfig::default(),
            },
            ims: ImsStatus {
                running: true,
                pid: Some(715),
                rss_kb: 188,
                mode: "volte".into(),
                state: "registered".into(),
                stage: "registered".into(),
                error: String::new(),
                retry: 0,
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
                ],
            },
            notify: NotifyConfig::default(),
            plmn: "46011".into(),
            cops_mode: 0,
            apn: "internet".into(),
            dns_servers: vec!["1.1.1.1".into(), "8.8.8.8".into()],
            data_enabled: true,
            flight_mode: false,
            active_bands: vec![1, 3],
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
            uptime_sec: 84210,
            battery: BatteryInfo {
                capacity_pct: 91,
                voltage_mv: 4084,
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
                self_rss_kb: 880,
            },
            traffic: TrafficInfo {
                rx_bytes: 403_713_824,
                tx_bytes: 111_836_223,
                rx_bps: 1_048_576,
                tx_bps: 196_608,
                wan_ipv4: "100.64.0.10".into(),
                wan_ipv6: "2001:db8:wan::10".into(),
            },
            cellular: CellularInfo {
                imsi: "001010000000001".into(),
                iccid: active_iccid,
                imei: "860000000000001".into(),
                plmn: self.plmn.clone(),
                operator_name: plmn_display_name(&self.plmn, ""),
                cops_mode: self.cops_mode,
                tac: "1A2B".into(),
                cell_id: "0123456".into(),
                rsrp_dbm: -82,
                rsrq_db: -8,
                sinr_db: 19,
                signal_pct: 76,
                band_mask: self.band_mask.clone(),
                active_bands: self.active_bands.clone(),
                net_type: "4G LTE".into(),
                roaming: true,
                data_enabled: self.data_enabled,
                flight_mode: self.flight_mode,
                apn: self.apn.clone(),
                dns_servers: self.dns_servers.clone(),
            },
        }
    }

    pub fn scan_operators(&self) -> Vec<OperatorEntry> {
        vec![
            OperatorEntry {
                status: if self.plmn == "46011" {
                    "current".into()
                } else {
                    "available".into()
                },
                long_name: "CHN-CT".into(),
                short_name: "CT".into(),
                display_name: plmn_display_name("46011", "CHN-CT"),
                plmn: "46011".into(),
                act: 7,
                act_name: "4G LTE".into(),
            },
            OperatorEntry {
                status: if self.plmn == "46001" {
                    "current".into()
                } else {
                    "available".into()
                },
                long_name: "CHN-UNICOM".into(),
                short_name: "UNICOM".into(),
                display_name: plmn_display_name("46001", "CHN-UNICOM"),
                plmn: "46001".into(),
                act: 7,
                act_name: "4G LTE".into(),
            },
            OperatorEntry {
                status: if self.plmn == "46000" {
                    "current".into()
                } else {
                    "available".into()
                },
                long_name: "CHINA MOBILE".into(),
                short_name: "CMCC".into(),
                display_name: plmn_display_name("46000", "CHINA MOBILE"),
                plmn: "46000".into(),
                act: 7,
                act_name: "4G LTE".into(),
            },
        ]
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
            channel: if req.channel == "modem" {
                "modem".into()
            } else {
                "ims".into()
            },
            peer: req.to.trim().into(),
            local: self.ims.msisdn.clone(),
            timestamp: "2026-12-28 22:15:00".into(),
            text: req.text.trim().into(),
            otp: extract_otp(req.text.trim()),
            read: true,
        };
        self.messages.insert(0, msg.clone());
        Ok(msg)
    }

    pub fn threads(&self) -> Vec<SmsThread> {
        let mut map: std::collections::HashMap<String, SmsThread> =
            std::collections::HashMap::new();
        for m in &self.messages {
            let peer = if m.peer.trim().is_empty() {
                "(未知号码)".to_string()
            } else {
                m.peer.clone()
            };
            let e = map.entry(peer.clone()).or_insert_with(|| SmsThread {
                key: peer.clone(),
                peer: peer.clone(),
                last_timestamp: m.timestamp.clone(),
                last_text: m.text.clone(),
                last_direction: m.direction.clone(),
                unread: 0,
                total: 0,
            });
            e.total += 1;
            if m.direction == "in" && !m.read {
                e.unread += 1;
            }
            if m.timestamp >= e.last_timestamp {
                e.last_timestamp = m.timestamp.clone();
                e.last_text = m.text.clone();
                e.last_direction = m.direction.clone();
            }
        }
        let mut out: Vec<SmsThread> = map.into_values().collect();
        out.sort_by(|a, b| b.last_timestamp.cmp(&a.last_timestamp));
        out
    }

    pub fn mark_read(&mut self, ids: &[String], peer: Option<&str>, all: bool) {
        for m in &mut self.messages {
            if all || ids.contains(&m.id) || peer.map(|p| p == m.peer).unwrap_or(false) {
                m.read = true;
            }
        }
    }

    pub fn delete_messages(&mut self, ids: &[String], peer: Option<&str>) {
        self.messages
            .retain(|m| !(ids.contains(&m.id) || peer.map(|p| p == m.peer).unwrap_or(false)));
    }

    pub fn scan_repeater(&self) -> Vec<ScannedAp> {
        vec![
            ScannedAp {
                bssid: "02:00:00:00:aa:01".into(),
                ssid: "Office_2.4G".into(),
                freq_mhz: 2412,
                channel: 1,
                rssi_dbm: -46,
                signal_pct: 81,
                security: "WPA2".into(),
            },
            ScannedAp {
                bssid: "02:00:00:00:aa:02".into(),
                ssid: "Hotel_Guest".into(),
                freq_mhz: 2437,
                channel: 6,
                rssi_dbm: -62,
                signal_pct: 55,
                security: "OPEN".into(),
            },
            ScannedAp {
                bssid: "02:00:00:00:aa:03".into(),
                ssid: "Home_Mesh".into(),
                freq_mhz: 2462,
                channel: 11,
                rssi_dbm: -71,
                signal_pct: 40,
                security: "WPA/WPA2".into(),
            },
        ]
    }
}
