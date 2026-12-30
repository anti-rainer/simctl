use std::sync::{Arc, Mutex};

use crate::at::AtClient;
use crate::demo::DemoState;
use crate::proxy::LocalProxyController;

#[derive(Debug, Clone)]
pub struct Config {
    pub listen: String,
    pub at_dev: String,
    pub ims_at_dev: String,
    pub ims_bin: String,
    pub ims_status_path: String,
    pub ims_log_path: String,
    pub ims_sms_log_path: String,
    pub ims_outbox_path: String,
    pub ims_config_path: String,
    pub call_log_path: String,
    pub calls_state_path: String,
    pub notify_config_path: String,
    pub device_state_path: String,
    pub proxy_config_path: String,
    pub sms_state_path: String,
    pub repeater_config_path: String,
    pub sent_sms_log_path: String,
    pub hostapd_conf_path: String,
    pub udhcpd_leases_path: String,
    pub demo: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:8088".into(),
            at_dev: "/dev/rpm2".into(),
            ims_at_dev: "/dev/rpm1".into(),
            ims_bin: "/zfota/u10s-ims".into(),
            ims_status_path: "/tmp/vowifi_status.json".into(),
            ims_log_path: "/tmp/u10s-ims.log".into(),
            ims_sms_log_path: "/mnt/userdata/vowifi_sms.log".into(),
            ims_outbox_path: "/tmp/u10s-ims.outbox".into(),
            ims_config_path: "/mnt/userdata/simctl_ims.json".into(),
            call_log_path: "/mnt/userdata/simctl_calls.log".into(),
            calls_state_path: "/mnt/userdata/simctl_calls_state.json".into(),
            notify_config_path: "/mnt/userdata/simctl_notify.json".into(),
            device_state_path: "/mnt/userdata/simctl_device.json".into(),
            proxy_config_path: "/mnt/userdata/simctl_proxy.json".into(),
            sms_state_path: "/mnt/userdata/simctl_sms_state.json".into(),
            repeater_config_path: "/mnt/userdata/simctl_repeater.json".into(),
            sent_sms_log_path: "/mnt/userdata/simctl_sent.log".into(),
            hostapd_conf_path: "/etc_rw/wifi/hostapd.conf".into(),
            udhcpd_leases_path: "/etc_rw/udhcpd.leases".into(),
            demo: false,
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    pub cfg: Arc<Config>,
    pub at: Arc<AtClient>,
    pub demo: Arc<Mutex<DemoState>>,
    pub local_proxy: Arc<LocalProxyController>,
}

impl AppState {
    pub fn new(cfg: Config) -> Self {
        let at = Arc::new(AtClient::new(cfg.at_dev.clone()));
        Self {
            cfg: Arc::new(cfg),
            at,
            demo: Arc::new(Mutex::new(DemoState::new())),
            local_proxy: Arc::new(LocalProxyController::new()),
        }
    }
}
