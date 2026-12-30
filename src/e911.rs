//! E911 / Wi-Fi Calling entitlement capability (phase 1).
//!
//! The carrier bundle names the entitlement server and whether an emergency
//! address is required. This module projects that into the capability the
//! console gates the E911 button on: only a matched carrier whose entitlement
//! protocol this build knows reports `available = true`.

use serde::Serialize;

use crate::carrier::CarrierResolution;

pub mod nsds;
pub mod portal;

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Capability {
    pub configured: bool,
    pub available: bool,
    pub provider: String,
    pub protocol: String,
    pub entitlement_url: String,
    pub state: String,
    pub reason: String,
    pub carrier: String,
    pub iso: String,
    pub show_vowifi_webview: bool,
    pub skip_activation: bool,
    pub websheet_client_name: String,
    pub e911_over_itech: bool,
    pub emergency_apn: String,
}

impl Capability {
    fn unavailable(state: &str, reason: impl Into<String>) -> Self {
        Self {
            configured: false,
            available: false,
            provider: String::new(),
            protocol: "unsupported".into(),
            entitlement_url: String::new(),
            state: state.into(),
            reason: reason.into(),
            carrier: String::new(),
            iso: String::new(),
            show_vowifi_webview: false,
            skip_activation: false,
            websheet_client_name: String::new(),
            e911_over_itech: false,
            emergency_apn: String::new(),
        }
    }
}

/// Civic address registration exists where regulators require it: US MCC
/// 310–316, Canada 302 and Puerto Rico 334. A carrier elsewhere may run an
/// entitlement server without ever asking for an address.
pub fn requires_emergency_address(mcc: &str) -> bool {
    let mcc = mcc.trim();
    mcc.len() == 3
        && mcc.bytes().all(|b| b.is_ascii_digit())
        && matches!(
            mcc,
            "302" | "334" | "310" | "311" | "312" | "313" | "314" | "315" | "316"
        )
}

/// Which entitlement wire format the carrier's own host answers.
pub fn protocol_for_url(url: &str) -> (&'static str, &'static str) {
    let Ok(parsed) = crate::http_client::ParsedUrl::parse(url.trim()) else {
        return ("unsupported", "");
    };
    if !parsed.https {
        return ("unsupported", "");
    }
    let host = parsed.host.to_ascii_lowercase();
    if host == "mobile.att.net" || host.ends_with(".mobile.att.net") {
        return ("att-entitlement", "att");
    }
    if host == "msg.t-mobile.com" || host.ends_with(".msg.t-mobile.com") {
        return ("ts43-entitlement", "ts43");
    }
    ("unsupported", "")
}

pub fn capability(carrier: Option<&CarrierResolution>) -> Capability {
    let Some(carrier) = carrier else {
        return Capability::unavailable("not_configured", "未匹配到运营商配置");
    };
    if carrier.source == "standard" || carrier.mcc.trim().is_empty() {
        return Capability::unavailable("not_configured", "未匹配到运营商配置");
    }
    if !requires_emergency_address(&carrier.mcc) {
        return Capability::unavailable("not_supported", "该地区无需 E911 地址登记");
    }
    if !carrier.identity_ready {
        return Capability::unavailable("identity_unavailable", "SIM 身份信息不完整");
    }
    if carrier.wifi_calling_without_entitlement {
        return Capability::unavailable("not_required", "该运营商无需地址授权");
    }
    if carrier.entitlement_url.trim().is_empty() {
        return Capability::unavailable("provider_unavailable", "运营商配置未声明授权服务器");
    }
    let (provider, _) = protocol_for_url(&carrier.entitlement_url);
    if provider == "unsupported" {
        return Capability::unavailable("provider_unavailable", "授权服务器协议暂不支持");
    }
    Capability {
        configured: true,
        available: true,
        provider: provider.to_owned(),
        protocol: provider.to_owned(),
        entitlement_url: carrier.entitlement_url.clone(),
        state: "ready".into(),
        reason: String::new(),
        carrier: carrier.profile_name.clone(),
        iso: carrier.iso.clone(),
        show_vowifi_webview: carrier.show_vowifi_webview,
        skip_activation: carrier.skip_activation,
        websheet_client_name: carrier.websheet_client_name.clone(),
        e911_over_itech: carrier.e911_over_itech,
        emergency_apn: carrier.emergency_apn.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn att() -> CarrierResolution {
        CarrierResolution {
            plmn: "310280".into(),
            mcc: "310".into(),
            mnc: "280".into(),
            profile_id: "apple_att_mvno_us".into(),
            profile_name: "ATT MVNO US".into(),
            iso: "US".into(),
            entitlement_url: "https://sentitlement2.mobile.att.net".into(),
            identity_ready: true,
            source: "repository".into(),
            ..CarrierResolution::default()
        }
    }

    #[test]
    fn att_carrier_exposes_e911_capability() {
        let cap = capability(Some(&att()));
        assert!(cap.available);
        assert_eq!(cap.state, "ready");
        assert_eq!(cap.provider, "att-entitlement");
        assert_eq!(cap.carrier, "ATT MVNO US");
    }

    #[test]
    fn non_north_american_or_unmatched_carriers_hide_the_button() {
        let nz = CarrierResolution {
            plmn: "53024".into(),
            mcc: "530".into(),
            mnc: "024".into(),
            profile_name: "2degrees".into(),
            source: "repository".into(),
            identity_ready: true,
            entitlement_url: "https://entitlement.example".into(),
            ..CarrierResolution::default()
        };
        assert_eq!(capability(Some(&nz)).state, "not_supported");
        assert_eq!(capability(None).state, "not_configured");
        let mut standard = att();
        standard.source = "standard".into();
        assert!(!capability(Some(&standard)).available);
        let mut not_required = att();
        not_required.wifi_calling_without_entitlement = true;
        assert_eq!(capability(Some(&not_required)).state, "not_required");
        let mut unknown = att();
        unknown.entitlement_url = "https://entitlement.example".into();
        assert_eq!(capability(Some(&unknown)).state, "provider_unavailable");
        let mut no_identity = att();
        no_identity.identity_ready = false;
        assert_eq!(capability(Some(&no_identity)).state, "identity_unavailable");
    }
}
