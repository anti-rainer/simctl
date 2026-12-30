//! Carrier profile repository (anti-rainer/ios-carrier-profiles) with
//! GitHub-accelerator download fallback and durable last-known-good cache.
//!
//! The repository publishes one selector file per PLMN under
//! `selectors/<plmn>.yaml` and carrier bundles under `profiles/<name>.yaml`.
//! This module implements the subset the `u10s-ims` engine needs: IMS APN,
//! ePDG host and the PLMN width the catalog settled on.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Deserializer, Serialize};
use serde_yaml_ng::Value;

use crate::at::AtClient;
use crate::config::Config;
use crate::http_client;
use crate::wifi::nv_get;

pub const REPOSITORY_ROOT: &str =
    "https://raw.githubusercontent.com/anti-rainer/ios-carrier-profiles/main";
pub const ACCELERATOR_PREFIX: &str = "https://v6.gh-proxy.org/";
const MAX_SELECTOR_BYTES: usize = 128 * 1024;
const MAX_PROFILE_BYTES: usize = 128 * 1024;
const MIN_VALID_EPOCH: u64 = 1_700_000_000;
const RESOLUTION_FILE: &str = "resolved.json";

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Devices with no RTC boot at 2000-01-01, which makes TLS reject every
/// certificate as "not valid yet". Read the plain-HTTP `Date:` header (the
/// accelerator answers over http on the same domain) and set the clock.
async fn calibrate_clock_if_needed() -> Result<bool, String> {
    if unix_now() >= MIN_VALID_EPOCH {
        return Ok(false);
    }
    for url in [
        "http://v6.gh-proxy.org/",
        "http://www.baidu.com/",
        "http://1.1.1.1/",
    ] {
        let response = match http_client::request("HEAD", url, &[], None, None, true).await {
            Ok(response) => response,
            Err(_) => continue,
        };
        let Some(date) = response.date.as_deref() else {
            continue;
        };
        let Some(epoch) = parse_http_date(date) else {
            continue;
        };
        if epoch < MIN_VALID_EPOCH {
            continue;
        }
        set_unix_time(epoch)?;
        return Ok(true);
    }
    Err(format!(
        "当前时间 {} 无效且无法通过 HTTP Date 校准",
        unix_now()
    ))
}

fn set_unix_time(epoch: u64) -> Result<(), String> {
    #[cfg(unix)]
    {
        let ts = libc::timespec {
            tv_sec: epoch as libc::time_t,
            tv_nsec: 0,
        };
        let rc = unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &ts) };
        if rc == 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        let fallback = std::process::Command::new("date")
            .args(["-s", &format!("@{}", epoch)])
            .output();
        if let Ok(output) = fallback {
            if output.status.success() {
                return Ok(());
            }
        }
        Err(format!("设置系统时间失败: {}", error))
    }
    #[cfg(not(unix))]
    {
        let _ = epoch;
        Err("当前平台不支持设置系统时间".into())
    }
}

/// Parse an IMF-fixdate (`Wed, 30 Dec 2026 04:03:47 GMT`) to Unix seconds.
fn parse_http_date(value: &str) -> Option<u64> {
    let rest = value
        .trim()
        .split_once(',')
        .map_or(value.trim(), |(_, r)| r.trim());
    let mut parts = rest.split_whitespace();
    let day: i64 = parts.next()?.parse().ok()?;
    let month = match parts.next()?.to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    };
    let year: i64 = parts.next()?.parse().ok()?;
    let mut hms = parts.next()?.split(':');
    let hour: i64 = hms.next()?.parse().ok()?;
    let minute: i64 = hms.next()?.parse().ok()?;
    let second: i64 = hms.next()?.parse().ok()?;
    if !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some((days * 86_400 + hour * 3600 + minute * 60 + second) as u64)
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CarrierIdentity {
    #[serde(default)]
    pub imsi: String,
    #[serde(default)]
    pub iccid: String,
    #[serde(default)]
    pub gid1: String,
    #[serde(default)]
    pub gid2: String,
    #[serde(default)]
    pub spn: String,
    #[serde(default)]
    pub mnc_length: Option<u8>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CarrierResolution {
    #[serde(default)]
    pub plmn: String,
    #[serde(default)]
    pub mcc: String,
    #[serde(default)]
    pub mnc: String,
    #[serde(default)]
    pub profile_id: String,
    #[serde(default)]
    pub profile_name: String,
    #[serde(default)]
    pub iso: String,
    #[serde(default)]
    pub apn: String,
    #[serde(default)]
    pub epdg: String,
    #[serde(default)]
    pub epdg_fallbacks: Vec<String>,
    #[serde(default)]
    pub imsi_override: String,
    /// `repository`, `cache` or `standard`
    #[serde(default)]
    pub source: String,
    /// `accelerator`, `primary`, `cache` or `generated`
    #[serde(default)]
    pub fetched_via: String,
    #[serde(default)]
    pub selector_path: String,
    #[serde(default)]
    pub profile_path: String,
    #[serde(default)]
    pub note: String,
    /// E911 / carrier-entitlement metadata from the matched carrier bundle.
    #[serde(default)]
    pub entitlement_url: String,
    #[serde(default)]
    pub e911_over_itech: bool,
    #[serde(default)]
    pub wifi_calling_without_entitlement: bool,
    #[serde(default)]
    pub show_vowifi_webview: bool,
    #[serde(default)]
    pub skip_activation: bool,
    #[serde(default)]
    pub websheet_client_name: String,
    #[serde(default)]
    pub emergency_apn: String,
    #[serde(default)]
    pub identity_ready: bool,
    #[serde(default)]
    pub resolved_ts: u64,
}

impl CarrierResolution {
    fn stamp(mut self) -> Self {
        self.resolved_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self
    }
}

pub fn cache_root(cfg: &Config) -> PathBuf {
    let base = Path::new(&cfg.ims_config_path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("carrier-profiles")
}

fn resolution_path(cfg: &Config) -> PathBuf {
    cache_root(cfg).join(RESOLUTION_FILE)
}

pub fn load_resolution(cfg: &Config) -> Option<CarrierResolution> {
    fs::read_to_string(resolution_path(cfg))
        .ok()
        .and_then(|s| serde_json::from_str::<CarrierResolution>(&s).ok())
        .filter(|c| !c.plmn.is_empty() || !c.epdg.is_empty())
}

fn save_resolution(cfg: &Config, res: &CarrierResolution) -> Result<(), String> {
    let path = resolution_path(cfg);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create carrier cache dir: {}", e))?;
    }
    let data = serde_json::to_string_pretty(res).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, data).map_err(|e| format!("write carrier resolution: {}", e))?;
    fs::rename(&tmp, &path).map_err(|e| format!("replace carrier resolution: {}", e))
}

/// Read the SIM identity used by carrier selectors. Every field is best-effort:
/// a missing EF simply leaves that field empty, which makes constrained
/// selectors non-matching instead of guessing an operator.
pub fn read_identity(at: &AtClient, _cfg: &Config) -> CarrierIdentity {
    let mut identity = CarrierIdentity {
        iccid: nv_get("sim_iccid").unwrap_or_default().trim().to_string(),
        ..CarrierIdentity::default()
    };
    let session = match at.session() {
        Ok(session) => session,
        Err(_) => {
            identity.imsi = nv_get("sim_imsi").unwrap_or_default().trim().to_string();
            return identity;
        }
    };
    identity.imsi = parse_imsi(&session.exec("AT+CIMI", 2500).unwrap_or_default());
    if identity.imsi.is_empty() {
        identity.imsi = nv_get("sim_imsi").unwrap_or_default().trim().to_string();
    }
    identity.gid1 = read_ef(&session, 0x6F3E, 2);
    identity.gid2 = read_ef(&session, 0x6F3F, 2);
    identity.spn = read_spn(&session);
    identity.mnc_length = read_mnc_length(&session);
    identity
}

fn parse_imsi(response: &str) -> String {
    for line in response.lines() {
        let line = line.trim().trim_start_matches("+CIMI:").trim();
        let digits: String = line.chars().filter(|c| c.is_ascii_digit()).collect();
        if (14..=16).contains(&digits.len()) {
            return digits;
        }
    }
    String::new()
}

fn read_ef(session: &crate::at::AtSession<'_>, file_id: u16, len: usize) -> String {
    let cmd = format!("AT+CRSM=176,{},0,0,{}", file_id, len);
    let Ok(resp) = session.exec(&cmd, 2000) else {
        return String::new();
    };
    parse_crsm_hex(&resp)
}

fn parse_crsm_hex(response: &str) -> String {
    let Some(pos) = response.find("+CRSM:") else {
        return String::new();
    };
    let line = response[pos + 6..].lines().next().unwrap_or("").trim();
    let fields: Vec<&str> = line.split(',').collect();
    if fields.len() < 3 || fields[0].trim() != "144" {
        return String::new();
    }
    let data = fields[1..].join(",");
    let data = data.split(',').nth(1).unwrap_or("").trim();
    let hex: String = data
        .trim_matches('"')
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect();
    if !hex.len().is_multiple_of(2) || hex.is_empty() {
        return String::new();
    }
    hex.to_ascii_uppercase()
}

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i + 1 < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16);
        let lo = (bytes[i + 1] as char).to_digit(16);
        if let (Some(hi), Some(lo)) = (hi, lo) {
            out.push(((hi << 4) | lo) as u8);
        }
        i += 2;
    }
    out
}

fn read_spn(session: &crate::at::AtSession<'_>) -> String {
    let hex = read_ef(session, 0x6F46, 18);
    if hex.is_empty() {
        return String::new();
    }
    let bytes = hex_to_bytes(&hex);
    if bytes.len() < 2 {
        return String::new();
    }
    let mut payload = &bytes[1..];
    while payload.last() == Some(&0xFF) {
        payload = &payload[..payload.len() - 1];
    }
    if payload.is_empty() {
        return String::new();
    }
    if payload[0] == 0x80 {
        let rest = &payload[1..];
        if !rest.len().is_multiple_of(2) {
            return String::new();
        }
        let units: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| u16::from_be_bytes(*p))
            .collect();
        String::from_utf16_lossy(&units).trim().to_string()
    } else {
        String::from_utf8_lossy(payload)
            .trim_matches(|c: char| c == '\0' || c == ' ')
            .to_string()
    }
}

fn read_mnc_length(session: &crate::at::AtSession<'_>) -> Option<u8> {
    let hex = read_ef(session, 0x6FAD, 4);
    if hex.len() < 8 {
        return None;
    }
    let bytes = hex_to_bytes(&hex);
    let len = bytes.get(3).map(|b| b & 0x0F)?;
    if len == 2 || len == 3 {
        Some(len)
    } else {
        None
    }
}

/// Candidate PLMN strings in the order the SIM states its MNC width first.
pub fn plmn_candidates(identity: &CarrierIdentity) -> Vec<String> {
    if identity.imsi.len() < 5 || !identity.imsi[..3].bytes().all(|b| b.is_ascii_digit()) {
        return Vec::new();
    }
    let mcc = &identity.imsi[..3];
    let two = identity.imsi.get(3..5).map(|mnc| format!("{mcc}{mnc}"));
    let three = identity.imsi.get(3..6).map(|mnc| format!("{mcc}{mnc}"));
    let mut out = Vec::new();
    let order = match identity.mnc_length {
        Some(3) => [three, two],
        _ => [two, three],
    };
    for candidate in order.into_iter().flatten() {
        if !out.contains(&candidate) {
            out.push(candidate);
        }
    }
    out
}

fn default_plmn(identity: &CarrierIdentity) -> Option<(String, String, String)> {
    if identity.imsi.len() < 5 {
        return None;
    }
    let mcc = identity.imsi[..3].to_string();
    let width = identity.mnc_length.unwrap_or(2) as usize;
    let mnc = identity.imsi.get(3..3 + width)?.to_string();
    Some((format!("{mcc}{mnc}"), mcc, mnc))
}

#[derive(Debug, Deserialize)]
struct Manifest {
    version: u32,
    plmn: String,
    profiles: Vec<ManifestProfile>,
}

#[derive(Debug, Deserialize)]
struct ManifestProfile {
    id: String,
    path: String,
    #[serde(default)]
    generic: bool,
    #[serde(default)]
    selectors: Vec<Selector>,
}

#[derive(Debug, Deserialize)]
struct Selector {
    #[serde(default, deserialize_with = "de_opt_scalar")]
    raw: Option<String>,
    #[serde(default, deserialize_with = "de_opt_scalar")]
    carrier_name: Option<String>,
    #[serde(default, deserialize_with = "de_opt_scalar")]
    iso: Option<String>,
    #[serde(default, deserialize_with = "de_opt_scalar")]
    vowifi_imsi: Option<String>,
    #[serde(default)]
    conditions: Vec<Condition>,
}

#[derive(Debug, Deserialize)]
struct Condition {
    field: String,
    #[serde(rename = "match")]
    kind: String,
    #[serde(deserialize_with = "de_scalar")]
    value: String,
}

fn scalar_string(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn de_scalar<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let value = Value::deserialize(deserializer)?;
    scalar_string(&value)
        .ok_or_else(|| serde::de::Error::custom("selector condition value must be a scalar"))
}

fn de_opt_scalar<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    let value = Option::<Value>::deserialize(deserializer)?;
    Ok(value.as_ref().and_then(scalar_string))
}

#[derive(Debug, Clone)]
struct Selected {
    id: String,
    path: String,
    selector: Option<String>,
    vowifi_imsi: Option<String>,
    carrier_name: Option<String>,
    iso: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Score {
    exact: usize,
    prefix_length: usize,
    conditions: usize,
}

fn select_profile(
    manifest_bytes: &[u8],
    plmn: &str,
    identity: &CarrierIdentity,
) -> Result<Selected, String> {
    let manifest: Manifest = serde_yaml_ng::from_slice(manifest_bytes)
        .map_err(|e| format!("selector YAML 解析失败: {}", e))?;
    if manifest.version != 2 || manifest.plmn != plmn {
        return Err(format!("selector 与 PLMN {} 不匹配", plmn));
    }
    let mut matches: Vec<(Score, &ManifestProfile, &Selector)> = Vec::new();
    for profile in &manifest.profiles {
        for selector in &profile.selectors {
            if selector.conditions.is_empty() {
                continue;
            }
            if let Some(score) = selector_score(selector, identity) {
                matches.push((score, profile, selector));
            }
        }
    }
    if let Some(best) = matches.iter().map(|m| m.0).max() {
        let winners: Vec<_> = matches.iter().filter(|m| m.0 == best).collect();
        let first = winners
            .first()
            .ok_or_else(|| "没有匹配的运营商配置".to_string())?;
        if winners.iter().any(|m| m.1.id != first.1.id) {
            return Err("多个运营商配置同等匹配，无法确定".into());
        }
        return validate_selection(first.1, Some(first.2));
    }
    let fallbacks: Vec<&ManifestProfile> = manifest
        .profiles
        .iter()
        .filter(|p| p.generic || p.selectors.iter().any(|s| s.conditions.is_empty()))
        .collect();
    match fallbacks.as_slice() {
        [profile] => validate_selection(
            profile,
            profile.selectors.iter().find(|s| s.conditions.is_empty()),
        ),
        [] => Err(format!("PLMN {} 没有唯一匹配的运营商配置", plmn)),
        _ => Err(format!("PLMN {} 存在多个通用配置", plmn)),
    }
}

fn validate_selection(
    profile: &ManifestProfile,
    selector: Option<&Selector>,
) -> Result<Selected, String> {
    if profile.id.is_empty()
        || !profile.path.starts_with("profiles/")
        || !profile.path.ends_with(".yaml")
        || profile.path.contains("..")
        || profile.path.contains('\\')
    {
        return Err("selector 指向了不安全的配置路径".into());
    }
    Ok(Selected {
        id: profile.id.clone(),
        path: profile.path.clone(),
        selector: selector
            .and_then(|s| s.raw.clone())
            .filter(|raw| !raw.is_empty()),
        vowifi_imsi: selector.and_then(|s| s.vowifi_imsi.clone()),
        carrier_name: selector
            .and_then(|s| s.carrier_name.clone())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        iso: selector
            .and_then(|s| s.iso.clone())
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty()),
    })
}

fn selector_score(selector: &Selector, identity: &CarrierIdentity) -> Option<Score> {
    let mut score = Score {
        exact: 0,
        prefix_length: 0,
        conditions: selector.conditions.len(),
    };
    for condition in &selector.conditions {
        let actual = match condition.field.as_str() {
            "gid1" => identity.gid1.as_str(),
            "gid2" => identity.gid2.as_str(),
            "iccid" => identity.iccid.as_str(),
            "imsi" => identity.imsi.as_str(),
            "spn" => identity.spn.as_str(),
            _ => return None,
        };
        if actual.is_empty() {
            return None;
        }
        match condition.kind.as_str() {
            "prefix" => {
                if !actual
                    .to_ascii_lowercase()
                    .starts_with(&condition.value.to_ascii_lowercase())
                {
                    return None;
                }
                score.prefix_length = score.prefix_length.max(condition.value.len());
            }
            "exact" => {
                if !actual.eq_ignore_ascii_case(&condition.value) {
                    return None;
                }
                score.exact += 1;
            }
            "exact_casefold" => {
                if actual.to_lowercase() != condition.value.to_lowercase() {
                    return None;
                }
            }
            _ => return None,
        }
    }
    Some(score)
}

fn value_at<'a>(root: &'a Value, path: &[&str]) -> Option<&'a Value> {
    let mut current = root;
    for key in path {
        current = current
            .as_mapping()?
            .get(Value::String((*key).to_owned()))?;
    }
    Some(current)
}

fn mapping_lookup<'a>(root: &'a Value, key: &str, lookup: &str) -> Option<&'a Value> {
    value_at(root, &[key])?
        .as_mapping()?
        .get(Value::String(lookup.to_owned()))
}

fn string_at(value: &Value, path: &[&str]) -> Option<String> {
    value_at(value, path).and_then(scalar_string)
}

fn strings_at(value: &Value, path: &[&str]) -> Vec<String> {
    value_at(value, path)
        .and_then(Value::as_sequence)
        .map(|list| list.iter().filter_map(scalar_string).collect())
        .unwrap_or_default()
}

fn merge(target: &mut Value, source: &Value) {
    match (target, source) {
        (Value::Mapping(target), Value::Mapping(source)) => {
            for (key, value) in source {
                if let Some(existing) = target.get_mut(key) {
                    merge(existing, value);
                } else {
                    target.insert(key.clone(), value.clone());
                }
            }
        }
        (target, source) => *target = source.clone(),
    }
}

fn expand_plmn_tokens(value: &str, mcc: &str, mnc: &str) -> String {
    let padded = format!("{:0>3}", mnc);
    value
        .replace("$mcc", mcc)
        .replace("$MCC", mcc)
        .replace("$mnc", &padded)
        .replace("$MNC", &padded)
}

fn standard_epdg(mcc: &str, mnc: &str) -> String {
    format!("epdg.epc.mnc{:0>3}.mcc{}.pub.3gppnetwork.org", mnc, mcc)
}

struct ProfileProjection {
    apn: String,
    epdg: String,
    fallbacks: Vec<String>,
    entitlement_url: String,
    e911_over_itech: bool,
    wifi_calling_without_entitlement: bool,
    show_vowifi_webview: bool,
    skip_activation: bool,
    websheet_client_name: String,
    emergency_apn: String,
}

fn project_profile(
    profile_bytes: &[u8],
    selected: &Selected,
    plmn: &str,
) -> Result<ProfileProjection, String> {
    let (mcc, mnc) = (plmn.get(..3).unwrap_or(""), plmn.get(3..).unwrap_or(""));
    if mcc.len() != 3 || !(2..=3).contains(&mnc.len()) {
        return Err("PLMN 不合法".into());
    }
    let root: Value = serde_yaml_ng::from_slice(profile_bytes)
        .map_err(|e| format!("配置 YAML 解析失败: {}", e))?;
    let version = value_at(&root, &["version"])
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if version != 3 || string_at(&root, &["kind"]).as_deref() != Some("carrier_bundle") {
        return Err("不支持的运营商配置版本".into());
    }
    if string_at(&root, &["id"]).as_deref() != Some(selected.id.as_str()) {
        return Err("配置 id 与 selector 不一致".into());
    }
    let declares = strings_at(&root, &["supported_plmns"]);
    if !declares.is_empty() && !declares.iter().any(|p| p == plmn) {
        return Err(format!("配置不支持 PLMN {}", plmn));
    }
    let mut policy = Value::Mapping(Default::default());
    if let Some(common) = value_at(&root, &["common"]) {
        merge(&mut policy, common);
    }
    if let Some(override_value) = mapping_lookup(&root, "plmn_overrides", plmn) {
        merge(&mut policy, override_value);
    }
    if let Some(selector) = selected.selector.as_deref() {
        if let Some(override_value) = mapping_lookup(&root, "selector_overrides", selector) {
            merge(&mut policy, override_value);
        }
    }
    if value_at(&policy, &["ims"]).is_none() {
        if let Some(root_ims) = value_at(&root, &["ims"]) {
            merge(&mut policy, &{
                let mut wrapper = serde_yaml_ng::Mapping::new();
                wrapper.insert(Value::String("ims".into()), root_ims.clone());
                Value::Mapping(wrapper)
            });
        }
    }
    let ims = value_at(&policy, &["ims"]).ok_or_else(|| "配置没有 ims 段".to_string())?;
    let apn = string_at(ims, &["apn"])
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "ims".to_string());
    let declared = string_at(ims, &["epdg", "address"])
        .map(|s| expand_plmn_tokens(s.trim(), mcc, mnc))
        .filter(|s| !s.is_empty());
    let standard = standard_epdg(mcc, mnc);
    let epdg = declared.clone().unwrap_or_else(|| standard.clone());
    let mut fallbacks = Vec::new();
    for value in strings_at(ims, &["epdg", "fallback_addresses"]) {
        let expanded = expand_plmn_tokens(value.trim(), mcc, mnc);
        if !expanded.is_empty() && expanded != epdg && !fallbacks.contains(&expanded) {
            fallbacks.push(expanded);
        }
    }
    if epdg != standard && !fallbacks.contains(&standard) {
        fallbacks.push(standard);
    }
    let entitlement_url = string_at(&policy, &["entitlement", "entitlement_url"])
        .or_else(|| string_at(&root, &["entitlement", "entitlement_url"]))
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let show_vowifi_webview = bool_at(&policy, &["entitlement", "show_vowifi_webview"])
        .unwrap_or(!entitlement_url.is_empty());
    Ok(ProfileProjection {
        apn,
        epdg,
        fallbacks,
        entitlement_url,
        e911_over_itech: bool_at(&policy, &["e911", "over_itech_supported"]).unwrap_or(false),
        wifi_calling_without_entitlement: bool_at(
            &policy,
            &["e911", "wifi_calling_without_entitlement"],
        )
        .unwrap_or(false),
        show_vowifi_webview,
        skip_activation: bool_at(&policy, &["entitlement", "skip_activation"]).unwrap_or(false),
        websheet_client_name: string_at(&policy, &["entitlement", "websheet_client_name"])
            .unwrap_or_default(),
        emergency_apn: string_at(&policy, &["ims", "emergency", "apn"]).unwrap_or_default(),
    })
}

fn bool_at(value: &Value, path: &[&str]) -> Option<bool> {
    match value_at(value, path)? {
        Value::Bool(flag) => Some(*flag),
        Value::String(text) => match text.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Some(true),
            "false" | "0" | "no" => Some(false),
            _ => None,
        },
        Value::Number(number) => number.as_u64().map(|n| n != 0),
        _ => None,
    }
}

fn materialize_vowifi_imsi(template: &str, iccid: &str) -> Option<String> {
    let start = template.find("${iccid[")?;
    let prefix = &template[..start];
    let rest = &template[start + "${iccid[".len()..];
    let close = rest.find("]}")?;
    let range = &rest[..close];
    if !rest[close + 2..].is_empty()
        || !(prefix.len() == 5 || prefix.len() == 6)
        || !prefix.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let (a, b) = range.split_once(':')?;
    let (a, b): (usize, usize) = (a.parse().ok()?, b.parse().ok()?);
    if a >= b || b > iccid.len() || !iccid.is_ascii() {
        return None;
    }
    Some(format!("{}{}", prefix, &iccid[a..b]))
}

fn pad_mnc(mnc: &str) -> String {
    if mnc.len() == 2 {
        format!("0{}", mnc)
    } else {
        mnc.to_string()
    }
}

fn standard_resolution(identity: &CarrierIdentity, note: String) -> CarrierResolution {
    match default_plmn(identity) {
        Some((plmn, mcc, mnc)) => {
            let engine_mnc = pad_mnc(&mnc);
            CarrierResolution {
                apn: "ims".into(),
                epdg: standard_epdg(&mcc, &engine_mnc),
                profile_id: "standard".into(),
                profile_name: "标准 3GPP".into(),
                source: "standard".into(),
                fetched_via: "generated".into(),
                plmn,
                mcc,
                mnc: engine_mnc,
                note,
                ..CarrierResolution::default()
            }
            .stamp()
        }
        None => CarrierResolution {
            apn: "ims".into(),
            profile_id: "standard".into(),
            profile_name: "标准 3GPP".into(),
            source: "standard".into(),
            fetched_via: "generated".into(),
            note,
            ..CarrierResolution::default()
        }
        .stamp(),
    }
}

fn cache_path(cfg: &Config, relative: &str) -> PathBuf {
    cache_root(cfg).join("cache").join(relative)
}

fn read_cached(cfg: &Config, relative: &str) -> Option<Vec<u8>> {
    let bytes = fs::read(cache_path(cfg, relative)).ok()?;
    if bytes.is_empty() {
        None
    } else {
        Some(bytes)
    }
}

fn write_cached(cfg: &Config, relative: &str, bytes: &[u8]) {
    let path = cache_path(cfg, relative);
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let tmp = path.with_extension("tmp");
    if fs::write(&tmp, bytes).is_ok() {
        let _ = fs::rename(&tmp, &path);
    }
}

fn valid_relative(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.contains("..")
        && !path.contains('\\')
        && (path.starts_with("selectors/") || path.starts_with("profiles/"))
        && path.ends_with(".yaml")
}

async fn fetch_url(relative: &str, url: &str, limit: usize) -> Result<Vec<u8>, String> {
    let response = http_client::request(
        "GET",
        url,
        &[
            ("Accept", "application/yaml,text/yaml,text/plain"),
            ("User-Agent", "simctl-carrier/1"),
        ],
        None,
        None,
        false,
    )
    .await
    .map_err(|e| format!("{}: {}", relative, e))?;
    if response.status != 200 {
        return Err(format!("{}: HTTP {}", relative, response.status));
    }
    let bytes = response.body.into_bytes();
    if bytes.len() > limit {
        return Err(format!("{}: 响应过大 ({} 字节)", relative, bytes.len()));
    }
    Ok(bytes)
}

/// Fetch a repository document: GitHub accelerator first (the origin raw host
/// is frequently unreachable), then the origin itself, then the last-known-good
/// cache. The returned string names the route that supplied the bytes.
async fn load_document(
    cfg: &Config,
    relative: &str,
    limit: usize,
) -> Result<(Vec<u8>, String), String> {
    if !valid_relative(relative) {
        return Err(format!("非法的仓库路径: {}", relative));
    }
    let official = format!("{REPOSITORY_ROOT}/{relative}");
    let accelerated = format!("{ACCELERATOR_PREFIX}{official}");
    let mut errors = Vec::new();
    match fetch_url(relative, &accelerated, limit).await {
        Ok(bytes) => {
            write_cached(cfg, relative, &bytes);
            return Ok((bytes, "accelerator".into()));
        }
        Err(e) => errors.push(format!("accelerator={}", e)),
    }
    match fetch_url(relative, &official, limit).await {
        Ok(bytes) => {
            write_cached(cfg, relative, &bytes);
            return Ok((bytes, "primary".into()));
        }
        Err(e) => errors.push(format!("primary={}", e)),
    }
    if let Some(bytes) = read_cached(cfg, relative) {
        return Ok((bytes, "cache".into()));
    }
    Err(errors.join("; "))
}

/// Resolve the carrier profile from the repository (accelerator-first) and
/// persist the snapshot. Falls back to the standard 3GPP profile when the
/// catalog has no unique match; transport errors that leave no cache either
/// also return a standard snapshot with the failure recorded in `note`.
pub async fn refresh(
    cfg: &Config,
    identity: &CarrierIdentity,
) -> Result<CarrierResolution, String> {
    if identity.imsi.len() < 5 {
        return Err("无法读取 SIM IMSI，运营商配置未更新".into());
    }
    match calibrate_clock_if_needed().await {
        Ok(true) => eprintln!("[simctl carrier] system clock calibrated to {}", unix_now()),
        Ok(false) => {}
        Err(e) => {
            let resolution = standard_resolution(identity, e);
            save_resolution(cfg, &resolution)?;
            return Ok(resolution);
        }
    }
    let mut notes: Vec<String> = Vec::new();
    for plmn in plmn_candidates(identity) {
        let selector_path = format!("selectors/{}.yaml", plmn);
        let (selector_bytes, selector_via) =
            match load_document(cfg, &selector_path, MAX_SELECTOR_BYTES).await {
                Ok(value) => value,
                Err(e) => {
                    notes.push(format!("{}: {}", selector_path, e));
                    continue;
                }
            };
        let selected = match select_profile(&selector_bytes, &plmn, identity) {
            Ok(selected) => selected,
            Err(e) => {
                notes.push(format!("{}: {}", selector_path, e));
                continue;
            }
        };
        let (profile_bytes, profile_via) =
            match load_document(cfg, &selected.path, MAX_PROFILE_BYTES).await {
                Ok(value) => value,
                Err(e) => {
                    notes.push(format!("{}: {}", selected.path, e));
                    continue;
                }
            };
        let projection = match project_profile(&profile_bytes, &selected, &plmn) {
            Ok(projection) => projection,
            Err(e) => {
                notes.push(format!("{}: {}", selected.path, e));
                continue;
            }
        };
        let mcc = plmn[..3].to_string();
        let mut mnc = plmn[3..].to_string();
        let mut imsi_override = String::new();
        let mut note = String::new();
        if let Some(template) = selected.vowifi_imsi.as_deref() {
            match materialize_vowifi_imsi(template, &identity.iccid) {
                Some(imsi) if imsi.len() >= 5 => {
                    mnc = imsi[3..].to_string();
                    imsi_override = imsi;
                }
                _ => note = "VoWiFi IMSI 模板无效，忽略".into(),
            }
        }
        // The engine's EAP/IKE realm uses the three-digit MNC form
        // (`mnc024.mcc530`), while `plmn` keeps the catalog's own width.
        let engine_mnc = pad_mnc(&mnc);
        let source = if selector_via == "cache" || profile_via == "cache" {
            "cache"
        } else {
            "repository"
        };
        let fetched_via = match (selector_via.as_str(), profile_via.as_str()) {
            ("accelerator", "accelerator") => "accelerator",
            ("primary", "primary") => "primary",
            ("cache", "cache") => "cache",
            ("accelerator", "primary") | ("primary", "accelerator") => "accelerator+primary",
            _ => "cache",
        };
        let resolution = CarrierResolution {
            plmn,
            mcc,
            mnc: engine_mnc,
            profile_id: selected.id,
            profile_name: selected
                .carrier_name
                .clone()
                .unwrap_or_else(|| "运营商配置".into()),
            iso: selected.iso.clone().unwrap_or_default(),
            apn: projection.apn,
            epdg: projection.epdg,
            epdg_fallbacks: projection.fallbacks,
            imsi_override,
            source: source.into(),
            fetched_via: fetched_via.into(),
            selector_path,
            profile_path: selected.path,
            entitlement_url: projection.entitlement_url,
            e911_over_itech: projection.e911_over_itech,
            wifi_calling_without_entitlement: projection.wifi_calling_without_entitlement,
            show_vowifi_webview: projection.show_vowifi_webview,
            skip_activation: projection.skip_activation,
            websheet_client_name: projection.websheet_client_name,
            emergency_apn: projection.emergency_apn,
            identity_ready: !identity.imsi.trim().is_empty() && !identity.iccid.trim().is_empty(),
            note,
            resolved_ts: 0,
        }
        .stamp();
        save_resolution(cfg, &resolution)?;
        return Ok(resolution);
    }
    let note = if notes.is_empty() {
        "仓库中没有匹配的运营商配置".into()
    } else {
        notes.join("; ")
    };
    let resolution = standard_resolution(identity, note);
    save_resolution(cfg, &resolution)?;
    Ok(resolution)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MANIFEST_53024: &str = r#"
version: 2
plmn: "53024"
profiles:
    - id: apple_2degrees_nz
      path: profiles/2degrees_nz.yaml
      generic: true
      selectors:
        - raw: "53024"
          carrier_name: 2degrees
          iso: NZ
"#;

    const MANIFEST_310280: &str = r#"
version: 2
plmn: "310280"
profiles:
    - id: apple_att_mvno_us
      path: profiles/att_mvno_us.yaml
      selectors:
        - raw: 310280_GID1-20FF
          carrier_name: ATT MVNO US
          iso: US
          conditions:
            - field: gid1
              match: prefix
              value: 20FF
    - id: apple_att_us
      path: profiles/att_us.yaml
      selectors:
        - raw: 310280_GID1-FFFF
          carrier_name: AT&T
          iso: US
          conditions:
            - field: gid1
              match: prefix
              value: FFFF
"#;

    const PROFILE_2DEGREES: &str = r#"
version: 3
kind: carrier_bundle
id: apple_2degrees_nz
supported_plmns:
    - "53024"
plmn_overrides:
    "53024":
        ims:
            apn: ims
            epdg:
                address: epdg.ims.2degrees.net.nz
"#;

    const PROFILE_ATT: &str = r#"
version: 3
kind: carrier_bundle
id: apple_att_mvno_us
supported_plmns:
    - "310280"
common:
    ims:
        apn: ims
        epdg:
            address: epdg.epc.att.net
"#;

    #[test]
    fn selects_generic_profile_by_plmn() {
        let identity = CarrierIdentity {
            imsi: "530240000000000".into(),
            ..CarrierIdentity::default()
        };
        let selected = select_profile(MANIFEST_53024.as_bytes(), "53024", &identity).unwrap();
        assert_eq!(selected.id, "apple_2degrees_nz");
        assert_eq!(selected.carrier_name.as_deref(), Some("2degrees"));
        assert_eq!(selected.iso.as_deref(), Some("NZ"));
    }

    #[test]
    fn selects_mvno_by_gid1_and_prefers_exact_prefix() {
        let identity = CarrierIdentity {
            imsi: "310280273483471".into(),
            gid1: "20FF".into(),
            ..CarrierIdentity::default()
        };
        let selected = select_profile(MANIFEST_310280.as_bytes(), "310280", &identity).unwrap();
        assert_eq!(selected.id, "apple_att_mvno_us");
        assert_eq!(selected.selector.as_deref(), Some("310280_GID1-20FF"));
        let missing = CarrierIdentity {
            imsi: "310280273483471".into(),
            ..CarrierIdentity::default()
        };
        assert!(select_profile(MANIFEST_310280.as_bytes(), "310280", &missing).is_err());
    }

    #[test]
    fn projects_apn_epdg_and_fallbacks() {
        let selected = Selected {
            id: "apple_2degrees_nz".into(),
            path: "profiles/2degrees_nz.yaml".into(),
            selector: Some("53024".into()),
            vowifi_imsi: None,
            carrier_name: Some("2degrees".into()),
            iso: Some("NZ".into()),
        };
        let p = project_profile(PROFILE_2DEGREES.as_bytes(), &selected, "53024").unwrap();
        assert_eq!(p.apn, "ims");
        assert_eq!(p.epdg, "epdg.ims.2degrees.net.nz");
        assert_eq!(p.fallbacks[0], "epdg.epc.mnc024.mcc530.pub.3gppnetwork.org");

        let selected_att = Selected {
            id: "apple_att_mvno_us".into(),
            path: "profiles/att_mvno_us.yaml".into(),
            selector: Some("310280_GID1-20FF".into()),
            vowifi_imsi: None,
            carrier_name: None,
            iso: None,
        };
        let p = project_profile(PROFILE_ATT.as_bytes(), &selected_att, "310280").unwrap();
        assert_eq!(p.epdg, "epdg.epc.att.net");
        assert_eq!(p.apn, "ims");
        assert_eq!(
            p.fallbacks,
            vec!["epdg.epc.mnc280.mcc310.pub.3gppnetwork.org"]
        );
    }

    #[test]
    fn parses_http_date_to_unix_seconds() {
        assert_eq!(parse_http_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(
            parse_http_date("Wed, 30 Dec 2026 04:03:47 GMT"),
            Some(1_798_603_427)
        );
        assert_eq!(parse_http_date("not a date"), None);
    }

    #[test]
    fn plmn_candidates_follow_mnc_length_and_alternate() {
        let mut identity = CarrierIdentity {
            imsi: "310280273483471".into(),
            mnc_length: Some(3),
            ..CarrierIdentity::default()
        };
        assert_eq!(plmn_candidates(&identity), vec!["310280", "31028"]);
        identity.mnc_length = Some(2);
        assert_eq!(plmn_candidates(&identity), vec!["31028", "310280"]);
        let standard = standard_resolution(&identity, "test".into());
        assert_eq!(standard.mcc, "310");
        assert_eq!(standard.mnc, "028");
        assert_eq!(standard.apn, "ims");
    }

    #[test]
    fn crsm_hex_parsing_and_spn_decode() {
        assert_eq!(parse_crsm_hex("+CRSM: 144,0,20FF\r\n\r\nOK"), "20FF");
        assert_eq!(parse_crsm_hex("+CRSM: 144,0,\"A0B1\""), "A0B1");
        assert_eq!(parse_crsm_hex("+CME ERROR: 15"), "");
        assert_eq!(
            decode_spn_bytes(&hex_to_bytes("00466F6F20426172FFFFFFFF")),
            "Foo Bar"
        );
        assert_eq!(decode_spn_bytes(&hex_to_bytes("008000410042")), "AB");
    }

    fn decode_spn_bytes(bytes: &[u8]) -> String {
        let mut payload = &bytes[1..];
        while payload.last() == Some(&0xFF) {
            payload = &payload[..payload.len() - 1];
        }
        if payload.first() == Some(&0x80) {
            let rest = &payload[1..];
            let units: Vec<u16> = rest
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| u16::from_be_bytes(*p))
                .collect();
            String::from_utf16_lossy(&units).trim().to_string()
        } else {
            String::from_utf8_lossy(payload).trim().to_string()
        }
    }

    #[tokio::test]
    #[ignore]
    async fn live_repository_resolution_uses_accelerator() {
        let dir = std::path::PathBuf::from("/tmp/simctl-carrier-live-test");
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        let cfg = Config {
            ims_config_path: dir.join("simctl_ims.json").to_string_lossy().into(),
            ..Config::default()
        };
        let identity = CarrierIdentity {
            imsi: "310280273483471".into(),
            iccid: "89014100000000000000".into(),
            gid1: "20FF".into(),
            gid2: "FFFF".into(),
            mnc_length: Some(3),
            ..CarrierIdentity::default()
        };
        let resolution = refresh(&cfg, &identity).await.unwrap();
        eprintln!("att resolution: {:?}", resolution);
        assert_eq!(resolution.plmn, "310280");
        assert_eq!(resolution.mcc, "310");
        assert_eq!(resolution.mnc, "280");
        assert_eq!(resolution.apn, "ims");
        assert_eq!(resolution.epdg, "epdg.epc.att.net");
        assert_eq!(resolution.source, "repository");
        assert_eq!(resolution.fetched_via, "accelerator");

        let identity_nz = CarrierIdentity {
            imsi: "530240000000000".into(),
            iccid: "89650000000000000000".into(),
            mnc_length: Some(2),
            ..CarrierIdentity::default()
        };
        let resolution_nz = refresh(&cfg, &identity_nz).await.unwrap();
        eprintln!("nz resolution: {:?}", resolution_nz);
        assert_eq!(resolution_nz.plmn, "53024");
        assert_eq!(resolution_nz.mnc, "024");
        assert_eq!(resolution_nz.profile_id, "apple_2degrees_nz");
        assert_eq!(resolution_nz.epdg, "epdg.ims.2degrees.net.nz");
    }

    #[test]
    fn vowifi_imsi_template_and_validation() {
        assert_eq!(
            materialize_vowifi_imsi("23487${iccid[9:19]}", "8944000000000000000"),
            Some("234870000000000".into())
        );
        assert_eq!(materialize_vowifi_imsi("bad${iccid[9:19]}", "8944"), None);
        assert!(valid_relative("selectors/53024.yaml"));
        assert!(!valid_relative("../profiles/x.yaml"));
        assert!(!valid_relative("index.yaml"));
    }
}
