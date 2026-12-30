//! Notification center: multiple channels, event subscriptions, retryable
//! delivery and optional upstream proxy support.
//!
//! Channel types: Feishu/Lark, Bark, Telegram Bot, WeCom bot, DingTalk, PushPlus
//! and a generic JSON webhook. HTTPS uses the bundled Mozilla root store unless
//! a channel explicitly opts in to invalid certificates.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::mpsc;

use crate::calls::CallRecord;
use crate::config::Config;
use crate::http_client;
use crate::proxy::{self, ProxyEntry};
use crate::sms::{self, SmsMessage};

pub const EVENT_SMS: &str = "sms";
pub const EVENT_OTP: &str = "otp";
pub const EVENT_CALL: &str = "call";
pub const EVENT_IMS: &str = "ims";
pub const EVENT_REPEATER: &str = "repeater";
pub const EVENT_TEST: &str = "test";

pub const ALL_EVENTS: &[&str] = &[EVENT_SMS, EVENT_OTP, EVENT_CALL, EVENT_IMS, EVENT_REPEATER];

fn default_events() -> Vec<String> {
    vec![EVENT_SMS.into()]
}

fn default_channel() -> String {
    "feishu".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotifyChannel {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_channel")]
    pub channel: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub title_prefix: String,
    #[serde(default = "default_events")]
    pub events: Vec<String>,
    #[serde(default)]
    pub proxy_id: String,
    #[serde(default)]
    pub allow_invalid_certs: bool,
}

impl Default for NotifyChannel {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            channel: default_channel(),
            enabled: false,
            url: String::new(),
            token: String::new(),
            target: String::new(),
            title_prefix: "[SimCtl]".into(),
            events: default_events(),
            proxy_id: String::new(),
            allow_invalid_certs: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct NotifyConfig {
    #[serde(default)]
    pub channels: Vec<NotifyChannel>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotifyEvent {
    pub kind: String,
    pub title: String,
    pub body: String,
    #[serde(default)]
    pub sms: Option<SmsMessage>,
    #[serde(default)]
    pub call: Option<CallRecord>,
}

impl NotifyEvent {
    pub fn test() -> Self {
        Self {
            kind: EVENT_TEST.into(),
            title: "SimCtl 测试通知".into(),
            body: "这是一条来自 SimCtl 的测试通知。\n验证码: 123456".into(),
            sms: None,
            call: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct DeliveryRecord {
    pub ts: u64,
    pub channel_id: String,
    pub channel_name: String,
    pub event: String,
    pub ok: bool,
    pub error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ChannelStatus {
    pub id: String,
    pub name: String,
    pub channel: String,
    pub enabled: bool,
    pub delivered: u64,
    pub failed: u64,
    pub last_error: String,
    pub last_ts: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct NotifyStatus {
    pub channels: Vec<ChannelStatus>,
    pub recent: Vec<DeliveryRecord>,
}

#[derive(Default)]
struct StatusInner {
    counts: BTreeMap<String, (u64, u64, String, u64)>,
    recent: Vec<DeliveryRecord>,
}

fn status_inner() -> &'static Mutex<StatusInner> {
    static STATUS: OnceLock<Mutex<StatusInner>> = OnceLock::new();
    STATUS.get_or_init(|| Mutex::new(StatusInner::default()))
}

pub fn status_snapshot(cfg: &Config) -> NotifyStatus {
    let nc = load_config(cfg);
    let inner = status_inner().lock().unwrap();
    let channels = nc
        .channels
        .iter()
        .map(|ch| {
            let (delivered, failed, last_error, last_ts) = inner
                .counts
                .get(&ch.id)
                .cloned()
                .unwrap_or((0, 0, String::new(), 0));
            ChannelStatus {
                id: ch.id.clone(),
                name: ch.name.clone(),
                channel: ch.channel.clone(),
                enabled: ch.enabled,
                delivered,
                failed,
                last_error,
                last_ts,
            }
        })
        .collect();
    NotifyStatus {
        channels,
        recent: inner.recent.clone(),
    }
}

fn record_delivery(ch: &NotifyChannel, event_kind: &str, ok: bool, error: &str) {
    let ts = unix_ts();
    let mut inner = status_inner().lock().unwrap();
    let entry = inner.counts.entry(ch.id.clone()).or_default();
    if ok {
        entry.0 = entry.0.saturating_add(1);
        entry.2.clear();
    } else {
        entry.1 = entry.1.saturating_add(1);
        entry.2 = error.to_string();
    }
    entry.3 = ts;
    inner.recent.push(DeliveryRecord {
        ts,
        channel_id: ch.id.clone(),
        channel_name: if ch.name.trim().is_empty() {
            ch.id.clone()
        } else {
            ch.name.clone()
        },
        event: event_kind.to_string(),
        ok,
        error: if ok { String::new() } else { error.to_string() },
    });
    if inner.recent.len() > 30 {
        let excess = inner.recent.len() - 30;
        inner.recent.drain(0..excess);
    }
}

pub fn normalize_config(cfg: &Config, mut nc: NotifyConfig) -> NotifyConfig {
    let _ = cfg;
    for (idx, ch) in nc.channels.iter_mut().enumerate() {
        ch.id = ch.id.trim().to_string();
        if ch.id.is_empty() {
            ch.id = format!("ch-{}", idx + 1);
        }
        ch.name = ch.name.trim().to_string();
        ch.channel = ch.channel.trim().to_ascii_lowercase();
        ch.url = ch.url.trim().to_string();
        ch.token = ch.token.trim().to_string();
        ch.target = ch.target.trim().to_string();
        ch.title_prefix = ch.title_prefix.trim().to_string();
        ch.proxy_id = ch.proxy_id.trim().to_string();
        ch.events = ch
            .events
            .iter()
            .map(|e| e.trim().to_ascii_lowercase())
            .filter(|e| ALL_EVENTS.contains(&e.as_str()))
            .fold(Vec::new(), |mut acc, e| {
                if !acc.contains(&e) {
                    acc.push(e);
                }
                acc
            });
        if ch.events.is_empty() {
            ch.events = default_events();
        }
    }
    nc
}

pub fn validate_config(cfg: &Config, nc: &NotifyConfig) -> Result<(), String> {
    if nc.channels.len() > 32 {
        return Err("最多 32 个通知渠道".into());
    }
    let pc = proxy::load_config(cfg);
    let mut ids = std::collections::BTreeSet::new();
    for ch in &nc.channels {
        validate_channel(ch, &pc)?;
        if !ids.insert(ch.id.as_str()) {
            return Err(format!("通知渠道 id 重复: {}", ch.id));
        }
    }
    Ok(())
}

pub fn validate_channel(ch: &NotifyChannel, proxies: &proxy::ProxyConfig) -> Result<(), String> {
    if ch.id.is_empty() || ch.id.len() > 64 || ch.id.chars().any(|c| c.is_control()) {
        return Err("通知渠道 id 不合法".into());
    }
    if ch.name.chars().count() > 64 {
        return Err("通知渠道名称过长".into());
    }
    if !matches!(
        ch.channel.as_str(),
        "webhook" | "bark" | "feishu" | "telegram" | "wecom" | "dingtalk" | "pushplus"
    ) {
        return Err(format!("不支持的通知渠道类型: {}", ch.channel));
    }
    if !ch.proxy_id.is_empty() && proxy::find_proxy(proxies, &ch.proxy_id).is_none() {
        return Err(format!("通知渠道 {} 指定的代理不存在或已停用", ch.id));
    }
    if ch.url.len() > 1024 || ch.token.len() > 1024 || ch.target.len() > 256 {
        return Err("通知渠道字段过长".into());
    }
    match ch.channel.as_str() {
        "telegram" => {
            if ch.token.is_empty() || ch.target.is_empty() {
                return Err("Telegram 需要 Bot Token 和 Chat ID".into());
            }
            if !ch.url.is_empty() {
                http_client::ParsedUrl::parse(&ch.url)?;
            }
        }
        "pushplus" => {
            if ch.token.is_empty() {
                return Err("PushPlus 需要 Token".into());
            }
        }
        _ => {
            if ch.url.is_empty() {
                return Err(format!("通知渠道 {} 需要 URL", ch.id));
            }
            http_client::ParsedUrl::parse(&ch.url)?;
        }
    }
    Ok(())
}

pub fn load_config(cfg: &Config) -> NotifyConfig {
    let Ok(raw) = fs::read_to_string(&cfg.notify_config_path) else {
        return NotifyConfig::default();
    };
    let Ok(value) = serde_json::from_str::<Value>(&raw) else {
        return NotifyConfig::default();
    };
    if value.get("channels").is_some() {
        return serde_json::from_value::<NotifyConfig>(value)
            .map(|nc| normalize_config(cfg, nc))
            .unwrap_or_default();
    }
    // One-time import of the single-channel config used by upstream SimCtl.
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct LegacyNotify {
        #[serde(default)]
        enabled: bool,
        #[serde(default)]
        channel: String,
        #[serde(default)]
        url: String,
        #[serde(default)]
        token: String,
        #[serde(default)]
        target: String,
        #[serde(default)]
        title_prefix: String,
    }
    if let Ok(old) = serde_json::from_value::<LegacyNotify>(value) {
        if old.enabled || !old.url.is_empty() || !old.token.is_empty() {
            let ch = NotifyChannel {
                id: "ch-1".into(),
                name: "默认渠道".into(),
                channel: if old.channel.is_empty() {
                    "feishu".into()
                } else {
                    old.channel
                },
                enabled: old.enabled,
                url: old.url,
                token: old.token,
                target: old.target,
                title_prefix: if old.title_prefix.trim().is_empty() {
                    "[SimCtl]".into()
                } else {
                    old.title_prefix
                },
                events: default_events(),
                proxy_id: String::new(),
                allow_invalid_certs: false,
            };
            return normalize_config(cfg, NotifyConfig { channels: vec![ch] });
        }
    }
    NotifyConfig::default()
}

pub fn save_config(cfg: &Config, mut nc: NotifyConfig) -> Result<NotifyConfig, String> {
    nc = normalize_config(cfg, nc);
    validate_config(cfg, &nc)?;
    let data = serde_json::to_string_pretty(&nc).map_err(|e| e.to_string())?;
    fs::write(&cfg.notify_config_path, data).map_err(|e| format!("save notify config: {}", e))?;
    Ok(nc)
}

fn channel_proxy(cfg: &Config, ch: &NotifyChannel) -> Result<Option<ProxyEntry>, String> {
    let pc = proxy::load_config(cfg);
    if let Some(entry) = proxy::resolve_for_notification(&pc, &ch.proxy_id) {
        return Ok(Some(entry));
    }
    if !ch.proxy_id.trim().is_empty() {
        return Err(format!("代理 {} 不存在或已停用", ch.proxy_id));
    }
    if !pc.default_id.trim().is_empty() {
        return Err("默认代理不存在或已停用".to_string());
    }
    Ok(None)
}

fn render_payload(ch: &NotifyChannel, ev: &NotifyEvent) -> Result<(String, Value), String> {
    let prefix = if ch.title_prefix.trim().is_empty() {
        "[SimCtl]"
    } else {
        ch.title_prefix.trim()
    };
    let title = if ev.title.starts_with(prefix) {
        ev.title.clone()
    } else {
        format!("{} {}", prefix, ev.title)
    };
    let body_text = ev.body.trim();
    let full_text = if body_text.is_empty() {
        title.clone()
    } else {
        format!("{}\n{}", title, body_text)
    };
    match ch.channel.as_str() {
        "bark" => {
            if ch.url.trim().is_empty() {
                return Err("Bark URL 必填（例如 https://api.day.app/<key>）".into());
            }
            Ok((
                ch.url.trim().to_string(),
                json!({
                    "title": title,
                    "body": if body_text.is_empty() { title.clone() } else { body_text.to_string() },
                    "group": if ch.target.is_empty() { "SimCtl" } else { ch.target.as_str() },
                }),
            ))
        }
        "feishu" => Ok((
            ch.url.trim().to_string(),
            json!({
                "msg_type": "text",
                "content": { "text": full_text }
            }),
        )),
        "wecom" => Ok((
            ch.url.trim().to_string(),
            json!({
                "msgtype": "text",
                "text": { "content": full_text }
            }),
        )),
        "dingtalk" => Ok((
            ch.url.trim().to_string(),
            json!({
                "msgtype": "text",
                "text": { "content": full_text }
            }),
        )),
        "telegram" => {
            if ch.token.is_empty() || ch.target.is_empty() {
                return Err("Telegram Bot Token 与 Chat ID 必填".into());
            }
            let base = if ch.url.trim().is_empty() {
                "https://api.telegram.org".to_string()
            } else {
                ch.url.trim().trim_end_matches('/').to_string()
            };
            Ok((
                format!("{}/bot{}/sendMessage", base, ch.token),
                json!({
                    "chat_id": ch.target,
                    "text": full_text,
                }),
            ))
        }
        "pushplus" => {
            if ch.token.is_empty() {
                return Err("PushPlus Token 必填".into());
            }
            Ok((
                "https://www.pushplus.plus/send".to_string(),
                json!({
                    "token": ch.token,
                    "title": title,
                    "content": if body_text.is_empty() { title.clone() } else { body_text.to_string() },
                }),
            ))
        }
        _ => {
            if ch.url.trim().is_empty() {
                return Err("Webhook URL 必填".into());
            }
            let mut payload = json!({
                "source": "simctl",
                "event": ev.kind,
                "title": title,
                "body": ev.body,
            });
            if let Some(msg) = &ev.sms {
                payload["sms"] = json!(msg);
            }
            if let Some(call) = &ev.call {
                payload["call"] = json!(call);
            }
            Ok((ch.url.trim().to_string(), payload))
        }
    }
}

pub async fn deliver_channel(
    cfg: &Config,
    ch: &NotifyChannel,
    ev: &NotifyEvent,
) -> Result<String, String> {
    let pc = proxy::load_config(cfg);
    validate_channel(ch, &pc)?;
    let proxy_entry = channel_proxy(cfg, ch)?;
    let (url, payload) = render_payload(ch, ev)?;
    let result =
        http_client::post_json(&url, &payload, proxy_entry.as_ref(), ch.allow_invalid_certs)
            .await?;
    if (200..300).contains(&result.status) {
        Ok(result.status_line)
    } else {
        let body = result.body.trim();
        let detail = if body.is_empty() {
            result.status_line
        } else {
            format!(
                "{}: {}",
                result.status_line,
                body.chars().take(160).collect::<String>()
            )
        };
        Err(format!("远端返回 {}", detail))
    }
}

/// Test a single channel immediately, bypassing its enabled flag and event filter.
pub async fn test_channel(cfg: &Config, ch: &NotifyChannel) -> Result<String, String> {
    let normalized = normalize_config(
        cfg,
        NotifyConfig {
            channels: vec![ch.clone()],
        },
    );
    let mut ch = normalized.channels.into_iter().next().unwrap();
    ch.enabled = true;
    let pc = proxy::load_config(cfg);
    validate_channel(&ch, &pc)?;
    let ev = NotifyEvent::test();
    let result = deliver_channel(cfg, &ch, &ev).await;
    record_delivery(
        &ch,
        EVENT_TEST,
        result.is_ok(),
        result.as_ref().err().map(String::as_str).unwrap_or(""),
    );
    result
}

pub fn should_deliver(ch: &NotifyChannel, ev: &NotifyEvent) -> bool {
    if ch.events.iter().any(|e| e == &ev.kind) {
        return true;
    }
    if ev.kind == EVENT_SMS
        && ev.sms.as_ref().and_then(|m| m.otp.as_ref()).is_some()
        && ch.events.iter().any(|e| e == EVENT_OTP)
    {
        return true;
    }
    false
}

pub fn sms_event(msg: &SmsMessage) -> NotifyEvent {
    let title = if msg.otp.is_some() {
        format!("新验证码短信 · {}", msg.peer)
    } else {
        format!("新短信 · {}", msg.peer)
    };
    let mut body = String::new();
    if let Some(otp) = &msg.otp {
        body.push_str(&format!("验证码: {}\n", otp));
    }
    body.push_str(&format!(
        "发件人: {}\n接收号: {}\n时间: {}\n\n{}",
        msg.peer, msg.local, msg.timestamp, msg.text
    ));
    NotifyEvent {
        kind: EVENT_SMS.into(),
        title,
        body,
        sms: Some(msg.clone()),
        call: None,
    }
}

fn call_event(call: &CallRecord) -> NotifyEvent {
    let label = match call.state.as_str() {
        "missed" => "未接来电",
        "rejected" => "来电已拦截",
        "dialed" => "已拨电话",
        "answered" => "来电已接听",
        _ => "通话事件",
    };
    NotifyEvent {
        kind: EVENT_CALL.into(),
        title: format!("{} · {}", label, call.peer),
        body: format!(
            "号码: {}\n方向: {}\n状态: {}\n时间: {}\n时长: {} 秒",
            call.peer, call.direction, call.state, call.timestamp, call.duration_sec
        ),
        sms: None,
        call: Some(call.clone()),
    }
}

async fn dispatch_event(cfg: &Config, ev: &NotifyEvent) {
    let nc = load_config(cfg);
    for ch in nc.channels {
        if !ch.enabled || !should_deliver(&ch, ev) {
            continue;
        }
        let mut last: Result<String, String> = Err("not attempted".into());
        for attempt in 0..=2 {
            match deliver_channel(cfg, &ch, ev).await {
                Ok(v) => {
                    last = Ok(v);
                    break;
                }
                Err(e) => {
                    last = Err(e);
                    if attempt < 2 {
                        tokio::time::sleep(Duration::from_secs(1 + attempt as u64)).await;
                    }
                }
            }
        }
        record_delivery(
            &ch,
            &ev.kind,
            last.is_ok(),
            last.as_ref().err().map(String::as_str).unwrap_or(""),
        );
    }
}

/// Spawn the notification watcher/dispatcher for SMS, calls, IMS and repeater state.
pub fn spawn_runtime(cfg: Arc<Config>) {
    if cfg.demo {
        return;
    }
    let (tx, mut rx) = mpsc::channel::<NotifyEvent>(64);
    let dispatch_cfg = cfg.clone();
    tokio::spawn(async move {
        while let Some(ev) = rx.recv().await {
            dispatch_event(&dispatch_cfg, &ev).await;
        }
    });

    tokio::spawn(async move {
        let mut seen_sms: HashMap<String, ()> = sms::list_messages(&cfg)
            .into_iter()
            .filter(|m| m.direction == "in")
            .map(|m| (m.id.clone(), ()))
            .collect();
        let mut seen_calls: HashMap<String, ()> = crate::calls::list_calls(&cfg)
            .into_iter()
            .map(|c| (c.id.clone(), ()))
            .collect();
        let mut last_ims = crate::ims::read_status(&cfg).state;
        let mut last_rep = crate::wifi::get_repeater_status(&cfg).connected;
        loop {
            tokio::time::sleep(Duration::from_secs(4)).await;
            // New incoming SMS. list_messages is newest-first.
            let mut incoming: Vec<SmsMessage> = sms::list_messages(&cfg)
                .into_iter()
                .filter(|m| m.direction == "in")
                .collect();
            incoming.reverse();
            for msg in incoming {
                if seen_sms.insert(msg.id.clone(), ()).is_none() {
                    let _ = tx.try_send(sms_event(&msg));
                }
            }
            if seen_sms.len() > 2000 {
                seen_sms = sms::list_messages(&cfg)
                    .into_iter()
                    .filter(|m| m.direction == "in")
                    .map(|m| (m.id.clone(), ()))
                    .collect();
            }

            let calls = crate::calls::list_calls(&cfg);
            for call in calls.into_iter().rev() {
                if seen_calls.insert(call.id.clone(), ()).is_none() {
                    let _ = tx.try_send(call_event(&call));
                }
            }

            let ims = crate::ims::read_status(&cfg);
            if ims.state != last_ims {
                let notify = last_ims == "registered" || ims.state == "registered";
                let title = match ims.state.as_str() {
                    "registered" => "IMS 已注册",
                    "stopped" => "IMS 已停止",
                    "starting" => "IMS 正在启动",
                    _ => "IMS 状态变化",
                };
                let body = format!(
                    "模式: {}\n状态: {}\n本机号码: {}",
                    ims.mode,
                    ims.state,
                    if ims.msisdn.is_empty() {
                        "--"
                    } else {
                        &ims.msisdn
                    }
                );
                if notify {
                    let _ = tx.try_send(NotifyEvent {
                        kind: EVENT_IMS.into(),
                        title: title.into(),
                        body,
                        sms: None,
                        call: None,
                    });
                }
                last_ims = ims.state;
            }

            let rep = crate::wifi::get_repeater_status(&cfg);
            if rep.connected != last_rep {
                let title = if rep.connected {
                    "Wi-Fi 中继已连接"
                } else {
                    "Wi-Fi 中继已断开"
                };
                let body = if rep.connected {
                    format!("SSID: {}\nIP: {}\n网关: {}", rep.ssid, rep.ip, rep.gateway)
                } else {
                    format!("SSID: {}", rep.config.ssid)
                };
                let _ = tx.try_send(NotifyEvent {
                    kind: EVENT_REPEATER.into(),
                    title: title.into(),
                    body,
                    sms: None,
                    call: None,
                });
                last_rep = rep.connected;
            }
        }
    });
}

fn unix_ts() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_filter_and_event_body() {
        let mut ch = NotifyChannel {
            id: "c1".into(),
            name: "OTP".into(),
            channel: "webhook".into(),
            enabled: true,
            url: "https://example.com/hook".into(),
            events: vec![EVENT_OTP.into()],
            ..Default::default()
        };
        let mut msg = SmsMessage {
            id: "in-1".into(),
            direction: "in".into(),
            channel: "ims".into(),
            peer: "+10005550199".into(),
            local: "+10005550100".into(),
            timestamp: "2026-12-30 12:00:00".into(),
            text: "Your code is 123456".into(),
            otp: Some("123456".into()),
            read: false,
        };
        let ev = sms_event(&msg);
        assert!(should_deliver(&ch, &ev));
        assert!(ev.body.contains("验证码: 123456"));
        msg.otp = None;
        assert!(!should_deliver(&ch, &sms_event(&msg)));
        ch.events = vec![EVENT_SMS.into()];
        assert!(should_deliver(&ch, &sms_event(&msg)));
        let (url, payload) = render_payload(&ch, &sms_event(&msg)).unwrap();
        assert_eq!(url, "https://example.com/hook");
        assert!(payload["title"].as_str().unwrap().starts_with("[SimCtl]"));
        assert_eq!(payload["event"], EVENT_SMS);
    }

    #[test]
    fn legacy_single_channel_is_not_lost() {
        let cfg = Config {
            notify_config_path: "/tmp/simctl-test-legacy-notify.json".into(),
            ..Default::default()
        };
        let legacy = r#"{"enabled":true,"channel":"bark","url":"https://api.day.app/key","token":"","target":"grp","titlePrefix":"[OLD]"}"#;
        std::fs::write(&cfg.notify_config_path, legacy).unwrap();
        let nc = load_config(&cfg);
        assert_eq!(nc.channels.len(), 1);
        assert_eq!(nc.channels[0].channel, "bark");
        assert!(nc.channels[0].enabled);
        assert_eq!(nc.channels[0].events, vec![EVENT_SMS.to_string()]);
        let _ = std::fs::remove_file(&cfg.notify_config_path);
    }

    #[test]
    fn channel_validation_checks_required_fields() {
        let pc = proxy::ProxyConfig::default();
        let mut ch = NotifyChannel {
            id: "c1".into(),
            channel: "telegram".into(),
            token: "t".into(),
            target: "1".into(),
            ..Default::default()
        };
        assert!(validate_channel(&ch, &pc).is_ok());
        ch.target.clear();
        assert!(validate_channel(&ch, &pc).is_err());
        ch.channel = "webhook".into();
        ch.url.clear();
        assert!(validate_channel(&ch, &pc).is_err());
        ch.url = "https://example.com/hook".into();
        ch.proxy_id = "missing".into();
        assert!(validate_channel(&ch, &pc).is_err());
    }
}
