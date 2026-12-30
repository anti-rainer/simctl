//! Axum HTTP router and JSON REST handlers for `simctl`.

use axum::extract::{ConnectInfo, Path, State};
use axum::http::{Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::calls;
use crate::carrier::{self, CarrierResolution};
use crate::config::AppState;
use crate::country;
use crate::device_state;
use crate::e911;
use crate::egress;
use crate::euicc::{self, DownloadRequest};
use crate::ims::{self, ImsConfig};
use crate::lan;
use crate::notify::{self, NotifyChannel, NotifyConfig};
use crate::proxy::{self, ProxyConfig, ProxyEntry};
use crate::sms::{self, SendSmsRequest};
use crate::subscription;
use crate::system;
use crate::wifi::{self, RepeaterConfig, WifiConfig};

const INDEX_HTML: &str = include_str!("../web/index.html");

async fn lan_only(req: Request<axum::body::Body>, next: Next) -> Response {
    if let Some(ConnectInfo(addr)) = req.extensions().get::<ConnectInfo<std::net::SocketAddr>>() {
        if !lan::is_lan_ip(addr.ip()) {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "ok": false, "error": "仅允许局域网访问" })),
            )
                .into_response();
        }
    }
    next.run(req).await
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index_handler))
        .route("/at.html", get(index_handler))
        .route("/api/overview", get(overview_handler))
        .route("/api/esim", get(esim_list_handler))
        .route("/api/esim/enable", post(esim_enable_handler))
        .route("/api/esim/disable", post(esim_disable_handler))
        .route("/api/esim/delete", post(esim_delete_handler))
        .route("/api/esim/nickname", post(esim_nickname_handler))
        .route("/api/esim/download", post(esim_download_handler))
        .route("/api/esim/notification/process", post(esim_notif_handler))
        .route(
            "/api/esim/notification/process-all",
            post(esim_notif_all_handler),
        )
        .route(
            "/api/esim/notification/remove",
            post(esim_notif_remove_handler),
        )
        .route("/api/cellular/scan", get(cellular_scan_handler))
        .route("/api/cellular/operator", post(cellular_operator_handler))
        .route("/api/cellular/control", post(cellular_control_handler))
        .route("/api/sms", get(sms_list_handler).delete(sms_clear_handler))
        .route("/api/sms/threads", get(sms_threads_handler))
        .route("/api/sms/read", post(sms_read_handler))
        .route("/api/sms/delete", post(sms_delete_handler))
        .route("/api/sms/send", post(sms_send_handler))
        .route("/api/sms/reinit", post(sms_reinit_handler))
        .route(
            "/api/calls",
            get(calls_list_handler).delete(calls_clear_handler),
        )
        .route("/api/calls/delete", post(calls_delete_handler))
        .route("/api/proxy", get(proxy_get_handler).post(proxy_set_handler))
        .route("/api/proxy/test", post(proxy_test_handler))
        .route(
            "/api/proxy/subscriptions/fetch",
            post(proxy_sub_fetch_handler),
        )
        .route("/api/proxy/parse-link", post(proxy_parse_link_handler))
        .route(
            "/api/upstream-proxies",
            get(upstream_list_handler).post(upstream_create_handler),
        )
        .route(
            "/api/upstream-proxies/{id}",
            axum::routing::put(upstream_update_handler).delete(upstream_delete_handler),
        )
        .route(
            "/api/upstream-proxies/{id}/actions/probe",
            post(upstream_probe_handler),
        )
        .route(
            "/api/upstream-proxy-countries",
            get(upstream_countries_handler),
        )
        .route(
            "/api/upstream-proxy-country-rules",
            get(upstream_country_rules_handler),
        )
        .route(
            "/api/upstream-proxy-country-rules/{code}",
            axum::routing::put(upstream_country_rule_put_handler)
                .delete(upstream_country_rule_delete_handler),
        )
        .route(
            "/api/subscriptions",
            get(subscription_list_handler).post(subscription_create_handler),
        )
        .route(
            "/api/subscriptions/{id}",
            axum::routing::patch(subscription_update_handler).delete(subscription_delete_handler),
        )
        .route(
            "/api/subscriptions/{id}/nodes",
            get(subscription_nodes_handler),
        )
        .route("/api/wifi", get(wifi_get_handler).post(wifi_set_handler))
        .route("/api/wifi/repeater", get(repeater_get_handler))
        .route("/api/wifi/repeater/scan", get(repeater_scan_handler))
        .route("/api/wifi/repeater/connect", post(repeater_connect_handler))
        .route(
            "/api/wifi/repeater/disconnect",
            post(repeater_disconnect_handler),
        )
        .route("/api/ims", get(ims_get_handler).post(ims_set_handler))
        .route("/api/ims/carrier", get(ims_carrier_get_handler))
        .route(
            "/api/ims/carrier/refresh",
            post(ims_carrier_refresh_handler),
        )
        .route("/api/ims/e911", get(ims_e911_handler))
        .route("/api/ims/e911/check", post(ims_e911_check_handler))
        .route(
            "/api/ims/e911/portal",
            get(e911::portal::portal_page_handler),
        )
        .route(
            "/api/ims/e911/portal/{*path}",
            any(e911::portal::portal_relay_handler),
        )
        .route(
            "/softphone/{*path}",
            any(e911::portal::portal_relay_handler),
        )
        .route(
            "/api/notify",
            get(notify_get_handler).post(notify_set_handler),
        )
        .route("/api/notify/test", post(notify_test_handler))
        .route("/api/notify/status", get(notify_status_handler))
        .route("/api/system/bands", post(bands_set_handler))
        .route("/api/system/at", post(at_exec_handler))
        .route("/api/system/reboot", post(reboot_handler))
        .with_state(state)
        .layer(middleware::from_fn(lan_only))
}

async fn index_handler() -> Html<&'static str> {
    Html(INDEX_HTML)
}

fn err_resp(msg: impl Into<String>) -> (StatusCode, Json<Value>) {
    let m = msg.into();
    eprintln!("[simctl err] {}", m);
    (
        StatusCode::BAD_REQUEST,
        Json(json!({ "ok": false, "error": m })),
    )
}

async fn overview_handler(State(st): State<AppState>) -> impl IntoResponse {
    if st.cfg.demo {
        let d = st.demo.lock().unwrap();
        let unread = d
            .messages
            .iter()
            .filter(|m| m.direction == "in" && !m.read)
            .count();
        let missed = d.calls.iter().filter(|c| c.state == "missed").count();
        return Json(json!({
            "demo": true,
            "system": d.system_info(),
            "ims": d.ims,
            "wifi": d.wifi,
            "smsCount": d.messages.len(),
            "unreadSms": unread,
            "missedCalls": missed,
            "profileCount": d.profiles.len(),
        }));
    }
    let st_c = st.clone();
    let res = tokio::task::spawn_blocking(move || {
        let sys = system::read_system(&st_c.at);
        let ims = ims::read_status(&st_c.cfg);
        let wf = wifi::get_status(&st_c.cfg);
        let msgs = sms::list_messages(&st_c.cfg);
        let unread = msgs
            .iter()
            .filter(|m| m.direction == "in" && !m.read)
            .count();
        let call_list = calls::list_calls(&st_c.cfg);
        let missed = call_list.iter().filter(|c| c.state == "missed").count();
        json!({
            "demo": false,
            "system": sys,
            "ims": ims,
            "wifi": wf,
            "smsCount": msgs.len(),
            "unreadSms": unread,
            "missedCalls": missed,
            "callCount": call_list.len(),
        })
    })
    .await
    .unwrap_or_else(|e| json!({ "error": e.to_string() }));
    Json(res)
}

async fn esim_list_handler(State(st): State<AppState>) -> impl IntoResponse {
    if st.cfg.demo {
        let d = st.demo.lock().unwrap();
        return (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "chip": d.chip,
                "profiles": d.profiles,
                "notifications": d.notifications,
            })),
        );
    }
    let at = st.at.clone();
    match tokio::task::spawn_blocking(move || euicc::read_chip_and_profiles(&at)).await {
        Ok(Ok((chip, profiles, notifications))) => (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "chip": chip,
                "profiles": profiles,
                "notifications": notifications,
            })),
        ),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.to_string()),
    }
}

#[derive(Deserialize)]
struct ProfileActionReq {
    iccid: String,
    #[serde(default = "default_true")]
    refresh: bool,
}

fn default_true() -> bool {
    true
}

async fn esim_enable_handler(
    State(st): State<AppState>,
    Json(req): Json<ProfileActionReq>,
) -> impl IntoResponse {
    if st.cfg.demo {
        let mut d = st.demo.lock().unwrap();
        return match d.enable_profile(&req.iccid) {
            Ok(()) => (StatusCode::OK, Json(json!({ "ok": true, "result": 0 }))),
            Err(e) => err_resp(e),
        };
    }
    let at = st.at.clone();
    let cfg = st.cfg.clone();
    match tokio::task::spawn_blocking(move || {
        ims::stop_daemon(&cfg);
        let _ = std::process::Command::new("ifconfig")
            .args(["wan2", "down"])
            .status();
        euicc::enable_profile(&at, &req.iccid, req.refresh)
    })
    .await
    {
        Ok(Ok(code)) => {
            if code == 0 && req.refresh {
                let cfg_bg = st.cfg.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(12)).await;
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = sms::trigger_u10s_sms_hot_reinit();
                        let icfg = ims::load_config(&cfg_bg);
                        if icfg.mode != "off" {
                            let _ = ims::apply_and_restart(&cfg_bg, &icfg);
                        }
                    })
                    .await;
                });
            }
            (
                StatusCode::OK,
                Json(json!({ "ok": code == 0, "result": code })),
            )
        }
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.to_string()),
    }
}

async fn esim_disable_handler(
    State(st): State<AppState>,
    Json(req): Json<ProfileActionReq>,
) -> impl IntoResponse {
    if st.cfg.demo {
        let mut d = st.demo.lock().unwrap();
        return match d.disable_profile(&req.iccid) {
            Ok(()) => (StatusCode::OK, Json(json!({ "ok": true, "result": 0 }))),
            Err(e) => err_resp(e),
        };
    }
    let at = st.at.clone();
    let cfg = st.cfg.clone();
    match tokio::task::spawn_blocking(move || {
        ims::stop_daemon(&cfg);
        let _ = std::process::Command::new("ifconfig")
            .args(["wan2", "down"])
            .status();
        euicc::disable_profile(&at, &req.iccid, req.refresh)
    })
    .await
    {
        Ok(Ok(code)) => (
            StatusCode::OK,
            Json(json!({ "ok": code == 0, "result": code })),
        ),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.to_string()),
    }
}

async fn esim_delete_handler(
    State(st): State<AppState>,
    Json(req): Json<ProfileActionReq>,
) -> impl IntoResponse {
    if st.cfg.demo {
        let mut d = st.demo.lock().unwrap();
        return match d.delete_profile(&req.iccid) {
            Ok(()) => (StatusCode::OK, Json(json!({ "ok": true, "result": 0 }))),
            Err(e) => err_resp(e),
        };
    }
    let at = st.at.clone();
    match tokio::task::spawn_blocking(move || euicc::delete_profile(&at, &req.iccid)).await {
        Ok(Ok(code)) => (
            StatusCode::OK,
            Json(json!({ "ok": code == 0, "result": code })),
        ),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.to_string()),
    }
}

#[derive(Deserialize)]
struct NicknameReq {
    iccid: String,
    nickname: String,
}

async fn esim_nickname_handler(
    State(st): State<AppState>,
    Json(req): Json<NicknameReq>,
) -> impl IntoResponse {
    if st.cfg.demo {
        let mut d = st.demo.lock().unwrap();
        return match d.set_nickname(&req.iccid, &req.nickname) {
            Ok(()) => (StatusCode::OK, Json(json!({ "ok": true, "result": 0 }))),
            Err(e) => err_resp(e),
        };
    }
    let at = st.at.clone();
    match tokio::task::spawn_blocking(move || euicc::set_nickname(&at, &req.iccid, &req.nickname))
        .await
    {
        Ok(Ok(code)) => (
            StatusCode::OK,
            Json(json!({ "ok": code == 0, "result": code })),
        ),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.to_string()),
    }
}

async fn esim_download_handler(
    State(st): State<AppState>,
    Json(req): Json<DownloadRequest>,
) -> impl IntoResponse {
    if st.cfg.demo {
        let mut d = st.demo.lock().unwrap();
        return match d.download_profile(&req) {
            Ok(out) => (StatusCode::OK, Json(json!(out))),
            Err(e) => err_resp(e),
        };
    }
    match euicc::download_profile(&st.at, &req).await {
        Ok(out) => (StatusCode::OK, Json(json!(out))),
        Err(e) => err_resp(e),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NotifReq {
    seq_number: u64,
    #[serde(default = "default_true")]
    remove: bool,
}

async fn esim_notif_handler(
    State(st): State<AppState>,
    Json(req): Json<NotifReq>,
) -> impl IntoResponse {
    if st.cfg.demo {
        let mut d = st.demo.lock().unwrap();
        if req.remove {
            d.notifications.retain(|n| n.seq_number != req.seq_number);
        }
        return (
            StatusCode::OK,
            Json(json!({ "ok": true, "address": "smdp.example.net" })),
        );
    }
    match euicc::process_notification(&st.at, req.seq_number, req.remove).await {
        Ok(addr) => (StatusCode::OK, Json(json!({ "ok": true, "address": addr }))),
        Err(e) => err_resp(e),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NotifAllReq {
    #[serde(default = "default_true")]
    remove: bool,
}

async fn esim_notif_all_handler(
    State(st): State<AppState>,
    req: Option<Json<NotifAllReq>>,
) -> impl IntoResponse {
    let remove = req.map(|Json(r)| r.remove).unwrap_or(true);
    if st.cfg.demo {
        let mut d = st.demo.lock().unwrap();
        let results: Vec<euicc::NotificationProcessResult> = d
            .notifications
            .iter()
            .map(|n| euicc::NotificationProcessResult {
                seq_number: n.seq_number,
                operation: n.operation.clone(),
                address: n.address.clone(),
                ok: true,
                error: None,
            })
            .collect();
        let total = results.len();
        if remove {
            d.notifications.clear();
        }
        return (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "total": total,
                "succeeded": total,
                "failed": 0,
                "results": results,
            })),
        );
    }
    match euicc::process_all_notifications(&st.at, remove).await {
        Ok(out) => (
            StatusCode::OK,
            Json(json!({
                "ok": out.failed == 0,
                "total": out.total,
                "succeeded": out.succeeded,
                "failed": out.failed,
                "results": out.results,
            })),
        ),
        Err(e) => err_resp(e),
    }
}

async fn esim_notif_remove_handler(
    State(st): State<AppState>,
    Json(req): Json<NotifReq>,
) -> impl IntoResponse {
    if st.cfg.demo {
        let mut d = st.demo.lock().unwrap();
        d.notifications.retain(|n| n.seq_number != req.seq_number);
        return (StatusCode::OK, Json(json!({ "ok": true, "result": 0 })));
    }
    let at = st.at.clone();
    match tokio::task::spawn_blocking(move || euicc::remove_notification_only(&at, req.seq_number))
        .await
    {
        Ok(Ok(code)) => (
            StatusCode::OK,
            Json(json!({ "ok": code == 0, "result": code })),
        ),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.to_string()),
    }
}

async fn cellular_scan_handler(State(st): State<AppState>) -> impl IntoResponse {
    if st.cfg.demo {
        let d = st.demo.lock().unwrap();
        return (
            StatusCode::OK,
            Json(json!({ "ok": true, "operators": d.scan_operators() })),
        );
    }
    let at = st.at.clone();
    match tokio::task::spawn_blocking(move || system::scan_operators(&at)).await {
        Ok(Ok(ops)) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "operators": ops })),
        ),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.to_string()),
    }
}

#[derive(Deserialize)]
struct OperatorReq {
    mode: String, // "auto" | "manual"
    plmn: Option<String>,
    #[serde(default = "default_act")]
    act: u8,
}

fn default_act() -> u8 {
    7
}

async fn cellular_operator_handler(
    State(st): State<AppState>,
    Json(req): Json<OperatorReq>,
) -> impl IntoResponse {
    if st.cfg.demo {
        let mut d = st.demo.lock().unwrap();
        if req.mode == "auto" {
            d.cops_mode = 0;
        } else if let Some(p) = req.plmn {
            d.cops_mode = 1;
            d.plmn = p;
        }
        return (
            StatusCode::OK,
            Json(json!({ "ok": true, "response": "OK" })),
        );
    }
    let at = st.at.clone();
    match tokio::task::spawn_blocking(move || {
        system::select_operator(&at, &req.mode, req.plmn.as_deref(), req.act)
    })
    .await
    {
        Ok(Ok(r)) => (StatusCode::OK, Json(json!({ "ok": true, "response": r }))),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.to_string()),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CellularControlReq {
    action: String, // "data" | "flight" | "reboot_modem" | "apn" | "dns" | "tune_tcp"
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    apn: String,
    #[serde(default)]
    pdp_type: String,
    #[serde(default)]
    dns_servers: Vec<String>,
}

async fn cellular_control_handler(
    State(st): State<AppState>,
    Json(req): Json<CellularControlReq>,
) -> impl IntoResponse {
    if st.cfg.demo {
        let mut d = st.demo.lock().unwrap();
        match req.action.as_str() {
            "data" => d.data_enabled = req.enabled,
            "flight" => d.flight_mode = req.enabled,
            "apn" => d.apn = req.apn,
            "dns" => d.dns_servers = req.dns_servers,
            _ => {}
        }
        return (
            StatusCode::OK,
            Json(json!({ "ok": true, "message": "Demo applied" })),
        );
    }

    let at = st.at.clone();
    let cfg_ctrl = st.cfg.clone();
    let action = req.action.clone();
    let res = tokio::task::spawn_blocking(move || match req.action.as_str() {
        "data" => {
            let r = system::set_data_enabled(&at, req.enabled);
            if r.is_ok() {
                let mut saved = device_state::load(&cfg_ctrl);
                saved.data_enabled = req.enabled;
                device_state::save(&cfg_ctrl, &saved)?;
            }
            r
        }
        "flight" => {
            let r = system::set_flight_mode(&at, req.enabled);
            if r.is_ok() {
                let mut saved = device_state::load(&cfg_ctrl);
                saved.flight_mode = req.enabled;
                if !req.enabled && !saved.data_enabled {
                    let _ = system::set_data_enabled(&at, false);
                }
                device_state::save(&cfg_ctrl, &saved)?;
            }
            r
        }
        "reboot_modem" => {
            let r = system::reboot_modem(&at);
            if r.is_ok() && device_state::load(&cfg_ctrl).flight_mode {
                let _ = system::set_flight_mode(&at, true);
            }
            r
        }
        "apn" => system::set_apn(&at, &req.apn, &req.pdp_type),
        "dns" => system::set_dns_servers(&req.dns_servers).map(|v| v.join(", ")),
        "tune_tcp" => system::tune_tcp_buffers().map(|_| "TCP 512KB tuned".into()),
        other => Err(format!("Unknown action: {}", other)),
    })
    .await;

    match res {
        Ok(Ok(msg)) => {
            if action == "flight" {
                let cfg_ims = st.cfg.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    let ic = ims::load_config(&cfg_ims);
                    if ic.mode == "auto" && ims::read_status(&cfg_ims).running {
                        let _ = ims::apply_and_restart(&cfg_ims, &ic);
                    }
                })
                .await;
            }
            (StatusCode::OK, Json(json!({ "ok": true, "message": msg })))
        }
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.to_string()),
    }
}

async fn sms_list_handler(State(st): State<AppState>) -> impl IntoResponse {
    if st.cfg.demo {
        let d = st.demo.lock().unwrap();
        return Json(json!({ "ok": true, "messages": d.messages }));
    }
    let msgs = sms::list_messages(&st.cfg);
    Json(json!({ "ok": true, "messages": msgs }))
}

async fn sms_threads_handler(State(st): State<AppState>) -> impl IntoResponse {
    if st.cfg.demo {
        let d = st.demo.lock().unwrap();
        return Json(json!({ "ok": true, "threads": d.threads() }));
    }
    let cfg = st.cfg.clone();
    match tokio::task::spawn_blocking(move || sms::list_threads(&cfg)).await {
        Ok(threads) => Json(json!({ "ok": true, "threads": threads })),
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SmsReadReq {
    #[serde(default)]
    ids: Vec<String>,
    #[serde(default)]
    peer: Option<String>,
    #[serde(default)]
    all: bool,
}

async fn sms_read_handler(
    State(st): State<AppState>,
    Json(req): Json<SmsReadReq>,
) -> impl IntoResponse {
    if st.cfg.demo {
        let mut d = st.demo.lock().unwrap();
        d.mark_read(&req.ids, req.peer.as_deref(), req.all);
        return (StatusCode::OK, Json(json!({ "ok": true })));
    }
    let cfg = st.cfg.clone();
    match tokio::task::spawn_blocking(move || {
        sms::mark_read(&cfg, &req.ids, req.peer.as_deref(), req.all)
    })
    .await
    {
        Ok(Ok(())) => (StatusCode::OK, Json(json!({ "ok": true }))),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.to_string()),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SmsDeleteReq {
    #[serde(default)]
    ids: Vec<String>,
    #[serde(default)]
    peer: Option<String>,
}

async fn sms_delete_handler(
    State(st): State<AppState>,
    Json(req): Json<SmsDeleteReq>,
) -> impl IntoResponse {
    if req.ids.is_empty() && req.peer.is_none() {
        return err_resp("缺少要删除的短信 id 或会话 peer");
    }
    if st.cfg.demo {
        let mut d = st.demo.lock().unwrap();
        d.delete_messages(&req.ids, req.peer.as_deref());
        return (StatusCode::OK, Json(json!({ "ok": true })));
    }
    let cfg = st.cfg.clone();
    match tokio::task::spawn_blocking(move || {
        sms::delete_messages(&cfg, &req.ids, req.peer.as_deref())
    })
    .await
    {
        Ok(Ok(())) => (StatusCode::OK, Json(json!({ "ok": true }))),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.to_string()),
    }
}

async fn calls_list_handler(State(st): State<AppState>) -> impl IntoResponse {
    if st.cfg.demo {
        let d = st.demo.lock().unwrap();
        return Json(json!({ "ok": true, "calls": d.calls }));
    }
    let cfg = st.cfg.clone();
    match tokio::task::spawn_blocking(move || calls::list_calls(&cfg)).await {
        Ok(list) => Json(json!({ "ok": true, "calls": list })),
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

async fn calls_clear_handler(State(st): State<AppState>) -> impl IntoResponse {
    if st.cfg.demo {
        st.demo.lock().unwrap().calls.clear();
        return (StatusCode::OK, Json(json!({ "ok": true })));
    }
    let cfg = st.cfg.clone();
    match tokio::task::spawn_blocking(move || calls::clear_calls(&cfg)).await {
        Ok(Ok(())) => (StatusCode::OK, Json(json!({ "ok": true }))),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.to_string()),
    }
}

#[derive(Deserialize)]
struct CallsDeleteReq {
    #[serde(default)]
    ids: Vec<String>,
}

async fn calls_delete_handler(
    State(st): State<AppState>,
    Json(req): Json<CallsDeleteReq>,
) -> impl IntoResponse {
    if req.ids.is_empty() {
        return err_resp("缺少要删除的通话记录 id");
    }
    if st.cfg.demo {
        let mut d = st.demo.lock().unwrap();
        d.calls.retain(|c| !req.ids.contains(&c.id));
        return (StatusCode::OK, Json(json!({ "ok": true })));
    }
    let cfg = st.cfg.clone();
    match tokio::task::spawn_blocking(move || calls::delete_calls(&cfg, &req.ids)).await {
        Ok(Ok(())) => (StatusCode::OK, Json(json!({ "ok": true }))),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.to_string()),
    }
}

async fn sms_clear_handler(State(st): State<AppState>) -> impl IntoResponse {
    if st.cfg.demo {
        st.demo.lock().unwrap().messages.clear();
        return (StatusCode::OK, Json(json!({ "ok": true })));
    }
    match sms::clear_messages(&st.cfg) {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))),
        Err(e) => err_resp(e),
    }
}

async fn sms_send_handler(
    State(st): State<AppState>,
    Json(req): Json<SendSmsRequest>,
) -> impl IntoResponse {
    if st.cfg.demo {
        let mut d = st.demo.lock().unwrap();
        return match d.send_sms(&req) {
            Ok(m) => (StatusCode::OK, Json(json!({ "ok": true, "message": m }))),
            Err(e) => err_resp(e),
        };
    }
    let cfg = st.cfg.clone();
    let at = st.at.clone();
    match tokio::task::spawn_blocking(move || sms::send_sms(&cfg, &at, &req)).await {
        Ok(Ok(m)) => (StatusCode::OK, Json(json!({ "ok": true, "message": m }))),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.to_string()),
    }
}

async fn sms_reinit_handler(State(st): State<AppState>) -> impl IntoResponse {
    if st.cfg.demo {
        return (
            StatusCode::OK,
            Json(json!({ "ok": true, "message": "Demo SMS re-initialized" })),
        );
    }
    match sms::trigger_u10s_sms_hot_reinit() {
        Ok(()) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "message": "Sent 0x1009 IPC SMS re-init" })),
        ),
        Err(e) => err_resp(e),
    }
}

async fn wifi_get_handler(State(st): State<AppState>) -> impl IntoResponse {
    if st.cfg.demo {
        let d = st.demo.lock().unwrap();
        return Json(json!({ "ok": true, "wifi": d.wifi }));
    }
    let cfg = st.cfg.clone();
    let wf = tokio::task::spawn_blocking(move || wifi::get_status(&cfg))
        .await
        .unwrap_or_else(|_| wifi::get_status(&st.cfg));
    Json(json!({ "ok": true, "wifi": wf }))
}

async fn wifi_set_handler(
    State(st): State<AppState>,
    Json(req): Json<WifiConfig>,
) -> impl IntoResponse {
    if st.cfg.demo {
        let mut d = st.demo.lock().unwrap();
        d.wifi.config = req;
        return (StatusCode::OK, Json(json!({ "ok": true, "wifi": d.wifi })));
    }
    let cfg = st.cfg.clone();
    match tokio::task::spawn_blocking(move || wifi::apply_config(&cfg, &req)).await {
        Ok(Ok(wf)) => (StatusCode::OK, Json(json!({ "ok": true, "wifi": wf }))),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.to_string()),
    }
}

async fn repeater_get_handler(State(st): State<AppState>) -> impl IntoResponse {
    if st.cfg.demo {
        let d = st.demo.lock().unwrap();
        return Json(json!({ "ok": true, "repeater": d.repeater }));
    }
    let cfg = st.cfg.clone();
    let rep = tokio::task::spawn_blocking(move || wifi::get_repeater_status(&cfg))
        .await
        .unwrap_or_else(|_| wifi::get_repeater_status(&st.cfg));
    Json(json!({ "ok": true, "repeater": rep }))
}

async fn repeater_scan_handler(State(st): State<AppState>) -> impl IntoResponse {
    if st.cfg.demo {
        let d = st.demo.lock().unwrap();
        return (
            StatusCode::OK,
            Json(json!({ "ok": true, "aps": d.scan_repeater() })),
        );
    }
    let cfg_scan = st.cfg.clone();
    match tokio::task::spawn_blocking(move || wifi::scan_repeater(&cfg_scan)).await {
        Ok(Ok(aps)) => (StatusCode::OK, Json(json!({ "ok": true, "aps": aps }))),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.to_string()),
    }
}

async fn repeater_connect_handler(
    State(st): State<AppState>,
    Json(req): Json<RepeaterConfig>,
) -> impl IntoResponse {
    if st.cfg.demo {
        let mut d = st.demo.lock().unwrap();
        d.repeater.enabled = true;
        d.repeater.connected = true;
        d.repeater.wpa_state = "COMPLETED".into();
        d.repeater.ssid = req.ssid.clone();
        d.repeater.bssid = "02:00:00:00:aa:01".into();
        d.repeater.freq_mhz = 2412;
        d.repeater.channel = 1;
        d.repeater.rssi_dbm = Some(-48);
        d.repeater.ip = "192.168.10.128".into();
        d.repeater.netmask = "255.255.255.0".into();
        d.repeater.gateway = "192.168.10.1".into();
        d.repeater.dns = vec!["192.168.10.1".into(), "1.1.1.1".into()];
        d.repeater.subnet_conflict = false;
        d.repeater.config = req;
        return (
            StatusCode::OK,
            Json(json!({ "ok": true, "repeater": d.repeater })),
        );
    }
    let cfg = st.cfg.clone();
    match tokio::task::spawn_blocking(move || wifi::connect_repeater(&cfg, &req)).await {
        Ok(Ok(rep)) => (StatusCode::OK, Json(json!({ "ok": true, "repeater": rep }))),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.to_string()),
    }
}

async fn repeater_disconnect_handler(State(st): State<AppState>) -> impl IntoResponse {
    if st.cfg.demo {
        let mut d = st.demo.lock().unwrap();
        d.repeater.enabled = false;
        d.repeater.connected = false;
        d.repeater.wpa_state = "DISCONNECTED".into();
        d.repeater.ssid.clear();
        d.repeater.ip.clear();
        d.repeater.gateway.clear();
        d.repeater.config.enabled = false;
        return (
            StatusCode::OK,
            Json(json!({ "ok": true, "repeater": d.repeater })),
        );
    }
    let cfg = st.cfg.clone();
    match tokio::task::spawn_blocking(move || wifi::disconnect_repeater(&cfg)).await {
        Ok(Ok(rep)) => (StatusCode::OK, Json(json!({ "ok": true, "repeater": rep }))),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.to_string()),
    }
}

fn demo_carrier() -> CarrierResolution {
    CarrierResolution {
        plmn: "53024".into(),
        mcc: "530".into(),
        mnc: "024".into(),
        profile_id: "apple_2degrees_nz".into(),
        profile_name: "2degrees".into(),
        iso: "NZ".into(),
        apn: "ims".into(),
        epdg: "epdg.ims.2degrees.net.nz".into(),
        epdg_fallbacks: vec!["epdg.epc.mnc024.mcc530.pub.3gppnetwork.org".into()],
        source: "repository".into(),
        fetched_via: "accelerator".into(),
        selector_path: "selectors/53024.yaml".into(),
        profile_path: "profiles/2degrees_nz.yaml".into(),
        entitlement_url: "https://sentitlement2.mobile.att.net".into(),
        show_vowifi_webview: true,
        identity_ready: true,
        resolved_ts: 1_798_000_000,
        ..CarrierResolution::default()
    }
}

fn demo_e911() -> e911::Capability {
    let mut carrier = demo_carrier();
    carrier.mcc = "310".into();
    carrier.mnc = "280".into();
    carrier.plmn = "310280".into();
    carrier.profile_name = "ATT MVNO US".into();
    carrier.iso = "US".into();
    e911::capability(Some(&carrier))
}

async fn ims_e911_handler(State(st): State<AppState>) -> impl IntoResponse {
    let capability = if st.cfg.demo {
        demo_e911()
    } else {
        e911::capability(carrier::load_resolution(&st.cfg).as_ref())
    };
    Json(json!({ "ok": true, "e911": capability }))
}

#[derive(Deserialize)]
struct E911CheckReq {
    #[serde(default)]
    purpose: String,
}

async fn ims_e911_check_handler(
    State(st): State<AppState>,
    Json(req): Json<E911CheckReq>,
) -> impl IntoResponse {
    if st.cfg.demo {
        return err_resp("演示模式不支持 E911 地址查询");
    }
    let Some(carrier_res) = carrier::load_resolution(&st.cfg) else {
        return err_resp("未匹配到运营商配置");
    };
    let capability = e911::capability(Some(&carrier_res));
    if !capability.available {
        return err_resp(if capability.reason.is_empty() {
            "当前运营商不支持 E911 地址登记".to_string()
        } else {
            capability.reason
        });
    }
    if capability.provider != "att-entitlement" {
        return err_resp(format!(
            "暂不支持该运营商的 E911 协议: {}",
            capability.provider
        ));
    }
    let at = st.at.clone();
    let cfg = st.cfg.clone();
    let identity =
        match tokio::task::spawn_blocking(move || carrier::read_identity(&at, &cfg)).await {
            Ok(v) => v,
            Err(e) => return err_resp(format!("读取 SIM 身份失败: {}", e)),
        };
    let purpose = e911::nsds::Purpose::parse(&req.purpose);
    match e911::nsds::check(&st.cfg, st.at.clone(), &carrier_res, &identity, purpose).await {
        Ok(result) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "result": result })),
        ),
        Err(e) => err_resp(e),
    }
}

async fn ims_carrier_get_handler(State(st): State<AppState>) -> impl IntoResponse {
    let carrier = if st.cfg.demo {
        Some(demo_carrier())
    } else {
        carrier::load_resolution(&st.cfg)
    };
    Json(json!({ "ok": true, "carrier": carrier }))
}

async fn ims_carrier_refresh_handler(State(st): State<AppState>) -> impl IntoResponse {
    if st.cfg.demo {
        return (
            StatusCode::OK,
            Json(json!({ "ok": true, "carrier": demo_carrier() })),
        );
    }
    let cfg = st.cfg.clone();
    let at = st.at.clone();
    let identity =
        match tokio::task::spawn_blocking(move || carrier::read_identity(&at, &cfg)).await {
            Ok(identity) => identity,
            Err(e) => return err_resp(format!("read SIM identity: {}", e)),
        };
    if identity.imsi.len() < 5 {
        return err_resp("无法读取 SIM IMSI");
    }
    let cfg_refresh = st.cfg.clone();
    let resolution = match carrier::refresh(&cfg_refresh, &identity).await {
        Ok(resolution) => resolution,
        Err(e) => return err_resp(e),
    };
    // Apply the new profile to a running engine; a stopped engine stays off.
    let cfg_apply = st.cfg.clone();
    let restarted = tokio::task::spawn_blocking(move || -> Result<bool, String> {
        let ic = ims::load_config(&cfg_apply);
        if ic.mode == "off" || !ims::read_status(&cfg_apply).running {
            return Ok(false);
        }
        ims::apply_and_restart(&cfg_apply, &ic).map_err(|e| e.to_string())?;
        Ok(true)
    })
    .await;
    match restarted {
        Ok(Ok(restarted)) => (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "carrier": resolution,
                "restarted": restarted,
            })),
        ),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.to_string()),
    }
}

async fn ims_get_handler(State(st): State<AppState>) -> impl IntoResponse {
    if st.cfg.demo {
        let d = st.demo.lock().unwrap();
        return Json(json!({
            "ok": true,
            "ims": d.ims,
            "carrier": demo_carrier(),
            "e911": demo_e911(),
        }));
    }
    let status = ims::read_status(&st.cfg);
    let carrier = carrier::load_resolution(&st.cfg);
    let capability = e911::capability(carrier.as_ref());
    Json(json!({
        "ok": true,
        "ims": status,
        "carrier": carrier,
        "e911": capability,
    }))
}

async fn ims_set_handler(
    State(st): State<AppState>,
    Json(req): Json<ImsConfig>,
) -> impl IntoResponse {
    if st.cfg.demo {
        let mut d = st.demo.lock().unwrap();
        d.ims.config = req.clone();
        d.ims.mode = req.mode.clone();
        d.ims.running = req.mode != "off";
        d.ims.state = if req.mode == "off" {
            "stopped".into()
        } else {
            "registered".into()
        };
        return (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "ims": d.ims,
                "carrier": demo_carrier(),
                "e911": demo_e911(),
            })),
        );
    }
    // First activation without a snapshot resolves the carrier profile before
    // the engine starts. Later switches reuse the cached snapshot.
    if req.mode != "off" && carrier::load_resolution(&st.cfg).is_none() {
        let cfg = st.cfg.clone();
        let at = st.at.clone();
        if let Ok(identity) =
            tokio::task::spawn_blocking(move || carrier::read_identity(&at, &cfg)).await
        {
            if identity.imsi.len() >= 5 {
                let _ = carrier::refresh(&st.cfg, &identity).await;
            }
        }
    }
    let cfg = st.cfg.clone();
    match tokio::task::spawn_blocking(move || ims::apply_and_restart(&cfg, &req)).await {
        Ok(Ok(status)) => {
            let carrier = carrier::load_resolution(&st.cfg);
            let capability = e911::capability(carrier.as_ref());
            (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "ims": status,
                    "carrier": carrier,
                    "e911": capability,
                })),
            )
        }
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.to_string()),
    }
}

async fn notify_get_handler(State(st): State<AppState>) -> impl IntoResponse {
    if st.cfg.demo {
        let d = st.demo.lock().unwrap();
        return Json(json!({
            "ok": true,
            "notify": d.notify,
            "proxies": proxy::load_config(&st.cfg).proxies,
            "status": notify::status_snapshot(&st.cfg),
        }));
    }
    Json(json!({
        "ok": true,
        "notify": notify::load_config(&st.cfg),
        "proxies": proxy::load_config(&st.cfg).proxies,
        "status": notify::status_snapshot(&st.cfg),
    }))
}

async fn notify_set_handler(
    State(st): State<AppState>,
    Json(req): Json<NotifyConfig>,
) -> impl IntoResponse {
    if st.cfg.demo {
        st.demo.lock().unwrap().notify = req.clone();
        return (StatusCode::OK, Json(json!({ "ok": true, "notify": req })));
    }
    let cfg = st.cfg.clone();
    match tokio::task::spawn_blocking(move || notify::save_config(&cfg, req)).await {
        Ok(Ok(saved)) => (StatusCode::OK, Json(json!({ "ok": true, "notify": saved }))),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.to_string()),
    }
}

async fn notify_test_handler(
    State(st): State<AppState>,
    Json(req): Json<NotifyChannel>,
) -> impl IntoResponse {
    if st.cfg.demo {
        return (
            StatusCode::OK,
            Json(json!({ "ok": true, "response": "Demo test notification sent" })),
        );
    }
    let cfg = st.cfg.clone();
    match notify::test_channel(&cfg, &req).await {
        Ok(r) => (StatusCode::OK, Json(json!({ "ok": true, "response": r }))),
        Err(e) => err_resp(e),
    }
}

async fn notify_status_handler(State(st): State<AppState>) -> impl IntoResponse {
    Json(json!({ "ok": true, "status": notify::status_snapshot(&st.cfg) }))
}

async fn proxy_get_handler(State(st): State<AppState>) -> impl IntoResponse {
    let cfg = proxy::load_config(&st.cfg);
    Json(json!({
        "ok": true,
        "config": cfg,
        "status": st.local_proxy.status(),
    }))
}

async fn proxy_set_handler(
    State(st): State<AppState>,
    Json(req): Json<ProxyConfig>,
) -> impl IntoResponse {
    if st.cfg.demo {
        return (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "config": proxy::normalize_config(req),
                "status": st.local_proxy.status(),
            })),
        );
    }
    let cfg = st.cfg.clone();
    let saved = match tokio::task::spawn_blocking(move || proxy::save_config(&cfg, req)).await {
        Ok(Ok(saved)) => saved,
        Ok(Err(e)) => return err_resp(e),
        Err(e) => return err_resp(e.to_string()),
    };
    proxy::reconcile_local(&st.local_proxy, &saved).await;
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "config": saved,
            "status": st.local_proxy.status(),
        })),
    )
}

async fn proxy_test_handler(Json(req): Json<ProxyEntry>) -> impl IntoResponse {
    let result = egress::probe(&req).await;
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "result": result })),
    )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProxySubFetchReq {
    url: String,
    #[serde(default)]
    user_agent: String,
}

async fn proxy_sub_fetch_handler(Json(req): Json<ProxySubFetchReq>) -> impl IntoResponse {
    let snapshot = subscription::fetch_remote(&req.url, &req.user_agent).await;
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "snapshot": snapshot })),
    )
}

#[derive(Deserialize)]
struct ProxyParseLinkReq {
    link: String,
}

async fn proxy_parse_link_handler(Json(req): Json<ProxyParseLinkReq>) -> impl IntoResponse {
    match subscription::parse_content(&req.link) {
        Ok(nodes) => (StatusCode::OK, Json(json!({ "ok": true, "nodes": nodes }))),
        Err(error) => err_resp(error),
    }
}

// ---------------------------------------------------------------------------
// celmux-compatible proxy center API
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
struct UpstreamProxyBody {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    addr: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    flow: Option<String>,
    #[serde(default)]
    public_key: Option<String>,
    #[serde(default)]
    short_id: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    sni: Option<String>,
    #[serde(default)]
    transport: Option<String>,
    #[serde(default)]
    transport_path: Option<String>,
    #[serde(default)]
    transport_host: Option<String>,
    #[serde(default)]
    transport_service: Option<String>,
    #[serde(default)]
    obfs_password: Option<String>,
    #[serde(default)]
    skip_verify: Option<bool>,
    #[serde(default)]
    enabled: Option<bool>,
}

fn secret_masked(value: &str) -> bool {
    !value.is_empty() && value.chars().all(|c| c == '•' || c == '*')
}

fn accept_secret(target: &mut String, incoming: Option<String>) {
    if let Some(value) = incoming {
        // An empty field from an edit form means "leave it as saved"; a masked
        // placeholder must never be written back as the secret.
        if !value.is_empty() && !secret_masked(&value) {
            *target = value;
        }
    }
}

fn apply_upstream_body(base: Option<ProxyEntry>, body: UpstreamProxyBody) -> ProxyEntry {
    let mut p = base.unwrap_or_default();
    if let Some(v) = body.id {
        if base_is_new(&p) {
            p.id = v.trim().to_string();
        }
    }
    if let Some(v) = body.name {
        p.name = v.trim().to_string();
    }
    if let Some(v) = body.addr {
        p.addr = v.trim().to_string();
    }
    if let Some(v) = body.kind {
        p.kind = match v.trim().to_ascii_lowercase().as_str() {
            "" => "socks5".into(),
            "ss" => "shadowsocks".into(),
            other => other.to_string(),
        };
    }
    if let Some(v) = body.method {
        p.method = v.trim().to_ascii_lowercase();
    }
    if let Some(v) = body.flow {
        p.flow = v.trim().to_string();
    }
    if let Some(v) = body.public_key {
        p.public_key = v.trim().to_string();
    }
    if let Some(v) = body.short_id {
        p.short_id = v.trim().to_string();
    }
    if let Some(v) = body.username {
        p.username = v.trim().to_string();
    }
    accept_secret(&mut p.password, body.password);
    if let Some(v) = body.sni {
        p.sni = v.trim().to_string();
    }
    if let Some(v) = body.transport {
        p.transport = v.trim().to_ascii_lowercase();
    }
    if let Some(v) = body.transport_path {
        p.transport_path = v.trim().to_string();
    }
    if let Some(v) = body.transport_host {
        p.transport_host = v.trim().to_string();
    }
    if let Some(v) = body.transport_service {
        p.transport_service = v.trim().to_string();
    }
    accept_secret(&mut p.obfs_password, body.obfs_password);
    if let Some(v) = body.skip_verify {
        p.skip_verify = v;
    }
    if let Some(v) = body.enabled {
        p.enabled = v;
    }
    p
}

fn base_is_new(p: &ProxyEntry) -> bool {
    // A brand-new entry has no address and no id yet; only then is id writable.
    p.addr.is_empty() && p.id.is_empty()
}

fn upstream_proxy_json(p: &ProxyEntry) -> Value {
    let kind = if p.kind.trim().is_empty() {
        "socks5"
    } else {
        p.kind.trim()
    };
    json!({
        "id": p.id,
        "name": p.name,
        "addr": p.addr,
        "kind": kind,
        "method": p.method,
        "flow": p.flow,
        "public_key": p.public_key,
        "short_id": p.short_id,
        "username": p.username,
        "password": if p.password.is_empty() { String::new() } else { "••••••".to_string() },
        "sni": p.sni,
        "transport": p.transport,
        "transport_path": p.transport_path,
        "transport_host": p.transport_host,
        "transport_service": p.transport_service,
        "obfs_password": if p.obfs_password.is_empty() { String::new() } else { "••••••".to_string() },
        "obfs_password_set": !p.obfs_password.is_empty(),
        "skip_verify": p.skip_verify,
        "enabled": p.enabled,
    })
}

fn subscription_json(sub: &proxy::AirportSubscription) -> Value {
    let traffic = sub.traffic.as_ref().map(|t| {
        json!({"upload": t.upload, "download": t.download, "total": t.total, "expires_at": t.expires_at})
    });
    json!({
        "id": sub.id,
        "name": sub.name,
        "url": sub.url,
        "user_agent": if sub.user_agent.trim().is_empty() { "mihomo" } else { sub.user_agent.as_str() },
        "node_count": sub.node_count,
        "traffic": traffic,
        "fetched_at": sub.fetched_at,
        "last_error": sub.last_error,
    })
}

fn proxy_probe_error(result: &egress::EgressProbeResult) -> String {
    let diagnosis = match result.stage.as_str() {
        "config" => "出口配置不完整，请补齐该协议必填的字段",
        "proxy_tcp_connect" | "tcp_connect" => "无法与代理建立 TCP 连接，请检查地址、端口与防火墙",
        "proxy_handshake" | "socks5" => "代理未完成 SOCKS5 握手，请确认这是 SOCKS5 代理",
        "proxy_authentication" | "auth" => "前置代理认证失败，请检查凭据",
        "proxy_udp_associate" | "udp_associate" => {
            "代理不支持或拒绝 UDP Associate，VoWiFi 需要能转发 UDP 的代理"
        }
        "tls_handshake" | "tls" => "TLS 握手失败，请检查 SNI、证书以及出口是否接受该密码",
        "protocol" => "该协议无法探测",
        _ => "前置代理探测失败",
    };
    if result.error.trim().is_empty() {
        format!("前置代理探测失败: {diagnosis}")
    } else {
        format!("前置代理探测失败: {diagnosis}（{}）", result.error.trim())
    }
}

fn celmux_error(status: StatusCode, message: impl Into<String>) -> Response {
    (
        status,
        Json(json!({"status": "error", "message": message.into()})),
    )
        .into_response()
}

async fn upstream_list_handler(State(st): State<AppState>) -> impl IntoResponse {
    let pc = proxy::load_config(&st.cfg);
    let list: Vec<Value> = pc.proxies.iter().map(upstream_proxy_json).collect();
    Json(json!(list))
}

async fn upstream_create_handler(
    State(st): State<AppState>,
    Json(body): Json<UpstreamProxyBody>,
) -> Response {
    let proxy_entry = apply_upstream_body(None, body);
    if proxy_entry.id.trim().is_empty() {
        return celmux_error(StatusCode::BAD_REQUEST, "代理 ID 不能为空");
    }
    let mut pc = proxy::load_config(&st.cfg);
    if pc.proxies.iter().any(|p| p.id == proxy_entry.id) {
        return celmux_error(StatusCode::BAD_REQUEST, "前置代理 ID 已存在");
    }
    if let Err(e) = proxy::validate_entry(&proxy_entry) {
        return celmux_error(StatusCode::BAD_REQUEST, e);
    }
    let probe = egress::probe(&proxy_entry).await;
    if !probe.ok {
        return celmux_error(StatusCode::BAD_REQUEST, proxy_probe_error(&probe));
    }
    pc.proxies.push(proxy_entry);
    let cfg = st.cfg.clone();
    let saved = match tokio::task::spawn_blocking(move || proxy::save_config(&cfg, pc)).await {
        Ok(Ok(saved)) => saved,
        Ok(Err(e)) => return celmux_error(StatusCode::BAD_REQUEST, e),
        Err(e) => return celmux_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let _ = saved;
    (
        StatusCode::OK,
        Json(json!({"status": "ok", "message": "前置代理已保存，并已通过探测", "result": probe})),
    )
        .into_response()
}

async fn upstream_update_handler(
    State(st): State<AppState>,
    Path(id): Path<String>,
    Json(body): Json<UpstreamProxyBody>,
) -> Response {
    let mut pc = proxy::load_config(&st.cfg);
    let Some(base) = pc.proxies.iter().find(|p| p.id == id).cloned() else {
        return celmux_error(StatusCode::NOT_FOUND, "前置代理不存在");
    };
    if body
        .id
        .as_deref()
        .is_some_and(|value| !value.trim().is_empty() && value != id)
    {
        return celmux_error(StatusCode::BAD_REQUEST, "前置代理 ID 不可修改");
    }
    let proxy_entry = apply_upstream_body(Some(base), body);
    if let Err(e) = proxy::validate_entry(&proxy_entry) {
        return celmux_error(StatusCode::BAD_REQUEST, e);
    }
    let probe = egress::probe(&proxy_entry).await;
    if !probe.ok {
        return celmux_error(StatusCode::BAD_REQUEST, proxy_probe_error(&probe));
    }
    if let Some(slot) = pc.proxies.iter_mut().find(|p| p.id == id) {
        *slot = proxy_entry;
    } else {
        return celmux_error(StatusCode::NOT_FOUND, "前置代理不存在");
    }
    let cfg = st.cfg.clone();
    match tokio::task::spawn_blocking(move || proxy::save_config(&cfg, pc)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => return celmux_error(StatusCode::BAD_REQUEST, e),
        Err(e) => return celmux_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
    (
        StatusCode::OK,
        Json(json!({"status": "ok", "message": "前置代理已更新，并已通过探测", "result": probe})),
    )
        .into_response()
}

async fn upstream_delete_handler(State(st): State<AppState>, Path(id): Path<String>) -> Response {
    let mut pc = proxy::load_config(&st.cfg);
    if !pc.proxies.iter().any(|p| p.id == id) {
        return celmux_error(StatusCode::NOT_FOUND, "前置代理不存在");
    }
    pc.proxies.retain(|p| p.id != id);
    pc.country_rules.retain(|rule| rule.upstream_proxy_id != id);
    if pc.default_id == id {
        pc.default_id.clear();
    }
    if pc.vowifi_proxy_id == id {
        pc.vowifi_proxy_id.clear();
    }
    let cfg = st.cfg.clone();
    match tokio::task::spawn_blocking(move || proxy::save_config(&cfg, pc)).await {
        Ok(Ok(_)) => (
            StatusCode::OK,
            Json(json!({"status": "ok", "message": "前置代理已删除"})),
        )
            .into_response(),
        Ok(Err(e)) => celmux_error(StatusCode::BAD_REQUEST, e),
        Err(e) => celmux_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn upstream_probe_handler(State(st): State<AppState>, Path(id): Path<String>) -> Response {
    let pc = proxy::load_config(&st.cfg);
    let Some(entry) = pc.proxies.iter().find(|p| p.id == id).cloned() else {
        return celmux_error(StatusCode::NOT_FOUND, "前置代理不存在");
    };
    let probe = egress::probe(&entry).await;
    if probe.ok {
        (
            StatusCode::OK,
            Json(json!({"status": "ok", "message": "前置代理探测成功", "result": probe})),
        )
            .into_response()
    } else {
        celmux_error(StatusCode::BAD_REQUEST, proxy_probe_error(&probe))
    }
}

async fn upstream_countries_handler() -> impl IntoResponse {
    let list: Vec<Value> = country::country_table()
        .into_iter()
        .map(|(code, name, mccs)| json!({"country_code": code, "country_name": name, "mccs": mccs}))
        .collect();
    Json(json!(list))
}

fn country_rule_json(
    rule: &proxy::CountryRule,
    table: &[(&'static str, &'static str, Vec<String>)],
) -> Value {
    let found = table.iter().find(|(code, _, _)| *code == rule.country_code);
    json!({
        "country_code": rule.country_code,
        "country_name": found.map(|(_, name, _)| *name).unwrap_or(rule.country_code.as_str()),
        "mccs": found.map(|(_, _, mccs)| mccs.clone()).unwrap_or_default(),
        "upstream_proxy_id": rule.upstream_proxy_id,
        "enabled": rule.enabled,
        "updated_at": "",
    })
}

async fn upstream_country_rules_handler(State(st): State<AppState>) -> impl IntoResponse {
    let pc = proxy::load_config(&st.cfg);
    let table = country::country_table();
    let list: Vec<Value> = pc
        .country_rules
        .iter()
        .map(|rule| country_rule_json(rule, &table))
        .collect();
    Json(json!(list))
}

#[derive(Deserialize)]
struct CountryRuleBody {
    upstream_proxy_id: String,
    #[serde(default = "default_true_flag")]
    enabled: bool,
}

fn default_true_flag() -> bool {
    true
}

async fn upstream_country_rule_put_handler(
    State(st): State<AppState>,
    Path(code): Path<String>,
    Json(body): Json<CountryRuleBody>,
) -> Response {
    let code = code.trim().to_ascii_uppercase();
    if code.len() != 2 || !code.bytes().all(|b| b.is_ascii_alphabetic()) {
        return celmux_error(StatusCode::BAD_REQUEST, "国家代码无效");
    }
    let mut pc = proxy::load_config(&st.cfg);
    if !pc.proxies.iter().any(|p| p.id == body.upstream_proxy_id) {
        return celmux_error(StatusCode::BAD_REQUEST, "前置代理不存在");
    }
    pc.country_rules.retain(|rule| rule.country_code != code);
    pc.country_rules.push(proxy::CountryRule {
        country_code: code.clone(),
        upstream_proxy_id: body.upstream_proxy_id,
        enabled: body.enabled,
    });
    let rule = pc.country_rules.last().cloned().unwrap_or_default();
    let cfg = st.cfg.clone();
    match tokio::task::spawn_blocking(move || proxy::save_config(&cfg, pc)).await {
        Ok(Ok(_)) => {
            let table = country::country_table();
            Json(country_rule_json(&rule, &table)).into_response()
        }
        Ok(Err(e)) => celmux_error(StatusCode::BAD_REQUEST, e),
        Err(e) => celmux_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn upstream_country_rule_delete_handler(
    State(st): State<AppState>,
    Path(code): Path<String>,
) -> Response {
    let code = code.trim().to_ascii_uppercase();
    let mut pc = proxy::load_config(&st.cfg);
    pc.country_rules.retain(|rule| rule.country_code != code);
    let cfg = st.cfg.clone();
    match tokio::task::spawn_blocking(move || proxy::save_config(&cfg, pc)).await {
        Ok(Ok(_)) => (
            StatusCode::OK,
            Json(json!({"status": "ok", "message": "国家规则已删除，该国家将默认直连"})),
        )
            .into_response(),
        Ok(Err(e)) => celmux_error(StatusCode::BAD_REQUEST, e),
        Err(e) => celmux_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
struct SubscriptionBody {
    #[serde(default)]
    name: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    user_agent: String,
}

fn new_subscription_id(existing: &[proxy::AirportSubscription]) -> String {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut id = format!("sub-{stamp}");
    let mut n = 1;
    while existing.iter().any(|s| s.id == id) {
        id = format!("sub-{stamp}-{n}");
        n += 1;
    }
    id
}

async fn subscription_list_handler(State(st): State<AppState>) -> impl IntoResponse {
    let pc = proxy::load_config(&st.cfg);
    let list: Vec<Value> = pc.subscriptions.iter().map(subscription_json).collect();
    Json(json!(list))
}

async fn subscription_create_handler(
    State(st): State<AppState>,
    Json(body): Json<SubscriptionBody>,
) -> Response {
    let mut pc = proxy::load_config(&st.cfg);
    let id = new_subscription_id(&pc.subscriptions);
    let sub = proxy::AirportSubscription {
        id,
        name: body.name.trim().to_string(),
        url: body.url.trim().to_string(),
        user_agent: body.user_agent.trim().to_string(),
        enabled: true,
        ..Default::default()
    };
    if !(sub.url.starts_with("http://") || sub.url.starts_with("https://")) {
        return celmux_error(
            StatusCode::BAD_REQUEST,
            "订阅链接必须以 http:// 或 https:// 开头",
        );
    }
    pc.subscriptions.push(sub.clone());
    let cfg = st.cfg.clone();
    match tokio::task::spawn_blocking(move || proxy::save_config(&cfg, pc)).await {
        Ok(Ok(_)) => Json(subscription_json(&sub)).into_response(),
        Ok(Err(e)) => celmux_error(StatusCode::BAD_REQUEST, e),
        Err(e) => celmux_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn subscription_update_handler(
    State(st): State<AppState>,
    Path(id): Path<String>,
    Json(body): Json<SubscriptionBody>,
) -> Response {
    let mut pc = proxy::load_config(&st.cfg);
    let Some(slot) = pc.subscriptions.iter_mut().find(|s| s.id == id) else {
        return celmux_error(StatusCode::NOT_FOUND, "订阅不存在");
    };
    if !body.name.trim().is_empty() {
        slot.name = body.name.trim().to_string();
    }
    if !body.url.trim().is_empty() {
        if !(body.url.trim().starts_with("http://") || body.url.trim().starts_with("https://")) {
            return celmux_error(
                StatusCode::BAD_REQUEST,
                "订阅链接必须以 http:// 或 https:// 开头",
            );
        }
        slot.url = body.url.trim().to_string();
    }
    // PATCH clears the UA only when the field was explicitly sent; the form
    // always sends it, so an empty value restores the default mihomo UA.
    slot.user_agent = body.user_agent.trim().to_string();
    let out = slot.clone();
    let cfg = st.cfg.clone();
    match tokio::task::spawn_blocking(move || proxy::save_config(&cfg, pc)).await {
        Ok(Ok(_)) => Json(subscription_json(&out)).into_response(),
        Ok(Err(e)) => celmux_error(StatusCode::BAD_REQUEST, e),
        Err(e) => celmux_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn subscription_delete_handler(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> Response {
    let mut pc = proxy::load_config(&st.cfg);
    if !pc.subscriptions.iter().any(|s| s.id == id) {
        return celmux_error(StatusCode::NOT_FOUND, "订阅不存在");
    }
    pc.subscriptions.retain(|s| s.id != id);
    let cfg = st.cfg.clone();
    match tokio::task::spawn_blocking(move || proxy::save_config(&cfg, pc)).await {
        Ok(Ok(_)) => (
            StatusCode::OK,
            Json(json!({"status": "ok", "message": "机场订阅已删除"})),
        )
            .into_response(),
        Ok(Err(e)) => celmux_error(StatusCode::BAD_REQUEST, e),
        Err(e) => celmux_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn subscription_nodes_handler(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> Response {
    let pc = proxy::load_config(&st.cfg);
    let Some(sub) = pc.subscriptions.iter().find(|s| s.id == id).cloned() else {
        return celmux_error(StatusCode::NOT_FOUND, "订阅不存在");
    };
    let snapshot = subscription::fetch_remote(&sub.url, &sub.user_agent).await;
    let fetched = snapshot.error.is_none();
    let mut pc = proxy::load_config(&st.cfg);
    if let Some(slot) = pc.subscriptions.iter_mut().find(|s| s.id == id) {
        if fetched {
            slot.node_count = snapshot.node_count as u64;
            slot.fetched_at = Some(snapshot.fetched_at);
            slot.last_error = None;
            slot.traffic = snapshot.traffic.map(|t| proxy::SubscriptionTraffic {
                upload: t.upload,
                download: t.download,
                total: t.total,
                expires_at: t.expires_at,
            });
        } else {
            slot.last_error = snapshot.error.clone();
        }
    }
    let traffic = pc
        .subscriptions
        .iter()
        .find(|s| s.id == id)
        .and_then(|s| s.traffic.as_ref())
        .map(|t| {
            json!({"upload": t.upload, "download": t.download, "total": t.total, "expires_at": t.expires_at})
        });
    let fetched_at = pc
        .subscriptions
        .iter()
        .find(|s| s.id == id)
        .and_then(|s| s.fetched_at);
    let last_error = pc
        .subscriptions
        .iter()
        .find(|s| s.id == id)
        .and_then(|s| s.last_error.clone());
    let cfg = st.cfg.clone();
    if let Err(e) = tokio::task::spawn_blocking(move || proxy::save_config(&cfg, pc)).await {
        return celmux_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    // Keep the node list empty on a failed fetch so the dialog shows the error.
    let nodes = if fetched {
        serde_json::to_value(&snapshot.nodes).unwrap_or_else(|_| json!([]))
    } else {
        json!([])
    };
    Json(json!({
        "id": sub.id,
        "name": sub.name,
        "traffic": traffic,
        "fetched_at": fetched_at,
        "last_error": last_error,
        "nodes": nodes,
    }))
    .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BandsReq {
    bands: Vec<u8>,
    #[serde(default = "default_true")]
    apply_now: bool,
}

async fn bands_set_handler(
    State(st): State<AppState>,
    Json(req): Json<BandsReq>,
) -> impl IntoResponse {
    if st.cfg.demo {
        let mut d = st.demo.lock().unwrap();
        d.active_bands = if req.bands.is_empty() {
            vec![1, 3, 5, 8, 38, 39, 40, 41]
        } else {
            req.bands.clone()
        };
        d.band_mask = if req.bands.is_empty() {
            "149,0,0,0,224,1,0,0,0".into()
        } else {
            format!("custom({:?})", req.bands)
        };
        return (
            StatusCode::OK,
            Json(json!({ "ok": true, "response": "OK" })),
        );
    }
    let at = st.at.clone();
    match tokio::task::spawn_blocking(move || system::set_lte_bands(&at, &req.bands, req.apply_now))
        .await
    {
        Ok(Ok(resp)) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "response": resp })),
        ),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.to_string()),
    }
}

#[derive(Deserialize)]
struct AtReq {
    cmd: String,
}

async fn at_exec_handler(State(st): State<AppState>, Json(req): Json<AtReq>) -> impl IntoResponse {
    let cmd = req.cmd.trim().to_string();
    if cmd.is_empty() || !cmd.to_ascii_uppercase().starts_with("AT") {
        return err_resp("Command must start with AT");
    }
    if st.cfg.demo {
        return (
            StatusCode::OK,
            Json(json!({ "ok": true, "response": format!("{}\r\nOK", cmd) })),
        );
    }
    let at = st.at.clone();
    match tokio::task::spawn_blocking(move || at.exec(&cmd, 6000)).await {
        Ok(Ok(resp)) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "response": resp.trim() })),
        ),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.to_string()),
    }
}

async fn reboot_handler(State(st): State<AppState>) -> impl IntoResponse {
    if st.cfg.demo {
        return (
            StatusCode::OK,
            Json(json!({ "ok": true, "message": "Demo reboot simulated" })),
        );
    }
    tokio::spawn(async {
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        let _ = std::process::Command::new("reboot").status();
    });
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "message": "Rebooting ZTE U10S..." })),
    )
}
