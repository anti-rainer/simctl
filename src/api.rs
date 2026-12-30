//! Axum HTTP router and JSON REST handlers for `simctl`.

use axum::extract::{ConnectInfo, State};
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
