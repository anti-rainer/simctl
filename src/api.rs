//! Axum HTTP router and JSON REST handlers for `simctl`.

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::config::AppState;
use crate::euicc::{self, DownloadRequest};
use crate::ims::{self, ImsConfig};
use crate::sms::{self, SendSmsRequest};
use crate::system;
use crate::wifi::{self, WifiConfig};

const INDEX_HTML: &str = include_str!("../web/index.html");

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index_handler))
        .route("/api/overview", get(overview_handler))
        .route("/api/esim", get(esim_list_handler))
        .route("/api/esim/enable", post(esim_enable_handler))
        .route("/api/esim/disable", post(esim_disable_handler))
        .route("/api/esim/delete", post(esim_delete_handler))
        .route("/api/esim/nickname", post(esim_nickname_handler))
        .route("/api/esim/download", post(esim_download_handler))
        .route("/api/esim/notification/process", post(esim_notif_handler))
        .route("/api/sms", get(sms_list_handler))
        .route("/api/sms/send", post(sms_send_handler))
        .route("/api/sms/reinit", post(sms_reinit_handler))
        .route("/api/wifi", get(wifi_get_handler).post(wifi_set_handler))
        .route("/api/ims", get(ims_get_handler).post(ims_set_handler))
        .route("/api/system/bands", post(bands_set_handler))
        .with_state(state)
}

async fn index_handler() -> Html<&'static str> {
    Html(INDEX_HTML)
}

fn err_resp(msg: impl Into<String>) -> (StatusCode, Json<Value>) {
    (StatusCode::BAD_REQUEST, Json(json!({ "ok": false, "error": msg.into() })))
}

async fn overview_handler(State(st): State<AppState>) -> impl IntoResponse {
    if st.cfg.demo {
        let d = st.demo.lock().unwrap();
        return Json(json!({
            "demo": true,
            "system": d.system_info(),
            "ims": d.ims,
            "wifi": d.wifi,
            "smsCount": d.messages.len(),
            "profileCount": d.profiles.len(),
        }));
    }
    let st_c = st.clone();
    let res = tokio::task::spawn_blocking(move || {
        let sys = system::read_system(&st_c.at);
        let ims = ims::read_status(&st_c.cfg);
        let wf = wifi::get_status(&st_c.cfg);
        let msgs = sms::list_messages(&st_c.cfg);
        json!({
            "demo": false,
            "system": sys,
            "ims": ims,
            "wifi": wf,
            "smsCount": msgs.len(),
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
        // Stop stale IMS session from previous SIM before STK refresh
        ims::stop_daemon(&cfg);
        let _ = std::process::Command::new("ifconfig").args(["wan2", "down"]).status();
        euicc::enable_profile(&at, &req.iccid, req.refresh)
    })
    .await
    {
        Ok(Ok(code)) => {
            if code == 0 && req.refresh {
                // After SIM finishes STK refresh (~12s), re-init stock SMS & restart IMS for new IMSI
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
            (StatusCode::OK, Json(json!({ "ok": code == 0, "result": code })))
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
        let _ = std::process::Command::new("ifconfig").args(["wan2", "down"]).status();
        euicc::disable_profile(&at, &req.iccid, req.refresh)
    })
    .await
    {
        Ok(Ok(code)) => (StatusCode::OK, Json(json!({ "ok": code == 0, "result": code }))),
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
        Ok(Ok(code)) => (StatusCode::OK, Json(json!({ "ok": code == 0, "result": code }))),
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
        Ok(Ok(code)) => (StatusCode::OK, Json(json!({ "ok": code == 0, "result": code }))),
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
        return (StatusCode::OK, Json(json!({ "ok": true, "address": "smdp.example.net" })));
    }
    match euicc::process_notification(&st.at, req.seq_number, req.remove).await {
        Ok(addr) => (StatusCode::OK, Json(json!({ "ok": true, "address": addr }))),
        Err(e) => err_resp(e),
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
        return (StatusCode::OK, Json(json!({ "ok": true, "message": "Demo SMS re-initialized" })));
    }
    match sms::trigger_u10s_sms_hot_reinit() {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true, "message": "Sent 0x1009 IPC SMS re-init" }))),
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

async fn ims_get_handler(State(st): State<AppState>) -> impl IntoResponse {
    if st.cfg.demo {
        let d = st.demo.lock().unwrap();
        return Json(json!({ "ok": true, "ims": d.ims }));
    }
    let status = ims::read_status(&st.cfg);
    Json(json!({ "ok": true, "ims": status }))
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
        d.ims.state = if req.mode == "off" { "stopped".into() } else { "registered".into() };
        return (StatusCode::OK, Json(json!({ "ok": true, "ims": d.ims })));
    }
    let cfg = st.cfg.clone();
    match tokio::task::spawn_blocking(move || ims::apply_and_restart(&cfg, &req)).await {
        Ok(Ok(status)) => (StatusCode::OK, Json(json!({ "ok": true, "ims": status }))),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.to_string()),
    }
}

#[derive(Deserialize)]
struct BandsReq {
    bands: Vec<u8>,
}

async fn bands_set_handler(
    State(st): State<AppState>,
    Json(req): Json<BandsReq>,
) -> impl IntoResponse {
    if st.cfg.demo {
        let mut d = st.demo.lock().unwrap();
        d.band_mask = if req.bands.is_empty() {
            "149,0,0,0,224,1,0,0,0".into()
        } else {
            format!("custom({:?})", req.bands)
        };
        return (StatusCode::OK, Json(json!({ "ok": true, "response": "OK" })));
    }
    let at = st.at.clone();
    match tokio::task::spawn_blocking(move || system::set_lte_bands(&at, &req.bands)).await {
        Ok(Ok(resp)) => (StatusCode::OK, Json(json!({ "ok": true, "response": resp.trim() }))),
        Ok(Err(e)) => err_resp(e),
        Err(e) => err_resp(e.to_string()),
    }
}
