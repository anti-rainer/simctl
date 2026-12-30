//! Same-origin carrier E911 portal proxy.
//!
//! NSDS returns the carrier's address page URL plus an opaque `server-data`
//! form body. That body must be POSTed byte-for-byte, which a browser form
//! cannot do (it percent-encodes the value a second time), and the carrier page
//! reports completion by calling JavaScript controller objects that only exist
//! in a native WebView. This module relays the page and its assets through the
//! panel origin, injects those controller objects, and forwards the page's own
//! API requests back to the carrier, so the operator can register the address
//! inside the E911 dialog.

use std::sync::{LazyLock, Mutex};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{Html, IntoResponse, Response};
use axum::Json;
use serde_json::json;

use crate::config::AppState;
use crate::http_client::{self, ParsedUrl};
use crate::proxy;

const RELAY_PREFIX: &str = "/api/ims/e911/portal/";
const BROWSER_UA: &str = "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 \
(KHTML, like Gecko) Chrome/126.0 Mobile Safari/537.36";

#[derive(Clone, Debug, Default)]
struct PortalSession {
    url: String,
    data: String,
    cookies: Vec<String>,
}

static PORTAL: LazyLock<Mutex<Option<PortalSession>>> = LazyLock::new(|| Mutex::new(None));

/// Remember the latest address page the carrier handed out.
pub fn remember_websheet(url: &str, data: &str) {
    let mut guard = PORTAL.lock().unwrap_or_else(|e| e.into_inner());
    *guard = Some(PortalSession {
        url: url.trim().to_string(),
        data: data.to_string(),
        cookies: Vec::new(),
    });
}

fn snapshot() -> Option<PortalSession> {
    PORTAL.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn remember_cookies(headers: &[(String, String)]) {
    let mut guard = PORTAL.lock().unwrap_or_else(|e| e.into_inner());
    let Some(session) = guard.as_mut() else {
        return;
    };
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("set-cookie") {
            continue;
        }
        let pair = value.split(';').next().unwrap_or("").trim().to_string();
        if pair.is_empty() {
            continue;
        }
        let key = pair.split('=').next().unwrap_or("").trim().to_string();
        session
            .cookies
            .retain(|held| held.split('=').next().unwrap_or("").trim() != key);
        session.cookies.push(pair);
    }
}

fn origin_of(url: &str) -> Result<String, String> {
    let parsed = ParsedUrl::parse(url)?;
    if !parsed.https {
        return Err("地址页面必须是 https".into());
    }
    if parsed.port == 443 {
        Ok(format!("https://{}", parsed.host))
    } else {
        Ok(format!("https://{}:{}", parsed.host, parsed.port))
    }
}

fn bridge_script() -> &'static str {
    r#"<script>
(function () {
  "use strict";
  (function shieldStores() {
    var denied = false;
    try { document.cookie; } catch (_) { denied = true; }
    if (denied) {
      try {
        Object.defineProperty(document, "cookie", {
          configurable: true,
          get: function () { return ""; },
          set: function () {}
        });
      } catch (_) {}
    }
    ["localStorage", "sessionStorage"].forEach(function (name) {
      var usable = false;
      try {
        var store = window[name];
        store.setItem("__probe__", "1");
        store.removeItem("__probe__");
        usable = true;
      } catch (_) { usable = false; }
      if (usable) { return; }
      var entries = {};
      var shim = {
        getItem: function (key) { return Object.prototype.hasOwnProperty.call(entries, key) ? entries[key] : null; },
        setItem: function (key, value) { entries[String(key)] = String(value); },
        removeItem: function (key) { delete entries[String(key)]; },
        clear: function () { entries = {}; },
        key: function (index) { var keys = Object.keys(entries); return index < keys.length ? keys[index] : null; },
        length: 0
      };
      Object.defineProperty(shim, "length", { get: function () { return Object.keys(entries).length; } });
      try {
        Object.defineProperty(window, name, { configurable: true, get: function () { return shim; } });
      } catch (_) {}
    });
  })();
  var relayRoot = null;
  try { relayRoot = new URL("/api/ims/e911/portal/", window.location.href).href; } catch (_) { relayRoot = null; }
  function route(value) {
    if (!relayRoot || typeof value !== "string") { return value; }
    if (value.charAt(0) !== "/" || value.indexOf("//") === 0) { return value; }
    if (value.indexOf(relayRoot) === 0) { return value; }
    return relayRoot + value.slice(1);
  }
  if (typeof window.fetch === "function") {
    var baseFetch = window.fetch;
    window.fetch = function (input, init) {
      var options = Object.assign({}, init, { credentials: "include" });
      if (typeof input === "string" || input instanceof URL) {
        return baseFetch.call(this, route(String(input)), options);
      }
      return baseFetch.call(this, input, options);
    };
  }
  if (window.XMLHttpRequest) {
    var baseOpen = window.XMLHttpRequest.prototype.open;
    window.XMLHttpRequest.prototype.open = function (method, url) {
      var args = Array.prototype.slice.call(arguments);
      args[1] = route(url);
      var opened = baseOpen.apply(this, args);
      this.withCredentials = true;
      return opened;
    };
  }
  if (navigator.sendBeacon) {
    var baseBeacon = navigator.sendBeacon;
    navigator.sendBeacon = function (url, data) { return baseBeacon.call(navigator, route(url), data); };
  }
  var sequence = 0;
  function report(method) {
    var id = Date.now().toString(36) + ":" + (++sequence);
    try { window.parent.postMessage({ source: "simctl-e911", method: method, id: id }, "*"); } catch (_) {}
  }
  var methods = [
    "entitlementChanged", "dismissFlow", "cancelButtonClicked", "cancelButtonPressed",
    "phoneServicesAccountStatusChanged", "CloseWebView", "closeWebView",
    "onCloseWebView", "workflowCompleted", "workflowAbandoned"
  ];
  var controllers = [
    "VoWiFiWebServiceFlow", "WiFiCallingWebViewController", "NsdsWebSheetController",
    "GooglePlayServicesWebViewController"
  ];
  for (var i = 0; i < controllers.length; i++) {
    var name = controllers[i];
    var target = window[name] || {};
    for (var j = 0; j < methods.length; j++) {
      (function (method) {
        if (typeof target[method] !== "function") {
          target[method] = function () { report(method); };
        }
      })(methods[j]);
    }
    try { Object.defineProperty(window, name, { configurable: true, value: target }); } catch (_) { window[name] = target; }
  }
})();
</script>"#
}

/// Rewrite root-relative `href`/`src`/`action` attributes so the page's own
/// assets and API requests come back through this relay. Protocol-relative
/// (`//host/...`) URLs keep pointing at the carrier's CDN.
fn rewrite_root_relative(html: &str) -> String {
    let mut out = html.to_string();
    for attr in ["href", "src", "action", "data-src"] {
        let marker = format!("{}=\"/", attr);
        let mut result = String::with_capacity(out.len() + 256);
        let mut rest = out.as_str();
        while let Some(pos) = rest.find(&marker) {
            let cut = pos + marker.len();
            result.push_str(&rest[..cut]);
            let after = &rest[cut..];
            if !after.starts_with('/') && !after.starts_with(RELAY_PREFIX.trim_start_matches('/')) {
                result.push_str(RELAY_PREFIX.trim_start_matches('/'));
            }
            rest = after;
        }
        result.push_str(rest);
        out = result;
    }
    out
}

fn inject_bridge(html: &str) -> String {
    let script = bridge_script();
    if let Some(pos) = html.find("<head") {
        let after_tag = html[pos..].find('>').map(|i| pos + i + 1);
        if let Some(tag_end) = after_tag {
            let mut out = String::with_capacity(html.len() + script.len());
            out.push_str(&html[..tag_end]);
            out.push_str(script);
            out.push_str(&html[tag_end..]);
            return out;
        }
    }
    format!("{}{}", script, html)
}

fn browser_headers(session: &PortalSession, extra: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut headers: Vec<(String, String)> = vec![("User-Agent".into(), BROWSER_UA.into())];
    if !session.cookies.is_empty() {
        headers.push(("Cookie".into(), session.cookies.join("; ")));
    }
    for (name, value) in extra {
        headers.retain(|(held, _)| !held.eq_ignore_ascii_case(name));
        headers.push(((*name).to_string(), (*value).to_string()));
    }
    headers
}

fn header_pairs(headers: &[(String, String)]) -> Vec<(&str, &str)> {
    headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect()
}

async fn fetch_upstream(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    proxy_entry: Option<&proxy::ProxyEntry>,
) -> Result<http_client::RawResponse, String> {
    match http_client::request_raw(method, url, headers, body, None, false).await {
        Ok(resp) if !matches!(resp.status, 403 | 407 | 451) => Ok(resp),
        direct => {
            let Some(proxy_entry) = proxy_entry else {
                return direct;
            };
            match http_client::request_raw(method, url, headers, body, Some(proxy_entry), false)
                .await
            {
                Ok(resp) => Ok(resp),
                Err(proxy_error) => match direct {
                    Ok(resp) => Ok(resp),
                    Err(direct_error) => Err(format!(
                        "直连失败: {direct_error}；代理 {} 失败: {proxy_error}",
                        proxy_entry.id
                    )),
                },
            }
        }
    }
}

fn default_proxy(st: &AppState) -> Option<proxy::ProxyEntry> {
    let config = proxy::load_config(&st.cfg);
    proxy::resolve_for_notification(&config, "")
}

/// Serve the carrier's address page from our origin with the JS bridge.
pub async fn portal_page_handler(State(st): State<AppState>) -> Response {
    let Some(session) = snapshot() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "尚无 E911 地址页面，请先重新检查" })),
        )
            .into_response();
    };
    let headers = browser_headers(
        &session,
        &[("Content-Type", "application/x-www-form-urlencoded")],
    );
    let header_refs = header_pairs(&headers);
    let proxy_entry = default_proxy(&st);
    let response = match fetch_upstream(
        "POST",
        &session.url,
        &header_refs,
        Some(session.data.as_bytes()),
        proxy_entry.as_ref(),
    )
    .await
    {
        Ok(resp) => resp,
        Err(e) => {
            return (
                StatusCode::BAD_GATEWAY,
                Html(format!(
                    "<!doctype html><meta charset=\"utf-8\"><body style=\"font-family:sans-serif;padding:16px\">地址页面加载失败：{}</body>",
                    html_escape(&e)
                )),
            )
                .into_response();
        }
    };
    remember_cookies(&response.headers);
    if !(200..300).contains(&response.status) {
        return (
            StatusCode::BAD_GATEWAY,
            Html(format!(
                "<!doctype html><meta charset=\"utf-8\"><body style=\"font-family:sans-serif;padding:16px\">运营商返回 HTTP {}（当前网络无法访问运营商地址页面时，请在代理中心配置上游代理后重试）</body>",
                response.status
            )),
        )
            .into_response();
    }
    let body = String::from_utf8_lossy(&response.body);
    let rewritten = rewrite_root_relative(&body);
    let html = inject_bridge(&rewritten);
    let mut resp = Html(html).into_response();
    if let Ok(v) = axum::http::HeaderValue::from_str("text/html; charset=utf-8") {
        resp.headers_mut()
            .insert(axum::http::header::CONTENT_TYPE, v);
    }
    resp
}

fn html_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn cors_headers(response: &mut Response, origin: Option<&str>, requested_headers: Option<&str>) {
    if !origin.is_some_and(|value| value.trim().eq_ignore_ascii_case("null")) {
        return;
    }
    let allowed = requested_headers
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("Content-Type, Accept")
        .to_string();
    let headers = response.headers_mut();
    headers.insert(
        axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN,
        axum::http::HeaderValue::from_static("null"),
    );
    headers.insert(
        axum::http::header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
        axum::http::HeaderValue::from_static("true"),
    );
    headers.insert(
        axum::http::header::ACCESS_CONTROL_ALLOW_METHODS,
        axum::http::HeaderValue::from_static("GET, POST, PUT, PATCH, DELETE, OPTIONS"),
    );
    if let Ok(value) = axum::http::HeaderValue::from_str(&allowed) {
        headers.insert(axum::http::header::ACCESS_CONTROL_ALLOW_HEADERS, value);
    }
    headers.insert(
        axum::http::header::ACCESS_CONTROL_MAX_AGE,
        axum::http::HeaderValue::from_static("600"),
    );
    headers.insert(
        axum::http::header::VARY,
        axum::http::HeaderValue::from_static("Origin"),
    );
}

/// Relay one request from the proxied carrier page back to the carrier.
pub async fn portal_relay_handler(
    State(st): State<AppState>,
    uri: Uri,
    method: Method,
    incoming: HeaderMap,
    body: Bytes,
) -> Response {
    let origin_header = incoming
        .get(axum::http::header::ORIGIN)
        .and_then(|v| v.to_str().ok());
    let requested_headers = incoming
        .get("access-control-request-headers")
        .and_then(|v| v.to_str().ok());
    if method == Method::OPTIONS {
        let mut resp = StatusCode::NO_CONTENT.into_response();
        cors_headers(&mut resp, origin_header, requested_headers);
        return resp;
    }
    let Some(session) = snapshot() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "尚无 E911 地址页面" })),
        )
            .into_response();
    };
    let path = uri.path();
    let upstream_path = if let Some(rest) = path.strip_prefix(RELAY_PREFIX) {
        rest.to_string()
    } else if let Some(rest) = path.strip_prefix("/softphone/") {
        format!("softphone/{}", rest)
    } else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if upstream_path.is_empty() || upstream_path.contains("..") || upstream_path.contains("://") {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Ok(origin) = origin_of(&session.url) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let upstream_url = match uri.query() {
        Some(query) => format!("{}/{}?{}", origin, upstream_path, query),
        None => format!("{}/{}", origin, upstream_path),
    };
    let mut forwarded: Vec<(String, String)> = Vec::new();
    for (name, value) in incoming.iter() {
        let lower = name.as_str().to_ascii_lowercase();
        if lower.starts_with("sec-")
            || matches!(
                lower.as_str(),
                "host"
                    | "origin"
                    | "referer"
                    | "cookie"
                    | "content-length"
                    | "connection"
                    | "transfer-encoding"
                    | "accept-encoding"
                    | "user-agent"
                    | "upgrade-insecure-requests"
                    | "te"
                    | "expect"
                    | "priority"
            )
        {
            continue;
        }
        if let Ok(text) = value.to_str() {
            forwarded.push((name.as_str().to_string(), text.to_string()));
        }
    }
    let extra_refs: Vec<(&str, &str)> = forwarded
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let headers = browser_headers(&session, &extra_refs);
    let header_refs = header_pairs(&headers);
    let body_opt = if matches!(method, Method::GET | Method::HEAD) || body.is_empty() {
        None
    } else {
        Some(body.as_ref())
    };
    let proxy_entry = default_proxy(&st);
    let response = match fetch_upstream(
        method.as_str(),
        &upstream_url,
        &header_refs,
        body_opt,
        proxy_entry.as_ref(),
    )
    .await
    {
        Ok(resp) => resp,
        Err(e) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({ "ok": false, "error": e })),
            )
                .into_response();
        }
    };
    remember_cookies(&response.headers);
    let mut builder = Response::builder().status(response.status);
    if let Some(ctype) = response.header("content-type") {
        builder = builder.header("content-type", ctype);
    }
    if let Some(cache) = response.header("cache-control") {
        builder = builder.header("cache-control", cache);
    }
    if let Some(location) = response.header("location") {
        let rewritten = rewrite_location(location, &origin);
        builder = builder.header("location", rewritten.as_str());
    }
    let mut resp = match builder.body(axum::body::Body::from(response.body)) {
        Ok(resp) => resp,
        Err(_) => return StatusCode::BAD_GATEWAY.into_response(),
    };
    cors_headers(&mut resp, origin_header, requested_headers);
    resp
}

fn rewrite_location(location: &str, origin: &str) -> String {
    let trimmed = location.trim();
    if let Some(rest) = trimmed.strip_prefix(origin) {
        let path = rest.trim_start_matches('/');
        return format!("{}{}", RELAY_PREFIX, path);
    }
    if let Some(rest) = trimmed.strip_prefix('/') {
        if !rest.starts_with('/') {
            return format!("{}{}", RELAY_PREFIX, rest);
        }
    }
    trimmed.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_relative_assets_go_through_the_relay_but_cdn_urls_do_not() {
        let html = r#"<base href="/softphone/"><script src="/J5mJW/x.js"></script><link href="//www.att.com/a.css"><a href="help.html">"#;
        let out = rewrite_root_relative(html);
        assert!(out.contains("href=\"/api/ims/e911/portal/softphone/\""));
        assert!(out.contains("src=\"/api/ims/e911/portal/J5mJW/x.js\""));
        assert!(out.contains("href=\"//www.att.com/a.css\""));
        assert!(out.contains("href=\"help.html\""));
    }

    #[test]
    fn bridge_is_injected_before_the_carrier_scripts() {
        let html =
            "<html><head><script>var SoftPhoneToken = \"x\";</script></head><body></body></html>";
        let out = inject_bridge(html);
        let bridge = out.find("simctl-e911").expect("bridge marker");
        let carrier = out.find("SoftPhoneToken").expect("carrier script");
        assert!(bridge < carrier);
    }
}
