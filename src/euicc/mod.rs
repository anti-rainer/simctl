//! High-level GSMA SGP.22 LPA facade for reading, switching, deleting,
//! and downloading eSIM profiles on ZTE U10S.

pub mod apdu;
pub mod der;
pub mod es10;
pub mod es9p;

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::at::AtClient;
use crate::euicc::apdu::{ApduSession, DEFAULT_ISDR_AID};
use crate::euicc::es10::{EuiccChipInfo, NotificationInfo, ProfileInfo};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivationCode {
    pub smdp: String,
    pub matching_id: String,
    pub oid: String,
    pub cc_required: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadRequest {
    pub activation_code: String,
    pub confirmation_code: Option<String>,
    pub imei: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadOutcome {
    pub ok: bool,
    pub smdp: String,
    pub seq_number: u64,
    pub notification_sent: bool,
    pub message: String,
}

pub fn parse_activation_code(raw: &str) -> Result<ActivationCode, String> {
    let s = raw.trim().strip_prefix("LPA:").unwrap_or(raw.trim());
    let parts: Vec<&str> = s.split('$').collect();
    if parts.len() < 2 || parts[0] != "1" {
        return Err("Invalid activation code (expected LPA:1$<SM-DP+>$<MatchingID>)".into());
    }
    Ok(ActivationCode {
        smdp: parts[1].trim().to_string(),
        matching_id: parts.get(2).copied().unwrap_or("").trim().to_string(),
        oid: parts.get(3).copied().unwrap_or("").trim().to_string(),
        cc_required: parts.get(4).copied().unwrap_or("").trim() == "1",
    })
}

pub fn read_chip_and_profiles(
    at: &AtClient,
) -> Result<(EuiccChipInfo, Vec<ProfileInfo>, Vec<NotificationInfo>), String> {
    let sess = ApduSession::open(at, DEFAULT_ISDR_AID)?;
    let chip = es10::get_euicc_info2(&sess)?;
    let profiles = es10::get_profiles_info(&sess)?;
    let notifs = es10::list_notifications(&sess).unwrap_or_default();
    Ok((chip, profiles, notifs))
}

pub fn enable_profile(at: &AtClient, iccid: &str, refresh: bool) -> Result<u64, String> {
    let sess = ApduSession::open(at, DEFAULT_ISDR_AID)?;
    es10::enable_profile(&sess, iccid, refresh)
}

pub fn disable_profile(at: &AtClient, iccid: &str, refresh: bool) -> Result<u64, String> {
    let sess = ApduSession::open(at, DEFAULT_ISDR_AID)?;
    es10::disable_profile(&sess, iccid, refresh)
}

pub fn delete_profile(at: &AtClient, iccid: &str) -> Result<u64, String> {
    let sess = ApduSession::open(at, DEFAULT_ISDR_AID)?;
    es10::delete_profile(&sess, iccid)
}

pub fn set_nickname(at: &AtClient, iccid: &str, nickname: &str) -> Result<u64, String> {
    let sess = ApduSession::open(at, DEFAULT_ISDR_AID)?;
    es10::set_nickname(&sess, iccid, nickname)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationProcessResult {
    pub seq_number: u64,
    pub operation: String,
    pub address: String,
    pub ok: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchNotificationOutcome {
    pub total: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub results: Vec<NotificationProcessResult>,
}

pub async fn process_notification(
    at: &AtClient,
    seq: u64,
    remove_after: bool,
) -> Result<String, String> {
    let (addr, b64_notif) = {
        let sess = ApduSession::open(at, DEFAULT_ISDR_AID)?;
        es10::retrieve_notification(&sess, seq)?
    };
    if addr.is_empty() {
        return Err("Notification has no target SM-DP+ address".into());
    }
    let payload = json!({ "pendingNotification": b64_notif });
    let mut last_err = String::new();
    let mut delivered = false;
    for attempt in 0..2 {
        match es9p::post_json(&addr, "/gsma/rsp2/es9plus/handleNotification", &payload).await {
            Ok(_) => {
                delivered = true;
                break;
            }
            Err(e) => {
                eprintln!(
                    "[simctl notif] seq={} addr={} attempt={} err={}",
                    seq,
                    addr,
                    attempt + 1,
                    e
                );
                let is_smdp_reject = e.starts_with("SM-DP+ Failed");
                last_err = e;
                if is_smdp_reject || attempt == 1 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        }
    }
    if !delivered {
        return Err(last_err);
    }
    if remove_after {
        let sess = ApduSession::open(at, DEFAULT_ISDR_AID)?;
        let _ = es10::remove_notification(&sess, seq);
    }
    Ok(addr)
}

pub fn remove_notification_only(at: &AtClient, seq: u64) -> Result<u64, String> {
    let sess = ApduSession::open(at, DEFAULT_ISDR_AID)?;
    es10::remove_notification(&sess, seq)
}

pub async fn process_all_notifications(
    at: &AtClient,
    remove_after: bool,
) -> Result<BatchNotificationOutcome, String> {
    let list = {
        let sess = ApduSession::open(at, DEFAULT_ISDR_AID)?;
        es10::list_notifications(&sess)?
    };
    let total = list.len();
    let mut succeeded = 0usize;
    let mut failed = 0usize;
    let mut results = Vec::with_capacity(total);

    for (idx, n) in list.into_iter().enumerate() {
        if idx > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        match process_notification(at, n.seq_number, remove_after).await {
            Ok(addr) => {
                succeeded += 1;
                results.push(NotificationProcessResult {
                    seq_number: n.seq_number,
                    operation: n.operation,
                    address: addr,
                    ok: true,
                    error: None,
                });
            }
            Err(e) => {
                failed += 1;
                results.push(NotificationProcessResult {
                    seq_number: n.seq_number,
                    operation: n.operation,
                    address: n.address,
                    ok: false,
                    error: Some(e),
                });
            }
        }
    }

    Ok(BatchNotificationOutcome {
        total,
        succeeded,
        failed,
        results,
    })
}

/// Execute complete SGP.22 profile download (ES10b + ES9+ HTTPS SM-DP+ + BPP load).
pub async fn download_profile(
    at: &AtClient,
    req: &DownloadRequest,
) -> Result<DownloadOutcome, String> {
    let ac = parse_activation_code(&req.activation_code)?;
    let mut smdp = ac.smdp.clone();

    let (challenge, info1) = {
        let sess = ApduSession::open(at, DEFAULT_ISDR_AID)?;
        if smdp.is_empty() {
            let (def, _) = es10::get_configured_addresses(&sess)?;
            smdp = def;
        }
        if smdp.is_empty() {
            return Err("Empty SM-DP+ address".into());
        }
        let ch = es10::get_euicc_challenge(&sess)?;
        let i1 = es10::get_euicc_info1(&sess)?;
        (ch, i1)
    };

    // 1. ES9+ InitiateAuthentication
    let init_resp = es9p::post_json(
        &smdp,
        "/gsma/rsp2/es9plus/initiateAuthentication",
        &json!({
            "euiccChallenge": challenge,
            "euiccInfo1": info1,
            "smdpAddress": smdp,
        }),
    )
    .await?;

    let tx_id_str = init_resp["transactionId"]
        .as_str()
        .ok_or_else(|| "ES9+: missing transactionId".to_string())?
        .to_string();
    let s1 = init_resp["serverSigned1"]
        .as_str()
        .ok_or_else(|| "ES9+: missing serverSigned1".to_string())?;
    let sig1 = init_resp["serverSignature1"]
        .as_str()
        .ok_or_else(|| "ES9+: missing serverSignature1".to_string())?;
    let pkid = init_resp["euiccCiPKIdToBeUsed"]
        .as_str()
        .ok_or_else(|| "ES9+: missing euiccCiPKIdToBeUsed".to_string())?;
    let cert = init_resp["serverCertificate"]
        .as_str()
        .ok_or_else(|| "ES9+: missing serverCertificate".to_string())?;

    // 2. ES10b AuthenticateServer
    let (tx_id_bin, auth_resp) = {
        let sess = ApduSession::open(at, DEFAULT_ISDR_AID)?;
        es10::authenticate_server(
            &sess,
            s1,
            sig1,
            pkid,
            cert,
            &ac.matching_id,
            req.imei.as_deref(),
        )?
    };

    // 3. ES9+ AuthenticateClient
    let ac_resp = match es9p::post_json(
        &smdp,
        "/gsma/rsp2/es9plus/authenticateClient",
        &json!({
            "transactionId": tx_id_str,
            "authenticateServerResponse": auth_resp,
        }),
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            try_cancel(at, &smdp, &tx_id_str, &tx_id_bin, 0).await;
            return Err(e);
        }
    };

    let s2 = ac_resp["smdpSigned2"]
        .as_str()
        .ok_or_else(|| "ES9+: missing smdpSigned2".to_string())?;
    let sig2 = ac_resp["smdpSignature2"]
        .as_str()
        .ok_or_else(|| "ES9+: missing smdpSignature2".to_string())?;
    let smdp_cert = ac_resp["smdpCertificate"]
        .as_str()
        .ok_or_else(|| "ES9+: missing smdpCertificate".to_string())?;

    // 4. ES10b PrepareDownload
    let prep_res = {
        let sess = ApduSession::open(at, DEFAULT_ISDR_AID)?;
        es10::prepare_download(&sess, s2, sig2, smdp_cert, req.confirmation_code.as_deref())
    };
    let prep_resp = match prep_res {
        Ok(v) => v,
        Err(e) => {
            try_cancel(at, &smdp, &tx_id_str, &tx_id_bin, 0).await;
            return Err(e);
        }
    };

    // 5. ES9+ GetBoundProfilePackage
    let bpp_resp = match es9p::post_json(
        &smdp,
        "/gsma/rsp2/es9plus/getBoundProfilePackage",
        &json!({
            "transactionId": tx_id_str,
            "prepareDownloadResponse": prep_resp,
        }),
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            try_cancel(at, &smdp, &tx_id_str, &tx_id_bin, 0).await;
            return Err(e);
        }
    };

    let b64_bpp = bpp_resp["boundProfilePackage"]
        .as_str()
        .ok_or_else(|| "ES9+: missing boundProfilePackage".to_string())?;

    // 6. ES10b LoadBoundProfilePackage
    let res = {
        let sess = ApduSession::open(at, DEFAULT_ISDR_AID)?;
        es10::load_bpp(&sess, b64_bpp)?
    };

    // 7. Best-effort install notification delivery to SM-DP+
    let notif_sent = if res.seq_number > 0 {
        process_notification(at, res.seq_number, true).await.is_ok()
    } else {
        false
    };

    Ok(DownloadOutcome {
        ok: res.ok,
        smdp,
        seq_number: res.seq_number,
        notification_sent: notif_sent,
        message: "Profile installed successfully".into(),
    })
}

async fn try_cancel(at: &AtClient, smdp: &str, tx_id_str: &str, tx_id_bin: &[u8], reason: u8) {
    let cancel_b64 = {
        if let Ok(sess) = ApduSession::open(at, DEFAULT_ISDR_AID) {
            es10::cancel_session(&sess, tx_id_bin, reason).ok()
        } else {
            None
        }
    };
    if let Some(c) = cancel_b64 {
        let _ = es9p::post_json(
            smdp,
            "/gsma/rsp2/es9plus/cancelSession",
            &json!({
                "transactionId": tx_id_str,
                "cancelSessionResponse": c,
            }),
        )
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn activation_code_parse() {
        let ac = parse_activation_code("LPA:1$smdp.example.com$MATCH-1234$1.2.3$1").unwrap();
        assert_eq!(ac.smdp, "smdp.example.com");
        assert_eq!(ac.matching_id, "MATCH-1234");
        assert_eq!(ac.oid, "1.2.3");
        assert!(ac.cc_required);
    }
}
