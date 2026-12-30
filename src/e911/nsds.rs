//! AT&T / GCI NSDS Wi-Fi Calling staging flow (E911 address registration).
//!
//! The carrier answers two authenticated rounds over one endpoint. Round one
//! uses EAP-AKA against the USIM to authenticate and asks whether Wi-Fi Calling
//! is entitled; round two asks about the emergency address and returns the
//! carrier's own address page URL and token when the operator has to act.

use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha1::Digest as Sha1Digest;
use sha1::Sha1;

use crate::at::AtClient;
use crate::carrier::{CarrierIdentity, CarrierResolution};
use crate::config::Config;

const MSG_AUTH: i32 = 1;
const MSG_ENTITLEMENT: i32 = 2;
const MSG_MSISDN: i32 = 3;
const MSG_LOCATION: i32 = 4;
const METHOD_AUTH: &str = "3gppAuthentication";
const METHOD_ENTITLEMENT: &str = "serviceEntitlementStatus";
const METHOD_MSISDN: &str = "getMSISDN";
const METHOD_LOCATION: &str = "manageLocationAndTC";
const SERVICE_VOWIFI: &str = "vowifi";
const CODE_SUCCESS: i32 = 1000;
const CODE_CHALLENGE: i32 = 1003;
const CODE_NOT_ENTITLED: i32 = 1048;
const LOCATION_UPDATE_OK: i32 = 2501;
const LOCATION_NOT_REQUIRED: i32 = 2502;
const ATT_SERVER: &str = "https://sentitlement2.mobile.att.net/WFC";
const GCI_SERVER: &str = "https://ses.epdg.gci.net/generic_devices";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Purpose {
    Activation,
    AddressUpdate,
    AddressRecheck,
}

impl Purpose {
    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "activation" => Self::Activation,
            "address_recheck" | "recheck" => Self::AddressRecheck,
            _ => Self::AddressUpdate,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Websheet {
    pub url: String,
    pub data: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub title: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub client_name: String,
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckResult {
    pub supported: bool,
    pub carrier: String,
    pub protocol: String,
    pub action: String,
    pub entitled: bool,
    pub address_settled: bool,
    pub address_not_required: bool,
    pub msisdn: String,
    pub location_code: i32,
    pub location_status: Option<bool>,
    pub tc_status: Option<bool>,
    pub address_id: String,
    pub expires_at: String,
    pub websheet: Option<Websheet>,
    pub message: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
struct Answer {
    #[serde(rename = "message-id", default)]
    message_id: i32,
    #[serde(rename = "response-code", default)]
    response_code: i32,
    #[serde(rename = "aka-challenge", default)]
    aka_challenge: String,
    #[serde(rename = "aka-token", default)]
    aka_token: String,
    #[serde(rename = "service-entitlement", default)]
    service_entitlement: Vec<ServiceEntitlement>,
    #[serde(default)]
    msisdn: String,
    #[serde(rename = "service-fingerprint", default)]
    service_fingerprint: String,
    #[serde(rename = "location-status", default)]
    location_status: Option<bool>,
    #[serde(rename = "tc-status", default)]
    tc_status: Option<bool>,
    #[serde(rename = "server-url", default)]
    server_url: String,
    #[serde(rename = "server-data", default)]
    server_data: String,
    #[serde(rename = "address-id", default)]
    address_id: String,
    #[serde(rename = "aid-expiration", default)]
    aid_expiration: String,
    #[serde(flatten)]
    extra: serde_json::Map<String, serde_json::Value>,
}

#[derive(Clone, Debug, Default, Deserialize)]
struct ServiceEntitlement {
    #[serde(rename = "service-name", default)]
    service_name: String,
    #[serde(rename = "entitlement-status", default)]
    entitlement_status: i32,
    #[serde(rename = "on-demand-prov", default)]
    on_demand_prov: Option<bool>,
}

#[derive(Clone, Debug, Serialize)]
struct Question {
    #[serde(rename = "message-id")]
    message_id: i32,
    method: String,
    #[serde(rename = "device-id")]
    device_id: String,
    #[serde(rename = "device-type", skip_serializing_if = "Option::is_none")]
    device_type: Option<i32>,
    #[serde(rename = "os-type", skip_serializing_if = "Option::is_none")]
    os_type: Option<i32>,
    #[serde(rename = "device-name", skip_serializing_if = "String::is_empty")]
    device_name: String,
    #[serde(rename = "imsi-eap", skip_serializing_if = "String::is_empty")]
    imsi_eap: String,
    #[serde(rename = "aka-challenge-rsp", skip_serializing_if = "String::is_empty")]
    aka_challenge_rsp: String,
    #[serde(rename = "aka-token", skip_serializing_if = "String::is_empty")]
    aka_token: String,
    #[serde(rename = "service-list", skip_serializing_if = "Vec::is_empty")]
    service_list: Vec<String>,
    #[serde(
        rename = "service-fingerprint",
        skip_serializing_if = "String::is_empty"
    )]
    service_fingerprint: String,
}

impl Question {
    fn new(message_id: i32, method: &str) -> Self {
        Self {
            message_id,
            method: method.to_string(),
            device_id: String::new(),
            device_type: None,
            os_type: None,
            device_name: String::new(),
            imsi_eap: String::new(),
            aka_challenge_rsp: String::new(),
            aka_token: String::new(),
            service_list: Vec::new(),
            service_fingerprint: String::new(),
        }
    }
}

#[derive(Clone, Copy)]
struct Profile {
    mcc: &'static str,
    mnc: &'static str,
    server_url: &'static str,
}

const PROFILES: &[Profile] = &[
    Profile {
        mcc: "310",
        mnc: "030",
        server_url: ATT_SERVER,
    },
    Profile {
        mcc: "310",
        mnc: "150",
        server_url: ATT_SERVER,
    },
    Profile {
        mcc: "310",
        mnc: "170",
        server_url: ATT_SERVER,
    },
    Profile {
        mcc: "310",
        mnc: "280",
        server_url: ATT_SERVER,
    },
    Profile {
        mcc: "310",
        mnc: "380",
        server_url: ATT_SERVER,
    },
    Profile {
        mcc: "310",
        mnc: "410",
        server_url: ATT_SERVER,
    },
    Profile {
        mcc: "310",
        mnc: "560",
        server_url: ATT_SERVER,
    },
    Profile {
        mcc: "310",
        mnc: "950",
        server_url: ATT_SERVER,
    },
    Profile {
        mcc: "311",
        mnc: "180",
        server_url: ATT_SERVER,
    },
    Profile {
        mcc: "313",
        mnc: "100",
        server_url: ATT_SERVER,
    },
    Profile {
        mcc: "311",
        mnc: "370",
        server_url: GCI_SERVER,
    },
];

fn digits(value: &str) -> &str {
    value.trim()
}

fn same_plmn(profile_mcc: &str, profile_mnc: &str, mcc: &str, mnc: &str) -> bool {
    let p_mcc = digits(profile_mcc).trim_start_matches('0');
    let p_mnc = digits(profile_mnc).trim_start_matches('0');
    let d_mcc = mcc.trim().trim_start_matches('0');
    let d_mnc = mnc.trim().trim_start_matches('0');
    p_mcc == d_mcc && p_mnc == d_mnc
}

fn profile_for(carrier: &CarrierResolution) -> Result<Profile, String> {
    PROFILES
        .iter()
        .copied()
        .find(|p| same_plmn(p.mcc, p.mnc, &carrier.mcc, &carrier.mnc))
        .ok_or_else(|| {
            format!(
                "运营商 PLMN {}{} 不支持 AT&T NSDS 地址流程",
                carrier.mcc, carrier.mnc
            )
        })
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{:02X}", byte);
    }
    out
}

fn parse_hex(text: &str) -> Option<Vec<u8>> {
    let hex: String = text.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() < 2 || !hex.len().is_multiple_of(2) {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
    }
    Some(out)
}

fn parse_csim_hex(response: &str) -> Option<Vec<u8>> {
    let pos = response.find("+CSIM:")?;
    let rest = &response[pos + 6..];
    let comma = rest.find(',')?;
    let value = rest[comma + 1..].trim().trim_matches('"');
    parse_hex(value)
}

struct AkaResult {
    res: Vec<u8>,
    ck: [u8; 16],
    ik: [u8; 16],
}

fn usim_aka(at: &AtClient, rand: &[u8; 16], autn: &[u8; 16]) -> Result<AkaResult, String> {
    let cmd = format!(
        "AT+CSIM=80,008800812210{}10{}00",
        bytes_to_hex(rand),
        bytes_to_hex(autn)
    );
    let response = at.exec(&cmd, 3000)?;
    let mut raw = parse_csim_hex(&response)
        .ok_or_else(|| format!("USIM AKA 响应无法解析: {}", response.trim()))?;
    if raw.len() < 2 {
        return Err("USIM AKA 响应过短".into());
    }
    let mut sw1 = raw[raw.len() - 2];
    let mut sw2 = raw[raw.len() - 1];
    if sw1 == 0x61 {
        let cmd2 = format!("AT+CSIM=10,00C00000{:02X}", sw2);
        let response2 = at.exec(&cmd2, 2500)?;
        raw = parse_csim_hex(&response2)
            .ok_or_else(|| format!("USIM AKA 后续响应无法解析: {}", response2.trim()))?;
        if raw.len() < 2 {
            return Err("USIM AKA 后续响应过短".into());
        }
        sw1 = raw[raw.len() - 2];
        sw2 = raw[raw.len() - 1];
    }
    if sw1 != 0x90 || sw2 != 0x00 {
        return Err(format!("USIM AKA 失败 SW={:02X}{:02X}", sw1, sw2));
    }
    let data = &raw[..raw.len() - 2];
    match data.first().copied() {
        Some(0xDB) => {
            let mut off = 1usize;
            let lres = *data.get(off).ok_or("USIM AKA 缺少 RES 长度")? as usize;
            off += 1;
            if lres == 0 || lres > 16 || off + lres > data.len() {
                return Err("USIM AKA RES 长度无效".into());
            }
            let res = data[off..off + lres].to_vec();
            off += lres;
            let lck = *data.get(off).ok_or("USIM AKA 缺少 CK 长度")? as usize;
            off += 1;
            if lck != 16 || off + 16 > data.len() {
                return Err("USIM AKA CK 无效".into());
            }
            let mut ck = [0u8; 16];
            ck.copy_from_slice(&data[off..off + 16]);
            off += 16;
            let lik = *data.get(off).ok_or("USIM AKA 缺少 IK 长度")? as usize;
            off += 1;
            if lik != 16 || off + 16 > data.len() {
                return Err("USIM AKA IK 无效".into());
            }
            let mut ik = [0u8; 16];
            ik.copy_from_slice(&data[off..off + 16]);
            Ok(AkaResult { res, ck, ik })
        }
        Some(0xDC) => Err("USIM 序列号失步，需要刷新 SQN".into()),
        Some(tag) => Err(format!("USIM AKA 返回未知标签 0x{:02X}", tag)),
        None => Err("USIM AKA 返回空数据".into()),
    }
}

fn fips1862_g(value: &[u8; 20]) -> [u8; 20] {
    let mut block = [0u8; 64];
    block[..20].copy_from_slice(value);
    let mut state = [
        0x6745_2301_u32,
        0xefcd_ab89_u32,
        0x98ba_dcfe_u32,
        0x1032_5476_u32,
        0xc3d2_e1f0_u32,
    ];
    sha1::block_api::compress(&mut state, &[block]);
    let mut output = [0u8; 20];
    for (chunk, word) in output.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    output
}

fn add160(left: &mut [u8; 20], right: &[u8; 20]) {
    let mut carry = 1u16;
    for index in (0..20).rev() {
        let sum = u16::from(left[index]) + u16::from(right[index]) + carry;
        left[index] = sum as u8;
        carry = sum >> 8;
    }
}

fn fips1862_prf(seed: &[u8; 20], output: &mut [u8]) {
    let mut xkey = *seed;
    let mut offset = 0usize;
    while offset < output.len() {
        for _ in 0..2 {
            if offset >= output.len() {
                break;
            }
            let word = fips1862_g(&xkey);
            let take = (output.len() - offset).min(20);
            output[offset..offset + take].copy_from_slice(&word[..take]);
            offset += take;
            add160(&mut xkey, &word);
        }
    }
}

fn eap_identity(imsi: &str, mcc: &str, mnc: &str) -> String {
    let mnc = format!("{:0>3}", mnc.trim());
    format!(
        "0{}@nai.epc.mnc{}.mcc{}.3gppnetwork.org",
        imsi.trim(),
        mnc,
        mcc.trim()
    )
}

struct EapChallenge {
    identifier: u8,
    rand: [u8; 16],
    autn: [u8; 16],
    raw: Vec<u8>,
    mac_offset: Option<usize>,
    mac: Option<[u8; 16]>,
}

fn parse_eap_aka_challenge(raw: &[u8]) -> Result<EapChallenge, String> {
    if raw.len() < 8 || raw[0] != 1 || raw[4] != 23 || raw[5] != 1 {
        return Err("不是 EAP-Request/AKA-Challenge".into());
    }
    let declared = u16::from_be_bytes([raw[2], raw[3]]) as usize;
    let len = declared.min(raw.len());
    if len < 8 {
        return Err("EAP-AKA 包长度无效".into());
    }
    let mut rand = None;
    let mut autn = None;
    let mut mac = None;
    let mut mac_offset = None;
    let mut off = 8usize;
    while off + 2 <= len {
        let at = raw[off];
        let alen = (raw[off + 1] as usize) * 4;
        if alen < 4 || off + alen > len {
            break;
        }
        if at == 1 && alen >= 20 {
            let mut value = [0u8; 16];
            value.copy_from_slice(&raw[off + 4..off + 20]);
            rand = Some(value);
        } else if at == 2 && alen >= 20 {
            let mut value = [0u8; 16];
            value.copy_from_slice(&raw[off + 4..off + 20]);
            autn = Some(value);
        } else if at == 11 && alen >= 20 {
            let mut value = [0u8; 16];
            value.copy_from_slice(&raw[off + 4..off + 20]);
            mac = Some(value);
            mac_offset = Some(off + 4);
        }
        off += alen;
    }
    Ok(EapChallenge {
        identifier: raw[1],
        rand: rand.ok_or("EAP-AKA 挑战缺少 RAND")?,
        autn: autn.ok_or("EAP-AKA 挑战缺少 AUTN")?,
        raw: raw[..len].to_vec(),
        mac_offset,
        mac,
    })
}

fn build_eap_aka_response(
    challenge: &EapChallenge,
    identity: &str,
    aka: &AkaResult,
) -> Result<Vec<u8>, String> {
    // MK = SHA1(identity | IK | CK), RFC 4187.
    let mut master = Sha1::new();
    master.update(identity.as_bytes());
    master.update(aka.ik);
    master.update(aka.ck);
    let mk: [u8; 20] = master.finalize().into();
    let mut stream = [0u8; 32];
    fips1862_prf(&mk, &mut stream);
    let k_aut = &stream[16..32];
    if let (Some(offset), Some(expected)) = (challenge.mac_offset, challenge.mac) {
        if offset + 16 > challenge.raw.len() {
            return Err("EAP-AKA 挑战 MAC 位置无效".into());
        }
        let mut zeroed = challenge.raw.clone();
        zeroed[offset..offset + 16].fill(0);
        let mut verifier =
            Hmac::<Sha1>::new_from_slice(k_aut).map_err(|_| "K_aut 无效".to_string())?;
        verifier.update(&zeroed);
        let digest = verifier.finalize().into_bytes();
        if digest[..16] != expected {
            return Err("EAP-AKA 挑战 MAC 校验失败（AKA 密钥或身份不匹配）".into());
        }
    }

    let res_pad = (4 - (aka.res.len() % 4)) % 4;
    let at_res_len = 4 + aka.res.len() + res_pad;
    let total = 8 + at_res_len + 20;
    let mut packet = vec![0u8; total];
    packet[0] = 2; // Response
    packet[1] = challenge.identifier;
    packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    packet[4] = 23; // EAP-AKA
    packet[5] = 1; // AKA-Challenge
    packet[8] = 3; // AT_RES
    packet[9] = (at_res_len / 4) as u8;
    packet[10..12].copy_from_slice(&((aka.res.len() * 8) as u16).to_be_bytes());
    packet[12..12 + aka.res.len()].copy_from_slice(&aka.res);
    let mac_off = 8 + at_res_len;
    packet[mac_off] = 11; // AT_MAC
    packet[mac_off + 1] = 5;
    let mut mac = Hmac::<Sha1>::new_from_slice(k_aut).map_err(|_| "K_aut 无效".to_string())?;
    mac.update(&packet);
    let digest = mac.finalize().into_bytes();
    packet[mac_off + 4..mac_off + 20].copy_from_slice(&digest[..16]);
    Ok(packet)
}

async fn challenge_response(
    at: Arc<AtClient>,
    fallback_dev: String,
    identity: String,
    challenge_b64: &str,
) -> Result<String, String> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(challenge_b64.trim())
        .map_err(|e| format!("挑战不是合法 base64: {}", e))?;
    let challenge = parse_eap_aka_challenge(&raw)?;
    let stem = identity.clone();
    let (rand, autn) = (challenge.rand, challenge.autn);
    let aka = tokio::task::spawn_blocking(move || match usim_aka(&at, &rand, &autn) {
        Ok(v) => Ok(v),
        Err(first) => {
            let alt = AtClient::new(fallback_dev);
            usim_aka(&alt, &rand, &autn)
                .map_err(|backup| format!("{}；备用通道: {}", first, backup))
        }
    })
    .await
    .map_err(|e| format!("USIM AKA 任务失败: {}", e))??;
    let packet = build_eap_aka_response(&challenge, &stem, &aka)?;
    Ok(base64::engine::general_purpose::STANDARD.encode(packet))
}

fn gzip(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).map_err(|e| e.to_string())?;
    encoder.finish().map_err(|e| e.to_string())
}

fn gunzip(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut decoder = GzDecoder::new(data);
    let mut out = Vec::new();
    decoder
        .read_to_end(&mut out)
        .map_err(|e| format!("NSDS gzip: {}", e))?;
    Ok(out)
}

struct NsdsClient {
    parsed: crate::http_client::ParsedUrl,
    conn: Option<crate::http_client::PersistentHttp>,
    device_id: String,
    device_name: String,
    imsi_eap: String,
    user_agent: String,
    at: Arc<AtClient>,
    fallback_at_dev: String,
}

impl NsdsClient {
    async fn round(&mut self, questions: &[Question]) -> Result<Vec<Answer>, String> {
        let filled: Vec<Question> = questions
            .iter()
            .map(|q| {
                let mut q = q.clone();
                q.device_id = self.device_id.clone();
                if q.message_id == MSG_AUTH {
                    q.device_type = Some(0);
                    q.os_type = Some(0);
                    q.device_name = self.device_name.clone();
                    q.imsi_eap = self.imsi_eap.clone();
                }
                q
            })
            .collect();
        let json = serde_json::to_vec(&filled).map_err(|e| format!("NSDS JSON: {}", e))?;
        let body = gzip(&json)?;
        let headers = [
            ("Content-Type", "application/json"),
            ("Content-Encoding", "gzip"),
            ("Accept", "application/json"),
            ("Accept-Encoding", "gzip"),
            ("x-generic-protocol-version", "1.0"),
            ("x-generic-version", "1.0"),
            ("x-protocol-version", "1"),
            ("Connection", "Keep-Alive"),
            ("User-Agent", self.user_agent.as_str()),
        ];
        if self.conn.is_none() {
            self.conn = Some(
                crate::http_client::PersistentHttp::open(&self.parsed, None, false)
                    .await
                    .map_err(|e| format!("NSDS 连接失败: {}", e))?,
            );
        }
        let send_result = {
            let conn = self.conn.as_mut().expect("connection opened above");
            conn.send("POST", &self.parsed, &headers, Some(&body)).await
        };
        let resp = match send_result {
            Ok(resp) => resp,
            Err(e) => {
                self.conn = None;
                return Err(format!("NSDS 请求失败: {}", e));
            }
        };
        if resp
            .header("connection")
            .is_some_and(|v| v.eq_ignore_ascii_case("close"))
        {
            self.conn = None;
        }
        if !(200..300).contains(&resp.status) {
            let snippet = String::from_utf8_lossy(&resp.body);
            return Err(format!(
                "NSDS 服务返回 HTTP {}: {}",
                resp.status,
                snippet.trim().chars().take(180).collect::<String>()
            ));
        }
        let encoding = resp.header("content-encoding").unwrap_or("").to_string();
        let bytes = if encoding.eq_ignore_ascii_case("gzip") {
            gunzip(&resp.body)?
        } else {
            resp.body
        };
        let parsed: Vec<Answer> = serde_json::from_slice(&bytes)
            .map_err(|e| format!("NSDS 响应 JSON 解析失败: {}", e))?;
        Ok(parsed)
    }
}

fn require_answer<'a>(
    answers: &'a [Answer],
    message_id: i32,
    method: &str,
) -> Result<&'a Answer, String> {
    answers
        .iter()
        .find(|a| a.message_id == message_id)
        .ok_or_else(|| format!("运营商未返回 {} (message-id {})", method, message_id))
}

fn answer_detail(answer: &Answer) -> String {
    let mut parts = Vec::new();
    for (key, value) in &answer.extra {
        let lower = key.to_ascii_lowercase();
        if lower.contains("token") || lower.contains("challenge") || lower.contains("fingerprint") {
            continue;
        }
        let text = value.to_string();
        let text: String = text.chars().take(160).collect();
        parts.push(format!("{}={}", key, text));
    }
    parts.join(", ")
}

fn code_is(answer: &Answer, expected: i32, method: &str) -> Result<(), String> {
    if answer.response_code == expected {
        Ok(())
    } else {
        let detail = answer_detail(answer);
        if detail.is_empty() {
            Err(format!(
                "{} 返回代码 {}（期望 {}）",
                method, answer.response_code, expected
            ))
        } else {
            Err(format!(
                "{} 返回代码 {}（期望 {}）: {}",
                method, answer.response_code, expected, detail
            ))
        }
    }
}

fn vowifi_entitled(answers: &[Answer]) -> bool {
    let Some(answer) = answers.iter().find(|a| a.message_id == MSG_ENTITLEMENT) else {
        return false;
    };
    if answer.response_code != CODE_SUCCESS {
        return false;
    }
    answer.service_entitlement.iter().any(|service| {
        if !service.service_name.eq_ignore_ascii_case(SERVICE_VOWIFI) {
            return false;
        }
        match service.entitlement_status {
            CODE_SUCCESS => true,
            CODE_NOT_ENTITLED => service.on_demand_prov.unwrap_or(false),
            _ => false,
        }
    })
}

struct LocationAndTc {
    code: i32,
    location_status: Option<bool>,
    tc_status: Option<bool>,
    server_url: String,
    server_data: String,
    address_id: String,
    aid_expiration: String,
}

impl LocationAndTc {
    fn settled(&self) -> bool {
        if self.location_status == Some(false) || self.tc_status == Some(false) {
            return false;
        }
        matches!(self.code, LOCATION_UPDATE_OK | LOCATION_NOT_REQUIRED)
            || !self.address_id.trim().is_empty()
            || (self.location_status == Some(true) && self.tc_status == Some(true))
    }

    fn not_required(&self) -> bool {
        self.code == LOCATION_NOT_REQUIRED
    }
}

fn websheet_from(carrier: &CarrierResolution, location: &LocationAndTc) -> Option<Websheet> {
    if location.server_url.trim().is_empty() {
        return None;
    }
    Some(Websheet {
        url: location.server_url.clone(),
        data: location.server_data.clone(),
        title: String::new(),
        client_name: carrier.websheet_client_name.clone(),
    })
}

fn decide(
    carrier: &CarrierResolution,
    purpose: Purpose,
    entitled: bool,
    location_checked: bool,
    location: Option<&LocationAndTc>,
) -> CheckResult {
    let base = CheckResult {
        supported: true,
        carrier: carrier.profile_name.clone(),
        protocol: "att-entitlement".into(),
        action: "denied".into(),
        entitled,
        message: String::new(),
        ..CheckResult::default()
    };
    let Some(location) = location else {
        return CheckResult {
            action: if entitled {
                "allow_activation".into()
            } else {
                "denied".into()
            },
            message: if entitled {
                "运营商已授权 VoWiFi，首次激活无需地址校验".into()
            } else {
                "运营商未授权 VoWiFi".into()
            },
            ..base
        };
    };
    let settled = location.settled();
    let not_required = location.not_required();
    let ws = websheet_from(carrier, location);
    let mut out = CheckResult {
        address_settled: settled && !not_required,
        address_not_required: not_required,
        location_code: location.code,
        location_status: location.location_status,
        tc_status: location.tc_status,
        address_id: location.address_id.clone(),
        expires_at: location.aid_expiration.clone(),
        ..base
    };
    if not_required {
        out.action = "not_required".into();
        out.message = "运营商声明该线路无需 E911 地址".into();
        return out;
    }
    if !entitled {
        // MVNO brands may provision Wi-Fi Calling themselves while the host
        // network's entitlement answer says vowifi is not granted; still offer
        // the carrier's address page when it named one.
        if ws.is_some() {
            out.action = "websheet".into();
            out.websheet = ws;
            out.message = "运营商未授权 VoWiFi，但返回了地址登记页面".into();
        } else {
            out.action = "denied".into();
            out.message = "运营商未授权 VoWiFi，且未返回地址登记页面".into();
        }
        return out;
    }
    if !location_checked {
        out.action = "allow_activation".into();
        out.message = "运营商尚未要求地址".into();
        return out;
    }
    if settled {
        if purpose == Purpose::AddressRecheck {
            out.action = "confirmed".into();
            out.message = "E911 地址已登记".into();
        } else if ws.is_some() {
            out.action = "websheet".into();
            out.websheet = ws;
            out.message = "E911 地址已登记，可点击修改地址".into();
        } else {
            out.action = "confirmed".into();
            out.message = "E911 地址已登记".into();
        }
        return out;
    }
    if ws.is_some() {
        out.action = "websheet".into();
        out.websheet = ws;
        out.message = "运营商需要登记 E911 地址".into();
    } else {
        out.action = "denied".into();
        out.message = "运营商需要 E911 地址但未返回地址登记页面".into();
    }
    out
}

async fn exchange(
    cfg: &Config,
    at: Arc<AtClient>,
    carrier: &CarrierResolution,
    identity: &CarrierIdentity,
    purpose: Purpose,
) -> Result<CheckResult, String> {
    let profile = profile_for(carrier)?;
    let imsi = identity.imsi.trim();
    if imsi.is_empty() {
        return Err("SIM 未报告 IMSI".into());
    }
    let imei = crate::wifi::nv_get("imei")
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .or_else(|| {
            at.exec("AT+CGSN", 2500).ok().and_then(|resp| {
                resp.chars()
                    .collect::<String>()
                    .split(|c: char| !c.is_ascii_digit())
                    .find(|part| (14..=16).contains(&part.len()))
                    .map(|s| s.to_string())
            })
        })
        .ok_or_else(|| "设备未读取到 IMEI".to_string())?;
    let model = crate::wifi::nv_get("model")
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "ZTE U10S".to_string());
    let identity_eap = eap_identity(imsi, &carrier.mcc, &carrier.mnc);
    let device_id = base64::engine::general_purpose::STANDARD.encode(imei.as_bytes());
    let parsed = crate::http_client::ParsedUrl::parse(profile.server_url)?;
    let mut client = NsdsClient {
        parsed,
        conn: None,
        device_id,
        device_name: model.clone(),
        imsi_eap: identity_eap.clone(),
        user_agent: format!("Dalvik/2.1.0 (Linux; U; Android 14; {})", model),
        at,
        fallback_at_dev: cfg.ims_at_dev.clone(),
    };

    let first = client
        .round(&[Question::new(MSG_AUTH, METHOD_AUTH)])
        .await?;
    let challenge_b64 = {
        let challenge = require_answer(&first, MSG_AUTH, METHOD_AUTH)?;
        code_is(challenge, CODE_CHALLENGE, METHOD_AUTH)?;
        if challenge.aka_challenge.trim().is_empty() {
            return Err("NSDS 挑战为空".into());
        }
        challenge.aka_challenge.clone()
    };
    let response = challenge_response(
        client.at.clone(),
        client.fallback_at_dev.clone(),
        identity_eap.clone(),
        &challenge_b64,
    )
    .await?;

    let mut questions = vec![
        {
            let mut q = Question::new(MSG_AUTH, METHOD_AUTH);
            q.aka_challenge_rsp = response;
            q
        },
        {
            let mut q = Question::new(MSG_ENTITLEMENT, METHOD_ENTITLEMENT);
            q.service_list = vec![SERVICE_VOWIFI.to_string()];
            q
        },
    ];
    if purpose != Purpose::Activation {
        questions.push(Question::new(MSG_MSISDN, METHOD_MSISDN));
    }
    let answered = client.round(&questions).await?;
    let auth = require_answer(&answered, MSG_AUTH, METHOD_AUTH)?;
    code_is(auth, CODE_SUCCESS, METHOD_AUTH)?;
    let entitlement = require_answer(&answered, MSG_ENTITLEMENT, METHOD_ENTITLEMENT)?;
    code_is(entitlement, CODE_SUCCESS, METHOD_ENTITLEMENT)?;
    let entitled = vowifi_entitled(&answered);
    if purpose == Purpose::Activation {
        return Ok(decide(carrier, purpose, entitled, false, None));
    }

    let msisdn_answer = require_answer(&answered, MSG_MSISDN, METHOD_MSISDN)?;
    code_is(msisdn_answer, CODE_SUCCESS, METHOD_MSISDN)?;
    if msisdn_answer.service_fingerprint.trim().is_empty() {
        let location = LocationAndTc {
            code: 0,
            location_status: None,
            tc_status: None,
            server_url: String::new(),
            server_data: String::new(),
            address_id: String::new(),
            aid_expiration: String::new(),
        };
        return Ok(CheckResult {
            msisdn: msisdn_answer.msisdn.clone(),
            message: "运营商未返回服务指纹".into(),
            ..decide(carrier, purpose, entitled, true, Some(&location))
        });
    }
    let token = if msisdn_answer.aka_token.trim().is_empty() {
        auth.aka_token.clone()
    } else {
        msisdn_answer.aka_token.clone()
    };
    let managed = client
        .round(&[
            {
                let mut q = Question::new(MSG_AUTH, METHOD_AUTH);
                q.aka_token = token;
                q
            },
            {
                let mut q = Question::new(MSG_LOCATION, METHOD_LOCATION);
                q.service_fingerprint = msisdn_answer.service_fingerprint.clone();
                q
            },
        ])
        .await?;
    let auth2 = require_answer(&managed, MSG_AUTH, METHOD_AUTH)?;
    code_is(auth2, CODE_SUCCESS, METHOD_AUTH)?;
    let loc = require_answer(&managed, MSG_LOCATION, METHOD_LOCATION)?;
    let location = LocationAndTc {
        code: loc.response_code,
        location_status: loc.location_status,
        tc_status: loc.tc_status,
        server_url: loc.server_url.clone(),
        server_data: loc.server_data.clone(),
        address_id: loc.address_id.clone(),
        aid_expiration: loc.aid_expiration.clone(),
    };
    Ok(CheckResult {
        msisdn: msisdn_answer.msisdn.clone(),
        ..decide(carrier, purpose, entitled, true, Some(&location))
    })
}

pub async fn check(
    cfg: &Config,
    at: Arc<AtClient>,
    carrier: &CarrierResolution,
    identity: &CarrierIdentity,
    purpose: Purpose,
) -> Result<CheckResult, String> {
    let result = tokio::time::timeout(
        Duration::from_secs(40),
        exchange(cfg, at, carrier, identity, purpose),
    )
    .await
    .map_err(|_| "NSDS 地址查询超时".to_string())??;
    if let Some(sheet) = result.websheet.as_ref() {
        crate::e911::portal::remember_websheet(&sheet.url, &sheet.data);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn att_carrier() -> CarrierResolution {
        CarrierResolution {
            mcc: "310".into(),
            mnc: "280".into(),
            profile_name: "ATT MVNO US".into(),
            entitlement_url: "https://sentitlement2.mobile.att.net".into(),
            ..CarrierResolution::default()
        }
    }

    #[test]
    fn profiles_match_att_mvno_and_reject_unlisted_plmn() {
        let p = profile_for(&att_carrier()).expect("profile");
        assert_eq!(p.server_url, ATT_SERVER);
        assert!(profile_for(&CarrierResolution {
            mcc: "530".into(),
            mnc: "24".into(),
            ..CarrierResolution::default()
        })
        .is_err());
    }

    #[test]
    fn eap_identity_and_challenge_response_layout() {
        assert_eq!(
            eap_identity("310280123456789", "310", "280"),
            "0310280123456789@nai.epc.mnc280.mcc310.3gppnetwork.org"
        );
        assert_eq!(
            eap_identity("234150123456789", "234", "15"),
            "0234150123456789@nai.epc.mnc015.mcc234.3gppnetwork.org"
        );
        // Build a minimal EAP-Request/AKA-Challenge and parse it back.
        let mut req = vec![0u8; 8 + 20 + 20];
        req[0] = 1;
        req[1] = 0x42;
        let req_len = req.len() as u16;
        req[2..4].copy_from_slice(&req_len.to_be_bytes());
        req[4] = 23;
        req[5] = 1;
        req[8] = 1;
        req[9] = 5;
        for i in 0..16 {
            req[12 + i] = i as u8 + 1;
        }
        req[28] = 2;
        req[29] = 5;
        for i in 0..16 {
            req[32 + i] = 0xA0 + i as u8;
        }
        let parsed = parse_eap_aka_challenge(&req).expect("parse");
        assert_eq!(parsed.identifier, 0x42);
        assert_eq!(parsed.rand[0], 1);
        assert_eq!(parsed.autn[15], 0xAF);
        let aka = AkaResult {
            res: vec![1, 2, 3, 4, 5, 6, 7, 8],
            ck: [0x11; 16],
            ik: [0x22; 16],
        };
        let resp = build_eap_aka_response(&parsed, "0imsi@realm", &aka).expect("response");
        assert_eq!(resp[0], 2);
        assert_eq!(resp[1], 0x42);
        assert_eq!(resp[4], 23);
        assert_eq!(resp[5], 1);
        assert_eq!(resp[8], 3);
        assert_eq!(resp[9], 3); // 4 + 8 bytes RES = 12 bytes = 3 words
        let mac_off = 8 + 12;
        assert_eq!(resp[mac_off], 11);
        assert_eq!(resp[mac_off + 1], 5);
        assert_eq!(resp.len(), mac_off + 20);
    }

    #[test]
    fn attachment_decision_prefers_settled_address_and_offers_websheet() {
        let carrier = att_carrier();
        let settled = LocationAndTc {
            code: CODE_SUCCESS,
            location_status: None,
            tc_status: None,
            server_url: "https://msp.example/e911".into(),
            server_data: "token".into(),
            address_id: "aid-1".into(),
            aid_expiration: "2026-12-31T00:00:00Z".into(),
        };
        let res = decide(&carrier, Purpose::AddressUpdate, true, true, Some(&settled));
        assert!(res.address_settled);
        assert_eq!(res.action, "websheet");
        assert_eq!(res.websheet.unwrap().data, "token");
        let res = decide(
            &carrier,
            Purpose::AddressRecheck,
            true,
            true,
            Some(&settled),
        );
        assert_eq!(res.action, "confirmed");
        let not_required = LocationAndTc {
            code: LOCATION_NOT_REQUIRED,
            ..settled
        };
        let res = decide(
            &carrier,
            Purpose::AddressUpdate,
            true,
            true,
            Some(&not_required),
        );
        assert!(res.address_not_required);
        assert_eq!(res.action, "not_required");
        let unsettled = LocationAndTc {
            code: 2500,
            location_status: None,
            tc_status: None,
            server_url: "https://msp.example/e911".into(),
            server_data: "token".into(),
            address_id: String::new(),
            aid_expiration: String::new(),
        };
        let res = decide(
            &carrier,
            Purpose::AddressUpdate,
            true,
            true,
            Some(&unsettled),
        );
        assert_eq!(res.action, "websheet");
    }
}
