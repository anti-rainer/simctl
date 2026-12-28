//! GSMA SGP.22 ES10a / ES10b / ES10c eUICC command implementations.

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::euicc::apdu::ApduSession;
use crate::euicc::der::{
    bin_to_u64, bytes_to_gsm_bcd, bytes_to_hex, find_tag, gsm_bcd_to_bytes, hex_to_bytes,
    parse_all, parse_one, DerBuilder,
};

const DEFAULT_TAC: [u8; 4] = [0x35, 0x29, 0x06, 0x11];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EuiccChipInfo {
    pub eid: String,
    pub profile_version: String,
    pub svn: String,
    pub firmware_version: String,
    pub free_nvram_bytes: u64,
    pub free_ram_bytes: u64,
    pub installed_apps: u64,
    pub default_smdp: String,
    pub root_smds: String,
    pub ci_pkids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileInfo {
    pub iccid: String,
    pub isdp_aid: String,
    pub state: String,
    pub class: String,
    pub nickname: String,
    pub provider: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationInfo {
    pub seq_number: u64,
    pub operation: String,
    pub address: String,
    pub iccid: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BppInstallResult {
    pub seq_number: u64,
    pub ok: bool,
    pub error_command: u64,
    pub error_reason: u64,
}

pub fn decode_b64_flex(s: &str) -> Result<Vec<u8>, String> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    base64::engine::general_purpose::STANDARD
        .decode(&clean)
        .or_else(|_| {
            base64::engine::general_purpose::STANDARD_NO_PAD
                .decode(clean.trim_end_matches('='))
        })
        .map_err(|e| format!("base64 decode: {}", e))
}

pub fn encode_b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

pub fn get_eid(sess: &ApduSession<'_>) -> Result<String, String> {
    let req = DerBuilder::constructed(0xBF3E, vec![DerBuilder::bytes(0x5C, vec![0x5A])]).pack();
    let resp = sess.es10x_command(&req)?;
    let root = find_tag(&resp, 0xBF3E)?;
    let eid = find_tag(root.value, 0x5A)?;
    Ok(bytes_to_hex(eid.value))
}

pub fn get_configured_addresses(sess: &ApduSession<'_>) -> Result<(String, String), String> {
    let req = DerBuilder::empty(0xBF3C).pack();
    let resp = sess.es10x_command(&req)?;
    let root = find_tag(&resp, 0xBF3C)?;
    let mut smdp = String::new();
    let mut smds = String::new();
    for node in parse_all(root.value)? {
        match node.tag {
            0x80 => smdp = String::from_utf8_lossy(node.value).into_owned(),
            0x81 => smds = String::from_utf8_lossy(node.value).into_owned(),
            _ => {}
        }
    }
    Ok((smdp, smds))
}

pub fn get_euicc_info2(sess: &ApduSession<'_>) -> Result<EuiccChipInfo, String> {
    let eid = get_eid(sess)?;
    let (default_smdp, root_smds) = get_configured_addresses(sess).unwrap_or_default();
    let req = DerBuilder::empty(0xBF22).pack();
    let resp = sess.es10x_command(&req)?;
    let root = find_tag(&resp, 0xBF22)?;

    let mut info = EuiccChipInfo {
        eid,
        profile_version: String::new(),
        svn: String::new(),
        firmware_version: String::new(),
        free_nvram_bytes: 0,
        free_ram_bytes: 0,
        installed_apps: 0,
        default_smdp,
        root_smds,
        ci_pkids: Vec::new(),
    };

    for node in parse_all(root.value)? {
        match node.tag {
            0x81 => info.profile_version = fmt_ver(node.value),
            0x82 => info.svn = fmt_ver(node.value),
            0x83 => info.firmware_version = fmt_ver(node.value),
            0x84 => {
                for c in parse_all(node.value)? {
                    match c.tag {
                        0x81 => info.installed_apps = bin_to_u64(c.value),
                        0x82 => info.free_nvram_bytes = bin_to_u64(c.value),
                        0x83 => info.free_ram_bytes = bin_to_u64(c.value),
                        _ => {}
                    }
                }
            }
            0xA9 => {
                for c in parse_all(node.value)? {
                    info.ci_pkids.push(bytes_to_hex(c.value));
                }
            }
            _ => {}
        }
    }
    Ok(info)
}

fn fmt_ver(b: &[u8]) -> String {
    if b.len() == 3 {
        format!("{}.{}.{}", b[0], b[1], b[2])
    } else {
        String::new()
    }
}

pub fn get_profiles_info(sess: &ApduSession<'_>) -> Result<Vec<ProfileInfo>, String> {
    let req = DerBuilder::empty(0xBF2D).pack();
    let resp = sess.es10x_command(&req)?;
    let root = find_tag(&resp, 0xBF2D)?;
    let list_node = find_tag(root.value, 0xA0)?;

    let mut profiles = Vec::new();
    for entry in parse_all(list_node.value)? {
        if entry.tag != 0xE3 {
            continue;
        }
        let mut p = ProfileInfo {
            iccid: String::new(),
            isdp_aid: String::new(),
            state: "unknown".into(),
            class: "operational".into(),
            nickname: String::new(),
            provider: String::new(),
            name: String::new(),
        };
        for field in parse_all(entry.value)? {
            match field.tag {
                0x5A => p.iccid = bytes_to_gsm_bcd(field.value),
                0x4F => p.isdp_aid = bytes_to_hex(field.value),
                0x9F70 => {
                    p.state = match bin_to_u64(field.value) {
                        0 => "disabled".into(),
                        1 => "enabled".into(),
                        _ => "unknown".into(),
                    };
                }
                0x90 => p.nickname = String::from_utf8_lossy(field.value).into_owned(),
                0x91 => p.provider = String::from_utf8_lossy(field.value).into_owned(),
                0x92 => p.name = String::from_utf8_lossy(field.value).into_owned(),
                0x95 => {
                    p.class = match bin_to_u64(field.value) {
                        0 => "test".into(),
                        1 => "provisioning".into(),
                        2 => "operational".into(),
                        _ => "unknown".into(),
                    };
                }
                _ => {}
            }
        }
        profiles.push(p);
    }
    Ok(profiles)
}

fn id_node(id: &str) -> Result<DerBuilder, String> {
    let trimmed = id.trim();
    if trimmed.len() == 32 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        Ok(DerBuilder::bytes(0x4F, hex_to_bytes(trimmed)?))
    } else {
        Ok(DerBuilder::bytes(0x5A, gsm_bcd_to_bytes(trimmed, 10)?))
    }
}

fn profile_op(
    sess: &ApduSession<'_>,
    op_tag: u32,
    id: &str,
    with_refresh: bool,
    refresh: bool,
) -> Result<u64, String> {
    let id_n = id_node(id)?;
    let req = if with_refresh {
        let flag = if refresh { 0xFF } else { 0x00 };
        DerBuilder::constructed(
            op_tag,
            vec![
                DerBuilder::constructed(0xA0, vec![id_n]),
                DerBuilder::bytes(0x81, vec![flag]),
            ],
        )
    } else {
        DerBuilder::constructed(op_tag, vec![id_n])
    }
    .pack();
    let resp = sess.es10x_command(&req)?;
    let root = find_tag(&resp, op_tag)?;
    let res = find_tag(root.value, 0x80)?;
    Ok(bin_to_u64(res.value))
}

pub fn enable_profile(sess: &ApduSession<'_>, id: &str, refresh: bool) -> Result<u64, String> {
    profile_op(sess, 0xBF31, id, true, refresh)
}

pub fn disable_profile(sess: &ApduSession<'_>, id: &str, refresh: bool) -> Result<u64, String> {
    profile_op(sess, 0xBF32, id, true, refresh)
}

pub fn delete_profile(sess: &ApduSession<'_>, id: &str) -> Result<u64, String> {
    profile_op(sess, 0xBF33, id, false, false)
}

pub fn set_nickname(sess: &ApduSession<'_>, iccid: &str, nickname: &str) -> Result<u64, String> {
    let bcd = gsm_bcd_to_bytes(iccid, 10)?;
    let req = DerBuilder::constructed(
        0xBF29,
        vec![
            DerBuilder::bytes(0x5A, bcd),
            DerBuilder::bytes(0x90, nickname.as_bytes().to_vec()),
        ],
    )
    .pack();
    let resp = sess.es10x_command(&req)?;
    let root = find_tag(&resp, 0xBF29)?;
    let res = find_tag(root.value, 0x80)?;
    Ok(bin_to_u64(res.value))
}

pub fn list_notifications(sess: &ApduSession<'_>) -> Result<Vec<NotificationInfo>, String> {
    let req = DerBuilder::empty(0xBF28).pack();
    let resp = sess.es10x_command(&req)?;
    let root = find_tag(&resp, 0xBF28)?;
    let list_node = match find_tag(root.value, 0xA0) {
        Ok(n) => n,
        Err(_) => return Ok(Vec::new()),
    };
    let mut out = Vec::new();
    for entry in parse_all(list_node.value)? {
        if entry.tag != 0xBF2F {
            continue;
        }
        let mut item = NotificationInfo {
            seq_number: 0,
            operation: "unknown".into(),
            address: String::new(),
            iccid: String::new(),
        };
        for f in parse_all(entry.value)? {
            match f.tag {
                0x80 => item.seq_number = bin_to_u64(f.value),
                0x81 => {
                    // Bitstring: byte 0 = unused bits, byte 1 = flags (bit7=install, bit6=enable, bit5=disable, bit4=delete)
                    let bits = f.value.get(1).copied().unwrap_or(0);
                    item.operation = if (bits & 0x80) != 0 {
                        "install".into()
                    } else if (bits & 0x40) != 0 {
                        "enable".into()
                    } else if (bits & 0x20) != 0 {
                        "disable".into()
                    } else if (bits & 0x10) != 0 {
                        "delete".into()
                    } else {
                        format!("0x{:02X}", bits)
                    };
                }
                0x0C => item.address = String::from_utf8_lossy(f.value).into_owned(),
                0x5A => item.iccid = bytes_to_gsm_bcd(f.value),
                _ => {}
            }
        }
        out.push(item);
    }
    Ok(out)
}

pub fn retrieve_notification(
    sess: &ApduSession<'_>,
    seq: u64,
) -> Result<(String, String), String> {
    let seq_bytes = encode_u64_be(seq);
    let req = DerBuilder::constructed(
        0xBF2B,
        vec![DerBuilder::constructed(0xA0, vec![DerBuilder::bytes(0x80, seq_bytes)])],
    )
    .pack();
    let resp = sess.es10x_command(&req)?;
    let root = find_tag(&resp, 0xBF2B)?;
    let list = find_tag(root.value, 0xA0)?;
    let (pending, _) = parse_one(list.value)?;
    let mut addr = String::new();
    // NotificationAddress is inside NotificationMetadata (0xBF2F) -> 0x0C
    if let Ok(meta) = find_tag(pending.value, 0xBF2F) {
        if let Ok(a) = find_tag(meta.value, 0x0C) {
            addr = String::from_utf8_lossy(a.value).into_owned();
        }
    } else if let Ok(inner) = find_tag(pending.value, 0xBF27) {
        if let Ok(meta) = find_tag(inner.value, 0xBF2F) {
            if let Ok(a) = find_tag(meta.value, 0x0C) {
                addr = String::from_utf8_lossy(a.value).into_owned();
            }
        }
    }
    Ok((addr, encode_b64(pending.raw)))
}

pub fn remove_notification(sess: &ApduSession<'_>, seq: u64) -> Result<u64, String> {
    let req = DerBuilder::constructed(
        0xBF30,
        vec![DerBuilder::bytes(0x80, encode_u64_be(seq))],
    )
    .pack();
    let resp = sess.es10x_command(&req)?;
    let root = find_tag(&resp, 0xBF30)?;
    let res = find_tag(root.value, 0x80)?;
    Ok(bin_to_u64(res.value))
}

pub fn get_euicc_challenge(sess: &ApduSession<'_>) -> Result<String, String> {
    let req = DerBuilder::empty(0xBF2E).pack();
    let resp = sess.es10x_command(&req)?;
    let root = find_tag(&resp, 0xBF2E)?;
    let ch = find_tag(root.value, 0x80)?;
    Ok(encode_b64(ch.value))
}

pub fn get_euicc_info1(sess: &ApduSession<'_>) -> Result<String, String> {
    let req = DerBuilder::empty(0xBF20).pack();
    let resp = sess.es10x_command(&req)?;
    let root = find_tag(&resp, 0xBF20)?;
    Ok(encode_b64(root.raw))
}

pub fn authenticate_server(
    sess: &ApduSession<'_>,
    server_signed1: &str,
    server_sig1: &str,
    ci_pkid: &str,
    server_cert: &str,
    matching_id: &str,
    imei: Option<&str>,
) -> Result<(Vec<u8>, String), String> {
    let s1 = decode_b64_flex(server_signed1)?;
    let sig1 = decode_b64_flex(server_sig1)?;
    let pkid = decode_b64_flex(ci_pkid)?;
    let cert = decode_b64_flex(server_cert)?;

    let n_s1 = find_tag(&s1, 0x30)?;
    let n_tx = find_tag(n_s1.value, 0x80)?;
    let n_sig1 = find_tag(&sig1, 0x5F37)?;
    let n_pkid = find_tag(&pkid, 0x04)?;
    let n_cert = find_tag(&cert, 0x30)?;

    let tx_id = n_tx.value.to_vec();
    let mut dev_children = Vec::new();
    if let Some(im) = imei.filter(|s| !s.is_empty()) {
        let im_bin = gsm_bcd_to_bytes(im, 0)?;
        if im_bin.len() >= 4 {
            dev_children.push(DerBuilder::bytes(0x80, im_bin[..4].to_vec()));
            dev_children.push(DerBuilder::empty(0xA1));
            dev_children.push(DerBuilder::bytes(0x82, im_bin));
        } else {
            dev_children.push(DerBuilder::bytes(0x80, DEFAULT_TAC.to_vec()));
            dev_children.push(DerBuilder::empty(0xA1));
        }
    } else {
        dev_children.push(DerBuilder::bytes(0x80, DEFAULT_TAC.to_vec()));
        dev_children.push(DerBuilder::empty(0xA1));
    }

    let mut ctx_children = Vec::new();
    if !matching_id.is_empty() {
        ctx_children.push(DerBuilder::bytes(0x80, matching_id.as_bytes().to_vec()));
    }
    ctx_children.push(DerBuilder::constructed(0xA1, dev_children));

    let req = DerBuilder::constructed(
        0xBF38,
        vec![
            DerBuilder::bytes(n_s1.tag, n_s1.value.to_vec()),
            DerBuilder::bytes(n_sig1.tag, n_sig1.value.to_vec()),
            DerBuilder::bytes(n_pkid.tag, n_pkid.value.to_vec()),
            DerBuilder::bytes(n_cert.tag, n_cert.value.to_vec()),
            DerBuilder::constructed(0xA0, ctx_children),
        ],
    )
    .pack();
    let resp = sess.es10x_command(&req)?;
    Ok((tx_id, encode_b64(&resp)))
}

pub fn prepare_download(
    sess: &ApduSession<'_>,
    smdp_signed2: &str,
    smdp_sig2: &str,
    smdp_cert: &str,
    confirmation_code: Option<&str>,
) -> Result<String, String> {
    let s2 = decode_b64_flex(smdp_signed2)?;
    let sig2 = decode_b64_flex(smdp_sig2)?;
    let cert = decode_b64_flex(smdp_cert)?;

    let n_s2 = find_tag(&s2, 0x30)?;
    let n_sig2 = find_tag(&sig2, 0x5F37)?;
    let n_cert = find_tag(&cert, 0x30)?;
    let n_tx = find_tag(n_s2.value, 0x80)?;
    let n_cc = find_tag(n_s2.value, 0x01)?;

    let mut children = vec![
        DerBuilder::bytes(n_s2.tag, n_s2.value.to_vec()),
        DerBuilder::bytes(n_sig2.tag, n_sig2.value.to_vec()),
    ];

    if bin_to_u64(n_cc.value) != 0 {
        let cc = confirmation_code
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "SM-DP+ requires confirmation code".to_string())?;
        let cc_hash = Sha256::digest(cc.as_bytes());
        let mut h = Sha256::new();
        h.update(cc_hash);
        h.update(n_tx.value);
        children.push(DerBuilder::bytes(0x04, h.finalize().to_vec()));
    }

    children.push(DerBuilder::bytes(n_cert.tag, n_cert.value.to_vec()));
    let req = DerBuilder::constructed(0xBF21, children).pack();
    let resp = sess.es10x_command(&req)?;
    Ok(encode_b64(&resp))
}

pub fn cancel_session(sess: &ApduSession<'_>, tx_id: &[u8], reason: u8) -> Result<String, String> {
    let req = DerBuilder::constructed(
        0xBF41,
        vec![
            DerBuilder::bytes(0x80, tx_id.to_vec()),
            DerBuilder::bytes(0x81, vec![reason]),
        ],
    )
    .pack();
    let resp = sess.es10x_command(&req)?;
    Ok(encode_b64(&resp))
}

/// Segment BoundProfilePackage (0xBF36) into ordered ES10b segments per SGP.22 / lpac.
pub fn segment_bpp(b64_bpp: &str) -> Result<Vec<Vec<u8>>, String> {
    let bpp = decode_b64_flex(b64_bpp)?;
    let n_bpp = find_tag(&bpp, 0xBF36)?;
    let mut segs = Vec::new();

    // 1. 0xBF36 header + InitialiseSecureChannelRequest (0xBF23)
    let n_init = find_tag(n_bpp.value, 0xBF23)?;
    let hdr_len = n_bpp.raw.len() - n_bpp.value.len();
    let init_off = subslice_offset(n_bpp.value, n_init.raw)
        .ok_or_else(|| "BPP: invalid 0xBF23 offset".to_string())?;
    segs.push(n_bpp.raw[..hdr_len + init_off + n_init.raw.len()].to_vec());

    // 2. firstSequenceOf87 (0xA0)
    let n_a0 = find_tag(n_bpp.value, 0xA0)?;
    segs.push(n_a0.raw.to_vec());

    // 3. sequenceOf88 (0xA1): header + each child
    let n_a1 = find_tag(n_bpp.value, 0xA1)?;
    segs.push(n_a1.raw[..n_a1.raw.len() - n_a1.value.len()].to_vec());
    for child in parse_all(n_a1.value)? {
        segs.push(child.raw.to_vec());
    }

    // 4. Optional secondSequenceOf87 (0xA2)
    if let Ok(n_a2) = find_tag(n_bpp.value, 0xA2) {
        segs.push(n_a2.raw.to_vec());
    }

    // 5. sequenceOf86 (0xA3): header + each child
    let n_a3 = find_tag(n_bpp.value, 0xA3)?;
    segs.push(n_a3.raw[..n_a3.raw.len() - n_a3.value.len()].to_vec());
    for child in parse_all(n_a3.value)? {
        segs.push(child.raw.to_vec());
    }

    Ok(segs)
}

pub fn load_bpp(sess: &ApduSession<'_>, b64_bpp: &str) -> Result<BppInstallResult, String> {
    let segs = segment_bpp(b64_bpp)?;
    let mut final_resp = Vec::new();
    for seg in segs {
        let resp = sess.es10x_command(&seg)?;
        if !resp.is_empty() {
            final_resp = resp;
        }
    }
    if final_resp.is_empty() {
        return Err("BPP: empty installation result from eUICC".into());
    }

    let n_res = find_tag(&final_resp, 0xBF37)?;
    let n_data = find_tag(n_res.value, 0xBF27)?;
    let n_meta = find_tag(n_data.value, 0xBF2F)?;
    let seq = find_tag(n_meta.value, 0x80)
        .map(|n| bin_to_u64(n.value))
        .unwrap_or(0);
    let n_wrap = find_tag(n_data.value, 0xA2)?;
    let (n_final, _) = parse_one(n_wrap.value)?;
    match n_final.tag {
        0xA0 => Ok(BppInstallResult {
            seq_number: seq,
            ok: true,
            error_command: 0,
            error_reason: 0,
        }),
        0xA1 => {
            let mut cmd = 0;
            let mut reason = 0;
            for f in parse_all(n_final.value)? {
                match f.tag {
                    0x80 => cmd = bin_to_u64(f.value),
                    0x81 => reason = bin_to_u64(f.value),
                    _ => {}
                }
            }
            Err(format!(
                "eUICC BPP error (seq={}, cmd={}, reason={})",
                seq, cmd, reason
            ))
        }
        other => Err(format!("Unexpected BPP result tag 0x{:X}", other)),
    }
}

fn subslice_offset(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let h_start = haystack.as_ptr() as usize;
    let n_start = needle.as_ptr() as usize;
    if n_start >= h_start && n_start + needle.len() <= h_start + haystack.len() {
        Some(n_start - h_start)
    } else {
        None
    }
}

fn encode_u64_be(v: u64) -> Vec<u8> {
    if v == 0 {
        return vec![0];
    }
    let bytes = v.to_be_bytes();
    let first_nz = bytes.iter().position(|&b| b != 0).unwrap_or(7);
    bytes[first_nz..].to_vec()
}
