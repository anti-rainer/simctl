//! ISO-7816 APDU transport over U10S AT (`AT+CCHO` / `AT+CSIM` / `AT+CCHC`).
//!
//! Uses unquoted `AT+CSIM` with automatic `61XX` GET RESPONSE chaining and
//! 255-byte SGP.22 STORE DATA (`0x80|ch E2`) command segmentation.

use crate::at::{AtClient, AtSession};
use crate::euicc::der::{bytes_to_hex, hex_to_bytes};

pub const DEFAULT_ISDR_AID: &str = "A0000005591010FFFFFFFF8900000100";

pub struct ApduSession<'a> {
    at: AtSession<'a>,
    channel: u8,
}

impl<'a> ApduSession<'a> {
    pub fn open(at: &'a AtClient, aid: &str) -> Result<Self, String> {
        let sess = at.session()?;
        let cmd = format!("AT+CCHO=\"{}\"", aid);
        let mut last_err = String::new();
        // Retry briefly if SIM is still completing STK REFRESH after hot eSIM switch
        for attempt in 0..5 {
            match sess.exec(&cmd, 4000).and_then(|r| parse_ccho_channel(&r)) {
                Ok(ch) => {
                    return Ok(Self {
                        at: sess,
                        channel: ch,
                    })
                }
                Err(e) => {
                    last_err = e;
                    if attempt < 4 {
                        std::thread::sleep(std::time::Duration::from_millis(800));
                    }
                }
            }
        }
        Err(last_err)
    }

    /// Transmit one raw ISO-7816 APDU and automatically follow `61XX` / `6CXX` responses.
    pub fn transmit(&self, apdu: &[u8]) -> Result<(Vec<u8>, u8, u8), String> {
        let mut full_data = Vec::new();
        let mut cur_apdu = apdu.to_vec();
        let cla_base = self.channel_cla(0x00);

        for _ in 0..64 {
            let hex = bytes_to_hex(&cur_apdu);
            let cmd = format!("AT+CSIM={},{}", hex.len(), hex);
            let resp = self.at.exec(&cmd, 6000)?;
            let raw = parse_csim_bytes(&resp)?;
            if raw.len() < 2 {
                return Err(format!("APDU short response: {}", resp.trim()));
            }
            let sw1 = raw[raw.len() - 2];
            let sw2 = raw[raw.len() - 1];
            full_data.extend_from_slice(&raw[..raw.len() - 2]);

            if sw1 == 0x61 {
                // GET RESPONSE on same logical channel
                cur_apdu = vec![cla_base, 0xC0, 0x00, 0x00, sw2];
                continue;
            }
            if sw1 == 0x6C && cur_apdu.len() >= 5 {
                let last = cur_apdu.len() - 1;
                cur_apdu[last] = sw2;
                continue;
            }
            return Ok((full_data, sw1, sw2));
        }
        Err("APDU: too many 61XX continuations".into())
    }

    /// Execute an SGP.22 ES10x STORE DATA command (`CLA=0x80|ch, INS=0xE2`) with 255B block chaining.
    pub fn es10x_command(&self, der_payload: &[u8]) -> Result<Vec<u8>, String> {
        const MAX_BLOCK: usize = 250;
        let cla = self.channel_cla(0x80);
        let total = der_payload.len();
        let chunks: Vec<&[u8]> = if total == 0 {
            vec![&[][..]]
        } else {
            der_payload.chunks(MAX_BLOCK).collect()
        };

        let mut last_resp = Vec::new();
        for (idx, chunk) in chunks.iter().enumerate() {
            let is_last = idx + 1 == chunks.len();
            let p1 = if is_last { 0x91 } else { 0x11 };
            let p2 = (idx & 0xFF) as u8;
            let mut apdu = Vec::with_capacity(6 + chunk.len());
            apdu.push(cla);
            apdu.push(0xE2);
            apdu.push(p1);
            apdu.push(p2);
            apdu.push(chunk.len() as u8);
            apdu.extend_from_slice(chunk);
            if is_last {
                apdu.push(0x00); // Le
            }
            let (data, sw1, sw2) = self.transmit(&apdu)?;
            if !is_apdu_success(sw1, sw2) {
                return Err(format!("ES10x APDU error SW={:02X}{:02X}", sw1, sw2));
            }
            last_resp = data;
        }
        Ok(last_resp)
    }

    fn channel_cla(&self, base: u8) -> u8 {
        if self.channel < 4 {
            base | (self.channel & 0x03)
        } else {
            0x40 | base | ((self.channel - 4) & 0x0F)
        }
    }
}

impl<'a> Drop for ApduSession<'a> {
    fn drop(&mut self) {
        let cmd = format!("AT+CCHC={}", self.channel);
        let _ = self.at.exec(&cmd, 2000);
    }
}

fn parse_ccho_channel(resp: &str) -> Result<u8, String> {
    if resp.contains("ERROR") {
        return Err(format!("AT+CCHO failed: {}", resp.trim()));
    }
    if let Some(pos) = resp.find("+CCHO:") {
        let rest = resp[pos + 6..].trim();
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(v) = digits.parse::<u8>() {
            return Ok(v);
        }
    }
    for line in resp.lines() {
        let t = line.trim();
        if !t.is_empty() && t.chars().all(|c| c.is_ascii_digit()) {
            if let Ok(v) = t.parse::<u8>() {
                return Ok(v);
            }
        }
    }
    Err(format!(
        "Unable to parse logical channel from: {}",
        resp.trim()
    ))
}

fn parse_csim_bytes(resp: &str) -> Result<Vec<u8>, String> {
    let pos = resp
        .find("+CSIM:")
        .ok_or_else(|| format!("No +CSIM in response: {}", resp.trim()))?;
    let after = &resp[pos + 6..];
    let comma = after
        .find(',')
        .ok_or_else(|| format!("Malformed +CSIM: {}", resp.trim()))?;
    let hex_part = after[comma + 1..].trim_start_matches([' ', '"']);
    let hex: String = hex_part
        .chars()
        .take_while(|c| c.is_ascii_hexdigit())
        .collect();
    hex_to_bytes(&hex)
}

/// ISO-7816 / ETSI TS 102 221 success status words:
/// - `9000`: Normal completion
/// - `91XX`: Normal completion with `XX` bytes of proactive UICC (STK) command
///   pending (e.g. `910B` = STK REFRESH right after `EnableProfile`).
fn is_apdu_success(sw1: u8, sw2: u8) -> bool {
    (sw1 == 0x90 && sw2 == 0x00) || sw1 == 0x91
}

#[cfg(test)]
mod tests {
    use super::is_apdu_success;

    #[test]
    fn apdu_success_status_words() {
        assert!(is_apdu_success(0x90, 0x00));
        assert!(is_apdu_success(0x91, 0x0B));
        assert!(is_apdu_success(0x91, 0x20));
        assert!(!is_apdu_success(0x90, 0x01));
        assert!(!is_apdu_success(0x6A, 0x82));
        assert!(!is_apdu_success(0x69, 0x85));
    }
}
