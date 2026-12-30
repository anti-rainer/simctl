//! Minimal ASN.1 BER/DER-TLV encoder and decoder for GSMA SGP.22 eUICC commands.

#[derive(Debug, Clone)]
pub struct DerNode<'a> {
    pub tag: u32,
    pub value: &'a [u8],
    pub raw: &'a [u8],
}

/// Owned builder node for constructing BER/DER TLV requests.
#[derive(Debug, Clone)]
pub struct DerBuilder {
    pub tag: u32,
    pub value: Vec<u8>,
    pub children: Vec<DerBuilder>,
}

impl DerBuilder {
    pub fn empty(tag: u32) -> Self {
        Self {
            tag,
            value: Vec::new(),
            children: Vec::new(),
        }
    }

    pub fn bytes(tag: u32, value: impl Into<Vec<u8>>) -> Self {
        Self {
            tag,
            value: value.into(),
            children: Vec::new(),
        }
    }

    pub fn constructed(tag: u32, children: Vec<DerBuilder>) -> Self {
        Self {
            tag,
            value: Vec::new(),
            children,
        }
    }

    pub fn pack(&self) -> Vec<u8> {
        let mut body = Vec::new();
        if !self.children.is_empty() {
            for child in &self.children {
                body.extend_from_slice(&child.pack());
            }
        } else {
            body.extend_from_slice(&self.value);
        }

        let mut out = Vec::with_capacity(4 + body.len());
        encode_tag(self.tag, &mut out);
        encode_len(body.len(), &mut out);
        out.extend_from_slice(&body);
        out
    }
}

fn encode_tag(tag: u32, out: &mut Vec<u8>) {
    if tag <= 0xFF {
        out.push(tag as u8);
    } else if tag <= 0xFFFF {
        out.push((tag >> 8) as u8);
        out.push((tag & 0xFF) as u8);
    } else if tag <= 0xFF_FFFF {
        out.push((tag >> 16) as u8);
        out.push(((tag >> 8) & 0xFF) as u8);
        out.push((tag & 0xFF) as u8);
    } else {
        out.push((tag >> 24) as u8);
        out.push(((tag >> 16) & 0xFF) as u8);
        out.push(((tag >> 8) & 0xFF) as u8);
        out.push((tag & 0xFF) as u8);
    }
}

fn encode_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    }
}

/// Parse the first TLV element in `data`, returning `(node, remaining_bytes)`.
pub fn parse_one(data: &[u8]) -> Result<(DerNode<'_>, &[u8]), String> {
    if data.is_empty() {
        return Err("DER: empty input".into());
    }
    let mut off = 0usize;
    let first = data[off];
    off += 1;
    let mut tag = first as u32;
    if (first & 0x1F) == 0x1F {
        loop {
            if off >= data.len() {
                return Err("DER: truncated multi-byte tag".into());
            }
            let b = data[off];
            off += 1;
            tag = (tag << 8) | (b as u32);
            if (b & 0x80) == 0 {
                break;
            }
        }
    }

    if off >= data.len() {
        return Err("DER: truncated length".into());
    }
    let lb = data[off];
    off += 1;
    let len = if (lb & 0x80) == 0 {
        lb as usize
    } else {
        let nbytes = (lb & 0x7F) as usize;
        if nbytes == 0 || nbytes > 4 || off + nbytes > data.len() {
            return Err("DER: invalid length encoding".into());
        }
        let mut l = 0usize;
        for _ in 0..nbytes {
            l = (l << 8) | (data[off] as usize);
            off += 1;
        }
        l
    };

    if off + len > data.len() {
        return Err(format!(
            "DER: truncated value (need {}, have {})",
            len,
            data.len() - off
        ));
    }

    let node = DerNode {
        tag,
        value: &data[off..off + len],
        raw: &data[..off + len],
    };
    Ok((node, &data[off + len..]))
}

/// Iterate all sibling TLV nodes inside `data`.
pub fn parse_all(mut data: &[u8]) -> Result<Vec<DerNode<'_>>, String> {
    let mut nodes = Vec::new();
    while !data.is_empty() {
        let (node, rest) = parse_one(data)?;
        nodes.push(node);
        data = rest;
    }
    Ok(nodes)
}

/// Find the first sibling TLV matching `target_tag`.
pub fn find_tag<'a>(mut data: &'a [u8], target_tag: u32) -> Result<DerNode<'a>, String> {
    while !data.is_empty() {
        let (node, rest) = parse_one(data)?;
        if node.tag == target_tag {
            return Ok(node);
        }
        data = rest;
    }
    Err(format!("DER: tag 0x{:X} not found", target_tag))
}

pub fn bin_to_u64(b: &[u8]) -> u64 {
    let mut v = 0u64;
    for &byte in b {
        v = (v << 8) | (byte as u64);
    }
    v
}

pub fn bytes_to_hex(b: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(b.len() * 2);
    for &byte in b {
        out.push(LUT[(byte >> 4) as usize] as char);
        out.push(LUT[(byte & 0x0F) as usize] as char);
    }
    out
}

pub fn hex_to_bytes(hex: &str) -> Result<Vec<u8>, String> {
    let clean: Vec<u8> = hex.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(2) {
        return Err("hex: odd length".into());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for pair in clean.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0]).ok_or_else(|| "hex: invalid char".to_string())?;
        let lo = hex_nibble(pair[1]).ok_or_else(|| "hex: invalid char".to_string())?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Convert swapped GSM-BCD bytes (as used in ICCID tag 0x5A) to ASCII digit string.
pub fn bytes_to_gsm_bcd(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len() * 2);
    for &byte in b {
        let lo = byte & 0x0F;
        let hi = (byte >> 4) & 0x0F;
        if lo <= 9 {
            out.push((b'0' + lo) as char);
        }
        if hi <= 9 {
            out.push((b'0' + hi) as char);
        }
    }
    out
}

/// Encode ASCII digits (e.g. ICCID) to swapped GSM-BCD bytes padded with 0xF.
pub fn gsm_bcd_to_bytes(s: &str, fixed_len: usize) -> Result<Vec<u8>, String> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(|b| b.is_ascii_digit())
        .map(|b| b - b'0')
        .collect();
    if digits.is_empty() {
        return Err("BCD: empty digit string".into());
    }
    let nbytes = if fixed_len > 0 {
        fixed_len
    } else {
        digits.len().div_ceil(2)
    };
    let mut out = vec![0xFFu8; nbytes];
    for (i, chunk) in digits.chunks(2).enumerate() {
        if i >= nbytes {
            break;
        }
        let lo = chunk[0];
        let hi = if chunk.len() > 1 { chunk[1] } else { 0x0F };
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_roundtrip_and_bcd() {
        let iccid = "8901234567890123456";
        let bcd = gsm_bcd_to_bytes(iccid, 10).unwrap();
        assert_eq!(bytes_to_gsm_bcd(&bcd), iccid);

        let pkt = DerBuilder::constructed(
            0xBF31,
            vec![
                DerBuilder::constructed(0xA0, vec![DerBuilder::bytes(0x5A, bcd)]),
                DerBuilder::bytes(0x81, vec![0xFF]),
            ],
        )
        .pack();
        let root = find_tag(&pkt, 0xBF31).unwrap();
        let a0 = find_tag(root.value, 0xA0).unwrap();
        let tag5a = find_tag(a0.value, 0x5A).unwrap();
        assert_eq!(bytes_to_gsm_bcd(tag5a.value), iccid);
    }
}
