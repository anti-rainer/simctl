#include "sms_pdu.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

static void decode_bcd_digits(const uint8_t *b, size_t nbytes, char *out, size_t max_out) {
    size_t pos = 0;
    for (size_t i = 0; i < nbytes && pos + 2 < max_out; i++) {
        uint8_t lo = b[i] & 0x0f;
        uint8_t hi = (b[i] >> 4) & 0x0f;
        if (lo <= 9) out[pos++] = (char)('0' + lo);
        else if (lo == 0x0a) out[pos++] = '*';
        else if (lo == 0x0b) out[pos++] = '#';
        if (hi <= 9 && pos + 1 < max_out) out[pos++] = (char)('0' + hi);
        else if (hi == 0x0a && pos + 1 < max_out) out[pos++] = '*';
        else if (hi == 0x0b && pos + 1 < max_out) out[pos++] = '#';
    }
    out[pos] = '\0';
}

static size_t utf8_append(char *out, size_t pos, size_t max_out, uint32_t cp) {
    if (cp < 0x80 && pos + 1 < max_out) {
        out[pos++] = (char)cp;
    } else if (cp < 0x800 && pos + 2 < max_out) {
        out[pos++] = (char)(0xC0 | (cp >> 6));
        out[pos++] = (char)(0x80 | (cp & 0x3F));
    } else if (cp < 0x10000 && pos + 3 < max_out) {
        out[pos++] = (char)(0xE0 | (cp >> 12));
        out[pos++] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[pos++] = (char)(0x80 | (cp & 0x3F));
    } else if (cp < 0x110000 && pos + 4 < max_out) {
        out[pos++] = (char)(0xF0 | (cp >> 18));
        out[pos++] = (char)(0x80 | ((cp >> 12) & 0x3F));
        out[pos++] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[pos++] = (char)(0x80 | (cp & 0x3F));
    }
    return pos;
}

static uint32_t gsm7_to_unicode(uint8_t c) {
    static const uint16_t tbl[128] = {
        0x0040,0x00A3,0x0024,0x00A5,0x00E8,0x00E9,0x00F9,0x00EC,
        0x00F2,0x00C7,0x000A,0x00D8,0x00F8,0x000D,0x00C5,0x00E5,
        0x0394,0x005F,0x03A6,0x0393,0x039B,0x03A9,0x03A0,0x03A8,
        0x03A3,0x0398,0x039E,0x001B,0x00C6,0x00E6,0x00DF,0x00C9,
        0x0020,0x0021,0x0022,0x0023,0x00A4,0x0025,0x0026,0x0027,
        0x0028,0x0029,0x002A,0x002B,0x002C,0x002D,0x002E,0x002F,
        0x0030,0x0031,0x0032,0x0033,0x0034,0x0035,0x0036,0x0037,
        0x0038,0x0039,0x003A,0x003B,0x003C,0x003D,0x003E,0x003F,
        0x00A1,0x0041,0x0042,0x0043,0x0044,0x0045,0x0046,0x0047,
        0x0048,0x0049,0x004A,0x004B,0x004C,0x004D,0x004E,0x004F,
        0x0050,0x0051,0x0052,0x0053,0x0054,0x0055,0x0056,0x0057,
        0x0058,0x0059,0x005A,0x00C4,0x00D6,0x00D1,0x00DC,0x00A7,
        0x00BF,0x0061,0x0062,0x0063,0x0064,0x0065,0x0066,0x0067,
        0x0068,0x0069,0x006A,0x006B,0x006C,0x006D,0x006E,0x006F,
        0x0070,0x0071,0x0072,0x0073,0x0074,0x0075,0x0076,0x0077,
        0x0078,0x0079,0x007A,0x00E4,0x00F6,0x00F1,0x00FC,0x00E0
    };
    return (c < 128) ? tbl[c] : '?';
}

static void decode_gsm7(const uint8_t *in, size_t nbytes, size_t skip_septets,
                        size_t total_septets, char *out, size_t max_out) {
    size_t pos = 0;
    int esc = 0;
    for (size_t i = skip_septets; i < total_septets; i++) {
        size_t bit_off = i * 7;
        size_t byte_off = bit_off / 8;
        size_t shift = bit_off % 8;
        if (byte_off >= nbytes) break;
        uint16_t val = in[byte_off] >> shift;
        if (shift > 1 && byte_off + 1 < nbytes) {
            val |= ((uint16_t)in[byte_off + 1]) << (8 - shift);
        }
        uint8_t c = (uint8_t)(val & 0x7f);
        if (esc) {
            esc = 0;
            uint32_t cp = '?';
            switch (c) {
                case 0x14: cp = '^'; break;
                case 0x28: cp = '{'; break;
                case 0x29: cp = '}'; break;
                case 0x2F: cp = '\\'; break;
                case 0x3C: cp = '['; break;
                case 0x3D: cp = '~'; break;
                case 0x3E: cp = ']'; break;
                case 0x40: cp = '|'; break;
                case 0x65: cp = 0x20AC; break;
                default: cp = gsm7_to_unicode(c); break;
            }
            pos = utf8_append(out, pos, max_out, cp);
        } else if (c == 0x1B) {
            esc = 1;
        } else {
            pos = utf8_append(out, pos, max_out, gsm7_to_unicode(c));
        }
    }
    out[pos] = '\0';
}

static void decode_ucs2(const uint8_t *in, size_t nbytes, char *out, size_t max_out) {
    size_t pos = 0;
    for (size_t i = 0; i + 1 < nbytes; i += 2) {
        uint16_t u = (uint16_t)((in[i] << 8) | in[i + 1]);
        if (u >= 0xD800 && u <= 0xDBFF && i + 3 < nbytes) {
            uint16_t u2 = (uint16_t)((in[i + 2] << 8) | in[i + 3]);
            if (u2 >= 0xDC00 && u2 <= 0xDFFF) {
                uint32_t cp = 0x10000 + (((uint32_t)(u - 0xD800)) << 10) + (u2 - 0xDC00);
                pos = utf8_append(out, pos, max_out, cp);
                i += 2;
                continue;
            }
        }
        pos = utf8_append(out, pos, max_out, u);
    }
    out[pos] = '\0';
}

static int bcd_pair(uint8_t b) {
    return (b & 0x0f) * 10 + ((b >> 4) & 0x0f);
}

static void parse_udh_concat(const uint8_t *ud, size_t ud_bytes, decoded_sms_t *out) {
    if (ud_bytes < 1) return;
    size_t udhl = ud[0];
    if (1 + udhl > ud_bytes) return;
    size_t pos = 1;
    while (pos + 2 <= 1 + udhl) {
        uint8_t iei = ud[pos++];
        uint8_t iedl = ud[pos++];
        if (pos + iedl > 1 + udhl) break;
        if (iei == 0x00 && iedl == 3) {
            out->concat_ref = ud[pos];
            out->concat_total = ud[pos + 1];
            out->concat_seq = ud[pos + 2];
        } else if (iei == 0x08 && iedl == 4) {
            out->concat_ref = (uint16_t)((ud[pos] << 8) | ud[pos + 1]);
            out->concat_total = ud[pos + 2];
            out->concat_seq = ud[pos + 3];
        }
        pos += iedl;
    }
}

int sms_decode_rp_data(const uint8_t *rp, size_t rplen, decoded_sms_t *out) {
    memset(out, 0, sizeof(*out));
    if (rplen < 5) return -1;
    uint8_t mti = rp[0] & 0x07;
    if (mti != 0x01) return -1;
    out->rp_mr = rp[1];

    size_t off = 2;
    uint8_t oa_len = rp[off++];
    if (off + oa_len > rplen) return -1;
    if (oa_len >= 1) {
        uint8_t ton = rp[off];
        size_t sp = 0;
        if ((ton & 0x70) == 0x10) out->smsc[sp++] = '+';
        decode_bcd_digits(rp + off + 1, oa_len - 1, out->smsc + sp, sizeof(out->smsc) - sp);
    }
    off += oa_len;

    if (off >= rplen) return -1;
    uint8_t da_len = rp[off++];
    if (off + da_len > rplen) return -1;
    off += da_len;

    if (off >= rplen) return -1;
    uint8_t tpdu_len = rp[off++];
    if (off + tpdu_len > rplen || tpdu_len < 12) return -1;
    const uint8_t *tp = rp + off;
    size_t toff = 0;

    uint8_t first = tp[toff++];
    int has_udh = (first & 0x40) != 0;

    uint8_t addr_digits = tp[toff++];
    if (toff >= tpdu_len) return -1;
    uint8_t addr_toa = tp[toff++];
    size_t addr_bytes = (addr_digits + 1) / 2;
    if (toff + addr_bytes > tpdu_len) return -1;

    if ((addr_toa & 0x70) == 0x50) {
        size_t nchars = (addr_digits * 4) / 7;
        decode_gsm7(tp + toff, addr_bytes, 0, nchars, out->sender, sizeof(out->sender));
    } else {
        size_t sp = 0;
        if ((addr_toa & 0x70) == 0x10) out->sender[sp++] = '+';
        decode_bcd_digits(tp + toff, addr_bytes, out->sender + sp, sizeof(out->sender) - sp);
    }
    toff += addr_bytes;

    if (toff + 10 > tpdu_len) return -1;
    toff++; /* TP-PID */
    uint8_t dcs = tp[toff++];
    snprintf(out->timestamp, sizeof(out->timestamp), "20%02d-%02d-%02d %02d:%02d:%02d",
             bcd_pair(tp[toff]), bcd_pair(tp[toff + 1]), bcd_pair(tp[toff + 2]),
             bcd_pair(tp[toff + 3]), bcd_pair(tp[toff + 4]), bcd_pair(tp[toff + 5]));
    toff += 7;

    uint8_t udl = tp[toff++];
    const uint8_t *ud = tp + toff;
    size_t ud_bytes = (toff < tpdu_len) ? (tpdu_len - toff) : 0;

    if (has_udh) parse_udh_concat(ud, ud_bytes, out);

    uint8_t coding = (dcs & 0x0c) >> 2;
    if ((dcs & 0xf0) == 0xf0) coding = (dcs & 0x04) ? 1 : 0;

    if (coding == 0) {
        size_t skip_septets = 0;
        if (has_udh && ud_bytes >= 1) {
            size_t udh_total_bytes = 1 + ud[0];
            skip_septets = (udh_total_bytes * 8 + 6) / 7;
        }
        decode_gsm7(ud, ud_bytes, skip_septets, udl, out->text, sizeof(out->text));
    } else if (coding == 2) {
        size_t skip = (has_udh && ud_bytes >= 1) ? (1 + ud[0]) : 0;
        if (skip < ud_bytes) {
            size_t n = ud_bytes - skip;
            if (udl > skip && (size_t)(udl - skip) < n) n = udl - skip;
            decode_ucs2(ud + skip, n, out->text, sizeof(out->text));
        }
    } else {
        size_t skip = (has_udh && ud_bytes >= 1) ? (1 + ud[0]) : 0;
        size_t pos = 0;
        for (size_t i = skip; i < ud_bytes && pos + 3 < sizeof(out->text); i++) {
            pos += (size_t)snprintf(out->text + pos, sizeof(out->text) - pos, "%02X", ud[i]);
        }
    }
    return 0;
}

size_t sms_build_rp_ack(uint8_t rp_mr, uint8_t out[4]) {
    out[0] = 0x02;
    out[1] = rp_mr;
    return 2;
}

static size_t encode_bcd_addr(const char *num, uint8_t *out, uint8_t *digit_cnt, uint8_t *toa) {
    *toa = (num[0] == '+') ? 0x91 : 0x81;
    uint8_t digits[24];
    size_t nd = 0;
    for (size_t i = 0; num[i] && nd < sizeof(digits); i++) {
        if (isdigit((unsigned char)num[i])) digits[nd++] = (uint8_t)(num[i] - '0');
    }
    *digit_cnt = (uint8_t)nd;
    size_t nb = (nd + 1) / 2;
    for (size_t i = 0; i < nb; i++) {
        uint8_t lo = digits[i * 2];
        uint8_t hi = (i * 2 + 1 < nd) ? digits[i * 2 + 1] : 0x0F;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return nb;
}

size_t sms_build_mo_rp_data(uint8_t rp_mr, const char *smsc, const char *dest,
                            const char *text, uint8_t *out, size_t max_out) {
    if (!dest || !text || max_out < 64) return 0;

    /* Encode SMS-SUBMIT TPDU */
    uint8_t tp[200];
    size_t tlen = 0;
    tp[tlen++] = 0x11; /* SMS-SUBMIT + relative VP */
    tp[tlen++] = rp_mr;
    uint8_t da_digits = 0, da_toa = 0x81, da_bcd[12];
    size_t da_nb = encode_bcd_addr(dest, da_bcd, &da_digits, &da_toa);
    if (da_digits == 0) return 0;
    tp[tlen++] = da_digits;
    tp[tlen++] = da_toa;
    memcpy(tp + tlen, da_bcd, da_nb);
    tlen += da_nb;
    tp[tlen++] = 0x00; /* TP-PID */

    int ascii = 1;
    size_t slen = strlen(text);
    for (size_t i = 0; i < slen; i++) {
        unsigned char c = (unsigned char)text[i];
        if (c > 0x7E || (c < 0x20 && c != '\n' && c != '\r')) { ascii = 0; break; }
    }

    if (ascii && slen <= 160) {
        tp[tlen++] = 0x00; /* GSM-7 */
        tp[tlen++] = 0xAA; /* TP-VP */
        tp[tlen++] = (uint8_t)slen;
        uint8_t packed[144];
        memset(packed, 0, sizeof(packed));
        size_t bit_pos = 0;
        for (size_t i = 0; i < slen; i++) {
            uint8_t c = (uint8_t)text[i];
            if (c == '@') c = 0x00;
            else if (c == '$') c = 0x02;
            else if (c == '_') c = 0x11;
            size_t bi = bit_pos / 8, sh = bit_pos % 8;
            packed[bi] |= (uint8_t)((c & 0x7F) << sh);
            if (sh > 1) packed[bi + 1] |= (uint8_t)((c & 0x7F) >> (8 - sh));
            bit_pos += 7;
        }
        size_t plen = (bit_pos + 7) / 8;
        memcpy(tp + tlen, packed, plen);
        tlen += plen;
    } else {
        /* UTF-8 -> UCS-2 (UTF-16BE), up to 70 code units */
        tp[tlen++] = 0x08; /* UCS-2 */
        tp[tlen++] = 0xAA; /* TP-VP */
        size_t udl_pos = tlen++;
        size_t ubytes = 0;
        for (size_t i = 0; i < slen && ubytes + 2 <= 140;) {
            uint32_t cp = 0;
            unsigned char b = (unsigned char)text[i];
            if (b < 0x80) { cp = b; i += 1; }
            else if ((b & 0xE0) == 0xC0 && i + 1 < slen) {
                cp = ((uint32_t)(b & 0x1F) << 6) | (text[i + 1] & 0x3F); i += 2;
            } else if ((b & 0xF0) == 0xE0 && i + 2 < slen) {
                cp = ((uint32_t)(b & 0x0F) << 12) | ((uint32_t)(text[i + 1] & 0x3F) << 6) | (text[i + 2] & 0x3F); i += 3;
            } else { cp = '?'; i += 1; }
            if (cp > 0xFFFF) cp = '?';
            tp[tlen++] = (uint8_t)((cp >> 8) & 0xFF);
            tp[tlen++] = (uint8_t)(cp & 0xFF);
            ubytes += 2;
        }
        tp[udl_pos] = (uint8_t)ubytes;
    }

    /* Wrap in MO RP-DATA (MTI=0x00) */
    size_t pos = 0;
    out[pos++] = 0x00; /* RP-DATA (MS -> Network) */
    out[pos++] = rp_mr;
    out[pos++] = 0x00; /* RP-Originator Address len = 0 */

    /* RP-Destination Address (SMSC) */
    if (smsc && smsc[0]) {
        uint8_t sd = 0, stoa = 0x91, sbcd[12];
        size_t snb = encode_bcd_addr(smsc, sbcd, &sd, &stoa);
        out[pos++] = (uint8_t)(1 + snb);
        out[pos++] = stoa;
        memcpy(out + pos, sbcd, snb);
        pos += snb;
    } else {
        out[pos++] = 0x00;
    }

    if (pos + 1 + tlen > max_out) return 0;
    out[pos++] = (uint8_t)tlen;
    memcpy(out + pos, tp, tlen);
    pos += tlen;
    return pos;
}
