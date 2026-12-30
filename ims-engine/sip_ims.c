#include "sip_ims.h"
#include "sms_pdu.h"
#include "u10s_at.h"

#include "mbedtls/base64.h"
#include "mbedtls/md5.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static void md5_hex(const uint8_t *data, size_t len, char out[33]) {
    static const char lut[] = "0123456789abcdef";
    uint8_t dig[16];
    mbedtls_md5_ret(data, len, dig);
    for (int i = 0; i < 16; i++) {
        out[i * 2]     = lut[(dig[i] >> 4) & 0xf];
        out[i * 2 + 1] = lut[dig[i] & 0xf];
    }
    out[32] = '\0';
}

static int sip_get_header(const char *msg, const char *name, char *out, size_t max_out) {
    size_t nlen = strlen(name);
    const char *p = msg;
    while (*p) {
        const char *eol = strstr(p, "\r\n");
        if (!eol) eol = p + strlen(p);
        if (eol == p) break;
        if ((size_t)(eol - p) > nlen && strncasecmp(p, name, nlen) == 0 && p[nlen] == ':') {
            const char *v = p + nlen + 1;
            while (v < eol && (*v == ' ' || *v == '\t')) v++;
            size_t vlen = (size_t)(eol - v);
            if (vlen >= max_out) vlen = max_out - 1;
            memcpy(out, v, vlen);
            out[vlen] = '\0';
            return 0;
        }
        p = (*eol == '\r') ? eol + 2 : eol;
    }
    out[0] = '\0';
    return -1;
}

static int parse_param(const char *hdr, const char *key, char *out, size_t max_out) {
    size_t klen = strlen(key);
    const char *p = hdr;
    while ((p = strstr(p, key)) != NULL) {
        if (p != hdr && (isalnum((unsigned char)p[-1]) || p[-1] == '-' || p[-1] == '_')) {
            p += klen;
            continue;
        }
        if (p[klen] == '=') {
            const char *v = p + klen + 1;
            int quoted = (*v == '"');
            if (quoted) v++;
            size_t i = 0;
            while (v[i] && i + 1 < max_out) {
                if (quoted ? (v[i] == '"') : (v[i] == ',' || v[i] == ';' || v[i] == ' ' || v[i] == '\r'))
                    break;
                out[i] = v[i];
                i++;
            }
            out[i] = '\0';
            return 0;
        }
        p += klen;
    }
    out[0] = '\0';
    return -1;
}

static void write_status(const char *path, const char *mode, const char *state, const char *msisdn,
                         const char *local_ip6, const char *pcscf_ip6, int sms_cnt) {
    if (!path || !path[0]) return;
    FILE *f = fopen(path, "w");
    if (!f) return;
    fprintf(f, "{\"mode\":\"%s\",\"state\":\"%s\",\"msisdn\":\"%s\",\"ipv6\":\"%s\",\"pcscf\":\"%s\",\"sms_count\":%d,\"ts\":%ld}\n",
            (mode && mode[0]) ? mode : "vowifi", state, msisdn, local_ip6, pcscf_ip6, sms_cnt, (long)time(NULL));
    fclose(f);
}

static void emit_sms(const sip_cfg_t *cfg, const char *sender, const char *ts,
                     const char *smsc, const char *text, const char *msisdn) {
    printf("\n[SMS RECEIVED!!] from=%s time=%s smsc=%s\n  %s\n\n", sender, ts, smsc, text);
    fflush(stdout);
    if (cfg->sms_log_path && cfg->sms_log_path[0]) {
        FILE *f = fopen(cfg->sms_log_path, "a");
        if (f) {
            /* Flatten embedded newlines to \n so each log record stays one line */
            fprintf(f, "[%s] to=%s from=%s text=", ts, msisdn, sender);
            for (const char *p = text; *p; p++) {
                if (*p == '\n') fputs("\\n", f);
                else if (*p != '\r') fputc(*p, f);
            }
            fputc('\n', f);
            fclose(f);
        }
    }
}

static void call_log_write(const sip_cfg_t *cfg, const char *state, const char *peer, const char *channel) {
    if (!cfg->call_log_path || !cfg->call_log_path[0]) return;
    time_t now = time(NULL);
    struct tm tm_now;
    gmtime_r(&now, &tm_now);
    char ts[32];
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tm_now);
    FILE *f = fopen(cfg->call_log_path, "a");
    if (!f) return;
    fprintf(f, "[%s] dir=in state=%s peer=%s ch=%s duration=0\n", ts, state, peer, channel);
    fclose(f);
}

static int recent_call_seen(const char *call_id) {
    static char ids[16][96];
    static int next_slot = 0;
    if (!call_id || !call_id[0]) return 0;
    for (int i = 0; i < 16; i++) {
        if (ids[i][0] && strcmp(ids[i], call_id) == 0) return 1;
    }
    snprintf(ids[next_slot], sizeof(ids[next_slot]), "%s", call_id);
    next_slot = (next_slot + 1) % 16;
    return 0;
}

static void extract_caller(const char *hdr, char *out, size_t max_out) {
    out[0] = '\0';
    if (!hdr || !hdr[0] || max_out == 0) return;
    const char *p = strstr(hdr, "sip:");
    if (!p) p = strstr(hdr, "sips:");
    size_t skip = 4;
    if (!p) {
        p = strstr(hdr, "tel:");
        skip = 4;
    }
    if (!p) return;
    p += skip;
    size_t i = 0;
    while (*p && i + 1 < max_out) {
        if (*p == '@' || *p == '>' || *p == ';' || *p == ' ' || *p == '\r' || *p == '\n') break;
        out[i++] = *p++;
    }
    out[i] = '\0';
}

static void send_sip_response(vowifi_tun_t *tun, int is_gm, uint16_t sp, uint16_t dp,
                              const char *msg, size_t len) {
    if (is_gm) {
        uint32_t rspi = (sp == tun->gm_peer_port_c && tun->gm_peer_spi_c)
                        ? tun->gm_peer_spi_c : tun->gm_peer_spi_s;
        vowifi_send_gm_sip(tun, dp, sp, rspi, (const uint8_t *)msg, len);
    } else {
        vowifi_send_udp_sip(tun, dp, sp, (const uint8_t *)msg, len);
    }
}

/* Lightweight UDH multipart SMS reassembly buffer (up to 4 concurrent messages, 8 parts each) */
#define CONCAT_SLOTS 4
#define CONCAT_MAX_PARTS 8

typedef struct {
    int active;
    uint16_t ref;
    uint8_t total;
    uint8_t received_mask;
    time_t first_ts;
    char sender[64];
    char smsc[48];
    char timestamp[32];
    char parts[CONCAT_MAX_PARTS][512];
} concat_slot_t;

static void concat_flush_slot(concat_slot_t *s, const sip_cfg_t *cfg, const char *msisdn) {
    char joined[3072];
    size_t pos = 0;
    joined[0] = '\0';
    for (int i = 0; i < s->total && i < CONCAT_MAX_PARTS; i++) {
        if (s->received_mask & (1u << i)) {
            size_t l = strlen(s->parts[i]);
            if (pos + l < sizeof(joined) - 1) {
                memcpy(joined + pos, s->parts[i], l);
                pos += l;
                joined[pos] = '\0';
            }
        }
    }
    emit_sms(cfg, s->sender, s->timestamp, s->smsc, joined, msisdn);
    memset(s, 0, sizeof(*s));
}

static void concat_handle_sms(concat_slot_t slots[CONCAT_SLOTS], const decoded_sms_t *sms,
                              const sip_cfg_t *cfg, const char *msisdn) {
    if (sms->concat_total <= 1 || sms->concat_total > CONCAT_MAX_PARTS ||
        sms->concat_seq < 1 || sms->concat_seq > sms->concat_total) {
        emit_sms(cfg, sms->sender, sms->timestamp, sms->smsc, sms->text, msisdn);
        return;
    }

    int idx = -1, empty = -1;
    for (int i = 0; i < CONCAT_SLOTS; i++) {
        if (slots[i].active && slots[i].ref == sms->concat_ref &&
            strcmp(slots[i].sender, sms->sender) == 0) {
            idx = i;
            break;
        }
        if (!slots[i].active && empty < 0) empty = i;
    }
    if (idx < 0) {
        idx = (empty >= 0) ? empty : 0;
        if (slots[idx].active) concat_flush_slot(&slots[idx], cfg, msisdn);
        memset(&slots[idx], 0, sizeof(slots[idx]));
        slots[idx].active = 1;
        slots[idx].ref = sms->concat_ref;
        slots[idx].total = sms->concat_total;
        slots[idx].first_ts = time(NULL);
        snprintf(slots[idx].sender, sizeof(slots[idx].sender), "%s", sms->sender);
        snprintf(slots[idx].smsc, sizeof(slots[idx].smsc), "%s", sms->smsc);
        snprintf(slots[idx].timestamp, sizeof(slots[idx].timestamp), "%s", sms->timestamp);
    }

    int p = sms->concat_seq - 1;
    snprintf(slots[idx].parts[p], sizeof(slots[idx].parts[p]), "%s", sms->text);
    slots[idx].received_mask |= (uint8_t)(1u << p);

    uint8_t want_mask = (uint8_t)((1u << slots[idx].total) - 1u);
    if ((slots[idx].received_mask & want_mask) == want_mask) {
        concat_flush_slot(&slots[idx], cfg, msisdn);
    }
}

static void concat_check_timeouts(concat_slot_t slots[CONCAT_SLOTS], const sip_cfg_t *cfg,
                                  const char *msisdn, time_t now) {
    for (int i = 0; i < CONCAT_SLOTS; i++) {
        if (slots[i].active && (now - slots[i].first_ts) >= 20) {
            concat_flush_slot(&slots[i], cfg, msisdn);
        }
    }
}

static void poll_mo_outbox(vowifi_tun_t *tun, const sip_cfg_t *cfg, const char *domain,
                           const char *msisdn, const char *impu, const char *svc_route,
                           const char *local_ip6, const char *pani_hdr, const char *sec_srv,
                           const char *last_smsc, uint8_t *mo_mr) {
    if (!cfg->outbox_path || !cfg->outbox_path[0]) return;
    FILE *f = fopen(cfg->outbox_path, "r");
    if (!f) return;

    char lines[4][512];
    int nlines = 0;
    while (nlines < 4 && fgets(lines[nlines], sizeof(lines[nlines]), f)) {
        nlines++;
    }
    fclose(f);
    unlink(cfg->outbox_path);

    for (int i = 0; i < nlines; i++) {
        char *tab = strchr(lines[i], '\t');
        if (!tab) continue;
        *tab = '\0';
        char *dest = lines[i];
        char *text = tab + 1;
        size_t tl = strlen(text);
        while (tl > 0 && (text[tl - 1] == '\n' || text[tl - 1] == '\r')) text[--tl] = '\0';
        if (!dest[0] || !text[0]) continue;

        uint8_t rp[256];
        uint8_t mr = (*mo_mr)++;
        size_t rplen = sms_build_mo_rp_data(mr, last_smsc, dest, text, rp, sizeof(rp));
        if (rplen == 0) continue;

        uint32_t rb;
        vowifi_rand_bytes((uint8_t *)&rb, 4);
        char from_uri[160], to_uri[160];
        if (msisdn[0]) snprintf(from_uri, sizeof(from_uri), "sip:%s@%s", msisdn, domain);
        else snprintf(from_uri, sizeof(from_uri), "%s", impu);
        if (last_smsc && last_smsc[0]) snprintf(to_uri, sizeof(to_uri), "sip:%s@%s", last_smsc, domain);
        else snprintf(to_uri, sizeof(to_uri), "sip:%s", domain);

        char mo_msg[1800];
        int ml = snprintf(mo_msg, sizeof(mo_msg),
            "MESSAGE %s SIP/2.0\r\n"
            "Via: SIP/2.0/UDP [%s]:%u;branch=z9hG4bK%08x;rport\r\n"
            "Max-Forwards: 70\r\n"
            "%s%s%s"
            "From: <%s>;tag=m%06x\r\n"
            "To: <%s>\r\n"
            "Call-ID: mo-%08x\r\n"
            "CSeq: 1 MESSAGE\r\n"
            "P-Preferred-Identity: <%s>\r\n"
            "%s"
            "Require: sec-agree\r\n"
            "Proxy-Require: sec-agree\r\n"
            "Security-Verify: %s\r\n"
            "Content-Type: application/vnd.3gpp.sms\r\n"
            "Content-Length: %zu\r\n\r\n",
            to_uri, local_ip6, tun->gm_local_port_c, rb,
            svc_route[0] ? "Route: " : "", svc_route, svc_route[0] ? "\r\n" : "",
            from_uri, rb & 0xffffff, to_uri, rb, from_uri, pani_hdr, sec_srv, rplen);
        if (ml > 0 && (size_t)ml + rplen < sizeof(mo_msg)) {
            memcpy(mo_msg + ml, rp, rplen);
            vowifi_send_gm_sip(tun, tun->gm_local_port_c, tun->gm_peer_port_s,
                               tun->gm_peer_spi_s, (const uint8_t *)mo_msg, (size_t)ml + rplen);
            printf("[SIP MO SMS] Sent to %s (MR=%u, %zuB RP-DATA)\n", dest, mr, rplen);
            fflush(stdout);
        }
    }
}

int sip_ims_run(vowifi_tun_t *tun, const sip_cfg_t *cfg) {
    char local_ip6[64], pcscf_ip6[64];
    inet_ntop(AF_INET6, tun->local_ipv6, local_ip6, sizeof(local_ip6));
    inet_ntop(AF_INET6, tun->pcscf_ipv6, pcscf_ip6, sizeof(pcscf_ip6));

    char domain[96], impi[128], impu[140];
    snprintf(domain, sizeof(domain), "ims.mnc%s.mcc%s.3gppnetwork.org", cfg->mnc, cfg->mcc);
    snprintf(impi, sizeof(impi), "%s@%s", cfg->imsi, domain);
    snprintf(impu, sizeof(impu), "sip:%s@%s", cfg->imsi, domain);

    tun->gm_local_port_c = 5061;
    tun->gm_local_port_s = 5062;
    uint32_t local_spi_c = 10010 + (uint32_t)(time(NULL) & 0xfff);
    uint32_t local_spi_s = local_spi_c + 10;

    char sec_client[200];
    snprintf(sec_client, sizeof(sec_client),
             "ipsec-3gpp;prot=esp;mod=trans;spi-c=%u;spi-s=%u;port-c=%u;port-s=%u;alg=hmac-sha-1-96;ealg=null",
             local_spi_c, local_spi_s, tun->gm_local_port_c, tun->gm_local_port_s);

    char call_id[64], tag[32], reg1[1200];
    uint32_t r1, r2;
    vowifi_rand_bytes((uint8_t *)&r1, 4);
    vowifi_rand_bytes((uint8_t *)&r2, 4);
    snprintf(call_id, sizeof(call_id), "u%u", (unsigned)time(NULL));
    snprintf(tag, sizeof(tag), "t%u", r1 & 0xffff);

    char pani_hdr[192] = "";
    if (cfg->pani && cfg->pani[0]) {
        snprintf(pani_hdr, sizeof(pani_hdr), "P-Access-Network-Info: %s\r\n", cfg->pani);
    }

    int cseq = 1;
    int n1 = snprintf(reg1, sizeof(reg1),
        "REGISTER sip:%s SIP/2.0\r\n"
        "Via: SIP/2.0/UDP [%s]:5060;branch=z9hG4bK%08x;rport\r\n"
        "Max-Forwards: 70\r\n"
        "From: <%s>;tag=%s\r\n"
        "To: <%s>\r\n"
        "Call-ID: %s\r\n"
        "CSeq: %d REGISTER\r\n"
        "Contact: <sip:%s@[%s]:5060>;+g.3gpp.smsip\r\n"
        "%s"
        "Supported: path,sec-agree\r\n"
        "Require: sec-agree\r\n"
        "Proxy-Require: sec-agree\r\n"
        "Security-Client: %s\r\n"
        "Authorization: Digest username=\"%s\",realm=\"%s\",nonce=\"\",uri=\"sip:%s\",response=\"\",algorithm=AKAv1-MD5\r\n"
        "Expires: 600000\r\n"
        "Content-Length: 0\r\n\r\n",
        domain, local_ip6, r2, impu, tag, impu, call_id, cseq,
        cfg->imsi, local_ip6, pani_hdr, sec_client, impi, domain, domain);

    printf("[SIP] Sending REGISTER #1 -> [%s]:5060\n", pcscf_ip6);
    if (vowifi_send_udp_sip(tun, 5060, 5060, (const uint8_t *)reg1, (size_t)n1) != 0) return -1;

    uint8_t rx[4096];
    uint16_t sp = 0, dp = 0;
    int is_gm = 0;
    int rlen = vowifi_recv_sip(tun, 8000, &sp, &dp, &is_gm, rx, sizeof(rx) - 1);
    if (rlen <= 0) {
        fprintf(stderr, "[SIP] REGISTER #1 timeout\n");
        return -1;
    }
    rx[rlen] = '\0';
    const char *s1 = (const char *)rx;
    if (!strstr(s1, " 401 ")) {
        fprintf(stderr, "[SIP] Expected 401, got: %.80s\n", s1);
        return -1;
    }

    char www_auth[512], sec_srv[512], nonce_b64[192], realm[128], qop[32], alg[32], opaque[128];
    uint8_t usim_res[16], ck[16], ik[16], auts[14];
    size_t res_len = 0, auts_len = 0;

    for (int auth_try = 0; auth_try < 2; auth_try++) {
        sip_get_header(s1, "WWW-Authenticate", www_auth, sizeof(www_auth));
        sip_get_header(s1, "Security-Server", sec_srv, sizeof(sec_srv));
        parse_param(www_auth, "nonce", nonce_b64, sizeof(nonce_b64));
        parse_param(www_auth, "realm", realm, sizeof(realm));
        parse_param(www_auth, "qop", qop, sizeof(qop));
        parse_param(www_auth, "algorithm", alg, sizeof(alg));
        parse_param(www_auth, "opaque", opaque, sizeof(opaque));
        if (!realm[0]) snprintf(realm, sizeof(realm), "%s", domain);
        if (!alg[0]) strcpy(alg, "AKAv1-MD5");

        uint8_t nonce_raw[128];
        size_t nonce_len = 0;
        if (mbedtls_base64_decode(nonce_raw, sizeof(nonce_raw), &nonce_len,
                                  (const uint8_t *)nonce_b64, strlen(nonce_b64)) != 0 || nonce_len < 32) {
            fprintf(stderr, "[SIP] Bad IMS nonce\n");
            return -1;
        }

        int ar = at_usim_auth(cfg->at_dev, nonce_raw, nonce_raw + 16,
                              usim_res, &res_len, ck, ik, auts, &auts_len);
        if (ar == 0) break;
        if (ar == 1 && auth_try == 0 && auts_len == 14) {
            unsigned char auts_b64[64];
            size_t b64_len = 0;
            mbedtls_base64_encode(auts_b64, sizeof(auts_b64), &b64_len, auts, auts_len);
            auts_b64[b64_len] = '\0';
            cseq++;
            vowifi_rand_bytes((uint8_t *)&r2, 4);
            printf("[SIP] IMS USIM sync failure -> sending AUTS resync\n");
            n1 = snprintf(reg1, sizeof(reg1),
                "REGISTER sip:%s SIP/2.0\r\n"
                "Via: SIP/2.0/UDP [%s]:5060;branch=z9hG4bK%08x;rport\r\n"
                "Max-Forwards: 70\r\n"
                "From: <%s>;tag=%s\r\n"
                "To: <%s>\r\n"
                "Call-ID: %s\r\n"
                "CSeq: %d REGISTER\r\n"
                "Contact: <sip:%s@[%s]:5060>;+g.3gpp.smsip\r\n"
                "%s"
                "Supported: path,sec-agree\r\n"
                "Require: sec-agree\r\n"
                "Proxy-Require: sec-agree\r\n"
                "Security-Client: %s\r\n"
                "Authorization: Digest username=\"%s\",realm=\"%s\",nonce=\"%s\",uri=\"sip:%s\",response=\"\",algorithm=%s,auts=\"%s\"\r\n"
                "Expires: 600000\r\n"
                "Content-Length: 0\r\n\r\n",
                domain, local_ip6, r2, impu, tag, impu, call_id, cseq,
                cfg->imsi, local_ip6, pani_hdr, sec_client, impi, realm, nonce_b64, domain, alg, auts_b64);
            if (vowifi_send_udp_sip(tun, 5060, 5060, (const uint8_t *)reg1, (size_t)n1) != 0) return -1;
            rlen = vowifi_recv_sip(tun, 8000, &sp, &dp, &is_gm, rx, sizeof(rx) - 1);
            if (rlen <= 0) { fprintf(stderr, "[SIP] AUTS resync timeout\n"); return -1; }
            rx[rlen] = '\0';
            s1 = (const char *)rx;
            if (!strstr(s1, " 401 ")) { fprintf(stderr, "[SIP] Expected 401 after AUTS, got: %.80s\n", s1); return -1; }
            continue;
        }
        fprintf(stderr, "[SIP] IMS USIM AUTH failed (ret=%d)\n", ar);
        return -1;
    }
    printf("[SIP] IMS USIM AUTH OK (RES=%zuB)\n", res_len);

    char v_spis[32], v_spic[32], v_ports[32], v_portc[32];
    parse_param(sec_srv, "spi-s", v_spis, sizeof(v_spis));
    parse_param(sec_srv, "spi-c", v_spic, sizeof(v_spic));
    parse_param(sec_srv, "port-s", v_ports, sizeof(v_ports));
    parse_param(sec_srv, "port-c", v_portc, sizeof(v_portc));
    tun->gm_peer_spi_s = (uint32_t)strtoul(v_spis, NULL, 10);
    tun->gm_peer_spi_c = (uint32_t)strtoul(v_spic, NULL, 10);
    tun->gm_peer_port_s = (uint16_t)atoi(v_ports);
    tun->gm_peer_port_c = (uint16_t)atoi(v_portc);
    tun->gm_ealg_null = (strstr(sec_srv, "ealg=null") != NULL);
    memcpy(tun->gm_ck, ck, 16);
    memcpy(tun->gm_ik, ik, 16);
    tun->gm_enabled = (tun->gm_peer_spi_s > 0 && tun->gm_peer_port_s > 0);
    printf("[Gm ESP] spi-s=%u port-s=%u spi-c=%u port-c=%u ealg_null=%d\n",
           tun->gm_peer_spi_s, tun->gm_peer_port_s,
           tun->gm_peer_spi_c, tun->gm_peer_port_c, tun->gm_ealg_null);

    char uri[128], ha1_hex[33], ha2_hex[33], resp_hex[33];
    snprintf(uri, sizeof(uri), "sip:%s", domain);
    uint8_t ha1_in[256];
    int h1p = snprintf((char *)ha1_in, sizeof(ha1_in) - 16, "%s:%s:", impi, realm);
    memcpy(ha1_in + h1p, usim_res, res_len);
    md5_hex(ha1_in, (size_t)h1p + res_len, ha1_hex);

    char ha2_in[160];
    int h2p = snprintf(ha2_in, sizeof(ha2_in), "REGISTER:%s", uri);
    md5_hex((const uint8_t *)ha2_in, (size_t)h2p, ha2_hex);

    const char *cnonce = "0a4f113b";
    const char *nc = "00000001";
    char auth_hdr[512];
    if (strstr(qop, "auth")) {
        char din[320];
        int dp2 = snprintf(din, sizeof(din), "%s:%s:%s:%s:auth:%s",
                           ha1_hex, nonce_b64, nc, cnonce, ha2_hex);
        md5_hex((const uint8_t *)din, (size_t)dp2, resp_hex);
        snprintf(auth_hdr, sizeof(auth_hdr),
                 "Digest username=\"%s\",realm=\"%s\",nonce=\"%s\",uri=\"%s\",response=\"%s\",algorithm=%s,qop=auth,nc=%s,cnonce=\"%s\"%s%s%s",
                 impi, realm, nonce_b64, uri, resp_hex, alg, nc, cnonce,
                 opaque[0] ? ",opaque=\"" : "", opaque, opaque[0] ? "\"" : "");
    } else {
        char din[256];
        int dp2 = snprintf(din, sizeof(din), "%s:%s:%s", ha1_hex, nonce_b64, ha2_hex);
        md5_hex((const uint8_t *)din, (size_t)dp2, resp_hex);
        snprintf(auth_hdr, sizeof(auth_hdr),
                 "Digest username=\"%s\",realm=\"%s\",nonce=\"%s\",uri=\"%s\",response=\"%s\",algorithm=%s",
                 impi, realm, nonce_b64, uri, resp_hex, alg);
    }

    cseq++;
    vowifi_rand_bytes((uint8_t *)&r2, 4);
    char reg2[1600];
    int n2 = snprintf(reg2, sizeof(reg2),
        "REGISTER sip:%s SIP/2.0\r\n"
        "Via: SIP/2.0/UDP [%s]:%u;branch=z9hG4bK%08x;rport\r\n"
        "Max-Forwards: 70\r\n"
        "From: <%s>;tag=%s\r\n"
        "To: <%s>\r\n"
        "Call-ID: %s\r\n"
        "CSeq: %d REGISTER\r\n"
        "Contact: <sip:%s@[%s]:%u>;+g.3gpp.smsip\r\n"
        "%s"
        "Supported: path,sec-agree\r\n"
        "Require: sec-agree\r\n"
        "Proxy-Require: sec-agree\r\n"
        "Security-Client: %s\r\n"
        "Security-Verify: %s\r\n"
        "Authorization: %s\r\n"
        "Expires: 600000\r\n"
        "Content-Length: 0\r\n\r\n",
        domain, local_ip6, tun->gm_local_port_c, r2, impu, tag, impu, call_id, cseq,
        cfg->imsi, local_ip6, tun->gm_local_port_s, pani_hdr, sec_client, sec_srv, auth_hdr);

    printf("[SIP] Sending REGISTER #2 (%dB, Gm ESP)...\n", n2);
    if (vowifi_send_gm_sip(tun, tun->gm_local_port_c, tun->gm_peer_port_s,
                           tun->gm_peer_spi_s, (const uint8_t *)reg2, (size_t)n2) != 0)
        return -1;

    rlen = vowifi_recv_sip(tun, 8000, &sp, &dp, &is_gm, rx, sizeof(rx) - 1);
    if (rlen <= 0) {
        fprintf(stderr, "[SIP] REGISTER #2 timeout\n");
        return -1;
    }
    rx[rlen] = '\0';
    const char *s2 = (const char *)rx;
    if (!strstr(s2, " 200 ")) {
        fprintf(stderr, "[SIP] REGISTER #2 failed: %.120s\n", s2);
        return -1;
    }

    char pau[256], svc_route[256], contact_h[256], msisdn[64] = "";
    sip_get_header(s2, "P-Associated-Uri", pau, sizeof(pau));
    sip_get_header(s2, "Service-Route", svc_route, sizeof(svc_route));
    sip_get_header(s2, "Contact", contact_h, sizeof(contact_h));

    const char *plus = strchr(pau, '+');
    if (plus) {
        size_t i = 0;
        msisdn[i++] = '+';
        while (isdigit((unsigned char)plus[i]) && i + 1 < sizeof(msisdn)) {
            msisdn[i] = plus[i];
            i++;
        }
        msisdn[i] = '\0';
    }
    int expires = 2400;
    char exp_s[32];
    if (parse_param(contact_h, "expires", exp_s, sizeof(exp_s)) == 0) {
        int ev = atoi(exp_s);
        if (ev >= 120) expires = ev;
    }

    printf("[SIP] REGISTERED 200 OK!! MSISDN=%s expires=%ds Service-Route=%s\n",
           msisdn[0] ? msisdn : "(unknown)", expires, svc_route);
    fflush(stdout);

    int sms_count = 0;
    write_status(cfg->status_path, cfg->mode_name, "registered", msisdn, local_ip6, pcscf_ip6, sms_count);

    if (cfg->oneshot) return 0;

    concat_slot_t concat_slots[CONCAT_SLOTS];
    memset(concat_slots, 0, sizeof(concat_slots));
    char last_smsc[48] = "";
    uint8_t mo_mr = 1;

    time_t last_ka = time(NULL);
    time_t next_reg = time(NULL) + (expires / 2);

    for (;;) {
        if (cfg->stop_flag && *cfg->stop_flag) {
            printf("[SIP] Stop signal received, exiting cleanly.\n");
            return 0;
        }
        time_t now = time(NULL);
        concat_check_timeouts(concat_slots, cfg, msisdn, now);
        poll_mo_outbox(tun, cfg, domain, msisdn, impu, svc_route, local_ip6, pani_hdr, sec_srv, last_smsc, &mo_mr);

        if (now - last_ka >= 25) {
            vowifi_send_keepalive(tun);
            last_ka = now;
        }
        if (now >= next_reg) {
            printf("[SIP] Refreshing registration...\n");
            return -1;
        }

        int len = vowifi_recv_sip(tun, 1500, &sp, &dp, &is_gm, rx, sizeof(rx) - 1);
        if (len < 0) return -1;
        if (len == 0) continue;
        rx[len] = '\0';
        const char *msg = (const char *)rx;
        printf("[SIP RX] %u->%u gm=%d len=%d first=%.60s\n", sp, dp, is_gm, len, msg);
        fflush(stdout);

        if (strncmp(msg, "MESSAGE ", 8) == 0) {
            char via[256], from_h[256], to_h[256], cid[128], cseq_h[64];
            sip_get_header(msg, "Via", via, sizeof(via));
            sip_get_header(msg, "From", from_h, sizeof(from_h));
            sip_get_header(msg, "To", to_h, sizeof(to_h));
            sip_get_header(msg, "Call-ID", cid, sizeof(cid));
            sip_get_header(msg, "CSeq", cseq_h, sizeof(cseq_h));

            char ok[1024];
            int okl = snprintf(ok, sizeof(ok),
                "SIP/2.0 200 OK\r\nVia: %s\r\nFrom: %s\r\nTo: %s;tag=u10sok\r\n"
                "Call-ID: %s\r\nCSeq: %s\r\nContent-Length: 0\r\n\r\n",
                via, from_h, to_h, cid, cseq_h);
            if (is_gm) {
                uint32_t rspi = (sp == tun->gm_peer_port_c && tun->gm_peer_spi_c)
                                ? tun->gm_peer_spi_c : tun->gm_peer_spi_s;
                vowifi_send_gm_sip(tun, dp, sp, rspi, (const uint8_t *)ok, (size_t)okl);
            } else {
                vowifi_send_udp_sip(tun, dp, sp, (const uint8_t *)ok, (size_t)okl);
            }

            const char *body_sep = strstr(msg, "\r\n\r\n");
            if (body_sep) {
                const uint8_t *body = (const uint8_t *)(body_sep + 4);
                size_t body_len = (size_t)(len - (int)(body - rx));
                decoded_sms_t sms;
                if (sms_decode_rp_data(body, body_len, &sms) == 0) {
                    if (sms.smsc[0]) snprintf(last_smsc, sizeof(last_smsc), "%s", sms.smsc);
                    sms_count++;
                    concat_handle_sms(concat_slots, &sms, cfg, msisdn);
                    write_status(cfg->status_path, cfg->mode_name, "registered", msisdn, local_ip6, pcscf_ip6, sms_count);

                    uint8_t rpack[4];
                    size_t ack_len = sms_build_rp_ack(sms.rp_mr, rpack);
                    uint32_t rb;
                    vowifi_rand_bytes((uint8_t *)&rb, 4);
                    char from_uri[160];
                    if (msisdn[0]) snprintf(from_uri, sizeof(from_uri), "sip:%s@%s", msisdn, domain);
                    else snprintf(from_uri, sizeof(from_uri), "%s", impu);
                    char to_uri[160] = "";
                    const char *lt = strchr(from_h, '<');
                    const char *gt = lt ? strchr(lt, '>') : NULL;
                    if (lt && gt && (size_t)(gt - lt - 1) < sizeof(to_uri)) {
                        memcpy(to_uri, lt + 1, (size_t)(gt - lt - 1));
                        to_uri[gt - lt - 1] = '\0';
                    } else {
                        snprintf(to_uri, sizeof(to_uri), "sip:%s", domain);
                    }
                    char ack_msg[1600];
                    int al = snprintf(ack_msg, sizeof(ack_msg),
                        "MESSAGE %s SIP/2.0\r\n"
                        "Via: SIP/2.0/UDP [%s]:%u;branch=z9hG4bK%08x;rport\r\n"
                        "Max-Forwards: 70\r\n"
                        "%s%s%s"
                        "From: <%s>;tag=a%06x\r\n"
                        "To: <%s>\r\n"
                        "Call-ID: ack-%08x\r\n"
                        "CSeq: 1 MESSAGE\r\n"
                        "P-Preferred-Identity: <%s>\r\n"
                        "%s"
                        "Require: sec-agree\r\n"
                        "Proxy-Require: sec-agree\r\n"
                        "Security-Verify: %s\r\n"
                        "Content-Type: application/vnd.3gpp.sms\r\n"
                        "Content-Length: %zu\r\n\r\n",
                        to_uri, local_ip6, tun->gm_local_port_c, rb,
                        svc_route[0] ? "Route: " : "", svc_route, svc_route[0] ? "\r\n" : "",
                        from_uri, rb & 0xffffff, to_uri, rb, from_uri, pani_hdr, sec_srv, ack_len);
                    memcpy(ack_msg + al, rpack, ack_len);
                    vowifi_send_gm_sip(tun, tun->gm_local_port_c, tun->gm_peer_port_s,
                                       tun->gm_peer_spi_s, (const uint8_t *)ack_msg, (size_t)al + ack_len);
                    printf("[SIP] Sent 200 OK + RP-ACK (MR=%u)\n", sms.rp_mr);
                }
            }
        } else if (strncmp(msg, "INVITE ", 7) == 0) {
            char via[256], from_h[256], to_h[256], cid[128], cseq_h[64], pai[256];
            sip_get_header(msg, "Via", via, sizeof(via));
            sip_get_header(msg, "From", from_h, sizeof(from_h));
            sip_get_header(msg, "To", to_h, sizeof(to_h));
            sip_get_header(msg, "Call-ID", cid, sizeof(cid));
            sip_get_header(msg, "CSeq", cseq_h, sizeof(cseq_h));
            sip_get_header(msg, "P-Asserted-Identity", pai, sizeof(pai));
            char caller[96] = "";
            if (pai[0]) extract_caller(pai, caller, sizeof(caller));
            if (!caller[0]) extract_caller(from_h, caller, sizeof(caller));
            if (!recent_call_seen(cid)) {
                printf("[CALL] INCOMING from=%s Call-ID=%s (no audio path, rejecting with 486)\n",
                       caller[0] ? caller : "(unknown)", cid);
                fflush(stdout);
                call_log_write(cfg, "missed", caller[0] ? caller : "(unknown)",
                               cfg->mode_name ? cfg->mode_name : "ims");
            }
            char reply[1024];
            int rl = snprintf(reply, sizeof(reply),
                "SIP/2.0 486 Busy Here\r\nVia: %s\r\nFrom: %s\r\nTo: %s;tag=u10sbusy\r\n"
                "Call-ID: %s\r\nCSeq: %s\r\nContent-Length: 0\r\n\r\n",
                via, from_h, to_h, cid, cseq_h);
            if (rl > 0 && (size_t)rl < sizeof(reply)) {
                send_sip_response(tun, is_gm, sp, dp, reply, (size_t)rl);
            }
        } else if (strncmp(msg, "CANCEL ", 7) == 0 || strncmp(msg, "BYE ", 4) == 0) {
            char via[256], from_h[256], to_h[256], cid[128], cseq_h[64];
            sip_get_header(msg, "Via", via, sizeof(via));
            sip_get_header(msg, "From", from_h, sizeof(from_h));
            sip_get_header(msg, "To", to_h, sizeof(to_h));
            sip_get_header(msg, "Call-ID", cid, sizeof(cid));
            sip_get_header(msg, "CSeq", cseq_h, sizeof(cseq_h));
            char ok[1024];
            int okl = snprintf(ok, sizeof(ok),
                "SIP/2.0 200 OK\r\nVia: %s\r\nFrom: %s\r\nTo: %s;tag=u10scall\r\n"
                "Call-ID: %s\r\nCSeq: %s\r\nContent-Length: 0\r\n\r\n",
                via, from_h, to_h, cid, cseq_h);
            if (okl > 0 && (size_t)okl < sizeof(ok)) {
                send_sip_response(tun, is_gm, sp, dp, ok, (size_t)okl);
            }
        } else if (strncmp(msg, "ACK ", 4) == 0) {
            /* ACK needs no response */
        } else if (strncmp(msg, "OPTIONS ", 8) == 0 || strncmp(msg, "NOTIFY ", 7) == 0) {
            char via[256], from_h[256], to_h[256], cid[128], cseq_h[64];
            sip_get_header(msg, "Via", via, sizeof(via));
            sip_get_header(msg, "From", from_h, sizeof(from_h));
            sip_get_header(msg, "To", to_h, sizeof(to_h));
            sip_get_header(msg, "Call-ID", cid, sizeof(cid));
            sip_get_header(msg, "CSeq", cseq_h, sizeof(cseq_h));
            char ok[1024];
            int okl = snprintf(ok, sizeof(ok),
                "SIP/2.0 200 OK\r\nVia: %s\r\nFrom: %s\r\nTo: %s;tag=u10sok\r\n"
                "Call-ID: %s\r\nCSeq: %s\r\nContent-Length: 0\r\n\r\n",
                via, from_h, to_h, cid, cseq_h);
            if (is_gm) {
                uint32_t rspi = (sp == tun->gm_peer_port_c && tun->gm_peer_spi_c)
                                ? tun->gm_peer_spi_c : tun->gm_peer_spi_s;
                vowifi_send_gm_sip(tun, dp, sp, rspi, (const uint8_t *)ok, (size_t)okl);
            }
        }
    }
}
