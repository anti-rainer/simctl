#include "u10s_at.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <unistd.h>

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int hex_to_bytes(const char *hex, uint8_t *out, size_t max_out) {
    size_t n = 0;
    while (hex[0] && hex[1] && n < max_out) {
        int hi = hex_val(hex[0]);
        int lo = hex_val(hex[1]);
        if (hi < 0 || lo < 0) break;
        out[n++] = (uint8_t)((hi << 4) | lo);
        hex += 2;
    }
    return (int)n;
}

static void bytes_to_hex(const uint8_t *in, size_t len, char *out) {
    static const char lut[] = "0123456789ABCDEF";
    for (size_t i = 0; i < len; i++) {
        out[i * 2]     = lut[(in[i] >> 4) & 0xF];
        out[i * 2 + 1] = lut[in[i] & 0xF];
    }
    out[len * 2] = '\0';
}

/* Send an AT command on an already-open rpmsg fd and collect response until OK/ERROR or timeout */
static int at_exec_fd(int fd, const char *cmd, char *resp, size_t resp_sz, int timeout_ms) {
    /* Drain any stale URC bytes first (non-blocking select 20ms) */
    char drain[512];
    for (;;) {
        fd_set rfds;
        struct timeval tv = {0, 20000};
        FD_ZERO(&rfds);
        FD_SET(fd, &rfds);
        if (select(fd + 1, &rfds, NULL, NULL, &tv) <= 0) break;
        if (read(fd, drain, sizeof(drain)) <= 0) break;
    }

    char line[300];
    int n = snprintf(line, sizeof(line), "%s\r\n", cmd);
    if (n <= 0 || (size_t)n >= sizeof(line)) return -1;
    if (write(fd, line, (size_t)n) != n) return -1;

    size_t pos = 0;
    resp[0] = '\0';
    int elapsed = 0;
    while (elapsed < timeout_ms && pos + 1 < resp_sz) {
        fd_set rfds;
        struct timeval tv = {0, 100000}; /* 100ms slice */
        FD_ZERO(&rfds);
        FD_SET(fd, &rfds);
        int rv = select(fd + 1, &rfds, NULL, NULL, &tv);
        if (rv < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (rv == 0) {
            elapsed += 100;
            continue;
        }
        ssize_t r = read(fd, resp + pos, resp_sz - 1 - pos);
        if (r <= 0) break;
        pos += (size_t)r;
        resp[pos] = '\0';
        if (strstr(resp, "\r\nOK\r\n") || strstr(resp, "\nOK\r") ||
            strstr(resp, "ERROR")) {
            return (int)pos;
        }
    }
    return (int)pos;
}

int at_get_imsi(const char *dev_path, char *imsi_out, size_t imsi_sz) {
    int fd = open(dev_path, O_RDWR | O_NOCTTY);
    if (fd < 0) {
        fprintf(stderr, "[AT] open(%s) failed: %s\n", dev_path, strerror(errno));
        return -1;
    }
    char resp[1024];
    int n = at_exec_fd(fd, "AT+CIMI", resp, sizeof(resp), 2000);
    close(fd);
    if (n <= 0) return -1;

    /* Look for "+CIMI: <digits>" or standalone 15-digit line */
    char *p = strstr(resp, "+CIMI:");
    if (p) {
        p += 6;
        while (*p == ' ' || *p == '\t') p++;
        size_t i = 0;
        while (isdigit((unsigned char)p[i]) && i + 1 < imsi_sz) {
            imsi_out[i] = p[i];
            i++;
        }
        imsi_out[i] = '\0';
        return (i >= 14) ? 0 : -1;
    }
    for (char *q = resp; *q; q++) {
        if (isdigit((unsigned char)*q)) {
            size_t i = 0;
            while (isdigit((unsigned char)q[i])) i++;
            if (i >= 14 && i <= 16 && i < imsi_sz) {
                memcpy(imsi_out, q, i);
                imsi_out[i] = '\0';
                return 0;
            }
            q += i;
        }
    }
    return -1;
}

static int parse_csim_hex(const char *resp, uint8_t *raw, size_t max_raw) {
    const char *p = strstr(resp, "+CSIM:");
    if (!p) return -1;
    p = strchr(p, ',');
    if (!p) return -1;
    p++;
    while (*p == ' ' || *p == '"') p++;
    return hex_to_bytes(p, raw, max_raw);
}

int at_usim_auth(const char *dev_path,
                 const uint8_t rand16[16], const uint8_t autn16[16],
                 uint8_t *res, size_t *res_len,
                 uint8_t ck[16], uint8_t ik[16],
                 uint8_t auts[14], size_t *auts_len) {
    *res_len = 0;
    *auts_len = 0;

    int fd = open(dev_path, O_RDWR | O_NOCTTY);
    if (fd < 0) {
        fprintf(stderr, "[AT] open(%s) failed: %s\n", dev_path, strerror(errno));
        return -1;
    }

    char rand_hex[33], autn_hex[33], cmd[160], resp[1024];
    bytes_to_hex(rand16, 16, rand_hex);
    bytes_to_hex(autn16, 16, autn_hex);
    snprintf(cmd, sizeof(cmd), "AT+CSIM=80,008800812210%s10%s00", rand_hex, autn_hex);

    int n = at_exec_fd(fd, cmd, resp, sizeof(resp), 3000);
    if (n <= 0) {
        close(fd);
        return -1;
    }

    uint8_t raw[260];
    int rlen = parse_csim_hex(resp, raw, sizeof(raw));
    if (rlen < 2) {
        fprintf(stderr, "[AT] bad CSIM resp: %s\n", resp);
        close(fd);
        return -1;
    }

    uint8_t sw1 = raw[rlen - 2], sw2 = raw[rlen - 1];
    if (sw1 == 0x61) {
        snprintf(cmd, sizeof(cmd), "AT+CSIM=10,00C00000%02X", sw2);
        n = at_exec_fd(fd, cmd, resp, sizeof(resp), 2000);
        if (n <= 0) {
            close(fd);
            return -1;
        }
        rlen = parse_csim_hex(resp, raw, sizeof(raw));
        if (rlen < 2) {
            close(fd);
            return -1;
        }
        sw1 = raw[rlen - 2];
        sw2 = raw[rlen - 1];
    }
    close(fd);

    if (sw1 != 0x90 || sw2 != 0x00) {
        fprintf(stderr, "[AT] USIM AUTH SW=%02X%02X\n", sw1, sw2);
        return -1;
    }

    int dlen = rlen - 2;
    if (dlen < 2) return -1;

    if (raw[0] == 0xDB) {
        int off = 1;
        if (off >= dlen) return -1;
        int lres = raw[off++];
        if (off + lres > dlen || lres > 16) return -1;
        memcpy(res, raw + off, (size_t)lres);
        *res_len = (size_t)lres;
        off += lres;

        if (off >= dlen) return -1;
        int lck = raw[off++];
        if (off + lck > dlen || lck != 16) return -1;
        memcpy(ck, raw + off, 16);
        off += lck;

        if (off >= dlen) return -1;
        int lik = raw[off++];
        if (off + lik > dlen || lik != 16) return -1;
        memcpy(ik, raw + off, 16);
        return 0;
    } else if (raw[0] == 0xDC) {
        int lauts = raw[1];
        if (2 + lauts > dlen || lauts > 14) return -1;
        memcpy(auts, raw + 2, (size_t)lauts);
        *auts_len = (size_t)lauts;
        return 1;
    }

    fprintf(stderr, "[AT] unexpected USIM tag 0x%02X\n", raw[0]);
    return -1;
}

/* Parse either 16-octet dotted-decimal IPv6 ("42.1.4.200...") or colon IPv6 ("2a01:...") */
static int parse_3gpp_ipv6(const char *s, uint8_t out[16]) {
    if (!s || !s[0]) return -1;
    if (strchr(s, ':')) {
        return (inet_pton(AF_INET6, s, out) == 1) ? 0 : -1;
    }
    unsigned int oct[16];
    int n = 0;
    const char *p = s;
    while (*p && n < 16) {
        if (!isdigit((unsigned char)*p)) return -1;
        unsigned int v = 0;
        while (isdigit((unsigned char)*p)) {
            v = v * 10 + (unsigned int)(*p - '0');
            if (v > 255) return -1;
            p++;
        }
        oct[n++] = v;
        if (*p == '.') p++;
        else if (*p != '\0') return -1;
    }
    if (n != 16) return -1;
    int nonzero = 0;
    for (int i = 0; i < 16; i++) {
        out[i] = (uint8_t)oct[i];
        if (out[i] != 0) nonzero = 1;
    }
    return nonzero ? 0 : -1;
}

/* Extract up to max_pcscf IPv6 P-CSCF addresses from +CGCONTRDP response */
static int parse_cgcontrdp_pcscf(const char *resp, uint8_t pcscf_list[][16], int max_pcscf) {
    const char *line = strstr(resp, "+CGCONTRDP:");
    if (!line) return 0;
    line += 11;
    const char *eol = strpbrk(line, "\r\n");
    size_t len = eol ? (size_t)(eol - line) : strlen(line);
    char copy[1024];
    if (len >= sizeof(copy)) len = sizeof(copy) - 1;
    memcpy(copy, line, len);
    copy[len] = '\0';

    /* Split CSV fields (0=cid, 1=bearer, 2=apn, 3=local, 4=gw, 5=dns1, 6=dns2, 7=pcscf1, 8=pcscf2) */
    char *fields[16];
    int nf = 0;
    char *p = copy;
    while (nf < 16) {
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '"') {
            p++;
            fields[nf++] = p;
            char *q = strchr(p, '"');
            if (!q) break;
            *q = '\0';
            p = q + 1;
            char *c = strchr(p, ',');
            if (!c) break;
            p = c + 1;
        } else {
            fields[nf++] = p;
            char *c = strchr(p, ',');
            if (!c) break;
            *c = '\0';
            p = c + 1;
        }
    }

    int count = 0;
    for (int fi = 7; fi < nf && count < max_pcscf; fi++) {
        uint8_t ip6[16];
        if (parse_3gpp_ipv6(fields[fi], ip6) == 0) {
            memcpy(pcscf_list[count++], ip6, 16);
        }
    }
    return count;
}

int at_activate_ims_pdn(const char *dev_path, int cid, const char *apn,
                        uint8_t pcscf_list[][16], int max_pcscf) {
    int fd = open(dev_path, O_RDWR | O_NOCTTY);
    if (fd < 0) {
        fprintf(stderr, "[AT] open(%s) failed: %s\n", dev_path, strerror(errno));
        return -1;
    }

    char cmd[160], resp[2048];
    int count = 0;

    /* 1. Fast path: check if CID is already active with P-CSCF */
    snprintf(cmd, sizeof(cmd), "AT+CGCONTRDP=%d", cid);
    if (at_exec_fd(fd, cmd, resp, sizeof(resp), 2000) > 0) {
        count = parse_cgcontrdp_pcscf(resp, pcscf_list, max_pcscf);
        if (count > 0) {
            printf("[VOLTE] Reusing already-active CID %d (%d P-CSCF)\n", cid, count);
            close(fd);
            return count;
        }
    }

    /* 2. Deactivate CID cleanly if active without P-CSCF */
    snprintf(cmd, sizeof(cmd), "AT+CGACT=0,%d", cid);
    at_exec_fd(fd, cmd, resp, sizeof(resp), 5000);
    usleep(300000);

    /* 3. Define CID with P-CSCF NAS PCO discovery (param9=1) & IM_CN_Signalling_Flag (param10=1) */
    const char *pdp_types[2] = {"IPV6", "IPV4V6"};
    for (int ti = 0; ti < 2 && count == 0; ti++) {
        snprintf(cmd, sizeof(cmd), "AT+CGDCONT=%d,\"%s\",\"%s\",\"\",0,0,0,0,1,1",
                 cid, pdp_types[ti], apn);
        if (at_exec_fd(fd, cmd, resp, sizeof(resp), 3000) <= 0 || strstr(resp, "ERROR")) {
            continue;
        }
        snprintf(cmd, sizeof(cmd), "AT+CGACT=1,%d", cid);
        if (at_exec_fd(fd, cmd, resp, sizeof(resp), 8000) <= 0 || strstr(resp, "ERROR")) {
            fprintf(stderr, "[VOLTE] AT+CGACT=1,%d (%s) failed: %s\n", cid, pdp_types[ti], resp);
            continue;
        }
        usleep(300000);
        snprintf(cmd, sizeof(cmd), "AT+CGCONTRDP=%d", cid);
        if (at_exec_fd(fd, cmd, resp, sizeof(resp), 3000) > 0) {
            count = parse_cgcontrdp_pcscf(resp, pcscf_list, max_pcscf);
            if (count > 0) {
                printf("[VOLTE] Activated CID %d (%s, apn=%s) -> %d P-CSCF\n",
                       cid, pdp_types[ti], apn, count);
                break;
            }
        }
        /* Clean up before trying fallback PDP type */
        snprintf(cmd, sizeof(cmd), "AT+CGACT=0,%d", cid);
        at_exec_fd(fd, cmd, resp, sizeof(resp), 4000);
        usleep(300000);
    }

    close(fd);
    return (count > 0) ? count : -1;
}

int at_get_cell_pani(const char *dev_path, char *out, size_t out_sz) {
    out[0] = '\0';
    int fd = open(dev_path, O_RDWR | O_NOCTTY);
    if (fd < 0) return -1;

    char resp[1024];
    char plmn[16] = "", tac[16] = "", eci[16] = "";

    if (at_exec_fd(fd, "AT+COPS?", resp, sizeof(resp), 2000) > 0) {
        const char *p = strstr(resp, "+COPS:");
        if (p) {
            const char *q1 = strchr(p, '"');
            const char *q2 = q1 ? strchr(q1 + 1, '"') : NULL;
            if (q1 && q2 && (size_t)(q2 - q1 - 1) >= 5 && (size_t)(q2 - q1 - 1) < sizeof(plmn)) {
                memcpy(plmn, q1 + 1, (size_t)(q2 - q1 - 1));
                plmn[q2 - q1 - 1] = '\0';
            }
        }
    }
    if (at_exec_fd(fd, "AT+CEREG?", resp, sizeof(resp), 2000) > 0) {
        const char *p = strstr(resp, "+CEREG:");
        if (p) {
            const char *q1 = strchr(p, '"');
            const char *q2 = q1 ? strchr(q1 + 1, '"') : NULL;
            const char *q3 = q2 ? strchr(q2 + 1, '"') : NULL;
            const char *q4 = q3 ? strchr(q3 + 1, '"') : NULL;
            if (q1 && q2 && q3 && q4) {
                size_t tl = (size_t)(q2 - q1 - 1);
                size_t cl = (size_t)(q4 - q3 - 1);
                if (tl > 0 && tl < sizeof(tac) && cl > 0 && cl < sizeof(eci)) {
                    memcpy(tac, q1 + 1, tl); tac[tl] = '\0';
                    memcpy(eci, q3 + 1, cl); eci[cl] = '\0';
                }
            }
        }
    }
    close(fd);

    if (!plmn[0] || !tac[0] || !eci[0]) return -1;
    /* 3GPP ECI is 28 bits (7 hex digits): trim leading '0' if 8 hex chars */
    const char *eci7 = eci;
    if (strlen(eci) == 8 && eci[0] == '0') eci7 = eci + 1;
    snprintf(out, out_sz, "3GPP-E-UTRAN-FDD; utran-cell-id-3gpp=%s%s%s", plmn, tac, eci7);
    return 0;
}
