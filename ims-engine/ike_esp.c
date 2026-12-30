#include "ike_esp.h"
#include "u10s_at.h"

#include "mbedtls/aes.h"
#include "mbedtls/bignum.h"
#include "mbedtls/sha1.h"
#include "mbedtls/sha256.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

/* RFC 3526 MODP Group 14 (2048-bit) */
static const char DH14_P_HEX[] =
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF";

enum {
    PL_NONE = 0,
    PL_SA = 33,
    PL_KE = 34,
    PL_IDI = 35,
    PL_IDR = 36,
    PL_CERT = 37,
    PL_AUTH = 39,
    PL_NI = 40,
    PL_NOTIFY = 41,
    PL_DELETE = 42,
    PL_TSI = 44,
    PL_TSR = 45,
    PL_SK = 46,
    PL_CP = 47,
    PL_EAP = 48
};

static uint16_t rd16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static void wr16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}

void vowifi_rand_bytes(uint8_t *buf, size_t len) {
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        size_t off = 0;
        while (off < len) {
            ssize_t r = read(fd, buf + off, len - off);
            if (r <= 0) break;
            off += (size_t)r;
        }
        close(fd);
        if (off == len) return;
    }
    srand((unsigned)time(NULL) ^ (unsigned)getpid());
    for (size_t i = 0; i < len; i++) buf[i] = (uint8_t)(rand() & 0xff);
}

static void hmac_sha256(const uint8_t *key, size_t klen,
                        const uint8_t *data, size_t dlen, uint8_t out[32]) {
    uint8_t kpad[64], ipad[64], opad[64], inner[32];
    memset(kpad, 0, sizeof(kpad));
    if (klen > 64) {
        mbedtls_sha256_ret(key, klen, kpad, 0);
    } else {
        memcpy(kpad, key, klen);
    }
    for (int i = 0; i < 64; i++) {
        ipad[i] = kpad[i] ^ 0x36;
        opad[i] = kpad[i] ^ 0x5c;
    }
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    mbedtls_sha256_starts_ret(&ctx, 0);
    mbedtls_sha256_update_ret(&ctx, ipad, 64);
    mbedtls_sha256_update_ret(&ctx, data, dlen);
    mbedtls_sha256_finish_ret(&ctx, inner);
    mbedtls_sha256_starts_ret(&ctx, 0);
    mbedtls_sha256_update_ret(&ctx, opad, 64);
    mbedtls_sha256_update_ret(&ctx, inner, 32);
    mbedtls_sha256_finish_ret(&ctx, out);
    mbedtls_sha256_free(&ctx);
}

static void hmac_sha1(const uint8_t *key, size_t klen,
                      const uint8_t *data, size_t dlen, uint8_t out[20]) {
    uint8_t kpad[64], ipad[64], opad[64], inner[20];
    memset(kpad, 0, sizeof(kpad));
    if (klen > 64) {
        mbedtls_sha1_ret(key, klen, kpad);
    } else {
        memcpy(kpad, key, klen);
    }
    for (int i = 0; i < 64; i++) {
        ipad[i] = kpad[i] ^ 0x36;
        opad[i] = kpad[i] ^ 0x5c;
    }
    mbedtls_sha1_context ctx;
    mbedtls_sha1_init(&ctx);
    mbedtls_sha1_starts_ret(&ctx);
    mbedtls_sha1_update_ret(&ctx, ipad, 64);
    mbedtls_sha1_update_ret(&ctx, data, dlen);
    mbedtls_sha1_finish_ret(&ctx, inner);
    mbedtls_sha1_starts_ret(&ctx);
    mbedtls_sha1_update_ret(&ctx, opad, 64);
    mbedtls_sha1_update_ret(&ctx, inner, 20);
    mbedtls_sha1_finish_ret(&ctx, out);
    mbedtls_sha1_free(&ctx);
}

static void prf_plus_sha256(const uint8_t *key, size_t klen,
                            const uint8_t *seed, size_t slen,
                            uint8_t *out, size_t out_len) {
    uint8_t prev[32], buf[512];
    size_t produced = 0;
    uint8_t cnt = 1;
    if (32 + slen + 1 > sizeof(buf)) return;
    while (produced < out_len) {
        size_t blen = 0;
        if (cnt > 1) {
            memcpy(buf, prev, 32);
            blen += 32;
        }
        memcpy(buf + blen, seed, slen);
        blen += slen;
        buf[blen++] = cnt++;
        hmac_sha256(key, klen, buf, blen, prev);
        size_t take = out_len - produced;
        if (take > 32) take = 32;
        memcpy(out + produced, prev, take);
        produced += take;
    }
}

/* RFC 4187 EAP-AKA FIPS 186-2 SHA-1 PRF using mbedtls_internal_sha1_process */
static void eap_aka_prf(const uint8_t mk[20],
                        uint8_t k_encr[16], uint8_t k_aut[16], uint8_t msk[64]) {
    uint8_t xkey[20], km[160];
    memcpy(xkey, mk, 20);
    size_t off = 0;
    for (int j = 0; j < 4; j++) {
        for (int i = 0; i < 2; i++) {
            uint8_t blk[64];
            memset(blk, 0, sizeof(blk));
            memcpy(blk, xkey, 20);
            mbedtls_sha1_context ctx;
            mbedtls_sha1_init(&ctx);
            mbedtls_sha1_starts_ret(&ctx);
            mbedtls_internal_sha1_process(&ctx, blk);
            uint8_t w[20];
            for (int k = 0; k < 5; k++) wr32(w + k * 4, ctx.state[k]);
            mbedtls_sha1_free(&ctx);

            memcpy(km + off, w, 20);
            off += 20;

            /* xkey = (xkey + 1 + w) mod 2^160 */
            uint32_t carry = 1;
            for (int b = 19; b >= 0; b--) {
                uint32_t s = (uint32_t)xkey[b] + (uint32_t)w[b] + carry;
                xkey[b] = (uint8_t)(s & 0xff);
                carry = s >> 8;
            }
        }
    }
    memcpy(k_encr, km, 16);
    memcpy(k_aut, km + 16, 16);
    memcpy(msk, km + 32, 64);
}

static void nat_hash(const uint8_t spi_i[8], const uint8_t spi_r[8],
                     uint32_t ip_be, uint16_t port, uint8_t out[20]) {
    uint8_t buf[22];
    memcpy(buf, spi_i, 8);
    memcpy(buf + 8, spi_r, 8);
    memcpy(buf + 16, &ip_be, 4);
    wr16(buf + 20, port);
    mbedtls_sha1_ret(buf, sizeof(buf), out);
}

typedef struct {
    uint8_t type;
    const uint8_t *body;
    size_t len;
} pl_view_t;

static int parse_payloads(uint8_t first, const uint8_t *raw, size_t rlen,
                          pl_view_t *out, int max_out) {
    int cnt = 0;
    size_t off = 0;
    uint8_t cur = first;
    while (cur != 0 && cnt < max_out) {
        if (off + 4 > rlen) return -1;
        uint8_t next = raw[off];
        uint16_t plen = rd16(raw + off + 2);
        if (plen < 4 || off + plen > rlen) return -1;
        out[cnt].type = cur;
        out[cnt].body = raw + off + 4;
        out[cnt].len = (size_t)(plen - 4);
        cnt++;
        off += plen;
        cur = next;
    }
    return cnt;
}

typedef struct {
    uint8_t buf[2048];
    size_t len;
    int last_hdr_off;
    uint8_t first_type;
} pl_builder_t;

static void plb_init(pl_builder_t *b) {
    b->len = 0;
    b->last_hdr_off = -1;
    b->first_type = 0;
}

static void plb_add(pl_builder_t *b, uint8_t type, const uint8_t *body, size_t blen) {
    if (b->last_hdr_off >= 0) {
        b->buf[b->last_hdr_off] = type;
    } else {
        b->first_type = type;
    }
    b->last_hdr_off = (int)b->len;
    b->buf[b->len++] = 0;
    b->buf[b->len++] = 0;
    wr16(b->buf + b->len, (uint16_t)(4 + blen));
    b->len += 2;
    if (blen > 0) {
        memcpy(b->buf + b->len, body, blen);
        b->len += blen;
    }
}

static size_t add_transform(uint8_t *dst, int last, uint8_t ttype, uint16_t tid, uint16_t keybits) {
    size_t tlen = keybits ? 12 : 8;
    memset(dst, 0, tlen);
    dst[0] = last ? 0 : 3;
    wr16(dst + 2, (uint16_t)tlen);
    dst[4] = ttype;
    wr16(dst + 6, tid);
    if (keybits) {
        wr16(dst + 8, 0x800E);
        wr16(dst + 10, keybits);
    }
    return tlen;
}

static int encrypt_ike(const vowifi_tun_t *t, uint8_t exch, uint32_t msg_id,
                       const pl_builder_t *inner, uint8_t *out, size_t max_out) {
    size_t pad_len = (16 - ((inner->len + 1) % 16)) % 16;
    size_t plain_len = inner->len + pad_len + 1;
    size_t sk_len = 4 + 16 + plain_len + 16;
    size_t total = 28 + sk_len;
    if (total > max_out) return -1;

    uint8_t plain[2048];
    memcpy(plain, inner->buf, inner->len);
    memset(plain + inner->len, 0, pad_len);
    plain[plain_len - 1] = (uint8_t)pad_len;

    uint8_t iv[16], iv_copy[16];
    vowifi_rand_bytes(iv, 16);
    memcpy(iv_copy, iv, 16);

    memcpy(out, t->spi_i, 8);
    memcpy(out + 8, t->spi_r, 8);
    out[16] = PL_SK;
    out[17] = 0x20;
    out[18] = exch;
    out[19] = 0x08;
    wr32(out + 20, msg_id);
    wr32(out + 24, (uint32_t)total);

    out[28] = inner->first_type;
    out[29] = 0;
    wr16(out + 30, (uint16_t)sk_len);
    memcpy(out + 32, iv, 16);

    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    mbedtls_aes_setkey_enc(&aes, t->sk_ei, 128);
    mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, plain_len, iv_copy, plain, out + 48);
    mbedtls_aes_free(&aes);

    uint8_t mac[32];
    hmac_sha256(t->sk_ai, 32, out, total - 16, mac);
    memcpy(out + total - 16, mac, 16);
    return (int)total;
}

static int decrypt_ike(const vowifi_tun_t *t, const uint8_t *pkt, size_t plen,
                       uint8_t *plain_out, size_t max_plain, uint8_t *first_inner) {
    if (plen < 28 + 4 + 16 + 16 || pkt[16] != PL_SK) return -1;
    uint8_t mac[32];
    hmac_sha256(t->sk_ar, 32, pkt, plen - 16, mac);
    if (memcmp(mac, pkt + plen - 16, 16) != 0) {
        fprintf(stderr, "[IKE] SK ICV verify failed\n");
        return -1;
    }
    *first_inner = pkt[28];
    size_t ct_len = plen - 48 - 16;
    if (ct_len == 0 || (ct_len % 16) != 0 || ct_len > max_plain) return -1;

    uint8_t iv[16];
    memcpy(iv, pkt + 32, 16);
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    mbedtls_aes_setkey_dec(&aes, t->sk_er, 128);
    mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, ct_len, iv, pkt + 48, plain_out);
    mbedtls_aes_free(&aes);

    uint8_t pad_len = plain_out[ct_len - 1];
    if ((size_t)pad_len + 1 > ct_len) return -1;
    return (int)(ct_len - 1 - pad_len);
}

static int send_recv_4500(vowifi_tun_t *t, const uint8_t *ike_pkt, size_t ike_len,
                          uint8_t *resp_out, size_t max_resp) {
    uint8_t wire[2200];
    if (4 + ike_len > sizeof(wire)) return -1;
    memset(wire, 0, 4);
    memcpy(wire + 4, ike_pkt, ike_len);

    for (int attempt = 1; attempt <= 3; attempt++) {
        sendto(t->sock4500, wire, 4 + ike_len, 0,
               (struct sockaddr *)&t->epdg4500, sizeof(t->epdg4500));

        time_t deadline = time(NULL) + 5;
        while (time(NULL) <= deadline) {
            fd_set rfds;
            struct timeval tv = {1, 0};
            FD_ZERO(&rfds);
            FD_SET(t->sock4500, &rfds);
            int rv = select(t->sock4500 + 1, &rfds, NULL, NULL, &tv);
            if (rv <= 0) continue;

            uint8_t rx[4096];
            ssize_t rn = recvfrom(t->sock4500, rx, sizeof(rx), 0, NULL, NULL);
            if (rn == 1 && rx[0] == 0xff) continue;
            if (rn < 32) continue;
            if (rx[0] != 0 || rx[1] != 0 || rx[2] != 0 || rx[3] != 0) continue;
            if (memcmp(rx + 4, t->spi_i, 8) != 0) continue;
            size_t ilen = (size_t)rn - 4;
            if (ilen > max_resp) return -1;
            memcpy(resp_out, rx + 4, ilen);
            return (int)ilen;
        }
    }
    return -1;
}

static int parse_relay_endpoint(const char *text, struct sockaddr_in *out) {
    if (!text || !*text) return -1;
    const char *colon = strrchr(text, ':');
    if (!colon || colon == text) return -1;
    char host[64];
    size_t hlen = (size_t)(colon - text);
    if (hlen >= sizeof(host)) return -1;
    memcpy(host, text, hlen);
    host[hlen] = '\0';
    int port = atoi(colon + 1);
    if (port <= 0 || port > 65535) return -1;
    memset(out, 0, sizeof(*out));
    out->sin_family = AF_INET;
    out->sin_port = htons((uint16_t)port);
    return inet_pton(AF_INET, host, &out->sin_addr) == 1 ? 0 : -1;
}

int vowifi_ike_connect(vowifi_tun_t *t, const char *epdg_host, uint16_t port500, uint16_t port4500,
                       const char *imsi, const char *mcc, const char *mnc, const char *apn,
                       const char *at_dev, const char *ike_relay, const char *esp_relay) {
    memset(t, 0, sizeof(*t));
    t->sock4500 = -1;
    t->sock_udp6 = -1;
    t->sock_esp6 = -1;

    struct sockaddr_in relay_ike, relay_esp;
    int relay_mode = (ike_relay && *ike_relay && esp_relay && *esp_relay);
    if (relay_mode && (parse_relay_endpoint(ike_relay, &relay_ike) != 0 ||
                       parse_relay_endpoint(esp_relay, &relay_esp) != 0)) {
        fprintf(stderr, "[IKE] invalid UDP relay endpoint %s / %s\n", ike_relay, esp_relay);
        return -1;
    }

    struct addrinfo hints, *res = NULL;
    if (!relay_mode) {
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_DGRAM;
        if (getaddrinfo(epdg_host, NULL, &hints, &res) != 0 || !res) {
            fprintf(stderr, "[IKE] DNS resolve %s failed\n", epdg_host);
            return -1;
        }
    } else {
        fprintf(stderr, "[IKE] Using UDP relay IKE=%s ESP=%s for ePDG %s\n",
                ike_relay, esp_relay, epdg_host);
    }

    int sock500 = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock500 < 0) { freeaddrinfo(res); return -1; }
    struct sockaddr_in laddr;
    memset(&laddr, 0, sizeof(laddr));
    laddr.sin_family = AF_INET;
    bind(sock500, (struct sockaddr *)&laddr, sizeof(laddr));
    socklen_t slen = sizeof(laddr);
    getsockname(sock500, (struct sockaddr *)&laddr, &slen);

    /* DH Group 14 keypair via mbedTLS MPI */
    mbedtls_mpi p, g, priv, pub, peer_pub, shared;
    mbedtls_mpi_init(&p); mbedtls_mpi_init(&g); mbedtls_mpi_init(&priv);
    mbedtls_mpi_init(&pub); mbedtls_mpi_init(&peer_pub); mbedtls_mpi_init(&shared);
    mbedtls_mpi_read_string(&p, 16, DH14_P_HEX);
    mbedtls_mpi_lset(&g, 2);

    uint8_t priv_bytes[32], pub_bytes[256];
    vowifi_rand_bytes(priv_bytes, 32);
    mbedtls_mpi_read_binary(&priv, priv_bytes, 32);
    mbedtls_mpi_exp_mod(&pub, &g, &priv, &p, NULL);
    mbedtls_mpi_write_binary(&pub, pub_bytes, 256);

    vowifi_rand_bytes(t->spi_i, 8);
    vowifi_rand_bytes(t->ni, 32);

    /* Build IKE_SA_INIT SA + KE */
    uint8_t sa_prop[64];
    size_t po = 8;
    po += add_transform(sa_prop + po, 0, 1, 12, 128); /* AES-CBC-128 */
    po += add_transform(sa_prop + po, 0, 2, 5, 0);    /* PRF-HMAC-SHA256 */
    po += add_transform(sa_prop + po, 0, 3, 12, 0);   /* HMAC-SHA256-128 */
    po += add_transform(sa_prop + po, 1, 4, 14, 0);   /* DH14 */
    memset(sa_prop, 0, 8);
    wr16(sa_prop + 2, (uint16_t)po);
    sa_prop[4] = 1; sa_prop[5] = 1; sa_prop[6] = 0; sa_prop[7] = 4;

    uint8_t ke_body[260];
    memset(ke_body, 0, 4);
    wr16(ke_body, 14);
    memcpy(ke_body + 4, pub_bytes, 256);

    uint8_t init_pkt[1024], resp[4096];
    size_t init_len = 0;
    ssize_t rn = -1;
    pl_view_t pls[16];
    int npls = 0;
    const uint8_t *peer_ke = NULL;
    size_t peer_ke_len = 0;
    pl_builder_t pb;

    int relay_attempts = relay_mode ? 1 : 0;
    for (int attempt_idx = 0; relay_mode ? (attempt_idx < relay_attempts) : (res != NULL); attempt_idx++) {
        struct sockaddr_in epdg500;
        if (relay_mode) {
            epdg500 = relay_ike;
            t->epdg4500 = relay_esp;
        } else {
            struct addrinfo *ai = res;
            memcpy(&epdg500, ai->ai_addr, sizeof(epdg500));
            epdg500.sin_port = htons(port500);
            memcpy(&t->epdg4500, ai->ai_addr, sizeof(t->epdg4500));
            t->epdg4500.sin_port = htons(port4500);
        }

        char ipstr[32];
        inet_ntop(AF_INET, &epdg500.sin_addr, ipstr, sizeof(ipstr));
        printf("[IKE] Trying ePDG %s -> %s (ports %u/%u%s)\n", epdg_host, ipstr, port500, port4500,
               relay_mode ? ", relay" : "");

        uint8_t zero8[8] = {0}, nh_src[24], nh_dst[24], frag_n[4];
        memset(nh_src, 0, 4); wr16(nh_src + 2, 16388);
        nat_hash(t->spi_i, zero8, laddr.sin_addr.s_addr, ntohs(laddr.sin_port), nh_src + 4);
        memset(nh_dst, 0, 4); wr16(nh_dst + 2, 16389);
        nat_hash(t->spi_i, zero8, epdg500.sin_addr.s_addr, port500, nh_dst + 4);
        memset(frag_n, 0, 4); wr16(frag_n + 2, 16430);

        plb_init(&pb);
        plb_add(&pb, PL_SA, sa_prop, po);
        plb_add(&pb, PL_KE, ke_body, sizeof(ke_body));
        plb_add(&pb, PL_NI, t->ni, 32);
        plb_add(&pb, PL_NOTIFY, nh_src, 24);
        plb_add(&pb, PL_NOTIFY, nh_dst, 24);
        plb_add(&pb, PL_NOTIFY, frag_n, 4);

        init_len = 28 + pb.len;
        memset(init_pkt, 0, 28);
        memcpy(init_pkt, t->spi_i, 8);
        init_pkt[16] = pb.first_type;
        init_pkt[17] = 0x20;
        init_pkt[18] = 34; /* IKE_SA_INIT */
        init_pkt[19] = 0x08;
        wr32(init_pkt + 24, (uint32_t)init_len);
        memcpy(init_pkt + 28, pb.buf, pb.len);

        rn = -1;
        for (int attempt = 1; attempt <= 2; attempt++) {
            sendto(sock500, init_pkt, init_len, 0, (struct sockaddr *)&epdg500, sizeof(epdg500));
            fd_set rfds;
            struct timeval tv = {3, 0};
            FD_ZERO(&rfds);
            FD_SET(sock500, &rfds);
            if (select(sock500 + 1, &rfds, NULL, NULL, &tv) > 0) {
                rn = recvfrom(sock500, resp, sizeof(resp), 0, NULL, NULL);
                if (rn >= 28) break;
            }
        }
        if (rn < 28) continue;

        peer_ke = NULL; peer_ke_len = 0; t->nr_len = 0;
        npls = parse_payloads(resp[16], resp + 28, (size_t)rn - 28, pls, 16);
        for (int i = 0; i < npls; i++) {
            if (pls[i].type == PL_KE && pls[i].len > 4) {
                peer_ke = pls[i].body + 4;
                peer_ke_len = pls[i].len - 4;
            } else if (pls[i].type == PL_NI && pls[i].len <= sizeof(t->nr)) {
                memcpy(t->nr, pls[i].body, pls[i].len);
                t->nr_len = pls[i].len;
            }
        }
        if (peer_ke && t->nr_len > 0) {
            memcpy(t->spi_r, resp + 8, 8);
            break;
        }
        fprintf(stderr, "[IKE] Blade %s rejected IKE_SA_INIT (rn=%zd), trying next...\n", ipstr, rn);
        if (!relay_mode) res = res->ai_next;
    }
    if (!relay_mode && res) freeaddrinfo(res);
    close(sock500);
    if (!peer_ke || t->nr_len == 0) {
        fprintf(stderr, "[IKE] All ePDG addresses failed IKE_SA_INIT\n");
        goto fail_mpi;
    }

    /* Derive IKE SA keys */
    uint8_t shared_bytes[256];
    mbedtls_mpi_read_binary(&peer_pub, peer_ke, peer_ke_len);
    mbedtls_mpi_exp_mod(&shared, &peer_pub, &priv, &p, NULL);
    mbedtls_mpi_write_binary(&shared, shared_bytes, 256);

    uint8_t nonces[300], skeyseed[32], seed[340], km[192];
    memcpy(nonces, t->ni, 32);
    memcpy(nonces + 32, t->nr, t->nr_len);
    hmac_sha256(nonces, 32 + t->nr_len, shared_bytes, 256, skeyseed);

    size_t seed_len = 32 + t->nr_len;
    memcpy(seed, nonces, seed_len);
    memcpy(seed + seed_len, t->spi_i, 8); seed_len += 8;
    memcpy(seed + seed_len, t->spi_r, 8); seed_len += 8;
    prf_plus_sha256(skeyseed, 32, seed, seed_len, km, sizeof(km));
    memcpy(t->sk_d,  km + 0,   32);
    memcpy(t->sk_ai, km + 32,  32);
    memcpy(t->sk_ar, km + 64,  32);
    memcpy(t->sk_ei, km + 96,  16);
    memcpy(t->sk_er, km + 112, 16);
    memcpy(t->sk_pi, km + 128, 32);
    memcpy(t->sk_pr, km + 160, 32);
    printf("[IKE] IKE_SA_INIT OK\n");

    mbedtls_mpi_free(&p); mbedtls_mpi_free(&g); mbedtls_mpi_free(&priv);
    mbedtls_mpi_free(&pub); mbedtls_mpi_free(&peer_pub); mbedtls_mpi_free(&shared);

    /* Open UDP 4500 NAT-T socket */
    t->sock4500 = socket(AF_INET, SOCK_DGRAM, 0);
    if (t->sock4500 < 0) return -1;
    memset(&laddr, 0, sizeof(laddr));
    laddr.sin_family = AF_INET;
    bind(t->sock4500, (struct sockaddr *)&laddr, sizeof(laddr));

    /* Build IKE_AUTH #1 */
    char identity[128];
    snprintf(identity, sizeof(identity), "0%s@nai.epc.mnc%s.mcc%s.3gppnetwork.org", imsi, mnc, mcc);
    uint8_t idi[140], idr[64];
    size_t idi_len = 4 + strlen(identity);
    memset(idi, 0, 4); idi[0] = 3; /* ID_RFC822_ADDR */
    memcpy(idi + 4, identity, strlen(identity));
    size_t idr_len = 4 + strlen(apn);
    memset(idr, 0, 4); idr[0] = 2; /* ID_FQDN */
    memcpy(idr + 4, apn, strlen(apn));

    uint8_t cp_req[32];
    memset(cp_req, 0, 4); cp_req[0] = 1; /* CFG_REQUEST */
    const uint16_t cp_attrs[6] = {1, 8, 3, 10, 20, 21};
    size_t cp_len = 4;
    for (int i = 0; i < 6; i++) {
        wr16(cp_req + cp_len, cp_attrs[i]); cp_len += 2;
        wr16(cp_req + cp_len, 0);           cp_len += 2;
    }

    vowifi_rand_bytes(t->esp_spi_in, 4);
    uint8_t sa2[128];
    size_t p1 = 12;
    p1 += add_transform(sa2 + p1, 0, 1, 12, 128);
    p1 += add_transform(sa2 + p1, 0, 3, 12, 0);
    p1 += add_transform(sa2 + p1, 1, 5, 0, 0);
    memset(sa2, 0, 8); sa2[0] = 2; wr16(sa2 + 2, (uint16_t)p1);
    sa2[4] = 1; sa2[5] = 3; sa2[6] = 4; sa2[7] = 3;
    memcpy(sa2 + 8, t->esp_spi_in, 4);

    size_t p2s = p1;
    size_t p2 = 12;
    p2 += add_transform(sa2 + p2s + p2, 0, 1, 12, 128);
    p2 += add_transform(sa2 + p2s + p2, 0, 3, 2, 0);
    p2 += add_transform(sa2 + p2s + p2, 1, 5, 0, 0);
    memset(sa2 + p2s, 0, 8); wr16(sa2 + p2s + 2, (uint16_t)p2);
    sa2[p2s + 4] = 2; sa2[p2s + 5] = 3; sa2[p2s + 6] = 4; sa2[p2s + 7] = 3;
    memcpy(sa2 + p2s + 8, t->esp_spi_in, 4);
    size_t sa2_len = p1 + p2;

    uint8_t ts[60];
    memset(ts, 0, sizeof(ts));
    ts[0] = 2;
    /* IPv4 0.0.0.0 - 255.255.255.255 */
    ts[4] = 7; wr16(ts + 6, 16); wr16(ts + 10, 65535);
    memset(ts + 16, 0xff, 4);
    /* IPv6 :: - ffff:... */
    ts[20] = 8; wr16(ts + 22, 40); wr16(ts + 26, 65535);
    memset(ts + 44, 0xff, 16);

    uint8_t n_ic[4] = {0, 0, 0x40, 0x00}; /* INITIAL_CONTACT 16384 */
    uint8_t n_mb[4] = {0, 0, 0x40, 0x0C}; /* MOBIKE_SUPPORTED 16396 */

    plb_init(&pb);
    plb_add(&pb, PL_IDI, idi, idi_len);
    plb_add(&pb, PL_IDR, idr, idr_len);
    plb_add(&pb, PL_CP, cp_req, cp_len);
    plb_add(&pb, PL_SA, sa2, sa2_len);
    plb_add(&pb, PL_TSI, ts, sizeof(ts));
    plb_add(&pb, PL_TSR, ts, sizeof(ts));
    plb_add(&pb, PL_NOTIFY, n_ic, 4);
    plb_add(&pb, PL_NOTIFY, n_mb, 4);

    uint8_t tx[2200], rx[4096], plain[4096];
    uint32_t msg_id = 1;
    int tx_len = encrypt_ike(t, 35, msg_id, &pb, tx, sizeof(tx));
    if (tx_len < 0) return -1;
    printf("[IKE] Sending IKE_AUTH #1 (%s)...\n", identity);
    int rx_len = send_recv_4500(t, tx, (size_t)tx_len, rx, sizeof(rx));
    if (rx_len < 0) {
        fprintf(stderr, "[IKE] IKE_AUTH #1 timeout\n");
        return -1;
    }

    uint8_t msk[64];
    int has_msk = 0;

    for (int round = 1; round <= 6; round++) {
        uint8_t first_in = 0;
        int pt_len = decrypt_ike(t, rx, (size_t)rx_len, plain, sizeof(plain), &first_in);
        if (pt_len < 0) return -1;
        npls = parse_payloads(first_in, plain, (size_t)pt_len, pls, 16);

        const uint8_t *eap = NULL, *cp = NULL, *sar2 = NULL;
        size_t eap_len = 0, cp_len_r = 0, sar2_len = 0;
        for (int i = 0; i < npls; i++) {
            if (pls[i].type == PL_EAP) { eap = pls[i].body; eap_len = pls[i].len; }
            else if (pls[i].type == PL_CP) { cp = pls[i].body; cp_len_r = pls[i].len; }
            else if (pls[i].type == PL_SA) { sar2 = pls[i].body; sar2_len = pls[i].len; }
            else if (pls[i].type == PL_NOTIFY && pls[i].len >= 4) {
                uint16_t nt = rd16(pls[i].body + 2);
                printf("[IKE] <- Notify %u\n", nt);
            }
        }

        if (cp && sar2) {
            /* Parse CP(CFG_REPLY) */
            size_t off = 4;
            while (off + 4 <= cp_len_r) {
                uint16_t at = rd16(cp + off);
                uint16_t al = rd16(cp + off + 2);
                off += 4;
                if (off + al > cp_len_r) break;
                if (at == 8 && al >= 16) {
                    memcpy(t->local_ipv6, cp + off, 16);
                    t->has_ipv6 = 1;
                } else if (at == 21 && al >= 16 && !t->has_pcscf) {
                    memcpy(t->pcscf_ipv6, cp + off, 16);
                    t->has_pcscf = 1;
                }
                off += al;
            }
            if (!t->has_ipv6 || !t->has_pcscf || sar2_len < 12) {
                fprintf(stderr, "[IKE] missing IPv6/P-CSCF/SAr2\n");
                return -1;
            }
            /* Parse SAr2 */
            uint8_t spisz = sar2[6], ntf = sar2[7];
            memcpy(t->esp_spi_out, sar2 + 8, 4);
            uint16_t integ_id = 12;
            size_t toff = 8 + spisz;
            for (int k = 0; k < ntf && toff + 8 <= sar2_len; k++) {
                uint16_t tlen = rd16(sar2 + toff + 2);
                if (sar2[toff + 4] == 3) integ_id = rd16(sar2 + toff + 6);
                toff += tlen;
            }
            t->esp_use_sha1 = (integ_id == 2);
            t->esp_icv_len = t->esp_use_sha1 ? 12 : 16;
            size_t ilen = t->esp_use_sha1 ? 20 : 32;
            uint8_t esp_km[96];
            prf_plus_sha256(t->sk_d, 32, nonces, 32 + t->nr_len, esp_km, 2 * (16 + ilen));
            memcpy(t->esp_enc_out, esp_km, 16);
            memcpy(t->esp_int_out, esp_km + 16, ilen);
            memcpy(t->esp_enc_in,  esp_km + 16 + ilen, 16);
            memcpy(t->esp_int_in,  esp_km + 32 + ilen, ilen);

            char lip[64], pip[64];
            inet_ntop(AF_INET6, t->local_ipv6, lip, sizeof(lip));
            inet_ntop(AF_INET6, t->pcscf_ipv6, pip, sizeof(pip));
            printf("[IKE] TUNNEL UP! IPv6=%s P-CSCF=%s (ESP sha1=%d)\n", lip, pip, t->esp_use_sha1);
            return 0;
        }

        if (!eap || eap_len < 4) {
            fprintf(stderr, "[IKE] No EAP/CP in IKE_AUTH #%u\n", msg_id);
            return -1;
        }

        uint8_t ecode = eap[0], eid = eap[1];
        msg_id++;
        plb_init(&pb);

        if (ecode == 1 && eap_len >= 8 && eap[4] == 23) { /* EAP-Request/AKA */
            uint8_t subtype = eap[5];
            if (subtype == 1) { /* AKA-Challenge */
                const uint8_t *rand_p = NULL, *autn_p = NULL;
                size_t ao = 8;
                while (ao + 4 <= eap_len) {
                    uint8_t at = eap[ao];
                    size_t al = (size_t)eap[ao + 1] * 4;
                    if (al < 4 || ao + al > eap_len) break;
                    if (at == 1 && al >= 20) rand_p = eap + ao + 4;
                    else if (at == 2 && al >= 20) autn_p = eap + ao + 4;
                    ao += al;
                }
                if (!rand_p || !autn_p) return -1;

                uint8_t usim_res[16], ck[16], ik[16], auts[14];
                size_t usim_res_len = 0, auts_len = 0;
                int ar = at_usim_auth(at_dev, rand_p, autn_p,
                                      usim_res, &usim_res_len, ck, ik, auts, &auts_len);
                if (ar < 0) return -1;

                uint8_t reap[128];
                if (ar == 1) { /* Sync failure -> AT_AUTS */
                    printf("[IKE] USIM sync failure -> sending AUTS\n");
                    memset(reap, 0, 24);
                    reap[0] = 2; reap[1] = eid; wr16(reap + 2, 24);
                    reap[4] = 23; reap[5] = 4;
                    reap[8] = 4; reap[9] = 4;
                    memcpy(reap + 10, auts, 14);
                    plb_add(&pb, PL_EAP, reap, 24);
                } else {
                    /* MK = SHA1(Identity || IK || CK) */
                    uint8_t mk_in[200], mk[20], k_encr[16], k_aut[16];
                    size_t idl = strlen(identity);
                    memcpy(mk_in, identity, idl);
                    memcpy(mk_in + idl, ik, 16);
                    memcpy(mk_in + idl + 16, ck, 16);
                    mbedtls_sha1_ret(mk_in, idl + 32, mk);
                    eap_aka_prf(mk, k_encr, k_aut, msk);
                    has_msk = 1;

                    size_t res_pad = (4 - (usim_res_len % 4)) % 4;
                    size_t at_res_bytes = 4 + usim_res_len + res_pad;
                    size_t total_eap = 8 + at_res_bytes + 20;
                    memset(reap, 0, total_eap);
                    reap[0] = 2; reap[1] = eid; wr16(reap + 2, (uint16_t)total_eap);
                    reap[4] = 23; reap[5] = 1;
                    reap[8] = 3; reap[9] = (uint8_t)(at_res_bytes / 4);
                    wr16(reap + 10, (uint16_t)(usim_res_len * 8));
                    memcpy(reap + 12, usim_res, usim_res_len);
                    size_t mac_off = 8 + at_res_bytes;
                    reap[mac_off] = 11; reap[mac_off + 1] = 5;
                    uint8_t hmac_out[20];
                    hmac_sha1(k_aut, 16, reap, total_eap, hmac_out);
                    memcpy(reap + mac_off + 4, hmac_out, 16);
                    plb_add(&pb, PL_EAP, reap, total_eap);
                    printf("[IKE] USIM EAP-AKA Challenge OK -> sending IKE_AUTH #%u\n", msg_id);
                }
            } else {
                fprintf(stderr, "[IKE] Unhandled EAP-AKA subtype %u\n", subtype);
                return -1;
            }
        } else if (ecode == 3 && has_msk) { /* EAP-Success */
            printf("[IKE] EAP-SUCCESS -> sending final MSK AUTH\n");
            uint8_t id_mac[32], signed_oct[1500], auth_key[32], auth_val[32], auth_pl[36];
            hmac_sha256(t->sk_pi, 32, idi, idi_len, id_mac);
            size_t so = 0;
            memcpy(signed_oct + so, init_pkt, init_len); so += init_len;
            memcpy(signed_oct + so, t->nr, t->nr_len);   so += t->nr_len;
            memcpy(signed_oct + so, id_mac, 32);         so += 32;
            const char *kpad = "Key Pad for IKEv2";
            hmac_sha256(msk, 64, (const uint8_t *)kpad, strlen(kpad), auth_key);
            hmac_sha256(auth_key, 32, signed_oct, so, auth_val);
            memset(auth_pl, 0, 4); auth_pl[0] = 2;
            memcpy(auth_pl + 4, auth_val, 32);
            plb_add(&pb, PL_AUTH, auth_pl, 36);
        } else {
            fprintf(stderr, "[IKE] EAP failed/unexpected code=%u\n", ecode);
            return -1;
        }

        tx_len = encrypt_ike(t, 35, msg_id, &pb, tx, sizeof(tx));
        if (tx_len < 0) return -1;
        rx_len = send_recv_4500(t, tx, (size_t)tx_len, rx, sizeof(rx));
        if (rx_len < 0) return -1;
    }
    return -1;

fail_mpi:
    mbedtls_mpi_free(&p); mbedtls_mpi_free(&g); mbedtls_mpi_free(&priv);
    mbedtls_mpi_free(&pub); mbedtls_mpi_free(&peer_pub); mbedtls_mpi_free(&shared);
    return -1;
}

static void write_proc_str(const char *path, const char *val) {
    int fd = open(path, O_WRONLY);
    if (fd >= 0) {
        (void)write(fd, val, strlen(val));
        close(fd);
    }
}

static int iface_set_up(const char *iface, int up) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return -1;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", iface);
    int rc = ioctl(s, SIOCGIFFLAGS, &ifr);
    if (rc == 0) {
        if (up) ifr.ifr_flags |= IFF_UP;
        else    ifr.ifr_flags &= ~IFF_UP;
        rc = ioctl(s, SIOCSIFFLAGS, &ifr);
    }
    close(s);
    return rc;
}

static int get_iface_global_ipv6(const char *iface, uint8_t out[16], int allow_tentative) {
    FILE *f = fopen("/proc/net/if_inet6", "r");
    if (!f) return -1;
    char hex[64], name[32];
    unsigned int idx = 0, plen = 0, scope = 0, flags = 0;
    int found = -1;
    while (fscanf(f, "%63s %x %x %x %x %31s", hex, &idx, &plen, &scope, &flags, name) == 6) {
        if (strcmp(name, iface) != 0) continue;
        if (scope != 0x00) continue; /* global scope only */
        if (!allow_tentative && (flags & 0x40)) continue; /* skip IFA_F_TENTATIVE */
        if (strlen(hex) != 32) continue;
        int ok = 1;
        for (int i = 0; i < 16; i++) {
            unsigned int v = 0;
            if (sscanf(hex + i * 2, "%2x", &v) != 1) { ok = 0; break; }
            out[i] = (uint8_t)v;
        }
        if (ok) { found = 0; break; }
    }
    fclose(f);
    return found;
}

int vowifi_cellular_connect(vowifi_tun_t *t, const char *at_dev, int cid,
                            const char *iface, const char *apn, int pcscf_idx) {
    memset(t, 0, sizeof(*t));
    t->is_cellular = 1;
    t->sock4500 = -1;
    t->sock_udp6 = -1;
    t->sock_esp6 = -1;
    snprintf(t->iface, sizeof(t->iface), "%s", iface);

    uint8_t pcscf_list[4][16];
    int npc = at_activate_ims_pdn(at_dev, cid, apn, pcscf_list, 4);
    if (npc <= 0) {
        fprintf(stderr, "[CELL] Failed to activate IMS PDN cid=%d apn=%s\n", cid, apn);
        return -1;
    }
    int pick = (pcscf_idx >= 0) ? (pcscf_idx % npc) : 0;
    memcpy(t->pcscf_ipv6, pcscf_list[pick], 16);
    t->has_pcscf = 1;

    char ppath[128];
    snprintf(ppath, sizeof(ppath), "/proc/sys/net/ipv6/conf/%s/disable_ipv6", iface);
    write_proc_str(ppath, "0\n");
    snprintf(ppath, sizeof(ppath), "/proc/sys/net/ipv6/conf/%s/accept_ra", iface);
    write_proc_str(ppath, "2\n");
    snprintf(ppath, sizeof(ppath), "/proc/sys/net/ipv6/conf/%s/autoconf", iface);
    write_proc_str(ppath, "1\n");

    if (iface_set_up(iface, 1) != 0) {
        fprintf(stderr, "[CELL] Failed to bring up %s: %s\n", iface, strerror(errno));
        return -1;
    }

    int got_ip = 0;
    for (int i = 0; i < 40; i++) {
        if (get_iface_global_ipv6(iface, t->local_ipv6, i >= 20) == 0) {
            got_ip = 1;
            break;
        }
        if (i == 12) {
            /* Bounce link once to trigger fresh Router Solicitation */
            iface_set_up(iface, 0);
            usleep(200000);
            iface_set_up(iface, 1);
        }
        usleep(250000);
    }
    if (!got_ip) {
        fprintf(stderr, "[CELL] Timeout waiting for global IPv6 on %s\n", iface);
        return -1;
    }
    t->has_ipv6 = 1;

    t->sock_udp6 = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    if (t->sock_udp6 < 0) {
        perror("[CELL] socket udp6");
        return -1;
    }
    int one = 1;
    setsockopt(t->sock_udp6, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (setsockopt(t->sock_udp6, SOL_SOCKET, SO_BINDTODEVICE, iface, (socklen_t)strlen(iface) + 1) != 0) {
        perror("[CELL] SO_BINDTODEVICE udp6");
    }
    struct sockaddr_in6 laddr6;
    memset(&laddr6, 0, sizeof(laddr6));
    laddr6.sin6_family = AF_INET6;
    laddr6.sin6_port = htons(5060);
    memcpy(&laddr6.sin6_addr, t->local_ipv6, 16);
    if (bind(t->sock_udp6, (struct sockaddr *)&laddr6, sizeof(laddr6)) != 0) {
        perror("[CELL] bind udp6:5060");
        vowifi_tun_close(t);
        return -1;
    }

    t->sock_esp6 = socket(AF_INET6, SOCK_RAW, IPPROTO_ESP);
    if (t->sock_esp6 < 0) {
        perror("[CELL] socket raw esp6");
        vowifi_tun_close(t);
        return -1;
    }
    if (setsockopt(t->sock_esp6, SOL_SOCKET, SO_BINDTODEVICE, iface, (socklen_t)strlen(iface) + 1) != 0) {
        perror("[CELL] SO_BINDTODEVICE esp6");
    }
    laddr6.sin6_port = 0;
    if (bind(t->sock_esp6, (struct sockaddr *)&laddr6, sizeof(laddr6)) != 0) {
        perror("[CELL] bind raw esp6");
        vowifi_tun_close(t);
        return -1;
    }

    char lip[64], pip[64];
    inet_ntop(AF_INET6, t->local_ipv6, lip, sizeof(lip));
    inet_ntop(AF_INET6, t->pcscf_ipv6, pip, sizeof(pip));
    printf("[CELL] IMS PDN UP on %s (cid=%d)! IPv6=%s P-CSCF[%d/%d]=%s\n",
           iface, cid, lip, pick + 1, npc, pip);
    return 0;
}

void vowifi_tun_close(vowifi_tun_t *t) {
    if (t->sock4500 >= 0) {
        close(t->sock4500);
        t->sock4500 = -1;
    }
    if (t->sock_udp6 >= 0) {
        close(t->sock_udp6);
        t->sock_udp6 = -1;
    }
    if (t->sock_esp6 >= 0) {
        close(t->sock_esp6);
        t->sock_esp6 = -1;
    }
}

int vowifi_send_keepalive(vowifi_tun_t *t) {
    if (t->is_cellular) return 0;
    uint8_t b = 0xff;
    return (sendto(t->sock4500, &b, 1, 0,
                   (struct sockaddr *)&t->epdg4500, sizeof(t->epdg4500)) == 1) ? 0 : -1;
}

static void outer_esp_mac(const vowifi_tun_t *t, const uint8_t *key,
                          const uint8_t *data, size_t len, uint8_t *out) {
    if (t->esp_use_sha1) {
        uint8_t h[20];
        hmac_sha1(key, 20, data, len, h);
        memcpy(out, h, 12);
    } else {
        uint8_t h[32];
        hmac_sha256(key, 32, data, len, h);
        memcpy(out, h, 16);
    }
}

static int send_inner_ipv6(vowifi_tun_t *t, const uint8_t *ipv6, size_t len) {
    t->esp_seq_out++;
    size_t pad_len = (16 - ((len + 2) % 16)) % 16;
    size_t plain_len = len + pad_len + 2;
    uint8_t plain[2048], pkt[2200];
    if (plain_len > sizeof(plain) || 24 + plain_len + t->esp_icv_len > sizeof(pkt)) return -1;

    memcpy(plain, ipv6, len);
    for (size_t i = 0; i < pad_len; i++) plain[len + i] = (uint8_t)(i + 1);
    plain[plain_len - 2] = (uint8_t)pad_len;
    plain[plain_len - 1] = 41; /* IPPROTO_IPV6 */

    uint8_t iv[16], ivc[16];
    vowifi_rand_bytes(iv, 16);
    memcpy(ivc, iv, 16);

    memcpy(pkt, t->esp_spi_out, 4);
    wr32(pkt + 4, t->esp_seq_out);
    memcpy(pkt + 8, iv, 16);

    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    mbedtls_aes_setkey_enc(&aes, t->esp_enc_out, 128);
    mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, plain_len, ivc, plain, pkt + 24);
    mbedtls_aes_free(&aes);

    outer_esp_mac(t, t->esp_int_out, pkt, 24 + plain_len, pkt + 24 + plain_len);
    size_t total = 24 + plain_len + t->esp_icv_len;
    return (sendto(t->sock4500, pkt, total, 0,
                   (struct sockaddr *)&t->epdg4500, sizeof(t->epdg4500)) == (ssize_t)total) ? 0 : -1;
}

static uint16_t ipv6_udp_csum(const uint8_t src[16], const uint8_t dst[16],
                              const uint8_t *udp, size_t ulen) {
    uint32_t sum = 0;
    for (int i = 0; i < 16; i += 2) sum += rd16(src + i);
    for (int i = 0; i < 16; i += 2) sum += rd16(dst + i);
    sum += (uint32_t)ulen;
    sum += 17; /* IPPROTO_UDP */
    for (size_t i = 0; i + 1 < ulen; i += 2) sum += rd16(udp + i);
    if (ulen & 1) sum += ((uint32_t)udp[ulen - 1]) << 8;
    while (sum > 0xffff) sum = (sum & 0xffff) + (sum >> 16);
    uint16_t cs = (uint16_t)(~sum);
    return cs ? cs : 0xffff;
}

int vowifi_send_udp_sip(vowifi_tun_t *t, uint16_t src_port, uint16_t dst_port,
                        const uint8_t *sip, size_t sip_len) {
    if (t->is_cellular) {
        (void)src_port;
        struct sockaddr_in6 dst6;
        memset(&dst6, 0, sizeof(dst6));
        dst6.sin6_family = AF_INET6;
        dst6.sin6_port = htons(dst_port);
        memcpy(&dst6.sin6_addr, t->pcscf_ipv6, 16);
        ssize_t wn = sendto(t->sock_udp6, sip, sip_len, 0,
                            (struct sockaddr *)&dst6, sizeof(dst6));
        if (wn != (ssize_t)sip_len) {
            perror("[CELL] sendto udp6");
            return -1;
        }
        return 0;
    }

    size_t ulen = 8 + sip_len;
    uint8_t ipv6[1800];
    if (40 + ulen > sizeof(ipv6)) return -1;
    memset(ipv6, 0, 40);
    ipv6[0] = 0x60;
    wr16(ipv6 + 4, (uint16_t)ulen);
    ipv6[6] = 17;
    ipv6[7] = 64;
    memcpy(ipv6 + 8, t->local_ipv6, 16);
    memcpy(ipv6 + 24, t->pcscf_ipv6, 16);

    uint8_t *udp = ipv6 + 40;
    wr16(udp, src_port);
    wr16(udp + 2, dst_port);
    wr16(udp + 4, (uint16_t)ulen);
    wr16(udp + 6, 0);
    memcpy(udp + 8, sip, sip_len);
    wr16(udp + 6, ipv6_udp_csum(t->local_ipv6, t->pcscf_ipv6, udp, ulen));
    return send_inner_ipv6(t, ipv6, 40 + ulen);
}

int vowifi_send_gm_sip(vowifi_tun_t *t, uint16_t src_port, uint16_t dst_port,
                       uint32_t peer_spi, const uint8_t *sip, size_t sip_len) {
    t->gm_seq_out++;
    size_t ulen = 8 + sip_len;
    uint8_t udp[1600];
    if (ulen + 18 > sizeof(udp)) return -1;
    wr16(udp, src_port);
    wr16(udp + 2, dst_port);
    wr16(udp + 4, (uint16_t)ulen);
    wr16(udp + 6, 0);
    memcpy(udp + 8, sip, sip_len);
    wr16(udp + 6, ipv6_udp_csum(t->local_ipv6, t->pcscf_ipv6, udp, ulen));

    size_t blk = t->gm_ealg_null ? 4 : 16;
    size_t pad_len = (blk - ((ulen + 2) % blk)) % blk;
    size_t plain_len = ulen + pad_len + 2;
    for (size_t i = 0; i < pad_len; i++) udp[ulen + i] = (uint8_t)(i + 1);
    udp[plain_len - 2] = (uint8_t)pad_len;
    udp[plain_len - 1] = 17; /* IPPROTO_UDP */

    uint8_t ipv6[1800];
    memset(ipv6, 0, 40);
    uint8_t *esp = ipv6 + 40;
    wr32(esp, peer_spi);
    wr32(esp + 4, t->gm_seq_out);

    size_t esp_payload_len;
    if (t->gm_ealg_null) {
        memcpy(esp + 8, udp, plain_len);
        esp_payload_len = plain_len;
    } else {
        uint8_t iv[16], ivc[16];
        vowifi_rand_bytes(iv, 16);
        memcpy(ivc, iv, 16);
        memcpy(esp + 8, iv, 16);
        mbedtls_aes_context aes;
        mbedtls_aes_init(&aes);
        mbedtls_aes_setkey_enc(&aes, t->gm_ck, 128);
        mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, plain_len, ivc, udp, esp + 24);
        mbedtls_aes_free(&aes);
        esp_payload_len = 16 + plain_len;
    }

    uint8_t ik20[20], mac[20];
    memset(ik20, 0, sizeof(ik20));
    memcpy(ik20, t->gm_ik, 16);
    hmac_sha1(ik20, 20, esp, 8 + esp_payload_len, mac);
    memcpy(esp + 8 + esp_payload_len, mac, 12);
    size_t esp_len = 8 + esp_payload_len + 12;

    if (t->is_cellular) {
        struct sockaddr_in6 dst6;
        memset(&dst6, 0, sizeof(dst6));
        dst6.sin6_family = AF_INET6;
        dst6.sin6_port = 0; /* MUST be 0 for IPv6 raw sockets */
        memcpy(&dst6.sin6_addr, t->pcscf_ipv6, 16);
        ssize_t wn = sendto(t->sock_esp6, esp, esp_len, 0,
                            (struct sockaddr *)&dst6, sizeof(dst6));
        if (wn != (ssize_t)esp_len) {
            perror("[CELL] sendto raw esp6");
            return -1;
        }
        return 0;
    }

    ipv6[0] = 0x60;
    wr16(ipv6 + 4, (uint16_t)esp_len);
    ipv6[6] = 50; /* IPPROTO_ESP */
    ipv6[7] = 64;
    memcpy(ipv6 + 8, t->local_ipv6, 16);
    memcpy(ipv6 + 24, t->pcscf_ipv6, 16);
    return send_inner_ipv6(t, ipv6, 40 + esp_len);
}

static int decode_gm_esp_udp(const vowifi_tun_t *t, const uint8_t *esp, size_t esp_len,
                             uint16_t *src_port, uint16_t *dst_port,
                             uint8_t *out, size_t max_out) {
    if (!t->gm_enabled || esp_len < 24) return 0;
    size_t gm_icv = esp_len - 12;
    uint8_t ik20[20], gm_mac[20];
    memset(ik20, 0, sizeof(ik20));
    memcpy(ik20, t->gm_ik, 16);
    hmac_sha1(ik20, 20, esp, gm_icv, gm_mac);
    if (memcmp(gm_mac, esp + gm_icv, 12) != 0) return 0;

    uint8_t gm_pt[4096];
    size_t gm_pt_len;
    if (t->gm_ealg_null) {
        gm_pt_len = gm_icv - 8;
        if (gm_pt_len > sizeof(gm_pt)) return 0;
        memcpy(gm_pt, esp + 8, gm_pt_len);
    } else {
        if (gm_icv < 24 + 16) return 0;
        gm_pt_len = gm_icv - 24;
        if (gm_pt_len % 16 != 0 || gm_pt_len > sizeof(gm_pt)) return 0;
        uint8_t giv[16];
        memcpy(giv, esp + 8, 16);
        mbedtls_aes_context gaes;
        mbedtls_aes_init(&gaes);
        mbedtls_aes_setkey_dec(&gaes, t->gm_ck, 128);
        mbedtls_aes_crypt_cbc(&gaes, MBEDTLS_AES_DECRYPT, gm_pt_len, giv, esp + 24, gm_pt);
        mbedtls_aes_free(&gaes);
    }
    uint8_t gpad = gm_pt[gm_pt_len - 2];
    uint8_t gnh = gm_pt[gm_pt_len - 1];
    if ((size_t)gpad + 2 > gm_pt_len || gnh != 17) return 0;
    size_t gul = gm_pt_len - 2 - gpad;
    if (gul < 8) return 0;
    *src_port = rd16(gm_pt);
    *dst_port = rd16(gm_pt + 2);
    size_t slen = gul - 8;
    if (slen > max_out) slen = max_out;
    memcpy(out, gm_pt + 8, slen);
    return (int)slen;
}

int vowifi_recv_sip(vowifi_tun_t *t, int timeout_ms,
                    uint16_t *src_port, uint16_t *dst_port, int *is_gm,
                    uint8_t *out, size_t max_out) {
    struct timeval start, now;
    gettimeofday(&start, NULL);

    for (;;) {
        gettimeofday(&now, NULL);
        int elapsed = (int)((now.tv_sec - start.tv_sec) * 1000 +
                            (now.tv_usec - start.tv_usec) / 1000);
        int rem = timeout_ms - elapsed;
        if (rem <= 0) return 0;

        fd_set rfds;
        struct timeval tv;
        tv.tv_sec = rem / 1000;
        tv.tv_usec = (rem % 1000) * 1000;
        FD_ZERO(&rfds);

        if (t->is_cellular) {
            int maxfd = -1;
            if (t->sock_udp6 >= 0) {
                FD_SET(t->sock_udp6, &rfds);
                if (t->sock_udp6 > maxfd) maxfd = t->sock_udp6;
            }
            if (t->sock_esp6 >= 0) {
                FD_SET(t->sock_esp6, &rfds);
                if (t->sock_esp6 > maxfd) maxfd = t->sock_esp6;
            }
            if (maxfd < 0) return -1;
            int rv = select(maxfd + 1, &rfds, NULL, NULL, &tv);
            if (rv < 0) {
                if (errno == EINTR) continue;
                return -1;
            }
            if (rv == 0) return 0;

            uint8_t rx[4096];
            if (t->sock_esp6 >= 0 && FD_ISSET(t->sock_esp6, &rfds)) {
                struct sockaddr_in6 from6;
                socklen_t flen = sizeof(from6);
                ssize_t rn = recvfrom(t->sock_esp6, rx, sizeof(rx), 0,
                                      (struct sockaddr *)&from6, &flen);
                if (rn > 0 && memcmp(&from6.sin6_addr, t->pcscf_ipv6, 16) == 0) {
                    int slen = decode_gm_esp_udp(t, rx, (size_t)rn, src_port, dst_port, out, max_out);
                    if (slen > 0) {
                        *is_gm = 1;
                        return slen;
                    }
                }
            }
            if (t->sock_udp6 >= 0 && FD_ISSET(t->sock_udp6, &rfds)) {
                struct sockaddr_in6 from6;
                socklen_t flen = sizeof(from6);
                ssize_t rn = recvfrom(t->sock_udp6, rx, sizeof(rx), 0,
                                      (struct sockaddr *)&from6, &flen);
                if (rn > 0 && memcmp(&from6.sin6_addr, t->pcscf_ipv6, 16) == 0) {
                    *src_port = ntohs(from6.sin6_port);
                    *dst_port = 5060;
                    *is_gm = 0;
                    size_t slen = (size_t)rn;
                    if (slen > max_out) slen = max_out;
                    memcpy(out, rx, slen);
                    return (int)slen;
                }
            }
            continue;
        }

        FD_SET(t->sock4500, &rfds);
        int rv = select(t->sock4500 + 1, &rfds, NULL, NULL, &tv);
        if (rv < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (rv == 0) return 0;

        uint8_t rx[4096];
        ssize_t rn = recvfrom(t->sock4500, rx, sizeof(rx), 0, NULL, NULL);
        if (rn <= 1) continue;
        if (rn >= 4 && rx[0] == 0 && rx[1] == 0 && rx[2] == 0 && rx[3] == 0) {
            /* Reply to IKEv2 DPD INFORMATIONAL request (exchange=37, flags&0x20==0) */
            if (rn >= 32 && rx[4 + 18] == 37 && (rx[4 + 19] & 0x20) == 0) {
                uint32_t dpd_id = ((uint32_t)rx[24] << 24) | ((uint32_t)rx[25] << 16) |
                                  ((uint32_t)rx[26] << 8) | rx[27];
                pl_builder_t empty;
                plb_init(&empty);
                uint8_t dpd_pkt[128], wire[132];
                int dlen = encrypt_ike(t, 37, dpd_id, &empty, dpd_pkt, sizeof(dpd_pkt));
                if (dlen > 0) {
                    dpd_pkt[19] = 0x20; /* Response flag */
                    uint8_t mac[32];
                    hmac_sha256(t->sk_ai, 32, dpd_pkt, (size_t)dlen - 16, mac);
                    memcpy(dpd_pkt + dlen - 16, mac, 16);
                    memset(wire, 0, 4);
                    memcpy(wire + 4, dpd_pkt, (size_t)dlen);
                    sendto(t->sock4500, wire, 4 + (size_t)dlen, 0,
                           (struct sockaddr *)&t->epdg4500, sizeof(t->epdg4500));
                    printf("[IKE] Replied to DPD INFORMATIONAL id=%u\n", dpd_id);
                }
            }
            continue;
        }
        if ((size_t)rn < 8 + 16 + 16 + t->esp_icv_len) continue;
        if (memcmp(rx, t->esp_spi_in, 4) != 0) continue;

        size_t icv_off = (size_t)rn - t->esp_icv_len;
        uint8_t mac[16];
        outer_esp_mac(t, t->esp_int_in, rx, icv_off, mac);
        if (memcmp(mac, rx + icv_off, t->esp_icv_len) != 0) continue;

        size_t ct_len = icv_off - 24;
        if (ct_len == 0 || (ct_len % 16) != 0) continue;
        uint8_t iv[16], inner[4096];
        memcpy(iv, rx + 8, 16);
        mbedtls_aes_context aes;
        mbedtls_aes_init(&aes);
        mbedtls_aes_setkey_dec(&aes, t->esp_enc_in, 128);
        mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, ct_len, iv, rx + 24, inner);
        mbedtls_aes_free(&aes);

        uint8_t pad = inner[ct_len - 2];
        uint8_t nh = inner[ct_len - 1];
        if ((size_t)pad + 2 > ct_len || nh != 41) continue;
        size_t ip_len = ct_len - 2 - pad;
        if (ip_len < 40) continue;

        uint8_t ip_proto = inner[6];
        size_t ip_plen = rd16(inner + 4);
        if (40 + ip_plen > ip_len) ip_plen = ip_len - 40;
        const uint8_t *body = inner + 40;

        if (ip_proto == 17 && ip_plen >= 8) {
            *src_port = rd16(body);
            *dst_port = rd16(body + 2);
            *is_gm = 0;
            size_t slen = ip_plen - 8;
            if (slen > max_out) slen = max_out;
            memcpy(out, body + 8, slen);
            return (int)slen;
        }
        if (ip_proto == 50) {
            int slen = decode_gm_esp_udp(t, body, ip_plen, src_port, dst_port, out, max_out);
            if (slen > 0) {
                *is_gm = 1;
                return slen;
            }
        }
    }
}