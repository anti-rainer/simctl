#ifndef U10S_IKE_ESP_H
#define U10S_IKE_ESP_H

#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    int is_cellular;
    char iface[16];
    int sock_udp6;
    int sock_esp6;

    int sock4500;
    struct sockaddr_in epdg4500;

    uint8_t spi_i[8];
    uint8_t spi_r[8];
    uint8_t ni[32];
    uint8_t nr[256];
    size_t nr_len;

    uint8_t sk_d[32];
    uint8_t sk_ai[32];
    uint8_t sk_ar[32];
    uint8_t sk_ei[16];
    uint8_t sk_er[16];
    uint8_t sk_pi[32];
    uint8_t sk_pr[32];

    /* Outer SWu ESP Child SA */
    uint8_t esp_spi_in[4];
    uint8_t esp_spi_out[4];
    uint8_t esp_enc_out[16];
    uint8_t esp_int_out[32];
    uint8_t esp_enc_in[16];
    uint8_t esp_int_in[32];
    int esp_use_sha1;
    size_t esp_icv_len;
    uint32_t esp_seq_out;

    /* Assigned IPv6 + P-CSCF IPv6 */
    uint8_t local_ipv6[16];
    uint8_t pcscf_ipv6[16];
    int has_ipv6;
    int has_pcscf;

    /* Inner Gm IPsec Transport Mode */
    int gm_enabled;
    int gm_ealg_null;
    uint32_t gm_peer_spi_s;
    uint32_t gm_peer_spi_c;
    uint16_t gm_peer_port_s;
    uint16_t gm_peer_port_c;
    uint16_t gm_local_port_c;
    uint16_t gm_local_port_s;
    uint32_t gm_seq_out;
    uint8_t gm_ck[16];
    uint8_t gm_ik[16];
} vowifi_tun_t;

void vowifi_rand_bytes(uint8_t *buf, size_t len);
int vowifi_ike_connect(vowifi_tun_t *t, const char *epdg_host, uint16_t port500, uint16_t port4500,
                       const char *imsi, const char *mcc, const char *mnc, const char *apn,
                       const char *at_dev, const char *ike_relay, const char *esp_relay);
int vowifi_cellular_connect(vowifi_tun_t *t, const char *at_dev, int cid,
                            const char *iface, const char *apn, int pcscf_idx);
void vowifi_tun_close(vowifi_tun_t *t);

int vowifi_send_keepalive(vowifi_tun_t *t);
int vowifi_send_udp_sip(vowifi_tun_t *t, uint16_t src_port, uint16_t dst_port,
                        const uint8_t *sip, size_t sip_len);
int vowifi_send_gm_sip(vowifi_tun_t *t, uint16_t src_port, uint16_t dst_port,
                       uint32_t peer_spi, const uint8_t *sip, size_t sip_len);

/*
 * Wait up to timeout_ms for a UDP SIP packet inside ESP (plain or Gm-ESP).
 * Returns payload length (>0), 0 on timeout, -1 on fatal socket error.
 */
int vowifi_recv_sip(vowifi_tun_t *t, int timeout_ms,
                    uint16_t *src_port, uint16_t *dst_port, int *is_gm,
                    uint8_t *out, size_t max_out);

#endif