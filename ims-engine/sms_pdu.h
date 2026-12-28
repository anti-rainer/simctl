#ifndef U10S_SMS_PDU_H
#define U10S_SMS_PDU_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t rp_mr;
    char smsc[48];
    char sender[64];
    char timestamp[32];
    char text[1024];
    /* UDH multipart concatenation metadata (concat_total == 0 if single part) */
    uint16_t concat_ref;
    uint8_t concat_total;
    uint8_t concat_seq;
} decoded_sms_t;

int sms_decode_rp_data(const uint8_t *rp, size_t rplen, decoded_sms_t *out);
size_t sms_build_rp_ack(uint8_t rp_mr, uint8_t out[4]);

/* Build 3GPP TS 24.011 MO RP-DATA (MTI=0x00) wrapping an SMS-SUBMIT TPDU (GSM-7 or UCS-2). */
size_t sms_build_mo_rp_data(uint8_t rp_mr, const char *smsc, const char *dest,
                            const char *text, uint8_t *out, size_t max_out);

#endif
