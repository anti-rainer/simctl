#ifndef U10S_SIP_IMS_H
#define U10S_SIP_IMS_H

#include "ike_esp.h"

typedef struct {
    const char *imsi;
    const char *mcc;
    const char *mnc;
    const char *at_dev;
    const char *mode_name; /* "volte" or "vowifi" */
    const char *pani;      /* optional P-Access-Network-Info header value */
    const char *sms_log_path;
    const char *call_log_path;
    const char *status_path;
    const char *outbox_path;
    const volatile int *stop_flag;
    int oneshot;
} sip_cfg_t;

int sip_ims_run(vowifi_tun_t *tun, const sip_cfg_t *cfg);

#endif
