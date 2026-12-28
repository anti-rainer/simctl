#ifndef U10S_AT_H
#define U10S_AT_H

#include <stddef.h>
#include <stdint.h>

/* Read SIM IMSI via AT+CIMI on dev_path (e.g. "/dev/rpm1"). Returns 0 on success. */
int at_get_imsi(const char *dev_path, char *imsi_out, size_t imsi_sz);

/*
 * Run 3GPP USIM AUTHENTICATE (3G context: 00 88 00 81 22 10 <RAND> 10 <AUTN> 00)
 * via AT+CSIM on dev_path.
 * Returns: 0 -> success (0xDB), 1 -> sync failure (0xDC), -1 -> error.
 */
int at_usim_auth(const char *dev_path,
                 const uint8_t rand16[16], const uint8_t autn16[16],
                 uint8_t *res, size_t *res_len,
                 uint8_t ck[16], uint8_t ik[16],
                 uint8_t auts[14], size_t *auts_len);

/* Activate cellular IMS PDN and parse P-CSCF IPv6 addresses from AT+CGCONTRDP. */
int at_activate_ims_pdn(const char *dev_path, int cid, const char *apn,
                        uint8_t pcscf_list[][16], int max_pcscf);

/* Query serving PLMN and LTE TAC/ECI to build P-Access-Network-Info header value. */
int at_get_cell_pani(const char *dev_path, char *out, size_t out_sz);

#endif
