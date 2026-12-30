#include "ike_esp.h"
#include "sip_ims.h"
#include "u10s_at.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static volatile int g_stop = 0;
static void on_sig(int s) { (void)s; g_stop = 1; }

static void usage(const char *prog) {
    printf("Usage: %s [options]\n"
           "  --mode <auto|volte|vowifi>  IMS transport mode (default: auto)\n"
           "  --cid <N>                   Cellular IMS PDN CID (default: 2)\n"
           "  --iface <name>              Cellular IMS netdev (default: wan2)\n"
           "  --at <dev>                  AT serial device (default: /dev/rpm1)\n"
           "  --apn <apn>                 IMS APN (default: ims)\n"
           "  --epdg <host>               Override ePDG hostname (vowifi mode)\n"
           "  --ike-relay <ip:port>       Send IKE datagrams through local UDP relay\n"
           "  --esp-relay <ip:port>       Send ESP/NAT-T datagrams through local UDP relay\n"
           "  --imsi / --mcc / --mnc      Override SIM identity\n"
           "  --log <path>                Received SMS log file\n"
           "  --call-log <path>           Incoming call event log file\n"
           "  --status <path>             Status JSON path\n"
           "  --outbox <path>             MO SMS outbox queue file\n"
           "  --once                      Register once and exit\n"
           "  --daemon                    Fork to background\n", prog);
}

int main(int argc, char **argv) {
    const char *mode = "auto";
    int cid = 2;
    const char *iface = "wan2";
    const char *at_dev = "/dev/rpm1";
    const char *epdg = NULL;
    const char *ike_relay = NULL;
    const char *esp_relay = NULL;
    const char *apn = "ims";
    const char *sms_log = "/mnt/userdata/vowifi_sms.log";
    const char *call_log = "/mnt/userdata/simctl_calls.log";
    const char *status_path = "/tmp/vowifi_status.json";
    const char *outbox_path = "/tmp/u10s-ims.outbox";
    char imsi_buf[32] = "";
    char mcc[8] = "";
    char mnc[8] = "";
    int imsi_fixed = 0, mcc_fixed = 0, mnc_fixed = 0, epdg_fixed = 0;
    int oneshot = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            usage(argv[0]);
            return 0;
        }
        else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) mode = argv[++i];
        else if (strcmp(argv[i], "--cid") == 0 && i + 1 < argc) cid = atoi(argv[++i]);
        else if (strcmp(argv[i], "--iface") == 0 && i + 1 < argc) iface = argv[++i];
        else if (strcmp(argv[i], "--at") == 0 && i + 1 < argc) at_dev = argv[++i];
        else if (strcmp(argv[i], "--epdg") == 0 && i + 1 < argc) { epdg = argv[++i]; epdg_fixed = 1; }
        else if (strcmp(argv[i], "--ike-relay") == 0 && i + 1 < argc) ike_relay = argv[++i];
        else if (strcmp(argv[i], "--esp-relay") == 0 && i + 1 < argc) esp_relay = argv[++i];
        else if (strcmp(argv[i], "--imsi") == 0 && i + 1 < argc) { snprintf(imsi_buf, sizeof(imsi_buf), "%s", argv[++i]); imsi_fixed = 1; }
        else if (strcmp(argv[i], "--mcc") == 0 && i + 1 < argc) { snprintf(mcc, sizeof(mcc), "%s", argv[++i]); mcc_fixed = 1; }
        else if (strcmp(argv[i], "--mnc") == 0 && i + 1 < argc) { snprintf(mnc, sizeof(mnc), "%s", argv[++i]); mnc_fixed = 1; }
        else if (strcmp(argv[i], "--apn") == 0 && i + 1 < argc) apn = argv[++i];
        else if (strcmp(argv[i], "--log") == 0 && i + 1 < argc) sms_log = argv[++i];
        else if (strcmp(argv[i], "--call-log") == 0 && i + 1 < argc) call_log = argv[++i];
        else if (strcmp(argv[i], "--status") == 0 && i + 1 < argc) status_path = argv[++i];
        else if (strcmp(argv[i], "--outbox") == 0 && i + 1 < argc) outbox_path = argv[++i];
        else if (strcmp(argv[i], "--once") == 0) oneshot = 1;
        else if (strcmp(argv[i], "--daemon") == 0) {
            if (fork() > 0) _exit(0);
            setsid();
            (void)freopen("/dev/null", "r", stdin);
        }
    }

    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);
    signal(SIGHUP, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdout, NULL, _IOLBF, 0);

    int try_volte = (strcmp(mode, "volte") == 0 || strcmp(mode, "auto") == 0);
    int try_vowifi = (strcmp(mode, "vowifi") == 0 || strcmp(mode, "auto") == 0);

    char epdg_buf[128];
    int pcscf_idx = 0;
    while (!g_stop) {
        /* Re-read active SIM IMSI each cycle so hot eSIM switches take effect cleanly */
        if (!imsi_fixed) {
            if (at_get_imsi(at_dev, imsi_buf, sizeof(imsi_buf)) != 0) {
                fprintf(stderr, "[MAIN] Waiting for SIM IMSI on %s...\n", at_dev);
                if (oneshot) return 1;
                sleep(5);
                continue;
            }
        }
        if (!mcc_fixed && strlen(imsi_buf) >= 5) {
            memcpy(mcc, imsi_buf, 3); mcc[3] = '\0';
        }
        if (!mnc_fixed && strlen(imsi_buf) >= 5) {
            mnc[0] = '0'; mnc[1] = imsi_buf[3]; mnc[2] = imsi_buf[4]; mnc[3] = '\0';
        }
        if (!epdg_fixed) {
            snprintf(epdg_buf, sizeof(epdg_buf), "epdg.epc.mnc%s.mcc%s.pub.3gppnetwork.org", mnc, mcc);
            epdg = epdg_buf;
        }
        printf("[MAIN] u10s-ims cycle: mode=%s MCC=%s MNC=%s iface=%s(cid=%d) AT=%s\n",
               mode, mcc, mnc, iface, cid, at_dev);
        char pani_buf[128] = "";
        sip_cfg_t cfg = {
            .imsi = imsi_buf,
            .mcc = mcc,
            .mnc = mnc,
            .at_dev = at_dev,
            .mode_name = "vowifi",
            .pani = NULL,
            .sms_log_path = sms_log,
            .call_log_path = call_log,
            .status_path = status_path,
            .outbox_path = outbox_path,
            .stop_flag = &g_stop,
            .oneshot = oneshot,
        };

        int ok = 0;
        if (try_volte) {
            if (at_get_cell_pani(at_dev, pani_buf, sizeof(pani_buf)) == 0) {
                printf("[MAIN] Cellular PANI=%s\n", pani_buf);
                cfg.pani = pani_buf;
            }
            cfg.mode_name = "volte";
            int max_pcscf_tries = oneshot ? 2 : 1;
            for (int pt = 0; pt < max_pcscf_tries && !g_stop; pt++) {
                vowifi_tun_t tun;
                if (vowifi_cellular_connect(&tun, at_dev, cid, iface, apn, pcscf_idx++) == 0) {
                    int rc = sip_ims_run(&tun, &cfg);
                    vowifi_tun_close(&tun);
                    if (rc == 0) { ok = 1; break; }
                }
            }
            if (ok && oneshot) return 0;
            if (!ok && !try_vowifi && oneshot) return 1;
        }

        if (!ok && try_vowifi && !g_stop) {
            cfg.mode_name = "vowifi";
            cfg.pani = NULL;
            vowifi_tun_t tun;
            if (vowifi_ike_connect(&tun, epdg, 500, 4500, imsi_buf, mcc, mnc, apn, at_dev, ike_relay, esp_relay) == 0) {
                int rc = sip_ims_run(&tun, &cfg);
                vowifi_tun_close(&tun);
                if (oneshot) return (rc == 0) ? 0 : 1;
                ok = (rc == 0);
            } else if (oneshot) {
                return 1;
            }
        }

        if (!g_stop) {
            printf("[MAIN] Reconnecting in 10s...\n");
            sleep(10);
        }
    }
    return 0;
}