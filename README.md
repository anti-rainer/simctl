# SimCtl

Ultra-lightweight **Rust + Axum** eSIM (GSMA SGP.22), SMS, Wi-Fi, and pure-software **VoLTE / VoWiFi** management panel engineered for **24 MB RAM ZTE U10S (`ZX297520V3`)** pocket 4G hotspots.

## Highlights

- **24 MB RAM Extreme-Slim Rust + Axum Core (`src/`)**:
  - Runs on a **single-threaded** Tokio runtime (`flavor = "current_thread"`), `opt-level = "z"`, LTO, `panic = "abort"`, and a single zero-CDN embedded HTML/CSS/JS console (`web/index.html`, ~14 KB).
  - Pure-Rust **GSMA SGP.22 eUICC LPA** (`src/euicc/`): reads EID/chip info, lists/enables (hot-switch with STK refresh)/disables/deletes/renames profiles, processes pending notifications, and downloads new profiles over HTTPS SM-DP+ (ES9+) via pure-Rust `tokio-rustls` + `rustls-rustcrypto` (zero OpenSSL/C assembly dependencies).
  - Direct `/dev/rpm2` AT serial engine (`src/at.rs`) with exclusive per-command opens and `select()` timeouts so `zx29_rpmsg` never blocks in D-state.
- **Pure-Software Cellular VoLTE + VoWiFi Engine (`ims-engine/`)**:
  - ~155 KB static ARMv7 soft-float C binary (`VmRSS ~172 KB`) that brings real **VoLTE SMS** (via dedicated `cid=2` / `APN=ims` `wan2` IPv6 PDN + user-space `SOCK_RAW IPPROTO_ESP` Gm IPsec — zero kernel XFRM needed!) and automatic **VoWiFi ePDG** fallback to stock U10S firmware.
  - Supports UDH multipart SMS reassembly, `RP-ACK` (`202 Accepted`), outgoing MO SMS queue (`--outbox`), and optional HTTP webhook forwarding.
- **Unified SMS, Wi-Fi & Hardware Control**:
  - Send SMS via either VoLTE/VoWiFi IMS (`RP-DATA` + `SMS-SUBMIT`) or native modem AT PDU (`AT+CMGS`, auto GSM-7 / UCS-2), plus SysV IPC (`0x1009`) hot re-init for stock `zte_mifi` SMS service.
  - Full U10S Wi-Fi 6 (`AIC8800` / `hostapd`) configuration (SSID, WPA2/Open, channel, hide SSID, max clients, Wi-Fi 6 toggle) + live DHCP/ARP client list.
  - Real-time UPM6910 battery telemetry, RAM/zram monitor, LTE RF/cell status, and `AT+ZLTEBAND` band locking.

## Quick Start (Local Demo Mode)

```bash
cargo run -- --demo --listen 127.0.0.1:9090
# Open http://127.0.0.1:9090
```

## Deploy to ZTE U10S

> Always store binaries on `/zfota` (UBIFS, ~26 MB free) rather than `/mnt/userdata` (JFFS2) to avoid dirty-cache OOM on 24 MB RAM.

```sh
adb push dist/u10s-ims-armv7-musleabi /zfota/u10s-ims
adb push dist/simctl-armv7-musleabi /zfota/simctl
adb shell 'chmod +x /zfota/u10s-ims /zfota/simctl'

# Start pure-software VoLTE/VoWiFi daemon (uses /dev/rpm1)
adb shell '/zfota/u10s-ims --mode auto --daemon </dev/null >/tmp/u10s-ims.log 2>&1'

# Start SimCtl web console on port 9090 (uses /dev/rpm2)
adb shell '/zfota/simctl --listen 0.0.0.0:9090 --at /dev/rpm2 </dev/null >/tmp/simctl.log 2>&1 &'
```

Then visit `http://192.168.0.1:9090`.

## Project Structure

- [`src/euicc/`](src/euicc) — Pure-Rust GSMA SGP.22 LPA (`der`, `apdu`, `es10`, `es9p`)
- [`src/at.rs`](src/at.rs) — Mutex-guarded `/dev/rpm*` AT client with `select()` timeout guards
- [`src/sms.rs`](src/sms.rs) — Unified IMS/modem SMS inbox, GSM-7/UCS-2 PDU encoder, SysV `0x1009` hot re-init
- [`src/wifi.rs`](src/wifi.rs) — `nv` + `/etc_rw/wifi/hostapd.conf` + `/etc_rw/udhcpd.leases` Wi-Fi manager
- [`src/ims.rs`](src/ims.rs) — `u10s-ims` VoLTE/VoWiFi lifecycle, mode & webhook controller
- [`src/system.rs`](src/system.rs) — Battery, memory, LTE RF telemetry & band lock
- [`src/api.rs`](src/api.rs) — Axum REST API & embedded SPA
- [`web/index.html`](web/index.html) — Self-contained dark mobile-first Web console
- [`ims-engine/`](ims-engine) — Pure-C VoLTE + VoWiFi dual-mode IMS daemon source
