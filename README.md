# SimCtl

**English** | [简体中文](README_CN.md)

Single-device management console for **24 MB RAM ZTE U10S / F32 Pro (`ZX297520V3`)** 4G hotspots: **Rust + Axum** with eSIM (GSMA SGP.22), cellular tools, SMS center, call center, proxy center, notification center, and pure-software **VoLTE / VoWiFi**.

> These ZTE devices are single-device only (no USB hub expansion, very low RAM). The Web panel and local proxy are intended for LAN use only — do not expose them to the public internet.

## Features

- **eSIM (GSMA SGP.22 LPA)**: chip info (EID, NVRAM, firmware), zero-reboot hot switching (`SW=91XX` STK Refresh), batch notification reporting with retry, force-remove, and live HTTPS SM-DP+ download.
- **Cellular**: operator/PLMN, band lock, APN, DNS, `AT+COPS=?` scanning, flight/data switches, live traffic counters.
- **Pure-Software VoLTE + VoWiFi (`ims-engine/`)**: user-space cellular VoLTE SMS over `cid=2` `wan2` IPv6 with `SOCK_RAW IPPROTO_ESP` IPsec, plus VoWiFi IKEv2/EAP-AKA fallback. Carrier profiles come from the `anti-rainer/ios-carrier-profiles` repository (accelerator-first download, cached, HTTP `Date` clock calibration on RTC-less devices); the control center switches modes with capsule buttons and never asks for ePDG/APN. E911 is fully wired for AT&T-group NSDS carriers: clicking the carrier-gated E911 button runs the two-round EAP-AKA staging exchange against the carrier, resolves the emergency-address status, and when an address page is required serves the carrier page through a same-origin relay with injected JS controller bridge, then rechecks automatically; the page fetch tries direct first and falls back to the panel default HTTP/SOCKS5 proxy on transport failure or HTTP 403/407/451. Incoming calls are logged to `--call-log` and answered with `486 Busy Here` (no audio path on these devices).
- **Device mode**: flight mode and cellular data choices are persisted to `simctl_device.json`, re-applied at boot, and `auto` IMS mode resolves to VoWiFi while flight mode is on.
- **SMS Center**: conversation threads, unread counts, search, soft delete/clear, OTP one-click copy, IMS-first or modem `AT+CMGS` sending (GSM-7 / UCS-2), stock `zte_mifi` hot re-init (`0x1009`).
- **Call Center**: missed/rejected/answered/dialed call log from the IMS engine with delete/clear and jump-to-SMS.
- **Proxy Center (celmux-shaped)**: node protocols SOCKS5, HTTP CONNECT, Trojan, VLESS (REALITY/Vision), VMess, Shadowsocks (2022) and AnyTLS; share-link parsing (`vless://`/`vmess://`/`trojan://`/`ss://`/`socks5://`), airport subscription fetching (YAML/Base64/plain lists plus `subscription-userinfo` traffic quota), TCP + SOCKS5 UDP ASSOCIATE probing with latency, per-country outbound rules, and an explicit VoWiFi outbound proxy. The VoWiFi tunnel routes IKE/ESP datagrams through a local UDP relay attached to the selected node (`ims-engine` `--ike-relay`/`--esp-relay`); without a selection VoWiFi goes direct. The LAN-local outbound proxy is unchanged.
- **Notification Center**: Feishu, Bark, Telegram, WeCom, DingTalk, PushPlus and Webhook channels, each with event subscriptions, title prefix, proxy selection, certificate override, test button, and recent delivery log.
- **Wi-Fi 6 Hotspot & STA+AP Repeater (`wlan0-vxd`)**: scan/connect, `wpa_supplicant` + `udhcpc` + NAT, Wi-Fi-first routing with cellular failover, persistent auto-reconnect. F32 Pro fixes: DHCP hook moved to `/mnt/userdata` (its `/tmp` is `noexec`), `ip_forward` enabled at boot, wait for `wlan0-vxd` before connecting, `223.5.5.5` as the relayed DHCP fallback DNS, ACS restricted to channels 1-11, and after STA scans/connects the AP is restarted on the STA's channel (AIC8800 has a single channel context and stops AP beacons during STA activity). A startup AP watchdog also re-checks every 10 seconds that hostapd is alive and aligned with the connected STA channel, reviving it when boot-time STA association killed it.
- **System Tools**: memory/zram monitor, battery telemetry when present, AT debug console, reboot.

## One-Click Install on ZTE U10S / F32 Pro

> Requires USB ADB enabled. Binaries go to `/zfota` (UBIFS), autostart to `/etc/rc` (backup saved at `/zfota/etc-rc.bak`).

### macOS / Linux

```bash
curl -fsSL https://raw.githubusercontent.com/anti-rainer/simctl/main/scripts/install-u10s.sh | bash
```

Optional environment variables:
- `SIMCTL_PORT=8088` — default `8088`; stock `:9090 atweb` stays untouched
- `SIMCTL_AUTOSTART=0` — install & run without modifying `/etc/rc`

### Windows (PowerShell)

```powershell
irm https://raw.githubusercontent.com/anti-rainer/simctl/main/scripts/install-u10s.ps1 | iex
```

After installation, open **`http://192.168.0.1:8088`**.

### Manual Install

Download `simctl-arm-musleabi`, `u10s-ims-arm-musleabi`, and `start-simctl.sh` from [Releases](https://github.com/anti-rainer/simctl/releases):

```sh
adb push simctl-arm-musleabi /zfota/simctl
adb push u10s-ims-arm-musleabi /zfota/u10s-ims
adb push start-simctl.sh /zfota/start-simctl.sh
adb shell 'chmod +x /zfota/simctl /zfota/u10s-ims /zfota/start-simctl.sh'
adb shell '/zfota/start-simctl.sh </dev/null >/tmp/simctl-boot.log 2>&1 &'
```

## Run Locally in Demo Mode

```bash
cargo run -- --demo --listen 127.0.0.1:9090
# Open http://127.0.0.1:9090
```

## Platform Notes (U10S / F32 Pro)

1. Soft-float ARMv7 static builds (`arm-unknown-linux-musleabi` + `rust-lld`), verified VFP-free in CI.
2. Linux 3.4.110 `getrandom(384)` returns 0; `--wrap=syscall` falls back to `/dev/urandom`.
3. Modem rpmsg isolation: `simctl` uses `/dev/rpm2`, `u10s-ims` uses `/dev/rpm1`; 4096 B reads avoid truncated `AT+CSIM` responses.
4. F32 Pro: `/tmp` is `noexec` (runtime scripts live in `/mnt/userdata`), `ip_forward` defaults to 0, and `wlan0-vxd` needs driver warm-up before repeater connect.

## Project Layout

- [`src/euicc/`](src/euicc) — Pure-Rust GSMA SGP.22 LPA
- [`src/at.rs`](src/at.rs) — Locked `/dev/rpm*` AT client
- [`src/system.rs`](src/system.rs) — Operators, bands, APN, DNS, traffic and battery telemetry
- [`src/sms.rs`](src/sms.rs) — SMS center storage/threads/unread/soft-delete/OTP/PDU
- [`src/calls.rs`](src/calls.rs) — Call center log parsing and delete state
- [`src/proxy.rs`](src/proxy.rs) — Upstream proxy config/test and local LAN outbound proxy
- [`src/notify.rs`](src/notify.rs) — Notification channels, proxy routing, delivery status
- [`src/carrier.rs`](src/carrier.rs) — Carrier repository (accelerator-first download, selector/bundle resolution, cache, clock calibration)
- [`src/e911.rs`](src/e911.rs) — E911/entitlement capability gating (matched-carrier button visibility)
- [`src/e911/nsds.rs`](src/e911/nsds.rs) — AT&T/GCI NSDS two-round EAP-AKA address query and page token fetch
- [`src/e911/portal.rs`](src/e911/portal.rs) — same-origin carrier address page relay and JS controller bridge
- [`src/device_state.rs`](src/device_state.rs) — Persisted flight/data mode and auto→VoWiFi choice
- [`src/ims.rs`](src/ims.rs) — `u10s-ims` lifecycle with resolved MCC/MNC/APN/ePDG injection
- [`src/wifi.rs`](src/wifi.rs) — Wi-Fi 6 AP and `wlan0-vxd` repeater (with F32 Pro fixes)
- [`web/index.html`](web/index.html) — Self-contained sidebar Web App
- [`ims-engine/`](ims-engine) — Pure-C VoLTE + VoWiFi engine
- [`scripts/`](scripts) — Installers and startup script