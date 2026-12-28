# SimCtl

**English** | [简体中文](README_CN.md)

Ultra-lightweight **Rust + Axum** eSIM (GSMA SGP.22), cellular operator/band/APN/DNS, SMS + OTP + HTTPS forwarding, Wi-Fi 6, and pure-software **VoLTE / VoWiFi** management console built for **24 MB RAM ZTE U10S (`ZX297520V3`)** pocket 4G hotspots.

- **~1.8 MB** static Rust Axum binary (`VmRSS ~980 KB`) + **154 KB** pure-C VoLTE/VoWiFi engine (`VmRSS ~190 KB`)
- **Zero external runtime dependencies** (no OpenSSL, no Node, no Python, no kernel XFRM required)
- **SimAdmin-inspired zero-scrollbar sidebar Web App** with Dark/Light mode & global privacy mask (`👁`)

## Features

- **eSIM (GSMA SGP.22 LPA)**: Pure-Rust chip inspection (EID, NVRAM, firmware), zero-reboot hot profile switching (ISO-7816 `SW=91XX` STK Refresh + instant UI refresh + automatic VoLTE/SMS reload), disable/delete/rename, **one-click batch notification reporting** with automatic retry & force-remove for dead SM-DP+ servers, and live HTTPS SM-DP+ profile download (`LPA:1$...`).
- **Cellular & Operators**: Current operator (PLMN → Carrier name), `AT+COPS=?` nearby operator scan & manual/auto switching, visual LTE band locking (`AT+ZLTEBAND`), primary data APN (`AT+CGDCONT`), upstream DNS (`dnsmasq` hot reload), live `wan1` RX/TX speed & data/flight-mode quick switches.
- **Pure-Software Cellular VoLTE + VoWiFi (`ims-engine/`)**: Brings native cellular VoLTE SMS (dedicated `cid=2` / `APN=ims` `wan2` IPv6 + user-space `SOCK_RAW IPPROTO_ESP` Gm IPsec) and automatic VoWiFi ePDG fallback to stock U10S firmware without kernel IPsec modules.
- **SMS + OTP + Multi-Channel HTTPS Forwarding**: Unified IMS/modem inbox & sender (auto GSM-7 / UCS-2), automatic 4–8 digit OTP extraction with one-click copy, stock `zte_mifi` SysV (`0x1009`) hot SMS re-init, and built-in pure-Rust HTTPS forwarding to **Feishu/Lark, Bark, Telegram, WeCom, DingTalk, PushPlus, and custom Webhooks**.
- **Wi-Fi 6 Hotspot & STA+AP Repeater (`wlan0-vxd`)**: `AIC8800` / `hostapd` AP configuration, live DHCP/ARP clients, plus **concurrent Wi-Fi Repeater (STA+AP)** with nearby 2.4 GHz AP scanning (UTF-8 SSID decoding), `wpa_supplicant` + `udhcpc` + `iptables` NAT, Wi-Fi-first routing with cellular `wan1` failover (**enabling zero-cellular VoWiFi**), subnet-conflict detection, and persistent boot auto-reconnect.
- **System Tools**: `UPM6910` battery voltage/capacity, RAM/zram monitor, one-click TCP 512 KB buffer tuning, and built-in AT debug console.

## One-Click Install on ZTE U10S

> Requires a ZTE U10S (`ZX297520V3`) with USB ADB enabled. Binaries are installed safely to `/zfota` (UBIFS, ~26 MB free) and autostart is added to `/etc/rc` (backup saved at `/zfota/etc-rc.bak`).

### macOS / Linux

```bash
curl -fsSL https://raw.githubusercontent.com/atopos31/simctl/main/scripts/install-u10s.sh | bash
```

Optional environment variables:
- `SIMCTL_PORT=8088` — keep stock `:9090` untouched and serve SimCtl on `:8088` (default `9090`, which also seamlessly replaces `:9090/at.html`)
- `SIMCTL_AUTOSTART=0` — install & run without modifying `/etc/rc`

### Windows (PowerShell)

```powershell
irm https://raw.githubusercontent.com/atopos31/simctl/main/scripts/install-u10s.ps1 | iex
```

After installation, open **`http://192.168.0.1:9090`** in your browser.

### Manual Install from GitHub Releases

Download `simctl-arm-musleabi`, `u10s-ims-arm-musleabi`, and `start-simctl.sh` from [Releases](https://github.com/atopos31/simctl/releases):

```sh
adb push simctl-arm-musleabi /zfota/simctl
adb push u10s-ims-arm-musleabi /zfota/u10s-ims
adb push start-simctl.sh /zfota/start-simctl.sh
adb shell 'chmod +x /zfota/simctl /zfota/u10s-ims /zfota/start-simctl.sh'
adb shell '/zfota/start-simctl.sh </dev/null >/tmp/simctl-boot.log 2>&1 &'
```

## Run Locally in Demo Mode (macOS / Linux)

```bash
cargo run -- --demo --listen 127.0.0.1:9090
# Open http://127.0.0.1:9090
```

## Project Layout

- [`src/euicc/`](src/euicc) — Pure-Rust GSMA SGP.22 LPA (`der`, `apdu`, `es10`, `es9p`)
- [`src/at.rs`](src/at.rs) — Mutex-guarded `/dev/rpm*` AT client with session locking & `EPERM` retry
- [`src/system.rs`](src/system.rs) — Operator scan/switch, LTE band lock, APN, DNS, live traffic & battery telemetry
- [`src/sms.rs`](src/sms.rs) — Unified IMS/modem SMS, OTP extraction, GSM-7/UCS-2 PDU encoder, SysV `0x1009` hot re-init
- [`src/notify.rs`](src/notify.rs) — Pure-Rust HTTPS multi-channel SMS forwarder
- [`src/wifi.rs`](src/wifi.rs) — `nv` + `hostapd.conf` + `udhcpd.leases` Wi-Fi 6 AP & `wlan0-vxd` STA+AP repeater manager
- [`src/ims.rs`](src/ims.rs) — `u10s-ims` VoLTE/VoWiFi lifecycle controller
- [`web/index.html`](web/index.html) — Self-contained SimAdmin-style zero-scrollbar sidebar SPA
- [`ims-engine/`](ims-engine) — Pure-C VoLTE + VoWiFi dual-mode IMS daemon source
- [`scripts/`](scripts) — One-click U10S installers (`install-u10s.sh`, `install-u10s.ps1`, `start-simctl.sh`)
