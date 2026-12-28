# SimCtl

[English](README.md) | **简体中文**

专为 **24MB 内存 ZTE U10S（`ZX297520V3`）** 随身 4G Wi-Fi 打造的超轻量 **Rust + Axum** eSIM（GSMA SGP.22）、蜂窝网络、短信收发与**纯软件 VoLTE / VoWiFi** 一体化管理控制台。

- **极致轻量**：`simctl`（Rust + Axum 单线程静态二进制）仅 **~1.8 MB**，实机常驻内存 **`~980 KB`**；配套纯 C 双模 VoLTE/VoWiFi 引擎 `u10s-ims` 仅 **154 KB**，常驻内存 **`~190 KB`**，整套合计不到 **1.2 MB RAM**。
- **零外部运行依赖**：无需 OpenSSL、无需 Node/Python、无需 Linux 内核 XFRM/IPsec 模块，纯静态单文件放入 `/zfota` 即可运行。
- **SimAdmin 风格侧栏 Web App**：固定视口无滚动条、支持深浅主题切换、顶栏一键隐私脱敏（`👁` 隐藏 ICCID/EID/IMSI/IMEI/手机号/IP/MAC）。

---

## 核心功能

### 1. eSIM 管理（纯 Rust GSMA SGP.22 LPA）
- 读取 eUICC 芯片信息（EID、SGP.22 版本、固件版本、剩余 NVRAM、默认 SM-DP+）。
- **一键热切卡（无需重启、0ms 实时刷新）**：完整支持 ISO-7816 `SW=91XX`（`910B` STK Refresh），切卡成功瞬间前端实时刷新状态，自动停止旧卡 IMS、清理 `wan2`，驻网后自动热恢复原厂短信服务并按新卡 IMSI 重启 VoLTE/VoWiFi。
- **待处理通知增强**：支持单条上报、**「一键上报全部」**（跨境 TLS/网络抖动自动重试 1 次），以及针对已停服 SM-DP+ 的 **「仅移除」** 强制清理。
- 支持停用、删除、修改备注名，以及 **纯 Rust HTTPS 在线写卡**（直接输入 `LPA:1$<SM-DP+>$<MatchingID>` 下载写入新配置，内置 `tokio-rustls` + `rustls-rustcrypto`）。

### 2. 蜂窝网络与运营商管理
- 实时显示**当前运营商中文名与 PLMN**、信号强度百分比（RSRP / RSRQ）、小区 TAC / Cell ID、漫游状态、**`wan1` 实时上下行网速与累计流量**。
- **运营商扫描与一键切换**：支持 `AT+COPS=?` 扫描附近所有可用/当前/禁止运营商，或一键切换自动选网 / 中国移动（`46000`）/ 中国联通（`46001`）/ 中国电信（`46011`）。
- **LTE 可视化锁频（`AT+ZLTEBAND`）**：自动解析当前已启用频段，内置快捷预设（仅 B1 / B1+B3 / 移动 TDD / 恢复全频段）并自动重驻生效。
- **主数据 APN & 上游 DNS 热配置**：网页修改主数据 APN（`AT+CGDCONT`）与上游 DNS（`1.1.1.1` / 阿里腾讯 / 自定义并热重载 `dnsmasq`）。
- **快捷控制**：蜂窝数据开关、飞行模式、重启基带、一键 TCP 512KB 缓冲调优。

### 3. 纯软件蜂窝 VoLTE + VoWiFi（`ims-engine/`）
- 原厂 U10S 软件层阉割了 IMS 且内核不含 XFRM/IPsec；本项目的纯 C 引擎在用户态独立激活蜂窝 `cid=2`（`APN=ims`）`wan2` IPv6 专网，通过 **`SOCK_RAW IPPROTO_ESP`** 手搓 3GPP Gm IPsec + USIM 硬件 AKA 鉴权，**不走普通漫游流量**即可稳定收发 VoLTE 短信；同时支持自动回退 **VoWiFi（IKEv2 + EAP-AKA + ePDG）**。
- 支持长短信（UDH）自动拼接、`RP-ACK`（`202 Accepted`）规范签收、网页主动发送 VoLTE/VoWiFi 短信。

### 4. 短信收发、验证码提取与多渠道 HTTPS 转发
- 统一收发信箱（支持自动优先 IMS 通道或基带 `AT+CMGS` GSM-7/中文 UCS-2 PDU），支持原厂 `zte_mifi` 短信服务热恢复（SysV IPC `0x1009`）。
- **智能验证码提取**：自动识别 4~8 位数字验证码，一键复制。
- **内置纯 Rust HTTPS 多渠道转发**：支持 **飞书机器人、Bark、Telegram Bot、企业微信、钉钉、PushPlus、自定义 Webhook**，内置一键测试推送。

### 5. Wi-Fi 6 热点、Wi-Fi 中继（STA+AP）与系统工具
- **Wi-Fi 中继（并发 `wlan0-vxd`）**：
  - 支持扫描附近 2.4GHz Wi-Fi（支持中文/特殊字符 SSID 自动解码，空闲时不常驻 `wpa_supplicant` 零内存占用、不中断本机 `wlan0` 热点）。
  - 一键连接上级 Wi-Fi（自动派生合法 MAC、`wpa_supplicant` + `udhcpc` 获取 IP + `iptables` NAT 转发），支持 **「优先走 Wi-Fi 中继上网」**（默认路由切到 `wlan0-vxd`、蜂窝 `wan1` 退为 metric 20 自动热备，**支持零蜂窝流量跑 VoWiFi**）。
  - 内置 `192.168.0.x` 同网段冲突提醒、配置持久化与开机自动重连、一键断开恢复蜂窝路由。
- **AIC8800 Wi-Fi 6 热点管理**：开关、SSID、密码、WPA2/开放、信道、最大人数、隐藏 SSID、802.11ax 开关及实时 DHCP/ARP 客户端列表。
- 实时读取 `UPM6910` 电池电量/电压、24MB RAM + zram 内存占用。
- 内置 **AT 调试控制台** 与设备重启，完全替代第三方 `:9090` 的 `atweb`（并兼容原厂后台 `:9090/at.html` 跳转入口）。

---

## 一键安装到 ZTE U10S

> **前置条件**：ZTE U10S（`ZX297520V3` 平台）已开启 USB ADB，插上电脑即可安装。  
> 程序安全写入 `/zfota`（UBIFS 分区，约 26MB 空闲，绝不触发 JFFS2 写入 OOM），开机自启写入 `/etc/rc`（自动备份原文件至 `/zfota/etc-rc.bak`）。

### macOS / Linux

```bash
curl -fsSL https://raw.githubusercontent.com/atopos31/simctl/main/scripts/install-u10s.sh | bash
```

可选环境变量：
- `SIMCTL_PORT=8088` — 保留原 `:9090`，将 SimCtl 部署在 `:8088`（默认 `9090`，会自动接管原厂「高级设置」入口 `/at.html`）
- `SIMCTL_AUTOSTART=0` — 仅安装并运行，不修改 `/etc/rc`

### Windows（PowerShell）

```powershell
irm https://raw.githubusercontent.com/atopos31/simctl/main/scripts/install-u10s.ps1 | iex
```

安装完成后，浏览器打开 **`http://192.168.0.1:9090`** 即可使用。

### 手动下载 Release 安装

前往 [GitHub Releases](https://github.com/atopos31/simctl/releases) 下载 `simctl-arm-musleabi`、`u10s-ims-arm-musleabi` 和 `start-simctl.sh`：

```sh
adb push simctl-arm-musleabi /zfota/simctl
adb push u10s-ims-arm-musleabi /zfota/u10s-ims
adb push start-simctl.sh /zfota/start-simctl.sh
adb shell 'chmod +x /zfota/simctl /zfota/u10s-ims /zfota/start-simctl.sh'
adb shell '/zfota/start-simctl.sh </dev/null >/tmp/simctl-boot.log 2>&1 &'
```

---

## 本地 Demo 模式预览（macOS / Linux）

无需连接 U10S 硬件，可在电脑本地体验全部页面与交互：

```bash
cargo run -- --demo --listen 127.0.0.1:9090
# 浏览器打开 http://127.0.0.1:9090
```

---

## 针对 ZTE U10S 的底层适配细节

1. **纯软浮点 ARM（无 VFP/NEON）**：U10S 的 Cortex-A53 在 32 位模式下关闭了 VFP，CI 使用 `arm-unknown-linux-musleabi` + `rust-lld` 静态构建，并用 `readelf -A` 强制校验零 VFP 指令。
2. **Linux 3.4.110 `getrandom(384)` 兼容**：U10S 魔改内核对 syscall `384` 返回 `0` 而非 `-ENOSYS`，通过 `--wrap=syscall` 自动转换 `ENOSYS` 回退 `/dev/urandom`，确保 Rust `std` 与 `rustls` TLS 稳定工作。
3. **`zx29_rpmsg` 通道独占与长帧**：`simctl` 使用 `/dev/rpm2`、`u10s-ims` 使用 `/dev/rpm1` 物理隔离互不抢占；采用 4096B 读缓冲避免 512B 截断长 `AT+CSIM` eUICC 响应，并对 STK Refresh 期间的瞬时 `EPERM`/busy 自动重试。

## 目录结构

- [`src/euicc/`](src/euicc) — 纯 Rust GSMA SGP.22 LPA（`der`、`apdu`、`es10`、`es9p`）
- [`src/at.rs`](src/at.rs) — 带会话锁与退避重试的 `/dev/rpm*` AT 驱动
- [`src/system.rs`](src/system.rs) — 运营商扫描切换、LTE 锁频、APN、DNS、实时网速与电池遥测
- [`src/sms.rs`](src/sms.rs) — 统一短信收发、验证码提取、PDU 编码、SysV `0x1009` 热恢复
- [`src/notify.rs`](src/notify.rs) — 纯 Rust HTTPS 多渠道短信转发
- [`src/wifi.rs`](src/wifi.rs) — `nv` + `hostapd.conf` + `udhcpd.leases` Wi-Fi 6 热点与 `wlan0-vxd` 中继管理
- [`src/ims.rs`](src/ims.rs) — `u10s-ims` VoLTE/VoWiFi 生命周期管理
- [`web/index.html`](web/index.html) — 单文件内嵌 SimAdmin 风格无滚动条侧栏 Web App
- [`ims-engine/`](ims-engine) — 纯 C 双模 VoLTE + VoWiFi 引擎源码
- [`scripts/`](scripts) — 一键安装与开机启动脚本（`install-u10s.sh`、`install-u10s.ps1`、`start-simctl.sh`）
