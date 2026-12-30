# SimCtl

[English](README.md) | **简体中文**

面向 **24MB 内存 ZTE U10S / F32 Pro（`ZX297520V3`）** 随身 4G Wi-Fi 的单机管理控制台：**Rust + Axum**，集成 eSIM（GSMA SGP.22）、蜂窝网络、短信中心、通话中心、代理中心、通知中心与**纯软件 VoLTE / VoWiFi**。

> 中兴微设备只走单机路线（无 USB HUB 扩展、内存极小），面板与本地代理默认仅用于局域网，请勿直接暴露公网。

- **极致轻量**：`simctl`（Rust + Axum 单线程静态二进制）约 **1.8 MB**，实机常驻 **`~980 KB`**；纯 C 双模 VoLTE/VoWiFi 引擎 `u10s-ims` 约 **154 KB**，常驻 **`~190 KB`**。
- **零外部运行依赖**：无需 OpenSSL、Node/Python 或内核 XFRM/IPsec 模块，纯静态文件放入 `/zfota` 即可运行。
- **侧栏 Web 面板**：深浅主题、顶栏一键隐私脱敏（ICCID / EID / IMSI / IMEI / 手机号 / IP / MAC）。

---

## 核心功能

### 1. eSIM 管理（纯 Rust GSMA SGP.22 LPA）
- 读取 eUICC 信息（EID、SGP.22 版本、固件版本、剩余 NVRAM、默认 SM-DP+）。
- **一键热切卡**：支持 ISO-7816 `SW=91XX`（`910B` STK Refresh），切卡后自动停旧卡 IMS、清 `wan2`，驻网后热恢复原厂短信并按新卡 IMSI 重启 VoLTE/VoWiFi。
- **待处理通知**：单条上报、**一键上报全部**（TLS/网络抖动自动重试 1 次），停服 SM-DP+ 可**仅移除**。
- 停用 / 删除 / 备注名修改，以及纯 Rust HTTPS 在线写卡（`LPA:1$<SM-DP+>$<MatchingID>`）。

### 2. 蜂窝网络与运营商管理
- 运营商中文名与 PLMN、信号强度（RSRP / RSRQ）、TAC / Cell ID、漫游状态、`wan1` 实时网速与累计流量。
- `AT+COPS=?` 扫描与一键切网（自动 / 移动 `46000` / 联通 `46001` / 电信 `46011`）。
- `AT+ZLTEBAND` 可视化锁频与快捷预设、主数据 APN、上游 DNS 热配置。
- 蜂窝数据开关、飞行模式、重启基带、TCP 512KB 缓冲调优。

### 3. 纯软件蜂窝 VoLTE + VoWiFi（`ims-engine/`）
- 纯 C 引擎在用户态独立激活 `cid=2`（`APN=ims`）`wan2` IPv6 专网，通过 `SOCK_RAW IPPROTO_ESP` 实现 3GPP Gm IPsec + USIM AKA 鉴权，并支持自动回退 **VoWiFi（IKEv2 + EAP-AKA + ePDG）**。
- **运营商配置仓库**：接入 `anti-rainer/ios-carrier-profiles`，按 PLMN 读取 selector 与 carrier bundle，解析 IMS APN、ePDG 与 MNC 宽度；下载优先走 GitHub 加速域名，失败回退主站，并保留本地缓存。设备无 RTC 导致系统时间无效时，会用 HTTP `Date` 头校准时间后再建立 HTTPS 连接。
- 控制中心以胶囊按钮切换「自动 / VoLTE / VoWiFi / 关闭」，点击即应用；ePDG、APN、PDN 不再手填或展示。
- **E911 地址登记**：从运营商 bundle 读取 entitlement 服务器并决定按钮显隐（仅 AT&T/Cricket/FirstNet/GCI 等匹配运营商显示）。点击 E911 按钮后通过 EAP-AKA（AT+CSIM）向运营商 NSDS 服务查询线路地址状态，返回待登记时在弹窗内以同源代理加载运营商地址页面并注入控制器桥接，提交后自动重新检查并显示已登记状态；运营商地址页面拉取先直连，直连失败或返回 403/407/451 时再回退「代理中心」的默认 HTTP/SOCKS5 代理。
- **设备模式持久化**：飞行模式/蜂窝数据选择写入 `/mnt/userdata/simctl_device.json` 并在开机后回放；`auto` 模式下飞行模式强制使用 VoWiFi，不尝试 VoLTE。
- 长短信（UDH）自动拼接、`RP-ACK` 规范签收、网页主动发送 VoLTE/VoWiFi 短信。
- 来电写入 `--call-log` 通话记录；设备无音频通路时自动回 `486 Busy Here` 并记录未接来电。引擎不再自带 Webhook，统一由通知中心发送。

### 4. 短信中心、通话中心、代理中心与通知中心
- **短信中心**：按号码聚合会话（未读数、搜索、软删除会话/单条、清空），对话详情与验证码一键复制；发送支持自动优先 IMS 通道或基带 `AT+CMGS` GSM-7/中文 UCS-2 PDU，支持原厂 `zte_mifi` 短信服务热恢复（SysV IPC `0x1009`）。
- **通话中心**：展示 IMS 引擎写入的来电记录（未接 / 已拦截 / 已接听 / 已拨），支持删除、清空与一键跳转发短信。
- **代理中心（对齐 celmux 形态）**：节点协议覆盖 SOCKS5、HTTP CONNECT、Trojan、VLESS（含 REALITY / Vision）、VMess、Shadowsocks（含 2022）、AnyTLS；支持 `vless://`、`vmess://`、`trojan://`、`ss://`、`socks5://` 分享链接解析，机场订阅拉取（YAML/Base64/明文节点列表、流量与到期信息、按 `subscription-userinfo` 解析配额），节点 TCP + SOCKS5 UDP ASSOCIATE 探测与延迟测试，按国家代码配置出站规则，并可显式指定 VoWiFi 出站代理。VoWiFi 隧道通过本地 UDP 中继把 IKE/ESP 数据报经所选节点发出（`ims-engine` 新增 `--ike-relay`/`--esp-relay`），未指定时直连。本地 LAN 出站代理保留原有实现。
- **通知中心**：飞书、Bark、Telegram、企业微信、钉钉、PushPlus、Webhook 多渠道路由；每渠道独立配置事件订阅、标题前缀、代理与证书校验，支持一键测试和最近投递记录。

### 5. Wi-Fi 6 热点、Wi-Fi 中继（STA+AP）与系统工具
- **Wi-Fi 中继（并发 `wlan0-vxd`）**：扫描附近 2.4GHz Wi-Fi（UTF-8 SSID 解码）、一键连接（自动派生 MAC、`wpa_supplicant` + `udhcpc` + `iptables` NAT）、可优先走 Wi-Fi 中继上网（蜂窝 `wan1` metric 20 热备），支持配置持久化与开机自动重连。
- **F32 Pro 兼容修复**：`udhcpc` 钩子改放 `/mnt/userdata`（F32 Pro 的 `/tmp` 是 `noexec`）、启动脚本打开 `ip_forward`、连接前轮询等待 `wlan0-vxd` 就绪，解决冷启动中继失败与「连上无网」问题；中继 DHCP 的备用 DNS 固定为 `223.5.5.5`。
- **AIC8800 Wi-Fi 6 热点**：开关、SSID / 密码、WPA2/开放、信道、最大人数、隐藏 SSID、802.11ax 与实时客户端列表；自动信道（channel=0）限制在 1-11。F32 Pro 的 AIC8800 只有一个信道上下文，且 STA 扫描/关联会停止 AP 信标：中继连接后会自动把热点切到 STA 同信道并重启 hostapd 恢复信标，扫描/断开后也会重新拉起热点；simctl 启动后还有 AP watchdog，每 10 秒检查 hostapd 是否存活及信道是否与已连接的 STA 一致，开机 STA 自动关联导致 hostapd 退出时会自动重启。
- `UPM6910` 电池遥测（无电池机型自动忽略）、RAM + zram 监控、AT 调试控制台与设备重启。

---

## 一键安装到 ZTE U10S / F32 Pro

> **前置条件**：设备已开启 USB ADB。程序写入 `/zfota`（UBIFS，约 26MB 空闲），自启写入 `/etc/rc`（原文件备份到 `/zfota/etc-rc.bak`）。

### macOS / Linux

```bash
curl -fsSL https://raw.githubusercontent.com/anti-rainer/simctl/main/scripts/install-u10s.sh | bash
```

可选环境变量：
- `SIMCTL_PORT=8088` — 默认 `8088`，保留原厂 `:9090 atweb`，两者共存不互相干扰
- `SIMCTL_AUTOSTART=0` — 仅安装并运行，不修改 `/etc/rc`

### Windows（PowerShell）

```powershell
irm https://raw.githubusercontent.com/anti-rainer/simctl/main/scripts/install-u10s.ps1 | iex
```

安装完成后，浏览器打开 **`http://192.168.0.1:8088`**。

### 手动安装

前往 [GitHub Releases](https://github.com/anti-rainer/simctl/releases) 下载 `simctl-arm-musleabi`、`u10s-ims-arm-musleabi` 与 `start-simctl.sh`：

```sh
adb push simctl-arm-musleabi /zfota/simctl
adb push u10s-ims-arm-musleabi /zfota/u10s-ims
adb push start-simctl.sh /zfota/start-simctl.sh
adb shell 'chmod +x /zfota/simctl /zfota/u10s-ims /zfota/start-simctl.sh'
adb shell '/zfota/start-simctl.sh </dev/null >/tmp/simctl-boot.log 2>&1 &'
```

---

## 本地 Demo 模式

```bash
cargo run -- --demo --listen 127.0.0.1:9090
# 浏览器打开 http://127.0.0.1:9090
```

---

## 针对 ZTE U10S / F32 Pro 的底层适配细节

1. **纯软浮点 ARM（无 VFP/NEON）**：构建使用 `arm-unknown-linux-musleabi` + `rust-lld` 静态链接，CI 校验零 VFP 指令。
2. **Linux 3.4.110 `getrandom(384)` 兼容**：魔改内核对 syscall `384` 返回 `0` 而非 `-ENOSYS`，通过 `--wrap=syscall` 回退 `/dev/urandom`。
3. **rpmsg 通道独占**：`simctl` 用 `/dev/rpm2`、`u10s-ims` 用 `/dev/rpm1`，4096B 读缓冲避免长 `AT+CSIM` 被截断，并对 STK Refresh 期间 `EPERM`/busy 重试。
4. **F32 Pro 差异**：`/tmp` 为 `noexec`，运行时脚本写 `/mnt/userdata`；`wlan0-vxd` 冷启动需等待驱动就绪；`ip_forward` 默认 0 需启动时打开。

## 目录结构

- [`src/euicc/`](src/euicc) — 纯 Rust GSMA SGP.22 LPA（`der`、`apdu`、`es10`、`es9p`）
- [`src/at.rs`](src/at.rs) — 带会话锁与退避重试的 `/dev/rpm*` AT 驱动
- [`src/system.rs`](src/system.rs) — 运营商、锁频、APN、DNS、流量与电池遥测
- [`src/sms.rs`](src/sms.rs) — 短信中心存储、会话聚合、未读/软删、OTP、PDU 与 SysV `0x1009` 热恢复
- [`src/calls.rs`](src/calls.rs) — 通话中心来电记录解析与删除状态
- [`src/proxy.rs`](src/proxy.rs) — 代理节点/订阅/国家规则配置、校验与 LAN 本地出站代理
- [`src/subscription.rs`](src/subscription.rs) — 机场订阅与分享链接解析（多协议、YAML/Base64、流量解析）
- [`src/egress.rs`](src/egress.rs) — 多协议出站封装、TCP + UDP 探测与 VoWiFi 本地 UDP 中继
- [`vendor/celmux-egress/`](vendor/celmux-egress) — 自 celmux 引入的协议实现（固定使用 getrandom 0.2 以适配 U10S 内核 syscall 384）
- [`src/notify.rs`](src/notify.rs) — 通知中心多渠道分发、代理选择与投递状态
- [`src/carrier.rs`](src/carrier.rs) — 运营商配置仓库（加速域名下载、selector/bundle 解析、缓存与时间校准）
- [`src/e911.rs`](src/e911.rs) — E911/entitlement 能力判定（运营商匹配与按钮显隐）
- [`src/e911/nsds.rs`](src/e911/nsds.rs) — AT&T/GCI NSDS 两轮 EAP-AKA 地址查询与页面令牌获取
- [`src/e911/portal.rs`](src/e911/portal.rs) — 运营商地址页面同源代理与 JS 控制器桥接
- [`src/device_state.rs`](src/device_state.rs) — 飞行模式/蜂窝数据持久化与 auto 模式下的 VoWiFi 选择
- [`src/ims.rs`](src/ims.rs) — `u10s-ims` VoLTE/VoWiFi 生命周期管理（注入解析后的 MCC/MNC/APN/ePDG）
- [`src/wifi.rs`](src/wifi.rs) — Wi-Fi 6 热点与 `wlan0-vxd` 中继（含 F32 Pro 修复）
- [`web/index.html`](web/index.html) — 单文件侧栏 Web App（仪表盘 / eSIM / 蜂窝 / IMS / Wi-Fi / 短信中心 / 通话中心 / 代理中心 / 通知中心 / 系统工具）
- [`ims-engine/`](ims-engine) — 纯 C 双模 VoLTE + VoWiFi 引擎源码
- [`scripts/`](scripts) — 一键安装与开机启动脚本（`install-u10s.sh`、`install-u10s.ps1`、`start-simctl.sh`）