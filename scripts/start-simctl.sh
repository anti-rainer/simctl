#!/bin/sh
# SimCtl + u10s-ims startup script for ZTE U10S / F32 Pro (/zfota/start-simctl.sh)
# F32 Pro mounts /tmp noexec; runtime scripts live on /mnt/userdata instead.
trap '' HUP

PORT="${SIMCTL_PORT:-8088}"
AT_DEV="${SIMCTL_AT:-/dev/rpm2}"
IMS_AT="${SIMCTL_IMS_AT:-/dev/rpm1}"

# Wait briefly on cold boot until modem rpmsg channels & network are initialized
# Note: BusyBox ash on ZTE U10S disables $((arith)) math expansion, so use a static loop.
if [ "${SIMCTL_NOW:-0}" != "1" ]; then
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
        [ -c "$AT_DEV" ] && break
        sleep 1
    done
    sleep 6
fi

mkdir -p /mnt/userdata 2>/dev/null || true
# Clients behind the AP must be able to forward through wlan0-vxd (F32 Pro starts with 0)
echo 1 > /proc/sys/net/ipv4/ip_forward 2>/dev/null || true

# Safe TCP buffer tuning for 24MB RAM + international roaming latency
echo 524288 > /proc/sys/net/core/rmem_max 2>/dev/null || true
echo 524288 > /proc/sys/net/core/wmem_max 2>/dev/null || true
echo "4096 131072 524288" > /proc/sys/net/ipv4/tcp_rmem 2>/dev/null || true
echo "4096 65536 524288" > /proc/sys/net/ipv4/tcp_wmem 2>/dev/null || true

# Stop any stale instances
for p in $(ps | awk '/\/zfota\/simctl/{print $1}'); do kill "$p" 2>/dev/null || true; done
for p in $(ps | awk '/\/zfota\/u10s-ims|\/zfota\/u10s-vowifi/{print $1}'); do kill "$p" 2>/dev/null || true; done
sleep 1

# Start SimCtl Rust Axum console (self-daemonizes with fork+setsid)
if [ -x /zfota/simctl ]; then
    /zfota/simctl --listen "0.0.0.0:${PORT}" --at "$AT_DEV" --ims-at "$IMS_AT" --ims-bin /zfota/u10s-ims --daemon </dev/null >/tmp/simctl.log 2>&1
fi

# Start pure-software VoLTE/VoWiFi IMS engine unless disabled in /mnt/userdata/simctl_ims.json
IMS_MODE="auto"
if [ -f /mnt/userdata/simctl_ims.json ]; then
    if grep -q '"mode"[[:space:]]*:[[:space:]]*"off"' /mnt/userdata/simctl_ims.json; then
        IMS_MODE="off"
    elif grep -q '"mode"[[:space:]]*:[[:space:]]*"volte"' /mnt/userdata/simctl_ims.json; then
        IMS_MODE="volte"
    elif grep -q '"mode"[[:space:]]*:[[:space:]]*"vowifi"' /mnt/userdata/simctl_ims.json; then
        IMS_MODE="vowifi"
    fi
fi

if [ "$IMS_MODE" != "off" ] && [ -x /zfota/u10s-ims ]; then
    [ "${SIMCTL_NOW:-0}" = "1" ] || sleep 4
    /zfota/u10s-ims --mode "$IMS_MODE" --at "$IMS_AT" --apn ims --cid 2 --iface wan2 \
        --log /mnt/userdata/vowifi_sms.log --call-log /mnt/userdata/simctl_calls.log \
        --status /tmp/vowifi_status.json --outbox /tmp/u10s-ims.outbox --daemon \
        </dev/null >/tmp/u10s-ims.log 2>&1
fi
