#!/usr/bin/env bash
# One-click ADB installer for SimCtl + u10s-ims on ZTE U10S / F32 Pro (macOS / Linux)
set -euo pipefail

REPO="${SIMCTL_REPO:-anti-rainer/simctl}"
VERSION="${SIMCTL_VERSION:-latest}"
PORT="${SIMCTL_PORT:-8088}"
ENABLE_AUTOSTART="${SIMCTL_AUTOSTART:-1}"
ADB_SERIAL="${ADB_SERIAL:-}"

ADB=(adb)
if [[ -n "$ADB_SERIAL" ]]; then
  ADB=(adb -s "$ADB_SERIAL")
fi

echo "==> Checking ADB connection to ZTE U10S..."
"${ADB[@]}" get-state >/dev/null

TMPDIR_DL="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_DL"' EXIT

if [[ "$VERSION" == "latest" ]]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi

echo "==> Downloading SimCtl binaries (${VERSION}) from ${REPO}..."
curl -fL "${BASE_URL}/simctl-arm-musleabi" -o "${TMPDIR_DL}/simctl"
curl -fL "${BASE_URL}/u10s-ims-arm-musleabi" -o "${TMPDIR_DL}/u10s-ims"
curl -fL "${BASE_URL}/start-simctl.sh" -o "${TMPDIR_DL}/start-simctl.sh"

echo "==> Pushing binaries to /zfota (UBIFS, safe for 24MB RAM)..."
"${ADB[@]}" shell 'for p in $(ps | awk "/\/zfota\/simctl|\/zfota\/u10s-ims|\/zfota\/u10s-vowifi/{print \$1}"); do kill "$p" 2>/dev/null || true; done; sleep 1'
"${ADB[@]}" push "${TMPDIR_DL}/simctl" /zfota/simctl
"${ADB[@]}" push "${TMPDIR_DL}/u10s-ims" /zfota/u10s-ims
"${ADB[@]}" push "${TMPDIR_DL}/start-simctl.sh" /zfota/start-simctl.sh
"${ADB[@]}" shell 'chmod +x /zfota/simctl /zfota/u10s-ims /zfota/start-simctl.sh'

if [[ "$ENABLE_AUTOSTART" == "1" ]]; then
  echo "==> Enabling boot autostart in /etc/rc (port ${PORT})..."
  "${ADB[@]}" shell "mount -o remount,rw / && ([ -f /zfota/etc-rc.bak ] || cp /etc/rc /zfota/etc-rc.bak)"
  if [[ "$PORT" == "9090" ]]; then
    "${ADB[@]}" shell 'for p in $(ps | awk "/\/sbin\/atweb/{print \$1}"); do kill "$p" 2>/dev/null || true; done'
    "${ADB[@]}" shell 'grep -v "^/sbin/atweb" /etc/rc > /tmp/rc.new && cat /tmp/rc.new > /etc/rc && rm -f /tmp/rc.new'
  fi
  "${ADB[@]}" shell "grep -q '/zfota/start-simctl.sh' /etc/rc || printf '\n# SimCtl + pure-software VoLTE/VoWiFi\nSIMCTL_PORT=%s /zfota/start-simctl.sh &\n' '${PORT}' >> /etc/rc"
  "${ADB[@]}" shell 'sync && mount -o remount,ro /'
fi

echo "==> Starting SimCtl + u10s-ims..."
"${ADB[@]}" shell "SIMCTL_PORT=${PORT} SIMCTL_NOW=1 /zfota/start-simctl.sh"
sleep 2
"${ADB[@]}" shell 'cat /tmp/simctl.log 2>/dev/null || true'

echo ""
echo "Done! Open http://192.168.0.1:${PORT} in your browser."
