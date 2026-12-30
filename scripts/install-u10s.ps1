# One-click ADB installer for SimCtl + u10s-ims on ZTE U10S / F32 Pro (Windows PowerShell)
param(
    [string]$Version = "latest",
    [int]$Port = 8088,
    [switch]$NoAutostart
)

$ErrorActionPreference = "Stop"
$Repo = "anti-rainer/simctl"
$BaseUrl = if ($Version -eq "latest") {
    "https://github.com/$Repo/releases/latest/download"
} else {
    "https://github.com/$Repo/releases/download/$Version"
}

Write-Host "==> Checking ADB connection to ZTE U10S..."
adb get-state | Out-Null

$Tmp = Join-Path $env:TEMP ("simctl-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $Tmp | Out-Null

try {
    Write-Host "==> Downloading SimCtl binaries ($Version)..."
    Invoke-WebRequest -Uri "$BaseUrl/simctl-arm-musleabi" -OutFile "$Tmp\simctl"
    Invoke-WebRequest -Uri "$BaseUrl/u10s-ims-arm-musleabi" -OutFile "$Tmp\u10s-ims"
    Invoke-WebRequest -Uri "$BaseUrl/start-simctl.sh" -OutFile "$Tmp\start-simctl.sh"

    Write-Host "==> Pushing binaries to /zfota (UBIFS)..."
    adb shell 'for p in $(ps | awk "/\/zfota\/simctl|\/zfota\/u10s-ims|\/zfota\/u10s-vowifi/{print \$1}"); do kill "$p" 2>/dev/null || true; done; sleep 1'
    adb push "$Tmp\simctl" /zfota/simctl
    adb push "$Tmp\u10s-ims" /zfota/u10s-ims
    adb push "$Tmp\start-simctl.sh" /zfota/start-simctl.sh
    adb shell "chmod +x /zfota/simctl /zfota/u10s-ims /zfota/start-simctl.sh"

    if (-not $NoAutostart) {
        Write-Host "==> Enabling boot autostart in /etc/rc (port $Port)..."
        adb shell 'mount -o remount,rw / && ([ -f /zfota/etc-rc.bak ] || cp /etc/rc /zfota/etc-rc.bak)'
        if ($Port -eq 9090) {
            adb shell 'for p in $(ps | awk "/\/sbin\/atweb/{print \$1}"); do kill "$p" 2>/dev/null || true; done'
            adb shell 'grep -v "^/sbin/atweb" /etc/rc > /tmp/rc.new && cat /tmp/rc.new > /etc/rc && rm -f /tmp/rc.new'
        }
        adb shell "grep -q '/zfota/start-simctl.sh' /etc/rc || printf '\n# SimCtl + pure-software VoLTE/VoWiFi\nSIMCTL_PORT=$Port /zfota/start-simctl.sh &\n' >> /etc/rc"
        adb shell 'sync && mount -o remount,ro /'
    }

    Write-Host "==> Starting SimCtl + u10s-ims..."
    adb shell "SIMCTL_PORT=$Port SIMCTL_NOW=1 /zfota/start-simctl.sh"
    Start-Sleep -Seconds 2
    adb shell "cat /tmp/simctl.log 2>/dev/null || true"
    Write-Host "`nDone! Open http://192.168.0.1:$Port in your browser."
} finally {
    Remove-Item -Recurse -Force $Tmp -ErrorAction SilentlyContinue
}
