# AI-Net-Guard regression test: default auto system proxy port/override detection
# and detour-aware multi-hop Xray / sing-box outbound endpoint extraction.
# Pure ASCII script. Runs without Administrator privileges against temp sandbox dirs.

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$libCommon = Join-Path $repoRoot 'scripts\lib-guard-common.ps1'
if (-not (Test-Path -LiteralPath $libCommon)) {
    throw ('missing scripts\lib-guard-common.ps1: ' + $libCommon)
}
. $libCommon

$script:passed = 0
$script:failed = 0

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if ($Condition) {
        $script:passed++
    }
    else {
        $script:failed++
        Write-Host ('[FAIL] ' + $Message) -ForegroundColor Red
    }
}

function Assert-Eq {
    param($Actual, $Expected, [string]$Message)
    if ($Actual -eq $Expected) {
        $script:passed++
    }
    else {
        $script:failed++
        Write-Host ('[FAIL] ' + $Message + ' (expected=' + [string]$Expected + ', actual=' + [string]$Actual + ')') -ForegroundColor Red
    }
}

$tmpRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('ai-guard-sp-test-' + $PID + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $tmpRoot -Force | Out-Null

try {
    # ------------------------------------------------------------------ 1. Local proxy port detection
    Assert-Eq (Get-GuardV2rayNLocalProxyPort -V2rayNRoot '') 10808 'empty V2rayNRoot falls back to 10808'
    Assert-Eq (Get-GuardV2rayNLocalProxyPort -V2rayNRoot (Join-Path $tmpRoot 'missing')) 10808 'missing V2rayNRoot falls back to 10808'

    $v7Dir = Join-Path $tmpRoot 'v7-mixed'
    New-Item -ItemType Directory -Path (Join-Path $v7Dir 'binConfigs') -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $v7Dir 'guiConfigs') -Force | Out-Null
    @'
{
  "inbounds": [
    { "tag": "socks", "protocol": "mixed", "listen": "127.0.0.1", "port": 10808 },
    { "tag": "tun", "protocol": "tun" }
  ]
}
'@ | Set-Content -LiteralPath (Join-Path $v7Dir 'binConfigs\config.json') -Encoding ASCII
    Assert-Eq (Get-GuardV2rayNLocalProxyPort -V2rayNRoot $v7Dir) 10808 'v2rayN v7 Xray mixed inbound detects 10808'

    $v6Dir = Join-Path $tmpRoot 'v6-http'
    New-Item -ItemType Directory -Path (Join-Path $v6Dir 'binConfigs') -Force | Out-Null
    @'
{
  "inbounds": [
    { "tag": "socks", "protocol": "socks", "listen": "127.0.0.1", "port": 10808 },
    { "tag": "http", "protocol": "http", "listen": "127.0.0.1", "port": 10809 }
  ]
}
'@ | Set-Content -LiteralPath (Join-Path $v6Dir 'binConfigs\config.json') -Encoding ASCII
    Assert-Eq (Get-GuardV2rayNLocalProxyPort -V2rayNRoot $v6Dir) 10809 'legacy v2rayN v6 explicit http inbound prefers 10809'

    $sbDir = Join-Path $tmpRoot 'sb-mixed'
    New-Item -ItemType Directory -Path (Join-Path $sbDir 'binConfigs') -Force | Out-Null
    @'
{
  "inbounds": [
    { "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 20808 }
  ]
}
'@ | Set-Content -LiteralPath (Join-Path $sbDir 'binConfigs\config.json') -Encoding ASCII
    Assert-Eq (Get-GuardV2rayNLocalProxyPort -V2rayNRoot $sbDir) 20808 'sing-box mixed inbound detects listen_port 20808'

    $guiOnlyDir = Join-Path $tmpRoot 'gui-only'
    New-Item -ItemType Directory -Path (Join-Path $guiOnlyDir 'guiConfigs') -Force | Out-Null
    @'
{
  "Inbound": [
    { "LocalPort": 10810, "Protocol": "socks" }
  ],
  "SystemProxyItem": {
    "SysProxyType": 1,
    "SystemProxyExceptions": "localhost;127.*;192.168.*",
    "NotProxyLocalAddress": true
  }
}
'@ | Set-Content -LiteralPath (Join-Path $guiOnlyDir 'guiConfigs\guiNConfig.json') -Encoding ASCII
    Assert-Eq (Get-GuardV2rayNLocalProxyPort -V2rayNRoot $guiOnlyDir) 10810 'guiNConfig Inbound array fallback detects 10810'
    Assert-Eq (Get-GuardV2rayNProxyOverride -V2rayNRoot $guiOnlyDir) '<local>;localhost;127.*;192.168.*' 'ProxyOverride prepends <local>; when NotProxyLocalAddress is true'

    $guiNoLocalDir = Join-Path $tmpRoot 'gui-nolocal'
    New-Item -ItemType Directory -Path (Join-Path $guiNoLocalDir 'guiConfigs') -Force | Out-Null
    @'
{
  "Inbound": { "LocalPort": 10811, "Protocol": "http" },
  "SystemProxyItem": {
    "SystemProxyExceptions": "localhost;10.*",
    "NotProxyLocalAddress": false
  }
}
'@ | Set-Content -LiteralPath (Join-Path $guiNoLocalDir 'guiConfigs\guiNConfig.json') -Encoding ASCII
    Assert-Eq (Get-GuardV2rayNLocalProxyPort -V2rayNRoot $guiNoLocalDir) 10811 'guiNConfig single Inbound object detects 10811'
    Assert-Eq (Get-GuardV2rayNProxyOverride -V2rayNRoot $guiNoLocalDir) 'localhost;10.*' 'ProxyOverride omits <local>; when NotProxyLocalAddress is false'

    # ------------------------------------------------------------------ 2. Xray chained & multi-hop outbound extraction
    $xrayChainCfg = @'
{
  "outbounds": [
    {
      "tag": "proxy",
      "protocol": "http",
      "settings": { "address": "198.51.100.10", "port": 44445 },
      "streamSettings": { "sockopt": { "dialerProxy": "entry-vps" } }
    },
    {
      "tag": "entry-vps",
      "protocol": "vless",
      "settings": { "address": "203.0.113.20", "port": 443 },
      "streamSettings": { "network": "raw", "security": "reality" }
    },
    { "tag": "direct", "protocol": "freedom" },
    { "tag": "block", "protocol": "blackhole" }
  ]
}
'@ | ConvertFrom-Json
    $epChain = Get-GuardProxyConfigEndpoints -Cfg $xrayChainCfg
    Assert-True ($null -ne $epChain) 'Xray dialerProxy chain parses non-null'
    Assert-Eq $epChain.CoreType 'xray' 'Xray chain CoreType is xray'
    Assert-Eq ($epChain.Addresses -join ',') '203.0.113.20' 'Xray dialerProxy chain selects entry VPS only, not tunneled landing HTTP proxy'
    Assert-Eq ($epChain.TcpPorts -join ',') '443' 'Xray dialerProxy chain selects entry port 443 only'

    $xrayLegacyChainCfg = @'
{
  "outbounds": [
    {
      "tag": "proxy",
      "protocol": "socks",
      "settings": { "servers": [{ "address": "198.51.100.11", "port": 1080 }] },
      "proxySettings": { "tag": "hop-1" }
    },
    {
      "tag": "hop-1",
      "protocol": "vmess",
      "settings": { "vnext": [{ "address": "203.0.113.21", "port": 8443 }] },
      "streamSettings": { "network": "ws" }
    }
  ]
}
'@ | ConvertFrom-Json
    $epLegacyChain = Get-GuardProxyConfigEndpoints -Cfg $xrayLegacyChainCfg
    Assert-Eq ($epLegacyChain.Addresses -join ',') '203.0.113.21' 'Xray legacy proxySettings.tag chain selects entry hop only'
    Assert-Eq ($epLegacyChain.TcpPorts -join ',') '8443' 'Xray legacy proxySettings.tag chain selects entry port 8443'

    $xrayFragmentCfg = @'
{
  "outbounds": [
    {
      "tag": "proxy",
      "protocol": "vless",
      "settings": { "address": "203.0.113.22", "port": 443 },
      "streamSettings": { "network": "raw", "sockopt": { "dialerProxy": "fragment" } }
    },
    { "tag": "fragment", "protocol": "freedom" }
  ]
}
'@ | ConvertFrom-Json
    $epFrag = Get-GuardProxyConfigEndpoints -Cfg $xrayFragmentCfg
    Assert-Eq ($epFrag.Addresses -join ',') '203.0.113.22' 'Xray dialerProxy pointing to freedom fragment keeps direct proxy outbound'

    $xrayBalancerCfg = @'
{
  "outbounds": [
    {
      "tag": "node-a",
      "protocol": "vless",
      "settings": { "address": "203.0.113.30", "port": 443 },
      "streamSettings": { "network": "raw" }
    },
    {
      "tag": "node-b",
      "protocol": "trojan",
      "settings": { "servers": [{ "address": "203.0.113.31", "port": 8443 }] },
      "streamSettings": { "network": "tcp" }
    },
    {
      "tag": "local-socks",
      "protocol": "socks",
      "settings": { "servers": [{ "address": "127.0.0.1", "port": 10808 }] }
    }
  ]
}
'@ | ConvertFrom-Json
    $epBal = Get-GuardProxyConfigEndpoints -Cfg $xrayBalancerCfg
    Assert-Eq (($epBal.Addresses | Sort-Object) -join ',') '203.0.113.30,203.0.113.31' 'Xray multi-node balancer keeps all non-loopback direct outbounds'
    Assert-Eq (($epBal.TcpPorts | Sort-Object) -join ',') '443,8443' 'Xray multi-node balancer keeps all entry ports'

    # ------------------------------------------------------------------ 3. sing-box detour chain & Hysteria2 port hopping
    $sbChainCfg = @'
{
  "outbounds": [
    {
      "type": "http",
      "tag": "landing",
      "server": "198.51.100.50",
      "server_port": 44445,
      "detour": "entry-hy2"
    },
    {
      "type": "hysteria2",
      "tag": "entry-hy2",
      "server": "192.0.2.40",
      "server_port": 25000,
      "server_ports": ["30000:30100"]
    }
  ]
}
'@ | ConvertFrom-Json
    $epSb = Get-GuardProxyConfigEndpoints -Cfg $sbChainCfg
    Assert-Eq $epSb.CoreType 'sing-box' 'sing-box chain CoreType is sing-box'
    Assert-Eq ($epSb.Addresses -join ',') '192.0.2.40' 'sing-box detour chain selects entry hop only'
    Assert-True ([bool]$epSb.Udp) 'sing-box hysteria2 entry marks Udp=$true'
    Assert-Eq (($epSb.UdpPorts | Sort-Object) -join ',') '25000,30000-30100' 'sing-box hysteria2 normalizes port hopping range'

    # ------------------------------------------------------------------ 4. Static invariants across repo
    $applyText = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'scripts\14-apply-policy.ps1'), [System.Text.Encoding]::UTF8)
    Assert-True ($applyText -notmatch '127\.0\.0\.1:10809') '14-apply-policy.ps1 has no hardcoded 127.0.0.1:10809'
    Assert-True ($applyText -match 'Set-GuardSystemProxyState\s+-Enable\s+\$true\s+-V2Root\s+\$V2rayNRoot\s+-OnlyEnableWinInetIfCoreReady') '14-apply-policy.ps1 defaults to auto system proxy when core is ready'

    $mainCsText = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'gui\MainWindow.xaml.cs'), [System.Text.Encoding]::UTF8)
    Assert-True ($mainCsText -notmatch '127\.0\.0\.1:10809') 'MainWindow.xaml.cs has no hardcoded 127.0.0.1:10809'

    foreach ($sf in @('scripts\02-killswitch.ps1', 'scripts\07-mode.ps1', 'scripts\10-sync-node-rule.ps1', 'scripts\03-verify.ps1', 'scripts\12-regression.ps1')) {
        $st = [System.IO.File]::ReadAllText((Join-Path $repoRoot $sf), [System.Text.Encoding]::UTF8)
        Assert-True ($st -match 'Get-GuardProxyConfigEndpoints') ($sf + ' routes outbound parsing through Get-GuardProxyConfigEndpoints')
    }
}
finally {
    Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ('test-system-proxy-and-chain: ' + $script:passed + ' passed, ' + $script:failed + ' failed') -ForegroundColor $(if ($script:failed -eq 0) { 'Green' } else { 'Red' })
if ($script:failed -gt 0) { exit 1 }
exit 0
