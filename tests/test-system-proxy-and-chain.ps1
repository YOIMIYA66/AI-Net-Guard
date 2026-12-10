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

    # ------------------------------------------------------------------ 4. AutoSystemProxy policy + DbStamp round-trip
    $polDefaults = [ordered]@{
        AllowCnDirect = $true; AllowLan = $true; AllowNcsi = $true; QuarantineRogueAllow = $true
        LockPhysicalDns = $true; DisableSmhnr = $true; DisableLlmnrNetbios = $true; StrictNrptDoh = $false
        DisablePhysicalIpv6 = $true; PreferIpv4Prefix = $true; ZeroResidentMonitor = $true; AutoNodeSync = $true
        AutoSystemProxy = $true; AutoHealStaleProxy = $true; DomesticNtp = $true; HardenInstallAcl = $true; BlockWebRtcLeak = $true
    }
    $legacyPolPath = Join-Path $tmpRoot 'legacy-policy.json'
    '{"AllowCnDirect":true,"AllowLan":true,"AllowNcsi":true,"LockPhysicalDns":true,"DisablePhysicalIpv6":true,"BlockWebRtcLeak":true,"ZeroResidentMonitor":true,"HardenInstallAcl":true}' |
        Set-Content -LiteralPath $legacyPolPath -Encoding ASCII
    $legacyParsed = ConvertFrom-StrictPolicyJson -FilePath $legacyPolPath -BaseDefaults $polDefaults -RequireCriticalBools
    Assert-True ([bool]$legacyParsed.AutoSystemProxy) 'legacy policy JSON without AutoSystemProxy defaults to true'

    $offPolPath = Join-Path $tmpRoot 'off-policy.json'
    '{"AllowCnDirect":true,"AllowLan":true,"AllowNcsi":true,"LockPhysicalDns":true,"DisablePhysicalIpv6":true,"BlockWebRtcLeak":true,"ZeroResidentMonitor":true,"HardenInstallAcl":true,"AutoSystemProxy":false}' |
        Set-Content -LiteralPath $offPolPath -Encoding ASCII
    $offParsed = ConvertFrom-StrictPolicyJson -FilePath $offPolPath -BaseDefaults $polDefaults -RequireCriticalBools
    Assert-True (-not [bool]$offParsed.AutoSystemProxy) 'explicit AutoSystemProxy=false is preserved'

    $badPolPath = Join-Path $tmpRoot 'bad-policy.json'
    '{"AutoSystemProxy":"yes"}' | Set-Content -LiteralPath $badPolPath -Encoding ASCII
    $badThrew = $false
    try { [void](ConvertFrom-StrictPolicyJson -FilePath $badPolPath -BaseDefaults $polDefaults) } catch { $badThrew = $true }
    Assert-True $badThrew 'non-boolean AutoSystemProxy is rejected by ConvertFrom-StrictPolicyJson'

    $stampSrc = Join-Path $tmpRoot 'mock-guiNDB.db'
    'dummy-sqlite-bytes' | Set-Content -LiteralPath $stampSrc -Encoding ASCII
    $st1 = Get-GuardFileStamp -Path $stampSrc
    Assert-True ($st1 -match '^\d+:\d+$') 'Get-GuardFileStamp returns length:ticks stamp'
    $candStampPath = Join-Path $tmpRoot 'candidate-nodes.json'
    Write-GuardCandidateNodes -Path $candStampPath -Ips @('203.0.113.55') -TcpPorts @('443') -UdpPorts @() -DbStamp $st1
    $candLoaded = Read-GuardCandidateNodes -Path $candStampPath
    Assert-Eq $candLoaded.DbStamp $st1 'Write/Read-GuardCandidateNodes round-trips DbStamp'

    # ------------------------------------------------------------------ 5. Chrome privacy policy (NetworkPredictionOptions=2, BuiltInDnsClientEnabled=0) in HKCU sandbox
    $libBp = Join-Path $repoRoot 'scripts\lib-browser-policy.ps1'
    . $libBp
    $sbRegRoot = 'HKCU:\Software\AI-Net-Guard-Test-' + $PID + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
    $sbChrome = Join-Path $sbRegRoot 'Chrome'
    $sbEdge = Join-Path $sbRegRoot 'Edge'
    $sbRootDir = Join-Path $tmpRoot 'bp-sandbox'
    $origChromeKey = $GuardBrowserPolicy.ChromeKey
    $origEdgeKey = $GuardBrowserPolicy.EdgeKey
    try {
        $GuardBrowserPolicy.ChromeKey = $sbChrome
        $GuardBrowserPolicy.EdgeKey = $sbEdge

        # Seed a user-set BuiltInDnsClientEnabled = 1 before apply
        New-Item -Path $sbChrome -Force | Out-Null
        New-ItemProperty -Path $sbChrome -Name 'BuiltInDnsClientEnabled' -Value 1 -PropertyType DWord -Force | Out-Null

        $bpBackupObj = [pscustomobject]@{
            BrowserPolicy       = @(New-GuardBrowserPolicyBackupEntries -Root $sbRootDir)
            ChromePrivacyPolicy = @(New-GuardChromePrivacyBackupEntries -Root $sbRootDir)
        }
        # Apply both WebRTC and Chrome Privacy; verify zero state clobbering
        [void](Set-GuardBrowserWebRtcPolicy -Root $sbRootDir)
        $cpCh1 = @(Set-GuardChromePrivacyPolicy -Root $sbRootDir)
        Assert-Eq $cpCh1.Count 2 'first Chrome privacy apply writes both DWord policies'
        $npVal = Get-GuardBrowserPolicyValue -Key $sbChrome -Name 'NetworkPredictionOptions'
        $bdVal = Get-GuardBrowserPolicyValue -Key $sbChrome -Name 'BuiltInDnsClientEnabled'
        Assert-Eq ([int]$npVal.Value) 2 'Chrome NetworkPredictionOptions set to 2'
        Assert-Eq $npVal.Kind 'DWord' 'Chrome NetworkPredictionOptions stored as REG_DWORD'
        Assert-Eq ([int]$bdVal.Value) 0 'Chrome BuiltInDnsClientEnabled set to 0'
        Assert-Eq $bdVal.Kind 'DWord' 'Chrome BuiltInDnsClientEnabled stored as REG_DWORD'

        $cpCh2 = @(Set-GuardChromePrivacyPolicy -Root $sbRootDir)
        Assert-Eq $cpCh2.Count 0 'second Chrome privacy apply is idempotent'

        $stateEntries = @(Get-GuardBrowserPolicyState -Root $sbRootDir)
        Assert-Eq $stateEntries.Count 4 'browser-policy-state.json retains both WebRTC (2) and Chrome privacy (2) entries'

        # Rollback Chrome privacy only: NetworkPredictionOptions removed (was FieldMissing), BuiltInDnsClientEnabled restored to 1 (was UserSet), WebRTC untouched
        $rbCp = Remove-GuardChromePrivacyPolicy -Root $sbRootDir -BackupObject $bpBackupObj
        Assert-True (@($rbCp.Changed).Count -ge 2) 'Chrome privacy rollback reports restore and removal'
        Assert-True ($null -eq (Get-GuardBrowserPolicyValue -Key $sbChrome -Name 'NetworkPredictionOptions')) 'project-created NetworkPredictionOptions removed on rollback'
        $bdAfter = Get-GuardBrowserPolicyValue -Key $sbChrome -Name 'BuiltInDnsClientEnabled'
        Assert-Eq ([int]$bdAfter.Value) 1 'user-set BuiltInDnsClientEnabled restored to 1 on rollback'
        $wrtcStillThere = Get-GuardBrowserPolicyValue -Key $sbChrome -Name 'WebRtcIPHandling'
        Assert-Eq ([string]$wrtcStillThere.Value) 'disable_non_proxied_udp' 'WebRTC policy untouched by Chrome privacy rollback'
        $stateAfter = @(Get-GuardBrowserPolicyState -Root $sbRootDir)
        Assert-Eq $stateAfter.Count 2 'browser-policy-state.json still keeps 2 WebRTC entries after Chrome privacy rollback'
    }
    finally {
        $GuardBrowserPolicy.ChromeKey = $origChromeKey
        $GuardBrowserPolicy.EdgeKey = $origEdgeKey
        Remove-Item -LiteralPath $sbRegRoot -Recurse -Force -ErrorAction SilentlyContinue
    }

    # ------------------------------------------------------------------ 6. Static invariants across repo
    $applyText = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'scripts\14-apply-policy.ps1'), [System.Text.Encoding]::UTF8)
    Assert-True ($applyText -notmatch '127\.0\.0\.1:10809') '14-apply-policy.ps1 has no hardcoded 127.0.0.1:10809'
    Assert-True ($applyText -match 'Set-GuardSystemProxyState\s+-Enable\s+\$true\s+-V2Root\s+\$V2rayNRoot\s+-OnlyEnableWinInetIfCoreReady') '14-apply-policy.ps1 defaults to auto system proxy when core is ready'
    Assert-True ($applyText -match '\[switch\]\$SyncCandidateNodes') '14-apply-policy.ps1 exposes -SyncCandidateNodes action'
    Assert-True ($applyText -match 'if\s*\(\$policy\.AutoSystemProxy\)') '14-apply-policy.ps1 honors persisted AutoSystemProxy policy flag'
    Assert-True ($applyText -match 'Set-GuardChromePrivacyPolicy') '14-apply-policy.ps1 applies Chrome privacy policies'

    $mode07Text = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'scripts\07-mode.ps1'), [System.Text.Encoding]::UTF8)
    Assert-True ($mode07Text -match 'function\s+Sync-CandidateNodesIfDbDrifted') '07-mode.ps1 defines Sync-CandidateNodesIfDbDrifted'
    Assert-True ($mode07Text -match 'Set-GuardChromePrivacyPolicy') '07-mode.ps1 self-heals Chrome privacy policies'

    $mainCsText = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'gui\MainWindow.xaml.cs'), [System.Text.Encoding]::UTF8)
    Assert-True ($mainCsText -notmatch '127\.0\.0\.1:10809') 'MainWindow.xaml.cs has no hardcoded 127.0.0.1:10809'
    Assert-True ($mainCsText -match 'SyncCandidatesBtn_Click' -and $mainCsText -match '-SyncCandidateNodes') 'MainWindow.xaml.cs wires SyncCandidatesBtn to -SyncCandidateNodes'

    foreach ($sf in @('scripts\02-killswitch.ps1', 'scripts\07-mode.ps1', 'scripts\10-sync-node-rule.ps1', 'scripts\03-verify.ps1', 'scripts\12-regression.ps1')) {
        $st = [System.IO.File]::ReadAllText((Join-Path $repoRoot $sf), [System.Text.Encoding]::UTF8)
        Assert-True ($st -match 'Get-GuardProxyConfigEndpoints') ($sf + ' routes outbound parsing through Get-GuardProxyConfigEndpoints')
    }

    # ------------------------------------------------------------------ 7. Global Write Lock contention hardening (v5.10.0)
    $payloadCs = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'gui\Services\PayloadAndRunnerService.cs'), [System.Text.Encoding]::UTF8)
    Assert-True ($payloadCs -match 'GlobalWriteLockDefaultTimeoutMs\s*=\s*120000') 'PayloadAndRunnerService raises global write lock timeout to 120s'
    Assert-True ($payloadCs -match 'pendingWrites\.Count\s*==\s*0' -and ($payloadCs.IndexOf('pendingWrites.Count == 0') -lt $payloadCs.IndexOf('AcquireGlobalWriteLock(GlobalWriteLockDefaultTimeoutMs'))) 'ExtractEmbeddedPayload skips acquiring global write lock when 0 files differ'
    Assert-True ($payloadCs -match 'GlobalWriteLockPollSliceMs' -and $payloadCs -match 'mtx\.WaitOne\(sliceMs\)') 'AcquireGlobalWriteLock polls in slices with progress logging'

    $libText = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'scripts\lib-guard-common.ps1'), [System.Text.Encoding]::UTF8)
    Assert-True ($libText -match '\[int\]\$TimeoutMs\s*=\s*120000') 'lib-guard-common.ps1 defaults Enter-GuardWriteLock timeout to 120s'
    Assert-True ($applyText -match 'Enter-GuardWriteLock\s+-TimeoutMs\s+120000') '14-apply-policy.ps1 waits up to 120s for global write lock'
    Assert-True ($mode07Text -match 'Enter-GuardWriteLock\s+-TimeoutMs\s+90000') '07-mode.ps1 waits up to 90s for global write lock'

    $sync10Text = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'scripts\10-sync-node-rule.ps1'), [System.Text.Encoding]::UTF8)
    Assert-True ($sync10Text -match 'ThreadPoolExecutor' -and $sync10Text -match 'ProxyHandler\(\{\}\)') '10-sync-node-rule.ps1 resolves candidate domains in parallel via direct DoH'
    Assert-True ($sync10Text -match 'candidate scan complete:') '10-sync-node-rule.ps1 emits progress logs during candidate refresh'

    $mainXamlText = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'gui\MainWindow.xaml'), [System.Text.Encoding]::UTF8)
    Assert-True ($mainXamlText -match 'x:Name="BusyProgressPanel"' -and $mainXamlText -match 'x:Name="BusyProgressBar"' -and $mainXamlText -match 'x:Name="BusyProgressScale"') 'MainWindow.xaml defines dedicated BusyProgressPanel, BusyProgressScale, and BusyProgressBar in footer'
    Assert-True ($mainCsText -match 'UpdateBusyProgressFromLog' -and $mainCsText -match 'CompleteBusyTask' -and $mainCsText -match 'RenderBusyProgressUi' -and $mainCsText -match 'DismissBusyProgressAsync') 'MainWindow.xaml.cs drives progress strip, stage milestones, timer freeze, and unified smooth dismiss'
    Assert-True ($mainCsText -notmatch '\u7ea6\u9700\s*25') 'MainWindow.xaml.cs avoids inaccurate fixed 25s regression ETA'
    Assert-True ($applyText -match '& \(Get-PolicyScriptPath ''10-sync-node-rule\.ps1''\) -Root \$Root -V2rayNRoot \$V2rayNRoot -IncludeAllNodes') '14-apply-policy.ps1 runs 10-sync-node-rule.ps1 -IncludeAllNodes in-process for live log streaming'

    # ------------------------------------------------------------------ 8. COM firewall read-cache & diff-skip helpers (v5.10.0 perf)
    $normA = @(ConvertTo-GuardNormalizedAddrSet -Values '198.51.100.10-198.51.100.10,192.168.1.0/255.255.255.0,172.18.0.1/32,LocalSubnet')
    Assert-Eq ($normA -join ',') '172.18.0.1,192.168.1.0/24,198.51.100.10,localsubnet' 'ConvertTo-GuardNormalizedAddrSet normalizes COM ranges, dotted masks, /32, and LocalSubnet'

    $normP = @(ConvertTo-GuardNormalizedPortSet -Values '443,35000:39000,25000-25000,60000')
    Assert-Eq ($normP -join ',') '25000,35000-39000,443,60000' 'ConvertTo-GuardNormalizedPortSet normalizes colons, degenerate ranges, and sorts ports'

    $mockComRule = [pscustomobject]@{
        Enabled         = $true
        Action          = 1
        Direction       = 2
        Protocol        = 6
        Profiles        = 0x7FFFFFFF
        ApplicationName = 'D:\v2rayN\bin\xray\xray.exe'
        RemoteAddresses = '198.51.100.10-198.51.100.10,203.0.113.20-203.0.113.20'
        LocalAddresses  = '*'
        RemotePorts     = '443,8443'
        Interfaces      = $null
    }
    Assert-True (Test-GuardFwComRuleMatch -ComRule $mockComRule -Enabled $true -Action 1 -Direction 2 -Protocol 6 -Program 'd:\v2rayn\bin\xray\xray.exe' -RemoteAddress @('203.0.113.20', '198.51.100.10') -RemotePort @('8443', '443') -InterfaceAlias @('Any')) 'Test-GuardFwComRuleMatch returns true for equivalent rule regardless of order or casing'
    Assert-True (-not (Test-GuardFwComRuleMatch -ComRule $mockComRule -Enabled $true -Action 1 -Direction 2 -Protocol 6 -Program 'D:\v2rayN\bin\xray\xray.exe' -RemoteAddress @('198.51.100.10') -RemotePort @('443', '8443') -InterfaceAlias @('Any'))) 'Test-GuardFwComRuleMatch detects missing remote IP'
    Assert-True (-not (Test-GuardFwComRuleMatch -ComRule $mockComRule -Enabled $true -Action 1 -Direction 2 -Protocol 17 -Program 'D:\v2rayN\bin\xray\xray.exe' -RemoteAddress @('203.0.113.20', '198.51.100.10') -RemotePort @('443', '8443') -InterfaceAlias @('Any'))) 'Test-GuardFwComRuleMatch detects protocol mismatch'
    Assert-True ($sync10Text -match 'New-GuardFwReadCache' -and $sync10Text -match 'Test-GuardFwComRuleMatch') '10-sync-node-rule.ps1 uses COM firewall read-cache and diff-skip'
    Assert-True ($applyText -match 'New-GuardFwReadCache' -and $applyText -match 'Test-GuardFwComRuleMatch') '14-apply-policy.ps1 uses COM firewall read-cache and diff-skip'
    $foreignLibText = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'scripts\lib-foreign-block.ps1'), [System.Text.Encoding]::UTF8)
    Assert-True ($foreignLibText -match 'HNetCfg\.FwPolicy2') 'lib-foreign-block.ps1 uses COM fast path on unchanged signature'
}
finally {
    Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ('test-system-proxy-and-chain: ' + $script:passed + ' passed, ' + $script:failed + ' failed') -ForegroundColor $(if ($script:failed -eq 0) { 'Green' } else { 'Red' })
if ($script:failed -gt 0) { exit 1 }
exit 0
