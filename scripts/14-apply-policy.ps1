<#
.SYNOPSIS
    AI-Net-Guard v5.10.10 - idempotent policy orchestrator for GUI & CLI (fresh deploy + incremental toggle apply).

.DESCRIPTION
    Reads <Root>\backup\guard-policy.json (or -PolicyPath) and enforces all 17
    configurable AI-Net-Guard policy switches (16 protection/self-heal switches +
    1 AutoSystemProxy preference, defined in scripts\policy-schema.json):

      * On a clean machine (baseline state = NotInstalled or InstallInterrupted):
        runs preflight checks, captures pristine DNS/IPv6/NTP/LLMNR/SMHNR + Firewall
        baselines via 01-dns-hardening.ps1 and 02-killswitch.ps1 (with verified
        45-min auto-rollback safety net), verifies policy readback & connectivity,
        installs & verifies tasks before cancelling rollback timer, and commits.
      * On an existing deployment (baseline state = Intact): saves a pre-apply
        snapshot, performs fast non-destructive incremental reconfiguration without
        overwriting baseline.json, restoring individual disabled features cleanly
        by adapter InterfaceGuid.
      * On a corrupted baseline (baseline state = Corrupted): fails closed (exit 6)
        instead of overwriting baseline.json or treating the host as fresh.

    Also provides -SetSystemProxy / -ClearSystemProxy scoped to the current user
    by default (deduplicated by SID), with pre-change WinINET snapshot, readback
    verification across WinINET / v2rayN / policy JSON, and distinct exit codes
    (0 = full success, 7 = partial, 1 = failed).

.NOTES
    Windows 10/11, PowerShell 5.1 or 7.x. Must run elevated. Pure ASCII script.
#>

[CmdletBinding()]
param(
    [string]$Root = '',
    [string]$PolicyPath = '',
    [string]$V2rayNRoot = '',
    [string]$TunName = 'xray_tun',
    [switch]$SetSystemProxy,
    [switch]$ClearSystemProxy,
    [switch]$SyncNodeOnly,
    [switch]$SyncCandidateNodes,
    [switch]$ForceCommit,
    [int]$RollbackMinutes = 45,
    [ValidateSet('CurrentUser', 'AllLoadedUsers')][string]$ProxyScope = 'CurrentUser',
    [string[]]$ExpectedEgressIps = @(),
    [ValidateSet('', 'On', 'Off')][string]$TemporaryIpv6 = ''
)

$ErrorActionPreference = 'Stop'
if (-not $Root) {
    $Root = if ($PSScriptRoot) { if ((Split-Path -Leaf $PSScriptRoot) -ieq 'scripts') { Split-Path -Parent $PSScriptRoot } else { $PSScriptRoot } } else { 'C:\AI-Net-Guard' }
}

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($id)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'ERROR: run 14-apply-policy.ps1 in an elevated session (Administrator).' -ForegroundColor Red
    exit 1
}

function Get-PolicyScriptPath([string]$name) {
    $sp = Join-Path (Join-Path $Root 'scripts') $name
    if (Test-Path -LiteralPath $sp) { return $sp }
    return (Join-Path $Root $name)
}

# The STUN/TURN port set is defined once, in lib-stun-guard.ps1. Resolved before any rule is
# touched: an empty port list would create a rule that blocks every port while claiming to
# block twelve.
$libStun = Get-PolicyScriptPath 'lib-stun-guard.ps1'
if (-not (Test-Path -LiteralPath $libStun)) {
    Write-Host ('[!] lib-stun-guard.ps1 not found: ' + $libStun) -ForegroundColor Red
    Write-Host '    refusing to apply the WebRTC block without the shared port list.' -ForegroundColor Red
    exit 1
}
. $libStun

$libCommon = Get-PolicyScriptPath 'lib-guard-common.ps1'
if (-not (Test-Path -LiteralPath $libCommon)) {
    Write-Host ('[!] lib-guard-common.ps1 not found: ' + $libCommon) -ForegroundColor Red
    exit 1
}
. $libCommon

$libBrowserApply = Get-PolicyScriptPath 'lib-browser-policy.ps1'
if (-not (Test-Path -LiteralPath $libBrowserApply)) {
    Write-Host ('[!] lib-browser-policy.ps1 not found: ' + $libBrowserApply) -ForegroundColor Red
    Write-Host '    refusing to write Chrome/Edge policies without the shared policy names.' -ForegroundColor Red
    exit 1
}
. $libBrowserApply

$libRecoveryApply = Get-PolicyScriptPath 'lib-guard-recovery.ps1'
if (-not (Test-Path -LiteralPath $libRecoveryApply)) {
    Write-Host ('[!] lib-guard-recovery.ps1 not found: ' + $libRecoveryApply) -ForegroundColor Red
    Write-Host '    refusing to apply policy without baseline integrity, GUID restore, and scoped proxy helpers.' -ForegroundColor Red
    exit 1
}
. $libRecoveryApply

function Write-Step([string]$msg) { Write-Host ('[+] ' + $msg) -ForegroundColor Cyan }
function Write-Ok([string]$msg)   { Write-Host ('    [OK] ' + $msg) -ForegroundColor Green }
function Write-Note([string]$msg) { Write-Host ('    [i]  ' + $msg) -ForegroundColor DarkGray }
function Write-Warn([string]$msg) { Write-Host ('    [!]  ' + $msg) -ForegroundColor Yellow }

function Invoke-GuardChild {
    param(
        [Parameter(Mandatory = $true)][string]$ScriptPath,
        [string[]]$ChildArgs = @(),
        [string]$Label = ''
    )
    if (-not (Test-Path -LiteralPath $ScriptPath)) {
        throw ('required script missing: ' + $ScriptPath)
    }
    $desc = if ($Label) { $Label } else { Split-Path -Leaf $ScriptPath }
    & $psExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $ScriptPath @ChildArgs
    $rc = $LASTEXITCODE
    if ($rc -ne 0) {
        throw ($desc + ' failed (exit=' + $rc + ')')
    }
}

function Resolve-GuardV2rayNRootPath {
    param([string]$Current = '')
    if ($Current -and (Test-Path -LiteralPath (Join-Path $Current 'guiConfigs\guiNConfig.json'))) { return $Current }
    if ($env:V2RAYN_ROOT -and (Test-Path -LiteralPath (Join-Path $env:V2RAYN_ROOT 'guiConfigs\guiNConfig.json'))) { return $env:V2RAYN_ROOT }
    foreach ($cand in @('D:\v2rayN-windows-64-desktop\v2rayN-windows-64', 'D:\v2rayN-windows-64-desktop', 'C:\v2rayN-windows-64-desktop\v2rayN-windows-64', 'D:\v2rayN-windows-64', 'C:\v2rayN-windows-64', 'D:\v2rayN', 'C:\v2rayN', (Join-Path $env:LOCALAPPDATA 'v2rayN'), 'C:\Program Files\v2rayN')) {
        if ($cand -and (Test-Path -LiteralPath (Join-Path $cand 'guiConfigs\guiNConfig.json'))) { return $cand }
    }
    try {
        $vp = [System.Diagnostics.Process]::GetProcessesByName('v2rayN')
        if ($vp.Length -gt 0 -and $vp[0].MainModule.FileName) {
            $vd = Split-Path -Parent $vp[0].MainModule.FileName
            if ($vd -and (Test-Path -LiteralPath (Join-Path $vd 'guiConfigs\guiNConfig.json'))) { return $vd }
        }
    }
    catch { }
    return $Current
}

function Invoke-GuardWinInetNotify {
    $winInetDef = @'
using System;
using System.Runtime.InteropServices;
public static class AiGuardWinInet {
    [DllImport("wininet.dll", SetLastError = true)]
    public static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);
    public static void NotifyProxyChanged() {
        InternetSetOption(IntPtr.Zero, 39, IntPtr.Zero, 0);
        InternetSetOption(IntPtr.Zero, 37, IntPtr.Zero, 0);
    }
}
'@
    if (-not ('AiGuardWinInet' -as [type])) {
        Add-Type -TypeDefinition $winInetDef -ErrorAction SilentlyContinue | Out-Null
    }
    if ('AiGuardWinInet' -as [type]) {
        [AiGuardWinInet]::NotifyProxyChanged()
    }
}

function Test-GuardLocalProxyReady {
    param([int]$Port = 10808)
    foreach ($pn in @('xray', 'sing-box', 'mihomo', 'mihomo-windows-amd64-v1', 'v2rayN')) {
        if ([System.Diagnostics.Process]::GetProcessesByName($pn).Length -gt 0) { return $true }
    }
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect('127.0.0.1', $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne(150)) { return $false }
        $client.EndConnect($iar)
        return $true
    }
    catch { return $false }
    finally { try { $client.Close() } catch { } }
}

function Set-GuardSystemProxyState {
    param(
        [Parameter(Mandatory = $true)][bool]$Enable,
        [string]$V2Root = '',
        [switch]$OnlyEnableWinInetIfCoreReady,
        [ValidateSet('CurrentUser', 'AllLoadedUsers')][string]$Scope = 'CurrentUser',
        [switch]$UpdatePolicyFlag,
        [string]$RootDir = ''
    )

    $resolvedV2 = Resolve-GuardV2rayNRootPath -Current $V2Root
    $effectiveRoot = if ($RootDir) { $RootDir } else { $Root }
    return (Invoke-GuardSystemProxyChange `
        -Enable $Enable `
        -Root $effectiveRoot `
        -V2rayNRoot $resolvedV2 `
        -Scope $Scope `
        -OnlyEnableWinInetIfCoreReady:$OnlyEnableWinInetIfCoreReady `
        -UpdatePolicyFlag:$UpdatePolicyFlag)
}

function Write-GuardProxyResultSummary {
    param($ProxyRes)
    if (-not $ProxyRes) { return }
    Write-Note ('WinINET       : ' + $ProxyRes.WinInet.Status + ' (scope=' + $ProxyRes.Scope + ', verified=' + $ProxyRes.WinInet.VerifiedCount + '/' + $ProxyRes.WinInet.TargetCount + ', server=' + $ProxyRes.ProxyServer + ')')
    foreach ($wd in @($ProxyRes.WinInet.Details)) { Write-Warn ('WinINET detail: ' + $wd) }
    Write-Note ('v2rayN config : ' + $ProxyRes.V2rayN.Status + $(if ($ProxyRes.V2rayN.Detail) { ' (' + $ProxyRes.V2rayN.Detail + ')' } elseif ($null -ne $ProxyRes.V2rayN.ReadbackSysProxyType) { ' (SysProxyType=' + $ProxyRes.V2rayN.ReadbackSysProxyType + ')' } else { '' }))
    Write-Note ('Policy save   : ' + $ProxyRes.PolicyPersist.Status + $(if ($ProxyRes.PolicyPersist.Detail) { ' (' + $ProxyRes.PolicyPersist.Detail + ')' } elseif ($null -ne $ProxyRes.PolicyPersist.ReadbackValue) { ' (AutoSystemProxy=' + $ProxyRes.PolicyPersist.ReadbackValue + ')' } else { '' }))
    if ($ProxyRes.OverallStatus -eq 'Succeeded') {
        Write-Ok $ProxyRes.Summary
    }
    elseif ($ProxyRes.OverallStatus -eq 'Partial') {
        Write-Warn ('PARTIAL: ' + $ProxyRes.Summary)
        if ($ProxyRes.NextStepHint) { Write-Warn ('Next step: ' + $ProxyRes.NextStepHint) }
    }
    else {
        Write-Host ('[FAIL] ' + $ProxyRes.Summary) -ForegroundColor Red
        if ($ProxyRes.NextStepHint) { Write-Warn ('Next step: ' + $ProxyRes.NextStepHint) }
    }
}

# ------------------------------------------------------------------ SetSystemProxy action
if ($SetSystemProxy) {
    Write-Step ('configuring Windows WinINET system proxy (scope=' + $ProxyScope + ')')
    $res = Set-GuardSystemProxyState -Enable $true -V2Root $V2rayNRoot -Scope $ProxyScope -UpdatePolicyFlag -RootDir $Root
    Write-GuardProxyResultSummary -ProxyRes $res
    exit $res.ExitCode
}

# ------------------------------------------------------------------ ClearSystemProxy fast action
if ($ClearSystemProxy) {
    Write-Step ('turning off Windows WinINET system proxy (scope=' + $ProxyScope + ')')
    $res = Set-GuardSystemProxyState -Enable $false -V2Root $V2rayNRoot -Scope $ProxyScope -UpdatePolicyFlag -RootDir $Root
    Write-GuardProxyResultSummary -ProxyRes $res
    if ($res.ExitCode -eq 0) {
        Write-Note 'Notice: If v2rayN is running, please also verify that the bottom proxy dropdown in v2rayN is set to [Clear system proxy] (tray icon turns gray).'
    }
    exit $res.ExitCode
}

# ------------------------------------------------------------------ Load policy
$BackupDir = Join-Path $Root 'backup'
$LogDir = Join-Path $Root 'logs'
New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null
New-Item -ItemType Directory -Path $LogDir -Force | Out-Null

if (-not $PolicyPath) {
    $PolicyPath = Join-Path $BackupDir 'guard-policy.json'
}

$policyDefaults = Get-GuardPolicyDefaults -Root $Root

$applyExitCode = 0
$applyErrors = New-Object System.Collections.Generic.List[string]
$applyOpJournal = $null
function Add-ApplyStepRecord([string]$Step, [string]$Before, [string]$Target, [string]$Readback, [string]$Status, [string]$Detail = '') {
    if ($null -eq $script:applyOpJournal) { return }
    try {
        $script:applyOpJournal = Add-GuardOperationStep -Journal $script:applyOpJournal -Step $Step -Before $Before -Target $Target -Readback $Readback -Status $Status -Detail $Detail
    }
    catch {
        Write-Warn ('operation journal step "' + $Step + '" was not flushed: ' + $_.Exception.Message)
    }
}
function Update-ApplyAdapterOwnership([object[]]$Adapters, [string[]]$DnsServers = @(), $Ipv6State = $null) {
    if (-not $Adapters -or @($Adapters).Count -eq 0) { return }
    $entries = @()
    foreach ($pa in @($Adapters)) {
        if (-not $pa.InterfaceGuid) { continue }
        $entry = @{ InterfaceGuid = [string]$pa.InterfaceGuid; LastWrittenByGuard = $true }
        if (@($DnsServers).Count -gt 0) { $entry.LastWrittenDns = [string[]]@($DnsServers) }
        if ($null -ne $Ipv6State) { $entry.LastWrittenIpv6 = [bool]$Ipv6State }
        $entries += $entry
    }
    try {
        $opId = if ($script:applyOpJournal) { [string]$script:applyOpJournal.OperationId } else { '' }
        [void](Save-GuardAdapterOwnershipLedger -BackupDir $BackupDir -Entries $entries -OperationId $opId)
    }
    catch {
        Write-Warn ('adapter ownership ledger was not updated: ' + $_.Exception.Message)
    }
}
$pendingRollbackCancel = $false
$lastGoodPolicyPath = Join-Path $BackupDir 'guard-policy.last-good.json'
$canonicalPolicyPath = Join-Path $BackupDir 'guard-policy.json'
$applyWriteLock = Enter-GuardWriteLock -TimeoutMs 120000
$txResult = $null
try {
$txResult = Invoke-GuardPolicyTransaction -CanonicalPolicyPath $canonicalPolicyPath -PendingPolicyPath $PolicyPath -LastGoodPolicyPath $lastGoodPolicyPath -ApplyAction {
param($txState, $txStageCanonical, $txCommitPolicy)

function Write-CanonicalPolicyAtomic {
    $policy.UpdatedAt = (Get-Date).ToString('o')
    $canJson = ([pscustomobject]$policy) | ConvertTo-Json -Depth 4
    & $txStageCanonical $canJson
}

$isDeployedHost = (Test-Path -LiteralPath (Join-Path $BackupDir 'baseline.json'))
$policyLoaded = Read-GuardPolicyStrict -PolicyPath $PolicyPath -Defaults $policyDefaults -LastGoodPath $lastGoodPolicyPath -IsDeployed:$isDeployedHost
if ($policyLoaded.PolicyHealth -eq 'corrupt-fail-closed') {
    Write-Host ('ERROR: refusing to apply corrupted policy file: ' + $policyLoaded.PolicyWarning) -ForegroundColor Red
    $applyExitCode = 2
}
if ($policyLoaded.PolicyWarning -and $applyExitCode -eq 0) {
    Write-Warn $policyLoaded.PolicyWarning
}
$policy = $policyLoaded

if ($applyExitCode -eq 0) {
    if ($TemporaryIpv6 -eq 'On') {
        $policy.DisablePhysicalIpv6 = $false
        $policy.PreferIpv4Prefix = $true
        Write-Note 'TemporaryIpv6 = On -> DisablePhysicalIpv6=false, PreferIpv4Prefix=true (DisabledComponents=0x20)'
    }
    elseif ($TemporaryIpv6 -eq 'Off') {
        $policy.DisablePhysicalIpv6 = $true
        $policy.PreferIpv4Prefix = $true
        Write-Note 'TemporaryIpv6 = Off -> DisablePhysicalIpv6=true, PreferIpv4Prefix=true'
    }
    # Rule coordination: StrictNrptDoh requires physical DNS locked to 1.1.1.1
    if ($policy.StrictNrptDoh) {
        $policy.LockPhysicalDns = $true
    }

    if ($V2rayNRoot) {
        $policy.V2rayNRoot = $V2rayNRoot
    }
    elseif ($policy.V2rayNRoot -and (Test-Path -LiteralPath $policy.V2rayNRoot)) {
        $V2rayNRoot = $policy.V2rayNRoot
    }
    else {
        if ($env:V2RAYN_ROOT -and (Test-Path -LiteralPath $env:V2RAYN_ROOT)) { $V2rayNRoot = $env:V2RAYN_ROOT }
        else {
            foreach ($cand in @('D:\v2rayN-windows-64-desktop\v2rayN-windows-64', 'D:\v2rayN-windows-64-desktop', 'C:\v2rayN-windows-64-desktop\v2rayN-windows-64', 'C:\v2rayN-windows-64', 'D:\v2rayN-windows-64', 'C:\v2rayN', 'D:\v2rayN', (Join-Path $env:LOCALAPPDATA 'v2rayN'), 'C:\Program Files\v2rayN')) {
                if ($cand -and ((Test-Path -LiteralPath (Join-Path $cand 'v2rayN.exe')) -or (Test-Path -LiteralPath (Join-Path $cand 'binConfigs')))) { $V2rayNRoot = $cand; break }
            }
            if (-not $V2rayNRoot) {
                try {
                    $vp = [System.Diagnostics.Process]::GetProcessesByName('v2rayN')
                    if ($vp.Length -gt 0 -and $vp[0].MainModule.FileName) { $V2rayNRoot = Split-Path -Parent $vp[0].MainModule.FileName }
                }
                catch { }
            }
            if (-not $V2rayNRoot) { $V2rayNRoot = 'C:\v2rayN-windows-64' }
        }
    }
}

$psExe = (Get-Process -Id $PID).Path
if (-not $psExe -or -not (Test-Path -LiteralPath $psExe)) {
    $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
}

if ($applyExitCode -eq 0 -and $SyncNodeOnly) {
    $txState.SystemChangesStarted = $true
    Write-Step 'forcing immediate proxy node & port sync'
    try {
        $global:LASTEXITCODE = 0
        & (Get-PolicyScriptPath '10-sync-node-rule.ps1') -Root $Root -V2rayNRoot $V2rayNRoot
        $syncRc = if ($null -ne $LASTEXITCODE) { [int]$LASTEXITCODE } else { 0 }
        $applyExitCode = if ($syncRc -eq 0) { -1 } else { $syncRc }
    }
    catch {
        Write-Err ('proxy node sync failed: ' + $_.Exception.Message)
        $applyExitCode = 1
    }
}

if ($applyExitCode -eq 0 -and $SyncCandidateNodes) {
    Write-Step 'scanning v2rayN database and refreshing candidate node whitelist'
    try {
        $global:LASTEXITCODE = 0
        & (Get-PolicyScriptPath '10-sync-node-rule.ps1') -Root $Root -V2rayNRoot $V2rayNRoot -IncludeAllNodes
        $syncRc = if ($null -ne $LASTEXITCODE) { [int]$LASTEXITCODE } else { 0 }
        $applyExitCode = if ($syncRc -eq 0) { -1 } else { $syncRc }
    }
    catch {
        Write-Err ('candidate node refresh failed: ' + $_.Exception.Message)
        $applyExitCode = 1
    }
}

$targetDns = if ($policy.StrictNrptDoh) { '1.1.1.1' } elseif ($policy.DnsServer) { [string]$policy.DnsServer } else { '223.5.5.5' }
$knownTuns = @($TunName, 'xray_tun', 'singbox_tun', 'mihomo_tun', 'Meta', 'Mihomo') | Select-Object -Unique

function Get-BaselineDnsObject {
    $bState = Get-GuardBaselineState -BackupDir $BackupDir
    if ($bState.HasDns -and $bState.DnsPath -and (Test-Path -LiteralPath $bState.DnsPath)) {
        try { return (([System.IO.File]::ReadAllText($bState.DnsPath, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json) } catch { }
    }
    return $null
}

function Get-PhysicalAdaptersAll {
    @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
        $_.Status -ne 'Not Present' -and
        ($knownTuns -notcontains $_.Name) -and
        $_.InterfaceDescription -notmatch '(?i)Wintun|sing-tun|Mihomo|Loopback'
    })
}

function Get-IPv4MaskBytesPolicy([int]$PrefixLen) {
    if ($PrefixLen -lt 0) { $PrefixLen = 0 }
    if ($PrefixLen -gt 32) { $PrefixLen = 32 }
    $full = [int][Math]::Floor($PrefixLen / 8)
    $rem = $PrefixLen % 8
    $b = New-Object 'byte[]' 4
    for ($i = 0; $i -lt 4; $i++) {
        if ($i -lt $full) { $b[$i] = [byte]255 }
        elseif ($i -eq $full -and $rem -gt 0) { $b[$i] = [byte]((0xFF -shl (8 - $rem)) -band 0xFF) }
        else { $b[$i] = [byte]0 }
    }
    return ,$b
}

function Get-IPv4NetworkTextPolicy([string]$Ip, [byte[]]$Mask) {
    $ipb = ([System.Net.IPAddress]::Parse($Ip)).GetAddressBytes()
    $n = New-Object 'byte[]' 4
    for ($i = 0; $i -lt 4; $i++) { $n[$i] = [byte]($ipb[$i] -band $Mask[$i]) }
    return (([string]$n[0]) + '.' + ([string]$n[1]) + '.' + ([string]$n[2]) + '.' + ([string]$n[3]))
}

function Get-PhysicalEgressCidrsPolicy([string[]]$PhysicalAlias, [string[]]$TunAlias) {
    $out = New-Object System.Collections.Generic.List[string]
    $tunIps = @()
    if ($TunAlias) {
        try {
            $tunIps = @(Get-NetIPAddress -InterfaceAlias $TunAlias -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                Where-Object { $_.IPAddress -and $_.IPAddress -notlike '127.*' } |
                Select-Object -ExpandProperty IPAddress -Unique)
        }
        catch { }
    }
    $addrs = @()
    try {
        $addrs = @(Get-NetIPAddress -InterfaceAlias $PhysicalAlias -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -and $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' })
    }
    catch { }
    foreach ($a in $addrs) {
        $ip = [string]$a.IPAddress
        $plen = 32
        try { $plen = [int]$a.PrefixLength } catch { $plen = 32 }
        if ($plen -le 0 -or $plen -gt 32) { $plen = 32 }
        $mask = Get-IPv4MaskBytesPolicy $plen
        $net = Get-IPv4NetworkTextPolicy $ip $mask
        $overlapsTun = $false
        if ($plen -lt 32) {
            foreach ($ti in $tunIps) {
                if ((Get-IPv4NetworkTextPolicy $ti $mask) -eq $net) { $overlapsTun = $true; break }
            }
        }
        $cidr = if ($plen -ge 32 -or $overlapsTun) { ($ip + '/32') } else { ($net + '/' + [string]$plen) }
        if (-not $out.Contains($cidr)) { $out.Add($cidr) }
    }
    return $out.ToArray()
}

function Get-ApplySystemSnapshot {
    $adapters = @()
    foreach ($pa in @(Get-PhysicalAdaptersAll)) {
        $dns = @()
        try { $dns = @((Get-DnsClientServerAddress -InterfaceAlias $pa.Name -AddressFamily IPv4 -ErrorAction Stop).ServerAddresses) } catch { }
        $adapters += [pscustomobject]@{ Name = $pa.Name; InterfaceGuid = [string]$pa.InterfaceGuid; Status = [string]$pa.Status; Dns = [string[]]$dns }
    }
    return [pscustomobject]@{
        CapturedAt       = (Get-Date).ToString('o')
        FirewallProfiles = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | Select-Object Name, Enabled, DefaultOutboundAction)
        PhysicalAdapters = $adapters
    }
}

# ------------------------------------------------------------------ Determine Baseline Integrity & Deployment Mode
try {
    $interruptedOp = Get-GuardInterruptedOperationState -BackupDir $BackupDir
    if ($interruptedOp.HasInterrupted) {
        Write-Warn ('INTERRUPTED OPERATION DETECTED: ' + $interruptedOp.Summary)
        Write-Warn 'A previous apply or proxy change did not finish; its journal is kept as backup\last-apply-steps.interrupted.json.'
        Write-Warn 'Run 09-rollback.ps1 (or reapply the policy) to bring the system back to a consistent state.'
    }
}
catch { }
if ($applyExitCode -eq 0) {
try {
    $script:applyOpJournal = Start-GuardOperationJournal -BackupDir $BackupDir -OperationType 'apply-policy' -DesiredPolicy $policy -ActualSystemSnapshot (Get-ApplySystemSnapshot)
}
catch {
    Write-Warn ('operation journal could not be started; steps will not be flushed to last-apply-steps.json: ' + $_.Exception.Message)
}
$baselineState = Get-GuardBaselineState -BackupDir $BackupDir
if ($baselineState.Status -eq 'Corrupted') {
    Write-Host ''
    Write-Host ('ERROR: ' + $baselineState.Summary) -ForegroundColor Red
    foreach ($be in $baselineState.Errors) { Write-Host ('  - ' + $be) -ForegroundColor Red }
    if ($baselineState.CandidateFiles.Dns.Count -gt 0 -and (-not $baselineState.HasDns)) {
        Write-Warn ('DNS backup candidate(s) requiring manual confirmation: ' + ($baselineState.CandidateFiles.Dns -join ', '))
    }
    if ($baselineState.CandidateFiles.Firewall.Count -gt 0 -and (-not $baselineState.HasFirewall)) {
        Write-Warn ('Firewall backup candidate(s) requiring manual confirmation: ' + ($baselineState.CandidateFiles.Firewall -join ', '))
    }
    Write-Host 'Refusing to enter fresh-install mode or overwrite baseline.json while baseline is corrupted.' -ForegroundColor Red
    Add-ApplyStepRecord 'BaselineCheck' $baselineState.Status 'Intact/NotInstalled' $baselineState.Status 'Failed' $baselineState.Summary
    $applyExitCode = 6
}
else {
$hasDnsBaseline = [bool]$baselineState.HasDns
$hasFwBaseline  = [bool]$baselineState.HasFirewall
$isFreshInstall = ($baselineState.Status -in @('NotInstalled', 'InstallInterrupted'))
$modeLabel = if ($baselineState.Status -eq 'NotInstalled') { 'Initial Deployment' } elseif ($baselineState.Status -eq 'InstallInterrupted') { 'Resume Interrupted Deployment' } else { 'Incremental Update' }

Write-Host ''
Write-Host ('=== AI-Net-Guard v5.10.10 Policy Engine (' + $modeLabel + ') ===') -ForegroundColor Cyan
Write-Note ('Root=' + $Root + '  V2rayNRoot=' + $V2rayNRoot + '  Preset=' + $policy.Preset + '  Baseline=' + $baselineState.Status)
Add-ApplyStepRecord 'BaselineCheck' $baselineState.Status $modeLabel $baselineState.Status 'OK' $baselineState.Summary

if (-not $isFreshInstall) {
    Write-CanonicalPolicyAtomic
}

if ($isFreshInstall) {
    # -------------------------------------------------------------- Preflight for Fresh Install
    Write-Step 'running preflight checks before initial deployment'
    $physUp = @(Get-PhysicalAdaptersAll | Where-Object { $_.Status -eq 'Up' })
    if ($physUp.Count -eq 0) {
        Write-Host 'ERROR: No active physical network adapter (Wi-Fi / Ethernet) is connected.' -ForegroundColor Red
        $applyExitCode = 2
    }
    $cfgCheck = Join-Path $V2rayNRoot 'binConfigs\config.json'
    if ($applyExitCode -eq 0 -and -not (Test-Path -LiteralPath $cfgCheck)) {
        Write-Host ('ERROR: v2rayN config not found at "' + $cfgCheck + '". Select your v2rayN directory and start v2rayN once first.') -ForegroundColor Red
        $applyExitCode = 2
    }
    $tunAdapter = if ($applyExitCode -eq 0) {
        Get-NetAdapter -ErrorAction SilentlyContinue |
            Where-Object { ($knownTuns -contains $_.Name) -or $_.InterfaceDescription -match '(?i)Wintun|sing-tun|Mihomo' } |
            Select-Object -First 1
    } else { $null }
    if ($applyExitCode -eq 0 -and -not $tunAdapter) {
        Write-Host 'ERROR: Virtual TUN adapter (xray_tun / singbox_tun) has not been created yet.' -ForegroundColor Red
        Write-Host '       Please enable "Enable Tun" inside v2rayN once first so Windows creates the TUN interface.' -ForegroundColor Yellow
        $applyExitCode = 2
    }
    if ($applyExitCode -eq 0) {
        $TunName = $tunAdapter.Name
        if ($policy.StrictNrptDoh -and $tunAdapter.Status -ne 'Up') {
            Write-Host 'ERROR: Strict NRPT DoH (1.1.1.1) requires v2rayN TUN to be actively UP during deployment.' -ForegroundColor Red
            $applyExitCode = 2
        }
    }
    if ($applyExitCode -eq 0) {
        Write-CanonicalPolicyAtomic
        Write-Ok ('preflight passed (NIC=' + (($physUp | ForEach-Object { $_.Name }) -join ',') + ', TUN=' + $TunName + ':' + $tunAdapter.Status + ')')

        # Step 1: Capture pristine DNS baseline & apply selected DNS/IPv6/NTP switches
        $txState.SystemChangesStarted = $true
        if (-not $hasDnsBaseline) {
            Write-Step 'step 1/4: capturing DNS/IPv6/NTP baseline and applying DNS policy'
            $dnsArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Get-PolicyScriptPath '01-dns-hardening.ps1'),
                '-Root', $Root, '-TunName', $TunName, '-DnsServer', $targetDns, '-Force')
            if (-not $policy.DisablePhysicalIpv6) { $dnsArgs += '-SkipIpv6Disable' }
            if (-not $policy.PreferIpv4Prefix)    { $dnsArgs += '-SkipIpv4Prefer' }
            if (-not $policy.DisableLlmnrNetbios) { $dnsArgs += '-SkipLlmnrNetbios' }
            if (-not $policy.DisableSmhnr)        { $dnsArgs += '-SkipSmhnr' }
            if (-not $policy.DomesticNtp)         { $dnsArgs += '-SkipNtp' }
            if (-not $policy.BlockWebRtcLeak)     { $dnsArgs += '-SkipWebRtcPolicy' }
            if ($policy.StrictNrptDoh)            { $dnsArgs += '-UseNrpt' }
            & $psExe @dnsArgs
            if ($LASTEXITCODE -ne 0) { throw ('01-dns-hardening.ps1 exited with code ' + $LASTEXITCODE) }

            # If user explicitly unchecked LockPhysicalDns (and StrictNrptDoh is off), restore original NIC DNS by GUID while keeping baseline intact
            if (-not $policy.LockPhysicalDns -and -not $policy.StrictNrptDoh) {
                $db = Get-BaselineDnsObject
                if ($db -and $db.Dns) {
                    $curInitAdapters = @(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue)
                    $initPlan = Resolve-GuardAdapterRestorePlan -BackupEntries @($db.Dns) -CurrentAdapters $curInitAdapters
                    $initRestoredOk = 0
                    foreach ($item in $initPlan.ToRestore) {
                        try {
                            if (($item.Source -in @('Baseline', 'BaselineLegacy')) -and $item.SkipDnsUserModified) {
                                $initCls = if ($item.PSObject.Properties['UserModifiedClassification'] -and $item.UserModifiedClassification) { [string]$item.UserModifiedClassification } else { 'OwnedUserModified' }
                                Write-Warn ('DNS preserved (' + $initCls + '): ' + $item.CurrentAlias + ' (' + $item.UserModifiedReason + ')')
                                continue
                            }
                            if ($item.WasStatic -and @($item.Ipv4Servers).Count -gt 0) {
                                Set-DnsClientServerAddress -InterfaceAlias $item.CurrentAlias -ServerAddresses @($item.Ipv4Servers) -ErrorAction SilentlyContinue
                            }
                            else {
                                Set-DnsClientServerAddress -InterfaceAlias $item.CurrentAlias -ResetServerAddresses -ErrorAction SilentlyContinue
                            }
                            $initRestoredOk++
                        }
                        catch { }
                    }
                    Write-Note ('restored original adapter DNS by GUID (LockPhysicalDns=false; restored=' + $initRestoredOk + ', disconnected=' + $initPlan.DisconnectedCount + ', preserved=' + $initPlan.UserModifiedDnsCount + ')')
                }
                try {
                    $cKeyInit = 'HKLM:\SOFTWARE\Policies\Google\Chrome'
                    $eKeyInit = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
                    if (Test-Path -LiteralPath $cKeyInit) {
                        if ($db -and ($db.PSObject.Properties.Name -contains 'ChromeDohMode') -and $null -ne $db.ChromeDohMode) {
                            New-ItemProperty -Path $cKeyInit -Name 'DnsOverHttpsMode' -Value ([string]$db.ChromeDohMode) -PropertyType String -Force | Out-Null
                        } else {
                            Remove-ItemProperty -Path $cKeyInit -Name 'DnsOverHttpsMode' -ErrorAction SilentlyContinue
                        }
                    }
                    if (Test-Path -LiteralPath $eKeyInit) {
                        if ($db -and ($db.PSObject.Properties.Name -contains 'EdgeDohMode') -and $null -ne $db.EdgeDohMode) {
                            New-ItemProperty -Path $eKeyInit -Name 'DnsOverHttpsMode' -Value ([string]$db.EdgeDohMode) -PropertyType String -Force | Out-Null
                        } else {
                            Remove-ItemProperty -Path $eKeyInit -Name 'DnsOverHttpsMode' -ErrorAction SilentlyContinue
                        }
                    }
                } catch { }
            }
        }

        elseif ($policy.StrictNrptDoh) {
            Set-GuardStrictNrptDoh -ServerAddress $targetDns -DohTemplate 'https://cloudflare-dns.com/dns-query'
        }

        # Step 2: Capture pristine Firewall baseline & install AI-Guard rules (with verified rollback safety net)
        if (-not $hasFwBaseline) {
            Write-Step ('step 2/4: capturing Firewall baseline and installing kernel WFP guard rules (' + $RollbackMinutes + '-min rollback timer)')
            $ksArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Get-PolicyScriptPath '02-killswitch.ps1'),
                '-Root', $Root, '-V2rayNRoot', $V2rayNRoot, '-TunName', $TunName, '-DnsServer', $targetDns,
                '-RollbackMinutes', ([string]$RollbackMinutes), '-SkipDnsCheck', '-AllowRemainingRules', '-Force')
            if (-not $policy.AllowCnDirect)        { $ksArgs += '-StrictKillSwitchOnly' }
            if (-not $policy.AllowLan)             { $ksArgs += '-SkipLanRule' }
            if (-not $policy.AllowNcsi)            { $ksArgs += '-SkipNcsiRule' }
            if (-not $policy.BlockWebRtcLeak)      { $ksArgs += '-SkipWebRtcBlock' }
            if (-not $policy.DisablePhysicalIpv6)  { $ksArgs += '-SkipIpv6Block' }
            if (-not $policy.QuarantineRogueAllow) { $ksArgs += '-KeepExistingAllowRules' }
            & $psExe @ksArgs
            if ($LASTEXITCODE -ne 0) { throw ('02-killswitch.ps1 exited with code ' + $LASTEXITCODE) }
            $timerArmed = Get-GuardRollbackTimerState
            if ($timerArmed.Verified -and $timerArmed.Armed) {
                Write-Ok ('auto-rollback safety timer verified: ' + $timerArmed.Detail)
                Add-ApplyStepRecord 'RollbackTimerArm' 'None' 'Armed' $timerArmed.Detail 'OK'
            }
            else {
                Write-Warn ('auto-rollback timer could not be verified: ' + $timerArmed.Detail)
                Add-ApplyStepRecord 'RollbackTimerArm' 'None' 'Armed' $timerArmed.Detail 'Warning'
            }
        }

        # Step 3: Separated verification (defer cancelling AI-Guard-Test-Rollback until all finalization steps pass)
        Write-Step 'step 3/4: verifying policy readback, basic connectivity, and proxy egress (rollback timer stays armed until finalization succeeds)'
        try {
            $depVer = Invoke-GuardDeploymentVerify -V2rayNRoot $V2rayNRoot -TunName $TunName -AllowCnDirect ([bool]$policy.AllowCnDirect) -RequireHardenedDns ([bool]($policy.LockPhysicalDns -or $policy.StrictNrptDoh)) -ExpectedEgressIps $ExpectedEgressIps
            Write-GuardDeploymentVerifyReport -VerifyResult $depVer
            if (-not $depVer.CanCommit) {
                throw ('deployment verification failed: ' + ($depVer.FailureReasons -join '; '))
            }
            Add-ApplyStepRecord 'ConnectivityVerify' 'Pending' 'Pass' $depVer.Summary 'OK'
            $pendingRollbackCancel = $true
        }
        catch {
            if ($ForceCommit) {
                Write-Warn ('deployment verification failed (' + $_.Exception.Message + '), but -ForceCommit specified')
                Add-ApplyStepRecord 'ConnectivityVerify' 'Pending' 'Pass' 'Forced' 'Warning' $_.Exception.Message
                $pendingRollbackCancel = $true
            }
            else {
                $timerStNow = Get-GuardRollbackTimerState
                Write-Warn ('deployment verification failed: ' + $_.Exception.Message)
                if ($timerStNow.Verified -and $timerStNow.Armed) {
                    Write-Warn ('Keeping AI-Guard-Test-Rollback safety timer armed (' + $timerStNow.Detail + ')! Fix TUN/network or click Rollback.')
                }
                else {
                    Write-Warn ('AI-Guard-Test-Rollback timer status unverified (' + $timerStNow.Detail + '). Fix TUN/network or run 09-rollback.ps1 manually.')
                }
                Add-ApplyStepRecord 'ConnectivityVerify' 'Pending' 'Pass' 'Failed' 'Failed' $_.Exception.Message
                $applyExitCode = 4
            }
        }
    }
}
else {
    # -------------------------------------------------------------- Incremental Update on Existing Deployment
    $txState.SystemChangesStarted = $true
    $dnsBackup = Get-BaselineDnsObject
    $applyFwCache = if (Get-Command New-GuardFwReadCache -ErrorAction SilentlyContinue) { New-GuardFwReadCache -Prefix 'AI-Guard-' } else { $null }
    $useApplyCom = [bool]($applyFwCache -and $applyFwCache.ComReady)
    $physAdaptersCached = @(Get-PhysicalAdaptersAll)
    $physAliasCached = @($physAdaptersCached | Select-Object -ExpandProperty Name)

    # Ensure core firewall rules exist; if missing, repair them via 02-killswitch.ps1 -Force -SkipRollbackTask
    $coreMissing = $false
    foreach ($coreRn in @('AI-Guard-Allow-TUN', 'AI-Guard-Allow-Node-TCP', 'AI-Guard-Allow-DoH-Ali', 'AI-Guard-Allow-DHCP')) {
        if ($useApplyCom) {
            if (-not (Get-GuardFwComRule -Cache $applyFwCache -DisplayName $coreRn)) { $coreMissing = $true; break }
        }
        else {
            if (-not (Get-NetFirewallRule -DisplayName $coreRn -ErrorAction SilentlyContinue)) { $coreMissing = $true; break }
        }
    }
    if ($coreMissing) {
        Write-Step 'recreating missing core firewall rules'
        $tunAdapter = Get-NetAdapter -ErrorAction SilentlyContinue |
            Where-Object { ($knownTuns -contains $_.Name) -or $_.InterfaceDescription -match '(?i)Wintun|sing-tun|Mihomo' } |
            Select-Object -First 1
        if ($tunAdapter) { $TunName = $tunAdapter.Name }
        $ksArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Get-PolicyScriptPath '02-killswitch.ps1'),
            '-Root', $Root, '-V2rayNRoot', $V2rayNRoot, '-TunName', $TunName, '-DnsServer', $targetDns,
            '-SkipRollbackTask', '-SkipDnsCheck', '-AllowRemainingRules', '-Force')
        if (-not $policy.AllowCnDirect)        { $ksArgs += '-StrictKillSwitchOnly' }
        if (-not $policy.AllowLan)             { $ksArgs += '-SkipLanRule' }
        if (-not $policy.AllowNcsi)            { $ksArgs += '-SkipNcsiRule' }
        if (-not $policy.BlockWebRtcLeak)      { $ksArgs += '-SkipWebRtcBlock' }
        if (-not $policy.DisablePhysicalIpv6)  { $ksArgs += '-SkipIpv6Block' }
        if (-not $policy.QuarantineRogueAllow) { $ksArgs += '-KeepExistingAllowRules' }
        & $psExe @ksArgs
        if ($LASTEXITCODE -ne 0) { throw ('02-killswitch.ps1 repair exited with code ' + $LASTEXITCODE) }
        if (Get-Command New-GuardFwReadCache -ErrorAction SilentlyContinue) {
            $applyFwCache = New-GuardFwReadCache -Prefix 'AI-Guard-'
            $useApplyCom = [bool]($applyFwCache -and $applyFwCache.ComReady)
        }
    }

    $needProfileFix = $true
    if ($useApplyCom -and $applyFwCache.FwPolicy) {
        try {
            $fp = $applyFwCache.FwPolicy
            if ($fp.FirewallEnabled(1) -and $fp.FirewallEnabled(2) -and $fp.FirewallEnabled(4) -and
                [int]$fp.DefaultOutboundAction(1) -eq 0 -and [int]$fp.DefaultOutboundAction(2) -eq 0 -and [int]$fp.DefaultOutboundAction(4) -eq 0) {
                $needProfileFix = $false
            }
        }
        catch { $needProfileFix = $true }
    }
    if ($needProfileFix) {
        Set-NetFirewallProfile -Profile Domain, Private, Public -DefaultOutboundAction Block -Enabled True
    }

    # Ensure AI-Guard-Allow-TUN(-Alt) only allows TUN IPs/subnets (prevents physical-IP bound sockets bypassing WFP)
    try {
        $physIpList = @(Get-NetIPAddress -InterfaceAlias $physAliasCached -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -and $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } |
            Select-Object -ExpandProperty IPAddress -Unique)
        $tunAdaptersAll = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { ($knownTuns -contains $_.Name) -or $_.InterfaceDescription -match '(?i)Wintun|sing-tun|Mihomo' })
        $tunIpList = @()
        if ($tunAdaptersAll.Count -gt 0) {
            $tunIpList = @(Get-NetIPAddress -InterfaceIndex @($tunAdaptersAll | Select-Object -ExpandProperty ifIndex) -ErrorAction SilentlyContinue |
                Where-Object { $_.IPAddress -and $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' -and $_.IPAddress -notlike 'fe80::*' -and ($physIpList -notcontains $_.IPAddress) } |
                ForEach-Object { ($_.IPAddress -split '%')[0] } | Select-Object -Unique)
        }
        $tunScope = @($tunIpList)
        foreach ($cidr in @('172.18.0.0/16', '172.19.0.0/16', '172.20.0.0/16', '198.18.0.0/15', '100.64.0.0/10')) {
            $overlap = $false
            $cp = $cidr -split '/'
            $nb = ([System.Net.IPAddress]::Parse($cp[0])).GetAddressBytes()
            $plen = [int]$cp[1]
            $mask = if ($plen -eq 0) { [uint32]0 } else { [uint32]::MaxValue -shl (32 - $plen) }
            $nhost = ([uint32]$nb[0] -shl 24) -bor ([uint32]$nb[1] -shl 16) -bor ([uint32]$nb[2] -shl 8) -bor [uint32]$nb[3]
            foreach ($pip in $physIpList) {
                $pb = ([System.Net.IPAddress]::Parse($pip)).GetAddressBytes()
                $ph = ([uint32]$pb[0] -shl 24) -bor ([uint32]$pb[1] -shl 16) -bor ([uint32]$pb[2] -shl 8) -bor [uint32]$pb[3]
                if (($ph -band $mask) -eq ($nhost -band $mask)) { $overlap = $true; break }
            }
            if (-not $overlap -and ($tunScope -notcontains $cidr)) { $tunScope += $cidr }
        }
        $tunScope += @('fc00::/7', 'fe80::/10')
        $tunScope = @($tunScope | Select-Object -Unique)
        foreach ($trName in @('AI-Guard-Allow-TUN', 'AI-Guard-Allow-TUN-Alt')) {
            $trCom = if ($useApplyCom) { Get-GuardFwComRule -Cache $applyFwCache -DisplayName $trName } else { $null }
            if ($useApplyCom -and (-not $trCom)) { continue }
            if ($useApplyCom -and $trCom -and $tunScope.Count -gt 0 -and (Test-GuardFwComRuleMatch -ComRule $trCom -Enabled $true -Action 1 -Direction 2 -Protocol 256 -LocalAddress $tunScope)) {
                continue
            }
            $trObj = if ($applyFwCache) { Get-GuardFwCimRuleCached -Cache $applyFwCache -Name $trName } else { Get-NetFirewallRule -Name $trName -ErrorAction SilentlyContinue }
            if ($trObj -and $tunScope.Count -gt 0) {
                Set-NetFirewallRule -InputObject $trObj -LocalAddress $tunScope -ErrorAction SilentlyContinue
                if ($applyFwCache) { Update-GuardFwCacheEntry -Cache $applyFwCache -DisplayName $trName }
            }
        }
        $tunNamesActive = @($tunAdaptersAll | Select-Object -ExpandProperty Name -Unique)
        $physAliasForTunBlk = $physAliasCached
        $physCidrsForTunBlk = @(Get-PhysicalEgressCidrsPolicy -PhysicalAlias $physAliasForTunBlk -TunAlias $tunNamesActive)
        if ($physCidrsForTunBlk.Count -eq 0) { $physCidrsForTunBlk = $physIpList }
        if ($tunNamesActive.Count -gt 0 -and $physCidrsForTunBlk.Count -gt 0) {
            $blkPhysCom = if ($useApplyCom) { Get-GuardFwComRule -Cache $applyFwCache -DisplayName 'AI-Guard-Block-PhysicalIP-On-TUN' } else { $null }
            if (-not ($useApplyCom -and $blkPhysCom -and (Test-GuardFwComRuleMatch -ComRule $blkPhysCom -Enabled $true -Action 0 -Direction 2 -Protocol 256 -LocalAddress $physCidrsForTunBlk -InterfaceAlias $tunNamesActive))) {
                $blkPhysTun = if ($applyFwCache) { Get-GuardFwCimRuleCached -Cache $applyFwCache -Name 'AI-Guard-Block-PhysicalIP-On-TUN' } else { Get-NetFirewallRule -Name 'AI-Guard-Block-PhysicalIP-On-TUN' -ErrorAction SilentlyContinue }
                if ($blkPhysTun) {
                    Set-NetFirewallRule -InputObject $blkPhysTun -InterfaceAlias $tunNamesActive -LocalAddress $physCidrsForTunBlk -Enabled True -ErrorAction SilentlyContinue
                }
                else {
                    New-NetFirewallRule -Name 'AI-Guard-Block-PhysicalIP-On-TUN' -DisplayName 'AI-Guard-Block-PhysicalIP-On-TUN' `
                        -Direction Outbound -Action Block -InterfaceAlias $tunNamesActive -LocalAddress $physCidrsForTunBlk -Protocol Any -Profile Any -Enabled True `
                        -Description 'Explicitly block sockets bound to physical NIC subnets from matching Xray TUN soft-permit on TUN interface.' | Out-Null
                }
                if ($applyFwCache) { Update-GuardFwCacheEntry -Cache $applyFwCache -DisplayName 'AI-Guard-Block-PhysicalIP-On-TUN' }
            }
        }
    }
    catch { }

    # 1. Traffic Routing & Firewall Boundary toggles
    Write-Step 'applying firewall & routing boundary policy'

    # 1a. AllowCnDirect
    if ($policy.AllowCnDirect) {
        $hasLegacyDnsBlk = $true
        if ($useApplyCom) {
            $hasLegacyDnsBlk = (@($applyFwCache.ComRules.Keys | Where-Object { ($_ -like 'AI-Guard-Block-DNS-*') -or ($_ -eq 'AI-Guard-Block-DoT') }).Count -gt 0)
        }
        if ($hasLegacyDnsBlk) {
            @(Get-NetFirewallRule -DisplayName 'AI-Guard-Block-DNS-*' -ErrorAction SilentlyContinue) +
            @(Get-NetFirewallRule -DisplayName 'AI-Guard-Block-DoT' -ErrorAction SilentlyContinue) |
                Where-Object { $_ } | Remove-NetFirewallRule -ErrorAction SilentlyContinue
        }
        $cnCom = if ($useApplyCom) { Get-GuardFwComRule -Cache $applyFwCache -DisplayName 'AI-Guard-Allow-CN' } else { $null }
        if (-not ($useApplyCom -and $cnCom -and [bool]$cnCom.Enabled)) {
            $cnRule = if ($applyFwCache) { Get-GuardFwCimRuleCached -Cache $applyFwCache -Name 'AI-Guard-Allow-CN' } else { Get-NetFirewallRule -Name 'AI-Guard-Allow-CN' -ErrorAction SilentlyContinue }
            if ($cnRule -and $cnRule.Enabled -ne 'True') {
                Enable-NetFirewallRule -InputObject $cnRule -ErrorAction SilentlyContinue
                if ($applyFwCache) { Update-GuardFwCacheEntry -Cache $applyFwCache -DisplayName 'AI-Guard-Allow-CN' }
            }
        }
        Write-Ok 'AllowCnDirect = ON (mainland-China direct allowlist active)'
    }
    else {
        $cnCom = if ($useApplyCom) { Get-GuardFwComRule -Cache $applyFwCache -DisplayName 'AI-Guard-Allow-CN' } else { $null }
        if ((-not $useApplyCom) -or ($cnCom -and [bool]$cnCom.Enabled)) {
            $cnRule = if ($applyFwCache) { Get-GuardFwCimRuleCached -Cache $applyFwCache -Name 'AI-Guard-Allow-CN' } else { Get-NetFirewallRule -Name 'AI-Guard-Allow-CN' -ErrorAction SilentlyContinue }
            if ($cnRule -and $cnRule.Enabled -eq 'True') {
                Disable-NetFirewallRule -InputObject $cnRule -ErrorAction SilentlyContinue
                if ($applyFwCache) { Update-GuardFwCacheEntry -Cache $applyFwCache -DisplayName 'AI-Guard-Allow-CN' }
            }
        }
        Write-Ok 'AllowCnDirect = OFF (strict global fail-closed lock active)'
    }

    # 1b. AllowLan
    $lanCom = if ($useApplyCom) { Get-GuardFwComRule -Cache $applyFwCache -DisplayName 'AI-Guard-Allow-LAN' } else { $null }
    if ($policy.AllowLan) {
        if (-not ($useApplyCom -and $lanCom -and [bool]$lanCom.Enabled)) {
            $lanRule = if ($applyFwCache) { Get-GuardFwCimRuleCached -Cache $applyFwCache -Name 'AI-Guard-Allow-LAN' } else { Get-NetFirewallRule -DisplayName 'AI-Guard-Allow-LAN' -ErrorAction SilentlyContinue | Select-Object -First 1 }
            if (-not $lanRule) {
                New-NetFirewallRule -Name 'AI-Guard-Allow-LAN' -DisplayName 'AI-Guard-Allow-LAN' `
                    -Direction Outbound -Action Allow -RemoteAddress @('LocalSubnet', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16') -Profile Any -Enabled True `
                    -Description 'Local subnet and private LAN subnets (RFC1918).' | Out-Null
            }
            elseif ($lanRule.Enabled -ne 'True') {
                Enable-NetFirewallRule -InputObject $lanRule -ErrorAction SilentlyContinue
            }
            if ($applyFwCache) { Update-GuardFwCacheEntry -Cache $applyFwCache -DisplayName 'AI-Guard-Allow-LAN' }
        }
        Write-Ok 'AllowLan = ON (LocalSubnet access enabled)'
    }
    else {
        if ((-not $useApplyCom) -or ($lanCom -and [bool]$lanCom.Enabled)) {
            $lanRule = if ($applyFwCache) { Get-GuardFwCimRuleCached -Cache $applyFwCache -Name 'AI-Guard-Allow-LAN' } else { Get-NetFirewallRule -DisplayName 'AI-Guard-Allow-LAN' -ErrorAction SilentlyContinue | Select-Object -First 1 }
            if ($lanRule -and $lanRule.Enabled -eq 'True') {
                Disable-NetFirewallRule -InputObject $lanRule -ErrorAction SilentlyContinue
                if ($applyFwCache) { Update-GuardFwCacheEntry -Cache $applyFwCache -DisplayName 'AI-Guard-Allow-LAN' }
            }
        }
        Write-Ok 'AllowLan = OFF (LocalSubnet isolated)'
    }

    # 1c. AllowNcsi
    $ncsiCom = if ($useApplyCom) { Get-GuardFwComRule -Cache $applyFwCache -DisplayName 'AI-Guard-Allow-NCSI' } else { $null }
    if ($policy.AllowNcsi) {
        if (-not ($useApplyCom -and $ncsiCom -and [bool]$ncsiCom.Enabled)) {
            $ncsiRule = if ($applyFwCache) { Get-GuardFwCimRuleCached -Cache $applyFwCache -Name 'AI-Guard-Allow-NCSI' } else { Get-NetFirewallRule -DisplayName 'AI-Guard-Allow-NCSI' -ErrorAction SilentlyContinue | Select-Object -First 1 }
            if (-not $ncsiRule) {
                New-NetFirewallRule -Name 'AI-Guard-Allow-NCSI' -DisplayName 'AI-Guard-Allow-NCSI' `
                    -Direction Outbound -Action Allow -Protocol TCP -RemoteAddress '13.107.4.52' -RemotePort @('80') `
                    -Profile Any -Enabled True `
                    -Description 'Windows NCSI connecttest.txt HTTP-80 probe (prevents false No-Internet globe when TUN is off).' | Out-Null
            }
            elseif ($ncsiRule.Enabled -ne 'True') {
                Enable-NetFirewallRule -InputObject $ncsiRule -ErrorAction SilentlyContinue
            }
            if ($applyFwCache) { Update-GuardFwCacheEntry -Cache $applyFwCache -DisplayName 'AI-Guard-Allow-NCSI' }
        }
        Write-Ok 'AllowNcsi = ON (Windows connectivity indicator probe allowed)'
    }
    else {
        if ((-not $useApplyCom) -or ($ncsiCom -and [bool]$ncsiCom.Enabled)) {
            $ncsiRule = if ($applyFwCache) { Get-GuardFwCimRuleCached -Cache $applyFwCache -Name 'AI-Guard-Allow-NCSI' } else { Get-NetFirewallRule -DisplayName 'AI-Guard-Allow-NCSI' -ErrorAction SilentlyContinue | Select-Object -First 1 }
            if ($ncsiRule -and $ncsiRule.Enabled -eq 'True') {
                Disable-NetFirewallRule -InputObject $ncsiRule -ErrorAction SilentlyContinue
                if ($applyFwCache) { Update-GuardFwCacheEntry -Cache $applyFwCache -DisplayName 'AI-Guard-Allow-NCSI' }
            }
        }
        Write-Ok 'AllowNcsi = OFF (NCSI probe blocked)'
    }

    # 1d. QuarantineRogueAllow
    $qFile = Join-Path $BackupDir 'auto-disabled-outbound-allow.json'
    if (-not $policy.QuarantineRogueAllow) {
        $restoredCnt = 0
        if (Test-Path -LiteralPath $qFile) {
            try {
                foreach ($qr in @((Read-GuardQuarantineList -Path $qFile).Items)) {
                    if ($qr.Name) {
                        Enable-NetFirewallRule -Name $qr.Name -ErrorAction SilentlyContinue
                        $restoredCnt++
                    }
                }
                Remove-Item -LiteralPath $qFile -Force -ErrorAction SilentlyContinue
            }
            catch { }
        }
        Write-Ok ('QuarantineRogueAllow = OFF (restored ' + $restoredCnt + ' dynamically quarantined rule(s))')
    }
    else {
        Write-Ok 'QuarantineRogueAllow = ON (outbound allow drift protection active)'
    }

    # 2. DNS & Leak-Shield Hardening toggles
    Write-Step 'applying DNS & leak-shield policy'
    if ($policy.StrictNrptDoh) {
        $activeTunNow = Get-NetAdapter -ErrorAction SilentlyContinue |
            Where-Object { $_.Status -eq 'Up' -and (($knownTuns -contains $_.Name) -or $_.InterfaceDescription -match '(?i)Wintun|sing-tun|Mihomo') } |
            Select-Object -First 1
        if (-not $activeTunNow) {
            Write-Warn 'TUN is currently OFF; Strict NRPT DoH (1.1.1.1) will block DNS resolution until TUN is turned ON.'
        }
        Set-GuardStrictNrptDoh -ServerAddress $targetDns -DohTemplate 'https://cloudflare-dns.com/dns-query'
        Write-Note 'StrictNrptDoh = ON; active physical DNS is verified before policy commit'
    }
    else {
        $oldNrpt = @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -like 'AI-Guard*' })
        if ($oldNrpt.Count -gt 0) {
            $oldNrpt | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue
            Write-Note 'removed AI-Guard NRPT rules'
        }
        if ($policy.LockPhysicalDns) {
            $dnsLockedAdapters = @(Get-PhysicalAdaptersAll)
            $incompleteDnsSet = Get-GuardIncompleteDnsBackupGuidSet -DnsBackupEntries $(if ($dnsBackup -and $dnsBackup.Dns) { @($dnsBackup.Dns) } else { @() })
            $dnsOkAdapters = New-Object System.Collections.Generic.List[object]
            $dnsFailCount = 0
            $dnsSkippedIncomplete = 0
            foreach ($pa in $dnsLockedAdapters) {
                if (-not (Test-GuardAdapterDnsWriteAllowed -Adapter $pa -IncompleteSet $incompleteDnsSet)) {
                    $dnsSkippedIncomplete++
                    Write-Warn ('SKIPPED DNS write on "' + $pa.Name + '": original DNS backup is incomplete')
                    continue
                }
                try {
                    Set-DnsClientServerAddress -InterfaceAlias $pa.Name -ServerAddresses $targetDns -ErrorAction Stop
                    $dnsOkAdapters.Add($pa)
                }
                catch {
                    $dnsFailCount++
                    $applyErrors.Add('failed to lock DNS on ' + $pa.Name + ': ' + $_.Exception.Message)
                    Write-Warn ('failed to lock DNS on ' + $pa.Name + ': ' + $_.Exception.Message)
                }
            }
            Update-ApplyAdapterOwnership -Adapters $dnsOkAdapters.ToArray() -DnsServers @($targetDns)
            if ($dnsFailCount -eq 0 -and $dnsSkippedIncomplete -eq 0) {
                Write-Ok ('LockPhysicalDns = ON (physical adapters locked to ' + $targetDns + ')')
            }
            else {
                Write-Warn ('LockPhysicalDns = ON (locked=' + $dnsOkAdapters.Count + ', failed=' + $dnsFailCount + ', skipped_incomplete_backup=' + $dnsSkippedIncomplete + ')')
            }
        }
        else {
            if ($dnsBackup -and $dnsBackup.Dns) {
                $dnsRestorePlan = Resolve-GuardAdapterRestorePlan -BackupEntries @($dnsBackup.Dns) -CurrentAdapters @(Get-PhysicalAdaptersAll) -BackupDir $BackupDir
                $dnsRestoredOk = 0
                $dnsRestoredFail = 0
                foreach ($item in $dnsRestorePlan.ToRestore) {
                    try {
                        if (($item.Source -in @('Baseline', 'BaselineLegacy')) -and $item.SkipDnsUserModified) {
                            $dCls = if ($item.PSObject.Properties['UserModifiedClassification'] -and $item.UserModifiedClassification) { [string]$item.UserModifiedClassification } else { 'OwnedUserModified' }
                            Write-Warn ('DNS preserved (' + $dCls + '): ' + $item.CurrentAlias + ' (' + $item.UserModifiedReason + ')')
                            continue
                        }
                        if ($item.WasStatic -and @($item.Ipv4Servers).Count -gt 0) {
                            Set-DnsClientServerAddress -InterfaceAlias $item.CurrentAlias -ServerAddresses @($item.Ipv4Servers) -ErrorAction Stop
                        }
                        else {
                            Set-DnsClientServerAddress -InterfaceAlias $item.CurrentAlias -ResetServerAddresses -ErrorAction Stop
                        }
                        $dnsRestoredOk++
                    }
                    catch {
                        $dnsRestoredFail++
                        $applyErrors.Add('failed to restore DNS on ' + $item.CurrentAlias + ': ' + $_.Exception.Message)
                        Write-Warn ('failed to restore DNS on ' + $item.CurrentAlias + ': ' + $_.Exception.Message)
                    }
                }
                $dnsOffSummary = 'restored=' + $dnsRestoredOk + ', disconnected=' + $dnsRestorePlan.DisconnectedCount + ', user_modified_preserved=' + $dnsRestorePlan.UserModifiedDnsCount
                if ($dnsRestoredFail -eq 0) {
                    Write-Ok ('LockPhysicalDns = OFF (restored original DNS by GUID: ' + $dnsOffSummary + ')')
                }
                else {
                    Write-Warn ('LockPhysicalDns = OFF (restore incomplete: ok=' + $dnsRestoredOk + ', failed=' + $dnsRestoredFail + '; ' + $dnsOffSummary + ')')
                }
            }
            else {
                $physOff = @(Get-PhysicalAdaptersAll)
                $curDnsMapOff = @{}
                foreach ($pa in $physOff) {
                    if (-not $pa.InterfaceGuid) { continue }
                    try { $curDnsMapOff[[string]$pa.InterfaceGuid] = @((Get-DnsClientServerAddress -InterfaceAlias $pa.Name -AddressFamily IPv4 -ErrorAction Stop).ServerAddresses) } catch { }
                }
                $ownOffPlan = Resolve-GuardOwnershipFallbackPlan -BackupDir $BackupDir -CurrentAdapters $physOff -CurrentDnsMap $curDnsMapOff
                $dnsRestoredOk = 0
                $dnsRestoredFail = 0
                foreach ($item in $ownOffPlan.ToRestore) {
                    try {
                        if ($item.WasStatic -and @($item.Ipv4Servers).Count -gt 0) {
                            Set-DnsClientServerAddress -InterfaceAlias $item.CurrentAlias -ServerAddresses @($item.Ipv4Servers) -ErrorAction Stop
                        }
                        else {
                            Set-DnsClientServerAddress -InterfaceAlias $item.CurrentAlias -ResetServerAddresses -ErrorAction Stop
                        }
                        $dnsRestoredOk++
                    }
                    catch {
                        $dnsRestoredFail++
                        $applyErrors.Add('failed to restore DNS on ' + $item.CurrentAlias + ': ' + $_.Exception.Message)
                        Write-Warn ('failed to restore DNS on ' + $item.CurrentAlias + ': ' + $_.Exception.Message)
                    }
                }
                foreach ($item in (@($ownOffPlan.UserModified) + @($ownOffPlan.NeedsConfirmation))) {
                    Write-Warn ('LockPhysicalDns = OFF: preserved DNS on "' + $item.CurrentAlias + '" (' + $item.Classification + '): ' + $item.Reason)
                }
                if ($dnsRestoredFail -eq 0) {
                    Write-Ok ('LockPhysicalDns = OFF (no DNS baseline; restored=' + $dnsRestoredOk + '; ' + $ownOffPlan.Summary + ')')
                }
                else {
                    Write-Warn ('LockPhysicalDns = OFF (no DNS baseline; restore incomplete: ok=' + $dnsRestoredOk + ', failed=' + $dnsRestoredFail + '; ' + $ownOffPlan.Summary + ')')
                }
            }
        }
    }

    $cPolKey = 'HKLM:\SOFTWARE\Policies\Google\Chrome'
    $ePolKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
    if ($policy.LockPhysicalDns -or $policy.StrictNrptDoh) {
        try {
            if (-not (Test-Path -LiteralPath $cPolKey)) { New-Item -Path $cPolKey -Force | Out-Null }
            New-ItemProperty -Path $cPolKey -Name 'DnsOverHttpsMode' -Value 'off' -PropertyType String -Force | Out-Null
            if (-not (Test-Path -LiteralPath $ePolKey)) { New-Item -Path $ePolKey -Force | Out-Null }
            New-ItemProperty -Path $ePolKey -Name 'DnsOverHttpsMode' -Value 'off' -PropertyType String -Force | Out-Null
            Write-Ok 'BrowserDoh = OFF (Chrome & Edge DnsOverHttpsMode=off; DNS routed via TUN)'
        } catch { }
        try {
            $cpApplied = @(Set-GuardChromePrivacyPolicy -Root $Root)
            Write-Ok ('ChromePrivacy = ON (NetworkPredictionOptions=2, BuiltInDnsClientEnabled=0' + $(if ($cpApplied.Count -gt 0) { ', updated=' + ($cpApplied -join ',') } else { '' }) + ')')
        } catch { }
    }
    else {
        try {
            if (Test-Path -LiteralPath $cPolKey) {
                if ($dnsBackup -and ($dnsBackup.PSObject.Properties.Name -contains 'ChromeDohMode') -and $null -ne $dnsBackup.ChromeDohMode) {
                    New-ItemProperty -Path $cPolKey -Name 'DnsOverHttpsMode' -Value ([string]$dnsBackup.ChromeDohMode) -PropertyType String -Force | Out-Null
                }
                else {
                    Remove-ItemProperty -Path $cPolKey -Name 'DnsOverHttpsMode' -ErrorAction SilentlyContinue
                }
            }
            if (Test-Path -LiteralPath $ePolKey) {
                if ($dnsBackup -and ($dnsBackup.PSObject.Properties.Name -contains 'EdgeDohMode') -and $null -ne $dnsBackup.EdgeDohMode) {
                    New-ItemProperty -Path $ePolKey -Name 'DnsOverHttpsMode' -Value ([string]$dnsBackup.EdgeDohMode) -PropertyType String -Force | Out-Null
                }
                else {
                    Remove-ItemProperty -Path $ePolKey -Name 'DnsOverHttpsMode' -ErrorAction SilentlyContinue
                }
            }
        } catch { }
        try {
            $rbCp = Remove-GuardChromePrivacyPolicy -Root $Root -BackupObject $dnsBackup
            foreach ($rcp in @($rbCp.Changed)) { Write-Note ('ChromePrivacy restore: ' + $rcp) }
        } catch { }
        Write-Ok 'BrowserDoh & ChromePrivacy = RESTORED (Chrome & Edge built-in DoH/prefetch/async-DNS restored)'
    }

    # 2b. DisableSmhnr & DisableLlmnrNetbios (guard New-Item with Test-Path!)
    $dnsPolKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
    $dnsSvcKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters'
    if (-not (Test-Path -LiteralPath $dnsPolKey)) {
        New-Item -Path $dnsPolKey -Force | Out-Null
    }
    if ($policy.DisableSmhnr) {
        New-ItemProperty -Path $dnsPolKey -Name 'DisableSmartNameResolution' -Value 1 -PropertyType DWord -Force | Out-Null
        if (Test-Path -LiteralPath $dnsSvcKey) {
            New-ItemProperty -Path $dnsSvcKey -Name 'DisableSmartNameResolution' -Value 1 -PropertyType DWord -Force | Out-Null
        }
        Write-Ok 'DisableSmhnr = ON (Smart Multi-Homed Name Resolution disabled)'
    }
    else {
        if ($dnsBackup -and ($dnsBackup.PSObject.Properties.Name -contains 'SmartNameResolutionPolicy') -and $null -ne $dnsBackup.SmartNameResolutionPolicy) {
            New-ItemProperty -Path $dnsPolKey -Name 'DisableSmartNameResolution' -Value ([int]$dnsBackup.SmartNameResolutionPolicy) -PropertyType DWord -Force | Out-Null
        }
        else {
            Remove-ItemProperty -Path $dnsPolKey -Name 'DisableSmartNameResolution' -ErrorAction SilentlyContinue
        }
        if (Test-Path -LiteralPath $dnsSvcKey) {
            if ($dnsBackup -and ($dnsBackup.PSObject.Properties.Name -contains 'SmartNameResolutionService') -and $null -ne $dnsBackup.SmartNameResolutionService) {
                New-ItemProperty -Path $dnsSvcKey -Name 'DisableSmartNameResolution' -Value ([int]$dnsBackup.SmartNameResolutionService) -PropertyType DWord -Force | Out-Null
            }
            else {
                Remove-ItemProperty -Path $dnsSvcKey -Name 'DisableSmartNameResolution' -ErrorAction SilentlyContinue
            }
        }
        Write-Ok 'DisableSmhnr = OFF (restored Windows default SMHNR)'
    }

    if ($policy.DisableLlmnrNetbios) {
        New-ItemProperty -Path $dnsPolKey -Name 'EnableMulticast' -Value 0 -PropertyType DWord -Force | Out-Null
        if (Test-Path -LiteralPath $dnsSvcKey) {
            New-ItemProperty -Path $dnsSvcKey -Name 'EnableMDNS' -Value 0 -PropertyType DWord -Force | Out-Null
        }
        foreach ($pa in (Get-PhysicalAdaptersAll)) {
            if ($pa.InterfaceGuid) {
                $nbk = 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\Tcpip_' + $pa.InterfaceGuid
                if (Test-Path -LiteralPath $nbk) {
                    New-ItemProperty -Path $nbk -Name 'NetbiosOptions' -Value 2 -PropertyType DWord -Force | Out-Null
                }
            }
        }
        Write-Ok 'DisableLlmnrNetbios = ON (LLMNR, mDNS & NetBIOS disabled)'
    }
    else {
        if ($dnsBackup -and $null -ne $dnsBackup.Llmnr) {
            New-ItemProperty -Path $dnsPolKey -Name 'EnableMulticast' -Value ([int]$dnsBackup.Llmnr) -PropertyType DWord -Force | Out-Null
        }
        else {
            Remove-ItemProperty -Path $dnsPolKey -Name 'EnableMulticast' -ErrorAction SilentlyContinue
        }
        if (Test-Path -LiteralPath $dnsSvcKey) {
            if ($dnsBackup -and ($dnsBackup.PSObject.Properties.Name -contains 'MdnsEnabled') -and $null -ne $dnsBackup.MdnsEnabled) {
                New-ItemProperty -Path $dnsSvcKey -Name 'EnableMDNS' -Value ([int]$dnsBackup.MdnsEnabled) -PropertyType DWord -Force | Out-Null
            }
            else {
                Remove-ItemProperty -Path $dnsSvcKey -Name 'EnableMDNS' -ErrorAction SilentlyContinue
            }
        }
        if ($dnsBackup -and $dnsBackup.Netbios) {
            foreach ($nb in @($dnsBackup.Netbios)) {
                $nbk = 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\' + $nb.Key
                if (Test-Path -LiteralPath $nbk) {
                    if ($null -eq $nb.NetbiosOptions) { Remove-ItemProperty -Path $nbk -Name 'NetbiosOptions' -ErrorAction SilentlyContinue }
                    else { New-ItemProperty -Path $nbk -Name 'NetbiosOptions' -Value ([int]$nb.NetbiosOptions) -PropertyType DWord -Force | Out-Null }
                }
            }
        }
        else {
            foreach ($pa in (Get-PhysicalAdaptersAll)) {
                if ($pa.InterfaceGuid) {
                    $nbk = 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\Tcpip_' + $pa.InterfaceGuid
                    if (Test-Path -LiteralPath $nbk) {
                        New-ItemProperty -Path $nbk -Name 'NetbiosOptions' -Value 0 -PropertyType DWord -Force | Out-Null
                    }
                }
            }
        }
        Write-Ok 'DisableLlmnrNetbios = OFF (restored default multicast & NetBIOS)'
    }

    # 2c. BlockWebRtcLeak (physical NIC STUN/TURN firewall rules + LocalIP subnet rules + 15-webrtc-browser-shield + Chrome/Edge policy)
    $wrtcPorts = @(Get-StunGuardPortStrings)
    $shieldScript = Get-PolicyScriptPath '15-webrtc-browser-shield.ps1'
    $wrtcUdpCom = if ($useApplyCom) { Get-GuardFwComRule -Cache $applyFwCache -DisplayName 'AI-Guard-Block-WebRTC-UDP' } else { $null }
    $wrtcTcpCom = if ($useApplyCom) { Get-GuardFwComRule -Cache $applyFwCache -DisplayName 'AI-Guard-Block-WebRTC-TCP' } else { $null }
    $wrtcLocUdpCom = if ($useApplyCom) { Get-GuardFwComRule -Cache $applyFwCache -DisplayName 'AI-Guard-Block-WebRTC-LocalIP-UDP' } else { $null }
    $wrtcLocTcpCom = if ($useApplyCom) { Get-GuardFwComRule -Cache $applyFwCache -DisplayName 'AI-Guard-Block-WebRTC-LocalIP-TCP' } else { $null }
    if ($policy.BlockWebRtcLeak) {
        $physAliasList = $physAliasCached
        if ($physAliasList.Count -gt 0) {
            if (-not ($useApplyCom -and $wrtcUdpCom -and (Test-GuardFwComRuleMatch -ComRule $wrtcUdpCom -Enabled $true -Action 0 -Direction 2 -Protocol 17 -RemotePort $wrtcPorts -InterfaceAlias $physAliasList))) {
                $ruleWrtcUdp = if ($applyFwCache) { Get-GuardFwCimRuleCached -Cache $applyFwCache -Name 'AI-Guard-Block-WebRTC-UDP' } else { Get-NetFirewallRule -Name 'AI-Guard-Block-WebRTC-UDP' -ErrorAction SilentlyContinue }
                if ($ruleWrtcUdp) {
                    Set-NetFirewallRule -InputObject $ruleWrtcUdp -InterfaceAlias $physAliasList -Enabled True -ErrorAction SilentlyContinue
                }
                else {
                    New-NetFirewallRule -Name 'AI-Guard-Block-WebRTC-UDP' -DisplayName 'AI-Guard-Block-WebRTC-UDP' `
                        -Direction Outbound -Action Block -Protocol UDP -RemotePort $wrtcPorts `
                        -InterfaceAlias $physAliasList -Profile Any -Enabled True `
                        -Description 'Block WebRTC STUN/TURN outbound UDP on physical NICs (anti-leak for all proxy cores).' | Out-Null
                }
                if ($applyFwCache) { Update-GuardFwCacheEntry -Cache $applyFwCache -DisplayName 'AI-Guard-Block-WebRTC-UDP' }
            }
            if (-not ($useApplyCom -and $wrtcTcpCom -and (Test-GuardFwComRuleMatch -ComRule $wrtcTcpCom -Enabled $true -Action 0 -Direction 2 -Protocol 6 -RemotePort $wrtcPorts -InterfaceAlias $physAliasList))) {
                $ruleWrtcTcp = if ($applyFwCache) { Get-GuardFwCimRuleCached -Cache $applyFwCache -Name 'AI-Guard-Block-WebRTC-TCP' } else { Get-NetFirewallRule -Name 'AI-Guard-Block-WebRTC-TCP' -ErrorAction SilentlyContinue }
                if ($ruleWrtcTcp) {
                    Set-NetFirewallRule -InputObject $ruleWrtcTcp -InterfaceAlias $physAliasList -Enabled True -ErrorAction SilentlyContinue
                }
                else {
                    New-NetFirewallRule -Name 'AI-Guard-Block-WebRTC-TCP' -DisplayName 'AI-Guard-Block-WebRTC-TCP' `
                        -Direction Outbound -Action Block -Protocol TCP -RemotePort $wrtcPorts `
                        -InterfaceAlias $physAliasList -Profile Any -Enabled True `
                        -Description 'Block WebRTC STUN/TURN outbound TCP on physical NICs (anti-leak for all proxy cores).' | Out-Null
                }
                if ($applyFwCache) { Update-GuardFwCacheEntry -Cache $applyFwCache -DisplayName 'AI-Guard-Block-WebRTC-TCP' }
            }
            $physCidrs = @(Get-PhysicalEgressCidrsPolicy -PhysicalAlias $physAliasList -TunAlias $knownTuns)
            if ($physCidrs.Count -gt 0) {
                if (-not ($useApplyCom -and $wrtcLocUdpCom -and (Test-GuardFwComRuleMatch -ComRule $wrtcLocUdpCom -Enabled $true -Action 0 -Direction 2 -Protocol 17 -LocalAddress $physCidrs -RemotePort $wrtcPorts))) {
                    $ruleWrtcLocalUdp = if ($applyFwCache) { Get-GuardFwCimRuleCached -Cache $applyFwCache -Name 'AI-Guard-Block-WebRTC-LocalIP-UDP' } else { Get-NetFirewallRule -Name 'AI-Guard-Block-WebRTC-LocalIP-UDP' -ErrorAction SilentlyContinue }
                    if ($ruleWrtcLocalUdp) {
                        Set-NetFirewallRule -InputObject $ruleWrtcLocalUdp -LocalAddress $physCidrs -Enabled True -ErrorAction SilentlyContinue
                    }
                    else {
                        New-NetFirewallRule -Name 'AI-Guard-Block-WebRTC-LocalIP-UDP' -DisplayName 'AI-Guard-Block-WebRTC-LocalIP-UDP' `
                            -Direction Outbound -Action Block -Protocol UDP -LocalAddress $physCidrs -RemotePort $wrtcPorts `
                            -Profile Any -Enabled True `
                            -Description 'Block WebRTC STUN/TURN UDP bound to physical NIC subnets even when TUN metric 0 captures ALE routing.' | Out-Null
                    }
                    if ($applyFwCache) { Update-GuardFwCacheEntry -Cache $applyFwCache -DisplayName 'AI-Guard-Block-WebRTC-LocalIP-UDP' }
                }
                if (-not ($useApplyCom -and $wrtcLocTcpCom -and (Test-GuardFwComRuleMatch -ComRule $wrtcLocTcpCom -Enabled $true -Action 0 -Direction 2 -Protocol 6 -LocalAddress $physCidrs -RemotePort $wrtcPorts))) {
                    $ruleWrtcLocalTcp = if ($applyFwCache) { Get-GuardFwCimRuleCached -Cache $applyFwCache -Name 'AI-Guard-Block-WebRTC-LocalIP-TCP' } else { Get-NetFirewallRule -Name 'AI-Guard-Block-WebRTC-LocalIP-TCP' -ErrorAction SilentlyContinue }
                    if ($ruleWrtcLocalTcp) {
                        Set-NetFirewallRule -InputObject $ruleWrtcLocalTcp -LocalAddress $physCidrs -Enabled True -ErrorAction SilentlyContinue
                    }
                    else {
                        New-NetFirewallRule -Name 'AI-Guard-Block-WebRTC-LocalIP-TCP' -DisplayName 'AI-Guard-Block-WebRTC-LocalIP-TCP' `
                            -Direction Outbound -Action Block -Protocol TCP -LocalAddress $physCidrs -RemotePort $wrtcPorts `
                            -Profile Any -Enabled True `
                            -Description 'Block WebRTC STUN/TURN TCP bound to physical NIC subnets even when TUN metric 0 captures ALE routing.' | Out-Null
                    }
                    if ($applyFwCache) { Update-GuardFwCacheEntry -Cache $applyFwCache -DisplayName 'AI-Guard-Block-WebRTC-LocalIP-TCP' }
                }
            }
        }
        if (Test-Path -LiteralPath $shieldScript) {
            try {
                $shieldV2Root = if ($policy -and $policy.V2rayNRoot) { [string]$policy.V2rayNRoot } else { $V2rayNRoot }
                $shieldArgs = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $shieldScript, '-Apply', '-Quiet', '-Root', $Root)
                if ($shieldV2Root) { $shieldArgs += @('-V2rayNRoot', $shieldV2Root) }
                & $psExe @shieldArgs | Out-Null
                if ($LASTEXITCODE -ne 0) {
                    $applyErrors.Add('15-webrtc-browser-shield.ps1 -Apply exited with code ' + $LASTEXITCODE)
                    Write-Warn ('15-webrtc-browser-shield.ps1 -Apply exited with code ' + $LASTEXITCODE)
                }
            }
            catch {
                $applyErrors.Add('15-webrtc-browser-shield.ps1 -Apply failed: ' + $_.Exception.Message)
                Write-Warn ('15-webrtc-browser-shield.ps1 -Apply failed: ' + $_.Exception.Message)
            }
        }
        try {
            $wrtcChanged = @(Set-GuardBrowserWebRtcPolicy -Root $Root)
            foreach ($c in $wrtcChanged) { Write-Note $c }
        } catch { }
        foreach ($conf in @(Get-GuardBrowserPolicyConflict)) {
            Write-Warn ('read-only conflict (not modified): ' + $conf.Key + ' ' + $conf.Name + ' = ' + $conf.Detail)
        }
        $wrtcSt = Get-GuardBrowserWebRtcStatus -Root $Root
        $edgeRow = @($wrtcSt.Rows | Where-Object { $_.Browser -eq 'Edge' })[0]
        if ($edgeRow.Applicability -ne 'Applies') {
            Write-Warn ('Edge ' + $edgeRow.PolicyName + ' is configured but is NOT applied: ' + $edgeRow.ApplicabilityNote)
        }
        Write-Ok 'BlockWebRtcLeak = ON (physical NIC + LocalIP subnet + browser shield + Chrome/Edge policy)'
    }
    else {
        foreach ($wrName in @('AI-Guard-Block-WebRTC-UDP', 'AI-Guard-Block-WebRTC-TCP', 'AI-Guard-Block-WebRTC-LocalIP-UDP', 'AI-Guard-Block-WebRTC-LocalIP-TCP')) {
            $wrCom = if ($useApplyCom) { Get-GuardFwComRule -Cache $applyFwCache -DisplayName $wrName } else { $null }
            if ((-not $useApplyCom) -or ($wrCom -and [bool]$wrCom.Enabled)) {
                $wr = if ($applyFwCache) { Get-GuardFwCimRuleCached -Cache $applyFwCache -Name $wrName } else { Get-NetFirewallRule -Name $wrName -ErrorAction SilentlyContinue }
                if ($wr -and $wr.Enabled -eq 'True') {
                    Disable-NetFirewallRule -InputObject $wr -ErrorAction SilentlyContinue
                    if ($applyFwCache) { Update-GuardFwCacheEntry -Cache $applyFwCache -DisplayName $wrName }
                }
            }
        }
        if (Test-Path -LiteralPath $shieldScript) {
            try {
                & $psExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $shieldScript -Remove -Quiet | Out-Null
            } catch { }
        }
        try {
            Get-NetFirewallRule -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -match '^AI-Guard-Block-WebRTC-(?:.+-PhysUDP|.+-CoreSTUN-(?:UDP|TCP))$' -and $_.Enabled -eq 'True' } |
                Disable-NetFirewallRule -ErrorAction SilentlyContinue
        } catch { }
        try {
            $rb = Remove-GuardBrowserWebRtcPolicy -Root $Root -BackupObject $dnsBackup
            foreach ($c in @($rb.Changed)) { Write-Note $c }
            foreach ($lg in @($rb.LegacyIgnored)) {
                Write-Note ('ignored historical backup field ' + $lg.Field + ' = ' + $lg.Value + ' (' + $GuardBrowserPolicy.LegacyWebRtcName + ' is never restored)')
            }
        } catch { }
        Write-Ok 'BlockWebRtcLeak = OFF (WebRTC STUN block rules disabled & browser policies restored)'
    }

    # 3. IPv6 & Dual-Stack Precedence toggles
    Write-Step 'applying IPv6 & dual-stack precedence policy'
    if ($policy.DisablePhysicalIpv6) {
        foreach ($pa in $physAdaptersCached) {
            try {
                $b = Get-NetAdapterBinding -Name $pa.Name -ComponentID 'ms_tcpip6' -ErrorAction SilentlyContinue
                if ($b -and $b.Enabled) {
                    Disable-NetAdapterBinding -Name $pa.Name -ComponentID 'ms_tcpip6' -ErrorAction SilentlyContinue
                }
            }
            catch { }
        }
        $hasV6Boot = $true
        if ($useApplyCom) {
            $hasV6Boot = [bool]((Get-GuardFwComRule -Cache $applyFwCache -DisplayName 'AI-Guard-Allow-DHCPv6') -or (Get-GuardFwComRule -Cache $applyFwCache -DisplayName 'AI-Guard-Allow-NDP'))
        }
        if ($hasV6Boot) {
            Get-NetFirewallRule -Name 'AI-Guard-Allow-DHCPv6', 'AI-Guard-Allow-NDP' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
        }
        Write-Ok 'DisablePhysicalIpv6 = ON (ms_tcpip6 unbound on physical adapters)'
        Update-ApplyAdapterOwnership -Adapters $physAdaptersCached -Ipv6State $false
    }
    else {
        $hpFile = Join-Path $BackupDir 'hotplug-ipv6.json'
        $hpEntriesInc = @()
        if (Test-Path -LiteralPath $hpFile) {
            try { $hpEntriesInc = @(Get-Content -LiteralPath $hpFile -Raw -Encoding UTF8 | ConvertFrom-Json) } catch { }
        }
        $physNow = @(Get-PhysicalAdaptersAll)
        if ($dnsBackup -and $dnsBackup.Dns) {
            $v6Plan = Resolve-GuardAdapterRestorePlan -BackupEntries @($dnsBackup.Dns) -CurrentAdapters $physNow -HotplugEntries $hpEntriesInc
            foreach ($item in $v6Plan.ToRestore) {
                if ((-not $item.HasIpv6State) -or $item.Ipv6Binding) {
                    try { Enable-NetAdapterBinding -Name $item.CurrentAlias -ComponentID 'ms_tcpip6' -ErrorAction SilentlyContinue } catch { }
                }
            }
        }
        else {
            foreach ($pa in $physNow) {
                try { Enable-NetAdapterBinding -Name $pa.Name -ComponentID 'ms_tcpip6' -ErrorAction SilentlyContinue } catch { }
            }
        }
        $v6BlkRule = Get-NetFirewallRule -Name 'AI-Guard-Block-Foreign-Physical-IPv6' -ErrorAction SilentlyContinue
        if ($v6BlkRule -and $v6BlkRule.Enabled -eq 'True') {
            Disable-NetFirewallRule -InputObject $v6BlkRule -ErrorAction SilentlyContinue
        }

        $dhcp6Rule = Get-NetFirewallRule -Name 'AI-Guard-Allow-DHCPv6' -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($dhcp6Rule) {
            try {
                Set-NetFirewallRule -InputObject $dhcp6Rule -Protocol UDP -LocalPort @('546') -RemotePort @('547') -RemoteAddress @('fe80::/10', 'ff02::1:2') -InterfaceAlias 'Any' -Enabled True -ErrorAction Stop
            }
            catch {
                $dhcp6Rule | Remove-NetFirewallRule -ErrorAction SilentlyContinue
                New-NetFirewallRule -Name 'AI-Guard-Allow-DHCPv6' -DisplayName 'AI-Guard-Allow-DHCPv6' `
                    -Direction Outbound -Action Allow -Protocol UDP -LocalPort @('546') -RemotePort @('547') `
                    -RemoteAddress @('fe80::/10', 'ff02::1:2') -Profile Any -Enabled True `
                    -Description 'Link-local DHCPv6 lease renewal when temporary IPv6 is enabled.' | Out-Null
            }
        }
        else {
            New-NetFirewallRule -Name 'AI-Guard-Allow-DHCPv6' -DisplayName 'AI-Guard-Allow-DHCPv6' `
                -Direction Outbound -Action Allow -Protocol UDP -LocalPort @('546') -RemotePort @('547') `
                -RemoteAddress @('fe80::/10', 'ff02::1:2') -Profile Any -Enabled True `
                -Description 'Link-local DHCPv6 lease renewal when temporary IPv6 is enabled.' | Out-Null
        }

        $ndpRule = Get-NetFirewallRule -Name 'AI-Guard-Allow-NDP' -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($ndpRule) {
            try {
                Set-NetFirewallRule -InputObject $ndpRule -Protocol ICMPv6 -IcmpType @('133', '134', '135', '136') -RemoteAddress @('fe80::/10', 'ff02::/16') -InterfaceAlias 'Any' -Enabled True -ErrorAction Stop
            }
            catch {
                $ndpRule | Remove-NetFirewallRule -ErrorAction SilentlyContinue
                New-NetFirewallRule -Name 'AI-Guard-Allow-NDP' -DisplayName 'AI-Guard-Allow-NDP' `
                    -Direction Outbound -Action Allow -Protocol ICMPv6 -IcmpType @('133', '134', '135', '136') `
                    -RemoteAddress @('fe80::/10', 'ff02::/16') -Profile Any -Enabled True `
                    -Description 'Link-local IPv6 NDP (RS/RA/NS/NA) when temporary IPv6 is enabled.' | Out-Null
            }
        }
        else {
            New-NetFirewallRule -Name 'AI-Guard-Allow-NDP' -DisplayName 'AI-Guard-Allow-NDP' `
                -Direction Outbound -Action Allow -Protocol ICMPv6 -IcmpType @('133', '134', '135', '136') `
                -RemoteAddress @('fe80::/10', 'ff02::/16') -Profile Any -Enabled True `
                -Description 'Link-local IPv6 NDP (RS/RA/NS/NA) when temporary IPv6 is enabled.' | Out-Null
        }
        Write-Ok 'DisablePhysicalIpv6 = OFF (restored ms_tcpip6 binding on physical adapters)'
        Write-Ok 'temporary IPv6 bootstrap rules active (AI-Guard-Allow-DHCPv6 + AI-Guard-Allow-NDP, link-local only)'
    }

    $tcpip6Key = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters'
    if ($policy.PreferIpv4Prefix) {
        if (-not (Test-Path -LiteralPath $tcpip6Key)) { New-Item -Path $tcpip6Key -Force | Out-Null }
        $curDc = (Get-ItemProperty -LiteralPath $tcpip6Key -ErrorAction SilentlyContinue).DisabledComponents
        $newDc = if (-not $policy.DisablePhysicalIpv6) { 0x20 } elseif ($null -ne $curDc) { ([int]$curDc -bor 0x20) } else { 0x20 }
        New-ItemProperty -Path $tcpip6Key -Name 'DisabledComponents' -Value $newDc -PropertyType DWord -Force | Out-Null
        netsh interface ipv6 set prefixpolicy ::ffff:0:0/96 50 4 | Out-Null
        Write-Ok ('PreferIpv4Prefix = ON (::ffff:0:0/96 precedence 50 > ::/0 40, DisabledComponents=0x' + ('{0:x}' -f $newDc) + ')')
    }
    else {
        if (Test-Path -LiteralPath $tcpip6Key) {
            if ($dnsBackup -and ($dnsBackup.PSObject.Properties.Name -contains 'Tcpip6DisabledComponents')) {
                if ($null -eq $dnsBackup.Tcpip6DisabledComponents) {
                    Remove-ItemProperty -Path $tcpip6Key -Name 'DisabledComponents' -ErrorAction SilentlyContinue
                }
                else {
                    New-ItemProperty -Path $tcpip6Key -Name 'DisabledComponents' -Value ([int]$dnsBackup.Tcpip6DisabledComponents) -PropertyType DWord -Force | Out-Null
                }
            }
            else {
                $curDc = (Get-ItemProperty -LiteralPath $tcpip6Key -ErrorAction SilentlyContinue).DisabledComponents
                if ($null -ne $curDc) {
                    $clearedDc = ([int]$curDc -band (-bnot 0x20))
                    if ($clearedDc -eq 0) { Remove-ItemProperty -Path $tcpip6Key -Name 'DisabledComponents' -ErrorAction SilentlyContinue }
                    else { New-ItemProperty -Path $tcpip6Key -Name 'DisabledComponents' -Value $clearedDc -PropertyType DWord -Force | Out-Null }
                }
            }
        }
        $restorePrec = if ($dnsBackup -and $dnsBackup.Ipv4PrefixPolicy -and $dnsBackup.Ipv4PrefixPolicy.Precedence) { [int]$dnsBackup.Ipv4PrefixPolicy.Precedence } else { 35 }
        $restoreLbl  = if ($dnsBackup -and $dnsBackup.Ipv4PrefixPolicy -and $null -ne $dnsBackup.Ipv4PrefixPolicy.Label) { [int]$dnsBackup.Ipv4PrefixPolicy.Label } else { 4 }
        netsh interface ipv6 set prefixpolicy ::ffff:0:0/96 $restorePrec $restoreLbl | Out-Null
        Write-Ok ('PreferIpv4Prefix = OFF (restored ::ffff:0:0/96 precedence=' + $restorePrec + ')')
    }

    # 4. Domestic NTP toggle
    $w32Key = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters'
    if ($policy.DomesticNtp) {
        if (Test-Path -LiteralPath $w32Key) {
            $curNtp = [string](Get-ItemProperty -LiteralPath $w32Key -ErrorAction SilentlyContinue).NtpServer
            # Healthy = names a known-working domestic peer and no longer carries the dead www.time.ac.cn.
            if ($curNtp -notmatch '(?i)(aliyun|tencent|ntsc\.ac\.cn|203\.107\.6\.88)' -or $curNtp -match '(?i)www\.time\.ac\.cn') {
                New-ItemProperty -Path $w32Key -Name 'NtpServer' -Value 'ntp.aliyun.com,0x9 ntp.tencent.com,0x9 ntp.ntsc.ac.cn,0x9' -PropertyType String -Force | Out-Null
                $w32svc = Get-Service -Name w32time -ErrorAction SilentlyContinue
                if ($w32svc -and $w32svc.Status -eq 'Running') { w32tm /config /update 2>$null | Out-Null; w32tm /resync /nowait 2>$null | Out-Null }
            }
        }
        Write-Ok 'DomesticNtp = ON (domestic NTP peers configured)'
    }
    else {
        if ((Test-Path -LiteralPath $w32Key) -and $dnsBackup -and $dnsBackup.NtpServer) {
            New-ItemProperty -Path $w32Key -Name 'NtpServer' -Value ([string]$dnsBackup.NtpServer) -PropertyType String -Force | Out-Null
            $w32svc = Get-Service -Name w32time -ErrorAction SilentlyContinue
            if ($w32svc -and $w32svc.Status -eq 'Running') { w32tm /config /update 2>$null | Out-Null }
        }
        Write-Ok 'DomesticNtp = OFF (restored baseline NTP server)'
    }
}

# ------------------------------------------------------------------ Common Finalization (Mode Pass, ACL before Tasks, Tasks, Deferred Commit)
if ($applyExitCode -eq 0) {
    if ($policy.StrictNrptDoh) {
        $strictBaseDns = if ($dnsBackup -and $dnsBackup.Dns) { @($dnsBackup.Dns) } else { $dbStrict = Get-BaselineDnsObject; if ($dbStrict -and $dbStrict.Dns) { @($dbStrict.Dns) } else { @() } }
        $strictIncompleteSet = Get-GuardIncompleteDnsBackupGuidSet -DnsBackupEntries $strictBaseDns
        $strictCandidates = @(Get-PhysicalAdaptersAll | Where-Object { $_.Status -eq 'Up' })
        $strictDnsAdapters = New-Object System.Collections.Generic.List[object]
        foreach ($pa in $strictCandidates) {
            if (-not (Test-GuardAdapterDnsWriteAllowed -Adapter $pa -IncompleteSet $strictIncompleteSet)) {
                Write-Warn ('SKIPPED Strict DoH DNS write on "' + $pa.Name + '": original DNS backup is incomplete')
                continue
            }
            Set-DnsClientServerAddress -InterfaceAlias $pa.Name -ServerAddresses '1.1.1.1' -ErrorAction Stop
            $dnsState = @(Get-DnsClientServerAddress -InterfaceIndex $pa.ifIndex -AddressFamily IPv4 -ErrorAction Stop |
                ForEach-Object { @($_.ServerAddresses) })
            if (($dnsState.Count -ne 1) -or ($dnsState[0] -ne '1.1.1.1')) {
                throw ('Strict NRPT DoH physical DNS readback mismatch on ' + $pa.Name + ': ' + ($dnsState -join ','))
            }
            $strictDnsAdapters.Add($pa)
        }
        if ($strictDnsAdapters.Count -gt 0) {
            Update-ApplyAdapterOwnership -Adapters $strictDnsAdapters.ToArray() -DnsServers @('1.1.1.1')
        }
    }
    Write-Step 'synchronizing proxy node & multi-core companion firewall rules'
    $syncNodeScript = Get-PolicyScriptPath '10-sync-node-rule.ps1'
    $v2ConfigFile = Join-Path $V2rayNRoot 'binConfigs\config.json'
    if (Test-Path -LiteralPath $syncNodeScript) {
        if (Test-Path -LiteralPath $v2ConfigFile) {
            try {
                Invoke-GuardChild -ScriptPath $syncNodeScript -ChildArgs @('-Root', $Root, '-V2rayNRoot', $V2rayNRoot) -Label '10-sync-node-rule.ps1'
                Write-Ok 'multi-core node rules synchronized (xray, sing-box, v2rayN across active config.json ports)'
            }
            catch {
                $applyErrors.Add($_.Exception.Message)
                Write-Warn ('node rule synchronization failed: ' + $_.Exception.Message)
            }
        }
        else {
            Write-Note ('node rule synchronization skipped (config.json not found at ' + $v2ConfigFile + ')')
        }
    }

    # Clear Protected persistence lock if user explicitly applied a policy enabling AllowCnDirect (#10)
    $protectedLockPath = Join-Path $BackupDir 'protected-lock.flag'
    if ([bool]$policy.AllowCnDirect -and (Test-Path -LiteralPath $protectedLockPath)) {
        Remove-Item -LiteralPath $protectedLockPath -Force -ErrorAction SilentlyContinue
        Write-Ok 'cleared Protected mode lock (AllowCnDirect enabled by applied policy)'
    }

    Write-Step 'synchronizing active guard state'
    try {
        $modeSyncArgs = @('-Root', $Root, '-V2rayNRoot', $V2rayNRoot, '-DnsServer', $targetDns, '-Quiet')
        if ([bool]$policy.AllowCnDirect) { $modeSyncArgs += '-ClearProtectedLock' }
        Invoke-GuardChild -ScriptPath (Get-PolicyScriptPath '07-mode.ps1') -ChildArgs $modeSyncArgs -Label '07-mode.ps1 sync'
    }
    catch {
        $applyErrors.Add($_.Exception.Message)
        Write-Warn ('07-mode.ps1 synchronization failed: ' + $_.Exception.Message)
    }

    # ACL & SYSTEM Task lifecycle (#01 / #05):
    #   - Lock ACL BEFORE registering SYSTEM tasks.
    #   - Remove & verify ALL SYSTEM tasks BEFORE allowing ACL unlock!
    $aclHardenedOk = $false
    $enforceAclLock = [bool]$policy.HardenInstallAcl
    if ($policy.ZeroResidentMonitor -and (-not $enforceAclLock)) {
        Write-Warn 'ZeroResidentMonitor=ON requires a locked ACL on the SYSTEM script root; enforcing HardenInstallAcl.'
        $enforceAclLock = $true
    }
    $aclScript = Get-PolicyScriptPath '13-harden-acl.ps1'
    $pendingAclUnlock = $false
    if (Test-Path -LiteralPath $aclScript) {
        if ($enforceAclLock) {
            try {
                Invoke-GuardChild -ScriptPath $aclScript -ChildArgs @('-Root', $Root, '-SkipVerification', '-SkipRegression') -Label '13-harden-acl.ps1' | Out-Null
                $aclHardenedOk = $true
                Write-Ok ('HardenInstallAcl = ON (' + $Root + ' locked to Administrators/SYSTEM write-only)')
            }
            catch {
                $applyErrors.Add($_.Exception.Message)
                Write-Warn ('ACL hardening failed: ' + $_.Exception.Message)
            }
        }
        else {
            $pendingAclUnlock = $true
        }
    }
    else {
        $applyErrors.Add('required script missing: ' + $aclScript)
    }

    if ($policy.ZeroResidentMonitor) {
        if (-not $aclHardenedOk) {
            $applyErrors.Add('refused to register SYSTEM tasks because install ACL hardening did not succeed')
            Write-Warn 'Refused to register SYSTEM auto-repair tasks while install directory ACL lock failed!'
        }
        else {
            $taskArgs = @('-Root', $Root, '-V2rayNRoot', $V2rayNRoot, '-DnsServer', $targetDns, '-InstallTasks', '-Quiet')
            if (-not $policy.AutoNodeSync)         { $taskArgs += '-DisableAutoNodeSync' }
            if (-not $policy.QuarantineRogueAllow) { $taskArgs += '-SkipQuarantineAllowRules' }
            if (-not $policy.AutoHealStaleProxy)   { $taskArgs += '-SkipStaleProxyHeal' }
            try {
                Invoke-GuardChild -ScriptPath (Get-PolicyScriptPath '07-mode.ps1') -ChildArgs $taskArgs -Label '07-mode.ps1 -InstallTasks'
                $evTask = Get-ScheduledTask -TaskName 'AI-Guard-Mode-Event' -ErrorAction SilentlyContinue
                $fbTask = Get-ScheduledTask -TaskName 'AI-Guard-Mode-Fallback' -ErrorAction SilentlyContinue
                if (-not $evTask -or -not $fbTask) {
                    throw ('task verification failed (event=' + [bool]$evTask + ', fallback=' + [bool]$fbTask + ')')
                }
                Write-Ok 'ZeroResidentMonitor = ON (AI-Guard-Mode-Event + Fallback tasks registered, 0 MB idle RAM)'
            }
            catch {
                $applyErrors.Add($_.Exception.Message)
                Write-Warn ('task registration failed (' + $_.Exception.Message + ') - run scripts\17-autorepair-task.ps1 -Install elevated')
            }
        }
    }
    else {
        try {
            Invoke-GuardChild -ScriptPath (Get-PolicyScriptPath '07-mode.ps1') -ChildArgs @('-RemoveTasks', '-Root', $Root, '-Quiet') -Label '07-mode.ps1 -RemoveTasks'
            Write-Ok 'ZeroResidentMonitor = OFF (background tasks unregistered)'
        }
        catch {
            $applyErrors.Add($_.Exception.Message)
            Write-Warn ('failed to unregister background tasks: ' + $_.Exception.Message)
        }
    }

    # ------------------------------------------------------------------ Enforce System Proxy Policy (AutoSystemProxy ON/OFF)
    if ($policy.AutoSystemProxy) {
        Write-Step ('enforcing AutoSystemProxy = ON (scope=' + $ProxyScope + ', v2rayN SysProxyType = 1, dynamic local proxy port)')
        $spRes = Set-GuardSystemProxyState -Enable $true -V2Root $V2rayNRoot -OnlyEnableWinInetIfCoreReady -Scope $ProxyScope -RootDir $Root
        Write-GuardProxyResultSummary -ProxyRes $spRes
        Add-ApplyStepRecord 'AutoSystemProxy' 'Unknown' ('ON(' + $spRes.ProxyServer + ')') ($spRes.WinInet.Status + '/v2=' + $spRes.V2rayN.Status) $spRes.OverallStatus $spRes.Summary
        if ($spRes.OverallStatus -eq 'Failed' -or $spRes.OverallStatus -eq 'Partial') {
            $applyErrors.Add('AutoSystemProxy enforcement (' + $spRes.OverallStatus + '): ' + $spRes.Summary)
        }
    }
    else {
        Write-Step ('enforcing AutoSystemProxy = OFF (scope=' + $ProxyScope + ', clearing WinINET system proxy and setting v2rayN SysProxyType = 0)')
        $spRes = Set-GuardSystemProxyState -Enable $false -V2Root $V2rayNRoot -Scope $ProxyScope -RootDir $Root
        Write-GuardProxyResultSummary -ProxyRes $spRes
        Add-ApplyStepRecord 'AutoSystemProxy' 'Unknown' 'OFF' ($spRes.WinInet.Status + '/v2=' + $spRes.V2rayN.Status) $spRes.OverallStatus $spRes.Summary
        if ($spRes.OverallStatus -eq 'Failed' -or $spRes.OverallStatus -eq 'Partial') {
            $applyErrors.Add('AutoSystemProxy clear (' + $spRes.OverallStatus + '): ' + $spRes.Summary)
        }
    }

    try { Clear-DnsClientCache -ErrorAction SilentlyContinue } catch { }
    ipconfig.exe /flushdns | Out-Null

    # Retry after a failed fresh deploy: verify again before cancelling a still-armed rollback timer.
    if ($applyErrors.Count -eq 0 -and -not $pendingRollbackCancel) {
        $retryRb = Resolve-GuardRetryRollbackVerification -AlreadyPendingCancel $false -ForceCommit ([bool]$ForceCommit) -VerifyHook {
            Invoke-GuardDeploymentVerify -V2rayNRoot $V2rayNRoot -TunName $TunName -AllowCnDirect ([bool]$policy.AllowCnDirect) -RequireHardenedDns ([bool]($policy.LockPhysicalDns -or $policy.StrictNrptDoh)) -ExpectedEgressIps $ExpectedEgressIps
        }
        if ($retryRb.PSObject.Properties['TimerVerified'] -and (-not $retryRb.TimerVerified)) {
            Write-Warn ('could not verify AI-Guard-Test-Rollback timer state (' + $retryRb.TimerDetail + '); auto-rollback status is unknown')
            Add-ApplyStepRecord 'RetryRollbackVerify' 'Unknown' 'Verified' 'Unverified' 'Warning' $retryRb.TimerDetail
            $applyErrors.Add('rollback timer state unverified: ' + $retryRb.TimerDetail)
        }
        elseif ($retryRb.TimerWasArmed) {
            Write-Step ('detected armed AI-Guard-Test-Rollback (' + $retryRb.TimerDetail + '); re-verifying deployment before committing')
            if ($null -ne $retryRb.VerifyResult) { Write-GuardDeploymentVerifyReport -VerifyResult $retryRb.VerifyResult }
            if ($retryRb.ShouldCancelRollback) {
                $pendingRollbackCancel = $true
                if ($retryRb.Forced) {
                    Write-Warn ('retry deployment verification failed (' + $retryRb.FailureMessage + '), but -ForceCommit specified')
                    Add-ApplyStepRecord 'RetryRollbackVerify' 'Armed' 'Pass' 'Forced' 'Warning' $retryRb.FailureMessage
                }
                else {
                    Add-ApplyStepRecord 'RetryRollbackVerify' 'Armed' 'Pass' $retryRb.VerifyResult.Summary 'OK'
                }
            }
            else {
                Write-Warn ('deployment verification failed while AI-Guard-Test-Rollback is still armed: ' + $retryRb.FailureMessage)
                Write-Warn ('Keeping AI-Guard-Test-Rollback safety timer armed (' + $retryRb.TimerDetail + ')! Fix TUN/network or click Rollback.')
                Add-ApplyStepRecord 'RetryRollbackVerify' 'Armed' 'Pass' 'Failed' 'Failed' $retryRb.FailureMessage
                $applyExitCode = 4
            }
        }
    }

    $policyCommittedOk = $false
    if ($applyErrors.Count -gt 0) {
        $applyExitCode = 5
        if ($pendingRollbackCancel) {
            $timerStill = Get-GuardRollbackTimerState
            Write-Warn ('Keeping AI-Guard-Test-Rollback safety timer armed (' + $timerStill.Detail + ') because finalization had errors!')
        }
    }
    elseif ($applyExitCode -eq 0) {
        $finalizeRes = Invoke-GuardFinalizePolicyCommit -CommitPolicyHook $txCommitPolicy -ShouldCancelRollback ([bool]$pendingRollbackCancel) -CancelRollbackHook {
            $rbPre = Get-GuardRollbackTimerState
            if (-not $rbPre.Verified) {
                throw ('cannot verify AI-Guard-Test-Rollback before cancel: ' + $rbPre.Detail)
            }
            if ($rbPre.Armed -or $rbPre.Detail -ne 'task not registered') {
                Unregister-ScheduledTask -TaskName 'AI-Guard-Test-Rollback' -Confirm:$false -ErrorAction Stop
                $rbPost = Get-GuardRollbackTimerState
                if (-not $rbPost.Verified) {
                    throw ('cannot verify AI-Guard-Test-Rollback removal: ' + $rbPost.Detail)
                }
                if ($rbPost.Armed -or $rbPost.Detail -ne 'task not registered') {
                    throw 'AI-Guard-Test-Rollback still registered after Unregister-ScheduledTask'
                }
                Write-Ok 'auto-rollback safety timer cancelled (deployment verified & committed)'
            }
        }

        if (-not $finalizeRes.PolicyCommitted) {
            $applyExitCode = 5
            Add-ApplyStepRecord 'PolicyCommit' 'Staged' 'Committed' 'Failed' 'Failed' $finalizeRes.ErrorMessage
            Write-Host ('[FAILED] AI-Net-Guard v5.10.10 failed while committing last-good policy: ' + $finalizeRes.ErrorMessage) -ForegroundColor Red
            if ($pendingRollbackCancel) {
                Write-Warn 'AI-Guard-Test-Rollback safety timer remains armed because the final policy commit failed.'
            }
        }
        else {
            $policyCommittedOk = $true
            Add-ApplyStepRecord 'PolicyCommit' 'Staged' 'Committed' 'Committed' 'OK'
            if ($finalizeRes.Stage -eq 'CancelRollback') {
                $applyErrors.Add('failed to unregister AI-Guard-Test-Rollback: ' + $finalizeRes.ErrorMessage)
                $applyExitCode = 5
                Write-Warn ('failed to unregister AI-Guard-Test-Rollback (auto-rollback may still fire!): ' + $finalizeRes.ErrorMessage)
            }
            else {
                try {
                    $syncPend = Sync-GuardPendingAdapterRestoreOnDeploy -BackupDir $BackupDir -ManagedAdapters @(Get-PhysicalAdaptersAll)
                    if ($syncPend.PSObject.Properties['ReadFailed'] -and $syncPend.ReadFailed) {
                        Write-Warn ('PARTIAL_NOTICE: pending_restore_read_failed - ' + $syncPend.ErrorMessage)
                    }
                    elseif ($syncPend.RetainedCount -gt 0) {
                        Write-Note ('retained ' + $syncPend.RetainedCount + ' offline pending adapter restore record(s) in pending-adapter-restore.json')
                    }
                }
                catch {
                    Write-Warn ('pending adapter restore sync failed: ' + $_.Exception.Message)
                }
            }
        }
    }

    if ($pendingAclUnlock) {
        if (($applyErrors.Count -gt 0) -or (-not $policyCommittedOk)) {
            Write-Warn 'Skipping HardenInstallAcl=OFF because policy application encountered errors'
        }
        else {
            $remainingSysTasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -like 'AI-Guard*' })
            if ($remainingSysTasks.Count -gt 0) {
                $remNames = ($remainingSysTasks | ForEach-Object { $_.TaskName }) -join ', '
                $applyErrors.Add('refused to unlock install ACL while SYSTEM tasks remain registered: ' + $remNames)
                Write-Warn ('Refused HardenInstallAcl=OFF while SYSTEM tasks still exist: ' + $remNames)
                $applyExitCode = 5
            }
            else {
                try {
                    Invoke-GuardChild -ScriptPath $aclScript -ChildArgs @('-Root', $Root, '-Undo') -Label '13-harden-acl.ps1 -Undo' | Out-Null
                    Write-Ok ('HardenInstallAcl = OFF (all SYSTEM tasks removed; restored inherited permissions on ' + $Root + ')')
                }
                catch {
                    $applyErrors.Add($_.Exception.Message)
                    Write-Warn ('ACL unlock failed: ' + $_.Exception.Message)
                    $applyExitCode = 5
                }
            }
        }
    }

    & $psExe -NoProfile -ExecutionPolicy Bypass -File (Get-PolicyScriptPath '07-mode.ps1') -Status -Root $Root -V2rayNRoot $V2rayNRoot -DnsServer $targetDns
    Write-Host ''
    if ($applyErrors.Count -gt 0) {
        $applyExitCode = 5
        Write-Host ('[FAILED] AI-Net-Guard v5.10.10 policy application finished with ' + $applyErrors.Count + ' error(s):') -ForegroundColor Red
        foreach ($ae in $applyErrors) { Write-Host ('  - ' + $ae) -ForegroundColor Red }
    }
    elseif ($applyExitCode -eq 0) {
        Write-Host '[SUCCESS] AI-Net-Guard v5.10.10 configuration applied successfully.' -ForegroundColor Green
    }
}
}
}
try {
    $jStatus = if ($applyExitCode -eq 0 -or $applyExitCode -eq -1) { 'Succeeded' } else { 'Failed' }
    if ($script:applyOpJournal) {
        [void](Complete-GuardOperationJournal -Journal $script:applyOpJournal -OverallStatus $jStatus -ExitCode $(if ($applyExitCode -eq -1) { 0 } else { $applyExitCode }) -ActualAfterSnapshot (Get-ApplySystemSnapshot))
    }
} catch { Write-Warn ('operation journal could not be completed: ' + $_.Exception.Message) }
$txState.ExitCode = $applyExitCode
}
if ($txResult -and $txResult.ErrorMessage) {
    Write-Host ('[FAILED] Unhandled exception during AI-Net-Guard policy application: ' + $txResult.ErrorMessage) -ForegroundColor Red
}
if ($script:applyOpJournal -and $script:applyOpJournal.OverallStatus -eq 'InProgress') {
    try {
        [void](Complete-GuardOperationJournal -Journal $script:applyOpJournal -OverallStatus 'Failed' -ExitCode 5)
    } catch { Write-Warn ('operation journal could not be completed: ' + $_.Exception.Message) }
}
if ($txResult) {
    $applyExitCode = $txResult.ExitCode
    if ($txResult.SystemChangesStarted -and (-not $txResult.PolicyCommitted) -and ($applyExitCode -ne -1)) {
        Write-Warn 'Policy application was incomplete. Some Windows settings may already have changed.'
        Write-Warn 'After correcting the reported error, reapply the desired policy or use the uninstall/rollback action to restore the original baseline.'
    }
    if ($txResult.CanonicalStaged -and (-not $txResult.PolicyCommitted) -and ($applyExitCode -eq 0 -or $applyExitCode -eq -1)) {
        $applyExitCode = 5
    }
}
else {
    $applyExitCode = 5
}
}
finally {
    Exit-GuardWriteLock $applyWriteLock
}
if ($applyExitCode -eq -1) { $applyExitCode = 0 }
exit $applyExitCode
