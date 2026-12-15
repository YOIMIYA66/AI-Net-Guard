<#
.SYNOPSIS
    AI-Net-Guard v5.10.10 - step 4: commit (verify invariants, install monitor tasks, then cancel auto-rollback).

.DESCRIPTION
    Run this only after 03-verify.ps1 passed. Before removing the auto-rollback
    safety net it evaluates three independent verification dimensions:
        1. PolicyReadback    : firewall profiles = Block, core rules active,
                               DNS hardened, TUN up, proxy core running
        2. BasicConnectivity : basic internet reachability
        3. ProxyEgress       : observed egress IP vs expected egress set
                               (supports -ExpectedEgressIps for chained proxies;
                               returns Unconfirmed instead of false pass/fail when
                               no comparable target exists)

    Commit order (fail-closed):
        1. Check whether event tasks are required (-SkipInstallTasks or policy
           ZeroResidentMonitor=false skips installation cleanly without error).
        2. If required, verify 07-mode.ps1 exists, install tasks, check exit code,
           and read back AI-Guard-Mode-Event + AI-Guard-Mode-Fallback BEFORE
           touching AI-Guard-Test-Rollback.
        3. Only after all required steps & readbacks succeed, cancel
           AI-Guard-Test-Rollback, verify removal, and write logs\committed.txt.
#>

[CmdletBinding()]
param(
    [string]$Root = $(if ($PSScriptRoot) { if ((Split-Path -Leaf $PSScriptRoot) -ieq 'scripts') { Split-Path -Parent $PSScriptRoot } else { $PSScriptRoot } } else { 'C:\AI-Net-Guard' }),
    [string]$V2rayNRoot = '',
    [string]$TunName = 'xray_tun',
    [string[]]$ExpectedEgressIps = @(),
    [switch]$SkipInstallTasks,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
if (-not $V2rayNRoot) {
    if ($env:V2RAYN_ROOT -and (Test-Path -LiteralPath $env:V2RAYN_ROOT)) { $V2rayNRoot = $env:V2RAYN_ROOT }
    else {
        foreach ($cand in @('D:\v2rayN-windows-64-desktop\v2rayN-windows-64', 'D:\v2rayN-windows-64-desktop', 'C:\v2rayN-windows-64-desktop\v2rayN-windows-64', 'C:\v2rayN-windows-64', 'D:\v2rayN-windows-64', 'C:\v2rayN', 'D:\v2rayN', (Join-Path $env:LOCALAPPDATA 'v2rayN'), 'C:\Program Files\v2rayN')) {
            if ($cand -and ((Test-Path -LiteralPath (Join-Path $cand 'v2rayN.exe')) -or (Test-Path -LiteralPath (Join-Path $cand 'binConfigs')))) { $V2rayNRoot = $cand; break }
        }
        if (-not $V2rayNRoot) { try { $vp = [System.Diagnostics.Process]::GetProcessesByName('v2rayN'); if ($vp.Length -gt 0 -and $vp[0].MainModule.FileName) { $V2rayNRoot = Split-Path -Parent $vp[0].MainModule.FileName } } catch { } }
        if (-not $V2rayNRoot) { $V2rayNRoot = 'C:\v2rayN-windows-64' }
    }
}

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$p = New-Object Security.Principal.WindowsPrincipal($id)
if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'ERROR: run this script in an elevated PowerShell.' -ForegroundColor Red
    exit 1
}

$libCommon = ''
foreach ($cand in @((Join-Path $PSScriptRoot 'lib-guard-common.ps1'), (Join-Path (Join-Path $Root 'scripts') 'lib-guard-common.ps1'), (Join-Path $Root 'lib-guard-common.ps1'))) {
    if ($cand -and (Test-Path -LiteralPath $cand)) { $libCommon = $cand; break }
}
if ($libCommon) { . $libCommon }

$libRecovery = ''
foreach ($cand in @((Join-Path $PSScriptRoot 'lib-guard-recovery.ps1'), (Join-Path (Join-Path $Root 'scripts') 'lib-guard-recovery.ps1'), (Join-Path $Root 'lib-guard-recovery.ps1'))) {
    if ($cand -and (Test-Path -LiteralPath $cand)) { $libRecovery = $cand; break }
}
if (-not $libRecovery) {
    Write-Host 'ERROR: lib-guard-recovery.ps1 not found; cannot execute safe commit sequence.' -ForegroundColor Red
    exit 1
}
. $libRecovery

$allowCn = $true
$requireHardenedDns = $true
$policyFile = Join-Path (Join-Path $Root 'backup') 'guard-policy.json'
if (Test-Path -LiteralPath $policyFile) {
    try {
        $polObj = ([System.IO.File]::ReadAllText($policyFile, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json -ErrorAction Stop
        if ($polObj -and $polObj.PSObject.Properties['AllowCnDirect'] -and ($polObj.AllowCnDirect -is [bool])) {
            $allowCn = [bool]$polObj.AllowCnDirect
        }
        $hasLockDns = ($polObj -and $polObj.PSObject.Properties['LockPhysicalDns'] -and ($polObj.LockPhysicalDns -is [bool]))
        $hasStrictDoh = ($polObj -and $polObj.PSObject.Properties['StrictNrptDoh'] -and ($polObj.StrictNrptDoh -is [bool]))
        if ($hasLockDns -or $hasStrictDoh) {
            $lockDnsVal = if ($hasLockDns) { [bool]$polObj.LockPhysicalDns } else { $false }
            $strictDohVal = if ($hasStrictDoh) { [bool]$polObj.StrictNrptDoh } else { $false }
            $requireHardenedDns = ($lockDnsVal -or $strictDohVal)
        }
    } catch { }
}

Write-Host '=== AI-Net-Guard v5.10.10 Commit Verification ===' -ForegroundColor Cyan
$ver = Invoke-GuardDeploymentVerify -V2rayNRoot $V2rayNRoot -TunName $TunName -AllowCnDirect $allowCn -RequireHardenedDns $requireHardenedDns -ExpectedEgressIps $ExpectedEgressIps

Write-GuardDeploymentVerifyReport -VerifyResult $ver

if (-not $ver.CanCommit) {
    Write-Host 'Refusing to commit - required verification checks failed:' -ForegroundColor Red
    foreach ($reason in @($ver.FailureReasons)) {
        if (-not $reason) { continue }
        Write-Host ('  - ' + $reason) -ForegroundColor Red
    }
    if (-not $Force) {
        $timerSt = Get-GuardRollbackTimerState
        Write-Host ('Rollback safety timer status: ' + $timerSt.Detail) -ForegroundColor Yellow
        Write-Host 'Fix the issues above, re-run 03-verify.ps1, or pass -Force to commit anyway.' -ForegroundColor Yellow
        exit 1
    }
    Write-Host '-Force given, proceeding with commit anyway.' -ForegroundColor Yellow
}

$commitRes = Invoke-GuardCommitFlow -Root $Root -V2rayNRoot $V2rayNRoot -TunName $TunName -SkipInstallTasks:$SkipInstallTasks -CommittedBy $id.Name
if (-not $commitRes.Success) {
    Write-Host ('ERROR: commit failed (exit=' + $commitRes.ExitCode + '); AI-Guard-Test-Rollback safety timer was NOT cancelled:') -ForegroundColor Red
    foreach ($ce in $commitRes.Errors) { Write-Host ('  - ' + $ce) -ForegroundColor Red }
    $timerAfter = Get-GuardRollbackTimerState
    Write-Host ('Rollback safety timer status: ' + $timerAfter.Detail) -ForegroundColor Yellow
    exit $commitRes.ExitCode
}

Write-Host ('[+] monitoring tasks : ' + $commitRes.TasksStatus) -ForegroundColor Green
Write-Host '[+] auto-rollback timer cancelled and verified removed' -ForegroundColor Green
Write-Host ''
Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultOutboundAction | Format-Table -AutoSize
Write-Host ('Configuration v' + $script:GuardRecoveryVersion + ' is now persistent across reboots.') -ForegroundColor Green
Write-Host 'Rollback any time with 09-rollback.ps1.' -ForegroundColor DarkGray
exit 0
