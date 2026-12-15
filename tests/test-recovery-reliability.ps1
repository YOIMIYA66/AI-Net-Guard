# AI-Net-Guard v5.10.10 recovery reliability acceptance suite (R01-R16, R18-R21).
# Pure ASCII script. Runs without Administrator privileges in isolated temp/HKCU sandboxes.
# Compatible with Windows PowerShell 5.1 and PowerShell 7.x.

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$libCommon = Join-Path $repoRoot 'scripts\lib-guard-common.ps1'
$libRecovery = Join-Path $repoRoot 'scripts\lib-guard-recovery.ps1'
if (-not (Test-Path -LiteralPath $libCommon)) { throw ('missing ' + $libCommon) }
if (-not (Test-Path -LiteralPath $libRecovery)) { throw ('missing ' + $libRecovery) }
. $libCommon
. $libRecovery

$script:passed = 0
$script:failed = 0

function Assert-True {
    param([bool]$Condition, [string]$Message, [string]$Detail = '')
    if ($Condition) {
        $script:passed++
        Write-Host ('  [PASS] ' + $Message) -ForegroundColor Green
    }
    else {
        $script:failed++
        $extra = if ($Detail) { ' (' + $Detail + ')' } else { '' }
        Write-Host ('  [FAIL] ' + $Message + $extra) -ForegroundColor Red
    }
}

Write-Host '=== AI-Net-Guard v5.10.10 Recovery Reliability Acceptance Suite (R01-R16, R18-R21) ===' -ForegroundColor Cyan

$tmpRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('ai-guard-rel-' + $PID + '-' + ([guid]::NewGuid().ToString('N').Substring(0, 8)))
$sbRegRoot = 'HKCU:\Software\AI-Net-Guard-ProxyTest-' + $PID + '-' + ([guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $tmpRoot -Force | Out-Null

try {
    # ==================================================================
    # R01: Rescue required step failure -> Partial/Failed, backups preserved, no allowinbound
    # ==================================================================
    $r01Root = Join-Path $tmpRoot 'r01'
    New-Item -ItemType Directory -Path (Join-Path $r01Root 'backup') -Force | Out-Null
    $r01Steps = @(
        [pscustomobject]@{ Name = 'Step1-Tasks'; Required = $true; Action = { [pscustomobject]@{ Status = 'OK'; Detail = 'tasks removed' } } },
        [pscustomobject]@{ Name = 'Step2-Firewall'; Required = $true; Action = { throw 'simulated firewall error' } }
    )
    $r01Res = Invoke-GuardRescueEngine -Mode 'Quick' -Root $r01Root -Steps $r01Steps `
        -VerifyLocalHook { [pscustomobject]@{ Status = 'Fail'; Detail = 'outbound still Block' } } `
        -VerifyDnsHook { [pscustomobject]@{ Status = 'Unconfirmed'; Detail = 'offline' } } `
        -VerifyExternalHook { [pscustomobject]@{ Status = 'Unconfirmed'; Detail = 'offline' } }

    Assert-True ($r01Res.Verdict -eq 'PartialRecovery' -and $r01Res.ExitCode -eq 2 -and $r01Res.FailedRequiredSteps.Count -eq 1 -and ($r01Res.FailedRequiredSteps[0] -match 'Step2-Firewall') -and ($r01Res.RetryHint -match 'backup')) `
        'R01: rescue reports PartialRecovery (exit 2) with failed step and preserved backup hint when a required step fails' `
        ('verdict=' + $r01Res.Verdict + ' rc=' + $r01Res.ExitCode)

    $r01AllFailSteps = @(
        [pscustomobject]@{ Name = 'Step1-Critical'; Required = $true; Action = { throw 'all failed' } }
    )
    $r01AllFail = Invoke-GuardRescueEngine -Mode 'Quick' -Root $r01Root -Steps $r01AllFailSteps `
        -VerifyLocalHook { [pscustomobject]@{ Status = 'Fail'; Detail = 'blocked' } } `
        -VerifyDnsHook { [pscustomobject]@{ Status = 'Unconfirmed'; Detail = 'n/a' } } `
        -VerifyExternalHook { [pscustomobject]@{ Status = 'Unconfirmed'; Detail = 'n/a' } }
    Assert-True ($r01AllFail.Verdict -eq 'Failed' -and $r01AllFail.ExitCode -eq 1) `
        'R01b: rescue reports Failed (exit 1) when zero required steps succeed' `
        ('verdict=' + $r01AllFail.Verdict + ' rc=' + $r01AllFail.ExitCode)

    $batTxt = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'Emergency-Rescue.bat'), [System.Text.Encoding]::UTF8)
    $ps19Txt = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'scripts\19-emergency-rescue.ps1'), [System.Text.Encoding]::UTF8)
    $mwTxt = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'gui\MainWindow.xaml.cs'), [System.Text.Encoding]::UTF8)
    Assert-True (($batTxt -notmatch 'allowinbound') -and ($ps19Txt -notmatch 'allowinbound') -and ($mwTxt -notmatch 'allowinbound')) `
        'R01c: Emergency-Rescue.bat, 19-emergency-rescue.ps1, and MainWindow.xaml.cs never force allowinbound'

    # ==================================================================
    # R02: Local recovery succeeds, external probe unreachable -> exit 10, separated verdicts
    # ==================================================================
    $r02Steps = @(
        [pscustomobject]@{ Name = 'Step1-Tasks'; Required = $true; Action = { [pscustomobject]@{ Status = 'OK'; Detail = 'ok' } } },
        [pscustomobject]@{ Name = 'Step2-Firewall'; Required = $true; Action = { [pscustomobject]@{ Status = 'OK'; Detail = 'outbound allow, inbound preserved' } } }
    )
    $r02Res = Invoke-GuardRescueEngine -Mode 'Quick' -Root $r01Root -Steps $r02Steps `
        -VerifyLocalHook { [pscustomobject]@{ Status = 'Pass'; Detail = 'outbound allow, inbound=Block preserved' } } `
        -VerifyDnsHook { [pscustomobject]@{ Status = 'Unconfirmed'; Detail = 'upstream unreachable' } } `
        -VerifyExternalHook { [pscustomobject]@{ Status = 'Unconfirmed'; Detail = 'timeout' } }
    Assert-True ($r02Res.Verdict -eq 'RecoveredConnectivityUnconfirmed' -and $r02Res.ExitCode -eq 10 -and $r02Res.LocalRecovery.Status -eq 'Pass' -and $r02Res.ExternalConnectivity.Status -eq 'Unconfirmed') `
        'R02: local recovery Pass + external unreachable yields exit 10 with independent local and external verdicts' `
        ('verdict=' + $r02Res.Verdict + ' rc=' + $r02Res.ExitCode)

    $r02FullOk = Invoke-GuardRescueEngine -Mode 'Quick' -Root $r01Root -Steps $r02Steps `
        -VerifyLocalHook { [pscustomobject]@{ Status = 'Pass'; Detail = 'ok' } } `
        -VerifyDnsHook { [pscustomobject]@{ Status = 'Pass'; Detail = 'ok' } } `
        -VerifyExternalHook { [pscustomobject]@{ Status = 'Pass'; Detail = 'ok' } }
    Assert-True ($r02FullOk.Verdict -eq 'Recovered' -and $r02FullOk.ExitCode -eq 0) `
        'R02b: local + DNS + external all Pass yields Recovered (exit 0)'

    # ==================================================================
    # R03: Manifest points to missing DNS file (static DNS host) -> Corrupted, refuse DHCP fallback & overwrite
    # ==================================================================
    $r03Backup = Join-Path $tmpRoot 'r03\backup'
    New-Item -ItemType Directory -Path $r03Backup -Force | Out-Null
    $r03Fw = Join-Path $r03Backup 'firewall-before-20261201-010101.wfw'
    [System.IO.File]::WriteAllText($r03Fw, 'dummy-wfw-binary-placeholder', (New-Object System.Text.UTF8Encoding($false)))
    $r03DnsMissing = Join-Path $r03Backup 'dns-20261201-010101.json'
    $r03ManifestPath = Join-Path $r03Backup 'baseline.json'
    $r03ManifestRaw = (@{
        SchemaVersion = 2
        BatchId       = 'batch-r03'
        Created       = '2026-12-01T01:01:01+08:00'
        Dns           = $r03DnsMissing
        Firewall      = $r03Fw
        Checksums     = @{
            Dns      = '0000000000000000000000000000000000000000000000000000000000000000'
            Firewall = (Get-GuardFileSha256 -Path $r03Fw)
        }
    } | ConvertTo-Json -Depth 5)
    Write-GuardUtf8NoBomAtomic -Path $r03ManifestPath -Content $r03ManifestRaw

    $r03State = Get-GuardBaselineState -BackupDir $r03Backup
    Assert-True ($r03State.Status -eq 'Corrupted' -and (-not $r03State.HasDns) -and $r03State.HasFirewall -and ($r03State.MissingComponents -contains 'Dns')) `
        'R03: missing DNS file referenced by baseline.json is classified Corrupted (not FreshInstall)' `
        ('status=' + $r03State.Status + ' missing=' + ($r03State.MissingComponents -join ','))

    $r03OverwriteBlocked = $false
    $r03NewDns = Join-Path $r03Backup 'dns-new.json'
    Write-GuardUtf8NoBomAtomic -Path $r03NewDns -Content '{"Dns":[]}'
    try {
        [void](Register-GuardBaselineComponent -BackupDir $r03Backup -Component 'Dns' -FilePath $r03NewDns)
    }
    catch {
        $r03OverwriteBlocked = ($_.Exception.Message -match 'Refusing to modify corrupted baseline\.json')
    }
    Assert-True $r03OverwriteBlocked 'R03b: Register-GuardBaselineComponent refuses to overwrite corrupted baseline.json'

    $rb09Txt = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'scripts\09-rollback.ps1'), [System.Text.Encoding]::UTF8)
    $ap14Txt = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'scripts\14-apply-policy.ps1'), [System.Text.Encoding]::UTF8)
    Assert-True (($rb09Txt -match 'refusing to overwrite potential static DNS with DHCP') -and ($ap14Txt -match "baselineState\.Status -eq 'Corrupted'") -and ($ap14Txt -match '\$applyExitCode = 6')) `
        'R03c: 09-rollback refuses DHCP fallback on corrupted DNS baseline and 14-apply-policy fails closed (exit 6)'

    # ==================================================================
    # R04: Firewall backup missing while another batch file exists -> no cross-batch mixing, manifest unchanged
    # ==================================================================
    $r04Backup = Join-Path $tmpRoot 'r04\backup'
    New-Item -ItemType Directory -Path $r04Backup -Force | Out-Null
    $r04Dns = Join-Path $r04Backup 'dns-batchA.json'
    Write-GuardUtf8NoBomAtomic -Path $r04Dns -Content '{"BatchId":"batch-A","Dns":[]}'
    $r04OtherFw = Join-Path $r04Backup 'firewall-before-batchB.wfw'
    Write-GuardUtf8NoBomAtomic -Path $r04OtherFw -Content 'different-batch-firewall-content'
    $r04MissingFw = Join-Path $r04Backup 'firewall-before-batchA.wfw'
    $r04ManifestPath = Join-Path $r04Backup 'baseline.json'
    $r04ManifestContent = (@{
        SchemaVersion = 2
        BatchId       = 'batch-A'
        Created       = '2026-12-01T02:02:02+08:00'
        Dns           = $r04Dns
        Firewall      = $r04MissingFw
        Checksums     = @{
            Dns      = (Get-GuardFileSha256 -Path $r04Dns)
            Firewall = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
        }
    } | ConvertTo-Json -Depth 5)
    Write-GuardUtf8NoBomAtomic -Path $r04ManifestPath -Content $r04ManifestContent
    $r04ManifestBefore = [System.IO.File]::ReadAllText($r04ManifestPath, [System.Text.Encoding]::UTF8)

    $r04State = Get-GuardBaselineState -BackupDir $r04Backup
    $r04ManifestAfter = [System.IO.File]::ReadAllText($r04ManifestPath, [System.Text.Encoding]::UTF8)
    Assert-True ($r04State.Status -eq 'Corrupted' -and (-not $r04State.HasFirewall) -and ($r04State.FirewallPath -eq '') -and ($r04State.CandidateFiles.Firewall -contains $r04OtherFw) -and ($r04ManifestBefore -eq $r04ManifestAfter)) `
        'R04: missing firewall backup never auto-adopts another batch .wfw and leaves baseline.json untouched' `
        ('status=' + $r04State.Status + ' fwPath=' + $r04State.FirewallPath)

    # Positive checks: InstallInterrupted, Legacy Intact, and SHA-256 verified same-batch recovery
    $r04IntBackup = Join-Path $tmpRoot 'r04-interrupted\backup'
    New-Item -ItemType Directory -Path $r04IntBackup -Force | Out-Null
    $r04IntDns = Join-Path $r04IntBackup 'dns-20261213-100000.json'
    Write-GuardUtf8NoBomAtomic -Path $r04IntDns -Content '{"Dns":[]}'
    [void](Register-GuardBaselineComponent -BackupDir $r04IntBackup -Component 'Dns' -FilePath $r04IntDns)
    $stInt = Get-GuardBaselineState -BackupDir $r04IntBackup
    Assert-True ($stInt.Status -eq 'InstallInterrupted' -and $stInt.HasDns -and (-not $stInt.HasFirewall)) `
        'R04b: partial install with valid Dns only is classified InstallInterrupted'

    $r04LegBackup = Join-Path $tmpRoot 'r04-legacy\backup'
    New-Item -ItemType Directory -Path $r04LegBackup -Force | Out-Null
    $legDns = Join-Path $r04LegBackup 'dns-legacy.json'
    $legFw = Join-Path $r04LegBackup 'firewall-before-legacy.wfw'
    Write-GuardUtf8NoBomAtomic -Path $legDns -Content '{"Dns":[]}'
    Write-GuardUtf8NoBomAtomic -Path $legFw -Content 'legacy-wfw-bytes'
    Write-GuardUtf8NoBomAtomic -Path (Join-Path $r04LegBackup 'baseline.json') -Content ((@{ Created = '2026-11-03T16:54:28+08:00'; Dns = $legDns; Firewall = $legFw } | ConvertTo-Json))
    $stLeg = Get-GuardBaselineState -BackupDir $r04LegBackup
    Assert-True ($stLeg.Status -eq 'Intact' -and $stLeg.IsLegacy -and $stLeg.HasDns -and $stLeg.HasFirewall) `
        'R04c: legacy baseline.json without BatchId/Checksums is classified Intact when files exist'

    $r04CopyFw = Join-Path $r04Backup 'firewall-before-copy-verified.wfw'
    Write-GuardUtf8NoBomAtomic -Path $r04CopyFw -Content 'exact-batch-A-firewall'
    $exactHash = Get-GuardFileSha256 -Path $r04CopyFw
    $r04RecManifest = (@{
        SchemaVersion = 2; BatchId = 'batch-A'; Created = '2026-12-01T02:02:02+08:00'
        Dns = $r04Dns; Firewall = $r04MissingFw
        Checksums = @{ Dns = (Get-GuardFileSha256 -Path $r04Dns); Firewall = $exactHash }
    } | ConvertTo-Json -Depth 5)
    Write-GuardUtf8NoBomAtomic -Path $r04ManifestPath -Content $r04RecManifest
    $stRec = Get-GuardBaselineState -BackupDir $r04Backup
    Assert-True ($stRec.Status -eq 'Intact' -and $stRec.Components['Firewall'].RecoveredByChecksum -and ($stRec.FirewallPath -eq $r04CopyFw)) `
        'R04d: checksum-verified identical backup copy recovers Intact state safely'

    # ==================================================================
    # R05 & R06: Scoped System Proxy write/readback, partial failure (exit 7), multi-user isolation & restore
    # ==================================================================
    $regUserA = Join-Path $sbRegRoot 'USER-A'
    $regUserB = Join-Path $sbRegRoot 'USER-B'
    New-Item -Path $regUserA -Force | Out-Null
    New-Item -Path $regUserB -Force | Out-Null

    # Seed User A and User B with distinct custom pre-install proxies
    Set-ItemProperty -LiteralPath $regUserA -Name 'ProxyEnable' -Value 1 -Type DWord
    Set-ItemProperty -LiteralPath $regUserA -Name 'ProxyServer' -Value '10.9.8.7:8080' -Type String
    Set-ItemProperty -LiteralPath $regUserA -Name 'ProxyOverride' -Value 'corp-a.local' -Type String

    Set-ItemProperty -LiteralPath $regUserB -Name 'ProxyEnable' -Value 1 -Type DWord
    Set-ItemProperty -LiteralPath $regUserB -Name 'ProxyServer' -Value '172.16.0.9:3128' -Type String
    Set-ItemProperty -LiteralPath $regUserB -Name 'ProxyOverride' -Value 'corp-b.local' -Type String

    $r05Root = Join-Path $tmpRoot 'r05'
    $r05V2 = Join-Path $tmpRoot 'r05-v2'
    New-Item -ItemType Directory -Path (Join-Path $r05Root 'backup') -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $r05V2 'guiConfigs') -Force | Out-Null
    Write-GuardUtf8NoBomAtomic -Path (Join-Path $r05V2 'guiConfigs\guiNConfig.json') -Content '{"SystemProxyItem":{"SysProxyType":0}}'

    $regMap = @{ 'USER-A' = $regUserA; 'USER-B' = $regUserB }

    # R05: Proxy write succeeds, policy persistence fails -> Partial (exit 7) with startup warning
    $r05Res = Invoke-GuardSystemProxyChange -Enable $true -Root $r05Root -V2rayNRoot $r05V2 `
        -Scope 'CurrentUser' -TargetSids @('USER-A') -UpdatePolicyFlag `
        -RegistryRootMap $regMap -WinInetNotifier { } -ProxyPortOverride 10808 `
        -PolicyPersistHook { throw 'simulated guard-policy.json write failure' }

    Assert-True ($r05Res.OverallStatus -eq 'Partial' -and $r05Res.ExitCode -eq 7 -and $r05Res.WinInet.Status -eq 'Written' -and $r05Res.WinInet.VerifiedCount -eq 1 -and $r05Res.V2rayN.Status -eq 'Written' -and $r05Res.PolicyPersist.Status -eq 'Failed' -and ($r05Res.Summary -match 'Next startup')) `
        'R05: proxy write OK + policy save failure returns Partial (exit 7) with next-startup warning' `
        ('status=' + $r05Res.OverallStatus + ' rc=' + $r05Res.ExitCode + ' summary=' + $r05Res.Summary)

    # R06: Verify User B was NOT modified during User A update, and Restore returns User A to exact original values while User B stays untouched
    $bSrvDuring = (Get-ItemProperty -LiteralPath $regUserB -Name 'ProxyServer').ProxyServer
    $bEnDuring = (Get-ItemProperty -LiteralPath $regUserB -Name 'ProxyEnable').ProxyEnable
    $aSrvDuring = (Get-ItemProperty -LiteralPath $regUserA -Name 'ProxyServer').ProxyServer
    Assert-True ($aSrvDuring -eq '127.0.0.1:10808' -and $bSrvDuring -eq '172.16.0.9:3128' -and $bEnDuring -eq 1) `
        'R06a: enabling proxy for User A updates User A only and leaves User B completely untouched'

    $r06Restore = Restore-GuardSystemProxyState -Root $r05Root -RegistryRootMap $regMap -WinInetNotifier { }
    $aEnAfter = (Get-ItemProperty -LiteralPath $regUserA -Name 'ProxyEnable').ProxyEnable
    $aSrvAfter = (Get-ItemProperty -LiteralPath $regUserA -Name 'ProxyServer').ProxyServer
    $aOvrAfter = (Get-ItemProperty -LiteralPath $regUserA -Name 'ProxyOverride').ProxyOverride
    $bSrvAfter = (Get-ItemProperty -LiteralPath $regUserB -Name 'ProxyServer').ProxyServer
    Assert-True ($r06Restore.Status -eq 'Restored' -and $aEnAfter -eq 1 -and $aSrvAfter -eq '10.9.8.7:8080' -and $aOvrAfter -eq 'corp-a.local' -and $bSrvAfter -eq '172.16.0.9:3128') `
        'R06b: rollback restores User A original custom proxy exactly while User B stays untouched' `
        ('A=' + $aEnAfter + '/' + $aSrvAfter + '/' + $aOvrAfter + ' B=' + $bSrvAfter)

    # R06c: If User A modifies ProxyServer AFTER AI-Net-Guard wrote it, rollback preserves User A's later choice
    [void](Invoke-GuardSystemProxyChange -Enable $true -Root $r05Root -Scope 'CurrentUser' -TargetSids @('USER-A') -RegistryRootMap $regMap -WinInetNotifier { } -ProxyPortOverride 10808)
    Set-ItemProperty -LiteralPath $regUserA -Name 'ProxyServer' -Value '192.168.50.1:7890' -Type String
    $r06Mod = Restore-GuardSystemProxyState -Root $r05Root -RegistryRootMap $regMap -WinInetNotifier { }
    $aSrvKept = (Get-ItemProperty -LiteralPath $regUserA -Name 'ProxyServer').ProxyServer
    Assert-True ($aSrvKept -eq '192.168.50.1:7890' -and $r06Mod.UserModifiedKept.Count -ge 1) `
        'R06c: rollback detects post-write user proxy modification and preserves user choice'

    # ==================================================================
    # R07: Adapter renamed & another adapter reuses old name -> restore ONLY original GUID
    # ==================================================================
    $guid1 = '{11111111-1111-1111-1111-111111111111}'
    $guid2 = '{22222222-2222-2222-2222-222222222222}'
    $backupAdaptersR07 = @(
        [pscustomobject]@{
            Name          = 'WLAN'
            InterfaceGuid = $guid1
            Description   = 'Intel Wi-Fi 6E'
            WasStatic     = $true
            Ipv4Servers   = @('10.0.0.53')
            Ipv6Binding   = $true
        }
    )
    $currentAdaptersR07 = @(
        [pscustomobject]@{ Name = 'Work-WiFi'; InterfaceGuid = $guid1; InterfaceDescription = 'Intel Wi-Fi 6E'; Status = 'Up' },
        [pscustomobject]@{ Name = 'WLAN'; InterfaceGuid = $guid2; InterfaceDescription = 'USB Wi-Fi Dongle'; Status = 'Up' }
    )
    $planR07 = Resolve-GuardAdapterRestorePlan -BackupEntries $backupAdaptersR07 -CurrentAdapters $currentAdaptersR07
    Assert-True ($planR07.RestoredCount -eq 1 -and $planR07.ToRestore[0].CurrentAlias -eq 'Work-WiFi' -and $planR07.ToRestore[0].InterfaceGuid -eq $guid1 -and $planR07.ToRestore[0].MatchKind -eq 'MatchedByGuidRenamed' -and $planR07.DisconnectedCount -eq 0) `
        'R07: renamed adapter restored by GUID (Work-WiFi), different-GUID adapter reusing old name (WLAN) untouched' `
        ('restored=' + $planR07.RestoredCount + ' alias=' + $(if ($planR07.RestoredCount -gt 0) { $planR07.ToRestore[0].CurrentAlias } else { 'none' }))

    # R07b: Original GUID unplugged while another adapter reuses old name -> MUST NOT apply to wrong GUID
    $currentAdaptersR07b = @(
        [pscustomobject]@{ Name = 'WLAN'; InterfaceGuid = $guid2; InterfaceDescription = 'USB Wi-Fi Dongle'; Status = 'Up' }
    )
    $planR07b = Resolve-GuardAdapterRestorePlan -BackupEntries $backupAdaptersR07 -CurrentAdapters $currentAdaptersR07b
    Assert-True ($planR07b.RestoredCount -eq 0 -and $planR07b.DisconnectedCount -eq 1 -and ($planR07b.DisconnectedPending[0].Reason -match 'different GUID')) `
        'R07b: when original GUID is absent, same-name different-GUID adapter is never overwritten'

    # ==================================================================
    # R08: USB adapter disconnected at uninstall -> pending-adapter-restore.json written, backup preserved
    # ==================================================================
    $guidUsb = '{33333333-3333-3333-3333-333333333333}'
    $backupAdaptersR08 = @(
        [pscustomobject]@{ Name = 'Ethernet'; InterfaceGuid = $guid1; Description = 'Realtek PCIe'; WasStatic = $false; Ipv4Servers = @(); Ipv6Binding = $true },
        [pscustomobject]@{ Name = 'USB-NIC'; InterfaceGuid = $guidUsb; Description = 'ASIX USB GbE'; WasStatic = $true; Ipv4Servers = @('192.168.10.53'); Ipv6Binding = $false }
    )
    $currentAdaptersR08 = @(
        [pscustomobject]@{ Name = 'Ethernet'; InterfaceGuid = $guid1; InterfaceDescription = 'Realtek PCIe'; Status = 'Up' }
    )
    $planR08 = Resolve-GuardAdapterRestorePlan -BackupEntries $backupAdaptersR08 -CurrentAdapters $currentAdaptersR08
    $r08BackupDir = Join-Path $tmpRoot 'r08\backup'
    New-Item -ItemType Directory -Path $r08BackupDir -Force | Out-Null
    $r08DnsPath = Join-Path $r08BackupDir 'dns-20261213-100000.json'
    Write-GuardUtf8NoBomAtomic -Path $r08DnsPath -Content '{"Dns":[]}'
    $pendPath = Write-GuardPendingAdapterRestore -BackupDir $r08BackupDir -PendingItems $planR08.DisconnectedPending -DnsBackupPath $r08DnsPath
    $pendObj = ([System.IO.File]::ReadAllText($pendPath, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json
    Assert-True ($planR08.RestoredCount -eq 1 -and $planR08.DisconnectedCount -eq 1 -and (Test-Path -LiteralPath $pendPath) -and $pendObj.PendingCount -eq 1 -and $pendObj.Adapters[0].InterfaceGuid -eq $guidUsb -and (Test-Path -LiteralPath $r08DnsPath)) `
        'R08: disconnected USB adapter recorded in pending-adapter-restore.json with original DNS backup preserved'

    # ==================================================================
    # R09: Commit requires tasks, task script missing or fails -> no committed.txt, rollback timer kept
    # ==================================================================
    $r09Root = Join-Path $tmpRoot 'r09'
    New-Item -ItemType Directory -Path (Join-Path $r09Root 'backup') -Force | Out-Null
    $r09CancelCalled = $false
    $r09MissingRes = Invoke-GuardCommitFlow -Root $r09Root -ModeScriptPath (Join-Path $r09Root 'scripts\nonexistent-07-mode.ps1') `
        -CancelRollbackHook { $script:r09CancelCalled = $true }
    Assert-True ((-not $r09MissingRes.Success) -and $r09MissingRes.ExitCode -eq 3 -and (-not $r09MissingRes.CommittedWritten) -and (-not $r09MissingRes.RollbackCancelled) -and (-not (Test-Path -LiteralPath (Join-Path $r09Root 'logs\committed.txt')))) `
        'R09a: commit aborts without cancelling rollback or writing committed.txt when 07-mode.ps1 is missing'

    $fakeMode = Join-Path $r09Root 'scripts\07-mode.ps1'
    New-Item -ItemType Directory -Path (Split-Path -Parent $fakeMode) -Force | Out-Null
    Write-GuardUtf8NoBomAtomic -Path $fakeMode -Content '# mock'
    $r09FailExit = Invoke-GuardCommitFlow -Root $r09Root -ModeScriptPath $fakeMode `
        -InstallTasksHook { return 5 } `
        -VerifyTasksHook { return $true } `
        -CancelRollbackHook { throw 'CancelRollbackHook must not be called when InstallTasks fails' }
    Assert-True ((-not $r09FailExit.Success) -and $r09FailExit.ExitCode -eq 3 -and (-not $r09FailExit.RollbackCancelled) -and (-not (Test-Path -LiteralPath (Join-Path $r09Root 'logs\committed.txt')))) `
        'R09b: commit aborts and preserves rollback timer when 07-mode.ps1 -InstallTasks returns non-zero'

    $r09FailReadback = Invoke-GuardCommitFlow -Root $r09Root -ModeScriptPath $fakeMode `
        -InstallTasksHook { return 0 } `
        -VerifyTasksHook { return $false } `
        -CancelRollbackHook { throw 'CancelRollbackHook must not be called when VerifyTasks fails' }
    Assert-True ((-not $r09FailReadback.Success) -and (-not $r09FailReadback.RollbackCancelled) -and (-not (Test-Path -LiteralPath (Join-Path $r09Root 'logs\committed.txt')))) `
        'R09c: commit aborts and preserves rollback timer when task readback fails'

    # R09d: final policy commit must happen BEFORE the rollback timer is cancelled
    $script:r09dCancelCount = 0
    $r09dFail = Invoke-GuardFinalizePolicyCommit `
        -CommitPolicyHook { throw 'simulated disk full / file locked' } `
        -ShouldCancelRollback $true `
        -CancelRollbackHook { $script:r09dCancelCount++; throw 'must NOT cancel rollback when PolicyCommit fails' }
    $r09dOk = Invoke-GuardFinalizePolicyCommit `
        -CommitPolicyHook { } `
        -ShouldCancelRollback $true `
        -CancelRollbackHook { $script:r09dCancelCount++ }
    $r09dSrc14 = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'scripts\14-apply-policy.ps1'), [System.Text.Encoding]::UTF8)
    $r09dFinalizeIdx = $r09dSrc14.IndexOf('Invoke-GuardFinalizePolicyCommit')
    $r09dUnregIdx = $r09dSrc14.IndexOf('Unregister-ScheduledTask')
    $r09dSourceOk = ($r09dFinalizeIdx -ge 0) -and ($r09dUnregIdx -gt $r09dFinalizeIdx)
    Assert-True ((-not $r09dFail.PolicyCommitted) -and (-not $r09dFail.RollbackCancelled) -and ($r09dFail.Stage -eq 'PolicyCommit') -and
                 $r09dOk.PolicyCommitted -and $r09dOk.RollbackCancelled -and ($r09dOk.Stage -eq 'Completed') -and
                 ($script:r09dCancelCount -eq 1) -and $r09dSourceOk) `
        'R09d: a failed policy commit never cancels the rollback timer; success commits first then cancels exactly once' `
        ('stage=' + $r09dFail.Stage + ' cancel=' + $script:r09dCancelCount + ' source=' + $r09dSourceOk)

    # R09e: retry apply re-verifies before cancelling an already-armed rollback timer
    $r09eArmedTimer = { [pscustomobject]@{ Armed = $true; Verified = $true; Enabled = $true; Detail = 'armed until 2026-12-31 00:00:00' } }
    $r09eFailVerify = { [pscustomobject]@{ CanCommit = $false; FailureReasons = @('TUN not up'); Summary = 'policy=Fail; basic=Pass; egress=Pass; canCommit=False' } }
    $r09eOkVerify = { [pscustomobject]@{ CanCommit = $true; FailureReasons = @(); Summary = 'policy=Pass; basic=Pass; egress=Pass; canCommit=True' } }
    $r09eFail = Resolve-GuardRetryRollbackVerification -TimerStateHook $r09eArmedTimer -VerifyHook $r09eFailVerify
    $r09ePass = Resolve-GuardRetryRollbackVerification -TimerStateHook $r09eArmedTimer -VerifyHook $r09eOkVerify
    $r09eNone = Resolve-GuardRetryRollbackVerification -TimerStateHook { [pscustomobject]@{ Armed = $false; Detail = 'task not registered' } } -VerifyHook { throw 'verify must not run when timer is not armed' }
    $script:r09eCancelCount = 0
    $r09eFinalize = Invoke-GuardFinalizePolicyCommit -CommitPolicyHook { } -ShouldCancelRollback ([bool]$r09ePass.ShouldCancelRollback) -CancelRollbackHook { $script:r09eCancelCount++ }
    $r09eSrc14 = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'scripts\14-apply-policy.ps1'), [System.Text.Encoding]::UTF8)
    $r09eSourceOk = ($r09eSrc14 -match 'Resolve-GuardRetryRollbackVerification')
    Assert-True ((-not $r09eFail.ShouldCancelRollback) -and $r09eFail.VerificationFailed -and
                 $r09ePass.ShouldCancelRollback -and (-not $r09ePass.VerificationFailed) -and
                 (-not $r09eNone.TimerWasArmed) -and (-not $r09eNone.VerificationRan) -and (-not $r09eNone.ShouldCancelRollback) -and
                 $r09eFinalize.PolicyCommitted -and $r09eFinalize.RollbackCancelled -and ($script:r09eCancelCount -eq 1) -and $r09eSourceOk) `
        'R09e: retry re-verifies before cancelling an armed rollback timer, keeps it armed on failure, and commits then cancels on success' `
        ('failCancel=' + $r09eFail.ShouldCancelRollback + ' passCancel=' + $r09ePass.ShouldCancelRollback + ' noneArmed=' + $r09eNone.TimerWasArmed + ' source=' + $r09eSourceOk)

    # R09f (F01): rollback timer query failure (Verified=false) is distinguished from absent in both GUI & CLI commit
    $r09fUnv = Resolve-GuardRetryRollbackVerification -AlreadyPendingCancel $false -ForceCommit $false `
        -TimerStateHook { [pscustomobject]@{ Armed = $false; Verified = $false; Detail = 'readback failed: RPC unavailable' } } `
        -VerifyHook { throw 'VerifyHook must not run when timer state is unverified' }
    $r09fRoot = Join-Path $tmpRoot 'r09f'
    New-Item -ItemType Directory -Path (Join-Path $r09fRoot 'backup') -Force | Out-Null
    Write-GuardUtf8NoBomAtomic -Path (Join-Path $r09fRoot 'backup\guard-policy.json') -Content '{"ZeroResidentMonitor":false}'
    $r09fCli = Invoke-GuardCommitFlow -Root $r09fRoot -CancelRollbackHook { } `
        -TimerStateHook { [pscustomobject]@{ Armed = $false; Verified = $false; Detail = 'readback failed: RPC unavailable' } }
    $r09fCommittedExists = Test-Path -LiteralPath (Join-Path $r09fRoot 'logs\committed.txt')
    $libRecSrcR09f = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'scripts\lib-guard-recovery.ps1'), [System.Text.Encoding]::UTF8)
    $r09fSourceOk = ($r09eSrc14 -match 'TimerVerified') -and ($r09eSrc14 -match 'cannot verify AI-Guard-Test-Rollback removal') -and
                    ($libRecSrcR09f -notmatch 'cannot find the file\|not found')
    Assert-True ((-not $r09fUnv.TimerVerified) -and (-not $r09fUnv.TimerWasArmed) -and (-not $r09fUnv.VerificationRan) -and
                 (-not $r09fUnv.ShouldCancelRollback) -and ($r09fUnv.FailureMessage -match 'RPC unavailable') -and
                 (-not $r09fCli.Success) -and ($r09fCli.ExitCode -eq 4) -and (-not $r09fCli.CommittedWritten) -and (-not $r09fCommittedExists) -and $r09fSourceOk) `
        'R09f: unverified rollback timer readback blocks silent success in both GUI retry and CLI Invoke-GuardCommitFlow' `
        ('verified=' + $r09fUnv.TimerVerified + ' cliOk=' + $r09fCli.Success + ' cliExit=' + $r09fCli.ExitCode + ' committed=' + $r09fCommittedExists + ' sourceOk=' + $r09fSourceOk)

    # ==================================================================
    # R10: User disabled ZeroResidentMonitor -> commit skips tasks cleanly, no error
    # ==================================================================
    $r10Root = Join-Path $tmpRoot 'r10'
    New-Item -ItemType Directory -Path (Join-Path $r10Root 'backup') -Force | Out-Null
    Write-GuardUtf8NoBomAtomic -Path (Join-Path $r10Root 'backup\guard-policy.json') -Content '{"ZeroResidentMonitor":false}'
    $r10Res = Invoke-GuardCommitFlow -Root $r10Root -ModeScriptPath (Join-Path $r10Root 'scripts\missing.ps1') `
        -InstallTasksHook { throw 'InstallTasksHook must not be called when ZeroResidentMonitor=false' } `
        -CancelRollbackHook { } -VerifyRollbackRemovedHook { return $true }
    $r10CommittedRaw = if (Test-Path -LiteralPath (Join-Path $r10Root 'logs\committed.txt')) { [System.IO.File]::ReadAllText((Join-Path $r10Root 'logs\committed.txt'), [System.Text.Encoding]::UTF8) } else { '' }
    Assert-True ($r10Res.Success -and $r10Res.ExitCode -eq 0 -and (-not $r10Res.TasksRequired) -and $r10Res.TasksStatus -eq 'SkippedByPolicy' -and $r10Res.RollbackCancelled -and ($r10CommittedRaw -match 'version: 5\.10\.10')) `
        'R10: ZeroResidentMonitor=false skips task install cleanly, cancels rollback, and writes v5.10.10 committed.txt'

    # ==================================================================
    # R11: Domestic reachable, proxy egress unverified -> BasicConnectivity=Pass, ProxyEgress=Unconfirmed
    # ==================================================================
    $r11Ver = Invoke-GuardDeploymentVerify -AllowCnDirect $true `
        -PolicyCheckHook { [pscustomobject]@{ Fails = @(); TunUp = $true } } `
        -BasicProbeHook { [pscustomobject]@{ Status = 'Pass'; Detail = 'baidu reachable' } } `
        -EgressProbeHook { [pscustomobject]@{ Status = 'Unconfirmed'; ObservedIp = ''; Detail = 'chained exit unconfirmed' } }
    Assert-True ($r11Ver.PolicyReadback.Status -eq 'Pass' -and $r11Ver.BasicConnectivity.Status -eq 'Pass' -and $r11Ver.ProxyEgress.Status -eq 'Unconfirmed' -and $r11Ver.CanCommit) `
        'R11: basic connectivity Pass and proxy egress Unconfirmed are reported independently'

    $r11FailEg = Invoke-GuardDeploymentVerify -AllowCnDirect $true `
        -PolicyCheckHook { [pscustomobject]@{ Fails = @(); TunUp = $true } } `
        -BasicProbeHook { [pscustomobject]@{ Status = 'Pass'; Detail = 'baidu reachable' } } `
        -EgressProbeHook { [pscustomobject]@{ Status = 'Fail'; ObservedIp = '1.2.3.4'; Detail = 'mismatch' } }
    Assert-True ($r11FailEg.BasicConnectivity.Status -eq 'Pass' -and $r11FailEg.ProxyEgress.Status -eq 'Fail' -and (-not $r11FailEg.CanCommit)) `
        'R11b: explicit proxy egress mismatch blocks commit without mislabeling basic connectivity'

    # ==================================================================
    # R12: Single-source policy-schema.json, docs, versions, exit codes 0-3, rollback timer parity
    # ==================================================================
    $schema = Get-GuardPolicySchema -Root $repoRoot
    Assert-True ($null -ne $schema -and $schema.Version -eq '5.10.10' -and $schema.Policies.Count -eq 17 -and $schema.RollbackMinutesDefault -eq 45) `
        'R12a: scripts\policy-schema.json defines Version=5.10.10, 17 policies, and RollbackMinutesDefault=45'

    $defEnabled = @($schema.Policies | Where-Object { [bool]$_.Default }).Count
    Assert-True ($defEnabled -eq 16) 'R12b: policy-schema.json has 16 default-enabled policies (StrictNrptDoh OFF)'

    $guardPolCs = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'gui\Models\GuardPolicy.cs'), [System.Text.Encoding]::UTF8)
    $libComTxt = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'scripts\lib-guard-common.ps1'), [System.Text.Encoding]::UTF8)
    $readmeZh = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'README.md'), [System.Text.Encoding]::UTF8)
    $readmeEn = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'README_EN.md'), [System.Text.Encoding]::UTF8)
    $commit08 = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'scripts\08-commit.ps1'), [System.Text.Encoding]::UTF8)
    $csprojTxt = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'gui\AI-Net-Guard.Gui.csproj'), [System.Text.Encoding]::UTF8)
    $locCsTxt = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'gui\Services\LocalizationService.cs'), [System.Text.Encoding]::UTF8)
    $relNotePath = Join-Path $repoRoot 'docs\releases\v5.10.10.md'

    $missingSchemaKeys = @()
    foreach ($p in $schema.Policies) {
        $k = [string]$p.Key
        if ($guardPolCs -notmatch ('\b' + [regex]::Escape($k) + '\b')) { $missingSchemaKeys += ('GuardPolicy.cs:' + $k) }
        if ($libComTxt -notmatch ("'" + [regex]::Escape($k) + "'")) { $missingSchemaKeys += ('lib-guard-common.ps1:' + $k) }
        if ($readmeZh -notmatch ('`' + [regex]::Escape($k) + '`')) { $missingSchemaKeys += ('README.md:' + $k) }
        if ($readmeEn -notmatch ('`' + [regex]::Escape($k) + '`')) { $missingSchemaKeys += ('README_EN.md:' + $k) }
    }
    Assert-True ($missingSchemaKeys.Count -eq 0) 'R12c: all 17 policy-schema.json keys appear in GuardPolicy.cs, lib-guard-common.ps1, README.md, and README_EN.md' ($missingSchemaKeys -join ', ')

    # Both READMEs must document ALL 4 verify-leak-test exit codes on one line each (0/1/2/3 semantics).
    $docsZhExit = $readmeZh -match '(?m)^.*verify-leak-test\.ps1.*0.*\u901a\u8fc7.*1.*\u5931\u8d25.*2.*(\u672a\u786e\u8ba4|\u4e0d\u53ef\u5224\u5b9a).*3.*\u8fde\u901a\u6027.*$'
    $docsEnExit = $readmeEn -match '(?im)^.*verify-leak-test\.ps1.*0.*pass.*1.*fail.*2.*inconclusive.*3.*connectivity.*$'
    $batOwnershipOk = ($batTxt -match 'adapter-ownership\.json') -and ($batTxt -notmatch '\$g=@\(''223\.5\.5\.5'',''223\.6\.6\.6'',''1\.1\.1\.1''\)')
    $docsAligned = $docsZhExit -and $docsEnExit -and $batOwnershipOk -and
                   ($readmeZh -match 'AI-Net-Guard-portable\.zip') -and
                   ($readmeEn -match 'AI-Net-Guard-portable\.zip') -and
                   ($readmeZh -notmatch '<\s*100\s*ms') -and ($readmeEn -notmatch '<\s*100\s*ms') -and
                   ($readmeZh -notmatch '\u4e0d\u4f9d\u8d56 PowerShell') -and ($readmeEn -notmatch 'without PowerShell') -and
                   ($commit08 -notmatch 'version: 5\.4') -and ($commit08 -notmatch 'Configuration v5\.4') -and
                   ($ap14Txt -match '\[int\]\$RollbackMinutes = 45') -and
                   ($csprojTxt -match '<Version>5\.10\.10</Version>') -and
                   ($locCsTxt -match 'v5\.10\.10') -and ($locCsTxt -notmatch '14 \u9879\u63a8\u8350\u9632\u62a4') -and ($locCsTxt -notmatch 'all 14 recommended') -and
                   ($mwTxt -match 'else if \(code == 2\)') -and ($mwTxt -match 'else if \(code == 7\)') -and
                   (Test-Path -LiteralPath $relNotePath)
    Assert-True $docsAligned 'R12d: README.md/README_EN.md document all 4 verify-leak-test exit codes; docs, version 5.10.10, GUI handlers, 45-min rollback, and BAT ownership guard are aligned' `
        ('zhExit=' + $docsZhExit + ' enExit=' + $docsEnExit + ' batOwnership=' + $batOwnershipOk)

    # ==================================================================
    # R13: Pre-mutation proxy snapshot must persist before any registry write (fail-closed)
    # ==================================================================
    $r13Root = Join-Path $tmpRoot 'r13'
    New-Item -ItemType Directory -Path (Join-Path $r13Root 'backup') -Force | Out-Null
    $regR13A = Join-Path $sbRegRoot 'R13A'
    New-Item -Path $regR13A -Force | Out-Null
    Set-ItemProperty -LiteralPath $regR13A -Name 'ProxyEnable' -Value 1 -Type DWord
    Set-ItemProperty -LiteralPath $regR13A -Name 'ProxyServer' -Value '10.1.2.3:8080' -Type String
    Set-ItemProperty -LiteralPath $regR13A -Name 'ProxyOverride' -Value 'intranet.local' -Type String

    $r13aRes = Invoke-GuardSystemProxyChange -Enable $true -Root $r13Root -Scope 'CurrentUser' -TargetSids @('R13A') `
        -RegistryRootMap @{ 'R13A' = $regR13A } -WinInetNotifier { } -ProxyPortOverride 10808 `
        -SnapshotWriteHook { throw 'simulated snapshot disk error' }
    $r13aEn = (Get-ItemProperty -LiteralPath $regR13A -Name 'ProxyEnable').ProxyEnable
    $r13aSrv = (Get-ItemProperty -LiteralPath $regR13A -Name 'ProxyServer').ProxyServer
    $r13aOvr = (Get-ItemProperty -LiteralPath $regR13A -Name 'ProxyOverride').ProxyOverride
    Assert-True ($r13aRes.OverallStatus -eq 'Failed' -and $r13aRes.ExitCode -eq 1 -and $r13aEn -eq 1 -and $r13aSrv -eq '10.1.2.3:8080' -and $r13aOvr -eq 'intranet.local') `
        'R13a: pre-mutation snapshot persistence failure fails closed (exit 1) and leaves proxy registry 100% unchanged' `
        ('status=' + $r13aRes.OverallStatus + ' rc=' + $r13aRes.ExitCode + ' server=' + $r13aSrv)

    $regR13B = Join-Path $sbRegRoot 'R13B'
    New-Item -Path $regR13B -Force | Out-Null
    Set-ItemProperty -LiteralPath $regR13B -Name 'ProxyEnable' -Value 1 -Type DWord
    Set-ItemProperty -LiteralPath $regR13B -Name 'ProxyServer' -Value '10.1.2.3:8080' -Type String
    Set-ItemProperty -LiteralPath $regR13B -Name 'ProxyOverride' -Value 'intranet.local' -Type String
    $script:r13bWrites = 0
    $r13bHook = {
        param($StatePath, $StateStore)
        $script:r13bWrites++
        if ($script:r13bWrites -eq 1) {
            Write-GuardProxyStateStore -StatePath $StatePath -UserMap $StateStore
        }
        else {
            throw 'simulated post-write snapshot disk error'
        }
    }
    $r13bRes = Invoke-GuardSystemProxyChange -Enable $true -Root $r13Root -Scope 'CurrentUser' -TargetSids @('R13B') `
        -RegistryRootMap @{ 'R13B' = $regR13B } -WinInetNotifier { } -ProxyPortOverride 10808 `
        -SnapshotWriteHook $r13bHook
    Assert-True ($r13bRes.OverallStatus -eq 'Partial' -and $r13bRes.ExitCode -eq 7) `
        'R13b: post-write snapshot save failure returns Partial (exit 7), never a silent success' `
        ('status=' + $r13bRes.OverallStatus + ' rc=' + $r13bRes.ExitCode + ' writes=' + $script:r13bWrites)

    # ==================================================================
    # R14: Mid-operation crash detection, interrupted journal preservation, proxy restore
    # ==================================================================
    $r14Root = Join-Path $tmpRoot 'r14'
    $r14Backup = Join-Path $r14Root 'backup'
    New-Item -ItemType Directory -Path $r14Backup -Force | Out-Null
    $r14Desired = [pscustomobject]@{ Preset = 'Recommended'; DnsServer = '223.5.5.5' }
    $r14Actual = [pscustomobject]@{ TunUp = $false; Note = 'r14a-snapshot' }
    $r14Journal = Start-GuardOperationJournal -BackupDir $r14Backup -OperationType 'ApplyPolicy' -DesiredPolicy $r14Desired -ActualSystemSnapshot $r14Actual -OperationId 'r14a-op-1'
    [void](Add-GuardOperationStep -Journal $r14Journal -Step 'Seed baseline' -Before 'none' -Target 'baseline.json' -Readback 'written' -Status 'OK')
    [void](Add-GuardOperationStep -Journal $r14Journal -Step 'Write firewall' -Before 'Allow' -Target 'Block' -Readback 'Block' -Status 'OK')
    $r14JournalPath = Join-Path $r14Backup 'last-apply-steps.json'
    $r14j = ([System.IO.File]::ReadAllText($r14JournalPath, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json
    $r14StepsOk = (@($r14j.Steps).Count -eq 2)
    $r14DesiredOk = ($r14j.PSObject.Properties['DesiredPolicy'] -and $r14j.DesiredPolicy.Preset -eq 'Recommended')
    $r14ActualOk = ($r14j.PSObject.Properties['ActualSystemSnapshot'] -and $r14j.ActualSystemSnapshot.Note -eq 'r14a-snapshot')
    $r14Int = Get-GuardInterruptedOperationState -BackupDir $r14Backup
    Assert-True ($r14j.OverallStatus -eq 'InProgress' -and $r14StepsOk -and $r14DesiredOk -and $r14ActualOk -and $r14Int.HasInterrupted -and $r14Int.JournalInProgress -and $r14Int.OperationId -eq 'r14a-op-1' -and $r14Int.LastCompletedStep -eq 'Write firewall') `
        'R14a: unfinished journal stays InProgress with 2 steps + policy/snapshot, and interrupted detection matches op and last step' `
        ('status=' + $r14j.OverallStatus + ' steps=' + @($r14j.Steps).Count + ' op=' + $r14Int.OperationId + ' last=' + $r14Int.LastCompletedStep)

    [void](Start-GuardOperationJournal -BackupDir $r14Backup -OperationType 'ApplyPolicy' -OperationId 'r14a-op-2')
    $r14InterruptedPath = Join-Path $r14Backup 'last-apply-steps.interrupted.json'
    $r14PreservedOk = $false
    if (Test-Path -LiteralPath $r14InterruptedPath) {
        $r14ip = ([System.IO.File]::ReadAllText($r14InterruptedPath, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json
        $r14PreservedOk = ($r14ip.OperationId -eq 'r14a-op-1')
    }
    Assert-True $r14PreservedOk 'R14a2: starting a new journal preserves the crashed InProgress journal as last-apply-steps.interrupted.json'

    $r14bRoot = Join-Path $tmpRoot 'r14b'
    $r14bBackup = Join-Path $r14bRoot 'backup'
    New-Item -ItemType Directory -Path $r14bBackup -Force | Out-Null
    $regR14B = Join-Path $sbRegRoot 'R14B'
    New-Item -Path $regR14B -Force | Out-Null
    Set-ItemProperty -LiteralPath $regR14B -Name 'ProxyEnable' -Value 1 -Type DWord
    Set-ItemProperty -LiteralPath $regR14B -Name 'ProxyServer' -Value '127.0.0.1:10808' -Type String
    Set-ItemProperty -LiteralPath $regR14B -Name 'ProxyOverride' -Value 'partial-write.local' -Type String
    $r14bState = [pscustomobject]@{
        Version   = '5.10.10'
        UpdatedAt = (Get-Date).ToString('o')
        Users     = @(
            [pscustomobject]@{
                Sid            = 'R14B'
                RegPath        = $regR14B
                CapturedAt     = (Get-Date).ToString('o')
                WriteState     = 'InProgress'
                OperationId    = 'r14b-op'
                PlannedEnable  = $true
                PlannedServer  = '127.0.0.1:10808'
                ModifiedFields = @('ProxyEnable', 'ProxyServer', 'ProxyOverride')
                Original       = [pscustomobject]@{
                    ProxyEnable   = [pscustomobject]@{ Exists = $true; Value = 1; Kind = 'DWord' }
                    ProxyServer   = [pscustomobject]@{ Exists = $true; Value = '10.20.30.40:8888'; Kind = 'String' }
                    ProxyOverride = [pscustomobject]@{ Exists = $true; Value = 'corp-r14b.local'; Kind = 'String' }
                }
                LastWritten    = [pscustomobject]@{}
            }
        )
    }
    Write-GuardUtf8NoBomAtomic -Path (Join-Path $r14bBackup 'system-proxy-state.json') -Content (($r14bState | ConvertTo-Json -Depth 8) + [Environment]::NewLine)
    $r14bProxy = Get-GuardInterruptedProxyState -BackupDir $r14bBackup
    $r14bOp = Get-GuardInterruptedOperationState -BackupDir $r14bBackup
    $r14bDetected = ($r14bProxy.HasInterrupted -and (@($r14bProxy.InterruptedSids) -contains 'R14B') -and $r14bOp.HasInterrupted -and (@($r14bOp.InterruptedProxySids) -contains 'R14B'))
    [void](Restore-GuardSystemProxyState -Root $r14bRoot -RegistryRootMap @{ 'R14B' = $regR14B } -WinInetNotifier { })
    $r14bSrv = (Get-ItemProperty -LiteralPath $regR14B -Name 'ProxyServer').ProxyServer
    $r14bAfter = Get-GuardInterruptedProxyState -BackupDir $r14bBackup
    Assert-True ($r14bDetected -and $r14bSrv -eq '10.20.30.40:8888' -and (-not $r14bAfter.HasInterrupted)) `
        'R14b: interrupted proxy write is detected by both APIs, restore returns the original proxy, and interruption clears' `
        ('detected=' + $r14bDetected + ' server=' + $r14bSrv + ' after=' + $r14bAfter.HasInterrupted)

    # ==================================================================
    # R15: pre-existing public DNS preserved when baseline missing and ownership unverified
    # ==================================================================
    $r15Backup = Join-Path $tmpRoot 'r15\backup'
    New-Item -ItemType Directory -Path $r15Backup -Force | Out-Null
    $guid15a = '{aaaaaaaa-1111-1111-1111-111111111111}'
    $guid15b = '{bbbbbbbb-2222-2222-2222-222222222222}'
    $live15 = @(
        [pscustomobject]@{ Name = 'WLAN-A'; InterfaceGuid = $guid15a; InterfaceDescription = 'Intel Wi-Fi 6E'; Status = 'Up' },
        [pscustomobject]@{ Name = 'ETH-B'; InterfaceGuid = $guid15b; InterfaceDescription = 'Realtek PCIe'; Status = 'Up' }
    )
    $plan15 = Resolve-GuardOwnershipFallbackPlan -BackupDir $r15Backup -CurrentAdapters $live15 -CurrentDnsMap @{ $guid15a = @('223.5.5.5'); $guid15b = @('1.1.1.1') }
    $allUnattributed = $true
    foreach ($n15 in @($plan15.NeedsConfirmation)) {
        if ($n15.Classification -ne 'Unattributed') { $allUnattributed = $false }
    }
    Assert-True ($plan15.RestoredCount -eq 0 -and $plan15.NeedsConfirmationCount -eq 2 -and $allUnattributed) `
        'R15: with no ownership ledger, pre-existing public DNS is never reset to DHCP (both adapters Unattributed)' `
        ('restored=' + $plan15.RestoredCount + ' needsConfirm=' + $plan15.NeedsConfirmationCount + ' allUnattributed=' + $allUnattributed)

    [void](Save-GuardAdapterOwnershipLedger -BackupDir $r15Backup -BatchId 'batch-r15' -Entries @(
        @{ InterfaceGuid = $guid15a; OriginalName = 'WLAN-A'; Description = 'Intel Wi-Fi 6E'; OriginalWasStatic = $true; OriginalIpv4Servers = @('192.168.1.53'); LastWrittenDns = @('223.5.5.5'); LastWrittenIpv6 = $true }
    ))
    $plan15b = Resolve-GuardOwnershipFallbackPlan -BackupDir $r15Backup -CurrentAdapters @($live15[0]) -CurrentDnsMap @{ $guid15a = @('223.5.5.5') }
    $t15b = if ($plan15b.RestoredCount -gt 0) { $plan15b.ToRestore[0] } else { $null }
    $t15bServers = if ($t15b) { (@($t15b.Ipv4Servers) -join ',') } else { '' }
    Assert-True ($plan15b.RestoredCount -eq 1 -and $t15b -ne $null -and $t15b.WasStatic -eq $true -and $t15bServers -eq '192.168.1.53' -and $t15b.Classification -eq 'OwnedAndMatches') `
        'R15b: recorded+unmodified adapter restores its original static DNS (OwnedAndMatches)' `
        ('restored=' + $plan15b.RestoredCount + ' servers=' + $t15bServers + ' class=' + $(if ($t15b) { $t15b.Classification } else { '' }))

    # ==================================================================
    # R16: CLI/GUI unified deployment verification semantics
    # ==================================================================
    $r16 = Invoke-GuardDeploymentVerify -AllowCnDirect $true `
        -PolicyCheckHook { [pscustomobject]@{ Fails = @(); TunUp = $true } } `
        -BasicProbeHook { [pscustomobject]@{ Status = 'Fail'; Detail = 'no route to probe host' } } `
        -EgressProbeHook { [pscustomobject]@{ Status = 'Unconfirmed'; ObservedIp = ''; Detail = 'egress unknown' } }
    $r16Reasons = (@($r16.FailureReasons) -join '; ')
    $r16BasicFail = ($r16.PolicyReadback.Status -eq 'Pass') -and (-not $r16.CanCommit) -and ($r16Reasons -match 'basic connectivity')
    $r16ReportOk = $true
    try { Write-GuardDeploymentVerifyReport -VerifyResult $r16 | Out-Null } catch { $r16ReportOk = $false }
    $ap14Ver = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'scripts\14-apply-policy.ps1'), [System.Text.Encoding]::UTF8)
    $cm08Ver = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'scripts\08-commit.ps1'), [System.Text.Encoding]::UTF8)
    $r16SourceOk = ($ap14Ver -notmatch 'Invoke-QuickConnectivityCheck') -and
                   ($ap14Ver -match '\$depVer\.CanCommit') -and
                   ($ap14Ver -match 'Invoke-GuardDeploymentVerify') -and
                   ($ap14Ver -match 'Write-GuardDeploymentVerifyReport') -and
                   ($cm08Ver -match 'Invoke-GuardDeploymentVerify') -and
                   ($cm08Ver -match '-RequireHardenedDns') -and
                   ($cm08Ver -match 'Write-GuardDeploymentVerifyReport')
    Assert-True ($r16BasicFail -and $r16ReportOk -and $r16SourceOk) `
        'R16: basic-connectivity failure blocks commit, shared report runs, and 08/14 use the unified verifier' `
        ('basicFail=' + $r16BasicFail + ' report=' + $r16ReportOk + ' source=' + $r16SourceOk)

    # ==================================================================
    # R18: post-write user DNS modification preserved on fallback uninstall
    # ==================================================================
    $r18Backup = Join-Path $tmpRoot 'r18\backup'
    New-Item -ItemType Directory -Path $r18Backup -Force | Out-Null
    $guid18 = '{c0c0c0c0-3333-3333-3333-333333333333}'
    [void](Save-GuardAdapterOwnershipLedger -BackupDir $r18Backup -BatchId 'batch-r18' -Entries @(
        @{ InterfaceGuid = $guid18; OriginalName = 'WLAN'; Description = 'Intel Wi-Fi 6E'; OriginalWasStatic = $false; OriginalIpv4Servers = @(); LastWrittenDns = @('223.5.5.5') }
    ))
    $live18 = @([pscustomobject]@{ Name = 'WLAN'; InterfaceGuid = $guid18; InterfaceDescription = 'Intel Wi-Fi 6E'; Status = 'Up' })
    $plan18 = Resolve-GuardOwnershipFallbackPlan -BackupDir $r18Backup -CurrentAdapters $live18 -CurrentDnsMap @{ $guid18 = @('8.8.8.8') }
    $u18 = if ($plan18.UserModifiedCount -gt 0) { $plan18.UserModified[0] } else { $null }
    Assert-True ($plan18.RestoredCount -eq 0 -and $plan18.UserModifiedCount -eq 1 -and $u18 -ne $null -and $u18.Classification -eq 'OwnedUserModified') `
        'R18: a user DNS change after our write is preserved (OwnedUserModified), never reverted' `
        ('restored=' + $plan18.RestoredCount + ' userModified=' + $plan18.UserModifiedCount)

    # R18b: normal intact-baseline uninstall & Quick rescue preserve post-install user DNS edits
    $r18bBackup = Join-Path $tmpRoot 'r18b\backup'
    New-Item -ItemType Directory -Path $r18bBackup -Force | Out-Null
    $guid18a = '{c1c1c1c1-4444-4444-4444-444444444444}'
    $guid18b = '{c2c2c2c2-5555-5555-5555-555555555555}'
    [void](Save-GuardAdapterOwnershipLedger -BackupDir $r18bBackup -BatchId 'batch-r18b' -Entries @(
        @{ InterfaceGuid = $guid18a; OriginalName = 'WLAN'; Description = 'Intel Wi-Fi 6E'; OriginalWasStatic = $false; OriginalIpv4Servers = @(); LastWrittenDns = @('223.5.5.5') },
        @{ InterfaceGuid = $guid18b; OriginalName = 'Ethernet'; Description = 'Realtek PCIe'; OriginalWasStatic = $false; OriginalIpv4Servers = @(); LastWrittenDns = @('223.5.5.5') }
    ))
    $backupAdaptersR18b = @(
        [pscustomobject]@{ Name = 'WLAN'; InterfaceGuid = $guid18a; Description = 'Intel Wi-Fi 6E'; WasStatic = $false; Ipv4Servers = @(); Ipv6Binding = $true },
        [pscustomobject]@{ Name = 'Ethernet'; InterfaceGuid = $guid18b; Description = 'Realtek PCIe'; WasStatic = $false; Ipv4Servers = @(); Ipv6Binding = $true }
    )
    $liveR18b = @(
        [pscustomobject]@{ Name = 'WLAN'; InterfaceGuid = $guid18a; InterfaceDescription = 'Intel Wi-Fi 6E'; Status = 'Up' },
        [pscustomobject]@{ Name = 'Ethernet'; InterfaceGuid = $guid18b; InterfaceDescription = 'Realtek PCIe'; Status = 'Up' }
    )
    $planR18bSingle = Resolve-GuardAdapterRestorePlan -BackupEntries @($backupAdaptersR18b[0]) -CurrentAdapters @($liveR18b[0]) `
        -BackupDir $r18bBackup -CurrentDnsMap @{ $guid18a = @('10.99.0.53') }
    $mapR18b = @{ $guid18a = @('10.99.0.53'); $guid18b = @('223.5.5.5') }
    $planR18b = Resolve-GuardAdapterRestorePlan -BackupEntries $backupAdaptersR18b -CurrentAdapters $liveR18b `
        -BackupDir $r18bBackup -CurrentDnsMap $mapR18b
    $itemR18bKept = @($planR18b.ToRestore | Where-Object { $_.InterfaceGuid -eq (ConvertTo-GuardNormalizedGuid -Guid $guid18b) })
    $src09 = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'scripts\09-rollback.ps1'), [System.Text.Encoding]::UTF8)
    $src19 = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'scripts\19-emergency-rescue.ps1'), [System.Text.Encoding]::UTF8)
    $r18bSourceOk = ($src09 -match '-BackupDir \$BackupDir') -and ($src09 -match 'SkipDnsUserModified') -and
        ($src19 -match '-BackupDir \$BackupDir') -and ($src19 -match 'SkipDnsUserModified') -and ($src19 -match 'user_modified_preserved')
    Assert-True (($planR18bSingle.ToRestore.Count -eq 1) -and $planR18bSingle.ToRestore[0].SkipDnsUserModified -and
                 ($planR18bSingle.UserModifiedDnsCount -eq 1) -and ($itemR18bKept.Count -eq 1) -and (-not $itemR18bKept[0].SkipDnsUserModified) -and
                 $r18bSourceOk) `
        'R18b: intact-baseline uninstall preserves a post-install user DNS edit while untouched adapters still restore' `
        ('singleSkip=' + $planR18bSingle.ToRestore[0].SkipDnsUserModified + ' keptSkip=' + $(if ($itemR18bKept.Count -gt 0) { $itemR18bKept[0].SkipDnsUserModified } else { 'MISSING' }) + ' source=' + $r18bSourceOk)

    # R18c: unreadable owned-adapter DNS is preserved; legacy installs still restore
    $r18cBackup = Join-Path $tmpRoot 'r18c\backup'
    New-Item -ItemType Directory -Path $r18cBackup -Force | Out-Null
    $guid18c = '{c3c3c3c3-8888-8888-8888-888888888888}'
    [void](Save-GuardAdapterOwnershipLedger -BackupDir $r18cBackup -BatchId 'batch-r18c' -Entries @(
        @{ InterfaceGuid = $guid18c; OriginalName = 'WLAN'; Description = 'Intel Wi-Fi 6E'; OriginalWasStatic = $false; OriginalIpv4Servers = @(); LastWrittenDns = @('223.5.5.5') }
    ))
    $backupAdaptersR18c = @(
        [pscustomobject]@{ Name = 'WLAN'; InterfaceGuid = $guid18c; Description = 'Intel Wi-Fi 6E'; WasStatic = $false; Ipv4Servers = @(); Ipv6Binding = $true }
    )
    $liveR18c = @([pscustomobject]@{ Name = 'WLAN'; InterfaceGuid = $guid18c; InterfaceDescription = 'Intel Wi-Fi 6E'; Status = 'Up' })
    $planR18cUnreadable = Resolve-GuardAdapterRestorePlan -BackupEntries $backupAdaptersR18c -CurrentAdapters $liveR18c -BackupDir $r18cBackup -CurrentDnsMap @{}
    $planR18cLegacy = Resolve-GuardAdapterRestorePlan -BackupEntries $backupAdaptersR18c -CurrentAdapters $liveR18c
    $um18c = if ($planR18cUnreadable.UserModifiedDnsCount -gt 0) { $planR18cUnreadable.UserModifiedDns[0] } else { $null }
    Assert-True (($planR18cUnreadable.ToRestore.Count -eq 1) -and $planR18cUnreadable.ToRestore[0].SkipDnsUserModified -and
                 ($planR18cUnreadable.ToRestore[0].UserModifiedClassification -eq 'DnsUnreadable') -and
                 (@($planR18cUnreadable.ToRestore[0].LastWrittenDns) -contains '223.5.5.5') -and
                 ($planR18cUnreadable.UserModifiedDnsCount -eq 1) -and ($null -ne $um18c) -and ($um18c.Classification -eq 'DnsUnreadable') -and
                 ($planR18cLegacy.ToRestore.Count -eq 1) -and (-not $planR18cLegacy.ToRestore[0].SkipDnsUserModified)) `
        'R18c: unreadable owned-adapter DNS is preserved as DnsUnreadable while legacy installs still restore' `
        ('unreadable=' + $planR18cUnreadable.ToRestore[0].SkipDnsUserModified + ' cls=' + $(if ($um18c) { $um18c.Classification } else { 'none' }) + ' legacy=' + $planR18cLegacy.ToRestore[0].SkipDnsUserModified)

    # R18d: 09-rollback.ps1 emits PENDING_ACTION: prefix for preserved/unreadable DNS so GUI surfaces warning
    $src09R18d = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'scripts\09-rollback.ps1'), [System.Text.Encoding]::UTF8)
    $r18dOk = ($src09R18d -match 'UserModifiedClassification') -and
              ($src09R18d -match 'DnsUnreadable') -and
              ($src09R18d -match 'DnsBackupIncomplete') -and
              ($src09R18d -match 'original DNS backup incomplete at install; preserved to avoid overwriting with DHCP') -and
              ($src09R18d -match 'Log \(''PENDING_ACTION: '' \+ \$pendingEntry\)')
    Assert-True $r18dOk `
        'R18d: 09-rollback.ps1 emits PENDING_ACTION: prefix and distinguishes DnsUnreadable/DnsBackupIncomplete/OwnedUserModified' `
        ('sourceOk=' + $r18dOk)

    # R18e (F04/F05/F06): DnsUnreadable retained across rollback & quick rescue, wording updated, rescue summary accurate & surfaces PENDING_ACTION
    $src19R18e = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'scripts\19-emergency-rescue.ps1'), [System.Text.Encoding]::UTF8)
    $src07R18e = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'scripts\07-mode.ps1'), [System.Text.Encoding]::UTF8)
    $r18eOk = ($src09R18d -match 'dnsUnreadablePending') -and ($src09R18d -match 'ReadFailed') -and
              ($src19R18e -match 'dnsUnreadablePending') -and ($src19R18e -match 'RECOVERED_WITH_PENDING') -and
              ($src19R18e -match '\$restoredItems\.Count') -and ($src19R18e -match 'pending_retry=') -and
              ($src19R18e -match 'userModifiedOnlyCount') -and ($src19R18e -match 'dns_unreadable_deferred=') -and
              ($src07R18e -match 'still pending restore')
    Assert-True $r18eOk `
        'R18e: rollback & rescue retain DnsUnreadable for retry, rescue summary separates user_modified vs dns_unreadable, Uninstall surfaces PENDING_ACTION, and wording is aligned' `
        ('ok=' + $r18eOk)

    # R18f: first-deploy DNS backup read failure is never defaulted to DHCP, blocked across all write/repair paths, and preserves DNS on offline replay while restoring IPv6
    $guidInc1 = '{12121212-1111-1111-1111-111111111111}'
    $guidOk1  = '{34343434-2222-2222-2222-222222222222}'
    $bStaticOk = Resolve-GuardAdapterDnsBackupEntry -Name 'EthOk' -InterfaceGuid $guidOk1 -Description 'Intel' -DnsReadOk $true -Servers @('10.1.1.53') -RegReadOk $true -RegNameServer '10.1.1.53' -Ipv6Binding $true
    $bDhcpOk = Resolve-GuardAdapterDnsBackupEntry -Name 'EthDhcp' -InterfaceGuid '{56565656-3333-3333-3333-333333333333}' -Description 'Intel' -DnsReadOk $true -Servers @('192.168.1.1') -RegReadOk $true -RegNameServer '' -Ipv6Binding $true
    $bDnsFail = Resolve-GuardAdapterDnsBackupEntry -Name 'Eth0' -InterfaceGuid $guidInc1 -Description 'Intel' -DnsReadOk $false -Servers @() -RegReadOk $true -RegNameServer '' -Ipv6Binding $true
    $bRegFail = Resolve-GuardAdapterDnsBackupEntry -Name 'Eth0' -InterfaceGuid $guidInc1 -Description 'Intel' -DnsReadOk $true -Servers @('10.1.1.53') -RegReadOk $false -RegNameServer '' -Ipv6Binding $true
    $bStaticEmpty = Resolve-GuardAdapterDnsBackupEntry -Name 'Eth0' -InterfaceGuid $guidInc1 -Description 'Intel' -DnsReadOk $true -Servers @() -RegReadOk $true -RegNameServer '10.1.1.53' -Ipv6Binding $true
    $bLegacyEntry = [pscustomobject]@{ Name = 'EthLegacy'; InterfaceGuid = '{78787878-4444-4444-4444-444444444444}'; Description = 'Intel'; WasStatic = $false; Ipv4Servers = @(); Ipv6Binding = $true }
    $planInc = Resolve-GuardAdapterRestorePlan -BackupEntries @($bDnsFail) -CurrentAdapters @([pscustomobject]@{ Name = 'Eth0'; InterfaceGuid = $guidInc1; InterfaceDescription = 'Intel'; Status = 'Up' })
    # Verify write-guard set blocks incomplete-backup adapter (both GUID & Id shapes) while allowing complete & legacy adapters
    $incSet = Get-GuardIncompleteDnsBackupGuidSet -DnsBackupEntries @($bStaticOk, $bDnsFail, $bLegacyEntry)
    $guardBlocksIncGuid = -not (Test-GuardAdapterDnsWriteAllowed -Adapter ([pscustomobject]@{ Name = 'Eth0'; InterfaceGuid = $guidInc1 }) -IncompleteSet $incSet)
    $guardBlocksIncId   = -not (Test-GuardAdapterDnsWriteAllowed -Adapter ([pscustomobject]@{ Name = 'Eth0'; Id = $guidInc1 }) -IncompleteSet $incSet)
    $guardAllowsOk      = Test-GuardAdapterDnsWriteAllowed -Adapter ([pscustomobject]@{ Name = 'EthOk'; InterfaceGuid = $guidOk1 }) -IncompleteSet $incSet
    $guardAllowsLegacy  = Test-GuardAdapterDnsWriteAllowed -Adapter ([pscustomobject]@{ Name = 'EthLegacy'; InterfaceGuid = '{78787878-4444-4444-4444-444444444444}' }) -IncompleteSet $incSet
    # Verify offline adapter preserves DnsBackupComplete=$false into pending-adapter-restore.json and replay writes DNS 0 times while restoring IPv6 once
    $r18fDir = Join-Path $tmpRoot 'r18f\backup'
    New-Item -ItemType Directory -Path $r18fDir -Force | Out-Null
    $planOfflineInc = Resolve-GuardAdapterRestorePlan -BackupEntries @($bDnsFail) -CurrentAdapters @()
    [void](Write-GuardPendingAdapterRestore -BackupDir $r18fDir -PendingItems @($planOfflineInc.DisconnectedPending))
    $script:r18fDnsCalls = 0
    $script:r18fV6Calls = 0
    $repInc = Invoke-GuardPendingAdapterReplay -BackupDir $r18fDir -CurrentAdapters @([pscustomobject]@{ Name = 'Eth0-Now'; InterfaceGuid = $guidInc1; Status = 'Up' }) `
        -ApplyDnsHook { param($Alias, $WasStatic, $Servers) $script:r18fDnsCalls++ } `
        -ApplyIpv6Hook { param($Alias, $Enable) $script:r18fV6Calls++ }
    $src01R18f = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'scripts\01-dns-hardening.ps1'), [System.Text.Encoding]::UTF8)
    $src14R18f = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'scripts\14-apply-policy.ps1'), [System.Text.Encoding]::UTF8)
    $src07R18f = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'scripts\07-mode.ps1'), [System.Text.Encoding]::UTF8)
    $r18fWiringOk = ($src01R18f -match 'Resolve-GuardAdapterDnsBackupEntry') -and ($src01R18f -match 'dnsWritableAdapters') -and
                    ($src14R18f -match 'initPlan\.ToRestore[\s\S]{0,400}SkipDnsUserModified') -and
                    ($src14R18f -match 'Test-GuardAdapterDnsWriteAllowed') -and
                    ($src14R18f -match 'strictIncompleteSet') -and
                    ($src07R18f -match 'watchdogIncompleteDnsSet')
    $r18fOk = $bStaticOk.DnsBackupComplete -and $bStaticOk.WasStatic -and
              $bDhcpOk.DnsBackupComplete -and (-not $bDhcpOk.WasStatic) -and
              (-not $bDnsFail.DnsBackupComplete) -and (-not $bRegFail.DnsBackupComplete) -and (-not $bStaticEmpty.DnsBackupComplete) -and
              ($planInc.ToRestore.Count -eq 1) -and $planInc.ToRestore[0].SkipDnsUserModified -and
              ($planInc.ToRestore[0].UserModifiedClassification -eq 'DnsBackupIncomplete') -and
              $guardBlocksIncGuid -and $guardBlocksIncId -and $guardAllowsOk -and $guardAllowsLegacy -and
              ($planOfflineInc.DisconnectedPending.Count -eq 1) -and ($planOfflineInc.DisconnectedPending[0].DnsBackupComplete -eq $false) -and
              ($repInc.FailedCount -eq 0) -and ($repInc.RestoredCount -eq 1) -and ($script:r18fDnsCalls -eq 0) -and ($script:r18fV6Calls -eq 1) -and
              $r18fWiringOk
    Assert-True $r18fOk `
        'R18f: DnsBackupComplete=false is blocked across 01/14/07 write paths, preserved on offline replay (0 DNS writes, 1 IPv6 restore), and keeps legacy baselines compatible' `
        ('guard=' + $guardBlocksIncGuid + '/' + $guardBlocksIncId + '/' + $guardAllowsOk + '/' + $guardAllowsLegacy + ' replayDns=' + $script:r18fDnsCalls + ' replayV6=' + $script:r18fV6Calls + ' wire=' + $r18fWiringOk)

    # R18g: pending restore read failure warning in 14-apply-policy.ps1 and GUI partial-warning surfacing on exit=0
    $srcGuiR18g = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'gui\MainWindow.xaml.cs'), [System.Text.Encoding]::UTF8)
    $r18gApplyOk = ($src14R18f -match 'Write-Warn \(''PARTIAL_NOTICE: pending_restore_read_failed - '' \+ \$syncPend\.ErrorMessage\)') -and
                   ($src14R18f -match '\$syncPend\.PSObject\.Properties\[''ReadFailed''\] -and \$syncPend\.ReadFailed') -and
                   ($src14R18f -match 'elseif \(\$syncPend\.RetainedCount -gt 0\)')
    $r18gGuiOk = ($srcGuiR18g -match 'InspectApplyOutputLine') -and
                 ($srcGuiR18g -match 'SKIPPED DNS write on') -and
                 ($srcGuiR18g -match 'SKIPPED Strict DoH DNS write on') -and
                 ($srcGuiR18g -match 'PARTIAL_NOTICE: dns_backup_incomplete') -and
                 ($srcGuiR18g -match 'PARTIAL_NOTICE: pending_restore_read_failed') -and
                 ($srcGuiR18g -match 'incompleteBackupDnsSkip[\s\S]{0,300}StatusTone\.Warning') -and
                 ($srcGuiR18g -match 'pendingRestoreReadFailed[\s\S]{0,300}StatusTone\.Warning') -and
                 ($srcGuiR18g -match 'ResolveApplyExitZeroOutcome') -and
                 ($srcGuiR18g -match 'GetBusyDismissHoldMs') -and
                 ($srcGuiR18g -match '_busyCompletedTone') -and
                 ($srcGuiR18g -match 'incompleteBackupDnsSkip && pendingRestoreReadFailed') -and
                 ($srcGuiR18g -match 'ResolveApplyExitZeroOutcome\(incompleteBackupDnsSkip, pendingRestoreReadFailed') -and
                 ($srcGuiR18g -match 'GetBusyDismissHoldMs\(afterModal, _busyCompletedTone')
    $r18gBackup = Join-Path $tmpRoot 'r18g\backup'
    New-Item -ItemType Directory -Path $r18gBackup -Force | Out-Null
    $r18gPendingPath = Join-Path $r18gBackup 'pending-adapter-restore.json'
    $r18gCorruptRaw = '{corrupt-pending-r18g'
    [System.IO.File]::WriteAllText($r18gPendingPath, $r18gCorruptRaw, (New-Object System.Text.UTF8Encoding($false)))
    $r18gSync = Sync-GuardPendingAdapterRestoreOnDeploy -BackupDir $r18gBackup -ManagedAdapters @()
    $r18gAfterRaw = if (Test-Path -LiteralPath $r18gPendingPath) { [System.IO.File]::ReadAllText($r18gPendingPath, [System.Text.Encoding]::UTF8) } else { '<DELETED>' }
    $r18gNoticePrefix = 'PARTIAL_NOTICE: pending_restore_read_failed'
    $r18gNotice = $r18gNoticePrefix + ' - ' + [string]$r18gSync.ErrorMessage
    $r18gRuntimeOk = ($r18gSync.ReadFailed -eq $true) -and
                     (-not [string]::IsNullOrWhiteSpace([string]$r18gSync.ErrorMessage)) -and
                     ($r18gAfterRaw -eq $r18gCorruptRaw) -and
                     ($r18gNotice.StartsWith($r18gNoticePrefix + ' - ')) -and
                     ($srcGuiR18g -match ('"' + [regex]::Escape($r18gNoticePrefix) + '"')) -and
                     ($src14R18f -match [regex]::Escape($r18gNoticePrefix))
    $r18gOk = $r18gApplyOk -and $r18gGuiOk -and $r18gRuntimeOk
    Assert-True $r18gOk `
        'R18g: pending restore read failure preserves corrupt file and warns via PARTIAL_NOTICE, and GUI surfaces combined StatusTone.Warning on exit=0 partial apply' `
        ('applyOk=' + $r18gApplyOk + ' guiOk=' + $r18gGuiOk + ' runtimeOk=' + $r18gRuntimeOk + ' readFailed=' + $r18gSync.ReadFailed + ' kept=' + ($r18gAfterRaw -eq $r18gCorruptRaw))

    # ==================================================================
    # R19: USB adapter reconnect replay rewrites remaining pending items
    # ==================================================================
    $r19Root = Join-Path $tmpRoot 'r19'
    $r19Backup = Join-Path $r19Root 'backup'
    New-Item -ItemType Directory -Path $r19Backup -Force | Out-Null
    $guidUsb1 = '{dddddddd-4444-4444-4444-444444444444}'
    $guidUsb2 = '{eeeeeeee-5555-5555-5555-555555555555}'
    $r19Pend = Write-GuardPendingAdapterRestore -BackupDir $r19Backup -PendingItems @(
        [pscustomobject]@{ Name = 'USB-NIC1'; InterfaceGuid = $guidUsb1; Description = 'ASIX USB GbE'; WasStatic = $true; Ipv4Servers = @('10.5.5.53'); Ipv6Binding = $false },
        [pscustomobject]@{ Name = 'USB-NIC2'; InterfaceGuid = $guidUsb2; Description = 'ASIX USB GbE'; WasStatic = $false; Ipv4Servers = @(); Ipv6Binding = $true }
    )
    $script:r19Dns = New-Object System.Collections.Generic.List[object]
    $script:r19V6 = New-Object System.Collections.Generic.List[object]
    $r19DnsHook = { param($Alias, $WasStatic, $Servers) $script:r19Dns.Add([pscustomobject]@{ Alias = $Alias; WasStatic = $WasStatic; Servers = @($Servers) }) }
    $r19V6Hook = { param($Alias, $Enable) $script:r19V6.Add([pscustomobject]@{ Alias = $Alias; Enable = $Enable }) }
    $r19Live1 = @([pscustomobject]@{ Name = 'USB-Dock-New'; InterfaceGuid = $guidUsb1; Status = 'Up' })
    $rep1 = Invoke-GuardPendingAdapterReplay -BackupDir $r19Backup -CurrentAdapters $r19Live1 -ApplyDnsHook $r19DnsHook -ApplyIpv6Hook $r19V6Hook
    $r19FileRaw1 = [System.IO.File]::ReadAllText($r19Pend, [System.Text.Encoding]::UTF8)
    $r19ArrayOk = ($r19FileRaw1 -match '"Adapters"\s*:\s*\[')
    $r19FileAfter1 = $r19FileRaw1 | ConvertFrom-Json
    $r19Dns1 = if ($script:r19Dns.Count -gt 0) { $script:r19Dns[0] } else { $null }
    $r19V61 = if ($script:r19V6.Count -gt 0) { $script:r19V6[0] } else { $null }
    $r19Servers1 = if ($r19Dns1) { (@($r19Dns1.Servers) -join ',') } else { '' }
    $r19RemainingGuid = if (@($r19FileAfter1.Adapters).Count -gt 0) { ConvertTo-GuardNormalizedGuid -Guid ([string]$r19FileAfter1.Adapters[0].InterfaceGuid) } else { '' }
    Assert-True ($rep1.RestoredCount -eq 1 -and $rep1.RemainingCount -eq 1 -and $rep1.FailedCount -eq 0 -and $r19ArrayOk -and
                 $r19Dns1 -ne $null -and $r19Dns1.Alias -eq 'USB-Dock-New' -and $r19Dns1.WasStatic -eq $true -and $r19Servers1 -eq '10.5.5.53' -and
                 $r19V61 -ne $null -and $r19V61.Alias -eq 'USB-Dock-New' -and $r19V61.Enable -eq $false -and
                 (Test-Path -LiteralPath $r19Pend) -and $r19FileAfter1.PendingCount -eq 1 -and $r19RemainingGuid -eq (ConvertTo-GuardNormalizedGuid -Guid $guidUsb2)) `
        'R19: replaying one reconnected USB adapter restores it, keeps the other pending as JSON array, and records the new alias' `
        ('restored=' + $rep1.RestoredCount + ' remaining=' + $rep1.RemainingCount + ' array=' + $r19ArrayOk + ' dnsHooks=' + $script:r19Dns.Count)

    $script:r19Dns.Clear()
    $script:r19V6.Clear()
    $r19Live2 = @([pscustomobject]@{ Name = 'USB-NIC2-Reconnected'; InterfaceGuid = $guidUsb2; Status = 'Up' })
    $rep2 = Invoke-GuardPendingAdapterReplay -BackupDir $r19Backup -CurrentAdapters $r19Live2 -ApplyDnsHook $r19DnsHook -ApplyIpv6Hook $r19V6Hook
    $r19Dns2 = if ($script:r19Dns.Count -gt 0) { $script:r19Dns[0] } else { $null }
    $r19V62 = if ($script:r19V6.Count -gt 0) { $script:r19V6[0] } else { $null }
    Assert-True ($rep2.RestoredCount -eq 1 -and $rep2.RemainingCount -eq 0 -and $rep2.FailedCount -eq 0 -and
                 $r19Dns2 -ne $null -and $r19Dns2.WasStatic -eq $false -and
                 $r19V62 -ne $null -and $r19V62.Enable -eq $true -and
                 (-not (Test-Path -LiteralPath $r19Pend))) `
        'R19b: replaying the last reconnected adapter restores DHCP+IPv6 and deletes pending-adapter-restore.json' `
        ('restored=' + $rep2.RestoredCount + ' remaining=' + $rep2.RemainingCount)

    # R19c: Hotplug-only pending adapter (IPv6-disabled only, no DNS ownership) must NOT touch DNS on replay
    $guidUsbHp = '{edededed-5555-5555-5555-555555555555}'
    [void](Write-GuardPendingAdapterRestore -BackupDir $r19Backup -PendingItems @(
        [pscustomobject]@{ Name = 'USB-Hotplug'; InterfaceGuid = $guidUsbHp; Description = 'ASIX USB'; Source = 'Hotplug'; WasStatic = $false; Ipv4Servers = @(); Ipv6Binding = $true }
    ))
    $script:r19Dns.Clear()
    $script:r19V6.Clear()
    $rep3 = Invoke-GuardPendingAdapterReplay -BackupDir $r19Backup -CurrentAdapters @([pscustomobject]@{ Name = 'USB-Hotplug-Now'; InterfaceGuid = $guidUsbHp; Status = 'Up' }) -ApplyDnsHook $r19DnsHook -ApplyIpv6Hook $r19V6Hook
    Assert-True ($rep3.RestoredCount -eq 1 -and $rep3.RemainingCount -eq 0 -and $script:r19Dns.Count -eq 0 -and $script:r19V6.Count -eq 1 -and $script:r19V6[0].Enable -eq $true) `
        'R19c: Hotplug-only pending adapter restores IPv6 only and never resets DNS' `
        ('dnsCalls=' + $script:r19Dns.Count + ' v6Calls=' + $script:r19V6.Count)

    # R19d: re-deploy retains offline/unmanaged USB pending adapter restore records
    $r19dBackup = Join-Path $tmpRoot 'r19d\backup'
    New-Item -ItemType Directory -Path $r19dBackup -Force | Out-Null
    $guid19a = '{d1d1d1d1-6666-6666-6666-666666666666}'
    $guid19b = '{d2d2d2d2-7777-7777-7777-777777777777}'
    $r19dPath = Write-GuardPendingAdapterRestore -BackupDir $r19dBackup -PendingItems @(
        [pscustomobject]@{ Name = 'USB-A'; InterfaceGuid = $guid19a; Description = 'ASIX USB'; WasStatic = $false; Ipv4Servers = @(); Ipv6Binding = $true },
        [pscustomobject]@{ Name = 'USB-B'; InterfaceGuid = $guid19b; Description = 'ASIX USB'; WasStatic = $false; Ipv4Servers = @(); Ipv6Binding = $true }
    )
    $sync19d = Sync-GuardPendingAdapterRestoreOnDeploy -BackupDir $r19dBackup -ManagedAdapters @(
        [pscustomobject]@{ Name = 'USB-A'; InterfaceGuid = $guid19a; Status = 'Up' }
    )
    $r19dExists = Test-Path -LiteralPath $r19dPath
    $r19dObj = if ($r19dExists) { ([System.IO.File]::ReadAllText($r19dPath, [System.Text.Encoding]::UTF8).TrimStart([char]0xFEFF)) | ConvertFrom-Json } else { $null }
    $r19dKeptGuid = if ($r19dObj -and @($r19dObj.Adapters).Count -gt 0) { ConvertTo-GuardNormalizedGuid -Guid ([string]$r19dObj.Adapters[0].InterfaceGuid) } else { '' }
    $src14r19 = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'scripts\14-apply-policy.ps1'), [System.Text.Encoding]::UTF8)
    $r19dSourceOk = ($src14r19 -match 'Sync-GuardPendingAdapterRestoreOnDeploy') -and ($src14r19 -notmatch 'Remove-Item -LiteralPath \$stalePendingPath')
    Assert-True (($sync19d.RemovedCount -eq 1) -and ($sync19d.RetainedCount -eq 1) -and $r19dExists -and ($null -ne $r19dObj) -and
                 ($r19dObj.PendingCount -eq 1) -and ($r19dKeptGuid -eq (ConvertTo-GuardNormalizedGuid -Guid $guid19b)) -and $r19dSourceOk) `
        'R19d: re-deploy removes managed pending records but retains offline USB adapters' `
        ('removed=' + $sync19d.RemovedCount + ' retained=' + $sync19d.RetainedCount + ' exists=' + $r19dExists + ' source=' + $r19dSourceOk)

    # R19e: repeated uninstall retains carried-over offline USB pending records; replay preserves user DNS
    $r19eBackup = Join-Path $tmpRoot 'r19e\backup'
    New-Item -ItemType Directory -Path $r19eBackup -Force | Out-Null
    $guidA = '{a1a1a1a1-9999-9999-9999-999999999999}'
    $guidB = '{b2b2b2b2-aaaa-aaaa-aaaa-aaaaaaaaaaaa}'
    [void](Write-GuardPendingAdapterRestore -BackupDir $r19eBackup -PendingItems @(
        [pscustomobject]@{ OriginalName = 'USB-A'; InterfaceGuid = $guidA; Description = 'ASIX USB'; WasStatic = $false; Ipv4Servers = @(); Ipv6Binding = $true }
    ))
    $mergeR19e = Merge-GuardPendingAdapterRestore -BackupDir $r19eBackup -NewPendingItems @() -RestoredItems @(
        [pscustomobject]@{ OriginalName = 'Ethernet-B'; InterfaceGuid = $guidB }
    )
    [void](Save-GuardAdapterOwnershipLedger -BackupDir $r19eBackup -BatchId 'batch-r19e' -Entries @(
        @{ InterfaceGuid = $guidA; OriginalName = 'USB-A'; Description = 'ASIX USB'; OriginalWasStatic = $false; OriginalIpv4Servers = @(); LastWrittenDns = @('223.5.5.5') }
    ))
    $script:r19eDns = New-Object System.Collections.Generic.List[object]
    $script:r19eV6 = New-Object System.Collections.Generic.List[object]
    $repR19e = Invoke-GuardPendingAdapterReplay -BackupDir $r19eBackup -CurrentAdapters @([pscustomobject]@{ Name = 'USB-A-New'; InterfaceGuid = $guidA; Status = 'Up' }) `
        -ApplyDnsHook { param($Alias, $WasStatic, $Servers) $script:r19eDns.Add($Alias) } `
        -ApplyIpv6Hook { param($Alias, $Enable) $script:r19eV6.Add([pscustomobject]@{ Alias = $Alias; Enable = $Enable }) } `
        -CurrentDnsMap @{ $guidA = @('10.88.0.53') }
    Assert-True (($mergeR19e.TotalPendingCount -eq 1) -and ($mergeR19e.CarriedOverCount -eq 1) -and
                 ($repR19e.UserModifiedDnsCount -eq 1) -and ($script:r19eDns.Count -eq 0) -and
                 ($script:r19eV6.Count -eq 1) -and $script:r19eV6[0].Enable) `
        'R19e: repeated uninstall retains offline USB pending records, and replay preserves a user-modified DNS while restoring IPv6' `
        ('pending=' + $mergeR19e.TotalPendingCount + ' carried=' + $mergeR19e.CarriedOverCount + ' dnsCalls=' + $script:r19eDns.Count + ' userModified=' + $repR19e.UserModifiedDnsCount)

    # R19f: USB reconnect replay with temporarily unreadable DNS retains pending item for retry, then restores once readable
    $r19fBackup = Join-Path $tmpRoot 'r19f\backup'
    New-Item -ItemType Directory -Path $r19fBackup -Force | Out-Null
    $guidF = '{f1f1f1f1-bbbb-bbbb-bbbb-bbbbbbbbbbbb}'
    [void](Write-GuardPendingAdapterRestore -BackupDir $r19fBackup -PendingItems @(
        [pscustomobject]@{ OriginalName = 'USB-F'; InterfaceGuid = $guidF; Description = 'ASIX USB'; WasStatic = $false; Ipv4Servers = @(); Ipv6Binding = $true }
    ))
    [void](Save-GuardAdapterOwnershipLedger -BackupDir $r19fBackup -BatchId 'batch-r19f' -Entries @(
        @{ InterfaceGuid = $guidF; OriginalName = 'USB-F'; Description = 'ASIX USB'; OriginalWasStatic = $false; OriginalIpv4Servers = @(); LastWrittenDns = @('223.5.5.5') }
    ))
    $script:r19fDns = New-Object System.Collections.Generic.List[object]
    $script:r19fV6 = New-Object System.Collections.Generic.List[object]
    $liveF = @([pscustomobject]@{ Name = 'USB-F-Now'; InterfaceGuid = $guidF; Status = 'Up' })
    $repF1 = Invoke-GuardPendingAdapterReplay -BackupDir $r19fBackup -CurrentAdapters $liveF `
        -ApplyDnsHook { param($Alias, $WasStatic, $Servers) $script:r19fDns.Add($Alias) } `
        -ApplyIpv6Hook { param($Alias, $Enable) $script:r19fV6.Add($Alias) } `
        -CurrentDnsMap @{}
    $repF2 = Invoke-GuardPendingAdapterReplay -BackupDir $r19fBackup -CurrentAdapters $liveF `
        -ApplyDnsHook { param($Alias, $WasStatic, $Servers) $script:r19fDns.Add($Alias) } `
        -ApplyIpv6Hook { param($Alias, $Enable) $script:r19fV6.Add($Alias) } `
        -CurrentDnsMap @{ $guidF = @('223.5.5.5') }
    $r19fPendStillExists = Test-Path -LiteralPath (Join-Path $r19fBackup 'pending-adapter-restore.json')
    Assert-True (($repF1.RestoredCount -eq 0) -and ($repF1.RemainingCount -eq 1) -and ($repF1.UserModifiedDnsCount -eq 1) -and ($repF1.UserModifiedDns[0].Classification -eq 'DnsUnreadable') -and
                 ($repF2.RestoredCount -eq 1) -and ($repF2.RemainingCount -eq 0) -and ($script:r19fDns.Count -eq 1) -and ($script:r19fV6.Count -eq 1) -and (-not $r19fPendStillExists)) `
        'R19f: USB replay retains DnsUnreadable item for retry without re-applying IPv6 and restores+clears once DNS becomes readable' `
        ('f1Rem=' + $repF1.RemainingCount + ' f1Rest=' + $repF1.RestoredCount + ' f2Rest=' + $repF2.RestoredCount + ' dnsCalls=' + $script:r19fDns.Count + ' v6Calls=' + $script:r19fV6.Count)

    # R19g (F02): syntax-corrupted, empty, or structurally invalid pending-adapter-restore.json is preserved across Merge, Sync, and Replay
    $r19gCases = @(
        @{ Name = 'syntax';             Raw = '{corrupt-pending-json' },
        @{ Name = 'empty';              Raw = '   ' },
        @{ Name = 'noAdapters';         Raw = '{"PendingCount":2}' },
        @{ Name = 'countMismatch';      Raw = '{"PendingCount":2,"Adapters":[{"InterfaceGuid":"{11111111-1111-1111-1111-111111111111}","WasStatic":false,"Ipv4Servers":[]}]}' },
        @{ Name = 'badEntry';           Raw = '{"PendingCount":1,"Adapters":[{}]}' },
        @{ Name = 'missingDnsFields';   Raw = '{"PendingCount":1,"Adapters":[{"InterfaceGuid":"{11111111-1111-1111-1111-111111111111}"}]}' },
        @{ Name = 'staticEmptyServers'; Raw = '{"PendingCount":1,"Adapters":[{"InterfaceGuid":"{11111111-1111-1111-1111-111111111111}","WasStatic":true,"Ipv4Servers":[]}]}' }
    )
    $r19gAllOk = $true
    $r19gFailedCase = ''
    foreach ($tc in $r19gCases) {
        $cDir = Join-Path $tmpRoot ('r19g_' + $tc.Name + '\backup')
        New-Item -ItemType Directory -Path $cDir -Force | Out-Null
        $cPath = Join-Path $cDir 'pending-adapter-restore.json'
        [System.IO.File]::WriteAllText($cPath, $tc.Raw, (New-Object System.Text.UTF8Encoding($false)))
        $mRes = Merge-GuardPendingAdapterRestore -BackupDir $cDir -NewPendingItems @() -RestoredItems @()
        $sRes = Sync-GuardPendingAdapterRestoreOnDeploy -BackupDir $cDir -ManagedAdapters @()
        $pRes = Invoke-GuardPendingAdapterReplay -BackupDir $cDir -CurrentAdapters @([pscustomobject]@{ Name = 'USB-Bad'; InterfaceGuid = '{11111111-1111-1111-1111-111111111111}'; Status = 'Up' })
        $afterRaw = if (Test-Path -LiteralPath $cPath) { [System.IO.File]::ReadAllText($cPath, [System.Text.Encoding]::UTF8) } else { '<DELETED>' }
        if (-not ($mRes.ReadFailed -and ($mRes.TotalPendingCount -eq -1) -and
                  $sRes.ReadFailed -and ($sRes.RetainedCount -eq -1) -and
                  ($pRes.FailedCount -eq 1) -and ($pRes.RestoredCount -eq 0) -and
                  ($afterRaw -eq $tc.Raw))) {
            $r19gAllOk = $false
            $r19gFailedCase = $tc.Name + '(merge=' + $mRes.ReadFailed + ',sync=' + $sRes.ReadFailed + ',replayFail=' + $pRes.FailedCount + ',kept=' + ($afterRaw -eq $tc.Raw) + ')'
            break
        }
    }
    Assert-True $r19gAllOk `
        'R19g: Merge, Sync, and Replay all preserve syntax-corrupted, empty, structurally invalid, and missing-DNS pending-adapter-restore.json' `
        $r19gFailedCase

    # ==================================================================
    # R20: v5.10.1 legacy UTF-8 BOM baseline upgrade & uninstall compatibility
    # ==================================================================
    $r20Backup = Join-Path $tmpRoot 'r20\backup'
    New-Item -ItemType Directory -Path $r20Backup -Force | Out-Null
    $guid20 = '{f0f0f0f0-6666-6666-6666-666666666666}'
    $r20DnsPath = Join-Path $r20Backup 'dns-20251101-120000.json'
    $r20FwPath = Join-Path $r20Backup 'firewall-before-20251101-120000.wfw'
    $bomEnc = New-Object System.Text.UTF8Encoding($true)
    $r20DnsObj = @{ Dns = @([pscustomobject]@{ Name = 'Ethernet'; InterfaceGuid = $guid20; Description = 'Intel I219'; Ipv4Servers = @('10.9.9.9'); WasStatic = $true; Ipv6Binding = $true }) }
    [System.IO.File]::WriteAllText($r20DnsPath, ($r20DnsObj | ConvertTo-Json -Depth 6), $bomEnc)
    [System.IO.File]::WriteAllText($r20FwPath, 'legacy-v5101-firewall-bytes', $bomEnc)
    $r20Manifest = @{ Created = '2025-11-01T12:00:00+08:00'; Dns = $r20DnsPath; Firewall = $r20FwPath }
    [System.IO.File]::WriteAllText((Join-Path $r20Backup 'baseline.json'), ($r20Manifest | ConvertTo-Json -Depth 4), $bomEnc)
    $r20State = Get-GuardBaselineState -BackupDir $r20Backup
    $r20ReadRaw = [System.IO.File]::ReadAllText($r20DnsPath, [System.Text.Encoding]::UTF8).TrimStart([char]0xFEFF)
    $r20DnsParsed = $r20ReadRaw | ConvertFrom-Json
    $live20 = @([pscustomobject]@{ Name = 'Ethernet'; InterfaceGuid = $guid20; InterfaceDescription = 'Intel I219'; Status = 'Up' })
    $plan20 = Resolve-GuardAdapterRestorePlan -BackupEntries @($r20DnsParsed.Dns) -CurrentAdapters $live20
    $r20Servers = if ($plan20.RestoredCount -gt 0) { (@($plan20.ToRestore[0].Ipv4Servers) -join ',') } else { '' }
    Assert-True ($r20State.Status -eq 'Intact' -and $r20State.IsLegacy -and $r20State.HasDns -and $r20State.HasFirewall -and
                 $plan20.RestoredCount -eq 1 -and $plan20.ToRestore[0].WasStatic -eq $true -and $r20Servers -eq '10.9.9.9') `
        'R20: BOM-encoded v5.10.1 legacy baseline is Intact and still restores the original static DNS on uninstall' `
        ('status=' + $r20State.Status + ' legacy=' + $r20State.IsLegacy + ' restored=' + $plan20.RestoredCount + ' servers=' + $r20Servers)

    # ==================================================================
    # R21: repeated apply is idempotent for original snapshots & ownership
    # ==================================================================
    $r21Backup = Join-Path $tmpRoot 'r21\backup'
    New-Item -ItemType Directory -Path $r21Backup -Force | Out-Null
    $guid21 = '{f1f1f1f1-7777-7777-7777-777777777777}'
    [void](Save-GuardAdapterOwnershipLedger -BackupDir $r21Backup -BatchId 'batch-1' -Entries @(
        @{ InterfaceGuid = $guid21; OriginalName = 'WLAN'; OriginalWasStatic = $true; OriginalIpv4Servers = @('10.1.1.53'); LastWrittenDns = @('223.5.5.5') }
    ))
    [void](Save-GuardAdapterOwnershipLedger -BackupDir $r21Backup -OperationId 'op-2' -Entries @(
        @{ InterfaceGuid = $guid21; LastWrittenDns = @('1.1.1.1') }
    ))
    $r21Ledger = Read-GuardAdapterOwnershipLedger -BackupDir $r21Backup
    $r21Rec = $r21Ledger[(ConvertTo-GuardNormalizedGuid -Guid $guid21)]
    $r21OrigServers = if ($r21Rec) { (@($r21Rec.OriginalIpv4Servers) -join ',') } else { 'MISSING' }
    $r21LastDns = if ($r21Rec) { (@($r21Rec.LastWrittenDns) -join ',') } else { 'MISSING' }
    Assert-True ($r21Rec -ne $null -and $r21Rec.OriginalWasStatic -eq $true -and $r21OrigServers -eq '10.1.1.53' -and $r21LastDns -eq '1.1.1.1') `
        'R21a: a second ledger save preserves the original DNS snapshot while updating LastWrittenDns' `
        ('orig=' + $r21OrigServers + ' last=' + $r21LastDns)

    $r21Root = Join-Path $tmpRoot 'r21-proxy'
    New-Item -ItemType Directory -Path (Join-Path $r21Root 'backup') -Force | Out-Null
    $regR21 = Join-Path $sbRegRoot 'R21'
    New-Item -Path $regR21 -Force | Out-Null
    Set-ItemProperty -LiteralPath $regR21 -Name 'ProxyEnable' -Value 1 -Type DWord
    Set-ItemProperty -LiteralPath $regR21 -Name 'ProxyServer' -Value '10.50.60.70:9999' -Type String
    Set-ItemProperty -LiteralPath $regR21 -Name 'ProxyOverride' -Value 'corp-r21.local' -Type String
    $r21Map = @{ 'R21' = $regR21 }
    [void](Invoke-GuardSystemProxyChange -Enable $true -Root $r21Root -Scope 'CurrentUser' -TargetSids @('R21') -RegistryRootMap $r21Map -WinInetNotifier { } -ProxyPortOverride 10808)
    $r21Res2 = Invoke-GuardSystemProxyChange -Enable $true -Root $r21Root -Scope 'CurrentUser' -TargetSids @('R21') -RegistryRootMap $r21Map -WinInetNotifier { } -ProxyPortOverride 10808
    $r21StateStore = Read-GuardProxyStateStore -StatePath (Join-Path $r21Root 'backup\system-proxy-state.json')
    $r21Orig = $r21StateStore['R21'].Original
    Assert-True ($r21Res2.OverallStatus -eq 'Succeeded' -and $r21Res2.ExitCode -eq 0 -and $r21Res2.WinInet.Status -eq 'AlreadyMatched' -and $r21Res2.WinInet.AlreadyCount -eq 1 -and $r21Res2.WinInet.WrittenCount -eq 0 -and $r21Orig.ProxyServer.Value -eq '10.50.60.70:9999') `
        'R21b: re-applying identical proxy settings is a no-op (AlreadyMatched) and never rewrites the Original snapshot' `
        ('status=' + $r21Res2.OverallStatus + ' wininet=' + $r21Res2.WinInet.Status + ' already=' + $r21Res2.WinInet.AlreadyCount + ' written=' + $r21Res2.WinInet.WrittenCount)
}
finally {
    Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $sbRegRoot -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ('test-recovery-reliability: ' + $script:passed + ' passed, ' + $script:failed + ' failed') -ForegroundColor $(if ($script:failed -eq 0) { 'Green' } else { 'Red' })
if ($script:failed -gt 0) { exit 1 }
exit 0
