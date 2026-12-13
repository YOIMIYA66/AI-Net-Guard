# AI-Net-Guard v5.10.2 recovery reliability acceptance suite (R01-R12).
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

Write-Host '=== AI-Net-Guard v5.10.2 Recovery Reliability Acceptance Suite (R01-R12) ===' -ForegroundColor Cyan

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
    Assert-True ($r10Res.Success -and $r10Res.ExitCode -eq 0 -and (-not $r10Res.TasksRequired) -and $r10Res.TasksStatus -eq 'SkippedByPolicy' -and $r10Res.RollbackCancelled -and ($r10CommittedRaw -match 'version: 5\.10\.2')) `
        'R10: ZeroResidentMonitor=false skips task install cleanly, cancels rollback, and writes v5.10.2 committed.txt'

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
    Assert-True ($null -ne $schema -and $schema.Version -eq '5.10.2' -and $schema.Policies.Count -eq 17 -and $schema.RollbackMinutesDefault -eq 45) `
        'R12a: scripts\policy-schema.json defines Version=5.10.2, 17 policies, and RollbackMinutesDefault=45'

    $defEnabled = @($schema.Policies | Where-Object { [bool]$_.Default }).Count
    Assert-True ($defEnabled -eq 16) 'R12b: policy-schema.json has 16 default-enabled policies (StrictNrptDoh OFF)'

    $guardPolCs = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'gui\Models\GuardPolicy.cs'), [System.Text.Encoding]::UTF8)
    $libComTxt = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'scripts\lib-guard-common.ps1'), [System.Text.Encoding]::UTF8)
    $readmeZh = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'README.md'), [System.Text.Encoding]::UTF8)
    $readmeEn = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'README_EN.md'), [System.Text.Encoding]::UTF8)
    $commit08 = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'scripts\08-commit.ps1'), [System.Text.Encoding]::UTF8)
    $csprojTxt = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'gui\AI-Net-Guard.Gui.csproj'), [System.Text.Encoding]::UTF8)
    $locCsTxt = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'gui\Services\LocalizationService.cs'), [System.Text.Encoding]::UTF8)
    $relNotePath = Join-Path $repoRoot 'docs\releases\v5.10.2.md'

    $missingSchemaKeys = @()
    foreach ($p in $schema.Policies) {
        $k = [string]$p.Key
        if ($guardPolCs -notmatch ('\b' + [regex]::Escape($k) + '\b')) { $missingSchemaKeys += ('GuardPolicy.cs:' + $k) }
        if ($libComTxt -notmatch ("'" + [regex]::Escape($k) + "'")) { $missingSchemaKeys += ('lib-guard-common.ps1:' + $k) }
        if ($readmeZh -notmatch ('`' + [regex]::Escape($k) + '`')) { $missingSchemaKeys += ('README.md:' + $k) }
        if ($readmeEn -notmatch ('`' + [regex]::Escape($k) + '`')) { $missingSchemaKeys += ('README_EN.md:' + $k) }
    }
    Assert-True ($missingSchemaKeys.Count -eq 0) 'R12c: all 17 policy-schema.json keys appear in GuardPolicy.cs, lib-guard-common.ps1, README.md, and README_EN.md' ($missingSchemaKeys -join ', ')

    $docsAligned = ($readmeZh -match 'verify-leak-test\.ps1') -and ($readmeZh -match '3') -and ($readmeZh -match 'AI-Net-Guard-portable\.zip') -and
                   ($readmeEn -match 'verify-leak-test\.ps1') -and ($readmeEn -match '3') -and ($readmeEn -match 'AI-Net-Guard-portable\.zip') -and
                   ($readmeZh -notmatch '<\s*100\s*ms') -and ($readmeEn -notmatch '<\s*100\s*ms') -and
                   ($readmeZh -notmatch '\u4e0d\u4f9d\u8d56 PowerShell') -and ($readmeEn -notmatch 'without PowerShell') -and
                   ($commit08 -notmatch 'version: 5\.4') -and ($commit08 -notmatch 'Configuration v5\.4') -and
                   ($ap14Txt -match '\[int\]\$RollbackMinutes = 45') -and
                   ($csprojTxt -match '<Version>5\.10\.2</Version>') -and
                   ($locCsTxt -match 'v5\.10\.2') -and ($locCsTxt -notmatch '14 \u9879\u63a8\u8350\u9632\u62a4') -and ($locCsTxt -notmatch 'all 14 recommended') -and
                   ($mwTxt -match 'else if \(code == 2\)') -and ($mwTxt -match 'else if \(code == 7\)') -and
                   (Test-Path -LiteralPath $relNotePath)
    Assert-True $docsAligned 'R12d: docs, version 5.10.2, verify-leak exit codes 0-3, GUI partial/inconclusive handlers, and 45-min rollback timer are aligned'
}
finally {
    Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $sbRegRoot -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ('test-recovery-reliability: ' + $script:passed + ' passed, ' + $script:failed + ' failed') -ForegroundColor $(if ($script:failed -eq 0) { 'Green' } else { 'Red' })
if ($script:failed -gt 0) { exit 1 }
exit 0
