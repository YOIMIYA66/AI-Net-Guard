<#
.SYNOPSIS
    AI-Net-Guard v5.10.10 - three-tier offline emergency network rescue tool.

.DESCRIPTION
    Replaces destructive one-shot reset with three explicit recovery tiers:

      -Mode Quick (default):
          Undoes ONLY AI-Net-Guard network blocks (AI-Guard tasks, outbound default
          block, AI-Guard-* firewall rules, AI-Guard* NRPT rules, baseline-guided
          DNS/IPv6 restoration, scoped proxy restoration, and active node routes).
          Preserves pre-existing DefaultInboundAction, non-project network rules,
          and all backup/recovery metadata for retry or full uninstall. Does NOT
          run netsh winsock reset.

      -Mode Uninstall:
          Delegates to scripts\09-rollback.ps1 to restore the full pre-install
          baseline cleanly.

      -Mode SystemReset:
          Requires explicit -ConfirmSystemReset (or interactive 'RESET' input).
          Resets physical NIC DNS to DHCP, re-enables IPv6, resets DNS client
          policies/NTP/prefix policy, and runs netsh winsock reset (may require
          reboot). Still preserves existing firewall DefaultInboundAction.

    Exit codes:
      0  = RECOVERED (all required steps OK, local recovery & connectivity confirmed)
      10 = RECOVERED_CONNECTIVITY_UNCONFIRMED (local recovery OK, external probe unconfirmed)
      2  = PARTIAL_RECOVERY (at least one required step failed; backups preserved)
      1  = FAILED (critical error, missing elevation, or cancelled confirmation)
#>

[CmdletBinding()]
param(
    [ValidateSet('Quick', 'Uninstall', 'SystemReset')][string]$Mode = 'Quick',
    [string]$Root = $(if ($PSScriptRoot) { if ((Split-Path -Leaf $PSScriptRoot) -ieq 'scripts') { Split-Path -Parent $PSScriptRoot } else { $PSScriptRoot } } else { 'C:\AI-Net-Guard' }),
    [switch]$ConfirmSystemReset,
    [switch]$NonInteractive,
    [switch]$SkipConnectivityProbe
)

$ErrorActionPreference = 'Continue'
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$BackupDir = Join-Path $Root 'backup'
$LogDir = Join-Path $Root 'logs'
if (-not (Test-Path -LiteralPath $LogDir)) { try { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null } catch { } }
$LogFile = Join-Path $LogDir ('rescue-' + $stamp + '.txt')

function Write-RescueLog([string]$Msg, [string]$Color = 'Gray') {
    $line = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + '  ' + $Msg
    Write-Host $Msg -ForegroundColor $Color
    try {
        [System.IO.File]::AppendAllText($LogFile, $line + [Environment]::NewLine, (New-Object System.Text.UTF8Encoding($false)))
    } catch { }
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-RescueLog 'ERROR: 19-emergency-rescue.ps1 requires Administrator elevation.' 'Red'
    exit 1
}

$libRecovery = ''
foreach ($cand in @((Join-Path $PSScriptRoot 'lib-guard-recovery.ps1'), (Join-Path (Join-Path $Root 'scripts') 'lib-guard-recovery.ps1'), (Join-Path $Root 'lib-guard-recovery.ps1'))) {
    if ($cand -and (Test-Path -LiteralPath $cand)) { $libRecovery = $cand; break }
}
if (-not $libRecovery) {
    Write-RescueLog 'ERROR: lib-guard-recovery.ps1 not found; cannot execute structured rescue.' 'Red'
    exit 1
}
. $libRecovery

$libCommon = ''
foreach ($cand in @((Join-Path $PSScriptRoot 'lib-guard-common.ps1'), (Join-Path (Join-Path $Root 'scripts') 'lib-guard-common.ps1'), (Join-Path $Root 'lib-guard-common.ps1'))) {
    if ($cand -and (Test-Path -LiteralPath $cand)) { $libCommon = $cand; break }
}
if ($libCommon) { . $libCommon }

Write-RescueLog ('=== AI-Net-Guard v5.10.10 Emergency Rescue (Mode=' + $Mode + ', Root=' + $Root + ') ===') 'Cyan'

# ------------------------------------------------------------------ Mode 2: Full Uninstall
if ($Mode -eq 'Uninstall') {
    $rbScript = ''
    foreach ($cand in @((Join-Path $PSScriptRoot '09-rollback.ps1'), (Join-Path (Join-Path $Root 'scripts') '09-rollback.ps1'), (Join-Path $Root '09-rollback.ps1'))) {
        if ($cand -and (Test-Path -LiteralPath $cand)) { $rbScript = $cand; break }
    }
    if (-not $rbScript) {
        Write-RescueLog ('ERROR: 09-rollback.ps1 not found under ' + $Root + '. Use -Mode Quick to release AI-Guard blocks without deleting backups.') 'Red'
        exit 1
    }
    Write-RescueLog ('[+] delegating full uninstall to ' + $rbScript) 'Cyan'
    $psExe = (Get-Process -Id $PID).Path
    if (-not $psExe -or -not (Test-Path -LiteralPath $psExe)) { $psExe = 'powershell.exe' }
    $rbPending = New-Object System.Collections.Generic.List[string]
    & $psExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $rbScript -Root $Root | ForEach-Object {
        $lineText = [string]$_
        Write-Host $lineText
        if ($lineText -match 'PENDING_ACTION:\s*(.+)$') {
            $pItem = $Matches[1].Trim()
            if ($pItem) { $rbPending.Add($pItem) }
        }
    }
    $rbCode = if ($null -ne $LASTEXITCODE) { [int]$LASTEXITCODE } else { 1 }
    if ($rbCode -eq 0) {
        if ($rbPending.Count -gt 0) {
            Write-RescueLog ('VERDICT: RECOVERED_WITH_PENDING (full baseline uninstall completed with ' + $rbPending.Count + ' pending confirmation item(s))') 'Yellow'
            foreach ($pi in $rbPending) {
                Write-RescueLog ('  PENDING_ACTION: ' + $pi) 'Yellow'
            }
        }
        else {
            Write-RescueLog 'VERDICT: RECOVERED (full baseline uninstall completed)' 'Green'
        }
    }
    else {
        Write-RescueLog ('VERDICT: PARTIAL_RECOVERY (09-rollback.ps1 exited ' + $rbCode + '; backups preserved under ' + $BackupDir + ')') 'Yellow'
    }
    exit $rbCode
}

# ------------------------------------------------------------------ Mode 3: Explicit Confirmation Gate
if ($Mode -eq 'SystemReset' -and (-not $ConfirmSystemReset)) {
    Write-RescueLog 'WARNING: SystemReset modifies system-wide Windows networking beyond AI-Net-Guard:' 'Yellow'
    Write-RescueLog '  - Resets ALL physical adapter IPv4 DNS settings to DHCP (including custom non-project static DNS)' 'Yellow'
    Write-RescueLog '  - Re-enables IPv6 (ms_tcpip6) on physical adapters and clears Tcpip6 DisabledComponents' 'Yellow'
    Write-RescueLog '  - Resets LLMNR/SMHNR/mDNS registry keys, IPv4 prefix policy, and W32Time NTP to time.windows.com' 'Yellow'
    Write-RescueLog '  - Runs "netsh winsock reset" (affects all Winsock LSPs and may require a Windows reboot)' 'Yellow'
    Write-RescueLog '  - Note: Existing firewall DefaultInboundAction is still preserved (never forced to Allow).' 'DarkGray'
    if ($NonInteractive) {
        Write-RescueLog 'ERROR: SystemReset requires -ConfirmSystemReset in non-interactive mode.' 'Red'
        exit 1
    }
    $ans = Read-Host 'Type RESET to confirm system network reset (anything else cancels)'
    if ($ans -cne 'RESET') {
        Write-RescueLog 'Cancelled SystemReset by user.' 'Yellow'
        exit 1
    }
}

# Helper to verify local state after Quick or SystemReset
$verifyLocal = {
    $issues = New-Object System.Collections.Generic.List[string]
    $inboundSummary = @()
    try {
        foreach ($prof in @(Get-NetFirewallProfile -ErrorAction Stop)) {
            $inboundSummary += ($prof.Name + '=' + $prof.DefaultInboundAction)
            if ($prof.DefaultOutboundAction -eq 'Block') {
                $issues.Add('firewall profile ' + $prof.Name + ' still has DefaultOutboundAction=Block')
            }
        }
    }
    catch {
        $issues.Add('failed reading firewall profiles: ' + $_.Exception.Message)
    }

    try {
        $remBlk = @(Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object {
            ($_.Name -like 'AI-Guard-Block-*' -or $_.DisplayName -like 'AI-Guard-Block-*') -and $_.Enabled -eq 'True'
        })
        if ($remBlk.Count -gt 0) {
            $issues.Add($remBlk.Count.ToString() + ' AI-Guard-Block-* firewall rule(s) still active')
        }
    } catch { }

    try {
        $remNrpt = @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -like '*AI-Guard*' })
        if ($remNrpt.Count -gt 0) {
            $issues.Add($remNrpt.Count.ToString() + ' AI-Guard* NRPT rule(s) still present')
        }
    } catch { }

    if ($issues.Count -eq 0) {
        return [pscustomobject]@{ Status = 'Pass'; Detail = ('outbound unblocked, AI-Guard blocks/NRPT cleared; preserved inbound policy (' + ($inboundSummary -join ', ') + ')') }
    }
    return [pscustomobject]@{ Status = 'Fail'; Detail = ($issues -join '; ') }
}

$verifyDns = {
    if ($SkipConnectivityProbe) {
        return [pscustomobject]@{ Status = 'Unconfirmed'; Detail = 'DNS probe skipped (-SkipConnectivityProbe)' }
    }
    foreach ($h in @('www.baidu.com', 'dns.alidns.com')) {
        try {
            $res = @(Resolve-DnsName -Name $h -Type A -ErrorAction Stop | Where-Object { $_.IPAddress })
            if ($res.Count -gt 0) {
                return [pscustomobject]@{ Status = 'Pass'; Detail = ('resolved ' + $h + ' -> ' + $res[0].IPAddress) }
            }
        } catch { }
    }
    return [pscustomobject]@{ Status = 'Unconfirmed'; Detail = 'DNS lookup did not receive an A record (network/upstream may be offline)' }
}

$verifyExternal = {
    if ($SkipConnectivityProbe) {
        return [pscustomobject]@{ Status = 'Unconfirmed'; Detail = 'external connectivity probe skipped (-SkipConnectivityProbe)' }
    }
    try {
        if ([int][Net.ServicePointManager]::SecurityProtocol -ne 0) {
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        }
    } catch { }
    foreach ($u in @('https://www.baidu.com', 'http://www.msftconnecttest.com/connecttest.txt')) {
        try {
            $req = [System.Net.HttpWebRequest]::Create($u)
            $req.Proxy = $null
            $req.Timeout = 4000
            $req.ReadWriteTimeout = 4000
            $resp = $req.GetResponse()
            $code = [int]$resp.StatusCode
            $resp.Close()
            return [pscustomobject]@{ Status = 'Pass'; Detail = ($u + ' reachable (HTTP ' + $code + ')') }
        } catch { }
    }
    return [pscustomobject]@{ Status = 'Unconfirmed'; Detail = 'external endpoints unreachable or timed out (local recovery status is reported separately)' }
}

# Build step list for Quick or SystemReset
$steps = New-Object System.Collections.Generic.List[object]

# Step 1: Stop/remove AI-Guard tasks & watchdog process
$steps.Add([pscustomobject]@{
    Name     = 'Remove AI-Guard scheduled tasks and stop watchdog'
    Required = $true
    Action   = {
        $errs = @()
        $removed = 0
        $tasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -like 'AI-Guard*' })
        foreach ($t in $tasks) {
            try {
                Stop-ScheduledTask -TaskName $t.TaskName -ErrorAction SilentlyContinue
                Unregister-ScheduledTask -TaskName $t.TaskName -Confirm:$false -ErrorAction Stop
                $removed++
            }
            catch { $errs += ($t.TaskName + ': ' + $_.Exception.Message) }
        }
        try {
            $wd = @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe' OR Name='pwsh.exe'" -ErrorAction SilentlyContinue |
                Where-Object { $_.CommandLine -and $_.CommandLine -match 'watchdog\.ps1' -and $_.ProcessId -ne $PID })
            foreach ($p in $wd) { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }
        } catch { }
        if ($errs.Count -gt 0) { throw ($errs -join '; ') }
        return [pscustomobject]@{ Status = 'OK'; Detail = ('removed ' + $removed + ' task(s)') }
    }
})

# Step 2: Release firewall default outbound ONLY (preserving DefaultInboundAction!) & remove AI-Guard-* rules
$steps.Add([pscustomobject]@{
    Name     = 'Restore firewall DefaultOutboundAction=Allow (preserve inbound) and remove AI-Guard rules'
    Required = $true
    Action   = {
        Set-NetFirewallProfile -Profile Domain, Private, Public -DefaultOutboundAction Allow -ErrorAction Stop
        $aiRules = @(Get-NetFirewallRule -DisplayName '*AI-Guard*' -ErrorAction SilentlyContinue) +
                   @(Get-NetFirewallRule -Name '*AI-Guard*' -ErrorAction SilentlyContinue) |
                   Select-Object -Unique
        $cnt = $aiRules.Count
        if ($cnt -gt 0) {
            $aiRules | Remove-NetFirewallRule -ErrorAction Stop
        }
        return [pscustomobject]@{ Status = 'OK'; Detail = ('DefaultOutboundAction=Allow set on Domain/Private/Public (DefaultInboundAction untouched); removed ' + $cnt + ' AI-Guard rule(s)') }
    }
})

# Step 3: Remove ONLY AI-Guard NRPT rules (never delete non-project NRPT rules)
$steps.Add([pscustomobject]@{
    Name     = 'Remove AI-Guard NRPT DNS rules'
    Required = $true
    Action   = {
        $nrpt = @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -like '*AI-Guard*' })
        if ($nrpt.Count -gt 0) {
            $nrpt | Remove-DnsClientNrptRule -Force -ErrorAction Stop
        }
        return [pscustomobject]@{ Status = 'OK'; Detail = ('removed ' + $nrpt.Count + ' AI-Guard NRPT rule(s)') }
    }
})

# Step 4: Adapter DNS & IPv6 recovery (baseline/GUID aware in Quick; full reset in SystemReset)
if ($Mode -eq 'Quick') {
    $steps.Add([pscustomobject]@{
        Name     = 'Restore physical adapter DNS and IPv6 safely (preserving non-project settings)'
        Required = $true
        Action   = {
            $bState = Get-GuardBaselineState -BackupDir $BackupDir
            $curAdapters = @(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue)
            $errs = @()
            if ($bState.HasDns) {
                $dnsObj = ([System.IO.File]::ReadAllText($bState.DnsPath, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json -ErrorAction Stop
                $hpEntries = @()
                $hpFile = Join-Path $BackupDir 'hotplug-ipv6.json'
                if (Test-Path -LiteralPath $hpFile) {
                    try { $hpEntries = @(Get-Content -LiteralPath $hpFile -Raw -Encoding UTF8 | ConvertFrom-Json) } catch { }
                }
                $curDnsMap = @{}
                foreach ($a in $curAdapters) {
                    if (-not $a.InterfaceGuid) { continue }
                    try {
                        $curDnsMap[[string]$a.InterfaceGuid] = @((Get-DnsClientServerAddress -InterfaceAlias $a.Name -AddressFamily IPv4 -ErrorAction Stop).ServerAddresses)
                    }
                    catch { }
                }
                $plan = Resolve-GuardAdapterRestorePlan -BackupEntries @($dnsObj.Dns) -CurrentAdapters $curAdapters -HotplugEntries $hpEntries -BackupDir $BackupDir -CurrentDnsMap $curDnsMap
                $restoredItems = New-Object System.Collections.Generic.List[object]
                $dnsUnreadablePending = New-Object System.Collections.Generic.List[object]
                foreach ($item in $plan.ToRestore) {
                    try {
                        $itemDnsUnreadable = (($item.Source -in @('Baseline', 'BaselineLegacy')) -and $item.SkipDnsUserModified -and
                            $item.PSObject.Properties['UserModifiedClassification'] -and ([string]$item.UserModifiedClassification -eq 'DnsUnreadable'))
                        if (($item.Source -in @('Baseline', 'BaselineLegacy')) -and (-not $item.SkipDnsUserModified)) {
                            if ($item.WasStatic -and @($item.Ipv4Servers).Count -gt 0) {
                                Set-DnsClientServerAddress -InterfaceAlias $item.CurrentAlias -ServerAddresses @($item.Ipv4Servers) -ErrorAction Stop
                            }
                            else {
                                Set-DnsClientServerAddress -InterfaceAlias $item.CurrentAlias -ResetServerAddresses -ErrorAction Stop
                            }
                        }
                        if ($item.HasIpv6State) {
                            if ($item.Ipv6Binding) { Enable-NetAdapterBinding -Name $item.CurrentAlias -ComponentID 'ms_tcpip6' -ErrorAction Stop }
                            else { Disable-NetAdapterBinding -Name $item.CurrentAlias -ComponentID 'ms_tcpip6' -ErrorAction Stop }
                        }
                        if ($itemDnsUnreadable) {
                            $dnsUnreadablePending.Add([pscustomobject]@{
                                OriginalName  = if ($item.PSObject.Properties['OriginalName'] -and $item.OriginalName) { [string]$item.OriginalName } else { [string]$item.CurrentAlias }
                                InterfaceGuid = if ($item.PSObject.Properties['InterfaceGuid']) { [string]$item.InterfaceGuid } else { '' }
                                Description   = if ($item.PSObject.Properties['Description']) { [string]$item.Description } else { '' }
                                WasStatic     = [bool]$item.WasStatic
                                Ipv4Servers   = [string[]]@($item.Ipv4Servers)
                                HasIpv6State  = $false
                                Ipv6Binding   = $null
                                Source        = [string]$item.Source
                                Reason        = 'current DNS unreadable during quick rescue; retained for DNS retry'
                            })
                        }
                        else {
                            $restoredItems.Add($item)
                        }
                    }
                    catch { $errs += ($item.CurrentAlias + ': ' + $_.Exception.Message) }
                }
                foreach ($um in @($plan.UserModifiedDns)) {
                    $umCls = if ($um.PSObject.Properties['Classification'] -and $um.Classification) { [string]$um.Classification } else { 'OwnedUserModified' }
                    Write-RescueLog ('PENDING_ACTION: adapter "' + $um.CurrentAlias + '" DNS left untouched (' + $umCls + '): ' + $um.Reason) 'Yellow'
                }
                $allQuickPending = @($plan.DisconnectedPending) + @($dnsUnreadablePending.ToArray())
                $mergedPendingCount = $allQuickPending.Count
                if ($allQuickPending.Count -gt 0 -or $restoredItems.Count -gt 0) {
                    $mQuick = Merge-GuardPendingAdapterRestore -BackupDir $BackupDir -NewPendingItems $allQuickPending -RestoredItems $restoredItems.ToArray() -DnsBackupPath $bState.DnsPath
                    if ($mQuick.PSObject.Properties['ReadFailed'] -and $mQuick.ReadFailed) {
                        Write-RescueLog ('WARNING: ' + $mQuick.ErrorMessage) 'Yellow'
                        $errs += $mQuick.ErrorMessage
                    }
                    elseif ($mQuick.TotalPendingCount -ge 0) {
                        $mergedPendingCount = $mQuick.TotalPendingCount
                    }
                }
                $userModifiedOnlyCount = @($plan.UserModifiedDns | Where-Object { -not $_.PSObject.Properties['Classification'] -or [string]$_.Classification -eq 'OwnedUserModified' }).Count
                $dnsUnreadableCount = @($plan.UserModifiedDns | Where-Object { $_.PSObject.Properties['Classification'] -and [string]$_.Classification -eq 'DnsUnreadable' }).Count
                if ($errs.Count -gt 0) { throw ($errs -join '; ') }
                return [pscustomobject]@{
                    Status = 'OK'
                    Detail = ('restored=' + $restoredItems.Count + ', pending_retry=' + $mergedPendingCount + ', needs_confirmation=' + $plan.ConfirmationCount + ', user_modified_preserved=' + $userModifiedOnlyCount + ', dns_unreadable_deferred=' + $dnsUnreadableCount)
                }
            }
            else {
                # No valid DNS baseline: restore ONLY adapters whose ownership is proven by adapter-ownership.json
                $curDnsMap = @{}
                foreach ($a in $curAdapters) {
                    if (-not $a.InterfaceGuid) { continue }
                    try {
                        $curDnsMap[[string]$a.InterfaceGuid] = @((Get-DnsClientServerAddress -InterfaceAlias $a.Name -AddressFamily IPv4 -ErrorAction Stop).ServerAddresses)
                    }
                    catch { }
                }
                $ownPlan = Resolve-GuardOwnershipFallbackPlan -BackupDir $BackupDir -CurrentAdapters $curAdapters -CurrentDnsMap $curDnsMap
                foreach ($item in $ownPlan.ToRestore) {
                    try {
                        if ($item.WasStatic -and @($item.Ipv4Servers).Count -gt 0) {
                            Set-DnsClientServerAddress -InterfaceAlias $item.CurrentAlias -ServerAddresses @($item.Ipv4Servers) -ErrorAction Stop
                        }
                        else {
                            Set-DnsClientServerAddress -InterfaceAlias $item.CurrentAlias -ResetServerAddresses -ErrorAction Stop
                        }
                        if ($item.HasIpv6State) {
                            if ($item.Ipv6Binding) { Enable-NetAdapterBinding -Name $item.CurrentAlias -ComponentID 'ms_tcpip6' -ErrorAction Stop }
                            else { Disable-NetAdapterBinding -Name $item.CurrentAlias -ComponentID 'ms_tcpip6' -ErrorAction Stop }
                        }
                    }
                    catch { $errs += ($item.CurrentAlias + ': ' + $_.Exception.Message) }
                }
                foreach ($item in (@($ownPlan.UserModified) + @($ownPlan.NeedsConfirmation))) {
                    Write-RescueLog ('PENDING_ACTION: adapter "' + $item.CurrentAlias + '" DNS left untouched (' + $item.Classification + '): ' + $item.Reason) 'Yellow'
                }
                if ($errs.Count -gt 0) { throw ($errs -join '; ') }
                return [pscustomobject]@{
                    Status = 'OK'
                    Detail = ('baseline unavailable (' + $bState.Status + '); ' + $ownPlan.Summary + '; restored=' + $ownPlan.RestoredCount + ', pending_manual_confirmation=' + ($ownPlan.UserModifiedCount + $ownPlan.NeedsConfirmationCount))
                }
            }
        }
    })
}
else {
    $steps.Add([pscustomobject]@{
        Name     = 'SystemReset: reset all physical adapter DNS to DHCP and re-enable IPv6'
        Required = $true
        Action   = {
            $errs = @()
            $cnt = 0
            foreach ($a in @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -ne 'Not Present' -and $_.InterfaceDescription -notmatch '(?i)Wintun|sing-tun|Mihomo|Loopback' })) {
                try {
                    Set-DnsClientServerAddress -InterfaceAlias $a.Name -ResetServerAddresses -ErrorAction Stop
                    Enable-NetAdapterBinding -Name $a.Name -ComponentID 'ms_tcpip6' -ErrorAction SilentlyContinue
                    $cnt++
                }
                catch { $errs += ($a.Name + ': ' + $_.Exception.Message) }
            }
            if ($errs.Count -gt 0) { throw ($errs -join '; ') }
            return [pscustomobject]@{ Status = 'OK'; Detail = ('reset ' + $cnt + ' physical adapter(s) to DHCP + IPv6 enabled') }
        }
    })
}

# Step 5: Scoped WinINET system proxy restoration
$steps.Add([pscustomobject]@{
    Name     = 'Restore scoped Windows system proxy settings'
    Required = $true
    Action   = {
        $pr = Restore-GuardSystemProxyState -Root $Root
        if ($pr.Errors.Count -gt 0) { throw ($pr.Errors -join '; ') }
        $msg = 'restored=' + $pr.Restored.Count + ', preserved_user_modified=' + $pr.UserModifiedKept.Count
        return [pscustomobject]@{ Status = 'OK'; Detail = $msg }
    }
})

# Step 6: Clear active proxy node /32 and /128 host routes (preserve metadata files!)
$steps.Add([pscustomobject]@{
    Name     = 'Remove active proxy node host routes (preserving backup metadata)'
    Required = $false
    Action   = {
        $ips = @()
        $nrMeta = Join-Path $BackupDir 'node-routes.meta'
        if (Test-Path -LiteralPath $nrMeta) {
            $rawNr = ([System.IO.File]::ReadAllText($nrMeta, [System.Text.Encoding]::UTF8)).Trim()
            if ($rawNr) { $ips += @($rawNr.Split(',')) }
        }
        $removed = 0
        foreach ($ip in @($ips | Where-Object { $_ -and ($_ -match '^\d{1,3}(\.\d{1,3}){3}$') } | Select-Object -Unique)) {
            Remove-NetRoute -DestinationPrefix ($ip + '/32') -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue
            Remove-NetRoute -DestinationPrefix ($ip + '/32') -PolicyStore PersistentStore -Confirm:$false -ErrorAction SilentlyContinue
            $removed++
        }
        return [pscustomobject]@{ Status = 'OK'; Detail = ('cleared ' + $removed + ' node host route(s); metadata preserved') }
    }
})

if ($Mode -eq 'SystemReset') {
    $steps.Add([pscustomobject]@{
        Name     = 'SystemReset: reset DNS client policies, Tcpip6 DisabledComponents, prefix policy, and NTP'
        Required = $true
        Action   = {
            Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -Name 'EnableMulticast' -ErrorAction SilentlyContinue
            Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -Name 'DisableSmartNameResolution' -ErrorAction SilentlyContinue
            Remove-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters' -Name 'DisableSmartNameResolution' -ErrorAction SilentlyContinue
            Remove-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters' -Name 'EnableMDNS' -ErrorAction SilentlyContinue
            Remove-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters' -Name 'DisabledComponents' -ErrorAction SilentlyContinue
            New-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters' -Name 'NtpServer' -Value 'time.windows.com,0x9' -PropertyType String -Force -ErrorAction SilentlyContinue | Out-Null
            $pp = netsh interface ipv6 set prefixpolicy ::ffff:0:0/96 35 4 2>&1
            if ($LASTEXITCODE -ne 0) { throw ('prefixpolicy reset failed: ' + ($pp -join ' ')) }
            return [pscustomobject]@{ Status = 'OK'; Detail = 'DNS/IPv6/NTP registry defaults restored' }
        }
    })
    $steps.Add([pscustomobject]@{
        Name     = 'SystemReset: reset Winsock catalog (may require reboot)'
        Required = $true
        Action   = {
            $ws = netsh winsock reset 2>&1
            if ($LASTEXITCODE -ne 0) { throw ('netsh winsock reset exit=' + $LASTEXITCODE + ' (' + ($ws -join ' ') + ')') }
            return [pscustomobject]@{ Status = 'OK'; Detail = 'Winsock reset completed (reboot recommended if sockets still stall)' }
        }
    })
}

# Step 7: Flush DNS cache
$steps.Add([pscustomobject]@{
    Name     = 'Flush Windows DNS client cache'
    Required = $false
    Action   = {
        try { Clear-DnsClientCache -ErrorAction SilentlyContinue } catch { }
        $f = ipconfig.exe /flushdns 2>&1
        if ($LASTEXITCODE -ne 0) { throw ('ipconfig /flushdns exit=' + $LASTEXITCODE) }
        return [pscustomobject]@{ Status = 'OK'; Detail = 'DNS cache flushed' }
    }
})

$res = Invoke-GuardRescueEngine -Mode $Mode -Root $Root -Steps $steps.ToArray() `
    -VerifyLocalHook $verifyLocal -VerifyDnsHook $verifyDns -VerifyExternalHook $verifyExternal

Write-RescueLog '' 'Gray'
Write-RescueLog '--- Step Results ---' 'Cyan'
foreach ($sr in $res.Steps) {
    $col = if ($sr.Status -eq 'OK') { 'Green' } elseif ($sr.Required) { 'Red' } else { 'Yellow' }
    Write-RescueLog ('  [' + $sr.Status.ToUpper() + '] ' + $sr.Name + ' : ' + $sr.Detail) $col
}

Write-RescueLog '' 'Gray'
Write-RescueLog '--- Verification Results ---' 'Cyan'
Write-RescueLog ('  Local recovery        : [' + $res.LocalRecovery.Status.ToUpper() + '] ' + $res.LocalRecovery.Detail) $(if ($res.LocalRecovery.Status -eq 'Pass') { 'Green' } else { 'Red' })
Write-RescueLog ('  Local DNS resolution  : [' + $res.LocalDns.Status.ToUpper() + '] ' + $res.LocalDns.Detail) $(if ($res.LocalDns.Status -eq 'Pass') { 'Green' } else { 'Yellow' })
Write-RescueLog ('  External connectivity : [' + $res.ExternalConnectivity.Status.ToUpper() + '] ' + $res.ExternalConnectivity.Detail) $(if ($res.ExternalConnectivity.Status -eq 'Pass') { 'Green' } else { 'Yellow' })

Write-RescueLog '' 'Gray'
switch ($res.Verdict) {
    'Recovered' {
        Write-RescueLog 'VERDICT: RECOVERED - local AI-Net-Guard blocks cleared and network connectivity verified.' 'Green'
    }
    'RecoveredConnectivityUnconfirmed' {
        Write-RescueLog 'VERDICT: RECOVERED_CONNECTIVITY_UNCONFIRMED - local recovery verified, but external connectivity is unconfirmed.' 'Yellow'
        Write-RescueLog ('HINT   : ' + $res.RetryHint) 'Yellow'
    }
    'PartialRecovery' {
        Write-RescueLog ('VERDICT: PARTIAL_RECOVERY - ' + $res.FailedRequiredSteps.Count + ' required step(s) failed.') 'Red'
        foreach ($fs in $res.FailedRequiredSteps) { Write-RescueLog ('  FAILED: ' + $fs) 'Red' }
        Write-RescueLog ('HINT   : ' + $res.RetryHint) 'Yellow'
    }
    default {
        Write-RescueLog 'VERDICT: FAILED - rescue could not complete required recovery steps.' 'Red'
        foreach ($fs in $res.FailedRequiredSteps) { Write-RescueLog ('  FAILED: ' + $fs) 'Red' }
        Write-RescueLog ('HINT   : ' + $res.RetryHint) 'Yellow'
    }
}
Write-RescueLog ('Backup directory preserved: ' + $res.PreservedBackupDir) 'DarkGray'
Write-RescueLog ('Rescue log                : ' + $LogFile) 'DarkGray'

exit $res.ExitCode
