# AI-Net-Guard v5.10.10 - rollback & baseline restore (100% thorough uninstaller)
[CmdletBinding()]
param(
    [string]$Root = 'C:\AI-Net-Guard',
    [switch]$Auto,
    [switch]$KeepAclLocked,
    [switch]$ForceAllowOutbound
)

$ErrorActionPreference = 'Continue'
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$LogDir = Join-Path $Root 'logs'
$BackupDir = Join-Path $Root 'backup'

if (-not (Test-Path -LiteralPath $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }
if (-not (Test-Path -LiteralPath $BackupDir)) { New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null }

$Log = Join-Path $LogDir ('rollback-' + $stamp + '.txt')

function Log ($msg) {
    $line = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + '  ' + $msg
    Write-Host $line
    [System.IO.File]::AppendAllText($Log, $line + [Environment]::NewLine, (New-Object System.Text.UTF8Encoding($false)))
}

$DohServer = '223.5.5.5'
Log ('AI-Net-Guard v5.10.10 thorough rollback started' + $(if ($Auto) { ' (auto-rollback trigger)' } else { '' }))
Log ('user: ' + [System.Security.Principal.WindowsIdentity]::GetCurrent().Name)

# ------------------------------------------------------------------ admin check
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Log 'ERROR: rollback requires an elevated Administrator session'
    exit 2
}

$libCommonRb = ''
foreach ($cand in @((Join-Path $PSScriptRoot 'lib-guard-common.ps1'), (Join-Path (Join-Path $Root 'scripts') 'lib-guard-common.ps1'), (Join-Path $Root 'lib-guard-common.ps1'))) {
    if ($cand -and (Test-Path -LiteralPath $cand)) { $libCommonRb = $cand; break }
}
if ($libCommonRb) { . $libCommonRb }

$libBrowserRb = ''
foreach ($cand in @((Join-Path $PSScriptRoot 'lib-browser-policy.ps1'), (Join-Path (Join-Path $Root 'scripts') 'lib-browser-policy.ps1'), (Join-Path $Root 'lib-browser-policy.ps1'))) {
    if ($cand -and (Test-Path -LiteralPath $cand)) { $libBrowserRb = $cand; break }
}
if (-not $libBrowserRb) {
    Log 'ERROR: lib-browser-policy.ps1 missing - refusing to touch Chrome/Edge policies without the shared policy names'
    exit 2
}
. $libBrowserRb

$libRecoveryRb = ''
foreach ($cand in @((Join-Path $PSScriptRoot 'lib-guard-recovery.ps1'), (Join-Path (Join-Path $Root 'scripts') 'lib-guard-recovery.ps1'), (Join-Path $Root 'lib-guard-recovery.ps1'))) {
    if ($cand -and (Test-Path -LiteralPath $cand)) { $libRecoveryRb = $cand; break }
}
if (-not $libRecoveryRb) {
    Log 'ERROR: lib-guard-recovery.ps1 missing - refusing to run rollback without baseline integrity and GUID restoration helpers'
    exit 2
}
. $libRecoveryRb

$rollbackErrors = New-Object System.Collections.Generic.List[string]
$pendingActions = New-Object System.Collections.Generic.List[string]
$adapterSummary = [pscustomobject]@{ Restored = 0; DisconnectedPending = 0; NeedsConfirmation = 0 }
$rbWriteLock = $null
if (Get-Command Enter-GuardWriteLock -ErrorAction SilentlyContinue) {
    $rbWriteLock = Enter-GuardWriteLock -TimeoutMs 120000
}
try {

# ------------------------------------------------------------------ 0. stop all AI-Guard tasks & processes
$deferredSelfTasks = New-Object System.Collections.Generic.List[string]
$allTasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -like 'AI-Guard*' } | Select-Object -ExpandProperty TaskName)
foreach ($tn in $allTasks) {
    # Self-termination guard (#04): when triggered by AI-Guard-Test-Rollback or AI-Guard-Boot-Guard
    # (-Auto), calling Stop-ScheduledTask on the hosting task can terminate this process mid-rollback.
    if ($Auto -and ($tn -in @('AI-Guard-Test-Rollback', 'AI-Guard-Boot-Guard'))) {
        $deferredSelfTasks.Add($tn)
        Log ('deferring unregister of self-trigger task until rollback finishes: ' + $tn)
        continue
    }
    try {
        Stop-ScheduledTask -TaskName $tn -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $tn -Confirm:$false -ErrorAction Stop
        $still = Get-ScheduledTask -TaskName $tn -ErrorAction SilentlyContinue
        if ($still) {
            throw ('scheduled task still present after Unregister-ScheduledTask: ' + $tn)
        }
        Log ('removed scheduled task: ' + $tn)
    }
    catch {
        $msg = 'failed removing task ' + $tn + ': ' + $_.Exception.Message
        $rollbackErrors.Add($msg)
        Log ('ERROR: ' + $msg)
    }
}

try {
    $wdProcs = @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe' OR Name='pwsh.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -and $_.CommandLine -match 'watchdog\.ps1' })
    foreach ($wp in $wdProcs) {
        if ($wp.ProcessId -eq $PID) { continue }
        Stop-Process -Id $wp.ProcessId -Force -ErrorAction SilentlyContinue
        Log ('terminated watchdog.ps1 process pid=' + $wp.ProcessId)
    }
}
catch { }

# ------------------------------------------------------------------ baseline discovery (unified integrity check, no cross-batch mixing)
$baselineState = Get-GuardBaselineState -BackupDir $BackupDir -GuardActiveHint
Log ('baseline state: ' + $baselineState.Status + ' (' + $baselineState.Summary + ')')
foreach ($bw in $baselineState.Warnings) { Log ('WARNING: ' + $bw) }
foreach ($be in $baselineState.Errors) { Log ('ERROR: ' + $be) }
if ($baselineState.Status -eq 'Corrupted') {
    if ($baselineState.CandidateFiles.Firewall.Count -gt 0 -and (-not $baselineState.HasFirewall)) {
        Log ('NOTE: unverified firewall candidate(s) found (not auto-adopted across batches): ' + ($baselineState.CandidateFiles.Firewall -join ', '))
    }
    if ($baselineState.CandidateFiles.Dns.Count -gt 0 -and (-not $baselineState.HasDns)) {
        Log ('NOTE: unverified DNS candidate(s) found (not auto-adopted across batches): ' + ($baselineState.CandidateFiles.Dns -join ', '))
    }
}
$baseline = [pscustomobject]@{
    Firewall   = $baselineState.FirewallPath
    AllowRules = $baselineState.AllowRulesPath
    Dns        = $baselineState.DnsPath
}

# ------------------------------------------------------------------ 1. firewall restoration
$fwImported = $false
$hasFwBackupFile = [bool]($baseline.Firewall -and (Test-Path -LiteralPath $baseline.Firewall))
if ($hasFwBackupFile) {
    Log ('importing firewall backup: ' + $baseline.Firewall)
    $out = netsh advfirewall import "$($baseline.Firewall)" 2>&1
    $impRc = $LASTEXITCODE
    Log ($out -join ' ')
    if ($impRc -eq 0) {
        $fwImported = $true
        Log 'firewall baseline imported cleanly (preserving pre-install profile actions)'
    }
    else {
        $errMsg = 'firewall backup import failed (exit=' + $impRc + ')'
        $rollbackErrors.Add($errMsg)
        Log ('ERROR: ' + $errMsg)
    }
}
elseif (-not $ForceAllowOutbound) {
    $errMsg = 'firewall baseline file missing; cannot restore exact pre-install firewall policy without -ForceAllowOutbound'
    $rollbackErrors.Add($errMsg)
    Log ('ERROR: ' + $errMsg)
}

# Only override default profile actions when -ForceAllowOutbound (emergency rescue) is
# explicitly specified. If netsh import failed or the baseline is missing, never silently
# force outbound Allow (#05).
if ($ForceAllowOutbound) {
    try {
        Set-NetFirewallProfile -Profile Domain, Private, Public -DefaultInboundAction NotConfigured -DefaultOutboundAction Allow -ErrorAction Stop
        Log 'emergency override (-ForceAllowOutbound): set DefaultInboundAction=NotConfigured, DefaultOutboundAction=Allow'
    }
    catch {
        $rollbackErrors.Add('Set-NetFirewallProfile failed: ' + $_.Exception.Message)
        Log ('ERROR setting firewall profile: ' + $_.Exception.Message)
    }
}
elseif (-not $fwImported) {
    Log 'WARNING: leaving firewall profile DefaultOutboundAction untouched (pass -ForceAllowOutbound or run Emergency-Rescue.bat to force-open outbound)'
}

# Abort destructive steps (#06) if firewall baseline could not be restored without -ForceAllowOutbound.
$abortDestructiveRollback = ((-not $fwImported) -and (-not $ForceAllowOutbound))
if ($abortDestructiveRollback) {
    Log 'ERROR: aborting remaining destructive rollback steps because firewall baseline could not be restored; preserving existing firewall rules, DNS, IPv6, baseline, metadata, and locked ACL.'
}
else {

# Re-enable original outbound allow rules
if ($baseline.AllowRules -and (Test-Path -LiteralPath $baseline.AllowRules)) {
    Log ('re-enabling outbound allow rules from ' + (Split-Path -Leaf $baseline.AllowRules))
    try {
        $rawRules = [System.IO.File]::ReadAllText($baseline.AllowRules, [System.Text.Encoding]::UTF8)
        $items = @($rawRules | ConvertFrom-Json)
        $n = 0
        foreach ($i in $items) {
            try {
                if ($i.Name -and (Get-NetFirewallRule -Name $i.Name -ErrorAction SilentlyContinue)) {
                    Enable-NetFirewallRule -Name $i.Name -ErrorAction Stop
                    $n++
                }
            }
            catch {
                $rollbackErrors.Add('Enable-NetFirewallRule failed for ' + $i.Name + ': ' + $_.Exception.Message)
            }
        }
        Log ('re-enabled: ' + $n + ' / ' + $items.Count)
    }
    catch {
        $rollbackErrors.Add('reading allow-rule list failed: ' + $_.Exception.Message)
        Log ('ERROR reading allow-rule list: ' + $_.Exception.Message)
    }
}

$autoQuarantine = Join-Path $BackupDir 'auto-disabled-outbound-allow.json'
if (Test-Path -LiteralPath $autoQuarantine) {
    try {
        if (Get-Command Read-GuardQuarantineList -ErrorAction SilentlyContinue) {
            $qItems = @((Read-GuardQuarantineList -Path $autoQuarantine).Items)
        }
        else {
            $rawQ = [System.IO.File]::ReadAllText($autoQuarantine, [System.Text.Encoding]::UTF8)
            $qItems = @($rawQ | ConvertFrom-Json)
        }
        $qn = 0
        foreach ($qi in $qItems) {
            try {
                if ($qi.Name -and (Get-NetFirewallRule -Name $qi.Name -ErrorAction SilentlyContinue)) {
                    Enable-NetFirewallRule -Name $qi.Name -ErrorAction Stop
                    $qn++
                }
            }
            catch {
                $rollbackErrors.Add('re-enabling auto-quarantined rule ' + $qi.Name + ' failed: ' + $_.Exception.Message)
            }
        }
        Log ('re-enabled auto-quarantined rules: ' + $qn + ' / ' + $qItems.Count)
    }
    catch {
        $rollbackErrors.Add('reading auto-quarantined rule list failed: ' + $_.Exception.Message)
    }
}

# Remove ALL AI-Guard firewall rules
try {
    $ai = @(Get-NetFirewallRule -DisplayName '*AI-Guard*' -ErrorAction SilentlyContinue) +
          @(Get-NetFirewallRule -Name '*AI-Guard*' -ErrorAction SilentlyContinue) |
          Select-Object -Unique
    if ($ai.Count -gt 0) {
        $ai | Remove-NetFirewallRule -ErrorAction Stop
        Log ('removed AI-Guard firewall rules: ' + $ai.Count)
    }
    else {
        Log 'no AI-Guard firewall rules found'
    }
}
catch {
    $rollbackErrors.Add('removing AI-Guard firewall rules failed: ' + $_.Exception.Message)
    Log ('ERROR removing AI-Guard rules: ' + $_.Exception.Message)
}

# ------------------------------------------------------------------ 2. NRPT & DoH cleanup
try {
    $nrpt = @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -like '*AI-Guard*' -or $_.Namespace -eq '.' })
    if ($nrpt.Count -gt 0) {
        $nrpt | Remove-DnsClientNrptRule -Force -ErrorAction Stop
        Log ('removed NRPT rules: ' + $nrpt.Count)
    }
}
catch {
    $rollbackErrors.Add('removing NRPT rules failed: ' + $_.Exception.Message)
    Log ('ERROR removing NRPT: ' + $_.Exception.Message)
}

# Remove added DoH servers
$dohCleanups = @('223.5.5.5', '1.1.1.1', '8.8.8.8', '9.9.9.9')
foreach ($srv in $dohCleanups) {
    try {
        $cur = Get-DnsClientDohServerAddress -ServerAddress $srv -ErrorAction SilentlyContinue
        if ($cur) {
            Remove-DnsClientDohServerAddress -ServerAddress $srv -ErrorAction Stop
            Log ('removed DoH server: ' + $srv)
        }
    }
    catch {
        $rollbackErrors.Add('removing DoH server ' + $srv + ' failed: ' + $_.Exception.Message)
        Log ('ERROR removing DoH server ' + $srv + ': ' + $_.Exception.Message)
    }
}

# ------------------------------------------------------------------ 3 & 4. DNS & IPv6 restoration (by InterfaceGuid first; no DHCP clobber on corrupted DNS baseline)
$dnsBackup = $null
$dnsCompState = $baselineState.Components['Dns']
$dnsBaselineBroken = [bool]($dnsCompState.RecordedPath -and ($dnsCompState.Status -ne 'Present'))
if ($baseline.Dns -and (Test-Path -LiteralPath $baseline.Dns)) {
    Log ('reading DNS backup from ' + (Split-Path -Leaf $baseline.Dns))
    try {
        $rawDns = [System.IO.File]::ReadAllText($baseline.Dns, [System.Text.Encoding]::UTF8)
        $dnsBackup = $rawDns | ConvertFrom-Json
    }
    catch {
        try {
            $rawDns = Get-Content -LiteralPath $baseline.Dns -Raw -Encoding UTF8
            $dnsBackup = $rawDns | ConvertFrom-Json
        }
        catch {
            $dnsBaselineBroken = $true
            $rollbackErrors.Add('reading DNS backup failed: ' + $_.Exception.Message)
            Log ('ERROR reading DNS backup: ' + $_.Exception.Message)
        }
    }
}

$hpEntries = @()
$hpFile = Join-Path $BackupDir 'hotplug-ipv6.json'
if (Test-Path -LiteralPath $hpFile) {
    try { $hpEntries = @(Get-Content -LiteralPath $hpFile -Raw -Encoding UTF8 | ConvertFrom-Json) } catch { }
}

$liveAdaptersAll = @(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue)

if ($dnsBaselineBroken -and (-not $ForceAllowOutbound)) {
    $brokenMsg = 'DNS baseline file missing or corrupted (' + $dnsCompState.RecordedPath + '); refusing to overwrite potential static DNS with DHCP without -ForceAllowOutbound'
    $rollbackErrors.Add($brokenMsg)
    Log ('ERROR: ' + $brokenMsg)
    if ($baselineState.CandidateFiles.Dns.Count -gt 0) {
        Log ('NOTE: unverified DNS candidate(s) in backup dir: ' + ($baselineState.CandidateFiles.Dns -join ', '))
    }
}
elseif ($dnsBackup -and $dnsBackup.Dns) {
    $curDnsMapBaseline = @{}
    foreach ($a in $liveAdaptersAll) {
        if (-not $a.InterfaceGuid) { continue }
        try {
            $curDnsMapBaseline[[string]$a.InterfaceGuid] = @((Get-DnsClientServerAddress -InterfaceAlias $a.Name -AddressFamily IPv4 -ErrorAction Stop).ServerAddresses)
        }
        catch { }
    }
    $adapterPlan = Resolve-GuardAdapterRestorePlan -BackupEntries @($dnsBackup.Dns) -CurrentAdapters $liveAdaptersAll -HotplugEntries $hpEntries -BackupDir $BackupDir -CurrentDnsMap $curDnsMapBaseline
    $restoredOk = 0
    $restoredItems = New-Object System.Collections.Generic.List[object]
    $dnsUnreadablePending = New-Object System.Collections.Generic.List[object]
    foreach ($item in $adapterPlan.ToRestore) {
        try {
            $itemDnsUnreadable = $false
            if (($item.Source -in @('Baseline', 'BaselineLegacy')) -and $item.SkipDnsUserModified) {
                $dnsClass = if ($item.PSObject.Properties['UserModifiedClassification'] -and $item.UserModifiedClassification) { [string]$item.UserModifiedClassification } else { 'OwnedUserModified' }
                $itemDnsUnreadable = ($dnsClass -eq 'DnsUnreadable')
                $dnsLabel = if ($dnsClass -eq 'DnsUnreadable') {
                    'current DNS unreadable; preserved to avoid silent overwrite'
                }
                elseif ($dnsClass -eq 'DnsBackupIncomplete') {
                    'original DNS backup incomplete at install; preserved to avoid overwriting with DHCP'
                }
                else {
                    'modified by user after install'
                }
                $presMsg = 'DNS preserved (' + $dnsClass + '): ' + $item.CurrentAlias + ' (' + $item.UserModifiedReason + ')'
                Log $presMsg
                $pendingEntry = 'adapter "' + $item.CurrentAlias + '" DNS preserved (' + $dnsLabel + '): ' + $item.UserModifiedReason
                $pendingActions.Add($pendingEntry)
                Log ('PENDING_ACTION: ' + $pendingEntry)
            }
            elseif ($item.Source -in @('Baseline', 'BaselineLegacy')) {
                if ($item.WasStatic -and @($item.Ipv4Servers).Count -gt 0) {
                    Set-DnsClientServerAddress -InterfaceAlias $item.CurrentAlias -ServerAddresses @($item.Ipv4Servers) -ErrorAction Stop
                    Log ('DNS restored (static, ' + $item.MatchKind + '): ' + $item.CurrentAlias + ' -> ' + (@($item.Ipv4Servers) -join ','))
                }
                else {
                    Set-DnsClientServerAddress -InterfaceAlias $item.CurrentAlias -ResetServerAddresses -ErrorAction Stop
                    Log ('DNS restored (DHCP, ' + $item.MatchKind + '): ' + $item.CurrentAlias)
                }
            }
            if ($item.HasIpv6State) {
                if ($item.Ipv6Binding) {
                    Enable-NetAdapterBinding -Name $item.CurrentAlias -ComponentID 'ms_tcpip6' -ErrorAction Stop
                }
                else {
                    Disable-NetAdapterBinding -Name $item.CurrentAlias -ComponentID 'ms_tcpip6' -ErrorAction Stop
                }
                Log ('IPv6 binding restored (' + $item.MatchKind + '): ' + $item.CurrentAlias + ' -> ' + $item.Ipv6Binding)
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
                    Reason        = 'current DNS unreadable during uninstall; retained for DNS retry'
                })
            }
            else {
                $restoredOk++
                $restoredItems.Add($item)
            }
        }
        catch {
            $rollbackErrors.Add('adapter restore failed on ' + $item.CurrentAlias + ': ' + $_.Exception.Message)
            Log ('ERROR restoring adapter ' + $item.CurrentAlias + ': ' + $_.Exception.Message)
        }
    }

    $allNewPending = @($adapterPlan.DisconnectedPending) + @($dnsUnreadablePending.ToArray())
    $mergePend = Merge-GuardPendingAdapterRestore -BackupDir $BackupDir -NewPendingItems $allNewPending -RestoredItems $restoredItems.ToArray() -DnsBackupPath $baseline.Dns
    if ($mergePend.PSObject.Properties['ReadFailed'] -and $mergePend.ReadFailed) {
        $rollbackErrors.Add($mergePend.ErrorMessage)
        Log ('ERROR: ' + $mergePend.ErrorMessage)
    }
    $adapterSummary = [pscustomobject]@{
        Restored            = $restoredOk
        DisconnectedPending = if ($mergePend.TotalPendingCount -gt 0) { $mergePend.TotalPendingCount } else { 0 }
        NeedsConfirmation   = $adapterPlan.ConfirmationCount
    }
    Log ('adapter restore summary: restored=' + $adapterSummary.Restored + ', disconnected_pending=' + $adapterSummary.DisconnectedPending + ', needs_confirmation=' + $adapterSummary.NeedsConfirmation)

    if ($mergePend.TotalPendingCount -gt 0) {
        $discNames = (@($mergePend.Items | ForEach-Object {
            $dn = if ($_.PSObject.Properties['OriginalName'] -and $_.OriginalName) { [string]$_.OriginalName } elseif ($_.PSObject.Properties['Name'] -and $_.Name) { [string]$_.Name } else { '' }
            $dn + $(if ($_.InterfaceGuid) { ' [' + $_.InterfaceGuid + ']' } else { '' })
        }) -join ', ')
        $pMsg = 'Adapter(s) pending restore when ready (disconnected or DNS unreadable): ' + $discNames + ' (saved in ' + (Split-Path -Leaf $mergePend.Path) + '; original DNS backup preserved)'
        $pendingActions.Add($pMsg)
        Log ('PENDING_ACTION: ' + $pMsg)
    }

    if ($adapterPlan.ConfirmationCount -gt 0) {
        $confNames = (@($adapterPlan.NeedsConfirmation | ForEach-Object { $_.OriginalName }) -join ', ')
        $cMsg = 'Legacy adapter snapshot(s) require manual confirmation (missing GUID): ' + $confNames
        $pendingActions.Add($cMsg)
        Log ('PENDING_ACTION: ' + $cMsg)
    }
}
elseif ($ForceAllowOutbound) {
    Log 'emergency override (-ForceAllowOutbound): resetting active physical adapters to DHCP DNS and enabling IPv6'
    foreach ($a in ($liveAdaptersAll | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch '(?i)Wintun|sing-tun|Mihomo|Loopback' })) {
        try {
            Set-DnsClientServerAddress -InterfaceAlias $a.Name -ResetServerAddresses -ErrorAction Stop
            Enable-NetAdapterBinding -Name $a.Name -ComponentID 'ms_tcpip6' -ErrorAction SilentlyContinue
        }
        catch {
            $rollbackErrors.Add('DNS DHCP reset failed on ' + $a.Name + ': ' + $_.Exception.Message)
            Log ('ERROR resetting DNS on ' + $a.Name + ': ' + $_.Exception.Message)
        }
    }
}
else {
    Log 'WARNING: no DNS baseline recorded; restoring only adapters with proven AI-Net-Guard ownership (adapter-ownership.json) to preserve custom static DNS'
    $curDnsMap = @{}
    foreach ($a in $liveAdaptersAll) {
        if (-not $a.InterfaceGuid) { continue }
        try {
            $curDnsMap[[string]$a.InterfaceGuid] = @((Get-DnsClientServerAddress -InterfaceAlias $a.Name -AddressFamily IPv4 -ErrorAction Stop).ServerAddresses)
        }
        catch { }
    }
    try {
        $ownPlan = Resolve-GuardOwnershipFallbackPlan -BackupDir $BackupDir -CurrentAdapters $liveAdaptersAll -CurrentDnsMap $curDnsMap
        foreach ($item in $ownPlan.ToRestore) {
            try {
                if ($item.WasStatic -and @($item.Ipv4Servers).Count -gt 0) {
                    Set-DnsClientServerAddress -InterfaceAlias $item.CurrentAlias -ServerAddresses @($item.Ipv4Servers) -ErrorAction Stop
                    Log ('DNS restored to original static servers (ownership ledger): ' + $item.CurrentAlias)
                }
                else {
                    Set-DnsClientServerAddress -InterfaceAlias $item.CurrentAlias -ResetServerAddresses -ErrorAction Stop
                    Log ('DNS restored to DHCP (ownership ledger): ' + $item.CurrentAlias)
                }
                if ($item.HasIpv6State) {
                    if ($item.Ipv6Binding) { Enable-NetAdapterBinding -Name $item.CurrentAlias -ComponentID 'ms_tcpip6' -ErrorAction Stop }
                    else { Disable-NetAdapterBinding -Name $item.CurrentAlias -ComponentID 'ms_tcpip6' -ErrorAction Stop }
                }
            }
            catch {
                $rollbackErrors.Add('DNS restore failed on ' + $item.CurrentAlias + ': ' + $_.Exception.Message)
                Log ('ERROR restoring DNS on ' + $item.CurrentAlias + ': ' + $_.Exception.Message)
            }
        }
        foreach ($item in (@($ownPlan.UserModified) + @($ownPlan.NeedsConfirmation))) {
            $ownMsg = 'adapter "' + $item.CurrentAlias + '" DNS left untouched (' + $item.Classification + '): ' + $item.Reason
            $pendingActions.Add($ownMsg)
            Log ('PENDING_ACTION: ' + $ownMsg)
        }
        Log ('ownership fallback summary: ' + $ownPlan.Summary)
    }
    catch {
        $rollbackErrors.Add('ownership-based DNS restore failed: ' + $_.Exception.Message)
        Log ('ERROR ownership-based DNS restore: ' + $_.Exception.Message)
    }
}

# Restore Tcpip6 DisabledComponents to Windows default (remove property or set to original)
try {
    $tcpip6Key = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters'
    if (Test-Path -LiteralPath $tcpip6Key) {
        if ($dnsBackup -and $dnsBackup.PSObject.Properties.Name -contains 'Tcpip6DisabledComponents' -and $null -ne $dnsBackup.Tcpip6DisabledComponents) {
            New-ItemProperty -Path $tcpip6Key -Name 'DisabledComponents' -Value ([int]$dnsBackup.Tcpip6DisabledComponents) -PropertyType DWord -Force -ErrorAction Stop | Out-Null
            Log ('restored Tcpip6 DisabledComponents to: ' + $dnsBackup.Tcpip6DisabledComponents)
        }
        else {
            $curDcProp = Get-ItemProperty -LiteralPath $tcpip6Key -Name 'DisabledComponents' -ErrorAction SilentlyContinue
            if ($null -ne $curDcProp) {
                Remove-ItemProperty -Path $tcpip6Key -Name 'DisabledComponents' -ErrorAction Stop
            }
            Log 'removed Tcpip6 DisabledComponents (Windows default IPv6 enabled)'
        }
    }
}
catch {
    $rollbackErrors.Add('restoring Tcpip6 DisabledComponents failed: ' + $_.Exception.Message)
    Log ('ERROR restoring Tcpip6 DisabledComponents: ' + $_.Exception.Message)
}

# Restore IPv4 prefix policy to Windows standard (precedence 35)
try {
    $wantPrec = 35; $wantLbl = 4
    if ($dnsBackup -and $dnsBackup.PSObject.Properties.Name -contains 'Ipv4PrefixPolicy' -and $dnsBackup.Ipv4PrefixPolicy) {
        $wantPrec = [int]$dnsBackup.Ipv4PrefixPolicy.Precedence
        $wantLbl = [int]$dnsBackup.Ipv4PrefixPolicy.Label
    }
    $ppOut = netsh interface ipv6 set prefixpolicy ::ffff:0:0/96 $wantPrec $wantLbl 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw ('netsh prefixpolicy exit=' + $LASTEXITCODE + ' (' + ($ppOut -join ' ') + ')')
    }
    Log ('restored IPv4 prefix policy: ::ffff:0:0/96 precedence=' + $wantPrec)
}
catch {
    $rollbackErrors.Add('restoring IPv4 prefix policy failed: ' + $_.Exception.Message)
    Log ('ERROR restoring IPv4 prefix policy: ' + $_.Exception.Message)
}

# ------------------------------------------------------------------ 5. NTP server restoration
try {
    $w32TimeKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters'
    if (Test-Path -LiteralPath $w32TimeKey) {
        $targetNtp = if ($dnsBackup -and $dnsBackup.PSObject.Properties.Name -contains 'NtpServer' -and $dnsBackup.NtpServer) { [string]$dnsBackup.NtpServer } else { 'time.windows.com,0x9' }
        New-ItemProperty -Path $w32TimeKey -Name 'NtpServer' -Value $targetNtp -PropertyType String -Force -ErrorAction Stop | Out-Null
        $w32svc = Get-Service -Name w32time -ErrorAction SilentlyContinue
        if ($w32svc -and $w32svc.Status -eq 'Running') { w32tm /config /update 2>$null | Out-Null }
        Log ('restored NTP server: ' + $targetNtp)
    }
}
catch {
    $rollbackErrors.Add('restoring NTP server failed: ' + $_.Exception.Message)
    Log ('ERROR restoring NTP server: ' + $_.Exception.Message)
}

# ------------------------------------------------------------------ 6. LLMNR, mDNS, SMHNR & NetBIOS restoration
try {
    $key = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
    if (Test-Path -LiteralPath $key) {
        if ($dnsBackup -and ($dnsBackup.PSObject.Properties.Name -contains 'Llmnr') -and $null -ne $dnsBackup.Llmnr) {
            New-ItemProperty -Path $key -Name 'EnableMulticast' -Value ([int]$dnsBackup.Llmnr) -PropertyType DWord -Force -ErrorAction Stop | Out-Null
        }
        elseif ($null -ne (Get-ItemProperty -LiteralPath $key -Name 'EnableMulticast' -ErrorAction SilentlyContinue)) {
            Remove-ItemProperty -Path $key -Name 'EnableMulticast' -ErrorAction Stop
        }
        if ($dnsBackup -and ($dnsBackup.PSObject.Properties.Name -contains 'SmartNameResolutionPolicy') -and $null -ne $dnsBackup.SmartNameResolutionPolicy) {
            New-ItemProperty -Path $key -Name 'DisableSmartNameResolution' -Value ([int]$dnsBackup.SmartNameResolutionPolicy) -PropertyType DWord -Force -ErrorAction Stop | Out-Null
        }
        elseif ($null -ne (Get-ItemProperty -LiteralPath $key -Name 'DisableSmartNameResolution' -ErrorAction SilentlyContinue)) {
            Remove-ItemProperty -Path $key -Name 'DisableSmartNameResolution' -ErrorAction Stop
        }
        Log 'restored LLMNR & SMHNR group policies'
    }
    $svcKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters'
    if (Test-Path -LiteralPath $svcKey) {
        if ($dnsBackup -and ($dnsBackup.PSObject.Properties.Name -contains 'SmartNameResolutionService') -and $null -ne $dnsBackup.SmartNameResolutionService) {
            New-ItemProperty -Path $svcKey -Name 'DisableSmartNameResolution' -Value ([int]$dnsBackup.SmartNameResolutionService) -PropertyType DWord -Force -ErrorAction Stop | Out-Null
            Log ('restored Dnscache DisableSmartNameResolution: ' + $dnsBackup.SmartNameResolutionService)
        }
        elseif ($null -ne (Get-ItemProperty -LiteralPath $svcKey -Name 'DisableSmartNameResolution' -ErrorAction SilentlyContinue)) {
            Remove-ItemProperty -Path $svcKey -Name 'DisableSmartNameResolution' -ErrorAction Stop
            Log 'removed Dnscache DisableSmartNameResolution (Windows SMHNR default restored)'
        }
        if ($dnsBackup -and ($dnsBackup.PSObject.Properties.Name -contains 'MdnsEnabled') -and $null -ne $dnsBackup.MdnsEnabled) {
            New-ItemProperty -Path $svcKey -Name 'EnableMDNS' -Value ([int]$dnsBackup.MdnsEnabled) -PropertyType DWord -Force -ErrorAction Stop | Out-Null
            Log ('restored Dnscache EnableMDNS: ' + $dnsBackup.MdnsEnabled)
        }
        elseif ($null -ne (Get-ItemProperty -LiteralPath $svcKey -Name 'EnableMDNS' -ErrorAction SilentlyContinue)) {
            Remove-ItemProperty -Path $svcKey -Name 'EnableMDNS' -ErrorAction Stop
            Log 'removed Dnscache EnableMDNS (Windows mDNS default restored)'
        }
    }
    if ($dnsBackup -and ($dnsBackup.PSObject.Properties.Name -contains 'Netbios') -and $dnsBackup.Netbios) {
        foreach ($nb in @($dnsBackup.Netbios)) {
            if (-not $nb -or -not $nb.Key) { continue }
            $nbk = 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\' + $nb.Key
            if (Test-Path -LiteralPath $nbk) {
                if ($null -eq $nb.NetbiosOptions) {
                    Remove-ItemProperty -Path $nbk -Name 'NetbiosOptions' -ErrorAction SilentlyContinue
                }
                else {
                    New-ItemProperty -Path $nbk -Name 'NetbiosOptions' -Value ([int]$nb.NetbiosOptions) -PropertyType DWord -Force -ErrorAction Stop | Out-Null
                }
            }
        }
        Log 'restored per-interface NetBT NetbiosOptions from backup'
    }
    else {
        Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces' -ErrorAction SilentlyContinue | ForEach-Object {
            $curNb = (Get-ItemProperty -LiteralPath $_.PSPath -Name 'NetbiosOptions' -ErrorAction SilentlyContinue).NetbiosOptions
            if ($curNb -eq 2) {
                New-ItemProperty -Path $_.PSPath -Name 'NetbiosOptions' -Value 0 -PropertyType DWord -Force -ErrorAction SilentlyContinue | Out-Null
            }
        }
        Log 'restored default NetBT NetbiosOptions (fallback)'
    }
}
catch {
    $rollbackErrors.Add('restoring DNS client policies failed: ' + $_.Exception.Message)
    Log ('ERROR restoring DNS client policies: ' + $_.Exception.Message)
}

# ------------------------------------------------------------------ 6.5. Browser WebRTC & DoH enterprise policy cleanup
try {
    $cPolKey = 'HKLM:\SOFTWARE\Policies\Google\Chrome'
    $ePolKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
    $dnsBackupWrtc = $null
    if ($baseline.Dns -and (Test-Path -LiteralPath $baseline.Dns)) {
        try {
            $rawW = [System.IO.File]::ReadAllText($baseline.Dns, [System.Text.Encoding]::UTF8)
            $dnsBackupWrtc = $rawW | ConvertFrom-Json
        } catch { }
    }
    if (Test-Path -LiteralPath $cPolKey) {
        $origChromeDoh = if ($dnsBackupWrtc -and $dnsBackupWrtc.PSObject.Properties.Name -contains 'ChromeDohMode') { $dnsBackupWrtc.ChromeDohMode } else { $null }
        if ($null -ne $origChromeDoh) {
            New-ItemProperty -Path $cPolKey -Name 'DnsOverHttpsMode' -Value ([string]$origChromeDoh) -PropertyType String -Force | Out-Null
            Log ('restored Chrome DnsOverHttpsMode: ' + $origChromeDoh)
        } else {
            Remove-ItemProperty -Path $cPolKey -Name 'DnsOverHttpsMode' -ErrorAction SilentlyContinue
            Log 'removed Chrome DnsOverHttpsMode (restore to default)'
        }
    }
    if (Test-Path -LiteralPath $ePolKey) {
        $origEdgeDoh = if ($dnsBackupWrtc -and $dnsBackupWrtc.PSObject.Properties.Name -contains 'EdgeDohMode') { $dnsBackupWrtc.EdgeDohMode } else { $null }
        if ($null -ne $origEdgeDoh) {
            New-ItemProperty -Path $ePolKey -Name 'DnsOverHttpsMode' -Value ([string]$origEdgeDoh) -PropertyType String -Force | Out-Null
            Log ('restored Edge DnsOverHttpsMode: ' + $origEdgeDoh)
        } else {
            Remove-ItemProperty -Path $ePolKey -Name 'DnsOverHttpsMode' -ErrorAction SilentlyContinue
            Log 'removed Edge DnsOverHttpsMode (restore to default)'
        }
    }

    # WebRTC policies go through the shared library: it snapshots the registry first, applies
    # the schema-aware restore plan, and never resurrects the unknown WebRtcIPHandlingPolicy
    # name that pre-v5.9.11 backups still contain.
    $rb = Remove-GuardBrowserWebRtcPolicy -Root $Root -BackupObject $dnsBackupWrtc
    foreach ($c in @($rb.Changed)) { Log $c }
    foreach ($lg in @($rb.LegacyIgnored)) {
        Log ('ignored historical backup field ' + $lg.Field + ' = ' + $lg.Value + ' (' + $GuardBrowserPolicy.LegacyWebRtcName + ' is not a Chromium policy and is never restored)')
    }
    $rbCp = Remove-GuardChromePrivacyPolicy -Root $Root -BackupObject $dnsBackupWrtc
    foreach ($c in @($rbCp.Changed)) { Log $c }
}
catch {
    $rollbackErrors.Add('restoring WebRTC/DoH browser policy failed: ' + $_.Exception.Message)
    Log ('ERROR removing WebRTC/DoH browser policy: ' + $_.Exception.Message)
}

# ------------------------------------------------------------------ 7. Scoped WinINET system proxy restoration (preserves pre-install custom proxy & other users)
try {
    $proxyRb = Restore-GuardSystemProxyState -Root $Root
    foreach ($prLine in @($proxyRb.Restored)) { Log ('system proxy restored: ' + $prLine) }
    foreach ($umLine in @($proxyRb.UserModifiedKept)) {
        Log ('PENDING_ACTION: system proxy user modification preserved: ' + $umLine)
        $pendingActions.Add('System proxy modified after AI-Net-Guard write (preserved): ' + $umLine)
    }
    foreach ($peLine in @($proxyRb.Errors)) {
        $rollbackErrors.Add('system proxy restore failed: ' + $peLine)
        Log ('ERROR: system proxy restore failed: ' + $peLine)
    }
}
catch {
    $rollbackErrors.Add('system proxy restore exception: ' + $_.Exception.Message)
    Log ('ERROR restoring system proxy: ' + $_.Exception.Message)
}

# ------------------------------------------------------------------ 8. Loopback 1.1.1.1 removal
try {
    $loopAlias = (Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceDescription -like '*Loopback*' } | Select-Object -First 1).Name
    if (-not $loopAlias) { $loopAlias = 'Loopback Pseudo-Interface 1' }
    Remove-NetIPAddress -InterfaceAlias $loopAlias -IPAddress '1.1.1.1' -Confirm:$false -ErrorAction SilentlyContinue
    Log 'removed loopback 1.1.1.1 IP if present'
}
catch { }

# Flush DNS cache
try { Clear-DnsClientCache -ErrorAction SilentlyContinue } catch { }
ipconfig /flushdns | Out-Null
Log 'flushed Windows DNS client cache'

# ------------------------------------------------------------------ 8.5. Remove proxy node /32 host routes
try {
    $nodeIpsToRemove = @()
    $nodeMeta = Join-Path $BackupDir 'node-sync.meta'
    if (Test-Path -LiteralPath $nodeMeta) {
        $metaContent = [System.IO.File]::ReadAllText($nodeMeta, [System.Text.Encoding]::UTF8)
        if ($metaContent -match '\|([\d\.,a-fA-F:]+)\|') {
            $nodeIpsToRemove += @($Matches[1].Split(','))
        }
    }
    $nodeRoutesMeta = Join-Path $BackupDir 'node-routes.meta'
    if (Test-Path -LiteralPath $nodeRoutesMeta) {
        $nrContent = [System.IO.File]::ReadAllText($nodeRoutesMeta, [System.Text.Encoding]::UTF8).Trim()
        if ($nrContent) {
            $nodeIpsToRemove += @($nrContent.Split(','))
        }
    }
    foreach ($nip in @($nodeIpsToRemove | Where-Object { $_ -and ($_ -match '^\d{1,3}(\.\d{1,3}){3}$') } | Select-Object -Unique)) {
        Remove-NetRoute -DestinationPrefix ($nip + '/32') -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue
        Remove-NetRoute -DestinationPrefix ($nip + '/32') -PolicyStore PersistentStore -Confirm:$false -ErrorAction SilentlyContinue
        Log ('removed node host route: ' + $nip + '/32')
    }
    foreach ($nv6 in @($nodeIpsToRemove | Where-Object { $_ -and ($_ -like '*:*') -and (Get-Command Test-GuardPublicNodeIpv6 -ErrorAction SilentlyContinue) -and (Test-GuardPublicNodeIpv6 -IpStr $_) } | Select-Object -Unique)) {
        Remove-NetRoute -DestinationPrefix ($nv6 + '/128') -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue
        Remove-NetRoute -DestinationPrefix ($nv6 + '/128') -PolicyStore PersistentStore -Confirm:$false -ErrorAction SilentlyContinue
        Log ('removed node host route: ' + $nv6 + '/128')
    }
} catch { }

# ------------------------------------------------------------------ 9. Archive baseline & state files
$bf = Join-Path $BackupDir 'baseline.json'
if (Test-Path -LiteralPath $bf) {
    if ($rollbackErrors.Count -eq 0) {
        $archived = Join-Path $BackupDir ('baseline-rolledback-' + $stamp + '.json')
        Move-Item -LiteralPath $bf -Destination $archived -Force -ErrorAction SilentlyContinue
        Log ('archived baseline.json -> ' + (Split-Path -Leaf $archived))
    }
    else {
        Log 'WARNING: preserving baseline.json because rollback encountered errors (re-run rollback once fixed)'
    }
}

$pf = Join-Path $BackupDir 'guard-policy.json'
if (Test-Path -LiteralPath $pf) {
    if ($rollbackErrors.Count -eq 0) {
        $archivedPol = Join-Path $BackupDir ('guard-policy-rolledback-' + $stamp + '.json')
        Move-Item -LiteralPath $pf -Destination $archivedPol -Force -ErrorAction SilentlyContinue
        Log ('archived guard-policy.json -> ' + (Split-Path -Leaf $archivedPol))
    }
    else {
        Log 'WARNING: preserving guard-policy.json because rollback encountered errors'
    }
}

# Remove dynamic metadata files only when rollback succeeded cleanly (#06)
if ($rollbackErrors.Count -eq 0) {
    foreach ($metaFile in @('mode-state.json', 'node-sync.meta', 'node-routes.meta', 'event-coalesce.meta', 'candidate-nodes.json', 'pinned-nodes.json', 'foreign-block.meta', 'cn-rule.sig', 'cn-file.meta', 'auto-disabled-outbound-allow.json', 'hotplug-ipv6.json', 'b1-guard.meta', 'guard-policy.last-good.json', 'protected-lock.flag', 'v54-migrated.flag', 'system-proxy-state.json', 'pre-apply-last.json', 'pre-apply-prev.json', 'last-apply-steps.json', 'last-apply-steps.interrupted.json', 'adapter-ownership.json', 'commit-stage.json')) {
        $mf = Join-Path $BackupDir $metaFile
        if ($metaFile -eq 'adapter-ownership.json' -and $adapterSummary.DisconnectedPending -gt 0) {
            Log 'preserving adapter-ownership.json because disconnected adapter(s) are still pending restore'
            continue
        }
        if (Test-Path -LiteralPath $mf) {
            Remove-Item -LiteralPath $mf -Force -ErrorAction SilentlyContinue
            Log ('cleaned up metadata: ' + $metaFile)
        }
    }
}
else {
    Log 'WARNING: preserving recovery metadata files because rollback encountered errors'
}

} # end destructive rollback steps (-not $abortDestructiveRollback)

# Unregister deferred self-trigger tasks after restoration completes (#04)
foreach ($dt in $deferredSelfTasks) {
    try {
        Unregister-ScheduledTask -TaskName $dt -Confirm:$false -ErrorAction Stop
        $stillDt = Get-ScheduledTask -TaskName $dt -ErrorAction SilentlyContinue
        if ($stillDt) {
            throw ('scheduled task still present after deferred Unregister-ScheduledTask: ' + $dt)
        }
        Log ('removed deferred self-trigger task: ' + $dt)
    }
    catch {
        $msg = 'failed removing deferred task ' + $dt + ': ' + $_.Exception.Message
        $rollbackErrors.Add($msg)
        Log ('ERROR: ' + $msg)
    }
}

# ------------------------------------------------------------------ 10. Restore directory ACL
# Security invariant (#05): NEVER unlock ACL while rollback had errors or any AI-Guard* task still exists.
$remainingAiTasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -like 'AI-Guard*' })
if ($KeepAclLocked -or $abortDestructiveRollback -or ($rollbackErrors.Count -gt 0) -or ($remainingAiTasks.Count -gt 0)) {
    Log ('preserving locked install ACL (KeepAclLocked=' + [bool]$KeepAclLocked + ', aborted=' + [bool]$abortDestructiveRollback + ', errors=' + $rollbackErrors.Count + ', remainingTasks=' + $remainingAiTasks.Count + ')')
}
elseif ($Root.Length -gt 3 -and $Root -notmatch '(?i)^[A-Z]:\\(Windows|Program Files|Program Files \(x86\)|Users|ProgramData)(\\|$)') {
    try {
        & icacls.exe $Root /reset /T /C /Q 2>$null | Out-Null
        Log ('restored default inherited ACL on ' + $Root)
    }
    catch { }
}

# ------------------------------------------------------------------ 10.5. v2rayN core routing guard
# 18-route-stun-guard.ps1 writes two block rules into v2rayN's guiNDB.db. This
# uninstaller deliberately never rewrites that database: v2rayN may still be running
# and would overwrite the change on exit, or leave a half-checkpointed WAL. Removing
# b1-guard.meta above only clears OUR verdict cache; the rules in the core's routing
# table stay live. Print the manual step instead of claiming a fully clean uninstall.
$routingBk = Join-Path $BackupDir 'v2rayn-routing'
$hasRoutingBk = $false
if (Test-Path -LiteralPath $routingBk) {
    $hasRoutingBk = (@(Get-ChildItem -LiteralPath $routingBk -Directory -ErrorAction SilentlyContinue)).Count -gt 0
}
if ($hasRoutingBk) {
    # Inspect active core config when readable instead of assuming residue solely from backup folder existence
    $b1LiveState = 'unknown'
    try {
        $libStunRb = ''
        foreach ($sc in @((Join-Path $PSScriptRoot 'lib-stun-guard.ps1'), (Join-Path (Join-Path $Root 'scripts') 'lib-stun-guard.ps1'))) {
            if ($sc -and (Test-Path -LiteralPath $sc)) { $libStunRb = $sc; break }
        }
        if ($libStunRb) {
            . $libStunRb
            foreach ($vc in @($env:V2RAYN_ROOT, 'D:\v2rayN-windows-64-desktop\v2rayN-windows-64', 'C:\v2rayN-windows-64', 'D:\v2rayN-windows-64')) {
                $cp = if ($vc) { Join-Path $vc 'binConfigs\config.json' } else { '' }
                if ($cp -and (Test-Path -LiteralPath $cp)) {
                    $stAn = Get-StunGuardAnalysis -ConfigPath $cp -Expected @(Get-StunGuardPorts)
                    $b1LiveState = [string]$stAn.State
                    break
                }
            }
        }
    } catch { }
    if ($b1LiveState -ne 'absent') {
        $notice = 'NOTE: v2rayN routing backups were found under ' + $routingBk + ' (live core B1 state=' + $b1LiveState + ')'
        $fix = '      Close v2rayN, then run scripts\18-route-stun-guard.ps1 -Restore if you want to revert the B1 STUN routing rules in guiNDB.db.'
        $pendingActions.Add('v2rayN routing backup present (live B1=' + $b1LiveState + '): close v2rayN and run scripts\18-route-stun-guard.ps1 -Restore if needed.')
        Log $notice
        Log $fix
        Log ('PENDING_ACTION: ' + $pendingActions[$pendingActions.Count - 1])
        Write-Host $notice -ForegroundColor Yellow
        Write-Host $fix -ForegroundColor Yellow
    }
    else {
        Log ('INFO: v2rayN routing backup exists under ' + $routingBk + ', but live core config reports B1 rules are already absent.')
    }
}

$rbExit = 0
if ($rollbackErrors.Count -gt 0) {
    $rbExit = 1
    Log ('rollback finished WITH ERRORS (' + $rollbackErrors.Count + '): ' + ($rollbackErrors -join '; '))
}
elseif ($pendingActions.Count -gt 0) {
    Log ('rollback finished: Windows guard state restored; ' + $pendingActions.Count + ' external/pending confirmation item(s) listed above')
}
else {
    Log 'rollback finished: 100% SUCCESS'
}
try {
    $rbSummaryPath = Join-Path $LogDir ('rollback-result-' + $stamp + '.json')
    $rbSummaryObj = [pscustomobject]@{
        Version        = '5.10.10'
        CompletedAt    = (Get-Date).ToString('o')
        ExitCode       = $rbExit
        BaselineStatus = $baselineState.Status
        AdapterSummary = $adapterSummary
        PendingActions = [string[]]$pendingActions.ToArray()
        Errors         = [string[]]$rollbackErrors.ToArray()
    }
    Write-GuardUtf8NoBomAtomic -Path $rbSummaryPath -Content (($rbSummaryObj | ConvertTo-Json -Depth 6) + [Environment]::NewLine)
} catch { }
Write-Host ('rollback log: ' + $Log) -ForegroundColor $(if ($rbExit -eq 0) { 'Green' } else { 'Red' })
}
finally {
    if (Get-Command Exit-GuardWriteLock -ErrorAction SilentlyContinue) {
        Exit-GuardWriteLock $rbWriteLock
    }
}
exit $rbExit
