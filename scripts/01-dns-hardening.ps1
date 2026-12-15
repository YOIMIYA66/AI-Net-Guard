<#
.SYNOPSIS
    AI-Net-Guard v5.10.10 - step 1: DNS, IPv6/IPv4-precedence, SMHNR, and NTP hardening.

.DESCRIPTION
    Prepares Windows networking for the v5.1 static guard:

      1. sets every physical adapter's IPv4 DNS to 223.5.5.5 (default v5.1 static
         resolver: routes into Xray's DoH pipeline when TUN is up; works directly
         under AI-Guard-Allow-CN when TUN is off so DHCP cannot inject random ISP
         resolvers),
      2. disables IPv6 binding (ms_tcpip6) on physical adapters (no v6 / AAAA leak),
      3. sets IPv4 precedence above IPv6 (::ffff:0:0/96 precedence 50 > ::/0 40
         immediately via netsh + DisabledComponents=0x20 across reboots), fixing
         multi-second AAAA stalls in Python urllib / CLI tools,
      4. turns off LLMNR and NetBIOS name resolution,
      5. ensures Windows NTP uses domestic servers (ntp.aliyun.com / ntp.tencent.com)
         if currently set only to foreign time.windows.com, preventing VLESS+REALITY
         clock-skew deadlocks after sleep/reboot while TUN is off,
      6. flushes the resolver cache and verifies resolution.

    Optional, opt-in with -UseNrpt:
      7. registers DoH-only resolver (no UDP fallback) and adds a "." NRPT rule.

    Nothing here touches the firewall. 02-killswitch.ps1 does that.

.NOTES
    Windows 11 24H2 / PowerShell 5.1 or 7.x. Must be elevated.
    Undo with 09-rollback.ps1 (restores the JSON backup written here).
#>

[CmdletBinding()]
param(
    [string]$Root = $(if ($PSScriptRoot) { if ((Split-Path -Leaf $PSScriptRoot) -ieq 'scripts') { Split-Path -Parent $PSScriptRoot } else { $PSScriptRoot } } else { 'C:\AI-Net-Guard' }),
    [Alias('DohServer')]
    [string]$DnsServer = '223.5.5.5',
    [string]$DohTemplate = '',
    [string]$TunName = 'xray_tun',
    [switch]$SkipIpv6Disable,
    [switch]$SkipIpv4Prefer,
    [switch]$SkipLlmnrNetbios,
    [switch]$SkipSmhnr,
    [switch]$SkipNtp,
    [switch]$SkipWebRtcPolicy,
    [switch]$UseNrpt,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'

# Chrome / Edge policy names have exactly one definition (lib-browser-policy.ps1). The old
# per-script copies shipped a name that no Chromium build recognises.
$libBrowserPolicy = $null
foreach ($cand in @((Join-Path $PSScriptRoot 'lib-browser-policy.ps1'), (Join-Path (Join-Path $Root 'scripts') 'lib-browser-policy.ps1'), (Join-Path $Root 'lib-browser-policy.ps1'))) {
    if ($cand -and (Test-Path -LiteralPath $cand)) { $libBrowserPolicy = $cand; break }
}
if (-not $libBrowserPolicy) {
    Write-Host 'ERROR: lib-browser-policy.ps1 not found; refusing to write browser policies from a local copy.' -ForegroundColor Red
    exit 1
}
. $libBrowserPolicy

$libRecoveryDns = ''
foreach ($cand in @((Join-Path $PSScriptRoot 'lib-guard-recovery.ps1'), (Join-Path (Join-Path $Root 'scripts') 'lib-guard-recovery.ps1'), (Join-Path $Root 'lib-guard-recovery.ps1'))) {
    if ($cand -and (Test-Path -LiteralPath $cand)) { $libRecoveryDns = $cand; break }
}
if (-not $libRecoveryDns) {
    Write-Host 'ERROR: lib-guard-recovery.ps1 not found; refusing to mutate baseline without integrity checks.' -ForegroundColor Red
    exit 1
}
. $libRecoveryDns

function Assert-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Host 'ERROR: run this script in an elevated PowerShell (Run as administrator).' -ForegroundColor Red
        exit 1
    }
}

function Write-Step($text) { Write-Host ('[+] ' + $text) -ForegroundColor Cyan }

Assert-Admin

if ($UseNrpt -and -not $PSBoundParameters.ContainsKey('DnsServer')) {
    $DnsServer = '1.1.1.1'
}
if (-not $DohTemplate) {
    $DohTemplate = if ($DnsServer -eq '223.5.5.5') { 'https://223.5.5.5/dns-query' } else { 'https://cloudflare-dns.com/dns-query' }
}

# ------------------------------------------------------------------ guards
# 1) When using 1.1.1.1 or NRPT DoH-only, DNS fails closed without the tunnel.
#    With v5.1 static 223.5.5.5 (no NRPT), DNS works both with and without TUN.
$tun = Get-NetAdapter -Name $TunName -ErrorAction SilentlyContinue
$tunUp = ($tun -and $tun.Status -eq 'Up')
if (($UseNrpt -or $DnsServer -notin @('223.5.5.5', '223.6.6.6')) -and -not $tunUp) {
    if (-not $Force) {
        Write-Host ('ERROR: TUN adapter "' + $TunName + '" is not up, and ' + $DnsServer + ' requires the tunnel. Start v2rayN TUN first (or pass -Force).') -ForegroundColor Red
        exit 1
    }
    Write-Host 'WARNING: TUN not up, -Force given; foreign resolver will be unreachable until TUN starts.' -ForegroundColor Yellow
}

# 2) Never overwrite the first baseline, and refuse to treat a corrupted baseline as fresh install.
$BackupDir = Join-Path $Root 'backup'
New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null
$BaselineFile = Join-Path $BackupDir 'baseline.json'
$baselineState = Get-GuardBaselineState -BackupDir $BackupDir
if ($baselineState.Status -eq 'Corrupted') {
    Write-Host ('ERROR: ' + $baselineState.Summary) -ForegroundColor Red
    foreach ($be in $baselineState.Errors) { Write-Host ('       ' + $be) -ForegroundColor Red }
    if ($baselineState.CandidateFiles.Dns.Count -gt 0) {
        Write-Host ('       Candidate DNS backups found (not auto-adopted): ' + ($baselineState.CandidateFiles.Dns -join ', ')) -ForegroundColor Yellow
    }
    Write-Host '       Refusing to overwrite baseline.json or treat this host as a fresh install.' -ForegroundColor Red
    exit 6
}
if ($baselineState.HasDns -and -not $Force) {
    Write-Host 'ERROR: a DNS baseline already exists (AI-Guard was applied before).' -ForegroundColor Red
    Write-Host ('       ' + $BaselineFile) -ForegroundColor DarkGray
    Write-Host '       Run 09-rollback.ps1 first, or pass -Force to re-apply without touching the baseline.' -ForegroundColor Red
    exit 1
}
$batchIdForDns = if ($baselineState.BatchId) { $baselineState.BatchId } else { $stamp + '-' + ([guid]::NewGuid().ToString('N').Substring(0, 8)) }

$BackupFile = Join-Path $BackupDir ('dns-' + $stamp + '.json')

# ------------------------------------------------------------------ backup
Write-Step 'backing up current DNS / IPv6 / prefix-policy / NTP / name-resolution state'

$dnsBackup = @()
foreach ($a in (Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue)) {
    $servers = @()
    $dnsReadOk = $false
    $regReadOk = $false
    $regNameServer = ''
    try {
        $d = Get-DnsClientServerAddress -InterfaceAlias $a.Name -AddressFamily IPv4 -ErrorAction Stop
        $servers = @($d.ServerAddresses)
        $dnsReadOk = $true
    }
    catch {
        $dnsReadOk = $false
    }
    try {
        $guid = $a.InterfaceGuid
        if ($guid) {
            $ifRegPath = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$guid"
            if (Test-Path -LiteralPath $ifRegPath) {
                $reg = Get-ItemProperty -LiteralPath $ifRegPath -ErrorAction Stop
                $regReadOk = $true
                if ($reg -and $reg.PSObject.Properties['NameServer'] -and $null -ne $reg.NameServer) {
                    $regNameServer = [string]$reg.NameServer
                }
            }
        }
    }
    catch {
        $regReadOk = $false
    }
    $ipv6Enabled = $null
    try {
        $b = Get-NetAdapterBinding -Name $a.Name -ComponentID 'ms_tcpip6' -ErrorAction SilentlyContinue
        if ($b) { $ipv6Enabled = $b.Enabled }
    }
    catch { }
    $dnsBackup += Resolve-GuardAdapterDnsBackupEntry `
        -Name ([string]$a.Name) `
        -InterfaceGuid ([string]$a.InterfaceGuid) `
        -Description ([string]$a.InterfaceDescription) `
        -DnsReadOk $dnsReadOk `
        -Servers $servers `
        -RegReadOk $regReadOk `
        -RegNameServer $regNameServer `
        -Ipv6Binding $ipv6Enabled
}

$nrptBackup = @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Select-Object Name, Namespace, NameServers, Comment)
$dohBackup = @(Get-DnsClientDohServerAddress -ErrorAction SilentlyContinue | Select-Object ServerAddress, DohTemplate, AllowFallbackToUdp, AutoUpgrade)

$policyKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
$dnscacheParamKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters'
$multicast = $null
$smhnrPol = $null
$smhnrSvc = $null
$mdnsSvc = $null
if (Test-Path -LiteralPath $policyKey) {
    $polProps = Get-ItemProperty -LiteralPath $policyKey -ErrorAction SilentlyContinue
    if ($polProps) {
        $multicast = $polProps.EnableMulticast
        $smhnrPol = $polProps.DisableSmartNameResolution
    }
}
if (Test-Path -LiteralPath $dnscacheParamKey) {
    $svcProps = Get-ItemProperty -LiteralPath $dnscacheParamKey -ErrorAction SilentlyContinue
    if ($svcProps) {
        $smhnrSvc = $svcProps.DisableSmartNameResolution
        $mdnsSvc = $svcProps.EnableMDNS
    }
}

$netbiosBackup = @()
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces' -ErrorAction SilentlyContinue | ForEach-Object {
    $v = (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).NetbiosOptions
    $netbiosBackup += [pscustomobject]@{ Key = $_.PSChildName; NetbiosOptions = $v }
}

$tcpip6Key = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters'
$disabledComp = $null
if (Test-Path -LiteralPath $tcpip6Key) {
    $disabledComp = (Get-ItemProperty -LiteralPath $tcpip6Key -ErrorAction SilentlyContinue).DisabledComponents
}

$v4PrefixBackup = $null
try {
    $pol = Get-NetPrefixPolicy -ErrorAction SilentlyContinue | Where-Object { $_.Prefix -eq '::ffff:0:0/96' } | Select-Object -First 1
    if ($pol) {
        $v4PrefixBackup = [pscustomobject]@{ Precedence = [int]$pol.Precedence; Label = [int]$pol.Label }
    }
} catch { }

$w32TimeKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters'
$ntpOrig = $null
if (Test-Path -LiteralPath $w32TimeKey) {
    $ntpOrig = (Get-ItemProperty -LiteralPath $w32TimeKey -ErrorAction SilentlyContinue).NtpServer
}

$chromePolicyKey = $GuardBrowserPolicy.ChromeKey
$edgePolicyKey   = $GuardBrowserPolicy.EdgeKey
$chromeDohBackup = $null
$edgeDohBackup = $null
if (Test-Path -LiteralPath $chromePolicyKey) {
    $cpProps = Get-ItemProperty -LiteralPath $chromePolicyKey -ErrorAction SilentlyContinue
    if ($cpProps) { $chromeDohBackup = $cpProps.DnsOverHttpsMode }
}
if (Test-Path -LiteralPath $edgePolicyKey) {
    $epProps = Get-ItemProperty -LiteralPath $edgePolicyKey -ErrorAction SilentlyContinue
    if ($epProps) { $edgeDohBackup = $epProps.DnsOverHttpsMode }
}
# Captured before any write, with provenance, so rollback knows whether a value was the
# user's or this project's.
$browserPolicyBackup = New-GuardBrowserPolicyBackupEntries -Root $Root
$chromePrivacyBackup = New-GuardChromePrivacyBackupEntries -Root $Root

$backup = [pscustomobject]@{
    Version                    = '5.10.10'
    BatchId                    = $batchIdForDns
    SchemaVersion              = Get-GuardBrowserPolicySchemaVersion
    Created                    = (Get-Date).ToString('o')
    Dns                        = $dnsBackup
    Nrpt                       = $nrptBackup
    Doh                        = $dohBackup
    Llmnr                      = $multicast
    MdnsEnabled                = $mdnsSvc
    SmartNameResolutionPolicy  = $smhnrPol
    SmartNameResolutionService = $smhnrSvc
    Netbios                    = $netbiosBackup
    DohServer                  = $DnsServer
    Tcpip6DisabledComponents   = $disabledComp
    Ipv4PrefixPolicy           = $v4PrefixBackup
    NtpServer                  = $ntpOrig
    BrowserPolicy              = $browserPolicyBackup
    ChromePrivacyPolicy        = $chromePrivacyBackup
    ChromeDohMode              = $chromeDohBackup
    EdgeDohMode                = $edgeDohBackup
}
Write-GuardUtf8NoBomAtomic -Path $BackupFile -Content (($backup | ConvertTo-Json -Depth 8) + [Environment]::NewLine)
Write-Host ('    backup: ' + $BackupFile) -ForegroundColor DarkGray

# first intact baseline wins; later -Force re-runs keep the original rollback target
$regDns = Register-GuardBaselineComponent -BackupDir $BackupDir -Component 'Dns' -FilePath $BackupFile -BatchId $batchIdForDns
if ($regDns.Updated) {
    Write-Host ('    baseline: ' + $BaselineFile + ' (batch=' + $regDns.BatchId + ')') -ForegroundColor DarkGray
}

# ------------------------------------------------------------------ 1. DoH / NRPT (opt-in)
if ($UseNrpt) {
    $libCommon = Join-Path $PSScriptRoot 'lib-guard-common.ps1'
    if (-not (Test-Path -LiteralPath $libCommon)) {
        $libCommon = Join-Path $Root 'scripts\lib-guard-common.ps1'
    }
    . $libCommon
    Write-Step ('configuring and verifying global NRPT DoH at ' + $DnsServer)
    Set-GuardStrictNrptDoh -ServerAddress $DnsServer -DohTemplate $DohTemplate
}
else {
    Write-Step ('NRPT not requested: using v5.1 static adapter DNS (' + $DnsServer + ')')
}

# ------------------------------------------------------------------ 2. adapters
Write-Step ('setting physical adapter IPv4 DNS -> ' + $DnsServer)

$physical = @(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue |
    Where-Object {
        $_.InterfaceDescription -notmatch '(?i)Wintun|sing-tun|Mihomo|Virtual|Miniport|Kernel' -and
        $_.Name -ne $TunName -and
        $_.Name -notmatch '(?i)Loopback|\*' -and
        $_.Status -ne 'Not Present'
    })

# Ownership is recorded from the pre-change backup BEFORE any adapter write; it is never inferred from the DNS address.
# Adapters whose original DNS could not be reliably read are skipped for DNS write so uninstall never overwrites static DNS with DHCP.
$ownershipEntries = @()
$dnsWritableAdapters = @()
foreach ($a in $physical) {
    $orig = $null
    if ($a.InterfaceGuid) {
        $orig = @($dnsBackup | Where-Object { $_.InterfaceGuid -and (ConvertTo-GuardNormalizedGuid -Guid ([string]$_.InterfaceGuid)) -eq (ConvertTo-GuardNormalizedGuid -Guid ([string]$a.InterfaceGuid)) }) | Select-Object -First 1
    }
    if (-not $orig) {
        $orig = @($dnsBackup | Where-Object { $_.Name -ceq $a.Name }) | Select-Object -First 1
    }
    if (-not $orig -or ($orig.PSObject.Properties['DnsBackupComplete'] -and -not $orig.DnsBackupComplete)) {
        $skipReason = if ($orig -and $orig.PSObject.Properties['DnsBackupError'] -and $orig.DnsBackupError) { [string]$orig.DnsBackupError } else { 'original DNS backup entry missing' }
        Write-Host ('    SKIPPED DNS write on "' + $a.Name + '": ' + $skipReason) -ForegroundColor Yellow
        continue
    }
    $dnsWritableAdapters += $a
    if (-not $a.InterfaceGuid) { continue }
    $entry = @{
        InterfaceGuid       = [string]$a.InterfaceGuid
        OriginalName        = [string]$orig.Name
        Description         = [string]$orig.Description
        OriginalWasStatic   = [bool]$orig.WasStatic
        OriginalIpv4Servers = [string[]]@($orig.Ipv4Servers | Where-Object { $_ })
        LastWrittenDns      = [string[]]@($DnsServer)
        LastWrittenByGuard  = $true
    }
    if ($null -ne $orig.Ipv6Binding) { $entry.OriginalIpv6Binding = [bool]$orig.Ipv6Binding }
    if (-not $SkipIpv6Disable) { $entry.LastWrittenIpv6 = $false }
    $ownershipEntries += $entry
}
try {
    if ($ownershipEntries.Count -gt 0) {
        [void](Save-GuardAdapterOwnershipLedger -BackupDir $BackupDir -Entries $ownershipEntries -BatchId $batchIdForDns -OperationId ('dns-hardening-' + $stamp))
    }
}
catch {
    Write-Host ('    adapter ownership ledger warning: ' + $_.Exception.Message) -ForegroundColor Yellow
}

foreach ($a in $dnsWritableAdapters) {
    try {
        Set-DnsClientServerAddress -InterfaceAlias $a.Name -ServerAddresses $DnsServer -ErrorAction Stop
        Write-Host ('    ' + $a.Name + ' -> ' + $DnsServer)
    }
    catch {
        Write-Host ('    ' + $a.Name + ' : ' + $_.Exception.Message) -ForegroundColor Yellow
    }
}

try {
    if (-not (Test-Path -LiteralPath $chromePolicyKey)) { New-Item -Path $chromePolicyKey -Force | Out-Null }
    New-ItemProperty -Path $chromePolicyKey -Name 'DnsOverHttpsMode' -Value 'off' -PropertyType String -Force | Out-Null
    if (-not (Test-Path -LiteralPath $edgePolicyKey)) { New-Item -Path $edgePolicyKey -Force | Out-Null }
    New-ItemProperty -Path $edgePolicyKey -Name 'DnsOverHttpsMode' -Value 'off' -PropertyType String -Force | Out-Null
    Write-Host '    Chrome & Edge DnsOverHttpsMode = off (prevents domestic DoH leak)'
}
catch {
    Write-Host ('    Browser DoH policy warning: ' + $_.Exception.Message) -ForegroundColor Yellow
}

# ------------------------------------------------------------------ 3. IPv6 binding
if (-not $SkipIpv6Disable) {
    Write-Step 'disabling IPv6 binding on physical adapters (no v6 default route / AAAA leak)'
    foreach ($a in $physical) {
        try {
            $b = Get-NetAdapterBinding -Name $a.Name -ComponentID 'ms_tcpip6' -ErrorAction Stop
            if ($b -and $b.Enabled) {
                Disable-NetAdapterBinding -Name $a.Name -ComponentID 'ms_tcpip6' -ErrorAction Stop
                Write-Host ('    ' + $a.Name + ' : ms_tcpip6 disabled')
            }
        }
        catch {
            Write-Host ('    ' + $a.Name + ' : ' + $_.Exception.Message) -ForegroundColor Yellow
        }
    }
}

# ------------------------------------------------------------------ 4. Prefer IPv4 over IPv6
if (-not $SkipIpv4Prefer) {
    Write-Step 'setting IPv4 precedence above IPv6 (fixes Python urllib / CLI AAAA timeout stalls)'
    try {
        $newVal = 0x20
        if ($null -ne $disabledComp) { $newVal = ([int]$disabledComp -bor 0x20) }
        if (-not (Test-Path -LiteralPath $tcpip6Key)) { New-Item -Path $tcpip6Key -Force | Out-Null }
        New-ItemProperty -Path $tcpip6Key -Name 'DisabledComponents' -Value $newVal -PropertyType DWord -Force | Out-Null
        netsh interface ipv6 set prefixpolicy ::ffff:0:0/96 50 4 | Out-Null
        Write-Host '    ::ffff:0:0/96 precedence=50 (> ::/0=40), DisabledComponents|=0x20'
    }
    catch {
        Write-Host ('    IPv4 precedence warning: ' + $_.Exception.Message) -ForegroundColor Yellow
    }
}

# ------------------------------------------------------------------ 5. LLMNR / NetBIOS / mDNS / SMHNR
if (-not $SkipLlmnrNetbios) {
    Write-Step 'disabling LLMNR, mDNS and NetBIOS name resolution'
    if (-not (Test-Path -LiteralPath $policyKey)) { New-Item -Path $policyKey -Force | Out-Null }
    New-ItemProperty -Path $policyKey -Name 'EnableMulticast' -Value 0 -PropertyType DWord -Force | Out-Null
    if (Test-Path -LiteralPath $dnscacheParamKey) {
        New-ItemProperty -Path $dnscacheParamKey -Name 'EnableMDNS' -Value 0 -PropertyType DWord -Force | Out-Null
    }
    foreach ($a in $physical) {
        if (-not $a.InterfaceGuid) { continue }
        $nbKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\Tcpip_' + $a.InterfaceGuid
        if (Test-Path -LiteralPath $nbKey) {
            New-ItemProperty -Path $nbKey -Name 'NetbiosOptions' -Value 2 -PropertyType DWord -Force | Out-Null
        }
    }
}

if (-not $SkipSmhnr) {
    Write-Step 'disabling Windows Smart Multi-Homed Name Resolution (SMHNR)'
    if (-not (Test-Path -LiteralPath $policyKey)) { New-Item -Path $policyKey -Force | Out-Null }
    New-ItemProperty -Path $policyKey -Name 'DisableSmartNameResolution' -Value 1 -PropertyType DWord -Force | Out-Null
    if (Test-Path -LiteralPath $dnscacheParamKey) {
        New-ItemProperty -Path $dnscacheParamKey -Name 'DisableSmartNameResolution' -Value 1 -PropertyType DWord -Force | Out-Null
    }
}

# ------------------------------------------------------------------ 6. Domestic NTP (for VLESS+REALITY clock accuracy)
if (-not $SkipNtp) {
    Write-Step 'checking Windows NTP peer list (prevents VLESS+REALITY clock-skew deadlock when TUN is off)'
    try {
        $curNtp = [string]$ntpOrig
        # A peer list counts as healthy only if it names a known-working domestic peer.
        # www.time.ac.cn no longer answers NTP (0x800705B4 timeout), so a list that still
        # carries it is migrated even when it also contains a working peer.
        if ($curNtp -match '(?i)(aliyun|tencent|ntsc\.ac\.cn|203\.107\.6\.88)' -and $curNtp -notmatch '(?i)www\.time\.ac\.cn') {
            Write-Host ('    NTP already domestic-capable: ' + $curNtp)
        }
        else {
            $newNtp = 'ntp.aliyun.com,0x9 ntp.tencent.com,0x9 ntp.ntsc.ac.cn,0x9'
            New-ItemProperty -Path $w32TimeKey -Name 'NtpServer' -Value $newNtp -PropertyType String -Force | Out-Null
            $w32svc = Get-Service -Name w32time -ErrorAction SilentlyContinue
            if ($w32svc -and $w32svc.Status -eq 'Running') {
                w32tm /config /update 2>$null | Out-Null
                w32tm /resync /nowait 2>$null | Out-Null
            }
            Write-Host ('    NTP updated: ' + $newNtp)
        }
    }
    catch {
        Write-Host ('    NTP check warning: ' + $_.Exception.Message) -ForegroundColor Yellow
    }
}

# ------------------------------------------------------------------ 6.5 Chromium WebRTC & Chrome DNS/prefetch privacy shield
if (-not $SkipWebRtcPolicy) {
    Write-Step 'hardening Chromium WebRTC enterprise policy (disable_non_proxied_udp)'
    try {
        $wrtcChanged = Set-GuardBrowserWebRtcPolicy -Root $Root
        if (@($wrtcChanged).Count -gt 0) {
            foreach ($c in @($wrtcChanged)) { Write-Host ('    ' + $c) }
        }
        else {
            Write-Host ('    Chrome ' + $GuardBrowserPolicy.ChromeWebRtcName + ' = ' + $GuardBrowserPolicy.WebRtcValue)
            Write-Host ('    Edge   ' + $GuardBrowserPolicy.EdgeWebRtcName + ' = ' + $GuardBrowserPolicy.WebRtcValue)
        }
        foreach ($conf in @(Get-GuardBrowserPolicyConflict)) {
            Write-Host ('    CONFLICT (read-only, not modified): ' + $conf.Key + ' ' + $conf.Name + ' = ' + $conf.Detail) -ForegroundColor Yellow
        }
    }
    catch {
        Write-Host ('    WebRTC policy warning: ' + $_.Exception.Message) -ForegroundColor Yellow
    }
}

Write-Step 'hardening Chrome network prediction & built-in async DNS client policy'
try {
    $cpChanged = @(Set-GuardChromePrivacyPolicy -Root $Root)
    if ($cpChanged.Count -gt 0) {
        foreach ($c in $cpChanged) { Write-Host ('    ' + $c) }
    }
    else {
        Write-Host ('    Chrome ' + $GuardBrowserPolicy.ChromeNetworkPredictionName + ' = ' + $GuardBrowserPolicy.ChromeNetworkPredictionValue)
        Write-Host ('    Chrome ' + $GuardBrowserPolicy.ChromeBuiltInDnsName + ' = ' + $GuardBrowserPolicy.ChromeBuiltInDnsValue)
    }
}
catch {
    Write-Host ('    Chrome privacy policy warning: ' + $_.Exception.Message) -ForegroundColor Yellow
}

# ------------------------------------------------------------------ 7. flush + verify
Write-Step 'flushing resolver cache and verifying'
Clear-DnsClientCache -ErrorAction SilentlyContinue
ipconfig /flushdns | Out-Null

Write-Host ''
Write-Host '--- verification ---' -ForegroundColor Cyan
Get-DnsClientServerAddress -AddressFamily IPv4 | Select-Object InterfaceAlias, ServerAddresses | Format-Table -AutoSize

$probeHost = if ($tunUp) { 'www.google.com' } else { 'www.baidu.com' }
$ok = $false
try {
    $r = Resolve-DnsName -Name $probeHost -Type A -ErrorAction Stop | Where-Object { $_.IPAddress }
    if ($r) {
        $ok = $true
        Write-Host ('DNS resolution works: ' + $probeHost + ' -> ' + (($r.IPAddress) -join ', ')) -ForegroundColor Green
    }
}
catch {
    Write-Host ('DNS resolution FAILED for ' + $probeHost + ': ' + $_.Exception.Message) -ForegroundColor Red
}

Write-Host ''
if ($ok) { Write-Host 'STEP 1 OK. Next: 02-killswitch.ps1' -ForegroundColor Green }
else { Write-Host 'STEP 1 finished with DNS warning. Check connectivity/TUN, then proceed to 02-killswitch.ps1.' -ForegroundColor Yellow }
Write-Host ('Backup for rollback: ' + $BackupFile) -ForegroundColor DarkGray
