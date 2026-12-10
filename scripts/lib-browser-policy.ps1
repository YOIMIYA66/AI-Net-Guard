# AI-Net-Guard v5.9.11 - single definition of every Chrome / Microsoft Edge enterprise
# policy this project manages, plus backup-schema migration and read-only state reporting.
# Pure ASCII. Dot-sourced by 01-dns-hardening, 02-killswitch, 03-verify, 07-mode,
# 09-rollback, 12-regression, 14-apply-policy and verify-leak-test.
#
# Why one file: the WebRTC policy name was hard-coded in eight scripts, and the name it
# used (WebRtcIPHandlingPolicy) is not a Chromium policy at all - it does not exist in
# Chrome 158 or Edge 158, so every write surfaced as an unknown policy in chrome://policy
# and edge://policy while providing no WebRTC protection.

$GuardBrowserPolicy = @{
    SchemaVersion          = 2
    ChromeKey              = 'HKLM:\SOFTWARE\Policies\Google\Chrome'
    EdgeKey                = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
    # HKCU is never written by this project; it is scanned read-only for conflicts.
    ChromeUserKey          = 'HKCU:\SOFTWARE\Policies\Google\Chrome'
    EdgeUserKey            = 'HKCU:\SOFTWARE\Policies\Microsoft\Edge'
    ChromeWebRtcName       = 'WebRtcIPHandling'
    EdgeWebRtcName         = 'WebRtcLocalhostIpHandling'
    # Written by AI-Net-Guard <= v5.9.10; unknown to both browsers, so it is removed on
    # every apply and is never restored from a backup, no matter what the backup says.
    LegacyWebRtcName       = 'WebRtcIPHandlingPolicy'
    WebRtcValue            = 'disable_non_proxied_udp'
    ConflictUrlName              = 'WebRtcIPHandlingUrl'
    ConflictLocalIpsSubkey       = 'WebRtcLocalIpsAllowedUrls'
    AtomicGroupsName             = 'PolicyAtomicGroupsEnabled'
    ChromeNetworkPredictionName  = 'NetworkPredictionOptions'
    ChromeNetworkPredictionValue = 2
    ChromeBuiltInDnsName         = 'BuiltInDnsClientEnabled'
    ChromeBuiltInDnsValue        = 0
}

function Get-GuardBrowserPolicySchemaVersion {
    return [int]$GuardBrowserPolicy.SchemaVersion
}

function Get-GuardBrowserPolicyValue {
    param([string]$Key, [string]$Name)
    if (-not $Key -or -not $Name) { return $null }
    $item = Get-Item -LiteralPath $Key -ErrorAction SilentlyContinue
    if (-not $item) { return $null }
    # GetValueNames() distinguishes "value never existed" from "value exists and is empty",
    # which the backup migration has to tell apart.
    if (@($item.GetValueNames()) -notcontains $Name) { return $null }
    return [pscustomobject]@{
        Key     = $Key
        Name    = $Name
        Value   = $item.GetValue($Name)
        Kind    = [string]$item.GetValueKind($Name)
    }
}

function Get-GuardBrowserWebRtcTargets {
    return @(
        [pscustomobject]@{ Browser = 'Chrome'; Key = $GuardBrowserPolicy.ChromeKey; Name = $GuardBrowserPolicy.ChromeWebRtcName }
        [pscustomobject]@{ Browser = 'Edge';   Key = $GuardBrowserPolicy.EdgeKey;   Name = $GuardBrowserPolicy.EdgeWebRtcName }
    )
}

function Get-GuardChromePrivacyTargets {
    return @(
        [pscustomobject]@{
            Browser      = 'Chrome'
            Key          = $GuardBrowserPolicy.ChromeKey
            Name         = $GuardBrowserPolicy.ChromeNetworkPredictionName
            Value        = [int]$GuardBrowserPolicy.ChromeNetworkPredictionValue
            PropertyType = 'DWord'
        }
        [pscustomobject]@{
            Browser      = 'Chrome'
            Key          = $GuardBrowserPolicy.ChromeKey
            Name         = $GuardBrowserPolicy.ChromeBuiltInDnsName
            Value        = [int]$GuardBrowserPolicy.ChromeBuiltInDnsValue
            PropertyType = 'DWord'
        }
    )
}

# ------------------------------------------------------------------ provenance
function Get-GuardBrowserPolicyStatePath {
    param([string]$Root)
    if (-not $Root) { return $null }
    return (Join-Path (Join-Path $Root 'backup') 'browser-policy-state.json')
}

function Get-GuardBrowserPolicyState {
    param([string]$Root)
    $p = Get-GuardBrowserPolicyStatePath -Root $Root
    if (-not $p -or -not (Test-Path -LiteralPath $p)) { return @() }
    try {
        $o = Get-Content -LiteralPath $p -Raw -Encoding UTF8 | ConvertFrom-Json
    } catch { return @() }
    if (-not $o -or -not $o.Entries) { return @() }
    return @($o.Entries)
}

function Save-GuardBrowserPolicyState {
    param([string]$Root, [array]$Entries)
    $p = Get-GuardBrowserPolicyStatePath -Root $Root
    if (-not $p) { return }
    $dir = Split-Path -Parent $p
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $doc = [pscustomobject]@{
        SchemaVersion = Get-GuardBrowserPolicySchemaVersion
        Updated       = (Get-Date).ToString('o')
        Entries       = @($Entries)
    }
    $doc | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $p -Encoding UTF8
}

# Four mutually exclusive pre-states for one managed policy value.
#   FieldMissing   - the value name does not exist under the key
#   Empty          - the value name exists but holds an empty string
#   UserSet        - a value exists that this project cannot attribute to itself
#   ProjectCreated - a value exists and matches what this project last wrote
function Get-GuardBrowserPolicyProvenance {
    param([string]$Key, [string]$Name, [array]$StateEntries = @())
    $cur = Get-GuardBrowserPolicyValue -Key $Key -Name $Name
    if (-not $cur) {
        return [pscustomobject]@{ Key = $Key; Name = $Name; State = 'FieldMissing'; Value = $null; Kind = $null; Origin = 'none' }
    }
    $val = [string]$cur.Value
    if ($val -eq '') {
        return [pscustomobject]@{ Key = $Key; Name = $Name; State = 'Empty'; Value = ''; Kind = $cur.Kind; Origin = 'registry' }
    }
    $mine = $false
    foreach ($e in @($StateEntries)) {
        if ($e -and $e.Key -eq $Key -and $e.Name -eq $Name -and [string]$e.Value -eq $val) { $mine = $true; break }
    }
    return [pscustomobject]@{
        Key    = $Key
        Name   = $Name
        State  = $(if ($mine) { 'ProjectCreated' } else { 'UserSet' })
        Value  = $val
        Kind   = $cur.Kind
        Origin = $(if ($mine) { 'ai-net-guard' } else { 'registry' })
    }
}

function New-GuardBrowserPolicyBackupEntries {
    param([string]$Root)
    $state = Get-GuardBrowserPolicyState -Root $Root
    $entries = @()
    foreach ($t in (Get-GuardBrowserWebRtcTargets)) {
        $p = Get-GuardBrowserPolicyProvenance -Key $t.Key -Name $t.Name -StateEntries $state
        $entries += [pscustomobject]@{
            Browser = $t.Browser
            Key     = $t.Key
            Name    = $t.Name
            State   = $p.State
            Value   = $p.Value
            Kind    = $p.Kind
        }
    }
    return $entries
}

# ------------------------------------------------------------------ legacy backup migration
function ConvertTo-GuardBrowserPolicyPlan {
    param($BackupObject)

    $plan = @()
    $legacyIgnored = @()

    if ($BackupObject -and $BackupObject.PSObject.Properties.Name -contains 'BrowserPolicy' -and $BackupObject.BrowserPolicy) {
        foreach ($e in @($BackupObject.BrowserPolicy)) {
            if (-not $e) { continue }
            $restore = ($e.State -eq 'UserSet')
            $plan += [pscustomobject]@{
                Key           = [string]$e.Key
                Name          = [string]$e.Name
                State         = [string]$e.State
                Value         = [string]$e.Value
                RestoreAction = $(if ($restore) { 'Restore' } else { 'Remove' })
                Source        = 'schema-v2'
                Note          = ''
            }
        }
    }
    else {
        # Pre-v5.9.11 backups only know the two legacy WebRTC field names plus the Edge
        # localhost name. Chrome's real policy name (WebRtcIPHandling) was never captured,
        # so it is reported as FieldMissing rather than guessed.
        $hasEdgeLocalhost = ($BackupObject -and $BackupObject.PSObject.Properties.Name -contains 'EdgeWebRtcLocalhost')
        $edgeLocalhostVal = $(if ($hasEdgeLocalhost) { $BackupObject.EdgeWebRtcLocalhost } else { $null })

        $plan += [pscustomobject]@{
            Key           = $GuardBrowserPolicy.ChromeKey
            Name          = $GuardBrowserPolicy.ChromeWebRtcName
            State         = 'FieldMissing'
            Value         = $null
            RestoreAction = 'Remove'
            Source        = 'legacy-v5.7'
            Note          = 'legacy backup never recorded WebRtcIPHandling; snapshot is taken before removal'
        }

        if (-not $hasEdgeLocalhost) {
            $edgeState = 'FieldMissing'
            $edgeVal = $null
        }
        elseif ($null -eq $edgeLocalhostVal -or [string]$edgeLocalhostVal -eq '') {
            $edgeState = 'Empty'
            $edgeVal = ''
        }
        else {
            $edgeState = 'UserSet'
            $edgeVal = [string]$edgeLocalhostVal
        }
        $plan += [pscustomobject]@{
            Key           = $GuardBrowserPolicy.EdgeKey
            Name          = $GuardBrowserPolicy.EdgeWebRtcName
            State         = $edgeState
            Value         = $edgeVal
            RestoreAction = $(if ($edgeState -eq 'UserSet') { 'Restore' } else { 'Remove' })
            Source        = 'legacy-v5.7'
            Note          = 'legacy backups cannot prove user vs project authorship; value preserved when non-empty'
        }
    }

    foreach ($legacyField in @('ChromeWebRtcPolicy', 'EdgeWebRtcPolicy')) {
        if ($BackupObject -and $BackupObject.PSObject.Properties.Name -contains $legacyField) {
            $legacyIgnored += [pscustomobject]@{
                Field = $legacyField
                Value = $(if ($null -eq $BackupObject.$legacyField) { $null } else { [string]$BackupObject.$legacyField })
            }
        }
    }

    return [pscustomobject]@{ Plan = @($plan); LegacyIgnored = @($legacyIgnored) }
}

# ------------------------------------------------------------------ snapshot (never destroys state)
function Save-GuardBrowserPolicySnapshot {
    param([string]$Root, [string]$Reason = 'pre-change')
    $backupDir = Join-Path $Root 'backup'
    if (-not (Test-Path -LiteralPath $backupDir)) { New-Item -ItemType Directory -Path $backupDir -Force | Out-Null }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $path = Join-Path $backupDir ('browser-policy-' + $stamp + '.json')

    $rows = @()
    foreach ($k in @($GuardBrowserPolicy.ChromeKey, $GuardBrowserPolicy.EdgeKey, $GuardBrowserPolicy.ChromeUserKey, $GuardBrowserPolicy.EdgeUserKey)) {
        $item = Get-Item -LiteralPath $k -ErrorAction SilentlyContinue
        if (-not $item) { continue }
        foreach ($vn in @($item.GetValueNames())) {
            $rows += [pscustomobject]@{
                Key   = $k
                Name  = $vn
                Value = [string]$item.GetValue($vn)
                Kind  = [string]$item.GetValueKind($vn)
            }
        }
        foreach ($sub in @($item.GetSubKeyNames())) {
            $sk = Join-Path $k $sub
            $sitem = Get-Item -LiteralPath $sk -ErrorAction SilentlyContinue
            if (-not $sitem) { continue }
            foreach ($vn in @($sitem.GetValueNames())) {
                $rows += [pscustomobject]@{
                    Key   = $sk
                    Name  = $vn
                    Value = [string]$sitem.GetValue($vn)
                    Kind  = [string]$sitem.GetValueKind($vn)
                }
            }
        }
    }

    $doc = [pscustomobject]@{
        SchemaVersion = Get-GuardBrowserPolicySchemaVersion
        Created       = (Get-Date).ToString('o')
        Reason        = $Reason
        Values        = @($rows)
    }
    $doc | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $path -Encoding UTF8
    return $path
}

# ------------------------------------------------------------------ apply / remove
function Update-GuardBrowserPolicyStateScoped {
    param(
        [string]$Root,
        [array]$ScopeTargets,
        [array]$NewEntries = @()
    )
    if (-not $Root) { return }
    $existing = @(Get-GuardBrowserPolicyState -Root $Root)
    $kept = @()
    foreach ($e in $existing) {
        if (-not $e) { continue }
        $inScope = $false
        foreach ($st in @($ScopeTargets)) {
            if ($st -and $e.Key -eq $st.Key -and $e.Name -eq $st.Name) { $inScope = $true; break }
        }
        if (-not $inScope) { $kept += $e }
    }
    $merged = @($kept) + @($NewEntries)
    Save-GuardBrowserPolicyState -Root $Root -Entries $merged
}

function New-GuardChromePrivacyBackupEntries {
    param([string]$Root)
    $state = Get-GuardBrowserPolicyState -Root $Root
    $entries = @()
    foreach ($t in (Get-GuardChromePrivacyTargets)) {
        $p = Get-GuardBrowserPolicyProvenance -Key $t.Key -Name $t.Name -StateEntries $state
        $entries += [pscustomobject]@{
            Browser = $t.Browser
            Key     = $t.Key
            Name    = $t.Name
            State   = $p.State
            Value   = $p.Value
            Kind    = $p.Kind
        }
    }
    return $entries
}

function Set-GuardChromePrivacyPolicy {
    param([string]$Root = '', [switch]$NoStateUpdate)
    $targets = @(Get-GuardChromePrivacyTargets)
    $changed = @()
    $written = @()
    foreach ($t in $targets) {
        if (-not (Test-Path -LiteralPath $t.Key)) { New-Item -Path $t.Key -Force | Out-Null }
        $cur = Get-GuardBrowserPolicyValue -Key $t.Key -Name $t.Name
        if (-not $cur -or ([string]$cur.Value -ne [string]$t.Value) -or ($cur.Kind -ne $t.PropertyType)) {
            New-ItemProperty -Path $t.Key -Name $t.Name -Value ([int]$t.Value) -PropertyType DWord -Force | Out-Null
            $changed += ($t.Browser + ':' + $t.Name + '=' + $t.Value)
        }
        $written += [pscustomobject]@{
            Key       = $t.Key
            Name      = $t.Name
            Value     = [string]$t.Value
            WrittenAt = (Get-Date).ToString('o')
            WrittenBy = 'AI-Net-Guard'
        }
    }
    if ($Root -and -not $NoStateUpdate) {
        Update-GuardBrowserPolicyStateScoped -Root $Root -ScopeTargets $targets -NewEntries $written
    }
    return $changed
}

function Remove-GuardChromePrivacyPolicy {
    param([string]$Root = '', $BackupObject = $null)
    $targets = @(Get-GuardChromePrivacyTargets)
    $changed = @()

    if ($Root) {
        try { Save-GuardBrowserPolicySnapshot -Root $Root -Reason 'before-chrome-privacy-policy-removal' | Out-Null } catch { }
    }

    $backupMap = @{}
    if ($BackupObject -and $BackupObject.PSObject.Properties.Name -contains 'ChromePrivacyPolicy' -and $BackupObject.ChromePrivacyPolicy) {
        foreach ($be in @($BackupObject.ChromePrivacyPolicy)) {
            if ($be -and $be.Key -and $be.Name) {
                $backupMap[($be.Key + '|' + $be.Name)] = $be
            }
        }
    }

    $state = if ($Root) { @(Get-GuardBrowserPolicyState -Root $Root) } else { @() }
    foreach ($t in $targets) {
        $mapKey = $t.Key + '|' + $t.Name
        $cur = Get-GuardBrowserPolicyValue -Key $t.Key -Name $t.Name
        if ($backupMap.ContainsKey($mapKey)) {
            $be = $backupMap[$mapKey]
            if ($be.State -eq 'UserSet' -and $null -ne $be.Value -and ([string]$be.Value -ne '')) {
                if (-not (Test-Path -LiteralPath $t.Key)) { New-Item -Path $t.Key -Force | Out-Null }
                $intVal = 0
                if ([int]::TryParse([string]$be.Value, [ref]$intVal)) {
                    New-ItemProperty -Path $t.Key -Name $t.Name -Value $intVal -PropertyType DWord -Force | Out-Null
                    $changed += ('restored ' + $t.Key + ' ' + $t.Name + '=' + $intVal)
                }
            }
            elseif ($cur) {
                Remove-ItemProperty -Path $t.Key -Name $t.Name -ErrorAction SilentlyContinue
                $changed += ('removed ' + $t.Key + ' ' + $t.Name)
            }
        }
        else {
            # Legacy backup without ChromePrivacyPolicy: only remove if provenance matches project-written state
            $prov = Get-GuardBrowserPolicyProvenance -Key $t.Key -Name $t.Name -StateEntries $state
            if ($cur -and $prov.State -eq 'ProjectCreated') {
                Remove-ItemProperty -Path $t.Key -Name $t.Name -ErrorAction SilentlyContinue
                $changed += ('removed ' + $t.Key + ' ' + $t.Name)
            }
        }
    }

    if ($Root) {
        Update-GuardBrowserPolicyStateScoped -Root $Root -ScopeTargets $targets -NewEntries @()
    }
    return [pscustomobject]@{ Changed = @($changed) }
}

function Set-GuardBrowserWebRtcPolicy {
    param([string]$Root = '', [switch]$NoStateUpdate)
    $targets = @(Get-GuardBrowserWebRtcTargets)
    $changed = @()
    $written = @()
    foreach ($t in $targets) {
        if (-not (Test-Path -LiteralPath $t.Key)) { New-Item -Path $t.Key -Force | Out-Null }
        $cur = Get-GuardBrowserPolicyValue -Key $t.Key -Name $t.Name
        if (-not $cur -or [string]$cur.Value -ne $GuardBrowserPolicy.WebRtcValue) {
            New-ItemProperty -Path $t.Key -Name $t.Name -Value $GuardBrowserPolicy.WebRtcValue -PropertyType String -Force | Out-Null
            $changed += ($t.Browser + ':' + $t.Name)
        }
        $written += [pscustomobject]@{
            Key       = $t.Key
            Name      = $t.Name
            Value     = $GuardBrowserPolicy.WebRtcValue
            WrittenAt = (Get-Date).ToString('o')
            WrittenBy = 'AI-Net-Guard'
        }
        $legacy = Get-GuardBrowserPolicyValue -Key $t.Key -Name $GuardBrowserPolicy.LegacyWebRtcName
        if ($legacy) {
            Remove-ItemProperty -Path $t.Key -Name $GuardBrowserPolicy.LegacyWebRtcName -ErrorAction SilentlyContinue
            $changed += ($t.Browser + ':removed-unknown-' + $GuardBrowserPolicy.LegacyWebRtcName)
        }
    }
    if ($Root -and -not $NoStateUpdate) {
        Update-GuardBrowserPolicyStateScoped -Root $Root -ScopeTargets $targets -NewEntries $written
    }
    return $changed
}

function Remove-GuardBrowserWebRtcPolicy {
    param([string]$Root = '', $BackupObject = $null)
    $plan = ConvertTo-GuardBrowserPolicyPlan -BackupObject $BackupObject
    $changed = @()

    # Snapshot before any removal: a legacy backup cannot prove who owned a value, so the
    # pre-change registry state is preserved in its own file instead of being destroyed.
    if ($Root) {
        try { Save-GuardBrowserPolicySnapshot -Root $Root -Reason 'before-webrtc-policy-removal' | Out-Null } catch { }
    }

    foreach ($p in @($plan.Plan)) {
        $exists = Get-GuardBrowserPolicyValue -Key $p.Key -Name $p.Name
        if ($p.RestoreAction -eq 'Restore' -and $p.Value) {
            if (-not (Test-Path -LiteralPath $p.Key)) { New-Item -Path $p.Key -Force | Out-Null }
            New-ItemProperty -Path $p.Key -Name $p.Name -Value $p.Value -PropertyType String -Force | Out-Null
            $changed += ('restored ' + $p.Key + ' ' + $p.Name + '=' + $p.Value)
        }
        elseif ($exists) {
            Remove-ItemProperty -Path $p.Key -Name $p.Name -ErrorAction SilentlyContinue
            $changed += ('removed ' + $p.Key + ' ' + $p.Name)
        }
    }

    # The unknown legacy name is never restored, whatever a historical backup contains.
    foreach ($k in @($GuardBrowserPolicy.ChromeKey, $GuardBrowserPolicy.EdgeKey)) {
        $legacy = Get-GuardBrowserPolicyValue -Key $k -Name $GuardBrowserPolicy.LegacyWebRtcName
        if ($legacy) {
            Remove-ItemProperty -Path $k -Name $GuardBrowserPolicy.LegacyWebRtcName -ErrorAction SilentlyContinue
            $changed += ('removed-unknown ' + $k + ' ' + $GuardBrowserPolicy.LegacyWebRtcName)
        }
    }

    if ($Root) {
        Update-GuardBrowserPolicyStateScoped -Root $Root -ScopeTargets @(Get-GuardBrowserWebRtcTargets) -NewEntries @()
    }
    return [pscustomobject]@{ Changed = @($changed); Plan = $plan.Plan; LegacyIgnored = $plan.LegacyIgnored }
}

# ------------------------------------------------------------------ read-only conflict detection
function Get-GuardBrowserPolicyConflict {
    $rows = @()
    $keys = @($GuardBrowserPolicy.ChromeKey, $GuardBrowserPolicy.ChromeUserKey, $GuardBrowserPolicy.EdgeKey, $GuardBrowserPolicy.EdgeUserKey)
    foreach ($k in $keys) {
        $v = Get-GuardBrowserPolicyValue -Key $k -Name $GuardBrowserPolicy.ConflictUrlName
        if ($v) {
            $rows += [pscustomobject]@{
                Key    = $k
                Name   = $GuardBrowserPolicy.ConflictUrlName
                Kind   = 'Value'
                Detail = [string]$v.Value
                Effect = 'overrides WebRtcIPHandling only for origins matching the listed URL patterns; non-matching origins still use WebRtcIPHandling'
            }
        }
        $sub = Join-Path $k $GuardBrowserPolicy.ConflictLocalIpsSubkey
        if (Test-Path -LiteralPath $sub) {
            $sitem = Get-Item -LiteralPath $sub -ErrorAction SilentlyContinue
            $urls = @()
            if ($sitem) { $urls = @($sitem.GetValueNames()) }
            $rows += [pscustomobject]@{
                Key    = $k
                Name   = $GuardBrowserPolicy.ConflictLocalIpsSubkey
                Kind   = 'Subkey'
                Detail = ($(if ($urls.Count -gt 0) { $urls -join ', ' } else { '(empty subkey)' }))
                Effect = 'exposes local IPs in WebRTC ICE candidates for the listed origins; documented as weakening local IP protection'
            }
        }
    }
    return @($rows)
}

function Get-GuardAtomicGroupsState {
    # Reported verbatim from the registry. The unset default is not documented in the
    # Chrome policy reference, so no behaviour is inferred from an absent value.
    $c = Get-GuardBrowserPolicyValue -Key $GuardBrowserPolicy.ChromeKey -Name $GuardBrowserPolicy.AtomicGroupsName
    $cu = Get-GuardBrowserPolicyValue -Key $GuardBrowserPolicy.ChromeUserKey -Name $GuardBrowserPolicy.AtomicGroupsName
    $e = Get-GuardBrowserPolicyValue -Key $GuardBrowserPolicy.EdgeKey -Name $GuardBrowserPolicy.AtomicGroupsName
    return [pscustomobject]@{
        ChromeMachine = $(if ($c) { [string]$c.Value } else { $null })
        ChromeUser    = $(if ($cu) { [string]$cu.Value } else { $null })
        EdgeMachine   = $(if ($e) { [string]$e.Value } else { $null })
    }
}

# ------------------------------------------------------------------ Edge profile applicability
function Get-GuardEdgeProfileApplicability {
    # Microsoft documents WebRtcLocalhostIpHandling (and WebRtcIPHandlingUrl) as
    # "Applies to a profile that is signed in with a Microsoft account: No". A profile
    # with a user_name and no hosted_domain is a personal Microsoft account.
    $ud = Join-Path $env:LOCALAPPDATA 'Microsoft\Edge\User Data'
    $result = [pscustomobject]@{
        UserDataPath = $ud
        Profiles     = @()
        Applicability = 'Unknown'
        Detail       = ''
    }
    if (-not (Test-Path -LiteralPath $ud)) {
        $result.Detail = 'Edge User Data directory not found; applicability cannot be determined'
        return $result
    }

    $profiles = @()
    $localState = Join-Path $ud 'Local State'
    if (Test-Path -LiteralPath $localState) {
        try {
            $ls = Get-Content -LiteralPath $localState -Raw -Encoding UTF8 | ConvertFrom-Json
            $cache = $ls.profile.info_cache
            if ($cache) {
                foreach ($prop in $cache.PSObject.Properties) {
                    $info = $prop.Value
                    $userName = [string]$info.user_name
                    $hosted = [string]$info.hosted_domain
                    $kind = 'NotSignedIn'
                    if ($userName) { $kind = $(if ($hosted) { 'EntraSignedIn' } else { 'MsaSignedIn' }) }
                    $profiles += [pscustomobject]@{
                        Profile      = [string]$prop.Name
                        UserName     = $userName
                        HostedDomain = $hosted
                        AccountKind  = $kind
                    }
                }
            }
        } catch { }
    }

    if ($profiles.Count -eq 0) {
        foreach ($dir in @(Get-ChildItem -LiteralPath $ud -Directory -ErrorAction SilentlyContinue)) {
            if ($dir.Name -ne 'Default' -and $dir.Name -notmatch '^Profile \d+$') { continue }
            $pref = Join-Path $dir.FullName 'Preferences'
            if (-not (Test-Path -LiteralPath $pref)) { continue }
            try {
                $pj = Get-Content -LiteralPath $pref -Raw -Encoding UTF8 | ConvertFrom-Json
                $ai = @($pj.account_info)
                if ($ai.Count -eq 0) {
                    $profiles += [pscustomobject]@{ Profile = $dir.Name; UserName = ''; HostedDomain = ''; AccountKind = 'NotSignedIn' }
                    continue
                }
                foreach ($a in $ai) {
                    $userName = [string]$a.user_name
                    $hosted = [string]$a.hosted_domain
                    $kind = 'NotSignedIn'
                    if ($userName) { $kind = $(if ($hosted) { 'EntraSignedIn' } else { 'MsaSignedIn' }) }
                    $profiles += [pscustomobject]@{ Profile = $dir.Name; UserName = $userName; HostedDomain = $hosted; AccountKind = $kind }
                }
            } catch { }
        }
    }

    $result.Profiles = @($profiles)
    if ($profiles.Count -eq 0) {
        $result.Applicability = 'Unknown'
        $result.Detail = 'no Edge profile metadata readable; applicability cannot be determined'
        return $result
    }
    $msa = @($profiles | Where-Object { $_.AccountKind -eq 'MsaSignedIn' })
    if ($msa.Count -gt 0) {
        $result.Applicability = 'NotApplicableForMsaProfile'
        $result.Detail = ('Microsoft account profile(s): ' + (($msa | ForEach-Object { $_.Profile }) -join ', ') +
            ' - WebRtcLocalhostIpHandling is not applied to a profile signed in with a Microsoft account')
    }
    else {
        $result.Applicability = 'Applies'
        $result.Detail = 'no Microsoft-account profile detected'
    }
    return $result
}

# ------------------------------------------------------------------ four-state report
function Get-GuardBrowserWebRtcStatus {
    param([string]$Root = '', [Nullable[bool]]$LeakTestPassed = $null)

    $edgeApp = Get-GuardEdgeProfileApplicability
    $rows = @()
    foreach ($t in (Get-GuardBrowserWebRtcTargets)) {
        $cur = Get-GuardBrowserPolicyValue -Key $t.Key -Name $t.Name
        $configured = ($cur -and [string]$cur.Value -eq $GuardBrowserPolicy.WebRtcValue)
        $legacy = Get-GuardBrowserPolicyValue -Key $t.Key -Name $GuardBrowserPolicy.LegacyWebRtcName

        $applicability = 'Applies'
        $applicabilityNote = ''
        if ($t.Browser -eq 'Edge') {
            $applicability = $edgeApp.Applicability
            $applicabilityNote = $edgeApp.Detail
        }

        # Registry configuration alone never proves the browser honoured the policy; only
        # chrome://policy / edge://policy or a real leak test can show that.
        $effective = 'Unverified'
        if ($applicability -eq 'NotApplicableForMsaProfile') { $effective = 'NotApplied' }
        elseif (-not $configured) { $effective = 'No' }

        $rows += [pscustomobject]@{
            Browser          = $t.Browser
            Key              = $t.Key
            PolicyName       = $t.Name
            Configured       = [bool]$configured
            ConfiguredValue  = $(if ($cur) { [string]$cur.Value } else { $null })
            ValueKind        = $(if ($cur) { $cur.Kind } else { $null })
            LegacyPresent    = [bool]$legacy
            Applicability    = $applicability
            ApplicabilityNote = $applicabilityNote
            BrowserEffective = $effective
            LeakTestPassed   = $LeakTestPassed
        }
    }
    return [pscustomobject]@{
        Rows      = @($rows)
        Conflicts = @(Get-GuardBrowserPolicyConflict)
        Atomic    = (Get-GuardAtomicGroupsState)
        Edge      = $edgeApp
    }
}

function Format-GuardBrowserWebRtcStatus {
    param($Status)
    $lines = @()
    foreach ($r in @($Status.Rows)) {
        $cfg = $(if ($r.Configured) { 'configured=' + $r.ConfiguredValue } else { 'NOT configured' })
        $eff = $(if ($r.BrowserEffective -eq 'NotApplied') { 'not applied to this profile' } else { 'browser effect unverified' })
        $leak = $(if ($null -eq $r.LeakTestPassed) { 'leak test not run' } elseif ($r.LeakTestPassed) { 'leak test passed' } else { 'leak test FAILED' })
        $line = ('  {0,-6} {1} ({2}) | {3} | {4} | {5}' -f $r.Browser, $r.PolicyName, $cfg, $eff, $r.Applicability, $leak)
        if ($r.LegacyPresent) {
            $line += ' | UNKNOWN legacy value ' + $GuardBrowserPolicy.LegacyWebRtcName + ' still present'
        }
        $lines += $line
    }
    foreach ($c in @($Status.Conflicts)) {
        $lines += ('  CONFLICT ' + $c.Key + ' ' + $c.Name + ' (' + $c.Kind + '): ' + $c.Detail)
        $lines += ('           effect: ' + $c.Effect)
    }
    $a = $Status.Atomic
    $lines += ('  PolicyAtomicGroupsEnabled: ChromeHKLM=' + $(if ($null -eq $a.ChromeMachine) { 'unset' } else { $a.ChromeMachine }) +
        ' ChromeHKCU=' + $(if ($null -eq $a.ChromeUser) { 'unset' } else { $a.ChromeUser }) +
        ' EdgeHKLM=' + $(if ($null -eq $a.EdgeMachine) { 'unset' } else { $a.EdgeMachine }) +
        ' (unset default is not documented; no behaviour is inferred from it)')
    return $lines
}
