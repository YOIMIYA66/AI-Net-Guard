# AI-Net-Guard v5.10.2 - shared recovery, baseline integrity, adapter GUID matching,
# scoped system proxy management, commit orchestration, and rescue engine helpers.
# Pure ASCII script. Compatible with Windows PowerShell 5.1 and PowerShell 7.x.

$script:GuardRecoveryVersion = '5.10.2'
$script:GuardBaselineSchemaVersion = 2

function Write-GuardUtf8NoBomAtomic {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Content
    )
    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $tmp = $Path + '.tmp.' + $PID + '.' + ([guid]::NewGuid().ToString('N').Substring(0, 6))
    try {
        [System.IO.File]::WriteAllText($tmp, $Content, $utf8NoBom)
        Move-Item -LiteralPath $tmp -Destination $Path -Force -ErrorAction Stop
    }
    catch {
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
        throw
    }
}

function Get-GuardFileSha256 {
    param([string]$Path)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return '' }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.IO.File]::ReadAllBytes($Path)
        return [System.BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant()
    }
    catch {
        return ''
    }
    finally {
        $sha.Dispose()
    }
}

function Get-GuardPolicySchema {
    param([string]$Root = '')
    $candidates = @()
    if ($PSScriptRoot) { $candidates += (Join-Path $PSScriptRoot 'policy-schema.json') }
    if ($Root) {
        $candidates += (Join-Path (Join-Path $Root 'scripts') 'policy-schema.json')
        $candidates += (Join-Path $Root 'policy-schema.json')
    }
    foreach ($p in $candidates) {
        if ($p -and (Test-Path -LiteralPath $p)) {
            try {
                $raw = [System.IO.File]::ReadAllText($p, [System.Text.Encoding]::UTF8)
                $obj = $raw | ConvertFrom-Json -ErrorAction Stop
                if ($obj -and $obj.Policies) { return $obj }
            }
            catch { }
        }
    }
    return $null
}

function Get-GuardPolicyDefaults {
    param([string]$Root = '')
    $out = [ordered]@{
        Version    = '5.5'
        Preset     = 'Recommended'
        DnsServer  = '223.5.5.5'
        V2rayNRoot = ''
    }
    $schema = Get-GuardPolicySchema -Root $Root
    if ($schema -and $schema.Policies) {
        if ($schema.PolicyFormatVersion) { $out['Version'] = [string]$schema.PolicyFormatVersion }
        foreach ($p in @($schema.Policies)) {
            if ($p -and $p.Key) {
                $out[[string]$p.Key] = [bool]$p.Default
            }
        }
    }
    else {
        foreach ($kv in @(
            @('AllowCnDirect', $true), @('AllowLan', $true), @('AllowNcsi', $true),
            @('QuarantineRogueAllow', $true), @('LockPhysicalDns', $true),
            @('DisableSmhnr', $true), @('DisableLlmnrNetbios', $true),
            @('StrictNrptDoh', $false), @('BlockWebRtcLeak', $true),
            @('DisablePhysicalIpv6', $true), @('PreferIpv4Prefix', $true),
            @('ZeroResidentMonitor', $true), @('AutoNodeSync', $true),
            @('AutoSystemProxy', $true), @('AutoHealStaleProxy', $true),
            @('DomesticNtp', $true), @('HardenInstallAcl', $true)
        )) {
            $out[$kv[0]] = $kv[1]
        }
    }
    $out['UpdatedAt'] = (Get-Date).ToString('o')
    return $out
}

# ==============================================================================
# 1. Unified Baseline Integrity & Snapshot Management (R03, R04)
# ==============================================================================

function Test-GuardJsonReadable {
    param([string]$Path)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return $false }
    try {
        $raw = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
        if ([string]::IsNullOrWhiteSpace($raw)) { return $false }
        $parsed = $raw | ConvertFrom-Json -ErrorAction Stop
        return ($null -ne $parsed)
    }
    catch {
        return $false
    }
}

function Get-GuardBaselineState {
    param(
        [Parameter(Mandatory = $true)][string]$BackupDir,
        [switch]$GuardActiveHint
    )

    $manifestPath = Join-Path $BackupDir 'baseline.json'
    $manifestExists = Test-Path -LiteralPath $manifestPath
    $policyPresent = (Test-Path -LiteralPath (Join-Path $BackupDir 'guard-policy.json')) -or
                     (Test-Path -LiteralPath (Join-Path $BackupDir 'guard-policy.last-good.json'))

    $patterns = @{
        Dns        = 'dns-*.json'
        Firewall   = 'firewall-before-*.wfw'
        AllowRules = 'disabled-outbound-allow-*.json'
    }

    $candidates = [ordered]@{
        Dns        = @()
        Firewall   = @()
        AllowRules = @()
    }
    if (Test-Path -LiteralPath $BackupDir) {
        foreach ($ck in @('Dns', 'Firewall', 'AllowRules')) {
            $candidates[$ck] = @(Get-ChildItem -LiteralPath $BackupDir -Filter $patterns[$ck] -File -ErrorAction SilentlyContinue |
                Sort-Object LastWriteTime | ForEach-Object { $_.FullName })
        }
    }

    $components = [ordered]@{}
    foreach ($ck in @('Dns', 'Firewall', 'AllowRules')) {
        $components[$ck] = [pscustomobject]@{
            Component           = $ck
            RecordedPath        = ''
            EffectivePath       = ''
            Exists              = $false
            Valid               = $false
            ChecksumExpected    = ''
            ChecksumActual      = ''
            ChecksumOk          = $true
            RecoveredByChecksum = $false
            Status              = 'NotRecorded'
            Detail              = ''
        }
    }

    $warnings = New-Object System.Collections.Generic.List[string]
    $errors = New-Object System.Collections.Generic.List[string]
    $missing = New-Object System.Collections.Generic.List[string]
    $corrupt = New-Object System.Collections.Generic.List[string]

    if (-not $manifestExists) {
        if ($GuardActiveHint -or $policyPresent) {
            $errors.Add('baseline.json is missing while guard deployment markers are active')
            return [pscustomobject]@{
                Status            = 'Corrupted'
                ManifestPath      = $manifestPath
                ManifestExists    = $false
                ManifestValid     = $false
                IsLegacy          = $false
                BatchId           = ''
                Created           = ''
                Components        = $components
                MissingComponents = [string[]]@('Manifest', 'Dns', 'Firewall')
                CorruptComponents = [string[]]@()
                CandidateFiles    = $candidates
                HasDns            = $false
                HasFirewall       = $false
                HasAllowRules     = $false
                DnsPath           = ''
                FirewallPath      = ''
                AllowRulesPath    = ''
                Warnings          = [string[]]$warnings.ToArray()
                Errors            = [string[]]$errors.ToArray()
                Summary           = 'baseline.json missing on deployed host; candidate backups require explicit operator confirmation'
            }
        }
        return [pscustomobject]@{
            Status            = 'NotInstalled'
            ManifestPath      = $manifestPath
            ManifestExists    = $false
            ManifestValid     = $false
            IsLegacy          = $false
            BatchId           = ''
            Created           = ''
            Components        = $components
            MissingComponents = [string[]]@()
            CorruptComponents = [string[]]@()
            CandidateFiles    = $candidates
            HasDns            = $false
            HasFirewall       = $false
            HasAllowRules     = $false
            DnsPath           = ''
            FirewallPath      = ''
            AllowRulesPath    = ''
            Warnings          = [string[]]$warnings.ToArray()
            Errors            = [string[]]$errors.ToArray()
            Summary           = 'Not installed (no baseline.json)'
        }
    }

    $manifest = $null
    try {
        $raw = [System.IO.File]::ReadAllText($manifestPath, [System.Text.Encoding]::UTF8)
        $manifest = $raw | ConvertFrom-Json -ErrorAction Stop
    }
    catch {
        $errors.Add('baseline.json is unreadable or invalid JSON: ' + $_.Exception.Message)
    }

    if (-not $manifest) {
        return [pscustomobject]@{
            Status            = 'Corrupted'
            ManifestPath      = $manifestPath
            ManifestExists    = $true
            ManifestValid     = $false
            IsLegacy          = $false
            BatchId           = ''
            Created           = ''
            Components        = $components
            MissingComponents = [string[]]@()
            CorruptComponents = [string[]]@('Manifest')
            CandidateFiles    = $candidates
            HasDns            = $false
            HasFirewall       = $false
            HasAllowRules     = $false
            DnsPath           = ''
            FirewallPath      = ''
            AllowRulesPath    = ''
            Warnings          = [string[]]$warnings.ToArray()
            Errors            = [string[]]$errors.ToArray()
            Summary           = 'baseline.json is corrupted (invalid JSON)'
        }
    }

    $batchId = if ($manifest.PSObject.Properties['BatchId'] -and $manifest.BatchId) { [string]$manifest.BatchId } else { '' }
    $created = if ($manifest.PSObject.Properties['Created'] -and $manifest.Created) { [string]$manifest.Created } else { '' }
    $checksumsObj = if ($manifest.PSObject.Properties['Checksums'] -and $manifest.Checksums) { $manifest.Checksums } else { $null }
    $isLegacy = (-not $batchId) -and ($null -eq $checksumsObj)

    foreach ($ck in @('Dns', 'Firewall', 'AllowRules')) {
        $comp = $components[$ck]
        $recPath = ''
        if ($manifest.PSObject.Properties[$ck] -and $null -ne $manifest.$ck) {
            $recPath = ([string]$manifest.$ck).Trim()
        }
        $expHash = ''
        if ($checksumsObj -and $checksumsObj.PSObject.Properties[$ck] -and $checksumsObj.$ck) {
            $expHash = ([string]$checksumsObj.$ck).Trim().ToLowerInvariant()
        }

        $comp.RecordedPath = $recPath
        $comp.ChecksumExpected = $expHash

        if (-not $recPath) {
            $comp.Status = 'NotRecorded'
            continue
        }

        $effectivePath = $recPath
        $exists = Test-Path -LiteralPath $effectivePath

        # If missing at recorded path, ONLY recover an exact same-batch / checksum-verified copy.
        # Never auto-adopt an unverified file from another batch (R04).
        if ((-not $exists) -and $expHash) {
            foreach ($candPath in @($candidates[$ck])) {
                if (-not (Test-Path -LiteralPath $candPath)) { continue }
                $candHash = Get-GuardFileSha256 -Path $candPath
                if ($candHash -and ($candHash -eq $expHash)) {
                    $batchMatch = $true
                    if ($batchId -and ($ck -eq 'Dns')) {
                        try {
                            $candObj = ([System.IO.File]::ReadAllText($candPath, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json -ErrorAction Stop
                            if ($candObj.PSObject.Properties['BatchId'] -and $candObj.BatchId -and ([string]$candObj.BatchId -ne $batchId)) {
                                $batchMatch = $false
                            }
                        }
                        catch { $batchMatch = $false }
                    }
                    if ($batchMatch) {
                        $effectivePath = $candPath
                        $exists = $true
                        $comp.RecoveredByChecksum = $true
                        $warnings.Add($ck + ' missing at recorded path; verified identical SHA-256 copy at ' + (Split-Path -Leaf $candPath))
                        break
                    }
                }
            }
        }

        $comp.EffectivePath = $effectivePath
        $comp.Exists = $exists

        if (-not $exists) {
            $comp.Status = 'Missing'
            $comp.Valid = $false
            $comp.Detail = ('referenced ' + $ck + ' backup file not found: ' + $recPath)
            $missing.Add($ck)
            $errors.Add($comp.Detail)
            continue
        }

        $fi = Get-Item -LiteralPath $effectivePath -ErrorAction SilentlyContinue
        if (-not $fi -or $fi.Length -le 0) {
            $comp.Status = 'Corrupt'
            $comp.Valid = $false
            $comp.Detail = ($ck + ' backup file is empty: ' + $effectivePath)
            $corrupt.Add($ck)
            $errors.Add($comp.Detail)
            continue
        }

        if ($ck -in @('Dns', 'AllowRules')) {
            if (-not (Test-GuardJsonReadable -Path $effectivePath)) {
                $comp.Status = 'Corrupt'
                $comp.Valid = $false
                $comp.Detail = ($ck + ' backup JSON is unparsable: ' + $effectivePath)
                $corrupt.Add($ck)
                $errors.Add($comp.Detail)
                continue
            }
        }

        $actualHash = Get-GuardFileSha256 -Path $effectivePath
        $comp.ChecksumActual = $actualHash
        if ($expHash -and ($actualHash -ne $expHash)) {
            $comp.ChecksumOk = $false
            $comp.Status = 'ChecksumMismatch'
            $comp.Valid = $false
            $comp.Detail = ($ck + ' backup checksum mismatch (expected=' + $expHash + ', actual=' + $actualHash + ')')
            $corrupt.Add($ck)
            $errors.Add($comp.Detail)
            continue
        }

        $comp.Valid = $true
        $comp.Status = 'Present'
    }

    $hasDns = ($components['Dns'].Status -eq 'Present')
    $hasFw = ($components['Firewall'].Status -eq 'Present')
    $hasAllow = ($components['AllowRules'].Status -eq 'Present')

    $overall = 'Corrupted'
    $summary = ''
    if ($missing.Count -gt 0 -or $corrupt.Count -gt 0) {
        $overall = 'Corrupted'
        $parts = @()
        if ($missing.Count -gt 0) { $parts += ('missing=' + ($missing -join ',')) }
        if ($corrupt.Count -gt 0) { $parts += ('corrupt=' + ($corrupt -join ',')) }
        $summary = 'Baseline corrupted (' + ($parts -join '; ') + ')'
    }
    elseif ($hasDns -and $hasFw) {
        $overall = 'Intact'
        $summary = if ($isLegacy) { 'Baseline intact (legacy manifest without checksums)' } else { 'Baseline intact (batch=' + $batchId + ')' }
    }
    elseif ($hasDns -or $hasFw -or $hasAllow) {
        $overall = 'InstallInterrupted'
        $presentList = @()
        if ($hasDns) { $presentList += 'Dns' }
        if ($hasFw) { $presentList += 'Firewall' }
        if ($hasAllow) { $presentList += 'AllowRules' }
        $summary = 'Initial installation interrupted (present=' + ($presentList -join ',') + ')'
    }
    else {
        $overall = 'Corrupted'
        $errors.Add('baseline.json contains no recorded backup components')
        $summary = 'Baseline corrupted (empty manifest)'
    }

    return [pscustomobject]@{
        Status            = $overall
        ManifestPath      = $manifestPath
        ManifestExists    = $true
        ManifestValid     = $true
        IsLegacy          = $isLegacy
        BatchId           = $batchId
        Created           = $created
        Components        = $components
        MissingComponents = [string[]]$missing.ToArray()
        CorruptComponents = [string[]]$corrupt.ToArray()
        CandidateFiles    = $candidates
        HasDns            = $hasDns
        HasFirewall       = $hasFw
        HasAllowRules     = $hasAllow
        DnsPath           = if ($hasDns) { $components['Dns'].EffectivePath } else { '' }
        FirewallPath      = if ($hasFw) { $components['Firewall'].EffectivePath } else { '' }
        AllowRulesPath    = if ($hasAllow) { $components['AllowRules'].EffectivePath } else { '' }
        Warnings          = [string[]]$warnings.ToArray()
        Errors            = [string[]]$errors.ToArray()
        Summary           = $summary
    }
}

function Register-GuardBaselineComponent {
    param(
        [Parameter(Mandatory = $true)][string]$BackupDir,
        [Parameter(Mandatory = $true)][ValidateSet('Dns', 'Firewall', 'AllowRules')][string]$Component,
        [Parameter(Mandatory = $true)][string]$FilePath,
        [string]$BatchId = '',
        [switch]$ForceUpdate
    )

    if (-not (Test-Path -LiteralPath $FilePath)) {
        throw ('Cannot register missing baseline file for ' + $Component + ': ' + $FilePath)
    }

    New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null
    $state = Get-GuardBaselineState -BackupDir $BackupDir
    if ($state.Status -eq 'Corrupted' -and (-not $ForceUpdate)) {
        throw ('Refusing to modify corrupted baseline.json (' + $state.Summary + '). Inspect candidate backups before repairing.')
    }

    $manifestPath = Join-Path $BackupDir 'baseline.json'
    $manifest = $null
    if (Test-Path -LiteralPath $manifestPath) {
        try {
            $manifest = ([System.IO.File]::ReadAllText($manifestPath, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json -ErrorAction Stop
        }
        catch {
            if (-not $ForceUpdate) { throw ('Cannot parse existing baseline.json: ' + $_.Exception.Message) }
            $manifest = $null
        }
    }

    $hash = Get-GuardFileSha256 -Path $FilePath
    if (-not $manifest) {
        $newBatch = if ($BatchId) { $BatchId } else { (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + ([guid]::NewGuid().ToString('N').Substring(0, 8)) }
        $checks = [ordered]@{}
        $checks[$Component] = $hash
        $obj = [ordered]@{
            SchemaVersion = $script:GuardBaselineSchemaVersion
            BatchId       = $newBatch
            Created       = (Get-Date).ToString('o')
        }
        $obj[$Component] = $FilePath
        $obj['Checksums'] = [pscustomobject]$checks
        Write-GuardUtf8NoBomAtomic -Path $manifestPath -Content (([pscustomobject]$obj | ConvertTo-Json -Depth 6) + [Environment]::NewLine)
        return [pscustomobject]@{ Updated = $true; BatchId = $newBatch; Component = $Component; FilePath = $FilePath; Sha256 = $hash }
    }

    # First intact baseline wins unless explicitly forced
    if ((-not $ForceUpdate) -and $state.Components[$Component].Status -eq 'Present') {
        return [pscustomobject]@{
            Updated   = $false
            BatchId   = $state.BatchId
            Component = $Component
            FilePath  = $state.Components[$Component].EffectivePath
            Sha256    = $state.Components[$Component].ChecksumActual
        }
    }

    $existingBatch = if ($manifest.PSObject.Properties['BatchId'] -and $manifest.BatchId) { [string]$manifest.BatchId }
                     elseif ($BatchId) { $BatchId }
                     else { (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + ([guid]::NewGuid().ToString('N').Substring(0, 8)) }

    $manifest | Add-Member -NotePropertyName 'SchemaVersion' -NotePropertyValue $script:GuardBaselineSchemaVersion -Force
    $manifest | Add-Member -NotePropertyName 'BatchId' -NotePropertyValue $existingBatch -Force
    if (-not $manifest.PSObject.Properties['Created'] -or -not $manifest.Created) {
        $manifest | Add-Member -NotePropertyName 'Created' -NotePropertyValue (Get-Date).ToString('o') -Force
    }
    $manifest | Add-Member -NotePropertyName $Component -NotePropertyValue $FilePath -Force

    $checksMap = [ordered]@{}
    if ($manifest.PSObject.Properties['Checksums'] -and $manifest.Checksums) {
        foreach ($prop in $manifest.Checksums.PSObject.Properties) {
            $checksMap[$prop.Name] = [string]$prop.Value
        }
    }
    # Preserve checksums for any already-present sibling components so schema v2 is complete
    foreach ($sib in @('Dns', 'Firewall', 'AllowRules')) {
        if ($sib -ne $Component -and (-not $checksMap.Contains($sib)) -and $state.Components[$sib].Status -eq 'Present' -and $state.Components[$sib].ChecksumActual) {
            $checksMap[$sib] = $state.Components[$sib].ChecksumActual
        }
    }
    $checksMap[$Component] = $hash
    $manifest | Add-Member -NotePropertyName 'Checksums' -NotePropertyValue ([pscustomobject]$checksMap) -Force

    Write-GuardUtf8NoBomAtomic -Path $manifestPath -Content (($manifest | ConvertTo-Json -Depth 6) + [Environment]::NewLine)
    return [pscustomobject]@{ Updated = $true; BatchId = $existingBatch; Component = $Component; FilePath = $FilePath; Sha256 = $hash }
}

function Save-GuardPreApplySnapshot {
    param(
        [Parameter(Mandatory = $true)][string]$BackupDir,
        $Policy,
        [string]$Note = 'pre-apply'
    )
    if (-not $BackupDir) { return '' }
    New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null
    $lastPath = Join-Path $BackupDir 'pre-apply-last.json'
    $prevPath = Join-Path $BackupDir 'pre-apply-prev.json'
    if (Test-Path -LiteralPath $lastPath) {
        try { Copy-Item -LiteralPath $lastPath -Destination $prevPath -Force } catch { }
    }
    $snap = [pscustomobject]@{
        Version   = $script:GuardRecoveryVersion
        CreatedAt = (Get-Date).ToString('o')
        Note      = $Note
        Policy    = $Policy
    }
    Write-GuardUtf8NoBomAtomic -Path $lastPath -Content (($snap | ConvertTo-Json -Depth 6) + [Environment]::NewLine)
    return $lastPath
}

function Write-GuardApplyStepJournal {
    param(
        [Parameter(Mandatory = $true)][string]$BackupDir,
        [AllowNull()][object[]]$Steps = @(),
        [string]$OverallStatus = 'Unknown',
        [int]$ExitCode = 0
    )
    if (-not $BackupDir) { return '' }
    New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null
    $journalPath = Join-Path $BackupDir 'last-apply-steps.json'
    $payload = [pscustomobject]@{
        Version       = $script:GuardRecoveryVersion
        RecordedAt    = (Get-Date).ToString('o')
        OverallStatus = $OverallStatus
        ExitCode      = $ExitCode
        Steps         = @($Steps)
    }
    Write-GuardUtf8NoBomAtomic -Path $journalPath -Content (($payload | ConvertTo-Json -Depth 6) + [Environment]::NewLine)
    return $journalPath
}

# ==============================================================================
# 2. Adapter Identity Restoration by InterfaceGuid (R07, R08)
# ==============================================================================

function ConvertTo-GuardNormalizedGuid {
    param([AllowNull()][string]$Guid)
    if (-not $Guid) { return '' }
    $clean = $Guid.Trim().Trim('{', '}').ToLowerInvariant()
    if ($clean -match '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') {
        return ('{' + $clean + '}')
    }
    return ''
}

function Resolve-GuardAdapterRestorePlan {
    param(
        [AllowNull()][object[]]$BackupEntries = @(),
        [AllowNull()][object[]]$CurrentAdapters = @(),
        [AllowNull()][object[]]$HotplugEntries = @()
    )

    $liveAdapters = New-Object System.Collections.Generic.List[object]
    $liveByGuid = @{}
    foreach ($ca in @($CurrentAdapters)) {
        if (-not $ca) { continue }
        $st = if ($ca.PSObject.Properties['Status'] -and $null -ne $ca.Status) { [string]$ca.Status } else { '' }
        if ($st -ieq 'Not Present') { continue }
        $cName = if ($ca.PSObject.Properties['Name'] -and $ca.Name) { [string]$ca.Name } else { '' }
        if (-not $cName) { continue }
        $cDesc = ''
        if ($ca.PSObject.Properties['InterfaceDescription'] -and $ca.InterfaceDescription) { $cDesc = [string]$ca.InterfaceDescription }
        elseif ($ca.PSObject.Properties['Description'] -and $ca.Description) { $cDesc = [string]$ca.Description }
        if ($cDesc -match '(?i)Wintun|sing-tun|Mihomo') { continue }

        $cGuidRaw = ''
        if ($ca.PSObject.Properties['InterfaceGuid'] -and $ca.InterfaceGuid) { $cGuidRaw = [string]$ca.InterfaceGuid }
        elseif ($ca.PSObject.Properties['Id'] -and $ca.Id) { $cGuidRaw = [string]$ca.Id }
        $cGuid = ConvertTo-GuardNormalizedGuid -Guid $cGuidRaw

        $normObj = [pscustomobject]@{
            Name          = $cName
            InterfaceGuid = $cGuid
            Description   = $cDesc
            Status        = $st
        }
        $liveAdapters.Add($normObj)
        if ($cGuid -and (-not $liveByGuid.ContainsKey($cGuid))) {
            $liveByGuid[$cGuid] = $normObj
        }
    }

    $toRestore = New-Object System.Collections.Generic.List[object]
    $disconnected = New-Object System.Collections.Generic.List[object]
    $needsConfirm = New-Object System.Collections.Generic.List[object]
    $claimedGuids = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $claimedAliases = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($entry in @($BackupEntries)) {
        if (-not $entry) { continue }
        $origName = if ($entry.PSObject.Properties['Name'] -and $entry.Name) { [string]$entry.Name } else { '' }
        $origDesc = if ($entry.PSObject.Properties['Description'] -and $entry.Description) { [string]$entry.Description } else { '' }
        if ($origDesc -match '(?i)Wintun|sing-tun|Mihomo|Loopback') { continue }
        if ($origName -match '(?i)Loopback') { continue }

        $origGuid = if ($entry.PSObject.Properties['InterfaceGuid']) { ConvertTo-GuardNormalizedGuid -Guid ([string]$entry.InterfaceGuid) } else { '' }
        $wasStatic = [bool]($entry.PSObject.Properties['WasStatic'] -and $entry.WasStatic)
        $ipv4Servers = if ($entry.PSObject.Properties['Ipv4Servers'] -and $null -ne $entry.Ipv4Servers) { @($entry.Ipv4Servers | Where-Object { $_ }) } else { @() }
        $hasIpv6Prop = ($entry.PSObject.Properties.Name -contains 'Ipv6Binding') -and ($null -ne $entry.Ipv6Binding)
        $ipv6Binding = if ($hasIpv6Prop) { [bool]$entry.Ipv6Binding } else { $null }

        if ($origGuid) {
            if ($liveByGuid.ContainsKey($origGuid)) {
                $target = $liveByGuid[$origGuid]
                [void]$claimedGuids.Add($origGuid)
                [void]$claimedAliases.Add($target.Name)
                $toRestore.Add([pscustomobject]@{
                    CurrentAlias  = $target.Name
                    OriginalName  = $origName
                    InterfaceGuid = $origGuid
                    Description   = $target.Description
                    MatchKind     = if ($target.Name -ceq $origName) { 'MatchedByGuid' } else { 'MatchedByGuidRenamed' }
                    WasStatic     = $wasStatic
                    Ipv4Servers   = [string[]]$ipv4Servers
                    HasIpv6State  = $hasIpv6Prop
                    Ipv6Binding   = $ipv6Binding
                    Source        = 'Baseline'
                })
            }
            else {
                # Strict R07/R08 guarantee: NEVER match a different-GUID adapter reusing the old Name.
                $nameCollision = @($liveAdapters | Where-Object { $_.Name -ieq $origName -and $_.InterfaceGuid -and ($_.InterfaceGuid -ine $origGuid) })
                $reason = if ($nameCollision.Count -gt 0) {
                    'original adapter GUID not present (another adapter with different GUID now uses name "' + $origName + '")'
                }
                else {
                    'adapter currently disconnected or not present'
                }
                $disconnected.Add([pscustomobject]@{
                    OriginalName  = $origName
                    InterfaceGuid = $origGuid
                    Description   = $origDesc
                    WasStatic     = $wasStatic
                    Ipv4Servers   = [string[]]$ipv4Servers
                    HasIpv6State  = $hasIpv6Prop
                    Ipv6Binding   = $ipv6Binding
                    Source        = 'Baseline'
                    Reason        = $reason
                })
            }
            continue
        }

        # Legacy entry without InterfaceGuid: require unique Name + Description match
        $unclaimed = @($liveAdapters | Where-Object { (-not $claimedAliases.Contains($_.Name)) -and ((-not $_.InterfaceGuid) -or (-not $claimedGuids.Contains($_.InterfaceGuid))) })
        $exactBoth = @()
        if ($origName -and $origDesc) {
            $exactBoth = @($unclaimed | Where-Object { ($_.Name -ieq $origName) -and ($_.Description -ieq $origDesc) })
        }
        if ($exactBoth.Count -eq 1) {
            $target = $exactBoth[0]
            if ($target.InterfaceGuid) { [void]$claimedGuids.Add($target.InterfaceGuid) }
            [void]$claimedAliases.Add($target.Name)
            $toRestore.Add([pscustomobject]@{
                CurrentAlias  = $target.Name
                OriginalName  = $origName
                InterfaceGuid = $target.InterfaceGuid
                Description   = $target.Description
                MatchKind     = 'MatchedLegacyUnique'
                WasStatic     = $wasStatic
                Ipv4Servers   = [string[]]$ipv4Servers
                HasIpv6State  = $hasIpv6Prop
                Ipv6Binding   = $ipv6Binding
                Source        = 'BaselineLegacy'
            })
        }
        else {
            $nameOnly = @($unclaimed | Where-Object { $_.Name -ieq $origName })
            if ($nameOnly.Count -gt 0) {
                $needsConfirm.Add([pscustomobject]@{
                    OriginalName  = $origName
                    InterfaceGuid = ''
                    Description   = $origDesc
                    CandidateNames = @($nameOnly | ForEach-Object { $_.Name + ' (' + $_.Description + ')' })
                    WasStatic     = $wasStatic
                    Ipv4Servers   = [string[]]$ipv4Servers
                    HasIpv6State  = $hasIpv6Prop
                    Ipv6Binding   = $ipv6Binding
                    Source        = 'BaselineLegacy'
                    Reason        = 'legacy snapshot missing InterfaceGuid and Name+Description did not uniquely match'
                })
            }
            else {
                $disconnected.Add([pscustomobject]@{
                    OriginalName  = $origName
                    InterfaceGuid = ''
                    Description   = $origDesc
                    WasStatic     = $wasStatic
                    Ipv4Servers   = [string[]]$ipv4Servers
                    HasIpv6State  = $hasIpv6Prop
                    Ipv6Binding   = $ipv6Binding
                    Source        = 'BaselineLegacy'
                    Reason        = 'legacy adapter not currently present'
                })
            }
        }
    }

    # Merge hotplug-ipv6 entries (supports both legacy string names and structured GUID objects)
    foreach ($hp in @($HotplugEntries)) {
        if ($null -eq $hp) { continue }
        $hpGuid = ''
        $hpName = ''
        $hpDesc = ''
        if ($hp -is [string]) {
            $hpName = $hp.Trim()
        }
        else {
            if ($hp.PSObject.Properties['InterfaceGuid'] -and $hp.InterfaceGuid) { $hpGuid = ConvertTo-GuardNormalizedGuid -Guid ([string]$hp.InterfaceGuid) }
            if ($hp.PSObject.Properties['Name'] -and $hp.Name) { $hpName = ([string]$hp.Name).Trim() }
            if ($hp.PSObject.Properties['Description'] -and $hp.Description) { $hpDesc = ([string]$hp.Description).Trim() }
        }
        if (-not $hpGuid -and -not $hpName) { continue }
        if ($hpGuid -and $claimedGuids.Contains($hpGuid)) { continue }
        if ((-not $hpGuid) -and $claimedAliases.Contains($hpName)) { continue }

        if ($hpGuid) {
            if ($liveByGuid.ContainsKey($hpGuid)) {
                $target = $liveByGuid[$hpGuid]
                [void]$claimedGuids.Add($hpGuid)
                [void]$claimedAliases.Add($target.Name)
                $toRestore.Add([pscustomobject]@{
                    CurrentAlias  = $target.Name
                    OriginalName  = $hpName
                    InterfaceGuid = $hpGuid
                    Description   = $target.Description
                    MatchKind     = 'HotplugByGuid'
                    WasStatic     = $false
                    Ipv4Servers   = [string[]]@()
                    HasIpv6State  = $true
                    Ipv6Binding   = $true
                    Source        = 'Hotplug'
                })
            }
            else {
                $disconnected.Add([pscustomobject]@{
                    OriginalName  = $hpName
                    InterfaceGuid = $hpGuid
                    Description   = $hpDesc
                    WasStatic     = $false
                    Ipv4Servers   = [string[]]@()
                    HasIpv6State  = $true
                    Ipv6Binding   = $true
                    Source        = 'Hotplug'
                    Reason        = 'hotplug adapter currently disconnected'
                })
            }
        }
        else {
            $hpMatch = @($liveAdapters | Where-Object { $_.Name -ieq $hpName -and (-not $claimedAliases.Contains($_.Name)) })
            if ($hpMatch.Count -eq 1) {
                $target = $hpMatch[0]
                if ($target.InterfaceGuid) { [void]$claimedGuids.Add($target.InterfaceGuid) }
                [void]$claimedAliases.Add($target.Name)
                $toRestore.Add([pscustomobject]@{
                    CurrentAlias  = $target.Name
                    OriginalName  = $hpName
                    InterfaceGuid = $target.InterfaceGuid
                    Description   = $target.Description
                    MatchKind     = 'HotplugLegacyName'
                    WasStatic     = $false
                    Ipv4Servers   = [string[]]@()
                    HasIpv6State  = $true
                    Ipv6Binding   = $true
                    Source        = 'HotplugLegacy'
                })
            }
            else {
                $disconnected.Add([pscustomobject]@{
                    OriginalName  = $hpName
                    InterfaceGuid = ''
                    Description   = $hpDesc
                    WasStatic     = $false
                    Ipv4Servers   = [string[]]@()
                    HasIpv6State  = $true
                    Ipv6Binding   = $true
                    Source        = 'HotplugLegacy'
                    Reason        = 'hotplug adapter not currently connected'
                })
            }
        }
    }

    return [pscustomobject]@{
        ToRestore           = [object[]]$toRestore.ToArray()
        DisconnectedPending = [object[]]$disconnected.ToArray()
        NeedsConfirmation   = [object[]]$needsConfirm.ToArray()
        RestoredCount       = $toRestore.Count
        DisconnectedCount   = $disconnected.Count
        ConfirmationCount   = $needsConfirm.Count
    }
}

function Write-GuardPendingAdapterRestore {
    param(
        [Parameter(Mandatory = $true)][string]$BackupDir,
        [AllowNull()][object[]]$PendingItems = @(),
        [string]$DnsBackupPath = ''
    )
    $path = Join-Path $BackupDir 'pending-adapter-restore.json'
    $items = @($PendingItems | Where-Object { $null -ne $_ })
    if ($items.Count -eq 0) {
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue }
        return ''
    }
    $payload = [pscustomobject]@{
        Version       = $script:GuardRecoveryVersion
        RecordedAt    = (Get-Date).ToString('o')
        DnsBackupPath = $DnsBackupPath
        PendingCount  = $items.Count
        Adapters      = $items
    }
    Write-GuardUtf8NoBomAtomic -Path $path -Content (($payload | ConvertTo-Json -Depth 6) + [Environment]::NewLine)
    return $path
}

# ==============================================================================
# 3. Scoped System Proxy Management with Pre-Change Snapshot & Readback (R05, R06)
# ==============================================================================

function Get-GuardCurrentUserSid {
    try {
        $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        if ($id -and $id.User -and $id.User.Value) { return [string]$id.User.Value }
    }
    catch { }
    return 'CURRENT_USER'
}

function Get-GuardRegistryValueSnapshot {
    param(
        [Parameter(Mandatory = $true)][string]$RegPath,
        [Parameter(Mandatory = $true)][string]$Name
    )
    if (-not (Test-Path -LiteralPath $RegPath)) {
        return [pscustomobject]@{ Exists = $false; Value = $null; Kind = '' }
    }
    try {
        $item = Get-Item -LiteralPath $RegPath -ErrorAction Stop
        $val = $item.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($null -eq $val) {
            return [pscustomobject]@{ Exists = $false; Value = $null; Kind = '' }
        }
        $kind = [string]$item.GetValueKind($Name)
        return [pscustomobject]@{ Exists = $true; Value = $val; Kind = $kind }
    }
    catch {
        return [pscustomobject]@{ Exists = $false; Value = $null; Kind = '' }
    }
}

function Resolve-GuardProxyTargets {
    param(
        [ValidateSet('CurrentUser', 'AllLoadedUsers', 'Explicit')][string]$Scope = 'CurrentUser',
        [string[]]$TargetSids = @(),
        [hashtable]$RegistryRootMap = $null
    )

    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $list = New-Object System.Collections.Generic.List[object]

    if ($null -ne $RegistryRootMap -and $RegistryRootMap.Count -gt 0) {
        $keysToUse = if ($Scope -eq 'Explicit' -and $TargetSids.Count -gt 0) {
            @($TargetSids | Where-Object { $RegistryRootMap.ContainsKey($_) })
        }
        elseif ($Scope -eq 'CurrentUser') {
            if ($TargetSids.Count -gt 0 -and $RegistryRootMap.ContainsKey($TargetSids[0])) {
                @($TargetSids[0])
            }
            else {
                @($RegistryRootMap.Keys | Sort-Object | Select-Object -First 1)
            }
        }
        else {
            @($RegistryRootMap.Keys | Sort-Object)
        }
        foreach ($sid in $keysToUse) {
            if ($sid -and $seen.Add($sid)) {
                $list.Add([pscustomobject]@{ Sid = [string]$sid; RegPath = [string]$RegistryRootMap[$sid] })
            }
        }
        return [object[]]$list.ToArray()
    }

    $curSid = Get-GuardCurrentUserSid
    if ($Scope -eq 'CurrentUser') {
        $hkcu = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
        if ($curSid -ne 'S-1-5-18' -and (Test-Path -LiteralPath $hkcu)) {
            [void]$seen.Add($curSid)
            $list.Add([pscustomobject]@{ Sid = $curSid; RegPath = $hkcu })
            return [object[]]$list.ToArray()
        }
    }

    if ($Scope -eq 'Explicit' -and $TargetSids.Count -gt 0) {
        foreach ($ts in $TargetSids) {
            if (-not $ts -or (-not $seen.Add($ts))) { continue }
            $p = if ($ts -ieq $curSid -and $curSid -ne 'S-1-5-18') {
                'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
            }
            else {
                'Registry::HKEY_USERS\' + $ts + '\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
            }
            if (Test-Path -LiteralPath $p) {
                $list.Add([pscustomobject]@{ Sid = [string]$ts; RegPath = $p })
            }
        }
        return [object[]]$list.ToArray()
    }

    # AllLoadedUsers (or SYSTEM fallback when HKCU is S-1-5-18)
    foreach ($hive in @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue)) {
        $sid = [string]$hive.PSChildName
        if ($sid -notmatch '^S-1-5-21-\d+-\d+-\d+-\d+$') { continue }
        if (-not $seen.Add($sid)) { continue }
        $ik = 'Registry::HKEY_USERS\' + $sid + '\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
        if (Test-Path -LiteralPath $ik) {
            $list.Add([pscustomobject]@{ Sid = $sid; RegPath = $ik })
        }
    }
    return [object[]]$list.ToArray()
}

function Read-GuardProxyStateStore {
    param([string]$StatePath)
    $map = @{}
    if (-not $StatePath -or -not (Test-Path -LiteralPath $StatePath)) { return $map }
    try {
        $raw = [System.IO.File]::ReadAllText($StatePath, [System.Text.Encoding]::UTF8)
        $obj = $raw | ConvertFrom-Json -ErrorAction Stop
        if ($obj -and $obj.PSObject.Properties['Users'] -and $obj.Users) {
            foreach ($u in @($obj.Users)) {
                if ($u -and $u.Sid) { $map[[string]$u.Sid] = $u }
            }
        }
    }
    catch { }
    return $map
}

function Write-GuardProxyStateStore {
    param(
        [Parameter(Mandatory = $true)][string]$StatePath,
        [Parameter(Mandatory = $true)][hashtable]$UserMap
    )
    $users = New-Object System.Collections.Generic.List[object]
    foreach ($k in @($UserMap.Keys | Sort-Object)) {
        $users.Add($UserMap[$k])
    }
    $payload = [pscustomobject]@{
        Version   = $script:GuardRecoveryVersion
        UpdatedAt = (Get-Date).ToString('o')
        Users     = [object[]]$users.ToArray()
    }
    Write-GuardUtf8NoBomAtomic -Path $StatePath -Content (($payload | ConvertTo-Json -Depth 8) + [Environment]::NewLine)
}

function Invoke-GuardSystemProxyChange {
    param(
        [Parameter(Mandatory = $true)][bool]$Enable,
        [Parameter(Mandatory = $true)][string]$Root,
        [string]$V2rayNRoot = '',
        [ValidateSet('CurrentUser', 'AllLoadedUsers', 'Explicit')][string]$Scope = 'CurrentUser',
        [string[]]$TargetSids = @(),
        [switch]$OnlyEnableWinInetIfCoreReady,
        [switch]$UpdatePolicyFlag,
        [string]$PolicyPath = '',
        [hashtable]$RegistryRootMap = $null,
        [scriptblock]$WinInetNotifier = $null,
        [scriptblock]$CoreReadyProbe = $null,
        [scriptblock]$PolicyPersistHook = $null,
        [int]$ProxyPortOverride = 0,
        [string]$ProxyOverrideText = ''
    )

    $backupDir = Join-Path $Root 'backup'
    New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
    $statePath = Join-Path $backupDir 'system-proxy-state.json'

    $proxyPort = if ($ProxyPortOverride -gt 0) { $ProxyPortOverride }
                 elseif (Get-Command Get-GuardV2rayNLocalProxyPort -ErrorAction SilentlyContinue) { Get-GuardV2rayNLocalProxyPort -V2rayNRoot $V2rayNRoot }
                 else { 10808 }
    $proxyServer = '127.0.0.1:' + $proxyPort
    $proxyOverride = if ($ProxyOverrideText) { $ProxyOverrideText }
                     elseif (Get-Command Get-GuardV2rayNProxyOverride -ErrorAction SilentlyContinue) { Get-GuardV2rayNProxyOverride -V2rayNRoot $V2rayNRoot }
                     else { '<local>;localhost;127.*;10.*;172.16.*;192.168.*' }

    $shouldTouchWinInet = $true
    if ($Enable -and $OnlyEnableWinInetIfCoreReady) {
        $coreReady = $false
        if ($null -ne $CoreReadyProbe) {
            $coreReady = [bool](& $CoreReadyProbe $proxyPort)
        }
        elseif (Get-Command Test-GuardLocalProxyReady -ErrorAction SilentlyContinue) {
            $coreReady = [bool](Test-GuardLocalProxyReady -Port $proxyPort)
        }
        if (-not $coreReady) {
            $shouldTouchWinInet = $false
        }
    }

    $targets = @(Resolve-GuardProxyTargets -Scope $Scope -TargetSids $TargetSids -RegistryRootMap $RegistryRootMap)
    $stateStore = Read-GuardProxyStateStore -StatePath $statePath

    $winStatus = 'NotApplicable'
    $winVerified = 0
    $winFailed = 0
    $winAlready = 0
    $winWritten = 0
    $winDetails = New-Object System.Collections.Generic.List[string]
    $readbackEnable = $null
    $readbackServer = ''

    if (-not $shouldTouchWinInet) {
        $winStatus = 'Skipped'
        $winDetails.Add('proxy core not ready; kept WinINET untouched to avoid dead proxy')
    }
    elseif ($targets.Count -eq 0) {
        $winStatus = 'Failed'
        $winFailed = 1
        $winDetails.Add('no target user WinINET registry key found for scope=' + $Scope)
    }
    else {
        foreach ($t in $targets) {
            try {
                if (-not (Test-Path -LiteralPath $t.RegPath)) {
                    throw ('registry key missing: ' + $t.RegPath)
                }

                $snapEnable = Get-GuardRegistryValueSnapshot -RegPath $t.RegPath -Name 'ProxyEnable'
                $snapServer = Get-GuardRegistryValueSnapshot -RegPath $t.RegPath -Name 'ProxyServer'
                $snapOver   = Get-GuardRegistryValueSnapshot -RegPath $t.RegPath -Name 'ProxyOverride'

                # Capture pristine original user proxy baseline ONCE per SID before any AI-Net-Guard write
                if (-not $stateStore.ContainsKey($t.Sid)) {
                    $stateStore[$t.Sid] = [pscustomobject]@{
                        Sid            = $t.Sid
                        RegPath        = $t.RegPath
                        CapturedAt     = (Get-Date).ToString('o')
                        Original       = [pscustomobject]@{
                            ProxyEnable   = $snapEnable
                            ProxyServer   = $snapServer
                            ProxyOverride = $snapOver
                        }
                        ModifiedFields = [string[]]@()
                        LastWritten    = [pscustomobject]@{}
                    }
                }
                $uRec = $stateStore[$t.Sid]
                $modSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
                foreach ($mf in @($uRec.ModifiedFields)) { if ($mf) { [void]$modSet.Add([string]$mf) } }
                $lwMap = @{}
                if ($uRec.LastWritten) {
                    foreach ($p in $uRec.LastWritten.PSObject.Properties) { $lwMap[$p.Name] = $p.Value }
                }

                if ($Enable) {
                    $alreadySame = ($snapEnable.Exists -and ([int]$snapEnable.Value -eq 1)) -and
                                   ($snapServer.Exists -and ([string]$snapServer.Value -eq $proxyServer)) -and
                                   ($snapOver.Exists -and ([string]$snapOver.Value -eq $proxyOverride))
                    if (-not $alreadySame) {
                        Set-ItemProperty -LiteralPath $t.RegPath -Name 'ProxyEnable' -Value 1 -Type DWord -ErrorAction Stop
                        Set-ItemProperty -LiteralPath $t.RegPath -Name 'ProxyServer' -Value $proxyServer -Type String -ErrorAction Stop
                        Set-ItemProperty -LiteralPath $t.RegPath -Name 'ProxyOverride' -Value $proxyOverride -Type String -ErrorAction Stop
                        [void]$modSet.Add('ProxyEnable')
                        [void]$modSet.Add('ProxyServer')
                        [void]$modSet.Add('ProxyOverride')
                        $lwMap['ProxyEnable'] = 1
                        $lwMap['ProxyServer'] = $proxyServer
                        $lwMap['ProxyOverride'] = $proxyOverride
                    }

                    # Mandatory readback verification
                    $rbE = Get-GuardRegistryValueSnapshot -RegPath $t.RegPath -Name 'ProxyEnable'
                    $rbS = Get-GuardRegistryValueSnapshot -RegPath $t.RegPath -Name 'ProxyServer'
                    $rbO = Get-GuardRegistryValueSnapshot -RegPath $t.RegPath -Name 'ProxyOverride'
                    $readbackEnable = if ($rbE.Exists) { [int]$rbE.Value } else { $null }
                    $readbackServer = if ($rbS.Exists) { [string]$rbS.Value } else { '' }

                    if ((-not $rbE.Exists) -or ([int]$rbE.Value -ne 1) -or
                        (-not $rbS.Exists) -or ([string]$rbS.Value -ne $proxyServer) -or
                        (-not $rbO.Exists) -or ([string]$rbO.Value -ne $proxyOverride)) {
                        throw ('WinINET readback mismatch for ' + $t.Sid + ' (Enable=' + $rbE.Value + ', Server=' + $rbS.Value + ')')
                    }
                    if ($alreadySame) { $winAlready++ } else { $winWritten++ }
                    $winVerified++
                }
                else {
                    $alreadyOff = ($snapEnable.Exists -and ([int]$snapEnable.Value -eq 0)) -or (-not $snapEnable.Exists)
                    if (-not $alreadyOff) {
                        Set-ItemProperty -LiteralPath $t.RegPath -Name 'ProxyEnable' -Value 0 -Type DWord -ErrorAction Stop
                        [void]$modSet.Add('ProxyEnable')
                        $lwMap['ProxyEnable'] = 0
                    }

                    $rbE = Get-GuardRegistryValueSnapshot -RegPath $t.RegPath -Name 'ProxyEnable'
                    $readbackEnable = if ($rbE.Exists) { [int]$rbE.Value } else { 0 }
                    $rbS = Get-GuardRegistryValueSnapshot -RegPath $t.RegPath -Name 'ProxyServer'
                    $readbackServer = if ($rbS.Exists) { [string]$rbS.Value } else { '' }
                    if ($rbE.Exists -and ([int]$rbE.Value -ne 0)) {
                        throw ('WinINET readback mismatch for ' + $t.Sid + ' (expected ProxyEnable=0, got ' + $rbE.Value + ')')
                    }
                    if ($alreadyOff) { $winAlready++ } else { $winWritten++ }
                    $winVerified++
                }

                $modArr = New-Object string[] $modSet.Count
                $modSet.CopyTo($modArr)
                $uRec | Add-Member -NotePropertyName 'ModifiedFields' -NotePropertyValue ([string[]]$modArr) -Force
                $uRec | Add-Member -NotePropertyName 'LastWritten' -NotePropertyValue ([pscustomobject]$lwMap) -Force
                $stateStore[$t.Sid] = $uRec
            }
            catch {
                $winFailed++
                $winDetails.Add($t.Sid + ': ' + $_.Exception.Message)
            }
        }

        if ($winWritten -gt 0 -or $winVerified -gt 0) {
            try { Write-GuardProxyStateStore -StatePath $statePath -UserMap $stateStore } catch {
                $winDetails.Add('proxy snapshot save warning: ' + $_.Exception.Message)
            }
        }
        if ($winWritten -gt 0) {
            try {
                if ($null -ne $WinInetNotifier) { & $WinInetNotifier }
                elseif (Get-Command Invoke-GuardWinInetNotify -ErrorAction SilentlyContinue) { Invoke-GuardWinInetNotify }
            }
            catch {
                $winDetails.Add('WinINET notify warning: ' + $_.Exception.Message)
            }
        }

        if ($winFailed -gt 0) {
            $winStatus = 'Failed'
        }
        elseif ($winWritten -gt 0) {
            $winStatus = 'Written'
        }
        else {
            $winStatus = 'AlreadyMatched'
        }
    }

    # v2rayN guiNConfig.json update + readback
    $targetSysProxyType = if ($Enable) { 1 } else { 0 }
    $v2Status = 'NotApplicable'
    $v2ConfigPath = if ($V2rayNRoot) { Join-Path $V2rayNRoot 'guiConfigs\guiNConfig.json' } else { '' }
    $v2Readback = $null
    $v2Detail = ''
    if ($v2ConfigPath -and (Test-Path -LiteralPath $v2ConfigPath)) {
        try {
            $rawV2 = [System.IO.File]::ReadAllText($v2ConfigPath, [System.Text.Encoding]::UTF8)
            $guiCfg = $rawV2 | ConvertFrom-Json -ErrorAction Stop
            if ($guiCfg -and $guiCfg.PSObject.Properties['SystemProxyItem'] -and $guiCfg.SystemProxyItem) {
                if ([int]$guiCfg.SystemProxyItem.SysProxyType -eq $targetSysProxyType) {
                    $v2Status = 'AlreadyMatched'
                    $v2Readback = $targetSysProxyType
                }
                else {
                    $guiCfg.SystemProxyItem.SysProxyType = $targetSysProxyType
                    Write-GuardUtf8NoBomAtomic -Path $v2ConfigPath -Content (($guiCfg | ConvertTo-Json -Depth 10) + [Environment]::NewLine)
                    $rbV2 = ([System.IO.File]::ReadAllText($v2ConfigPath, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json -ErrorAction Stop
                    $v2Readback = [int]$rbV2.SystemProxyItem.SysProxyType
                    if ($v2Readback -ne $targetSysProxyType) {
                        throw ('guiNConfig.json readback mismatch: expected SysProxyType=' + $targetSysProxyType + ', got ' + $v2Readback)
                    }
                    $v2Status = 'Written'
                }
            }
        }
        catch {
            $v2Status = 'Failed'
            $v2Detail = $_.Exception.Message
        }
    }

    # Policy persistence (AutoSystemProxy) + readback
    $polStatus = 'NotApplicable'
    $polTarget = if ($PolicyPath) { $PolicyPath } else { Join-Path $backupDir 'guard-policy.json' }
    $polReadback = $null
    $polDetail = ''
    if ($UpdatePolicyFlag) {
        if ($null -ne $PolicyPersistHook) {
            try {
                $hookRes = & $PolicyPersistHook $polTarget $Enable
                if ($hookRes -is [bool]) {
                    $polStatus = if ($hookRes) { 'Written' } else { 'Failed' }
                    $polReadback = if ($hookRes) { $Enable } else { $null }
                    if (-not $hookRes) { $polDetail = 'policy persistence hook returned false' }
                }
                elseif ($hookRes -and $hookRes.PSObject.Properties['Status']) {
                    $polStatus = [string]$hookRes.Status
                    $polDetail = if ($hookRes.PSObject.Properties['Detail']) { [string]$hookRes.Detail } else { '' }
                    $polReadback = if ($hookRes.PSObject.Properties['ReadbackValue']) { $hookRes.ReadbackValue } else { $null }
                }
                else {
                    $polStatus = 'Written'
                    $polReadback = $Enable
                }
            }
            catch {
                $polStatus = 'Failed'
                $polDetail = $_.Exception.Message
            }
        }
        elseif (Test-Path -LiteralPath $polTarget) {
            $flagLock = $null
            try {
                if (Get-Command Enter-GuardWriteLock -ErrorAction SilentlyContinue) {
                    $flagLock = Enter-GuardWriteLock -TimeoutMs 30000
                }
                $rawPol = [System.IO.File]::ReadAllText($polTarget, [System.Text.Encoding]::UTF8)
                $polObj = $rawPol | ConvertFrom-Json -ErrorAction Stop
                if (-not $polObj) { throw 'guard-policy.json parsed to null' }

                $alreadyPol = ($polObj.PSObject.Properties['AutoSystemProxy'] -and ($polObj.AutoSystemProxy -is [bool]) -and ([bool]$polObj.AutoSystemProxy -eq $Enable))
                if ($alreadyPol) {
                    $polStatus = 'AlreadyMatched'
                    $polReadback = $Enable
                }
                else {
                    $polObj | Add-Member -NotePropertyName 'AutoSystemProxy' -NotePropertyValue $Enable -Force
                    $polObj | Add-Member -NotePropertyName 'UpdatedAt' -NotePropertyValue (Get-Date).ToString('o') -Force
                    Write-GuardUtf8NoBomAtomic -Path $polTarget -Content (($polObj | ConvertTo-Json -Depth 6) + [Environment]::NewLine)

                    $rbPol = ([System.IO.File]::ReadAllText($polTarget, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json -ErrorAction Stop
                    if ((-not $rbPol.PSObject.Properties['AutoSystemProxy']) -or ([bool]$rbPol.AutoSystemProxy -ne $Enable)) {
                        throw 'guard-policy.json AutoSystemProxy readback mismatch'
                    }
                    $polReadback = [bool]$rbPol.AutoSystemProxy
                    $lgPath = Join-Path $backupDir 'guard-policy.last-good.json'
                    if ((Test-Path -LiteralPath $lgPath) -and (Get-Command Save-GuardPolicyLastGood -ErrorAction SilentlyContinue)) {
                        Save-GuardPolicyLastGood -PolicyPath $polTarget -LastGoodPath $lgPath
                    }
                    $polStatus = 'Written'
                }
            }
            catch {
                $polStatus = 'Failed'
                $polDetail = $_.Exception.Message
            }
            finally {
                if ($flagLock -and (Get-Command Exit-GuardWriteLock -ErrorAction SilentlyContinue)) {
                    Exit-GuardWriteLock -Handle $flagLock
                }
            }
        }
    }

    # Combine honest overall verdict
    $overall = 'Succeeded'
    $exitCode = 0
    $summary = ''
    $nextHint = ''

    if ($winStatus -eq 'Failed') {
        $overall = 'Failed'
        $exitCode = 1
        $summary = 'Windows system proxy update failed (' + ($winDetails -join '; ') + ').'
        $nextHint = 'Verify registry permissions and retry.'
    }
    elseif ($polStatus -eq 'Failed' -or $v2Status -eq 'Failed') {
        $overall = 'Partial'
        $exitCode = 7
        $failParts = @()
        if ($polStatus -eq 'Failed') { $failParts += ('AutoSystemProxy policy preference was not saved (' + $polDetail + ')') }
        if ($v2Status -eq 'Failed') { $failParts += ('v2rayN guiNConfig.json was not updated (' + $v2Detail + ')') }
        $summary = 'Windows system proxy switched, but ' + ($failParts -join '; ') + '. Next startup or policy sync may revert to the previous setting.'
        $nextHint = 'Check file permissions/locks and re-apply policy to persist the preference.'
    }
    else {
        $overall = 'Succeeded'
        $exitCode = 0
        if ($winStatus -eq 'Skipped') {
            $summary = 'Proxy core is not running; kept WinINET untouched and updated v2rayN SysProxyType=' + $targetSysProxyType + '.'
        }
        elseif ($Enable) {
            $summary = 'Windows system proxy verified ON (' + $proxyServer + ', verified users=' + $winVerified + ').'
        }
        else {
            $summary = 'Windows system proxy verified OFF (verified users=' + $winVerified + ').'
        }
    }

    return [pscustomobject]@{
        OverallStatus  = $overall
        ExitCode       = $exitCode
        ProxyServer    = $proxyServer
        ProxyPort      = $proxyPort
        SysProxyType   = $targetSysProxyType
        Scope          = $Scope
        TargetSids     = [string[]]@($targets | ForEach-Object { $_.Sid })
        UpdatedHives   = $winVerified
        WinInetApplied = ($winStatus -in @('Written', 'AlreadyMatched'))
        V2rayNUpdated  = ($v2Status -eq 'Written')
        WinInet        = [pscustomobject]@{
            Status         = $winStatus
            TargetCount    = $targets.Count
            VerifiedCount  = $winVerified
            WrittenCount   = $winWritten
            AlreadyCount   = $winAlready
            FailedCount    = $winFailed
            ReadbackEnable = $readbackEnable
            ReadbackServer = $readbackServer
            Details        = [string[]]$winDetails.ToArray()
        }
        V2rayN         = [pscustomobject]@{
            Status               = $v2Status
            ConfigPath           = $v2ConfigPath
            ReadbackSysProxyType = $v2Readback
            Detail               = $v2Detail
        }
        PolicyPersist  = [pscustomobject]@{
            Status        = $polStatus
            PolicyPath    = $polTarget
            ReadbackValue = $polReadback
            Detail        = $polDetail
        }
        Summary        = $summary
        NextStepHint   = $nextHint
    }
}

function Restore-GuardSystemProxyState {
    param(
        [Parameter(Mandatory = $true)][string]$Root,
        [hashtable]$RegistryRootMap = $null,
        [scriptblock]$WinInetNotifier = $null,
        [switch]$ForceRestore
    )

    $backupDir = Join-Path $Root 'backup'
    $statePath = Join-Path $backupDir 'system-proxy-state.json'
    $restored = New-Object System.Collections.Generic.List[string]
    $userModified = New-Object System.Collections.Generic.List[string]
    $errors = New-Object System.Collections.Generic.List[string]
    $anyWritten = $false

    if (-not (Test-Path -LiteralPath $statePath)) {
        # Legacy fallback without snapshot: ONLY clear current user if pointing to loopback 127.0.0.1/localhost
        $targets = @(Resolve-GuardProxyTargets -Scope 'CurrentUser' -RegistryRootMap $RegistryRootMap)
        foreach ($t in $targets) {
            try {
                $curE = Get-GuardRegistryValueSnapshot -RegPath $t.RegPath -Name 'ProxyEnable'
                $curS = Get-GuardRegistryValueSnapshot -RegPath $t.RegPath -Name 'ProxyServer'
                if ($curE.Exists -and ([int]$curE.Value -eq 1)) {
                    $srv = if ($curS.Exists) { [string]$curS.Value } else { '' }
                    if ($ForceRestore -or ($srv -match '(?:^|[;=])(?:https?://)?(?:127\.0\.0\.1|localhost):\d+')) {
                        Set-ItemProperty -LiteralPath $t.RegPath -Name 'ProxyEnable' -Value 0 -Type DWord -ErrorAction Stop
                        $anyWritten = $true
                        $restored.Add($t.Sid + ': ProxyEnable -> 0 (legacy loopback proxy cleared)')
                    }
                    else {
                        $userModified.Add($t.Sid + ': preserved non-loopback proxy (' + $srv + ')')
                    }
                }
            }
            catch {
                $errors.Add($t.Sid + ': ' + $_.Exception.Message)
            }
        }
        if ($anyWritten) {
            try {
                if ($null -ne $WinInetNotifier) { & $WinInetNotifier }
                elseif (Get-Command Invoke-GuardWinInetNotify -ErrorAction SilentlyContinue) { Invoke-GuardWinInetNotify }
            } catch { }
        }
        return [pscustomobject]@{
            Status           = if ($errors.Count -gt 0) { 'Failed' } else { 'Restored' }
            UsedSnapshot     = $false
            Restored         = [string[]]$restored.ToArray()
            UserModifiedKept = [string[]]$userModified.ToArray()
            Errors           = [string[]]$errors.ToArray()
        }
    }

    $stateStore = Read-GuardProxyStateStore -StatePath $statePath
    foreach ($sid in @($stateStore.Keys | Sort-Object)) {
        $uRec = $stateStore[$sid]
        $regPath = if ($null -ne $RegistryRootMap -and $RegistryRootMap.ContainsKey($sid)) { [string]$RegistryRootMap[$sid] } else { [string]$uRec.RegPath }
        if (-not $regPath -or -not (Test-Path -LiteralPath $regPath)) {
            $userModified.Add($sid + ': registry hive not currently loaded; skipped')
            continue
        }

        foreach ($field in @($uRec.ModifiedFields)) {
            if (-not $field) { continue }
            try {
                $curSnap = Get-GuardRegistryValueSnapshot -RegPath $regPath -Name $field
                $hadLast = $uRec.LastWritten -and ($uRec.LastWritten.PSObject.Properties.Name -contains $field)
                $lastVal = if ($hadLast) { $uRec.LastWritten.$field } else { $null }

                if ((-not $ForceRestore) -and $hadLast) {
                    $curMatchesLast = $false
                    if ($curSnap.Exists) {
                        if ($field -eq 'ProxyEnable') { $curMatchesLast = ([int]$curSnap.Value -eq [int]$lastVal) }
                        else { $curMatchesLast = ([string]$curSnap.Value -eq [string]$lastVal) }
                    }
                    if (-not $curMatchesLast) {
                        $userModified.Add($sid + '.' + $field + ': current=' + $curSnap.Value + ' differs from last AI-Net-Guard write=' + $lastVal + '; preserved user choice')
                        continue
                    }
                }

                $origSnap = if ($uRec.Original -and $uRec.Original.PSObject.Properties[$field]) { $uRec.Original.$field } else { $null }
                if ($origSnap -and $origSnap.Exists) {
                    $propType = if ($field -eq 'ProxyEnable' -or $origSnap.Kind -eq 'DWord') { 'DWord' } else { 'String' }
                    $propVal = if ($propType -eq 'DWord') { [int]$origSnap.Value } else { [string]$origSnap.Value }
                    Set-ItemProperty -LiteralPath $regPath -Name $field -Value $propVal -Type $propType -ErrorAction Stop
                    $rb = Get-GuardRegistryValueSnapshot -RegPath $regPath -Name $field
                    $rbOk = $rb.Exists -and ($(if ($propType -eq 'DWord') { [int]$rb.Value -eq $propVal } else { [string]$rb.Value -eq $propVal }))
                    if (-not $rbOk) { throw ('readback mismatch restoring ' + $field) }
                    $anyWritten = $true
                    $restored.Add($sid + '.' + $field + ' -> ' + $propVal)
                }
                else {
                    if ($curSnap.Exists) {
                        Remove-ItemProperty -LiteralPath $regPath -Name $field -ErrorAction Stop
                        $rb = Get-GuardRegistryValueSnapshot -RegPath $regPath -Name $field
                        if ($rb.Exists) { throw ('readback failed removing ' + $field) }
                        $anyWritten = $true
                    }
                    $restored.Add($sid + '.' + $field + ' -> <removed>')
                }
            }
            catch {
                $errors.Add($sid + '.' + $field + ': ' + $_.Exception.Message)
            }
        }
    }

    if ($anyWritten) {
        try {
            if ($null -ne $WinInetNotifier) { & $WinInetNotifier }
            elseif (Get-Command Invoke-GuardWinInetNotify -ErrorAction SilentlyContinue) { Invoke-GuardWinInetNotify }
        } catch { }
    }

    return [pscustomobject]@{
        Status           = if ($errors.Count -gt 0) { 'Failed' } elseif ($userModified.Count -gt 0) { 'RestoredWithNotices' } else { 'Restored' }
        UsedSnapshot     = $true
        Restored         = [string[]]$restored.ToArray()
        UserModifiedKept = [string[]]$userModified.ToArray()
        Errors           = [string[]]$errors.ToArray()
    }
}

# ==============================================================================
# 4. Unified Deployment Verification, Timer Readback & Commit Flow (R09, R10, R11)
# ==============================================================================

function Get-GuardRollbackTimerState {
    param(
        [string]$TaskName = 'AI-Guard-Test-Rollback',
        [scriptblock]$TaskQueryHook = $null
    )

    if ($null -ne $TaskQueryHook) {
        return (& $TaskQueryHook $TaskName)
    }

    try {
        $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        if (-not $task) {
            return [pscustomobject]@{ Armed = $false; Verified = $true; Enabled = $false; ExpiresAt = $null; Detail = 'task not registered' }
        }
        $info = $null
        try { $info = Get-ScheduledTaskInfo -TaskName $TaskName -ErrorAction SilentlyContinue } catch { }
        $expires = $null
        if ($info -and $info.NextRunTime -and $info.NextRunTime.Year -gt 1999) {
            $expires = $info.NextRunTime
        }
        elseif ($task.Triggers) {
            foreach ($tg in @($task.Triggers)) {
                if ($tg -and $tg.StartBoundary) {
                    $dt = [datetime]::MinValue
                    if ([datetime]::TryParse([string]$tg.StartBoundary, [ref]$dt)) { $expires = $dt; break }
                }
            }
        }
        $enabled = ([string]$task.State -in @('Ready', 'Running'))
        return [pscustomobject]@{
            Armed     = $enabled
            Verified  = $true
            Enabled   = $enabled
            ExpiresAt = $expires
            Detail    = if ($expires) { 'armed until ' + $expires.ToString('yyyy-MM-dd HH:mm:ss') } else { 'registered (' + $task.State + ')' }
        }
    }
    catch {
        return [pscustomobject]@{ Armed = $false; Verified = $false; Enabled = $false; ExpiresAt = $null; Detail = ('readback failed: ' + $_.Exception.Message) }
    }
}

function Invoke-GuardDeploymentVerify {
    param(
        [string]$V2rayNRoot = '',
        [string]$TunName = 'xray_tun',
        [bool]$AllowCnDirect = $true,
        [bool]$RequireHardenedDns = $true,
        [string[]]$ExpectedEgressIps = @(),
        [scriptblock]$PolicyCheckHook = $null,
        [scriptblock]$BasicProbeHook = $null,
        [scriptblock]$EgressProbeHook = $null
    )

    # 1. Policy Readback
    $policyFails = New-Object System.Collections.Generic.List[string]
    $policyStatus = 'Pass'
    $tunUp = $false
    if ($null -ne $PolicyCheckHook) {
        $pr = & $PolicyCheckHook
        if ($pr -and $pr.PSObject.Properties['Fails']) {
            foreach ($f in @($pr.Fails)) { if ($f) { $policyFails.Add([string]$f) } }
        }
        if ($pr -and $pr.PSObject.Properties['TunUp']) { $tunUp = [bool]$pr.TunUp }
    }
    else {
        $prof = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | Where-Object { $_.DefaultOutboundAction -ne 'Block' -or -not $_.Enabled })
        if ($prof.Count -gt 0) { $policyFails.Add('profiles not blocking: ' + (($prof | ForEach-Object { $_.Name }) -join ',')) }
        foreach ($rn in @('AI-Guard-Allow-TUN', 'AI-Guard-Allow-Node-TCP')) {
            $r = Get-NetFirewallRule -DisplayName $rn -ErrorAction SilentlyContinue | Select-Object -First 1
            if (-not $r -or $r.Enabled -ne 'True') { $policyFails.Add('missing/disabled rule: ' + $rn) }
        }
        if ($RequireHardenedDns) {
            $nrptOk = [bool](Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -like 'AI-Guard*' })
            $approvedDns = @('223.5.5.5', '223.6.6.6', '1.1.1.1', '127.0.0.1')
            $badDns = @()
            foreach ($a in (Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' -and $_.Name -ne $TunName -and $_.InterfaceDescription -notmatch 'Wintun|sing-tun|Mihomo|Loopback' })) {
                try {
                    foreach ($ip in @((Get-DnsClientServerAddress -InterfaceAlias $a.Name -AddressFamily IPv4 -ErrorAction Stop).ServerAddresses)) {
                        if ($ip -and ($approvedDns -notcontains $ip)) { $badDns += ($a.Name + '=' + $ip) }
                    }
                } catch { }
            }
            if (-not $nrptOk -and $badDns.Count -gt 0) { $policyFails.Add('DNS not hardened: ' + ($badDns -join '; ')) }
        }
        $tun = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' -and ($_.Name -in @($TunName, 'xray_tun', 'singbox_tun', 'mihomo_tun', 'Meta') -or $_.InterfaceDescription -match 'Wintun|sing-tun|Mihomo') } | Select-Object -First 1
        $tunUp = ($null -ne $tun)
        if (-not $tunUp) { $policyFails.Add('TUN not up') }
        if (-not (Get-Process -Name @('xray', 'sing-box', 'mihomo', 'mihomo-windows-amd64-v1') -ErrorAction SilentlyContinue)) { $policyFails.Add('proxy core not running') }
    }
    if ($policyFails.Count -gt 0) { $policyStatus = 'Fail' }

    # 2. Basic Connectivity (independent from proxy egress identity)
    $basicStatus = 'Unconfirmed'
    $basicDetail = ''
    if ($null -ne $BasicProbeHook) {
        $br = & $BasicProbeHook
        $basicStatus = [string]$br.Status
        $basicDetail = [string]$br.Detail
    }
    else {
        $probeUrl = if ($AllowCnDirect) { 'https://www.baidu.com' } else { 'https://www.cloudflare.com/cdn-cgi/trace' }
        try {
            if ([int][Net.ServicePointManager]::SecurityProtocol -ne 0) {
                [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
            }
            $req = [System.Net.HttpWebRequest]::Create($probeUrl)
            $req.Proxy = $null; $req.Timeout = 10000; $req.ReadWriteTimeout = 10000
            $resp = $req.GetResponse()
            $resp.Close()
            $basicStatus = 'Pass'
            $basicDetail = ('probe ' + $probeUrl + ' reachable')
        }
        catch {
            $basicStatus = 'Fail'
            $basicDetail = ('probe ' + $probeUrl + ' failed: ' + $_.Exception.Message)
        }
    }

    # 3. Proxy Egress Verification (supports explicit ExpectedEgressIps and chained proxies -> Unconfirmed when ambiguous)
    $egressStatus = 'Unconfirmed'
    $egressDetail = ''
    $observedIp = ''
    if ($null -ne $EgressProbeHook) {
        $er = & $EgressProbeHook $ExpectedEgressIps
        $egressStatus = [string]$er.Status
        $egressDetail = [string]$er.Detail
        if ($er.PSObject.Properties['ObservedIp']) { $observedIp = [string]$er.ObservedIp }
    }
    else {
        $expectedSet = @($ExpectedEgressIps | Where-Object { $_ } | ForEach-Object { ([string]$_).Trim() } | Select-Object -Unique)
        $isChainedConfig = $false
        if ($expectedSet.Count -eq 0 -and $V2rayNRoot) {
            $cfgPath = Join-Path $V2rayNRoot 'binConfigs\config.json'
            if (Test-Path -LiteralPath $cfgPath) {
                try {
                    $cfg = ([System.IO.File]::ReadAllText($cfgPath, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json -ErrorAction Stop
                    $outbounds = @($cfg.outbounds)
                    foreach ($ob in $outbounds) {
                        if ($ob -and (($ob.streamSettings -and $ob.streamSettings.sockopt -and $ob.streamSettings.sockopt.dialerProxy) -or
                                      ($ob.proxySettings -and $ob.proxySettings.tag) -or
                                      ($ob.detour))) {
                            $isChainedConfig = $true
                            break
                        }
                    }
                    if ((-not $isChainedConfig) -and (Get-Command Get-GuardProxyConfigEndpoints -ErrorAction SilentlyContinue)) {
                        $ep = Get-GuardProxyConfigEndpoints -Cfg $cfg
                        if ($ep -and $ep.Addresses) {
                            foreach ($addr in @($ep.Addresses)) {
                                if ($addr -match '^\d{1,3}(\.\d{1,3}){3}$') { $expectedSet += $addr }
                                else {
                                    try {
                                        $rq = [System.Net.HttpWebRequest]::Create('https://223.5.5.5/resolve?name=' + [uri]::EscapeDataString($addr) + '&type=A')
                                        $rq.Proxy = $null; $rq.Timeout = 4000
                                        $rs = $rq.GetResponse()
                                        try {
                                            $js = (New-Object System.IO.StreamReader($rs.GetResponseStream())).ReadToEnd() | ConvertFrom-Json
                                            $expectedSet += @($js.Answer | Where-Object { $_.type -eq 1 } | ForEach-Object { [string]$_.data })
                                        } finally { $rs.Close() }
                                    } catch { }
                                }
                            }
                            $expectedSet = @($expectedSet | Where-Object { $_ } | Select-Object -Unique)
                        }
                    }
                } catch { }
            }
        }

        try {
            if ([int][Net.ServicePointManager]::SecurityProtocol -ne 0) {
                [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
            }
            $erq = [System.Net.HttpWebRequest]::Create('https://api.ipify.org')
            $erq.Proxy = $null; $erq.Timeout = 10000
            $ers = $erq.GetResponse()
            try { $observedIp = (New-Object System.IO.StreamReader($ers.GetResponseStream())).ReadToEnd().Trim() } finally { $ers.Close() }

            if ($expectedSet.Count -eq 0) {
                $egressStatus = 'Unconfirmed'
                $egressDetail = if ($isChainedConfig) {
                    'observed egress ' + $observedIp + ' (chained proxy detected; pass -ExpectedEgressIps to assert exact landing IP)'
                }
                else {
                    'observed egress ' + $observedIp + ' (no comparable expected egress IP set configured)'
                }
            }
            elseif ($expectedSet -contains $observedIp) {
                $egressStatus = 'Pass'
                $egressDetail = 'egress ' + $observedIp + ' matches expected set (' + ($expectedSet -join ',') + ')'
            }
            else {
                $egressStatus = 'Fail'
                $egressDetail = 'egress ' + $observedIp + ' not in expected set (' + ($expectedSet -join ',') + ')'
            }
        }
        catch {
            $egressStatus = 'Unconfirmed'
            $egressDetail = 'egress echo endpoint unreachable: ' + $_.Exception.Message
        }
    }

    return [pscustomobject]@{
        PolicyReadback    = [pscustomobject]@{ Status = $policyStatus; Fails = [string[]]$policyFails.ToArray(); TunUp = $tunUp }
        BasicConnectivity = [pscustomobject]@{ Status = $basicStatus; Detail = $basicDetail }
        ProxyEgress       = [pscustomobject]@{ Status = $egressStatus; ObservedIp = $observedIp; Detail = $egressDetail }
        CanCommit         = ($policyStatus -eq 'Pass') -and ($basicStatus -ne 'Fail') -and ($egressStatus -ne 'Fail')
    }
}

function Invoke-GuardCommitFlow {
    param(
        [Parameter(Mandatory = $true)][string]$Root,
        [string]$V2rayNRoot = '',
        [string]$TunName = 'xray_tun',
        [switch]$SkipInstallTasks,
        [string]$ModeScriptPath = '',
        [string]$CommittedBy = '',
        [scriptblock]$InstallTasksHook = $null,
        [scriptblock]$VerifyTasksHook = $null,
        [scriptblock]$CancelRollbackHook = $null,
        [scriptblock]$VerifyRollbackRemovedHook = $null
    )

    $backupDir = Join-Path $Root 'backup'
    $logDir = Join-Path $Root 'logs'
    New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
    New-Item -ItemType Directory -Path $logDir -Force | Out-Null

    $stagePath = Join-Path $backupDir 'commit-stage.json'
    $committedPath = Join-Path $logDir 'committed.txt'

    $writeStage = {
        param([string]$StageName, [string]$DetailText)
        $stObj = [pscustomobject]@{
            Version   = $script:GuardRecoveryVersion
            Stage     = $StageName
            Detail    = $DetailText
            UpdatedAt = (Get-Date).ToString('o')
        }
        Write-GuardUtf8NoBomAtomic -Path $stagePath -Content (($stObj | ConvertTo-Json -Depth 4) + [Environment]::NewLine)
    }

    # Step 1: Determine whether event monitoring tasks are required (honors -SkipInstallTasks and policy ZeroResidentMonitor=false)
    $tasksRequired = -not [bool]$SkipInstallTasks
    $policyFile = Join-Path $backupDir 'guard-policy.json'
    if ($tasksRequired -and (Test-Path -LiteralPath $policyFile)) {
        try {
            $pObj = ([System.IO.File]::ReadAllText($policyFile, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json -ErrorAction Stop
            if ($pObj -and $pObj.PSObject.Properties['ZeroResidentMonitor'] -and ($pObj.ZeroResidentMonitor -is [bool]) -and (-not [bool]$pObj.ZeroResidentMonitor)) {
                $tasksRequired = $false
            }
        } catch { }
    }

    $tasksStatus = if ($tasksRequired) { 'Pending' } else { 'SkippedByPolicy' }
    $rollbackCancelled = $false
    $errors = New-Object System.Collections.Generic.List[string]
    & $writeStage 'Preparing' ('tasksRequired=' + $tasksRequired)

    # Step 2: Install & read back monitoring tasks BEFORE cancelling AI-Guard-Test-Rollback (R09, R10)
    if ($tasksRequired) {
        $resolvedMode = $ModeScriptPath
        if (-not $resolvedMode) {
            $c1 = Join-Path (Join-Path $Root 'scripts') '07-mode.ps1'
            $c2 = Join-Path $Root '07-mode.ps1'
            $resolvedMode = if (Test-Path -LiteralPath $c1) { $c1 } elseif (Test-Path -LiteralPath $c2) { $c2 } else { $c1 }
        }

        if (-not (Test-Path -LiteralPath $resolvedMode)) {
            $err = 'required task installer script missing: ' + $resolvedMode
            $errors.Add($err)
            $tasksStatus = 'Failed'
            & $writeStage 'FailedTasksMissingScript' $err
            return [pscustomobject]@{
                Success           = $false
                ExitCode          = 3
                TasksRequired     = $true
                TasksStatus       = $tasksStatus
                RollbackCancelled = $false
                CommittedWritten  = $false
                Errors            = [string[]]$errors.ToArray()
            }
        }

        & $writeStage 'InstallingTasks' $resolvedMode
        $installRc = 0
        try {
            if ($null -ne $InstallTasksHook) {
                $installRc = [int](& $InstallTasksHook $resolvedMode)
            }
            else {
                $psExe = (Get-Process -Id $PID).Path
                if (-not $psExe -or -not (Test-Path -LiteralPath $psExe)) { $psExe = 'powershell.exe' }
                $argsList = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $resolvedMode, '-InstallTasks', '-Root', $Root, '-TunName', $TunName)
                if ($V2rayNRoot) { $argsList += @('-V2rayNRoot', $V2rayNRoot) }
                & $psExe @argsList
                $installRc = if ($null -ne $LASTEXITCODE) { [int]$LASTEXITCODE } else { 0 }
            }
        }
        catch {
            $installRc = 3
            $errors.Add('task installer threw exception: ' + $_.Exception.Message)
        }

        if ($installRc -ne 0) {
            $err = '07-mode.ps1 -InstallTasks exited with code ' + $installRc
            $errors.Add($err)
            $tasksStatus = 'Failed'
            & $writeStage 'FailedTasksInstall' $err
            return [pscustomobject]@{
                Success           = $false
                ExitCode          = 3
                TasksRequired     = $true
                TasksStatus       = $tasksStatus
                RollbackCancelled = $false
                CommittedWritten  = $false
                Errors            = [string[]]$errors.ToArray()
            }
        }

        $tasksVerified = $false
        try {
            if ($null -ne $VerifyTasksHook) {
                $tasksVerified = [bool](& $VerifyTasksHook)
            }
            else {
                $evT = Get-ScheduledTask -TaskName 'AI-Guard-Mode-Event' -ErrorAction SilentlyContinue
                $fbT = Get-ScheduledTask -TaskName 'AI-Guard-Mode-Fallback' -ErrorAction SilentlyContinue
                $tasksVerified = ($null -ne $evT) -and ($null -ne $fbT)
            }
        }
        catch {
            $errors.Add('task readback error: ' + $_.Exception.Message)
            $tasksVerified = $false
        }

        if (-not $tasksVerified) {
            $err = 'monitoring tasks readback verification failed (AI-Guard-Mode-Event / AI-Guard-Mode-Fallback missing)'
            $errors.Add($err)
            $tasksStatus = 'Failed'
            & $writeStage 'FailedTasksReadback' $err
            return [pscustomobject]@{
                Success           = $false
                ExitCode          = 3
                TasksRequired     = $true
                TasksStatus       = $tasksStatus
                RollbackCancelled = $false
                CommittedWritten  = $false
                Errors            = [string[]]$errors.ToArray()
            }
        }
        $tasksStatus = 'InstalledAndVerified'
    }

    # Step 3: Cancel AI-Guard-Test-Rollback ONLY after all required steps & readbacks succeeded
    & $writeStage 'CancellingRollbackTimer' 'removing AI-Guard-Test-Rollback'
    try {
        if ($null -ne $CancelRollbackHook) {
            & $CancelRollbackHook
        }
        else {
            $rbTask = Get-ScheduledTask -TaskName 'AI-Guard-Test-Rollback' -ErrorAction SilentlyContinue
            if ($rbTask) {
                Unregister-ScheduledTask -TaskName 'AI-Guard-Test-Rollback' -Confirm:$false -ErrorAction Stop
            }
        }
        $removedOk = $false
        if ($null -ne $VerifyRollbackRemovedHook) {
            $removedOk = [bool](& $VerifyRollbackRemovedHook)
        }
        else {
            $removedOk = ($null -eq (Get-ScheduledTask -TaskName 'AI-Guard-Test-Rollback' -ErrorAction SilentlyContinue))
        }
        if (-not $removedOk) {
            throw 'AI-Guard-Test-Rollback still registered after cancellation'
        }
        $rollbackCancelled = $true
    }
    catch {
        $err = 'failed to cancel AI-Guard-Test-Rollback: ' + $_.Exception.Message
        $errors.Add($err)
        & $writeStage 'FailedRollbackCancel' $err
        return [pscustomobject]@{
            Success           = $false
            ExitCode          = 4
            TasksRequired     = $tasksRequired
            TasksStatus       = $tasksStatus
            RollbackCancelled = $false
            CommittedWritten  = $false
            Errors            = [string[]]$errors.ToArray()
        }
    }

    # Step 4: Write logs\committed.txt with accurate current version
    $who = if ($CommittedBy) { $CommittedBy } else {
        try { [System.Security.Principal.WindowsIdentity]::GetCurrent().Name } catch { 'unknown' }
    }
    $commitLines = @(
        ('version: ' + $script:GuardRecoveryVersion),
        ('committed: ' + (Get-Date).ToString('o')),
        ('user: ' + $who),
        ('tasks: ' + $tasksStatus)
    ) -join [Environment]::NewLine
    Write-GuardUtf8NoBomAtomic -Path $committedPath -Content ($commitLines + [Environment]::NewLine)
    & $writeStage 'Committed' ('version=' + $script:GuardRecoveryVersion + ', tasks=' + $tasksStatus)

    return [pscustomobject]@{
        Success           = $true
        ExitCode          = 0
        TasksRequired     = $tasksRequired
        TasksStatus       = $tasksStatus
        RollbackCancelled = $rollbackCancelled
        CommittedWritten  = $true
        CommittedPath     = $committedPath
        Errors            = [string[]]@()
    }
}

# ==============================================================================
# 5. Structured Rescue Engine Core (R01, R02)
# ==============================================================================

function Invoke-GuardRescueEngine {
    param(
        [ValidateSet('Quick', 'Uninstall', 'SystemReset')][string]$Mode = 'Quick',
        [Parameter(Mandatory = $true)][string]$Root,
        [Parameter(Mandatory = $true)][object[]]$Steps,
        [Parameter(Mandatory = $true)][scriptblock]$VerifyLocalHook,
        [Parameter(Mandatory = $true)][scriptblock]$VerifyDnsHook,
        [Parameter(Mandatory = $true)][scriptblock]$VerifyExternalHook
    )

    $results = New-Object System.Collections.Generic.List[object]
    $requiredFailed = New-Object System.Collections.Generic.List[string]
    $requiredSucceeded = 0

    foreach ($st in @($Steps)) {
        if (-not $st) { continue }
        $sName = [string]$st.Name
        $sReq = if ($st.PSObject.Properties['Required']) { [bool]$st.Required } else { $true }
        $sStatus = 'Failed'
        $sDetail = ''
        try {
            $out = & $st.Action
            if ($out -is [bool]) {
                $sStatus = if ($out) { 'OK' } else { 'Failed' }
                $sDetail = if ($out) { 'completed' } else { 'step returned false' }
            }
            elseif ($out -and $out.PSObject.Properties['Status']) {
                $sStatus = [string]$out.Status
                $sDetail = if ($out.PSObject.Properties['Detail']) { [string]$out.Detail } else { '' }
            }
            else {
                $sStatus = 'OK'
                $sDetail = if ($out) { [string]$out } else { 'completed' }
            }
        }
        catch {
            $sStatus = 'Failed'
            $sDetail = $_.Exception.Message
        }

        if ($sStatus -in @('OK', 'Skipped', 'AlreadyClean')) {
            if ($sReq) { $requiredSucceeded++ }
        }
        elseif ($sReq) {
            $requiredFailed.Add($sName + ': ' + $sDetail)
        }

        $results.Add([pscustomobject]@{
            Name     = $sName
            Required = $sReq
            Status   = $sStatus
            Detail   = $sDetail
        })
    }

    $localVer = [pscustomobject]@{ Status = 'Fail'; Detail = 'local verification did not run' }
    try { $localVer = & $VerifyLocalHook } catch { $localVer = [pscustomobject]@{ Status = 'Fail'; Detail = $_.Exception.Message } }

    $dnsVer = [pscustomobject]@{ Status = 'Unconfirmed'; Detail = 'DNS verification did not run' }
    try { $dnsVer = & $VerifyDnsHook } catch { $dnsVer = [pscustomobject]@{ Status = 'Unconfirmed'; Detail = $_.Exception.Message } }

    $extVer = [pscustomobject]@{ Status = 'Unconfirmed'; Detail = 'external connectivity probe did not run' }
    try { $extVer = & $VerifyExternalHook } catch { $extVer = [pscustomobject]@{ Status = 'Unconfirmed'; Detail = $_.Exception.Message } }

    $backupDir = Join-Path $Root 'backup'
    $verdict = 'Failed'
    $exitCode = 1
    $retryHint = ''

    if ($requiredFailed.Count -gt 0 -or $localVer.Status -ne 'Pass') {
        if ($requiredSucceeded -gt 0) {
            $verdict = 'PartialRecovery'
            $exitCode = 2
        }
        else {
            $verdict = 'Failed'
            $exitCode = 1
        }
        $retryHint = 'Original backups and recovery metadata were preserved under ' + $backupDir + '. Fix the failed step(s) above and re-run rescue or 09-rollback.ps1.'
    }
    elseif ($extVer.Status -eq 'Pass' -and $dnsVer.Status -eq 'Pass') {
        $verdict = 'Recovered'
        $exitCode = 0
        $retryHint = ''
    }
    else {
        # R02: Local recovery succeeded, but external service/DNS could not be confirmed.
        # Do NOT infer local recovery failure from external unreachability.
        $verdict = 'RecoveredConnectivityUnconfirmed'
        $exitCode = 10
        $retryHint = 'Local AI-Net-Guard blocks are cleared, but external reachability could not be confirmed. Check physical network / ISP / router connectivity.'
    }

    return [pscustomobject]@{
        Mode                 = $Mode
        Verdict              = $verdict
        ExitCode             = $exitCode
        Steps                = [object[]]$results.ToArray()
        FailedRequiredSteps  = [string[]]$requiredFailed.ToArray()
        LocalRecovery        = $localVer
        LocalDns             = $dnsVer
        ExternalConnectivity = $extVer
        PreservedBackupDir   = $backupDir
        RetryHint            = $retryHint
    }
}
