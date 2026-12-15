# AI-Net-Guard v5.10.10 - shared recovery, baseline integrity, adapter GUID matching,
# scoped system proxy management, commit orchestration, and rescue engine helpers.
# Pure ASCII script. Compatible with Windows PowerShell 5.1 and PowerShell 7.x.

$script:GuardRecoveryVersion = '5.10.10'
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

function Write-GuardOperationJournalState {
    param([Parameter(Mandatory = $true)][object]$Journal)
    $payload = [pscustomobject]@{
        SchemaVersion        = 2
        OperationId          = [string]$Journal.OperationId
        OperationType        = [string]$Journal.OperationType
        StartedAt            = [string]$Journal.StartedAt
        UpdatedAt            = [string]$Journal.UpdatedAt
        CompletedAt          = $Journal.CompletedAt
        OverallStatus        = [string]$Journal.OverallStatus
        ExitCode             = $Journal.ExitCode
        DesiredPolicy        = $Journal.DesiredPolicy
        ActualSystemSnapshot = $Journal.ActualSystemSnapshot
        ActualAfterSnapshot  = $Journal.ActualAfterSnapshot
        Steps                = [object[]]$Journal.Steps.ToArray()
    }
    Write-GuardUtf8NoBomAtomic -Path $Journal.JournalPath -Content (($payload | ConvertTo-Json -Depth 10) + [Environment]::NewLine)
}

function Start-GuardOperationJournal {
    param(
        [Parameter(Mandatory = $true)][string]$BackupDir,
        [Parameter(Mandatory = $true)][string]$OperationType,
        [AllowNull()]$DesiredPolicy = $null,
        [AllowNull()]$ActualSystemSnapshot = $null,
        [string]$OperationId = '',
        [string]$Note = 'pre-apply'
    )
    New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null
    $now = (Get-Date).ToString('o')
    $opId = if ($OperationId) { $OperationId } else { 'op-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + ([guid]::NewGuid().ToString('N').Substring(0, 8)) }

    # Keep the evidence of an unfinished operation before this run replaces the journal.
    $journalPath = Join-Path $BackupDir 'last-apply-steps.json'
    if (Test-Path -LiteralPath $journalPath) {
        try {
            $prior = ([System.IO.File]::ReadAllText($journalPath, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json -ErrorAction Stop
            if ($prior -and $prior.PSObject.Properties['OverallStatus'] -and ([string]$prior.OverallStatus -eq 'InProgress')) {
                Copy-Item -LiteralPath $journalPath -Destination (Join-Path $BackupDir 'last-apply-steps.interrupted.json') -Force -ErrorAction Stop
            }
        }
        catch { }
    }

    $lastPath = Join-Path $BackupDir 'pre-apply-last.json'
    $prevPath = Join-Path $BackupDir 'pre-apply-prev.json'
    if (Test-Path -LiteralPath $lastPath) {
        try { Copy-Item -LiteralPath $lastPath -Destination $prevPath -Force -ErrorAction Stop } catch { }
    }
    $pre = [pscustomobject]@{
        SchemaVersion        = 2
        OperationId          = $opId
        CreatedAt            = $now
        Note                 = $Note
        Policy               = $DesiredPolicy
        DesiredPolicy        = $DesiredPolicy
        ActualSystemSnapshot = $ActualSystemSnapshot
    }
    Write-GuardUtf8NoBomAtomic -Path $lastPath -Content (($pre | ConvertTo-Json -Depth 10) + [Environment]::NewLine)

    $journal = [pscustomobject]@{
        SchemaVersion        = 2
        OperationId          = $opId
        OperationType        = $OperationType
        StartedAt            = $now
        UpdatedAt            = $now
        CompletedAt          = $null
        OverallStatus        = 'InProgress'
        ExitCode             = $null
        DesiredPolicy        = $DesiredPolicy
        ActualSystemSnapshot = $ActualSystemSnapshot
        ActualAfterSnapshot  = $null
        Steps                = (New-Object System.Collections.Generic.List[object])
        BackupDir            = $BackupDir
        JournalPath          = (Join-Path $BackupDir 'last-apply-steps.json')
    }
    Write-GuardOperationJournalState -Journal $journal
    return $journal
}

function Add-GuardOperationStep {
    param(
        [Parameter(Mandatory = $true)][object]$Journal,
        [Parameter(Mandatory = $true)][string]$Step,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Before,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Target,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Readback,
        [Parameter(Mandatory = $true)][string]$Status,
        [AllowEmptyString()][string]$Detail = ''
    )
    if ($null -eq $Journal) { throw 'Cannot record an operation step without a journal' }
    $Journal.Steps.Add([pscustomobject]@{
        Step       = $Step
        Before     = $Before
        Target     = $Target
        Readback   = $Readback
        Status     = $Status
        Detail     = $Detail
        RecordedAt = (Get-Date).ToString('o')
    })
    $Journal.UpdatedAt = (Get-Date).ToString('o')
    Write-GuardOperationJournalState -Journal $Journal
    return $Journal
}

function Complete-GuardOperationJournal {
    param(
        [Parameter(Mandatory = $true)][object]$Journal,
        [Parameter(Mandatory = $true)][string]$OverallStatus,
        [Parameter(Mandatory = $true)][int]$ExitCode,
        [AllowNull()]$ActualAfterSnapshot = $null
    )
    if ($null -eq $Journal) { throw 'Cannot complete a null journal' }
    if ($PSBoundParameters.ContainsKey('ActualAfterSnapshot')) {
        $Journal.ActualAfterSnapshot = $ActualAfterSnapshot
    }
    $Journal.OverallStatus = $OverallStatus
    $Journal.ExitCode = $ExitCode
    $Journal.CompletedAt = (Get-Date).ToString('o')
    $Journal.UpdatedAt = $Journal.CompletedAt
    Write-GuardOperationJournalState -Journal $Journal
    return $Journal
}

function Get-GuardInterruptedOperationState {
    param([Parameter(Mandatory = $true)][string]$BackupDir)

    $journalPath = Join-Path $BackupDir 'last-apply-steps.json'
    $journalInterrupted = $false
    $opId = ''
    $opType = ''
    $startedAt = ''
    $lastStep = ''
    if (Test-Path -LiteralPath $journalPath) {
        try {
            $j = ([System.IO.File]::ReadAllText($journalPath, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json -ErrorAction Stop
            if ($j -and $j.PSObject.Properties['OverallStatus'] -and ([string]$j.OverallStatus -eq 'InProgress')) {
                $journalInterrupted = $true
                if ($j.PSObject.Properties['OperationId']) { $opId = [string]$j.OperationId }
                if ($j.PSObject.Properties['OperationType']) { $opType = [string]$j.OperationType }
                if ($j.PSObject.Properties['StartedAt']) { $startedAt = [string]$j.StartedAt }
                $completed = @(@($j.Steps) | Where-Object { $_ -and $_.PSObject.Properties['Status'] -and ([string]$_.Status -ne 'Failed') })
                if ($completed.Count -gt 0) { $lastStep = [string]$completed[$completed.Count - 1].Step }
            }
        }
        catch { }
    }

    $proxyState = Get-GuardInterruptedProxyState -BackupDir $BackupDir
    $proxySids = [string[]]@($proxyState.InterruptedSids)
    $hasInterrupted = ($journalInterrupted -or ($proxySids.Count -gt 0))

    $parts = New-Object System.Collections.Generic.List[string]
    if ($journalInterrupted) {
        $parts.Add('operation ' + $opId + ' (' + $opType + ', started ' + $startedAt + ') is still InProgress; last completed step=' + $(if ($lastStep) { $lastStep } else { '<none>' }))
    }
    if ($proxySids.Count -gt 0) {
        $parts.Add('system proxy write interrupted for SID(s): ' + ($proxySids -join ', '))
    }
    $summary = if ($hasInterrupted) { 'Interrupted AI-Net-Guard operation detected: ' + ($parts -join '; ') } else { 'No interrupted AI-Net-Guard operation' }

    return [pscustomobject]@{
        HasInterrupted      = $hasInterrupted
        OperationId         = $opId
        OperationType       = $opType
        StartedAt           = $startedAt
        LastCompletedStep   = $lastStep
        InterruptedProxySids = $proxySids
        JournalInProgress   = $journalInterrupted
        ProxyState          = $proxyState
        Summary             = $summary
    }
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
        [AllowNull()][object[]]$HotplugEntries = @(),
        [string]$BackupDir = '',
        [AllowNull()][hashtable]$CurrentDnsMap = $null
    )

    $ownershipLedger = @{}
    if ($BackupDir) { $ownershipLedger = Read-GuardAdapterOwnershipLedger -BackupDir $BackupDir }
    $dnsLookup = $CurrentDnsMap
    $userModifiedDns = New-Object System.Collections.Generic.List[object]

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

    $classifyBaselineDns = {
        param($Target, [string]$OrigName, $BackupEntry = $null)
        $result = [pscustomobject]@{
            SkipDnsUserModified = $false
            CurrentDns          = [string[]]@()
            LastWrittenDns      = [string[]]@()
            Classification      = ''
            UserModifiedReason  = ''
        }
        if ($null -ne $BackupEntry) {
            $bExplicitIncomplete = ($BackupEntry.PSObject.Properties['DnsBackupComplete'] -and ($BackupEntry.DnsBackupComplete -eq $false))
            $bWasStatic = [bool]($BackupEntry.PSObject.Properties['WasStatic'] -and $BackupEntry.WasStatic)
            $bServers = if ($BackupEntry.PSObject.Properties['Ipv4Servers'] -and $null -ne $BackupEntry.Ipv4Servers) { @($BackupEntry.Ipv4Servers | Where-Object { $_ }) } else { @() }
            if ($bExplicitIncomplete -or ($bWasStatic -and $bServers.Count -eq 0)) {
                $bErr = if ($BackupEntry.PSObject.Properties['DnsBackupError'] -and $BackupEntry.DnsBackupError) { [string]$BackupEntry.DnsBackupError } else { 'original static DNS server list missing' }
                $result.SkipDnsUserModified = $true
                $result.Classification = 'DnsBackupIncomplete'
                $result.UserModifiedReason = 'original DNS backup incomplete (' + $bErr + '); preserved current DNS to avoid overwriting with DHCP'
                $userModifiedDns.Add([pscustomobject]@{
                    CurrentAlias   = [string]$Target.Name
                    InterfaceGuid  = ConvertTo-GuardNormalizedGuid -Guid ([string]$Target.InterfaceGuid)
                    OriginalName   = $OrigName
                    CurrentDns     = [string[]]@()
                    LastWrittenDns = [string[]]@()
                    Classification = 'DnsBackupIncomplete'
                    Reason         = $result.UserModifiedReason
                })
                return $result
            }
        }
        $guidKey = ConvertTo-GuardNormalizedGuid -Guid ([string]$Target.InterfaceGuid)
        if (-not $guidKey -or -not $ownershipLedger.ContainsKey($guidKey)) { return $result }
        $ownEntry = $ownershipLedger[$guidKey]
        if (-not $ownEntry.PSObject.Properties['LastWrittenDns'] -or $null -eq $ownEntry.LastWrittenDns) { return $result }
        $lastDns = @($ownEntry.LastWrittenDns | Where-Object { $null -ne $_ -and ([string]$_).Trim() } | ForEach-Object { ([string]$_).Trim() })
        if ($lastDns.Count -eq 0) { return $result }

        $curDns = $null
        if ($null -ne $dnsLookup) {
            $rawGuid = ([string]$guidKey).Trim('{', '}')
            foreach ($key in @($guidKey, $rawGuid, ([string]$Target.Name))) {
                if ($key -and $dnsLookup.ContainsKey($key)) {
                    $v = $dnsLookup[$key]
                    if ($null -ne $v -and $v.PSObject.Properties['ServerAddresses']) { $v = $v.ServerAddresses }
                    $curDns = @($v | Where-Object { $null -ne $_ -and ([string]$_).Trim() } | ForEach-Object { ([string]$_).Trim() })
                    break
                }
            }
        }
        else {
            try {
                $d = Get-DnsClientServerAddress -InterfaceAlias ([string]$Target.Name) -AddressFamily IPv4 -ErrorAction Stop
                $curDns = @($d.ServerAddresses | Where-Object { $null -ne $_ -and ([string]$_).Trim() } | ForEach-Object { ([string]$_).Trim() })
            }
            catch { $curDns = $null }
        }
        # Unreadable DNS must never be silently overwritten when we own the prior write.
        if ($null -eq $curDns) {
            $result.SkipDnsUserModified = $true
            $result.LastWrittenDns = [string[]]$lastDns
            $result.Classification = 'DnsUnreadable'
            $result.UserModifiedReason = 'current DNS could not be read; preserved current setting to avoid silent overwrite (confirm manually)'
            $userModifiedDns.Add([pscustomobject]@{
                CurrentAlias   = [string]$Target.Name
                InterfaceGuid  = $guidKey
                OriginalName   = $OrigName
                CurrentDns     = [string[]]@()
                LastWrittenDns = [string[]]$lastDns
                Classification = 'DnsUnreadable'
                Reason         = $result.UserModifiedReason
            })
            return $result
        }

        if ((ConvertTo-GuardDnsSetText $curDns) -ne (ConvertTo-GuardDnsSetText $lastDns)) {
            $result.SkipDnsUserModified = $true
            $result.CurrentDns = [string[]]$curDns
            $result.LastWrittenDns = [string[]]$lastDns
            $result.Classification = 'OwnedUserModified'
            $result.UserModifiedReason = 'current DNS (' + ($curDns -join ',') + ') differs from last AI-Net-Guard write (' + ($lastDns -join ',') + '); preserved user DNS change'
            $userModifiedDns.Add([pscustomobject]@{
                CurrentAlias   = [string]$Target.Name
                InterfaceGuid  = $guidKey
                OriginalName   = $OrigName
                CurrentDns     = [string[]]$curDns
                LastWrittenDns = [string[]]$lastDns
                Classification = 'OwnedUserModified'
                Reason         = $result.UserModifiedReason
            })
        }
        return $result
    }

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
        $entryDnsIncomplete = ($entry.PSObject.Properties['DnsBackupComplete'] -and ($entry.DnsBackupComplete -eq $false)) -or ($wasStatic -and $ipv4Servers.Count -eq 0)
        $entryDnsBackupError = if ($entry.PSObject.Properties['DnsBackupError'] -and $entry.DnsBackupError) { [string]$entry.DnsBackupError } else { '' }

        if ($origGuid) {
            if ($liveByGuid.ContainsKey($origGuid)) {
                $target = $liveByGuid[$origGuid]
                [void]$claimedGuids.Add($origGuid)
                [void]$claimedAliases.Add($target.Name)
                $dnsClass = & $classifyBaselineDns $target $origName $entry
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
                    SkipDnsUserModified = [bool]$dnsClass.SkipDnsUserModified
                    CurrentDns          = [string[]]$dnsClass.CurrentDns
                    LastWrittenDns      = [string[]]$dnsClass.LastWrittenDns
                    UserModifiedClassification = [string]$dnsClass.Classification
                    UserModifiedReason  = [string]$dnsClass.UserModifiedReason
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
                    OriginalName      = $origName
                    InterfaceGuid     = $origGuid
                    Description       = $origDesc
                    WasStatic         = $wasStatic
                    Ipv4Servers       = [string[]]$ipv4Servers
                    HasIpv6State      = $hasIpv6Prop
                    Ipv6Binding       = $ipv6Binding
                    DnsBackupComplete = (-not $entryDnsIncomplete)
                    DnsBackupError    = $entryDnsBackupError
                    Source            = 'Baseline'
                    Reason            = $reason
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
            $dnsClass = & $classifyBaselineDns $target $origName $entry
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
                SkipDnsUserModified = [bool]$dnsClass.SkipDnsUserModified
                CurrentDns          = [string[]]$dnsClass.CurrentDns
                LastWrittenDns      = [string[]]$dnsClass.LastWrittenDns
                UserModifiedClassification = [string]$dnsClass.Classification
                UserModifiedReason  = [string]$dnsClass.UserModifiedReason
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
                    SkipDnsUserModified = $false
                    CurrentDns          = [string[]]@()
                    LastWrittenDns      = [string[]]@()
                    UserModifiedReason  = ''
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
                    SkipDnsUserModified = $false
                    CurrentDns          = [string[]]@()
                    LastWrittenDns      = [string[]]@()
                    UserModifiedReason  = ''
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
        UserModifiedDns     = [object[]]$userModifiedDns.ToArray()
        RestoredCount       = $toRestore.Count
        DisconnectedCount   = $disconnected.Count
        ConfirmationCount   = $needsConfirm.Count
        UserModifiedDnsCount = $userModifiedDns.Count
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
        Adapters      = [object[]]@($items)
    }
    Write-GuardUtf8NoBomAtomic -Path $path -Content (($payload | ConvertTo-Json -Depth 6) + [Environment]::NewLine)
    return $path
}

function Resolve-GuardAdapterDnsBackupEntry {
    param(
        [string]$Name = '',
        [string]$InterfaceGuid = '',
        [string]$Description = '',
        [bool]$DnsReadOk = $false,
        [AllowNull()][object[]]$Servers = @(),
        [bool]$RegReadOk = $false,
        [AllowNull()][string]$RegNameServer = '',
        [AllowNull()]$Ipv6Binding = $null
    )

    $cleanServers = [string[]]@($Servers | Where-Object { $null -ne $_ -and -not [string]::IsNullOrWhiteSpace([string]$_) } | ForEach-Object { ([string]$_).Trim() })
    $hasRegNameServer = (-not [string]::IsNullOrWhiteSpace($RegNameServer))
    $wasStatic = [bool]($RegReadOk -and $hasRegNameServer)
    $dnsBackupComplete = $true
    $dnsBackupError = ''

    if (-not $DnsReadOk) {
        $dnsBackupComplete = $false
        $dnsBackupError = if ($wasStatic) {
            'adapter uses static DNS (registry NameServer set) but Get-DnsClientServerAddress failed'
        }
        else {
            'Get-DnsClientServerAddress failed; refusing to assume DHCP'
        }
    }
    elseif (-not $RegReadOk) {
        $dnsBackupComplete = $false
        $dnsBackupError = 'interface registry NameServer could not be read; refusing to assume DHCP'
    }
    elseif ($wasStatic -and $cleanServers.Count -eq 0) {
        $dnsBackupComplete = $false
        $dnsBackupError = 'adapter is marked static DNS (registry NameServer set) but original IPv4 server list is empty'
    }

    return [pscustomobject]@{
        Name              = $Name
        InterfaceGuid     = $InterfaceGuid
        Description       = $Description
        Ipv4Servers       = $cleanServers
        WasStatic         = $wasStatic
        Ipv6Binding       = $Ipv6Binding
        DnsReadOk         = $DnsReadOk
        RegReadOk         = $RegReadOk
        DnsBackupComplete = $dnsBackupComplete
        DnsBackupError    = $dnsBackupError
    }
}

function Get-GuardIncompleteDnsBackupGuidSet {
    param(
        [AllowNull()][object[]]$DnsBackupEntries = $null,
        [string]$BackupDir = ''
    )

    $set = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $entries = $DnsBackupEntries
    if ($null -eq $entries -and $BackupDir) {
        try {
            $bState = Get-GuardBaselineState -BackupDir $BackupDir
            if ($bState -and $bState.HasDns -and $bState.DnsPath -and (Test-Path -LiteralPath $bState.DnsPath)) {
                $raw = [System.IO.File]::ReadAllText($bState.DnsPath, [System.Text.Encoding]::UTF8).TrimStart([char]0xFEFF)
                $obj = $raw | ConvertFrom-Json -ErrorAction Stop
                if ($obj -and $obj.PSObject.Properties['Dns'] -and $obj.Dns) { $entries = @($obj.Dns) }
            }
        }
        catch { $entries = @() }
    }
    foreach ($e in @($entries)) {
        if (-not $e) { continue }
        $isExplicitIncomplete = ($e.PSObject.Properties['DnsBackupComplete'] -and ($e.DnsBackupComplete -eq $false))
        $isStaticEmpty = ([bool]($e.PSObject.Properties['WasStatic'] -and $e.WasStatic) -and
            @($e.Ipv4Servers | Where-Object { $null -ne $_ -and -not [string]::IsNullOrWhiteSpace([string]$_) }).Count -eq 0)
        if ($isExplicitIncomplete -or $isStaticEmpty) {
            if ($e.PSObject.Properties['InterfaceGuid'] -and $e.InterfaceGuid) {
                $g = ConvertTo-GuardNormalizedGuid -Guid ([string]$e.InterfaceGuid)
                if ($g) { [void]$set.Add($g) }
            }
            if ($e.PSObject.Properties['Name'] -and $e.Name) {
                [void]$set.Add('name:' + ([string]$e.Name).ToLowerInvariant())
            }
        }
    }
    return $set
}

function Test-GuardAdapterDnsWriteAllowed {
    param(
        [AllowNull()]$Adapter,
        [AllowNull()][object]$IncompleteSet = $null
    )

    if ($null -eq $Adapter -or $null -eq $IncompleteSet -or $IncompleteSet.Count -eq 0) { return $true }
    $gRaw = ''
    if ($Adapter.PSObject.Properties['InterfaceGuid'] -and $Adapter.InterfaceGuid) { $gRaw = [string]$Adapter.InterfaceGuid }
    elseif ($Adapter.PSObject.Properties['Id'] -and $Adapter.Id) { $gRaw = [string]$Adapter.Id }
    if ($gRaw) {
        $g = ConvertTo-GuardNormalizedGuid -Guid $gRaw
        if ($g -and $IncompleteSet.Contains($g)) { return $false }
    }
    if ($Adapter.PSObject.Properties['Name'] -and $Adapter.Name) {
        if ($IncompleteSet.Contains('name:' + ([string]$Adapter.Name).ToLowerInvariant())) { return $false }
    }
    return $true
}

function Read-GuardPendingAdapterRestore {
    param([Parameter(Mandatory = $true)][string]$BackupDir)

    $path = Join-Path $BackupDir 'pending-adapter-restore.json'
    if (-not (Test-Path -LiteralPath $path)) {
        return [pscustomobject]@{
            Exists        = $false
            ReadFailed    = $false
            Path          = $path
            Items         = [object[]]@()
            DnsBackupPath = ''
            ErrorMessage  = ''
        }
    }

    try {
        $raw = [System.IO.File]::ReadAllText($path, [System.Text.Encoding]::UTF8).TrimStart([char]0xFEFF)
        if ([string]::IsNullOrWhiteSpace($raw)) {
            throw 'pending-adapter-restore.json is empty'
        }
        $obj = $raw | ConvertFrom-Json -ErrorAction Stop
        if ($null -eq $obj -or -not ($obj -is [psobject]) -or -not ($obj.PSObject.Properties.Name -contains 'Adapters')) {
            throw 'pending-adapter-restore.json missing required Adapters field'
        }
        if ($null -eq $obj.Adapters -or ($obj.Adapters -is [string]) -or ($obj.Adapters -is [ValueType])) {
            throw 'pending-adapter-restore.json has invalid Adapters field'
        }
        $items = @($obj.Adapters)
        foreach ($chkItem in $items) {
            $hasId = ($null -ne $chkItem) -and ($chkItem -is [psobject]) -and (
                ($chkItem.PSObject.Properties['InterfaceGuid'] -and -not [string]::IsNullOrWhiteSpace([string]$chkItem.InterfaceGuid)) -or
                ($chkItem.PSObject.Properties['OriginalName'] -and -not [string]::IsNullOrWhiteSpace([string]$chkItem.OriginalName)) -or
                ($chkItem.PSObject.Properties['Name'] -and -not [string]::IsNullOrWhiteSpace([string]$chkItem.Name))
            )
            if (-not $hasId) {
                throw 'pending-adapter-restore.json contains malformed adapter entry'
            }
            $chkSource = if ($chkItem.PSObject.Properties['Source'] -and $chkItem.Source) { [string]$chkItem.Source } else { '' }
            $chkHotplug = ($chkSource -in @('Hotplug', 'HotplugLegacy'))
            $chkMarkedIncomplete = ($chkItem.PSObject.Properties['DnsBackupComplete'] -and ($chkItem.DnsBackupComplete -eq $false))
            if (-not $chkHotplug) {
                if (-not ($chkItem.PSObject.Properties.Name -contains 'WasStatic') -or -not ($chkItem.WasStatic -is [bool])) {
                    throw 'pending-adapter-restore.json adapter entry missing valid WasStatic field'
                }
                if (-not ($chkItem.PSObject.Properties.Name -contains 'Ipv4Servers') -or (($null -ne $chkItem.Ipv4Servers) -and (($chkItem.Ipv4Servers -is [string]) -or ($chkItem.Ipv4Servers -is [ValueType])))) {
                    throw 'pending-adapter-restore.json adapter entry missing valid Ipv4Servers field'
                }
                if (-not $chkMarkedIncomplete -and $chkItem.WasStatic -and (($null -eq $chkItem.Ipv4Servers) -or (@($chkItem.Ipv4Servers | Where-Object { $null -ne $_ -and -not [string]::IsNullOrWhiteSpace([string]$_) }).Count -eq 0))) {
                    throw 'pending-adapter-restore.json static adapter entry has empty Ipv4Servers'
                }
            }
        }
        if ($obj.PSObject.Properties['PendingCount'] -and $null -ne $obj.PendingCount) {
            $declaredCount = [int]$obj.PendingCount
            if ($declaredCount -ne $items.Count) {
                throw ('pending-adapter-restore.json PendingCount mismatch (declared=' + $declaredCount + ', actual=' + $items.Count + ')')
            }
        }
        $dnsBackupPath = if ($obj.PSObject.Properties['DnsBackupPath']) { [string]$obj.DnsBackupPath } else { '' }
        return [pscustomobject]@{
            Exists        = $true
            ReadFailed    = $false
            Path          = $path
            Items         = [object[]]$items
            DnsBackupPath = $dnsBackupPath
            ErrorMessage  = ''
        }
    }
    catch {
        return [pscustomobject]@{
            Exists        = $true
            ReadFailed    = $true
            Path          = $path
            Items         = [object[]]@()
            DnsBackupPath = ''
            ErrorMessage  = ('failed to read/parse existing pending-adapter-restore.json (file preserved): ' + $_.Exception.Message)
        }
    }
}

function Sync-GuardPendingAdapterRestoreOnDeploy {
    param(
        [Parameter(Mandatory = $true)][string]$BackupDir,
        [AllowNull()][object[]]$ManagedAdapters = @()
    )

    $emptyResult = [pscustomobject]@{
        RemovedCount  = 0
        RetainedCount = 0
        Removed       = [string[]]@()
        Retained      = [object[]]@()
        ReadFailed    = $false
        ErrorMessage  = ''
    }
    $read = Read-GuardPendingAdapterRestore -BackupDir $BackupDir
    if (-not $read.Exists) { return $emptyResult }
    if ($read.ReadFailed) {
        return [pscustomobject]@{
            RemovedCount  = 0
            RetainedCount = -1
            Removed       = [string[]]@()
            Retained      = [object[]]@()
            ReadFailed    = $true
            ErrorMessage  = $read.ErrorMessage
        }
    }
    $items = @($read.Items)
    $dnsBackupPath = $read.DnsBackupPath
    if ($items.Count -eq 0) { return $emptyResult }

    $managedGuids = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $managedNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($ma in @($ManagedAdapters)) {
        if (-not $ma) { continue }
        $st = if ($ma.PSObject.Properties['Status'] -and $null -ne $ma.Status) { [string]$ma.Status } else { '' }
        if ($st -ieq 'Not Present') { continue }
        $gRaw = ''
        if ($ma.PSObject.Properties['InterfaceGuid'] -and $ma.InterfaceGuid) { $gRaw = [string]$ma.InterfaceGuid }
        elseif ($ma.PSObject.Properties['Id'] -and $ma.Id) { $gRaw = [string]$ma.Id }
        $g = ConvertTo-GuardNormalizedGuid -Guid $gRaw
        if ($g) { [void]$managedGuids.Add($g) }
        $n = if ($ma.PSObject.Properties['Name'] -and $ma.Name) { [string]$ma.Name } else { '' }
        if ($n) { [void]$managedNames.Add($n) }
    }

    $removed = New-Object System.Collections.Generic.List[string]
    $retained = New-Object System.Collections.Generic.List[object]
    foreach ($item in $items) {
        if ($null -eq $item) { continue }
        $ig = if ($item.PSObject.Properties['InterfaceGuid']) { ConvertTo-GuardNormalizedGuid -Guid ([string]$item.InterfaceGuid) } else { '' }
        $name = ''
        if ($item.PSObject.Properties['OriginalName'] -and $item.OriginalName) { $name = [string]$item.OriginalName }
        elseif ($item.PSObject.Properties['Name'] -and $item.Name) { $name = [string]$item.Name }

        $isManaged = $false
        if ($ig) {
            if ($managedGuids.Contains($ig)) { $isManaged = $true }
        }
        elseif ($name -and $managedNames.Contains($name)) {
            $isManaged = $true
        }

        if ($isManaged) {
            $removed.Add($(if ($name) { $name } else { $ig }))
        }
        else {
            $retained.Add($item)
        }
    }

    [void](Write-GuardPendingAdapterRestore -BackupDir $BackupDir -PendingItems $retained.ToArray() -DnsBackupPath $dnsBackupPath)
    return [pscustomobject]@{
        RemovedCount  = $removed.Count
        RetainedCount = $retained.Count
        Removed       = [string[]]$removed.ToArray()
        Retained      = [object[]]$retained.ToArray()
        ReadFailed    = $false
        ErrorMessage  = ''
    }
}

function Merge-GuardPendingAdapterRestore {
    param(
        [Parameter(Mandatory = $true)][string]$BackupDir,
        [AllowNull()][object[]]$NewPendingItems = @(),
        [AllowNull()][object[]]$RestoredItems = @(),
        [string]$DnsBackupPath = ''
    )

    $read = Read-GuardPendingAdapterRestore -BackupDir $BackupDir
    if ($read.ReadFailed) {
        return [pscustomobject]@{
            Path              = $read.Path
            TotalPendingCount = -1
            CarriedOverCount  = 0
            Items             = [object[]]@()
            ReadFailed        = $true
            ErrorMessage      = $read.ErrorMessage
        }
    }
    $existingItems = @($read.Items)
    $existingDnsBackupPath = $read.DnsBackupPath

    $restoredGuids = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $restoredNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($ri in @($RestoredItems)) {
        if ($null -eq $ri) { continue }
        $rg = ''
        if ($ri.PSObject.Properties['InterfaceGuid'] -and $ri.InterfaceGuid) { $rg = ConvertTo-GuardNormalizedGuid -Guid ([string]$ri.InterfaceGuid) }
        if ($rg) { [void]$restoredGuids.Add($rg) }
        foreach ($rp in @('OriginalName', 'Name', 'CurrentAlias')) {
            if ($ri.PSObject.Properties[$rp] -and $ri.$rp) { [void]$restoredNames.Add([string]$ri.$rp) }
        }
    }

    $itemKey = {
        param($Entry)
        if ($null -eq $Entry) { return '' }
        $eg = ''
        if ($Entry.PSObject.Properties['InterfaceGuid'] -and $Entry.InterfaceGuid) { $eg = ConvertTo-GuardNormalizedGuid -Guid ([string]$Entry.InterfaceGuid) }
        if ($eg) { return ('g:' + $eg.ToLowerInvariant()) }
        $en = ''
        if ($Entry.PSObject.Properties['OriginalName'] -and $Entry.OriginalName) { $en = [string]$Entry.OriginalName }
        elseif ($Entry.PSObject.Properties['Name'] -and $Entry.Name) { $en = [string]$Entry.Name }
        if ($en) { return ('n:' + $en.ToLowerInvariant()) }
        return ''
    }

    $merged = New-Object System.Collections.Generic.List[object]
    $mergedKeys = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($np in @($NewPendingItems)) {
        if ($null -eq $np) { continue }
        $nk = & $itemKey $np
        if ($nk -and $mergedKeys.Contains($nk)) { continue }
        if ($nk) { [void]$mergedKeys.Add($nk) }
        $merged.Add($np)
    }

    $carriedOver = 0
    foreach ($ep in @($existingItems)) {
        if ($null -eq $ep) { continue }
        $ek = & $itemKey $ep
        if ($ek -and $mergedKeys.Contains($ek)) { continue }
        $eg = ''
        if ($ep.PSObject.Properties['InterfaceGuid'] -and $ep.InterfaceGuid) { $eg = ConvertTo-GuardNormalizedGuid -Guid ([string]$ep.InterfaceGuid) }
        $isRestored = $false
        if ($eg -and $restoredGuids.Contains($eg)) {
            $isRestored = $true
        }
        elseif (-not $eg) {
            $en = ''
            if ($ep.PSObject.Properties['OriginalName'] -and $ep.OriginalName) { $en = [string]$ep.OriginalName }
            elseif ($ep.PSObject.Properties['Name'] -and $ep.Name) { $en = [string]$ep.Name }
            if ($en -and $restoredNames.Contains($en)) { $isRestored = $true }
        }
        if ($isRestored) { continue }
        if ($ek) { [void]$mergedKeys.Add($ek) }
        $merged.Add($ep)
        $carriedOver++
    }

    $effectiveDnsPath = if ($DnsBackupPath) { $DnsBackupPath } else { $existingDnsBackupPath }
    $writtenPath = Write-GuardPendingAdapterRestore -BackupDir $BackupDir -PendingItems $merged.ToArray() -DnsBackupPath $effectiveDnsPath
    return [pscustomobject]@{
        Path              = $writtenPath
        TotalPendingCount = $merged.Count
        CarriedOverCount  = $carriedOver
        Items             = [object[]]$merged.ToArray()
        ReadFailed        = $false
        ErrorMessage      = ''
    }
}

function Invoke-GuardPendingAdapterReplay {
    param(
        [Parameter(Mandatory = $true)][string]$BackupDir,
        [AllowNull()][object[]]$CurrentAdapters = @(),
        [scriptblock]$ApplyDnsHook = $null,
        [scriptblock]$ApplyIpv6Hook = $null,
        [AllowNull()][hashtable]$CurrentDnsMap = $null
    )

    $pendingPath = Join-Path $BackupDir 'pending-adapter-restore.json'
    $restored = New-Object System.Collections.Generic.List[string]
    $remaining = New-Object System.Collections.Generic.List[object]
    $errors = New-Object System.Collections.Generic.List[string]
    $userModifiedDns = New-Object System.Collections.Generic.List[object]
    $ownershipLedger = Read-GuardAdapterOwnershipLedger -BackupDir $BackupDir

    $readPending = Read-GuardPendingAdapterRestore -BackupDir $BackupDir
    if ($readPending.ReadFailed) {
        return [pscustomobject]@{
            RestoredCount = 0; RemainingCount = 0; FailedCount = 1
            Restored = [string[]]@(); Remaining = [object[]]@(); Errors = [string[]]@($readPending.ErrorMessage)
            UserModifiedDns = [object[]]@(); UserModifiedDnsCount = 0
        }
    }
    $items = @($readPending.Items)
    $dnsBackupPath = $readPending.DnsBackupPath
    if ($items.Count -eq 0) {
        return [pscustomobject]@{
            RestoredCount = 0; RemainingCount = 0; FailedCount = 0
            Restored = [string[]]@(); Remaining = [object[]]@(); Errors = [string[]]@()
            UserModifiedDns = [object[]]@(); UserModifiedDnsCount = 0
        }
    }

    $liveByGuid = @{}
    foreach ($ca in @($CurrentAdapters)) {
        if (-not $ca) { continue }
        $st = if ($ca.PSObject.Properties['Status'] -and $null -ne $ca.Status) { [string]$ca.Status } else { '' }
        if ($st -ieq 'Not Present') { continue }
        $n = if ($ca.PSObject.Properties['Name'] -and $ca.Name) { [string]$ca.Name } else { '' }
        if (-not $n) { continue }
        $gRaw = ''
        if ($ca.PSObject.Properties['InterfaceGuid'] -and $ca.InterfaceGuid) { $gRaw = [string]$ca.InterfaceGuid }
        elseif ($ca.PSObject.Properties['Id'] -and $ca.Id) { $gRaw = [string]$ca.Id }
        $g = ConvertTo-GuardNormalizedGuid -Guid $gRaw
        if ($g -and -not $liveByGuid.ContainsKey($g)) { $liveByGuid[$g] = $n }
    }

    foreach ($item in $items) {
        if (-not $item) { continue }
        $g = if ($item.PSObject.Properties['InterfaceGuid']) { ConvertTo-GuardNormalizedGuid -Guid ([string]$item.InterfaceGuid) } else { '' }
        if (-not $g -or -not $liveByGuid.ContainsKey($g)) {
            $remaining.Add($item)
            continue
        }
        $alias = $liveByGuid[$g]
        $itemSource = if ($item.PSObject.Properties['Source'] -and $item.Source) { [string]$item.Source } else { '' }
        $isHotplugOnly = ($itemSource -in @('Hotplug', 'HotplugLegacy'))
        $wasStatic = [bool]($item.PSObject.Properties['WasStatic'] -and $item.WasStatic)
        $servers = @()
        if ($item.PSObject.Properties['Ipv4Servers'] -and $null -ne $item.Ipv4Servers) { $servers = @($item.Ipv4Servers | Where-Object { $_ }) }
        $hasIpv6 = ($item.PSObject.Properties.Name -contains 'Ipv6Binding') -and ($null -ne $item.Ipv6Binding)
        $skipDnsUserModified = $false
        $dnsUnreadable = $false
        $isDnsBackupIncomplete = (-not $isHotplugOnly) -and (
            ($item.PSObject.Properties['DnsBackupComplete'] -and ($item.DnsBackupComplete -eq $false)) -or
            ($wasStatic -and $servers.Count -eq 0)
        )
        if ($isDnsBackupIncomplete) {
            $skipDnsUserModified = $true
            $incErr = if ($item.PSObject.Properties['DnsBackupError'] -and $item.DnsBackupError) { [string]$item.DnsBackupError } else { 'original DNS backup incomplete' }
            $userModifiedDns.Add([pscustomobject]@{
                CurrentAlias   = [string]$alias
                InterfaceGuid  = $g
                OriginalName   = if ($item.PSObject.Properties['OriginalName'] -and $item.OriginalName) { [string]$item.OriginalName } else { '' }
                CurrentDns     = [string[]]@()
                LastWrittenDns = [string[]]@()
                Classification = 'DnsBackupIncomplete'
                Reason         = 'original DNS backup incomplete (' + $incErr + '); preserved current DNS during replay'
            })
        }
        elseif (-not $isHotplugOnly -and $ownershipLedger.ContainsKey($g)) {
            $ownEntry = $ownershipLedger[$g]
            if ($ownEntry.PSObject.Properties['LastWrittenDns'] -and $null -ne $ownEntry.LastWrittenDns) {
                $lastDns = @($ownEntry.LastWrittenDns | Where-Object { $null -ne $_ -and ([string]$_).Trim() } | ForEach-Object { ([string]$_).Trim() })
                if ($lastDns.Count -gt 0) {
                    $curDns = $null
                    if ($null -ne $CurrentDnsMap) {
                        $rawGuid = ([string]$g).Trim('{', '}')
                        foreach ($mapKey in @($g, $rawGuid, ([string]$alias))) {
                            if ($mapKey -and $CurrentDnsMap.ContainsKey($mapKey)) {
                                $mv = $CurrentDnsMap[$mapKey]
                                if ($null -ne $mv -and $mv.PSObject.Properties['ServerAddresses']) { $mv = $mv.ServerAddresses }
                                $curDns = @($mv | Where-Object { $null -ne $_ -and ([string]$_).Trim() } | ForEach-Object { ([string]$_).Trim() })
                                break
                            }
                        }
                    }
                    else {
                        try {
                            $cd = Get-DnsClientServerAddress -InterfaceAlias $alias -AddressFamily IPv4 -ErrorAction Stop
                            $curDns = @($cd.ServerAddresses | Where-Object { $null -ne $_ -and ([string]$_).Trim() } | ForEach-Object { ([string]$_).Trim() })
                        }
                        catch { $curDns = $null }
                    }
                    if (($null -eq $curDns) -or ((ConvertTo-GuardDnsSetText $curDns) -ne (ConvertTo-GuardDnsSetText $lastDns))) {
                        $skipDnsUserModified = $true
                        $dnsUnreadable = ($null -eq $curDns)
                        $noticeDns = @()
                        if ($null -ne $curDns) { $noticeDns = @($curDns) }
                        $reason = if ($null -eq $curDns) {
                            'current DNS could not be read; preserved current setting to avoid silent overwrite (confirm manually)'
                        }
                        else {
                            'current DNS (' + ($curDns -join ',') + ') differs from last AI-Net-Guard write (' + ($lastDns -join ',') + '); preserved user DNS change'
                        }
                        $userModifiedDns.Add([pscustomobject]@{
                            CurrentAlias   = [string]$alias
                            InterfaceGuid  = $g
                            OriginalName   = if ($item.PSObject.Properties['OriginalName'] -and $item.OriginalName) { [string]$item.OriginalName } else { '' }
                            CurrentDns     = [string[]]$noticeDns
                            LastWrittenDns = [string[]]$lastDns
                            Classification = if ($null -eq $curDns) { 'DnsUnreadable' } else { 'OwnedUserModified' }
                            Reason         = $reason
                        })
                    }
                }
            }
        }
        try {
            if (-not $isHotplugOnly -and -not $skipDnsUserModified) {
                if ($null -ne $ApplyDnsHook) {
                    & $ApplyDnsHook $alias $wasStatic $servers
                }
                elseif ($wasStatic -and $servers.Count -gt 0) {
                    Set-DnsClientServerAddress -InterfaceAlias $alias -ServerAddresses $servers -ErrorAction Stop
                }
                else {
                    Set-DnsClientServerAddress -InterfaceAlias $alias -ResetServerAddresses -ErrorAction Stop
                }
            }
            if ($hasIpv6) {
                $enableV6 = [bool]$item.Ipv6Binding
                if ($null -ne $ApplyIpv6Hook) {
                    & $ApplyIpv6Hook $alias $enableV6
                }
                elseif ($enableV6) {
                    Enable-NetAdapterBinding -Name $alias -ComponentID 'ms_tcpip6' -ErrorAction Stop
                }
                else {
                    Disable-NetAdapterBinding -Name $alias -ComponentID 'ms_tcpip6' -ErrorAction Stop
                }
            }
            if ($dnsUnreadable) {
                $retryItem = [ordered]@{}
                foreach ($prop in $item.PSObject.Properties) {
                    $retryItem[$prop.Name] = $prop.Value
                }
                if ($hasIpv6) {
                    $retryItem['Ipv6Binding'] = $null
                    if ($retryItem.Contains('HasIpv6State')) { $retryItem['HasIpv6State'] = $false }
                }
                $remaining.Add([pscustomobject]$retryItem)
            }
            else {
                $restored.Add($alias + ' [' + $g + ']')
            }
        }
        catch {
            $errors.Add($alias + ': ' + $_.Exception.Message)
            $remaining.Add($item)
        }
    }

    [void](Write-GuardPendingAdapterRestore -BackupDir $BackupDir -PendingItems $remaining.ToArray() -DnsBackupPath $dnsBackupPath)
    return [pscustomobject]@{
        RestoredCount = $restored.Count
        RemainingCount = $remaining.Count
        FailedCount   = $errors.Count
        Restored      = [string[]]$restored.ToArray()
        Remaining     = [object[]]$remaining.ToArray()
        Errors        = [string[]]$errors.ToArray()
        UserModifiedDns = [object[]]$userModifiedDns.ToArray()
        UserModifiedDnsCount = $userModifiedDns.Count
    }
}

# ==============================================================================
# 2b. Adapter DNS/IPv6 Ownership Attribution Ledger (backup\adapter-ownership.json)
# ==============================================================================

function ConvertTo-GuardDnsSetText {
    param([AllowNull()][object[]]$Servers)
    $norm = @(@($Servers) | Where-Object { $null -ne $_ -and ([string]$_).Trim() } |
        ForEach-Object { ([string]$_).Trim().ToLowerInvariant() } | Select-Object -Unique | Sort-Object)
    return ($norm -join ',')
}

function Read-GuardAdapterOwnershipLedger {
    param([Parameter(Mandatory = $true)][string]$BackupDir)
    $map = @{}
    $path = Join-Path $BackupDir 'adapter-ownership.json'
    if (-not (Test-Path -LiteralPath $path)) { return $map }
    try {
        $obj = ([System.IO.File]::ReadAllText($path, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json -ErrorAction Stop
        if ($obj -and $obj.PSObject.Properties['Adapters'] -and $obj.Adapters) {
            foreach ($a in @($obj.Adapters)) {
                if (-not $a) { continue }
                $g = ConvertTo-GuardNormalizedGuid -Guid ([string]$a.InterfaceGuid)
                if ($g) { $map[$g] = $a }
            }
        }
    }
    catch { }
    return $map
}

function Save-GuardAdapterOwnershipLedger {
    param(
        [Parameter(Mandatory = $true)][string]$BackupDir,
        [AllowNull()][object[]]$Entries = @(),
        [string]$BatchId = '',
        [string]$OperationId = ''
    )
    New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null
    $path = Join-Path $BackupDir 'adapter-ownership.json'
    $records = Read-GuardAdapterOwnershipLedger -BackupDir $BackupDir
    $order = New-Object System.Collections.Generic.List[string]
    foreach ($g in @($records.Keys)) { $order.Add($g) }

    $now = (Get-Date).ToString('o')
    $saved = New-Object System.Collections.Generic.List[string]
    $updated = New-Object System.Collections.Generic.List[string]
    $skipped = New-Object System.Collections.Generic.List[string]

    # Entries arrive as hashtables (scripts) or pscustomobjects (JSON readback).
    $hasKey = {
        param($Entry, [string]$Key)
        if ($Entry -is [System.Collections.IDictionary]) { return ($Entry.Contains($Key) -and ($null -ne $Entry[$Key])) }
        return [bool]($Entry.PSObject.Properties[$Key] -and ($null -ne $Entry.$Key))
    }

    foreach ($e in @($Entries)) {
        if (-not $e) { continue }
        $g = ConvertTo-GuardNormalizedGuid -Guid ([string]$e.InterfaceGuid)
        if (-not $g) { $skipped.Add([string]$e.InterfaceGuid + ' (invalid InterfaceGuid)'); continue }

        $hasWrittenDns = [bool](& $hasKey $e 'LastWrittenDns')
        $hasWrittenIpv6 = [bool](& $hasKey $e 'LastWrittenIpv6')
        $hasOrigName = [bool](& $hasKey $e 'OriginalName')
        $hasDesc = [bool](& $hasKey $e 'Description')

        if ($records.ContainsKey($g)) {
            # Original* is captured once per adapter GUID; re-applies never overwrite it.
            $rec = $records[$g]
            if ($hasWrittenDns) {
                $rec | Add-Member -NotePropertyName 'LastWrittenDns' -NotePropertyValue ([string[]]@($e.LastWrittenDns)) -Force
                $rec | Add-Member -NotePropertyName 'LastWrittenByGuard' -NotePropertyValue $true -Force
            }
            if ($hasWrittenIpv6) {
                $rec | Add-Member -NotePropertyName 'LastWrittenIpv6' -NotePropertyValue ([bool]$e.LastWrittenIpv6) -Force
            }
            if ($hasOrigName -and -not [string]$rec.OriginalName) { $rec | Add-Member -NotePropertyName 'OriginalName' -NotePropertyValue ([string]$e.OriginalName) -Force }
            if ($hasDesc -and -not [string]$rec.Description) { $rec | Add-Member -NotePropertyName 'Description' -NotePropertyValue ([string]$e.Description) -Force }
            if ($OperationId) { $rec | Add-Member -NotePropertyName 'OperationId' -NotePropertyValue $OperationId -Force }
            $rec | Add-Member -NotePropertyName 'UpdatedAt' -NotePropertyValue $now -Force
            $updated.Add($g)
            continue
        }

        # A new GUID is only attributed when its pre-change state is known; never guess ownership.
        if (-not (& $hasKey $e 'OriginalWasStatic') -or -not ($e.OriginalWasStatic -is [bool])) {
            $skipped.Add($g + ' (no original DNS snapshot supplied)')
            continue
        }
        $origV6 = $null
        if (& $hasKey $e 'OriginalIpv6Binding') { $origV6 = [bool]$e.OriginalIpv6Binding }
        $lastDns = if ($hasWrittenDns) { [string[]]@($e.LastWrittenDns) } else { [string[]]@() }
        $lastV6 = if ($hasWrittenIpv6) { [bool]$e.LastWrittenIpv6 } else { $null }
        $records[$g] = [pscustomobject]@{
            InterfaceGuid         = $g
            OriginalName          = if ($hasOrigName) { [string]$e.OriginalName } else { '' }
            Description           = if ($hasDesc) { [string]$e.Description } else { '' }
            BatchId               = if ((& $hasKey $e 'BatchId') -and $e.BatchId) { [string]$e.BatchId } else { $BatchId }
            OperationId           = if ((& $hasKey $e 'OperationId') -and $e.OperationId) { [string]$e.OperationId } elseif ($OperationId) { $OperationId } else { '' }
            CapturedAt            = $now
            UpdatedAt             = $now
            OriginalWasStatic     = [bool]$e.OriginalWasStatic
            OriginalIpv4Servers   = [string[]]@($e.OriginalIpv4Servers | Where-Object { $_ })
            OriginalIpv6Binding   = $origV6
            LastWrittenDns        = $lastDns
            LastWrittenIpv6       = $lastV6
            LastWrittenByGuard    = [bool]($hasWrittenDns -or $hasWrittenIpv6)
        }
        $order.Add($g)
        $saved.Add($g)
    }

    $adapters = @($order | ForEach-Object { $records[$_] })
    $payload = [pscustomobject]@{
        SchemaVersion = 1
        Version       = $script:GuardRecoveryVersion
        BatchId       = $BatchId
        OperationId   = $OperationId
        UpdatedAt     = $now
        AdapterCount  = $adapters.Count
        Adapters      = $adapters
    }
    Write-GuardUtf8NoBomAtomic -Path $path -Content (($payload | ConvertTo-Json -Depth 6) + [Environment]::NewLine)
    return [pscustomobject]@{
        Path         = $path
        AdapterCount = $adapters.Count
        SavedCount   = $saved.Count
        UpdatedCount = $updated.Count
        SkippedCount = $skipped.Count
        Saved        = [string[]]$saved.ToArray()
        Updated      = [string[]]$updated.ToArray()
        Skipped      = [string[]]$skipped.ToArray()
    }
}

function Resolve-GuardOwnershipFallbackPlan {
    param(
        [Parameter(Mandatory = $true)][string]$BackupDir,
        [AllowNull()][object[]]$CurrentAdapters = @(),
        [AllowNull()][hashtable]$CurrentDnsMap = $null
    )

    $ledger = Read-GuardAdapterOwnershipLedger -BackupDir $BackupDir
    $dnsMap = if ($null -ne $CurrentDnsMap) { $CurrentDnsMap } else { @{} }

    $toRestore = New-Object System.Collections.Generic.List[object]
    $userModified = New-Object System.Collections.Generic.List[object]
    $needsConfirm = New-Object System.Collections.Generic.List[object]
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($ca in @($CurrentAdapters)) {
        if (-not $ca) { continue }
        $st = if ($ca.PSObject.Properties['Status'] -and $null -ne $ca.Status) { [string]$ca.Status } else { '' }
        if ($st -ieq 'Not Present') { continue }
        $name = if ($ca.PSObject.Properties['Name'] -and $ca.Name) { [string]$ca.Name } else { '' }
        if (-not $name) { continue }
        $desc = ''
        if ($ca.PSObject.Properties['InterfaceDescription'] -and $ca.InterfaceDescription) { $desc = [string]$ca.InterfaceDescription }
        elseif ($ca.PSObject.Properties['Description'] -and $ca.Description) { $desc = [string]$ca.Description }
        if ($desc -match '(?i)Wintun|sing-tun|Mihomo|Loopback') { continue }
        if ($name -match '(?i)Loopback') { continue }

        $guidRaw = ''
        if ($ca.PSObject.Properties['InterfaceGuid'] -and $ca.InterfaceGuid) { $guidRaw = [string]$ca.InterfaceGuid }
        elseif ($ca.PSObject.Properties['Id'] -and $ca.Id) { $guidRaw = [string]$ca.Id }
        $guid = ConvertTo-GuardNormalizedGuid -Guid $guidRaw
        $seenKey = if ($guid) { $guid } else { $name }
        if (-not $seen.Add($seenKey)) { continue }

        $curDns = $null
        foreach ($key in @($guid, $guidRaw, $name)) {
            if ($key -and $dnsMap.ContainsKey($key)) {
                $v = $dnsMap[$key]
                if ($null -ne $v -and $v.PSObject.Properties['ServerAddresses']) { $v = $v.ServerAddresses }
                $curDns = @($v | Where-Object { $null -ne $_ -and ([string]$_).Trim() } | ForEach-Object { ([string]$_).Trim() })
                break
            }
        }
        if ($null -eq $curDns) {
            try {
                $d = Get-DnsClientServerAddress -InterfaceAlias $name -AddressFamily IPv4 -ErrorAction Stop
                $curDns = @($d.ServerAddresses | Where-Object { $null -ne $_ -and ([string]$_).Trim() } | ForEach-Object { ([string]$_).Trim() })
            }
            catch { $curDns = @() }
        }

        $entry = $null
        if ($guid -and $ledger.ContainsKey($guid)) { $entry = $ledger[$guid] }
        if ($null -eq $entry) {
            # Ownership is NEVER inferred from the DNS address itself, even for project resolvers.
            $needsConfirm.Add([pscustomobject]@{
                CurrentAlias   = $name
                InterfaceGuid  = $guid
                Description    = $desc
                CurrentDns     = [string[]]$curDns
                Classification = 'Unattributed'
                Reason         = 'adapter is not recorded in adapter-ownership.json; pre-existing custom DNS cannot be distinguished from AI-Net-Guard DNS, so current settings were left untouched'
            })
            continue
        }

        $origName = if ($entry.PSObject.Properties['OriginalName']) { [string]$entry.OriginalName } else { '' }
        $origDesc = if ($entry.PSObject.Properties['Description']) { [string]$entry.Description } else { $desc }
        $lastDns = @()
        if ($entry.PSObject.Properties['LastWrittenDns'] -and $null -ne $entry.LastWrittenDns) { $lastDns = @($entry.LastWrittenDns) }
        $origServers = @()
        if ($entry.PSObject.Properties['OriginalIpv4Servers'] -and $null -ne $entry.OriginalIpv4Servers) { $origServers = @($entry.OriginalIpv4Servers | Where-Object { $_ }) }

        if ((ConvertTo-GuardDnsSetText $curDns) -ne (ConvertTo-GuardDnsSetText $lastDns)) {
            $userModified.Add([pscustomobject]@{
                CurrentAlias   = $name
                InterfaceGuid  = $guid
                OriginalName   = $origName
                Description    = $origDesc
                CurrentDns     = [string[]]$curDns
                LastWrittenDns = [string[]]$lastDns
                Classification = 'OwnedUserModified'
                Reason         = 'current DNS differs from the last AI-Net-Guard write recorded for this adapter; current settings were preserved'
            })
            continue
        }

        if (-not ($entry.PSObject.Properties['OriginalWasStatic'] -and ($entry.OriginalWasStatic -is [bool]))) {
            $needsConfirm.Add([pscustomobject]@{
                CurrentAlias   = $name
                InterfaceGuid  = $guid
                OriginalName   = $origName
                Description    = $origDesc
                CurrentDns     = [string[]]$curDns
                Classification = 'Unattributed'
                Reason         = 'adapter-ownership.json entry lacks an original DNS snapshot; current settings were left untouched'
            })
            continue
        }

        $hasV6 = ($entry.PSObject.Properties.Name -contains 'OriginalIpv6Binding') -and ($null -ne $entry.OriginalIpv6Binding)
        $toRestore.Add([pscustomobject]@{
            CurrentAlias   = $name
            InterfaceGuid  = $guid
            OriginalName   = $origName
            Description    = $origDesc
            MatchKind      = 'OwnershipLedger'
            WasStatic      = [bool]$entry.OriginalWasStatic
            Ipv4Servers    = [string[]]$origServers
            HasIpv6State   = $hasV6
            Ipv6Binding    = if ($hasV6) { [bool]$entry.OriginalIpv6Binding } else { $null }
            CurrentDns     = [string[]]$curDns
            Source         = 'OwnershipLedger'
            Classification = 'OwnedAndMatches'
        })
    }

    $summary = 'ownership fallback: restore=' + $toRestore.Count + ', user_modified_preserved=' + $userModified.Count + ', needs_confirmation=' + $needsConfirm.Count
    return [pscustomobject]@{
        ToRestore             = [object[]]$toRestore.ToArray()
        UserModified          = [object[]]$userModified.ToArray()
        NeedsConfirmation     = [object[]]$needsConfirm.ToArray()
        RestoredCount         = $toRestore.Count
        UserModifiedCount     = $userModified.Count
        NeedsConfirmationCount = $needsConfirm.Count
        Summary               = $summary
    }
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
        [scriptblock]$SnapshotWriteHook = $null,
        [string]$OperationId = '',
        [int]$ProxyPortOverride = 0,
        [string]$ProxyOverrideText = ''
    )

    $backupDir = Join-Path $Root 'backup'
    New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
    $statePath = Join-Path $backupDir 'system-proxy-state.json'
    $effectiveOpId = if ($OperationId) { $OperationId } else { 'proxy-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + ([guid]::NewGuid().ToString('N').Substring(0, 8)) }

    $newProxyChangeResult = {
        param([string]$Overall, [int]$Code, [string]$Sum, [string]$Hint)
        [pscustomobject]@{
            OverallStatus  = $Overall
            ExitCode       = $Code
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
            Summary        = $Sum
            NextStepHint   = $Hint
        }
    }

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
    $postSaveError = ''
    $snapshotError = ''

    # Placeholders so the result shape is complete when the WinINET stage fails closed
    $targetSysProxyType = if ($Enable) { 1 } else { 0 }
    $v2Status = 'NotApplicable'
    $v2ConfigPath = if ($V2rayNRoot) { Join-Path $V2rayNRoot 'guiConfigs\guiNConfig.json' } else { '' }
    $v2Readback = $null
    $v2Detail = ''
    $polStatus = 'NotApplicable'
    $polTarget = if ($PolicyPath) { $PolicyPath } else { Join-Path $backupDir 'guard-policy.json' }
    $polReadback = $null
    $polDetail = ''

    $sameSnapshot = {
        param($A, $B)
        foreach ($field in @('ProxyEnable', 'ProxyServer', 'ProxyOverride')) {
            $aHas = ($null -ne $A) -and ($A.PSObject.Properties[$field]) -and ($null -ne $A.$field) -and [bool]$A.$field.Exists
            $bHas = ($null -ne $B) -and ($B.PSObject.Properties[$field]) -and ($null -ne $B.$field) -and [bool]$B.$field.Exists
            if ($aHas -ne $bHas) { return $false }
            if ($aHas) {
                $aVal = $A.$field.Value
                $bVal = $B.$field.Value
                if ($field -eq 'ProxyEnable') {
                    if ([int]$aVal -ne [int]$bVal) { return $false }
                }
                elseif ([string]$aVal -cne [string]$bVal) { return $false }
            }
        }
        return $true
    }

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
        # Pre-mutation snapshot: capture Original ONCE per SID, mark every planned write InProgress,
        # persist the state store, and read it back BEFORE any Set-ItemProperty touches a WinINET key.
        $planBySid = @{}
        $stateChanged = $false
        foreach ($t in $targets) {
            try {
                if (-not (Test-Path -LiteralPath $t.RegPath)) {
                    throw ('registry key missing: ' + $t.RegPath)
                }
                $snapEnable = Get-GuardRegistryValueSnapshot -RegPath $t.RegPath -Name 'ProxyEnable'
                $snapServer = Get-GuardRegistryValueSnapshot -RegPath $t.RegPath -Name 'ProxyServer'
                $snapOver   = Get-GuardRegistryValueSnapshot -RegPath $t.RegPath -Name 'ProxyOverride'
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
                    $stateChanged = $true
                }
                if ($Enable) {
                    $needsWrite = -not (($snapEnable.Exists -and ([int]$snapEnable.Value -eq 1)) -and
                                        ($snapServer.Exists -and ([string]$snapServer.Value -eq $proxyServer)) -and
                                        ($snapOver.Exists -and ([string]$snapOver.Value -eq $proxyOverride)))
                }
                else {
                    $needsWrite = -not (($snapEnable.Exists -and ([int]$snapEnable.Value -eq 0)) -or (-not $snapEnable.Exists))
                }
                if ($needsWrite) {
                    $uRecPre = $stateStore[$t.Sid]
                    $uRecPre | Add-Member -NotePropertyName 'WriteState' -NotePropertyValue 'InProgress' -Force
                    $uRecPre | Add-Member -NotePropertyName 'OperationId' -NotePropertyValue $effectiveOpId -Force
                    $uRecPre | Add-Member -NotePropertyName 'PlannedEnable' -NotePropertyValue ([bool]$Enable) -Force
                    $uRecPre | Add-Member -NotePropertyName 'PlannedServer' -NotePropertyValue $proxyServer -Force
                    $uRecPre | Add-Member -NotePropertyName 'StartedAt' -NotePropertyValue ((Get-Date).ToString('o')) -Force
                    $stateChanged = $true
                }
                $planBySid[$t.Sid] = [pscustomobject]@{ NeedsWrite = [bool]$needsWrite }
            }
            catch {
                $winFailed++
                $winDetails.Add($t.Sid + ': ' + $_.Exception.Message)
            }
        }
        if ($winFailed -gt 0) {
            $winStatus = 'Failed'
            $winDetails.Add('WinINET registry was NOT modified (fail-closed: target pre-check failed)')
            return (& $newProxyChangeResult -Overall 'Failed' -Code 1 -Sum ('Windows system proxy update failed before any registry write (' + ($winDetails -join '; ') + ').') -Hint 'Verify the WinINET registry keys and retry.')
        }
        if ($stateChanged) {
            try {
                if ($null -ne $SnapshotWriteHook) { & $SnapshotWriteHook $statePath $stateStore }
                else { Write-GuardProxyStateStore -StatePath $statePath -UserMap $stateStore }
            }
            catch {
                $snapshotError = 'pre-change proxy snapshot could not be persisted: ' + $_.Exception.Message
            }
        }
        if (-not $snapshotError) {
            try {
                $readbackStore = Read-GuardProxyStateStore -StatePath $statePath
                foreach ($t in $targets) {
                    if (-not $planBySid[$t.Sid].NeedsWrite) { continue }
                    if (-not $readbackStore.ContainsKey($t.Sid)) {
                        $snapshotError = 'pre-change proxy snapshot readback is missing SID ' + $t.Sid
                        break
                    }
                    $rbRec = $readbackStore[$t.Sid]
                    $rbOriginal = if ($rbRec.PSObject.Properties['Original']) { $rbRec.Original } else { $null }
                    $rbState = if ($rbRec.PSObject.Properties['WriteState']) { [string]$rbRec.WriteState } else { '' }
                    if ($rbState -ne 'InProgress') {
                        $snapshotError = 'pre-change proxy snapshot readback for SID ' + $t.Sid + ' is not marked InProgress'
                        break
                    }
                    if (-not (& $sameSnapshot $rbOriginal $stateStore[$t.Sid].Original)) {
                        $snapshotError = 'pre-change proxy snapshot readback for SID ' + $t.Sid + ' does not match the captured Original proxy values'
                        break
                    }
                }
            }
            catch {
                $snapshotError = 'pre-change proxy snapshot readback failed: ' + $_.Exception.Message
            }
        }
        if ($snapshotError) {
            # FAIL CLOSED: the rollback snapshot is not durable on disk, so no WinINET key may change.
            $winStatus = 'Failed'
            $winFailed = [Math]::Max(1, @($planBySid.Values | Where-Object { $_.NeedsWrite }).Count)
            $winDetails.Add($snapshotError)
            $winDetails.Add('WinINET registry was NOT modified (fail-closed)')
            return (& $newProxyChangeResult -Overall 'Failed' -Code 1 -Sum ('Windows system proxy update aborted before any registry write: ' + $snapshotError) -Hint 'Check write access to backup\system-proxy-state.json, then retry.')
        }

        foreach ($t in $targets) {
            try {
                if (-not (Test-Path -LiteralPath $t.RegPath)) {
                    throw ('registry key missing: ' + $t.RegPath)
                }

                # Original snapshot and InProgress marker were persisted in the pre-mutation pass above
                $plan = $planBySid[$t.Sid]
                $uRec = $stateStore[$t.Sid]
                $modSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
                foreach ($mf in @($uRec.ModifiedFields)) { if ($mf) { [void]$modSet.Add([string]$mf) } }
                $lwMap = @{}
                if ($uRec.LastWritten) {
                    foreach ($p in $uRec.LastWritten.PSObject.Properties) { $lwMap[$p.Name] = $p.Value }
                }

                if ($Enable) {
                    if ($plan.NeedsWrite) {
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
                    if ($plan.NeedsWrite) { $winWritten++ } else { $winAlready++ }
                    $winVerified++
                }
                else {
                    if ($plan.NeedsWrite) {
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
                    if ($plan.NeedsWrite) { $winWritten++ } else { $winAlready++ }
                    $winVerified++
                }

                $modArr = New-Object string[] $modSet.Count
                $modSet.CopyTo($modArr)
                $uRec | Add-Member -NotePropertyName 'ModifiedFields' -NotePropertyValue ([string[]]$modArr) -Force
                $uRec | Add-Member -NotePropertyName 'LastWritten' -NotePropertyValue ([pscustomobject]$lwMap) -Force
                if ($plan.NeedsWrite) {
                    $uRec | Add-Member -NotePropertyName 'WriteState' -NotePropertyValue 'Committed' -Force
                    $uRec | Add-Member -NotePropertyName 'CompletedAt' -NotePropertyValue ((Get-Date).ToString('o')) -Force
                    $stateChanged = $true
                }
                $stateStore[$t.Sid] = $uRec
            }
            catch {
                $winFailed++
                $winDetails.Add($t.Sid + ': ' + $_.Exception.Message)
                try { $stateStore[$t.Sid] | Add-Member -NotePropertyName 'WriteState' -NotePropertyValue 'Failed' -Force } catch { }
                $stateChanged = $true
            }
        }

        if ($stateChanged) {
            try {
                if ($null -ne $SnapshotWriteHook) { & $SnapshotWriteHook $statePath $stateStore }
                else { Write-GuardProxyStateStore -StatePath $statePath -UserMap $stateStore }
            }
            catch {
                # WinINET may already be changed; an unpersisted state file must never be a silent warning.
                $postSaveError = 'proxy snapshot state could not be saved after the WinINET write: ' + $_.Exception.Message
                $winDetails.Add($postSaveError)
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
    elseif ($postSaveError -or $polStatus -eq 'Failed' -or $v2Status -eq 'Failed') {
        $overall = 'Partial'
        $exitCode = 7
        $failParts = @()
        if ($postSaveError) { $failParts += ('the proxy rollback snapshot was not persisted after the WinINET write (' + $postSaveError + ')') }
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

    return (& $newProxyChangeResult -Overall $overall -Code $exitCode -Sum $summary -Hint $nextHint)
}

function Get-GuardInterruptedProxyState {
    param([Parameter(Mandatory = $true)][string]$BackupDir)
    $statePath = Join-Path $BackupDir 'system-proxy-state.json'
    $sids = New-Object System.Collections.Generic.List[string]
    $entries = New-Object System.Collections.Generic.List[object]
    if (Test-Path -LiteralPath $statePath) {
        $store = Read-GuardProxyStateStore -StatePath $statePath
        foreach ($sid in @($store.Keys | Sort-Object)) {
            $uRec = $store[$sid]
            $ws = if ($uRec -and $uRec.PSObject.Properties['WriteState']) { [string]$uRec.WriteState } else { '' }
            if ($ws -eq 'InProgress') {
                $sids.Add([string]$sid)
                $entries.Add($uRec)
            }
        }
    }
    $summary = if ($sids.Count -gt 0) { 'Interrupted system proxy write for SID(s): ' + ($sids -join ', ') } else { 'No interrupted system proxy write' }
    return [pscustomobject]@{
        HasInterrupted  = ($sids.Count -gt 0)
        InterruptedSids = [string[]]$sids.ToArray()
        Entries         = [object[]]$entries.ToArray()
        StatePath       = $statePath
        Summary         = $summary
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
    $touchedInterrupted = $false
    foreach ($sid in @($stateStore.Keys | Sort-Object)) {
        $uRec = $stateStore[$sid]
        $regPath = if ($null -ne $RegistryRootMap -and $RegistryRootMap.ContainsKey($sid)) { [string]$RegistryRootMap[$sid] } else { [string]$uRec.RegPath }
        if (-not $regPath -or -not (Test-Path -LiteralPath $regPath)) {
            $userModified.Add($sid + ': registry hive not currently loaded; skipped')
            continue
        }

        # A crash between the pre-write snapshot and the post-write save leaves the record InProgress:
        # the write may or may not have landed, so every planned field is restored from Original.
        $writeState = if ($uRec.PSObject.Properties['WriteState']) { [string]$uRec.WriteState } else { '' }
        $interrupted = ($writeState -in @('InProgress', 'Failed'))
        $fields = @(@($uRec.ModifiedFields) | Where-Object { $_ })
        if ($interrupted) {
            $plannedEnable = [bool]($uRec.PSObject.Properties['PlannedEnable'] -and $uRec.PlannedEnable)
            $plannedFields = if ($plannedEnable) { @('ProxyEnable', 'ProxyServer', 'ProxyOverride') } else { @('ProxyEnable') }
            $fields = @(@($fields) + $plannedFields | Select-Object -Unique)
            $touchedInterrupted = $true
        }
        $forceFieldRestore = [bool]$ForceRestore -or $interrupted
        $sidErrors = 0

        foreach ($field in $fields) {
            if (-not $field) { continue }
            try {
                $curSnap = Get-GuardRegistryValueSnapshot -RegPath $regPath -Name $field
                $hadLast = $uRec.LastWritten -and ($uRec.LastWritten.PSObject.Properties.Name -contains $field)
                $lastVal = if ($hadLast) { $uRec.LastWritten.$field } else { $null }

                if ((-not $forceFieldRestore) -and $hadLast) {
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
                $sidErrors++
                $errors.Add($sid + '.' + $field + ': ' + $_.Exception.Message)
            }
        }
        if ($interrupted) {
            $nextState = if ($sidErrors -eq 0) { 'Restored' } else { 'Failed' }
            $uRec | Add-Member -NotePropertyName 'WriteState' -NotePropertyValue $nextState -Force
        }
    }

    if ($anyWritten) {
        try {
            if ($null -ne $WinInetNotifier) { & $WinInetNotifier }
            elseif (Get-Command Invoke-GuardWinInetNotify -ErrorAction SilentlyContinue) { Invoke-GuardWinInetNotify }
        } catch { }
    }

    if ($touchedInterrupted) {
        try { Write-GuardProxyStateStore -StatePath $statePath -UserMap $stateStore }
        catch { $errors.Add('saving proxy state after interrupted-write recovery failed: ' + $_.Exception.Message) }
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

function Invoke-GuardFinalizePolicyCommit {
    param(
        [Parameter(Mandatory = $true)][scriptblock]$CommitPolicyHook,
        [bool]$ShouldCancelRollback = $false,
        [scriptblock]$CancelRollbackHook = $null
    )

    try {
        & $CommitPolicyHook
    }
    catch {
        return [pscustomobject]@{
            PolicyCommitted   = $false
            RollbackCancelled = $false
            Stage             = 'PolicyCommit'
            ErrorMessage      = $_.Exception.Message
        }
    }

    if ($ShouldCancelRollback -and ($null -ne $CancelRollbackHook)) {
        try {
            & $CancelRollbackHook
        }
        catch {
            return [pscustomobject]@{
                PolicyCommitted   = $true
                RollbackCancelled = $false
                Stage             = 'CancelRollback'
                ErrorMessage      = $_.Exception.Message
            }
        }
    }

    return [pscustomobject]@{
        PolicyCommitted   = $true
        RollbackCancelled = [bool]$ShouldCancelRollback
        Stage             = 'Completed'
        ErrorMessage      = ''
    }
}

function Get-GuardRollbackTimerState {
    param(
        [string]$TaskName = 'AI-Guard-Test-Rollback',
        [scriptblock]$TaskQueryHook = $null
    )

    if ($null -ne $TaskQueryHook) {
        return (& $TaskQueryHook $TaskName)
    }

    try {
        $task = $null
        try {
            $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
        }
        catch {
            $errMsg = [string]$_.Exception.Message
            $fqid = if ($_.FullyQualifiedErrorId) { [string]$_.FullyQualifiedErrorId } else { '' }
            if ($fqid -match 'ObjectNotFound|CmdletizationQuery_NotFound' -or $errMsg -match '(?i)No MSFT_ScheduledTask objects found') {
                return [pscustomobject]@{ Armed = $false; Verified = $true; Enabled = $false; ExpiresAt = $null; Detail = 'task not registered' }
            }
            return [pscustomobject]@{ Armed = $false; Verified = $false; Enabled = $false; ExpiresAt = $null; Detail = ('readback failed: ' + $errMsg) }
        }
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

function Resolve-GuardRetryRollbackVerification {
    param(
        [bool]$AlreadyPendingCancel = $false,
        [bool]$ForceCommit = $false,
        [scriptblock]$TimerStateHook = $null,
        [scriptblock]$VerifyHook = $null
    )

    if ($AlreadyPendingCancel) {
        return [pscustomobject]@{
            TimerWasArmed        = $false
            TimerVerified        = $true
            VerificationRan      = $false
            ShouldCancelRollback = $true
            VerificationFailed   = $false
            Forced               = $false
            VerifyResult         = $null
            FailureMessage       = ''
            TimerDetail          = ''
        }
    }

    $timerSt = if ($null -ne $TimerStateHook) { & $TimerStateHook } else { Get-GuardRollbackTimerState }
    $timerVerified = ($null -ne $timerSt) -and ((-not $timerSt.PSObject.Properties['Verified']) -or [bool]$timerSt.Verified)
    if (-not $timerVerified) {
        $unvDetail = if ($timerSt -and $timerSt.PSObject.Properties['Detail'] -and $timerSt.Detail) { [string]$timerSt.Detail } else { 'rollback timer state query failed' }
        return [pscustomobject]@{
            TimerWasArmed        = $false
            TimerVerified        = $false
            VerificationRan      = $false
            ShouldCancelRollback = $false
            VerificationFailed   = $false
            Forced               = $false
            VerifyResult         = $null
            FailureMessage       = $unvDetail
            TimerDetail          = $unvDetail
        }
    }
    if (-not ($timerSt -and $timerSt.Armed)) {
        return [pscustomobject]@{
            TimerWasArmed        = $false
            TimerVerified        = $true
            VerificationRan      = $false
            ShouldCancelRollback = $false
            VerificationFailed   = $false
            Forced               = $false
            VerifyResult         = $null
            FailureMessage       = ''
            TimerDetail          = $(if ($timerSt) { [string]$timerSt.Detail } else { '' })
        }
    }

    $depVer = $null
    $failMsg = ''
    $threw = $false
    try {
        $depVer = & $VerifyHook
    }
    catch {
        $threw = $true
        $failMsg = [string]$_.Exception.Message
    }
    if (-not $threw -and -not ($depVer -and $depVer.CanCommit)) {
        if ($depVer -and $depVer.PSObject.Properties['FailureReasons']) {
            $failMsg = (@($depVer.FailureReasons) -join '; ')
        }
        if (-not $failMsg) { $failMsg = 'deployment verification did not pass' }
    }

    if ($depVer -and $depVer.CanCommit) {
        return [pscustomobject]@{
            TimerWasArmed        = $true
            TimerVerified        = $true
            VerificationRan      = $true
            ShouldCancelRollback = $true
            VerificationFailed   = $false
            Forced               = $false
            VerifyResult         = $depVer
            FailureMessage       = ''
            TimerDetail          = [string]$timerSt.Detail
        }
    }
    if ($ForceCommit) {
        return [pscustomobject]@{
            TimerWasArmed        = $true
            TimerVerified        = $true
            VerificationRan      = $true
            ShouldCancelRollback = $true
            VerificationFailed   = $false
            Forced               = $true
            VerifyResult         = $depVer
            FailureMessage       = $failMsg
            TimerDetail          = [string]$timerSt.Detail
        }
    }
    return [pscustomobject]@{
        TimerWasArmed        = $true
        TimerVerified        = $true
        VerificationRan      = $true
        ShouldCancelRollback = $false
        VerificationFailed   = $true
        Forced               = $false
        VerifyResult         = $depVer
        FailureMessage       = $failMsg
        TimerDetail          = [string]$timerSt.Detail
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

    $canCommit = ($policyStatus -eq 'Pass') -and ($basicStatus -ne 'Fail') -and ($egressStatus -ne 'Fail')
    $failureReasons = New-Object System.Collections.Generic.List[string]
    if ($policyStatus -ne 'Pass') {
        if ($policyFails.Count -gt 0) { foreach ($pf in $policyFails) { $failureReasons.Add('policy readback: ' + $pf) } }
        else { $failureReasons.Add('policy readback: ' + $policyStatus) }
    }
    if ($basicStatus -eq 'Fail') { $failureReasons.Add('basic connectivity: ' + $basicDetail) }
    if ($egressStatus -eq 'Fail') { $failureReasons.Add('proxy egress: ' + $egressDetail) }

    return [pscustomobject]@{
        PolicyReadback    = [pscustomobject]@{ Status = $policyStatus; Fails = [string[]]$policyFails.ToArray(); TunUp = $tunUp }
        BasicConnectivity = [pscustomobject]@{ Status = $basicStatus; Detail = $basicDetail }
        ProxyEgress       = [pscustomobject]@{ Status = $egressStatus; ObservedIp = $observedIp; Detail = $egressDetail }
        CanCommit         = $canCommit
        FailureReasons    = [string[]]$failureReasons.ToArray()
        Summary           = ('policy=' + $policyStatus + '; basic=' + $basicStatus + '; egress=' + $egressStatus + '; canCommit=' + $canCommit)
    }
}

function Write-GuardDeploymentVerifyReport {
    param([Parameter(Mandatory = $true)][object]$VerifyResult)
    if ($null -eq $VerifyResult) { throw 'VerifyResult is null' }
    $colorOf = {
        param([string]$Status)
        if ($Status -eq 'Pass') { 'Green' } elseif ($Status -eq 'Fail') { 'Red' } else { 'Yellow' }
    }
    Write-Host ('  [1] Policy readback    : ' + $VerifyResult.PolicyReadback.Status) -ForegroundColor (& $colorOf ([string]$VerifyResult.PolicyReadback.Status))
    foreach ($pf in @($VerifyResult.PolicyReadback.Fails)) { Write-Host ('        - ' + $pf) -ForegroundColor Red }
    Write-Host ('  [2] Basic connectivity : ' + $VerifyResult.BasicConnectivity.Status + ' (' + $VerifyResult.BasicConnectivity.Detail + ')') -ForegroundColor (& $colorOf ([string]$VerifyResult.BasicConnectivity.Status))
    Write-Host ('  [3] Proxy egress       : ' + $VerifyResult.ProxyEgress.Status + ' (' + $VerifyResult.ProxyEgress.Detail + ')') -ForegroundColor (& $colorOf ([string]$VerifyResult.ProxyEgress.Status))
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
        [scriptblock]$VerifyRollbackRemovedHook = $null,
        [scriptblock]$TimerStateHook = $null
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
            $rbPre = if ($null -ne $TimerStateHook) { & $TimerStateHook } else { Get-GuardRollbackTimerState -TaskName 'AI-Guard-Test-Rollback' }
            if (-not $rbPre -or (-not $rbPre.Verified)) {
                $preDet = if ($rbPre -and $rbPre.PSObject.Properties['Detail']) { [string]$rbPre.Detail } else { 'timer state query failed' }
                throw ('cannot verify AI-Guard-Test-Rollback before cancel: ' + $preDet)
            }
            if ($rbPre.Armed -or $rbPre.Detail -ne 'task not registered') {
                Unregister-ScheduledTask -TaskName 'AI-Guard-Test-Rollback' -Confirm:$false -ErrorAction Stop
            }
        }
        $removedOk = $false
        if ($null -ne $VerifyRollbackRemovedHook) {
            $removedOk = [bool](& $VerifyRollbackRemovedHook)
        }
        else {
            $rbPost = if ($null -ne $TimerStateHook) { & $TimerStateHook } else { Get-GuardRollbackTimerState -TaskName 'AI-Guard-Test-Rollback' }
            if (-not $rbPost -or (-not $rbPost.Verified)) {
                $postDet = if ($rbPost -and $rbPost.PSObject.Properties['Detail']) { [string]$rbPost.Detail } else { 'timer state query failed' }
                throw ('cannot verify AI-Guard-Test-Rollback removal: ' + $postDet)
            }
            $removedOk = (-not $rbPost.Armed) -and ($rbPost.Detail -eq 'task not registered')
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
