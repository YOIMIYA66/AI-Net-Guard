# AI-Net-Guard v5.10.10 - shared security helpers (write lock, recursive ACL audit, Fail-Closed policy loader, strict CN CIDR validation).
# Pure ASCII script. Dot-sourced by 02-killswitch.ps1, 07-mode.ps1, 09-rollback.ps1, 10-sync-node-rule.ps1, 12-regression.ps1, 13-harden-acl.ps1, 14-apply-policy.ps1.

function Enter-GuardWriteLock {
    param(
        [int]$TimeoutMs = 120000,
        [string]$LockName = 'Global\AI-Net-Guard-PolicyEngine'
    )

    # Allow nested parent -> child guard invocations in the same live process tree to
    # share the outer lock instead of self-deadlocking on a cross-process Mutex.
    # Require matching lock name and an alive owner PID so stale env vars cannot bypass locking.
    if ($env:AI_GUARD_LOCK_TOKEN) {
        $tokParts = ([string]$env:AI_GUARD_LOCK_TOKEN) -split '\|', 3
        $ownerPid = 0
        if ($tokParts.Count -eq 3 -and $tokParts[1] -eq $LockName -and [int]::TryParse($tokParts[0], [ref]$ownerPid) -and $ownerPid -gt 0) {
            $ownerAlive = $null
            if ($ownerPid -eq $PID) {
                $ownerAlive = $true
            }
            else {
                $ownerAlive = [bool](Get-Process -Id $ownerPid -ErrorAction SilentlyContinue)
            }
            if ($ownerAlive) {
                return [pscustomobject]@{
                    Mutex     = $null
                    Owned     = $false
                    Inherited = $true
                    Token     = [string]$env:AI_GUARD_LOCK_TOKEN
                }
            }
        }
    }

    if ($LockName -like 'Local\*') {
        throw ('Refusing insecure Local lock namespace: ' + $LockName + ' (Global\\ required)')
    }

    $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = ([System.Security.Principal.WindowsPrincipal]$id).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    $mtxSec = New-Object System.Security.AccessControl.MutexSecurity
    $adminSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
    $sysSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
    $mtxSec.AddAccessRule((New-Object System.Security.AccessControl.MutexAccessRule($adminSid, [System.Security.AccessControl.MutexRights]::FullControl, [System.Security.AccessControl.AccessControlType]::Allow)))
    $mtxSec.AddAccessRule((New-Object System.Security.AccessControl.MutexAccessRule($sysSid, [System.Security.AccessControl.MutexRights]::FullControl, [System.Security.AccessControl.AccessControlType]::Allow)))
    if ((-not $isAdmin) -and ($LockName -ne 'Global\AI-Net-Guard-PolicyEngine') -and $id -and $id.User) {
        $mtxSec.AddAccessRule((New-Object System.Security.AccessControl.MutexAccessRule($id.User, [System.Security.AccessControl.MutexRights]::FullControl, [System.Security.AccessControl.AccessControlType]::Allow)))
    }

    $mtx = $null
    $createdNew = $false
    $mtxAclType = [type]::GetType('System.Threading.MutexAcl, System.Threading.AccessControl', $false)
    try {
        if ($mtxAclType) {
            $mtx = [System.Threading.MutexAcl]::Create($false, $LockName, [ref]$createdNew, $mtxSec)
        }
        else {
            $mtx = New-Object System.Threading.Mutex($false, $LockName, [ref]$createdNew, $mtxSec)
        }
    }
    catch [System.UnauthorizedAccessException] {
        throw ('Access denied opening Global write lock (' + $LockName + '). Run elevated (Administrators/SYSTEM required).')
    }
    if (-not $mtx) {
        throw ('Failed to create or open Global write lock (' + $LockName + ').')
    }

    $acquired = $false
    try {
        try {
            $acquired = $mtx.WaitOne($TimeoutMs)
        }
        catch [System.Threading.AbandonedMutexException] {
            # Previous holder died unexpectedly; OS grants ownership to us cleanly.
            $acquired = $true
        }
    }
    catch {
        if ($mtx) { try { $mtx.Dispose() } catch { } }
        throw
    }

    if (-not $acquired) {
        try { $mtx.Dispose() } catch { }
        throw ('Timed out waiting for AI-Net-Guard write lock (' + $LockName + ')')
    }

    $token = ([string]$PID) + '|' + $LockName + '|' + ([guid]::NewGuid().ToString('N'))
    $env:AI_GUARD_LOCK_TOKEN = $token
    return [pscustomobject]@{
        Mutex     = $mtx
        Owned     = $true
        Inherited = $false
        Token     = $token
    }
}

function Exit-GuardWriteLock {
    param($Handle)
    if (-not $Handle -or -not $Handle.Owned) { return }
    if ($Handle.Mutex) {
        try { $Handle.Mutex.ReleaseMutex() } catch { }
        try { $Handle.Mutex.Dispose() } catch { }
    }
    if ($Handle.Token -and $env:AI_GUARD_LOCK_TOKEN -eq $Handle.Token) {
        Remove-Item Env:\AI_GUARD_LOCK_TOKEN -ErrorAction SilentlyContinue
    }
}

function Get-GuardInstallAclIssues {
    param([string]$Path)

    # Trusted writers: Administrators, SYSTEM, CREATOR OWNER (inherit-only), TrustedInstaller
    $trusted = @('S-1-5-32-544', 'S-1-5-18', 'S-1-3-0', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    # WriteData|AppendData|WriteEA|DeleteChild|WriteAttributes|Delete|WRITE_DAC|WRITE_OWNER|GENERIC_WRITE|GENERIC_ALL
    $writeMask = [int64]0x500D0156
    $issues = New-Object System.Collections.Generic.List[string]
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) {
        $issues.Add('install root missing: ' + $Path)
        return $issues.ToArray()
    }

    $targets = New-Object System.Collections.Generic.List[object]
    $seenPaths = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    $addTarget = {
        param($item)
        if (-not $item -or -not $item.FullName) { return }
        if ($seenPaths.Add($item.FullName)) { $targets.Add($item) }
    }

    try {
        $rootItem = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        & $addTarget $rootItem
        $parentPath = Split-Path -Parent ($rootItem.FullName.TrimEnd('\'))
        if ($parentPath -and ($parentPath.TrimEnd('\').Length -gt 2) -and (Test-Path -LiteralPath $parentPath)) {
            $parentItem = Get-Item -LiteralPath $parentPath -Force -ErrorAction Stop
            if (($parentItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                $issues.Add('parent(' + $parentItem.Name + '): reparse-point(symlink/junction) not allowed')
            }
            $pSections = [System.Security.AccessControl.AccessControlSections]'Owner, Access'
            $pAcl = New-Object System.Security.AccessControl.DirectorySecurity($parentItem.FullName, $pSections)
            $pOwner = $pAcl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
            if ($trusted -notcontains $pOwner) { $issues.Add('parent(' + $parentItem.Name + '): owner=' + $pOwner) }
            foreach ($pAce in $pAcl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
                if ($pAce.AccessControlType -ne 'Allow') { continue }
                $pSid = $pAce.IdentityReference.Value
                if ($trusted -contains $pSid) { continue }
                if (([int64]$pAce.FileSystemRights -band $writeMask) -ne 0) {
                    $issues.Add('parent(' + $parentItem.Name + '): ' + $pSid + ' has ' + $pAce.FileSystemRights)
                }
            }
        }
    }
    catch {
        $issues.Add('root/parent inspection failed: ' + $_.Exception.Message)
    }

    try {
        foreach ($rf in @(Get-ChildItem -LiteralPath $Path -Force -File -ErrorAction Stop)) {
            & $addTarget $rf
        }
    }
    catch {
        $issues.Add('root file enumeration failed: ' + $_.Exception.Message)
    }

    foreach ($sub in @('backup', 'logs', 'scripts')) {
        $sp = Join-Path $Path $sub
        if (Test-Path -LiteralPath $sp) {
            try { & $addTarget (Get-Item -LiteralPath $sp -Force -ErrorAction Stop) }
            catch { $issues.Add($sub + ' inspection failed: ' + $_.Exception.Message) }
        }
    }

    # Recursively audit everything under scripts\ (files and directories executed as SYSTEM).
    $scriptsDir = Join-Path $Path 'scripts'
    if (Test-Path -LiteralPath $scriptsDir) {
        try {
            foreach ($si in @(Get-ChildItem -LiteralPath $scriptsDir -Recurse -Force -ErrorAction Stop)) {
                & $addTarget $si
            }
        }
        catch {
            $issues.Add('scripts enumeration failed: ' + $_.Exception.Message)
        }
    }

    # Audit security-critical policy, exception, and allowlist files under backup\.
    foreach ($bf in @('guard-policy.json', 'guard-policy.last-good.json', 'allowed-outbound-rules.json', 'candidate-nodes.json', 'pinned-nodes.json')) {
        $bp = Join-Path (Join-Path $Path 'backup') $bf
        if (Test-Path -LiteralPath $bp) {
            try { & $addTarget (Get-Item -LiteralPath $bp -Force -ErrorAction Stop) }
            catch { $issues.Add($bf + ' inspection failed: ' + $_.Exception.Message) }
        }
    }

    $sections = [System.Security.AccessControl.AccessControlSections]'Owner, Access'
    foreach ($t in $targets) {
        try {
            if (($t.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                $issues.Add($t.Name + ': reparse-point(symlink/junction) not allowed')
            }
            $acl = if ($t.PSIsContainer) { New-Object System.Security.AccessControl.DirectorySecurity($t.FullName, $sections) }
                   else { New-Object System.Security.AccessControl.FileSecurity($t.FullName, $sections) }
            $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
            if ($trusted -notcontains $owner) { $issues.Add($t.Name + ': owner=' + $owner) }
            foreach ($ace in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
                if ($ace.AccessControlType -ne 'Allow') { continue }
                $sid = $ace.IdentityReference.Value
                if ($trusted -contains $sid) { continue }
                if (([int64]$ace.FileSystemRights -band $writeMask) -ne 0) {
                    $issues.Add($t.Name + ': ' + $sid + ' has ' + $ace.FileSystemRights)
                }
            }
        }
        catch {
            $issues.Add($t.Name + ': ACL unreadable (' + $_.Exception.Message + ')')
        }
    }
    return $issues.ToArray()
}

function ConvertFrom-StrictPolicyJson {
    param(
        [string]$FilePath,
        [System.Collections.IDictionary]$BaseDefaults,
        [switch]$RequireCriticalBools
    )

    $rawText = [System.IO.File]::ReadAllText($FilePath, [System.Text.Encoding]::UTF8)
    $raw = $rawText | ConvertFrom-Json
    if (-not $raw) { throw 'empty JSON object' }

    $out = [ordered]@{}
    foreach ($key in $BaseDefaults.Keys) { $out[$key] = $BaseDefaults[$key] }

    $matchedKeys = 0
    $boolKeys = @(
        'AllowCnDirect', 'AllowLan', 'AllowNcsi', 'QuarantineRogueAllow', 'LockPhysicalDns',
        'DisableSmhnr', 'DisableLlmnrNetbios', 'StrictNrptDoh', 'DisablePhysicalIpv6', 'PreferIpv4Prefix',
        'ZeroResidentMonitor', 'AutoNodeSync', 'AutoSystemProxy', 'AutoHealStaleProxy', 'DomesticNtp', 'HardenInstallAcl', 'BlockWebRtcLeak'
    )
    foreach ($k in $boolKeys) {
        if ($raw.PSObject.Properties.Name -contains $k) {
            if ($null -eq $raw.$k) {
                throw ('policy field ' + $k + ' must be boolean, got null')
            }
            if ($raw.$k -isnot [bool]) {
                throw ('policy field ' + $k + ' must be boolean, got ' + $raw.$k.GetType().Name)
            }
            $out[$k] = [bool]$raw.$k
            $matchedKeys++
        }
    }

    if ($RequireCriticalBools) {
        $criticalBools = @(
            'AllowCnDirect', 'AllowLan', 'AllowNcsi', 'LockPhysicalDns',
            'DisablePhysicalIpv6', 'BlockWebRtcLeak', 'ZeroResidentMonitor', 'HardenInstallAcl'
        )
        foreach ($ck in $criticalBools) {
            if ($raw.PSObject.Properties.Name -notcontains $ck) {
                throw ('incomplete policy JSON on deployed host: missing required field ' + $ck)
            }
        }
    }

    $strKeys = @('Version', 'Preset', 'DnsServer', 'V2rayNRoot')
    foreach ($sk in $strKeys) {
        if ($raw.PSObject.Properties.Name -contains $sk) {
            if ($null -eq $raw.$sk) {
                throw ('policy field ' + $sk + ' must be string, got null')
            }
            if ($raw.$sk -isnot [string]) {
                throw ('policy field ' + $sk + ' must be string, got ' + $raw.$sk.GetType().Name)
            }
            if ($raw.$sk.Length -gt 0) {
                $out[$sk] = [string]$raw.$sk
            }
            $matchedKeys++
        }
    }

    if ($matchedKeys -eq 0) {
        throw 'policy JSON contains no recognized policy fields'
    }
    return $out
}

function Save-GuardPolicyLastGood {
    param(
        [Parameter(Mandatory = $true)][string]$PolicyPath,
        [Parameter(Mandatory = $true)][string]$LastGoodPath
    )
    if (-not (Test-Path -LiteralPath $PolicyPath)) {
        throw ('cannot save last-good policy: missing ' + $PolicyPath)
    }
    $lgDir = Split-Path -Parent $LastGoodPath
    if ($lgDir -and -not (Test-Path -LiteralPath $lgDir)) {
        New-Item -ItemType Directory -Path $lgDir -Force | Out-Null
    }
    $tmpLg = $LastGoodPath + '.tmp.' + $PID
    $rawJson = [System.IO.File]::ReadAllText($PolicyPath, [System.Text.Encoding]::UTF8)
    [System.IO.File]::WriteAllText($tmpLg, $rawJson, (New-Object System.Text.UTF8Encoding($false)))
    Move-Item -LiteralPath $tmpLg -Destination $LastGoodPath -Force -ErrorAction Stop
}

function Invoke-GuardPolicyTransaction {
    param(
        [Parameter(Mandatory = $true)][string]$CanonicalPolicyPath,
        [string]$PendingPolicyPath = '',
        [Parameter(Mandatory = $true)][string]$LastGoodPolicyPath,
        [Parameter(Mandatory = $true)][scriptblock]$ApplyAction
    )

    $hadPrevCanonical = Test-Path -LiteralPath $CanonicalPolicyPath
    $prevCanonicalRaw = if ($hadPrevCanonical) {
        [System.IO.File]::ReadAllText($CanonicalPolicyPath, [System.Text.Encoding]::UTF8)
    }
    else { '' }

    $state = [pscustomobject]@{
        CanonicalStaged = $false
        PolicyCommitted = $false
        SystemChangesStarted = $false
        ExitCode        = 0
        ErrorMessage    = ''
    }

    $stageCanonical = ({
        param([string]$JsonText)
        $canDir = Split-Path -Parent $CanonicalPolicyPath
        if ($canDir -and -not (Test-Path -LiteralPath $canDir)) {
            New-Item -ItemType Directory -Path $canDir -Force | Out-Null
        }
        $tmpCan = $CanonicalPolicyPath + '.tmp.' + $PID
        [System.IO.File]::WriteAllText($tmpCan, $JsonText, (New-Object System.Text.UTF8Encoding($false)))
        Move-Item -LiteralPath $tmpCan -Destination $CanonicalPolicyPath -Force -ErrorAction Stop
        $state.CanonicalStaged = $true
    }).GetNewClosure()

    $commitPolicy = ({
        if (-not (Test-Path -LiteralPath $CanonicalPolicyPath)) {
            throw ('cannot save last-good policy: missing ' + $CanonicalPolicyPath)
        }
        $lgDir = Split-Path -Parent $LastGoodPolicyPath
        if ($lgDir -and -not (Test-Path -LiteralPath $lgDir)) {
            New-Item -ItemType Directory -Path $lgDir -Force | Out-Null
        }
        $tmpLg = $LastGoodPolicyPath + '.tmp.' + $PID
        $rawJson = [System.IO.File]::ReadAllText($CanonicalPolicyPath, [System.Text.Encoding]::UTF8)
        [System.IO.File]::WriteAllText($tmpLg, $rawJson, (New-Object System.Text.UTF8Encoding($false)))
        Move-Item -LiteralPath $tmpLg -Destination $LastGoodPolicyPath -Force -ErrorAction Stop
        $state.PolicyCommitted = $true
    }).GetNewClosure()

    try {
        & $ApplyAction $state $stageCanonical $commitPolicy
    }
    catch {
        $state.ErrorMessage = $_.Exception.Message
        if ($state.ExitCode -eq 0 -or $state.ExitCode -eq -1) {
            $state.ExitCode = 5
        }
    }
    finally {
        if ($state.CanonicalStaged -and (-not $state.PolicyCommitted)) {
            try {
                if ($hadPrevCanonical) {
                    $tmpRestore = $CanonicalPolicyPath + '.restore.' + $PID
                    [System.IO.File]::WriteAllText($tmpRestore, $prevCanonicalRaw, (New-Object System.Text.UTF8Encoding($false)))
                    Move-Item -LiteralPath $tmpRestore -Destination $CanonicalPolicyPath -Force -ErrorAction Stop
                    Write-Host '    [!] restored previous guard-policy.json because policy application did not commit' -ForegroundColor Yellow
                }
                elseif (Test-Path -LiteralPath $CanonicalPolicyPath) {
                    Remove-Item -LiteralPath $CanonicalPolicyPath -Force -ErrorAction Stop
                    Write-Host '    [!] removed uncommitted guard-policy.json because policy application did not commit' -ForegroundColor Yellow
                }
            }
            catch {
                Write-Host ('    [!] failed to restore previous guard-policy.json: ' + $_.Exception.Message) -ForegroundColor Red
            }
        }
        if ($PendingPolicyPath -and ([System.IO.Path]::GetFileName($PendingPolicyPath) -ieq 'guard-policy.pending.json') -and (Test-Path -LiteralPath $PendingPolicyPath)) {
            Remove-Item -LiteralPath $PendingPolicyPath -Force -ErrorAction SilentlyContinue
        }
    }

    return $state
}

function Set-GuardStrictNrptDoh {
    param(
        [Parameter(Mandatory = $true)][string]$ServerAddress,
        [Parameter(Mandatory = $true)][string]$DohTemplate
    )

    if (-not (Get-Command Add-DnsClientDohServerAddress -ErrorAction SilentlyContinue)) {
        throw 'Strict NRPT DoH requires native Windows DNS-over-HTTPS support (Windows 11 / Server 2022 or later).'
    }

    $dohSettings = @{
        ServerAddress = $ServerAddress
        DohTemplate = $DohTemplate
        AutoUpgrade = $true
        AllowFallbackToUdp = $false
        ErrorAction = 'Stop'
    }
    $existing = Get-DnsClientDohServerAddress -ErrorAction Stop | Where-Object ServerAddress -eq $ServerAddress
    if ($existing) {
        Set-DnsClientDohServerAddress @dohSettings
    }
    else {
        Add-DnsClientDohServerAddress @dohSettings
    }

    $verified = @(Get-DnsClientDohServerAddress -ServerAddress $ServerAddress -ErrorAction Stop)
    if ($verified.Count -ne 1 -or $verified[0].ServerAddress -ne $ServerAddress -or
        $verified[0].DohTemplate -cne $DohTemplate -or $true -ne $verified[0].AutoUpgrade -or
        $false -ne $verified[0].AllowFallbackToUdp) {
        throw ('DoH readback did not match the template, automatic upgrade, and no-fallback settings for ' + $ServerAddress)
    }

    $matchesNrpt = {
        param([object[]]$Rules)
        $Rules.Count -eq 1 -and ($Rules[0].Namespace -join ',') -eq '.' -and
            ($Rules[0].NameServers -join ',') -eq $ServerAddress
    }
    $managedRules = @(Get-DnsClientNrptRule -ErrorAction Stop | Where-Object { $_.Comment -like 'AI-Guard*' })
    if (& $matchesNrpt $managedRules) { return }

    $managedRules | Remove-DnsClientNrptRule -Force -ErrorAction Stop
    Add-DnsClientNrptRule -Namespace '.' -NameServers $ServerAddress -Comment 'AI-Guard-NRPT' -ErrorAction Stop | Out-Null
    $managedRules = @(Get-DnsClientNrptRule -ErrorAction Stop | Where-Object { $_.Comment -like 'AI-Guard*' })
    if (-not (& $matchesNrpt $managedRules)) {
        throw ('Global AI-Guard NRPT rule readback did not match the resolver ' + $ServerAddress)
    }
}

function Read-GuardPolicyStrict {
    param(
        [string]$PolicyPath,
        [System.Collections.IDictionary]$Defaults,
        [string]$LastGoodPath = '',
        [switch]$NoSaveLastGood,
        [switch]$IsDeployed
    )

    $buildFailClosed = {
        param([string]$Reason)
        $fc = [ordered]@{}
        foreach ($key in $Defaults.Keys) { $fc[$key] = $Defaults[$key] }
        $fc['Preset'] = 'FailClosed'
        $fc['AllowCnDirect'] = $false
        $fc['AllowLan'] = $false
        $fc['AllowNcsi'] = $false
        $fc['QuarantineRogueAllow'] = $true
        $fc['LockPhysicalDns'] = $true
        $fc['DisableSmhnr'] = $true
        $fc['DisableLlmnrNetbios'] = $true
        $fc['StrictNrptDoh'] = $false
        $fc['BlockWebRtcLeak'] = $true
        $fc['DisablePhysicalIpv6'] = $true
        $fc['PreferIpv4Prefix'] = $true
        $fc['ZeroResidentMonitor'] = $true
        $fc['AutoNodeSync'] = $true
        $fc['AutoHealStaleProxy'] = $true
        $fc['DomesticNtp'] = $true
        $fc['HardenInstallAcl'] = $true
        $fc['PolicyHealth'] = 'corrupt-fail-closed'
        $fc['PolicyWarning'] = $Reason
        return [pscustomobject]$fc
    }

    if (-not $PolicyPath -or -not (Test-Path -LiteralPath $PolicyPath)) {
        $lgErr = ''
        if ($LastGoodPath -and (Test-Path -LiteralPath $LastGoodPath)) {
            try {
                $lgParsed = ConvertFrom-StrictPolicyJson -FilePath $LastGoodPath -BaseDefaults $Defaults -RequireCriticalBools:([bool]$IsDeployed)
                $lgParsed['PolicyHealth'] = 'recovered-last-good'
                $lgParsed['PolicyWarning'] = 'primary policy missing; fell back to last-known-good'
                return [pscustomobject]$lgParsed
            }
            catch {
                $lgErr = '; last-good also failed: ' + $_.Exception.Message
            }
        }
        if ($IsDeployed -or ($LastGoodPath -and (Test-Path -LiteralPath $LastGoodPath))) {
            return (& $buildFailClosed ('primary policy missing on deployed host' + $lgErr + '; entered Fail-Closed state'))
        }
        $def = [ordered]@{}
        foreach ($key in $Defaults.Keys) { $def[$key] = $Defaults[$key] }
        $def['PolicyHealth'] = 'default'
        $def['PolicyWarning'] = ''
        return [pscustomobject]$def
    }

    $primaryErr = ''
    try {
        $parsed = ConvertFrom-StrictPolicyJson -FilePath $PolicyPath -BaseDefaults $Defaults -RequireCriticalBools:([bool]$IsDeployed)
        $parsed['PolicyHealth'] = 'ok'
        $parsed['PolicyWarning'] = ''
        return [pscustomobject]$parsed
    }
    catch {
        $primaryErr = $_.Exception.Message
    }

    if ($LastGoodPath -and (Test-Path -LiteralPath $LastGoodPath)) {
        try {
            $lgParsed = ConvertFrom-StrictPolicyJson -FilePath $LastGoodPath -BaseDefaults $Defaults -RequireCriticalBools:([bool]$IsDeployed)
            $lgParsed['PolicyHealth'] = 'recovered-last-good'
            $lgParsed['PolicyWarning'] = ('primary policy corrupt (' + $primaryErr + '); fell back to last-known-good')
            return [pscustomobject]$lgParsed
        }
        catch {
            $primaryErr += '; last-good also failed: ' + $_.Exception.Message
        }
    }

    # Fail-Closed: never silently relax security switches when policy JSON is corrupted.
    return (& $buildFailClosed ('policy corrupt (' + $primaryErr + ') and no valid last-known-good; entered Fail-Closed state'))
}

function Get-ValidatedCnPrefixes {
    param(
        [string[]]$Lines,
        [int]$MinCount = 1000
    )

    if (-not $Lines -or $Lines.Count -eq 0) { return @() }

    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    $out = New-Object System.Collections.Generic.List[string] ($Lines.Count)

    foreach ($ln in $Lines) {
        if (-not $ln) { continue }
        $t = $ln.Trim()
        if (-not $t -or $t.StartsWith('#')) { continue }
        $parts = $t.Split('/')
        if ($parts.Count -ne 2) { continue }

        $ipStr = $parts[0].Trim()
        $plenStr = $parts[1].Trim()
        if ($plenStr -notmatch '^\d{1,2}$') { continue }
        $plen = [int]$plenStr
        if ($plen -lt 8 -or $plen -gt 32) { continue }

        $ipObj = $null
        if (-not [System.Net.IPAddress]::TryParse($ipStr, [ref]$ipObj)) { continue }
        if ($ipObj.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { continue }
        if ($ipObj.ToString() -ne $ipStr) { continue }

        $b = $ipObj.GetAddressBytes()
        $full = [int][Math]::Floor($plen / 8)
        $rem = $plen % 8
        $net = New-Object 'byte[]' 4
        for ($i = 0; $i -lt 4; $i++) {
            $m = if ($i -lt $full) { 255 }
                 elseif ($i -eq $full -and $rem -gt 0) { ((0xFF -shl (8 - $rem)) -band 0xFF) }
                 else { 0 }
            $net[$i] = [byte]($b[$i] -band $m)
        }

        $o0 = [int]$net[0]
        $o1 = [int]$net[1]
        # Reject reserved, loopback, RFC1918, link-local, multicast/future-use networks
        if ($o0 -eq 0 -or $o0 -eq 10 -or $o0 -eq 127 -or $o0 -ge 224) { continue }
        if ($o0 -eq 169 -and $o1 -eq 254) { continue }
        if ($o0 -eq 172 -and $o1 -ge 16 -and $o1 -le 31) { continue }
        if ($o0 -eq 192 -and $o1 -eq 168) { continue }

        $cidr = ([string]$o0) + '.' + ([string]$o1) + '.' + ([string]$net[2]) + '.' + ([string]$net[3]) + '/' + ([string]$plen)
        if ($seen.Add($cidr)) {
            $out.Add($cidr)
        }
    }

    if ($out.Count -lt $MinCount) { return @() }
    return $out.ToArray()
}

function Expand-GuardQuarantineNode {
    param(
        $Node,
        [int]$Depth,
        [hashtable]$State,
        $Seen,
        $List
    )

    if ($null -eq $Node) {
        $State.Malformed = $true
        return
    }
    if ($Node -is [string] -or $Node.GetType().IsPrimitive) {
        $State.Malformed = $true
        return
    }
    if (($Node -is [System.Collections.IEnumerable]) -and -not ($Node -is [System.Collections.IDictionary])) {
        if ($Depth -gt 0) { $State.Malformed = $true }
        foreach ($child in $Node) {
            Expand-GuardQuarantineNode -Node $child -Depth ($Depth + 1) -State $State -Seen $Seen -List $List
        }
        return
    }

    $nameProp = $Node.PSObject.Properties['Name']
    if ($nameProp -and $null -ne $nameProp.Value) {
        $nameStr = ([string]$nameProp.Value).Trim()
        if ($nameStr) {
            if ($Seen.Add($nameStr)) {
                $dispProp = $Node.PSObject.Properties['DisplayName']
                $qatProp = $Node.PSObject.Properties['QuarantinedAt']
                $dispVal = if ($dispProp -and $null -ne $dispProp.Value) { [string]$dispProp.Value } else { '' }
                $qatVal = if ($qatProp -and $null -ne $qatProp.Value) { [string]$qatProp.Value } else { '' }
                $List.Add([pscustomobject]@{
                    Name          = $nameStr
                    DisplayName   = $dispVal
                    QuarantinedAt = $qatVal
                })
            }
            else {
                $State.Malformed = $true
            }
            return
        }
    }

    $valProp = $Node.PSObject.Properties['value']
    if ($valProp) {
        $State.Malformed = $true
        Expand-GuardQuarantineNode -Node $valProp.Value -Depth ($Depth + 1) -State $State -Seen $Seen -List $List
        return
    }

    $State.Malformed = $true
}

function Read-GuardQuarantineList {
    param(
        [string]$Path
    )

    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) {
        return [pscustomobject]@{
            Items        = [object[]]@()
            NeedsRewrite = $false
        }
    }

    $state = @{ Malformed = $false }
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $list = New-Object System.Collections.Generic.List[object]

    try {
        $raw = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
        if ([string]::IsNullOrWhiteSpace($raw)) {
            return [pscustomobject]@{
                Items        = [object[]]@()
                NeedsRewrite = $true
            }
        }
        $trimmed = $raw.Trim()
        if ($trimmed -match '^\[\s*\]$') {
            return [pscustomobject]@{
                Items        = [object[]]@()
                NeedsRewrite = $false
            }
        }
        if (-not $trimmed.StartsWith('[')) {
            $state.Malformed = $true
        }
        $parsed = $raw | ConvertFrom-Json -ErrorAction Stop
        Expand-GuardQuarantineNode -Node $parsed -Depth 0 -State $state -Seen $seen -List $list
    }
    catch {
        $state.Malformed = $true
    }

    return [pscustomobject]@{
        Items        = [object[]]$list.ToArray()
        NeedsRewrite = [bool]$state.Malformed
    }
}

function Write-GuardQuarantineList {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [AllowNull()][object[]]$Items = @()
    )

    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $clean = New-Object System.Collections.Generic.List[object]

    if ($null -ne $Items) {
        foreach ($item in $Items) {
            if ($null -eq $item) { continue }
            $nameProp = $item.PSObject.Properties['Name']
            if (-not $nameProp -or $null -eq $nameProp.Value) { continue }
            $nameStr = ([string]$nameProp.Value).Trim()
            if (-not $nameStr) { continue }
            if (-not $seen.Add($nameStr)) { continue }
            $dispProp = $item.PSObject.Properties['DisplayName']
            $qatProp = $item.PSObject.Properties['QuarantinedAt']
            $dispVal = if ($dispProp -and $null -ne $dispProp.Value) { [string]$dispProp.Value } else { '' }
            $qatVal = if ($qatProp -and $null -ne $qatProp.Value) { [string]$qatProp.Value } else { '' }
            $clean.Add([pscustomobject]@{
                Name          = $nameStr
                DisplayName   = $dispVal
                QuarantinedAt = $qatVal
            })
        }
    }

    if ($clean.Count -eq 0) {
        $json = '[]'
    }
    else {
        [object[]]$arr = $clean.ToArray()
        $json = ConvertTo-Json -InputObject $arr -Depth 4
        if (-not $json.TrimStart().StartsWith('[')) {
            $json = '[' + $json + ']'
        }
    }

    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $tmpPath = $Path + '.tmp.' + $PID
    [System.IO.File]::WriteAllText($tmpPath, $json + [Environment]::NewLine, $utf8NoBom)
    Move-Item -LiteralPath $tmpPath -Destination $Path -Force
}

function Test-GuardPublicNodeIpv4 {
    param([string]$IpStr)

    if (-not $IpStr) { return $false }
    $t = $IpStr.Trim()
    if (-not $t) { return $false }
    $ipObj = $null
    if (-not [System.Net.IPAddress]::TryParse($t, [ref]$ipObj)) { return $false }
    if ($ipObj.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { return $false }
    if ($ipObj.ToString() -ne $t) { return $false }

    $b = $ipObj.GetAddressBytes()
    $o0 = [int]$b[0]
    $o1 = [int]$b[1]
    if ($o0 -eq 0 -or $o0 -eq 10 -or $o0 -eq 127 -or $o0 -ge 224) { return $false }
    if ($o0 -eq 169 -and $o1 -eq 254) { return $false }
    if ($o0 -eq 172 -and $o1 -ge 16 -and $o1 -le 31) { return $false }
    if ($o0 -eq 192 -and $o1 -eq 168) { return $false }
    return $true
}

function Test-GuardPublicNodeIpv6 {
    param([string]$IpStr)

    if (-not $IpStr) { return $false }
    $t = $IpStr.Trim().Trim('[', ']')
    if (-not $t -or ($t -notlike '*:*')) { return $false }
    $ipObj = $null
    if (-not [System.Net.IPAddress]::TryParse($t, [ref]$ipObj)) { return $false }
    if ($ipObj.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetworkV6) { return $false }
    $b = $ipObj.GetAddressBytes()
    if ($b.Length -lt 1) { return $false }
    return (($b[0] -band 0xE0) -eq 0x20)
}

function Test-GuardPortSpec {
    param([string]$Spec)

    if (-not $Spec) { return $false }
    $t = $Spec.Trim()
    if ($t -match '^(\d{1,5})$') {
        $p = [int]$matches[1]
        return ($p -ge 1 -and $p -le 65535)
    }
    if ($t -match '^(\d{1,5})-(\d{1,5})$') {
        $p1 = [int]$matches[1]
        $p2 = [int]$matches[2]
        return ($p1 -ge 1 -and $p2 -le 65535 -and $p1 -le $p2)
    }
    return $false
}

function Merge-GuardPortSpecs {
    param([AllowNull()][string[]]$Specs = @())

    if ($null -eq $Specs -or $Specs.Count -eq 0) {
        return ,([string[]]@())
    }

    $intervals = New-Object System.Collections.Generic.List[object]
    foreach ($raw in $Specs) {
        if ($null -eq $raw) { continue }
        $t = ([string]$raw).Trim().Replace(':', '-')
        if (-not (Test-GuardPortSpec -Spec $t)) { continue }
        if ($t -match '^(\d{1,5})-(\d{1,5})$') {
            $s = [int]$matches[1]
            $e = [int]$matches[2]
        }
        else {
            $s = [int]$t
            $e = $s
        }
        $intervals.Add([pscustomobject]@{ Start = $s; End = $e })
    }

    if ($intervals.Count -eq 0) {
        return ,([string[]]@())
    }

    $sorted = @($intervals | Sort-Object Start, End)
    $merged = New-Object System.Collections.Generic.List[object]
    foreach ($cur in $sorted) {
        if ($merged.Count -eq 0) {
            $merged.Add([pscustomobject]@{ Start = $cur.Start; End = $cur.End })
        }
        else {
            $last = $merged[$merged.Count - 1]
            if ($cur.Start -le ($last.End + 1)) {
                if ($cur.End -gt $last.End) { $last.End = $cur.End }
            }
            else {
                $merged.Add([pscustomobject]@{ Start = $cur.Start; End = $cur.End })
            }
        }
    }

    $out = New-Object System.Collections.Generic.List[string]
    foreach ($m in $merged) {
        if ($m.Start -eq $m.End) {
            $out.Add([string]$m.Start)
        }
        else {
            $out.Add(([string]$m.Start) + '-' + ([string]$m.End))
        }
    }
    return ,([string[]]$out.ToArray())
}

function Get-GuardFileStamp {
    param([string]$Path)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return '' }
    try {
        $fi = Get-Item -LiteralPath $Path -ErrorAction Stop
        return ($fi.Length.ToString() + ':' + $fi.LastWriteTimeUtc.Ticks.ToString())
    }
    catch { return '' }
}

function Read-GuardCandidateNodes {
    param([string]$Path)

    $empty = [pscustomobject]@{
        Enabled   = $false
        Ips       = [string[]]@()
        Ipv6Ips   = [string[]]@()
        TcpPorts  = [string[]]@()
        UdpPorts  = [string[]]@()
        UpdatedAt = ''
        DbStamp   = ''
    }
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return $empty }

    try {
        $raw = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
        if ([string]::IsNullOrWhiteSpace($raw)) { return $empty }
        $obj = $raw | ConvertFrom-Json -ErrorAction Stop
        if (-not $obj -or ($obj -is [string])) { return $empty }

        $ipSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
        $ipList = New-Object System.Collections.Generic.List[string]
        if ($obj.PSObject.Properties['Ips'] -and $null -ne $obj.Ips) {
            foreach ($candIp in @($obj.Ips)) {
                $s = if ($null -ne $candIp) { ([string]$candIp).Trim() } else { '' }
                if ((Test-GuardPublicNodeIpv4 -IpStr $s) -and $ipSet.Add($s)) {
                    $ipList.Add($s)
                }
            }
        }

        $v6Set = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        $v6List = New-Object System.Collections.Generic.List[string]
        if ($obj.PSObject.Properties['Ipv6Ips'] -and $null -ne $obj.Ipv6Ips) {
            foreach ($candV6 in @($obj.Ipv6Ips)) {
                $s6 = if ($null -ne $candV6) { ([string]$candV6).Trim().Trim('[', ']') } else { '' }
                if (Test-GuardPublicNodeIpv6 -IpStr $s6) {
                    $norm6 = ([System.Net.IPAddress]::Parse($s6)).IPAddressToString.ToLowerInvariant()
                    if ($v6Set.Add($norm6)) { $v6List.Add($norm6) }
                }
            }
        }

        $tcpSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
        $tcpList = New-Object System.Collections.Generic.List[string]
        if ($obj.PSObject.Properties['TcpPorts'] -and $null -ne $obj.TcpPorts) {
            foreach ($tp in @($obj.TcpPorts)) {
                $s = if ($null -ne $tp) { ([string]$tp).Trim() } else { '' }
                if ((Test-GuardPortSpec -Spec $s) -and $tcpSet.Add($s)) {
                    $tcpList.Add($s)
                }
            }
        }

        $udpSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
        $udpList = New-Object System.Collections.Generic.List[string]
        if ($obj.PSObject.Properties['UdpPorts'] -and $null -ne $obj.UdpPorts) {
            foreach ($up in @($obj.UdpPorts)) {
                $s = if ($null -ne $up) { ([string]$up).Trim() } else { '' }
                if ((Test-GuardPortSpec -Spec $s) -and $udpSet.Add($s)) {
                    $udpList.Add($s)
                }
            }
        }

        $upd = if ($obj.PSObject.Properties['UpdatedAt'] -and $null -ne $obj.UpdatedAt) { [string]$obj.UpdatedAt } else { '' }
        $dbSt = if ($obj.PSObject.Properties['DbStamp'] -and $null -ne $obj.DbStamp) { [string]$obj.DbStamp } else { '' }
        $isEnabled = (($ipList.Count -gt 0) -or ($v6List.Count -gt 0)) -and (($tcpList.Count -gt 0) -or ($udpList.Count -gt 0))
        return [pscustomobject]@{
            Enabled   = $isEnabled
            Ips       = [string[]]$ipList.ToArray()
            Ipv6Ips   = [string[]]$v6List.ToArray()
            TcpPorts  = [string[]]$tcpList.ToArray()
            UdpPorts  = [string[]]$udpList.ToArray()
            UpdatedAt = $upd
            DbStamp   = $dbSt
        }
    }
    catch {
        return $empty
    }
}

function Write-GuardCandidateNodes {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [AllowNull()][string[]]$Ips = @(),
        [AllowNull()][string[]]$Ipv6Ips = @(),
        [AllowNull()][string[]]$TcpPorts = @(),
        [AllowNull()][string[]]$UdpPorts = @(),
        [string]$DbStamp = ''
    )

    $ipSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    $ipList = New-Object System.Collections.Generic.List[string]
    if ($null -ne $Ips) {
        foreach ($candIp in $Ips) {
            $s = if ($null -ne $candIp) { ([string]$candIp).Trim() } else { '' }
            if ((Test-GuardPublicNodeIpv4 -IpStr $s) -and $ipSet.Add($s)) { $ipList.Add($s) }
        }
    }

    $v6Set = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $v6List = New-Object System.Collections.Generic.List[string]
    if ($null -ne $Ipv6Ips) {
        foreach ($candV6 in $Ipv6Ips) {
            $s6 = if ($null -ne $candV6) { ([string]$candV6).Trim().Trim('[', ']') } else { '' }
            if (Test-GuardPublicNodeIpv6 -IpStr $s6) {
                $norm6 = ([System.Net.IPAddress]::Parse($s6)).IPAddressToString.ToLowerInvariant()
                if ($v6Set.Add($norm6)) { $v6List.Add($norm6) }
            }
        }
    }

    $ipArr = @($ipList.ToArray() | Sort-Object)
    $v6Arr = @($v6List.ToArray() | Sort-Object)
    $tcpArr = Merge-GuardPortSpecs -Specs $TcpPorts
    $udpArr = Merge-GuardPortSpecs -Specs $UdpPorts

    $payload = [pscustomobject]@{
        UpdatedAt = (Get-Date).ToString('o')
        DbStamp   = $DbStamp
        Ips       = [string[]]$ipArr
        Ipv6Ips   = [string[]]$v6Arr
        TcpPorts  = [string[]]$tcpArr
        UdpPorts  = [string[]]$udpArr
    }
    $json = ConvertTo-Json -InputObject $payload -Depth 4
    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $tmpPath = $Path + '.tmp.' + $PID
    [System.IO.File]::WriteAllText($tmpPath, $json + [Environment]::NewLine, $utf8NoBom)
    Move-Item -LiteralPath $tmpPath -Destination $Path -Force
}

function Test-GuardLoopbackHost {
    param([string]$HostText)
    if (-not $HostText) { return $true }
    $h = $HostText.Trim().Trim('[', ']')
    if (-not $h) { return $true }
    if ($h -match '^(?i)localhost$') { return $true }
    if ($h -match '^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$') { return $true }
    if ($h -eq '::1' -or $h -eq '0:0:0:0:0:0:0:1' -or $h -eq '0.0.0.0' -or $h -eq '::') { return $true }
    return $false
}

function Get-GuardProxyConfigEndpoints {
    param($Cfg)

    if (-not $Cfg -or -not $Cfg.outbounds) { return $null }

    # 1. Xray config schema (outbounds[].protocol)
    $xProtocols = @('vless', 'vmess', 'trojan', 'shadowsocks', 'hysteria2', 'wireguard', 'socks', 'http')
    $xAll = @($Cfg.outbounds | Where-Object { $_ -and ($_.protocol -in $xProtocols) })
    if ($xAll.Count -gt 0) {
        $proxyTags = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($xo in $xAll) {
            if ($xo.tag -and ([string]$xo.tag).Trim()) {
                [void]$proxyTags.Add(([string]$xo.tag).Trim())
            }
        }

        # For chained outbounds (e.g., landing HTTP/SOCKS via dialerProxy/proxySettings -> entry VPS),
        # only the root/entry outbounds that do not detour through another proxy outbound are dialed
        # directly on the physical NIC. Multi-node balancers have no inter-proxy detour, so all are kept.
        $xDirect = @()
        foreach ($xo in $xAll) {
            $detourTag = ''
            try {
                if ($xo.streamSettings -and $xo.streamSettings.sockopt -and $xo.streamSettings.sockopt.dialerProxy) {
                    $detourTag = ([string]$xo.streamSettings.sockopt.dialerProxy).Trim()
                }
            }
            catch { }
            if (-not $detourTag) {
                try {
                    if ($xo.proxySettings -and $xo.proxySettings.tag) {
                        $detourTag = ([string]$xo.proxySettings.tag).Trim()
                    }
                }
                catch { }
            }
            if ($detourTag -and $proxyTags.Contains($detourTag)) { continue }
            $xDirect += $xo
        }
        if ($xDirect.Count -eq 0) { $xDirect = $xAll }

        $addrs = @()
        $tPorts = @()
        $uPorts = @()
        $isUdp = $false
        $primary = $null

        foreach ($item in $xDirect) {
            $pairs = @()
            if ($item.settings) {
                $flatAddr = [string]$item.settings.address
                $flatPort = [string]$item.settings.port
                if ($flatAddr -and $flatPort) {
                    $pairs += [pscustomobject]@{ Addr = $flatAddr; Port = $flatPort }
                }
                if ($pairs.Count -eq 0 -and $item.settings.vnext) {
                    foreach ($vn in @($item.settings.vnext)) {
                        if ($vn -and $vn.address -and $vn.port) {
                            $pairs += [pscustomobject]@{ Addr = [string]$vn.address; Port = [string]$vn.port }
                        }
                    }
                }
                if ($pairs.Count -eq 0 -and $item.settings.servers) {
                    foreach ($sv in @($item.settings.servers)) {
                        if ($sv -and $sv.address -and $sv.port) {
                            $pairs += [pscustomobject]@{ Addr = [string]$sv.address; Port = [string]$sv.port }
                        }
                    }
                }
                if ($pairs.Count -eq 0 -and $item.settings.peers) {
                    foreach ($pr in @($item.settings.peers)) {
                        if ($pr -and $pr.endpoint) {
                            $ep = [string]$pr.endpoint
                            if ($ep -match '^(.+):(\d+)$') {
                                $pairs += [pscustomobject]@{ Addr = $matches[1].Trim('[', ']'); Port = $matches[2] }
                            }
                        }
                    }
                }
            }

            $net = ''
            try { if ($item.streamSettings -and $item.streamSettings.network) { $net = [string]$item.streamSettings.network } } catch { }
            $proto = [string]$item.protocol
            $alpn = @()
            try { if ($item.streamSettings -and $item.streamSettings.tlsSettings -and $item.streamSettings.tlsSettings.alpn) { $alpn += @($item.streamSettings.tlsSettings.alpn) } } catch { }
            try { if ($item.streamSettings -and $item.streamSettings.realitySettings -and $item.streamSettings.realitySettings.alpn) { $alpn += @($item.streamSettings.realitySettings.alpn) } } catch { }
            $itemUdp = ($net -match '(?i)quic|kcp|hysteria|wireguard' -or $proto -match '(?i)hysteria|wireguard' -or ($alpn -contains 'h3'))

            foreach ($pair in $pairs) {
                $cleanA = ([string]$pair.Addr).Trim().Trim('[', ']')
                $cleanP = ([string]$pair.Port).Trim()
                if ((Test-GuardLoopbackHost -HostText $cleanA) -or (-not $cleanP)) { continue }
                if (-not $primary) { $primary = [pscustomobject]@{ Proto = $proto; Net = $net } }
                $addrs += $cleanA
                $tPorts += $cleanP
                if ($itemUdp) {
                    $isUdp = $true
                    if ($net -match '(?i)kcp') { $uPorts += '1-65535' } else { $uPorts += $cleanP }
                }
            }
        }

        $addrs = @($addrs | Where-Object { $_ } | Select-Object -Unique)
        $tPorts = @($tPorts | Where-Object { $_ } | Select-Object -Unique)
        $uPorts = @($uPorts | Where-Object { $_ } | Select-Object -Unique)
        if ($addrs.Count -eq 0 -or $tPorts.Count -eq 0) { return $null }

        return [pscustomobject]@{
            CoreType  = 'xray'
            Protocol  = if ($primary) { $primary.Proto } else { [string]$xDirect[0].protocol }
            Network   = if ($primary) { $primary.Net } else { '' }
            Address   = $addrs[0]
            Addresses = [string[]]$addrs
            Port      = $tPorts[0]
            TcpPorts  = [string[]]$tPorts
            Udp       = $isUdp
            UdpPorts  = [string[]]$uPorts
        }
    }

    # 2. sing-box config schema (outbounds[].type)
    $sTypes = @('hysteria2', 'hysteria', 'tuic', 'vless', 'vmess', 'trojan', 'shadowsocks', 'wireguard', 'anytls', 'socks', 'http')
    $sAll = @($Cfg.outbounds | Where-Object { $_ -and ($_.type -in $sTypes) })
    if ($sAll.Count -gt 0) {
        $sProxyTags = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($so in $sAll) {
            if ($so.tag -and ([string]$so.tag).Trim()) {
                [void]$sProxyTags.Add(([string]$so.tag).Trim())
            }
        }
        $sDirect = @()
        foreach ($so in $sAll) {
            $det = if ($so.detour) { ([string]$so.detour).Trim() } else { '' }
            if ($det -and $sProxyTags.Contains($det)) { continue }
            $sDirect += $so
        }
        if ($sDirect.Count -eq 0) { $sDirect = $sAll }

        $sNode = $sDirect[0]
        $addrs = @()
        $ports = @()
        $tPorts = @()
        $isUdp = $false

        foreach ($item in $sDirect) {
            $ia = [string]$item.server
            $ipList = @()
            if ($item.server_port) { $ipList += ([string]$item.server_port) }
            if ($item.server_ports) {
                foreach ($sp in @($item.server_ports)) {
                    $norm = ([string]$sp).Replace(':', '-').Trim()
                    if ($norm) { $ipList += $norm }
                }
            }
            if (-not $ia -and $item.peers) {
                $ia = [string]$item.peers[0].server
                if ($item.peers[0].server_port) { $ipList += ([string]$item.peers[0].server_port) }
            }
            if (Test-GuardLoopbackHost -HostText $ia) { continue }
            $cleanIa = $ia.Trim().Trim('[', ']')
            $ipList = @($ipList | Where-Object { $_ } | Select-Object -Unique)
            if ($cleanIa -and $ipList.Count -gt 0) {
                $addrs += $cleanIa
                $ports += $ipList
                $pType = [string]$item.type
                $pNet = if ($item.transport -and $item.transport.type) { [string]$item.transport.type } else { $pType }
                $pAlpn = @()
                try { if ($item.tls -and $item.tls.alpn) { $pAlpn += @($item.tls.alpn) } } catch { }
                if (($pType -in @('hysteria2', 'hysteria', 'tuic', 'wireguard')) -or ($pNet -match '(?i)quic') -or ($pAlpn -contains 'h3')) {
                    $isUdp = $true
                }
                if ($pType -in @('hysteria2', 'hysteria', 'tuic', 'wireguard')) { $tPorts += $ipList[0] }
                else { $tPorts += $ipList }
            }
        }

        $addrs = @($addrs | Where-Object { $_ } | Select-Object -Unique)
        $ports = @($ports | Where-Object { $_ } | Select-Object -Unique)
        $tPorts = @($tPorts | Where-Object { $_ } | Select-Object -Unique)
        if ($addrs.Count -eq 0 -or $ports.Count -eq 0) { return $null }

        $proto = [string]$sNode.type
        $net = if ($sNode.transport -and $sNode.transport.type) { [string]$sNode.transport.type } else { $proto }
        $uPorts = if ($isUdp) { $ports } else { @() }
        return [pscustomobject]@{
            CoreType  = 'sing-box'
            Protocol  = $proto
            Network   = $net
            Address   = $addrs[0]
            Addresses = [string[]]$addrs
            Port      = if ($tPorts.Count -gt 0) { $tPorts[0] } else { $ports[0] }
            TcpPorts  = [string[]]$tPorts
            Udp       = $isUdp
            UdpPorts  = [string[]]$uPorts
        }
    }

    return $null
}

function Get-GuardV2rayNLocalProxyPort {
    param([string]$V2rayNRoot = '')

    $defaultPort = 10808
    if ($V2rayNRoot) {
        # 1. Prefer live generated binConfigs\config.json (exact active mixed/http inbound port)
        $cfgPath = Join-Path $V2rayNRoot 'binConfigs\config.json'
        if (Test-Path -LiteralPath $cfgPath) {
            try {
                $cfg = Get-Content -LiteralPath $cfgPath -Raw -Encoding UTF8 | ConvertFrom-Json
                if ($cfg -and $cfg.inbounds) {
                    $httpPort = 0
                    $mixedPort = 0
                    foreach ($ib in @($cfg.inbounds)) {
                        if (-not $ib) { continue }
                        $ibKind = ''
                        $ibPort = 0
                        if ($ib.PSObject.Properties['protocol'] -and $ib.protocol) {
                            $ibKind = ([string]$ib.protocol).ToLowerInvariant()
                            if ($ib.PSObject.Properties['port'] -and $ib.port) { [void][int]::TryParse([string]$ib.port, [ref]$ibPort) }
                        }
                        elseif ($ib.PSObject.Properties['type'] -and $ib.type) {
                            $ibKind = ([string]$ib.type).ToLowerInvariant()
                            if ($ib.PSObject.Properties['listen_port'] -and $ib.listen_port) { [void][int]::TryParse([string]$ib.listen_port, [ref]$ibPort) }
                        }
                        if ($ibPort -ge 1 -and $ibPort -le 65535) {
                            if ($ibKind -eq 'http' -and $httpPort -eq 0) { $httpPort = $ibPort }
                            elseif ($ibKind -eq 'mixed' -and $mixedPort -eq 0) { $mixedPort = $ibPort }
                        }
                    }
                    if ($httpPort -gt 0) { return $httpPort }
                    if ($mixedPort -gt 0) { return $mixedPort }
                }
            }
            catch { }
        }

        # 2. Fall back to guiConfigs\guiNConfig.json Inbound.LocalPort (v2rayN v7 serves mixed on LocalPort)
        $guiCfgPath = Join-Path $V2rayNRoot 'guiConfigs\guiNConfig.json'
        if (Test-Path -LiteralPath $guiCfgPath) {
            try {
                $guiCfg = Get-Content -LiteralPath $guiCfgPath -Raw -Encoding UTF8 | ConvertFrom-Json
                if ($guiCfg -and $guiCfg.Inbound) {
                    $preferredPort = 0
                    $fallbackPort = 0
                    foreach ($inb in @($guiCfg.Inbound)) {
                        if (-not $inb) { continue }
                        $lp = 0
                        if ($inb.PSObject.Properties['LocalPort'] -and $inb.LocalPort) {
                            [void][int]::TryParse([string]$inb.LocalPort, [ref]$lp)
                        }
                        if ($lp -ge 1 -and $lp -le 65535) {
                            $proto = if ($inb.PSObject.Properties['Protocol'] -and $inb.Protocol) { ([string]$inb.Protocol).ToLowerInvariant() } else { '' }
                            if ($proto -in @('http', 'mixed') -and $preferredPort -eq 0) { $preferredPort = $lp }
                            elseif ($fallbackPort -eq 0) { $fallbackPort = $lp }
                        }
                    }
                    if ($preferredPort -gt 0) { return $preferredPort }
                    if ($fallbackPort -gt 0) { return $fallbackPort }
                }
            }
            catch { }
        }
    }

    return $defaultPort
}

function Get-GuardV2rayNProxyOverride {
    param([string]$V2rayNRoot = '')

    $exceptions = 'localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*'
    $bypassLocal = $true
    if ($V2rayNRoot) {
        $guiCfgPath = Join-Path $V2rayNRoot 'guiConfigs\guiNConfig.json'
        if (Test-Path -LiteralPath $guiCfgPath) {
            try {
                $guiCfg = Get-Content -LiteralPath $guiCfgPath -Raw -Encoding UTF8 | ConvertFrom-Json
                if ($guiCfg -and $guiCfg.SystemProxyItem) {
                    $rawEx = [string]$guiCfg.SystemProxyItem.SystemProxyExceptions
                    if ($rawEx -and $rawEx.Trim()) {
                        $exceptions = $rawEx.Trim()
                    }
                    if ($guiCfg.SystemProxyItem.PSObject.Properties['NotProxyLocalAddress'] -and ($guiCfg.SystemProxyItem.NotProxyLocalAddress -is [bool])) {
                        $bypassLocal = [bool]$guiCfg.SystemProxyItem.NotProxyLocalAddress
                    }
                }
            }
            catch { }
        }
    }

    if ($bypassLocal -and ($exceptions -notmatch '(?i)(^|;)<local>(;|$)')) {
        return ('<local>;' + $exceptions)
    }
    return $exceptions
}

function ConvertTo-GuardNormalizedAddrSet {
    param([object]$Values)

    $set = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    if ($null -eq $Values) {
        [void]$set.Add('*')
        return [string[]]@('*')
    }
    $items = New-Object System.Collections.Generic.List[string]
    foreach ($v in @($Values)) {
        if ($null -eq $v) { continue }
        $s = [string]$v
        if (-not $s) { continue }
        foreach ($tok in ($s -split ',')) {
            $t = $tok.Trim()
            if ($t) { [void]$items.Add($t) }
        }
    }
    if ($items.Count -eq 0) {
        return [string[]]@('*')
    }

    foreach ($t in $items) {
        if ($t -eq '*' -or $t -ieq 'Any') {
            return [string[]]@('*')
        }
        if ($t -ieq 'LocalSubnet') {
            [void]$set.Add('localsubnet')
            continue
        }
        # Single IPv4 represented as a.b.c.d-a.b.c.d
        if ($t -match '^(\d{1,3}(?:\.\d{1,3}){3})-(\d{1,3}(?:\.\d{1,3}){3})$') {
            if ($Matches[1] -eq $Matches[2]) {
                [void]$set.Add($Matches[1])
            }
            else {
                [void]$set.Add($Matches[1] + '-' + $Matches[2])
            }
            continue
        }
        # IPv4 with dotted mask or /prefix
        if ($t -match '^(\d{1,3}(?:\.\d{1,3}){3})/(.+)$') {
            $ipPart = $Matches[1]
            $maskPart = $Matches[2].Trim()
            $plen = -1
            if ($maskPart -match '^\d{1,2}$') {
                $plen = [int]$maskPart
            }
            elseif ($maskPart -match '^\d{1,3}(?:\.\d{1,3}){3}$') {
                try {
                    $mb = ([System.Net.IPAddress]::Parse($maskPart)).GetAddressBytes()
                    $bits = 0
                    foreach ($bx in $mb) {
                        for ($bi = 7; $bi -ge 0; $bi--) {
                            if ((([int]$bx -shr $bi) -band 1) -eq 1) { $bits++ }
                        }
                    }
                    $plen = $bits
                }
                catch { $plen = -1 }
            }
            if ($plen -eq 32) {
                [void]$set.Add($ipPart)
                continue
            }
            elseif ($plen -ge 0 -and $plen -lt 32) {
                try {
                    $ib = ([System.Net.IPAddress]::Parse($ipPart)).GetAddressBytes()
                    [uint32]$ipU = (([uint32]$ib[0] -shl 24) -bor ([uint32]$ib[1] -shl 16) -bor ([uint32]$ib[2] -shl 8) -bor [uint32]$ib[3])
                    [uint32]$mU = if ($plen -eq 0) { [uint32]0 } else { [uint32]::MaxValue -shl (32 - $plen) }
                    [uint32]$nU = $ipU -band $mU
                    $netStr = (([string](($nU -shr 24) -band 255)) + '.' + ([string](($nU -shr 16) -band 255)) + '.' + ([string](($nU -shr 8) -band 255)) + '.' + ([string]($nU -band 255)))
                    [void]$set.Add($netStr + '/' + $plen)
                    continue
                }
                catch { }
            }
        }
        # Plain IPv4
        if ($t -match '^\d{1,3}(?:\.\d{1,3}){3}$') {
            [void]$set.Add($t)
            continue
        }
        # IPv6 range a-a or CIDR or single
        if ($t -like '*:*') {
            if ($t -match '^([^/\-]+)-([^/\-]+)$' -and $Matches[1] -eq $Matches[2]) {
                try {
                    $v6 = ([System.Net.IPAddress]::Parse($Matches[1])).IPAddressToString.ToLowerInvariant()
                    [void]$set.Add($v6)
                    continue
                }
                catch { }
            }
            elseif ($t -match '^([^/]+)/(\d{1,3})$') {
                $v6Ip = $Matches[1]
                $v6Len = [int]$Matches[2]
                try {
                    $v6Norm = ([System.Net.IPAddress]::Parse($v6Ip)).IPAddressToString.ToLowerInvariant()
                    if ($v6Len -eq 128) { [void]$set.Add($v6Norm) }
                    else { [void]$set.Add($v6Norm + '/' + $v6Len) }
                    continue
                }
                catch { }
            }
            else {
                try {
                    $v6Norm = ([System.Net.IPAddress]::Parse($t.Trim('[', ']'))).IPAddressToString.ToLowerInvariant()
                    [void]$set.Add($v6Norm)
                    continue
                }
                catch { }
            }
        }
        [void]$set.Add($t.ToLowerInvariant())
    }

    $arr = New-Object string[] $set.Count
    $set.CopyTo($arr)
    [Array]::Sort($arr, [System.StringComparer]::OrdinalIgnoreCase)
    return $arr
}

function ConvertTo-GuardNormalizedPortSet {
    param([object]$Values)

    $set = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    if ($null -eq $Values) {
        return [string[]]@('*')
    }
    foreach ($v in @($Values)) {
        if ($null -eq $v) { continue }
        $s = [string]$v
        if (-not $s) { continue }
        foreach ($tok in ($s -split ',')) {
            $t = $tok.Trim().Replace(':', '-')
            if (-not $t) { continue }
            if ($t -eq '*' -or $t -ieq 'Any') { return [string[]]@('*') }
            if ($t -match '^(\d+)-(\d+)$' -and $Matches[1] -eq $Matches[2]) {
                $t = $Matches[1]
            }
            [void]$set.Add($t)
        }
    }
    if ($set.Count -eq 0) {
        return [string[]]@('*')
    }
    $arr = New-Object string[] $set.Count
    $set.CopyTo($arr)
    [Array]::Sort($arr, [System.StringComparer]::OrdinalIgnoreCase)
    return $arr
}

function New-GuardFwReadCache {
    param([string]$Prefix = 'AI-Guard-')

    $comMap = @{}
    $fwObj = $null
    try {
        $fwObj = New-Object -ComObject HNetCfg.FwPolicy2
        foreach ($r in @($fwObj.Rules)) {
            if (-not $r) { continue }
            $rn = [string]$r.Name
            if (-not $rn) { continue }
            if ($Prefix -and (-not $rn.StartsWith($Prefix, [System.StringComparison]::OrdinalIgnoreCase))) { continue }
            if (-not $comMap.ContainsKey($rn)) {
                $comMap[$rn] = $r
            }
        }
    }
    catch {
        $fwObj = $null
    }

    return [pscustomobject]@{
        Prefix     = $Prefix
        FwPolicy   = $fwObj
        ComRules   = $comMap
        ComReady   = ($null -ne $fwObj)
        CimLoaded  = $false
        CimByName  = @{}
        CimByDisp  = @{}
    }
}

function Get-GuardFwComRule {
    param(
        [Parameter(Mandatory = $true)]$Cache,
        [Parameter(Mandatory = $true)][string]$DisplayName
    )

    if (-not $Cache -or -not $Cache.ComReady) { return $null }
    if ($Cache.ComRules.ContainsKey($DisplayName)) {
        return $Cache.ComRules[$DisplayName]
    }
    return $null
}

function Get-GuardFwCimRuleCached {
    param(
        [Parameter(Mandatory = $true)]$Cache,
        [Parameter(Mandatory = $true)][string]$Name
    )

    if (-not $Cache.CimLoaded) {
        $Cache.CimByName = @{}
        $Cache.CimByDisp = @{}
        try {
            $pattern = if ($Cache.Prefix) { $Cache.Prefix + '*' } else { '*' }
            foreach ($cr in @(Get-NetFirewallRule -DisplayName $pattern -ErrorAction SilentlyContinue)) {
                if (-not $cr) { continue }
                if ($cr.Name -and -not $Cache.CimByName.ContainsKey($cr.Name)) { $Cache.CimByName[$cr.Name] = $cr }
                if ($cr.DisplayName -and -not $Cache.CimByDisp.ContainsKey($cr.DisplayName)) { $Cache.CimByDisp[$cr.DisplayName] = $cr }
            }
        }
        catch { }
        $Cache.CimLoaded = $true
    }
    if ($Cache.CimByName.ContainsKey($Name)) { return $Cache.CimByName[$Name] }
    if ($Cache.CimByDisp.ContainsKey($Name)) { return $Cache.CimByDisp[$Name] }
    return $null
}

function Update-GuardFwCacheEntry {
    param(
        [Parameter(Mandatory = $true)]$Cache,
        [Parameter(Mandatory = $true)][string]$DisplayName,
        [switch]$Removed
    )

    if (-not $Cache) { return }
    if ($Removed) {
        if ($Cache.ComRules.ContainsKey($DisplayName)) { $Cache.ComRules.Remove($DisplayName) }
        if ($Cache.CimByName.ContainsKey($DisplayName)) { $Cache.CimByName.Remove($DisplayName) }
        if ($Cache.CimByDisp.ContainsKey($DisplayName)) { $Cache.CimByDisp.Remove($DisplayName) }
        return
    }
    if ($Cache.ComReady -and $Cache.FwPolicy) {
        try {
            $fresh = $Cache.FwPolicy.Rules.Item($DisplayName)
            if ($fresh) { $Cache.ComRules[$DisplayName] = $fresh }
        }
        catch { }
    }
}

function Test-GuardFwComRuleMatch {
    param(
        $ComRule,
        [bool]$Enabled = $true,
        [int]$Action = 1,
        [int]$Direction = 2,
        [int]$Protocol = 256,
        [AllowNull()][string]$Program = $null,
        [AllowNull()][object]$RemoteAddress = $null,
        [AllowNull()][object]$LocalAddress = $null,
        [AllowNull()][object]$RemotePort = $null,
        [AllowNull()][string[]]$InterfaceAlias = $null
    )

    if (-not $ComRule) { return $false }
    try {
        if ([bool]$ComRule.Enabled -ne $Enabled) { return $false }
        if ([int]$ComRule.Action -ne $Action) { return $false }
        if ([int]$ComRule.Direction -ne $Direction) { return $false }
        if ([int]$ComRule.Protocol -ne $Protocol) { return $false }
        if (([int]$ComRule.Profiles -band 7) -ne 7) { return $false }

        if ($null -ne $Program) {
            $curProg = if ($ComRule.ApplicationName) { [string]$ComRule.ApplicationName } else { '' }
            $wantProg = [string]$Program
            if (-not [string]::Equals($curProg.Trim(), $wantProg.Trim(), [System.StringComparison]::OrdinalIgnoreCase)) {
                return $false
            }
        }

        if ($null -ne $RemoteAddress) {
            $curRa = @(ConvertTo-GuardNormalizedAddrSet -Values $ComRule.RemoteAddresses)
            $wantRa = @(ConvertTo-GuardNormalizedAddrSet -Values $RemoteAddress)
            if (($curRa -join ',') -ne ($wantRa -join ',')) { return $false }
        }

        if ($null -ne $LocalAddress) {
            $curLa = @(ConvertTo-GuardNormalizedAddrSet -Values $ComRule.LocalAddresses)
            $wantLa = @(ConvertTo-GuardNormalizedAddrSet -Values $LocalAddress)
            if (($curLa -join ',') -ne ($wantLa -join ',')) { return $false }
        }

        if ($null -ne $RemotePort) {
            $curRp = @(ConvertTo-GuardNormalizedPortSet -Values $ComRule.RemotePorts)
            $wantRp = @(ConvertTo-GuardNormalizedPortSet -Values $RemotePort)
            if (($curRp -join ',') -ne ($wantRp -join ',')) { return $false }
        }

        if ($null -ne $InterfaceAlias) {
            $wantIf = @($InterfaceAlias | Where-Object { $_ -and ($_ -ine 'Any') } | Sort-Object -Unique)
            $curIfRaw = @()
            try { if ($null -ne $ComRule.Interfaces) { $curIfRaw = @($ComRule.Interfaces) } } catch { }
            $curIf = @($curIfRaw | Where-Object { $_ -and ([string]$_ -ine 'Any') } | ForEach-Object { [string]$_ } | Sort-Object -Unique)
            if ($wantIf.Count -ne $curIf.Count) { return $false }
            for ($i = 0; $i -lt $wantIf.Count; $i++) {
                if (-not [string]::Equals($wantIf[$i], $curIf[$i], [System.StringComparison]::OrdinalIgnoreCase)) {
                    return $false
                }
            }
        }

        return $true
    }
    catch {
        return $false
    }
}
