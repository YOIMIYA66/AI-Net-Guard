# AI-Net-Guard - browser policy regression test.
#
# Runs every Chrome/Edge policy operation against a throwaway HKCU sandbox key, so the
# production HKLM\SOFTWARE\Policies\Google\Chrome and ...\Microsoft\Edge values are never
# read or written by this test.
#
# Covers: correct policy names, idempotency, repeated deployment, legacy self-heal,
# the four backup provenance states, schema-v2 restore, pre-v5.9.11 backup migration,
# non-destruction of historical backups, and read-only conflict detection.

$ErrorActionPreference = 'Stop'

$repo = Split-Path -Parent $PSScriptRoot
$libPath = Join-Path $repo 'scripts\lib-browser-policy.ps1'
if (-not (Test-Path -LiteralPath $libPath)) { throw ('lib-browser-policy.ps1 not found: ' + $libPath) }
. $libPath

$sandboxRoot = 'HKCU:\Software\AI-Net-Guard-SelfTest'
$tempRoot = Join-Path $env:TEMP ('ai-guard-bp-test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null

# Point every library function at the sandbox. Nothing below can reach the real policies.
$GuardBrowserPolicy.ChromeKey     = Join-Path $sandboxRoot 'Chrome'
$GuardBrowserPolicy.EdgeKey       = Join-Path $sandboxRoot 'Edge'
$GuardBrowserPolicy.ChromeUserKey = Join-Path $sandboxRoot 'ChromeUser'
$GuardBrowserPolicy.EdgeUserKey   = Join-Path $sandboxRoot 'EdgeUser'

$script:pass = 0
$script:fail = 0

function Assert-True([bool]$Cond, [string]$Name, [string]$Detail = '') {
    if ($Cond) { $script:pass++; Write-Host ('  PASS  ' + $Name) -ForegroundColor Green }
    else { $script:fail++; Write-Host ('  FAIL  ' + $Name + '  ' + $Detail) -ForegroundColor Red }
}

function Reset-Sandbox {
    if (Test-Path -LiteralPath $sandboxRoot) { Remove-Item -LiteralPath $sandboxRoot -Recurse -Force }
    foreach ($k in @($GuardBrowserPolicy.ChromeKey, $GuardBrowserPolicy.EdgeKey, $GuardBrowserPolicy.ChromeUserKey, $GuardBrowserPolicy.EdgeUserKey)) {
        New-Item -Path $k -Force | Out-Null
    }
    Get-ChildItem -Path (Join-Path $tempRoot 'backup') -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
}

Write-Host 'browser policy regression test' -ForegroundColor Cyan

# ---------------------------------------------------------------- 1. names
Reset-Sandbox
Assert-True ($GuardBrowserPolicy.ChromeWebRtcName -eq 'WebRtcIPHandling') 'Chrome policy name is WebRtcIPHandling' $GuardBrowserPolicy.ChromeWebRtcName
Assert-True ($GuardBrowserPolicy.EdgeWebRtcName -eq 'WebRtcLocalhostIpHandling') 'Edge policy name is WebRtcLocalhostIpHandling' $GuardBrowserPolicy.EdgeWebRtcName
Assert-True ($GuardBrowserPolicy.WebRtcValue -eq 'disable_non_proxied_udp') 'value is disable_non_proxied_udp' $GuardBrowserPolicy.WebRtcValue
Assert-True ($GuardBrowserPolicy.ChromeWebRtcName -ne $GuardBrowserPolicy.LegacyWebRtcName) 'legacy name is tracked separately from the live names'

# ---------------------------------------------------------------- 2. no script re-hardcodes the names
$hardcoded = @()
foreach ($f in @(Get-ChildItem -Path (Join-Path $repo 'scripts') -Filter '*.ps1' -File)) {
    if ($f.Name -eq 'lib-browser-policy.ps1') { continue }
    $text = [System.IO.File]::ReadAllText($f.FullName)
    foreach ($lit in @("'WebRtcIPHandling'", "'WebRtcLocalhostIpHandling'", "'WebRtcIPHandlingPolicy'", "'disable_non_proxied_udp'")) {
        if ($text.Contains($lit)) { $hardcoded += ($f.Name + ':' + $lit) }
    }
}
Assert-True ($hardcoded.Count -eq 0) 'no script hardcodes the browser policy names or value' ($hardcoded -join ', ')

# ---------------------------------------------------------------- 3. apply + idempotency
Reset-Sandbox
$first = @(Set-GuardBrowserWebRtcPolicy -Root $tempRoot)
Assert-True ($first.Count -eq 2) 'first apply writes both policies' ($first -join ',')
Assert-True ([string](Get-GuardBrowserPolicyValue -Key $GuardBrowserPolicy.ChromeKey -Name 'WebRtcIPHandling').Value -eq 'disable_non_proxied_udp') 'Chrome WebRtcIPHandling written'
Assert-True ([string](Get-GuardBrowserPolicyValue -Key $GuardBrowserPolicy.EdgeKey -Name 'WebRtcLocalhostIpHandling').Value -eq 'disable_non_proxied_udp') 'Edge WebRtcLocalhostIpHandling written'
Assert-True ($null -eq (Get-GuardBrowserPolicyValue -Key $GuardBrowserPolicy.ChromeKey -Name $GuardBrowserPolicy.LegacyWebRtcName)) 'no legacy name written to Chrome'
Assert-True ($null -eq (Get-GuardBrowserPolicyValue -Key $GuardBrowserPolicy.EdgeKey -Name $GuardBrowserPolicy.LegacyWebRtcName)) 'no legacy name written to Edge'

$second = @(Set-GuardBrowserWebRtcPolicy -Root $tempRoot)
Assert-True ($second.Count -eq 0) 'second apply is a no-op (idempotent)' ($second -join ',')

# ---------------------------------------------------------------- 4. legacy self-heal (old-version upgrade)
Reset-Sandbox
New-ItemProperty -Path $GuardBrowserPolicy.ChromeKey -Name $GuardBrowserPolicy.LegacyWebRtcName -Value 'disable_non_proxied_udp' -PropertyType String -Force | Out-Null
New-ItemProperty -Path $GuardBrowserPolicy.EdgeKey -Name $GuardBrowserPolicy.LegacyWebRtcName -Value 'disable_non_proxied_udp' -PropertyType String -Force | Out-Null
$heal = @(Set-GuardBrowserWebRtcPolicy -Root $tempRoot)
Assert-True ($null -eq (Get-GuardBrowserPolicyValue -Key $GuardBrowserPolicy.ChromeKey -Name $GuardBrowserPolicy.LegacyWebRtcName)) 'upgrade removes the unknown Chrome legacy value'
Assert-True ($null -eq (Get-GuardBrowserPolicyValue -Key $GuardBrowserPolicy.EdgeKey -Name $GuardBrowserPolicy.LegacyWebRtcName)) 'upgrade removes the unknown Edge legacy value'
Assert-True (@($heal | Where-Object { $_ -like '*removed-unknown*' }).Count -eq 2) 'upgrade reports both legacy removals' ($heal -join ',')

# ---------------------------------------------------------------- 5. provenance: four states
Reset-Sandbox
$p1 = Get-GuardBrowserPolicyProvenance -Key $GuardBrowserPolicy.ChromeKey -Name 'WebRtcIPHandling' -StateEntries @()
Assert-True ($p1.State -eq 'FieldMissing') 'absent value is FieldMissing' $p1.State

New-ItemProperty -Path $GuardBrowserPolicy.ChromeKey -Name 'WebRtcIPHandling' -Value '' -PropertyType String -Force | Out-Null
$p2 = Get-GuardBrowserPolicyProvenance -Key $GuardBrowserPolicy.ChromeKey -Name 'WebRtcIPHandling' -StateEntries @()
Assert-True ($p2.State -eq 'Empty') 'empty value is Empty, not FieldMissing' $p2.State

New-ItemProperty -Path $GuardBrowserPolicy.ChromeKey -Name 'WebRtcIPHandling' -Value 'default_public_interface_only' -PropertyType String -Force | Out-Null
$p3 = Get-GuardBrowserPolicyProvenance -Key $GuardBrowserPolicy.ChromeKey -Name 'WebRtcIPHandling' -StateEntries @()
Assert-True ($p3.State -eq 'UserSet') 'unattributed value is UserSet' $p3.State

$p4 = Get-GuardBrowserPolicyProvenance -Key $GuardBrowserPolicy.ChromeKey -Name 'WebRtcIPHandling' -StateEntries @(
    [pscustomobject]@{ Key = $GuardBrowserPolicy.ChromeKey; Name = 'WebRtcIPHandling'; Value = 'default_public_interface_only' }
)
Assert-True ($p4.State -eq 'ProjectCreated') 'value matching the project state record is ProjectCreated' $p4.State

# ---------------------------------------------------------------- 6. schema-v2 backup restore
Reset-Sandbox
# Apply through the library so the project state record exists, then let a user override
# Chrome afterwards: the override must be attributed to the user, not to the project.
Set-GuardBrowserWebRtcPolicy -Root $tempRoot | Out-Null
New-ItemProperty -Path $GuardBrowserPolicy.ChromeKey -Name 'WebRtcIPHandling' -Value 'default_public_interface_only' -PropertyType String -Force | Out-Null
$entries = New-GuardBrowserPolicyBackupEntries -Root $tempRoot
$chromeEntry = @($entries | Where-Object { $_.Browser -eq 'Chrome' })[0]
$edgeEntry = @($entries | Where-Object { $_.Browser -eq 'Edge' })[0]
Assert-True ($chromeEntry.State -eq 'UserSet') 'a value changed after the project wrote it is UserSet' $chromeEntry.State
Assert-True ($edgeEntry.State -eq 'ProjectCreated') 'an untouched project value is ProjectCreated' $edgeEntry.State

$backupV2 = [pscustomobject]@{ SchemaVersion = 2; BrowserPolicy = $entries }
$planV2 = ConvertTo-GuardBrowserPolicyPlan -BackupObject $backupV2
$chromePlan = @($planV2.Plan | Where-Object { $_.Name -eq 'WebRtcIPHandling' })[0]
$edgePlan = @($planV2.Plan | Where-Object { $_.Name -eq 'WebRtcLocalhostIpHandling' })[0]
Assert-True ($chromePlan.RestoreAction -eq 'Restore') 'schema-v2 UserSet entry plans a restore' $chromePlan.RestoreAction
Assert-True ($edgePlan.RestoreAction -eq 'Remove') 'schema-v2 ProjectCreated entry plans a removal' $edgePlan.RestoreAction

$rb = Remove-GuardBrowserWebRtcPolicy -Root $tempRoot -BackupObject $backupV2
Assert-True ([string](Get-GuardBrowserPolicyValue -Key $GuardBrowserPolicy.ChromeKey -Name 'WebRtcIPHandling').Value -eq 'default_public_interface_only') 'restore puts back the user value'
Assert-True ($null -eq (Get-GuardBrowserPolicyValue -Key $GuardBrowserPolicy.EdgeKey -Name 'WebRtcLocalhostIpHandling')) 'project-created value is removed'

# ---------------------------------------------------------------- 7. pre-v5.9.11 backup migration
Reset-Sandbox
New-ItemProperty -Path $GuardBrowserPolicy.ChromeKey -Name $GuardBrowserPolicy.LegacyWebRtcName -Value 'disable_non_proxied_udp' -PropertyType String -Force | Out-Null
New-ItemProperty -Path $GuardBrowserPolicy.EdgeKey -Name $GuardBrowserPolicy.LegacyWebRtcName -Value 'disable_non_proxied_udp' -PropertyType String -Force | Out-Null
New-ItemProperty -Path $GuardBrowserPolicy.EdgeKey -Name 'WebRtcLocalhostIpHandling' -Value 'disable_non_proxied_udp' -PropertyType String -Force | Out-Null

$legacyBackup = [pscustomobject]@{
    Version            = '5.7'
    ChromeWebRtcPolicy = 'disable_non_proxied_udp'
    EdgeWebRtcPolicy   = 'disable_non_proxied_udp'
    EdgeWebRtcLocalhost = 'default_public_interface_only'
    ChromeDohMode      = $null
    EdgeDohMode        = $null
}
$before = ($legacyBackup | ConvertTo-Json -Depth 6)
$planLegacy = ConvertTo-GuardBrowserPolicyPlan -BackupObject $legacyBackup
$chromeLegacyPlan = @($planLegacy.Plan | Where-Object { $_.Name -eq 'WebRtcIPHandling' })[0]
$edgeLegacyPlan = @($planLegacy.Plan | Where-Object { $_.Name -eq 'WebRtcLocalhostIpHandling' })[0]
Assert-True ($chromeLegacyPlan.State -eq 'FieldMissing') 'legacy backup reports Chrome WebRtcIPHandling as FieldMissing' $chromeLegacyPlan.State
Assert-True ($edgeLegacyPlan.State -eq 'UserSet') 'legacy backup with a non-empty Edge value reports UserSet' $edgeLegacyPlan.State
Assert-True (@($planLegacy.LegacyIgnored).Count -eq 2) 'both legacy backup fields are recognised and ignored' (@($planLegacy.LegacyIgnored).Count)

$rbLegacy = Remove-GuardBrowserWebRtcPolicy -Root $tempRoot -BackupObject $legacyBackup
Assert-True ($null -eq (Get-GuardBrowserPolicyValue -Key $GuardBrowserPolicy.ChromeKey -Name $GuardBrowserPolicy.LegacyWebRtcName)) 'legacy backup never resurrects the unknown Chrome name'
Assert-True ($null -eq (Get-GuardBrowserPolicyValue -Key $GuardBrowserPolicy.EdgeKey -Name $GuardBrowserPolicy.LegacyWebRtcName)) 'legacy backup never resurrects the unknown Edge name'
Assert-True ([string](Get-GuardBrowserPolicyValue -Key $GuardBrowserPolicy.EdgeKey -Name 'WebRtcLocalhostIpHandling').Value -eq 'default_public_interface_only') 'legacy backup restores the recorded Edge value'
Assert-True ($null -eq (Get-GuardBrowserPolicyValue -Key $GuardBrowserPolicy.ChromeKey -Name 'WebRtcIPHandling')) 'legacy backup removes Chrome WebRtcIPHandling it never recorded'
$after = ($legacyBackup | ConvertTo-Json -Depth 6)
Assert-True ($before -eq $after) 'the historical backup object is not mutated'

# missing-field variant
$legacyMissing = [pscustomobject]@{ Version = '5.7'; ChromeWebRtcPolicy = $null; EdgeWebRtcPolicy = $null }
$planMissing = ConvertTo-GuardBrowserPolicyPlan -BackupObject $legacyMissing
$edgeMissing = @($planMissing.Plan | Where-Object { $_.Name -eq 'WebRtcLocalhostIpHandling' })[0]
Assert-True ($edgeMissing.State -eq 'FieldMissing') 'absent legacy field is FieldMissing' $edgeMissing.State
Assert-True ($edgeMissing.RestoreAction -eq 'Remove') 'absent legacy field plans a removal' $edgeMissing.RestoreAction

$legacyEmpty = [pscustomobject]@{ Version = '5.7'; EdgeWebRtcLocalhost = '' }
$planEmpty = ConvertTo-GuardBrowserPolicyPlan -BackupObject $legacyEmpty
$edgeEmpty = @($planEmpty.Plan | Where-Object { $_.Name -eq 'WebRtcLocalhostIpHandling' })[0]
Assert-True ($edgeEmpty.State -eq 'Empty') 'empty legacy field is Empty' $edgeEmpty.State

# ---------------------------------------------------------------- 8. snapshot before removal
Reset-Sandbox
New-ItemProperty -Path $GuardBrowserPolicy.ChromeKey -Name 'WebRtcIPHandling' -Value 'disable_non_proxied_udp' -PropertyType String -Force | Out-Null
Remove-GuardBrowserWebRtcPolicy -Root $tempRoot -BackupObject $null | Out-Null
$snap = @(Get-ChildItem -Path (Join-Path $tempRoot 'backup') -Filter 'browser-policy-*.json' -ErrorAction SilentlyContinue)
Assert-True ($snap.Count -ge 1) 'a registry snapshot is written before removal' $snap.Count
$snapDoc = Get-Content -LiteralPath $snap[0].FullName -Raw -Encoding UTF8 | ConvertFrom-Json
Assert-True (@($snapDoc.Values | Where-Object { $_.Name -eq 'WebRtcIPHandling' }).Count -eq 1) 'snapshot preserves the pre-removal value'

# ---------------------------------------------------------------- 9. repeated deployment
Reset-Sandbox
Set-GuardBrowserWebRtcPolicy -Root $tempRoot | Out-Null
Remove-GuardBrowserWebRtcPolicy -Root $tempRoot -BackupObject $null | Out-Null
$again = @(Set-GuardBrowserWebRtcPolicy -Root $tempRoot)
Assert-True ($again.Count -eq 2) 're-deploy after a removal writes both policies again' ($again -join ',')
Assert-True ([string](Get-GuardBrowserPolicyValue -Key $GuardBrowserPolicy.ChromeKey -Name 'WebRtcIPHandling').Value -eq 'disable_non_proxied_udp') 're-deploy leaves Chrome configured'

# ---------------------------------------------------------------- 10. read-only conflict detection
Reset-Sandbox
New-ItemProperty -Path $GuardBrowserPolicy.ChromeKey -Name 'WebRtcIPHandlingUrl' -Value '[{"url":"https://example.com","handling":"default"}]' -PropertyType String -Force | Out-Null
$subKey = Join-Path $GuardBrowserPolicy.EdgeUserKey 'WebRtcLocalIpsAllowedUrls'
New-Item -Path $subKey -Force | Out-Null
New-ItemProperty -Path $subKey -Name '1' -Value 'https://intranet.example.com' -PropertyType String -Force | Out-Null

$conflicts = @(Get-GuardBrowserPolicyConflict)
Assert-True (@($conflicts | Where-Object { $_.Name -eq 'WebRtcIPHandlingUrl' }).Count -eq 1) 'WebRtcIPHandlingUrl is detected'
Assert-True (@($conflicts | Where-Object { $_.Name -eq 'WebRtcLocalIpsAllowedUrls' }).Count -eq 1) 'WebRtcLocalIpsAllowedUrls is detected'
Assert-True ([string](Get-GuardBrowserPolicyValue -Key $GuardBrowserPolicy.ChromeKey -Name 'WebRtcIPHandlingUrl').Value -like '*example.com*') 'detection did not modify WebRtcIPHandlingUrl'
Assert-True ((Get-Item -LiteralPath $subKey).GetValueNames().Count -eq 1) 'detection did not modify WebRtcLocalIpsAllowedUrls'

# ---------------------------------------------------------------- 11. status must not claim Edge protection when not applicable
Reset-Sandbox
Set-GuardBrowserWebRtcPolicy -Root $tempRoot | Out-Null
$status = Get-GuardBrowserWebRtcStatus -Root $tempRoot
$chromeRow = @($status.Rows | Where-Object { $_.Browser -eq 'Chrome' })[0]
$edgeRow = @($status.Rows | Where-Object { $_.Browser -eq 'Edge' })[0]
Assert-True ($chromeRow.BrowserEffective -eq 'Unverified') 'Chrome effectiveness is reported as unverified, not assumed'
Assert-True ($edgeRow.BrowserEffective -in @('Unverified', 'NotApplied')) 'Edge effectiveness is never reported as verified'
Assert-True ($edgeRow.Applicability -in @('Applies', 'NotApplicableForMsaProfile', 'Unknown')) 'Edge applicability is classified' $edgeRow.Applicability

# ---------------------------------------------------------------- cleanup
if (Test-Path -LiteralPath $sandboxRoot) { Remove-Item -LiteralPath $sandboxRoot -Recurse -Force }
Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue

Write-Host ''
Write-Host ('browser policy regression: ' + $script:pass + ' passed, ' + $script:fail + ' failed') -ForegroundColor $(if ($script:fail -eq 0) { 'Green' } else { 'Red' })
if ($script:fail -gt 0) { exit 1 }
