$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem

$repo = Split-Path -Parent $PSScriptRoot
$zipPath = Join-Path $repo 'gui\obj\payload.zip'
$distZip = Join-Path $repo 'dist\AI-Net-Guard-portable.zip'

$fail = 0
$checked = 0

function Get-EntryHash([System.IO.Compression.ZipArchive]$zip, [string]$entryName) {
    $e = $zip.GetEntry($entryName)
    if (-not $e) { return $null }
    $s = $e.Open()
    try {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { return [System.BitConverter]::ToString($sha.ComputeHash($s)).Replace('-', '').ToLowerInvariant() }
        finally { $sha.Dispose() }
    }
    finally { $s.Dispose() }
}

$zip = [System.IO.Compression.ZipFile]::OpenRead($zipPath)
try {
    $repoScripts = @(Get-ChildItem -Path (Join-Path $repo 'scripts') -File)
    foreach ($f in $repoScripts) {
        $entry = 'scripts/' + $f.Name
        $packed = Get-EntryHash -zip $zip -entryName $entry
        if (-not $packed) {
            Write-Host ('MISSING in payload: ' + $entry) -ForegroundColor Red; $fail++; continue
        }
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { $src = [System.BitConverter]::ToString($sha.ComputeHash([System.IO.File]::ReadAllBytes($f.FullName))).Replace('-', '').ToLowerInvariant() }
        finally { $sha.Dispose() }
        $checked++
        if ($src -ne $packed) { Write-Host ('DIFFERS: ' + $entry) -ForegroundColor Red; $fail++ }
    }
    $names = @($zip.Entries | Where-Object { $_.FullName -like 'scripts/*' } | ForEach-Object { Split-Path -Leaf $_.FullName })
    $repoNames = @($repoScripts | ForEach-Object { $_.Name })
    $extra = @($names | Where-Object { $repoNames -notcontains $_ })
    if ($extra.Count -gt 0) { Write-Host ('EXTRA in payload: ' + ($extra -join ', ')) -ForegroundColor Red; $fail++ }
}
finally { $zip.Dispose() }

if (-not (Test-Path -LiteralPath $distZip)) { Write-Host 'dist portable zip missing' -ForegroundColor Red; $fail++ }
else {
    $sha2 = [System.Security.Cryptography.SHA256]::Create()
    try {
        $a = [System.BitConverter]::ToString($sha2.ComputeHash([System.IO.File]::ReadAllBytes($zipPath))).Replace('-', '').ToLowerInvariant()
        $b = [System.BitConverter]::ToString($sha2.ComputeHash([System.IO.File]::ReadAllBytes($distZip))).Replace('-', '').ToLowerInvariant()
    }
    finally { $sha2.Dispose() }
    if ($a -ne $b) { Write-Host 'dist\AI-Net-Guard-portable.zip differs from gui\obj\payload.zip' -ForegroundColor Red; $fail++ }
}

Write-Host ('packaged-vs-repo: ' + $checked + ' scripts compared, failures=' + $fail)
if ($fail -gt 0) { exit 1 }
