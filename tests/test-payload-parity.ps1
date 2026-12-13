$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem

$repo = Split-Path -Parent $PSScriptRoot
$zipPath = Join-Path $repo 'gui\obj\payload.zip'
$distZip = Join-Path $repo 'dist\AI-Net-Guard-portable.zip'
$distExe = Join-Path $repo 'dist\AI-Net-Guard.exe'
$distSha = Join-Path $repo 'dist\AI-Net-Guard.exe.sha256'
$rescueSrc = Join-Path $repo 'Emergency-Rescue.bat'

$fail = 0
$checked = 0

function Get-FileHashHex([string]$Path) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return [System.BitConverter]::ToString($sha.ComputeHash([System.IO.File]::ReadAllBytes($Path))).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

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

$repoScripts = @(Get-ChildItem -Path (Join-Path $repo 'scripts') -File)
$repoNames = @($repoScripts | ForEach-Object { $_.Name })

# 1. Verify embedded payload.zip matches scripts/* and does NOT embed AI-Net-Guard.exe recursively
$zip = [System.IO.Compression.ZipFile]::OpenRead($zipPath)
try {
    if ($zip.GetEntry('AI-Net-Guard.exe')) {
        Write-Host 'UNEXPECTED AI-Net-Guard.exe inside embedded payload.zip' -ForegroundColor Red
        $fail++
    }
    foreach ($f in $repoScripts) {
        $entry = 'scripts/' + $f.Name
        $packed = Get-EntryHash -zip $zip -entryName $entry
        if (-not $packed) {
            Write-Host ('MISSING in payload: ' + $entry) -ForegroundColor Red; $fail++; continue
        }
        $src = Get-FileHashHex -Path $f.FullName
        $checked++
        if ($src -ne $packed) { Write-Host ('DIFFERS in payload: ' + $entry) -ForegroundColor Red; $fail++ }
    }
    $names = @($zip.Entries | Where-Object { $_.FullName -like 'scripts/*' } | ForEach-Object { Split-Path -Leaf $_.FullName })
    $extra = @($names | Where-Object { $repoNames -notcontains $_ })
    if ($extra.Count -gt 0) { Write-Host ('EXTRA in payload: ' + ($extra -join ', ')) -ForegroundColor Red; $fail++ }
}
finally { $zip.Dispose() }

# 2. Verify dist\AI-Net-Guard-portable.zip bundles EXE + SHA-256 + Emergency-Rescue.bat + every scripts/* asset
if (-not (Test-Path -LiteralPath $distZip)) {
    Write-Host 'dist portable zip missing' -ForegroundColor Red; $fail++
}
else {
    $pZip = [System.IO.Compression.ZipFile]::OpenRead($distZip)
    try {
        foreach ($reqAsset in @(
            @{ Entry = 'AI-Net-Guard.exe'; Src = $distExe },
            @{ Entry = 'AI-Net-Guard.exe.sha256'; Src = $distSha },
            @{ Entry = 'Emergency-Rescue.bat'; Src = $rescueSrc }
        )) {
            $packedH = Get-EntryHash -zip $pZip -entryName $reqAsset.Entry
            if (-not $packedH) {
                Write-Host ('MISSING in portable zip: ' + $reqAsset.Entry) -ForegroundColor Red; $fail++; continue
            }
            if (Test-Path -LiteralPath $reqAsset.Src) {
                $srcH = Get-FileHashHex -Path $reqAsset.Src
                if ($srcH -ne $packedH) {
                    Write-Host ('DIFFERS in portable zip: ' + $reqAsset.Entry) -ForegroundColor Red; $fail++
                }
            }
            $checked++
        }
        foreach ($f in $repoScripts) {
            $entry = 'scripts/' + $f.Name
            $packed = Get-EntryHash -zip $pZip -entryName $entry
            if (-not $packed) {
                Write-Host ('MISSING in portable zip: ' + $entry) -ForegroundColor Red; $fail++; continue
            }
            $src = Get-FileHashHex -Path $f.FullName
            $checked++
            if ($src -ne $packed) { Write-Host ('DIFFERS in portable zip: ' + $entry) -ForegroundColor Red; $fail++ }
        }
        $pNames = @($pZip.Entries | Where-Object { $_.FullName -like 'scripts/*' } | ForEach-Object { Split-Path -Leaf $_.FullName })
        $pExtra = @($pNames | Where-Object { $repoNames -notcontains $_ })
        if ($pExtra.Count -gt 0) { Write-Host ('EXTRA in portable zip: ' + ($pExtra -join ', ')) -ForegroundColor Red; $fail++ }
    }
    finally { $pZip.Dispose() }
}

Write-Host ('packaged-vs-repo: ' + $checked + ' entries compared across payload.zip & portable.zip, failures=' + $fail)
if ($fail -gt 0) { exit 1 }
exit 0
