$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$files = @()
$files += @(Get-ChildItem -Path (Join-Path $repo 'scripts') -Filter '*.ps1' -File)
$files += @(Get-ChildItem -Path (Join-Path $repo 'tests') -Filter '*.ps1' -File -ErrorAction SilentlyContinue)
$files += @(Get-ChildItem -Path $repo -Filter '*.ps1' -File)
$files = @($files | Sort-Object FullName -Unique)
$bad = 0
foreach ($f in $files) {
    $bytes = [System.IO.File]::ReadAllBytes($f.FullName)
    $non = @($bytes | Where-Object { $_ -gt 127 })
    $tok = $null; $errs = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tok, [ref]$errs)
    if ($non.Count -gt 0 -or $errs.Count -gt 0) {
        $bad++
        Write-Host ("FAIL " + $f.Name + " nonascii=" + $non.Count + " parseErrors=" + $errs.Count) -ForegroundColor Red
        foreach ($e in @($errs | Select-Object -First 3)) { Write-Host ("      " + $e.Message + " @line " + $e.Extent.StartLineNumber) }
    }
}
Write-Host ("checked " + $files.Count + " scripts, failures=" + $bad)
if ($bad -gt 0) { exit 1 }
