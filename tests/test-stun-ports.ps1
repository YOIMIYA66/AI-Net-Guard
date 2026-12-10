<#
.SYNOPSIS
    AI-Net-Guard regression gate: the STUN/TURN port set has exactly one definition.

.DESCRIPTION
    The twelve-port STUN/TURN list used to be copy-pasted into seven places:
    02-killswitch, 07-mode (twice), 14-apply-policy, 15-webrtc-browser-shield (twice),
    18-route-stun-guard and verify-leak-test. Each copy is a chance for the firewall
    rule and the routing rule to drift apart while both report healthy, and the drift
    is invisible: the acceptance test would blame the config, not the code.

    The list now lives ONLY in scripts\lib-stun-guard.ps1, and every consumer reads it
    from there. This test makes sure it stays that way:

      1. the lib defines exactly the twelve canonical ports;
      2. all three getters (int[], string[], '3478,3479,...') agree;
      3. no executable (non-comment) line in any other script under scripts\ contains
         the first two ports back to back - the signature of a local copy;
      4. every consumer that calls a lib getter also dot-sources the lib;
      5. rollback clears the B1 verdict cache;
      6. a rule narrowed by inboundTag AND process is reported as 'restricted' (a scoped
         caveat), never as a full 'matches' shadow;
      7. the B1 verdict cache is UTF-8 without BOM on BOTH read and write;
      8. the uninstaller tells the operator to restore the core routing table;
      9. the regression suite actually checks B1 and the GUI no longer hard-codes a
         check count that goes stale the moment a new check is added;
     10. a skipped regression check is counted as SKIP, never as a PASS;
     11. a protocol-scoped preceding rule is a caveat, never a false SHADOWED;
     12. an ip rule narrowed by process / protocol is a caveat, while ip alone is still
         a full shadow (the ip branch must not return before the narrowing loop);
     13. an attrs-scoped rule agrees with StunNarrowingKeys and is a caveat;
     14. the GUI captures SKIP=n, shows a warning tone for skipped checks, and never
         claims an absolute zero-leak clean bill of health;
     15. sing-box route.rules schema B1 detection (udp+tcp pair, combined rule, ip_cidr shadow, inbound/process narrowing);
     16. /32 host route persistence prevention (ActiveStore only, no configTest*.json scanning, node-routes.meta rollback cleanup, UTF-8 no-BOM rollback log);
     17. IPv6 physical-NIC explicit block (AI-Guard-Block-Foreign-Physical-IPv6 with 2000::/3, authorized in 07-mode);
     18. 14-apply-policy.ps1 has no misplaced DiagTrack block and removes/disables 15-webrtc-browser-shield rules when BlockWebRtcLeak is off;
     19. 07-mode.ps1 -Status distinguishes non-elevated ReadOnlyStatusMode for SYSTEM tasks.

    Exit code 0 when every assertion passes, 1 otherwise. Run by gui\build.ps1 so a
    local copy can never reach a release.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File tests\test-stun-ports.ps1

.NOTES
    Pure ASCII. No network, no firewall, no filesystem writes.
#>

[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot

. (Join-Path $repo 'scripts\lib-stun-guard.ps1')
. (Join-Path $repo 'scripts\lib-guard-common.ps1')

$script:fail = 0
function Assert-True([string]$Name, [bool]$Ok, [string]$Why = '') {
    if ($Ok) {
        Write-Host ('  [PASS] ' + $Name) -ForegroundColor Green
    }
    else {
        $detail = if ($Why) { ' - ' + $Why } else { '' }
        Write-Host ('  [FAIL] ' + $Name + $detail) -ForegroundColor Red
        $script:fail++
    }
}

Write-Host '=== STUN/TURN port-set regression gate ===' -ForegroundColor Cyan

# ---------------------------------------------------------------- 1. the canonical set
$expected = @(3478, 3479, 5349, 5350, 19302, 19303, 19304, 19305, 19306, 19307, 19308, 19309)
$got = @(Get-StunGuardPorts)
Assert-True 'lib defines exactly the twelve canonical ports' `
    (($got.Count -eq 12) -and (@($got | Where-Object { $expected -contains $_ }).Count -eq 12)) `
    ('got ' + ($got -join ','))

# ---------------------------------------------------------------- 2. the getters agree
$spec = Get-StunGuardPortSpec
Assert-True 'port-spec getter round-trips to the same twelve ports' `
    (@($spec.Split(',') | Where-Object { $_ }).Count -eq 12 -and $spec -eq ($expected -join ',')) `
    ('spec is "' + $spec + '"')
$strs = @(Get-StunGuardPortStrings)
Assert-True 'string getter is the string form of the same set' `
    (($strs.Count -eq 12) -and (($strs -join ',') -eq ($expected -join ','))) `
    ('got ' + ($strs -join ','))

# ---------------------------------------------------------------- 3. no local copy survives
# The first two ports adjacent is the fingerprint of a copy: nobody builds a STUN rule
# from 3478 alone. Comment lines are excluded, prose is allowed to mention the ports.
$badCopies = @()
foreach ($f in @(Get-ChildItem -LiteralPath (Join-Path $repo 'scripts') -Filter '*.ps1' -File)) {
    if ($f.Name -eq 'lib-stun-guard.ps1') { continue }
    foreach ($ln in @(Get-Content -LiteralPath $f.FullName)) {
        $t = $ln.TrimStart()
        if ($t.StartsWith('#')) { continue }
        if ($ln -match "3478['`" ]*[,\s]\s*['`" ]*3479") {
            $badCopies += ($f.Name + ' : ' + $t)
            break
        }
    }
}
Assert-True 'no other script keeps a local copy of the port list' ($badCopies.Count -eq 0) ($badCopies -join ' | ')

# ---------------------------------------------------------------- 4. consumers load the lib FIRST
# Existence is not enough: a dot-source at the bottom of a file still satisfies a regex,
# while every getter call above it would run against an empty function table. Compare
# line numbers so the gate actually enforces the ordering it claims to enforce.
$consumers = @(
    '02-killswitch.ps1', '07-mode.ps1', '12-regression.ps1', '14-apply-policy.ps1',
    '15-webrtc-browser-shield.ps1', '18-route-stun-guard.ps1', 'verify-leak-test.ps1'
)
foreach ($c in $consumers) {
    $p = Join-Path (Join-Path $repo 'scripts') $c
    if (-not (Test-Path -LiteralPath $p)) {
        Assert-True ($c + ' exists') $false 'file not found'
        continue
    }
    $lines = @(Get-Content -LiteralPath $p)
    $srcLine = -1
    $getLine = -1
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $t = $lines[$i].TrimStart()
        if ($t.StartsWith('#')) { continue }
        if ($srcLine -lt 0 -and $t -match '^\.\s+\$lib(Stun|Path)\b') { $srcLine = $i }
        if ($getLine -lt 0 -and $t -match 'Get-StunGuard(PortStrings|Ports|PortSpec|Analysis)') { $getLine = $i }
    }
    Assert-True ($c + ' dot-sources the lib before its first getter call') `
        ($srcLine -ge 0 -and $getLine -ge 0 -and $srcLine -lt $getLine) `
        ('dot-source line ' + ($srcLine + 1) + ', first getter line ' + ($getLine + 1))
}

# ---------------------------------------------------------------- 5. new runtime metadata is rollback-safe
# 07-mode writes backup\b1-guard.meta as a verdict cache. A metadata file the rollback
# script does not delete survives an uninstall and can later be read back as a stale
# 'present' verdict, so the cleanup list belongs in this gate.
$rollback = Get-Content -LiteralPath (Join-Path (Join-Path $repo 'scripts') '09-rollback.ps1') -Raw
Assert-True '09-rollback.ps1 clears the B1 verdict cache' ($rollback -match "'b1-guard\.meta'")

# ---------------------------------------------------------------- 6. origin-scoped rules are caveats, not shadows
# An inboundTag matching the TUN inbound only proves the rule was NOT excluded. The old
# early 'return matches' skipped the process/user/source checks below and turned a rule
# scoped to a single process into a false SHADOWED alarm. Lock all three shapes.
$tunTags = @('tun-in', 'tun')
$scoped = [pscustomobject]@{ inboundTag = @('tun-in'); process = @('curl.exe') }
$v1 = Get-StunRuleVerdict $scoped $tunTags $expected
Assert-True 'inboundTag + process rule is restricted, not a full shadow' `
    ($v1.Kind -eq 'restricted') ('got ' + $v1.Kind + ' : ' + $v1.Why)
$plain = [pscustomobject]@{ inboundTag = @('tun-in') }
$v2 = Get-StunRuleVerdict $plain $tunTags $expected
Assert-True 'inboundTag-only rule still matches STUN traffic' `
    ($v2.Kind -eq 'matches') ('got ' + $v2.Kind + ' : ' + $v2.Why)
$otherIn = [pscustomobject]@{ inboundTag = @('socks-in') }
$v3 = Get-StunRuleVerdict $otherIn $tunTags $expected
Assert-True 'non-TUN inboundTag rule is excluded' `
    ($v3.Kind -eq 'excluded') ('got ' + $v3.Kind)

# ---------------------------------------------------------------- 7. B1 verdict cache codec
# -Encoding ASCII flattened localised Detail to '?'. Set-Content -Encoding UTF8 on PS 5.1
# writes a BOM that breaks the StartsWith(stamp) fast path forever, so the only safe form
# is the explicit no-BOM API paired with a UTF-8 read (same as lib-foreign-block.ps1).
$mode = Get-Content -LiteralPath (Join-Path (Join-Path $repo 'scripts') '07-mode.ps1') -Raw
$writeOk = $mode -match 'WriteAllText\(\$b1Meta, \$line, \(New-Object System\.Text\.UTF8Encoding\(\$false\)\)\)'
$readOk = $mode -match 'ReadAllText\(\$b1Meta, \[System\.Text\.Encoding\]::UTF8\)'
$noAscii = $mode -notmatch 'Set-Content -LiteralPath \$b1Meta'
Assert-True '07-mode B1 cache is UTF-8 without BOM on read and write' `
    ($writeOk -and $readOk -and $noAscii) `
    ('write=' + $writeOk + ' read=' + $readOk + ' noAsciiWrite=' + $noAscii)

# ---------------------------------------------------------------- 8. uninstaller closes the loop
# It cannot rewrite guiNDB.db safely (v2rayN may be up), but it must not claim a fully
# clean uninstall while the B1 rules are still live in the core routing table.
Assert-True '09-rollback.ps1 points at 18 -Restore for the core routing table' `
    ($rollback -match '18-route-stun-guard\.ps1 -Restore')

# ---------------------------------------------------------------- 9. B1 is visible in the GUI regression path
$reg = Get-Content -LiteralPath (Join-Path (Join-Path $repo 'scripts') '12-regression.ps1') -Raw
Assert-True '12-regression.ps1 checks B1 through the shared analysis' `
    (($reg -match "Check 'B1 STUN route guard") -and ($reg -match 'Get-StunGuardAnalysis'))
# Read as UTF-8 so checks against CJK UI strings compare real characters instead of
# mojibake: PowerShell 5.1 defaults to the ANSI code page for BOM-less files.
$gui = Get-Content -LiteralPath (Join-Path (Join-Path $repo 'gui') 'MainWindow.xaml.cs') -Raw -Encoding UTF8
$xaml = Get-Content -LiteralPath (Join-Path (Join-Path $repo 'gui') 'MainWindow.xaml') -Raw
$loc = Get-Content -LiteralPath (Join-Path (Join-Path (Join-Path $repo 'gui') 'Services') 'LocalizationService.cs') -Raw
$rd = Get-Content -LiteralPath (Join-Path $repo 'README.md') -Raw
$rde = Get-Content -LiteralPath (Join-Path $repo 'README_EN.md') -Raw
# The check count is dynamic (loop-generated checks), so no UI string may hard-code it.
# Cover EVERY surface that once displayed '24': code-behind, XAML, both locale
# dictionaries and both READMEs. A stale number can creep back through any one of them.
$noCount = '24/24|24-check|All 24 |Full Regression \(24\)|24\s*\u9879'
Assert-True 'GUI and docs no longer hard-code a regression check count' `
    (($gui -notmatch $noCount) -and ($xaml -notmatch $noCount) -and ($loc -notmatch $noCount) -and ($rd -notmatch $noCount) -and ($rde -notmatch $noCount))

# ---------------------------------------------------------------- 10. a SKIP is not a PASS
# 12-regression.ps1 used to count every string-returning Check as a PASS, so a B1 check
# that returned 'SKIP - core config not generated' still produced a green [PASS] line and
# a FAIL=0 banner. It must now keep a separate SKIP counter and print [SKIP] instead.
Assert-True '12-regression.ps1 counts SKIP separately instead of as a PASS' `
    (($reg -match '\$script:skip\+\+') -and ($reg -match "StartsWith\('SKIP'\)") -and ($reg -match '\[SKIP\]')) `
    'SKIP counter / opt-out branch / grey [SKIP] line must all be present'

# ---------------------------------------------------------------- 11. protocol is a caveat, not a shadow
# Xray routing rules may carry a sniffing-result 'protocol' field. A STUN datagram is not
# http/tls/bittorrent, but sniffing outcomes cannot be proven from config.json, so such a
# rule must be surfaced as 'restricted' rather than reported as a full SHADOWED.
$proto = [pscustomobject]@{ inboundTag = @('tun-in'); protocol = @('bittorrent') }
$v4 = Get-StunRuleVerdict $proto $tunTags $expected
Assert-True 'protocol-scoped rule is restricted, not a full shadow' `
    ($v4.Kind -eq 'restricted') ('got ' + $v4.Kind + ' : ' + $v4.Why)

# ---------------------------------------------------------------- 12. ip + narrowing is still a caveat
# The ip branch used to 'return matches' BEFORE the narrowing loop, so a preceding rule
# pinned to both geoip:cn and one process was reported as a full SHADOWED. ip alone must
# stay a full shadow; ip + process / ip + protocol must become a scoped caveat.
$ipOnly  = [pscustomobject]@{ ip = @('geoip:cn') }
$ipProc  = [pscustomobject]@{ ip = @('geoip:cn'); process = @('curl.exe') }
$ipProto = [pscustomobject]@{ ip = @('geoip:cn'); protocol = @('bittorrent') }
$v5 = Get-StunRuleVerdict $ipOnly  $tunTags $expected
$v6 = Get-StunRuleVerdict $ipProc  $tunTags $expected
$v7 = Get-StunRuleVerdict $ipProto $tunTags $expected
Assert-True 'ip alone is a shadow, but ip + narrowing field is a caveat' `
    (($v5.Kind -eq 'matches') -and ($v6.Kind -eq 'restricted') -and ($v7.Kind -eq 'restricted')) `
    ('got ip=' + $v5.Kind + ' ip+process=' + $v6.Kind + ' ip+protocol=' + $v7.Kind)

# ---------------------------------------------------------------- 13. attrs is a narrowing key
# StunNarrowingKeys already lists 'attrs', so a rule carrying it can never be a B1 guard
# rule. The verdict must agree: an attrs-scoped preceding rule is a caveat, not a shadow.
$attrsRule = [pscustomobject]@{ attrs = @{ ':method' = 'GET' } }
$v8 = Get-StunRuleVerdict $attrsRule $tunTags $expected
Assert-True 'attrs-scoped rule is restricted, consistent with StunNarrowingKeys' `
    ($v8.Kind -eq 'restricted') ('got ' + $v8.Kind + ' : ' + $v8.Why)

# ---------------------------------------------------------------- 14. GUI honours SKIP, avoids absolute claims
# 12-regression.ps1 may exit 0 with skipped checks. The GUI used to treat exit 0 as an
# unconditional "all checks passed / zero leak" success. It must capture SKIP=n, use a
# warning tone when checks were skipped, and drop the absolute zero-leak wording that
# contradicts the PASSED WITH CAVEAT acceptance verdict.
$absZeroLeak = -join ([char[]]@(0x96F6, 0x6CC4, 0x6F0F, 0x5065, 0x5EB7))
Assert-True 'GUI captures SKIP and no longer claims an absolute zero-leak result' `
    (($gui.Contains('SKIP=(\d+)')) -and ($gui.Contains('[SKIP]')) -and `
     ($gui.Contains('StatusTone.Warning')) -and ($gui.Contains('Incomplete verification')) -and `
     (-not $gui.Contains('Regression PASS (FAIL=0)')) -and (-not $gui.Contains($absZeroLeak))) `
    'SKIP capture, warning tone and no absolute zero-leak wording are all required'

# ---------------------------------------------------------------- 15. sing-box B1 analysis
$sbCfgPair = [pscustomobject]@{
    inbounds = @([pscustomobject]@{ tag = 'tun-in'; type = 'tun' })
    route    = [pscustomobject]@{
        rules = @(
            [pscustomobject]@{ action = 'sniff' },
            [pscustomobject]@{ domain_suffix = @('example.com'); outbound = 'direct' },
            [pscustomobject]@{ ip_cidr = @('1.2.3.4/32'); process_name = @('curl.exe'); outbound = 'direct' },
            [pscustomobject]@{ action = 'reject'; network = @('udp'); port = @(3478, 3479, 5349, 5350); port_range = @('19302:19309') },
            [pscustomobject]@{ action = 'reject'; network = @('tcp'); port = @(3478, 3479, 5349, 5350); port_range = @('19302:19309') }
        )
    }
}
$aSb1 = Get-StunGuardAnalysisFromObject -Cfg $sbCfgPair -Expected $expected
Assert-True 'sing-box udp+tcp reject pair with sniff/domain/ip+process gives present, shadow=0, caveat=1' `
    (($aSb1.State -eq 'present') -and ($aSb1.Index -eq 3) -and ($aSb1.Shadow -eq 0) -and ($aSb1.Caveat -eq 1)) `
    ('got state=' + $aSb1.State + ' idx=' + $aSb1.Index + ' shadow=' + $aSb1.Shadow + ' caveat=' + $aSb1.Caveat)

$sbCfgSingle = [pscustomobject]@{
    inbounds = @([pscustomobject]@{ tag = 'tun-in'; type = 'tun' })
    route    = [pscustomobject]@{
        rules = @(
            [pscustomobject]@{ action = 'reject'; port = @(3478, 3479, 5349, 5350); port_range = @('19302:19309') }
        )
    }
}
$aSb2 = Get-StunGuardAnalysisFromObject -Cfg $sbCfgSingle -Expected $expected
Assert-True 'sing-box single combined reject rule gives present and shadow=0' `
    (($aSb2.State -eq 'present') -and ($aSb2.Index -eq 0) -and ($aSb2.Shadow -eq 0)) `
    ('got state=' + $aSb2.State + ' shadow=' + $aSb2.Shadow)

$sbCfgShadow = [pscustomobject]@{
    inbounds = @([pscustomobject]@{ tag = 'tun-in'; type = 'tun' })
    route    = [pscustomobject]@{
        rules = @(
            [pscustomobject]@{ ip_cidr = @('192.0.2.0/24'); outbound = 'direct' },
            [pscustomobject]@{ action = 'reject'; port = @(3478, 3479, 5349, 5350); port_range = @('19302:19309') }
        )
    }
}
$aSb3 = Get-StunGuardAnalysisFromObject -Cfg $sbCfgShadow -Expected $expected
Assert-True 'sing-box ip_cidr-only preceding rule flags shadow=1' `
    (($aSb3.State -eq 'present') -and ($aSb3.Shadow -eq 1)) `
    ('got state=' + $aSb3.State + ' shadow=' + $aSb3.Shadow)

$vSbExcl = Get-SingBoxStunRuleVerdict ([pscustomobject]@{ inbound = @('socks-in') }) $tunTags $expected
$vSbRestr = Get-SingBoxStunRuleVerdict ([pscustomobject]@{ inbound = @('tun-in'); process_name = @('curl.exe') }) $tunTags $expected
Assert-True 'sing-box non-TUN inbound is excluded and TUN inbound + process_name is restricted' `
    (($vSbExcl.Kind -eq 'excluded') -and ($vSbRestr.Kind -eq 'restricted')) `
    ('got excl=' + $vSbExcl.Kind + ' restr=' + $vSbRestr.Kind)

# ---------------------------------------------------------------- 16. route pollution & rollback fixes
$syncNode = Get-Content -LiteralPath (Join-Path (Join-Path $repo 'scripts') '10-sync-node-rule.ps1') -Raw
Assert-True '07-mode and 10-sync-node-rule use ActiveStore only and never scan configTest*.json' `
    (($mode -match '-PolicyStore\s+ActiveStore') -and ($syncNode -match '-PolicyStore\s+ActiveStore') -and `
     ($mode -notmatch "Get-ChildItem[^\r\n]*configTest") -and ($syncNode -notmatch "Get-ChildItem[^\r\n]*configTest")) `
    'ActiveStore flag required on New-NetRoute and no configTest*.json scanning allowed'

Assert-True '09-rollback cleans node-routes.meta and writes log as UTF-8 without BOM' `
    (($rollback -match "'node-routes\.meta'") -and ($rollback -match 'AppendAllText\(\$Log,.*UTF8Encoding\(\$false\)') -and `
     ($rollback -notmatch 'Add-Content -LiteralPath \$Log.*-Encoding ASCII')) `
    'node-routes.meta cleanup and UTF8Encoding($false) log writer required'

# ---------------------------------------------------------------- 17. IPv6 physical block
$libForeign = Get-Content -LiteralPath (Join-Path (Join-Path $repo 'scripts') 'lib-foreign-block.ps1') -Raw
Assert-True 'lib-foreign-block enforces AI-Guard-Block-Foreign-Physical-IPv6 (2000::/3) and 07-mode authorizes it' `
    (($libForeign -match 'AI-Guard-Block-Foreign-Physical-IPv6') -and ($libForeign -match '2000::/3') -and `
     ($mode -match 'Foreign-Physical-IPv6')) `
    'IPv6 physical block rule and 07-mode authorization regex must be present'

# ---------------------------------------------------------------- 18. 14-apply-policy fixes
$applyPol = Get-Content -LiteralPath (Join-Path (Join-Path $repo 'scripts') '14-apply-policy.ps1') -Raw
Assert-True '14-apply-policy removes misplaced DiagTrack block and removes/disables 15-webrtc-browser-shield on OFF' `
    (($applyPol -notmatch 'DiagTrack') -and ($applyPol -match '15-webrtc-browser-shield\.ps1') -and `
     ($applyPol -match '-Remove -Quiet')) `
    'no DiagTrack in 14-apply-policy and WebRTC browser shield must be removed when disabled'

# ---------------------------------------------------------------- 19. 07-mode non-elevated task status
Assert-True '07-mode Show-Status reports inconclusive for SYSTEM tasks when non-elevated' `
    (($mode -match '\$script:ReadOnlyStatusMode') -and ($mode -match 'inconclusive \(non-elevated session cannot enumerate SYSTEM tasks')) `
    'ReadOnlyStatusMode guard required before reporting monitor tasks : none registered'

# ---------------------------------------------------------------- 20. v5.8.8 post-review fixes
$vSbHijack = Get-SingBoxStunRuleVerdict ([pscustomobject]@{ protocol = @('dns'); action = 'hijack-dns' }) $tunTags $expected
$sbCfgLogical = [pscustomobject]@{
    inbounds = @([pscustomobject]@{ tag = 'tun-in'; type = 'tun' })
    route    = [pscustomobject]@{
        rules = @(
            [pscustomobject]@{ type = 'logical'; mode = 'or'; rules = @([pscustomobject]@{ protocol = @('dns') }, [pscustomobject]@{ port = @(53) }); action = 'hijack-dns' },
            [pscustomobject]@{ action = 'reject'; port = @(3478, 3479, 5349, 5350); port_range = @('19302:19309') }
        )
    }
}
$aSbLog = Get-StunGuardAnalysisFromObject -Cfg $sbCfgLogical -Expected $expected
$vSbLogAndExcl = Get-SingBoxStunRuleVerdict ([pscustomobject]@{ type = 'logical'; mode = 'and'; rules = @([pscustomobject]@{ ip_cidr = @('1.1.1.1/32') }, [pscustomobject]@{ port = @(53) }); outbound = 'direct' }) $tunTags $expected
$vSbLogOrMatch = Get-SingBoxStunRuleVerdict ([pscustomobject]@{ type = 'logical'; mode = 'or'; rules = @([pscustomobject]@{ domain = @('example.com') }, [pscustomobject]@{ ip_cidr = @('1.1.1.0/24') }); outbound = 'direct' }) $tunTags $expected
Assert-True 'sing-box hijack-dns and logical rules are classified without false SHADOWED and track RuleCount' `
    (($vSbHijack.Kind -eq 'excluded') -and ($aSbLog.State -eq 'present') -and ($aSbLog.Shadow -eq 0) -and ($aSbLog.Caveat -eq 0) -and ($aSbLog.RuleCount -eq 1) -and ($aSb1.RuleCount -eq 2) -and ($vSbLogAndExcl.Kind -eq 'excluded') -and ($vSbLogOrMatch.Kind -eq 'matches')) `
    ('got hijack=' + $vSbHijack.Kind + ' logShadow=' + $aSbLog.Shadow + ' logRuleCount=' + $aSbLog.RuleCount + ' andExcl=' + $vSbLogAndExcl.Kind + ' orMatch=' + $vSbLogOrMatch.Kind)

Assert-True '07-mode Get-ActiveTunNamesFast & Get-ActivePhysicalNicsFast avoid nested return-comma and call Sync-NodeActiveHostRoutes' `
    (($mode -match 'function Get-ActiveTunNamesFast[\s\S]*?return \$names\.ToArray\(\)') -and `
     ($mode -match 'function Get-ActivePhysicalNicsFast[\s\S]*?return \$list\.ToArray\(\)') -and `
     ($mode -match 'Sync-NodeActiveHostRoutes -NodeIps \$wantIps') -and `
     ($mode -match 'Sync-NodeActiveHostRoutes -NodeIps \$ips') -and `
     ($mode -match 'b1Meta, \$line' -and $mode -match "Detail -replace '\[\\\|\\r\\n\]'")) `
    'flat returns, fast-path /32 route recovery, and pre-cache Detail normalization required'

Assert-True 'IPv6 physical block respects DisablePhysicalIpv6 across lib-foreign-block, 07-mode, 02-killswitch, 10-sync-node-rule, 14-apply-policy' `
    (($libForeign -match '\[bool\]\$BlockPhysicalIpv6 = \$true') -and `
     ($mode -match '\$wantV6Block = \[bool\]\$guardPolicy\.DisablePhysicalIpv6') -and `
     ($syncNode -match 'DisablePhysicalIpv6') -and `
     ($syncNode -match '-BlockPhysicalIpv6') -and `
     ($applyPol -match '-SkipIpv6Block')) `
    'BlockPhysicalIpv6 gating required across all 5 consumers'

Assert-True '09-rollback clears foreign-block.meta and 12-regression enforces SKIP casing and new static checks' `
    (($rollback -match "'foreign-block\.meta'") -and `
     ($reg -notmatch "return 'skipped") -and `
     ($reg -match 'AI-Guard-Block-Foreign-Physical-IPv6') -and `
     ($reg -match 'AI-Guard-Block-PhysicalIP-On-TUN') -and `
     ($reg -match 'PersistentStore')) `
    'rollback cleanup, uppercase SKIP, and static regression checks required'

# ---------------------------------------------------------------- 21. v5.8.8 STUN RFC 5389 parser, WFP 5157 & ActiveStore readback
$req = New-StunBindingRequest
$tx = $req.TransactionId
$ck = [byte[]]@(0x21, 0x12, 0xA4, 0x42)

# Build valid IPv4 XOR-MAPPED-ADDRESS (203.0.113.42)
$rawV4 = [byte[]]@(203, 0, 113, 42)
$pktV4 = New-Object 'byte[]' 32
$pktV4[0] = 0x01; $pktV4[1] = 0x01; $pktV4[3] = 12
[System.Array]::Copy($ck, 0, $pktV4, 4, 4)
[System.Array]::Copy($tx, 0, $pktV4, 8, 12)
$pktV4[20] = 0x00; $pktV4[21] = 0x20; $pktV4[22] = 0x00; $pktV4[23] = 8
$pktV4[25] = 0x01; $pktV4[26] = 0x11; $pktV4[27] = 0x22
for ($i = 0; $i -lt 4; $i++) { $pktV4[28 + $i] = [byte]($rawV4[$i] -bxor $ck[$i]) }
$decV4 = ConvertFrom-StunResponse -Packet $pktV4 -TransactionId $tx

# Build valid IPv6 XOR-MAPPED-ADDRESS (2001:db8::1)
$rawV6 = ([System.Net.IPAddress]::Parse('2001:db8::1')).GetAddressBytes()
$pktV6 = New-Object 'byte[]' 44
$pktV6[0] = 0x01; $pktV6[1] = 0x01; $pktV6[3] = 24
[System.Array]::Copy($ck, 0, $pktV6, 4, 4)
[System.Array]::Copy($tx, 0, $pktV6, 8, 12)
$pktV6[20] = 0x00; $pktV6[21] = 0x20; $pktV6[22] = 0x00; $pktV6[23] = 20
$pktV6[25] = 0x02; $pktV6[26] = 0x11; $pktV6[27] = 0x22
for ($i = 0; $i -lt 16; $i++) {
    $maskB = if ($i -lt 4) { $ck[$i] } else { $tx[$i - 4] }
    $pktV6[28 + $i] = [byte]($rawV6[$i] -bxor $maskB)
}
$decV6 = ConvertFrom-StunResponse -Packet $pktV6 -TransactionId $tx

# Build valid IPv4 MAPPED-ADDRESS (198.51.100.7)
$pktMap = New-Object 'byte[]' 32
$pktMap[0] = 0x01; $pktMap[1] = 0x01; $pktMap[3] = 12
[System.Array]::Copy($ck, 0, $pktMap, 4, 4)
[System.Array]::Copy($tx, 0, $pktMap, 8, 12)
$pktMap[20] = 0x00; $pktMap[21] = 0x01; $pktMap[22] = 0x00; $pktMap[23] = 8
$pktMap[25] = 0x01; $pktMap[28] = 198; $pktMap[29] = 51; $pktMap[30] = 100; $pktMap[31] = 7
$decMap = ConvertFrom-StunResponse -Packet $pktMap -TransactionId $tx

# Mismatched TransactionId, bad Cookie, bad type
$badTx = [byte[]]@(0..11)
$badTx[0] = [byte]($tx[0] -bxor 0xFF)
$decBadTx = ConvertFrom-StunResponse -Packet $pktV4 -TransactionId $badTx
$pktBadCookie = [byte[]]$pktV4.Clone(); $pktBadCookie[4] = 0x00
$decBadCookie = ConvertFrom-StunResponse -Packet $pktBadCookie -TransactionId $tx
$decShort = ConvertFrom-StunResponse -Packet ($pktV4[0..19]) -TransactionId $tx

Assert-True 'strict STUN parser decodes IPv4/IPv6 XOR and rejects mismatched TxID/cookie/truncation' `
    (($req.Packet.Length -eq 20) -and ($decV4 -eq '203.0.113.42') -and ($decV6 -eq '2001:db8::1') -and `
     ($decMap -eq '198.51.100.7') -and ($null -eq $decBadTx) -and ($null -eq $decBadCookie) -and ($null -eq $decShort)) `
    ('v4=' + $decV4 + ' v6=' + $decV6 + ' map=' + $decMap + ' badTx=' + $decBadTx)

$vlt = Get-Content -LiteralPath (Join-Path (Join-Path $repo 'scripts') 'verify-leak-test.ps1') -Raw
Assert-True 'verify-leak-test and 12-regression use strict STUN, WFP 5157 attribution, and ActiveStore readback' `
    (($vlt -match 'New-StunBindingRequest') -and ($vlt -match 'ConvertFrom-StunResponse') -and `
     ($reg -match 'New-StunBindingRequest') -and ($reg -match 'ConvertFrom-StunResponse') -and `
     ($reg -match 'Find-WfpBlockOrigin') -and ($reg -match 'Id = 5157') -and `
     ($reg -match '-PolicyStore ActiveStore')) `
    'strict STUN helpers, Event 5157 origin lookup, and ActiveStore readback required'

# ---------------------------------------------------------------- 22. v5.9.1 security hardening (ACL, Rollback, ExitCode, Fail-Closed Policy, Lock, CIDR, Tasks, GUI)
$tmpSecDir = Join-Path ([System.IO.Path]::GetTempPath()) ('ai-guard-test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmpSecDir -Force | Out-Null
try {
    $defs = [ordered]@{
        AllowCnDirect = $true; AllowLan = $true; AllowNcsi = $true; LockPhysicalDns = $true;
        DisablePhysicalIpv6 = $true; BlockWebRtcLeak = $true; ZeroResidentMonitor = $true;
        HardenInstallAcl = $true; StrictNrptDoh = $false; Preset = 'Recommended'
    }
    $pFile = Join-Path $tmpSecDir 'guard-policy.json'
    $lgFile = Join-Path $tmpSecDir 'guard-policy.last-good.json'
    $fullStrictJson = '{"AllowCnDirect":false,"AllowLan":true,"AllowNcsi":true,"LockPhysicalDns":true,"DisablePhysicalIpv6":true,"BlockWebRtcLeak":true,"ZeroResidentMonitor":true,"HardenInstallAcl":true,"Preset":"StrictLock"}'

    # Valid policy reads ok and does NOT prematurely write last-good before apply succeeds
    [System.IO.File]::WriteAllText($pFile, $fullStrictJson, (New-Object System.Text.UTF8Encoding($false)))
    $pOk = Read-GuardPolicyStrict -PolicyPath $pFile -Defaults $defs -LastGoodPath $lgFile
    $okPass = ($pOk.PolicyHealth -eq 'ok') -and (-not $pOk.AllowCnDirect) -and (-not (Test-Path -LiteralPath $lgFile))

    # Explicit Save-GuardPolicyLastGood persists last-good atomically
    Save-GuardPolicyLastGood -PolicyPath $pFile -LastGoodPath $lgFile
    $lgSaved = Test-Path -LiteralPath $lgFile

    # String "false" must NOT coerce to $true - should recover last-good
    [System.IO.File]::WriteAllText($pFile, '{"AllowCnDirect":"false"}', (New-Object System.Text.UTF8Encoding($false)))
    $pRec = Read-GuardPolicyStrict -PolicyPath $pFile -Defaults $defs -LastGoodPath $lgFile
    $recPass = ($pRec.PolicyHealth -eq 'recovered-last-good') -and (-not $pRec.AllowCnDirect)

    # Incomplete JSON (e.g. only {"Preset":"Recommended"}) on deployed host must NOT revert security bools to defaults (#09)
    [System.IO.File]::WriteAllText($pFile, '{"Preset":"Recommended"}', (New-Object System.Text.UTF8Encoding($false)))
    $pIncRec = Read-GuardPolicyStrict -PolicyPath $pFile -Defaults $defs -LastGoodPath $lgFile -IsDeployed
    [System.IO.File]::WriteAllText($lgFile, '{"Preset":"Recommended"}', (New-Object System.Text.UTF8Encoding($false)))
    $pIncFc = Read-GuardPolicyStrict -PolicyPath $pFile -Defaults $defs -LastGoodPath $lgFile -IsDeployed
    $incompleteDeployedPass = ($pIncRec.PolicyHealth -eq 'recovered-last-good') -and (-not $pIncRec.AllowCnDirect) -and ($pIncFc.PolicyHealth -eq 'corrupt-fail-closed') -and (-not $pIncFc.AllowCnDirect)

    # Empty {} and explicit null boolean must be rejected (recover last-good / fail closed when last-good corrupt)
    [System.IO.File]::WriteAllText($lgFile, $fullStrictJson, (New-Object System.Text.UTF8Encoding($false)))
    [System.IO.File]::WriteAllText($pFile, '{}', (New-Object System.Text.UTF8Encoding($false)))
    $pEmptyRec = Read-GuardPolicyStrict -PolicyPath $pFile -Defaults $defs -LastGoodPath $lgFile -IsDeployed
    [System.IO.File]::WriteAllText($lgFile, '{also-broken', (New-Object System.Text.UTF8Encoding($false)))
    $pEmptyFc = Read-GuardPolicyStrict -PolicyPath $pFile -Defaults $defs -LastGoodPath $lgFile -IsDeployed
    [System.IO.File]::WriteAllText($pFile, '{"AllowCnDirect":null}', (New-Object System.Text.UTF8Encoding($false)))
    $pNullFc = Read-GuardPolicyStrict -PolicyPath $pFile -Defaults $defs -LastGoodPath $lgFile -IsDeployed
    $strictFieldPass = ($pEmptyRec.PolicyHealth -eq 'recovered-last-good') -and ($pEmptyFc.PolicyHealth -eq 'corrupt-fail-closed') -and ($pNullFc.PolicyHealth -eq 'corrupt-fail-closed') -and (-not $pNullFc.AllowCnDirect)

    # Missing primary on deployed host without last-good -> Fail-Closed; missing with valid last-good -> recovered
    Remove-Item -LiteralPath $pFile -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $lgFile -Force -ErrorAction SilentlyContinue
    $pMissingDeployed = Read-GuardPolicyStrict -PolicyPath $pFile -Defaults $defs -LastGoodPath $lgFile -IsDeployed
    $pMissingFresh = Read-GuardPolicyStrict -PolicyPath $pFile -Defaults $defs -LastGoodPath $lgFile
    [System.IO.File]::WriteAllText($lgFile, $fullStrictJson, (New-Object System.Text.UTF8Encoding($false)))
    $pMissingLg = Read-GuardPolicyStrict -PolicyPath $pFile -Defaults $defs -LastGoodPath $lgFile -IsDeployed
    $missingPolicyPass = ($pMissingDeployed.PolicyHealth -eq 'corrupt-fail-closed') -and (-not $pMissingDeployed.AllowCnDirect) -and (-not $pMissingDeployed.AllowLan) -and ($pMissingFresh.PolicyHealth -eq 'default') -and ($pMissingLg.PolicyHealth -eq 'recovered-last-good') -and (-not $pMissingLg.AllowCnDirect)

    Assert-True 'Read-GuardPolicyStrict rejects string/null/empty and incomplete deployed JSON, decouples last-good save, and fails closed when missing on deployed host' `
        ($okPass -and $lgSaved -and $recPass -and $incompleteDeployedPass -and $strictFieldPass -and $missingPolicyPass) `
        ('ok=' + $okPass + ' lgSaved=' + $lgSaved + ' rec=' + $recPass + ' inc=' + $incompleteDeployedPass + ' strict=' + $strictFieldPass + ' missing=' + $missingPolicyPass)

    # ACL audit rejects user-writable non-drive-root parent folder
    $subInstall = Join-Path $tmpSecDir 'install-sub'
    New-Item -ItemType Directory -Path $subInstall -Force | Out-Null
    $aclParentIssues = @(Get-GuardInstallAclIssues -Path $subInstall)
    Assert-True 'Get-GuardInstallAclIssues flags user-writable non-drive-root parent directory' `
        (@($aclParentIssues | Where-Object { $_ -like 'parent(*):*' }).Count -gt 0) `
        ('issues=' + ($aclParentIssues -join '; '))
}
finally {
    Remove-Item -LiteralPath $tmpSecDir -Recurse -Force -ErrorAction SilentlyContinue
}

$cnSample = @('# comment', '0.0.0.0/0', '1.0.0.0/1', '999.1.1.1/24', '192.168.1.0/24', '127.0.0.0/8', '172.16.0.0/12', '224.0.0.0/4', '1.0.1.5/24', '1.0.1.0/24')
$cnValidated = @(Get-ValidatedCnPrefixes -Lines $cnSample -MinCount 1)
Assert-True 'Get-ValidatedCnPrefixes rejects /0../7, invalid IPs, private/multicast, and normalizes/dedups CIDRs' `
    (($cnValidated.Count -eq 1) -and ($cnValidated[0] -eq '1.0.1.0/24')) `
    ('got count=' + $cnValidated.Count + ' items=' + ($cnValidated -join ','))

# Lock tests: reject Local\, ignore stale owner PID token, enforce Global reentrancy + real 2-process Mutex contention
$localRejected = $false
try {
    $null = Enter-GuardWriteLock -TimeoutMs 100 -LockName 'Local\AI-Net-Guard-UnitTest-Forbidden'
}
catch {
    $localRejected = ($_.Exception.Message -match 'Local lock namespace')
}

$testGlobalLock = 'Global\AI-Net-Guard-UnitTest-' + [guid]::NewGuid().ToString('N')
$env:AI_GUARD_LOCK_TOKEN = '999999|' + $testGlobalLock + '|stale'
$lock1 = Enter-GuardWriteLock -TimeoutMs 5000 -LockName $testGlobalLock
$staleIgnored = ($lock1.Owned -and (-not $lock1.Inherited))
$lockNested = Enter-GuardWriteLock -TimeoutMs 5000 -LockName $testGlobalLock
$tokSet = [bool]$env:AI_GUARD_LOCK_TOKEN
$nestedInherits = [bool]($lock1.Owned -and $lockNested.Inherited -and (-not $lockNested.Owned))
Exit-GuardWriteLock $lockNested
$tokStillSet = [bool]$env:AI_GUARD_LOCK_TOKEN
Exit-GuardWriteLock $lock1
$tokCleared = -not [bool]$env:AI_GUARD_LOCK_TOKEN
Assert-True 'Enter-GuardWriteLock rejects Local namespace, ignores stale tokens, and enforces Global reentrancy' `
    ($localRejected -and $staleIgnored -and $tokSet -and $nestedInherits -and $tokStillSet -and $tokCleared) `
    ('localRej=' + $localRejected + ' staleIgn=' + $staleIgnored + ' nested=' + $nestedInherits + ' cleared=' + $tokCleared)

# Real 2-process Global Mutex contention check
$procTestLock = 'Global\AI-Net-Guard-ProcContention-' + [guid]::NewGuid().ToString('N')
$readyFlag = Join-Path ([System.IO.Path]::GetTempPath()) ('ai-guard-lock-ready-' + [guid]::NewGuid().ToString('N') + '.tmp')
$libCommonPath = Join-Path (Join-Path $repo 'scripts') 'lib-guard-common.ps1'
$childCode = @"
. '$($libCommonPath.Replace("'", "''"))'
`$h = Enter-GuardWriteLock -TimeoutMs 5000 -LockName '$procTestLock'
[System.IO.File]::WriteAllText('$($readyFlag.Replace("'", "''"))', 'held')
Start-Sleep -Milliseconds 2000
Exit-GuardWriteLock `$h
"@
$childB64 = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($childCode))
$psiLock = New-Object System.Diagnostics.ProcessStartInfo
$psiLock.FileName = 'powershell.exe'
$psiLock.Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand ' + $childB64
$psiLock.UseShellExecute = $false
$psiLock.CreateNoWindow = $true
$childProc = [System.Diagnostics.Process]::Start($psiLock)
$timedOutWhileHeld = $false
$acquiredAfterRelease = $false
$contendErr = ''
$readySeen = $false
try {
    $waitUntil = (Get-Date).AddSeconds(10)
    while ((-not (Test-Path -LiteralPath $readyFlag)) -and (-not $childProc.HasExited) -and ((Get-Date) -lt $waitUntil)) {
        Start-Sleep -Milliseconds 50
    }
    $readySeen = Test-Path -LiteralPath $readyFlag
    if ($readySeen) {
        try {
            $contend = Enter-GuardWriteLock -TimeoutMs 250 -LockName $procTestLock
            Exit-GuardWriteLock $contend
        }
        catch {
            $contendErr = $_.Exception.Message
            $timedOutWhileHeld = ($contendErr -match 'Timed out waiting')
        }
    }
    [void]$childProc.WaitForExit(10000)
    $after = Enter-GuardWriteLock -TimeoutMs 2000 -LockName $procTestLock
    $acquiredAfterRelease = [bool]$after.Owned
    Exit-GuardWriteLock $after
}
finally {
    if ($childProc -and (-not $childProc.HasExited)) { try { $childProc.Kill() } catch { } }
    Remove-Item -LiteralPath $readyFlag -Force -ErrorAction SilentlyContinue
}
Assert-True 'Real 2-process Global Mutex blocks concurrent process and releases cleanly on exit' `
    ($timedOutWhileHeld -and $acquiredAfterRelease) `
    ('readySeen=' + $readySeen + ' timedOut=' + $timedOutWhileHeld + ' acquiredAfter=' + $acquiredAfterRelease + ' err=' + $contendErr)

$libCommonRaw = Get-Content -LiteralPath $libCommonPath -Raw
$aclScriptRaw = Get-Content -LiteralPath (Join-Path (Join-Path $repo 'scripts') '13-harden-acl.ps1') -Raw
$ks02Raw = Get-Content -LiteralPath (Join-Path (Join-Path $repo 'scripts') '02-killswitch.ps1') -Raw
$mode07Raw = Get-Content -LiteralPath (Join-Path (Join-Path $repo 'scripts') '07-mode.ps1') -Raw
$task17Raw = Get-Content -LiteralPath (Join-Path (Join-Path $repo 'scripts') '17-autorepair-task.ps1') -Raw
$wdRaw = Get-Content -LiteralPath (Join-Path (Join-Path $repo 'scripts') 'watchdog.ps1') -Raw
$payloadSvcRaw = Get-Content -LiteralPath (Join-Path (Join-Path $repo 'gui\Services') 'PayloadAndRunnerService.cs') -Raw
$guardPolCsRaw = Get-Content -LiteralPath (Join-Path (Join-Path $repo 'gui\Models') 'GuardPolicy.cs') -Raw

$aclIdx = $applyPol.IndexOf("Get-PolicyScriptPath '13-harden-acl.ps1'")
$taskIdx = $applyPol.IndexOf("'-InstallTasks'")
$applyLockIdx = $applyPol.IndexOf('Enter-GuardWriteLock')
$applyReadIdx = $applyPol.IndexOf('Read-GuardPolicyStrict')
$ksAclIdx = $ks02Raw.IndexOf('Get-GuardInstallAclIssues')
$ksRegIdx = $ks02Raw.IndexOf("Register-ScheduledTask -TaskName 'AI-Guard-Test-Rollback'")
$modeLockIdx = $mode07Raw.IndexOf('Enter-GuardWriteLock')
$modeRemIdx = $mode07Raw.IndexOf('if ($RemoveTasks)')

Assert-True '14-apply-policy locks before read, verifies ACL & rollback cancel, and commits last-good via transaction' `
    (($aclIdx -gt 0) -and ($taskIdx -gt $aclIdx) -and ($applyLockIdx -gt 0) -and ($applyReadIdx -gt $applyLockIdx) -and `
     ($applyPol -match 'Invoke-GuardChild') -and ($applyPol -match '\$pendingRollbackCancel') -and `
     ($applyPol -match 'txCommitPolicy') -and ($libCommonRaw -match 'Save-GuardPolicyLastGood') -and `
     ($applyPol -match 'AI-Guard-Test-Rollback still registered') -and `
     ($libCommonRaw -match 'Get-ChildItem -LiteralPath \$scriptsDir -Recurse') -and `
     ($libCommonRaw -notmatch "Local\\AI-Net-Guard-PolicyEngine") -and `
     ($libCommonRaw -match 'ReparsePoint') -and ($aclScriptRaw -match 'Get-GuardInstallAclIssues')) `
    ('aclIdx=' + $aclIdx + ' taskIdx=' + $taskIdx + ' lockIdx=' + $applyLockIdx + ' readIdx=' + $applyReadIdx)

Assert-True '02-killswitch & 07-mode enforce ACL pre-checks, strict CN CIDR validation, early write lock, and Protected persistence' `
    (($ksAclIdx -gt 0) -and ($ksRegIdx -gt $ksAclIdx) -and ($ks02Raw -match 'Get-ValidatedCnPrefixes') -and `
     ($modeLockIdx -gt 0) -and ($modeRemIdx -gt $modeLockIdx) -and `
     ($mode07Raw -match 'protected-lock\.flag') -and ($mode07Raw -match '\[switch\]\$ClearProtectedLock') -and `
     ($mode07Raw -match 'Refusing to register SYSTEM watchdog tasks on untrusted install ACL')) `
    ('ksAcl=' + $ksAclIdx + ' ksReg=' + $ksRegIdx + ' modeLock=' + $modeLockIdx + ' modeRem=' + $modeRemIdx)

Assert-True '09-rollback accepts -Auto, preserves baseline/metadata on error, and gates outbound Allow on -ForceAllowOutbound' `
    (($rollback -match '\[switch\]\$Auto') -and ($rollback -match '\[switch\]\$ForceAllowOutbound') -and `
     ($rollback -match '\$impRc = \$LASTEXITCODE') -and ($rollback -match 'if \(\$ForceAllowOutbound\)') -and `
     ($rollback -match 'preserving guard-policy\.json') -and ($rollback -match '\$rollbackErrors\.Count -eq 0')) `
    'rollback -Auto, baseline preservation, and error gating required'

Assert-True 'GUI payload extraction & GuardPolicy save use Global Mutex, SHA-256 skip, and atomic File.Replace' `
    (($payloadSvcRaw -match 'Global\\AI-Net-Guard-PolicyEngine') -and ($payloadSvcRaw -notmatch 'Local\\') -and `
     ($payloadSvcRaw -match 'SHA256') -and ($payloadSvcRaw -match 'File\.Replace') -and `
     ($guardPolCsRaw -match 'File\.Replace')) `
    'GUI Mutex, SHA-256, and atomic File.Replace checks failed'

Assert-True '17-autorepair-task and watchdog inspect task health/exit codes strictly' `
    (($task17Raw -match '\$healthy -eq 2') -and ($task17Raw -match '267009') -and ($wdRaw -match 'if \(\$code -eq 0\)')) `
    'task health and watchdog non-zero exit handling required'

$mainWinRaw = Get-Content -LiteralPath (Join-Path (Join-Path $repo 'gui') 'MainWindow.xaml.cs') -Raw
$boot06Raw = Get-Content -LiteralPath (Join-Path (Join-Path $repo 'scripts') '06-boot-guard.ps1') -Raw

Assert-True '07-mode keeps Ensure-Guard active under Protected lock, preserves CliBoundParams, and removes last-good bootstrap' `
    (($mode07Raw -match '\$script:CliBoundParams') -and ($mode07Raw -match '\$script:guardPolicy\.AllowCnDirect = \$false') -and `
     ($mode07Raw -notmatch 'lastGoodBootstrapPath') -and ($mode07Raw -match '\[switch\]\$false')) `
    '07-mode Protected override / CliBoundParams / last-good removal checks failed'

Assert-True 'GUI writes guard-policy.pending.json and 14-apply-policy rolls back failed policy & removes tasks before ACL unlock' `
    (($mainWinRaw -match 'guard-policy\.pending\.json') -and ($mainWinRaw -match '"-PolicyPath"') -and `
     ($applyPol -match 'Write-CanonicalPolicyAtomic') -and ($applyPol -match '\$pendingAclUnlock') -and `
     ($applyPol -match 'refused to unlock install ACL while SYSTEM tasks remain registered')) `
    'GUI pending policy & 14-apply-policy transactional rollback/task-before-ACL checks failed'

Assert-True '09-rollback defers self-tasks, aborts destructive steps on baseline failure, and protects ACL; 06/02 lock & ACL hardened' `
    (($rollback -match '\$deferredSelfTasks') -and ($rollback -match '\$abortDestructiveRollback') -and `
     ($rollback -match '\$remainingAiTasks\.Count -gt 0') -and `
     ($boot06Raw -match 'Get-GuardInstallAclIssues') -and ($ks02Raw -match 'Enter-GuardWriteLock')) `
    '09-rollback self-task/abort/ACL guard or 06-boot-guard ACL / 02-killswitch lock check failed'

# ---------------------------------------------------------------- 23. Runtime exception-path transaction, V2rayNRoot preservation & Boot Guard exit checks
$tmpTxDir = Join-Path ([System.IO.Path]::GetTempPath()) ('ai-guard-tx-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmpTxDir -Force | Out-Null
try {
    $utf8NoBomTx = New-Object System.Text.UTF8Encoding($false)
    $oldJson = '{"Preset":"StrictLock","AllowCnDirect":false}'
    $newJson = '{"Preset":"Recommended","AllowCnDirect":true}'
    $canPath = Join-Path $tmpTxDir 'guard-policy.json'
    $pendPath = Join-Path $tmpTxDir 'guard-policy.pending.json'
    $lgPath = Join-Path $tmpTxDir 'guard-policy.last-good.json'

    # Case A: unhandled exception after staging restores existing canonical policy & preserves last-good
    [System.IO.File]::WriteAllText($canPath, $oldJson, $utf8NoBomTx)
    [System.IO.File]::WriteAllText($pendPath, $newJson, $utf8NoBomTx)
    [System.IO.File]::WriteAllText($lgPath, $oldJson, $utf8NoBomTx)
    $sawStagedRef = [ref]$false
    $resA = Invoke-GuardPolicyTransaction -CanonicalPolicyPath $canPath -PendingPolicyPath $pendPath -LastGoodPolicyPath $lgPath -ApplyAction {
        param($st, $stageFn, $commitFn)
        & $stageFn $newJson
        $sawStagedRef.Value = (([System.IO.File]::ReadAllText($canPath)).Trim() -eq $newJson)
        $st.SystemChangesStarted = $true
        throw 'simulated mid-apply failure'
    }
    $caseAOk = $sawStagedRef.Value -and (-not $resA.PolicyCommitted) -and ($resA.ExitCode -eq 5) -and ($resA.ErrorMessage -eq 'simulated mid-apply failure') -and `
               (([System.IO.File]::ReadAllText($canPath)).Trim() -eq $oldJson) -and `
               (([System.IO.File]::ReadAllText($lgPath)).Trim() -eq $oldJson) -and `
               (-not (Test-Path -LiteralPath $pendPath))

    # Case B: unhandled exception on initial deploy deletes uncommitted canonical file & leaves no last-good
    Assert-True 'Failed transaction retains the partial-change indicator for callers' $resA.SystemChangesStarted

    Remove-Item -LiteralPath $canPath -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $lgPath -Force -ErrorAction SilentlyContinue
    [System.IO.File]::WriteAllText($pendPath, $newJson, $utf8NoBomTx)
    $resB = Invoke-GuardPolicyTransaction -CanonicalPolicyPath $canPath -PendingPolicyPath $pendPath -LastGoodPolicyPath $lgPath -ApplyAction {
        param($st, $stageFn, $commitFn)
        & $stageFn $newJson
        throw 'simulated initial deploy exception'
    }
    $caseBOk = (-not $resB.PolicyCommitted) -and ($resB.ExitCode -eq 5) -and (-not (Test-Path -LiteralPath $canPath)) -and (-not (Test-Path -LiteralPath $lgPath)) -and (-not (Test-Path -LiteralPath $pendPath))

    # Case C: Save-GuardPolicyLastGood failure keeps PolicyCommitted=$false and restores canonical policy
    [System.IO.File]::WriteAllText($canPath, $oldJson, $utf8NoBomTx)
    $blockerFile = Join-Path $tmpTxDir 'dir-blocker'
    [System.IO.File]::WriteAllText($blockerFile, 'file', $utf8NoBomTx)
    $badLgPath = Join-Path $blockerFile 'guard-policy.last-good.json'
    $resC = Invoke-GuardPolicyTransaction -CanonicalPolicyPath $canPath -PendingPolicyPath $pendPath -LastGoodPolicyPath $badLgPath -ApplyAction {
        param($st, $stageFn, $commitFn)
        & $stageFn $newJson
        & $commitFn
    }
    $caseCOk = (-not $resC.PolicyCommitted) -and ($resC.ExitCode -eq 5) -and (([System.IO.File]::ReadAllText($canPath)).Trim() -eq $oldJson)

    # Case D: clean commit updates canonical + last-good, marks PolicyCommitted=$true, removes pending
    [System.IO.File]::WriteAllText($canPath, $oldJson, $utf8NoBomTx)
    [System.IO.File]::WriteAllText($pendPath, $newJson, $utf8NoBomTx)
    $resD = Invoke-GuardPolicyTransaction -CanonicalPolicyPath $canPath -PendingPolicyPath $pendPath -LastGoodPolicyPath $lgPath -ApplyAction {
        param($st, $stageFn, $commitFn)
        & $stageFn $newJson
        & $commitFn
    }
    $caseDOk = $resD.PolicyCommitted -and ($resD.ExitCode -eq 0) -and `
               (([System.IO.File]::ReadAllText($canPath)).Trim() -eq $newJson) -and `
               (([System.IO.File]::ReadAllText($lgPath)).Trim() -eq $newJson) -and `
               (-not (Test-Path -LiteralPath $pendPath))

    Assert-True 'Invoke-GuardPolicyTransaction handles mid-apply exceptions, initial deploy failure, commit failure, and clean commit' `
        ($caseAOk -and $caseBOk -and $caseCOk -and $caseDOk) `
        ('A=' + $caseAOk + ' B=' + $caseBOk + ' C=' + $caseCOk + ' D=' + $caseDOk)

    # Case E: commit inside a [CmdletBinding()] script invoked with & (PowerShell 7 script-scope closure)
    $caseEHost = (Get-Process -Id $PID).Path
    $caseEScript = Join-Path $tmpTxDir 'case-e-cmdlet.ps1'
    $canE = Join-Path $tmpTxDir 'can-e.json'
    $lgE = Join-Path $tmpTxDir 'lg-e.json'
    $escapedLib = $libCommonPath.Replace("'", "''")
    $escapedCanE = $canE.Replace("'", "''")
    $escapedLgE = $lgE.Replace("'", "''")
    $caseEBody = @"
[CmdletBinding()]
param([string]`$Dummy = '')
. '$escapedLib'
`$resE = Invoke-GuardPolicyTransaction -CanonicalPolicyPath '$escapedCanE' -LastGoodPolicyPath '$escapedLgE' -ApplyAction {
    param(`$st, `$stageFn, `$commitFn)
    & `$stageFn '$newJson'
    & `$commitFn
}
if (-not `$resE.PolicyCommitted) {
    throw ('Case E PolicyCommitted=False: ' + `$resE.ErrorMessage)
}
"@
    [System.IO.File]::WriteAllText($caseEScript, $caseEBody, $utf8NoBomTx)
    & $caseEHost -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "& '$($caseEScript.Replace("'", "''"))'"
    $caseEOk = ($LASTEXITCODE -eq 0) -and (Test-Path -LiteralPath $lgE) -and (([System.IO.File]::ReadAllText($lgE)).Trim() -eq $newJson)
    Assert-True 'Invoke-GuardPolicyTransaction commits cleanly inside [CmdletBinding()] script invoked via &' `
        $caseEOk ('exit=' + $LASTEXITCODE + ' lgExists=' + (Test-Path -LiteralPath $lgE))
}
finally {
    Remove-Item -LiteralPath $tmpTxDir -Recurse -Force -ErrorAction SilentlyContinue
}

Assert-True '14-apply-policy uses PolicyCommitted transaction; 07-mode resolves V2rayNRoot safely; 06-boot-guard propagates rollback exit code' `
    (($applyPol -match 'Invoke-GuardPolicyTransaction') -and ($applyPol -match '\$txResult\.PolicyCommitted') -and `
     ($mode07Raw -match 'function Resolve-EffectiveV2rayNRoot') -and ($mode07Raw -match '\$script:V2rayNRoot = Resolve-EffectiveV2rayNRoot') -and `
     ($boot06Raw -match '\$bootGuardExit') -and ($boot06Raw -match 'exit \$bootGuardExit')) `
    'transaction/V2rayNRoot/boot-guard exit propagation checks failed'

# ---------------------------------------------------------------- 21. PS 5.1 quarantine JSON self-healing & scripts\ default Root
$tmpQDir = Join-Path $env:TEMP ('ainguard-quarantine-test-' + $PID)
New-Item -ItemType Directory -Path $tmpQDir -Force | Out-Null
try {
    $qTmpFile = Join-Path $tmpQDir 'auto-disabled-outbound-allow.json'
    $corruptNestedJson = @'
[
  {
    "value": [
      {
        "value": [
          { "value": " ", "Count": 2 },
          { "Name": "RuleA", "DisplayName": "Microsoft Store", "QuarantinedAt": "2026-11-18T19:01:49" }
        ],
        "Count": 2
      },
      { "Name": "RuleB", "DisplayName": "WebExperience", "QuarantinedAt": "2026-11-20T10:00:00" }
    ],
    "Count": 2
  },
  { "Name": "RuleA", "DisplayName": "Microsoft Store", "QuarantinedAt": "2026-11-24T17:17:49" }
]
'@
    [System.IO.File]::WriteAllText($qTmpFile, $corruptNestedJson, (New-Object System.Text.UTF8Encoding($false)))
    $qHealed = Read-GuardQuarantineList -Path $qTmpFile
    $healedNames = @($qHealed.Items | ForEach-Object { $_.Name })
    Assert-True 'Read-GuardQuarantineList unwraps PS 5.1 nested value arrays, drops garbage, and deduplicates by Name' `
        ($qHealed.NeedsRewrite -and ($healedNames.Count -eq 2) -and ($healedNames[0] -eq 'RuleA') -and ($healedNames[1] -eq 'RuleB')) `
        ('NeedsRewrite=' + $qHealed.NeedsRewrite + ' names=' + ($healedNames -join ','))

    $roundTripOk = $true
    $roundTripMsg = ''
    foreach ($cnt in @(0, 1, 2, 3)) {
        $batch = New-Object System.Collections.Generic.List[object]
        for ($i = 1; $i -le $cnt; $i++) {
            $batch.Add([pscustomobject]@{
                Name          = ('Rule' + $i)
                DisplayName   = ('Display ' + $i)
                QuarantinedAt = '2026-11-24T19:30:00Z'
            })
        }
        Write-GuardQuarantineList -Path $qTmpFile -Items ([object[]]$batch.ToArray())
        $writtenRaw = [System.IO.File]::ReadAllText($qTmpFile, [System.Text.Encoding]::UTF8)
        $reRead = Read-GuardQuarantineList -Path $qTmpFile
        $isArrayText = $writtenRaw.TrimStart().StartsWith('[')
        $hasWrapper = ($writtenRaw -match '"value"\s*:') -or ($writtenRaw -match '"Count"\s*:')
        if ((-not $isArrayText) -or $hasWrapper -or $reRead.NeedsRewrite -or (@($reRead.Items).Count -ne $cnt)) {
            $roundTripOk = $false
            $roundTripMsg = ('cnt=' + $cnt + ' array=' + $isArrayText + ' wrapper=' + $hasWrapper + ' needsRewrite=' + $reRead.NeedsRewrite + ' got=' + @($reRead.Items).Count)
            break
        }
    }
    Assert-True 'Write-GuardQuarantineList writes flat JSON arrays for 0/1/2/3 items without PS 5.1 value wrapper' `
        $roundTripOk $roundTripMsg
}
finally {
    Remove-Item -LiteralPath $tmpQDir -Recurse -Force -ErrorAction SilentlyContinue
}

$reg12Raw = [System.IO.File]::ReadAllText((Join-Path $repo 'scripts\12-regression.ps1'), [System.Text.Encoding]::UTF8)
$acl13Raw = [System.IO.File]::ReadAllText((Join-Path $repo 'scripts\13-harden-acl.ps1'), [System.Text.Encoding]::UTF8)
$quarantineWiredOk = ($mode07Raw -match 'Read-GuardQuarantineList') -and ($mode07Raw -match 'Write-GuardQuarantineList') -and `
    ($mode07Raw -notmatch '@\(Get-Content -LiteralPath \$quarantineFile') -and ($mode07Raw -notmatch '\$qList \| ConvertTo-Json') -and `
    ($rollback -match 'Read-GuardQuarantineList') -and `
    ($applyPol -match 'Read-GuardQuarantineList') -and ($applyPol -notmatch '@\(Get-Content -LiteralPath \$qFile')
Assert-True '07-mode, 09-rollback, and 14-apply-policy all read/write quarantine list via Read/Write-GuardQuarantineList' `
    $quarantineWiredOk 'quarantine helper wiring incomplete'

$scriptsRootResolveOk = ($mode07Raw -match "\(Split-Path -Leaf \`$PSScriptRoot\) -ieq 'scripts'") -and `
    ($reg12Raw -match "\(Split-Path -Leaf \`$PSScriptRoot\) -ieq 'scripts'") -and `
    ($acl13Raw -match "\(Split-Path -Leaf \`$PSScriptRoot\) -ieq 'scripts'") -and `
    ($applyPol -match "\(Split-Path -Leaf \`$PSScriptRoot\) -ieq 'scripts'") -and `
    ($reg12Raw -match 'if \(-not \$cnFileExists\)') -and ($reg12Raw -match 'if \(\$before -lt 1000\)')
Assert-True 'scripts\ entrypoints resolve parent install Root and 12-regression Check 7 guards missing cn-ipv4.txt' `
    $scriptsRootResolveOk 'default Root resolution or Check 7 guard missing'

$libCommonAclRaw = [System.IO.File]::ReadAllText((Join-Path $repo 'scripts\lib-guard-common.ps1'), [System.Text.Encoding]::UTF8)
Assert-True 'Enter-GuardWriteLock supports PowerShell 7 MutexAcl::Create alongside PS 5.1 Mutex ctor' `
    (($libCommonAclRaw -match 'System\.Threading\.MutexAcl') -and ($libCommonAclRaw -match 'New-Object System\.Threading\.Mutex\(') -and ($libCommonAclRaw -match 'if \(-not \$mtx\)')) `
    'MutexAcl / null guard missing in lib-guard-common.ps1'

# ---------------------------------------------------------------- 22. Anti-PII / local path & personal IP leak gate
$piiMarkers = @(
    ('C:' + [char]92 + 'Us' + 'ers' + [char]92 + '86' + '198'),
    ('deepseek-' + 'harness'),
    ('default-' + 'workspace'),
    ('183.' + '188.' + '38.12'),
    ('20.' + '89.' + '232.246'),
    ('192.168.' + '1.165')
)
$piiFiles = New-Object System.Collections.Generic.List[string]
foreach ($rootMd in @(Get-ChildItem -LiteralPath $repo -Filter '*.md' -File -ErrorAction SilentlyContinue)) {
    $piiFiles.Add($rootMd.FullName)
}
foreach ($subDir in @('scripts', 'docs', 'tests')) {
    $subPath = Join-Path $repo $subDir
    if (Test-Path -LiteralPath $subPath) {
        foreach ($sf in @(Get-ChildItem -LiteralPath $subPath -Recurse -File -ErrorAction SilentlyContinue)) {
            if ($sf.Extension -in @('.md', '.ps1', '.bat')) { $piiFiles.Add($sf.FullName) }
        }
    }
}
$guiDirPath = Join-Path $repo 'gui'
if (Test-Path -LiteralPath $guiDirPath) {
    foreach ($gf in @(Get-ChildItem -LiteralPath $guiDirPath -Recurse -File -ErrorAction SilentlyContinue)) {
        if ($gf.FullName -match '\\(obj|bin)\\') { continue }
        if ($gf.Extension -in @('.cs', '.xaml', '.csproj', '.ps1')) { $piiFiles.Add($gf.FullName) }
    }
}
$piiHits = New-Object System.Collections.Generic.List[string]
foreach ($pf in $piiFiles) {
    $pTxt = [System.IO.File]::ReadAllText($pf, [System.Text.Encoding]::UTF8)
    foreach ($mk in $piiMarkers) {
        if ($pTxt.IndexOf($mk, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            $piiHits.Add((Split-Path -Leaf $pf) + ':' + $mk)
        }
    }
}
Assert-True 'Repository docs, scripts, tests, and GUI contain zero personal paths or private IPs' `
    ($piiHits.Count -eq 0) ($piiHits -join ' | ')

# ---------------------------------------------------------------- 23. Opt-in candidate node whitelist helpers & wiring
$tmpCandDir = Join-Path ([System.IO.Path]::GetTempPath()) ('ai-guard-cand-test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmpCandDir -Force | Out-Null
try {
    $candJsonPath = Join-Path $tmpCandDir 'candidate-nodes.json'
    $missingCand = Read-GuardCandidateNodes -Path $candJsonPath
    [System.IO.File]::WriteAllText($candJsonPath, '{corrupt', (New-Object System.Text.UTF8Encoding($false)))
    $corruptCand = Read-GuardCandidateNodes -Path $candJsonPath

    Write-GuardCandidateNodes -Path $candJsonPath `
        -Ips @('198.51.100.10', '203.0.113.20', '127.0.0.1', '192.168.1.10', '10.0.0.1', '999.1.1.1') `
        -TcpPorts @('443', '0', '70000', 'abc') `
        -UdpPorts @('20000-30000', '500-100')
    $loadedCand = Read-GuardCandidateNodes -Path $candJsonPath
    $candFilterOk = (-not $missingCand.Enabled) -and (-not $corruptCand.Enabled) -and $loadedCand.Enabled -and `
        ($loadedCand.Ips.Count -eq 2) -and ($loadedCand.Ips -contains '198.51.100.10') -and ($loadedCand.Ips -contains '203.0.113.20') -and `
        ($loadedCand.TcpPorts.Count -eq 1) -and ($loadedCand.TcpPorts[0] -eq '443') -and `
        ($loadedCand.UdpPorts.Count -eq 1) -and ($loadedCand.UdpPorts[0] -eq '20000-30000')

    # Verify single-item round-trip stays clean array in both PS 5.1 and PS 7.x
    Write-GuardCandidateNodes -Path $candJsonPath -Ips @('198.51.100.99') -TcpPorts @('8443') -UdpPorts @()
    $singleCand = Read-GuardCandidateNodes -Path $candJsonPath
    $singleCandOk = $singleCand.Enabled -and ($singleCand.Ips.Count -eq 1) -and ($singleCand.Ips[0] -eq '198.51.100.99') -and `
        ($singleCand.TcpPorts.Count -eq 1) -and ($singleCand.TcpPorts[0] -eq '8443') -and ($singleCand.UdpPorts.Count -eq 0)

    Assert-True 'Read/Write-GuardCandidateNodes validates public IPs & ports, fails closed, and round-trips single-item arrays' `
        ($candFilterOk -and $singleCandOk) `
        ('filterOk=' + $candFilterOk + ' singleOk=' + $singleCandOk + ' ips=' + ($loadedCand.Ips -join ','))
}
finally {
    Remove-Item -LiteralPath $tmpCandDir -Recurse -Force -ErrorAction SilentlyContinue
}

$sync10Raw = [System.IO.File]::ReadAllText((Join-Path $repo 'scripts\10-sync-node-rule.ps1'), [System.Text.Encoding]::UTF8)
$candWireOk = ($sync10Raw -match '\[switch\]\$IncludeAllNodes') -and ($sync10Raw -match '\[switch\]\$ClearCandidateNodes') -and `
    ($sync10Raw -match "\(Split-Path -Leaf \`$PSScriptRoot\) -ieq 'scripts'") -and `
    ($sync10Raw -match 'mode=ro') -and ($sync10Raw -match 'AI-Guard-Allow-Candidates-') -and `
    ($sync10Raw -match '-NodeIps \$foreignNodeIps') -and `
    ($sync10Raw -match 'PRAGMA table_info\(ProfileItem\)') -and ($sync10Raw -match 'ProtoExtra') -and `
    ($sync10Raw -match 'Merge-GuardPortSpecs') -and `
    ($mode07Raw -match 'Read-GuardCandidateNodes') -and ($mode07Raw -match 'AI-Guard-Allow-Candidates-') -and `
    ($mode07Raw -match '\$isCandidateRule') -and ($rollback -match 'candidate-nodes\.json')
Assert-True '10-sync-node-rule, 07-mode, and 09-rollback wire opt-in candidate node whitelist and foreign-block exemption' `
    $candWireOk 'candidate node wiring check failed'

# ---------------------------------------------------------------- 24. Merge-GuardPortSpecs & ProtoExtra.Ports extraction
$mergedSample = Merge-GuardPortSpecs -Specs @('60000', '35000', '35000-39000', '38000-40000', '60000:63000', '443', '444', '0', 'abc', '900-100')
$mergedSingle = Merge-GuardPortSpecs -Specs @('443')
$mergedEmpty = Merge-GuardPortSpecs -Specs @()
$mergeOk = ($mergedSample -is [System.Array]) -and ($mergedSample.Count -eq 3) -and `
    ($mergedSample[0] -eq '443-444') -and ($mergedSample[1] -eq '35000-40000') -and ($mergedSample[2] -eq '60000-63000') -and `
    ($mergedSingle -is [System.Array]) -and ($mergedSingle.Count -eq 1) -and ($mergedSingle[0] -eq '443') -and `
    ($mergedEmpty -is [System.Array]) -and ($mergedEmpty.Count -eq 0)
Assert-True 'Merge-GuardPortSpecs merges overlapping/adjacent ports and preserves array shape for 0/1/N specs' `
    $mergeOk ('sample=' + ($mergedSample -join ',') + ' singleCount=' + $mergedSingle.Count + ' emptyCount=' + $mergedEmpty.Count)

$pyTestExe = ''
foreach ($candPy in @('python', 'python3', 'py')) {
    $cmdPy = Get-Command $candPy -ErrorAction SilentlyContinue
    if ($cmdPy) { $pyTestExe = $cmdPy.Source; break }
}
Assert-True 'Python 3 is available to run Get-V2rayNCandidateNodes SQLite test' ([bool]$pyTestExe) 'python executable not found'

$syncAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $repo 'scripts\10-sync-node-rule.ps1'), [ref]$null, [ref]$null)
$candFnAst = $syncAst.FindAll({ param($n) ($n -is [System.Management.Automation.Language.FunctionDefinitionAst]) -and ($n.Name -eq 'Get-V2rayNCandidateNodes') }, $true) | Select-Object -First 1
Assert-True 'Get-V2rayNCandidateNodes AST definition found in 10-sync-node-rule.ps1' ($null -ne $candFnAst) 'function AST missing'
if ($candFnAst -and $pyTestExe) {
    . ([scriptblock]::Create($candFnAst.Extent.Text))
    $tmpDbDir = Join-Path ([System.IO.Path]::GetTempPath()) ('ai-guard-db-test-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmpDbDir -Force | Out-Null
    try {
        $db1 = Join-Path $tmpDbDir 'v7.db'
        $db2 = Join-Path $tmpDbDir 'legacy.db'
        $mkDbPy = Join-Path $tmpDbDir 'mkdb.py'
        [System.IO.File]::WriteAllText($mkDbPy, @'
import sqlite3, sys
c1 = sqlite3.connect(sys.argv[1])
c1.execute("CREATE TABLE ProfileItem (ConfigType INT, Address TEXT, Port INT, Ports TEXT, Network TEXT, Alpn TEXT, ProtoExtra TEXT)")
c1.executemany("INSERT INTO ProfileItem VALUES (?,?,?,?,?,?,?)", [
    (7, '198.51.100.10', 35000, None, '', '', '{"SalamanderPass":"","Ports":"35000-39000"}'),
    (7, '203.0.113.20', 60000, '', '', '', '{"Ports":"60000:63000"}'),
    (7, '198.51.100.11', 25000, '25000-25100', '', '', None),
    (5, '198.51.100.12', 443, None, 'tcp', '', '{"Flow":"xtls-rprx-vision"}'),
])
c1.commit(); c1.close()

c2 = sqlite3.connect(sys.argv[2])
c2.execute("CREATE TABLE ProfileItem (ConfigType INT, Address TEXT, Port INT, Ports TEXT, Network TEXT, Alpn TEXT)")
c2.execute("INSERT INTO ProfileItem VALUES (?,?,?,?,?,?)", (7, '198.51.100.20', 443, '20000-20010', '', ''))
c2.commit(); c2.close()
'@, (New-Object System.Text.UTF8Encoding($false)))
        & $pyTestExe $mkDbPy $db1 $db2
        $res1 = Get-V2rayNCandidateNodes -DbPath $db1
        $res2 = Get-V2rayNCandidateNodes -DbPath $db2
        $db1Ok = ($res1.Ips.Count -eq 4) -and `
            (($res1.UdpPorts -join ',') -eq '25000-25100,35000-39000,60000-63000') -and `
            (($res1.TcpPorts -join ',') -eq '443,25000,35000,60000')
        $db2Ok = ($res2.Ips.Count -eq 1) -and (($res2.UdpPorts -join ',') -eq '443,20000-20010')
        Assert-True 'Get-V2rayNCandidateNodes extracts and merges ProtoExtra.Ports on v2rayN 7.x DB and supports legacy schema without ProtoExtra' `
            ($db1Ok -and $db2Ok) `
            ('db1Udp=' + ($res1.UdpPorts -join ',') + ' db1Tcp=' + ($res1.TcpPorts -join ',') + ' db2Udp=' + ($res2.UdpPorts -join ','))

        # ---------------------------------------------------------------- 25. Temporary IPv6 node sync & policy wiring
        $v6PassAll = (Test-GuardPublicNodeIpv6 -IpStr '2001:db8::1') -and `
            (Test-GuardPublicNodeIpv6 -IpStr '2400:3200::1') -and `
            (Test-GuardPublicNodeIpv6 -IpStr '[2606:4700::1]')
        $v6RejectBad = $true
        foreach ($badV6 in @('::', '::1', 'fe80::1', 'fc00::1', 'fd12::1', 'ff02::1', '::ffff:192.0.2.1', '198.51.100.10', '')) {
            if (Test-GuardPublicNodeIpv6 -IpStr $badV6) { $v6RejectBad = $false }
        }
        Assert-True 'Test-GuardPublicNodeIpv6 accepts global unicast 2000::/3 and rejects loopback/ULA/link-local/multicast/IPv4' `
            ($v6PassAll -and $v6RejectBad) ('passAll=' + $v6PassAll + ' rejectBad=' + $v6RejectBad)

        $v6CandPath = Join-Path $tmpDbDir 'cand-v6.json'
        Write-GuardCandidateNodes -Path $v6CandPath `
            -Ips @('198.51.100.10') `
            -Ipv6Ips @('2001:DB8::1', '2001:db8::2', 'fe80::1', 'fd12::1') `
            -TcpPorts @('443') `
            -UdpPorts @()
        $v6CandLoaded = Read-GuardCandidateNodes -Path $v6CandPath
        $v6OnlyPath = Join-Path $tmpDbDir 'cand-v6-only.json'
        Write-GuardCandidateNodes -Path $v6OnlyPath -Ips @() -Ipv6Ips @('2001:DB8::9') -TcpPorts @('8443') -UdpPorts @()
        $v6OnlyLoaded = Read-GuardCandidateNodes -Path $v6OnlyPath
        $v6RoundTripOk = $v6CandLoaded.Enabled -and ($v6CandLoaded.Ips.Count -eq 1) -and `
            ($v6CandLoaded.Ipv6Ips.Count -eq 2) -and ($v6CandLoaded.Ipv6Ips[0] -eq '2001:db8::1') -and ($v6CandLoaded.Ipv6Ips[1] -eq '2001:db8::2') -and `
            $v6OnlyLoaded.Enabled -and ($v6OnlyLoaded.Ips.Count -eq 0) -and ($v6OnlyLoaded.Ipv6Ips.Count -eq 1) -and ($v6OnlyLoaded.Ipv6Ips[0] -eq '2001:db8::9')
        Assert-True 'Write/Read-GuardCandidateNodes normalizes and round-trips IPv6 candidate IPs alongside IPv4 and IPv6-only sets' `
            $v6RoundTripOk ('v6=' + ($v6CandLoaded.Ipv6Ips -join ',') + ' v6Only=' + $v6OnlyLoaded.Enabled)

        $dbV6 = Join-Path $tmpDbDir 'v6-nodes.db'
        $mkV6Py = Join-Path $tmpDbDir 'mkv6.py'
        [System.IO.File]::WriteAllText($mkV6Py, @'
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
c.execute("CREATE TABLE ProfileItem (ConfigType INT, Address TEXT, Port INT, Ports TEXT, Network TEXT, Alpn TEXT, ProtoExtra TEXT)")
c.executemany("INSERT INTO ProfileItem VALUES (?,?,?,?,?,?,?)", [
    (5, '198.51.100.30', 443, None, 'raw', '', '{}'),
    (5, '2001:db8::10', 2100, None, 'raw', '', '{}'),
    (5, '[2001:DB8::20]', 2101, None, 'raw', '', '{}'),
    (5, 'fe80::1', 2102, None, 'raw', '', '{}'),
])
c.commit(); c.close()
'@, (New-Object System.Text.UTF8Encoding($false)))
        & $pyTestExe $mkV6Py $dbV6
        $resV4Only = Get-V2rayNCandidateNodes -DbPath $dbV6
        $resWithV6 = Get-V2rayNCandidateNodes -DbPath $dbV6 -IncludeIpv6
        $candV6Ok = ($resV4Only.Ips.Count -eq 1) -and ($resV4Only.Ipv6Ips.Count -eq 0) -and `
            ($resWithV6.Ips.Count -eq 1) -and ($resWithV6.Ipv6Ips.Count -eq 2) -and `
            (($resWithV6.Ipv6Ips -join ',') -eq '2001:db8::10,2001:db8::20') -and `
            (($resWithV6.TcpPorts -join ',') -eq '443,2100-2101')
        Assert-True 'Get-V2rayNCandidateNodes keeps IPv6 excluded by default and extracts public IPv6 nodes when -IncludeIpv6 is passed' `
            $candV6Ok ('defaultV6=' + $resV4Only.Ipv6Ips.Count + ' optInV6=' + ($resWithV6.Ipv6Ips -join ','))

        $apply14Raw = [System.IO.File]::ReadAllText((Join-Path $repo 'scripts\14-apply-policy.ps1'), [System.Text.Encoding]::UTF8)
        $mode07Updated = [System.IO.File]::ReadAllText((Join-Path $repo 'scripts\07-mode.ps1'), [System.Text.Encoding]::UTF8)
        $sync10Updated = [System.IO.File]::ReadAllText((Join-Path $repo 'scripts\10-sync-node-rule.ps1'), [System.Text.Encoding]::UTF8)
        $v6WireOk = ($apply14Raw -match '\$TemporaryIpv6') -and ($apply14Raw -match 'AI-Guard-Allow-DHCPv6') -and `
            ($apply14Raw -match 'AI-Guard-Allow-NDP') -and ($apply14Raw -match '0x20') -and `
            ($mode07Updated -match 'AI-Guard-Allow-DHCPv6') -and ($mode07Updated -match 'RA\[46\]=') -and `
            ($mode07Updated -match '/128') -and ($sync10Updated -match '-IncludeIpv6:\$allowIpv6Nodes') -and `
            ($sync10Updated -match '/128')
        Assert-True '14-apply-policy, 07-mode, and 10-sync-node-rule wire temporary IPv6 bootstrap, DisabledComponents=0x20, RA[46]=, and /128 host routes' `
            $v6WireOk 'temporary IPv6 wiring check failed'

        $vltRaw = [System.IO.File]::ReadAllText((Join-Path $repo 'scripts\verify-leak-test.ps1'), [System.Text.Encoding]::UTF8)
        $ver03Raw = [System.IO.File]::ReadAllText((Join-Path $repo 'scripts\03-verify.ps1'), [System.Text.Encoding]::UTF8)
        $singTunOk = ($vltRaw -notmatch 'wintun\|singbox\|xray') -and `
            ($reg12Raw -notmatch 'wintun\|singbox\|xray') -and `
            ($ver03Raw -notmatch 'wintun\|singbox\|xray') -and `
            ($vltRaw -match 'sing-tun') -and ($vltRaw -match '\$_\.Name -notmatch') -and `
            ($reg12Raw -match 'sing-tun') -and ($ver03Raw -match 'sing-tun')
        Assert-True 'verify-leak-test, 12-regression, and 03-verify exclude sing-tun adapters and TUN names from physical NIC probes' `
            $singTunOk 'sing-tun physical adapter exclusion check failed'

        # ---------------------------------------------------------------- 26. Queued event task (Opt A) & pinned primary node allowlist (Opt B)
        $modeEventQueueOk = ($mode07Updated -match '<MultipleInstancesPolicy>Queue</MultipleInstancesPolicy>') -and `
            ($mode07Updated -notmatch '<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>') -and `
            ($mode07Updated -match 'function Sync-ForeignPhysicalBlockIfNeeded') -and `
            ($mode07Updated -match 'Sync-NodeRuleFast -Analysis \$lateAnalysis[^\r\n]*[\r\n]+\s+Sync-ForeignPhysicalBlockIfNeeded -RuleStates \$lateAnalysis\.States')
        Assert-True '07-mode uses MultipleInstancesPolicy=Queue on AI-Guard-Mode-Event and refreshes Foreign-Physical after late-settle node sync' `
            $modeEventQueueOk 'event queue or late-settle foreign-block sync wiring missing'

        $pinWireOk = ($sync10Updated -match '\[switch\]\$PinCurrentNode') -and ($sync10Updated -match '\[switch\]\$ClearPinnedNodes') -and `
            ($sync10Updated -match 'pinned-nodes\.json') -and ($sync10Updated -match 'AI-Guard-Allow-Pinned-') -and `
            ($sync10Updated -match 'function Sync-AllowlistCoreRules') -and `
            ($mode07Updated -match '\$isPinnedRule') -and ($mode07Updated -match 'AI-Guard-Allow-Pinned-') -and `
            ($mode07Updated -match 'pinned nodes\s*:') -and ($mode07Updated -match 'pinned-nodes\.json') -and `
            ($rollback -match 'pinned-nodes\.json') -and `
            ($libCommonAclRaw -match "'candidate-nodes\.json'") -and ($libCommonAclRaw -match "'pinned-nodes\.json'")
        Assert-True '10-sync-node-rule, 07-mode, 09-rollback, and lib-guard-common wire pinned node allowlist, authorization, ACL audit, and cleanup' `
            $pinWireOk 'pinned node allowlist wiring check failed'

        $pinTmpPath = Join-Path $tmpDbDir 'pinned-nodes.json'
        $p1V4 = @('198.51.100.42')
        $p1Tcp = Merge-GuardPortSpecs -Specs @('443')
        $p1Udp = Merge-GuardPortSpecs -Specs @()
        Write-GuardCandidateNodes -Path $pinTmpPath -Ips $p1V4 -Ipv6Ips @() -TcpPorts $p1Tcp -UdpPorts $p1Udp
        $loadedPin1 = Read-GuardCandidateNodes -Path $pinTmpPath
        $p2V4 = @(@($loadedPin1.Ips) + @('198.51.100.42') | Sort-Object -Unique)
        $p2Tcp = Merge-GuardPortSpecs -Specs (@($loadedPin1.TcpPorts) + @('25000'))
        $p2Udp = Merge-GuardPortSpecs -Specs (@($loadedPin1.UdpPorts) + @('25000'))
        Write-GuardCandidateNodes -Path $pinTmpPath -Ips $p2V4 -Ipv6Ips @() -TcpPorts $p2Tcp -UdpPorts $p2Udp
        $loadedPin2 = Read-GuardCandidateNodes -Path $pinTmpPath
        $pinMergeOk = $loadedPin1.Enabled -and $loadedPin2.Enabled -and `
            ($loadedPin2.Ips.Count -eq 1) -and ($loadedPin2.Ips[0] -eq '198.51.100.42') -and `
            (($loadedPin2.TcpPorts -join ',') -eq '443,25000') -and `
            (($loadedPin2.UdpPorts -join ',') -eq '25000')
        Assert-True 'Pinned node additive merge preserves prior ports and accumulates new TCP/UDP ports cleanly' `
            $pinMergeOk ('ips=' + ($loadedPin2.Ips -join ',') + ' tcp=' + ($loadedPin2.TcpPorts -join ',') + ' udp=' + ($loadedPin2.UdpPorts -join ','))

        $shield15Path = Join-Path $repo 'scripts\15-webrtc-browser-shield.ps1'
        $shield15Raw = [System.IO.File]::ReadAllText($shield15Path, [System.Text.Encoding]::UTF8)
        $shieldFailClosedOk = ($shield15Raw -match 'if \(-not \$isAdmin -and \(-not \$DryRun -or \$Verify -or \$Remove\)\)') -and `
            ($shield15Raw -match 'Get-NetAdapter -ErrorAction Stop') -and `
            ($shield15Raw -match 'exit 5') -and `
            ($shield15Raw -match '-DryRun is read-only and may run non-elevated')
        Assert-True '15-webrtc-browser-shield enforces elevation on Apply/Remove/Verify, keeps non-elevated -DryRun, and documents mode rules' `
            $shieldFailClosedOk 'elevation/DryRun/.NOTES check failed in 15-webrtc-browser-shield.ps1'

        # Behavioral test 1: Get-NetAdapter failure under -DryRun must fail closed with exit 5
        $shieldHost = (Get-Process -Id $PID).Path
        $escShield = $shield15Path.Replace("'", "''")
        $shimCmd = "function global:Get-NetAdapter { throw 'simulated CIM failure' }; & '$escShield' -DryRun -Quiet; exit `$LASTEXITCODE"
        & $shieldHost -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command $shimCmd | Out-Null
        $shimRc = $LASTEXITCODE
        Assert-True '15-webrtc-browser-shield exits 5 (fail-closed) when Get-NetAdapter throws under -DryRun' `
            ($shimRc -eq 5) ('exit=' + $shimRc)

        # Behavioral test 2: -DryRun exits 0 cleanly, and non-elevated -Verify exits 5 cleanly
        & $shieldHost -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $shield15Path -DryRun -Quiet | Out-Null
        $dryRc = $LASTEXITCODE
        $curPrincipal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
        $curIsAdmin = $curPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        if (-not $curIsAdmin) {
            & $shieldHost -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $shield15Path -Verify -Quiet | Out-Null
            $verRc = $LASTEXITCODE
            Assert-True 'Non-elevated -DryRun succeeds (exit 0) while -Verify fails closed (exit 5)' `
                (($dryRc -eq 0) -and ($verRc -eq 5)) ('dryRc=' + $dryRc + ' verRc=' + $verRc)
        }
        else {
            Assert-True '-DryRun preview executes cleanly (exit 0)' ($dryRc -eq 0) ('dryRc=' + $dryRc)
        }

        # Behavioral truth-table test for 07-mode Show-Status $wrtcFwOk predicate
        $wrtcStatusUsesRegOk = ($mode07Updated -match '\$wrtcFwOk = \(\$ruleStates\.ContainsKey\(''AI-Guard-Block-WebRTC-UDP''\)') -and `
            ($mode07Updated -match '\$ruleStates\.ContainsKey\(''AI-Guard-Block-WebRTC-TCP''\)') -and `
            ($mode07Updated -notmatch '\$wrtcUdp\s*=\s*Get-GuardRule')
        $wrtcExprMatch = [regex]::Match($mode07Updated, '\$wrtcFwOk = (\(\$ruleStates\.ContainsKey\(''AI-Guard-Block-WebRTC-UDP''\)[\s\S]*?''AI-Guard-Block-WebRTC-TCP''\]\))')
        $wrtcMatrixOk = $false
        if ($wrtcExprMatch.Success) {
            $evalPred = [scriptblock]::Create('param([hashtable]$ruleStates) return [bool]' + $wrtcExprMatch.Groups[1].Value)
            $rBoth  = & $evalPred @{ 'AI-Guard-Block-WebRTC-UDP' = $true;  'AI-Guard-Block-WebRTC-TCP' = $true }
            $rNoUdp = & $evalPred @{ 'AI-Guard-Block-WebRTC-UDP' = $false; 'AI-Guard-Block-WebRTC-TCP' = $true }
            $rNoTcp = & $evalPred @{ 'AI-Guard-Block-WebRTC-UDP' = $true;  'AI-Guard-Block-WebRTC-TCP' = $false }
            $rEmpty = & $evalPred @{}
            $wrtcMatrixOk = $rBoth -and (-not $rNoUdp) -and (-not $rNoTcp) -and (-not $rEmpty)
        }
        Assert-True '07-mode Show-Status reads WebRTC FW status from Registry ruleStates and enforces both UDP and TCP active' `
            ($wrtcStatusUsesRegOk -and $wrtcMatrixOk) ('regWire=' + $wrtcStatusUsesRegOk + ' matrix=' + $wrtcMatrixOk)

        # ---------------------------------------------------------------- 27. Hotspot switch P0-P2 behavioral & wiring gates
        $mode07Path = Join-Path $repo 'scripts\07-mode.ps1'
        $mode07Tokens = $null
        $mode07ParseErrs = $null
        $mode07Ast = [System.Management.Automation.Language.Parser]::ParseFile($mode07Path, [ref]$mode07Tokens, [ref]$mode07ParseErrs)
        Assert-True '07-mode.ps1 parses with zero AST errors for Section 27 behavioral extraction' `
            ($mode07ParseErrs.Count -eq 0) ('parseErrs=' + $mode07ParseErrs.Count)

        $fnNamesToExtract = @(
            'Get-IPv4MaskBytes',
            'Get-IPv4PrefixFromMask',
            'Get-IPv4NetworkText',
            'ConvertTo-IPv4CidrSet',
            'Test-TunLocalAddressDrift',
            'Parse-Ipv4RouteTableFast',
            'Test-EventCoalesceState',
            'Write-EventCoalesceState',
            'Test-ShieldDriftFast'
        )
        $extractedFns = @{}
        foreach ($fnDef in @($mode07Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true))) {
            if ($fnNamesToExtract -contains $fnDef.Name) {
                $extractedFns[$fnDef.Name] = $fnDef.Extent.Text
            }
        }
        $missingFns = @($fnNamesToExtract | Where-Object { -not $extractedFns.ContainsKey($_) })
        Assert-True '07-mode.ps1 exports all Section 27 helper functions' `
            ($missingFns.Count -eq 0) ('missing=' + ($missingFns -join ','))

        if ($missingFns.Count -eq 0) {
            # Evaluate extracted helpers in an isolated child scope via dot-sourced scriptblock
            $evalSrc = ($fnNamesToExtract | ForEach-Object { $extractedFns[$_] }) -join "`r`n`r`n"
            . ([scriptblock]::Create($evalSrc))

            # 27a. P0-1: Test-ShieldDriftFast behavioral test (multi-core union + stray sweep + missing NIC/port + PS 5.1 decoy files)
            $mockV2Root = Join-Path $tmpDbDir 'mock-v2rayN'
            foreach ($relExe in @(
                'bin\xray\xray.exe',
                'bin\sing_box\sing-box.exe',
                'bin\mihomo\mihomo.exe',
                'bin\mihomo\mihomo-windows-amd64-v1.exe',
                'bin\cache.db',
                'bin\geoip.dat',
                'bin\xray\README.md',
                'bin\xray\wintun.dll',
                'bin\xray\xray.exe.orig'
            )) {
                $fullExe = Join-Path $mockV2Root $relExe
                New-Item -ItemType Directory -Path (Split-Path -Parent $fullExe) -Force | Out-Null
                [System.IO.File]::WriteAllText($fullExe, 'mock', (New-Object System.Text.UTF8Encoding($false)))
            }
            $savedV2Root = $V2rayNRoot
            $savedKnownTuns = $knownTunNames
            $savedStunPorts = $stunPorts
            try {
                $V2rayNRoot = $mockV2Root
                $knownTunNames = @('xray_tun', 'singbox_tun', 'mihomo_tun', 'Meta', 'Mihomo')
                $stunPorts = @(Get-StunGuardPortStrings)

                $mockNicGuid = '{11111111-2222-3333-4444-555555555555}'
                $mockPhysNics = @([pscustomobject]@{
                    Name        = 'WLAN'
                    Description = 'Mock Wi-Fi 6 Adapter'
                    Id          = $mockNicGuid
                })
                $portTokens = ($stunPorts | ForEach-Object { 'RPort=' + $_ }) -join '|'

                $buildHealthyRaw = {
                    $r = @{
                        'AI-Guard-Allow-Node-TCP' = ('v2.33|Action=Allow|Active=TRUE|Dir=Out|Protocol=6|RA4=203.0.113.10|RPort=443|App=' + (Join-Path $mockV2Root 'bin\xray\xray.exe') + '|Name=AI-Guard-Allow-Node-TCP|')
                    }
                    foreach ($bTag in @('Chrome', 'Edge')) {
                        $r[('AI-Guard-Block-WebRTC-' + $bTag + '-PhysUDP')] = ('v2.33|Action=Block|Active=TRUE|Dir=Out|Protocol=17|IF=' + $mockNicGuid + '|Name=AI-Guard-Block-WebRTC-' + $bTag + '-PhysUDP|')
                    }
                    foreach ($cTag in @('xray', 'sing-box', 'mihomo', 'mihomo-windows-amd64-v1')) {
                        foreach ($proto in @('UDP', 'TCP')) {
                            $rn = 'AI-Guard-Block-WebRTC-' + $cTag + '-CoreSTUN-' + $proto
                            $r[$rn] = ('v2.33|Action=Block|Active=TRUE|Dir=Out|' + $portTokens + '|IF=' + $mockNicGuid + '|Name=' + $rn + '|')
                        }
                    }
                    return $r
                }

                $hasHostBrowser = (
                    (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'Google\Chrome\Application\chrome.exe')) -or
                    (Test-Path -LiteralPath (Join-Path ${env:ProgramFiles(x86)} 'Google\Chrome\Application\chrome.exe')) -or
                    (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'Microsoft\Edge\Application\msedge.exe')) -or
                    (Test-Path -LiteralPath (Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe'))
                )

                if ($hasHostBrowser) {
                    $rawHealthy = & $buildHealthyRaw
                    $driftHealthy = Test-ShieldDriftFast ([pscustomobject]@{ RawByRule = $rawHealthy }) $mockPhysNics

                    $rawMissingIf = & $buildHealthyRaw
                    $rawMissingIf['AI-Guard-Block-WebRTC-sing-box-CoreSTUN-UDP'] = ('v2.33|Action=Block|Active=TRUE|Dir=Out|' + $portTokens + '|IF={99999999-9999-9999-9999-999999999999}|Name=AI-Guard-Block-WebRTC-sing-box-CoreSTUN-UDP|')
                    $driftMissingIf = Test-ShieldDriftFast ([pscustomobject]@{ RawByRule = $rawMissingIf }) $mockPhysNics

                    $rawMissingPort = & $buildHealthyRaw
                    $rawMissingPort['AI-Guard-Block-WebRTC-mihomo-CoreSTUN-TCP'] = $rawMissingPort['AI-Guard-Block-WebRTC-mihomo-CoreSTUN-TCP'].Replace('|RPort=19309', '')
                    $driftMissingPort = Test-ShieldDriftFast ([pscustomobject]@{ RawByRule = $rawMissingPort }) $mockPhysNics

                    $rawStrayCore = & $buildHealthyRaw
                    $rawStrayCore['AI-Guard-Block-WebRTC-ghostcore-CoreSTUN-UDP'] = ('v2.33|Action=Block|Active=TRUE|Dir=Out|' + $portTokens + '|IF=' + $mockNicGuid + '|Name=AI-Guard-Block-WebRTC-ghostcore-CoreSTUN-UDP|')
                    $driftStrayCore = Test-ShieldDriftFast ([pscustomobject]@{ RawByRule = $rawStrayCore }) $mockPhysNics

                    Assert-True 'Test-ShieldDriftFast returns clean for healthy multi-core standby rules and detects missing NIC, missing port, or uninstalled stray core' `
                        ((-not $driftHealthy) -and $driftMissingIf -and $driftMissingPort -and $driftStrayCore) `
                        ('healthy=' + $driftHealthy + ' missingIf=' + $driftMissingIf + ' missingPort=' + $driftMissingPort + ' stray=' + $driftStrayCore)
                }
            }
            finally {
                $V2rayNRoot = $savedV2Root
                $knownTunNames = $savedKnownTuns
                $stunPorts = $savedStunPorts
            }

            $shieldUnionOk = ($shield15Raw -match '\[string\]\$V2rayNRoot') -and `
                ($shield15Raw -match 'function Add-DiscoveredCorePath') -and `
                ($shield15Raw -match 'removed stale') -and `
                ($shield15Raw -notmatch 'Get-ChildItem -LiteralPath \$br -Recurse -Include') -and `
                ($mode07Updated -notmatch 'Get-ChildItem -LiteralPath \$br -Recurse -Include') -and `
                ($mode07Updated -match "'-V2rayNRoot',\s*\`$V2rayNRoot")
            Assert-True '15-webrtc-browser-shield and 07-mode share V2rayNRoot union core discovery and sweep uninstalled CoreSTUN rules' `
                $shieldUnionOk 'union discovery or stray CoreSTUN sweep wiring missing'

            # 27b. P0-2: Event coalescing & network-change detection behavioral test
            $coalPath = Join-Path $tmpDbDir 'event-coalesce.meta'
            $t0 = [DateTime]::SpecifyKind([DateTime]::new(2026, 12, 6, 12, 0, 0), [DateTimeKind]::Utc)
            $netA = 'gw=192.168.1.1;nics=NIC1=192.168.1.10@192.168.1.1'
            $netB = 'gw=172.20.10.1;nics=NIC2=172.20.10.2@172.20.10.1'
            $fullA1 = 'tun=1:xray_tun;net={' + $netA + '};cfg=100:1;pol=50:1;prot=0'
            $fullA2 = 'tun=1:xray_tun;net={' + $netA + '};cfg=101:2;pol=50:1;prot=0'
            $fullB1 = 'tun=1:xray_tun;net={' + $netB + '};cfg=100:1;pol=50:1;prot=0'

            $cMissing = Test-EventCoalesceState -MetaPath $coalPath -CurrentNetFp $netA -CurrentFullFp $fullA1 -WindowSeconds 5 -NowUtc $t0
            Write-EventCoalesceState -MetaPath $coalPath -NetFp $netA -FullFp $fullA1 -NowUtc $t0
            $cHit = Test-EventCoalesceState -MetaPath $coalPath -CurrentNetFp $netA -CurrentFullFp $fullA1 -WindowSeconds 5 -NowUtc $t0.AddSeconds(4.5)
            $cExpired = Test-EventCoalesceState -MetaPath $coalPath -CurrentNetFp $netA -CurrentFullFp $fullA1 -WindowSeconds 5 -NowUtc $t0.AddSeconds(6.0)
            $cNetSwitch = Test-EventCoalesceState -MetaPath $coalPath -CurrentNetFp $netB -CurrentFullFp $fullB1 -WindowSeconds 5 -NowUtc $t0.AddSeconds(1.0)
            $cCfgSwitch = Test-EventCoalesceState -MetaPath $coalPath -CurrentNetFp $netA -CurrentFullFp $fullA2 -WindowSeconds 5 -NowUtc $t0.AddSeconds(1.0)
            $cClockSkew = Test-EventCoalesceState -MetaPath $coalPath -CurrentNetFp $netA -CurrentFullFp $fullA1 -WindowSeconds 5 -NowUtc $t0.AddSeconds(-2.0)

            $coalOk = (-not $cMissing.ShouldSkip) -and (-not $cMissing.NetworkChanged) -and `
                $cHit.ShouldSkip -and (-not $cHit.NetworkChanged) -and `
                (-not $cExpired.ShouldSkip) -and (-not $cExpired.NetworkChanged) -and `
                (-not $cNetSwitch.ShouldSkip) -and $cNetSwitch.NetworkChanged -and `
                (-not $cCfgSwitch.ShouldSkip) -and (-not $cCfgSwitch.NetworkChanged) -and `
                (-not $cClockSkew.ShouldSkip)
            Assert-True 'Test-EventCoalesceState skips identical bursts within 5s, never skips network/config/window/skew changes, and flags NetworkChanged' `
                $coalOk ('hit=' + $cHit.ShouldSkip + ' exp=' + $cExpired.ShouldSkip + ' netSw=' + $cNetSwitch.NetworkChanged + ' cfgSw=' + $cCfgSwitch.ShouldSkip)

            # 27c. P0-3: Primary physical gateway metric selection & duplicate/no-gateway route wiring
            $mockRouteLines = @(
                '          0.0.0.0          0.0.0.0         On-link        172.18.0.1      0',
                '          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.10     55',
                '          0.0.0.0          0.0.0.0      172.20.10.1    172.20.10.2      25',
                '     203.0.113.10  255.255.255.255      192.168.1.1    192.168.1.10     36',
                '    198.51.100.20  255.255.255.255      192.168.1.1    192.168.1.10     36',
                '    198.51.100.20  255.255.255.255      172.20.10.1    172.20.10.2      26'
            )
            $rtParsed = Parse-Ipv4RouteTableFast -RouteLines $mockRouteLines `
                -ActivePhysGws @('192.168.1.1', '172.20.10.1') `
                -ActivePhysIps @('192.168.1.10', '172.20.10.2') `
                -ActiveTunIps @('172.18.0.1')
            $rtOk = ($rtParsed.PrimaryGateway -eq '172.20.10.1') -and ($rtParsed.PrimaryMetric -eq 25) -and `
                ($rtParsed.LiveHostGateways['203.0.113.10'].Count -eq 1) -and `
                ($rtParsed.LiveHostGateways['203.0.113.10'][0] -eq '192.168.1.1') -and `
                ($rtParsed.LiveHostGateways['198.51.100.20'].Count -eq 2)
            Assert-True 'Parse-Ipv4RouteTableFast selects lowest-metric physical gateway (ignoring TUN metric 0) and detects stale/duplicate /32 host routes' `
                $rtOk ('gw=' + $rtParsed.PrimaryGateway + ' metric=' + $rtParsed.PrimaryMetric)

            $p03WireOk = ($mode07Updated -match 'node-route-cleared\(no-gateway\)') -and `
                ($mode07Updated -match '\$curHostRoute\.Count -ne 1') -and `
                ($mode07Updated -match '\$curV6\.Count -ne 1') -and `
                ($mode07Updated -match '\[switch\]\$ForceDomainRefresh') -and `
                ($mode07Updated -match 'ForceDomainRefresh:\$script:PhysicalNetworkChanged') -and `
                ($sync10Updated -match 'Sort-Object \{ \[int\]\$_\.RouteMetric \+ \[int\]\$_\.InterfaceMetric \}') -and `
                ($sync10Updated -match '\$curHostRoute\.Count -ne 1') -and `
                ($sync10Updated -match '\$curV6Route\.Count -ne 1') -and `
                ($rollback -match "'event-coalesce\.meta'")
            Assert-True '07-mode, 10-sync-node-rule, and 09-rollback wire no-gateway route pruning, metric sort, domain cache invalidation, and coalesce cleanup' `
                $p03WireOk 'P0-3 route/domain-refresh/rollback wiring check failed'

            # 27d. P1-1: Test-TunLocalAddressDrift behavioral test (iPhone 172.20.10.x & CGNAT 100.64.x.x collisions)
            $tunRawNoLa = 'v2.33|Action=Allow|Active=TRUE|Dir=Out|IF={7D7D9015-6C82-D838-2430-F41B93B28148}|Name=AI-Guard-Allow-TUN|'
            $tunRawFull = 'v2.33|Action=Allow|Active=TRUE|Dir=Out|LA4=172.18.0.0/255.255.0.0|LA4=172.19.0.0/255.255.0.0|LA4=172.20.0.0/255.255.0.0|LA4=198.18.0.0/255.254.0.0|LA4=100.64.0.0/255.192.0.0|LA4=172.18.0.1|LA6=fc00::/7|LA6=fe80::/10|Name=AI-Guard-Allow-TUN|'
            $tunRawNo17220 = 'v2.33|Action=Allow|Active=TRUE|Dir=Out|LA4=172.18.0.0/255.255.0.0|LA4=172.19.0.0/255.255.0.0|LA4=198.18.0.0/255.254.0.0|LA4=100.64.0.0/255.192.0.0|LA4=172.18.0.1|LA6=fc00::/7|LA6=fe80::/10|Name=AI-Guard-Allow-TUN|'
            $expNormal = @('172.18.0.1', '172.18.0.0/16', '172.19.0.0/16', '172.20.0.0/16', '198.18.0.0/15', '100.64.0.0/10', 'fc00::/7', 'fe80::/10')
            $expTunDown = @('172.18.0.0/16', '172.19.0.0/16', '172.20.0.0/16', '198.18.0.0/15', '100.64.0.0/10', 'fc00::/7', 'fe80::/10')
            $expIphone = @('172.18.0.1', '172.18.0.0/16', '172.19.0.0/16', '198.18.0.0/15', '100.64.0.0/10', 'fc00::/7', 'fe80::/10')
            $expCgnat = @('172.18.0.1', '172.18.0.0/16', '172.19.0.0/16', '172.20.0.0/16', '198.18.0.0/15', 'fc00::/7', 'fe80::/10')

            $dNoLa = Test-TunLocalAddressDrift -RawRule $tunRawNoLa -ExpectedAddrs $expNormal -PhysicalIps @('192.168.1.10')
            $dNormalUp = Test-TunLocalAddressDrift -RawRule $tunRawFull -ExpectedAddrs $expNormal -PhysicalIps @('192.168.1.10')
            $dNormalDown = Test-TunLocalAddressDrift -RawRule $tunRawFull -ExpectedAddrs $expTunDown -PhysicalIps @('192.168.1.10')
            $dIphoneCollide = Test-TunLocalAddressDrift -RawRule $tunRawFull -ExpectedAddrs $expIphone -PhysicalIps @('172.20.10.2')
            $dIphoneFixed = Test-TunLocalAddressDrift -RawRule $tunRawNo17220 -ExpectedAddrs $expIphone -PhysicalIps @('172.20.10.2')
            $dReturnWifi = Test-TunLocalAddressDrift -RawRule $tunRawNo17220 -ExpectedAddrs $expNormal -PhysicalIps @('192.168.1.10')
            $dCgnatCollide = Test-TunLocalAddressDrift -RawRule $tunRawFull -ExpectedAddrs $expCgnat -PhysicalIps @('100.64.5.2')

            $tunDriftOk = $dNoLa -and (-not $dNormalUp) -and (-not $dNormalDown) -and `
                $dIphoneCollide -and (-not $dIphoneFixed) -and $dReturnWifi -and $dCgnatCollide
            Assert-True 'Test-TunLocalAddressDrift catches hotspot subnet overlap (172.20.10.x / 100.64.x.x), restores on return, and stays silent on TUN toggle' `
                $tunDriftOk ('noLa=' + $dNoLa + ' up=' + $dNormalUp + ' down=' + $dNormalDown + ' iph=' + $dIphoneCollide + ' fixed=' + $dIphoneFixed + ' ret=' + $dReturnWifi + ' cgnat=' + $dCgnatCollide)
        }

        # 27e. P1-2: DHCPv6/NDP internal classification, policy disable, and quarantine self-prune
        $v6NoQuarantineOk = ($mode07Updated -match "\`$isIpv6BootstrapRule = \(\`$ruleIdent -in @\('AI-Guard-Allow-DHCPv6', 'AI-Guard-Allow-NDP'\)\)") -and `
            ($mode07Updated -match "foreach \(\`$v6BootRule in @\('AI-Guard-Allow-DHCPv6', 'AI-Guard-Allow-NDP'\)\)") -and `
            ($mode07Updated -match "\(\[string\]\`$qItem\.Name\) -in @\('AI-Guard-Allow-DHCPv6', 'AI-Guard-Allow-NDP'\)")
        Assert-True '07-mode treats AI-Guard-Allow-DHCPv6/NDP as policy-managed internal rules and self-prunes them from rogue quarantine' `
            $v6NoQuarantineOk 'DHCPv6/NDP internal classification or self-prune missing'

        # 27f. P1-3: GUI SystemProbeService aligns with R26 spoofed/blanket AI-Guard-* rogue validation
        $probeSvcRaw = [System.IO.File]::ReadAllText((Join-Path $repo 'gui\Services\SystemProbeService.cs'), [System.Text.Encoding]::UTF8)
        $guiR26Ok = ($probeSvcRaw -match 'IsAuthorizedAiGuardRule') -and `
            ($probeSvcRaw -match 'isDangerousBlanket') -and `
            ($probeSvcRaw -match 'AI-Guard-Allow-Candidates-') -and `
            ($probeSvcRaw -match 'AI-Guard-Allow-Pinned-') -and `
            ($probeSvcRaw -match 'AI-Guard-Allow-DHCPv6') -and `
            ($probeSvcRaw -match 'ExtractRuleField\(v,\s*"Dir"\)')
        Assert-True 'GUI SystemProbeService mirrors 07-mode R26 blanket and spoofed AI-Guard-* rule validation' `
            $guiR26Ok 'SystemProbeService R26 alignment check failed'

        # 27g. P2-1 & P2-2: node-sync.meta UTF-8 no-BOM codec & no duplicate root 07-mode.ps1 in payload.zip
        $ks02Raw = [System.IO.File]::ReadAllText((Join-Path $repo 'scripts\02-killswitch.ps1'), [System.Text.Encoding]::UTF8)
        $buildGuiRaw = [System.IO.File]::ReadAllText((Join-Path $repo 'gui\build.ps1'), [System.Text.Encoding]::UTF8)
        $p2Ok = ($mode07Updated -notmatch 'nodeMeta.*-Encoding ASCII') -and `
            ($sync10Updated -notmatch 'nodeMeta.*-Encoding ASCII') -and `
            ($ks02Raw -notmatch 'node-sync\.meta.*-Encoding ASCII') -and `
            ($mode07Updated -match 'WriteAllText\(\$nodeMeta,.*UTF8Encoding\(\$false\)') -and `
            ($sync10Updated -match 'WriteAllText\(\$nodeMeta,.*UTF8Encoding\(\$false\)') -and `
            ($ks02Raw -match "WriteAllText\(\(Join-Path \`$BackupDir 'node-sync\.meta'\).*UTF8Encoding\(\`$false\)") -and `
            ($buildGuiRaw -notmatch "\`$sf\.Name -eq '07-mode\.ps1'")
        Assert-True 'node-sync.meta uses UTF-8 without BOM across 02/07/10 and gui\build.ps1 omits duplicate root 07-mode.ps1' `
            $p2Ok 'P2-1 UTF-8 codec or P2-2 payload dedup check failed'

        # 27h. No bare '(if (' subexpression bug after '&' or '-File' across scripts\*.ps1
        $bareIfHits = New-Object System.Collections.Generic.List[string]
        foreach ($sf in @(Get-ChildItem -LiteralPath (Join-Path $repo 'scripts') -Filter '*.ps1' -File)) {
            $sTxt = [System.IO.File]::ReadAllText($sf.FullName, [System.Text.Encoding]::UTF8)
            if ($sTxt -match '(?:&|-File)\s+\(if\s*\(') {
                $bareIfHits.Add($sf.Name)
            }
        }
        Assert-True 'No script uses bare (if (...) after & or -File (prevents CommandNotFoundException / false-pass exit=99)' `
            ($bareIfHits.Count -eq 0) ($bareIfHits -join ', ')

        # 28. Pre-freeze v5.9.10 multi-model audit fixes
        Write-Host ' '
        Write-Host '--- 28. Pre-freeze v5.9.10 hardening regressions ---' -ForegroundColor Cyan

        # 28a. Parse-Ipv4RouteTableFast tracks PrimaryInterfaceIp + LiveHostRoutes (same-GW dual-NIC migration)
        $sameGwLines = @(
            '          0.0.0.0          0.0.0.0         On-link        172.18.0.1      0',
            '          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.10      5',
            '          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.20     35',
            '     203.0.113.10  255.255.255.255      192.168.1.1    192.168.1.20     36'
        )
        $sameGwParsed = Parse-Ipv4RouteTableFast -RouteLines $sameGwLines `
            -ActivePhysGws @('192.168.1.1') `
            -ActivePhysIps @('192.168.1.10', '192.168.1.20') `
            -ActiveTunIps @('172.18.0.1')
        $sameGwOk = ($sameGwParsed.PrimaryGateway -eq '192.168.1.1') -and `
            ($sameGwParsed.PrimaryInterfaceIp -eq '192.168.1.10') -and `
            ($sameGwParsed.LiveHostRoutes['203.0.113.10'][0] -eq '192.168.1.1@192.168.1.20') -and `
            ($sameGwParsed.LiveHostRoutes['203.0.113.10'][0] -ne ($sameGwParsed.PrimaryGateway + '@' + $sameGwParsed.PrimaryInterfaceIp))
        Assert-True 'Parse-Ipv4RouteTableFast distinguishes interface IP when two active NICs share the same gateway' `
            $sameGwOk ('primary=' + $sameGwParsed.PrimaryGateway + '@' + $sameGwParsed.PrimaryInterfaceIp)

        # 28b. 07-mode.ps1 P1 fixes: empty-NIC shield skip, late-settle tunFlipped full Ensure-Guard, public IPv4 validation,
        #      CN-invalid Foreign-Physical rebuild, DoH-Ali -Program bind, repairFailed coalesce gate, physical-net DNS flush
        $v5910ModeOk = ($mode07Updated -match 'if \(\$nicIds\.Count -eq 0\) \{ return \$false \}') -and `
            ($mode07Updated -match 'if \(\$netLateChanged -or \(\$tunFlipped -and \$tunUp\)\)') -and `
            ($mode07Updated -match 'Test-GuardPublicNodeIpv4 -IpStr \$d') -and `
            ($mode07Updated -match 'Test-GuardPublicNodeIpv4 -IpStr \$ipText') -and `
            ($mode07Updated -match 'Test-GuardPublicNodeIpv4 -IpStr \$cleanRa') -and `
            ($mode07Updated -match 'if \(\$cnListInvalid\) \{ return \$null \}') -and `
            ($mode07Updated -match 'Resolve-CoreExecutablePath -PreferredCore') -and `
            ($mode07Updated -match '\$dohAppExact') -and `
            ($mode07Updated -match 'if \(\$dnsChanged -or \$script:PhysicalNetworkChanged\)') -and `
            ($mode07Updated -match '\(-not \$script:repairFailed\)') -and `
            ($mode07Updated -notmatch "'0-65535'")
        Assert-True '07-mode.ps1 wires all v5.9.10 hotspot, fail-closed, DoH-Program, DNS-flush, and repair-error fixes' `
            $v5910ModeOk '07-mode.ps1 v5.9.10 wiring check failed'

        # 28c. 09-rollback.ps1 restores SmartNameResolutionService and NetBT NetbiosOptions
        $rbV5910Ok = ($rollback -match 'SmartNameResolutionService') -and `
            ($rollback -match 'SmartNameResolutionPolicy') -and `
            ($rollback -match 'NetBT\\Parameters\\Interfaces') -and `
            ($rollback -match 'NetbiosOptions')
        Assert-True '09-rollback.ps1 restores captured SMHNR service key and per-interface NetBIOS state' `
            $rbV5910Ok '09-rollback.ps1 SMHNR/NetBIOS restore missing'

        # 28d. All scripts under scripts\ resolve parent $Root when located in scripts\
        $badRootScripts = New-Object System.Collections.Generic.List[string]
        foreach ($sf in @(Get-ChildItem -LiteralPath (Join-Path $repo 'scripts') -Filter '*.ps1' -File)) {
            $sTxt = [System.IO.File]::ReadAllText($sf.FullName, [System.Text.Encoding]::UTF8)
            if ($sTxt -match '\[string\]\$Root\s*=\s*\$\(if\s*\(\$PSScriptRoot\)\s*\{\s*\$PSScriptRoot\s*\}') {
                $badRootScripts.Add($sf.Name)
            }
        }
        Assert-True 'All scripts under scripts\ resolve parent install directory instead of scripts\ as default $Root' `
            ($badRootScripts.Count -eq 0) ($badRootScripts -join ', ')

        # 28e. 02-killswitch, 15-webrtc-browser-shield, lib-foreign-block, 18-route-stun-guard hardening
        $shield15Raw = [System.IO.File]::ReadAllText((Join-Path $repo 'scripts\15-webrtc-browser-shield.ps1'), [System.Text.Encoding]::UTF8)
        $libFbRaw = [System.IO.File]::ReadAllText((Join-Path $repo 'scripts\lib-foreign-block.ps1'), [System.Text.Encoding]::UTF8)
        $stun18Raw = [System.IO.File]::ReadAllText((Join-Path $repo 'scripts\18-route-stun-guard.ps1'), [System.Text.Encoding]::UTF8)
        $ksV5910Ok = ($ks02Raw -match 'function Resolve-InstallNodeAddress') -and `
            ($ks02Raw -match '\$allNodeAddresses = \$resolvedAllAddrs') -and `
            ($ks02Raw -match "'-Root', \`$Root") -and `
            ($ks02Raw -notmatch "'0-65535'") -and `
            ($sync10Updated -notmatch "'0-65535'")
        $shield15Ok = ($shield15Raw -match 'Set-NetFirewallRule -InputObject \$exists -Program \$c\.Exe') -and `
            ($shield15Raw -match 'if \(\$cores\.Count -eq 0\).*exit 2') -and `
            ($shield15Raw -match 'if \(\$applyFailed\).*exit 1')
        $fbAnd18Ok = ($libFbRaw -match '\$pl -ge 8 -and \$pl -le 32') -and `
            ($stun18Raw -match '\.restore-tmp\.') -and `
            ($stun18Raw -match 'auto-restored original live database')
        Assert-True '02-killswitch resolves all node domains, 15-shield uses in-place update + strict exit codes, lib-foreign-block enforces /8..32, 18-stun stages restore' `
            ($ksV5910Ok -and $shield15Ok -and $fbAnd18Ok) ('ks=' + $ksV5910Ok + ' s15=' + $shield15Ok + ' fb18=' + $fbAnd18Ok)

        # 28f. 12-regression, verify-leak-test, MainWindow, and read-only GUI SystemProbeService.LoadOrInferPolicy
        $reg12Raw = [System.IO.File]::ReadAllText((Join-Path $repo 'scripts\12-regression.ps1'), [System.Text.Encoding]::UTF8)
        $leakRaw = [System.IO.File]::ReadAllText((Join-Path $repo 'scripts\verify-leak-test.ps1'), [System.Text.Encoding]::UTF8)
        $mwRaw = [System.IO.File]::ReadAllText((Join-Path $repo 'gui\MainWindow.xaml.cs'), [System.Text.Encoding]::UTF8)
        $verifGuiOk = ($reg12Raw -match 'missing prefix policy entry') -and `
            ($reg12Raw -match 'could not resolve expected proxy node IP') -and `
            ($reg12Raw -match 'foreach \(\$physNic in \$physNics\)') -and `
            ($reg12Raw -match "Check 'DNS pktmon leak capture'") -and `
            ($leakRaw -match '\$script:ConnFail') -and `
            ($leakRaw -match 'exit 3') -and `
            ($mwRaw -match 'else if \(code == 3\)') -and `
            ($probeSvcRaw -notmatch 'File\.Delete\(stalePolicyPath\)')
        Assert-True '12-regression & verify-leak-test close false-green paths and SystemProbeService.LoadOrInferPolicy never deletes guard-policy.json' `
            $verifGuiOk 'verification/GUI v5.9.10 check failed'
    }
    finally {
        Remove-Item -LiteralPath $tmpDbDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

$applyPolicyRaw = [System.IO.File]::ReadAllText((Join-Path $repo 'scripts\14-apply-policy.ps1'), [System.Text.Encoding]::UTF8)
$mode07Updated = [System.IO.File]::ReadAllText((Join-Path $repo 'scripts\07-mode.ps1'), [System.Text.Encoding]::UTF8)
$repairExitOk = ($mode07Updated -match 'if \(\$script:repairFailed -or \$script:missingRules\.Count -gt 0\)') -and
    ($mode07Updated -match 'if \(\$scriptExitCode -eq 0\) \{ \$scriptExitCode = 3 \}') -and
    ($applyPolicyRaw -match "Label '07-mode\.ps1 sync'") -and
    ($applyPolicyRaw -notmatch 'AllowedExitCodes')
Assert-True '07-mode propagates automatic repair failures and policy apply rejects the nonzero result' $repairExitOk

$physicalDnsVerifyOk = ($applyPolicyRaw -match 'Strict NRPT DoH physical DNS readback mismatch') -and
    ($applyPolicyRaw -match 'ServerAddresses ''1\.1\.1\.1'' -ErrorAction Stop')
Assert-True 'Strict NRPT DoH writes and reads back DNS on each active physical adapter' $physicalDnsVerifyOk

$ciWorkflowRaw = [System.IO.File]::ReadAllText((Join-Path $repo '.github\workflows\ci.yml'), [System.Text.Encoding]::UTF8)
$releaseWorkflowRaw = [System.IO.File]::ReadAllText((Join-Path $repo '.github\workflows\release-exe.yml'), [System.Text.Encoding]::UTF8)
$actionLines = @(($ciWorkflowRaw + [Environment]::NewLine + $releaseWorkflowRaw) -split '\r?\n' |
    Where-Object { $_ -match '^\s*uses:\s' })
$allActionsPinned = ($actionLines.Count -gt 0) -and
    (@($actionLines | Where-Object { $_ -notmatch '^\s*uses:\s+[^@]+@[0-9a-f]{40}\s+#\s+v\d' }).Count -eq 0)
Assert-True 'CI and release workflows pin third-party actions to reviewed commit SHAs' $allActionsPinned

$dependabotRaw = [System.IO.File]::ReadAllText((Join-Path $repo '.github\dependabot.yml'), [System.Text.Encoding]::UTF8)
Assert-True 'Dependabot checks for pinned GitHub Actions updates weekly' ($dependabotRaw -match 'package-ecosystem: github-actions[\s\S]*interval: weekly')
Assert-True 'CI runs the regression suite under PowerShell 7' (($ciWorkflowRaw -match 'shell:\s*pwsh') -and ($ciWorkflowRaw -match 'test-stun-ports\.ps1'))

# Run the production configuration with DNS client cmdlets stubbed in a child scope.
& {
    $dns = @{ Doh = $null; Nrpt = $null; FailWrite = $false; Fallback = $false; WrongNamespace = $false; Adds = 0; Updates = 0; NrptAdds = 0 }

    function Get-DnsClientDohServerAddress {
        [CmdletBinding()]
        param([string]$ServerAddress)
        $dns.Doh
    }
    function Add-DnsClientDohServerAddress {
        [CmdletBinding()]
        param([string]$ServerAddress, [string]$DohTemplate, [bool]$AutoUpgrade, [bool]$AllowFallbackToUdp)
        if ($dns.FailWrite) { throw 'simulated DoH write failure' }
        $dns.Adds++
        $dns.Doh = [pscustomobject]@{
            ServerAddress = $ServerAddress
            DohTemplate = $DohTemplate
            AutoUpgrade = $AutoUpgrade
            AllowFallbackToUdp = $AllowFallbackToUdp -or $dns.Fallback
        }
    }
    function Set-DnsClientDohServerAddress {
        [CmdletBinding()]
        param([string]$ServerAddress, [string]$DohTemplate, [bool]$AutoUpgrade, [bool]$AllowFallbackToUdp)
        $dns.Updates++
        Add-DnsClientDohServerAddress @PSBoundParameters
        $dns.Adds--
    }
    function Get-DnsClientNrptRule {
        [CmdletBinding()]
        param()
        $dns.Nrpt
    }
    function Remove-DnsClientNrptRule {
        [CmdletBinding()]
        param([Parameter(ValueFromPipeline = $true)]$InputObject, [switch]$Force)
        process { if ($InputObject) { $dns.Nrpt = $null } }
    }
    function Add-DnsClientNrptRule {
        [CmdletBinding()]
        param([string[]]$Namespace, [string[]]$NameServers, [string]$Comment)
        $dns.NrptAdds++
        $dns.Nrpt = [pscustomobject]@{
            Namespace = if ($dns.WrongNamespace) { @('.example.invalid') } else { $Namespace }
            NameServers = $NameServers
            Comment = $Comment
        }
    }

    $strictArgs = @{ ServerAddress = '1.1.1.1'; DohTemplate = 'https://cloudflare-dns.com/dns-query' }
    Set-GuardStrictNrptDoh @strictArgs
    Set-GuardStrictNrptDoh @strictArgs
    Assert-True 'Strict DoH adds a resolver and global rule and preserves the matching NRPT rule on reapply' ($dns.Adds -eq 1 -and $dns.Updates -eq 1 -and $dns.NrptAdds -eq 1)

    $dns.FailWrite = $true
    $writeError = try { Set-GuardStrictNrptDoh @strictArgs } catch { $_.Exception.Message }
    Assert-True 'Strict DoH propagates the DNS client write error before changing NRPT' ($writeError -eq 'simulated DoH write failure' -and $dns.NrptAdds -eq 1)

    $dns.FailWrite = $false
    $dns.Fallback = $true
    $readError = try { Set-GuardStrictNrptDoh @strictArgs } catch { $_.Exception.Message }
    Assert-True 'Strict DoH rejects unexpected UDP fallback before changing NRPT' ($readError -like 'DoH readback did not match*' -and $dns.NrptAdds -eq 1)

    $dns.Fallback = $false
    $dns.WrongNamespace = $true
    $dns.Nrpt = $null
    $nrptError = try { Set-GuardStrictNrptDoh @strictArgs } catch { $_.Exception.Message }
    Assert-True 'Strict DoH rejects an NRPT rule with the wrong namespace on readback' ($nrptError -like 'Global AI-Guard NRPT rule readback did not match*')
}

Write-Host ' '
if ($script:fail -gt 0) {
    Write-Host ('=== ' + $script:fail + ' assertion(s) FAILED ===') -ForegroundColor Red
    exit 1
}
Write-Host '=== all port-set assertions passed ===' -ForegroundColor Green
exit 0
