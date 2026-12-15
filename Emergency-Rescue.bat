@echo off
chcp 65001 >nul
setlocal EnableDelayedExpansion
title AI-Net-Guard v5.10.10 应急网络恢复工具 (Emergency Rescue)

:: Parse CLI arguments: [--mode quick|uninstall|reset] [--non-interactive] [--root <dir>] [--confirm-system-reset]
set "RESCUE_MODE="
set "NON_INTERACTIVE=0"
set "CONFIRM_RESET=0"
set "GUARD_ROOT=C:\AI-Net-Guard"

:parse_args
if "%~1"=="" goto args_done
if /i "%~1"=="--mode" (
    set "RESCUE_MODE=%~2"
    shift
    shift
    goto parse_args
)
if /i "%~1"=="--root" (
    set "GUARD_ROOT=%~2"
    shift
    shift
    goto parse_args
)
if /i "%~1"=="--non-interactive" (
    set "NON_INTERACTIVE=1"
    shift
    goto parse_args
)
if /i "%~1"=="--confirm-system-reset" (
    set "CONFIRM_RESET=1"
    shift
    goto parse_args
)
shift
goto parse_args

:args_done

:: 1. UAC Elevation check (preserve arguments when re-launching elevated)
net session >nul 2>&1
if %errorlevel% neq 0 (
    if "%NON_INTERACTIVE%"=="1" (
        echo [FAIL] Emergency-Rescue.bat requires Administrator elevation in non-interactive mode.
        set "FINAL_RC=1"
        goto :exit_with_code
    )
    echo [INFO] 正在请求管理员权限以执行应急网络恢复...
    set "SELF_BAT=%~f0"
    powershell -NoProfile -ExecutionPolicy Bypass -Command "$q=[string][char]34; $a=@(); if($env:RESCUE_MODE){$a+=@('--mode',$env:RESCUE_MODE)}; if($env:GUARD_ROOT){$a+=@('--root',($q+$env:GUARD_ROOT.Replace($q,'')+$q))}; if($env:CONFIRM_RESET -eq '1'){$a+='--confirm-system-reset'}; if($a.Count -gt 0){Start-Process -FilePath $env:SELF_BAT -ArgumentList $a -Verb RunAs}else{Start-Process -FilePath $env:SELF_BAT -Verb RunAs}"
    exit /b %errorlevel%
)

:: 2. Interactive mode selector when --mode not supplied
if "%RESCUE_MODE%"=="" (
    if "%NON_INTERACTIVE%"=="1" (
        set "RESCUE_MODE=quick"
    ) else (
        echo ===============================================================================
        echo              AI-Net-Guard v5.10.10 分级应急网络恢复工具
        echo ===============================================================================
        echo.
        echo 请选择恢复模式（所有模式均保留用户原有防火墙入站默认策略，绝不强制开放入站）：
        echo.
        echo   [1] 快速恢复联网（推荐）
        echo       仅撤销 AI-Net-Guard 造成的出站阻断、AI-Guard 规则/NRPT 与代理变更；
        echo       按基线还原 DNS/IPv6，保留全部原始备份与恢复元数据，不执行 Winsock 重置。
        echo.
        echo   [2] 完整卸载并按原始基线恢复（09-rollback.ps1）
        echo       按安装前备份完整恢复防火墙、DNS、IPv6、浏览器策略与计划任务。
        echo.
        echo   [3] 系统网络重置（需二次输入 RESET 确认）
        echo       将物理网卡 DNS 重置为 DHCP、重新启用 IPv6、重置解析注册表并执行 Winsock
        echo       重置（可能影响非本项目配置，且可能需要重启 Windows）。
        echo.
        echo   [0] 取消退出
        echo.
        set /p "USER_CHOICE=请输入数字 [1/2/3/0] (默认 1): "
        if "!USER_CHOICE!"=="" set "USER_CHOICE=1"
        if "!USER_CHOICE!"=="0" (
            echo 已取消操作。
            set "FINAL_RC=0"
            goto :exit_with_code
        )
        if "!USER_CHOICE!"=="1" set "RESCUE_MODE=quick"
        if "!USER_CHOICE!"=="2" set "RESCUE_MODE=uninstall"
        if "!USER_CHOICE!"=="3" set "RESCUE_MODE=reset"
        if "!RESCUE_MODE!"=="" (
            echo [FAIL] 无效输入: !USER_CHOICE!
            pause
            set "FINAL_RC=1"
            goto :exit_with_code
        )
    )
)

:: Normalize mode name for PowerShell script
set "PS_MODE=Quick"
if /i "%RESCUE_MODE%"=="quick" set "PS_MODE=Quick"
if /i "%RESCUE_MODE%"=="uninstall" set "PS_MODE=Uninstall"
if /i "%RESCUE_MODE%"=="reset" set "PS_MODE=SystemReset"
if /i "%RESCUE_MODE%"=="systemreset" set "PS_MODE=SystemReset"

:: 3. Prefer structured scripts\19-emergency-rescue.ps1 when available (local dir or C:\AI-Net-Guard)
set "RESCUE_PS="
if exist "%~dp0scripts\19-emergency-rescue.ps1" set "RESCUE_PS=%~dp0scripts\19-emergency-rescue.ps1"
if "!RESCUE_PS!"=="" if exist "%GUARD_ROOT%\scripts\19-emergency-rescue.ps1" set "RESCUE_PS=%GUARD_ROOT%\scripts\19-emergency-rescue.ps1"

if not "!RESCUE_PS!"=="" (
    set "PS_EXTRA="
    if "%NON_INTERACTIVE%"=="1" set "PS_EXTRA=!PS_EXTRA! -NonInteractive"
    if "%CONFIRM_RESET%"=="1" set "PS_EXTRA=!PS_EXTRA! -ConfirmSystemReset"
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "!RESCUE_PS!" -Mode "!PS_MODE!" -Root "%GUARD_ROOT%" !PS_EXTRA!
    set "FINAL_RC=!errorlevel!"
    if "%NON_INTERACTIVE%"=="0" (
        echo.
        pause
    )
    goto :exit_with_code
)

:: 4. Standalone offline fallback (when Emergency-Rescue.bat was downloaded without scripts\)
echo [INFO] 未检测到 scripts\19-emergency-rescue.ps1，使用离线内置恢复路径 (Mode=%PS_MODE%)...

if /i "%PS_MODE%"=="Uninstall" (
    if exist "%GUARD_ROOT%\scripts\09-rollback.ps1" (
        powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%GUARD_ROOT%\scripts\09-rollback.ps1" -Root "%GUARD_ROOT%"
        set "FINAL_RC=!errorlevel!"
        if "%NON_INTERACTIVE%"=="0" pause
        goto :exit_with_code
    )
    echo [FAIL] 找不到 %GUARD_ROOT%\scripts\09-rollback.ps1，无法执行完整基线卸载。请改选模式 [1] 快速恢复联网。
    if "%NON_INTERACTIVE%"=="0" pause
    set "FINAL_RC=1"
    goto :exit_with_code
)

if /i "%PS_MODE%"=="SystemReset" (
    if "%CONFIRM_RESET%"=="0" (
        if "%NON_INTERACTIVE%"=="1" (
            echo [FAIL] SystemReset requires --confirm-system-reset in non-interactive mode.
            set "FINAL_RC=1"
            goto :exit_with_code
        )
        echo.
        echo [警告] 系统网络重置将把所有物理网卡 DNS 重置为 DHCP、重新启用 IPv6 并执行 netsh winsock reset（可能需要重启）。
        echo        原防火墙默认入站策略将保持不变。
        set /p "RST_ANS=输入 RESET 确认执行，其它任意输入取消: "
        if not "!RST_ANS!"=="RESET" (
            echo 已取消系统网络重置。
            pause
            set "FINAL_RC=1"
            goto :exit_with_code
        )
    )
)

set "REQ_FAIL=0"
set "REQ_OK=0"

echo [1/6] 清理 AI-Guard 计划任务...
set "TASK_ERR=0"
for %%T in (AI-Guard-Mode-Event AI-Guard-Mode-Watcher AI-Guard-Mode-Fallback AI-Guard-Test-Rollback AI-Guard-Boot-Guard) do (
    schtasks /Query /TN "%%T" >nul 2>&1
    if !errorlevel! equ 0 (
        schtasks /Delete /TN "%%T" /F >nul 2>&1
        if !errorlevel! neq 0 (
            echo   [FAIL] 无法删除计划任务 %%T
            set "TASK_ERR=1"
        ) else (
            echo   [OK] 已删除计划任务 %%T
        )
    )
)
if "!TASK_ERR!"=="0" (set /a REQ_OK+=1) else (set /a REQ_FAIL+=1)

echo [2/6] 仅恢复防火墙默认出站放行（保留原入站策略）并删除 AI-Guard 规则...
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop'; Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction Allow; $r=@(Get-NetFirewallRule -DisplayName '*AI-Guard*' -ErrorAction SilentlyContinue)+@(Get-NetFirewallRule -Name '*AI-Guard*' -ErrorAction SilentlyContinue)|Select-Object -Unique; if($r.Count -gt 0){$r|Remove-NetFirewallRule -ErrorAction Stop}"
if !errorlevel! equ 0 (
    echo   [OK] 已恢复 DefaultOutboundAction=Allow（原入站策略未修改）并清理 AI-Guard 规则
    set /a REQ_OK+=1
) else (
    echo   [FAIL] 防火墙出站恢复或规则清理失败
    set /a REQ_FAIL+=1
)

echo [3/6] 仅清理 AI-Guard NRPT 规则...
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop'; $n=@(Get-DnsClientNrptRule -ErrorAction SilentlyContinue|Where-Object{$_.Comment -like '*AI-Guard*'}); if($n.Count -gt 0){$n|Remove-DnsClientNrptRule -Force -ErrorAction Stop}"
if !errorlevel! equ 0 (
    echo   [OK] AI-Guard NRPT 规则已清理
    set /a REQ_OK+=1
) else (
    echo   [FAIL] 清理 AI-Guard NRPT 规则失败
    set /a REQ_FAIL+=1
)

echo [4/6] 恢复受影响的物理网卡 DNS 与系统代理...
if /i "%PS_MODE%"=="SystemReset" (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop'; Get-NetAdapter -ErrorAction SilentlyContinue|Where-Object{$_.Status -ne 'Not Present' -and $_.InterfaceDescription -notmatch '(?i)Wintun|sing-tun|Mihomo|Loopback'}|ForEach-Object{Set-DnsClientServerAddress -InterfaceAlias $_.Name -ResetServerAddresses -ErrorAction Stop; Enable-NetAdapterBinding -Name $_.Name -ComponentID 'ms_tcpip6' -ErrorAction SilentlyContinue}"
) else (
    set "GUARD_BACKUP_DIR=%GUARD_ROOT%\backup"
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop'; $bp=Join-Path $env:GUARD_BACKUP_DIR 'adapter-ownership.json'; $ledger=@{}; if(Test-Path -LiteralPath $bp){try{$raw=[System.IO.File]::ReadAllText($bp,[System.Text.Encoding]::UTF8).TrimStart([char]0xFEFF); $o=$raw|ConvertFrom-Json -ErrorAction Stop; if($o -and $o.Adapters){foreach($a in @($o.Adapters)){if($a -and $a.InterfaceGuid){$c=([string]$a.InterfaceGuid).Trim().Trim('{','}').ToUpperInvariant(); if($c -match '^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$'){$ledger[('{'+$c+'}')]=$a}}}}}catch{}}; Get-NetAdapter -ErrorAction SilentlyContinue|Where-Object{$_.Status -ne 'Not Present' -and $_.InterfaceDescription -notmatch '(?i)Wintun|sing-tun|Mihomo|Loopback'}|ForEach-Object{$an=$_.Name; $c=([string]$_.InterfaceGuid).Trim().Trim('{','}').ToUpperInvariant(); $ag=if($c -match '^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$'){'{'+$c+'}'}else{''}; $adns=@((Get-DnsClientServerAddress -InterfaceAlias $an -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses|Where-Object{$_ -and ([string]$_).Trim()}); $curSet=(($adns|ForEach-Object{([string]$_).Trim().ToLowerInvariant()}|Select-Object -Unique|Sort-Object) -join ','); $e=$null; if($ag -and $ledger.ContainsKey($ag)){$e=$ledger[$ag]}; $lastSet=''; $wasStaticBool=$false; if($e){$ld=@(); if($e.PSObject.Properties['LastWrittenDns'] -and $null -ne $e.LastWrittenDns){$ld=@($e.LastWrittenDns)}; $lastSet=(($ld|Where-Object{$null -ne $_ -and ([string]$_).Trim()}|ForEach-Object{([string]$_).Trim().ToLowerInvariant()}|Select-Object -Unique|Sort-Object) -join ','); $wasStaticBool=[bool]($e.PSObject.Properties['OriginalWasStatic'] -and ($e.OriginalWasStatic -is [bool]))}; if($e -and $wasStaticBool -and ($curSet -eq $lastSet)){if([bool]$e.OriginalWasStatic -and (@($e.OriginalIpv4Servers|Where-Object{$_}).Count -gt 0)){Set-DnsClientServerAddress -InterfaceAlias $an -ServerAddresses @($e.OriginalIpv4Servers|Where-Object{$_}) -ErrorAction Stop}else{Set-DnsClientServerAddress -InterfaceAlias $an -ResetServerAddresses -ErrorAction Stop}; if($e.PSObject.Properties['OriginalIpv6Binding'] -and $null -ne $e.OriginalIpv6Binding){if([bool]$e.OriginalIpv6Binding){Enable-NetAdapterBinding -Name $an -ComponentID 'ms_tcpip6' -ErrorAction SilentlyContinue}else{Disable-NetAdapterBinding -Name $an -ComponentID 'ms_tcpip6' -ErrorAction SilentlyContinue}}}else{Write-Output ('[PENDING_ACTION] '+$an+': ownership could not be verified (not recorded or current DNS was user-modified); current DNS preserved. Confirm manually or use --mode reset.')}}"
)
if !errorlevel! equ 0 (
    echo   [OK] 物理网卡 DNS 处理完成
    set /a REQ_OK+=1
) else (
    echo   [FAIL] 物理网卡 DNS 恢复失败
    set /a REQ_FAIL+=1
)

:: Clear current-user loopback proxy only (preserve custom non-loopback corporate proxy)
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$k='HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'; $p=Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue; if($p -and $p.ProxyEnable -eq 1 -and ([string]$p.ProxyServer -match '(127\.0\.0\.1|localhost):\d+')){Set-ItemProperty -LiteralPath $k -Name 'ProxyEnable' -Value 0 -Type DWord -ErrorAction Stop}"
if !errorlevel! equ 0 (
    echo   [OK] 当前用户本地回环代理检查/清理完成（保留自定义非回环代理）
    set /a REQ_OK+=1
) else (
    echo   [FAIL] 系统代理清理失败
    set /a REQ_FAIL+=1
)

echo [5/6] 刷新 DNS 缓存（保留 %GUARD_ROOT%\backup 原始备份与恢复元数据）...
ipconfig /flushdns >nul 2>&1
if /i "%PS_MODE%"=="SystemReset" (
    reg delete "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" /v EnableMulticast /f >nul 2>&1
    reg delete "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" /v DisableSmartNameResolution /f >nul 2>&1
    reg delete "HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters" /v DisableSmartNameResolution /f >nul 2>&1
    reg delete "HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters" /v EnableMDNS /f >nul 2>&1
    reg delete "HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters" /v DisabledComponents /f >nul 2>&1
    netsh interface ipv6 set prefixpolicy ::ffff:0:0/96 35 4 >nul 2>&1
    netsh winsock reset
    if !errorlevel! neq 0 set /a REQ_FAIL+=1
)

echo [6/6] 分项验证本地恢复状态与外部连通性...
set "LOCAL_OK=0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$bad=@(Get-NetFirewallProfile|Where-Object{$_.DefaultOutboundAction -eq 'Block'}); if($bad.Count -gt 0){exit 1}else{exit 0}"
if !errorlevel! equ 0 set "LOCAL_OK=1"

set "EXT_OK=0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "try{$r=[Net.HttpWebRequest]::Create('https://www.baidu.com');$r.Proxy=$null;$r.Timeout=4000;$rs=$r.GetResponse();$rs.Close();exit 0}catch{exit 1}"
if !errorlevel! equ 0 set "EXT_OK=1"

echo.
if !REQ_FAIL! gtr 0 (
    if !REQ_OK! gtr 0 (
        echo [PARTIAL_RECOVERY] 部分恢复：有 !REQ_FAIL! 项必要步骤失败，原始备份已保留在 %GUARD_ROOT%\backup，请排查后重试。
        set "FINAL_RC=2"
    ) else (
        echo [FAILED] 恢复失败：关键步骤均未成功，原始备份已保留在 %GUARD_ROOT%\backup。
        set "FINAL_RC=1"
    )
) else if "!LOCAL_OK!"=="0" (
    echo [PARTIAL_RECOVERY] 本地防火墙仍有出站拦截未解除，原始备份已保留在 %GUARD_ROOT%\backup，请重试。
    set "FINAL_RC=2"
) else if "!EXT_OK!"=="1" (
    echo [RECOVERED] 本地恢复已验证，且外部网络连通性已确认。原始备份已保留在 %GUARD_ROOT%\backup。
    set "FINAL_RC=0"
) else (
    echo [RECOVERED_CONNECTIVITY_UNCONFIRMED] 本地防护拦截已解除，但外网连通性未确认（可能是物理网络或上游服务不可达）。
    set "FINAL_RC=10"
)

if "%NON_INTERACTIVE%"=="0" (
    echo.
    pause
)
:exit_with_code
endlocal & exit /b %FINAL_RC%
