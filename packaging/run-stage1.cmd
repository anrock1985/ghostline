@echo off
chcp 65001 >nul
rem ===========================================================================
rem  ghostline: acceptance run stage 1 (inject adapter + observe stream)
rem  Double-click to run. Admin rights requested automatically.
rem  All bundle files (ghostline-ctl.exe, ghostline-loader-x86.exe,
rem  ghostline_adapter_x86.dll, ghostline-probe.exe) must be next to this
rem  file. Script auto-detects working dir. Results in logs\.
rem ===========================================================================
setlocal EnableExtensions
cd /d "%~dp0"

rem --- Debug logger ON by default (disable: set GHOSTLINE_DEBUG=0) ---
set "GHOSTLINE_DEBUG=1"
set "GHOSTLINE_DEBUG_LEVEL=trace"

rem --- Send recon mode (enable body probes for send path: set GHOSTLINE_SEND_RECON=1) ---
if defined GHOSTLINE_SEND_RECON (
    echo [i] GHOSTLINE_SEND_RECON=%GHOSTLINE_SEND_RECON% -- send path body probes ENABLED
) else (
    echo [i] GHOSTLINE_SEND_RECON not set -- send path body probes DISABLED (set GHOSTLINE_SEND_RECON=1 to enable)
)

set "RUN_LAUNCHER=%~f0"
set "RUN_SCRIPT=%~dp0run-stage1.ps1"
set "RESULT=1"

rem --- Self-elevation via UAC -------------------------------------------------------
rem  Relaunch PowerShell script directly with admin rights via Start-Process.
rem  This is more reliable than relaunching cmd.exe.
fltmc >nul 2>&1
if not errorlevel 1 goto :elevated

echo Admin rights required. Opening UAC prompt...

rem Pass GHOSTLINE_SEND_RECON via file in working dir
if defined GHOSTLINE_SEND_RECON (
    set "SEND_RECON_FILE=%~dp0send_recon.txt"
    echo %GHOSTLINE_SEND_RECON% > "%SEND_RECON_FILE%"
)

rem Launch PowerShell script directly with admin rights via Start-Process
rem Arguments passed via ArgumentList as array (PS 5.1 requires array)
set "PS_ARGS=@("
if defined GHOSTLINE_SEND_RECON (
    set "PS_ARGS=%PS_ARGS% '--send-recon-file="%~dp0send_recon.txt%'" "
)
for %%A in (%*) do set "PS_ARGS=%PS_ARGS% '%%A' "
set "PS_ARGS=%PS_ARGS%)"

powershell -NoProfile -ExecutionPolicy Bypass -Command "$p = @{ FilePath = 'powershell.exe'; Verb = 'RunAs'; PassThru = $true; Wait = $true; ArgumentList = %PS_ARGS% }; $proc = Start-Process @p; exit $proc.ExitCode"
set "RESULT=%ERRORLEVEL%"
if exist "%~dp0send_recon.txt" del "%~dp0send_recon.txt"
goto :finish

:elevated

if not exist "%RUN_SCRIPT%" (
    echo [!] run-stage1.ps1 not found next to this file.
    echo     Copy the whole bundle.
    pause
    exit /b 1
)

echo.
echo === ghostline: acceptance run stage 1 ===
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%RUN_SCRIPT%" %*
set "RESULT=%ERRORLEVEL%"

:finish
echo.
if "%RESULT%"=="0" (
    echo [+] Run completed. Artifacts in logs\ folder.
) else (
    echo [!] Run failed with code %RESULT%. See messages above
    echo     and INSTRUCTIONS.md section 6.
)
echo.
pause
exit /b %RESULT%