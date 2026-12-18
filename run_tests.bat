@echo off
:: ============================================================================
:: Build & run offline unit tests for `mhw_hook` (/W4 /WX /GR-)
:: ============================================================================
setlocal EnableDelayedExpansion

where cl.exe >nul 2>&1
if not errorlevel 1 (
    cl.exe 2>&1 | findstr /I "x64" >nul 2>&1
    if not errorlevel 1 goto :have_cl
)

set "VSDIR="
if exist "%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" (
    for /f "usebackq tokens=*" %%I in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSDIR=%%I"
)
if "!VSDIR!"=="" if exist "!ProgramFiles!\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" (
    set "VSDIR=!ProgramFiles!\Microsoft Visual Studio\2022\Community"
)
if "!VSDIR!"=="" (
    echo ERROR: Visual Studio x64 toolchain not found.
    exit /b 1
)

set "VSCMD_SKIP_SENDTELEMETRY=1"
call "!VSDIR!\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1

:have_cl
set "ROOT=%~dp0"
set "OUTDIR=%ROOT%build"
if not exist "%OUTDIR%" mkdir "%OUTDIR%"

cl.exe /nologo /std:c++17 /O2 /MT /EHsc /GR- /W4 /WX /utf-8 ^
    /D "WIN32" /D "NDEBUG" /D "NOMINMAX" ^
    /I "%ROOT%include" ^
    "%ROOT%tests\test_mhw_hook.cpp" ^
    "%ROOT%src\memory.cpp" ^
    "%ROOT%src\detour.cpp" ^
    "%ROOT%src\ctx_hook.cpp" ^
    /Fe:"%OUTDIR%\test_mhw_hook.exe" ^
    /Fo"%OUTDIR%\\" ^
    /link kernel32.lib
if errorlevel 1 exit /b 1

echo.
"%OUTDIR%\test_mhw_hook.exe"
if errorlevel 1 exit /b 1

echo.
echo ===== ALL MHW_HOOK TESTS PASSED =====
exit /b 0
