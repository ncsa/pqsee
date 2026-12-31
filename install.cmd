@echo off
rem PQSee installer for Windows on x64 and ARM64. Works from Command Prompt and PowerShell.
rem Run it in a writable folder:
rem
rem   .\install.cmd [MODE] [ARGS...]
rem
rem MODE
rem   install            download pqsee.exe and verify its SHA-256 checksum (default)
rem   sample             install, then analyze the bundled synthetic Zeek logs
rem   analyze PATH ...   install, then analyze Zeek logs or a capture at PATH
rem   live ...           install, then open the live dashboard on the default
rem                      interface for 300 seconds (needs Administrator)
rem   community ...      run pqsee contribute: measure for 300 seconds, then send
rem                      a community report to the PQSee intake service
rem
rem Extra ARGS go to pqsee, for example "live --duration 120".
setlocal EnableExtensions DisableDelayedExpansion
set "mode=%~1"
if not defined mode set "mode=install"
set "known="
for %%m in (install sample analyze live community) do if /i "%mode%"=="%%m" set "known=1"
if not defined known goto usage
if /i "%mode%"=="analyze" if "%~2"=="" goto usage

rem Collect the arguments after MODE, keeping their quotes. The mode live runs
rem pqsee analyze --live, which has all the options. Two of pqsee live have
rem another form there: --plain (no --tui) and --output DIR (the last argument).
set "args="
set "plain="
set "results="
:collect
shift
if "%~1"=="" goto collected
if /i not "%mode%"=="live" goto keep
if "%~1"=="--plain" set "plain=1"
if "%~1"=="--plain" goto collect
if "%~1"=="-o" goto results
if "%~1"=="--output" goto results
set "arg=%~1"
if "%arg:~0,9%"=="--output=" set results= "%arg:~9%"
if "%arg:~0,9%"=="--output=" goto collect
if "%arg:~0,2%"=="-o" set results= "%arg:~2%"
if "%arg:~0,2%"=="-o" goto collect
:keep
set args=%args% %1
goto collect
:results
shift
if "%~1"=="" goto usage
set results= "%~1"
goto collect
:collected

set "base=https://github.com/ncsa/pqsee/releases/download/v1.0.0"
set "asset=pqsee-Windows-x86_64.exe"
if /i "%PROCESSOR_ARCHITECTURE%"=="x86" if not defined PROCESSOR_ARCHITEW6432 (
    echo No PQSee binary for 32-bit Windows. 1>&2
    exit /b 1
)
if /i "%PROCESSOR_ARCHITECTURE%"=="ARM64" set "asset=pqsee-Windows-aarch64.exe"
if /i "%PROCESSOR_ARCHITEW6432%"=="ARM64" set "asset=pqsee-Windows-aarch64.exe"
set "stage=.pqsee-%RANDOM%%RANDOM%"
mkdir "%stage%" || exit /b 1
curl.exe -fsSL "%base%/SHA256SUMS?refresh=%RANDOM%" -o "%stage%\SHA256SUMS" || goto fail

rem Keep pqsee.exe when it matches this release, otherwise replace it.
if exist pqsee.exe (call :matches pqsee.exe %asset% && goto installed)
call :download %asset% || goto fail
move /y "%stage%\%asset%" pqsee.exe >nul || goto fail
:installed
.\pqsee.exe --version || goto fail
goto %mode%

:install
echo Installed pqsee.exe. Next: .\pqsee.exe analyze PATH --summary, or as Administrator .\pqsee.exe live
goto done

:sample
call :download pqsee-sample.zip || goto fail
tar.exe -xf "%stage%\pqsee-sample.zip" -C "%stage%" || goto fail
rem Never write into a folder that is already there.
set "logs=sample"
if exist sample set "logs=%stage%\sample"
if "%logs%"=="sample" (move "%stage%\sample" sample >nul || goto fail) else echo Kept your folder named sample; reading a temporary copy of the sample logs.
set "options="
call :default --summary
.\pqsee.exe analyze "%logs%"%options%%args%
goto finish

:analyze
set "options="
call :default --summary
.\pqsee.exe analyze%args%%options%
goto finish

:live
:community
fltmc.exe >nul 2>&1
if errorlevel 1 (
    echo Live capture needs Command Prompt or PowerShell opened as Administrator. 1>&2
    goto fail
)
if /i "%mode%"=="community" goto contribute
rem The default options, minus any the caller passes: pqsee rejects a
rem repeated option. The caller's interface replaces -i auto, and
rem --packets replaces the 300-second limit.
set "options="
for %%f in (--live --extended --system-info) do call :default %%f
if not defined plain call :default --tui
echo(%args% | findstr.exe /c:" -i" /c:" --interface" >nul || set "options=%options% -i auto"
echo(%args% | findstr.exe /i /c:"--duration" /c:"--packets" >nul || set "options=%options% --duration 300"
.\pqsee.exe analyze%options%%args%%results%
goto finish

rem A community report: pqsee contribute measures for 300 seconds on the
rem default interface and sends the report to the PQSee intake service.
:contribute
.\pqsee.exe contribute%args%
goto finish

rem Add FLAG to the options unless the caller passed it.
:default
echo(%args% | findstr.exe /i /c:" %1" >nul || set "options=%options% %1"
exit /b 0

rem Fetch a release asset into the staging folder and check its checksum.
:download
curl.exe -fsSL "%base%/%1?refresh=%RANDOM%" -o "%stage%\%1" || exit /b 1
call :matches "%stage%\%1" %1 && exit /b 0
echo SHA-256 verification failed for %1 1>&2
exit /b 1

rem Succeed when FILE has the checksum that SHA256SUMS lists for ASSET.
rem Older certutil versions print the hash with spaces between bytes.
:matches
set "hash="
for /f "skip=1 delims=" %%h in ('certutil.exe -hashfile "%~1" SHA256') do if not defined hash set "hash=%%h"
if not defined hash exit /b 1
set "hash=%hash: =%"
findstr.exe /b /l /i /c:"%hash%  %~2" "%stage%\SHA256SUMS" >nul
exit /b %errorlevel%

:usage
echo Usage: install.cmd [install^|sample^|analyze PATH^|live^|community] [pqsee options] 1>&2
exit /b 2

:finish
set "rc=%errorlevel%"
rmdir /s /q "%stage%"
exit /b %rc%

:fail
if defined stage if exist "%stage%" rmdir /s /q "%stage%"
exit /b 1

:done
rmdir /s /q "%stage%"
exit /b 0
