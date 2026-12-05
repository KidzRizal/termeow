@echo off
setlocal
set "VCVARS=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VCVARS%" goto novc
call "%VCVARS%" >nul
cd /d "%~dp0"
set "OPENSSL_SRC_PERL=D:\Software\cargo-tools\strawberry-perl\perl\bin\perl.exe"
if "%CARGO_BUILD_JOBS%"=="" set CARGO_BUILD_JOBS=6
cargo %*
exit /b %errorlevel%
:novc
echo vcvars64.bat not found
exit /b 1
