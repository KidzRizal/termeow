@echo off
rem Mode pengembangan: Vite dev server + app (hot reload UI). Core berjalan in-process
rem kecuali termeow-core.exe ada di samping exe (target\debug).
setlocal
cd /d "%~dp0"
set "VCVARS=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
call "%VCVARS%" >nul
set "OPENSSL_SRC_PERL=D:\Software\cargo-tools\strawberry-perl\perl\bin\perl.exe"
if "%CARGO_BUILD_JOBS%"=="" set CARGO_BUILD_JOBS=6
cargo build -p termeow-core --bin termeow-core || exit /b 1
if not exist termeow\src-tauri\binaries mkdir termeow\src-tauri\binaries
copy /y target\debug\termeow-core.exe termeow\src-tauri\binaries\termeow-core-x86_64-pc-windows-msvc.exe >nul
cd termeow
if not exist node_modules call npm install
call npx tauri dev
