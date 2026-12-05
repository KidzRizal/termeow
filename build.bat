@echo off
rem Termeow - build rilis Windows (sidecar core + app + installer NSIS/MSI).
rem Pemakaian:  build.bat            -> installer di target\release\bundle\
rem             build.bat --no-bundle -> hanya exe di target\release\
rem             build.bat --config f.json -> argumen lain diteruskan ke `tauri build`
setlocal
cd /d "%~dp0"
set "VCVARS=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VCVARS%" goto novc
call "%VCVARS%" >nul
set "OPENSSL_SRC_PERL=D:\Software\cargo-tools\strawberry-perl\perl\bin\perl.exe"
if "%CARGO_BUILD_JOBS%"=="" set CARGO_BUILD_JOBS=6

echo [1/4] npm install
pushd termeow
if not exist node_modules call npm install || goto fail
popd

echo [2/4] build termeow-core (sidecar)
cargo build --release -p termeow-core --bin termeow-core || goto fail
if not exist termeow\src-tauri\binaries mkdir termeow\src-tauri\binaries
copy /y target\release\termeow-core.exe termeow\src-tauri\binaries\termeow-core-x86_64-pc-windows-msvc.exe >nul || goto fail

echo [3/4] tauri build
pushd termeow
if "%1"=="--no-bundle" (
  call npx tauri build --no-bundle || goto fail
  popd
  goto done
)
rem Kunci signing updater (PLT-01): dari env (CI) atau dari %USERPROFILE%\.termeow-keys
rem (password terenkripsi DPAPI: hanya akun Windows pemilik yang bisa membukanya).
if not defined TAURI_SIGNING_PRIVATE_KEY call :loadkey
if not defined TAURI_SIGNING_PRIVATE_KEY (
  echo Kunci signing updater tidak ditemukan. Lihat tools\release\README.md
  popd
  goto fail
)
call npx tauri build %* || goto fail
popd
:done

echo [4/4] selesai
dir /b target\release\termeow.exe target\release\termeow-core.exe
if exist target\release\bundle\nsis dir /b target\release\bundle\nsis
if exist target\release\bundle\msi dir /b target\release\bundle\msi
exit /b 0

:loadkey
if not exist "%USERPROFILE%\.termeow-keys\updater.key" exit /b 0
rem `tauri build` menerima path file di TAURI_SIGNING_PRIVATE_KEY
set "TAURI_SIGNING_PRIVATE_KEY=%USERPROFILE%\.termeow-keys\updater.key"
for /f "usebackq delims=" %%P in (`powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0tools\release\keypass.ps1"`) do set "TAURI_SIGNING_PRIVATE_KEY_PASSWORD=%%P"
exit /b 0

:novc
echo vcvars64.bat tidak ditemukan. Pasang VS Build Tools 2022 (Desktop development with C++).
exit /b 1
:fail
echo BUILD GAGAL
exit /b 1
