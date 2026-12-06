# Authenticode untuk exe/installer Windows. Dipanggil oleh `tauri build` lewat
# bundle.windows.signCommand untuk setiap file (exe app, sidecar, NSIS, MSI) sebelum
# signature updater dibuat.
#
# Sumber sertifikat (urutan):
#   1. TERMEOW_SIGN_PFX (+ TERMEOW_SIGN_PFX_PASSWORD)  -> file .pfx (CI / sertifikat beli)
#   2. TERMEOW_SIGN_THUMBPRINT                        -> sertifikat di Cert:\CurrentUser\My
#   3. %USERPROFILE%\.termeow-keys\authenticode.thumbprint (dibuat new-test-cert.ps1)
# Tanpa sertifikat: file dilewati dengan peringatan (build tetap jalan, installer unsigned).
# TERMEOW_SIGN_REQUIRED=1 membuat build gagal bila sertifikat tidak ada (untuk rilis resmi).
param([Parameter(Mandatory = $true)][string]$File)
$ErrorActionPreference = "Stop"
# Windows PowerShell 5 yang dipanggil dari pwsh 7 mewarisi PSModulePath pwsh: modul
# Security/PKI gagal dimuat (drive Cert: hilang). Pulihkan path bawaan.
if ($PSVersionTable.PSEdition -ne "Core") {
  $env:PSModulePath = "$env:USERPROFILE\Documents\WindowsPowerShell\Modules;$env:ProgramFiles\WindowsPowerShell\Modules;$env:SystemRoot\system32\WindowsPowerShell\v1.0\Modules"
  Import-Module Microsoft.PowerShell.Security, PKI -ErrorAction SilentlyContinue
}

$signtool = $env:TERMEOW_SIGNTOOL
if (-not $signtool) {
  $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
    Sort-Object FullName -Descending | Select-Object -First 1 -ExpandProperty FullName
}
if (-not $signtool) { throw "signtool.exe tidak ditemukan (pasang Windows SDK atau set TERMEOW_SIGNTOOL)" }

$timestamp = if ($env:TERMEOW_SIGN_TIMESTAMP) { $env:TERMEOW_SIGN_TIMESTAMP } else { "http://timestamp.digicert.com" }
$thumbFile = Join-Path $env:USERPROFILE ".termeow-keys\authenticode.thumbprint"

$id = @()
if ($env:TERMEOW_SIGN_PFX) {
  $id += @("/f", $env:TERMEOW_SIGN_PFX)
  if ($env:TERMEOW_SIGN_PFX_PASSWORD) { $id += @("/p", $env:TERMEOW_SIGN_PFX_PASSWORD) }
} else {
  $thumb = $env:TERMEOW_SIGN_THUMBPRINT
  if (-not $thumb -and (Test-Path $thumbFile)) { $thumb = (Get-Content -Raw $thumbFile).Trim() }
  if (-not $thumb) {
    if ($env:TERMEOW_SIGN_REQUIRED -eq "1") { throw "Sertifikat Authenticode tidak dikonfigurasi" }
    Write-Host "[sign] dilewati (tanpa sertifikat): $File"
    exit 0
  }
  if (-not (Test-Path "Cert:\CurrentUser\My\$thumb")) { throw "Sertifikat $thumb tidak ada di Cert:\CurrentUser\My" }
  $id += @("/s", "My", "/sha1", $thumb)
}

# Timestamp server kadang sibuk: coba 3x, lalu tanpa timestamp hanya bila TERMEOW_SIGN_NO_TS_FALLBACK=1.
$base = @("sign", "/fd", "SHA256", "/d", "Termeow") + $id
$withTs = $base + @("/tr", $timestamp, "/td", "SHA256")
for ($i = 1; $i -le 3; $i++) {
  & $signtool @withTs $File
  if ($LASTEXITCODE -eq 0) { Write-Host "[sign] OK: $File"; exit 0 }
  Start-Sleep -Seconds (2 * $i)
}
if ($env:TERMEOW_SIGN_NO_TS_FALLBACK -eq "1") {
  & $signtool @base $File
  if ($LASTEXITCODE -eq 0) { Write-Host "[sign] OK tanpa timestamp: $File"; exit 0 }
}
throw "signtool gagal untuk $File"
