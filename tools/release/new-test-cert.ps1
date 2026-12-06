# Buat sertifikat code-signing SELF-SIGNED untuk UJI Authenticode (bukan untuk rilis publik:
# Windows/SmartScreen tetap menganggap penerbitnya tidak dikenal di komputer lain).
#
#   powershell -ExecutionPolicy Bypass -File tools\release\new-test-cert.ps1           # buat + pakai
#   powershell -ExecutionPolicy Bypass -File tools\release\new-test-cert.ps1 -Trust    # + percayai di PC ini
#   powershell -ExecutionPolicy Bypass -File tools\release\new-test-cert.ps1 -Remove   # hapus semuanya
#
# Kunci privat disimpan di Cert:\CurrentUser\My (non-exportable). Thumbprint dicatat di
# %USERPROFILE%\.termeow-keys\authenticode.thumbprint sehingga sign.ps1 memakainya otomatis.
# -Trust menambah sertifikat ke Root + TrustedPublisher milik user ini (Windows akan
# menampilkan dialog konfirmasi untuk Root) agar tanda tangan tampil "valid" di PC ini.
param([switch]$Trust, [switch]$Remove)
$ErrorActionPreference = "Stop"
# Windows PowerShell 5 yang dipanggil dari pwsh 7 mewarisi PSModulePath pwsh: modul
# Security/PKI gagal dimuat (drive Cert: hilang). Pulihkan path bawaan.
if ($PSVersionTable.PSEdition -ne "Core") {
  $env:PSModulePath = "$env:USERPROFILE\Documents\WindowsPowerShell\Modules;$env:ProgramFiles\WindowsPowerShell\Modules;$env:SystemRoot\system32\WindowsPowerShell\v1.0\Modules"
  Import-Module Microsoft.PowerShell.Security, PKI -ErrorAction SilentlyContinue
}
$subject = "CN=Termeow Test Signing (self-signed)"
$dir = Join-Path $env:USERPROFILE ".termeow-keys"
$thumbFile = Join-Path $dir "authenticode.thumbprint"

if ($Remove) {
  foreach ($store in "My", "Root", "TrustedPublisher") {
    Get-ChildItem "Cert:\CurrentUser\$store" | Where-Object Subject -eq $subject | ForEach-Object {
      Remove-Item $_.PSPath -DeleteKey -ErrorAction SilentlyContinue
      if (Test-Path $_.PSPath) { Remove-Item $_.PSPath }
      Write-Host "dihapus dari $store : $($_.Thumbprint)"
    }
  }
  Remove-Item $thumbFile -ErrorAction SilentlyContinue
  exit 0
}

$cert = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -eq $subject -and $_.NotAfter -gt (Get-Date).AddDays(7) } |
  Sort-Object NotAfter -Descending | Select-Object -First 1
if (-not $cert) {
  $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $subject -CertStoreLocation Cert:\CurrentUser\My `
    -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -KeyExportPolicy NonExportable -NotAfter (Get-Date).AddYears(2)
  Write-Host "sertifikat baru: $($cert.Thumbprint)"
} else {
  Write-Host "memakai sertifikat yang ada: $($cert.Thumbprint)"
}
New-Item -ItemType Directory -Force $dir | Out-Null
Set-Content -NoNewline -Path $thumbFile -Value $cert.Thumbprint

if ($Trust) {
  $cer = Join-Path $env:TEMP "termeow-test-signing.cer"
  Export-Certificate -Cert $cert -FilePath $cer | Out-Null
  Import-Certificate -FilePath $cer -CertStoreLocation Cert:\CurrentUser\TrustedPublisher | Out-Null
  Import-Certificate -FilePath $cer -CertStoreLocation Cert:\CurrentUser\Root | Out-Null
  Remove-Item $cer
  Write-Host "dipercaya di PC ini (CurrentUser Root + TrustedPublisher)"
}
Write-Host "thumbprint dicatat di $thumbFile"
