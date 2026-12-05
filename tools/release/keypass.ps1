# Cetak password kunci signing updater (didekripsi DPAPI, akun Windows saat ini).
Add-Type -AssemblyName System.Security
$f = Join-Path $env:USERPROFILE ".termeow-keys\updater.key.password.dpapi"
[Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($f), $null, 'CurrentUser'))
