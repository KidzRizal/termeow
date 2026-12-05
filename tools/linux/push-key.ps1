# Salin kunci signing updater ke distro WSL build (user builder, mode 600) tanpa menulis
# password plaintext ke disk Windows: password didekripsi DPAPI lalu dikirim lewat stdin.
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Security
$dir = Join-Path $env:USERPROFILE ".termeow-keys"
$pw = [Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes("$dir\updater.key.password.dpapi"), $null, 'CurrentUser'))
$key = Get-Content -Raw "$dir\updater.key"
$payload = "$key`n----PW----`n$pw"
$sh = 'umask 077; mkdir -p ~/.termeow-keys; cat > /tmp/k.$$; awk ''/^----PW----$/{p=1;next} !p'' /tmp/k.$$ | tr -d ''\r\n'' > ~/.termeow-keys/updater.key; awk ''p{print} /^----PW----$/{p=1}'' /tmp/k.$$ | tr -d ''\r\n'' > ~/.termeow-keys/password; shred -u /tmp/k.$$ 2>/dev/null || rm -f /tmp/k.$$; chmod 600 ~/.termeow-keys/*; ls -la ~/.termeow-keys'
$payload | wsl.exe -d termeow-build -u builder -- bash -c $sh
$pw = $null; $payload = $null
