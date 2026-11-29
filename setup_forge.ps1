$release = Invoke-RestMethod `
  -Uri "https://api.github.com/repos/foundry-rs/foundry/releases/latest" `
  -Headers @{ "User-Agent" = "PowerShell" }

$asset = $release.assets |
  Where-Object { $_.name -match 'win32_amd64\.zip$' } |
  Select-Object -First 1

if (-not $asset) {
    throw "No Windows AMD64 release asset found."
}

$zip = "$env:TEMP\foundry.zip"
$foundry = "$env:LOCALAPPDATA\Foundry"

Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $zip
New-Item -ItemType Directory -Force -Path $foundry | Out-Null
Expand-Archive -Path $zip -DestinationPath $foundry -Force

& "$foundry\forge.exe" --version
& "$foundry\anvil.exe" --version