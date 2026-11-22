# AUVPN — fetch the sing-box core into vendor/sing-box/.
# The core binaries are NOT committed to git (they are a separate upstream
# project, ~89 MB). Run this once after cloning, before building.
#
#   powershell -ExecutionPolicy Bypass -File scripts/fetch-core.ps1
#
# Requires internet access to github.com.

$ErrorActionPreference = "Stop"

# Keep in sync with the version the app is tested against.
$Version = "1.14.4"
$Asset   = "sing-box-$Version-windows-amd64.zip"
$Url     = "https://github.com/SagerNet/sing-box/releases/download/v$Version/$Asset"

$Root    = Split-Path -Parent $PSScriptRoot
$Vendor  = Join-Path $Root "vendor\sing-box"
$Temp    = Join-Path $Root "vendor\_dl"

if (Test-Path (Join-Path $Vendor "sing-box.exe")) {
    Write-Host "sing-box already present in $Vendor — nothing to do."
    exit 0
}

New-Item -ItemType Directory -Force -Path $Vendor | Out-Null
New-Item -ItemType Directory -Force -Path $Temp   | Out-Null

$Zip = Join-Path $Temp $Asset
Write-Host "Downloading $Url"
Invoke-WebRequest -Uri $Url -OutFile $Zip

Write-Host "Extracting…"
Expand-Archive -Path $Zip -DestinationPath $Temp -Force

$Src = Join-Path $Temp "sing-box-$Version-windows-amd64"
foreach ($f in @("sing-box.exe", "libcronet.dll", "LICENSE")) {
    $p = Join-Path $Src $f
    if (Test-Path $p) { Move-Item -Force $p $Vendor }
}

Remove-Item -Recurse -Force $Temp

Write-Host "Done. Core installed in $Vendor"
& (Join-Path $Vendor "sing-box.exe") version
