# AUVPN — fetch the zapret2 bundle into vendor/zapret2/.
# The binaries are NOT committed to git (they are a separate upstream project).
# Run this once after cloning, before building.
#
#   powershell -ExecutionPolicy Bypass -File scripts/fetch-zapret2.ps1
#
# Only the files AUVPN actually uses are taken out of the bundle:
#   winws2.exe       the bypass engine itself
#   cygwin1.dll      winws2 is a Cygwin build and cannot start without it
#   WinDivert.dll    the capture library
#   WinDivert64.sys  the capture driver
#   lua/*.lua        the helper and the strategy library of zapret2
#
# Everything else in the upstream bundle (cygwin shell, blockcheck, arm64,
# win7, the legacy winws.exe, the preset .cmd files) stays out: AUVPN starts
# winws2 with its own arguments and drives it from its own service.
#
# Requires internet access to codeload.github.com.

$ErrorActionPreference = "Stop"

# Pinned upstream bundle: bol-van/zapret-win-bundle at this exact commit.
$Commit = "6eb463a6758fb48cd101bc55dfd057e6e9d98af1"
$Url    = "https://codeload.github.com/bol-van/zapret-win-bundle/zip/$Commit"
# SHA-256 of the zip, as published in the Igareck bundle manifest
# (Official_Bundle_20261023_public_v1.json).
$Sha256 = "5f828239310fed0da587bc09eaa22742615b2a85cf41f55ff28128e22231c6de"

$Root   = Split-Path -Parent $PSScriptRoot
$Vendor = Join-Path $Root "vendor\zapret2"
$Temp   = Join-Path $Root "vendor\_dl_zapret2"

# The files taken out of the bundle, relative to its zapret-winws directory.
$Files = @(
    "winws2.exe",
    "cygwin1.dll",
    "WinDivert.dll",
    "WinDivert64.sys",
    "lua\zapret-lib.lua",
    "lua\zapret-antidpi.lua"
)

if (Test-Path -LiteralPath (Join-Path $Vendor "winws2.exe")) {
    Write-Host "zapret2 already present in $Vendor — nothing to do."
    exit 0
}

New-Item -ItemType Directory -Force -Path $Vendor | Out-Null
New-Item -ItemType Directory -Force -Path $Temp   | Out-Null

$Archive = Join-Path $Temp "zapret2-bundle.zip"
Write-Host "Downloading $Url"
$ProgressPreference = "SilentlyContinue"
Invoke-WebRequest -Uri $Url -OutFile $Archive

$actual = (Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actual -ne $Sha256.ToLowerInvariant()) {
    throw "Checksum mismatch: expected $Sha256, got $actual"
}
Write-Host "Checksum OK: $actual"

Write-Host "Extracting…"
Add-Type -AssemblyName System.IO.Compression.FileSystem
$extract = Join-Path $Temp "extract"
[IO.Compression.ZipFile]::ExtractToDirectory($Archive, $extract)
$source = Join-Path $extract "zapret-win-bundle-$Commit\zapret-winws"

foreach ($file in $Files) {
    $from = Join-Path $source $file
    if (!(Test-Path -LiteralPath $from -PathType Leaf)) {
        throw "Not in the bundle: $file"
    }
    $to = Join-Path $Vendor $file
    $parent = Split-Path -Parent $to
    if (!(Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    Copy-Item -LiteralPath $from -Destination $to -Force
    Write-Host "  + $file"
}

Remove-Item -Recurse -Force $Temp
Write-Host "Done. zapret2 installed in $Vendor"
Get-ChildItem -LiteralPath $Vendor -Recurse -File |
    ForEach-Object { "  {0,-28} {1,9}" -f $_.Name, $_.Length }
