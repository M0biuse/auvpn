# Builds the sing-box core from source (pure Go, CGO disabled) instead of
# downloading a prebuilt executable. Reproduces the official Windows build:
# same pinned revision, build tags and linker flags. Requires Go >= 1.25.5.
#
#   .\scripts\build-core.ps1                       # default work dir under user profile
#   .\scripts\build-core.ps1 -WorkRoot G:\AumapCargo   # put Go cache/build on another drive
#
# Output is installed into vendor/sing-box/ (sing-box.exe + libcronet.dll).
param(
    [string]$Version = '1.14.4',
    [string]$Revision = 'c005f35300ce76427dc285481ec5695f5b179cd2',
    [string]$WorkRoot = (Join-Path $env:USERPROFILE 'auvpn-core-build')
)
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
if (!(Get-Command go -ErrorAction SilentlyContinue)) {
    throw 'Go toolchain not found. Install Go >= 1.25.5 from https://go.dev/dl/ and re-run.'
}
$Src = Join-Path $WorkRoot 'sing-box-src'
$env:GOPATH = Join-Path $WorkRoot 'go'
$env:GOMODCACHE = Join-Path $env:GOPATH 'pkg\mod'
$env:GOCACHE = Join-Path $env:GOPATH 'build-cache'
$env:GOTOOLCHAIN = 'local'
$env:CGO_ENABLED = '0'; $env:GOOS = 'windows'; $env:GOARCH = 'amd64'
New-Item -ItemType Directory -Path $env:GOMODCACHE, $env:GOCACHE -Force | Out-Null
if (!(Test-Path -LiteralPath $Src)) {
    git clone --depth 1 --branch "v$Version" https://github.com/SagerNet/sing-box.git $Src
    if ($LASTEXITCODE) { throw 'git clone failed' }
}
Push-Location $Src
try {
    $head = (git rev-parse HEAD).Trim()
    if ($head -ne $Revision) { throw "Revision mismatch: HEAD $head != pinned $Revision" }
    $Tags = (Get-Content release\DEFAULT_BUILD_TAGS_WINDOWS -Raw).Trim()
    $Ldflags = "-X github.com/sagernet/sing-box/constant.Version=$Version -X runtime.godebugDefault=multipathtcp=0,tlssha1=1 -checklinkname=0 -s -w -buildid="
    $Out = Join-Path $WorkRoot 'sing-box-build'
    New-Item -ItemType Directory -Path $Out -Force | Out-Null
    "Building sing-box $Version (revision $head, CGO disabled)..."
    go build -trimpath -tags "$Tags" -ldflags "$Ldflags" -o (Join-Path $Out 'sing-box.exe') ./cmd/sing-box
    if ($LASTEXITCODE) { throw 'sing-box build failed' }
} finally { Pop-Location }
$Vendor = Join-Path $Root 'vendor\sing-box'
New-Item -ItemType Directory -Path $Vendor -Force | Out-Null
Copy-Item -LiteralPath (Join-Path $Out 'sing-box.exe') -Destination (Join-Path $Vendor 'sing-box.exe') -Force
# libcronet.dll is embedded in the cronet-go source module; extract the windows/amd64 one.
$cronet = Get-ChildItem -LiteralPath (Join-Path $env:GOMODCACHE 'github.com\sagernet\cronet-go') -Recurse -Filter 'libcronet.dll' -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -match 'windows_amd64' } | Select-Object -First 1
if ($cronet) { Copy-Item -LiteralPath $cronet.FullName -Destination (Join-Path $Vendor 'libcronet.dll') -Force }
else { Write-Warning 'libcronet.dll not found in module cache; naive outbound will be unavailable.' }
"=== installed core ==="
& (Join-Path $Vendor 'sing-box.exe') version