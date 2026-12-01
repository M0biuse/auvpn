param([string]$BuildRoot = 'G:\AumapCargo\auvpn-package-build-20261123', [switch]$SkipBuild)
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
if (!(Test-Path -LiteralPath (Split-Path -Parent $BuildRoot))) { throw 'Build parent unavailable' }
if (!(Test-Path -LiteralPath "$Root\dist")) { throw 'dist unavailable' }
$Work = Join-Path $BuildRoot ('package-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $Work | Out-Null
$Temp = Join-Path $Work 'temp'
New-Item -ItemType Directory -Path $Temp | Out-Null
$env:TEMP = $Temp; $env:TMP = $Temp
if (!$SkipBuild) {
    cargo build --manifest-path "$Root\Cargo.toml" --release --locked --target-dir $BuildRoot --bins -j 4
    if ($LASTEXITCODE) { throw 'Application build failed' }
    # The elevated helper service of the anti-DPI module ships with the app:
    # WinDivert needs Administrator, the app itself must stay unprivileged.
    cargo build --manifest-path "$Root\service\Cargo.toml" --release --locked --target-dir $BuildRoot --bins -j 4
    if ($LASTEXITCODE) { throw 'Anti-DPI service build failed' }
}
# The manifest is the single source of truth for what gets shipped: a removed
# [[bin]] target must never be staged from a stale leftover in the build dir.
$metadata = cargo metadata --manifest-path "$Root\Cargo.toml" --format-version 1 --locked | ConvertFrom-Json
if ($LASTEXITCODE) { throw 'cargo metadata failed' }
$RootManifest = [IO.Path]::GetFullPath((Join-Path $Root 'Cargo.toml'))
$RootPackage = $metadata.packages | Where-Object { [IO.Path]::GetFullPath($_.manifest_path) -eq $RootManifest }
$Bins = @($RootPackage.targets | Where-Object { $_.kind -contains 'bin' } | ForEach-Object { "$($_.name).exe" })
if (!$Bins.Count) { throw 'No binary targets declared in Cargo.toml' }
# Newest input that feeds the binary. Cargo rebuilds when an input is newer
# than the output, so an output older than this is a stale artifact.
$Inputs = @(Get-ChildItem -LiteralPath "$Root\src" -Recurse -File -Filter *.rs)
$Inputs += @(Get-ChildItem -LiteralPath "$Root\ui" -Recurse -File -Filter *.slint)
$Inputs += @(Get-Item -LiteralPath "$Root\Cargo.toml")
$Inputs += @(Get-Item -LiteralPath "$Root\Cargo.lock")
$Inputs += @(Get-Item -LiteralPath "$Root\build.rs")
$NewestInput = ($Inputs | Measure-Object -Property LastWriteTime -Maximum).Maximum
$Stage = Join-Path $Work 'AUVPN'
New-Item -ItemType Directory -Path $Stage | Out-Null
foreach ($name in $Bins) {
    $source = "$BuildRoot\release\$name"
    if (!(Test-Path -LiteralPath $source)) { throw "Build output missing: $name (cargo did not produce it)" }
    if ((Get-Item -LiteralPath $source).LastWriteTime -lt $NewestInput) {
        throw "Stale build output: $name was not rebuilt from the current sources"
    }
    Copy-Item -LiteralPath $source -Destination "$Stage\$name"
}
foreach ($name in 'sing-box.exe','libcronet.dll') {
    Copy-Item -LiteralPath "$Root\vendor\sing-box\$name" -Destination "$Stage\$name"
}
# The zapret2 bundle: the bypass engine, the capture driver and the Lua
# libraries. The elevated service looks for it next to its own executable.
$ZapretFiles = @(
    'winws2.exe',
    'cygwin1.dll',
    'WinDivert.dll',
    'WinDivert64.sys',
    'lua\zapret-lib.lua',
    'lua\zapret-antidpi.lua'
)
foreach ($file in $ZapretFiles) {
    $source = Join-Path "$Root\vendor\zapret2" $file
    if (!(Test-Path -LiteralPath $source -PathType Leaf)) {
        throw "zapret2 bundle is incomplete: $file (run scripts/fetch-zapret2.ps1)"
    }
}
New-Item -ItemType Directory -Path "$Stage\zapret2\lua" | Out-Null
foreach ($file in $ZapretFiles) {
    Copy-Item -LiteralPath (Join-Path "$Root\vendor\zapret2" $file) -Destination (Join-Path "$Stage\zapret2" $file)
}
# The service binary: it is installed on demand with administrator rights.
$ServiceExe = "$BuildRoot\release\auvpn-antidpi-service.exe"
if (!(Test-Path -LiteralPath $ServiceExe)) { throw 'Build output missing: auvpn-antidpi-service.exe' }
Copy-Item -LiteralPath $ServiceExe -Destination "$Stage\auvpn-antidpi-service.exe"
foreach ($name in 'msvcp140.dll','vcruntime140.dll','vcruntime140_1.dll') {
    $source = "$Root\dist\$name"
    $signature = Get-AuthenticodeSignature -LiteralPath $source
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'Microsoft') { throw "Untrusted runtime: $name" }
    Copy-Item -LiteralPath $source -Destination "$Stage\$name"
}
foreach ($name in 'LICENSE','NOTICE') { Copy-Item -LiteralPath "$Root\$name" -Destination "$Stage\$name" }
if (!(Test-Path -LiteralPath "$Root\legal")) { throw 'legal/ not ready: refusing incomplete release' }
Copy-Item -LiteralPath "$Root\legal" -Destination "$Stage\legal" -Recurse
$Licenses = "$Stage\licenses"
New-Item -ItemType Directory -Path $Licenses | Out-Null
Copy-Item -LiteralPath "$Root\vendor\sing-box\LICENSE" -Destination "$Licenses\sing-box-LICENSE"
# The components that ship next to the app keep their own terms. The license
# texts come from upstream; nothing here is written by us.
foreach ($file in 'zapret2-LICENSE.txt','WinDivert-LICENSE.txt','cygwin-LICENSE.txt','LGPL-3.0.txt') {
    $source = Join-Path "$Root\third-party" $file
    if (!(Test-Path -LiteralPath $source -PathType Leaf)) { throw "Missing third-party license: $file" }
    Copy-Item -LiteralPath $source -Destination (Join-Path $Licenses $file)
}
Copy-Item -LiteralPath "$Root\third-party\README.md" -Destination "$Licenses\README.md"
# Preserve actual dependency license files; do not synthesize legal terms.
# The service package brings its own dependencies (windows-service), so both
# manifests are inventoried.
$inventory = @()
$manifests = @("$Root\Cargo.toml", "$Root\service\Cargo.toml")
$packages = @()
foreach ($manifest in $manifests) {
    $meta = cargo metadata --manifest-path $manifest --format-version 1 --locked | ConvertFrom-Json
    if ($LASTEXITCODE) { throw "cargo metadata failed: $manifest" }
    $packages += $meta.packages
}
# The app and the service share most of their dependencies: every crate is
# listed and copied once, by name and version.
$seen = @{}
foreach ($package in $packages) {
    $key = ($package.name + '-' + $package.version)
    if ($seen.ContainsKey($key)) { continue }
    $seen[$key] = $true
    $inventory += [pscustomobject]@{name=$package.name;version=$package.version;license=$package.license;source=$package.source}
    $dir = Split-Path -Parent $package.manifest_path
    $files = Get-ChildItem -LiteralPath $dir -File | Where-Object { $_.Name -match '^(LICENSE|LICENCE|COPYING|NOTICE)' }
    if ($files) {
        $dest = Join-Path $Licenses $key
        New-Item -ItemType Directory -Path $dest -Force | Out-Null
        foreach ($file in $files) { Copy-Item -LiteralPath $file.FullName -Destination $dest }
    }
}
$inventory | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath "$Stage\rust-dependencies.json" -Encoding utf8
# Custom binary envelope: path, length, SHA-256, bytes. Native installer reads it directly.
$Payload = "$Work\payload.bin"
$stream = [IO.File]::Open($Payload, [IO.FileMode]::CreateNew)
$writer = [IO.BinaryWriter]::new($stream)
try {
    $writer.Write([Text.Encoding]::ASCII.GetBytes('AUVPN001'))
    foreach ($file in (Get-ChildItem -LiteralPath $Stage -File -Recurse | Sort-Object FullName)) {
        $name = [IO.Path]::GetRelativePath($Stage, $file.FullName).Replace('\','/')
        $bytes = [IO.File]::ReadAllBytes($file.FullName)
        $path = [Text.Encoding]::UTF8.GetBytes($name)
        $writer.Write([uint32]$path.Length); $writer.Write([uint64]$bytes.Length)
        $writer.Write($path); $writer.Write([Security.Cryptography.SHA256]::HashData($bytes)); $writer.Write($bytes)
    }
} finally { $writer.Dispose(); $stream.Dispose() }
$env:AUVPN_PAYLOAD = $Payload
cargo build --manifest-path "$Root\installer\Cargo.toml" --release --locked --target-dir "$BuildRoot\installer" -j 4
if ($LASTEXITCODE) { throw 'Installer build failed' }
cargo test --manifest-path "$Root\installer\Cargo.toml" --release --locked --target-dir "$BuildRoot\installer" -j 4
if ($LASTEXITCODE) { throw 'Installer tests failed' }
$Installer = "$BuildRoot\installer\release\auvpn-installer.exe"
# Integrity is checked by cargo test; never execute the installer during packaging.
# The version comes from the manifest: the names of the artifacts always
# match the build they carry.
$Version = (Select-String -Path "$Root\Cargo.toml" -Pattern '^version\s*=\s*"([^"]+)"' | Select-Object -First 1).Matches[0].Groups[1].Value
if (-not $Version) { throw 'Cannot read the version from Cargo.toml' }
$Zip = "$Root\dist\AUVPN-$Version-win64-portable.zip"
$Setup = "$Root\dist\AUVPN-$Version-win64-setup.exe"
foreach ($path in $Zip,$Setup) { if (Test-Path -LiteralPath $path) { throw "Refusing overwrite: $path" } }
[IO.File]::WriteAllText("$Stage\portable.flag", 'AUVPN portable data mode')
[IO.Compression.ZipFile]::CreateFromDirectory($Stage, $Zip, [IO.Compression.CompressionLevel]::Optimal, $true)
$archive = [IO.Compression.ZipFile]::OpenRead($Zip)
try {
    foreach ($entry in $archive.Entries) {
        $source = Join-Path $Work $entry.FullName
        $s = $entry.Open()
        try {
            $actual = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($s))
            $expected = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
            if ($actual -ne $expected) { throw "ZIP mismatch: $($entry.FullName)" }
        } finally { $s.Dispose() }
    }
} finally { $archive.Dispose() }
Copy-Item -LiteralPath $Installer -Destination $Setup
Get-FileHash -LiteralPath $Zip,$Setup -Algorithm SHA256 | Format-List
"Package work directory retained: $Work"
