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
}
$Stage = Join-Path $Work 'AUVPN'
New-Item -ItemType Directory -Path $Stage | Out-Null
foreach ($name in 'auvpn.exe','guard_service.exe') {
    Copy-Item -LiteralPath "$BuildRoot\release\$name" -Destination "$Stage\$name"
}
foreach ($name in 'sing-box.exe','libcronet.dll') {
    Copy-Item -LiteralPath "$Root\vendor\sing-box\$name" -Destination "$Stage\$name"
}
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
# Preserve actual dependency license files; do not synthesize legal terms.
$metadata = cargo metadata --manifest-path "$Root\Cargo.toml" --format-version 1 --locked | ConvertFrom-Json
if ($LASTEXITCODE) { throw 'cargo metadata failed' }
$inventory = @()
foreach ($package in $metadata.packages) {
    $inventory += [pscustomobject]@{name=$package.name;version=$package.version;license=$package.license;source=$package.source}
    $dir = Split-Path -Parent $package.manifest_path
    $files = Get-ChildItem -LiteralPath $dir -File | Where-Object { $_.Name -match '^(LICENSE|LICENCE|COPYING|NOTICE)' }
    if ($files) {
        $dest = Join-Path $Licenses ($package.name + '-' + $package.version)
        New-Item -ItemType Directory -Path $dest | Out-Null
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
$Zip = "$Root\dist\AUVPN-0.1.0-win64-portable.zip"
$Setup = "$Root\dist\AUVPN-0.1.0-win64-setup.exe"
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
