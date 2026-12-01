# AUVPN dev-launcher with Slint live-reload.
#
# The app refuses to start a debug build (src/build_info.rs): the launcher
# therefore builds and runs the release profile.
#
#   .\dev.ps1            build (if needed) + run + watch .rs for auto-rebuild
#   .\dev.ps1 -NoWatch   build + run, no Rust watcher (UI still live-reloads)
#   .\dev.ps1 -BuildOnly just build with the live feature
#   .\dev.ps1 -Mcp       + embedded Slint MCP server on 127.0.0.1:$env:AUVPN_MCP_PORT (default 9315)
#                        -> runtime UI inspection: element tree, click_element, take_screenshot

param(
    [switch]$NoWatch,
    [switch]$BuildOnly,
    [switch]$Mcp
)

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot

# Resolve the cargo target dir: honor CARGO_TARGET_DIR if the user sets it,
# otherwise the default ./target. No machine-specific paths are hardcoded.
$targetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $root "target" }
$exe  = Join-Path $targetDir "release\auvpn.exe"

$env:SLINT_LIVE_PREVIEW = "1"
$features = "live"
if ($Mcp) {
    $features = "live,mcp"
    # Build-time: keep element ids/source locations for the MCP tree.
    $env:SLINT_EMIT_DEBUG_INFO = "1"
    # Runtime: bind the MCP server to localhost.
    if (-not $env:AUVPN_MCP_PORT) { $env:AUVPN_MCP_PORT = "9315" }
    $env:SLINT_MCP_PORT = $env:AUVPN_MCP_PORT
}

function Build-Live {
    Push-Location $root
    try {
        cargo build --release --features $features 2>&1 | Select-Object -Last 4
        if ($LASTEXITCODE -ne 0) { throw "build failed" }
    } finally { Pop-Location }
}

function Stop-App {
    Get-Process auvpn -ErrorAction SilentlyContinue | Stop-Process -Force
    Start-Sleep -Milliseconds 700
}

function Start-App {
    $log = Join-Path $root "run\live.log"
    New-Item -ItemType Directory -Path (Split-Path $log) -Force | Out-Null
    Start-Process -FilePath $exe -RedirectStandardError $log -WindowStyle Hidden
    Start-Sleep -Seconds 2
}

Write-Host "== AUVPN dev (Slint live-reload) ==" -ForegroundColor Cyan
Build-Live
if ($BuildOnly) { Write-Host "build done"; return }

Stop-App
Start-App
Write-Host "app running. Edit ui/app.slint -> changes apply live." -ForegroundColor Green
if ($Mcp) { Write-Host "MCP endpoint: http://127.0.0.1:$env:SLINT_MCP_PORT/mcp (Streamable HTTP / JSON-RPC)" -ForegroundColor Cyan }

if ($NoWatch) {
    Write-Host "Rust watcher disabled (-NoWatch). Re-run dev.ps1 after .rs changes."
    return
}

Write-Host "watching src/*.rs + Cargo.toml for auto-rebuild... (Ctrl+C to stop)"
$last = Get-ChildItem "$root\src\*.rs", "$root\Cargo.toml" |
        ForEach-Object { $_.LastWriteTimeUtc.Ticks } | Measure-Object -Maximum |
        ForEach-Object { $_.Maximum }

while ($true) {
    Start-Sleep -Milliseconds 1200
    $cur = Get-ChildItem "$root\src\*.rs", "$root\Cargo.toml" |
           ForEach-Object { $_.LastWriteTimeUtc.Ticks } | Measure-Object -Maximum |
           ForEach-Object { $_.Maximum }
    if ($cur -gt $last) {
        $last = $cur
        Start-Sleep -Milliseconds 600   # debounce burst saves
        Write-Host "`n[rust change] rebuilding..." -ForegroundColor Yellow
        try {
            Build-Live
            Stop-App
            Start-App
            Write-Host "[rust change] restarted." -ForegroundColor Green
        } catch {
            Write-Host "[rust change] build error — fix and save again." -ForegroundColor Red
        }
    }
}