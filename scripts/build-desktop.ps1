[CmdletBinding()]
param(
    [switch]$BuildOnly,
    [switch]$Dev,
    [switch]$WebOnly,
    [string]$WailsVersion = "v2.17.2",
    [string]$WdsSource = ""
)

$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $root

if ([string]::IsNullOrWhiteSpace($WdsSource)) {
    $WdsSource = Join-Path $root "..\wds"
}

$web = Join-Path $root "web"
New-Item -ItemType Directory -Force -Path $web | Out-Null

$go = (Get-Command go.exe -ErrorAction Stop).Source
$goroot = (& $go env GOROOT).Trim()
$gopath = (& $go env GOPATH).Trim()
$wails = Join-Path $gopath "bin\wails.exe"

Write-Host "Building ForeverSafe WebAssembly module..."
$env:GOOS = "js"
$env:GOARCH = "wasm"
& $go build -trimpath -ldflags "-s -w" -o (Join-Path $web "foreversafe.wasm") ".\cmd\foreversafe-wasm"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Remove-Item Env:GOOS -ErrorAction SilentlyContinue
Remove-Item Env:GOARCH -ErrorAction SilentlyContinue

$wasmExec = Join-Path $goroot "lib\wasm\wasm_exec.js"
if (-not (Test-Path $wasmExec)) {
    throw "Go Wasm runtime not found at $wasmExec"
}
Copy-Item -LiteralPath $wasmExec -Destination (Join-Path $web "wasm_exec.js") -Force

if (Test-Path $WdsSource) {
    Write-Host "Vendoring Web Design System from $WdsSource..."
    $wdsDest = Join-Path $web "wds"
    Remove-Item -LiteralPath $wdsDest -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force -Path $wdsDest | Out-Null
    foreach ($file in @("wds.css", "wds.js", "theme-init.js")) {
        Copy-Item -LiteralPath (Join-Path $WdsSource $file) -Destination $wdsDest -Force
    }
    foreach ($directory in @("tokens", "base", "icons", "components")) {
        Copy-Item -LiteralPath (Join-Path $WdsSource $directory) -Destination $wdsDest -Recurse -Force
    }
    & $go test ".\test\browser" -run TestVendoredWDSManifest -update
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
else {
    Write-Host "WDS source not found at $WdsSource; using the existing $web bundle."
    if ($WebOnly) {
        Write-Host "Verifying the existing vendored WDS manifest..."
        & $go test ".\test\browser" -run TestVendoredWDSManifest
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
}

Write-Host "Pinning web assets..."
& $go run ".\cmd\foreversafe-pin" $web
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if ($WebOnly) {
    Write-Host "Web build complete: $web"
    exit 0
}

$desktopDist = Join-Path $root "desktop\frontend\dist"
New-Item -ItemType Directory -Force -Path $desktopDist | Out-Null
Get-ChildItem -LiteralPath $desktopDist -Force | Remove-Item -Recurse -Force
Get-ChildItem -LiteralPath $web -Force | Copy-Item -Destination $desktopDist -Recurse -Force

if (-not (Test-Path $wails)) {
    Write-Host "Installing Wails $WailsVersion..."
    & $go install "github.com/wailsapp/wails/v2/cmd/wails@$WailsVersion"
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

Set-Location (Join-Path $root "desktop")
if ($Dev) {
    & $wails dev -skipbindings
    exit $LASTEXITCODE
}

Write-Host "Building Windows desktop application..."
& $wails build -clean -skipbindings
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if ($BuildOnly) {
    Write-Host "Desktop build: desktop\build\bin"
    exit 0
}

$exe = Get-ChildItem -LiteralPath (Join-Path $root "desktop\build\bin") -Filter "*.exe" |
    Where-Object { $_.Name -notlike "*-amd64.exe" } |
    Select-Object -First 1
if (-not $exe) {
    $exe = Get-ChildItem -LiteralPath (Join-Path $root "desktop\build\bin") -Filter "*.exe" |
        Select-Object -First 1
}
if (-not $exe) {
    throw "Wails build completed but no executable was found."
}

Write-Host "Launching $($exe.FullName)"
Start-Process -FilePath $exe.FullName
