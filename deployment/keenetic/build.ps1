# Run at the project root using Windows PowerShell or pwsh.
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath (Resolve-Path (Join-Path $PSScriptRoot '../..'))
$env:CGO_ENABLED = '0'
$env:GOTELEMETRY = 'off'
$env:GOTOOLCHAIN = 'local'
$env:GOOS = 'windows'
$env:GOARCH = 'amd64'
# Prefer the checked-in pair. An incomplete pair fails validation.
$data = Join-Path $PSScriptRoot 'data'
$mrs = $data
if (-not ((Test-Path "$data/ru.mrs") -or (Test-Path "$data/category-ru.mrs"))) {
    $mrs = 'bin/rules'
    if (-not ((Test-Path "$mrs/ru.mrs") -and (Test-Path "$mrs/category-ru.mrs"))) {
        go run ./cmd/prepare-rules
        if ($LASTEXITCODE) {throw 'Failed to prepare verified MRS files'}
    }
}
$manifest = Get-Content -LiteralPath "$data/checksums.txt"
foreach ($name in @('category-ru.mrs','ru.mrs','ru-lan.txt')) {
    $line = @($manifest | Where-Object { $_ -cmatch ('^[a-f0-9]{64}  ' + [regex]::Escape($name) + '$') })
    $dir = if ($name -eq 'ru-lan.txt') { $data } else { $mrs }
    if ($line.Count -ne 1 -or (Get-FileHash -LiteralPath "$dir/$name" -Algorithm SHA256).Hash -ne $line[0].Substring(0,64)) {
        throw "Unexpected checksum for $name"
    }
}
go generate ./internal/web
if ($LASTEXITCODE) {throw 'Failed to generate offline assets'}
if (-not (Test-Path -LiteralPath 'internal/web/share_routes.json' -PathType Leaf)) {throw 'Missing generated WireGuard routes'}
foreach ($asset in Get-ChildItem -LiteralPath 'internal/web/static' -File | Where-Object { $_.Extension -ne '.gz' }) {
    if (-not (Test-Path -LiteralPath ($asset.FullName + '.gz') -PathType Leaf)) {throw "Missing compressed asset $asset"}
}
$dest = Join-Path (Get-Location) 'bin/release'
New-Item -ItemType Directory -Force -Path $dest | Out-Null
$artifacts = @()
$installer = Join-Path $dest 'install.sh'
[IO.File]::WriteAllText($installer, [IO.File]::ReadAllText((Resolve-Path 'install.sh').Path).Replace("`r`n", "`n"), [Text.UTF8Encoding]::new($false))
$artifacts += $installer
foreach ($name in @('beam2pk','beam2pk-admin')) {
    $out = Join-Path $dest "$name.exe"
    go build -trimpath -ldflags '-s -w' -o $out "./cmd/$name"
    if ($LASTEXITCODE) {throw "Build failed for $name"}
    $artifacts += $out
}
$env:GOOS = 'linux'
$env:GOMIPS = 'softfloat'
$env:GOARM = '7'
foreach ($arch in @('arm64','mipsle','mips','arm')) {
    $env:GOARCH = $arch
    $stem = "beam2pk-linux-$arch"
    $out = Join-Path $dest $stem
    go build -trimpath -ldflags '-s -w' -o $out ./cmd/beam2pk
    if ($LASTEXITCODE) {throw "Build failed for $arch"}
    $artifacts += $out
    $stage = Join-Path $dest "package-$arch"
    New-Item -ItemType Directory -Force -Path "$stage/rules" | Out-Null
    Copy-Item -LiteralPath $out -Destination "$stage/beam2pk"
    foreach ($item in @("setup-home.sh","start-local.sh","start-lab.sh","S99beam2pk","beam2pk-share.sh")) {
        Copy-Item -LiteralPath "$PSScriptRoot/$item" -Destination $stage
        $scriptPath = Join-Path $stage $item
        [IO.File]::WriteAllText($scriptPath, [IO.File]::ReadAllText($scriptPath).Replace("`r`n", "`n"), [Text.UTF8Encoding]::new($false))
    }
    Copy-Item -LiteralPath 'docs/install.md' -Destination $stage
    Copy-Item -LiteralPath 'docs/wireguard.md' -Destination $stage
    Copy-Item -LiteralPath 'docs/keenetic-lab.md' -Destination $stage
    Copy-Item -LiteralPath 'docs/router-local.md' -Destination "$stage/README.md"
    Copy-Item -LiteralPath 'LICENSE','THIRD_PARTY_NOTICES.md' -Destination $stage
    Copy-Item -LiteralPath "$mrs/category-ru.mrs","$mrs/ru.mrs","$data/ru-lan.txt" -Destination "$stage/rules"
    # Explicit file list. Never archive a store, an existing core or a user's configs.
    $archive = Join-Path $dest "$stem.tar.gz"
    tar.exe -czf $archive -C $stage beam2pk start-local.sh start-lab.sh setup-home.sh S99beam2pk keenetic-lab.md README.md install.md wireguard.md beam2pk-share.sh LICENSE THIRD_PARTY_NOTICES.md rules/ru.mrs rules/category-ru.mrs rules/ru-lan.txt
    if ($LASTEXITCODE) {throw "Packaging failed for $arch"}
    $artifacts += $archive
}
$checksums = $artifacts | ForEach-Object {
    $digest = (Get-FileHash -LiteralPath $_ -Algorithm SHA256).Hash.ToLowerInvariant()
    "$digest  $(Split-Path -Leaf $_)"
}
[IO.File]::WriteAllText("$dest/checksums.txt", ($checksums -join "`n") + "`n", [Text.Encoding]::ASCII)
Get-Item -LiteralPath $artifacts | Select-Object Name,Length
