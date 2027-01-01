# Windows amd64. No downloads or changes to the release toolchain.
# Use an existing MinGW-w64 compiler, or Zig plus the Rust GNU linker.
[CmdletBinding()]
param(
    [string]$ZigDir,
    [string]$RustGnuDir,
    [string]$Mihomo,
    [string]$Xray,
    [ValidateRange(1, 100)][int]$Count = 1,
    [string]$Run
)

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Windows amd64 only' }
if ([bool]$ZigDir -ne [bool]$RustGnuDir) { throw 'Supply both ZigDir and RustGnuDir, or neither.' }
$go = (Get-Command go.exe -CommandType Application).Source
$vars = @{
    GOOS = 'windows'
    GOARCH = 'amd64'
    CGO_ENABLED = '1'
    GOTOOLCHAIN = 'local'
    GOPROXY = 'off'
    GOTELEMETRY = 'off'
}
if ($Mihomo) { $vars.BEAM2PK_TEST_CORE = (Resolve-Path -LiteralPath $Mihomo).Path }
if ($Xray) { $vars.BEAM2PK_TEST_XRAY = (Resolve-Path -LiteralPath $Xray).Path }
$flags = @('test', '-race', '-mod=readonly', '-p=1', "-count=$Count", '-timeout=10m')
if ($Run) { $flags += @('-run', $Run) }
if ($ZigDir) {
    $zig = (Resolve-Path -LiteralPath $ZigDir).Path
    $rust = (Resolve-Path -LiteralPath (Join-Path $RustGnuDir 'lib/rustlib/x86_64-pc-windows-gnu')).Path
    $bin = Join-Path $rust 'bin/self-contained'
    $lib = (Join-Path $rust 'lib/self-contained').Replace('\','/')
    foreach ($file in @("$zig/zig.exe", "$bin/x86_64-w64-mingw32-gcc.exe", "$bin/ld.exe", "$lib/crt2.o", "$lib/libsynchronization.a")) {
        if (!(Test-Path -LiteralPath $file -PathType Leaf)) { throw "Missing $file" }
    }
    $vars.PATH = "$bin;$zig;$env:PATH"
    $vars.CC = 'zig cc -target x86_64-windows-gnu'
    # Go's Windows race runtime requires a non-PIE test image. Zig can
    # compile cgo but cannot forward these linker flags in this toolchain.
    # Confine the link options to temporary go test -race executables.
    $opts = '-fno-use-linker-plugin -nostartfiles "{0}/crt2.o" "-B{0}/" "-L{0}" -lsynchronization -Wl,--disable-dynamicbase,--disable-high-entropy-va' -f $lib
    $flags += @('-ldflags', "-extld=x86_64-w64-mingw32-gcc.exe -extldflags '$opts'")
}
$flags += @('./internal/...', './cmd/...')
$saved = @{}
Push-Location -LiteralPath (Join-Path $PSScriptRoot '..')
try {
    foreach ($key in $vars.Keys) {
        $saved[$key] = [Environment]::GetEnvironmentVariable($key, 'Process')
        [Environment]::SetEnvironmentVariable($key, $vars[$key], 'Process')
    }
    & $go @flags
    if ($LASTEXITCODE -ne 0) { throw "go test -race failed ($LASTEXITCODE)" }
} finally {
    foreach ($key in $saved.Keys) {
        [Environment]::SetEnvironmentVariable($key, $saved[$key], 'Process')
    }
    Pop-Location
}
