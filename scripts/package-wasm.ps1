[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^(?:[0-9a-f]{40}|[0-9a-f]{64})$')]
    [string]$Revision,
    [ValidateSet('wallet', 'tenq')]
    [string]$Package = 'wallet',
    [ValidateRange(1, 64)]
    [int]$Jobs = 1,
    [string]$PreflightScript,
    [string]$Holder,
    [string]$TargetRoot,
    [switch]$OfflineTools
)

$ErrorActionPreference = 'Stop'
if (Test-Path Env:CARGO_ENCODED_RUSTFLAGS) {
    if ($env:CARGO_ENCODED_RUSTFLAGS) {
        throw 'Unset CARGO_ENCODED_RUSTFLAGS so the release remaps and per-build target flags are applied.'
    }
    # Cargo prefers CARGO_ENCODED_RUSTFLAGS even when it is empty.
    Remove-Item Env:CARGO_ENCODED_RUSTFLAGS
}

$settings = @{
    wallet = @{ crate = @('crates', 'wasm'); name = 'tenrai_wasm'; package = 'tenrai-wasm'; profile = 'tenrai-wire-v1'; threads = $false; wasmOpt = @(); web = [ordered]@{} }
    tenq = @{ crate = @('crates', 'tenq-wasm'); name = 'tenrai_tenq_wasm'; package = 'tenrai-tenq-wasm'; profile = 'tenrai-mining-v1'; threads = $true; wasmOpt = @('--enable-threads'); web = [ordered]@{ webgpu = 'tenq-webgpu.js'; shader = 'tenq-shader.js' } }
}[$Package]

$repositoryRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$crateRoot = [System.IO.Path]::Combine([string[]](@($repositoryRoot) + $settings.crate))
$packageRoot = Join-Path $crateRoot 'pkg'
if ($PreflightScript) {
    $PreflightScript = (Resolve-Path -LiteralPath $PreflightScript).Path
    if (!(Test-Path -LiteralPath $PreflightScript -PathType Leaf)) { throw 'PreflightScript must be a file.' }
}
if ($TargetRoot) {
    if (![System.IO.Path]::IsPathRooted($TargetRoot)) { throw 'TargetRoot must be absolute.' }
    $TargetRoot = [System.IO.Path]::GetFullPath($TargetRoot)
    New-Item -ItemType Directory -Path $TargetRoot -Force | Out-Null
}
function Invoke-QualificationPreflight {
    if (!$PreflightScript) { return }
    $pythonLauncher = 'python3'
    $guardArguments = @()
    if ($toolOs -eq 'windows') {
        $pythonLauncher = 'py'
        $guardArguments += '-3.14'
    }
    $guardArguments += @('-E', '-s', '-B', $PreflightScript, '--commit-gb', '8')
    if ($Holder) { $guardArguments += @('--holder', $Holder) }
    if ($TargetRoot) { $guardArguments += @('--room', "$TargetRoot=8") }
    $python = (Get-Command $pythonLauncher -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    & $python @guardArguments
    if ($LASTEXITCODE -ne 0) { throw 'Qualification preflight refused the next WASM command.' }
}
$wasmOptArguments = @(
    '-O',
    '--enable-bulk-memory',
    '--enable-nontrapping-float-to-int',
    '--enable-sign-ext',
    '--enable-mutable-globals',
    '--enable-reference-types',
    '--enable-multivalue'
) + $settings.wasmOpt

$cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $HOME '.cargo' }
if (!(Test-Path -LiteralPath $cargoHome -PathType Container)) {
    throw "CARGO_HOME does not exist: $cargoHome"
}
$cargoHome = (Resolve-Path -LiteralPath $cargoHome).Path
. (Join-Path $PSScriptRoot 'wasm/tools.ps1')

# Allow rustup's install progress on stderr in Windows PowerShell.
$ErrorActionPreference = 'Continue'
$sysroot = rustc --print sysroot 2>$null | Select-Object -Last 1
$ErrorActionPreference = 'Stop'
if ($LASTEXITCODE -ne 0 -or !$sysroot) {
    throw 'rustc did not print its sysroot.'
}
$sysroot = $sysroot.Trim()
if ($cargoHome -match '\s' -or $sysroot -match '\s') {
    throw 'CARGO_HOME and the Rust sysroot must not contain spaces, since the remap goes through rustflags.'
}
$builderPaths = @($cargoHome, $repositoryRoot, $sysroot) | ForEach-Object { $_.Replace('/', '\'); $_.Replace('\', '/') } | Select-Object -Unique
$stdSources = [System.IO.Path]::Combine($sysroot, 'lib', 'rustlib', 'src', 'rust')
if ($OfflineTools) {
    $targetLib = [System.IO.Path]::Combine($sysroot, 'lib', 'rustlib', 'wasm32-unknown-unknown', 'lib')
    if (!(Test-Path -LiteralPath $targetLib -PathType Container)) {
        throw '-OfflineTools requires the wasm32-unknown-unknown target to be installed already.'
    }
    if ($settings.threads -and !(Test-Path -LiteralPath (Join-Path $stdSources 'library/Cargo.toml') -PathType Leaf)) {
        throw '-OfflineTools requires rust-src to be installed already for the threads build.'
    }
}
# Include both separator forms in remaps for compiler-emitted paths.
$remapPairs = @(
    @($cargoHome, '/cargo'),
    @($sysroot, '/rust-sysroot'),
    @($stdSources, '/rust')
) | ForEach-Object {
    $source, $destination = $_
    @($source, $source.Replace('/', '\'), $source.Replace('\', '/')) |
        Select-Object -Unique | ForEach-Object { "$_=$destination" }
}
$remap = ($remapPairs | ForEach-Object { "--remap-path-prefix=$_" }) -join ' '

function Optimize-Wasm([string]$Path, [string[]]$Arguments) {
    if (!(Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "wasm-pack did not create $Path."
    }
    $temporaryPath = Join-Path (Split-Path -Parent $Path) ('.{0}.{1}.wasm' -f [System.IO.Path]::GetFileNameWithoutExtension($Path), [guid]::NewGuid().ToString('N'))
    $previousErrorActionPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        Invoke-QualificationPreflight
        & $wasmOptPath $Path '-o' $temporaryPath @Arguments
        $invoked = $?
        $exitCode = $LASTEXITCODE
        $ErrorActionPreference = $previousErrorActionPreference
        if (!$invoked -or $exitCode -ne 0 -or !(Test-Path -LiteralPath $temporaryPath -PathType Leaf)) {
            throw "Pinned wasm-opt did not optimize $Path."
        }
        Move-Item -LiteralPath $temporaryPath -Destination $Path -Force
    }
    finally {
        $ErrorActionPreference = $previousErrorActionPreference
        if (Test-Path -LiteralPath $temporaryPath) {
            Remove-Item -LiteralPath $temporaryPath -Force
        }
    }
}

function Build-Package([string]$OutDir, [string]$Name, [string[]]$Flags, [string[]]$CargoArguments) {
    $previousTargetFlags = $env:CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS
    $previousRustFlags = $env:RUSTFLAGS
    $previousEncodedFlags = $env:CARGO_ENCODED_RUSTFLAGS
    $previousJobs = $env:CARGO_BUILD_JOBS
    $previousBuildTarget = $env:CARGO_TARGET_DIR
    $effectiveFlags = @($previousRustFlags, $previousTargetFlags, ($Flags -join ' ')) |
        Where-Object { $_ }
    $effectiveFlags = $effectiveFlags -join ' '
    $env:CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS = $effectiveFlags
    $env:RUSTFLAGS = $effectiveFlags
    $env:CARGO_ENCODED_RUSTFLAGS = ($effectiveFlags -split '\s+' | Where-Object { $_ }) -join [char]31
    $env:CARGO_BUILD_JOBS = "$Jobs"
    if ($TargetRoot) { $env:CARGO_TARGET_DIR = Join-Path $TargetRoot $Name }
    Push-Location $repositoryRoot
    try {
        $ErrorActionPreference = 'Continue'
        Invoke-QualificationPreflight
        $mode = if ($OfflineTools) { @('--mode', 'no-install') } else { @() }
        & $wasmPackPath build $crateRoot --target web --release --no-opt --out-dir $OutDir --out-name $Name @mode @CargoArguments
        $invoked = $?
        $exitCode = $LASTEXITCODE
        $ErrorActionPreference = 'Stop'
        if (!$invoked -or $exitCode -ne 0) {
            throw "wasm-pack did not build $Name."
        }
        Optimize-Wasm -Path (Join-Path ([System.IO.Path]::Combine($crateRoot, $OutDir)) "$($Name)_bg.wasm") -Arguments $wasmOptArguments
    }
    finally {
        $env:CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS = $previousTargetFlags
        $env:RUSTFLAGS = $previousRustFlags
        $env:CARGO_ENCODED_RUSTFLAGS = $previousEncodedFlags
        $env:CARGO_BUILD_JOBS = $previousJobs
        $env:CARGO_TARGET_DIR = $previousBuildTarget
        Pop-Location
    }
}

Build-Package -OutDir 'pkg' -Name $settings.name -Flags @($remap) -CargoArguments @('--', '--locked', '--offline')
$assets = [ordered]@{ module = "$($settings.name).js"; wasm = "$($settings.name)_bg.wasm" }

if ($settings.threads) {
    # Rebuild std with atomics for the shared worker memory.
    $previousBootstrap = $env:RUSTC_BOOTSTRAP
    $previousTarget = $env:CARGO_TARGET_DIR
    $env:RUSTC_BOOTSTRAP = '1'
    $env:CARGO_TARGET_DIR = [System.IO.Path]::Combine($repositoryRoot, 'target', 'wasm-threads')
    try {
        Build-Package -OutDir 'pkg-threads' -Name "$($settings.name)_threads" -Flags @(
            # Keep stack and TLS names through bindgen, then strip debug metadata.
            '-C strip=none',
            '-C target-feature=+atomics,+bulk-memory,+mutable-globals',
            '-C link-arg=--shared-memory',
            '-C link-arg=--import-memory',
            '-C link-arg=--max-memory=4294967296',
            '-C link-arg=--export=__wasm_init_tls',
            '-C link-arg=--export=__tls_size',
            '-C link-arg=--export=__tls_align',
            '-C link-arg=--export=__tls_base',
            '-C link-arg=--export=__heap_base',
            '-C link-arg=--export=__stack_pointer',
            $remap
        ) -CargoArguments @('--', '--locked', '--offline', '-Z', 'build-std=panic_abort,std')
    }
    finally {
        $env:RUSTC_BOOTSTRAP = $previousBootstrap
        $env:CARGO_TARGET_DIR = $previousTarget
    }
    foreach ($file in @("$($settings.name)_threads.js", "$($settings.name)_threads_bg.wasm", "$($settings.name)_threads.d.ts")) {
        Copy-Item -LiteralPath ([System.IO.Path]::Combine($crateRoot, 'pkg-threads', $file)) -Destination $packageRoot -Force
    }
    $assets.threads_module = "$($settings.name)_threads.js"
    $assets.threads_wasm = "$($settings.name)_threads_bg.wasm"
}

foreach ($asset in $settings.web.GetEnumerator()) {
    Copy-Item -LiteralPath ([System.IO.Path]::Combine($crateRoot, 'web', $asset.Value)) -Destination (Join-Path $packageRoot $asset.Value) -Force
    $assets[$asset.Key] = $asset.Value
}

$release = [ordered]@{
    format = 1
    package = $settings.package
    version = (Get-Content -LiteralPath (Join-Path $packageRoot 'package.json') -Raw | ConvertFrom-Json).version
    revision = $Revision
    api_version = 1
    protocol_profile = $settings.profile
    assets = [ordered]@{}
}
foreach ($asset in $assets.GetEnumerator()) {
    $path = Join-Path $packageRoot $asset.Value
    if (!(Test-Path -LiteralPath $path)) {
        throw "The package misses $($asset.Value)."
    }
    if ($asset.Value.EndsWith('.wasm')) {
        $binary = [System.Text.Encoding]::GetEncoding(28591).GetString([System.IO.File]::ReadAllBytes($path))
        foreach ($builderPath in $builderPaths) {
            if ($binary.IndexOf($builderPath, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
                throw "$($asset.Value) still names the build machine's $builderPath."
            }
        }
    }
    $release.assets[$asset.Key] = [ordered]@{
        file = $asset.Value
        sha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    }
}

$releasePath = Join-Path $packageRoot 'release.json'
$json = ($release | ConvertTo-Json -Depth 4) -replace "`r`n", "`n"
[System.IO.File]::WriteAllText(
    $releasePath,
    $json,
    [System.Text.UTF8Encoding]::new($false)
)

Write-Host "Created reviewed browser package: $packageRoot"
