[CmdletBinding()]
param(
    [switch]$SkipBuild,
    [ValidateRange(1, 64)]
    [int]$Jobs = 1,
    [string]$PreflightScript,
    [string]$Holder,
    [string]$TargetRoot
)

$ErrorActionPreference = 'Stop'

$crate = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../crates/tsp2/prover-wasm')).Path
$package = Join-Path $crate 'package'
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
    if ($env:OS -eq 'Windows_NT') {
        $pythonLauncher = 'py'
        $guardArguments += '-3'
    }
    $guardArguments += @('-E', '-s', '-B', $PreflightScript, '--commit-gb', '8')
    if ($Holder) { $guardArguments += @('--holder', $Holder) }
    if ($TargetRoot) { $guardArguments += @('--room', "$TargetRoot=8") }
    $python = (Get-Command $pythonLauncher -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    & $python @guardArguments
    if ($LASTEXITCODE -ne 0) { throw 'Qualification preflight refused the next prover command.' }
}

# Keep machine paths out of WASM source locations.
$repositoryRoot = (Resolve-Path ([System.IO.Path]::Combine($PSScriptRoot, '..'))).Path
$cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $HOME '.cargo' }
if (!(Test-Path -LiteralPath $cargoHome -PathType Container)) { throw "CARGO_HOME does not exist: $cargoHome" }
$cargoHome = (Resolve-Path -LiteralPath $cargoHome).Path
Push-Location $crate
try {
    # Allow rustup's install progress on stderr in Windows PowerShell.
    $ErrorActionPreference = 'Continue'
    $sysroot = rustc --print sysroot 2>$null | Select-Object -Last 1
    $sysrootCode = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
}
finally { Pop-Location }
if ($sysrootCode -ne 0 -or !$sysroot) { throw 'rustc did not print the sysroot of the prover toolchain.' }
$sysroot = $sysroot.Trim()
$stdSources = [System.IO.Path]::Combine($sysroot, 'lib', 'rustlib', 'src', 'rust')
$remap = @(
    @($repositoryRoot, '/tenrai'),
    @($cargoHome, '/cargo'),
    @($sysroot, '/rust-sysroot'),
    @($stdSources, '/rust')
) | ForEach-Object {
    $source, $destination = $_
    @($source, $source.Replace('/', '\'), $source.Replace('\', '/')) |
        Select-Object -Unique | ForEach-Object { "--remap-path-prefix=$_=$destination" }
}
$builderPaths = @($repositoryRoot, $cargoHome, $sysroot) + @($TargetRoot | Where-Object { $_ }) |
    ForEach-Object { $_.Replace('/', '\'); $_.Replace('\', '/') } | Select-Object -Unique

if (!$SkipBuild) {
    foreach ($name in 'RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS', 'CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS') {
        if ([Environment]::GetEnvironmentVariable($name)) { throw "Unset $name so the prover's own flags and the remaps apply." }
    }
    $previousJobs = $env:CARGO_BUILD_JOBS
    $previousTarget = $env:CARGO_TARGET_DIR
    $previousRemap = $env:TENRAI_PROVER_REMAP
    $env:CARGO_BUILD_JOBS = "$Jobs"
    if ($TargetRoot) { $env:CARGO_TARGET_DIR = Join-Path $TargetRoot 'plain' }
    Push-Location $crate
    try {
        Invoke-QualificationPreflight
        $wasmPack = (Get-Command wasm-pack -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
        $remapConfig = 'target.wasm32-unknown-unknown.rustflags=[' + (($remap | ForEach-Object { "'$_'" }) -join ', ') + ']'
        $plainArguments = @('build', '.', '--target', 'web', '--release', '--out-dir', 'pkg', '--', '--config', $remapConfig)
        $previousPreference = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            & $wasmPack @plainArguments
            $invoked = $?
            $code = $LASTEXITCODE
        }
        finally { $ErrorActionPreference = $previousPreference }
        if (!$invoked -or $code -ne 0) { throw 'the build without threads failed' }
        $threadArguments = @('-NoProfile')
        if ($env:OS -eq 'Windows_NT') { $threadArguments += @('-ExecutionPolicy', 'Bypass') }
        $threadArguments += @('-File', (Join-Path $crate 'build-threads.ps1'))
        if ($TargetRoot) { $threadArguments += @('-TargetDir', (Join-Path $TargetRoot 'threads')) }
        $env:TENRAI_PROVER_REMAP = $remap -join [char]31
        Invoke-QualificationPreflight
        $powershell = (Get-Process -Id $PID).Path
        try {
            $ErrorActionPreference = 'Continue'
            & $powershell @threadArguments
            $invoked = $?
            $code = $LASTEXITCODE
        }
        finally { $ErrorActionPreference = $previousPreference }
        if (!$invoked -or $code -ne 0) { throw 'the threaded build failed' }
    }
    finally {
        Pop-Location
        $env:CARGO_BUILD_JOBS = $previousJobs
        $env:CARGO_TARGET_DIR = $previousTarget
        $env:TENRAI_PROVER_REMAP = $previousRemap
    }
}

foreach ($wasm in @([System.IO.Path]::Combine($crate, 'pkg', 'tenrai_tsp2_prover_wasm_bg.wasm'),
        [System.IO.Path]::Combine($crate, 'pkg-threads', 'tenrai_tsp2_prover_wasm_threads_bg.wasm'))) {
    $binary = [System.Text.Encoding]::GetEncoding(28591).GetString([System.IO.File]::ReadAllBytes($wasm))
    foreach ($builderPath in $builderPaths) {
        if ($binary.IndexOf($builderPath, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            throw "$(Split-Path -Leaf $wasm) still names the build machine's $builderPath."
        }
    }
}

if (Test-Path -LiteralPath $package) {
    $resolvedPackage = (Resolve-Path -LiteralPath $package).Path
    if ($resolvedPackage -ine (Join-Path $crate 'package') -or
        ((Get-Item -LiteralPath $package).Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        throw 'Refusing to replace a linked or unexpected prover package directory.'
    }
    Remove-Item -LiteralPath $resolvedPackage -Recurse -Force
}
New-Item -ItemType Directory -Path (Join-Path $package 'plain') | Out-Null
New-Item -ItemType Directory -Path (Join-Path $package 'threads') | Out-Null
Copy-Item -LiteralPath ([System.IO.Path]::Combine($crate, 'web', 'worker.js')) -Destination $package
Copy-Item -LiteralPath ([System.IO.Path]::Combine($crate, 'pkg', 'tenrai_tsp2_prover_wasm.js')) -Destination (Join-Path $package 'plain')
Copy-Item -LiteralPath ([System.IO.Path]::Combine($crate, 'pkg', 'tenrai_tsp2_prover_wasm_bg.wasm')) -Destination (Join-Path $package 'plain')
Copy-Item -LiteralPath ([System.IO.Path]::Combine($crate, 'pkg-threads', 'tenrai_tsp2_prover_wasm_threads.js')) -Destination (Join-Path $package 'threads')
Copy-Item -LiteralPath ([System.IO.Path]::Combine($crate, 'pkg-threads', 'tenrai_tsp2_prover_wasm_threads_bg.wasm')) -Destination (Join-Path $package 'threads')
Copy-Item -LiteralPath ([System.IO.Path]::Combine($crate, 'pkg-threads', 'snippets')) -Destination (Join-Path $package 'threads') -Recurse
$helpers = @(Get-ChildItem -LiteralPath (Join-Path $package 'threads\snippets') -Recurse -File -Filter 'workerHelpers.no-bundler.js')
if ($helpers.Count -ne 1) { throw 'Expected one rayon worker helper in the threaded prover.' }
$positional = 'await pkg.default(data.module, data.memory);'
$helperText = [System.IO.File]::ReadAllText($helpers[0].FullName)
if ([regex]::Matches($helperText, [regex]::Escape($positional)).Count -ne 1) { throw 'The rayon worker helper changed; review how it starts a thread.' }
[System.IO.File]::WriteAllText($helpers[0].FullName, $helperText.Replace($positional, 'await pkg.default({ module_or_path: data.module, memory: data.memory });'))

$files = [ordered]@{}
Get-ChildItem -LiteralPath $package -Recurse -File | Sort-Object FullName | ForEach-Object {
    $relative = $_.FullName.Substring($package.Length + 1).Replace('\', '/')
    $files[$relative] = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
}
$release = [ordered]@{ format = 1; package = 'tenrai-tsp2-prover-wasm'; files = $files }
[System.IO.File]::WriteAllText((Join-Path $package 'release.json'), (($release | ConvertTo-Json -Depth 4) -replace "`r`n", "`n") + "`n")
Write-Output "packaged $($files.Count) files in $package"
