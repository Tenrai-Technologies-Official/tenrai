param([string] $TargetDir)
$ErrorActionPreference = 'Continue'
Set-Location $PSScriptRoot
$flags = @(
    '-C', 'target-feature=+atomics,+bulk-memory,+mutable-globals,+simd128',
    '-C', 'link-arg=-zstack-size=67108864',
    '-C', 'link-arg=--shared-memory',
    '-C', 'link-arg=--import-memory',
    '-C', 'link-arg=--max-memory=3489660928',
    '-C', 'link-arg=--export=__wasm_init_tls',
    '-C', 'link-arg=--export=__tls_size',
    '-C', 'link-arg=--export=__tls_align',
    '-C', 'link-arg=--export=__tls_base',
    '-C', 'link-arg=--export=__heap_base'
)
# Keep paths with spaces intact in the encoded Rust flags.
if ($env:TENRAI_PROVER_REMAP) { $flags += $env:TENRAI_PROVER_REMAP -split [char]31 }
$env:CARGO_ENCODED_RUSTFLAGS = $flags -join [char]31
if ($TargetDir -and ![System.IO.Path]::IsPathRooted($TargetDir)) { throw 'TargetDir must be absolute.' }
$env:CARGO_TARGET_DIR = if ($TargetDir) { [System.IO.Path]::GetFullPath($TargetDir) } else { [System.IO.Path]::Combine($PSScriptRoot, 'target', 'threads') }
# Keep `--` in the argument array for Windows PowerShell.
$cargoArguments = @('--', '-Z', 'build-std=panic_abort,std')
& wasm-pack build $PSScriptRoot --target web --release --no-opt --out-dir pkg-threads --out-name tenrai_tsp2_prover_wasm_threads @cargoArguments
exit $LASTEXITCODE
