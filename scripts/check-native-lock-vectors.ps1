[CmdletBinding()]
param([string]$Target = '')

$ErrorActionPreference = 'Stop'
$nativeRepository = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$nativeExpected = Join-Path $nativeRepository 'crates/wallet/tests/vectors/native-locks-v1.json'
$nativeGenerated = Join-Path $nativeRepository 'target/native-lock-vectors-check.json'
New-Item -ItemType Directory -Path (Split-Path -Parent $nativeGenerated) -Force | Out-Null
$nativeArguments = @('run', '--locked', '--quiet', '-p', 'tenrai-traidag', '--example', 'native_lock_vectors')
if ($Target) { $nativeArguments += @('--target', $Target) }
$nativeArguments += @('--', $nativeGenerated)
Push-Location $nativeRepository
try {
    & cargo @nativeArguments
    if ($LASTEXITCODE -ne 0) { throw 'Native lock vector generation failed.' }
    $nativeExpectedHash = (Get-FileHash -LiteralPath $nativeExpected -Algorithm SHA256).Hash
    $nativeGeneratedHash = (Get-FileHash -LiteralPath $nativeGenerated -Algorithm SHA256).Hash
    if ($nativeExpectedHash -cne $nativeGeneratedHash) {
        throw "Native lock vectors differ: expected $nativeExpectedHash, generated $nativeGeneratedHash"
    }
    Write-Output "Native lock encodings, keys, proofs, signatures and transaction vectors match: $($nativeGeneratedHash.ToLowerInvariant())"
}
finally { Pop-Location }
