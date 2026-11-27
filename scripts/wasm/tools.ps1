# Dot-sourced by package-wasm.ps1 to resolve and verify its build tools.

$runtime = [System.Runtime.InteropServices.RuntimeInformation]
$toolOs = if ($runtime::IsOSPlatform([System.Runtime.InteropServices.OSPlatform]::Windows)) {
    'windows'
}
elseif ($runtime::IsOSPlatform([System.Runtime.InteropServices.OSPlatform]::Linux)) {
    'linux'
}
elseif ($runtime::IsOSPlatform([System.Runtime.InteropServices.OSPlatform]::OSX)) {
    'macos'
}
else {
    throw 'No pinned Binaryen v117 package is defined for this operating system; refusing to resolve wasm-opt from PATH.'
}
$toolArchitecture = $runtime::ProcessArchitecture.ToString().ToLowerInvariant()
$binaryenPlatforms = @{
    'windows-x64' = @{ asset = 'binaryen-version_117-x86_64-windows.tar.gz'; sha256 = 'B09F260176483BD30194303CCB15AC81C2247E4E566894F9D931E4313CB36D58'; executable = 'wasm-opt.exe' }
    'linux-x64' = @{ asset = 'binaryen-version_117-x86_64-linux.tar.gz'; sha256 = '3DC677006555B355EA2DA5E82602065A161D5E83EAEFD3F759AFA00B96E83212'; executable = 'wasm-opt' }
    'linux-arm64' = @{ asset = 'binaryen-version_117-aarch64-linux.tar.gz'; sha256 = 'AD560204426015A815FAA45693C83BEF7D58677D38A39422C272A30BA4B6DA2A'; executable = 'wasm-opt' }
    'macos-x64' = @{ asset = 'binaryen-version_117-x86_64-macos.tar.gz'; sha256 = 'C0BE7B448888F2C851A853CA19299B09D42CAC8C3090C716D14CC8EC3C0AC849'; executable = 'wasm-opt' }
    'macos-arm64' = @{ asset = 'binaryen-version_117-arm64-macos.tar.gz'; sha256 = 'F2D962FF294B38EA3CFBBAE8F6C728089D9375A57BAC9A1880EB86779D6D3A84'; executable = 'wasm-opt' }
}
$binaryenPlatformKey = "$toolOs-$toolArchitecture"
$binaryenPlatform = $binaryenPlatforms[$binaryenPlatformKey]
if (!$binaryenPlatform) {
    throw "No pinned Binaryen v117 package is defined for $binaryenPlatformKey; refusing to resolve wasm-opt from PATH."
}
$toolCacheRoot = if ($env:TENRAI_TOOL_CACHE) {
    if (![System.IO.Path]::IsPathRooted($env:TENRAI_TOOL_CACHE)) {
        throw 'TENRAI_TOOL_CACHE must be an absolute path.'
    }
    [System.IO.Path]::GetFullPath($env:TENRAI_TOOL_CACHE)
}
elseif ($toolOs -eq 'windows') {
    if (!$env:LOCALAPPDATA) {
        throw 'LOCALAPPDATA must be set to locate the pinned Binaryen v117 release tool.'
    }
    [System.IO.Path]::Combine($env:LOCALAPPDATA, 'Tenrai', 'tools')
}
elseif ($toolOs -eq 'macos') {
    if (!$HOME) {
        throw 'HOME must be set to locate the pinned Binaryen v117 release tool.'
    }
    [System.IO.Path]::Combine($HOME, 'Library', 'Caches', 'tenrai', 'tools')
}
elseif ($env:XDG_CACHE_HOME) {
    [System.IO.Path]::Combine($env:XDG_CACHE_HOME, 'tenrai', 'tools')
}
elseif ($HOME) {
    [System.IO.Path]::Combine($HOME, '.cache', 'tenrai', 'tools')
}
else {
    throw 'XDG_CACHE_HOME or HOME must be set to locate the pinned Binaryen v117 release tool.'
}

$wasmPackExecutable = if ($toolOs -eq 'windows') { 'wasm-pack.exe' } else { 'wasm-pack' }
$wasmPackVersion = 'wasm-pack 0.13.1'
$wasmPackInstallHint = 'Set TENRAI_WASM_PACK to an absolute wasm-pack path, or install it with: cargo install wasm-pack --version 0.13.1 --locked'
$binaryenArchiveUrl = "https://github.com/WebAssembly/binaryen/releases/download/version_117/$($binaryenPlatform.asset)"
$binaryenArchivePath = [System.IO.Path]::Combine($toolCacheRoot, 'downloads', $binaryenPlatform.asset)
$binaryenInstallRoot = [System.IO.Path]::Combine($toolCacheRoot, 'binaryen', 'version_117', $binaryenPlatformKey)
$wasmOptPath = [System.IO.Path]::Combine($binaryenInstallRoot, 'binaryen-version_117', 'bin', $binaryenPlatform.executable)
$wasmOptVersion = 'wasm-opt version 117 (version_117)'
$binaryenInstallHint = "The release script downloads $binaryenArchiveUrl and requires SHA-256 $($binaryenPlatform.sha256). To supply it manually, place the verified archive at '$binaryenArchivePath' and rerun."

function Require-ToolVersion([string]$ToolPath, [string]$ExpectedVersion, [string]$ToolName, [string]$InstallHint) {
    if (!(Test-Path -LiteralPath $ToolPath -PathType Leaf)) {
        throw "$ToolName is required at '$ToolPath'. $InstallHint"
    }
    $version = ((& $ToolPath --version 2>$null) -join "`n").Trim()
    $exitCode = $LASTEXITCODE
    if ($exitCode -ne 0 -or $version -cne $ExpectedVersion) {
        throw "$ToolName at '$ToolPath' must report '$ExpectedVersion'; got '$version'. $InstallHint"
    }
}

function Resolve-PinnedWasmPack {
    if ($env:TENRAI_WASM_PACK) {
        if (![System.IO.Path]::IsPathRooted($env:TENRAI_WASM_PACK)) {
            throw 'TENRAI_WASM_PACK must be an absolute path.'
        }
        $explicitPath = [System.IO.Path]::GetFullPath($env:TENRAI_WASM_PACK)
        Require-ToolVersion -ToolPath $explicitPath -ExpectedVersion $wasmPackVersion -ToolName 'wasm-pack from TENRAI_WASM_PACK' -InstallHint $wasmPackInstallHint
        return (Resolve-Path -LiteralPath $explicitPath).Path
    }

    $cargoWasmPackPath = [System.IO.Path]::Combine($cargoHome, 'bin', $wasmPackExecutable)
    $userCargoHome = if ($env:USERPROFILE) { Join-Path $env:USERPROFILE '.cargo' } elseif ($HOME) { Join-Path $HOME '.cargo' } else { $null }
    $userWasmPackPath = if ($userCargoHome) { [System.IO.Path]::Combine($userCargoHome, 'bin', $wasmPackExecutable) } else { $null }
    $wasmPackCandidates = @($cargoWasmPackPath)
    if ($userWasmPackPath -and $userWasmPackPath -ine $cargoWasmPackPath) {
        $wasmPackCandidates += $userWasmPackPath
    }
    foreach ($candidate in $wasmPackCandidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            Require-ToolVersion -ToolPath $candidate -ExpectedVersion $wasmPackVersion -ToolName 'wasm-pack' -InstallHint $wasmPackInstallHint
            return (Resolve-Path -LiteralPath $candidate).Path
        }
    }
    throw "wasm-pack 0.13.1 was not found at '$cargoWasmPackPath' or '$userWasmPackPath'. $wasmPackInstallHint"
}

function Require-FileSha256([string]$Path, [string]$ExpectedSha256, [string]$Description) {
    if (!(Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "$Description is missing at '$Path'."
    }
    $actualSha256 = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
    if ($actualSha256 -cne $ExpectedSha256) {
        throw "$Description at '$Path' has SHA-256 $actualSha256; expected $ExpectedSha256."
    }
}

function Require-InstalledBinaryen {
    Require-FileSha256 -Path $binaryenArchivePath -ExpectedSha256 $binaryenPlatform.sha256 -Description 'Pinned Binaryen v117 archive'
    $python = $env:TENRAI_PYTHON
    if (!$python -or ![System.IO.Path]::IsPathRooted($python) -or !(Test-Path -LiteralPath $python -PathType Leaf)) {
        throw '-OfflineTools requires TENRAI_PYTHON to name an existing Python 3 executable by absolute path.'
    }
    if (!(Test-Path -LiteralPath $wasmOptPath -PathType Leaf)) {
        throw "-OfflineTools requires the existing Binaryen v117 executable at '$wasmOptPath'."
    }
    $verifier = Join-Path $PSScriptRoot 'verify-binaryen.py'
    $member = "binaryen-version_117/bin/$($binaryenPlatform.executable)"
    $previousPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        & $python '-I' '-B' $verifier $binaryenArchivePath $binaryenPlatform.sha256 $wasmOptPath $member
        $invoked = $?
        $exitCode = $LASTEXITCODE
    }
    finally { $ErrorActionPreference = $previousPreference }
    if (!$invoked -or $exitCode -ne 0) {
        throw 'The existing Binaryen v117 executable could not be verified; no tool was installed.'
    }
}

function Install-PinnedBinaryen {
    $archiveDirectory = Split-Path -Parent $binaryenArchivePath
    New-Item -ItemType Directory -Path $archiveDirectory -Force | Out-Null
    $archiveIsValid = $false
    if (Test-Path -LiteralPath $binaryenArchivePath -PathType Leaf) {
        $archiveIsValid = ((Get-FileHash -LiteralPath $binaryenArchivePath -Algorithm SHA256).Hash -ceq $binaryenPlatform.sha256)
    }
    if (!$archiveIsValid) {
        $temporaryArchive = "$binaryenArchivePath.$([guid]::NewGuid().ToString('N')).download"
        try {
            $downloadParameters = @{ Uri = $binaryenArchiveUrl; OutFile = $temporaryArchive }
            if ($PSVersionTable.PSEdition -eq 'Desktop') {
                $downloadParameters.UseBasicParsing = $true
            }
            Invoke-WebRequest @downloadParameters
            Require-FileSha256 -Path $temporaryArchive -ExpectedSha256 $binaryenPlatform.sha256 -Description 'Downloaded Binaryen v117 archive'
            Move-Item -LiteralPath $temporaryArchive -Destination $binaryenArchivePath -Force
        }
        finally {
            if (Test-Path -LiteralPath $temporaryArchive) {
                Remove-Item -LiteralPath $temporaryArchive -Force
            }
        }
    }
    Require-FileSha256 -Path $binaryenArchivePath -ExpectedSha256 $binaryenPlatform.sha256 -Description 'Pinned Binaryen v117 archive'

    # GNU tar interprets Windows drive letters as remote hosts.
    $systemTar = if ($env:SystemRoot) { Join-Path $env:SystemRoot 'System32\tar.exe' } else { $null }
    $tar = if ($systemTar -and (Test-Path -LiteralPath $systemTar -PathType Leaf)) {
        $systemTar
    }
    else {
        (Get-Command tar -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Source
    }
    if (!$tar) {
        throw "tar is required to extract the verified Binaryen v117 archive. $binaryenInstallHint"
    }
    New-Item -ItemType Directory -Path $binaryenInstallRoot -Force | Out-Null
    if (Test-Path -LiteralPath $wasmOptPath -PathType Leaf) {
        Remove-Item -LiteralPath $wasmOptPath -Force
    }
    $previousErrorActionPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        & $tar -xzf $binaryenArchivePath -C $binaryenInstallRoot
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousErrorActionPreference
    }
    if ($exitCode -ne 0 -or !(Test-Path -LiteralPath $wasmOptPath -PathType Leaf)) {
        throw "The verified Binaryen v117 archive did not create '$wasmOptPath'. $binaryenInstallHint"
    }
}

$wasmPackPath = Resolve-PinnedWasmPack
if ($OfflineTools) { Require-InstalledBinaryen } else { Install-PinnedBinaryen }
Require-ToolVersion -ToolPath $wasmOptPath -ExpectedVersion $wasmOptVersion -ToolName 'Pinned Binaryen v117 wasm-opt' -InstallHint $binaryenInstallHint
