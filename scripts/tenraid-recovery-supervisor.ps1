[CmdletBinding(PositionalBinding = $true)]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateNotNullOrEmpty()]
    [string]$Tenraid,

    [Parameter(Position = 1, ValueFromRemainingArguments = $true)]
    [string[]]$TenraidArgs
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RecoveryExitCode = 75
$RecoveryDelaySeconds = 3

function Write-SupervisorLog {
    param([Parameter(Mandatory = $true)][string]$Message)

    $timestamp = (Get-Date).ToUniversalTime().ToString('o')
    Write-Host "[$timestamp] tenraid recovery supervisor: $Message"
}

if (-not $TenraidArgs -or $TenraidArgs.Count -eq 0) {
    [Console]::Error.WriteLine('Usage: tenraid-recovery-supervisor.ps1 <tenraid> run [tenraid options]')
    exit 64
}

$resetDbArgument = $TenraidArgs | Where-Object {
    $_ -ieq '--reset-db' -or $_ -ilike '--reset-db=*'
} | Select-Object -First 1
if ($null -ne $resetDbArgument) {
    [Console]::Error.WriteLine('Refusing to supervise --reset-db. Reset the database as a separate one-shot command, then start tenraid without --reset-db.')
    exit 64
}

while ($true) {
    Write-SupervisorLog "starting $Tenraid"
    try {
        $global:LASTEXITCODE = 0
        & $Tenraid @TenraidArgs
        $exitCode = [int]$LASTEXITCODE
    }
    catch {
        Write-SupervisorLog "could not start tenraid: $($_.Exception.Message)"
        exit 127
    }

    if ($exitCode -ne $RecoveryExitCode) {
        Write-SupervisorLog "tenraid exited with code $exitCode; not restarting"
        exit $exitCode
    }

    Write-SupervisorLog "received verified recovery exit $RecoveryExitCode; restarting in $RecoveryDelaySeconds seconds"
    Start-Sleep -Seconds $RecoveryDelaySeconds
}
