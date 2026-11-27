<#
.SYNOPSIS
    Runs one ignored test under a Windows Job Object memory cap.

.DESCRIPTION
    Sets process and job memory limits before resuming the child. Writes the
    test log, sampled memory use and the Job Object's peak measurements.

.EXAMPLE
    ./tools/measure_memory.ps1 -TestExecutable $testBinary -TestName $testName -MemoryLimitGiB 10
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string] $TestExecutable,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string] $TestName,

    [ValidateRange(1.0, 1024.0)]
    [double] $MemoryLimitGiB = 10.0,

    [ValidateRange(10, 10000)]
    [int] $SampleMilliseconds = 100,

    [ValidateRange(1, 1024)]
    [int] $RayonThreads = 1,

    # Zero disables the job timeout.
    [ValidateRange(0, 604800)]
    [int] $TimeoutSeconds = 0,

    [string] $CsvPath,

    [string] $SummaryPath,

    [string] $ChildLogPath,

    [switch] $IncludeNonIgnored,

    # Validate inputs and compile interop without running the test.
    [switch] $ValidateOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Quote-WindowsCommandLineArgument {
    param([Parameter(Mandatory = $true)][string] $Value)

    # Quote arguments for CommandLineToArgvW.
    if ($Value.Length -gt 0 -and $Value -notmatch '[\s"]') {
        return $Value
    }
    $builder = [System.Text.StringBuilder]::new()
    [void] $builder.Append('"')
    $backslashes = 0
    foreach ($character in $Value.ToCharArray()) {
        if ($character -eq '\\') {
            $backslashes++
            continue
        }
        if ($character -eq '"') {
            [void] $builder.Append([string]::new([char]'\\', ($backslashes * 2 + 1)))
            [void] $builder.Append('"')
            $backslashes = 0
            continue
        }
        if ($backslashes -gt 0) {
            [void] $builder.Append([string]::new([char]'\\', $backslashes))
            $backslashes = 0
        }
        [void] $builder.Append($character)
    }
    if ($backslashes -gt 0) {
        [void] $builder.Append([string]::new([char]'\\', ($backslashes * 2)))
    }
    [void] $builder.Append('"')
    return $builder.ToString()
}

if ($env:OS -ne 'Windows_NT') {
    throw 'measure_memory.ps1 requires Windows Job Objects.'
}

$resolvedExecutable = (Resolve-Path -LiteralPath $TestExecutable -ErrorAction Stop).Path
if (-not (Test-Path -LiteralPath $resolvedExecutable -PathType Leaf)) {
    throw "Test executable is not a file: $resolvedExecutable"
}

$timeTag = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
if ([string]::IsNullOrWhiteSpace($CsvPath)) {
    $CsvPath = Join-Path $PSScriptRoot "generic-memory-$timeTag.csv"
}
if ([string]::IsNullOrWhiteSpace($SummaryPath)) {
    $SummaryPath = Join-Path $PSScriptRoot "generic-memory-$timeTag.summary.json"
}
if ([string]::IsNullOrWhiteSpace($ChildLogPath)) {
    $ChildLogPath = Join-Path $PSScriptRoot "generic-memory-$timeTag.child.log"
}
$CsvPath = [IO.Path]::GetFullPath($CsvPath)
$SummaryPath = [IO.Path]::GetFullPath($SummaryPath)
$ChildLogPath = [IO.Path]::GetFullPath($ChildLogPath)

if (-not ('Tenrai.GenericMemoryJob' -as [type])) {
    $interopPath = Join-Path $PSScriptRoot 'GenericMemoryJob.cs'
    Add-Type -TypeDefinition (Get-Content -Raw -Encoding UTF8 -LiteralPath $interopPath)
}

if ($ValidateOnly) {
    [pscustomobject]@{
        launcher = $PSCommandPath
        interop_type = 'Tenrai.GenericMemoryJob'
        status = 'PowerShell parsed and Job Object interop compiled; no child process started.'
    } | Format-List
    return
}

$bytesPerGiB = [UInt64]1GB
$memoryLimitBytes = [UInt64][Math]::Floor($MemoryLimitGiB * [double]$bytesPerGiB)
$arguments = @(
    (Quote-WindowsCommandLineArgument $resolvedExecutable),
    (Quote-WindowsCommandLineArgument $TestName),
    '--exact',
    $(if ($IncludeNonIgnored) { '--include-ignored' } else { '--ignored' }),
    '--nocapture',
    '--test-threads=1'
)
$commandLine = $arguments -join ' '
$originalRayon = [Environment]::GetEnvironmentVariable('RAYON_NUM_THREADS', 'Process')
$originalTraceCounts = [Environment]::GetEnvironmentVariable('TSP2_TEST_TRACE_COUNTS', 'Process')
$originalPhaseMarkers = [Environment]::GetEnvironmentVariable('TSP2_MEMORY_PHASE_MARKERS', 'Process')
$originalGateCostModel = [Environment]::GetEnvironmentVariable('TSP2_TEST_GATE_COST_MODEL', 'Process')

$writer = $null
$job = $null
$process = $null
$start = [Diagnostics.Stopwatch]::StartNew()
$maxWorkingSet = [UInt64]0
$maxPrivate = [UInt64]0
$maxPaged = [UInt64]0
$maxVirtual = [UInt64]0
$sampleCount = 0
$exitCode = $null
$timedOut = $false
$timeoutTerminationExitCode = [UInt32]0x54494D45

try {
    # CreateProcess copies the environment while the child is suspended.
    [Environment]::SetEnvironmentVariable(
        'RAYON_NUM_THREADS',
        $RayonThreads.ToString([Globalization.CultureInfo]::InvariantCulture),
        'Process'
    )
    [Environment]::SetEnvironmentVariable('TSP2_TEST_TRACE_COUNTS', '1', 'Process')
    # Record the last completed phase if the run hits its memory cap.
    [Environment]::SetEnvironmentVariable('TSP2_MEMORY_PHASE_MARKERS', '1', 'Process')
    [Environment]::SetEnvironmentVariable('TSP2_TEST_GATE_COST_MODEL', '1', 'Process')

    foreach ($outputPath in @($CsvPath, $SummaryPath, $ChildLogPath)) {
        $parent = Split-Path -Parent $outputPath
        if ($parent) { [IO.Directory]::CreateDirectory($parent) | Out-Null }
    }
    $writer = [IO.StreamWriter]::new($CsvPath, $false, [Text.UTF8Encoding]::new($false))
    $writer.WriteLine('utc_iso8601,elapsed_ms,working_set_bytes,private_bytes,paged_bytes,virtual_bytes,handle_count,cpu_ms')

    $job = [Tenrai.GenericMemoryJob]::Start(
        $commandLine,
        $memoryLimitBytes,
        (Split-Path -Parent $resolvedExecutable),
        $ChildLogPath
    )
    # A short test can finish before the process lookup.
    $process = $null
    try {
        $process = [Diagnostics.Process]::GetProcessById($job.ProcessId)
    } catch {
        if (-not $job.HasExited()) {
            throw
        }
    }
    $start.Restart()

    while (-not $job.HasExited()) {
        if ($TimeoutSeconds -gt 0 -and $start.Elapsed.TotalSeconds -ge $TimeoutSeconds) {
            $timedOut = $true
            $job.TerminateForTimeout($timeoutTerminationExitCode)
            while (-not $job.HasExited()) {
                Start-Sleep -Milliseconds 10
            }
            break
        }
        if ($null -eq $process) {
            try {
                $process = [Diagnostics.Process]::GetProcessById($job.ProcessId)
            } catch {
                if ($job.HasExited()) {
                    break
                }
                throw
            }
        }
        $process.Refresh()
        $workingSet = [UInt64][Math]::Max(0L, $process.WorkingSet64)
        $private = [UInt64][Math]::Max(0L, $process.PrivateMemorySize64)
        $paged = [UInt64][Math]::Max(0L, $process.PagedMemorySize64)
        $virtual = [UInt64][Math]::Max(0L, $process.VirtualMemorySize64)
        $maxWorkingSet = [Math]::Max($maxWorkingSet, $workingSet)
        $maxPrivate = [Math]::Max($maxPrivate, $private)
        $maxPaged = [Math]::Max($maxPaged, $paged)
        $maxVirtual = [Math]::Max($maxVirtual, $virtual)
        $writer.WriteLine([string]::Format([Globalization.CultureInfo]::InvariantCulture,
            '{0:o},{1},{2},{3},{4},{5},{6},{7}',
            [object[]]@([DateTime]::UtcNow, $start.ElapsedMilliseconds, $workingSet, $private,
                $paged, $virtual, $process.HandleCount,
                [math]::Round($process.TotalProcessorTime.TotalMilliseconds, 3))))
        $writer.Flush()
        $sampleCount++
        Start-Sleep -Milliseconds $SampleMilliseconds
    }

    # Use the job peak when process teardown races the final sample.
    try {
        if ($null -eq $process) {
            throw 'child exited before a sample could be obtained'
        }
        $process.Refresh()
        $workingSet = [UInt64][Math]::Max(0L, $process.WorkingSet64)
        $private = [UInt64][Math]::Max(0L, $process.PrivateMemorySize64)
        $paged = [UInt64][Math]::Max(0L, $process.PagedMemorySize64)
        $virtual = [UInt64][Math]::Max(0L, $process.VirtualMemorySize64)
        $maxWorkingSet = [Math]::Max($maxWorkingSet, $workingSet)
        $maxPrivate = [Math]::Max($maxPrivate, $private)
        $maxPaged = [Math]::Max($maxPaged, $paged)
        $maxVirtual = [Math]::Max($maxVirtual, $virtual)
        $writer.WriteLine([string]::Format([Globalization.CultureInfo]::InvariantCulture,
            '{0:o},{1},{2},{3},{4},{5},{6},{7}',
            [object[]]@([DateTime]::UtcNow, $start.ElapsedMilliseconds, $workingSet, $private,
                $paged, $virtual, $process.HandleCount,
                [math]::Round($process.TotalProcessorTime.TotalMilliseconds, 3))))
        $sampleCount++
    } catch {
        Write-Verbose "Final process sample unavailable: $($_.Exception.Message)"
    }

    $exitCode = $job.ExitCode()
    $jobPeakProcess = $job.PeakProcessMemoryBytes()
    $jobPeakJob = $job.PeakJobMemoryBytes()
    $processIoTotals = $job.ProcessIoTotals()

    # Close the inherited log handle before reading the file.
    $job.Dispose()
    $job = $null

    # The last complete record identifies the builder phase at the cap.
    $lastCompletedPhase = $null
    $completedBuilderPhases = [System.Collections.Generic.List[string]]::new()
    $lastGateCostRecord = $null
    $lastGateTotalRecord = $null
    $lastPaddingRecord = $null
    $lastGateStorageRecord = $null
    $lastStaticPreprocessingRecord = $null
    $malformedDiagnosticLines = 0
    if (Test-Path -LiteralPath $ChildLogPath -PathType Leaf) {
        foreach ($line in [IO.File]::ReadLines($ChildLogPath)) {
            if ($line.StartsWith('TSP2_ALLOC_MARKER phase=', [StringComparison]::Ordinal)) {
                $lastCompletedPhase = $line.Substring('TSP2_ALLOC_MARKER phase='.Length)
                [void] $completedBuilderPhases.Add($lastCompletedPhase)
                continue
            }
            if ($line.StartsWith('TSP2_GATE_COST_JSON ', [StringComparison]::Ordinal)) {
                try {
                    $lastGateCostRecord = $line.Substring('TSP2_GATE_COST_JSON '.Length) |
                        ConvertFrom-Json -ErrorAction Stop
                    if ($null -ne $lastGateCostRecord.PSObject.Properties['total']) {
                        $lastGateTotalRecord = $lastGateCostRecord
                    }
                    if ($lastGateCostRecord.phase -eq 'post_finalize_predicted_padding') {
                        $lastPaddingRecord = $lastGateCostRecord
                    }
                } catch {
                    $malformedDiagnosticLines++
                }
                continue
            }
            if ($line.StartsWith('TSP2_GATE_STORAGE_JSON ', [StringComparison]::Ordinal)) {
                try {
                    $lastGateStorageRecord = $line.Substring('TSP2_GATE_STORAGE_JSON '.Length) |
                        ConvertFrom-Json -ErrorAction Stop
                } catch {
                    $malformedDiagnosticLines++
                }
                continue
            }
            if ($line.StartsWith('TSP2_STATIC_PREPROCESSING_JSON ', [StringComparison]::Ordinal)) {
                try {
                    $lastStaticPreprocessingRecord = $line.Substring('TSP2_STATIC_PREPROCESSING_JSON '.Length) |
                        ConvertFrom-Json -ErrorAction Stop
                } catch {
                    $malformedDiagnosticLines++
                }
            }
        }
    }
    if ($timedOut) {
        $result = 'timed_out_by_launcher'
        $memoryCapResult = 'not_determined: timeout occurred before the capped run completed'
    } elseif ($exitCode -eq 0) {
        $result = 'completed_within_memory_cap'
        $memoryCapResult = 'completed within the enforced cap'
    } else {
        $result = 'nonzero_exit_while_memory_cap_enforced'
        $memoryCapResult = 'not determined from the Windows exit code alone; inspect child stdout/stderr log and phase markers'
    }
    $summary = [ordered]@{
        test_name = $TestName
        executable = $resolvedExecutable
        command_line = $commandLine
        memory_cap_enforced = $true
        memory_cap_bytes = $memoryLimitBytes
        memory_cap_gib = $MemoryLimitGiB
        memory_cap_result = $memoryCapResult
        timeout_seconds = $TimeoutSeconds
        timed_out = $timedOut
        timeout_termination_exit_code_hex = if ($timedOut) { '0x{0:X8}' -f $timeoutTerminationExitCode } else { $null }
        result = $result
        rayon_threads = $RayonThreads
        rayon_profile_note = 'controlled worker profile; default one worker makes phase and allocator diagnostics interpretable, not a throughput claim'
        sample_interval_ms = $SampleMilliseconds
        samples = $sampleCount
        elapsed_ms = $start.ElapsedMilliseconds
        exit_code_unsigned = $exitCode
        exit_code_hex = ('0x{0:X8}' -f $exitCode)
        sampled_peak_working_set_bytes = $maxWorkingSet
        sampled_peak_private_bytes = $maxPrivate
        sampled_peak_paged_bytes = $maxPaged
        sampled_peak_virtual_bytes = $maxVirtual
        job_accounting_peak_process_memory_bytes = $jobPeakProcess
        job_accounting_peak_job_memory_bytes = $jobPeakJob
        process_read_transfer_bytes = $processIoTotals[0]
        process_write_transfer_bytes = $processIoTotals[1]
        process_read_operations = $processIoTotals[2]
        process_write_operations = $processIoTotals[3]
        process_other_transfer_bytes = $processIoTotals[4]
        process_other_operations = $processIoTotals[5]
        io_note = 'GetProcessIoCounters reports logical process I/O, including OS-cached reads and child log writes. These are not physical SSD transfer counters.'
        last_completed_builder_phase = $lastCompletedPhase
        completed_builder_phases = @($completedBuilderPhases)
        last_gate_cost_record = $lastGateCostRecord
        last_gate_total_record = $lastGateTotalRecord
        last_padding_record = $lastPaddingRecord
        last_gate_storage_record = $lastGateStorageRecord
        static_preprocessing_record = $lastStaticPreprocessingRecord
        malformed_child_diagnostic_lines = $malformedDiagnosticLines
        csv_path = $CsvPath
        child_stdout_stderr_log_path = $ChildLogPath
        note = 'Job Object peaks are Windows Job Object memory accounting/commit values, not RSS. CSV WorkingSet is the sampled RSS-like measure and can miss short peaks. Gate records are the final child-emitted builder snapshots, not extrapolated proof costs.'
    }
    $summaryJson = $summary | ConvertTo-Json -Depth 3
    # Use .NET for BOM-free UTF-8 in Windows PowerShell 5.1.
    [IO.File]::WriteAllText($SummaryPath, $summaryJson, [Text.UTF8Encoding]::new($false))
    $summaryJson

    if ($exitCode -ne 0) {
        exit 1
    }
}
finally {
    if ($writer) { $writer.Dispose() }
    if ($process) { $process.Dispose() }
    if ($job) { $job.Dispose() }
    [Environment]::SetEnvironmentVariable('RAYON_NUM_THREADS', $originalRayon, 'Process')
    [Environment]::SetEnvironmentVariable('TSP2_TEST_TRACE_COUNTS', $originalTraceCounts, 'Process')
    [Environment]::SetEnvironmentVariable('TSP2_MEMORY_PHASE_MARKERS', $originalPhaseMarkers, 'Process')
    [Environment]::SetEnvironmentVariable('TSP2_TEST_GATE_COST_MODEL', $originalGateCostModel, 'Process')
}
