[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string] $ScratchRoot,
    [string] $Driver
)
# Exercise the driver with stub executables and memory checks.
$ErrorActionPreference = 'Stop'
if (!$PSBoundParameters.ContainsKey('Driver')) {
    $Driver = Join-Path $PSScriptRoot '../run_full_qualification.ps1'
}
if ([string]::IsNullOrWhiteSpace($Driver)) { throw 'Driver must name a script.' }
if (![IO.Path]::IsPathRooted($ScratchRoot)) { throw 'ScratchRoot must be absolute.' }
$ScratchRoot = [IO.Path]::GetFullPath($ScratchRoot)
if (Test-Path -LiteralPath $ScratchRoot) { throw 'ScratchRoot must be a new, dedicated directory.' }
$Driver = (Resolve-Path -LiteralPath $Driver).Path
$driverHash = (Get-FileHash -LiteralPath $Driver -Algorithm SHA256).Hash
$parseErrors = $null
$tokens = $null
[void][Management.Automation.Language.Parser]::ParseFile($Driver, [ref]$tokens, [ref]$parseErrors)
if (@($parseErrors).Count) { throw ($parseErrors -join "`n") }
if (Get-Alias -Name Get-CimInstance -ErrorAction SilentlyContinue) { throw 'An alias would bypass the CIM mock.' }
if (Get-Variable -Name TenraiQualificationDriverFixture -Scope Global -ErrorAction SilentlyContinue) {
    throw 'The fixture state variable already exists; use an isolated PowerShell session.'
}
New-Item -ItemType Directory -Path $ScratchRoot | Out-Null
$encoding = [Text.UTF8Encoding]::new($false)
$helper = @'
param($TestExecutable, $TestName, $MemoryLimitGiB, $RayonThreads, $TimeoutSeconds, $SummaryPath, $CsvPath, $ChildLogPath)
$ErrorActionPreference = 'Stop'
$mode = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'stub-case.txt'))
$record = [ordered]@{
    test_name = $TestName; executable = $TestExecutable
    memory_limit_gib = $MemoryLimitGiB; rayon_threads = $RayonThreads
    timeout_seconds = $TimeoutSeconds; summary_path = $SummaryPath
    csv_path = $CsvPath; log_path = $ChildLogPath
}
[IO.File]::AppendAllText((Join-Path $PSScriptRoot 'stub-calls.jsonl'), ($record | ConvertTo-Json -Compress) + "`n")
if ($mode -eq 'launcher_throws') { throw 'stub launcher failure' }
if ($mode -eq 'writes_nothing') { return }
$summary = [ordered]@{
    test_name = $TestName; executable = [IO.Path]::GetFullPath($TestExecutable)
    memory_cap_enforced = $true; timed_out = $false
    result = 'completed_within_memory_cap'; exit_code_unsigned = 0
    elapsed_ms = 1; sampled_peak_working_set_bytes = 1
    sampled_peak_private_bytes = 1; job_accounting_peak_job_memory_bytes = 1
}
switch ($mode) {
    'cap_string' { $summary.memory_cap_enforced = 'false' }
    'cap_false' { $summary.memory_cap_enforced = $false }
    'timeout_string' { $summary.timed_out = 'false' }
    'timeout_true' { $summary.timed_out = $true }
    'exit_string' { $summary.exit_code_unsigned = '0' }
    'exit_null' { $summary.exit_code_unsigned = $null }
    'exit_nonzero' { $summary.exit_code_unsigned = 1 }
    'wrong_name' { $summary.test_name = 'not_the_requested_test' }
    'wrong_executable' { $summary.executable = 'not_the_frozen_executable.exe' }
    'wrong_result' { $summary.result = 'timed_out_by_launcher' }
}
$line = 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 20 filtered out; finished in 0.01s'
switch ($mode) {
    'zero_tests' { $line = 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 21 filtered out; finished in 0.01s' }
    'ignored_test' { $line = 'test result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 20 filtered out; finished in 0.01s' }
    'failed_test' { $line = 'test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 20 filtered out; finished in 0.01s' }
    'duplicate_result' { $line = $line + "`n" + $line }
}
if ($mode -ne 'missing_summary') {
    $json = if ($mode -eq 'malformed_summary') { '{bad JSON' } else { $summary | ConvertTo-Json }
    [IO.File]::WriteAllText($SummaryPath, $json)
}
if ($mode -ne 'missing_log') {
    # --nocapture can split the named test line. Only the final libtest summary is contiguous.
    $log = "running 1 test`ntest $TestName ... TSP2_DIAGNOSTIC start`nmore diagnostics`nok`n`n$line`n"
    [IO.File]::WriteAllText($ChildLogPath, $log)
}
[IO.File]::WriteAllText($CsvPath, "fixture_only`n")
'@
$prefix = 'relation::segmented::tests::e2e::'
$baseTests = @(
    'complete_relation_lowers_to_audited_scalar_rows',
    'the_scalar_and_the_reference_relation_agree',
    'the_transfer_circuit_keeps_free_choices_apart',
    'cases::every_manipulated_witness_violates_the_scalar_relation',
    'complete_relation_scalar_proof_measurement',
    'verification_alone_measurement',
    'cases::different_valid_transfers_prove_and_verify',
    'cases::fresh_proofs_of_one_transfer_are_independent',
    'cases::every_invalid_transfer_is_rejected_at_verification',
    'cases::a_rejection_reproduces_exactly',
    'cases::manipulated_statements_and_proof_data_are_rejected',
    'cases::other_profiles_and_versions_reject_the_proof',
    'cases::encodings_round_trip_and_malformed_bytes_are_rejected',
    'classes::class_circuits_lower_to_audited_rows_that_their_topology_decides',
    'classes::class_circuits_keep_free_choices_apart',
    'classes::every_manipulated_class_witness_violates_its_relation',
    'classes::class_proofs_verify_only_their_statement_under_their_key',
    'classes::every_invalid_class_witness_is_rejected_at_verification',
    'classes::fresh_class_proofs_share_no_private_opening'
) | ForEach-Object { $prefix + $_ }
$transferTest = $prefix + 'node_transfer_proof'
$nodeTests = @($transferTest, ($prefix + 'classes::node_class_proofs'))
$script:caseResults = @()
function Invoke-CopiedDriver {
    param([string] $Copy, [string] $OutputDirectory, [hashtable] $Parameters)
    $output = @()
    $message = ''
    $threw = $false
    try { $output = @(& $Copy -OutDir $OutputDirectory @Parameters) } catch {
        $threw = $true
        $message = $_.Exception.Message
    }
    [pscustomobject]@{ threw = $threw; error = $message; output = @($output | ForEach-Object { "$_" }) }
}
function Get-AttemptHashes {
    param([string] $Directory)
    $hashes = @{}
    foreach ($file in @(Get-ChildItem -LiteralPath $Directory -File -Recurse)) {
        $hashes[$file.FullName] = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
    }
    return $hashes
}
function Invoke-DriverCase {
    param(
        [string] $Name, [hashtable] $Parameters, [string] $Mode = 'pass',
        [bool] $MustThrow = $false, [string] $ExpectedError = '^Qualification failed or was blocked:',
        [string[]] $ExpectedTests = @($transferTest), [int] $ExpectedCimCalls = 1,
        [switch] $NoOutputDirectory, [switch] $RepeatAfterPass
    )
    $caseRoot = Join-Path $ScratchRoot ($Name + '-' + [guid]::NewGuid().ToString('N'))
    $tools = Join-Path $caseRoot 'fixture crate/tools'
    $deps = Join-Path (Split-Path -Parent $tools) 'target/release/deps'
    New-Item -ItemType Directory -Path $tools,$deps -Force | Out-Null
    $copy = Join-Path $tools 'run_full_qualification.ps1'
    Copy-Item -LiteralPath $Driver -Destination $copy
    [IO.File]::WriteAllText((Join-Path $deps 'tenrai_tsp2_circuits-stub.exe'), 'INERT TEXT FIXTURE; NEVER EXECUTE')
    [IO.File]::WriteAllText((Join-Path $tools 'measure_memory.ps1'), $helper, $encoding)
    $outputDirectory = Join-Path $caseRoot 'out directory'
    $modePath = Join-Path $tools 'stub-case.txt'
    $global:TenraiQualificationDriverFixture.CimCalls = 0
    $global:TenraiQualificationDriverFixture.FreeCommitGiB = $(if ($Mode -eq 'blocked') { 0 } else { 64 })
    $oldHashes = @{}
    $oldAttempt = $null
    if ($RepeatAfterPass) {
        [IO.File]::WriteAllText($modePath, 'pass')
        $first = Invoke-CopiedDriver -Copy $copy -OutputDirectory $outputDirectory -Parameters $Parameters
        [IO.File]::WriteAllText((Join-Path $caseRoot 'first-outcome.json'), ($first | ConvertTo-Json -Depth 5), $encoding)
        if ($first.threw -or ($first.output -join "`n") -notmatch 'finished: 1 selected tests passed') {
            throw "${Name}: initial PASS attempt failed: $($first.error)"
        }
        $attempts = @(Get-ChildItem -LiteralPath $outputDirectory -Directory)
        if ($attempts.Count -ne 1) { throw "${Name}: initial attempt directory missing." }
        $oldAttempt = $attempts[0].FullName
        $oldHashes = Get-AttemptHashes -Directory $oldAttempt
        if ($oldHashes.Count -ne 4) { throw "${Name}: initial binary/summary/log/CSV evidence is incomplete." }
    }
    [IO.File]::WriteAllText($modePath, $Mode)
    $outcome = Invoke-CopiedDriver -Copy $copy -OutputDirectory $outputDirectory -Parameters $Parameters
    [IO.File]::WriteAllText((Join-Path $caseRoot 'outcome.json'), ($outcome | ConvertTo-Json -Depth 5), $encoding)
    if ($outcome.threw -ne $MustThrow) { throw "${Name}: throw=$($outcome.threw), expected=$MustThrow; $($outcome.error)" }
    if ($MustThrow -and $outcome.error -notmatch $ExpectedError) { throw "${Name}: unexpected failure reason: $($outcome.error)" }
    if ($NoOutputDirectory -and (Test-Path -LiteralPath $outputDirectory)) { throw "${Name}: rejected selection created output." }
    if ($global:TenraiQualificationDriverFixture.CimCalls -ne $ExpectedCimCalls) { throw "${Name}: unexpected memory-query count." }
    $callsPath = Join-Path $tools 'stub-calls.jsonl'
    $calls = @()
    if (Test-Path -LiteralPath $callsPath) { $calls = @([IO.File]::ReadAllLines($callsPath) | ForEach-Object { $_ | ConvertFrom-Json }) }
    $actualTests = @($calls | ForEach-Object { $_.test_name })
    if (($actualTests -join "`n") -cne ($ExpectedTests -join "`n")) { throw "${Name}: exact selected test catalog differs." }
    foreach ($call in $calls) {
        if ($call.memory_limit_gib -ne 8 -or $call.rayon_threads -ne 12 -or $call.timeout_seconds -ne 14400) {
            throw "${Name}: existing launcher resource controls changed."
        }
        $parent = Split-Path -Parent $call.executable
        foreach ($path in @($call.summary_path, $call.log_path, $call.csv_path)) {
            if ((Split-Path -Parent $path) -ine $parent) { throw "${Name}: artifact escaped its binary's attempt directory." }
        }
    }
    if (!$NoOutputDirectory) {
        $attempts = @(Get-ChildItem -LiteralPath $outputDirectory -Directory)
        $expectedAttempts = if ($RepeatAfterPass) { 2 } else { 1 }
        if ($attempts.Count -ne $expectedAttempts) { throw "${Name}: unexpected attempt-directory count." }
        foreach ($attempt in $attempts) {
            if ($attempt.Name -notmatch '^attempt-[0-9a-f]{32}$') { throw "${Name}: attempt directory is not unique." }
        }
        if (!$MustThrow -and @(Get-ChildItem -LiteralPath $attempts[0].FullName -Filter '*.summary.json' -File).Count -ne $ExpectedTests.Count) {
            throw "${Name}: result count differs inside the fresh attempt."
        }
    }
    if ($RepeatAfterPass) {
        $now = Get-AttemptHashes -Directory $oldAttempt
        if ($now.Count -ne $oldHashes.Count) { throw "${Name}: earlier attempt lost or gained evidence files." }
        foreach ($path in $oldHashes.Keys) {
            if (!$now.ContainsKey($path) -or $now[$path] -cne $oldHashes[$path]) { throw "${Name}: earlier PASS evidence changed." }
        }
        $newAttempt = @($attempts | Where-Object { $_.FullName -ine $oldAttempt })[0]
        if (@(Get-ChildItem -LiteralPath $newAttempt.FullName -Filter '*.summary.json' -File).Count -ne 0) {
            throw "${Name}: missing-output stub unexpectedly produced a new summary."
        }
    }
    $script:caseResults += [ordered]@{ name = $Name; passed = $true; fixture = $caseRoot; helper_calls = $calls.Count }
}
$oldEnvironment = @{}
foreach ($name in @('TSP2_SCALAR_PROFILE', 'TSP2_SCALAR_LOW_POW', 'TSP2_SCALAR_ARTIFACTS', 'TSP2_SCALAR_QUERIES')) {
    $oldEnvironment[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
}
$previousCim = Get-Command Get-CimInstance -CommandType Function -ErrorAction SilentlyContinue
$global:TenraiQualificationDriverFixture = [pscustomobject]@{ CimCalls = 0; FreeCommitGiB = 64 }
function global:Get-CimInstance {
    param([string] $ClassName)
    if ($ClassName -ne 'Win32_OperatingSystem') { throw 'Unexpected CIM request in fixture.' }
    $global:TenraiQualificationDriverFixture.CimCalls++
    [pscustomobject]@{ FreeVirtualMemory = $global:TenraiQualificationDriverFixture.FreeCommitGiB * 1MB }
}
try {
    Invoke-DriverCase -Name 'full_q1' -Parameters @{} -ExpectedTests (@($baseTests) + $nodeTests) -ExpectedCimCalls 21
    Invoke-DriverCase -Name 'node_proofs' -Parameters @{ Only = @('node_transfer_proof', 'node_class_proofs') } -ExpectedTests $nodeTests -ExpectedCimCalls 2
    Invoke-DriverCase -Name 'study_catalog' -Parameters @{ Profile = 'q1-blowup8' } -ExpectedTests $baseTests -ExpectedCimCalls 19
    Invoke-DriverCase -Name 'lowpow_catalog' -Parameters @{ LowPow = $true } -ExpectedTests $baseTests -ExpectedCimCalls 19
    foreach ($selection in @(
        @{ label = 'unknown'; value = @('node_class_proof'); error = '^Unknown qualification test' },
        @{ label = 'mixed_unknown'; value = @('node_transfer_proof', 'node_class_proof'); error = '^Unknown qualification test' },
        @{ label = 'empty'; value = @(); error = '^-Only must select at least one' },
        @{ label = 'null'; value = $null; error = '^-Only must select at least one|^Unknown qualification test|^The qualification selected zero tests' },
        @{ label = 'blank'; value = @(''); error = '^Unknown qualification test' },
        @{ label = 'whitespace'; value = @(' '); error = '^Unknown qualification test' },
        @{ label = 'wrong_case'; value = @('Node_Transfer_Proof'); error = '^Unknown qualification test' }
    )) {
        Invoke-DriverCase -Name $selection.label -Parameters @{ Only = $selection.value } -MustThrow $true -ExpectedTests @() -ExpectedCimCalls 0 -ExpectedError $selection.error -NoOutputDirectory
    }
    Invoke-DriverCase -Name 'study_node_selection' -Parameters @{ Profile = 'q1-reserve'; Only = @('node_class_proofs') } -MustThrow $true -ExpectedTests @() -ExpectedCimCalls 0 -ExpectedError '^Unknown qualification test' -NoOutputDirectory
    Invoke-DriverCase -Name 'lowpow_node_selection' -Parameters @{ LowPow = $true; Only = @('node_transfer_proof') } -MustThrow $true -ExpectedTests @() -ExpectedCimCalls 0 -ExpectedError '^Unknown qualification test' -NoOutputDirectory
    Invoke-DriverCase -Name 'blocked' -Parameters @{ Only = @('node_transfer_proof') } -Mode 'blocked' -MustThrow $true -ExpectedTests @()
    foreach ($mode in @('cap_string', 'cap_false', 'timeout_string', 'timeout_true', 'exit_string', 'exit_null', 'exit_nonzero', 'wrong_name', 'wrong_executable', 'wrong_result', 'missing_summary', 'malformed_summary', 'missing_log', 'zero_tests', 'ignored_test', 'failed_test', 'duplicate_result', 'launcher_throws', 'writes_nothing')) {
        Invoke-DriverCase -Name $mode -Parameters @{ Only = @('node_transfer_proof') } -Mode $mode -MustThrow $true
    }
    Invoke-DriverCase -Name 'repeated_attempt' -Parameters @{ Only = @('node_transfer_proof') } -Mode 'writes_nothing' -MustThrow $true -ExpectedTests @($transferTest, $transferTest) -ExpectedCimCalls 2 -RepeatAfterPass
    if ($script:caseResults.Count -ne 34) { throw 'Expected exactly 34 completed control cases.' }
    if ((Get-FileHash -LiteralPath $Driver -Algorithm SHA256).Hash -cne $driverHash) { throw 'Original driver changed.' }
    [IO.File]::WriteAllText((Join-Path $ScratchRoot 'results.json'), (ConvertTo-Json -InputObject @($script:caseResults) -Depth 5), $encoding)
} finally {
    foreach ($name in $oldEnvironment.Keys) { [Environment]::SetEnvironmentVariable($name, $oldEnvironment[$name], 'Process') }
    if ($previousCim) { Set-Item -LiteralPath Function:global:Get-CimInstance -Value $previousCim.ScriptBlock } else {
        Remove-Item -LiteralPath Function:global:Get-CimInstance
    }
    Remove-Variable -Name TenraiQualificationDriverFixture -Scope Global
}
"$($script:caseResults.Count) isolated driver checks passed; no native executable launched. Fixtures retained at $ScratchRoot"
