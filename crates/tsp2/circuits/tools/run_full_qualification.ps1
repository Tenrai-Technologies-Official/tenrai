# Run the circuit qualification suites under a Windows Job Object memory cap.
param(
    [Parameter(Mandatory = $true)][string] $OutDir,
    [ValidateSet("q1", "production", "q1-reserve", "q1-blowup8", "q1-blowup16")][string] $Profile = "q1",
    [switch] $LowPow,
    [double] $MemoryLimitGiB = 8,
    [double] $MinFreeCommitGiB = 8.5,
    [int] $TimeoutSeconds = 14400,
    [string[]] $Only = @()
)
$ErrorActionPreference = "Stop"
$crate = Split-Path -Parent $PSScriptRoot
$prefix = "relation::segmented::tests::e2e::"
$tests = @(
    "complete_relation_lowers_to_audited_scalar_rows",
    "the_scalar_and_the_reference_relation_agree",
    "the_transfer_circuit_keeps_free_choices_apart",
    "cases::every_manipulated_witness_violates_the_scalar_relation",
    "complete_relation_scalar_proof_measurement",
    "verification_alone_measurement",
    "cases::different_valid_transfers_prove_and_verify",
    "cases::fresh_proofs_of_one_transfer_are_independent",
    "cases::every_invalid_transfer_is_rejected_at_verification",
    "cases::a_rejection_reproduces_exactly",
    "cases::manipulated_statements_and_proof_data_are_rejected",
    "cases::other_profiles_and_versions_reject_the_proof",
    "cases::encodings_round_trip_and_malformed_bytes_are_rejected",
    "classes::class_circuits_lower_to_audited_rows_that_their_topology_decides",
    "classes::class_circuits_keep_free_choices_apart",
    "classes::every_manipulated_class_witness_violates_its_relation",
    "classes::class_proofs_verify_only_their_statement_under_their_key",
    "classes::every_invalid_class_witness_is_rejected_at_verification",
    "classes::fresh_class_proofs_share_no_private_opening"
)
# Only the production Q1 run checks the pinned verifier keys.
if ($Profile -eq "q1" -and !$LowPow) {
    $tests += @("node_transfer_proof", "classes::node_class_proofs")
}
if ($PSBoundParameters.ContainsKey("Only")) {
    if (@($Only).Count -eq 0) { throw "-Only must select at least one qualification test." }
    $known = @($tests | ForEach-Object { ($_ -split "::")[-1] })
    foreach ($selection in $Only) {
        if ([string]::IsNullOrWhiteSpace($selection) -or $known -cnotcontains $selection) {
            throw "Unknown qualification test for profile ${Profile}: '$selection'."
        }
    }
    $tests = @($tests | Where-Object { $Only -ccontains ($_ -split "::")[-1] })
}
if ($tests.Count -eq 0) { throw "The qualification selected zero tests." }

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
# Use a new run directory to preserve existing results.
$OutDir = Join-Path $OutDir ("attempt-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $OutDir | Out-Null
"attempt directory $OutDir"
$source = (Get-ChildItem "$crate\target\release\deps\tenrai_tsp2_circuits-*.exe" | Sort-Object LastWriteTime -Descending | Select-Object -First 1).FullName
$exe = Join-Path $OutDir "qualification-under-test.exe"
Copy-Item -LiteralPath $source -Destination $exe -Force
$hash = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
"binary sha256 $hash"

$env:TSP2_SCALAR_PROFILE = $Profile
$env:TSP2_SCALAR_ARTIFACTS = (Resolve-Path -LiteralPath $OutDir).Path
if ($LowPow) { $env:TSP2_SCALAR_LOW_POW = "1" } else { Remove-Item Env:\TSP2_SCALAR_LOW_POW -ErrorAction SilentlyContinue }
Remove-Item Env:\TSP2_SCALAR_QUERIES -ErrorAction SilentlyContinue

$failed = @()
try {
    foreach ($test in $tests) {
        $os = Get-CimInstance Win32_OperatingSystem
        $free = $os.FreeVirtualMemory / 1MB
        "free commit {0:N2} GiB" -f $free
        if ($free -lt $MinFreeCommitGiB) {
            "BLOCKED $test : less than $MinFreeCommitGiB GiB of free commit; other programs would run out of memory"
            $failed += $test
            continue
        }
        $name = ($test -split "::")[-1]
        $base = Join-Path $OutDir $name
        try {

            foreach ($artifact in @("$base.summary.json", "$base.child.log")) {
                if (Test-Path -LiteralPath $artifact) { throw "Refusing to replace existing evidence: $artifact" }
            }
            & "$crate\tools\measure_memory.ps1" -TestExecutable $exe -TestName ($prefix + $test) -MemoryLimitGiB $MemoryLimitGiB -RayonThreads 12 -TimeoutSeconds $TimeoutSeconds -SummaryPath "$base.summary.json" -CsvPath "$base.csv" -ChildLogPath "$base.child.log" | Out-Null
            $summary = Get-Content -LiteralPath "$base.summary.json" -Raw | ConvertFrom-Json
            $log = Get-Content -LiteralPath "$base.child.log" -Raw
            $exitIsInteger = $summary.exit_code_unsigned -is [int] -or $summary.exit_code_unsigned -is [long] -or $summary.exit_code_unsigned -is [uint32] -or $summary.exit_code_unsigned -is [uint64]
            $testResults = [regex]::Matches($log, '(?m)^test result: [^\r\n]*\r?$')
            $passed = ($summary.memory_cap_enforced -is [bool]) -and $summary.memory_cap_enforced -and
                ($summary.timed_out -is [bool]) -and !$summary.timed_out -and
                $exitIsInteger -and $summary.exit_code_unsigned -eq 0 -and
                $summary.result -ceq 'completed_within_memory_cap' -and
                $summary.test_name -ceq ($prefix + $test) -and
                $summary.executable -ieq [IO.Path]::GetFullPath($exe) -and
                $testResults.Count -eq 1 -and
                $testResults[0].Value -cmatch '^test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out; finished in [0-9]+(?:\.[0-9]+)?s\r?$'
            "=== $name : passed=$passed $($summary.result) elapsed_s={0:N1} peak_ws_gib={1:N2} peak_private_gib={2:N2} job_peak_gib={3:N2}" -f ($summary.elapsed_ms / 1000), ($summary.sampled_peak_working_set_bytes / 1GB), ($summary.sampled_peak_private_bytes / 1GB), ($summary.job_accounting_peak_job_memory_bytes / 1GB)
            if (!$passed) { throw 'The launcher summary and exact one-test PASS log did not establish success.' }
        } catch {
            $failed += $test
            "FAIL $test : $_"
        }
    }
} finally {
    Remove-Item Env:\TSP2_SCALAR_PROFILE -ErrorAction SilentlyContinue
    Remove-Item Env:\TSP2_SCALAR_LOW_POW -ErrorAction SilentlyContinue
    Remove-Item Env:\TSP2_SCALAR_ARTIFACTS -ErrorAction SilentlyContinue
}
if ($failed.Count -gt 0) { throw "Qualification failed or was blocked: $($failed -join ', ')" }
"finished: $($tests.Count) selected tests passed"
