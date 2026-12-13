[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('core', 'storage', 'node', 'stratum', 'verifier', 'validators', 'validator-split', 'validator-conflicts', 'validator-outage', 'private-cross-pool', 'tenq', 'production-tenq')]
    [string]$Suite,
    [Parameter(Mandatory)]
    [string]$Target,
    [string]$TestBinary = '',
    [switch]$CatalogOnly,
    [string]$ReportDirectory = ''
)

$ErrorActionPreference = 'Stop'
$qualificationRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if (!$ReportDirectory) { $ReportDirectory = Join-Path $qualificationRoot 'target/mainnet-production-ci' }
New-Item -ItemType Directory -Path $ReportDirectory -Force | Out-Null

$validatorTest = 'p2p::validator_overlay::decentralized_finality_tests::four_independent_validators_finalize_over_tcp_and_recover_a_lost_quorum'
$splitTest = 'p2p::validator_overlay::decentralized_finality_tests::three_validators_with_the_mainnet_split_wait_only_for_the_anchor'
$conflictTest = 'p2p::validator_overlay::decentralized_finality_tests::conflicting_spends::three_tcp_validators_apply_conflicting_arrivals_and_replays_once'
$outageTest = 'p2p::validator_overlay::decentralized_finality_tests::outages::four_independent_validators_hold_their_first_view_through_a_long_quorum_outage'
$poolTests = @(
    'tsp2::relation::tests::transfer_vector::class_cut::real_transfer_and_exit_proofs_share_one_pool_reservation_in_both_orders',
    'tsp2::relation::tests::transfer_vector::class_cut::real_historical_transfer_and_exit_proofs_fail_after_reopening_the_spent_root'
)
$crossPoolTests = @(
    'chain::private_tests::validators::cross_pool::a_finalized_enter_evicts_normal_payments_and_bonds_and_releases_their_leases',
    'chain::private_tests::validators::cross_pool::executed_normal_work_filters_and_evicts_a_conflicting_enter_on_every_node'
)
$settings = switch ($Suite) {
    'core' { @{
        package = 'tenrai-traidag'; target = 'tenrai_traidag'; filters = @()
        required = @('genesis::trusted::tests::compiled_mainnet_bundle_rebuilds_the_pinned_genesis_anchor') + $poolTests
    } }
    'storage' { @{
        package = 'tenrai-traidag-storage'; target = 'tenrai_traidag_storage'; filters = @()
        required = @(
            'rocks::certified_snapshot_bridge::tests::projection::an_imported_multilink_bridge_continues_from_each_exact_interior_head_without_writes',
            'rocks::certified_snapshot_bridge::tests::projection::projection_refuses_invalid_limits_foreign_context_forged_heads_and_height_overflow',
            'rocks::certified_snapshot_bridge::tests::projection::projection_refuses_an_exhausted_key_budget_without_decoding_skipped_records',
            'rocks::certified_snapshot_bridge::tests::projection::one_link_projection_preserves_the_original_canonical_bytes_and_detects_corruption',
            'rocks::certified_snapshot_bridge::tests::projection::byte_cap::exact_byte_boundaries_select_only_complete_genuine_links',
            'rocks::certified_snapshot_bridge::tests::projection::byte_cap::every_current_rule_bounded_single_link_fits_the_rpc_byte_ceiling',
            'rocks::certified_snapshot_bridge::tests::projection::byte_cap::a_genuine_full_segment_is_served_in_byte_bounded_verifiable_prefixes_without_writes',
            'rocks::logged_writes_tests::publication_waits_for_an_in_flight_durability_barrier',
            'rocks::install::genesis_state::tests::fault_injection_tests::sync_failure::a_failed_monetary_install_sync_publishes_nothing_and_retry_applies_once',
            'rocks::availability_signer_safety_tests::floor::many_unfinalized_views_keep_a_bounded_journal_and_both_locked_artifacts',
            'rocks::availability_signer_safety_tests::floor::a_synced_floor_survives_restart_and_forbids_recreating_pruned_slots',
            'rocks::availability_signer_safety_tests::floor::a_journal_of_another_layout_is_refused',
            'rocks::voted_work_tests::concurrent_custody_writers_never_overcommit_or_lose_the_exact_counter',
            'rocks::voted_work_tests::installed_height_cannot_reopen_custody_after_empty_or_populated_pruning_and_restart',
            'rocks::voted_work_tests::oversized_custody_is_bounded_on_restore_and_preserved_on_disk'
        )
    } }
    'node' { @{
        package = 'tenrai-node'; target = 'tenrai_node'
        filters = @(
            'api::', 'chain::admission_tests::', 'chain::duplicate_execution_tests::', 'chain::fees::',
            'chain::engine::tests::anchor_publication::', 'chain::engine::tests::signing::',
            'chain::engine::engine_lock::', 'chain::tenq_dataset::tests::settings_', 'disk_pressure::',
            'chain::history::', 'chain::payment_checks::', 'chain::stake::',
            'chain::bootstrap::tests::', 'chain::snapshot_recovery_tests::',
            'chain::finality::', 'chain::holdings::', 'chain::mempool::', 'chain::mining::',
            'chain::native_lock_tests::', 'chain::private_tests::', 'chain::transaction_admission::',
            'chain::transaction_status::', 'chain::transaction_status_events::', 'chain::upgrade_tests::',
            'chain::work_pool::', 'p2p::abstention::', 'p2p::handshake::', 'p2p::host::tests::',
            'p2p::private_relay_tests::', 'p2p::bootstrap_client::runner::', 'p2p::swarm::',
            'p2p::validator_overlay::'
        )
        required = @(
            'api::tests::signing::a_nonce_turns_on_a_verifiable_ml_dsa_signature',
            'api::tests::finality::a_client_verifies_a_served_cut_from_its_genesis',
            'chain::engine::tests::signing::a_local_signer_refuses_a_second_vote_for_the_same_slot',
            'chain::bootstrap::tests::a_masked_store_does_not_replace_a_missing_local_mask_key',
            'chain::snapshot_recovery_tests::rolling::a_retention_snapshot_reopens_after_later_finality',
            'chain::tenq_dataset::tests::settings_cap_dataset_workers',
            'chain::tenq_dataset::tests::settings_reject_an_unbounded_prefetch',
            'disk_pressure::tests::probe_failure_is_fail_closed_only_in_enforcement_mode',
            'api::tests::finality::the_largest_bridge_response_fits_the_current_client_json_budget',
            'api::bulk_response::tests::ordinary_and_private_body_readers_share_a_global_bound_without_blocking_empty_proofs',
            'api::bulk_response::tests::four_nonempty_readers_share_an_ipv6_prefix_and_release_it_after_cancellation',
            'api::bulk_response::tests::incomplete_signed_and_unsigned_requests_do_not_reserve_proof_response_slots',
            'api::bulk_response::tests::signed_and_unsigned_proofs_keep_slots_through_body_lifetime_and_leave_status_available',
            'api::bulk_response::tests::chunked_signed_proofs_preserve_the_exact_body_and_genuine_signature',
            'api::bulk_response::tests::a_queued_chunk_does_not_retain_the_large_response_allocation_after_disconnect',
            'api::bulk_response::tests::oversized_signed_and_unsigned_proofs_are_not_published',
            'api::bulk_response::tests::an_old_body_cannot_clear_a_new_connection_deadline',
            'api::bulk_response::tests::cancelling_a_real_blocking_proof_query_retains_its_response_slot_until_worker_exit',
            'api::bulk_response::tests::a_real_tcp_slow_reader_expires_and_releases_the_bulk_response_budget',
            'api::signing::limits_tests::an_incomplete_body_expires_without_reaching_the_route_or_signer',
            'api::signing::limits_tests::an_unsigned_drip_has_the_same_absolute_body_deadline',
            'api::socket::limits_tests::malformed_frames_consume_the_parse_budget_before_a_valid_ping_can_run',
            'api::tests::routes::browser_access::mining_control_rejects_native_payouts_as_invalid_requests',
            'chain::engine::tests::anchor_publication::a_follower_rejects_an_anchor_publication_fault_before_wal_and_retries_the_same_cut',
            'chain::engine::tests::anchor_publication::a_prepared_anchor_publishes_the_next_upgrade_limits_without_reloading_the_head',
            'chain::finality::handoff::tests::equivalent_handoff_quorums_are_accepted_without_replacing_the_retained_proof',
            'chain::finality::availability_tests::views::receipt_request_markers_remain_bounded_while_the_height_does_not_finalize',
            'chain::finality::availability_tests::views::saturated_work_custody_refuses_a_new_vote_but_the_real_producer_eventually_finalizes_empty',
            'chain::finality::availability_tests::views::a_certified_head_move_during_view_recovery_keeps_old_intents_and_reconciles',
            'p2p::host::tests::fetching::voted_available_work_is_servable_after_pool_eviction_and_restart',
            'p2p::handshake::tests::a_handshake_cannot_finish_after_its_identity_pin_is_rotated_or_revoked',
            'p2p::abstention::tests::a_surviving_member_cannot_reinsert_a_promise_signed_for_its_previous_set',
            'p2p::swarm::private_relay::tests::an_old_private_check_cannot_finish_a_newer_fetch_or_check',
            'p2p::swarm::private_relay::tests::due_private_items_stay_cached_until_a_worker_slot_is_available',
            'p2p::swarm::private_relay::tests::private_workers_keep_their_global_slots_after_disconnect_and_retry_expiry',
            'p2p::swarm::private_relay::tests::an_old_private_check_cannot_borrow_a_new_ticket_at_the_same_instant',
            'p2p::swarm::private_relay::tests::ownership::private_fetch_tokens_never_repeat_at_the_same_instant_or_after_reconnect',
            'p2p::swarm::private_relay::tests::ownership::an_old_private_timeout_cannot_release_a_newer_fetch',
            'p2p::swarm::private_relay::tests::ownership::a_retired_private_response_cannot_borrow_the_current_fetch_or_punish_its_peer',
            'p2p::swarm::private_relay::tests::ownership::an_old_private_worker_cannot_finish_or_punish_the_reconnected_admission',
            'p2p::swarm::private_relay::tests::ownership::cached_private_bodies_keep_their_origin_and_remain_usable_after_disconnect',
            'p2p::swarm::runner::completion_tests::live_work_generation::a_disconnected_live_worker_cannot_restore_pending_work',
            'p2p::swarm::runner::completion_tests::live_work_generation::a_live_worker_from_before_reconnect_cannot_change_the_new_admission',
            'p2p::swarm::address_lane::tests::arbitrary_address_digests_keep_peer_memory_bounded',
            'p2p::swarm::address_lane::tests::refused_address_records_do_not_fill_peer_knowledge'
        )
    } }
    'private-cross-pool' { @{
        package = 'tenrai-node'; target = 'tenrai_node'; filters = $crossPoolTests
        required = $crossPoolTests; ignored = $true; exact = $true; prover = $true
    } }
    'stratum' { @{
        package = 'tenrai-stratum-bridge'; target = 'tenrai_stratum_bridge'; filters = @()
        required = @(
            'templates::tests::draining_the_template_channel_does_not_remove_backpressure',
            'templates::tests::cancelled_template_waiters_release_pending_capacity_during_retry_backoff'
        )
    } }
    'verifier' { @{
        package = 'tenrai-tsp2-verifier'; all_targets = $true; filters = @()
        targets = @('tenrai_tsp2_verifier', 'compatibility', 'resources')
        required_by_target = @{
            tenrai_tsp2_verifier = @('native::gates::release::tests::the_pinned_tag_is_the_tag_of_q1')
            compatibility = @(
                'every_laboratory_proof_verifies_under_the_pinned_key_of_its_circuit',
                'no_proof_verifies_under_the_key_of_another_circuit',
                'another_statement_is_refused',
                'only_the_pinned_key_of_each_circuit_is_accepted',
                'malformed_lengths_and_other_profiles_are_refused_before_decoding',
                'seeded_mutations_of_the_proofs_are_refused_without_panic'
            )
            resources = @('no_input_makes_a_verification_hold_more_than_the_charged_scratch_bytes')
        }
    } }
    'validators' { @{
        package = 'tenrai-node'; target = 'tenrai_node'; filters = @($validatorTest)
        required = @($validatorTest); ignored = $true; exact = $true
    } }
    'validator-split' { @{
        package = 'tenrai-node'; target = 'tenrai_node'; filters = @($splitTest)
        required = @($splitTest); ignored = $true; exact = $true
    } }
    'validator-conflicts' { @{
        package = 'tenrai-node'; target = 'tenrai_node'; filters = @($conflictTest)
        required = @($conflictTest); ignored = $true; exact = $true
    } }
    'validator-outage' { @{
        package = 'tenrai-node'; target = 'tenrai_node'; filters = @($outageTest)
        required = @($outageTest); ignored = $true; exact = $true
    } }
    'tenq' { @{
        package = 'tenrai-tenq'; target = 'tenq'; filters = @()
        required = @('vectors::the_test_profile_matches_the_vector_file', 'engine::light_equals_full',
                     'engine::shake256_matches_fips202', 'engine::cshake256_matches_sp800_185')
    } }
    'production-tenq' { @{
        package = 'tenrai-tenq'; target = 'tenq'; ignored = $true; exact = $true
        filters = @('vectors::the_production_profile_matches_the_vector_file',
                    'differential::the_two_paths_agree_on_the_production_profile')
        required = @('vectors::the_production_profile_matches_the_vector_file',
                     'differential::the_two_paths_agree_on_the_production_profile')
    } }
}

Push-Location $qualificationRoot
try {
    if ($CatalogOnly -and !$TestBinary) { throw '-CatalogOnly requires an existing -TestBinary' }
    if ($settings.all_targets -and $TestBinary) {
        throw 'Verifier qualification must discover every executable through its --all-targets build.'
    }
    $prover = $null
    if ($settings.prover -and !$CatalogOnly) {
        if (!$env:TENRAI_TSP2_PROVER -or !(Test-Path -LiteralPath $env:TENRAI_TSP2_PROVER -PathType Leaf)) {
            throw 'Private cross-pool qualification requires TENRAI_TSP2_PROVER to name the reviewed native prover.'
        }
        $prover = (Resolve-Path -LiteralPath $env:TENRAI_TSP2_PROVER).Path
    }
    $providedBinary = [bool]$TestBinary
    if (!$TestBinary) {
        $buildArguments = @('test', '--release', '--locked', '--target', $Target, '-p', $settings.package,
                            '--no-run', '--message-format=json')
        $buildArguments += $(if ($settings.all_targets) { '--all-targets' } else { '--lib' })
        $ErrorActionPreference = 'Continue'
        $buildOutput = @(& cargo @buildArguments)
        $buildExit = $LASTEXITCODE
        $ErrorActionPreference = 'Stop'
        if ($buildExit -ne 0) { throw "The checked-out source did not compile for $Suite ($buildExit)." }
        $artifacts = @($buildOutput | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object {
            $_.reason -eq 'compiler-artifact' -and $_.profile.test -and $_.executable -and
            ($settings.all_targets -or $_.target.name -eq $settings.target)
        } | ForEach-Object { [pscustomobject]@{ name = $_.target.name; path = $_.executable } } |
            Sort-Object name, path -Unique)
        if (!$settings.all_targets -and $artifacts.Count -ne 1) { throw "Expected exactly one $Suite test executable." }
        foreach ($expectedTarget in $settings.targets) {
            if (@($artifacts | Where-Object { $_.name -ceq $expectedTarget }).Count -ne 1) {
                throw "Required test target is missing or ambiguous: $expectedTarget"
            }
        }
    } else {
        $artifacts = @([pscustomobject]@{ name = $settings.target; path = $TestBinary })
    }
    if (!$artifacts.Count) { throw 'The qualification discovered zero test executables.' }
    $reports = @()
    foreach ($artifact in $artifacts) {
        $binary = (Resolve-Path -LiteralPath $artifact.path).Path
        $requiredTests = if ($settings.all_targets) { @($settings.required_by_target[$artifact.name]) } else { @($settings.required) }
        $requiredTests = @($requiredTests | Where-Object { $_ })
        $catalog = @(& $binary --list --format terse)
        if ($LASTEXITCODE -ne 0) { throw "The $Suite test executable cannot list its tests." }
        $names = @($catalog | Where-Object { $_.EndsWith(': test') } | ForEach-Object { $_.Substring(0, $_.Length - 6) })
        foreach ($required in $requiredTests) {
            if ($names -cnotcontains $required) { throw "Required regression is missing: $required" }
        }
        $selected = @($names | Where-Object {
            $name = $_
            $settings.filters.Count -eq 0 -or @($settings.filters | Where-Object {
                if ($settings.exact) { $name -ceq $_ } else { $name.Contains($_) }
            }).Count -ne 0
        })
        foreach ($required in $requiredTests) {
            if ($selected -cnotcontains $required) { throw "Required regression was filtered out: $required" }
        }
        foreach ($filter in $settings.filters) {
            if (@($selected | Where-Object { $_.Contains($filter) }).Count -eq 0) {
                throw "Test family matches no tests: $filter"
            }
        }
        if (!$selected.Count) { throw 'The qualification selected zero tests.' }
        $threads = if ($settings.ignored -or $settings.all_targets) { 1 } else { 2 }
        $arguments = @($settings.filters) + @("--test-threads=$threads", '--color=never', '--format=pretty')
        if ($settings.ignored) { $arguments += '--ignored' }
        if ($settings.exact) { $arguments += '--exact' }
        $label = if ($settings.all_targets) { "$Suite-$($artifact.name)" } else { $Suite }
        $record = [ordered]@{
            suite = $Suite; test_target = $artifact.name; target = $Target; catalog_only = [bool]$CatalogOnly
            build_profile = $(if ($providedBinary) { 'external binary; profile not verified' } else { 'release' })
            binary = $binary; binary_sha256 = (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash.ToLowerInvariant()
            arguments = $arguments; selected_tests = $selected.Count; required_tests = $requiredTests
            excluded_runtime_name_fragments = @()
        }
        if ($settings.prover) {
            $record.private_from_genesis = $null -ne [Environment]::GetEnvironmentVariable('TENRAI_PRIVATE_FROM_GENESIS')
            if ($prover) {
                $record.prover_binary = $prover
                $record.prover_sha256 = (Get-FileHash -LiteralPath $prover -Algorithm SHA256).Hash.ToLowerInvariant()
            }
        }
        if (!$CatalogOnly) {
            Write-Output "Executing $label ($($selected.Count) selected tests) on $Target"
            $started = [DateTimeOffset]::UtcNow
            $ErrorActionPreference = 'Continue'
            $testOutput = @(& $binary @arguments 2>&1 | ForEach-Object { $_.ToString(); Write-Host $_ })
            $testExit = $LASTEXITCODE
            $ErrorActionPreference = 'Stop'
            $record.exit_code = $testExit
            $record.elapsed_seconds = ([DateTimeOffset]::UtcNow - $started).TotalSeconds
            $logText = (($testOutput -join "`n") + "`n").Replace("`r`n", "`n")
            [System.IO.File]::WriteAllText((Join-Path $ReportDirectory "$label.log"), $logText)
            $record.required_tests_passed = @($requiredTests | Where-Object {
                $expected = '^test ' + [regex]::Escape($_) + ' \.\.\. ok$'
                @($testOutput | Where-Object { $_ -cmatch $expected }).Count -eq 1
            }).Count
            $record.tests_passed = @($testOutput | Where-Object { $_ -cmatch '^test .+ \.\.\. ok$' }).Count
            if ($prover) {
                $record.prover_unchanged = $record.prover_sha256 -ceq (Get-FileHash -LiteralPath $prover -Algorithm SHA256).Hash.ToLowerInvariant()
            }
        }
        $recordPath = Join-Path $ReportDirectory "$label.json"
        $recordText = (($record | ConvertTo-Json -Depth 6) + "`n").Replace("`r`n", "`n")
        [System.IO.File]::WriteAllText($recordPath, $recordText)
        Write-Output "Recorded $label qualification at $recordPath"
        $reports += $record
        if (!$CatalogOnly -and ($testExit -ne 0 -or !$record.tests_passed -or $record.required_tests_passed -ne $requiredTests.Count -or ($prover -and !$record.prover_unchanged))) {
            throw "The $label qualification failed, selected no passing tests, or omitted a required regression."
        }
    }
    if ($settings.all_targets) {
        $summary = [ordered]@{ suite = $Suite; target = $Target; build_profile = 'release'; targets = $reports }
        $summaryText = (($summary | ConvertTo-Json -Depth 8) + "`n").Replace("`r`n", "`n")
        [System.IO.File]::WriteAllText((Join-Path $ReportDirectory "$Suite.json"), $summaryText)
    }
}
finally { Pop-Location }
