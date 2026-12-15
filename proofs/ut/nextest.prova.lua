--- The deputed unit-test leg: `prova run ut` conducts cargo nextest ONCE for the whole workspace —
--- compilation and execution both live in a file-scoped fixture that emits one junit artifact —
--- then one proof adopts every case into the account, and sibling readers can bind claims to
--- named cases at zero additional compilations (conduct once, read many).
---
--- The `ut` switch (suite.lua) is intent; `cargo-nextest` stays a `requires` world fact: two facts
--- with two remedies. The profile `must_run`s the deputy, so `prova run ut` fails rather than
--- skips when nextest is missing — a profile is a contract, not a courtesy.
---
--- A workspace with ZERO unit tests reads RED here, deliberately: `prova run ut` asked for the
--- unit-test account and there is none to adopt. On a legacy project that has never written unit
--- tests, that red is the leg telling you where to start — not a gate to weaken.

-- Conduct the deputy once. The stale artifact is removed FIRST, so a deputy that dies before
-- emitting (a compile error) leaves nothing behind and the adoption fails loudly on "matched
-- nothing" — never a previous run's verdicts wearing this run's face. The deputy's exit code is
-- deliberately not asserted here: the adopting proof reports red with the deputed cases' own
-- names, which a fixture death would hide.
-- The `prova` profile (junit emission, fail-fast off) ships in .prova/nextest.toml and reaches
-- nextest as TOOL config — composing under, never colliding with, the project's own
-- .config/nextest.toml. A repo-defined [profile.prova] would win, deliberately.
local deputy = prova.fixture("nextest-junit", Scope.File, function()
	local artifact = prova.root .. "/target/nextest/prova/junit.xml"
	fs.remove_all(artifact)
	shell.run(
		{ "cargo", "nextest", "run", "--workspace", "--profile", "prova",
			"--tool-config-file", "prova:" .. prova.root .. "/.prova/nextest.toml" },
		{ cwd = prova.root, merge_stderr = true, timeout = "1800s" }
	)
	return artifact
end)

prova.test("the workspace's unit-test account holds — every nextest case adopted", {
	requires = { "cargo-nextest" },
	-- The house rule, framework-enforced (prova learn locks): cargo takes process-wide locks
	-- of its own, so every conduct that compiles declares the writer hold — bound across every
	-- prova instance at this home, so two agents and a human never race a build.
	locks = { prova.writes("cargo") },
}, function(t)
	junit.verify(t, { results = t:use(deputy) })
end)

-- Readers: one claim, one named unit test — a prose claim discharged by a specific case in the
-- deputy's own account, without a second run. As claims accrete, bind them like this:
--
--   prova.test("the parser rejects unterminated input, spoken for by its unit test", {
--   	requires = { "cargo-nextest" },
--   }, function(t)
--   	local report = junit.load(t:use(deputy))
--   	for _, c in ipairs(report.cases) do
--   		if c.name == "parser::tests::rejects_unterminated_input" then
--   			t:expect(c.outcome, c.name):equals("passed")
--   			return
--   		end
--   	end
--   	t:expect(false, "parser::tests::rejects_unterminated_input is missing from the account"):is_true()
--   end)

-- docs/specs/SECRET.md: each claim the unit tests discharge, by the named cases that speak for it. A
-- case missing from the account is red, never a skip, so a renamed test cannot orphan its claim.
local function spoken_for(claim, cases)
	prova.test("claim " .. claim .. " — spoken for by its unit tests", {
		requires = { "cargo-nextest" },
		covers = "docs/specs/SECRET.md#" .. claim,
	}, function(t)
		local report = junit.load(t:use(deputy))
		local seen = {}
		for _, c in ipairs(report.cases) do
			for _, wanted in ipairs(cases) do
				if c.name == wanted or c.name:sub(-#wanted - 2) == "::" .. wanted then
					seen[wanted] = true
					t:expect(c.outcome, c.name):equals("passed")
				end
			end
		end
		for _, wanted in ipairs(cases) do
			t:expect(seen[wanted] == true, wanted .. " is missing from the account"):is_true()
		end
	end)
end

spoken_for("a-sign-refusal-is-one-of-five-names", {
	"sign::tests::a_sign_refusal_is_one_of_five_names",
})
spoken_for("a-secret-never-prints", {
	"secret::tests::a_secret_printed_any_way_says_nothing",
	"secret::tests::a_layer_finds_a_secret_by_what_its_type_records",
})
spoken_for("what-runs-is-one-of-the-files-cdhashes", {
	"identity::tests::a_running_codes_cdhash_is_its_files_and_another_binarys_differs",
	"identity::tests::a_universal_binary_is_one_cdhash_per_slice",
	"identity::tests::a_bundles_cdhashes_are_its_main_executables",
	"identity::tests::a_fat_header_names_its_slices_or_is_refused",
	"identity::tests::a_cdhash_is_twenty_bytes_in_lowercase_hex",
	"identity::tests::a_running_cdhash_is_the_kernels_only_while_it_is_valid",
	"identity::tests::a_running_cdhash_survives_its_file_replaced_under_it",
})
spoken_for("a-caller-is-known-by-its-code-signature", {
	"identity::tests::a_process_is_checked_once_and_only_lasting_verdicts_are_kept",
	"identity::tests::only_a_hardened_untamperable_signature_is_an_identity",
	"identity::tests::the_trust_table_admits_an_owner_and_a_scoped_entry_and_nothing_else",
	"identity::tests::a_running_codes_signature_is_read_only_after_it_is_validated",
	"identity::tests::a_peers_audit_token_finds_its_code_and_an_ad_hoc_peer_is_no_identity",
	"identity::tests::a_judged_peer_is_unmet_and_an_unread_one_is_unread",
	"identity::tests::each_refusal_is_sorted_by_whether_the_signature_gave_it",
	"identity::tests::a_peers_audit_token_is_the_kernels_32_bytes_naming_that_process",
	"identity::tests::a_process_knows_its_own_identity_by_the_same_check",
})
spoken_for("a-guarded-peer-is-never-opened", {
	-- The judge is anemnez-boot-volume's, proven whole by its own rows; the guard reads it.
	"tests::a_path_lies_on_the_longest_mount_above_it_at_a_boundary",
	"tests::the_boot_group_is_what_a_mount_comes_from_never_where_it_is_mounted",
	"tests::a_table_with_no_root_leaves_every_place_unknown",
	"identity::placed::tests::a_peer_off_the_boot_volume_group_is_refused_naming_its_mount",
	"identity::placed::tests::the_boot_group_is_what_a_mount_comes_from_never_where_it_is_mounted",
	"identity::placed::tests::every_reader_of_a_process_code_is_guarded",
	"identity::placed::tests::a_guarded_peer_is_refused_before_its_code_is_looked_for",
	"identity::placed::tests::the_kernel_names_a_peers_path_and_the_mount_table_without_opening_either",
})
spoken_for("a-replaced-binary-is-judged-as-the-code-that-runs", {
	"identity::running::tests::a_binary_replaced_under_a_running_peer_is_admitted_as_the_code_that_runs",
	"identity::running::tests::a_status_without_kill_on_invalid_is_refused_by_name",
	"identity::running::tests::a_running_code_failing_the_requirement_or_not_its_own_is_refused",
	"identity::running::tests::an_altered_entitlement_in_the_running_signature_is_refused",
})
spoken_for("a-processs-code-identity-is-read-from-its-audit-token", {
	"identity::tests::a_signer_is_decided_by_requirement_never_by_a_field_alone",
	"identity::tests::a_running_apple_binary_reads_as_apple_and_an_exited_pid_is_err",
	"identity::tests::this_test_process_reads_as_ad_hoc",
})
spoken_for("a-remove-is-ok-only-once-gone", {
	"custody::tests::a_remove_is_ok_only_once_the_item_is_gone",
})
spoken_for("a-held-key-is-read-only-by-its-owning-build", {
	"custody::tests::an_item_holds_what_was_put_under_it",
	"custody::tests::errors_never_say_the_value_and_locked_is_not_not_held",
	"custody::tests::another_builds_item_reads_unavailable_without_a_dialog",
	"custody::tests::an_item_carried_across_trusts_its_teams_requirements_alone",
	"custody::tests::a_rename_keeps_every_requirement_the_item_trusted",
	"custody::tests::a_rename_moves_the_readers_and_never_the_partitions",
	"custody::tests::a_moved_items_entries_are_named_for_it",
	"custody::tests::a_requirement_prints_as_an_items_list_reads_it",
	"custody::tests::a_keychain_path_is_absolute_and_its_stamping_follows_where_it_lives",
	"custody::bundle::an_unsealed_bundle_reads_its_own_entry_fresh_and_a_named_entry_never_sees_the_seal",
	"access::tests::a_call_this_macos_doesnt_export_is_a_named_refusal",
	"access::tests::a_partition_entry_reads_as_securityd_writes_it_and_nothing_else",
	"signer::tests::the_note_alone_fallback_and_a_foreign_item_read_past_are_said_once_at_warn",
})
spoken_for("a-hand-off-never-leaves-a-key-unheld", {
	"handoff::tests::a_hand_off_moves_the_value_and_finishes_after_a_cut",
	"handoff::tests::a_successor_that_cannot_prove_the_value_leaves_the_original",
	"handoff::tests::finish_settles_every_state_it_finds",
	"handoff::tests::a_finish_keeps_next_until_another_reader_reads_the_item",
	"custody::tests::a_rename_keeps_the_original_until_another_reader_reads_the_moved_item",
	"signer::tests::a_carry_finishes_only_once_the_placed_build_reads_the_key_fresh",
	"signer::tests::a_start_that_meets_a_pending_next_leaves_both",
})
spoken_for("a-key-goes-only-to-a-checked-successor", {
	"retrust::tests::a_successor_is_allowed_by_identifier_then_team_then_the_owner",
	"retrust::tests::a_key_moves_to_a_checked_child_and_never_to_another",
	"retrust::tests::only_the_spawned_childs_connection_is_taken",
})

spoken_for("a-key-held-before-custody-is-adopted-never-reminted", {
	"signer::tests::a_file_only_role_adopts_its_own_key_and_the_file_is_renamed_after",
	"signer::tests::a_crash_after_the_write_is_finished_by_the_next_run_with_no_new_key",
	"signer::tests::a_file_and_an_item_that_differ_are_refused_as_forked_and_the_file_is_kept",
	"signer::tests::a_key_file_others_can_read_is_refused_by_name_and_left_alone",
	"signer::tests::the_kept_copy_is_retired_overwritten_and_removed",
	"signer::tests::a_link_in_a_key_files_place_is_refused_and_never_written_through",
})

spoken_for("a-key-says-its-kind", {
	"signer::kind_tests::a_p256_key_is_made_once_then_held_and_signs_as_its_public_half_says",
	"signer::kind_tests::a_kind_is_written_at_make_and_ed25519_stays_as_before",
	"signer::kind_tests::an_item_with_no_kind_reads_as_ed25519",
	"signer::kind_tests::a_key_of_another_kind_is_refused_and_never_replaced",
	"signer::kind_tests::an_unknown_kind_is_refused_by_name",
	"signer::kind_tests::another_builds_p256_item_is_refused_naming_it",
})

spoken_for("a-signing-key-is-made-on-its-host-and-held-by-its-build", {
	"signer::tests::a_key_is_made_only_when_nothing_is_held_and_no_hand_off_is_pending",
	"signer::tests::a_key_is_made_once_then_adopted_never_remade",
	"signer::tests::an_unavailable_keychain_never_makes_a_key",
	"signer::tests::another_builds_item_is_refused_naming_it",
	"signer::tests::another_builds_item_it_cannot_open_is_refused_as_theirs_not_unavailable",
	"signer::tests::an_unnoted_item_of_another_identity_is_never_replaced",
	"signer::tests::a_successor_finishes_a_hand_off_cut_short",
	"signer::tests::two_node_ids_hold_two_keys",
	"signer::tests::a_key_never_prints_its_value",
	"signer::tests::an_item_that_isnt_a_key_is_refused_by_name",
	"signer::tests::a_read_never_makes_a_key_and_otherwise_answers_as_adopt_does",
	"signer::tests::an_unread_next_is_never_read_as_no_hand_off",
	"signer::tests::a_house_only_access_list_is_this_builds_by_list_or_note_and_one_foreign_entry_refuses_it",
	"signer::tests::a_planted_item_listing_this_build_beside_its_planter_is_another_builds",
	"identity::tests::a_process_reads_its_own_designated_requirement",
})
