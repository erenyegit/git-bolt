#!/usr/bin/env python3
"""Planted-fault verification controls for git-bolt."""

import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

CONTROLS = [
    (
        "skip_bolt_tree_compare",
        "src/chain/verify/walk.rs",
        "if actual_tree != expected_tree {",
        "if false && actual_tree != expected_tree {",
    ),
    (
        "skip_bolt_parent_compare",
        "src/chain/verify/walk.rs",
        "&& actual_p != *exp_p",
        "&& false && actual_p != *exp_p",
    ),
    (
        "ignore_missing_error_policy",
        "src/hooks/mod.rs",
        'MissingPolicy::Error => Err(format!("ref {} has no BLAKE3 bolt headers (bolt.missing=error)", sanitize_for_tty(refname))),',
        "MissingPolicy::Error => Ok(None),",
    ),
    (
        "ignore_malformed_ref_tx_line",
        "src/hooks/events.rs",
        'return Err("malformed reference-transaction record: missing second ASCII space".into());',
        "continue;",
    ),
    (
        "disable_no_shallow_enforcement",
        "src/chain/verify/walk.rs",
        "let is_graft = allow_shallow && repo.is_shallow_graft(&oid);",
        "let is_graft = repo.is_shallow_graft(&oid);",
    ),
    (
        "allow_conflicting_expect_pin",
        "src/hooks/inspect.rs",
        '    let want_dig = agree(pin_dig, expected_digest.copied(), |a, b| {\n        format!("conflicting BLAKE3 expectations: ref/anchor pins {}, --expect requests {}", to_hex(a), to_hex(b))\n    })\n    .map_err(BoltError::policy)?;',
        "    let want_dig = expected_digest.copied().or(pin_dig);",
    ),
    (
        "ignore_cache_checksum_check",
        "src/cache.rs",
        "if compute_cache_checksum(body).as_slice() != stored_checksum {",
        "if false && compute_cache_checksum(body).as_slice() != stored_checksum {",
    ),
    (
        "skip_signer_identity_match",
        "src/sign.rs",
        "if orig_id != new_id {",
        "if false && orig_id != new_id {",
    ),
    (
        "skip_gpg_like_wire_validate",
        "src/sign.rs",
        "validate_openpgp_wire(armor)?;",
        "let _ = armor;",
    ),
    (
        "skip_orig_sig_verify",
        "src/sign.rs",
        'verify_sig_identity(fmt, &program, &tmp_dir, "orig", &stripped.unsigned_raw, &stripped.orig_armor)',
        'Ok::<Vec<u8>, String>(Vec::new())',
    ),
    (
        "skip_tip_digest_compare",
        "src/chain/verify.rs",
        "(Some(exp), Some(actual)) if actual != exp => (",
        "(Some(exp), Some(actual)) if false && actual != exp => (",
    ),
    (
        "skip_unmatched_gitlink_reject",
        "src/chain/hash.rs",
        "if need_digest && matched_gitlinks.len() != gitlinks.len() {",
        "if false && need_digest && matched_gitlinks.len() != gitlinks.len() {",
    ),
    (
        "skip_dup_tree_entry_reject",
        "src/canonical.rs",
        "if !self.seen_names.insert(name) {",
        "if false && !self.seen_names.insert(name) {",
    ),
    (
        "skip_tag_type_check",
        "src/chain/hash.rs",
        "if let Some(exp) = expected_kind\n            && kind != exp",
        "if false && let Some(exp) = expected_kind\n            && kind != exp",
    ),
    (
        "skip_dup_bolt_tree_reject",
        "src/chain/parse.rs",
        "if st.tree_claim.is_some() {",
        "if false && st.tree_claim.is_some() {",
    ),
    (
        "ignore_git_dir_in_ref_tx",
        "src/hooks/mod.rs",
        "Some(gd) => GitRepo::open_with_git_dir(std::path::Path::new(&gd)),",
        "Some(_) => GitRepo::open(None),",
    ),
    (
        "skip_notebook_collision_reject",
        "src/notebook.rs",
        "if !found.is_empty() {",
        "if false && !found.is_empty() {",
    ),
    (
        "skip_anchor_tag_rename_reject",
        "src/anchor.rs",
        "if inner_name != bare {",
        "if false && inner_name != bare {",
    ),
    (
        "skip_pin_mismatch_reject",
        "src/pins/mod.rs",
        "if observed_dig != lock_ent.digest {",
        "if false && observed_dig != lock_ent.digest {",
    ),
    (
        "skip_signed_tag_pin_verify",
        "src/pins/mod.rs",
        "if !task.signed_layers.is_empty() {",
        "if false && !task.signed_layers.is_empty() {",
    ),
    # Kinds of finding, their first lines and exit codes (#185).
    (
        "damaged_own_file_exits_as_policy",
        "src/error.rs",
        "            Self::OwnFiles => 3,",
        "            Self::OwnFiles => 1,",
    ),
    (
        "two_records_reported_as_damage",
        "src/notebook.rs",
        ".map_err(|_| BoltError::two_records(nb.two_records(lineno, kind, oid, b3)))?;",
        ".map_err(|_| BoltError::own_files(nb.two_records(lineno, kind, oid, b3)))?;",
    ),
    (
        "notebook_record_reported_as_a_second_read",
        "src/notebook.rs",
        "found.push(if recorded.is_none() {",
        "found.push(if true {",
    ),
    (
        "first_line_of_a_finding_not_printed",
        "src/main.rs",
        'eprintln!("git-bolt: error: {}", err.report());',
        'eprintln!("git-bolt: error: {}", err.message());',
    ),
    (
        "pin_policy_lines_stand_under_the_stated_digest_line",
        "src/pins/mod.rs",
        'stated.extend(other.into_iter().map(|l| format!("also: {l}")));',
        "stated.extend(other);",
    ),
    # Evidence store and collision proof core (#185 part 2).
    (
        "prove_accepts_identical_bytes",
        "src/evidence.rs",
        "if side_a.kind == side_b.kind && same_bytes {",
        "if false && side_a.kind == side_b.kind && same_bytes {",
    ),
    (
        "prove_accepts_different_git_ids",
        "src/evidence.rs",
        "if oid_a != oid_b {",
        "if false && oid_a != oid_b {",
    ),
    (
        "evidence_save_truncates_oversized_object",
        "src/evidence.rs",
        "if next > max_bytes {",
        "if false && next > max_bytes {",
    ),
    (
        "proof_exits_as_disagreement_not_4",
        "src/error.rs",
        "            Self::CollisionProof(_) => 4,",
        "            Self::CollisionProof(_) => 2,",
    ),
    (
        "detector_refusal_not_recognized",
        "src/evidence.rs",
        'lower.contains("sha1 collision found with ") || lower.contains("appears to be part of a collision attack")',
        "false && !lower.is_empty()",
    ),
    (
        "notebook_disagreement_skips_evidence_save",
        "src/notebook.rs",
        "evidence::capture_disagreeing_objects(repo, notebook_path, f.err, &oids, read_only)",
        "{ let _ = (repo, notebook_path, oids, read_only); f.err }",
    ),
    (
        "unsaved_evidence_still_advises_pruning",
        "src/evidence.rs",
        "if !any_unsaved && any_saved {",
        "if true || (!any_unsaved && any_saved) {",
    ),
    (
        "watched_id_not_checked_on_scan",
        "src/notebook.rs",
        "evidence::check_watched_in_repo(repo, notebook_path, read_only)?;",
        "let _ = (notebook_path, read_only);",
    ),
    (
        "pin_disagreement_skips_evidence_save",
        "src/pins/mod.rs",
        "Some(raw) => match evidence::capture_raw_object_bytes(ev_dir, &real_git, hit.commit_oid, ObjKind::Commit, raw, read_only) {",
        "Some(raw) => match Ok::<String, BoltError>({ let _ = (ev_dir, &real_git, hit.commit_oid, raw, read_only); String::new() }) {",
    ),
    (
        "existing_corrupt_evidence_accepted_as_saved",
        "src/evidence.rs",
        "verify_existing_matches(dest, expected_len, expected_b3, max_bytes)?;",
        "let _ = (dest, expected_len, expected_b3, max_bytes);",
    ),
    (
        "truncated_batch_stream_published_as_evidence",
        "src/evidence.rs",
        "if let Some(exp) = expected_len\n        && total != exp",
        "if let Some(exp) = expected_len\n        && false && total != exp",
    ),
    (
        "post_hash_file_mutation_ignored",
        "src/evidence.rs",
        "if post_a.len != side_a.len || post_a.raw_blake3 != side_a.raw_blake3 {",
        "if false && post_a.len != side_a.len {",
    ),
    (
        "read_only_still_writes_evidence",
        "src/evidence.rs",
        'if read_only {\n            let reason = "read-only mode".to_owned();',
        'if false && read_only {\n            let reason = "read-only mode".to_owned();',
    ),
    (
        "find_skips_preexisting_evidence_pairs",
        "src/evidence.rs",
        "for i in 0..objs.len() {",
        "for i in 0..0 {",
    ),
    # `git bolt doctor --repair` (#181).
    (
        "repair_drops_a_conflicting_pair",
        "src/notebook.rs",
        "if salvaged.conflicts.is_empty() {",
        "if true || salvaged.conflicts.is_empty() {",
    ),
    (
        "repair_backup_lacks_the_damaged_bytes",
        "src/notebook.rs",
        "let written = f.write_all(raw).and_then(|()| f.sync_all())",
        "let written = f.sync_all()",
    ),
    # `git bolt doctor --repair --set-aside-conflicts` (#184).
    (
        "set_aside_keeps_conflicting_winner",
        "src/notebook.rs",
        "nb.entries.remove(&oid);",
        "let _ = &oid;",
    ),
    (
        "set_aside_skips_watch_note",
        "src/notebook.rs",
        "crate::evidence::save_watch_note(&ev_dir, oid, &note)?;",
        "let _ = (&ev_dir, oid, &note);",
    ),
    (
        "set_aside_allowed_without_repair",
        "src/main.rs",
        "if set_aside && !repair {",
        "if false && set_aside && !repair {",
    ),
    (
        "repair_keeps_no_record",
        "src/notebook.rs",
        "let salvaged = Self::salvage(&raw);",
        "let mut salvaged = Self::salvage(&raw);\n        salvaged.kept = Self::default();",
    ),
    # v4 simplicity pass regressions (doctor Notebook integrity, scan sibling error kinds, catalog bound).
    (
        "doctor_ignores_corrupt_notebook",
        "src/hooks/doctor.rs",
        "match Notebook::count_entries_at(&nb_path) {\n                    Ok(_) => {}",
        "match Ok::<usize, crate::error::BoltError>(0) {\n                    Ok(_) => {}",
    ),
    (
        "scan_loses_untouched_shard_error_kind",
        "src/notebook.rs",
        "if !shard_errors.is_empty() {\n                return Err(MergeFailure::from_err(BoltError::join(shard_errors)));\n            }",
        "if !shard_errors.is_empty() {\n                return Err(MergeFailure::from_err(BoltError::policy(BoltError::join(shard_errors).message())));\n            }",
    ),
    (
        "catalog_max_encoded_bytes_too_small",
        "src/cache/catalog.rs",
        "pub(super) const MAX_ENCODED_BYTES: u64 = (4 + HOT * (MAX_OID_BYTES + Fact::MAX_ENCODED_BYTES) + 4 + RUNS * (1 + 4 + Page::ENCODED_BYTES)) as u64;",
        "pub(super) const MAX_ENCODED_BYTES: u64 = 16 * 1024;",
    ),
    (
        "repair_replaces_an_unreadable_file",
        "src/notebook.rs",
        'Err(e) => return Some(Repair::Refused(format!("{e}{}", owner_and_mode(file)))),',
        "Err(_) => {\n                let _ = fs::remove_file(file);\n                Vec::new()\n            }",
    ),
    (
        "repair_rewrites_a_file_that_loads",
        "src/notebook.rs",
        "if Self::parse_reader_bounded(Cursor::new(&raw), MAX_NOTEBOOK_BYTES).is_ok() {",
        "if false {",
    ),
]


# Each new control has a specific runtime witness. Require that test to
# fail, not an unrelated failure, compilation error, or empty selection.
FRONTIER_CONTROLS = [
    (
        "frontier_plain_as_stamped", "src/chain/cache.rs",
        "Some(Fact::Plain(d, h3, n, c)) => (d, h3, n, 0, c, ClosedStamp::Plain),", "Some(Fact::Plain(d, h3, n, c)) => (d, h3, n, 0, c, ClosedStamp::Legacy),",
        "plain_is_not_stamped_policies_and_rejected_transactions_still_apply",
    ),
    (
        "frontier_lose_gitlink_coverage", "src/chain/cache.rs",
        "Fact::Tree(d, m.height, m.legacy_gitlinks)", "Fact::Tree(d, m.height, 0)",
        "cached_legacy_coverage_still_resolves_checked_out_submodules_when_stamping",
    ),
    (
        "frontier_skip_parent_check", "src/chain/links.rs",
        "if measured != self.digest {", "if false && measured != self.digest {",
        "stamped_parent_checks_hold_across_a_plain_tip_and_a_warm_cut",
    ),
    (
        "frontier_ignore_manifest_checksum", "src/cache/frontier.rs",
        "if hash_with_context_key(CONTEXT, body).as_slice() != sum {", "if false && hash_with_context_key(CONTEXT, body).as_slice() != sum {",
        "shallow_and_repacked_history_do_not_reuse_an_old_generation",
    ),
    (
        "frontier_ignore_page_checksum", "src/cache/catalog.rs",
        "if hash_with_context_key(CONTEXT, &bytes) != page.checksum {", "if false && hash_with_context_key(CONTEXT, &bytes) != page.checksum {",
        "same_tip_empty_commit_and_changed_path_do_only_new_work",
    ),
    (
        "frontier_ignore_overlap", "src/cache/frontier.rs",
        "if pack_contains(&mut index, oid)? {", "if false && pack_contains(&mut index, oid)? {",
        "added_loose_copy_of_packed_object_forces_full_verification",
    ),
    (
        "frontier_ignore_pack_bytes", "src/cache/frontier.rs",
        "fresh.is_none() || fresh != *d", "fresh.is_none() && fresh != *d",
        "metadata_refresh_requires_unchanged_pack_bytes_and_index",
    ),
    (
        "frontier_ignore_index_identity", "src/cache/frontier.rs",
        "live.hash == p.hash && live.idx_fp == p.idx_fp", "live.hash == p.hash",
        "metadata_refresh_requires_unchanged_pack_bytes_and_index",
    ),
    (
        "frontier_ignore_pack_mapping", "src/cache/frontier.rs",
        "mapping != prior.mapping", "false",
        "catalog_rotation_keeps_the_base_and_recent_work",
    ),
    (
        "frontier_accept_unbacked_input", "src/cache/frontier.rs",
        "if matches!(self.sources, Sources::Uncovered) {", "if false && matches!(self.sources, Sources::Uncovered) {",
        "virtual_tree_not_in_the_sealed_store_is_not_published",
    ),
    (
        "frontier_ignore_removed_dependency", "src/cache/frontier.rs",
        "prior.loose.keys().any(|k| !files.loose.contains_key(k))", "false",
        "warm_loose_tree_missing_blob_cannot_hide_behind_commit",
    ),
    (
        "frontier_ignore_concurrent_storage_change", "src/notebook/continuity.rs",
        "if !store_covered() {", "if false && !store_covered() {",
        "changed_store_during_verification_replays_before_recording",
    ),
    (
        "frontier_ignore_notebook_change", "src/notebook/continuity.rs",
        "if !covered {", "if false && !covered {",
        "changed_notebook_is_replayed_and_a_previous_match_cannot_hide_a_conflict",
    ),
    (
        "frontier_ignore_history_checksum", "src/notebook/continuity.rs",
        "if hash_with_context_key(CTX, body).as_slice() != tag {", "if false && hash_with_context_key(CTX, body).as_slice() != tag {",
        "sharing_a_notebook_preserves_coverage_but_a_different_one_starts_cold",
    ),
    (
        "frontier_skip_same_tick_comparison", "src/cache.rs",
        "(self.ctime_sec, self.ctime_nsec) < cutoff", "(self.ctime_sec, self.ctime_nsec) <= cutoff",
        "cache::frontier::only_prior_ticks_on_the_same_device_can_skip_file_bytes",
    ),
    (
        "frontier_accept_any_valid_trail", "src/notebook/continuity.rs",
        "Some(t) => t.latest.digest == mark.digest || t.earlier.contains(&mark.digest),", "Some(_) => true,",
        "sharing_a_notebook_preserves_coverage_but_a_different_one_starts_cold",
    ),
    (
        "frontier_skip_new_pack_against_loose", "src/cache/frontier.rs",
        "if !extra.is_empty() && !ObjectIndex::check_disjoint(&extra, &files.loose) {",
        "if false && !extra.is_empty() && !ObjectIndex::check_disjoint(&extra, &files.loose) {",
        "disjoint_new_pack_reuses_history_but_overlapping_pack_does_not",
    ),
    (
        "frontier_skip_comparing_pack_copies", "src/cache/frontier.rs",
        "                copies.verify(common)?;", "                drop(copies);",
        "normal_thin_fetch_with_a_local_delta_base_does_not_disable_future_hits",
    ),
    (
        "frontier_ignore_duplicate_bytes", "src/cache/copies.rs",
        "*e.get() == raw,", "e.get().0 == raw.0,",
        "cache::copies::duplicate_names_require_equal_kind_and_raw_bytes",
    ),
    (
        "frontier_forget_blob_observation", "src/chain/cache.rs",
        "self.blobs.insert(*oid, BlobMemo::Computed(d));", "// omit the observation",
        "shallow_fallback_reobserves_a_cached_blob_without_skipping_its_tree",
    ),
    (
        "reverse_plain_merge_order", "src/chain/verify/walk.rs",
        "h1.push(actual_p);", "h1.insert(0, actual_p);",
        "reference::independent_reference_matches_cold_warm_and_shallow_merges",
    ),
    (
        "ignore_loose_names_over_budget", "src/cache.rs",
        "check_locations(&index, names.iter(),", "check_locations(&index, std::iter::empty(),",
        "cache::tests::idx_parser_rejects_malformed_inputs_and_loose_shadow_marks_ambiguous",
    ),
    ("v3_skip_check", "src/chain/links.rs", "if measured != self.digest {", "if false && measured != self.digest {", "copied_observations_follow_names_not_slots"),
    ("v3_conflict", "src/chain/links.rs", "if prior.digest != claim.digest {", "if false && prior.digest != claim.digest {", "detached_claims_meet_later_or_earlier_without_fetching"),
    ("v3_lost_claims", "src/chain/links.rs", "pending.commits.insert(id, claim);", "let _ = claim;", "detached_claims_meet_later_or_earlier_without_fetching"),
    ("v3_kind", "src/chain/links.rs", "if cache.saw_tree(&id) || cache.saw_blob(&id) {", "if false {", "actual_subtrees_and_direct_refs_are_in_scope_but_unknown_names_are_not"),
    ("v3_parent_order", "src/chain/links.rs", "self.parents.iter().map(|p| p.0).eq(parsed.parents.iter().copied())", "self.parents.len() == parsed.parents.len()", "copied_observations_follow_names_not_slots"),
    ("v3_duplicate_records", "src/chain/links.rs", "let aligned = matches!(records, [r] if r.matches(parsed));", "let aligned = records.iter().any(|r| r.matches(parsed));", "copied_observations_follow_names_not_slots"),
    ("v3_sorted_gitlinks", "src/chain/links.rs", "prev >= sub", "prev > sub", "reject_bad_v3_grammar_without_reinterpreting_other_headers"),
    ("v3_continuations", "src/chain/links.rs", "if continued {", "if false && continued {", "reject_bad_v3_grammar_without_reinterpreting_other_headers"),
    ("v3_context", "src/chain/links.rs", "if maps.all(|map| map == first) { SelectedTreeMap::Named(first) } else { SelectedTreeMap::Ambiguous }", "SelectedTreeMap::Named(first)", "submodule_context_is_part_of_the_tree_key_but_never_a_verified_checkout"),
    ("v3_tree_scope", "src/chain/links.rs", "records.iter().filter(|r| r.tree.0 == tree)", "records.iter()", "submodule_context_is_part_of_the_tree_key_but_never_a_verified_checkout"),
    ("v3_type_labels", "src/canonical.rs", "(v3 && is_links_header(line))", "is_links_header(line)", "emits_only_new_links_and_preserves_labels"),
    ("v3_expected_digest", "src/hooks/inspect.rs", "if &actual != expected {", "if false && &actual != expected {", "emits_only_new_links_and_preserves_labels"),
    ("v3_legacy_downgrade", "src/chain/hash.rs", "if legacy_pins.keys().any(|id| !out.contains_key(id)) {", "if false {", "submodule_context_is_part_of_the_tree_key_but_never_a_verified_checkout"),
    ("v3_partial_parent", "src/chain/verify/walk.rs", "if i.links.parents[idx] == ParentCoverage::Unchecked {", "if true {", "copied_observations_follow_names_not_slots"),
    ("v3_detached_replay", "src/hooks/events.rs", "if memo.needs_replay() {\n            continue;\n        }", "let _ = memo.needs_replay();", "detached_v3_observation_replays_a_warm_checkpoint_and_catches_conflict"),
    ("v3_unpinned_ref_label", "src/hex.rs", "if let Some(after_v) = payload.strip_prefix(['v', 'V']) {", "if false && let Some(after_v) = payload.strip_prefix(['v', 'V']) {", "emits_only_new_links_and_preserves_labels"),
    (
        "storage_only_as_covered", "src/cache/frontier.rs",
        "scope == super::Scope::Storage || mark.is_some()", "true",
        "storage_only_checkpoints_do_not_imply_notebook_coverage",
    ),
    (
        "v3_shallow_stale_mislabeled_partial", "src/hooks/inspect.rs",
        "if report.status == CommitmentStatus::Stale && links.is_some_and(|l| l.status() == LinkStatus::Partial) {",
        "if report.status == CommitmentStatus::Stale && report.shallow_boundary_hit() {",
        "shallow_distinguishes_legacy_stale_from_partial_v3_and_typed_exit_codes",
    ),
    (
        "p7_yaml_unclosed_flow_quote", "src/pins/policy.rs",
        'return Err("multi-line or unclosed quoted YAML scalar in flow collection is not supported");',
        "break;",
        "p7_yaml_flow_run_job_apostrophe_and_multiline_quote_bypasses",
    ),
    (
        "frontier_drop_sealed_claims", "src/chain/verify/walk.rs",
        "prior_claims.merge_from(rc)?;",
        "let _ = rc;",
        "cached_legacy_coverage_still_resolves_checked_out_submodules_when_stamping",
    ),
    (
        "ghsa_reject_discrepant_tree_mode", "src/canonical.rs",
        "mode_val <= 0o177777 && matches!(mode_val & 0o170000, 0o100000 | 0o120000)",
        "mode_val != 0o040000 && mode_val != 0o160000",
        "ghsa_7ppm_tree_mode_classification_and_shallow_id_tree_v3",
    ),
    (
        "r2_cross_cut_open_claims_replay", "src/chain/cache.rs",
        "return self.prior_claims.any_subject_in(|oid| f.may_contain_oid(oid));",
        "return false;",
        "r2_cross_cut_open_claims_trigger_replay_and_catch_contradiction",
    ),
    (
        "r2_standalone_prior_claims", "src/chain/verify.rs",
        "obs.merge_from(&self.cache.prior_claims)?;",
        "let _ = &self.cache.prior_claims;",
        "r2_standalone_tree_ref_reconciles_against_prior_claims",
    ),
    (
        "r2_inspect_revision_tag_anchors", "src/hooks/inspect.rs",
        "let (kind, commit_oid, tree_pin, pin_dig) = crate::anchor::peel_ref_with_anchors(repo, &full_ref, &oid, true)?;",
        "let (kind, commit_oid, tree_pin, pin_dig) = (ObjKind::Commit, peel_to_commit_oid(repo, &oid)?, Option::<B3Digest>::None, crate::hex::extract_blake3_pin_from_refname(&full_ref).map_err(BoltError::policy)?);",
        "r2_inspect_revision_enforces_bolt_tree_and_bolt_commit_tag_anchors",
    ),
    (
        "hook_post_commit_honor_git_dir", "src/hooks/events.rs",
        "    // Honor Git's `GIT_DIR` in hook context (matching `reference-transaction`) so commits in\n    // detached `--git-dir`/`--work-tree` repositories (e.g., bare dotfiles repos) stamp the\n    // target repository and never rewrite an unrelated enclosing checkout.\n    let mut repo = open_repo_for_hook()?;",
        "    let mut repo = GitRepo::open(None).map_err(BoltError::policy)?;",
        "audit_post_commit_honors_git_dir_for_sha256_and_bare_worktree_without_touching_enclosing_repo",
    ),
    # v4.0.0 pre-registered 3-family audit remediation controls.
    (
        "v4_tree_cut_replays_prior_claims", "src/chain/cache.rs",
        "self.cuts_hit.insert(*oid);\n        self.trees.insert(*oid, TreeMemo::Cut(memo));",
        "self.trees.insert(*oid, TreeMemo::Cut(memo));",
        "v4_p8_tree_cut_replays_detached_prior_claims",
    ),
    (
        "v4_hex_pin_double_hyphen_rejected", "src/hex.rs",
        "payload.split(['~', '^', '@', ':', '-']).any(|seg| seg.len() >= 40 && seg.bytes().all(|b| b.is_ascii_hexdigit()))",
        "false",
        "v4_pin_tokens_cli_flags_future_notebook_empty_join_and_refresh_state",
    ),
    (
        "v4_full_history_rejects_tree_lock_under_unlisted_ignore", "src/pins/mod.rs",
        "if req_scope == PinScope::Commit && le.scope == PinScope::Tree && !policy.is_signed_only() {",
        "if req_scope == PinScope::Commit && le.scope == PinScope::Tree && policy.needs_lock() {",
        "v4_p5_full_history_enforces_commit_scope_under_unlisted_ignore",
    ),
    (
        "v4_strict_compare_keeps_proof_past_later_error", "src/evidence.rs",
        'if strict_errors {\n                    findings.push(BoltError::own_files(format!("compare saved evidence for {}: {e}", oid.to_hex())));\n                }',
        'if strict_errors {\n                    return Some(BoltError::own_files(format!("compare saved evidence for {}: {e}", oid.to_hex())));\n                }',
        "evidence::tests::strict_comparison_preserves_exit_4_proof_when_later_pair_errors",
    ),
    (
        "index_fetch_verifies_candidate_digest", "src/index.rs",
        "let verified_oid = match verify_candidates_locally(repo, query.kind, &digest, &candidates, true, opts.strict, false) {",
        "let verified_oid = match Ok::<GitOid, BoltError>(candidates[0]) {",
        "index_fetch_untagged_commit_from_remote_offline_idempotency_and_rejects_poisoned_index",
    ),
    (
        "index_gbix_rejects_unsorted_shard", "src/index.rs",
        "if prev_key >= cur_key {\n                return Err(BoltError::policy(format!(\"GBIX shard {shard_byte:02x} is unsorted or has duplicate key at row {i}\")));\n            }",
        "let _ = (prev_key, cur_key);",
        "index::tests::gbix_rejects_corrupt_empty_unsorted_zero_kinds_and_mismatched_headers",
    ),
    (
        "v41_blob_cut_records_cuts_hit", "src/chain/cache.rs",
        "        if let Some(Fact::Blob(d)) = self.lookup(oid) {\n            self.cuts_hit.insert(*oid);\n            self.blobs.insert(*oid, BlobMemo::Cut(d));\n            return Some(d);\n        }",
        "        if let Some(Fact::Blob(d)) = self.lookup(oid) {\n            return Some(d);\n        }",
        "chain::cache::frontier_lean_conformance::blob_cut_records_cuts_hit_and_persist_stamp_skips_when_needs_replay",
    ),
    (
        "v41_is_index_ref_rejects_remote_branch", "src/index.rs",
        "pub fn is_index_ref(refname: &str) -> bool {\n    refname == INDEX_REF\n}",
        "pub fn is_index_ref(refname: &str) -> bool {\n    refname == INDEX_REF || refname.ends_with(\"/bolt/index\")\n}",
        "index_v41_audit_regressions_remote_branch_filters_empty_repo_and_ref_confinement",
    ),
    (
        "own_files_error_without_switches", "src/error.rs",
        " To get past it meanwhile, set `GIT_BOLT_NO_NOTEBOOK=1` for one command or run `git bolt disable` (`--local` if you enabled git-bolt for one repository).",
        "",
        "an_emptied_shard_gets_a_recovery_hint_and_doctor_fails",
    ),
    (
        "v41_r2_cached_commit_ids_checks_claims_and_cuts", "src/chain/cache.rs",
        "        match self.lookup(oid)? {\n            Fact::Plain(h1, h3, _, 0) | Fact::Carrying(h1, h3, _, 0) | Fact::Named(h1, h3, _, _, 0) => {\n                self.cuts_hit.insert(*oid);\n                Some((Some(h1), Some(h3)))\n            }\n            _ => None,\n        }",
        "        match self.lookup(oid)? {\n            Fact::Plain(h1, h3, ..) | Fact::Carrying(h1, h3, ..) | Fact::Named(h1, h3, ..) => Some((Some(h1), Some(h3))),\n            _ => None,\n        }",
        "chain::cache::frontier_lean_conformance::blob_cut_records_cuts_hit_and_persist_stamp_skips_when_needs_replay",
    ),
    (
        "v41_r2_reject_symref_to_or_from_index", "src/hooks/events.rs",
        "        if crate::index::is_index_ref(&u.refname) {\n            if matches!(u.target, RefTarget::Symbolic(_)) {\n                return Err((BoltError::policy(format!(\"{} must be a direct ref and cannot be symbolic\", crate::index::INDEX_REF)), Vec::new()));\n            }\n            continue;\n        }",
        "        if crate::index::is_index_ref(&u.refname) {\n            continue;\n        }",
        "index_v41_audit_regressions_remote_branch_filters_empty_repo_and_ref_confinement",
    ),
    (
        "v41_r2_hash_object_uses_no_filters", "src/index.rs",
        "        .args([\"hash-object\", \"-w\", \"--no-filters\", \"--\"])",
        "        .args([\"hash-object\", \"-w\", \"--\"])",
        "index_v41_audit_regressions_remote_branch_filters_empty_repo_and_ref_confinement",
    ),
    (
        "index_fetch_into_checked_out_branch", "src/index.rs",
        "        } else if field.strip_prefix(\"branch \") == Some(refname) {",
        "        } else if false && field.strip_prefix(\"branch \") == Some(refname) {",
        "index_fetch_refuses_a_branch_in_use_by_a_worktree",
    ),
    (
        "index_fetch_into_rebased_or_bisected_branch", "src/index.rs",
        "            if named == refname || named == short {",
        "            if false && (named == refname || named == short) {",
        "index_fetch_refuses_a_branch_in_use_by_a_worktree",
    ),
]


def main():
    tmp = tempfile.mkdtemp(prefix="git-bolt-controls-")
    try:
        work = os.path.join(tmp, "repo")
        shutil.copytree(ROOT, work, ignore=shutil.ignore_patterns(".git", "target", "__pycache__"))
        target_dir = os.path.join(tmp, "target")
        env = os.environ.copy()
        env["CARGO_TARGET_DIR"] = target_dir
        env["CARGO_PROFILE_TEST_OPT_LEVEL"] = "0"

        base = subprocess.run(
            ["cargo", "nextest", "run", "--locked", "--no-fail-fast"],
            cwd=work, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace",
        )
        if base.returncode != 0:
            print("FAIL: clean baseline did not pass!", file=sys.stderr)
            print(base.stdout, file=sys.stderr)
            print(base.stderr, file=sys.stderr)
            return 1

        caught = 0
        cases = [(*case, None) for case in CONTROLS] + FRONTIER_CONTROLS
        for name, rel_path, old, new, witness in cases:
            full = os.path.join(work, rel_path)
            with open(full, "r", encoding="utf-8", newline="") as f:
                orig = f.read()
            if orig.count(old) != 1:
                print(f"FAIL: control {name}: pattern appeared {orig.count(old)} times in {rel_path}", file=sys.stderr)
                return 1
            command = ["cargo", "nextest", "run", "--locked"]
            if witness:
                if witness.startswith(("cache::", "evidence::", "index::", "chain::")):
                    command += ["--lib"]
                elif name.startswith(("index_", "v41_is_index_ref", "v41_r2_")):
                    command += ["--test", "index"]
                elif name.startswith(("p7_", "ghsa_")):
                    command += ["--test", "prereg_v3_audit_regressions"]
                elif name.startswith("r2_"):
                    command += ["--test", "prereg_v3_r2_audit_regressions"]
                elif name.startswith("v4_"):
                    command += ["--test", "prereg_v4_audit_regressions"]
                elif name.startswith("own_files_"):
                    command += ["--test", "damaged_notebook"]
                elif name.startswith("hook_post_commit_"):
                    command += ["--test", "audit_hardening"]
                elif name.startswith("v3_") and witness != "detached_v3_observation_replays_a_warm_checkpoint_and_catches_conflict":
                    command += ["--test", "links"]
                else:
                    command += ["--test", "frontier"]
                command += ["-E", f"test(={witness})"]
            with open(full, "w", encoding="utf-8", newline="") as f:
                f.write(orig.replace(old, new, 1))
            try:
                res = subprocess.run(command, cwd=work, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace")
            finally:
                with open(full, "w", encoding="utf-8", newline="") as f:
                    f.write(orig)

            if res.returncode == 0:
                print(f"FAIL: planted fault {name} was NOT caught!", file=sys.stderr)
                return 1
            if res.returncode != 100 or "failed" not in (res.stdout + res.stderr):
                print(f"FAIL: planted fault {name} exited {res.returncode} (expected 100):\n{res.stdout}\n{res.stderr}", file=sys.stderr)
                return 1
            if witness and f"test {witness} ... FAILED" not in res.stdout + res.stderr:
                print(f"FAIL: control {name}: expected failure of {witness}:\n{res.stdout}\n{res.stderr}", file=sys.stderr)
                return 1
            if name == "ignore_git_dir_in_ref_tx":
                exe_name = "git-bolt.exe" if os.name == "nt" else "git-bolt"
                mut_bin = os.path.join(target_dir, "debug", exe_name)
                if not os.path.isfile(mut_bin):
                    print(f"FAIL: mutated binary missing at {mut_bin}", file=sys.stderr)
                    return 1
                smoke = subprocess.run([sys.executable, os.path.join(work, "tools", "smoke_user_env.py"), "--bin", mut_bin], cwd=work, env=env, capture_output=True, text=True)
                smoke_out = smoke.stdout + smoke.stderr
                if smoke.returncode == 0:
                    print("FAIL: clean-$HOME smoke suite did NOT catch planted fault ignore_git_dir_in_ref_tx!", file=sys.stderr)
                    return 1
                if "[1/11] global enable + SHA-1 commits: OK" not in smoke_out or "reference-transaction hook" not in smoke_out or "clone-from-non-repo" not in smoke_out:
                    print(f"FAIL: smoke suite failed for an unrelated reason on ignore_git_dir_in_ref_tx:\n{smoke_out}", file=sys.stderr)
                    return 1
            caught += 1
            print(f"  CAUGHT ({caught}/{len(cases)}): {name}", flush=True)

        print(f"PASS: all {caught}/{len(cases)} planted faults caught.")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
