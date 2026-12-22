# REPORT — bittensor-ash-fix1-20261221

- job_id: J-9a78cad36672907e
- chain_id: bittensor-hackathon-20261221
- step_code: ash-fix1
- subject_id: bittensor-ash-fix1-20261221
- builder: ash
- auditor_next: ivy-worker (Tier-2 reaudit, on ready, pinned to actual tar)
- predecessor_audit: J-24b1d9181eaf945d gaps, five codes below
- pinned_input_tar: bittensor-ash-build-20261221-combined.tar.gz bytes 10528 sha256 3db3c38abaf80aa68e4d449e9a28248124835697d0f85aefeb9472b103d0dde8 (verified in evidence_input)
- input_tuples_verified: packet/package/playbook/evidence_input bytes+sha256 all match job row; minted locators never printed
- playbook: fleet-build sha256 d928eccfc5afa35eb2e69682d6ecf85db0602073216cc98e8a90fdda7ed4f268 (read in full, pin matches)
- execution_host: azure-d4 (vm-burst-d4as, host key SHA256:aXlkiFvfChP+ZqxW6BelBOIQ6sLoDBLTXmJHUBWSIpY verified); slot_class light
- staging: azure-d4 /srv/fleet-staging/bittensor-hackathon-20261221/bittensor-ash-fix1-20261221-combined.tar.gz (write-once, sha256 read-back after stage; exact bytes+sha256 in FleetQ completion handoff)
- r2_mirror: coordinator hash-matched second copy (dual_copy_required, second_copy_by muse-hand)
- hosted_ci: coded exception hosted_ci_unavailable_publication_gated (suite_workflow free-heavy-suite.yml needs repo publication, a Jin gate; identical unittest suite run on azure-d4 instead, 25/25)
- no_submit: true (submission, registration, repo publication, posting, account use, KYC, wallet outside this job; Jin gates 2027-01-06, close 2027-01-12T15:59:00Z)
- room_posts: 0

## Root cause

The build's SP003/SP004 evidence was substring search over function
source text, so keywords inside string literals, comments or
docstrings counted as bounds/normalization; SP005 checked only that
a `timeout=` keyword existed, not its value; SP006 matched only
plain assignments of a single long string literal; and the CLI
treated zero scanned files as a clean pass and let non-UTF8 input
raise an uncaught decode error (traceback, exit 1). Fix1 replaces
all four mechanisms with AST-structure evidence and coded errors.

## Fixes (five Ivy codes)

1. empty_directory_vacuous_pass: a scan target with zero Python
   files (empty dir, non-Python-only dir, non-Python file) is coded
   error `no_python_files`, verdict error, exit 2; nonexistent
   target is `not_found`, exit 2. Documented in README.
2. non_utf8_input_traceback_exit1: non-UTF8/binary `.py` input is
   coded error `non_utf8_input`, unreadable file `unreadable_file`,
   syntax/null-byte parse failure `syntax_error`; all exit 2,
   verdict error, no traceback, never exit 1 findings.
3. sp003_sp004_keyword_in_string_bypass: bounds evidence is AST
   only — clamp/clip/sigmoid/tanh call, nested min+max calls, or
   comparison guards/asserts on the returned value, resolved
   through assignments; normalization evidence is a
   normalize/softmax call or divide-by-sum applied to the actual
   `set_weights` weights value, resolved through assignments,
   comprehensions, append loops and augmented division. Keywords
   in strings/comments/docstrings and unrelated bounded/normalized
   locals no longer count; genuine bounds/normalization still pass.
4. sp005_timeout_none_or_zero_accepted: dendrite `timeout=` must
   resolve to a positive finite number (literal, arithmetic, or
   module/class/self constant assigned before the call); missing,
   None, 0, negative, bool, string, inf/nan and unresolvable names
   all yield SP005.
5. sp006_annotated_or_concat_assignment_bypass: hardcoded
   key-material detection covers annotated, augmented (cumulative),
   concatenated and f-string assembly, tuple/list/dict values,
   tuple unpacking, class attributes, `self.` attributes, call
   keywords, parameter defaults and walrus assignments for
   key-like names; labelled fake/placeholder/example strings and
   env-var lookups stay unflagged. The seeded SP006 fixture value
   was relabelled from a fake-labelled string (now correctly
   exempt) to an unlabelled seeded value so it still yields
   exactly SP006.

Preserved: six seeded fixtures exactly-one-code, clean fixture
exit 0, deterministic hash-bound JSON (schema
subnet-preflight-report/v1, per-file sha256 + report_hash), Action
wrapper contract, exit codes 0/1/2, demo/pitch accuracy (README,
PITCH and version 1.0.1 updated). Synthetic fixtures only.

## Diff summary vs pinned tar

Changed: subnet_preflight.py (AST evidence engine, coded input
errors), tests/test_subnet_preflight.py (+16 named regression
tests for the five codes and neighbouring variants), README.md
(rule/error-code tables), PITCH.md (accuracy), pyproject.toml
(version 1.0.1), fixtures/violations/sp006-hardcoded-key-material/
subnet.py (seeded value relabel, see fix 5), REPORT.md,
MANIFEST.json, SHA256SUMS (regenerated). No files added or removed.

## Acceptance (8/8)

1. Empty/non-Python/missing scan targets coded error exit 2 — PASS (test_empty_directory_exit2_no_python_files, test_non_python_only_directory_exit2, test_missing_path_coded_not_found)
2. Non-UTF8/unreadable/syntax inputs coded error exit 2, no traceback — PASS (test_non_utf8_binary_py_exit2_coded_no_traceback, test_unreadable_file_exit2_coded, test_syntax_error_coded, test_null_byte_py_exit2_syntax_error)
3. SP003/SP004 string/comment/docstring keyword bypass closed, genuine AST bounds/normalization pass — PASS (test_sp003_keywords_in_string_comment_docstring_still_flag, test_sp003_genuine_ast_bounds_pass, test_sp004_keywords_in_string_comment_docstring_still_flag, test_sp004_genuine_ast_normalization_passes)
4. SP005 timeout None/0/negative/bool/string/inf/nan/missing flag, positive literal/constant passes — PASS (test_sp005_invalid_timeouts_flag, test_sp005_positive_timeouts_pass, test_sp005_self_timeout_constant_passes)
5. SP006 annotated/augmented/concat/f-string/container/class-attribute shapes flag, placeholder/env unflagged — PASS (test_sp006_assignment_shapes_flag, test_sp006_placeholder_and_env_lookups_unflagged)
6. Six seeded fixtures exactly-one-code, clean exit 0, deterministic hash-bound JSON, Action contract, exit codes preserved — PASS (test_each_seeded_violation_yields_its_code, test_clean_fixture_passes_exit0, test_report_deterministic_identical_bytes, test_report_hash_binding, test_action_wrapper_runs_same_cli)
7. Adversarial probe table exactly 7 rows, complete evidence_ref per row — PASS (table below)
8. Combined tar staged azure-d4 with sha256 read-back, internal SHA256SUMS/MANIFEST verify, hosted_ci coded exception named — PASS (staging read-back verified before completion; hosted_ci_unavailable_publication_gated above)

## Counts

- checks-passed: 8
- checks-failed: 0
- tests-passed: 25
- tests-total: 25
- test_run: python3 -m unittest discover -s tests on azure-d4 (Python 3.12.3), 25 ran OK; demo.sh clean exit 0, SP003 fixture exit 1, all six violation codes listed

## Adversarial probes (builder_r2)

| probe_id | status | na_code | evidence_ref |
|---|---|---|---|
| locator_not_printed | pass | none | silent in-process mint+download, hashes only in report |
| input_hashes_verified | pass | none | 4 tuples bytes+sha256 match job row |
| no_secrets_in_artifact | pass | none | synthetic fixtures only, seeded SP006 value unlabelled synthetic, placeholder strings exempt by rule |
| deterministic_rerun | pass | none | tests 25/25 azure-d4, identical report bytes |
| staging_readback_hash | pass | none | azure-d4 /srv/fleet-staging sha256 read-back equals local tar |
| no_external_submit | pass | none | no_submit true, room_posts 0, Jin gates named |
| r2_mirror_second_copy | pending | coordinator_mirror | coordinator hash-matched mirror after handoff, second_copy_by muse-hand |
