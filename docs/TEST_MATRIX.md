# Test matrix

What is tested, and where. Each edge case from [ANALYSIS.md §4](ANALYSIS.md#4-edge-cases-and-risks) and each test level
from [DESIGN.md §10](DESIGN.md#10-test-strategy) is listed with the tests that cover it, or as a gap.
Gaps are also listed in [DESIGN.md §12](DESIGN.md#12-future-work-and-known-limitations) ("Known test gaps").

**Status**

| Status | Meaning |
|---|---|
| ✅ Automated | Checked by a test in the default run (`pytest`). |
| ⚠️ Partial | Some of it is checked; the part that isn't is named. |
| 🧪 Perf only | Checked only by `pytest -m perf`, which is not part of the default run. |
| 👤 Manual | Checked by the author's manual exploratory testing, not by an automated test. |
| ❌ Not covered | No test. Listed as a known gap. |
| — Out of scope | No feature to test (DESIGN §12). |

Test paths are relative to `tests/`. A `[n]` after a name is the number of parametrised cases.

## 1. ANALYSIS §4 edge cases

### 4.1 Parsing edge cases

| Edge case | Status | Tests |
|---|---|---|
| Spaces in the request target (lines 14, 16) | ✅ | `unit/test_clf.py::test_spaces_and_quotes_in_target`, `::test_golden_fields_of_every_sample_line` |
| Unescaped `"` inside the request | ✅ | `unit/test_clf.py::test_spaces_and_quotes_in_target` (`/a"b`) |
| Escaped `\"` inside the request | 👤 Manual | — |
| `-` as the byte count | ✅ | `unit/test_clf.py::test_dash_size_missing_protocol_ipv6_and_authuser` |
| Empty request `"-"` | ✅ | `unit/test_clf.py::test_empty_request` |
| Request without a protocol (HTTP/0.9) | ✅ | `unit/test_clf.py::test_dash_size_missing_protocol_ipv6_and_authuser` |
| Non-standard methods | 👤 Manual | — |
| IPv6 host (web) | ✅ | `unit/test_clf.py::test_dash_size_missing_protocol_ipv6_and_authuser` |
| Combined format (referrer, user agent) | — Out of scope | Not parsed (DESIGN §12). |
| Every line of the sample, field by field | ✅ | `unit/test_clf.py::test_golden_fields_of_every_sample_line` [32], `::test_golden_table_covers_every_sample_line`; auth.log: `unit/test_syslog_auth.py::test_all_sample_lines_parse_with_expected_kinds` (event kind per line only, see §2) |
| Day padding (`Jul  3` / `Jul 13`) | ✅ | `unit/test_syslog_auth.py::test_invalid_user_and_two_digit_day` |
| No year in syslog | ✅ | `unit/test_timeutil.py::test_resolve_year_precedence`, `integration/test_acceptance.py::test_auth_alone_uses_current_year_with_warning`, `::test_year_option_overrides`, `::test_diagnostics` |
| Year rollover Dec 31 → Jan 1 | ✅ | `unit/test_timeutil.py::test_rollover_december_to_january`, `::test_future_date_uses_previous_year_only_when_inferred` |
| No timezone in syslog | ✅ | `unit/test_timeutil.py::test_configured_timezone_is_converted_to_utc`, `::test_parse_timezone` [3], `integration/test_acceptance.py::test_timezone_shift_breaks_correlation_visibly` |
| DST transitions (ambiguous / non-existent local times) | ❌ | `Europe/Warsaw` is checked in July only. |
| RFC 5424 / ISO 8601 syslog timestamps | — Out of scope | DESIGN §12. Such lines are malformed for the BSD parser. |
| IPv6 in sshd lines | ✅ | `unit/test_syslog_auth.py::test_publickey_with_key_suffix_and_ipv6` |
| sshd `Failed publickey`, `Connection closed`, `Server listening`; PAM session; CRON | ✅ | `unit/test_syslog_auth.py::test_unrecognised_messages_are_other_not_malformed` [6] (parser); `integration/test_pipeline_counts.py::test_unrecognised_auth_messages_are_counted_and_reported_once` (counted + UNRECOGNISED-MESSAGE) |
| sshd `Invalid user X from`, `message repeated N times`, `Disconnected from`, `maximum authentication attempts exceeded` | ❌ | Expected to be unrecognised messages; not checked. |
| sudo `incorrect password attempts` | ✅ | `unit/test_syslog_auth.py::test_unrecognised_messages_are_other_not_malformed` (as unrecognised) |
| sudo `NOT in sudoers` | ❌ | — |
| Log injection: username faking the source IP | ✅ | `unit/test_syslog_auth.py::test_username_injection_cannot_fake_source_ip` |
| Log injection: fake `" 200 123` in the request target | ✅ | `unit/test_clf.py::test_injected_fake_status_in_path_does_not_win` |
| Messages show log text as logged (escaped quotes, backslashes, percent-encoding), so it can be searched in the log | ✅ (bug B-04) | `unit/test_raw_text.py::test_sqli_message_contains_the_target_exactly_as_in_the_log_line`, `::test_messages_show_the_path_as_logged_not_decoded` [6], `::test_usernames_are_shown_as_logged`, `::test_parse_error_reasons_quote_the_token_as_logged` [2] |
| Log injection: terminal escape sequences or bidi controls in log text | ✅ | `unit/test_raw_text.py::test_json_keeps_the_raw_text_and_text_output_escapes_control_characters`, `::test_bidi_controls_are_escaped_in_text_output` |
| Truncated / malformed lines | ✅ | `unit/test_clf.py::test_malformed_lines` [7], `unit/test_syslog_auth.py::test_malformed` [6], `unit/test_detect_and_inputs.py::test_parsers_never_raise` [2] (hypothesis), `integration/test_acceptance.py::test_diagnostics` (`webserver.log:26`) |
| More than 100 malformed lines in one input (report cap) | ✅ | `integration/test_pipeline_counts.py::test_malformed_reports_are_capped_but_all_are_counted` [3] (exactly at the cap, cap + 1, cap + 50) |
| Partial last line while tailing | ⚠️ Partial | `unit/test_detect_and_inputs.py::test_iter_lines_numbers_crlf_invalid_utf8_and_long_lines` (a last line without a newline in a finished file). A line still being written is not tested. |
| CRLF line endings, non-UTF-8 bytes | ✅ | `unit/test_detect_and_inputs.py::test_iter_lines_numbers_crlf_invalid_utf8_and_long_lines` |
| Very long lines | ✅ | `unit/test_detect_and_inputs.py::test_iter_lines_…`, `::test_line_exactly_at_limit_is_kept`; 🧪 `perf/test_perf.py::test_adversarial_lines_do_not_blow_up` |
| Empty / whitespace-only lines | ✅ | `integration/test_pipeline_counts.py::test_blank_lines_are_counted_not_malformed_and_keep_line_numbers`, `unit/test_detect_and_inputs.py::test_file_head_skips_blank_lines` |
| Empty file | ✅ | `e2e/test_cli.py::test_empty_file_is_a_warning`, `unit/test_detect_and_inputs.py::test_unknown_and_empty` |
| Missing path | ✅ | `e2e/test_cli.py::test_missing_file_is_error_but_other_files_are_processed`, `unit/test_detect_and_inputs.py::test_file_source_errors` |
| Directory as input | ⚠️ Partial | `unit/test_detect_and_inputs.py::test_file_source_errors` (input layer only, not a full run) |
| Unreadable file (permissions) | ❌ | — |
| Rotated or `.gz` files | — Out of scope | DESIGN §12. |
| Both formats in one file (web + auth concatenated, also on stdin) | ✅ (bug B-03) | `integration/test_mixed_format.py::test_web_then_auth_in_one_file_gives_one_mixed_format_warning`, `::test_auth_then_web_names_the_other_format`, `::test_mixed_stdin_is_reported_too`, `::test_plain_garbage_is_not_mixed_format`, `::test_overlong_line_is_malformed_but_not_mixed_format`. The lines of the other format are reported, not analysed (DESIGN §12, I-17). |
| Unknown format | ✅ | `e2e/test_cli.py::test_unknown_format_is_error_for_that_file_only`, `unit/test_detect_and_inputs.py::test_unknown_and_empty`, `::test_detection_tolerates_a_few_malformed_lines` |
| Same file given twice, under any name (same path, `./`, `..`, absolute, symlink, hard link, letter case) | ✅ (bugs B-01, B-02: skipped count in the summary) | `integration/test_duplicate_inputs.py::test_same_file_twice_gives_the_same_result_as_once` [5], `::test_warning_names_the_input_that_was_processed`, `::test_symlink_to_the_same_file_is_a_duplicate`, `::test_hard_link_to_the_same_file_is_a_duplicate`, `::test_different_letter_case_on_a_case_insensitive_file_system_is_a_duplicate` (skipped on a case-sensitive file system, e.g. Linux CI), `::test_missing_file_twice_is_one_error_and_one_duplicate`, `::test_file_system_without_inode_numbers_falls_back_to_the_real_path`, `e2e/test_cli.py::test_same_file_twice_is_processed_once_b01` |
| Overlapping content in different files (rotated or copied logs) | ✅ (documented limitation) | `integration/test_duplicate_inputs.py::test_copy_of_a_file_is_counted_once` (`xfail(strict=True)`, DESIGN §12) |
| Many events in the same second | ⚠️ Partial | `unit/test_correlate_monitor_report.py::test_same_second_different_ips_stay_separate` (separate incidents). Stable ordering is not tested. |
| Late or out-of-order lines across files | ✅ | `unit/test_rules.py::test_window_is_inclusive_and_relative_to_newest_per_key` (late counter), `integration/test_acceptance.py::test_order_independent_incidents` |
| Exact window boundaries | ✅ | `unit/test_rules.py::test_threshold_boundaries` [6], `::test_brute_success_window_boundaries` [2], `unit/test_correlate_monitor_report.py::test_gap_exactly_at_window_stays_in_one_incident` |
| Timestamps going backwards | ⚠️ Partial | `unit/test_correlate_monitor_report.py::test_monitor_gap_backwards_and_session`. The TIME-BACKWARDS total at the end of an input is not tested. |
| Identical repeated lines are not deduplicated | 👤 Manual | — |

### 4.2 False-positive risks

| Risk | Status | Tests |
|---|---|---|
| Apostrophes (`O'Brien`) | ✅ | `unit/test_rules.py::test_sqli_negative` [5], `integration/test_acceptance.py::test_no_false_positives_on_benign_lines` |
| "union select" as a search term | ✅ (documented FP) | `unit/test_rules.py::test_sqli_known_false_positive_search_about_sql` (`xfail(strict=True)`) |
| Mistyped passwords | ✅ | `unit/test_rules.py::test_threshold_boundaries` (N − 1), `::test_web_brute_success_needs_min_failures`, `::test_brute_success_window_boundaries` (N − 1) |
| NAT, proxies, load balancers | — Out of scope | No feature (DESIGN §12, trusted proxies). |
| Authorised scanners, health checks | ✅ | `unit/test_rules.py::test_ip_allowlist_suppresses_findings_and_counts_events`, `unit/test_config.py::test_valid_allowlists` |
| Expected automation (`deploy` with sudo) | ✅ | `unit/test_rules.py::test_sudo_allowlist_exact_user_and_command`, `::test_sudo_watchlist_negative` [4] |
| Legitimate 429 bursts | ✅ | `unit/test_rules.py::test_severity_depends_on_status` [7] (WEB-RATE-LIMITED is Low) |
| 404s from broken links | ✅ | `unit/test_rules.py::test_scan_counts_distinct_paths_only` |
| Page load fetching many assets (WEB-RATE) | ✅ | `unit/test_rules.py::test_rate_never_combines_different_paths`, `::test_rate_excluded_path` |
| Log gap from a planned restart must not suppress or lower findings | ❌ | The tool has no logic that lowers severity; no test guards that. |

### 4.3 False-negative risks

| Risk | Status | Tests |
|---|---|---|
| Thresholds too strict; configurable | ✅ | `unit/test_rules.py::test_threshold_uses_configured_value_not_default`, `integration/test_acceptance.py::test_custom_config_changes_results`, `::test_rules_that_intentionally_do_not_fire` |
| Slow attacks across windows | ✅ (documents the miss) | `unit/test_rules.py::test_web_brute_success_failures_outside_window_do_not_count`, `::test_threshold_boundaries` (window + 1 s) |
| Distributed attacks (many IPs) | — Out of scope | No rule (DESIGN §12). |
| Encoded / obfuscated payloads | ✅ | `unit/test_rules.py::test_sqli_positive` [9], `::test_traversal_positive` [5], `unit/test_clf.py::test_split_request_and_decoding` |
| Evading WEB-RATE by rotating HTTP methods | ✅ (bug B-05) | `unit/test_rules.py::test_rate_counts_per_path_regardless_of_method`, `::test_rate_with_one_method_names_it` |
| POST bodies not logged | — Not testable | The data isn't in the log. |
| 200 vs 4xx meaning | ✅ | `unit/test_rules.py::test_severity_depends_on_status` [7] |
| Malformed lines dropped silently | ✅ | `integration/test_acceptance.py::test_diagnostics`, `integration/test_pipeline_counts.py::test_malformed_reports_are_capped_but_all_are_counted` [3], `e2e/test_cli.py::test_strict_stops_at_first_malformed_line` |
| Warning when a high ratio of lines is malformed (ANALYSIS D11) | ❌ | Not designed or implemented (DESIGN §12, found as part of B-03). |
| Correlation context suppressing findings | ❌ | Same gap as the planned restart in 4.2. |
| Clock / timezone mismatch between files | ✅ | `integration/test_acceptance.py::test_timezone_shift_breaks_correlation_visibly` |
| Web log has no user identity | ✅ | `unit/test_correlate_monitor_report.py::test_user_key_and_ip_key_never_merge` |
| Window state evicted too early | ✅ / 🧪 | `unit/test_rules.py::test_window_key_cap_evicts_least_recently_used`; 🧪 `perf/test_perf.py::test_key_caps_hold_with_many_unique_ips` (asserts the eviction counters and the KEY-EVICTED warning) |
| State lost on restart or rotation | — Out of scope | DESIGN §12. |

### 4.4 Data-quality risks of the sample

| Risk | Status | Tests |
|---|---|---|
| Synthetic artefacts (shared sshd PID, …); rules must not depend on them | ❌ (review only) | No rule uses the PID; checked by code review, not by a test. |
| 25 s of data: not for tuning thresholds | ✅ | `integration/test_acceptance.py::test_rules_that_intentionally_do_not_fire` |
| Volume data has to be generated | 🧪 | `perf/test_perf.py` (all three tests use `tools/gen_logs.py` with a seed) |
| Sample files unchanged | ✅ | `test_fixture_integrity.py::test_sample_log_unchanged` [2] |

## 2. DESIGN §10.1 test levels

| Level | Status | Tests | Not done / changed |
|---|---|---|---|
| **Unit**: parsers, detection, time, config, rules, window, cooldown, allowlist, correlator, severity, reporters | ⚠️ Partial | `unit/` (all files) | Golden tests: field-level for every webserver.log line; auth.log checks only the event kind per line. Exit-code mapping and the text reporter have no unit tests (covered by `integration/` and `e2e/`). |
| **Unit, property-based** (hypothesis) | ✅ | `unit/test_detect_and_inputs.py::test_parsers_never_raise` [2], `::test_clf_roundtrip` | — |
| **Rule boundaries**: N − 1, N, exactly at the window, window + 1 s | ✅ | `unit/test_rules.py::test_threshold_boundaries` [6] (WEB-BRUTE-FORCE, WEB-FORBIDDEN-PROBE, WEB-SCAN, WEB-RATE, SSH-BRUTE-FORCE, SSH-USER-ENUM), `::test_brute_success_window_boundaries` [2] (WEB-BRUTE-SUCCESS, SSH-BRUTE-SUCCESS) | — |
| **Rule boundaries**: interleaved keys, cooldown, new burst after cooldown, for every rule | ⚠️ Partial | `unit/test_rules.py::test_keys_do_not_mix` (WEB-BRUTE-FORCE), `::test_cooldown_suppresses_but_keeps_evidence` and `::test_more_severe_match_is_not_suppressed` (WEB-SQLI), `::test_fires_again_after_cooldown` (WEB-SENSITIVE-PATH) | Interleaved keys for one threshold rule only; cooldown only for single-event rules, not for any threshold rule. |
| **Signature corpus** with evasions and `xfail` | ✅ | `unit/test_rules.py::test_sqli_*`, `::test_traversal_*`, `::test_sensitive_path_prefix_at_segment_boundary` [5], `::test_sudo_watchlist_*` | — |
| **Integration**: §11 exact, order independence, year, `--year`, custom TOML | ✅ | `integration/test_acceptance.py` (12 tests), `integration/test_pipeline_counts.py` (malformed cap, unrecognised and blank counting), `integration/test_duplicate_inputs.py` (B-01, B-02), `integration/test_mixed_format.py` (B-03) | — |
| **E2E CLI**: exit codes, `--strict`, stdin without format, JSON Lines, streaming, signals | ✅ | `e2e/test_cli.py` (19 tests) | The signal tests are POSIX-only and have not run on Linux yet. |
| **Performance** | ⚠️ Partial / 🧪 | `perf/test_perf.py` (3 tests) | 125k / 500k lines instead of 1M / 5M; 200k unique IPs instead of 500k (the eviction counter is asserted); no regression guard against the README baseline (I-13). |
| **Fixture integrity** | ✅ | `test_fixture_integrity.py::test_sample_log_unchanged` [2] | — |

**§10.2 CI.** ruff, mypy and pytest with a 90% branch-coverage gate (`fail_under` in `pyproject.toml`, including the
e2e subprocesses; history in I-09). The perf job runs on demand and weekly but does not upload its results as an
artefact. The workflow has not run on GitHub yet.

**§10.3 Traceability.** `test_traceability.py` is not implemented (I-13); this file is maintained by hand.

## 3. Code not exercised by the default run

Branch coverage of the default run (`pytest --cov`): **96.9%** (gate 90%). Uncovered code in the modules that
handle input, output and errors:

| Location | What it does | Why it isn't covered |
|---|---|---|
| `pipeline.py:140–141` | Rejects stdin without a format inside the pipeline. | Defensive: the CLI rejects it first (`e2e/test_cli.py::test_usage_errors_exit_2`). |
| `pipeline.py:205` | Prints year warnings (e.g. YEAR-CONFLICT) in a run. | Only unit-tested in `unit/test_timeutil.py::test_resolve_year_precedence`. |
| `pipeline.py:215` | KEY-EVICTED / LATE-EVENTS warning at the end of a run. | 🧪 Perf only (`perf/test_perf.py::test_key_caps_hold_with_many_unique_ips`). |
| `pipeline.py:304` | A read error after format detection succeeded. | ❌ Not covered. |
| `pipeline.py:337` | TIME-BACKWARDS total at the end of an input. | ❌ Not covered. |
| `cli.py:51` | `--year` out of range. | ❌ Not covered. |
| `cli.py:91–95` | Internal-error handler and `--debug` re-raise. | ❌ Not covered. |
| `report/__init__.py:181` | Text-output line for findings dropped by `max_findings_per_incident`. | The cap is tested (`unit/test_correlate_monitor_report.py::test_caps_are_counted`); this line of text isn't. |
