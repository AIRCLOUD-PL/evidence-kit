# Verification: cryptographic inventory (EK-CRYPTO, v0.2)

Local run: 2026-12-04, macOS, Python from `.venv` (`requirements-dev.txt`, `--require-hashes`).
Automated checks are pytest tests tagged `# V###` in `tests/test_crypto.py`.

| V | FR | Check | How | Result |
|---|---|---|---|---|
| V019 | FR-019 | Families detected in Python, TS, Go, sshd_config, Traefik, nginx; hybrids counted as ML-KEM; collector writes the section | `test_detects_classical_and_post_quantum_families`, `test_hybrid_names_are_not_counted_as_classical`, `test_collector_includes_inventory` | PASS (local) |
| V020 | FR-020 | A secret-looking value on a matching line is absent from the inventory | `test_matched_text_is_never_recorded` | PASS (local) |
| V021 | FR-021 | Docs, tests, lock, node_modules, binary, >1 MB, symlinked file and directory skipped; file limit sets `truncated` | `test_scope_skips_docs_tests_locks_binary_large_and_symlinks`, `test_file_limit_marks_truncated` | PASS (local) |
| V022 | FR-022 | Opt-out file listed, not counted; outcome at least warn | `test_ignore_marker_is_listed`, `test_outcomes[...ignored...]` | PASS (local) |
| V023 | FR-023 | Outcome table (not-run, unknown, pass, warn, fail after the date, hybrid keeps warn, truncated, ignored); recommendation cited EN/PL | `test_outcomes`, `test_missing_repo_checks_is_not_run`, `test_warning_names_the_recommendation` | PASS (local) |
| V024 | FR-024 | Mapping entry, relations, source URL, M-CRYPTO evidence | `test_mapping_entry_and_source`; `validate` | PASS: 23 controls (13 auto), 49 references |
| V025 | FR-025 | EN and PL tables with localized categories and locations | `test_report_shows_inventory_in_both_languages`, `test_sample_outcomes` (EK-CRYPTO = warn) | PASS (local) |
| V026 | FR-026 | README documents control, deadlines and marker | `test_readme_documents_crypto_control` | PASS (local) |

## Results (local)

```
$ pytest
83 passed in 0.64s
$ ruff check . && ruff format --check .
All checks passed! / 15 files already formatted
$ python -P -m evidence_kit validate
mapping ok: 23 controls (13 auto), 49 references
```
