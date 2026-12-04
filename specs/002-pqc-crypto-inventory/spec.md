# Feature Specification: cryptographic inventory for PQC migration (EK-CRYPTO, v0.2)

**Feature Branch**: `002-pqc-crypto-inventory`
**Created**: 2026-12-04
**Status**: Implemented (v0.2.0)
**Input**: The national post-quantum cryptography migration plan (recommendation of the Minister
of Digital Affairs DC.WAC.5555.21.2026 of 3.12.2026, issued under art. 67a of the KSC act) asks
entities to inventory cryptography, map dependencies and analyse quantum risk by 31.12.2027, and
to finish a hybrid period by 30.06.2030. Give users a first, automated piece of that inventory
from the code and configuration they already scan with evidence-kit.

FR numbering continues from spec 001 (FR-001 to FR-018), so `V###` checks stay unique in `tests/`.

## User Scenarios & Testing

### User Story 1 - Where do we still use quantum-vulnerable cryptography? (P1)
A maintainer runs the evidence workflow. The report lists every asymmetric algorithm family
named in code and configuration, split into quantum-vulnerable and post-quantum / hybrid, with
counts and example locations, and says what the PQC plan expects by when.

**Acceptance Scenarios**:
1. **Given** code that uses RSA and a TLS config with X25519MLKEM768, **When** the workflow runs,
   **Then** EK-CRYPTO is `warn` and lists RSA as quantum-vulnerable and ML-KEM as post-quantum.
2. **Given** no asymmetric algorithm named, **Then** EK-CRYPTO is `pass`.
3. **Given** a run after 30.06.2030 with only quantum-vulnerable algorithms, **Then** `fail`.

### User Story 2 - Never a silent pass (P1)
A file opted out with `evidence-kit:crypto-ignore-file`, a truncated scan or a missing
inventory never produces `pass`.

### Edge Cases
- Hybrid names (X25519MLKEM768, mlkem768x25519-sha256) count as post-quantum, not as classical.
- ML-DSA must not be counted as DSA.
- Symlinks in the scanned repository point outside it: never followed.
- The scanner's own pattern module names every algorithm: it carries the opt-out marker and is
  therefore listed in the report of the kit's self-check.

## Requirements

- **FR-019**: The collector MUST add a `crypto` section (`evidence-kit/crypto-inventory/v1`) to
  `repo-checks.json`, with per-family `id`, `family`, `category` (quantum-vulnerable /
  quantum-resistant), line count, file count and up to 10 `file:line` locations. Families:
  RSA, ECC, Curve25519/448, DH, DSA; ML-KEM (incl. hybrids), ML-DSA, SLH-DSA, FN-DSA, sntrup761,
  other PQC KEMs, liboqs.
- **FR-020**: The matched line content MUST NOT be stored or rendered (only file and line number).
- **FR-021**: Scope MUST be code and configuration only: skip docs, tests, fixtures, examples,
  templates, specs, lock files, minified/map files, binaries, files over 1 MB, symlinked files
  and directories, and the collector's `SKIP_DIRS`; stop after 10 000 files and mark `truncated`.
  Code from the scanned repository is never executed (FR-017 holds).
- **FR-022**: A file MAY opt out with `evidence-kit:crypto-ignore-file` in its first 4 KB; every
  such file MUST be listed in `ignored_files` and the control MUST be at least `warn` (FR-018).
- **FR-023**: Control EK-CRYPTO (check `crypto_inventory`) MUST evaluate: no repo data →
  `not-run`; no `crypto` section → `not-run`; nothing scanned → `unknown`; nothing vulnerable →
  `pass`; vulnerable → `warn`; vulnerable, no post-quantum mechanism and `collected_at` after
  `classical_only_until` (default 2030-06-30) → `fail`; truncated or ignored files → at least
  `warn`. Results MUST cite the recommendation DC.WAC.5555.21.2026 in EN and PL.
- **FR-024**: The mapping MUST contain EK-CRYPTO (`auto`) with `supporting` references to KSC
  art. 8 ust. 1 pkt 1, pkt 2 lit. k and m, pkt 5 lit. a and CRA Annex I Part I(2)(e), a source
  `pqc_pl` with the gov.pl URL of the plan, and M-CRYPTO MUST name EK-CRYPTO and the evidence a
  human attaches (TLS/SSH/VPN, certificates, KMS/HSM, migration plan with deadlines).
- **FR-025**: Both reports MUST show the inventory as a table (algorithm, category, lines, files,
  examples) with category labels in the report language.
- **FR-026**: README (EN and PL) MUST document EK-CRYPTO, the PQC deadlines (31.12.2027,
  31.03.2028, 30.06.2030), the opt-out marker and what the control does not cover.

## Out of scope
Runtime TLS/SSH probing, certificate and key-store inventory, HSM/KMS, binaries and container
images, vendor appliances: these stay in the manual control M-CRYPTO. The list of mechanisms
will be aligned with the ministry's register once it is published (planned 1.03.2027).

## Assumptions
Algorithm names in code and configuration are a useful first signal, not proof of use: a name
can appear in dead code, and a library can use RSA without naming it. The report says so.
