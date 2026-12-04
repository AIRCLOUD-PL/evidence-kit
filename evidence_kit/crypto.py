"""Cryptographic inventory of a repository (spec 002).

Finds names of asymmetric algorithms in code and configuration: classical ones that a
cryptographically relevant quantum computer breaks (RSA, ECC, finite-field DH, DSA,
Curve25519/448) and post-quantum or hybrid ones (ML-KEM, ML-DSA, SLH-DSA, ...).
Reads text only and records algorithm, file and line, never the matched text.
Standard library only.

evidence-kit:crypto-ignore-file (this module defines the patterns it searches for)
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

SCHEMA = "evidence-kit/crypto-inventory/v1"
IGNORE_MARKER = "evidence-kit:crypto-ignore-file"
VULNERABLE = "quantum-vulnerable"
RESISTANT = "quantum-resistant"

MAX_FILES = 10_000
MAX_BYTES = 1_000_000
MAX_LOCATIONS = 10

# (id, family, category, pattern). Word boundaries keep hybrid names such as X25519MLKEM768
# or mlkem768x25519 out of the classical families; the lookbehind keeps ML-DSA out of DSA.
PATTERNS: tuple[tuple[str, str, str, str], ...] = (
    ("RSA", "RSA", VULNERABLE, r"\b(?:RSA|rsa)\b|\bRSA_\w+|\b(?:RS|PS)(?:256|384|512)\b|\brsaEncryption\b"),
    (
        "ECC",
        "ECDSA / ECDH, NIST, secp and Brainpool curves",
        VULNERABLE,
        r"\b(?:ECDSA|ecdsa|ECDHE?|ecdhe?|ECIES|ecies)\b|\bES(?:256K?|384|512)\b|\bsecp\d{3}[rk]1\b"
        r"|\bprime256v1\b|\bnistp(?:256|384|521)\b|\bP-(?:256|384|521)\b|\bbrainpoolP\d+[rt]1\b",
    ),
    (
        "Curve25519/448",
        "Ed25519, Ed448, X25519, X448",
        VULNERABLE,
        r"\b(?:Ed25519|ed25519|Ed448|ed448|EdDSA|eddsa|X25519|x25519|X448|x448|[Cc]urve25519)\b",
    ),
    (
        "DH",
        "Finite-field Diffie-Hellman",
        VULNERABLE,
        r"\b[Dd]iffie[- ]?[Hh]ellman\b|\bDHE\b|\bffdhe\d+\b|\bdh\.generate_parameters\b|\bDH_generate\w*",
    ),
    ("DSA", "DSA", VULNERABLE, r"(?<![-\w])(?:DSA|dsa)\b|\bssh-dss\b"),
    (
        "ML-KEM",
        "ML-KEM (FIPS 203, Kyber), incl. hybrids",
        RESISTANT,
        r"(?i)\bml[-_]?kem(?:[-_]?(?:512|768|1024))?\b|mlkem\d+|\bkyber(?:[-_]?(?:512|768|1024))?\b|x25519kyber768",
    ),
    (
        "ML-DSA",
        "ML-DSA (FIPS 204, Dilithium)",
        RESISTANT,
        r"(?i)\bml[-_]?dsa(?:[-_]?(?:44|65|87))?\b|\bdilithium[2-5]?\b",
    ),
    ("SLH-DSA", "SLH-DSA (FIPS 205, SPHINCS+)", RESISTANT, r"(?i)\bslh[-_]?dsa\b|\bsphincs"),
    ("FN-DSA", "FN-DSA (Falcon)", RESISTANT, r"(?i)\bfn[-_]?dsa\b|\bfalcon[-_]?(?:512|1024)\b"),
    ("sntrup761", "Streamlined NTRU Prime (SSH hybrid)", RESISTANT, r"\bsntrup761"),
    (
        "Other PQC KEM",
        "HQC, FrodoKEM, Classic McEliece",
        RESISTANT,
        r"(?i)\bfrodokem|\bhqc[-_]?(?:128|192|256)\b|\bclassic[-_]?mceliece",
    ),
    (
        "liboqs",
        "Open Quantum Safe (liboqs, oqs-provider)",
        RESISTANT,
        r"(?i)\bliboqs\b|\boqs[-_]?provider\b|\bimport oqs\b",
    ),
)
COMPILED = tuple((i, f, c, re.compile(p)) for i, f, c, p in PATTERNS)

CODE_EXT = frozenset(
    ".py .pyi .js .mjs .cjs .ts .tsx .jsx .go .java .kt .kts .scala .groovy .gradle .cs .fs .vb .rb .php "
    ".rs .c .h .cc .cpp .hpp .m .mm .swift .dart .lua .pl .pm .ex .exs .erl .clj .sh .bash .zsh .ps1 .psm1 "
    ".sql .tf .tfvars .hcl .bicep .nix .rego .yaml .yml .json .toml .ini .cfg .conf .cnf .properties .xml "
    ".env .j2 .tpl .pub".split()
)
CODE_NAMES = frozenset(
    ("Dockerfile", "Containerfile", "Makefile", "Caddyfile", "Jenkinsfile", "Vagrantfile", "sshd_config", "ssh_config")
)
LOCK_FILES = frozenset(
    (
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "poetry.lock",
        "Pipfile.lock",
        "uv.lock",
        "Cargo.lock",
        "go.sum",
        "composer.lock",
        "Gemfile.lock",
        "packages.lock.json",
    )
)
# Documentation, tests and samples describe algorithms; they do not run them.
SKIP_DIRS_EXTRA = frozenset(
    ("tests", "test", "__tests__", "testdata", "fixtures", "examples", "templates", "docs", "doc", "specs", ".specify")
)


def _wanted(name: str) -> bool:
    if name in LOCK_FILES or name.endswith((".min.js", ".map")):
        return False
    if name in CODE_NAMES or name.startswith(("Dockerfile.", "Containerfile.")):
        return True
    return Path(name).suffix.lower() in CODE_EXT


def _text(path: str) -> str | None:
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_BYTES + 1)
    except OSError:
        return None
    if b"\0" in raw[:8192]:
        return None
    return raw.decode("utf-8", errors="replace")


def inventory(root: Path, skip_dirs: frozenset[str] | set[str] = frozenset()) -> dict[str, Any]:
    """Scan ``root`` and return the inventory. Symlinks are never followed or read."""
    rroot = Path(root).resolve()
    skip = set(skip_dirs) | SKIP_DIRS_EXTRA
    found: dict[str, dict[str, Any]] = {}
    scanned = skipped_large = 0
    truncated = False
    ignored: list[str] = []
    for dirpath, dirnames, filenames in os.walk(rroot):
        dirnames[:] = sorted(d for d in dirnames if d not in skip and not os.path.islink(os.path.join(dirpath, d)))
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            if not _wanted(name) or os.path.islink(full) or not os.path.isfile(full):
                continue
            if os.path.getsize(full) > MAX_BYTES:
                skipped_large += 1
                continue
            if scanned >= MAX_FILES:
                truncated = True
                break
            text = _text(full)
            if text is None:
                continue
            scanned += 1
            rel = Path(full).relative_to(rroot).as_posix()
            if IGNORE_MARKER in text[:4096]:
                ignored.append(rel)
                continue
            for lineno, line in enumerate(text.splitlines(), 1):
                for aid, family, category, rx in COMPILED:
                    if rx.search(line):
                        a = found.setdefault(
                            aid,
                            {
                                "id": aid,
                                "family": family,
                                "category": category,
                                "lines": 0,
                                "files": set(),
                                "locations": [],
                            },
                        )
                        a["lines"] += 1
                        a["files"].add(rel)
                        if len(a["locations"]) < MAX_LOCATIONS:
                            a["locations"].append({"file": rel, "line": lineno})
        if truncated:
            break
    order = {aid: i for i, (aid, *_rest) in enumerate(PATTERNS)}
    algorithms = [{**a, "files": len(a["files"])} for a in sorted(found.values(), key=lambda x: order[x["id"]])]
    return {
        "schema": SCHEMA,
        "scanned_files": scanned,
        "skipped_large": skipped_large,
        "truncated": truncated,
        "ignored_files": ignored,
        "limits": {"max_files": MAX_FILES, "max_bytes": MAX_BYTES, "max_locations": MAX_LOCATIONS},
        "algorithms": algorithms,
    }
