"""Cryptographic inventory and EK-CRYPTO (spec 002, FR-019 to FR-026)."""

import json
import os
from pathlib import Path

import pytest

from evidence_kit import collect as col
from evidence_kit import crypto
from evidence_kit.checks import Evidence, check_crypto_inventory
from evidence_kit.report import build, render

CONTROL = {"id": "EK-CRYPTO", "params": {"classical_only_until": "2030-06-30"}}


def _write(root: Path, rel: str, text: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def _ids(inv):
    return {a["id"]: a for a in inv["algorithms"]}


def test_detects_classical_and_post_quantum_families(tmp_path):  # V019
    _write(tmp_path, "app/keys.py", "from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519\n")
    _write(tmp_path, "app/jwt.ts", 'const alg = "ES256";\nconst other = "RS256";\n')
    _write(
        tmp_path,
        "deploy/sshd_config",
        "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\nHostKeyAlgorithms ssh-ed25519\n",
    )
    _write(tmp_path, "deploy/traefik.yml", "tls:\n  curvePreferences: [X25519MLKEM768, X25519]\n")
    _write(
        tmp_path, "deploy/nginx.conf", "ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256;\nssl_dhparam dhparam.pem; # DHE\n"
    )
    _write(tmp_path, "sign.go", "// ML-DSA-65 signatures\nkey := mldsa65.GenerateKey()\n")
    inv = crypto.inventory(tmp_path)
    got = _ids(inv)
    for aid in ("RSA", "ECC", "Curve25519/448", "DH", "ML-KEM", "ML-DSA"):
        assert aid in got, aid
    assert got["RSA"]["category"] == "quantum-vulnerable"
    assert got["ML-KEM"]["category"] == "quantum-resistant"
    assert got["ML-KEM"]["files"] == 2  # sshd_config and traefik.yml
    assert inv["schema"] == "evidence-kit/crypto-inventory/v1"


def test_hybrid_names_are_not_counted_as_classical(tmp_path):  # V019
    _write(
        tmp_path, "a.yml", "groups: [X25519MLKEM768, SecP256r1MLKEM768]\nkex: mlkem768x25519-sha256\nalg: ML-DSA-87\n"
    )
    got = _ids(crypto.inventory(tmp_path))
    assert set(got) == {"ML-KEM", "ML-DSA"}


def test_matched_text_is_never_recorded(tmp_path):  # V020
    _write(tmp_path, "cfg.env", "RSA_PRIVATE=s3cr3t-value-123\n")
    inv = crypto.inventory(tmp_path)
    assert _ids(inv)["RSA"]["locations"] == [{"file": "cfg.env", "line": 1}]
    assert "s3cr3t" not in json.dumps(inv)


def test_scope_skips_docs_tests_locks_binary_large_and_symlinks(tmp_path):  # V021
    _write(tmp_path, "README.md", "We use RSA.\n")
    _write(tmp_path, "docs/design.yml", "alg: RSA\n")
    _write(tmp_path, "tests/test_x.py", "rsa = 1\n")
    _write(tmp_path, "package-lock.json", '{"node-rsa": "1.0"}\n')
    _write(tmp_path, "node_modules/x/index.js", "RSA\n")
    (tmp_path / "bin.json").write_bytes(b"RSA\0\0\0")
    _write(tmp_path, "big.py", "RSA\n" + "x" * (crypto.MAX_BYTES + 10))
    outside = tmp_path.parent / f"{tmp_path.name}-outside"
    outside.mkdir()
    _write(outside, "secret.py", "rsa = 1\n")
    os.symlink(outside / "secret.py", tmp_path / "link.py")
    os.symlink(outside, tmp_path / "linkdir")
    inv = crypto.inventory(tmp_path, col.SKIP_DIRS)
    assert inv["algorithms"] == []
    assert inv["skipped_large"] == 1
    assert inv["scanned_files"] == 0


def test_file_limit_marks_truncated(tmp_path, monkeypatch):  # V021
    monkeypatch.setattr(crypto, "MAX_FILES", 2)
    for i in range(4):
        _write(tmp_path, f"f{i}.py", "x = 1\n")
    inv = crypto.inventory(tmp_path)
    assert inv["truncated"] is True and inv["scanned_files"] == 2


def test_ignore_marker_is_listed(tmp_path):  # V022
    _write(tmp_path, "patterns.py", "# evidence-kit:crypto-ignore-file\nRSA = 'pattern'\n")
    inv = crypto.inventory(tmp_path)
    assert inv["ignored_files"] == ["patterns.py"] and inv["algorithms"] == []


def test_collector_includes_inventory(tmp_path):  # V019
    _write(tmp_path, "main.py", "import rsa\n")
    data = col.collect(tmp_path, env={})
    assert _ids(data["crypto"])["RSA"]["lines"] == 1


def _ev(tmp_path: Path, inv, collected="2026-12-04T00:00:00+00:00") -> Evidence:
    repo = {"collected_at": collected, "files": {}, "meta": {}}
    if inv is not None:
        repo["crypto"] = inv
    ev = Evidence(tmp_path)
    ev.data["repo"] = repo
    return ev


def _inv(*algos, scanned=10, truncated=False, ignored=()):
    return {"scanned_files": scanned, "truncated": truncated, "ignored_files": list(ignored), "algorithms": list(algos)}


RSA = {"id": "RSA", "category": "quantum-vulnerable", "lines": 2, "files": 1, "locations": []}
MLKEM = {"id": "ML-KEM", "category": "quantum-resistant", "lines": 1, "files": 1, "locations": []}


@pytest.mark.parametrize(
    ("inv", "collected", "outcome"),
    [
        (None, "2026-12-04", "not-run"),
        (_inv(scanned=0), "2026-12-04", "unknown"),
        (_inv(), "2026-12-04", "pass"),
        (_inv(MLKEM), "2026-12-04", "pass"),
        (_inv(RSA), "2026-12-04", "warn"),
        (_inv(RSA, MLKEM), "2031-01-01", "warn"),
        (_inv(RSA), "2031-01-01", "fail"),
        (_inv(truncated=True), "2026-12-04", "warn"),
        (_inv(ignored=["x.py"]), "2026-12-04", "warn"),
    ],
)
def test_outcomes(tmp_path, inv, collected, outcome):  # V023
    r = check_crypto_inventory(_ev(tmp_path, inv, collected), CONTROL)
    assert r["outcome"] == outcome, r["result"]["en"]


def test_missing_repo_checks_is_not_run(tmp_path):  # V023
    r = check_crypto_inventory(Evidence.load(tmp_path), CONTROL)
    assert r["outcome"] == "not-run"


def test_warning_names_the_recommendation(tmp_path):  # V023
    r = check_crypto_inventory(_ev(tmp_path, _inv(RSA)), CONTROL)
    assert "DC.WAC.5555.21.2026" in r["result"]["en"] and "DC.WAC.5555.21.2026" in r["result"]["pl"]
    assert "2030-06-30" in r["result"]["en"]


def test_mapping_entry_and_source(mapping):  # V024
    c = next(c for c in mapping["controls"] if c["id"] == "EK-CRYPTO")
    assert c["check"] == "crypto_inventory" and c["status"] == "auto"
    assert {r["id"] for r in c["ksc"]} == {"KSC-8.1.2k", "KSC-8.1.2m", "KSC-8.1.1", "KSC-8.1.5a"}
    assert all(r["relation"] == "supporting" for r in c["ksc"] + c["cra"])
    assert "krajowy-plan-migracji-do-kryptografii-postkwantowej" in mapping["sources"]["pqc_pl"]["url"]
    m = next(c for c in mapping["controls"] if c["id"] == "M-CRYPTO")
    assert "EK-CRYPTO" in m["evidence"]["en"] and "EK-CRYPTO" in m["evidence"]["pl"]


def test_report_shows_inventory_in_both_languages(sample_dir, mapping):  # V025
    doc = build(sample_dir, mapping)
    en, pl = render(doc, mapping, "en"), render(doc, mapping, "pl")
    assert "| RSA | quantum-vulnerable | 3 | 2 |" in en
    assert "| ML-KEM | post-quantum / hybrid | 1 | 1 |" in en
    assert "| RSA | podatny na komputer kwantowy | 3 | 2 |" in pl
    assert "`app/auth/jwt.py:12`" in en
    assert "krajowy-plan-migracji-do-kryptografii-postkwantowej" in en


def test_readme_documents_crypto_control():  # V026
    text = (Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")
    for needle in ("EK-CRYPTO", "31 Dec 2027", "30 Jun 2030", "31.12.2027", "evidence-kit:crypto-ignore-file"):
        assert needle in text, needle
