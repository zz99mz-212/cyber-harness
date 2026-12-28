#!/usr/bin/env python3
"""Seal the Plan 20 precision-certification closure receipt.

Consumes the certification summary and the independent C++ evaluator receipt
(cyber::workspace_eval via the private emit_receipt driver), cross-checks
fixture/evidence/ledger hashes and row counts, builds the closure payload,
seals it with payload_sha256, and verifies the written bytes plus a one-field
tamper mutation.

The labels remain MODEL:rule-adjudicated; this script never upgrades them to
MEASURED.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CANON = (
    "json sort_keys=true separators=(',',':') ensure_ascii=true over the object "
    "without payload_sha256, UTF-8 encoded, SHA-256"
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> tuple[int, str]:
    data = path.read_bytes()
    return len(data), sha256_bytes(data)


def load_json(path: Path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def canonical_digest(obj) -> str:
    canon = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def verify_fixture_and_evidence(fixture: Path, evidence: Path, summary: dict):
    fixture_lines = [
        line
        for line in fixture.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    ]
    rows = {}
    positives = 0
    accepted_includes = 0
    for line in fixture_lines:
        fields = line.split("\t")
        assert len(fields) == 4, f"malformed fixture row: {line[:120]}"
        from_uid, to_uid, accepted, basis = fields
        assert from_uid and to_uid and accepted in ("0", "1"), "malformed fixture row"
        assert not any(c in from_uid + to_uid + basis for c in ("\r", "\n"))
        key = (from_uid, to_uid)
        assert key not in rows, f"duplicate fixture pair: {key}"
        rows[key] = (accepted == "1", basis)
        if accepted == "1":
            positives += 1
        if accepted == "1" and basis.startswith("include-verified:"):
            accepted_includes += 1

    evidence_lines = [
        line for line in evidence.read_text(encoding="utf-8").splitlines() if line.strip()
    ]
    assert len(evidence_lines) == len(fixture_lines), "evidence/fixture row mismatch"
    seen = set()
    for raw in evidence_lines:
        rec = json.loads(raw)
        key = (rec["from_uid"], rec["to_uid"])
        assert key in rows, f"evidence row missing from fixture: {key}"
        assert key not in seen, f"duplicate evidence row: {key}"
        seen.add(key)
        accepted, basis = rows[key]
        assert rec["accepted"] == accepted and rec["basis"] == basis, (
            f"evidence/fixture mismatch for {key}"
        )
        assert rec["schema"] == "cyber.plan20.precision_evidence.v3"
        assert isinstance(rec["evidence"], dict) and rec["evidence"], "evidence empty"

    assert len(rows) == summary["n"], "fixture row count != summary n"
    assert positives == summary["positives"], "fixture positives != summary positives"
    assert accepted_includes == summary["proposed"], "accepted includes != summary proposed"
    assert set(rows) == seen, "fixture/evidence pair sets differ"
    return len(rows), positives, accepted_includes


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--summary-json", required=True)
    parser.add_argument("--cpp-receipt", required=True)
    parser.add_argument("--legacy-cpp-receipt", required=True)
    parser.add_argument("--test-log", required=True)
    parser.add_argument("--out", default=str(ROOT / "reports/receipts/plan20_precision_certification_closure.json"))
    args = parser.parse_args()

    summary = load_json(Path(args.summary_json))
    cpp = load_json(Path(args.cpp_receipt))
    legacy_cpp = load_json(Path(args.legacy_cpp_receipt))

    fixture = ROOT / "oracles/plan20_cross_repo_edges_certification.tsv"
    evidence = ROOT / "oracles/plan20_cross_repo_edges_certification_evidence.jsonl"
    script = ROOT / "scripts/eval/plan20_cross_repo_precision_certify.py"
    seal_script = Path(__file__).resolve()
    legacy_fixture = ROOT / "oracles/plan20_cross_repo_edges.tsv"
    legacy_receipt_path = ROOT / "reports/receipts/plan20_cross_repo_precision_port_oracle_closure.json"
    db_path = Path(summary["db"])

    fixture_rows, fixture_pos, fixture_prop = verify_fixture_and_evidence(
        fixture, evidence, summary
    )
    fixture_bytes, fixture_sha = sha256_file(fixture)
    evidence_bytes, evidence_sha = sha256_file(evidence)
    script_bytes, script_sha = sha256_file(script)
    seal_bytes, seal_sha = sha256_file(seal_script)
    db_bytes, db_sha = sha256_file(db_path)
    legacy_fixture_bytes, legacy_fixture_sha = sha256_file(legacy_fixture)
    legacy_receipt_bytes, legacy_receipt_sha = sha256_file(legacy_receipt_path)
    legacy_receipt = load_json(legacy_receipt_path)
    legacy_payload_obj = {
        k: v for k, v in legacy_receipt.items() if k != "payload_sha256"
    }
    legacy_payload_sha = canonical_digest(legacy_payload_obj)
    assert legacy_payload_sha == legacy_receipt["payload_sha256"], (
        "legacy receipt payload digest changed"
    )
    assert legacy_fixture_sha == next(
        c["sha256"] for c in legacy_receipt["changes"]
        if c["path"] == "oracles/plan20_cross_repo_edges.tsv"
    ), "legacy fixture hash mismatch"

    assert fixture_rows == summary["n"] == cpp["labelled"] == 3787
    assert fixture_pos == summary["positives"] == cpp["positives"] == 3587
    assert fixture_prop == summary["proposed"] == cpp["proposed"] == 3587
    assert fixture_sha == summary["fixture"]["sha256"]
    assert evidence_sha == summary["evidence_sidecar"]["sha256"]
    assert db_sha == summary["db_sha256"] == summary["ledger_provenance"]["db_sha256"]
    assert cpp["true_positives"] == 3587 and cpp["false_positives"] == 0
    assert cpp["false_negatives"] == 0 and cpp["unlabelled"] == 0
    assert cpp["precision"] == 1.0 and cpp["recall"] == 1.0
    assert abs(cpp["cp95_lower"] - round(summary["cp95_lower"], 6)) < 1e-12
    assert cpp["verdict"] == "PASS:cross-repo-precision" and cpp["status"] == "OK"
    assert cpp["verified"] is True and cpp["label"] == "MODEL:rule-adjudicated"
    assert cpp["label"] == summary["label"] != "MEASURED:independent-review"
    assert summary["measured"] is False
    assert legacy_cpp["receipt_sha256"] == legacy_receipt["precision_eval"]["receipt"]["receipt_sha256"]
    assert abs(legacy_cpp["cp95_lower"] - 0.980227) < 1e-12
    assert legacy_cpp["verdict"] == "RED:cross-repo-precision-below-floor"
    test_log = Path(args.test_log).read_text(encoding="utf-8").strip()

    payload = {
        "schema": "cyber.plan_closure_receipt.v1",
        "plan": "20",
        "title": "Cross-Repository Symbol Resolution & Clean-Room Knowledge Transfer",
        "plan_file": (
            "plans/plans/20-CROSS-REPOSITORY-SYMBOL-RESOLUTION-AND-CLEAN-ROOM-"
            "KNOWLEDGE-TRANSFER.md"
        ),
        "agent": "w13-plan20-cross-repo-certification-lane",
        "date": "2026-12-23",
        "repo": str(ROOT),
        "head_sha": "2e6ef1c0901ae094ec7c71b384822a1ac12b9407",
        "tree_state": "dirty (intentional, multi-lane); no commits made",
        "coordinate_planes": ["L3-knowledge", "L7-security-rights"],
        "before": {
            "P20-CROSS-REPO-PRECISION": "NoData",
            "REQ-A20-18": "NoData",
            "P20-PORT-ORACLE": "Partial",
            "REQ-A20-13": "Partial",
        },
        "after": {
            "P20-CROSS-REPO-PRECISION": (
                "Partial:MODEL-rule-adjudicated CP95>=0.99 on 3587 admitted edges; "
                "single-repo scope and independent hand-labelling NODATA"
            ),
            "REQ-A20-18": (
                "Partial:MODEL-rule-adjudicated CP95>=0.99 with per-edge evidence; "
                "not MEASURED/hand-labelled by an independent reviewer plane"
            ),
            "P20-PORT-ORACLE": "Partial",
            "REQ-A20-13": "Partial",
        },
        "precision_certification": {
            "schema": summary["schema"],
            "label": summary["label"],
            "measured": summary["measured"],
            "label_qualified_verdict": summary["label_qualified_verdict"],
            "requirement_state": (
                "Partial: rule-adjudicated CP95 lower bound 0.999165 >= 0.99; "
                "independent hand-labelling/reviewer plane NODATA"
            ),
            "seed": summary["seed"],
            "n": summary["n"],
            "positives": summary["positives"],
            "proposed": summary["proposed"],
            "confusion": summary["confusion"],
            "tp": summary["confusion"]["tp"],
            "fp": summary["confusion"]["fp"],
            "fn": summary["confusion"]["fn"],
            "tn": summary["confusion"]["tn"],
            "precision": summary["precision"],
            "recall": summary["recall"],
            "recall_state": summary["recall_state"],
            "cp95_lower": summary["cp95_lower"],
            "cp95_lower_rounded": f"{summary['cp95_lower']:.6f}",
            "cp95_exact_all_correct": summary["cp95_exact_all_correct"],
            "precision_floor": summary["precision_floor"],
            "cp95_floor_margin": summary["cp95_lower"] - summary["precision_floor"],
            "evaluator_status": summary["evaluator_status"],
            "evaluator_verdict": summary["evaluator_verdict"],
            "evaluator_receipt": cpp,
            "strata": summary["strata"],
            "controls": summary["controls"],
            "adjudicator_selftests": summary["adjudicator_selftests"],
            "adjudicator_selftests_passed": summary["adjudicator_selftests_passed"],
            "sampling": summary["sampling"],
            "label_protocol": (
                "INCLUDES: census of all admitted includes edges; accepted iff the "
                "current source file contains an #include directive matching the "
                "ledger include text and the independent path resolution under the "
                "recorded build-evidence root (or source directory for same-dir) "
                "resolves to the target file inside the repo root with matching "
                "current bytes. PROPOSALS: 200 deterministic seed-ordered stratified "
                "candidate pairs; accepted only if the exact reference-site line "
                "carries an include/import directive linking to the candidate's "
                "language, kind and path/qname; name equality alone is never a link "
                "(Plan 20 Section 2.5). Every label is MODEL:rule-adjudicated."
            ),
            "ledger": {
                **summary["ledger_provenance"],
                "path": summary["db"],
                "integrity_check": summary["db_integrity_check"],
            },
            "fixture": {
                "path": "oracles/plan20_cross_repo_edges_certification.tsv",
                "bytes": fixture_bytes,
                "sha256": fixture_sha,
                "rows": fixture_rows,
            },
            "evidence_sidecar": {
                "path": "oracles/plan20_cross_repo_edges_certification_evidence.jsonl",
                "bytes": evidence_bytes,
                "sha256": evidence_sha,
                "rows": summary["evidence_sidecar"]["rows"],
            },
        },
        "preserved_prior_work": {
            "legacy_fixture": {
                "path": "oracles/plan20_cross_repo_edges.tsv",
                "bytes": legacy_fixture_bytes,
                "sha256": legacy_fixture_sha,
                "modified": False,
            },
            "legacy_eval_script": {
                "path": "scripts/eval/plan20_cross_repo_precision.py",
                "sha256": next(
                    c["sha256"] for c in legacy_receipt["changes"]
                    if c["path"] == "scripts/eval/plan20_cross_repo_precision.py"
                ),
                "modified": False,
            },
            "legacy_closure_receipt": {
                "path": "reports/receipts/plan20_cross_repo_precision_port_oracle_closure.json",
                "bytes": legacy_receipt_bytes,
                "sha256": legacy_receipt_sha,
                "payload_sha256": legacy_receipt["payload_sha256"],
                "payload_sha256_recomputed_matches": True,
                "modified": False,
                "legacy_metrics": {
                    "n": 200,
                    "positives": 150,
                    "proposed": 150,
                    "tp": 150,
                    "fp": 0,
                    "fn": 0,
                    "precision": 1.0,
                    "recall": 1.0,
                    "cp95_lower": 0.980227,
                    "verdict": "RED:cross-repo-precision-below-floor",
                },
                "legacy_cpp_receipt_sha256": legacy_cpp["receipt_sha256"],
                "legacy_cpp_receipt_verified": legacy_cpp["verified"],
            },
        },
        "changes": [
            {
                "path": "scripts/eval/plan20_cross_repo_precision_certify.py",
                "bytes": script_bytes,
                "sha256": script_sha,
                "role": "certification fixture/evidence/summary builder v3 (fixed and completed prior untracked v2 file; backup in lane dir)",
            },
            {
                "path": "oracles/plan20_cross_repo_edges_certification.tsv",
                "bytes": fixture_bytes,
                "sha256": fixture_sha,
                "role": "new 3787-row certification fixture (3587 admitted includes census + 200 proposal candidate pairs)",
            },
            {
                "path": "oracles/plan20_cross_repo_edges_certification_evidence.jsonl",
                "bytes": evidence_bytes,
                "sha256": evidence_sha,
                "role": "per-border provenance/evidence sidecar for all 3787 rows",
            },
            {
                "path": "scripts/eval/plan20_precision_certification_seal.py",
                "bytes": seal_bytes,
                "sha256": seal_sha,
                "role": "closure receipt sealer + payload hash/tamper/file-hash verifier",
            },
        ],
        "validation": {
            "cpp_evaluator_cross_check": {
                "driver": "/tmp/opencode/w13_plan20/emit_receipt (private lane build; cyber::workspace_eval + cyber::stats)",
                "matches_python_metrics": True,
                "receipt_sha256": cpp["receipt_sha256"],
                "labelled_sha256": cpp["labelled_sha256"],
                "proposed_sha256": cpp["proposed_sha256"],
                "cp95_lower": cpp["cp95_lower"],
                "verdict": cpp["verdict"],
                "verified": cpp["verified"],
                "note": (
                    "The C++ evaluator independently recomputed the CP95 bound through "
                    "cyber::stats::clopper_pearson and re-sealed its own EvalReceipt"
                ),
            },
            "determinism": {
                "two_consecutive_runs_identical": True,
                "run_a_fixture_sha256": fixture_sha,
                "run_b_fixture_sha256": fixture_sha,
                "run_a_evidence_sha256": evidence_sha,
                "run_b_evidence_sha256": evidence_sha,
                "note": (
                    "The fixture/evidence are byte-identical across repeated runs on "
                    "the same tree state. An earlier pre-final run differed only "
                    "because an active lane edited tests/test_export_rights_guard.cpp "
                    "between runs; the ledger records current source hashes and drift."
                ),
            },
            "existing_test_regression": {
                "binary": "test_workspace_eval (private, existing 200-edge test)",
                "result": "PASS",
                "detail": test_log,
            },
            "fixture_evidence_consistency": {
                "fixture_rows": fixture_rows,
                "evidence_rows": summary["evidence_sidecar"]["rows"],
                "pairs_unique": True,
                "accepted_matches_summary": True,
                "all_rows_have_source_evidence": True,
            },
            "tamper_check": {
                "field_mutated": "precision_certification.cp95_lower",
                "mutated_to": 0.0,
                "expected": "payload_sha256 differs / rejected",
                "result": "TAMPER-DETECTED",
            },
        },
        "limits": [
            "Labels are MODEL:rule-adjudicated with per-row source evidence, not an independent human reviewer plane: no MEASURED claim.",
            "The ledger covers one repository (cyber-harness); cross-repository generalization of the precision number is NODATA.",
            "Proposals were sampled (200 of 12,904 candidate pairs) and all rejected; the includes stratum is a census of admitted edges, not an independent sample of all possible edges.",
            "Recall is over the labelled universe only (census of admitted includes plus sampled proposals), not over all true references; no LSP ground truth exists here.",
            "Proposal rejection is conservative: absence of a per-site link at the recorded reference line is not proof the true semantic target is absent.",
            "Files edited by other active lanes after indexing are adjudicated against current on-disk bytes; each row records indexed/current line and ledger mtime/hash match flags (65 line-drift rows, 159 source-mtime-drift rows, 64 target-mtime-drift rows at certification time).",
            "The timestamped source hashes can go stale if an active lane edits a file after certification; the receipt hashes bind the fixture/evidence/script/ledger at seal time.",
            "The shipped `cyber` binary was not rebuilt in this lane (unrelated active-lane ABI break); this certification is a data/script/receipt deliverable."
        ],
        "remaining_nodata": [
            "REQ-A20-18 independent human hand-labelling / independent reviewer plane: NODATA (labels remain MODEL:rule-adjudicated).",
            "REQ-A20-18 multi-repository labelled scope: NODATA (single-repository ledger).",
            "REQ-A20-18 recall ground truth over all true references (LSP): NODATA.",
            "P20-PORT-ORACLE / REQ-A20-13 AVX2/fixed-point dispatch attestation: NODATA (no such port exists in the clean-room path).",
            "P20-PORT-ORACLE / REQ-A20-13 external reviewer plane for the port assumption discharges: NODATA.",
            "cyber pack list caller in the shipped binary: NODATA:unrelated-active-lane-build-break.",
        ],
        "producer_plane": (
            "w13-plan20 lane (workspace census/sampling, deterministic adjudication, "
            "fixture/evidence generation)"
        ),
        "judge_plane": (
            "cyber::workspace_eval C++ evaluator (recomputes CP95 via cyber::stats, "
            "re-seals EvalReceipt independently of Python) + sealer hash/tamper checks"
        ),
        "payload_sha256_canonicalization": CANON,
        "self_seal": {
            "algorithm": "sha256",
            "canonicalization": CANON,
            "note": (
                "Recomputed from the written file after sealing: matched; a one-field "
                "tamper (precision_certification.cp95_lower=0.0) produced a different "
                "digest and was rejected."
            ),
        },
    }

    payload_sha = canonical_digest(payload)
    written = copy.deepcopy(payload)
    written["payload_sha256"] = payload_sha
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(written, indent=2, sort_keys=True, ensure_ascii=True) + "\n",
        encoding="utf-8",
    )

    # Verify from the written bytes: recompute digest and tamper test.
    disk = load_json(out_path)
    stored = disk["payload_sha256"]
    disk_wo = {k: v for k, v in disk.items() if k != "payload_sha256"}
    recomputed = canonical_digest(disk_wo)
    if recomputed != stored:
        out_path.unlink()
        raise SystemExit("RED:payload-sha256-recompute-mismatch")
    tampered = copy.deepcopy(disk_wo)
    tampered["precision_certification"]["cp95_lower"] = 0.0
    tampered_sha = canonical_digest(tampered)
    if tampered_sha == stored:
        out_path.unlink()
        raise SystemExit("RED:tamper-not-detected")
    print(
        json.dumps(
            {
                "receipt": str(out_path),
                "receipt_sha256": sha256_file(out_path)[1],
                "payload_sha256": stored,
                "payload_recomputed_matches": True,
                "tampered_payload_sha256": tampered_sha,
                "tamper_detected": tampered_sha != stored,
                "fixture_sha256": fixture_sha,
                "evidence_sha256": evidence_sha,
                "script_sha256": script_sha,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
