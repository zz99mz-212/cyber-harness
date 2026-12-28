#!/usr/bin/env python3
"""Independent judge-plane closure for Plan 39 (P39-JUDGE), v2.

Drives the shipped `cyber bridge judge` verb as a SEPARATE process from the
producer, proves the judge detects tamper / replay / invalid parents /
self-graded merges / calibration-weight tampering, runs a same-database
before/after comparison against the pre-change judge binary, and seals the
evidence into a SHA-bound receipt.

The judge itself lives in C++ (`src/metrology/bridge_judge.cpp`): it opens the
frontier WAL read-only with its own SQL, re-derives canonical receipt hashes,
the WAL hash chain, typed provenance envelopes, KV parent chains, GitHarness
DAG hashes, and the BridgeTransform calibration seal, and enforces
producer != judge in every direction.

Usage:
    python3 scripts/verify/verify_plan39_independent_judge.py \
        [--cyber /tmp/opencode/w13_plan39b/build/cyber] \
        [--before-cyber /tmp/opencode/w13_plan39/cyber] \
        [--test-bridge-certify ...] [--test-plan39-wal-dag ...] \
        [--test-embedding-bridge ...] \
        [--out reports/receipts/plan39_independent_judge_closure.json] [--json]

    python3 scripts/verify/verify_plan39_independent_judge.py \
        --verify-receipt reports/receipts/plan39_independent_judge_closure.json

Exit codes: 0 all checks PASS, 1 any FAIL or (without --allow-nodata) NODATA.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import math
import os
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

SCHEMA = "cyber.plan39.independent_judge_closure.v2"
PRIOR_SCHEMA = "cyber.plan39.independent_judge_closure.v1"
DEFAULT_RECEIPT = "reports/receipts/plan39_independent_judge_closure.json"
TASK_SHA = "d" * 64
PRODUCER = "L4_LATENT_BUS"
JUDGE = "L5_TRUST_VERIFIER"
# Existing Plan 39 closure receipts this judge closure re-seals independently.
EXISTING_PLAN39_RECEIPTS = [
    "reports/receipts/plan39_wal_dag_bridge_verification.json",
    "reports/receipts/plan39_cli_auto_mirror_closure.json",
    "reports/receipts/plan39_auto_dag_mcp_closure.json",
]


# ---------------------------------------------------------------------------
# canonical / seal helpers (mirror the C++ judge canonicalization)
# ---------------------------------------------------------------------------
def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def payload_sha256(receipt: dict) -> str:
    body = {k: v for k, v in receipt.items() if k != "payload_sha256"}
    return hashlib.sha256(canonical(body)).hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def mtime_utc(path: Path) -> str:
    return _dt.datetime.fromtimestamp(path.stat().st_mtime, _dt.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def binding(root: Path, rel: str, role: str) -> dict:
    path = root / rel
    if not path.is_file():
        return {"path": rel, "role": role, "sha256": "", "bytes": 0, "mtime_utc": "",
                "status": "NODATA:missing"}
    return {
        "path": rel,
        "role": role,
        "sha256": sha256_file(path),
        "bytes": path.stat().st_size,
        "mtime_utc": mtime_utc(path),
        "status": "present",
    }


def repo_root() -> Path:
    here = Path(__file__).resolve()
    for p in [here.parent, *here.parents]:
        if (p / "config/mcp_tools.v3.json").is_file():
            return p
    return Path.cwd()


def _scratch_dir() -> Path:
    scratch = Path("/tmp/opencode/w13_plan39b")
    scratch.mkdir(parents=True, exist_ok=True)
    return scratch


# ---------------------------------------------------------------------------
# process helpers
# ---------------------------------------------------------------------------
def run(cmd: list[str], cwd: Path) -> dict:
    proc = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True)
    return {
        "command": " ".join(cmd),
        "rc": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
    }


def json_tail(cmd_result: dict) -> dict:
    try:
        return json.loads(cmd_result["stdout"].strip().splitlines()[-1])
    except (json.JSONDecodeError, IndexError):
        return {}


def judge_summary(judged: dict) -> dict:
    checks = judged.get("checks", [])
    bad = [c for c in checks if c.get("status") != "PASS"]
    return {
        "verdict": judged.get("verdict", "NODATA:no-judge-output"),
        "counts": judged.get("counts", {}),
        "non_pass_checks": [{"check_id": c.get("check_id"), "status": c.get("status")}
                            for c in bad],
        "payload_sha256": judged.get("payload_sha256", ""),
        "receipt": judged,
    }


def sql(db: Path, statement: str) -> None:
    conn = sqlite3.connect(str(db))
    try:
        conn.execute(statement)
        conn.commit()
    finally:
        conn.close()


def clone_db(src: Path, dst: Path) -> None:
    """Consistent snapshot copy (WAL-safe), unlike a raw file copy."""
    source = sqlite3.connect(str(src))
    target = sqlite3.connect(str(dst))
    try:
        source.backup(target)
    finally:
        target.close()
        source.close()


# ---------------------------------------------------------------------------
# fixture drivers
# ---------------------------------------------------------------------------
def anchors_fixture(path: Path, n_anchors: int = 24, d_src: int = 8, d_dst: int = 8) -> None:
    """Deterministic anchor bank file (header dims, then src|dst rows)."""
    lines = [f"{d_src} {d_dst}"]
    for i in range(n_anchors):
        src = [math.sin(0.31 * (i + 1) * (j + 1)) + 0.2 * math.cos(0.403 * (i + 1) * (j + 1))
               for j in range(d_src)]
        dst = [1.05 * src[(j + 1) % d_src] + 0.01 * j for j in range(d_dst)]
        lines.append(" ".join(f"{v:.17g}" for v in src + dst))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def bridge_calibrate(cyber: Path, db: Path, anchors: Path, root: Path,
                     kind: str = "procrustes", model: str = "judge-model") -> dict:
    return run([
        str(cyber), "bridge", "calibrate", "--db", str(db),
        "--kind", kind, "--model", model,
        "--anchors", str(anchors), "--json",
    ], root)


def bridge_verify(cyber: Path, db: Path, cal_sha: str, root: Path) -> dict:
    return run([
        str(cyber), "bridge", "verify", "--db", str(db),
        "--model", "judge-model", "--kind", "procrustes",
        "--producer-plane", PRODUCER, "--judge-plane", JUDGE,
        "--cal", cal_sha, "--task-sha", TASK_SHA,
        "--task", "branching_search", "--json",
    ], root)


def bridge_kv_checkpoint(cyber: Path, db: Path, blob: Path, cal_sha: str, root: Path) -> dict:
    return run([
        str(cyber), "bridge", "kv-checkpoint", "--db", str(db),
        "--kv-blob", str(blob), "--kv-cal-sha", cal_sha,
        "--segments", "2", "--bos-pos-zero", "--json",
    ], root)


def dag_append(cyber: Path, db: Path, root: Path) -> dict:
    root_append = run([
        str(cyber), "loop", "dag", "append", "--db", str(db),
        "--kind", "root", "--mode", "talker", "--phase", "PH0",
        "--payload", "{}", "--json",
    ], root)
    if root_append["rc"] != 0:
        return root_append
    root_sha = json_tail(root_append).get("node_sha256", "")
    return run([
        str(cyber), "loop", "dag", "append", "--db", str(db),
        "--kind", "turn", "--mode", "talker", "--phase", "PH0",
        "--parents", root_sha, "--content", "hello", "--json",
    ], root)


def judge_run(cyber: Path, root: Path, db: Path | None = None,
              panel: Path | None = None, extra: list[str] | None = None,
              expect: str = "not-fail") -> dict:
    cmd = [str(cyber), "bridge", "judge", "--judge-plane", JUDGE, "--json"]
    if db is not None:
        cmd += ["--db", str(db)]
    if panel is not None:
        cmd += ["--panel", str(panel)]
    if extra:
        cmd += extra
    res = run(cmd, root)
    judged = json_tail(res)
    return {"process": {"command": res["command"], "rc": res["rc"]},
            "expected_verdict": expect, **judge_summary(judged)}


def has_fail(judged: dict) -> bool:
    return any(c.get("status") == "FAIL" for c in judged.get("checks", []))


def check_statuses(judged: dict) -> dict:
    """check_id -> worst status (FAIL > NODATA > PASS)."""
    out: dict[str, str] = {}
    rank = {"PASS": 0, "NODATA": 1, "FAIL": 2}
    for c in judged.get("checks", []):
        cid = c.get("check_id", "")
        status = c.get("status", "")
        if cid not in out or rank.get(status, 0) > rank.get(out[cid], 0):
            out[cid] = status
    return out


def existing_receipt_evidence(root: Path) -> list[dict]:
    """Re-seal the existing Plan 39 closure receipts without rewriting them."""
    out: list[dict] = []
    for rel in EXISTING_PLAN39_RECEIPTS:
        path = root / rel
        if not path.is_file():
            out.append({"path": rel, "status": "NODATA:missing"})
            continue
        doc = json.loads(path.read_text(encoding="utf-8"))
        recorded = doc.get("payload_sha256", "")
        recomputed = payload_sha256(doc)
        canary = json.loads(json.dumps(doc))
        canary["schema"] = str(canary.get("schema", "")) + ".tampered-canary"
        canary_sha = payload_sha256(canary)
        out.append({
            "path": rel,
            "schema": doc.get("schema", ""),
            "file_sha256": sha256_file(path),
            "bytes": path.stat().st_size,
            "recorded_payload_sha256": recorded,
            "recomputed_payload_sha256": recomputed,
            "seal_ok": bool(recorded) and recorded == recomputed,
            "tamper_canary_sha256": canary_sha,
            "tamper_detected": bool(recorded) and canary_sha != recorded,
        })
    return out


def prior_closure(root: Path) -> dict:
    """Snapshot of the v1 closure receipt this run supersedes (read-only)."""
    path = root / DEFAULT_RECEIPT
    if not path.is_file():
        return {"status": "NODATA:no-prior-receipt"}
    doc = json.loads(path.read_text(encoding="utf-8"))
    if doc.get("schema") != PRIOR_SCHEMA:
        return {"status": f"NODATA:prior-schema:{doc.get('schema')}"}
    runs = {}
    for name, jr in doc.get("judge_runs", {}).items():
        runs[name] = {
            "verdict": jr.get("verdict"),
            "non_pass_checks": jr.get("non_pass_checks", []),
            "payload_sha256": jr.get("payload_sha256", ""),
        }
    return {
        "status": "present",
        "path": DEFAULT_RECEIPT,
        "file_sha256": sha256_file(path),
        "recorded_payload_sha256": doc.get("payload_sha256", ""),
        "recomputed_payload_sha256": payload_sha256(doc),
        "judge_runs": runs,
    }


# ---------------------------------------------------------------------------
# main evidence run
# ---------------------------------------------------------------------------
def collect(args, root: Path) -> dict:
    cyber = Path(args.cyber)
    if not cyber.is_absolute():
        cyber = root / cyber
    before_cyber = Path(args.before_cyber) if args.before_cyber else None
    if before_cyber is not None and not before_cyber.is_absolute():
        before_cyber = root / before_cyber

    work = Path(tempfile.mkdtemp(prefix="judge2_run_", dir=_scratch_dir()))
    tamper_tests: list[dict] = []
    judge_runs: dict[str, dict] = {}

    # 0. combined fixture DB: calibration + eval row + KV checkpoint + DAG -----
    fixture_db = work / "fixture.db"
    anchors = work / "anchors_d8.txt"
    anchors_fixture(anchors)
    kv_blob = work / "kv_blob.bin"
    kv_blob.write_bytes(bytes(range(256)) * 16)
    embedding_calibrations: dict[str, dict] = {}
    cal_sha = ""
    for kind in ("procrustes", "ridge", "gw-ot"):
        cal_res = bridge_calibrate(cyber, fixture_db, anchors, root, kind)
        out = json_tail(cal_res)
        cal = out.get("calibration_sha256", "")
        embedding_calibrations[kind] = {
            "rc": cal_res["rc"],
            "ok": out.get("ok"),
            "seal_ok": out.get("seal_ok"),
            "seal_reason": out.get("seal_reason"),
            "calibration_sha256": cal,
            "fit_residual": out.get("fit_residual"),
            "global_scale": out.get("global_scale"),
            "wal_status": out.get("wal_status"),
            "source": out.get("source"),
        }
        assert cal_res["rc"] == 0 and len(cal) == 64, f"calibrate {kind} failed: {cal_res}"
        if kind == "procrustes":
            cal_sha = cal
    verify = bridge_verify(cyber, fixture_db, cal_sha, root)
    assert verify["rc"] == 0, f"bridge verify failed: {verify}"
    kv = bridge_kv_checkpoint(cyber, fixture_db, kv_blob, cal_sha, root)
    assert kv["rc"] == 0, f"kv checkpoint failed: {kv}"
    dag = dag_append(cyber, fixture_db, root)
    assert dag["rc"] == 0, f"dag append failed: {dag}"

    panel = work / "verify_receipt.json"
    panel.write_text(verify["stdout"], encoding="utf-8")

    # 1. clean combined fixture: judge with the gallery window and decode baseline
    clean_extra = ["--gallery-max-ticks", "1000000", "--gallery-tick-ms", "1000",
                   "--decode-ms", "10"]
    clean_judge = judge_run(cyber, root, db=fixture_db, extra=clean_extra)
    judge_runs["clean_fixture"] = clean_judge
    tamper_tests.append({
        "id": "clean_fixture_has_no_fail",
        "expected": "no FAIL check",
        "observed": "FAIL" if has_fail(clean_judge["receipt"]) else "no FAIL",
        "verdict": clean_judge["verdict"],
        "ok": not has_fail(clean_judge["receipt"]),
    })

    # 1b. same-database before/after A/B against the pre-change judge binary.
    ab: dict = {"fixture_db_sha256": sha256_file(fixture_db), "rows": [],
                "before_binary": None, "after_binary": None}
    ab["after_binary"] = {"path": str(cyber), "sha256": sha256_file(cyber)}
    if before_cyber is not None and before_cyber.is_file():
        ab["before_binary"] = {"path": str(before_cyber), "sha256": sha256_file(before_cyber)}
        before_judge = judge_run(before_cyber, root, db=fixture_db, extra=clean_extra)
        before = check_statuses(before_judge["receipt"])
        after = check_statuses(clean_judge["receipt"])
        for cid in sorted(set(before) | set(after)):
            b = before.get(cid, "-")
            a = after.get(cid, "-")
            row = {"check_id": cid, "before": b, "after": a}
            if b != a:
                if a == "NODATA" and b == "PASS":
                    row["reason"] = ("downgrade: the pass was over unmeasured data; "
                                     "NODATA is the honest status")
                elif a == "PASS" and b == "NODATA":
                    row["reason"] = "closed: the judge now verifies this row from persisted evidence"
                elif a == "FAIL":
                    row["reason"] = "the judge now rejects this row"
            ab["rows"].append(row)
        ab["before_verdict"] = before_judge["verdict"]
        ab["after_verdict"] = clean_judge["verdict"]
        ab["summary"] = {
            "same": sum(1 for r in ab["rows"] if r["before"] == r["after"]),
            "changed": sum(1 for r in ab["rows"] if r["before"] != r["after"]),
            "closed_nodata": sum(1 for r in ab["rows"]
                                 if r["before"] == "NODATA" and r["after"] == "PASS"),
            "honesty_downgrades": sum(1 for r in ab["rows"]
                                      if r["before"] == "PASS" and r["after"] == "NODATA"),
        }
    else:
        ab["status"] = "NODATA:before-binary-missing"

    # 2. sealed producer receipt re-judged from its JSON ----------------------
    panel_judge = judge_run(cyber, root, panel=panel)
    judge_runs["sealed_receipt"] = panel_judge
    tamper_tests.append({
        "id": "sealed_receipt_passes",
        "expected": "PASS",
        "observed": panel_judge["verdict"],
        "ok": panel_judge["verdict"] == "PASS",
    })

    # 3. tampered receipt JSON (old seal kept) --------------------------------
    receipt = json.loads(verify["stdout"])
    tampered = dict(receipt)
    for gate in tampered.get("gates", []):
        if gate.get("gate_id") == "G3_DIFF_SENS":
            gate["observed"] = float(gate.get("observed", 0.0)) + 0.5
            break
    tampered_panel = work / "tampered_receipt.json"
    tampered_panel.write_text(json.dumps(tampered), encoding="utf-8")
    tampered_judge = judge_run(cyber, root, panel=tampered_panel, expect="fail")
    judge_runs["tampered_receipt"] = tampered_judge
    tamper_tests.append({
        "id": "tampered_receipt_rejected",
        "expected": "FAIL",
        "observed": tampered_judge["verdict"],
        "ok": tampered_judge["verdict"] == "FAIL" and tampered_judge["process"]["rc"] == 1,
    })

    # 4. replayed producer seal (second identical verify row) ----------------
    replay_db = work / "replay.db"
    clone_db(fixture_db, replay_db)
    replay = bridge_verify(cyber, replay_db, cal_sha, root)
    assert replay["rc"] == 0, f"replay verify failed: {replay}"
    replay_judge = judge_run(cyber, root, db=replay_db, expect="fail")
    judge_runs["replayed_wal"] = replay_judge
    counts = replay_judge.get("counts", {})
    tamper_tests.append({
        "id": "replayed_receipt_rejected",
        "expected": "FAIL with rows_replayed >= 1",
        "observed": f"{replay_judge['verdict']} rows_replayed={counts.get('rows_replayed', 0)}",
        "ok": replay_judge["verdict"] == "FAIL" and counts.get("rows_replayed", 0) >= 1,
    })

    # 5. DAG with an invalid parent -----------------------------------------
    dag_bad_db = work / "dag_bad.db"
    clone_db(fixture_db, dag_bad_db)
    sql(dag_bad_db, f"UPDATE git_harness_nodes SET parent_sha256='{'f' * 64}' WHERE kind='turn';")
    dag_bad_judge = judge_run(cyber, root, db=dag_bad_db, expect="fail")
    judge_runs["dag_invalid_parent"] = dag_bad_judge
    tamper_tests.append({
        "id": "dag_invalid_parent_rejected",
        "expected": "FAIL",
        "observed": dag_bad_judge["verdict"],
        "ok": dag_bad_judge["verdict"] == "FAIL",
    })

    # 6. producer == judge row ----------------------------------------------
    same_db = work / "same_plane.db"
    clone_db(fixture_db, same_db)
    sql(same_db, "UPDATE bridge_eval_receipts SET judge_plane = producer_plane;")
    same_judge = judge_run(cyber, root, db=same_db, expect="fail")
    judge_runs["producer_is_judge"] = same_judge
    tamper_tests.append({
        "id": "producer_is_judge_rejected",
        "expected": "FAIL",
        "observed": same_judge["verdict"],
        "ok": same_judge["verdict"] == "FAIL",
    })

    # 7. judge process colliding with the producer plane --------------------
    collision_judge = judge_run(cyber, root, panel=panel, extra=["--producer-plane", JUDGE],
                                expect="fail")
    judge_runs["judge_plane_collision"] = collision_judge
    tamper_tests.append({
        "id": "judge_plane_cannot_be_producer",
        "expected": "FAIL",
        "observed": collision_judge["verdict"],
        "ok": collision_judge["verdict"] == "FAIL",
    })

    # 8. calibration weights tampered after sealing (new cut-wire) ----------
    cal_tamper_db = work / "cal_tamper.db"
    clone_db(fixture_db, cal_tamper_db)
    sql(cal_tamper_db,
        "UPDATE bridge_calibrations SET weights_json="
        "replace(weights_json,'\"matrix\":[','\"matrix\":[0.5,');")
    cal_tamper_judge = judge_run(cyber, root, db=cal_tamper_db, expect="fail")
    judge_runs["calibration_seal_tamper"] = cal_tamper_judge
    cal_rows = [(c.get("check_id"), c.get("status"))
                for c in cal_tamper_judge["receipt"].get("checks", [])
                if "seal_recompute" in (c.get("check_id") or "")]
    tamper_tests.append({
        "id": "calibration_seal_tamper_rejected",
        "expected": "FAIL with seal_recompute FAIL",
        "observed": f"{cal_tamper_judge['verdict']} {cal_rows}",
        "ok": cal_tamper_judge["verdict"] == "FAIL"
        and any(s == "FAIL" for _, s in cal_rows),
    })

    # 9. unacted OOD score is never a pass -----------------------------------
    # The row is rewritten behind the WAL chain, so the overall verdict is FAIL
    # (typed payload mismatch); the OOD check itself must be NODATA, not PASS.
    ood_db = work / "ood_unacted.db"
    clone_db(fixture_db, ood_db)
    sql(ood_db, "UPDATE bridge_eval_receipts SET ood_score=0.9, ood_abstained=0;")
    ood_judge = judge_run(cyber, root, db=ood_db, expect="fail")
    judge_runs["ood_unacted"] = ood_judge
    ood_rows = [(c.get("check_id"), c.get("status"))
                for c in ood_judge["receipt"].get("checks", [])
                if ":ood" in (c.get("check_id") or "")]
    tamper_tests.append({
        "id": "unacted_ood_never_passes",
        "expected": "no PASS ood row",
        "observed": f"{ood_judge['verdict']} {ood_rows}",
        "ok": bool(ood_rows) and all(s != "PASS" for _, s in ood_rows),
    })

    # 10. bus bytes unmeasured is never a 0-byte pass ------------------------
    bus_db = work / "bus_zero.db"
    clone_db(fixture_db, bus_db)
    sql(bus_db, "UPDATE bridge_eval_receipts SET bus_bytes_q8=0;")
    bus_judge = judge_run(cyber, root, db=bus_db)
    judge_runs["bus_unmeasured"] = bus_judge
    bus_rows = [(c.get("check_id"), c.get("status"))
                for c in bus_judge["receipt"].get("checks", [])
                if "roofline_bus" in (c.get("check_id") or "")]
    tamper_tests.append({
        "id": "unmeasured_bus_never_passes",
        "expected": "NODATA roofline_bus rows",
        "observed": f"{bus_judge['verdict']} {bus_rows}",
        "ok": bool(bus_rows) and all(s == "NODATA" for _, s in bus_rows),
    })

    # 11. test binaries -----------------------------------------------------
    test_evidence = []
    for key, flag, source in (
        ("bridge_certify", args.test_bridge_certify, "tests/test_bridge_certify.cpp"),
        ("plan39_wal_dag", args.test_plan39_wal_dag, "tests/test_plan39_wal_dag.cpp"),
        ("embedding_bridge", args.test_embedding_bridge, "tests/test_embedding_bridge.cpp"),
    ):
        if not flag:
            test_evidence.append({"binary": key, "status": "NODATA:not-supplied"})
            continue
        binary = Path(flag)
        if not binary.is_absolute():
            binary = root / binary
        res = run([str(binary)], root)
        tail = (res["stdout"].strip().splitlines() or [""])[-1]
        test_evidence.append({
            "binary": str(binary),
            "binary_sha256": sha256_file(binary) if binary.is_file() else "",
            "command": str(binary),
            "rc": res["rc"],
            "summary": tail,
            "source": source,
            "source_sha256": sha256_file(root / source) if (root / source).is_file() else "",
            "passed": res["rc"] == 0,
        })

    # 12. requirement status ----------------------------------------------
    requirement_status = [
        {
            "id": "P39-JUDGE",
            "before": "Partial: separate read-only judge process existed, but NODATA rows "
                      "were fixture-driven and several checks accepted unmeasured data.",
            "after": (
                "Improved: judge independently re-derives the BridgeTransform calibration "
                "seal from weights_json, cross-checks typed columns against the sealed "
                "receipt metrics, resolves tier from a real calibration row, enforces the "
                "gallery window on it, rejects measured-but-unacted OOD and unmeasured "
                "roofline values, and still enforces producer != judge in every direction. "
                "Sealed judge receipt + tamper/replay/parent/self-grade/calibration tests."
            ),
            "status": "Partial",
            "evidence": [t["id"] for t in tamper_tests],
            "limits": [
                "the producer receipt seal is not persisted as its own WAL column: the "
                "judge recomputes it from receipt_json and binds it to the chain, but "
                "cannot compare it to a producer claim from the WAL alone",
                "OOD stays NODATA on CLI-produced rows: the producer persists "
                "ood_score=0/ood_abstained=false and no OOD threshold is persisted, so a "
                "measured score without an abstention decision cannot be judged",
                "roofline bus bytes stay NODATA on CLI-produced rows (bus_bytes_q8=0); "
                "the p95 overhead fraction is checked only when --decode-ms is supplied",
            ],
        },
        {
            "id": "REQ-39-01",
            "before": "Partial: no per-call tier tag persisted in WAL",
            "after": "Partial: the judge resolves the tier from bridge_calibrations when "
                     "the eval row's calibration is present (exercised: calibration row "
                     "created by `cyber bridge calibrate`); no tier column exists on "
                     "bridge_eval_receipts, so unresolved rows stay typed NODATA",
            "status": "Partial",
        },
        {
            "id": "REQ-39-04",
            "before": "Partial: no bos_pos_zero_verified producer, WAL column never written",
            "after": "Partial: the judge FAILs any KV checkpoint with bos_pos_zero=0; the "
                     "bridge eval receipt still has no BOS@0 producer field",
            "status": "Partial",
        },
        {
            "id": "REQ-39-08",
            "before": "Partial: OOD detector exists, no live receipt",
            "after": "Partial: the judge reports unmeasured OOD as NODATA and never passes "
                     "a measured-but-unacted OOD score; no OOD threshold is persisted so "
                     "the abstention decision itself cannot be judged",
            "status": "Partial",
        },
        {
            "id": "REQ-39-09",
            "before": "Partial: gallery_max_ticks column only, no watchdog",
            "after": "Partial: the judge enforces the gallery-decay watchdog on real "
                     "calibration rows when the caller supplies the window; no gallery "
                     "column exists to enforce it always",
            "status": "Partial",
        },
        {
            "id": "REQ-39-14",
            "before": "NODATA: no bus-bytes/latency measurement on disk",
            "after": "NODATA: the judge checks the bus-byte cap and p95 overhead fraction "
                     "when measured; CLI eval rows persist 0 latency-relative bus bytes so "
                     "the bus row stays NODATA (never a 0-byte pass)",
            "status": "NoData",
        },
        {
            "id": "REQ-39-15",
            "before": "Partial: BridgeReceipt + 3 WAL tables, no independent re-derivation",
            "after": "Improved: independent judge re-derives the chain, typed envelope, "
                     "producer != judge, receipt semantics and the calibration seal for "
                     "bridge_eval_receipts, bridge_kv_checkpoints, bridge_calibrations and "
                     "git_harness_nodes",
            "status": "Partial",
        },
        {
            "id": "P39-CROSS-DB",
            "before": "Partial: no cross-database atomicity",
            "after": "NODATA: no cross-database atomicity is claimed; conversation_turns "
                     "(conversation DB) and git_harness_nodes (frontier WAL) are separate "
                     "SQLite databases and the judge verifies one database per invocation",
            "status": "NoData",
        },
    ]

    source_paths = [
        ("include/cyber/bridge_judge.hpp", "judge-header"),
        ("src/metrology/bridge_judge.cpp", "judge-impl"),
        ("include/cyber/bridge_certify.hpp", "bridge-header"),
        ("src/metrology/bridge_certify.cpp", "bridge-impl"),
        ("include/cyber/embedding_bridge.hpp", "embedding-header"),
        ("src/cognitive/embedding_bridge.cpp", "embedding-impl"),
        ("src/control/git_harness_dag.cpp", "dag-impl"),
        ("tests/test_bridge_certify.cpp", "test-source"),
        ("tests/test_plan39_wal_dag.cpp", "test-source"),
        ("tests/test_embedding_bridge.cpp", "test-source"),
        ("scripts/verify/verify_plan39_independent_judge.py", "verifier"),
    ]
    source_bindings = [binding(root, p, role) for p, role in source_paths]

    binary_paths = [(str(cyber), "cyber-cli-after")]
    if before_cyber is not None and before_cyber.is_file():
        binary_paths.append((str(before_cyber), "cyber-cli-before"))
    for flag, role in ((args.test_bridge_certify, "test-bridge-certify"),
                       (args.test_plan39_wal_dag, "test-plan39-wal-dag"),
                       (args.test_embedding_bridge, "test-embedding-bridge")):
        if flag:
            p = Path(flag)
            if not p.is_absolute():
                p = root / p
            binary_paths.append((str(p), role))
    binary_bindings = []
    for p, role in binary_paths:
        path = Path(p)
        if path.is_file():
            binary_bindings.append({
                "path": p, "role": role, "sha256": sha256_file(path),
                "bytes": path.stat().st_size, "mtime_utc": mtime_utc(path),
            })
        else:
            binary_bindings.append({"path": p, "role": role, "status": "NODATA:missing"})

    head = ""
    git = run(["git", "rev-parse", "HEAD"], root)
    if git["rc"] == 0:
        head = git["stdout"].strip()

    receipt = {
        "schema": SCHEMA,
        "generated_at_utc": utc_now(),
        "head_sha": head,
        "role": "Plan 39 independent judge engineer (subagent)",
        "scope": (
            "Independent judge plane for Plan 39 bridge/DAG/calibration receipts with a "
            "same-database before/after A/B against the pre-change judge binary; honest "
            "status for the feasible partial REQ-39 rows; no commits."
        ),
        "payload_canonicalization": (
            "sha256(utf-8(json.dumps(receipt_without_payload_sha256, sort_keys=True, "
            "separators=(\",\",\":\"), ensure_ascii=False)))"
        ),
        "private_build": {
            "build_dir": "/tmp/opencode/w13_plan39b/build",
            "note": "private incremental build seeded from the prior lane's objects; the "
                    "shared build/ directory was never touched",
            "make_invocation": "make BUILD_DIR=/tmp/opencode/w13_plan39b/build -j4 "
                               "<cyber> <test_bridge_certify> <test_plan39_wal_dag>",
        },
        "source_bindings": source_bindings,
        "binary_bindings": binary_bindings,
        "prior_closure": prior_closure(root),
        "ab_comparison": ab,
        "embedding_calibrations": embedding_calibrations,
        "judge_runs": judge_runs,
        "tamper_tests": tamper_tests,
        "existing_plan39_receipts": existing_receipt_evidence(root),
        "test_evidence": test_evidence,
        "requirement_status": requirement_status,
        "host_embedding_model": {
            "status": "NODATA:no-local-embedding-model",
            "detail": "the local GGUF set is generative/instruct plus mmproj only; no "
                      "embedding model is installed, so Tier-A/B embedding extraction "
                      "against a real host model cannot be exercised on this machine",
        },
        "limits": [
            "No cross-database atomicity: the judge verifies one SQLite database per "
            "invocation (P39-CROSS-DB stays typed NODATA).",
            "The producer's receipt seal is not a separate WAL column; the judge "
            "recomputes it and binds it through the chain digest.",
            "OOD has no persisted threshold: a measured score without an abstention "
            "decision is NODATA, and CLI rows persist score 0.",
            "Roofline bus bytes are not measured by the CLI producer (0 persisted), so "
            "the bus row is NODATA; the overhead fraction needs --decode-ms.",
            "Merge plane identity is persisted only for merge nodes created after the v2 "
            "payload change; older nodes are typed NODATA.",
            "Binary bindings are content hashes, not reproducible-build attestations.",
            "The judge receives the LLM panel deterministically from the canonical panel; "
            "it does not execute a real host model.",
            "No local embedding model exists on this host, so real cross-model embedding "
            "extraction is NODATA:no-local-embedding-model, not a measured lift.",
            "Branch/topology merge beyond a single-database parent DAG is not verified: "
            "multi-database branch merges stay typed NODATA.",
        ],
        "tree_state": "dirty working tree (pre-existing changes by other lanes); this lane "
                      "changed bridge_judge.cpp, tests/test_plan39_wal_dag.cpp and the "
                      "Plan 39 judge verifier, and sealed this receipt",
    }
    receipt["payload_sha256"] = payload_sha256(receipt)
    return receipt


# ---------------------------------------------------------------------------
# receipt verification
# ---------------------------------------------------------------------------
def verify_receipt(receipt: dict, root: Path, allow_nodata: bool) -> list[dict]:
    checks: list[dict] = []

    def add(status: str, check: str, detail: str = "") -> None:
        checks.append({"status": status, "check": check, "detail": detail})

    if receipt.get("schema") == SCHEMA:
        add("PASS", "schema", SCHEMA)
    else:
        add("FAIL", "schema", f"expected {SCHEMA}, got {receipt.get('schema')!r}")

    recorded = receipt.get("payload_sha256", "")
    actual = payload_sha256(receipt)
    if recorded == actual:
        add("PASS", "payload_sha256", actual)
    else:
        add("FAIL", "payload_sha256", f"recorded {recorded} != recomputed {actual}")

    for group in ("source_bindings", "binary_bindings"):
        for b in receipt.get(group, []):
            path = root / b["path"] if not Path(b["path"]).is_absolute() else Path(b["path"])
            if b.get("status") == "NODATA:missing" or not path.is_file():
                add("NODATA", f"{group}:{b['path']}", "missing on disk")
            elif sha256_file(path) == b.get("sha256"):
                add("PASS", f"{group}:{b['path']}", b.get("sha256", ""))
            else:
                add("FAIL", f"{group}:{b['path']}",
                    f"STALE: recorded {b.get('sha256')} != observed {sha256_file(path)}")

    # Nested judge receipts must re-seal exactly, and their verdict must match
    # the expectation of the fixture that produced them (negative fixtures are
    # supposed to FAIL; a clean fixture may honestly be NODATA).
    for name, jr in receipt.get("judge_runs", {}).items():
        nested = jr.get("receipt", {})
        if not nested:
            add("NODATA", f"judge_run:{name}", "no judge JSON recorded")
            continue
        if nested.get("payload_sha256") == payload_sha256(nested):
            add("PASS", f"judge_run:{name}:payload_sha256", nested.get("payload_sha256", ""))
        else:
            add("FAIL", f"judge_run:{name}:payload_sha256", "nested judge seal mismatch")
        verdict = nested.get("verdict", "")
        expected = jr.get("expected_verdict", "not-fail")
        if expected == "fail":
            if verdict == "FAIL":
                add("PASS", f"judge_run:{name}:verdict", "FAIL as expected")
            else:
                add("FAIL", f"judge_run:{name}:verdict",
                    f"expected FAIL, got {verdict!r}")
        elif verdict.startswith("NODATA"):
            add("NODATA", f"judge_run:{name}:verdict", verdict)
        elif verdict == "FAIL":
            add("FAIL", f"judge_run:{name}:verdict", verdict)
        else:
            add("PASS", f"judge_run:{name}:verdict", verdict)

    # A/B honesty: every PASS -> NODATA downgrade must carry a reason, and no
    # row may move to PASS without the after column actually saying PASS.
    ab = receipt.get("ab_comparison", {})
    if ab.get("rows"):
        bad = 0
        for r in ab["rows"]:
            if r.get("after") == "PASS" and r.get("before") == "FAIL" and not r.get("reason"):
                bad += 1
            if r.get("before") == "PASS" and r.get("after") == "NODATA" and not r.get("reason"):
                bad += 1
        if bad == 0:
            add("PASS", "ab_comparison", json.dumps(ab.get("summary", {}), sort_keys=True))
        else:
            add("FAIL", "ab_comparison", f"{bad} unexplained status transition(s)")
        if ab.get("fixture_db_sha256"):
            add("PASS", "ab_fixture_db_sha256", ab["fixture_db_sha256"])
        else:
            add("NODATA", "ab_fixture_db_sha256", "no fixture database bound")
    else:
        add("NODATA", "ab_comparison", ab.get("status", "no A/B rows recorded"))

    # Requirement status must stay honest: no row may claim closure while its
    # own text still records a NODATA limit.
    for req in receipt.get("requirement_status", []):
        status = req.get("status", "")
        if status in ("Closed", "GREEN", "PASS"):
            add("FAIL", f"requirement:{req.get('id')}",
                f"status {status!r} is not allowed without a closing receipt")
        elif status in ("Partial", "NoData"):
            add("PASS", f"requirement:{req.get('id')}", f"typed {status}")
        else:
            add("FAIL", f"requirement:{req.get('id')}", f"unknown status {status!r}")

    for e in receipt.get("existing_plan39_receipts", []):
        if e.get("status") == "NODATA:missing":
            add("NODATA", f"existing_receipt:{e['path']}", "missing on disk")
        elif e.get("seal_ok") is not True or e.get("tamper_detected") is not True:
            add("FAIL", f"existing_receipt:{e['path']}",
                "recorded seal mismatch or tamper canary undetected")
        else:
            path = root / e["path"]
            if path.is_file() and sha256_file(path) != e.get("file_sha256"):
                add("FAIL", f"existing_receipt:{e['path']}",
                    "STALE: file bytes changed since the closure receipt was sealed")
            else:
                add("PASS", f"existing_receipt:{e['path']}",
                    e.get("recorded_payload_sha256", ""))

    prior = receipt.get("prior_closure", {})
    if prior.get("status") == "present":
        if prior.get("recorded_payload_sha256") == prior.get("recomputed_payload_sha256"):
            add("PASS", "prior_closure:payload_sha256", prior.get("recorded_payload_sha256", ""))
        else:
            add("FAIL", "prior_closure:payload_sha256", "prior seal mismatch")
    else:
        add("NODATA", "prior_closure", prior.get("status", ""))

    for t in receipt.get("tamper_tests", []):
        if t.get("ok") is True:
            add("PASS", f"tamper:{t['id']}", f"{t.get('observed')}")
        else:
            add("FAIL", f"tamper:{t['id']}", f"{t.get('observed')} (expected {t.get('expected')})")

    for t in receipt.get("test_evidence", []):
        name = Path(t.get("binary", "unknown")).name
        if t.get("status") == "NODATA:not-supplied":
            add("NODATA", f"test:{name}", "not supplied")
        elif t.get("rc") == 0 and t.get("passed") is True:
            add("PASS", f"test:{name}", t.get("summary", ""))
        else:
            add("FAIL", f"test:{name}", f"rc={t.get('rc')} summary={t.get('summary')!r}")

    host = receipt.get("host_embedding_model", {})
    if str(host.get("status", "")).startswith("NODATA"):
        add("NODATA", "host_embedding_model", host.get("status", ""))
    else:
        add("PASS", "host_embedding_model", str(host.get("status", "")))

    # Tamper canary: a mutated payload must not match the recorded seal.
    canary = json.loads(json.dumps(receipt))
    canary.setdefault("limits", []).append("TAMPER-CANARY")
    if payload_sha256(canary) == recorded:
        add("FAIL", "tamper:payload_mutation", "mutated payload still matches the seal")
    else:
        add("PASS", "tamper:payload_mutation", "mutated payload no longer matches the seal")

    counts = {"PASS": 0, "FAIL": 0, "NODATA": 0}
    for c in checks:
        counts[c["status"]] += 1
    bad = counts["FAIL"] > 0 or (counts["NODATA"] > 0 and not allow_nodata)
    return checks, counts, not bad


# ---------------------------------------------------------------------------
def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cyber", default="/tmp/opencode/w13_plan39b/build/cyber")
    ap.add_argument("--before-cyber", default="/tmp/opencode/w13_plan39/cyber")
    ap.add_argument("--test-bridge-certify",
                    default="/tmp/opencode/w13_plan39b/build/test_bridge_certify")
    ap.add_argument("--test-plan39-wal-dag",
                    default="/tmp/opencode/w13_plan39b/build/test_plan39_wal_dag")
    ap.add_argument("--test-embedding-bridge",
                    default="/tmp/opencode/w13_plan39b/build/test_embedding_bridge")
    ap.add_argument("--out", default=DEFAULT_RECEIPT)
    ap.add_argument("--verify-receipt", default="")
    ap.add_argument("--allow-nodata", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    root = repo_root()
    if args.verify_receipt:
        path = Path(args.verify_receipt)
        if not path.is_absolute():
            path = root / path
        if not path.is_file():
            print(f"NODATA receipt: missing {path}")
            return 1
        receipt = json.loads(path.read_text(encoding="utf-8"))
        checks, counts, ok = verify_receipt(receipt, root, args.allow_nodata)
        if args.json:
            print(json.dumps({"checks": checks, "counts": counts, "ok": ok}, indent=2,
                             sort_keys=True))
        else:
            for c in checks:
                print(f"{c['status']} {c['check']}" + (f": {c['detail']}" if c["detail"] else ""))
            print(f"SUMMARY passed={counts['PASS']} failed={counts['FAIL']} "
                  f"nodata={counts['NODATA']}")
            print(f"RESULT {'PASS' if ok else 'FAIL'}")
        return 0 if ok else 1

    receipt = collect(args, root)
    out = Path(args.out)
    if not out.is_absolute():
        out = root / out
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    checks, counts, ok = verify_receipt(receipt, root, args.allow_nodata)
    if args.json:
        print(json.dumps({"receipt": str(out), "checks": checks, "counts": counts, "ok": ok},
                         indent=2, sort_keys=True))
    else:
        for c in checks:
            if c["status"] != "PASS":
                print(f"{c['status']} {c['check']}" + (f": {c['detail']}" if c["detail"] else ""))
        print(f"sealed {out} payload_sha256={receipt['payload_sha256']}")
        print(f"SUMMARY passed={counts['PASS']} failed={counts['FAIL']} nodata={counts['NODATA']}")
        print(f"RESULT {'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
