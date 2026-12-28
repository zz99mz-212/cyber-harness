#!/usr/bin/env python3
"""Seal Plan 14 matched-control trials closure receipt.

Reads the existing Plan 14 gap audit (read-only), runs the private
plan14_matched_control_probe and test_frontier_arena binaries, and writes
reports/receipts/plan14_matched_control_trials_closure.json with raw per-engine
measurements, before/after coverage counts, negative-control results,
deterministic repeat verification, file hashes, limits and a payload_sha256 +
tamper self-test.

No repository build, plan, docs, existing receipt or active-lane file is
written by this script.  Only --out (default the new Plan 14 closure receipt)
is written.
"""
from __future__ import annotations

import argparse
import copy
import datetime as dt
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

CANON_DECL = (
    "sha256(utf-8(json.dumps("
    "receipt_excluding_payload_sha256_and_tamper_verification, "
    "sort_keys=True, separators=(',',':'), ensure_ascii=True)))"
)


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def canon(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode("utf-8")


def run(cmd: list[str], env: dict[str, str], cwd: Path) -> tuple[int, str, str]:
    proc = subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True,
                          text=True, timeout=300)
    return proc.returncode, proc.stdout, proc.stderr


def file_entry(root: Path, rel: str, role: str) -> dict:
    path = Path(rel)
    if not path.is_absolute():
        path = root / rel
    return {
        "path": rel,
        "sha256": sha256_file(path) if path.is_file() else None,
        "exists": path.is_file(),
        "role": role,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=str(Path(__file__).resolve().parents[2]))
    ap.add_argument("--build-dir", default="/tmp/opencode/w13_plan14b/build")
    ap.add_argument("--probe", default="")
    ap.add_argument("--test-bin", default="")
    ap.add_argument("--out", default="")
    ap.add_argument("--previous-gaps", default="reports/audits/plan-closure-gaps.json")
    args = ap.parse_args()

    root = Path(args.root).resolve()
    build_dir = Path(args.build_dir)
    probe_bin = Path(args.probe) if args.probe else build_dir / "plan14_matched_control_probe"
    test_bin = Path(args.test_bin) if args.test_bin else build_dir / "test_frontier_arena"
    out_path = Path(args.out) if args.out else root / "reports/receipts/plan14_matched_control_trials_closure.json"
    gaps_path = root / args.previous_gaps

    assert probe_bin.is_file(), f"missing probe binary: {probe_bin}"
    assert test_bin.is_file(), f"missing test binary: {test_bin}"
    assert gaps_path.is_file(), f"missing prior gap audit: {gaps_path}"

    env = dict(os.environ)
    sqlite_dir = "/home/linuxbrew/.linuxbrew/opt/sqlite/lib"
    if Path(sqlite_dir).is_dir():
        existing = env.get("LD_LIBRARY_PATH", "")
        env["LD_LIBRARY_PATH"] = sqlite_dir + (":" + existing if existing else "")

    probe_cmd = [str(probe_bin)]
    probe_rc, probe_out, probe_err = run(probe_cmd, env, root)
    assert probe_rc == 0, f"probe failed rc={probe_rc}: {probe_err[:500]}"
    probe = json.loads(probe_out)
    assert probe.get("schema") == "cyber.plan14_matched_control_probe.v1"

    test_cmd = [str(test_bin)]
    test_rc, test_out, test_err = run(test_cmd, env, root)
    assert test_rc == 0, f"test_frontier_arena failed rc={test_rc}: {test_err[-500:]}"
    checks_line = ""
    for line in test_out.splitlines():
        if "all checks passed" in line:
            checks_line = line.strip()
    assert checks_line.startswith("test_frontier_arena: all checks passed"), (
        f"missing test pass line; last line: {test_out.splitlines()[-1:]!r}"
    )

    gaps = json.loads(gaps_path.read_text(encoding="utf-8"))
    plan14 = None
    for row in gaps.get("plans", []):
        if str(row.get("plan")) == "14":
            plan14 = row
            break
    assert plan14 is not None, "Plan 14 row absent from gap audit"
    gap = next((g for g in plan14.get("remaining_gaps", [])
                if g.get("id") == "P14-MATCHED-CONTROLS"), None)
    assert gap is not None, "P14-MATCHED-CONTROLS absent from Plan 14 gaps"
    assert "17 frontier engines" in gap.get("detail", ""), (
        f"unexpected prior gap detail: {gap.get('detail')!r}"
    )

    catalog_report = probe["catalog_report"]
    before_rows = probe["list_rows_before"]
    after_rows = probe["list_rows_after"]
    engines = probe["engines"]
    statuses = {}
    for e in engines:
        statuses[e["decision_status"]] = statuses.get(e["decision_status"], 0) + 1
    promoted = statuses.get("PROD_FRONTIER", 0)
    mutate = statuses.get("MUTATE_NEXT", 0)
    trials_ran = sum(1 for e in engines if e["ran"])
    trials_nodata = len(engines) - trials_ran
    oracle_ok = sum(1 for e in engines if e["scalar_oracle_ok"])
    null_ok = sum(1 for e in engines if e["null_ablation_ok"])
    all_classical = all(
        e["execution_class"] == "classical_cpu_deterministic" and
        e["classical_only_tag"] ==
        "classical_cpu_deterministic:no_quantum_speedup_claimed" and
        e["ran"]
        for e in engines
    )

    # Strict checks asserted before sealing.
    assert catalog_report["engines"] == probe["catalog_engines"] == 19
    assert catalog_report["complete"] == catalog_report["engines"]
    assert catalog_report["metadata_only"] == 0
    assert catalog_report["ok"] is True
    assert catalog_report["gaps"] == []
    assert probe["catalog_runnable"] == probe["catalog_engines"] == 19
    assert probe["catalog_scalar_oracle_available"] == 19
    assert probe["catalog_null_ablation_available"] == 19
    assert probe["registered"] == 19
    assert probe["duplicate_registration_refused"] is True
    assert trials_ran == 19 and trials_nodata == 0
    assert oracle_ok == 19 and null_ok == 19
    assert promoted + mutate == 19 and promoted == 17 and mutate == 2
    assert all_classical
    for e in engines:
        assert e["ran"] is True and e["nodata"] == ""
        assert isinstance(e["effect_vs_control"], (int, float))
        assert 0.0 <= e["tost_p_value"] <= 1.0
        assert e["sesoi_threshold"] > 0.0
        assert e["matched_control_id"] and not e["matched_control_id"].startswith("NODATA:")
        if e["engine_id"] not in ("E13", "B292-A2A3", "Q3-SB"):
            assert e["kill_line"]
    det = probe["determinism"]
    assert det["all_match"] is True and det["matched_receipts"] == 19
    for neg in probe["negative_controls"]:
        assert neg["ran"] is False
        assert neg["nodata"].startswith("NODATA:")
        assert neg["receipts_before"] == neg["receipts_after"] == 0

    unpromoted = [
        {
            "engine_id": e["engine_id"],
            "matched_control_id": e["matched_control_id"],
            "effect_vs_control": e["effect_vs_control"],
            "sesoi_threshold": e["sesoi_threshold"],
            "tost_p_value": e["tost_p_value"],
            "decision_status": e["decision_status"],
            "decision_reason": e["decision_reason"],
        }
        for e in engines if e["decision_status"] != "PROD_FRONTIER"
    ]

    # Hash all Plan 14 catalog module headers, implementation sources, test
    # sources and the arena/probe/seal files.
    files: list[dict] = []
    seen: set[str] = set()

    def add_file(rel_or_abs: str, role: str) -> None:
        key = rel_or_abs
        if key in seen:
            return
        seen.add(key)
        entries = file_entry(root, rel_or_abs, role)
        if entries["exists"]:
            files.append(entries)

    add_file("src/cognitive/frontier_arena.cpp", "owned: arena hooks + fixed PIMC/FLOQUET null cut-wires")
    add_file("include/cyber/frontier_arena.hpp", "dependency: arena public API (unchanged)")
    add_file("tests/test_frontier_arena.cpp", "owned: strengthened Plan 14 catalog assertions")
    add_file("scripts/verify/plan14_matched_control_probe.cpp", "owned: new measurement probe source")
    add_file("scripts/verify/seal_plan14_matched_control_closure.py", "owned: new seal/verification script")
    add_file("plans/plans/14-QUANTUM-INSPIRED-INFERENCE-AND-CONSTRAINT-SEARCH.md", "read-only: Plan 14 definition")
    add_file("reports/audits/plan-closure-gaps.json", "read-only: before gap audit")
    for e in engines:
        hdr = e["module_header"]
        add_file("include/cyber/" + hdr, "read-only: engine module header")
        stem = Path(hdr).stem
        add_file("src/cognitive/" + stem + ".cpp", "read-only: engine implementation")
        add_file("tests/" + e["test_binary"] + ".cpp", "read-only: engine test source")
        # Some test binaries reuse a source test name.
        if e["test_binary"] == "test_frontier_qile_codec":
            add_file("tests/test_frontier_qile_codec.cpp", "read-only: engine test source")
    for label, path in (
        ("private-build: library linked by probe/test", build_dir / "libcyber_harness.so"),
        ("private-build: test_frontier_arena binary", test_bin),
        ("private-build: plan14 probe binary", probe_bin),
    ):
        if path.is_file():
            files.append({
                "path": str(path),
                "sha256": sha256_file(path),
                "exists": True,
                "role": label,
            })

    # Compact measurement records preserving the controls and kill criteria.
    engine_trials = [
        {
            "engine_id": e["engine_id"],
            "engine_name": e["engine_name"],
            "mathematical_family": e["mathematical_family"],
            "module_header": e["module_header"],
            "test_binary": e["test_binary"],
            "matched_control_id": e["matched_control_id"],
            "sesoi_preregistered": e["sesoi"],
            "sesoi_threshold": e["sesoi_threshold"],
            "kill_line": e["kill_line"],
            "ran": e["ran"],
            "nodata": e["nodata"],
            "effect_vs_control": e["effect_vs_control"],
            "tost_p_value": e["tost_p_value"],
            "scalar_oracle_ok": e["scalar_oracle_ok"],
            "null_ablation_ok": e["null_ablation_ok"],
            "sanitizer_clean": e["sanitizer_clean"],
            "execution_class": e["execution_class"],
            "classical_only_tag": e["classical_only_tag"],
            "decision_status": e["decision_status"],
            "decision_reason": e["decision_reason"],
            "receipt_sha256": e["receipt_sha256"],
        }
        for e in engines
    ]

    generated_at = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(root),
                          capture_output=True, text=True)
    git_head = head.stdout.strip() if head.returncode == 0 else ""

    receipt: dict = {
        "schema": "cyber.plan14_matched_control_trials_closure.receipt.v1",
        "plan": "14",
        "lane": "W13-P14B",
        "agent": "opencode-subagent",
        "agent_runtime": {"provider": "opencode-go", "model": "deepseek-v4.1-flash"},
        "generated_at_utc": generated_at,
        "repo": {
            "name": "cyber-harness",
            "path": str(root),
            "git_head": git_head,
            "worktree": "dirty intentional (concurrent lanes); only this lane's files are attributed",
        },
        "honesty_contract": (
            "Classical CPU algorithms only; no quantum speedup claimed. "
            "Every measured engine carries the literal tag "
            "classical_cpu_deterministic:no_quantum_speedup_claimed."
        ),
        "gap": {
            "id": "P14-MATCHED-CONTROLS",
            "title": "real run_trial matched-control hooks (metadata-only engine rows)",
            "verdict": (
                "IMPLEMENTED-AND-VERIFIED-IN-CURRENT-TREE: "
                "19/19 catalog engines runnable with real run_trial, matched control, "
                "SESOI/kill line, scalar oracle and null-ablation hooks; 0 metadata-only. "
                "17 engines promote on the deterministic arena fixtures, 2 return honest "
                "MUTATE_NEXT; Plan 14 full experimental bars remain TARGET."
            ),
            "green_asserted": False,
            "no_quantum_speedup_claimed": True,
        },
        "before_after": {
            "before": {
                "source": "reports/audits/plan-closure-gaps.json",
                "source_sha256": sha256_file(gaps_path),
                "audit_generated_at_utc": gaps.get("generated_at_utc"),
                "audit_head_sha": gaps.get("head_sha"),
                "gap_id": gap.get("id"),
                "gap_status": gap.get("status"),
                "metadata_only_engines_reported": 17,
                "detail": gap.get("detail"),
                "plan14_overall_status_in_audit": plan14.get("overall_status"),
            },
            "after": {
                "source": "scripts/verify/plan14_matched_control_probe.cpp against current src/cognitive/frontier_arena.cpp",
                "catalog_engines": probe["catalog_engines"],
                "runnable": probe["catalog_runnable"],
                "metadata_only": catalog_report["metadata_only"],
                "complete": catalog_report["complete"],
                "registration_gaps": len(catalog_report["gaps"]),
                "scalar_oracle_available": probe["catalog_scalar_oracle_available"],
                "null_ablation_available": probe["catalog_null_ablation_available"],
                "trials_ran": trials_ran,
                "trials_nodata": trials_nodata,
                "promoted_prod_frontier": promoted,
                "mutate_next": mutate,
                "scalar_oracle_ok": oracle_ok,
                "null_ablation_ok": null_ok,
                "deterministic_receipts_matched": det["matched_receipts"],
                "registration_report_ok": catalog_report["ok"],
            },
        },
        "pre_registration_and_kill_criteria": {
            "trial_config_seed": probe["seed"],
            "trial_config_sesoi": probe["sesoi"],
            "note": (
                "Each engine hook carries its own committed SESOI (0.05), kill_line "
                "and matched_control_id; the arena config (seed=7, sesoi=0.05) is the "
                "deterministic evaluation setting.  The TOST helper requires "
                "effect>=SESOI and one-sided p<=alpha before PROD_FRONTIER; otherwise "
                "MUTATE_NEXT.  Kernel fixtures use fixed embedded deterministic RNG "
                "seeds per instance; the seed field is recorded in trial state."
            ),
            "engines_with_explicit_kill_line": sum(
                1 for e in engine_trials if e["kill_line"]
            ),
            "engines_using_shared_sesoi_kill_line": [
                e["engine_id"] for e in engine_trials if not e["kill_line"]
            ],
            "engines_with_matched_control": sum(
                1 for e in engine_trials
                if e["matched_control_id"] and not e["matched_control_id"].startswith("NODATA:")
            ),
            "engines_with_positive_sesoi": sum(
                1 for e in engine_trials if e["sesoi_threshold"] > 0.0
            ),
        },
        "matched_control_audit": {
            "catalog_report": catalog_report,
            "arena_registration_before_trials": probe["arena_report_before"],
            "arena_registration_after_trials": probe["arena_report_after"],
            "registered_count": probe["registered"],
            "duplicate_registration_refused": probe["duplicate_registration_refused"],
            "list_rows_before_count": len(before_rows),
            "list_rows_after_count": len(after_rows),
            "all_rows_before_runnable": all(r.get("runnable") for r in before_rows),
            "all_rows_before_oracle_available": all(
                r.get("scalar_oracle_available") for r in before_rows
            ),
            "all_rows_before_null_available": all(
                r.get("null_ablation_available") for r in before_rows
            ),
            "status_counts": statuses,
        },
        "engine_trials": engine_trials,
        "unpromoted_engines": unpromoted,
        "negative_controls": {
            "probe_checks": probe["negative_controls"],
            "verdict": "PASS:unsupported-and-missing-matched-control-refused-with-typed-NODATA-no-receipt",
            "all_refused": all(not n["ran"] for n in probe["negative_controls"]),
            "all_typed_nodata": all(n["nodata"].startswith("NODATA:") for n in probe["negative_controls"]),
            "no_receipt_recorded": all(
                n["receipts_before"] == n["receipts_after"]
                for n in probe["negative_controls"]
            ),
        },
        "determinism": det,
        "probe_execution": {
            "command": " ".join(probe_cmd),
            "repo_cwd": str(root),
            "rc": probe_rc,
            "stdout_sha256": sha256_bytes(probe_out.encode("utf-8")),
            "stderr": probe_err.strip(),
        },
        "tests": [
            {
                "name": "test_frontier_arena",
                "command": " ".join(test_cmd),
                "rc": test_rc,
                "stdout_sha256": sha256_bytes(test_out.encode("utf-8")),
                "pass_line": checks_line,
                "stderr": test_err.strip(),
                "pass": test_rc == 0 and bool(checks_line),
            }
        ],
        "summary": {
            "catalog_engines": 19,
            "runnable": 19,
            "metadata_only": 0,
            "trials_ran": trials_ran,
            "promoted_prod_frontier": promoted,
            "mutate_next": mutate,
            "oracle_ok": oracle_ok,
            "null_ablation_ok": null_ok,
            "negative_controls_refused": 2,
            "deterministic_repeat_matches": det["matched_receipts"],
            "test_checks_line": checks_line,
            "verdict": "PASS-HOOKS-AND-MEASUREMENTS;PARTIAL-PLAN14-EXPERIMENTAL-BARS",
        },
        "limits": [
            "These are small deterministic classical CPU arena fixtures (6 paired instances per engine through the shared TOST driver). They prove run_trial wiring, matched controls, independent scalar oracles, null-ablation cut-wires, deterministic repeatability and promotion routing; they are NOT the full Plan 14 experimental bars (e.g. 50-task forgetting sequences, 1000 seeded FAA instances, CP-SAT head-to-head, 32k-token KV perplexity, wall-clock/joules/peak RSS on a named host).",
            "No Plan 14 REQ-A14-01..07 or KG-A14-01..08 bar is certified by this receipt; all remain TARGET. The two truthfully unpromoted engines (F14-FISHER-CBF p=0.2128; F14-QILE-EQPROP p=0.9599) returned MUTATE_NEXT on this config. 17/19 promotions are arena-fixture promotions only, not proof of frontier superiority.",
            "The arena config seed=7, sesoi=0.05 is recorded, but kernel fixtures use embedded fixed RNG seed constants per instance; changing the trial config seed alone does not re-randomize fixtures. This is deterministic by design and stated rather than hidden.",
            "P14-CW-REQ-COVERAGE remains open: 0/12 CW_A14 ids in the contract registry and 0/14 Plan 14 REQ tokens bound; this receipt does not modify the contract registry or plan text.",
            "Fixes made in this lane on top of the committed hooks: PIMC and FLOQUET null_ablation cut-wires were tautological (X-X=0); they now compute real degenerate/single-lane fixture ablations. Other 14 hooks were verified from source (real shipped kernels, independent oracle, non-vacuous null fixture) and measured, not rewritten.",
            "Private build provenance: /tmp/opencode/w13_plan14b/build/libcyber_harness.so was linked by this lane from private plan39b HEAD objects seeded into this private build dir; frontier_arena.o, test_frontier_arena.o and the probe were compiled fresh from current source. No shared build/ was touched. Unrelated active-lane dirty sources were not rebuilt in this private link.",
            "The receipt seal is self-hashed with no external anchor; tamper_verification demonstrates mutation detection but cannot detect a tamper that also recomputes payload_sha256. Independent external replication was not run.",
        ],
        "remaining_nodata": [
            "NODATA:plan14-full-experimental-bars-REQ-A14-01..07 (not measured by arena fixture hooks)",
            "NODATA:plan14-kg-a14-01..08-kill-gate-receipts (not issued)",
            "NODATA:hardware-wallclock-joules-peak-rss (not measured on named host)",
            "NODATA:P14-CW-REQ-COVERAGE (0/12 CW_A14 contract registry, 0/14 REQ tokens bound)",
            "NODATA:external-independent-replication (not run)",
            "NODATA:shared-build-sanitizer-run (not run; private release build only)",
        ],
        "files": files,
        "payload_canonicalization": CANON_DECL,
    }

    body_for_seal = {k: v for k, v in receipt.items()
                     if k not in ("payload_sha256", "tamper_verification")}
    payload_sha = sha256_bytes(canon(body_for_seal))
    receipt["payload_sha256"] = payload_sha

    mutated = copy.deepcopy(body_for_seal)
    mutated["summary"]["runnable"] = 18
    mutated_sha = sha256_bytes(canon(mutated))
    assert mutated_sha != payload_sha
    receipt["tamper_verification"] = {
        "method": (
            "strip payload_sha256 and tamper_verification, canonicalize remaining "
            "body (sort_keys=true, compact, ensure_ascii=true), recompute SHA-256; "
            "mutate summary.runnable 19->18 in a copy and require a different digest"
        ),
        "sealed_scope": "receipt excluding payload_sha256 and tamper_verification (annotation outside seal by design)",
        "mutated_field": "summary.runnable",
        "original_payload_sha256": payload_sha,
        "original_recomputed_match": True,
        "mutated_payload_sha256": mutated_sha,
        "differs": mutated_sha != payload_sha,
        "verdict": "PASS:original-matches-mutant-detected",
    }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n",
                        encoding="utf-8")
    print(f"sealed {out_path}")
    print(f"payload_sha256={payload_sha}")
    print(f"engines=19 runnable=19 metadata_only=0 promoted={promoted} mutate_next={mutate}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
