#!/usr/bin/env python3
"""Independent verifier for the Plan 41 long-horizon autonomous R&D closure.

Checks:
  * schema/plan identity and canonical payload_sha256 + tamper mutation;
  * every source_hashes and artifact_manifest entry matches bytes on disk;
  * all 24 LH-01..LH-24 requirement_closure rows carry typed before/after
    status tokens (OBSERVED/PARTIAL/TARGET/PROOF-OBL/NODATA:...) and evidence;
  * gap_closures and controls are typed (never a bare pass) with evidence;
  * tests_run are PASS with logs present in artifact_manifest;
  * re-invokes the independent campaign verifier against all four evidence
    directories (and re-checks byte-identical resume comparison), comparing
    its recomputed metrics/seals with the receipt's campaign_metrics.

Exit codes: 0 verified, 3 verification failure, 4 invocation/IO error.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

CANON = (
    "sha256(json.dumps(receipt_without_payload_sha256, sort_keys=True, "
    "separators=(',',':'), ensure_ascii=True))"
)
TYPED_PREFIXES = ("OBSERVED", "PARTIAL", "TARGET", "PROOF-OBL", "MODEL", "NODATA:", "RETIRED")


def canonical_sha256(obj: dict) -> str:
    blob = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def file_sha(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--receipt", required=True, type=Path)
    ap.add_argument("--repo-root", required=True, type=Path)
    ap.add_argument("--skip-campaign-recompute", action="store_true")
    args = ap.parse_args()
    root: Path = args.repo_root
    try:
        receipt = json.loads(args.receipt.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        print(f"NODATA:receipt-unreadable:{exc}")
        return 4
    problems: list[str] = []

    def fail(msg: str) -> None:
        problems.append(msg)

    if receipt.get("schema") != "cyber.plan41.long_horizon_autonomous_rd_closure.v1":
        fail(f"unexpected schema {receipt.get('schema')!r}")
    if receipt.get("plan") != 41:
        fail(f"unexpected plan {receipt.get('plan')!r}")
    if receipt.get("payload_sha256_canonicalization") != CANON:
        fail("declaration canonicalization text mismatch")
    if receipt.get("quantum_speedup_claimed") is not False:
        fail("quantum_speedup_claimed must be false")
    if receipt.get("llm_reasoning_claimed") is not False:
        fail("llm_reasoning_claimed must be false")

    payload = {k: v for k, v in receipt.items() if k != "payload_sha256"}
    actual = canonical_sha256(payload)
    claimed = receipt.get("payload_sha256", "")
    if claimed != actual:
        fail(f"payload_sha256 mismatch claimed={claimed} actual={actual}")

    tamper = receipt.get("tamper_check", {})
    tampered = dict(payload)
    tampered["plan"] = 42
    if canonical_sha256(tampered) == actual:
        fail("tamper check did not change payload digest")
    if tamper.get("rejected") is not True:
        fail("tamper_check.rejected is not true")

    for entry in receipt.get("source_hashes", []):
        rel = entry.get("path")
        want = entry.get("sha256")
        if not rel or not want:
            fail(f"malformed source_hashes entry {entry!r}")
            continue
        p = root / rel
        if not p.is_file():
            fail(f"missing source file {rel}")
        elif file_sha(p) != want:
            fail(f"source hash mismatch {rel}")

    manifest = receipt.get("artifact_manifest", [])
    if len(manifest) != receipt.get("artifact_manifest_count"):
        fail("artifact_manifest_count mismatch")
    for entry in manifest:
        rel = entry.get("path")
        want = entry.get("sha256")
        if not rel or not want:
            fail(f"malformed artifact entry {entry!r}")
            continue
        p = root / rel if not Path(rel).is_absolute() else Path(rel)
        if not p.is_file():
            fail(f"missing artifact {rel}")
        elif file_sha(p) != want:
            fail(f"artifact hash mismatch {rel}")

    reqs = receipt.get("requirement_closure", [])
    ids = [r.get("id") for r in reqs]
    expected_ids = [f"LH-{i:02d}" for i in range(1, 25)]
    if sorted(ids) != expected_ids:
        fail(f"requirement_closure ids mismatch: {sorted(ids)}")
    for r in reqs:
        for field in ("before_status", "after_status"):
            st = str(r.get(field, ""))
            if not st.startswith(TYPED_PREFIXES):
                fail(f"{r.get('id')} {field} untyped: {st!r}")
            if st.rstrip().startswith("NODATA:") and len(st) <= len("NODATA:"):
                fail(f"{r.get('id')} {field} bare NODATA")
        if not r.get("evidence"):
            fail(f"{r.get('id')} has no evidence")

    for grp in ("gap_closures", "controls"):
        rows = receipt.get(grp, [])
        if not rows:
            fail(f"no {grp} entries")
        for r in rows:
            st = str(r.get("status", ""))
            if not st.startswith(TYPED_PREFIXES):
                fail(f"{grp} {r.get('id')} untyped status {st!r}")
            if not r.get("evidence"):
                fail(f"{grp} {r.get('id')} has no evidence")

    manifest_paths = {e.get("path") for e in manifest}
    for t in receipt.get("tests_run", []):
        if t.get("status") != "PASS":
            fail(f"test {t.get('name')} not PASS: {t.get('status')}")
        if "0 failed" not in str(t.get("result", "")) and "passed" not in str(t.get("result", "")):
            fail(f"test {t.get('name')} result lacks pass evidence: {t.get('result')!r}")
        if t.get("log") not in manifest_paths:
            fail(f"test {t.get('name')} log absent from artifact_manifest")

    campaigns = receipt.get("campaign_metrics", {})
    for name in ("main_full", "main_resume", "null_control", "budget_stop"):
        if name not in campaigns:
            fail(f"missing campaign_metrics {name}")
            continue
        if campaigns[name].get("independent_verifier_ok") is not True:
            fail(f"{name} independent_verifier_ok not true")
        log_rel = campaigns[name].get("verifier_log")
        if log_rel not in manifest_paths:
            fail(f"{name} verifier log absent from artifact_manifest")

    if not args.skip_campaign_recompute:
        evidence = root / "reports/receipts/plan41_long_horizon_autonomous_rd_evidence"
        verifier = root / "scripts/verify/verify_plan41_autonomous_rd_campaign.py"
        runs = [
            ("main_full", ["--campaign-dir", str(evidence / "main_full"),
                           "--expect-status", "promoted"]),
            ("main_resume", ["--campaign-dir", str(evidence / "main_resume"),
                             "--expect-status", "promoted",
                             "--compare-dir", str(evidence / "main_full")]),
            ("null_control", ["--campaign-dir", str(evidence / "null_control"),
                              "--expect-status", "retired", "--expect-null-control"]),
            ("budget_stop", ["--campaign-dir", str(evidence / "budget_stop"),
                             "--expect-status", "budget-exhausted"]),
        ]
        for name, extra in runs:
            proc = subprocess.run(
                [sys.executable, str(verifier), "--repo-root", str(root), "--json", *extra],
                capture_output=True, text=True, timeout=300)
            if proc.returncode != 0:
                fail(f"campaign verifier failed for {name}: rc={proc.returncode} {proc.stdout[-800:]}")
                continue
            try:
                live = json.loads(proc.stdout.strip().splitlines()[-1])
            except Exception as exc:  # noqa: BLE001
                fail(f"campaign verifier output unparsable for {name}: {exc}")
                continue
            claim = campaigns[name]
            for lk, ck in (("status", "status"), ("verdict", "verdict"),
                           ("plan41_verdict", "plan41_verdict"),
                           ("ledger_tip", "ledger_tip_sha256"),
                           ("trials_sha256", "trials_sha256"),
                           ("n_trials", "n_trials"),
                           ("cycles_completed", "cycles_completed"),
                           ("tokens_spent", "tokens_spent"),
                           ("tokens_budget", "tokens_budget"),
                           ("e_value", "e_value"), ("lift_pp", "lift_pp"),
                           ("checks", "independent_verifier_checks")):
                if live.get(lk) != claim.get(ck):
                    fail(f"{name} live {lk}={live.get(lk)!r} != receipt {ck}={claim.get(ck)!r}")

    if problems:
        print("RED:plan41-long-horizon-autonomous-rd-closure-verification-failed")
        for p in problems:
            print(f"  - {p}")
        return 3
    print("OK:plan41-long-horizon-autonomous-rd-closure-verified")
    print(f"  payload_sha256={actual}")
    print(f"  requirements={len(reqs)} sources={len(receipt.get('source_hashes', []))} "
          f"artifacts={len(manifest)} controls={len(receipt.get('controls', []))}")
    for name in ("main_full", "main_resume", "null_control", "budget_stop"):
        c = campaigns[name]
        print(f"  {name}: status={c['status']} verdict={c['verdict']} plan41={c['plan41_verdict']} "
              f"cycles={c['cycles_completed']} trials={c['n_trials']} e={c['e_value']} "
              f"tip={c['ledger_tip_sha256']} checks={c['independent_verifier_checks']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
