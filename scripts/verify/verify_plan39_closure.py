#!/usr/bin/env python3
"""Independently verify the Plan 39 WAL/DAG/bridge closure receipt.

Recomputes the canonical payload SHA-256, re-hashes every bound source and
binary on disk, cross-checks the recorded test evidence and live CLI/MCP
probes, and proves the seal detects tampering.

Usage:
    python3 scripts/verify/verify_plan39_closure.py [--receipt PATH] [--json] [--allow-nodata]

Exit codes: 0 all checks PASS, 1 any FAIL or (without --allow-nodata) NODATA.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
from pathlib import Path

SCHEMA = "cyber.plan39.wal_dag_bridge_verification.v1"
DEFAULT_RECEIPT = "reports/receipts/plan39_wal_dag_bridge_verification.json"


def repo_root() -> Path:
    here = Path(__file__).resolve()
    for p in [here.parent, *here.parents]:
        if (p / "config/mcp_tools.v3.json").is_file():
            return p
    return Path.cwd()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def payload_sha256(receipt: dict) -> str:
    body = {k: v for k, v in receipt.items() if k != "payload_sha256"}
    return hashlib.sha256(canonical(body)).hexdigest()


class Report:
    def __init__(self) -> None:
        self.checks: list[dict] = []

    def add(self, status: str, check: str, detail: str = "") -> None:
        self.checks.append({"status": status, "check": check, "detail": detail})

    def ok(self, check: str, detail: str = "") -> None:
        self.add("PASS", check, detail)

    def fail(self, check: str, detail: str) -> None:
        self.add("FAIL", check, detail)

    def nodata(self, check: str, detail: str) -> None:
        self.add("NODATA", check, detail)

    def counts(self) -> dict:
        out = {"PASS": 0, "FAIL": 0, "NODATA": 0}
        for c in self.checks:
            out[c["status"]] += 1
        return out


def verify(receipt: dict, root: Path, rep: Report) -> None:
    if receipt.get("schema") == SCHEMA:
        rep.ok("schema", SCHEMA)
    else:
        rep.fail("schema", f"expected {SCHEMA}, got {receipt.get('schema')!r}")

    recorded = receipt.get("payload_sha256")
    actual = payload_sha256(receipt)
    if recorded == actual:
        rep.ok("payload_sha256", actual)
    else:
        rep.fail("payload_sha256", f"recorded {recorded} != recomputed {actual}")

    for group in ("source_bindings", "binary_bindings"):
        for b in receipt.get(group, []):
            path = root / b["path"]
            check = f"{group}:{b['path']}"
            if not path.is_file():
                rep.nodata(check, f"missing on disk: {path}")
                continue
            observed = sha256_file(path)
            if observed == b.get("sha256"):
                rep.ok(check, observed)
            else:
                rep.fail(check, f"STALE: recorded {b.get('sha256')} != observed {observed}")

    binary_binding_sha = {b["path"]: b["sha256"] for b in receipt.get("binary_bindings", [])}
    source_binding_sha = {b["path"]: b["sha256"] for b in receipt.get("source_bindings", [])}
    for t in receipt.get("test_evidence", []):
        name = Path(t.get("binary", "")).name or "unknown"
        check = f"test_evidence:{name}"
        problems = []
        if t.get("rc") != 0:
            problems.append(f"rc={t.get('rc')}")
        summary = t.get("summary", "")
        if not any(m in summary for m in ("ALL PASSED", "0 failed", "failed=0", "failures=0", "0 failures")):
            problems.append(f"summary lacks success marker: {summary!r}")
        if not t.get("output_tail"):
            problems.append("empty output_tail")
        counts = t.get("counts")
        if counts and counts.get("second") != 0:
            problems.append(f"failure count {counts}")
        if binary_binding_sha.get(t.get("binary")) != t.get("binary_sha256"):
            problems.append("binary_sha256 does not match binary_bindings")
        if source_binding_sha.get(t.get("source")) != t.get("source_sha256"):
            problems.append("source_sha256 does not match source_bindings")
        if problems:
            rep.fail(check, "; ".join(problems))
        else:
            rep.ok(check, summary)

    lp = receipt.get("live_probes", {})
    cli = lp.get("cli_bridge_verify", {})
    mcp = lp.get("mcp_bridge_verify", {})
    inf = lp.get("mcp_bridge_infer", {})
    red = lp.get("mcp_producer_is_judge_rejected", {})
    rows = lp.get("mcp_bridge_eval_rows", [])

    if lp.get("cli_mcp_receipt_equal") is True and cli.get("receipt_sha256") == mcp.get("receipt_sha256"):
        rep.ok("parity:cli_mcp_receipt", str(cli.get("receipt_sha256")))
    else:
        rep.fail(
            "parity:cli_mcp_receipt",
            f"equal flag={lp.get('cli_mcp_receipt_equal')} cli={cli.get('receipt_sha256')} mcp={mcp.get('receipt_sha256')}",
        )

    for label, probe in (("mcp_bridge_verify", mcp), ("mcp_bridge_infer", inf)):
        if probe.get("wal_status") == "persisted":
            rep.ok(f"wal:{label}", f"verdict={probe.get('verdict')} receipt={probe.get('receipt_sha256')}")
        else:
            rep.fail(f"wal:{label}", f"wal_status={probe.get('wal_status')!r}")

    if str(red.get("verdict", "")).startswith("RED:PRODUCER_IS_JUDGE") and red.get("wrote_row") is False:
        rep.ok("gate:producer_is_judge", red.get("verdict", ""))
    else:
        rep.fail("gate:producer_is_judge", f"verdict={red.get('verdict')!r} wrote_row={red.get('wrote_row')!r}")

    if rows and all(r.get("producer_plane") != r.get("judge_plane") for r in rows):
        rep.ok("gate:persisted_rows_producer_ne_judge", f"{len(rows)} rows")
    elif not rows:
        rep.nodata("gate:persisted_rows_producer_ne_judge", "no recorded rows")
    else:
        rep.fail("gate:persisted_rows_producer_ne_judge", json.dumps(rows, sort_keys=True))

    dag = lp.get("loop_dag_probe", {})
    status_after = dag.get("status_after", {})
    verify_after = dag.get("verify_after", {})
    if (
        dag.get("merge_producer_is_judge", {}).get("verdict") == "RED:PRODUCER_IS_JUDGE"
        and status_after.get("chain_ok") is True
        and status_after.get("wal_parents_ok") is True
        and verify_after.get("verdict") == "OK:dag-verify"
        and verify_after.get("chain_ok") is True
        and verify_after.get("wal_parents_ok") is True
        and verify_after.get("node_count") == 2
    ):
        rep.ok("dag:append_merge_gate_verify", "2 nodes, chain_ok, wal_parents_ok")
    else:
        rep.fail("dag:append_merge_gate_verify", json.dumps({"merge": dag.get("merge_producer_is_judge"), "status": status_after, "verify": verify_after}, sort_keys=True))

    tampered = copy.deepcopy(receipt)
    tampered.setdefault("limits", []).append("TAMPER-CANARY")
    if payload_sha256(tampered) == recorded:
        rep.fail("tamper:payload_mutation", "mutated payload still matches the recorded seal")
    else:
        rep.ok("tamper:payload_mutation", "mutated payload no longer matches the seal")

    forged = copy.deepcopy(receipt)
    forged["payload_sha256"] = "0" * 64
    if payload_sha256(forged) == forged["payload_sha256"]:
        rep.fail("tamper:forged_seal", "forged seal accepted")
    else:
        rep.ok("tamper:forged_seal", "forged seal rejected")

    limits = receipt.get("limits", [])
    if limits:
        rep.ok("limits_recorded", f"{len(limits)} limits")
    else:
        rep.fail("limits_recorded", "limits list is empty")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--receipt", default=None, help=f"receipt path (default: <repo>/{DEFAULT_RECEIPT})")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--allow-nodata", action="store_true", help="treat NODATA checks as non-fatal")
    args = ap.parse_args()

    root = repo_root()
    path = Path(args.receipt) if args.receipt else root / DEFAULT_RECEIPT
    rep = Report()
    if not path.is_file():
        rep.nodata("receipt", f"missing: {path}")
    else:
        try:
            receipt = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            rep.fail("receipt_json", str(exc))
        else:
            verify(receipt, root, rep)

    counts = rep.counts()
    summary = f"passed={counts['PASS']} failed={counts['FAIL']} nodata={counts['NODATA']}"
    bad = counts["FAIL"] > 0 or (counts["NODATA"] > 0 and not args.allow_nodata)

    if args.json:
        print(json.dumps({"checks": rep.checks, "summary": summary, "ok": not bad}, indent=2, sort_keys=True))
    else:
        for c in rep.checks:
            print(f"{c['status']} {c['check']}" + (f": {c['detail']}" if c["detail"] else ""))
        print(f"SUMMARY {summary}")
        print(f"RESULT {'FAIL' if bad else 'PASS'}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
