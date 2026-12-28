#!/usr/bin/env python3
"""verify_plan13_residual_closure.py - read-only verification of the Plan 13 residual closure.

Verifies, without writing or rebuilding:
  * the receipt parses, declares its schema and self-seals under its declared
    canonicalization (json sort_keys=True separators=(',',':') ensure_ascii=True,
    UTF-8, SHA-256 over the object without payload_sha256);
  * every recorded source_sha256 binding matches the file on disk;
  * no advantage is claimed (classical CPU mechanisms only);
  * every before/after entry ends with fail == 0 and rc == 0;
  * the retirement reseal pointers agree with the payload_sha256 of the two
    retirement receipts on disk;
  * the diagnostics observation is proved and every recorded receipt is 64-hex;
  * the pending test registration carries exact edits (a pending item without
    the patch would be a silent gap) and the documented absences stay typed
    NODATA, never a pass;
  * a tamper on a COPY (flip advantage_claimed) is rejected by the seal.

Exit codes: 0 every check PASS, 1 any FAIL, 2 usage/runtime error.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve()
DEFAULT_REPO = SCRIPT_PATH.parents[2]
RECEIPT_REL = "reports/receipts/plan13_residual_closure.json"
PRIMARY_REL = "reports/receipts/plan13_sdm_hopfield_controls.json"
CLOSURE_REL = "reports/receipts/plan13_closure_retirement.json"
SEAL_FIELD = "payload_sha256"
EXPECTED_SCHEMA = "cyber.plan13.residual_closure.receipt.v1"
SHA64 = re.compile(r"^[0-9a-f]{64}$")


def canonical(obj, ensure_ascii: bool = True) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=ensure_ascii)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_file(path: Path):
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


class Report:
    def __init__(self) -> None:
        self.checks = []

    def add(self, cid: str, status: str, detail: str) -> None:
        self.checks.append({"id": cid, "status": status, "detail": detail})

    def counts(self) -> dict:
        return {s: sum(1 for c in self.checks if c["status"] == s)
                for s in ("PASS", "FAIL", "NODATA")}

    def rc(self) -> int:
        return 1 if self.counts()["FAIL"] else 0


def verify_seal(report: Report, receipt: dict) -> bool:
    claimed = receipt.get(SEAL_FIELD)
    if not isinstance(claimed, str) or not SHA64.fullmatch(claimed):
        report.add("receipt:seal", "FAIL",
                   f"{SEAL_FIELD} missing/invalid claimed={claimed!r}")
        return False
    body = {k: v for k, v in receipt.items() if k != SEAL_FIELD}
    got = sha256_hex(canonical(body, True))
    if got == claimed:
        report.add("receipt:seal", "PASS", f"{SEAL_FIELD} matches")
        return True
    report.add("receipt:seal", "FAIL",
               f"claimed={claimed} recomputed={got}")
    return False


def verify_sources(report: Report, repo: Path, receipt: dict) -> None:
    bindings = receipt.get("source_sha256", {})
    if not isinstance(bindings, dict) or not bindings:
        report.add("receipt:sources", "FAIL", "no source_sha256 bindings")
        return
    ok = bad = 0
    for rel, claimed in sorted(bindings.items()):
        actual = sha256_file(repo / rel)
        if actual == claimed:
            ok += 1
        else:
            bad += 1
            report.add(f"receipt:sources:{rel}", "FAIL",
                       f"claimed={claimed} actual={actual}")
    report.add("receipt:sources", "PASS" if bad == 0 else "FAIL",
               f"{ok}/{ok + bad} source sha256 bindings match")


def verify_semantics(report: Report, repo: Path, receipt: dict) -> None:
    report.add("receipt:schema",
               "PASS" if receipt.get("schema") == EXPECTED_SCHEMA else "FAIL",
               f"schema={receipt.get('schema')!r}")
    for field in ("advantage_claimed", "quantum_advantage_claimed"):
        report.add(f"receipt:{field}",
                   "PASS" if receipt.get(field) is False else "FAIL",
                   f"{field}={receipt.get(field)!r}")

    entries = receipt.get("before_after", {})
    if not isinstance(entries, dict) or not entries:
        report.add("receipt:before_after", "FAIL", "no before/after entries")
    for name, entry in sorted(entries.items()):
        after = entry.get("after", {}) if isinstance(entry, dict) else {}
        failed = after.get("fail", after.get("failed"))
        rc = after.get("rc", 0)
        ok = failed == 0 and rc == 0
        report.add(f"receipt:after:{name}", "PASS" if ok else "FAIL",
                   f"after failed={failed!r} rc={rc!r}")

    reseal = receipt.get("retirement_reseal", {})
    for key, rel in (("primary", PRIMARY_REL), ("closure", CLOSURE_REL)):
        recorded = reseal.get(key, {}).get("payload_sha256")
        try:
            on_disk = json.loads((repo / rel).read_text()).get(SEAL_FIELD)
        except (OSError, json.JSONDecodeError):
            on_disk = None
        report.add(f"receipt:reseal:{key}",
                   "PASS" if recorded == on_disk else "FAIL",
                   f"recorded={recorded} on_disk={on_disk}")

    observed = receipt.get("diagnostics_wiring", {}).get("observed", {})
    report.add("receipt:diagnostics:all_proved",
               "PASS" if observed.get("all_proved") is True else "FAIL",
               f"all_proved={observed.get('all_proved')!r}")
    receipts = [observed.get("receipt")]
    arms = observed.get("arms", {})
    if isinstance(arms, dict):
        receipts += [arm.get("receipt") for arm in arms.values()
                     if isinstance(arm, dict)]
    bad = [r for r in receipts if not (isinstance(r, str) and SHA64.fullmatch(r))]
    report.add("receipt:diagnostics:receipts",
               "PASS" if receipts and not bad else "FAIL",
               f"{len(receipts) - len(bad)}/{len(receipts)} receipts are 64-hex")

    registration = receipt.get("test_registration", {})
    status = registration.get("status")
    edits = registration.get("exact_edits", [])
    if status == "PENDING_ACTIVE_LANE":
        report.add("receipt:registration:exact-edits",
                   "PASS" if edits else "FAIL",
                   f"pending with {len(edits)} exact edit(s) recorded")
    elif status == "APPLIED":
        report.add("receipt:registration:applied", "PASS",
                   "registration applied and consumed")
    else:
        report.add("receipt:registration:status", "FAIL",
                   f"unknown status={status!r}")

    limits = " ".join(receipt.get("limits", []))
    for token in ("no-perf-counter", "requires-model-training"):
        report.add(f"receipt:limits:{token}",
                   "PASS" if token in limits else "FAIL",
                   f"typed absence documented: {token}")


def tamper_check(report: Report, receipt: dict) -> None:
    claimed = receipt.get(SEAL_FIELD)
    if not isinstance(claimed, str) or not SHA64.fullmatch(claimed):
        report.add("receipt:tamper", "NODATA", "no valid seal to tamper-check")
        return
    mutant = json.loads(json.dumps(receipt))
    mutant["advantage_claimed"] = not bool(mutant.get("advantage_claimed", False))
    body = {k: v for k, v in mutant.items() if k != SEAL_FIELD}
    got = sha256_hex(canonical(body, True))
    report.add("receipt:tamper", "PASS" if got != claimed else "FAIL",
               f"mutated advantage_claimed recomputes {got} != claimed {claimed}")


def main(argv) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=str(DEFAULT_REPO))
    parser.add_argument("--receipt", default=RECEIPT_REL)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    if not (repo / "include" / "cyber").is_dir():
        print(f"verify_plan13_residual_closure: not a cyber-harness repo: {repo}",
              file=sys.stderr)
        return 2

    report = Report()
    path = repo / args.receipt
    receipt = None
    if not path.exists():
        report.add("receipt:file", "FAIL", f"{path} absent")
    else:
        try:
            receipt = json.loads(path.read_text())
            report.add("receipt:file", "PASS", f"schema={receipt.get('schema')}")
        except (OSError, json.JSONDecodeError) as exc:
            report.add("receipt:file", "FAIL", f"unreadable/invalid JSON: {exc}")

    if isinstance(receipt, dict):
        verify_seal(report, receipt)
        verify_sources(report, repo, receipt)
        verify_semantics(report, repo, receipt)
        tamper_check(report, receipt)

    counts = report.counts()
    payload = {
        "schema": "cyber.plan13.residual_closure_verification.v1",
        "repo": str(repo),
        "receipt": args.receipt,
        "counts": counts,
        "checks": report.checks,
        "rc": report.rc(),
    }
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        for check in report.checks:
            print(f"[{check['status']}] {check['id']}: {check['detail']}")
        print(f"verify_plan13_residual_closure: PASS={counts['PASS']} "
              f"FAIL={counts['FAIL']} NODATA={counts['NODATA']} rc={report.rc()}")
    return report.rc()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
