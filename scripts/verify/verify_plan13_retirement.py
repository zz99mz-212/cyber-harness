#!/usr/bin/env python3
"""verify_plan13_retirement.py - read-only verification of the Plan 13 SDM/Hopfield retirement closure.

Verifies, without writing, rebuilding or running the harness:
  * both receipts parse as JSON objects and declare their schema;
  * every ``payload_sha256`` self-seal recomputes under its declared
    canonicalization: json.dumps(body, sort_keys=True, separators=(',', ':'),
    ensure_ascii=True) over the object without ``payload_sha256``, UTF-8 encoded,
    SHA-256.  An undeclared seal is tried with ensure_ascii True and False and the
    matched variant is reported, never silently assumed;
  * every recorded ``source_sha256`` binding matches the file on disk;
  * the primary receipt records SDM and Hopfield as retire-recommended with
    ``advantage_claimed`` false, and the closure receipt agrees with it on the
    mechanism state, the verdict and the absence of an advantage claim;
  * a tamper on a COPY of the closure receipt (flip ``advantage_claimed``) is
    rejected by the seal: the recomputed digest differs from the claimed one.

Exit codes: 0 every check PASS (NODATA allowed only for optional evidence),
1 any FAIL, 2 usage/runtime error.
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
PRIMARY_REL = "reports/receipts/plan13_sdm_hopfield_controls.json"
CLOSURE_REL = "reports/receipts/plan13_closure_retirement.json"
SEAL_FIELD = "payload_sha256"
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


def verify_seal(report: Report, cid: str, receipt: dict) -> bool:
    claimed = receipt.get(SEAL_FIELD)
    if not isinstance(claimed, str) or not SHA64.fullmatch(claimed):
        report.add(cid, "FAIL", f"{SEAL_FIELD} missing/invalid claimed={claimed!r}")
        return False
    body = {k: v for k, v in receipt.items() if k != SEAL_FIELD}
    declared = str(receipt.get("payload_sha256_canonicalization", ""))
    declared_true = bool(re.search(r"ensure_ascii\s*[=:]\s*true", declared, re.I))
    declared_false = bool(re.search(r"ensure_ascii\s*[=:]\s*false", declared, re.I))
    variants = [True, False]
    if declared_true and not declared_false:
        variants = [True]
    elif declared_false and not declared_true:
        variants = [False]
    hits = [v for v in variants if sha256_hex(canonical(body, v)) == claimed]
    if hits:
        report.add(cid, "PASS",
                   f"{SEAL_FIELD} matches (ensure_ascii={str(hits[0]).lower()})")
        return True
    got = sha256_hex(canonical(body, variants[0]))
    report.add(cid, "FAIL",
               f"{SEAL_FIELD} claimed={claimed} recomputed={got} "
               f"(ensure_ascii={str(variants[0]).lower()})")
    return False


def verify_sources(report: Report, cid: str, repo: Path, receipt: dict) -> None:
    bindings = receipt.get("source_sha256", {})
    if not isinstance(bindings, dict) or not bindings:
        report.add(cid, "NODATA", "no source_sha256 bindings in schema")
        return
    ok = bad = 0
    for rel, claimed in sorted(bindings.items()):
        actual = sha256_file(repo / rel)
        if actual == claimed:
            ok += 1
        else:
            bad += 1
            report.add(f"{cid}:{rel}", "FAIL",
                       f"claimed={claimed} actual={actual}")
    report.add(cid, "PASS" if bad == 0 else "FAIL",
               f"{ok}/{ok + bad} source sha256 bindings match")


def verify_primary_semantics(report: Report, receipt: dict) -> None:
    verdicts = receipt.get("matched_control_verdicts", {})
    for mechanism in ("sdm", "hopfield"):
        entry = verdicts.get(mechanism, {})
        if not entry:
            report.add(f"primary:{mechanism}", "FAIL", "missing matched-control entry")
            continue
        report.add(f"primary:{mechanism}:retire",
                   "PASS" if entry.get("retire_recommended") is True else "FAIL",
                   f"retire_recommended={entry.get('retire_recommended')!r}")
        report.add(f"primary:{mechanism}:advantage",
                   "PASS" if entry.get("advantage_claimed") is False else "FAIL",
                   f"advantage_claimed={entry.get('advantage_claimed')!r}")
    report.add("primary:advantage_claimed",
               "PASS" if receipt.get("advantage_claimed") is False else "FAIL",
               f"top-level advantage_claimed={receipt.get('advantage_claimed')!r}")


def verify_closure_agreement(report: Report, primary: dict, closure: dict) -> None:
    primary_verdicts = primary.get("matched_control_verdicts", {})
    mechanisms = closure.get("mechanisms", [])
    if not isinstance(mechanisms, list) or not mechanisms:
        report.add("closure:mechanisms", "FAIL", "no mechanisms recorded")
        return
    seen = set()
    for entry in mechanisms:
        name = entry.get("mechanism")
        seen.add(name)
        p = primary_verdicts.get(name, {})
        if not p:
            report.add(f"closure:{name}", "FAIL", "mechanism absent from primary receipt")
            continue
        report.add(f"closure:{name}:state",
                   "PASS" if entry.get("state") == "Retired" else "FAIL",
                   f"state={entry.get('state')!r}")
        report.add(f"closure:{name}:verdict",
                   "PASS" if entry.get("verdict") == p.get("verdict") else "FAIL",
                   f"closure={entry.get('verdict')!r} primary={p.get('verdict')!r}")
        report.add(f"closure:{name}:advantage",
                   "PASS" if entry.get("advantage_claimed") is False else "FAIL",
                   f"advantage_claimed={entry.get('advantage_claimed')!r}")
        report.add(f"closure:{name}:cutwire",
                   "PASS" if entry.get("forced_cutwire", "").startswith("RED:CW_A13_")
                   else "FAIL",
                   f"forced_cutwire={entry.get('forced_cutwire')!r}")
    for name in ("sdm", "hopfield"):
        if name not in seen:
            report.add(f"closure:{name}", "FAIL", "mechanism missing from closure")
    report.add("closure:advantage_claimed",
               "PASS" if closure.get("advantage_claimed") is False else "FAIL",
               f"top-level advantage_claimed={closure.get('advantage_claimed')!r}")


def tamper_check(report: Report, closure: dict) -> None:
    claimed = closure.get(SEAL_FIELD)
    if not isinstance(claimed, str) or not SHA64.fullmatch(claimed):
        report.add("closure:tamper", "NODATA", "no valid seal to tamper-check")
        return
    mutant = json.loads(json.dumps(closure))
    mutant["advantage_claimed"] = not bool(mutant.get("advantage_claimed", False))
    body = {k: v for k, v in mutant.items() if k != SEAL_FIELD}
    got = sha256_hex(canonical(body, True))
    report.add("closure:tamper",
               "PASS" if got != claimed else "FAIL",
               f"mutated advantage_claimed recomputes {got} != claimed {claimed}")


def load(report: Report, cid: str, path: Path):
    if not path.exists():
        report.add(cid, "FAIL", f"{path} absent")
        return None
    try:
        obj = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        report.add(cid, "FAIL", f"unreadable/invalid JSON: {exc}")
        return None
    if not isinstance(obj, dict) or not obj.get("schema"):
        report.add(cid, "FAIL", "not a JSON object with a schema")
        return None
    report.add(cid, "PASS", f"schema={obj.get('schema')}")
    return obj


def main(argv) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=str(DEFAULT_REPO))
    parser.add_argument("--primary", default=PRIMARY_REL)
    parser.add_argument("--closure", default=CLOSURE_REL)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    if not (repo / "include" / "cyber").is_dir():
        print(f"verify_plan13_retirement: not a cyber-harness repo: {repo}", file=sys.stderr)
        return 2

    report = Report()
    primary = load(report, "primary:file", repo / args.primary)
    closure = load(report, "closure:file", repo / args.closure)
    if primary is not None:
        verify_seal(report, "primary:seal", primary)
        verify_sources(report, "primary:sources", repo, primary)
        verify_primary_semantics(report, primary)
    if closure is not None:
        verify_seal(report, "closure:seal", closure)
        verify_sources(report, "closure:sources", repo, closure)
        tamper_check(report, closure)
    if primary is not None and closure is not None:
        verify_closure_agreement(report, primary, closure)

    counts = report.counts()
    payload = {
        "schema": "cyber.plan13.retirement_verification.v1",
        "repo": str(repo),
        "counts": counts,
        "checks": report.checks,
        "rc": report.rc(),
    }
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        for check in report.checks:
            print(f"[{check['status']}] {check['id']}: {check['detail']}")
        print(f"verify_plan13_retirement: PASS={counts['PASS']} "
              f"FAIL={counts['FAIL']} NODATA={counts['NODATA']} rc={report.rc()}")
    return report.rc()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
