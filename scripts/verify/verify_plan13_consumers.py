#!/usr/bin/env python3
"""verify_plan13_consumers.py - read-only verification of the Plan 13 consumer integration.

Verifies, without writing, rebuilding or running the harness:
  * the consumer-integration receipt parses as a JSON object and declares its schema;
  * its ``payload_sha256`` self-seal recomputes under the declared canonicalization:
    json.dumps(body, sort_keys=True, separators=(',', ':'), ensure_ascii=True) over the
    object without ``payload_sha256``, UTF-8 encoded, SHA-256;
  * every recorded ``source_sha256`` binding matches the file on disk;
  * both production consumers (episodic retrieval, KV eviction) actually call
    ``plan13_select_memory_backend(`` in their source and include ``cyber/model_lab.hpp``;
  * neither consumer claims an advantage, and each forced-retired route is a typed
    ``RED:CW_A13_`` cut-wire that selects nothing;
  * the defaults are the classical matched controls (IVF/HNSW-like recall prefilter,
    LRU eviction), so the wiring preserves existing behaviour;
  * a tamper on a COPY of the receipt (flip ``advantage_claimed``) is rejected by the
    seal: the recomputed digest differs from the claimed one.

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
RECEIPT_REL = "reports/receipts/plan13_consumer_integration.json"
SEAL_FIELD = "payload_sha256"
SHA64 = re.compile(r"^[0-9a-f]{64}$")
EXPECTED_USES = {"episodic-retrieval", "kv-eviction"}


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
            report.add(f"{cid}:{rel}", "FAIL", f"claimed={claimed} actual={actual}")
    report.add(cid, "PASS" if bad == 0 else "FAIL",
               f"{ok}/{ok + bad} source sha256 bindings match")


def verify_consumers(report: Report, repo: Path, receipt: dict) -> None:
    consumers = receipt.get("consumers", [])
    if not isinstance(consumers, list) or not consumers:
        report.add("consumers", "FAIL", "no consumers recorded")
        return
    seen = set()
    for entry in consumers:
        cid = entry.get("id", "<unnamed>")
        seen.add(cid)
        source = repo / str(entry.get("file", ""))
        header = repo / str(entry.get("header", ""))
        text = source.read_text(errors="replace") if source.exists() else ""
        htext = header.read_text(errors="replace") if header.exists() else ""
        report.add(f"consumer:{cid}:source",
                   "PASS" if "plan13_select_memory_backend(" in text else "FAIL",
                   f"{entry.get('file')} calls the selector: "
                   f"{'plan13_select_memory_backend(' in text}")
        report.add(f"consumer:{cid}:header",
                   "PASS" if '#include "cyber/model_lab.hpp"' in htext else "FAIL",
                   f"{entry.get('header')} includes cyber/model_lab.hpp")
        report.add(f"consumer:{cid}:advantage",
                   "PASS" if entry.get("advantage_claimed") is False else "FAIL",
                   f"advantage_claimed={entry.get('advantage_claimed')!r}")
        default_sel = entry.get("default_selected")
        report.add(f"consumer:{cid}:default-control",
                   "PASS" if default_sel in ("ivf-hnsw", "lru") else "FAIL",
                   f"default_selected={default_sel!r}")
        forced = entry.get("forced_retired", {})
        verdict = str(forced.get("verdict", ""))
        report.add(f"consumer:{cid}:forced-cutwire",
                   "PASS" if verdict.startswith("RED:CW_A13_") else "FAIL",
                   f"forced verdict={verdict!r}")
        report.add(f"consumer:{cid}:forced-selects-nothing",
                   "PASS" if forced.get("selected") == "none" else "FAIL",
                   f"forced selected={forced.get('selected')!r}")
    for want in sorted(EXPECTED_USES - seen):
        report.add(f"consumer:{want}", "FAIL", "required consumer missing")
    report.add("consumers:advantage_claimed",
               "PASS" if receipt.get("advantage_claimed") is False else "FAIL",
               f"top-level advantage_claimed={receipt.get('advantage_claimed')!r}")


def tamper_check(report: Report, receipt: dict) -> None:
    claimed = receipt.get(SEAL_FIELD)
    if not isinstance(claimed, str) or not SHA64.fullmatch(claimed):
        report.add("receipt:tamper", "NODATA", "no valid seal to tamper-check")
        return
    mutant = json.loads(json.dumps(receipt))
    mutant["advantage_claimed"] = not bool(mutant.get("advantage_claimed", False))
    body = {k: v for k, v in mutant.items() if k != SEAL_FIELD}
    got = sha256_hex(canonical(body, True))
    report.add("receipt:tamper",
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
    parser.add_argument("--receipt", default=RECEIPT_REL)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    if not (repo / "include" / "cyber").is_dir():
        print(f"verify_plan13_consumers: not a cyber-harness repo: {repo}", file=sys.stderr)
        return 2

    report = Report()
    receipt = load(report, "receipt:file", repo / args.receipt)
    if receipt is not None:
        verify_seal(report, "receipt:seal", receipt)
        verify_sources(report, "receipt:sources", repo, receipt)
        verify_consumers(report, repo, receipt)
        tamper_check(report, receipt)

    counts = report.counts()
    payload = {
        "schema": "cyber.plan13.consumer_integration_verification.v1",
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
        print(f"verify_plan13_consumers: PASS={counts['PASS']} "
              f"FAIL={counts['FAIL']} NODATA={counts['NODATA']} rc={report.rc()}")
    return report.rc()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
