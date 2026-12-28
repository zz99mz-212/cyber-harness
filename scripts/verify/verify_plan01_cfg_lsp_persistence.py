#!/usr/bin/env python3
"""verify_plan01_cfg_lsp_persistence.py - read-only verifier (with optional
--seal) for reports/receipts/plan01_cfg_lsp_persistence_closure.json.

The receipt closes the Plan 01/04 residual NODATA set:
  clang-cfg-absent, clang-dataflow-analysis-absent, signed-cbam-grants-absent,
  kg-not-persisted-by-onboarding, lsp-semantic-features-beyond-initialize,
  native-incremental-is-full-reparse, only-cpp-grammar-exercised-in-tests.

Checks:
  * JSON object + schema;
  * payload_sha256 self-seal under canonical JSON
    (sort_keys=True, separators=(',', ':'), ensure_ascii=True over the object
    without payload_sha256);
  * every source_sha256 binding matches the file on disk;
  * every recorded release/sanitizer run has rc==0, failed==0 and passed>0;
  * the seven tracked residuals are present with before/after evidence; a
    claimed CLOSED row cannot keep NODATA/PARTIAL, and any remaining_nodata row
    is typed NODATA:/PARTIAL: and not simultaneously closed;
  * measured facts are internally consistent (no AVAILABLE clang CFG without
    both dumps/digests; no AVAILABLE LSP semantics without symbols/definitions/
    hover; loaded grammar rows name tree-sitter and extracted symbols);
  * advantage_claimed is false, limits are present, and a tampered copy (status
    flipped and closure edited) no longer matches the payload seal.

Exit codes: 0 all checks PASS, 1 any FAIL, 2 usage/runtime error.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tempfile
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve()
DEFAULT_REPO = SCRIPT_PATH.parents[2]
RECEIPT_REL = "reports/receipts/plan01_cfg_lsp_persistence_closure.json"
SEAL_FIELD = "payload_sha256"
SHA64 = re.compile(r"^[0-9a-f]{64}$")
EXPECTED_RESIDUALS = {
    "clang-cfg-absent",
    "clang-dataflow-analysis-absent",
    "signed-cbam-grants-absent",
    "kg-not-persisted-by-onboarding",
    "lsp-semantic-features-beyond-initialize",
    "native-incremental-is-full-reparse",
    "only-cpp-grammar-exercised-in-tests",
}


def canonical(obj: dict) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_file(path: Path):
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def verify_receipt(repo: Path, path: Path) -> int:
    checks: list[tuple[str, str, str]] = []

    def add(cid: str, status: str, detail: str) -> None:
        checks.append((cid, status, detail))

    try:
        receipt = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"[FAIL] receipt: cannot read {path}: {exc}")
        return 1
    if not isinstance(receipt, dict):
        print("[FAIL] receipt: not a JSON object")
        return 1
    add("receipt:file", "PASS", f"schema={receipt.get('schema')!r}")

    claimed = receipt.get(SEAL_FIELD)
    body = {k: v for k, v in receipt.items() if k != SEAL_FIELD}
    if isinstance(claimed, str) and SHA64.fullmatch(claimed):
        got = sha256_hex(canonical(body))
        if got == claimed:
            add("receipt:seal", "PASS", f"{SEAL_FIELD} matches")
        else:
            add("receipt:seal", "FAIL", f"claimed={claimed} recomputed={got}")
    else:
        add("receipt:seal", "FAIL", f"{SEAL_FIELD} missing/invalid: {claimed!r}")

    bindings = receipt.get("source_sha256", {})
    if isinstance(bindings, dict) and bindings:
        bad = 0
        for rel, expected in sorted(bindings.items()):
            actual = sha256_file(repo / rel)
            if actual != expected:
                bad += 1
                add(f"source:{rel}", "FAIL", f"claimed={expected} actual={actual}")
        add("receipt:sources", "PASS" if bad == 0 else "FAIL",
            f"{len(bindings) - bad}/{len(bindings)} source bindings match")
    else:
        add("receipt:sources", "FAIL", "no source_sha256 bindings")

    runs = []
    for key in ("tests", "sanitizers"):
        val = receipt.get(key, [])
        if isinstance(val, list):
            runs.extend((key, r) for r in val if isinstance(r, dict))
    if runs:
        bad = 0
        for key, run in runs:
            rc = run.get("rc")
            failed = run.get("failed")
            passed = run.get("passed")
            name = run.get("binary") or run.get("test") or run.get("lane") or "?"
            if rc != 0 or (isinstance(failed, int) and failed != 0) or \
                    (isinstance(passed, int) and passed <= 0):
                bad += 1
                add(f"run:{key}:{name}", "FAIL",
                    f"rc={rc!r} failed={failed!r} passed={passed!r}")
        add("receipt:runs", "PASS" if bad == 0 else "FAIL",
            f"{len(runs) - bad}/{len(runs)} recorded runs are green")
    else:
        add("receipt:runs", "FAIL", "receipt records no test runs")

    closure = receipt.get("nodata_closure", [])
    remaining = receipt.get("remaining_nodata", [])
    if isinstance(closure, list):
        by_id = {}
        bad = 0
        for row in closure:
            if not isinstance(row, dict):
                bad += 1
                continue
            rid = row.get("id", "")
            by_id[rid] = row
            before = row.get("before", "")
            after = row.get("after", "")
            evidence = row.get("evidence", "")
            if before != f"NODATA:{rid}":
                bad += 1
                add(f"closure:{rid}", "FAIL", f"unexpected before={before!r}")
            if after == "CLOSED":
                if not isinstance(evidence, str) or not evidence.strip():
                    bad += 1
                    add(f"closure:{rid}", "FAIL", "CLOSED without evidence")
            elif not (isinstance(after, str) and
                      after.startswith(("NODATA:", "PARTIAL:"))):
                bad += 1
                add(f"closure:{rid}", "FAIL",
                    f"non-closed row lacks typed status: {after!r}")
        missing = sorted(EXPECTED_RESIDUALS - set(by_id))
        if missing:
            bad += 1
            add("closure:residual-set", "FAIL", f"missing rows: {missing}")
        elif bad == 0:
            add("closure:residual-set", "PASS",
                f"all {len(EXPECTED_RESIDUALS)} tracked residuals accounted for")
    else:
        by_id = {}
        add("closure:residual-set", "FAIL", "nodata_closure is not a list")

    if isinstance(remaining, list):
        bad_remaining = []
        for item in remaining:
            if not (isinstance(item, str) and
                    item.startswith(("NODATA:", "PARTIAL:"))):
                bad_remaining.append(item)
            else:
                rid = item.split(":", 2)[1] if item.startswith("NODATA:") else \
                    (item[len("PARTIAL:"):] if item.startswith("PARTIAL:") else item)
                row = by_id.get(rid)
                if row is not None and row.get("after") == "CLOSED":
                    bad_remaining.append(f"closed-but-remaining:{item}")
        if bad_remaining:
            add("closure:remaining", "FAIL", f"bad remaining rows: {bad_remaining}")
        else:
            add("closure:remaining", "PASS",
                f"{len(remaining)} typed residual row(s)")
    else:
        add("closure:remaining", "FAIL", "remaining_nodata is not a list")

    measured = receipt.get("measurements", {})
    if isinstance(measured, dict):
        cfg = measured.get("clang_cfg", {})
        if isinstance(cfg, dict):
            status = cfg.get("status", "")
            if status == "AVAILABLE":
                ok = (cfg.get("engine") == "clang-cfg-liveness" and
                      cfg.get("cfg_present") is True and
                      cfg.get("liveness_present") is True and
                      isinstance(cfg.get("cfg_sha256"), str) and
                      SHA64.fullmatch(cfg["cfg_sha256"] or "") is not None and
                      isinstance(cfg.get("liveness_sha256"), str) and
                      SHA64.fullmatch(cfg["liveness_sha256"] or "") is not None and
                      isinstance(cfg.get("functions"), int) and cfg["functions"] >= 1 and
                      isinstance(cfg.get("live_vars"), int) and cfg["live_vars"] >= 1)
                add("measure:clang-cfg", "PASS" if ok else "FAIL",
                    f"status={status} engine={cfg.get('engine')!r}")
            elif isinstance(status, str) and status.startswith("NODATA:"):
                add("measure:clang-cfg", "PASS", f"typed absence {status}")
            else:
                add("measure:clang-cfg", "FAIL", f"untyped status={status!r}")
        else:
            add("measure:clang-cfg", "FAIL", "clang_cfg missing")

        sem = measured.get("lsp_semantics", {})
        if isinstance(sem, dict):
            status = sem.get("status", "")
            if status == "AVAILABLE":
                ok = (sem.get("handshake") is True and sem.get("opened") is True and
                      isinstance(sem.get("document_symbols"), int) and
                      sem["document_symbols"] >= 1 and
                      isinstance(sem.get("definitions"), int) and
                      sem["definitions"] >= 1 and sem.get("hover") is True and
                      isinstance(sem.get("hover_sha256"), str) and
                      SHA64.fullmatch(sem["hover_sha256"] or "") is not None)
                add("measure:lsp-semantics", "PASS" if ok else "FAIL",
                    f"status={status} symbols={sem.get('document_symbols')!r}")
            elif isinstance(status, str) and status.startswith("NODATA:"):
                add("measure:lsp-semantics", "PASS", f"typed absence {status}")
            else:
                add("measure:lsp-semantics", "FAIL", f"untyped status={status!r}")
        else:
            add("measure:lsp-semantics", "FAIL", "lsp_semantics missing")

        grammars = measured.get("grammars", [])
        if isinstance(grammars, list) and grammars:
            seen = set()
            bad = 0
            for g in grammars:
                if not isinstance(g, dict):
                    bad += 1
                    continue
                lang = g.get("lang_id")
                seen.add(lang)
                st = g.get("status", "")
                if st == "LOADED":
                    if not (g.get("engine") == "tree-sitter" and
                            g.get("parse_status") == "PARSED" and
                            isinstance(g.get("symbols"), int) and g["symbols"] >= 1 and
                            isinstance(g.get("extraction_sha256"), str) and
                            SHA64.fullmatch(g["extraction_sha256"] or "") is not None):
                        bad += 1
                        add(f"measure:grammar:{lang}", "FAIL",
                            "loaded grammar lacks tree-sitter extraction evidence")
                elif isinstance(st, str) and st.startswith("NODATA:"):
                    pass
                else:
                    bad += 1
                    add(f"measure:grammar:{lang}", "FAIL", f"untyped status={st!r}")
            if {"cpp", "python", "rust"} - seen:
                add("measure:grammars", "FAIL",
                    f"missing tested languages: {sorted({'cpp','python','rust'} - seen)}")
            elif bad == 0:
                add("measure:grammars", "PASS", f"{len(grammars)} grammar rows checked")
        else:
            add("measure:grammars", "FAIL", "grammar measurements missing")

        kg = measured.get("kg_persistence", {})
        if isinstance(kg, dict):
            ok = (kg.get("status") == "PERSISTED" and
                  isinstance(kg.get("nodes"), int) and kg["nodes"] >= 1 and
                  isinstance(kg.get("edges"), int) and kg["edges"] >= 1 and
                  isinstance(kg.get("readback_nodes"), int) and
                  kg["readback_nodes"] == kg["nodes"] and
                  isinstance(kg.get("kg_sha256"), str) and
                  SHA64.fullmatch(kg["kg_sha256"] or "") is not None)
            add("measure:kg-persistence", "PASS" if ok else "FAIL",
                f"status={kg.get('status')!r} nodes={kg.get('nodes')!r}")
        else:
            add("measure:kg-persistence", "FAIL", "kg_persistence missing")
    else:
        add("measurements", "FAIL", "measurements missing")

    if receipt.get("advantage_claimed") is False:
        add("receipt:advantage", "PASS", "advantage_claimed=False")
    else:
        add("receipt:advantage", "FAIL",
            f"advantage_claimed={receipt.get('advantage_claimed')!r}")

    limits = receipt.get("limits", [])
    if isinstance(limits, list) and limits and all(isinstance(x, str) for x in limits):
        add("receipt:limits", "PASS", f"{len(limits)} limits recorded")
    else:
        add("receipt:limits", "FAIL", "limits missing/empty")

    # Tamper: mutate status and a closure row; the original seal must reject.
    tampered = json.loads(json.dumps(body))
    tampered["status"] = "TAMPERED"
    if sha256_hex(canonical(tampered)) != claimed:
        add("receipt:tamper-status", "PASS", "status mutation rejected by seal")
    else:
        add("receipt:tamper-status", "FAIL", "status tamper kept the seal")
    tampered2 = json.loads(json.dumps(body))
    if isinstance(tampered2.get("nodata_closure"), list) and tampered2["nodata_closure"]:
        tampered2["nodata_closure"][0]["after"] = "TAMPERED"
        if sha256_hex(canonical(tampered2)) != claimed:
            add("receipt:tamper-closure", "PASS", "closure mutation rejected by seal")
        else:
            add("receipt:tamper-closure", "FAIL", "closure tamper kept the seal")
    else:
        add("receipt:tamper-closure", "FAIL", "no closure rows to tamper")

    for cid, status, detail in checks:
        print(f"[{status}] {cid}: {detail}")
    counts = {s: sum(1 for _, st, _ in checks if st == s)
              for s in ("PASS", "FAIL")}
    print(f"verify_plan01_cfg_lsp_persistence: PASS={counts['PASS']} "
          f"FAIL={counts['FAIL']} rc={1 if counts['FAIL'] else 0}")
    return 1 if counts["FAIL"] else 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", default=str(DEFAULT_REPO))
    parser.add_argument("--receipt", default="")
    parser.add_argument("--seal", action="store_true",
                        help="compute and write payload_sha256, then verify")
    args = parser.parse_args()
    repo = Path(args.repo).resolve()
    path = Path(args.receipt).resolve() if args.receipt else repo / RECEIPT_REL

    if args.seal:
        try:
            receipt = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"seal: cannot read {path}: {exc}")
            return 2
        if not isinstance(receipt, dict):
            print("seal: receipt is not a JSON object")
            return 2
        body = {k: v for k, v in receipt.items() if k != SEAL_FIELD}
        receipt[SEAL_FIELD] = sha256_hex(canonical(body))
        path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n",
                        encoding="utf-8")
        print(f"sealed {path} payload_sha256={receipt[SEAL_FIELD]}")
    return verify_receipt(repo, path)


if __name__ == "__main__":
    sys.exit(main())
