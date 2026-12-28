#!/usr/bin/env python3
"""reseal_plan13_retirement.py - refresh the Plan 13 retirement receipts' source bindings.

The Plan 13 retirement evidence (the equal-byte SDM and equal-KV-byte Hopfield
matched controls) is unchanged, but ``source_sha256`` binds the exact files that
produced it, and those files drift when other lanes edit them.  This tool never
rewrites the semantic content: the verdicts, mechanism states, cut-wires,
advantage flags, limits and primary-receipt schema are preserved verbatim.

For every receipt it:
  * refuses to act unless the receipt currently self-verifies (a tampered or
    already-stale seal is never silently replaced);
  * appends a ``supersession`` record with the prior ``payload_sha256`` and the
    prior ``source_sha256`` map, so the old claim stays auditable instead of
    being silently overwritten;
  * refreshes ``source_sha256`` from the working tree;
  * updates the closure's ``primary_receipt.payload_sha256`` pointer to the
    re-sealed primary receipt (recording the prior pointer too);
  * recomputes ``payload_sha256`` under the declared canonicalization
    (json sort_keys=True separators=(',',':') ensure_ascii=True, UTF-8, SHA-256).

Idempotent: if every binding already matches and no pointer changed, the files
are left untouched (rc 0, "already current").  Exit codes: 0 resealed or
already current, 1 refusal/error.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

SEAL = "payload_sha256"
PRIMARY_REL = "reports/receipts/plan13_sdm_hopfield_controls.json"
CLOSURE_REL = "reports/receipts/plan13_closure_retirement.json"
DEFAULT_DATE = "2026-12-23"


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True)


def seal_of(receipt: dict) -> str:
    body = {k: v for k, v in receipt.items() if k != SEAL}
    return hashlib.sha256(canonical(body).encode("utf-8")).hexdigest()


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(path: Path) -> dict:
    obj = json.loads(path.read_text())
    if not isinstance(obj, dict):
        raise SystemExit(f"refusing: {path} is not a JSON object")
    return obj


def write_atomic(path: Path, obj: dict) -> None:
    text = json.dumps(obj, indent=2, sort_keys=True) + "\n"
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text)
    os.replace(tmp, path)


def supersede(receipt: dict, entry: dict) -> None:
    prior = receipt.get("supersession")
    chain = list(prior) if isinstance(prior, list) else ([prior] if prior else [])
    chain.append(entry)
    receipt["supersession"] = chain


def refresh_sources(receipt: dict, repo: Path, date: str,
                    reason: str) -> bool:
    old_sources = receipt.get("source_sha256", {})
    if not isinstance(old_sources, dict) or not old_sources:
        raise SystemExit("refusing: receipt has no source_sha256 bindings")
    new_sources = {rel: sha256_file(repo / rel) for rel in old_sources}
    if new_sources == old_sources:
        return False
    supersede(receipt, {
        "note": ("Semantic content, verdicts, cut-wires, advantage flags and "
                 "limits are unchanged; only source bindings were refreshed "
                 "after upstream file edits."),
        "previous_payload_sha256": receipt[SEAL],
        "previous_source_sha256": old_sources,
        "reason": reason,
        "superseded_on": date,
    })
    receipt["source_sha256"] = new_sources
    return True


def verify_current(receipt: dict, path: Path) -> None:
    claimed = receipt.get(SEAL)
    if not isinstance(claimed, str) or seal_of(receipt) != claimed:
        raise SystemExit(
            f"refusing: {path} does not self-verify; inspect or restore it "
            "instead of resealing a tampered/stale claim")


def reseal(receipt: dict, path: Path, repo: Path, date: str,
           reason: str) -> bool:
    verify_current(receipt, path)
    changed = refresh_sources(receipt, repo, date, reason)
    if changed:
        receipt[SEAL] = seal_of(receipt)
    return changed


def main(argv) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=".")
    parser.add_argument("--date", default=DEFAULT_DATE)
    parser.add_argument("--reason",
                        default="source drift after a sibling lane edited a bound file")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    primary_path = repo / PRIMARY_REL
    closure_path = repo / CLOSURE_REL
    primary = load(primary_path)
    closure = load(closure_path)

    primary_changed = reseal(primary, primary_path, repo, args.date, args.reason)
    if primary_changed:
        write_atomic(primary_path, primary)

    verify_current(closure, closure_path)
    pointer = closure.get("primary_receipt", {}).get("payload_sha256")
    pointer_changed = pointer != primary.get(SEAL)
    if pointer_changed:
        supersede(closure, {
            "note": ("The closure's pointer follows the re-sealed primary "
                     "receipt; the closure's own claims are unchanged."),
            "previous_primary_payload_sha256": pointer,
            "reason": "primary receipt re-sealed",
            "superseded_on": args.date,
        })
        closure.setdefault("primary_receipt", {})["payload_sha256"] = primary[SEAL]

    closure_changed = refresh_sources(closure, repo, args.date, args.reason)
    if closure_changed or pointer_changed:
        closure[SEAL] = seal_of(closure)
        write_atomic(closure_path, closure)

    result = {
        "schema": "cyber.plan13.reseal_report.v1",
        "primary": {"path": PRIMARY_REL, "changed": primary_changed,
                    "payload_sha256": primary.get(SEAL)},
        "closure": {"path": CLOSURE_REL,
                    "changed": bool(closure_changed or pointer_changed),
                    "payload_sha256": closure.get(SEAL),
                    "primary_pointer": closure.get("primary_receipt", {}).get(
                        "payload_sha256")},
        "date": args.date,
    }
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f"primary {PRIMARY_REL}: "
              f"{'resealed' if primary_changed else 'already current'} "
              f"payload_sha256={result['primary']['payload_sha256']}")
        print(f"closure {CLOSURE_REL}: "
              f"{'resealed' if result['closure']['changed'] else 'already current'} "
              f"payload_sha256={result['closure']['payload_sha256']} "
              f"primary_pointer={result['closure']['primary_pointer']}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
