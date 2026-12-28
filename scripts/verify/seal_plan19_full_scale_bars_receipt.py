#!/usr/bin/env python3
"""Seal / verify the Plan 19 full-scale bars closure receipt.

Receipt: reports/receipts/plan19_full_scale_bars_closure.json

Canonical seal scheme (declared in the receipt):
  payload_sha256 = sha256(canonical JSON of the receipt object without
      payload_sha256, sort_keys=True, separators=(',', ':'),
      ensure_ascii=False, UTF-8 encoded)

Modes
-----
  --seal       write payload_sha256 into the receipt (in place)
  --verify     recompute payload_sha256 from file bytes; exit 0 iff equal
  --tamper     with --verify, mutate in-memory copies and assert the stored
               seal no longer matches (original file never written)
  --check-evidence
               additionally re-hash every bound repo file / lane artifact and
               cross-check the measured logs, mutation campaign JSON, bench
               JSON and bounded real-workspace ledger against the receipt

Exit codes: 0 sealed/verified (+ tamper rejected / evidence matched), 1 mismatch,
4 bad input.

This script never modifies the shared build tree, source files, or plan docs.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_RECEIPT = ROOT / "reports" / "receipts" / "plan19_full_scale_bars_closure.json"


def canonical(obj: object) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def digest(obj: object) -> str:
    return hashlib.sha256(canonical(obj).encode("utf-8")).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def body_without_seal(obj: dict) -> dict:
    return {k: v for k, v in obj.items() if k != "payload_sha256"}


def seal(path: Path) -> int:
    obj = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(obj, dict):
        print("receipt is not a JSON object", file=sys.stderr)
        return 4
    obj.pop("payload_sha256", None)
    obj["payload_sha256"] = digest(obj)
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"sealed {path}")
    print(f"payload_sha256={obj['payload_sha256']}")
    return 0


def verify_seal(obj: dict) -> tuple[bool, str, str]:
    claimed = obj.get("payload_sha256")
    if not isinstance(claimed, str) or not re.fullmatch(r"[0-9a-f]{64}", claimed):
        return False, str(claimed), "missing-or-malformed"
    recomputed = digest(body_without_seal(obj))
    return claimed == recomputed, claimed, recomputed


def tamper_checks(obj: dict) -> list[tuple[str, bool, str]]:
    """In-memory tamper probes. Returns (probe, rejected, digest)."""
    results: list[tuple[str, bool, str]] = []

    def check(name: str, mutate) -> None:
        probe = json.loads(json.dumps(obj))
        probe.pop("payload_sha256", None)
        mutate(probe)
        tampered = digest(probe)
        results.append((name, tampered != obj.get("payload_sha256"), tampered))

    check("top_level_verdict", lambda o: o.__setitem__("verdict", "TAMPERED"))
    check(
        "nested_metric",
        lambda o: o["bars"]["memory"]["bounded_real_run"].__setitem__("maxrss_kib", 1),
    )
    check(
        "file_hash",
        lambda o: o["files"][0].__setitem__("sha256", "0" * 64),
    )
    return results


def check_evidence(obj: dict, receipt_path: Path) -> list[str]:
    errors: list[str] = []

    def require(cond: bool, msg: str) -> None:
        if not cond:
            errors.append(msg)

    for entry in obj.get("files", []):
        rel = entry.get("path", "")
        path = ROOT / rel
        if not path.is_file():
            errors.append(f"missing bound repo file: {rel}")
            continue
        got = sha256_file(path)
        if got != entry.get("sha256"):
            errors.append(f"repo file hash mismatch: {rel}: {got} != {entry.get('sha256')}")

    for entry in obj.get("evidence_artifacts", []):
        path = Path(entry.get("path", ""))
        if not path.is_file():
            errors.append(f"missing evidence artifact: {path}")
            continue
        got = sha256_file(path)
        if got != entry.get("sha256"):
            errors.append(f"artifact hash mismatch: {path}: {got} != {entry.get('sha256')}")

    lane = Path(obj.get("lane_root", "/tmp/opencode/w13_plan19b"))

    # ---- mutation campaign cross-check ----
    mut_path = lane / "mutation_kill_result.json"
    if mut_path.is_file():
        mut = json.loads(mut_path.read_text(encoding="utf-8"))
        require(mut.get("schema") == "cyber.plan19_mutation_kill_campaign.v1", "mutation schema")
        require(mut.get("total") == 100, "mutation total != 100")
        require(mut.get("killed") == 100, "mutation killed != 100")
        require(mut.get("survived") == 0, "mutation survived != 0")
        require(mut.get("invalid_mutants") == 0, "mutation invalid != 0")
        mutants = mut.get("mutants", [])
        require(len(mutants) == 100, "mutation mutant rows != 100")
        require(len({m.get("id") for m in mutants}) == 100, "mutation ids not unique")
        require(
            all(m.get("result") == "killed" and m.get("run_rc") not in (0, None) for m in mutants),
            "mutation row not killed with non-zero rc",
        )
        require(mut.get("harness_sha256") == sha256_file(Path(mut.get("harness", ""))),
                "mutation harness hash mismatch")
        require(mut.get("lib_so_sha256") == sha256_file(Path(mut.get("lib_so", ""))),
                "mutation lib hash mismatch")
        for rel, expected in mut.get("source_files", {}).items():
            require(sha256_file(ROOT / rel) == expected, f"mutation source hash mismatch: {rel}")
    else:
        errors.append("missing mutation_kill_result.json")

    # ---- release + ASan logs cross-check ----
    for name, log_name, expected_points, is_asan in (
        ("release", "run_full_release.log", 100, False),
        ("asan", "run_asan_full_100.log", 100, True),
    ):
        log_path = lane / log_name
        if not log_path.is_file():
            errors.append(f"missing {log_name}")
            continue
        text = log_path.read_text(encoding="utf-8", errors="replace")
        require(f"SUMMARY checks=22 failures=0" in text, f"{name}: missing clean summary")
        require("quarantine_allowed=0" in text, f"{name}: quarantine control not denied")
        require("clean_allowed=1" in text, f"{name}: clean control not admitted")
        m = re.search(
            r"MEASURED kill_campaign points=(\d+) converged=(\d+) mid_run_kills=(\d+) "
            r"integrity_failures=(\d+) corrupt_rows=(\d+)", text,
        )
        if not m:
            errors.append(f"{name}: kill_campaign line missing")
        else:
            pts = int(m.group(1))
            require(pts == expected_points, f"{name}: kill points {pts} != {expected_points}")
            require(int(m.group(2)) == pts, f"{name}: converged != points")
            require(int(m.group(3)) == pts, f"{name}: mid_run_kills != points")
            require(int(m.group(4)) == 0 and int(m.group(5)) == 0,
                    f"{name}: kill integrity/corrupt non-zero")
        if is_asan:
            for bad in ("AddressSanitizer", "LeakSanitizer", "runtime error:"):
                require(bad not in text, f"asan: sanitizer report {bad}")

    # ---- bench result cross-check ----
    bench_path = lane / "bench_result.json"
    if bench_path.is_file():
        b = json.loads(bench_path.read_text(encoding="utf-8"))
        require(b.get("determinism_equal") is True, "bench determinism false")
        require(b.get("det_a", {}).get("digest") == b.get("det_b", {}).get("digest"),
                "bench det digests differ")
        require(b.get("crash", {}).get("killed") is True, "bench crash not killed")
        require(b.get("crash", {}).get("signal") == 9, "bench crash signal != 9")
        require(b.get("resume", {}).get("converged") is True, "bench resume not converged")
        require(b.get("resume", {}).get("integrity_check") == "ok", "bench integrity != ok")
        require(b.get("resume", {}).get("orphan_files") == 0, "bench orphan_files")
        require(b.get("resume", {}).get("orphan_symbols") == 0, "bench orphan_symbols")
        require(b.get("resume", {}).get("partial_repos") == 0, "bench partial_repos")
    else:
        errors.append("missing bench_result.json")

    # ---- full-scale bounded DB cross-check ----
    fs = lane / "full_scale"
    db = fs / "ws.sqlite"
    if db.is_file():
        try:
            con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
            try:
                require(con.execute("PRAGMA integrity_check").fetchone()[0] == "ok",
                        "full_scale integrity_check")
                repos = con.execute("SELECT COUNT(*) FROM repos").fetchone()[0]
                complete = con.execute(
                    "SELECT COUNT(*) FROM repos WHERE state='complete'").fetchone()[0]
                files = con.execute("SELECT COUNT(*) FROM files").fetchone()[0]
                symbols = con.execute("SELECT COUNT(*) FROM symbols").fetchone()[0]
                source_bytes = con.execute(
                    "SELECT COALESCE(SUM(size),0) FROM files").fetchone()[0]
                require(repos == 50, f"full_scale repos {repos} != 50")
                require(complete == 48, f"full_scale complete {complete} != 48")
                require(files == 37115, f"full_scale files {files} != 37115")
                require(symbols == 456431, f"full_scale symbols {symbols} != 456431")
                require(source_bytes == 35855070468,
                        f"full_scale source_bytes {source_bytes} != 35855070468")
            finally:
                con.close()
        except sqlite3.Error as exc:
            errors.append(f"full_scale sqlite error: {exc}")
        ledger = sum(
            (db.parent / (db.name + suffix)).stat().st_size
            for suffix in ("", "-wal", "-shm")
            if (db.parent / (db.name + suffix)).is_file()
        )
        require(ledger == 430436352, f"full_scale ledger {ledger} != 430436352")
        time_text = (fs / "time.txt").read_text(encoding="utf-8")
        require("Maximum resident set size (kbytes): 220448" in time_text,
                "full_scale maxrss changed")
        require("Elapsed (wall clock) time (h:mm:ss or m:ss): 3:47.06" in time_text,
                "full_scale wall changed")
        require((fs / "cpu.max.txt").read_text(encoding="utf-8").strip() == "25000 100000",
                "full_scale cpu.max changed")
    else:
        errors.append("missing full_scale/ws.sqlite")

    # ---- exact measured strings bound in receipt metrics ----
    require(
        obj["bars"]["memory"]["bounded_real_run"]["maxrss_kib"] == 220448
        and obj["bars"]["memory"]["bounded_real_run"]["maxrss_kib"] <= 256000,
        "receipt memory bar value inconsistent",
    )
    require(obj["bars"]["bytes_per_day"]["fixture"]["gross_bytes"] == 711164,
            "receipt fixture bytes/day gross changed")
    require(obj["bars"]["dedupe_reclaim"]["store_before"] == 131072
            and obj["bars"]["dedupe_reclaim"]["store_after"] == 73728,
            "receipt dedupe reclaim values changed")
    require(obj["bars"]["mutation_kill"]["killed"] == 100
            and obj["bars"]["mutation_kill"]["survived"] == 0,
            "receipt mutation kill values changed")

    # ---- prior receipt payload is unchanged ----
    prior = obj.get("prior_receipt")
    if isinstance(prior, dict) and prior.get("path"):
        p = ROOT / prior["path"]
        if p.is_file():
            prior_obj = json.loads(p.read_text(encoding="utf-8"))
            ok, _, recomputed = verify_seal(prior_obj)
            require(ok and recomputed == prior.get("payload_sha256"),
                    "prior receipt seal changed")
        else:
            errors.append("prior receipt missing")
    return errors


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("receipt", nargs="?", type=Path, default=DEFAULT_RECEIPT)
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--seal", action="store_true")
    mode.add_argument("--verify", action="store_true")
    ap.add_argument("--tamper", action="store_true")
    ap.add_argument("--check-evidence", action="store_true")
    args = ap.parse_args(argv)
    if not args.receipt.is_file():
        print(f"missing receipt: {args.receipt}", file=sys.stderr)
        return 4

    if args.seal:
        return seal(args.receipt)

    try:
        obj = json.loads(args.receipt.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"NODATA:receipt-unreadable:{exc}", file=sys.stderr)
        return 4
    if not isinstance(obj, dict):
        print("receipt is not a JSON object", file=sys.stderr)
        return 4

    ok, claimed, recomputed = verify_seal(obj)
    print(f"payload_sha256 claimed={claimed}")
    print(f"payload_sha256 recomputed={recomputed} match={ok}")
    rc = 0 if ok else 1

    if args.tamper:
        for probe, rejected, tampered in tamper_checks(obj):
            print(f"tamper probe={probe} digest={tampered} rejected={rejected}")
            if not rejected:
                rc = 1

    if args.check_evidence:
        errors = check_evidence(obj, args.receipt)
        if errors:
            for err in errors:
                print(f"EVIDENCE_FAIL {err}", file=sys.stderr)
            rc = 1
        else:
            print("EVIDENCE PASS: all bound files, artifacts, logs, mutation, "
                  "bench and bounded ledger match")
    print("VERDICT:", "PASS:payload-bound" if rc == 0 else "RED:verification-failed")
    return rc


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
