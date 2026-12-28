#!/usr/bin/env python3
"""Verify the sealed Plan 12 CP1/CP8/CP11/CP12 closure receipt.

Checks, read-only:
  1. valid JSON object and expected schema/plan identity;
  2. payload_sha256 == sha256(canonical(sorted-key compact ASCII payload
     excluding payload_sha256 and seal));
  3. a one-field tamper on a copy is rejected by the same payload validator;
  4. before/after status fields, required primitives, test results, control
     ids and honest remaining-gap/NODATA fields are present;
  5. every repo file hash recorded in `file_hashes` matches the bytes on disk;
  6. every artifact hash/size recorded in `artifacts` matches on disk;
  7. optional --test-binary runs the compiled test and requires
     `tests_failed=0`, `tests_passed=8` and no `[FAIL]` line.

Exit codes: 0 PASS; 1 integrity/test failure; 2 invocation/IO error.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

EXPECTED_SCHEMA = "cyber.plan12.control-primitives.closure.receipt.v1"
REQUIRED_PRIMITIVES = ("CP1", "CP8", "CP11", "CP12")
REQUIRED_CONTROLS = {
    "CP1-KALMAN-NEES-WHITENESS",
    "CP1-MISSING-INVALID-TAMPER",
    "CP8-CI-COVERAGE",
    "CW_A12_SMITH_OVERRUN",
    "CP8-INVALID-BELIEF-STALE-ACK",
    "CP8-SETTLING-NO-REGRESSION",
    "CP11-IPS-DR",
    "CW_A12_OPE_LOW_ESS",
    "CP11-SUPPORT-CI-NODATA-CONTROLS",
    "CP11-NEGATIVE-PROBABILITY",
    "CP12-PERIOD2-DETUNE",
    "CP12-AMPLITUDE-NONFINITE-SOC",
    "PRODUCTION-HOOK-BUS",
    "CUTWIRE-STATIC-DYNAMIC",
    "RECEIPT-SEAL-TAMPER",
}
REQUIRED_FILE_HASHES = {
    "include/cyber/plan12_control_primitives.hpp",
    "src/control/plan12_control_primitives.cpp",
    "src/control/governor.cpp",
    "tests/test_plan12_control_primitives.cpp",
    "scripts/verify/verify_plan12_control_primitives.py",
    "scripts/verify/cutwire_plan12_control_primitives.sh",
}


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def payload_of(receipt: dict) -> dict:
    return {k: v for k, v in receipt.items() if k not in ("payload_sha256", "seal")}


def digest(obj) -> str:
    return hashlib.sha256(canonical(obj).encode("utf-8")).hexdigest()


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tamper_one_field(receipt: dict) -> dict:
    out = json.loads(json.dumps(receipt))
    after = out.get("after")
    if isinstance(after, dict):
        after["exercised"] = not bool(after.get("exercised", False))
        return out
    out["plan"] = str(out.get("plan", "")) + "-tampered"
    return out


def validate_receipt(receipt: dict, repo: Path, check_artifacts: bool = True) -> list[str]:
    problems: list[str] = []
    if not isinstance(receipt, dict):
        return ["receipt is not a JSON object"]

    if receipt.get("schema") != EXPECTED_SCHEMA:
        problems.append(f"schema mismatch: {receipt.get('schema')!r}")
    if str(receipt.get("plan")) != "12":
        problems.append(f"plan mismatch: {receipt.get('plan')!r}")

    recorded = receipt.get("payload_sha256")
    recomputed = digest(payload_of(receipt))
    if not isinstance(recorded, str) or not recorded or recorded != recomputed:
        problems.append(
            f"payload_sha256 mismatch: recorded={recorded} recomputed={recomputed}"
        )

    seal = receipt.get("seal")
    if not isinstance(seal, dict) or seal.get("algorithm") != "sha256":
        problems.append("receipt seal missing or not sha256")
    if not isinstance(receipt.get("generated_at_utc"), str) or not receipt.get(
        "generated_at_utc"
    ):
        problems.append("generated_at_utc missing")

    before = receipt.get("before")
    after = receipt.get("after")
    if not isinstance(before, dict) or not isinstance(after, dict):
        problems.append("before/after status blocks missing")
    else:
        for key in ("status", "reachable", "exercised", "observed"):
            if key not in before:
                problems.append(f"before.{key} missing")
            if key not in after:
                problems.append(f"after.{key} missing")
        if before.get("reachable") is not False or before.get("exercised") is not False:
            problems.append("before status must be unreachable/unexercised")
        if (
            after.get("reachable") is not True
            or after.get("exercised") is not True
            or after.get("observed") is not True
        ):
            problems.append("after status must record reachable/exercised/observed")
        if not isinstance(after.get("status"), str) or not after.get("status"):
            problems.append("after.status missing")
        if after.get("shipped_binary_observed") is False:
            nodata = after.get("shipped_binary_observation_nodata", "")
            if not isinstance(nodata, str) or not nodata.startswith("NODATA:"):
                problems.append("shipped-binary absence must carry typed NODATA")
        primitives = after.get("primitives")
        if not isinstance(primitives, dict):
            problems.append("after.primitives missing")
        else:
            for pid in REQUIRED_PRIMITIVES:
                p = primitives.get(pid)
                if not isinstance(p, dict):
                    problems.append(f"primitive {pid} missing")
                    continue
                for key in ("class", "status", "requirements", "evidence", "file"):
                    if not p.get(key):
                        problems.append(f"primitive {pid}.{key} missing")

    tests = receipt.get("tests")
    if not isinstance(tests, dict):
        problems.append("tests block missing")
    else:
        for mode in ("release", "asan_ubsan"):
            t = tests.get(mode)
            if not isinstance(t, dict):
                problems.append(f"tests.{mode} missing")
                continue
            if "8/8 PASS, 0 failed" not in str(t.get("result", "")):
                problems.append(f"tests.{mode}.result is not 8/8 PASS")
            log = t.get("log")
            if not isinstance(log, list) or not log:
                problems.append(f"tests.{mode}.log missing")
                continue
            joined = "\n".join(str(line) for line in log)
            if "[FAIL]" in joined:
                problems.append(f"tests.{mode}.log contains FAIL")
            if "tests_passed=8 tests_failed=0" not in joined:
                problems.append(f"tests.{mode}.log missing 8 passed / 0 failed")
            if sum(1 for line in log if str(line).startswith("[PASS]")) != 8:
                problems.append(f"tests.{mode}.log must have 8 [PASS] lines")
        if not isinstance(tests.get("build"), dict):
            problems.append("tests.build missing")

    controls = receipt.get("controls_and_cutwires")
    if not isinstance(controls, list) or len(controls) < len(REQUIRED_CONTROLS):
        problems.append("controls_and_cutwires missing or too few")
    else:
        seen = set()
        for item in controls:
            if not isinstance(item, dict):
                problems.append("control entry is not an object")
                continue
            cid = item.get("id")
            seen.add(cid)
            if item.get("result") != "PASS":
                problems.append(f"control not PASS: {item!r}")
            for key in ("requirement", "injection", "observed"):
                if not item.get(key):
                    problems.append(f"control {cid} missing {key}")
        missing_controls = sorted(str(c) for c in REQUIRED_CONTROLS - seen)
        if missing_controls:
            problems.append(f"required controls missing: {missing_controls}")

    file_hashes = receipt.get("file_hashes")
    if not isinstance(file_hashes, dict) or not file_hashes:
        problems.append("file_hashes missing or empty")
    else:
        missing_files = sorted(REQUIRED_FILE_HASHES - set(file_hashes))
        if missing_files:
            problems.append(f"required file hashes missing: {missing_files}")
        for rel, info in sorted(file_hashes.items()):
            path = repo / rel
            if not path.is_file():
                problems.append(f"hashed file missing: {rel}")
                continue
            actual = file_sha256(path)
            expected = info.get("sha256") if isinstance(info, dict) else info
            if actual != expected:
                problems.append(f"hash mismatch: {rel}")
            if isinstance(info, dict) and "bytes" in info:
                if path.stat().st_size != info["bytes"]:
                    problems.append(f"size mismatch: {rel}")

    artifacts = receipt.get("artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        problems.append("artifacts missing or empty")
    elif check_artifacts:
        for art in artifacts:
            if not isinstance(art, dict) or not art.get("path"):
                problems.append("artifact entry malformed")
                continue
            path = Path(str(art["path"]))
            if not path.is_absolute():
                path = repo / path
            if not path.is_file():
                problems.append(f"artifact missing: {art['path']}")
                continue
            if file_sha256(path) != art.get("sha256"):
                problems.append(f"artifact hash mismatch: {art['path']}")
            if path.stat().st_size != art.get("bytes"):
                problems.append(f"artifact size mismatch: {art['path']}")

    remaining = receipt.get("remaining_gaps")
    if not isinstance(remaining, list) or not remaining:
        problems.append("remaining_gaps missing or empty")
    elif not any("NODATA" in str(g) for g in remaining):
        problems.append("remaining_gaps must record honest NODATA limits")

    nodata = receipt.get("nodata")
    if not isinstance(nodata, list) or not nodata:
        problems.append("nodata limits list missing or empty")
    else:
        for n in nodata:
            if "NODATA:" not in str(n):
                problems.append(f"nodata entry not typed: {n!r}")

    registration = receipt.get("registration_needed_integration")
    if not isinstance(registration, dict):
        problems.append("registration_needed_integration missing")
    elif "NODATA:" not in str(registration.get("status", "")):
        problems.append("registration status must record NODATA")

    return problems


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=str(Path(__file__).resolve().parents[2]))
    ap.add_argument(
        "--receipt",
        default="reports/receipts/plan12_control_primitives_closure.json",
    )
    ap.add_argument("--test-binary", default="")
    args = ap.parse_args()

    repo = Path(args.repo).resolve()
    receipt_path = Path(args.receipt)
    if not receipt_path.is_absolute():
        receipt_path = repo / receipt_path
    try:
        receipt = json.loads(receipt_path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR reading receipt: {exc}")
        return 2
    if not isinstance(receipt, dict):
        print("ERROR receipt is not a JSON object")
        return 1

    problems = validate_receipt(receipt, repo, check_artifacts=True)
    recorded = receipt.get("payload_sha256")
    recomputed = digest(payload_of(receipt))

    tampered = tamper_one_field(receipt)
    tamper_digest = digest(payload_of(tampered))
    tamper_problems = validate_receipt(tampered, repo, check_artifacts=False)
    tamper_rejected = (
        tamper_digest != recorded
        and any("payload_sha256 mismatch" in p for p in tamper_problems)
    )
    if not tamper_rejected:
        problems.append("tamper check failed: one-field tamper was not rejected")

    test_rc = None
    if args.test_binary:
        try:
            proc = subprocess.run(
                [args.test_binary],
                capture_output=True,
                text=True,
                timeout=180,
            )
            test_rc = proc.returncode
            out = proc.stdout + proc.stderr
            if proc.returncode != 0:
                problems.append(f"test binary exited {proc.returncode}")
            if "[FAIL]" in out:
                problems.append("test binary printed [FAIL]")
            if "tests_passed=8" not in out or "tests_failed=0" not in out:
                problems.append("test binary output missing 8 passed / 0 failed")
        except (OSError, subprocess.SubprocessError) as exc:
            problems.append(f"test binary run failed: {exc}")

    print(f"receipt: {receipt_path}")
    print(f"payload_sha256: {recorded}")
    print(f"recomputed:     {recomputed}")
    print(
        f"tamper_digest:  {tamper_digest} "
        f"({'REJECTED' if tamper_rejected else 'ACCEPTED-BAD'})"
    )
    print(f"verified_files: {len(receipt.get('file_hashes', {}))}")
    print(f"verified_artifacts: {len(receipt.get('artifacts', []))}")
    if test_rc is not None:
        print(f"test_binary_rc: {test_rc}")
    if problems:
        for p in problems:
            print(f"FAIL: {p}")
        return 1
    print(
        "PASS: seal valid, one-field tamper rejected, statuses, test results, "
        "controls, file/artifact hashes and NODATA limits match"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
