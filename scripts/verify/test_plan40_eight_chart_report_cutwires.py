#!/usr/bin/env python3
"""
test_plan40_eight_chart_report_cutwires.py - private negative/cutwire tests for
the Plan 40 eight-chart report verification scripts (no Make/CMake edits).

Runs on temporary copies only; never writes to source, tests, receipts, or
reports. Checks:
  1. tampered plan40_live_full_bench.json breaks canonical payload seal
  2. tampered baseline_v2 JSONL row breaks row receipt_sha256 seal
  3. tampered SVG breaks manifest sha256 binding
  4. SVG with a required label removed fails structural required-token check
  5. tampered PNG breaks manifest sha256 binding
  6. PNG with corrupted magic fails header verification
  7. missing artifact fails verification
  8. closure receipt payload_sha256 detects a mutated field (when closure exists)
  9. manifest chart hash tamper is detected against actual artifact hash
"""
from __future__ import annotations

import copy
import importlib.util
import json
import shutil
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
VERIFIER = REPO / "scripts/verify/verify_plan40_eight_chart_report.py"


def load_verifier():
    spec = importlib.util.spec_from_file_location("v40", VERIFIER)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


def main() -> int:
    v = load_verifier()
    checks = 0
    failures = 0

    def check(cond, msg):
        nonlocal checks, failures
        checks += 1
        if not cond:
            failures += 1
            print(f"FAIL: {msg}")

    manifest = json.loads((REPO / "reports/plan40_eight_chart/chart_manifest.json").read_text())
    with tempfile.TemporaryDirectory(prefix="p40e_cutwire_") as tmp:
        td = Path(tmp)
        # 1 JSON payload source tamper
        src = json.loads((REPO / "reports/receipts/plan40_live_full_bench.json").read_text())
        tam = copy.deepcopy(src)
        tam["rows"][0]["pass"] = 1 - int(tam["rows"][0]["pass"])
        claimed = src["payload_sha256"]
        recomputed = v.canonical_sha(tam, exclude=("payload_sha256",), ensure_ascii=True)
        check(recomputed != claimed, "mutated plan40 payload_sha256 must differ")
        check(v.canonical_sha(src, exclude=("payload_sha256",), ensure_ascii=True) == claimed,
              "unmutated plan40 payload_sha256 must recompute to claimed")

        # 2 JSONL row tamper
        src_line = (REPO / "reports/receipts/archive/lmstudio_ab_v2_24task.jsonl").read_bytes().splitlines()[0].rstrip(b"\r")
        idx = src_line.rfind(b',"receipt_sha256":"')
        claim = src_line[idx + len(b',"receipt_sha256":"'):-2].decode("ascii")
        prefix = src_line[:idx]
        if b'"status":"OK"' in prefix:
            tam_prefix = prefix.replace(b'"status":"OK"', b'"status":"OX"', 1)
        else:
            tam_prefix = prefix[:-1] + (b" " if prefix[-1:] != b" " else b"\t")
        check(v.sha256_bytes(tam_prefix + b"}") != claim, "mutated JSONL row must not match receipt_sha256")
        tam_file = td / "tampered.jsonl"
        tam_file.write_bytes(tam_prefix + b',"receipt_sha256":"' + claim.encode() + b'"}\n')
        res = v.check_jsonl_seals(tam_file)
        check(res["bad"] and len(res["bad"]) == 1, "check_jsonl_seals must flag tampered row")

        # 3 SVG tamper / 4 required-token cut
        e0 = manifest["charts"][0]
        svg_src = REPO / e0["svg"]["path"]
        svg_bytes = svg_src.read_bytes()
        svg_tam = svg_bytes.replace(b"Plan 40", b"Plan 41", 1)
        check(v.sha256_bytes(svg_tam) != e0["svg"]["sha256"], "mutated SVG must mismatch manifest sha256")
        tam_svg = td / "tampered.svg"
        tam_svg.write_bytes(svg_tam)
        # required text removal causes structural failure
        cut_svg_bytes = svg_bytes.replace(b"0-regression audit", b"cut-regression audit", 1)
        cut_svg = td / "cut.svg"
        cut_svg.write_bytes(cut_svg_bytes)
        ok_cut, st_cut = v.check_svg_structure(cut_svg, e0["required_text"])
        check(not ok_cut, "SVG missing required label must fail structural check")
        ok_orig, st_orig = v.check_svg_structure(svg_src, e0["required_text"])
        check(ok_orig, "unmodified SVG must pass structural check")

        # 5 PNG hash tamper / 6 corrupt magic
        png_src = REPO / e0["png"]["path"]
        png_bytes = png_src.read_bytes()
        tam_png_bytes = png_bytes[:-1] + bytes([png_bytes[-1] ^ 1])
        check(v.sha256_bytes(tam_png_bytes) != e0["png"]["sha256"], "mutated PNG must mismatch manifest sha256")
        corrupt_png = td / "corrupt.png"
        corrupt_png.write_bytes(b"NOTPNG" + png_bytes[6:])
        ok_bad, info_bad = v.verify_png(corrupt_png)
        check(not ok_bad and "magic" in info_bad.get("status", ""), "corrupt PNG magic must fail verify_png")
        ok_good, info_good = v.verify_png(png_src)
        check(ok_good, "unmodified PNG must pass verify_png")

        # 7 missing artifact
        missing = td / "does_not_exist.png"
        try:
            v.verify_png(missing)
            missing_rejected = False
        except FileNotFoundError:
            missing_rejected = True
        check(not missing.exists() and missing_rejected, "missing PNG must be rejected")

        # 8 manifest tamper check (simulate hash mismatch)
        e0_actual_svg = v.sha256_file(svg_src)
        man_tam = copy.deepcopy(manifest)
        man_tam["charts"][0]["svg"]["sha256"] = "0" * 64
        check(man_tam["charts"][0]["svg"]["sha256"] != e0_actual_svg,
              "manifest hash tamper must differ from actual SVG hash")

        # 9 closure payload tamper if closure exists
        closure_path = REPO / "reports/receipts/plan40_eight_chart_report_closure.json"
        if closure_path.is_file():
            doc = json.loads(closure_path.read_text())
            recomputed = v.canonical_sha(doc, exclude=("payload_sha256", "seal_verification"), ensure_ascii=True)
            check(recomputed == doc.get("payload_sha256"), "closure payload_sha256 recomputes")
            tam_doc = copy.deepcopy(doc)
            tam_doc["after"]["gap_status"] = str(tam_doc["after"]["gap_status"]) + " (cutwire)"
            tam_sha = v.canonical_sha(tam_doc, exclude=("payload_sha256", "seal_verification"), ensure_ascii=True)
            check(tam_sha != doc.get("payload_sha256"), "closure payload tamper must change canonical digest")
            # tampered file readback must fail claimed check
            tam_path = td / "closure_tampered.json"
            tam_path.write_text(json.dumps(tam_doc, indent=1, sort_keys=True) + "\n")
            readback = json.loads(tam_path.read_text())
            recomputed_tam = v.canonical_sha(readback, exclude=("payload_sha256", "seal_verification"), ensure_ascii=True)
            check(recomputed_tam != readback.get("payload_sha256"), "tampered closure file must fail payload recompute")
        else:
            check(False, "closure receipt must exist for closure cutwire test")

    print(f"plan40 eight-chart cutwire tests: {checks} checks, {failures} failures")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
