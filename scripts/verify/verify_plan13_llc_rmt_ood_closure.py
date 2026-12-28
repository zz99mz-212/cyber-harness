#!/usr/bin/env python3
"""verify_plan13_llc_rmt_ood_closure.py - read-only verification of the Plan 13
LLC PMU / RMT OOD / scalar-twin closure receipt.

Verifies, without writing or rebuilding:
  * the receipt parses, declares the expected schema and self-seals under its
    declared canonicalization (json sort_keys=True separators=(',',':')
    ensure_ascii=True, UTF-8, SHA-256 over the object without payload_sha256);
  * every source_sha256 and evidence_sha256 binding matches the file on disk;
  * no advantage (and no quantum advantage) is claimed;
  * the LLC arm is truthful: LLC event is NODATA with exact event/config/errno,
    no LLC counter value is present, the supplementary core/L2 counter is
    labelled core_l2_cache_misses and is retired below the 2% margin;
  * the RMT OOD arm satisfies its pre-registered gates (AUROC >= 0.85, beats
    the degree control by >= 0.05, null FPR <= 5%, lead >= 1 epoch, shrinkage
    reduces lambda_max, deflation improves OOD accuracy >= 2 pp) and its
    metrics agree with the raw evidence JSON line;
  * the scalar twin arm has 0 bit diffs and bounded f64 class counts sum;
  * every release and ASan/UBSan test log exists, matches its hash, reports
    rc 0 / failed 0 and contains no sanitizer error;
  * tampering (flip advantage_claimed; alter a metric; or alter a metric and
    recompute the seal) is rejected.

Exit codes: 0 every check PASS, 1 any FAIL, 2 usage/runtime error.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import sys
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve()
DEFAULT_REPO = SCRIPT_PATH.parents[2]
RECEIPT_REL = "reports/receipts/plan13_llc_rmt_ood_closure.json"
SEAL_FIELD = "payload_sha256"
EXPECTED_SCHEMA = "cyber.plan13.llc_rmt_ood_closure.receipt.v1"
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


def seal_of(obj: dict) -> str:
    body = {k: v for k, v in obj.items() if k != SEAL_FIELD}
    return sha256_hex(canonical(body, True))


def reseal(obj: dict) -> dict:
    out = copy.deepcopy(obj)
    out.pop(SEAL_FIELD, None)
    out[SEAL_FIELD] = seal_of(out)
    return out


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
    got = seal_of(receipt)
    if got == claimed:
        report.add("receipt:seal", "PASS", f"{SEAL_FIELD} matches")
        return True
    report.add("receipt:seal", "FAIL", f"claimed={claimed} recomputed={got}")
    return False


def verify_bindings(report: Report, repo: Path, receipt: dict) -> None:
    for key in ("source_sha256", "evidence_sha256"):
        bindings = receipt.get(key, {})
        if not isinstance(bindings, dict) or not bindings:
            report.add(f"receipt:{key}", "FAIL", f"no {key} bindings")
            continue
        ok = bad = 0
        for rel, claimed in sorted(bindings.items()):
            actual = sha256_file(repo / rel)
            if actual == claimed:
                ok += 1
            else:
                bad += 1
                report.add(f"receipt:{key}:{rel}", "FAIL",
                           f"claimed={claimed} actual={actual}")
        report.add(f"receipt:{key}", "PASS" if bad == 0 else "FAIL",
                   f"{ok}/{ok + bad} bindings match")


def check_llc(report: Report, receipt: dict) -> None:
    arm = receipt.get("llc_pmu_arm", {})
    if not isinstance(arm, dict):
        report.add("llc:arm", "FAIL", "missing llc_pmu_arm")
        return
    report.add("llc:available",
               "PASS" if arm.get("llc_available") is False else "FAIL",
               f"llc_available={arm.get('llc_available')!r}")
    status = str(arm.get("status", ""))
    exact = (status.startswith("NODATA:pmu-open-failed:") and
             "llc_read_miss" in status and "type=3" in status and
             "config=0x10002" in status and "errno=2" in status)
    report.add("llc:typed-nodata", "PASS" if exact else "FAIL",
               f"status={status!r}")
    report.add("llc:no-fabricated-value",
               "PASS" if "llc_value" not in arm or
               arm.get("llc_value") in (None, "NODATA") else "FAIL",
               "no LLC metric is present when the event is refused")
    events = arm.get("attempted_events", [])
    ok_events = isinstance(events, list) and len(events) == 2
    if ok_events:
        by_name = {e.get("name"): e for e in events}
        ok_events = (
            set(by_name) == {"llc_read_access", "llc_read_miss"} and
            all(e.get("type") == 3 and e.get("errno") == 2 and
                str(e.get("status", "")).startswith("NODATA:pmu-open-failed:")
                for e in events) and
            by_name["llc_read_access"].get("config") == "0x2" and
            by_name["llc_read_miss"].get("config") == "0x10002")
    report.add("llc:exact-events", "PASS" if ok_events else "FAIL",
               f"attempted_events={events!r}")

    sup = arm.get("supplementary_core_l2", {})
    if not isinstance(sup, dict):
        report.add("llc:supplementary", "FAIL", "missing supplementary arm")
        return
    kind_ok = (sup.get("counter_kind") == "core_l2_cache_misses" and
               sup.get("core_event") == "cache_misses" and
               sup.get("core_event_config") == "0x3" and
               sup.get("pmu_valid") is True)
    report.add("llc:supplementary-kind", "PASS" if kind_ok else "FAIL",
               f"counter_kind={sup.get('counter_kind')!r} "
               f"core_event={sup.get('core_event')!r}")
    try:
        cold60 = float(sup["cold_base60_misses_per_lookup"])
        coldbin = float(sup["cold_binary_misses_per_lookup"])
        steady60 = float(sup["steady_base60_misses_per_lookup"])
        steadybin = float(sup["steady_binary_misses_per_lookup"])
        cold_gain = float(sup["cold_gain_pct"])
        steady_gain = float(sup["steady_gain_pct"])
        cycles_ratio = (float(sup["base60_encode_cycles_per_lookup"]) /
                        float(sup["binary_cycles_per_lookup"]))
        consistent = (
            abs(cold_gain - 100.0 * (coldbin - cold60) / coldbin) < 1e-3 and
            abs(steady_gain - 100.0 * (steadybin - steady60) / steadybin) < 1e-3)
    except Exception as exc:  # noqa: BLE001
        consistent = False
        cold_gain = steady_gain = -1e9
        cycles_ratio = 1e9
        report.add("llc:gain-arithmetic", "FAIL", f"missing/non-numeric: {exc}")
    if consistent:
        report.add("llc:gain-arithmetic", "PASS",
                   "cold/steady gain recomputes from misses")
    else:
        report.add("llc:gain-arithmetic", "FAIL",
                   "gain does not match misses")
    expected_sup = ("PROMISING:needs-tost-and-production-wiring"
                    if (cold_gain >= 2.0 and steady_gain >= 2.0 and
                        cycles_ratio <= 1.0)
                    else "RETIRE:below-preregistered-margin")
    retired = (expected_sup == "RETIRE:below-preregistered-margin" and
               arm.get("verdict") == "RETIRE:below-preregistered-margin(not-LLC)" and
               sup.get("supplementary_verdict") == expected_sup)
    report.add("llc:retire-verdict", "PASS" if retired else "FAIL",
               f"cold_gain={cold_gain} steady_gain={steady_gain} "
               f"cycles_ratio={cycles_ratio} verdict={arm.get('verdict')!r} "
               f"expected_sup={expected_sup!r}")
    cw = arm.get("cut_wires", [])
    report.add("llc:cut-wires",
               "PASS" if isinstance(cw, list) and len(cw) >= 2 else "FAIL",
               f"{len(cw) if isinstance(cw, list) else 'missing'} cut-wires")


def check_rmt(report: Report, receipt: dict) -> None:
    arm = receipt.get("rmt_ood_arm", {})
    if not isinstance(arm, dict):
        report.add("rmt:arm", "FAIL", "missing rmt_ood_arm")
        return
    m = arm.get("metrics", {})
    if not isinstance(m, dict):
        report.add("rmt:metrics", "FAIL", "missing metrics")
        return
    try:
        runs = int(m["runs_per_class"])
        total = int(m["total_valid"])
        theta_auroc = float(m["theta_auroc"])
        degree_auroc = float(m["degree_auroc"])
        margin = float(m["auroc_margin"])
        null_runs = int(m["null_alarm_runs"])
        null_frac = float(m["null_alarm_fraction"])
        shifted_total = int(m["shifted_total"])
        lead_loss_ok = int(m["shifted_lead_loss_ok"])
        lead_ood_ok = int(m["shifted_lead_ood_ok"])
        lead_ood_frac = float(m["lead_ood_fraction"])
        lead_loss_frac = float(m["lead_loss_fraction"])
        med_loss = float(m["median_lead_loss"])
        med_ood = float(m["median_lead_ood"])
        shrink_ok = int(m["shrink_ok"])
        deflate_gain = float(m["deflate_acc_gain_mean"])
    except Exception as exc:  # noqa: BLE001
        report.add("rmt:metrics", "FAIL", f"missing/non-numeric metric: {exc}")
        return
    checks = {
        "rmt:runs": runs >= 20 and total == 2 * runs,
        "rmt:auroc": theta_auroc >= 0.85 and abs(margin - (theta_auroc - degree_auroc)) < 1e-6,
        "rmt:control-margin": margin >= 0.05,
        "rmt:null-fpr": null_frac <= 0.05 and abs(null_frac - null_runs / runs) < 1e-4,
        "rmt:lead-loss": lead_loss_ok == shifted_total and lead_loss_frac == 1.0 and shifted_total == runs,
        "rmt:lead-ood": lead_ood_frac >= 0.90 and abs(lead_ood_frac - lead_ood_ok / shifted_total) < 1e-4,
        "rmt:lead-epochs": med_loss >= 1.0 and med_ood >= 1.0,
        "rmt:shrinkage": shrink_ok == shifted_total,
        "rmt:deflation": deflate_gain >= 0.02,
    }
    for cid, ok in checks.items():
        report.add(cid, "PASS" if ok else "FAIL", f"ok={ok}")
    report.add("rmt:verdict",
               "PASS" if m.get("verdict") == "PROMISING:synthetic-ood-lead-time" else "FAIL",
               f"verdict={m.get('verdict')!r}")
    cfg = arm.get("config", {})
    report.add("rmt:config",
               "PASS" if isinstance(cfg, dict) and cfg.get("epochs") == 72 and
               cfg.get("shift_epoch") == 28 and cfg.get("runs_per_class") == 24 else "FAIL",
               f"config={cfg!r}")
    cw = arm.get("cut_wires", [])
    report.add("rmt:cut-wires",
               "PASS" if isinstance(cw, list) and len(cw) >= 4 else "FAIL",
               f"{len(cw) if isinstance(cw, list) else 'missing'} cut-wires")


def check_scalar(report: Report, receipt: dict) -> None:
    arm = receipt.get("scalar_twin_arm", {})
    if not isinstance(arm, dict):
        report.add("scalar:arm", "FAIL", "missing scalar_twin_arm")
        return
    ok = (arm.get("verdict") == "PASS:0-bit-diffs" and
          arm.get("hamming_mismatches") == 0 and
          arm.get("counter_add_mismatches") == 0 and
          arm.get("counter_sum_mismatches") == 0 and
          arm.get("base60_batch_mismatches") == 0)
    report.add("scalar:bit-identity", "PASS" if ok else "FAIL", f"ok={ok}")
    f = arm.get("f64_classes", {})
    try:
        okf = (int(f["samples"]) == int(f["exact"]) + int(f["one_ulp"]) + int(f["more"])
               and int(f["samples"]) > 0)
    except Exception:  # noqa: BLE001
        okf = False
    report.add("scalar:f64-classes", "PASS" if okf else "FAIL", f"f64={f!r}")
    cw = arm.get("cut_wires", [])
    report.add("scalar:cut-wires",
               "PASS" if isinstance(cw, list) and len(cw) >= 1 else "FAIL",
               f"{len(cw) if isinstance(cw, list) else 'missing'} cut-wire(s)")


def parse_json_line(text: str):
    for line in text.splitlines():
        if line.startswith("JSON:"):
            try:
                return json.loads(line[len("JSON:"):])
            except Exception:  # noqa: BLE001
                return None
    return None


def check_tests(report: Report, repo: Path, receipt: dict) -> None:
    tests = receipt.get("tests", {})
    arm_data = receipt.get("llc_pmu_arm", {}).get("supplementary_core_l2", {})
    rmt_metrics = receipt.get("rmt_ood_arm", {}).get("metrics", {})
    scalar_arm = receipt.get("scalar_twin_arm", {})
    for lane in ("release", "asan_ubsan"):
        entries = tests.get(lane, []) if isinstance(tests, dict) else []
        if not isinstance(entries, list) or not entries:
            report.add(f"tests:{lane}", "FAIL", f"no {lane} tests recorded")
            continue
        for e in entries:
            name = e.get("name", "?")
            base = f"tests:{lane}:{name}"
            ok = (e.get("rc") == 0 and e.get("failed") == 0 and
                  int(e.get("passed", 0)) > 0 and
                  isinstance(e.get("binary_sha256"), str) and
                  SHA64.fullmatch(e.get("binary_sha256", "")) is not None)
            report.add(base, "PASS" if ok else "FAIL",
                       f"rc={e.get('rc')} passed={e.get('passed')} "
                       f"failed={e.get('failed')} binary_sha256={e.get('binary_sha256')!r}")
            log_rel = e.get("log")
            log_sha = e.get("log_sha256")
            if not isinstance(log_rel, str) or not isinstance(log_sha, str):
                report.add(base + ":log", "FAIL", "missing log path/hash")
                continue
            log_path = repo / log_rel
            actual = sha256_file(log_path)
            if actual != log_sha or not SHA64.fullmatch(log_sha):
                report.add(base + ":log", "FAIL",
                           f"log hash mismatch claimed={log_sha} actual={actual}")
                continue
            try:
                text = log_path.read_text(errors="replace")
            except OSError as exc:
                report.add(base + ":log", "FAIL", f"cannot read: {exc}")
                continue
            sanitizer_clean = ("ERROR: AddressSanitizer" not in text and
                               "ERROR: LeakSanitizer" not in text and
                               "runtime error:" not in text)
            parsed = parse_json_line(text)
            json_ok = isinstance(parsed, dict)
            summary = f"{e.get('passed')} passed, {e.get('failed')} failed"
            matches = True
            if json_ok:
                if "test_plan13_llc_pmu" in name:
                    # Release log must match the sealed metrics exactly; ASan
                    # instrumentation changes absolute counts, so only the
                    # counter-kind/NODATA labels are checked there.
                    if lane == "release":
                        for k in ("cold_base60_misses_per_lookup",
                                  "cold_binary_misses_per_lookup",
                                  "steady_base60_misses_per_lookup",
                                  "steady_binary_misses_per_lookup",
                                  "cold_gain_pct", "steady_gain_pct"):
                            if abs(float(parsed.get(k, 1e300)) -
                                   float(arm_data.get(k, -1e300))) > 1e-6:
                                matches = False
                    if parsed.get("counter_kind") != arm_data.get("counter_kind"):
                        matches = False
                    if parsed.get("llc_available") is not False:
                        matches = False
                elif "test_plan13_rmt_ood" in name:
                    for k in ("runs_per_class", "total_valid", "theta_auroc",
                              "degree_auroc", "auroc_margin",
                              "null_alarm_runs", "null_alarm_fraction",
                              "shifted_lead_loss_ok", "shifted_lead_ood_ok",
                              "median_lead_loss", "median_lead_ood",
                              "shrink_ok", "deflate_acc_gain_mean",
                              "verdict"):
                        if parsed.get(k) != rmt_metrics.get(k):
                            if not (isinstance(parsed.get(k), (int, float)) and
                                    isinstance(rmt_metrics.get(k), (int, float)) and
                                    abs(float(parsed.get(k)) -
                                        float(rmt_metrics.get(k))) < 1e-6):
                                matches = False
                elif "test_plan13_scalar_twin" in name:
                    for k in ("hamming_mismatches", "counter_add_mismatches",
                              "counter_sum_mismatches",
                              "base60_batch_mismatches", "verdict"):
                        if parsed.get(k) != scalar_arm.get(k):
                            matches = False
                    if parsed.get("f64_samples") != scalar_arm.get("f64_classes", {}).get("samples"):
                        matches = False
                    if parsed.get("f64_exact") != scalar_arm.get("f64_classes", {}).get("exact"):
                        matches = False
                    if parsed.get("f64_one_ulp") != scalar_arm.get("f64_classes", {}).get("one_ulp"):
                        matches = False
                    if parsed.get("f64_more") != scalar_arm.get("f64_classes", {}).get("more"):
                        matches = False
            report.add(base + ":log",
                       "PASS" if sanitizer_clean and json_ok and summary in text and matches else "FAIL",
                       f"sanitizer_clean={sanitizer_clean} json={json_ok} "
                       f"summary={'ok' if summary in text else 'missing'} "
                       f"matches_receipt={matches}")
        if lane == "asan_ubsan":
            report.add("tests:asan-clean",
                       "PASS" if all(e.get("rc") == 0 for e in entries) else "FAIL",
                       f"{len(entries)} sanitizer test logs checked")

def check_semantics(report: Report, repo: Path, receipt: dict) -> None:
    report.add("receipt:schema",
               "PASS" if receipt.get("schema") == EXPECTED_SCHEMA else "FAIL",
               f"schema={receipt.get('schema')!r}")
    for field in ("advantage_claimed", "quantum_advantage_claimed"):
        report.add(f"receipt:{field}",
                   "PASS" if receipt.get(field) is False else "FAIL",
                   f"{field}={receipt.get(field)!r}")
    host = receipt.get("host", {})
    report.add("host:paranoid",
               "PASS" if str(host.get("perf_event_paranoid")) == "0" else "FAIL",
               f"paranoid={host.get('perf_event_paranoid')!r}")
    report.add("host:no-amd-l3",
               "PASS" if host.get("amd_l3_device_present") is False and
               host.get("amd_uncore_device_present") is False else "FAIL",
               "no amd_l3/amd_uncore PMU device recorded")
    check_llc(report, receipt)
    check_rmt(report, receipt)
    check_scalar(report, receipt)
    check_tests(report, repo, receipt)
    rem = receipt.get("remaining_nodata", [])
    report.add("receipt:remaining-nodata",
               "PASS" if isinstance(rem, list) and len(rem) >= 3 else "FAIL",
               f"{len(rem) if isinstance(rem, list) else 'missing'} entries")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=str(DEFAULT_REPO))
    args = ap.parse_args()
    repo = Path(args.repo).resolve()
    receipt_path = repo / RECEIPT_REL
    try:
        receipt = json.loads(receipt_path.read_text())
    except Exception as exc:  # noqa: BLE001
        print(f"verify_plan13_llc_rmt_ood_closure: cannot read {receipt_path}: {exc}")
        return 2
    if not isinstance(receipt, dict):
        print("verify_plan13_llc_rmt_ood_closure: receipt is not an object")
        return 2

    report = Report()
    verify_seal(report, receipt)
    verify_bindings(report, repo, receipt)
    check_semantics(report, repo, receipt)

    # Tamper verification 1: flip advantage_claimed without resealing -> seal fails.
    tampered = copy.deepcopy(receipt)
    tampered["advantage_claimed"] = True
    report.add("tamper:seal-rejects-flip",
               "PASS" if not verify_seal(Report(), tampered) else "FAIL",
               "flipping advantage_claimed breaks payload_sha256")
    # Tamper verification 2: alter LLC metric without resealing -> seal fails.
    tampered2 = copy.deepcopy(receipt)
    try:
        tampered2["llc_pmu_arm"]["supplementary_core_l2"]["cold_base60_misses_per_lookup"] += 1.0
    except Exception:  # noqa: BLE001
        pass
    report.add("tamper:seal-rejects-metric",
               "PASS" if not verify_seal(Report(), tampered2) else "FAIL",
               "altering a metric breaks payload_sha256")
    # Tamper verification 3: alter a gated metric and reseal -> semantic gate fails.
    tampered3 = copy.deepcopy(receipt)
    try:
        tampered3["rmt_ood_arm"]["metrics"]["theta_auroc"] = 0.10
    except Exception:  # noqa: BLE001
        pass
    tampered3 = reseal(tampered3)
    r3 = Report()
    check_rmt(r3, tampered3)
    report.add("tamper:semantic-rejects-resealed-metric",
               "PASS" if r3.counts()["FAIL"] > 0 else "FAIL",
               "resealed theta_auroc=0.10 is rejected by the gate check")

    counts = report.counts()
    for c in report.checks:
        if c["status"] == "FAIL":
            print(f"FAIL {c['id']}: {c['detail']}")
    print(f"verify_plan13_llc_rmt_ood_closure: PASS={counts['PASS']} "
          f"FAIL={counts['FAIL']} NODATA={counts['NODATA']} "
          f"rc={report.rc()}")
    return report.rc()


if __name__ == "__main__":
    sys.exit(main())
