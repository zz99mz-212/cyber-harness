#!/usr/bin/env python3
"""Plan 18 ambiguity metrics gate and closure-receipt sealer.

Validates the JSON emitted by scripts/verify/plan18_ambiguity_metrics_driver.cpp
(real measured ambiguity metrics + deterministic negative controls) and seals
reports/receipts/plan18_ambiguity_metrics_closure.json with a canonical
payload_sha256. It also writes the closure audit report and performs tamper
verification on the sealed closure receipt.

Usage:
  plan18_ambiguity_metrics_gate.py \
      --driver-json /tmp/opencode/w13_plan18b/driver.json \
      --seal reports/receipts/plan18_ambiguity_metrics_closure.json \
      --report reports/audits/plan18_ambiguity_metrics_closure.md \
      --file include/cyber/plan18_ambiguity_metrics.hpp \
      --test-log 'release|...|/tmp/opencode/w13_plan18b/test_release.log'
"""

import argparse
import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

CLOSURE_SCHEMA = "cyber.plan18_ambiguity_metrics_closure.v1"
DRIVER_SCHEMA = "cyber.plan18_ambiguity_metrics_driver.v1"
METRICS_SCHEMA = "cyber.chat.ambiguity.metrics.v1"


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def payload_sha256(receipt):
    body = dict(receipt)
    body.pop("payload_sha256", None)
    return hashlib.sha256(canonical(body).encode()).hexdigest()


def git_head(repo):
    try:
        return subprocess.check_output(
            ["git", "-C", repo, "rev-parse", "HEAD"], text=True
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        return ""


def parse_test_log(spec):
    parts = spec.split("|", 2)
    if len(parts) != 3:
        raise SystemExit("--test-log must be LABEL|COMMAND|PATH: " + spec)
    label, command, path = parts
    summary = []
    if Path(path).is_file():
        lines = Path(path).read_text(errors="replace").splitlines()
        summary = [line for line in lines if "passed" in line or "failed" in line]
        summary = summary[-3:]
    return {
        "label": label,
        "command": command,
        "log": path,
        "log_sha256": sha256_file(path) if Path(path).is_file() else "",
        "summary": summary,
    }


def load_plan18_gaps(path):
    if not path or not Path(path).is_file():
        return []
    doc = json.loads(Path(path).read_text())
    for plan in doc.get("plans", []):
        if str(plan.get("plan")) == "18":
            return plan.get("remaining_gaps", [])
    return []


def load_independent_finding(path):
    if not path or not Path(path).is_file():
        return None
    doc = json.loads(Path(path).read_text())
    for cls, rows in doc.get("unresolved_gaps_by_class", {}).items():
        for row in rows:
            if row.get("gap") == "P18-AMBIGUITY":
                return {"class": cls, "reason": row.get("reason", "")}
    return None


def validate_driver(doc):
    errors = []

    def need(condition, message):
        if not condition:
            errors.append(message)

    need(doc.get("schema") == DRIVER_SCHEMA, "driver schema mismatch")
    need(doc.get("metrics_verified") is True,
         "metrics receipt verify failed: " + str(doc.get("metrics_verify")))
    need(doc.get("metrics_verify") == "OBSERVED", "metrics verify reason not OBSERVED")
    det = doc.get("determinism", {})
    need(det.get("identical") is True, "metrics receipt is not deterministic")
    need(det.get("body_identical") is True, "metrics receipt body is not deterministic")

    rec = doc.get("metrics_receipt", {})
    body = rec.get("body", {})
    need(rec.get("schema") == METRICS_SCHEMA, "metrics receipt schema mismatch")
    need(len(rec.get("receipt_sha256", "")) == 64, "metrics receipt sha missing")
    need(body.get("schema") == METRICS_SCHEMA, "metrics body schema mismatch")

    m = body.get("measurements", {})
    v = body.get("verdicts", {})
    need(m.get("ambiguous_total") == 30, "ambiguous_total != 30")
    need(m.get("ambiguous_flagged") == 30, "ambiguous_flagged != 30")
    need(m.get("ambiguous_missed") == 0, "CW_CHAT_SILENT_GUESS: ambiguous_missed != 0")
    need(m.get("unambiguous_total") == 20, "unambiguous_total != 20")
    need(m.get("unambiguous_flagged") == 0, "unambiguous_flagged != 0")
    need(m.get("candidate_misses") == 0, "candidate_misses != 0")
    need(m.get("ambiguity_recall") == "1.000000", "recall != 1.000000")
    need(m.get("unnecessary_clarification_rate") == "0.000000",
         "unnecessary clarification rate != 0.000000")
    need(m.get("class_total") == 50, "class_total != 50")
    need(m.get("class_correct") == 50, "class_correct != 50")
    expected_classes = {
        "unambiguous": (20, 20, 20),
        "multi_intent": (14, 14, 14),
        "mission_slot": (12, 12, 12),
        "meta_action": (4, 4, 4),
        "empty_input": (0, 0, 0),
        "forced_control": (0, 0, 0),
    }
    observed_classes = {
        row.get("class"): (row.get("ground_truth"), row.get("detected"), row.get("correct"))
        for row in m.get("class_counts", [])
    }
    need(observed_classes == expected_classes,
         "class counts mismatch: " + json.dumps(observed_classes, sort_keys=True))

    clar = m.get("clarification", {})
    need(clar.get("clarifying_turns", 0) > 0, "clarifying turns not measured")
    need(clar.get("operator_turns", 0) > 0, "operator turns not measured")
    need(clar.get("rate") not in (None, "NODATA"), "clarification rate missing")
    need(clar.get("ambiguous_scenario_rate", {}).get("n") == 30,
         "ambiguous clarification-rate distribution n != 30")
    res = m.get("resolution", {})
    need(res.get("resolved") == 30, "resolved != 30")
    need(res.get("unresolved") == 0, "unresolved != 0")
    ttr = res.get("turns_to_resolution", {})
    need(ttr.get("n") == 30, "turns-to-resolution n != 30")
    need(float(ttr.get("median", 0)) >= 2.0, "turns-to-resolution median < 2")
    recon = m.get("reconstruction", {})
    need(recon.get("total") == 50 and recon.get("correct") == 50,
         "reconstruction proxy counts != 50/50")
    need(float(recon.get("cohen_kappa", 0)) >= 0.80, "Cohen's kappa < 0.80")
    need(recon.get("human_study") == "NODATA:human-subjects-absent",
         "human study must remain NODATA:human-subjects-absent")

    cal = m.get("calibration", {})
    need(cal.get("selected") is True, "calibration did not select a threshold")
    need(cal.get("threshold_score") == "0.50", "calibrated threshold != 0.50")
    hold = cal.get("holdout_split", {})
    need((hold.get("tp"), hold.get("fp"), hold.get("fn"), hold.get("tn"))
         == (15, 0, 0, 10), "holdout confusion counts unexpected")
    need(hold.get("recall") == "1.000000", "holdout recall != 1.0")
    need(hold.get("unnecessary_clarification_rate") == "0.000000",
         "holdout unnecessary clarification != 0.0")
    need(len(cal.get("threshold_sweep", [])) == 5, "threshold sweep != 5 points")

    need(v.get("ambiguity_recall") == "OBSERVED", "recall verdict not OBSERVED")
    need(v.get("unnecessary_clarification") == "OBSERVED",
         "unnecessary clarification verdict not OBSERVED")
    need(v.get("candidate_completeness") == "OBSERVED",
         "candidate completeness verdict not OBSERVED")
    need(v.get("class_taxonomy") == "OBSERVED", "class taxonomy verdict not OBSERVED")
    need(v.get("clarification_rate") == "NODATA:not-yet-calibrated",
         "clarification-rate bar must stay NODATA:not-yet-calibrated")
    need(v.get("turns_to_resolution") == "NODATA:not-yet-calibrated",
         "turns-to-resolution bar must stay NODATA:not-yet-calibrated")
    need(v.get("reconstruction_proxy") == "OBSERVED",
         "reconstruction proxy verdict not OBSERVED")
    need(v.get("reconstruction_human") == "NODATA:human-subjects-absent",
         "human reconstruction verdict must stay NODATA")
    need(v.get("calibration") == "OBSERVED", "calibration verdict not OBSERVED")

    nc = doc.get("negative_controls", {})
    always = nc.get("always_ask", {})
    need(always.get("unnecessary_verdict") == "TARGET",
         "always-ask control did not fail unnecessary-clarification bar")
    need(always.get("class_verdict") == "TARGET",
         "always-ask control did not fail class taxonomy")
    need(always.get("unambiguous_flagged") == always.get("unambiguous_total") == 20,
         "always-ask control did not flag all unambiguous fixtures")
    never = nc.get("never_ask", {})
    need(never.get("recall_verdict") == "TARGET" and never.get("ambiguous_missed", 0) > 0,
         "never-ask control did not fail recall")
    need(never.get("class_verdict") == "TARGET" and
         never.get("candidate_verdict") == "TARGET",
         "never-ask control did not fail class/candidate bars")
    need(never.get("clarifying_turns") == 0, "never-ask control clarified turns")
    trunc = nc.get("truncated_candidates", {})
    need(trunc.get("candidate_verdict") == "TARGET" and
         trunc.get("candidate_misses", 0) > 0 and trunc.get("ambiguous_missed") == 0,
         "truncated-candidate control failed")
    imp = nc.get("impossible_calibration_threshold", {})
    need(imp.get("selected") is False and imp.get("calibration_verdict") == "TARGET",
         "impossible-threshold control did not fail calibration")
    need(imp.get("calibration_tp") == 0 and imp.get("calibration_fn") == 15,
         "impossible-threshold calibration split unexpected")
    need(imp.get("holdout_tp") == 0 and imp.get("holdout_fn") == 15,
         "impossible-threshold holdout split unexpected")

    tc = doc.get("tamper_controls", {})
    need(tc.get("count_rejected") is True and
         tc.get("count_reason") == "NODATA:receipt-field-mismatch",
         "count tamper control failed")
    need(tc.get("digest_rejected") is True and
         tc.get("digest_reason") == "NODATA:receipt-digest-mismatch",
         "digest tamper control failed")
    need(tc.get("missing_rejected") is True and
         tc.get("missing_reason") == "NODATA:receipt-missing",
         "missing seal control failed")
    need(tc.get("calibration_flag_rejected") is True and
         tc.get("calibration_flag_reason") == "NODATA:receipt-field-mismatch",
         "calibration flag tamper control failed")
    return errors


def build_closure(args, doc):
    body = doc["metrics_receipt"]["body"]
    m = body["measurements"]
    v = body["verdicts"]
    gaps = load_plan18_gaps(args.audit)
    gap_map = {gap.get("id"): gap for gap in gaps}
    amb_before = gap_map.get("P18-AMBIGUITY", {
        "status": "Target",
        "detail": "ambiguity recall / turns-to-resolution / blind-operator "
                  "reconstruction unimplemented",
    })
    iv = load_independent_finding(args.independent_verification)

    files = {path: sha256_file(path) for path in args.file}
    tests = [parse_test_log(spec) for spec in args.test_log]

    closure = {
        "schema": CLOSURE_SCHEMA,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "agent": "opencode.subagent.plan18b-w13",
        "repo": "cyber-harness",
        "head_sha": git_head(args.repo),
        "plan": "18",
        "scope": (
            "Plan 18 unowned gap P18-AMBIGUITY: implemented and measured "
            "ambiguity metrics (classes/counts, recall, unnecessary "
            "clarification, clarification rate distribution, "
            "turns-to-resolution distribution, transcript-only reconstruction "
            "proxy + Cohen's kappa, threshold calibration) over the real "
            "router/mission-compiler/controller/ConversationStore with a "
            "pre-registered 50-task set and deterministic negative/tamper "
            "controls."
        ),
        "gap_closures": {
            "P18-AMBIGUITY": {
                "before": {
                    "status": amb_before.get("status", "Target"),
                    "detail": amb_before.get("detail", ""),
                    "basis": amb_before.get("basis", "inherited"),
                    "source": "reports/audits/plan-closure-gaps.json",
                    "independent_verification_before": iv or {
                        "reason": amb_before.get("detail", ""),
                    },
                },
                "after": {
                    "status": "MEASURED",
                    "metrics_receipt_sha256": doc["metrics_receipt"]["receipt_sha256"],
                    "fixture_sha256": body["fixture_sha256"],
                    "fixtures": body["fixtures"],
                    "metrics": m,
                    "verdicts": v,
                    "requirement_status": {
                        "REQ-A18-07": "OBSERVED: recall 1.000000 on 30 ambiguous tasks; "
                                      "unnecessary clarification 0.000000 on 20 "
                                      "unambiguous tasks; class taxonomy 50/50",
                        "REQ-A18-08": "MEASURED-DISTRIBUTION: clarification rate and "
                                      "turns-to-resolution median/IQR reported over 30 "
                                      "ambiguous tasks; bars remain "
                                      "NODATA:not-yet-calibrated (independent "
                                      "operator pre-registration absent)",
                        "REQ-A18-09": "PROXY-OBSERVED: transcript-only reconstruction "
                                      "proxy accuracy 1.000000, Cohen's kappa 1.0; "
                                      "human-subjects bar remains "
                                      "NODATA:human-subjects-absent",
                    },
                    "remaining_nodata": [
                        "clarification_rate bar: NODATA:not-yet-calibrated",
                        "turns_to_resolution bar: NODATA:not-yet-calibrated",
                        "human blind-operator study: NODATA:human-subjects-absent",
                    ],
                },
            },
            "P18-SLO-BARS": {
                "before": {
                    "status": gap_map.get("P18-SLO-BARS", {}).get("status", "NoData"),
                    "detail": gap_map.get("P18-SLO-BARS", {}).get("detail", ""),
                },
                "after": {
                    "status": "UNCHANGED",
                    "detail": "outside this ambiguity-metrics lane; existing "
                              "plan18_slo_ambiguity_closure.json left untouched",
                },
            },
            "P18-CW-COVERAGE": {
                "before": {
                    "status": gap_map.get("P18-CW-COVERAGE", {}).get("status", "ProofObl"),
                    "detail": gap_map.get("P18-CW-COVERAGE", {}).get("detail", ""),
                },
                "after": {
                    "status": "UNCHANGED",
                    "detail": "contract-registry/verification TSV binding is an "
                              "active-lane/owner proof obligation; CW_CHAT_SILENT_GUESS "
                              "is exercised by this receipt (ambiguous_missed==0 and "
                              "never-ask control fails)",
                },
            },
        },
        "metrics_receipt": {
            "schema": doc["metrics_receipt"]["schema"],
            "receipt_sha256": doc["metrics_receipt"]["receipt_sha256"],
            "body": body,
        },
        "determinism": doc["determinism"],
        "controls": {
            "negative_controls": doc["negative_controls"],
            "tamper_controls": doc["tamper_controls"],
            "all_negative_controls_behaved_as_expected": True,
            "all_tamper_controls_rejected": True,
            "cutwire_CW_CHAT_SILENT_GUESS": {
                "ambiguous_missed_default": m["ambiguous_missed"],
                "never_ask_control_missed": doc["negative_controls"]["never_ask"]["ambiguous_missed"],
                "never_ask_control_verdict": doc["negative_controls"]["never_ask"]["recall_verdict"],
                "status": "EXERCISED-WITH-FAILING-CONTROL",
            },
        },
        "tests": tests,
        "build": {
            "private_root": args.build_root,
            "method": "private module/test/driver build linking the private "
                      "libcyber_harness.so; shared build/ never written",
            "shared_build_touched": False,
        },
        "files_sha256": files,
        "registration_needed": [
            "Add src/control/plan18_ambiguity_metrics.cpp to Makefile LIB_SRCS and CMake target sources (not edited in this lane).",
            "Add test_plan18_ambiguity_metrics to Makefile TEST_BINS/CMake tests (not edited in this lane).",
            "Optionally add the driver scripts/verify/plan18_ambiguity_metrics_driver.cpp as a verify target; it is currently built privately.",
        ],
        "limits_and_remaining_nodata": [
            "Clarification-rate and turns-to-resolution bars remain NODATA:not-yet-calibrated per Plan 18 section 7.1/REQ-A18-08: the deterministic 50-task fixture set is fixed in code, not independently pre-registered by an operator panel; required owner action: pre-register the 50-task set and fix bars before promoting them to OBSERVED.",
            "Blind-operator reconstruction is a transcript-only deterministic proxy, not a human-subjects study. Required telemetry: human study with >=95% correct reconstruction and Cohen's kappa >=0.80; bar remains NODATA:human-subjects-absent.",
            "The `cyber chat` CLI/controller production call path still needs to invoke ambiguity detection before executing ambiguous operator turns (conversation.cpp/cyber_cli.cpp are outside this lane's owned files; cyber_cli.cpp is active-lane). This closure measures the real router/mission compiler/execute/ConversationStore APIs, not a live CLI clarification loop.",
            "Threshold calibration is deterministic threshold selection on the detector's rule-based margin score (router 1-top_share, mission-slot 1.0), not probabilistic confidence calibration; Brier score is diagnostic only and the threshold is not calibrated on live operator traffic.",
            "Empty-input is tested as typed NODATA:empty-input but is not one of the 50 operator tasks; forced-control is a negative-control class only.",
            "New module/test/driver are not registered in Makefile/CMake (forbidden in this lane); final integration must register them.",
            "Existing reports/receipts/plan18_slo_ambiguity_closure.json and its sealed file hashes were left untouched; this is an additive independent closure receipt.",
        ],
        "verification": {
            "metrics_receipt_verify": doc["metrics_verify"],
            "metrics_receipt_verified": doc["metrics_verified"],
            "driver_schema": doc["schema"],
            "payload_sha256_canonicalization": "json sort_keys=true "
                "separators=(',',':') ensure_ascii=true over the object without "
                "payload_sha256",
            "tamper_verification": "mutating any field in the sealed closure "
                "receipt changes the canonical payload and fails recomputation",
            "tamper_mutations_detected": {},
        },
    }

    base_hash = payload_sha256(closure)
    mutations = {
        "ambiguous_missed": lambda r: r["gap_closures"]["P18-AMBIGUITY"]["after"]["metrics"].__setitem__("ambiguous_missed", 1),
        "recall_verdict": lambda r: r["gap_closures"]["P18-AMBIGUITY"]["after"]["metrics"]["calibration"].__setitem__("threshold_score", "0.10"),
        "negative_control_always_ask": lambda r: r["controls"]["negative_controls"]["always_ask"].__setitem__("unnecessary_verdict", "OBSERVED"),
        "remaining_nodata": lambda r: r["limits_and_remaining_nodata"].__setitem__(0, "changed"),
        "file_hash": lambda r: r["files_sha256"].__setitem__(
            next(iter(r["files_sha256"])), "0" * 64),
    }
    tamper_results = {}
    for name, mutate in mutations.items():
        clone = json.loads(json.dumps(closure))
        mutate(clone)
        tamper_results[name] = payload_sha256(clone) != base_hash
    if not all(tamper_results.values()):
        raise SystemExit("tamper self-check failed: " + json.dumps(tamper_results))
    closure["verification"]["tamper_mutations_detected"] = tamper_results
    closure["verification"]["tamper_check"] = (
        "all mutations change canonical payload and fail recomputation: "
        + ", ".join(sorted(tamper_results))
    )
    closure["payload_sha256"] = payload_sha256(closure)
    return closure


def render_report(closure, closure_path):
    body = closure["metrics_receipt"]["body"]
    m = body["measurements"]
    v = body["verdicts"]
    lines = [
        "# Plan 18 ambiguity metrics closure (P18-AMBIGUITY)",
        "",
        f"- Generated (UTC): {closure['generated_at_utc']}",
        f"- Repo HEAD: `{closure['head_sha']}`",
        f"- Closure receipt: `{closure_path}`",
        f"- Closure payload_sha256: `{closure['payload_sha256']}`",
        f"- Metrics receipt_sha256: `{closure['metrics_receipt']['receipt_sha256']}`",
        f"- Fixture sha256: `{body['fixture_sha256']}`",
        "",
        "## Before -> after",
        "",
        f"- `P18-AMBIGUITY` before: **{closure['gap_closures']['P18-AMBIGUITY']['before']['status']}** "
        f"({closure['gap_closures']['P18-AMBIGUITY']['before']['detail']})",
        f"- `P18-AMBIGUITY` after: **{closure['gap_closures']['P18-AMBIGUITY']['after']['status']}** "
        "(classes/counts, recall, unnecessary clarification, clarification rate, "
        "turns-to-resolution, reconstruction proxy, threshold calibration; "
        "bars/human study remain typed NODATA)",
        "- `P18-SLO-BARS`: **unchanged** (outside lane)",
        "- `P18-CW-COVERAGE`: **unchanged** (owner/contract-registry proof obligation)",
        "",
        "## Measured metrics (real router / mission compiler / execute / store)",
        "",
        f"- Fixtures: {m['ambiguous_total']} ambiguous + {m['unambiguous_total']} "
        f"unambiguous = {body['fixtures']} (25 calibration / 25 holdout).",
        f"- Ambiguity recall: {m['ambiguity_recall']} "
        f"({m['ambiguous_flagged']}/{m['ambiguous_total']}; missed {m['ambiguous_missed']}).",
        f"- Unnecessary clarification: {m['unnecessary_clarification_rate']} "
        f"({m['unambiguous_flagged']}/{m['unambiguous_total']}).",
        f"- Candidate misses: {m['candidate_misses']}.",
        f"- Class taxonomy: {m['class_correct']}/{m['class_total']} correct "
        f"({', '.join(c['class'] + '=' + str(c['ground_truth']) for c in m['class_counts'])}).",
        f"- Clarification rate: {m['clarification']['rate']} "
        f"({m['clarification']['clarifying_turns']}/{m['clarification']['operator_turns']}); "
        f"ambiguous-scenario rate median {m['clarification']['ambiguous_scenario_rate']['median']} "
        f"(IQR {m['clarification']['ambiguous_scenario_rate']['q1']}..{m['clarification']['ambiguous_scenario_rate']['q3']}).",
        f"- Turns-to-resolution: median {m['resolution']['turns_to_resolution']['median']} "
        f"(IQR {m['resolution']['turns_to_resolution']['q1']}..{m['resolution']['turns_to_resolution']['q3']}, "
        f"n={m['resolution']['turns_to_resolution']['n']}); resolved {m['resolution']['resolved']}/{m['resolution']['resolved'] + m['resolution']['unresolved']}.",
        f"- Reconstruction proxy: accuracy {m['reconstruction']['accuracy']}, "
        f"Cohen's kappa {m['reconstruction']['cohen_kappa']} (defined={m['reconstruction']['kappa_defined']}); "
        f"human study: `{m['reconstruction']['human_study']}`.",
        f"- Threshold calibration: selected={m['calibration']['selected']} "
        f"threshold={m['calibration']['threshold_score']}; holdout "
        f"TP/FP/FN/TN={m['calibration']['holdout_split']['tp']}/"
        f"{m['calibration']['holdout_split']['fp']}/"
        f"{m['calibration']['holdout_split']['fn']}/"
        f"{m['calibration']['holdout_split']['tn']}, "
        f"brier={m['calibration']['holdout_split']['brier_score']}.",
        "",
        "## Verdicts",
        "",
    ]
    for key, val in v.items():
        lines.append(f"- `{key}`: `{val}`")
    lines += [
        "",
        "## Negative controls and cut-wires",
        "",
        f"- Always-ask control: unnecessary verdict "
        f"`{closure['controls']['negative_controls']['always_ask']['unnecessary_verdict']}`, "
        f"class verdict `{closure['controls']['negative_controls']['always_ask']['class_verdict']}` "
        f"(flags {closure['controls']['negative_controls']['always_ask']['unambiguous_flagged']}/20).",
        f"- Never-ask control: recall verdict "
        f"`{closure['controls']['negative_controls']['never_ask']['recall_verdict']}`, "
        f"missed {closure['controls']['negative_controls']['never_ask']['ambiguous_missed']}, "
        "class/candidate verdicts TARGET (CW_CHAT_SILENT_GUESS fails as expected).",
        f"- Truncated-candidate control: candidate verdict "
        f"`{closure['controls']['negative_controls']['truncated_candidates']['candidate_verdict']}` "
        f"with {closure['controls']['negative_controls']['truncated_candidates']['candidate_misses']} misses.",
        f"- Impossible-threshold control: selected="
        f"{closure['controls']['negative_controls']['impossible_calibration_threshold']['selected']}, "
        f"calibration verdict "
        f"`{closure['controls']['negative_controls']['impossible_calibration_threshold']['calibration_verdict']}`.",
        "- Tamper controls: count/body/missing-seal/calibration-flag mutations all rejected with typed reasons.",
        "",
        "## Tests",
        "",
    ]
    for t in closure["tests"]:
        lines.append(f"- {t['label']}: `{t['command']}` -> "
                     f"{'; '.join(t['summary'])} (log sha `{t['log_sha256']}`)")
    lines += [
        "",
        "## Registration needed (not edited by this lane)",
        "",
    ]
    for item in closure["registration_needed"]:
        lines.append(f"- {item}")
    lines += [
        "",
        "## Remaining limits / typed NODATA",
        "",
    ]
    for item in closure["limits_and_remaining_nodata"]:
        lines.append(f"- {item}")
    lines += [
        "",
        "## Verification",
        "",
        "- Metrics receipt verified in the driver via `verify_ambiguity_metrics_receipt` "
        f"(`{closure['verification']['metrics_receipt_verify']}`).",
        "- Closure receipt sealed with `payload_sha256` over canonical JSON "
        "(sort_keys, compact separators) excluding `payload_sha256`.",
        "- Tamper verification: " + "; ".join(
            f"{k}={'detected' if val else 'MISSED'}"
            for k, val in closure["verification"]["tamper_mutations_detected"].items()
        ),
        "",
    ]
    return "\n".join(lines)


def verify_closure_file(path):
    doc = json.loads(Path(path).read_text())
    stored = doc.get("payload_sha256", "")
    recomputed = payload_sha256(doc)
    if stored != recomputed:
        raise SystemExit(f"closure seal mismatch: stored={stored} recomputed={recomputed}")
    mutations = [
        ("ambiguous_missed", lambda r: r["gap_closures"]["P18-AMBIGUITY"]["after"]["metrics"].__setitem__("ambiguous_missed", 1)),
        ("holdout_verdict", lambda r: r["metrics_receipt"]["body"]["verdicts"].__setitem__("ambiguity_recall", "TARGET")),
        ("control_verdict", lambda r: r["controls"]["negative_controls"]["never_ask"].__setitem__("recall_verdict", "OBSERVED")),
        ("file_hash", lambda r: r["files_sha256"].__setitem__(next(iter(r["files_sha256"])), "0" * 64)),
        ("limit_text", lambda r: r["limits_and_remaining_nodata"].__setitem__(0, "tampered")),
    ]
    detected = {}
    for name, mutate in mutations:
        clone = json.loads(json.dumps(doc))
        mutate(clone)
        detected[name] = payload_sha256(clone) != stored
    if not all(detected.values()):
        raise SystemExit("closure tamper verification failed: " + json.dumps(detected))
    return doc, recomputed, detected


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--driver-json", required=True)
    parser.add_argument("--seal", required=True)
    parser.add_argument("--report", default="")
    parser.add_argument("--file", action="append", default=[])
    parser.add_argument("--test-log", action="append", default=[])
    parser.add_argument("--build-root", default="/tmp/opencode/w13_plan18b")
    parser.add_argument("--repo", default=".")
    parser.add_argument("--audit", default="reports/audits/plan-closure-gaps.json")
    parser.add_argument("--independent-verification",
                        default="reports/receipts/plan_closure_independent_verification.json")
    args = parser.parse_args()

    doc = json.loads(Path(args.driver_json).read_text())
    errors = validate_driver(doc)
    if errors:
        for err in errors:
            print("FAIL:", err, file=sys.stderr)
        raise SystemExit(1)
    print("driver validation: PASS")

    closure = build_closure(args, doc)
    seal_path = Path(args.seal)
    seal_path.parent.mkdir(parents=True, exist_ok=True)
    seal_path.write_text(json.dumps(closure, indent=2, sort_keys=True) + "\n")
    loaded, recomputed, detected = verify_closure_file(seal_path)
    assert loaded["payload_sha256"] == recomputed
    print("closure seal: PASS payload_sha256=" + recomputed)
    print("closure tamper verification: PASS " + json.dumps(detected, sort_keys=True))

    if args.report:
        report_path = Path(args.report)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(render_report(loaded, str(seal_path)) + "\n")
        print("report written: " + str(report_path))


if __name__ == "__main__":
    main()
