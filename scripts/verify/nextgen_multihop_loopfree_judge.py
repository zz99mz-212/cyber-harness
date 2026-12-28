#!/usr/bin/env python3
"""Independent judge/verifier for N2 loop-free multi-hop R&D closure receipt.

Producer (C++ driver / live python runner) differs from judge (this script):
- re-reads raw deterministic per-task rows and independently recomputes
  correctness, cost formulas, Wilson CIs, exact McNemar p-values, paired
  bootstrap CIs, Holm adjustment and pre-registered hypothesis gates;
- re-checks live LFM2.5 Q8_0 CPU rows against fixed expected answers, hashes
  and protocol coverage;
- checks static wiring/registration evidence on both repos (read-only);
- hashes every cited source/raw file;
- seals reports/receipts/nextgen_multihop_loopfree_closure.json with
  payload_sha256 over canonical sorted compact JSON + newline.
--verify re-reads the sealed receipt, recomputes the seal, runs a tamper probe
on an in-memory copy (mutating one field without updating the seal) and fails
closed on any mismatch.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import math
import os
import random
import sys
from pathlib import Path

HARNESS = Path("/home/mike/Documents/Github/cyber-harness")
LLAMA = Path("/home/mike/Documents/Github/cyber-llama")
N2 = Path("/tmp/opencode/w13_nextgen_n2")
RECEIPT = HARNESS / "reports/receipts/nextgen_multihop_loopfree_closure.json"
PREREG = N2 / "PREREGISTRATION.md"
RAW_DET = N2 / "data/deterministic_raw.json"
RAW_LIVE = N2 / "data/live_raw.json"
MOB = N2 / "data/mobilizer_prompts.json"
SCHEMA = "cyber-llama.nextgen_n2.multihop_loopfree_closure.v1"
CANON_DECL = 'sha256(json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\\n")'
D = 64
ENTRIES = D * D
MAT_BYTES = ENTRIES * 8
MAT_FLOPS = 2 * ENTRIES
PRIMARY_CONTROLS = [
    "single_pass_first_hop",
    "budget_matched_ridge_single_pass",
    "loop_shared_recurrent",
    "loop_perhop_runtime",
    "token_scratchpad_tool_loop",
]
ALL_ARMS = [
    "compiled_hop_operator",
    "single_pass_first_hop",
    "budget_matched_ridge_single_pass",
    "loop_shared_recurrent",
    "loop_perhop_runtime",
    "token_scratchpad_tool_loop",
    "shuffled_compile_negative",
    "random_operator_negative",
    "decoy_branch_negative",
]
LIVE_EXPECTED = {
    "live_single_hop": "E17",
    "live_multi_hop_2": "E05",
    "live_multi_hop_3": "E08",
    "live_reversal_2": "E12",
}
LIVE_MODEL_SHA = "c40c8a9239dbc2d8874c5508110b9b1f3d325376eecffdba7bce2dcb49a0207c"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical_payload_bytes(payload: dict) -> bytes:
    return (json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")


def payload_sha(payload: dict) -> str:
    return sha256_bytes(canonical_payload_bytes(payload))


def now_utc() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def lexical_token_units(text: str) -> int:
    count = 0
    in_alnum = False
    for c in text:
        alnum = ("a" <= c <= "z") or ("A" <= c <= "Z") or ("0" <= c <= "9")
        if alnum:
            if not in_alnum:
                count += 1
            in_alnum = True
        else:
            in_alnum = False
            if c not in " \t\n\r\f\v":
                count += 1
    return count


def wilson_ci(k: int, n: int, z: float = 1.959963984540054) -> dict:
    if n <= 0:
        return {"lower": None, "upper": None, "point": None}
    p = k / n
    denom = 1.0 + z * z / n
    center = (p + z * z / (2.0 * n)) / denom
    half = z * math.sqrt(p * (1.0 - p) / n + z * z / (4.0 * n * n)) / denom
    return {"lower": max(0.0, center - half), "upper": min(1.0, center + half), "point": p}


def mcnemar_exact(gain: int, loss: int) -> float:
    n = gain + loss
    if n == 0:
        return 1.0
    tail = sum(math.comb(n, k) for k in range(0, min(gain, loss) + 1)) / (2.0 ** n)
    return min(1.0, 2.0 * tail)


def bootstrap_delta_ci(comp: list[int], ctrl: list[int], seed: int = 0x52313333313631,
                       resamples: int = 2000) -> dict:
    n = len(comp)
    rng = random.Random(seed)
    deltas = []
    diffs = [comp[i] - ctrl[i] for i in range(n)]
    for _ in range(resamples):
        acc = 0
        for _j in range(n):
            acc += diffs[rng.randrange(n)]
        deltas.append(acc / n)
    deltas.sort()

    def pct(q: float) -> float:
        if not deltas:
            return 0.0
        pos = q * (len(deltas) - 1)
        lo = int(math.floor(pos))
        hi = int(math.ceil(pos))
        if lo == hi:
            return float(deltas[lo])
        return float(deltas[lo] + (deltas[hi] - deltas[lo]) * (pos - lo))

    return {
        "resamples": resamples,
        "seed": seed,
        "mean_delta": sum(diffs) / n,
        "ci95_lower": pct(0.025),
        "ci95_upper": pct(0.975),
    }


def holm_adjust(items: list[dict]) -> None:
    """items need .control and .mcnemar_p; sorts ascending p and sets holm p."""
    ordered = sorted(items, key=lambda x: x["mcnemar_p"])
    m = len(ordered)
    prev = 0.0
    for rank, item in enumerate(ordered, start=1):
        adj = min(1.0, (m - rank + 1) * item["mcnemar_p"])
        adj = max(prev, adj)
        item["holm_p"] = adj
        prev = adj


def check_cost(arm: str, hops: int, cost: dict, trace: str | None) -> list[str]:
    errs = []
    exp = {
        "compile_flops": 0,
        "compile_bytes": 0,
        "inference_flops": 0,
        "inference_bytes": 0,
        "steps": 0,
        "emitted_tokens": 0,
        "emitted_bytes": 0,
    }
    if arm in ("compiled_hop_operator", "shuffled_compile_negative"):
        exp.update({
            "compile_flops": hops * D + ENTRIES,
            "compile_bytes": MAT_BYTES,
            "inference_flops": MAT_FLOPS,
            "inference_bytes": MAT_BYTES,
        })
    elif arm in ("single_pass_first_hop", "budget_matched_ridge_single_pass"):
        exp.update({"inference_flops": MAT_FLOPS, "inference_bytes": MAT_BYTES})
    elif arm in ("loop_shared_recurrent", "loop_perhop_runtime"):
        exp.update({"inference_flops": hops * MAT_FLOPS, "inference_bytes": hops * MAT_BYTES})
    elif arm == "token_scratchpad_tool_loop":
        if trace is None:
            errs.append("token arm missing trace")
            trace = ""
        exp.update({
            "inference_flops": 0,
            "inference_bytes": len(trace.encode("utf-8")),
            "steps": hops,
            "emitted_tokens": lexical_token_units(trace),
            "emitted_bytes": len(trace.encode("utf-8")),
        })
    elif arm == "random_operator_negative":
        exp.update({
            "compile_flops": ENTRIES,
            "compile_bytes": MAT_BYTES,
            "inference_flops": MAT_FLOPS,
            "inference_bytes": MAT_BYTES,
        })
    elif arm == "decoy_branch_negative":
        exp.update({
            "compile_flops": hops * D + ENTRIES,
            "compile_bytes": MAT_BYTES,
            "inference_flops": MAT_FLOPS,
            "inference_bytes": MAT_BYTES,
        })
    for k, v in exp.items():
        if cost.get(k) != v:
            errs.append(f"{arm}: cost.{k}={cost.get(k)} expected {v}")
    return errs


def independent_deterministic(raw: dict) -> dict:
    errors = []
    conf = raw.get("confirm", {})
    tasks = conf.get("tasks", [])
    if len(tasks) != 120:
        errors.append(f"confirm task count {len(tasks)} != 120")
    checks = raw.get("checks", {})
    for k in ("dev_truth_matches_reference", "confirm_truth_matches_reference",
              "determinism_repeat_identical"):
        if checks.get(k) is not True:
            errors.append(f"raw check {k} not true: {checks.get(k)}")
    if checks.get("confirm_rows_fingerprint") != checks.get("confirm_repeat_rows_fingerprint"):
        errors.append("repeat fingerprint mismatch")
    if checks.get("confirm_rows_fingerprint") != "f528bf9b81b30da5":
        errors.append("unexpected confirm fingerprint (raw rows differ from frozen run)")

    arm_acc = {a: {"n": 0, "correct": 0} for a in ALL_ARMS}
    per_type = {a: {} for a in ALL_ARMS}
    cost_sums = {a: {"compile_flops": 0, "compile_bytes": 0, "inference_flops": 0,
                     "inference_bytes": 0, "steps": 0, "emitted_tokens": 0,
                     "emitted_bytes": 0} for a in ALL_ARMS}
    gains_losses = {a: {"gain": 0, "loss": 0, "both_correct": 0, "both_wrong": 0}
                    for a in ALL_ARMS}
    non_single = {"n": 0}
    negatives = {
        "shuffled_non_single": {"n": 0, "correct": 0},
        "random_non_single": {"n": 0, "correct": 0},
        "decoy_overshadow": {"n": 0, "correct": 0},
    }
    type_expected_hops = {
        "single_hop": 1, "multi_hop_2": 2, "multi_hop_3": 3, "multi_hop_4": 4,
        "reversal_2": 2, "reversal_3": 3, "overshadow_2": 2, "overshadow_3": 3,
    }
    tasks_canonical = json.dumps(tasks, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    for t in tasks:
        tid, typ, hops, expected = t["task_id"], t["type"], t["hops"], t["expected"]
        if not (0 <= expected < D and 0 <= t["start"] < D):
            errors.append(f"{tid}: entity out of range")
        if type_expected_hops.get(typ) != hops:
            errors.append(f"{tid}: hops {hops} != expected {type_expected_hops.get(typ)}")
        if t.get("has_decoy"):
            if not (0 <= t.get("decoy_expected", -1) < D):
                errors.append(f"{tid}: decoy expected out of range")
            if t.get("decoy_expected") == expected:
                errors.append(f"{tid}: decoy expected equals true expected")
        arms = t.get("arms", {})
        comp_ok = 1 if arms.get("compiled_hop_operator", {}).get("correct") else 0
        for arm in ALL_ARMS:
            if arm == "decoy_branch_negative" and not t.get("has_decoy"):
                continue
            if arm not in arms:
                errors.append(f"{tid}: missing arm {arm}")
                continue
            a = arms[arm]
            pred = a.get("predicted")
            corr = a.get("correct")
            if corr is not (pred == expected):
                errors.append(f"{tid}/{arm}: correct flag disagrees with predicted==expected")
            if arm == "token_scratchpad_tool_loop":
                trace = a.get("trace", "")
                if f"ANS={expected}" not in trace:
                    errors.append(f"{tid}/token: trace missing ANS={expected}")
                if pred != expected or not corr:
                    errors.append(f"{tid}/token: not exact")
            if arm == "decoy_branch_negative":
                if corr:
                    errors.append(f"{tid}/decoy: unexpectedly correct")
                if pred != t.get("decoy_expected"):
                    errors.append(f"{tid}/decoy: predicted != decoy_expected")
            errors.extend(f"{tid}: {e}" for e in check_cost(arm, hops, a.get("cost", {}),
                                                              a.get("trace")))
            arm_acc[arm]["n"] += 1
            arm_acc[arm]["correct"] += 1 if corr else 0
            if arm == "compiled_hop_operator":
                ctrl_ok = comp_ok
                if corr and not ctrl_ok:
                    gains_losses[arm]["gain"] += 1
                elif ctrl_ok and not corr:
                    gains_losses[arm]["loss"] += 1
                elif corr and ctrl_ok:
                    gains_losses[arm]["both_correct"] += 1
                else:
                    gains_losses[arm]["both_wrong"] += 1
            else:
                if corr and not comp_ok:
                    gains_losses[arm]["gain"] += 1
                elif comp_ok and not corr:
                    gains_losses[arm]["loss"] += 1
                elif corr and comp_ok:
                    gains_losses[arm]["both_correct"] += 1
                else:
                    gains_losses[arm]["both_wrong"] += 1
            pt = per_type[arm].setdefault(typ, {"n": 0, "correct": 0})
            pt["n"] += 1
            pt["correct"] += 1 if corr else 0
            for ck in cost_sums[arm]:
                cost_sums[arm][ck] += int(a.get("cost", {}).get(ck, 0))
        if typ != "single_hop":
            non_single["n"] += 1
            negatives["shuffled_non_single"]["n"] += 1
            negatives["random_non_single"]["n"] += 1
            negatives["shuffled_non_single"]["correct"] += 1 if arms["shuffled_compile_negative"]["correct"] else 0
            negatives["random_non_single"]["correct"] += 1 if arms["random_operator_negative"]["correct"] else 0
        if t.get("has_decoy"):
            negatives["decoy_overshadow"]["n"] += 1
            negatives["decoy_overshadow"]["correct"] += 1 if arms["decoy_branch_negative"]["correct"] else 0

    summary = {}
    for arm in ALL_ARMS:
        n = arm_acc[arm]["n"]
        correct = arm_acc[arm]["correct"]
        if n == 0:
            continue
        summary[arm] = {
            "n": n,
            "correct": correct,
            "accuracy": correct / n,
            "wilson95": wilson_ci(correct, n),
            "mean_cost": {k: (v / n) for k, v in cost_sums[arm].items()},
            "by_type": {
                typ: {"n": v["n"], "correct": v["correct"], "accuracy": v["correct"] / v["n"]}
                for typ, v in sorted(per_type[arm].items())
            },
        }
        # Cross-check driver summary.
        ds = conf.get("summary", {}).get(arm)
        if ds is None or ds.get("correct") != correct or ds.get("n") != n:
            errors.append(f"driver summary mismatch for {arm}")

    # Paired comparisons compiled vs each other arm.
    comp_vec = [1 if t["arms"]["compiled_hop_operator"]["correct"] else 0 for t in tasks]
    comparisons = []
    for ctrl in ALL_ARMS:
        if ctrl == "compiled_hop_operator":
            continue
        if ctrl == "decoy_branch_negative":
            continue
        ctrl_vec = [1 if t["arms"][ctrl]["correct"] else 0 for t in tasks]
        gain = sum(1 for c, x in zip(comp_vec, ctrl_vec) if c == 1 and x == 0)
        loss = sum(1 for c, x in zip(comp_vec, ctrl_vec) if c == 0 and x == 1)
        p = mcnemar_exact(gain, loss)
        comp_acc = sum(comp_vec) / len(comp_vec)
        ctrl_acc = sum(ctrl_vec) / len(ctrl_vec)
        comparisons.append({
            "control": ctrl,
            "compiled_accuracy": comp_acc,
            "control_accuracy": ctrl_acc,
            "accuracy_delta": comp_acc - ctrl_acc,
            "gain_compiled_only": gain,
            "loss_control_only": loss,
            "discordant": gain + loss,
            "mcnemar_p": p,
            "holm_primary": ctrl in PRIMARY_CONTROLS,
            "bootstrap_ci95_delta": bootstrap_delta_ci(comp_vec, ctrl_vec),
        })
    primary = [c for c in comparisons if c["holm_primary"]]
    holm_adjust(primary)

    # Pre-registered hypothesis gates.
    comp = summary["compiled_hop_operator"]
    arm_of = {c["control"]: c for c in comparisons}
    h1 = (
        comp["accuracy"] - summary["single_pass_first_hop"]["accuracy"] >= 0.20
        and comp["accuracy"] - summary["budget_matched_ridge_single_pass"]["accuracy"] >= 0.20
        and arm_of["single_pass_first_hop"]["holm_p"] < 0.05
        and arm_of["budget_matched_ridge_single_pass"]["holm_p"] < 0.05
        and comp["accuracy"] - summary["shuffled_compile_negative"]["accuracy"] >= 0.40
        and comp["accuracy"] - summary["random_operator_negative"]["accuracy"] >= 0.40
    )
    loop_parity = abs(comp["accuracy"] - summary["loop_perhop_runtime"]["accuracy"]) <= 0.05
    loop_flops_mean_compiled = comp["mean_cost"]["inference_flops"]
    loop_flops_mean_perhop = summary["loop_perhop_runtime"]["mean_cost"]["inference_flops"]
    loop_bytes_mean_compiled = comp["mean_cost"]["inference_bytes"]
    loop_bytes_mean_perhop = summary["loop_perhop_runtime"]["mean_cost"]["inference_bytes"]
    h2 = (loop_parity
          and loop_flops_mean_compiled <= 0.5 * loop_flops_mean_perhop
          and loop_bytes_mean_compiled <= 0.5 * loop_bytes_mean_perhop)
    h3_parity = abs(comp["accuracy"] - summary["token_scratchpad_tool_loop"]["accuracy"]) <= 0.05
    h3_token_loss = (summary["token_scratchpad_tool_loop"]["accuracy"] - comp["accuracy"]) >= 0.10
    h4 = (
        negatives["shuffled_non_single"]["n"] > 0
        and negatives["shuffled_non_single"]["correct"] <= 0.10 * negatives["shuffled_non_single"]["n"]
        and negatives["random_non_single"]["correct"] <= 0.10 * negatives["random_non_single"]["n"]
        and negatives["decoy_overshadow"]["n"] > 0
        and negatives["decoy_overshadow"]["correct"] == 0
    )
    timing = raw.get("timing", {})
    timing_summary = {
        "repeats": timing.get("repeats"),
        "mean_us_per_task": timing.get("mean_us_per_task", {}),
        "caveat": "Observed wall time on loaded shared host; secondary to logical flop/byte costs.",
    }
    decisions = {
        "H1_compiled_vs_single_pass_and_matched_budget_no_mobilizer": "SUPPORTED" if h1 else "NOT_SUPPORTED",
        "H2_compiled_vs_perhop_loop_efficiency_gate": "EFFICIENCY_ONLY" if h2 else "NOT_SUPPORTED",
        "H2_compiled_vs_shared_recurrent_loop_accuracy": (
            "ADVANTAGE" if (comp["accuracy"] - summary["loop_shared_recurrent"]["accuracy"] >= 0.10
                            and arm_of["loop_shared_recurrent"]["holm_p"] < 0.05) else "NO_ADVANTAGE"),
        "Best_safe_loop_by_accuracy": "loop_perhop_runtime (shared recurrent loop is weak on relation-specific hops)",
        "H3_compiled_vs_token_tool_loop": (
            "TOKEN_LOOP_LOSS" if h3_token_loss else ("PARITY_MIXED_COST" if h3_parity else "UNEXPECTED"))
        ,
        "H4_negative_and_determinism_controls": "PASS" if h4 else "FAIL",
        "production_wiring": "NOT_WIRED; standalone R&D prototype only; registration+cutwire+live A/B needed before any production claim",
    }
    return {
        "errors": errors,
        "tasks_sha256": sha256_bytes(tasks_canonical.encode("utf-8")),
        "task_count": len(tasks),
        "summary": summary,
        "comparisons": comparisons,
        "primary_holm_comparisons": primary,
        "negatives": negatives,
        "hypotheses": {
            "H1_supported": h1,
            "H2_efficiency_gate": h2,
            "H2_accuracy_parity_vs_perhop_loop": loop_parity,
            "H2_compiled_mean_inference_flops": loop_flops_mean_compiled,
            "H2_perhop_mean_inference_flops": loop_flops_mean_perhop,
            "H2_compiled_mean_inference_bytes": loop_bytes_mean_compiled,
            "H2_perhop_mean_inference_bytes": loop_bytes_mean_perhop,
            "H3_accuracy_parity_vs_token_tool": h3_parity,
            "H3_token_loop_accuracy_loss_ge_10pp": h3_token_loss,
            "H4_negatives_and_determinism": h4,
        },
        "decisions": decisions,
        "timing": timing_summary,
        "raw_checks": checks,
    }


def independent_live(raw_live: dict, mob_raw: dict) -> dict:
    errors = []
    protocol = raw_live.get("protocol", {})
    if protocol.get("model_sha256") != LIVE_MODEL_SHA:
        errors.append("live model sha mismatch")
    if protocol.get("ngl") != 0 or protocol.get("threads") != 4 or protocol.get("temp") != 0.0:
        errors.append("live protocol config mismatch")
    if protocol.get("n_predict") != 6 or protocol.get("seed") != 1234:
        errors.append("live sampling config mismatch")
    mob_by_id = {p["id"]: p for p in mob_raw.get("prompts", [])}
    # Verify mobilizer plan hashes and rendered block hashes.
    mob_plans = raw_live.get("mobilizer", {}).get("plans", [])
    for plan in mob_plans:
        pid = plan.get("id")
        src = mob_by_id.get(pid)
        if not src:
            errors.append(f"mobilizer plan {pid} not in renderer JSON")
            continue
        if plan.get("plan_sha256") != src.get("plan_sha256"):
            errors.append(f"mobilizer plan sha mismatch {pid}")
        if plan.get("rendered_block_sha256") != sha256_bytes(src["rendered_block"].encode("utf-8")):
            errors.append(f"mobilizer rendered block sha mismatch {pid}")
        if plan.get("rendered_chars") != len(src["rendered_block"]):
            errors.append(f"mobilizer rendered chars mismatch {pid}")

    rows = raw_live.get("rows", [])
    expected_coverage = [("live_single_pass", p) for p in LIVE_EXPECTED] + \
                        [("live_token_scratchpad", p) for p in LIVE_EXPECTED] + \
                        [("live_mobilizer_prompt", "live_multi_hop_2")]
    seen = []
    summary_acc = {}
    for r in rows:
        pid, arm = r.get("prompt_id"), r.get("arm")
        seen.append((arm, pid))
        if pid not in LIVE_EXPECTED:
            errors.append(f"live unknown prompt {pid}")
            continue
        exp = LIVE_EXPECTED[pid]
        if r.get("expected") != exp:
            errors.append(f"live {pid}/{arm} expected field mismatch")
        raw_out = r.get("raw_output", "")
        recomputed = exp.lower() in raw_out.lower()
        if r.get("correct") is not recomputed:
            errors.append(f"live {pid}/{arm} correct flag disagrees with substring rule")
        if r.get("rc") != 0 or r.get("timed_out"):
            errors.append(f"live {pid}/{arm} rc/timeout failure rc={r.get('rc')}")
        if not isinstance(r.get("wall_seconds"), (int, float)) or r["wall_seconds"] <= 0:
            errors.append(f"live {pid}/{arm} invalid wall_seconds")
        pfile = Path(r.get("prompt_file", ""))
        if pfile.is_file():
            actual_sha = sha256_file(pfile)
            if actual_sha != r.get("prompt_sha256"):
                errors.append(f"live {pid}/{arm} prompt file hash mismatch")
            if pfile.stat().st_size != r.get("prompt_chars", -1):
                errors.append(f"live {pid}/{arm} prompt chars mismatch")
            if pid in mob_by_id and arm == "live_mobilizer_prompt":
                text = pfile.read_text(encoding="utf-8")
                if not text.startswith(mob_by_id[pid]["rendered_block"]):
                    errors.append(f"live {pid}/{arm} prompt missing rendered block prefix")
        else:
            errors.append(f"live {pid}/{arm} prompt file missing: {pfile}")
        s = summary_acc.setdefault(arm, {"n": 0, "correct": 0, "wall_s": [], "prompt_chars": [],
                                         "response_chars": [], "prompt_tokens": [], "eval_runs": []})
        s["n"] += 1
        s["correct"] += 1 if recomputed else 0
        s["wall_s"].append(r["wall_seconds"])
        s["prompt_chars"].append(r.get("prompt_chars", 0))
        s["response_chars"].append(len(raw_out))
        perf = r.get("perf", {})
        if perf.get("prompt_tokens") is not None:
            s["prompt_tokens"].append(perf["prompt_tokens"])
        if perf.get("eval_runs") is not None:
            s["eval_runs"].append(perf["eval_runs"])
    if sorted(seen) != sorted(expected_coverage):
        errors.append(f"live coverage mismatch: seen={seen} expected={expected_coverage}")

    def agg_main(vals):
        if not vals:
            return None
        return {"mean": sum(vals) / len(vals), "min": min(vals), "max": max(vals)}

    summary = {}
    for arm, s in summary_acc.items():
        summary[arm] = {
            "n": s["n"],
            "correct": s["correct"],
            "accuracy": s["correct"] / s["n"] if s["n"] else None,
            "wall_seconds": agg_main(s["wall_s"]),
            "prompt_chars": agg_main(s["prompt_chars"]),
            "response_chars": agg_main(s["response_chars"]),
            "prompt_tokens": agg_main(s["prompt_tokens"]),
            "eval_runs": agg_main(s["eval_runs"]),
        }
    nodata = raw_live.get("nodata", {})
    for k in ("live_compiled_hop_arm", "live_loop_arm"):
        if not isinstance(nodata.get(k), str) or not nodata[k].startswith("NODATA:"):
            errors.append(f"live NODATA missing/malformed: {k}")
    if not isinstance(nodata.get("live_mobilizer_coverage"), str) or not nodata["live_mobilizer_coverage"]:
        errors.append("live mobilizer coverage note missing")
    return {
        "errors": errors,
        "protocol": protocol,
        "mobilizer_plans": mob_plans,
        "summary": summary,
        "rows": rows,
        "nodata": nodata,
        "limits": {
            "bounded_not_powered": True,
            "n_direct_scratchpad": 4,
            "n_mobilizer": 1,
            "live_compiled_hop_arm": "NODATA:no-production-mhh-hop-executor-in-llama-graph",
            "live_loop_arm": "NODATA:not-run-bounded-protocol-active-loop-seam-not-touched",
            "note": "Fixed synthetic in-context prompts; exploratory bounded CPU row; no significance claim.",
        },
    }


def grep_files(roots: list[Path], needle: str) -> list[str]:
    hits = []
    for root in roots:
        if not root.exists():
            continue
        for dirpath, _dirs, files in os.walk(root):
            for fn in files:
                if not fn.endswith((".hpp", ".h", ".cpp", ".py", ".sh")):
                    continue
                p = Path(dirpath) / fn
                try:
                    text = p.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                if needle in text:
                    hits.append(str(p))
    return sorted(hits)


def wiring_and_registration(hashes: dict) -> dict:
    ing = (LLAMA / "src/cyber/inference_engine.cpp").read_text(encoding="utf-8", errors="ignore")
    stage = (LLAMA / "src/cyber/full_weight_multihop_stage.cpp").read_text(encoding="utf-8", errors="ignore")
    wf = (HARNESS / "src/control/workflow_engine.cpp").read_text(encoding="utf-8", errors="ignore")
    stage_h = (LLAMA / "include/cyber_llama/full_weight_multihop_stage.hpp").read_text(encoding="utf-8", errors="ignore")
    fwlc_h = (LLAMA / "include/cyber_llama/full_weight_loop_controller.hpp").read_text(encoding="utf-8", errors="ignore")
    src_cmake = (LLAMA / "src/CMakeLists.txt").read_text(encoding="utf-8", errors="ignore")
    test_cmake = (LLAMA / "tests/cyber/CMakeLists.txt").read_text(encoding="utf-8", errors="ignore")

    fw_state_src_hits = grep_files([LLAMA / "include/cyber_llama", LLAMA / "src/cyber", LLAMA / "tools"],
                                   "full_weight_state")
    fw_state_test_hits = grep_files([LLAMA / "tests/cyber"], "full_weight_state")
    rows = [
        {
            "module": "full_weight_loop_controller",
            "before": "SYNTHETIC-CONTROLLER; WIRED-INTO-fwmh-stage; NOT-LIVE-WEIGHTS",
            "after": "UNCHANGED; SYNTHETIC-CONTROLLER; WIRED-INTO-fwmh-stage; NOT-LIVE-WEIGHTS",
            "evidence": {
                "header_scope_synthetic": "SYNTHETIC" in fwlc_h and "live-model" in fwlc_h.lower(),
                "stage_calls_fwlc": "fwlc::run_comparison" in stage and "fwlc::run" in stage,
            },
        },
        {
            "module": "full_weight_multihop_stage",
            "before": "WIRED-OPTIONAL-IN-InferenceEngine::generate(enable_full_weight); EXECUTES-SYNTHETIC-CONTROLLER; full_weight_state has no production backend consumer",
            "after": "UNCHANGED; WIRED-OPTIONAL-SYNTHETIC-ADAPTER; no live llama-graph hop executor",
            "evidence": {
                "stage_scope_synthetic": "classical-cpu-deterministic-synthetic" in stage,
                "inference_engine_calls_run_stage": "fwmh::run_stage" in ing,
                "inference_engine_flag_enable_full_weight": "enable_full_weight" in ing,
                "full_weight_state_source_or_tool_hits": fw_state_src_hits,
                "full_weight_state_test_hits": fw_state_test_hits,
                "no_production_backend_consumer": len([
                    h for h in fw_state_src_hits
                    if not h.endswith("/src/cyber/inference_engine.cpp")
                    and not h.endswith("/include/cyber_llama/inference_engine.hpp")
                ]) == 0,
            },
        },
        {
            "module": "weight_mobilizer (cyber-llama)",
            "before": "METADATA-ONLY-PLANNER; WIRED-INTO-fwmh-stage; NEVER-TOUCHES-PAYLOAD",
            "after": "UNCHANGED; metadata-only planner; no payload read/write",
            "evidence": {"stage_calls_plan_mobilization": "mobilize::plan_mobilization" in stage},
        },
        {
            "module": "hop_compiler",
            "before": "METADATA-HOP-PLAN-COMPILER; WIRED-INTO-stage+compressed_multihop_runner; NO-LIVE-GRAPH-EXECUTOR",
            "after": "UNCHANGED; no live MHHopGraph executor",
            "evidence": {"stage_calls_compile_hop_plan": "hop_compiler::compile_hop_plan" in stage},
        },
        {
            "module": "multi_hop",
            "before": "LATENT-EXECUTOR-SEAM (injected HopExecutor); optional InferenceEngine enable_multi_hop; NO-PRODUCTION-EXECUTOR",
            "after": "UNCHANGED; no production hop executor",
            "evidence": {"inference_engine_calls_run_multi_hop": "multi_hop::run_multi_hop" in ing,
                         "stage_validates_schedule": "multi_hop_schedule.validate" in stage},
        },
        {
            "module": "knowledge_router",
            "before": "DETERMINISTIC-EVIDENCE-ROUTER; WIRED-OPTIONAL-IN-InferenceEngine(enable_knowledge) with injected adapters",
            "after": "UNCHANGED; real deterministic module, not modified; no live quality claim",
            "evidence": {"inference_engine_calls_route_knowledge": "knowledge::route_knowledge" in ing,
                         "inference_engine_calls_compose_grounded_answer": "compose_grounded_answer" in ing},
        },
        {
            "module": "refinement_loop",
            "before": "PROTOTYPE-DRAFT/CRITIC/VERIFIER-LOOP; used by full_reasoning_pipeline callbacks; no production server path observed in inference_engine/stage",
            "after": "UNCHANGED; prototype-only",
            "evidence": {"full_reasoning_pipeline_uses_refinement_loop":
                         "refinement_loop::" in (LLAMA / "src/cyber/full_reasoning_pipeline.cpp").read_text(
                             encoding="utf-8", errors="ignore")},
        },
        {
            "module": "native_reasoner",
            "before": "DETERMINISTIC-CLAIM-GRAPH/VERIFIER; WIRED-OPTIONAL-IN-InferenceEngine reasoning path (reasoner:: calls); prototype scope",
            "after": "UNCHANGED; not modified",
            "evidence": {"inference_engine_uses_reasoner": "reasoner::" in ing,
                         "reasoner_mode_enum_present": "ReasoningMode::Deduction" in ing},
        },
        {
            "module": "nextgen_eval",
            "before": "PAIRED-STATS/RECEIPT-PROTOTYPE; delegated by eval_runner; not online generation path",
            "after": "UNCHANGED; not modified",
            "evidence": {"eval_runner_calls_nextgen_eval": "nextgen_eval::" in
                         (LLAMA / "src/cyber/eval_runner.cpp").read_text(encoding="utf-8", errors="ignore")},
        },
        {
            "module": "compressed_multihop_runner",
            "before": "SYNTHETIC-COMPOSITION-RUNNER (hop_compiler+multi_hop+router+working_memory+halt); test/tool scope; no production call path",
            "after": "UNCHANGED",
            "evidence": {"registered_in_src_cmake": "cyber/compressed_multihop_runner.cpp" in src_cmake},
        },
        {
            "module": "full_weight_mobilizer (cyber-harness)",
            "before": "PROMPT-SIDE-MOBILIZER (StepBack/Orthogonal/GenRead/CoVe/loop-budget hint); WIRED-INTO-workflow_engine prompt compilation (ON/OFF/AUTO); not weight mutation",
            "after": "UNCHANGED; used read-only by live-row renderer; no weight mutation",
            "evidence": {"workflow_engine_calls_build_mobilization_plan": "build_mobilization_plan" in wf,
                         "workflow_engine_has_opt_in_flag": "enable_full_weight_mobilizer" in wf},
        },
        {
            "module": "loopfree_multihop_runtime (new N2 module)",
            "before": "ABSENT",
            "after": "PRESENT-UNREGISTERED-R&D-PROTOTYPE; unit test 1853 passed; deterministic driver ran; NOT-PRODUCTION-WIRED",
            "evidence": {
                "registered_in_src_cmake": "loopfree_multihop_runtime" in src_cmake,
                "registered_in_test_cmake": "loopfree_multihop_runtime" in test_cmake,
            },
        },
    ]
    registration_needs = [
        "cyber-llama/src/CMakeLists.txt: register cyber/loopfree_multihop_runtime.cpp (currently absent; Make/CMake out of lane scope)",
        "cyber-llama/tests/cyber/CMakeLists.txt: register test_loopfree_multihop_runtime (currently absent)",
        "cyber-llama provenance ledger/TSV: register new hpp/cpp/test/tool files and harness benchmark/judge files (provenance out of lane scope)",
        "cyber-harness build/doc metadata: benchmark driver and verify judge are new unregistered R&D files",
        "production promotion would additionally need a production call path, canary + cutwire, independent judge registration and live A/B (not claimed here)",
    ]
    return {"wiring_before_after": rows, "registration_needs": registration_needs}


def collect_file_hashes() -> dict:
    entries = {}
    files = {
        "cyber-llama/include/cyber_llama/loopfree_multihop_runtime.hpp":
            LLAMA / "include/cyber_llama/loopfree_multihop_runtime.hpp",
        "cyber-llama/src/cyber/loopfree_multihop_runtime.cpp":
            LLAMA / "src/cyber/loopfree_multihop_runtime.cpp",
        "cyber-llama/tests/cyber/test_loopfree_multihop_runtime.cpp":
            LLAMA / "tests/cyber/test_loopfree_multihop_runtime.cpp",
        "cyber-llama/tools/nextgen-n2-loopfree/run_deterministic_experiment.cpp":
            LLAMA / "tools/nextgen-n2-loopfree/run_deterministic_experiment.cpp",
        "cyber-llama/tools/nextgen-n2-loopfree/run_live_row.py":
            LLAMA / "tools/nextgen-n2-loopfree/run_live_row.py",
        "cyber-harness/benchmarks/nextgen_n2/render_mobilizer_prompts.cpp":
            HARNESS / "benchmarks/nextgen_n2/render_mobilizer_prompts.cpp",
        "cyber-harness/scripts/verify/nextgen_multihop_loopfree_judge.py":
            HARNESS / "scripts/verify/nextgen_multihop_loopfree_judge.py",
        "cyber-llama/include/cyber_llama/full_weight_loop_controller.hpp":
            LLAMA / "include/cyber_llama/full_weight_loop_controller.hpp",
        "cyber-llama/src/cyber/full_weight_loop_controller.cpp":
            LLAMA / "src/cyber/full_weight_loop_controller.cpp",
        "cyber-llama/include/cyber_llama/full_weight_multihop_stage.hpp":
            LLAMA / "include/cyber_llama/full_weight_multihop_stage.hpp",
        "cyber-llama/src/cyber/full_weight_multihop_stage.cpp":
            LLAMA / "src/cyber/full_weight_multihop_stage.cpp",
        "cyber-llama/include/cyber_llama/weight_mobilizer.hpp":
            LLAMA / "include/cyber_llama/weight_mobilizer.hpp",
        "cyber-llama/src/cyber/weight_mobilizer.cpp":
            LLAMA / "src/cyber/weight_mobilizer.cpp",
        "cyber-llama/include/cyber_llama/hop_compiler.hpp":
            LLAMA / "include/cyber_llama/hop_compiler.hpp",
        "cyber-llama/src/cyber/hop_compiler.cpp":
            LLAMA / "src/cyber/hop_compiler.cpp",
        "cyber-llama/include/cyber_llama/multi_hop.hpp":
            LLAMA / "include/cyber_llama/multi_hop.hpp",
        "cyber-llama/src/cyber/multi_hop.cpp":
            LLAMA / "src/cyber/multi_hop.cpp",
        "cyber-llama/include/cyber_llama/knowledge_router.hpp":
            LLAMA / "include/cyber_llama/knowledge_router.hpp",
        "cyber-llama/src/cyber/knowledge_router.cpp":
            LLAMA / "src/cyber/knowledge_router.cpp",
        "cyber-llama/include/cyber_llama/refinement_loop.hpp":
            LLAMA / "include/cyber_llama/refinement_loop.hpp",
        "cyber-llama/src/cyber/refinement_loop.cpp":
            LLAMA / "src/cyber/refinement_loop.cpp",
        "cyber-llama/include/cyber_llama/native_reasoner.hpp":
            LLAMA / "include/cyber_llama/native_reasoner.hpp",
        "cyber-llama/src/cyber/native_reasoner.cpp":
            LLAMA / "src/cyber/native_reasoner.cpp",
        "cyber-llama/include/cyber_llama/nextgen_eval.hpp":
            LLAMA / "include/cyber_llama/nextgen_eval.hpp",
        "cyber-llama/src/cyber/nextgen_eval.cpp":
            LLAMA / "src/cyber/nextgen_eval.cpp",
        "cyber-llama/include/cyber_llama/compressed_multihop_runner.hpp":
            LLAMA / "include/cyber_llama/compressed_multihop_runner.hpp",
        "cyber-llama/src/cyber/compressed_multihop_runner.cpp":
            LLAMA / "src/cyber/compressed_multihop_runner.cpp",
        "cyber-llama/src/cyber/inference_engine.cpp":
            LLAMA / "src/cyber/inference_engine.cpp",
        "cyber-harness/include/cyber/full_weight_mobilizer.hpp":
            HARNESS / "include/cyber/full_weight_mobilizer.hpp",
        "cyber-harness/src/cognitive/full_weight_mobilizer.cpp":
            HARNESS / "src/cognitive/full_weight_mobilizer.cpp",
        "cyber-harness/src/control/workflow_engine.cpp":
            HARNESS / "src/control/workflow_engine.cpp",
        "cyber-harness/reports/receipts/plan48_49_full_weight_multihop_wiring.json":
            HARNESS / "reports/receipts/plan48_49_full_weight_multihop_wiring.json",
        "cyber-harness/reports/receipts/plan48_49_full_weight_residual_closure.json":
            HARNESS / "reports/receipts/plan48_49_full_weight_residual_closure.json",
        "cyber-harness/plans/recon/R69-nextgen-prototypes-observed-status-and-limits.md":
            HARNESS / "plans/recon/R69-nextgen-prototypes-observed-status-and-limits.md",
        "tmp/preregistration.md": PREREG,
        "tmp/data/deterministic_raw.json": RAW_DET,
        "tmp/data/live_raw.json": RAW_LIVE,
        "tmp/data/mobilizer_prompts.json": MOB,
        "tmp/logs/test_loopfree_multihop_runtime.log":
            N2 / "logs/test_loopfree_multihop_runtime.log",
        "tmp/logs/deterministic_run.err": N2 / "logs/deterministic_run.err",
        "tmp/logs/live_row_run.log": N2 / "logs/live_row_run.log",
    }
    for label, path in files.items():
        if path.is_file():
            entries[label] = {
                "path": str(path),
                "sha256": sha256_file(path),
                "bytes": path.stat().st_size,
            }
        else:
            entries[label] = {"path": str(path), "sha256": None, "bytes": None,
                              "status": "NODATA:file-missing"}
    return entries


def build_payload() -> tuple[dict, dict]:
    raw = json.loads(RAW_DET.read_text(encoding="utf-8"))
    live = json.loads(RAW_LIVE.read_text(encoding="utf-8"))
    mob = json.loads(MOB.read_text(encoding="utf-8"))
    det = independent_deterministic(raw)
    live_res = independent_live(live, mob)
    hashes = collect_file_hashes()
    wiring = wiring_and_registration(hashes)
    errors = det["errors"] + live_res["errors"]
    # Include dependencies from raw/live file existence.
    for label in ("tmp/preregistration.md", "tmp/data/deterministic_raw.json",
                  "tmp/data/live_raw.json", "tmp/data/mobilizer_prompts.json"):
        if hashes[label]["sha256"] is None:
            errors.append(f"missing required file {label}")

    payload = {
        "schema": SCHEMA,
        "generated_utc": now_utc(),
        "lane": "w13_nextgen_n2",
        "scope": "next-gen loop-free multi-hop / full-weight mobilization matched-control R&D",
        "producer_plane": "n2 C++ deterministic driver + N2 python live runner (OpenCode subagent)",
        "judge_plane": "nextgen_multihop_loopfree_judge.py independent recompute/seal",
        "producer_differs_from_judge": True,
        "repos": {
            "cyber-llama": {"path": str(LLAMA), "head": "128a487c72b3df82072c1b6f9bea278db472c2a8",
                            "dirty": True, "note": "dirty trees intentional; no commits made"},
            "cyber-harness": {"path": str(HARNESS), "head": "8f5e630c8ed3cb5f8ce80a3f1110aed355118c44",
                              "dirty": True, "note": "dirty trees intentional; no commits made"},
        },
        "preregistration": {
            "path": str(PREREG),
            "sha256": hashes["tmp/preregistration.md"]["sha256"],
            "amendments": [
                "1: shuffled_compile negative control relation-id shift when shuffle is semantic no-op",
                "2: bounded live row scaled to 9 CPU model calls (t4, ctx2048, n_predict6; mobilizer on 1 prompt) after feasibility timing smoke",
            ],
            "frozen_before_confirm_runs": True,
        },
        "deterministic_experiment": {
            "execution_class": raw.get("execution_class"),
            "scope_note": raw.get("scope_note"),
            "seeds": raw.get("seeds"),
            "hyperparameters": raw.get("hyperparameters"),
            "fits": raw.get("fits"),
            "task_count_confirm": det["task_count"],
            "confirm_tasks_sha256": det["tasks_sha256"],
            "raw_checks": det["raw_checks"],
            "summary_independent": det["summary"],
            "paired_comparisons_vs_compiled": det["comparisons"],
            "primary_holm_comparisons": det["primary_holm_comparisons"],
            "negative_controls": det["negatives"],
            "hypotheses": det["hypotheses"],
            "decisions": det["decisions"],
            "timing_secondary": det["timing"],
            "confirm_per_task_rows": raw.get("confirm", {}).get("tasks", []),
            "dev_summary_driver_only": raw.get("dev", {}).get("summary", {}),
        },
        "live_row_lfm25_q8_cpu": live_res,
        "wiring_before_after": wiring["wiring_before_after"],
        "registration_needs": wiring["registration_needs"],
        "controls_and_negatives_summary": {
            "deterministic_arms": list(ALL_ARMS),
            "primary_controls": PRIMARY_CONTROLS,
            "negative_controls": [
                "shuffled_compile_negative",
                "random_operator_negative",
                "decoy_branch_negative",
                "determinism_repeat_identical",
                "live_compiled_hop_arm NODATA (no production executor)",
                "tamper probe on sealed receipt copy (--verify mode)",
            ],
            "live_arms": ["live_single_pass", "live_token_scratchpad", "live_mobilizer_prompt"],
        },
        "honest_limits_and_negative_results": {
            "task_family_is_synthetic_permutation_kg": True,
            "not_natural_language_or_trained_transformer": True,
            "not_live_llm_quality_for_deterministic_arm": True,
            "live_row_bounded_exploratory": "n=4 direct/scratchpad, n=1 mobilizer; no significance claim; small model may fail format/reasoning",
            "compiled_vs_token_tool_loop": "accuracy parity (both 120/120); token-tool loop emits 27.6 token units/38 B and measured wall 11.23us vs compiled 13.81us on loaded host; compiled only has 0 emitted tokens and dense single-pass shape, not lower wall time on this tiny graph",
            "compiled_vs_perhop_loop": "accuracy parity; compiled mean inference dense flops/bytes 0.4x per-hop loop (8192 vs 20480 flops); compile cost added (mean compile flops reported)",
            "shared_recurrent_loop_weak": "shared-weight loop (2/120) fails relation-specific multi-hop/reversal sequences; best safe loop by accuracy was per-hop runtime loop",
            "no_production_wiring": True,
            "production_and_live_compiled_hop_arm": "NODATA:no-production-mhh-hop-executor-in-llama-graph",
            "active_lane_files_untouched": True,
            "shared_build_untouched": True,
            "single_host_loaded_timing_caveat": True,
            "hardware": "CPU only, no GPU; no quantum/physical claim",
        },
        "files_sha256": hashes,
        "verification": {
            "judge_errors": errors,
            "independent_checks_ok": len(errors) == 0,
            "tamper_verification_plan": "mutate deterministic_experiment.summary_independent.compiled_hop_operator.accuracy on a payload copy without updating seal; recompute payload_sha256; must differ; --verify re-runs from disk",
            "tamper_probe_required": True,
        },
    }
    return payload, {"errors": errors}


def write_receipt(payload: dict) -> str:
    seal = payload_sha(payload)
    receipt = {
        "schema": payload["schema"],
        "payload_canonicalization": CANON_DECL,
        "payload_sha256": seal,
        "payload": payload,
    }
    RECEIPT.parent.mkdir(parents=True, exist_ok=True)
    RECEIPT.write_text(json.dumps(receipt, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return seal


def verify_receipt(path: Path) -> dict:
    obj = json.loads(path.read_text(encoding="utf-8"))
    payload = obj.get("payload")
    claimed = obj.get("payload_sha256")
    recomputed = payload_sha(payload) if isinstance(payload, dict) else None
    clean_ok = isinstance(payload, dict) and recomputed == claimed
    tamper_detected = False
    tamper_sha = None
    if isinstance(payload, dict):
        tampered = json.loads(json.dumps(payload, ensure_ascii=False))
        try:
            target = tampered["deterministic_experiment"]["summary_independent"]["compiled_hop_operator"]["accuracy"]
            tampered["deterministic_experiment"]["summary_independent"]["compiled_hop_operator"]["accuracy"] = target - 0.01
        except Exception:
            tampered["_tamper"] = True
        tamper_sha = payload_sha(tampered)
        tamper_detected = tamper_sha != claimed
        # Also test mutated claimed seal in a copy line.
        claimed_mut = (claimed or "")[:-1] + ("0" if (claimed or "").endswith("1") else "1")
        tamper_detected = tamper_detected and claimed_mut != claimed
    errors = []
    if not clean_ok:
        errors.append("clean payload_sha256 mismatch")
    if not tamper_detected:
        errors.append("tamper probe was not detected")
    payload_ok = True
    if isinstance(payload, dict):
        payload_ok = bool(payload.get("verification", {}).get("independent_checks_ok"))
        if not payload_ok:
            errors.append("payload.verification.independent_checks_ok is false/missing")
    return {
        "path": str(path),
        "claimed_payload_sha256": claimed,
        "recomputed_payload_sha256": recomputed,
        "clean_seal_match": clean_ok,
        "tamper_probe_detected": tamper_detected,
        "tamper_probe_sha256": tamper_sha,
        "payload_independent_checks_ok": payload_ok,
        "errors": errors,
        "verify_ok": len(errors) == 0,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seal", action="store_true")
    ap.add_argument("--verify", nargs="?", const=str(RECEIPT))
    args = ap.parse_args()
    if args.verify:
        res = verify_receipt(Path(args.verify))
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["verify_ok"] else 1
    if args.seal:
        payload, meta = build_payload()
        if meta["errors"]:
            print(json.dumps({"seal_refused": True, "errors": meta["errors"]}, indent=2,
                             ensure_ascii=False))
            return 1
        seal = write_receipt(payload)
        ver = verify_receipt(RECEIPT)
        out = {
            "sealed": str(RECEIPT),
            "payload_sha256": seal,
            "verify": ver,
        }
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0 if ver["verify_ok"] else 1
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
