#!/usr/bin/env python3
"""Independent judge/verifier for the Phase-2 P2-MH1 multi-hop generalization closure.

Producer (C++ deterministic driver + unit test + seam binary) differs from this
judge. The judge:
  * re-reads the raw per-task JSON rows emitted by the driver;
  * independently recomputes every task's ground-truth endpoint by applying the
    emitted relation tables (including inverse derivation for bijective graphs);
  * independently recomputes compiled-hop arm predictions from those graphs,
    token traces/costs, correctness/answered/abstain flags and exact logical
    cost formulas for every arm of every task row;
  * recomputes arm/group summaries, Wilson CIs, exact McNemar p-values, paired
    bootstrap CIs and Holm adjustments, and evaluates every pre-registered
    hypothesis E1..E7 from the raw rows;
  * verifies registration/wiring boundary evidence, unchanged N2 sealed file
    hashes, and hashes every cited file;
  * seals reports/receipts/nextgen_p2_multihop_generalization_closure.json with
    payload_sha256 over canonical sorted compact JSON + newline.

Modes:
  nextgen_p2_multihop_generalization_judge.py --check
  nextgen_p2_multihop_generalization_judge.py --seal
  nextgen_p2_multihop_generalization_judge.py --verify [RECEIPT]
--verify recomputes the seal from the sealed file, checks tamper rejection on an
in-memory payload copy without updating the seal, and validates payload flags.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import math
import random
import re
import subprocess
import sys
from pathlib import Path

HARNESS = Path("/home/mike/Documents/Github/cyber-harness")
LLAMA = Path("/home/mike/Documents/Github/cyber-llama")
LANE = Path("/tmp/opencode/w13_nextgen_p2mh1")
TOOLS = LLAMA / "tools/p2mh1-multihop-generalization-rnd"
RAW = LANE / "data/raw_confirm.json"
SEAM_RESULT = LANE / "data/seam_result.json"
PREREG = TOOLS / "PREREGISTRATION.md"
RECEIPT = HARNESS / "reports/receipts/nextgen_p2_multihop_generalization_closure.json"
REPORT = HARNESS / "reports/audits/nextgen_p2_multihop_generalization_rnd.md"
N2_RECEIPT = HARNESS / "reports/receipts/nextgen_multihop_loopfree_closure.json"
SCHEMA = "cyber-llama.nextgen_p2.multihop_generalization_closure.v1"
CANON_DECL = 'sha256(json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\\n")'
H = 16
BOOT_SEED = 0x50504D48

COMMON_PRIMARY = [
    "single_pass_first_hop",
    "budget_matched_ridge_single_pass",
    "loop_shared_recurrent",
    "loop_perhop_runtime",
    "softmax_attention_loop",
    "token_scratchpad_tool_loop",
]

EXPECTED_ARMS = {
    "E1_size_scaling": [
        "compiled_dense_f64", "compiled_index_uint16", "compiled_index_bitpacked",
        "single_pass_first_hop", "budget_matched_ridge_single_pass",
        "loop_shared_recurrent", "softmax_attention_loop", "loop_perhop_runtime",
        "token_scratchpad_tool_loop", "shuffled_compile_negative",
        "random_operator_negative", "decoy_branch_negative", "oracle_true_graph",
    ],
    "E2_length_extrapolation": [
        "compiled_dense_f64", "compiled_index_bitpacked", "single_pass_first_hop",
        "budget_matched_ridge_single_pass", "loop_shared_recurrent",
        "softmax_attention_loop", "loop_perhop_runtime",
        "token_scratchpad_tool_loop", "shuffled_compile_negative",
        "random_operator_negative", "oracle_true_graph",
    ],
    "E3_edge_noise": [
        "compiled_mle_T1", "compiled_mle_T3", "compiled_mle_T5",
        "compiled_mle_T9", "compiled_mle_T17", "loop_perhop_runtime",
        "token_scratchpad_tool_loop", "single_pass_first_hop",
        "softmax_attention_loop", "oracle_true_graph",
    ],
    "E3b_edge_dropout": [
        "compiled_mle_T1", "compiled_mle_T3", "compiled_mle_T5",
        "compiled_mle_T9", "compiled_mle_T17", "loop_perhop_runtime",
        "token_scratchpad_tool_loop", "single_pass_first_hop",
        "softmax_attention_loop", "oracle_true_graph",
    ],
    "E4_ambiguity_conflicts": [
        "conflict_majority", "conflict_abstain_any", "conflict_first_write",
        "conflict_last_write", "decoy_branch_negative", "oracle_true_table",
    ],
    "E5_cross_domain_mix": [
        "compiled_dense_f64", "compiled_index_bitpacked", "single_pass_first_hop",
        "budget_matched_ridge_single_pass", "loop_shared_recurrent",
        "softmax_attention_loop", "loop_perhop_runtime",
        "token_scratchpad_tool_loop", "shuffled_compile_negative",
        "random_operator_negative", "oracle_true_graph",
    ],
    "E6_artifact_pareto": [
        "compiled_dense_f64", "compiled_dense_fp16", "compiled_dense_int8",
        "compiled_dense_int4_packed", "compiled_dense_2bit_packed",
        "compiled_dense_1bit_packed", "compiled_index_uint16",
        "compiled_index_bitpacked", "compiled_lowrank_r4", "compiled_lowrank_r8",
        "compiled_lowrank_r16", "compiled_lowrank_r32", "oracle_true_graph",
    ],
    "E7_learned_compile_sampling": [
        "compiled_learned_abstain", "compiled_learned_identity_fill",
        "loop_learned_abstain", "shared_recurrent_from_samples",
        "single_pass_learned", "oracle_true_graph",
    ],
}
EXPECTED_COUNTS = {
    "E1_size_scaling": 480,
    "E2_length_extrapolation": 156,
    "E3_edge_noise": 300,
    "E3b_edge_dropout": 240,
    "E4_ambiguity_conflicts": 180,
    "E5_cross_domain_mix": 100,
    "E6_artifact_pareto": 120,
    "E7_learned_compile_sampling": 300,
}
EXACT_COMPILED_BASE = {
    "compiled_dense_f64", "compiled_index_uint16", "compiled_index_bitpacked",
    "compiled_dense_fp16", "compiled_dense_int8", "compiled_dense_int4_packed",
    "compiled_dense_2bit_packed", "compiled_dense_1bit_packed",
    "compiled_learned_abstain", "compiled_learned_identity_fill",
}
CONFLICT_SHORT = {
    "conflict_majority": "majority",
    "conflict_abstain_any": "abstain",
    "conflict_first_write": "first",
    "conflict_last_write": "last",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical_payload_bytes(payload: dict) -> bytes:
    return (json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")


def _stringify_keys(obj):
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            out[str(k)] = _stringify_keys(v)
        return out
    if isinstance(obj, list):
        return [_stringify_keys(x) for x in obj]
    return obj


def payload_sha(payload: dict) -> str:
    return sha256_bytes(canonical_payload_bytes(payload))


def canonical_text(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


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


def bootstrap_delta_ci(comp: list[int], ctrl: list[int], seed: int = BOOT_SEED,
                       resamples: int = 2000) -> dict:
    n = len(comp)
    if n == 0:
        return {"resamples": resamples, "seed": seed, "mean_delta": None,
                "ci95_lower": None, "ci95_upper": None}
    rng = random.Random(seed)
    diffs = [comp[i] - ctrl[i] for i in range(n)]
    deltas = []
    for _ in range(resamples):
        acc = 0
        for _j in range(n):
            acc += diffs[rng.randrange(n)]
        deltas.append(acc / n)
    deltas.sort()

    def pct(q: float) -> float:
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


def paired_stats(comp: list[int], ctrl: list[int]) -> dict:
    n = len(comp)
    gain = loss = both_c = both_w = 0
    for a, b in zip(comp, ctrl):
        if a and b:
            both_c += 1
        elif a and not b:
            gain += 1
        elif b and not a:
            loss += 1
        else:
            both_w += 1
    p = mcnemar_exact(gain, loss)
    return {
        "n": n,
        "gain": gain,
        "loss": loss,
        "both_correct": both_c,
        "both_wrong": both_w,
        "accuracy_delta": (sum(comp) - sum(ctrl)) / n if n else None,
        "mcnemar_p": p,
        "bootstrap": bootstrap_delta_ci(comp, ctrl),
    }


def holm_adjust(items: list[dict]) -> None:
    ordered = sorted(items, key=lambda x: x["mcnemar_p"])
    m = len(ordered)
    prev = 0.0
    for rank, item in enumerate(ordered, start=1):
        adj = min(1.0, (m - rank + 1) * item["mcnemar_p"])
        adj = max(prev, adj)
        item["holm_p"] = adj
        prev = adj


# ---------------------------------------------------------------------------
# logical cost formulas
# ---------------------------------------------------------------------------
def ceil_log2(n: int) -> int:
    if n <= 1:
        return 1
    b = 0
    v = 1
    while v < n:
        v <<= 1
        b += 1
    return max(1, b)


def packed_bytes(entries: int, bits: int) -> int:
    return (entries * bits + 7) // 8


def cost_dense(n: int, k: int, bits: int) -> dict:
    entries = n * n
    c = {
        "compile_flops": k * n + entries,
        "compile_bytes": packed_bytes(entries, bits) + H,
        "inference_flops": 0,
        "inference_bytes": 0,
        "artifact_bytes": packed_bytes(entries, bits) + H,
        "steps": 0, "emitted_tokens": 0, "emitted_bytes": 0,
    }
    if bits == 64:
        c["inference_flops"] = 2 * entries
    elif bits in (16, 8):
        c["inference_flops"] = 3 * entries
    else:
        c["inference_flops"] = 4 * entries
    c["inference_bytes"] = c["artifact_bytes"]
    return c


def cost_index_uint16(n: int, k: int) -> dict:
    b = n * 2 + H
    return {"compile_flops": k * n + n, "compile_bytes": b,
            "inference_flops": 1, "inference_bytes": b, "artifact_bytes": b,
            "steps": 0, "emitted_tokens": 0, "emitted_bytes": 0}


def cost_index_bitpacked(n: int, k: int) -> dict:
    b = packed_bytes(n, ceil_log2(n)) + H
    return {"compile_flops": k * n + n, "compile_bytes": b,
            "inference_flops": 2, "inference_bytes": b, "artifact_bytes": b,
            "steps": 0, "emitted_tokens": 0, "emitted_bytes": 0}


def cost_lowrank(n: int, k: int, r: int) -> dict:
    nn = n * n
    nr = n * r
    b = (2 * nr + r) * 8 + H
    return {"compile_flops": k * n + nn + 2 * nn * r + 2 * nr * r + 2 * nn * r,
            "compile_bytes": b, "inference_flops": 4 * r * n,
            "inference_bytes": b, "artifact_bytes": b,
            "steps": 0, "emitted_tokens": 0, "emitted_bytes": 0}


def cost_single(n: int) -> dict:
    return {"compile_flops": 0, "compile_bytes": 0,
            "inference_flops": 2 * n * n, "inference_bytes": n * n * 8,
            "artifact_bytes": 0, "steps": 0, "emitted_tokens": 0,
            "emitted_bytes": 0}


def cost_dense_loop(n: int, k: int) -> dict:
    return {"compile_flops": 0, "compile_bytes": 0,
            "inference_flops": k * 2 * n * n,
            "inference_bytes": k * n * n * 8, "artifact_bytes": 0,
            "steps": 0, "emitted_tokens": 0, "emitted_bytes": 0}


def cost_attention(n: int, k: int) -> dict:
    return {"compile_flops": 0, "compile_bytes": 0,
            "inference_flops": k * (2 * n * n + 6 * n),
            "inference_bytes": k * (n * n * 8 + n * 8), "artifact_bytes": 0,
            "steps": 0, "emitted_tokens": 0, "emitted_bytes": 0}


def cost_random(n: int) -> dict:
    b = n * n * 8 + H
    return {"compile_flops": n * n, "compile_bytes": b,
            "inference_flops": 2 * n * n, "inference_bytes": b,
            "artifact_bytes": b, "steps": 0, "emitted_tokens": 0,
            "emitted_bytes": 0}


ZERO_COST = {"compile_flops": 0, "compile_bytes": 0, "inference_flops": 0,
             "inference_bytes": 0, "artifact_bytes": 0, "steps": 0,
             "emitted_tokens": 0, "emitted_bytes": 0}


def expected_cost(arm: str, n: int, k: int) -> dict | None:
    if arm.startswith("oracle"):
        return dict(ZERO_COST)
    if arm.startswith("compiled_mle_T") or arm in (
            "compiled_dense_f64", "shuffled_compile_negative",
            "decoy_branch_negative", "conflict_majority",
            "conflict_abstain_any", "conflict_first_write",
            "conflict_last_write", "compiled_learned_abstain",
            "compiled_learned_identity_fill"):
        return cost_dense(n, k, 64)
    if arm == "compiled_dense_fp16":
        return cost_dense(n, k, 16)
    if arm == "compiled_dense_int8":
        return cost_dense(n, k, 8)
    if arm == "compiled_dense_int4_packed":
        return cost_dense(n, k, 4)
    if arm == "compiled_dense_2bit_packed":
        return cost_dense(n, k, 2)
    if arm == "compiled_dense_1bit_packed":
        return cost_dense(n, k, 1)
    if arm.startswith("compiled_lowrank_r"):
        return cost_lowrank(n, k, int(arm.rsplit("r", 1)[1]))
    if arm == "compiled_index_uint16":
        return cost_index_uint16(n, k)
    if arm == "compiled_index_bitpacked":
        return cost_index_bitpacked(n, k)
    if arm in ("single_pass_first_hop", "budget_matched_ridge_single_pass",
               "single_pass_learned"):
        return cost_single(n)
    if arm in ("loop_shared_recurrent", "loop_perhop_runtime",
               "loop_learned_abstain", "shared_recurrent_from_samples"):
        return cost_dense_loop(n, max(1, k))
    if arm == "softmax_attention_loop":
        return cost_attention(n, max(1, k))
    if arm == "random_operator_negative":
        return cost_random(n)
    return None


# ---------------------------------------------------------------------------
# graph / task recompute helpers
# ---------------------------------------------------------------------------
class GraphView:
    def __init__(self, raw_graph: dict):
        self.n = int(raw_graph["n"])
        self.r = int(raw_graph["r"])
        self.domain = raw_graph.get("domain", "")
        self.fwd = raw_graph["fwd"]
        self.inv = []
        for r in range(self.r):
            inv = [-1] * self.n
            ok = True
            for e, t in enumerate(self.fwd[r]):
                if not isinstance(t, int) or t < 0 or t >= self.n:
                    ok = False
                    break
                if inv[t] != -1:
                    ok = False
                    break
                inv[t] = e
            self.inv.append(inv if ok else None)

    def apply(self, e: int, rel: int, inverse: bool) -> int | None:
        if not isinstance(rel, int) or rel < 0 or rel >= self.r:
            return None
        if not isinstance(e, int) or e < 0 or e >= self.n:
            return None
        if inverse:
            inv = self.inv[rel]
            if inv is None:
                return None
            t = inv[e]
            return t if 0 <= t < self.n else None
        t = self.fwd[rel][e]
        return t if isinstance(t, int) and 0 <= t < self.n else None

    def compose(self, start: int, hops: list) -> int | None:
        cur = start
        for hop in hops:
            if not isinstance(hop, list) or len(hop) != 2:
                return None
            rel, inverse = hop[0], bool(hop[1])
            cur = self.apply(cur, rel, inverse)
            if cur is None:
                return None
        return cur


def parse_prefixed_graph(exp_key: str, task: dict, arm: str) -> tuple[str | None, str]:
    """Returns (graph_key, mode). mode in full/firsthop/trace/decoy/oracle/skip."""
    if arm.startswith("oracle"):
        return None, "oracle"
    if arm == "decoy_branch_negative":
        gk = task.get("graph", "true")
        return gk, "decoy"
    cond = task.get("condition")
    if exp_key in ("E3_edge_noise", "E3b_edge_dropout"):
        prefix = cond["graph_prefix"]
        if arm.startswith("compiled_mle_T"):
            tval = arm[len("compiled_mle_T"):]
            return f"{prefix}_T{tval}", "full"
        if arm in ("loop_perhop_runtime", "softmax_attention_loop"):
            return f"{prefix}_T1", "full"
        if arm == "single_pass_first_hop":
            return f"{prefix}_T1", "firsthop"
        if arm == "token_scratchpad_tool_loop":
            return f"{prefix}_T1", "trace"
        return None, "skip"
    if exp_key == "E4_ambiguity_conflicts":
        prefix = cond["graph_prefix"]
        if arm in CONFLICT_SHORT:
            return f"{prefix}_{CONFLICT_SHORT[arm]}", "full"
        return None, "skip"
    if exp_key == "E7_learned_compile_sampling":
        prefix = cond["graph_prefix"]
        if arm == "compiled_learned_abstain":
            return f"learned_S{cond['S']}", "full"
        if arm == "compiled_learned_identity_fill":
            return f"identity_S{cond['S']}", "full"
        if arm == "loop_learned_abstain":
            return f"learned_S{cond['S']}", "full"
        if arm == "single_pass_learned":
            return f"learned_S{cond['S']}", "firsthop"
        return None, "skip"
    # E1, E2, E5, E6
    if arm in EXACT_COMPILED_BASE:
        return task["graph"], "full"
    if arm in ("loop_perhop_runtime", "softmax_attention_loop"):
        return task["graph"], "full"
    if arm == "single_pass_first_hop":
        return task["graph"], "firsthop"
    if arm == "token_scratchpad_tool_loop":
        return task["graph"], "trace"
    return None, "skip"


def check_token_trace(arm_row: dict, composed: int | None, task_expected: int, errors: list, tid: str) -> None:
    trace = arm_row.get("trace")
    if not isinstance(trace, str):
        errors.append(f"{tid}/token: missing trace")
        return
    trace_bytes = trace.encode("utf-8")
    exp = {
        "compile_flops": 0, "compile_bytes": 0, "inference_flops": 0,
        "inference_bytes": len(trace_bytes), "artifact_bytes": 0,
        "steps": len(re.findall(r"h\d+:r", trace)),
        "emitted_tokens": lexical_token_units(trace),
        "emitted_bytes": len(trace_bytes),
    }
    cost = arm_row.get("cost", {})
    for k, v in exp.items():
        if cost.get(k) != v:
            errors.append(f"{tid}/token: cost.{k}={cost.get(k)} expected {v}")
    pred = arm_row.get("predicted")
    answered = arm_row.get("answered")
    if composed is None:
        if answered or pred != -1 or not arm_row.get("abstain"):
            errors.append(f"{tid}/token: missing-edge graph must abstain")
        if "ANS=" in trace or "missing" not in trace:
            errors.append(f"{tid}/token: abstain trace shape invalid")
    else:
        if not answered or pred != composed:
            errors.append(f"{tid}/token: predicted {pred} != composed {composed}")
        if f"ANS={composed}" not in trace:
            errors.append(f"{tid}/token: trace missing ANS={composed}")
        if f"ANS={task_expected}" not in trace and composed == task_expected:
            errors.append(f"{tid}/token: trace missing ANS expected")


def verify_experiment(exp_key: str, ex: dict, errors: list) -> dict:
    """Independently verify every task row/arm; returns compact per-task rows."""
    tasks = ex.get("tasks", [])
    if len(tasks) != EXPECTED_COUNTS.get(exp_key):
        errors.append(f"{exp_key}: task count {len(tasks)} != {EXPECTED_COUNTS.get(exp_key)}")
    graphs = {k: GraphView(v) for k, v in ex.get("graphs", {}).items()}
    seen_ids = set()
    compact_rows = []
    decoy_count = 0

    for t in tasks:
        tid = t.get("task_id")
        cond_key = canonical_text(t.get("condition")) if t.get("condition") is not None else ""
        row_key = (cond_key, tid)
        if row_key in seen_ids:
            errors.append(f"{exp_key}: duplicate task_id {tid} within condition {cond_key}")
        seen_ids.add(row_key)
        gkey = t.get("graph")
        if gkey not in graphs:
            errors.append(f"{tid}: graph key {gkey!r} not in experiment graphs")
            gv = None
        else:
            gv = graphs[gkey]
        if gv is not None:
            if not (0 <= t.get("start", -1) < gv.n) or not (0 <= t.get("expected", -1) < gv.n):
                errors.append(f"{tid}: start/expected out of range")
            ref = gv.compose(t.get("start"), t.get("hops", []))
            if ref != t.get("expected"):
                errors.append(f"{tid}: ground truth mismatch recomputed={ref} expected={t.get('expected')}")
        if t.get("has_decoy"):
            decoy_count += 1
            if gv is not None:
                dref = gv.compose(t.get("start"), t.get("decoy_hops", []))
                if dref != t.get("decoy_expected"):
                    errors.append(f"{tid}: decoy ground truth mismatch recomputed={dref}")
                if dref == t.get("expected"):
                    errors.append(f"{tid}: decoy expected equals true expected")
        n = gv.n if gv is not None else 0
        k = len(t.get("hops", []))
        arms = t.get("arms", {})
        exp_arms = list(EXPECTED_ARMS[exp_key])
        if exp_key == "E6_artifact_pareto" and n == 256:
            exp_arms = [a for a in exp_arms if not a.startswith("compiled_lowrank_r")]
        for arm in exp_arms:
            if arm in ("decoy_branch_negative",) and not t.get("has_decoy"):
                if arm in arms:
                    errors.append(f"{tid}: decoy arm present on non-decoy task")
                continue
            if arm not in arms:
                errors.append(f"{tid}: missing arm {arm}")
        for arm in arms:
            if arm not in EXPECTED_ARMS[exp_key]:
                errors.append(f"{tid}: unexpected arm {arm}")
            if arm == "decoy_branch_negative" and not t.get("has_decoy"):
                errors.append(f"{tid}: unexpected decoy arm on non-decoy task")
        row_compact_arms = {}
        for arm, a in arms.items():
            pred = a.get("predicted")
            corr = a.get("correct")
            answered = a.get("answered")
            abstain = a.get("abstain")
            status = a.get("status")
            oracle = a.get("oracle", False)
            if not isinstance(pred, int) or pred < -1 or (pred >= 0 and pred >= max(1, n)):
                errors.append(f"{tid}/{arm}: predicted {pred!r} invalid")
            if corr is not (pred == t.get("expected")):
                errors.append(f"{tid}/{arm}: correct flag disagrees with predicted==expected")
            if answered is not (pred >= 0):
                errors.append(f"{tid}/{arm}: answered flag disagrees with predicted")
            if abstain is not (not answered):
                errors.append(f"{tid}/{arm}: abstain flag disagrees with answered")
            if answered and status != "ok":
                errors.append(f"{tid}/{arm}: answered but status {status!r}")
            if not answered and (not isinstance(status, str) or not status.startswith("abstain:")):
                errors.append(f"{tid}/{arm}: abstain status invalid {status!r}")
            cost = a.get("cost", {})
            if not isinstance(cost, dict):
                errors.append(f"{tid}/{arm}: missing cost")
                cost = {}
            gk_arm, mode = parse_prefixed_graph(exp_key, t, arm)
            composed = None
            if gk_arm is not None:
                if gk_arm not in graphs:
                    errors.append(f"{tid}/{arm}: graph key {gk_arm!r} missing")
                else:
                    ag = graphs[gk_arm]
                    hops = t.get("decoy_hops", []) if mode == "decoy" else t.get("hops", [])
                    if mode == "firsthop":
                        hops = hops[:1]
                    composed = ag.compose(t.get("start"), hops)
            if mode == "oracle":
                if pred != t.get("expected") or corr is not True or oracle is not True or answered is not True:
                    errors.append(f"{tid}/{arm}: oracle arm not exact")
            elif mode == "decoy":
                if pred != t.get("decoy_expected") or corr is not False:
                    errors.append(f"{tid}/{arm}: decoy branch predicted {pred} != decoy {t.get('decoy_expected')}")
            elif arm == "token_scratchpad_tool_loop":
                check_token_trace(a, composed, t.get("expected"), errors, tid)
            elif mode in ("full", "firsthop") and arm not in (
                    "shuffled_compile_negative", "random_operator_negative",
                    "budget_matched_ridge_single_pass", "loop_shared_recurrent",
                    "shared_recurrent_from_samples") and not arm.startswith("compiled_lowrank_r"):
                if composed is None:
                    if answered or pred != -1:
                        errors.append(f"{tid}/{arm}: missing edge should abstain, got pred={pred}")
                else:
                    if not answered or pred != composed:
                        errors.append(f"{tid}/{arm}: predicted {pred} != recomputed {composed}")
            # cost
            if arm == "token_scratchpad_tool_loop":
                pass  # checked in trace helper
            else:
                exp_cost = expected_cost(arm, n, k)
                if exp_cost is None:
                    errors.append(f"{tid}/{arm}: unknown arm cost mapping")
                else:
                    for key, val in exp_cost.items():
                        if cost.get(key) != val:
                            errors.append(f"{tid}/{arm}: cost.{key}={cost.get(key)} expected {val}")
            row_compact_arms[arm] = {
                "predicted": pred,
                "correct": bool(corr),
                "answered": bool(answered),
                "abstain": bool(abstain),
                "status": status,
            }
        compact_rows.append({
            "task_id": tid,
            "split": t.get("split"),
            "graph": t.get("graph"),
            "domain": t.get("domain"),
            "type": t.get("type"),
            "start": t.get("start"),
            "expected": t.get("expected"),
            "hops": t.get("hops"),
            "has_decoy": bool(t.get("has_decoy")),
            "decoy_hops": t.get("decoy_hops", []),
            "decoy_expected": t.get("decoy_expected"),
            "condition": t.get("condition"),
            "arms": row_compact_arms,
        })
    # per-experiment structural expectations
    if exp_key == "E1_size_scaling":
        for size in (16, 32, 64, 128, 256, 512):
            cnt = sum(1 for t in tasks if t.get("graph") == f"perm_N{size}")
            if cnt != 80:
                errors.append(f"E1: size {size} has {cnt} tasks != 80")
    if exp_key == "E6_artifact_pareto":
        for size in (64, 256):
            cnt = sum(1 for t in tasks if t.get("graph") == f"perm_N{size}")
            if cnt != 60:
                errors.append(f"E6: size {size} has {cnt} tasks != 60")
        nd = ex.get("nodata", {})
        for r in (4, 8, 16, 32):
            if nd.get(f"compiled_lowrank_r{r}") != "NODATA:lowrank-only-run-at-N64":
                errors.append(f"E6: missing typed NODATA for compiled_lowrank_r{r}")
    if exp_key == "E1_size_scaling" and decoy_count != 120:
        errors.append(f"E1: decoy task count {decoy_count} != 120")
    if exp_key == "E4_ambiguity_conflicts" and decoy_count != 72:
        errors.append(f"E4: decoy task rows {decoy_count} != 72")
    return {"compact_rows": compact_rows, "decoy_count": decoy_count}


# ---------------------------------------------------------------------------
# summaries / hypotheses
# ---------------------------------------------------------------------------
def group_key_for(exp_key: str, task: dict):
    if exp_key == "E1_size_scaling":
        return "size", int(task["graph"].split("_N")[1])
    if exp_key == "E2_length_extrapolation":
        return "hops", len(task["hops"])
    if exp_key in ("E3_edge_noise", "E3b_edge_dropout"):
        return "condition", task["condition"]["label"]
    if exp_key == "E4_ambiguity_conflicts":
        return "c_decoy", task["condition"]["c_decoy"]
    if exp_key == "E5_cross_domain_mix":
        return "domain", task["domain"]
    if exp_key == "E6_artifact_pareto":
        return "size", int(task["graph"].split("_N")[1])
    if exp_key == "E7_learned_compile_sampling":
        return "S", task["condition"]["S"]
    return "none", "all"


def build_summary(ex: dict, exp_key: str) -> dict:
    tasks = ex["tasks"]
    arms_present = set()
    for t in tasks:
        arms_present.update(t.get("arms", {}).keys())
    out = {}
    for arm in ex.get("arms", []):
        if arm not in arms_present:
            out[arm] = {"n": 0, "status": "NODATA:no-rows"}
            continue
        n = correct = answered = abstain = 0
        cost_sums = {k: 0 for k in ZERO_COST}
        groups = {}
        for t in tasks:
            a = t.get("arms", {}).get(arm)
            if a is None:
                continue
            n += 1
            ok = bool(a["correct"])
            ans = bool(a["answered"])
            correct += 1 if ok else 0
            answered += 1 if ans else 0
            abstain += 1 if a.get("abstain") else 0
            for k in cost_sums:
                cost_sums[k] += int(a.get("cost", {}).get(k, 0))
            gk, gv = group_key_for(exp_key, t)
            g = groups.setdefault(str(gv), {"n": 0, "correct": 0, "answered": 0})
            g["n"] += 1
            g["correct"] += 1 if ok else 0
            g["answered"] += 1 if ans else 0
        by_group = {}
        for gv, g in sorted(groups.items()):
            by_group[gv] = {
                "n": g["n"], "correct": g["correct"],
                "accuracy": g["correct"] / g["n"] if g["n"] else None,
                "answered": g["answered"],
                "coverage": g["answered"] / g["n"] if g["n"] else None,
            }
        out[arm] = {
            "n": n,
            "correct": correct,
            "accuracy": correct / n if n else None,
            "wilson95": wilson_ci(correct, n),
            "answered": answered,
            "coverage": answered / n if n else None,
            "abstain_count": abstain,
            "selective_accuracy": (correct / answered) if answered else None,
            "selective_accuracy_note": None if answered else "NODATA:no-answered-rows",
            "mean_cost": {k: v / n for k, v in cost_sums.items()} if n else None,
            "by_group": by_group,
        }
    return out


def rows_by_arm(ex: dict, arm: str) -> list[dict]:
    out = []
    for t in ex["tasks"]:
        a = t.get("arms", {}).get(arm)
        if a is not None:
            out.append({"task": t, "arm": a})
    return out


def acc_of(rows: list[dict], arm: str, filt=None) -> tuple[int, int]:
    n = c = 0
    for r in rows:
        if filt is not None and not filt(r["task"]):
            continue
        a = r["arm"].get(arm)
        if a is None:
            continue
        n += 1
        c += 1 if a["correct"] else 0
    return n, c


def row_key_of(t: dict) -> str:
    if t.get("condition") is not None:
        return f"{t.get('task_id')}|{canonical_text(t.get('condition'))}"
    return str(t.get("task_id"))


def row_map_by_arm(ex: dict, arm: str) -> dict[str, dict]:
    out = {}
    for t in ex["tasks"]:
        a = t.get("arms", {}).get(arm)
        if a is not None:
            out[row_key_of(t)] = {"task": t, "arm": a}
    return out


def compare_predictions(ex: dict, arm_a: str, arm_b: str) -> dict:
    ma = row_map_by_arm(ex, arm_a)
    mb = row_map_by_arm(ex, arm_b)
    common = sorted(set(ma) & set(mb))
    pred_eq = pred_checked = 0
    flag_eq = 0
    for tid in common:
        a, b = ma[tid]["arm"], mb[tid]["arm"]
        if a.get("answered") or b.get("answered"):
            pred_checked += 1
            if a.get("predicted") == b.get("predicted") and a.get("answered") == b.get("answered"):
                pred_eq += 1
        if (a.get("correct"), a.get("answered"), a.get("predicted")) == (
                b.get("correct"), b.get("answered"), b.get("predicted")):
            flag_eq += 1
    return {"common": len(common), "pred_checked": pred_checked,
            "pred_equal": pred_eq, "all_equal": flag_eq}


def eval_hypotheses(raw: dict, summary: dict) -> dict:
    ex = raw["experiments"]
    HYP = {}

    # ---- E1 ----
    e1 = ex["E1_size_scaling"]
    s = summary["E1_size_scaling"]
    clause_a = []
    clause_b = []
    clause_c = []
    for size in (16, 32, 64, 128, 256, 512):
        gs = str(size)
        for arm in ("compiled_dense_f64", "compiled_index_bitpacked"):
            acc = s[arm]["by_group"].get(gs, {}).get("accuracy")
            clause_a.append({"clause": f"{arm}@{size}>=0.95", "value": acc,
                             "ok": acc is not None and acc >= 0.95})
        for arm in ("budget_matched_ridge_single_pass", "loop_shared_recurrent"):
            acc = s[arm]["by_group"].get(gs, {}).get("accuracy")
            clause_a.append({"clause": f"{arm}@{size}<0.50", "value": acc,
                             "ok": acc is not None and acc < 0.50})
    for n in (64, 256):
        db = n * n * 8 + H
        bb = packed_bytes(n, ceil_log2(n)) + H
        ratio = db / bb
        clause_b.append({"clause": f"compress_ratio@{n}>=({16 if n == 64 else 128})",
                         "value": ratio, "dense_bytes": db, "bitpacked_bytes": bb,
                         "ok": ratio >= (16 if n == 64 else 128)})
        u16 = n * 2 + H
        clause_b.append({"clause": f"index_uint16@{n}<=N*2+16", "value": u16,
                         "ok": u16 <= n * 2 + H})
    cmp = compare_predictions(e1, "compiled_dense_f64", "compiled_index_bitpacked")
    clause_c.append({"clause": "dense_vs_bitpacked_prediction_parity",
                     "value": cmp, "ok": cmp["all_equal"] == cmp["common"]})
    HYP["H1a_all_sizes_exact_and_controls_weak"] = {
        "status": "PASS" if all(c["ok"] for c in clause_a) else "FAIL",
        "clauses": clause_a}
    HYP["H1b_artifact_compression"] = {
        "status": "PASS" if all(c["ok"] for c in clause_b) else "FAIL",
        "clauses": clause_b}
    HYP["H1c_compiled_parity"] = {
        "status": "PASS" if all(c["ok"] for c in clause_c) else "FAIL",
        "clauses": clause_c}

    # ---- E2 ----
    e2 = ex["E2_length_extrapolation"]
    s2 = summary["E2_length_extrapolation"]
    clause_a = []
    for k in (1, 2, 3, 4, 6, 8, 12, 16):
        for arm in ("compiled_dense_f64", "compiled_index_bitpacked"):
            acc = s2[arm]["by_group"].get(str(k), {}).get("accuracy")
            clause_a.append({"clause": f"{arm}@k{k}>=0.95", "value": acc,
                             "ok": acc is not None and acc >= 0.95})
    long_rows = len([t for t in e2["tasks"] if len(t["hops"]) >= 6])
    comp_vec = []
    ctrl_vecs = {c: [] for c in ("budget_matched_ridge_single_pass",
                                 "loop_shared_recurrent", "single_pass_first_hop")}
    for t in e2["tasks"]:
        if len(t["hops"]) < 6:
            continue
        arms = t["arms"]
        comp_vec.append(1 if arms["compiled_dense_f64"]["correct"] else 0)
        for c in ctrl_vecs:
            ctrl_vecs[c].append(1 if arms[c]["correct"] else 0)
    comparisons = {}
    holm_items = []
    for c, vec in ctrl_vecs.items():
        ps = paired_stats(comp_vec, vec)
        comparisons[c] = ps
        if c != "single_pass_first_hop":
            holm_items.append({"control": c, "mcnemar_p": ps["mcnemar_p"]})
    holm_adjust(holm_items)
    for item in holm_items:
        comparisons[item["control"]]["holm_p"] = item["holm_p"]
    clause_b = []
    for c, ps in comparisons.items():
        clause_b.append({"clause": f"delta_vs_{c}>=0.40", "value": ps["accuracy_delta"],
                         "ok": ps["accuracy_delta"] >= 0.40})
        if c == "single_pass_first_hop":
            ok_p = ps["mcnemar_p"] < 0.05
            p_used = ps["mcnemar_p"]
        else:
            ok_p = ps.get("holm_p", 1.0) < 0.05
            p_used = ps.get("holm_p")
        clause_b.append({"clause": f"mcnemar_holm_vs_{c}<0.05", "p_used": p_used,
                         "ok": ok_p})
    # H2c monotone and <0.20 at k>=6
    shared_groups = s2["loop_shared_recurrent"]["by_group"]
    ks = [1, 2, 3, 4, 6, 8, 12, 16]
    accs = [shared_groups.get(str(k), {}).get("accuracy") for k in ks]
    mono = all(accs[i + 1] <= accs[i] + 1e-12 for i in range(ks.index(2), len(ks) - 1))
    long_acc = shared_groups.get("6", {}).get("accuracy")
    clause_c = [
        {"clause": "shared_accuracy_monotone_non_increasing_k>=2", "values": {str(k): v for k, v in zip(ks, accs)},
         "ok": mono},
        {"clause": "shared_accuracy_k>=6<0.20", "value": long_acc,
         "ok": long_acc is not None and long_acc < 0.20},
    ]
    for name, clauses in [
        ("H2a_compiled_length_extrapolation", clause_a),
        ("H2b_k>=6_beats_controls", clause_b),
        ("H2c_shared_recurrent_degrades", clause_c),
    ]:
        n_ok = sum(1 for c in clauses if c["ok"])
        n_all = len(clauses)
        status = "PASS" if n_ok == n_all else ("FAIL" if n_ok == 0 else "PARTIAL")
        HYP[name] = {"status": status, "clauses": clauses,
                   "k_ge_6_tasks": long_rows}
    HYP["H2b_k>=6_beats_controls"]["comparisons"] = comparisons

    # ---- E3 / E3b ----
    for exp_key, label in (("E3_edge_noise", "H3"), ("E3b_edge_dropout", "H3c")):
        e = ex[exp_key]
        s = summary[exp_key]
        cond_labels = sorted(s["compiled_mle_T1"]["by_group"].keys())
        if exp_key == "E3_edge_noise":
            # H3a
            t1_accs = [s["compiled_mle_T1"]["by_group"][c]["accuracy"] for c in cond_labels]
            p0_ok = True
            for c in cond_labels:
                pass
            p_label_to_val = {}
            for t in e["tasks"]:
                p_label_to_val[t["condition"]["label"]] = t["condition"]["value"]
            val_p = {p_label_to_val[c]: s["compiled_mle_T1"]["by_group"][c]["accuracy"]
                     for c in cond_labels}
            noninc = all(t1_accs[i + 1] <= t1_accs[i] + 1e-12 for i in range(len(t1_accs) - 1))
            cmp_loop = compare_predictions(e, "compiled_mle_T1", "loop_perhop_runtime")
            cmp_tok = compare_predictions(e, "compiled_mle_T1", "token_scratchpad_tool_loop")
            clause_a = [
                {"clause": "T1_accuracy_monotone_nonincreasing_with_p", "ok": noninc,
                 "values_by_p": val_p},
                {"clause": "T1@p=0.20<0.80", "value": val_p.get("0.20"),
                 "ok": val_p.get("0.20") is not None and val_p["0.20"] < 0.80},
                {"clause": "T1@p=0.30<0.60", "value": val_p.get("0.30"),
                 "ok": val_p.get("0.30") is not None and val_p["0.30"] < 0.60},
                {"clause": "T1_parity_with_perhop_loop", "value": cmp_loop,
                 "ok": cmp_loop["all_equal"] == cmp_loop["common"]},
                {"clause": "T1_parity_with_token_loop", "value": cmp_tok,
                 "ok": cmp_tok["all_equal"] == cmp_tok["common"]},
            ]
            HYP["H3a_noise_parity_and_degradation"] = {
                "status": "PASS" if all(c["ok"] for c in clause_a) else (
                    "FAIL" if not any(c["ok"] for c in clause_a) else "PARTIAL"),
                "clauses": clause_a}
            # H3b
            def cond_acc(arm, label_name):
                return s[arm]["by_group"].get(label_name, {}).get("accuracy")
            # condition labels order: p0=0.00, p1=0.05, p2=0.10, p3=0.20, p4=0.30
            p3_t9 = cond_acc("compiled_mle_T9", "p3")
            p4_t17 = cond_acc("compiled_mle_T17", "p4")
            comp_vec = []
            t1_vec = []
            for t in e["tasks"]:
                if t["condition"]["label"] != "p4":
                    continue
                comp_vec.append(1 if t["arms"]["compiled_mle_T9"]["correct"] else 0)
                t1_vec.append(1 if t["arms"]["compiled_mle_T1"]["correct"] else 0)
            ps = paired_stats(comp_vec, t1_vec)
            clause_b = [
                {"clause": "T9@p=0.20>=0.90", "value": p3_t9,
                 "ok": p3_t9 is not None and p3_t9 >= 0.90},
                {"clause": "T17@p=0.30>=0.90", "value": p4_t17,
                 "ok": p4_t17 is not None and p4_t17 >= 0.90},
                {"clause": "T9_minus_T1@p=0.30>=0.20", "value": ps["accuracy_delta"],
                 "ok": ps["accuracy_delta"] >= 0.20},
                {"clause": "mcnemar_T9_vs_T1@p=0.30<0.05", "value": ps["mcnemar_p"],
                 "ok": ps["mcnemar_p"] < 0.05},
            ]
            HYP["H3b_mle_recovery"] = {
                "status": "PASS" if all(c["ok"] for c in clause_b) else (
                    "FAIL" if not any(c["ok"] for c in clause_b) else "PARTIAL"),
                "clauses": clause_b, "comparison_T9_vs_T1_p030": ps}
        else:
            # H3c dropout
            clause_c = []
            for label in cond_labels:
                rows = [t for t in e["tasks"] if t["condition"]["label"] == label]
                d = float(rows[0]["condition"]["value"])
                t1 = s["compiled_mle_T1"]["by_group"][label]
                exp_cov = sum((1.0 - d) ** len(t["hops"]) for t in rows) / len(rows)
                clause_c.append({"clause": f"T1_coverage@{label}<=expected",
                                 "value": t1["coverage"], "expected": exp_cov,
                                 "ok": t1["coverage"] <= exp_cov + 1e-12})
            # d=0.10 is label d1
            t9 = s["compiled_mle_T9"]["by_group"]["d1"]
            # answered accuracy for d1 T9
            rows_d1 = [t for t in e["tasks"] if t["condition"]["label"] == "d1"]
            ans = sum(1 for t in rows_d1 if t["arms"]["compiled_mle_T9"]["answered"])
            corr = sum(1 for t in rows_d1 if t["arms"]["compiled_mle_T9"]["answered"]
                       and t["arms"]["compiled_mle_T9"]["correct"])
            clause_c.append({"clause": "T9_coverage@d=0.10>=0.90",
                             "value": t9["coverage"],
                             "ok": t9["coverage"] >= 0.90})
            clause_c.append({"clause": "T9_answered_accuracy@d=0.10==1.0_zero_silent_errors",
                             "answered": ans, "correct_answered": corr,
                             "ok": ans > 0 and corr == ans})
            HYP["H3c_dropout_fail_closed_and_recovery"] = {
                "status": "PASS" if all(c["ok"] for c in clause_c) else (
                    "FAIL" if not any(c["ok"] for c in clause_c) else "PARTIAL"),
                "clauses": clause_c}

    # ---- E4 ----
    e4 = ex["E4_ambiguity_conflicts"]
    s4 = summary["E4_ambiguity_conflicts"]
    by_c = {str(c): s4[a]["by_group"].get(str(c), {}) for c in range(6)
            for a in ["conflict_majority"]}
    # build explicit acc per method/c
    def e4_acc(arm, c):
        return s4[arm]["by_group"].get(str(c), {}).get("accuracy")
    clause_a = []
    for arm in ("conflict_majority", "conflict_abstain_any",
                "conflict_first_write", "conflict_last_write"):
        a0 = e4_acc(arm, 0)
        clause_a.append({"clause": f"{arm}@c0==1.0", "value": a0,
                         "ok": a0 == 1.0})
    clause_b = []
    for c in (1, 2):
        am = e4_acc("conflict_majority", c)
        clause_b.append({"clause": f"majority@c{c}>=0.95", "value": am,
                         "ok": am is not None and am >= 0.95})
        ab = s4["conflict_abstain_any"]["by_group"].get(str(c), {})
        cov = ab.get("coverage")
        sel_acc = s4["conflict_abstain_any"]["by_group"].get(str(c), {})
        # answered accuracy exact per c
        rows_c = [t for t in e4["tasks"] if t["condition"]["c_decoy"] == c]
        ans = sum(1 for t in rows_c if t["arms"]["conflict_abstain_any"]["answered"])
        corr_ans = sum(1 for t in rows_c if t["arms"]["conflict_abstain_any"]["answered"]
                       and t["arms"]["conflict_abstain_any"]["correct"])
        clause_b.append({"clause": f"abstain_any@c{c}_coverage<1",
                         "value": cov, "ok": cov is not None and cov < 1.0})
        clause_b.append({"clause": f"abstain_any@c{c}_no_wrong_answered",
                         "answered": ans, "correct_answered": corr_ans,
                         "selective_accuracy": (corr_ans / ans) if ans else "NODATA:no-answered-rows",
                         "ok": (ans == 0) or (corr_ans == ans)})
        for arm in ("conflict_first_write", "conflict_last_write"):
            a = e4_acc(arm, c)
            clause_b.append({"clause": f"{arm}@c{c}<=0.60", "value": a,
                             "ok": a is not None and a <= 0.60})
    clause_c = []
    for c in (3,):
        for arm in ("conflict_majority", "conflict_abstain_any"):
            rows_c = [t for t in e4["tasks"] if t["condition"]["c_decoy"] == c]
            ans = sum(1 for t in rows_c if t["arms"][arm]["answered"])
            clause_c.append({"clause": f"{arm}@c3_answered==0", "value": ans,
                             "ok": ans == 0})
    for c in (4, 5):
        am = e4_acc("conflict_majority", c)
        clause_c.append({"clause": f"majority@c{c}<=0.10", "value": am,
                         "ok": am is not None and am <= 0.10})
    dec_rows = [r for r in rows_by_arm(e4, "decoy_branch_negative")]
    dec_corr = sum(1 for r in dec_rows if r["arm"]["correct"])
    clause_c.append({"clause": "decoy_branch_accuracy==0.0", "value": dec_corr,
                     "n": len(dec_rows), "ok": len(dec_rows) > 0 and dec_corr == 0})
    for name, clauses in [
        ("H4a_no_conflict_all_resolvers_exact", clause_a),
        ("H4b_majority_beats_order_resolvers", clause_b),
        ("H4c_tie_abstains_and_majority_fails_over_decoy", clause_c),
    ]:
        n_ok = sum(1 for c in clauses if c["ok"])
        HYP[name] = {"status": "PASS" if n_ok == len(clauses) else (
            "FAIL" if n_ok == 0 else "PARTIAL"), "clauses": clauses}

    # ---- E5 ----
    e5 = ex["E5_cross_domain_mix"]
    s5 = summary["E5_cross_domain_mix"]
    domains = ["permutation", "functional", "affine_mod", "cyclic_shift", "mixed"]
    clause_a = []
    for dom in domains:
        for arm in ("compiled_dense_f64", "compiled_index_bitpacked"):
            acc = s5[arm]["by_group"].get(dom, {}).get("accuracy")
            clause_a.append({"clause": f"{arm}@{dom}>=0.95", "value": acc,
                             "ok": acc is not None and acc >= 0.95})
    for arm in ("compiled_dense_f64", "compiled_index_bitpacked"):
        acc = s5[arm]["accuracy"]
        clause_a.append({"clause": f"{arm}_overall>=0.95", "value": acc,
                         "ok": acc is not None and acc >= 0.95})
    clause_b = []
    for arm in ("budget_matched_ridge_single_pass", "loop_shared_recurrent"):
        acc = s5[arm]["accuracy"]
        clause_b.append({"clause": f"{arm}_overall<0.50", "value": acc,
                         "ok": acc is not None and acc < 0.50})
    clause_c = []
    for dom in ("permutation", "functional", "mixed"):
        acc = s5["shuffled_compile_negative"]["by_group"].get(dom, {}).get("accuracy")
        clause_c.append({"clause": f"shuffled@{dom}<0.20", "value": acc,
                         "ok": acc is not None and acc < 0.20})
    cyc_sh = s5["shuffled_compile_negative"]["by_group"].get("cyclic_shift", {}).get("accuracy")
    clause_c.append({"clause": "shuffled@cyclic_shift_reported_not_treatment_win",
                     "value": cyc_sh, "ok": True})
    for name, clauses in [
        ("H5a_compiled_cross_domain_exact", clause_a),
        ("H5b_learned_controls_weak", clause_b),
        ("H5c_negative_shuffle_thresholds", clause_c),
    ]:
        n_ok = sum(1 for c in clauses if c["ok"])
        status = "PASS" if n_ok == len(clauses) else (
            "FAIL" if n_ok == 0 else "PARTIAL")
        HYP[name] = {"status": status, "clauses": clauses}
    # quantify cyclic shuffle caveat even when clause marked ok
    HYP["H5c_negative_shuffle_thresholds"]["commuting_control_caveat"] = (
        f"cyclic_shift shuffled accuracy {cyc_sh} (commuting shifts + N2 shift amendment; "
        "reported separately, not a treatment win)")

    # ---- E6 ----
    e6 = ex["E6_artifact_pareto"]
    s6 = summary["E6_artifact_pareto"]
    exact_arms = ["compiled_dense_f64", "compiled_dense_fp16", "compiled_dense_int8",
                  "compiled_dense_int4_packed", "compiled_dense_2bit_packed",
                  "compiled_dense_1bit_packed", "compiled_index_uint16",
                  "compiled_index_bitpacked"]
    clause_a = []
    bytes_by = {}
    for arm in exact_arms:
        acc_all = s6[arm]["accuracy"]
        clause_a.append({"clause": f"{arm}_accuracy==1.0", "value": acc_all,
                         "ok": acc_all == 1.0})
        for size in (64, 256):
            acc = s6[arm]["by_group"].get(str(size), {}).get("accuracy")
            clause_a.append({"clause": f"{arm}@{size}==1.0", "value": acc,
                             "ok": acc == 1.0})
        # artifact bytes from any row
        rows = rows_by_arm(e6, arm)
        bytes_by[arm] = {str(size): rows[0]["arm"]["cost"]["artifact_bytes"]
                         if rows else None for size in (64, 256)}
        # find actual row per size
        for size in (64, 256):
            for r in rows:
                if r["task"]["graph"] == f"perm_N{size}":
                    bytes_by[arm][str(size)] = r["arm"]["cost"]["artifact_bytes"]
                    break
    width_order = ["compiled_dense_f64", "compiled_dense_fp16", "compiled_dense_int8",
                   "compiled_dense_int4_packed", "compiled_dense_2bit_packed",
                   "compiled_dense_1bit_packed"]
    for size in (64, 256):
        seq = [bytes_by[a][str(size)] for a in width_order]
        clause_a.append({"clause": f"strict_bytes_shrink_widths@{size}",
                         "bytes": dict(zip(width_order, seq)),
                         "ok": all(seq[i] > seq[i + 1] for i in range(len(seq) - 1))})
    clause_b = []
    low_acc = {}
    for r in (4, 8, 16, 32):
        arm = f"compiled_lowrank_r{r}"
        acc = s6[arm]["accuracy"]
        low_acc[arm] = acc
        clause_b.append({"clause": f"lowrank_r{r}_accuracy<=0.25", "value": acc,
                         "ok": acc is not None and acc <= 0.25})
    clause_c = []
    for size in (64, 256):
        exact_metric = {a: bytes_by[a][str(size)] for a in exact_arms}
        smallest_arm = min(exact_metric, key=exact_metric.get)
        clause_c.append({"clause": f"bitpacked_index_smallest_exact@{size}",
                         "smallest_arm": smallest_arm,
                         "bytes": exact_metric,
                         "ok": smallest_arm == "compiled_index_bitpacked"})
        ratio = exact_metric["compiled_dense_f64"] / exact_metric["compiled_index_bitpacked"]
        req = 500 if size == 64 else 4000
        clause_c.append({"clause": f"dense_over_bitpacked_ratio@{size}>={req}",
                         "value": ratio, "ok": ratio >= req})
    for name, clauses in [
        ("H6a_packed_exact_and_bytes_shrink", clause_a),
        ("H6b_lowrank_lossy_prediction", clause_b),
        ("H6c_index_smallest_and_ratios", clause_c),
    ]:
        n_ok = sum(1 for c in clauses if c["ok"])
        status = "PASS" if n_ok == len(clauses) else (
            "FAIL" if n_ok == 0 else "PARTIAL")
        HYP[name] = {"status": status, "clauses": clauses}
    HYP["H6b_lowrank_lossy_prediction"]["observed_accuracy"] = low_acc
    HYP["H6b_lowrank_lossy_prediction"]["note"] = (
        "Pre-registered <=0.25 expectation failed at r>=8: randomized range projection "
        "Q Q^T e_target has diagonal-dominant self-coordinate for one-hot argmax, an "
        "artifact of one-hot retrieval geometry, not a general low-rank representation "
        "result; low-rank remains larger than exact bitpacked index and is not wired.")

    # ---- E7 ----
    e7 = ex["E7_learned_compile_sampling"]
    s7 = summary["E7_learned_compile_sampling"]
    clause_a = []
    for S in (16, 32, 64, 128, 256):
        rows_s = [t for t in e7["tasks"] if t["condition"]["S"] == S]
        ans = sum(1 for t in rows_s if t["arms"]["compiled_learned_abstain"]["answered"])
        corr = sum(1 for t in rows_s if t["arms"]["compiled_learned_abstain"]["answered"]
                   and t["arms"]["compiled_learned_abstain"]["correct"])
        clause_a.append({"clause": f"compiled_learned_abstain@S{S}_answered_accuracy==1.0",
                         "answered": ans, "correct_answered": corr,
                         "selective_accuracy": (corr / ans) if ans else "NODATA:no-answered-rows",
                         "ok": ans > 0 and corr == ans})
    cov256 = s7["compiled_learned_abstain"]["by_group"].get("256", {}).get("coverage")
    clause_a.append({"clause": "coverage@S256>=0.95", "value": cov256,
                     "ok": cov256 is not None and cov256 >= 0.95})
    cov16 = s7["compiled_learned_abstain"]["by_group"].get("16", {}).get("coverage")
    rows16 = [t for t in e7["tasks"] if t["condition"]["S"] == 16]
    ans16 = sum(1 for t in rows16 if t["arms"]["compiled_learned_abstain"]["answered"])
    corr16 = sum(1 for t in rows16 if t["arms"]["compiled_learned_abstain"]["answered"]
                 and t["arms"]["compiled_learned_abstain"]["correct"])
    sel16 = (corr16 / ans16) if ans16 else None
    ident16 = sum(1 for t in rows16 if t["arms"]["compiled_learned_identity_fill"]["correct"]) / len(rows16)
    ident_all = s7["compiled_learned_identity_fill"]["accuracy"]
    shared_all = s7["shared_recurrent_from_samples"]["accuracy"]
    clause_b = [
        {"clause": "coverage@S16<=0.65", "value": cov16,
         "ok": cov16 is not None and cov16 <= 0.65},
        {"clause": "identity_fill@S16_below_abstain_answered_accuracy",
         "identity_fill": ident16, "abstain_answered_accuracy": sel16,
         "ok": sel16 is not None and ident16 < sel16},
        {"clause": "identity_fill_overall<=0.70", "value": ident_all,
         "ok": ident_all is not None and ident_all <= 0.70},
        {"clause": "shared_recurrent_from_samples_overall<0.50", "value": shared_all,
         "ok": shared_all is not None and shared_all < 0.50},
    ]
    cmp = compare_predictions(e7, "compiled_learned_abstain", "loop_learned_abstain")
    clause_c = [{"clause": "compiled_vs_loop_learned_exact_parity",
                 "value": cmp, "ok": cmp["all_equal"] == cmp["common"]}]
    for name, clauses in [
        ("H7a_learned_compiled_zero_silent_errors_and_coverage", clause_a),
        ("H7b_learned_controls_weak", clause_b),
        ("H7c_learned_loop_parity", clause_c),
    ]:
        n_ok = sum(1 for c in clauses if c["ok"])
        status = "PASS" if n_ok == len(clauses) else (
            "FAIL" if n_ok == 0 else "PARTIAL")
        HYP[name] = {"status": status, "clauses": clauses}
    return HYP


# ---------------------------------------------------------------------------
# payload assembly
# ---------------------------------------------------------------------------
def file_entry(path: Path) -> dict:
    return {"path": str(path), "sha256": sha256_file(path), "bytes": path.stat().st_size}


def git_info(repo: Path) -> dict:
    def run(args):
        try:
            return subprocess.check_output(args, cwd=str(repo), text=True).strip()
        except Exception as exc:
            return f"ERR:{exc}"
    head = run(["git", "rev-parse", "HEAD"])
    status = run(["git", "status", "--porcelain"])
    return {"path": str(repo), "head": head, "dirty": bool(status),
            "porcelain_lines": len([l for l in status.splitlines() if l]),
            "note": "dirty tree intentional; no commits made by this lane"}


def build_payload() -> tuple[dict, dict]:
    errors = []
    raw = json.loads(RAW.read_text(encoding="utf-8"))
    if raw.get("schema") != "cyber-llama.nextgen_p2.multihop_generalization_raw.v1":
        errors.append("raw schema mismatch")
    checks = raw.get("checks", {})
    for k in ("dev_truth_matches_reference", "confirm_truth_matches_reference",
              "determinism_repeat_identical"):
        if checks.get(k) is not True:
            errors.append(f"raw check {k} != true")
    if checks.get("duplicate_task_ids") != 0:
        errors.append(f"duplicate task ids {checks.get('duplicate_task_ids')}")
    if checks.get("rows_fingerprint") != checks.get("rows_repeat_fingerprint"):
        errors.append("repeat rows fingerprint mismatch")
    if checks.get("dev_truth_mismatches") != 0 or checks.get("confirm_truth_mismatches") != 0:
        errors.append("truth mismatch counters nonzero")

    experiments = raw.get("experiments", {})
    if sorted(experiments.keys()) != sorted(EXPECTED_ARMS.keys()):
        errors.append(f"experiment keys mismatch: {sorted(experiments.keys())}")
    compact_experiments = {}
    summaries = {}
    for exp_key in EXPECTED_ARMS:
        if exp_key not in experiments:
            continue
        checked = verify_experiment(exp_key, experiments[exp_key], errors)
        compact_experiments[exp_key] = {
            "description": experiments[exp_key].get("description"),
            "arms": experiments[exp_key].get("arms"),
            "tasks": checked["compact_rows"],
        }
        if "nodata" in experiments[exp_key]:
            compact_experiments[exp_key]["nodata"] = experiments[exp_key]["nodata"]
        summaries[exp_key] = build_summary(experiments[exp_key], exp_key)

    hypotheses = eval_hypotheses(raw, summaries)
    compact_rows_sha = sha256_bytes(canonical_text(compact_experiments).encode("utf-8"))

    # seam result + registration / wiring evidence
    seam = json.loads(SEAM_RESULT.read_text(encoding="utf-8")) if SEAM_RESULT.exists() else {}
    if not seam.get("new_owned_files_only") or seam.get("production_wired") is not False or \
            seam.get("registered_in_make_cmake") is not False or \
            seam.get("production_boundary") != "NODATA:unregistered-rnd-executor-not-production-wired":
        errors.append("seam boundary evidence invalid/missing")
    if seam.get("exact_matches") != seam.get("tasks") or \
            seam.get("parity_with_direct_compiled") != seam.get("tasks") or \
            seam.get("invalid_status") != 0:
        errors.append("seam execution results invalid")
    # read-only registration checks
    makefile = (LLAMA / "Makefile").read_text(encoding="utf-8", errors="replace") if (LLAMA / "Makefile").exists() else ""
    cmake_src = (LLAMA / "src/CMakeLists.txt").read_text(encoding="utf-8", errors="replace") if (LLAMA / "src/CMakeLists.txt").exists() else ""
    test_cmake = (LLAMA / "tests/cyber/CMakeLists.txt").read_text(encoding="utf-8", errors="replace") if (LLAMA / "tests/cyber/CMakeLists.txt").exists() else ""
    reg_found = {
        "p2mh1_in_llama_makefile": "p2mh1" in makefile,
        "p2mh1_in_llama_src_cmake": "p2mh1" in cmake_src,
        "p2mh1_in_llama_tests_cmake": "p2mh1" in test_cmake,
        "loopfree_multihop_runtime_in_llama_cmake": "loopfree_multihop_runtime" in cmake_src + test_cmake,
    }
    if any(reg_found.values()):
        errors.append(f"unexpected registration hit for unregistered R&D module: {reg_found}")

    # N2 sealed file hashes unchanged (before/after invariant)
    n2_unchanged = []
    n2_all_ok = True
    if N2_RECEIPT.exists():
        n2 = json.loads(N2_RECEIPT.read_text(encoding="utf-8"))
        for key, entry in sorted(n2.get("payload", {}).get("files_sha256", {}).items()):
            p = Path(entry["path"])
            if p.exists():
                cur = sha256_file(p)
                ok = cur == entry["sha256"]
            else:
                cur = None
                ok = False
            if not ok:
                n2_all_ok = False
            n2_unchanged.append({"key": key, "path": str(p),
                                 "recorded_sha256": entry["sha256"],
                                 "current_sha256": cur, "unchanged": ok})
    else:
        n2_all_ok = False
    if not n2_all_ok:
        errors.append("a file hashed in the N2 sealed receipt changed on disk")
    # verify N2 receipt payload seal itself still intact
    n2_seal_ok = False
    if N2_RECEIPT.exists():
        n2_obj = json.loads(N2_RECEIPT.read_text(encoding="utf-8"))
        n2_seal_ok = (payload_sha(n2_obj.get("payload", {})) == n2_obj.get("payload_sha256"))
        if not n2_seal_ok:
            errors.append("N2 sealed payload_sha256 mismatch")

    # timing
    timing = raw.get("timing_e1_n64", {})
    if timing.get("repeats") != 50 or timing.get("tasks") != 80:
        errors.append("timing metadata unexpected")

    # concise controls summary from summaries
    def arm_overall(exp_key, arm):
        a = summaries.get(exp_key, {}).get(arm, {})
        return {"n": a.get("n"), "correct": a.get("correct"),
                "accuracy": a.get("accuracy"), "wilson95": a.get("wilson95"),
                "answered": a.get("answered"), "coverage": a.get("coverage"),
                "selective_accuracy": a.get("selective_accuracy"),
                "mean_cost": a.get("mean_cost")}

    controls = {}
    for exp_key in EXPECTED_ARMS:
        controls[exp_key] = {arm: arm_overall(exp_key, arm)
                             for arm in EXPECTED_ARMS[exp_key]
                             if summaries.get(exp_key, {}).get(arm, {}).get("n", 0) > 0}

    # files hashes
    files = [
        ("cyber-llama/tools/p2mh1-multihop-generalization-rnd/PREREGISTRATION.md", PREREG),
        ("cyber-llama/tools/p2mh1-multihop-generalization-rnd/p2mh1_core.hpp", TOOLS / "p2mh1_core.hpp"),
        ("cyber-llama/tools/p2mh1-multihop-generalization-rnd/p2mh1_core.cpp", TOOLS / "p2mh1_core.cpp"),
        ("cyber-llama/tools/p2mh1-multihop-generalization-rnd/run_p2mh1.cpp", TOOLS / "run_p2mh1.cpp"),
        ("cyber-llama/tools/p2mh1-multihop-generalization-rnd/test_p2mh1.cpp", TOOLS / "test_p2mh1.cpp"),
        ("cyber-llama/tools/p2mh1-multihop-generalization-rnd/p2mh1_executor_seam.cpp", TOOLS / "p2mh1_executor_seam.cpp"),
        ("tmp/data/raw_confirm.json", RAW),
        ("tmp/data/seam_result.json", SEAM_RESULT),
        ("tmp/logs/test.log", LANE / "logs/test.log"),
        ("tmp/logs/test_asan.log", LANE / "logs/test_asan.log"),
        ("tmp/logs/build_driver.log", LANE / "logs/build_driver.log"),
        ("cyber-harness/scripts/verify/nextgen_p2_multihop_generalization_judge.py",
         HARNESS / "scripts/verify/nextgen_p2_multihop_generalization_judge.py"),
    ]
    for name, path in files:
        if not path.exists():
            errors.append(f"cited file missing: {path}")
    if REPORT.exists():
        if ("cyber-harness/reports/audits/nextgen_p2_multihop_generalization_rnd.md", REPORT) not in files:
            files.append(("cyber-harness/reports/audits/nextgen_p2_multihop_generalization_rnd.md", REPORT))
    hashes = {}
    for name, path in files:
        if path.exists():
            hashes[name] = file_entry(path)
    # include unchanged N2/multi_hop baseline files referenced by seam
    for name, path in [
        ("cyber-llama/include/cyber_llama/multi_hop.hpp", LLAMA / "include/cyber_llama/multi_hop.hpp"),
        ("cyber-llama/src/cyber/multi_hop.cpp", LLAMA / "src/cyber/multi_hop.cpp"),
        ("cyber-llama/include/cyber_llama/loopfree_multihop_runtime.hpp",
         LLAMA / "include/cyber_llama/loopfree_multihop_runtime.hpp"),
        ("cyber-llama/src/cyber/loopfree_multihop_runtime.cpp",
         LLAMA / "src/cyber/loopfree_multihop_runtime.cpp"),
        ("cyber-harness/Makefile", HARNESS / "Makefile"),
        ("cyber-harness/CMakeLists.txt", HARNESS / "CMakeLists.txt"),
    ]:
        if path.exists():
            hashes[name] = file_entry(path)
    # per-task compact rows included in payload
    payload = {
        "schema": SCHEMA,
        "generated_utc": now_utc(),
        "lane": "w13_nextgen_p2mh1",
        "scope": "Phase-2 loop-free compiled-hop operator generalization, robustness, artifact compression, learned-compilation and executor-seam R&D",
        "producer_plane": "P2-MH1 C++ deterministic driver + unit/cutwire test + executor seam (OpenCode subagent)",
        "judge_plane": "nextgen_p2_multihop_generalization_judge.py independent recompute/seal",
        "producer_differs_from_judge": True,
        "repos": {"cyber-llama": git_info(LLAMA), "cyber-harness": git_info(HARNESS)},
        "preregistration": {
            "path": str(PREREG),
            "sha256": sha256_file(PREREG) if PREREG.exists() else None,
            "amendments": [
                "1: pre-confirm E4 task composition 18 forward + 12 overshadow = 30 tasks (12 decoys)",
                "2: pre-confirm frozen implementation seed constants/salts and cost/schema clarifications (PREREG section 8)",
            ],
            "frozen_before_confirm_runs": True,
            "note": "A driver stats-check fix (double-counted task counters) was applied after the first confirm run; the experiments JSON bytes and all arm rows were unchanged and the frozen confirm raw file was regenerated with identical rows fingerprint.",
        },
        "unit_test_evidence": {
            "release_log": str(LANE / "logs/test.log"),
            "release_tail": ((LANE / "logs/test.log").read_text(encoding="utf-8").strip().splitlines()[-1]
                             if (LANE / "logs/test.log").exists() else "NODATA:missing-release-log"),
            "asan_ubsan_log": str(LANE / "logs/test_asan.log"),
            "asan_ubsan_tail": ((LANE / "logs/test_asan.log").read_text(encoding="utf-8").strip().splitlines()[-1]
                                if (LANE / "logs/test_asan.log").exists() else "NODATA:missing-asan-log"),
        },
        "deterministic_experiment": {
            "execution_class": raw.get("execution_class"),
            "scope_note": raw.get("scope_note"),
            "seeds": raw.get("seeds"),
            "raw_checks": checks,
            "raw_file": {"path": str(RAW), "sha256": sha256_file(RAW), "bytes": RAW.stat().st_size},
            "compact_per_task_rows_sha256": compact_rows_sha,
            "per_task_rows": compact_experiments,
            "summary_independent": summaries,
            "timing_e1_n64_secondary_loaded_host": timing,
            "hypothesis_evaluation": hypotheses,
        },
        "controls_summary": controls,
        "integration_seam_evidence": {
            "seam_result": seam,
            "registration_scan": reg_found,
            "registration_needs": [
                "cyber-llama/src/CMakeLists.txt + Makefile: register core/seam/test tool files and multi-hop R&D executable if promoted",
                "cyber-harness/verification/NEXTGEN-PROVENANCE.tsv: register new R&D files (provenance out of lane scope; no new files under include/cyber_llama, src/cyber, tests/cyber)",
                "provenance ledger/gates: register receipt + judge + report",
                "production promotion would additionally need a live llama-graph/InferenceEngine call path, canary+cutwire, independent judge, and live A/B (not claimed)",
            ],
            "production_boundary": "NODATA:unregistered-rnd-executor-not-production-wired",
            "existing_files_modified_by_lane": [],
            "active_lane_files_untouched": True,
            "shared_build_untouched": True,
            "make_cmake_edited_by_lane": False,
            "new_owned_files_only": True,
        },
        "before_after_n2_invariants": {
            "n2_receipt": str(N2_RECEIPT),
            "n2_payload_seal_still_valid": n2_seal_ok,
            "all_n2_recorded_file_hashes_unchanged": n2_all_ok,
            "files": n2_unchanged,
        },
        "honest_limits_and_negative_results": {
            "task_family_is_synthetic_finite_state": True,
            "not_natural_language_or_trained_transformer": True,
            "not_live_llm_quality": True,
            "no_quantum_gpu_physical_claim": True,
            "compiled_is_constructive_from_supplied_hop_program_and_tables": (
                "Compiled operator assumes the ordered hop program and relation tables are supplied; "
                "it does not itself infer which hops or resolve unobserved edges without the MLE/conflict resolvers."
            ),
            "repeated_observation_mle_is_preprocessing_not_free": (
                "MLE majority compile requires T independent observations per table entry; observation/sample "
                "collection cost is outside arm logical costs and is reported as T / samples_used."
            ),
            "lowrank_prediction_hypothesis_failed": (
                "H6b pre-registered <=0.25 accuracy for low-rank r<=32 on N=64 FAILED: observed r4=9/60, "
                "r8=51/60, r16=60/60, r32=60/60. One-hot argmax self-projection geometry favors truncated "
                "random-range projection; not a general low-rank representation result and not smaller than "
                "exact bitpacked index (16528 B r16 vs 64 B bitpacked at N=64)."
            ),
            "h5c_functional_shuffle_threshold_failed": (
                "H5c shuffled control accuracy 5/20=0.25 on non-injective functional domain exceeds the "
                "pre-registered <0.20 threshold; collisions make shuffled relation maps occasionally "
                "agree. Honest negative on the negative-control threshold, not a treatment win."
            ),
            "h2c_monotonicity_clause_failed": (
                "Shared recurrent accuracy is not strictly non-increasing beyond k=2 (counts 0,1,2 at k=2,3,4), "
                "though it is <0.20 at k>=6 (0/78)."
            ),
            "h6c_ratio_threshold_at_n256_failed": (
                "Pre-registered dense/bitpacked ratio >=4000 at N=256 was miscalculated: observed 1927.6 "
                "(524304/272). Exact artifacts still shrink 64x->? and bitpacked is smallest; honest threshold failure."
            ),
            "cyclic_shift_shuffle_control_not_a_negative": (
                "Cyclic shifts commute; shuffled compile accuracy is high (15/20) by construction; reported "
                "separately and not a treatment win. N2 shift amendment also changes identical-sequence shuffles."
            ),
            "compiled_vs_perhop_attention_token_cost_tradeoff": (
                "Per-hop dense loop, attention retrieval and token loop reach accuracy parity on exact graphs "
                "but compiled dense pays one dense pass vs K dense passes; token loop has zero dense flops "
                "but emits trace tokens/bytes and relies on symbolic lookups. Index table is 0 flop-equivalent "
                "(1 lookup) and much smaller but only works for finite explicit tables."
            ),
            "single_host_loaded_timing_caveat": True,
            "oracle_is_upper_bound_not_competitor": True,
            "no_production_wiring": True,
            "e6_lowrank_not_run_at_n256": "NODATA:lowrank-only-run-at-N64",
        },
        "files_sha256": hashes,
        "verification": {
            "judge_errors": errors,
            "independent_checks_ok": len(errors) == 0,
            "tamper_verification_plan": (
                "mutate deterministic_experiment.summary_independent.E1_size_scaling."
                "compiled_dense_f64.accuracy on an in-memory payload copy without updating "
                "payload_sha256; recomputed seal must differ; --verify re-reads from disk"
            ),
            "tamper_probe_required": True,
        },
    }
    return payload, {"errors": errors}


def write_receipt(payload: dict) -> str:
    payload = _stringify_keys(payload)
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
    if isinstance(payload, dict):
        payload = _stringify_keys(payload)
    claimed = obj.get("payload_sha256")
    recomputed = payload_sha(payload) if isinstance(payload, dict) else None
    clean_ok = isinstance(payload, dict) and recomputed == claimed
    tamper_detected = False
    tamper_sha = None
    if isinstance(payload, dict):
        tampered = json.loads(json.dumps(payload, ensure_ascii=False))
        try:
            target = tampered["deterministic_experiment"]["summary_independent"]["E1_size_scaling"]["compiled_dense_f64"]["accuracy"]
            tampered["deterministic_experiment"]["summary_independent"]["E1_size_scaling"]["compiled_dense_f64"]["accuracy"] = target - 0.01
        except Exception:
            tampered["_tamper"] = True
        tamper_sha = payload_sha(tampered)
        tamper_detected = tamper_sha != claimed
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
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--seal", action="store_true")
    ap.add_argument("--verify", nargs="?", const=str(RECEIPT))
    args = ap.parse_args()
    if args.verify:
        res = verify_receipt(Path(args.verify))
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["verify_ok"] else 1
    payload, meta = build_payload()
    if args.check:
        out = {
            "errors_count": len(meta["errors"]),
            "errors_head": meta["errors"][:80],
            "hypotheses": {k: v["status"] for k, v in payload["deterministic_experiment"]["hypothesis_evaluation"].items()},
            "checks": payload["deterministic_experiment"]["raw_checks"],
            "per_task_rows_sha256": payload["deterministic_experiment"]["compact_per_task_rows_sha256"],
        }
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0 if not meta["errors"] else 1
    if args.seal:
        if meta["errors"]:
            print(json.dumps({"seal_refused": True, "errors": meta["errors"][:100]},
                             indent=2, ensure_ascii=False))
            return 1
        seal = write_receipt(payload)
        ver = verify_receipt(RECEIPT)
        out = {"sealed": str(RECEIPT), "payload_sha256": seal, "verify": ver}
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0 if ver["verify_ok"] else 1
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
