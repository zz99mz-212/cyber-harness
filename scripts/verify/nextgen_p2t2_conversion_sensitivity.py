#!/usr/bin/env python3
"""P2-T2 P2-T1 conversion-assumption sensitivity analysis (read-only on P2-T1 raw).

Recomputes scratchpad-vs-compiled crossover ratios and equal-compute envelope
winners from P2-T1 confirm L=128 rows over an explicit grid of conversion
assumptions (byte->flop ratio, token->flop anchor, tool-call->flop anchor).
Does not edit P2-T1 raw/receipt; outputs a JSON sensitivity artifact.
"""
from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path

RAW = Path("/tmp/opencode/w13_nextgen_p2t1/data/deterministic_raw.json")
OUT = Path("/tmp/opencode/w13_nextgen_p2t2/data/conversion_sensitivity.json")
FAMS = ["multi_hop", "arithmetic", "retrieval", "planning",
        "stateful_perm", "stateful_stack", "ambiguity"]
BYTE_RATIOS = [0.0, 0.0625, 0.25, 1.0, 4.0]
TOKEN_ANCHORS = [250.0, 500.0, 1000.0, 2000.0, 4000.0, 8000.0, 16000.0]
CALL_ANCHORS = [0.0, 64.0, 256.0, 1024.0]
COMPUTE_BUDGETS = [20000.0, 100000.0]


def summarize(rows):
    acc = defaultdict(lambda: [0, 0])
    sums = defaultdict(lambda: defaultdict(float))
    for r in rows:
        k = (r["family"], r["arm"])
        acc[k][1] += 1
        acc[k][0] += 1 if r.get("correct") else 0
        for f in ("dense_flops", "compile_flops", "dense_bytes", "compile_bytes",
                  "cache_bytes", "tool_bytes", "trace_bytes", "tool_calls",
                  "token_units"):
            sums[k][f] += float(r.get(f, 0) or 0)
    out = {}
    for (fam, arm), (c, n) in acc.items():
        if n == 0:
            continue
        out.setdefault(fam, {})[arm] = {
            "n": n, "accuracy": c / n,
            "mean_dense_flops": sums[(fam, arm)]["dense_flops"] / n,
            "mean_compile_flops": sums[(fam, arm)]["compile_flops"] / n,
            "mean_dense_bytes": sums[(fam, arm)]["dense_bytes"] / n,
            "mean_compile_bytes": sums[(fam, arm)]["compile_bytes"] / n,
            "mean_cache_bytes": sums[(fam, arm)]["cache_bytes"] / n,
            "mean_tool_bytes": sums[(fam, arm)]["tool_bytes"] / n,
            "mean_trace_bytes": sums[(fam, arm)]["trace_bytes"] / n,
            "mean_tool_calls": sums[(fam, arm)]["tool_calls"] / n,
            "mean_token_units": sums[(fam, arm)]["token_units"] / n,
        }
    return out


def base_cost_time(s, byte_ratio):
    return (s["mean_dense_flops"] + s["mean_compile_flops"] +
            byte_ratio * (s["mean_dense_bytes"] + s["mean_compile_bytes"] +
                          s["mean_cache_bytes"] + s["mean_tool_bytes"] +
                          s["mean_trace_bytes"]))


def total_cost(s, byte_ratio, token_anchor, call_anchor):
    return (base_cost_time(s, byte_ratio) +
            token_anchor * s["mean_token_units"] +
            call_anchor * s["mean_tool_calls"])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw", default=str(RAW))
    ap.add_argument("--out", default=str(OUT))
    args = ap.parse_args()
    d = json.loads(Path(args.raw).read_text())
    rows = [r for r in d["rows"] if r.get("split") == "confirm" and r.get("budget") == 128 and not r.get("__sentinel__")]
    summary = summarize(rows)
    crossovers = {}
    for fam in FAMS:
        if fam not in summary or "scratchpad" not in summary[fam] or "compiled_operator" not in summary[fam]:
            continue
        sp = summary[fam]["scratchpad"]
        cp = summary[fam]["compiled_operator"]
        denom = sp["mean_token_units"] - cp["mean_token_units"]
        vals = {}
        for br in BYTE_RATIOS:
            bs = base_cost_time(sp, br)
            bc = base_cost_time(cp, br)
            rstar = (bc - bs) / denom if denom > 0 else None
            vals[str(br)] = {"scratchpad_base_flops": bs,
                             "compiled_base_flops": bc,
                             "r_star_flop_units_per_token": rstar}
        rs = [v["r_star_flop_units_per_token"] for v in vals.values()
              if v["r_star_flop_units_per_token"] is not None]
        crossovers[fam] = {
            "scratchpad_mean_tokens": sp["mean_token_units"],
            "compiled_mean_tokens": cp["mean_token_units"],
            "by_byte_flop_ratio": vals,
            "r_star_min": min(rs) if rs else None,
            "r_star_max": max(rs) if rs else None,
        }
    # Equal-compute envelope sensitivity over assumption grid
    fams_present = [f for f in FAMS if f in summary]
    grid_winners = {}
    total_combos = 0
    for budget in COMPUTE_BUDGETS:
        bkey = str(int(budget))
        grid_winners[bkey] = {}
        for br in BYTE_RATIOS:
            for ta in TOKEN_ANCHORS:
                for ca in CALL_ANCHORS:
                    total_combos += 1
                    ckey = f"byte={br}|tok={ta}|call={ca}"
                    row = {}
                    for fam in fams_present:
                        best = None
                        for arm, s in summary[fam].items():
                            if arm == "oracle":
                                continue  # reference only, never competitor
                            cost = total_cost(s, br, ta, ca)
                            if cost <= budget:
                                cand = (s["accuracy"], -cost, arm)
                                if best is None or cand > best:
                                    best = cand
                        win = best[2] if best else "NONE_ELIGIBLE"
                        row[fam] = {"winner_arm": win,
                                    "winner_accuracy": best[0] if best else None}
                    grid_winners[bkey][ckey] = row
    # Per-budget stability fractions
    stability = {}
    for budget in COMPUTE_BUDGETS:
        bkey = str(int(budget))
        stability[bkey] = {}
        for fam in fams_present:
            counts = defaultdict(int)
            for ckey, row in grid_winners[bkey].items():
                counts[row[fam]["winner_arm"]] += 1
            n = len(grid_winners[bkey])
            stability[bkey][fam] = {
                "combos": n,
                "winner_counts": dict(sorted(counts.items())),
                "winner_fractions": {k: v / n for k, v in sorted(counts.items())},
                "stable_single_winner": len(counts) == 1,
            }
    out = {
        "schema": "cyber-llama.p2t2.conversion_sensitivity.v1",
        "source_raw": str(Path(args.raw)),
        "source_rows": len(rows),
        "grid": {
            "byte_flop_ratios": BYTE_RATIOS,
            "token_anchor_flops_per_token": TOKEN_ANCHORS,
            "tool_call_anchor_flops": CALL_ANCHORS,
            "compute_budgets": COMPUTE_BUDGETS,
            "total_combos": total_combos,
        },
        "crossover_by_family": crossovers,
        "equal_compute_envelope": {
            "winners_by_combo": grid_winners,
            "stability_by_budget": stability,
        },
        "notes": [
            "Read-only analysis of P2-T1 confirm L=128 rows; oracle excluded as competitor.",
            "Crossover r* depends only on byte->flop ratio; token/call anchors affect equal-compute envelopes.",
            "P2-T2 real-code/workspace task families (repo_lookup, repo_value_chain, schema_form) are separate in w13_nextgen_p2t2 deterministic raw.",
        ],
    }
    Path(args.out).write_text(json.dumps(out, indent=1, sort_keys=True), encoding="utf-8")
    print(f"wrote {args.out} rows={len(rows)} fams={len(fams_present)} combos={total_combos}")
    for fam in fams_present:
        c = crossovers.get(fam)
        if c:
            print(f"  {fam}: r* [{c['r_star_min']:.1f}, {c['r_star_max']:.1f}]")
        for bkey in [str(int(b)) for b in COMPUTE_BUDGETS]:
            st = stability[bkey][fam]
            top = max(st["winner_fractions"].items(), key=lambda kv: kv[1])
            print(f"    B={bkey}: top={top[0]} {top[1]:.2f} stable={st['stable_single_winner']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
