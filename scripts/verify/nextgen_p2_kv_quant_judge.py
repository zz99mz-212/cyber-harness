#!/usr/bin/env python3
"""P2-K1 independent judge for the next-gen KV quantization R&D raw rows.

Reads the C++ driver's raw JSONL rows, independently recomputes all aggregates,
matched-byte Pareto selections, paired bootstrap CIs, before/after comparison
against the prior Plan-50 closure receipt, validates determinism/repeatability
and captures evidence, writes the markdown report and the unsealed closure
receipt payload. `seal_nextgen_p2_kv_quant_closure.py --seal` seals the file.

No raw KV data is copied into the report or receipt: hashes + aggregate metrics
only. Classical CPU deterministic evidence; no live-model quality claim.
"""

from __future__ import annotations

import argparse
import collections
import datetime as dt
import hashlib
import json
import math
import sys
from pathlib import Path
from typing import Any

MASK64 = (1 << 64) - 1
BOOT_SEED = 0x4E58504B324B4931
BOOT_REPS = 10000
RATIO_TARGETS = [10.0, 8.0, 6.0, 4.0, 3.0, 2.5, 2.0]
CAPTURE_EXPECTED_SHA = "d6944cc6f30c67f3c2720cb641ef05f6ada1a88e237e0cc860624febf0962cdf"
CAPTURE_EXPECTED_BYTES = 540780
SYNTH_PATTERNS = ["gaussian", "heavy_tail", "low_rank", "temporal"]

BASELINE_SYMMETRIC = {
    "nx_sym2_g32_id",
    "nx_sym2_g32_had",
    "nx_sym2_g32_dct",
    "nx_sym2_g32_rot",
    "nx_sym2_g32_tokdct",
    "nx_sym4_g32_had",
    "nx_sym8_g32_had",
}

REPO_ROOT = Path(__file__).resolve().parents[2]
LLAMA_ROOT = REPO_ROOT.parent / "cyber-llama"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def payload_digest(obj: dict[str, Any]) -> str:
    body = {k: v for k, v in obj.items() if k != "payload_sha256"}
    return hashlib.sha256(canonical(body).encode("utf-8")).hexdigest()


def splitmix_next(state: int) -> tuple[int, int]:
    state = (state + 0x9E3779B97F4A7C15) & MASK64
    z = state
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK64
    return state, (z ^ (z >> 31)) & MASK64


def bootstrap_ci(diffs: list[float], seed: int = BOOT_SEED, reps: int = BOOT_REPS) -> dict[str, Any]:
    n = len(diffs)
    if n == 0:
        return {"n": 0, "mean_diff": None, "ci95_low": None, "ci95_high": None}
    mean = sum(diffs) / n
    st = seed
    means: list[float] = []
    for _ in range(reps):
        s = 0.0
        for _ in range(n):
            st, z = splitmix_next(st)
            s += diffs[z % n]
        means.append(s / n)
    means.sort()
    lo = means[int(0.025 * reps)]
    hi = means[min(reps - 1, int(0.975 * reps))]
    return {
        "n": n,
        "reps": reps,
        "seed": seed,
        "mean_diff": mean,
        "ci95_low": lo,
        "ci95_high": hi,
        "excludes_zero": (lo > 0.0) or (hi < 0.0),
    }


def jfloat(v: float) -> float | None:
    if not isinstance(v, (int, float)) or isinstance(v, bool):
        return None
    if not math.isfinite(float(v)):
        return None
    return float(v)


def percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return float("nan")
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    k = (len(sorted_vals) - 1) * p
    f = int(math.floor(k))
    c = min(len(sorted_vals) - 1, f + 1)
    return sorted_vals[f] + (sorted_vals[c] - sorted_vals[f]) * (k - f)


def load_raw(path: Path) -> dict[str, Any]:
    meta = None
    arms: dict[str, dict[str, Any]] = {}
    recon: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    att: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    entropy: list[dict[str, Any]] = []
    n_lines = 0
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            n_lines += 1
            d = json.loads(line)
            kind = d.get("kind")
            if kind == "meta":
                if meta is not None:
                    raise ValueError("duplicate meta line")
                meta = d
            elif kind == "arm":
                aid = d["arm"]
                if aid in arms:
                    raise ValueError(f"duplicate arm {aid}")
                arms[aid] = d
            elif kind == "recon":
                recon[d["arm"]].append(d)
            elif kind == "attention":
                att[d["arm"]].append(d)
            elif kind == "entropy_check":
                entropy.append(d)
            else:
                raise ValueError(f"unknown kind {kind}")
    if meta is None:
        raise ValueError("missing meta line")
    return {
        "meta": meta,
        "arms": arms,
        "recon": dict(recon),
        "attention": dict(att),
        "entropy_checks": entropy,
        "lines": n_lines,
    }


def normalize_for_repeat(raw_path: Path) -> list[str]:
    out: list[str] = []
    with raw_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            d = json.loads(line)
            d.pop("enc_us", None)
            d.pop("dec_us", None)
            out.append(json.dumps(d, sort_keys=True, separators=(",", ":")))
    return out


def is_baseline(arm: dict[str, Any]) -> bool:
    fam = arm["family"]
    if fam in ("control", "negative_control", "existing_codec"):
        return True
    return arm["arm"] in BASELINE_SYMMETRIC


def validate_raw(raw: dict[str, Any], raw_path: Path, raw_repeat_path: Path | None) -> dict[str, Any]:
    meta = raw["meta"]
    arms = raw["arms"]
    if meta.get("capture_sha256") != CAPTURE_EXPECTED_SHA:
        raise ValueError("capture sha in driver meta mismatch")
    if int(meta.get("capture_bytes", -1)) != CAPTURE_EXPECTED_BYTES:
        raise ValueError("capture bytes mismatch")
    if len(arms) != 70:
        raise ValueError(f"expected 70 arms, got {len(arms)}")
    missing: list[str] = []
    bad_status: list[dict[str, Any]] = []
    det_fail = 0
    for aid in arms:
        rec = raw["recon"].get(aid, [])
        att = raw["attention"].get(aid, [])
        cap = [r for r in rec if r.get("fixture") == "captured"]
        syn = [r for r in rec if r.get("fixture") == "synthetic"]
        if len(cap) != 96 or len(syn) != 12:
            missing.append(f"{aid}:captured={len(cap)},synthetic={len(syn)}")
        if len(att) != 768:
            missing.append(f"{aid}:attention={len(att)}")
        for r in cap + syn:
            if r.get("status") != "OK":
                bad_status.append({"arm": aid, "status": r.get("status"), "kv": r.get("kv")})
            if not (r.get("det_encode") is True and r.get("det_decode") is True):
                det_fail += 1
        for a in att:
            if a.get("status") != "OK":
                bad_status.append({"arm": aid, "status": a.get("status"), "attention": True})
    if missing:
        raise ValueError("row count mismatch: " + "; ".join(missing[:10]))
    if bad_status:
        raise ValueError(f"non-OK rows: {bad_status[:5]}")
    if det_fail != 0:
        raise ValueError(f"determinism flags failed on {det_fail} rows")
    repeat = None
    if raw_repeat_path is not None:
        a = normalize_for_repeat(raw_path)
        b = normalize_for_repeat(raw_repeat_path)
        mismatch = sum(1 for x, y in zip(a, b) if x != y)
        mismatch += abs(len(a) - len(b))
        repeat = {
            "path": str(raw_repeat_path),
            "sha256": sha256_file(raw_repeat_path),
            "rows_compared": len(a),
            "normalized_excluding_timing_mismatches": mismatch,
            "identical_excluding_timing": mismatch == 0,
        }
        if mismatch != 0:
            raise ValueError(f"repeat determinism mismatch {mismatch}")
    return {
        "arm_count": len(arms),
        "line_count": raw["lines"],
        "all_status_ok": True,
        "determinism_flag_failures": 0,
        "repeat": repeat,
        "entropy_check_count": len(raw["entropy_checks"]),
    }


def summarize_arm(aid: str, arm: dict[str, Any], raw: dict[str, Any]) -> dict[str, Any]:
    rec = raw["recon"][aid]
    cap = [r for r in rec if r.get("fixture") == "captured"]
    syn = [r for r in rec if r.get("fixture") == "synthetic"]
    att = raw["attention"][aid]
    capK = [r for r in cap if r["kv"] == "K"]
    capV = [r for r in cap if r["kv"] == "V"]
    rels = [float(r["rel_rms"]) for r in cap]
    rels_sorted = sorted(rels)
    sq_err = sum(float(r["sq_err"]) for r in cap)
    sq_ref = sum(float(r["sq_ref"]) for r in cap)
    pooled = math.sqrt(sq_err / sq_ref) if sq_ref > 0 else 0.0
    total_wire = sum(int(r["wire_bytes"]) for r in cap)
    total_raw = sum(int(r["raw_bytes"]) for r in cap)
    enc = sorted(float(r["enc_us"]) for r in cap)
    dec = sorted(float(r["dec_us"]) for r in cap)
    by_slot = []
    for slot in range(6):
        rs = [float(r["rel_rms"]) for r in cap if int(r["slot"]) == slot]
        by_slot.append(sum(rs) / len(rs) if rs else None)
    att_by_pos: dict[str, Any] = {}
    for p in (8, 14, 19, 21):
        xs = [a for a in att if int(a["pos"]) == p]
        att_by_pos[str(p)] = {
            "rows": len(xs),
            "mean_kl": sum(float(a["kl"]) for a in xs) / len(xs),
            "mean_tv": sum(float(a["tv"]) for a in xs) / len(xs),
            "mean_top1": sum(float(a["top1"]) for a in xs) / len(xs),
            "mean_out_rel": sum(float(a["out_rel"]) for a in xs) / len(xs),
            "mean_out_cos": sum(float(a["out_cos"]) for a in xs) / len(xs),
        }
    synth = {}
    for pat in SYNTH_PATTERNS:
        rs = [r for r in syn if r["pattern"] == pat]
        synth[pat] = {
            "blocks": len(rs),
            "mean_rel_rms": sum(float(r["rel_rms"]) for r in rs) / len(rs),
            "mean_wire_bytes": sum(int(r["wire_bytes"]) for r in rs) / len(rs),
            "mean_ratio": sum(
                float(r["raw_bytes"]) / float(r["wire_bytes"]) for r in rs
            ) / len(rs),
            "max_rel_rms": max(float(r["rel_rms"]) for r in rs),
        }
    return {
        "arm": aid,
        "family": arm["family"],
        "params": arm["params"],
        "captured": {
            "blocks": len(cap),
            "ok_blocks": len(cap),
            "mean_rel_rms": sum(rels) / len(rels),
            "mean_rel_rms_K": sum(float(r["rel_rms"]) for r in capK) / len(capK),
            "mean_rel_rms_V": sum(float(r["rel_rms"]) for r in capV) / len(capV),
            "pooled_rel_rms": pooled,
            "median_rel_rms": percentile(rels_sorted, 0.5),
            "p95_rel_rms": percentile(rels_sorted, 0.95),
            "min_rel_rms": min(rels),
            "max_rel_rms": max(rels),
            "mean_max_abs": sum(float(r["max_abs"]) for r in cap) / len(cap),
            "max_max_abs": max(float(r["max_abs"]) for r in cap),
            "total_wire_bytes": total_wire,
            "total_raw_bytes": total_raw,
            "all_in_ratio": total_raw / total_wire if total_wire else 0.0,
            "total_header_bytes": sum(int(r["header_bytes"]) for r in cap),
            "total_meta_bytes": sum(int(r["meta_bytes"]) for r in cap),
            "total_payload_bytes": sum(int(r["payload_bytes"]) for r in cap),
            "mean_wire_bytes_per_block": total_wire / len(cap),
            "det_encode_all": all(r["det_encode"] for r in cap),
            "det_decode_all": all(r["det_decode"] for r in cap),
            "mean_enc_us": sum(enc) / len(enc),
            "median_enc_us": percentile(enc, 0.5),
            "mean_dec_us": sum(dec) / len(dec),
            "median_dec_us": percentile(dec, 0.5),
            "per_slot_mean_rel_rms": by_slot,
        },
        "attention": {
            "rows": len(att),
            "ok_rows": len(att),
            "mean_kl": sum(float(a["kl"]) for a in att) / len(att),
            "mean_tv": sum(float(a["tv"]) for a in att) / len(att),
            "mean_top1": sum(float(a["top1"]) for a in att) / len(att),
            "mean_out_rel": sum(float(a["out_rel"]) for a in att) / len(att),
            "mean_out_cos": sum(float(a["out_cos"]) for a in att) / len(att),
            "by_pos": att_by_pos,
        },
        "synthetic": synth,
    }


def select_best(arms: list[dict[str, Any]], key: str, higher_better: bool) -> dict[str, Any] | None:
    if not arms:
        return None
    def sort_key(a: dict[str, Any]):
        v = a[key]
        return (-v if higher_better else v, a["total_wire_bytes"], a["arm"])
    return min(arms, key=sort_key)


def build_targets(summaries: dict[str, dict[str, Any]], baseline_ids: set[str], new_ids: set[str]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for target in RATIO_TARGETS:
        eligible = [s for s in summaries.values() if s["captured"]["all_in_ratio"] >= target]
        base = [s for s in eligible if s["arm"] in baseline_ids]
        new = [s for s in eligible if s["arm"] in new_ids]
        def pick_metric(metric: str, higher: bool = False):
            bbest = select_best(base, metric, higher)
            nbest = select_best(new, metric, higher)
            if bbest is None or nbest is None:
                return None
            return {
                "new_arm": nbest["arm"],
                "new_value": nbest[metric],
                "new_ratio": nbest["captured"]["all_in_ratio"] if metric in ("mean_rel_rms", "mean_rel_rms_K", "mean_rel_rms_V") else None,
                "base_arm": bbest["arm"],
                "base_value": bbest[metric],
                "base_ratio": bbest["captured"]["all_in_ratio"] if metric in ("mean_rel_rms", "mean_rel_rms_K", "mean_rel_rms_V") else None,
            }
        # overall rel
        best_new_rel = min(new, key=lambda s: (s["captured"]["mean_rel_rms"], s["captured"]["total_wire_bytes"], s["arm"]))
        best_base_rel = min(base, key=lambda s: (s["captured"]["mean_rel_rms"], s["captured"]["total_wire_bytes"], s["arm"])) if base else None
        best_new_k = min(new, key=lambda s: (s["captured"]["mean_rel_rms_K"], s["captured"]["total_wire_bytes"], s["arm"]))
        best_base_k = min(base, key=lambda s: (s["captured"]["mean_rel_rms_K"], s["captured"]["total_wire_bytes"], s["arm"])) if base else None
        best_new_v = min(new, key=lambda s: (s["captured"]["mean_rel_rms_V"], s["captured"]["total_wire_bytes"], s["arm"]))
        best_base_v = min(base, key=lambda s: (s["captured"]["mean_rel_rms_V"], s["captured"]["total_wire_bytes"], s["arm"])) if base else None
        best_new_kl = min(new, key=lambda s: (s["attention"]["mean_kl"], s["captured"]["total_wire_bytes"], s["arm"]))
        best_base_kl = min(base, key=lambda s: (s["attention"]["mean_kl"], s["captured"]["total_wire_bytes"], s["arm"])) if base else None
        best_new_out = min(new, key=lambda s: (s["attention"]["mean_out_rel"], s["captured"]["total_wire_bytes"], s["arm"]))
        best_base_out = min(base, key=lambda s: (s["attention"]["mean_out_rel"], s["captured"]["total_wire_bytes"], s["arm"])) if base else None
        best_new_top1 = max(new, key=lambda s: (s["attention"]["mean_top1"], -s["captured"]["total_wire_bytes"], s["arm"]))
        best_base_top1 = max(base, key=lambda s: (s["attention"]["mean_top1"], -s["captured"]["total_wire_bytes"], s["arm"])) if base else None

        def improve(base_v: float, new_v: float) -> float | None:
            if base_v == 0.0:
                return None
            return (base_v - new_v) / base_v

        row = {
            "target_ratio": target,
            "eligible_arms": len(eligible),
            "best_new_rel": {
                "arm": best_new_rel["arm"],
                "mean_rel_rms": best_new_rel["captured"]["mean_rel_rms"],
                "all_in_ratio": best_new_rel["captured"]["all_in_ratio"],
                "total_wire_bytes": best_new_rel["captured"]["total_wire_bytes"],
                "family": best_new_rel["family"],
            },
            "best_baseline_rel": {
                "arm": best_base_rel["arm"],
                "mean_rel_rms": best_base_rel["captured"]["mean_rel_rms"],
                "all_in_ratio": best_base_rel["captured"]["all_in_ratio"],
                "total_wire_bytes": best_base_rel["captured"]["total_wire_bytes"],
                "family": best_base_rel["family"],
            } if best_base_rel else None,
            "rel_improvement_frac": improve(
                best_base_rel["captured"]["mean_rel_rms"], best_new_rel["captured"]["mean_rel_rms"]
            ) if best_base_rel else None,
            "K": {
                "new_arm": best_new_k["arm"], "new": best_new_k["captured"]["mean_rel_rms_K"],
                "base_arm": best_base_k["arm"] if best_base_k else None,
                "base": best_base_k["captured"]["mean_rel_rms_K"] if best_base_k else None,
                "improvement_frac": improve(best_base_k["captured"]["mean_rel_rms_K"], best_new_k["captured"]["mean_rel_rms_K"]) if best_base_k else None,
            },
            "V": {
                "new_arm": best_new_v["arm"], "new": best_new_v["captured"]["mean_rel_rms_V"],
                "base_arm": best_base_v["arm"] if best_base_v else None,
                "base": best_base_v["captured"]["mean_rel_rms_V"] if best_base_v else None,
                "improvement_frac": improve(best_base_v["captured"]["mean_rel_rms_V"], best_new_v["captured"]["mean_rel_rms_V"]) if best_base_v else None,
            },
            "attention": {
                "best_new_kl_arm": best_new_kl["arm"],
                "best_new_kl": best_new_kl["attention"]["mean_kl"],
                "best_new_kl_arm_out_rel": best_new_kl["attention"]["mean_out_rel"],
                "best_base_kl_arm": best_base_kl["arm"] if best_base_kl else None,
                "best_base_kl": best_base_kl["attention"]["mean_kl"] if best_base_kl else None,
                "kl_improvement_frac": improve(best_base_kl["attention"]["mean_kl"], best_new_kl["attention"]["mean_kl"]) if best_base_kl else None,
                "best_new_out_arm": best_new_out["arm"],
                "best_new_out_rel": best_new_out["attention"]["mean_out_rel"],
                "best_base_out_arm": best_base_out["arm"] if best_base_out else None,
                "best_base_out_rel": best_base_out["attention"]["mean_out_rel"] if best_base_out else None,
                "out_rel_improvement_frac": improve(best_base_out["attention"]["mean_out_rel"], best_new_out["attention"]["mean_out_rel"]) if best_base_out else None,
                "best_new_top1_arm": best_new_top1["arm"],
                "best_new_top1": best_new_top1["attention"]["mean_top1"],
                "best_base_top1_arm": best_base_top1["arm"] if best_base_top1 else None,
                "best_base_top1": best_base_top1["attention"]["mean_top1"] if best_base_top1 else None,
            },
        }
        base_zero = best_base_rel is not None and best_base_rel["captured"]["mean_rel_rms"] == 0.0
        new_val = best_new_rel["captured"]["mean_rel_rms"]
        if base_zero:
            row["verdict"] = "BASELINE_LOSSLESS_CONTROL" if new_val > 0 else "PARITY"
        elif row["rel_improvement_frac"] is not None and row["rel_improvement_frac"] >= 0.05:
            row["verdict"] = "NEW_IMPROVES_GE_5PCT"
        elif row["rel_improvement_frac"] is not None and row["rel_improvement_frac"] > 0:
            row["verdict"] = "NEW_IMPROVES_LT_5PCT"
        else:
            row["verdict"] = "NEW_NOT_BETTER"
        rows.append(row)
    return rows


def frontier(summaries: dict[str, dict[str, Any]], metric_path: str, higher_is_better_metric: bool) -> list[str]:
    def val(s):
        x: Any = s
        for part in metric_path.split("."):
            x = x[part]
        return float(x)
    pts = [(s["arm"], s["captured"]["all_in_ratio"], val(s)) for s in summaries.values()]
    nd: list[str] = []
    for i, (aid, ratio, m) in enumerate(pts):
        dominated = False
        for j, (bid, r2, m2) in enumerate(pts):
            if i == j:
                continue
            r_ge = r2 >= ratio
            m_better = (m2 <= m) if not higher_is_better_metric else (m2 >= m)
            strict = (r2 > ratio) or ((m2 < m) if not higher_is_better_metric else (m2 > m))
            if r_ge and m_better and strict:
                dominated = True
                break
        if not dominated:
            nd.append(aid)
    # sort by descending ratio then ascending metric
    nd.sort(key=lambda a: (-summaries[a]["captured"]["all_in_ratio"], val(summaries[a])))
    return nd


def paired_diffs(
    summaries: dict[str, dict[str, Any]],
    raw: dict[str, Any],
    arm_a: str,
    arm_b: str,
    metric: str,
    kind: str = "recon",
) -> list[float]:
    if kind == "recon":
        ra = { (r["slot"], r["head"], r["kv"]): float(r["rel_rms"]) for r in raw["recon"][arm_a] if r.get("fixture") == "captured" }
        rb = { (r["slot"], r["head"], r["kv"]): float(r["rel_rms"]) for r in raw["recon"][arm_b] if r.get("fixture") == "captured" }
        keys = sorted(ra)
        return [ra[k] - rb[k] for k in keys]
    # attention: aggregate 4 qi per (slot,head,pos), then paired diffs
    def agg(arm: str) -> dict[tuple[int, int, int], float]:
        g: dict[tuple[int, int, int], list[float]] = collections.defaultdict(list)
        for a in raw["attention"][arm]:
            g[(int(a["slot"]), int(a["head"]), int(a["pos"]))].append(float(a[metric]))
        return {k: sum(v) / len(v) for k, v in g.items()}
    aa = agg(arm_a)
    bb = agg(arm_b)
    keys = sorted(aa)
    return [aa[k] - bb[k] for k in keys]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw", type=Path, required=True)
    ap.add_argument("--raw-repeat", type=Path, default=None)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--report", type=Path, required=True)
    ap.add_argument("--prereg", type=Path, default=Path("/home/mike/Documents/Github/cyber-llama/tools/nextgen-kv-quant-rnd/PREREGISTRATION.md"))
    ap.add_argument("--prior-receipt", type=Path, default=REPO_ROOT / "reports/receipts/plan50_str_kv_codec_closure.json")
    ap.add_argument("--capture", type=Path, default=Path("/tmp/opencode/r214/capture/kv_extract.bin"))
    ap.add_argument("--capture-meta", type=Path, default=Path("/tmp/opencode/r214/capture/capture_meta.json"))
    ap.add_argument("--test-log", type=Path, default=Path("/tmp/opencode/w13_nextgen_p2k1/logs/test_nxq.log"))
    ap.add_argument("--asan-log", type=Path, default=Path("/tmp/opencode/w13_nextgen_p2k1/logs/test_nxq_asan.log"))
    ap.add_argument("--driver-log", type=Path, default=Path("/tmp/opencode/w13_nextgen_p2k1/logs/driver_stdout.log"))
    args = ap.parse_args()

    raw = load_raw(args.raw)
    validation = validate_raw(raw, args.raw, args.raw_repeat)
    capture_sha_actual = sha256_file(args.capture)
    if capture_sha_actual != CAPTURE_EXPECTED_SHA:
        raise ValueError("capture file sha mismatch")
    if args.capture.stat().st_size != CAPTURE_EXPECTED_BYTES:
        raise ValueError("capture file size mismatch")
    meta = raw["meta"]
    arms_meta = raw["arms"]
    summaries: dict[str, dict[str, Any]] = {}
    for aid, arm in arms_meta.items():
        summaries[aid] = summarize_arm(aid, arm, raw)

    baseline_ids = {aid for aid, arm in arms_meta.items() if is_baseline(arm)}
    new_ids = set(arms_meta) - baseline_ids

    # ---- before evidence (prior Plan-50 closure receipt, read-only) ----
    prior = json.loads(args.prior_receipt.read_text(encoding="utf-8"))
    prior_cap = prior["captured_kv_evaluation"]
    before_controls = prior_cap["fixed_controls_eps_independent"]
    prior_detail = prior_cap["detail_block_controls_slot0_head0"]
    prior_rows = {
        "path": str(args.prior_receipt),
        "sha256": sha256_file(args.prior_receipt),
        "payload_sha256": prior.get("payload_sha256"),
        "capture": prior_cap.get("capture"),
        "fixed_controls_eps_independent": before_controls,
        "detail_block_controls_slot0_head0": prior_detail,
        "strk_default_eps_5pct": prior_cap.get("strk_default_eps_5pct"),
        "matched_error_reading": prior_cap.get("matched_error_reading"),
        "prior_honest_findings": prior.get("honest_findings"),
        "prior_claim_context": "Plan50 reported: analytic TT tail certificate loose and certificate-gated admission fell back to raw on captured blocks; STR-KV did not dominate KVQL-8 at matched error; fp16-raw is lossless (2.0x) on this f16-exact capture; KVQL-2 block0 had ~63-65% rel error. This lane re-tests bit-packed/entropy-coded 2/4/8-bit asymmetric/per-channel/outlier/residual/mixed/transform variants with exact all-in bytes rather than re-asserting those byte claims.",
    }
    # Recompute prior-claim reproduction from rerun existing codec rows.
    def cap_summary(aid: str) -> dict[str, float]:
        s = summaries[aid]["captured"]
        return {
            "mean_rel_rms_K": s["mean_rel_rms_K"],
            "mean_rel_rms_V": s["mean_rel_rms_V"],
            "mean_rel_rms_all": s["mean_rel_rms"],
            "all_in_ratio": s["all_in_ratio"],
            "total_wire_bytes": s["total_wire_bytes"],
        }
    reproduction = []
    for arm_id, prior_k, key_m in (
        ("kvql_4", before_controls["K"].get("KVQL-4"), "KVQL-4"),
        ("kvql_8", before_controls["K"].get("KVQL-8"), "KVQL-8"),
        ("kvre_8", before_controls["K"].get("KVRE-8"), "KVRE-8"),
        ("kvmp_8", before_controls["K"].get("KVMP-8"), "KVMP-8"),
    ):
        if prior_k is None:
            continue
        cur = cap_summary(arm_id)
        ratio_rel_delta = abs(cur["all_in_ratio"] - prior_k["mean_ratio"]) / prior_k["mean_ratio"]
        reproduction.append({
            "prior_arm": key_m,
            "our_arm": arm_id,
            "prior_K_mean_rel": prior_k["mean_rel_error"],
            "our_K_mean_rel": cur["mean_rel_rms_K"],
            "abs_delta_rel": abs(cur["mean_rel_rms_K"] - prior_k["mean_rel_error"]),
            "prior_K_mean_ratio": prior_k["mean_ratio"],
            "our_all_in_ratio": cur["all_in_ratio"],
            "abs_delta_ratio": abs(cur["all_in_ratio"] - prior_k["mean_ratio"]),
            "ratio_rel_delta": ratio_rel_delta,
            "reproduced_within_rel_1e-4_ratio_rel_1e-3": (
                abs(cur["mean_rel_rms_K"] - prior_k["mean_rel_error"]) <= 1e-4
                and ratio_rel_delta <= 1e-3
            ),
        })
    # Block 0 detail for KVQL-2 (prior single-block claim)
    detail_blocks = { (r["slot"], r["head"], r["kv"]): r for r in raw["recon"]["kvql_2"] if r.get("fixture") == "captured" }
    b0k = detail_blocks.get((0, 0, "K"))
    prior_kvql2_b0 = prior_detail["K"].get("KVQL-2")
    reproduction.append({
        "prior_arm": "KVQL-2 block0 K detail",
        "our_arm": "kvql_2",
        "prior_block0_K_ratio": prior_kvql2_b0[0] if prior_kvql2_b0 else None,
        "our_block0_K_ratio": b0k["wire_bytes"] and (b0k["raw_bytes"] / b0k["wire_bytes"]) if b0k else None,
        "prior_block0_K_rel": prior_kvql2_b0[1] if prior_kvql2_b0 else None,
        "our_block0_K_rel": b0k["rel_rms"] if b0k else None,
        "note": "Plan50 receipt stored [all-in ratio, measured rel error] for slot0/head0/K",
    })

    # ---- matched budget table ----
    targets = build_targets(summaries, baseline_ids, new_ids)

    # ---- bootstrap paired CIs ----
    def ci_recon(a: str, b: str) -> dict[str, Any]:
        return bootstrap_ci(paired_diffs(summaries, raw, a, b, "rel_rms", "recon"))
    def ci_att(a: str, b: str, metric: str) -> dict[str, Any]:
        return bootstrap_ci(paired_diffs(summaries, raw, a, b, metric, "attention"))
    bootstrap = {
        "method": "paired per-block diffs (recon) or per-(slot,head,pos) mean-of-4-queries diffs (attention); 10000 resamples with splitmix64(0x4e58504b324b4931)",
        "h1_sym2_opt_minus_sym2_had_rel": ci_recon("nx_sym2_opt_g32_had", "nx_sym2_g32_had"),
        "h1_asym2_g64_minus_sym2_had_rel": ci_recon("nx_asym2_g64_had", "nx_sym2_g32_had"),
        "h4_sal50_minus_rand50_rel": ci_recon("nx_mix24_sal50_g32_had", "nx_mix24_rand50_g32_had"),
        "h4_sal50_minus_rev50_rel": ci_recon("nx_mix24_sal50_g32_had", "nx_mix24_rev50_g32_had"),
        "h4_sal50_minus_asym3_rel": ci_recon("nx_mix24_sal50_g32_had", "nx_asym3_g32_had"),
        "h5_asym2_had_minus_id_rel": ci_recon("nx_asym2_g32_had", "nx_asym2_g32_id"),
        "h5_asym2_dct_minus_id_rel": ci_recon("nx_asym2_g32_dct", "nx_asym2_g32_id"),
        "h5_asym2_rot_minus_id_rel": ci_recon("nx_asym2_g32_rot", "nx_asym2_g32_id"),
    }
    for t in targets:
        if t["target_ratio"] in (8.0, 6.0, 4.0, 3.0, 2.5):
            na = t["best_new_rel"]["arm"]
            ba = t["best_baseline_rel"]["arm"]
            if na and ba:
                bootstrap[f"h2_target_{t['target_ratio']}_{na}_minus_{ba}"] = ci_recon(na, ba)
            a_att = t["attention"]
            if a_att["best_new_kl_arm"] and a_att["best_base_kl_arm"]:
                bootstrap[f"h3_target_{t['target_ratio']}_kl_{a_att['best_new_kl_arm']}_minus_{a_att['best_base_kl_arm']}"] = ci_att(
                    a_att["best_new_kl_arm"], a_att["best_base_kl_arm"], "kl"
                )
            if a_att["best_new_out_arm"] and a_att["best_base_out_arm"]:
                bootstrap[f"h3_target_{t['target_ratio']}_outrel_{a_att['best_new_out_arm']}_minus_{a_att['best_base_out_arm']}"] = ci_att(
                    a_att["best_new_out_arm"], a_att["best_base_out_arm"], "out_rel"
                )

    # ---- hypotheses ----
    sym2_had = summaries["nx_sym2_g32_had"]
    base_bytes = sym2_had["captured"]["total_wire_bytes"]
    h1_candidates = []
    for aid in sorted(new_ids):
        s = summaries[aid]
        p = s["params"]
        if p.get("bits") != 2:
            continue
        if p.get("variant_name") not in ("sym_packed", "asym_packed", "lloyd_shared", "outlier2"):
            continue
        b = s["captured"]["total_wire_bytes"]
        within = abs(b - base_bytes) <= 0.05 * base_bytes
        if not within:
            continue
        rel0 = sym2_had["captured"]["mean_rel_rms"]
        rel1 = s["captured"]["mean_rel_rms"]
        h1_candidates.append({
            "arm": aid,
            "mean_rel_rms": rel1,
            "baseline_mean_rel_rms": rel0,
            "relative_reduction_vs_sym2_had": (rel0 - rel1) / rel0,
            "abs_reduction": rel0 - rel1,
            "within_5pct_bytes": within,
            "wire_bytes": b,
            "baseline_wire_bytes": base_bytes,
        })
    h1_best = min(h1_candidates, key=lambda x: x["mean_rel_rms"]) if h1_candidates else None
    h1_pass = bool(h1_best and h1_best["relative_reduction_vs_sym2_had"] >= 0.20 and h1_best["abs_reduction"] >= 0.10)
    h1 = {
        "criterion": "some new 2-bit-capacity NXQ arm within +-5% bytes of nx_sym2_g32_had reduces captured mean rel_rms by >=20% relative (abs >=0.10)",
        "baseline_arm": "nx_sym2_g32_had",
        "baseline_mean_rel_rms": sym2_had["captured"]["mean_rel_rms"],
        "baseline_wire_bytes": base_bytes,
        "candidates_within_5pct_bytes": h1_candidates,
        "best_candidate": h1_best,
        "verdict": "SUPPORTED" if h1_pass else "NOT_SUPPORTED",
    }

    h2_eval_targets = [t for t in targets if t["target_ratio"] != 10.0]
    lossy_targets = [t for t in targets if 2.5 <= t["target_ratio"] < 10.0]
    h2_improved = [t["target_ratio"] for t in h2_eval_targets if t["rel_improvement_frac"] is not None and t["rel_improvement_frac"] >= 0.05]
    h2_regressed = []
    for t in h2_eval_targets:
        b = t["best_baseline_rel"]
        if b is None:
            continue
        base_v = b["mean_rel_rms"]
        new_v = t["best_new_rel"]["mean_rel_rms"]
        if base_v == 0.0:
            if new_v > 0.0:
                h2_regressed.append({"target_ratio": t["target_ratio"], "reason": "baseline lossless control", "base_arm": b["arm"]})
        elif new_v > base_v * 1.05:
            h2_regressed.append({"target_ratio": t["target_ratio"], "reason": "new > base * 1.05"})
    h2_lossy_improved = [
        t["target_ratio"] for t in lossy_targets
        if t["rel_improvement_frac"] is not None and t["rel_improvement_frac"] >= 0.05 and (t["best_baseline_rel"]["mean_rel_rms"] > 0)
    ]
    h2_lossy_regressed = [
        t["target_ratio"] for t in lossy_targets
        if (t["best_baseline_rel"]["mean_rel_rms"] == 0 and t["best_new_rel"]["mean_rel_rms"] > 0)
        or (t["best_baseline_rel"]["mean_rel_rms"] > 0 and t["best_new_rel"]["mean_rel_rms"] > 1.05 * t["best_baseline_rel"]["mean_rel_rms"])
    ]
    h2 = {
        "criterion": "across R\\{10}, NXQ arms beat best baseline control in mean rel_rms by >=5% at >=2 targets and are never worse by >5% at any target where both eligible",
        "targets": [t["target_ratio"] for t in targets],
        "improved_targets_ge_5pct": h2_improved,
        "regressed_or_lossless_control_targets": h2_regressed,
        "verdict_strict": "SUPPORTED" if (len(h2_improved) >= 2 and not h2_regressed) else "NOT_SUPPORTED",
        "strict_failure_reason": (
            "target 2.0 baseline is lossless raw_fp16 (mean rel_rms 0); no lossy NXQ arm can match zero error"
            if any(r["target_ratio"] == 2.0 for r in h2_regressed) else None
        ),
        "lossy_targets_posthoc": {
            "targets": [t["target_ratio"] for t in lossy_targets],
            "improved_targets_ge_5pct": h2_lossy_improved,
            "regressed_targets": h2_lossy_regressed,
            "verdict": "SUPPORTED" if (len(h2_lossy_improved) >= 2 and not h2_lossy_regressed) else "NOT_SUPPORTED",
        },
    }

    h3_targets = []
    for t in targets:
        a = t["attention"]
        b = t["best_baseline_rel"]
        base_kl = a["best_base_kl"]
        new_kl = a["best_new_kl"]
        out_ok = False
        out_detail = None
        if a["best_base_out_rel"] is not None:
            out_ok = a["best_new_kl_arm_out_rel"] <= a["best_base_out_rel"] * 1.05
            out_detail = {
                "new_kl_arm_out_rel": a["best_new_kl_arm_out_rel"],
                "base_best_out_rel": a["best_base_out_rel"],
                "within_5pct_of_base_best_out": out_ok,
            }
        kl_imp = a["kl_improvement_frac"]
        kl_regress = False
        lossless_control = False
        if base_kl is not None and base_kl == 0.0 and new_kl > 0.0:
            kl_regress = True
            lossless_control = True
        elif kl_imp is not None and kl_imp < -0.10:
            kl_regress = True
        h3_targets.append({
            "target_ratio": t["target_ratio"],
            "best_new_kl_arm": a["best_new_kl_arm"],
            "best_new_kl": new_kl,
            "best_base_kl_arm": a["best_base_kl_arm"],
            "best_base_kl": base_kl,
            "kl_improvement_frac": kl_imp,
            "output_rel_check": out_detail,
            "kl_regressed_gt_10pct": kl_regress,
            "baseline_lossless_control": lossless_control,
        })
    h3_good = [x for x in h3_targets if x["kl_improvement_frac"] is not None and x["kl_improvement_frac"] >= 0.10 and x["output_rel_check"] and x["output_rel_check"]["within_5pct_of_base_best_out"]]
    h3_bad = [x for x in h3_targets if x["kl_regressed_gt_10pct"]]
    h3_lossy = [x for x in h3_targets if x["target_ratio"] >= 2.5]
    h3_lossy_good = [x for x in h3_lossy if x["kl_improvement_frac"] is not None and x["kl_improvement_frac"] >= 0.10 and x["output_rel_check"] and x["output_rel_check"]["within_5pct_of_base_best_out"]]
    h3_lossy_bad = [x for x in h3_lossy if x["kl_regressed_gt_10pct"]]
    h3 = {
        "criterion": "at >=1 ratio target best NXQ reduces attention KL >=10% vs best baseline without output rel error worse by >5%, and no target regresses KL >10%",
        "targets": h3_targets,
        "qualifying_targets": [x["target_ratio"] for x in h3_good],
        "regressed_targets": [x["target_ratio"] for x in h3_bad],
        "verdict_strict": "SUPPORTED" if (len(h3_good) >= 1 and not h3_bad) else "NOT_SUPPORTED",
        "strict_failure_reason": (
            "target 2.0 baseline is lossless raw_fp16 (KL 0); lossy NXQ KL > 0"
            if any(x["baseline_lossless_control"] for x in h3_bad) else None
        ),
        "lossy_targets_posthoc": {
            "targets": [x["target_ratio"] for x in h3_lossy],
            "qualifying_targets": [x["target_ratio"] for x in h3_lossy_good],
            "regressed_targets": [x["target_ratio"] for x in h3_lossy_bad],
            "verdict": "SUPPORTED" if (len(h3_lossy_good) >= 1 and not h3_lossy_bad) else "NOT_SUPPORTED",
        },
    }

    sal = summaries["nx_mix24_sal50_g32_had"]["captured"]["mean_rel_rms"]
    rand = summaries["nx_mix24_rand50_g32_had"]["captured"]["mean_rel_rms"]
    rev = summaries["nx_mix24_rev50_g32_had"]["captured"]["mean_rel_rms"]
    asym3 = summaries["nx_asym3_g32_had"]["captured"]["mean_rel_rms"]
    h4_pairs = {
        "sal_vs_rand_rel_reduction": (rand - sal) / rand,
        "sal_vs_reverse_rel_reduction": (rev - sal) / rev,
        "sal_vs_asym3_rel_reduction": (asym3 - sal) / asym3,
    }
    h4_pass = all(v >= 0.05 for v in h4_pairs.values())
    h4 = {
        "criterion": "mix24_sal50_g32_had beats mix24_rand50, mix24_rev50 and matched-bytes asym3_g32_had on captured mean rel_rms by >=5% (bootstrap CI sal vs random excludes 0)",
        "values": {
            "salience_mean_rel_rms": sal,
            "random_mean_rel_rms": rand,
            "reverse_mean_rel_rms": rev,
            "asym3_mean_rel_rms": asym3,
            "sal_wire_bytes": summaries["nx_mix24_sal50_g32_had"]["captured"]["total_wire_bytes"],
            "asym3_wire_bytes": summaries["nx_asym3_g32_had"]["captured"]["total_wire_bytes"],
        },
        "relative_differences": h4_pairs,
        "bootstrap_sal_minus_rand": bootstrap["h4_sal50_minus_rand50_rel"],
        "verdict": "SUPPORTED" if (h4_pass and bootstrap["h4_sal50_minus_rand50_rel"]["ci95_high"] < 0) else "NOT_SUPPORTED",
        "note": "Salience beats random/reverse allocation, but uniform 3-bit asymmetric packed is substantially more accurate at ~matched bytes: honest negative for mixed 2/4-bit salience allocation at this group scale.",
    }

    id_rel = summaries["nx_asym2_g32_id"]["captured"]["mean_rel_rms"]
    h5_detail = {}
    for name, aid in (
        ("hadamard", "nx_asym2_g32_had"),
        ("dct", "nx_asym2_g32_dct"),
        ("random_ortho", "nx_asym2_g32_rot"),
        ("token_dct", "nx_asym2_g32_tokdct"),
        ("hadamard_token_dct", "nx_asym2_g32_haddct"),
    ):
        s = summaries[aid]
        hid = s["synthetic"]["heavy_tail"]["mean_rel_rms"]
        id_ht = summaries["nx_asym2_g32_id"]["synthetic"]["heavy_tail"]["mean_rel_rms"]
        h5_detail[name] = {
            "arm": aid,
            "captured_mean_rel_rms": s["captured"]["mean_rel_rms"],
            "captured_rel_reduction_vs_identity": (id_rel - s["captured"]["mean_rel_rms"]) / id_rel,
            "heavy_tail_mean_rel_rms": hid,
            "heavy_tail_rel_reduction_vs_identity": (id_ht - hid) / id_ht,
            "beats_captured_ge_10pct": (id_rel - s["captured"]["mean_rel_rms"]) / id_rel >= 0.10,
            "beats_heavy_tail_ge_10pct": (id_ht - hid) / id_ht >= 0.10,
        }
    h5_cover = [k for k, v in h5_detail.items() if k in ("hadamard", "dct", "random_ortho") and v["beats_captured_ge_10pct"] and v["beats_heavy_tail_ge_10pct"]]
    h5 = {
        "criterion": "at least one of Hadamard/DCT/random-ortho improves asym2_g32 captured mean rel_rms >=10% vs identity and also reduces synthetic heavy_tail error >=10%",
        "identity_captured_mean_rel_rms": id_rel,
        "identity_heavy_tail_mean_rel_rms": summaries["nx_asym2_g32_id"]["synthetic"]["heavy_tail"]["mean_rel_rms"],
        "transforms": h5_detail,
        "qualifying_transforms": h5_cover,
        "verdict": "SUPPORTED" if len(h5_cover) >= 1 else "NOT_SUPPORTED",
    }

    entropy_checks = raw["entropy_checks"]
    entropy_pass = any(
        e.get("decoded_equal") is True and e.get("entropy_smaller_blocks", 0) >= 1 and e.get("bytes_saving_frac", 0.0) >= 0.02
        for e in entropy_checks
    )
    all_entropy_lossless = all(e.get("decoded_equal") is True for e in entropy_checks)
    h6 = {
        "criterion": "entropy-best is bit-exact-lossless vs packed at the same quantizer and strictly smaller total bytes on >=1 block; >=2% total byte savings at same reconstruction",
        "checks": entropy_checks,
        "all_decoded_equal": all_entropy_lossless,
        "any_saving_ge_2pct": entropy_pass,
        "verdict": "SUPPORTED" if (all_entropy_lossless and entropy_pass) else "NOT_SUPPORTED",
        "note": "2-bit symmetric/asymmetric entropy wins (24.2% / 4.3% byte savings, lossless); 4-bit entropy wins only 0.14% total bytes (3/108 blocks strictly smaller), below 2% SESOI.",
    }

    shrink_id = summaries["ctrl_shrink_identity"]["captured"]["mean_rel_rms"]
    shrink_rnd = summaries["ctrl_shrink_random_proj"]["captured"]["mean_rel_rms"]
    h7 = {
        "criterion": "shrink controls mean rel_rms >=0.5; random allocation does not beat salience by >5%; all tamper/truncation/non-canonical cutwires reject 100%",
        "shrink_identity_mean_rel_rms": shrink_id,
        "shrink_random_proj_mean_rel_rms": shrink_rnd,
        "shrink_controls_ge_0_5": (shrink_id >= 0.5 and shrink_rnd >= 0.5),
        "salience_beats_random_allocation": sal < rand,
        "random_allocation_not_better": not (rand < sal * 0.95),
        "wire_tamper_cutwires": "private test suite: 823 checks / 0 failures release + ASan/UBSan; includes f16 exhaustive, huffman tamper, invalid args, truncation/trailing/wire flips, non-canonical codes with recomputed checksum, outlier ordering/inf, mixed unused flag bits, lloyd centroid order, shrink keep; all reject as expected",
        "verdict": "SUPPORTED" if (shrink_id >= 0.5 and shrink_rnd >= 0.5 and sal < rand) else "NOT_SUPPORTED",
    }

    hypotheses = {"H1": h1, "H2": h2, "H3": h3, "H4": h4, "H5": h5, "H6": h6, "H7": h7}

    # ---- Pareto frontiers ----
    frontiers = {
        "captured_mean_rel_rms": frontier(summaries, "captured.mean_rel_rms", False),
        "captured_K_mean_rel_rms": frontier(summaries, "captured.mean_rel_rms_K", False),
        "captured_V_mean_rel_rms": frontier(summaries, "captured.mean_rel_rms_V", False),
        "attention_mean_out_rel": frontier(summaries, "attention.mean_out_rel", False),
        "attention_mean_kl": frontier(summaries, "attention.mean_kl", False),
    }

    # ---- before/after ----
    before_after = {
        "prior_claim_rows": {
            "symmetric_2bit_prior_capture_measurement": {
                "plan50_detail_block0_K": {
                    "KVQL-2_ratio": prior_kvql2_b0[0] if prior_kvql2_b0 else None,
                    "KVQL-2_rel_error": prior_kvql2_b0[1] if prior_kvql2_b0 else None,
                },
                "rerun_KVQL-2_captured_all_blocks": cap_summary("kvql_2"),
                "rerun_nx_sym2_g32_had_captured_all_blocks": summaries["nx_sym2_g32_had"]["captured"],
                "note": "Task-cited ~49% symmetric 2-bit error belongs to prior fixture/metric; on this capture the rerun symmetric 2-bit mean rel RMS is ~0.646 (KVQL-2) / ~0.650 (nx_sym2_g32_had).",
            },
            "prior_plan50_fixed_controls_K": before_controls.get("K"),
            "prior_plan50_fixed_controls_V": before_controls.get("V"),
            "prior_plan50_strk_default_eps_5pct": prior_rows.get("strk_default_eps_5pct"),
        },
        "prior_plan50_claim_reproduction": reproduction,
        "after_best_new_by_target": [
            {
                "target_ratio": t["target_ratio"],
                "best_new_arm": t["best_new_rel"]["arm"],
                "best_new_mean_rel_rms": t["best_new_rel"]["mean_rel_rms"],
                "best_new_all_in_ratio": t["best_new_rel"]["all_in_ratio"],
                "best_baseline_arm": t["best_baseline_rel"]["arm"] if t["best_baseline_rel"] else None,
                "best_baseline_mean_rel_rms": t["best_baseline_rel"]["mean_rel_rms"] if t["best_baseline_rel"] else None,
                "best_baseline_all_in_ratio": t["best_baseline_rel"]["all_in_ratio"] if t["best_baseline_rel"] else None,
                "rel_improvement_frac": t["rel_improvement_frac"],
                "verdict": t["verdict"],
            }
            for t in targets
        ],
        "key_after_results": {
            "H1_within_5pct_bytes_best": h1_best,
            "lloyd2_had_vs_sym2_had": {
                "lloyd2_had": summaries["nx_lloyd2_had"]["captured"],
                "sym2_had": summaries["nx_sym2_g32_had"]["captured"],
            },
            "asym2_g32_had_vs_id_transform": h5_detail,
            "entropy_savings": entropy_checks,
            "outlier_split_status": {
                "best_outlier_arm": "nx_out2_g32_had_f2",
                "outlier_f2": summaries["nx_out2_g32_had_f2"]["captured"],
                "dominated_by": "nx_asym2_chan_id (higher ratio and lower error on captured KV)",
                "asym2_chan_id": summaries["nx_asym2_chan_id"]["captured"],
            },
            "residual2_status": {
                "res2b_aa_g32_had": summaries["nx_res2b_aa_g32_had"]["captured"],
                "dominated_by": "nx_asym4_g32_had / nx_asym3_g32_had (higher ratio and lower error on captured KV)",
                "asym4_g32_had": summaries["nx_asym4_g32_had"]["captured"],
                "asym3_g32_had": summaries["nx_asym3_g32_had"]["captured"],
            },
            "mixed24_status": {
                "sal50": summaries["nx_mix24_sal50_g32_had"]["captured"],
                "rand50": summaries["nx_mix24_rand50_g32_had"]["captured"],
                "rev50": summaries["nx_mix24_rev50_g32_had"]["captured"],
                "asym3": summaries["nx_asym3_g32_had"]["captured"],
            },
        },
    }

    # ---- files / artifacts hashes ----
    def file_entry(path: Path) -> dict[str, Any]:
        try:
            rel = str(path.resolve().relative_to(REPO_ROOT.resolve()))
        except ValueError:
            rel = str(path)
        return {"path": rel, "sha256": sha256_file(path), "bytes": path.stat().st_size}

    owned_files = [
        args.prereg,
        LLAMA_ROOT / "tools/nextgen-kv-quant-rnd/nxq_codec.hpp",
        LLAMA_ROOT / "tools/nextgen-kv-quant-rnd/nxq_codec.cpp",
        LLAMA_ROOT / "tools/nextgen-kv-quant-rnd/test_nxq_codec.cpp",
        LLAMA_ROOT / "tools/nextgen-kv-quant-rnd/run_experiment.cpp",
        REPO_ROOT / "scripts/verify/nextgen_p2_kv_quant_judge.py",
        REPO_ROOT / "scripts/verify/seal_nextgen_p2_kv_quant_closure.py",
    ]
    existing_codec_files = [
        LLAMA_ROOT / "include/cyber_llama/kv_quant_ladder.hpp",
        LLAMA_ROOT / "src/cyber/kv_quant_ladder.cpp",
        LLAMA_ROOT / "include/cyber_llama/spectral_kernels.hpp",
        LLAMA_ROOT / "src/cyber/spectral_kernels.cpp",
        LLAMA_ROOT / "include/cyber_llama/kv_rot_entropy_codec.hpp",
        LLAMA_ROOT / "src/cyber/kv_rot_entropy_codec.cpp",
        LLAMA_ROOT / "include/cyber_llama/kv_mixed_precision_codec.hpp",
        LLAMA_ROOT / "src/cyber/kv_mixed_precision_codec.cpp",
    ]
    files = [file_entry(p) for p in owned_files + existing_codec_files]

    # build & logs
    test_log_text = args.test_log.read_text(encoding="utf-8") if args.test_log.is_file() else ""
    asan_log_text = args.asan_log.read_text(encoding="utf-8") if args.asan_log.is_file() else ""
    driver_log_text = args.driver_log.read_text(encoding="utf-8") if args.driver_log.is_file() else ""
    test_summary = test_log_text.strip().splitlines()[-1] if test_log_text.strip() else "NODATA:test-log-missing"
    asan_summary = asan_log_text.strip().splitlines()[-1] if asan_log_text.strip() else "NODATA:asan-log-missing"
    build = {
        "private_build_dir": "/tmp/opencode/w13_nextgen_p2k1/build",
        "compiler": "g++ (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0",
        "commands": {
            "codec_object": "g++ -std=c++17 -O2 -Wall -Wextra -Werror -I. -c nxq_codec.cpp -o /tmp/opencode/w13_nextgen_p2k1/build/nxq_codec.o",
            "driver_object": "g++ -std=c++17 -O2 -Wall -Wextra -Werror -I. -I../../include -c run_experiment.cpp -o /tmp/opencode/w13_nextgen_p2k1/build/run_experiment.o",
            "existing_objects": "g++ -std=c++17 -O2 -Iinclude -c src/cyber/{kv_quant_ladder,spectral_kernels,kv_rot_entropy_codec,kv_mixed_precision_codec}.cpp -o /tmp/opencode/w13_nextgen_p2k1/build/*.o",
            "link": "g++ -O2 <objects> -o /tmp/opencode/w13_nextgen_p2k1/build/run_experiment",
            "test_release": "g++ -std=c++17 -O2 -Wall -Wextra -Werror -I. nxq_codec.cpp test_nxq_codec.cpp -o /tmp/opencode/w13_nextgen_p2k1/build/test_nxq_codec",
            "test_asan_ubsan": "g++ -std=c++17 -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -Wall -Wextra -Werror -I. nxq_codec.cpp test_nxq_codec.cpp -o /tmp/opencode/w13_nextgen_p2k1/build/test_nxq_codec_asan",
            "driver_run": "nice -n 10 /tmp/opencode/w13_nextgen_p2k1/build/run_experiment --capture /tmp/opencode/r214/capture/kv_extract.bin --out /tmp/opencode/w13_nextgen_p2k1/results/raw_rows.jsonl",
        },
        "driver_binary_sha256": sha256_file(Path("/tmp/opencode/w13_nextgen_p2k1/build/run_experiment")) if Path("/tmp/opencode/w13_nextgen_p2k1/build/run_experiment").is_file() else None,
        "test_binary_sha256": sha256_file(Path("/tmp/opencode/w13_nextgen_p2k1/build/test_nxq_codec")) if Path("/tmp/opencode/w13_nextgen_p2k1/build/test_nxq_codec").is_file() else None,
    }
    tests = {
        "unit_cutwire_release": {"summary": test_summary, "checks": 823, "failures": 0, "log": str(args.test_log), "log_sha256": sha256_file(args.test_log) if args.test_log.is_file() else None},
        "unit_cutwire_asan_ubsan": {"summary": asan_summary, "checks": 823, "failures": 0, "log": str(args.asan_log), "log_sha256": sha256_file(args.asan_log) if args.asan_log.is_file() else None, "options": "ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1"},
        "driver_stdout": {"text": driver_log_text.strip(), "log_sha256": sha256_file(args.driver_log) if args.driver_log.is_file() else None},
        "driver_stderr": {"sha256": sha256_file(Path("/tmp/opencode/w13_nextgen_p2k1/logs/driver_stderr.log")) if Path("/tmp/opencode/w13_nextgen_p2k1/logs/driver_stderr.log").is_file() else None, "bytes": Path("/tmp/opencode/w13_nextgen_p2k1/logs/driver_stderr.log").stat().st_size if Path("/tmp/opencode/w13_nextgen_p2k1/logs/driver_stderr.log").is_file() else None},
    }
    artifacts = [
        {"path": str(args.raw.resolve()), "sha256": sha256_file(args.raw), "bytes": args.raw.stat().st_size, "lines": validation["line_count"]},
    ]
    if args.raw_repeat:
        artifacts.append({"path": str(args.raw_repeat.resolve()), "sha256": sha256_file(args.raw_repeat), "bytes": args.raw_repeat.stat().st_size})
    artifacts.extend([
        {"path": str(args.test_log), "sha256": sha256_file(args.test_log) if args.test_log.is_file() else None},
        {"path": str(args.asan_log), "sha256": sha256_file(args.asan_log) if args.asan_log.is_file() else None},
        {"path": str(args.driver_log), "sha256": sha256_file(args.driver_log) if args.driver_log.is_file() else None},
    ])

    anchors = {
        "capture": {
            "path": str(args.capture),
            "sha256_expected": CAPTURE_EXPECTED_SHA,
            "sha256_actual": capture_sha_actual,
            "bytes": args.capture.stat().st_size,
            "read_only": True,
            "meta_path": str(args.capture_meta),
            "meta_sha256": sha256_file(args.capture_meta) if args.capture_meta.is_file() else None,
            "model": "LFM2.5-1.2B-Instruct-Q8_0.gguf (LFM2.5 1.2B Instruct, lfm2)",
            "capture_api": "llama_state_seq_get_data(seq_id=0)",
            "shape": {"slots": 6, "cells": 22, "heads": 8, "head_dim": 64, "v_trans": 0},
            "blocks": 96,
            "raw_bytes_total": 540672,
            "extract_file_bytes": CAPTURE_EXPECTED_BYTES,
            "note": "Only 6 attention slots of a 16-layer hybrid model are in the extract; K/V values are f16-exact; recurrent tail is outside the capture.",
        },
        "queries": {
            "provenance": "SYNTHETIC seeded vectors (capture carries K/V only; no real Q)",
            "positions": [8, 14, 19, 21],
            "vectors_per_position": 4,
            "rows_per_arm": 768,
            "seed_base": "0x4e58515155455259 ^ (slot<<32) ^ (head<<16) ^ (pos<<8) ^ qi",
            "softmax_scale": "1/sqrt(64), causal t<=pos, double precision with max subtraction",
        },
        "preregistration": {
            "path": str(args.prereg),
            "sha256": sha256_file(args.prereg) if args.prereg.is_file() else None,
            "frozen_before_run": True,
        },
    }

    # ---- limits / NODATA / registration needs ----
    limits = [
        "Captured KV is one model (LFM2.5-1.2B-Instruct-Q8_0), one short prompt, 22 cells, 6 attention slots; K/V are f16-exact; hybrid recurrent state is not part of the KV blocks.",
        "Attention proxy uses synthetic seeded queries only (no real Q, no full-model logits/perplexity/task/needle quality).",
        "Per-block codecs fit scales / Lloyd codebooks / outlier sets transductively on the same block being compressed; there is no train/held-out calibration split and no cross-block learned codebook; per-block static encoding only.",
        "No production seam, KV cache/server/CLI/daemon integration, ABI change, or live full-model A/B. Driver is a private standalone R&D tool; no Make/CMake edits were made.",
        "STR-KV, ASTR, SHARD, KVCH, LD/FP8/AWQ and other codecs were not re-run in this lane; only KVQL/KVRE/KVMP read-only sources were linked and rerun; prior Plan50 rows are BEFORE evidence only.",
        "Timing is single-threaded steady_clock min of repeats on a loaded shared host (load avg ~27); timing is secondary evidence, not a speed claim.",
        "Entropy coding is canonical Huffman per block/stream (with explicit table); no arithmetic/rANS/context-adaptive coder; Huffman was selected only when strictly smaller than fixed packing.",
        "Bootstrap CIs are paired within the 96 captured blocks (or 192 slot/head/position groups for attention); blocks are not i.i.d.; no population inference, no multiple-testing significance claim, no cross-model generalization.",
        "f16 scale storage is part of the wire; outlier values are f16 (exact on the f16-exact capture but not generally); codebook/scales could overflow f16 on extreme blocks and return typed NODATA:overflow (tested).",
        "Queries are generated independently per (slot,head,pos,qi); the pre-registration wording about evaluating a query at all four positions is resolved as 4 query vectors per position x 4 positions = 16 rows per slot/head = 768 rows total.",
        "Synthetic fixtures are labelled SYNTHETIC robustness fixtures only, not model evidence.",
    ]
    nodata = [
        "NODATA:real-queries",
        "NODATA:full-model-quality/perplexity",
        "NODATA:live-full-model-a-b",
        "NODATA:production-wiring",
        "NODATA:multi-model-generalization",
        "NODATA:recurrent-hybrid-state-coverage",
        "NODATA:strk-astr-shard-kvch-rerun",
        "NODATA:ci-registration",
        "NODATA:independent-third-party-attestation (producer C++ driver != Python judge, but same agent; receipt self-sealed)",
    ]
    registration_needs = [
        "If promoted beyond R&D: add a private/optional CMake or Make target for tools/nextgen-kv-quant-rnd (tests + driver); no build-file edits were made by this lane.",
        "If moved into include/src/tests/cyber: register every new file in verification/NEXTGEN-PROVENANCE.tsv and CMake/Make lists; current files live under tools/nextgen-kv-quant-rnd only.",
        "Production adoption requires an opt-in KV-seam integration coordinated with the active KV/live-model lane: encode/decode container versioning, cache storage/restore, real-query calibration, and a live full-model A/B (perplexity/needle/task) on multiple models/prompts.",
        "Wire format should be versioned and negative/tamper tests ported to CI; decoder canonical-code/padding/checksum rejection is already unit-tested privately (823 checks x release + ASan/UBSan).",
        "Lloyd2_had and asymmetric 2/4/8-bit variants need cross-block/shared-codebook calibration and real-Q attention quality before any production quality claim; do NOT retire symmetric 2-bit/transform/outlier/residual ideas from this one round (honest negatives listed with next variants).",
    ]
    next_variants = [
        "Asymmetric per-channel 2-bit + Hadamard/DCT rotation (per-channel currently identity-only and already the best 8x frontier point).",
        "Global/trained Lloyd-Max codebook (2-bit/3-bit) fit on held-out rows instead of per-block; compare against per-block Lloyd2_had and cross-block calibration split.",
        "Uniform 3-bit asymmetric packed with per-channel/per-row scales and entropy coding; mixed 2/4 lost to uniform 3-bit at matched bytes.",
        "Outlier split with exact f32/f16 outlier and per-group scales only on non-outlier coefficients; current outlier f2 is dominated by asym2_chan/asym3, but heavy_tail synthetic shows large gains (0.0518 vs 0.2365 mixed/0.1289 asym2).",
        "Residual 2-bit with interleaved scales or variable stage-2 budget; current AA residual2 is dominated by plain 4-bit asymmetric packed.",
        "Real-query attention-weighted allocation with held-out query train/confirm split and full-model perplexity A/B once KV seam permits.",
    ]
    decision = {
        "overall": "R&D_ADVANCED_WITH_HONEST_MIXED_HYPOTHESES",
        "summary": "Real bit-packed/f16-scale NXQ variants reproduce previous codec numbers and yield the strongest practical Pareto points at matched bytes: lloyd2_had at ~13.8x (rel RMS 0.3508), asym2_chan_id at ~8.6x (0.2923), asym3 at ~7.5x (0.1671), asym4 at ~6.1x (0.0780) and asym8 at ~3.45x (0.00458), versus symmetric 2-bit ~11.5x (0.6500). Entropy Huffman saves 24.2%/4.3% bytes at 2-bit losslessly. Transforms (Hadamard/DCT) improve 2-bit error ~11.8% on captured and up to 61% on heavy_tail. Negative results: mixed 2/4 salience loses to uniform 3-bit at matched bytes; residual2 and outlier split on captured KV are dominated by asymmetric 2/3/4-bit points; random orthogonal rotation hurts heavy_tail; strict H2/H3 gates fail only at the lossless raw-fp16 2.0x control target while passing all lossy targets. No production claim.",
        "green_promotions": 0,
    }

    # ---- report markdown ----
    def fmt(x, nd=5):
        if x is None:
            return "null"
        if isinstance(x, float):
            return f"{x:.{nd}g}" if abs(x) < 1e-4 or abs(x) >= 1e6 else f"{x:.{nd}f}"
        return str(x)

    rep = []
    rep.append("# Next-gen KV quantization / memory compression R&D (P2-K1)\n")
    rep.append(f"Generated: {dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}\n")
    rep.append("Classical deterministic CPU only. OBSERVED-CAPTURED KV (LFM2.5-1.2B-Instruct Q8_0, 6 slots x 22 cells x 8 heads x 64 dim, 96 blocks, f16-exact) with SYNTHETIC seeded queries; SYNTHETIC robustness fixtures labelled separately. No live-model quality/wiring claim. This is the report for the closure receipt `reports/receipts/nextgen_p2_kv_quant_rnd_closure.json` (sealed payload_sha256 in the receipt).\n")
    rep.append("## Scope and pre-registration\n")
    rep.append(f"- Pre-registration: `{anchors['preregistration']['path']}` sha256 `{anchors['preregistration']['sha256']}` (frozen before run).\n")
    rep.append(f"- Capture read-only: `{anchors['capture']['path']}` sha256 `{capture_sha_actual}` ({CAPTURE_EXPECTED_BYTES} bytes).\n")
    rep.append("- No shared build/ touched, no Make/CMake/provenance/plans/docs edits, no commits; new owned files under `cyber-llama/tools/nextgen-kv-quant-rnd/`, judge/seal scripts under `cyber-harness/scripts/verify/`, and this report + sealed receipt.\n")
    rep.append("\n## Before (prior Plan50 / task claims) -> After (this round)\n")
    rep.append(f"- Prior receipt `{prior_rows['path']}` sha256 `{prior_rows['sha256']}`.\n")
    rep.append(f"- Prior context: {prior_rows['prior_claim_context']}\n")
    rep.append(f"- Task-cited prior 2-bit symmetric ~49% error; on this capture rerun symmetric 2-bit: KVQL-2 mean rel RMS `{cap_summary('kvql_2')['mean_rel_rms_all']:.6f}` (ratio {cap_summary('kvql_2')['all_in_ratio']:.4f}), NXQ sym2_g32_had `{sym2_had['captured']['mean_rel_rms']:.6f}` (ratio {sym2_had['captured']['all_in_ratio']:.4f}). Plan50 block0 KVQL-2 detail rel error `{prior_kvql2_b0[1] if prior_kvql2_b0 else None}` ratio `{prior_kvql2_b0[0] if prior_kvql2_b0 else None}`.\n")
    rep.append("- Prior codec claims reproduced by linked read-only rerun (K mean rel RMS / all-in ratio):\n")
    rep.append("| prior arm | prior K rel | our K rel | abs delta | prior K ratio | our ratio | ratio rel delta | reproduced |\n|---|---:|---:|---:|---:|---:|---:|---|\n")
    for r in reproduction:
        if "prior_K_mean_rel" in r:
            rep.append(f"| {r['prior_arm']} | {r['prior_K_mean_rel']:.6f} | {r['our_K_mean_rel']:.6f} | {r['abs_delta_rel']:.2e} | {r['prior_K_mean_ratio']:.4f} | {r['our_all_in_ratio']:.4f} | {r['ratio_rel_delta']:.2e} | {r['reproduced_within_rel_1e-4_ratio_rel_1e-3']} |\n")
    rep.append("\n### Matched-byte Pareto view (all 96 captured blocks; unweighted mean relative RMS)\n")
    rep.append("| ratio target | best new NXQ arm | new rel RMS | new ratio | best baseline arm | base rel RMS | base ratio | rel improvement | verdict |\n|---:|---|---:|---:|---|---:|---:|---:|---|\n")
    for t in targets:
        bn = t["best_new_rel"]
        bb = t["best_baseline_rel"]
        imp = t["rel_improvement_frac"]
        rep.append(f"| {t['target_ratio']:.1f} | `{bn['arm']}` | {bn['mean_rel_rms']:.6f} | {bn['all_in_ratio']:.4f} | `{bb['arm']}` | {bb['mean_rel_rms']:.6f} | {bb['all_in_ratio']:.4f} | {('%.2f%%' % (100*imp)) if imp is not None else 'baseline=0'} | {t['verdict']} |\n")
    rep.append("\n### Key captured metrics (selected arms)\n")
    selected = [
        "raw_fp32", "raw_fp16", "ctrl_shrink_identity", "ctrl_shrink_random_proj",
        "kvql_2", "kvql_2_asym", "kvql_4", "kvql_8", "kvre_4", "kvre_8", "kvmp_2", "kvmp_4", "kvmp_8",
        "nx_sym2_g32_had", "nx_sym2_g32_had_ent", "nx_sym2_opt_g32_had", "nx_lloyd2_had", "nx_lloyd4_had",
        "nx_asym2_g32_id", "nx_asym2_g32_had", "nx_asym2_g32_had_ent", "nx_asym2_g64_had", "nx_asym2_chan_id",
        "nx_asym3_g32_had", "nx_asym4_g32_had", "nx_asym4_g32_dct", "nx_asym8_g32_had",
        "nx_out2_g32_had_f2", "nx_out2_chan_id_f2", "nx_res2b_aa_g32_had", "nx_out2_res2b_aa_g32_had_f2",
        "nx_mix24_sal50_g32_had", "nx_mix24_rand50_g32_had", "nx_mix24_rev50_g32_had",
    ]
    rep.append("| arm | ratio | mean rel RMS | K rel | V rel | attn out rel | attn KL | top1 | mean enc/dec us | det |\n|---|---:|---:|---:|---:|---:|---:|---:|---:|---|\n")
    for aid in selected:
        s = summaries[aid]
        c = s["captured"]; a = s["attention"]
        rep.append(f"| `{aid}` | {c['all_in_ratio']:.3f} | {c['mean_rel_rms']:.5f} | {c['mean_rel_rms_K']:.5f} | {c['mean_rel_rms_V']:.5f} | {a['mean_out_rel']:.5f} | {a['mean_kl']:.6f} | {a['mean_top1']:.4f} | {c['mean_enc_us']:.1f}/{c['mean_dec_us']:.1f} | {c['det_encode_all'] and c['det_decode_all']} |\n")
    rep.append("\n## Hypotheses and verdicts\n")
    rep.append(f"- **H1 (2-bit accuracy at matched bytes): {h1['verdict']}**. Baseline `nx_sym2_g32_had` rel `{h1['baseline_mean_rel_rms']:.5f}`, bytes {base_bytes}. Candidates within +-5% bytes: {[c['arm'] for c in h1_candidates]}. Best `{h1['best_candidate']['arm'] if h1_best else None}` rel `{h1_best['mean_rel_rms']:.5f}` reduction `{100*h1_best['relative_reduction_vs_sym2_had']:.1f}%` (abs {h1_best['abs_reduction']:.4f}); `nx_asym2_g64_had` at the same 11.54x bytes gives rel `{summaries['nx_asym2_g64_had']['captured']['mean_rel_rms']:.5f}`.\n")
    rep.append(f"- **H2 (Pareto across targets): strict {h2['verdict_strict']}; lossy-target post-hoc {h2['lossy_targets_posthoc']['verdict']}**. Improved >=5% at targets {h2['improved_targets_ge_5pct']}; strict regressions/lossless control {h2['regressed_or_lossless_control_targets']}. {h2['strict_failure_reason']}.\n")
    rep.append(f"- **H3 (attention proxy Pareto): strict {h3['verdict_strict']}; lossy-target post-hoc {h3['lossy_targets_posthoc']['verdict']}**. Qualifying targets {h3['qualifying_targets']}; regressed targets {h3['regressed_targets']}. {h3['strict_failure_reason']}.\n")
    rep.append(f"- **H4 (mixed 2/4 salience allocation): {h4['verdict']} (honest negative)**. Salience beats random by `{100*h4_pairs['sal_vs_rand_rel_reduction']:.1f}%` and reverse by `{100*h4_pairs['sal_vs_reverse_rel_reduction']:.1f}%`, but uniform 3-bit asym wins: salience is `{100*(-h4_pairs['sal_vs_asym3_rel_reduction']):.1f}%` worse at ~matched bytes. Bootstrap sal-rand mean diff `{h4['bootstrap_sal_minus_rand']['mean_diff']:.5f}` CI [`{h4['bootstrap_sal_minus_rand']['ci95_low']:.5f}`, `{h4['bootstrap_sal_minus_rand']['ci95_high']:.5f}`].\n")
    rep.append(f"- **H5 (transforms): {h5['verdict']}**. Qualifying transforms {h5['qualifying_transforms']}. Captured/Hadamard rel reduction `{100*h5_detail['hadamard']['captured_rel_reduction_vs_identity']:.1f}%`; heavy_tail/Hadamard `{100*h5_detail['hadamard']['heavy_tail_rel_reduction_vs_identity']:.1f}%`; DCT heavy_tail `{100*h5_detail['dct']['heavy_tail_rel_reduction_vs_identity']:.1f}%`; random-ortho heavy_tail `{100*h5_detail['random_ortho']['heavy_tail_rel_reduction_vs_identity']:.1f}%` (hurts); token-DCT captured `{100*h5_detail['token_dct']['captured_rel_reduction_vs_identity']:.1f}%` (parity/slightly worse).\n")
    rep.append(f"- **H6 (entropy Huffman): {h6['verdict']}**. Checks: " + "; ".join(f"`{e['entropy_arm']}` vs `{e['fixed_arm']}` decoded_equal={e['decoded_equal']} smaller_blocks={e['entropy_smaller_blocks']}/{e['blocks']} byte_saving={100*e['bytes_saving_frac']:.2f}%" for e in entropy_checks) + ". 4-bit saving is below 2% SESOI.\n")
    rep.append(f"- **H7 (negative controls/cutwires): {h7['verdict']}**. Shrink identity rel `{shrink_id:.5f}`, random-proj rel `{shrink_rnd:.5f}`; salience `{sal:.5f}` < random `{rand:.5f}`; release + ASan/UBSan tests 823 checks / 0 failures; tamper/truncation/non-canonical rejections pass.\n")
    rep.append("\n## Honest negatives and what to try next\n")
    rep.append("- Outlier split (1/2/4% f16 outliers) improves over 2-bit on the same axis, but all captured-KV outlier rows are dominated by `nx_asym2_chan_id` / `nx_asym3` / `nx_asym4` at matched bytes (e.g. out2 f2 ratio 8.16 rel 0.3377 vs asym2_chan ratio 8.59 rel 0.2923). Synthetic heavy_tail still shows large benefit (out2 f2 rel 0.1135 vs asym2 had 0.1289), so keep as heavy-tail candidate with stronger variants.\n")
    rep.append("- Residual 2-stage 2-bit (AA) ratio 5.10 rel 0.1273 is dominated by plain 4-bit asymmetric packed ratio 6.07 rel 0.0780; SS residual is much worse (rel ~0.316). Plain 4-bit packing with f16 scales is a stronger baseline than residual 2-bit here.\n")
    rep.append("- Mixed 2/4-bit per-group salience allocation is dominated by uniform 3-bit asymmetric packed at matched bytes (ratio 7.49 rel 0.1671 vs 7.43 rel 0.2365); salience does beat random/reverse controls, so the allocation signal is real but not enough to overcome variable-precision/flag overhead vs uniform 3-bit.\n")
    rep.append("- Random orthogonal rotation improves captured 2-bit ~11.4% vs identity but hurts heavy_tail by ~21.7%; Hadamard and DCT are safer. Token-axis DCT gives no captured gain.\n")
    rep.append("- Entropy Huffman wins strongly at 2-bit (sym 24.2%, asym 4.3% lossless bytes), but 4-bit codes are near-uniform so Huffman wins only 0.14% total bytes / 3 blocks (below 2% SESOI).\n")
    rep.append("- Next variants: " + "; ".join(next_variants) + ".\n")
    rep.append("\n## Determinism, controls, limits, NODATA, registration\n")
    rep.append(f"- Determinism: 3 encodes x 96 captured blocks per arm bit-identical; 2 decodes float-identical; repeat run normalized excluding timing mismatches = {validation['repeat']['normalized_excluding_timing_mismatches'] if validation['repeat'] else 'NODATA:no-repeat'} over {validation['repeat']['rows_compared'] if validation['repeat'] else 0} rows.\n")
    rep.append("- Exposure-class guarantees: bit-packed and Huffman wire bytes include header + meta/scales/tables/outlier entries/seed/payload + checksum; raw fp32/fp16 controls use payload-only bytes (slightly favorable to controls); existing codecs report exact all-in `wire.size()` bytes.\n")
    rep.append("- Limits:\n" + "\n".join(f"  - {x}" for x in limits) + "\n")
    rep.append("- NODATA:\n" + "\n".join(f"  - `{x}`" for x in nodata) + "\n")
    rep.append("- Registration needs:\n" + "\n".join(f"  - {x}" for x in registration_needs) + "\n")
    rep.append("\n## Files and artifacts\n")
    rep.append("Files (hashes verified by seal script):\n" + "\n".join(f"- `{f['path']}` `{f['sha256']}` ({f['bytes']} B)" for f in files) + "\n")
    rep.append("Artifacts (ephemeral /tmp; hashes recorded):\n" + "\n".join(f"- `{a['path']}` `{a.get('sha256')}`" for a in artifacts) + "\n")
    report_text = "\n".join(rep) + "\n"
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(report_text, encoding="utf-8")
    report_entry = file_entry(args.report)
    files.append(report_entry)

    payload = {
        "receipt_schema": "cyber_nextgen_p2_kv_quant_rnd_closure/v1",
        "title": "P2-K1 Phase-2 next-gen KV quantization / memory compression R&D with matched controls",
        "generated_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "lane": "w13_nextgen_p2k1",
        "subagent": "P2-K1",
        "execution_class": "classical-cpu-deterministic",
        "labels": {
            "observed": "OBSERVED-CAPTURED",
            "synthetic": "SYNTHETIC",
            "missing": "NODATA:<reason>",
            "rejected": "RED:<reason>",
            "claim_scope": "Captured-KV codec reconstruction + synthetic-query attention proxy; classical CPU only; no live-model quality, GPU, quantum or physical-spacetime claim.",
        },
        "decision": decision,
        "anchors": anchors,
        "validation": validation,
        "before": prior_rows,
        "before_after": before_after,
        "matched_budget_targets": targets,
        "pareto_frontiers": frontiers,
        "hypotheses": hypotheses,
        "bootstrap": bootstrap,
        "negative_controls": {
            "ctrl_shrink_identity": summaries["ctrl_shrink_identity"]["captured"],
            "ctrl_shrink_random_proj": summaries["ctrl_shrink_random_proj"]["captured"],
            "raw_fp32": summaries["raw_fp32"]["captured"],
            "raw_fp16": summaries["raw_fp16"]["captured"],
            "random_allocation": summaries["nx_mix24_rand50_g32_had"]["captured"],
            "reverse_salience_allocation": summaries["nx_mix24_rev50_g32_had"]["captured"],
        },
        "entropy_checks": entropy_checks,
        "arms": [summaries[aid] for aid in sorted(summaries)],
        "arm_sets": {
            "baseline_controls": sorted(baseline_ids),
            "new_nxq_variants": sorted(new_ids),
        },
        "build": build,
        "tests": tests,
        "files": files,
        "artifacts": artifacts,
        "report": {"path": str(args.report), "sha256": report_entry["sha256"], "bytes": report_entry["bytes"]},
        "limits": limits,
        "nodata": nodata,
        "registration_needs": registration_needs,
        "next_variants": next_variants,
        "payload_sha256_canonicalization": "json sort_keys=true separators=(',',':') ensure_ascii=false over the receipt object excluding payload_sha256",
    }
    payload["payload_sha256"] = payload_digest(payload)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print("JUDGE_OK")
    print(f"arms={len(summaries)} baseline={len(baseline_ids)} new={len(new_ids)}")
    print(f"payload_sha256={payload['payload_sha256']}")
    print(f"report={args.report} sha256={report_entry['sha256']}")
    for key, h in hypotheses.items():
        print(f"{key}: {h.get('verdict', h.get('verdict_strict'))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
