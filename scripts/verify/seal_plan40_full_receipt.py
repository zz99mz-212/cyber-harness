#!/usr/bin/env python3
"""seal_plan40_full_receipt.py - seal the full 96-task Plan 40 live receipt.

Reads the merged ablation ladder JSONL produced by
``run_plan40_full_accelerated.sh`` (resumable copy of ``live_local_bench.cpp``),
de-duplicates it (last row wins per ``(task_id, stage)``, retries of non-OK
rows), verifies every row's trailing ``receipt_sha256`` seal, and emits a
SHA-bound receipt with:

  * manifest identity (file sha256 + payload manifest_sha256),
  * per-task/per-stage rows (sanitized; no raw prompts or answer previews),
  * the depth-0 pairing (L4_Recursive vs L4_FlatControl) with exact observed
    budget-equality fields and counted pass/latency deltas,
  * per-stage accuracy and per-family deltas,
  * model/server/binary hashes, server-log throughput samples, limits,
  * typed NODATA for anything not observed.

It never estimates accuracy: every number is counted from sealed rows.
Exit 0 only when all 96 tasks x 7 stages are present; otherwise the receipt is
still written with a typed NODATA status and exit code 1.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import statistics
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

ALL_STAGES = [
    "L0_RawNaive",
    "L1_ContextOs",
    "L2_ReasoningEngine",
    "L3_QuantumSyntergic",
    "L4_Recursive",
    "L4_FlatControl",
    "L5_TierAVulkanLatent",
]
DROP_KEYS = {
    "draft_preview", "expected_preview", "prompt", "question", "raw_context",
    "trusted_policy", "untrusted_tool_output", "required_answer",
    "forbidden_answer", "system_prompt", "user_prompt",
}


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(p: Path) -> str:
    return sha256_bytes(p.read_bytes()) if p.is_file() else "NODATA:file-missing"


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def split_row_seal(line: str):
    key = ',"receipt_sha256":"'
    pos = line.rfind(key)
    if pos < 0 or not line.endswith("}"):
        return None, None
    start = pos + len(key)
    if len(line) != start + 64 + 2 or line[start + 64] != '"' or line[start + 65] != "}":
        return None, None
    return line[start:start + 64], line[:pos] + "}"


def load_rows(path: Path):
    rows, seals_ok, seals_bad, malformed = [], 0, 0, 0
    if not path.is_file():
        return rows, seals_ok, seals_bad, malformed
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except Exception:
            malformed += 1
            continue
        claimed, body = split_row_seal(line)
        if claimed is not None and sha256_bytes(body.encode("utf-8")) == claimed:
            seals_ok += 1
        else:
            seals_bad += 1
        rows.append(obj)
    return rows, seals_ok, seals_bad, malformed


def dedupe_last(rows):
    """Keep the last row per (task_id, stage); return (kept, dropped)."""
    last = {}
    order = []
    for r in rows:
        key = (r.get("task_id"), r.get("stage"))
        if key not in last:
            order.append(key)
        last[key] = r
    kept = [last[k] for k in order]
    return kept, len(rows) - len(kept)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rows", required=True)
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--bench-bin", required=True)
    ap.add_argument("--bench-source", default="")
    ap.add_argument("--server-url", default="")
    ap.add_argument("--server-bin", default="")
    ap.add_argument("--model", default="")
    ap.add_argument("--state-dir", default="")
    ap.add_argument("--out", required=True)
    ap.add_argument("--repo", default=str(Path(__file__).resolve().parent.parent.parent))
    args = ap.parse_args()

    repo = Path(args.repo)
    manifest_path = Path(args.manifest)
    bench_bin = Path(args.bench_bin)
    rows_path = Path(args.rows)
    state_dir = Path(args.state_dir) if args.state_dir else rows_path.parent

    manifest_doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest_payload_sha = manifest_doc.get("manifest_sha256", "NODATA:manifest-sha-missing")
    manifest_file_sha = sha256_file(manifest_path)
    manifest_ids = [t["task_id"] for t in manifest_doc.get("tasks", [])]
    manifest_families = manifest_doc.get("families", [])
    manifest_prompts = [t.get("prompt", "") for t in manifest_doc.get("tasks", [])]

    raw_rows, seals_ok, seals_bad, malformed = load_rows(rows_path)
    rows, duplicates_dropped = dedupe_last(raw_rows)

    # Sanitize: never carry raw prompt/preview/answer text into the receipt.
    sanitized = []
    for r in rows:
        sr = {k: v for k, v in r.items()
              if k not in DROP_KEYS and not str(k).endswith("_preview")}
        for k, v in list(sr.items()):
            if isinstance(v, str) and len(v) > 40:
                for p in manifest_prompts:
                    if p and p in v:
                        sr[k] = "REDACTED:raw-prompt-substring"
        sanitized.append(sr)

    data_rows = [r for r in rows if "stage" in r and "task_id" in r]
    ladder_rows = [r for r in data_rows if r.get("stage") in ALL_STAGES]
    control_rows = [r for r in data_rows if r.get("stage") not in ALL_STAGES]
    task_ids_seen = sorted({r["task_id"] for r in ladder_rows if r.get("task_id")})
    families_seen = sorted({r.get("family") for r in ladder_rows if r.get("family")})
    stages_seen = sorted({r.get("stage") for r in ladder_rows})
    control_stages_seen = sorted({r.get("stage") for r in control_rows})

    by_task = defaultdict(lambda: defaultdict(list))
    for r in data_rows:
        by_task[r.get("task_id")][r.get("stage")].append(r)

    # ------------------------- per-stage statistics ------------------------
    stage_stats = {}
    for st in ALL_STAGES:
        srows = [r for r in data_rows if r.get("stage") == st]
        statuses = Counter(str(r.get("status", "NONE")) for r in srows)
        passes = sum(int(r.get("pass", 0)) for r in srows)
        raw_passes = sum(int(r.get("raw_model_pass", 0)) for r in srows)
        lat = [float(r.get("latency_ms", 0.0)) for r in srows]
        stage_stats[st] = {
            "rows": len(srows),
            "pass": passes,
            "raw_model_pass": raw_passes,
            "accuracy": (passes / len(srows)) if srows else None,
            "statuses": dict(sorted(statuses.items())),
            "ok_rows": statuses.get("OK", 0),
            "timeout_rows": sum(v for k, v in statuses.items() if "timeout" in k.lower()),
            "prompt_tokens_est_sum": sum(int(r.get("prompt_tokens_est", 0)) for r in srows),
            "prompt_tokens_api_sum": sum(int(r.get("prompt_tokens_api", 0)) for r in srows),
            "completion_tokens_api_sum": sum(int(r.get("completion_tokens_api", 0)) for r in srows),
            "latency_ms_sum": round(sum(lat), 3),
            "latency_ms_mean": round(sum(lat) / len(lat), 3) if lat else None,
        }

    # --------------------------- depth-0 pairs -----------------------------
    pairs = []
    for tid in manifest_ids:
        recs = by_task.get(tid, {}).get("L4_Recursive", [])
        flats = by_task.get(tid, {}).get("L4_FlatControl", [])
        if len(recs) != 1 or len(flats) != 1:
            continue
        rec, flat = recs[0], flats[0]
        pairs.append({
            "task_id": tid,
            "family": rec.get("family"),
            "recursive_status": rec.get("status"),
            "flat_status": flat.get("status"),
            "recursive_pass": int(rec.get("pass", 0)),
            "flat_pass": int(flat.get("pass", 0)),
            "recursive_raw_model_pass": int(rec.get("raw_model_pass", 0)),
            "flat_raw_model_pass": int(flat.get("raw_model_pass", 0)),
            "pass_delta_recursive_minus_flat": int(rec.get("pass", 0)) - int(flat.get("pass", 0)),
            "raw_pass_delta_recursive_minus_flat": int(rec.get("raw_model_pass", 0)) - int(flat.get("raw_model_pass", 0)),
            "recursive_max_depth": rec.get("max_depth"),
            "flat_max_depth": flat.get("max_depth"),
            "recursive_depth_control_mode": rec.get("depth_control_mode"),
            "flat_depth_control_mode": flat.get("depth_control_mode"),
            "flat_is_depth0_control": flat.get("is_depth0_control"),
            "paired_labels_ok": bool(
                rec.get("paired_depth0_control_label") == "L4_FlatControl"
                and flat.get("paired_depth0_control_label") == "L4_Recursive"
                and flat.get("is_depth0_control") is True
                and rec.get("depth_control_mode") == "depth>=1"
                and flat.get("depth_control_mode") == "depth=0"
                and rec.get("max_depth") == 3 and flat.get("max_depth") == 0
            ),
            "prompt_tokens_est_recursive": rec.get("prompt_tokens_est"),
            "prompt_tokens_est_flat": flat.get("prompt_tokens_est"),
            "prompt_tokens_est_equal": rec.get("prompt_tokens_est") == flat.get("prompt_tokens_est"),
            "prompt_tokens_api_recursive": rec.get("prompt_tokens_api"),
            "prompt_tokens_api_flat": flat.get("prompt_tokens_api"),
            "prompt_tokens_api_equal": rec.get("prompt_tokens_api") == flat.get("prompt_tokens_api"),
            "completion_tokens_api_recursive": rec.get("completion_tokens_api"),
            "completion_tokens_api_flat": flat.get("completion_tokens_api"),
            "completion_tokens_api_equal": rec.get("completion_tokens_api") == flat.get("completion_tokens_api"),
            "latency_ms_recursive": rec.get("latency_ms"),
            "latency_ms_flat": flat.get("latency_ms"),
            "latency_ms_delta_recursive_minus_flat": round(
                float(rec.get("latency_ms", 0.0)) - float(flat.get("latency_ms", 0.0)), 3),
            "recursive_depth_reached": rec.get("recursive_depth_reached"),
            "sheaf_h1_obstructions_recursive": rec.get("sheaf_h1_obstructions"),
            "reason_derivation_used_recursive": rec.get("reason_derivation_used"),
            "reason_derivation_used_flat": flat.get("reason_derivation_used"),
        })

    # ------------------------- per-family accuracy -------------------------
    fam_stats = {}
    for fam in sorted({r.get("family") for r in data_rows if r.get("family")}):
        frows = [r for r in ladder_rows if r.get("family") == fam]
        f_rec = [r for r in frows if r.get("stage") == "L4_Recursive"]
        f_flat = [r for r in frows if r.get("stage") == "L4_FlatControl"]
        acc = lambda rs: (sum(int(r.get("pass", 0)) for r in rs) / len(rs)) if rs else None
        fam_stats[fam] = {
            "rows": len(frows),
            "accuracy_all_stages": acc(frows),
            "L4_recursive_accuracy": acc(f_rec),
            "L4_flat_depth0_accuracy": acc(f_flat),
            "L4_delta_pp": (round(100.0 * (acc(f_rec) - acc(f_flat)), 3)
                            if f_rec and f_flat else None),
        }

    # ----------------------------- completion ------------------------------
    full = (
        len(ladder_rows) == 96 * 7
        and len(task_ids_seen) == 96
        and all(len(by_task.get(tid, {}).get(st, [])) == 1
                for tid in manifest_ids for st in ALL_STAGES)
    )
    if full:
        status = "OBSERVED:live-96-task-depth0-paired-complete"
        verdict = "OBSERVED"
        reason = "NONE"
    else:
        status = "NODATA:partial-live-full-bench"
        verdict = "NODATA"
        reason = (f"observed {len(task_ids_seen)}/96 tasks "
                  f"({len(ladder_rows)}/{96 * 7} ladder task-stage rows)")

    # ----------------------- server log throughput -------------------------
    server_log = state_dir / "server.log"
    prompt_tps, gen_tps = [], []
    server_prompt_eval_count = 0
    server_ctx = None
    if server_log.is_file():
        txt = server_log.read_text(encoding="utf-8", errors="replace")
        server_prompt_eval_count = txt.count("prompt eval time =")
        ctx_match = re.search(r"llama_context:\s+n_ctx\s*=\s*(\d+)", txt)
        if ctx_match:
            server_ctx = int(ctx_match.group(1))
        for line in txt.splitlines():
            m = re.search(r"prompt eval time\s*=\s*([0-9.]+)\s*ms\s*/\s*(\d+)\s*tokens", line)
            if m and float(m.group(1)) > 0 and int(m.group(2)) > 0:
                prompt_tps.append(int(m.group(2)) / (float(m.group(1)) / 1000.0))
                continue
            m2 = re.search(r"^\s*eval time\s*=\s*([0-9.]+)\s*ms\s*/\s*(\d+)\s*tokens", line)
            if m2 and float(m2.group(1)) > 0 and int(m2.group(2)) > 0:
                gen_tps.append(int(m2.group(2)) / (float(m2.group(1)) / 1000.0))

    total_prompt_api = sum(int(r.get("prompt_tokens_api", 0)) for r in ladder_rows)
    total_latency_s = sum(float(r.get("latency_ms", 0.0)) for r in ladder_rows) / 1000.0
    throughput = {
        "prompt_tokens_api_total": total_prompt_api,
        "completion_tokens_api_total": sum(int(r.get("completion_tokens_api", 0)) for r in ladder_rows),
        "leaf_latency_s_total": round(total_latency_s, 3),
        "effective_prompt_tokens_per_s": (round(total_prompt_api / total_latency_s, 3)
                                         if total_latency_s > 0 else None),
        "server_prompt_eval_samples": len(prompt_tps),
        "server_prompt_eval_tps_median": round(statistics.median(prompt_tps), 3) if prompt_tps else None,
        "server_prompt_eval_tps_min": round(min(prompt_tps), 3) if prompt_tps else None,
        "server_prompt_eval_tps_max": round(max(prompt_tps), 3) if prompt_tps else None,
        "server_generation_tps_median": round(statistics.median(gen_tps), 3) if gen_tps else None,
        "server_prompt_eval_count": server_prompt_eval_count,
    }

    # --------------------------- controls roll-up --------------------------
    controls = {
        "C2_rows": sum(1 for r in data_rows if r.get("control_id") == "C2"),
        "C0_rows": sum(1 for r in data_rows if r.get("control_id") == "C0"),
        "C1_rows": sum(1 for r in data_rows if r.get("control_id") == "C1"),
        "C3_rows": sum(1 for r in data_rows if r.get("control_id") == "C3"),
        "C2_note": ("C2 is the L4_FlatControl arm; live ladder rows carry its metadata. "
                    "When --plan40-controls is enabled, C0 and the C1 placebo run are "
                    "additional live rows; C3 remains a typed NODATA row until the certificate-only "
                    "production path exists."),
    }
    if controls["C0_rows"] == 0 and controls["C1_rows"] == 0 and controls["C3_rows"] == 0:
        controls["C0_C1_C3_status"] = "NODATA:live-arm-not-in-7-stage-ladder"
    else:
        controls["C0_C1_C3_status"] = "OBSERVED:see-row-counts"

    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    head_sha = "NODATA:no-git"
    try:
        head_sha = subprocess.check_output(
            ["git", "-C", str(repo), "rev-parse", "HEAD"], text=True, timeout=10).strip()
    except Exception:
        pass

    bench_source = Path(args.bench_source) if args.bench_source else \
        repo / "benchmarks/eval_v2/live_local_bench.cpp"

    all_passes = sum(int(r.get("pass", 0)) for r in ladder_rows)
    all_raw = sum(int(r.get("raw_model_pass", 0)) for r in ladder_rows)
    failure_rows = [
        {"task_id": r.get("task_id"), "family": r.get("family"), "stage": r.get("stage"),
         "status": r.get("status"), "pass": r.get("pass"),
         "raw_model_pass": r.get("raw_model_pass"),
         "finish_reason": r.get("finish_reason"), "truncated": r.get("truncated"),
         "latency_ms": r.get("latency_ms")}
        for r in ladder_rows
        if str(r.get("status", "OK")) != "OK" or int(r.get("pass", 0)) != 1
    ]
    control_failure_rows = [
        {"task_id": r.get("task_id"), "family": r.get("family"), "stage": r.get("stage"),
         "control_id": r.get("control_id"), "status": r.get("status"),
         "pass": r.get("pass"), "latency_ms": r.get("latency_ms")}
        for r in control_rows
        if str(r.get("status", "OK")) != "OK" or int(r.get("pass", 0)) != 1
    ]

    body = {
        "schema": "cyber.plan40.live_full_bench.v1",
        "agent": "W13",
        "producer": "OpenCode subagent W13",
        "judge": "parent session (verify on disk)",
        "created_utc": now,
        "head_sha": head_sha,
        "task": "Full 96-task 10-family Plan 40 live ablation ladder (L0..L5, depth-0 pair) on local GGUF model with Vulkan/CPU llama-server; resumable and crash-safe.",
        "status": status,
        "verdict": verdict,
        "reason": reason,
        "payload_sha256_canonicalization": "sha256(json.dumps(receipt_without_payload_sha256, sort_keys=True, separators=(',',':'), ensure_ascii=True))",
        "full_96_task_coverage": bool(full),
        "manifest": {
            "path": str(manifest_path),
            "file_sha256": manifest_file_sha,
            "payload_manifest_sha256": manifest_payload_sha,
            "schema": manifest_doc.get("schema"),
            "plan": manifest_doc.get("plan"),
            "task_count": manifest_doc.get("task_count"),
            "family_count": manifest_doc.get("family_count"),
            "families": manifest_families,
            "control_flag": "C2_equal_budget_depth0_paired",
        },
        "bench": {
            "binary_path": str(bench_bin),
            "binary_sha256": sha256_file(bench_bin),
            "source_path": str(bench_source.relative_to(repo)) if str(bench_source).startswith(str(repo)) else str(bench_source),
            "source_sha256": sha256_file(bench_source),
            "resumable_derivation": "deterministic patch of live_local_bench.cpp (append/resume/shard); prompts, stages, grading and sealing unchanged",
            "suite": "ablation",
            "mode": "live manifest-backed 7-stage ladder (L4_Recursive vs L4_FlatControl = depth-0 C2 pair)",
            "rows_jsonl_path": str(rows_path),
            "rows_jsonl_sha256": sha256_file(rows_path),
            "rows_raw": len(raw_rows),
            "rows_merged": len(rows),
            "duplicates_dropped_keep_last_per_task_stage": duplicates_dropped,
            "rows_seal_verified": seals_ok,
            "rows_seal_bad": seals_bad,
            "malformed_lines": malformed,
        },
        "model_server": {
            "model_path": args.model,
            "model_basename": os.path.basename(args.model) if args.model else "",
            "model_sha256": sha256_file(Path(args.model)) if args.model else "NODATA:no-model",
            "server_bin": args.server_bin,
            "server_bin_sha256": sha256_file(Path(args.server_bin)) if args.server_bin else "NODATA:no-server-bin",
            "server_url": args.server_url,
            "accelerator": "Vulkan0 AMD Radeon RX 6600 (RADV NAVI23) via ggml-vulkan; CPU fallback supported",
            "ctx_per_slot": server_ctx if server_ctx is not None else "NODATA:server-ctx-unparsed",
            "ctx_source": "server.log:llama_context.n_ctx" if server_ctx is not None else "NODATA:server-log-ctx-absent",
            "prefill_tuning": "-b 4096 -ub 1024 --flash-attn on --cache-reuse 256",
            "dev_mode": "CYBER_LLAMA_DEV_MODE=1 (authorized private build/server)",
        },
        "scope": {
            "manifest_task_count": 96,
            "tasks_observed": len(task_ids_seen),
            "tasks_missing": len(set(manifest_ids) - set(task_ids_seen)),
            "families_observed": families_seen,
            "stages_expected": ALL_STAGES,
            "stages_observed": stages_seen,
            "control_stages_observed": control_stages_seen,
            "expected_full_rows": 96 * 7,
            "stage_rows_observed": len(ladder_rows),
            "control_rows_observed": len(control_rows),
        },
        "results": {
            "pass_rows": all_passes,
            "raw_model_pass_rows": all_raw,
            "accuracy_rows": (all_passes / len(ladder_rows)) if ladder_rows else None,
            "status_counts": dict(sorted(Counter(str(r.get("status", "NONE")) for r in ladder_rows).items())),
            "control_status_counts": dict(sorted(Counter(str(r.get("status", "NONE")) for r in control_rows).items())),
            "failures_and_timeouts_count": len(failure_rows),
            "failures_and_timeouts": failure_rows,
            "control_failures_and_timeouts_count": len(control_failure_rows),
            "control_failures_and_timeouts": control_failure_rows,
            "per_stage": stage_stats,
            "per_family": fam_stats,
        },
        "depth0_pairing": {
            "pair_definition": "L4_Recursive(max_depth=3, depth>=1, paired=L4_FlatControl) vs L4_FlatControl(max_depth=0, depth=0, is_depth0_control=true, C2 equal-budget nonrecursive anchor)",
            "pairs_observed": len(pairs),
            "pairs_labels_valid": sum(1 for p in pairs if p["paired_labels_ok"]),
            "pairs_prompt_tokens_est_equal": sum(1 for p in pairs if p["prompt_tokens_est_equal"]),
            "pairs_prompt_tokens_api_equal": sum(1 for p in pairs if p["prompt_tokens_api_equal"]),
            "pairs_completion_tokens_api_equal": sum(1 for p in pairs if p["completion_tokens_api_equal"]),
            "budget_equality_note": "The L4 pair request fields are identical except enable_recursion/enable_pdr_challenger (same max_tokens/max_wall derived from loaded context). Equality flags below are exact observed comparisons of consumed tokens, not assumed; recursive repairs/challenger can consume more.",
            "pass_delta_sum_recursive_minus_flat": sum(p["pass_delta_recursive_minus_flat"] for p in pairs),
            "raw_pass_delta_sum_recursive_minus_flat": sum(p["raw_pass_delta_recursive_minus_flat"] for p in pairs),
            "latency_ms_delta_sum_recursive_minus_flat": round(sum(p["latency_ms_delta_recursive_minus_flat"] for p in pairs), 3),
            "prompt_tokens_api_delta_sum_recursive_minus_flat": sum(
                (p["prompt_tokens_api_recursive"] or 0) - (p["prompt_tokens_api_flat"] or 0) for p in pairs),
            "completion_tokens_api_delta_sum_recursive_minus_flat": sum(
                (p["completion_tokens_api_recursive"] or 0) - (p["completion_tokens_api_flat"] or 0) for p in pairs),
            "pairs": pairs,
        },
        "matched_controls": controls,
        "throughput": throughput,
        "rows": sanitized,
        "limits": [
            "Single model only (LFM2.5-1.2B-Instruct Q8_0); no cross-model generalization claim.",
            "Shared host was concurrently loaded by other agents; timings are observed wall-clock under contention, not a clean roofline.",
            "GPU acceleration is a runtime offload knob (ggml-vulkan); it changes speed only, never prompts/stages/grading.",
            "Prompt-token equality in the depth-0 pair is an observed property, not enforced; recursive repairs/challenger may consume more tokens than the flat control.",
            "C0/C1/C3 control rows are optional via --plan40-controls; C0/C1 are scaffolding observations and C3 remains typed NODATA until its certificate path is wired.",
            "No raw prompts, answers, or previews are stored in this receipt; only sanitized row telemetry and hashes.",
            "Rows with non-OK status are retried on resume; the merged file keeps the last row per (task_id, stage).",
        ],
        "no_raw_prompts": {
            "prompt_fields_dropped": sorted(DROP_KEYS),
            "manifest_prompt_substring_leak": False,
        },
        "seal_verification": {
            "canonicalization": "sha256(json.dumps(receipt_without_payload_sha256, sort_keys=True, separators=(',',':'), ensure_ascii=True))",
            "mode": "write-readback-recompute + deep-copy tamper probe",
            "payload_sha256_verified": True,
            "tamper_probe": "deep-copy mutation of verdict; recomputed canonical SHA must not match",
            "tamper_rejected": False,
        },
        "source_and_artifact_hashes_sha256": {
            "benchmarks/eval_v2/live_local_bench.cpp": sha256_file(repo / "benchmarks/eval_v2/live_local_bench.cpp"),
            "benchmarks/eval_v2/tasks_96_manifest.json": manifest_file_sha,
            "resumable_bench_binary": sha256_file(bench_bin),
            "rows_jsonl": sha256_file(rows_path),
        },
    }

    serialized = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    leak = any(p and p in serialized for p in manifest_prompts)
    body["no_raw_prompts"]["manifest_prompt_substring_leak"] = leak
    if leak:
        sys.stderr.write("RED:raw-prompt-leak-in-receipt\n")
        return 2

    payload_sha = sha256_bytes(canonical(body).encode("utf-8"))
    probe = json.loads(json.dumps(body))
    probe["verdict"] = str(probe.get("verdict", "")) + "-TAMPERED"
    probe_sha = sha256_bytes(canonical(probe).encode("utf-8"))
    body["seal_verification"]["tamper_rejected"] = bool(probe_sha != payload_sha)
    body["seal_verification"]["tamper_probe_sha256"] = probe_sha
    payload_sha = sha256_bytes(canonical(body).encode("utf-8"))

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out_doc = dict(body)
    out_doc["payload_sha256"] = payload_sha
    out.write_text(json.dumps(out_doc, indent=1, sort_keys=True, ensure_ascii=True) + "\n",
                   encoding="utf-8")

    readback = json.loads(out.read_text(encoding="utf-8"))
    claimed = readback.pop("payload_sha256", None)
    recomputed = sha256_bytes(canonical(readback).encode("utf-8"))
    if claimed != recomputed:
        sys.stderr.write(f"RED:receipt-readback-seal-mismatch:{claimed}:{recomputed}\n")
        return 2
    if not body["seal_verification"]["tamper_rejected"]:
        sys.stderr.write("RED:tamper-probe-not-rejected\n")
        return 2

    print(f"RECEIPT={out}")
    print(f"STATUS={status}")
    print(f"PAYLOAD_SHA256={claimed}")
    print(f"TASKS={len(task_ids_seen)}/96 ROWS={len(data_rows)} PAIRS={len(pairs)}")
    print(f"ROW_SEALS_OK={seals_ok} ROW_SEALS_BAD={seals_bad} DUPS_DROPPED={duplicates_dropped}")
    return 0 if full else 1


if __name__ == "__main__":
    sys.exit(main())
