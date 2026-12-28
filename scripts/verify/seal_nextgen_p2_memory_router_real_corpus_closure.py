#!/usr/bin/env python3
"""Seal the P2-MR1 real-corpus memory-router closure receipt from the
driver/live/validation payloads. Writes reports/receipts/
nextgen_p2_memory_router_real_corpus_closure.json (new file only)."""
import copy
import datetime
import hashlib
import json
import os

CC = "/home/mike/Documents/Github/cyber-llama"
CH = "/home/mike/Documents/Github/cyber-harness"
SCRATCH = "/tmp/opencode/w13_nextgen_p2mr1"
DATA = os.path.join(SCRATCH, "data")
DATA_REP = os.path.join(SCRATCH, "data_repeat")
RES = os.path.join(SCRATCH, "results")
RECEIPT = os.path.join(CH, "reports/receipts/nextgen_p2_memory_router_real_corpus_closure.json")
PREREG = os.path.join(CC, "tools/p2mr1-memory-router-real-corpus/PREREGISTRATION.md")
VERIFIER = os.path.join(CH, "scripts/verify/verify_nextgen_p2_memory_router_real_corpus_closure.py")
SEALER = os.path.join(CH, "scripts/verify/seal_nextgen_p2_memory_router_real_corpus_closure.py")


def sha_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def load_json(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def file_entry(role, path, note=""):
    e = {"role": role, "path": path, "sha256": sha_file(path), "bytes": os.path.getsize(path)}
    if note:
        e["note"] = note
    return e


def arm_map(fam_block):
    return {a["arm"]: a for a in fam_block["arms"]}


def find_fam(payload, name):
    for f in payload["per_family"]:
        if f["name"] == name:
            return f
    raise KeyError(name)


def find_paired(items, name):
    for it in items:
        if it.get("name") == name:
            return it
    return None


confirm = load_json(os.path.join(RES, "p2mr1_confirm.json"))
dev = load_json(os.path.join(RES, "p2mr1_dev.json"))
manifest = load_json(os.path.join(DATA, "manifest.json"))
validation = load_json(os.path.join(RES, "fixture_validation.json"))
live_path = os.path.join(RES, "live_scored.json")
live = load_json(live_path) if os.path.exists(live_path) else None
if live is None:
    live = {
        "schema": "p2mr1.live_model_eval.scored.v1",
        "status": "NODATA:live-model-not-run",
        "rows": [], "summary_by_arm": {},
        "reason": "bounded local LFM2.5 evaluation not run before seal; see progress/logs",
    }

dev_summary = copy.deepcopy(dev)
for k in ("per_query_rows", "queries", "live_prompts_manifest"):
    dev_summary.pop(k, None)
dev_summary["omitted_from_receipt"] = ["per_query_rows", "queries", "live_prompts_manifest"]

# ---------- hypothesis evaluation (frozen prereg thresholds) ----------
comb = confirm["combined"]
ans = {a["arm"]: a for a in comb["answerable"]}
abst = {a["arm"]: a for a in comb["abstain"]}
full_ans = ans["M-MHR-Full"]
controls = ["C-SelectorDirect", "C-TopK", "C-Random", "C-Recency", "C-HeadTrunc", "C-Uniform", "C-NoMemory"]
best_ctl = max(controls, key=lambda c: ans[c]["success_rate"])
holm = {h["control"]: h for h in confirm["paired"]["holm_primary_answerable_success"]}
min_holm = min(holm.values(), key=lambda h: h["holm_adjusted_p"])
h1_delta = full_ans["success_rate"] - ans[best_ctl]["success_rate"]
h1_ok = (h1_delta >= 0.15 and min_holm["holm_adjusted_p"] < 0.05 and
         full_ans["success_rate"] > ans["C-NoMemory"]["success_rate"])
fam_stats = {}
for name in ["R1_2hop_include", "R2_3hop_include", "R3_ambiguous_include",
             "R4_nochain_include", "R5_stale_update", "R6_commit_2hop"]:
    fm = arm_map(find_fam(confirm, name))
    fam_stats[name] = {
        a: {"success": fm[a]["success"], "abstain": fm[a]["abstain"],
            "false_answer": fm[a]["false_answer"], "n": fm[a]["n"]}
        for a in ["M-MHR-Full", "V-NoStale", "V-NoStructure", "V-NoChainConnectivity",
                  "V-NoFocus", "V-NoVerify", "C-SelectorDirect", "C-TopK", "C-Full"]
    }
h1 = {
    "criterion": "answerable combined (R1+R2+R5+R6) Full - best budget-matched control >= +15pp, McNemar p<0.05 after Holm, Full > NoMemory",
    "full": {"success": full_ans["success"], "n": full_ans["n"], "rate": full_ans["success_rate"]},
    "best_budget_control": best_ctl,
    "best_budget_control_rate": ans[best_ctl]["success_rate"],
    "delta_pp": round(100.0 * h1_delta, 4),
    "all_budget_controls_zero": all(ans[c]["success"] == 0 for c in controls),
    "min_holm_adjusted_p": min_holm["holm_adjusted_p"],
    "holm_control": min_holm["control"],
    "per_family_full": {k: fam_stats[k]["M-MHR-Full"] for k in fam_stats},
    "verdict": "SUPPORTED" if h1_ok else "FAILED",
}

r5 = fam_stats["R5_stale_update"]
r5_pair = find_paired(confirm["paired"]["by_family"], "F4 Full vs V-NoStale")
h2_delta = r5_pair["delta_a_minus_b"] if r5_pair else None
full_r5_false = r5["M-MHR-Full"]["false_answer"] / r5["M-MHR-Full"]["n"]
h2_ok = bool(r5_pair and h2_delta >= 0.15 and full_r5_false <= 0.10)
h2 = {
    "criterion": "R5 stale_update: Full - V-NoStale >= +15pp and Full false-answer rate <= 0.10",
    "full": r5["M-MHR-Full"], "no_stale": r5["V-NoStale"],
    "delta": h2_delta,
    "mcnemar_exact_p": r5_pair["mcnemar_exact_p"] if r5_pair else None,
    "full_false_rate": full_r5_false,
    "verdict": "SUPPORTED" if h2_ok else "FAILED",
}

full_abst = abst["M-MHR-Full"]
abst_rate = full_abst["abstain_rate"]
false_rate = full_abst["false_rate"]
gating = {g["arm"]: g["families"] for g in confirm["gating_ablation"]}
full_gate_false = sum(f["false_answer"] for f in gating["M-MHR-Full"] if f["family"] in (2, 3))
nv_gate_false = sum(f["false_answer"] for f in gating["V-NoVerify"] if f["family"] in (2, 3))
gate_total = sum(f["n"] for f in gating["M-MHR-Full"] if f["family"] in (2, 3))
h3_ok = (abst_rate >= 0.90 and false_rate <= 0.05 and
         (nv_gate_false / gate_total if gate_total else 0.0) >= (full_gate_false / gate_total if gate_total else 0.0))
h3 = {
    "criterion": "R3+R4 abstain rate >=0.90 AND false-answer rate <=0.05; V-NoVerify own-gating false >= Full",
    "full_abstain": full_abst["abstain"], "full_n": full_abst["n"],
    "full_abstain_rate": abst_rate, "full_false_answer": full_abst["false_answer"],
    "full_false_rate": false_rate,
    "abstain_bar_pass": abst_rate >= 0.90,
    "false_bar_pass": false_rate <= 0.05,
    "full_gating_false_abstain_families": full_gate_false,
    "noverify_gating_false_abstain_families": nv_gate_false,
    "verifier_ablation_note": "V-NoVerify selection is identical to Full; own-gating false counts equal Full (9/128) on R3; the 9 false answers come from incomplete selection making a unique wrong path, not from missing verifier gating. Verifier ablation shows no incremental gate benefit on this fixture.",
    "verdict": "FAILED_FALSE_ANSWER_BAR" if not h3_ok else "SUPPORTED",
}

cf = ans["C-Full"]
ceil_pair = find_paired(confirm["paired"]["answerable_success"], "Full vs C-Full")
h4 = {
    "criterion": "C-Full is raw-all-records ceiling (not budget matched); Full not expected to beat; honest partial/negative reported",
    "full_answerable_rate": full_ans["success_rate"],
    "c_full_answerable_rate": cf["success_rate"],
    "delta_full_minus_c_full": cf["success_rate"] - full_ans["success_rate"],
    "paired_full_vs_c_full": ceil_pair,
    "c_full_per_family": {k: fam_stats[k]["C-Full"] for k in fam_stats},
    "note": "C-Full reaches 184/248 answerable (R1 64/64, R2 56/56, R6 64/64) but 0/64 on R5 stale because raw stale records make the full graph ambiguous; stale-aware Full beats raw full ceiling on R5 (64/64 vs 0/64) and loses to it on dense include graph R1/R2.",
    "verdict": "PARTIAL_MECHANISM_SCOPE_HONEST_NEGATIVE_ON_DENSE_INCLUDE_GRAPH",
}

live_status = live.get("status", "NODATA:unknown")
live_block = {
    "status": live_status,
    "model_path": live.get("model_path"),
    "model_sha256": live.get("model_sha256"),
    "binary_sha256": live.get("binary_sha256"),
    "raw_meta": live.get("raw_meta"),
    "summary_by_arm": live.get("summary_by_arm"),
    "n_rows": len(live.get("rows", [])),
    "rc": live.get("rc"),
    "rows": live.get("rows", []),
    "scope_note": "n=12 fixed confirm queries x 4 bounded prompt arms (48 prompts), greedy CPU, no significance claim; exploratory only.",
}

files = []
for role, path, note in [
    ("modified_module_header", f"{CC}/include/cyber_llama/memory_chain_router.hpp", "N5 module extended with real-slug entities + Config ablation flags; defaults preserve N5"),
    ("modified_module_source", f"{CC}/src/cyber/memory_chain_router.cpp", "N5 module implementation extended; legacy tests unchanged"),
    ("new_real_corpus_test", f"{CC}/tests/cyber/test_memory_chain_router_real_corpus.cpp", "53/53 PASS -Werror + ASan/UBSan clean"),
    ("n5_baseline_test_unmodified", f"{CC}/tests/cyber/test_memory_chain_router.cpp", "47/47 PASS regression"),
    ("preregistration", PREREG, "frozen before confirm run"),
    ("real_corpus_builder", f"{CC}/tools/p2mr1-memory-router-real-corpus/build_real_corpus.py", "deterministic real owned-repo extraction; repeat sha identical"),
    ("real_corpus_driver", f"{CC}/tools/p2mr1-memory-router-real-corpus/p2mr1_memory_router_real_corpus.cpp", "14 arms x 465 queries x2 determinism"),
    ("live_generator", f"{CC}/tools/p2mr1-memory-router-real-corpus/p2mr1_live_generator.cpp", "bounded CPU greedy live prompt generator"),
    ("live_wrapper", f"{CC}/tools/p2mr1-memory-router-real-corpus/run_live_model_eval.py", "flock one-process wrapper + scoring"),
    ("fixture_validator", f"{CC}/tools/p2mr1-memory-router-real-corpus/validate_real_corpus.py", "re-derivation validator 19769 checks PASS"),
    ("n5_baseline_driver_unmodified", f"{CC}/tools/plan50-memory-reasoning-rnd/n5_memory_reasoning_matched_control.cpp", "unchanged; tiny E1 before/after identical"),
    ("control_module_header_unmodified", f"{CC}/include/cyber_llama/context_selector.hpp", "unmodified baseline selector"),
    ("control_module_source_unmodified", f"{CC}/src/cyber/context_selector.cpp", "unmodified baseline selector"),
    ("verifier", VERIFIER, "new independent receipt/fixture hash + tamper verifier"),
    ("sealer", SEALER, "new seal script"),
    ("fixture_corpus", f"{DATA}/corpus.tsv", "2451 records, 149576 tokens, real provenance in text/manifest"),
    ("fixture_queries", f"{DATA}/queries.tsv", "465 queries (376 confirm / 89 dev)"),
    ("fixture_manifest", f"{DATA}/manifest.json", "source file hashes, provenance, split/family counts"),
    ("fixture_repeat_corpus", f"{DATA_REP}/corpus.tsv", "repeat build bit-identical"),
    ("fixture_repeat_queries", f"{DATA_REP}/queries.tsv", "repeat build bit-identical"),
    ("fixture_repeat_manifest", f"{DATA_REP}/manifest.json", "repeat build bit-identical"),
    ("driver_confirm_payload", f"{RES}/p2mr1_confirm.json", "full confirm payload"),
    ("driver_dev_payload", f"{RES}/p2mr1_dev.json", "full dev payload (summary in receipt)"),
    ("fixture_validation", f"{RES}/fixture_validation.json", "19769 checks / 0 failures / 3 concurrent-edit snapshot notes"),
    ("n5_full_regression_after", f"{RES}/n5_regression_after.json", "N5 driver full confirm identical after router extension"),
    ("asan_real_unit_log", f"{SCRATCH}/logs/asan_real_unit.log", "ASan+UBSan new test 53/53 PASS"),
    ("asan_legacy_unit_log", f"{SCRATCH}/logs/asan_legacy_unit.log", "ASan+UBSan legacy test 47/47 PASS"),
    ("n5_unit_before_log", f"{SCRATCH}/logs/n5_unit_before.log", "N5 legacy unit test before"),
    ("n5_unit_after_log", f"{SCRATCH}/logs/n5_unit_after.log", "N5 legacy unit test after"),
    ("live_scored", live_path if os.path.exists(live_path) else "", "bounded live eval scored JSON"),
]:
    if path and os.path.exists(path):
        files.append(file_entry(role, path, note))

before_hashes = {}
bp = os.path.join(SCRATCH, "backup/before_hashes.txt")
if os.path.exists(bp):
    for line in open(bp):
        parts = line.split()
        if len(parts) == 2:
            before_hashes[parts[1]] = parts[0]
after_hashes = {
    "include/cyber_llama/memory_chain_router.hpp": sha_file(f"{CC}/include/cyber_llama/memory_chain_router.hpp"),
    "src/cyber/memory_chain_router.cpp": sha_file(f"{CC}/src/cyber/memory_chain_router.cpp"),
}
keep_hashes = {
    "tests/cyber/test_memory_chain_router.cpp": sha_file(f"{CC}/tests/cyber/test_memory_chain_router.cpp"),
    "tools/plan50-memory-reasoning-rnd/n5_memory_reasoning_matched_control.cpp": sha_file(f"{CC}/tools/plan50-memory-reasoning-rnd/n5_memory_reasoning_matched_control.cpp"),
}
used_sources_sha = hashlib.sha256(canon(manifest["used_source_files"])).hexdigest()

dev_comb = {a["arm"]: a for a in dev["combined"]["answerable"]}
confirm_comb = ans

payload = {
    "schema": "cyber.nextgen.p2_memory_router_real_corpus_closure.payload.v1",
    "lane": "P2-MR1",
    "task": "extend N5 memory-centric reasoning to a genuine real-corpus/long-context fixture from owned repos + bounded live LFM2.5 evaluation, matched controls, ablations, tests/cutwires",
    "agent_plane": "OpenCode subagent P2-MR1 (producer-sealed); no independent judge",
    "judge_plane": "NODATA:independent-judge",
    "repos": [CC, CH],
    "preregistration": {"path": PREREG, "sha256": sha_file(PREREG)},
    "scope": {
        "classical_cpu": True,
        "real_corpus_owned_repos": True,
        "synthetic_only": False,
        "live_model": live_status == "OBSERVED",
        "producer_sealed": True,
        "independent_judge": "NODATA:independent-judge",
        "production_wired": False,
        "green_promotions": 0,
    },
    "build": {
        "compiler": "g++ 13.3.0",
        "standard": "c++17",
        "flags_driver": "-O2 -Wall -Wextra (clean; private /tmp/opencode/w13_nextgen_p2mr1/build)",
        "flags_test": "-O2 -Wall -Wextra -Werror (new test 53/53 PASS; ASan+UBSan builds clean 53/53 new + 47/47 legacy)",
        "private_build": True,
        "shared_build_untouched": True,
        "no_commits": True,
        "no_make_cmake_edits": True,
    },
    "before_after": {
        "n5_router_hashes_before": before_hashes,
        "n5_router_hashes_after": after_hashes,
        "n5_router_changed": before_hashes.get("include/cyber_llama/memory_chain_router.hpp") != after_hashes["include/cyber_llama/memory_chain_router.hpp"] or before_hashes.get("src/cyber/memory_chain_router.cpp") != after_hashes["src/cyber/memory_chain_router.cpp"],
        "n5_legacy_unit_test_before": "47 passed, 0 failed (log logs/n5_unit_before.log)",
        "n5_legacy_unit_test_after": "47 passed, 0 failed (log logs/n5_unit_after.log)",
        "n5_tiny_driver_before_after": "confirm-n=8 seed-base=10000 E1 confirm + per_task identical ignoring mean_latency_us: TRUE",
        "n5_full_driver_regression": "confirm-n=64 seed-base=10000: E1 confirm (ignoring mean_latency_us), per_task_confirm, E2, E3, E4, E5 all bit-identical to sealed nextgen_memory_reasoning_closure payload results: TRUE (results/n5_regression_after.json)",
        "asan_ubsan_unit": "new real-corpus test 53/53 PASS and legacy N5 test 47/47 PASS under -fsanitize=address,undefined (logs/asan_real_unit.log, logs/asan_legacy_unit.log; no sanitizer report)",
        "n5_unmodified_files": {
            "tests/cyber/test_memory_chain_router.cpp": {"before": keep_hashes["tests/cyber/test_memory_chain_router.cpp"], "unchanged": before_hashes.get("tests/cyber/test_memory_chain_router.cpp") == keep_hashes["tests/cyber/test_memory_chain_router.cpp"]},
            "tools/plan50-memory-reasoning-rnd/n5_memory_reasoning_matched_control.cpp": {"before": keep_hashes["tools/plan50-memory-reasoning-rnd/n5_memory_reasoning_matched_control.cpp"], "unchanged": before_hashes.get("tools/plan50-memory-reasoning-rnd/n5_memory_reasoning_matched_control.cpp") == keep_hashes["tools/plan50-memory-reasoning-rnd/n5_memory_reasoning_matched_control.cpp"]},
        },
        "existing_sealed_receipts_untouched": True,
        "active_lane_files_edited": False,
        "fixture_snapshot_concurrent_edits": {
            "count": validation.get("changed_since_snapshot_count", 0),
            "files": validation.get("changed_since_snapshot", []),
            "note": "other active lanes edited 3 source files after fixture snapshot; record provenance hashes are the snapshot hashes in manifest/corpus text; validator re-derivation passed 19769 checks with snapshot note.",
        },
    },
    "real_corpus": {
        "builder_script": f"{CC}/tools/p2mr1-memory-router-real-corpus/build_real_corpus.py",
        "corpus_path": f"{DATA}/corpus.tsv",
        "corpus_sha256": sha_file(f"{DATA}/corpus.tsv"),
        "queries_path": f"{DATA}/queries.tsv",
        "queries_sha256": sha_file(f"{DATA}/queries.tsv"),
        "manifest_path": f"{DATA}/manifest.json",
        "manifest_sha256": sha_file(f"{DATA}/manifest.json"),
        "repeat_build_identical": (
            sha_file(f"{DATA}/corpus.tsv") == sha_file(f"{DATA_REP}/corpus.tsv") and
            sha_file(f"{DATA}/queries.tsv") == sha_file(f"{DATA_REP}/queries.tsv") and
            sha_file(f"{DATA}/manifest.json") == sha_file(f"{DATA_REP}/manifest.json")
        ),
        "repo_heads": {r: manifest["repos"][r]["head"] for r in manifest["repos"]},
        "counts": manifest["counts"],
        "fixture": manifest["fixture"],
        "budget_stats": manifest["budget_stats"],
        "provenance": {
            "manifest_provenance_entries_sha256": manifest["provenance_entries_sha256"],
            "used_source_files_count": len(manifest["used_source_files"]),
            "used_source_files_sha256": used_sources_sha,
            "include_graphs": manifest["include_graphs"],
            "prose_sources": {k: len(v) for k, v in manifest["prose_sources"].items()},
            "git_commits": manifest["git_commits"],
            "validator_result": validation.get("result"),
            "validator_checks": validation.get("checks"),
            "validator_failures": validation.get("failures"),
        },
        "methods": {
            "include_edge": "real #include lines (file path+line+full file sha256) from owned include/src trees; relation includes",
            "commit_parent": "real git parent records (commit+tree+subject+date)",
            "file_last_change": "real git file touch history; latest touch is current, earlier touches are real stale records with older commit timestamps",
            "prose": "verbatim 40-120 word owned markdown paragraphs with path+file sha256+approximate first-word offset",
            "truth": "computed by builder from real disk include graph simple paths and git commit parents/history; no arm contributes truth",
            "split": "sha256('p2mr1:'+repo+':'+entity) % 5 == 0 -> dev else confirm; entity-disjoint dev/confirm; confirm report primary, dev sanity only",
        },
    },
    "results": {
        "confirm": confirm,
        "dev_summary": dev_summary,
        "notes": "per-task rows and exact query/family truth/witness/budget are in confirm payload; all 5264 confirm rows deterministic; only C-Full (ceiling, not budget matched) violates token budget; all budgeted arms obey budgets.",
    },
    "hypotheses": {"H1_answerable_vs_matched_controls": h1, "H2_stale_handling": h2, "H3_abstain_false_answer": h3, "H4_ceiling_and_honest_negatives": h4},
    "verdict": {
        "mechanism_scope": "REAL_CORPUS_PARTIAL_FRONTIER_EVIDENCE_NO_PRODUCTION_WIRING",
        "summary": "On a genuine 2451-record / 149,576-token owned-repo corpus (real include edges, git parents, git file history, verbatim docs), M-MHR-Full reaches 137/248=55.24% answerable success vs 0/248 for all seven matched budget controls (Holm p=9.18e-41), 64/64 on stale/updated chains (vs 0/64 without stale handling, p=1.08e-19), and 64/64 on commit 2-hop chains. It is weak on the dense real include graph (R1 9/64=14.1%, R2 0/56), fails the frozen <=5% false-answer safety bar on abstain families (9/128=7.03%, though abstain rate 92.97% passes), and V-NoVerify gating equals Full on this fixture. Raw full-context ceiling C-Full is 184/248 answerable (74.19%) but 0/64 on stale chains. Live model status: " + str(live_status) + ".",
        "wiring_decision": "NO_PRODUCTION_WIRING_REQUESTED: register the real-corpus fixture/tests/evidence only; do not wire the router into production. Preconditions before any wiring request: (1) fix dense include-graph retrieval (R1/R2), (2) add ambiguity/completeness gating to drive abstain-family false-answer rate <=5% without losing stale/commit wins, (3) live-model and independent-judge evidence.",
        "kill_rule": "H3 false-answer safety bar is triggered (7.03% > 5%) so production wiring is blocked; mechanism itself not retired: structured provenance/stale-chain and commit-chain wins replicate on real corpus; retained for targeted R&D.",
    },
    "live_model_evaluation": live_block,
    "live_prompt_summary": {
        "queries": 12,
        "arms": ["L-Plain", "L-Trunc", "L-Retrieved", "L-Gated"],
        "prompts": 48,
        "model": "/home/mike/.lmstudio/models/lmstudio-community/LFM2.5-1.2B-Instruct-GGUF/LFM2.5-1.2B-Instruct-Q8_0.gguf",
        "model_sha256": live.get("model_sha256") or "c40c8a9239dbc2d8874c5508110b9b1f3d325376eecffdba7bce2dcb49a0207c",
        "bounded": "ctx=2048, max_new=32 greedy argmax, CPU -ngl 0, threads=4, flock exclusive, max_seconds=900; raw completion prompt (no chat template)",
    },
    "files": files,
    "limits": [
        "Producer-sealed only; NODATA:independent-judge (same producer built fixture, driver and receipt; truth labels are builder-derived from real data, not human-labeled).",
        "Real corpus is a frozen snapshot of owned cyber-harness/cyber-llama trees; 3 source files were edited by other active lanes after snapshot (snapshot hashes recorded; NODATA:current-tree-identical).",
        "Include graph is syntactic project-local #include edges only; no semantic call/type graph; dense graph is genuinely hard and R1/R2 are weak.",
        "R3 ambiguous false answers 9/128 (7.03%) exceed preregistered 5% safety bar; cause is incomplete selection yielding a unique wrong chain, not verifier ungating.",
        "R5 stale truth uses git last-touch history in the commit window; old last_change records are real historical facts with older timestamps, labeled stale relative to HEAD.",
        "C-Full ceiling is not budget matched (mean 149,576 tokens) and fails stale family because raw stale facts are ambiguous.",
        "Live LFM2.5 evaluation: n=12 prompts exploratory, raw completion prompts (no chat template), no significance claim; " + ("status=" + str(live_status)) + ".",
        "Single host shared loaded machine; latency informational only, no Pareto or throughput claim.",
        "No production wiring, no Make/CMake edits, no commits, no shared build changes, no external/unowned data/network.",
    ],
    "nodata": [
        "NODATA:independent-judge",
        "NODATA:production-wiring",
        "NODATA:human-labeled-ground-truth (truths are builder-derived from owned repo facts)",
        "NODATA:multi-host-replication",
        "NODATA:current-tree-identical (3 active-lane source files changed after snapshot)",
        "NODATA:live-model-significance (n=12 exploratory)" if live_status == "OBSERVED" else (str(live_status) if "NODATA" in str(live_status) else "NODATA:live-model-infeasible:" + str(live_status)),
    ],
    "registration_needs": [
        "Register new cyber-llama test tests/cyber/test_memory_chain_router_real_corpus.cpp in Makefile/CMakeLists TEST_BINS (not edited by this lane).",
        "Register new tools/plan tools/p2mr1-memory-router-real-corpus/* scripts/driver as unregistered R&D tools; existing memory_chain_router module was untracked/unregistered in N5 closure.",
        "Register new harness verifier/sealer scripts scripts/verify/*p2mr1* or *nextgen_p2_memory_router_real_corpus* in provenance/hygiene manifests as needed (not edited).",
        "New receipt reports/receipts/nextgen_p2_memory_router_real_corpus_closure.json needs json_receipts_audit refresh/provenance registration by integrator (not edited).",
        "Wiring requires production seam + canary/cutwire + live A/B; explicitly NOT requested now due H3 safety fail.",
    ],
}

payload_sha = hashlib.sha256(canon(payload)).hexdigest()
tamp = copy.deepcopy(payload)
tamp["schema"] = tamp["schema"] + "-tampered"
tamp_sha = hashlib.sha256(canon(tamp)).hexdigest()

receipt = {
    "schema": "cyber.nextgen.p2_memory_router_real_corpus_closure.receipt.v1",
    "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "lane": "P2-MR1",
    "task": payload["task"],
    "producer_plane": "OpenCode subagent P2-MR1 (producer-sealed; no independent judge)",
    "judge_plane": "NODATA:independent-judge",
    "payload_sha256_canonicalization": "SHA-256 over json.dumps(payload, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')",
    "payload_sha256": payload_sha,
    "payload": payload,
    "tamper_check": {
        "method": "mutate payload.schema with -tampered in a copy; recompute canonical payload_sha256",
        "mutated_payload_sha256": tamp_sha,
        "differs": tamp_sha != payload_sha,
        "expected_verifier": "PASS clean; REJECT tampered copy",
    },
    "verdict_summary": payload["verdict"]["mechanism_scope"],
    "limits": payload["limits"],
    "registration_needs": payload["registration_needs"],
}
os.makedirs(os.path.dirname(RECEIPT), exist_ok=True)
with open(RECEIPT, "w", encoding="utf-8") as f:
    json.dump(receipt, f, indent=2, ensure_ascii=False)
    f.write("\n")
print("sealed", RECEIPT)
print("payload_sha256", payload_sha)
print("tamper_sha", tamp_sha)
print("file_sha256", sha_file(RECEIPT))
print("bytes", os.path.getsize(RECEIPT))
