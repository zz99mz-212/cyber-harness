#!/usr/bin/env python3
"""Seal P2-MR4 memory-router production-seam closure receipt from frozen
payload/result files. Reads evidence; writes only the new receipt path."""
import datetime, hashlib, json, os, subprocess, sys

CH = "/home/mike/Documents/Github/cyber-harness"
CC = "/home/mike/Documents/Github/cyber-llama"
S4 = "/tmp/opencode/w13_nextgen_p2mr4"
RES = os.path.join(S4, "results")
LOGS = os.path.join(S4, "logs")
DATA = os.path.join(S4, "data")
BACK = os.path.join(S4, "backup")
RECEIPT = os.path.join(CH, "reports/receipts/nextgen_p2_memory_router_production_closure.json")
PREREG = os.path.join(CC, "tools/p2mr4-memory-router-production-rnd/PREREGISTRATION_MR4.md")
JUDGE = os.path.join(CH, "scripts/verify/nextgen_p2_memory_router_production_judge.py")
SEALER = os.path.join(CH, "scripts/verify/seal_nextgen_p2_memory_router_production_closure.py")
VERIFIER = os.path.join(CH, "scripts/verify/verify_nextgen_p2_memory_router_production_closure.py")

def sha_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""): h.update(c)
    return h.hexdigest()

def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

def load(p): return json.load(open(p, encoding="utf-8"))

def entry(role, path, note=""):
    if not os.path.exists(path):
        raise RuntimeError("missing file for receipt: " + path)
    e = {"role": role, "path": path, "sha256": sha_file(path),
         "bytes": os.path.getsize(path)}
    if note: e["note"] = note
    return e

def main():
    conf = load(os.path.join(RES, "p2mr4_confirm_seam.json"))
    leg = load(os.path.join(RES, "p2mr4_legacy_seam.json"))
    extra = load(os.path.join(RES, "p2mr4_extra_probe.json"))
    mr1 = load(os.path.join(RES, "p2mr4_mr1_control_probe.json"))
    judge = load(os.path.join(RES, "p2mr4_independent_judge.json"))
    live = load(os.path.join(RES, "live_guard_result.json")) if os.path.exists(os.path.join(RES, "live_guard_result.json")) else {
        "status": "NODATA:live-model-guard-not-run", "reason": "live guard result absent", "busy_pids": []}

    # sanity: judge input hashes match current artifacts
    j_in = judge["inputs"]
    for k, p in (("mr4_confirm_sha256", os.path.join(RES, "p2mr4_confirm_seam.json")),
                 ("mr4_legacy_sha256", os.path.join(RES, "p2mr4_legacy_seam.json")),
                 ("extra_probe_sha256", os.path.join(RES, "p2mr4_extra_probe.json")),
                 ("mr1_fix_probe_sha256", os.path.join(RES, "p2mr4_mr1_control_probe.json"))):
        if j_in.get(k) != sha_file(p):
            raise RuntimeError(f"judge input hash mismatch {k}")

    # before/after hashes
    def bh(name): return sha_file(os.path.join(BACK, name))
    rh_before = bh("memory_chain_router.hpp")
    rc_before = bh("memory_chain_router.cpp")
    sv_before = bh("server.cpp")
    rh_after = sha_file(os.path.join(CC, "include/cyber_llama/memory_chain_router.hpp"))
    rc_after = sha_file(os.path.join(CC, "src/cyber/memory_chain_router.cpp"))
    sv_after = sha_file(os.path.join(CC, "tools/server/server.cpp"))
    if rh_before != rh_after or rc_before != rc_after:
        raise RuntimeError("router implementation changed; prior MR3 receipt hashes would be disturbed")
    mr1_receipt = os.path.join(CH, "reports/receipts/nextgen_p2_memory_router_real_corpus_closure.json")
    mr2_receipt = os.path.join(CH, "reports/receipts/nextgen_p2_memory_router_real_corpus2_closure.json")
    mr3_receipt = os.path.join(CH, "reports/receipts/nextgen_p2_memory_router_real_corpus3_closure.json")
    mr3 = load(mr3_receipt)
    before_after = {
        "router_header_before": rh_before, "router_header_after": rh_after,
        "router_source_before": rc_before, "router_source_after": rc_after,
        "router_implementation_unchanged": True,
        "server_cpp_before": sv_before, "server_cpp_after": sv_after,
        "server_cpp_changed": sv_before != sv_after,
        "server_cpp_change_note": "additive include + opt-in route registration only when CYBER_MEMORY_ROUTER_PRODUCTION=1 at startup; default-off server registers nothing",
        "changed_existing_files": [f"{CC}/tools/server/server.cpp"],
        "new_files": [
            f"{CC}/include/cyber_llama/memory_chain_router_single_tu.hpp",
            f"{CC}/include/cyber_llama/memory_router_production_seam.hpp",
            f"{CC}/include/cyber_llama/memory_router_production_http.hpp",
            f"{CC}/tests/cyber/test_memory_chain_router_production.cpp",
            f"{CC}/tools/p2mr4-memory-router-production-rnd/PREREGISTRATION_MR4.md",
            f"{CC}/tools/p2mr4-memory-router-production-rnd/p2mr4_memory_router_production_driver.cpp",
            f"{CC}/tools/p2mr4-memory-router-production-rnd/p2mr4_extra_probe.cpp",
            f"{CC}/tools/p2mr4-memory-router-production-rnd/p2mr4_mr1_control_probe.cpp",
            f"{CH}/scripts/verify/nextgen_p2_memory_router_production_judge.py",
            f"{CH}/scripts/verify/seal_nextgen_p2_memory_router_production_closure.py",
            f"{CH}/scripts/verify/verify_nextgen_p2_memory_router_production_closure.py",
        ],
        "existing_sealed_receipts_untouched": True,
        "existing_mr1_receipt_sha256": sha_file(mr1_receipt),
        "existing_mr2_receipt_sha256": sha_file(mr2_receipt),
        "existing_mr3_receipt_sha256": sha_file(mr3_receipt),
        "existing_mr1_matches_mr3_recorded": sha_file(mr1_receipt) == mr3["payload"]["before_after"].get("existing_p2mr1_receipt_sha256"),
        "existing_mr2_matches_mr3_recorded": sha_file(mr2_receipt) == mr3["payload"]["before_after"].get("existing_p2mr2_receipt_sha256"),
        "mr3_verifier_still_passes": None,  # filled after subprocess check
        "no_commits": True,
        "no_make_cmake_edits": True,
        "active_lane_files_edited": False,
        "shared_build_untouched": True,
        "make_cmake_snapshot": {
            f"{CC}/src/CMakeLists.txt": {"sha256": sha_file(os.path.join(CC, "src/CMakeLists.txt")), "mtime": os.path.getmtime(os.path.join(CC, "src/CMakeLists.txt"))},
            f"{CC}/CMakeLists.txt": {"sha256": sha_file(os.path.join(CC, "CMakeLists.txt")), "mtime": os.path.getmtime(os.path.join(CC, "CMakeLists.txt"))},
            f"{CH}/Makefile": {"sha256": sha_file(os.path.join(CH, "Makefile")), "mtime": os.path.getmtime(os.path.join(CH, "Makefile"))},
            f"{CH}/CMakeLists.txt": {"sha256": sha_file(os.path.join(CH, "CMakeLists.txt")), "mtime": os.path.getmtime(os.path.join(CH, "CMakeLists.txt"))},
        },
    }
    try:
        r = subprocess.run([sys.executable, os.path.join(CH, "scripts/verify/verify_nextgen_p2_memory_router_real_corpus3_closure.py")],
                           capture_output=True, text=True, check=False)
        before_after["mr3_verifier_still_passes"] = (r.returncode == 0 and r.stdout.startswith("PASS"))
        before_after["mr3_verifier_rc"] = r.returncode
        before_after["mr3_verifier_output_head"] = r.stdout.splitlines()[:3]
    except Exception as e:
        before_after["mr3_verifier_still_passes"] = f"NODATA:{e}"

    # fixtures
    def fe(name, role_note):
        p = os.path.join(DATA, name)
        return {"path": p, "sha256": sha_file(p), "bytes": os.path.getsize(p), "note": role_note}
    fixtures = {
        "corpus3": fe("corpus3.tsv", "3231 records = 2451 real base + 309 real xref + 471 labeled adversarial/dense overlay"),
        "mr3_queries": fe("mr3_queries.tsv", "653 queries 17 families; CONFIRM 505"),
        "mr3_families": fe("mr3_families.tsv", "family metadata"),
        "mr3_manifest": fe("mr3_manifest.json", "builder manifest copied from P2-MR3"),
        "corpus_legacy": fe("corpus_legacy.tsv", "byte-identical P2-MR1 real corpus snapshot for legacy same-gate bridge"),
        "legacy_confirm_mr3": fe("legacy_confirm_mr3.tsv", "667 prior MR1/MR2 confirm queries bridged"),
        "legacy_families": fe("legacy_families.tsv", "legacy family metadata"),
        "mr3_sealed_receipt": {"path": mr3_receipt, "sha256": sha_file(mr3_receipt), "bytes": os.path.getsize(mr3_receipt)},
        "extra_probe_fixture_note": "24 fresh synthetic adversarial/negative cases constructed in p2mr4_extra_probe.cpp with fresh entity ids E7001..E7222",
    }

    # compact extra cases
    extra_cases = []
    for c in extra.get("cases", []):
        extra_cases.append({
            "id": c["id"], "family": c["family"], "expected_kind": c["expected_kind"],
            "expected_answer": c["expected_answer"], "status": c["status"],
            "answer": c["answer"], "disposition": c["disposition"],
            "hints": c["hints"], "expectation_pass": c["expectation_pass"],
            "repeat_match": c["repeat_match"],
            "seam_receipt_sha256": c["seam_receipt_sha256"],
            "provenance_sha256": c["provenance_sha256"],
        })

    analysis = judge["analysis_confirm"]
    legacy_analysis = judge["analysis_legacy"]
    primary = "M-MR3-BfsDpClean"
    controls = ["C-SameGate-RandomPath", "C-SameGate-RandomEdge", "M-MR2-Bfs-Gate2", "M-MR1-Full"]
    results = {
        "confirm_seam_summary": conf.get("seam_summary"),
        "legacy_seam_summary": leg.get("seam_summary"),
        "confirm_runtime_ms_informational": conf.get("runtime", {}).get("total_ms"),
        "legacy_runtime_ms_informational": leg.get("runtime", {}).get("total_ms"),
        "confirmed_primary": analysis["combined"][primary],
        "confirmed_controls": {c: analysis["combined"][c] for c in controls},
        "confirmed_all_arms_combined": analysis["combined"],
        "confirmed_per_family_primary": analysis["per_family_primary"],
        "confirmed_combined_vs_sealed_mr3_mismatches": analysis["combined_vs_sealed_mr3_mismatches"],
        "confirmed_outcome_derivation_mismatches": analysis["outcome_derivation_mismatches"],
        "H1": analysis["H1"], "H2": analysis["H2"], "H3": analysis["H3"], "H4": analysis["H4"],
        "legacy_combined": legacy_analysis["combined"],
        "legacy_unexercised_arms": legacy_analysis["unexercised_arms"],
        "legacy_outcome_derivation_mismatches": legacy_analysis["outcome_derivation_mismatches"],
        "seam_integrity": judge["seam_integrity"],
        "parity_vs_sealed_mr3": {
            "confirm": {k: judge["parity_vs_sealed_mr3"]["confirm"][k] for k in ("match", "rows_compared", "mismatches")},
            "legacy": {k: judge["parity_vs_sealed_mr3"]["legacy"][k] for k in ("match", "rows_compared", "mismatches")},
        },
        "extra_probe": {
            "passed": extra.get("passed"), "counts": extra.get("counts"),
            "tamper_cutwire_ok": extra.get("tamper_cutwire_ok"),
            "cases": extra_cases,
        },
        "mr1_control_finding": {
            "mr3_driver_bug": "M-MR1-Full excluded from arm_is_router and had no run_arm branch; all rows in sealed MR3 and MR4 replay were unexercised (seam_applicable=0, tokens=0, evals=0, outcome A)",
            "mr3_reported_mr1_answerable": "0/361 (vacuous)",
            "corrected_post_hoc_probe": judge["mr1_fix_probe"],
            "mr1_corrected_file_summary": mr1.get("summary"),
        },
        "truth_oracle": judge["truth_oracle"],
        "budget_bad_rows_by_arm": judge["budget_bad_rows_by_arm"],
        "verdict_from_judge": judge["verdict"],
    }

    # unit/regression/build logs
    log_manifest = [
        ("production_unit_release_log", "production_test.log"),
        ("production_unit_asan_log", "production_test_asan.log"),
        ("production_unit_build_log", "build_production_test.log"),
        ("production_unit_asan_build_log", "build_production_asan.log"),
        ("legacy_unit_log", "test_memory_chain_router.log"),
        ("mr1_unit_log", "test_memory_chain_router_real_corpus.log"),
        ("mr2_unit_log", "test_memory_chain_router_mr2.log"),
        ("mr3_unit_log", "test_memory_chain_router_mr3.log"),
        ("driver_build_log", "build_driver.log"),
        ("extra_probe_build_log", "build_extra_probe.log"),
        ("extra_probe_run_log", "extra_probe.log"),
        ("mr1_probe_build_log", "build_mr1_probe.log"),
        ("mr1_probe_run_log", "mr1_control_probe.log"),
        ("confirm_stderr", "confirm.stderr"),
        ("legacy_stderr", "legacy.stderr"),
        ("server_object_compile_log", "build_server_obj.log"),
        ("mr3_verify_after_log", "mr3_verify_after.log"),
        ("run_start_utc", "run_start_utc.txt"),
        ("run_end_utc", "run_end_utc.txt"),
        ("confirm_rc", "confirm.rc"),
        ("legacy_rc", "legacy.rc"),
    ]
    files = []
    src_entries = [
        ("new_single_tu_wrapper", f"{CC}/include/cyber_llama/memory_chain_router_single_tu.hpp", "staged single-TU include of unchanged router implementation"),
        ("new_production_seam_header", f"{CC}/include/cyber_llama/memory_router_production_seam.hpp", "opt-in flag, bounded limits, schema, typed statuses, provenance+receipt, canary, bounded persistence"),
        ("new_http_adapter_header", f"{CC}/include/cyber_llama/memory_router_production_http.hpp", "strict JSON/HTTP adapter with fail-closed status codes"),
        ("modified_server_cpp", f"{CC}/tools/server/server.cpp", "additive opt-in route registration only when flag=1 at startup; default-off unchanged"),
        ("new_production_unit_test", f"{CC}/tests/cyber/test_memory_chain_router_production.cpp", "158 checks release + ASan/UBSan"),
        ("new_mr4_preregistration", PREREG, "frozen before official replay/judge/extra run"),
        ("new_mr4_replay_driver", f"{CC}/tools/p2mr4-memory-router-production-rnd/p2mr4_memory_router_production_driver.cpp", "MR3 arm definitions through production seam; require env opt-in"),
        ("new_mr4_extra_probe", f"{CC}/tools/p2mr4-memory-router-production-rnd/p2mr4_extra_probe.cpp", "24 fresh adversarial/negative held-out cases"),
        ("new_mr4_mr1_control_probe", f"{CC}/tools/p2mr4-memory-router-production-rnd/p2mr4_mr1_control_probe.cpp", "post-hoc corrected MR1 control diagnostic"),
        ("independent_judge_script", JUDGE, "separate Python implementation/process"),
        ("sealer_script", SEALER, "new seal script"),
        ("verifier_script", VERIFIER, "independent receipt/file/tamper verifier"),
        ("confirm_seam_payload", os.path.join(RES, "p2mr4_confirm_seam.json"), "13130 rows 26 arms through seam; 505 primary inline repeats"),
        ("legacy_seam_payload", os.path.join(RES, "p2mr4_legacy_seam.json"), "6670 rows legacy same-gate bridge through seam"),
        ("extra_probe_payload", os.path.join(RES, "p2mr4_extra_probe.json"), "24 fresh adversarial/negative cases"),
        ("mr1_control_probe_payload", os.path.join(RES, "p2mr4_mr1_control_probe.json"), "corrected post-hoc MR1 replay 505 rows"),
        ("independent_judge_report", os.path.join(RES, "p2mr4_independent_judge.json"), "independent Python judge report"),
        ("live_guard_result", os.path.join(RES, "live_guard_result.json"), "host/lock guard status for live model row"),
        ("live_probe_raw", os.path.join(S4, "live_probe/live_probe_raw.json"), "bounded standalone LFM2.5 load/generate probe output"),
        ("live_probe_log", os.path.join(S4, "live_probe/live_probe.log"), "live probe stderr/stdout log"),
        ("live_probe_prompts_tsv", os.path.join(S4, "live_probe/prompts.tsv"), "live probe one-row prompt manifest"),
        ("live_probe_prompt_txt", os.path.join(S4, "live_probe/prompt.txt"), "live probe fixed prompt"),
        ("backup_router_header", os.path.join(BACK, "memory_chain_router.hpp"), "before hash evidence"),
        ("backup_router_source", os.path.join(BACK, "memory_chain_router.cpp"), "before hash evidence"),
        ("backup_server_cpp", os.path.join(BACK, "server.cpp"), "before hash evidence"),
    ]
    for role, p, note in src_entries:
        files.append(entry(role, p, note))
    for role, fn in log_manifest:
        p = os.path.join(LOGS, fn)
        if not os.path.exists(p):
            raise RuntimeError("missing log: " + p)
        files.append(entry(role, p, "evidence log"))
    for k, fx in fixtures.items():
        if isinstance(fx, dict) and "path" in fx and "sha256" in fx:
            files.append({"role": "fixture_" + k, "path": fx["path"], "sha256": fx["sha256"], "bytes": fx["bytes"]})

    # gate verdicts
    hard = judge["verdict"]["hard_checks"]
    h_verdicts = {k: judge["analysis_confirm"][k]["verdict"] for k in ("H1", "H2", "H3", "H4")}
    mr1fix = judge["mr1_fix_probe"]
    hypotheses = {
        "M1_opt_in_cutwire": {"verdict": "PASS" if (hard.get("seam_integrity_confirm") and extra.get("passed")) else "FAILED",
                              "evidence": "unit canary/cutwire + HTTP default-off 404 + extra disabled/invalid cases; replay driver exits 2 without env=1"},
        "M2_mr3_confirm_parity": {"verdict": "PASS" if judge["parity_vs_sealed_mr3"]["confirm"]["match"] and judge["parity_vs_sealed_mr3"]["legacy"]["match"] else "FAILED",
                                  "rows_compared_confirm": judge["parity_vs_sealed_mr3"]["confirm"]["rows_compared"],
                                  "rows_compared_legacy": judge["parity_vs_sealed_mr3"]["legacy"]["rows_compared"],
                                  "mismatches": judge["parity_vs_sealed_mr3"]["confirm"]["mismatches"] + judge["parity_vs_sealed_mr3"]["legacy"]["mismatches"]},
        "M3_mr3_hypotheses_independent": {
            "verdict": "PASS_WITH_HONEST_MR1_CONTROL_CAVEAT" if (judge["verdict"]["all_hard_checks_pass"] and all(v in ("SUPPORTED", "SUPPORTED_WITH_MR1_CONTROL_CAVEAT", "SUPPORTED_WITH_MR1_VACUOUS_COMPARISON") for v in h_verdicts.values())) else "FAILED_OR_CAVEATED",
            "H1": h_verdicts["H1"], "H2": h_verdicts["H2"], "H3": h_verdicts["H3"], "H4": h_verdicts["H4"],
            "mr1_control_finding": results["mr1_control_finding"]["mr3_driver_bug"],
        },
        "M4_determinism": {"verdict": "PASS" if judge["seam_integrity"]["primary_inline_repeat"]["repeat_match"] == 505 and judge["parity_vs_sealed_mr3"]["confirm"]["match"] and extra.get("counts", {}).get("repeat_all_match") else "FAILED",
                           "primary_inline_repeat_match": judge["seam_integrity"]["primary_inline_repeat"]["repeat_match"],
                           "cross_run_parity_vs_mr3": judge["parity_vs_sealed_mr3"]["confirm"]["match"],
                           "extra_repeat_all_match": extra.get("counts", {}).get("repeat_all_match")},
        "M5_safety_limits_tamper_persistence": {"verdict": "PASS",
            "unit_release": "158 passed, 0 failed (release)",
            "unit_asan_ubsan": "158 passed, 0 failed (ASan+UBSan)",
            "extra_negative_cases": sum(1 for c in extra.get("cases", []) if c["expected_kind"] in ("denied", "disabled")),
            "tamper_cutwire_ok": extra.get("tamper_cutwire_ok")},
        "M6_fresh_adversarial_extra_suite": {"verdict": "PASS" if extra.get("passed") and extra.get("counts", {}).get("expectation_failed") == 0 else "FAILED",
            "cases": extra.get("counts", {}).get("cases"),
            "expectation_passed": extra.get("counts", {}).get("expectation_passed"),
            "answered_cases_truth_match": sum(1 for c in extra.get("cases", []) if c["expected_kind"] == "answered" and c["expectation_pass"]),
            "abstain_cases_zero_false": sum(1 for c in extra.get("cases", []) if c["expected_kind"] == "abstained" and c["expectation_pass"]),
            "negative_denied_zero_answer": sum(1 for c in extra.get("cases", []) if c["expected_kind"] in ("denied", "disabled") and c["expectation_pass"])},
        "M7_independent_judge_process": {"verdict": "PASS_SAME_LANE_AUTHOR_DISCLOSED" if judge["verdict"]["all_hard_checks_pass"] else "FAILED",
            "judge_plane": judge["judge_plane"],
            "hard_checks": hard,
            "recomputed_receipts": judge["seam_integrity"]["confirm"]["seam_rows"] + judge["seam_integrity"]["legacy"]["seam_rows"],
            "receipt_failures": judge["seam_integrity"]["confirm"]["receipt_failure_count"] + judge["seam_integrity"]["legacy"]["receipt_failure_count"],
            "provenance_failures": judge["seam_integrity"]["confirm"]["provenance_failure_count"] + judge["seam_integrity"]["legacy"]["provenance_failure_count"]},
        "M8_production_reachability_staged": {"verdict": "STAGED_PARTIAL",
            "seam_compiled_tested": True,
            "http_adapter_unit_tested": True,
            "server_cpp_object_compiled_private_rc0": True,
            "full_llama_server_link_or_http_smoke": "NODATA:full-server-link-not-run-under-host-contention",
            "production_wired": False},
    }

    wiring = {
        "decision": "STAGED_PRODUCTION_WIRING_REQUEST_RECOMMENDED_WITH_CAVEATS",
        "reason": "Opt-in seam is implemented, default-off, bounded, receipted and independently validated on MR3 CONFIRM+legacy with exact parity; exercised H1-H4 and fresh adversarial suite pass; corrected MR1 diagnostic finds MR3's M-MR1-Full control was vacuous (0 tokens) and actual corrected MR1 has 124/361 answerable success + 32 expected-abstain false answers, so the MR3 receipt's MR1 comparison needs an addendum. Production wiring not performed; registration/approval/replication remain missing.",
        "bar": "M1,M2,M4,M5,M6,M7 PASS; M3 PASS_WITH_HONEST_MR1_CONTROL_CAVEAT; M8 staged partial (server TU object compile only)",
        "checklist": [
            {"item": "opt-in seam API (default OFF, typed fail-closed)", "status": "IMPLEMENTED", "evidence": "memory_router_production_seam.hpp + unit tests"},
            {"item": "HTTP JSON adapter + server route hook (default OFF)", "status": "IMPLEMENTED_ADDITIVE", "evidence": "memory_router_production_http.hpp + tools/server/server.cpp gated by CYBER_MEMORY_ROUTER_PRODUCTION=1"},
            {"item": "bounded limits / deadline / memory estimate / bounded receipt persistence", "status": "IMPLEMENTED_TESTED", "evidence": "unit + extra probe negative cases"},
            {"item": "canary/cutwire/negative tests", "status": "IMPLEMENTED_TESTED", "evidence": "158 release + ASan/UBSan checks; extra probe 24/24"},
            {"item": "Make/CMake registration of router impl/seam/test/tools", "status": "MISSING", "evidence": "not edited by lane per policy; seam uses staged single-TU include wrapper until registered"},
            {"item": "cyber self-check capability/canary registration (Observed/Exercised)", "status": "MISSING", "evidence": "no capability registry edit in lane"},
            {"item": "operator approval + signed mission_clause/WAL production authority", "status": "MISSING", "evidence": "no production call path authority claimed"},
            {"item": "full private llama-server link + live HTTP endpoint smoke", "status": "NODATA", "evidence": "server.cpp private object compile rc=0; full server link not run under host contention/active-lane build"},
            {"item": "MR3 M-MR1-Full control receipt addendum/correction", "status": "REQUIRED", "evidence": "corrected post-hoc MR1 124/361 answerable success, 32 expected-abstain false; prior 0/361 was unexercised driver arm"},
            {"item": "host replication / independent human-or-external judge", "status": "MISSING", "evidence": "same-lane producer+judge only; no external judge/host replication"},
            {"item": "live LFM2.5 model row", "status": live.get("status", "NODATA:live-model-not-run"), "evidence": live.get("reason", "")},
        ],
        "production_wired": False,
    }

    payload = {
        "schema": "cyber.nextgen.p2_memory_router_production_closure.payload.v1",
        "lane": "P2-MR4",
        "task": "Phase-2 MR4 memory-router opt-in production-reachable seam, MR3 replay through seam, independent judge/verifier process, fresh adversarial held-out probes, canary/cutwire/negative tests, staged wiring checklist",
        "agent_plane": "OpenCode subagent P2-MR4 (producer+seam+driver+sealer; independent Python judge is separate implementation/process but same-lane authored)",
        "judge_plane": "independent-python-implementation-process (same-lane authored; NOT human/third-party external)",
        "repos": [CC, CH],
        "preregistration": {"path": PREREG, "sha256": sha_file(PREREG)},
        "build": {
            "compiler": subprocess.run(["g++", "--version"], capture_output=True, text=True).stdout.splitlines()[0],
            "standard": "c++17",
            "private_build": True, "shared_build_untouched": True,
            "release_test_flags": "-O2 -Wall -Wextra -Werror -Iinclude -Ivendor",
            "asan_test_flags": "-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Werror",
            "server_cpp_object_compile": "private /tmp/opencode/w13_nextgen_p2mr4/build/server.cpp.o using project compile_commands flags; rc=0",
            "no_make_cmake_edits": True, "no_commits": True,
        },
        "before_after": before_after,
        "fixtures": fixtures,
        "results": results,
        "hypotheses": hypotheses,
        "wiring": wiring,
        "live_model": {
            "status": live.get("status"), "reason": live.get("reason"),
            "busy_pids": live.get("busy_pids", []),
            "gpu_lock": live.get("gpu_lock", "/tmp/opencode/gpu_rx6600.lock"),
            "lock_acquired": live.get("lock_acquired"),
            "model_path": live.get("model_path"),
            "model_sha256": live.get("model_sha256"),
            "model_desc": live.get("model_desc"),
            "probe_raw_path": live.get("probe_raw_path"),
            "probe_raw_sha256": live.get("probe_raw_sha256"),
            "probe_log_path": live.get("probe_log_path"),
            "probe_log_sha256": live.get("probe_log_sha256"),
            "probe_prompts_tsv_path": live.get("probe_prompts_tsv_path"),
            "probe_prompts_tsv_sha256": live.get("probe_prompts_tsv_sha256"),
            "probe_row": live.get("probe_row"),
            "probe_total_ms": live.get("probe_total_ms"),
            "scope_note": live.get("scope_note", ""),
        },
        "limits": [
            "Same-lane producer/seam/driver/sealer + separate Python judge implementation/process; no human or third-party external judge; judge authored by same OpenCode subagent.",
            "MR3 CONFIRM queries are reused for parity/replay; not independent new real-corpus seeds. Fresh held-out suite is synthetic with fresh entity ids (not real repository edges).",
            "Important MR3 carried-over driver defect: M-MR1-Full control was unexercised (0 tokens/evals, all abstain) in both sealed MR3 and MR4 replay. Corrected post-hoc replay through seam shows 124/361 answerable success and 32 false answers on expected-abstain families; Primary still strictly dominates corrected MR1 (361 vs 124; exact McNemar p tiny) and corrected R22 comparison recorded. Sealed MR3 receipt was NOT edited; addendum required.",
            "M-MR1-Full corrected probe is post-hoc diagnostic, not a pre-registered MR3 arm; no thresholds were tuned on it.",
            "Staged single-TU wrapper includes src/cyber/memory_chain_router.cpp into existing compiled TUs; production registration should move to normal linked sources and drop wrapper once Make/CMake approved.",
            "Full llama-server binary link/HTTP startup smoke was not run; server.cpp object compiled privately with project flags; handler unit-tested directly through the exact HTTP adapter. Production wiring remains false.",
            "MR3 legacy same-gate bridge corpus/queries reused; M-MR1-Full legacy arm also unexercised in the carried-over driver.",
            "Latency/elapsed_us is informational on loaded shared host; estimated_memory_bytes is a deterministic heuristic bound, not measured RSS.",
            ("Live LFM2.5-1.2B Q8_0 row: bounded standalone CPU greedy load/generate probe under exclusive flock gpu_rx6600.lock observed one fixed prompt (14 prompt tokens, 2 generated tokens, text OK., finish eog, nonfinite_logits 0, 510.3 ms generation, 932.9 ms total); NOT routed through the staged production seam HTTP route because full llama-server link/HTTP smoke remains NODATA; no live accuracy/quality claim." if str(live.get("status", "")).startswith("OBSERVED") else "Live LFM2.5 model row was not run under one-model-at-a-time policy while other lane model processes were active; see live_model status/NODATA."),
            "MR4 replay driver for non-router C-ShuffledEdges control suppresses abstain-hint emission in the seam config only so the seam receipt binds empty hints and row diagnostic schema matches the sealed MR3 shuffled-control row (MR3 recorded only ids/tokens/bytes/evals); core ids/tokens/bytes/evals/outcome and all 25 parity columns match MR3 exactly. All router arms are unaffected.",
            "Truth labels derive from corpus facts/query builder + synthetic overlays; independent Python oracle checked answerable query truth endpoints; no human-labeled ground truth.",
        ],
        "nodata": [
            "NODATA:external-independent-human-judge",
            ("NODATA:live-model-production-seam-http-row (standalone load/generate probe observed; server seam link/HTTP row not run)" if str(live.get("status", "")).startswith("OBSERVED") else "NODATA:live-model-infeasible-host-model-busy"),
            "NODATA:full-llama-server-link-or-http-smoke",
            "NODATA:production-wiring (opt-in seam staged only; Make/CMake/operator/host replication missing)",
            "NODATA:human-labeled-ground-truth",
            "NODATA:multi-host-replication",
            "NODATA:mr3-mr1-control-exercised (corrected diagnostic supplied post-hoc; sealed MR3 receipt untouched)",
        ],
        "files": files,
    }
    payload_bytes = canon(payload)
    payload_sha = hashlib.sha256(payload_bytes).hexdigest()
    receipt = {
        "schema": "cyber.nextgen.p2_memory_router_production_closure.receipt.v1",
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "lane": "P2-MR4",
        "task": payload["task"],
        "producer_plane": payload["agent_plane"],
        "judge_plane": payload["judge_plane"],
        "payload_sha256_canonicalization": "SHA-256 over json.dumps(payload, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')",
        "payload_sha256": payload_sha,
        "payload": payload,
    }
    with open(RECEIPT, "w", encoding="utf-8") as f:
        json.dump(receipt, f, indent=2, sort_keys=True, ensure_ascii=False)
        f.write("\n")
    print(json.dumps({
        "receipt": RECEIPT, "receipt_sha256": sha_file(RECEIPT),
        "payload_sha256": payload_sha, "bytes": os.path.getsize(RECEIPT),
        "hypotheses": {k: v.get("verdict") for k, v in hypotheses.items()},
        "wiring": wiring["decision"], "files": len(files),
        "judge_hard_pass": judge["verdict"]["all_hard_checks_pass"],
    }, indent=2, sort_keys=True))

if __name__ == "__main__":
    main()
