#!/usr/bin/env python3
"""Plan 38 canary source-mutation campaign.

For every CW_38_01..14 canary we apply ONE real single-site source mutation
to the production guard it invokes (in a private working copy; no repository
source is modified), compile the mutated translation unit (or header overlay)
into the real canary harness, and execute it against the production library.

A canary is non-tautological only when:
  * baseline (unmutated production source): injected fault -> expected token,
    tripped=True, and the clean control is accepted (clean_control_passed=True);
  * mutant (weakened guarded invariant): the same injected fault no longer
    produces the expected token/trip, proving the guarded invariant is
    load-bearing and the canary is not an unconditional pass.

Output JSON binds every source/mutant hash and command result. A missing
snippet or compile error is recorded as typed RED/NODATA, never counted as a
kill. Exit 0 only when all 14 baseline probes pass and all 14 mutants kill the
expected canary trip.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HARNESS_SRC = "scripts/verify/plan38_canary_harness.cpp"
CANARIES = [f"CW_38_{i:02d}" for i in range(1, 15)]

# Each mutation weakens the exact guarded invariant exercised by that canary.
# kind: source (recompile mutated .cpp object) or header (include overlay).
MUTATIONS = [
    {
        "canary": "CW_38_01",
        "kind": "source",
        "file": "src/metrology/experiment_validation.cpp",
        "desc": "seed-equality guard weakened in check_matched_conditions",
        "old": '    if (spec.treatment_seeds != spec.control_seeds) {\n'
               '        return {false, "RED:unmatched-conditions",\n'
               '                "treatment and control seeds differ"};\n'
               '    }',
        "new": '    if (false && spec.treatment_seeds != spec.control_seeds) {\n'
               '        return {false, "RED:unmatched-conditions",\n'
               '                "treatment and control seeds differ"};\n'
               '    }',
    },
    {
        "canary": "CW_38_02",
        "kind": "source",
        "file": "src/metrology/anti_slop_sieve.cpp",
        "desc": "13-gram overlap threshold check weakened",
        "old": '    report.verdict =\n'
               '        counts.shared_windows > 0 ? "RED:13gram-contamination" : "PASS:13gram-clean";',
        "new": '    report.verdict =\n'
               '        counts.shared_windows > 1000000 ? "RED:13gram-contamination" : "PASS:13gram-clean";',
    },
    {
        "canary": "CW_38_03",
        "kind": "source",
        "file": "src/metrology/experiment_validation.cpp",
        "desc": "missing-run-id guard weakened in check_run_ledger_completeness",
        "old": '    for (const std::string& id : expected) {\n'
               '        if (recorded.find(id) == recorded.end()) {\n'
               '            return {false, "RED:deleted-failure",\n'
               '                    "missing run id: " + id};\n'
               '        }\n'
               '    }',
        "new": '    for (const std::string& id : expected) {\n'
               '        if (false && recorded.find(id) == recorded.end()) {\n'
               '            return {false, "RED:deleted-failure",\n'
               '                    "missing run id: " + id};\n'
               '        }\n'
               '    }',
    },
    {
        "canary": "CW_38_04",
        "kind": "header",
        "file": "include/cyber/experiment_receipt.hpp",
        "desc": "pre-registration digest equality guard weakened in strict validator",
        "old": '    if (receipt.preregistration_sha256 !=\n'
               '        experiment_preregistration_digest(receipt)) {\n'
               '        return fail("RED:preregistration-digest-mismatch");\n'
               '    }\n'
               '    /* Property 8: persisted artifact + fresh-process verification flag. */',
        "new": '    if (false && receipt.preregistration_sha256 !=\n'
               '        experiment_preregistration_digest(receipt)) {\n'
               '        return fail("RED:preregistration-digest-mismatch");\n'
               '    }\n'
               '    /* Property 8: persisted artifact + fresh-process verification flag. */',
    },
    {
        "canary": "CW_38_05",
        "kind": "source",
        "file": "src/metrology/experiment_validation.cpp",
        "desc": "minimum multi-seed guard weakened from 2 to 1",
        "old": '    if (s.seeds.size() < 2) return fail("NODATA:insufficient-seeds");',
        "new": '    if (s.seeds.size() < 1) return fail("NODATA:insufficient-seeds");',
    },
    {
        "canary": "CW_38_06",
        "kind": "source",
        "file": "src/cognitive/knowledge_mobilizer.cpp",
        "desc": "claim-used-span guard weakened in check_candidate",
        "old": '    if (needs_span && c.used_spans.empty()) {\n'
               '        if (why) *why = "a CLAIM/COMPUTATION used no span";\n'
               '        return Defect::CandClaimNoEvidence;\n'
               '    }',
        "new": '    if (false && needs_span && c.used_spans.empty()) {\n'
               '        if (why) *why = "a CLAIM/COMPUTATION used no span";\n'
               '        return Defect::CandClaimNoEvidence;\n'
               '    }',
    },
    {
        "canary": "CW_38_07",
        "kind": "source",
        "file": "src/metrology/iso_benchmark.cpp",
        "desc": "producer-judge recomputation agreement guard weakened",
        "old": '    if (!rep.recompute_agrees) {\n'
               '        return finish("FAIL:judge-producer-disagreement");\n'
               '    }',
        "new": '    if (false && !rep.recompute_agrees) {\n'
               '        return finish("FAIL:judge-producer-disagreement");\n'
               '    }',
    },
    {
        "canary": "CW_38_08",
        "kind": "header",
        "file": "include/cyber/experiment_receipt.hpp",
        "desc": "payload SHA equality guard weakened in strict validator",
        "old": '    if (!receipt.fresh_process_verified) {\n'
               '        return fail("NODATA:missing-fresh-process-verify");\n'
               '    }\n'
               '    if (receipt.payload_sha256.empty()) {\n'
               '        return fail("NODATA:payload-sha-absent");\n'
               '    }\n'
               '    if (receipt.payload_sha256 !=\n'
               '        cyber::core::sha256_hex(experiment_canonical_payload(receipt))) {\n'
               '        return fail("RED:payload-sha-mismatch");\n'
               '    }',
        "new": '    if (!receipt.fresh_process_verified) {\n'
               '        return fail("NODATA:missing-fresh-process-verify");\n'
               '    }\n'
               '    if (receipt.payload_sha256.empty()) {\n'
               '        return fail("NODATA:payload-sha-absent");\n'
               '    }\n'
               '    if (false && receipt.payload_sha256 !=\n'
               '        cyber::core::sha256_hex(experiment_canonical_payload(receipt))) {\n'
               '        return fail("RED:payload-sha-mismatch");\n'
               '    }',
    },
    {
        "canary": "CW_38_09",
        "kind": "source",
        "file": "src/metrology/experiment_validation.cpp",
        "desc": "model+harness confounding guard weakened",
        "old": '    if (model_diff && harness_diff) {\n'
               '        return {false, "NODATA:confounded-model-harness",\n'
               '                "both model and harness changed between treatment and control"};\n'
               '    }',
        "new": '    if (false && model_diff && harness_diff) {\n'
               '        return {false, "NODATA:confounded-model-harness",\n'
               '                "both model and harness changed between treatment and control"};\n'
               '    }',
    },
    {
        "canary": "CW_38_10",
        "kind": "source",
        "file": "src/metrology/bridge_certify.cpp",
        "desc": "producer-is-judge plane guard weakened in certify_bridge",
        "old": '    if (cfg.producer_plane == cfg.judge_plane) {\n'
               '        r.verdict = "RED:PRODUCER_IS_JUDGE";\n'
               '        finalize_receipt(r);\n'
               '        return r;\n'
               '    }',
        "new": '    if (false && cfg.producer_plane == cfg.judge_plane) {\n'
               '        r.verdict = "RED:PRODUCER_IS_JUDGE";\n'
               '        finalize_receipt(r);\n'
               '        return r;\n'
               '    }',
    },
    {
        "canary": "CW_38_11",
        "kind": "source",
        "file": "src/control/workflow_engine.cpp",
        "desc": "peer-label leak guard weakened in VeriHarness prompt builder",
        "old": '        if (lbl.size() >= 2 && contains_ci(low_prompt, lbl)) {\n'
               '            r.ok          = false;\n'
               '            r.verdict     = "RED:peer-label-leak";',
        "new": '        if (false && lbl.size() >= 2 && contains_ci(low_prompt, lbl)) {\n'
               '            r.ok          = false;\n'
               '            r.verdict     = "RED:peer-label-leak";',
    },
    {
        "canary": "CW_38_12",
        "kind": "source",
        "file": "src/control/workflow_engine.cpp",
        "desc": "correlated-verifier independence refutation guard weakened",
        "old": '    res.independence_refuted = (mean_pos_rho > in.warn_rho_threshold) &&\n'
               '                               (res.inflation_ratio > 1.1);',
        "new": '    res.independence_refuted = false && (mean_pos_rho > in.warn_rho_threshold) &&\n'
               '                               (res.inflation_ratio > 1.1);',
    },
    {
        "canary": "CW_38_13",
        "kind": "source",
        "file": "src/metrology/experiment_validation.cpp",
        "desc": "clamped knob guard weakened in validate_differential_knob",
        "old": '    if (pair.clamped) {\n'
               '        d.ok = false;\n'
               '        d.verdict = "RED:dead-knob";\n'
               '        d.reason = "RED:dead-knob:clamped-true";\n'
               '        return d;\n'
               '    }',
        "new": '    if (false && pair.clamped) {\n'
               '        d.ok = false;\n'
               '        d.verdict = "RED:dead-knob";\n'
               '        d.reason = "RED:dead-knob:clamped-true";\n'
               '        return d;\n'
               '    }',
    },
    {
        "canary": "CW_38_14",
        "kind": "source",
        "file": "src/kg/cellular_sheaf.cpp",
        "desc": "dual-certificate invariant verifier weakened (all checks bypassed)",
        "old": 'bool verify_dual_certificate(const WorkspaceSheaf& s, const SheafDualCertificate& cert) {\n'
               '    if (cert.minimality_label != "LOCALLY_SHORTENED" &&',
        "new": 'bool verify_dual_certificate(const WorkspaceSheaf& s, const SheafDualCertificate& cert) {\n'
               '    (void)s; (void)cert;\n'
               '    return true;\n'
               '    if (cert.minimality_label != "LOCALLY_SHORTENED" &&',
    },
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def cxx_flags(repo: Path, overlay: Path | None = None) -> list[str]:
    flags = [
        "-std=c++23", "-O1", "-fno-fast-math", "-ffp-contract=off",
        "-Wall", "-Wextra", "-Werror", "-fPIC",
        f"-I{repo / 'include'}",
    ]
    if overlay is not None:
        flags[flags.index(f"-I{repo / 'include'}"):flags.index(f"-I{repo / 'include'}") + 1] = [
            f"-I{overlay}", f"-I{repo / 'include'}"
        ]
    return flags


def link_flags(libdir: Path) -> list[str]:
    return [
        f"-L{libdir}", "-lcyber_harness", f"-Wl,-rpath,{libdir}",
        "-ldl", "-lpthread", "-lssl", "-lcrypto", "-lsqlite3", "-lz3", "-lz",
        "-Wl,--build-id=none",
    ]


def run(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, timeout=180)


def probe(exe: Path, canary: str, cwd: Path) -> dict:
    p = run([str(exe), canary], cwd)
    rec: dict = {"rc": p.returncode}
    if p.stdout.strip():
        try:
            rec.update(json.loads(p.stdout.strip().splitlines()[-1]))
        except json.JSONDecodeError:
            rec["stdout"] = p.stdout[-500:]
    if p.stderr.strip():
        rec["stderr"] = p.stderr[-500:]
    return rec


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=str(Path(__file__).resolve().parents[2]))
    ap.add_argument("--libdir", required=True)
    ap.add_argument("--workdir", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    repo = Path(args.repo).resolve()
    libdir = Path(args.libdir).resolve()
    workdir = Path(args.workdir).resolve()
    workdir.mkdir(parents=True, exist_ok=True)
    harness_src = repo / HARNESS_SRC

    result = {
        "schema": "cyber.plan38.canary_source_mutation_campaign.v1",
        "plan": "38",
        "method": "single-site mutation of each guarded production invariant in a private copy; real recompile + run through the production canary harness",
        "repo": str(repo),
        "lib_sha256": sha256_file(libdir / "libcyber_harness.so"),
        "harness_source": HARNESS_SRC,
        "harness_source_sha256": sha256_file(harness_src),
        "baseline": {},
        "mutants": [],
        "counts": {},
        "ok": False,
    }

    # Baseline unmutated harness.
    base_exe = workdir / "plan38_canary_harness_base"
    comp = run(["g++", *cxx_flags(repo), str(harness_src), *link_flags(libdir),
                "-o", str(base_exe)], repo)
    result["baseline_compile"] = {"rc": comp.returncode,
                                 "stderr": comp.stderr[-2000:]}
    if comp.returncode != 0:
        result["status"] = "RED:baseline-harness-compile-failed"
        Path(args.out).write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
        print("baseline compile failed", comp.stderr, file=sys.stderr)
        return 1
    base_ok = 0
    for canary in CANARIES:
        rec = probe(base_exe, canary, repo)
        result["baseline"][canary] = rec
        if (rec.get("tripped") is True and rec.get("clean_control_passed") is True
                and rec.get("observed_token") == rec.get("expected_token")
                and rec.get("clean_control_token")not in (None, "", rec.get("expected_token"))):
            base_ok += 1
    result["counts"]["baseline_non_tautological"] = base_ok
    result["counts"]["baseline_total"] = len(CANARIES)

    mutant_killed = 0
    mutant_valid = 0
    for idx, mut in enumerate(MUTATIONS):
        canary = mut["canary"]
        target = repo / mut["file"]
        rec = {
            "canary": canary,
            "mutation_id": f"P38M_{idx + 1:02d}",
            "kind": mut["kind"],
            "file": mut["file"],
            "description": mut["desc"],
            "target_sha256_before": sha256_file(target),
        }
        source_text = target.read_text()
        occurrences = source_text.count(mut["old"])
        rec["snippet_occurrences"] = occurrences
        if occurrences != 1:
            rec["status"] = f"RED:mutation-snippet-occurrences:{occurrences}"
            result["mutants"].append(rec)
            continue
        mutated_text = source_text.replace(mut["old"], mut["new"], 1)
        mdir = workdir / rec["mutation_id"]
        if mdir.exists():
            shutil.rmtree(mdir)
        mdir.mkdir(parents=True)
        exe = mdir / "harness"
        compile_cmd = ["g++"]
        if mut["kind"] == "header":
            overlay = mdir / "include"
            overlay_target = overlay / mut["file"].removeprefix("include/")
            overlay_target.parent.mkdir(parents=True, exist_ok=True)
            overlay_target.write_text(mutated_text)
            rec["overlay_header"] = str(overlay_target)
            rec["mutated_file_sha256"] = hashlib.sha256(mutated_text.encode()).hexdigest()
            # The canary production gate lives in experiment_validation.cpp;
            # compile that TU against the mutated header overlay so the linked
            # symbol overriding the library really executes the weakened guard.
            driver_src = repo / "src/metrology/experiment_validation.cpp"
            obj = mdir / "experiment_validation_mutated.o"
            cc = run(["g++", *cxx_flags(repo, overlay), "-c", str(driver_src),
                      "-o", str(obj)], repo)
            rec["compile_mutant_object"] = {"rc": cc.returncode,
                                            "stderr": cc.stderr[-2000:]}
            if cc.returncode != 0:
                rec["status"] = "RED:mutation-compile-failed"
                result["mutants"].append(rec)
                continue
            compile_cmd += cxx_flags(repo, overlay)
            compile_cmd += [str(obj), str(harness_src), *link_flags(libdir),
                            "-o", str(exe)]
        else:
            mfile = mdir / target.name
            mfile.write_text(mutated_text)
            rec["mutated_file_sha256"] = hashlib.sha256(mutated_text.encode()).hexdigest()
            obj = mdir / (target.stem + ".o")
            cc = run(["g++", *cxx_flags(repo), "-c", str(mfile), "-o", str(obj)], repo)
            rec["compile_mutant_object"] = {"rc": cc.returncode,
                                            "stderr": cc.stderr[-2000:]}
            if cc.returncode != 0:
                rec["status"] = "RED:mutation-compile-failed"
                result["mutants"].append(rec)
                continue
            compile_cmd += cxx_flags(repo)
            compile_cmd += [str(obj), str(harness_src), *link_flags(libdir),
                            "-o", str(exe)]
        cc = run(compile_cmd, repo)
        rec["compile_mutant_harness"] = {"rc": cc.returncode,
                                         "stderr": cc.stderr[-2000:]}
        if cc.returncode != 0:
            rec["status"] = "RED:mutation-link-failed"
            result["mutants"].append(rec)
            continue
        mutant_rec = probe(exe, canary, repo)
        rec["mutant_probe"] = mutant_rec
        baseline = result["baseline"].get(canary, {})
        expected = baseline.get("expected_token")
        # The mutation is a valid kill of the canary's naive expectation when
        # the mutated guard no longer produces the expected token/trip.
        mutant_no_longer_trips = (
            mutant_rec.get("tripped") is not True
            or mutant_rec.get("observed_token") != expected
            or mutant_rec.get("clean_control_passed") is not True
        )
        rec["expected_token"] = expected
        rec["mutant_no_longer_trips_expected"] = mutant_no_longer_trips
        rec["guarded_invariant_load_bearing"] = (
            baseline.get("tripped") is True
            and baseline.get("clean_control_passed") is True
            and mutant_no_longer_trips
        )
        rec["status"] = ("PASS:guarded-invariant-load-bearing"
                         if rec["guarded_invariant_load_bearing"]
                         else "RED:mutant-did-not-change-canary-trip")
        mutant_valid += 1
        if rec["guarded_invariant_load_bearing"]:
            mutant_killed += 1
        result["mutants"].append(rec)

    result["counts"].update({
        "mutants_total": len(MUTATIONS),
        "mutants_compiled": mutant_valid,
        "mutants_load_bearing": mutant_killed,
        "mutants_unexpected_survivors": mutant_valid - mutant_killed,
    })
    result["ok"] = (base_ok == len(CANARIES) and
                    mutant_killed == len(CANARIES) and
                    mutant_valid == len(CANARIES))
    result["status"] = ("PASS:all-14-guards-load-bearing" if result["ok"]
                        else "RED:canary-mutation-campaign-incomplete")
    Path(args.out).write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(f"baseline_non_tautological={base_ok}/{len(CANARIES)}")
    print(f"mutants_load_bearing={mutant_killed}/{len(CANARIES)} "
          f"(compiled={mutant_valid}) status={result['status']}")
    for m in result["mutants"]:
        if not m.get("guarded_invariant_load_bearing"):
            print("  FAIL", m["mutation_id"], m["canary"], m.get("status"),
                  m.get("mutant_probe", {}).get("observed_token"),
                  m.get("mutant_probe", {}).get("tripped"))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
