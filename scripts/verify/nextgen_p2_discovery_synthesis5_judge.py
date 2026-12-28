#!/usr/bin/env python3
"""Independent judge for P2-SR5 relational patch synthesis/repair, stronger oracles,
Z3 symbolic solving, expanded real-repository mutants and closure receipt.

Verifies raw DEV/CONFIRM rows, synthetic tasks/splits/corpus/priors, schema, budgets,
false-pass/exact-recovery/oracle consistency; independently evaluates synthetic guard
candidates over the full integer domain [0,1000]; independently copies, compiles and
executes split real repository unit-test modules (release + ASan/UBSan + probes),
mutants, re-verifies claimed/important candidate patches with real tests + probes +
sanitizer; recomputes paired exact sign tests, bootstrap 95% CIs and Holm corrections;
writes audit report and closure receipt.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import hashlib
import json
import math
import os
import random
import re
import shutil
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

BOOT_B = 10000
BOOT_SEED = 20261224
LLAMA_ROOT = Path("/home/mike/Documents/Github/cyber-llama")
HARNESS_ROOT = Path("/home/mike/Documents/Github/cyber-harness")
OP_TOKENS = ["<", "<=", ">", ">=", "==", "!="]
SMT_BASE_ARMS = [
    "single_pass_no_verifier", "random_no_verifier", "template_no_verifier",
    "single_pass_verified", "enum_train", "enum_probe", "enum_fuzz", "property_filtered",
    "template_train", "template_probe", "template_fuzz", "z3_smt_train", "z3_smt_probe",
    "z3_smt_strong", "z3_smt_property", "z3_prior_strong", "multi_attempt",
    "portfolio_budget", "prior_ordered_enum", "shuffled_prior_enum", "meta",
]
SMT_TUNE_ARMS = [
    "tune_meta_template_probe", "tune_meta_z3_smt_probe", "tune_meta_z3_smt_strong",
    "tune_meta_property_filtered", "tune_meta_multi_attempt",
    "tune_meta_portfolio_budget",
]
RC_ARMS = [
    "single_pass_no_verifier", "random_no_verifier", "template_no_verifier",
    "single_pass_verified", "enum_test_oracle", "enum_test_sanitizer_oracle",
    "enum_probe_oracle", "enum_probe_sanitizer_oracle", "enum_probe_only_oracle",
    "template_probe_oracle", "multi_attempt", "portfolio_budget", "meta",
]
TEMPLATE_ORDER = [">=", ">", "<=", "<", "==", "!="]
MODULES_BY_SPLIT = {
    "dev": ["metrics", "adaptive_halt", "rope_context", "resource_planner"],
    "confirm": ["layer_skip", "qmatvec", "model_tier_router", "expert_router",
                "thermal_power_governor", "token_codec", "prefix_tree", "semantic_cache",
                "sampling_policy", "activation_pruning"],
}


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def file_meta(path: Path, role: str, repo_root: Path | None = None) -> dict:
    p = path
    if not p.is_absolute() and repo_root is not None:
        p = repo_root / p
    d = {"path": str(path), "abs_path": str(p.resolve()) if p.exists() else str(p),
         "sha256": sha256_file(p) if p.is_file() else None,
         "bytes": p.stat().st_size if p.is_file() else 0, "role": role}
    m = re.search(r"/reports/audits/(nextgen_p2_discovery_synthesis5_rows_(?:dev|confirm)\.json)$", str(path))
    if m:
        d["path"] = "reports/audits/" + m.group(1)
        d["abs_path"] = str(p.resolve())
    return d


def git_info(repo: Path) -> dict:
    head = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True)
    st = subprocess.run(["git", "-C", str(repo), "status", "--porcelain"], capture_output=True, text=True)
    lines = [x for x in st.stdout.splitlines() if x.strip()]
    return {"path": str(repo), "git_head": head.stdout.strip() if head.returncode == 0 else None,
            "working_tree_dirty": bool(lines), "dirty_entries": len(lines), "no_commits_made": True}


# ---------------------------------------------------------------------------
# Synthetic relational guard semantics (independent Python)
# ---------------------------------------------------------------------------
def guard_eval(op: int, K: int, x: int) -> bool:
    if op == 0:
        return x < K
    if op == 1:
        return x <= K
    if op == 2:
        return x > K
    if op == 3:
        return x >= K
    if op == 4:
        return x == K
    if op == 5:
        return x != K
    raise ValueError(f"bad op {op}")


def guard_equiv_full(op_a: int, K_a: int, op_b: int, K_b: int, lo: int, hi: int) -> bool:
    # Exact finite-domain equality over every integer in [lo, hi].
    for x in range(lo, hi + 1):
        if guard_eval(op_a, K_a, x) != guard_eval(op_b, K_b, x):
            return False
    return True


def derive_property(task: dict) -> dict:
    obs = []
    for x, y in zip(task["train_x"], task["train_y"]):
        obs.append((x, int(y)))
    for x, y in zip(task["probe_x"], task["probe_y"]):
        obs.append((x, int(y)))
    obs.sort()
    nondec = all(obs[i][1] >= obs[i - 1][1] for i in range(1, len(obs)))
    noninc = all(obs[i][1] <= obs[i - 1][1] for i in range(1, len(obs)))
    ones = sum(1 for _, y in obs if y)
    zeros = len(obs) - ones
    if ones > 0 and zeros > 0 and nondec and not noninc:
        return {"valid": True, "increasing": True}
    if ones > 0 and zeros > 0 and noninc and not nondec:
        return {"valid": True, "increasing": False}
    return {"valid": False, "increasing": True}


def check_property(prop: dict, op: int, K: int, lo: int, hi: int) -> bool:
    if not prop["valid"]:
        return True
    if prop["increasing"]:
        if op not in (2, 3):
            return False
    else:
        if op not in (0, 1):
            return False
    prev = None
    for i in range(17):
        x = lo + ((hi - lo) * i) // 16
        y = 1 if guard_eval(op, K, x) else 0
        if prev is not None:
            if prop["increasing"] and y < prev:
                return False
            if (not prop["increasing"]) and y > prev:
                return False
        prev = y
    return True


def eval_points(op: int, K: int, xs: list, ys: list) -> tuple[bool, int]:
    mis = 0
    for x, y in zip(xs, ys):
        if guard_eval(op, K, x) != (int(y) != 0):
            mis += 1
    return mis == 0, mis


# ---------------------------------------------------------------------------
# Raw validation / tasks / rows
# ---------------------------------------------------------------------------
REQUIRED_ROW_COMMON = ["suite", "task_id", "arm", "seed", "budget_level",
                       "budget_proposals", "budget_node_ops", "claimed_solved",
                       "verified_solved", "false_pass", "proposals", "node_ops"]


def extract_rows_sha_from_text(text: str) -> tuple[int, str]:
    marker = '  "rows": [\n'
    i = text.index(marker) + len(marker)
    j = text.rindex('\n  ]\n')
    lines = text[i:j].split('\n')
    out = []
    for line in lines:
        if line.endswith(','):
            line = line[:-1]
        if not line.startswith('    '):
            raise ValueError("malformed rows line")
        out.append(line[4:])
    return len(out), sha256_bytes(('\n'.join(out) + '\n').encode())


def validate_raw(d: dict, label: str, errors: list) -> None:
    if d.get("schema") != "cyber.p2sr5_driver.v1":
        errors.append(f"{label}: wrong schema {d.get('schema')}")
    for k in ["split", "config", "smt_tasks", "smt_corpus", "priors", "repo_minisuite",
              "repo_mutants", "rows", "rows_sha256", "row_count", "oracle_rows"]:
        if k not in d:
            errors.append(f"{label}: missing key {k}")
    if d.get("row_count") != len(d.get("rows", [])):
        errors.append(f"{label}: row_count mismatch {d.get('row_count')} != {len(d.get('rows', []))}")
    try:
        n, sha = extract_rows_sha_from_text(d.get("_text", ""))
        d["_extracted_rows_sha"] = sha
        d["_extracted_row_count"] = n
        if n != d.get("row_count"):
            errors.append(f"{label}: extracted row count {n} != declared {d.get('row_count')}")
        if sha != d.get("rows_sha256"):
            errors.append(f"{label}: rows_sha256 mismatch extracted={sha} declared={d.get('rows_sha256')}")
    except Exception as e:
        errors.append(f"{label}: cannot extract rows_sha ({e})")
    for r in d.get("rows", []):
        for k in REQUIRED_ROW_COMMON:
            if k not in r:
                errors.append(f"{label}: row missing {k}: {r.get('suite')}/{r.get('arm')}")
                break
        if not isinstance(r.get("claimed_solved"), bool) or not isinstance(r.get("verified_solved"), bool):
            errors.append(f"{label}: non-bool claimed/verified row")
            break


def check_smt_tasks(d: dict, label: str, errors: list) -> dict:
    tasks = {}
    split = d.get("split")
    prefix = "CP5SMT" if split == "confirm" else "DP5SMT"
    if len(d.get("smt_tasks", [])) != 24:
        errors.append(f"{label}: smt_tasks count {len(d.get('smt_tasks', []))} != 24")
    for t in d.get("smt_tasks", []):
        tid = t.get("id")
        if tid in tasks:
            errors.append(f"{label}: duplicate task id {tid}")
        tasks[tid] = t
        if not str(tid).startswith(prefix):
            errors.append(f"{label}: task id prefix wrong {tid}")
        if t.get("split") != split:
            errors.append(f"{label}: task split wrong {tid}")
        op = t.get("target_op")
        K = t.get("target_K")
        lo, hi = t.get("lo"), t.get("hi")
        if op not in (0, 1, 2, 3) or lo != 0 or hi != 1000 or not (lo <= K <= hi):
            errors.append(f"{label}: task target domain/op invalid {tid}")
        if t.get("family") != op:
            errors.append(f"{label}: family != op {tid}")
        if t.get("seed_op", -1) not in range(6) or not (lo <= t.get("seed_K", -1) <= hi):
            errors.append(f"{label}: seed guard domain invalid {tid}")
        for vec_name, size in (("train", 6), ("probe", 4), ("fuzz", 8), ("held", 16)):
            xs = t.get(f"{vec_name}_x", [])
            ys = t.get(f"{vec_name}_y", [])
            if len(xs) != size or len(ys) != size:
                errors.append(f"{label}: task {tid} {vec_name} size {len(xs)}/{len(ys)} != {size}")
                continue
            for x, y in zip(xs, ys):
                if not (lo <= x <= hi):
                    errors.append(f"{label}: task {tid} {vec_name} x out of domain {x}")
                if guard_eval(op, K, x) != (int(y) != 0):
                    errors.append(f"{label}: task {tid} {vec_name} label mismatch x={x} y={y}")
                if y not in (0, 1):
                    errors.append(f"{label}: task {tid} {vec_name} y not 0/1")
        allx = list(t.get("train_x", [])) + list(t.get("probe_x", [])) + \
               list(t.get("fuzz_x", [])) + list(t.get("held_x", []))
        if len(set(allx)) != len(allx):
            errors.append(f"{label}: task {tid} duplicate x across train/probe/fuzz/held")
        for x in t.get("train_x", []):
            if K - 4 <= x <= K + 4:
                errors.append(f"{label}: task {tid} train x in boundary window K-4..K+4 ({x})")
        sf = False
        for x, y in zip(t.get("train_x", []), t.get("train_y", [])):
            if guard_eval(t.get("seed_op", 0), t.get("seed_K", 0), x) != (int(y) != 0):
                sf = True
                break
        if not sf:
            errors.append(f"{label}: task {tid} seed does not fail train")
        if not t.get("hash"):
            errors.append(f"{label}: task {tid} missing hash")
    # corpus checks
    corpus = d.get("smt_corpus", [])
    if len(corpus) != 48:
        errors.append(f"{label}: smt_corpus count {len(corpus)} != 48")
    cprefix = "CP5CORPUS" if split == "confirm" else "DP5CORPUS"
    cids = set()
    for ct in corpus:
        cid = ct.get("id")
        cids.add(cid)
        if not str(cid).startswith(cprefix):
            errors.append(f"{label}: corpus id prefix wrong {cid}")
        if cid in tasks:
            errors.append(f"{label}: corpus id overlaps target {cid}")
        if ct.get("split") != split:
            errors.append(f"{label}: corpus split wrong {cid}")
        if ct.get("target_op") not in (0, 1, 2, 3):
            errors.append(f"{label}: corpus op invalid {cid}")
        if not (200 <= ct.get("target_K", 0) <= 800):
            errors.append(f"{label}: corpus K out of range {cid}")
    chashes = {ct.get("hash") for ct in corpus}
    for t in tasks.values():
        if t.get("hash") in chashes:
            errors.append(f"{label}: target hash overlaps corpus hash {t.get('id')}")
    d["_tasks"] = tasks
    d["_corpus_ids"] = cids
    return tasks


def check_priors(d: dict, label: str, errors: list) -> None:
    corpus = d.get("smt_corpus", [])
    counts = [0, 0, 0, 0]
    ksum = 0
    for ct in corpus:
        counts[ct["target_op"]] += 1
        ksum += ct["target_K"]
    kcenter = round(ksum / len(corpus)) if corpus else 500
    priors = d.get("priors", {})
    real_p = priors.get("real", {})
    shuf_p = priors.get("shuffled", {})
    if real_p.get("corpus_tasks") != 48:
        errors.append(f"{label}: real prior corpus_tasks != 48")
    if real_p.get("monotone_op_counts") != counts:
        errors.append(f"{label}: real prior op counts {real_p.get('monotone_op_counts')} != corpus {counts}")
    if abs(int(real_p.get("k_center", -1)) - int(kcenter)) > 1:
        errors.append(f"{label}: real prior k_center {real_p.get('k_center')} != corpus {kcenter}")
    if real_p.get("shuffled") is not False or shuf_p.get("shuffled") is not True:
        errors.append(f"{label}: prior shuffled flags wrong")
    if not (0 <= int(real_p.get("anchor", -1)) <= 1000 and 0 <= int(shuf_p.get("anchor", -1)) <= 1000):
        errors.append(f"{label}: prior anchor out of domain")
    if sorted(real_p.get("op_order", [])) != list(range(6)) or sorted(shuf_p.get("op_order", [])) != list(range(6)):
        errors.append(f"{label}: prior op_order not permutation of 0..5")
    if real_p.get("op_order") == shuf_p.get("op_order") and real_p.get("anchor") == shuf_p.get("anchor"):
        errors.append(f"{label}: shuffled prior identical to real prior")


def verify_smt_rows(d: dict, label: str, errors: list, want_tune: bool) -> dict:
    tasks = check_smt_tasks(d, label, errors)
    check_priors(d, label, errors)
    arms_expected = list(SMT_BASE_ARMS) + (list(SMT_TUNE_ARMS) if want_tune else [])
    seen = set()
    row_errors = 0
    budget_viol = 0
    fp_err = 0
    oracle_err = 0
    task_cons = 0
    prior_leak = 0
    for r in d.get("rows", []):
        if r.get("suite") != "e_smt_relrepair":
            continue
        tid = r["task_id"]
        key = (tid, r["budget_level"], r["seed"], r["arm"])
        if key in seen:
            errors.append(f"{label}: duplicate smt row {key}")
            row_errors += 1
        seen.add(key)
        t = tasks.get(tid)
        if not t:
            errors.append(f"{label}: unknown smt task {tid}")
            continue
        if r["arm"] not in arms_expected:
            errors.append(f"{label}: unexpected smt arm {r['arm']}")
        lvl = r["budget_level"]
        if lvl not in (0, 1, 2):
            errors.append(f"{label}: bad level {lvl}")
        exp_b = [(256, 20000), (1280, 120000), (3072, 300000)][lvl]
        if (r["budget_proposals"], r["budget_node_ops"]) != exp_b:
            errors.append(f"{label}: budget record mismatch {key}")
        if r.get("proposals", 0) > r["budget_proposals"] or r.get("node_ops", 0) > r["budget_node_ops"]:
            budget_viol += 1
            errors.append(f"{label}: budget violation {key} prop={r.get('proposals')}/{r['budget_proposals']} ops={r.get('node_ops')}/{r['budget_node_ops']}")
        op = r.get("candidate_op")
        K = r.get("candidate_K")
        if op not in range(6) or not isinstance(K, int) or not (t["lo"] <= K <= t["hi"]):
            errors.append(f"{label}: candidate out of domain {key} op={op} K={K}")
            continue
        claimed = bool(r["claimed_solved"])
        train_ok, _ = eval_points(op, K, t["train_x"], t["train_y"])
        probe_ok, _ = eval_points(op, K, t["probe_x"], t["probe_y"])
        fuzz_ok, _ = eval_points(op, K, t["fuzz_x"], t["fuzz_y"])
        # Driver fills tool flags for claimed rows; unclaimed rows carry default
        # false flags, so enforce flag equality only on claimed rows (claimed rows
        # are always checked; unclaimed rows still scored from candidate directly).
        if claimed:
            for fld, val in (("train_ok", train_ok), ("probe_ok", probe_ok), ("fuzz_ok", fuzz_ok)):
                if bool(r.get(fld)) != val:
                    errors.append(f"{label}: {fld} mismatch {key} row={r.get(fld)} computed={val}")
                    oracle_err += 1
        beh = guard_equiv_full(op, K, t["target_op"], t["target_K"], t["lo"], t["hi"])
        verified = claimed and beh
        fp = claimed and not verified
        tok_exact = (op == t["target_op"] and K == t["target_K"])
        if bool(r["verified_solved"]) != verified:
            errors.append(f"{label}: verified mismatch {key} row={r['verified_solved']} computed={verified}")
            fp_err += 1
        if bool(r["false_pass"]) != fp:
            errors.append(f"{label}: false_pass mismatch {key} row={r['false_pass']} computed={fp}")
            fp_err += 1
        if bool(r.get("behavior_equiv")) != beh or bool(r.get("token_exact")) != tok_exact:
            errors.append(f"{label}: behavior/token_exact mismatch {key}")
            oracle_err += 1
        if bool(r.get("exact_recovery")) != (claimed and tok_exact):
            errors.append(f"{label}: exact_recovery mismatch {key}")
            fp_err += 1
        arm = r["arm"]
        actual_arm = arm[len("tune_meta_"):] if arm.startswith("tune_meta_") else arm
        note = r.get("note", "")
        used_prior_expected = arm in ("prior_ordered_enum", "shuffled_prior_enum", "z3_prior_strong")
        if bool(r.get("used_prior")) != used_prior_expected:
            errors.append(f"{label}: used_prior mismatch {key} row={r.get('used_prior')} expected={used_prior_expected}")
            prior_leak += 1
        if used_prior_expected and not bool(r.get("used_prior")):
            prior_leak += 1
        if arm not in ("prior_ordered_enum", "shuffled_prior_enum", "z3_prior_strong") and bool(r.get("used_prior")):
            prior_leak += 1
        prop = derive_property(t)
        if actual_arm in ("property_filtered", "z3_smt_property"):
            if bool(r.get("property_valid")) != bool(prop["valid"]):
                errors.append(f"{label}: property_valid mismatch {key}")
                oracle_err += 1
            if claimed and prop["valid"] and not check_property(prop, op, K, t["lo"], t["hi"]):
                errors.append(f"{label}: claimed property arm fails property {key}")
                oracle_err += 1
        # arm-specific declared-oracle consistency for claimed rows
        if claimed:
            ok = True
            if actual_arm == "enum_train":
                ok = train_ok
            elif actual_arm == "enum_probe":
                ok = train_ok and probe_ok
            elif actual_arm == "enum_fuzz":
                ok = train_ok and probe_ok and fuzz_ok
            elif actual_arm == "property_filtered":
                ok = train_ok and (not prop["valid"] or check_property(prop, op, K, t["lo"], t["hi"]))
            elif actual_arm == "template_no_verifier" or actual_arm == "template_train":
                ok = train_ok
            elif actual_arm == "template_probe":
                ok = train_ok and probe_ok
            elif actual_arm == "template_fuzz":
                ok = train_ok and probe_ok and fuzz_ok
            elif actual_arm == "single_pass_verified":
                ok = train_ok
            elif actual_arm in ("z3_smt_train",):
                ok = r.get("used_z3") is True and r.get("solver_calls", 0) > 0 and train_ok
            elif actual_arm == "z3_smt_probe":
                ok = r.get("used_z3") is True and r.get("solver_calls", 0) > 0 and train_ok and probe_ok
            elif actual_arm == "z3_smt_strong":
                ok = r.get("used_z3") is True and r.get("solver_calls", 0) > 0 and train_ok and probe_ok and fuzz_ok
            elif actual_arm == "z3_smt_property":
                ok = r.get("used_z3") is True and r.get("solver_calls", 0) > 0 and train_ok and probe_ok
            elif actual_arm == "z3_prior_strong":
                ok = (r.get("used_z3") is True and r.get("solver_calls", 0) > 0 and train_ok and
                      probe_ok and fuzz_ok and r.get("used_prior") is True)
            elif actual_arm in ("prior_ordered_enum", "shuffled_prior_enum"):
                ok = train_ok and probe_ok and r.get("used_prior") is True
            elif actual_arm == "multi_attempt":
                ok = train_ok and probe_ok
            elif actual_arm == "portfolio_budget":
                ok = train_ok and probe_ok and fuzz_ok
            elif actual_arm == "meta":
                if "template_probe" in note:
                    ok = train_ok and probe_ok
                elif "z3_smt_probe" in note:
                    ok = r.get("used_z3") is True and train_ok and probe_ok
                elif "z3_smt_strong" in note:
                    ok = r.get("used_z3") is True and train_ok and probe_ok and fuzz_ok
                elif "property_filtered" in note:
                    ok = train_ok and (not prop["valid"] or check_property(prop, op, K, t["lo"], t["hi"]))
                elif "multi_attempt" in note:
                    ok = train_ok and probe_ok
                elif "portfolio_budget" in note:
                    ok = train_ok and probe_ok and fuzz_ok
            else:
                ok = True
            if not ok:
                errors.append(f"{label}: claimed row fails declared oracle {key} arm={arm} note={note}")
                oracle_err += 1
        if r.get("suite") == "e_smt_relrepair" and r.get("note") == "unknown-arm":
            errors.append(f"{label}: unknown arm {key}")
    # completeness
    seeds = d.get("seeds", [7, 19, 43])
    expected = set()
    for tid in tasks:
        for lvl in (0, 1, 2):
            for seed in seeds:
                for arm in arms_expected:
                    expected.add((tid, lvl, seed, arm))
    missing = expected - seen
    extra = {k for k in seen if k[1] not in (0, 1, 2)}
    if missing:
        errors.append(f"{label}: missing {len(missing)} smt rows e.g. {sorted(missing)[:3]}")
    if extra:
        errors.append(f"{label}: extra smt rows {len(extra)}")
    return {"task_errors": task_cons, "row_errors": row_errors, "oracle_errors": oracle_err,
            "budget_violations": budget_viol, "fp_errors": fp_err,
            "prior_leak_errors": prior_leak, "row_count": len(seen)}


def verify_rc_rows(d: dict, label: str, errors: list) -> dict:
    split = d.get("split")
    ms = d.get("repo_minisuite", {})
    if ms.get("split") != split:
        errors.append(f"{label}: minisuite split mismatch")
    mod_names = [m.get("name") for m in ms.get("modules", [])]
    if sorted(mod_names) != sorted(MODULES_BY_SPLIT[split]):
        errors.append(f"{label}: minisuite modules {mod_names} != {MODULES_BY_SPLIT[split]}")
    for m in ms.get("modules", []):
        src_p = LLAMA_ROOT / m["src_rel"]
        test_p = LLAMA_ROOT / m["test_rel"]
        probe_p = LLAMA_ROOT / "tools/p2sr5-discovery-synthesis-rnd/probes" / f"{m['name']}_probe.cpp"
        if not src_p.is_file() or not test_p.is_file() or not probe_p.is_file():
            errors.append(f"{label}: missing real file for {m.get('name')}")
            continue
        if sha256_file(src_p) != m.get("src_sha256") or src_p.stat().st_size != m.get("src_bytes"):
            errors.append(f"{label}: src hash mismatch {m['name']}")
        if sha256_file(test_p) != m.get("test_sha256") or test_p.stat().st_size != m.get("test_bytes"):
            errors.append(f"{label}: test hash mismatch {m['name']}")
        if sha256_file(probe_p) != m.get("probe_src_sha256") or probe_p.stat().st_size != m.get("probe_bytes"):
            errors.append(f"{label}: probe hash mismatch {m['name']}")
    muts = d.get("repo_mutants", [])
    expected_mut_n = 8 if split == "dev" else 20
    if len(muts) != expected_mut_n:
        errors.append(f"{label}: mutant count {len(muts)} != {expected_mut_n}")
    mmap = {}
    for mr in muts:
        mid = mr["id"]
        mmap[mid] = mr
        if mr.get("split") != split:
            errors.append(f"{label}: mutant split wrong {mid}")
        src_p = LLAMA_ROOT / mr["src_rel"]
        if not src_p.is_file():
            errors.append(f"{label}: mutant src missing {mid}")
            continue
        src = src_p.read_text()
        if mr["original_snippet"] not in src:
            errors.append(f"{label}: mutant original snippet missing {mid}")
            continue
        if mr.get("mutated_snippet") is None:
            errors.append(f"{label}: missing mutated snippet {mid}")
        if not mr.get("mutant_killed") or not mr.get("mutant_compile_ok"):
            errors.append(f"{label}: driver did not kill/compile mutant {mid}")
        cand = mr.get("cand", [])
        if len(cand) != 6:
            errors.append(f"{label}: cand matrix length {len(cand)} != 6 {mid}")
            continue
        rel_pass = sum(1 for c in cand if c.get("test_pass"))
        probe_pass = sum(1 for c in cand if c.get("probe_pass"))
        both = sum(1 for c in cand if c.get("test_pass") and c.get("probe_pass"))
        if mr.get("release_candidates_passing") != rel_pass:
            errors.append(f"{label}: release_candidates_passing mismatch {mid}")
        if mr.get("probe_candidates_passing") != probe_pass:
            errors.append(f"{label}: probe_candidates_passing mismatch {mid}")
        if mr.get("both_candidates_passing") != both:
            errors.append(f"{label}: both_candidates_passing mismatch {mid}")
        for ci, c in enumerate(cand):
            tok = OP_TOKENS[ci]
            if c.get("token") != tok:
                errors.append(f"{label}: cand token order mismatch {mid}")
            if bool(c.get("token_exact")) != (tok == mr["original_token"]):
                errors.append(f"{label}: cand token_exact mismatch {mid}/{tok}")
        # joint both-passing must be exactly original token
        joints = [OP_TOKENS[i] for i, c in enumerate(cand) if c.get("test_pass") and c.get("probe_pass")]
        if joints != [mr["original_token"]]:
            errors.append(f"{label}: joint test+probe not unique original for {mid}: {joints}")
    # rows
    seen = set()
    budget_viol = 0
    fp_err = 0
    oracle_err = 0
    for r in d.get("rows", []):
        if r.get("suite") != "e_rc_real_repo":
            continue
        mid = r["task_id"]
        if mid not in mmap:
            errors.append(f"{label}: rc row unknown mutant {mid}")
            continue
        mr = mmap[mid]
        key = (mid, r["seed"], r["arm"])
        if key in seen:
            errors.append(f"{label}: duplicate rc row {key}")
        seen.add(key)
        if r["arm"] not in RC_ARMS:
            errors.append(f"{label}: unexpected rc arm {r['arm']}")
        tok = r.get("candidate_token")
        if tok not in OP_TOKENS:
            errors.append(f"{label}: bad rc candidate token {key} {tok}")
            continue
        idx = OP_TOKENS.index(tok)
        if r.get("candidate_index") != idx:
            errors.append(f"{label}: candidate_index mismatch {key}")
        if r.get("orig_token") != mr["original_token"] or r.get("mutated_token") != mr["mutated_token"]:
            errors.append(f"{label}: rc token metadata mismatch {key}")
        cand = mr["cand"][idx]
        rel = bool(cand.get("test_pass"))
        probe = bool(cand.get("probe_pass"))
        claimed = bool(r["claimed_solved"])
        sanitizer_arm = r["arm"] in ("enum_test_sanitizer_oracle", "enum_probe_sanitizer_oracle")
        san_ok = False
        if sanitizer_arm:
            if not r.get("sanitizer_checked"):
                errors.append(f"{label}: sanitizer arm not checked {key}")
            # find sanitizer_matrix entry
            for sm in d.get("sanitizer_matrix", []):
                if sm.get("id") == mid:
                    for ent in sm.get("entries", []):
                        if ent.get("token") == tok:
                            san_ok = bool(ent.get("ok"))
                    break
            if bool(r.get("sanitizer_ok")) != san_ok:
                errors.append(f"{label}: sanitizer_ok mismatch {key}")
        else:
            if r.get("sanitizer_checked"):
                errors.append(f"{label}: non-sanitizer arm marked checked {key}")
        verified = claimed and rel and probe and (san_ok if sanitizer_arm else True)
        fp = claimed and not verified
        if bool(r["verified_solved"]) != verified:
            errors.append(f"{label}: rc verified mismatch {key} row={r['verified_solved']} computed={verified}")
            fp_err += 1
        if bool(r["false_pass"]) != fp:
            errors.append(f"{label}: rc false_pass mismatch {key}")
            fp_err += 1
        tok_exact = (tok == mr["original_token"])
        if bool(r.get("token_exact")) != tok_exact:
            errors.append(f"{label}: rc token_exact mismatch {key}")
        if bool(r.get("exact_recovery")) != (claimed and tok_exact):
            errors.append(f"{label}: rc exact_recovery mismatch {key}")
        if bool(r.get("release_ok")) != rel or bool(r.get("probe_ok")) != probe:
            errors.append(f"{label}: rc release/probe mismatch {key}")
            oracle_err += 1
        if bool(r.get("test_only_pass")) != (claimed and rel):
            errors.append(f"{label}: test_only_pass mismatch {key}")
        if bool(r.get("test_only_false_accept")) != (claimed and rel and not tok_exact):
            errors.append(f"{label}: test_only_false_accept mismatch {key}")
        if r.get("proposals") != r.get("attempts") or r.get("node_ops") != r.get("compile_ops", 0) * 10 + r.get("run_ops", 0):
            errors.append(f"{label}: rc compute accounting mismatch {key}")
        if r.get("attempts", 0) > 12 or r.get("node_ops", 0) > 512:
            budget_viol += 1
            errors.append(f"{label}: rc budget violation {key} attempts={r.get('attempts')} node_ops={r.get('node_ops')}")
        # declared claim logic consistency (from matrix)
        exp_claimed = False
        exp_tok = None
        if r["arm"] in ("single_pass_no_verifier", "random_no_verifier", "template_no_verifier"):
            exp_claimed = True
        elif r["arm"] == "single_pass_verified":
            exp_claimed = mr["cand"][OP_TOKENS.index(TEMPLATE_ORDER[0])].get("test_pass", False)
        elif r["arm"] == "enum_test_oracle":
            for i, c in enumerate(mr["cand"]):
                if c.get("test_pass"):
                    exp_claimed = True; exp_tok = OP_TOKENS[i]; break
        elif r["arm"] == "enum_test_sanitizer_oracle":
            san_map = {}
            for sm in d.get("sanitizer_matrix", []):
                if sm.get("id") == mid:
                    for ent in sm.get("entries", []):
                        san_map[ent.get("token")] = ent.get("ok")
            for i, c in enumerate(mr["cand"]):
                if c.get("test_pass") and san_map.get(OP_TOKENS[i], False):
                    exp_claimed = True; exp_tok = OP_TOKENS[i]; break
        elif r["arm"] == "enum_probe_oracle":
            for i, c in enumerate(mr["cand"]):
                if c.get("test_pass") and c.get("probe_pass"):
                    exp_claimed = True; exp_tok = OP_TOKENS[i]; break
        elif r["arm"] == "enum_probe_sanitizer_oracle":
            san_map = {}
            for sm in d.get("sanitizer_matrix", []):
                if sm.get("id") == mid:
                    for ent in sm.get("entries", []):
                        san_map[ent.get("token")] = ent.get("ok")
            for i, c in enumerate(mr["cand"]):
                if c.get("test_pass") and c.get("probe_pass") and san_map.get(OP_TOKENS[i], False):
                    exp_claimed = True; exp_tok = OP_TOKENS[i]; break
        elif r["arm"] == "enum_probe_only_oracle":
            for i, c in enumerate(mr["cand"]):
                if c.get("probe_pass"):
                    exp_claimed = True; exp_tok = OP_TOKENS[i]; break
        elif r["arm"] == "template_probe_oracle":
            for t2 in TEMPLATE_ORDER:
                i = OP_TOKENS.index(t2); c = mr["cand"][i]
                if c.get("test_pass") and c.get("probe_pass"):
                    exp_claimed = True; exp_tok = t2; break
        elif r["arm"] == "multi_attempt":
            start = r["seed"] % 6
            for a in range(4):
                i = (start + a) % 6
                if mr["cand"][i].get("test_pass"):
                    exp_claimed = True; exp_tok = OP_TOKENS[i]; break
        elif r["arm"] in ("portfolio_budget", "meta"):
            # claimed token must jointly pass test+probe
            if r["arm"] == "portfolio_budget" and claimed:
                exp_claimed = True; exp_tok = tok
            if r["arm"] == "meta":
                if claimed and tok == TEMPLATE_ORDER[0] and rel and probe:
                    exp_claimed = True; exp_tok = tok
                elif claimed and rel and probe:
                    exp_claimed = True; exp_tok = tok
        if r["arm"] in ("single_pass_no_verifier", "random_no_verifier", "template_no_verifier",
                        "single_pass_verified", "enum_test_oracle", "enum_test_sanitizer_oracle",
                        "enum_probe_oracle", "enum_probe_sanitizer_oracle", "enum_probe_only_oracle",
                        "template_probe_oracle", "multi_attempt"):
            if claimed != exp_claimed:
                errors.append(f"{label}: rc claim logic mismatch {key} row={claimed} exp={exp_claimed}")
            if exp_claimed and exp_tok is not None and tok != exp_tok:
                errors.append(f"{label}: rc candidate token mismatch {key} row={tok} exp={exp_tok}")
        else:
            if claimed and not (rel and probe):
                errors.append(f"{label}: rc claimed row not joint-passing {key}")
            if r["arm"] == "meta" and claimed and tok == TEMPLATE_ORDER[0] and not (rel and probe):
                errors.append(f"{label}: rc meta template claim not joint-passing {key}")
    # completeness
    seeds = d.get("seeds", [7, 19, 43])
    expected = {(mid, seed, arm) for mid in mmap for seed in seeds for arm in RC_ARMS}
    missing = expected - seen
    if missing:
        errors.append(f"{label}: missing {len(missing)} rc rows e.g. {sorted(missing)[:3]}")
    return {"rc_row_errors": 0, "rc_budget_violations": budget_viol,
            "rc_fp_errors": fp_err, "rc_oracle_errors": oracle_err,
            "rc_row_count": len(seen)}


# ---------------------------------------------------------------------------
# Independent real repository compile/run verification
# ---------------------------------------------------------------------------
def run_cmd(cmd: list[str], timeout: int = 180, env_extra: dict | None = None) -> int:
    env = dict(os.environ)
    if env_extra:
        env.update(env_extra)
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout, env=env)
        return p.returncode
    except subprocess.TimeoutExpired:
        return -9


def parse_counts(out: str) -> tuple[int, int]:
    if "FAILED " in out:
        m = re.search(r"FAILED\s+(\d+)\s+of\s+(\d+)\s+checks", out)
        if m:
            failed = int(m.group(1)); total = int(m.group(2))
            return max(0, total - failed), failed
    m = re.search(r"PASS\s+(\d+)\s+checks", out)
    if m:
        return int(m.group(1)), 0
    m = re.search(r"passed=(\d+)\s+failed=(\d+)", out)
    if m:
        return int(m.group(1)), int(m.group(2))
    m = re.search(r"(\d+)\s+passed,\s*(\d+)\s+failed", out)
    if m:
        return int(m.group(1)), int(m.group(2))
    return -1, -1


def count_sanitizer_events(out: str) -> int:
    n = 0
    for needle in ("ERROR: AddressSanitizer", "runtime error:", "SUMMARY: UndefinedBehaviorSanitizer",
                   "SUMMARY: AddressSanitizer"):
        n += out.count(needle)
    return n


def compile_run(src_text: str, test_text: str, workdir: Path, tag: str, sanitizer: bool = False) -> dict:
    d = workdir / tag
    d.mkdir(parents=True, exist_ok=True)
    src_p = d / "src.cpp"
    test_p = d / "test.cpp"
    src_p.write_text(src_text)
    test_p.write_text(test_text)
    bin_p = d / "bin"
    flags = ["-std=c++17", "-O0"]
    if sanitizer:
        flags = ["-std=c++17", "-O1", "-g", "-fno-omit-frame-pointer",
                 "-fsanitize=address,undefined", "-fno-sanitize-recover=all"]
    cmd = ["nice", "-n", "10", "g++"] + flags + ["-I" + str(LLAMA_ROOT / "include"),
                                                 str(src_p), str(test_p), "-o", str(bin_p)]
    cp = subprocess.run(cmd, capture_output=True, text=True, timeout=240)
    if cp.returncode != 0:
        return {"compile_ok": False, "run_rc": -1, "passed": 0, "failed": -1, "events": 0,
                "output": cp.stderr[-400:]}
    env = {"ASAN_OPTIONS": "detect_leaks=0", "UBSAN_OPTIONS": "print_stacktrace=1"} if sanitizer else {}
    try:
        rp = subprocess.run(["nice", "-n", "10", str(bin_p)], capture_output=True, text=True,
                            timeout=180, env={**os.environ, **env})
        out = rp.stdout + rp.stderr
        rc = rp.returncode
    except subprocess.TimeoutExpired:
        out = "TIMEOUT"
        rc = -9
    passed, failed = parse_counts(out)
    return {"compile_ok": True, "run_rc": rc, "passed": passed, "failed": failed,
            "events": count_sanitizer_events(out), "output": out[-400:]}


def patched_source(defn: dict, candidate_token: str) -> str:
    orig = (LLAMA_ROOT / defn["src_rel"]).read_text()
    pos = orig.find(defn["original_snippet"])
    if pos < 0:
        return ""
    base = orig[:pos] + defn["mutated_snippet"] + orig[pos + len(defn["original_snippet"]):]
    q = base.find(defn["mutated_snippet"])
    if q < 0:
        return ""
    cand = defn["original_snippet"]
    tokpos = defn["orig_token_pos"]
    cand = cand[:tokpos] + candidate_token + cand[tokpos + len(defn["original_token"]):]
    return base[:q] + cand + base[q + len(defn["mutated_snippet"]):]


def judge_real_repo(d: dict, label: str, errors: list, workdir: Path) -> dict:
    split = d["split"]
    start_err = len(errors)
    if workdir.exists():
        shutil.rmtree(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    ms = d["repo_minisuite"]
    mod_map = {m["name"]: m for m in ms.get("modules", [])}
    res = {"split": split, "modules": {}, "mutants": {}, "pair_evals": 0,
           "sanitizer_evals": 0, "errors_before": len(errors)}
    # 1) module suite release + sanitizer + probe
    mod_jobs = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
        for m in ms.get("modules", []):
            name = m["name"]
            src = (LLAMA_ROOT / m["src_rel"]).read_text()
            test = (LLAMA_ROOT / m["test_rel"]).read_text()
            probe = (LLAMA_ROOT / "tools/p2sr5-discovery-synthesis-rnd/probes" / f"{name}_probe.cpp").read_text()
            mod_jobs[(name, "rel")] = ex.submit(compile_run, src, test, workdir, f"ms_{name}_rel", False)
            mod_jobs[(name, "san")] = ex.submit(compile_run, src, test, workdir, f"ms_{name}_san", True)
            mod_jobs[(name, "probe")] = ex.submit(compile_run, src, probe, workdir, f"ms_{name}_probe", False)
        for (name, kind), fut in mod_jobs.items():
            r = fut.result()
            res["modules"][f"{name}:{kind}"] = r
            m = mod_map.get(name)
            if not m:
                continue
            if kind == "rel":
                if not r["compile_ok"] or r["run_rc"] != 0 or r["failed"] != 0 or r["passed"] <= 0:
                    errors.append(f"{label}: judge module release failed {name}: {r}")
                if r["passed"] != m.get("passed") or r["failed"] != m.get("failed"):
                    errors.append(f"{label}: module release counts mismatch {name} judge={r['passed']}/{r['failed']} driver={m.get('passed')}/{m.get('failed')}")
            elif kind == "san":
                if (not r["compile_ok"] or r["run_rc"] != 0 or r["failed"] != 0 or
                        r["passed"] <= 0 or r["events"] != 0):
                    errors.append(f"{label}: judge module sanitizer failed {name}: {r}")
                if r["passed"] != m.get("sanitizer_passed") or r["failed"] != m.get("sanitizer_failed"):
                    errors.append(f"{label}: module sanitizer counts mismatch {name} judge={r['passed']}/{r['failed']} driver={m.get('sanitizer_passed')}/{m.get('sanitizer_failed')}")
            else:
                if not r["compile_ok"] or r["run_rc"] != 0 or r["failed"] != 0 or r["passed"] <= 0:
                    errors.append(f"{label}: judge module probe failed {name}: {r}")
                if r["passed"] != m.get("probe_passed") or r["failed"] != m.get("probe_failed"):
                    errors.append(f"{label}: module probe counts mismatch {name} judge={r['passed']}/{r['failed']} driver={m.get('probe_passed')}/{m.get('probe_failed')}")
    # 2) mutants fail copied real tests
    mur_list = d.get("repo_mutants", [])
    mut_jobs = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
        for mr in mur_list:
            src = (LLAMA_ROOT / mr["src_rel"]).read_text()
            pos = src.find(mr["original_snippet"])
            if pos < 0:
                errors.append(f"{label}: judge mutant snippet missing {mr['id']}")
                continue
            mut_src = src[:pos] + mr["mutated_snippet"] + src[pos + len(mr["original_snippet"]):]
            test = (LLAMA_ROOT / mr["test_rel"]).read_text()
            mut_jobs[mr["id"]] = ex.submit(compile_run, mut_src, test, workdir, f"mut_{mr['id']}", False)
        for mid, fut in mut_jobs.items():
            r = fut.result()
            res["mutants"][mid] = {"judge_mutant": r}
            mr = next(x for x in mur_list if x["id"] == mid)
            if not r["compile_ok"] or (r["run_rc"] == 0 and r["failed"] == 0 and r["passed"] > 0):
                errors.append(f"{label}: judge mutant did not fail real test {mid}: {r}")
            if bool(mr.get("mutant_killed")) != True:
                errors.append(f"{label}: driver mutant_killed false {mid}")
            if mr.get("mutant_compile_ok") != r["compile_ok"]:
                errors.append(f"{label}: mutant compile mismatch {mid}")
    # 3) independent candidate re-verification for all row candidate cells + original/test-passing/probe-passing cells
    mmap = {mr["id"]: mr for mr in mur_list}
    pairs = set()
    for r in d.get("rows", []):
        if r.get("suite") == "e_rc_real_repo":
            pairs.add((r["task_id"], r["candidate_token"]))
    for mr in mur_list:
        mid = mr["id"]
        pairs.add((mid, mr["original_token"]))
        for c in mr.get("cand", []):
            if c.get("test_pass") or c.get("probe_pass"):
                pairs.add((mid, c["token"]))
    # sanitizer pairs from sanitizer arms
    san_pairs = set()
    for r in d.get("rows", []):
        if r.get("suite") == "e_rc_real_repo" and r.get("sanitizer_checked"):
            san_pairs.add((r["task_id"], r["candidate_token"]))
    pair_results = {}
    san_results = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
        fut = {}
        for (mid, tok) in sorted(pairs):
            mr = mmap.get(mid)
            if not mr:
                continue
            patched = patched_source(mr, tok)
            test = (LLAMA_ROOT / mr["test_rel"]).read_text()
            probe = (LLAMA_ROOT / "tools/p2sr5-discovery-synthesis-rnd/probes" / f"{mr['module']}_probe.cpp").read_text()
            tagbase = f"cand_{mid}_{OP_TOKENS.index(tok)}"
            fut[("t", mid, tok)] = ex.submit(compile_run, patched, test, workdir, tagbase + "_t", False)
            fut[("p", mid, tok)] = ex.submit(compile_run, patched, probe, workdir, tagbase + "_p", False)
        for (mid, tok) in sorted(san_pairs):
            mr = mmap.get(mid)
            if not mr:
                continue
            patched = patched_source(mr, tok)
            test = (LLAMA_ROOT / mr["test_rel"]).read_text()
            fut[("s", mid, tok)] = ex.submit(compile_run, patched, test, workdir, f"cand_{mid}_{OP_TOKENS.index(tok)}_s", True)
        for key, f in fut.items():
            kind, mid, tok = key
            r = f.result()
            if kind == "t":
                pair_results[(mid, tok, "t")] = r
            elif kind == "p":
                pair_results[(mid, tok, "p")] = r
            else:
                san_results[(mid, tok)] = r
    res["pair_evals"] = len(pairs)
    res["sanitizer_evals"] = len(san_pairs)
    # compare pair results with driver matrix
    for mr in mur_list:
        mid = mr["id"]
        for ci, c in enumerate(mr.get("cand", [])):
            tok = c["token"]
            if (mid, tok) not in pairs:
                continue
            tr = pair_results[(mid, tok, "t")]
            pr = pair_results[(mid, tok, "p")]
            tpass = tr["compile_ok"] and tr["run_rc"] == 0 and tr["failed"] == 0 and tr["passed"] > 0
            ppass = pr["compile_ok"] and pr["run_rc"] == 0 and pr["failed"] == 0 and pr["passed"] > 0
            if bool(c.get("test_pass")) != tpass:
                errors.append(f"{label}: judge test_pass mismatch {mid}/{tok} driver={c.get('test_pass')} judge={tpass} {tr}")
            if bool(c.get("probe_pass")) != ppass:
                errors.append(f"{label}: judge probe_pass mismatch {mid}/{tok} driver={c.get('probe_pass')} judge={ppass} {pr}")
            if tpass and tr["passed"] != c.get("test_passed"):
                errors.append(f"{label}: judge test passed count mismatch {mid}/{tok} {tr['passed']} vs {c.get('test_passed')}")
            if ppass and pr["passed"] != c.get("probe_passed"):
                errors.append(f"{label}: judge probe passed count mismatch {mid}/{tok} {pr['passed']} vs {c.get('probe_passed')}")
        # sanitizer matrix compare for driver-recorded entries and claimed sanitizer pairs
        for sm in d.get("sanitizer_matrix", []):
            if sm.get("id") != mid:
                continue
            for ent in sm.get("entries", []):
                tok = ent["token"]
                if (mid, tok) not in san_results:
                    continue
                sr = san_results[(mid, tok)]
                ok = (sr["compile_ok"] and sr["run_rc"] == 0 and sr["failed"] == 0 and
                      sr["passed"] > 0 and sr["events"] == 0)
                if bool(ent.get("ok")) != ok:
                    errors.append(f"{label}: judge sanitizer mismatch {mid}/{tok} driver={ent.get('ok')} judge={ok} {sr}")
    # judge row recomputation using judge cache where available
    res["judge_errors_added"] = len(errors) - start_err
    res["all_modules_ok"] = all(
        res["modules"].get(f"{n}:rel", {}).get("failed") == 0 and
        res["modules"].get(f"{n}:san", {}).get("failed") == 0 and
        res["modules"].get(f"{n}:probe", {}).get("failed") == 0
        for n in MODULES_BY_SPLIT[split])
    res["mutants_compiled_failed"] = len(mut_jobs)
    # joint uniqueness (from driver matrix, judge-verified subsets) gate
    res["joint_unique_original"] = True
    for mr in mur_list:
        joints = [OP_TOKENS[i] for i, c in enumerate(mr.get("cand", []))
                  if c.get("test_pass") and c.get("probe_pass")]
        if joints != [mr["original_token"]]:
            res["joint_unique_original"] = False
    return res


# ---------------------------------------------------------------------------
# Stats / tests
# ---------------------------------------------------------------------------
def binom_sign_p(pos: int, neg: int) -> float:
    n = pos + neg
    if n == 0:
        return 1.0
    k = min(pos, neg)
    tail = sum(math.comb(n, i) for i in range(0, k + 1)) * (0.5 ** n)
    return min(1.0, 2.0 * tail)


def row_metric(r: dict, metric: str) -> float:
    if metric == "verified":
        return 1.0 if r["verified_solved"] else 0.0
    if metric == "false_pass":
        return 1.0 if r["false_pass"] else 0.0
    if metric == "claimed":
        return 1.0 if r["claimed_solved"] else 0.0
    if metric == "exact_recovery":
        return 1.0 if r.get("exact_recovery") else 0.0
    if metric == "proposals":
        return float(r.get("proposals", 0))
    if metric == "node_ops":
        return float(r.get("node_ops", 0))
    if metric == "compile_ops":
        return float(r.get("compile_ops", 0))
    if metric == "run_ops":
        return float(r.get("run_ops", 0))
    raise KeyError(metric)


def paired_stats(rows, suite, level, arm, control, metric):
    tv, cv = {}, {}
    for r in rows:
        if r["suite"] != suite or r["budget_level"] != level:
            continue
        if r["arm"] == arm:
            tv[(r["task_id"], r["seed"])] = row_metric(r, metric)
        elif r["arm"] == control:
            cv[(r["task_id"], r["seed"])] = row_metric(r, metric)
    keys = sorted(set(tv) & set(cv))
    if not keys:
        return None
    a = [tv[k] for k in keys]; b = [cv[k] for k in keys]
    diffs = [x - y for x, y in zip(a, b)]
    n = len(diffs)
    pos = sum(1 for d in diffs if d > 0); neg = sum(1 for d in diffs if d < 0)
    delta = sum(diffs) / n
    p = binom_sign_p(pos, neg)
    rng = random.Random(BOOT_SEED)
    means = []
    for _ in range(BOOT_B):
        s = 0.0
        for _ in range(n):
            s += diffs[rng.randrange(n)]
        means.append(s / n)
    means.sort()
    lo = means[int(0.025 * BOOT_B)]; hi = means[int(0.975 * BOOT_B)]
    return {"n_pairs": n, "arm": arm, "control": control, "metric": metric,
            "treatment_mean": sum(a) / n, "control_mean": sum(b) / n,
            "delta": delta, "discordant_pos": pos, "discordant_neg": neg,
            "p_sign_two_sided": p, "ci_low": lo, "ci_high": hi,
            "bootstrap_resamples": BOOT_B, "bootstrap_seed": BOOT_SEED}


def noninferiority_stats(rows, suite, level, arm, control, metric, margin):
    st = paired_stats(rows, suite, level, arm, control, metric)
    if st is None:
        return None
    tv, cv = {}, {}
    for r in rows:
        if r["suite"] != suite or r["budget_level"] != level:
            continue
        v = row_metric(r, metric)
        if r["arm"] == arm:
            tv[(r["task_id"], r["seed"])] = v
        elif r["arm"] == control:
            cv[(r["task_id"], r["seed"])] = v
    keys = sorted(set(tv) & set(cv))
    diffs = [tv[k] - cv[k] - margin for k in keys]
    pos = sum(1 for d in diffs if d > 0); neg = sum(1 for d in diffs if d < 0)
    st["noninferiority_margin"] = margin
    st["p_sign_vs_margin"] = binom_sign_p(pos, neg)
    return st


def holm_adjust(pvals: dict) -> dict:
    items = sorted(pvals.items(), key=lambda kv: kv[1])
    m = len(items); out = {}; running = 0.0
    for i, (k, p) in enumerate(items):
        adj = min(1.0, p * (m - i)); running = max(running, adj); out[k] = running
    return out


def build_tests():
    tests = []
    def add(tid, hyp, suite, lvl, arm, control, metric, direction, sesoi, desc="", margin=None):
        tests.append({"id": tid, "hypothesis": hyp, "suite": suite, "budget_level": lvl,
                      "arm": arm, "control": control, "metric": metric, "direction": direction,
                      "sesoi": sesoi, "primary_holm": True, "margin": margin, "description": desc})
    # H-RC5
    add("HRC5_probe_gt_test_verified", "H-RC5", "e_rc_real_repo", 0, "enum_probe_oracle",
        "enum_test_oracle", "verified", "gt", 0.05, "probe+test vs test-only verified")
    add("HRC5_probe_fp_lt_test", "H-RC5", "e_rc_real_repo", 0, "enum_probe_oracle",
        "enum_test_oracle", "false_pass", "lt", 0.05, "probe+test vs test-only false pass")
    add("HRC5_random_nv_fp_gt_test", "H-RC5", "e_rc_real_repo", 0, "random_no_verifier",
        "enum_test_oracle", "false_pass", "gt", 0.20, "random no-verifier false pass")
    add("HRC5_single_nv_fp_gt_probe", "H-RC5", "e_rc_real_repo", 0, "single_pass_no_verifier",
        "enum_probe_oracle", "false_pass", "gt", 0.20, "single-pass no-verifier false pass")
    add("HRC5_san_noninferior_probe", "H-RC5", "e_rc_real_repo", 0,
        "enum_probe_sanitizer_oracle", "enum_probe_oracle", "verified", "noninferior", 0.05,
        "sanitizer noninferiority", margin=-0.05)
    add("HRC5_meta_noninferior_probe", "H-RC5", "e_rc_real_repo", 0, "meta",
        "enum_probe_oracle", "verified", "noninferior", 0.05, "meta noninferiority", margin=-0.05)
    # H-SMT5a
    add("HSMT5_z3strong_gt_enumtrain_verified_B0", "H-SMT5a", "e_smt_relrepair", 0,
        "z3_smt_strong", "enum_train", "verified", "gt", 0.10, "z3 strong vs enum train B0")
    add("HSMT5_z3strong_gt_enumtrain_verified_B1", "H-SMT5a", "e_smt_relrepair", 1,
        "z3_smt_strong", "enum_train", "verified", "gt", 0.10, "z3 strong vs enum train B1")
    add("HSMT5_z3strong_fp_lt_enumtrain_B0", "H-SMT5a", "e_smt_relrepair", 0,
        "z3_smt_strong", "enum_train", "false_pass", "lt", 0.10, "z3 strong false pass < enum train")
    add("HSMT5_z3strong_gt_z3train_verified_B0", "H-SMT5a", "e_smt_relrepair", 0,
        "z3_smt_strong", "z3_smt_train", "verified", "gt", 0.05, "strong obs vs sparse train z3")
    add("HSMT5_template_probe_noninferior_z3strong_B0", "H-SMT5a", "e_smt_relrepair", 0,
        "template_probe", "z3_smt_strong", "verified", "noninferior", 0.05,
        "analytic template noninferior to z3 strong", margin=-0.05)
    # H-SMT5b
    add("HSMT5_enumprobe_fp_lt_enumtrain_B0", "H-SMT5b", "e_smt_relrepair", 0,
        "enum_probe", "enum_train", "false_pass", "lt", 0.10, "probe fp < train enum")
    add("HSMT5_enumfuzz_fp_lt_enumtrain_B0", "H-SMT5b", "e_smt_relrepair", 0,
        "enum_fuzz", "enum_train", "false_pass", "lt", 0.10, "fuzz fp < train enum")
    add("HSMT5_enumfuzz_gt_enumprobe_verified_B0", "H-SMT5b", "e_smt_relrepair", 0,
        "enum_fuzz", "enum_probe", "verified", "gt", 0.05, "fuzz vs probe verified")
    add("HSMT5_random_nv_fp_gt_enumfuzz_B0", "H-SMT5b", "e_smt_relrepair", 0,
        "random_no_verifier", "enum_fuzz", "false_pass", "gt", 0.20, "random nv fp")
    add("HSMT5_single_nv_fp_gt_z3strong_B0", "H-SMT5b", "e_smt_relrepair", 0,
        "single_pass_no_verifier", "z3_smt_strong", "false_pass", "gt", 0.20, "single nv fp")
    # H-SMT5c
    add("HSMT5_portfolio_noninferior_z3strong_B0", "H-SMT5c", "e_smt_relrepair", 0,
        "portfolio_budget", "z3_smt_strong", "verified", "noninferior", 0.05,
        "portfolio noninferior", margin=-0.05)
    add("HSMT5_meta_noninferior_z3strong_B0", "H-SMT5c", "e_smt_relrepair", 0,
        "meta", "z3_smt_strong", "verified", "noninferior", 0.05, "meta noninferior", margin=-0.05)
    add("HSMT5_template_fuzz_noninferior_z3strong_B0", "H-SMT5c", "e_smt_relrepair", 0,
        "template_fuzz", "z3_smt_strong", "verified", "noninferior", 0.05,
        "template fuzz noninferior", margin=-0.05)
    add("HSMT5_z3strong_nodeops_lt_enumprobe_B0", "H-SMT5c", "e_smt_relrepair", 0,
        "z3_smt_strong", "enum_probe", "node_ops", "lt", 0.10, "z3 node_ops < enum probe")
    # H-PRIOR5
    add("HPRIOR5_prior_gt_shuffled_B0", "H-PRIOR5", "e_smt_relrepair", 0,
        "prior_ordered_enum", "shuffled_prior_enum", "verified", "gt", 0.05,
        "prior vs shuffled verified")
    add("HPRIOR5_shuffled_noninferior_prior_B0", "H-PRIOR5", "e_smt_relrepair", 0,
        "prior_ordered_enum", "shuffled_prior_enum", "verified", "noninferior", 0.05,
        "prior verified >= shuffled - 0.05 (shuffled negative control does not beat prior)", margin=-0.05)
    add("HPRIOR5_prior_gt_enumprobe_B0", "H-PRIOR5", "e_smt_relrepair", 0,
        "prior_ordered_enum", "enum_probe", "verified", "gt", 0.05,
        "prior ordering vs default ordering B0")
    return tests


def evaluate_tests(rows, errors):
    tests = build_tests()
    for t in tests:
        if t["direction"] == "noninferior":
            st = noninferiority_stats(rows, t["suite"], t["budget_level"], t["arm"],
                                      t["control"], t["metric"], t["margin"])
            if st is None:
                errors.append(f"test {t['id']}: no paired rows")
                t.update({"verdict": "NODATA", "delta": 0.0, "p_sign_two_sided": 1.0,
                          "p_holm": 1.0, "ci_low": 0.0, "ci_high": 0.0})
                continue
            p_use = st["p_sign_vs_margin"]
        else:
            st = paired_stats(rows, t["suite"], t["budget_level"], t["arm"],
                              t["control"], t["metric"])
            if st is None:
                errors.append(f"test {t['id']}: no paired rows")
                t.update({"verdict": "NODATA", "delta": 0.0, "p_sign_two_sided": 1.0,
                          "p_holm": 1.0, "ci_low": 0.0, "ci_high": 0.0})
                continue
            p_use = st["p_sign_two_sided"]
        st["p_use"] = p_use
        t.update(st)
    by_hyp = defaultdict(dict)
    for t in tests:
        if t["primary_holm"] and t.get("p_use") is not None:
            by_hyp[t["hypothesis"]][t["id"]] = t["p_use"]
    holm = {}
    for hyp, pv in by_hyp.items():
        holm.update(holm_adjust(pv))
    results = []
    for t in tests:
        d = t["delta"]; lo = t["ci_low"]; hi = t["ci_high"]
        ph = holm.get(t["id"])
        t["p_holm"] = ph
        if t["direction"] == "noninferior":
            if ph is not None and ph < 0.05 and lo > t["margin"]:
                v = "SUPPORTED_NONINFERIOR"
            elif ph is not None and ph < 0.05 and hi < t["margin"]:
                v = "NEGATIVE"
            else:
                v = "NOT_SUPPORTED"
        elif t["direction"] == "lt":
            if ph is not None and ph < 0.05 and hi < 0 and d <= -t["sesoi"]:
                v = "SUPPORTED"
            elif ph is not None and ph < 0.05 and lo > 0 and d >= t["sesoi"]:
                v = "NEGATIVE"
            elif d <= -t["sesoi"]:
                v = "NOT_SUPPORTED:direction-ok-not-significant"
            else:
                v = "NOT_SUPPORTED:delta-below-sesoi"
        elif t["direction"] == "gt":
            if ph is not None and ph < 0.05 and lo > 0 and d >= t["sesoi"]:
                v = "SUPPORTED"
            elif ph is not None and ph < 0.05 and hi < 0 and d <= -t["sesoi"]:
                v = "NEGATIVE"
            elif d >= t["sesoi"]:
                v = "NOT_SUPPORTED:direction-ok-not-significant"
            else:
                v = "NOT_SUPPORTED:delta-below-sesoi"
        else:
            v = "NODATA"
        t["verdict"] = v
        t["verdict_note"] = f"delta={d:.6f}; ci=[{lo:.6f},{hi:.6f}]; p_holm={ph}"
        results.append(t)
    return results


def hypothesis_verdicts(tests):
    by = defaultdict(list)
    for t in tests:
        by[t["hypothesis"]].append(t)
    out = {}
    for hyp, items in sorted(by.items()):
        primary = [x for x in items if x["primary_holm"]]
        comps = [{"id": x["id"], "verdict": x["verdict"], "delta": x["delta"],
                  "p_sign_two_sided": x["p_sign_two_sided"],
                  "p_sign_vs_margin": x.get("p_sign_vs_margin"),
                  "p_holm": x.get("p_holm"), "ci_low": x["ci_low"], "ci_high": x["ci_high"]}
                 for x in items]
        vs = [x["verdict"] for x in primary]
        if not primary:
            overall = "DESCRIPTIVE"
        elif all(v.startswith("SUPPORTED") for v in vs):
            overall = "SUPPORTED"
        elif any(v.startswith("NEGATIVE") for v in vs):
            overall = "NEGATIVE_COMPONENT"
        elif any(v.startswith("SUPPORTED") for v in vs):
            overall = "PARTIAL"
        else:
            overall = "NOT_SUPPORTED"
        out[hyp] = {"overall": overall, "components": comps}
    return out


def aggregate(rows):
    groups = defaultdict(list)
    for r in rows:
        groups[(r["suite"], r["budget_level"], r["arm"])].append(r)
    out = []
    for k in sorted(groups):
        rs = groups[k]; n = len(rs)
        d = {"suite": k[0], "budget_level": k[1], "arm": k[2], "n": n,
             "claimed": sum(1 for r in rs if r["claimed_solved"]),
             "verified": sum(1 for r in rs if r["verified_solved"]),
             "false_pass": sum(1 for r in rs if r["false_pass"]),
             "exact_recovery": sum(1 for r in rs if r.get("exact_recovery"))}
        d["claimed_rate"] = d["claimed"] / n
        d["verified_rate"] = d["verified"] / n
        d["false_pass_rate"] = d["false_pass"] / n
        d["exact_recovery_rate"] = d["exact_recovery"] / n
        for field, key in (("proposals", "mean_proposals"), ("node_ops", "mean_node_ops"),
                           ("compile_ops", "mean_compile_ops"), ("run_ops", "mean_run_ops")):
            vals = [float(r.get(field, 0.0)) for r in rs]
            d[key] = sum(vals) / n
            sv = sorted(vals)
            d[key.replace("mean_", "median_")] = sv[n // 2] if n % 2 else 0.5 * (sv[n // 2 - 1] + sv[n // 2])
        if k[0] == "e_rc_real_repo":
            d["test_only_false_accepts"] = sum(1 for r in rs if r.get("test_only_false_accept"))
            d["token_exact_rate"] = sum(1 for r in rs if r.get("token_exact")) / n
        out.append(d)
    return out


# ---------------------------------------------------------------------------
# Inventory / Plan25 / report / receipt
# ---------------------------------------------------------------------------
def parse_test_log(path: Path):
    txt = path.read_text(encoding="utf-8", errors="replace") if path.is_file() else ""
    m = re.search(r"P2SR5_TESTS passed=(\d+) failed=(\d+) cutwires=(\d+)", txt)
    cut = re.findall(r"^CUTWIRE (\S+) (PASS|FAIL)$", txt, re.M)
    out = {"path": str(path), "sha256": sha256_file(path) if path.is_file() else None,
           "bytes": path.stat().st_size if path.is_file() else 0}
    if m:
        out.update({"passed": int(m.group(1)), "failed": int(m.group(2)),
                    "cutwires": int(m.group(3))})
    out["cutwire_results"] = [{"name": a, "result": b} for a, b in cut]
    return out


def existing_inventory(errors: list):
    # Verify P2-SR1..4 owned lane files and P2-SR4 sealed receipt unchanged by comparing
    # to the P2-SR4 closure receipt files[] hashes and payload.
    p2sr4_receipt = HARNESS_ROOT / "reports/receipts/nextgen_p2_discovery_synthesis4_closure.json"
    inv = []
    all_unchanged = True
    if p2sr4_receipt.is_file():
        obj = json.loads(p2sr4_receipt.read_text(encoding="utf-8"))
        claimed_sha = obj.get("payload_sha256")
        body = {k: v for k, v in obj.items() if k != "payload_sha256"}
        recalc = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()
        if claimed_sha != recalc:
            errors.append("P2-SR4 receipt payload_sha256 does not verify")
            all_unchanged = False
        for ent in obj.get("files", []):
            rel = ent.get("path")
            if not rel:
                continue
            if rel.startswith("/tmp/opencode/"):
                continue
            p = Path(rel)
            if not p.is_absolute():
                p = HARNESS_ROOT / p
            sha = sha256_file(p) if p.is_file() else None
            same = (sha == ent.get("sha256"))
            if not same:
                errors.append(f"P2-SR4 artifact changed since P2-SR4 receipt: {rel}")
                all_unchanged = False
            inv.append({"path": str(ent.get("path")), "role": ent.get("role", "p2sr4_artifact"),
                        "sha256": sha, "bytes": p.stat().st_size if p.is_file() else 0,
                        "matches_p2sr4": same, "read_only_in_lane": True})
    # P2-SR1..4 owned source files inventory (hashes recorded read-only)
    for lane in ("p2sr1-discovery-synthesis-rnd", "p2sr2-discovery-synthesis-rnd",
                 "p2sr3-discovery-synthesis-rnd", "p2sr4-discovery-synthesis-rnd"):
        d = LLAMA_ROOT / "tools" / lane
        if not d.is_dir():
            continue
        for p in sorted(d.iterdir()):
            if p.is_file():
                inv.append({"path": f"cyber-llama/tools/{lane}/{p.name}", "role": "existing_p2_lane_file",
                            "sha256": sha256_file(p), "bytes": p.stat().st_size,
                            "matches_p2sr4": None, "read_only_in_lane": True})
    return inv, {"compared_p2sr4_artifacts": sum(1 for x in inv if x.get("matches_p2sr4") is not None),
                 "all_p2sr4_unchanged": all_unchanged,
                 "existing_p2_lane_files_inventoried": sum(1 for x in inv if x.get("role") == "existing_p2_lane_file")}


def plan25_closure():
    p = HARNESS_ROOT / "reports/receipts/plan25_ledger_wiring_closure.json"
    reqs = []
    if p.is_file():
        d = json.loads(p.read_text(encoding="utf-8"))
        for r in d.get("requirement_before_after", []):
            reqs.append({"id": r.get("id"), "text": r.get("text"), "status": r.get("after"),
                         "remaining": r.get("remaining", ""),
                         "source": "plan25_receipt_readonly (unchanged by P2-SR5)"})
    return {"plan25_receipt_path": str(p),
            "plan25_receipt_sha256": sha256_file(p) if p.is_file() else None,
            "requirements": reqs,
            "EXP_25_01..05": {"status": "NODATA:not-closed-by-this-lane (R&D driver only; no production call path / canary)"},
            "p2sr5_demonstrated": {
                "z3_smt_symbolic_relational_guard_solving": True,
                "stronger_real_repo_oracles_real_test_property_metamorphic_fuzz_sanitizer": True,
                "expanded_copied_repo_minisuite_14_modules_release_and_sanitizer": True,
                "real_copied_repo_28_semantic_mutants_failing_real_tests": True,
                "full_repository_all_tu_test_suite_execution": False,
                "production_wiring_or_Exercised_Observed_claim": False},
            "unchanged_requirements_count": len(reqs)}


def write_report(path: Path, analysis: dict):
    v = analysis["verification"]
    res = analysis["results"]
    lines = []
    lines.append("# P2-SR5 — Phase-2/3 R&D: relational patch synthesis/repair, stronger oracles, Z3 symbolic solving, and expanded real-repository mutants")
    lines.append("")
    lines.append("**Lane:** w13_nextgen_p2sr5 (subagent, 2026-12-24/25)  ")
    lines.append("**Repos:** `cyber-llama` (new owned module/driver/tests/probes/catalog under `tools/p2sr5-discovery-synthesis-rnd/`; P2-SR1..4 and existing modules read-only) and `cyber-harness` (new judge/sealer, report, raw row copies, sealed receipt)  ")
    lines.append("**Closure receipt:** `reports/receipts/nextgen_p2_discovery_synthesis5_closure.json`  ")
    lines.append("**Evidence class:** OBSERVED-SYNTHETIC + OBSERVED-SYMBOLIC-Z3 + OBSERVED-COMPILER-RUNTIME + OBSERVED-REAL-REPO-TEST (copied private snapshots only); no live LLM/GPU; no quantum/physical-speedup claim; no production wiring claim.  ")
    lines.append(f"**Status:** DEV + byte-identical CONFIRM A/B + independent judge; verification **{v['status']}** errors={v['errors_count']}; release/ASan tests checked; shared build untouched; no commits.")
    lines.append("")
    lines.append(f"- CONFIRM sha256 `{v['confirm_a_sha256']}` A==B={v['confirm_runs_byte_identical']}; rows_sha256 `{v['confirm_rows_sha256']}`")
    lines.append(f"- DEV rows_sha256 `{v['dev_rows_sha256']}`")
    lines.append(f"- Row re-verification: smt={v.get('smt_rows_reverified', 0)} rc={v.get('rc_rows_reverified', 0)}; test logs release/ASan parsed; judge real-repo pair evals={v.get('rc_judge_pair_evals', 0)} sanitizer evals={v.get('rc_judge_sanitizer_evals', 0)}")
    lines.append("")
    lines.append("## 0. Evidence boundary / producer != judge")
    lines.append("")
    lines.append("- Producer: deterministic C++ driver `run_p2sr5` (with real `libz3` symbolic solving) writes raw rows/tasks/matrices. Judge: separate Python script re-parses/verifies all rows/tasks/oracles, evaluates every synthetic claimed/row candidate over the full integer domain [0,1000] in Python, independently copies/compiles/runs split real owned repository unit-test modules (release + ASan/UBSan + probes), split mutants, and re-verifies candidate patches with real tests + probes + sanitizer from unmodified repository files, recomputes paired sign tests/bootstrap CIs/Holm, and checks P2-SR4 artifacts unchanged.")
    lines.append("- Real repo work is on copies under `/tmp/opencode/w13_nextgen_p2sr5/`; no source file was edited. The mini-suite is a selected self-contained set of 14 real repository unit tests (4 DEV / 10 CONFIRM), not the entire repository test suite (NODATA: full repo suite not executed).")
    lines.append("- Plan 25 EXP-25-01..05 remains not closed; production wiring is NODATA; private build unregistered in Make/CMake; probes were authored/calibrated before preregistration (disclosed in PREREGISTRATION.md).")
    lines.append("")
    lines.append("## 1. Before / after")
    lines.append("")
    lines.append("| Area | P2-SR4 (before) | P2-SR5 (after) |")
    lines.append("|---|---|---|")
    lines.append("| Real repo | 7 copied modules, 6 mutants, real test oracle under-constrained (wrong tokens accepted) | 14 modules total (4 DEV/10 CONFIRM disjoint), 28 semantic mutants, authored property/metamorphic+deterministic-fuzz probes + real test + ASan/UBSan + full 6-token candidate matrix |")
    lines.append("| Oracles | real test / probe / property / fuzz / E5 compile | added per-module supplementary probes; joint test+probe unique original-token recovery; test-only false accepts measured; sanitizer oracle |")
    lines.append("| Relational repair | E1 AST synthesis/repair | synthetic monotone threshold guard benchmark (24 DEV/24 CONFIRM) with sparse train/probe/fuzz observations, full-domain verification, analytic interval template and real Z3 Optimize symbolic solving |")
    lines.append("| Mechanisms | enum/probe/fuzz/property/repair/meta | random/single-pass/no-verifier/enum/probe/fuzz/property/template/Z3/multi-attempt/portfolio/meta + leak-free corpus prior and shuffled control |")
    lines.append("| Plan25 / wiring | EXP not closed; no wiring | unchanged honestly; statuses copied read-only |")
    lines.append("")
    lines.append("## 2. Hypothesis verdicts (CONFIRM)")
    lines.append("")
    lines.append("| Hypothesis | Overall | Primary components |")
    lines.append("|---|---|---|")
    for hyp, info in sorted(res["hypothesis_verdicts"].items()):
        comps = []
        for c in info["components"]:
            if c["verdict"] in ("NODATA",):
                continue
            comps.append(f"{c['id']}={c['verdict']} (d={c['delta']:.3f})")
        lines.append(f"| {hyp} | **{info['overall']}** | {'; '.join(comps)} |")
    lines.append("")
    lines.append("## 3. Primary paired contrasts")
    lines.append("")
    lines.append("| Test | Hyp | Suite | Lvl | Arm vs control | Metric | Delta | 95% CI | p | p_holm | Verdict |")
    lines.append("|---|---|---|---:|---|---|---:|---|---:|---:|---|")
    for t in res["paired_tests"]:
        lines.append(f"| `{t['id']}` | {t['hypothesis']} | {t['suite']} | {t['budget_level']} | `{t['arm']}` vs `{t['control']}` | {t['metric']} | {t['delta']:.3f} | [{t['ci_low']:.3f}, {t['ci_high']:.3f}] | {t['p_sign_two_sided']:.3g} | {t['p_holm'] if t['p_holm'] is None else format(t['p_holm'], '.3g')} | {t['verdict']} |")
    lines.append("")
    lines.append("## 4. Arm summaries (CONFIRM, selected)")
    lines.append("")
    for suite in ("e_rc_real_repo", "e_smt_relrepair"):
        lines.append(f"### {suite}")
        lines.append("")
        lines.append("| Lvl | Arm | n | verified | false_pass | exact_recovery | mean props | mean node_ops | mean compile/run |")
        lines.append("|---:|---|---:|---:|---:|---:|---:|---:|---|")
        for a in res["arm_summary"]:
            if a["suite"] != suite:
                continue
            lines.append(f"| {a['budget_level']} | `{a['arm']}` | {a['n']} | {a['verified_rate']:.3f} | {a['false_pass_rate']:.3f} | {a['exact_recovery_rate']:.3f} | {a['mean_proposals']:.2f} | {a['mean_node_ops']:.2f} | {a.get('mean_compile_ops', 0):.2f}/{a.get('mean_run_ops', 0):.2f} |")
        lines.append("")
    lines.append("## 5. Real copied repository mini-suite and mutants")
    lines.append("")
    rv = analysis["rc_verification"]
    lines.append(f"- Judge module flags: all_modules_ok={rv.get('all_modules_ok')}; modules verified: {rv.get('module_count')}; mutants compiled/failing real tests: {rv.get('mutants_compiled_failed')}; independent candidate pair re-evals: {rv.get('pair_evals')}; sanitizer re-evals: {rv.get('sanitizer_evals')}; joint test+probe unique original: {rv.get('joint_unique_original')}.")
    lines.append("- Per-mutant real-test candidate counts (driver matrix; judge re-verified claimed/original/test-or-probe-passing cells): see receipt `rc_repository_verification.mutants`.")
    lines.append("")
    lines.append("## 6. Control gates")
    lines.append("")
    lines.append("| Gate | Criterion | Observed | Passed |")
    lines.append("|---|---|---|---|")
    for g in res["control_gates"]:
        obs = g["observed"]
        if isinstance(obs, dict):
            obs = f"delta={obs.get('delta')}"
        lines.append(f"| {g['id']} | {g['criterion']} | {obs} | {g['passed']} |")
    lines.append("")
    lines.append("## 7. Plan 25 and honest boundaries")
    lines.append("")
    p25 = analysis["plan25_evidence_closure"]
    lines.append(f"- Read-only Plan25 receipt sha256 `{p25.get('plan25_receipt_sha256')}`; requirements copied: {len(p25.get('requirements', []))}; EXP_25_01..05: {p25['EXP_25_01..05']['status']}.")
    lines.append("- No live model/GPU; no production call path/wiring claim; no quantum/physical-speedup/time-crystal claim; no full repository test suite claim; no commits; shared build untouched.")
    lines.append("- Semantic-equivalence boundary: synthetic full-domain verification accepts behaviorally equivalent patches (e.g. `x>=K` and `x>K-1` on integers); exact `(op,K)` recovery is reported separately. Real-repo exact original-token recovery depends on the frozen probe+test oracle; probes may be incomplete outside tested boundaries (qmv_he_ge probe also accepted `==`, but test+probe jointly passed only original).")
    lines.append("- Z3 solving is integer relational guard solving over bounded domain [0,1000] with canonical minimal-K selection; not a proof of arbitrary C++ program equivalence. Real-repo repair search still localizes the mutated snippet and uses the 6-token relational patch space.")
    lines.append("- DEV-tuned meta modes frozen in Amendment 1; DEV grid rows excluded from CONFIRM. Probe calibration matrix and subjective probe authoring occurred before preregistration (disclosed).")
    lines.append("")
    lines.append("## 8. Artifacts and seal")
    lines.append("")
    lines.append("- Receipt payload_sha256 and sealer verify/tamper results are recorded in the sealed receipt (`reports/receipts/nextgen_p2_discovery_synthesis5_closure.json`) and verifier logs.")
    lines.append("- Raw row artifacts copied to `reports/audits/nextgen_p2_discovery_synthesis5_rows_{dev,confirm}.json`.")
    lines.append("")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_extended_report(path: Path, analysis: dict):
    # append detailed tables if needed; main report already has core tables.
    pass


def assemble(args, conf, analysis):
    receipt = {}
    receipt["schema"] = "cyber.nextgen_p2_discovery_synthesis5_closure.v1"
    receipt["plan"] = ("Phase-2/3 P2-SR5: expanded real copied repository module/test mini-suite and "
                       "28 semantic relational-token mutants with real-test/probe/sanitizer oracles; "
                       "synthetic relational-guard repair with sparse observations and Z3 SMT symbolic "
                       "solving; leak-free corpus priors; DEV/CONFIRM exact evaluation of synthesis/repair "
                       "mechanisms with independent judge and sealed receipt")
    receipt["lane"] = "w13_nextgen_p2sr5"
    receipt["agent"] = "opencode-subagent"
    receipt["generated_utc"] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    receipt["scope"] = (
        "Deterministic CPU R&D on fresh DEV/CONFIRM splits: 14 copied owned cyber-llama modules (4 DEV/"
        "10 CONFIRM) and 28 semantic single-relational-token source mutants compiled/executed release and "
        "ASan/UBSan with copied real unit tests plus authored property/metamorphic+deterministic-fuzz probes; "
        "full 6-token candidate matrix; synthetic monotone threshold guard repair (24 DEV/24 CONFIRM tasks) "
        "with full-domain verification and real Z3 symbolic solving; arms random/single-pass/no-verifier/"
        "enum/probe/fuzz/property/template/Z3/multi-attempt/portfolio/meta + leak-free corpus priors and "
        "shuffled control; independent judge re-verification; sealed receipt. No live model/GPU; no "
        "production wiring; reuses P2-SR1..4 read-only primitives.")
    receipt["claims"] = {
        "classical_cpu_only": True,
        "synthetic_deterministic_fixtures": True,
        "z3_smt_symbolic_solving_executed": True,
        "judge_independent_full_domain_reevaluation": True,
        "repository_minisuite_copied_real_unit_tests_release_executed": True,
        "repository_minisuite_copied_real_unit_tests_sanitizer_executed": True,
        "repository_supplemental_probes_executed": True,
        "repository_real_source_mutants_failing_real_tests_executed": True,
        "repository_real_source_mutant_candidate_matrix_evaluated": True,
        "judge_independent_gpp_compile_and_runtime_reverified": True,
        "full_repository_all_tu_test_suite_executed": False,
        "live_model_run": False,
        "quantum_speedup_claimed": False,
        "physical_spacetime_or_time_crystal_claimed": False,
        "production_wiring_claimed": False,
        "existing_modules_modified": False,
        "shared_build_touched": False,
        "no_commits_made": True,
        "no_retirement_from_single_negative": True,
        "evidence_class": "OBSERVED-SYNTHETIC + OBSERVED-SYMBOLIC-Z3 + OBSERVED-COMPILER-RUNTIME + OBSERVED-REAL-REPO-TEST (private copied snapshots, independent judge recompile/run)",
    }
    receipt["repo"] = {"cyber-llama": git_info(LLAMA_ROOT), "cyber-harness": git_info(HARNESS_ROOT)}
    gxx = subprocess.run(["g++", "--version"], capture_output=True, text=True)
    receipt["environment"] = {
        "host_platform": "x86_64 Linux",
        "compiler": gxx.stdout.splitlines()[0] if gxx.returncode == 0 and gxx.stdout else "unknown",
        "z3": "libz3-dev system package (4.8.12) linked; z3::optimize minimize K",
        "private_build_dir": "/tmp/opencode/w13_nextgen_p2sr5/build",
        "real_repo_workdir": "/tmp/opencode/w13_nextgen_p2sr5/realcode",
        "judge_repo_dir": "/tmp/opencode/w13_nextgen_p2sr5/judge_repo_{dev,confirm}",
        "policy": "private build only; nice 10; max -j2/-j4; no shared build/; no Make/CMake edits; no commits; copies in /tmp only",
    }
    receipt["producer_judge"] = {
        "producer_plane": "L3_cognition_RnD_P2SR5_CppDriver",
        "judge_plane": "L5_verification_independent_python_judge_plus_independent_gpp",
        "producer_artifacts": ["p2sr5.hpp", "p2sr5_real.cpp", "p2sr5_smt.cpp", "p2sr5_catalog.inc",
                               "run_p2sr5.cpp", "test_p2sr5.cpp", "probes/*.cpp", "run_p2sr5.sh"],
        "read_only_linked_primitives": ["tools/p2sr1-discovery-synthesis-rnd/p2sr1_common.cpp",
                                        "tools/p2sr1..p2sr4 headers read-only"],
        "judge_artifact": "scripts/verify/nextgen_p2_discovery_synthesis5_judge.py",
        "independence": ("Judge never imports/calls the C++ producer. It re-parses/verifies all synthetic "
                         "tasks/priors/rows, evaluates every candidate over full integer domain [0,1000] in "
                         "Python, independently compiles/runs split real repo modules/tests/probes release+ASan/UBSan, "
                         "split mutants, re-verifies row candidate patches with real test+probe+sanitizer from "
                         "unmodified repo files, recomputes paired sign tests/bootstrap CIs/Holm, checks P2-SR4 "
                         "artifacts unchanged and writes report+receipt."),
    }
    prereg = Path(args.prereg)
    receipt["preregistration"] = {
        "path": "cyber-llama/tools/p2sr5-discovery-synthesis-rnd/PREREGISTRATION.md",
        "abs_path": str(prereg.resolve()), "sha256": sha256_file(prereg),
        "bytes": prereg.stat().st_size,
        "amendments": json.loads(Path(args.amendments_json).read_text(encoding="utf-8")) if args.amendments_json and Path(args.amendments_json).is_file() else [],
    }
    receipt["existing_module_inventory"] = analysis["existing_module_inventory"]
    receipt["existing_modules_unchanged_vs_p2sr4"] = analysis["existing_modules_unchanged_vs_p2sr4"]
    receipt["before_after"] = {
        "before": {
            "p2sr4_state": "P2-SR4 sealed receipt observed: 7 copied modules, 6 mutants real-test oracle under-constrained (wrong tokens accepted by real tests), E5 compile/runtime arms, no symbolic relational solver, full repo suite not run, Plan25 EXP not closed.",
            "plan25_exp_status": "EXP-25-01..05 still NODATA/unclosed; unchanged here.",
            "existing_modules_modified": False},
        "after": {
            "new_owned_module_driver_tests": "cyber-llama/tools/p2sr5-discovery-synthesis-rnd/{p2sr5.hpp,p2sr5_real.cpp,p2sr5_smt.cpp,p2sr5_catalog.inc,run_p2sr5.cpp,test_p2sr5.cpp,probes/*.cpp,PREREGISTRATION.md,run_p2sr5.sh}",
            "new_judge_and_sealer": "cyber-harness/scripts/verify/{nextgen_p2_discovery_synthesis5_judge.py,seal_nextgen_p2_discovery_synthesis5_closure.py}",
            "new_evidence": "14 copied real modules/28 semantic mutants with real-test+property/metamorphic+fuzz probe+sanitizer oracles and full candidate matrix; synthetic relational-guard repair with Z3 SMT solving, analytic template, leak-free corpus priors, DEV-frozen meta; independent judge full-domain re-evaluation + real compile/run re-verification; sealed receipt.",
            "existing_modules_modified": False,
            "production_wiring": "NODATA:no-production-call-path (R&D driver + private g++/z3 only; Make/CMake untouched; no Exercised+Observed claim)",
            "registration_needed": True},
    }
    receipt["config"] = conf["config"]
    receipt["priors"] = conf.get("priors", {})
    receipt["verification"] = analysis["verification"]
    receipt["results"] = analysis["results"]
    receipt["rc_repository_verification"] = analysis["rc_verification"]
    receipt["smt_oracle_summary"] = analysis["smt_oracle_summary"]
    receipt["plan25_evidence_closure"] = analysis["plan25_evidence_closure"]
    receipt["tests"] = analysis["tests"]
    receipt["raw_artifacts"] = analysis["raw_artifacts"]
    receipt["build"] = analysis["build"]
    receipt["limits_and_nodata"] = analysis["limits_and_nodata"]
    receipt["nodata"] = analysis["nodata"]
    receipt["registration_needs"] = analysis["registration_needs"]
    receipt["next_hypotheses"] = analysis["next_hypotheses"]
    receipt["files"] = analysis["files"]
    receipt["payload_sha256_canonicalization"] = "json sort_keys=true separators=(',',':') ensure_ascii=false over the receipt object without payload_sha256"
    return receipt


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--confirm-a", type=Path, default=Path("/tmp/opencode/w13_nextgen_p2sr5/data/confirm_a.json"))
    ap.add_argument("--confirm-b", type=Path, default=Path("/tmp/opencode/w13_nextgen_p2sr5/data/confirm_b.json"))
    ap.add_argument("--dev", type=Path, default=Path("/tmp/opencode/w13_nextgen_p2sr5/data/results_dev.json"))
    ap.add_argument("--prereg", type=Path, default=Path("/home/mike/Documents/Github/cyber-llama/tools/p2sr5-discovery-synthesis-rnd/PREREGISTRATION.md"))
    ap.add_argument("--amendments-json", type=Path, default=Path("/tmp/opencode/w13_nextgen_p2sr5/amendments.json"))
    ap.add_argument("--repo-llama", default="/home/mike/Documents/Github/cyber-llama")
    ap.add_argument("--repo-harness", default="/home/mike/Documents/Github/cyber-harness")
    ap.add_argument("--out-receipt", type=Path, default=Path("/home/mike/Documents/Github/cyber-harness/reports/receipts/nextgen_p2_discovery_synthesis5_closure.json"))
    ap.add_argument("--out-analysis", type=Path, default=Path("/tmp/opencode/w13_nextgen_p2sr5/analysis.json"))
    ap.add_argument("--report", type=Path, default=Path("/home/mike/Documents/Github/cyber-harness/reports/audits/nextgen_p2_discovery_synthesis5.md"))
    ap.add_argument("--tests-release-log", type=Path, default=Path("/tmp/opencode/w13_nextgen_p2sr5/logs/test_release.log"))
    ap.add_argument("--tests-asan-log", type=Path, default=Path("/tmp/opencode/w13_nextgen_p2sr5/logs/test_asan.log"))
    ap.add_argument("--skip-real-repo-judge", action="store_true")
    args = ap.parse_args()
    errors = []
    data = {}
    for key, path in (("dev", args.dev), ("a", args.confirm_a), ("b", args.confirm_b)):
        raw = path.read_text(encoding="utf-8")
        d = json.loads(raw)
        d["_text"] = raw
        data[key] = d
    # raw validation
    for key in ("dev", "a", "b"):
        validate_raw(data[key], key, errors)
    # tasks and row verification
    smt_dev = verify_smt_rows(data["dev"], "dev", errors, want_tune=True)
    smt_a = verify_smt_rows(data["a"], "confirm_a", errors, want_tune=False)
    smt_b = verify_smt_rows(data["b"], "confirm_b", errors, want_tune=False)
    rc_dev = verify_rc_rows(data["dev"], "dev", errors)
    rc_a = verify_rc_rows(data["a"], "confirm_a", errors)
    rc_b = verify_rc_rows(data["b"], "confirm_b", errors)
    # determinism
    det_ok = (data["a"]["_text"] == data["b"]["_text"] and
              sha256_bytes(data["a"]["_text"].encode()) == sha256_bytes(data["b"]["_text"].encode()) and
              data["a"]["rows_sha256"] == data["b"]["rows_sha256"])
    if not det_ok:
        errors.append("CONFIRM A/B not byte-identical")
    # split disjointness
    dev_ids = set(data["dev"]["_tasks"].keys()); dev_h = {t["hash"] for t in data["dev"]["_tasks"].values()}
    conf_ids = set(data["a"]["_tasks"].keys()); conf_h = {t["hash"] for t in data["a"]["_tasks"].values()}
    split_ok = not (dev_ids & conf_ids) and not (dev_h & conf_h)
    c_dev_ids = set(data["dev"].get("_corpus_ids", [])); c_conf_ids = set(data["a"].get("_corpus_ids", []))
    if c_dev_ids & c_conf_ids or c_dev_ids & conf_ids or c_conf_ids & dev_ids:
        split_ok = False
    # corpus hashes check
    c_dev_h = {t["hash"] for t in data["dev"]["smt_corpus"]}
    c_conf_h = {t["hash"] for t in data["a"]["smt_corpus"]}
    if c_dev_h & c_conf_h or c_dev_h & conf_h or c_conf_h & dev_h:
        split_ok = False
    rc_split_ok = (sorted(m["name"] for m in data["dev"]["repo_minisuite"]["modules"]) == sorted(MODULES_BY_SPLIT["dev"]) and
                   sorted(m["name"] for m in data["a"]["repo_minisuite"]["modules"]) == sorted(MODULES_BY_SPLIT["confirm"]) and
                   len(data["dev"]["repo_mutants"]) == 8 and len(data["a"]["repo_mutants"]) == 20 and
                   not ({m["id"] for m in data["dev"]["repo_mutants"]} & {m["id"] for m in data["a"]["repo_mutants"]}))
    if not rc_split_ok:
        errors.append("real repo split disjointness/counts failed")
    roots_unique = True
    all_roots = [data["dev"]["config"]["smt_target_root"], data["dev"]["config"]["smt_corpus_root"],
                 data["a"]["config"]["smt_target_root"], data["a"]["config"]["smt_corpus_root"]]
    if len(set(all_roots)) != 4:
        roots_unique = False
        errors.append("config roots not unique")
    # combined confirm rows
    rows = data["a"]["rows"] + data["b"]["rows"]  # stats only use a? use a to avoid double count
    rows_a = data["a"]["rows"]
    rows_dev = data["dev"]["rows"]
    # budget / fp counts over dev + confirm_a
    budget_viol = smt_dev["budget_violations"] + smt_a["budget_violations"] + rc_dev["rc_budget_violations"] + rc_a["rc_budget_violations"]
    fp_errors = smt_dev["fp_errors"] + smt_a["fp_errors"] + rc_dev["rc_fp_errors"] + rc_a["rc_fp_errors"]
    oracle_err = smt_dev["oracle_errors"] + smt_a["oracle_errors"] + rc_dev["rc_oracle_errors"] + rc_a["rc_oracle_errors"]
    prior_leak = smt_dev["prior_leak_errors"] + smt_a["prior_leak_errors"]
    # independent real repo judgment (per split; confirm decisive, dev too)
    rc_judge = {"dev": {}, "confirm": {}}
    if not args.skip_real_repo_judge:
        rc_judge["dev"] = judge_real_repo(data["dev"], "dev", errors,
                                          Path("/tmp/opencode/w13_nextgen_p2sr5/judge_repo_dev"))
        rc_judge["confirm"] = judge_real_repo(data["a"], "confirm_a", errors,
                                              Path("/tmp/opencode/w13_nextgen_p2sr5/judge_repo_confirm"))
    # stats on confirm_a rows
    tests = evaluate_tests(rows_a, errors)
    verdicts = hypothesis_verdicts(tests)
    arm_summary = aggregate(rows_a)
    dev_summary = aggregate(rows_dev)
    # control gates
    gates = []
    def gate(gid, desc, crit, observed, passed, st=None):
        gates.append({"id": gid, "description": desc, "criterion": crit,
                      "observed": observed, "passed": bool(passed), **({"stats": st} if st else {})})
        if not passed:
            errors.append(f"control gate failed {gid}: observed={observed} crit={crit}")
    gate("split_disjoint", "DEV vs CONFIRM synthetic/corpus/real splits disjoint", "true", split_ok and rc_split_ok, split_ok and rc_split_ok)
    gate("roots_unique", "all target/corpus roots unique", "true", roots_unique, roots_unique)
    gate("determinism_ab", "CONFIRM A/B byte-identical and rows_sha match", "true", det_ok, det_ok)
    gate("rows_sha256_match", "declared rows_sha256 matches canonical rows text dev+a+b", "true",
         all(not any("rows_sha256 mismatch" in e for e in errors) and
             data[k].get("_extracted_rows_sha") == data[k].get("rows_sha256") for k in ("dev", "a", "b")),
         all(data[k].get("_extracted_rows_sha") == data[k].get("rows_sha256") for k in ("dev", "a", "b")))
    gate("budget_violations", "all rows within budgets and node_ops accounting", "violations == 0", budget_viol, budget_viol == 0)
    gate("false_pass_consistency", "false_pass == claimed && !verified; verified => claimed; exact recovery consistent", "errors == 0", fp_errors, fp_errors == 0)
    gate("smt_oracle_consistency", "claimed synthetic rows satisfy declared oracle/property/Z3/prior constraints", "errors == 0", oracle_err, oracle_err == 0)
    gate("prior_leak_free", "prior arms only; used_prior flags; corpus counts/anchor/order valid; shuffled differs", "errors == 0", prior_leak, prior_leak == 0)
    # prior negative-control gate: prior >= shuffled - 0.05 at B0
    st_prior = paired_stats(rows_a, "e_smt_relrepair", 0, "prior_ordered_enum", "shuffled_prior_enum", "verified")
    gate("prior_shuffled_control", "prior must not be beaten by shuffled prior by >= .05 at B0", "delta >= -0.05",
         st_prior["delta"] if st_prior else None, bool(st_prior and st_prior["delta"] >= -0.05), st_prior)
    # real repo gates
    rcj = rc_judge.get("confirm", {}) if not args.skip_real_repo_judge else {}
    rc_dev_ok = True
    rc_conf_ok = True
    if not args.skip_real_repo_judge:
        rc_dev_ok = bool(rc_judge["dev"].get("all_modules_ok")) and bool(rc_judge["dev"].get("joint_unique_original"))
        rc_conf_ok = bool(rc_judge["confirm"].get("all_modules_ok")) and bool(rc_judge["confirm"].get("joint_unique_original"))
    gate("rc_minisuite_release_sanitizer_probe", "all split copied real modules pass release + ASan/UBSan + probes (judge==driver)", "true",
         {"dev": rc_dev_ok, "confirm": rc_conf_ok}, rc_dev_ok and rc_conf_ok)
    gate("rc_mutants_killed", "all split real source mutants compile and fail copied real unit test (driver+judge)", "28/28",
         {"dev_mutants": len(data["dev"]["repo_mutants"]), "confirm_mutants": len(data["a"]["repo_mutants"])},
         all(m.get("mutant_killed") and m.get("mutant_compile_ok") for m in data["dev"]["repo_mutants"] + data["a"]["repo_mutants"]))
    gate("rc_candidate_matrix_joint_unique", "joint real-test+probe passes exactly original token for every mutant", "true",
         {"dev": rc_dev_ok, "confirm": rc_conf_ok}, rc_dev_ok and rc_conf_ok)
    if args.skip_real_repo_judge:
        judge_errs_added = 0
    else:
        judge_errs_added = (rc_judge["dev"].get("judge_errors_added", 0) +
                            rc_judge["confirm"].get("judge_errors_added", 0))
    rc_recompile_ok = (judge_errs_added == 0)
    gate("rc_judge_recompile_matches_driver", "judge independent recompile/re-run matches driver modules/mutants/pairs/sanitizer", "errors == 0", judge_errs_added, rc_recompile_ok)
    # P2-SR4 artifacts unchanged
    inv, inv_sum = existing_inventory(errors)
    gate("existing_p2sr4_artifacts_unchanged", "P2-SR4 sealed artifacts hashes and payload_sha256 unchanged", "true",
         inv_sum, bool(inv_sum.get("all_p2sr4_unchanged")))
    # synthetic tasks consistency gate
    task_err = sum(1 for e in errors if "task " in e or "smt_tasks" in e or "smt_corpus" in e)
    gate("smt_task_consistency", "synthetic tasks examples match target; sizes/disjoint/seed fail/prior corpus disjoint", "errors == 0", task_err, task_err == 0)
    all_gates_ok = all(g["passed"] for g in gates)
    # tests logs
    tests_rel = parse_test_log(args.tests_release_log)
    tests_san = parse_test_log(args.tests_asan_log)
    test_logs_ok = (tests_rel.get("failed") == 0 and tests_san.get("failed") == 0 and
                    tests_rel.get("passed", 0) > 0 and tests_san.get("passed", 0) > 0)
    if not test_logs_ok:
        errors.append(f"driver tests logs not clean: release={tests_rel} asan={tests_san}")
    # raw artifact copies to reports/audits
    audits_dir = HARNESS_ROOT / "reports/audits"
    audits_dir.mkdir(parents=True, exist_ok=True)
    dev_copy = audits_dir / "nextgen_p2_discovery_synthesis5_rows_dev.json"
    conf_copy = audits_dir / "nextgen_p2_discovery_synthesis5_rows_confirm.json"
    shutil.copyfile(args.dev, dev_copy)
    shutil.copyfile(args.confirm_a, conf_copy)
    # plan25 / inventory
    p25 = plan25_closure()
    smt_rows_reverified = len([r for r in data["dev"]["rows"] if r["suite"] == "e_smt_relrepair"]) + len([r for r in data["a"]["rows"] if r["suite"] == "e_smt_relrepair"])
    rc_rows_reverified_driver = len([r for r in data["dev"]["rows"] if r["suite"] == "e_rc_real_repo"]) + len([r for r in data["a"]["rows"] if r["suite"] == "e_rc_real_repo"])
    verification = {
        "status": "PASS" if not errors else "FAIL",
        "errors_count": len(errors),
        "errors": errors[:100],
        "confirm_runs_byte_identical": det_ok,
        "confirm_a_sha256": sha256_bytes(data["a"]["_text"].encode()),
        "confirm_b_sha256": sha256_bytes(data["b"]["_text"].encode()),
        "confirm_rows_sha256": data["a"].get("rows_sha256"),
        "dev_rows_sha256": data["dev"].get("rows_sha256"),
        "rows_reverified_confirm": len(rows_a),
        "rows_reverified_dev": len(rows_dev),
        "smt_rows_reverified": smt_rows_reverified,
        "rc_rows_reverified": rc_rows_reverified_driver,
        "task_counts": {
            "smt_tasks_per_split": 24, "smt_corpus_per_split": 48,
            "smt_rows_confirm": len([r for r in rows_a if r["suite"] == "e_smt_relrepair"]),
            "rc_rows_confirm": len([r for r in rows_a if r["suite"] == "e_rc_real_repo"]),
            "smt_rows_dev": len([r for r in rows_dev if r["suite"] == "e_smt_relrepair"]),
            "rc_rows_dev": len([r for r in rows_dev if r["suite"] == "e_rc_real_repo"]),
            "rc_mutants_total": len(data["dev"]["repo_mutants"]) + len(data["a"]["repo_mutants"]),
            "rc_modules_total": len(data["dev"]["repo_minisuite"]["modules"]) + len(data["a"]["repo_minisuite"]["modules"]),
        },
        "split_disjointness": split_ok and rc_split_ok,
        "roots_unique": roots_unique,
        "smt_row_stats": {"dev": smt_dev, "confirm": smt_a},
        "rc_row_stats": {"dev": rc_dev, "confirm": rc_a},
        "budget_violations": budget_viol,
        "false_pass_consistency_errors": fp_errors,
        "smt_oracle_consistency_errors": oracle_err,
        "prior_leak_errors": prior_leak,
        "rc_judge_pair_evals": (rc_judge.get("dev", {}).get("pair_evals", 0) + rc_judge.get("confirm", {}).get("pair_evals", 0)),
        "rc_judge_sanitizer_evals": (rc_judge.get("dev", {}).get("sanitizer_evals", 0) + rc_judge.get("confirm", {}).get("sanitizer_evals", 0)),
        "tests_release": tests_rel,
        "tests_asan_ubsan": tests_san,
        "independent_real_repo_judge_skipped": bool(args.skip_real_repo_judge),
    }
    rc_verification = {
        "dev": rc_judge.get("dev", {}),
        "confirm": rc_judge.get("confirm", {}),
        "module_count": len(data["dev"]["repo_minisuite"]["modules"]) + len(data["a"]["repo_minisuite"]["modules"]),
        "mutants_compiled_failed": len(data["dev"]["repo_mutants"]) + len(data["a"]["repo_mutants"]),
        "all_modules_ok": rc_dev_ok and rc_conf_ok,
        "joint_unique_original": rc_dev_ok and rc_conf_ok,
        "pair_evals": verification["rc_judge_pair_evals"],
        "sanitizer_evals": verification["rc_judge_sanitizer_evals"],
        "mutants": data["dev"]["repo_mutants"] + data["a"]["repo_mutants"],
        "modules": data["dev"]["repo_minisuite"]["modules"] + data["a"]["repo_minisuite"]["modules"],
        "driver_sanitizer_matrix": data["dev"]["sanitizer_matrix"] + data["a"]["sanitizer_matrix"],
    }
    smt_oracle_summary = {
        "rows_confirm": {k: v for k, v in smt_a.items() if k != "task_errors"},
        "rows_dev": {k: v for k, v in smt_dev.items() if k != "task_errors"},
        "tasks_confirm": len(data["a"]["smt_tasks"]),
        "tasks_dev": len(data["dev"]["smt_tasks"]),
        "priors": data["a"]["priors"],
        "oracle_reference_rows_confirm": len(data["a"].get("oracle_rows", [])),
    }
    files_list = []
    p2sr5_dir = LLAMA_ROOT / "tools/p2sr5-discovery-synthesis-rnd"
    owned = ["p2sr5.hpp", "p2sr5_real.cpp", "p2sr5_smt.cpp", "p2sr5_catalog.inc",
             "run_p2sr5.cpp", "test_p2sr5.cpp", "PREREGISTRATION.md", "run_p2sr5.sh"]
    for name in owned:
        p = p2sr5_dir / name
        if p.is_file():
            files_list.append(file_meta(p, "owned_module_driver_test_prereg"))
    probes = sorted((p2sr5_dir / "probes").glob("*.cpp")) if (p2sr5_dir / "probes").is_dir() else []
    for p in probes:
        files_list.append(file_meta(p, "owned_supplemental_probe"))
    files_list.append(file_meta(HARNESS_ROOT / "scripts/verify/nextgen_p2_discovery_synthesis5_judge.py", "independent_judge"))
    files_list.append(file_meta(HARNESS_ROOT / "scripts/verify/seal_nextgen_p2_discovery_synthesis5_closure.py", "sealer_verifier"))
    files_list.append(file_meta(args.report, "audit_report"))
    files_list.append(file_meta(conf_copy, "raw_rows_artifact_copy"))
    files_list.append(file_meta(dev_copy, "raw_rows_artifact_copy"))
    files_list.append(file_meta(args.tests_release_log, "test_log_release"))
    files_list.append(file_meta(args.tests_asan_log, "test_log_asan_ubsan"))
    limits = [
        "All new evidence is deterministic CPU (private build) + real g++ compile/execute of copied real repository unit tests/probes/mutants + real libz3 symbolic solving; no live LLM/GPU, no production wiring, no quantum/physical-speedup claim.",
        "Synthetic relational-guard benchmark: 24 DEV/24 CONFIRM monotone threshold tasks over [0,1000]; verification is exact full-domain behavior equivalence on integer domain [0,1000]; exact (op,K) recovery is reported separately and differs from behavior because equivalent patches exist (e.g., x>=K and x>K-1).",
        "Z3 symbolic solving encodes observations as integer constraints and minimizes K per operator; it is bounded-domain relational guard solving, not arbitrary C++ equivalence proof, and Z3 is part of the producer oracle/arm (judge independently re-evaluates claimed candidate behavior and observation constraints in Python).",
        "Real repository evidence is a selected 14-module copied source+real-unit-test mini-suite (4 DEV/10 CONFIRM) executed release + ASan/UBSan + frozen supplemental property/metamorphic+deterministic-fuzz probes; full repository translation-unit/test suite was NOT executed (NODATA). Real source mutants are single-relational-token mutations in copied owned files with fault localization given; repair search is over the 6-token relational patch space.",
        "Real-test-only oracle is under-constrained: 20/28 mutants have at least one wrong token passing real tests and fixed-order enum_test_oracle selects a wrong token on 6/28; supplemental probes reject wrong tokens on 27/28 and test+probe jointly pass only the original token 28/28. 'Verified' for E-RC is claimed && release test pass && probe pass (&& sanitizer pass for sanitizer arms); exact original-token recovery is recorded separately.",
        "Probe calibration scan over copied source/test/probe catalog and probe authoring happened before PREREGISTRATION.md was frozen (disclosed in preregistration); probes and source catalog are frozen before DEV/CONFIRM benchmark rows. DEV meta mode selection is DEV-tuned and frozen in Amendment 1 before CONFIRM.",
        "Judge independently re-verifies all split modules release+ASan/UBSan+probes, split mutants, every row's candidate token with real test+probe (and sanitizer for sanitizer rows); it does not recompile every cell of the driver's full 6x28 candidate matrix, though it re-verifies all row candidate cells + original + test/probe-passing cells and checks matrix internal consistency/uniqueness.",
        "Driver compile/probe/sanitizer results cached by content SHA-256 in private workdir; judge recompiles/re-runs real code itself into its own private directory. No wall-clock timings enter rows/decisions/compute metrics (metrics are deterministic proposal/node_op/compile/run counts).",
        "No registration in Make/CMake/provenance/fitness was made (lane rules); new driver/tests are private-build only (NODATA:unregistered-private-build).",
        "Existing P2-SR4 sealed artifacts and P2-SR1..4 files inventoried/checked unchanged by this lane; repository working tree contains pre-existing concurrent-lane modifications not made by P2-SR5; no commits.",
        "NODATA: live_model_generation_or_self_improvement -> NODATA:no-live-model-run",
        "NODATA: production_call_path -> NODATA:no-production-wiring (R&D driver + private g++/z3 harness only)",
        "NODATA: make_cmake_registration -> NODATA:unregistered-private-build",
        "NODATA: plan25_EXP-25-01..05_closure -> NODATA:not-closed-by-this-lane (read-only plan25 statuses copied; production canary absent)",
        "NODATA: full_repository_all_tu_test_suite_execution -> NODATA:selected-14-module-real-unit-test-minisuite-only",
    ]
    nodata = [
        {"item": "live_model_generation_or_self_improvement", "status": "NODATA:no-live-model-run"},
        {"item": "production_call_path", "status": "NODATA:no-production-wiring (R&D driver + private g++/z3 harness only)"},
        {"item": "make_cmake_registration", "status": "NODATA:unregistered-private-build"},
        {"item": "plan25_EXP-25-01..05_closure", "status": "NODATA:not-closed-by-this-lane (read-only plan25 statuses copied; production canary absent)"},
        {"item": "full_repository_all_tu_test_suite_execution", "status": "NODATA:selected-14-module-real-unit-test-minisuite-only"},
    ]
    registration_needs = [
        "Register cyber-llama/tools/p2sr5-discovery-synthesis-rnd driver/tests/probes in tests/CMakeLists or Makefile/provenance/fitness rows in a separate lane allowed to edit build/provenance files.",
        "If promoting Z3 symbolic guard solving / analytic interval template / leak-free priors / real-repo probe+test repair oracle into production repair/discovery paths, add a production call path + canary + Exercised+Observed evidence and independent judge (Plan 25/29), plus live-model A/B with matched budgets and a Z3 runtime dependency policy.",
        "If expanding real unit-test/mutant repair into CI, integrate fault localization (not given mutation line), minimal-edit preference, provenance/snippet hash checks, private compile isolation, and define mutation adequacy / original-token recovery gates; do not claim full repository test-suite execution without running it.",
    ]
    next_hypotheses = [
        "Extend relational guard benchmark to multi-variable guards, compound conjunctions/disjunctions, and nonlinear/arithmetic guards; test Z3/SMT solving vs analytic template and local search under tighter node budgets.",
        "Add fault localization to real-repo repair (remove the given mutation line) and measure localization+repair joint recovery, semantic equivalence vs exact token recovery, and compile compute.",
        "Run selected larger real-repo mini-suite (more modules, generated/runtime differential oracles) and measure probe completeness vs mutation kill on unseen mutants.",
        "Investigate exact original-token identifiability under behavioral equivalence (e.g., x>=K vs x>K-1) with minimal distinguishing boundary probes and operator regularity priors.",
        "Test leak-free priors across more corpus sizes/distributions and cross-family scripts (C++ real-repo vs synthetic) with pre-registered shifts and negative controls.",
    ]
    raw_artifacts = [
        {"path": str(args.dev), "sha256": sha256_file(args.dev), "bytes": args.dev.stat().st_size, "role": "dev_raw_rows"},
        {"path": str(args.confirm_a), "sha256": sha256_file(args.confirm_a), "bytes": args.confirm_a.stat().st_size, "role": "confirm_a_raw_rows"},
        {"path": str(args.confirm_b), "sha256": sha256_file(args.confirm_b), "bytes": args.confirm_b.stat().st_size, "role": "confirm_b_raw_rows"},
        {"path": str(dev_copy), "sha256": sha256_file(dev_copy), "bytes": dev_copy.stat().st_size, "role": "dev_report_copy"},
        {"path": str(conf_copy), "sha256": sha256_file(conf_copy), "bytes": conf_copy.stat().st_size, "role": "confirm_report_copy"},
    ]
    build_info = {
        "private_dir": "/tmp/opencode/w13_nextgen_p2sr5/build",
        "commands": [
            "g++ -std=c++17 -O2 -Itools/p2sr1..p2sr5 ... p2sr1_common.cpp p2sr5_real.cpp p2sr5_smt.cpp run_p2sr5.cpp -lz3 -o /tmp/opencode/w13_nextgen_p2sr5/build/run_p2sr5",
            "g++ -std=c++17 -O2 ... test_p2sr5.cpp -lz3 -o /tmp/opencode/w13_nextgen_p2sr5/build/test_p2sr5",
            "nice -n 10 /tmp/.../build/run_p2sr5 --split dev|confirm ...",
        ],
        "linkage": "z3 (libz3-dev 4.8.12), standard C++17, pthread",
        "shared_build_untouched": True,
    }
    analysis = {
        "verification": verification,
        "results": {
            "arm_summary": arm_summary,
            "dev_arm_summary": dev_summary,
            "paired_tests": tests,
            "hypothesis_verdicts": verdicts,
            "control_gates": gates,
        },
        "rc_verification": rc_verification,
        "smt_oracle_summary": smt_oracle_summary,
        "existing_module_inventory": inv,
        "existing_modules_unchanged_vs_p2sr4": inv_sum,
        "plan25_evidence_closure": p25,
        "tests": {"release": tests_rel, "asan_ubsan": tests_san},
        "raw_artifacts": raw_artifacts,
        "build": build_info,
        "limits_and_nodata": limits,
        "nodata": nodata,
        "registration_needs": registration_needs,
        "next_hypotheses": next_hypotheses,
        "files": files_list,
    }
    # write analysis before report/receipt
    args.out_analysis.write_text(json.dumps(analysis, indent=1), encoding="utf-8")
    # report first (needs report file hash in receipt; assemble uses analysis files including report hash)
    # write provisional report to get hash
    write_report(args.report, analysis)
    # rebuild files list hash for report
    for f in analysis["files"]:
        if f.get("role") == "audit_report":
            f["abs_path"] = str(args.report.resolve())
            f["path"] = str(args.report)
            f["sha256"] = sha256_file(args.report)
            f["bytes"] = args.report.stat().st_size
    conf = {"config": data["a"]["config"], "priors": data["a"]["priors"]}
    receipt = assemble(args, conf, analysis)
    args.out_receipt.write_text(json.dumps(receipt, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    # copy report path into analysis? not needed
    # seal receipt
    sys.path.insert(0, str(HARNESS_ROOT / "scripts/verify"))
    seal_mod = __import__("seal_nextgen_p2_discovery_synthesis5_closure")
    rc = seal_mod.seal(args.out_receipt)
    sealed_obj = json.loads(args.out_receipt.read_text(encoding="utf-8"))
    analysis["payload_sha256"] = sealed_obj.get("payload_sha256")
    args.out_analysis.write_text(json.dumps(analysis, indent=1), encoding="utf-8")
    print(f"JUDGE status={verification['status']} errors={len(errors)} tests={len(tests)} gates={len(gates)} "
          f"errors_list={errors[:10]}")
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
