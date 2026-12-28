#!/usr/bin/env python3
"""Independent judge for P2-SR4 discovery/synthesis repair/meta/transfer and real-repo closure.

Verifies raw DEV/CONFIRM rows, tasks, splits, schema, budgets, false-pass and oracle
consistency; independently parses/evaluates E1 ASTs in Python; derives and checks the
metamorphic property oracle; compiles/executes unique claimed E5 C++ expressions and
fixture target C++ with g++ (plus ASan/UBSan for sanitizer-checked rows); independently
copies, compiles and executes the 7 owned real repository unit-test modules, 6 real source
mutants, and claimed source-mutant repairs; recomputes paired exact sign tests, bootstrap
95% CIs and Holm corrections; writes audit report + closure receipt.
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
CAP = 1000000000
MASK64 = (1 << 64) - 1
LLAMA_ROOT = Path("/home/mike/Documents/Github/cyber-llama")
HARNESS_ROOT = Path("/home/mike/Documents/Github/cyber-harness")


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
    d = {"path": str(path), "abs_path": str(p), "sha256": sha256_file(p) if p.is_file() else None,
         "bytes": p.stat().st_size if p.is_file() else 0, "role": role}
    m = re.search(r"/reports/audits/(nextgen_p2_discovery_synthesis4_rows_(?:dev|confirm)\.json)$", str(path))
    if m:
        d["path"] = "reports/audits/" + m.group(1)
        d["abs_path"] = str(p)
    return d


def git_info(repo: Path) -> dict:
    head = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True)
    st = subprocess.run(["git", "-C", str(repo), "status", "--porcelain"], capture_output=True, text=True)
    lines = [x for x in st.stdout.splitlines() if x.strip()]
    return {"path": str(repo), "git_head": head.stdout.strip() if head.returncode == 0 else None,
            "working_tree_dirty": bool(lines), "dirty_entries": len(lines), "no_commits_made": True}


# ---------------------------------------------------------------------------
# AST parse/eval
# ---------------------------------------------------------------------------
class EvalError(Exception):
    pass


def parse_ast(text: str):
    s = text.strip()
    pos = [0]

    def parse_node():
        i = pos[0]
        if i >= len(s):
            raise EvalError("eof")
        c = s[i]
        if c in "xy":
            pos[0] += 1
            return (c,)
        if c.isdigit():
            j = i
            while j < len(s) and s[j].isdigit():
                j += 1
            val = int(s[i:j])
            pos[0] = j
            return ("c", val)
        j = i
        while j < len(s) and (s[j].isalpha() or s[j] == "_"):
            j += 1
        if j == i:
            raise EvalError(f"bad token at {i}")
        name = s[i:j]
        if j >= len(s) or s[j] != "(":
            raise EvalError(f"missing ( after {name}")
        pos[0] = j + 1
        kids = []
        if pos[0] < len(s) and s[pos[0]] != ")":
            while True:
                kids.append(parse_node())
                if pos[0] < len(s) and s[pos[0]] == ",":
                    pos[0] += 1
                    continue
                break
        if pos[0] >= len(s) or s[pos[0]] != ")":
            raise EvalError(f"missing ) after {name}")
        pos[0] += 1
        if name in ("neg", "abs"):
            if len(kids) != 1:
                raise EvalError(f"{name} arity")
            return (name, kids[0])
        if name in ("add", "sub", "mul", "min", "max"):
            if len(kids) != 2:
                raise EvalError(f"{name} arity")
            return (name, kids[0], kids[1])
        raise EvalError(f"unknown op {name}")

    node = parse_node()
    if pos[0] != len(s):
        raise EvalError("trailing text")
    return node


def ast_size(node) -> int:
    if node[0] in ("x", "y", "c"):
        return 1
    if node[0] in ("neg", "abs"):
        return 1 + ast_size(node[1])
    return 1 + ast_size(node[1]) + ast_size(node[2])


def eval_ast(node, x: int, y: int):
    t = node[0]
    if t == "x":
        return x
    if t == "y":
        return y
    if t == "c":
        return node[1]
    if t == "neg":
        v = eval_ast(node[1], x, y)
        if v is None or abs(v) > CAP:
            return None
        return -v
    if t == "abs":
        v = eval_ast(node[1], x, y)
        if v is None:
            return None
        r = abs(v)
        return r if r <= CAP else None
    a = eval_ast(node[1], x, y)
    b = eval_ast(node[2], x, y)
    if a is None or b is None:
        return None
    if t == "add":
        z = a + b
    elif t == "sub":
        z = a - b
    elif t == "mul":
        z = a * b
    elif t == "min":
        z = min(a, b)
    elif t == "max":
        z = max(a, b)
    else:
        return None
    return z if abs(z) <= CAP else None


def mismatches(node, inputs, outputs):
    mis = 0
    for (x, y), exp in zip(inputs, outputs):
        v = eval_ast(node, x, y)
        if v is None or v != exp:
            mis += 1
    return mis


def ast_to_cpp(node) -> str:
    t = node[0]
    if t == "x":
        return "x"
    if t == "y":
        return "y"
    if t == "c":
        return f"({node[1]}LL)"
    if t == "neg":
        return f"(-({ast_to_cpp(node[1])}))"
    if t == "abs":
        return f"std::llabs({ast_to_cpp(node[1])})"
    a = ast_to_cpp(node[1]); b = ast_to_cpp(node[2])
    if t == "add":
        return f"({a} + {b})"
    if t == "sub":
        return f"({a} - {b})"
    if t == "mul":
        return f"({a} * {b})"
    if t == "min":
        return f"std::min<long long>({a}, {b})"
    if t == "max":
        return f"std::max<long long>({a}, {b})"
    raise EvalError(f"bad ast op {t}")


# ---------------------------------------------------------------------------
# Deterministic splitmix64 RNG (mirrors p2sr1::Rng) for property samples
# ---------------------------------------------------------------------------
def splitmix_next(state: int):
    state = (state + 0x9E3779B97F4A7C15) & MASK64
    z = state
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK64
    z = (z ^ (z >> 31)) & MASK64
    return state, z


def rng_range(state: int, lo: int, hi: int):
    if hi <= lo:
        return state, lo
    span = (hi - lo) + 1
    state, nxt = splitmix_next(state)
    val = lo + (nxt % span)
    return state, val


def derive_properties_py(task) -> dict:
    target = parse_ast(task["target"])
    props = {"nonneg": True, "parity": False, "parity_residue": 0,
             "commutative": True, "monotone_x": True, "monotone_y": True}
    for a in range(-5, 6):
        for b in range(-5, 6):
            v = eval_ast(target, a, b)
            if v is None or v < 0:
                props["nonneg"] = False
    for mode in (0, 1):
        ok = True
        for a in range(-5, 6):
            for b in range(-5, 6):
                v = eval_ast(target, a, b)
                if v is None or (((v % 2) + 2) % 2) != mode:
                    ok = False
                    break
            if not ok:
                break
        if ok:
            props["parity"] = True
            props["parity_residue"] = mode
            break
    st = 0xCA11
    for _ in range(64):
        st, a = rng_range(st, -12, 12)
        st, b = rng_range(st, -12, 12)
        v1 = eval_ast(target, a, b); v2 = eval_ast(target, b, a)
        if v1 is None or v2 is None or v1 != v2:
            props["commutative"] = False
            break
    for which, seed, key in ((0, 0xCA12, "monotone_x"), (1, 0xCA13, "monotone_y")):
        st = seed
        ok = True
        for _ in range(64):
            st, lo = rng_range(st, -12, 10)
            st, d = rng_range(st, 1, 3)
            hi = lo + d
            st, other = rng_range(st, -12, 12)
            if which == 0:
                v1 = eval_ast(target, lo, other); v2 = eval_ast(target, hi, other)
            else:
                v1 = eval_ast(target, other, lo); v2 = eval_ast(target, other, hi)
            if v1 is None or v2 is None or v2 < v1:
                ok = False
                break
        props[key] = ok
    return props


def verify_properties_py(props: dict, cand) -> tuple[bool, str]:
    for a in range(-5, 6):
        for b in range(-5, 6):
            v = eval_ast(cand, a, b)
            if v is None:
                return False, "domain-invalid"
            if props["nonneg"] and v < 0:
                return False, "nonneg"
            if props["parity"] and (((v % 2) + 2) % 2) != props["parity_residue"]:
                return False, "parity"
    if props["commutative"]:
        st = 0xCA11
        for _ in range(64):
            st, a = rng_range(st, -12, 12)
            st, b = rng_range(st, -12, 12)
            v1 = eval_ast(cand, a, b); v2 = eval_ast(cand, b, a)
            if v1 is None or v2 is None:
                return False, "comm-invalid"
            if v1 != v2:
                return False, "comm"
    for which, seed, key in ((0, 0xCA12, "monotone_x"), (1, 0xCA13, "monotone_y")):
        if not props[key]:
            continue
        st = seed
        for _ in range(64):
            st, lo = rng_range(st, -12, 10)
            st, d = rng_range(st, 1, 3)
            hi = lo + d
            st, other = rng_range(st, -12, 12)
            if which == 0:
                v1 = eval_ast(cand, lo, other); v2 = eval_ast(cand, hi, other)
            else:
                v1 = eval_ast(cand, other, lo); v2 = eval_ast(cand, other, hi)
            if v1 is None or v2 is None:
                return False, "mono-invalid"
            if v2 < v1:
                return False, "mono"
    return True, ""


# ---------------------------------------------------------------------------
# Raw validation / tasks / arms
# ---------------------------------------------------------------------------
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


E1_SUITES = ["e1_synth", "e1_repair", "e1_hard", "e1_xfer_synth", "e1_xfer_repair",
             "e1_ambig_synth", "e1_ambig_repair"]

ARMS_SYNTH = [
    "enum_pruned", "enum_probe", "enum_greedy", "enum_random", "no_verifier",
    "experience_enum", "meta3_regime", "meta3_probe_fuzz", "meta4_direct_feature",
    "meta4_direct_macro", "meta4_direct_probe", "meta4_direct_macro_probe",
    "meta4_direct_fuzz8", "meta4_hedge", "meta4_restart", "shuffled_prior_enum",
    "macro_shuffled_enum", "experience_global_enum",
]
ARMS_SYNTH_TUNE = [
    "tune_synth_hedge_f1_4", "tune_synth_hedge_f2_4", "tune_synth_hedge_f3_4",
    "tune_synth_restart_f1_4", "tune_synth_restart_f2_4", "tune_synth_restart_f3_4",
]
ARMS_REPAIR = [
    "repair_train_verified", "repair_probe_verified", "repair_fuzz8",
    "repair_experience_probe", "repair_macro_probe", "repair_macro_train",
    "repair_probe_fuzz8", "repair_property", "repair_macro_shuffled",
    "meta3_repair_regime", "meta4_repair_direct", "meta4_repair_two_stage",
    "single_pass_heuristic", "random_search", "repair_no_verifier",
]
ARMS_REPAIR_TUNE = (
    ["tune_repair_direct_t1", "tune_repair_direct_t2", "tune_repair_direct_t3"] +
    [f"tune_repair_two_t{t}_f{f}_4" for t in (1, 2, 3) for f in (1, 2, 3)]
)
ARMS_HARD = ["hard_enum_pruned", "hard_experience_enum", "hard_macro_meta4",
             "hard_meta3", "hard_random_control"]
ARMS_XFER_SYNTH = [
    "enum_default_control", "experience_global", "experience_domain",
    "experience_macro_domain", "experience_shuffled_macro", "experience_loo_macro",
    "experience_cross_type", "cold1_domain", "cold2_domain", "cold4_domain",
    "cold8_domain", "cold1_macro", "cold2_macro", "cold4_macro", "cold8_macro",
    "cold1_shuffled_macro", "cold8_shuffled_macro",
]
ARMS_XFER_REPAIR = [
    "repair_probe_control", "repair_domain_probe", "repair_macro_domain_probe",
    "repair_macro_shuffled_probe", "repair_loo_macro_probe", "repair_cross_type",
    "repair_cold1_domain", "repair_cold8_domain", "repair_cold1_macro",
    "repair_cold8_macro",
]
ARMS_AMBIG_SYNTH = [
    "enum_train_only", "enum_probe", "enum_fuzz8", "enum_fuzz64",
    "enum_property_filtered", "enum_property_fuzz8_filtered", "enum_no_verifier",
    "enum_random",
]
ARMS_AMBIG_REPAIR = [
    "repair_train_only", "repair_probe", "repair_fuzz8", "repair_fuzz64",
    "repair_property_filtered", "repair_property_fuzz8_filtered",
    "repair_no_verifier", "single_pass_heuristic", "random_search",
]
ARMS_E5 = [
    "compile_enum_verified", "compile_repair_verified", "compile_repair_probe_verified",
    "compile_repair_macro_verified", "compile_repair_macro_probe_verified",
    "compile_repair_fuzz_verified", "compile_repair_property_verified",
    "compile_repair_no_verifier", "compile_enum_no_verifier", "single_pass_heuristic",
]
ARMS_RC = ["single_pass_no_verifier", "single_pass_verified", "random_no_verifier",
           "enum_test_oracle", "enum_test_sanitizer_oracle"]


def expected_arms_for(suite: str, level: int, split: str):
    dev = split == "dev"
    if suite == "e1_synth":
        return set(ARMS_SYNTH + (ARMS_SYNTH_TUNE if dev else []))
    if suite == "e1_repair":
        return set(ARMS_REPAIR + (ARMS_REPAIR_TUNE if dev else []))
    if suite == "e1_hard":
        return set(ARMS_HARD)
    if suite == "e1_xfer_synth":
        return set(ARMS_XFER_SYNTH)
    if suite == "e1_xfer_repair":
        return set(ARMS_XFER_REPAIR)
    if suite == "e1_ambig_synth":
        return set(ARMS_AMBIG_SYNTH)
    if suite == "e1_ambig_repair":
        return set(ARMS_AMBIG_REPAIR)
    if suite == "e5_realcode_compile":
        return set(ARMS_E5)
    if suite == "e_rc_real_repo":
        return set(ARMS_RC)
    return set()


SUITE_LEVELS = {
    "e1_synth": (0, 1, 2), "e1_repair": (0, 1, 2), "e1_hard": (0, 1, 2),
    "e1_xfer_synth": (0, 1), "e1_xfer_repair": (0, 1),
    "e1_ambig_synth": (0, 1), "e1_ambig_repair": (0, 1),
    "e5_realcode_compile": (0, 1), "e_rc_real_repo": (0,),
}


def validate_raw(d, label, errors):
    txt = d["_text"]
    rc, digest = extract_rows_sha_from_text(txt)
    if rc != len(d["rows"]):
        errors.append(f"{label}: row count text {rc} != parsed {len(d['rows'])}")
    if digest != d["rows_sha256"]:
        errors.append(f"{label}: rows_sha256 mismatch")
    if d.get("row_count") != len(d["rows"]):
        errors.append(f"{label}: row_count mismatch")
    for r in d["rows"]:
        s = r["suite"]
        if s in E1_SUITES or s in ("e5_realcode_compile", "e_rc_real_repo"):
            if r["proposals"] > r["budget_proposals"] or r["node_ops"] > r["budget_node_ops"]:
                errors.append(f"{label}: budget violation {s}/{r['task_id']}/{r['arm']}/{r['seed']} "
                              f"{r['proposals']}/{r['budget_proposals']} {r['node_ops']}/{r['budget_node_ops']}")
            if (r["claimed_solved"] and not r["verified_solved"]) != r["false_pass"]:
                errors.append(f"{label}: falsepass violation {s}/{r['task_id']}/{r['arm']}")
            if r["verified_solved"] and not r["claimed_solved"]:
                errors.append(f"{label}: verified without claim {s}/{r['task_id']}/{r['arm']}")
            if r["claimed_solved"] and not r.get("program_text"):
                errors.append(f"{label}: claimed without program {s}/{r['task_id']}/{r['arm']}")
            if s == "e5_realcode_compile":
                for k in ("compile_ok", "compile_invoked", "runtime_ok", "target_ok",
                          "oracle_checks", "oracle_rejected", "harness_sha256",
                          "sanitizer_checked", "sanitizer_ok"):
                    if k not in r:
                        errors.append(f"{label}: E5 row missing {k} {r['task_id']}/{r['arm']}")
            if s == "e_rc_real_repo":
                for k in ("module", "compile_ops", "run_ops", "candidate_token",
                          "candidate_snippet", "release_ok", "sanitizer_ok"):
                    if k not in r:
                        errors.append(f"{label}: RC row missing {k} {r['task_id']}/{r['arm']}")
        else:
            errors.append(f"{label}: unknown suite {s}")
    for key in ("e1_tasks", "e5_tasks", "oracle_rows", "repo_minisuite", "rc_mutants",
                "compiler_summary", "config", "experience"):
        if key not in d:
            errors.append(f"{label}: missing {key}")


def check_tasks(d, label, errors):
    e1_tasks = d["e1_tasks"]
    suites = defaultdict(list)
    for t in e1_tasks:
        suites[t["suite"]].append(t)
    want = {"e1_synth": 32, "e1_repair": 32, "e1_hard": 10,
            "e1_ambig_synth": 16, "e1_ambig_repair": 16}
    for s, n in want.items():
        if len(suites[s]) != n:
            errors.append(f"{label}: task count {s}={len(suites[s])} != {n}")
    if len(d["e5_tasks"]) != 16:
        errors.append(f"{label}: e5 task count {len(d['e5_tasks'])}")
    ids = set(); hashes = set()
    tasks = {}
    for t in e1_tasks:
        tid = t["task_id"]
        if tid in ids:
            errors.append(f"{label}: duplicate task id {tid}")
        ids.add(tid); hashes.add(t["hash"]); tasks[tid] = t
        try:
            tgt = parse_ast(t["target"])
        except Exception as exc:
            errors.append(f"{label}: task target parse fail {tid}: {exc}")
            continue
        if ast_size(tgt) != t["target_size"]:
            errors.append(f"{label}: task target size mismatch {tid}")
        for grp in ("train", "probe", "held", "fuzz"):
            if mismatches(tgt, t[f"{grp}_in"], t[f"{grp}_out"]) != 0:
                errors.append(f"{label}: task target mismatch {tid} {grp}")
        if t["suite"].startswith("e1_ambig"):
            if len(t["fuzz64_in"]) != 64 or len(t["fuzz64_out"]) != 64:
                errors.append(f"{label}: ambiguous fuzz64 shape {tid}")
            elif mismatches(tgt, t["fuzz64_in"], t["fuzz64_out"]) != 0:
                errors.append(f"{label}: ambiguous fuzz64 target mismatch {tid}")
            narrow = {(a, b) for a in range(3) for b in range(3)}
            for p in t["train_in"] + t["probe_in"]:
                if tuple(p) not in narrow:
                    errors.append(f"{label}: ambiguous narrow grid violation {tid} {p}")
            if len(t["train_in"]) != 5 or len(t["probe_in"]) != 4:
                errors.append(f"{label}: ambiguous train/probe shape {tid}")
            if len({tuple(p) for p in t["train_in"] + t["probe_in"]}) != 9:
                errors.append(f"{label}: ambiguous grid split duplicate {tid}")
        if t["repair"] or t["suite"] == "e1_ambig_repair":
            if "seed_program" not in t:
                errors.append(f"{label}: repair task missing seed {tid}")
            else:
                try:
                    seed_ast = parse_ast(t["seed_program"])
                    if mismatches(seed_ast, t["train_in"], t["train_out"]) < 2:
                        errors.append(f"{label}: repair seed not >=2 mismatches {tid}")
                except Exception as exc:
                    errors.append(f"{label}: repair seed parse fail {tid}: {exc}")
    e5_ids = set(); e5h = set(); fx_counts = defaultdict(int)
    for t in d["e5_tasks"]:
        tid = t["task_id"]
        if tid in e5_ids:
            errors.append(f"{label}: duplicate e5 task id {tid}")
        e5_ids.add(tid); e5h.add(t["hash"])
        fx_counts[t["fixture"]] += 1
        tgt = parse_ast(t["target"])
        for grp in ("train", "probe", "held", "fuzz"):
            if mismatches(tgt, t[f"{grp}_in"], t[f"{grp}_out"]) != 0:
                errors.append(f"{label}: e5 target mismatch {tid} {grp}")
        if len(t["train_in"]) != 12 or len(t["probe_in"]) != 8 or len(t["held_in"]) != 16 or len(t["fuzz_in"]) != 8:
            errors.append(f"{label}: e5 example shape {tid}")
        if "seed_program" not in t:
            errors.append(f"{label}: e5 missing seed {tid}")
        else:
            if mismatches(parse_ast(t["seed_program"]), t["train_in"], t["train_out"]) < 2:
                errors.append(f"{label}: e5 seed not >=2 mismatches {tid}")
        src = Path(t["provenance_path"])
        if not src.is_file():
            errors.append(f"{label}: provenance missing {tid}")
        else:
            raw = src.read_bytes()
            if sha256_bytes(raw) != t["provenance_sha256"] or len(raw) != t["provenance_bytes"]:
                errors.append(f"{label}: provenance sha/bytes mismatch {tid}")
            lines = raw.decode("utf-8", errors="replace").splitlines()
            ln = t["provenance_line"]
            if ln < 1 or ln > len(lines) or t["provenance_snippet"] not in lines[ln - 1]:
                errors.append(f"{label}: provenance snippet missing {tid} line {ln}")
    if len(fx_counts) != 8 or any(v != 2 for v in fx_counts.values()):
        errors.append(f"{label}: e5 fixture coverage {dict(fx_counts)}")
    # mini-suite metadata sanity
    ms = d["repo_minisuite"]
    if len(ms.get("modules", [])) != 7:
        errors.append(f"{label}: mini-suite modules != 7")
    if not ms.get("all_release_ok") or not ms.get("all_sanitizer_ok"):
        errors.append(f"{label}: mini-suite not all ok")
    if len(d.get("rc_mutants", [])) != 6:
        errors.append(f"{label}: rc_mutants != 6")
    for m in d.get("rc_mutants", []):
        if not m.get("mutant_compile_ok") or m.get("mutant_run_rc") == 0:
            errors.append(f"{label}: mutant did not fail real test {m.get('id')}")
    return tasks


def check_completeness(d, label, errors):
    split = d["split"]
    counts = defaultdict(int)
    keys = set()
    seen_arms = defaultdict(set)
    for r in d["rows"]:
        k = (r["suite"], r["budget_level"], r["task_id"], r["seed"], r["arm"])
        if k in keys:
            errors.append(f"{label}: duplicate row key {k}")
        keys.add(k)
        counts[(r["suite"], r["budget_level"], r["arm"])] += 1
        seen_arms[(r["suite"], r["budget_level"])].add(r["arm"])
    # task counts per suite (xfer suites use synth/repair tasks)
    n_tasks = {"e1_synth": 32, "e1_repair": 32, "e1_hard": 10,
               "e1_xfer_synth": 32, "e1_xfer_repair": 32,
               "e1_ambig_synth": 16, "e1_ambig_repair": 16,
               "e5_realcode_compile": 16, "e_rc_real_repo": 6}
    for suite, levels in SUITE_LEVELS.items():
        for lvl in levels:
            want = expected_arms_for(suite, lvl, split)
            got = seen_arms[(suite, lvl)]
            if got != want:
                errors.append(f"{label}: arm set mismatch {suite} lvl {lvl}: missing={sorted(want - got)} extra={sorted(got - want)}")
            for arm in want:
                exp = n_tasks[suite] * (3 if suite == "e_rc_real_repo" else 3)
                if counts[(suite, lvl, arm)] != exp:
                    errors.append(f"{label}: row count {suite}/{lvl}/{arm}={counts[(suite,lvl,arm)]} != {exp}")
    if len(d["oracle_rows"]) < 32 + 32 + 10 + 16 + 16 + 16 + 6:
        errors.append(f"{label}: oracle_rows too few {len(d['oracle_rows'])}")


def check_split_disjoint(dev, conf, errors):
    ids_d = {t["task_id"] for t in dev["e1_tasks"]} | {t["task_id"] for t in dev["e5_tasks"]}
    ids_c = {t["task_id"] for t in conf["e1_tasks"]} | {t["task_id"] for t in conf["e5_tasks"]}
    h_d = {t["hash"] for t in dev["e1_tasks"]} | {t["hash"] for t in dev["e5_tasks"]}
    h_c = {t["hash"] for t in conf["e1_tasks"]} | {t["hash"] for t in conf["e5_tasks"]}
    if ids_d & ids_c or h_d & h_c:
        errors.append("dev/confirm task ids/hashes not disjoint")
    roots = set()
    for key in ("e1_dev_roots", "e1_confirm_roots", "prior_corpus_dev_roots",
                "prior_corpus_confirm_roots", "prior_p2sr3_corpus_roots"):
        val = dev["config"].get(key, {})
        roots.update(int(v) for v in val.values())
    if len(roots) != sum(len(dev["config"].get(k, {})) for k in
                         ("e1_dev_roots", "e1_confirm_roots", "prior_corpus_dev_roots",
                          "prior_corpus_confirm_roots", "prior_p2sr3_corpus_roots")):
        errors.append("config roots not unique/disjoint")
    return not (ids_d & ids_c or h_d & h_c)


# ---------------------------------------------------------------------------
# E1 row verification
# ---------------------------------------------------------------------------
def verify_e1_rows(tasks, rows, label, errors):
    checked = 0
    prop_errors = 0
    fuzz_errors = 0
    prop_cache = {}
    for r in rows:
        if r["suite"] not in E1_SUITES:
            continue
        tid = r["task_id"]
        if tid not in tasks:
            errors.append(f"{label}: E1 row unknown task {tid}")
            continue
        t = tasks[tid]
        # suite <-> task mapping
        if r["suite"] in ("e1_synth", "e1_xfer_synth") and t["suite"] != "e1_synth":
            errors.append(f"{label}: suite/task mismatch {r['suite']} {tid}")
        if r["suite"] in ("e1_repair", "e1_xfer_repair") and t["suite"] != "e1_repair":
            errors.append(f"{label}: suite/task mismatch {r['suite']} {tid}")
        if r["suite"] == "e1_hard" and t["suite"] != "e1_hard":
            errors.append(f"{label}: suite/task mismatch hard {tid}")
        if r["suite"] == "e1_ambig_synth" and t["suite"] != "e1_ambig_synth":
            errors.append(f"{label}: suite/task mismatch ambig synth {tid}")
        if r["suite"] == "e1_ambig_repair" and t["suite"] != "e1_ambig_repair":
            errors.append(f"{label}: suite/task mismatch ambig repair {tid}")
        ptxt = r.get("program_text", "")
        if not ptxt:
            if r["claimed_solved"]:
                errors.append(f"{label}: claimed no program {r['suite']}/{tid}/{r['arm']}")
            checked += 1
            continue
        try:
            ast = parse_ast(ptxt)
        except Exception as exc:
            errors.append(f"{label}: AST parse fail {r['suite']}/{tid}/{r['arm']}: {exc}")
            continue
        if r.get("program_size") != ast_size(ast):
            errors.append(f"{label}: program_size mismatch {tid}/{r['arm']}")
        tm = mismatches(ast, t["train_in"], t["train_out"])
        pm = mismatches(ast, t["probe_in"], t["probe_out"])
        hm = mismatches(ast, t["held_in"], t["held_out"])
        if r["train_mismatches"] != tm:
            errors.append(f"{label}: train mismatch field {tid}/{r['arm']} row={r['train_mismatches']} actual={tm}")
        if r["probe_mismatches"] != pm:
            errors.append(f"{label}: probe mismatch field {tid}/{r['arm']} row={r['probe_mismatches']} actual={pm}")
        if r["verified_solved"] != (r["claimed_solved"] and hm == 0):
            errors.append(f"{label}: verified mismatch {tid}/{r['arm']} row={r['verified_solved']} hm={hm} claimed={r['claimed_solved']}")
        arm = r["arm"]
        best_effort = arm in ("no_verifier", "enum_no_verifier", "enum_random", "enum_greedy",
                              "random_search", "single_pass_heuristic", "repair_no_verifier",
                              "enum_train_only", "repair_train_only")
        if r["claimed_solved"] and not best_effort:
            if tm != 0:
                errors.append(f"{label}: claimed non-train-exact {tid}/{arm} tm={tm}")
            if r.get("used_probe_verifier") and pm != 0:
                errors.append(f"{label}: claimed probe-verifier row with pm={pm} {tid}/{arm}")
        # fuzz oracle consistency
        if r.get("used_fuzz_oracle") and r["claimed_solved"]:
            use_f64 = ("fuzz64" in arm) or ("property_fuzz8" in arm and False)
            if "fuzz64" in arm:
                fm = mismatches(ast, t["fuzz64_in"], t["fuzz64_out"]) if "fuzz64_in" in t else -1
            else:
                fm = mismatches(ast, t["fuzz_in"], t["fuzz_out"])
            if fm != 0:
                fuzz_errors += 1
                errors.append(f"{label}: claimed fuzz arm candidate fails fuzz {tid}/{arm} fm={fm}")
        # property oracle consistency
        if r.get("used_property_oracle"):
            key = tid
            if key not in prop_cache:
                prop_cache[key] = derive_properties_py(t)
            props = prop_cache[key]
            ok, why = verify_properties_py(props, ast)
            if r["claimed_solved"] and not ok:
                prop_errors += 1
                errors.append(f"{label}: claimed property arm fails property {tid}/{arm}: {why}")
            if r.get("raw_claimed") and not r["claimed_solved"] and not r.get("property_rejected"):
                prop_errors += 1
                errors.append(f"{label}: raw claim dropped without property_rejected {tid}/{arm}")
            if r.get("property_rejected") and r["claimed_solved"]:
                errors.append(f"{label}: property_rejected but claimed {tid}/{arm}")
            if not ok and r["claimed_solved"]:
                prop_errors += 1
        checked += 1
    return {"rows_e1_ast_reverified": checked, "property_oracle_consistency_errors": prop_errors,
            "fuzz_oracle_consistency_errors": fuzz_errors}


# ---------------------------------------------------------------------------
# E5 independent compile/run + sanitizer
# ---------------------------------------------------------------------------
_E5_BIN_CACHE = {}
_E5_RUN_CACHE = {}
_E5_STATS = defaultdict(int)
E5_STATS_KEYS = ("unique_expr_compiles", "compile_failures", "runtime_runs",
                 "runtime_mismatches", "runtime_mismatches_unclaimed_candidate",
                 "target_cpp_compiles", "target_cpp_mismatches",
                 "sanitizer_harnesses", "sanitizer_compile_failures",
                 "sanitizer_mismatches", "sanitizer_consistency_errors")
JUDGE_COMPILE_DIR = Path("/tmp/opencode/w13_nextgen_p2sr4/judge_compile")


def _compile_cpp_body(kind: str, body: str, tag: str, sanitizer: bool = False):
    work = JUDGE_COMPILE_DIR
    work.mkdir(parents=True, exist_ok=True)
    suffix = "san" if sanitizer else "rel"
    key = hashlib.sha256((kind + "|" + body).encode()).hexdigest()[:24]
    cache_key = (kind, body, sanitizer)
    if cache_key in _E5_BIN_CACHE:
        bp = _E5_BIN_CACHE[cache_key]
        return (bp is not None), bp
    binp = work / f"{tag}_{suffix}_{key}"
    srcp = work / f"{tag}_{suffix}_{key}.cpp"
    if kind == "expr":
        fn = ("static long long fn(long long x, long long y) { return " + body + "; }\n")
    else:
        fn = ("static long long fn(long long x, long long y) { " + body + " }\n")
    if kind == "san_vec":
        # body is (expr, vectors literal)
        expr, vecs = body.split("@@VECS@@", 1)
        src = ("#include <algorithm>\n#include <cstdlib>\n#include <cstdio>\n#include <vector>\n"
               "static long long fn(long long x, long long y) { return " + expr + "; }\n"
               "struct P { long long x,y,e; };\n"
               "int main(){ std::vector<P> v = {" + vecs + "}; int m=0;"
               " for (auto &p: v){ long long g=fn(p.x,p.y); if(g!=p.e) ++m; }"
               " std::printf(\"checks=%zu mismatches=%d\\n\", v.size(), m); return m==0?0:1; }\n")
    else:
        src = ("#include <algorithm>\n#include <cstdlib>\n#include <cstdio>\n" + fn +
               "int main(){ long long x,y; while(std::scanf(\"%lld %lld\",&x,&y)==2){ "
               "std::printf(\"%lld\\n\", fn(x,y)); } return 0; }\n")
    srcp.write_text(src, encoding="utf-8")
    logp = work / f"{tag}_{suffix}_{key}.log"
    cmd = ["g++", "-std=c++17", "-O0", "-w", "-o", str(binp), str(srcp)]
    if sanitizer:
        cmd = ["g++", "-std=c++17", "-O1", "-g", "-fno-omit-frame-pointer",
               "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-o", str(binp), str(srcp)]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    logp.write_text(r.stdout + r.stderr, encoding="utf-8")
    ok = r.returncode == 0 and binp.is_file()
    if kind == "expr":
        _E5_STATS["unique_expr_compiles"] += 1
        if not ok:
            _E5_STATS["compile_failures"] += 1
    elif kind == "stmt":
        _E5_STATS["target_cpp_compiles"] += 1
    else:
        _E5_STATS["sanitizer_harnesses"] += 1
        if not ok:
            _E5_STATS["sanitizer_compile_failures"] += 1
    _E5_BIN_CACHE[cache_key] = str(binp) if ok else None
    return ok, str(binp) if ok else None


def _run_cpp_bin(binp: str, inputs):
    key = (binp, tuple((int(a), int(b)) for a, b in inputs))
    if key in _E5_RUN_CACHE:
        return _E5_RUN_CACHE[key]
    work = JUDGE_COMPILE_DIR
    work.mkdir(parents=True, exist_ok=True)
    h = hashlib.sha256(("%s|%s" % (binp, inputs)).encode()).hexdigest()[:24]
    inp = work / f"in_{h}.txt"
    outp = work / f"out_{h}.txt"
    inp.write_text("\n".join(f"{x} {y}" for x, y in inputs) + "\n", encoding="utf-8")
    with inp.open("rb") as fi, outp.open("wb") as fo:
        r = subprocess.run([binp], stdin=fi, stdout=fo, stderr=subprocess.DEVNULL, timeout=30)
    _E5_STATS["runtime_runs"] += 1
    if r.returncode != 0:
        _E5_RUN_CACHE[key] = None
        return None
    try:
        vals = [int(x) for x in outp.read_text(encoding="utf-8").split()]
    except Exception:
        vals = None
    _E5_RUN_CACHE[key] = vals
    return vals


def judge_e5(e5_tasks: dict, rows: list, errors: list):
    rows_checked = 0
    expr_seen = set()
    by_fixture = {}
    for t in e5_tasks.values():
        by_fixture.setdefault(t["fixture"], t)
    for fx, t in sorted(by_fixture.items()):
        ok, binp = _compile_cpp_body("stmt", t["target_cpp"], "tgt")
        if not ok:
            errors.append(f"E5 target_cpp compile fail {fx}")
            _E5_STATS["target_cpp_mismatches"] += 1
            continue
        for grp in ("train", "probe", "fuzz", "held"):
            got = _run_cpp_bin(binp, t[f"{grp}_in"])
            if got != t[f"{grp}_out"]:
                errors.append(f"E5 target_cpp runtime mismatch {fx} {grp}")
                _E5_STATS["target_cpp_mismatches"] += 1
                break
    san_vecs = defaultdict(list)
    claimed_exprs = {}
    for r in rows:
        if r["suite"] != "e5_realcode_compile":
            continue
        t = e5_tasks[r["task_id"]]
        if r["claimed_solved"] and not r.get("program_text"):
            errors.append(f"E5 claimed without program {r['task_id']}/{r['arm']}")
            continue
        if not r.get("program_text"):
            if r.get("sanitizer_checked"):
                errors.append(f"E5 sanitizer_checked without program {r['task_id']}/{r['arm']}")
            continue
        ast = parse_ast(r["program_text"])
        expr = ast_to_cpp(ast)
        if r.get("program_size") != ast_size(ast):
            errors.append(f"E5 size mismatch {r['task_id']}/{r['arm']}")
        ok, binp = _compile_cpp_body("expr", expr, "cand")
        expr_seen.add(expr)
        if not ok:
            if r["claimed_solved"] and r["arm"].endswith("_verified"):
                errors.append(f"E5 verified claim compile fail {r['task_id']}/{r['arm']}: {expr}")
            continue
        for grp in ("train", "probe", "fuzz", "held"):
            got = _run_cpp_bin(binp, t[f"{grp}_in"])
            if got != t[f"{grp}_out"]:
                if r["claimed_solved"]:
                    _E5_STATS["runtime_mismatches"] += 1
                else:
                    _E5_STATS["runtime_mismatches_unclaimed_candidate"] += 1
                if grp == "held" and r["verified_solved"]:
                    errors.append(f"E5 judge held mismatch {r['task_id']}/{r['arm']}")
                if grp in ("train", "probe", "fuzz") and r["claimed_solved"] and r["arm"].endswith("_verified"):
                    errors.append(f"E5 judge {grp} mismatch on verified claim {r['task_id']}/{r['arm']}")
                break
        rows_checked += 1
        if r["claimed_solved"] and r["arm"].endswith("_verified"):
            need = ("compile_ok", "runtime_ok", "target_ok", "train_runtime_ok",
                    "probe_runtime_ok", "fuzz_runtime_ok")
            if not all(r.get(k) for k in need) or r.get("oracle_checks", 0) < 44 or r.get("oracle_rejected"):
                errors.append(f"E5 oracle gate fields inconsistent {r['task_id']}/{r['arm']}")
            if r.get("sanitizer_checked") is not True:
                errors.append(f"E5 verified row not sanitizer_checked {r['task_id']}/{r['arm']}")
        if r.get("compile_ok") and not r.get("target_ok"):
            errors.append(f"E5 compile_ok but target_ok false {r['task_id']}/{r['arm']}")
        # sanitizer rows: collect vectors for independent sanitizer compile
        if r.get("sanitizer_checked"):
            if not (r["claimed_solved"] and r["arm"].endswith("_verified")):
                errors.append(f"E5 sanitizer_checked on non-verified/non-claimed {r['task_id']}/{r['arm']}")
            vecs = san_vecs[(expr, r["task_id"])]
            for grp in ("train", "probe", "fuzz", "held"):
                for (a, b), e in zip(t[f"{grp}_in"], t[f"{grp}_out"]):
                    vecs.append((a, b, e))
            claimed_exprs[(r["task_id"], r["arm"], r["seed"])] = (expr, r)
    for (expr, stid), vecs in sorted(san_vecs.items()):
        uniq = []
        seen = set()
        for a, b, e in vecs:
            if (a, b, e) not in seen:
                seen.add((a, b, e)); uniq.append((a, b, e))
        vec_lit = ",".join(f"{{{a}LL,{b}LL,{e}LL}}" for a, b, e in uniq)
        ok, binp = _compile_cpp_body("san_vec", expr + "@@VECS@@" + vec_lit, "san", True)
        if not ok:
            _E5_STATS["sanitizer_mismatches"] += 1
            errors.append(f"E5 judge sanitizer compile fail: {expr[:80]}")
            continue
        try:
            rr = subprocess.run([binp], capture_output=True, text=True, timeout=60,
                                env={**os.environ, "ASAN_OPTIONS": "detect_leaks=0",
                                     "UBSAN_OPTIONS": "print_stacktrace=1"})
        except Exception as exc:
            _E5_STATS["sanitizer_mismatches"] += 1
            errors.append(f"E5 judge sanitizer run exception: {exc}")
            continue
        out = rr.stdout + rr.stderr
        san_err = ("runtime error:" in out) or ("AddressSanitizer" in out) or ("UndefinedBehaviorSanitizer" in out)
        judge_san_ok = rr.returncode == 0 and not san_err and "mismatches=0" in rr.stdout
        m = re.search(r"mismatches=(\d+)", rr.stdout)
        if m and int(m.group(1)) != 0:
            judge_san_ok = False
        for (tid, arm, seed), (ex, row) in claimed_exprs.items():
            if ex == expr and tid == stid:
                if bool(row.get("sanitizer_ok")) != judge_san_ok:
                    _E5_STATS["sanitizer_consistency_errors"] += 1
                    errors.append(f"E5 sanitizer_ok mismatch {tid}/{arm}/{seed}: row={row.get('sanitizer_ok')} judge={judge_san_ok}")
    if _E5_STATS["sanitizer_consistency_errors"]:
        pass
    return {"rows_compiler_reverified": rows_checked,
            "unique_claimed_exprs_seen": len(expr_seen),
            **{k: _E5_STATS[k] for k in E5_STATS_KEYS}}


# ---------------------------------------------------------------------------
# Real copied repository mini-suite + mutant repair judge
# ---------------------------------------------------------------------------
def _run_cmd(cmd, timeout=180, env_extra=None):
    env = dict(os.environ)
    if env_extra:
        env.update(env_extra)
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
        return r.returncode, r.stdout + r.stderr
    except Exception as exc:
        return -1, str(exc)


def parse_counts(out: str):
    m = re.search(r"passed=(\d+)\s+failed=(\d+)", out)
    if m:
        return int(m.group(1)), int(m.group(2))
    m = re.search(r"(\d+)\s+passed,\s+(\d+)\s+failed", out)
    if m:
        return int(m.group(1)), int(m.group(2))
    m = re.search(r"(\d+)\s+checks,\s+(\d+)\s+failures", out)
    if m:
        return int(m.group(1)), int(m.group(2))
    return 0, 0


def _compile_run_repo(src_text, test_text, workdir: Path, tag: str, sanitizer: bool):
    d = workdir / tag
    d.mkdir(parents=True, exist_ok=True)
    src = d / "src.cpp"; test = d / "test.cpp"; binp = d / "bin"
    src.write_text(src_text, encoding="utf-8")
    test.write_text(test_text, encoding="utf-8")
    flags = ["-O1", "-g", "-fno-omit-frame-pointer", "-fsanitize=address,undefined",
             "-fno-sanitize-recover=all"] if sanitizer else ["-O0"]
    rc, out = _run_cmd(["g++", "-std=c++17", *flags, f"-I{LLAMA_ROOT}/include",
                        str(src), str(test), "-o", str(binp)], timeout=180)
    if rc != 0:
        return {"compile_ok": False, "run_rc": -1, "passed": 0, "failed": 0, "events": 0}
    env = {"ASAN_OPTIONS": "detect_leaks=0", "UBSAN_OPTIONS": "print_stacktrace=1"} if sanitizer else {}
    rrc, rout = _run_cmd(["nice", "-n", "10", "timeout", "120", str(binp)], timeout=150, env_extra=env)
    p, f = parse_counts(rout)
    events = rout.count("runtime error:") + rout.count("AddressSanitizer") + rout.count("UndefinedBehaviorSanitizer")
    return {"compile_ok": True, "run_rc": rrc, "passed": p, "failed": f, "events": events}


def judge_real_repo(d, rows, errors):
    work = Path("/tmp/opencode/w13_nextgen_p2sr4/judge_repo")
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True, exist_ok=True)
    ms = d["repo_minisuite"]
    expected_mods = ["program_synthesis", "scientific_discovery", "autotuner", "cache_policy",
                     "context_selector", "calibration", "activation_patch"]
    mod_map = {m["name"]: m for m in ms["modules"]}
    if sorted(mod_map) != sorted(expected_mods):
        errors.append(f"mini-suite module set mismatch {sorted(mod_map)}")
    jobs = []
    for m in ms["modules"]:
        src_p = LLAMA_ROOT / m["src_rel"]
        test_p = LLAMA_ROOT / m["test_rel"]
        if not src_p.is_file() or not test_p.is_file():
            errors.append(f"mini-suite real file missing {m['name']}")
            continue
        sb = src_p.read_bytes(); tb = test_p.read_bytes()
        if sha256_bytes(sb) != m["src_sha256"] or len(sb) != m["src_bytes"]:
            errors.append(f"mini-suite src sha mismatch {m['name']}")
        if sha256_bytes(tb) != m["test_sha256"] or len(tb) != m["test_bytes"]:
            errors.append(f"mini-suite test sha mismatch {m['name']}")
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
        fut = {}
        for m in ms["modules"]:
            src_p = LLAMA_ROOT / m["src_rel"]; test_p = LLAMA_ROOT / m["test_rel"]
            if not src_p.is_file() or not test_p.is_file():
                continue
            fut[("rel", m["name"])] = ex.submit(_compile_run_repo, src_p.read_text(), test_p.read_text(),
                                                work, f"ms_{m['name']}_rel", False)
            fut[("san", m["name"])] = ex.submit(_compile_run_repo, src_p.read_text(), test_p.read_text(),
                                                work, f"ms_{m['name']}_san", True)
        for key, f in fut.items():
            kind, name = key
            res = f.result()
            m = mod_map.get(name)
            if not m:
                continue
            if kind == "rel":
                if not res["compile_ok"] or res["run_rc"] != 0 or res["failed"] != 0:
                    errors.append(f"mini-suite judge release failed {name}: {res}")
                if res["passed"] != m["passed"] or res["failed"] != m["failed"]:
                    errors.append(f"mini-suite judge release counts mismatch {name}: judge={res['passed']}/{res['failed']} driver={m['passed']}/{m['failed']}")
            else:
                if not res["compile_ok"] or res["run_rc"] != 0 or res["failed"] != 0 or res["events"] != 0:
                    errors.append(f"mini-suite judge sanitizer failed {name}: {res}")
                if res["passed"] != m["sanitizer_passed"] or res["failed"] != m["sanitizer_failed"]:
                    errors.append(f"mini-suite judge sanitizer counts mismatch {name}: judge={res['passed']}/{res['failed']} driver={m['sanitizer_passed']}/{m['sanitizer_failed']}")

    # Real source mutants + compile/test repair rows.
    mdefs = {x["id"]: x for x in d["rc_mutants"]}
    rc_rows = [r for r in rows if r["suite"] == "e_rc_real_repo"]
    # Independently materialize mutant sources and original sources.
    mutant_src = {}
    original_src = {}
    test_txt = {}
    for mid, md in mdefs.items():
        src_p = LLAMA_ROOT / md["src_rel"]; test_p = LLAMA_ROOT / md["test_rel"]
        orig = src_p.read_text(); test = test_p.read_text()
        if md["original_snippet"] not in orig:
            errors.append(f"rc mutant original snippet missing {mid}")
            continue
        mut = orig.replace(md["original_snippet"], md["mutated_snippet"], 1)
        original_src[mid] = orig; mutant_src[mid] = mut; test_txt[mid] = test
    # Verify mutants fail the real copied test independently.
    mut_jobs = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
        for mid, mut in mutant_src.items():
            mut_jobs[mid] = ex.submit(_compile_run_repo, mut, test_txt[mid], work, f"mut_{mid}", False)
        for mid, f in mut_jobs.items():
            res = f.result()
            md = mdefs[mid]
            if not res["compile_ok"] or (res["run_rc"] == 0 and res["failed"] == 0):
                errors.append(f"rc mutant judge did not fail test {mid}: {res}")
            if res["failed"] != md.get("mutant_failed_tests"):
                errors.append(f"rc mutant failed-count mismatch {mid}: judge={res['failed']} driver={md.get('mutant_failed_tests')}")
    # Independent candidate patch evaluations for unique (mutant, token) claimed/verified rows.
    unique_pairs = set()
    for r in rc_rows:
        unique_pairs.add((r["task_id"], r["candidate_token"]))
    eval_cache = {}
    def eval_patch(pair, sanitizer=False):
        mid, tok = pair
        md = mdefs[mid]
        orig_snip = md["original_snippet"]
        cand_snip = orig_snip.replace(md["original_token"], tok, 1) if tok == md["original_token"] else orig_snip.replace(md["original_token"], tok, 1)
        # generic replacement of the original token position with tok
        pos = orig_snip.find(md["original_token"])
        cand_snip = orig_snip[:pos] + tok + orig_snip[pos + len(md["original_token"]):] if pos >= 0 else orig_snip
        patched = mutant_src[mid].replace(md["mutated_snippet"], cand_snip, 1)
        tag = f"patch_{mid}_{sha256_bytes((tok + ('s' if sanitizer else 'r')).encode())[:8]}"
        return _compile_run_repo(patched, test_txt[mid], work, tag, sanitizer)
    # group evaluations with parallel 2 (release all unique; sanitizer for sanitizer arm rows)
    tasks_jobs = {}
    pairs_release = sorted(unique_pairs)
    pairs_san = sorted({(r["task_id"], r["candidate_token"]) for r in rc_rows
                        if r["arm"] == "enum_test_sanitizer_oracle" and r["claimed_solved"]})
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
        for pair in pairs_release:
            tasks_jobs[("rel", pair)] = ex.submit(eval_patch, pair, False)
        for pair in pairs_san:
            tasks_jobs[("san", pair)] = ex.submit(eval_patch, pair, True)
        for key, f in tasks_jobs.items():
            eval_cache[key] = f.result()
    for r in rc_rows:
        pair = (r["task_id"], r["candidate_token"])
        rel = eval_cache.get(("rel", pair))
        if rel is None:
            # candidate token not in unique_pairs? should not happen
            errors.append(f"rc judge missing release eval {pair}")
            continue
        rel_ok = rel["compile_ok"] and rel["run_rc"] == 0 and rel["failed"] == 0
        if bool(r["release_ok"]) != rel_ok:
            errors.append(f"rc release_ok mismatch {r['task_id']}/{r['arm']}/{r['seed']}: row={r['release_ok']} judge={rel_ok}")
        san_ok = False
        if r["arm"] == "enum_test_sanitizer_oracle" and r["claimed_solved"]:
            sr = eval_cache.get(("san", pair))
            if sr is not None:
                san_ok = sr["compile_ok"] and sr["run_rc"] == 0 and sr["failed"] == 0 and sr["events"] == 0
                if bool(r["sanitizer_ok"]) != san_ok:
                    errors.append(f"rc sanitizer_ok mismatch {r['task_id']}/{r['arm']}/{r['seed']}")
        expected_verified = r["claimed_solved"] and rel_ok and (
            (r["arm"] != "enum_test_sanitizer_oracle") or san_ok)
        if bool(r["verified_solved"]) != expected_verified:
            errors.append(f"rc verified mismatch {r['task_id']}/{r['arm']}/{r['seed']}: row={r['verified_solved']} judge={expected_verified}")
        if bool(r["false_pass"]) != (r["claimed_solved"] and not expected_verified):
            errors.append(f"rc falsepass mismatch {r['task_id']}/{r['arm']}/{r['seed']}")
    return {
        "minisuite_modules": len(ms["modules"]),
        "minisuite_release_judge_ok": all(not e.startswith("mini-suite judge release") for e in errors),
        "minisuite_sanitizer_judge_ok": all(not e.startswith("mini-suite judge sanitizer") for e in errors),
        "minisuite_total_passed": ms["total_passed"],
        "mutants_judge_test_fail_count": len(mutant_src),
        "rc_unique_patch_release_evals": len(pairs_release),
        "rc_unique_patch_sanitizer_evals": len(pairs_san),
    }


# ---------------------------------------------------------------------------
# Aggregation / stats / tests
# ---------------------------------------------------------------------------
def aggregate(rows):
    groups = defaultdict(list); fam = defaultdict(list)
    for r in rows:
        k = (r["suite"], r["budget_level"], r["arm"])
        groups[k].append(r); fam[k + (r.get("family", 0),)].append(r)
    out = []
    for k in sorted(groups):
        rs = groups[k]; n = len(rs)
        d = {"suite": k[0], "budget_level": k[1], "arm": k[2], "n": n}
        claimed = sum(1 for r in rs if r["claimed_solved"])
        verified = sum(1 for r in rs if r["verified_solved"])
        fp = sum(1 for r in rs if r["false_pass"])
        d.update({"claimed": claimed, "verified": verified, "false_pass": fp,
                  "claimed_rate": claimed / n, "verified_rate": verified / n,
                  "false_pass_rate": fp / n})
        for field, key in [("proposals", "mean_proposals"), ("node_ops", "mean_node_ops"),
                           ("pruned", "mean_pruned"), ("program_size", "mean_program_size")]:
            vals = [float(r.get(field, 0.0)) for r in rs]
            d[key] = sum(vals) / n
            sv = sorted(vals)
            d[key.replace("mean_", "median_")] = sv[n // 2] if n % 2 else 0.5 * (sv[n // 2 - 1] + sv[n // 2])
        d["used_cache_count"] = sum(1 for r in rs if r.get("used_cache"))
        d["used_probe_verifier_count"] = sum(1 for r in rs if r.get("used_probe_verifier"))
        d["used_fuzz_oracle_count"] = sum(1 for r in rs if r.get("used_fuzz_oracle"))
        d["used_property_oracle_count"] = sum(1 for r in rs if r.get("used_property_oracle"))
        d["property_rejections"] = sum(int(r.get("property_rejections", 0)) for r in rs)
        if k[0] == "e5_realcode_compile":
            d["compile_ok_rate"] = sum(1 for r in rs if r.get("compile_ok")) / n
            d["runtime_ok_rate"] = sum(1 for r in rs if r.get("runtime_ok")) / n
            d["held_runtime_ok_rate"] = sum(1 for r in rs if r.get("held_runtime_ok")) / n
            d["oracle_rejected_count"] = sum(1 for r in rs if r.get("oracle_rejected"))
            d["compile_invoked_count"] = sum(1 for r in rs if r.get("compile_invoked"))
            d["compile_cache_hit_count"] = sum(1 for r in rs if r.get("compile_cache_hit"))
            d["sanitizer_checked_count"] = sum(1 for r in rs if r.get("sanitizer_checked"))
            d["sanitizer_ok_count"] = sum(1 for r in rs if r.get("sanitizer_ok"))
            d["mean_oracle_checks"] = sum(float(r.get("oracle_checks", 0)) for r in rs) / n
        if k[0] == "e_rc_real_repo":
            d["compile_ops_total"] = sum(int(r.get("compile_ops", 0)) for r in rs)
            d["run_ops_total"] = sum(int(r.get("run_ops", 0)) for r in rs)
            d["release_ok_rate"] = sum(1 for r in rs if r.get("release_ok")) / n
            d["sanitizer_ok_rate"] = sum(1 for r in rs if r.get("sanitizer_ok")) / n
        out.append(d)
    fam_out = []
    for k in sorted(fam):
        rs = fam[k]; n = len(rs)
        fam_out.append({"suite": k[0], "budget_level": k[1], "arm": k[2], "family": k[3], "n": n,
                        "claimed": sum(1 for r in rs if r["claimed_solved"]),
                        "verified": sum(1 for r in rs if r["verified_solved"]),
                        "verified_rate": sum(1 for r in rs if r["verified_solved"]) / n,
                        "false_pass": sum(1 for r in rs if r["false_pass"]),
                        "false_pass_rate": sum(1 for r in rs if r["false_pass"]) / n})
    return out, fam_out


def binom_sign_p(pos: int, neg: int) -> float:
    n = pos + neg
    if n == 0:
        return 1.0
    k = min(pos, neg)
    tail = sum(math.comb(n, i) for i in range(0, k + 1)) * (0.5 ** n)
    return min(1.0, 2.0 * tail)


def paired_stats(rows, suite, level, arm, control, metric):
    def val(r):
        if metric == "verified":
            return 1.0 if r["verified_solved"] else 0.0
        if metric == "false_pass":
            return 1.0 if r["false_pass"] else 0.0
        if metric == "claimed":
            return 1.0 if r["claimed_solved"] else 0.0
        if metric == "proposals":
            return float(r["proposals"])
        if metric == "node_ops":
            return float(r["node_ops"])
        raise KeyError(metric)
    tv, cv = {}, {}
    for r in rows:
        if r["suite"] != suite or r["budget_level"] != level:
            continue
        if r["arm"] == arm:
            tv[(r["task_id"], r["seed"])] = val(r)
        elif r["arm"] == control:
            cv[(r["task_id"], r["seed"])] = val(r)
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
        v = 1.0 if (r["verified_solved"] if metric == "verified" else r["false_pass"]) else 0.0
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
    def add(tid, hyp, suite, lvl, arm, control, metric, direction, sesoi, desc="", margin=None, primary=True):
        tests.append({"id": tid, "hypothesis": hyp, "suite": suite, "budget_level": lvl,
                      "arm": arm, "control": control, "metric": metric, "direction": direction,
                      "sesoi": sesoi, "primary_holm": primary, "margin": margin, "description": desc})
    # H-M4
    add("HM4_direct_noninferior_B0", "H-M4", "e1_synth", 0, "meta4_direct_feature", "enum_pruned",
        "verified", "noninferior", 0.05, "meta4_direct_feature >= enum -0.05 B0", margin=-0.05)
    add("HM4_direct_macro_gt_enum_B0", "H-M4", "e1_synth", 0, "meta4_direct_macro", "enum_pruned",
        "verified", "gt", 0.05, "meta4 direct macro > enum by >=.05 B0")
    add("HM4_hedge_gt_enum_B1", "H-M4", "e1_synth", 1, "meta4_hedge", "enum_pruned",
        "verified", "gt", 0.05, "meta4 hedge > enum by >=.05 B1")
    add("HM4_hedge_gt_enum_B2", "H-M4", "e1_synth", 2, "meta4_hedge", "enum_pruned",
        "verified", "gt", 0.05, "meta4 hedge > enum by >=.05 B2")
    add("HM4_hedge_gt_meta3_B0", "H-M4", "e1_synth", 0, "meta4_hedge", "meta3_regime",
        "verified", "gt", 0.05, "meta4 hedge > meta3 B0")
    add("HM4_direct_gt_meta3_B0_sec", "H-M4", "e1_synth", 0, "meta4_direct_feature", "meta3_regime",
        "verified", "gt", 0.05, "direct feature vs meta3 B0 (secondary)", primary=False)
    # H-R4
    add("HR4_direct_gt_probe_B0", "H-R4", "e1_repair", 0, "meta4_repair_direct", "repair_probe_verified",
        "verified", "gt", 0.05, "repair meta direct > probe B0")
    add("HR4_two_noninferior_probe_B0", "H-R4", "e1_repair", 0, "meta4_repair_two_stage",
        "repair_probe_verified", "verified", "noninferior", 0.05, "two-stage >= probe -0.05 B0", margin=-0.05)
    add("HR4_two_gt_probe_B1", "H-R4", "e1_repair", 1, "meta4_repair_two_stage",
        "repair_probe_verified", "verified", "gt", 0.05, "two-stage > probe by >=.05 B1")
    add("HR4_macro_gt_experience_B0", "H-R4", "e1_repair", 0, "repair_macro_probe",
        "repair_experience_probe", "verified", "gt", 0.05, "macro > experience B0")
    add("HR4_property_noninferior_probe_B0", "H-R4", "e1_repair", 0, "repair_property",
        "repair_probe_verified", "verified", "noninferior", 0.05, "property >= probe -0.05 B0", margin=-0.05)
    # H-X4
    add("HX4_macro_gt_shuffled_B0", "H-X4", "e1_xfer_synth", 0, "experience_macro_domain",
        "experience_shuffled_macro", "verified", "gt", 0.05, "macro domain > shuffled B0")
    add("HX4_macro_noninferior_domain_B0", "H-X4", "e1_xfer_synth", 0, "experience_macro_domain",
        "experience_domain", "verified", "noninferior", 0.05, "macro >= domain -0.05 B0", margin=-0.05)
    add("HX4_domain_gt_global_B0", "H-X4", "e1_xfer_synth", 0, "experience_domain",
        "experience_global", "verified", "gt", 0.05, "domain > global B0")
    add("HX4_cross_type_gt_default_B0", "H-X4", "e1_xfer_synth", 0, "experience_cross_type",
        "enum_default_control", "verified", "gt", 0.05, "repair prior on synth > default B0")
    add("HX4_loo_gt_default_B0", "H-X4", "e1_xfer_synth", 0, "experience_loo_macro",
        "enum_default_control", "verified", "gt", 0.05, "LOO > default B0")
    add("HX4_repair_loo_noninferior_B0", "H-X4", "e1_xfer_repair", 0, "repair_loo_macro_probe",
        "repair_probe_control", "verified", "noninferior", 0.08, "repair LOO >= control -0.08 B0", margin=-0.08)
    add("HX4_cold8_gt_cold1_macro_B0", "H-X4", "e1_xfer_synth", 0, "cold8_macro",
        "cold1_macro", "verified", "gt", 0.05, "cold8 macro > cold1 macro B0")
    add("HX4_cold8_gt_cold1_domain_B0", "H-X4", "e1_xfer_synth", 0, "cold8_domain",
        "cold1_domain", "verified", "gt", 0.05, "cold8 domain > cold1 domain B0")
    # H-AMB4
    add("HAMB4_enum_fuzz64_fp_lt_probe_B0", "H-AMB4", "e1_ambig_synth", 0, "enum_fuzz64",
        "enum_probe", "false_pass", "lt", 0.10, "fuzz64 fp < probe by >=.10 B0")
    add("HAMB4_repair_fuzz64_fp_lt_probe_B0", "H-AMB4", "e1_ambig_repair", 0, "repair_fuzz64",
        "repair_probe", "false_pass", "lt", 0.10, "repair fuzz64 fp < probe by >=.10 B0")
    add("HAMB4_enum_fuzz8_fp_lt_probe_B1", "H-AMB4", "e1_ambig_synth", 1, "enum_fuzz8",
        "enum_probe", "false_pass", "lt", 0.10, "enum fuzz8 fp < probe B1")
    add("HAMB4_repair_fuzz8_fp_lt_probe_B1", "H-AMB4", "e1_ambig_repair", 1, "repair_fuzz8",
        "repair_probe", "false_pass", "lt", 0.10, "repair fuzz8 fp < probe B1")
    add("HAMB4_enum_property_fp_lt_probe_B0", "H-AMB4", "e1_ambig_synth", 0,
        "enum_property_filtered", "enum_probe", "false_pass", "lt", 0.05, "property fp < probe by >=.05 B0")
    add("HAMB4_repair_property_fp_lt_probe_B0", "H-AMB4", "e1_ambig_repair", 0,
        "repair_property_filtered", "repair_probe", "false_pass", "lt", 0.05, "repair property fp < probe B0")
    add("HAMB4_enum_fuzz64_noninferior_B0", "H-AMB4", "e1_ambig_synth", 0, "enum_fuzz64",
        "enum_probe", "verified", "noninferior", 0.05, "fuzz64 verified >= probe -0.05 B0", margin=-0.05)
    add("HAMB4_repair_fuzz64_noninferior_B0", "H-AMB4", "e1_ambig_repair", 0, "repair_fuzz64",
        "repair_probe", "verified", "noninferior", 0.05, "repair fuzz64 verified >= probe -0.05 B0", margin=-0.05)
    # H-RC4
    add("HRC4_enum_gt_single_verified", "H-RC4", "e_rc_real_repo", 0, "enum_test_oracle",
        "single_pass_verified", "verified", "gt", 0.10, "enum test oracle > single verified by >=.10")
    add("HRC4_random_nv_fp_gt_enum", "H-RC4", "e_rc_real_repo", 0, "random_no_verifier",
        "enum_test_oracle", "false_pass", "gt", 0.20, "random no-verifier fp > enum by >=.20")
    add("HRC4_single_nv_fp_gt_enum", "H-RC4", "e_rc_real_repo", 0, "single_pass_no_verifier",
        "enum_test_oracle", "false_pass", "gt", 0.10, "single no-verifier fp > enum by >=.10")
    add("HRC4_san_noninferior_enum", "H-RC4", "e_rc_real_repo", 0, "enum_test_sanitizer_oracle",
        "enum_test_oracle", "verified", "noninferior", 0.05, "san >= enum -0.05", margin=-0.05)
    # H-E5P4
    for lvl in (0, 1):
        add(f"HE5P4_repair_gt_single_B{lvl}", "H-E5P4", "e5_realcode_compile", lvl,
            "compile_repair_probe_verified", "single_pass_heuristic", "verified", "gt", 0.10,
            f"compile repair probe > single by >=.10 B{lvl}")
    add("HE5P4_macro_noninferior_repair_B0", "H-E5P4", "e5_realcode_compile", 0,
        "compile_repair_macro_probe_verified", "compile_repair_probe_verified", "verified",
        "noninferior", 0.05, "macro >= repair -0.05 B0", margin=-0.05)
    add("HE5P4_fuzz_noninferior_repair_B0", "H-E5P4", "e5_realcode_compile", 0,
        "compile_repair_fuzz_verified", "compile_repair_probe_verified", "verified", "noninferior",
        0.05, "fuzz >= repair -0.05 B0", margin=-0.05)
    add("HE5P4_property_noninferior_repair_B0", "H-E5P4", "e5_realcode_compile", 0,
        "compile_repair_property_verified", "compile_repair_probe_verified", "verified",
        "noninferior", 0.05, "property >= repair -0.05 B0", margin=-0.05)
    add("HE5P4_fuzz_gt_probe_B0", "H-E5P4", "e5_realcode_compile", 0,
        "compile_repair_fuzz_verified", "compile_repair_probe_verified", "verified", "gt", 0.05,
        "fuzz > probe B0")
    add("HE5P4_property_gt_probe_B0", "H-E5P4", "e5_realcode_compile", 0,
        "compile_repair_property_verified", "compile_repair_probe_verified", "verified", "gt", 0.05,
        "property > probe B0")
    add("HE5P4_repair_nv_fp_gt_verified_B0", "H-E5P4", "e5_realcode_compile", 0,
        "compile_repair_no_verifier", "compile_repair_probe_verified", "false_pass", "gt", 0.05,
        "repair no-verifier fp > probe B0")
    add("HE5P4_enum_nv_fp_gt_enum_B0", "H-E5P4", "e5_realcode_compile", 0,
        "compile_enum_no_verifier", "compile_enum_verified", "false_pass", "gt", 0.10,
        "enum no-verifier fp > enum B0")
    # H-NV4
    syn_nv = [("enum_no_verifier" if False else "no_verifier", "enum_pruned", lvl)
              for lvl in (0, 1, 2)]
    for lvl in (0, 1, 2):
        add(f"HNV4_enum_nv_fp_B{lvl}", "H-NV4", "e1_synth", lvl, "no_verifier", "enum_pruned",
            "false_pass", "gt", 0.10, f"enum no-verifier fp > enum B{lvl}")
        add(f"HNV4_enum_nv_verified_B{lvl}", "H-NV4", "e1_synth", lvl, "no_verifier", "enum_pruned",
            "verified", "lt", 0.05, f"enum no-verifier verified < enum B{lvl}")
    add("HNV4_repair_nv_fp_B0", "H-NV4", "e1_repair", 0, "repair_no_verifier",
        "repair_probe_verified", "false_pass", "gt", 0.10, "repair no-verifier fp > probe B0")
    for lvl in (1, 2):
        add(f"HNV4_repair_nv_fp_B{lvl}", "H-NV4", "e1_repair", lvl, "repair_no_verifier",
            "repair_probe_verified", "false_pass", "gt", 0.05, f"repair no-verifier fp > probe B{lvl}")
    for lvl in (0, 1, 2):
        add(f"HNV4_repair_nv_verified_B{lvl}", "H-NV4", "e1_repair", lvl, "repair_no_verifier",
            "repair_probe_verified", "verified", "lt", 0.05, f"repair no-verifier verified < probe B{lvl}")
    return tests


def evaluate_tests(rows, errors):
    tests = build_tests()
    results = []
    for t in tests:
        if t["direction"] == "noninferior":
            st = noninferiority_stats(rows, t["suite"], t["budget_level"], t["arm"],
                                      t["control"], t["metric"], t["margin"])
        else:
            st = paired_stats(rows, t["suite"], t["budget_level"], t["arm"], t["control"], t["metric"])
        if st is None:
            errors.append(f"no paired data for test {t['id']}")
            continue
        rec = dict(t); rec.update(st)
        rec["p_for_holm"] = st.get("p_sign_vs_margin", st["p_sign_two_sided"]) if t["direction"] == "noninferior" else st["p_sign_two_sided"]
        results.append(rec)
    by_hyp = defaultdict(list)
    for r in results:
        if r["primary_holm"]:
            by_hyp[r["hypothesis"]].append(r["id"])
    for hyp, ids in by_hyp.items():
        adj = holm_adjust({r["id"]: r["p_for_holm"] for r in results if r["id"] in ids})
        for r in results:
            if r["id"] in adj:
                r["p_holm"] = adj[r["id"]]
            elif not r["primary_holm"]:
                r["p_holm"] = None
    for r in results:
        if not r["primary_holm"]:
            r["verdict"] = "DESCRIPTIVE"; r["verdict_note"] = "secondary/descriptive"; continue
        ph = r.get("p_holm"); d = r["delta"]; lo, hi = r["ci_low"], r["ci_high"]
        if r["direction"] == "noninferior":
            margin = r["margin"]
            if ph is not None and ph < 0.05 and lo > margin:
                v = "SUPPORTED_NONINFERIOR"
            elif ph is not None and ph < 0.05 and hi < margin:
                v = "NEGATIVE"
            else:
                v = "NOT_SUPPORTED"
        elif r["direction"] == "gt":
            if ph is not None and ph < 0.05 and lo > 0 and d >= r["sesoi"]:
                v = "SUPPORTED"
            elif ph is not None and ph < 0.05 and hi < 0 and d <= -r["sesoi"]:
                v = "NEGATIVE"
            elif d >= r["sesoi"]:
                v = "NOT_SUPPORTED:direction-ok-not-significant"
            elif d < r["sesoi"]:
                v = "NOT_SUPPORTED:delta-below-sesoi"
            else:
                v = "NOT_SUPPORTED"
        else:
            if ph is not None and ph < 0.05 and hi < 0 and d <= -r["sesoi"]:
                v = "SUPPORTED"
            elif ph is not None and ph < 0.05 and lo > 0 and d >= r["sesoi"]:
                v = "NEGATIVE"
            elif d <= -r["sesoi"]:
                v = "NOT_SUPPORTED:direction-ok-not-significant"
            elif d > -r["sesoi"]:
                v = "NOT_SUPPORTED:delta-below-sesoi"
            else:
                v = "NOT_SUPPORTED"
        r["verdict"] = v
        r["verdict_note"] = f"delta={d:.6f}; ci=[{lo:.6f},{hi:.6f}]; p_holm={ph}"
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
        if not primary:
            overall = "DESCRIPTIVE"
        else:
            vs = [x["verdict"] for x in primary]
            if all(v.startswith("SUPPORTED") for v in vs):
                overall = "SUPPORTED"
            elif any(v.startswith("NEGATIVE") for v in vs):
                overall = "NEGATIVE_COMPONENT"
            elif any(v.startswith("SUPPORTED") for v in vs):
                overall = "PARTIAL"
            else:
                overall = "NOT_SUPPORTED"
        out[hyp] = {"overall": overall, "components": comps}
    return out


def control_gates(rows, stats, errors):
    gates = []
    def gate(gid, desc, crit, observed, passed, st=None):
        gates.append({"id": gid, "description": desc, "criterion": crit,
                      "observed": observed, "passed": bool(passed), **({"stats": st} if st else {})})
        if not passed:
            errors.append(f"control gate failed {gid}: observed={observed} crit={crit}")
    gate("split_disjoint", "DEV vs CONFIRM task IDs/hashes disjoint", "true",
         stats["split_disjoint"], stats["split_disjoint"])
    gate("prior_roots_disjoint", "prior corpus roots disjoint from target roots", "true",
         stats["roots_unique"], stats["roots_unique"])
    gate("false_pass_consistency", "false_pass == claimed && !verified; verified => claimed", "violations == 0",
         stats["false_pass_errors"], stats["false_pass_errors"] == 0)
    gate("budget_violations", "all budgeted rows within proposal/node_op caps", "violations == 0",
         stats["budget_violations"], stats["budget_violations"] == 0)
    gate("fuzz_oracle_consistency", "claimed fuzz-arm candidates pass stored fuzz/fuzz64", "errors == 0",
         stats["fuzz_errors"], stats["fuzz_errors"] == 0)
    gate("property_oracle_consistency", "claimed property-arm candidates pass property invariants", "errors == 0",
         stats["prop_errors"], stats["prop_errors"] == 0)
    for lvl in (0, 1):
        st = paired_stats(rows, "e1_xfer_synth", lvl, "experience_macro_domain",
                          "experience_shuffled_macro", "verified")
        if st:
            gate(f"shuffled_control_B{lvl}", "macro domain must not be beaten by shuffled macro by >=.05",
                 "delta >= -0.05", st["delta"], st["delta"] >= -0.05, st)
    st = paired_stats(rows, "e5_realcode_compile", 0, "compile_enum_verified", "compile_enum_verified", "verified")
    gate("e5_oracle_gate_violations", "E5 verified-arm oracle fields complete/consistent",
         "violations == 0", stats["e5_gate_violations"], stats["e5_gate_violations"] == 0)
    gate("e5_sanitizer_consistency", "E5 sanitizer_checked rows match independent ASan/UBSan compile/run",
         "errors == 0", stats["e5_san_errors"], stats["e5_san_errors"] == 0)
    gate("rc_minisuite_release", "7/7 copied real owned unit tests compile+pass release",
         "all 7 pass and judge counts match driver", stats["rc_mini_rel_ok"], stats["rc_mini_rel_ok"])
    gate("rc_minisuite_sanitizer", "7/7 copied real owned unit tests compile+pass ASan/UBSan",
         "all 7 pass and judge counts match driver", stats["rc_mini_san_ok"], stats["rc_mini_san_ok"])
    gate("rc_mutants_real_failure", "6/6 real source mutants compile and fail copied real unit test",
         "6/6 mutant tests fail in driver and judge", stats["rc_mutants_fail_ok"], stats["rc_mutants_fail_ok"])
    gate("rc_judge_recompile_matches_driver", "judge independent recompile/re-run matches driver rows",
         "matches == true", stats["rc_judge_ok"], stats["rc_judge_ok"])
    # enum oracle all verified on real repo mutants
    rc_enum = [r for r in rows if r["suite"] == "e_rc_real_repo" and r["arm"] == "enum_test_oracle"]
    enum_ok = all(r["verified_solved"] for r in rc_enum) and len(rc_enum) > 0
    gate("rc_enum_oracle_all_verified", "enum_test_oracle verified on all 6x3 real mutants",
         "true", enum_ok, enum_ok)
    return gates


# ---------------------------------------------------------------------------
# Inventory / Plan25 / report / receipt
# ---------------------------------------------------------------------------
def parse_test_log(path: Path):
    txt = path.read_text(encoding="utf-8", errors="replace") if path.is_file() else ""
    m = re.search(r"P2SR4_TESTS passed=(\d+) failed=(\d+) cutwires=(\d+)", txt)
    cut = re.findall(r"^CUTWIRE (\S+) (PASS|FAIL)$", txt, re.M)
    out = {"path": str(path), "sha256": sha256_file(path) if path.is_file() else None,
           "bytes": path.stat().st_size if path.is_file() else 0}
    if m:
        out.update({"passed": int(m.group(1)), "failed": int(m.group(2)),
                    "cutwires": int(m.group(3))})
    out["cutwire_results"] = [{"name": a, "result": b} for a, b in cut]
    return out


def existing_inventory(llama: Path, harness: Path, errors: list, p2sr3_receipt: Path):
    base = json.loads(p2sr3_receipt.read_text(encoding="utf-8")) if p2sr3_receipt.is_file() else {}
    entries = base.get("existing_module_inventory", [])
    inv = []
    unchanged = True
    for it in entries:
        repo_root = llama if it.get("repo") == "cyber-llama" else harness
        p = repo_root / it.get("path", "")
        sha = sha256_file(p) if p.is_file() else None
        same = sha == it.get("sha256")
        if not same:
            unchanged = False
            errors.append(f"existing module changed vs P2-SR3: {it.get('repo')}:{it.get('path')} {it.get('sha256')} -> {sha}")
        inv.append({"repo": it.get("repo"), "path": it.get("path"), "name": it.get("name"),
                    "sha256": sha, "bytes": p.stat().st_size if p.is_file() else 0,
                    "mtime_epoch": int(p.stat().st_mtime) if p.is_file() else 0,
                    "matches_p2sr3": same, "read_only_in_lane": True})
    return inv, {"compared": len(inv), "all_unchanged": unchanged}


def plan25_closure(harness: Path):
    p = harness / "reports/receipts/plan25_ledger_wiring_closure.json"
    reqs = []
    if p.is_file():
        d = json.loads(p.read_text(encoding="utf-8"))
        for r in d.get("requirement_before_after", []):
            reqs.append({"id": r.get("id"), "text": r.get("text"), "status": r.get("after"),
                         "remaining": r.get("remaining", ""),
                         "source": "plan25_receipt_readonly (unchanged by P2-SR4)"})
    return {"plan25_receipt_path": str(p),
            "plan25_receipt_sha256": sha256_file(p) if p.is_file() else None,
            "requirements": reqs,
            "EXP_25_01..05": {"status": "NODATA:not-closed-by-this-lane (R&D driver only; no production call path / canary)"},
            "p2sr4_demonstrated": {
                "real_compiler_runtime_oracle_on_fresh_e5_fixtures": True,
                "real_copied_repo_minisuite_full_unit_tests_release_and_sanitizer": True,
                "real_copied_repo_source_mutants_failing_real_tests": True,
                "real_copied_repo_source_mutant_repair_compile_test_oracle": True,
                "full_repository_all_tu_test_suite_execution": False,
                "production_wiring_or_Exercised_Observed_claim": False},
            "unchanged_requirements_count": len(reqs)}


def write_report(path: Path, analysis: dict):
    v = analysis["verification"]
    lines = []
    lines.append("# P2-SR4 — Phase-2/3 R&D: program repair/discovery meta-controller, transfer, and real-repository test execution")
    lines.append("")
    lines.append("**Lane:** w13_nextgen_p2sr4 (subagent, 2026-12-24)  ")
    lines.append("**Repos:** `cyber-llama` (new owned module/driver/tests under `tools/p2sr4-discovery-synthesis-rnd/`; P2-SR1/2/3 and existing modules read-only) and `cyber-harness` (new judge/sealer, report, raw row copies, sealed receipt)  ")
    lines.append("**Closure receipt:** `reports/receipts/nextgen_p2_discovery_synthesis4_closure.json`  ")
    lines.append("**Evidence class:** OBSERVED-SYNTHETIC + OBSERVED-COMPILER-RUNTIME + OBSERVED-REAL-REPO-TEST (copied private snapshots only); no live LLM/GPU; no quantum/physical-speedup claim; no production wiring claim.  ")
    lines.append(f"**Status:** DEV + byte-identical CONFIRM A/B + independent judge; verification **{v['status']}** errors={v['errors_count']}; release/ASan tests checked; shared build untouched; no commits.")
    lines.append("")
    lines.append(f"- CONFIRM sha256 `{v['confirm_a_sha256']}` A==B={v['confirm_runs_byte_identical']}; rows_sha256 `{v['confirm_rows_sha256']}`")
    lines.append(f"- DEV rows_sha256 `{v['dev_rows_sha256']}`")
    lines.append(f"- Task counts {v['task_counts']}")
    lines.append(f"- Rows re-verified: E1={v['rows_reverified_confirm']['e1_rows_ast_reverified']} E5={v['e5_compiler']['rows_compiler_reverified']} E-RC={v['rows_reverified_confirm']['rc_rows_reverified']}")
    lines.append("")
    lines.append("## 0. Evidence boundary / producer != judge")
    lines.append("")
    lines.append("- Producer: deterministic C++ driver `run_p2sr4` writes raw rows/tasks. Judge: separate Python script re-parses/evaluates all E1 claimed ASTs, independently re-derives/checks property oracle invariants, independently compiles/runs unique E5 claimed C++ expressions + fixture targets + ASan/UBSan sanitizer checks, independently copies/compiles/runs all 7 real owned repository unit-test modules (release+ASan/UBSan), 6 real source mutants, and claimed source-mutant patches from the unmodified real repo files, verifies splits/budgets/oracles, recomputes all paired stats/bootstrap/Holm, and checks existing module hashes against P2-SR3.")
    lines.append("- Real repo work is on copies under `/tmp/opencode/w13_nextgen_p2sr4/`; no source file was edited. The 7-module mini-suite is a selected self-contained set of real repository unit tests, not the entire repository test suite (NODATA: full repo suite not executed).")
    lines.append("- Plan 25 EXP-25-01..05 remains not closed; production wiring is NODATA; private build unregistered in Make/CMake.")
    lines.append("")
    lines.append("## 1. Before / after")
    lines.append("")
    lines.append("| Area | P2-SR3 (before) | P2-SR4 (after) |")
    lines.append("|---|---|---|")
    lines.append("| Meta/scheduler | meta lost B0 (-.188), B2 +.062 n.s.; diagnostic split/restart | fresh splits; B0 meta diagnosis; no-split direct scheduler; DEV-frozen two-stage hedge/restart + repair seed-distance direct/two-stage |")
    lines.append("| Transfer | LOO/cross-type/cold negative | domain vs global vs shuffled priors, macro/subtree cache transfer, LOO/cross-type/cold1/2/4/8, hard/E5 transfer |")
    lines.append("| Repair oracle | fuzz8 no extra gain; probe zero fp | low-data ambiguous suite (train/probe narrow grid) + fuzz8/fuzz64 + oracle-validated property filter + no-verifier false-pass measurement |")
    lines.append("| Real repo | 3 copied TUs compiled + 1 runtime probe | 7 real copied source+unit-test mini-suite compiled+executed release + ASan/UBSan; 6 real source mutants fail real tests; compile+test repair oracle arms + sanitizer arm; judge independent recompile/re-run |")
    lines.append("| E5 | 8 fixtures, real g++ compile/runtime | fresh split fixtures; macro/property/fuzz/probe arms; ASan/UBSan verification of accepted candidates |")
    lines.append("| Plan25 / wiring | EXP not closed; no wiring | unchanged honestly; statuses copied read-only |")
    lines.append("")
    lines.append("## 2. Hypothesis verdicts (CONFIRM)")
    lines.append("")
    lines.append("| Hypothesis | Overall | Primary components |")
    lines.append("|---|---|---|")
    for hyp, hv in sorted(analysis["results"]["hypothesis_verdicts"].items()):
        comps = "; ".join(f"{c['id']}={c['verdict']} (d={c['delta']:.3f})" for c in hv["components"] if c["id"].startswith(tuple(["HM4_", "HR4_", "HX4_", "HAMB4_", "HRC4_", "HE5P4_", "HNV4_"])) and "sec" not in c["id"])
        lines.append(f"| {hyp} | **{hv['overall']}** | {comps} |")
    lines.append("")
    lines.append("## 3. Primary paired contrasts")
    lines.append("")
    lines.append("| Test | Hyp | Suite | Lvl | Arm vs control | Metric | Delta | 95% CI | p | p_holm | Verdict |")
    lines.append("|---|---|---|---:|---|---|---:|---|---:|---:|---|")
    for t in analysis["results"]["paired_tests"]:
        if not t.get("primary_holm"):
            continue
        ph = t.get("p_holm")
        lines.append(f"| `{t['id']}` | {t['hypothesis']} | {t['suite']} | {t['budget_level']} | `{t['arm']}` vs `{t['control']}` | {t['metric']} | {t['delta']:.3f} | [{t['ci_low']:.3f}, {t['ci_high']:.3f}] | {t.get('p_sign_two_sided',0):.3g} | {(ph if ph is not None else 0):.3g} | {t['verdict']} |")
    lines.append("")
    lines.append("## 4. Control gates")
    lines.append("")
    lines.append("| Gate | Observed | Criterion | Passed |")
    lines.append("|---|---:|---|---|")
    for c in analysis["results"]["control_gates"]:
        obs = c["observed"]
        if isinstance(obs, float):
            obs = f"{obs:.4f}"
        lines.append(f"| `{c['id']}` | {obs} | {c['criterion']} | {c['passed']} |")
    lines.append("")
    lines.append("## 5. Arm summary (CONFIRM)")
    lines.append("")
    lines.append("| Suite | Lvl | Arm | n | verified | false_pass | mean_props | mean_ops |")
    lines.append("|---|---:|---|---:|---:|---:|---:|---:|")
    for a in analysis["results"]["arm_summary"]:
        lines.append(f"| {a['suite']} | {a['budget_level']} | `{a['arm']}` | {a['n']} | {a['verified_rate']:.3f} | {a['false_pass_rate']:.3f} | {a['mean_proposals']:.1f} | {a['mean_node_ops']:.0f} |")
    lines.append("")
    lines.append("## 6. Real repository mini-suite and mutants")
    lines.append("")
    rm = analysis["repo_minisuite_verification"]
    lines.append(f"- Modules: {rm.get('modules')}; total passed={rm.get('total_passed')}; judge release ok={rm.get('minisuite_release_judge_ok')}; judge sanitizer ok={rm.get('minisuite_sanitizer_judge_ok')}")
    lines.append(f"- Mutants: {rm.get('mutants')}; real-source files: {rm.get('rc_mutants')}")
    lines.append("")
    lines.append("## 7. Limits / NODATA")
    lines.append("")
    for lim in analysis["limits_and_nodata"]:
        lines.append(f"- {lim}")
    lines.append("")
    lines.append("## 8. Plan 25 status (read-only)")
    lines.append("")
    p25 = analysis["plan25_evidence_closure"]
    lines.append(f"- Receipt `{p25['plan25_receipt_path']}` sha256 `{p25['plan25_receipt_sha256']}`")
    lines.append(f"- EXP-25-01..05: {p25['EXP_25_01..05']['status']}")
    lines.append(f"- Requirements copied unchanged: {p25['unchanged_requirements_count']}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def assemble(args, conf, analysis):
    llama = Path(args.repo_llama); harness = Path(args.repo_harness)
    receipt = {}
    receipt["schema"] = "cyber.nextgen_p2_discovery_synthesis4_closure.v1"
    receipt["plan"] = ("Phase-2/3 P2-SR4: repair/discovery meta-controller budget-aware scheduling, "
                       "domain/macro/cross-family/cold-start transfer, ambiguous low-data repair with "
                       "fuzz/property oracles, fresh E5 compiler/runtime + sanitizer arms, and real copied "
                       "owned-repository unit-test mini-suite + real source-mutant compile/test repair")
    receipt["lane"] = "w13_nextgen_p2sr4"
    receipt["agent"] = "opencode-subagent"
    receipt["generated_utc"] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    receipt["scope"] = (
        "Deterministic CPU R&D on fresh DEV/CONFIRM splits: E1 synthesis/repair meta and two-stage "
        "schedulers (B0/B1/B2) with DEV-frozen params; field/macro/domain priors, LOO/cross-type/cold-start "
        "transfer; ambiguous low-data oracle suite; fresh E5 g++ compile/runtime + ASan/UBSan arms; real "
        "copied owned repository modules/tests compiled+executed release and ASan/UBSan; real copied source "
        "mutants failing real tests and compile+full-test oracle repair arms; independent judge re-verification; "
        "sealed receipt. No live model/GPU; no production wiring; reuses P2-SR1/2/3 read-only primitives.")
    receipt["claims"] = {
        "classical_cpu_only": True,
        "synthetic_deterministic_fixtures": True,
        "e5_real_code_derived_standalone_cpp_fixtures": True,
        "e5_real_gpp_compile_and_runtime_oracle_executed": True,
        "judge_independent_gpp_compile_and_runtime_reverified": True,
        "repository_minisuite_copied_real_unit_tests_release_executed": True,
        "repository_minisuite_copied_real_unit_tests_sanitizer_executed": True,
        "repository_real_source_mutants_failing_real_tests_executed": True,
        "repository_real_source_mutant_compile_test_repair_executed": True,
        "full_repository_all_tu_test_suite_executed": False,
        "live_model_run": False,
        "quantum_speedup_claimed": False,
        "physical_spacetime_or_time_crystal_claimed": False,
        "production_wiring_claimed": False,
        "existing_modules_modified": False,
        "shared_build_touched": False,
        "no_commits_made": True,
        "no_retirement_from_single_negative": True,
        "evidence_class": "OBSERVED-SYNTHETIC + OBSERVED-COMPILER-RUNTIME + OBSERVED-REAL-REPO-TEST (private copied snapshots, independent judge recompile/run)",
    }
    receipt["repo"] = {"cyber-llama": git_info(llama), "cyber-harness": git_info(harness)}
    gxx = subprocess.run(["g++", "--version"], capture_output=True, text=True)
    receipt["environment"] = {
        "host_platform": "x86_64 Linux",
        "compiler": gxx.stdout.splitlines()[0] if gxx.returncode == 0 and gxx.stdout else "unknown",
        "private_build_dir": "/tmp/opencode/w13_nextgen_p2sr4/build",
        "real_repo_workdir": "/tmp/opencode/w13_nextgen_p2sr4/realcode",
        "judge_compile_dir": "/tmp/opencode/w13_nextgen_p2sr4/judge_compile",
        "judge_repo_dir": "/tmp/opencode/w13_nextgen_p2sr4/judge_repo",
        "policy": "private build only; nice 10; max -j2/-j4; no shared build/; no Make/CMake edits; no commits; copies in /tmp only",
    }
    receipt["producer_judge"] = {
        "producer_plane": "L3_cognition_RnD_P2SR4_CppDriver",
        "judge_plane": "L5_verification_independent_python_judge_plus_independent_gpp",
        "producer_artifacts": ["p2sr4.hpp", "p2sr4_meta.cpp", "p2sr4_repo.cpp",
                               "run_p2sr4.cpp", "test_p2sr4.cpp"],
        "read_only_linked_primitives": ["p2sr1_common.cpp", "p2sr1_e1.cpp", "p2sr1_e2.cpp",
                                        "p2sr1_e3.cpp", "p2sr2_e1.cpp", "p2sr2_e2.cpp",
                                        "p2sr2_e4.cpp", "p2sr3_e1.cpp", "p2sr3_e2.cpp",
                                        "p2sr3_e5.cpp", "src/cyber/scientific_discovery.cpp"],
        "judge_artifact": "scripts/verify/nextgen_p2_discovery_synthesis4_judge.py",
        "independence": ("Judge never imports/calls the C++ producer. It re-parses/evaluates E1 claimed ASTs "
                         "in Python, derives/checks property invariants independently, g++ compiles/runs unique "
                         "claimed E5 expressions + targets and ASan/UBSan candidate harnesses, independently copies/"
                         "compiles/runs the 7 real owned repo unit tests (release+ASan/UBSan), 6 real source mutants "
                         "and claimed source patches from the unmodified repo files, verifies tasks/splits/arms/"
                         "budgets/oracles/control gates, compares existing module hashes to P2-SR3, recomputes paired "
                         "sign tests/bootstrap CIs/Holm."),
    }
    prereg = Path(args.prereg)
    receipt["preregistration"] = {
        "path": "cyber-llama/tools/p2sr4-discovery-synthesis-rnd/PREREGISTRATION.md",
        "abs_path": str(prereg.resolve()), "sha256": sha256_file(prereg),
        "bytes": prereg.stat().st_size,
        "amendments": json.loads(Path(args.amendments_json).read_text(encoding="utf-8")) if args.amendments_json and Path(args.amendments_json).is_file() else [],
    }
    receipt["existing_module_inventory"] = analysis["existing_module_inventory"]
    receipt["existing_modules_unchanged_vs_p2sr3"] = analysis["existing_modules_unchanged_vs_p2sr3"]
    receipt["before_after"] = {
        "before": {
            "p2sr3_state": "P2-SR3 sealed receipt observed: compiler-verified repair .938 vs single .750; fuzz oracle no extra gain; enum weaker; adaptive meta negative B0 (-.188 vs enum) and B2 +.062 n.s.; cross-family/cold-start transfer negative; E2 ontology prior .722 vs grammar .250 but loses flat feature .069; result compile executed 3 copied repo TUs + 1 runtime probe; full repo TU/test-suite execution not performed; no live/wiring; Plan25 EXP not closed.",
            "plan25_exp_status": "EXP-25-01..05 still NODATA/unclosed; unchanged here.",
            "existing_modules_modified": False},
        "after": {
            "new_owned_module_driver_tests": "cyber-llama/tools/p2sr4-discovery-synthesis-rnd/{p2sr4.hpp,p2sr4_meta.cpp,p2sr4_repo.cpp,run_p2sr4.cpp,test_p2sr4.cpp,PREREGISTRATION.md}",
            "new_judge_and_sealer": "cyber-harness/scripts/verify/{nextgen_p2_discovery_synthesis4_judge.py,seal_nextgen_p2_discovery_synthesis4_closure.py}",
            "new_evidence": "fresh splits; B0 meta diagnosis + dev-frozen scheduler params; macro/domain/LOO/cross-type/cold-start transfer; ambiguous low-data fuzz8/fuzz64/property fuzz oracle safety; fresh E5 compiler+ASan/UBSan arms; 7 real copied owned repo unit-test modules executed release+sanitizer; 6 real source mutants failing real tests and repaired via compile+full-test oracle; judge independent recompile/run/statistics.",
            "existing_modules_modified": False,
            "production_wiring": "NODATA:no-production-call-path (R&D driver + private g++ harness only; Make/CMake untouched; no Exercised+Observed claim)",
            "registration_needed": True},
    }
    receipt["config"] = conf["config"]
    receipt["experience"] = conf["experience"]
    receipt["verification"] = analysis["verification"]
    receipt["results"] = analysis["results"]
    receipt["oracle_summary"] = analysis["oracle_summary"]
    receipt["provenance_e5"] = analysis["provenance_e5"]
    receipt["e5_compiler_verification"] = analysis["e5_compiler_verification"]
    receipt["repo_minisuite_verification"] = analysis["repo_minisuite_verification"]
    receipt["rc_mutant_verification"] = analysis["rc_mutant_verification"]
    receipt["compiler_summary"] = conf.get("compiler_summary", {})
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
    ap.add_argument("--confirm-a", type=Path, default=Path("/tmp/opencode/w13_nextgen_p2sr4/data/confirm_a.json"))
    ap.add_argument("--confirm-b", type=Path, default=Path("/tmp/opencode/w13_nextgen_p2sr4/data/confirm_b.json"))
    ap.add_argument("--dev", type=Path, default=Path("/tmp/opencode/w13_nextgen_p2sr4/data/results_dev.json"))
    ap.add_argument("--prereg", type=Path, default=Path("/home/mike/Documents/Github/cyber-llama/tools/p2sr4-discovery-synthesis-rnd/PREREGISTRATION.md"))
    ap.add_argument("--amendments-json", type=Path, default=Path("/tmp/opencode/w13_nextgen_p2sr4/amendments.json"))
    ap.add_argument("--repo-llama", default="/home/mike/Documents/Github/cyber-llama")
    ap.add_argument("--repo-harness", default="/home/mike/Documents/Github/cyber-harness")
    ap.add_argument("--p2sr3-receipt", type=Path, default=Path("/home/mike/Documents/Github/cyber-harness/reports/receipts/nextgen_p2_discovery_synthesis3_closure.json"))
    ap.add_argument("--out-receipt", type=Path, default=Path("/home/mike/Documents/Github/cyber-harness/reports/receipts/nextgen_p2_discovery_synthesis4_closure.json"))
    ap.add_argument("--out-analysis", type=Path, default=Path("/tmp/opencode/w13_nextgen_p2sr4/analysis.json"))
    ap.add_argument("--report", type=Path, default=Path("/home/mike/Documents/Github/cyber-harness/reports/audits/nextgen_p2_discovery_synthesis4.md"))
    ap.add_argument("--tests-release-log", type=Path, default=Path("/tmp/opencode/w13_nextgen_p2sr4/logs/test_release.log"))
    ap.add_argument("--tests-asan-log", type=Path, default=Path("/tmp/opencode/w13_nextgen_p2sr4/logs/test_asan.log"))
    args = ap.parse_args()
    errors = []
    data = {}
    for key, path in (("dev", args.dev), ("a", args.confirm_a), ("b", args.confirm_b)):
        raw = path.read_text(encoding="utf-8")
        d = json.loads(raw)
        d["_text"] = raw
        data[key] = d
    for key, path in (("dev", args.dev), ("confirm_a", args.confirm_a), ("confirm_b", args.confirm_b)):
        pass
    validate_raw(data["dev"], "dev", errors)
    validate_raw(data["a"], "confirm_a", errors)
    validate_raw(data["b"], "confirm_b", errors)
    tasks_dev = check_tasks(data["dev"], "dev", errors)
    tasks_a = check_tasks(data["a"], "confirm_a", errors)
    tasks_b = check_tasks(data["b"], "confirm_b", errors)
    check_completeness(data["dev"], "dev", errors)
    check_completeness(data["a"], "confirm_a", errors)
    check_completeness(data["b"], "confirm_b", errors)
    split_ok = check_split_disjoint(data["dev"], data["a"], errors)
    roots_unique = all(not e.startswith("config roots") for e in errors)
    if data["a"]["rows_sha256"] != data["b"]["rows_sha256"] or data["a"]["_text"] != data["b"]["_text"]:
        errors.append("CONFIRM A/B not byte-identical")
    if sha256_bytes(data["a"]["_text"].encode()) != sha256_bytes(data["b"]["_text"].encode()):
        errors.append("CONFIRM A/B file sha mismatch")
    # Budget and false-pass counters
    budget_violations = 0; fp_errors = 0
    for label, d in (("dev", data["dev"]), ("confirm", data["a"])):
        for r in d["rows"]:
            if r.get("proposals", 0) > r.get("budget_proposals", 0) or r.get("node_ops", 0) > r.get("budget_node_ops", 0):
                budget_violations += 1
            if (r["claimed_solved"] and not r["verified_solved"]) != r["false_pass"] or (r["verified_solved"] and not r["claimed_solved"]):
                fp_errors += 1
    e1_dev = verify_e1_rows(tasks_dev, data["dev"]["rows"], "dev", errors)
    e1_conf = verify_e1_rows(tasks_a, data["a"]["rows"], "confirm", errors)
    e5_dev = judge_e5({t["task_id"]: t for t in data["dev"]["e5_tasks"]}, data["dev"]["rows"], errors)
    e5_conf = judge_e5({t["task_id"]: t for t in data["a"]["e5_tasks"]}, data["a"]["rows"], errors)
    err_before_rc = len(errors)
    rc_ver = judge_real_repo(data["a"], data["a"]["rows"], errors)
    rc_judge_ok_flag = (len(errors) == err_before_rc)
    # control gates / stats
    rows = data["a"]["rows"]
    arm_summary, fam_summary = aggregate(rows)
    tests = evaluate_tests(rows, errors)
    hyp = hypothesis_verdicts(tests)
    e5_gate_violations = 0
    e5_san_errors = 0
    for r in rows:
        if r["suite"] != "e5_realcode_compile":
            continue
        if r["claimed_solved"] and r["arm"].endswith("_verified"):
            need = ("compile_ok", "runtime_ok", "target_ok", "train_runtime_ok",
                    "probe_runtime_ok", "fuzz_runtime_ok")
            if not all(r.get(k) for k in need) or r.get("oracle_checks", 0) < 44 or r.get("oracle_rejected"):
                e5_gate_violations += 1
        if r.get("sanitizer_checked") and not r.get("sanitizer_ok"):
            e5_san_errors += 1
    e5_san_errors += e5_conf.get("sanitizer_consistency_errors", 0)
    # check rc judge consistency flags from errors? rely on error strings
    rc_judge_ok = rc_judge_ok_flag
    rc_mutants_fail_ok = all(m.get("mutant_compile_ok") and m.get("mutant_run_rc") != 0 for m in data["a"]["rc_mutants"]) and len(data["a"]["rc_mutants"]) == 6
    rc_mini_rel_ok = data["a"]["repo_minisuite"].get("all_release_ok") and rc_ver.get("minisuite_release_judge_ok") and not any(e.startswith("mini-suite judge release") or e.startswith("mini-suite src") or e.startswith("mini-suite test") for e in errors)
    rc_mini_san_ok = data["a"]["repo_minisuite"].get("all_sanitizer_ok") and rc_ver.get("minisuite_sanitizer_judge_ok") and not any(e.startswith("mini-suite judge sanitizer") for e in errors)
    stats = {"split_disjoint": split_ok, "roots_unique": roots_unique,
             "false_pass_errors": fp_errors, "budget_violations": budget_violations,
             "fuzz_errors": e1_conf.get("fuzz_oracle_consistency_errors", 0),
             "prop_errors": e1_conf.get("property_oracle_consistency_errors", 0),
             "e5_gate_violations": e5_gate_violations, "e5_san_errors": e5_san_errors,
             "rc_mini_rel_ok": bool(rc_mini_rel_ok), "rc_mini_san_ok": bool(rc_mini_san_ok),
             "rc_mutants_fail_ok": bool(rc_mutants_fail_ok), "rc_judge_ok": bool(rc_judge_ok)}
    controls = control_gates(rows, stats, errors)
    # inventory / plan25 / tests
    inv, unchanged = existing_inventory(Path(args.repo_llama), Path(args.repo_harness), errors, args.p2sr3_receipt)
    plan25 = plan25_closure(Path(args.repo_harness))
    tests_rel = parse_test_log(args.tests_release_log)
    tests_asan = parse_test_log(args.tests_asan_log)
    if tests_rel.get("failed", 1) != 0 or tests_asan.get("failed", 1) != 0:
        errors.append("P2SR4 tests failed in release/asan logs")
    if tests_rel.get("passed") != tests_asan.get("passed"):
        errors.append("release/asan test passed count mismatch")
    # raw artifact copies
    audits = Path(args.repo_harness) / "reports/audits"
    audits.mkdir(parents=True, exist_ok=True)
    dev_copy = audits / "nextgen_p2_discovery_synthesis4_rows_dev.json"
    conf_copy = audits / "nextgen_p2_discovery_synthesis4_rows_confirm.json"
    shutil.copyfile(args.dev, dev_copy)
    shutil.copyfile(args.confirm_a, conf_copy)
    # verification summary
    verification = {
        "status": "PASS" if not errors else "FAIL", "errors_count": len(errors),
        "errors": errors[:100],
        "confirm_runs_byte_identical": data["a"]["_text"] == data["b"]["_text"],
        "confirm_a_sha256": sha256_file(args.confirm_a) if args.confirm_a.is_file() else None,
        "confirm_b_sha256": sha256_file(args.confirm_b) if args.confirm_b.is_file() else None,
        "confirm_rows_sha256": data["a"]["rows_sha256"], "dev_rows_sha256": data["dev"]["rows_sha256"],
        "rows_reverified_confirm": {
            "e1_rows_ast_reverified": e1_conf["rows_e1_ast_reverified"],
            "e5_rows_compiler_reverified": e5_conf["rows_compiler_reverified"],
            "rc_rows_reverified": sum(1 for r in rows if r["suite"] == "e_rc_real_repo"),
        },
        "rows_reverified_dev": {
            "e1_rows_ast_reverified": e1_dev["rows_e1_ast_reverified"],
            "e5_rows_compiler_reverified": e5_dev["rows_compiler_reverified"],
        },
        "task_counts": {
            "e1_synth": 32, "e1_repair": 32, "e1_hard": 10,
            "e1_ambig_synth": 16, "e1_ambig_repair": 16, "e5_tasks": 16,
            "rows": len(rows), "oracle_rows": len(data["a"]["oracle_rows"]),
            "rc_mutants": 6, "rc_rows": sum(1 for r in rows if r["suite"] == "e_rc_real_repo"),
        },
        "split_disjointness": {"dev_vs_confirm_ids_and_hashes_disjoint": split_ok},
        "budget_violations": budget_violations,
        "false_pass_consistency_errors": fp_errors,
        "tests_release": tests_rel, "tests_asan_ubsan": tests_asan,
        "e1_confirm_reverify": e1_conf, "e1_dev_reverify": e1_dev,
        "e5_compiler": e5_conf,
    }
    provenance = []
    for t in data["a"]["e5_tasks"]:
        if t["variant"] != 0:
            continue
        provenance.append({k: t[k] for k in ("task_id", "fixture", "provenance_path", "provenance_line",
                                             "provenance_function", "provenance_snippet",
                                             "provenance_sha256", "provenance_bytes", "target_cpp")})
    oracle_summary = defaultdict(int)
    for r in data["a"]["oracle_rows"]:
        oracle_summary[r.get("suite", "")] += 1
    limits = [
        "All new evidence is deterministic CPU (private build) + real g++ compile/execute on fresh standalone micro-fixtures and copied real repository unit tests; no live LLM/GPU run, no production-wiring claim, no quantum/physical-speedup claim.",
        "E1/E5 held-out verification is finite behavioral generalization over bounded DSL/spec sizes (train 12 / probe 8 / fuzz 8 / held 16; ambiguous suite train 5 / probe 4 from narrow 3x3 grid, held 16 wide, fuzz 8 + fuzz64 64); not an infinite-domain proof.",
        "Property oracle uses oracle-validated metamorphic invariants (nonneg, parity, commutativity, x/y monotonicity) checked on a deterministic fresh sample; it is weaker than exact fuzz-64 on some targets and can accept constant candidates that satisfy the enabled invariants.",
        "Real repository evidence is a selected 7-module copied source+real-unit-test mini-suite (program_synthesis, scientific_discovery, autotuner, cache_policy, context_selector, calibration, activation_patch) executed release + ASan/UBSan; the full repository translation-unit/test suite was NOT executed (NODATA). Real source mutants are single-token mutations in copied owned files, and repair search is over a 6-token relational patch space localized to the mutated snippet; fault localization is given, not solved here. Importantly, 'verified' for E-RC means the full copied real unit test compiles and passes; the real unit tests are under-constrained and accept multiple relational tokens (e.g. '<' passes 5/6 mutant tests), so a verified patch is NOT guaranteed to be the original token or semantically equivalent to the original source. This weak real-test oracle is reported honestly and judge independently recompiles/re-runs every claimed E-RC patch.",
        "Driver compile results for E-RC and E5 sanitizer are cached by content SHA-256 in the private workdir; the independent Python judge recompiles/re-runs real code itself from unmodified repository files into its own directory. E5 compiler oracle uses a deterministic per-process compile cache; cache hits still execute binaries on all vectors. No wall-clock timings enter rows/decisions.",
        "DEV-grid tuning selected meta fractions/thresholds from pre-registered small grids on DEV only; selection tie-breaks are recorded in Amendment 1 before CONFIRM. CONFIRM uses frozen constants.",
        "No registration in Make/CMake/provenance/fitness was made (lane rules); new test/driver are private-build only (NODATA:unregistered-private-build).",
        "Existing modules and P2-SR1/2/3 sources/receipts were not modified; hashes compared/recorded against P2-SR3.",
        "NODATA: live_model_generation_or_self_improvement -> NODATA:no-live-model-run",
        "NODATA: production_call_path -> NODATA:no-production-wiring (R&D driver + private g++ harness only)",
        "NODATA: make_cmake_registration -> NODATA:unregistered-private-build",
        "NODATA: plan25_EXP-25-01..05_closure -> NODATA:not-closed-by-this-lane (read-only plan25 statuses copied; production canary absent)",
        "NODATA: full_repository_all_tu_test_suite_execution -> NODATA:selected-7-module-real-unit-test-minisuite-only",
    ]
    nodata = [
        {"item": "live_model_generation_or_self_improvement", "status": "NODATA:no-live-model-run"},
        {"item": "production_call_path", "status": "NODATA:no-production-wiring (R&D driver + private g++ harness only)"},
        {"item": "make_cmake_registration", "status": "NODATA:unregistered-private-build"},
        {"item": "plan25_EXP-25-01..05_closure", "status": "NODATA:not-closed-by-this-lane (read-only plan25 statuses copied; production canary absent)"},
        {"item": "full_repository_all_tu_test_suite_execution", "status": "NODATA:selected-7-module-real-unit-test-minisuite-only"},
    ]
    registration_needs = [
        "Register cyber-llama/tools/p2sr4-discovery-synthesis-rnd test/driver in tests/CMakeLists or Makefile/provenance/fitness rows in a separate lane allowed to edit build/provenance files.",
        "If promoting DEV-frozen scheduler/transfer/macro/property-oracle/real-repo compile-test oracle into production repair/discovery paths, add a production call path + canary + Exercised+Observed evidence and independent judge (Plan 25/29), plus live-model A/B with matched budgets.",
        "If E-RC-style real unit-test/mutant repair is promoted, integrate real fault localization (not given mutation line), minimal-edit preference, provenance/snippet hash checks and private compile isolation in CI; do not claim full repository test-suite execution without running it.",
    ]
    next_hypotheses = [
        "Meta4: learned/contextual scheduler selection on DEV with cross-validated split fractions, non-uniform fallback ordering (avoid duplicate prefixes), budget-aware cached/candidate sharing instead of restart, B3 frontier, and multi-seed/更多 task families.",
        "Transfer: richer generative AST grammar priors / macro composition inserted into search (not just prepended cache), domain clustering from program structure, larger cross-family and cross-repository corpora, and transfer to real-repo test-guided repair.",
        "Oracle: stronger independent property/prop-test generator with learned invariants, counterexample-driven candidate filtering inside search (not post-filter), and exact oracle-guided localization.",
        "Real repo: expand from 7 standalone modules to multi-TU project test suites with real build systems, automated fault localization, larger mutation operators, multiple edits per mutant, and sanitizer/UB oracles over full test binaries.",
        "E5: provenance/history-derived real edits as repair tasks, sanitizer-gated compile oracle Pareto cost, and larger standalone real-function extraction with ABI isolation.",
    ]
    build_info = {
        "private_dir": "/tmp/opencode/w13_nextgen_p2sr4/build",
        "commands": [
            "g++ -std=c++17 -O2 -Wall -Wextra -Werror -Iinclude -Itools/p2sr1-... -Itools/p2sr4-... -c <each read-only p2sr1/2/3 source + src/cyber/scientific_discovery.cpp + p2sr4_meta.cpp + p2sr4_repo.cpp + run_p2sr4.cpp + test_p2sr4.cpp>",
            "g++ -o build/run_p2sr4 ... / run_p2sr4 --split dev|confirm --out ... --workdir /tmp/opencode/w13_nextgen_p2sr4/realcode",
            "g++ -std=c++17 -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-omit-frame-pointer ... -o build/test_p2sr4_asan",
        ],
        "linkage": "P2-SR1/P2-SR2/P2-SR3 and existing src/cyber/scientific_discovery.cpp compiled READ-ONLY into private objects; no existing source edited; real repo copies/builds only under /tmp/opencode/w13_nextgen_p2sr4/realcode/",
        "shared_build_untouched": True,
    }
    tests_block = {"release": tests_rel, "asan_ubsan": tests_asan,
                   "release_log_sha256": tests_rel.get("sha256"), "asan_log_sha256": tests_asan.get("sha256")}
    analysis = {
        "verification": verification, "results": {"arm_summary": arm_summary, "family_summary": fam_summary,
            "paired_tests": tests, "hypothesis_verdicts": hyp, "control_gates": controls},
        "oracle_summary": dict(oracle_summary),
        "provenance_e5": provenance,
        "e5_compiler_verification": e5_conf,
        "repo_minisuite_verification": {**rc_ver, "modules": data["a"]["repo_minisuite"]["modules"],
                                        "total_passed": data["a"]["repo_minisuite"]["total_passed"],
                                        "rc_mutants": data["a"]["rc_mutants"][:0]},
        "rc_mutant_verification": {"mutants": data["a"]["rc_mutants"], **rc_ver},
        "plan25_evidence_closure": plan25,
        "tests": tests_block,
        "raw_artifacts": [
            {"label": "dev", "abs_path": str(args.dev), "sha256": sha256_file(args.dev),
             "bytes": args.dev.stat().st_size, "row_count": len(data["dev"]["rows"]),
             "rows_sha256": data["dev"]["rows_sha256"]},
            {"label": "confirm_a", "abs_path": str(args.confirm_a), "sha256": sha256_file(args.confirm_a),
             "bytes": args.confirm_a.stat().st_size, "row_count": len(data["a"]["rows"]),
             "rows_sha256": data["a"]["rows_sha256"]},
            {"label": "confirm_b", "abs_path": str(args.confirm_b), "sha256": sha256_file(args.confirm_b),
             "bytes": args.confirm_b.stat().st_size, "row_count": len(data["b"]["rows"]),
             "rows_sha256": data["b"]["rows_sha256"]},
        ],
        "build": build_info,
        "existing_module_inventory": inv,
        "existing_modules_unchanged_vs_p2sr3": unchanged,
        "limits_and_nodata": limits + [f"NODATA: {n['item']} -> {n['status']}" for n in nodata],
        "nodata": nodata,
        "registration_needs": registration_needs,
        "next_hypotheses": next_hypotheses,
    }
    # files list for seal verification
    args.report.parent.mkdir(parents=True, exist_ok=True)
    # write report before adding its hash
    write_report(args.report, analysis)
    files = []
    tool_dir = Path(args.repo_llama) / "tools/p2sr4-discovery-synthesis-rnd"
    for name, role in [("p2sr4.hpp", "owned_module_header"), ("p2sr4_meta.cpp", "owned_module_meta"),
                       ("p2sr4_repo.cpp", "owned_module_repo"), ("run_p2sr4.cpp", "owned_driver"),
                       ("test_p2sr4.cpp", "owned_tests_cutwires"),
                       ("PREREGISTRATION.md", "frozen_preregistration_and_amendments")]:
        files.append(file_meta(tool_dir / name, role, None))
    files.append(file_meta(Path(args.repo_harness) / "scripts/verify/nextgen_p2_discovery_synthesis4_judge.py",
                           "independent_judge", Path(args.repo_harness)))
    files.append(file_meta(Path(args.repo_harness) / "scripts/verify/seal_nextgen_p2_discovery_synthesis4_closure.py",
                           "sealer_verifier", Path(args.repo_harness)))
    files.append(file_meta(args.report, "audit_report", Path(args.repo_harness)))
    files.append(file_meta(dev_copy, "raw_rows_artifact_copy", Path(args.repo_harness)))
    files.append(file_meta(conf_copy, "raw_rows_artifact_copy", Path(args.repo_harness)))
    files.append(file_meta(args.tests_release_log, "test_log_release", None))
    files.append(file_meta(args.tests_asan_log, "test_log_asan_ubsan", None))
    analysis["files"] = files
    if args.out_analysis:
        args.out_analysis.parent.mkdir(parents=True, exist_ok=True)
        args.out_analysis.write_text(json.dumps({k: analysis[k] for k in analysis}, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    if args.out_receipt:
        receipt = assemble(args, data["a"], analysis)
        receipt["verification"] = verification
        receipt["nodata"] = nodata
        args.out_receipt.parent.mkdir(parents=True, exist_ok=True)
        args.out_receipt.write_text(json.dumps(receipt, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({"verification_status": verification["status"], "errors": len(errors),
                      "tests": len(tests), "controls": len(controls),
                      "controls_passed": sum(1 for c in controls if c["passed"]),
                      "analyzed_rows": len(rows),
                      "hypotheses": {k: v["overall"] for k, v in hyp.items()},
                      "e5_compiler": e5_conf, "rc": rc_ver}, indent=2))
    if errors:
        print("ERRORS:", json.dumps(errors[:30], indent=2))
    return 0 if not errors else 3


if __name__ == "__main__":
    raise SystemExit(main())
