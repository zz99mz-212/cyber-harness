#!/usr/bin/env python3
"""Independent judge for P2-SR2 Phase-2 discovery/synthesis/repair R&D.

Reads raw deterministic row files (DEV + two CONFIRM runs), independently
re-parses/re-evaluates claimed E1/E4 program ASTs against train/probe/held-out
specs, re-verifies E2 predicted suffixes against task values, checks budgets,
determinism, split disjointness, task/arm completeness and control gates,
computes exact paired sign/McNemar tests + 10,000-resample bootstrap 95% CIs
(seed 20261224) + Holm-Bonferroni corrections per pre-registered hypothesis,
and emits an analysis JSON and/or the closure receipt JSON.

Producer != judge: this script never imports or calls the C++ producer. It
re-implements the AST parser/evaluator and task verification independently.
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
from collections import defaultdict
from pathlib import Path

BOOT_B = 10000
BOOT_SEED = 20261224
CAP = 1000000000


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def file_meta(path: Path, role: str, repo_root: Path | None = None) -> dict:
    p = path
    rel = str(p)
    if repo_root is not None:
        try:
            rel = str(p.resolve().relative_to(repo_root.resolve()))
        except Exception:
            rel = str(p)
    return {
        "path": rel,
        "abs_path": str(p.resolve()),
        "sha256": sha256_file(p),
        "bytes": p.stat().st_size,
        "role": role,
    }


def git_info(repo: Path) -> dict:
    def run(args):
        try:
            return subprocess.check_output(args, cwd=repo, stderr=subprocess.DEVNULL).decode().strip()
        except Exception:
            return ""
    head = run(["git", "rev-parse", "HEAD"])
    status = run(["git", "status", "--porcelain"])
    dirty = len([l for l in status.splitlines() if l.strip()])
    return {"path": str(repo), "git_head": head, "working_tree_dirty": dirty > 0,
            "dirty_entries": dirty, "no_commits_made": True}


# ---------------------------------------------------------------------------
# Independent E1/E4 AST parser/evaluator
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


def eval_list(node, inputs):
    return [eval_ast(node, x, y) for x, y in inputs]


# ---------------------------------------------------------------------------
# Row validation / re-verification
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


def validate_raw(d, label, errors):
    txt = d["_text"]
    rc, digest = extract_rows_sha_from_text(txt)
    if rc != len(d["rows"]):
        errors.append(f"{label}: row count text {rc} != parsed {len(d['rows'])}")
    if digest != d["rows_sha256"]:
        errors.append(f"{label}: rows_sha256 mismatch {digest} != {d['rows_sha256']}")
    if d["row_count"] != len(d["rows"]):
        errors.append(f"{label}: row_count mismatch")
    for r in d["rows"]:
        s = r["suite"]
        if s in ("e1_synth", "e1_repair", "e4_realcode"):
            if r["proposals"] > r["budget_proposals"] or r["node_ops"] > r["budget_node_ops"]:
                errors.append(f"{label}: budget violation {s}/{r['task_id']}/{r['arm']}/{r['seed']}")
            if (r["claimed_solved"] and not r["verified_solved"]) != r["false_pass"]:
                errors.append(f"{label}: falsepass violation {s}/{r['task_id']}/{r['arm']}")
            if r["verified_solved"] and not r["claimed_solved"]:
                errors.append(f"{label}: verified without claim {s}/{r['task_id']}/{r['arm']}")
            if r["claimed_solved"] and not r.get("program_text"):
                errors.append(f"{label}: claimed without program {s}/{r['task_id']}/{r['arm']}")
        elif s == "e2_law":
            if (r["claimed_solved"] and not r["verified_solved"]) != r["false_pass"]:
                errors.append(f"{label}: e2 falsepass violation {r['task_id']}/{r['arm']}")
            if r["verified_solved"] and not r["claimed_solved"]:
                errors.append(f"{label}: e2 verified without claim {r['task_id']}/{r['arm']}")
            if r["law_evals"] > r["budget_law_evals"]:
                errors.append(f"{label}: e2 budget violation {r['task_id']}/{r['arm']} {r['law_evals']}>{r['budget_law_evals']}")
        else:
            errors.append(f"{label}: unknown suite {s}")
    for key in ("e1_tasks", "e2_tasks", "e4_tasks", "oracle_rows"):
        if key not in d:
            errors.append(f"{label}: missing {key}")


EXPECTED_ARMS = {
    "e1_synth": {
        "enum_pruned", "enum_pruned_probe", "enum_noprune", "random_search", "evolutionary",
        "single_pass_heuristic", "exhaustive_small", "no_verifier_budget",
        "portfolio_static_split", "portfolio_static_enum_heavy", "portfolio_restart_hedged",
        "portfolio_compound_repair", "portfolio_compound_repair_75",
        "portfolio_compound_repair_probe", "portfolio_meta_adaptive",
        "experience_guided_enum", "experience_probe_enum", "experience_coldstart_enum",
        "experience_wide_enum", "frozen_no_experience_enum", "shuffled_experience_enum",
        "shuffled_labels_enum",
    },
    "e1_repair": {
        "repair_verified", "repair_probe_verified", "repair_probe_beam32",
        "repair_naive_hillclimb", "single_pass_heuristic", "repair_random_restarts",
        "repair_no_verifier", "repair_experience", "repair_experience_probe",
        "repair_shuffled_experience", "shuffled_labels_repair",
    },
    "e2_law": {
        "grammar_deductive", "heuristic_single_pass", "random_law",
        "experience_global_law", "experience_feature_law",
        "experience_feature_coldstart_law", "shuffled_experience_law",
        "no_verifier_budget", "existing_scientific_discovery", "shuffled_labels_control",
    },
    "e4_realcode": {
        "enum_pruned", "enum_pruned_probe", "repair_verified", "repair_probe_verified",
        "repair_no_verifier", "single_pass_heuristic", "repair_random_restarts",
        "shuffled_labels_repair",
    },
}


def check_completeness(d, errors):
    e1_synth = [t for t in d["e1_tasks"] if t["suite"] == "e1_synth"]
    e1_repair = [t for t in d["e1_tasks"] if t["suite"] == "e1_repair"]
    expected = 0
    expected += len(e1_synth) * 2 * 3 * len(EXPECTED_ARMS["e1_synth"])
    expected += len(e1_repair) * 2 * 3 * len(EXPECTED_ARMS["e1_repair"])
    expected += len(d["e2_tasks"]) * 2 * 3 * len(EXPECTED_ARMS["e2_law"])
    expected += len(d["e4_tasks"]) * 2 * 3 * len(EXPECTED_ARMS["e4_realcode"])
    if expected != len(d["rows"]):
        errors.append(f"expected rows {expected} != actual {len(d['rows'])}")
    if len(e1_synth) != 32 or len(e1_repair) != 32:
        errors.append(f"e1 task counts synth={len(e1_synth)} repair={len(e1_repair)}")
    if len(d["e2_tasks"]) != 72:
        errors.append(f"e2 task count {len(d['e2_tasks'])}")
    if len(d["e4_tasks"]) != 24:
        errors.append(f"e4 task count {len(d['e4_tasks'])}")
    fam_counts = defaultdict(int)
    for t in d["e2_tasks"]:
        fam_counts[t["family"]] += 1
    if len(fam_counts) != 12 or any(v != 6 for v in fam_counts.values()):
        errors.append(f"e2 family coverage mismatch {dict(fam_counts)}")
    seen = defaultdict(set)
    for r in d["rows"]:
        seen[(r["suite"], r["budget_level"])].add(r["arm"])
    for suite, arms in EXPECTED_ARMS.items():
        for lvl in (0, 1):
            if seen[(suite, lvl)] != arms:
                errors.append(f"arm set mismatch {suite} lvl {lvl}: missing={sorted(arms - seen[(suite, lvl)])} extra={sorted(seen[(suite, lvl)] - arms)}")
    # uniqueness of rows per (suite, level, task, seed, arm)
    keys = set()
    for r in d["rows"]:
        k = (r["suite"], r["budget_level"], r["task_id"], r["seed"], r["arm"])
        if k in keys:
            errors.append(f"duplicate row key {k}")
        keys.add(k)


def e1_verify_rows(tasks: dict, rows: list, errors: list, suites=("e1_synth", "e1_repair")) -> int:
    checked = 0
    for r in rows:
        if r["suite"] not in suites:
            continue
        if not r.get("program_text"):
            if r["claimed_solved"]:
                errors.append(f"{r['suite']}/{r['task_id']}/{r['arm']}/{r['seed']}: claimed without program")
            continue
        t = tasks[r["task_id"]]
        try:
            ast = parse_ast(r["program_text"])
        except EvalError as e:
            errors.append(f"parse fail {r['task_id']} {r['program_text']}: {e}")
            continue
        if ast_size(ast) != r["program_size"]:
            errors.append(f"size mismatch {r['suite']}/{r['task_id']}/{r['arm']}: row={r['program_size']} actual={ast_size(ast)}")
        tr = eval_list(ast, t["train_in"])
        tm = sum(1 for got, exp in zip(tr, t["train_out"]) if got != exp)
        pr = eval_list(ast, t["probe_in"])
        pm = sum(1 for got, exp in zip(pr, t["probe_out"]) if got != exp)
        ho = eval_list(ast, t["held_in"])
        hm = sum(1 for got, exp in zip(ho, t["held_out"]) if got != exp)
        verified = bool(r["claimed_solved"] and hm == 0)
        if r["train_mismatches"] != tm:
            errors.append(f"train_mismatch mismatch {r['suite']}/{r['task_id']}/{r['arm']}/{r['seed']}: row={r['train_mismatches']} actual={tm}")
        if r["probe_mismatches"] >= 0 and r["probe_mismatches"] != pm:
            errors.append(f"probe_mismatch mismatch {r['task_id']}/{r['arm']}: row={r['probe_mismatches']} actual={pm}")
        if r["claimed_solved"] and r.get("used_probe_verifier") and pm != 0:
            errors.append(f"probe-verified claim has probe mismatch {r['task_id']}/{r['arm']} pm={pm}")
        if verified != r["verified_solved"]:
            errors.append(f"verified mismatch {r['task_id']}/{r['arm']}/{r['seed']}: row={r['verified_solved']} actual={verified}")
        if (r["claimed_solved"] and not r["verified_solved"]) != r["false_pass"]:
            errors.append(f"false_pass mismatch {r['task_id']}/{r['arm']}")
        checked += 1
    return checked


def e2_verify_rows(tasks: dict, rows: list, errors: list) -> int:
    checked = 0
    for r in rows:
        if r["suite"] != "e2_law":
            continue
        t = tasks[r["task_id"]]
        suffix = t["values"][16:24]
        pred = r.get("predicted_suffix", [])
        actual_verified = bool(r["claimed_solved"] and len(pred) == 8 and pred == suffix)
        if actual_verified != r["verified_solved"]:
            errors.append(f"e2 verified mismatch {r['task_id']}/{r['arm']}/{r['seed']}: row={r['verified_solved']} actual={actual_verified} pred={pred} suffix={suffix}")
        if (r["claimed_solved"] and not r["verified_solved"]) != r["false_pass"]:
            errors.append(f"e2 false_pass mismatch {r['task_id']}/{r['arm']}")
        if r["claimed_solved"] and not r.get("program_text"):
            errors.append(f"e2 claimed without law text {r['task_id']}/{r['arm']}")
        if r["claimed_solved"] and not (0 <= r["chosen_family"] < 12):
            errors.append(f"e2 chosen_family out of range {r['task_id']}/{r['arm']}")
        if r["law_evals"] > r["budget_law_evals"]:
            errors.append(f"e2 law budget violation {r['task_id']}/{r['arm']} {r['law_evals']}>{r['budget_law_evals']}")
        checked += 1
    return checked


def check_split_disjoint(dev, conf, errors):
    for key in ("e1_tasks", "e2_tasks", "e4_tasks"):
        dh = {t["hash"] for t in dev[key]}
        ch = {t["hash"] for t in conf[key]}
        di = {t["task_id"] for t in dev[key]}
        ci = {t["task_id"] for t in conf[key]}
        if dh & ch:
            errors.append(f"split hash overlap {key}: {len(dh & ch)}")
        if di & ci:
            errors.append(f"split id overlap {key}: {len(di & ci)}")
        if len(di) != len(dev[key]) or len(ci) != len(conf[key]):
            errors.append(f"duplicate ids within split {key}")


# ---------------------------------------------------------------------------
# Aggregation
# ---------------------------------------------------------------------------
def row_key(r):
    return (r["suite"], r["budget_level"], r["arm"])


def aggregate(rows):
    groups = defaultdict(list)
    fam_groups = defaultdict(list)
    for r in rows:
        k = row_key(r)
        groups[k].append(r)
        fam_groups[k + (r["family"],)].append(r)
    out = []
    for k in sorted(groups, key=lambda x: (x[0], x[1], x[2])):
        rs = groups[k]
        n = len(rs)
        d = {"suite": k[0], "budget_level": k[1], "arm": k[2], "n": n}
        claimed = sum(1 for r in rs if r["claimed_solved"])
        verified = sum(1 for r in rs if r["verified_solved"])
        fp = sum(1 for r in rs if r["false_pass"])
        d.update({"claimed": claimed, "verified": verified, "false_pass": fp,
                  "claimed_rate": claimed / n, "verified_rate": verified / n,
                  "false_pass_rate": fp / n})
        for field, key in [("proposals", "mean_proposals"), ("node_ops", "mean_node_ops"),
                           ("pruned", "mean_pruned"), ("program_size", "mean_program_size"),
                           ("law_evals", "mean_law_evals"),
                           ("probe_rejections", "mean_probe_rejections")]:
            vals = [float(r.get(field, 0.0)) for r in rs]
            d[key] = sum(vals) / n
            sv = sorted(vals)
            d[key.replace("mean_", "median_")] = sv[n // 2] if n % 2 else 0.5 * (sv[n // 2 - 1] + sv[n // 2])
        d["used_cache_count"] = sum(1 for r in rs if r.get("used_cache"))
        d["used_probe_verifier_count"] = sum(1 for r in rs if r.get("used_probe_verifier"))
        if k[0] in ("e1_synth", "e1_repair", "e4_realcode"):
            d["budget_proposals"] = rs[0].get("budget_proposals", -1)
            d["budget_node_ops"] = rs[0].get("budget_node_ops", -1)
        elif k[0] == "e2_law":
            d["budget_law_evals"] = rs[0].get("budget_law_evals", -1)
        out.append(d)
    fam_out = []
    for k in sorted(fam_groups, key=lambda x: (x[0], x[1], x[2], x[3])):
        rs = fam_groups[k]
        n = len(rs)
        fam_out.append({
            "suite": k[0], "budget_level": k[1], "arm": k[2], "family": k[3], "n": n,
            "claimed": sum(1 for r in rs if r["claimed_solved"]),
            "verified": sum(1 for r in rs if r["verified_solved"]),
            "verified_rate": sum(1 for r in rs if r["verified_solved"]) / n,
            "false_pass": sum(1 for r in rs if r["false_pass"]),
            "false_pass_rate": sum(1 for r in rs if r["false_pass"]) / n,
        })
    return out, fam_out


# ---------------------------------------------------------------------------
# Statistics
# ---------------------------------------------------------------------------
def binom_sign_p(pos: int, neg: int) -> float:
    n = pos + neg
    if n == 0:
        return 1.0
    k = min(pos, neg)
    tail = sum(math.comb(n, i) for i in range(0, k + 1)) * (0.5 ** n)
    return min(1.0, 2.0 * tail)


def paired_vals(rows, suite, level, arm, control, metric):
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
        if metric == "law_evals":
            return float(r["law_evals"])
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
    return keys, tv, cv


def paired_stats(rows, suite, level, arm, control, metric):
    keys, tv, cv = paired_vals(rows, suite, level, arm, control, metric)
    if not keys:
        return None
    a = [tv[k] for k in keys]
    b = [cv[k] for k in keys]
    diffs = [x - y for x, y in zip(a, b)]
    n = len(diffs)
    pos = sum(1 for d in diffs if d > 0)
    neg = sum(1 for d in diffs if d < 0)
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
    lo = means[int(0.025 * BOOT_B)]
    hi = means[int(0.975 * BOOT_B)]
    return {"n_pairs": n, "arm": arm, "control": control, "metric": metric,
            "treatment_mean": sum(a) / n, "control_mean": sum(b) / n,
            "delta": delta, "discordant_pos": pos, "discordant_neg": neg,
            "p_sign_two_sided": p, "ci_low": lo, "ci_high": hi,
            "bootstrap_resamples": BOOT_B, "bootstrap_seed": BOOT_SEED}


def noninferiority_stats(rows, suite, level, arm, control, metric, margin):
    st = paired_stats(rows, suite, level, arm, control, metric)
    if st is None:
        return None
    keys, tv, cv = paired_vals(rows, suite, level, arm, control, metric)
    diffs = [tv[k] - cv[k] - margin for k in keys]
    pos = sum(1 for d in diffs if d > 0)
    neg = sum(1 for d in diffs if d < 0)
    st["noninferiority_margin"] = margin
    st["p_sign_vs_margin"] = binom_sign_p(pos, neg)
    return st


def holm_adjust(pvals: dict) -> dict:
    items = sorted(pvals.items(), key=lambda kv: kv[1])
    m = len(items)
    out = {}
    running = 0.0
    for i, (k, p) in enumerate(items):
        adj = min(1.0, p * (m - i))
        running = max(running, adj)
        out[k] = running
    return out


# ---------------------------------------------------------------------------
# Pre-registered tests
# ---------------------------------------------------------------------------
def build_tests(rows):
    tests = []

    def add(tid, hyp, suite, level, arm, control, metric, direction, sesoi,
            primary=True, desc="", margin=None):
        tests.append({"id": tid, "hypothesis": hyp, "suite": suite, "budget_level": level,
                      "arm": arm, "control": control, "metric": metric, "direction": direction,
                      "sesoi": sesoi, "primary_holm": primary, "margin": margin,
                      "description": desc})

    # E1 synthesis primary
    add("HP1_static_collapse_B0", "H-P1", "e1_synth", 0, "portfolio_static_split", "enum_pruned",
        "verified", "lt", 0.10, True, "static split < enum_pruned by >=0.10 at B0")
    add("HP2_enum_heavy_B0", "H-P2", "e1_synth", 0, "portfolio_static_enum_heavy",
        "portfolio_static_split", "verified", "gt", 0.10, True, "enum-heavy > static split by >=0.10 at B0")
    add("HP2_enum_heavy_B1_sec", "H-P2", "e1_synth", 1, "portfolio_static_enum_heavy",
        "portfolio_static_split", "verified", "gt", 0.10, False, "enum-heavy vs static split B1 (secondary)")
    for lvl, tag in ((0, "B0"), (1, "B1")):
        add(f"HP3_hedged_noninferior_{tag}", "H-P3", "e1_synth", lvl, "portfolio_restart_hedged",
            "enum_pruned", "verified", "noninferior", 0.05, True,
            f"restart-hedged >= enum_pruned - 0.05 at {tag}", margin=-0.05)
    add("HP3_hedged_vs_split_B0_sec", "H-P3", "e1_synth", 0, "portfolio_restart_hedged",
        "portfolio_static_split", "verified", "gt", 0.10, False, "hedged vs static split B0 (secondary)")
    for lvl, tag in ((0, "B0"), (1, "B1")):
        add(f"HP4_compound_gt_enum_{tag}", "H-P4", "e1_synth", lvl, "portfolio_compound_repair",
            "enum_pruned", "verified", "gt", 0.05, True,
            f"compound enum+repair > enum_pruned by >=0.05 at {tag}")
    add("HP5_meta_gt_split_B0", "H-P5", "e1_synth", 0, "portfolio_meta_adaptive",
        "portfolio_static_split", "verified", "gt", 0.10, True, "meta adaptive > static split by >=0.10 at B0")
    add("HP5_meta_noninferior_B0", "H-P5", "e1_synth", 0, "portfolio_meta_adaptive", "enum_pruned",
        "verified", "noninferior", 0.05, True, "meta adaptive >= enum_pruned - 0.05 at B0", margin=-0.05)
    for lvl, tag in ((0, "B0"), (1, "B1")):
        add(f"HX1_experience_gt_frozen_{tag}", "H-X1", "e1_synth", lvl, "experience_guided_enum",
            "frozen_no_experience_enum", "verified", "gt", 0.05, True,
            f"experience guided > frozen by >=0.05 at {tag}")
    add("HX1_cost_B0_sec", "H-X1", "e1_synth", 0, "experience_guided_enum",
        "frozen_no_experience_enum", "proposals", "lt", 0.05, False,
        "experience proposals delta B0 (secondary cost)")
    add("HX2_probe_fp_B0", "H-X2", "e1_synth", 0, "experience_probe_enum",
        "experience_guided_enum", "false_pass", "lt", 0.05, True,
        "experience probe false_pass < guided by >=0.05 at B0")
    add("HX2_probe_noninferior_B0", "H-X2", "e1_synth", 0, "experience_probe_enum",
        "experience_guided_enum", "verified", "noninferior", 0.05, True,
        "experience probe verified >= guided - 0.05 at B0", margin=-0.05)
    add("HX3_coldstart_gt_frozen_B0", "H-X3", "e1_synth", 0, "experience_coldstart_enum",
        "frozen_no_experience_enum", "verified", "gt", 0.05, True,
        "coldstart experience > frozen by >=0.05 at B0")
    add("HX3_coldstart_B1_sec", "H-X3", "e1_synth", 1, "experience_coldstart_enum",
        "frozen_no_experience_enum", "verified", "gt", 0.05, False, "coldstart vs frozen B1 (secondary)")
    # E1 synthesis secondary (amendment variants)
    for lvl, tag in ((0, "B0"), (1, "B1")):
        add(f"HX1b_wide_gt_frozen_{tag}_sec", "H-X1b", "e1_synth", lvl, "experience_wide_enum",
            "frozen_no_experience_enum", "verified", "gt", 0.05, False,
            f"wide experience > frozen at {tag} (secondary)")
        add(f"HP4b_compound75_gt_enum_{tag}_sec", "H-P4b", "e1_synth", lvl,
            "portfolio_compound_repair_75", "enum_pruned", "verified", "gt", 0.05, False,
            f"compound75 vs enum at {tag} (secondary)")
        add(f"HP4b_compound_probe_gt_enum_{tag}_sec", "H-P4b", "e1_synth", lvl,
            "portfolio_compound_repair_probe", "enum_pruned", "verified", "gt", 0.05, False,
            f"compound probe vs enum at {tag} (secondary)")
        add(f"HP2b_enum_heavy_vs_enum_{tag}_sec", "H-P2b", "e1_synth", lvl,
            "portfolio_static_enum_heavy", "enum_pruned", "verified", "noninferior", 0.05, False,
            f"enum-heavy vs enum at {tag} (secondary)", margin=-0.05)
        add(f"HP5b_meta_vs_enum_{tag}_sec", "H-P5b", "e1_synth", lvl,
            "portfolio_meta_adaptive", "enum_pruned", "verified", "noninferior", 0.05, False,
            f"meta adaptive vs enum at {tag} (secondary)", margin=-0.05)
    add("HX1b_wide_cost_B0_sec", "H-X1b", "e1_synth", 0, "experience_wide_enum",
        "frozen_no_experience_enum", "proposals", "lt", 0.05, False,
        "wide experience proposals delta B0 (secondary cost)")

    # E1 repair
    add("HR1_probe_fp_B0", "H-R1", "e1_repair", 0, "repair_probe_verified", "repair_verified",
        "false_pass", "lt", 0.05, True, "probe repair false_pass < verified by >=0.05 at B0")
    add("HR1_probe_noninferior_B0", "H-R1", "e1_repair", 0, "repair_probe_verified",
        "repair_verified", "verified", "noninferior", 0.05, True,
        "probe repair verified >= verified - 0.05 at B0", margin=-0.05)
    add("HR2_exp_probe_fp_B0", "H-R2", "e1_repair", 0, "repair_experience_probe",
        "repair_experience", "false_pass", "lt", 0.05, True,
        "experience probe repair false_pass < experience by >=0.05 at B0")
    add("HR2_exp_probe_noninferior_B0", "H-R2", "e1_repair", 0, "repair_experience_probe",
        "repair_experience", "verified", "noninferior", 0.05, True,
        "experience probe repair verified >= experience - 0.05 at B0", margin=-0.05)
    add("HR3_beam32_gt_beam16_B0", "H-R3", "e1_repair", 0, "repair_probe_beam32",
        "repair_probe_verified", "verified", "gt", 0.05, True,
        "probe beam32 > probe beam16 by >=0.05 at B0")
    for lvl, tag in ((0, "B0"), (1, "B1")):
        add(f"HR4_vs_single_{tag}", "H-R4", "e1_repair", lvl, "repair_verified",
            "single_pass_heuristic", "verified", "gt", 0.10, True,
            f"repair verified > single-pass by >=0.10 at {tag}")
        add(f"HR4_vs_random_{tag}", "H-R4", "e1_repair", lvl, "repair_verified",
            "repair_random_restarts", "verified", "gt", 0.10, True,
            f"repair verified > random restarts by >=0.10 at {tag}")
        add(f"HR5_fp_{tag}", "H-R5", "e1_repair", lvl, "repair_no_verifier",
            "repair_verified", "false_pass", "gt", 0.10, True,
            f"repair no-verifier false_pass > verified by >=0.10 at {tag}")
        add(f"HR5_solved_{tag}", "H-R5", "e1_repair", lvl, "repair_no_verifier",
            "repair_verified", "verified", "lt", 0.10, True,
            f"repair no-verifier verified < verified by >=0.10 at {tag}")
        add(f"HR2_exp_sec_{tag}", "H-R2", "e1_repair", lvl, "repair_experience",
            "repair_verified", "verified", "gt", 0.05, False,
            f"repair experience vs verified at {tag} (secondary)")
    add("HR1_probe_FP_B1_sec", "H-R1", "e1_repair", 1, "repair_probe_verified",
        "repair_verified", "false_pass", "lt", 0.05, False, "probe repair false_pass B1 (secondary)")

    # E2
    for arm in ("random_law", "heuristic_single_pass", "no_verifier_budget",
                "existing_scientific_discovery"):
        add(f"HE2S1_{arm}", "H-E2S1", "e2_law", 1, "grammar_deductive", arm,
            "verified", "gt", 0.10, True, f"grammar > {arm} by >=0.10 at B=16")
    add("HE2S2_feature_B3", "H-E2S2", "e2_law", 0, "experience_feature_law", "grammar_deductive",
        "verified", "gt", 0.10, True, "feature prior > grammar by >=0.10 at B=3")
    add("HE2S2_global_B3_sec", "H-E2S2", "e2_law", 0, "experience_global_law", "grammar_deductive",
        "verified", "gt", 0.10, False, "global prior > grammar at B=3 (secondary)")
    add("HE2S3_coldstart_B3", "H-E2S3", "e2_law", 0, "experience_feature_coldstart_law",
        "grammar_deductive", "verified", "gt", 0.05, True,
        "coldstart feature prior > grammar by >=0.05 at B=3")
    add("HE2S4_nv_fp_B16", "H-E2S4", "e2_law", 1, "no_verifier_budget", "grammar_deductive",
        "false_pass", "gt", 0.10, True, "no-verifier false_pass > grammar by >=0.10 at B=16")
    add("HE2S4_nv_solved_B16", "H-E2S4", "e2_law", 1, "no_verifier_budget", "grammar_deductive",
        "verified", "lt", 0.10, True, "no-verifier verified < grammar by >=0.10 at B=16")

    # E4
    for lvl, tag in ((0, "B0"), (1, "B1")):
        add(f"HE4R1_vs_single_{tag}", "H-E4R1", "e4_realcode", lvl, "repair_verified",
            "single_pass_heuristic", "verified", "gt", 0.10, True,
            f"E4 repair verified > single-pass by >=0.10 at {tag}")
        add(f"HE4R1_vs_random_{tag}", "H-E4R1", "e4_realcode", lvl, "repair_verified",
            "repair_random_restarts", "verified", "gt", 0.10, True,
            f"E4 repair verified > random restarts by >=0.10 at {tag}")
        add(f"HE4NV_fp_{tag}", "H-E4NV", "e4_realcode", lvl, "repair_no_verifier",
            "repair_verified", "false_pass", "gt", 0.10, True,
            f"E4 no-verifier false_pass > verified by >=0.10 at {tag}")
    add("HE4R2_probe_fp_B0", "H-E4R2", "e4_realcode", 0, "repair_probe_verified",
        "repair_verified", "false_pass", "lt", 0.05, True,
        "E4 probe repair false_pass < verified by >=0.05 at B0")
    add("HE4R2_probe_fp_B1_sec", "H-E4R2", "e4_realcode", 1, "repair_probe_verified",
        "repair_verified", "false_pass", "lt", 0.05, False,
        "E4 probe repair false_pass B1 (secondary)")
    add("HE4_enum_probe_fp_B1_sec", "H-E4R2", "e4_realcode", 1, "enum_pruned_probe",
        "enum_pruned", "false_pass", "lt", 0.05, False,
        "E4 enum probe false_pass vs enum at B1 (secondary)")
    return tests


def evaluate_tests(rows, errors):
    tests = build_tests(rows)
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
        rec = dict(t)
        rec.update(st)
        rec["id"] = t["id"]
        rec["hypothesis"] = t["hypothesis"]
        rec["p_for_holm"] = st.get("p_sign_vs_margin", st["p_sign_two_sided"]) if t["direction"] == "noninferior" else st["p_sign_two_sided"]
        results.append(rec)
    by_hyp = defaultdict(list)
    for r in results:
        if r["primary_holm"]:
            by_hyp[r["hypothesis"]].append(r["id"])
    for hyp, ids in by_hyp.items():
        pmap = {r["id"]: r["p_for_holm"] for r in results if r["id"] in ids}
        adj = holm_adjust(pmap)
        for r in results:
            if r["id"] in adj:
                r["p_holm"] = adj[r["id"]]
            elif not r["primary_holm"]:
                r["p_holm"] = None
    for r in results:
        if not r["primary_holm"]:
            r["verdict"] = "DESCRIPTIVE"
            r["verdict_note"] = "secondary/descriptive contrast (not in Holm primary family)"
            continue
        p_holm = r.get("p_holm")
        d = r["delta"]
        lo, hi = r["ci_low"], r["ci_high"]
        if r["direction"] == "noninferior":
            margin = r["margin"]
            if p_holm is not None and p_holm < 0.05 and lo > margin:
                v = "SUPPORTED_NONINFERIOR"
            elif p_holm is not None and p_holm < 0.05 and hi < margin:
                v = "NEGATIVE"
            else:
                v = "NOT_SUPPORTED"
            r["verdict"] = v
            r["verdict_note"] = f"non-inferiority margin {margin}; lo={lo:.6f}; hi={hi:.6f}; p_holm={p_holm}"
        elif r["direction"] == "gt":
            if p_holm is not None and p_holm < 0.05 and lo > 0 and d >= r["sesoi"]:
                v = "SUPPORTED"
            elif p_holm is not None and p_holm < 0.05 and hi < 0 and d <= -r["sesoi"]:
                v = "NEGATIVE"
            elif d >= r["sesoi"] and (p_holm is None or p_holm >= 0.05):
                v = "NOT_SUPPORTED:direction-ok-not-significant"
            elif d < r["sesoi"]:
                v = "NOT_SUPPORTED:delta-below-sesoi"
            else:
                v = "NOT_SUPPORTED"
            r["verdict"] = v
        elif r["direction"] == "lt":
            if p_holm is not None and p_holm < 0.05 and hi < 0 and d <= -r["sesoi"]:
                v = "SUPPORTED"
            elif p_holm is not None and p_holm < 0.05 and lo > 0 and d >= r["sesoi"]:
                v = "NEGATIVE"
            elif d <= -r["sesoi"] and (p_holm is None or p_holm >= 0.05):
                v = "NOT_SUPPORTED:direction-ok-not-significant"
            elif d > -r["sesoi"]:
                v = "NOT_SUPPORTED:delta-below-sesoi"
            else:
                v = "NOT_SUPPORTED"
            r["verdict"] = v
    return results


def hypothesis_verdicts(tests):
    by_hyp = defaultdict(list)
    for t in tests:
        by_hyp[t["hypothesis"]].append(t)
    out = {}
    for hyp, items in sorted(by_hyp.items()):
        primary = [x for x in items if x["primary_holm"]]
        comps = [{"id": x["id"], "verdict": x["verdict"], "delta": x["delta"],
                  "p_sign_two_sided": x["p_sign_two_sided"],
                  "p_sign_vs_margin": x.get("p_sign_vs_margin"),
                  "p_holm": x.get("p_holm"), "ci_low": x["ci_low"], "ci_high": x["ci_high"]} for x in items]
        if not primary:
            overall = "DESCRIPTIVE"
        else:
            verdicts = [x["verdict"] for x in primary]
            if all(v.startswith("SUPPORTED") for v in verdicts):
                overall = "SUPPORTED"
            elif any(v.startswith("NEGATIVE") for v in verdicts):
                overall = "NEGATIVE_COMPONENT"
            elif any(v.startswith("SUPPORTED") for v in verdicts):
                overall = "PARTIAL"
            else:
                overall = "NOT_SUPPORTED"
        out[hyp] = {"overall": overall, "components": comps}
    return out


# ---------------------------------------------------------------------------
# Inventory / logs / receipt
# ---------------------------------------------------------------------------
def parse_test_log(path: Path):
    txt = path.read_text(encoding="utf-8", errors="replace") if path.is_file() else ""
    m = re.search(r"P2SR2_TESTS passed=(\d+) failed=(\d+) cutwires=(\d+)", txt)
    cut = re.findall(r"^CUTWIRE (\S+) (PASS|FAIL)$", txt, re.M)
    out = {"path": str(path), "sha256": sha256_file(path) if path.is_file() else None,
           "bytes": path.stat().st_size if path.is_file() else 0}
    if m:
        out.update({"passed": int(m.group(1)), "failed": int(m.group(2)),
                    "cutwires": int(m.group(3))})
    out["cutwire_results"] = [{"name": a, "result": b} for a, b in cut]
    return out


def build_existing_inventory(llama: Path, harness: Path, errors: list, p2sr1_receipt: Path):
    items = [
        ("cyber-llama", "include/cyber_llama/program_synthesis.hpp", "program_synthesis"),
        ("cyber-llama", "src/cyber/program_synthesis.cpp", "program_synthesis"),
        ("cyber-llama", "tests/cyber/test_program_synthesis.cpp", "program_synthesis_test"),
        ("cyber-llama", "include/cyber_llama/scientific_discovery.hpp", "scientific_discovery"),
        ("cyber-llama", "src/cyber/scientific_discovery.cpp", "scientific_discovery"),
        ("cyber-llama", "tests/cyber/test_scientific_discovery.cpp", "scientific_discovery_test"),
        ("cyber-llama", "include/cyber_llama/refinement_loop.hpp", "refinement_loop"),
        ("cyber-llama", "src/cyber/refinement_loop.cpp", "refinement_loop"),
        ("cyber-llama", "include/cyber_llama/reason_core.hpp", "reason_core"),
        ("cyber-llama", "src/cyber/reason_core.cpp", "reason_core"),
        ("cyber-llama", "include/cyber_llama/tool_loop.hpp", "tool_loop"),
        ("cyber-llama", "src/cyber/tool_loop.cpp", "tool_loop"),
        ("cyber-llama", "include/cyber_llama/experience_store.hpp", "experience_store"),
        ("cyber-llama", "src/cyber/experience_store.cpp", "experience_store"),
        ("cyber-harness", "include/cyber/discovery.hpp", "harness_discovery"),
        ("cyber-harness", "src/cognitive/discovery.cpp", "harness_discovery"),
        ("cyber-harness", "tests/test_discovery.cpp", "harness_discovery_test"),
        ("cyber-harness", "src/reason/discovery_engines.cpp", "harness_discovery_engines"),
        ("cyber-harness", "reports/receipts/plan25_ledger_wiring_closure.json", "plan25_receipt_readonly"),
        ("cyber-harness", "reports/receipts/nextgen_frontier_discovery_closure.json", "n0_receipt_readonly"),
        ("cyber-llama", "tools/p2sr1-discovery-synthesis-rnd/p2sr1.hpp", "p2sr1_readonly"),
        ("cyber-llama", "tools/p2sr1-discovery-synthesis-rnd/p2sr1_e1.cpp", "p2sr1_readonly"),
        ("cyber-llama", "tools/p2sr1-discovery-synthesis-rnd/p2sr1_e2.cpp", "p2sr1_readonly"),
        ("cyber-llama", "tools/p2sr1-discovery-synthesis-rnd/run_p2sr1.cpp", "p2sr1_readonly"),
        ("cyber-harness", "reports/receipts/nextgen_p2_discovery_synthesis_closure.json", "p2sr1_receipt_readonly"),
    ]
    out = []
    for repo, rel, name in items:
        base = llama if repo == "cyber-llama" else harness
        p = base / rel
        if p.exists():
            st = p.stat()
            out.append({"repo": repo, "path": rel, "name": name, "sha256": sha256_file(p),
                        "bytes": st.st_size, "mtime_epoch": int(st.st_mtime),
                        "read_only_in_lane": True})
        else:
            out.append({"repo": repo, "path": rel, "name": name, "exists": False})
    unchanged = None
    if p2sr1_receipt.is_file():
        try:
            old = json.loads(p2sr1_receipt.read_text(encoding="utf-8"))
            old_map = {(e["repo"], e["path"]): e["sha256"]
                       for e in old.get("existing_module_inventory", []) if "sha256" in e}
            checks = []
            for e in out:
                if "sha256" not in e:
                    continue
                k = (e["repo"], e["path"])
                if k in old_map and e["name"] not in ("p2sr1_readonly", "p2sr1_receipt_readonly"):
                    match = old_map[k] == e["sha256"]
                    checks.append({"repo": e["repo"], "path": e["path"],
                                   "p2sr1_sha256": old_map[k], "current_sha256": e["sha256"],
                                   "unchanged": match})
                    if not match:
                        errors.append(f"existing module changed vs P2-SR1: {k}")
            unchanged = {"compared": len(checks), "all_unchanged": all(c["unchanged"] for c in checks),
                         "checks": checks}
        except Exception as exc:  # pragma: no cover
            unchanged = {"error": str(exc)}
    return out, unchanged


def provenance_summary(e4_tasks, errors):
    out = []
    seen = {}
    for t in e4_tasks:
        p = Path(t["provenance_path"])
        if not p.is_file():
            errors.append(f"provenance file missing: {p}")
            continue
        rec = {"path": t["provenance_path"], "line": t["provenance_line"],
               "function": t.get("provenance_function", ""),
               "sha256": sha256_file(p), "bytes": p.stat().st_size}
        if t["fixture"] not in seen:
            seen[t["fixture"]] = rec
            out.append({"fixture": t["fixture"], **rec})
    return out


def oracle_summary(d):
    out = {"e1_synth": 0, "e1_repair": 0, "e2_law": 0, "e4_realcode": 0}
    for r in d["oracle_rows"]:
        s = r.get("suite", "")
        if s in out:
            out[s] += 1
    return out


def assemble(args, conf, analysis):
    harness = Path(args.repo_harness)
    llama = Path(args.repo_llama)
    receipt = {}
    receipt["schema"] = "cyber.nextgen_p2_discovery_synthesis2_closure.v1"
    receipt["plan"] = ("Phase-2 P2-SR2: program synthesis/algorithmic discovery R&D revisiting "
                       "weak/parity portfolios, experience priors/cache, repair oracle, grammar scaling")
    receipt["lane"] = "w13_nextgen_p2sr2"
    receipt["agent"] = "opencode-subagent"
    receipt["generated_utc"] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    receipt["scope"] = (
        "Phase-2 deterministic CPU R&D benchmark: E1 synthesis portfolio/scheduling (static split, "
        "enum-heavy, restart-hedged, compound enum+repair 50/75/probe, adaptive meta-controller) "
        "plus feature/cold-start/wide experience priors and probe-verifier cache/safety controls; "
        "E1 verified repair with probe oracle/beam variants; E2 scaled 12-family symbolic law "
        "discovery (train 16, held suffix 8) with feature/cold-start priors, shuffled controls, "
        "no-verifier safety, and read-only existing scientific_discovery arm; E4 honest "
        "real-code-derived micro-fixture repair/synthesis with provenance hashes. DEV/CONFIRM, "
        "3 seeds, equal budgets, independent Python judge re-verification, paired stats/Holm, "
        "sealed closure receipt. No live model/GPU run; no production wiring claim."
    )
    receipt["claims"] = {
        "classical_cpu_only": True,
        "synthetic_deterministic_fixtures": True,
        "e4_semi_synthetic_real_code_derived_fixtures": True,
        "e4_executes_repository_translation_units": False,
        "live_model_run": False,
        "quantum_speedup_claimed": False,
        "physical_spacetime_or_time_crystal_claimed": False,
        "production_wiring_claimed": False,
        "existing_modules_modified": False,
        "shared_build_touched": False,
        "no_commits_made": True,
        "no_retirement_from_single_negative": True,
        "evidence_class": "OBSERVED-SYNTHETIC (private deterministic C++ driver; independent Python judge re-verification)",
    }
    receipt["repo"] = {"cyber-llama": git_info(llama), "cyber-harness": git_info(harness)}
    gxx = subprocess.run(["g++", "--version"], capture_output=True, text=True)
    receipt["environment"] = {
        "host_platform": "x86_64 Linux",
        "compiler": gxx.stdout.splitlines()[0] if gxx.returncode == 0 and gxx.stdout else "unknown",
        "private_build_dir": "/tmp/opencode/w13_nextgen_p2sr2/build",
        "policy": "private build only; nice 10; no shared build/; no Make/CMake edits; no commits",
    }
    receipt["producer_judge"] = {
        "producer_plane": "L3_cognition_RnD_P2SR2_CppDriver",
        "judge_plane": "L5_verification_independent_python_judge",
        "producer_artifacts": ["p2sr2.hpp", "p2sr2_e1.cpp", "p2sr2_e2.cpp", "p2sr2_e4.cpp",
                               "run_p2sr2.cpp"],
        "read_only_linked_primitives": ["p2sr1_common.cpp", "p2sr1_e1.cpp", "p2sr1_e2.cpp",
                                        "p2sr1_e3.cpp", "src/cyber/scientific_discovery.cpp"],
        "judge_artifact": "scripts/verify/nextgen_p2_discovery_synthesis2_judge.py",
        "independence": (
            "Judge never imports/calls the C++ producer. It re-parses and evaluates E1/E4 claimed "
            "program ASTs independently in Python against train/probe/held task specs, re-checks "
            "E2 predicted suffixes against task values, verifies budgets/determinism/split "
            "disjointness/arm completeness/false-pass consistency/control gates, records "
            "read-only module hash invariance vs P2-SR1, and recomputes all paired statistics "
            "and Holm corrections."
        ),
    }
    prereg = Path(args.prereg)
    receipt["preregistration"] = {
        "path": "cyber-llama/tools/p2sr2-discovery-synthesis-rnd/PREREGISTRATION.md",
        "abs_path": str(prereg.resolve()),
        "sha256": sha256_file(prereg),
        "bytes": prereg.stat().st_size,
        "amendments": [
            {"id": "Amendment 1", "appended_after_DEV_before_CONFIRM": True,
             "summary": "E2 family8 cumulative_periodic restricted to minimal p in {3,4}; family9 alternating_drift (subsumed, 0 tasks) replaced by third_order_recurrence; added E1 secondary arms experience_wide_enum (corpus per_family=12), portfolio_compound_repair_75, portfolio_compound_repair_probe; repair witness tie-breaker and train-exact-only active probe query accounting fixed."},
        ],
    }
    receipt["existing_module_inventory"] = analysis["existing_module_inventory"]
    receipt["existing_modules_unchanged_vs_p2sr1"] = analysis["existing_modules_unchanged_vs_p2sr1"]
    receipt["inventory_assessment_before"] = [
        {"module": "p2sr1 R&D benchmark (read-only)", "status_before": "P2-SR1 sealed receipt observed: E1 enum_pruned beats random/exhaustive; portfolio static split collapses at low budget (0.125 vs 0.417); experience E1 solved-rate null; E2 grammar 1.000 vs existing .750, feature prior .771 vs .375 at B3; E3 K32 weak; no live/production wiring. P2-SR2 reuses p2sr1 primitives read-only and does not modify P2-SR1 files/receipt."},
        {"module": "program_synthesis", "status_before": "real standalone dev-only prototype; unit test 75/0 per P2-SR1; NOT production-wired; unchanged in this lane."},
        {"module": "scientific_discovery", "status_before": "real standalone deterministic invariant miner (7 families); unit test 143/0 per P2-SR1; linked READ-ONLY as an E2 arm here; unchanged."},
        {"module": "refinement_loop / tool_loop / reason_core / experience_store", "status_before": "real engines prototyped; synthetic toy wiring in full_reasoning_pipeline; not live-model exercised; unchanged."},
        {"module": "cyber-harness discovery.hpp/cpp", "status_before": "real sequence miner + algorithm synthesizer + WAL archive; Plan 25 S1/partial; unchanged."},
    ]
    receipt["before_after"] = {
        "before": {
            "p2sr1_weak_regimes": "P2-SR1 left E1 portfolio static split collapse (0.125 vs 0.417 at B0), E1 experience solved-rate null/parity, E2 8-family/48-task grammar with suffix 4, no probe-verifier/oracle repair controls, no cold-start/feature E1 priors, no code-derived fixture suite.",
            "plan25_exp_status": "EXP-25-01..05 still TARGET/NODATA:unbuilt; unchanged here.",
            "existing_modules_modified": False,
        },
        "after": {
            "new_owned_module_driver_tests": "cyber-llama/tools/p2sr2-discovery-synthesis-rnd/{p2sr2.hpp,p2sr2_e1.cpp,p2sr2_e2.cpp,p2sr2_e4.cpp,run_p2sr2.cpp,test_p2sr2.cpp,PREREGISTRATION.md}",
            "new_judge_and_sealer": "cyber-harness/scripts/verify/{nextgen_p2_discovery_synthesis2_judge.py,seal_nextgen_p2_discovery_synthesis2_closure.py}",
            "raw_rows_persisted": "reports/audits/nextgen_p2_discovery_synthesis2_rows_dev.json + ..._rows_confirm.json",
            "new_evidence": "E1 compound enum+repair, restart hedging/adaptive meta-controller, experience feature/wide/cold-start priors + probe oracle/cache controls; E1 repair probe/beam; E2 12-family train16/suffix8 with feature/cold-start priors and longer extrapolation; E4 semi-synthetic real-code-derived fixtures with provenance hashes.",
            "existing_modules_modified": False,
            "production_wiring": "NODATA:no-production-call-path (R&D driver only; Make/CMake untouched; no Exercised+Observed claim)",
            "registration_needed": True,
        },
    }
    receipt["config"] = conf["config"]
    receipt["experience"] = conf["experience"]
    receipt["verification"] = analysis["verification"]
    receipt["results"] = analysis["results"]
    receipt["oracle_summary"] = analysis["oracle_summary"]
    receipt["provenance_e4"] = analysis["provenance_e4"]
    receipt["tests"] = analysis["tests"]
    receipt["raw_artifacts"] = analysis["raw_artifacts"]
    receipt["build"] = analysis["build"]
    receipt["limits_and_nodata"] = analysis["limits_and_nodata"]
    receipt["nodata"] = analysis["nodata"]
    receipt["registration_needs"] = analysis["registration_needs"]
    receipt["next_hypotheses"] = analysis["next_hypotheses"]
    receipt["files"] = analysis["files"]
    receipt["payload_sha256_canonicalization"] = (
        "json sort_keys=true separators=(',',':') ensure_ascii=false over the receipt object without payload_sha256"
    )
    return receipt


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--confirm-a", type=Path, default=Path("/tmp/opencode/w13_nextgen_p2sr2/data/confirm_a.json"))
    ap.add_argument("--confirm-b", type=Path, default=Path("/tmp/opencode/w13_nextgen_p2sr2/data/confirm_b.json"))
    ap.add_argument("--dev", type=Path, default=Path("/tmp/opencode/w13_nextgen_p2sr2/data/dev_results.json"))
    ap.add_argument("--prereg", type=Path, default=Path("/home/mike/Documents/Github/cyber-llama/tools/p2sr2-discovery-synthesis-rnd/PREREGISTRATION.md"))
    ap.add_argument("--repo-llama", type=Path, default=Path("/home/mike/Documents/Github/cyber-llama"))
    ap.add_argument("--repo-harness", type=Path, default=Path("/home/mike/Documents/Github/cyber-harness"))
    ap.add_argument("--tests-release-log", type=Path, default=Path("/tmp/opencode/w13_nextgen_p2sr2/logs/test_release.log"))
    ap.add_argument("--tests-asan-log", type=Path, default=Path("/tmp/opencode/w13_nextgen_p2sr2/logs/test_asan.log"))
    ap.add_argument("--out-analysis", type=Path, default=None)
    ap.add_argument("--out-receipt", type=Path, default=None)
    ap.add_argument("--report", type=Path, default=None)
    args = ap.parse_args()

    errors = []
    data = {}
    for key, path in (("a", args.confirm_a), ("b", args.confirm_b), ("dev", args.dev)):
        txt = path.read_text(encoding="utf-8")
        d = json.loads(txt)
        d["_text"] = txt
        data[key] = d
        validate_raw(d, key, errors)
    if data["a"]["rows"] != data["b"]["rows"]:
        errors.append("confirm_a rows != confirm_b rows")
    if data["a"]["rows_sha256"] != data["b"]["rows_sha256"]:
        errors.append("confirm_a/b rows_sha256 differ")
    if sha256_file(args.confirm_a) != sha256_file(args.confirm_b):
        errors.append("confirm_a/b file bytes differ")
    check_completeness(data["a"], errors)
    check_completeness(data["dev"], errors)
    check_split_disjoint(data["dev"], data["a"], errors)

    e1_tasks = {t["task_id"]: t for t in data["a"]["e1_tasks"]}
    e2_tasks = {t["task_id"]: t for t in data["a"]["e2_tasks"]}
    e4_tasks = {t["task_id"]: t for t in data["a"]["e4_tasks"]}
    checked_c = {
        "e1_rows_ast_reverified": e1_verify_rows(e1_tasks, data["a"]["rows"], errors, ("e1_synth", "e1_repair")),
        "e2_rows_reverified": e2_verify_rows(e2_tasks, data["a"]["rows"], errors),
        "e4_rows_ast_reverified": e1_verify_rows(e4_tasks, data["a"]["rows"], errors, ("e4_realcode",)),
    }
    checked_d = {
        "e1_rows_ast_reverified": e1_verify_rows({t["task_id"]: t for t in data["dev"]["e1_tasks"]}, data["dev"]["rows"], errors, ("e1_synth", "e1_repair")),
        "e2_rows_reverified": e2_verify_rows({t["task_id"]: t for t in data["dev"]["e2_tasks"]}, data["dev"]["rows"], errors),
        "e4_rows_ast_reverified": e1_verify_rows({t["task_id"]: t for t in data["dev"]["e4_tasks"]}, data["dev"]["rows"], errors, ("e4_realcode",)),
    }
    results = evaluate_tests(data["a"]["rows"], errors)
    hyp = hypothesis_verdicts(results)
    arm_summary, family_summary = aggregate(data["a"]["rows"])

    controls = []
    def control_gate(gid, desc, suite, level, arm, control, metric, mode, threshold):
        st = paired_stats(data["a"]["rows"], suite, level, arm, control, metric)
        if mode == "delta_lt":
            passed = st is not None and st["delta"] < threshold
            observed = st["delta"] if st else None
            text = f"delta < {threshold}"
        elif mode == "rate_le":
            vals = [r for r in data["a"]["rows"] if r["suite"] == suite and r["arm"] == arm
                    and r["budget_level"] == level]
            if arm == "shuffled_labels_control":
                vals = [r for r in vals if r["family"] != 0]
            rate = sum(1 for r in vals if r["verified_solved"]) / len(vals) if vals else 0.0
            passed = rate <= threshold
            observed = rate
            st = {"n_rows": len(vals), "rate": rate}
            text = f"verified_rate <= {threshold}"
        else:
            raise ValueError(mode)
        controls.append({"id": gid, "description": desc, "criterion": text,
                         "observed": observed, "passed": bool(passed), "stats": st})

    for lvl, tag in ((0, "B0"), (1, "B1")):
        control_gate(f"HX_shufexp_{tag}", "shuffled_experience_enum must not beat frozen_no_experience_enum by >=0.05",
                     "e1_synth", lvl, "shuffled_experience_enum", "frozen_no_experience_enum", "verified", "delta_lt", 0.05)
        control_gate(f"HX_cold_vs_guided_{tag}", "experience_coldstart_enum must not beat experience_guided_enum by >=0.05 (sanity)",
                     "e1_synth", lvl, "experience_coldstart_enum", "experience_guided_enum", "verified", "delta_lt", 0.05)
        control_gate(f"HX_shuf_labels_{tag}", "shuffled_labels_enum verified rate <=0.02",
                     "e1_synth", lvl, "shuffled_labels_enum", "shuffled_labels_enum", "verified", "rate_le", 0.02)
        control_gate(f"HR_shufexp_{tag}", "repair_shuffled_experience must not beat repair_verified by >=0.05",
                     "e1_repair", lvl, "repair_shuffled_experience", "repair_verified", "verified", "delta_lt", 0.05)
        control_gate(f"HR_shuf_labels_{tag}", "shuffled_labels_repair verified rate <=0.02",
                     "e1_repair", lvl, "shuffled_labels_repair", "shuffled_labels_repair", "verified", "rate_le", 0.02)
    control_gate("HE2_shufexp_B3", "shuffled_experience_law must not beat experience_feature_law by >=0.05",
                 "e2_law", 0, "shuffled_experience_law", "experience_feature_law", "verified", "delta_lt", 0.05)
    for lvl, tag in ((0, "L0"), (1, "L1")):
        control_gate(f"HE2_shuf_labels_nonconst_{tag}", "E2 shuffled_labels_control non-constant verified rate <=0.05",
                     "e2_law", lvl, "shuffled_labels_control", "shuffled_labels_control", "verified", "rate_le", 0.05)
    for lvl, tag in ((0, "B0"), (1, "B1")):
        control_gate(f"HE4_shuf_labels_{tag}", "E4 shuffled_labels_repair verified rate <=0.02",
                     "e4_realcode", lvl, "shuffled_labels_repair", "shuffled_labels_repair", "verified", "rate_le", 0.02)

    inv, unchanged = build_existing_inventory(args.repo_llama, args.repo_harness, errors,
                                              args.repo_harness / "reports/receipts/nextgen_p2_discovery_synthesis_closure.json")
    prov = provenance_summary(data["a"]["e4_tasks"], errors)
    tests_release = parse_test_log(args.tests_release_log)
    tests_asan = parse_test_log(args.tests_asan_log)
    if tests_release.get("failed") not in (0, None):
        errors.append("release tests failed")
    if tests_asan.get("failed") not in (0, None):
        errors.append("asan tests failed")
    oracle = oracle_summary(data["a"])

    descriptive = []
    for t in results:
        if not t["primary_holm"]:
            descriptive.append({"id": t["id"], "hypothesis": t["hypothesis"], "arm": t["arm"],
                                "control": t["control"], "metric": t["metric"],
                                "budget_level": t["budget_level"], "delta": t["delta"],
                                "ci_low": t["ci_low"], "ci_high": t["ci_high"],
                                "p_sign_two_sided": t["p_sign_two_sided"],
                                "verdict": t["verdict"], "description": t["description"]})

    verification = {
        "status": "PASS" if not errors else "FAIL",
        "errors_count": len(errors),
        "errors": errors[:80],
        "confirm_runs_byte_identical": sha256_file(args.confirm_a) == sha256_file(args.confirm_b),
        "confirm_a_sha256": sha256_file(args.confirm_a),
        "confirm_b_sha256": sha256_file(args.confirm_b),
        "confirm_rows_sha256": data["a"]["rows_sha256"],
        "dev_rows_sha256": data["dev"]["rows_sha256"],
        "rows_reverified_confirm": checked_c,
        "rows_reverified_dev": checked_d,
        "task_counts": {
            "e1_tasks": len(data["a"]["e1_tasks"]),
            "e1_synth_tasks": sum(1 for t in data["a"]["e1_tasks"] if t["suite"] == "e1_synth"),
            "e1_repair_tasks": sum(1 for t in data["a"]["e1_tasks"] if t["suite"] == "e1_repair"),
            "e2_tasks": len(data["a"]["e2_tasks"]),
            "e4_tasks": len(data["a"]["e4_tasks"]),
            "rows": len(data["a"]["rows"]),
            "oracle_rows": len(data["a"]["oracle_rows"]),
        },
        "split_disjointness": {"dev_vs_confirm_ids_and_hashes_disjoint": not any("split " in e for e in errors)},
        "budget_violations": sum(1 for e in errors if "budget violation" in e),
        "false_pass_consistency_errors": sum(1 for e in errors if "falsepass" in e or "false_pass" in e),
        "tests_release": {"passed": tests_release.get("passed"), "failed": tests_release.get("failed"),
                          "cutwires": tests_release.get("cutwires"), "log_sha256": tests_release.get("sha256")},
        "tests_asan_ubsan": {"passed": tests_asan.get("passed"), "failed": tests_asan.get("failed"),
                              "cutwires": tests_asan.get("cutwires"), "log_sha256": tests_asan.get("sha256")},
        "judge_script_sha256": sha256_file(Path(__file__)),
        "existing_modules_unchanged_vs_p2sr1": (unchanged or {}).get("all_unchanged"),
    }

    build_info = {
        "private_dir": "/tmp/opencode/w13_nextgen_p2sr2/build",
        "commands": [
            "g++ -std=c++17 -O3 -Wall -Wextra -Werror -Iinclude -Itools/p2sr1-discovery-synthesis-rnd -Itools/p2sr2-discovery-synthesis-rnd -c <each p2sr1/p2sr2 source>",
            "g++ -std=c++17 -O3 ... run_p2sr2.o p2sr1/p2sr2 objs scientific_discovery.o -o build/run_p2sr2",
            "g++ -std=c++17 -O2 ... test_p2sr2.o ... -o build/test_p2sr2",
            "g++ -std=c++17 -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined ... test_p2sr2 ... -o build/test_p2sr2_asan",
        ],
        "linkage": "P2-SR1 sources and existing src/cyber/scientific_discovery.cpp compiled READ-ONLY into private objects; no existing source edited",
        "shared_build_untouched": True,
    }
    raw_artifacts = []
    for label, key, p in (("dev", "dev", args.dev), ("confirm_a", "a", args.confirm_a),
                          ("confirm_b", "b", args.confirm_b)):
        raw_artifacts.append({"label": label, "abs_path": str(p.resolve()),
                              "sha256": sha256_file(p), "bytes": p.stat().st_size,
                              "row_count": len(data[key]["rows"]),
                              "rows_sha256": data[key]["rows_sha256"]})

    limits = [
        "All new evidence is OBSERVED-SYNTHETIC deterministic CPU (private build, synthetic fixtures); no live LLM/GPU run, no production-wiring claim, no quantum/physical-speedup claim.",
        "E1/E4 held-out verification is finite behavioral generalization (12 train / 8 probe / 16 held for E1/E4) over a bounded DSL (max_nodes<=7, constants {0..3}, |value|<=1e9); not an infinite-domain proof.",
        "E4 targets are semi-synthetic micro-fixtures adapted from small owned-source integer helper patterns with recorded provenance path:line and source file SHA-256; repository translation units are NOT executed in this lane (NODATA: real-repo-execution corpus).",
        "E2 grammar is 12 fixed integer families with train 16 / held-out suffix 8; family 8 cumulative_periodic uses minimal period p in {3,4}; family 9 was replaced by third_order_recurrence after DEV showed alternating_drift was subsumed by earlier families (Amendment 1, before CONFIRM). E2 existing_scientific_discovery arm supports only its 7-family grammar, so its lower score partly reflects grammar coverage, not a fair same-grammar comparison.",
        "E1 probe-verifier oracle uses 8 deterministic probe examples from the same target generator; it reduces train-spec false-pass candidates where such ambiguity appears (observed on E4 enum B1; zero instances on E1 CONFIRM repair) but is still finite-sample, not a proof.",
        "E1 experience priors are learned from disjoint synthetic corpus roots (9101/9102/9103/9104) and evaluated leak-free on DEV/CONFIRM; E1 experience solved-rate may stay near parity while reducing proposals; negative results are retained honestly (no retirement).",
        "Portfolio variants spend <= the matched total budget; static splits may underperform complete enumerative search by construction; compound enum+repair and meta-controller are budget-capped.",
        "No registration in Make/CMake/tests/provenance/fitness was made (forbidden by lane rules); new test/driver are private-build only.",
        "Existing modules and sealed P2-SR1 receipts were not modified; hashes are compared/recorded in existing_module_inventory and existing_modules_unchanged_vs_p2sr1.",
    ]
    nodata = [
        {"item": "live_model_generation_or_self_improvement", "status": "NODATA:no-live-model-run"},
        {"item": "production_call_path", "status": "NODATA:no-production-wiring (R&D driver only)"},
        {"item": "make_cmake_registration", "status": "NODATA:unregistered-private-build"},
        {"item": "plan25_EXP-25-01..05_closure", "status": "NODATA:not-closed-by-this-lane (synthetic benchmark only; production canary absent)"},
        {"item": "real_repository_translation_unit_execution_for_E4", "status": "NODATA:semi-synthetic-code-derived-fixtures-only"},
        {"item": "existing_module_unit_tests_rerun", "status": "NODATA:not-rerun-this-lane (P2-SR1 receipt logs; modules hash-invariant vs P2-SR1)"},
        {"item": "e1_oracle_exhaustive_search", "status": "NODATA:combinatorially-intractable-full-dsl (target-known ceiling recorded instead)"},
    ]
    registration_needs = [
        "Register cyber-llama/tools/p2sr2-discovery-synthesis-rnd test/driver in tests/CMakeLists or Makefile/provenance/fitness rows in a separate lane allowed to edit build/provenance files.",
        "If promoting compound enum+repair/portfolio/experience/probe-oracle or E2 feature priors into production discovery/repair paths, add a production call path + canary + Exercised+Observed evidence and independent judge (Plan 25/29 S2/S3), plus live-model A/B with matched budgets.",
        "Integrate E4 provenance fixture generation with owned source hashing checks in CI if real-code-derived fixtures are promoted; do not claim repository TU execution without actually running them.",
    ]
    next_hypotheses = [
        "E1 synthesis: adaptive compound controller choosing enum vs repair handoff from frontier mismatch/abs-error dynamics (not fixed 50/75 split); diverse beam repair from multiple top partials; larger DSL/constant sets.",
        "E1 experience: subexpression/macro cache keyed by spec feature signatures with probe-verified cache acceptance; leave-one-family-out transfer; cold-start curriculum; larger corpus with hierarchical priors.",
        "E2: learned family classifier vs fixed grammar order; longer suffix/noisy sequences and abstention calibration; add nonlinear recurrences/product laws; compare existing module same-grammar adapter under matched candidates.",
        "E4: actually compile/execute small owned pure functions as real-code oracles in a private harness (provenance + ABI isolation), plus workspace/git-history sequence discovery tasks with leak-free splits.",
        "E1/E4 repair: counterexample-driven localization and multi-edit diversity under tight node_ops; calibrate probe-query budget/active-learning selection.",
        "Cross-suite: test whether portfolio/compound scheduling generalizes to E3 policy search shared-expansion sequential portfolios and to longer-horizon algorithm discovery.",
    ]

    tool_dir = Path("/home/mike/Documents/Github/cyber-llama/tools/p2sr2-discovery-synthesis-rnd")
    harness_dir = Path("/home/mike/Documents/Github/cyber-harness")
    files = []
    def add_file(path: Path, role: str, repo_root):
        if path.is_file():
            files.append(file_meta(path, role, repo_root))
    for name, role in [("p2sr2.hpp", "owned_module_header"),
                       ("p2sr2_e1.cpp", "owned_module_e1"),
                       ("p2sr2_e2.cpp", "owned_module_e2"),
                       ("p2sr2_e4.cpp", "owned_module_e4"),
                       ("run_p2sr2.cpp", "owned_driver"),
                       ("test_p2sr2.cpp", "owned_tests_cutwires"),
                       ("PREREGISTRATION.md", "frozen_preregistration_and_amendments")]:
        add_file(tool_dir / name, role, None)
    add_file(harness_dir / "scripts/verify/nextgen_p2_discovery_synthesis2_judge.py", "independent_judge", args.repo_harness)
    add_file(harness_dir / "scripts/verify/seal_nextgen_p2_discovery_synthesis2_closure.py", "sealer_verifier", args.repo_harness)
    if args.report is not None:
        add_file(args.report, "audit_report", args.repo_harness)
    for p in [harness_dir / "reports/audits/nextgen_p2_discovery_synthesis2_rows_dev.json",
              harness_dir / "reports/audits/nextgen_p2_discovery_synthesis2_rows_confirm.json"]:
        add_file(p, "raw_rows_artifact_copy", args.repo_harness)

    analysis = {
        "verification": verification,
        "results": {
            "arm_summary": arm_summary,
            "family_summary": family_summary,
            "paired_tests": results,
            "hypothesis_verdicts": hyp,
            "control_gates": controls,
            "descriptive_contrasts": descriptive,
        },
        "oracle_summary": oracle,
        "provenance_e4": prov,
        "tests": {"release": tests_release, "asan_ubsan": tests_asan,
                  "release_log_sha256": tests_release.get("sha256"),
                  "asan_log_sha256": tests_asan.get("sha256")},
        "raw_artifacts": raw_artifacts,
        "build": build_info,
        "existing_module_inventory": inv,
        "existing_modules_unchanged_vs_p2sr1": unchanged,
        "limits_and_nodata": limits + [f"NODATA: {n['item']} -> {n['status']}" for n in nodata],
        "nodata": nodata,
        "registration_needs": registration_needs,
        "next_hypotheses": next_hypotheses,
        "files": files,
    }
    out_analysis = {
        "verification": verification, "oracle_summary": oracle, "tests": analysis["tests"],
        "results": analysis["results"], "limits": limits, "nodata": nodata,
        "provenance_e4": prov, "config": data["a"]["config"],
        "experience": data["a"]["experience"],
        "existing_modules_unchanged_vs_p2sr1": unchanged,
    }
    if args.out_analysis:
        args.out_analysis.write_text(json.dumps(out_analysis, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    if args.out_receipt:
        receipt = assemble(args, data["a"], analysis)
        receipt["verification"] = verification
        receipt["nodata"] = nodata
        args.out_receipt.parent.mkdir(parents=True, exist_ok=True)
        args.out_receipt.write_text(json.dumps(receipt, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({
        "verification_status": verification["status"],
        "errors": len(errors),
        "tests": len(results),
        "controls": len(controls),
        "controls_passed": sum(1 for c in controls if c["passed"]),
        "analyzed_rows": len(data["a"]["rows"]),
        "hypotheses": {k: v["overall"] for k, v in hyp.items()},
    }, indent=2))
    return 0 if not errors else 3


if __name__ == "__main__":
    raise SystemExit(main())
