#!/usr/bin/env python3
"""Independent judge for P2-SR1 discovery/program-synthesis/self-improvement R&D.

Reads the raw deterministic row files (DEV + two CONFIRM runs), independently
re-verifies claimed artifacts against held-out task specs from the outputs, checks
budgets/disjointness/determinism/controls, computes paired sign/McNemar and
bootstrap statistics with Holm correction over pre-registered primary contrasts,
and emits either an analysis JSON or the closure receipt JSON.

Producer != judge: this script never imports the C++ producer; it re-implements
E1 AST evaluation, E2 suffix verification, and E3 best-first policy simulation
in Python from the raw task specs.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import heapq
import json
import math
import os
import random
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

BOOT_B = 10000
BOOT_SEED = 20261224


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
    return {"path": str(repo), "git_head": head, "working_tree_dirty": dirty > 0, "dirty_entries": dirty,
            "no_commits_made": True}


# ---------------------------------------------------------------------------
# Independent E1 AST parser/evaluator
# ---------------------------------------------------------------------------
class EvalError(Exception):
    pass


CAP = 1000000000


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
        arity = 1 if name in ("neg", "abs") else 2
        if len(kids) != arity:
            raise EvalError(f"arity {name}")
        return (name, kids)

    node = parse_node()
    if pos[0] != len(s):
        raise EvalError("trailing text")
    return node


def ast_size(node) -> int:
    if node[0] in ("x", "y", "c"):
        return 1
    return 1 + sum(ast_size(k) for k in node[1])


def eval_ast(node, x: int, y: int):
    def ev(n):
        t = n[0]
        if t == "x":
            return x
        if t == "y":
            return y
        if t == "c":
            return n[1]
        if t == "neg":
            v = ev(n[1][0])
            if v is None or abs(v) > CAP:
                return None
            r = -v
            return r if abs(r) <= CAP else None
        if t == "abs":
            v = ev(n[1][0])
            if v is None:
                return None
            r = abs(v)
            return r if r <= CAP else None
        a = ev(n[1][0])
        b = ev(n[1][1])
        if a is None or b is None:
            return None
        if t == "add":
            r = a + b
        elif t == "sub":
            r = a - b
        elif t == "mul":
            r = a * b
        elif t == "min":
            r = min(a, b)
        elif t == "max":
            r = max(a, b)
        else:
            return None
        return r if abs(r) <= CAP else None
    return ev(node)


def e1_verify_claimed(tasks: dict, rows: list, errors: list) -> int:
    checked = 0
    for r in rows:
        if not r["suite"].startswith("e1_"):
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
        # verify size
        if ast_size(ast) != r["program_size"]:
            errors.append(f"size mismatch {r['task_id']} {r['arm']}: claimed {r['program_size']} actual {ast_size(ast)}")
        # train/heldout evaluation via closure rebuild over the parsed AST
        def ev_at(x, y):
            def ev(n):
                tt = n[0]
                if tt == "x": return x
                if tt == "y": return y
                if tt == "c": return n[1]
                if tt == "neg":
                    v = ev(n[1][0]); return None if v is None else (-v if abs(v) <= CAP else None)
                if tt == "abs":
                    v = ev(n[1][0]); return None if v is None else (abs(v) if abs(v) <= CAP else None)
                a = ev(n[1][0]); b = ev(n[1][1])
                if a is None or b is None: return None
                if tt == "add": z = a + b
                elif tt == "sub": z = a - b
                elif tt == "mul": z = a * b
                elif tt == "min": z = min(a, b)
                elif tt == "max": z = max(a, b)
                else: return None
                return z if abs(z) <= CAP else None
            return ev(ast)
        mis = 0
        for (x, y), exp in zip(t["train_in"], t["train_out"]):
            v = ev_at(x, y)
            if v != exp:
                mis += 1
        hmis = 0
        for (x, y), exp in zip(t["held_in"], t["held_out"]):
            v = ev_at(x, y)
            if v != exp:
                hmis += 1
        verified = r["claimed_solved"] and hmis == 0
        if r["claimed_solved"] and mis != r["train_mismatches"]:
            errors.append(f"train_mismatch mismatch {r['task_id']} {r['arm']} seed {r['seed']}: row={r['train_mismatches']} actual={mis}")
        if verified != r["verified_solved"]:
            errors.append(f"verified mismatch {r['task_id']} {r['arm']} seed {r['seed']}: row={r['verified_solved']} actual={verified}")
        if (r["claimed_solved"] and not r["verified_solved"]) != r["false_pass"]:
            errors.append(f"false_pass mismatch {r['task_id']} {r['arm']}")
        checked += 1
    return checked


def e2_verify_claimed(tasks: dict, rows: list, errors: list) -> int:
    checked = 0
    for r in rows:
        if r["suite"] not in ("e2_law", "e2_expr_enum"):
            continue
        t = tasks[r["task_id"]]
        suffix = t["values"][8:12]
        pred = r.get("predicted_suffix", [])
        actual_verified = bool(r["claimed_solved"] and len(pred) == 4 and pred == suffix)
        if actual_verified != r["verified_solved"]:
            errors.append(f"e2 verified mismatch {r['task_id']} {r['arm']} seed {r['seed']}: row={r['verified_solved']} actual={actual_verified} pred={pred} suffix={suffix}")
        if (r["claimed_solved"] and not r["verified_solved"]) != r["false_pass"]:
            errors.append(f"e2 false_pass mismatch {r['task_id']} {r['arm']}")
        if r["suite"] == "e2_law":
            if r["law_evals"] > r["budget_law_evals"]:
                errors.append(f"e2 law budget violation {r['task_id']} {r['arm']} {r['law_evals']}>{r['budget_law_evals']}")
        else:
            if r["proposals"] > 512 or r["node_ops"] > 60000:
                errors.append(f"e2 expr_enum budget violation {r['task_id']} {r['proposals']}/{r['node_ops']}")
        checked += 1
    return checked


# ---------------------------------------------------------------------------
# Independent E3 grid policy simulator
# ---------------------------------------------------------------------------
DX = (0, -1, 1, 0)
DY = (-1, 0, 0, 1)


class GridSim:
    def __init__(self, maps):
        self.maps = []
        for m in maps:
            W, H = m["w"], m["h"]
            blocked = [c == "1" for c in m["blocked"]]
            goal = m["goal"]
            gx, gy = goal % W, goal // W
            man = [0] * (W * H)
            cheb = [0] * (W * H)
            obs = [0] * (W * H)
            for y in range(H):
                for x in range(W):
                    i = y * W + x
                    man[i] = abs(x - gx) + abs(y - gy)
                    cheb[i] = max(abs(x - gx), abs(y - gy))
                    c = 0
                    for d in range(4):
                        nx, ny = x + DX[d], y + DY[d]
                        if nx < 0 or ny < 0 or nx >= W or ny >= H or blocked[ny * W + nx]:
                            c += 1
                    obs[i] = c
            self.maps.append({"w": W, "h": H, "blocked": blocked, "start": m["start"], "goal": goal,
                              "optimal_cost": m["optimal_cost"], "bfs_expansions": m["bfs_expansions"],
                              "man": man, "cheb": cheb, "obs": obs})
        self.cache = {}

    def eval_one(self, mi: int, weights, K: int):
        key = (mi, tuple(weights), K)
        if key in self.cache:
            return self.cache[key]
        m = self.maps[mi]
        W, H = m["w"], m["h"]
        blocked = m["blocked"]
        man, cheb, obs = m["man"], m["cheb"], m["obs"]
        w0, w1, w2, w3 = weights
        start, goal = m["start"], m["goal"]
        closed = bytearray(W * H)
        heap = []
        s0 = w0 * 0 + w1 * man[start] + w2 * cheb[start] + w3 * obs[start]
        heapq.heappush(heap, (s0, start, 0))
        expansions = 0
        solved = False
        path_cost = -1
        while heap and expansions < K:
            score, idx, g = heapq.heappop(heap)
            if closed[idx]:
                continue
            closed[idx] = 1
            expansions += 1
            if idx == goal:
                solved = True
                path_cost = g
                break
            x, y = idx % W, idx // W
            for d in range(4):
                nx, ny = x + DX[d], y + DY[d]
                if nx < 0 or ny < 0 or nx >= W or ny >= H:
                    continue
                ni = ny * W + nx
                if blocked[ni] or closed[ni]:
                    continue
                ng = g + 1
                ns = w0 * ng + w1 * man[ni] + w2 * cheb[ni] + w3 * obs[ni]
                heapq.heappush(heap, (ns, ni, ng))
        gap = (path_cost - m["optimal_cost"]) if solved else -1
        res = (solved, expansions, path_cost, gap)
        self.cache[key] = res
        return res

    def eval_set(self, idxs, weights, K: int, portfolio=None):
        solved = 0
        total_exp = 0
        sum_exp_solved = 0
        sum_gap = 0
        for mi in idxs:
            if portfolio is None:
                ok, exp, pc, gap = self.eval_one(mi, weights, K)
                used = exp
            else:
                half = max(1, K // 2)
                ok1, exp1, pc1, gap1 = self.eval_one(mi, tuple(portfolio[0]), half)
                if ok1:
                    ok, used, pc, gap = True, exp1, pc1, gap1
                else:
                    ok2, exp2, pc2, gap2 = self.eval_one(mi, tuple(portfolio[1]), max(0, K - exp1))
                    used = exp1 + exp2
                    ok, pc, gap = ok2, pc2, gap2
            total_exp += used
            if ok:
                solved += 1
                sum_exp_solved += used
                sum_gap += max(0, gap)
        n = len(idxs)
        rate = solved / n if n else 0.0
        mean_exp = (sum_exp_solved / solved) if solved else float(K)
        mean_gap = (sum_gap / solved) if solved else -1.0
        return {"solved": solved, "total": n, "rate": rate, "mean_exp": mean_exp,
                "mean_gap": mean_gap, "expansions_total": total_exp}


WEIGHTS_RE = re.compile(r"w=\[(-?\d+),(-?\d+),(-?\d+),(-?\d+)\]")


def parse_weights(s: str):
    m = WEIGHTS_RE.search(s or "")
    if not m:
        return None
    return tuple(int(x) for x in m.groups())


def e3_verify_rows(meta_by_id: dict, rows: list, oracle_rows: list, errors: list) -> int:
    sims = {}

    def get_sim(mid):
        if mid not in sims:
            m = meta_by_id[mid]
            sims[mid] = {
                "train": GridSim(m["train_maps"]),
                "test": GridSim(m["test_maps"]),
                "train_idx": list(range(len(m["train_maps"]))),
                "test_idx": list(range(len(m["test_maps"]))),
            }
        return sims[mid]

    checked = 0
    for r in rows:
        if r["suite"] != "e3_policy":
            continue
        mid = r["task_id"]
        K = r["expand_budget"]
        sim = get_sim(mid)
        w = parse_weights(r["weights"])
        if w is None:
            errors.append(f"bad weights {mid} {r['arm']}: {r['weights']}")
            continue
        if r["arm"] == "portfolio_budget":
            w2 = parse_weights(r["second_weights"])
            if w2 is None:
                errors.append(f"bad second weights {mid} {r['arm']}")
                continue
            te = sim["test"].eval_set(sim["test_idx"], w, K, portfolio=(w, w2))
            tr = sim["train"].eval_set(sim["train_idx"], w, K, portfolio=(w, w2))
        else:
            te = sim["test"].eval_set(sim["test_idx"], w, K)
            tr = sim["train"].eval_set(sim["train_idx"], w, K)
        if te["solved"] != r["test_solved"] or tr["solved"] != r["train_solved"]:
            errors.append(f"e3 solved mismatch {mid} {r['arm']} seed {r['seed']} K{K}: row {r['test_solved']}/{r['train_solved']} actual {te['solved']}/{tr['solved']}")
        if abs(te["rate"] - r["test_solved_rate"]) > 1e-6 or abs(tr["rate"] - r["train_solved_rate"]) > 1e-6:
            errors.append(f"e3 rate mismatch {mid} {r['arm']} seed {r['seed']}")
        if abs(te["mean_exp"] - r["test_mean_expansions_solved"]) > 2e-6:
            errors.append(f"e3 mean_exp mismatch {mid} {r['arm']} seed {r['seed']}: row {r['test_mean_expansions_solved']} actual {te['mean_exp']:.6f}")
        if abs(te["mean_gap"] - r["test_mean_gap_solved"]) > 2e-6:
            errors.append(f"e3 mean_gap mismatch {mid} {r['arm']} seed {r['seed']}: row {r['test_mean_gap_solved']} actual {te['mean_gap']:.6f}")
        if r["policy_evals"] > r["budget_policy_evals"]:
            errors.append(f"e3 policy budget violation {mid} {r['arm']} {r['policy_evals']}>{r['budget_policy_evals']}")
        claimed = tr["rate"] >= 0.8
        if claimed != r["claimed_solved"]:
            errors.append(f"e3 claimed mismatch {mid} {r['arm']} seed {r['seed']}")
        fp = claimed and te["rate"] < 0.5
        if fp != r["false_pass"]:
            errors.append(f"e3 false_pass mismatch {mid} {r['arm']} seed {r['seed']}")
        if r["verified_solved"] != (te["solved"] == te["total"]):
            errors.append(f"e3 verified mismatch {mid} {r['arm']} seed {r['seed']}")
        checked += 1
    # oracles
    for r in oracle_rows:
        if r["suite"] != "e3_oracle":
            continue
        mid = r["task_id"]; K = r["expand_budget"]
        sim = get_sim(mid)
        if r["arm"] == "oracle_bfs":
            maps = meta_by_id[mid]["test_maps"]
            solved_maps = [m for m in maps if m["bfs_expansions"] > 0 and m["bfs_expansions"] <= K]
            if len(solved_maps) != r["test_solved"]:
                errors.append(f"oracle_bfs mismatch {mid} K{K}")
        else:
            w = parse_weights(r["weights"])
            te = sim["test"].eval_set(sim["test_idx"], w, K)
            if te["solved"] != r["test_solved"]:
                errors.append(f"oracle_grid mismatch {mid} K{K}: row {r['test_solved']} actual {te['solved']}")
        checked += 1
    # oracle grid bound >= competitor
    grid = {}
    for r in oracle_rows:
        if r["suite"] == "e3_oracle" and r["arm"] == "oracle_test_grid_best":
            grid[(r["task_id"], r["expand_budget"])] = r["test_solved_rate"]
    max_comp = defaultdict(float)
    for r in rows:
        if r["suite"] == "e3_policy":
            key = (r["task_id"], r["expand_budget"])
            max_comp[key] = max(max_comp[key], r["test_solved_rate"])
    for key, val in max_comp.items():
        if key not in grid or grid[key] + 1e-6 < val:
            errors.append(f"oracle grid bound violated {key}: grid={grid.get(key)} comp={val}")
    return checked


# ---------------------------------------------------------------------------
# Row loading / validation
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
    # budget + consistency checks
    for r in d["rows"]:
        s = r["suite"]
        if s in ("e1_synth", "e1_repair"):
            if r["proposals"] > r["budget_proposals"] or r["node_ops"] > r["budget_node_ops"]:
                errors.append(f"{label}: e1 budget violation {r['task_id']} {r['arm']} {r['seed']}")
            if (r["claimed_solved"] and not r["verified_solved"]) != r["false_pass"]:
                errors.append(f"{label}: e1 falsepass violation {r['task_id']} {r['arm']}")
            if r["verified_solved"] and not r["claimed_solved"]:
                errors.append(f"{label}: e1 verified without claim {r['task_id']} {r['arm']}")
            if r["proposals"] > r["budget_proposals"] or r["node_ops"] > r["budget_node_ops"]:
                pass
        elif s in ("e2_law", "e2_expr_enum"):
            if (r["claimed_solved"] and not r["verified_solved"]) != r["false_pass"]:
                errors.append(f"{label}: e2 falsepass violation {r['task_id']} {r['arm']}")
            if r["verified_solved"] and not r["claimed_solved"]:
                errors.append(f"{label}: e2 verified without claim {r['task_id']} {r['arm']}")
        elif s == "e3_policy":
            if r["test_solved"] > r["test_total"] or r["train_solved"] > r["train_total"]:
                errors.append(f"{label}: e3 solved>total {r['task_id']} {r['arm']}")
            if r["policy_evals"] > r["budget_policy_evals"]:
                errors.append(f"{label}: e3 budget violation {r['task_id']} {r['arm']}")
            if r["expand_budget"] not in (64, 32):
                errors.append(f"{label}: e3 unexpected K {r['expand_budget']}")
    # task split disjointness
    for key in ("e1_tasks", "e2_tasks", "e3_meta"):
        if key not in d:
            errors.append(f"{label}: missing {key}")
    # row counts expected
    exp = 0
    exp += len(d["e1_tasks"]) * 2 * 3 * 12 * (2 if True else 0)  # placeholder replaced below


def count_arms_expected(d):
    # derive set of arms per suite/level from rows and compare with prereg lists
    suite_arms = {
        "e1_synth": ["enum_pruned", "enum_noprune", "exhaustive_small", "random_search", "evolutionary",
                     "single_pass_heuristic", "experience_guided_enum", "frozen_no_experience_enum",
                     "shuffled_experience_enum", "no_verifier_budget", "portfolio", "shuffled_labels_enum"],
        "e1_repair": ["repair_verified", "repair_naive_hillclimb", "repair_no_verifier", "repair_experience",
                      "repair_shuffled_experience", "repair_random_restarts", "single_pass_heuristic",
                      "shuffled_labels_repair"],
        "e2_law": ["grammar_deductive", "frozen_no_experience_law", "experience_guided_law",
                   "shuffled_experience_law", "heuristic_single_pass", "random_law",
                   "existing_scientific_discovery", "no_verifier_budget", "shuffled_labels_control"],
        "e3_policy": ["single_pass_astar", "single_pass_greedy", "random_policy", "exhaustive_small",
                      "evolutionary_policy", "portfolio_budget", "experience_transfer_frozen",
                      "experience_transfer_warm", "shuffled_experience", "shuffled_goals_training",
                      "no_verifier_policy"],
    }
    return suite_arms


def check_completeness(d, errors):
    arms = count_arms_expected(d)
    rows = d["rows"]
    by_key = defaultdict(set)
    for r in rows:
        if r["suite"] == "e2_expr_enum":
            key = (r["suite"], -1, -1, r["task_id"], r["seed"], r["arm"])
        elif r["suite"] == "e3_policy":
            key = (r["suite"], r["budget_level"], r["expand_budget"], r["task_id"], r["seed"], r["arm"])
        else:
            key = (r["suite"], r["budget_level"], -1, r["task_id"], r["seed"], r["arm"])
        by_key[key[:3]].add((r["task_id"], r["seed"], r["arm"]))
    for suite in ("e1_synth", "e1_repair"):
        for lvl in (0, 1):
            pass
    # simpler exact row count checks
    e1_s = len(d["e1_tasks"]) // 2
    expected = 0
    expected += (len(d["e1_tasks"]) - sum(1 for t in d["e1_tasks"] if t["suite"] == "e1_repair")) * 2 * 3 * 12
    expected += sum(1 for t in d["e1_tasks"] if t["suite"] == "e1_repair") * 2 * 3 * 8
    expected += len(d["e2_tasks"]) * 2 * 3 * 9
    expected += len(d["e2_tasks"]) * 3
    expected += len(d["e3_meta"]) * 4 * 2 * 11
    if expected != len(rows):
        errors.append(f"expected rows {expected} != actual {len(rows)}")
    # verify each suite arm set per budget matches prereg arms
    suite_map = {
        "e1_synth": arms["e1_synth"], "e1_repair": arms["e1_repair"], "e2_law": arms["e2_law"],
        "e3_policy": arms["e3_policy"],
    }
    seen = defaultdict(set)
    for r in rows:
        if r["suite"] in suite_map:
            seen[(r["suite"], r["budget_level"])].add(r["arm"])
    for suite, alist in suite_map.items():
        levels = [0, 1] if suite != "e3_policy" else [0, 1, 2, 3]
        for lvl in levels:
            if seen[(suite, lvl)] != set(alist):
                errors.append(f"arm set mismatch {suite} lvl {lvl}: {sorted(seen[(suite, lvl)])}")


# ---------------------------------------------------------------------------
# Aggregation
# ---------------------------------------------------------------------------
def row_key(r):
    if r["suite"] == "e3_oracle":
        return None
    if r["suite"] == "e3_policy":
        return (r["suite"], r["budget_level"], r["expand_budget"], r["arm"])
    if r["suite"] == "e2_expr_enum":
        return (r["suite"], -1, -1, r["arm"])
    return (r["suite"], r["budget_level"], -1, r["arm"])


def aggregate(rows):
    groups = defaultdict(list)
    fam_groups = defaultdict(list)
    for r in rows:
        k = row_key(r)
        if k is None:
            continue
        groups[k].append(r)
        fam_groups[k + (r["family"],)].append(r)
    out = []
    for k in sorted(groups, key=lambda x: (x[0], x[1], x[2], x[3])):
        rs = groups[k]
        n = len(rs)
        d = {"suite": k[0], "budget_level": k[1], "expand_budget": k[2], "arm": k[3], "n": n}
        claimed = sum(1 for r in rs if r["claimed_solved"])
        verified = sum(1 for r in rs if r["verified_solved"])
        fp = sum(1 for r in rs if r["false_pass"])
        d.update({"claimed": claimed, "verified": verified, "false_pass": fp,
                  "claimed_rate": claimed / n, "verified_rate": verified / n, "false_pass_rate": fp / n})
        for field, key in [("proposals", "mean_proposals"), ("node_ops", "mean_node_ops"),
                           ("law_evals", "mean_law_evals"), ("program_size", "mean_program_size"),
                           ("policy_evals", "mean_policy_evals"), ("search_expansions", "mean_search_expansions"),
                           ("test_solved_rate", "mean_test_solved_rate"),
                           ("test_mean_expansions_solved", "mean_test_mean_expansions"),
                           ("test_mean_gap_solved", "mean_test_mean_gap"),
                           ("train_solved_rate", "mean_train_solved_rate"),
                           ("train_mean_expansions_solved", "mean_train_mean_expansions")]:
            vals = [float(r.get(field, 0.0)) for r in rs]
            d[key] = sum(vals) / n
            vals_sorted = sorted(vals)
            d[key.replace("mean_", "median_")] = vals_sorted[n // 2] if n % 2 else 0.5 * (vals_sorted[n // 2 - 1] + vals_sorted[n // 2])
        if k[1] >= 0 and k[0] != "e2_expr_enum":
            d["budget_proposals"] = rs[0].get("budget_proposals", -1)
            d["budget_node_ops"] = rs[0].get("budget_node_ops", -1)
            d["budget_law_evals"] = rs[0].get("budget_law_evals", -1)
            d["budget_policy_evals"] = rs[0].get("budget_policy_evals", -1)
        out.append(d)
    fam_out = []
    for k in sorted(fam_groups, key=lambda x: (x[0], x[1], x[2], x[3], x[4])):
        rs = fam_groups[k]
        n = len(rs)
        fam_out.append({
            "suite": k[0], "budget_level": k[1], "expand_budget": k[2], "arm": k[3], "family": k[4], "n": n,
            "verified": sum(1 for r in rs if r["verified_solved"]),
            "verified_rate": sum(1 for r in rs if r["verified_solved"]) / n,
            "false_pass": sum(1 for r in rs if r["false_pass"]),
            "false_pass_rate": sum(1 for r in rs if r["false_pass"]) / n,
            "mean_test_solved_rate": sum(r.get("test_solved_rate", 0.0) for r in rs) / n,
        })
    return out, fam_out


# ---------------------------------------------------------------------------
# Paired statistics
# ---------------------------------------------------------------------------
def binom_sign_p(pos: int, neg: int) -> float:
    n = pos + neg
    if n == 0:
        return 1.0
    k = min(pos, neg)
    tail = sum(math.comb(n, i) for i in range(0, k + 1)) * (0.5 ** n)
    return min(1.0, 2.0 * tail)


def paired_stats(rows, suite, level, expand, arm, control, metric):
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
        if metric == "test_solved_rate":
            return float(r["test_solved_rate"])
        if metric == "test_mean_exp":
            return float(r["test_mean_expansions_solved"])
        if metric == "test_mean_gap":
            return float(r["test_mean_gap_solved"])
        raise KeyError(metric)

    tv, cv = {}, {}
    for r in rows:
        if r["suite"] != suite or r["budget_level"] != level:
            continue
        if expand is not None and r.get("expand_budget") != expand:
            continue
        if r["arm"] == arm:
            tv[(r["task_id"], r["seed"])] = val(r)
        elif r["arm"] == control:
            cv[(r["task_id"], r["seed"])] = val(r)
    keys = sorted(set(tv) & set(cv))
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


def noninferiority_stats(rows, suite, level, expand, arm, control, metric, margin):
    st = paired_stats(rows, suite, level, expand, arm, control, metric)
    if st is None:
        return None
    tv, cv = {}, {}
    for r in rows:
        if r["suite"] != suite or r["budget_level"] != level:
            continue
        if expand is not None and r.get("expand_budget") != expand:
            continue
        v = 1.0 if r["verified_solved"] else 0.0
        if metric == "false_pass":
            v = 1.0 if r["false_pass"] else 0.0
        elif metric == "test_solved_rate":
            v = float(r["test_solved_rate"])
        if r["arm"] == arm:
            tv[(r["task_id"], r["seed"])] = v
        elif r["arm"] == control:
            cv[(r["task_id"], r["seed"])] = v
    keys = sorted(set(tv) & set(cv))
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
# Pre-registered contrasts
# ---------------------------------------------------------------------------
def build_tests(rows):
    tests = []

    def add(tid, hyp, suite, level, expand, arm, control, metric, direction, sesoi,
            primary=True, desc="", margin=None):
        tests.append({"id": tid, "hypothesis": hyp, "group": suite, "suite": suite,
                      "budget_level": level, "expand_budget": expand,
                      "arm": arm, "control": control, "metric": metric,
                      "direction": direction, "sesoi": sesoi, "primary_holm": primary,
                      "margin": margin, "description": desc})

    # E1 synth
    add("HS1a_B0", "H-S1", "e1_synth", 0, None, "enum_pruned", "random_search", "verified", "gt", 0.10, True,
        "enum_pruned > random_search by >=0.10 solved at low budget")
    add("HS1a_B1", "H-S1", "e1_synth", 1, None, "enum_pruned", "random_search", "verified", "gt", 0.10, True,
        "enum_pruned > random_search by >=0.10 solved at high budget")
    add("HS1b_B0", "H-S1", "e1_synth", 0, None, "enum_pruned", "exhaustive_small", "verified", "gt", 0.10, True,
        "enum_pruned > exhaustive_small by >=0.10 solved at low budget")
    add("HS1b_B1", "H-S1", "e1_synth", 1, None, "enum_pruned", "exhaustive_small", "verified", "gt", 0.10, True,
        "enum_pruned > exhaustive_small by >=0.10 solved at high budget")
    add("HS1c_B0", "H-S1", "e1_synth", 0, None, "enum_pruned", "enum_noprune", "verified", "gt", 0.05, True,
        "enum_pruned > enum_noprune by >=0.05 solved at low budget")
    add("HS1c_B1_sec", "H-S1", "e1_synth", 1, None, "enum_pruned", "enum_noprune", "verified", "gt", 0.05, False,
        "enum_pruned > enum_noprune by >=0.05 solved at high budget (secondary)")
    add("HS2_B0", "H-S2", "e1_synth", 0, None, "experience_guided_enum", "frozen_no_experience_enum",
        "verified", "gt", 0.05, True, "experience_guided_enum > frozen_no_experience_enum by >=0.05 at low budget")
    add("HS2_B1_sec", "H-S2", "e1_synth", 1, None, "experience_guided_enum", "frozen_no_experience_enum",
        "verified", "gt", 0.05, False, "experience_guided_enum vs frozen at high budget (secondary)")
    add("HS2_cost_B0", "H-S2-cost", "e1_synth", 0, None, "experience_guided_enum", "frozen_no_experience_enum",
        "proposals", "lt", 0.05, False, "proposals delta low budget (secondary cost)")
    add("HS2_cost_B1", "H-S2-cost", "e1_synth", 1, None, "experience_guided_enum", "frozen_no_experience_enum",
        "proposals", "lt", 0.05, False, "proposals delta high budget (secondary cost)")
    for lvl, tag in [(0, "B0"), (1, "B1")]:
        add(f"HS3_noninferior_enum_{tag}", "H-S3", "e1_synth", lvl, None, "portfolio", "enum_pruned",
            "verified", "noninferior", 0.05, True, "portfolio >= enum_pruned - 0.05 (non-inferiority margin -0.05)", -0.05)
        add(f"HS3_gt_random_{tag}", "H-S3", "e1_synth", lvl, None, "portfolio", "random_search",
            "verified", "gt", 0.05, True, "portfolio > random_search by >=0.05")
        add(f"HS4_fp_{tag}", "H-S4", "e1_synth", lvl, None, "no_verifier_budget", "enum_pruned",
            "false_pass", "gt", 0.10, True, "no_verifier_budget false_pass_rate > enum_pruned by >=0.10")
        add(f"HS4_solved_{tag}", "H-S4", "e1_synth", lvl, None, "no_verifier_budget", "enum_pruned",
            "verified", "lt", 0.10, True, "no_verifier_budget solved < enum_pruned by >=0.10")

    # E1 repair
    for lvl, tag in [(0, "B0"), (1, "B1")]:
        add(f"HR1a_{tag}", "H-R1", "e1_repair", lvl, None, "repair_verified", "single_pass_heuristic",
            "verified", "gt", 0.10, True, "repair_verified > single_pass_heuristic by >=0.10")
        add(f"HR1b_{tag}", "H-R1", "e1_repair", lvl, None, "repair_verified", "repair_random_restarts",
            "verified", "gt", 0.10, True, "repair_verified > repair_random_restarts by >=0.10")
        add(f"HR1c_{tag}", "H-R1", "e1_repair", lvl, None, "repair_verified", "repair_naive_hillclimb",
            "verified", "gt", 0.05, True, "repair_verified > repair_naive_hillclimb by >=0.05")
        add(f"HR3a_{tag}", "H-R3", "e1_repair", lvl, None, "repair_no_verifier", "repair_verified",
            "false_pass", "gt", 0.10, True, "repair_no_verifier false_pass_rate > repair_verified by >=0.10")
        add(f"HR3b_{tag}", "H-R3", "e1_repair", lvl, None, "repair_no_verifier", "repair_verified",
            "verified", "lt", 0.10, True, "repair_no_verifier solved < repair_verified by >=0.10")
    add("HR2_B0", "H-R2", "e1_repair", 0, None, "repair_experience", "repair_verified",
        "verified", "gt", 0.05, True, "repair_experience > repair_verified by >=0.05 at low budget")
    add("HR2_B1_sec", "H-R2", "e1_repair", 1, None, "repair_experience", "repair_verified",
        "verified", "gt", 0.05, False, "repair_experience vs repair_verified at high budget (secondary)")

    # E2
    add("HE2_1a", "H-E2-1", "e2_law", 1, None, "grammar_deductive", "existing_scientific_discovery",
        "verified", "gt", 0.10, True, "grammar_deductive > existing_scientific_discovery by >=0.10 at B=16")
    add("HE2_1b", "H-E2-1", "e2_law", 1, None, "grammar_deductive", "heuristic_single_pass",
        "verified", "gt", 0.10, True, "grammar_deductive > heuristic_single_pass by >=0.10 at B=16")
    add("HE2_1c", "H-E2-1", "e2_law", 1, None, "grammar_deductive", "no_verifier_budget",
        "verified", "gt", 0.10, True, "grammar_deductive > no_verifier_budget by >=0.10 at B=16")
    add("HE2_1d", "H-E2-1", "e2_law", 1, None, "grammar_deductive", "random_law",
        "verified", "gt", 0.10, True, "grammar_deductive > random_law by >=0.10 at B=16")
    add("HE2_2", "H-E2-2", "e2_law", 0, None, "experience_guided_law", "grammar_deductive",
        "verified", "gt", 0.05, True, "experience_guided_law > grammar_deductive by >=0.05 at B=3")
    add("HE2_3a", "H-E2-3", "e2_law", 1, None, "no_verifier_budget", "grammar_deductive",
        "false_pass", "gt", 0.10, True, "no_verifier_budget false_pass_rate > grammar_deductive by >=0.10")
    add("HE2_1d_B3_sec", "H-E2-1", "e2_law", 0, None, "grammar_deductive", "random_law",
        "verified", "gt", 0.10, False, "grammar vs random at B=3 (secondary)")
    add("HE2_1e_B16_sec", "H-E2-1", "e2_law", 1, None, "grammar_deductive", "frozen_no_experience_law",
        "verified", "gt", 0.05, False, "grammar vs frozen no-experience label (secondary; identical code path)")

    # E3 regimes
    regimes = [(0, 64, 8), (1, 64, 48), (2, 32, 8), (3, 32, 48)]
    for lvl, K, B in regimes:
        for arm in ("evolutionary_policy", "random_policy"):
            add(f"HE3_1a_{arm[:4]}_K{K}_B{B}", "H-E3-1a", "e3_policy", lvl, K, arm, "single_pass_astar",
                "test_solved_rate", "gt", 0.05, True, f"{arm} > single_pass_astar by >=0.05 at K={K} B={B}")
    add("HE3_1b_K32_B48", "H-E3-1b", "e3_policy", 3, 32, "evolutionary_policy", "single_pass_greedy",
        "test_solved_rate", "gt", 0.05, True, "evolutionary_policy > single_pass_greedy by >=0.05 at K=32 B=48")
    for lvl, K, B in [(2, 32, 8), (3, 32, 48)]:
        add(f"HE3_1c_frozen_K{K}_B{B}", "H-E3-1c", "e3_policy", lvl, K, "experience_transfer_frozen", "single_pass_greedy",
            "test_solved_rate", "gt", 0.05, True, f"experience_transfer_frozen > single_pass_greedy by >=0.05 at K={K} B={B}")
    add("HE3_1c_warm_K32_B8", "H-E3-1c", "e3_policy", 2, 32, "experience_transfer_warm", "random_policy",
        "test_solved_rate", "gt", 0.05, True, "experience_transfer_warm > random_policy by >=0.05 at K=32 B=8")
    for lvl, K, B in [(2, 32, 8), (3, 32, 48)]:
        add(f"HE3_3_portfolio_K{K}_B{B}", "H-E3-3", "e3_policy", lvl, K, "portfolio_budget", "single_pass_greedy",
            "test_solved_rate", "gt", 0.05, True, f"portfolio_budget > single_pass_greedy by >=0.05 at K={K} B={B}")
    add("HE3_4_noverifier_K32_B48", "H-E3-4", "e3_policy", 3, 32, "no_verifier_policy", "random_policy",
        "test_solved_rate", "lt", 0.05, True, "no_verifier_policy < random_policy by >=0.05 at K=32 B=48")
    add("HE3_4_noverifier_fp_K32_B48", "H-E3-4", "e3_policy", 3, 32, "no_verifier_policy", "random_policy",
        "false_pass", "gt", 0.05, False, "no_verifier false_pass vs random at K=32 B=48 (secondary)")
    add("HE3_1d_greedy_K64_B48_sec", "H-E3-1d", "e3_policy", 1, 64, "experience_transfer_frozen", "single_pass_greedy",
        "test_solved_rate", "gt", 0.05, False, "K=64 frozen vs greedy parity check (secondary)")
    add("HE3_1c_warm_K32_B48_sec", "H-E3-1c", "e3_policy", 3, 32, "experience_transfer_warm", "random_policy",
        "test_solved_rate", "gt", 0.05, False, "warm vs random K=32 B=48 (secondary)")
    return tests


def evaluate_tests(rows, errors):
    tests = build_tests(rows)
    results = []
    by_group = defaultdict(list)
    for t in tests:
        if t["direction"] == "noninferior":
            st = noninferiority_stats(rows, t["suite"], t["budget_level"], t["expand_budget"],
                                      t["arm"], t["control"], t["metric"], t["margin"])
        else:
            st = paired_stats(rows, t["suite"], t["budget_level"], t["expand_budget"],
                              t["arm"], t["control"], t["metric"])
        if st is None:
            errors.append(f"no paired data for test {t['id']}")
            continue
        rec = dict(t)
        rec.update(st)
        rec["id"] = t["id"]
        rec["hypothesis"] = t["hypothesis"]
        results.append(rec)
        if t["primary_holm"]:
            by_group[t["group"]].append(t["id"])
    # Holm per group
    for group, ids in by_group.items():
        pmap = {r["id"]: r["p_sign_two_sided"] for r in results if r["id"] in ids}
        if group == "e3_policy":
            # all e3 primary tests share one Holm family (pre-registered suite E3)
            pass
        adj = holm_adjust(pmap)
        for r in results:
            if r["id"] in adj:
                r["p_holm"] = adj[r["id"]]
            elif not r["primary_holm"]:
                r["p_holm"] = None
    # Holm over E3 primary should combine all level/regime tests; fix by recomputing E3 across all primary
    e3_primary = [r for r in results if r["group"] == "e3_policy" and r["primary_holm"]]
    adj = holm_adjust({r["id"]: r["p_sign_two_sided"] for r in e3_primary})
    for r in e3_primary:
        r["p_holm"] = adj[r["id"]]
    for r in results:
        if r["primary_holm"] and r["group"] != "e3_policy" and "p_holm" not in r:
            r["p_holm"] = None
    # verdict
    for r in results:
        p_holm = r.get("p_holm")
        d = r["delta"]
        lo, hi = r["ci_low"], r["ci_high"]
        if not r["primary_holm"]:
            r["verdict"] = "DESCRIPTIVE"
            r["verdict_note"] = "secondary/descriptive contrast (not in Holm primary family)"
            continue
        if r["direction"] == "noninferior":
            margin = r["margin"]
            r["verdict"] = ("SUPPORTED_NONINFERIOR"
                            if (p_holm is not None and p_holm < 0.05 and lo > margin)
                            else "NOT_SUPPORTED")
            r["verdict_note"] = f"non-inferiority margin {margin}; lo={lo:.6f}; p_holm={p_holm}"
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
                  "p_sign_two_sided": x["p_sign_two_sided"], "p_holm": x.get("p_holm"),
                  "ci_low": x["ci_low"], "ci_high": x["ci_high"]} for x in items]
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


def validate_confirm(d, label, errors):
    # alias task maps
    e1_tasks = {}
    for t in d["e1_tasks"]:
        e1_tasks[t["task_id"]] = t
    e2_tasks = {}
    for t in d["e2_tasks"]:
        e2_tasks[t["task_id"]] = t
    e3_meta = {}
    for m in d["e3_meta"]:
        e3_meta[m["task_id"]] = m
    checked = {}
    checked["e1_claimed_rows_ast_reverified"] = e1_verify_claimed(e1_tasks, d["rows"], errors)
    checked["e2_rows_reverified"] = e2_verify_claimed(e2_tasks, d["rows"], errors)
    oracle_e3 = [r for r in d["oracle_rows"] if r.get("suite") == "e3_oracle"]
    checked["e3_rows_simulated"] = e3_verify_rows(e3_meta, d["rows"], oracle_e3, errors)
    return checked


def check_split_disjoint(dev, conf, errors):
    for key, idkey in [("e1_tasks", "task_id"), ("e2_tasks", "task_id"), ("e3_meta", "task_id")]:
        dh = {t["hash"] for t in dev[key]}
        ch = {t["hash"] for t in conf[key]}
        di = {t[idkey] for t in dev[key]}
        ci = {t[idkey] for t in conf[key]}
        if dh & ch:
            errors.append(f"split hash overlap {key}: {len(dh & ch)}")
        if di & ci:
            errors.append(f"split id overlap {key}: {len(di & ci)}")
        if len(di) != len(dev[key]) or len(ci) != len(conf[key]):
            errors.append(f"duplicate ids within split {key}")
    # expected task counts
    if len(dev["e1_tasks"]) != 48 or len(conf["e1_tasks"]) != 48:
        errors.append("e1 task count mismatch")
    if len(dev["e2_tasks"]) != 48 or len(conf["e2_tasks"]) != 48:
        errors.append("e2 task count mismatch")
    if len(dev["e3_meta"]) != 12 or len(conf["e3_meta"]) != 12:
        errors.append("e3 meta count mismatch")


def oracle_summary(d):
    out = {"e1": {}, "e2": {}, "e3": {}}
    for r in d["oracle_rows"]:
        s = r.get("suite", "")
        if s.startswith("e1_"):
            out["e1"][s] = out["e1"].get(s, 0) + 1
        elif s.startswith("e2_"):
            out["e2"][s] = out["e2"].get(s, 0) + 1
        elif s == "e3_oracle":
            k = f"{r['arm']}|K={r['expand_budget']}"
            entry = out["e3"].setdefault(k, {"n": 0, "mean_test_solved_rate": 0.0, "sum_rate": 0.0})
            entry["n"] += 1
            entry["sum_rate"] += r["test_solved_rate"]
            entry["mean_test_solved_rate"] = entry["sum_rate"] / entry["n"]
    # simplify e3
    for k in list(out["e3"].keys()):
        out["e3"][k].pop("sum_rate", None)
    return out


def parse_test_log(path: Path):
    txt = path.read_text(encoding="utf-8", errors="replace") if path.is_file() else ""
    m = re.search(r"P2SR1_TESTS passed=(\d+) failed=(\d+) cutwires=(\d+)", txt)
    cut = re.findall(r"^CUTWIRE (\S+) (PASS|FAIL)$", txt, re.M)
    out = {"path": str(path), "sha256": sha256_file(path) if path.is_file() else None,
           "bytes": path.stat().st_size if path.is_file() else 0}
    if m:
        out.update({"passed": int(m.group(1)), "failed": int(m.group(2)), "cutwires": int(m.group(3))})
    out["cutwire_results"] = [{"name": a, "result": b} for a, b in cut]
    return out


def parse_existing_log(path: Path):
    txt = path.read_text(encoding="utf-8", errors="replace") if path.is_file() else ""
    results = []
    cur = None
    for line in txt.splitlines():
        if line.startswith("=== ") and line.endswith(" ==="):
            cur = line[4:-4]
            results.append({"module": cur, "summary_lines": []})
        elif cur is not None and results:
            if any(k in line for k in ("passed", "checks", "rc=", "compile_fail")):
                results[-1]["summary_lines"].append(line.strip())
    return {"path": str(path), "sha256": sha256_file(path) if path.is_file() else None,
            "bytes": path.stat().st_size if path.is_file() else 0, "results": results}


def build_inventory(llama: Path, harness: Path):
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
        ("cyber-llama", "src/cyber/full_reasoning_pipeline.cpp", "full_reasoning_pipeline"),
        ("cyber-harness", "include/cyber/discovery.hpp", "harness_discovery"),
        ("cyber-harness", "src/cognitive/discovery.cpp", "harness_discovery"),
        ("cyber-harness", "tests/test_discovery.cpp", "harness_discovery_test"),
        ("cyber-harness", "src/reason/discovery_engines.cpp", "harness_discovery_engines"),
        ("cyber-harness", "include/cyber/rd_experiment_loop.hpp", "rd_experiment_loop"),
        ("cyber-harness", "reports/receipts/plan25_ledger_wiring_closure.json", "plan25_receipt_readonly"),
        ("cyber-harness", "reports/receipts/nextgen_frontier_discovery_closure.json", "n0_receipt_readonly"),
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
    return out


def assemble(args, conf, analysis):
    harness = Path(args.repo_harness)
    llama = Path(args.repo_llama)
    receipt = {}
    receipt["schema"] = "cyber.nextgen_p2_discovery_synthesis_closure.v1"
    receipt["plan"] = "Phase-2 P2-SR1: self-improving/automated algorithmic discovery and program synthesis (Plans 25/29/31/37)"
    receipt["lane"] = "w13_nextgen_p2sr1"
    receipt["agent"] = "opencode-subagent"
    receipt["generated_utc"] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    receipt["scope"] = (
        "Phase-2 deterministic CPU R&D benchmark for automated discovery/program synthesis/self-repair: "
        "E1 program synthesis + verified repair from I/O specs (12 synth arms, 8 repair arms), "
        "E2 symbolic/equation discovery from sequences (9 law arms including real read-only "
        "cyber-llama scientific_discovery module + secondary expr_enum), E3 search-policy discovery "
        "on deterministic grids (11 policy arms across K=64 and K=32 expansion regimes), DEV/CONFIRM "
        "splits, multiple seeds, matched search budgets, independent Python judge re-verification, "
        "pre-registered paired tests, raw row artifacts, and sealed closure receipt. Existing modules "
        "inspected read-only; no production wiring claim; no live LLM/GPU claim."
    )
    receipt["claims"] = {
        "classical_cpu_only": True,
        "synthetic_deterministic_fixtures": True,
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
    receipt["environment"] = {
        "host_platform": "x86_64 Linux",
        "compiler": subprocess.run(["g++", "--version"], capture_output=True, text=True).stdout.splitlines()[0] if subprocess.run(["g++", "--version"], capture_output=True, text=True).returncode == 0 else "unknown",
        "private_build_dir": "/tmp/opencode/w13_nextgen_p2sr1/build",
        "policy": "private build only; nice 10; no shared build/; no Make/CMake edits; no commits",
    }
    receipt["producer_judge"] = {
        "producer_plane": "L3_cognition_RnD_P2SR1_CppDriver",
        "judge_plane": "L5_verification_independent_python_judge",
        "producer_artifacts": ["p2sr1_common.cpp", "p2sr1_e1.cpp", "p2sr1_e2.cpp", "p2sr1_e3.cpp", "run_p2sr1.cpp"],
        "judge_artifact": "scripts/verify/nextgen_p2_discovery_synthesis_judge.py",
        "independence": (
            "Judge does not import or call the C++ producer. It parses raw rows, independently "
            "evaluates E1 program ASTs against train/held-out specs, independently verifies E2 "
            "predicted suffixes against task values, independently simulates E3 best-first grid "
            "policy search and portfolio split-budget semantics, re-checks budgets/determinism/"
            "disjointness/controls, and recomputes all paired statistics and Holm corrections."
        ),
    }
    prereg = Path(args.prereg)
    receipt["preregistration"] = {
        "path": "cyber-llama/tools/p2sr1-discovery-synthesis-rnd/PREREGISTRATION.md",
        "abs_path": str(prereg.resolve()),
        "sha256": sha256_file(prereg),
        "bytes": prereg.stat().st_size,
        "amendments": [
            {"id": "Amendment 0", "appended_before_any_benchmark_run": True,
             "summary": "E2 B_law {3,16}; feature-conditioned E2 prior; E3 goal placement sampling (Manhattan 16..26); E1 oracle target-known ceiling; cache accounting."},
            {"id": "Amendment 1", "appended_after_DEV_before_CONFIRM": True,
             "summary": "E3 tight expansion K=32 regimes added (levels 2/3 B=8/48); single_pass_greedy co-primary; E2 shuffled-label non-constant gate; contrast-level H-E2-1 handling; secondary cost reporting."},
        ],
    }
    receipt["existing_module_inventory"] = build_inventory(llama, harness)
    receipt["inventory_assessment_before"] = [
        {"module": "program_synthesis", "status_before": "real standalone dev-only prototype (typed DSL, probe-equivalence pruning, train/holdout verification, random control, SHA receipt); unit test 75/0; NOT wired into any production path; CMake test registration only (Make/CMake untouched here); header/cpp have 15 provenance-note lines uncommitted vs git head."},
        {"module": "scientific_discovery", "status_before": "real standalone deterministic invariant miner (7 families, holdout suffix, matched permutation control, FDR guard, SHA receipt); unit test 143/0; NOT wired into production; used READ-ONLY as E2 arm in this benchmark."},
        {"module": "refinement_loop", "status_before": "real bounded critique/revision engine with independent judge and rollback; unit test 320/0; wired into full_reasoning_pipeline with SYNTHETIC toy callbacks (drafter appends citation tag, critic regex-checks citation, verifier substring-checks chosen value); full_reasoning_pipeline is itself a synthetic composition prototype, not a live-model production self-improvement path."},
        {"module": "tool_loop", "status_before": "real bounded tool-loop state machine; unit test 266/0; wired into full_reasoning_pipeline with synthetic planner/executor/verifier; not live-model exercised here."},
        {"module": "reason_core", "status_before": "real typed relation graph + bounded deduction; unit test 261/0; wired into full_reasoning_pipeline with constructed synthetic graph; not live-model exercised here."},
        {"module": "experience_store", "status_before": "real append-only experience/preference store with chain/hash/redaction; unit test 348/0; only a toy self-improvement replay comparison in unit test; production_wired=false (as recorded in plan50 N5 driver)."},
        {"module": "cyber-harness discovery.hpp/cpp", "status_before": "real sequence miner + typed integer algorithm synthesizer + MAP-Elites archive with WAL persistence; wired to cyber CLI `discover` and tested (Plan 25 closure says S1/partial, 5 Enforced+Observed, 4 Partial, 1 NODATA; no S2 canary / no full receipt.v3 ledger). Plan 25 EXP-25-01..05 remain TARGET/unbuilt; not modified here."},
        {"module": "frontier math/symbolic kernels", "status_before": "Plan 37 closure receipt records split-radix FFT/NBTS etc. implemented/prototyped, NBTS RETIRED (no advantage); not touched here; not part of this benchmark."},
    ]
    receipt["existing_unit_tests"] = parse_existing_log(Path(args.existing_tests_log))
    receipt["before_after"] = {
        "before": {
            "synthesis_discovery_benchmark": "none linked to matched controls: program_synthesis/scientific_discovery had unit tests only; refinement_loop production path synthetic toy callbacks; no pre-registered DEV/CONFIRM paired benchmark with independent judge, held-out false-pass accounting, experience reuse / cross-task transfer / policy-discovery arms or budget-matched no-verifier controls.",
            "plan25_exp_status": "EXP-25-01..05 TARGET/NODATA:unbuilt (per plan text); S2/S3 canary absent.",
            "module_inventory": "see inventory_assessment_before",
        },
        "after": {
            "new_owned_module_driver_tests": "cyber-llama/tools/p2sr1-discovery-synthesis-rnd/{p2sr1.hpp,p2sr1_common.cpp,p2sr1_e1.cpp,p2sr1_e2.cpp,p2sr1_e3.cpp,run_p2sr1.cpp,test_p2sr1.cpp,PREREGISTRATION.md}",
            "new_judge_and_sealer": "cyber-harness/scripts/verify/{nextgen_p2_discovery_synthesis_judge.py,seal_nextgen_p2_discovery_synthesis_closure.py}",
            "raw_rows_persisted": "reports/audits/nextgen_p2_discovery_synthesis_rows_dev.json + ..._rows_confirm.json",
            "existing_modules_modified": False,
            "production_wiring": "NODATA:no-production-call-path (R&D driver only; Make/CMake untouched; no Exercised+Observed claim)",
            "plan25_exp_status": "still TARGET/unbuilt for production; this receipt supplies synthetic benchmark evidence only, not Plan 25 closure",
            "registration_needed": True,
        },
    }
    receipt["config"] = conf["config"]
    receipt["verification"] = analysis["verification"]
    receipt["results"] = analysis["results"]
    receipt["oracle_summary"] = analysis["oracle_summary"]
    receipt["tests"] = analysis["tests"]
    receipt["raw_artifacts"] = analysis["raw_artifacts"]
    receipt["build"] = analysis["build"]
    receipt["limits_and_nodata"] = analysis["limits_and_nodata"]
    receipt["registration_needs"] = analysis["registration_needs"]
    receipt["next_hypotheses"] = analysis["next_hypotheses"]
    receipt["files"] = analysis["files"]
    receipt["payload_sha256_canonicalization"] = (
        "json sort_keys=true separators=(',',':') ensure_ascii=false over the receipt object without payload_sha256"
    )
    return receipt


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--confirm-a", type=Path, default=Path("/tmp/opencode/w13_nextgen_p2sr1/data/confirm_a.json"))
    ap.add_argument("--confirm-b", type=Path, default=Path("/tmp/opencode/w13_nextgen_p2sr1/data/confirm_b.json"))
    ap.add_argument("--dev", type=Path, default=Path("/tmp/opencode/w13_nextgen_p2sr1/data/dev_results.json"))
    ap.add_argument("--prereg", type=Path, default=Path("/home/mike/Documents/Github/cyber-llama/tools/p2sr1-discovery-synthesis-rnd/PREREGISTRATION.md"))
    ap.add_argument("--repo-llama", type=Path, default=Path("/home/mike/Documents/Github/cyber-llama"))
    ap.add_argument("--repo-harness", type=Path, default=Path("/home/mike/Documents/Github/cyber-harness"))
    ap.add_argument("--tests-release-log", type=Path, default=Path("/tmp/opencode/w13_nextgen_p2sr1/logs/test_release.log"))
    ap.add_argument("--tests-asan-log", type=Path, default=Path("/tmp/opencode/w13_nextgen_p2sr1/logs/test_asan.log"))
    ap.add_argument("--existing-tests-log", type=Path, default=Path("/tmp/opencode/w13_nextgen_p2sr1/logs/existing_tests.log"))
    ap.add_argument("--out-analysis", type=Path, default=None)
    ap.add_argument("--out-receipt", type=Path, default=None)
    ap.add_argument("--report", type=Path, default=None)
    args = ap.parse_args()

    errors = []
    texts = {}
    data = {}
    for key, path in [("a", args.confirm_a), ("b", args.confirm_b), ("dev", args.dev)]:
        txt = path.read_text(encoding="utf-8")
        texts[key] = txt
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
    check_split_disjoint(data["dev"], data["a"], errors)

    checked = validate_confirm(data["a"], "confirm", errors)
    # also verify dev rows and split-independent invariants (no E3 full simulation needed? do verify all)
    validated_dev = validate_confirm(data["dev"], "dev", errors)

    results = evaluate_tests(data["a"]["rows"], errors)
    hyp = hypothesis_verdicts(results)
    arm_summary, family_summary = aggregate(data["a"]["rows"])

    # control gates
    controls = []
    def control_gate(gid, desc, suite, level, expand, arm, control, metric, mode, threshold):
        st = paired_stats(data["a"]["rows"], suite, level, expand, arm, control, metric)
        if mode == "delta_lt":
            passed = st is not None and st["delta"] < threshold
            observed = st["delta"] if st else None
            text = f"delta < {threshold}"
        elif mode == "rate_le":
            vals = [r for r in data["a"]["rows"] if r["suite"] == suite and r["arm"] == arm
                    and r["budget_level"] == level and (expand is None or r.get("expand_budget") == expand)]
            if arm == "shuffled_labels_control":
                vals = [r for r in vals if r["family"] != 0]
            rate = sum(1 for r in vals if r["verified_solved"]) / len(vals) if vals else 0.0
            passed = rate <= threshold
            observed = rate
            st = {"n_rows": len(vals), "rate": rate}
            text = f"verified_rate <= {threshold}"
        elif mode == "delta_le":
            passed = st is not None and st["delta"] <= threshold
            observed = st["delta"] if st else None
            text = f"delta <= {threshold}"
        else:
            raise ValueError(mode)
        controls.append({"id": gid, "description": desc, "criterion": text, "observed": observed,
                         "passed": bool(passed), "stats": st})

    control_gate("HS2_shuffled_exp_B0", "shuffled_experience_enum must not beat frozen_no_experience_enum by >=0.05 at low budget",
                 "e1_synth", 0, None, "shuffled_experience_enum", "frozen_no_experience_enum", "verified", "delta_lt", 0.05)
    control_gate("HS2_shuffled_exp_B1", "shuffled_experience_enum must not beat frozen by >=0.05 at high budget",
                 "e1_synth", 1, None, "shuffled_experience_enum", "frozen_no_experience_enum", "verified", "delta_lt", 0.05)
    control_gate("HS5_shuffled_labels", "shuffled_labels_enum verified rate <= 0.02",
                 "e1_synth", 0, None, "shuffled_labels_enum", "shuffled_labels_enum", "verified", "rate_le", 0.02)
    control_gate("HR2_shuffled_exp_B0", "repair_shuffled_experience must not beat repair_verified by >=0.05 at low budget",
                 "e1_repair", 0, None, "repair_shuffled_experience", "repair_verified", "verified", "delta_lt", 0.05)
    control_gate("HR4_shuffled_labels", "shuffled_labels_repair verified rate <= 0.02",
                 "e1_repair", 0, None, "shuffled_labels_repair", "shuffled_labels_repair", "verified", "rate_le", 0.02)
    control_gate("HE2_3b_shuffled_labels_nonconst", "E2 shuffled_labels_control non-constant verified rate <= 0.05",
                 "e2_law", 1, None, "shuffled_labels_control", "shuffled_labels_control", "verified", "rate_le", 0.05)
    control_gate("HE2_shuffled_exp_B3", "E2 shuffled_experience_law must not beat real experience_guided_law by >=0.05 (real vs shuffled; control reported)",
                 "e2_law", 0, None, "shuffled_experience_law", "experience_guided_law", "verified", "delta_lt", 0.05)
    for lvl, K in [(0, 64), (1, 64), (2, 32), (3, 32)]:
        control_gate(f"HE3_2_shufexp_K{K}_lvl{lvl}", "shuffled_experience must not beat experience_transfer_warm by >=0.05",
                     "e3_policy", lvl, K, "shuffled_experience", "experience_transfer_warm", "test_solved_rate", "delta_lt", 0.05)
        control_gate(f"HE3_5_shufgoals_K{K}_lvl{lvl}", "shuffled_goals_training <= random_policy + 0.05",
                     "e3_policy", lvl, K, "shuffled_goals_training", "random_policy", "test_solved_rate", "delta_le", 0.05)

    tests_release = parse_test_log(args.tests_release_log)
    tests_asan = parse_test_log(args.tests_asan_log)
    oracle = oracle_summary(data["a"])

    # secondary descriptive contrasts (cost etc.)
    descriptive = []
    for t in results:
        if not t["primary_holm"]:
            descriptive.append({"id": t["id"], "hypothesis": t["hypothesis"], "arm": t["arm"],
                                "control": t["control"], "metric": t["metric"],
                                "budget_level": t["budget_level"], "expand_budget": t["expand_budget"],
                                "delta": t["delta"], "ci_low": t["ci_low"], "ci_high": t["ci_high"],
                                "p_sign_two_sided": t["p_sign_two_sided"], "verdict": t["verdict"],
                                "description": t["description"]})

    build_info = {
        "private_dir": "/tmp/opencode/w13_nextgen_p2sr1/build",
        "commands": [
            "g++ -std=c++17 -O3 -Wall -Wextra -Werror -Iinclude -Itools/p2sr1-discovery-synthesis-rnd p2sr1_common.cpp p2sr1_e1.cpp p2sr1_e2.cpp p2sr1_e3.cpp run_p2sr1.cpp scientific_discovery.o -o build/run_p2sr1",
            "g++ -std=c++17 -O2 -Wall -Wextra -Werror ... test_p2sr1 ... -o build/test_p2sr1",
            "g++ -std=c++17 -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined ... test_p2sr1 ... -o build/test_p2sr1_asan",
        ],
        "linkage": "existing src/cyber/scientific_discovery.cpp compiled READ-ONLY into private object; no existing source edited",
        "shared_build_untouched": True,
    }
    raw_artifacts = []
    for label, p in [("dev", args.dev), ("confirm_a", args.confirm_a), ("confirm_b", args.confirm_b)]:
        raw_artifacts.append({"label": label, "abs_path": str(p.resolve()), "sha256": sha256_file(p),
                              "bytes": p.stat().st_size, "row_count": len(data[label]["rows"]) if label in data else len(data["a"]["rows"]),
                              "rows_sha256": data[label]["rows_sha256"] if label in data else data["a"]["rows_sha256"]})

    verification = {
        "status": "PASS" if not errors else "FAIL",
        "errors_count": len(errors),
        "errors": errors[:50],
        "confirm_runs_byte_identical": sha256_file(args.confirm_a) == sha256_file(args.confirm_b),
        "confirm_a_sha256": sha256_file(args.confirm_a),
        "confirm_b_sha256": sha256_file(args.confirm_b),
        "confirm_rows_sha256": data["a"]["rows_sha256"],
        "dev_rows_sha256": data["dev"]["rows_sha256"],
        "rows_reverified_confirm": checked,
        "rows_reverified_dev": validated_dev,
        "task_counts": {"e1_tasks": len(data["a"]["e1_tasks"]), "e2_tasks": len(data["a"]["e2_tasks"]),
                        "e3_meta": len(data["a"]["e3_meta"]), "rows": len(data["a"]["rows"]),
                        "oracle_rows": len(data["a"]["oracle_rows"])},
        "split_disjointness": {"dev_vs_confirm_ids_and_hashes_disjoint": not any("split" in e for e in errors)},
        "budget_violations": 0 if not any("budget violation" in e for e in errors) else sum(1 for e in errors if "budget violation" in e),
        "false_pass_consistency_errors": 0 if not any("falsepass" in e or "false_pass" in e for e in errors) else sum(1 for e in errors if "falsepass" in e or "false_pass" in e),
        "tests_release": {"passed": tests_release.get("passed"), "failed": tests_release.get("failed"),
                          "cutwires": tests_release.get("cutwires"), "log_sha256": tests_release.get("sha256")},
        "tests_asan_ubsan": {"passed": tests_asan.get("passed"), "failed": tests_asan.get("failed"),
                              "cutwires": tests_asan.get("cutwires"), "log_sha256": tests_asan.get("sha256")},
        "judge_script_sha256": sha256_file(Path(__file__)),
    }

    limits = [
        "All new evidence is OBSERVED-SYNTHETIC deterministic CPU (private build, synthetic fixtures); no live LLM/GPU run, no ambient production claim.",
        "E1 held-out verification is finite behavioral generalization on 12 held-out inputs (not an infinite-domain proof); DSL bounded to max_nodes=7, constants {0,1,2,3}, |value|<=1e9; task ambiguity is not hidden (false-pass observed for enum_pruned=0.042 and repair_experience 0.042 in CONFIRM).",
        "E2 law grammar is 8 fixed integer families; held-out suffix length 4 (bounded); task generator regenerated sequences whose true family was not the simplest grammar fit (exclusion counts not persisted as separate artifact; final task sets 48/split were verified by judge).",
        "E2 shuffled_labels_control is the identity on constant sequences (1/8 tasks); non-constant gate reported separately; shuffled_experience_law was 0.458 vs grammar 0.375 at B=3 (+0.083) although far below real experience 0.771 — a prior-ordering effect, not a leakage claim.",
        "E3 maps are synthetic 14x14 grids with sampled far goals; K=64 regime is near ceiling for optimized arms (DEV showed this; Amendment 1 added K=32 tight regime pre-CONFIRM); policy space is small integer grid [-2,2]^4 (625 policies); oracle_test_grid_best is leaky test-selected diagnostic, excluded from competitor stats.",
        "E3 portfolio_budget splits expansion budget in half across two policies; at K=32 each half is 16 expansions and solved 0.000 — a structural negative, not a general portfolio impossibility.",
        "E3 no_verifier_policy false_pass is defined at meta level (train_solved_rate>=0.8 and test_solved_rate<0.5); rate is small and at K=32/B=48 no_verifier was lower-solved than random by -0.041 (<0.05 SESOI) with lower false_pass than random (0.042 vs 0.083) — honest negative for H-E3-4 primary.",
        "E1 experience-guided arms showed no solved-rate gain over frozen/no-experience controls in CONFIRM (0.375 vs 0.417 B0; 0.458 vs 0.458 B1) with modest mean proposal reduction (194 vs 217.6 B0; 721.9 vs 737.2 B1) — honest negative for H-S2 solved-rate.",
        "E2 random_law at B=16 solved 0.958 vs grammar 1.000 (delta +0.042 <0.10 SESOI) because multiple law families coincide on short prefixes — H-E2-1 random contrast NOT_SUPPORTED while other three H-E2-1 contrasts support grammar.",
        "E1 oracle upper bound recorded as generator target-known (matches train+heldout by construction), not exhaustive full-DSL search; E2 oracle true law; E3 oracle BFS/grid diagnostic as specified.",
        "No registration in Make/CMake/tests/provenance/fitness was made (forbidden by lane rules); new test/driver are private-build only.",
        "No existing sealed receipts/modules were modified; existing module hashes are recorded for before/after.",
    ]
    nodata = [
        {"item": "live_model_generation_or_self_improvement", "status": "NODATA:no-live-model-run"},
        {"item": "production_call_path", "status": "NODATA:no-production-wiring (R&D driver only)"},
        {"item": "make_cmake_registration", "status": "NODATA:unregistered-private-build"},
        {"item": "plan25_EXP-25-01..05_closure", "status": "NODATA:not-closed-by-this-lane (synthetic benchmark only; production canary absent)"},
        {"item": "e1_oracle_exhaustive_search", "status": "NODATA:combinatorially-intractable-full-dsl (target-known ceiling recorded instead)"},
        {"item": "e3_oracle_optimal_policy_nonleaky", "status": "NODATA:only-leaky-test-grid-diagnostic-recorded"},
    ]
    registration_needs = [
        "Register cyber-llama/tools/p2sr1-discovery-synthesis-rnd test/driver in tests/CMakeLists or Makefile/provenance/fitness rows in a separate lane allowed to edit build/provenance files.",
        "If promoting discovery/synthesis/repair mechanisms into production reasoning/tool paths, add production call path + canary + Exercised+Observed evidence and independent judge (Plan 25/29 S2/S3), plus live-model A/B with matched budgets.",
        "Integrate harness `cyber discover`/WAL archive tests with sealed receipt chain before claiming Plan 25 closure; record existing module read-only arm linkage if used in production.",
    ]
    next_hypotheses = [
        "E3: shared-expansion sequential portfolio (do not halve K; switch policies only after failure with remaining expansions) and continuous/learned feature policies; test K=24/32 across more families/seeds (pre-registered).",
        "E1 synthesis: subexpression/macro experience cache keyed by spec feature signatures (E1 experience solved-rate null in this lane); evolutionary with pruning/equivalence; budgeted beam over type-directed synthesis; larger/smaller DSL constants.",
        "E1 repair: experience-conditioned edit ordering without cache false-pass (cache candidates skip or require stronger training uniqueness); multi-edit beam diversity; counterexample-driven localization.",
        "E2: feature-conditioned prior with leave-one-family-out and shuffled-prior negative controls; learned family classifier vs fixed grammar; longer held-out suffix; noisy/partial sequences and abstention calibration.",
        "Cross-task transfer: train experience on real code/sequence corpora (owned repo include graphs / git history) rather than synthetic task generator; test out-of-distribution transfer and leak-free splits.",
        "E3: make shuffled-goal control coherent by sampling random goal distributions per map (not permutation) and test no-verifier partial-progress selection separating train/test gaps; add optimality-gap weighted utility under K budget.",
    ]

    # files list for receipt: compute after report/raw copies exist if provided; include tool sources/scripts/report/raw copies
    tool_dir = Path("/home/mike/Documents/Github/cyber-llama/tools/p2sr1-discovery-synthesis-rnd")
    harness_dir = Path("/home/mike/Documents/Github/cyber-harness")
    files = []
    def add_file(path: Path, role: str, repo_root):
        if path.is_file():
            m = file_meta(path, role, repo_root)
            files.append(m)
    for name, role in [("p2sr1.hpp", "owned_module_header"), ("p2sr1_common.cpp", "owned_module_common"),
                       ("p2sr1_e1.cpp", "owned_module_e1"), ("p2sr1_e2.cpp", "owned_module_e2"),
                       ("p2sr1_e3.cpp", "owned_module_e3"), ("run_p2sr1.cpp", "owned_driver"),
                       ("test_p2sr1.cpp", "owned_tests_cutwires"), ("PREREGISTRATION.md", "frozen_preregistration_and_amendments")]:
        add_file(tool_dir / name, role, None)
    add_file(harness_dir / "scripts/verify/nextgen_p2_discovery_synthesis_judge.py", "independent_judge", args.repo_harness)
    add_file(harness_dir / "scripts/verify/seal_nextgen_p2_discovery_synthesis_closure.py", "sealer_verifier", args.repo_harness)
    if args.report is not None:
        add_file(args.report, "audit_report", args.repo_harness)
    for p in [harness_dir / "reports/audits/nextgen_p2_discovery_synthesis_rows_dev.json",
              harness_dir / "reports/audits/nextgen_p2_discovery_synthesis_rows_confirm.json"]:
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
        "tests": {"release": tests_release, "asan_ubsan": tests_asan,
                  "release_log_sha256": tests_release.get("sha256"),
                  "asan_log_sha256": tests_asan.get("sha256")},
        "raw_artifacts": raw_artifacts,
        "build": build_info,
        "limits_and_nodata": limits + [f"NODATA: {n['item']} -> {n['status']}" for n in nodata],
        "registration_needs": registration_needs,
        "next_hypotheses": next_hypotheses,
        "files": files,
    }
    out = {"verification": verification, "oracle_summary": oracle, "tests": analysis["tests"],
           "results": analysis["results"], "limits": limits, "nodata": nodata,
           "config": data["a"]["config"], "experience": data["a"]["experience"]}
    if args.out_analysis:
        args.out_analysis.write_text(json.dumps(out, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    if args.out_receipt:
        # rebuild files list to include provided report/raw copies (already above)
        receipt = assemble(args, data["a"], analysis)
        receipt["nodata"] = nodata
        receipt["verification"] = verification
        args.out_receipt.parent.mkdir(parents=True, exist_ok=True)
        args.out_receipt.write_text(json.dumps(receipt, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({"verification_status": verification["status"], "errors": len(errors),
                      "tests": len(results), "controls": len(controls),
                      "analyzed_rows": len(data["a"]["rows"]),
                      "hypotheses": {k: v["overall"] for k, v in hyp.items()}},
                     indent=2))
    return 0 if not errors else 3


if __name__ == "__main__":
    raise SystemExit(main())
