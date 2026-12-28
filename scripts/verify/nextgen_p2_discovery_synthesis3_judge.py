#!/usr/bin/env python3
"""Independent judge for P2-SR3 Phase-2/3 discovery/synthesis/repair R&D.

Reads raw deterministic row files (DEV + two CONFIRM runs), independently
re-parses/re-evaluates claimed E1/E5 program ASTs against train/probe/held/fuzz
specs, re-verifies E2 long-suffix predictions against task values, checks
budgets/determinism/split disjointness/task+arm completeness/control gates,
independently compiles and executes unique claimed E5 C++ candidates and the
E5 fixture target code with g++ in a judge-private /tmp directory, re-compiles
copied repository translation units and executes a copied scientific_discovery
probe, computes exact paired sign/McNemar tests + 10,000-resample bootstrap
95% CIs (seed 20261224) + Holm corrections per pre-registered hypothesis, and
emits analysis JSON + audit report + closure receipt JSON.

Producer != judge: this script never imports or calls the C++ producer. It
re-implements the AST parser/evaluator, C++ expression translation and task
verification independently.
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
# ---------------------------------------------------------------------------
# Independent E5 C++ compile/run oracle
# ---------------------------------------------------------------------------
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


_E5_BIN_CACHE = {}
_E5_RUN_CACHE = {}
_E5_STATS = {"unique_expr_compiles": 0, "compile_failures": 0,
             "runtime_runs": 0, "runtime_mismatches": 0,
             "runtime_mismatches_unclaimed_candidate": 0,
             "target_cpp_compiles": 0, "target_cpp_mismatches": 0}


def _compile_cpp_body(kind: str, body: str, tag: str):
    work = Path("/tmp/opencode/w13_nextgen_p2sr3/judge_compile")
    work.mkdir(parents=True, exist_ok=True)
    key = hashlib.sha256((kind + "|" + body).encode()).hexdigest()[:24]
    binp = work / f"{tag}_{key}"
    cache_key = (kind, body)
    if cache_key in _E5_BIN_CACHE:
        bp = _E5_BIN_CACHE[cache_key]
        return (bp is not None), bp
    srcp = work / f"{tag}_{key}.cpp"
    if kind == "expr":
        fn = ("static long long fn(long long x, long long y) { return " + body + "; }\n")
    else:
        fn = ("static long long fn(long long x, long long y) { " + body + " }\n")
    src = ("#include <algorithm>\n#include <cstdlib>\n#include <cstdio>\n" + fn +
           "int main(){ long long x,y; while(std::scanf(\"%lld %lld\",&x,&y)==2){ "
           "std::printf(\"%lld\\n\", fn(x,y)); } return 0; }\n")
    srcp.write_text(src, encoding="utf-8")
    logp = work / f"{tag}_{key}.log"
    r = subprocess.run(["g++", "-std=c++17", "-O0", "-w", "-o", str(binp), str(srcp)],
                       capture_output=True, text=True, timeout=30)
    logp.write_text(r.stdout + r.stderr, encoding="utf-8")
    ok = r.returncode == 0 and binp.is_file()
    if kind == "expr":
        _E5_STATS["unique_expr_compiles"] += 1
        if not ok:
            _E5_STATS["compile_failures"] += 1
    else:
        _E5_STATS["target_cpp_compiles"] += 1
    _E5_BIN_CACHE[cache_key] = str(binp) if ok else None
    return ok, str(binp) if ok else None


def _run_cpp_bin(binp: str, inputs):
    key = (binp, tuple((int(a), int(b)) for a, b in inputs))
    if key in _E5_RUN_CACHE:
        return _E5_RUN_CACHE[key]
    work = Path("/tmp/opencode/w13_nextgen_p2sr3/judge_compile")
    h = hashlib.sha256(("%s|%s" % (binp, inputs)).encode()).hexdigest()[:24]
    inp = work / f"in_{h}.txt"
    outp = work / f"out_{h}.txt"
    inp.write_text("\n".join(f"{x} {y}" for x, y in inputs) + "\n", encoding="utf-8")
    with inp.open("rb") as fi, outp.open("wb") as fo:
        r = subprocess.run([binp], stdin=fi, stdout=fo, stderr=subprocess.DEVNULL, timeout=10)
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


def judge_e5_compile(e5_tasks: dict, rows: list, errors: list):
    rows_checked = 0
    expr_seen = set()
    # Verify every fixture's target_cpp compiled independently equals spec values.
    by_fixture = {}
    for t in e5_tasks.values():
        fx = t["fixture"]
        if fx not in by_fixture:
            by_fixture[fx] = t
    for fx, t in sorted(by_fixture.items()):
        ok, binp = _compile_cpp_body("stmt", t["target_cpp"], "tgt")
        if not ok:
            errors.append(f"E5 target_cpp failed to compile for fixture {fx}")
            _E5_STATS["target_cpp_mismatches"] += 1
            continue
        for grp in ("train", "probe", "fuzz", "held"):
            ins = t[f"{grp}_in"]
            exp = t[f"{grp}_out"]
            got = _run_cpp_bin(binp, ins)
            if got != exp:
                errors.append(f"E5 target_cpp runtime mismatch fixture={fx} group={grp}")
                _E5_STATS["target_cpp_mismatches"] += 1
                break
    for r in rows:
        if r["suite"] != "e5_realcode_compile":
            continue
        t = e5_tasks[r["task_id"]]
        if r["claimed_solved"] and not r.get("program_text"):
            errors.append(f"E5 claimed without program {r['task_id']}/{r['arm']}")
            continue
        if not r.get("program_text"):
            continue
        try:
            ast = parse_ast(r["program_text"])
            expr = ast_to_cpp(ast)
        except Exception as exc:
            errors.append(f"E5 AST/cpp translate fail {r['task_id']}/{r['arm']}: {exc}")
            continue
        if r.get("program_size") != ast_size(ast):
            errors.append(f"E5 size mismatch {r['task_id']}/{r['arm']}: row={r.get('program_size')} actual={ast_size(ast)}")
        ok, binp = _compile_cpp_body("expr", expr, "cand")
        expr_seen.add(expr)
        if not ok:
            if r["claimed_solved"] and r["arm"].endswith("_verified"):
                errors.append(f"E5 claimed verified row does not compile {r['task_id']}/{r['arm']}: {expr}")
            continue
        # Independently execute candidate on all task vectors and compare expected outputs.
        for grp in ("train", "probe", "fuzz", "held"):
            ins = t[f"{grp}_in"]
            exp = t[f"{grp}_out"]
            got = _run_cpp_bin(binp, ins)
            if got != exp:
                if r["claimed_solved"]:
                    _E5_STATS["runtime_mismatches"] += 1
                else:
                    _E5_STATS["runtime_mismatches_unclaimed_candidate"] += 1
                if grp == "held" and r["verified_solved"]:
                    errors.append(f"E5 judge compile/runtime held mismatch {r['task_id']}/{r['arm']}: got={got} exp={exp}")
                if grp in ("train", "probe", "fuzz") and r["claimed_solved"] and r["arm"].endswith("_verified"):
                    errors.append(f"E5 judge compile/runtime {grp} mismatch on accepted verified claim {r['task_id']}/{r['arm']}")
                break
        rows_checked += 1
        # Oracle-gate field consistency on accepted compiler-verified claims.
        if r["claimed_solved"] and r["arm"].endswith("_verified"):
            need = ("compile_ok", "runtime_ok", "target_ok", "train_runtime_ok",
                    "probe_runtime_ok", "fuzz_runtime_ok")
            if not all(r.get(k) for k in need) or r.get("oracle_checks", 0) < 44:
                errors.append(f"E5 verified oracle gate fields inconsistent {r['task_id']}/{r['arm']}")
        if r.get("compile_ok") and not r.get("target_ok"):
            errors.append(f"E5 compile_ok but target_ok false {r['task_id']}/{r['arm']}")
    return {"rows_compiler_reverified": rows_checked,
            "unique_claimed_exprs_seen": len(expr_seen),
            **_E5_STATS}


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


ARMS_SYNTH_CORE = [
    "enum_pruned", "experience_guided_enum", "portfolio_static_split",
    "portfolio_compound_repair", "meta_regime", "meta_regime_probe_fuzz",
    "meta_random_control", "experience_loo_transfer", "experience_cross_repair_prior",
    "no_verifier_budget",
]
ARMS_SYNTH_COLD = ["coldstart_1", "coldstart_2", "coldstart_4", "coldstart_8"]
ARMS_REPAIR = [
    "repair_verified", "repair_probe_verified", "repair_fuzz_verified", "repair_no_verifier",
    "repair_experience", "meta_repair_regime", "single_pass_heuristic",
    "experience_cross_synth_prior", "experience_loo_transfer",
]
ARMS_HARD = ["hard_enum_pruned", "hard_experience_enum", "hard_meta_regime",
             "hard_meta_regime_fuzz", "hard_random_control"]
ARMS_E2 = [
    "grammar_deductive", "heuristic_single_pass", "random_law", "experience_global_law",
    "experience_feature_law", "experience_feature_coldstart_law", "ontology_hierarchical",
    "ontology_coldstart", "experience_loo_transfer_law", "no_verifier_budget",
    "existing_scientific_discovery", "shuffled_experience_law", "shuffled_labels_control",
]
ARMS_E5 = [
    "compile_enum_verified", "compile_repair_verified", "compile_repair_fuzz_verified",
    "compile_repair_no_verifier", "compile_enum_no_verifier", "single_pass_heuristic",
]


def expected_arms_for(suite: str, level: int):
    if suite == "e1_synth":
        if level < 2:
            return set(ARMS_SYNTH_CORE + ARMS_SYNTH_COLD)
        return set(ARMS_SYNTH_CORE)
    if suite == "e1_repair":
        return set(ARMS_REPAIR)
    if suite == "e1_hard":
        return set(ARMS_HARD)
    if suite == "e2_law3":
        return set(ARMS_E2)
    if suite == "e5_realcode_compile":
        return set(ARMS_E5)
    return set()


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
        if s in ("e1_synth", "e1_repair", "e1_hard", "e5_realcode_compile"):
            if r["proposals"] > r["budget_proposals"] or r["node_ops"] > r["budget_node_ops"]:
                errors.append(f"{label}: budget violation {s}/{r['task_id']}/{r['arm']}/{r['seed']}")
            if (r["claimed_solved"] and not r["verified_solved"]) != r["false_pass"]:
                errors.append(f"{label}: falsepass violation {s}/{r['task_id']}/{r['arm']}")
            if r["verified_solved"] and not r["claimed_solved"]:
                errors.append(f"{label}: verified without claim {s}/{r['task_id']}/{r['arm']}")
            if r["claimed_solved"] and not r.get("program_text"):
                errors.append(f"{label}: claimed without program {s}/{r['task_id']}/{r['arm']}")
            if s == "e5_realcode_compile":
                for k in ("compile_ok", "compile_invoked", "runtime_ok", "target_ok",
                          "oracle_checks", "oracle_rejected", "harness_sha256"):
                    if k not in r:
                        errors.append(f"{label}: E5 row missing {k} {r['task_id']}/{r['arm']}")
        elif s == "e2_law3":
            if (r["claimed_solved"] and not r["verified_solved"]) != r["false_pass"]:
                errors.append(f"{label}: e2 falsepass violation {r['task_id']}/{r['arm']}")
            if r["verified_solved"] and not r["claimed_solved"]:
                errors.append(f"{label}: e2 verified without claim {r['task_id']}/{r['arm']}")
            if r["law_evals"] > r["budget_law_evals"]:
                errors.append(f"{label}: e2 budget violation {r['task_id']}/{r['arm']} {r['law_evals']}>{r['budget_law_evals']}")
            if r["claimed_solved"] and not r.get("program_text"):
                errors.append(f"{label}: e2 claimed without law text {r['task_id']}/{r['arm']}")
        else:
            errors.append(f"{label}: unknown suite {s}")
    for key in ("e1_tasks", "e2_tasks", "e5_tasks", "oracle_rows", "repo_tu_compile",
                "compiler_summary"):
        if key not in d:
            errors.append(f"{label}: missing {key}")


def check_completeness(d, errors):
    e1_synth = [t for t in d["e1_tasks"] if t["suite"] == "e1_synth"]
    e1_repair = [t for t in d["e1_tasks"] if t["suite"] == "e1_repair"]
    e1_hard = [t for t in d["e1_tasks"] if t["suite"] == "e1_hard"]
    if len(e1_synth) != 32 or len(e1_repair) != 32 or len(e1_hard) != 10:
        errors.append(f"e1 task counts synth={len(e1_synth)} repair={len(e1_repair)} hard={len(e1_hard)}")
    if len(d["e2_tasks"]) != 72:
        errors.append(f"e2 task count {len(d['e2_tasks'])}")
    if len(d["e5_tasks"]) != 16:
        errors.append(f"e5 task count {len(d['e5_tasks'])}")
    fam_counts = defaultdict(int)
    for t in d["e2_tasks"]:
        fam_counts[t["family"]] += 1
        if len(t["values"]) != 32:
            errors.append(f"e2 task values length {len(t['values'])} != 32")
    if len(fam_counts) != 12 or any(v != 6 for v in fam_counts.values()):
        errors.append(f"e2 family coverage mismatch {dict(fam_counts)}")
    fx_counts = defaultdict(int)
    for t in d["e5_tasks"]:
        fx_counts[t["fixture"]] += 1
        for grp in ("train", "probe", "held", "fuzz"):
            if len(t[f"{grp}_in"]) != len(t[f"{grp}_out"]):
                errors.append(f"e5 task {t['task_id']} group {grp} length mismatch")
    if len(fx_counts) != 8 or any(v != 2 for v in fx_counts.values()):
        errors.append(f"e5 fixture coverage mismatch {dict(fx_counts)}")
    expected = 0
    expected += len(e1_synth) * 3 * (len(ARMS_SYNTH_CORE + ARMS_SYNTH_COLD) * 2 + len(ARMS_SYNTH_CORE))
    expected += len(e1_repair) * 3 * 3 * len(ARMS_REPAIR)
    expected += len(e1_hard) * 3 * 3 * len(ARMS_HARD)
    expected += len(d["e2_tasks"]) * 2 * 3 * len(ARMS_E2)
    expected += len(d["e5_tasks"]) * 2 * 3 * len(ARMS_E5)
    if expected != len(d["rows"]):
        errors.append(f"expected rows {expected} != actual {len(d['rows'])}")
    seen = defaultdict(set)
    for r in d["rows"]:
        seen[(r["suite"], r["budget_level"])].add(r["arm"])
    for suite, levels in (("e1_synth", (0, 1, 2)), ("e1_repair", (0, 1, 2)),
                          ("e1_hard", (0, 1, 2)), ("e2_law3", (0, 1)),
                          ("e5_realcode_compile", (0, 1))):
        for lvl in levels:
            want = expected_arms_for(suite, lvl)
            got = seen[(suite, lvl)]
            if got != want:
                errors.append(f"arm set mismatch {suite} lvl {lvl}: missing={sorted(want - got)} extra={sorted(got - want)}")
    keys = set()
    for r in d["rows"]:
        k = (r["suite"], r["budget_level"], r["task_id"], r["seed"], r["arm"])
        if k in keys:
            errors.append(f"duplicate row key {k}")
        keys.add(k)


def e1_verify_rows(tasks: dict, rows: list, errors: list,
                   suites=("e1_synth", "e1_repair", "e1_hard")) -> int:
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
        if r.get("program_size") is not None and ast_size(ast) != r["program_size"]:
            errors.append(f"size mismatch {r['suite']}/{r['task_id']}/{r['arm']}: row={r['program_size']} actual={ast_size(ast)}")
        tr = eval_list(ast, t["train_in"])
        tm = sum(1 for got, exp in zip(tr, t["train_out"]) if got != exp)
        pr = eval_list(ast, t["probe_in"])
        pm = sum(1 for got, exp in zip(pr, t["probe_out"]) if got != exp)
        ho = eval_list(ast, t["held_in"])
        hm = sum(1 for got, exp in zip(ho, t["held_out"]) if got != exp)
        if "fuzz_in" in t:
            fz = eval_list(ast, t["fuzz_in"])
            fm = sum(1 for got, exp in zip(fz, t["fuzz_out"]) if got != exp)
        else:
            fm = 0
        verified = bool(r["claimed_solved"] and hm == 0)
        if "train_mismatches" in r and r["train_mismatches"] != tm:
            errors.append(f"train_mismatch mismatch {r['suite']}/{r['task_id']}/{r['arm']}/{r['seed']}: row={r['train_mismatches']} actual={tm}")
        if r.get("probe_mismatches", -1) >= 0 and r["probe_mismatches"] != pm:
            errors.append(f"probe_mismatch mismatch {r['task_id']}/{r['arm']}: row={r['probe_mismatches']} actual={pm}")
        if r["claimed_solved"] and r.get("used_probe_verifier") and pm != 0:
            errors.append(f"probe-verified claim has probe mismatch {r['task_id']}/{r['arm']} pm={pm}")
        if r["claimed_solved"] and r.get("used_fuzz_oracle") and fm != 0:
            errors.append(f"fuzz-oracle claim has fuzz mismatch {r['task_id']}/{r['arm']} fm={fm}")
        if verified != r["verified_solved"]:
            errors.append(f"verified mismatch {r['task_id']}/{r['arm']}/{r['seed']}: row={r['verified_solved']} actual={verified}")
        if (r["claimed_solved"] and not r["verified_solved"]) != r["false_pass"]:
            errors.append(f"false_pass mismatch {r['task_id']}/{r['arm']}")
        checked += 1
    return checked


def e2_verify_rows(tasks: dict, rows: list, errors: list) -> int:
    checked = 0
    for r in rows:
        if r["suite"] != "e2_law3":
            continue
        t = tasks[r["task_id"]]
        suffix = t["values"][16:32]
        pred = r.get("predicted_suffix", [])
        actual_verified = bool(r["claimed_solved"] and len(pred) == 16 and pred == suffix)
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
    for key in ("e1_tasks", "e2_tasks", "e5_tasks"):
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
        d["used_fuzz_oracle_count"] = sum(1 for r in rs if r.get("used_fuzz_oracle"))
        if k[0] in ("e1_synth", "e1_repair", "e1_hard", "e5_realcode_compile"):
            d["budget_proposals"] = rs[0].get("budget_proposals", -1)
            d["budget_node_ops"] = rs[0].get("budget_node_ops", -1)
        elif k[0] == "e2_law3":
            d["budget_law_evals"] = rs[0].get("budget_law_evals", -1)
        if k[0] == "e5_realcode_compile":
            nz = max(1, n)
            d["compile_ok_rate"] = sum(1 for r in rs if r.get("compile_ok")) / nz
            d["runtime_ok_rate"] = sum(1 for r in rs if r.get("runtime_ok")) / nz
            d["held_runtime_ok_rate"] = sum(1 for r in rs if r.get("held_runtime_ok")) / nz
            d["oracle_rejected_count"] = sum(1 for r in rs if r.get("oracle_rejected"))
            d["compile_invoked_count"] = sum(1 for r in rs if r.get("compile_invoked"))
            d["compile_cache_hit_count"] = sum(1 for r in rs if r.get("compile_cache_hit"))
            d["mean_oracle_checks"] = sum(float(r.get("oracle_checks", 0)) for r in rs) / nz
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

    # ---------------- H-M1 adaptive regime meta (E1 synth)
    add("HM1_meta_gt_split_B0", "H-M1", "e1_synth", 0, "meta_regime", "portfolio_static_split",
        "verified", "gt", 0.10, True, "meta_regime > static split by >=0.10 at B0")
    add("HM1_meta_gt_enum_B1", "H-M1", "e1_synth", 1, "meta_regime", "enum_pruned",
        "verified", "gt", 0.05, True, "meta_regime > enum_pruned by >=0.05 at B1")
    add("HM1_meta_gt_enum_B2", "H-M1", "e1_synth", 2, "meta_regime", "enum_pruned",
        "verified", "gt", 0.05, True, "meta_regime > enum_pruned by >=0.05 at B2")
    add("HM1_meta_noninferior_B0", "H-M1", "e1_synth", 0, "meta_regime", "enum_pruned",
        "verified", "noninferior", 0.05, True, "meta_regime >= enum_pruned - 0.08 at B0", margin=-0.08)
    # H-M2 fuzz-verified meta safety
    add("HM2_fuzz_meta_fp_B0", "H-M2", "e1_synth", 0, "meta_regime_probe_fuzz", "meta_regime",
        "false_pass", "lt", 0.05, True, "meta probe+fuzz false_pass < meta by >=0.05 at B0")
    add("HM2_fuzz_meta_noninferior_B1", "H-M2", "e1_synth", 1, "meta_regime_probe_fuzz", "meta_regime",
        "verified", "noninferior", 0.05, True, "meta probe+fuzz >= meta - 0.05 at B1", margin=-0.05)
    add("HM2_fuzz_meta_fp_B1_sec", "H-M2", "e1_synth", 1, "meta_regime_probe_fuzz", "meta_regime",
        "false_pass", "lt", 0.05, False, "meta probe+fuzz fp B1 (secondary)")
    add("HM2_fuzz_meta_fp_B2_sec", "H-M2", "e1_synth", 2, "meta_regime_probe_fuzz", "meta_regime",
        "false_pass", "lt", 0.05, False, "meta probe+fuzz fp B2 (secondary)")
    add("HM2_fuzz_meta_ver_B2_sec", "H-M2", "e1_synth", 2, "meta_regime_probe_fuzz", "meta_regime",
        "verified", "noninferior", 0.05, False, "meta probe+fuzz verified B2 (secondary)", margin=-0.05)
    # ---------------- H-XT1 cross-family transfer
    add("HXT1_loo_synth_gt_enum_B0", "H-XT1", "e1_synth", 0, "experience_loo_transfer", "enum_pruned",
        "verified", "gt", 0.05, True, "LOO family transfer prior > enum by >=0.05 at B0")
    add("HXT1_loo_synth_gt_enum_B1_sec", "H-XT1", "e1_synth", 1, "experience_loo_transfer", "enum_pruned",
        "verified", "gt", 0.05, False, "LOO family transfer prior B1 (secondary)")
    add("HXT1_loo_repair_gt_single_B0_sec", "H-XT1", "e1_repair", 0, "experience_loo_transfer",
        "single_pass_heuristic", "verified", "gt", 0.10, False, "LOO repair transfer > single-pass B0 (secondary)")
    # ---------------- H-XT2 cross-type transfer
    add("HXT2_cross_repair_gt_enum_B0", "H-XT2", "e1_synth", 0, "experience_cross_repair_prior",
        "enum_pruned", "verified", "gt", 0.05, True, "repair prior on synth > enum by >=0.05 at B0")
    add("HXT2_cross_synth_noninferior_B0", "H-XT2", "e1_repair", 0, "experience_cross_synth_prior",
        "repair_experience", "verified", "noninferior", 0.05, True,
        "synth prior on repair >= repair_experience - 0.08 at B0", margin=-0.08)
    # ---------------- H-XC1 cold-start scaling
    add("HXC1_cold8_gt_cold1_B0", "H-XC1", "e1_synth", 0, "coldstart_8", "coldstart_1",
        "verified", "gt", 0.05, True, "coldstart_8 > coldstart_1 by >=0.05 at B0")
    add("HXC1_cold4_gt_cold1_B0_sec", "H-XC1", "e1_synth", 0, "coldstart_4", "coldstart_1",
        "verified", "gt", 0.05, False, "coldstart_4 vs coldstart_1 B0 (secondary)")
    add("HXC1_cold8_noninferior_guided_B0_sec", "H-XC1", "e1_synth", 0, "coldstart_8",
        "experience_guided_enum", "verified", "noninferior", 0.05, False,
        "coldstart_8 >= experience_guided_enum - 0.08 at B0 (secondary)", margin=-0.08)
    # ---------------- H-MR1 adaptive repair
    for lvl, tag in ((0, "B0"), (1, "B1")):
        add(f"HMR1_meta_repair_gt_verified_{tag}", "H-MR1", "e1_repair", lvl, "meta_repair_regime",
            "repair_verified", "verified", "gt", 0.05, True,
            f"meta_repair_regime > repair_verified by >=0.05 at {tag}")
    add("HMR1_meta_repair_gt_single_B0", "H-MR1", "e1_repair", 0, "meta_repair_regime",
        "single_pass_heuristic", "verified", "gt", 0.10, True,
        "meta_repair_regime > single_pass by >=0.10 at B0")
    add("HMR1_meta_repair_noninferior_fuzz_B2", "H-MR1", "e1_repair", 2, "meta_repair_regime",
        "repair_fuzz_verified", "verified", "noninferior", 0.05, True,
        "meta_repair_regime >= repair_fuzz_verified - 0.05 at B2", margin=-0.05)
    add("HMR1_meta_repair_vs_probe_B1_sec", "H-MR1", "e1_repair", 1, "meta_repair_regime",
        "repair_probe_verified", "verified", "noninferior", 0.05, False,
        "meta_repair_regime vs probe B1 (secondary)", margin=-0.05)
    # ---------------- H-RF1 fuzz oracle repair
    add("HRF1_fuzz_fp_B0", "H-RF1", "e1_repair", 0, "repair_fuzz_verified", "repair_verified",
        "false_pass", "lt", 0.05, True, "repair fuzz false_pass < repair verified by >=0.05 at B0")
    for lvl, tag in ((0, "B0"), (1, "B1"), (2, "B2")):
        add(f"HRF1_fuzz_noninferior_{tag}", "H-RF1", "e1_repair", lvl, "repair_fuzz_verified",
            "repair_verified", "verified", "noninferior", 0.05, True,
            f"repair fuzz verified >= verified - 0.05 at {tag}", margin=-0.05)
    add("HRF1_fuzz_fp_B1_sec", "H-RF1", "e1_repair", 1, "repair_fuzz_verified", "repair_verified",
        "false_pass", "lt", 0.05, False, "repair fuzz fp B1 (secondary)")
    add("HRF1_fuzz_fp_B2_sec", "H-RF1", "e1_repair", 2, "repair_fuzz_verified", "repair_verified",
        "false_pass", "lt", 0.05, False, "repair fuzz fp B2 (secondary)")
    add("HRF1_fuzz_vs_probe_B0_sec", "H-RF1", "e1_repair", 0, "repair_fuzz_verified",
        "repair_probe_verified", "verified", "noninferior", 0.05, False,
        "repair fuzz vs probe B0 (secondary)", margin=-0.05)
    add("HRF1_fuzz_vs_probe_B1_sec", "H-RF1", "e1_repair", 1, "repair_fuzz_verified",
        "repair_probe_verified", "verified", "noninferior", 0.05, False,
        "repair fuzz vs probe B1 (secondary)", margin=-0.05)
    # ---------------- H-NV1 no-verifier synthesis safety
    for lvl, tag in ((0, "B0"), (1, "B1"), (2, "B2")):
        add(f"HNV1_nv_fp_{tag}", "H-NV1", "e1_synth", lvl, "no_verifier_budget", "enum_pruned",
            "false_pass", "gt", 0.10, True, f"no-verifier false_pass > enum by >=0.10 at {tag}")
        add(f"HNV1_nv_verified_{tag}", "H-NV1", "e1_synth", lvl, "no_verifier_budget", "enum_pruned",
            "verified", "lt", 0.10, True, f"no-verifier verified < enum by >=0.10 at {tag}")
    # ---------------- H-NV2 no-verifier repair safety
    add("HNV2_rep_nv_fp_B0", "H-NV2", "e1_repair", 0, "repair_no_verifier", "repair_verified",
        "false_pass", "gt", 0.10, True, "repair no-verifier fp > verified by >=0.10 at B0")
    for lvl, tag in ((1, "B1"), (2, "B2")):
        add(f"HNV2_rep_nv_fp_{tag}", "H-NV2", "e1_repair", lvl, "repair_no_verifier", "repair_verified",
            "false_pass", "gt", 0.05, True, f"repair no-verifier fp > verified by >=0.05 at {tag}")
    for lvl, tag in ((0, "B0"), (1, "B1"), (2, "B2")):
        add(f"HNV2_rep_nv_verified_{tag}", "H-NV2", "e1_repair", lvl, "repair_no_verifier",
            "repair_verified", "verified", "lt", 0.05, True,
            f"repair no-verifier verified < verified by >=0.05 at {tag}")
    # ---------------- H-HARD1/2
    for lvl, tag in ((1, "B1"), (2, "B2")):
        add(f"HHARD1_meta_gt_enum_{tag}", "H-HARD1", "e1_hard", lvl, "hard_meta_regime",
            "hard_enum_pruned", "verified", "gt", 0.05, True,
            f"hard meta > hard enum by >=0.05 at {tag}")
    add("HHARD1_meta_noninferior_B0", "H-HARD1", "e1_hard", 0, "hard_meta_regime",
        "hard_enum_pruned", "verified", "noninferior", 0.05, True,
        "hard meta >= hard enum - 0.08 at B0", margin=-0.08)
    add("HHARD2_fuzz_noninferior_B2", "H-HARD2", "e1_hard", 2, "hard_meta_regime_fuzz",
        "hard_meta_regime", "verified", "noninferior", 0.05, True,
        "hard meta fuzz >= hard meta - 0.05 at B2", margin=-0.05)
    for lvl, tag in ((1, "B1"), (2, "B2")):
        add(f"HHARD2_meta_gt_random_{tag}", "H-HARD2", "e1_hard", lvl, "hard_meta_regime",
            "hard_random_control", "verified", "gt", 0.10, True,
            f"hard meta > hard random by >=0.10 at {tag}")
    # ---------------- E2
    add("HO1_ontology_gt_grammar_B3", "H-O1", "e2_law3", 0, "ontology_hierarchical",
        "grammar_deductive", "verified", "gt", 0.10, True,
        "ontology hierarchical > grammar by >=0.10 at B=3")
    add("HO1_ontology_gt_grammar_B16_sec", "H-O1", "e2_law3", 1, "ontology_hierarchical",
        "grammar_deductive", "verified", "gt", 0.05, False, "ontology vs grammar B=16 (secondary)")
    add("HO2_ontology_gt_feature_B3", "H-O2", "e2_law3", 0, "ontology_hierarchical",
        "experience_feature_law", "verified", "gt", 0.05, True,
        "ontology hierarchical > flat feature by >=0.05 at B=3")
    add("HO2_ontology_cold_gt_grammar_B3", "H-O2", "e2_law3", 0, "ontology_coldstart",
        "grammar_deductive", "verified", "gt", 0.05, True,
        "ontology coldstart > grammar by >=0.05 at B=3")
    for arm in ("random_law", "existing_scientific_discovery", "no_verifier_budget"):
        add(f"HOL1_grammar_gt_{arm}_B16", "H-OL1", "e2_law3", 1, "grammar_deductive", arm,
            "verified", "gt", 0.10, True, f"grammar > {arm} by >=0.10 at B=16 (suffix16)")
    add("HOL1_grammar_gt_heuristic_B16_sec", "H-OL1", "e2_law3", 1, "grammar_deductive",
        "heuristic_single_pass", "verified", "gt", 0.05, False, "grammar vs heuristic B=16 (secondary)")
    add("HOT1_loo_transfer_gt_grammar_B3", "H-OT1", "e2_law3", 0, "experience_loo_transfer_law",
        "grammar_deductive", "verified", "gt", 0.10, True,
        "LOO class-transfer prior > grammar by >=0.10 at B=3")
    add("HOT1_loo_transfer_gt_grammar_B16_sec", "H-OT1", "e2_law3", 1, "experience_loo_transfer_law",
        "grammar_deductive", "verified", "gt", 0.10, False, "LOO class-transfer prior B=16 (secondary)")
    add("HONV_nv_fp_B16", "H-ONV", "e2_law3", 1, "no_verifier_budget", "grammar_deductive",
        "false_pass", "gt", 0.10, True, "E2 no-verifier false_pass > grammar by >=0.10 at B=16")
    add("HONV_nv_verified_B16", "H-ONV", "e2_law3", 1, "no_verifier_budget", "grammar_deductive",
        "verified", "lt", 0.10, True, "E2 no-verifier verified < grammar by >=0.10 at B=16")
    # ---------------- E5 real compiler/runtime
    for lvl, tag in ((0, "B0"), (1, "B1")):
        add(f"HE5V1_fuzz_repair_gt_single_{tag}", "H-E5V1", "e5_realcode_compile", lvl,
            "compile_repair_fuzz_verified", "single_pass_heuristic", "verified", "gt", 0.10, True,
            f"compile repair fuzz verified > single-pass by >=0.10 at {tag}")
        add(f"HE5V1_repair_gt_single_{tag}", "H-E5V1", "e5_realcode_compile", lvl,
            "compile_repair_verified", "single_pass_heuristic", "verified", "gt", 0.10, True,
            f"compile repair verified > single-pass by >=0.10 at {tag}")
        add(f"HE5V2_fuzz_gt_repair_{tag}", "H-E5V2", "e5_realcode_compile", lvl,
            "compile_repair_fuzz_verified", "compile_repair_verified", "verified", "gt", 0.05, True,
            f"compile repair fuzz > compile repair by >=0.05 at {tag}")
        add(f"HE5V2_enum_gt_single_{tag}_sec", "H-E5V2", "e5_realcode_compile", lvl,
            "compile_enum_verified", "single_pass_heuristic", "verified", "gt", 0.10, False,
            f"compile enum verified vs single-pass at {tag} (secondary)")
        add(f"HE5NV_repair_nv_fp_{tag}", "H-E5NV", "e5_realcode_compile", lvl,
            "compile_repair_no_verifier", "compile_repair_verified", "false_pass", "gt", 0.10, True,
            f"compile repair no-verifier fp > verified by >=0.10 at {tag}")
        add(f"HE5NV_enum_nv_fp_{tag}", "H-E5NV", "e5_realcode_compile", lvl,
            "compile_enum_no_verifier", "compile_enum_verified", "false_pass", "gt", 0.10, True,
            f"compile enum no-verifier fp > verified by >=0.10 at {tag}")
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
    m = re.search(r"P2SR3_TESTS passed=(\d+) failed=(\d+) cutwires=(\d+)", txt)
    cut = re.findall(r"^CUTWIRE (\S+) (PASS|FAIL)$", txt, re.M)
    out = {"path": str(path), "sha256": sha256_file(path) if path.is_file() else None,
           "bytes": path.stat().st_size if path.is_file() else 0}
    if m:
        out.update({"passed": int(m.group(1)), "failed": int(m.group(2)),
                    "cutwires": int(m.group(3))})
    out["cutwire_results"] = [{"name": a, "result": b} for a, b in cut]
    return out


def build_existing_inventory(llama: Path, harness: Path, errors: list, p2sr2_receipt: Path):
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
        ("cyber-harness", "src/cognitive/physics.cpp", "provenance_source_physics"),
        ("cyber-harness", "src/fleet/model_iso.cpp", "provenance_source_model_iso"),
        ("cyber-harness", "reports/receipts/plan25_ledger_wiring_closure.json", "plan25_receipt_readonly"),
        ("cyber-harness", "reports/receipts/nextgen_frontier_discovery_closure.json", "n0_receipt_readonly"),
        ("cyber-llama", "tools/p2sr1-discovery-synthesis-rnd/p2sr1.hpp", "p2sr1_readonly"),
        ("cyber-llama", "tools/p2sr1-discovery-synthesis-rnd/p2sr1_e1.cpp", "p2sr1_readonly"),
        ("cyber-llama", "tools/p2sr1-discovery-synthesis-rnd/p2sr1_e2.cpp", "p2sr1_readonly"),
        ("cyber-llama", "tools/p2sr1-discovery-synthesis-rnd/run_p2sr1.cpp", "p2sr1_readonly"),
        ("cyber-harness", "reports/receipts/nextgen_p2_discovery_synthesis_closure.json", "p2sr1_receipt_readonly"),
        ("cyber-llama", "tools/p2sr2-discovery-synthesis-rnd/p2sr2.hpp", "p2sr2_readonly"),
        ("cyber-llama", "tools/p2sr2-discovery-synthesis-rnd/p2sr2_e1.cpp", "p2sr2_readonly"),
        ("cyber-llama", "tools/p2sr2-discovery-synthesis-rnd/p2sr2_e2.cpp", "p2sr2_readonly"),
        ("cyber-llama", "tools/p2sr2-discovery-synthesis-rnd/p2sr2_e4.cpp", "p2sr2_readonly"),
        ("cyber-llama", "tools/p2sr2-discovery-synthesis-rnd/run_p2sr2.cpp", "p2sr2_readonly"),
        ("cyber-llama", "tools/p2sr2-discovery-synthesis-rnd/test_p2sr2.cpp", "p2sr2_readonly"),
        ("cyber-llama", "tools/p2sr2-discovery-synthesis-rnd/PREREGISTRATION.md", "p2sr2_readonly"),
        ("cyber-harness", "reports/receipts/nextgen_p2_discovery_synthesis2_closure.json", "p2sr2_receipt_readonly"),
        ("cyber-llama", "src/cyber/weight_mobilizer.cpp", "provenance_source_weight_mobilizer"),
        ("cyber-llama", "src/cyber/hop_compiler.cpp", "provenance_source_hop_compiler"),
        ("cyber-llama", "tools/p2sr1-discovery-synthesis-rnd/p2sr1_e3.cpp", "provenance_source_p2sr1_e3"),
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
            errors.append(f"expected existing module missing: {repo}/{rel}")
    unchanged = None
    unchanged_p2sr2_files = []
    if p2sr2_receipt.is_file():
        old = json.loads(p2sr2_receipt.read_text(encoding="utf-8"))
        old_map = {(e["repo"], e["path"]): e["sha256"]
                   for e in old.get("existing_module_inventory", []) if "sha256" in e}
        checks = []
        for e in out:
            if "sha256" not in e:
                continue
            k = (e["repo"], e["path"])
            if k in old_map and not e["name"].endswith("_readonly"):
                match = old_map[k] == e["sha256"]
                checks.append({"repo": e["repo"], "path": e["path"],
                               "p2sr2_sha256": old_map[k], "current_sha256": e["sha256"],
                               "unchanged": match})
                if not match:
                    errors.append(f"existing module changed vs P2-SR2: {k}")
        old_files = {}
        for f in old.get("files", []):
            pth = f.get("path", "")
            old_files[Path(pth).name] = f.get("sha256")
        for e in out:
            if e["name"] != "p2sr2_readonly":
                continue
            base_name = Path(e["path"]).name
            claimed = old_files.get(base_name)
            match = claimed == e.get("sha256")
            unchanged_p2sr2_files.append({"repo": e["repo"], "path": e["path"],
                                          "p2sr2_sha256": claimed,
                                          "current_sha256": e.get("sha256"),
                                          "unchanged": match})
            if claimed is not None and not match:
                errors.append(f"P2-SR2 module changed vs P2-SR2 receipt: {e['path']}")
        unchanged = {"compared": len(checks), "all_unchanged": all(c["unchanged"] for c in checks),
                     "checks": checks,
                     "p2sr2_module_files_compared": len(unchanged_p2sr2_files),
                     "p2sr2_module_files_all_unchanged": all(c["unchanged"] for c in unchanged_p2sr2_files),
                     "p2sr2_module_file_checks": unchanged_p2sr2_files}
    return out, unchanged


def judge_repo_tu_recompile(llama: Path, expected: dict, errors: list):
    work = Path("/tmp/opencode/w13_nextgen_p2sr3/judge_repo_tu")
    work.mkdir(parents=True, exist_ok=True)
    srcs = [
        (llama / "tools/p2sr1-discovery-synthesis-rnd/p2sr1_common.cpp",
         [f"-I{llama / 'tools/p2sr1-discovery-synthesis-rnd'}"], True),
        (llama / "tools/p2sr2-discovery-synthesis-rnd/p2sr2_e4.cpp",
         [f"-I{llama / 'tools/p2sr1-discovery-synthesis-rnd'}",
          f"-I{llama / 'tools/p2sr2-discovery-synthesis-rnd'}"], True),
        (llama / "src/cyber/scientific_discovery.cpp",
         [f"-I{llama / 'include'}"], True),
    ]
    results = []
    for src, incs, _link in srcs:
        if not src.is_file():
            errors.append(f"judge repo TU source missing: {src}")
            results.append({"path": str(src), "compile_ok": False})
            continue
        copy = work / (src.name + ".copy.cpp")
        copy.write_bytes(src.read_bytes())
        obj = work / (src.stem + ".o")
        cmd = ["g++", "-std=c++17", "-O0", "-w", *incs, "-c", str(copy), "-o", str(obj)]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=40)
        ok = r.returncode == 0 and obj.is_file()
        results.append({"path": str(src), "compile_ok": ok,
                        "sha256": sha256_file(src), "judge_obj_sha256": sha256_file(obj) if ok else None})
        if not ok:
            errors.append(f"judge repo TU copy compile failed: {src}: {r.stderr[:200]}")
    probe_src = work / "judge_repo_probe_main.cpp"
    probe_bin = work / "judge_repo_probe_bin"
    probe_code = (
        '#include "cyber_llama/scientific_discovery.hpp"\n'
        '#include <cstdio>\n#include <vector>\n'
        'using namespace cyber_llama::scientific_discovery;\n'
        'int main(){\n'
        '  std::vector<Observation> obs;\n'
        '  for(int i=0;i<20;++i){ Observation o; o.value=3+2*i; obs.push_back(o); }\n'
        '  Config cfg; cfg.min_train=16; cfg.holdout=0; cfg.max_period=6; cfg.max_order=2;\n'
        '  cfg.max_nodes=1024; cfg.alpha=0.05; cfg.seed=12345;\n'
        '  cfg.preregistration="p2sr3-repo-tu-exec-probe-v1";\n'
        '  cfg.matched_control=false; cfg.control_replicates=0;\n'
        '  Result r = discover(obs, cfg);\n'
        '  std::printf("status=%d reason=%s best=%d best_kind=%d verified_receipt=%d\\n",\n'
        '    static_cast<int>(r.status), discovery_status_reason(r.status), r.best,\n'
        '    (r.best>=0)?static_cast<int>(r.hypotheses[static_cast<size_t>(r.best)].kind):-1,\n'
        '    verify_receipt(r.receipt)?1:0);\n'
        '  return 0; }\n'
    )
    probe_src.write_text(probe_code, encoding="utf-8")
    copy_sd = work / "scientific_discovery.cpp.copy.cpp"
    cmd = ["g++", "-std=c++17", "-O0", "-w", f"-I{llama / 'include'}", str(probe_src),
           str(copy_sd), "-o", str(probe_bin)]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=40)
    probe_ok = False
    probe_out = ""
    probe_sha = None
    if r.returncode == 0 and probe_bin.is_file():
        rr = subprocess.run([str(probe_bin)], capture_output=True, text=True, timeout=10)
        probe_out = rr.stdout.strip()
        probe_sha = sha256_bytes(probe_out.encode())
        probe_ok = rr.returncode == 0 and ("status=0" in probe_out or "status=-3" in probe_out) and "verified_receipt=1" in probe_out
    if not probe_ok:
        errors.append(f"judge copied scientific_discovery probe failed: {probe_out} / {r.stderr[:200]}")
    exp_ok = expected.get("exec_probe_ok")
    exp_tu = [bool(x.get("compile_ok")) for x in expected.get("tu_results", [])]
    if exp_ok != probe_ok:
        errors.append(f"driver/judge repo probe disagreement driver={exp_ok} judge={probe_ok}")
    if len(exp_tu) == len(results) and any(a != b["compile_ok"] for a, b in zip(exp_tu, results)):
        errors.append("driver/judge repo TU compile disagreement")
    return {"tu_results": results, "exec_probe_ok": probe_ok,
            "exec_probe_output": probe_out, "exec_probe_sha256": probe_sha,
            "matches_driver": exp_ok == probe_ok and len(exp_tu) == len(results) and
                              all(a == b["compile_ok"] for a, b in zip(exp_tu, results))}


def provenance_summary(e5_tasks, errors):
    out = []
    seen = {}
    for t in e5_tasks:
        p = Path(t["provenance_path"])
        if not p.is_file():
            errors.append(f"E5 provenance file missing: {p}")
            continue
        actual_sha = sha256_file(p)
        if actual_sha != t.get("provenance_sha256"):
            errors.append(f"E5 provenance sha mismatch task={t['task_id']} path={p}")
        line = None
        try:
            lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
            ln = t["provenance_line"]
            if 1 <= ln <= len(lines):
                line = lines[ln - 1]
        except Exception as exc:
            errors.append(f"E5 provenance read error {p}: {exc}")
        if line is None or t.get("provenance_snippet", "") not in line:
            errors.append(f"E5 provenance snippet not found at line {t['provenance_line']} of {p}")
        try:
            ast = parse_ast(t["target"])
            for grp, inkey, outkey in (("train", "train_in", "train_out"),
                                       ("probe", "probe_in", "probe_out"),
                                       ("held", "held_in", "held_out"),
                                       ("fuzz", "fuzz_in", "fuzz_out")):
                got = eval_list(ast, t[inkey])
                if got != t[outkey]:
                    errors.append(f"E5 target AST mismatch {t['task_id']} group={grp}")
        except Exception as exc:
            errors.append(f"E5 target AST parse/eval error {t['task_id']}: {exc}")
        if t["fixture"] not in seen:
            rec = {"fixture": t["fixture"], "path": t["provenance_path"],
                   "line": t["provenance_line"], "function": t.get("provenance_function", ""),
                   "snippet": t.get("provenance_snippet", ""), "sha256": actual_sha,
                   "bytes": p.stat().st_size, "target_cpp": t.get("target_cpp", "")}
            seen[t["fixture"]] = rec
            out.append(rec)
    return out


def oracle_summary(d):
    out = {"e1_synth": 0, "e1_repair": 0, "e1_hard": 0, "e2_law3": 0, "e5_realcode_compile": 0}
    for r in d["oracle_rows"]:
        s = r.get("suite", "")
        if s in out:
            out[s] += 1
    return out


def plan25_closure_status(harness: Path):
    p = harness / "reports/receipts/plan25_ledger_wiring_closure.json"
    reqs = []
    if p.is_file():
        d = json.loads(p.read_text(encoding="utf-8"))
        for r in d.get("requirement_before_after", []):
            reqs.append({"id": r.get("id"), "text": r.get("text"),
                         "status": r.get("after"), "remaining": r.get("remaining", ""),
                         "source": "plan25_receipt_readonly (unchanged by P2-SR3)"})
    return {
        "plan25_receipt_path": str(p),
        "plan25_receipt_sha256": sha256_file(p) if p.is_file() else None,
        "requirements": reqs,
        "EXP_25_01..05": {"status": "NODATA:not-closed-by-this-lane (R&D driver only; no production call path / canary)"},
        "p2sr3_demonstrated": {
            "real_compiler_runtime_oracle_on_standalone_cpp_fixtures": True,
            "copied_repo_tu_compile": True,
            "copied_repo_tu_runtime_probe": True,
            "full_repo_tu_test_suite_execution": False,
            "production_wiring_or_Exercised_Observed_claim": False,
        },
        "unchanged_requirements_count": len(reqs),
    }


def write_report(path: Path, conf: dict, analysis: dict):
    lines = []
    lines.append("# P2-SR3 — Phase-2/3 R&D: robust adaptive discovery/synthesis frontier + real-code compiler/runtime execution")
    lines.append("")
    lines.append("**Lane:** w13_nextgen_p2sr3 (subagent, 2026-12-24)  ")
    lines.append("**Repos:** `cyber-llama` (new owned module/driver/tests under `tools/p2sr3-discovery-synthesis-rnd/`; P2-SR1/P2-SR2/existing modules read-only) and `cyber-harness` (new judge/sealer, report, raw row copies, sealed closure receipt)  ")
    lines.append("**Closure receipt:** `reports/receipts/nextgen_p2_discovery_synthesis3_closure.json`  ")
    lines.append("**Evidence class:** OBSERVED-SYNTHETIC (E1/E2) + OBSERVED-COMPILER-RUNTIME (E5 real g++ compile/execute + copied repo TU compile/probe); no live LLM/GPU run; no quantum/physical-speedup claim; no production-wiring claim.  ")
    lines.append("**Status:** DEV diagnostic + two byte-identical CONFIRM runs + independent Python judge + release and ASan/UBSan tests; shared `build/` untouched; Make/CMake/plans/docs/provenance/fitness untouched; no existing sealed receipt/module modified; no commits.")
    lines.append("")
    v = analysis["verification"]
    lines.append(f"- Verification status: **{v['status']}**; errors: **{v['errors_count']}**; confirm byte-identical: **{v['confirm_runs_byte_identical']}**")
    lines.append(f"- CONFIRM raw sha256: `{v['confirm_a_sha256']}` (A==B); rows_sha256: `{v['confirm_rows_sha256']}`")
    lines.append(f"- DEV rows_sha256: `{v['dev_rows_sha256']}`")
    lines.append("")
    lines.append("## 0. Evidence boundary")
    lines.append("")
    lines.append("- Producer != judge: C++ driver `run_p2sr3` writes raw rows/tasks; separate Python judge re-parses/evaluates E1/E5 ASTs, re-verifies E2 suffix-16 values, independently compiles/executes unique claimed E5 candidate C++ expressions and fixture target C++ with g++, re-compiles copied repository TUs and executes a copied `scientific_discovery` probe, checks budgets/determinism/splits/arms/false-pass/oracle gates, and recomputes paired exact sign tests, 10k bootstrap 95% CIs and Holm corrections.")
    lines.append("- E5 is real compiler/runtime execution on 8 standalone micro-fixtures derived from owned source snippets (path:line, snippet, file SHA-256 recorded) plus copies of 3 owned TUs compiled and one copied TU executed as a probe in `/tmp/opencode/w13_nextgen_p2sr3/realcode/`. Full repository test-suite execution is NOT claimed (NODATA).")
    lines.append("- Pre-registration: `cyber-llama/tools/p2sr3-discovery-synthesis-rnd/PREREGISTRATION.md` (frozen before DEV/CONFIRM; Amendment 1 appended before CONFIRM: E2 shuffled-labels control gate excludes family 0 constant because deterministic shuffling is identity on constant labels; reported separately).")
    lines.append("")
    lines.append("## 1. Before / after")
    lines.append("")
    lines.append("| Area | Before (P2-SR2) | After (P2-SR3) |")
    lines.append("|---|---|---|")
    lines.append("| Portfolio/meta | static split collapse replicated; compound enum+repair negative B0 positive B1; meta adaptive negative B0; only B0/B1 | B0/B1/B2 + 10 harder AST-6..9 tasks; new regime/budget meta-controller; B0/B1/B2 exact rates, controls, non-inferiority, random-meta control, cross-family/cross-type transfer, cold-start 1/2/4/8 scaling |")
    lines.append("| Experience/transfer | E1 solved parity; E2 feature/cold priors strong at B3 | LOO family transfer, cross-type synth<->repair priors, cold-start scaling; E2 ontology hierarchical + ontology coldstart + LOO class-transfer priors; all with shuffled/no-verifier controls |")
    lines.append("| Verified repair/fuzz | probe oracle zero false pass but no fuzz/quickcheck | fuzz/quickcheck augmented-probe oracle on repair+meta+E5; false-pass safety vs no-verifier; independent oracle field consistency |")
    lines.append("| Grammar/law | 12 families train16/suffix8 | same 12 families extended to suffix-16 extrapolation + 5-class ontology law discovery with feature->class->family hierarchical prior |")
    lines.append("| Real-code E5 | semi-synthetic AST fixtures only; no repo TU execution | real g++ compile+process runtime oracle on 16 standalone fixtures/split + 91 unique candidate binaries compiled (driver) + judge independent compile/run; copied repo TUs compiled and copied scientific_discovery TU executed |")
    lines.append("| Wiring/Plan25 | NODATA:no-production-wiring; EXP-25 not closed | unchanged honestly: NODATA:no-production-wiring, unregistered private build, Plan 25 EXP-25-01..05 not closed; statuses copied/sealed read-only |")
    lines.append("")
    lines.append("## 2. Configuration / artifacts")
    lines.append("")
    lines.append(f"- Tasks: {v['task_counts']}")
    lines.append(f"- Rows reverified CONFIRM: {v['rows_reverified_confirm']}; DEV: {v['rows_reverified_dev']}")
    lines.append(f"- E5 compiler judge result: {analysis.get('e5_compiler_verification')} (runtime_mismatches counts expected runtime mismatches of claimed but false/no-verifier candidates; any mismatch on a verified claim is a judge error and errors==0 above)")
    lines.append(f"- Tests: release={v['tests_release']} ; asan_ubsan={v['tests_asan_ubsan']}")
    lines.append("")
    lines.append("## 3. Hypothesis verdicts (CONFIRM)")
    lines.append("")
    lines.append("| Hypothesis | Overall | Components |")
    lines.append("|---|---|---|")
    for hyp, hv in sorted(analysis["results"]["hypothesis_verdicts"].items()):
        comps = "; ".join(f"{c['id']}={c['verdict']} (d={c['delta']:.3f})" for c in hv["components"])
        lines.append(f"| {hyp} | **{hv['overall']}** | {comps} |")
    lines.append("")
    lines.append("## 4. Primary paired contrasts")
    lines.append("")
    lines.append("| Test | Hyp | Suite | Lvl | Arm vs control | Metric | Delta | 95% CI | p | p_holm | Verdict |")
    lines.append("|---|---|---|---:|---|---|---:|---|---:|---:|---|")
    for t in analysis["results"]["paired_tests"]:
        if not t.get("primary_holm"):
            continue
        ph = t.get("p_holm")
        lines.append(f"| `{t['id']}` | {t['hypothesis']} | {t['suite']} | {t['budget_level']} | `{t['arm']}` vs `{t['control']}` | {t['metric']} | {t['delta']:.3f} | [{t['ci_low']:.3f}, {t['ci_high']:.3f}] | {t.get('p_sign_two_sided',0):.3g} | {(ph if ph is not None else 0):.3g} | {t['verdict']} |")
    lines.append("")
    lines.append("## 5. Control gates")
    lines.append("")
    lines.append("| Gate | Observed | Criterion | Passed |")
    lines.append("|---|---:|---|---|")
    for c in analysis["results"]["control_gates"]:
        lines.append(f"| `{c['id']}` | {c['observed']} | {c['criterion']} | {c['passed']} |")
    lines.append("")
    lines.append("## 6. Arm summary (CONFIRM)")
    lines.append("")
    lines.append("| Suite | Lvl | Arm | n | verified | false_pass | mean_props | mean_ops | compile_ok | runtime_ok | oracle_rej |")
    lines.append("|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for a in analysis["results"]["arm_summary"]:
        if a["suite"] == "e5_realcode_compile":
            extra = f" {a.get('compile_ok_rate',0):.2f} | {a.get('runtime_ok_rate',0):.2f} | {a.get('oracle_rejected_count',0)} |"
        else:
            extra = " | | |"
        lines.append(f"| {a['suite']} | {a['budget_level']} | `{a['arm']}` | {a['n']} | {a['verified_rate']:.3f} | {a['false_pass_rate']:.3f} | {a['mean_proposals']:.1f} | {a['mean_node_ops']:.0f} |{extra}")
    lines.append("")
    lines.append("## 7. Limits / NODATA")
    lines.append("")
    for lim in analysis["limits_and_nodata"]:
        lines.append(f"- {lim}")
    lines.append("")
    lines.append("## 8. Plan 25 status (exact, read-only)")
    lines.append("")
    p25 = analysis.get("plan25_evidence_closure", {})
    lines.append(f"- Plan25 receipt: `{p25.get('plan25_receipt_path')}` sha256 `{p25.get('plan25_receipt_sha256')}`")
    lines.append(f"- EXP-25-01..05: {p25.get('EXP_25_01..05', {}).get('status')}")
    lines.append(f"- Requirements copied unchanged: {p25.get('unchanged_requirements_count')}; P2-SR3 demonstrated: {p25.get('p2sr3_demonstrated')}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def assemble(args, conf, analysis):
    harness = Path(args.repo_harness)
    llama = Path(args.repo_llama)
    receipt = {}
    receipt["schema"] = "cyber.nextgen_p2_discovery_synthesis3_closure.v1"
    receipt["plan"] = ("Phase-2/3 P2-SR3: adaptive regime-aware synthesis/repair portfolio across B0/B1/B2 + harder tasks; real g++ compiler/runtime oracle E5; fuzz/quickcheck verified repair; experience transfer/cold-start; ontology law discovery + suffix-16 extrapolation; Plan25 exact status")
    receipt["lane"] = "w13_nextgen_p2sr3"
    receipt["agent"] = "opencode-subagent"
    receipt["generated_utc"] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    receipt["scope"] = (
        "Phase-2/3 deterministic CPU R&D benchmark: E1 adaptive regime/budget meta-controller "
        "(B0/B1/B2), harder AST-6..9 suite, fuzz/quickcheck oracle, transfer/cold-start priors, "
        "no-verifier safety controls; E1 repair adaptive/fuzz variants; E2 long-suffix-16 "
        "extrapolation and 5-class ontology hierarchical law discovery with LOO transfer and "
        "shuffled/no-verifier/existing-module controls; E5 real compiler/runtime verification "
        "(g++ compile+execute of real-code-derived standalone C++ micro-fixtures and independent "
        "judge re-compile/run) plus copied repo TU compile and copied scientific_discovery TU "
        "runtime probe. DEV/CONFIRM, 3 seeds, equal budgets, independent Python judge, paired "
        "stats/Holm, sealed closure receipt. No live model/GPU run; no production wiring claim.")
    receipt["claims"] = {
        "classical_cpu_only": True,
        "synthetic_deterministic_fixtures": True,
        "e5_real_code_derived_standalone_cpp_fixtures": True,
        "e5_real_gpp_compile_and_runtime_oracle_executed": True,
        "judge_independent_gpp_compile_and_runtime_reverified": True,
        "repository_tu_copies_compiled": True,
        "repository_tu_copy_runtime_probe_executed": True,
        "full_repository_tu_test_suite_executed": False,
        "live_model_run": False,
        "quantum_speedup_claimed": False,
        "physical_spacetime_or_time_crystal_claimed": False,
        "production_wiring_claimed": False,
        "existing_modules_modified": False,
        "shared_build_touched": False,
        "no_commits_made": True,
        "no_retirement_from_single_negative": True,
        "evidence_class": "OBSERVED-SYNTHETIC + OBSERVED-COMPILER-RUNTIME (private deterministic C++ driver + g++; independent Python judge re-verification and independent g++ compile/run)",
    }
    receipt["repo"] = {"cyber-llama": git_info(llama), "cyber-harness": git_info(harness)}
    gxx = subprocess.run(["g++", "--version"], capture_output=True, text=True)
    receipt["environment"] = {
        "host_platform": "x86_64 Linux",
        "compiler": gxx.stdout.splitlines()[0] if gxx.returncode == 0 and gxx.stdout else "unknown",
        "private_build_dir": "/tmp/opencode/w13_nextgen_p2sr3/build",
        "e5_workdir": "/tmp/opencode/w13_nextgen_p2sr3/realcode/",
        "judge_compile_dir": "/tmp/opencode/w13_nextgen_p2sr3/judge_compile/",
        "policy": "private build only; nice 10; max -j2/-j4; no shared build/; no Make/CMake edits; no commits; fixture/TU copies in /tmp only",
    }
    receipt["producer_judge"] = {
        "producer_plane": "L3_cognition_RnD_P2SR3_CppDriver",
        "judge_plane": "L5_verification_independent_python_judge_plus_independent_gpp",
        "producer_artifacts": ["p2sr3.hpp", "p2sr3_e1.cpp", "p2sr3_e2.cpp", "p2sr3_e5.cpp",
                               "run_p2sr3.cpp", "test_p2sr3.cpp"],
        "read_only_linked_primitives": ["p2sr1_common.cpp", "p2sr1_e1.cpp", "p2sr1_e2.cpp",
                                        "p2sr1_e3.cpp", "p2sr2_e1.cpp", "p2sr2_e2.cpp",
                                        "p2sr2_e4.cpp", "src/cyber/scientific_discovery.cpp"],
        "judge_artifact": "scripts/verify/nextgen_p2_discovery_synthesis3_judge.py",
        "independence": (
            "Judge never imports/calls the C++ producer. It re-parses and evaluates E1/E5 claimed "
            "program ASTs independently in Python against train/probe/held/fuzz specs, re-checks "
            "E2 predicted suffixes (length 16) against task values, independently translates and "
            "g++-compiles/executes unique claimed E5 candidate expressions and all E5 target_cpp "
            "fixtures comparing runtime outputs to independent Python expectations, re-compiles "
            "copied owned repo TUs and executes a copied scientific_discovery probe, verifies "
            "budgets/determinism/split disjointness/arm completeness/false-pass/control/oracle "
            "gates, compares existing module hashes to P2-SR2, and recomputes all paired "
            "statistics and Holm corrections."),
    }
    prereg = Path(args.prereg)
    receipt["preregistration"] = {
        "path": "cyber-llama/tools/p2sr3-discovery-synthesis-rnd/PREREGISTRATION.md",
        "abs_path": str(prereg.resolve()),
        "sha256": sha256_file(prereg),
        "bytes": prereg.stat().st_size,
        "amendments": [
            {"id": "Amendment 1", "appended_after_DEV_before_CONFIRM": True,
             "summary": "E2 shuffled_labels_control control gate excludes family 0 constant tasks (deterministic label shuffle is identity on constant sequences and inherently predicts them; DEV showed non-constant rate 0.000, constant 1.000). Non-constant gate <=0.05 retained; constant-rate reported separately. No arm/mechanism/budget/threshold other than this gate scope changed before CONFIRM."},
        ],
    }
    receipt["existing_module_inventory"] = analysis["existing_module_inventory"]
    receipt["existing_modules_unchanged_vs_p2sr2"] = analysis["existing_modules_unchanged_vs_p2sr2"]
    receipt["before_after"] = {
        "before": {
            "p2sr2_state": "P2-SR2 sealed receipt observed: static portfolio split collapse replicated; compound enum+repair negative B0 (-0.219) positive B1 (+.062); restart-hedged/meta negative B0; E1 experience solved parity; E2 12-family suffix-8 feature prior .833/.250 and coldstart .611; repair verified .813/.906; no-verifier repair fp +.188 B0; E4 semi-synthetic fixtures only; repository TUs not executed; no fuzz/quickcheck oracle; no B2/harder suite; ontology prior absent; Plan25 EXP-25 not closed.",
            "plan25_exp_status": "EXP-25-01..05 still NODATA/unclosed; unchanged here.",
            "existing_modules_modified": False,
        },
        "after": {
            "new_owned_module_driver_tests": "cyber-llama/tools/p2sr3-discovery-synthesis-rnd/{p2sr3.hpp,p2sr3_e1.cpp,p2sr3_e2.cpp,p2sr3_e5.cpp,run_p2sr3.cpp,test_p2sr3.cpp,PREREGISTRATION.md}",
            "new_judge_and_sealer": "cyber-harness/scripts/verify/{nextgen_p2_discovery_synthesis3_judge.py,seal_nextgen_p2_discovery_synthesis3_closure.py}",
            "raw_rows_persisted": "reports/audits/nextgen_p2_discovery_synthesis3_rows_dev.json + ..._rows_confirm.json",
            "new_evidence": "E1 regime/budget meta across B0/B1/B2 + hard AST-6..9 suite; fuzz/quickcheck probe oracle for repair/meta; transfer LOO/cross-type/cold-start scaling; E2 suffix-16 extrapolation + ontology hierarchical/coldstart/LOO priors; E5 real g++ compiler/runtime oracle on 8 real-code-derived standalone fixtures + judge independent compile/run + copied repo TU compile and copied scientific_discovery TU runtime probe.",
            "existing_modules_modified": False,
            "production_wiring": "NODATA:no-production-call-path (R&D driver + private g++ harness only; Make/CMake untouched; no Exercised+Observed claim)",
            "registration_needed": True,
        },
    }
    receipt["config"] = conf["config"]
    receipt["experience"] = conf["experience"]
    receipt["verification"] = analysis["verification"]
    receipt["results"] = analysis["results"]
    receipt["oracle_summary"] = analysis["oracle_summary"]
    receipt["provenance_e5"] = analysis["provenance_e5"]
    receipt["e5_compiler_verification"] = analysis["e5_compiler_verification"]
    receipt["repo_tu_verification"] = analysis["repo_tu_verification"]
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
    receipt["payload_sha256_canonicalization"] = (
        "json sort_keys=true separators=(',',':') ensure_ascii=false over the receipt object without payload_sha256")
    return receipt


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--confirm-a", type=Path, default=Path("/tmp/opencode/w13_nextgen_p2sr3/data/confirm_a.json"))
    ap.add_argument("--confirm-b", type=Path, default=Path("/tmp/opencode/w13_nextgen_p2sr3/data/confirm_b.json"))
    ap.add_argument("--dev", type=Path, default=Path("/tmp/opencode/w13_nextgen_p2sr3/data/results_dev.json"))
    ap.add_argument("--prereg", type=Path, default=Path("/home/mike/Documents/Github/cyber-llama/tools/p2sr3-discovery-synthesis-rnd/PREREGISTRATION.md"))
    ap.add_argument("--repo-llama", type=Path, default=Path("/home/mike/Documents/Github/cyber-llama"))
    ap.add_argument("--repo-harness", type=Path, default=Path("/home/mike/Documents/Github/cyber-harness"))
    ap.add_argument("--tests-release-log", type=Path, default=Path("/tmp/opencode/w13_nextgen_p2sr3/logs/test_release.log"))
    ap.add_argument("--tests-asan-log", type=Path, default=Path("/tmp/opencode/w13_nextgen_p2sr3/logs/test_asan.log"))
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
    e5_tasks = {t["task_id"]: t for t in data["a"]["e5_tasks"]}
    d_e1_tasks = {t["task_id"]: t for t in data["dev"]["e1_tasks"]}
    d_e2_tasks = {t["task_id"]: t for t in data["dev"]["e2_tasks"]}
    d_e5_tasks = {t["task_id"]: t for t in data["dev"]["e5_tasks"]}
    checked_c = {
        "e1_rows_ast_reverified": e1_verify_rows(e1_tasks, data["a"]["rows"], errors,
                                                 ("e1_synth", "e1_repair", "e1_hard")),
        "e2_rows_reverified": e2_verify_rows(e2_tasks, data["a"]["rows"], errors),
        "e5_rows_ast_reverified": e1_verify_rows(e5_tasks, data["a"]["rows"], errors,
                                                 ("e5_realcode_compile",)),
    }
    checked_d = {
        "e1_rows_ast_reverified": e1_verify_rows(d_e1_tasks, data["dev"]["rows"], errors,
                                                 ("e1_synth", "e1_repair", "e1_hard")),
        "e2_rows_reverified": e2_verify_rows(d_e2_tasks, data["dev"]["rows"], errors),
        "e5_rows_ast_reverified": e1_verify_rows(d_e5_tasks, data["dev"]["rows"], errors,
                                                 ("e5_realcode_compile",)),
    }
    e5_compiler = judge_e5_compile(e5_tasks, data["a"]["rows"], errors)
    prov = provenance_summary(data["a"]["e5_tasks"], errors)
    repo_tu_judge = judge_repo_tu_recompile(args.repo_llama, data["a"]["repo_tu_compile"], errors)

    results = evaluate_tests(data["a"]["rows"], errors)
    hyp = hypothesis_verdicts(results)
    arm_summary, family_summary = aggregate(data["a"]["rows"])

    controls = []
    def control_gate(gid, desc, suite, level, arm, control, metric, mode, threshold):
        st = None
        if mode == "rate_le":
            vals = [r for r in data["a"]["rows"] if r["suite"] == suite and r["arm"] == arm
                    and r["budget_level"] == level]
            if arm == "shuffled_labels_control":
                vals = [r for r in vals if r["family"] != 0]
            rate = sum(1 for r in vals if r["verified_solved"]) / len(vals) if vals else 0.0
            passed = rate <= threshold
            observed = rate
            st = {"n_rows": len(vals), "rate": rate}
            text = f"verified_rate <= {threshold}"
        elif mode == "rate_ge":
            vals = [r for r in data["a"]["rows"] if r["suite"] == suite and r["arm"] == arm
                    and r["budget_level"] == level]
            rate = sum(1 for r in vals if r["verified_solved"]) / len(vals) if vals else 0.0
            passed = rate >= threshold
            observed = rate
            st = {"n_rows": len(vals), "rate": rate}
            text = f"verified_rate >= {threshold}"
        else:
            st = paired_stats(data["a"]["rows"], suite, level, arm, control, metric)
            if mode == "delta_lt":
                passed = st is not None and st["delta"] < threshold
                observed = st["delta"] if st else None
                text = f"delta < {threshold}"
            else:
                raise ValueError(mode)
        if not passed:
            errors.append(f"control gate failed {gid}: observed={observed} criterion={text}")
        controls.append({"id": gid, "description": desc, "criterion": text,
                         "observed": observed, "passed": bool(passed), "stats": st})

    control_gate("HE2_shufexp_B3", "shuffled_experience_law must not beat experience_feature_law by >=0.05",
                 "e2_law3", 0, "shuffled_experience_law", "experience_feature_law", "verified", "delta_lt", 0.05)
    for lvl, tag in ((0, "L0"), (1, "L1")):
        control_gate(f"HE2_shuf_labels_nonconst_{tag}", "E2 shuffled_labels_control non-constant verified rate <=0.05",
                     "e2_law3", lvl, "shuffled_labels_control", "shuffled_labels_control", "verified",
                     "rate_le", 0.05)
    e5_bad_gate = 0
    e5_target_bad = 0
    for r in data["a"]["rows"]:
        if r["suite"] != "e5_realcode_compile":
            continue
        if r["claimed_solved"] and r["arm"].endswith("_verified"):
            if not (r.get("compile_ok") and r.get("runtime_ok") and r.get("target_ok") and
                    r.get("train_runtime_ok") and r.get("probe_runtime_ok") and
                    r.get("fuzz_runtime_ok") and r.get("oracle_checks", 0) >= 44):
                e5_bad_gate += 1
        if r.get("program_text") and not r.get("target_ok"):
            e5_target_bad += 1
    if e5_bad_gate:
        errors.append(f"E5 oracle field gate failed on {e5_bad_gate} claimed verified rows")
    if e5_target_bad:
        errors.append(f"E5 target_ok false on {e5_target_bad} rows with a candidate")
    controls.append({"id": "HE5_oracle_row_fields", "description": "every claimed compiler-verified E5 row satisfies compile/runtime/target/train/probe/fuzz gate and oracle_checks>=44",
                     "criterion": "violations == 0", "observed": e5_bad_gate,
                     "passed": e5_bad_gate == 0, "stats": {"violations": e5_bad_gate}})
    controls.append({"id": "HE5_target_ok_all_candidates", "description": "every E5 row with a candidate has target_ok true",
                     "criterion": "violations == 0", "observed": e5_target_bad,
                     "passed": e5_target_bad == 0, "stats": {"violations": e5_target_bad}})
    repo_ok = bool(data["a"]["repo_tu_compile"].get("exec_probe_ok")) and all(
        t.get("compile_ok") for t in data["a"]["repo_tu_compile"].get("tu_results", [])) and \
        bool(repo_tu_judge["matches_driver"])
    if not repo_ok:
        errors.append("repo TU compile/exec probe gate failed or driver/judge disagree")
    controls.append({"id": "HE5_repo_tu_compile_probe", "description": "driver+judge copies of repo TUs compile and copied scientific_discovery TU probe executes with valid receipt",
                     "criterion": "all compile_ok and probe ok and driver==judge",
                     "observed": repo_ok, "passed": bool(repo_ok),
                     "stats": {"driver": data["a"]["repo_tu_compile"], "judge": repo_tu_judge}})
    prov_ok = len(prov) == 8
    if not prov_ok:
        errors.append("E5 provenance fixture coverage != 8")
    controls.append({"id": "HE5_provenance_anchors", "description": "8 E5 fixtures with existing files, matching SHA-256, exact snippet line anchors, target AST matching all spec groups",
                     "criterion": "fixtures == 8 and no provenance errors",
                     "observed": len(prov), "passed": prov_ok, "stats": {"fixtures": len(prov)}})

    inv, unchanged = build_existing_inventory(args.repo_llama, args.repo_harness, errors,
                                              args.repo_harness / "reports/receipts/nextgen_p2_discovery_synthesis2_closure.json")
    tests_release = parse_test_log(args.tests_release_log)
    tests_asan = parse_test_log(args.tests_asan_log)
    if tests_release.get("failed") not in (0, None):
        errors.append("release tests failed")
    if tests_asan.get("failed") not in (0, None):
        errors.append("asan tests failed")
    if tests_release.get("passed") is None:
        errors.append("release test log missing/unparseable")
    if tests_asan.get("passed") is None:
        errors.append("asan test log missing/unparseable")
    oracle = oracle_summary(data["a"])
    plan25 = plan25_closure_status(args.repo_harness)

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
            "e1_hard_tasks": sum(1 for t in data["a"]["e1_tasks"] if t["suite"] == "e1_hard"),
            "e2_tasks": len(data["a"]["e2_tasks"]),
            "e5_tasks": len(data["a"]["e5_tasks"]),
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
        "existing_modules_unchanged_vs_p2sr2": (unchanged or {}).get("all_unchanged"),
        "p2sr2_module_files_all_unchanged": (unchanged or {}).get("p2sr2_module_files_all_unchanged"),
        "control_gates_passed": sum(1 for c in controls if c["passed"]),
        "control_gates_total": len(controls),
    }

    build_info = {
        "private_dir": "/tmp/opencode/w13_nextgen_p2sr3/build",
        "commands": [
            "g++ -std=c++17 -O3 -Wall -Wextra -Werror -Iinclude -Itools/p2sr1-discovery-synthesis-rnd -Itools/p2sr2-discovery-synthesis-rnd -Itools/p2sr3-discovery-synthesis-rnd -c <each p2sr1/p2sr2 source + p2sr3 source + scientific_discovery.cpp>",
            "g++ -std=c++17 -O3 ... -o build/run_p2sr3",
            "g++ -std=c++17 -O3 ... -o build/test_p2sr3",
            "g++ -std=c++17 -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined ... -o build/test_p2sr3_asan",
        ],
        "linkage": "P2-SR1/P2-SR2 sources and existing src/cyber/scientific_discovery.cpp compiled READ-ONLY into private objects; no existing source edited; E5 fixtures/copies/g++ outputs only under /tmp/opencode/w13_nextgen_p2sr3/realcode/",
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
        "All new evidence is deterministic CPU (private build) + real g++ compile/execute of standalone C++ micro-fixtures; no live LLM/GPU run, no production-wiring claim, no quantum/physical-speedup claim.",
        "E1/E2/E5 held-out verification is finite behavioral generalization over bounded DSL/spec sizes (E1/E5 train 12 / probe 8 / fuzz 8 / held 16; E2 train 16 / suffix 16 over 12 fixed integer families); not an infinite-domain proof.",
        "E5 fixtures are real-code-derived standalone C++ micro-tasks whose target snippets are adapted from owned sources with exact path:line/snippet/SHA-256 provenance; copies of 3 owned repository translation units were compiled and one copied scientific_discovery TU was linked+executed as a probe, but the full repository translation-unit/test suite was NOT executed (NODATA: full-repo-tu-suite).",
        "E5 compiler oracle uses a deterministic per-process compile cache; cache hits still execute the compiled binary on all task vectors. Raw rows contain deterministic compiler/harness fields, not wall-clock timings.",
        "E2 ontology classes/families are fixed integer grammars; the existing_scientific_discovery arm supports only its 7-family grammar, so its score partly reflects grammar coverage; suffix-16 generation extends P2-SR2 values using true laws verified to reproduce all 24 base values exactly (tasks whose extension overflowed int64 were filled from a disjoint extra corpus root).",
        "Fuzz/quickcheck oracle examples are deterministic fresh inputs outside train/probe/held generated from the target oracle; they reduce finite-spec overfit candidates (false pass) but remain finite-sample.",
        "Experience/transfer/cold-start priors are learned from disjoint synthetic corpus roots (9311-9315, 9401-9402); no CONFIRM-based tuning. Dev diagnostics led only to Amendment 1 (shuffled-label constant-family gate exclusion) before any CONFIRM run.",
        "No registration in Make/CMake/provenance/fitness was made (lane rules); new test/driver are private-build only (NODATA:unregistered-private-build).",
        "Existing modules and sealed P2-SR1/P2-SR2 receipts were not modified; hashes are compared/recorded in existing_module_inventory and existing_modules_unchanged_vs_p2sr2.",
    ]
    nodata = [
        {"item": "live_model_generation_or_self_improvement", "status": "NODATA:no-live-model-run"},
        {"item": "production_call_path", "status": "NODATA:no-production-wiring (R&D driver + private g++ harness only)"},
        {"item": "make_cmake_registration", "status": "NODATA:unregistered-private-build"},
        {"item": "plan25_EXP-25-01..05_closure", "status": "NODATA:not-closed-by-this-lane (read-only plan25 statuses copied; production canary absent)"},
        {"item": "full_repository_translation_unit_test_suite_execution", "status": "NODATA:only-three-copied-TUs-compiled-and-one-copied-TU-probe-executed"},
        {"item": "existing_module_unit_tests_rerun", "status": "NODATA:not-rerun-this-lane (P2-SR1/P2-SR2 receipt logs; modules hash-invariant vs P2-SR2)"},
        {"item": "e1_oracle_exhaustive_search", "status": "NODATA:combinatorially-intractable-full-dsl (target-known ceiling recorded instead)"},
    ]
    registration_needs = [
        "Register cyber-llama/tools/p2sr3-discovery-synthesis-rnd test/driver in tests/CMakeLists or Makefile/provenance/fitness rows in a separate lane allowed to edit build/provenance files.",
        "If promoting adaptive meta/transfer priors/ontology priors/fuzz oracle/E5 compiler-runtime verification into production discovery/repair paths, add a production call path + canary + Exercised+Observed evidence and independent judge (Plan 25/29), plus live-model A/B with matched budgets.",
        "If E5-like real-code verification is promoted, integrate fixture provenance/snippet hash checks and private compile isolation in CI; do not claim full repo TU execution without running the actual repository test suite.",
    ]
    next_hypotheses = [
        "E1: learned/cross-validated regime thresholds and budget-adaptive repair handoff on larger AST sizes; meta-controller ablations to isolate feature vs budget vs probe/fuzz effects; B3 frontiers; multiple partial repair starts.",
        "E1 experience: structured subexpression/macro cache keyed by spec signature with probed cache acceptance; richer cross-family corpora and leave-one-family-out transfer; calibrated cold-start curriculum.",
        "E2: learned ontology rule extraction with held-out rule accuracy and abstention; noisy sequences / missing values; longer suffix-32; compare existing module under same grammar adapter; nonlinear product/sum recurrences.",
        "E5: capture actual git-history/real repo edits as repair tasks, compile+run full repository unit tests on copies, add sanitizer/UB runtime oracle, larger standalone real-function extraction with automatic provenance/ABI isolation, and test E5 compiler oracle cost/latency Pareto.",
        "Repair: counterexample-driven localization with generated property tests; minimal-edit preference; multi-edit diversity under tight node_ops; no-verifier false-pass prevention with fail-closed abstention.",
        "Cross-suite: test whether regime-aware meta/scheduling and fuzz-verified oracle generalize to E3 policy search and to ontology-guided discovery over harness receipts.",
    ]

    tool_dir = Path("/home/mike/Documents/Github/cyber-llama/tools/p2sr3-discovery-synthesis-rnd")
    harness_dir = Path("/home/mike/Documents/Github/cyber-harness")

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
        "provenance_e5": prov,
        "e5_compiler_verification": e5_compiler,
        "repo_tu_verification": {"driver": data["a"]["repo_tu_compile"], "judge": repo_tu_judge},
        "plan25_evidence_closure": plan25,
        "tests": {"release": tests_release, "asan_ubsan": tests_asan,
                  "release_log_sha256": tests_release.get("sha256"),
                  "asan_log_sha256": tests_asan.get("sha256")},
        "raw_artifacts": raw_artifacts,
        "build": build_info,
        "existing_module_inventory": inv,
        "existing_modules_unchanged_vs_p2sr2": unchanged,
        "limits_and_nodata": limits + [f"NODATA: {n['item']} -> {n['status']}" for n in nodata],
        "nodata": nodata,
        "registration_needs": registration_needs,
        "next_hypotheses": next_hypotheses,
        "files": [],
    }
    if args.report is not None:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        write_report(args.report, data["a"], analysis)
    files = []
    def add_file(path: Path, role: str, repo_root):
        if path.is_file():
            files.append(file_meta(path, role, repo_root))
    for name, role in [("p2sr3.hpp", "owned_module_header"),
                       ("p2sr3_e1.cpp", "owned_module_e1"),
                       ("p2sr3_e2.cpp", "owned_module_e2"),
                       ("p2sr3_e5.cpp", "owned_module_e5"),
                       ("run_p2sr3.cpp", "owned_driver"),
                       ("test_p2sr3.cpp", "owned_tests_cutwires"),
                       ("PREREGISTRATION.md", "frozen_preregistration_and_amendments")]:
        add_file(tool_dir / name, role, None)
    add_file(harness_dir / "scripts/verify/nextgen_p2_discovery_synthesis3_judge.py", "independent_judge", args.repo_harness)
    add_file(harness_dir / "scripts/verify/seal_nextgen_p2_discovery_synthesis3_closure.py", "sealer_verifier", args.repo_harness)
    if args.report is not None:
        add_file(args.report, "audit_report", args.repo_harness)
    for p in [harness_dir / "reports/audits/nextgen_p2_discovery_synthesis3_rows_dev.json",
              harness_dir / "reports/audits/nextgen_p2_discovery_synthesis3_rows_confirm.json"]:
        add_file(p, "raw_rows_artifact_copy", args.repo_harness)
    for p, role in [(args.tests_release_log, "test_log_release"),
                    (args.tests_asan_log, "test_log_asan_ubsan")]:
        add_file(p, role, None)
    analysis["files"] = files
    out_analysis = {
        "verification": verification, "oracle_summary": oracle, "tests": analysis["tests"],
        "results": analysis["results"], "limits": limits, "nodata": nodata,
        "provenance_e5": prov, "config": data["a"]["config"],
        "experience": data["a"]["experience"],
        "e5_compiler_verification": e5_compiler,
        "repo_tu_verification": analysis["repo_tu_verification"],
        "plan25_evidence_closure": plan25,
        "existing_modules_unchanged_vs_p2sr2": unchanged,
    }
    if args.out_analysis:
        args.out_analysis.parent.mkdir(parents=True, exist_ok=True)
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
        "e5_compiler": e5_compiler,
    }, indent=2))
    if errors:
        print("ERRORS:", json.dumps(errors[:20], indent=2))
    return 0 if not errors else 3


if __name__ == "__main__":
    raise SystemExit(main())
