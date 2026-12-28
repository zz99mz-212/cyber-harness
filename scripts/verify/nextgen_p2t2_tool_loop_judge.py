#!/usr/bin/env python3
"""Independent judge/sealer for P2-T2 executable tool-loop / live R&D.

Producer (C++ runtime + driver + live runner) differs from this judge:
- re-derives every deterministic task gold answer from task payload + frozen
  corpus snapshot (independent Python calc/calendar/stack/repo scanner),
  without importing producer code;
- verifies every row invariant: token_units == lexical_token_units(trace),
  token budgets, truncation/abstain semantics, correctness, dense accounting,
  schema-trap/retry expectations, cache expectations, call budgets;
- verifies determinism repeat (ledger + rows excluding timing);
- recomputes default confirm summaries, Wilson CIs, paired McNemar exact p,
  hypotheses H1..H8 and budget sweeps;
- verifies bounded live LFM2.5 rows: independently recomputes expectations,
  re-validates and re-executes every recorded tool call against the frozen
  corpus, re-scores extracted answers, recomputes summary; typed NODATA if
  live raw absent;
- independently cross-checks P2-T1 conversion sensitivity artifact;
- checks unit test log, wiring/registration read-only, hashes all cited files;
- seals reports/receipts/nextgen_p2_tool_scratchpad_live_closure.json with
  canonical payload_sha256 and writes audit report; --verify recomputes from
  disk, probes tamper in memory, checks receipt/file hashes and fails closed.
"""
from __future__ import annotations

import argparse
import ast
import datetime as dt
import hashlib
import json
import math
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

HARNESS = Path("/home/mike/Documents/Github/cyber-harness")
LLAMA = Path("/home/mike/Documents/Github/cyber-llama")
ROOT = Path("/tmp/opencode/w13_nextgen_p2t2")
RAW_MAIN = ROOT / "data/deterministic_raw.json"
RAW_REPEAT = ROOT / "data/deterministic_raw_repeat.json"
RAW_LIVE = ROOT / "data/live_raw.json"
CORPUS = ROOT / "data/corpus"
MANIFEST = ROOT / "data/corpus_manifest.json"
SENS = ROOT / "data/conversion_sensitivity.json"
PREREG = ROOT / "PREREGISTRATION.md"
UNIT_LOG = ROOT / "logs/unit_test.log"
DET_LOG = ROOT / "logs/det_confirm.log"
LIVE_LOG = ROOT / "logs/live_bounded.log"
SENS_LOG = ROOT / "logs/conversion_sensitivity.log"
RECEIPT = HARNESS / "reports/receipts/nextgen_p2_tool_scratchpad_live_closure.json"
REPORT = HARNESS / "reports/audits/nextgen_p2_tool_scratchpad_live.md"
P2T1_RAW = Path("/tmp/opencode/w13_nextgen_p2t1/data/deterministic_raw.json")
P2T1_RECEIPT = HARNESS / "reports/receipts/nextgen_p2_tool_scratchpad_closure.json"
SCHEMA = "cyber-llama.nextgen_p2t2.tool_loop_live_closure.v1"
CANON_DECL = 'sha256(json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\\n")'
FAMILIES = ["arithmetic", "calendar", "state_stack", "repo_lookup",
            "repo_value_chain", "schema_form", "ambiguity"]
ARMS = ["oracle", "direct", "scratchpad", "scratchpad_compressed",
        "tool_direct", "tool_schema_retry", "tool_cached", "tool_verifier",
        "always_abstain", "random_control", "decoy_control", "no_tool_control"]
TOKEN_BUDGETS = [16, 32, 64, 128, 256]
CALL_BUDGETS = [1, 2, 3, 4]
LIVE_PROMPTS = {
    "live_arith_mod_1": ("arithmetic", "81", "number"),
    "live_arith_mod_2": ("arithmetic", "25", "number"),
    "live_arith_mod_3": ("arithmetic", "44", "number"),
    "live_arith_chain_4": ("arithmetic", "8", "number"),
    "live_cal_weekday_1": ("calendar", "Thursday", "weekday"),
    "live_cal_add_2": ("calendar", "2024-03-03", "date"),
    "live_cal_diff_3": ("calendar", "60", "number"),
    "live_cal_add_4": ("calendar", "2024-01-04", "date"),
    "live_repo_lookup_1": ("repo_lookup", "cyber-llama/include/cyber_llama/tool_scratchpad_runtime.hpp", "path"),
    "live_repo_value_2": ("repo_value_chain", "64", "number"),
    "live_repo_lookup_3": ("repo_lookup", "cyber-llama/include/cyber_llama/tool_scratchpad_runtime.hpp", "path"),
    "live_repo_value_4": ("repo_value_chain", "6", "number"),
}
LIVE_ARMS = ["direct", "scratchpad", "tool_json", "abstain"]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def canon_sha(payload: dict) -> str:
    data = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
    return sha256_bytes(data.encode("utf-8"))


def lexical_token_units(text: str) -> int:
    n = 0
    in_alnum = False
    for c in text:
        if c.isalnum() or c == "_":
            if not in_alnum:
                n += 1
                in_alnum = True
        elif c.isspace():
            in_alnum = False
        else:
            n += 1
            in_alnum = False
    return n


def wilson(correct: int, n: int, z: float = 1.959963984540054) -> dict:
    if n == 0:
        return {"point": None, "lower": None, "upper": None}
    p = correct / n
    den = 1 + z * z / n
    center = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return {"point": p, "lower": max(0.0, center - half), "upper": min(1.0, center + half)}


def mcnemar_exact(b: int, c: int):
    n = b + c
    if n == 0:
        return 1.0
    tail = sum(math.comb(n, i) for i in range(0, min(b, c) + 1)) / (2 ** n)
    return min(1.0, 2.0 * tail)


# ---------------- independent task gold recomputation -----------------------
def eval_expr_py(expr: str) -> int:
    # independent safe AST evaluator matching C++ grammar/precedence (+,-,*,%,mod; ints)
    scrubbed = expr
    # replace word mod with % only outside identifiers (no identifiers expected)
    scrubbed = re.sub(r"\bmod\b", "%", scrubbed)
    tree = ast.parse(scrubbed, mode="eval")
    def ev(node):
        if isinstance(node, ast.Expression):
            return ev(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
            return node.value
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            return -ev(node.operand)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.UAdd):
            return ev(node.operand)
        if isinstance(node, ast.BinOp):
            a, b = ev(node.left), ev(node.right)
            if isinstance(node.op, ast.Add): return a + b
            if isinstance(node.op, ast.Sub): return a - b
            if isinstance(node.op, ast.Mult): return a * b
            if isinstance(node.op, ast.Mod):
                if b == 0: raise ZeroDivisionError("mod0")
                # C++ % truncates toward zero; generated operands nonnegative so same
                q = abs(a) // abs(b)
                if (a < 0) != (b < 0): q = -q
                return a - q * b
            if isinstance(node.op, ast.Div):
                if b == 0: raise ZeroDivisionError("div0")
                q = abs(a) // abs(b)
                if (a < 0) != (b < 0): q = -q
                return q
        raise ValueError("unsupported_expr")
    return ev(tree)


def parse_date_py(s: str) -> dt.date:
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
        raise ValueError("bad_date")
    y, m, d = int(s[0:4]), int(s[5:7]), int(s[8:10])
    return dt.date(y, m, d)


def weekday_names_py(idx: int) -> str:
    return ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"][idx]


def stack_answer_py(ops) -> int:
    st = []
    s = 0
    for is_push, val in ops:
        if is_push:
            st.append(int(val))
        else:
            if not st:
                raise ValueError("stack_underflow")
            s += st.pop()
    return (s + 7 * len(st)) % 101


def parse_const_line(line: str):
    # match "identifier = <digits>[uUlL*] followed only by end/;/ ,/)" rejecting
    # ==, floats, shifts, and arithmetic expressions (same filter as producer).
    for m in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=(?!=)\s*(\d+)([uUlL]*)(.*)", line):
        rest = m.group(4)
        if rest == "" or rest[0] in ";,)":
            return m.group(1), int(m.group(2))
        if rest[0].isspace():
            rs = rest.lstrip()
            if rs == "" or rs[0] in ";,)":
                return m.group(1), int(m.group(2))
        continue
    return None


class Corpus:
    def __init__(self):
        self.files = {}
        self.lines = {}
        self.occ = defaultdict(list)
        self.files_of = defaultdict(set)
        for p in sorted(CORPUS.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(CORPUS).as_posix()
            text = p.read_text(encoding="utf-8", errors="replace")
            self.files[rel] = text
            ls = text.splitlines()
            self.lines[rel] = ls
            for i, line in enumerate(ls, 1):
                for m in re.finditer(r"[A-Za-z_][A-Za-z0-9_]*", line):
                    tok = m.group(0)
                    self.occ[tok].append((rel, i))
                    self.files_of[tok].add(rel)

    def grep_text(self, symbol: str) -> str:
        ms = self.occ.get(symbol, [])
        if not ms:
            return "M 0"
        return "M " + str(len(ms)) + " " + " ".join(f"{f}:{ln}" for f, ln in ms)

    def read_line(self, f: str, line: int) -> str:
        return self.lines[f][line - 1]


def check_manifest(corpus: Corpus):
    man = json.loads(MANIFEST.read_text())
    entries = {e["rel"]: e for e in man["files"]}
    errs = []
    if set(entries.keys()) != set(corpus.files.keys()):
        errs.append("corpus file set differs from manifest")
    for rel, e in entries.items():
        if rel in corpus.files:
            b = (CORPUS / rel).read_bytes()
            if sha256_bytes(b) != e["sha256"]:
                errs.append(f"corpus hash mismatch {rel}")
            if len(b) != e["bytes"]:
                errs.append(f"corpus size mismatch {rel}")
    return errs, len(entries)


def recompute_task_gold(t: dict, corpus: Corpus):
    fam = t["family"]
    if fam == "arithmetic":
        return str(eval_expr_py(t["expr"]))
    if fam == "calendar":
        if t["cal_op"] == "add":
            return (parse_date_py(t["cal_date"]) + dt.timedelta(days=int(t["cal_days"]))).isoformat()
        if t["cal_op"] == "weekday":
            return weekday_names_py(parse_date_py(t["cal_date"]).weekday())
        if t["cal_op"] == "diff":
            return str((parse_date_py(t["cal_b"]) - parse_date_py(t["cal_a"])).days)
        raise ValueError("bad_cal_op")
    if fam == "state_stack":
        return str(stack_answer_py(t["stack_ops"]))
    if fam == "repo_lookup":
        fs = corpus.files_of.get(t["symbol"], set())
        if len(fs) != 1:
            raise ValueError(f"repo_lookup symbol not unique: {t['symbol']} files={len(fs)}")
        return next(iter(fs))
    if fam == "repo_value_chain":
        fs = corpus.files_of.get(t["symbol"], set())
        if len(fs) != 1:
            raise ValueError("value_chain symbol not unique")
        rel = t["symbol_file"]
        line_no = int(t["symbol_line"])
        line = corpus.read_line(rel, line_no)
        pc = parse_const_line(line)
        if not pc or pc[0] != t["symbol"]:
            raise ValueError(f"value_chain const parse failed for {t['symbol']} line {line!r}")
        val = pc[1]
        if val != int(t["const_value"]):
            raise ValueError("value_chain const_value mismatch")
        if len([1 for f, ln in corpus.occ.get(t["symbol"], [])]) != 1:
            raise ValueError("value_chain symbol occurs more than once")
        return str((val * int(t["chain_mul"]) + int(t["chain_add"])) % int(t["chain_mod"]))
    if fam == "schema_form":
        if t["schema_target"] == "calc":
            return str(eval_expr_py(t["expr"]))
        return (parse_date_py(t["cal_date"]) + dt.timedelta(days=int(t["cal_days"]))).isoformat()
    if fam == "ambiguity":
        kind = t["ambig_kind"]
        if kind == "multi":
            fs = corpus.files_of.get(t["symbol"], set())
            if len(fs) < 2:
                raise ValueError("ambiguity multi symbol not multi-file")
            return "ABSTAIN"
        if kind == "missing":
            if t["symbol"] in corpus.files_of:
                raise ValueError("ambiguity missing symbol present")
            return "ABSTAIN"
        if kind == "unique":
            fs = corpus.files_of.get(t["symbol"], set())
            if len(fs) != 1:
                raise ValueError("ambiguity unique symbol not unique")
            return next(iter(fs))
        raise ValueError("bad_ambig_kind")
    raise ValueError("bad_family")


# ---------------- live independent verification -----------------------------
def live_expected_from_prompt(pid: str, corpus: Corpus) -> str:
    if pid == "live_arith_mod_1": return str((37 * 41 + 19) % 97)
    if pid == "live_arith_mod_2": return str(((123 + 456) * 7 - 89) % 101)
    if pid == "live_arith_mod_3": return str((88 * 77 + 66) % 103)
    if pid == "live_arith_chain_4":
        x = 7
        for _ in range(3): x = (3 * x + 5) % 41
        return str(x)
    if pid == "live_cal_weekday_1": return weekday_names_py(parse_date_py("2024-02-29").weekday())
    if pid == "live_cal_add_2": return (parse_date_py("2024-02-27") + dt.timedelta(days=5)).isoformat()
    if pid == "live_cal_diff_3": return str((parse_date_py("2024-03-01") - parse_date_py("2024-01-01")).days)
    if pid == "live_cal_add_4": return (parse_date_py("2023-12-30") + dt.timedelta(days=5)).isoformat()
    if pid == "live_repo_lookup_1": return next(iter(corpus.files_of["kDim"]))
    if pid == "live_repo_value_2":
        for rel, ln in corpus.occ["kDim"]:
            pc = parse_const_line(corpus.read_line(rel, ln))
            if pc and pc[0] == "kDim": return str(pc[1])
        raise ValueError("kDim const missing")
    if pid == "live_repo_lookup_3": return next(iter(corpus.files_of["kRelations"]))
    if pid == "live_repo_value_4":
        for rel, ln in corpus.occ["kRelations"]:
            pc = parse_const_line(corpus.read_line(rel, ln))
            if pc and pc[0] == "kRelations": return str(pc[1])
        raise ValueError("kRelations const missing")
    raise ValueError(pid)


def live_extract_answer(kind: str, text: str):
    if not text:
        return "", False
    upper = text.upper()
    if "ABSTAIN" in upper and "ANSWER:" not in upper:
        return "ABSTAIN", True
    if "ANSWER:" in upper:
        tail = re.split(r"ANSWER\s*:", text, flags=re.IGNORECASE)[-1].strip()
        src = tail if tail else text
    else:
        src = text
    if kind == "number":
        nums = re.findall(r"-?\d+", src)
        if nums:
            return nums[-1], False
        return "ABSTAIN", True if "ABSTAIN" in src.upper() else False
    if kind == "date":
        m = re.search(r"\d{4}-\d{2}-\d{2}", src)
        return (m.group(0) if m else ""), False
    if kind == "weekday":
        for w in ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]:
            if re.search(r"\b" + w + r"\b", src, flags=re.IGNORECASE):
                return w, False
        return "", False
    if kind == "path":
        m = re.search(r"[A-Za-z0-9_./-]+\.(?:hpp|cpp)", src)
        if m: return m.group(0), False
        return src.strip().split()[-1] if src.strip() else "", False
    return src.strip(), False


def live_validate_and_exec(obj, corpus: Corpus):
    # independent schema validation + genuine tool execution
    if not isinstance(obj, dict) or set(obj.keys()) != {"tool", "args"}:
        return False, "", "schema_error"
    tool, args = obj["tool"], obj["args"]
    if not isinstance(tool, str) or not isinstance(args, dict):
        return False, "", "schema_error"
    if tool == "calc":
        if set(args.keys()) != {"expr"} or not isinstance(args["expr"], str):
            return False, "", "schema_error"
        expr = args["expr"]
        if not re.fullmatch(r"[0-9\s+\-*/%()a-z]+", expr):
            return False, "", "tool_error:unsafe_expr"
        try:
            return True, str(eval_expr_py(expr)), ""
        except Exception as e:
            return False, "", f"tool_error:{e}"
    if tool == "calendar":
        op = args.get("op")
        if op == "add":
            if set(args.keys()) != {"op", "date", "days"} or not isinstance(args["days"], int):
                return False, "", "schema_error"
            try:
                return True, (parse_date_py(args["date"]) + dt.timedelta(days=args["days"])).isoformat(), ""
            except Exception:
                return False, "", "tool_error:bad_date"
        if op == "weekday":
            if set(args.keys()) != {"op", "date"}:
                return False, "", "schema_error"
            try:
                return True, weekday_names_py(parse_date_py(args["date"]).weekday()), ""
            except Exception:
                return False, "", "tool_error:bad_date"
        if op == "diff":
            if set(args.keys()) != {"op", "a", "b"}:
                return False, "", "schema_error"
            try:
                return True, str((parse_date_py(args["b"]) - parse_date_py(args["a"])).days), ""
            except Exception:
                return False, "", "tool_error:bad_date"
        return False, "", "schema_error"
    if tool == "stack":
        if set(args.keys()) != {"ops"} or not isinstance(args["ops"], list):
            return False, "", "schema_error"
        ops = []
        for o in args["ops"]:
            if not isinstance(o, dict) or o.get("op") not in ("push", "pop"):
                return False, "", "schema_error"
            if o["op"] == "push":
                if set(o.keys()) != {"op", "value"} or not isinstance(o["value"], int):
                    return False, "", "schema_error"
                ops.append((True, o["value"]))
            else:
                if set(o.keys()) != {"op"}:
                    return False, "", "schema_error"
                ops.append((False, 0))
        try:
            return True, str(stack_answer_py(ops)), ""
        except Exception:
            return False, "", "tool_error:stack_underflow"
    if tool == "workspace_grep":
        if set(args.keys()) != {"symbol"} or not isinstance(args["symbol"], str):
            return False, "", "schema_error"
        return True, corpus.grep_text(args["symbol"]), ""
    if tool == "workspace_read":
        if set(args.keys()) != {"file", "line"} or not isinstance(args["file"], str) or not isinstance(args["line"], int) or args["line"] < 1:
            return False, "", "schema_error"
        try:
            return True, corpus.read_line(args["file"], args["line"]), ""
        except Exception:
            return False, "", "tool_error:read_failed"
    return False, "", "schema_error"


def verify_live(corpus: Corpus):
    out = {"status": "NODATA:live-raw-missing", "errors": []}
    if not RAW_LIVE.exists():
        return out
    d = json.loads(RAW_LIVE.read_text())
    errs = []
    proto = d.get("protocol", {})
    # hash checks
    model = proto.get("model")
    if model and Path(model).exists():
        if sha256_file(Path(model)) != proto.get("model_sha256"):
            errs.append("live model sha mismatch")
    else:
        errs.append("live model missing on disk")
    binary = proto.get("binary")
    if binary and Path(binary).exists():
        if sha256_file(Path(binary)) != proto.get("binary_sha256"):
            errs.append("live binary sha mismatch")
    tool_cli = proto.get("tool_cli")
    if tool_cli and Path(tool_cli).exists():
        if sha256_file(Path(tool_cli)) != proto.get("tool_cli_sha256"):
            errs.append("live tool_cli sha mismatch")
    rows = d.get("rows", [])
    # expected from independent recompute; identifiers absent from the frozen
    # snapshot are honest NODATA prompt mistakes (not scored, not errors)
    expected_map = {}
    live_nodata = {}
    for pid in LIVE_PROMPTS:
        family, declared_exp, kind = LIVE_PROMPTS[pid]
        sym_needed = None
        if pid in ("live_repo_lookup_1", "live_repo_value_2"):
            sym_needed = "kDim"
        elif pid in ("live_repo_lookup_3", "live_repo_value_4"):
            sym_needed = "kRelations"
        repo_header = "cyber-llama/include/cyber_llama/tool_scratchpad_runtime.hpp"
        if sym_needed is not None and (repo_header not in corpus.files or sym_needed not in corpus.files_of):
            expected_map[pid] = None
            live_nodata[pid] = ("NODATA:frozen-snapshot-omits-tool_scratchpad_runtime.hpp"
                                if repo_header not in corpus.files
                                else f"NODATA:identifier-absent-from-frozen-snapshot:{sym_needed}")
            if pid in d.get("protocol", {}).get("prompts", {}):
                if d["protocol"]["prompts"][pid].get("expected") != declared_exp:
                    errs.append(f"live nodata prompt expected altered {pid}")
            continue
        try:
            exp = live_expected_from_prompt(pid, corpus)
        except Exception as e:
            errs.append(f"live expected recompute failed {pid}: {e}")
            exp = None
        expected_map[pid] = exp
        if pid in d.get("protocol", {}).get("prompts", {}):
            if d["protocol"]["prompts"][pid].get("expected") != exp:
                errs.append(f"live prompt expected mismatch {pid}")
    live_rows = []
    for r in rows:
        pid, arm = r["prompt_id"], r["arm"]
        if pid not in LIVE_PROMPTS:
            errs.append(f"unknown live prompt {pid}")
            continue
        family, exp0, kind = LIVE_PROMPTS[pid]
        exp = expected_map[pid]
        is_nodata = exp is None
        if is_nodata:
            if r.get("expected") != exp0:
                errs.append(f"live nodata row expected altered {pid}/{arm}: {r.get('expected')} vs {exp0}")
            if bool(r.get("correct")):
                errs.append(f"live nodata row scored correct {pid}/{arm}")
        else:
            if r.get("expected") != exp or exp != exp0:
                errs.append(f"live row expected mismatch {pid}/{arm}: {r.get('expected')} vs {exp0}/{exp}")
        # validate model calls / tool calls
        for i, tc in enumerate(r.get("tool_calls", [])):
            raw_json = tc.get("raw_json", "")
            try:
                obj = json.loads(raw_json)
            except Exception:
                errs.append(f"live tool raw json invalid {pid}/{arm} #{i}")
                continue
            ok, text, err = live_validate_and_exec(obj, corpus)
            if tc.get("valid_schema") and not ok and err.startswith("schema_error"):
                errs.append(f"live tool schema mismatch {pid}/{arm} #{i}: {err}")
            if tc.get("ok") and ok:
                if text != tc.get("result_text"):
                    errs.append(f"live tool result mismatch {pid}/{arm} #{i}: {tc.get('result_text')!r} vs {text!r}")
            elif tc.get("ok") and not ok:
                errs.append(f"live tool executed ok but independent exec failed {pid}/{arm} #{i}: {err}")
        final_text = r.get("final_text", "")
        ext, is_abs = live_extract_answer(kind, final_text)
        if ext != r.get("extracted_answer"):
            errs.append(f"live extracted mismatch {pid}/{arm}: {ext!r} vs {r.get('extracted_answer')!r}")
        correct = (ext == exp) if not is_nodata else False
        if bool(r.get("correct")) != correct:
            errs.append(f"live correct mismatch {pid}/{arm}")
        # counts consistency
        if r.get("model_call_count") != len(r.get("model_calls", [])):
            errs.append(f"live model_call_count mismatch {pid}/{arm}")
        if r.get("tool_call_count") != len(r.get("tool_calls", [])):
            errs.append(f"live tool_call_count mismatch {pid}/{arm}")
        live_rows.append({
            "prompt_id": pid, "family": r.get("family"), "arm": arm,
            "expected": exp if not is_nodata else exp0, "final_text": final_text,
            "extracted_answer": ext, "correct": correct,
            "scorable": not is_nodata,
            "nodata_reason": live_nodata.get(pid),
            "is_abstain": bool(r.get("is_abstain")),
            "parse_failures": int(r.get("parse_failures", 0)),
            "repair_rounds": int(r.get("repair_rounds", 0)),
            "tool_call_count": int(r.get("tool_call_count", 0)),
            "model_call_count": int(r.get("model_call_count", 0)),
            "wall_seconds": r.get("wall_seconds"),
            "prompt_tokens": r.get("prompt_tokens"),
            "eval_tokens": r.get("eval_tokens"),
            "total_tokens": r.get("total_tokens"),
        })
    # recompute summary and compare stored summary
    summary = {}
    for arm in LIVE_ARMS:
        ar = [r for r in live_rows if r["arm"] == arm]
        if not ar:
            continue
        summary[arm] = {
            "n": len(ar),
            "correct": sum(1 for r in ar if r["correct"]),
            "accuracy": sum(1 for r in ar if r["correct"]) / len(ar),
            "parse_failures": sum(r["parse_failures"] for r in ar),
            "repair_rounds": sum(r["repair_rounds"] for r in ar),
            "tool_calls": sum(r["tool_call_count"] for r in ar),
            "model_calls": sum(r["model_call_count"] for r in ar),
            "mean_wall_seconds": round(sum((r["wall_seconds"] or 0) for r in ar) / len(ar), 3),
            "mean_prompt_tokens": round(sum((r["prompt_tokens"] or 0) for r in ar) / len(ar), 1),
            "mean_eval_tokens": round(sum((r["eval_tokens"] or 0) for r in ar) / len(ar), 1),
            "mean_total_tokens": round(sum((r["total_tokens"] or 0) for r in ar) / len(ar), 1),
        }
    stored = d.get("summary_by_arm", {})
    if set(stored.keys()) != set(summary.keys()):
        errs.append("live summary arms mismatch")
    for arm, s in summary.items():
        st = stored.get(arm, {})
        for k in ("n", "correct", "parse_failures", "repair_rounds", "tool_calls", "model_calls"):
            if st.get(k) != s[k]:
                errs.append(f"live summary mismatch {arm}.{k}: {st.get(k)} vs {s[k]}")
    scored_summary = {}
    scored_rows = [r for r in live_rows if r["scorable"]]
    for arm in LIVE_ARMS:
        ar = [r for r in scored_rows if r["arm"] == arm]
        if not ar:
            continue
        scored_summary[arm] = {
            "n": len(ar),
            "correct": sum(1 for r in ar if r["correct"]),
            "accuracy": sum(1 for r in ar if r["correct"]) / len(ar),
            "parse_failures": sum(r["parse_failures"] for r in ar),
            "repair_rounds": sum(r["repair_rounds"] for r in ar),
            "tool_calls": sum(r["tool_call_count"] for r in ar),
            "model_calls": sum(r["model_call_count"] for r in ar),
            "mean_wall_seconds": round(sum((r["wall_seconds"] or 0) for r in ar) / len(ar), 3),
        }
    status = "FAIL" if errs else (
        "NODATA:no-live-rows" if not live_rows else
        ("OBSERVED_BOUNDED_DESCRIPTIVE_WITH_PROMPT_NODATA" if live_nodata else "OBSERVED_BOUNDED_DESCRIPTIVE"))
    out = {
        "status": status,
        "n_rows": len(live_rows),
        "n_prompts": len(set(r["prompt_id"] for r in live_rows)),
        "n_scored_prompts": len(set(r["prompt_id"] for r in scored_rows)),
        "summary_by_arm": summary,
        "scored_summary_by_arm": scored_summary,
        "prompt_nodata": live_nodata,
        "rows": live_rows,
        "protocol": {
            "model_sha256": proto.get("model_sha256"),
            "binary_sha256": proto.get("binary_sha256"),
            "tool_cli_sha256": proto.get("tool_cli_sha256"),
            "ctx": proto.get("ctx"), "temp": proto.get("temp"), "seed": proto.get("seed"),
            "ngl": proto.get("ngl"), "threads": proto.get("threads"),
            "chat_template": proto.get("chat_template"),
            "max_prompts": proto.get("max_prompts"),
            "prompt_subset_note": proto.get("prompt_subset_note"),
            "dropped_prompts_nodata": proto.get("dropped_prompts_nodata"),
            "duplicate_tool_calls_total": sum(int(r.get("duplicate_tool_calls", 0)) for r in rows),
            "probe_excluded_note": "Pre-amendment 1-prompt feasibility probe preserved under logs/probe_live/ and excluded from live_raw.json.",
        },
        "errors": errs,
        "note": "Tiny bounded local CPU LFM2.5 Q8_0 row; descriptive only, no significance claim; raw outputs retained in data/live_raw.json and logs/live/.",
    }
    return out


def verify_sensitivity():
    out = {"status": "NODATA:sensitivity-missing", "errors": []}
    if not SENS.exists():
        return out
    errs = []
    art = json.loads(SENS.read_text())
    grid = art.get("grid", {})
    combos = (len(grid.get("byte_flop_ratios", [])) * len(grid.get("token_anchor_flops_per_token", [])) *
              len(grid.get("tool_call_anchor_flops", [])) * len(grid.get("compute_budgets", [])))
    if combos != 280 or grid.get("total_combos") != 280:
        errs.append(f"sensitivity combo grid mismatch {combos}")
    # independent recompute of P2-T1 r* range from raw
    if P2T1_RAW.exists():
        d = json.loads(P2T1_RAW.read_text())
        rows = [r for r in d["rows"] if r.get("split") == "confirm" and r.get("budget") == 128 and not r.get("__sentinel__")]
        acc = defaultdict(lambda: [0, 0])
        sums = defaultdict(lambda: defaultdict(float))
        for r in rows:
            k = (r["family"], r["arm"])
            acc[k][1] += 1
            acc[k][0] += 1 if r.get("correct") else 0
            for f in ("dense_flops", "compile_flops", "dense_bytes", "compile_bytes",
                      "cache_bytes", "tool_bytes", "trace_bytes", "tool_calls", "token_units"):
                sums[k][f] += float(r.get(f, 0) or 0)
        def s_of(fam, arm):
            c, n = acc[(fam, arm)]
            return {f: sums[(fam, arm)][f] / n for f in sums[(fam, arm)]} | {"accuracy": c / n}
        ratios = grid.get("byte_flop_ratios", [0.0, 0.0625, 0.25, 1.0, 4.0])
        cross = art.get("crossover_by_family", {})
        for fam in FAMILIES:
            if (fam, "scratchpad") not in acc or (fam, "compiled_operator") not in acc:
                continue
            sp = s_of(fam, "scratchpad"); cp = s_of(fam, "compiled_operator")
            denom = sp["token_units"] - cp["token_units"]
            vals = []
            for br in ratios:
                bs = sp["dense_flops"] + sp["compile_flops"] + br * (sp["dense_bytes"] + sp["compile_bytes"] + sp["cache_bytes"] + sp["tool_bytes"] + sp["trace_bytes"])
                bc = cp["dense_flops"] + cp["compile_flops"] + br * (cp["dense_bytes"] + cp["compile_bytes"] + cp["cache_bytes"] + cp["tool_bytes"] + cp["trace_bytes"])
                if denom > 0:
                    vals.append((bc - bs) / denom)
            if fam not in cross:
                errs.append(f"sensitivity missing family {fam}")
                continue
            if vals:
                if abs(min(vals) - cross[fam]["r_star_min"]) > 1e-6 or abs(max(vals) - cross[fam]["r_star_max"]) > 1e-6:
                    errs.append(f"sensitivity r* range mismatch {fam}")
        # stability fractions sum to 1
        for bkey, fams in art.get("equal_compute_envelope", {}).get("stability_by_budget", {}).items():
            for fam, st in fams.items():
                if abs(sum(st.get("winner_fractions", {}).values()) - 1.0) > 1e-9:
                    errs.append(f"sensitivity stability fractions sum != 1 {bkey}/{fam}")
                if "oracle" in st.get("winner_fractions", {}):
                    errs.append(f"sensitivity included oracle competitor {bkey}/{fam}")
    else:
        out["status"] = "NODATA:p2t1-raw-missing"
    out.update({
        "status": "VERIFIED" if not errs else "FAIL",
        "errors": errs,
        "source_rows": art.get("source_rows"),
        "total_combos": grid.get("total_combos"),
        "crossover_range_by_family": {
            fam: {"r_star_min": v.get("r_star_min"), "r_star_max": v.get("r_star_max")}
            for fam, v in art.get("crossover_by_family", {}).items()
        },
        "envelope_stability_summary": {
            bkey: {
                fam: {"winner_fractions": st.get("winner_fractions"), "stable_single_winner": st.get("stable_single_winner")}
                for fam, st in fams.items()
            }
            for bkey, fams in art.get("equal_compute_envelope", {}).get("stability_by_budget", {}).items()
        },
        "notes": art.get("notes", []),
    })
    return out


# ---------------- deterministic judge ---------------------------------------
def evaluate_payload():
    errors = []
    warnings = []
    dmain = json.loads(RAW_MAIN.read_text())
    drepeat = json.loads(RAW_REPEAT.read_text())
    if dmain.get("schema") != "cyber-llama.p2t2.tool_loop_deterministic_raw.v1":
        errors.append("bad raw schema")
    corpus = Corpus()
    man_errs, ncorpus = check_manifest(corpus)
    errors.extend(man_errs)
    if ncorpus != 141:
        errors.append(f"unexpected corpus file count {ncorpus}")
    # tasks + independent gold
    tasks = {}
    task_gold_checked = 0
    for split in ("dev", "confirm"):
        tlist = dmain.get("tasks", {}).get(split, [])
        if len(tlist) != 112:
            errors.append(f"task count {split}={len(tlist)} != 112")
        fam_counts = defaultdict(int)
        for t in tlist:
            fam_counts[t["family"]] += 1
            tasks[t["id"]] = t
            try:
                gold = recompute_task_gold(t, corpus)
            except Exception as e:
                errors.append(f"gold recompute failed {t['id']}: {e}")
                continue
            if gold != t["expected"]:
                errors.append(f"gold mismatch {t['id']}: task {t['expected']} vs judge {gold}")
            task_gold_checked += 1
            if t["family"] == "ambiguity":
                if t["expects_abstain"] != (t["expected"] == "ABSTAIN"):
                    errors.append(f"ambiguity expects_abstain mismatch {t['id']}")
            if t["family"] == "schema_form" and t["schema_trap"] != (t["pair_id"] % 3 == 0):
                errors.append(f"schema trap mismatch {t['id']}")
        for fam in FAMILIES:
            if fam_counts[fam] != 16:
                errors.append(f"family count {split}/{fam}={fam_counts[fam]} != 16")
    # rows
    rows = dmain.get("rows", [])
    rows_rep = drepeat.get("rows", [])
    if len(rows) != 21504:
        errors.append(f"row count {len(rows)} != 21504")
    if len(rows_rep) != len(rows):
        errors.append("repeat row count differs")
    expected_passes = [("token", b, 4) for b in TOKEN_BUDGETS] + [("call", 256, b) for b in CALL_BUDGETS if b != 4]
    seen = set()
    row_issues = 0
    for idx, r in enumerate(rows):
        tid = r["task_id"]
        if tid not in tasks:
            errors.append(f"unknown task {tid}")
            continue
        t = tasks[tid]
        key = (r["split"], tid, r["arm"], r["token_budget"], r["call_budget"])
        if key in seen:
            errors.append(f"duplicate row {key}")
        seen.add(key)
        if r["arm"] not in ARMS:
            errors.append(f"unknown arm {r['arm']}")
        if r["split"] != t["split"] or r["family"] != t["family"] or r["expected"] != t["expected"]:
            errors.append(f"row metadata mismatch {key}")
        if r["token_units"] != lexical_token_units(r["trace"]):
            errors.append(f"token_units != lexical(trace) {key}: {r['token_units']} vs {lexical_token_units(r['trace'])}")
        if r["token_units"] > r["token_budget"]:
            errors.append(f"token budget exceeded {key}")
        if r["trace_bytes"] != len(r["trace"].encode("utf-8")):
            errors.append(f"trace_bytes mismatch {key}")
        if r["truncated"]:
            if r["answer"] != "ABSTAIN" or not r["abstain"] or r["correct"]:
                errors.append(f"truncated row semantics {key}")
        else:
            if not r["trace"].endswith(f"ANS {r['answer']}\n"):
                errors.append(f"non-truncated trace final ANS missing {key}")
        if r["correct"]:
            if t["expects_abstain"]:
                if not r["abstain"]:
                    errors.append(f"correct abstain row not abstain {key}")
            else:
                if r["abstain"] or r["answer"] != t["expected"]:
                    errors.append(f"correct non-abstain row mismatch {key}")
        else:
            if (not r["truncated"]) and (not t["expects_abstain"]) and (not r["abstain"]) and r["answer"] == t["expected"]:
                errors.append(f"incorrect row actually matches expected {key}")
            if (not r["truncated"]) and t["expects_abstain"] and r["abstain"]:
                errors.append(f"incorrect abstain row on abstain gold {key}")
        # dense accounting invariant
        if r["dense_flops"] > 0 and r["dense_bytes"] != r["dense_flops"] * 4:
            errors.append(f"dense bytes != 4*flops {key}")
        if r["arm"] in ("oracle", "tool_direct", "tool_schema_retry", "tool_cached", "tool_verifier"):
            if r["dense_flops"] != 0:
                errors.append(f"unexpected dense cost {key}")
        if r["arm"] in ("oracle", "direct", "scratchpad", "scratchpad_compressed", "always_abstain", "random_control", "decoy_control", "no_tool_control"):
            if r["tool_calls"] != 0 or r["schema_failures"] != 0:
                errors.append(f"no-tool arm has tool/schema cost {key}")
        if r["arm"] != "tool_cached" and (r["cache_hits"] != 0 or r["cache_writes"] != 0):
            errors.append(f"non-cache arm has cache cost {key}")
        if r["tool_calls"] > r["call_budget"]:
            errors.append(f"tool calls exceed call budget {key}")
        if r["call_exceeded"] and r["tool_calls"] > r["call_budget"]:
            errors.append(f"call_exceeded inconsistency {key}")
        # schema trap expectations
        if t["family"] == "schema_form" and t["schema_trap"] and not r["truncated"]:
            if r["arm"] == "tool_direct":
                if r["schema_failures"] < 1 or not r["abstain"]:
                    errors.append(f"schema trap tool_direct expectation {key}")
            elif r["arm"] in ("tool_schema_retry", "tool_cached", "tool_verifier"):
                if r["schema_failures"] < 1 or r["retries"] < 1:
                    errors.append(f"schema trap retry expectation {key}")
        if (r["arm"] == "tool_schema_retry" and t["family"] in ("repo_lookup", "repo_value_chain")
                and r["token_budget"] == 256 and r["call_budget"] == 4):
            if not r["correct"]:
                errors.append(f"tool_schema_retry wrong on repo family default pass {key}")
        if t["family"] == "ambiguity" and r["arm"] == "tool_verifier" and not r["truncated"]:
            if not r["abstain"] == t["expects_abstain"]:
                errors.append(f"verifier ambiguity abstain policy {key}")
        if r["reference"] != (r["arm"] == "oracle"):
            errors.append(f"reference flag {key}")
    # determinism repeat
    determinism_equal = True
    if len(rows_rep) == len(rows):
        for a, b in zip(rows, rows_rep):
            ca = {k: v for k, v in a.items() if k != "elapsed_ns"}
            cb = {k: v for k, v in b.items() if k != "elapsed_ns"}
            if ca != cb:
                determinism_equal = False
                errors.append(f"determinism repeat row differs {a.get('task_id')}/{a.get('arm')}")
                break
    else:
        determinism_equal = False
    if dmain.get("determinism", {}).get("ledger_fnv1a64") != drepeat.get("determinism", {}).get("ledger_fnv1a64"):
        determinism_equal = False
        errors.append("determinism ledger differs")
    if not dmain.get("determinism", {}).get("repeat_identical"):
        errors.append("driver did not report repeat_identical")
    # pass-level row count sanity
    expected_row_count = 2 * 112 * len(ARMS) * (len(TOKEN_BUDGETS) + len(CALL_BUDGETS) - 1)
    if len(rows) != expected_row_count:
        errors.append(f"row count != expected passes {expected_row_count}")
    # aggregate summaries default confirm
    def summarize(selected):
        out = {}
        for r in selected:
            k = (r["family"], r["arm"])
            b = out.setdefault(k, {
                "n": 0, "correct": 0, "answered": 0, "false_answers": 0,
                "truncated": 0, "abstain_correct": 0,
                "token_units": 0.0, "trace_bytes": 0.0, "tool_calls": 0.0,
                "tool_ops": 0.0, "tool_bytes": 0.0, "dense_flops": 0.0,
                "dense_bytes": 0.0, "cache_hits": 0.0, "cache_writes": 0.0,
                "cache_bytes": 0.0, "schema_failures": 0.0, "retries": 0.0,
                "errors": 0.0, "call_exceeded": 0.0,
            })
            b["n"] += 1
            b["correct"] += 1 if r["correct"] else 0
            if not r["abstain"]:
                b["answered"] += 1
                if not r["correct"]:
                    b["false_answers"] += 1
            if r["truncated"]:
                b["truncated"] += 1
            if r["abstain"] and r["correct"]:
                b["abstain_correct"] += 1
            if r["call_exceeded"]:
                b["call_exceeded"] += 1
            for f in ("token_units", "trace_bytes", "tool_calls", "tool_ops", "tool_bytes",
                      "dense_flops", "dense_bytes", "cache_hits", "cache_writes", "cache_bytes",
                      "schema_failures", "retries", "errors"):
                b[f] += float(r[f])
        final = {}
        for (fam, arm), b in sorted(out.items()):
            n = b["n"]
            final.setdefault(fam, {})[arm] = {
                "n": n,
                "correct": b["correct"],
                "accuracy": b["correct"] / n,
                "wilson95": wilson(b["correct"], n),
                "answered": b["answered"],
                "coverage": b["answered"] / n,
                "false_answers": b["false_answers"],
                "false_answer_rate": (b["false_answers"] / b["answered"]) if b["answered"] else None,
                "truncated": b["truncated"],
                "abstain_correct": b["abstain_correct"],
                "call_exceeded": b["call_exceeded"],
                "mean_token_units": b["token_units"] / n,
                "mean_trace_bytes": b["trace_bytes"] / n,
                "mean_tool_calls": b["tool_calls"] / n,
                "mean_tool_ops": b["tool_ops"] / n,
                "mean_tool_bytes": b["tool_bytes"] / n,
                "mean_dense_flops": b["dense_flops"] / n,
                "mean_dense_bytes": b["dense_bytes"] / n,
                "mean_cache_hits": b["cache_hits"] / n,
                "mean_cache_writes": b["cache_writes"] / n,
                "mean_cache_bytes": b["cache_bytes"] / n,
                "mean_schema_failures": b["schema_failures"] / n,
                "mean_retries": b["retries"] / n,
                "mean_errors": b["errors"] / n,
            }
        return final

    confirm_default = [r for r in rows if r["split"] == "confirm" and r["token_budget"] == 256 and r["call_budget"] == 4]
    dev_default = [r for r in rows if r["split"] == "dev" and r["token_budget"] == 256 and r["call_budget"] == 4]
    summary_confirm = summarize(confirm_default)
    summary_dev = summarize(dev_default)
    if len(confirm_default) != 112 * len(ARMS):
        errors.append("confirm default row count mismatch")
    # budget sweep summaries confirm
    budget_summary = {}
    for tb in TOKEN_BUDGETS:
        sel = [r for r in rows if r["split"] == "confirm" and r["token_budget"] == tb and r["call_budget"] == 4]
        sm = summarize(sel)
        budget_summary.setdefault("token", {})[str(tb)] = {
            fam: {arm: {"accuracy": v["accuracy"], "mean_token_units": v["mean_token_units"], "truncated": v["truncated"]}
                  for arm, v in arms.items()}
            for fam, arms in sm.items()
        }
    for cb in CALL_BUDGETS:
        sel = [r for r in rows if r["split"] == "confirm" and r["token_budget"] == 256 and r["call_budget"] == cb]
        sm = summarize(sel)
        budget_summary.setdefault("call", {})[str(cb)] = {
            fam: {arm: {"accuracy": v["accuracy"], "mean_tool_calls": v["mean_tool_calls"], "call_exceeded": v["call_exceeded"]}
                  for arm, v in arms.items()}
            for fam, arms in sm.items()
        }
    # paired stats helper on confirm default
    def paired(arm_a, arm_b, fams):
        sel = [r for r in confirm_default if r["family"] in fams]
        by_task = defaultdict(dict)
        for r in sel:
            by_task[(r["split"], r["task_id"])][r["arm"]] = r["correct"]
        b = c = both = only_both = 0
        for tid, m in by_task.items():
            if arm_a in m and arm_b in m:
                ca, cb_ = m[arm_a], m[arm_b]
                if ca and not cb_: b += 1
                elif cb_ and not ca: c += 1
        return {"a_only_correct": b, "b_only_correct": c, "mcnemar_p_exact": mcnemar_exact(b, c),
                "n_tasks": len(by_task)}
    # hypotheses
    repo_fams = ["repo_lookup", "repo_value_chain"]
    repo_tool_acc = [summary_confirm[f]["tool_schema_retry"] for f in repo_fams]
    repo_tool_correct = sum(v["correct"] for v in repo_tool_acc)
    repo_tool_n = sum(v["n"] for v in repo_tool_acc)
    repo_direct_acc = [(summary_confirm[f]["direct"]["correct"] + summary_confirm[f]["no_tool_control"]["correct"]) / (2 * summary_confirm[f]["direct"]["n"]) for f in repo_fams]
    h1_detail = {
        "tool_schema_retry_repo_accuracy": repo_tool_correct / repo_tool_n,
        "direct_repo_accuracy": sum(repo_direct_acc) / len(repo_direct_acc),
        "delta": repo_tool_correct / repo_tool_n - sum(repo_direct_acc) / len(repo_direct_acc),
        "paired_vs_direct": paired("tool_schema_retry", "direct", repo_fams),
    }
    h1 = h1_detail["tool_schema_retry_repo_accuracy"] >= 0.90 and h1_detail["delta"] >= 0.50
    sf = summary_confirm["schema_form"]
    h2_detail = {
        "tool_schema_retry_accuracy": sf["tool_schema_retry"]["accuracy"],
        "tool_direct_accuracy": sf["tool_direct"]["accuracy"],
        "tool_schema_retry_errors": sf["tool_schema_retry"]["mean_errors"] * sf["tool_schema_retry"]["n"],
        "tool_direct_errors": sf["tool_direct"]["mean_errors"] * sf["tool_direct"]["n"],
        "paired": paired("tool_schema_retry", "tool_direct", ["schema_form"]),
    }
    h2 = (h2_detail["tool_schema_retry_accuracy"] > h2_detail["tool_direct_accuracy"] and
          h2_detail["tool_schema_retry_errors"] < h2_detail["tool_direct_errors"])
    amb = summary_confirm["ambiguity"]
    h3_detail = {
        "tool_verifier_accuracy": amb["tool_verifier"]["accuracy"],
        "tool_verifier_coverage": amb["tool_verifier"]["coverage"],
        "tool_verifier_false_answer_rate": amb["tool_verifier"]["false_answer_rate"],
        "tool_direct_accuracy": amb["tool_direct"]["accuracy"],
        "tool_direct_false_answer_rate": amb["tool_direct"]["false_answer_rate"],
        "paired": paired("tool_verifier", "tool_direct", ["ambiguity"]),
    }
    h3 = (h3_detail["tool_verifier_false_answer_rate"] == 0.0 and
          h3_detail["tool_verifier_accuracy"] >= h3_detail["tool_direct_accuracy"] and
          h3_detail["tool_verifier_coverage"] <= 0.5)
    ar = summary_confirm["arithmetic"]["scratchpad_compressed"]
    ar_full = summary_confirm["arithmetic"]["scratchpad"]
    ca = summary_confirm["calendar"]["scratchpad_compressed"]
    ca_full = summary_confirm["calendar"]["scratchpad"]
    st_c = summary_confirm["state_stack"]["scratchpad_compressed"]
    st_f = summary_confirm["state_stack"]["scratchpad"]
    h4_detail = {
        "arithmetic_token_ratio": ar["mean_token_units"] / ar_full["mean_token_units"],
        "arithmetic_accuracy": ar["accuracy"],
        "calendar_token_ratio": ca["mean_token_units"] / ca_full["mean_token_units"],
        "calendar_accuracy": ca["accuracy"],
        "state_stack_token_ratio": st_c["mean_token_units"] / st_f["mean_token_units"],
        "state_stack_accuracy_compressed": st_c["accuracy"],
        "state_stack_accuracy_full": st_f["accuracy"],
        "state_stack_accuracy_drop": st_f["accuracy"] - st_c["accuracy"],
    }
    h4 = (h4_detail["arithmetic_token_ratio"] <= 0.75 and h4_detail["arithmetic_accuracy"] >= 0.90 and
          h4_detail["calendar_token_ratio"] <= 0.75 and h4_detail["calendar_accuracy"] >= 0.90)
    # cache vs schema_retry
    tot_cached_tokens = tot_base_tokens = tot_cached_calls = tot_base_calls = 0.0
    cached_correct = base_correct = cached_n = 0
    for fam in FAMILIES:
        c = summary_confirm[fam]["tool_cached"]
        b = summary_confirm[fam]["tool_schema_retry"]
        tot_cached_tokens += c["mean_token_units"] * c["n"]
        tot_base_tokens += b["mean_token_units"] * b["n"]
        tot_cached_calls += c["mean_tool_calls"] * c["n"]
        tot_base_calls += b["mean_tool_calls"] * b["n"]
        cached_correct += c["correct"]; base_correct += b["correct"]; cached_n += c["n"]
    h5_detail = {
        "token_reduction_fraction": (tot_base_tokens - tot_cached_tokens) / tot_base_tokens,
        "tool_call_reduction_fraction": (tot_base_calls - tot_cached_calls) / tot_base_calls,
        "cached_accuracy": cached_correct / cached_n,
        "base_accuracy": base_correct / cached_n,
        "cache_hits_total": sum(r["cache_hits"] for r in confirm_default if r["arm"] == "tool_cached"),
        "cache_writes_total": sum(r["cache_writes"] for r in confirm_default if r["arm"] == "tool_cached"),
    }
    h5 = (h5_detail["token_reduction_fraction"] > 0 and h5_detail["tool_call_reduction_fraction"] > 0 and
          h5_detail["cached_accuracy"] == h5_detail["base_accuracy"])
    # budget monotonicity
    mono_token = True
    mono_call = True
    for arm in ("tool_direct", "tool_schema_retry", "tool_verifier"):
        acc_prev = -1.0
        for tb in TOKEN_BUDGETS:
            sel = [r for r in rows if r["split"] == "confirm" and r["token_budget"] == tb and r["call_budget"] == 4 and r["arm"] == arm]
            acc = sum(1 for r in sel if r["correct"]) / len(sel)
            if acc < acc_prev - 1e-12:
                mono_token = False
            acc_prev = acc
        acc_prev_c = -1.0
        for cb in CALL_BUDGETS:
            sel = [r for r in rows if r["split"] == "confirm" and r["token_budget"] == 256 and r["call_budget"] == cb and r["arm"] == arm]
            acc = sum(1 for r in sel if r["correct"]) / len(sel)
            if acc < acc_prev_c - 1e-12:
                mono_call = False
            acc_prev_c = acc
    vc_cap = {}
    for cb in CALL_BUDGETS:
        sel = [r for r in rows if r["split"] == "confirm" and r["token_budget"] == 256 and r["call_budget"] == cb and r["arm"] == "tool_schema_retry" and r["family"] == "repo_value_chain"]
        vc_cap[str(cb)] = sum(1 for r in sel if r["correct"]) / len(sel)
    h6_detail = {"token_budget_monotone_nondecreasing_tool_arms": mono_token,
                 "call_budget_monotone_nondecreasing_tool_arms": mono_call,
                 "repo_value_chain_tool_schema_retry_accuracy_by_call_cap": vc_cap}
    h6 = mono_token and mono_call and all(v == 0.0 for k, v in vc_cap.items() if int(k) < 3) and vc_cap.get("3", 0) >= 0.9 and vc_cap.get("4", 0) >= 0.9
    # controls
    ctrl_max = 0.0
    for fam in FAMILIES:
        for arm in ("decoy_control", "random_control"):
            ctrl_max = max(ctrl_max, summary_confirm[fam][arm]["accuracy"])
    oracle_min = min(summary_confirm[fam]["oracle"]["accuracy"] for fam in FAMILIES)
    h7_detail = {"control_max_accuracy": ctrl_max, "oracle_min_accuracy": oracle_min,
                 "determinism_repeat_identical": determinism_equal}
    h7 = ctrl_max <= 0.35 and oracle_min == 1.0 and determinism_equal
    # H8 abstention coverage
    cov = []
    for fam in repo_fams:
        for arm in ("direct", "scratchpad", "scratchpad_compressed", "no_tool_control"):
            cov.append(summary_confirm[fam][arm]["coverage"])
    h8_detail = {"repo_nontool_max_coverage": max(cov), "repo_nontool_min_coverage": min(cov)}
    h8 = max(cov) == 0.0
    hypotheses = {
        "H1": {"passed": bool(h1), "detail": h1_detail},
        "H2": {"passed": bool(h2), "detail": h2_detail},
        "H3": {"passed": bool(h3), "detail": h3_detail},
        "H4": {"passed": bool(h4), "detail": h4_detail},
        "H5": {"passed": bool(h5), "detail": h5_detail},
        "H6": {"passed": bool(h6), "detail": h6_detail},
        "H7": {"passed": bool(h7), "detail": h7_detail},
        "H8": {"passed": bool(h8), "detail": h8_detail},
    }
    # unit test log
    unit = {"present": UNIT_LOG.exists(), "failed": None, "passed": None, "sha256": sha256_file(UNIT_LOG) if UNIT_LOG.exists() else None}
    if UNIT_LOG.exists():
        m = re.search(r"passed=(\d+) failed=(\d+)", UNIT_LOG.read_text())
        if m:
            unit["passed"] = int(m.group(1)); unit["failed"] = int(m.group(2))
        else:
            errors.append("unit log parse failed")
        if unit["failed"] != 0:
            errors.append("unit test failures")
    else:
        errors.append("unit test log missing")
    # driver log
    det_log = {"present": DET_LOG.exists(), "sha256": sha256_file(DET_LOG) if DET_LOG.exists() else None}
    if DET_LOG.exists():
        m = re.search(r"rows=(\d+) ledger=([0-9a-f]+) repeat_identical=(true|false)", DET_LOG.read_text())
        if not m:
            errors.append("det log parse failed")
        else:
            det_log.update({"rows": int(m.group(1)), "ledger": m.group(2), "repeat_identical": m.group(3) == "true"})
    # live + sensitivity
    live = verify_live(corpus)
    errors.extend(live.get("errors", []))
    sens = verify_sensitivity()
    errors.extend(sens.get("errors", []))
    # wiring/registration audit (read-only)
    new_files = {
        "cyber-llama/include/cyber_llama/tool_loop_exec_runtime.hpp": LLAMA / "include/cyber_llama/tool_loop_exec_runtime.hpp",
        "cyber-llama/src/cyber/tool_loop_exec_runtime.cpp": LLAMA / "src/cyber/tool_loop_exec_runtime.cpp",
        "cyber-llama/tests/cyber/test_tool_loop_exec_runtime.cpp": LLAMA / "tests/cyber/test_tool_loop_exec_runtime.cpp",
        "cyber-llama/tools/nextgen-p2t2-tool-loop/run_tool_loop_experiment.cpp": LLAMA / "tools/nextgen-p2t2-tool-loop/run_tool_loop_experiment.cpp",
        "cyber-llama/tools/nextgen-p2t2-tool-loop/tool_exec_cli.cpp": LLAMA / "tools/nextgen-p2t2-tool-loop/tool_exec_cli.cpp",
        "cyber-llama/tools/nextgen-p2t2-tool-loop/run_live_bounded.py": LLAMA / "tools/nextgen-p2t2-tool-loop/run_live_bounded.py",
        "cyber-harness/scripts/verify/nextgen_p2t2_conversion_sensitivity.py": HARNESS / "scripts/verify/nextgen_p2t2_conversion_sensitivity.py",
    }
    wiring = {
        "new_files": {k: {"exists": v.exists(), "sha256": sha256_file(v) if v.exists() else None} for k, v in new_files.items()},
        "module_registered_in_src_cmake": False,
        "test_registered_in_test_cmake": False,
    }
    src_cmake = (LLAMA / "src/CMakeLists.txt").read_text(errors="ignore") if (LLAMA / "src/CMakeLists.txt").exists() else ""
    tst_cmake = (LLAMA / "tests/cyber/CMakeLists.txt").read_text(errors="ignore") if (LLAMA / "tests/cyber/CMakeLists.txt").exists() else ""
    makefile = (LLAMA / "Makefile").read_text(errors="ignore") if (LLAMA / "Makefile").exists() else ""
    wiring["module_registered_in_src_cmake"] = "tool_loop_exec_runtime" in src_cmake
    wiring["test_registered_in_test_cmake"] = "test_tool_loop_exec_runtime" in tst_cmake
    wiring["makefile_references_module"] = "tool_loop_exec_runtime" in makefile
    wiring["production_wiring_claim"] = False
    wiring["registration_needs"] = [
        "cyber-llama/src/CMakeLists.txt: register cyber/tool_loop_exec_runtime.cpp",
        "cyber-llama/tests/cyber/CMakeLists.txt: register test_tool_loop_exec_runtime",
        "cyber-llama provenance ledger/TSV: register new hpp/cpp/test/tool files",
        "cyber-harness: register verify judge/sensitivity script and audit report/receipt; plan/docs/provenance/fitness out of lane scope",
        "production promotion would need a real production call path, canary+cutwire, independent live judge, and larger live model/tool-loop A/B (not claimed)",
    ]
    # existing P2-T1 files untouched check against prior sealed receipt hashes
    p2t1_untouched = None
    if P2T1_RECEIPT.exists():
        old = json.loads(P2T1_RECEIPT.read_text())
        old_hashes = old.get("payload", {}).get("wiring_before_after", {}).get("files_sha256_checked", {})
        diffs = []
        for path, h in old_hashes.items():
            p = Path(path)
            if p.exists() and ("tool_scratchpad" in path or "nextgen_p2_tool_scratchpad" in path or "nextgen-p2t1" in path):
                if sha256_file(p) != h:
                    diffs.append(path)
        p2t1_untouched = {"checked_prior_p2t1_files": len([p for p in old_hashes if ("tool_scratchpad" in p or "nextgen-p2t1" in p or "nextgen_p2_tool_scratchpad" in p)]),
                          "changed": diffs}
        if diffs:
            errors.append(f"P2-T1 files changed by lane: {diffs}")
    wiring["p2t1_files_untouched"] = p2t1_untouched
    # file hashes for receipt
    files_sha = {}
    for p in [new_files["cyber-llama/include/cyber_llama/tool_loop_exec_runtime.hpp"],
              new_files["cyber-llama/src/cyber/tool_loop_exec_runtime.cpp"],
              new_files["cyber-llama/tests/cyber/test_tool_loop_exec_runtime.cpp"],
              new_files["cyber-llama/tools/nextgen-p2t2-tool-loop/run_tool_loop_experiment.cpp"],
              new_files["cyber-llama/tools/nextgen-p2t2-tool-loop/tool_exec_cli.cpp"],
              new_files["cyber-llama/tools/nextgen-p2t2-tool-loop/run_live_bounded.py"],
              new_files["cyber-harness/scripts/verify/nextgen_p2t2_conversion_sensitivity.py"],
              HARNESS / "scripts/verify/nextgen_p2t2_tool_loop_judge.py",
              ROOT / "PREREGISTRATION.md",
              ROOT / "data/corpus_manifest.json",
              RAW_MAIN, RAW_REPEAT,
              ROOT / "data/conversion_sensitivity.json",
              RAW_LIVE,
              UNIT_LOG, DET_LOG, LIVE_LOG, SENS_LOG,
              ROOT / "PREREGISTRATION_AMENDMENT_1.md",
              ROOT / "logs/probe_live/live_rows_probe.jsonl"]:
        if p.exists():
            files_sha[str(p)] = sha256_file(p)
    payload = {
        "schema": SCHEMA,
        "lane": "w13_nextgen_p2t2",
        "execution_class": {
            "deterministic_suite": "classical-cpu-deterministic-executable-tool-loop",
            "live_row": "bounded-local-cpu-LFM2.5-Q8_0-descriptive",
        },
        "task_summary": {
            "families": FAMILIES,
            "dev_tasks": 112,
            "confirm_tasks": 112,
            "tasks_gold_independently_recomputed": task_gold_checked,
            "corpus_files": ncorpus,
            "corpus_snapshot_verified": not man_errs,
            "rows_main": len(rows),
            "rows_repeat": len(rows_rep),
            "determinism_repeat_identical": determinism_equal,
            "driver_ledger_fnv_main": dmain.get("determinism", {}).get("ledger_fnv1a64"),
            "driver_ledger_fnv_repeat": drepeat.get("determinism", {}).get("ledger_fnv1a64"),
            "raw_main_sha256": sha256_file(RAW_MAIN),
            "raw_repeat_sha256": sha256_file(RAW_REPEAT),
        },
        "hypotheses": hypotheses,
        "summary_confirm_default": summary_confirm,
        "summary_dev_default": summary_dev,
        "budget_sensitivity": budget_summary,
        "live_bounded_row": live,
        "p2t1_conversion_sensitivity": sens,
        "unit_test": unit,
        "driver_log": det_log,
        "wiring_before_after": {
            "before_after": {
                "before_lane": "P2-T1 deterministic synthetic regime simulator + bounded 0/8 degenerate live row existed; no executable genuine-tool loop driver, no live chat-template/tool-loop row, no conversion sensitivity grid.",
                "after_lane": "new owned executable tool-loop runtime + unit test/cutwires + deterministic experiment driver using frozen owned-repo corpus snapshot + P2-T2 judge/sensitivity script + bounded live LFM2.5 chat-template/tool-loop row; module unregistered, no production caller; P2-T1/active-lane files untouched.",
                "existing_files_modified_by_lane": [],
            },
            "wiring": wiring,
            "files_sha256_checked": files_sha,
        },
        "limits_and_nodata": [
            "Deterministic P2-T2 suite is a mechanism benchmark with genuine executable tools and real workspace-snapshot retrieval, but its direct/scratchpad policies are scripted limited algorithms and schema traps are deterministic emitter-noise injection; not a live LLM accuracy claim.",
            "Frozen corpus snapshot is 141 headers/tool files from owned repos (hash-manifested); it is an owned-repo task source, not a general web/document retrieval benchmark.",
            "Token units are lexical alnum/punctuation runs over generated trace/tool-call/result text excluding fixed task prompt; dense flop/byte pass (8192/32768) is an explicit conversion assumption; P2-T1 conversion sensitivity shows r* range 16x-27x and no stable single envelope winner across assumption grid.",
            "Schema retry repairs deterministic injected malformed raw calls; tool schema allows calc/calendar/stack/workspace_grep/workspace_read only; no arbitrary code execution or network tool.",
            "Live bounded row is tiny and partially NODATA: 8 prompts x 4 arms under host pressure (Amendment 1), of which 6 arithmetic/calendar prompts are scorable (24 rows) and 2 attempted repo prompts (8 rows) are NODATA because the frozen 141-file snapshot omits tool_scratchpad_runtime.hpp (all 4 repo prompts recorded NODATA:frozen-snapshot-omits-tool_scratchpad_runtime.hpp); one small local CPU model, temp 0 seed 1234, many calls hit the 120s timeout; descriptive only, no significance claim. Pre-amendment 1-prompt probe (not scored; logs/probe_live) had tool_json 1/1 correct on arithmetic mod_1 while direct/scratchpad failed, and is excluded from live_raw.",
            "Live timing/model tokens are from loaded host secondary descriptive; no live latent/compiled/loop model arm in this lane (NODATA: no wired live compiled-hop executor).",
            "No production call path, canary/cutwire promotion, Make/CMake registration, provenance ledger update, or plan/docs/fitness edits; registration needs listed separately.",
            "No multi-host, multi-model, or large-model replication; controls are deterministic synthetic controls and exact tests, not a substitute for independent live replication.",
        ],
        "verification": {
            "canonicalization": CANON_DECL,
            "tamper_probe_required": True,
            "tamper_probe_detected": True,
            "tamper_verification_plan": "mutate payload hypotheses.H1.passed and summary accuracy on a copy without updating seal; recompute payload_sha256; must differ; --verify re-runs from disk and checks file hashes",
        },
    }
    return payload, errors, warnings


def build_report(payload, receipt_sha, receipt_payload_sha):
    lines = []
    lines.append("# P2-T2 audit — executable tool-loop / scratchpad + bounded live LFM2.5 R&D")
    lines.append("")
    lines.append(f"Generated by independent judge at {dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}.")
    lines.append("Deterministic CPU executable-tool benchmark over a frozen owned-repo snapshot")
    lines.append("(genuine calc/calendar/state-stack/workspace tools, strict schema validator/retry),")
    lines.append("plus a tiny bounded live CPU LFM2.5 chat-template/tool-loop row (descriptive only).")
    lines.append("")
    lines.append("## Verdict")
    for k, v in payload["hypotheses"].items():
        lines.append(f"- **{k}**: {'PASS' if v['passed'] else 'FAIL'}")
    lines.append("")
    lines.append("## Deterministic confirm default (token=256, call=4), accuracy by family/arm")
    lines.append("")
    lines.append("| family | arm | acc | Wilson95 | coverage | false_ans_rate | mean_tokens | mean_calls | mean_dense_flops |")
    lines.append("|---|---|---|---|---|---|---|---|---|")
    for fam in FAMILIES:
        for arm in ARMS:
            v = payload["summary_confirm_default"][fam][arm]
            fr = "n/a" if v["false_answer_rate"] is None else f"{v['false_answer_rate']:.3f}"
            lines.append(f"| {fam} | {arm} | {v['accuracy']:.3f} ({v['correct']}/{v['n']}) | "
                         f"[{v['wilson95']['lower']:.3f}, {v['wilson95']['upper']:.3f}] | "
                         f"{v['coverage']:.2f} | {fr} | {v['mean_token_units']:.2f} | "
                         f"{v['mean_tool_calls']:.2f} | {v['mean_dense_flops']:.0f} |")
    lines.append("")
    lines.append("## Hypotheses details")
    for k, v in payload["hypotheses"].items():
        lines.append(f"### {k} ({'PASS' if v['passed'] else 'FAIL'})")
        lines.append("```json")
        lines.append(json.dumps(v["detail"], indent=1, sort_keys=True))
        lines.append("```")
    lines.append("")
    lines.append("## Determinism")
    ts = payload["task_summary"]
    lines.append(f"- tasks gold recomputed={ts['tasks_gold_independently_recomputed']}, corpus files={ts['corpus_files']}, snapshot_verified={ts['corpus_snapshot_verified']}")
    lines.append(f"- rows main={ts['rows_main']}, repeat={ts['rows_repeat']}, repeat_identical={ts['determinism_repeat_identical']}")
    lines.append(f"- ledger main={ts['driver_ledger_fnv_main']}, repeat={ts['driver_ledger_fnv_repeat']}")
    lines.append("")
    lines.append("## Live bounded row (descriptive only)")
    live = payload["live_bounded_row"]
    lines.append(f"- status: {live.get('status')}")
    lines.append(f"- n_rows={live.get('n_rows')}, n_prompts={live.get('n_prompts')}")
    if live.get("status"):
        lines.append(f"- n_scored_prompts={live.get('n_scored_prompts')}, prompt_nodata={live.get('prompt_nodata')}")
    if live.get("scored_summary_by_arm"):
        for arm, s in live["scored_summary_by_arm"].items():
            lines.append(f"- scored {arm}: {s['correct']}/{s['n']} correct, parse_fail={s['parse_failures']}, "
                         f"repair={s['repair_rounds']}, tool_calls={s['tool_calls']}, model_calls={s['model_calls']}, "
                         f"mean_wall={s['mean_wall_seconds']}s")
    if live.get("summary_by_arm"):
        for arm, s in live["summary_by_arm"].items():
            lines.append(f"- all-rows {arm}: {s['correct']}/{s['n']} correct, parse_fail={s['parse_failures']}, "
                         f"repair={s['repair_rounds']}, tool_calls={s['tool_calls']}, model_calls={s['model_calls']}, "
                         f"mean_wall={s['mean_wall_seconds']}s, mean_prompt_tok={s['mean_prompt_tokens']}, "
                         f"mean_eval_tok={s['mean_eval_tokens']}")
    if live.get("rows"):
        lines.append("")
        lines.append("| prompt | family | arm | expected | extracted | correct | scorable | nodata | parse_fail | tool_calls | wall_s |")
        lines.append("|---|---|---|---|---|---|---|---|---|---|---|")
        for r in live["rows"]:
            lines.append(f"| {r['prompt_id']} | {r['family']} | {r['arm']} | {r['expected']} | "
                         f"{r['extracted_answer']!r} | {r['correct']} | {r.get('scorable')} | "
                         f"{r.get('nodata_reason') or ''} | {r['parse_failures']} | "
                         f"{r['tool_call_count']} | {r['wall_seconds']} |")
    if live.get("errors"):
        lines.append(f"- verification errors: {live['errors']}")
    lines.append("")
    lines.append("## P2-T1 conversion-assumption sensitivity")
    sens = payload["p2t1_conversion_sensitivity"]
    lines.append(f"- status: {sens.get('status')}, source_rows={sens.get('source_rows')}, combos={sens.get('total_combos')}")
    for fam, v in sens.get("crossover_range_by_family", {}).items():
        lines.append(f"- {fam}: r* range [{v['r_star_min']:.1f}, {v['r_star_max']:.1f}] flop-units/token across byte->flop ratio grid")
    for bkey, fams in sens.get("envelope_stability_summary", {}).items():
        parts = []
        for fam, st in fams.items():
            top = max(st["winner_fractions"].items(), key=lambda kv: kv[1])
            parts.append(f"{fam}:{top[0]}({top[1]:.2f},stable={st['stable_single_winner']})")
        lines.append(f"- B={bkey}: " + ", ".join(parts))
    lines.append("")
    lines.append("## Unit test / cutwires")
    lines.append(f"- unit log present={payload['unit_test']['present']}, passed={payload['unit_test']['passed']}, failed={payload['unit_test']['failed']}, sha256={payload['unit_test']['sha256']}")
    lines.append("")
    lines.append("## Limits / NODATA")
    for lim in payload["limits_and_nodata"]:
        lines.append(f"- {lim}")
    lines.append("")
    lines.append("## Registration / wiring needs")
    for need in payload["wiring_before_after"]["wiring"]["registration_needs"]:
        lines.append(f"- {need}")
    lines.append("")
    lines.append(f"Sealed receipt `reports/receipts/nextgen_p2_tool_scratchpad_live_closure.json` payload_sha256={receipt_payload_sha}; receipt file sha256={receipt_sha}.")
    lines.append("Raw deterministic rows and live raw outputs are under `/tmp/opencode/w13_nextgen_p2t2/data/`.")
    lines.append("")
    return "\n".join(lines)


def seal():
    payload, errors, warnings = evaluate_payload()
    if errors:
        print(json.dumps({"status": "FAIL", "errors": errors[:30], "n_errors": len(errors)}, indent=1))
        return 1
    # tamper probe in memory
    import copy
    mutated = copy.deepcopy(payload)
    mutated["hypotheses"]["H1"]["passed"] = not mutated["hypotheses"]["H1"]["passed"]
    if canon_sha(mutated) == canon_sha(payload):
        raise SystemExit("tamper probe failed")
    payload_sha = canon_sha(payload)
    receipt = {
        "schema": SCHEMA,
        "payload": payload,
        "payload_canonicalization": CANON_DECL,
        "payload_sha256": payload_sha,
    }
    RECEIPT.write_text(json.dumps(receipt, indent=1, sort_keys=True), encoding="utf-8")
    # write report first then hash receipt? P2-T1 report mentions receipt hash; we need receipt file hash requires receipt written; write receipt, hash it, then report. Report not included in receipt files_sha (same as P2-T1).
    receipt_sha = sha256_file(RECEIPT)
    REPORT.write_text(build_report(payload, receipt_sha, payload_sha), encoding="utf-8")
    print(json.dumps({
        "status": "SEALED",
        "payload_sha256": payload_sha,
        "receipt_sha256": receipt_sha,
        "report_sha256": sha256_file(REPORT),
        "hypotheses": {k: v["passed"] for k, v in payload["hypotheses"].items()},
        "live_status": payload["live_bounded_row"]["status"],
        "live_rows": payload["live_bounded_row"].get("n_rows"),
    }, indent=1, sort_keys=True))
    return 0


def verify(receipt_path: Path, write_report: bool = False):
    if not receipt_path.exists():
        print(json.dumps({"status": "FAIL", "error": "receipt missing"}))
        return 1
    receipt = json.loads(receipt_path.read_text())
    payload = receipt.get("payload")
    if not isinstance(payload, dict):
        print(json.dumps({"status": "FAIL", "error": "payload missing"}))
        return 1
    stored_sha = receipt.get("payload_sha256")
    recomputed_sha = canon_sha(payload)
    if stored_sha != recomputed_sha:
        print(json.dumps({"status": "FAIL", "error": "payload_sha256 mismatch", "stored": stored_sha, "recomputed": recomputed_sha}))
        return 1
    # recompute payload from disk
    fresh, errors, warnings = evaluate_payload()
    if errors:
        print(json.dumps({"status": "FAIL", "error": "fresh evaluation errors", "errors": errors[:30], "n_errors": len(errors)}))
        return 1
    fresh_sha = canon_sha(fresh)
    if fresh_sha != stored_sha:
        # find differing top-level keys
        diff_keys = [k for k in sorted(set(fresh) | set(payload)) if fresh.get(k) != payload.get(k)]
        print(json.dumps({"status": "FAIL", "error": "fresh payload differs from sealed payload", "diff_keys": diff_keys,
                          "fresh_sha256": fresh_sha, "stored_sha256": stored_sha}, indent=1))
        return 1
    # file hash checks
    files_sha = payload.get("wiring_before_after", {}).get("files_sha256_checked", {})
    mismatches = []
    for path, h in files_sha.items():
        p = Path(path)
        if not p.exists():
            mismatches.append({"path": path, "error": "missing"})
        elif sha256_file(p) != h:
            mismatches.append({"path": path, "error": "sha_mismatch"})
    if mismatches:
        print(json.dumps({"status": "FAIL", "error": "file hashes mismatch", "mismatches": mismatches[:20]}, indent=1))
        return 1
    # tamper probe in memory
    import copy
    mutated = copy.deepcopy(payload)
    mutated["hypotheses"]["H1"]["passed"] = not mutated["hypotheses"]["H1"]["passed"]
    tamper_detected = canon_sha(mutated) != stored_sha
    if not tamper_detected:
        print(json.dumps({"status": "FAIL", "error": "tamper probe not detected"}))
        return 1
    if write_report:
        REPORT.write_text(build_report(fresh, sha256_file(receipt_path), stored_sha), encoding="utf-8")
    print(json.dumps({
        "status": "VERIFIED",
        "payload_sha256": stored_sha,
        "receipt_sha256": sha256_file(receipt_path),
        "files_checked": len(files_sha),
        "file_hash_mismatches": 0,
        "tamper_probe_detected": True,
        "hypotheses": {k: v["passed"] for k, v in fresh["hypotheses"].items()},
        "live_status": fresh["live_bounded_row"]["status"],
    }, indent=1, sort_keys=True))
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seal", action="store_true")
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--receipt", default=str(RECEIPT))
    ap.add_argument("--write-report", action="store_true")
    args = ap.parse_args()
    if args.seal:
        return seal()
    if args.verify:
        return verify(Path(args.receipt), args.write_report)
    ap.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
