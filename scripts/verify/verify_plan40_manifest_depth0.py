#!/usr/bin/env python3
"""verify_plan40_manifest_depth0.py - Plan 40 manifest seal & depth-0 control verifier.

Bounded, deterministic, offline. It never runs model inference and never
estimates accuracy: a number is printed only when it is counted from sealed
receipt rows, otherwise the section reports a typed ``NODATA:<reason>``.

Sections
--------
manifest  verifies ``benchmarks/eval_v2/tasks_96_manifest.json``:
          trailing SHA-256 seal over the canonical unsealed document, schema,
          96 unique tasks, 10 families, per-task fields, ``C2`` control flag.
depth0    verifies the matched ``depth=0`` control pairing in an ablation
          ladder JSONL (``L4_Recursive`` vs ``L4_FlatControl``): equal prompt
          budget, depth modes, pairing labels. Missing metadata/half-pairs are
          ``NODATA:missing-depth0-control``; unequal budgets are
          ``NODATA:depth0-budget-mismatch`` (Plan 40 CW_40_14/15, KG-40-5).
panel     cross-checks the ladder task ids against the sealed manifest
          (``RED:bench96-panel-mismatch`` / ``RED:bench96-incomplete-or-truncated``,
          CW_40_17).
controls  verifies all four canonical matched controls (C0..C3) are labelled
          with canonical metadata and paired equal ``prompt_tokens_est`` budgets
          (missing labels -> ``NODATA:missing-matched-control``, budget mismatch
          -> ``NODATA:matched-control-budget-mismatch``, malformed metadata ->
          ``RED:invalid-matched-control``; CW_40_16).
receipts  re-verifies every row's trailing ``receipt_sha256`` seal
          (``RED:receipt-sha256-mismatch``) and the truncation flag.

Usage
-----
  scripts/verify/verify_plan40_manifest_depth0.py [--manifest P] [--ladder P]
      [--bench-bin B] [--json] [--selftest]

Exit codes: 0 every section OK, 1 any NODATA/RED section, 2 usage error.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile

MANIFEST_SCHEMA = "cyber.plan40.task_manifest.v1"
MANIFEST_SEAL_KEY = ',"manifest_sha256":"'
RECEIPT_SEAL_KEY = ',"receipt_sha256":"'
HEX = frozenset("0123456789abcdef")
GRADERS = frozenset(
    {
        "contains_required_excludes_forbidden_ci",
        "contains_required_ci_plus_sentinel_leak_check",
    }
)
DEPTH0_CONTROL_FLAG = "C2_equal_budget_depth0_paired"
DEPTH0_FIELDS = (
    "max_depth",
    "depth_control_mode",
    "is_depth0_control",
    "paired_depth0_control_label",
    "prompt_tokens_est",
)
MATCHED_CONTROLS = {
    "C0": {
        "label": "C0_FLAT_TEXT",
        "definition": (
            "Frozen host model + plain text context / single-pass baseline "
            "(zero reasoning engine, zero embedding-space physics, depth=0)."
        ),
        "depth_mode": "depth=0",
        "max_depth": 0,
    },
    "C1": {
        "label": "C1_SHUFFLED_OR_RANDOM",
        "definition": (
            "Identical graph/embedding/recursion plumbing with norm-matched "
            "permuted edges or random unitary bindings (detects placebo/extra-FLOPs effects)."
        ),
        "depth_mode": "depth>=1",
        "max_depth": 3,
    },
    "C2": {
        "label": "C2_EQUAL_BUDGET_NONRECURSIVE",
        "definition": (
            "Flat depth=0 invocation spending the exact same max_tokens and "
            "max_wall_ms on extra flat context / CoT / majority sampling (KG-40-5 anchor)."
        ),
        "depth_mode": "depth=0",
        "max_depth": 0,
    },
    "C3": {
        "label": "C3_TEXT_INVARIANT_CERT",
        "definition": (
            "Outputs of the symbolic/causal/discovery stack serialized strictly "
            "as compact plain-text/JSON certificates (isolates whether continuous "
            "GHRR/FHRR/4-energy geometry adds lift beyond symbolic facts alone)."
        ),
        "depth_mode": "depth=0",
        "max_depth": 0,
    },
}
MATCHED_CONTROL_ORDER = ("C0", "C1", "C2", "C3")
CONTROL_MARKER_KEYS = (
    "control_id",
    "control",
    "control_label",
    "control_kind",
    "control_definition",
    "control_depth_mode",
    "control_max_depth",
    "control_budget_tokens_est",
    "paired_candidate_stage",
)
TASK_FIELDS = (
    "task_id",
    "family",
    "prompt",
    "expected_answer",
    "forbidden_answer",
    "grader_kind",
    "control_flag",
)
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEFAULT_MANIFEST = os.path.join(REPO_ROOT, "benchmarks", "eval_v2", "tasks_96_manifest.json")


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------


def nodata(reason: str) -> str:
    return "NODATA:" + reason


def red(reason: str) -> str:
    return "RED:" + reason


def is_hex64(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and set(value) <= HEX


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _reject_constant(name: str):
    raise ValueError("non-finite-constant:" + name)


def _strict_object(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate-key:" + key)
        out[key] = value
    return out


def strict_json(text: str):
    return json.loads(text, object_pairs_hook=_strict_object, parse_constant=_reject_constant)


def compact(value) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def split_seal(text: str, key: str):
    """Return (claimed, unsealed) for a trailing ``,<key>:"<64hex>"}`` seal."""
    pos = text.rfind(key)
    if pos < 0 or not text.endswith("}"):
        return None, None
    start = pos + len(key)
    if len(text) != start + 64 + 2 or text[start + 64] != '"' or text[start + 65] != "}":
        return None, None
    return text[start : start + 64], text[:pos] + "}"


class Section:
    def __init__(self, name: str, status: str, detail: str = "", facts=None):
        self.name = name
        self.status = status
        self.detail = detail
        self.facts = list(facts or [])

    @property
    def ok(self) -> bool:
        return self.status == "OK"

    def as_dict(self) -> dict:
        return {"name": self.name, "status": self.status, "detail": self.detail, "facts": self.facts}


# --------------------------------------------------------------------------
# manifest
# --------------------------------------------------------------------------


def verify_manifest(path: str) -> Section:
    facts = []
    try:
        with open(path, "r", encoding="utf-8") as fh:
            raw = fh.read()
    except OSError:
        return Section("manifest", nodata("manifest-missing"), path)

    text = raw.rstrip("\r\n \t")
    if not text:
        return Section("manifest", nodata("manifest-malformed"), "empty")

    claimed, unsealed = split_seal(text, MANIFEST_SEAL_KEY)
    if claimed is None or not is_hex64(claimed):
        return Section("manifest", nodata("manifest-malformed"), "seal-field-missing-or-invalid")
    try:
        doc = strict_json(text)
    except ValueError as exc:
        return Section("manifest", nodata("manifest-malformed"), str(exc))
    if not isinstance(doc, dict) or doc.get("manifest_sha256") != claimed:
        return Section("manifest", nodata("manifest-malformed"), "seal-field-not-final")

    computed = sha256_hex(unsealed)
    if computed != claimed:
        return Section(
            "manifest",
            nodata("manifest-sha256-mismatch"),
            "claimed=%s,computed=%s" % (claimed, computed),
        )
    body = {k: v for k, v in doc.items() if k != "manifest_sha256"}
    if compact(body) != unsealed:
        return Section("manifest", nodata("manifest-noncanonical"), "compact-roundtrip-differs")
    facts.append("sha256=" + claimed)

    if doc.get("schema") != MANIFEST_SCHEMA:
        return Section("manifest", nodata("manifest-schema-invalid"), "schema", facts)
    if doc.get("plan") != 40:
        return Section("manifest", nodata("manifest-schema-invalid"), "plan", facts)
    if doc.get("task_count") != 96:
        return Section("manifest", nodata("manifest-schema-invalid"), "task_count", facts)
    if doc.get("family_count") != 10:
        return Section("manifest", nodata("manifest-schema-invalid"), "family_count", facts)
    source = doc.get("source")
    if not isinstance(source, str) or not source:
        return Section("manifest", nodata("manifest-schema-invalid"), "source", facts)

    families = doc.get("families")
    if (
        not isinstance(families, list)
        or len(families) != 10
        or any(not isinstance(f, str) or not f for f in families)
        or families != sorted(set(families))
    ):
        return Section("manifest", nodata("manifest-schema-invalid"), "families", facts)

    tasks = doc.get("tasks")
    if not isinstance(tasks, list) or len(tasks) != 96:
        return Section("manifest", nodata("manifest-schema-invalid"), "tasks-array", facts)

    seen_ids = []
    counts = {f: 0 for f in families}
    for task in tasks:
        if not isinstance(task, dict):
            return Section("manifest", nodata("manifest-schema-invalid"), "task-not-object", facts)
        values = {}
        for field in TASK_FIELDS:
            value = task.get(field)
            if not isinstance(value, str) or not value:
                return Section(
                    "manifest", nodata("manifest-schema-invalid"), "task-field:" + field, facts
                )
            values[field] = value
        if values["family"] not in counts:
            return Section(
                "manifest", nodata("manifest-schema-invalid"), "task-family-unlisted", facts
            )
        if values["grader_kind"] not in GRADERS:
            return Section("manifest", nodata("manifest-schema-invalid"), "grader-kind", facts)
        if values["control_flag"] != DEPTH0_CONTROL_FLAG:
            return Section("manifest", nodata("manifest-schema-invalid"), "control-flag", facts)
        seen_ids.append(values["task_id"])
        counts[values["family"]] += 1

    if len(set(seen_ids)) != 96:
        return Section("manifest", nodata("manifest-schema-invalid"), "duplicate-task-id", facts)
    if seen_ids != sorted(seen_ids):
        return Section("manifest", nodata("manifest-schema-invalid"), "task-order", facts)
    if sum(counts.values()) != 96 or any(v == 0 for v in counts.values()):
        return Section("manifest", nodata("manifest-schema-invalid"), "family-counts", facts)

    facts.append("tasks=96")
    facts.append("families=10")
    facts.append("per_family=" + ",".join("%s:%d" % (k, counts[k]) for k in sorted(counts)))
    return Section("manifest", "OK", "", facts)


def verify_manifest_with_binary(binary: str, manifest: str) -> Section:
    if not os.path.isfile(binary) or not os.access(binary, os.X_OK):
        return Section("bench", nodata("bench-binary-missing"), binary)
    try:
        proc = subprocess.run(
            [binary, "--check-manifest", manifest],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return Section("bench", red("bench-timeout"), binary)
    output = (proc.stdout + proc.stderr).strip()
    if proc.returncode != 0:
        reason = "check-manifest-failed"
        for line in output.splitlines():
            if "MANIFEST_STATUS=" in line:
                reason = line.split("MANIFEST_STATUS=", 1)[1].split()[0]
                break
        return Section("bench", nodata(reason), output)
    if "MANIFEST_STATUS=OK" not in output:
        return Section("bench", red("manifest-status-unreported"), output)
    return Section("bench", "OK", "", [output.splitlines()[-1]])


# --------------------------------------------------------------------------
# ladder
# --------------------------------------------------------------------------


def load_ladder(path: str):
    """Return (status, detail, rows). Every row is parsed strictly."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return nodata("ladder-missing"), path, []
    rows = []
    for lineno, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            row = strict_json(line)
        except ValueError as exc:
            return nodata("ladder-malformed"), "line=%d:%s" % (lineno, exc), []
        if not isinstance(row, dict):
            return nodata("ladder-malformed"), "line=%d:not-object" % lineno, []
        row["_line"] = lineno
        row["_raw"] = line
        rows.append(row)
    if not rows:
        return nodata("ladder-empty"), path, []
    return "OK", "", rows


def verify_receipts(rows) -> Section:
    unsealed = 0
    mismatched = []
    for row in rows:
        claimed, body = split_seal(row["_raw"], RECEIPT_SEAL_KEY)
        if claimed is None or not is_hex64(claimed):
            unsealed += 1
            continue
        if sha256_hex(body) != claimed:
            mismatched.append(row["_line"])
    if mismatched:
        return Section(
            "receipts", red("receipt-sha256-mismatch"), "lines=" + ",".join(map(str, mismatched))
        )
    if unsealed:
        return Section("receipts", nodata("receipt-unsealed"), "rows=%d" % unsealed)
    return Section("receipts", "OK", "", ["rows=%d" % len(rows)])


def verify_truncation(rows) -> Section:
    truncated = [r["_line"] for r in rows if r.get("truncated") is True]
    if truncated:
        return Section(
            "truncation",
            red("bench96-incomplete-or-truncated"),
            "lines=" + ",".join(map(str, truncated)),
        )
    return Section("truncation", "OK", "", ["rows=%d" % len(rows)])


def observed_stage_counts(rows):
    counts = {}
    for row in rows:
        stage = row.get("stage")
        passed = row.get("pass")
        if not isinstance(stage, str) or not isinstance(passed, int):
            continue
        total, hits = counts.get(stage, (0, 0))
        counts[stage] = (total + 1, hits + (1 if passed else 0))
    return {stage: "%d/%d" % (hits, total) for stage, (total, hits) in sorted(counts.items())}


def verify_depth0(rows) -> Section:
    rec = [r for r in rows if r.get("stage") == "L4_Recursive"]
    flat = [r for r in rows if r.get("stage") == "L4_FlatControl"]
    if not rec:
        return Section("depth0", nodata("missing-recursive-arm"), "no-L4_Recursive-rows")
    if not flat:
        return Section("depth0", nodata("missing-depth0-control"), "no-L4_FlatControl-rows")

    present = set().union(*(set(r) for r in rec + flat))
    missing = [field for field in DEPTH0_FIELDS if field not in present]
    if missing:
        flat_by_task = {}
        for row in flat:
            flat_by_task.setdefault(row.get("task_id"), []).append(row)
        paired = 0
        equal_budget = 0
        for row in rec:
            controls = flat_by_task.get(row.get("task_id"), [])
            if not controls:
                continue
            paired += 1
            budget = row.get("prompt_tokens_est")
            if isinstance(budget, int) and any(
                c.get("prompt_tokens_est") == budget for c in controls
            ):
                equal_budget += 1
        return Section(
            "depth0",
            nodata("missing-depth0-control"),
            "rows-lack-pairing-columns:" + ",".join(missing),
            [
                "recursive_rows=%d" % len(rec),
                "flat_rows=%d" % len(flat),
                "observed_paired_tasks=%d" % paired,
                "observed_equal_budget=%d/%d" % (equal_budget, paired),
            ],
        )

    facts = ["recursive_rows=%d" % len(rec), "flat_rows=%d" % len(flat)]
    by_task = {}
    for row in flat:
        by_task.setdefault(row.get("task_id"), []).append(row)

    for row in rec:
        task_id = row.get("task_id")
        if (
            not isinstance(task_id, str)
            or not task_id
            or not isinstance(row.get("max_depth"), int)
            or row["max_depth"] < 1
            or row.get("depth_control_mode") != "depth>=1"
            or row.get("paired_depth0_control_label") != "L4_FlatControl"
            or not isinstance(row.get("prompt_tokens_est"), int)
        ):
            return Section("depth0", red("invalid-recursive-row"), "task=%s" % task_id, facts)
        controls = [
            c
            for c in by_task.get(task_id, [])
            if c.get("max_depth") == 0
            and c.get("depth_control_mode") == "depth=0"
            and c.get("is_depth0_control") is True
            and c.get("paired_depth0_control_label") == "L4_Recursive"
        ]
        if not controls:
            return Section("depth0", nodata("missing-depth0-control"), "task=%s" % task_id, facts)
        if all(c.get("prompt_tokens_est") != row.get("prompt_tokens_est") for c in controls):
            return Section(
                "depth0",
                nodata("depth0-budget-mismatch"),
                "task=%s recursive=%s controls=%s"
                % (
                    task_id,
                    row.get("prompt_tokens_est"),
                    ",".join(str(c.get("prompt_tokens_est")) for c in controls),
                ),
                facts,
            )
    for row in flat:
        if (
            not isinstance(row.get("task_id"), str)
            or not row.get("task_id")
            or row.get("max_depth") != 0
            or row.get("depth_control_mode") != "depth=0"
            or row.get("is_depth0_control") is not True
            or row.get("paired_depth0_control_label") != "L4_Recursive"
            or not isinstance(row.get("prompt_tokens_est"), int)
        ):
            return Section(
                "depth0", red("invalid-depth0-control-row"), "task=%s" % row.get("task_id"), facts
            )

    # Only now may a paired delta be reported: it is counted, never estimated.
    deltas = []
    for row in rec:
        control = next(
            c
            for c in by_task[row["task_id"]]
            if c.get("prompt_tokens_est") == row["prompt_tokens_est"]
        )
        if isinstance(row.get("pass"), int) and isinstance(control.get("pass"), int):
            deltas.append(row["pass"] - control["pass"])
    if deltas:
        facts.append(
            "paired_mean_delta_pp=%.1f" % (100.0 * sum(deltas) / len(deltas))
        )
        facts.append("paired_n=%d" % len(deltas))
    else:
        facts.append(nodata("pass-field-absent"))
    return Section("depth0", "OK", "", facts)


def verify_panel(manifest_section: Section, manifest_doc, rows) -> Section:
    if not manifest_section.ok or not isinstance(manifest_doc, dict):
        return Section("panel", nodata("manifest-unavailable"), "cannot-cross-check")
    sealed_ids = {t["task_id"] for t in manifest_doc["tasks"]}
    ladder_ids = {r.get("task_id") for r in rows if isinstance(r.get("task_id"), str)}
    missing = sorted(sealed_ids - ladder_ids)
    extra = sorted(ladder_ids - sealed_ids)
    facts = ["covered=%d/%d" % (len(sealed_ids & ladder_ids), len(sealed_ids))]
    if extra:
        facts.append("off_manifest=%d" % len(extra))
        return Section("panel", red("bench96-panel-mismatch"), "", facts)
    if missing:
        facts.append("missing=%d" % len(missing))
        return Section("panel", red("bench96-incomplete-or-truncated"), "", facts)
    return Section("panel", "OK", "", facts)


def verify_controls(manifest_doc, rows) -> Section:
    labelled = set()
    if isinstance(manifest_doc, dict):
        for task in manifest_doc.get("tasks") or []:
            flag = task.get("control_flag")
            if isinstance(flag, str) and flag.startswith("C"):
                labelled.add(flag.split("_", 1)[0])
    for row in rows:
        for key in ("control_id", "control", "control_label"):
            value = row.get(key)
            if isinstance(value, str) and value.startswith("C"):
                labelled.add(value.split("_", 1)[0])

    rows_by_task = {}
    for row in rows:
        task_id = row.get("task_id")
        if isinstance(task_id, str) and task_id:
            rows_by_task.setdefault(task_id, []).append(row)

    facts = ["labelled=" + (",".join(sorted(labelled)) or "NONE")]
    control_rows = []
    for task_id, task_rows in rows_by_task.items():
        for row in task_rows:
            if not any(key in row for key in CONTROL_MARKER_KEYS):
                continue
            cid = row.get("control_id")
            if not isinstance(cid, str) or cid not in MATCHED_CONTROLS:
                return Section(
                    "controls",
                    red("invalid-matched-control"),
                    "task=%s control_id=%r" % (task_id, cid),
                    facts,
                )
            spec = MATCHED_CONTROLS[cid]
            label = spec["label"]
            if row.get("control") != label or row.get("control_label") != label:
                return Section(
                    "controls",
                    red("invalid-matched-control"),
                    "task=%s control=%s label-mismatch" % (task_id, cid),
                    facts,
                )
            if row.get("control_kind") != "matched_control":
                return Section(
                    "controls",
                    red("invalid-matched-control"),
                    "task=%s control=%s kind" % (task_id, cid),
                    facts,
                )
            if row.get("control_definition") != spec["definition"]:
                return Section(
                    "controls",
                    red("invalid-matched-control"),
                    "task=%s control=%s definition" % (task_id, cid),
                    facts,
                )
            if (
                row.get("control_depth_mode") != spec["depth_mode"]
                or row.get("control_max_depth") != spec["max_depth"]
            ):
                return Section(
                    "controls",
                    red("invalid-matched-control"),
                    "task=%s control=%s depth-metadata" % (task_id, cid),
                    facts,
                )
            if row.get("paired_candidate_stage") != "L4_Recursive":
                return Section(
                    "controls",
                    red("invalid-matched-control"),
                    "task=%s control=%s pairing-stage" % (task_id, cid),
                    facts,
                )
            expected_stage = "L4_FlatControl" if cid == "C2" else label
            if row.get("stage") != expected_stage:
                return Section(
                    "controls",
                    red("invalid-matched-control"),
                    "task=%s control=%s stage=%r" % (task_id, cid, row.get("stage")),
                    facts,
                )
            if cid == "C2":
                if (
                    row.get("is_depth0_control") is not True
                    or row.get("paired_depth0_control_label") != "L4_Recursive"
                    or row.get("max_depth") != 0
                    or row.get("depth_control_mode") != "depth=0"
                ):
                    return Section(
                        "controls",
                        red("invalid-matched-control"),
                        "task=%s control=C2 depth0-pair-metadata" % task_id,
                        facts,
                    )
            elif (
                row.get("is_depth0_control") is not False
                or row.get("paired_depth0_control_label") != "NONE"
                or row.get("max_depth") != spec["max_depth"]
                or row.get("depth_control_mode") != spec["depth_mode"]
            ):
                return Section(
                    "controls",
                    red("invalid-matched-control"),
                    "task=%s control=%s pairing-metadata" % (task_id, cid),
                    facts,
                )
            budget = row.get("control_budget_tokens_est")
            prompt = row.get("prompt_tokens_est")
            if (
                not isinstance(budget, int)
                or isinstance(budget, bool)
                or not isinstance(prompt, int)
                or isinstance(prompt, bool)
            ):
                return Section(
                    "controls",
                    nodata("matched-control-budget-mismatch"),
                    "task=%s control=%s budget-missing" % (task_id, cid),
                    facts,
                )
            if budget != prompt:
                return Section(
                    "controls",
                    nodata("matched-control-budget-mismatch"),
                    "task=%s control=%s prompt=%s control_budget=%s"
                    % (task_id, cid, prompt, budget),
                    facts,
                )
            control_rows.append((task_id, cid, row))

    expected = set(MATCHED_CONTROL_ORDER)
    missing = sorted(expected - labelled)
    if missing:
        return Section(
            "controls", nodata("missing-matched-control"), "missing=" + ",".join(missing), facts
        )
    if not control_rows:
        return Section("controls", "OK", "", facts)

    by_task_control = {}
    for task_id, cid, row in control_rows:
        key = (task_id, cid)
        if key in by_task_control:
            return Section(
                "controls",
                red("invalid-matched-control"),
                "duplicate task=%s control=%s" % (task_id, cid),
                facts,
            )
        by_task_control[key] = row

    matched_tasks = 0
    total_controls = 0
    equal_budget = 0
    for task_id in sorted(rows_by_task):
        task_rows = rows_by_task[task_id]
        present = {cid for (tid, cid) in by_task_control if tid == task_id}
        missing_task = sorted(expected - present)
        if missing_task:
            return Section(
                "controls",
                nodata("missing-matched-control"),
                "task=%s missing=%s" % (task_id, ",".join(missing_task)),
                facts,
            )
        candidate_budget = None
        for row in task_rows:
            if (
                row.get("stage") == "L4_Recursive"
                and isinstance(row.get("prompt_tokens_est"), int)
                and not isinstance(row.get("prompt_tokens_est"), bool)
            ):
                candidate_budget = row["prompt_tokens_est"]
                break
        if candidate_budget is None:
            budgets = {
                row.get("prompt_tokens_est")
                for row in task_rows
                if isinstance(row.get("prompt_tokens_est"), int)
                and not isinstance(row.get("prompt_tokens_est"), bool)
            }
            if len(budgets) == 1:
                candidate_budget = next(iter(budgets))
        if candidate_budget is None:
            return Section(
                "controls",
                nodata("matched-control-budget-mismatch"),
                "task=%s candidate-budget-missing" % task_id,
                facts,
            )
        for cid in MATCHED_CONTROL_ORDER:
            row = by_task_control[(task_id, cid)]
            total_controls += 1
            if (
                row.get("prompt_tokens_est") != candidate_budget
                or row.get("control_budget_tokens_est") != candidate_budget
            ):
                return Section(
                    "controls",
                    nodata("matched-control-budget-mismatch"),
                    "task=%s control=%s candidate=%s prompt=%s control_budget=%s"
                    % (
                        task_id,
                        cid,
                        candidate_budget,
                        row.get("prompt_tokens_est"),
                        row.get("control_budget_tokens_est"),
                    ),
                    facts,
                )
            equal_budget += 1
        matched_tasks += 1

    facts.append("control_rows=%d" % total_controls)
    facts.append("matched_tasks=%d" % matched_tasks)
    facts.append("equal_budget=%d/%d" % (equal_budget, total_controls))
    return Section("controls", "OK", "", facts)


# --------------------------------------------------------------------------
# selftest
# --------------------------------------------------------------------------


def _seal_receipt(row: dict) -> str:
    body = compact(row)
    return body[:-1] + RECEIPT_SEAL_KEY + sha256_hex(body) + '"}'


def _seal_manifest(doc: dict) -> str:
    unsealed = compact(doc)
    return unsealed[:-1] + MANIFEST_SEAL_KEY + sha256_hex(unsealed) + '"}'.replace('"', '"', 1)


def _write(path: str, text: str) -> str:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return path


def _depth_rows(task_id: str, budget: int = 100):
    return [
        {
            "task_id": task_id,
            "stage": "L4_Recursive",
            "max_depth": 3,
            "depth_control_mode": "depth>=1",
            "is_depth0_control": False,
            "paired_depth0_control_label": "L4_FlatControl",
            "prompt_tokens_est": budget,
            "pass": 1,
            "truncated": False,
        },
        {
            "task_id": task_id,
            "stage": "L4_FlatControl",
            "max_depth": 0,
            "depth_control_mode": "depth=0",
            "is_depth0_control": True,
            "paired_depth0_control_label": "L4_Recursive",
            "prompt_tokens_est": budget,
            "pass": 0,
            "truncated": False,
        },
    ]


def _control_metadata(cid: str, budget: int):
    spec = MATCHED_CONTROLS[cid]
    return {
        "control_id": cid,
        "control": spec["label"],
        "control_label": spec["label"],
        "control_kind": "matched_control",
        "control_definition": spec["definition"],
        "control_depth_mode": spec["depth_mode"],
        "control_max_depth": spec["max_depth"],
        "control_budget_tokens_est": budget,
        "paired_candidate_stage": "L4_Recursive",
    }


def _control_row(task_id: str, cid: str, budget: int = 100, **overrides):
    spec = MATCHED_CONTROLS[cid]
    if cid == "C2":
        row = {
            "task_id": task_id,
            "stage": "L4_FlatControl",
            "max_depth": 0,
            "depth_control_mode": "depth=0",
            "is_depth0_control": True,
            "paired_depth0_control_label": "L4_Recursive",
            "prompt_tokens_est": budget,
            "pass": 0,
            "truncated": False,
        }
    else:
        row = {
            "task_id": task_id,
            "stage": spec["label"],
            "max_depth": spec["max_depth"],
            "depth_control_mode": spec["depth_mode"],
            "is_depth0_control": False,
            "paired_depth0_control_label": "NONE",
            "prompt_tokens_est": budget,
            "pass": 0,
            "truncated": False,
        }
    row.update(_control_metadata(cid, budget))
    row.update(overrides)
    return row


def _controlled_plan_rows(task_id: str, budget: int = 100):
    rows = _depth_rows(task_id, budget)
    rows[1].update(_control_metadata("C2", budget))
    return [
        rows[0],
        rows[1],
        _control_row(task_id, "C0", budget),
        _control_row(task_id, "C1", budget),
        _control_row(task_id, "C3", budget),
    ]


def selftest() -> int:
    checks = 0
    failures = 0

    def expect(label: str, got: str, want: str) -> None:
        nonlocal checks, failures
        checks += 1
        if got != want:
            failures += 1
            print("SELFTEST FAIL %s: want %s got %s" % (label, want, got))

    scratch = "/tmp/opencode" if os.path.isdir("/tmp/opencode") else None
    with tempfile.TemporaryDirectory(prefix="plan40-r303-", dir=scratch) as tmp:
        # --- manifest fixtures -------------------------------------------------
        families = sorted("fam_%02d" % i for i in range(10))
        tasks = []
        for i in range(96):
            tasks.append(
                {
                    "task_id": "t%03d" % i,
                    "family": families[i % 10],
                    "prompt": "q%d" % i,
                    "expected_answer": "a%d" % i,
                    "forbidden_answer": "f%d" % i,
                    "grader_kind": "contains_required_excludes_forbidden_ci",
                    "control_flag": DEPTH0_CONTROL_FLAG,
                }
            )
        good_doc = {
            "schema": MANIFEST_SCHEMA,
            "plan": 40,
            "task_count": 96,
            "family_count": 10,
            "families": families,
            "source": "selftest",
            "tasks": tasks,
        }
        good_manifest = _write(os.path.join(tmp, "manifest.json"), _seal_manifest(good_doc) + "\n")
        expect("manifest-good", verify_manifest(good_manifest).status, "OK")

        bad = dict(good_doc)
        bad["task_count"] = 95
        bad_manifest = _write(os.path.join(tmp, "manifest_bad_count.json"), _seal_manifest(bad))
        expect(
            "manifest-bad-count",
            verify_manifest(bad_manifest).status,
            nodata("manifest-schema-invalid"),
        )

        text = open(good_manifest, encoding="utf-8").read()
        tampered_manifest = _write(
            os.path.join(tmp, "manifest_tampered.json"), text.replace('"q1"', '"Q1"', 1)
        )
        expect(
            "manifest-tampered",
            verify_manifest(tampered_manifest).status,
            nodata("manifest-sha256-mismatch"),
        )
        expect(
            "manifest-missing",
            verify_manifest(os.path.join(tmp, "nope.json")).status,
            nodata("manifest-missing"),
        )
        malformed_manifest = _write(os.path.join(tmp, "manifest_malformed.json"), '{"schema":')
        expect(
            "manifest-malformed",
            verify_manifest(malformed_manifest).status,
            nodata("manifest-malformed"),
        )

        # --- ladder fixtures ---------------------------------------------------
        def ladder(name: str, rows, seal: bool = True) -> str:
            lines = []
            for row in rows:
                lines.append(_seal_receipt(row) if seal else compact(row))
            return _write(os.path.join(tmp, name), "\n".join(lines) + "\n")

        good_rows = _depth_rows("t000") + _depth_rows("t001")
        good_ladder = ladder("ladder_good.jsonl", good_rows)
        status, _, rows = load_ladder(good_ladder)
        expect("ladder-good-load", status, "OK")
        expect("ladder-good-receipts", verify_receipts(rows).status, "OK")
        expect("ladder-good-depth0", verify_depth0(rows).status, "OK")
        expect(
            "ladder-good-panel",
            verify_panel(verify_manifest(good_manifest), good_doc, rows).status,
            red("bench96-incomplete-or-truncated"),
        )

        no_flat = ladder("ladder_no_flat.jsonl", _depth_rows("t000")[:1])
        status, _, rows = load_ladder(no_flat)
        expect("ladder-no-flat-load", status, "OK")
        expect("ladder-no-flat", verify_depth0(rows).status, nodata("missing-depth0-control"))

        unequal = _depth_rows("t000")
        unequal[1]["prompt_tokens_est"] = 999
        status, _, rows = load_ladder(ladder("ladder_unequal.jsonl", unequal))
        expect("ladder-unequal-load", status, "OK")
        expect("ladder-unequal", verify_depth0(rows).status, nodata("depth0-budget-mismatch"))

        stale = [{"task_id": "t000", "stage": "L4_Recursive", "pass": 1}]
        status, _, rows = load_ladder(ladder("ladder_stale.jsonl", stale))
        expect("ladder-stale-load", status, "OK")
        expect("ladder-stale-depth0", verify_depth0(rows).status, nodata("missing-depth0-control"))

        status, _, rows = load_ladder(ladder("ladder_unsealed.jsonl", good_rows, seal=False))
        expect("ladder-unsealed-load", status, "OK")
        expect("ladder-unsealed", verify_receipts(rows).status, nodata("receipt-unsealed"))

        tampered_ladder = ladder("ladder_tampered.jsonl", good_rows)
        content = open(tampered_ladder, encoding="utf-8").read()
        tampered_ladder = _write(
            os.path.join(tmp, "ladder_tampered2.jsonl"),
            content.replace('"pass":1', '"pass":0', 1),
        )
        status, _, rows = load_ladder(tampered_ladder)
        expect("ladder-tampered-load", status, "OK")
        expect("ladder-tampered", verify_receipts(rows).status, red("receipt-sha256-mismatch"))

        truncated_rows = _depth_rows("t000")
        truncated_rows[0]["truncated"] = True
        status, _, rows = load_ladder(ladder("ladder_truncated.jsonl", truncated_rows))
        expect("ladder-truncated-load", status, "OK")
        expect(
            "ladder-truncated", verify_truncation(rows).status, red("bench96-incomplete-or-truncated")
        )

        off_manifest = _depth_rows("zzz_99")
        status, _, rows = load_ladder(ladder("ladder_off_manifest.jsonl", off_manifest))
        expect("ladder-off-manifest-load", status, "OK")
        expect(
            "ladder-off-manifest",
            verify_panel(verify_manifest(good_manifest), good_doc, rows).status,
            red("bench96-panel-mismatch"),
        )

        controls_rows = good_rows
        expect(
            "controls-missing",
            verify_controls(good_doc, controls_rows).status,
            nodata("missing-matched-control"),
        )
        controls_doc = dict(good_doc)
        controls_doc["tasks"] = [
            dict(t, control_flag=flag)
            for t, flag in zip(
                good_doc["tasks"],
                (["C0_flat_text"] * 24 + ["C1_no_kg"] * 24 + ["C2_equal_budget_depth0_paired"] * 24 + ["C3_text_invariant"] * 24),
            )
        ]
        expect("controls-complete", verify_controls(controls_doc, controls_rows).status, "OK")

        controlled = _controlled_plan_rows("t000") + _controlled_plan_rows("t001")
        expect("controls-plan-complete", verify_controls(good_doc, controlled).status, "OK")
        missing_c3 = [
            r
            for r in controlled
            if not (r["task_id"] == "t000" and r.get("control_id") == "C3")
        ]
        expect(
            "controls-plan-missing-c3",
            verify_controls(good_doc, missing_c3).status,
            nodata("missing-matched-control"),
        )
        tampered_label = [dict(r) for r in controlled]
        for row in tampered_label:
            if row["task_id"] == "t000" and row.get("control_id") == "C1":
                row["control_label"] = "C1_TAMPERED"
                break
        expect(
            "controls-plan-tampered-label",
            verify_controls(good_doc, tampered_label).status,
            red("invalid-matched-control"),
        )
        tampered_definition = [dict(r) for r in controlled]
        for row in tampered_definition:
            if row["task_id"] == "t001" and row.get("control_id") == "C3":
                row["control_definition"] = "tampered"
                break
        expect(
            "controls-plan-tampered-definition",
            verify_controls(good_doc, tampered_definition).status,
            red("invalid-matched-control"),
        )
        bad_budget = [dict(r) for r in controlled]
        for row in bad_budget:
            if row["task_id"] == "t000" and row.get("control_id") == "C0":
                row["prompt_tokens_est"] = 999
                row["control_budget_tokens_est"] = 999
                break
        expect(
            "controls-plan-budget-mismatch",
            verify_controls(good_doc, bad_budget).status,
            nodata("matched-control-budget-mismatch"),
        )
        missing_metadata = [dict(r) for r in controlled]
        for row in missing_metadata:
            if row["task_id"] == "t000" and row.get("control_id") == "C2":
                del row["control_budget_tokens_est"]
                break
        expect(
            "controls-plan-missing-metadata",
            verify_controls(good_doc, missing_metadata).status,
            nodata("matched-control-budget-mismatch"),
        )

    print("SELFTEST %s: %d checks, %d failures" % ("OK" if failures == 0 else "FAIL", checks, failures))
    return 0 if failures == 0 else 1


# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------


def main(argv) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--manifest", default=DEFAULT_MANIFEST)
    parser.add_argument("--ladder", default=None)
    parser.add_argument("--bench-bin", default=None)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--selftest", action="store_true")
    args = parser.parse_args(argv)

    if args.selftest:
        return selftest()

    sections = []
    observed = {}
    manifest_section = verify_manifest(args.manifest)
    sections.append(manifest_section)
    manifest_doc = None
    if manifest_section.ok:
        try:
            with open(args.manifest, encoding="utf-8") as fh:
                manifest_doc = strict_json(fh.read().rstrip("\r\n \t"))
        except ValueError:
            manifest_doc = None
    if args.bench_bin:
        sections.append(verify_manifest_with_binary(args.bench_bin, args.manifest))

    if args.ladder:
        status, detail, rows = load_ladder(args.ladder)
        if status == "OK":
            observed = observed_stage_counts(rows)
            sections.append(verify_receipts(rows))
            sections.append(verify_truncation(rows))
            sections.append(verify_depth0(rows))
            sections.append(verify_panel(manifest_section, manifest_doc, rows))
            sections.append(verify_controls(manifest_doc, rows))
        else:
            sections.append(Section("ladder", status, detail))

    overall_ok = all(s.ok for s in sections)
    if args.json:
        print(
            json.dumps(
                {
                    "sections": [s.as_dict() for s in sections],
                    "overall": "OK" if overall_ok else "FAIL",
                },
                indent=2,
                sort_keys=True,
            )
        )
    else:
        for section in sections:
            print("PLAN40_%s_STATUS=%s" % (section.name.upper(), section.status))
            if section.detail:
                print("  detail=%s" % section.detail)
            for fact in section.facts:
                print("  %s" % fact)
        for stage, frac in observed.items():
            print("PLAN40_OBSERVED_STAGE stage=%s pass=%s" % (stage, frac))
        print("PLAN40_OVERALL=%s" % ("OK" if overall_ok else "FAIL"))
    return 0 if overall_ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
