#!/usr/bin/env python3
"""test_plan40_manifest_honoring.py - offline Plan 40 manifest ladder gate.

Deterministic, offline, no network and no live model inference. It drives the
``live_local_bench --plan-ablation`` offline planner and proves:

  1. default (no manifest) selection is the historical 22-task / 11-family
     panel (still includes off-manifest ``disparate_cross_domain_transfer``);
  2. ``--manifest`` changes task selection/panel to the sealed 96-task /
     10-family manifest, honoring manifest order, ids and SHA seal;
  3. both plans emit the depth-0 matched-control pairing columns
     (``max_depth``, ``depth_control_mode``, ``is_depth0_control``,
     ``paired_depth0_control_label``) with equal-budget L4 pair estimates, plus
     explicit canonical C0/C1/C3 matched-control plan rows and C2 metadata on
     the L4_FlatControl row, all with paired equal ``prompt_tokens_est`` budgets;
  4. missing, malformed, tampered, schema-invalid and task-mismatched manifests
     fail closed with typed ``NODATA:manifest-*`` statuses;
  5. missing, tampered-label and unequal-budget matched controls fail closed
     with typed ``NODATA:missing-matched-control`` /
     ``RED:invalid-matched-control`` / ``NODATA:matched-control-budget-mismatch``;
  6. plan rows are sealed, carry ``status=NODATA:live-model-not-run`` and have
     no ``pass`` field (no fabricated live model evidence).

Optional ``--receipt <path>`` writes a sealed static receipt with honest
NODATA for live rows. Exit code 0 only when every check passes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

MANIFEST_SCHEMA = "cyber.plan40.task_manifest.v1"
DEPTH0_FIELDS = (
    "max_depth",
    "depth_control_mode",
    "is_depth0_control",
    "paired_depth0_control_label",
)
STAGES = (
    "L0_RawNaive",
    "L1_ContextOs",
    "L2_ReasoningEngine",
    "L3_QuantumSyntergic",
    "L4_Recursive",
    "L4_FlatControl",
    "L5_TierAVulkanLatent",
)
CONTROL_STAGES = (
    "C0_FLAT_TEXT",
    "C1_SHUFFLED_OR_RANDOM",
    "C3_TEXT_INVARIANT_CERT",
)
ALL_STAGES = STAGES + CONTROL_STAGES
ROWS_PER_TASK = 10
MATCHED_CONTROLS = {
    "C0": {
        "label": "C0_FLAT_TEXT",
        "definition": (
            "Frozen host model + plain text context / single-pass baseline "
            "(zero reasoning engine, zero embedding-space physics, depth=0)."
        ),
        "depth_mode": "depth=0",
        "max_depth": 0,
        "stage": "C0_FLAT_TEXT",
    },
    "C1": {
        "label": "C1_SHUFFLED_OR_RANDOM",
        "definition": (
            "Identical graph/embedding/recursion plumbing with norm-matched "
            "permuted edges or random unitary bindings (detects placebo/extra-FLOPs effects)."
        ),
        "depth_mode": "depth>=1",
        "max_depth": 3,
        "stage": "C1_SHUFFLED_OR_RANDOM",
    },
    "C2": {
        "label": "C2_EQUAL_BUDGET_NONRECURSIVE",
        "definition": (
            "Flat depth=0 invocation spending the exact same max_tokens and "
            "max_wall_ms on extra flat context / CoT / majority sampling (KG-40-5 anchor)."
        ),
        "depth_mode": "depth=0",
        "max_depth": 0,
        "stage": "L4_FlatControl",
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
        "stage": "C3_TEXT_INVARIANT_CERT",
    },
}
REPO_ROOT = Path(__file__).resolve().parents[2]


def strict_json(text: str):
    def no_dups(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise ValueError("duplicate-key:" + k)
            out[k] = v
        return out

    return json.loads(text, object_pairs_hook=no_dups)


def compact(value) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def seal_manifest(doc: dict) -> str:
    unsealed = compact(doc)
    return unsealed[:-1] + ',"manifest_sha256":"' + sha256_hex(unsealed) + '"}'


def split_receipt_seal(line: str):
    key = ',"receipt_sha256":"'
    pos = line.rfind(key)
    if pos < 0 or not line.endswith("}"):
        return None, None
    start = pos + len(key)
    if len(line) != start + 64 + 2 or line[start + 64] != '"' or line[start + 65] != "}":
        return None, None
    return line[start : start + 64], line[:pos] + "}"


def seal_receipt(row: dict) -> str:
    body = compact({k: v for k, v in row.items() if k != "receipt_sha256"})
    return body[:-1] + ',"receipt_sha256":"' + sha256_hex(body) + '"}'


class Checks:
    def __init__(self):
        self.results = []

    def check(self, name: str, ok: bool, detail: str = "") -> bool:
        self.results.append({"name": name, "ok": bool(ok), "detail": detail})
        if not ok:
            print("FAIL %s%s" % (name, (": " + detail) if detail else ""))
        return bool(ok)

    @property
    def failures(self) -> int:
        return sum(1 for r in self.results if not r["ok"])


def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=180, check=False)


def parse_rows(text: str):
    rows = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        obj = strict_json(line)
        if not isinstance(obj, dict):
            raise ValueError("line %d is not an object" % lineno)
        claimed, body = split_receipt_seal(line)
        if claimed is None or sha256_hex(body) != claimed:
            raise ValueError("line %d receipt seal invalid" % lineno)
        rows.append(obj)
    return rows


def load_manifest(path: Path):
    doc = strict_json(path.read_text(encoding="utf-8").strip())
    return doc


def check_depth0_pairs(chk: Checks, prefix: str, rows, task_ids):
    by_key = {}
    for row in rows:
        by_key.setdefault((row.get("task_id"), row.get("stage")), []).append(row)
    all_ok = True
    for tid in task_ids:
        rec_rows = by_key.get((tid, "L4_Recursive"), [])
        flat_rows = by_key.get((tid, "L4_FlatControl"), [])
        if len(rec_rows) != 1 or len(flat_rows) != 1:
            all_ok = False
            continue
        rec = rec_rows[0]
        flat = flat_rows[0]
        ok = (
            isinstance(rec.get("max_depth"), int)
            and rec["max_depth"] >= 1
            and rec.get("depth_control_mode") == "depth>=1"
            and rec.get("is_depth0_control") is False
            and rec.get("paired_depth0_control_label") == "L4_FlatControl"
            and flat.get("max_depth") == 0
            and flat.get("depth_control_mode") == "depth=0"
            and flat.get("is_depth0_control") is True
            and flat.get("paired_depth0_control_label") == "L4_Recursive"
            and isinstance(rec.get("prompt_tokens_est"), int)
            and rec.get("prompt_tokens_est") == flat.get("prompt_tokens_est")
        )
        if not ok:
            all_ok = False
    chk.check(prefix + "-depth0-pairs", all_ok, "tasks=%d" % len(task_ids))


def check_matched_controls(chk: Checks, prefix: str, rows, task_ids):
    by_task = {}
    for row in rows:
        by_task.setdefault(row.get("task_id"), []).append(row)
    completeness_ok = True
    metadata_ok = True
    budget_ok = True
    for tid in task_ids:
        trows = by_task.get(tid, [])
        rec_rows = [r for r in trows if r.get("stage") == "L4_Recursive"]
        if len(rec_rows) != 1 or not isinstance(rec_rows[0].get("prompt_tokens_est"), int):
            completeness_ok = False
            budget_ok = False
            continue
        candidate_budget = rec_rows[0]["prompt_tokens_est"]
        control_rows = [
            r for r in trows
            if isinstance(r.get("control_id"), str) and r.get("control_id").startswith("C")
        ]
        control_ids = sorted(r.get("control_id") for r in control_rows)
        if control_ids != ["C0", "C1", "C2", "C3"]:
            completeness_ok = False
        for row in control_rows:
            cid = row.get("control_id")
            spec = MATCHED_CONTROLS.get(cid)
            if spec is None:
                metadata_ok = False
                continue
            label = spec["label"]
            expected_meta = (
                row.get("control") == label
                and row.get("control_label") == label
                and row.get("control_kind") == "matched_control"
                and row.get("control_definition") == spec["definition"]
                and row.get("control_depth_mode") == spec["depth_mode"]
                and row.get("control_max_depth") == spec["max_depth"]
                and row.get("paired_candidate_stage") == "L4_Recursive"
                and row.get("stage") == spec["stage"]
            )
            if cid == "C2":
                expected_meta = expected_meta and (
                    row.get("is_depth0_control") is True
                    and row.get("paired_depth0_control_label") == "L4_Recursive"
                    and row.get("max_depth") == 0
                    and row.get("depth_control_mode") == "depth=0"
                )
            else:
                expected_meta = expected_meta and (
                    row.get("is_depth0_control") is False
                    and row.get("paired_depth0_control_label") == "NONE"
                    and row.get("max_depth") == spec["max_depth"]
                    and row.get("depth_control_mode") == spec["depth_mode"]
                )
            if not expected_meta:
                metadata_ok = False
            if not (
                isinstance(row.get("prompt_tokens_est"), int)
                and row.get("prompt_tokens_est") == candidate_budget
                and isinstance(row.get("control_budget_tokens_est"), int)
                and row.get("control_budget_tokens_est") == candidate_budget
            ):
                budget_ok = False
    chk.check(prefix + "-matched-controls-all-four", completeness_ok,
              "tasks=%d" % len(task_ids))
    chk.check(prefix + "-matched-controls-metadata", metadata_ok)
    chk.check(prefix + "-matched-controls-equal-budget", budget_ok)


def check_plan_rows(chk: Checks, prefix: str, rows, expected_tasks):
    chk.check(prefix + "-row-count", len(rows) == len(expected_tasks) * ROWS_PER_TASK,
              "rows=%d" % len(rows))
    task_ids = [r.get("task_id") for r in rows]
    unique_ids = sorted(set(task_ids))
    chk.check(prefix + "-task-ids", unique_ids == sorted(expected_tasks),
              "unique=%d" % len(unique_ids))
    chk.check(prefix + "-stages",
              all(s in ALL_STAGES for s in {r.get("stage") for r in rows}))
    stages_ok = True
    per_task = {}
    for row in rows:
        if row.get("stage") in STAGES:
            per_task.setdefault(row.get("task_id"), []).append(row.get("stage"))
    for tid in expected_tasks:
        if sorted(per_task.get(tid, [])) != sorted(STAGES):
            stages_ok = False
    chk.check(prefix + "-all-tasks-seven-stages", stages_ok)

    chk.check(prefix + "-schema-fields",
              all(all(f in r for f in DEPTH0_FIELDS) for r in rows))
    chk.check(prefix + "-plan-only-status",
              all(r.get("suite") == "ablation_plan"
                  and r.get("plan_only") is True
                  and r.get("status") == "NODATA:live-model-not-run"
                  for r in rows))
    chk.check(prefix + "-no-fabricated-pass",
              all("pass" not in r and "raw_model_pass" not in r for r in rows))
    chk.check(prefix + "-receipt-seals", True, "verified while parsing %d rows" % len(rows))

    pair_ok = True
    for row in rows:
        stage = row.get("stage")
        if stage not in ("L4_Recursive", "L4_FlatControl"):
            continue
        if stage == "L4_Recursive":
            pair_ok = pair_ok and (
                isinstance(row.get("max_depth"), int)
                and row["max_depth"] >= 1
                and row.get("depth_control_mode") == "depth>=1"
                and row.get("is_depth0_control") is False
                and row.get("paired_depth0_control_label") == "L4_FlatControl"
            )
        else:
            pair_ok = pair_ok and (
                row.get("max_depth") == 0
                and row.get("depth_control_mode") == "depth=0"
                and row.get("is_depth0_control") is True
                and row.get("paired_depth0_control_label") == "L4_Recursive"
            )
    chk.check(prefix + "-l4-labels", pair_ok)
    check_depth0_pairs(chk, prefix, rows, expected_tasks)
    check_matched_controls(chk, prefix, rows, expected_tasks)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--bench-bin", default=os.environ.get(
        "CYBER_LIVE_LOCAL_BENCH_BIN", str(REPO_ROOT / "build" / "live_local_bench")))
    ap.add_argument("--manifest", default=str(REPO_ROOT / "benchmarks" / "eval_v2" /
                                               "tasks_96_manifest.json"))
    ap.add_argument("--receipt", default=None, help="write sealed static JSON receipt")
    args = ap.parse_args(argv)

    bench = args.bench_bin
    manifest_path = Path(args.manifest)
    verifier = REPO_ROOT / "scripts" / "verify" / "verify_plan40_manifest_depth0.py"
    chk = Checks()

    if not chk.check("bench-binary-executable",
                     os.path.isfile(bench) and os.access(bench, os.X_OK),
                     Path(bench).name):
        print("CHECKS %d failures %d" % (len(chk.results), chk.failures))
        return 1
    if not chk.check("manifest-exists", manifest_path.is_file(), manifest_path.name):
        print("CHECKS %d failures %d" % (len(chk.results), chk.failures))
        return 1

    manifest_raw = manifest_path.read_text(encoding="utf-8")
    manifest_doc = load_manifest(manifest_path)
    manifest_sha = manifest_doc.get("manifest_sha256", "")
    manifest_ids = [t["task_id"] for t in manifest_doc["tasks"]]

    # 1. Existing --check-manifest still accepts the sealed 96-task manifest.
    proc = run([bench, "--check-manifest", str(manifest_path)])
    chk.check("check-manifest-valid", proc.returncode == 0
              and "MANIFEST_STATUS=OK tasks=96 sha256=" + manifest_sha in proc.stdout,
              (proc.stdout + proc.stderr).strip())

    # 2. Default (no manifest) offline plan keeps the legacy 22-task panel.
    proc = run([bench, "--plan-ablation"])
    chk.check("default-plan-rc", proc.returncode == 0, proc.stderr.strip())
    try:
        default_rows = parse_rows(proc.stdout)
    except Exception as exc:  # noqa: BLE001
        default_rows = []
        chk.check("default-plan-parse", False, str(exc))
    else:
        chk.check("default-plan-parse", True)
    default_ids = sorted({r.get("task_id") for r in default_rows})
    chk.check("default-plan-panel-22", len(default_ids) == 22, "tasks=%d" % len(default_ids))
    chk.check("default-plan-families-11",
              len({r.get("family") for r in default_rows}) == 11)
    chk.check("default-plan-off-manifest-present",
              "dct_01" in default_ids and "dct_06" in default_ids)
    if default_rows:
        check_plan_rows(chk, "default-plan", default_rows, default_ids)

    # 3. Manifest-backed offline plan honors the sealed 96-task / 10-family set.
    proc = run([bench, "--plan-ablation", "--manifest", str(manifest_path)])
    chk.check("manifest-plan-rc", proc.returncode == 0, proc.stderr.strip())
    try:
        manifest_rows = parse_rows(proc.stdout)
    except Exception as exc:  # noqa: BLE001
        manifest_rows = []
        chk.check("manifest-plan-parse", False, str(exc))
    else:
        chk.check("manifest-plan-parse", True)
    manifest_plan_ids = sorted({r.get("task_id") for r in manifest_rows})
    chk.check("manifest-plan-ids-sealed", manifest_plan_ids == sorted(manifest_ids),
              "unique=%d" % len(manifest_plan_ids))
    chk.check("manifest-plan-no-off-manifest",
              not any(t.startswith("dct_") for t in manifest_plan_ids))
    chk.check("manifest-plan-family-counts",
              Counter(r.get("family") for r in {r["task_id"]: r for r in manifest_rows}.values())
              == Counter(t["family"] for t in manifest_doc["tasks"]))
    chk.check("manifest-plan-sha-all",
              bool(manifest_rows) and all(r.get("manifest_sha256") == manifest_sha
                                          for r in manifest_rows))
    chk.check("manifest-plan-control-flag",
              bool(manifest_rows) and all(
                  r.get("control_flag") == "C2_equal_budget_depth0_paired"
                  for r in manifest_rows))
    if manifest_rows:
        check_plan_rows(chk, "manifest-plan", manifest_rows, manifest_ids)

    # 4. Manifest constraint actually changes task selection/panel.
    default_set = set(default_ids)
    manifest_set = set(manifest_plan_ids)
    sealed_set = set(manifest_ids)
    chk.check("panel-changed-by-manifest", default_set != manifest_set and manifest_set == sealed_set)
    chk.check("panel-default-off-manifest-dropped",
              sorted(default_set - manifest_set) == ["dct_01", "dct_06"],
              "dropped=%s" % ",".join(sorted(default_set - manifest_set)))
    chk.check("panel-manifest-adds-sealed-tasks", len(manifest_set - default_set) == 76,
              "added=%d" % len(manifest_set - default_set))
    chk.check("panel-default-overlap-20", len(default_set & manifest_set) == 20,
              "overlap=%d" % len(default_set & manifest_set))

    # 5. Structural verifier accepts plan rows for seal/panel/depth0 schema and
    #    asserts all four C0..C3 matched-control labels with equal budgets.
    with tempfile.TemporaryDirectory(prefix="plan40-r318-",
                                     dir="/tmp/opencode" if os.path.isdir("/tmp/opencode") else None) as tmp:
        tmpdir = Path(tmp)
        plan_file = tmpdir / "ablation_plan_96.jsonl"
        # Re-run into a file so the verifier sees exact sealed lines.
        proc_plan = run([bench, "--plan-ablation", "--manifest", str(manifest_path)])
        plan_file.write_text(proc_plan.stdout, encoding="utf-8")
        vproc = run([sys.executable, str(verifier), "--manifest", str(manifest_path),
                     "--ladder", str(plan_file), "--bench-bin", bench, "--json"])
        try:
            vdoc = strict_json(vproc.stdout)
        except Exception as exc:  # noqa: BLE001
            vdoc = {}
            chk.check("verifier-json", False, str(exc))
        else:
            chk.check("verifier-json", True)
        sections = {s["name"]: s for s in vdoc.get("sections", [])}
        for name in ("manifest", "bench", "receipts", "truncation", "depth0", "panel", "controls"):
            chk.check("verifier-" + name + "-ok",
                      sections.get(name, {}).get("status") == "OK",
                      str(sections.get(name, {}).get("status")))
        chk.check("verifier-depth0-pass-absent",
                  "NODATA:pass-field-absent" in sections.get("depth0", {}).get("facts", []))
        controls_facts = sections.get("controls", {}).get("facts", [])
        chk.check("verifier-controls-all-four",
                  "labelled=C0,C1,C2,C3" in controls_facts,
                  str(controls_facts))
        chk.check("verifier-controls-equal-budget",
                  any(f.startswith("equal_budget=")
                      and len(f.split("=", 1)[1].split("/")) == 2
                      and f.split("=", 1)[1].split("/")[0] != "0"
                      and f.split("=", 1)[1].split("/")[0] == f.split("=", 1)[1].split("/")[1]
                      for f in controls_facts),
                  str(controls_facts))
        chk.check("verifier-overall-ok", vdoc.get("overall") == "OK", str(vdoc.get("overall")))

        def verifier_sections_for(path: Path):
            vp = run([sys.executable, str(verifier), "--manifest", str(manifest_path),
                      "--ladder", str(path), "--bench-bin", bench, "--json"])
            try:
                doc = strict_json(vp.stdout)
            except Exception:  # noqa: BLE001
                return {}, {}
            return doc, {s["name"]: s for s in doc.get("sections", [])}

        # Tampered/missing matched controls fail closed with typed status even
        # when every row receipt seal is still valid.
        first_tid = manifest_ids[0]
        missing_ctrl = [
            r for r in manifest_rows
            if not (r.get("task_id") == first_tid and r.get("control_id") == "C3")
        ]
        missing_ctrl_path = tmpdir / "plan_missing_control.jsonl"
        missing_ctrl_path.write_text(
            "\n".join(seal_receipt(r) for r in missing_ctrl) + "\n", encoding="utf-8")
        _, msections = verifier_sections_for(missing_ctrl_path)
        chk.check("controls-missing-fail-closed",
                  msections.get("controls", {}).get("status") == "NODATA:missing-matched-control",
                  str(msections.get("controls", {}).get("status")))
        chk.check("controls-missing-other-sections-ok",
                  msections.get("receipts", {}).get("status") == "OK"
                  and msections.get("panel", {}).get("status") == "OK"
                  and msections.get("depth0", {}).get("status") == "OK")

        tampered_ctrl = [dict(r) for r in manifest_rows]
        for row in tampered_ctrl:
            if row.get("control_id") == "C1":
                row["control_label"] = "C1_TAMPERED"
                break
        tampered_ctrl_path = tmpdir / "plan_tampered_control.jsonl"
        tampered_ctrl_path.write_text(
            "\n".join(seal_receipt(r) for r in tampered_ctrl) + "\n", encoding="utf-8")
        _, tsections = verifier_sections_for(tampered_ctrl_path)
        chk.check("controls-tampered-label-fail-closed",
                  tsections.get("controls", {}).get("status") == "RED:invalid-matched-control",
                  str(tsections.get("controls", {}).get("status")))

        budget_ctrl = [dict(r) for r in manifest_rows]
        for row in budget_ctrl:
            if row.get("control_id") == "C0":
                row["prompt_tokens_est"] += 1
                row["control_budget_tokens_est"] += 1
                break
        budget_ctrl_path = tmpdir / "plan_budget_control.jsonl"
        budget_ctrl_path.write_text(
            "\n".join(seal_receipt(r) for r in budget_ctrl) + "\n", encoding="utf-8")
        _, bsections = verifier_sections_for(budget_ctrl_path)
        chk.check("controls-budget-mismatch-fail-closed",
                  bsections.get("controls", {}).get("status")
                  == "NODATA:matched-control-budget-mismatch",
                  str(bsections.get("controls", {}).get("status")))

        # 6. Fail-closed fixtures: missing, malformed, tampered, schema-invalid,
        #    and correctly re-sealed but task-mismatched manifests.
        missing = tmpdir / "missing_manifest.json"
        malformed = tmpdir / "malformed_manifest.json"
        tampered = tmpdir / "tampered_manifest.json"
        schema_bad = tmpdir / "schema_bad_manifest.json"
        task_bad = tmpdir / "task_bad_manifest.json"
        malformed.write_text('{"schema":', encoding="utf-8")
        tampered.write_text(manifest_raw.replace('"Cygnus"', '"Zygnus"', 1), encoding="utf-8")
        bad_doc = {k: v for k, v in manifest_doc.items() if k != "manifest_sha256"}
        bad_doc["task_count"] = 95
        schema_bad.write_text(seal_manifest(bad_doc), encoding="utf-8")
        mismatch_doc = {k: v for k, v in manifest_doc.items() if k != "manifest_sha256"}
        mismatch_doc = json.loads(json.dumps(mismatch_doc))
        mismatch_doc["tasks"][0]["prompt"] = mismatch_doc["tasks"][0]["prompt"] + " tampered"
        task_bad.write_text(seal_manifest(mismatch_doc), encoding="utf-8")

        cases = [
            ("missing", missing, "NODATA:manifest-missing"),
            ("malformed", malformed, "NODATA:manifest-malformed"),
            ("tampered", tampered, "NODATA:manifest-sha256-mismatch"),
            ("schema-invalid", schema_bad, "NODATA:manifest-schema-invalid"),
            ("task-mismatch", task_bad, "NODATA:manifest-task-mismatch"),
        ]
        for name, path, want in cases:
            p = run([bench, "--plan-ablation", "--manifest", str(path)])
            out = (p.stdout + p.stderr).strip()
            chk.check("fail-closed-" + name,
                      p.returncode != 0 and want in out and not p.stdout.strip(),
                      "rc=%d expected=%s" % (p.returncode, want))

        # Existing normal-mode fail-closed path writes a typed NODATA receipt
        # and does not emit ablation_ladder.jsonl or touch the network.
        out_dir = tmpdir / "fail_out"
        p = run([bench, "--suite", "ablation", "--manifest", str(tampered),
                 "--out-dir", str(out_dir)])
        receipt_file = out_dir / "plan40_manifest_check.jsonl"
        chk.check("fail-closed-normal-rc", p.returncode != 0)
        chk.check("fail-closed-normal-receipt",
                  receipt_file.is_file()
                  and "NODATA:manifest-sha256-mismatch" in receipt_file.read_text(encoding="utf-8"))
        chk.check("fail-closed-normal-no-ladder", not (out_dir / "ablation_ladder.jsonl").exists())

    failures = chk.failures
    if args.receipt:
        ok = failures == 0
        code_sha = sha256_hex((REPO_ROOT / "benchmarks" / "eval_v2" /
                               "live_local_bench.cpp").read_text(encoding="utf-8"))
        test_sha = sha256_hex(Path(__file__).read_text(encoding="utf-8"))
        receipt = {
            "schema": "cyber.plan40.manifest_honoring_static.v1",
            "plan": 40,
            "synthetic": True,
            "live_model_evidence": False,
            "live_rows_status": "NODATA:live-model-not-run",
            "status": "OK:static-manifest-honoring-and-fail-closed" if ok else "FAIL:static-checks",
            "verdict": "OK:static-synthetic-checked" if ok else "FAIL:static-checks",
            "source_bindings": {
                "benchmarks/eval_v2/live_local_bench.cpp": code_sha,
                "scripts/verify/test_plan40_manifest_honoring.py": test_sha,
            },
            "manifest": {
                "path": "benchmarks/eval_v2/tasks_96_manifest.json",
                "sha256": manifest_sha,
                "task_count": len(manifest_ids),
                "family_count": len({t["family"] for t in manifest_doc["tasks"]}),
            },
            "static_plan": {
                "default_panel": {
                    "task_count": len(default_ids),
                    "family_count": len({r.get("family") for r in default_rows}),
                    "includes_off_manifest": ["dct_01", "dct_06"],
                    "row_count": len(default_rows),
                },
                "manifest_panel": {
                    "task_count": len(manifest_plan_ids),
                    "family_count": len({r.get("family") for r in manifest_rows}),
                    "matches_sealed_ids": manifest_plan_ids == sorted(manifest_ids),
                    "row_count": len(manifest_rows),
                    "pairing_columns": list(DEPTH0_FIELDS),
                },
                "matched_controls": {
                    "control_ids": ["C0", "C1", "C2", "C3"],
                    "labels": [MATCHED_CONTROLS[c]["label"] for c in ("C0", "C1", "C2", "C3")],
                    "per_task": 4,
                    "plan_only": True,
                    "live_status": "NODATA:live-model-not-run",
                    "note": "C0/C1/C3 are explicit plan-only control rows; C2 is the L4_FlatControl depth=0 row; all share paired prompt_tokens_est budgets and carry no pass field.",
                },
                "live_rows": {
                    "status": "NODATA:live-model-not-run",
                    "rows": 0,
                    "note": "No live model benchmark was run; plan rows carry status=NODATA:live-model-not-run and no pass field.",
                },
            },
            "fail_closed_cases": [
                {"case": n, "expected": w} for n, _, w in cases
            ],
            "verifier_cross_check": {
                "sections": {s["name"]: s["status"] for s in vdoc.get("sections", [])},
                "overall": vdoc.get("overall"),
                "note": "Structural plan check only; C0..C3 matched controls are labelled in plan rows with equal budgets and no live scores; live execution and accuracy remain NODATA.",
            },
            "checks": {
                "total": len(chk.results),
                "failures": failures,
                "results": chk.results,
            },
            "limits": [
                "No live model inference or network call was executed.",
                "Plan rows are synthetic offline task/stage/control metadata; no pass/accuracy rows exist.",
                "Existing reports/receipts/ablation_ladder.jsonl was not modified and still lacks depth-0 columns, matched-control rows and manifest coverage.",
                "C0..C3 matched controls are plan-labelled only; their live execution, differences and equal-budget pass evidence remain NODATA.",
            ],
        }
        body = compact(receipt)
        sealed = body[:-1] + ',"receipt_sha256":"' + sha256_hex(body) + '"}'
        Path(args.receipt).write_text(sealed + "\n", encoding="utf-8")

    print("CHECKS %d failures %d" % (len(chk.results), failures))
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
