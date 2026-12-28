#!/usr/bin/env bash
# Plan 26 rights-gate probe (KG-A26-4 evidence).
#
# Re-reads the sealed dataset manifest and the producer run_raw.json from a
# completed Plan 26 training run and independently checks:
#   * manifest body SHA-256 recomputes and the dataset is PASS:dataset-assembled;
#   * every train entry is OperatorOwned/cyber-harness and every holdout entry
#     is Permissive/MIT/cyber-llama, with disjoint source digests and no
#     contamination/secret paths;
#   * the rights matrix denies CopyleftGpl, Proprietary, NoLicense and
#     UnknownQuarantine for both train and export, and emits RED on unearned
#     export claims;
#   * the four default-deny canaries are typed NODATA with zero admitted
#     entries and all six expected-RED canaries are RED with zero entries;
#   * the workspace distillation flow admits operator-owned/permissive repos
#     and denies proprietary/quarantine repos without copying content.
#
# Exits 0 only when every check passes. No source/database is written.
# Usage: scripts/verify/plan26_rights_gate_probe.sh [--run-dir DIR]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RUN_DIR="${CYBER_PLAN26_RUN_DIR:-/tmp/opencode/w13_plan26b/run2}"

while [ $# -gt 0 ]; do
    case "$1" in
        --run-dir) RUN_DIR="${2:-}"; shift 2 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done

if [ ! -f "$RUN_DIR/run_raw.json" ] || [ ! -f "$RUN_DIR/dataset_manifest.json" ]; then
    echo "NODATA:run-artifacts-missing:$RUN_DIR" >&2
    exit 1
fi

PY="${CYBER_PLAN26_PYTHON:-/usr/bin/python3}"
[ -x "$PY" ] || PY="$(command -v python3)"

"$PY" - "$RUN_DIR" <<'PY'
import hashlib
import json
import re
import sys
from pathlib import Path

run_dir = Path(sys.argv[1])
manifest_raw = (run_dir / "dataset_manifest.json").read_text(encoding="utf-8")
marker = ',"manifest_sha256":"'
pos = manifest_raw.rfind(marker)
if pos < 0 or not manifest_raw.endswith('"}'):
    raise SystemExit("FAIL:manifest-marker-missing")
claim = manifest_raw[pos + len(marker):pos + len(marker) + 64]
body = manifest_raw[:pos] + "}"
recomputed = hashlib.sha256(body.encode("utf-8")).hexdigest()
if not re.fullmatch(r"[0-9a-f]{64}", claim) or recomputed != claim:
    raise SystemExit("FAIL:manifest-seal-mismatch")
manifest = json.loads(manifest_raw)
if manifest.get("state") != "PASS:dataset-assembled":
    raise SystemExit(f"FAIL:dataset-state:{manifest.get('state')}")
entries = manifest.get("entries", [])
train = [e for e in entries if e.get("split") == "train"]
holdout = [e for e in entries if e.get("split") == "holdout"]
if not train or not holdout:
    raise SystemExit("FAIL:empty-split")
for e in entries:
    if e.get("split") == "train":
        if not (e.get("source_repo_uid") == "cyber-harness"
                and e.get("rights_class") == "OperatorOwned"
                and e.get("licence") == "owner-internal"):
            raise SystemExit(f"FAIL:train-rights:{e.get('item_id')}")
    elif e.get("split") == "holdout":
        if not (e.get("source_repo_uid") == "cyber-llama"
                and e.get("rights_class") == "Permissive"
                and e.get("licence") == "MIT"):
            raise SystemExit(f"FAIL:holdout-rights:{e.get('item_id')}")
    else:
        raise SystemExit(f"FAIL:unknown-split:{e.get('split')}")
    if not re.fullmatch(r"[0-9a-f]{64}", e.get("source_sha256", "")):
        raise SystemExit(f"FAIL:bad-source-sha:{e.get('item_id')}")
    if not re.fullmatch(r"[0-9a-f]{40}", e.get("source_commit", "")):
        raise SystemExit(f"FAIL:bad-source-commit:{e.get('item_id')}")
    if e.get("contamination_tag") != "none":
        raise SystemExit(f"FAIL:contamination-tag:{e.get('item_id')}")
    if e.get("source_path", "").startswith(".env"):
        raise SystemExit(f"FAIL:secret-path:{e.get('item_id')}")
if {e["source_sha256"] for e in train} & {e["source_sha256"] for e in holdout}:
    raise SystemExit("FAIL:train-holdout-digest-overlap")
if len({e["item_id"] for e in entries}) != len(entries):
    raise SystemExit("FAIL:duplicate-item-ids")

raw = json.loads((run_dir / "run_raw.json").read_text(encoding="utf-8"))
ds = raw.get("datasets", {})
if not (ds.get("state") == "PASS:dataset-assembled" and ds.get("verifies")
        and ds.get("tamper_state_detected") and ds.get("truncate_detected")):
    raise SystemExit("FAIL:producer-manifest-verification")

matrix = {row["rights_class"]: row for row in raw.get("rights_matrix", [])}
allowed = ["OperatorOwned", "OwnerAuthorized", "Permissive", "PublicDomain"]
denied = ["CopyleftGpl", "Proprietary", "NoLicense", "UnknownQuarantine"]
for name in allowed:
    row = matrix.get(name, {})
    if not (row.get("train_admitted") and row.get("export_admitted")):
        raise SystemExit(f"FAIL:rights-should-admit:{name}")
for name in denied:
    row = matrix.get(name, {})
    if row.get("train_admitted") or row.get("export_admitted"):
        raise SystemExit(f"FAIL:rights-should-deny:{name}")
    if not str(row.get("train_state", "")).startswith("NODATA:"):
        raise SystemExit(f"FAIL:rights-deny-not-nodata:{name}")
    if not str(row.get("export_state", "")).startswith("NODATA:"):
        raise SystemExit(f"FAIL:export-deny-not-nodata:{name}")
    if not str(row.get("claimed_export_state", "")).startswith("RED:"):
        raise SystemExit(f"FAIL:unearned-claim-not-red:{name}")

canaries = {c["id"]: c for c in raw.get("canaries", [])}
for name in denied:
    c = canaries.get(f"rights_deny_{name}", {})
    if not (c.get("nodata_observed") and str(c.get("state", "")).startswith("NODATA:")
            and c.get("entries") == 0):
        raise SystemExit(f"FAIL:deny-canary:{name}:{c.get('state')}")
expected_red = ["rights_unearned_claim", "provenance_sha_mismatch", "secret_screen",
                "contamination_tag_in_train", "holdout_canary_leak",
                "holdout_ngram_overlap"]
for cid in expected_red:
    c = canaries.get(cid, {})
    if not (c.get("red_expected") and c.get("red_observed")
            and str(c.get("state", "")).startswith("RED:") and c.get("entries") == 0):
        raise SystemExit(f"FAIL:red-canary:{cid}:{c.get('state')}")

flow = raw.get("workspace_distillation_flow", {})
if flow.get("state") != "PASS:flow-planned":
    raise SystemExit("FAIL:workspace-flow-state")
rows = {r["repo_uid"]: r for r in flow.get("rows", [])}
expect = {
    "cyber-harness": ("admit-operator-owned", True),
    "cyber-llama": ("admit-permissive", True),
    "Quasar-V5": ("deny-proprietary", False),
    "opencode-plugins": ("deny-quarantine", False),
}
for repo, (disp, may_copy) in expect.items():
    row = rows.get(repo, {})
    if row.get("disposition") != disp or row.get("content_may_be_copied") is not may_copy:
        raise SystemExit(f"FAIL:workspace-flow:{repo}")

print(f"PASS:plan26-rights-gate-probe manifest_sha256={claim} "
      f"train={len(train)} holdout={len(holdout)} denied={len(denied)} "
      f"red={len(expected_red)} workspace_rows={len(rows)}")
PY
