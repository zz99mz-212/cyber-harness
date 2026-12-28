#!/usr/bin/env bash
# =============================================================================
# run_plan38_replication.sh - execute the Plan 38 replication protocol on the
# production E-V probe and seal an honest execution receipt.
#
# Every replica runs in its own process and its own worktree with its own
# persisted validation receipt; a second, separate process re-reads only the
# persisted bytes to verify it (RERUN_SAME_BINARY).  The replication protocol
# in the library decides the status - this script never says REPLICATED.
#
# Independence is NOT asserted:
#   - on one machine both replicas share one host id, so the protocol reports
#     NODATA:not-replicated and the receipt keeps
#     NODATA:external-replication-not-independent;
#   - a real second team/host can be merged with --team-b-artifact, produced on
#     another host by `run_plan38_replication.sh --emit-team-artifact`.
#
# Usage:
#   run_plan38_replication.sh [--root DIR] [--lib-dir DIR] [--out FILE]
#                             [--scratch DIR] [--experiment E-V1]
#   run_plan38_replication.sh --emit-team-artifact --team-id ID --out FILE
#   run_plan38_replication.sh --team-b-artifact FILE
#   run_plan38_replication.sh --self-check [--out FILE]
#
# Exit: 0 receipt written (whatever its honest verdict), 1 verification
# failure, 2 usage/setup error.
# =============================================================================
set -u -o pipefail
export LC_ALL=C

ROOT=""
OUT=""
SCRATCH=${CYBER_PLAN38_SCRATCH:-/tmp/opencode/w13_plan38/replication}
LIB_DIR=""
TEAM_B_ARTIFACT=""
EMIT=0
TEAM_ID=""
SELF_CHECK=0
EXPERIMENT="E-V1"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --root) [ "$#" -ge 2 ] || { echo "run_plan38_replication: --root needs a value" >&2; exit 2; }; ROOT=$2; shift ;;
    --out) [ "$#" -ge 2 ] || { echo "run_plan38_replication: --out needs a value" >&2; exit 2; }; OUT=$2; shift ;;
    --scratch) [ "$#" -ge 2 ] || { echo "run_plan38_replication: --scratch needs a value" >&2; exit 2; }; SCRATCH=$2; shift ;;
    --lib-dir) [ "$#" -ge 2 ] || { echo "run_plan38_replication: --lib-dir needs a value" >&2; exit 2; }; LIB_DIR=$2; shift ;;
    --experiment) [ "$#" -ge 2 ] || { echo "run_plan38_replication: --experiment needs a value" >&2; exit 2; }; EXPERIMENT=$2; shift ;;
    --team-b-artifact) [ "$#" -ge 2 ] || { echo "run_plan38_replication: --team-b-artifact needs a value" >&2; exit 2; }; TEAM_B_ARTIFACT=$2; shift ;;
    --emit-team-artifact) EMIT=1 ;;
    --team-id) [ "$#" -ge 2 ] || { echo "run_plan38_replication: --team-id needs a value" >&2; exit 2; }; TEAM_ID=$2; shift ;;
    --self-check) SELF_CHECK=1 ;;
    -h|--help) awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; exit 0 ;;
    *) echo "run_plan38_replication: unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=${ROOT:-$SCRIPT_DIR/../..}
ROOT=$(cd "$ROOT" && pwd)
LIB_DIR=${LIB_DIR:-$ROOT/build}
OUT=${OUT:-$SCRATCH/plan38_replication_execution.json}
mkdir -p "$SCRATCH" || exit 2

PREREG="$ROOT/benchmarks/eval_v2/prereg/$EXPERIMENT.toml"
[ -f "$PREREG" ] || { echo "run_plan38_replication: missing prereg: $PREREG" >&2; exit 2; }
[ -f "$LIB_DIR/libcyber_harness.so" ] || { echo "run_plan38_replication: missing private lib: $LIB_DIR/libcyber_harness.so" >&2; exit 2; }

HOST_ID=$(hostname -s 2>/dev/null || hostname)
if [ -r /etc/machine-id ]; then
  HOST_ID="$HOST_ID-$(cut -c1-12 /etc/machine-id)"
fi

PROBE_SRC="$ROOT/scripts/verify/plan38_probe.cpp"
DRIVER_SRC="$ROOT/scripts/verify/plan38_replication_driver.cpp"
PROBE="$SCRATCH/plan38_probe"
DRIVER="$SCRATCH/plan38_replication_driver"
PREREG_SHA=$(sha256sum "$PREREG" | cut -d' ' -f1)
PROBE_SRC_SHA=$(sha256sum "$PROBE_SRC" | cut -d' ' -f1)
LIB_SHA=$(sha256sum "$LIB_DIR/libcyber_harness.so" | cut -d' ' -f1)
# The pre-registered analysis identity binds the probe source AND the library
# that executes it; a replica with either changed is not a replication.
SCRIPT_SHA=$(printf '%s' "plan38_probe.cpp:$PROBE_SRC_SHA:libcyber_harness.so:$LIB_SHA" | sha256sum | cut -d' ' -f1)

build_tools() {
  local key
  key=$( { sha256sum "$PROBE_SRC" "$DRIVER_SRC" "$LIB_DIR/libcyber_harness.so"; } | sha256sum | cut -d' ' -f1)
  if [ -x "$PROBE" ] && [ -x "$DRIVER" ] && [ -f "$SCRATCH/tools.key" ] && [ "$(cat "$SCRATCH/tools.key")" = "$key" ]; then
    return 0
  fi
  local cflags=(-std=c++23 -O1 -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror
                -fPIC -I"$ROOT/include")
  local ldlibs=(-L"$LIB_DIR" -lcyber_harness -Wl,-rpath,"$LIB_DIR"
                -ldl -lpthread -lssl -lcrypto -lsqlite3 -lz3 -lz
                -Wl,--build-id=none)
  g++ "${cflags[@]}" "$PROBE_SRC" "${ldlibs[@]}" -o "$PROBE" || { echo "run_plan38_replication: probe build failed" >&2; return 1; }
  g++ "${cflags[@]}" "$DRIVER_SRC" "${ldlibs[@]}" -o "$DRIVER" || { echo "run_plan38_replication: driver build failed" >&2; return 1; }
  printf '%s\n' "$key" > "$SCRATCH/tools.key"
}

# Produce one replica in its own worktree, verify it in a SECOND process, then
# seal the artifact with the shared prereg/analysis identity.
produce_replica() { # dir team_id -> echoes sealed artifact sha256
  local dir=$1 team=$2
  mkdir -p "$dir" || return 1
  local produced
  produced=$("$PROBE" --produce --experiment "$EXPERIMENT" --prereg "$PREREG" \
    --workdir "$dir" --team-id "$team" --host-id "$HOST_ID") || { echo "$produced" >&2; return 1; }
  case "$produced" in
    *'"state":"PRODUCED"'*) ;;
    *) echo "run_plan38_replication: probe did not produce: $produced" >&2; return 1 ;;
  esac
  local verified
  verified=$("$PROBE" --verify --artifact "$dir/artifact.json") || { echo "$verified" >&2; return 1; }
  case "$verified" in
    *'"state":"VERIFIED"'*) ;;
    *) echo "run_plan38_replication: fresh-process verify failed: $verified" >&2; return 1 ;;
  esac
  python3 - "$dir/artifact.json" "$PREREG" "$PREREG_SHA" "$SCRIPT_SHA" "$PROBE_SRC_SHA" "$LIB_SHA" <<'PY'
import hashlib, json, sys
artifact_path, prereg_path, prereg_sha, script_sha, probe_sha, lib_sha = sys.argv[1:]
with open(artifact_path) as f:
    artifact = json.load(f)
artifact.update({"prereg_path": prereg_path, "preregistration_sha256": prereg_sha,
                 "analysis_script_sha256": script_sha,
                 "probe_source_sha256": probe_sha, "library_sha256": lib_sha})
payload = json.dumps(artifact, sort_keys=True, separators=(",", ":"))
artifact["payload_sha256"] = hashlib.sha256(payload.encode()).hexdigest()
with open(artifact_path, "w") as f:
    json.dump(artifact, f, sort_keys=True, separators=(",", ":"))
    f.write("\n")
PY
  sha256sum "$dir/artifact.json" | cut -d' ' -f1
}

verify_team_artifact() { # wrapper path -> extracts artifact + receipt to replica-b
  python3 - "$1" "$PREREG_SHA" "$SCRIPT_SHA" "$SCRATCH/replica-b/artifact.json" "$SCRATCH/replica-b/validation_receipt.json" <<'PY'
import hashlib, json, os, sys
wrapper_path, prereg_sha, script_sha, dest, receipt_dest = sys.argv[1:]
with open(wrapper_path) as f:
    wrapper = json.load(f)
claimed = wrapper.pop("payload_sha256", "")
payload = json.dumps(wrapper, sort_keys=True, separators=(",", ":"))
assert claimed == hashlib.sha256(payload.encode()).hexdigest(), "team artifact payload_sha256 mismatch"
assert wrapper.get("schema") == "cyber.plan38.replication_team_artifact.v1", "team artifact schema mismatch"
assert wrapper.get("preregistration_sha256") == prereg_sha, "team artifact preregistration mismatch"
assert wrapper.get("analysis_script_sha256") == script_sha, "team artifact analysis script mismatch"
artifact = wrapper["artifact"]
artifact_body = {k: v for k, v in artifact.items() if k != "payload_sha256"}
art_payload = json.dumps(artifact_body, sort_keys=True, separators=(",", ":"))
assert artifact.get("payload_sha256") == hashlib.sha256(art_payload.encode()).hexdigest(), "team artifact inner seal mismatch"
receipt = wrapper["validation_receipt"]
receipt_bytes = json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode()
assert wrapper.get("validation_receipt_file_sha256") == hashlib.sha256(receipt_bytes).hexdigest(), "team receipt seal mismatch"
os.makedirs(os.path.dirname(dest), exist_ok=True)
with open(dest, "w") as f:
    json.dump(artifact, f, sort_keys=True, separators=(",", ":"))
    f.write("\n")
with open(receipt_dest, "w") as f:
    json.dump(receipt, f, sort_keys=True, separators=(",", ":"))
    f.write("\n")
print(artifact["host_id"], artifact["team_id"])
PY
}

if [ "$SELF_CHECK" -eq 1 ]; then
  OUT=${OUT:-$SCRATCH/plan38_replication_execution.json}
  python3 - "$OUT" <<'PY'
import hashlib, json, sys
with open(sys.argv[1]) as f:
    receipt = json.load(f)
claimed = receipt.pop("payload_sha256")
payload = hashlib.sha256(json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
assert claimed == payload, "receipt payload_sha256 mismatch"
tampered = json.loads(json.dumps(receipt)); tampered["verdict"] += "!"
tampered_sha = hashlib.sha256(json.dumps(tampered, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
assert tampered_sha != claimed, "tamper was not detected"
print("SELF_CHECK OK payload_sha256=" + claimed + " tamper_detected=" + str(tampered_sha != claimed).lower())
PY
  exit $?
fi

build_tools || exit 1

if [ "$EMIT" -eq 1 ]; then
  TEAM_ID=${TEAM_ID:-team-$HOST_ID}
  DIR="$SCRATCH/emit-$TEAM_ID"
  OUT=${OUT:-$SCRATCH/plan38_team_artifact.json}
  ART_SHA=$(produce_replica "$DIR" "$TEAM_ID") || { echo "run_plan38_replication: replica failed" >&2; exit 1; }
  python3 - "$DIR/artifact.json" "$DIR/validation_receipt.json" "$OUT" "$PREREG" "$PREREG_SHA" "$SCRIPT_SHA" "$ART_SHA" "$EXPERIMENT" <<'PY'
import hashlib, json, sys
artifact_path, receipt_path, out, prereg_path, prereg_sha, script_sha, artifact_sha, experiment = sys.argv[1:]
with open(artifact_path) as f:
    artifact = json.load(f)
with open(receipt_path, "rb") as f:
    receipt_bytes = f.read()
receipt = json.loads(receipt_bytes)
receipt_canonical = json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode()
wrapper = {"schema": "cyber.plan38.replication_team_artifact.v1",
           "experiment_id": experiment,
           "preregistration_path": prereg_path,
           "preregistration_sha256": prereg_sha,
           "analysis_script_sha256": script_sha,
           "artifact": artifact,
           "artifact_sha256": artifact_sha,
           "validation_receipt": receipt,
           "validation_receipt_file_sha256": hashlib.sha256(receipt_canonical).hexdigest(),
           "note": "one sealed team artifact; merge it on another host with --team-b-artifact"}
payload = json.dumps(wrapper, sort_keys=True, separators=(",", ":"))
wrapper["payload_sha256"] = hashlib.sha256(payload.encode()).hexdigest()
with open(out, "w") as f:
    json.dump(wrapper, f, indent=2, sort_keys=True)
    f.write("\n")
print("team artifact written:", out, "host:", artifact["host_id"])
PY
  exit $?
fi

# ------------------------------------------------------------------ two replicas
DIR_A="$SCRATCH/replica-a"
DIR_B="$SCRATCH/replica-b"
SHA_A=$(produce_replica "$DIR_A" "team-a") || { echo "run_plan38_replication: replica A failed" >&2; exit 1; }
PAYLOAD_A=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["payload_sha256"])' "$DIR_A/artifact.json")

if [ -n "$TEAM_B_ARTIFACT" ]; then
  [ -f "$TEAM_B_ARTIFACT" ] || { echo "run_plan38_replication: missing $TEAM_B_ARTIFACT" >&2; exit 2; }
  TEAM_LINE=$(verify_team_artifact "$TEAM_B_ARTIFACT") || {
    echo "RED:external-team-artifact-invalid:$TEAM_B_ARTIFACT" >&2; exit 1; }
  [ -n "$TEAM_LINE" ] || { echo "RED:external-team-artifact-empty:$TEAM_B_ARTIFACT" >&2; exit 1; }
  read -r HOST_B TEAM_B <<< "$TEAM_LINE"
  VERIFIED=$("$PROBE" --verify --artifact "$DIR_B/artifact.json") || { echo "$VERIFIED" >&2; exit 1; }
  case "$VERIFIED" in
    *'"state":"VERIFIED"'*) ;;
    *) echo "run_plan38_replication: external artifact verify failed: $VERIFIED" >&2; exit 1 ;;
  esac
  SHA_B=$(sha256sum "$DIR_B/artifact.json" | cut -d' ' -f1)
  EXTERNAL_B=$TEAM_B_ARTIFACT
else
  SHA_B=$(produce_replica "$DIR_B" "team-b-local") || { echo "run_plan38_replication: replica B failed" >&2; exit 1; }
  HOST_B=$HOST_ID
  TEAM_B="team-b-local"
  EXTERNAL_B=""
fi
PAYLOAD_B=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["payload_sha256"])' "$DIR_B/artifact.json")

read -r EST_A SE_A N_A TEAM_A HOST_A < <(python3 -c 'import json,sys; a=json.load(open(sys.argv[1])); print(a["estimate"],a["stderr"],a["n"],a["team_id"],a["host_id"])' "$DIR_A/artifact.json")
read -r EST_B SE_B N_B < <(python3 -c 'import json,sys; a=json.load(open(sys.argv[1])); print(a["estimate"],a["stderr"],a["n"])' "$DIR_B/artifact.json")

PROTOCOL=$("$DRIVER" \
  --experiment "$EXPERIMENT" \
  --hypothesis "Plan 38 E-V probe reproduces on an independent team" \
  --endpoint "paired_delta_ci" \
  --script-sha "$SCRIPT_SHA" --prereg-sha "$PREREG_SHA" \
  --team-a "$TEAM_A" --host-a "$HOST_A" --receipt-a "replica-a/artifact.json" --receipt-sha-a "$PAYLOAD_A" \
  --estimate-a "$EST_A" --stderr-a "$SE_A" --n-a "$N_A" --reproduced-a \
  --team-b "$TEAM_B" --host-b "$HOST_B" --receipt-b "replica-b/artifact.json" --receipt-sha-b "$PAYLOAD_B" \
  --estimate-b "$EST_B" --stderr-b "$SE_B" --n-b "$N_B" --reproduced-b) || {
  echo "run_plan38_replication: driver failed" >&2; exit 1; }

python3 - "$OUT" "$PREREG" "$PREREG_SHA" "$SCRIPT_SHA" "$HOST_ID" \
         "$DIR_A/artifact.json" "$SHA_A" "$DIR_B/artifact.json" "$SHA_B" \
         "$PROTOCOL" "$TEAM_B_ARTIFACT" "$EXPERIMENT" <<'PY'
import datetime, hashlib, json, sys

(out, prereg_path, prereg_sha, script_sha, host_id, art_a, sha_a, art_b, sha_b,
 protocol, external_team, experiment) = sys.argv[1:]
protocol = json.loads(protocol)
ev = protocol["evaluation"]
agg = protocol["aggregate"]
with open(art_a) as f: artifact_a = json.load(f)
with open(art_b) as f: artifact_b = json.load(f)

same_host = artifact_a["host_id"] == artifact_b["host_id"]
if same_host:
    verdict = "NODATA:external-replication-not-independent"
    proof_level = "NODATA:external-replication-not-independent"
    limitation = ("same-host: both replicas ran as separate processes in separate "
                  "worktrees on " + artifact_a["host_id"] + "; no independent team "
                  "ran on a distinct host, so the protocol result " + ev["status"] +
                  " is kept as typed NODATA, never promoted to REPLICATED")
else:
    verdict = ev["status"]
    proof_level = ("RERUN_INDEPENDENT_HOST" if ev.get("replicated")
                   else ev["status"])
    limitation = ("second host supplied by an external team artifact" +
                  (" (" + external_team + ")" if external_team else "") +
                  "; host identity is self-declared by that team and not "
                  "cryptographically attested here")

receipt = {
    "schema": "cyber.plan38.replication_execution.receipt.v1",
    "plan": "38",
    "experiment_id": experiment,
    "producer_plane": "L5-metrology-producer",
    "judge_plane": "L5-independent-verification-judge",
    "preregistration": {"path": prereg_path, "sha256": prereg_sha},
    "analysis_script_sha256": script_sha,
    "replicas": [
        {"team_id": artifact_a["team_id"], "host_id": artifact_a["host_id"],
         "worktree": artifact_a["worktree"], "artifact": "replica-a/artifact.json",
         "artifact_sha256": sha_a,
         "artifact_payload_sha256": artifact_a["payload_sha256"],
         "estimate": artifact_a["estimate"],
         "stderr": artifact_a["stderr"], "n": artifact_a["n"],
         "validation_receipt_sha256": artifact_a["validation_receipt_sha256"]},
        {"team_id": artifact_b["team_id"], "host_id": artifact_b["host_id"],
         "worktree": artifact_b["worktree"], "artifact": "replica-b/artifact.json",
         "artifact_sha256": sha_b,
         "artifact_payload_sha256": artifact_b["payload_sha256"],
         "estimate": artifact_b["estimate"],
         "stderr": artifact_b["stderr"], "n": artifact_b["n"],
         "validation_receipt_sha256": artifact_b["validation_receipt_sha256"]},
    ],
    "same_host": same_host,
    "independent_team_run": not same_host,
    "protocol_evaluation": ev,
    "protocol_aggregate": agg,
    "matched_controls": protocol["controls"],
    "proof_level": proof_level,
    "verdict": verdict,
    "limitation": limitation,
    "green_asserted": False,
    "external_handoff": {
        "emit_on_another_host":
            "scripts/verify/run_plan38_replication.sh --emit-team-artifact --team-id <id> --out <artifact.json>",
        "merge_here":
            "scripts/verify/run_plan38_replication.sh --team-b-artifact <artifact.json>",
        "requirement": "the external team must use the same prereg file and analysis_script_sha256; host identity is self-declared"
    },
    "payload_sha256_canonicalization":
        "json sort_keys=true separators=(',',':') ensure_ascii=true over object without payload_sha256",
}
payload = json.dumps(receipt, sort_keys=True, separators=(",", ":"))
receipt["payload_sha256"] = hashlib.sha256(payload.encode()).hexdigest()
with open(out, "w") as f:
    json.dump(receipt, f, indent=2, sort_keys=True)
    f.write("\n")

again = dict(receipt); claimed = again.pop("payload_sha256")
recomputed = hashlib.sha256(json.dumps(again, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
assert claimed == recomputed, "seal is not reproducible"
tampered = json.loads(json.dumps(again)); tampered["verdict"] += "!"
tampered_sha = hashlib.sha256(json.dumps(tampered, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
assert tampered_sha != claimed, "tamper was not detected"

print("verdict:", verdict)
print("protocol:", ev["status"], "independent_teams:", ev["independent_teams"],
      "independent_hosts:", ev["independent_hosts"], "aggregate:", agg["state"])
print("controls:", ", ".join(c["kind"] + "=" + c["status"] for c in protocol["controls"]))
print("receipt:", out)
print("payload_sha256:", claimed, "tamper-detected:", tampered_sha != claimed)
PY
RC=$?
exit $RC
