#!/usr/bin/env bash
# =============================================================================
# run_plan15_replication.sh - execute the Plan 15 multi-team replication
# protocol with REAL isolated replicas and seal the execution receipt.
#
# Each replica runs as a separate process in its own worktree (a directory
# under the scratch root) with its own seed and its own artifact.  The same
# pre-registered analysis script is used by both (its SHA is the prereg
# script_sha256), and the library evaluates the protocol - this script never
# decides "REPLICATED" itself.
#
# Independence is NOT asserted:
#   - on one machine both replicas share the same host id, so the protocol
#     reports NODATA:not-replicated and the receipt keeps
#     NODATA:live-independent-team-run;
#   - a real second team/host can be merged with --team-b-artifact, produced
#     on another host by `run_plan15_replication.sh --emit-team-artifact`.
#     The receipt records whether the second host was actually supplied; it
#     never invents one.
#
# Usage:
#   run_plan15_replication.sh [--root DIR] [--out FILE] [--scratch DIR]
#                             [--seed-a N] [--seed-b N] [--n N]
#   run_plan15_replication.sh --emit-team-artifact --team-id ID --out FILE
#   run_plan15_replication.sh --team-b-artifact FILE
#   run_plan15_replication.sh --self-check        # seal/tamper verification
#
# Exit: 0 receipt written (whatever its honest verdict), 1 self-check/tamper
# failure, 2 usage/setup error.
# =============================================================================
set -u -o pipefail
export LC_ALL=C

ROOT=""
OUT=""
SCRATCH=${CYBER_REPLICATION_SCRATCH:-/tmp/opencode/w13_plan15_complete/replication}
SEED_A=17
SEED_B=29
N=200000
EMIT=0
TEAM_ID=""
TEAM_B_ARTIFACT=""
SELF_CHECK=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --root) [ "$#" -ge 2 ] || { echo "run_plan15_replication: --root needs a value" >&2; exit 2; }; ROOT=$2; shift ;;
    --out) [ "$#" -ge 2 ] || { echo "run_plan15_replication: --out needs a value" >&2; exit 2; }; OUT=$2; shift ;;
    --scratch) [ "$#" -ge 2 ] || { echo "run_plan15_replication: --scratch needs a value" >&2; exit 2; }; SCRATCH=$2; shift ;;
    --seed-a) SEED_A=$2; shift ;;
    --seed-b) SEED_B=$2; shift ;;
    --n) N=$2; shift ;;
    --emit-team-artifact) EMIT=1 ;;
    --team-id) TEAM_ID=$2; shift ;;
    --team-b-artifact) TEAM_B_ARTIFACT=$2; shift ;;
    --self-check) SELF_CHECK=1 ;;
    -h|--help) awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; exit 0 ;;
    *) echo "run_plan15_replication: unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=${ROOT:-$SCRIPT_DIR/../..}
ROOT=$(cd "$ROOT" && pwd)
[ -d "$ROOT/build" ] || { echo "run_plan15_replication: shared build missing: $ROOT/build" >&2; exit 2; }
OUT=${OUT:-$ROOT/reports/receipts/plan15_replication_execution.json}
mkdir -p "$SCRATCH" || exit 2

HOST_ID=$(hostname -s 2>/dev/null || hostname)
if [ -r /etc/machine-id ]; then
  HOST_ID="$HOST_ID-$(cut -c1-12 /etc/machine-id)"
fi

# The one pre-registered analysis: Monte Carlo pi with a per-replica seed.
write_analysis() {
  cat > "$1" <<'PY'
import json, math, sys
seed = int(sys.argv[1]); n = int(sys.argv[2])
state = seed & 0xFFFFFFFFFFFFFFFF
hits = 0
for _ in range(n):
    state = (state * 6364136223846793005 + 1442695040888963407) & 0xFFFFFFFFFFFFFFFF
    x = (state >> 11) / float(1 << 53)
    state = (state * 6364136223846793005 + 1442695040888963407) & 0xFFFFFFFFFFFFFFFF
    y = (state >> 11) / float(1 << 53)
    if x * x + y * y <= 1.0:
        hits += 1
p = hits / n
print(json.dumps({"seed": seed, "n": n, "hits": hits,
                  "estimate": 4.0 * p,
                  "stderr": 4.0 * math.sqrt(p * (1.0 - p) / n)},
                 sort_keys=True))
PY
}

run_replica() { # worktree seed team_id -> writes artifact.json, echoes sha
  local dir=$1 seed=$2 team=$3
  mkdir -p "$dir"
  cp "$SCRATCH/analysis.py" "$dir/analysis.py"
  local measured
  measured=$(python3 "$dir/analysis.py" "$seed" "$N") || return 1
  python3 - "$dir" "$team" "$HOST_ID" "$measured" <<'PY' > "$dir/artifact.json"
import json, sys
dir_, team, host, measured = sys.argv[1], sys.argv[2], sys.argv[3], json.loads(sys.argv[4])
art = {"team_id": team, "host_id": host, "worktree": dir_,
       "analysis_script": "analysis.py"}
art.update(measured)
print(json.dumps(art, sort_keys=True, separators=(",", ":")))
PY
  sha256sum "$dir/artifact.json" | cut -d' ' -f1
}

write_analysis "$SCRATCH/analysis.py"
SCRIPT_SHA=$(sha256sum "$SCRATCH/analysis.py" | cut -d' ' -f1)

# Canonical preregistration record; its SHA binds every team.
PREREG_JSON=$(python3 - "$SCRIPT_SHA" <<'PY'
import json, sys
rec = {"experiment_id": "EXP-P15-REPL",
       "hypothesis": "monte-carlo-pi estimate reproduces within 0.01 of pi",
       "primary_endpoint": "abs_error_le_0.01",
       "script_sha256": sys.argv[1]}
print(json.dumps(rec, sort_keys=True, separators=(",", ":")))
PY
)
PREREG_SHA=$(printf '%s' "$PREREG_JSON" | sha256sum | cut -d' ' -f1)

if [ "$EMIT" -eq 1 ]; then
  TEAM_ID=${TEAM_ID:-team-$HOST_ID}
  DIR="$SCRATCH/emit-$TEAM_ID"
  SHA=$(run_replica "$DIR" "$SEED_B" "$TEAM_ID") || { echo "run_plan15_replication: replica failed" >&2; exit 1; }
  python3 - "$DIR/artifact.json" "$PREREG_JSON" "$PREREG_SHA" "$SCRIPT_SHA" "$SHA" "$OUT" <<'PY'
import hashlib, json, sys
artifact_path, prereg_json, prereg_sha, script_sha, artifact_sha, out = sys.argv[1:]
with open(artifact_path) as f:
    artifact = json.load(f)
receipt = {"schema": "cyber.plan15.replication_team_artifact.v1",
           "preregistration": json.loads(prereg_json),
           "preregistration_sha256": prereg_sha,
           "script_sha256": script_sha,
           "artifact": artifact,
           "artifact_sha256": artifact_sha,
           "note": "one sealed team artifact; merge it on another host with --team-b-artifact"}
payload = json.dumps(receipt, sort_keys=True, separators=(",", ":"))
receipt["payload_sha256"] = hashlib.sha256(payload.encode()).hexdigest()
with open(out, "w") as f:
    json.dump(receipt, f, indent=2, sort_keys=True)
    f.write("\n")
print("team artifact written:", out, "host:", artifact["host_id"])
PY
  exit $?
fi

# ------------------------------------------------------------------ two replicas
DIR_A="$SCRATCH/replica-a"
DIR_B="$SCRATCH/replica-b"
SHA_A=$(run_replica "$DIR_A" "$SEED_A" "team-a") || { echo "run_plan15_replication: replica A failed" >&2; exit 1; }
SHA_B=$(run_replica "$DIR_B" "$SEED_B" "team-b-local") || { echo "run_plan15_replication: replica B failed" >&2; exit 1; }
HOST_B="$HOST_ID"
TEAM_B="team-b-local"
ARTIFACT_B="$DIR_B/artifact.json"
SHA_B_ARTIFACT="$SHA_B"

if [ -n "$TEAM_B_ARTIFACT" ]; then
  [ -f "$TEAM_B_ARTIFACT" ] || { echo "run_plan15_replication: missing $TEAM_B_ARTIFACT" >&2; exit 2; }
  # Verify the supplied artifact's own seal before trusting any field.
  if ! python3 - "$TEAM_B_ARTIFACT" "$PREREG_SHA" <<'PY'
import hashlib, json, sys
path, prereg_sha = sys.argv[1], sys.argv[2]
with open(path) as f:
    rec = json.load(f)
claimed = rec.pop("payload_sha256", "")
payload = json.dumps(rec, sort_keys=True, separators=(",", ":"))
assert claimed == hashlib.sha256(payload.encode()).hexdigest(), "artifact payload_sha256 mismatch"
assert rec.get("preregistration_sha256") == prereg_sha, "artifact preregistration mismatch"
PY
  then
    echo "RED:external-team-artifact-invalid:$TEAM_B_ARTIFACT" >&2
    exit 1
  fi
  python3 - "$TEAM_B_ARTIFACT" "$DIR_B" <<'PY'
import json, sys
with open(sys.argv[1]) as f:
    rec = json.load(f)
art = rec["artifact"]
with open(sys.argv[2] + "/artifact.json", "w") as f:
    json.dump(art, f, sort_keys=True, separators=(",", ":"))
print(art["host_id"], art["team_id"])
PY
  read -r HOST_B TEAM_B <<< "$(python3 -c 'import json,sys; a=json.load(open(sys.argv[1])); print(a["host_id"], a["team_id"])' "$DIR_B/artifact.json")"
  SHA_B_ARTIFACT=$(sha256sum "$DIR_B/artifact.json" | cut -d' ' -f1)
  ARTIFACT_B="$DIR_B/artifact.json"
fi

read -r EST_A SE_A N_A < <(python3 -c 'import json,sys; a=json.load(open(sys.argv[1])); print(a["estimate"],a["stderr"],a["n"])' "$DIR_A/artifact.json")
read -r EST_B SE_B N_B < <(python3 -c 'import json,sys; a=json.load(open(sys.argv[1])); print(a["estimate"],a["stderr"],a["n"])' "$ARTIFACT_B")

# ------------------------------------------------------------------ driver
DRIVER_SRC="$ROOT/scripts/verify/plan15_replication_driver.cpp"
DRIVER="$SCRATCH/plan15_replication_driver"
DRIVER_KEY="$SCRATCH/driver.key"
KEY=$( { sha256sum "$DRIVER_SRC"; sha256sum "$ROOT/build/libcyber_harness.so"; } | sha256sum | cut -d' ' -f1)
if [ ! -x "$DRIVER" ] || [ ! -f "$DRIVER_KEY" ] || [ "$(cat "$DRIVER_KEY")" != "$KEY" ]; then
  g++ -std=c++23 -O1 -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror -fPIC \
    -I"$ROOT/include" "$DRIVER_SRC" -L"$ROOT/build" -lcyber_harness \
    -Wl,-rpath,"$ROOT/build" -ldl -lpthread -lssl -lcrypto -lsqlite3 -lz3 -lz \
    -Wl,--build-id=none -o "$DRIVER" || { echo "run_plan15_replication: driver build failed" >&2; exit 1; }
  printf '%s\n' "$KEY" > "$DRIVER_KEY"
fi

PROTOCOL=$("$DRIVER" \
  --prereg-sha "$PREREG_SHA" --script-sha "$SCRIPT_SHA" \
  --host-a "$HOST_ID" --receipt-a "replica-a/artifact.json" --receipt-sha-a "$SHA_A" \
  --estimate-a "$EST_A" --stderr-a "$SE_A" --n-a "$N_A" \
  --host-b "$HOST_B" --receipt-b "replica-b/artifact.json" --receipt-sha-b "$SHA_B_ARTIFACT" \
  --estimate-b "$EST_B" --stderr-b "$SE_B" --n-b "$N_B") || {
  echo "run_plan15_replication: driver failed" >&2; exit 1; }

# ------------------------------------------------------------------ receipt
python3 - "$OUT" "$PREREG_JSON" "$PREREG_SHA" "$SCRIPT_SHA" "$HOST_ID" \
         "$DIR_A/artifact.json" "$SHA_A" "$ARTIFACT_B" "$SHA_B_ARTIFACT" \
         "$PROTOCOL" "$TEAM_B_ARTIFACT" <<'PY'
import datetime, hashlib, json, sys

(out, prereg_json, prereg_sha, script_sha, host_a, art_a, sha_a, art_b, sha_b,
 protocol, external) = sys.argv[1:]
protocol = json.loads(protocol)
ev = protocol["evaluation"]
agg = protocol["aggregate"]
with open(art_a) as f: artifact_a = json.load(f)
with open(art_b) as f: artifact_b = json.load(f)

same_host = artifact_a["host_id"] == artifact_b["host_id"]
if same_host:
    verdict = "NODATA:live-independent-team-run"
    limitation = ("same-host: both replicas ran as separate processes in separate "
                  "worktrees on " + artifact_a["host_id"] + "; no independent team "
                  "ran on a distinct host, so the protocol result " + ev["status"] +
                  " is kept as typed NODATA, never promoted to REPLICATED")
else:
    verdict = ev["status"]
    limitation = ("second host supplied by an external team artifact (" + external +
                  "); host identity is self-declared by that team and not "
                  "cryptographically attested here")

receipt = {
    "schema": "cyber.plan15.replication_execution.receipt.v1",
    "plan": "15",
    "agent": "R409",
    "date": datetime.date.today().isoformat(),
    "producer_plane": "L5-metrology-producer",
    "judge_plane": "L5-independent-verification-judge",
    "preregistration": json.loads(prereg_json),
    "preregistration_sha256": prereg_sha,
    "analysis_script_sha256": script_sha,
    "replicas": [
        {"team_id": artifact_a["team_id"], "host_id": artifact_a["host_id"],
         "worktree": artifact_a["worktree"], "artifact": "replica-a/artifact.json",
         "artifact_sha256": sha_a, "estimate": artifact_a["estimate"],
         "stderr": artifact_a["stderr"], "n": artifact_a["n"],
         "seed": artifact_a["seed"]},
        {"team_id": artifact_b["team_id"], "host_id": artifact_b["host_id"],
         "worktree": artifact_b["worktree"], "artifact": art_b,
         "artifact_sha256": sha_b, "estimate": artifact_b["estimate"],
         "stderr": artifact_b["stderr"], "n": artifact_b["n"],
         "seed": artifact_b["seed"]},
    ],
    "same_host": same_host,
    "independent_team_run": not same_host,
    "protocol_evaluation": ev,
    "protocol_aggregate": agg,
    "matched_controls": protocol["controls"],
    "verdict": verdict,
    "limitation": limitation,
    "green_asserted": False,
    "payload_sha256_canonicalization":
        "json sort_keys=true separators=(',',':') ensure_ascii=true over object without payload_sha256",
}
payload = json.dumps(receipt, sort_keys=True, separators=(",", ":"))
receipt["payload_sha256"] = hashlib.sha256(payload.encode()).hexdigest()
with open(out, "w") as f:
    json.dump(receipt, f, indent=2, sort_keys=True)
    f.write("\n")

# Tamper verification: recompute the seal and prove one flipped field breaks it.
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
if [ "$SELF_CHECK" -eq 1 ]; then
  exit $RC
fi
exit $RC
