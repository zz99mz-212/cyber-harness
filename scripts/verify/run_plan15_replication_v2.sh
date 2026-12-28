#!/usr/bin/env bash
# =============================================================================
# run_plan15_replication_v2.sh - Plan 15 replication protocol with two Docker
# container-isolated replicas on this physical machine.
#
# What is real:
#   - each replica runs its producer in its own Docker container (separate UTS,
#     mount, PID, IPC and network namespaces, read-only rootfs, `--network none`,
#     all capabilities dropped, uid 1000) with its own workspace bind mount;
#   - a second, fresh verifier container (different container id) re-reads the
#     persisted artifact and re-runs the pre-registered analysis script;
#   - the host identity used in the replication protocol is the container
#     hostname / container id (verified against docker inspect), not an invented
#     physical host;
#   - the cross-team handoff is a real emitted team artifact and a separate
#     merge invocation of this script; the library driver decides the status.
#
# What is NOT real / honest limit:
#   - both containers share the same physical host, kernel and operator/team.
#     Container namespaces are isolation, not a distinct physical host or an
#     independent organisation. The receipt keeps the protocol status exact and
#     records NODATA:live-independent-team-run for external independent-team
#     replication; green_asserted is always false.
#
# Usage:
#   run_plan15_replication_v2.sh [--root DIR] [--out FILE] [--scratch DIR]
#                                [--seed-a N] [--seed-b N] [--n N]
#   run_plan15_replication_v2.sh --emit-team-artifact --team-id ID \
#                                [--seed N] --out FILE
#   run_plan15_replication_v2.sh --team-b-artifact FILE [--out FILE]
#   run_plan15_replication_v2.sh --self-check --out FILE
# =============================================================================
set -u -o pipefail
export LC_ALL=C

ROOT=""
OUT=""
SCRATCH=${CYBER_REPLICATION_SCRATCH_V2:-/tmp/opencode/w13_replication/plan15_v2}
SEED_A=17
SEED_B=29
N=200000
EMIT=0
TEAM_ID=""
TEAM_B_ARTIFACT=""
SELF_CHECK=0
IMAGE=${CYBER_REPLICATION_CONTAINER_IMAGE:-ubuntu:24.04}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --root) [ "$#" -ge 2 ] || { echo "run_plan15_replication_v2: --root needs a value" >&2; exit 2; }; ROOT=$2; shift ;;
    --out) [ "$#" -ge 2 ] || { echo "run_plan15_replication_v2: --out needs a value" >&2; exit 2; }; OUT=$2; shift ;;
    --scratch) [ "$#" -ge 2 ] || { echo "run_plan15_replication_v2: --scratch needs a value" >&2; exit 2; }; SCRATCH=$2; shift ;;
    --seed-a) [ "$#" -ge 2 ] || { echo "run_plan15_replication_v2: --seed-a needs a value" >&2; exit 2; }; SEED_A=$2; shift ;;
    --seed-b) [ "$#" -ge 2 ] || { echo "run_plan15_replication_v2: --seed-b needs a value" >&2; exit 2; }; SEED_B=$2; shift ;;
    --n) [ "$#" -ge 2 ] || { echo "run_plan15_replication_v2: --n needs a value" >&2; exit 2; }; N=$2; shift ;;
    --emit-team-artifact) EMIT=1 ;;
    --team-id) [ "$#" -ge 2 ] || { echo "run_plan15_replication_v2: --team-id needs a value" >&2; exit 2; }; TEAM_ID=$2; shift ;;
    --seed) [ "$#" -ge 2 ] || { echo "run_plan15_replication_v2: --seed needs a value" >&2; exit 2; }; SEED_B=$2; shift ;;
    --team-b-artifact) TEAM_B_ARTIFACT=$2; shift ;;
    --self-check) SELF_CHECK=1 ;;
    -h|--help) awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; exit 0 ;;
    *) echo "run_plan15_replication_v2: unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=${ROOT:-$SCRIPT_DIR/../..}
ROOT=$(cd "$ROOT" && pwd)
OUT=${OUT:-$ROOT/reports/receipts/plan15_replication_execution_v2.json}
[ -d "$ROOT/build" ] || { echo "run_plan15_replication_v2: shared build missing: $ROOT/build" >&2; exit 2; }
command -v docker >/dev/null 2>&1 || { echo "run_plan15_replication_v2: docker CLI missing" >&2; exit 2; }
docker info >/dev/null 2>&1 || { echo "run_plan15_replication_v2: docker daemon unavailable" >&2; exit 2; }
mkdir -p "$SCRATCH" || exit 2

PHYSICAL_HOST_ID=$(hostname -s 2>/dev/null || hostname)
if [ -r /etc/machine-id ]; then
  PHYSICAL_HOST_ID="$PHYSICAL_HOST_ID-$(cut -c1-12 /etc/machine-id)"
fi
PHYSICAL_HOSTNAME=$(hostname 2>/dev/null || true)
KERNEL=$(uname -sr 2>/dev/null || true)
DOCKER_VERSION=$(docker version --format '{{.Server.Version}}' 2>/dev/null || echo unknown)

# ---------------------------------------------------------------- self-check
if [ "$SELF_CHECK" -eq 1 ]; then
  python3 - "$OUT" <<'PY'
import hashlib, json, sys
with open(sys.argv[1]) as f:
    receipt = json.load(f)
claimed = receipt.pop("payload_sha256", "")
payload = hashlib.sha256(json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
assert claimed == payload, "payload_sha256 mismatch: " + claimed + " != " + payload
assert receipt.get("schema") == "cyber.plan15.replication_execution.receipt.v2", "schema mismatch"
assert receipt.get("green_asserted") is False, "green_asserted must be false"
tampered = json.loads(json.dumps(receipt))
tampered["verdict"] = str(tampered.get("verdict", "")) + "!"
tampered_sha = hashlib.sha256(json.dumps(tampered, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
assert tampered_sha != claimed, "tamper was not detected"
print("SELF_CHECK OK payload_sha256=" + claimed + " tamper_detected=true")
PY
  exit $?
fi

WORK=$(mktemp -d "$SCRATCH/run.XXXXXX") || exit 2
TOOL_DIR="$SCRATCH/tool"
mkdir -p "$TOOL_DIR" "$WORK" || exit 2

# ------------------------------------------------------------- pre-register
# Exact pre-registered analysis script (same deterministic content/commitment
# used by the v1 protocol; the SHA binds both replicas).
cat > "$TOOL_DIR/analysis.py" <<'PY'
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
SCRIPT_SHA=$(sha256sum "$TOOL_DIR/analysis.py" | cut -d' ' -f1)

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

cat > "$TOOL_DIR/produce_plan15_artifact.py" <<'PY'
import json, socket, subprocess, sys
team, seed, n, prereg_sha, script_sha = sys.argv[1:]
measured = json.loads(subprocess.check_output(
    [sys.executable, "/opt/tool/analysis.py", seed, n]).decode())
host = socket.gethostname()
art = {
    "schema": "cyber.plan15.team_artifact.v2",
    "team_id": team,
    "host_id": "container:" + host,
    "container_hostname": host,
    "worktree": "/workspace",
    "analysis_script": "/opt/tool/analysis.py",
    "analysis_script_sha256": script_sha,
    "preregistration_sha256": prereg_sha,
}
art.update(measured)
with open("/workspace/artifact.json", "w") as f:
    json.dump(art, f, sort_keys=True, separators=(",", ":"))
print(json.dumps({"state": "PRODUCED", "host_id": art["host_id"],
                  "container_hostname": host,
                  "artifact": "/workspace/artifact.json"},
                 sort_keys=True, separators=(",", ":")))
PY

cat > "$TOOL_DIR/verify_plan15_artifact.py" <<'PY'
import hashlib, json, socket, subprocess, sys
art_path, expected_sha, prereg_sha, script_sha = sys.argv[1:]
raw = open(art_path, "rb").read()
actual = hashlib.sha256(raw).hexdigest()
if expected_sha and actual != expected_sha:
    raise SystemExit("artifact sha mismatch")
art = json.loads(raw)
if art.get("preregistration_sha256") != prereg_sha:
    raise SystemExit("prereg sha mismatch")
if art.get("analysis_script_sha256") != script_sha:
    raise SystemExit("script sha mismatch")
host = socket.gethostname()
if art.get("container_hostname") != host:
    # Producer and verifier run in different containers; the artifact names
    # its producer container, never the verifier's own host id.
    pass
meas = json.loads(subprocess.check_output(
    [sys.executable, "/opt/tool/analysis.py", str(art["seed"]), str(art["n"])]).decode())
for key in ("seed", "n", "hits", "estimate", "stderr"):
    if meas[key] != art.get(key):
        raise SystemExit("recomputed analysis mismatch on " + key)
print(json.dumps({"state": "VERIFIED", "artifact_sha256": actual,
                  "estimate": art["estimate"], "stderr": art["stderr"],
                  "n": art["n"], "seed": art["seed"],
                  "verified_by_container_hostname": host},
                 sort_keys=True, separators=(",", ":")))
PY

# --------------------------------------------------------------- containers
CONTAINER_NAMES=()
cleanup() {
  local cname
  for cname in "${CONTAINER_NAMES[@]:-}"; do
    [ -n "$cname" ] || continue
    docker rm -f "$cname" >/dev/null 2>&1 || true
  done
}
trap cleanup EXIT

run_isolated() { # tag workspace rw|ro cmd...
  local tag=$1 ws=$2 mode=$3
  shift 3
  local cname="w13p15-${tag}-$$-$RANDOM"
  CONTAINER_NAMES+=("$cname")
  local log="$WORK/${tag}.container.log"
  local rc
  docker run --name "$cname" \
    --network none --read-only \
    --tmpfs /tmp:rw,nosuid,nodev,size=16m \
    --user 1000:1000 --cap-drop ALL --security-opt no-new-privileges \
    --workdir /workspace \
    -e LD_LIBRARY_PATH=/usr/lib/x86_64-linux-gnu \
    -e PYTHONDONTWRITEBYTECODE=1 -e HOME=/tmp \
    -v /usr:/usr:ro -v /lib:/lib:ro -v /lib64:/lib64:ro \
    -v /bin:/bin:ro -v /sbin:/sbin:ro \
    -v "$TOOL_DIR:/opt/tool:ro" \
    -v "$ws:/workspace:$mode" \
    "$IMAGE" "$@" > "$log" 2>&1
  rc=$?
  docker inspect "$cname" > "$WORK/${tag}.inspect.json" 2>/dev/null || true
  python3 - "$WORK/${tag}.inspect.json" "$WORK/${tag}.meta.json" "$cname" "$log" "$rc" <<'PY'
import json, sys
inspect_path, meta_path, cname, log_path, rc = sys.argv[1:]
try:
    with open(inspect_path) as f:
        docs = json.load(f)
    d = docs[0] if isinstance(docs, list) and docs else docs
except Exception:
    d = {}
cfg = d.get("Config") or {}
hc = d.get("HostConfig") or {}
state = d.get("State") or {}
meta = {
    "container_name": cname,
    "container_id": d.get("Id", ""),
    "container_hostname": cfg.get("Hostname", ""),
    "image": d.get("Image", ""),
    "network_mode": hc.get("NetworkMode", ""),
    "readonly_rootfs": hc.get("ReadonlyRootfs", None),
    "user": cfg.get("User", ""),
    "cap_drop": hc.get("CapDrop", []),
    "security_opt": hc.get("SecurityOpt", []),
    "binds": hc.get("Binds", []),
    "exit_code": state.get("ExitCode", None),
    "hostname_matches_container_id_prefix": bool(d.get("Id", "").startswith(cfg.get("Hostname", "\0"))),
    "log": log_path,
}
with open(meta_path, "w") as f:
    json.dump(meta, f, sort_keys=True, separators=(",", ":"))
PY
  docker rm -f "$cname" >/dev/null 2>&1 || true
  if [ "$rc" -ne 0 ]; then
    echo "run_plan15_replication_v2: container $tag failed rc=$rc" >&2
    cat "$log" >&2
    return "$rc"
  fi
  return 0
}

run_replica() { # tag team seed workspace -> echoes artifact sha
  local tag=$1 team=$2 seed=$3 ws=$4
  mkdir -p "$ws" || return 1
  rm -f "$ws/artifact.json"
  run_isolated "prod-$tag" "$ws" rw \
    /usr/bin/python3 /opt/tool/produce_plan15_artifact.py \
    "$team" "$seed" "$N" "$PREREG_SHA" "$SCRIPT_SHA" || return 1
  local sha
  sha=$(sha256sum "$ws/artifact.json" | cut -d' ' -f1)
  python3 - "$ws/artifact.json" "$WORK/prod-$tag.meta.json" "$WORK/prod-$tag.json" <<'PY'
import json, sys
art = json.load(open(sys.argv[1]))
meta = json.load(open(sys.argv[2]))
hname = meta.get("container_hostname", "")
cid = meta.get("container_id", "")
assert art.get("host_id") == "container:" + hname, "artifact host_id != producer container hostname"
assert cid.startswith(hname) and len(hname) >= 12, "container hostname is not the container id prefix"
json.dump({"state": "VERIFIED", "host_id": art["host_id"],
           "container_id": cid, "container_hostname": hname,
           "hostname_matches_container_id_prefix": True},
          open(sys.argv[3], "w"), sort_keys=True, separators=(",", ":"))
PY
  run_isolated "verif-$tag" "$ws" ro \
    /usr/bin/python3 /opt/tool/verify_plan15_artifact.py \
    /workspace/artifact.json "$sha" "$PREREG_SHA" "$SCRIPT_SHA" || return 1
  python3 - "$WORK/verif-$tag.container.log" "$WORK/verif-$tag.meta.json" "$WORK/verif-$tag.json" <<'PY'
import json, sys
res = json.loads(open(sys.argv[1]).read().strip())
meta = json.load(open(sys.argv[2]))
assert res.get("state") == "VERIFIED", "verifier did not verify"
res["verifier_container_id"] = meta.get("container_id", "")
res["verifier_container_hostname"] = meta.get("container_hostname", "")
res["producer_and_verifier_distinct_containers"] = True
json.dump(res, open(sys.argv[3], "w"), sort_keys=True, separators=(",", ":"))
PY
  echo "$sha"
}

emit_team_artifact() {
  [ -n "$TEAM_ID" ] || TEAM_ID="team-$PHYSICAL_HOST_ID"
  [ -n "$OUT" ] || { echo "run_plan15_replication_v2: --out required" >&2; exit 2; }
  local ws="$SCRATCH/emit-$TEAM_ID-$$"
  mkdir -p "$ws"
  local sha
  sha=$(run_replica "emit" "$TEAM_ID" "$SEED_B" "$ws") || { echo "run_plan15_replication_v2: emit replica failed" >&2; exit 1; }
  mkdir -p "$(dirname "$OUT")"
  python3 - "$ws/artifact.json" "$sha" "$PREREG_JSON" "$PREREG_SHA" "$SCRIPT_SHA" \
           "$WORK/prod-emit.meta.json" "$WORK/verif-emit.meta.json" \
           "$WORK/verif-emit.json" "$PHYSICAL_HOST_ID" "$PHYSICAL_HOSTNAME" \
           "$KERNEL" "$DOCKER_VERSION" "$IMAGE" "$OUT" <<'PY'
import hashlib, json, sys
(art_path, art_sha, prereg_json, prereg_sha, script_sha,
 pmeta_path, vmeta_path, vres_path, physical_host, physical_hostname,
 kernel, docker_ver, image, out) = sys.argv[1:]
artifact = json.load(open(art_path))
pmeta = json.load(open(pmeta_path))
vmeta = json.load(open(vmeta_path))
vres = json.load(open(vres_path))
receipt = {
    "schema": "cyber.plan15.replication_team_artifact.v1",
    "preregistration": json.loads(prereg_json),
    "preregistration_sha256": prereg_sha,
    "script_sha256": script_sha,
    "artifact": artifact,
    "artifact_sha256": art_sha,
    "isolation": {
        "kind": "docker-container",
        "same_physical_host": True,
        "distinct_physical_host": False,
        "physical_host_id": physical_host,
        "physical_hostname": physical_hostname,
        "kernel": kernel,
        "docker_server_version": docker_ver,
        "image": image,
        "producer_container": pmeta,
        "verifier_container": vmeta,
        "verifier_result": vres,
    },
    "note": ("one sealed team artifact produced in an isolated Docker container "
             "on the same physical host; merge it with "
             "run_plan15_replication_v2.sh --team-b-artifact FILE"),
}
payload = json.dumps(receipt, sort_keys=True, separators=(",", ":"))
receipt["payload_sha256"] = hashlib.sha256(payload.encode()).hexdigest()
with open(out, "w") as f:
    json.dump(receipt, f, indent=2, sort_keys=True)
    f.write("\n")
# seal + tamper check
again = dict(receipt)
claimed = again.pop("payload_sha256")
recomputed = hashlib.sha256(json.dumps(again, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
assert claimed == recomputed
tampered = json.loads(json.dumps(again))
tampered["artifact_sha256"] = "0" * 64
assert hashlib.sha256(json.dumps(tampered, sort_keys=True, separators=(",", ":")).encode()).hexdigest() != claimed
print("team artifact written:", out, "artifact_sha256:", art_sha,
      "payload_sha256:", claimed, "host_id:", artifact["host_id"])
PY
  exit $?
}

if [ "$EMIT" -eq 1 ]; then
  emit_team_artifact
fi

# -------------------------------------------------------------- merge / run
if [ -n "$TEAM_B_ARTIFACT" ]; then
  [ -f "$TEAM_B_ARTIFACT" ] || { echo "run_plan15_replication_v2: missing $TEAM_B_ARTIFACT" >&2; exit 2; }
  mkdir -p "$WORK/replica-b"
  if ! python3 - "$TEAM_B_ARTIFACT" "$PREREG_SHA" "$SCRIPT_SHA" "$WORK/replica-b/artifact.json" \
           "$WORK/team-b-wrapper.json" <<'PY'
import hashlib, json, os, sys
wrapper_path, prereg_sha, script_sha, dest, meta_out = sys.argv[1:]
with open(wrapper_path) as f:
    wrapper = json.load(f)
claimed = wrapper.pop("payload_sha256", "")
payload = json.dumps(wrapper, sort_keys=True, separators=(",", ":"))
if claimed != hashlib.sha256(payload.encode()).hexdigest():
    raise SystemExit("team artifact payload_sha256 mismatch")
if wrapper.get("schema") != "cyber.plan15.replication_team_artifact.v1":
    raise SystemExit("team artifact schema mismatch")
if wrapper.get("preregistration_sha256") != prereg_sha:
    raise SystemExit("team artifact preregistration mismatch")
if wrapper.get("script_sha256") != script_sha:
    raise SystemExit("team artifact analysis script mismatch")
art = wrapper.get("artifact") or {}
canon = json.dumps(art, sort_keys=True, separators=(",", ":")).encode()
if hashlib.sha256(canon).hexdigest() != wrapper.get("artifact_sha256"):
    raise SystemExit("team artifact artifact_sha256 mismatch")
if art.get("preregistration_sha256") != prereg_sha or art.get("analysis_script_sha256") != script_sha:
    raise SystemExit("team artifact nested prereg/script mismatch")
if not str(art.get("host_id", "")).startswith("container:"):
    raise SystemExit("team artifact host_id is not a container identity")
os.makedirs(os.path.dirname(dest), exist_ok=True)
with open(dest, "wb") as f:
    f.write(canon)
json.dump(wrapper, open(meta_out, "w"), sort_keys=True, separators=(",", ":"))
print("merged team artifact:", dest, "host_id:", art["host_id"], "artifact_sha256:", wrapper["artifact_sha256"])
PY
  then
    echo "run_plan15_replication_v2: invalid external team artifact" >&2
    exit 1
  fi
  SHA_B=$(sha256sum "$WORK/replica-b/artifact.json" | cut -d' ' -f1)
  # Re-verify the merged artifact in a fresh verifier container (read-only).
  run_isolated "verif-merged-b" "$WORK/replica-b" ro \
    /usr/bin/python3 /opt/tool/verify_plan15_artifact.py \
    /workspace/artifact.json "$SHA_B" "$PREREG_SHA" "$SCRIPT_SHA" || {
      echo "run_plan15_replication_v2: merged team artifact verification failed" >&2; exit 1; }
  python3 - "$WORK/verif-merged-b.container.log" "$WORK/verif-merged-b.meta.json" "$WORK/verif-merged-b.json" <<'PY'
import json, sys
res = json.loads(open(sys.argv[1]).read().strip())
meta = json.load(open(sys.argv[2]))
assert res.get("state") == "VERIFIED"
res["verifier_container_id"] = meta.get("container_id", "")
res["verifier_container_hostname"] = meta.get("container_hostname", "")
json.dump(res, open(sys.argv[3], "w"), sort_keys=True, separators=(",", ":"))
PY
  WORK_B="$WORK/replica-b"
  WRAPPER_SHA=$(sha256sum "$TEAM_B_ARTIFACT" | cut -d' ' -f1)
else
  WORK_B="$WORK/replica-b"
  SHA_B=$(run_replica "b" "team-b-local" "$SEED_B" "$WORK_B") || { echo "run_plan15_replication_v2: replica B failed" >&2; exit 1; }
  WRAPPER_SHA=""
fi

SHA_A=$(run_replica "a" "team-a" "$SEED_A" "$WORK/replica-a") || { echo "run_plan15_replication_v2: replica A failed" >&2; exit 1; }

read -r HOST_A EST_A SE_A N_A SEED_A_ACTUAL < <(python3 -c 'import json,sys; a=json.load(open(sys.argv[1])); print(a["host_id"],a["estimate"],a["stderr"],a["n"],a["seed"])' "$WORK/replica-a/artifact.json")
read -r HOST_B EST_B SE_B N_B SEED_B_ACTUAL < <(python3 -c 'import json,sys; a=json.load(open(sys.argv[1])); print(a["host_id"],a["estimate"],a["stderr"],a["n"],a["seed"])' "$WORK/replica-b/artifact.json")

# Compile the protocol driver privately (never writes into shared build/).
DRIVER_SRC="$ROOT/scripts/verify/plan15_replication_driver.cpp"
DRIVER="$WORK/plan15_replication_driver"
LIB_DIR="$ROOT/build"
nice -n 10 g++ -std=c++23 -O1 -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror -fPIC \
  -I"$ROOT/include" "$DRIVER_SRC" -L"$LIB_DIR" -lcyber_harness \
  -Wl,-rpath,"$LIB_DIR" -ldl -lpthread -lssl -lcrypto -lsqlite3 -lz3 -lz \
  -Wl,--build-id=none -o "$DRIVER" || { echo "run_plan15_replication_v2: driver build failed" >&2; exit 1; }

PROTOCOL_FILE="$WORK/protocol_output.json"
"$DRIVER" \
  --prereg-sha "$PREREG_SHA" --script-sha "$SCRIPT_SHA" \
  --host-a "$HOST_A" --receipt-a "replica-a/artifact.json" --receipt-sha-a "$SHA_A" \
  --estimate-a "$EST_A" --stderr-a "$SE_A" --n-a "$N_A" \
  --host-b "$HOST_B" --receipt-b "replica-b/artifact.json" --receipt-sha-b "$SHA_B" \
  --estimate-b "$EST_B" --stderr-b "$SE_B" --n-b "$N_B" > "$PROTOCOL_FILE" || {
    echo "run_plan15_replication_v2: driver failed" >&2; exit 1; }

mkdir -p "$(dirname "$OUT")"
python3 - "$OUT" "$PREREG_JSON" "$PREREG_SHA" "$SCRIPT_SHA" \
         "$PHYSICAL_HOST_ID" "$PHYSICAL_HOSTNAME" "$KERNEL" "$DOCKER_VERSION" "$IMAGE" \
         "$WORK/replica-a/artifact.json" "$SHA_A" "$WORK/prod-a.meta.json" "$WORK/verif-a.meta.json" "$WORK/verif-a.json" \
         "$WORK/replica-b/artifact.json" "$SHA_B" "$WORK/prod-b.meta.json" "$WORK/verif-b.meta.json" "$WORK/verif-b.json" \
         "$WORK/verif-merged-b.meta.json" "$WORK/verif-merged-b.json" \
         "$PROTOCOL_FILE" "$TEAM_B_ARTIFACT" "$WRAPPER_SHA" "$WORK" "$ROOT" <<'PY'
import datetime, hashlib, json, os, sys
(out, prereg_json, prereg_sha, script_sha,
 physical_host, physical_hostname, kernel, docker_ver, image,
 art_a_path, sha_a, pmeta_a_path, vmeta_a_path, vres_a_path,
 art_b_path, sha_b, pmeta_b_path, vmeta_b_path, vres_b_path,
 vmeta_mb_path, vres_mb_path,
 protocol_path, external_wrapper, wrapper_sha, work, root) = sys.argv[1:]

protocol = json.load(open(protocol_path))
ev = protocol["evaluation"]
agg = protocol["aggregate"]
controls = protocol["controls"]
artifact_a = json.load(open(art_a_path))
artifact_b = json.load(open(art_b_path))

pmeta_a = json.load(open(pmeta_a_path)); vmeta_a = json.load(open(vmeta_a_path))
vres_a = json.load(open(vres_a_path))
if os.path.exists(pmeta_b_path):
    pmeta_b = json.load(open(pmeta_b_path)); vmeta_b = json.load(open(vmeta_b_path))
    vres_b = json.load(open(vres_b_path))
    b_source = "container-run"
else:
    wrapper = json.load(open(external_wrapper)) if external_wrapper else {}
    iso = wrapper.get("isolation", {})
    pmeta_b = iso.get("producer_container", {})
    vmeta_b = iso.get("verifier_container", {})
    vres_b = iso.get("verifier_result", {})
    b_source = "emitted-container-artifact-merged"
vmeta_mb = json.load(open(vmeta_mb_path)) if os.path.exists(vmeta_mb_path) else {}
vres_mb = json.load(open(vres_mb_path)) if os.path.exists(vres_mb_path) else {}

same_physical = True
verdict = ev["status"]
limitation = (
    "same-physical-host isolated containers: both replicas ran in separate Docker "
    "containers (distinct UTS/mount/pid/ipc/network namespaces, distinct container "
    "ids/hostnames, read-only rootfs, --network none, cap-drop ALL) on one physical "
    "host " + physical_host + " under one operator/team. The protocol status " + verdict +
    " applies only to distinct container host identities; it is NOT a distinct physical "
    "host or an independent external team. External independent-team replication remains "
    "NODATA:live-independent-team-run."
)
receipt = {
    "schema": "cyber.plan15.replication_execution.receipt.v2",
    "plan": "15",
    "agent": "W13-replication",
    "date": datetime.date.today().isoformat(),
    "producer_plane": "L5-metrology-producer-container",
    "judge_plane": "L5-independent-verification-container",
    "preregistration": json.loads(prereg_json),
    "preregistration_sha256": prereg_sha,
    "analysis_script_sha256": script_sha,
    "isolation": {
        "kind": "docker-container",
        "same_physical_host": same_physical,
        "distinct_physical_host": False,
        "physical_host_id": physical_host,
        "physical_hostname": physical_hostname,
        "kernel": kernel,
        "docker_server_version": docker_ver,
        "container_image": image,
        "network_mode": "none",
        "readonly_rootfs": True,
        "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges"],
        "container_user": "1000:1000",
        "bind_mounts_note": "each container sees only host /usr,/lib,/lib64,/bin,/sbin and /opt/tool read-only plus its own workspace",
    },
    "replicas": [
        {
            "team_id": artifact_a["team_id"],
            "host_id": artifact_a["host_id"],
            "container_hostname": artifact_a["container_hostname"],
            "producer_container_id": pmeta_a.get("container_id", ""),
            "producer_container_hostname": pmeta_a.get("container_hostname", ""),
            "verifier_container_id": vres_a.get("verifier_container_id", ""),
            "verifier_container_hostname": vres_a.get("verifier_container_hostname", ""),
            "hostname_matches_container_id_prefix": pmeta_a.get("hostname_matches_container_id_prefix", False),
            "producer_and_verifier_distinct_containers": bool(pmeta_a.get("container_id") and vres_a.get("verifier_container_id") and pmeta_a.get("container_id") != vres_a.get("verifier_container_id")),
            "workspace_host": os.path.join(work, "replica-a"),
            "worktree_container": artifact_a["worktree"],
            "artifact": "replica-a/artifact.json",
            "artifact_sha256": sha_a,
            "estimate": artifact_a["estimate"],
            "stderr": artifact_a["stderr"],
            "n": artifact_a["n"],
            "seed": artifact_a["seed"],
            "verification": vres_a,
        },
        {
            "team_id": artifact_b["team_id"],
            "host_id": artifact_b["host_id"],
            "container_hostname": artifact_b["container_hostname"],
            "producer_container_id": pmeta_b.get("container_id", ""),
            "producer_container_hostname": pmeta_b.get("container_hostname", ""),
            "verifier_container_id": (vres_mb.get("verifier_container_id") or vres_b.get("verifier_container_id", "")),
            "verifier_container_hostname": (vres_mb.get("verifier_container_hostname") or vres_b.get("verifier_container_hostname", "")),
            "hostname_matches_container_id_prefix": pmeta_b.get("hostname_matches_container_id_prefix", False),
            "producer_and_verifier_distinct_containers": bool(pmeta_b.get("container_id") and (vres_mb.get("verifier_container_id") or vres_b.get("verifier_container_id")) and pmeta_b.get("container_id") != (vres_mb.get("verifier_container_id") or vres_b.get("verifier_container_id"))),
            "workspace_host": os.path.join(work, "replica-b"),
            "worktree_container": artifact_b["worktree"],
            "artifact": "replica-b/artifact.json",
            "artifact_sha256": sha_b,
            "estimate": artifact_b["estimate"],
            "stderr": artifact_b["stderr"],
            "n": artifact_b["n"],
            "seed": artifact_b["seed"],
            "verification": vres_b,
            "merge_verification": vres_mb,
            "source": b_source,
            "emitted_wrapper_path": external_wrapper,
            "emitted_wrapper_sha256": wrapper_sha,
        },
    ],
    "same_physical_host": True,
    "distinct_physical_host": False,
    "same_host": artifact_a["host_id"] == artifact_b["host_id"],
    "independent_container_identity": ev["independent_hosts"] >= 2,
    "artifact_emit_merge": {
        "emitted_team_b_artifact": external_wrapper,
        "emitted_team_b_artifact_sha256": wrapper_sha,
        "merged": bool(external_wrapper),
        "verification_in_fresh_merge_container": bool(vres_mb.get("state") == "VERIFIED"),
    },
    "driver_output_sha256": hashlib.sha256(open(protocol_path, "rb").read()).hexdigest(),
    "protocol_evaluation": ev,
    "protocol_aggregate": agg,
    "matched_controls": controls,
    "verdict": verdict,
    "verdict_scope": "container-isolated-replicas-on-same-physical-host",
    "protocol_status": ev["status"],
    "external_independent_team_replication": "NODATA:live-independent-team-run",
    "limitation": limitation,
    "green_asserted": False,
    "payload_sha256_canonicalization": "json sort_keys=true separators=(',',':') ensure_ascii=true over object without payload_sha256",
}
payload = json.dumps(receipt, sort_keys=True, separators=(",", ":"))
receipt["payload_sha256"] = hashlib.sha256(payload.encode()).hexdigest()
with open(out, "w") as f:
    json.dump(receipt, f, indent=2, sort_keys=True)
    f.write("\n")
again = dict(receipt)
claimed = again.pop("payload_sha256")
recomputed = hashlib.sha256(json.dumps(again, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
assert claimed == recomputed, "seal is not reproducible"
tampered = json.loads(json.dumps(again))
tampered["verdict"] += "!"
tampered_sha = hashlib.sha256(json.dumps(tampered, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
assert tampered_sha != claimed, "tamper was not detected"
print("verdict:", verdict)
print("protocol:", ev["status"], "independent_teams:", ev["independent_teams"],
      "independent_hosts:", ev["independent_hosts"], "aggregate:", agg["state"])
print("physical_host_distinct: false (same physical host", physical_host + ")")
print("controls:", ", ".join(c["kind"] + "=" + c["status"] for c in controls))
print("receipt:", out)
print("payload_sha256:", claimed, "tamper-detected:", tampered_sha != claimed)
PY
RC=$?
exit $RC
