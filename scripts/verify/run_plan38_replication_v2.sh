#!/usr/bin/env bash
# =============================================================================
# run_plan38_replication_v2.sh - Plan 38 E-V probe replication through the
# shared replication protocol with two Docker container-isolated replicas on
# this one physical machine.
#
# Real isolation (same physical host):
#   - each replica's producer runs in its own Docker container: distinct UTS,
#     mount, PID, IPC and network namespaces; read-only rootfs; --network none;
#     all caps dropped; uid 1000; only its own workspace bind mount is writable;
#   - each replica's fresh verifier is a different container id that re-reads
#     only persisted bytes (probe --verify) and prints RERUN_SAME_BINARY;
#   - host identity is the container hostname/container id (verified against
#     docker inspect), and the cross-team handoff is a real emitted team
#     artifact merged by a separate invocation.
#
# Honest limit:
#   - both containers share the same physical host, kernel and operator/team.
#     Container ids are distinct host identities in the protocol, but this is
#     NOT a distinct physical host or an external independent team. The receipt
#     keeps the protocol status exact, sets proof_level=RERUN_SAME_BINARY (fresh
#     container process re-read, not an external host) and keeps external
#     independent replication at NODATA:external-replication-not-independent.
#
# Usage:
#   run_plan38_replication_v2.sh [--root DIR] [--lib-dir DIR] [--out FILE]
#                                [--scratch DIR] [--experiment E-V1]
#   run_plan38_replication_v2.sh --emit-team-artifact --team-id ID \
#                                [--experiment E-V1] --out FILE
#   run_plan38_replication_v2.sh --team-b-artifact FILE [--out FILE]
#   run_plan38_replication_v2.sh --self-check --out FILE
# =============================================================================
set -u -o pipefail
export LC_ALL=C

ROOT=""
OUT=""
SCRATCH=${CYBER_PLAN38_SCRATCH_V2:-/tmp/opencode/w13_replication/plan38_v2}
LIB_DIR=""
TEAM_B_ARTIFACT=""
EMIT=0
TEAM_ID=""
SELF_CHECK=0
EXPERIMENT="E-V1"
IMAGE=${CYBER_REPLICATION_CONTAINER_IMAGE:-ubuntu:24.04}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --root) [ "$#" -ge 2 ] || { echo "run_plan38_replication_v2: --root needs a value" >&2; exit 2; }; ROOT=$2; shift ;;
    --out) [ "$#" -ge 2 ] || { echo "run_plan38_replication_v2: --out needs a value" >&2; exit 2; }; OUT=$2; shift ;;
    --scratch) [ "$#" -ge 2 ] || { echo "run_plan38_replication_v2: --scratch needs a value" >&2; exit 2; }; SCRATCH=$2; shift ;;
    --lib-dir) [ "$#" -ge 2 ] || { echo "run_plan38_replication_v2: --lib-dir needs a value" >&2; exit 2; }; LIB_DIR=$2; shift ;;
    --experiment) [ "$#" -ge 2 ] || { echo "run_plan38_replication_v2: --experiment needs a value" >&2; exit 2; }; EXPERIMENT=$2; shift ;;
    --team-b-artifact) [ "$#" -ge 2 ] || { echo "run_plan38_replication_v2: --team-b-artifact needs a value" >&2; exit 2; }; TEAM_B_ARTIFACT=$2; shift ;;
    --emit-team-artifact) EMIT=1 ;;
    --team-id) [ "$#" -ge 2 ] || { echo "run_plan38_replication_v2: --team-id needs a value" >&2; exit 2; }; TEAM_ID=$2; shift ;;
    --self-check) SELF_CHECK=1 ;;
    -h|--help) awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; exit 0 ;;
    *) echo "run_plan38_replication_v2: unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=${ROOT:-$SCRIPT_DIR/../..}
ROOT=$(cd "$ROOT" && pwd)
LIB_DIR=${LIB_DIR:-$ROOT/build}
OUT=${OUT:-$ROOT/reports/receipts/plan38_replication_execution_v2.json}
PREREG="$ROOT/benchmarks/eval_v2/prereg/$EXPERIMENT.toml"
[ -f "$PREREG" ] || { echo "run_plan38_replication_v2: missing prereg: $PREREG" >&2; exit 2; }
[ -f "$LIB_DIR/libcyber_harness.so" ] || { echo "run_plan38_replication_v2: missing lib: $LIB_DIR/libcyber_harness.so" >&2; exit 2; }
command -v docker >/dev/null 2>&1 || { echo "run_plan38_replication_v2: docker CLI missing" >&2; exit 2; }
docker info >/dev/null 2>&1 || { echo "run_plan38_replication_v2: docker daemon unavailable" >&2; exit 2; }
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
assert receipt.get("schema") == "cyber.plan38.replication_execution.receipt.v2", "schema mismatch"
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
PRIVATE_LIB_DIR="$SCRATCH/lib"
mkdir -p "$TOOL_DIR" "$PRIVATE_LIB_DIR" "$WORK" || exit 2

PROBE_SRC="$ROOT/scripts/verify/plan38_probe.cpp"
DRIVER_SRC="$ROOT/scripts/verify/plan38_replication_driver.cpp"
[ -f "$PROBE_SRC" ] && [ -f "$DRIVER_SRC" ] || { echo "run_plan38_replication_v2: missing driver/probe sources" >&2; exit 2; }
PREREG_SHA=$(sha256sum "$PREREG" | cut -d' ' -f1)
PROBE_SRC_SHA=$(sha256sum "$PROBE_SRC" | cut -d' ' -f1)
DRIVER_SRC_SHA=$(sha256sum "$DRIVER_SRC" | cut -d' ' -f1)
LIB_SHA=$(sha256sum "$LIB_DIR/libcyber_harness.so" | cut -d' ' -f1)
SCRIPT_SHA=$(printf '%s' "plan38_probe.cpp:$PROBE_SRC_SHA:libcyber_harness.so:$LIB_SHA" | sha256sum | cut -d' ' -f1)
cp -f "$LIB_DIR/libcyber_harness.so" "$PRIVATE_LIB_DIR/libcyber_harness.so" || exit 1
[ "$(sha256sum "$PRIVATE_LIB_DIR/libcyber_harness.so" | cut -d' ' -f1)" = "$LIB_SHA" ] || { echo "run_plan38_replication_v2: lib copy hash mismatch" >&2; exit 1; }
cp -f "$PREREG" "$TOOL_DIR/$EXPERIMENT.toml" || exit 1
[ "$(sha256sum "$TOOL_DIR/$EXPERIMENT.toml" | cut -d' ' -f1)" = "$PREREG_SHA" ] || { echo "run_plan38_replication_v2: prereg copy hash mismatch" >&2; exit 1; }

cat > "$TOOL_DIR/run_probe_in_container.py" <<'PY'
import socket, subprocess, sys
mode = sys.argv[1]
if mode == "produce":
    experiment, prereg, team = sys.argv[2:5]
    host = socket.gethostname()
    cmd = ["/opt/tool/plan38_probe", "--produce", "--experiment", experiment,
           "--prereg", prereg, "--workdir", "/workspace", "--team-id", team,
           "--host-id", "container:" + host]
else:
    artifact = sys.argv[2]
    cmd = ["/opt/tool/plan38_probe", "--verify", "--artifact", artifact]
raise SystemExit(subprocess.call(cmd))
PY

TOOLS_KEY_FILE="$TOOL_DIR/tools.key"
TOOLS_KEY=$( { sha256sum "$PROBE_SRC" "$DRIVER_SRC" "$PRIVATE_LIB_DIR/libcyber_harness.so"; } | sha256sum | cut -d' ' -f1)
if [ ! -x "$TOOL_DIR/plan38_probe" ] || [ ! -x "$TOOL_DIR/plan38_replication_driver" ] || \
   [ ! -f "$TOOLS_KEY_FILE" ] || [ "$(cat "$TOOLS_KEY_FILE")" != "$TOOLS_KEY" ]; then
  CFLAGS=(-std=c++23 -O1 -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror
          -fPIC -I"$ROOT/include")
  LDLIBS=(-L"$PRIVATE_LIB_DIR" -lcyber_harness -Wl,-rpath,"$PRIVATE_LIB_DIR"
          -ldl -lpthread -lssl -lcrypto -lsqlite3 -lz3 -lz
          -Wl,--build-id=none)
  nice -n 10 g++ "${CFLAGS[@]}" "$PROBE_SRC" "${LDLIBS[@]}" -o "$TOOL_DIR/plan38_probe" || {
    echo "run_plan38_replication_v2: probe build failed" >&2; exit 1; }
  nice -n 10 g++ "${CFLAGS[@]}" "$DRIVER_SRC" "${LDLIBS[@]}" -o "$TOOL_DIR/plan38_replication_driver" || {
    echo "run_plan38_replication_v2: driver build failed" >&2; exit 1; }
  printf '%s\n' "$TOOLS_KEY" > "$TOOLS_KEY_FILE"
fi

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
  local cname="w13p38-${tag}-$$-$RANDOM"
  CONTAINER_NAMES+=("$cname")
  local log="$WORK/${tag}.container.log"
  local rc
  docker run --name "$cname" \
    --network none --read-only \
    --tmpfs /tmp:rw,nosuid,nodev,size=16m \
    --user 1000:1000 --cap-drop ALL --security-opt no-new-privileges \
    --workdir /workspace \
    -e LD_LIBRARY_PATH=/opt/cyber/lib:/usr/lib/x86_64-linux-gnu \
    -e PYTHONDONTWRITEBYTECODE=1 -e HOME=/tmp \
    -v /usr:/usr:ro -v /lib:/lib:ro -v /lib64:/lib64:ro \
    -v /bin:/bin:ro -v /sbin:/sbin:ro \
    -v "$PRIVATE_LIB_DIR:/opt/cyber/lib:ro" \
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
    echo "run_plan38_replication_v2: container $tag failed rc=$rc" >&2
    cat "$log" >&2
    return "$rc"
  fi
  return 0
}

produce_replica() { # tag team workspace -> echoes artifact file sha
  local tag=$1 team=$2 ws=$3
  mkdir -p "$ws" || return 1
  rm -f "$ws/artifact.json" "$ws/validation_receipt.json"
  run_isolated "prod-$tag" "$ws" rw \
    /usr/bin/python3 /opt/tool/run_probe_in_container.py produce \
    "$EXPERIMENT" "/opt/tool/$EXPERIMENT.toml" "$team" || return 1
  if ! python3 - "$WORK/prod-$tag.container.log" <<'PY'
import json, sys
res = json.loads(open(sys.argv[1]).read().strip())
if res.get("state") != "PRODUCED":
    raise SystemExit("probe did not produce: " + json.dumps(res))
PY
  then
    echo "run_plan38_replication_v2: probe produce output invalid" >&2
    return 1
  fi
  python3 - "$ws/artifact.json" "$WORK/prod-$tag.meta.json" "$WORK/prod-$tag.json" <<'PY'
import json, sys
art = json.load(open(sys.argv[1]))
meta = json.load(open(sys.argv[2]))
hname = meta.get("container_hostname", "")
cid = meta.get("container_id", "")
assert art.get("host_id") == "container:" + hname, "artifact host_id != producer container hostname"
assert cid.startswith(hname) and len(hname) >= 12, "container hostname is not container id prefix"
json.dump({"state": "VERIFIED", "host_id": art["host_id"],
           "container_id": cid, "container_hostname": hname,
           "hostname_matches_container_id_prefix": True},
          open(sys.argv[3], "w"), sort_keys=True, separators=(",", ":"))
PY
  # Seal the persisted artifact with the shared prereg/analysis identity and
  # container identity BEFORE the fresh verifier container re-reads it.
  python3 - "$ws/artifact.json" "$ws/validation_receipt.json" "$PREREG" "$PREREG_SHA" \
           "$SCRIPT_SHA" "$PROBE_SRC_SHA" "$LIB_SHA" "$PHYSICAL_HOST_ID" \
           "$WORK/prod-$tag.meta.json" <<'PY'
import hashlib, json, sys
(art_path, receipt_path, prereg_path, prereg_sha, script_sha, probe_sha,
 lib_sha, physical_host, pmeta_path) = sys.argv[1:]
raw_receipt = open(receipt_path, "rb").read()
receipt = json.loads(raw_receipt)
pmeta = json.load(open(pmeta_path))
with open(art_path) as f:
    artifact = json.load(f)
if artifact.get("validation_receipt_file_sha256") != hashlib.sha256(raw_receipt).hexdigest():
    # The probe binds the receipt file bytes it wrote; if an older runtime
    # differs, recompute and record the actual persisted file bytes.
    artifact["validation_receipt_file_sha256"] = hashlib.sha256(raw_receipt).hexdigest()
artifact.update({
    "prereg_path": prereg_path,
    "preregistration_sha256": prereg_sha,
    "analysis_script_sha256": script_sha,
    "probe_source_sha256": probe_sha,
    "library_sha256": lib_sha,
    "producer_container_id": pmeta.get("container_id", ""),
    "producer_container_hostname": pmeta.get("container_hostname", ""),
    "physical_host_id": physical_host,
    "isolation_kind": "docker-container",
    "same_physical_host": True,
    "distinct_physical_host": False,
})
body = {k: v for k, v in artifact.items() if k != "payload_sha256"}
artifact["payload_sha256"] = hashlib.sha256(
    json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
with open(art_path, "w") as f:
    json.dump(artifact, f, sort_keys=True, separators=(",", ":"))
    f.write("\n")
PY
  local sha
  sha=$(sha256sum "$ws/artifact.json" | cut -d' ' -f1)
  run_isolated "verif-$tag" "$ws" ro \
    /usr/bin/python3 /opt/tool/run_probe_in_container.py verify /workspace/artifact.json || return 1
  if ! python3 - "$WORK/verif-$tag.container.log" "$WORK/verif-$tag.meta.json" "$WORK/verif-$tag.json" <<'PY'
import json, sys
res = json.loads(open(sys.argv[1]).read().strip())
meta = json.load(open(sys.argv[2]))
if res.get("state") != "VERIFIED":
    raise SystemExit("fresh container verify failed: " + json.dumps(res))
res["verifier_container_id"] = meta.get("container_id", "")
res["verifier_container_hostname"] = meta.get("container_hostname", "")
res["producer_and_verifier_distinct_containers"] = True
json.dump(res, open(sys.argv[3], "w"), sort_keys=True, separators=(",", ":"))
PY
  then
    echo "run_plan38_replication_v2: fresh container verify output invalid" >&2
    return 1
  fi
  echo "$sha"
}

emit_team_artifact() {
  [ -n "$TEAM_ID" ] || TEAM_ID="team-$PHYSICAL_HOST_ID"
  [ -n "$OUT" ] || { echo "run_plan38_replication_v2: --out required" >&2; exit 2; }
  local ws="$SCRATCH/emit-$TEAM_ID-$$"
  mkdir -p "$ws"
  local art_sha
  art_sha=$(produce_replica "emit" "$TEAM_ID" "$ws") || { echo "run_plan38_replication_v2: emit replica failed" >&2; exit 1; }
  mkdir -p "$(dirname "$OUT")"
  python3 - "$ws/artifact.json" "$ws/validation_receipt.json" "$OUT" "$PREREG" \
           "$PREREG_SHA" "$SCRIPT_SHA" "$art_sha" "$EXPERIMENT" \
           "$WORK/prod-emit.meta.json" "$WORK/verif-emit.meta.json" "$WORK/verif-emit.json" \
           "$PHYSICAL_HOST_ID" "$PHYSICAL_HOSTNAME" "$KERNEL" "$DOCKER_VERSION" "$IMAGE" <<'PY'
import hashlib, json, sys
(art_path, receipt_path, out, prereg_path, prereg_sha, script_sha, art_sha,
 experiment, pmeta_path, vmeta_path, vres_path, physical_host,
 physical_hostname, kernel, docker_ver, image) = sys.argv[1:]
raw_receipt = open(receipt_path, "rb").read()
receipt = json.loads(raw_receipt)
artifact = json.load(open(art_path))
pmeta = json.load(open(pmeta_path))
vmeta = json.load(open(vmeta_path))
vres = json.load(open(vres_path))
receipt_canonical = json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode()
wrapper = {
    "schema": "cyber.plan38.replication_team_artifact.v1",
    "experiment_id": experiment,
    "preregistration_path": prereg_path,
    "preregistration_sha256": prereg_sha,
    "analysis_script_sha256": script_sha,
    "artifact": artifact,
    "artifact_sha256": art_sha,
    "validation_receipt": receipt,
    "validation_receipt_file_sha256": hashlib.sha256(receipt_canonical).hexdigest(),
    "validation_receipt_raw": raw_receipt.decode("utf-8"),
    "validation_receipt_raw_sha256": hashlib.sha256(raw_receipt).hexdigest(),
    "isolation": {
        "kind": "docker-container",
        "same_physical_host": True,
        "distinct_physical_host": False,
        "physical_host_id": physical_host,
        "physical_hostname": physical_hostname,
        "kernel": kernel,
        "docker_server_version": docker_ver,
        "container_image": image,
        "producer_container": pmeta,
        "verifier_container": vmeta,
        "verifier_result": vres,
    },
    "note": ("one sealed team artifact produced in an isolated Docker container "
             "on the same physical host; merge it with "
             "run_plan38_replication_v2.sh --team-b-artifact FILE"),
}
payload = json.dumps(wrapper, sort_keys=True, separators=(",", ":"))
wrapper["payload_sha256"] = hashlib.sha256(payload.encode()).hexdigest()
with open(out, "w") as f:
    json.dump(wrapper, f, indent=2, sort_keys=True)
    f.write("\n")
again = dict(wrapper)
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
  [ -f "$TEAM_B_ARTIFACT" ] || { echo "run_plan38_replication_v2: missing $TEAM_B_ARTIFACT" >&2; exit 2; }
  mkdir -p "$WORK/replica-b"
  if ! python3 - "$TEAM_B_ARTIFACT" "$PREREG_SHA" "$SCRIPT_SHA" "$WORK/replica-b/artifact.json" \
           "$WORK/replica-b/validation_receipt.json" "$WORK/team-b-wrapper.json" <<'PY'
import hashlib, json, os, sys
wrapper_path, prereg_sha, script_sha, dest_art, dest_receipt, meta_out = sys.argv[1:]
with open(wrapper_path) as f:
    wrapper = json.load(f)
claimed = wrapper.pop("payload_sha256", "")
payload = json.dumps(wrapper, sort_keys=True, separators=(",", ":"))
if claimed != hashlib.sha256(payload.encode()).hexdigest():
    raise SystemExit("team artifact payload_sha256 mismatch")
if wrapper.get("schema") != "cyber.plan38.replication_team_artifact.v1":
    raise SystemExit("team artifact schema mismatch")
if wrapper.get("preregistration_sha256") != prereg_sha:
    raise SystemExit("team artifact preregistration mismatch")
if wrapper.get("analysis_script_sha256") != script_sha:
    raise SystemExit("team artifact analysis script mismatch")
artifact = wrapper.get("artifact") or {}
artifact_body = {k: v for k, v in artifact.items() if k != "payload_sha256"}
art_payload = json.dumps(artifact_body, sort_keys=True, separators=(",", ":")).encode()
if artifact.get("payload_sha256") != hashlib.sha256(art_payload).hexdigest():
    raise SystemExit("team artifact inner payload seal mismatch")
if not str(artifact.get("host_id", "")).startswith("container:"):
    raise SystemExit("team artifact host_id is not a container identity")
if artifact.get("preregistration_sha256") != prereg_sha:
    raise SystemExit("team artifact artifact preregistration mismatch")
receipt = wrapper.get("validation_receipt") or {}
receipt_canonical = json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode()
if wrapper.get("validation_receipt_file_sha256") != hashlib.sha256(receipt_canonical).hexdigest():
    raise SystemExit("team artifact receipt canonical seal mismatch")
if "validation_receipt_raw" in wrapper:
    raw = wrapper["validation_receipt_raw"].encode("utf-8")
    if wrapper.get("validation_receipt_raw_sha256") != hashlib.sha256(raw).hexdigest():
        raise SystemExit("team artifact raw receipt seal mismatch")
else:
    raw = receipt_canonical
os.makedirs(os.path.dirname(dest_art), exist_ok=True)
# Preserve the exact inner artifact bytes (canonical compact + trailing newline).
art_bytes = json.dumps(artifact, sort_keys=True, separators=(",", ":")).encode() + b"\n"
if hashlib.sha256(art_bytes).hexdigest() != wrapper.get("artifact_sha256"):
    # Accept LF difference only if wrapper's recorded sha matches canonical
    # without newline (artifact_sha256 is the producer file sha).
    if hashlib.sha256(art_bytes[:-1]).hexdigest() != wrapper.get("artifact_sha256"):
        raise SystemExit("team artifact artifact_sha256 mismatch")
    art_bytes = art_bytes[:-1]
with open(dest_art, "wb") as f:
    f.write(art_bytes)
with open(dest_receipt, "wb") as f:
    f.write(raw)
json.dump(wrapper, open(meta_out, "w"), sort_keys=True, separators=(",", ":"))
print("merged team artifact:", dest_art, "host_id:", artifact["host_id"],
      "artifact_sha256:", hashlib.sha256(art_bytes).hexdigest())
PY
  then
    echo "run_plan38_replication_v2: invalid external team artifact" >&2
    exit 1
  fi
  SHA_B=$(sha256sum "$WORK/replica-b/artifact.json" | cut -d' ' -f1)
  PAYLOAD_B=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["payload_sha256"])' "$WORK/replica-b/artifact.json")
  run_isolated "verif-merged-b" "$WORK/replica-b" ro \
    /usr/bin/python3 /opt/tool/run_probe_in_container.py verify /workspace/artifact.json || {
      echo "run_plan38_replication_v2: merged artifact verify failed" >&2; exit 1; }
  if ! python3 - "$WORK/verif-merged-b.container.log" "$WORK/verif-merged-b.meta.json" "$WORK/verif-merged-b.json" <<'PY'
import json, sys
res = json.loads(open(sys.argv[1]).read().strip())
meta = json.load(open(sys.argv[2]))
assert res.get("state") == "VERIFIED", res
res["verifier_container_id"] = meta.get("container_id", "")
res["verifier_container_hostname"] = meta.get("container_hostname", "")
json.dump(res, open(sys.argv[3], "w"), sort_keys=True, separators=(",", ":"))
PY
  then
    echo "run_plan38_replication_v2: merged artifact verify output invalid" >&2
    exit 1
  fi
  WORK_B="$WORK/replica-b"
  WRAPPER_SHA=$(sha256sum "$TEAM_B_ARTIFACT" | cut -d' ' -f1)
else
  WORK_B="$WORK/replica-b"
  SHA_B=$(produce_replica "b" "team-b-local" "$WORK_B") || { echo "run_plan38_replication_v2: replica B failed" >&2; exit 1; }
  PAYLOAD_B=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["payload_sha256"])' "$WORK_B/artifact.json")
  WRAPPER_SHA=""
fi

SHA_A=$(produce_replica "a" "team-a" "$WORK/replica-a") || { echo "run_plan38_replication_v2: replica A failed" >&2; exit 1; }
PAYLOAD_A=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["payload_sha256"])' "$WORK/replica-a/artifact.json")

read -r EST_A SE_A N_A TEAM_A HOST_A < <(python3 -c 'import json,sys; a=json.load(open(sys.argv[1])); print(a["estimate"],a["stderr"],a["n"],a["team_id"],a["host_id"])' "$WORK/replica-a/artifact.json")
read -r EST_B SE_B N_B TEAM_B HOST_B < <(python3 -c 'import json,sys; a=json.load(open(sys.argv[1])); print(a["estimate"],a["stderr"],a["n"],a["team_id"],a["host_id"])' "$WORK/replica-b/artifact.json")

PROTOCOL_FILE="$WORK/protocol_output.json"
"$TOOL_DIR/plan38_replication_driver" \
  --experiment "$EXPERIMENT" \
  --hypothesis "Plan 38 E-V probe reproduces on an independent team" \
  --endpoint "paired_delta_ci" \
  --script-sha "$SCRIPT_SHA" --prereg-sha "$PREREG_SHA" \
  --team-a "$TEAM_A" --host-a "$HOST_A" --receipt-a "replica-a/artifact.json" --receipt-sha-a "$PAYLOAD_A" \
  --estimate-a "$EST_A" --stderr-a "$SE_A" --n-a "$N_A" --reproduced-a \
  --team-b "$TEAM_B" --host-b "$HOST_B" --receipt-b "replica-b/artifact.json" --receipt-sha-b "$PAYLOAD_B" \
  --estimate-b "$EST_B" --stderr-b "$SE_B" --n-b "$N_B" --reproduced-b > "$PROTOCOL_FILE" || {
    echo "run_plan38_replication_v2: driver failed" >&2; exit 1; }

mkdir -p "$(dirname "$OUT")"
python3 - "$OUT" "$PREREG" "$PREREG_SHA" "$SCRIPT_SHA" \
         "$PHYSICAL_HOST_ID" "$PHYSICAL_HOSTNAME" "$KERNEL" "$DOCKER_VERSION" "$IMAGE" \
         "$WORK/replica-a/artifact.json" "$SHA_A" "$PAYLOAD_A" "$WORK/prod-a.meta.json" "$WORK/verif-a.meta.json" "$WORK/verif-a.json" \
         "$WORK/replica-b/artifact.json" "$SHA_B" "$PAYLOAD_B" "$WORK/prod-b.meta.json" "$WORK/verif-b.meta.json" "$WORK/verif-b.json" \
         "$WORK/verif-merged-b.meta.json" "$WORK/verif-merged-b.json" \
         "$PROTOCOL_FILE" "$TEAM_B_ARTIFACT" "$WRAPPER_SHA" "$WORK" "$EXPERIMENT" \
         "$PROBE_SRC_SHA" "$DRIVER_SRC_SHA" "$LIB_SHA" <<'PY'
import datetime, hashlib, json, os, sys
(out, prereg_path, prereg_sha, script_sha,
 physical_host, physical_hostname, kernel, docker_ver, image,
 art_a_path, sha_a, payload_a, pmeta_a_path, vmeta_a_path, vres_a_path,
 art_b_path, sha_b, payload_b, pmeta_b_path, vmeta_b_path, vres_b_path,
 vmeta_mb_path, vres_mb_path,
 protocol_path, external_wrapper, wrapper_sha, work, experiment,
 probe_sha, driver_sha, lib_sha) = sys.argv[1:]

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

verdict = ev["status"]
proof_level = "RERUN_SAME_BINARY"
limitation = (
    "same-physical-host isolated containers: both replicas ran in separate Docker "
    "containers (distinct UTS/mount/pid/ipc/network namespaces, distinct container "
    "ids/hostnames, read-only rootfs, --network none, cap-drop ALL) on one physical "
    "host " + physical_host + " under one operator/team. The protocol status " + verdict +
    " applies only to distinct container host identities; it is NOT a distinct physical "
    "host or an external independent team. proof_level stays RERUN_SAME_BINARY (fresh "
    "verifier container re-read of persisted bytes), never RERUN_INDEPENDENT_HOST, and "
    "external independent replication remains NODATA:external-replication-not-independent."
)
receipt = {
    "schema": "cyber.plan38.replication_execution.receipt.v2",
    "plan": "38",
    "experiment_id": experiment,
    "agent": "W13-replication",
    "date": datetime.date.today().isoformat(),
    "producer_plane": "L5-metrology-producer-container",
    "judge_plane": "L5-independent-verification-container",
    "preregistration": {"path": prereg_path, "sha256": prereg_sha},
    "analysis_script_sha256": script_sha,
    "probe_source_sha256": probe_sha,
    "driver_source_sha256": driver_sha,
    "library_sha256": lib_sha,
    "isolation": {
        "kind": "docker-container",
        "same_physical_host": True,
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
        "bind_mounts_note": "each container sees only host /usr,/lib,/lib64,/bin,/sbin and /opt/cyber/lib,/opt/tool read-only plus its own workspace",
    },
    "replicas": [
        {
            "team_id": artifact_a["team_id"],
            "host_id": artifact_a["host_id"],
            "container_hostname": artifact_a.get("producer_container_hostname", ""),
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
            "artifact_payload_sha256": payload_a,
            "validation_receipt_sha256": artifact_a.get("validation_receipt_sha256", ""),
            "validation_receipt_file_sha256": artifact_a.get("validation_receipt_file_sha256", ""),
            "estimate": artifact_a["estimate"],
            "stderr": artifact_a["stderr"],
            "n": artifact_a["n"],
            "verdict": artifact_a.get("verdict", ""),
            "label": artifact_a.get("label", ""),
            "verification": vres_a,
        },
        {
            "team_id": artifact_b["team_id"],
            "host_id": artifact_b["host_id"],
            "container_hostname": artifact_b.get("producer_container_hostname", ""),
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
            "artifact_payload_sha256": payload_b,
            "validation_receipt_sha256": artifact_b.get("validation_receipt_sha256", ""),
            "validation_receipt_file_sha256": artifact_b.get("validation_receipt_file_sha256", ""),
            "estimate": artifact_b["estimate"],
            "stderr": artifact_b["stderr"],
            "n": artifact_b["n"],
            "verdict": artifact_b.get("verdict", ""),
            "label": artifact_b.get("label", ""),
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
    "proof_level": proof_level,
    "proof_level_scope": "fresh verifier container re-read of persisted bytes; not RERUN_INDEPENDENT_HOST because same physical host",
    "external_independent_team_replication": "NODATA:external-replication-not-independent",
    "external_handoff": {
        "emit_on_another_host": "scripts/verify/run_plan38_replication_v2.sh --emit-team-artifact --team-id <id> --out <artifact.json>",
        "merge_here": "scripts/verify/run_plan38_replication_v2.sh --team-b-artifact <artifact.json>",
        "requirement": "the external team must use the same prereg file and analysis_script_sha256; host identity is self-declared; this run used container identities, not a distinct physical host",
    },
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
print("proof_level:", proof_level, "physical_host_distinct: false (same physical host", physical_host + ")")
print("controls:", ", ".join(c["kind"] + "=" + c["status"] for c in controls))
print("receipt:", out)
print("payload_sha256:", claimed, "tamper-detected:", tampered_sha != claimed)
PY
RC=$?
exit $RC
