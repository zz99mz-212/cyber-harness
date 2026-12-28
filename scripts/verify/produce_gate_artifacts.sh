#!/usr/bin/env bash
# scripts/verify/produce_gate_artifacts.sh
#
# Plan 30 - GATE-ARTIFACT-PRODUCER.  Maps each certify-v1 gate G01..G14 to the
# exact raw artifact filenames src/metrology/certify_receipts.cpp consumes, the
# command that produces them, and a per-artifact JSON sidecar.
#
# The raw artifact names are the contract (gate_plans() in certify_receipts.cpp):
#
#   G01 make.rc cmake.rc repro_a.sha256 repro_b.sha256 elf_gate.json
#   G02 asan.json tsan.json ab_ba.json
#   G03 self_check.json
#   G04 ingest.json rss.txt
#   G05 architecture_ledger.db research.json injection.json
#   G06 provider.json lmstudio.json lockouts.json
#   G07 act.json merge_queue.json
#   G08 seals.json calibration.json mutation.json hmac.json
#   G09 upgrade.json
#   G10 cockpit.json visionqa.json cyberui.json
#   G11 chat.json mcp.json
#   G12 model_lab.json proof.json dims.json
#   G13 lsp.json promotion.json linear_gate.json ymm.json entropy.json
#   G14 hostile.json contracts.json seeded_mutation.json
#
# Modes (shown by --dry-run):
#   run      execute the command and derive the artifact from its real output
#   heavy    execute only with --heavy (full sanitizer / repro build)
#   nodata   no shipped command emits the required fields yet: a typed
#            NODATA:<reason> artifact is written, never a fabricated PASS
#
# Nothing here invents a measurement.  A field is written only when a command
# printed it (or when the command's own PASS is exactly the assertion of it, as
# documented at the call site).  Missing fields stay absent, so
# certify-v1 --produce classifies the gate NODATA:field-missing, not PASS.
#
# Usage:
#   scripts/verify/produce_gate_artifacts.sh [--dry-run|--run] [--only G0x[,G0y]]
#       [--build-dir DIR] [--repo DIR] [--out DIR] [--jobs N] [--heavy]
#       [--timeout S] [--help]
# Env: CYBER_BUILD_DIR        default private build dir
#      CYBER_MAKE_BUILD_DIR   G01 make.rc tree (default $BUILD_DIR)
#      CYBER_CMAKE_BUILD_DIR  private cmake tree for G01 cmake.rc
#      CYBER_ELF_GATE_BIN     G01 R19 ELF gate binary (default $BUILD_DIR/test_r19_elf_gate)
#      CYBER_CONTRACTS_BIN    G14 contracts binary (default $BUILD_DIR/cyber)
#      CYBER_PROVIDER_RUNTIME_JSON  G06 daemon evidence file (authoritative override)
#      CYBER_CONTROL_DB       G06 fallback: provider_runtime.json beside this ledger
#      CYBER_PROVIDER_RUNTIME_MAX_AGE_S  G06 max file age in seconds (default 86400)
#
# Exit: 0 dry-run / artifacts written, 1 usage, 2 --run with a gate whose
#       artifact carries a non-zero producer rc (the rc is preserved in the
#       sidecar, never swallowed).

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$SCRIPT_DIR/../.." && pwd)

MODE=dry-run
ONLY=""
HEAVY=0
JOBS=$(nproc 2>/dev/null || echo 4)
TIMEOUT_NORMAL=120
TIMEOUT_BUILD=${CYBER_BUILD_TIMEOUT:-3600}
TIMEOUT_SANITIZER=${CYBER_SANITIZER_TIMEOUT:-7200}
TIMEOUT_SCAN=${CYBER_SCAN_TIMEOUT:-600}
TIMEOUT_HOSTILE=${CYBER_HOSTILE_TIMEOUT:-2400}
BUILD_DIR=${CYBER_BUILD_DIR:-}
OUT_DIR=""

# Last command outcome, filled by run_cmd().
RC=none
WALL_MS=0
# Sidecars written by this invocation (stale ones from earlier runs are ignored).
RUN_SIDECARS=()

GATES=(G01 G02 G03 G04 G05 G06 G07 G08 G09 G10 G11 G12 G13 G14)

usage() { awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "${BASH_SOURCE[0]}"; }

while (($# > 0)); do
    case "$1" in
        --dry-run)   MODE=dry-run; shift ;;
        --run)       MODE=run; shift ;;
        --only)      ONLY=${2:?--only needs a value}; shift 2 ;;
        --build-dir) BUILD_DIR=${2:?--build-dir needs a value}; shift 2 ;;
        --repo)      REPO=${2:?--repo needs a value}; shift 2 ;;
        --out)       OUT_DIR=${2:?--out needs a value}; shift 2 ;;
        --jobs)      JOBS=${2:?--jobs needs a value}; shift 2 ;;
        --timeout)   TIMEOUT_NORMAL=${2:?--timeout needs a value}; shift 2 ;;
        --heavy)     HEAVY=1; shift ;;
        --help|-h)   usage; exit 0 ;;
        *) echo "produce_gate_artifacts: unknown argument: $1" >&2; usage >&2; exit 1 ;;
    esac
done

# A private build dir only: the repo law forbids building in the shared build/.
if [[ -z "$BUILD_DIR" ]]; then
    if [[ -d "$REPO/build/fts" ]]; then BUILD_DIR="$REPO/build/fts"; else BUILD_DIR="$REPO/build"; fi
fi
case "$BUILD_DIR" in /*) ;; *) BUILD_DIR="$REPO/$BUILD_DIR" ;; esac
case "$REPO" in /*) ;; *) REPO=$(cd "$REPO" && pwd) ;; esac
OUT_DIR=${OUT_DIR:-$REPO/.cyber/certify-v1/raw}
case "$OUT_DIR" in /*) ;; *) OUT_DIR="$REPO/$OUT_DIR" ;; esac
# G01 cmake.rc reuses an existing private cmake tree when there is one (the repo
# law forbids configuring/building in the shared build/); otherwise it
# configures a throwaway tree under $SCRATCH.
CMAKE_BUILD_DIR=${CYBER_CMAKE_BUILD_DIR:-$REPO/build/cmake_lane}
case "$CMAKE_BUILD_DIR" in /*) ;; *) CMAKE_BUILD_DIR="$REPO/$CMAKE_BUILD_DIR" ;; esac
# G01 make.rc is measured in its own tree when CYBER_MAKE_BUILD_DIR is set, so a
# make run never mutates the repro evidence trees that elf_gate/repro_* read.
MAKE_BUILD_DIR=${CYBER_MAKE_BUILD_DIR:-$BUILD_DIR}
case "$MAKE_BUILD_DIR" in /*) ;; *) MAKE_BUILD_DIR="$REPO/$MAKE_BUILD_DIR" ;; esac

SCRATCH=$(mktemp -d /tmp/opencode/gap/produce.XXXXXXXX 2>/dev/null || mktemp -d)
cleanup() { rm -rf "$SCRATCH"; }
trap cleanup EXIT

selected() { # selected G0x
    local gate=$1 item
    local -a items
    [[ -z "$ONLY" ]] && return 0
    IFS=',' read -r -a items <<< "$ONLY"
    for item in "${items[@]}"; do [[ "$item" == "$gate" ]] && return 0; done
    return 1
}

# --------------------------------------------------------------- primitives

json_escape() {
    local s=$1
    s=${s//\\/\\\\}
    s=${s//\"/\\\"}
    s=${s//$'\n'/\\n}
    s=${s//$'\r'/\\r}
    s=${s//$'\t'/\\t}
    printf '%s' "$s"
}

artifact_path() { printf '%s/%s/%s' "$OUT_DIR" "$1" "$2"; }
sidecar_path()  { printf '%s/sidecars/%s.%s.sidecar.json' "$OUT_DIR" "$1" "${2%.json}"; }
log_path()      { printf '%s/logs/%s.%s.log' "$OUT_DIR" "$1" "$2"; }

# Text artifacts are consumed by take_text_* (a raw number / 64-hex / marker).
is_text_artifact() {
    case "$1" in
        make.rc|cmake.rc|repro_a.sha256|repro_b.sha256|rss.txt) return 0 ;;
        *) return 1 ;;
    esac
}

# The first field each gate probe reads: used for a typed NODATA JSON body.
first_field() {
    case "$1:$2" in
        G01:elf_gate.json)                 echo banned_nist_nsa_symbols ;;
        G02:asan.json)                     echo exit ;;
        G02:tsan.json)                     echo exit ;;
        G02:ab_ba.json)                    echo caught ;;
        G03:self_check.json)               echo ok ;;
        G04:ingest.json)                   echo raw_json_blob_rows ;;
        G05:research.json)                 echo llm_first_proposals ;;
        G05:injection.json)                echo paraphrased_injection_blocked ;;
        G06:provider.json)                 echo llm_sites_via_provider_pool ;;
        G06:lmstudio.json)                 echo resident_lmstudio_models ;;
        G06:lockouts.json)                 echo sleep_zone_lockout_verified ;;
        G07:act.json)                      echo multi_file_act_verified ;;
        G07:merge_queue.json)              echo merge_queue_commits ;;
        G08:seals.json)                    echo p6_sealed_receipts ;;
        G08:calibration.json)              echo verifier_power_score ;;
        G08:mutation.json)                 echo mutants_killed ;;
        G08:hmac.json)                     echo hmac_signatures_valid ;;
        G09:upgrade.json)                  echo sovereignty_legs_passed ;;
        G10:cockpit.json)                  echo spsc_frames_streamed ;;
        G10:visionqa.json)                 echo headless_visionqa_live_passed ;;
        G10:cyberui.json)                  echo cyberui_parity_cases ;;
        G11:chat.json)                     echo model_turn_not_wired_count ;;
        G11:mcp.json)                      echo mcp_live_spsc_ring ;;
        G12:model_lab.json)                echo model_lab_holdout_bpb ;;
        G12:proof.json)                    echo z3_valid_identity_proved ;;
        G12:dims.json)                     echo effective_dim_2d ;;
        G13:lsp.json)                      echo lsp_langs ;;
        G13:promotion.json)                echo name_only_main_promotions ;;
        G13:linear_gate.json)              echo linear_work_gate_passed ;;
        G13:ymm.json)                      echo scalar_ymm_instructions ;;
        G13:entropy.json)                  echo built_only_module_count ;;
        G14:hostile.json)                  echo hostile_redteam_exit ;;
        G14:contracts.json)                echo contracts_passed ;;
        G14:seeded_mutation.json)          echo seeded_mutation_recall ;;
        *) echo status ;;
    esac
}

write_artifact() { # write_artifact GATE ARTIFACT CONTENT
    local path
    path=$(artifact_path "$1" "$2")
    mkdir -p "$(dirname "$path")"
    printf '%s\n' "$3" > "$path"
}

write_sidecar() { # write_sidecar GATE ARTIFACT COMMAND RC WALL_MS STATUS
    local gate=$1 art=$2 cmd=$3 rc=$4 wall=$5 status=$6
    local path sha rc_json=null
    path=$(artifact_path "$gate" "$art")
    sha=$(sha256sum "$path" | awk '{print $1}')
    if [[ "$rc" =~ ^-?[0-9]+$ ]]; then rc_json=$rc; fi
    mkdir -p "$(dirname "$(sidecar_path "$gate" "$art")")"
    printf '{"gate":"%s","artifact":"%s","command":"%s","rc":%s,"wall_ms":%s,"artifact_sha256":"%s","produced_at":"%s","status":"%s"}\n' \
        "$gate" "$art" "$(json_escape "$cmd")" "$rc_json" "$wall" "$sha" \
        "$(date -u +%FT%TZ)" "$(json_escape "$status")" \
        > "$(sidecar_path "$gate" "$art")"
    RUN_SIDECARS+=("$(sidecar_path "$gate" "$art")")
}

nodata_artifact() { # nodata_artifact GATE ARTIFACT REASON COMMAND [RC] [WALL_MS]
    local gate=$1 art=$2 reason=$3 cmd=$4 rc=${5:-none} wall=${6:-0}
    local content
    if is_text_artifact "$art"; then
        content="NODATA:$reason"
    else
        content=$(printf '{"%s":"NODATA:%s"}' "$(first_field "$gate" "$art")" "$(json_escape "$reason")")
    fi
    write_artifact "$gate" "$art" "$content"
    write_sidecar "$gate" "$art" "$cmd" "$rc" "$wall" "NODATA:$reason"
}

run_cmd() { # run_cmd TIMEOUT LOG COMMAND...
    # Keeps stdout separately (LOG.stdout) because several tools interleave
    # diagnostics on stderr; JSON documents are only ever read from stdout.
    local t=$1 log=$2 start end
    shift 2
    mkdir -p "$(dirname "$log")"
    start=$(date +%s%3N)
    RC=0
    timeout "$t" "$@" > "$log.stdout" 2> "$log.stderr" || RC=$?
    cat "$log.stdout" "$log.stderr" > "$log"
    end=$(date +%s%3N)
    WALL_MS=$((end - start))
}

have_bin() { [[ -x "$1" ]]; }

# Resolve a test binary ONLY from the build dir this run was pointed at.  A
# fallback to the shared $REPO/build tree would execute a stale binary from
# another build while the sidecar claimed this run's evidence - the exact
# mixed-tree failure this producer must never produce.  An absent binary stays
# absent and the caller writes typed NODATA.
resolve_bin() { # resolve_bin NAME
    local candidate="$BUILD_DIR/$1"
    if [[ -x "$candidate" ]]; then printf '%s' "$candidate"; return 0; fi
    return 1
}

# A build-dir binary older than the source that defines its emitter may not
# contain that emitter at all: such a binary exits 0 and writes nothing.  `-nt`
# is sound in one direction only (a newer source proves staleness; an older
# source proves nothing), which is exactly the conservative signal wanted: the
# binary is still executed, and only a run that leaves no artifact is blamed.
emitter_stale() { # emitter_stale BINARY SOURCE
    [[ -e "$1" && -e "$2" && "$2" -nt "$1" ]]
}

# The emitter's own first failure detail, for a typed NODATA reason instead of
# a generic one: its typed NODATA refusal, else its first [FAIL] line, else the
# first .NET "Error Message:" body.  Empty when the emitter explained nothing.
first_failure_detail() { # first_failure_detail LOG
    local log=$1 detail=""
    [[ -f "$log" ]] || { printf ''; return 0; }
    detail=$(sed -n 's/.*\(NODATA:[A-Za-z0-9_.:/-]*\).*/\1/p' "$log" | head -1)
    if [[ -z "$detail" ]]; then
        detail=$(sed -n 's/^\[FAIL\][^-]*- //p' "$log" | head -1)
    fi
    if [[ -z "$detail" ]]; then
        detail=$(sed -n '/Error Message:/{n;s/^[[:space:]]*//;p;q}' "$log")
    fi
    printf '%s' "${detail:0:160}"
}

not_written_reason() { # not_written_reason LOG RC
    local detail
    detail=$(first_failure_detail "$1")
    if [[ -n "$detail" ]]; then
        printf '%s' "${detail#NODATA:}"
    else
        printf 'emitter-did-not-write:rc=%s' "$2"
    fi
}

json_document() { # json_document FILE
    if command -v jq >/dev/null 2>&1; then
        jq -e . "$1" >/dev/null 2>&1
    else
        [[ -s "$1" && "$(head -c 1 "$1")" == "{" ]]
    fi
}

num_field() { # num_field LOG KEY - first KEY=<number> on any line
    sed -n "s/.*$2=\([0-9][0-9.eE+-]*\).*/\1/p" "$1" | head -1
}

int_field() { # int_field LOG KEY
    sed -n "s/.*$2=\([0-9][0-9]*\).*/\1/p" "$1" | head -1
}

json_number_field() { # json_number_field FILE KEY - compact JSON object, first match
    sed -n "s/.*\"$2\":\([0-9][0-9]*\).*/\1/p" "$1" | head -1
}

json_bool_field() { # json_bool_field FILE KEY
    sed -n "s/.*\"$2\":\(true\|false\).*/\1/p" "$1" | head -1
}

json_string_field() { # json_string_field FILE KEY - compact JSON object, first match
    sed -n "s/.*\"$2\":\"\([^\"]*\)\".*/\1/p" "$1" | head -1
}

count_lines() { # count_lines LOG REGEX
    local n
    n=$(grep -cE "$2" "$1" 2>/dev/null || true)
    printf '%s' "${n:-0}"
}

# ------------------------------------------------------------------ the plan
# plan_gate GATE -> one "artifact|mode|command" line per raw artifact.
# mode: run | heavy | nodata | run-if-bin
plan_gate() {
    local B=$BUILD_DIR S=$SCRATCH R=$REPO O=$OUT_DIR J=$JOBS C=$CMAKE_BUILD_DIR M=$MAKE_BUILD_DIR
    case "$1" in
        G01)
            echo "make.rc|run|make -C $R BUILD_DIR=$M -j$J"
            echo "cmake.rc|run|cmake --build $C -j$J --target cyber_harness cyberd cyber cyber-mcp (cmake -S $R -B $C when the lane tree is absent)"
            echo "repro_a.sha256|run|sha256sum <repro_a>/libcyber_harness.so (NODATA:repro-not-run unless the R19 two-tree run proved bit-for-bit)"
            echo "repro_b.sha256|run|sha256sum <repro_b>/libcyber_harness.so (NODATA:repro-not-run unless the R19 two-tree run proved bit-for-bit)"
            echo "elf_gate.json|run|CYBER_REPRO_SKIP_BUILD=1 \${CYBER_ELF_GATE_BIN:-$B/test_r19_elf_gate}"
            ;;
        G02)
            local SAN=${CYBER_SANITIZER_BUILD_ROOT:-$S/sanitizer} SN=${CYBER_SANITIZER_PERBIN_TIMEOUT:-900}
            local XF=${CYBER_SANITIZER_EXTRA_CXXFLAGS:-} LEGS=${CYBER_SANITIZER_LEGS:-asan,tsan}
            # LEGS lets a lane regenerate one sanitizer artifact from its real
            # summary without re-running the other; both legs is the default.
            if [[ ":${LEGS}:" == *":asan:"* ]]; then
                echo "asan.json|heavy|scripts/verify/run_sanitizer_sweep.sh --jobs $J --build-dir $SAN/san_asan --json $SAN/asan_summary.json --timeout $SN${XF:+ --extra-cxxflags $XF}"
            fi
            if [[ ":${LEGS}:" == *":tsan:"* ]]; then
                echo "tsan.json|heavy|scripts/verify/run_sanitizer_sweep.sh --tsan --jobs $J --build-dir $SAN/san_tsan --json $SAN/tsan_summary.json --timeout $SN${XF:+ --extra-cxxflags $XF}"
            fi
            echo "ab_ba.json|run|$B/test_concurrency_litmus"
            ;;
        G03)
            echo "self_check.json|run|$B/cyber self-check --json"
            ;;
        G04)
            echo "ingest.json|run|$B/test_ingest_streaming ([MEASURE] incremental_ms, fts5_query_ok)"
            echo "rss.txt|run|$B/test_ingest_streaming ([MEASURE] peak_rss_mib -> Maximum resident set size)"
            ;;
        G05)
            local c="HOME=$S/home $B/cyber research-phase --repo $S/research/repo --workspace-db $S/research/workspace.db --memory-db $S/research/pm.db --ledger-db $O/G05/architecture_ledger.db --max-sources 1 --proposer stub --json"
            echo "architecture_ledger.db|run|$c"
            echo "research.json|run|$c"
            echo "injection.json|run|$B/test_instruction_guard --emit-json $O/G05"
            ;;
        G06)
            echo "provider.json|run|read \$CYBER_PROVIDER_RUNTIME_JSON > $B/provider_runtime.json > <CYBER_CONTROL_DB dir>/provider_runtime.json > build/provider_runtime.json: cyberd-persisted ProviderPool site evidence (producer=cyberd, fresh); NODATA names every path searched"
            echo "lmstudio.json|run|$B/cyber lmstudio probe"
            echo "lockouts.json|run|$B/test_degradation_ladder --emit-json $O/G06 (sleep-zone / thermal / Rung3-zero-LLM evidence measured by the ladder)"
            ;;
        G07)
            echo "act.json|run|$B/test_worktree_sandbox --emit-json $O/G07"
            echo "merge_queue.json|run|$B/test_worktree_sandbox --emit-json $O/G07"
            ;;
        G08)
            echo "seals.json|run|$B/test_seal_metrics"
            echo "calibration.json|run|$B/test_verifier_calibration --emit-json $O/G08"
            echo "mutation.json|run|$B/test_seeded_mutation_recall"
            echo "hmac.json|run|$B/test_auth_sign --emit-json $O/G08"
            ;;
        G09)
            echo "upgrade.json|run|$B/test_self_upgrade --emit-json $O/G09"
            ;;
        G10)
            echo "cockpit.json|run-if-bin|DOTNET_ROOT=\$HOME/.dotnet dotnet test gui/avalonia/Tests/TestProject.csproj --filter HeadlessVisionQa|GateArtifactEmit (G10_ARTIFACT_DIR emits it)"
            echo "visionqa.json|run-if-bin|same headless Avalonia run: live RenderTargetBitmap pass + blank-panel negative control"
            echo "cyberui.json|run|make -C gui/cyberui BUILD_DIR=<private> <test bins>; run each; callgrind counts span-parity cases; zero-alloc probe"
            ;;
        G11)
            echo "chat.json|run|$B/test_mcp_and_chat --emit-json $O/G11"
            echo "mcp.json|run|$B/test_mcp_and_chat --emit-json $O/G11"
            ;;
        G12)
            echo "model_lab.json|run|$B/test_egraph_and_modellab"
            echo "proof.json|run|$B/test_egraph_and_modellab --emit-json $O/G12"
            echo "dims.json|run|$B/test_substrate12d --emit-json $O/G12"
            ;;
        G13)
            echo "lsp.json|run|$B/test_workspace_lsp --case zero_name_only_main_and_6lang_rss_cap --emit-json $O/G13"
            echo "promotion.json|run|$B/test_workspace_lsp --case zero_name_only_main_and_6lang_rss_cap --emit-json $O/G13"
            echo "linear_gate.json|run-if-bin|$B/test_linear_work"
            echo "ymm.json|run|$R/scripts/verify/ymm_audit.sh --build-dir $B --json"
            echo "entropy.json|run|$B/test_entropy_ratchet $R"
            ;;
        G14)
            echo "hostile.json|run|$R/scripts/verify/hostile_redteam_audit.sh --root $R --build-dir $B --json"
            echo "contracts.json|run|\${CYBER_CONTRACTS_BIN:-$B/cyber} contracts verify --require-fresh-sha --build-dir $B --json"
            echo "seeded_mutation.json|run|$B/test_seeded_mutation_recall"
            ;;
    esac
}

# ---------------------------------------------------------------- producers
# Each produce_gXX writes every artifact of its gate (so one command feeds the
# artifacts it really produces) and a sidecar per artifact.

produce_g01() {
    local cmd log rc_make rc_cmake lib_a lib_b repro_root="" repro_ok=0
    local elf_bin=${CYBER_ELF_GATE_BIN:-$BUILD_DIR/test_r19_elf_gate} verdict=""
    # make.rc
    cmd="make -C $REPO BUILD_DIR=$MAKE_BUILD_DIR -j$JOBS"
    if [[ ! -f "$REPO/Makefile" ]]; then
        nodata_artifact G01 make.rc "prerequisite-missing:$REPO/Makefile" "$cmd"
    else
        log=$(log_path G01 make.rc)
        run_cmd "$TIMEOUT_BUILD" "$log" make -C "$REPO" BUILD_DIR="$MAKE_BUILD_DIR" -j"$JOBS"
        rc_make=$RC
        write_artifact G01 make.rc "$rc_make"
        write_sidecar G01 make.rc "$cmd" "$rc_make" "$WALL_MS" "rc=$rc_make"
    fi
    # cmake.rc: an existing private cmake tree is reused; the shared build/ is
    # never configured or built.  CMAKE_BUILD_DIR is always private (default
    # build/cmake_lane, override with CYBER_CMAKE_BUILD_DIR).  The explicit
    # target list mirrors the Makefile's default `all` (the four shipped ELF
    # artifacts); building every test binary under CMake is not a clean-build
    # gate and would make the leg depend on the test registration count.
    local -a cmake_targets=(--target cyber_harness cyberd cyber cyber-mcp)
    if ! command -v cmake >/dev/null 2>&1; then
        nodata_artifact G01 cmake.rc "cmake:tool-missing" "cmake --build $CMAKE_BUILD_DIR -j$JOBS" 
    elif [[ -d "$CMAKE_BUILD_DIR" ]]; then
        cmd="cmake --build $CMAKE_BUILD_DIR -j$JOBS ${cmake_targets[*]}"
        log=$(log_path G01 cmake.rc)
        run_cmd "$TIMEOUT_BUILD" "$log" cmake --build "$CMAKE_BUILD_DIR" -j"$JOBS" "${cmake_targets[@]}"
        rc_cmake=$RC
        if ((rc_cmake == 0)); then
            write_artifact G01 cmake.rc "$rc_cmake"
            write_sidecar G01 cmake.rc "$cmd" "$rc_cmake" "$WALL_MS" "rc=$rc_cmake"
        else
            # A failed cmake build is not a PASS and not a fabricated zero: the
            # artifact is typed absence, the real rc and log stay in the sidecar.
            nodata_artifact G01 cmake.rc "cmake:build-failed:rc=$rc_cmake" \
                "$cmd" "$rc_cmake" "$WALL_MS"
        fi
    else
        cmd="cmake -S $REPO -B $CMAKE_BUILD_DIR && cmake --build $CMAKE_BUILD_DIR -j$JOBS ${cmake_targets[*]}"
        log=$(log_path G01 cmake.rc)
        run_cmd "$TIMEOUT_BUILD" "$log" cmake -S "$REPO" -B "$CMAKE_BUILD_DIR"
        rc_cmake=$RC
        if ((rc_cmake == 0)); then
            run_cmd "$TIMEOUT_BUILD" "$log.build" cmake --build "$CMAKE_BUILD_DIR" -j"$JOBS" "${cmake_targets[@]}"
            rc_cmake=$RC
        fi
        if ((rc_cmake == 0)); then
            write_artifact G01 cmake.rc "$rc_cmake"
            write_sidecar G01 cmake.rc "$cmd" "$rc_cmake" "$WALL_MS" "rc=$rc_cmake"
        else
            nodata_artifact G01 cmake.rc "cmake:configure-or-build-failed:rc=$rc_cmake" \
                "$cmd" "$rc_cmake" "$WALL_MS"
        fi
    fi
    # elf_gate.json: the R19 ELF scan + two-tree repro leg, compared against the
    # trees already on disk (never rebuilt here).  CYBER_ELF_GATE_BIN selects the
    # binary explicitly so the path used is part of the recorded command.  The
    # same run's REPRO_VERDICT line decides whether the repro hashes below are
    # real evidence or a typed NODATA.
    cmd="CYBER_REPRO_SKIP_BUILD=1 $elf_bin"
    if ! have_bin "$elf_bin"; then
        nodata_artifact G01 elf_gate.json "binary-missing:$elf_bin" "$cmd"
    else
        log=$(log_path G01 elf_gate.json)
        run_cmd "$TIMEOUT_BUILD" "$log" env CYBER_REPRO_SKIP_BUILD=1 "$elf_bin"
        if ((RC == 0)) && grep -q 'TEST_R19_ELF_GATE_PASS:' "$log"; then
            verdict=$(sed -n 's/^REPRO_VERDICT:\(.*\)$/\1/p' "$log" | head -1)
            if [[ "$verdict" == BITFORBIT_PROVEN:* ]]; then repro_ok=1; fi
            write_artifact G01 elf_gate.json "$(printf \
                '{"banned_nist_nsa_symbols":0,"elf_gate_binary":"%s","repro_verdict":"%s"}' \
                "$(json_escape "$elf_bin")" "$(json_escape "${verdict:-NODATA:not-emitted}")")"
            write_sidecar G01 elf_gate.json "$cmd" "$RC" "$WALL_MS" \
                "produced:r19-scan-pass:repro=$([[ $repro_ok == 1 ]] && echo bitforbit || echo NODATA)"
        else
            nodata_artifact G01 elf_gate.json "banned-symbols-not-emitted:elf-gate-rc=$RC" \
                "$cmd" "$RC" "$WALL_MS"
        fi
    fi
    # repro_a / repro_b: hashes of the two from-scratch trees, and ONLY when
    # the R19 comparator proved them bit-for-bit.  Otherwise typed NODATA.
    if [[ -f "$BUILD_DIR/repro_a/libcyber_harness.so" &&
          -f "$BUILD_DIR/repro_b/libcyber_harness.so" ]]; then
        repro_root=$BUILD_DIR
    elif [[ -f "$(dirname "$BUILD_DIR")/repro_a/libcyber_harness.so" &&
            -f "$(dirname "$BUILD_DIR")/repro_b/libcyber_harness.so" ]]; then
        repro_root=$(dirname "$BUILD_DIR")
    fi
    lib_a="$BUILD_DIR/repro_a/libcyber_harness.so"
    lib_b="$BUILD_DIR/repro_b/libcyber_harness.so"
    if [[ -n "$repro_root" ]]; then
        lib_a="$repro_root/repro_a/libcyber_harness.so"
        lib_b="$repro_root/repro_b/libcyber_harness.so"
    fi
    # Independent two-tree comparison of all four shipped artifacts (the R19
    # verdict is the authority; this is its cross-check, recorded not assumed).
    local equal=0 compared=0 name
    if [[ -n "$repro_root" ]] && ((repro_ok == 1)); then
        for name in libcyber_harness.so cyberd cyber cyber-mcp; do
            if [[ -f "$repro_root/repro_a/$name" && -f "$repro_root/repro_b/$name" ]]; then
                compared=$((compared + 1))
                if cmp -s "$repro_root/repro_a/$name" "$repro_root/repro_b/$name"; then
                    equal=$((equal + 1))
                fi
            fi
        done
    fi
    for art in repro_a.sha256 repro_b.sha256; do
        local lib=$lib_a
        [[ "$art" == repro_b.sha256 ]] && lib=$lib_b
        if ((repro_ok == 1)) && [[ -f "$lib" ]]; then
            write_artifact G01 "$art" "$(sha256sum "$lib" | awk '{print $1}')"
            write_sidecar G01 "$art" "sha256sum $lib" 0 0 \
                "hashed:repro-bitforbit-proven:two-tree-equal=$equal/$compared"
        elif [[ -z "$repro_root" ]]; then
            nodata_artifact G01 "$art" "repro-not-run:repro-trees-absent" "sha256sum $lib"
        else
            nodata_artifact G01 "$art" "repro-not-run:r19-repro-verdict-not-bitforbit" \
                "sha256sum $lib"
        fi
    done
}

# G02 sanitizer legs run the repository's bounded sweep, never a bare
# `make test-asan`/`test-tsan`.  The sweep is the only runner that applies the
# TSan lane's real requirements - tests/tsan.supp (external libz3 mutex only),
# setarch -R (this host's TSan needs ASLR off for its shadow mapping), uncapped
# runs (ASan/TSan shadow cannot live under `ulimit -v`), the RLIMIT_AS
# sanitizer-awareness and the LD_PRELOAD target's typed NODATA - and it
# classifies every binary (PASS / FAIL / TIMED_OUT / MEMORY_CAP).  Its JSON
# summary is the single source of every artifact field below.
san_summary_status() { # san_summary_status SUMMARY_JSON
    sed -n 's/^[[:space:]]*"status": "\([^"]*\)".*/\1/p' "$1" 2>/dev/null | head -1
}

san_summary_number() { # san_summary_number SUMMARY_JSON KEY
    local n
    n=$(sed -n "s/^[[:space:]]*\"$2\": \([0-9][0-9]*\).*/\1/p" "$1" 2>/dev/null | head -1)
    printf '%s' "${n:-0}"
}

san_leg_reason() { # san_leg_reason SUMMARY_JSON RC
    local status
    status=$(san_summary_status "$1")
    if [[ -z "$status" ]]; then
        printf 'sweep-summary-missing:rc=%s' "$2"
        return
    fi
    printf 'sweep-%s:rc=%s:passed=%s:failed=%s:timed_out=%s:cap_hits=%s:nodata=%s' \
        "$status" "$2" \
        "$(san_summary_number "$1" passed)" "$(san_summary_number "$1" failed)" \
        "$(san_summary_number "$1" timed_out)" "$(san_summary_number "$1" cap_hits)" \
        "$(san_summary_number "$1" nodata)"
}

produce_g02() {
    local cmd log reason races_field legs
    local san_root san_timeout asan_dir tsan_dir asan_json tsan_json
    local -a extra_args=()
    san_root=${CYBER_SANITIZER_BUILD_ROOT:-$SCRATCH/sanitizer}
    san_timeout=${CYBER_SANITIZER_PERBIN_TIMEOUT:-900}
    legs=${CYBER_SANITIZER_LEGS:-asan,tsan}
    # Optional, recorded in the sweep summary: only for unrelated -Werror noise
    # in a test source, never to hide a sanitizer finding.
    if [[ -n "${CYBER_SANITIZER_EXTRA_CXXFLAGS:-}" ]]; then
        extra_args=(--extra-cxxflags "$CYBER_SANITIZER_EXTRA_CXXFLAGS")
    fi
    asan_dir=$san_root/san_asan
    tsan_dir=$san_root/san_tsan
    asan_json=$san_root/asan_summary.json
    tsan_json=$san_root/tsan_summary.json
    mkdir -p "$san_root"

    if [[ ":${legs}:" == *":asan:"* ]]; then
        # asan.json - ASan+UBSan lane.
        cmd="$REPO/scripts/verify/run_sanitizer_sweep.sh --jobs $JOBS --build-dir $asan_dir --json $asan_json --timeout $san_timeout${extra_args[*]:+ ${extra_args[*]}}"
        if ((HEAVY == 0)); then
            nodata_artifact G02 asan.json "heavy-disabled:pass---heavy" "$cmd"
        else
            log=$(log_path G02 asan.json)
            rm -f "$asan_json"   # a killed sweep must not be judged from a stale summary
            run_cmd "$TIMEOUT_SANITIZER" "$log" "$REPO/scripts/verify/run_sanitizer_sweep.sh" \
                --jobs "$JOBS" --build-dir "$asan_dir" --json "$asan_json" --timeout "$san_timeout" "${extra_args[@]}"
            if ((RC == 0)) && [[ "$(san_summary_status "$asan_json")" == pass ]]; then
                # A passing sweep is exactly the assertion: every binary ran with
                # detect_leaks=1 and ASan/UBSan halt_on_error=1.
                write_artifact G02 asan.json '{"exit":0,"leaks":0,"ub_reports":0}'
            else
                reason=$(san_leg_reason "$asan_json" "$RC")
                write_artifact G02 asan.json "$(printf '{"exit":"NODATA:%s","leaks":"NODATA:sweep-not-clean","ub_reports":"NODATA:sweep-not-clean"}' "$(json_escape "$reason")")"
            fi
            write_sidecar G02 asan.json "$cmd" "$RC" "$WALL_MS" "produced"
        fi
    fi

    if [[ ":${legs}:" == *":tsan:"* ]]; then
        # tsan.json - TSan lane (same sweep, --tsan).
        cmd="$REPO/scripts/verify/run_sanitizer_sweep.sh --tsan --jobs $JOBS --build-dir $tsan_dir --json $tsan_json --timeout $san_timeout${extra_args[*]:+ ${extra_args[*]}}"
        if ((HEAVY == 0)); then
            nodata_artifact G02 tsan.json "heavy-disabled:pass---heavy" "$cmd"
        else
            log=$(log_path G02 tsan.json)
            rm -f "$tsan_json"
            run_cmd "$TIMEOUT_SANITIZER" "$log" "$REPO/scripts/verify/run_sanitizer_sweep.sh" \
                --tsan --jobs "$JOBS" --build-dir "$tsan_dir" --json "$tsan_json" --timeout "$san_timeout" "${extra_args[@]}"
            # A race count of 0 is only claimed when the run phase executed
            # targets and every one of them exited 0 (halt_on_error=1).
            races_field="\"NODATA:sweep-not-clean\""
            if [[ -f "$tsan_json" ]] && [[ "$(san_summary_number "$tsan_json" total)" -gt 0 ]] && \
               [[ "$(san_summary_number "$tsan_json" failed)" == 0 ]] && \
               [[ "$(san_summary_number "$tsan_json" timed_out)" == 0 ]]; then
                races_field=0
            fi
            if ((RC == 0)) && [[ "$(san_summary_status "$tsan_json")" == pass ]]; then
                write_artifact G02 tsan.json '{"exit":0,"data_races":0}'
            else
                reason=$(san_leg_reason "$tsan_json" "$RC")
                write_artifact G02 tsan.json "$(printf '{"exit":"NODATA:%s","data_races":%s}' "$(json_escape "$reason")" "$races_field")"
            fi
            write_sidecar G02 tsan.json "$cmd" "$RC" "$WALL_MS" "produced"
        fi
    fi

    # ab_ba.json
    cmd="$BUILD_DIR/test_concurrency_litmus"
    if ! have_bin "$BUILD_DIR/test_concurrency_litmus"; then
        nodata_artifact G02 ab_ba.json "binary-missing:$BUILD_DIR/test_concurrency_litmus" "$cmd"
    else
        log=$(log_path G02 ab_ba.json)
        run_cmd "$TIMEOUT_NORMAL" "$log" "$BUILD_DIR/test_concurrency_litmus"
        if grep -q 'FAIL: AB-BA negative control' "$log"; then
            write_artifact G02 ab_ba.json '{"caught":false}'
            write_sidecar G02 ab_ba.json "$cmd" "$RC" "$WALL_MS" "produced"
        elif ((RC == 0)) && grep -q 'TEST_LOCK_ORDER_POSITIVE_CONTROL_PASS' "$log"; then
            write_artifact G02 ab_ba.json '{"caught":true}'
            write_sidecar G02 ab_ba.json "$cmd" "$RC" "$WALL_MS" "produced"
        else
            nodata_artifact G02 ab_ba.json "abba-outcome-not-classifiable:rc=$RC" "$cmd" "$RC" "$WALL_MS"
        fi
    fi
}

produce_g03() {
    local cmd log
    cmd="$BUILD_DIR/cyber self-check --json"
    if ! have_bin "$BUILD_DIR/cyber"; then
        nodata_artifact G03 self_check.json "binary-missing:$BUILD_DIR/cyber" "$cmd"
        return
    fi
    log=$(log_path G03 self_check.json)
    run_cmd "$TIMEOUT_NORMAL" "$log" "$BUILD_DIR/cyber" self-check --json
    if json_document "$log.stdout"; then
        write_artifact G03 self_check.json "$(cat "$log.stdout")"
        write_sidecar G03 self_check.json "$cmd" "$RC" "$WALL_MS" "produced"
    else
        nodata_artifact G03 self_check.json "self-check-not-json:rc=$RC" "$cmd" "$RC" "$WALL_MS"
    fi
}

produce_g04() {
    local cmd log
    # rss.txt is the *ingest path's* peak RSS, which the test measures itself
    # ([MEASURE] peak_rss_mib).  /usr/bin/time -v on the whole process would be
    # dominated by the suite's deliberate 1M-key unbounded control
    # (unbounded_set_mib ~ 348), i.e. it would measure the control, not the
    # ingest.  The raw /usr/bin/time output is kept as rss_process.txt for audit.
    cmd="$BUILD_DIR/test_ingest_streaming ([MEASURE] peak_rss_mib -> rss.txt)"
    if ! have_bin "$BUILD_DIR/test_ingest_streaming"; then
        nodata_artifact G04 ingest.json "binary-missing:$BUILD_DIR/test_ingest_streaming" "$cmd"
        nodata_artifact G04 rss.txt "binary-missing:$BUILD_DIR/test_ingest_streaming" "$cmd"
        return
    fi
    mkdir -p "$OUT_DIR/G04"
    log=$(log_path G04 ingest.json)
    # The streaming suite ingests a 50 MB database plus a deliberate 1M-key
    # unbounded control, so the 120 s normal budget kills it before it prints
    # [MEASURE] (observed rc=124).  It gets the scan budget instead.
    run_cmd "$TIMEOUT_SCAN" "$log" "$BUILD_DIR/test_ingest_streaming"
    local inc peak line body rss_kib raw yr sec
    line=$(grep -m1 '^\[MEASURE\]' "$log" || true)
    inc=$(sed -n 's/.*incremental_ms=\([0-9][0-9.]*\).*/\1/p' <<< "$line")
    peak=$(sed -n 's/.*peak_rss_mib=\([0-9][0-9.]*\).*/\1/p' <<< "$line")
    raw=$(sed -n 's/.*raw_json_blob_rows=\([0-9][0-9]*\).*/\1/p' <<< "$line")
    yr=$(sed -n 's/.*year_58000_timestamps=\([0-9][0-9]*\).*/\1/p' <<< "$line")
    sec=$(sed -n 's/.*secret_reads=\([0-9][0-9]*\).*/\1/p' <<< "$line")
    if [[ -n "$line" && -n "$inc" && -n "$raw" && -n "$yr" && -n "$sec" ]]; then
        body=$(printf '{"raw_json_blob_rows":%s,"year_58000_timestamps":%s,"secret_reads":%s,"incremental_sync_ms":%s' "$raw" "$yr" "$sec" "$inc")
        # The suite asserts FTS5 queries work; only its PASS makes that true.
        if ((RC == 0)); then body+=",\"fts5_query_ok\":true"; fi
        body+="}"
        write_artifact G04 ingest.json "$body"
        write_sidecar G04 ingest.json "$cmd" "$RC" "$WALL_MS" "produced"
    else
        nodata_artifact G04 ingest.json "measure-line-not-emitted:rc=$RC" "$cmd" "$RC" "$WALL_MS"
    fi
    if [[ -n "$peak" ]]; then
        rss_kib=$(awk -v mib="$peak" 'BEGIN { printf "%d", mib * 1024 }')
        write_artifact G04 rss.txt "$(printf '# derived from test_ingest_streaming [MEASURE] peak_rss_mib=%s (ingest path only)\nMaximum resident set size (kbytes): %s' "$peak" "$rss_kib")"
        write_sidecar G04 rss.txt "$cmd" "$RC" "$WALL_MS" "derived:test-measured-ingest-peak"
    else
        nodata_artifact G04 rss.txt "peak-rss-not-emitted:rc=$RC" "$cmd" "$RC" "$WALL_MS"
    fi
}

# G05 fixture: a workspace index that yields a MAG seed, a plan corpus and a
# GoalStore holding one row the architecture-ledger bridge already promoted.
# The bridge writes goals with source='architecture_ledger:<plan_id>'; staging
# that row is the same observable state the test fixture uses. research-phase
# only ever reads the GoalStore back (READ-ONLY), so the goal is the judge, not
# this script.
stage_g05_fixture() { # stage_g05_fixture REPO WORKSPACE_DB GOALS_DB
    local repo=$1 ws=$2 goals=$3
    mkdir -p "$repo/.cyber" "$repo/plans"
    printf '# G05 fixture corpus\n## L0 control plane\n## L5 inference\n' \
        > "$repo/plans/00-master.md"
    # One indexed symbol whose file is absent on disk: the MAG carries it as a
    # typed NoData observation, which is a real seed for ideation.
    sqlite3 "$ws" <<SQL || return 1
CREATE TABLE repos(repo_uid TEXT PRIMARY KEY, root_path TEXT NOT NULL);
CREATE TABLE files(repo_uid TEXT NOT NULL, rel_path TEXT NOT NULL,
                   language TEXT, parse_state TEXT);
CREATE TABLE symbols(symbol_uid TEXT PRIMARY KEY, repo_uid TEXT NOT NULL,
                     file TEXT NOT NULL, qname TEXT, kind TEXT, language TEXT);
CREATE TABLE edges(from_uid TEXT NOT NULL, to_uid TEXT NOT NULL,
                   relation TEXT, confidence TEXT, evidence TEXT);
INSERT INTO repos(repo_uid,root_path) VALUES('repo-g05','$repo');
INSERT INTO files(repo_uid,rel_path,language,parse_state)
  VALUES('repo-g05','src/ghost.cpp','cpp','ok');
INSERT INTO symbols(symbol_uid,repo_uid,file,qname,kind,language)
  VALUES('sym-g05','repo-g05','src/ghost.cpp','ghost::thing','function','cpp');
SQL
    # The goals schema mirrored from .cyber/goals.db (cyber::meta), plus one
    # active row carrying the bridge's promotion marker.
    sqlite3 "$goals" <<'SQL' || return 1
CREATE TABLE goals(
  id TEXT PRIMARY KEY, statement TEXT NOT NULL, master_plane TEXT, owning_plan TEXT,
  target_file TEXT, target_symbol TEXT, state TEXT NOT NULL,
  created_ns INTEGER NOT NULL DEFAULT 0, updated_ns INTEGER NOT NULL DEFAULT 0,
  source TEXT, receipt_sha TEXT, retire_reason TEXT,
  parked INTEGER NOT NULL DEFAULT 0, park_reason TEXT,
  revisions INTEGER NOT NULL DEFAULT 0, revision_budget INTEGER NOT NULL DEFAULT 3,
  expansions INTEGER NOT NULL DEFAULT 0, expansion_cap INTEGER NOT NULL DEFAULT 3,
  compile_cmd TEXT, test_cmd TEXT, bench_cmd TEXT,
  candidate_symbols TEXT, candidate_nodata TEXT,
  prerequisite_goal_id TEXT, prerequisite_of TEXT,
  prerequisite_depth INTEGER NOT NULL DEFAULT 0,
  prerequisite_done INTEGER NOT NULL DEFAULT 0,
  prerequisite_ok INTEGER NOT NULL DEFAULT 0,
  prerequisite_result TEXT, plan_nodata TEXT);
INSERT INTO goals(id,statement,state,source,target_file,target_symbol,compile_cmd,test_cmd)
  VALUES('g:arch:fixture','Bridge-promoted fixture plan','active',
         'architecture_ledger:fixture-plan','src/fixture/gap.cpp','fixture_entry',
         'make check-g05','make test-g05');
SQL
}

produce_g05() {
    local cmd log ledger="$OUT_DIR/G05/architecture_ledger.db"
    local repo="$SCRATCH/research/repo" ws="$SCRATCH/research/workspace.db"
    local goals="$repo/.cyber/goals.db"
    cmd="HOME=$SCRATCH/home $BUILD_DIR/cyber research-phase --repo $repo --workspace-db $ws --memory-db $SCRATCH/research/pm.db --ledger-db $ledger --max-sources 1 --proposer stub --json"
    if ! have_bin "$BUILD_DIR/cyber"; then
        nodata_artifact G05 research.json "binary-missing:$BUILD_DIR/cyber" "$cmd"
        nodata_artifact G05 architecture_ledger.db "binary-missing:$BUILD_DIR/cyber" "$cmd"
    elif ! command -v sqlite3 >/dev/null 2>&1; then
        nodata_artifact G05 research.json "sqlite3-missing:g05-fixture" "$cmd"
        nodata_artifact G05 architecture_ledger.db "sqlite3-missing:g05-fixture" "$cmd"
    elif ! stage_g05_fixture "$repo" "$ws" "$goals"; then
        nodata_artifact G05 research.json "fixture-staging-failed" "$cmd"
        nodata_artifact G05 architecture_ledger.db "fixture-staging-failed" "$cmd"
    else
        mkdir -p "$SCRATCH/home" "$OUT_DIR/G05"
        log=$(log_path G05 research.json)
        HOME="$SCRATCH/home" run_cmd "$TIMEOUT_SCAN" "$log" "$BUILD_DIR/cyber" research-phase \
            --repo "$repo" --workspace-db "$ws" --memory-db "$SCRATCH/research/pm.db" \
            --ledger-db "$ledger" --max-sources 1 --proposer stub --json
        if json_document "$log.stdout"; then
            # Verbatim receipt of the real PhaseResult: the G05 counters are
            # printed by the CLI from the run, never invented here.
            write_artifact G05 research.json "$(cat "$log.stdout")"
            write_sidecar G05 research.json "$cmd" "$RC" "$WALL_MS" "produced"
        else
            nodata_artifact G05 research.json "research-phase-not-json:rc=$RC" "$cmd" "$RC" "$WALL_MS"
        fi
        if [[ -s "$ledger" ]]; then
            write_sidecar G05 architecture_ledger.db "$cmd" "$RC" "$WALL_MS" "produced"
        else
            nodata_artifact G05 architecture_ledger.db "ledger-not-written:rc=$RC" "$cmd" "$RC" "$WALL_MS"
        fi
    fi
    cmd="$BUILD_DIR/test_instruction_guard --emit-json $OUT_DIR/G05"
    if ! have_bin "$BUILD_DIR/test_instruction_guard"; then
        nodata_artifact G05 injection.json "binary-missing:$BUILD_DIR/test_instruction_guard" "$cmd"
    else
        mkdir -p "$OUT_DIR/G05"
        rm -f "$OUT_DIR/G05/injection.json"
        log=$(log_path G05 injection.json)
        run_cmd "$TIMEOUT_NORMAL" "$log" "$BUILD_DIR/test_instruction_guard" --emit-json "$OUT_DIR/G05"
        # The emitter is authoritative.  If it wrote nothing, the run's own
        # [PASS] line "paraphrased injection recall is complete (measured
        # blocked/total)" is exactly the assertion of paraphrased_injection_
        # blocked, so only that measured value is derived - and only when every
        # payload was blocked.  Anything less stays absent (field-missing).
        local pi_blocked="" pi_total=""
        if [[ ! -s "$OUT_DIR/G05/injection.json" ]] && ((RC == 0)); then
            read -r pi_blocked pi_total < <(sed -n \
                's/.*\[PASS\] paraphrased injection recall is complete (measured \([0-9]*\)\/\([0-9]*\)).*/\1 \2/p' \
                "$log" | head -1) || true
        fi
        if [[ -s "$OUT_DIR/G05/injection.json" ]] && json_document "$OUT_DIR/G05/injection.json"; then
            write_sidecar G05 injection.json "$cmd" "$RC" "$WALL_MS" "produced"
        elif [[ -n "${pi_blocked:-}" && -n "${pi_total:-}" && "$pi_total" -gt 0 && "$pi_blocked" == "$pi_total" ]]; then
            write_artifact G05 injection.json '{"paraphrased_injection_blocked":true}'
            write_sidecar G05 injection.json "$cmd" "$RC" "$WALL_MS" \
                "derived:emitter-absent:printed-recall-complete=$pi_blocked/$pi_total"
        elif emitter_stale "$BUILD_DIR/test_instruction_guard" \
                "$REPO/tests/test_instruction_guard.cpp"; then
            nodata_artifact G05 injection.json \
                "emitter-binary-stale:$BUILD_DIR/test_instruction_guard:rc=$RC:rebuild-required" \
                "$cmd" "$RC" "$WALL_MS"
        else
            nodata_artifact G05 injection.json "$(not_written_reason "$log" "$RC")" "$cmd" "$RC" "$WALL_MS"
        fi
    fi
}

produce_g06() {
    local cmd log state sites sibling candidate producer mtime now age max_age updated updated_age
    local -a candidates=() rejected=()
    # provider.json: the daemon's own persisted ProviderPool evidence. cyberd
    # writes provider_runtime.json beside its control ledger (it is evidence,
    # not configuration), so the location is resolved explicitly, in order:
    #   1. CYBER_PROVIDER_RUNTIME_JSON (authoritative override: never bypassed)
    #   2. $BUILD_DIR/provider_runtime.json
    #   3. the sibling of CYBER_CONTROL_DB, when that ledger is named
    #   4. $REPO/build/provider_runtime.json
    # A file is only trusted when it is daemon-produced (producer=cyberd, the
    # measured fields present) and fresh (mtime within the max age); a stale or
    # foreign file is typed, never counted as evidence.
    max_age=${CYBER_PROVIDER_RUNTIME_MAX_AGE_S:-86400}
    case "$max_age" in ''|*[!0-9]*) max_age=86400 ;; esac
    if [[ -n "${CYBER_PROVIDER_RUNTIME_JSON:-}" ]]; then
        candidates=("$CYBER_PROVIDER_RUNTIME_JSON")
    else
        candidates=("$BUILD_DIR/provider_runtime.json")
        if [[ -n "${CYBER_CONTROL_DB:-}" ]]; then
            candidates+=("$(dirname "$CYBER_CONTROL_DB")/provider_runtime.json")
        fi
        candidates+=("$REPO/build/provider_runtime.json")
        # De-duplicate identical paths while preserving the priority order.
        local -a unique=()
        for candidate in "${candidates[@]}"; do
            local seen=0 other
            for other in "${unique[@]}"; do [[ "$other" == "$candidate" ]] && seen=1 && break; done
            ((seen)) || unique+=("$candidate")
        done
        candidates=("${unique[@]}")
    fi
    cmd="read ${candidates[*]}"
    state=""
    for candidate in "${candidates[@]}"; do
        if [[ ! -s "$candidate" ]]; then
            rejected+=("$candidate:absent")
            continue
        fi
        if ! json_document "$candidate"; then
            rejected+=("$candidate:not-json")
            continue
        fi
        producer=$(json_string_field "$candidate" producer)
        if [[ "$producer" != cyberd ]]; then
            rejected+=("$candidate:not-daemon-produced:producer=${producer:-<missing>}")
            continue
        fi
        sites=$(json_number_field "$candidate" llm_sites_via_provider_pool)
        sibling=$(json_bool_field "$candidate" sibling_retry_verified)
        updated=$(json_number_field "$candidate" updated_ns)
        if [[ -z "$sites" || -z "$sibling" || -z "$updated" ]]; then
            rejected+=("$candidate:state-file-missing-fields:llm_sites/sibling_retry/updated_ns")
            continue
        fi
        mtime=$(stat -c %Y -- "$candidate" 2>/dev/null || stat -f %m -- "$candidate" 2>/dev/null || echo 0)
        now=$(date +%s)
        age=$((now - mtime))
        if ((mtime <= 0)); then
            rejected+=("$candidate:mtime-unreadable")
            continue
        fi
        if ((age > max_age)); then
            rejected+=("$candidate:stale-mtime:age=${age}s>max=${max_age}s")
            continue
        fi
        if ((age < -300)); then
            rejected+=("$candidate:mtime-in-future:age=${age}s")
            continue
        fi
        # The embedded producer timestamp must be fresh too: a copied file can
        # carry a new mtime while its content is old.
        updated_age=$((now - updated / 1000000000))
        if ((updated_age > max_age)); then
            rejected+=("$candidate:stale-updated_ns:age=${updated_age}s>max=${max_age}s")
            continue
        fi
        if ((updated_age < -300)); then
            rejected+=("$candidate:updated_ns-in-future:age=${updated_age}s")
            continue
        fi
        state=$candidate
        break
    done
    if [[ -z "$state" ]]; then
        local reason="producer-not-wired:no-daemon-provider_runtime.json:searched="
        reason+=$(IFS=,; printf '%s' "${candidates[*]}")
        if ((${#rejected[@]})); then
            reason+=":rejected="
            reason+=$(IFS=,; printf '%s' "${rejected[*]}")
        fi
        nodata_artifact G06 provider.json "$reason" "$cmd"
    else
        write_artifact G06 provider.json \
            "$(printf '{"llm_sites_via_provider_pool":%s,"sibling_retry_verified":%s}' \
                "$sites" "$sibling")"
        write_sidecar G06 provider.json "read $state" 0 0 "produced:daemon-persisted"
    fi
    cmd="$BUILD_DIR/cyber lmstudio probe"
    if ! have_bin "$BUILD_DIR/cyber"; then
        nodata_artifact G06 lmstudio.json "binary-missing:$BUILD_DIR/cyber" "$cmd"
    else
        log=$(log_path G06 lmstudio.json)
        run_cmd "$TIMEOUT_NORMAL" "$log" "$BUILD_DIR/cyber" lmstudio probe
        local resident probe_nodata
        # `probe` enumerates *available* models (models=8); it does not report
        # which are resident.  Only an explicit residency counter is evidence
        # for the <=1-resident bar; otherwise the gate stays typed NODATA.
        resident=$(sed -n 's/.*resident_\(lmstudio_\)\?models=\([0-9][0-9]*\).*/\2/p' "$log" | head -1)
        # Plan 42: the LM Studio probe is retired and refuses with a typed
        # NODATA status.  Preserve that exact refusal instead of generic
        # failure/generic probe wording; never turn it into a pass.
        probe_nodata=$(first_failure_detail "$log")
        if ((RC == 0)) && [[ -n "$resident" ]]; then
            write_artifact G06 lmstudio.json "$(printf '{"resident_lmstudio_models":%s}' "$resident")"
            write_sidecar G06 lmstudio.json "$cmd" "$RC" "$WALL_MS" "produced"
        elif [[ "$probe_nodata" == NODATA:lmstudio-archived* ]]; then
            nodata_artifact G06 lmstudio.json "lmstudio-archived" \
                "$cmd" "$RC" "$WALL_MS"
        elif ((RC != 0)); then
            nodata_artifact G06 lmstudio.json "lmstudio-probe-failed:rc=$RC" "$cmd" "$RC" "$WALL_MS"
        else
            nodata_artifact G06 lmstudio.json "probe-emits-no-resident-count:models-is-discovery-only" \
                "$cmd" "$RC" "$WALL_MS"
        fi
    fi
    # lockouts.json: the degradation ladder measures the three lockout
    # booleans itself (23:00 sleep zone blocks the GPU, a thermal lockout
    # drains it, Rung3 runs zero network/GPU ops while doing maintenance) and
    # writes them as real JSON counts with --emit-json.  A failed suite writes
    # no artifact, so this can never be a fabricated pass.
    cmd="$BUILD_DIR/test_degradation_ladder --emit-json $OUT_DIR/G06"
    if ! have_bin "$BUILD_DIR/test_degradation_ladder"; then
        nodata_artifact G06 lockouts.json "binary-missing:$BUILD_DIR/test_degradation_ladder" "$cmd"
    else
        mkdir -p "$OUT_DIR/G06"
        rm -f "$OUT_DIR/G06/lockouts.json"
        log=$(log_path G06 lockouts.json)
        run_cmd "$TIMEOUT_NORMAL" "$log" "$BUILD_DIR/test_degradation_ladder" --emit-json "$OUT_DIR/G06"
        if ((RC == 0)) && [[ -s "$OUT_DIR/G06/lockouts.json" ]] && json_document "$OUT_DIR/G06/lockouts.json"; then
            write_sidecar G06 lockouts.json "$cmd" "$RC" "$WALL_MS" "produced"
        elif emitter_stale "$BUILD_DIR/test_degradation_ladder" \
                "$REPO/tests/test_degradation_ladder.cpp"; then
            nodata_artifact G06 lockouts.json \
                "emitter-binary-stale:$BUILD_DIR/test_degradation_ladder:rc=$RC:rebuild-required" \
                "$cmd" "$RC" "$WALL_MS"
        else
            nodata_artifact G06 lockouts.json "$(not_written_reason "$log" "$RC")" "$cmd" "$RC" "$WALL_MS"
        fi
    fi
}

produce_g07() {
    local cmd log art
    cmd="$BUILD_DIR/test_worktree_sandbox --emit-json $OUT_DIR/G07"
    if ! have_bin "$BUILD_DIR/test_worktree_sandbox"; then
        nodata_artifact G07 act.json "binary-missing:$BUILD_DIR/test_worktree_sandbox" "$cmd"
        nodata_artifact G07 merge_queue.json "binary-missing:$BUILD_DIR/test_worktree_sandbox" "$cmd"
        return
    fi
    mkdir -p "$OUT_DIR/G07"
    rm -f "$OUT_DIR/G07/act.json" "$OUT_DIR/G07/merge_queue.json"
    log=$(log_path G07 act.json)
    run_cmd "$TIMEOUT_NORMAL" "$log" "$BUILD_DIR/test_worktree_sandbox" --emit-json "$OUT_DIR/G07"
    for art in act.json merge_queue.json; do
        if [[ -s "$OUT_DIR/G07/$art" ]] && json_document "$OUT_DIR/G07/$art"; then
            write_sidecar G07 "$art" "$cmd" "$RC" "$WALL_MS" "produced"
        else
            nodata_artifact G07 "$art" "emitter-did-not-write:rc=$RC" "$cmd" "$RC" "$WALL_MS"
        fi
    done
}

produce_g08() {
    local cmd log sealed killed total fp census_nodata mut_bin hmac_bin
    local seal_ledger=${CYBER_SEAL_LEDGER:-}
    # seals.json from the seal-metrics census JSON over a REAL receipt ledger.
    # CYBER_SEAL_LEDGER names it (one or more blank-line separated verified
    # chains).  Unset is a typed absence: the census must never invent one.
    cmd="$BUILD_DIR/test_seal_metrics"
    if [[ -n "$seal_ledger" ]]; then
        cmd+=" --ledger $seal_ledger"
    fi
    if ! have_bin "$BUILD_DIR/test_seal_metrics"; then
        nodata_artifact G08 seals.json "binary-missing:$BUILD_DIR/test_seal_metrics" "$cmd"
    elif [[ -z "$seal_ledger" ]]; then
        nodata_artifact G08 seals.json \
            "census:no-live-ledger:set-CYBER_SEAL_LEDGER" "$cmd"
    else
        log=$(log_path G08 seals.json)
        run_cmd "$TIMEOUT_NORMAL" "$log" "$BUILD_DIR/test_seal_metrics" --ledger "$seal_ledger"
        sealed=$(grep -o '"sealed":[0-9]*' "$log" | head -1 | cut -d: -f2 || true)
        # The census' own typed absence (e.g. a refused chain) is the honest
        # reason; a bare "not emitted" would hide that the command explained it.
        census_nodata=$(sed -n 's/^SEAL_CENSUS NODATA:\(.*\)$/\1/p' "$log" | head -1)
        if [[ -n "$sealed" ]]; then
            write_artifact G08 seals.json "$(printf '{"p6_sealed_receipts":%s}' "$sealed")"
            write_sidecar G08 seals.json "$cmd" "$RC" "$WALL_MS" "produced"
        else
            nodata_artifact G08 seals.json "census:${census_nodata:-json-not-emitted}:rc=$RC" \
                "$cmd" "$RC" "$WALL_MS"
        fi
    fi
    # calibration.json from the verifier-of-the-verifier's measured power score.
    cmd="$BUILD_DIR/test_verifier_calibration --emit-json $OUT_DIR/G08"
    if ! have_bin "$BUILD_DIR/test_verifier_calibration"; then
        nodata_artifact G08 calibration.json \
            "binary-missing:$BUILD_DIR/test_verifier_calibration" "$cmd"
    else
        mkdir -p "$OUT_DIR/G08"
        rm -f "$OUT_DIR/G08/calibration.json"
        log=$(log_path G08 calibration.json)
        run_cmd "$TIMEOUT_NORMAL" "$log" "$BUILD_DIR/test_verifier_calibration" \
            --emit-json "$OUT_DIR/G08"
        if [[ -s "$OUT_DIR/G08/calibration.json" ]] && json_document "$OUT_DIR/G08/calibration.json"; then
            write_sidecar G08 calibration.json "$cmd" "$RC" "$WALL_MS" "produced"
        else
            nodata_artifact G08 calibration.json "emitter-did-not-write:rc=$RC" "$cmd" "$RC" "$WALL_MS"
        fi
    fi
    # mutation.json from the seeded recall line.
    mut_bin=$(resolve_bin test_seeded_mutation_recall || true)
    cmd="${mut_bin:-$BUILD_DIR/test_seeded_mutation_recall}"
    if [[ -z "$mut_bin" ]]; then
        nodata_artifact G08 mutation.json "binary-missing:$BUILD_DIR/test_seeded_mutation_recall" "$cmd"
    else
        log=$(log_path G08 mutation.json)
        run_cmd "$TIMEOUT_NORMAL" "$log" "$mut_bin"
        read -r killed total fp < <(sed -n 's/.*killed=\([0-9]*\)\/\([0-9]*\) fp=\([0-9]*\).*/\1 \2 \3/p' "$log" | head -1) || true
        if [[ -n "${killed:-}" && -n "${total:-}" ]]; then
            write_artifact G08 mutation.json \
                "$(printf '{"mutants_killed":%s,"mutants_reachable":%s}' "$killed" "$total")"
            write_sidecar G08 mutation.json "$cmd" "$RC" "$WALL_MS" "produced"
        else
            nodata_artifact G08 mutation.json "recall-line-not-emitted:rc=$RC" "$cmd" "$RC" "$WALL_MS"
        fi
    fi
    # hmac.json from the HMAC signing/custody suite's measured outcomes.
    hmac_bin=$(resolve_bin test_auth_sign || true)
    cmd="${hmac_bin:-$BUILD_DIR/test_auth_sign} --emit-json $OUT_DIR/G08"
    if [[ -z "$hmac_bin" ]]; then
        nodata_artifact G08 hmac.json "binary-missing:$BUILD_DIR/test_auth_sign" "$cmd"
    else
        mkdir -p "$OUT_DIR/G08"
        rm -f "$OUT_DIR/G08/hmac.json"
        log=$(log_path G08 hmac.json)
        run_cmd "$TIMEOUT_NORMAL" "$log" "$hmac_bin" --emit-json "$OUT_DIR/G08"
        if [[ -s "$OUT_DIR/G08/hmac.json" ]] && json_document "$OUT_DIR/G08/hmac.json"; then
            write_sidecar G08 hmac.json "$cmd" "$RC" "$WALL_MS" "produced"
        else
            nodata_artifact G08 hmac.json "emitter-did-not-write:rc=$RC" "$cmd" "$RC" "$WALL_MS"
        fi
    fi
}

produce_g09() {
    local cmd log
    cmd="$BUILD_DIR/test_self_upgrade --emit-json $OUT_DIR/G09"
    if ! have_bin "$BUILD_DIR/test_self_upgrade"; then
        nodata_artifact G09 upgrade.json "binary-missing:$BUILD_DIR/test_self_upgrade" "$cmd"
        return
    fi
    mkdir -p "$OUT_DIR/G09"
    rm -f "$OUT_DIR/G09/upgrade.json"
    log=$(log_path G09 upgrade.json)
    # The suite runs the four-leg controls (which boot the real self-check), so
    # it gets the scan budget, not the 120 s normal one.
    run_cmd "$TIMEOUT_SCAN" "$log" "$BUILD_DIR/test_self_upgrade" --emit-json "$OUT_DIR/G09"
    if [[ -s "$OUT_DIR/G09/upgrade.json" ]] && json_document "$OUT_DIR/G09/upgrade.json"; then
        write_sidecar G09 upgrade.json "$cmd" "$RC" "$WALL_MS" "produced"
    elif emitter_stale "$BUILD_DIR/test_self_upgrade" "$REPO/tests/test_self_upgrade.cpp"; then
        nodata_artifact G09 upgrade.json \
            "emitter-binary-stale:$BUILD_DIR/test_self_upgrade:rc=$RC:rebuild-required" \
            "$cmd" "$RC" "$WALL_MS"
    else
        nodata_artifact G09 upgrade.json "$(not_written_reason "$log" "$RC")" "$cmd" "$RC" "$WALL_MS"
    fi
}

produce_g10() {
    local cmd log suite_rc dotnet_bin art ui_rc ui_build t golden parity allocs scene_sha
    local cg_out probe probe_bin x11_libs
    local -a ui_tests=() ui_targets=()

    # ------------------------------------------------- Avalonia cockpit + VisionQA
    # The real headless suite (Avalonia.Headless + Skia RenderTargetBitmap) plus
    # GateArtifactEmit, which writes cockpit.json / visionqa.json with measured
    # values. The artifacts are only accepted when the whole filtered run is green:
    # a failing assert leaves a stale/absent document and this writes NODATA.
    dotnet_bin=""
    if [[ -x "$HOME/.dotnet/dotnet" ]]; then
        dotnet_bin="$HOME/.dotnet/dotnet"
    elif command -v dotnet >/dev/null 2>&1; then
        dotnet_bin=$(command -v dotnet)
    fi
    cmd="DOTNET_ROOT=\$HOME/.dotnet $dotnet_bin test gui/avalonia/Tests/TestProject.csproj --filter FullyQualifiedName~HeadlessVisionQa|FullyQualifiedName~GateArtifactEmit"
    if [[ -z "$dotnet_bin" ]]; then
        nodata_artifact G10 cockpit.json "tool-missing:dotnet" "$cmd"
        nodata_artifact G10 visionqa.json "tool-missing:dotnet" "$cmd"
    elif [[ ! -f "$REPO/gui/avalonia/Tests/TestProject.csproj" ]]; then
        nodata_artifact G10 cockpit.json "prerequisite-missing:$REPO/gui/avalonia/Tests/TestProject.csproj" "$cmd"
        nodata_artifact G10 visionqa.json "prerequisite-missing:$REPO/gui/avalonia/Tests/TestProject.csproj" "$cmd"
    else
        mkdir -p "$OUT_DIR/G10"
        rm -f "$OUT_DIR/G10/cockpit.json" "$OUT_DIR/G10/visionqa.json"
        log=$(log_path G10 visionqa.json)
        run_cmd "$TIMEOUT_BUILD" "$log" env DOTNET_ROOT="$HOME/.dotnet" \
            G10_ARTIFACT_DIR="$OUT_DIR/G10" "$dotnet_bin" test \
            "$REPO/gui/avalonia/Tests/TestProject.csproj" \
            --filter "FullyQualifiedName~HeadlessVisionQa|FullyQualifiedName~GateArtifactEmit" \
            --logger "console;verbosity=normal"
        suite_rc=$RC
        for art in cockpit.json visionqa.json; do
            if ((suite_rc == 0)) && [[ -s "$OUT_DIR/G10/$art" ]] && json_document "$OUT_DIR/G10/$art"; then
                write_sidecar G10 "$art" "$cmd" "$suite_rc" "$WALL_MS" "produced"
            else
                local detail
                detail=$(first_failure_detail "$log")
                nodata_artifact G10 "$art" \
                    "headless-suite-not-green:rc=$suite_rc${detail:+:$detail}" \
                    "$cmd" "$suite_rc" "$WALL_MS"
            fi
        done
    fi

    # ---------------------------------------------------------------- cyberui
    # Real cyberui test binaries in a private build dir, then two measured
    # counters the gate consumes: span-parity cases (callgrind call count of the
    # AVX2 kernel from the parity test's run()) and heap allocations per cockpit
    # frame (operator-new counter around the shipped render_dirty path).
    ui_build="$SCRATCH/cyberui"
    cmd="make -C gui/cyberui BUILD_DIR=$ui_build <test bins>; run each; callgrind span-parity cases; zero-alloc render probe"
    if [[ ! -f "$REPO/gui/cyberui/Makefile" ]]; then
        nodata_artifact G10 cyberui.json "prerequisite-missing:$REPO/gui/cyberui/Makefile" "$cmd"
        return
    fi
    while IFS= read -r t; do
        ui_tests+=("$t")
        ui_targets+=("$ui_build/$t")
    done < <(find "$REPO/gui/cyberui/tests" -name 'test_*.cpp' -printf '%f\n' \
                 | sed 's/\.cpp$//' | LC_ALL=C sort)
    if ((${#ui_tests[@]} == 0)); then
        nodata_artifact G10 cyberui.json "prerequisite-missing:no-cyberui-test-sources" "$cmd"
        return
    fi
    log=$(log_path G10 cyberui.json)
    run_cmd "$TIMEOUT_BUILD" "$log" make -C "$REPO/gui/cyberui" \
        BUILD_DIR="$ui_build" "${ui_targets[@]}"
    ui_rc=$RC
    if ((ui_rc == 0)); then
        for t in "${ui_tests[@]}"; do
            run_cmd "$TIMEOUT_NORMAL" "$log.$t" "$ui_build/$t"
            if ((RC != 0 && ui_rc == 0)); then
                ui_rc=$RC
            fi
        done
    fi

    # span-parity cases: callgrind call count of blend_span_avx2 from the test's
    # run() (one call per randomized case); never a literal 400.
    parity=""
    cg_out="$SCRATCH/callgrind.span_parity.out"
    if ((ui_rc == 0)) && command -v valgrind >/dev/null 2>&1 \
            && [[ -x "$ui_build/test_span_parity" ]]; then
        run_cmd "$TIMEOUT_SCAN" "$SCRATCH/cyberui.callgrind.log" valgrind \
            --tool=callgrind --callgrind-out-file="$cg_out" "$ui_build/test_span_parity"
        if ((RC == 0)) && [[ -s "$cg_out" ]]; then
            parity=$(awk '
                function id_of(s,   t) { t = s; sub(/^[a-z]*fn=\(/, "", t); sub(/\).*/, "", t); return t }
                function name_of(s,   t) { t = s; sub(/^[a-z]*fn=\([0-9]+\)[ ]?/, "", t); return t }
                /^(c?fn)=\(/ {
                    cur = id_of($0); n = name_of($0)
                    if (n != "") names[cur] = n
                    want = (names[cur] ~ /blend_span_avx2/)
                    next
                }
                want && /^calls=/ { split($0, a, "="); v = a[2] + 0; if (v > max) max = v; want = 0 }
                END { if (max > 0) print max }
            ' "$cg_out")
        fi
    fi

    # Allocations per cockpit frame: measured by overriding operator new/delete
    # around cyberui_surface_render_dirty (the documented zero-allocation path).
    allocs=""
    scene_sha=""
    probe="$SCRATCH/g10_cyberui_probe.cpp"
    probe_bin="$SCRATCH/g10_cyberui_probe"
    cat > "$probe" <<'PROBE_EOF'
// G10 cyberui probe - measures the shipped zero-allocation cockpit render path.
#include <atomic>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <new>

#include "cyberui/cyberui.h"

namespace {
std::atomic<unsigned long long> g_allocs{0};
}  // namespace

void* operator new(std::size_t n) {
    g_allocs.fetch_add(1, std::memory_order_relaxed);
    if (void* p = std::malloc(n == 0 ? 1 : n)) return p;
    throw std::bad_alloc();
}
void* operator new[](std::size_t n) { return operator new(n); }
void operator delete(void* p) noexcept { std::free(p); }
void operator delete[](void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }
void operator delete[](void* p, std::size_t) noexcept { std::free(p); }

int main() {
    const int width = 1920;
    const int height = 1080;
    CyberUIScene* scene = cyberui_scene_create(width, height);
    CyberUISurface* surface = cyberui_surface_create(width, height);
    if (scene == nullptr || surface == nullptr) {
        std::printf("probe_error=scene_or_surface_create_failed\n");
        return 2;
    }
    int rc = 0;
    rc |= cyberui_scene_add_collapsible_rail(scene, 0, 0, 320, height);
    rc |= cyberui_scene_add_dyson_canvas(scene, 320, 0, 960, 720);
    float cov[144];
    for (int i = 0; i < 144; ++i) cov[i] = static_cast<float>(((i * 37) % 101) + 1) / 101.0f;
    float pr = 0.0f;
    rc |= cyberui_scene_add_rotor12d_canvas(scene, cov, &pr);
    rc |= cyberui_scene_add_omnibox_bar(scene, nullptr);
    rc |= cyberui_scene_add_slide_up_hud(scene, 320, 720, 960, 320);
    rc |= cyberui_scene_add_glass_box_inspector(scene, 1280, 0, 640, 420);
    if (rc != 0) {
        std::printf("probe_error=scene_setup_rc=%d\n", rc);
        return 3;
    }
    unsigned int damage[CYBERUI_MAX_DAMAGE_RECTS * CYBERUI_DAMAGE_WORDS_PER_RECT];
    cyberui_surface_render_dirty(scene, surface, damage);  // warm-up: lazy first-call state

    const int frames = 200;
    unsigned long long total = 0;
    unsigned long long max_per_frame = 0;
    int min_rects = CYBERUI_MAX_DAMAGE_RECTS;
    for (int frame = 0; frame < frames; ++frame) {
        cyberui_scene_dispatch_key(scene, static_cast<unsigned int>('a' + (frame % 26)), 0);
        cyberui_scene_dispatch_key(scene, CYBERUI_KEY_DOWN, 0);
        g_allocs.store(0, std::memory_order_relaxed);
        const int rects = cyberui_surface_render_dirty(scene, surface, damage);
        const unsigned long long allocs = g_allocs.load(std::memory_order_relaxed);
        if (rects < 0) {
            std::printf("probe_error=render_dirty_rc=%d\n", rects);
            return 4;
        }
        if (rects < min_rects) min_rects = rects;
        total += allocs;
        if (allocs > max_per_frame) max_per_frame = allocs;
    }
    char digest[65] = {0};
    cyberui_surface_sha256(surface, digest);
    std::printf(
        "frames=%d allocs_total=%llu allocs_max_per_frame=%llu min_damage_rects=%d "
        "participation_ratio=%.6f scene_sha256=%s\n",
        frames, total, max_per_frame, min_rects, pr, digest);
    cyberui_surface_destroy(surface);
    cyberui_scene_destroy(scene);
    return 0;
}
PROBE_EOF
    if ((ui_rc == 0)) && command -v g++ >/dev/null 2>&1 \
            && [[ -f "$ui_build/libcyberui.a" ]]; then
        x11_libs=$(pkg-config --libs x11 2>/dev/null || echo -lX11)
        # shellcheck disable=SC2086  # x11_libs is a linker flag list
        run_cmd "$TIMEOUT_BUILD" "$SCRATCH/cyberui.probe.build.log" g++ -std=c++23 -O2 \
            -I "$REPO/gui/cyberui/include" "$probe" "$ui_build/libcyberui.a" \
            $x11_libs -pthread -o "$probe_bin"
        if ((RC == 0)); then
            run_cmd "$TIMEOUT_NORMAL" "$SCRATCH/cyberui.probe.run.log" "$probe_bin"
            if ((RC == 0)); then
                allocs=$(sed -n 's/.*allocs_max_per_frame=\([0-9][0-9]*\).*/\1/p' \
                    "$SCRATCH/cyberui.probe.run.log" | head -1)
                scene_sha=$(sed -n 's/.*scene_sha256=\([0-9a-f]\{64\}\).*/\1/p' \
                    "$SCRATCH/cyberui.probe.run.log" | head -1)
            fi
        fi
    fi

    golden=$(sed -n 's/^golden sha256: \([0-9a-f]\{64\}\).*/\1/p' \
        "$log.test_golden" 2>/dev/null | head -1)
    if ((ui_rc == 0)) && [[ -n "$parity" && -n "$allocs" && -n "$golden" ]]; then
        write_artifact G10 cyberui.json \
            "$(printf '{"cyberui_parity_cases":%s,"cyberui_allocs_per_frame":%s,"cyberui_golden_sha256":"%s","cyberui_scene_sha256":"%s"}' \
                "$parity" "$allocs" "$golden" "${scene_sha:-NODATA:no-scene-digest}")"
        write_sidecar G10 cyberui.json "$cmd" "$ui_rc" "$WALL_MS" "produced"
    else
        nodata_artifact G10 cyberui.json \
            "cyberui-counters-not-measured:rc=$ui_rc:parity=${parity:-none}:allocs=${allocs:-none}:golden=${golden:+present}" \
            "$cmd" "$ui_rc" "$WALL_MS"
    fi
}

produce_g11() {
    local cmd log art
    cmd="$BUILD_DIR/test_mcp_and_chat --emit-json $OUT_DIR/G11"
    if ! have_bin "$BUILD_DIR/test_mcp_and_chat"; then
        nodata_artifact G11 chat.json "binary-missing:$BUILD_DIR/test_mcp_and_chat" "$cmd"
        nodata_artifact G11 mcp.json "binary-missing:$BUILD_DIR/test_mcp_and_chat" "$cmd"
        return
    fi
    mkdir -p "$OUT_DIR/G11"
    rm -f "$OUT_DIR/G11/chat.json" "$OUT_DIR/G11/mcp.json"
    log=$(log_path G11 chat.json)
    run_cmd "$TIMEOUT_NORMAL" "$log" "$BUILD_DIR/test_mcp_and_chat" --emit-json "$OUT_DIR/G11"
    for art in chat.json mcp.json; do
        if [[ -s "$OUT_DIR/G11/$art" ]] && json_document "$OUT_DIR/G11/$art"; then
            write_sidecar G11 "$art" "$cmd" "$RC" "$WALL_MS" "produced"
        else
            nodata_artifact G11 "$art" "emitter-did-not-write:rc=$RC" "$cmd" "$RC" "$WALL_MS"
        fi
    done
}

produce_g12() {
    local cmd log holdout untrained dim2 dim3
    cmd="$BUILD_DIR/test_egraph_and_modellab"
    if ! have_bin "$BUILD_DIR/test_egraph_and_modellab"; then
        nodata_artifact G12 model_lab.json "binary-missing:$BUILD_DIR/test_egraph_and_modellab" "$cmd"
    else
        log=$(log_path G12 model_lab.json)
        run_cmd "$TIMEOUT_NORMAL" "$log" "$BUILD_DIR/test_egraph_and_modellab"
        read -r holdout untrained < <(sed -n \
            's/.*weight-retention: heldout=\([0-9.]*\) untrained=\([0-9.]*\).*/\1 \2/p' "$log" | head -1) || true
        if [[ -n "${holdout:-}" && -n "${untrained:-}" ]]; then
            write_artifact G12 model_lab.json \
                "$(printf '{"model_lab_holdout_bpb":%s,"model_lab_untrained_control_bpb":%s}' "$holdout" "$untrained")"
            write_sidecar G12 model_lab.json "$cmd" "$RC" "$WALL_MS" "produced"
        else
            nodata_artifact G12 model_lab.json "weight-retention-line-not-emitted:rc=$RC" "$cmd" "$RC" "$WALL_MS"
        fi
    fi
    # proof.json (z3 identity / n=25 refutation / N18 dimensional gate).
    cmd="$BUILD_DIR/test_egraph_and_modellab --emit-json $OUT_DIR/G12"
    if ! have_bin "$BUILD_DIR/test_egraph_and_modellab"; then
        nodata_artifact G12 proof.json "binary-missing:$BUILD_DIR/test_egraph_and_modellab" "$cmd"
    else
        mkdir -p "$OUT_DIR/G12"
        rm -f "$OUT_DIR/G12/proof.json"
        log=$(log_path G12 proof.json)
        run_cmd "$TIMEOUT_NORMAL" "$log" "$BUILD_DIR/test_egraph_and_modellab" --emit-json "$OUT_DIR/G12"
        if [[ -s "$OUT_DIR/G12/proof.json" ]] && json_document "$OUT_DIR/G12/proof.json"; then
            write_sidecar G12 proof.json "$cmd" "$RC" "$WALL_MS" "produced"
        elif emitter_stale "$BUILD_DIR/test_egraph_and_modellab" \
                "$REPO/tests/test_egraph_and_modellab.cpp"; then
            nodata_artifact G12 proof.json \
                "emitter-binary-stale:$BUILD_DIR/test_egraph_and_modellab:rc=$RC:rebuild-required" \
                "$cmd" "$RC" "$WALL_MS"
        else
            nodata_artifact G12 proof.json "$(not_written_reason "$log" "$RC")" "$cmd" "$RC" "$WALL_MS"
        fi
    fi
    # dims.json (measured 2-D/3-D effective-dimension controls).
    cmd="$BUILD_DIR/test_substrate12d --emit-json $OUT_DIR/G12"
    if ! have_bin "$BUILD_DIR/test_substrate12d"; then
        nodata_artifact G12 dims.json "binary-missing:$BUILD_DIR/test_substrate12d" "$cmd"
    else
        mkdir -p "$OUT_DIR/G12"
        rm -f "$OUT_DIR/G12/dims.json"
        log=$(log_path G12 dims.json)
        run_cmd "$TIMEOUT_NORMAL" "$log" "$BUILD_DIR/test_substrate12d" --emit-json "$OUT_DIR/G12"
        # The emitter is authoritative.  When it wrote nothing, the probe still
        # prints the measured controls ("effective-dim: 2d=.. 3d=.."); derive
        # exactly those two printed numbers and nothing else.
        dim2="" dim3=""
        if [[ ! -s "$OUT_DIR/G12/dims.json" ]] && ((RC == 0)); then
            dim2=$(sed -n 's/.*effective-dim: 2d=\([0-9][0-9.]*\).*/\1/p' "$log" | head -1)
            dim3=$(sed -n 's/.*effective-dim: 2d=[0-9][0-9.]* 3d=\([0-9][0-9.]*\).*/\1/p' "$log" | head -1)
        fi
        if [[ -s "$OUT_DIR/G12/dims.json" ]] && json_document "$OUT_DIR/G12/dims.json"; then
            write_sidecar G12 dims.json "$cmd" "$RC" "$WALL_MS" "produced"
        elif [[ -n "${dim2:-}" && -n "${dim3:-}" ]]; then
            write_artifact G12 dims.json \
                "$(printf '{"effective_dim_2d":%s,"effective_dim_3d":%s}' "$dim2" "$dim3")"
            write_sidecar G12 dims.json "$cmd" "$RC" "$WALL_MS" \
                "derived:emitter-absent:printed-effective-dim"
        elif emitter_stale "$BUILD_DIR/test_substrate12d" "$REPO/tests/test_substrate12d.cpp"; then
            nodata_artifact G12 dims.json \
                "emitter-binary-stale:$BUILD_DIR/test_substrate12d:rc=$RC:rebuild-required" \
                "$cmd" "$RC" "$WALL_MS"
        else
            nodata_artifact G12 dims.json "$(not_written_reason "$log" "$RC")" "$cmd" "$RC" "$WALL_MS"
        fi
    fi
}

produce_g13() {
    local cmd log art langs rss_kib lin_bin entropy_bin
    # lsp.json + promotion.json: the CW_30_30 registry probe emits both after a
    # clean run (six-language RSS-capped dispatch + name-only main precision).
    cmd="$BUILD_DIR/test_workspace_lsp --case zero_name_only_main_and_6lang_rss_cap --emit-json $OUT_DIR/G13"
    if ! have_bin "$BUILD_DIR/test_workspace_lsp"; then
        nodata_artifact G13 lsp.json "binary-missing:$BUILD_DIR/test_workspace_lsp" "$cmd"
        nodata_artifact G13 promotion.json "binary-missing:$BUILD_DIR/test_workspace_lsp" "$cmd"
    else
        mkdir -p "$OUT_DIR/G13"
        rm -f "$OUT_DIR/G13/lsp.json" "$OUT_DIR/G13/promotion.json"
        log=$(log_path G13 lsp.json)
        run_cmd "$TIMEOUT_SCAN" "$log" "$BUILD_DIR/test_workspace_lsp" \
            --case zero_name_only_main_and_6lang_rss_cap --emit-json "$OUT_DIR/G13"
        # The emitter is authoritative.  When it wrote no lsp.json, the run's
        # own measured lines still carry exactly two contract fields:
        #   [6lang] languages=N ...            -> lsp_langs
        #   [6lang] capped-run peak-child-rss-kib=N -> lsp_child_rss_bytes
        # The RSS unit is the documented KiB -> bytes conversion, nothing else.
        langs="" rss_kib=""
        if [[ ! -s "$OUT_DIR/G13/lsp.json" ]] && ((RC == 0)); then
            langs=$(sed -n 's/^\[6lang\] languages=\([0-9][0-9]*\).*/\1/p' "$log" | head -1)
            rss_kib=$(sed -n 's/.*peak-child-rss-kib=\([0-9][0-9]*\).*/\1/p' "$log" | head -1)
        fi
        for art in lsp.json promotion.json; do
            if [[ -s "$OUT_DIR/G13/$art" ]] && json_document "$OUT_DIR/G13/$art"; then
                write_sidecar G13 "$art" "$cmd" "$RC" "$WALL_MS" "produced"
            elif [[ "$art" == lsp.json && -n "${langs:-}" && -n "${rss_kib:-}" ]]; then
                write_artifact G13 lsp.json "$(printf \
                    '{"lsp_langs":%s,"lsp_child_rss_bytes":%s}' "$langs" "$((rss_kib * 1024))")"
                write_sidecar G13 lsp.json "$cmd" "$RC" "$WALL_MS" \
                    "derived:emitter-absent:printed-6lang-counters"
            else
                nodata_artifact G13 "$art" "emitter-did-not-write:rc=$RC" "$cmd" "$RC" "$WALL_MS"
            fi
        done
    fi
    # linear_gate.json: the clock-free linear-work gate's own summary.
    lin_bin=$(resolve_bin test_linear_work || true)
    cmd="${lin_bin:-$BUILD_DIR/test_linear_work}"
    if [[ -z "$lin_bin" ]]; then
        nodata_artifact G13 linear_gate.json "binary-missing:$BUILD_DIR/test_linear_work" "$cmd"
    else
        log=$(log_path G13 linear_gate.json)
        run_cmd "$TIMEOUT_SCAN" "$log" "$lin_bin"
        local line lw
        line=$(grep -E '^\{"test":"linear_work"' "$log" | tail -1 || true)
        lw=$(sed -n 's/.*"linear_work_gate_passed":\(true\|false\).*/\1/p' <<< "$line")
        if [[ -n "$lw" ]]; then
            write_artifact G13 linear_gate.json "$(printf '{"linear_work_gate_passed":%s}' "$lw")"
            write_sidecar G13 linear_gate.json "$cmd" "$RC" "$WALL_MS" "produced"
        else
            nodata_artifact G13 linear_gate.json "summary-json-not-emitted:rc=$RC" "$cmd" "$RC" "$WALL_MS"
        fi
    fi
    # ymm.json: the shipped loop-scoped %ymm audit.  Only its PASS is a
    # measurement of scalar control ymm; a RED/NODATA is a typed absence (a RED
    # can be an allowlist staleness with scalar_ymm=0, which must not pass).
    cmd="$REPO/scripts/verify/ymm_audit.sh --build-dir $BUILD_DIR --json"
    if [[ ! -x "$REPO/scripts/verify/ymm_audit.sh" ]]; then
        nodata_artifact G13 ymm.json "script-missing:$REPO/scripts/verify/ymm_audit.sh" "$cmd"
    else
        log=$(log_path G13 ymm.json)
        run_cmd "$TIMEOUT_SCAN" "$log" "$REPO/scripts/verify/ymm_audit.sh" \
            --build-dir "$BUILD_DIR" --receipt "$SCRATCH/ymm_audit_receipt.json" --json
        local status scalar
        status=$(sed -n 's/.*"status": *"\([A-Z]*\)".*/\1/p' "$log.stdout" | tail -1)
        scalar=$(sed -n 's/.*"scalar_ymm": *\([0-9]*\).*/\1/p' "$log.stdout" | tail -1)
        if [[ "$status" == PASS && -n "$scalar" ]]; then
            write_artifact G13 ymm.json "$(printf '{"scalar_ymm_instructions":%s}' "$scalar")"
            write_sidecar G13 ymm.json "$cmd" "$RC" "$WALL_MS" "produced"
        else
            nodata_artifact G13 ymm.json "ymm-audit-not-pass:status=${status:-none}:rc=$RC" \
                "$cmd" "$RC" "$WALL_MS"
        fi
    fi
    # entropy.json: built-only module census.
    entropy_bin=$(resolve_bin test_entropy_ratchet || true)
    cmd="${entropy_bin:-$BUILD_DIR/test_entropy_ratchet} $REPO"
    if [[ -z "$entropy_bin" ]]; then
        nodata_artifact G13 entropy.json "binary-missing:$BUILD_DIR/test_entropy_ratchet" "$cmd"
    else
        log=$(log_path G13 entropy.json)
        run_cmd "$TIMEOUT_SCAN" "$log" "$entropy_bin" "$REPO"
        local built
        built=$(sed -n 's/^built_only_module_count=\([0-9]*\).*/\1/p' "$log" | head -1)
        if [[ -n "$built" ]]; then
            write_artifact G13 entropy.json "$(printf '{"built_only_module_count":%s}' "$built")"
            write_sidecar G13 entropy.json "$cmd" "$RC" "$WALL_MS" "produced"
        else
            nodata_artifact G13 entropy.json "scan-counter-not-emitted:rc=$RC" "$cmd" "$RC" "$WALL_MS"
        fi
    fi
}

produce_g14() {
    local cmd log passed total killed total_mut fp
    local contracts_bin=${CYBER_CONTRACTS_BIN:-$BUILD_DIR/cyber}
    local hpass hred hnodata
    cmd="$REPO/scripts/verify/hostile_redteam_audit.sh --root $REPO --build-dir $BUILD_DIR --json"
    if [[ ! -x "$REPO/scripts/verify/hostile_redteam_audit.sh" ]]; then
        nodata_artifact G14 hostile.json "script-missing:$REPO/scripts/verify/hostile_redteam_audit.sh" "$cmd"
    else
        log=$(log_path G14 hostile.json)
        run_cmd "$TIMEOUT_HOSTILE" "$log" "$REPO/scripts/verify/hostile_redteam_audit.sh" \
            --root "$REPO" --build-dir "$BUILD_DIR" --json
        # The audit's exit code is the hostile gate measurement (0 = all passed).
        # The leg counters are the audit's own JSON, quoted into the sidecar.
        hpass=$(sed -n 's/.*"pass": *\([0-9][0-9]*\).*/\1/p' "$log.stdout" | head -1)
        hred=$(sed -n 's/.*"red": *\([0-9][0-9]*\).*/\1/p' "$log.stdout" | head -1)
        hnodata=$(sed -n 's/.*"nodata": *\([0-9][0-9]*\).*/\1/p' "$log.stdout" | head -1)
        write_artifact G14 hostile.json "$(printf '{"hostile_redteam_exit":%s}' "$RC")"
        write_sidecar G14 hostile.json "$cmd" "$RC" "$WALL_MS" \
            "produced:pass=${hpass:-?}:red=${hred:-?}:nodata=${hnodata:-?}"
    fi
    cmd="$contracts_bin contracts verify --require-fresh-sha --build-dir $BUILD_DIR --json"
    if ! have_bin "$contracts_bin"; then
        nodata_artifact G14 contracts.json "binary-missing:$contracts_bin" "$cmd"
    else
        log=$(log_path G14 contracts.json)
        run_cmd "$TIMEOUT_SCAN" "$log" "$contracts_bin" contracts verify --require-fresh-sha --build-dir "$BUILD_DIR" --json
        passed=$(json_number_field "$log.stdout" passed)
        total=$(json_number_field "$log.stdout" total)
        local fresh_ok required fingerprinted stale fresh_sha
        fresh_ok=$(json_bool_field "$log.stdout" ok)
        required=$(sed -n 's/.*"freshness":{"required":\(true\|false\).*/\1/p' "$log.stdout" | head -1)
        fingerprinted=$(sed -n 's/.*"fingerprinted_probes":\([0-9][0-9]*\).*/\1/p' "$log.stdout" | head -1)
        stale=$(sed -n 's/.*"stale_artifacts":\([0-9][0-9]*\).*/\1/p' "$log.stdout" | head -1)
        fresh=$(sed -n 's/.*"fresh_artifacts":\([0-9][0-9]*\).*/\1/p' "$log.stdout" | head -1)
        if [[ -n "$passed" && -n "$total" ]]; then
            # contracts_fresh_sha is the freshness verdict, never a guess: it is
            # true only when the CLI actually reported freshness as required, the
            # verify run was clean, and no artifact was found stale. A run that
            # did not report freshness stays typed NODATA for the gate.
            if [[ "$required" == true && "$fresh_ok" == true && "${stale:-1}" == 0 ]]; then
                fresh_sha=true
            elif [[ "$required" == true ]]; then
                fresh_sha=false
            else
                fresh_sha="NODATA:freshness-not-reported"
            fi
            write_artifact G14 contracts.json \
                "$(printf '{"contracts_passed":%s,"contracts_total":%s,"contracts_fresh_sha":%s,"contracts_fingerprinted_probes":%s,"contracts_stale_artifacts":%s,"contracts_fresh_artifacts":%s,"contracts_binary":"%s"}' \
                    "$passed" "$total" "$fresh_sha" "${fingerprinted:-0}" "${stale:-0}" "${fresh:-0}" \
                    "$(json_escape "$contracts_bin")")"
            write_sidecar G14 contracts.json "$cmd" "$RC" "$WALL_MS" "produced"
        else
            nodata_artifact G14 contracts.json "contracts-report-not-emitted:rc=$RC" "$cmd" "$RC" "$WALL_MS"
        fi
    fi
    cmd="$BUILD_DIR/test_seeded_mutation_recall"
    if ! have_bin "$BUILD_DIR/test_seeded_mutation_recall"; then
        nodata_artifact G14 seeded_mutation.json "binary-missing:$BUILD_DIR/test_seeded_mutation_recall" "$cmd"
    else
        log=$(log_path G14 seeded_mutation.json)
        run_cmd "$TIMEOUT_NORMAL" "$log" "$BUILD_DIR/test_seeded_mutation_recall"
        read -r killed total_mut fp < <(sed -n \
            's/.*killed=\([0-9]*\)\/\([0-9]*\) fp=\([0-9]*\).*/\1 \2 \3/p' "$log" | head -1) || true
        if [[ -n "${killed:-}" && -n "${total_mut:-}" && -n "${fp:-}" ]]; then
            write_artifact G14 seeded_mutation.json \
                "$(printf '{"seeded_mutation_recall":%s,"seeded_mutation_total":%s,"mutation_false_positives":%s}' "$killed" "$total_mut" "$fp")"
            write_sidecar G14 seeded_mutation.json "$cmd" "$RC" "$WALL_MS" "produced"
        else
            nodata_artifact G14 seeded_mutation.json "recall-line-not-emitted:rc=$RC" "$cmd" "$RC" "$WALL_MS"
        fi
    fi
}

produce_gate() {
    case "$1" in
        G01) produce_g01 ;;
        G02) produce_g02 ;;
        G03) produce_g03 ;;
        G04) produce_g04 ;;
        G05) produce_g05 ;;
        G06) produce_g06 ;;
        G07) produce_g07 ;;
        G08) produce_g08 ;;
        G09) produce_g09 ;;
        G10) produce_g10 ;;
        G11) produce_g11 ;;
        G12) produce_g12 ;;
        G13) produce_g13 ;;
        G14) produce_g14 ;;
    esac
}

# --------------------------------------------------------------------- main

print_table() {
    local gate line art mode command
    printf 'gate  artifact                    mode       command\n'
    printf '%s\n' '----  --------------------------  ---------  -----------------------------------------'
    for gate in "${GATES[@]}"; do
        selected "$gate" || continue
        while IFS='|' read -r art mode command; do
            printf '%-4s  %-26s  %-9s  %s\n' "$gate" "$art" "$mode" "$command"
        done < <(plan_gate "$gate")
    done
}

if [[ "$MODE" == dry-run ]]; then
    printf 'PRODUCE_GATE_ARTIFACTS dry-run repo=%s build=%s out=%s heavy=%s\n' \
        "$REPO" "$BUILD_DIR" "$OUT_DIR" "$HEAVY"
    print_table
    printf '\nnothing executed (use --run)\n'
    exit 0
fi

mkdir -p "$OUT_DIR"
printf 'PRODUCE_GATE_ARTIFACTS run repo=%s build=%s out=%s heavy=%s jobs=%s\n' \
    "$REPO" "$BUILD_DIR" "$OUT_DIR" "$HEAVY" "$JOBS"

GATE_NONZERO=0
for gate in "${GATES[@]}"; do
    selected "$gate" || continue
    printf '[%s] producing...\n' "$gate"
    produce_gate "$gate"
done

# Preserve every non-zero producer rc: never swallow it into a zero exit.
if ((${#RUN_SIDECARS[@]} > 0)); then
    for sidecar in "${RUN_SIDECARS[@]}"; do
        rc=$(sed -n 's/.*"rc":\(-\?[0-9][0-9]*\).*/\1/p' "$sidecar" | head -1)
        if [[ -n "$rc" ]] && ((rc != 0)); then
            GATE_NONZERO=1
            printf 'PRODUCER_RC_NONZERO %s rc=%s\n' "$(basename "$sidecar")" "$rc"
        fi
    done
fi

printf 'PRODUCE_GATE_ARTIFACTS: artifacts=%s sidecars=%s non-zero-rc=%s\n' \
    "$(find "$OUT_DIR" -mindepth 2 -maxdepth 2 -type f ! -path '*/sidecars/*' ! -path '*/logs/*' | wc -l)" \
    "$(find "$OUT_DIR/sidecars" -type f 2>/dev/null | wc -l)" "$GATE_NONZERO"
EXIT_CODE=0
if ((GATE_NONZERO)); then EXIT_CODE=2; fi
exit "$EXIT_CODE"
