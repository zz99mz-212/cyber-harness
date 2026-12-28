#!/usr/bin/env bash
# build_plan40_resumable_bench.sh - derive + build the resumable Plan 40 bench.
#
# The original benchmarks/eval_v2/live_local_bench.cpp is never modified. This
# script applies a deterministic patch (append/resume/shard only; prompts,
# stages, grading and row sealing untouched) and compiles the result into a
# private output dir, linking the already-built libcyber_harness.so read-only.
#
# Usage: build_plan40_resumable_bench.sh [--repo DIR] [--out-dir DIR]
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${PLAN40_BENCH_OUT:-/tmp/opencode/w13_plan40}"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo) REPO="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    -h|--help) echo "Usage: $0 [--repo DIR] [--out-dir DIR]"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[[ -f "$REPO/build/libcyber_harness.so" ]] || { echo "ERROR: $REPO/build/libcyber_harness.so missing (build the library first)" >&2; exit 2; }
mkdir -p "$OUT_DIR/src" "$OUT_DIR/bin"
python3 - "$REPO/benchmarks/eval_v2/live_local_bench.cpp" \
    "$OUT_DIR/src/live_local_bench_resumable.cpp" <<'PYEOF'
#!/usr/bin/env python3
"""Derive a resumable, shardable, crash-safe copy of live_local_bench.cpp.

The original file is never modified. The derived file keeps every prompt,
stage, grading and sealing code path byte-identical; it only adds:
  --task-offset N     skip the first N manifest-ordered tasks
  --shard-index I     with --shard-count N, run tasks where idx %% N == I
  --resume PATH       skip (task_id, stage) rows already sealed with status OK
  --append-rows       append each sealed row to <out-dir>/ablation_ladder.jsonl
                      immediately (O_APPEND + fdatasync) instead of buffering
                      all rows until process exit
"""
import sys

SRC = sys.argv[1]
DST = sys.argv[2]
text = open(SRC, encoding="utf-8").read()
orig = text


def sub(old, new, count=1):
    global text
    assert text.count(old) == count, f"anchor count {text.count(old)} != {count}: {old[:120]!r}"
    text = text.replace(old, new, count)


# 1. includes
sub("#include <random>\n", "#include <random>\n#include <set>\n")
sub("#include <netdb.h>\n", "#include <fcntl.h>\n#include <netdb.h>\n")

# 2. config fields
sub(
    """    std::vector<ManifestTask> manifest_tasks;
};
""",
    """    std::vector<ManifestTask> manifest_tasks;
    std::size_t task_offset  = 0;
    int         shard_index  = 0;
    int         shard_count  = 1;
    std::string resume_path;
    bool        append_rows  = false;
};
""",
)

# 3. usage
sub(
    """        "  --plan-ablation                                           emit deterministic offline ablation plan JSONL (no network/live model)\\n"
""",
    """        "  --plan-ablation                                           emit deterministic offline ablation plan JSONL (no network/live model)\\n"
        "  --task-offset <N>                                         skip first N manifest-ordered tasks (resume sharding)\\n"
        "  --shard-index <I> --shard-count <N>                        run only tasks with index %% N == I\\n"
        "  --resume <jsonl>                                          skip (task_id, stage) rows already sealed OK\\n"
        "  --append-rows                                             append every sealed row durably as it completes\\n"
""",
)

# 4. durable append + resume helpers, before timestamp helper
sub(
    """std::string timestamp_iso8601_utc() {
""",
    """/* Resume support: a (task_id, stage) pair is complete only when a sealed row
 * with status OK is present. Non-OK rows are retried on resume; the final
 * merged JSONL keeps the last row per pair. A trailing partial line (crash
 * mid-write) is ignored. */
std::set<std::pair<std::string, std::string>> load_completed_rows(const std::string& path) {
    std::set<std::pair<std::string, std::string>> done;
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) return done;
    std::string line;
    while (std::getline(ifs, line)) {
        if (line.empty() || line.back() != '}') continue;
        const auto pr = cyber::json::parse(line);
        if (!pr.ok || pr.value.kind != cyber::json::Value::Kind::Object) continue;
        std::string task_id, stage, status;
        if (!cyber::json::read_string(pr.value, "task_id", &task_id)) continue;
        if (!cyber::json::read_string(pr.value, "stage", &stage)) continue;
        if (!cyber::json::read_string(pr.value, "status", &status)) continue;
        if (task_id.empty() || stage.empty()) continue;
        if (status == "OK") done.emplace(task_id, stage);
    }
    return done;
}

bool append_row_durable(const std::string& path, const std::string& line) {
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd < 0) {
        std::fprintf(stderr, "ERROR: cannot open append target %s: %s\\n",
                     path.c_str(), std::strerror(errno));
        return false;
    }
    const std::string payload = line + "\\n";
    std::size_t off = 0;
    while (off < payload.size()) {
        const ssize_t n = ::write(fd, payload.data() + off, payload.size() - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            std::fprintf(stderr, "ERROR: append write failed %s: %s\\n",
                         path.c_str(), std::strerror(errno));
            ::close(fd);
            return false;
        }
        off += static_cast<std::size_t>(n);
    }
    (void)::fdatasync(fd);
    ::close(fd);
    return true;
}

std::string timestamp_iso8601_utc() {
""",
)

# 5. CLI parsing
sub(
    """        } else {
            std::fprintf(stderr, "ERROR: unknown argument: %.*s\\n",
""",
    """        } else if (arg == "--task-offset") {
            const long v = std::strtol(need_val("--task-offset"), nullptr, 10);
            if (v < 0) {
                std::fprintf(stderr, "ERROR: --task-offset must be >= 0\\n");
                return 2;
            }
            cfg.task_offset = static_cast<std::size_t>(v);
        } else if (arg == "--shard-index") {
            cfg.shard_index = static_cast<int>(std::strtol(need_val("--shard-index"), nullptr, 10));
        } else if (arg == "--shard-count") {
            cfg.shard_count = static_cast<int>(std::strtol(need_val("--shard-count"), nullptr, 10));
        } else if (arg == "--resume") {
            cfg.resume_path = need_val("--resume");
        } else if (arg == "--append-rows") {
            cfg.append_rows = true;
        } else {
            std::fprintf(stderr, "ERROR: unknown argument: %.*s\\n",
""",
)

# 6. validate shard args after suite validation
sub(
    """    if (check_manifest_only) {
""",
    """    if (cfg.shard_count < 1 || cfg.shard_index < 0 || cfg.shard_index >= cfg.shard_count) {
        std::fprintf(stderr, "ERROR: invalid shard %d/%d\\n", cfg.shard_index, cfg.shard_count);
        return 2;
    }

    if (check_manifest_only) {
""",
)

# 7. ablation loop: panel filtering + resume + durable append
sub(
    """    const std::vector<AbTask>& panel = resolved.panel;

    for (const auto& model : models) {
""",
    """    const std::vector<AbTask>& panel = resolved.panel;

    /* Shard/offset selection preserves manifest order and each task's original
     * panel index (ti), so prompts and session ids are identical to a
     * single-process run. */
    std::vector<std::pair<AbTask, std::size_t>> run_list;
    run_list.reserve(panel.size());
    for (std::size_t i = 0; i < panel.size(); ++i) {
        if (i < cfg.task_offset) continue;
        if (cfg.shard_count > 1 &&
            (i % static_cast<std::size_t>(cfg.shard_count)) !=
                static_cast<std::size_t>(cfg.shard_index)) {
            continue;
        }
        run_list.emplace_back(panel[i], i);
    }
    std::set<std::pair<std::string, std::string>> completed;
    if (!cfg.resume_path.empty()) {
        completed = load_completed_rows(cfg.resume_path);
        std::fprintf(stderr, "[ablation] resume=%s completed_task_stages=%zu\\n",
                     cfg.resume_path.c_str(), completed.size());
    }
    const std::string append_path = cfg.out_dir + "/ablation_ladder.jsonl";

    for (const auto& model : models) {
""",
)

sub(
    """        for (std::size_t ti = 0; ti < panel.size(); ++ti) {
            const auto& task = panel[ti];
            for (const auto& step : kAblationLadder) {
                cyber::control::CognitiveTurnRequest req;
""",
    """        for (const auto& run_entry : run_list) {
            const std::size_t ti = run_entry.second;
            const auto& task = run_entry.first;
            for (const auto& step : kAblationLadder) {
                if (completed.find({task.task_id, step.label}) != completed.end()) {
                    std::fprintf(stderr, "[ablation] skip task=%s stage=%s (resume)\\n",
                                 task.task_id.c_str(), step.label);
                    continue;
                }
                cyber::control::CognitiveTurnRequest req;
""",
)

# 8. append each sealed row (the final rows.push_back in the ablation loop)
old_push = """                    .str("firewall_verdict", tr.firewall_verdict.empty() ? "NONE" : tr.firewall_verdict);
                append_live_budget_metadata(live_row, plan40_budget, leaf_calls);
                rows.push_back(live_row.seal());"""
new_push = """                    .str("firewall_verdict", tr.firewall_verdict.empty() ? "NONE" : tr.firewall_verdict);
                append_live_budget_metadata(live_row, plan40_budget, leaf_calls);
                const std::string sealed_row = live_row.seal();
                rows.push_back(sealed_row);
                if (all_ok) completed.emplace(task.task_id, step.label);
                if (cfg.append_rows) {
                    if (!append_row_durable(append_path, sealed_row)) {
                        std::fprintf(stderr,
                                     "ERROR: durable append failed; aborting to keep a crash-safe prefix\\n");
                        return rows;
                    }
                    std::fprintf(stderr,
                                 "[ablation] row task=%s stage=%s status=%s pass=%d ptok_api=%llu lat_ms=%.1f appended\\n",
                                 task.task_id.c_str(), step.label, all_ok ? "OK" : first_err.c_str(),
                                 (passed && !leaked) ? 1 : 0,
                                 static_cast<unsigned long long>(total_prompt_tokens_api),
                                 total_latency_ms);
                }"""
sub(old_push, new_push)

# 9. do not rewrite the file at exit when appending incrementally
sub(
    """        const auto rows = run_suite_ablation(cfg);
        const std::string path = cfg.out_dir + "/ablation_ladder.jsonl";
        if (!write_jsonl_file(path, rows)) ok = false;
        else std::printf("[ablation] wrote %zu SHA-sealed rows -> %s\\n", rows.size(), path.c_str());""",
    """        const auto rows = run_suite_ablation(cfg);
        const std::string path = cfg.out_dir + "/ablation_ladder.jsonl";
        if (cfg.append_rows) {
            std::printf("[ablation] appended %zu SHA-sealed rows -> %s\\n", rows.size(), path.c_str());
        } else if (!write_jsonl_file(path, rows)) {
            ok = false;
        } else {
            std::printf("[ablation] wrote %zu SHA-sealed rows -> %s\\n", rows.size(), path.c_str());
        }""",
)

assert text != orig
open(DST, "w", encoding="utf-8").write(text)
print(f"patched {SRC} -> {DST} ({len(text)} bytes)")
PYEOF
g++ -std=c++23 -O3 -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror -fPIC \
    -I"$REPO/include" "$OUT_DIR/src/live_local_bench_resumable.cpp" \
    -L"$REPO/build" -lcyber_harness \
    -Wl,-rpath,"$REPO/build" -Wl,-rpath,/home/linuxbrew/.linuxbrew/opt/sqlite/lib \
    -ldl -lpthread -lssl -lcrypto -lsqlite3 -lz3 -lz \
    -o "$OUT_DIR/bin/live_local_bench_resumable"
echo "built $OUT_DIR/bin/live_local_bench_resumable"
