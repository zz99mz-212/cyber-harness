/* Plan 39 Wave 12 bridge WAL call-site integration tests (R53).
 *
 * Exercises the production CLI bridge handlers and llama_bridge KV save path:
 *   - `cyber loop status` reports all 27 canonical WAL tables incl.
 *     git_harness_nodes + receipts_v3 (no table-count drift).
 *   - `cyber bridge verify --db` persists a verifiable bridge_eval_receipts row
 *     through persist_bridge_eval_receipt (SHA chain + list replay).
 *   - producer == judge emits RED:PRODUCER_IS_JUDGE and writes no row.
 *   - missing WAL is typed `not-configured`, never silent success.
 *   - `cyber bridge infer` / `writeback` persist typed receipts.
 *   - `cyber bridge kv-checkpoint` persists / chains bridge_kv_checkpoints.
 *   - llama_bridge AppendOnlyKvCheckpoints WAL hook persists checkpoints when
 *     configured and preserves prior in-memory behavior when not configured.
 */

#include "cyber/bridge_certify.hpp"
#include "cyber/control.hpp"
#include "cyber/conversation.hpp"
#include "cyber/core.hpp"
#include "cyber/frontier_surface_cmds.hpp"
#include "cyber/frontier_wal.hpp"
#include "cyber/git_harness_dag.hpp"
#include "cyber/llama_bridge.hpp"
#include "harness_bin.hpp"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace fs = std::filesystem;

namespace {

int g_pass = 0;
int g_fail = 0;

#define CHECK(cond, msg)                                                           \
    do {                                                                           \
        if (!(cond)) {                                                             \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " " << (msg)  \
                      << "\n";                                                     \
            ++g_fail;                                                              \
            return false;                                                          \
        }                                                                          \
    } while (0)

struct TempDir {
    fs::path dir;
    explicit TempDir(const char* tag) {
        const auto nonce = std::chrono::steady_clock::now().time_since_epoch().count();
        dir = fs::path("/tmp/opencode/r53/build") /
              ("plan39_bridge_" + std::string(tag) + "_" + std::to_string(nonce));
        fs::create_directories(dir);
    }
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(dir, ec);
    }
    std::string db() const { return (dir / "frontier.db").string(); }
};

int run_cli(const std::vector<std::string>& args, std::string& out, std::string& err_out) {
    std::vector<std::string> storage = args;
    std::vector<char*> argv;
    argv.reserve(storage.size() + 1);
    for (auto& s : storage) argv.push_back(s.data());
    argv.push_back(nullptr);
    std::ostringstream o;
    std::ostringstream e;
    auto* old_out = std::cout.rdbuf(o.rdbuf());
    auto* old_err = std::cerr.rdbuf(e.rdbuf());
    bool handled = false;
    const int rc = cyber::cli::cmd_frontier_surface(
        static_cast<int>(storage.size()), argv.data(), &handled);
    std::cout.flush();
    std::cerr.flush();
    std::cout.rdbuf(old_out);
    std::cerr.rdbuf(old_err);
    out = o.str();
    err_out = e.str();
    return handled ? rc : -999;
}

std::string json_string_field(const std::string& json, const std::string& key) {
    const std::string needle = "\"" + key + "\":\"";
    const auto pos = json.find(needle);
    if (pos == std::string::npos) return {};
    const auto start = pos + needle.size();
    const auto end = json.find('"', start);
    if (end == std::string::npos) return {};
    return json.substr(start, end - start);
}

bool is_sha256_hex(const std::string& s) {
    if (s.size() != 64) return false;
    for (const char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

std::string find_repo_root_for_test() {
    std::vector<fs::path> starts;
    std::error_code ec;
    starts.push_back(fs::current_path(ec));
    const fs::path self = fs::read_symlink("/proc/self/exe", ec);
    if (!ec && self.has_parent_path()) starts.push_back(self.parent_path());
    for (fs::path p : starts) {
        if (p.empty()) continue;
        for (int i = 0; i < 6; ++i) {
            if (fs::is_regular_file(p / "config" / "mcp_tools.v3.json", ec) && !ec) {
                return p.string();
            }
            if (!p.has_parent_path() || p.parent_path() == p) break;
            p = p.parent_path();
        }
    }
    return {};
}

std::string resolve_mcp_bin_for_test(const std::string& repo_root) {
    if (const char* env = std::getenv("CYBER_MCP_BIN"); env != nullptr && *env != '\0') {
        return env;
    }
    std::error_code ec;
    const fs::path self = fs::read_symlink("/proc/self/exe", ec);
    if (!ec && self.has_parent_path()) {
        const fs::path sib = self.parent_path() / "cyber-mcp";
        if (fs::is_regular_file(sib, ec) && !ec) return sib.string();
    }
    if (!repo_root.empty()) {
        const fs::path b = fs::path(repo_root) / "build" / "cyber-mcp";
        if (fs::is_regular_file(b, ec) && !ec) return b.string();
    }
    return {};
}

std::string run_mcp_session(const std::string& bin, const std::string& repo_root,
                            const fs::path& scratch, const std::string& requests_jsonl) {
    const fs::path req = scratch / "mcp_requests.jsonl";
    {
        std::ofstream f(req);
        f << requests_jsonl;
    }
    const std::string ring = (scratch / "mcp_ring.shm").string();
    const std::string daemon = (scratch / "mcp_daemon.db").string();
    const std::string clients = (scratch / "mcp_clients").string();
    const std::string cmd =
        "CYBER_MCP_RING_PATH='" + ring + "' CYBER_MCP_DAEMON_DB='" + daemon +
        "' CYBER_MCP_CLIENT_ROOT='" + clients + "' '" + bin + "' --repo '" + repo_root +
        "' < '" + req.string() + "' 2>/dev/null";
    FILE* p = ::popen(cmd.c_str(), "r");
    if (p == nullptr) return {};
    std::string out;
    char buf[8192];
    size_t n = 0;
    while ((n = std::fread(buf, 1, sizeof(buf), p)) > 0) out.append(buf, n);
    (void)::pclose(p);
    return out;
}

std::string mcp_line_for_id(const std::string& transcript, int id) {
    const std::string needle = "\"id\":" + std::to_string(id);
    const std::string needle_sp = "\"id\": " + std::to_string(id);
    size_t start = 0;
    while (start <= transcript.size()) {
        const size_t nl = transcript.find('\n', start);
        const size_t end = (nl == std::string::npos) ? transcript.size() : nl;
        const std::string line = transcript.substr(start, end - start);
        if (line.find(needle) != std::string::npos ||
            line.find(needle_sp) != std::string::npos) {
            return line;
        }
        if (nl == std::string::npos) break;
        start = nl + 1;
    }
    return {};
}

/* --------------------------- child process helper ----------------------- */

struct ChildRun {
    bool        ran       = false;
    int         exit_code = -1;
    std::string output;
};

/* Spawns a shipped binary with an explicit cwd + env overrides and captures
 * stdout/stderr through a log file. No shell is involved. */
ChildRun run_child_capture(const std::string& bin, const std::vector<std::string>& args,
                           const std::string& cwd,
                           const std::vector<std::pair<std::string, std::string>>& env,
                           const std::string& log_path) {
    ChildRun result;
    const pid_t pid = ::fork();
    if (pid < 0) return result;
    if (pid == 0) {
        if (!cwd.empty() && ::chdir(cwd.c_str()) != 0) ::_exit(126);
        for (const auto& kv : env) ::setenv(kv.first.c_str(), kv.second.c_str(), 1);
        const int log =
            ::open(log_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (log >= 0) {
            ::dup2(log, STDOUT_FILENO);
            ::dup2(log, STDERR_FILENO);
            ::close(log);
        }
        std::vector<std::string> argv_store;
        argv_store.push_back(bin);
        for (const std::string& a : args) argv_store.push_back(a);
        std::vector<char*> argv;
        for (std::string& s : argv_store) argv.push_back(s.data());
        argv.push_back(nullptr);
        ::execv(bin.c_str(), argv.data());
        ::_exit(127);
    }
    int status = 0;
    if (::waitpid(pid, &status, 0) < 0) return result;
    result.ran = true;
    result.exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
    std::ifstream in(log_path, std::ios::binary);
    std::ostringstream os;
    os << in.rdbuf();
    result.output = os.str();
    return result;
}

/* --------------------------- minimal llama mock ------------------------- */

struct KvMock {
    std::vector<uint8_t> kv{0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04};
};

KvMock* g_kv = nullptr;

void mb_backend_init() {}
void mb_backend_free() {}
using namespace cyber::control;
LlamaModelParams mb_model_default_params() { return LlamaModelParams{}; }
LlamaContextParams mb_context_default_params() { return LlamaContextParams{}; }
llama_model* mb_model_load(const char*, LlamaModelParams) {
    return reinterpret_cast<llama_model*>(0x11);
}
void mb_model_free(llama_model*) {}
llama_context* mb_init_from_model(llama_model*, LlamaContextParams) {
    return reinterpret_cast<llama_context*>(0x22);
}
void mb_free(llama_context*) {}
bool mb_supports_gpu() { return false; }
const llama_vocab* mb_model_get_vocab(const llama_model*) { return nullptr; }
int32_t mb_model_n_embd(const llama_model*) { return 4; }
int32_t mb_model_n_layer(const llama_model*) { return 1; }
int32_t mb_model_rope_type(const llama_model*) { return 0; }
LlamaToken mb_vocab_bos(const llama_vocab*) { return 1; }
LlamaBatch mb_batch_init(int32_t, int32_t, int32_t) { return LlamaBatch{}; }
void mb_batch_free(LlamaBatch) {}
int32_t mb_decode(llama_context*, LlamaBatch) { return 0; }
int32_t mb_set_adapter_cvec(llama_context*, const float*, std::size_t, int32_t, int32_t, int32_t) {
    return 0;
}
std::size_t mb_state_seq_get_size(llama_context*, LlamaSeqId) {
    return g_kv != nullptr ? g_kv->kv.size() : 0;
}
std::size_t mb_state_seq_get_data(llama_context*, uint8_t* dst, std::size_t size, LlamaSeqId) {
    if (dst == nullptr || g_kv == nullptr || size < g_kv->kv.size()) return 0;
    std::memcpy(dst, g_kv->kv.data(), g_kv->kv.size());
    return g_kv->kv.size();
}
std::size_t mb_state_seq_set_data(llama_context*, const uint8_t*, std::size_t size, LlamaSeqId) {
    return size;
}
void mb_set_embeddings(llama_context*, bool) {}
float* mb_get_embeddings_ith(llama_context*, int32_t) { return nullptr; }

bool install_minimal_mock(cyber::control::DlLlamaApi& api, KvMock& mock) {
    g_kv = &mock;
    DlLlamaApi raw;
    raw.backend_init = mb_backend_init;
    raw.backend_free = mb_backend_free;
    raw.model_default_params = mb_model_default_params;
    raw.context_default_params = mb_context_default_params;
    raw.model_load_from_file = mb_model_load;
    raw.model_free = mb_model_free;
    raw.init_from_model = mb_init_from_model;
    raw.free = mb_free;
    raw.supports_gpu_offload = mb_supports_gpu;
    raw.model_get_vocab = mb_model_get_vocab;
    raw.model_n_embd = mb_model_n_embd;
    raw.model_n_layer = mb_model_n_layer;
    raw.model_rope_type = mb_model_rope_type;
    raw.vocab_bos = mb_vocab_bos;
    raw.batch_init = mb_batch_init;
    raw.batch_free = mb_batch_free;
    raw.decode = mb_decode;
    raw.set_adapter_cvec = mb_set_adapter_cvec;
    raw.state_seq_get_size = mb_state_seq_get_size;
    raw.state_seq_get_data = mb_state_seq_get_data;
    raw.state_seq_set_data = mb_state_seq_set_data;
    raw.set_embeddings = mb_set_embeddings;
    raw.get_embeddings_ith = mb_get_embeddings_ith;
    return api.install_mock_for_test(raw, "plan39-kv-mock");
}

/* ------------------------------- tests ---------------------------------- */

bool test_loop_table_list_is_26() {
    TempDir tmp("tables");
    std::string werr;
    {
        cyber::storage::FrontierWalStore create;
        CHECK(create.open(tmp.db(), false, &werr), "create db: " + werr);
    }
    std::string out, err;
    const int rc = run_cli({"cyber", "loop", "status", "--db", tmp.db(), "--json"}, out, err);
    CHECK(rc == 0, "loop status rc: " + std::to_string(rc) + " " + err);
    CHECK(out.find("\"git_harness_nodes\"") != std::string::npos,
          "loop status must list git_harness_nodes: " + out);
    CHECK(out.find("\"receipts_v3\"") != std::string::npos,
          "loop status must list receipts_v3: " + out);

    cyber::storage::FrontierWalStore wal;
    CHECK(wal.open(tmp.db(), true, &werr), "open: " + werr);
    CHECK(wal.table_count(&werr) == 27, "expected 27 canonical tables, got " +
              std::to_string(wal.table_count(&werr)));
    CHECK(wal.table_count(&werr) == cyber::storage::FrontierWalStore::kCanonicalTableCount,
          "table_count matches kCanonicalTableCount");
    return true;
}

bool test_cli_bridge_verify_chain_and_replay() {
    TempDir tmp("verify");
    const std::string db = tmp.db();
    std::string out, err;
    const int rc = run_cli({"cyber", "bridge", "verify", "--db", db, "--json"}, out, err);
    CHECK(rc == 0, "verify rc: " + std::to_string(rc) + " " + err + " out=" + out);
    CHECK(out.find("\"verdict\":\"CERTIFIED\"") != std::string::npos, "certified: " + out);
    CHECK(out.find("\"wal_status\":\"persisted\"") != std::string::npos, "wal persisted: " + out);

    std::string werr;
    cyber::storage::FrontierWalStore wal;
    CHECK(wal.open(db, true, &werr), "open: " + werr);
    auto rows = wal.list_bridge_eval_receipts(8, &werr);
    CHECK(rows.size() == 1, "one bridge_eval_receipts row");
    CHECK(rows[0].verdict == "CERTIFIED" && rows[0].control_id == "candidate",
          "typed row fields");
    CHECK(rows[0].producer_plane == "bridge_cli_probe" &&
              rows[0].judge_plane == "metrology_certifier",
          "producer != judge persisted");
    CHECK(is_sha256_hex(rows[0].bridge_cal_sha256) && is_sha256_hex(rows[0].task_sha256),
          "cal/task sha populated");
    CHECK(is_sha256_hex(rows[0].receipt_sha256), "chain digest persisted");
    CHECK(rows[0].receipt_json.find("\"verdict\":\"CERTIFIED\"") != std::string::npos,
          "receipt json carries verdict");
    CHECK(!rows[0].gates_json.empty() && rows[0].gates_json.front() == '[',
          "gates json persisted");
    CHECK(wal.verify_bridge_eval_receipts(&werr), "bridge eval chain valid: " + werr);

    const std::string cal = std::string(64, 'c');
    const std::string task = std::string(64, 'd');
    out.clear();
    err.clear();
    const int rc2 = run_cli({"cyber", "bridge", "verify", "--db", db, "--cal", cal,
                             "--task-sha", task, "--json"},
                            out, err);
    CHECK(rc2 == 0, "verify 2 rc: " + std::to_string(rc2) + " out=" + out);
    {
        cyber::storage::FrontierWalStore wal2;
        CHECK(wal2.open(db, true, &werr), "reopen: " + werr);
        rows = wal2.list_bridge_eval_receipts(8, &werr);
        CHECK(rows.size() == 2, "two chained rows");
        CHECK(rows[0].bridge_cal_sha256 == cal && rows[0].task_sha256 == task,
              "explicit --cal/--task-sha honoured");
        CHECK(rows[0].receipt_sha256 != rows[1].receipt_sha256, "distinct chain digests");
        CHECK(wal2.verify_bridge_eval_receipts(&werr), "chain replay valid: " + werr);
    }
    return true;
}

bool test_cli_bridge_verify_producer_is_judge() {
    TempDir tmp("verify_red");
    const std::string db = tmp.db();
    std::string out, err;
    CHECK(run_cli({"cyber", "bridge", "verify", "--db", db, "--json"}, out, err) == 0,
          "seed row");
    std::string werr;
    {
        cyber::storage::FrontierWalStore wal;
        CHECK(wal.open(db, true, &werr), "open: " + werr);
        CHECK(wal.row_count("bridge_eval_receipts", &werr) == 1, "one seed row");
    }
    out.clear();
    err.clear();
    const int rc = run_cli({"cyber", "bridge", "verify", "--db", db, "--producer-plane",
                            "same_plane", "--judge-plane", "same_plane", "--json"},
                           out, err);
    CHECK(rc != 0, "producer==judge must fail closed");
    CHECK(out.find("RED:PRODUCER_IS_JUDGE") != std::string::npos,
          "typed RED: " + out);
    {
        cyber::storage::FrontierWalStore wal;
        CHECK(wal.open(db, true, &werr), "open: " + werr);
        CHECK(wal.row_count("bridge_eval_receipts", &werr) == 1,
              "no rejected row persisted");
        CHECK(wal.verify_bridge_eval_receipts(&werr), "chain unchanged valid: " + werr);
    }
    return true;
}

bool test_cli_missing_wal_typed() {
    std::string out, err;
    const int rc = run_cli({"cyber", "bridge", "verify", "--json"}, out, err);
    CHECK(rc == 0, "verify without WAL still evaluates: " + out);
    CHECK(out.find("\"wal_status\":\"not-configured\"") != std::string::npos,
          "missing WAL typed not-configured: " + out);

    TempDir tmp("nowal_kv");
    const std::string blob = (tmp.dir / "kv.bin").string();
    { std::ofstream f(blob); f << "0123456789"; }
    out.clear();
    err.clear();
    const int rc_kv = run_cli({"cyber", "bridge", "kv-checkpoint", "--kv-blob", blob,
                               "--json"}, out, err);
    CHECK(rc_kv != 0, "missing WAL kv-checkpoint must not silently succeed");
    CHECK(out.find("\"wal_status\":\"not-configured\"") != std::string::npos,
          "typed not-configured: " + out);
    CHECK(out.find("\"ok\":false") != std::string::npos, "ok false: " + out);
    return true;
}

bool test_cli_infer_and_writeback_persist() {
    TempDir tmp("infer_wb");
    const std::string db = tmp.db();
    std::string werr;
    int64_t before = 0;
    {
        cyber::storage::FrontierWalStore wal;
        CHECK(wal.open(db, false, &werr), "open: " + werr);
        before = wal.row_count("bridge_eval_receipts", &werr);
    }
    std::string out, err;
    run_cli({"cyber", "bridge", "infer", "--db", db, "--json"}, out, err);
    CHECK(out.find("\"wal_status\":\"persisted\"") != std::string::npos,
          "infer persisted: " + out);
    {
        cyber::storage::FrontierWalStore wal;
        CHECK(wal.open(db, true, &werr), "open: " + werr);
        CHECK(wal.row_count("bridge_eval_receipts", &werr) == before + 1,
              "infer wrote one row");
        CHECK(wal.verify_bridge_eval_receipts(&werr), "infer chain valid: " + werr);
    }
    out.clear();
    err.clear();
    const int rc_red = run_cli({"cyber", "bridge", "infer", "--db", db,
                                "--producer-plane", "same", "--judge-plane", "same",
                                "--json"}, out, err);
    CHECK(rc_red != 0, "infer producer==judge fails");
    CHECK(out.find("RED:PRODUCER_IS_JUDGE") != std::string::npos,
          "infer RED typed: " + out);
    {
        cyber::storage::FrontierWalStore wal;
        CHECK(wal.open(db, true, &werr), "open: " + werr);
        CHECK(wal.row_count("bridge_eval_receipts", &werr) == before + 1,
              "infer RED wrote no row");
    }
    out.clear();
    err.clear();
    const int rc_wb = run_cli({"cyber", "bridge", "writeback", "--db", db,
                               "--domain", "both", "--json"}, out, err);
    CHECK(rc_wb == 0, "writeback rc: " + std::to_string(rc_wb) + " out=" + out);
    CHECK(out.find("\"wal_status\":\"persisted\"") != std::string::npos,
          "writeback persisted: " + out);
    {
        cyber::storage::FrontierWalStore wal;
        CHECK(wal.open(db, true, &werr), "open: " + werr);
        CHECK(wal.row_count("bridge_eval_receipts", &werr) == before + 2,
              "writeback wrote one row");
        CHECK(wal.verify_bridge_eval_receipts(&werr), "writeback chain valid: " + werr);
    }
    return true;
}

bool test_cli_kv_checkpoint_chain() {
    TempDir tmp("kv_cli");
    const std::string db = tmp.db();
    const std::string blob = (tmp.dir / "kv.bin").string();
    { std::ofstream f(blob); f << "kvblobdata"; }
    const std::string model_sha = std::string(64, '1');
    const std::string cal_sha = std::string(64, '2');

    std::string out, err;
    const int rc1 = run_cli({"cyber", "bridge", "kv-checkpoint", "--db", db,
                             "--kv-blob", blob, "--kv-model-sha", model_sha,
                             "--kv-cal-sha", cal_sha, "--kv-prefix", "prefix-one",
                             "--byte-size", "10", "--segments", "2", "--json"},
                            out, err);
    CHECK(rc1 == 0, "kv1 rc: " + std::to_string(rc1) + " out=" + out);
    CHECK(out.find("\"wal_status\":\"persisted\"") != std::string::npos, "kv1 persisted");
    const std::string sha1 = json_string_field(out, "checkpoint_sha256");
    CHECK(is_sha256_hex(sha1), "kv1 sha: " + sha1);

    std::string werr;
    {
        cyber::storage::FrontierWalStore wal;
        CHECK(wal.open(db, true, &werr), "open: " + werr);
        CHECK(wal.row_count("bridge_kv_checkpoints", &werr) == 1, "one kv row");
        const auto got = wal.get_bridge_kv_checkpoint(sha1, &werr);
        CHECK(got.has_value() && got->bos_pos_zero && got->segment_count == 2 &&
                  got->byte_size == 10 && got->parent_checkpoint_sha256.empty(),
              "root checkpoint fields");
        CHECK(wal.verify_bridge_kv_chain(&werr), "kv chain valid: " + werr);
    }

    out.clear();
    err.clear();
    const int rc2 = run_cli({"cyber", "bridge", "kv-checkpoint", "--db", db,
                             "--kv-blob", blob, "--kv-model-sha", model_sha,
                             "--kv-cal-sha", cal_sha, "--kv-prefix", "prefix-two",
                             "--kv-parent", sha1, "--byte-size", "10", "--json"},
                            out, err);
    CHECK(rc2 == 0, "kv2 rc: " + std::to_string(rc2) + " out=" + out);
    const std::string sha2 = json_string_field(out, "checkpoint_sha256");
    CHECK(is_sha256_hex(sha2) && sha2 != sha1, "kv2 sha distinct");
    {
        cyber::storage::FrontierWalStore wal;
        CHECK(wal.open(db, true, &werr), "open: " + werr);
        CHECK(wal.row_count("bridge_kv_checkpoints", &werr) == 2, "two kv rows");
        const auto got = wal.get_bridge_kv_checkpoint(sha2, &werr);
        CHECK(got.has_value() && got->parent_checkpoint_sha256 == sha1,
              "child links parent");
        CHECK(wal.verify_bridge_kv_chain(&werr), "kv chain valid after child: " + werr);
    }

    out.clear();
    err.clear();
    const int rc_missing_parent = run_cli(
        {"cyber", "bridge", "kv-checkpoint", "--db", db, "--kv-blob", blob,
         "--kv-model-sha", model_sha, "--kv-cal-sha", cal_sha,
         "--kv-prefix", "prefix-three", "--kv-parent", std::string(64, '9'),
         "--byte-size", "10", "--json"},
        out, err);
    CHECK(rc_missing_parent != 0, "missing parent rejected");
    CHECK(out.find("NODATA:missing-parent-checkpoint") != std::string::npos,
          "missing parent typed: " + out);
    {
        cyber::storage::FrontierWalStore wal;
        CHECK(wal.open(db, true, &werr), "open: " + werr);
        CHECK(wal.row_count("bridge_kv_checkpoints", &werr) == 2,
              "rejected checkpoint wrote no row");
    }
    return true;
}

bool test_llama_bridge_kv_wal_hook() {
    TempDir tmp("llama_kv");
    KvMock mock;
    DlLlamaApi api;
    CHECK(install_minimal_mock(api, mock), "mock install: " + api.error());
    auto* ctx = reinterpret_cast<llama_context*>(0x2000);

    std::string werr;
    cyber::storage::FrontierWalStore wal;
    CHECK(wal.open(tmp.db(), false, &werr), "open: " + werr);

    /* No WAL configured: prior in-memory behavior preserved, zero WAL writes. */
    {
        AppendOnlyKvCheckpoints plain;
        uint64_t id = 0;
        std::string err;
        CHECK(plain.append_from(api, ctx, 0, &id, &err), "plain append: " + err);
        CHECK(id == 1 && plain.size() == 1, "plain snapshot appended");
        CHECK(wal.row_count("bridge_kv_checkpoints", &werr) == 0,
              "no WAL writes when hook not configured");
    }

    const std::string host_sha = std::string(64, 'a');
    const std::string cal_sha = std::string(64, 'b');
    const std::string blob = (tmp.dir / "kv-cached.bin").string();
    AppendOnlyKvCheckpoints store;
    store.configure_wal_hook(&wal, host_sha, cal_sha, blob, "", 2, true, "");
    uint64_t id1 = 0, id2 = 0;
    std::string err;
    CHECK(store.append_from(api, ctx, 0, &id1, &err), "hooked append 1: " + err);
    CHECK(store.last_wal_status() == "persisted", "status persisted: " + store.last_wal_status());
    const std::string sha1 = store.last_wal_checkpoint_sha256();
    CHECK(is_sha256_hex(sha1), "checkpoint sha 1");
    mock.kv.push_back(0x77);
    CHECK(store.append_from(api, ctx, 0, &id2, &err), "hooked append 2: " + err);
    const std::string sha2 = store.last_wal_checkpoint_sha256();
    CHECK(is_sha256_hex(sha2) && sha2 != sha1, "checkpoint sha 2 chained");
    CHECK(store.size() == 2 && id1 == 1 && id2 == 2, "snapshots appended");
    {
        const auto rows = wal.list_bridge_kv_checkpoints(8, &werr);
        CHECK(rows.size() == 2, "hook persisted two rows");
        CHECK(rows[0].checkpoint_sha256 == sha1 && rows[0].parent_checkpoint_sha256.empty(),
              "root row");
        CHECK(rows[1].checkpoint_sha256 == sha2 &&
                  rows[1].parent_checkpoint_sha256 == sha1,
              "child row links root");
        CHECK(rows[1].bos_pos_zero && rows[1].segment_count == 2 &&
                  rows[1].byte_size == 9 && rows[1].blob_path == blob,
              "hook row metadata");
        CHECK(wal.verify_bridge_kv_chain(&werr), "hook chain valid: " + werr);
    }

    /* Fixed prefix key collision fails closed and rolls back the snapshot. */
    AppendOnlyKvCheckpoints dup;
    dup.configure_wal_hook(&wal, host_sha, cal_sha, blob,
                           cyber::core::sha256_hex("fixed-prefix"), 1, true, "");
    uint64_t did = 0;
    CHECK(dup.append_from(api, ctx, 0, &did, &err), "dup first: " + err);
    CHECK(dup.size() == 1, "dup first snapshot kept");
    CHECK(!dup.append_from(api, ctx, 0, &did, &err), "duplicate key rejected");
    CHECK(err == "RED:kv-key-collision", "typed collision: " + err);
    CHECK(dup.size() == 1, "failed WAL write rolled back snapshot");
    CHECK(wal.row_count("bridge_kv_checkpoints", &werr) == 3,
          "rejected append wrote no row");

    /* Invalid provenance rejects before any in-memory commit. */
    AppendOnlyKvCheckpoints bad;
    bad.configure_wal_hook(&wal, "not-a-sha", cal_sha, blob, "", 1, true, "");
    CHECK(!bad.append_from(api, ctx, 0, &did, &err), "bad host sha rejected");
    CHECK(err == "NODATA:missing-host-model-sha", "typed host sha: " + err);
    CHECK(bad.size() == 0, "no phantom snapshot on WAL reject");
    return true;
}

bool test_cli_loop_dag_append_status_verify() {
    TempDir tmp("dag_cli");
    const std::string db = tmp.db();
    std::string out, err;
    const auto arg = [&](std::initializer_list<const char*> extra) {
        std::vector<std::string> v = {"cyber", "loop", "dag"};
        for (const char* s : extra) v.emplace_back(s);
        return v;
    };

    int rc = run_cli(arg({"append", "--db", db.c_str(), "--kind", "root",
                          "--mode", "talker", "--phase", "chat",
                          "--provenance", "operator", "--payload", "{\"t\":0}",
                          "--json"}),
                     out, err);
    CHECK(rc == 0, "dag root rc: " + std::to_string(rc) + " out=" + out + " err=" + err);
    const std::string root_sha = json_string_field(out, "node_sha256");
    CHECK(is_sha256_hex(root_sha), "root sha: " + root_sha);

    out.clear();
    rc = run_cli(arg({"append", "--db", db.c_str(), "--kind", "turn",
                      "--parents", root_sha.c_str(), "--mode", "talker",
                      "--phase", "chat", "--provenance", "operator",
                      "--content", "hello", "--json"}),
                 out, err);
    CHECK(rc == 0, "dag turn rc: " + std::to_string(rc) + " out=" + out);
    const std::string turn_sha = json_string_field(out, "node_sha256");
    CHECK(is_sha256_hex(turn_sha), "turn sha");

    out.clear();
    rc = run_cli(arg({"append", "--db", db.c_str(), "--kind", "fork",
                      "--parents", turn_sha.c_str(), "--mode", "talker",
                      "--phase", "PH1", "--provenance", "system",
                      "--hypothesis-id", "H-1", "--json"}),
                 out, err);
    CHECK(rc == 0, "dag fork rc: " + std::to_string(rc) + " out=" + out);
    const std::string fork_sha = json_string_field(out, "node_sha256");
    CHECK(is_sha256_hex(fork_sha), "fork sha");

    out.clear();
    rc = run_cli(arg({"append", "--db", db.c_str(), "--kind", "hypothesis",
                      "--parents", fork_sha.c_str(), "--mode", "reasoner",
                      "--phase", "PH1", "--provenance", "memory",
                      "--hypothesis-id", "H-1", "--payload", "{\"claim\":\"x\"}",
                      "--json"}),
                 out, err);
    CHECK(rc == 0, "dag hypothesis rc: " + std::to_string(rc) + " out=" + out);
    const std::string hyp_sha = json_string_field(out, "node_sha256");
    CHECK(is_sha256_hex(hyp_sha), "hypothesis sha");

    out.clear();
    rc = run_cli(arg({"append", "--db", db.c_str(), "--kind", "abort",
                      "--parents", hyp_sha.c_str(), "--mode", "reasoner",
                      "--phase", "PH1", "--provenance", "system",
                      "--reason", "failed control", "--json"}),
                 out, err);
    CHECK(rc == 0, "dag abort rc: " + std::to_string(rc) + " out=" + out);
    const std::string abort_sha = json_string_field(out, "node_sha256");
    CHECK(is_sha256_hex(abort_sha), "abort sha");

    out.clear();
    rc = run_cli(arg({"append", "--db", db.c_str(), "--kind", "turn",
                      "--parents", abort_sha.c_str(), "--mode", "reasoner",
                      "--phase", "PH1", "--provenance", "system",
                      "--content", "illegal child", "--json"}),
                 out, err);
    CHECK(rc != 0 && out.find("RED:branch-aborted") != std::string::npos,
          "aborted branch cannot grow: " + out);

    out.clear();
    rc = run_cli(arg({"append", "--db", db.c_str(), "--kind", "turn",
                      "--parents", root_sha.c_str(), "--mode", "talker",
                      "--phase", "chat", "--provenance", "operator",
                      "--content", "still fluid", "--json"}),
                 out, err);
    CHECK(rc == 0, "main branch intact: " + out);
    const std::string main_turn_sha = json_string_field(out, "node_sha256");
    CHECK(is_sha256_hex(main_turn_sha), "main turn sha");

    uint64_t rows_before = 0;
    std::string werr;
    {
        cyber::storage::FrontierWalStore wal;
        CHECK(wal.open(db, true, &werr), "open: " + werr);
        rows_before = static_cast<uint64_t>(wal.row_count("git_harness_nodes", &werr));
        CHECK(rows_before == 6, "six nodes before merge, got " +
                  std::to_string(rows_before));
        CHECK(wal.verify_git_harness_parents(&werr), "wal parents valid: " + werr);
    }

    out.clear();
    rc = run_cli(arg({"append", "--db", db.c_str(), "--kind", "merge",
                      "--parents", (main_turn_sha + "," + fork_sha).c_str(),
                      "--mode", "talker", "--phase", "PH1",
                      "--provenance", "system",
                      "--producer-plane", "same", "--judge-plane", "same",
                      "--receipt-sha", std::string(64, 'b').c_str(),
                      "--verdict", "VERIFIED", "--json"}),
                 out, err);
    CHECK(rc != 0 && out.find("RED:PRODUCER_IS_JUDGE") != std::string::npos,
          "merge producer==judge rejected: " + out);
    {
        cyber::storage::FrontierWalStore wal;
        CHECK(wal.open(db, true, &werr), "open: " + werr);
        CHECK(static_cast<uint64_t>(wal.row_count("git_harness_nodes", &werr)) == rows_before,
              "rejected merge wrote no row");
    }

    out.clear();
    rc = run_cli(arg({"append", "--db", db.c_str(), "--kind", "merge",
                      "--parents", (main_turn_sha + "," + fork_sha).c_str(),
                      "--mode", "talker", "--phase", "PH1",
                      "--provenance", "system",
                      "--producer-plane", "producer_a", "--judge-plane", "judge_b",
                      "--receipt-sha", std::string(64, 'a').c_str(),
                      "--verdict", "VERIFIED", "--json"}),
                 out, err);
    CHECK(rc == 0, "dag merge rc: " + std::to_string(rc) + " out=" + out);
    CHECK(out.find("OK:dag-append") != std::string::npos, "merge ok");

    out.clear();
    rc = run_cli(arg({"status", "--db", db.c_str(), "--json"}), out, err);
    CHECK(rc == 0 && out.find("OK:dag-status") != std::string::npos,
          "dag status ok: " + out);
    CHECK(out.find("\"node_count\":7") != std::string::npos, "seven nodes");
    CHECK(out.find("\"chain_ok\":true") != std::string::npos &&
              out.find("\"wal_parents_ok\":true") != std::string::npos,
          "status chain+parents valid: " + out);

    out.clear();
    rc = run_cli(arg({"verify", "--db", db.c_str(), "--json"}), out, err);
    CHECK(rc == 0 && out.find("OK:dag-verify") != std::string::npos,
          "dag verify ok: " + out);

    out.clear();
    rc = run_cli(arg({"verify", "--json"}), out, err);
    CHECK(rc != 0 && out.find("NODATA:frontier-db-not-provided") != std::string::npos,
          "missing db typed: " + out);

    out.clear();
    rc = run_cli(arg({"verify", "--db", (tmp.dir / "absent.db").string().c_str(),
                      "--json"}),
                 out, err);
    CHECK(rc != 0 && out.find("NODATA:frontier-db-absent") != std::string::npos,
          "absent db typed: " + out);
    return true;
}

bool test_mcp_cli_bridge_naming_parity() {
    TempDir tmp("mcp_parity");
    const std::string repo_root = find_repo_root_for_test();
    CHECK(!repo_root.empty(), "repo root with config/mcp_tools.v3.json found");
    const std::string mcp_bin = resolve_mcp_bin_for_test(repo_root);
    CHECK(!mcp_bin.empty(), "cyber-mcp binary resolved (CYBER_MCP_BIN or sibling)");

    const std::string cal = std::string(64, 'c');
    const std::string task = std::string(64, 'd');
    const std::string cli_db = (tmp.dir / "cli_frontier.db").string();
    const std::string mcp_db = (tmp.dir / "mcp_frontier.db").string();

    /* CLI verify baseline for deterministic receipt parity. */
    std::string cli_out, cli_err;
    const int cli_rc = run_cli(
        {"cyber", "bridge", "verify", "--db", cli_db, "--model", "test-model",
         "--kind", "procrustes", "--producer-plane", "producer_a",
         "--judge-plane", "judge_b", "--cal", cal, "--task-sha", task,
         "--task", "branching_search", "--json"},
        cli_out, cli_err);
    CHECK(cli_rc == 0, "cli verify baseline rc: " + std::to_string(cli_rc) + " " + cli_out);
    const std::string cli_receipt_sha = json_string_field(cli_out, "receipt_sha256");
    CHECK(is_sha256_hex(cli_receipt_sha), "cli receipt sha: " + cli_receipt_sha);

    const std::string verify_args =
        "{\"bridge_id\":\"procrustes:test-model\",\"producer_plane\":\"producer_a\","
        "\"judge_plane\":\"judge_b\",\"n_samples\":20,"
        "\"task_class\":\"branching_search\",\"bridge_cal_sha256\":\"" + cal + "\","
        "\"task_sha256\":\"" + task + "\",\"db\":\"" + mcp_db + "\"}";
    const std::string red_args =
        "{\"bridge_id\":\"procrustes:test-model\",\"producer_plane\":\"same\","
        "\"judge_plane\":\"same\",\"n_samples\":20,\"db\":\"" + mcp_db + "\"}";
    const std::string infer_args =
        "{\"bridge_id\":\"procrustes:test-model\",\"producer_plane\":\"producer_a\","
        "\"judge_plane\":\"judge_b\",\"task_class\":\"branching_search\","
        "\"bridge_cal_sha256\":\"" + cal + "\",\"task_sha256\":\"" + task + "\","
        "\"db\":\"" + mcp_db + "\"}";
    const std::string status_args = "{\"db\":\"" + mcp_db + "\"}";
    std::string reqs;
    reqs += "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}\n";
    reqs += "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\n";
    reqs += "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":"
            "{\"name\":\"harness_bridge_verify\",\"arguments\":" + verify_args + "}}\n";
    reqs += "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":"
            "{\"name\":\"harness_bridge_verify\",\"arguments\":" + red_args + "}}\n";
    reqs += "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":"
            "{\"name\":\"harness_bridge_infer\",\"arguments\":" + infer_args + "}}\n";
    reqs += "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":"
            "{\"name\":\"harness_bridge_status\",\"arguments\":" + status_args + "}}\n";

    const std::string transcript = run_mcp_session(mcp_bin, repo_root, tmp.dir, reqs);
    CHECK(!transcript.empty(), "mcp session returned transcript");

    const std::string list_line = mcp_line_for_id(transcript, 2);
    CHECK(!list_line.empty(), "tools/list response present");
    for (const char* name : {"harness_bridge_status", "harness_bridge_calibrate",
                             "harness_bridge_verify", "harness_bridge_infer",
                             "harness_bridge_certify", "harness_bridge_verify_writeback"}) {
        CHECK(list_line.find(std::string("\"name\":\"") + name + "\"") != std::string::npos,
              std::string("tools/list advertises ") + name + " catalog entry");
    }

    const std::string verify_line = mcp_line_for_id(transcript, 3);
    CHECK(verify_line.find("\"verdict\":\"CERTIFIED\"") != std::string::npos,
          "MCP verify CERTIFIED: " + verify_line);
    CHECK(verify_line.find("\"wal_status\":\"persisted\"") != std::string::npos,
          "MCP verify persisted WAL: " + verify_line);
    const std::string mcp_receipt_sha = json_string_field(verify_line, "receipt_sha256");
    CHECK(is_sha256_hex(mcp_receipt_sha), "MCP receipt sha: " + mcp_receipt_sha);
    CHECK(mcp_receipt_sha == cli_receipt_sha,
          "CLI and MCP verify share deterministic receipt: " + cli_receipt_sha +
              " vs " + mcp_receipt_sha);

    {
        std::string werr;
        cyber::storage::FrontierWalStore wal;
        CHECK(wal.open(mcp_db, true, &werr), "open mcp db: " + werr);
        /* The single session ran verify + rejected verify + infer: exactly
         * two rows persisted (the RED verify wrote none). */
        const int64_t n_receipts = wal.row_count("bridge_eval_receipts", &werr);
        CHECK(n_receipts == 2, "MCP verify+infer wrote two typed rows, got " +
                  std::to_string(n_receipts) + " db=" + mcp_db + " werr=" + werr);
        const auto rows = wal.list_bridge_eval_receipts(8, &werr);
        bool saw_certified = false;
        bool saw_pass = false;
        for (const auto& row : rows) {
            CHECK(row.producer_plane == "producer_a" &&
                      row.judge_plane == "judge_b",
                  "MCP row provenance producer != judge");
            if (row.verdict == "CERTIFIED") {
                saw_certified = true;
                CHECK(row.rmsnorm_ratio > 0.9 && row.latency_ms > 0.0 &&
                          row.conservation_res <= 1e-12,
                      "MCP verify persisted typed metrics columns");
            }
            if (row.verdict == "PASS") saw_pass = true;
        }
        CHECK(saw_certified && saw_pass,
              "MCP WAL contains verify CERTIFIED and infer PASS rows");
        CHECK(wal.verify_bridge_eval_receipts(&werr), "MCP eval chain valid: " + werr);
    }

    const std::string red_line = mcp_line_for_id(transcript, 4);
    CHECK(red_line.find("RED:PRODUCER_IS_JUDGE") != std::string::npos,
          "MCP verify producer==judge RED: " + red_line);

    const std::string infer_line = mcp_line_for_id(transcript, 5);
    CHECK(infer_line.find("\"verdict\":\"PASS\"") != std::string::npos,
          "MCP infer PASS: " + infer_line);
    CHECK(infer_line.find("\"wal_status\":\"persisted\"") != std::string::npos,
          "MCP infer persisted: " + infer_line);

    const std::string status_line = mcp_line_for_id(transcript, 6);
    CHECK(status_line.find("OK:bridge-status") != std::string::npos,
          "MCP status ok: " + status_line);
    CHECK(status_line.find("\"wal_status\":\"OK\"") != std::string::npos,
          "MCP status reads WAL: " + status_line);
    return true;
}

bool test_mcp_dag_tool_parity_and_chat_mirror() {
    TempDir tmp("mcp_dag");
    const std::string repo_root = find_repo_root_for_test();
    CHECK(!repo_root.empty(), "repo root with config/mcp_tools.v3.json found");
    const std::string mcp_bin = resolve_mcp_bin_for_test(repo_root);
    CHECK(!mcp_bin.empty(), "cyber-mcp binary resolved");

    const std::string db = (tmp.dir / "mcp_dag.db").string();
    using namespace cyber::dag;
    const auto make_spec = [](GitHarnessNodeKind kind, GitHarnessMode mode,
                              const std::string& phase, GitHarnessProvenance prov,
                              std::vector<std::string> parents,
                              const std::string& payload, int64_t ts) {
        GitHarnessAppendSpec s;
        s.kind = kind;
        s.mode = mode;
        s.phase = phase;
        s.provenance_channel = prov;
        s.parents = std::move(parents);
        s.payload_json = payload;
        s.ts_ns = ts;
        return s;
    };

    GitHarnessDag plan;
    auto root_spec = make_spec(GitHarnessNodeKind::Root, GitHarnessMode::Talker, "chat",
                               GitHarnessProvenance::Operator, {}, "{}", 1);
    const auto root = plan.append(root_spec);
    auto turn_spec = make_spec(GitHarnessNodeKind::Turn, GitHarnessMode::Talker, "chat",
                               GitHarnessProvenance::Operator, {root.node_sha256},
                               "{\"content\":\"hello\"}", 2);
    const auto turn = plan.append(turn_spec);
    auto fork_spec = make_spec(GitHarnessNodeKind::Fork, GitHarnessMode::Reasoner, "PH1",
                               GitHarnessProvenance::System, {turn.node_sha256}, "{}", 3);
    fork_spec.hypothesis_id = "H-1";
    const auto fork = plan.append(fork_spec);
    auto hyp_spec = make_spec(GitHarnessNodeKind::Hypothesis, GitHarnessMode::Reasoner,
                              "PH1", GitHarnessProvenance::Memory, {fork.node_sha256},
                              "{\"claim\":\"x\"}", 4);
    hyp_spec.hypothesis_id = "H-1";
    const auto hyp = plan.append(hyp_spec);
    auto abort_spec = make_spec(GitHarnessNodeKind::Abort, GitHarnessMode::Reasoner, "PH1",
                                GitHarnessProvenance::System, {hyp.node_sha256},
                                "{\"reason\":\"failed control\"}", 5);
    const auto abort_node = plan.append(abort_spec);
    auto main_spec = make_spec(GitHarnessNodeKind::Turn, GitHarnessMode::Talker, "chat",
                               GitHarnessProvenance::Operator, {root.node_sha256},
                               "{\"content\":\"still fluid\"}", 6);
    const auto main_turn = plan.append(main_spec);
    auto merge_spec = make_spec(GitHarnessNodeKind::Merge, GitHarnessMode::Talker, "PH1",
                                GitHarnessProvenance::System,
                                {main_turn.node_sha256, fork.node_sha256}, "{}", 7);
    const std::string receipt_sha(64, 'a');
    merge_spec.receipt_sha256 = receipt_sha;
    merge_spec.merge_receipt = {receipt_sha, "producer_a", "judge_b", "VERIFIED"};
    const auto merge_node = plan.append(merge_spec);
    CHECK(root.ok && turn.ok && fork.ok && hyp.ok && abort_node.ok && main_turn.ok &&
              merge_node.ok,
          "local parity plan built");

    std::string reqs;
    auto add_rpc = [&](int id, const std::string& method, const std::string& params) {
        reqs += "{\"jsonrpc\":\"2.0\",\"id\":" + std::to_string(id) +
                ",\"method\":\"" + method + "\"";
        if (!params.empty()) reqs += ",\"params\":" + params;
        reqs += "}\n";
    };
    auto add_append = [&](int id, const std::string& args) {
        add_rpc(id, "tools/call",
                "{\"name\":\"harness_dag_append\",\"arguments\":" + args + "}");
    };
    add_rpc(1, "initialize", "");
    add_rpc(2, "tools/list", "{}");
    add_append(3, "{\"db\":\"" + db +
                       "\",\"kind\":\"root\",\"mode\":\"talker\",\"phase\":\"chat\","
                       "\"provenance\":\"operator\"}");
    add_append(4, "{\"db\":\"" + db +
                       "\",\"kind\":\"turn\",\"mode\":\"talker\",\"phase\":\"chat\","
                       "\"provenance\":\"operator\",\"parents\":\"" +
                       root.node_sha256 + "\",\"content\":\"hello\"}");
    add_append(5, "{\"db\":\"" + db +
                       "\",\"kind\":\"fork\",\"mode\":\"reasoner\",\"phase\":\"PH1\","
                       "\"provenance\":\"system\",\"parents\":\"" +
                       turn.node_sha256 + "\",\"hypothesis_id\":\"H-1\"}");
    add_append(6, "{\"db\":\"" + db +
                       "\",\"kind\":\"hypothesis\",\"mode\":\"reasoner\",\"phase\":\"PH1\","
                       "\"provenance\":\"memory\",\"parents\":\"" +
                       fork.node_sha256 +
                       "\",\"hypothesis_id\":\"H-1\",\"payload\":\"{\\\"claim\\\":\\\"x\\\"}\"}");
    add_append(7, "{\"db\":\"" + db +
                       "\",\"kind\":\"abort\",\"mode\":\"reasoner\",\"phase\":\"PH1\","
                       "\"provenance\":\"system\",\"parents\":\"" +
                       hyp.node_sha256 + "\",\"reason\":\"failed control\"}");
    add_append(8, "{\"db\":\"" + db +
                       "\",\"kind\":\"turn\",\"mode\":\"reasoner\",\"phase\":\"PH1\","
                       "\"provenance\":\"system\",\"parents\":\"" +
                       abort_node.node_sha256 + "\",\"content\":\"illegal child\"}");
    add_append(9, "{\"db\":\"" + db +
                       "\",\"kind\":\"turn\",\"mode\":\"talker\",\"phase\":\"chat\","
                       "\"provenance\":\"operator\",\"parents\":\"" +
                       root.node_sha256 + "\",\"content\":\"still fluid\"}");
    add_append(10, "{\"db\":\"" + db +
                        "\",\"kind\":\"merge\",\"mode\":\"talker\",\"phase\":\"PH1\","
                        "\"provenance\":\"system\",\"parents\":\"" +
                        main_turn.node_sha256 + "," + fork.node_sha256 +
                        "\",\"producer_plane\":\"same\",\"judge_plane\":\"same\","
                        "\"receipt_sha\":\"" + std::string(64, 'b') +
                        "\",\"verdict\":\"VERIFIED\"}");
    add_append(11, "{\"db\":\"" + db +
                        "\",\"kind\":\"merge\",\"mode\":\"talker\",\"phase\":\"PH1\","
                        "\"provenance\":\"system\",\"parents\":\"" +
                        main_turn.node_sha256 + "," + fork.node_sha256 +
                        "\",\"producer_plane\":\"producer_a\",\"judge_plane\":\"judge_b\","
                        "\"receipt_sha\":\"" + receipt_sha +
                        "\",\"verdict\":\"VERIFIED\"}");
    add_rpc(12, "tools/call",
            "{\"name\":\"harness_dag_status\",\"arguments\":{\"db\":\"" + db + "\"}}");
    add_rpc(13, "tools/call",
            "{\"name\":\"harness_dag_verify\",\"arguments\":{\"db\":\"" + db + "\"}}");
    add_rpc(14, "tools/call", "{\"name\":\"harness_dag_status\",\"arguments\":{}}");
    add_rpc(15, "tools/call",
            "{\"name\":\"harness_dag_status\",\"arguments\":{\"db\":\"" +
                (tmp.dir / "absent.db").string() + "\"}}");
    add_rpc(16, "tools/call",
            "{\"name\":\"harness_dag_append\",\"arguments\":{\"db\":\"" + db +
                "\",\"bogus\":1}}");

    const std::string transcript = run_mcp_session(mcp_bin, repo_root, tmp.dir, reqs);
    CHECK(!transcript.empty(), "MCP DAG session returned transcript");
    const std::string list_line = mcp_line_for_id(transcript, 2);
    for (const char* name : {"harness_dag_status", "harness_dag_verify",
                             "harness_dag_append"}) {
        CHECK(list_line.find(std::string("\"name\":\"") + name + "\"") != std::string::npos,
              std::string("tools/list advertises ") + name);
    }
    const std::string root_line = mcp_line_for_id(transcript, 3);
    CHECK(root_line.find("OK:dag-append") != std::string::npos &&
              root_line.find(root.node_sha256) != std::string::npos,
          "MCP root append same node sha: " + root_line);
    const std::string turn_line = mcp_line_for_id(transcript, 4);
    CHECK(turn_line.find("OK:dag-append") != std::string::npos &&
              turn_line.find(turn.node_sha256) != std::string::npos,
          "MCP turn append same node sha: " + turn_line);
    const std::string fork_line = mcp_line_for_id(transcript, 5);
    CHECK(fork_line.find("OK:dag-append") != std::string::npos &&
              fork_line.find(fork.node_sha256) != std::string::npos,
          "MCP fork append same node sha: " + fork_line);
    const std::string hyp_line = mcp_line_for_id(transcript, 6);
    CHECK(hyp_line.find("OK:dag-append") != std::string::npos &&
              hyp_line.find(hyp.node_sha256) != std::string::npos,
          "MCP hypothesis append same node sha: " + hyp_line);
    const std::string abort_line = mcp_line_for_id(transcript, 7);
    CHECK(abort_line.find("OK:dag-append") != std::string::npos &&
              abort_line.find(abort_node.node_sha256) != std::string::npos,
          "MCP abort append same node sha: " + abort_line);
    const std::string illegal_line = mcp_line_for_id(transcript, 8);
    CHECK(illegal_line.find("RED:branch-aborted") != std::string::npos,
          "MCP aborted branch rejects descendant: " + illegal_line);
    const std::string main_line = mcp_line_for_id(transcript, 9);
    CHECK(main_line.find("OK:dag-append") != std::string::npos &&
              main_line.find(main_turn.node_sha256) != std::string::npos,
          "MCP main branch intact: " + main_line);
    const std::string red_merge_line = mcp_line_for_id(transcript, 10);
    CHECK(red_merge_line.find("RED:PRODUCER_IS_JUDGE") != std::string::npos,
          "MCP merge producer==judge rejected: " + red_merge_line);
    const std::string ok_merge_line = mcp_line_for_id(transcript, 11);
    CHECK(ok_merge_line.find("OK:dag-append") != std::string::npos &&
              ok_merge_line.find(merge_node.node_sha256) != std::string::npos,
          "MCP merge producer!=judge persisted: " + ok_merge_line);
    const std::string status_line = mcp_line_for_id(transcript, 12);
    CHECK(status_line.find("OK:dag-status") != std::string::npos &&
              status_line.find("\"node_count\":7") != std::string::npos &&
              status_line.find("\"chain_ok\":true") != std::string::npos &&
              status_line.find("\"wal_parents_ok\":true") != std::string::npos,
          "MCP status matches seven-node valid DAG: " + status_line);
    const std::string verify_line = mcp_line_for_id(transcript, 13);
    CHECK(verify_line.find("OK:dag-verify") != std::string::npos,
          "MCP verify ok: " + verify_line);
    const std::string missing_db_line = mcp_line_for_id(transcript, 14);
    CHECK(missing_db_line.find("NODATA:frontier-db-not-provided") != std::string::npos,
          "MCP missing db typed: " + missing_db_line);
    const std::string absent_db_line = mcp_line_for_id(transcript, 15);
    CHECK(absent_db_line.find("NODATA:frontier-db-absent") != std::string::npos,
          "MCP absent db typed: " + absent_db_line);
    const std::string bad_arg_line = mcp_line_for_id(transcript, 16);
    CHECK(bad_arg_line.find("-32602") != std::string::npos,
          "MCP unknown argument rejected: " + bad_arg_line);

    /* CLI status sees the same WAL DAG written by MCP. */
    std::string cli_out, cli_err;
    const int cli_rc = run_cli(
        {"cyber", "loop", "dag", "status", "--db", db, "--json"}, cli_out, cli_err);
    CHECK(cli_rc == 0 && cli_out.find("OK:dag-status") != std::string::npos &&
              cli_out.find("\"node_count\":7") != std::string::npos,
          "CLI status sees MCP-written DAG: " + cli_out);

    /* Production wiring: harness_chat auto-mirrors conversation turns into the
     * frontier WAL derived from the MCP daemon/control DB path. */
    const fs::path chat_dir = tmp.dir / "chat_mirror";
    std::error_code ec;
    fs::create_directories(chat_dir, ec);
    const std::string chat_reqs =
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}\n"
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":"
        "{\"name\":\"harness_chat\",\"arguments\":{\"message\":\"help\"}}}\n";
    const std::string chat_transcript =
        run_mcp_session(mcp_bin, repo_root, chat_dir, chat_reqs);
    const std::string chat_line = mcp_line_for_id(chat_transcript, 2);
    CHECK(chat_line.find("OK:chat") != std::string::npos,
          "harness_chat ok: " + chat_line);
    CHECK(chat_line.find("\"dag_mirror_status\":\"OK:mirrored\"") != std::string::npos,
          "harness_chat reports mirrored turns: " + chat_line);
    const std::string chat_dag_sha = json_string_field(chat_line, "dag_node_sha256");
    CHECK(is_sha256_hex(chat_dag_sha), "harness_chat reports mirrored node sha");
    const std::string chat_frontier = cyber::storage::derive_frontier_db_path(
        (chat_dir / "mcp_daemon.db").string());
    CHECK(fs::exists(chat_frontier), "chat mirror frontier WAL exists: " + chat_frontier);
    std::string werr;
    cyber::storage::FrontierWalStore chat_wal;
    CHECK(chat_wal.open(chat_frontier, true, &werr), "open chat frontier: " + werr);
    CHECK(chat_wal.row_count("git_harness_nodes") >= 3,
          "chat frontier has root + operator + controller nodes");
    GitHarnessDag chat_dag;
    CHECK(chat_dag.load(chat_wal, &werr), "load chat DAG: " + werr);
    CHECK(chat_dag.verify_chain(&werr), "chat DAG chain valid: " + werr);
    CHECK(chat_wal.verify_git_harness_parents(&werr), "chat DAG parents valid: " + werr);
    return true;
}

/* Plan 39 CLI parity: `cyber chat` auto-enables the safe conversation DAG
 * mirror from the daemon/control DB path, exactly like MCP harness_chat. An
 * explicit CYBER_CONVERSATION_DAG_WAL wins, and with no DB path the mirror
 * fails closed while the conversation rows stay durable. */
bool test_cli_chat_auto_dag_mirror() {
    TempDir tmp("cli_chat_mirror");
    const test_support::HarnessBin cli =
        test_support::find_harness_bin("cyber", "CYBER_CLI_BIN");
    CHECK(cli.ok(), cli.nodata.empty() ? std::string("cyber CLI binary resolved")
                                      : cli.nodata);

    auto chat_in = [&](const fs::path& work,
                       const std::vector<std::pair<std::string, std::string>>& env) {
        std::error_code ec;
        fs::create_directories(work, ec);
        return run_child_capture(cli.path, {"chat", "--new", "--no-stream", "status"},
                                 work.string(), env, (work / "chat.log").string());
    };

    /* 1. Auto-mirror into the frontier WAL derived from CYBER_CONTROL_DB. */
    {
        const fs::path work = tmp.dir / "auto";
        std::error_code ec;
        fs::create_directories(work, ec);
        const std::string control = (work / "cyberd_control.db").string();
        const ChildRun run = chat_in(work, {{"CYBER_CONTROL_DB", control},
                                            {"CYBER_CONVERSATION_DAG_WAL", ""},
                                            {"HOME", work.string()}});
        CHECK(run.ran && run.exit_code == 0,
              "auto chat rc: " + std::to_string(run.exit_code) + " log=" + run.output);
        const std::string derived = cyber::storage::derive_frontier_db_path(control);
        CHECK(fs::exists(derived), "derived frontier WAL exists: " + derived);
        cyber::storage::FrontierWalStore wal;
        std::string werr;
        CHECK(wal.open(derived, true, &werr), "open derived frontier: " + werr);
        CHECK(wal.row_count("git_harness_nodes") == 3,
              "root + operator + answer mirrored, got " +
                  std::to_string(wal.row_count("git_harness_nodes")));
        cyber::dag::GitHarnessDag dag;
        CHECK(dag.load(wal, &werr), "load mirrored DAG: " + werr);
        CHECK(dag.verify_chain(&werr), "mirrored chain valid: " + werr);
        CHECK(wal.verify_git_harness_parents(&werr), "mirrored WAL parents valid: " + werr);
        std::size_t merges = 0;
        for (const auto& node : dag.nodes()) {
            if (node.kind == cyber::dag::GitHarnessNodeKind::Merge) ++merges;
        }
        CHECK(merges == 0, "conversation mirror fabricates no Merge node");
    }

    /* 2. An explicit CYBER_CONVERSATION_DAG_WAL wins over the derived path. */
    {
        const fs::path work = tmp.dir / "explicit";
        std::error_code ec;
        fs::create_directories(work, ec);
        const std::string control = (work / "cyberd_control.db").string();
        const std::string explicit_wal = (work / "explicit_dag.db").string();
        const ChildRun run = chat_in(work, {{"CYBER_CONTROL_DB", control},
                                            {"CYBER_CONVERSATION_DAG_WAL", explicit_wal},
                                            {"HOME", work.string()}});
        CHECK(run.ran && run.exit_code == 0,
              "explicit-env chat rc: " + std::to_string(run.exit_code) + " log=" + run.output);
        CHECK(fs::exists(explicit_wal), "explicit env WAL written");
        CHECK(!fs::exists(cyber::storage::derive_frontier_db_path(control)),
              "explicit env WAL wins; the derived WAL is not created");
        cyber::storage::FrontierWalStore wal;
        std::string werr;
        CHECK(wal.open(explicit_wal, true, &werr), "open explicit frontier: " + werr);
        CHECK(wal.row_count("git_harness_nodes") == 3, "explicit WAL holds the turn DAG");
    }

    /* 3. Fail closed with no DB path: no WAL is invented, the typed status is
     * reported, and the conversation rows are still durable. */
    {
        const fs::path work = tmp.dir / "nodata";
        std::error_code ec;
        fs::create_directories(work, ec);
        const ChildRun run = chat_in(work, {{"CYBER_CONTROL_DB", ""},
                                            {"CYBER_CONVERSATION_DAG_WAL", ""},
                                            {"HOME", work.string()}});
        CHECK(run.ran && run.exit_code == 0,
              "no-db chat rc: " + std::to_string(run.exit_code) + " log=" + run.output);
        CHECK(run.output.find("NODATA:frontier-db-not-provided") != std::string::npos,
              "no-db mirror status is typed: " + run.output);
        CHECK(!fs::exists(work / "cyberd_frontier.db"),
              "no frontier WAL is invented without a DB path");
        ConversationStore store((work / ".cyber" / "conversation.db").string());
        const auto conv = store.most_recent_conversation();
        CHECK(conv.has_value(), "conversation created without a mirror");
        CHECK(store.history(*conv).size() == 2,
              "conversation rows are durable despite an absent mirror");
    }
    return true;
}

} // namespace

int main() {
    struct Case {
        const char* name;
        bool (*fn)();
    };
    const Case cases[] = {
        {"loop_table_list_is_26", test_loop_table_list_is_26},
        {"cli_bridge_verify_chain_and_replay", test_cli_bridge_verify_chain_and_replay},
        {"cli_bridge_verify_producer_is_judge", test_cli_bridge_verify_producer_is_judge},
        {"cli_missing_wal_typed", test_cli_missing_wal_typed},
        {"cli_infer_and_writeback_persist", test_cli_infer_and_writeback_persist},
        {"cli_kv_checkpoint_chain", test_cli_kv_checkpoint_chain},
        {"llama_bridge_kv_wal_hook", test_llama_bridge_kv_wal_hook},
        {"cli_loop_dag_append_status_verify", test_cli_loop_dag_append_status_verify},
        {"mcp_cli_bridge_naming_parity", test_mcp_cli_bridge_naming_parity},
        {"mcp_dag_tool_parity_and_chat_mirror", test_mcp_dag_tool_parity_and_chat_mirror},
        {"cli_chat_auto_dag_mirror", test_cli_chat_auto_dag_mirror},
    };
    for (const auto& c : cases) {
        const int fail_before = g_fail;
        const bool ok = c.fn();
        if (ok && g_fail == fail_before) {
            ++g_pass;
        } else if (g_fail == fail_before) {
            ++g_fail;
        }
    }
    std::cout << "test_plan39_bridge_wiring: " << g_pass << " passed, " << g_fail
              << " failed\n";
    return g_fail == 0 ? 0 : 1;
}
