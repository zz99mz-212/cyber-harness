#include "cyber/model_learning.hpp"

#include "cyber/agent_history.hpp"
#include "cyber/core.hpp"
#include "cyber/sqlite_dyn.hpp"
#include "cyber/statistics.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <fstream>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <utility>

namespace cyber::learn {

/* ============================================================================
 * Shared helpers
 * ========================================================================== */

bool is_sha256_hex(std::string_view hex) noexcept {
    if (hex.size() != 64) return false;
    for (const char c : hex) {
        const bool digit = c >= '0' && c <= '9';
        const bool lower = c >= 'a' && c <= 'f';
        const bool upper = c >= 'A' && c <= 'F';
        if (!digit && !lower && !upper) return false;
    }
    return true;
}

bool is_known_outcome(std::string_view outcome) noexcept {
    return outcome == kSealedOutcome || outcome == kRejectedOutcome ||
           outcome == kAnsweredOutcome || outcome.rfind(kNodataPrefix, 0) == 0;
}

namespace {

void set_err(std::string* err, const std::string& msg) {
    if (err != nullptr) *err = msg;
}

/* Shortest round-trip decimal form; callers only pass finite values. */
std::string format_double(double v) {
    char buf[40];
    const auto res = std::to_chars(buf, buf + sizeof(buf), v);
    if (res.ec != std::errc{}) return "0";
    return std::string(buf, res.ptr);
}

std::string json_escape(std::string_view s) {
    static const char* kHex = "0123456789abcdef";
    std::string out;
    out.reserve(s.size() + 4);
    for (const char c : s) {
        const unsigned char u = static_cast<unsigned char>(c);
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (u < 0x20) {
                    out += "\\u00";
                    out.push_back(kHex[(u >> 4) & 0xF]);
                    out.push_back(kHex[u & 0xF]);
                } else {
                    out.push_back(c);
                }
        }
    }
    return out;
}

/* Percent-encoding for policy tokens: [A-Za-z0-9._-] pass through, every
 * other byte becomes %XX.  Deterministic and whitespace-free. */
std::string encode_token(std::string_view s) {
    static const char* kHex = "0123456789ABCDEF";
    std::string out;
    out.reserve(s.size());
    for (const char c : s) {
        const unsigned char u = static_cast<unsigned char>(c);
        const bool safe = (u >= 'A' && u <= 'Z') || (u >= 'a' && u <= 'z') ||
                          (u >= '0' && u <= '9') || c == '.' || c == '_' || c == '-';
        if (safe) {
            out.push_back(c);
        } else {
            out.push_back('%');
            out.push_back(kHex[(u >> 4) & 0xF]);
            out.push_back(kHex[u & 0xF]);
        }
    }
    return out;
}

bool decode_token(const std::string& in, std::string* out) {
    auto hex_val = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return -1;
    };
    std::string decoded;
    decoded.reserve(in.size());
    for (size_t i = 0; i < in.size(); ++i) {
        if (in[i] == '%') {
            if (i + 2 >= in.size()) return false;
            const int hi = hex_val(in[i + 1]);
            const int lo = hex_val(in[i + 2]);
            if (hi < 0 || lo < 0) return false;
            decoded.push_back(static_cast<char>((hi << 4) | lo));
            i += 2;
        } else {
            decoded.push_back(in[i]);
        }
    }
    *out = std::move(decoded);
    return true;
}

/* --- SQLite helpers (mirrors the GoalStore/TemplateStore pattern) ---------- */

bool sql_exec(sqlite3* db, const std::string& sql, std::string* err) {
    const auto& api = cyber::sqlite::Api::get();
    char* msg = nullptr;
    const int rc = api.exec(db, sql.c_str(), nullptr, nullptr, &msg);
    if (rc != SQLITE_OK) {
        set_err(err, msg != nullptr ? std::string(msg) : std::string(api.errmsg(db)));
        if (msg != nullptr) api.free(msg);
        return false;
    }
    return true;
}

std::string column_text(sqlite3_stmt* stmt, int col) {
    const auto& api = cyber::sqlite::Api::get();
    const unsigned char* p = api.column_text(stmt, col);
    const int n = api.column_bytes(stmt, col);
    if (p == nullptr || n <= 0) return {};
    return std::string(reinterpret_cast<const char*>(p), static_cast<std::size_t>(n));
}

bool bind_text(sqlite3_stmt* stmt, int idx, const std::string& v) {
    const auto& api = cyber::sqlite::Api::get();
    return api.bind_text(stmt, idx, v.c_str(), static_cast<int>(v.size()),
                         CYBER_SQLITE_TRANSIENT) == SQLITE_OK;
}

struct Stmt {
    sqlite3_stmt* raw = nullptr;
    Stmt() = default;
    explicit Stmt(sqlite3_stmt* s) : raw(s) {}
    ~Stmt() {
        if (raw != nullptr) cyber::sqlite::Api::get().finalize(raw);
    }
    Stmt(const Stmt&) = delete;
    Stmt& operator=(const Stmt&) = delete;
};

constexpr const char* kRunColumns =
    "run_id, provider, model, task_class, prompt_sha256, response_sha256, "
    "context_sha256, tokens_in, tokens_out, latency_ms, cost, outcome, reward, ts_ns";

ModelRun read_run(sqlite3_stmt* stmt) {
    const auto& api = cyber::sqlite::Api::get();
    ModelRun r;
    int c = 0;
    r.run_id          = column_text(stmt, c++);
    r.provider        = column_text(stmt, c++);
    r.model           = column_text(stmt, c++);
    r.task_class      = column_text(stmt, c++);
    r.prompt_sha256   = column_text(stmt, c++);
    r.response_sha256 = column_text(stmt, c++);
    r.context_sha256  = column_text(stmt, c++);
    r.tokens_in       = static_cast<uint32_t>(api.column_int64(stmt, c++));
    r.tokens_out      = static_cast<uint32_t>(api.column_int64(stmt, c++));
    r.latency_ms      = api.column_double(stmt, c++);
    r.cost            = api.column_double(stmt, c++);
    r.outcome         = column_text(stmt, c++);
    r.reward          = api.column_double(stmt, c++);
    r.ts_ns           = static_cast<uint64_t>(api.column_int64(stmt, c++));
    return r;
}

constexpr const char* kSchema =
    "CREATE TABLE IF NOT EXISTS model_runs("
    "run_id TEXT PRIMARY KEY, provider TEXT NOT NULL, model TEXT NOT NULL,"
    "task_class TEXT NOT NULL, prompt_sha256 TEXT NOT NULL,"
    "response_sha256 TEXT NOT NULL, context_sha256 TEXT NOT NULL,"
    "tokens_in INTEGER NOT NULL, tokens_out INTEGER NOT NULL,"
    "latency_ms REAL NOT NULL, cost REAL NOT NULL, outcome TEXT NOT NULL,"
    "reward REAL NOT NULL, ts_ns INTEGER NOT NULL);"
    "CREATE INDEX IF NOT EXISTS model_runs_task_class ON model_runs(task_class);";

} // namespace

/* ============================================================================
 * ModelRunLedger
 * ========================================================================== */

struct ModelRunLedger::Impl {
    sqlite3* db = nullptr;
};

ModelRunLedger::ModelRunLedger() : impl_(std::make_unique<Impl>()) {}
ModelRunLedger::~ModelRunLedger() { close(); }
ModelRunLedger::ModelRunLedger(ModelRunLedger&&) noexcept = default;
ModelRunLedger& ModelRunLedger::operator=(ModelRunLedger&&) noexcept = default;

bool ModelRunLedger::open(const std::string& path, std::string* err) {
    if (impl_->db != nullptr) return true;
    const auto& api = cyber::sqlite::Api::get();
    sqlite3* db = nullptr;
    const int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX;
    if (api.open_v2(path.c_str(), &db, flags, nullptr) != SQLITE_OK || db == nullptr) {
        set_err(err, db != nullptr ? std::string(api.errmsg(db))
                                    : std::string("sqlite-open-failed"));
        if (db != nullptr) (void)api.close_v2(db);
        return false;
    }
    (void)api.busy_timeout(db, 5000);
    (void)sql_exec(db, "PRAGMA journal_mode=WAL;", nullptr);
    if (!sql_exec(db, kSchema, err)) {
        (void)api.close_v2(db);
        return false;
    }
    impl_->db = db;
    return true;
}

void ModelRunLedger::close() noexcept {
    if (impl_ != nullptr && impl_->db != nullptr) {
        (void)cyber::sqlite::Api::get().close_v2(impl_->db);
        impl_->db = nullptr;
    }
}

bool ModelRunLedger::is_open() const noexcept {
    return impl_ != nullptr && impl_->db != nullptr;
}

bool ModelRunLedger::record(const ModelRun& run, std::string* err) {
    if (!is_open()) {
        set_err(err, "ledger-not-open");
        return false;
    }
    if (run.run_id.empty()) {
        set_err(err, "empty-run-id");
        return false;
    }
    if (!is_sha256_hex(run.prompt_sha256)) {
        set_err(err, "invalid-prompt-sha256");
        return false;
    }
    if (!run.response_sha256.empty() && !is_sha256_hex(run.response_sha256)) {
        set_err(err, "invalid-response-sha256");
        return false;
    }
    if (!run.context_sha256.empty() && !is_sha256_hex(run.context_sha256)) {
        set_err(err, "invalid-context-sha256");
        return false;
    }
    if (!is_known_outcome(run.outcome)) {
        set_err(err, "unknown-outcome:" + run.outcome);
        return false;
    }
    if (!std::isfinite(run.reward) || !std::isfinite(run.latency_ms) ||
        !std::isfinite(run.cost)) {
        set_err(err, "non-finite-value");
        return false;
    }

    const auto& api = cyber::sqlite::Api::get();
    const std::string sql =
        "INSERT INTO model_runs(" + std::string(kRunColumns) + ") VALUES("
        "?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)";
    sqlite3_stmt* raw = nullptr;
    if (api.prepare_v2(impl_->db, sql.c_str(), -1, &raw, nullptr) != SQLITE_OK) {
        set_err(err, std::string("prepare-failed:") + api.errmsg(impl_->db));
        return false;
    }
    Stmt stmt(raw);
    bool bound = true;
    bound &= bind_text(stmt.raw, 1, run.run_id);
    bound &= bind_text(stmt.raw, 2, run.provider);
    bound &= bind_text(stmt.raw, 3, run.model);
    bound &= bind_text(stmt.raw, 4, run.task_class);
    bound &= bind_text(stmt.raw, 5, run.prompt_sha256);
    bound &= bind_text(stmt.raw, 6, run.response_sha256);
    bound &= bind_text(stmt.raw, 7, run.context_sha256);
    bound &= api.bind_int64(stmt.raw, 8, run.tokens_in) == SQLITE_OK;
    bound &= api.bind_int64(stmt.raw, 9, run.tokens_out) == SQLITE_OK;
    bound &= api.bind_double(stmt.raw, 10, run.latency_ms) == SQLITE_OK;
    bound &= api.bind_double(stmt.raw, 11, run.cost) == SQLITE_OK;
    bound &= bind_text(stmt.raw, 12, run.outcome);
    bound &= api.bind_double(stmt.raw, 13, run.reward) == SQLITE_OK;
    bound &= api.bind_int64(stmt.raw, 14, static_cast<int64_t>(run.ts_ns)) == SQLITE_OK;
    if (!bound) {
        set_err(err, "bind-failed");
        return false;
    }
    const int rc = api.step(stmt.raw);
    if (rc == SQLITE_CONSTRAINT) {
        set_err(err, "duplicate-run-id:" + run.run_id);
        return false;
    }
    if (rc != SQLITE_DONE) {
        set_err(err, std::string("insert-failed:") + api.errmsg(impl_->db));
        return false;
    }
    return true;
}

std::vector<ModelRun> ModelRunLedger::all() const {
    std::vector<ModelRun> rows;
    if (!is_open()) return rows;
    const auto& api = cyber::sqlite::Api::get();
    const std::string sql =
        "SELECT " + std::string(kRunColumns) + " FROM model_runs ORDER BY run_id";
    sqlite3_stmt* raw = nullptr;
    if (api.prepare_v2(impl_->db, sql.c_str(), -1, &raw, nullptr) != SQLITE_OK) return rows;
    Stmt stmt(raw);
    int rc = api.step(stmt.raw);
    while (rc == SQLITE_ROW) {
        rows.push_back(read_run(stmt.raw));
        rc = api.step(stmt.raw);
    }
    return rows;
}

std::vector<ModelRun> ModelRunLedger::by_task_class(const std::string& task_class) const {
    std::vector<ModelRun> rows;
    if (!is_open()) return rows;
    const auto& api = cyber::sqlite::Api::get();
    const std::string sql = "SELECT " + std::string(kRunColumns) +
                            " FROM model_runs WHERE task_class=?1 ORDER BY run_id";
    sqlite3_stmt* raw = nullptr;
    if (api.prepare_v2(impl_->db, sql.c_str(), -1, &raw, nullptr) != SQLITE_OK) return rows;
    Stmt stmt(raw);
    if (!bind_text(stmt.raw, 1, task_class)) return rows;
    int rc = api.step(stmt.raw);
    while (rc == SQLITE_ROW) {
        rows.push_back(read_run(stmt.raw));
        rc = api.step(stmt.raw);
    }
    return rows;
}

std::string ModelRunLedger::digest() const {
    std::string canon;
    for (const auto& r : all()) {
        canon += r.run_id;            canon.push_back('\x1f');
        canon += r.provider;          canon.push_back('\x1f');
        canon += r.model;             canon.push_back('\x1f');
        canon += r.task_class;        canon.push_back('\x1f');
        canon += r.prompt_sha256;     canon.push_back('\x1f');
        canon += r.response_sha256;   canon.push_back('\x1f');
        canon += r.context_sha256;    canon.push_back('\x1f');
        canon += std::to_string(r.tokens_in);  canon.push_back('\x1f');
        canon += std::to_string(r.tokens_out); canon.push_back('\x1f');
        canon += format_double(r.latency_ms);  canon.push_back('\x1f');
        canon += format_double(r.cost);        canon.push_back('\x1f');
        canon += r.outcome;           canon.push_back('\x1f');
        canon += format_double(r.reward);      canon.push_back('\x1f');
        canon += std::to_string(r.ts_ns);      canon.push_back('\x1e');
    }
    return cyber::core::sha256_hex(canon);
}

/* ============================================================================
 * RouterPolicy
 * ========================================================================== */

RouterPolicy::RouterPolicy(double exploration) : exploration_(exploration) {}

void RouterPolicy::add_arm(const std::string& task_class, const std::string& model) {
    (void)tasks_[task_class].arms.try_emplace(model);
}

void RouterPolicy::observe(const std::string& task_class, const std::string& model,
                           double reward) {
    if (!std::isfinite(reward)) return; /* an unmeasured reward is not evidence */
    Arm& arm = tasks_[task_class].arms[model];
    ++arm.pulls;
    arm.total += reward;
}

void RouterPolicy::set_fallback(const std::string& task_class, const std::string& model) {
    tasks_[task_class].fallback = model;
}

std::string RouterPolicy::choose(const std::string& task_class) const {
    const auto it = tasks_.find(task_class);
    if (it == tasks_.end()) return {};
    const TaskData& td = it->second;

    /* Untried arms first; std::map order gives the lexicographic tie-break. */
    for (const auto& [model, arm] : td.arms) {
        if (arm.pulls == 0) return model;
    }
    if (td.arms.empty()) return td.fallback;

    uint64_t total = 0;
    for (const auto& [model, arm] : td.arms) total += arm.pulls;

    std::string best;
    double best_ucb = -std::numeric_limits<double>::infinity();
    const double log_total = std::log(static_cast<double>(total));
    for (const auto& [model, arm] : td.arms) {
        const double mean = arm.total / static_cast<double>(arm.pulls);
        const double ucb =
            mean + exploration_ * std::sqrt(log_total / static_cast<double>(arm.pulls));
        if (ucb > best_ucb) { /* strict > keeps the lexicographically first on ties */
            best_ucb = ucb;
            best = model;
        }
    }
    return best;
}

std::vector<ArmStats> RouterPolicy::stats(const std::string& task_class) const {
    std::vector<ArmStats> out;
    const auto it = tasks_.find(task_class);
    if (it == tasks_.end()) return out;
    const TaskData& td = it->second;

    uint64_t total = 0;
    for (const auto& [model, arm] : td.arms) total += arm.pulls;
    const double log_total =
        total > 0 ? std::log(static_cast<double>(total)) : 0.0;

    for (const auto& [model, arm] : td.arms) {
        ArmStats s;
        s.model = model;
        s.pulls = arm.pulls;
        if (arm.pulls == 0) {
            s.mean_reward = 0.0;
            s.ucb = std::numeric_limits<double>::infinity();
        } else {
            s.mean_reward = arm.total / static_cast<double>(arm.pulls);
            s.ucb = s.mean_reward +
                    exploration_ *
                        std::sqrt(log_total / static_cast<double>(arm.pulls));
        }
        out.push_back(std::move(s));
    }
    return out;
}

bool RouterPolicy::save(const std::string& path, std::string* err) const {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
        set_err(err, "cannot-open-for-write:" + path);
        return false;
    }
    out << "cyber.router_policy v1\n";
    out << "exploration " << format_double(exploration_) << '\n';
    for (const auto& [task_class, td] : tasks_) {
        out << "task " << encode_token(task_class) << '\n';
        out << "fallback " << encode_token(td.fallback) << '\n';
        for (const auto& [model, arm] : td.arms) {
            out << "arm " << encode_token(model) << ' ' << arm.pulls << ' '
                << format_double(arm.total) << '\n';
        }
    }
    if (!out) {
        set_err(err, "write-failed:" + path);
        return false;
    }
    return true;
}

bool RouterPolicy::load(const std::string& path, std::string* err) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        set_err(err, "cannot-open-for-read:" + path);
        return false;
    }
    std::string line;
    if (!std::getline(in, line) || line != "cyber.router_policy v1") {
        set_err(err, "bad-header");
        return false;
    }

    std::map<std::string, TaskData> parsed;
    double exploration = kDefaultExploration;
    std::string current_task;
    bool saw_exploration = false;

    while (std::getline(in, line)) {
        if (line.empty()) continue;
        std::istringstream ss(line);
        std::string tag;
        ss >> tag;
        if (tag == "exploration") {
            std::string value;
            if (!(ss >> value)) {
                set_err(err, "bad-exploration");
                return false;
            }
            try {
                exploration = std::stod(value);
            } catch (...) {
                set_err(err, "bad-exploration");
                return false;
            }
            saw_exploration = true;
        } else if (tag == "task") {
            std::string enc;
            if (!(ss >> enc) || !decode_token(enc, &current_task)) {
                set_err(err, "bad-task");
                return false;
            }
            (void)parsed[current_task];
        } else if (tag == "fallback") {
            std::string enc, model;
            if (current_task.empty() || !(ss >> enc) || !decode_token(enc, &model)) {
                set_err(err, "bad-fallback");
                return false;
            }
            parsed[current_task].fallback = model;
        } else if (tag == "arm") {
            std::string enc, model, pulls_s, total_s;
            if (current_task.empty() || !(ss >> enc >> pulls_s >> total_s) ||
                !decode_token(enc, &model)) {
                set_err(err, "bad-arm");
                return false;
            }
            try {
                Arm arm;
                arm.pulls = static_cast<uint32_t>(std::stoul(pulls_s));
                arm.total = std::stod(total_s);
                parsed[current_task].arms[model] = arm;
            } catch (...) {
                set_err(err, "bad-arm-value");
                return false;
            }
        } else {
            set_err(err, "unknown-tag:" + tag);
            return false;
        }
    }
    if (!saw_exploration) {
        set_err(err, "missing-exploration");
        return false;
    }
    tasks_ = std::move(parsed);
    exploration_ = exploration;
    return true;
}

/* ============================================================================
 * Distillation export
 * ========================================================================== */

std::vector<DistillExample> select_distill_examples(const ModelRunLedger& ledger,
                                                    const std::string& task_class,
                                                    double min_reward,
                                                    size_t max_n) {
    std::vector<DistillExample> out;
    if (max_n == 0) return out;

    /* Dedupe by (prompt, response), keeping the highest reward per pair. */
    std::map<std::pair<std::string, std::string>, double> best;
    for (const auto& run : ledger.by_task_class(task_class)) {
        if (run.outcome != kSealedOutcome) continue;
        if (!std::isfinite(run.reward) || run.reward < min_reward) continue;
        if (!is_sha256_hex(run.prompt_sha256) || !is_sha256_hex(run.response_sha256)) {
            continue;
        }
        const auto key = std::make_pair(run.prompt_sha256, run.response_sha256);
        const auto it = best.find(key);
        if (it == best.end() || run.reward > it->second) best[key] = run.reward;
    }
    out.reserve(best.size());
    for (const auto& [key, reward] : best) {
        out.push_back(DistillExample{task_class, key.first, key.second, reward});
    }
    std::sort(out.begin(), out.end(),
              [](const DistillExample& a, const DistillExample& b) {
                  if (a.reward != b.reward) return a.reward > b.reward;
                  if (a.prompt_sha256 != b.prompt_sha256) {
                      return a.prompt_sha256 < b.prompt_sha256;
                  }
                  return a.response_sha256 < b.response_sha256;
              });
    if (out.size() > max_n) out.resize(max_n);
    return out;
}

std::string export_distill_manifest(const std::vector<DistillExample>& examples) {
    std::set<std::string> task_classes;
    double sum = 0.0;
    double min_reward = std::numeric_limits<double>::infinity();
    double max_reward = -std::numeric_limits<double>::infinity();
    size_t finite = 0;
    for (const auto& e : examples) {
        /* The U06 export boundary screens metadata too: a task class that
         * carries secret material is redacted before it can reach a shard. */
        task_classes.insert(cyber::history::redact_secrets(e.task_class));
        if (std::isfinite(e.reward)) {
            sum += e.reward;
            min_reward = std::min(min_reward, e.reward);
            max_reward = std::max(max_reward, e.reward);
            ++finite;
        }
    }

    std::string out;
    out += "{\"record\":\"manifest\",\"schema\":\"cyber.distill.v1\","
           "\"producer\":\"cyber::learn\",\"examples\":";
    out += std::to_string(examples.size());
    out += ",\"task_classes\":[";
    bool first = true;
    for (const auto& tc : task_classes) {
        if (!first) out.push_back(',');
        first = false;
        out += '"';
        out += json_escape(tc);
        out.push_back('"');
    }
    out += "],\"reward_mean\":";
    out += finite > 0 ? format_double(sum / static_cast<double>(finite)) : "null";
    out += ",\"reward_min\":";
    out += finite > 0 ? format_double(min_reward) : "null";
    out += ",\"reward_max\":";
    out += finite > 0 ? format_double(max_reward) : "null";
    out += "}\n";

    for (const auto& e : examples) {
        out += "{\"record\":\"example\",\"task_class\":\"";
        out += json_escape(cyber::history::redact_secrets(e.task_class));
        out += "\",\"prompt_sha256\":\"";
        out += json_escape(e.prompt_sha256);
        out += "\",\"response_sha256\":\"";
        out += json_escape(e.response_sha256);
        out += "\",\"reward\":";
        out += std::isfinite(e.reward) ? format_double(e.reward) : "null";
        out += "}\n";
    }
    return out;
}

/* ============================================================================
 * Learning Ladder L0-L4
 * ========================================================================== */

const char* learning_level_name(LearningLevel level) noexcept {
    switch (level) {
        case LearningLevel::L0_Retrieval: return "L0_retrieval";
        case LearningLevel::L1_Readout: return "L1_readout";
        case LearningLevel::L2_ModelLearning: return "L2_model_learning";
        case LearningLevel::L3_Transfer: return "L3_transfer";
        case LearningLevel::L4_Consolidation: return "L4_consolidation";
    }
    return "L0_retrieval";
}

bool learning_level_is_learning(LearningLevel level) noexcept {
    return static_cast<uint8_t>(level) >=
           static_cast<uint8_t>(LearningLevel::L2_ModelLearning);
}

namespace {

struct PairedComparison {
    bool   valid = false;
    bool   insufficient = false; /* fewer than kMinPromotionSeeds pairs */
    size_t n = 0;
    double mean = 0.0;  /* mean(a - b) */
    double ci_lo = 0.0; /* one-sided lower bound at the caller's confidence */
    double ci_hi = 0.0; /* one-sided upper bound at the caller's confidence */
};

/*
 * a - b, paired by index.  The bounds come from the shipped paired TOST
 * primitive with a zero margin: for alpha = 1 - confidence its (1 - 2 alpha)
 * interval has exactly the one-sided 1 - alpha bounds.  Fewer than
 * kMinPromotionSeeds pairs is typed `insufficient`, never a pass.
 */
PairedComparison paired_comparison(const std::vector<double>& a,
                                   const std::vector<double>& b,
                                   double confidence) {
    PairedComparison out;
    if (a.size() != b.size()) return out;
    out.n = a.size();
    if (out.n < kMinPromotionSeeds) {
        out.insufficient = true;
        return out;
    }
    if (!(std::isfinite(confidence) && confidence > 0.5 && confidence < 1.0)) {
        return out;
    }
    for (const double x : a) {
        if (!std::isfinite(x)) return out;
    }
    for (const double x : b) {
        if (!std::isfinite(x)) return out;
    }
    const double alpha = 1.0 - confidence;
    const cyber::stats::TostResult tost =
        cyber::stats::tost_paired(a.data(), b.data(), a.size(), 0.0, alpha);
    if (!tost.valid) return out;
    out.valid = true;
    out.mean = tost.diff;
    out.ci_lo = tost.ci_lo;
    out.ci_hi = tost.ci_hi;
    return out;
}

/* Canonical, field-separated serialization of everything that shapes the
 * verdict.  The shortest round-trip double form keeps it byte-stable. */
std::string ladder_receipt_payload(const LadderEvidence& ev, const LadderVerdict& v) {
    std::string s = "cyber.learning_ladder.v1\n";
    s += "claim ";
    s += learning_level_name(v.claimed_level);
    s += '\n';

    s += "retrieval ";
    s += ev.retrieval_active ? "1" : "0";
    s += ' ';
    s += format_double(ev.retrieval_accuracy_gain);
    s += '\n';

    s += "readout ";
    s += ev.readout_calibrated ? "1" : "0";
    s += ' ';
    s += format_double(ev.readout_gain);
    s += '\n';

    s += "l2 ";
    s += ev.has_bare_model_control ? "1" : "0";
    s += ' ';
    s += ev.retrieval_off ? "1" : "0";
    s += ' ';
    s += format_double(ev.sesoi_bpb);
    s += ' ';
    s += format_double(ev.confidence);
    s += '\n';

    const auto append_vec = [&s](const char* tag, const std::vector<double>& xs) {
        s += tag;
        s += ' ';
        s += std::to_string(xs.size());
        for (const double x : xs) {
            s += ' ';
            s += format_double(x);
        }
        s += '\n';
    };
    append_vec("control", ev.control_bpb);
    append_vec("candidate", ev.candidate_bpb);

    s += "transfer ";
    s += ev.has_transfer_holdout ? "1" : "0";
    s += '\n';
    append_vec("transfer_control", ev.transfer_control_bpb);
    append_vec("transfer_candidate", ev.transfer_candidate_bpb);

    s += "retention ";
    s += ev.has_retention_holdout ? "1" : "0";
    s += ' ';
    s += format_double(ev.forgetting_tolerance_bpb);
    s += '\n';
    append_vec("retention_before", ev.retention_before_bpb);
    append_vec("retention_after", ev.retention_after_bpb);

    s += "highest ";
    s += learning_level_name(v.highest);
    s += '\n';
    s += "accepted ";
    s += v.accepted ? "1" : "0";
    s += '\n';
    s += "is_learning ";
    s += v.is_learning ? "1" : "0";
    s += '\n';
    s += "seeds ";
    s += std::to_string(v.seeds);
    s += '\n';
    s += "gain ";
    s += format_double(v.gain_bpb);
    s += ' ';
    s += format_double(v.gain_ci_lo);
    s += ' ';
    s += format_double(v.gain_ci_hi);
    s += '\n';
    s += "transfer_gain ";
    s += format_double(v.transfer_gain_bpb);
    s += ' ';
    s += format_double(v.transfer_ci_lo);
    s += '\n';
    s += "forgetting ";
    s += format_double(v.forgetting_delta_bpb);
    s += ' ';
    s += format_double(v.forgetting_ci_hi);
    s += ' ';
    s += v.anti_forgetting_ok ? "1" : "0";
    s += '\n';
    s += "status ";
    s += v.status;
    s += '\n';
    s += "reason ";
    s += v.reason;
    s += '\n';
    return s;
}

} // namespace

LadderVerdict classify_learning_claim(const LadderEvidence& ev,
                                      LearningLevel claimed) {
    LadderVerdict v;
    v.claimed_level = claimed;
    v.claimed_learning = learning_level_is_learning(claimed);

    const double sesoi =
        (std::isfinite(ev.sesoi_bpb) && ev.sesoi_bpb >= 0.0) ? ev.sesoi_bpb : 0.01;
    v.sesoi_bpb = sesoi;

    const PairedComparison l2 =
        ev.has_bare_model_control
            ? paired_comparison(ev.control_bpb, ev.candidate_bpb, ev.confidence)
            : PairedComparison{};
    const PairedComparison l3 =
        ev.has_transfer_holdout
            ? paired_comparison(ev.transfer_control_bpb, ev.transfer_candidate_bpb,
                                ev.confidence)
            : PairedComparison{};
    /* after - before: a positive mean is forgetting. */
    const PairedComparison retention =
        ev.has_retention_holdout
            ? paired_comparison(ev.retention_after_bpb, ev.retention_before_bpb,
                                ev.confidence)
            : PairedComparison{};

    v.seeds = l2.n;
    v.gain_bpb = l2.mean;
    v.gain_ci_lo = l2.ci_lo;
    v.gain_ci_hi = l2.ci_hi;
    v.transfer_gain_bpb = l3.mean;
    v.transfer_ci_lo = l3.ci_lo;
    v.forgetting_delta_bpb = retention.mean;
    v.forgetting_ci_hi = retention.ci_hi;

    const double tolerance =
        (std::isfinite(ev.forgetting_tolerance_bpb) &&
         ev.forgetting_tolerance_bpb >= 0.0)
            ? ev.forgetting_tolerance_bpb
            : 0.0;
    /* The upper one-sided bound must fit inside the declared tolerance: a
     * noisy retention sample cannot pass on its point estimate alone. */
    v.anti_forgetting_ok = retention.valid && retention.ci_hi <= tolerance;

    const bool retrieval_evidence =
        ev.retrieval_active || ev.retrieval_accuracy_gain > 0.0;

    LearningLevel highest = LearningLevel::L0_Retrieval;
    if (ev.readout_calibrated || ev.readout_gain > 0.0) {
        highest = LearningLevel::L1_Readout;
    }

    enum class Holdout { None, Insufficient, Invalid, NoGain, Promoted };

    const bool retrieval_not_off = ev.has_bare_model_control && !ev.retrieval_off;
    Holdout holdout = Holdout::None;
    if (ev.has_bare_model_control && ev.retrieval_off) {
        if (l2.insufficient) {
            holdout = Holdout::Insufficient;
        } else if (!l2.valid) {
            holdout = Holdout::Invalid;
        } else if (!(l2.ci_lo > 0.0) || !(l2.mean >= sesoi)) {
            holdout = Holdout::NoGain;
        } else {
            holdout = Holdout::Promoted;
            highest = LearningLevel::L2_ModelLearning;
        }
    }

    if (holdout == Holdout::Promoted && l3.valid && l3.ci_lo > 0.0 &&
        l3.mean >= sesoi) {
        highest = LearningLevel::L3_Transfer;
    }
    if (highest == LearningLevel::L3_Transfer && v.anti_forgetting_ok) {
        highest = LearningLevel::L4_Consolidation;
    }

    /* Quarantine only an update that actually demonstrated a holdout gain:
     * a retention failure can never demote or rescue the L0/L1 classification. */
    const bool quarantined =
        holdout == Holdout::Promoted && retention.valid && !v.anti_forgetting_ok;

    const auto finish = [&]() {
        v.highest = highest;
        v.is_learning = learning_level_is_learning(highest) && !quarantined;
        v.receipt_sha256 = cyber::core::sha256_hex(ladder_receipt_payload(ev, v));
        return v;
    };

    if (!v.claimed_learning) {
        if (static_cast<uint8_t>(claimed) <= static_cast<uint8_t>(highest)) {
            v.accepted = true;
            v.status = std::string("CLASSIFIED:") + learning_level_name(highest);
            v.reason = "claim-is-not-a-learning-claim";
        } else if (highest == LearningLevel::L0_Retrieval) {
            v.status = "RED:l0-called-readout";
            v.reason = "only retrieval evidence; a readout claim is L1 at most";
        } else {
            v.status = std::string("RED:overclaimed:") + learning_level_name(highest);
            v.reason = "claim exceeds the evidenced ladder level";
        }
        return finish();
    }

    if (retrieval_not_off) {
        v.status = "RED:retrieval-not-off";
        v.reason = "the un-augmented control must run with retrieval OFF";
        return finish();
    }

    switch (holdout) {
        case Holdout::None:
            if (retrieval_evidence && highest == LearningLevel::L0_Retrieval) {
                v.status = "RED:l0-called-learning";
                v.reason = "only retrieval evidence; retrieval is L0, never learning";
            } else if (highest == LearningLevel::L1_Readout) {
                v.status = "RED:l1-called-learning";
                v.reason = "only readout/adapter calibration; that is L1, never learning";
            } else {
                v.status = "NODATA:no-bare-model-control";
                v.reason = "no bare-model holdout against an un-augmented control";
            }
            return finish();
        case Holdout::Insufficient:
            v.status = "NODATA:insufficient-evidence";
            v.reason = "an L2 promotion needs >= " +
                       std::to_string(kMinPromotionSeeds) + " matched seeds";
            return finish();
        case Holdout::Invalid:
            v.status = "NODATA:invalid-holdout-comparison";
            v.reason = "control/candidate bpb are not a finite paired sample";
            return finish();
        case Holdout::NoGain:
            v.status = "NODATA:no-holdout-gain-clear-of-zero";
            v.reason = "holdout bpb gain is not clear of 0 or below SESOI";
            return finish();
        case Holdout::Promoted:
            break;
    }

    if (quarantined) {
        v.status = "QUARANTINED:forgetting";
        v.reason = "retention degradation " + format_double(retention.mean) +
                   " bpb (upper bound " + format_double(retention.ci_hi) +
                   ") exceeds tolerance " + format_double(tolerance);
        return finish();
    }

    if (static_cast<uint8_t>(claimed) <= static_cast<uint8_t>(highest)) {
        v.accepted = true;
        v.status = std::string("PROMOTED:") + learning_level_name(highest);
        v.reason = "bare-model-holdout gain over an un-augmented control";
        return finish();
    }

    /* The claim goes beyond the highest evidenced level: type why. */
    if (claimed == LearningLevel::L3_Transfer &&
        highest == LearningLevel::L2_ModelLearning) {
        if (!ev.has_transfer_holdout) {
            v.status = "NODATA:no-transfer-evidence";
            v.reason = "L3 needs a disjoint-task holdout";
        } else if (l3.insufficient) {
            v.status = "NODATA:insufficient-evidence";
            v.reason = "the transfer holdout needs >= 3 matched seeds";
        } else if (!l3.valid) {
            v.status = "NODATA:invalid-transfer-comparison";
            v.reason = "transfer control/candidate bpb are not a finite paired sample";
        } else {
            v.status = "NODATA:transfer-gain-not-clear-of-zero";
            v.reason = "the transfer gain is not clear of 0 or below SESOI";
        }
        return finish();
    }

    if (claimed == LearningLevel::L4_Consolidation) {
        if (!ev.has_retention_holdout) {
            v.status = "NODATA:no-consolidation-evidence";
            v.reason = "L4 needs a retention holdout on a second task";
        } else if (retention.insufficient) {
            v.status = "NODATA:insufficient-evidence";
            v.reason = "the retention holdout needs >= 3 matched seeds";
        } else if (!retention.valid) {
            v.status = "NODATA:invalid-retention-comparison";
            v.reason = "retention before/after bpb are not a finite paired sample";
        } else {
            v.status = "NODATA:no-transfer-evidence";
            v.reason = "L4 requires L3 transfer evidence first";
        }
        return finish();
    }

    v.status = std::string("RED:overclaimed:") + learning_level_name(highest);
    v.reason = "claim exceeds the evidenced ladder level";
    return finish();
}

/* ============================================================================
 * Demonstration
 * ========================================================================== */

namespace {

struct SplitMix64 {
    uint64_t state = 0;
    uint64_t next() noexcept {
        uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }
    double unit() noexcept {
        return static_cast<double>(next() >> 11) * (1.0 / 9007199254740992.0);
    }
};

} // namespace

DemoReport run_learning_demo(uint32_t pulls, uint64_t seed) {
    DemoReport rep;
    rep.task_class = "arith-rewrite";
    rep.strong_model = "model-strong";
    rep.weak_model = "model-weak";
    rep.pulls = pulls;

    ModelRunLedger ledger;
    std::string err;
    if (!ledger.open(":memory:", &err)) {
        rep.verdict = "NODATA:ledger-open-failed:" + err;
        return rep;
    }

    RouterPolicy router;
    router.add_arm(rep.task_class, rep.strong_model);
    router.add_arm(rep.task_class, rep.weak_model);
    router.set_fallback(rep.task_class, rep.weak_model);

    constexpr double kStrongSuccess = 0.80;
    constexpr double kWeakSuccess = 0.45;
    SplitMix64 rng{seed};

    for (uint32_t i = 0; i < pulls; ++i) {
        const std::string model = router.choose(rep.task_class);
        const double p = model == rep.strong_model ? kStrongSuccess : kWeakSuccess;
        const bool solved = rng.unit() < p;

        /* Toy arithmetic string-rewriting task: a + b*2. */
        const uint32_t a = i % 7 + 1;
        const uint32_t b = (i * 3) % 7 + 1;
        const std::string prompt =
            std::to_string(a) + "+" + std::to_string(b) + "*2";
        const int correct = static_cast<int>(a) + static_cast<int>(b) * 2;
        const int answer =
            solved ? correct : correct + 1 + static_cast<int>(rng.next() % 3);
        const std::string response = std::to_string(answer);

        ModelRun run;
        run.run_id = "run-" + std::to_string(i);
        run.provider = "demo";
        run.model = model;
        run.task_class = rep.task_class;
        run.prompt_sha256 = cyber::core::sha256_hex(prompt);
        run.response_sha256 = cyber::core::sha256_hex(response);
        run.context_sha256 = cyber::core::sha256_hex("ctx:" + prompt);
        run.tokens_in = static_cast<uint32_t>(prompt.size());
        run.tokens_out = static_cast<uint32_t>(response.size());
        run.latency_ms = 1.0 + static_cast<double>(i % 5);
        run.cost = 0.0;
        run.outcome = solved ? kSealedOutcome : kRejectedOutcome;
        run.reward = solved ? 1.0 : 0.0;
        run.ts_ns = i;

        if (!ledger.record(run, &err)) {
            rep.verdict = "NODATA:record-failed:" + err;
            return rep;
        }
        router.observe(rep.task_class, model, run.reward);
        if (solved) ++rep.sealed_runs; else ++rep.rejected_runs;
    }

    rep.arms = router.stats(rep.task_class);
    rep.chosen = router.choose(rep.task_class);

    const auto examples = select_distill_examples(ledger, rep.task_class, 1.0, 64);
    rep.distill_examples = examples.size();
    rep.manifest = export_distill_manifest(examples);

    bool have_strong = false;
    bool have_weak = false;
    double strong_mean = 0.0;
    double weak_mean = 0.0;
    for (const auto& arm : rep.arms) {
        if (arm.model == rep.strong_model) { strong_mean = arm.mean_reward; have_strong = true; }
        if (arm.model == rep.weak_model) { weak_mean = arm.mean_reward; have_weak = true; }
    }
    if (rep.chosen == rep.strong_model && have_strong && have_weak &&
        strong_mean > weak_mean) {
        rep.verdict = "CONVERGED";
    } else {
        rep.verdict = "NODATA:not-converged";
    }
    return rep;
}

} // namespace cyber::learn
