#include "cyber/session_dag.hpp"

#include "cyber/core.hpp"
#include "cyber/retry_policy.hpp"
#include "cyber/sqlite_dyn.hpp"
#include "cyber/tunables.hpp"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <future>
#include <limits>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace cyber::dag {

namespace {

using cyber::sqlite::Api;

/* ---------------------------------------------------------------------------
 * Small text helpers
 * ------------------------------------------------------------------------- */

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 2);
    for (unsigned char ch : s) {
        switch (ch) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b";  break;
            case '\f': out += "\\f";  break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                if (ch < 0x20) {
                    static constexpr char kHex[] = "0123456789abcdef";
                    out += "\\u00";
                    out.push_back(kHex[(ch >> 4) & 0x0f]);
                    out.push_back(kHex[ch & 0x0f]);
                } else {
                    out.push_back(static_cast<char>(ch));
                }
        }
    }
    return out;
}

std::string json_str(std::string_view s) { return "\"" + json_escape(s) + "\""; }

/* Length-prefixed field: "<len>:<bytes>". Concatenation is unambiguous. */
void put_field(std::string& out, std::string_view value) {
    out += std::to_string(value.size());
    out += ':';
    out.append(value.data(), value.size());
}

bool get_field(std::string_view in, std::size_t& pos, std::string& out) {
    std::size_t len = 0;
    std::size_t i = pos;
    bool any = false;
    while (i < in.size() && in[i] != ':') {
        const char c = in[i];
        if (c < '0' || c > '9') return false;
        len = len * 10 + static_cast<std::size_t>(c - '0');
        any = true;
        ++i;
    }
    if (!any || i >= in.size() || in[i] != ':') return false;
    const std::size_t start = i + 1;
    if (start + len > in.size()) return false;
    out.assign(in.substr(start, len));
    pos = start + len;
    return true;
}

std::string tagged(std::string_view tag, std::string_view value) {
    std::string out(tag);
    out += '=';
    put_field(out, value);
    out += '\n';
    return out;
}

uint64_t steady_now_ns() {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count());
}

/* ---------------------------------------------------------------------------
 * Bounded execution and artifact admission
 * ------------------------------------------------------------------------- */

/* Runs the executor, waiting at most timeout_ns when it is non-zero.
 *
 * The work runs on a std::async thread. On timeout we record the honest typed
 * failure and move the future into `outstanding`: the DAG stops waiting for
 * this node's RESULT but still joins every outstanding executor before
 * execute() returns. Nothing is detached, so an executor that captured the
 * caller's state can never outlive it (no use-after-free). A genuinely hung
 * executor therefore delays the DAG's return - the honest limit - but never
 * corrupts it and never blocks the other ready nodes in the meantime. */
NodeResult run_bounded(const Executor& executor, const DagNode& node,
                       const std::vector<NodeArtifact>& inputs,
                       uint64_t timeout_ns, bool& timed_out,
                       std::vector<std::future<NodeResult>>& outstanding) {
    timed_out = false;
    if (timeout_ns == 0) return executor(node, inputs);

    std::future<NodeResult> fut = std::async(
        std::launch::async,
        [executor, node, inputs]() { return executor(node, inputs); });
    if (fut.wait_for(std::chrono::nanoseconds(timeout_ns)) != std::future_status::ready) {
        timed_out = true;
        outstanding.push_back(std::move(fut));
        return NodeResult{};
    }
    return fut.get(); /* rethrows an executor exception in the caller */
}

/* Typed refusal for a result carrying an over-cap artifact, or an empty string
 * when every artifact is admissible. The byte count is the offending
 * artifact's exact size - deterministic for a given executor output - so the
 * receipt never depends on timing. */
std::string artifact_refusal(const NodeResult& res) {
    for (const auto& a : res.artifacts) {
        if (a.text.size() > kMaxArtifactBytes) {
            return "NODATA:artifact-too-large:" + std::to_string(a.text.size());
        }
    }
    return {};
}

uint64_t seed_from(const std::string& seed, const std::string& id) {
    const std::string h = cyber::core::sha256_hex(seed + "\n" + id);
    uint64_t v = 0;
    for (std::size_t i = 0; i < 16 && i < h.size(); ++i) {
        const char c = h[i];
        uint64_t nib = 0;
        if (c >= '0' && c <= '9') nib = static_cast<uint64_t>(c - '0');
        else if (c >= 'a' && c <= 'f') nib = static_cast<uint64_t>(c - 'a' + 10);
        v = (v << 4) | nib;
    }
    return v;
}

/* ---------------------------------------------------------------------------
 * SQLite helpers (mirrors the pattern used by context_epoch)
 * ------------------------------------------------------------------------- */

struct Stmt final {
    sqlite3_stmt* s = nullptr;

    Stmt() = default;
    explicit Stmt(sqlite3_stmt* stmt) : s(stmt) {}
    ~Stmt() { if (s) Api::get().finalize(s); }

    Stmt(const Stmt&) = delete;
    Stmt& operator=(const Stmt&) = delete;
    Stmt(Stmt&& other) noexcept : s(other.s) { other.s = nullptr; }
    Stmt& operator=(Stmt&& other) noexcept {
        if (this != &other) {
            if (s) Api::get().finalize(s);
            s = other.s;
            other.s = nullptr;
        }
        return *this;
    }

    sqlite3_stmt* get() const noexcept { return s; }
};

bool exec_sql(sqlite3* db, const char* sql, std::string& err) {
    const auto& api = Api::get();
    char* msg = nullptr;
    if (api.exec(db, sql, nullptr, nullptr, &msg) != SQLITE_OK) {
        err = msg ? std::string(msg)
                  : (db ? std::string(api.errmsg(db)) : std::string("sqlite exec failed"));
        if (msg) api.free(msg);
        return false;
    }
    if (msg) api.free(msg);
    return true;
}

void bind_text(sqlite3_stmt* stmt, int index, std::string_view value) {
    Api::get().bind_text(stmt, index, value.data(), static_cast<int>(value.size()),
                         CYBER_SQLITE_TRANSIENT);
}

std::string column_text(sqlite3_stmt* stmt, int column) {
    const auto& api = Api::get();
    const unsigned char* txt = api.column_text(stmt, column);
    if (!txt) return {};
    const int n = api.column_bytes(stmt, column);
    return std::string(reinterpret_cast<const char*>(txt), static_cast<std::size_t>(n));
}

bool prepare(sqlite3* db, const char* sql, Stmt& out, std::string& err) {
    const auto& api = Api::get();
    sqlite3_stmt* raw = nullptr;
    if (api.prepare_v2(db, sql, -1, &raw, nullptr) != SQLITE_OK || raw == nullptr) {
        err = db ? std::string(api.errmsg(db)) : std::string("sqlite prepare failed");
        if (raw) api.finalize(raw);
        return false;
    }
    out = Stmt(raw);
    return true;
}

/* ---------------------------------------------------------------------------
 * Canonical encodings
 * ------------------------------------------------------------------------- */

std::string encode_artifacts(const std::vector<NodeArtifact>& artifacts) {
    std::string out;
    for (const auto& a : artifacts) {
        put_field(out, a.node_id);
        put_field(out, a.name);
        put_field(out, a.sha256);
        put_field(out, a.text);
    }
    return out;
}

bool decode_artifacts(std::string_view in, std::vector<NodeArtifact>& out) {
    std::size_t pos = 0;
    while (pos < in.size()) {
        NodeArtifact a;
        if (!get_field(in, pos, a.node_id)) return false;
        if (!get_field(in, pos, a.name)) return false;
        if (!get_field(in, pos, a.sha256)) return false;
        if (!get_field(in, pos, a.text)) return false;
        out.push_back(std::move(a));
    }
    return true;
}

std::string encode_wait_for(const std::vector<std::string>& wait_for) {
    std::string out;
    for (const auto& id : wait_for) put_field(out, id);
    return out;
}

bool decode_wait_for(std::string_view in, std::vector<std::string>& out) {
    std::size_t pos = 0;
    while (pos < in.size()) {
        std::string id;
        if (!get_field(in, pos, id)) return false;
        out.push_back(std::move(id));
    }
    return true;
}

std::string encode_history(const std::vector<cyber::retry::Attempt>& history) {
    std::string out;
    for (const auto& a : history) {
        put_field(out, std::to_string(a.n));
        put_field(out, a.instruction);
        put_field(out, a.diagnostics);
        put_field(out, cyber::retry::attempt_outcome_name(a.outcome));
        put_field(out, std::to_string(a.elapsed_ms));
        put_field(out, a.sha256);
    }
    return out;
}

bool decode_history(std::string_view in, std::vector<cyber::retry::Attempt>& out) {
    std::size_t pos = 0;
    while (pos < in.size()) {
        std::string f;
        cyber::retry::Attempt a;
        if (!get_field(in, pos, f)) return false;
        a.n = static_cast<uint32_t>(std::stoul(f));
        if (!get_field(in, pos, a.instruction)) return false;
        if (!get_field(in, pos, a.diagnostics)) return false;
        if (!get_field(in, pos, f)) return false;
        if (f == "Success") a.outcome = cyber::retry::AttemptOutcome::Success;
        else if (f == "Fatal") a.outcome = cyber::retry::AttemptOutcome::Fatal;
        else if (f == "NoProgress") a.outcome = cyber::retry::AttemptOutcome::NoProgress;
        else a.outcome = cyber::retry::AttemptOutcome::Retryable;
        if (!get_field(in, pos, f)) return false;
        a.elapsed_ms = std::stoull(f);
        if (!get_field(in, pos, a.sha256)) return false;
        out.push_back(std::move(a));
    }
    return true;
}

/* Order-independent canonical form of the DAG definition. */
std::string canonical_spec(const DagSpec& s) {
    std::string out = "session-dag-v1\n";
    out += tagged("name", s.name);
    out += tagged("seed", s.seed);
    out += tagged("max_parallel", std::to_string(s.max_parallel));
    out += tagged("deadline_ns", std::to_string(s.deadline_ns));
    out += tagged("serial_priority_hpc", s.serial_priority_hpc ? "1" : "0");

    std::vector<std::string> node_blobs;
    node_blobs.reserve(s.nodes.size());
    for (const auto& n : s.nodes) {
        std::string blob;
        blob += tagged("id", n.id);
        blob += tagged("kind", n.kind);
        blob += tagged("prompt", n.prompt);
        blob += tagged("max_attempts", std::to_string(n.max_attempts));
        /* The timeout changes observable behaviour, so it is part of the
         * content identity: a checkpoint taken with one timeout must not be
         * resumed under another. */
        blob += tagged("timeout_ns", std::to_string(n.timeout_ns));
        blob += tagged("deps", std::to_string(n.depends_on.size()));
        for (const auto& d : n.depends_on) blob += tagged("dep", d);
        blob += tagged("outputs", std::to_string(n.outputs.size()));
        for (const auto& o : n.outputs) blob += tagged("out", o);
        /* Priority and barrier membership change admission order, so a
         * checkpoint must not be resumed under a different composition. */
        blob += tagged("workflow_priority", workflow_priority_name(n.workflow_priority));
        blob += tagged("barrier_id", n.barrier_id);
        node_blobs.push_back(std::move(blob));
    }
    std::sort(node_blobs.begin(), node_blobs.end());
    out += tagged("nodes", std::to_string(node_blobs.size()));
    for (const auto& b : node_blobs) out += tagged("node", b);

    std::vector<std::string> barrier_blobs;
    barrier_blobs.reserve(s.barriers.size());
    for (const auto& b : s.barriers) {
        std::string blob;
        blob += tagged("barrier_id", b.barrier_id);
        blob += tagged("serial_priority_hpc", b.serial_priority_hpc ? "1" : "0");
        blob += tagged("block_self_restart", b.block_self_restart ? "1" : "0");
        blob += tagged("wait_for", std::to_string(b.wait_for.size()));
        for (const auto& w : b.wait_for) blob += tagged("wait", w);
        barrier_blobs.push_back(std::move(blob));
    }
    std::sort(barrier_blobs.begin(), barrier_blobs.end());
    out += tagged("barriers", std::to_string(barrier_blobs.size()));
    for (const auto& b : barrier_blobs) out += tagged("barrier", b);
    return out;
}

/* Higher priority wins: P0 -> 0, P5 -> -5 (the existing int scheduler orders
 * larger values first, and a steer "reprioritize:<int>" still overrides). */
int priority_weight(WorkflowPriority p) noexcept { return -static_cast<int>(p); }

std::string session_id_for(const DagSpec& s, const DagNode& n) {
    std::string p = "dag-session-v1\n";
    p += tagged("dag", s.name);
    p += tagged("seed", s.seed);
    p += tagged("id", n.id);
    p += tagged("kind", n.kind);
    p += tagged("prompt", n.prompt);
    return cyber::core::sha256_hex(p);
}

std::string context_epoch_for(const DagNode& n) {
    std::string p = "dag-epoch-v1\n";
    p += tagged("session", n.session_id);
    p += tagged("deps", std::to_string(n.depends_on.size()));
    for (const auto& d : n.depends_on) p += tagged("dep", d);
    return cyber::core::sha256_hex(p);
}

bool validate_spec(const DagSpec& s, bool has_executor, std::string* err) {
    auto fail = [err](std::string reason) {
        if (err) *err = std::move(reason);
        return false;
    };
    if (!has_executor) return fail("NODATA:no-executor");
    if (s.max_parallel == 0) return fail("RED:max-parallel-zero");
    if (s.nodes.empty()) return fail("RED:empty-dag");

    std::set<std::string> ids;
    for (const auto& n : s.nodes) {
        if (n.id.empty()) return fail("RED:empty-id");
        if (!ids.insert(n.id).second) return fail("RED:duplicate-id:" + n.id);
    }
    std::map<std::string, std::vector<std::string>> deps;
    for (const auto& n : s.nodes) {
        std::set<std::string> seen;
        for (const auto& d : n.depends_on) {
            if (d == n.id) return fail("RED:self-dependency:" + n.id);
            if (ids.count(d) == 0) return fail("RED:missing-dependency:" + d);
            if (!seen.insert(d).second) return fail("RED:duplicate-dependency:" + d);
        }
        deps[n.id] = n.depends_on;
    }

    /* Kahn's algorithm for acyclicity. */
    std::map<std::string, std::size_t> indeg;
    for (const auto& n : s.nodes) indeg[n.id] = deps[n.id].size();
    std::map<std::string, std::vector<std::string>> children;
    for (const auto& n : s.nodes) {
        for (const auto& d : n.depends_on) children[d].push_back(n.id);
    }
    std::vector<std::string> queue;
    for (const auto& n : s.nodes) {
        if (indeg[n.id] == 0) queue.push_back(n.id);
    }
    std::size_t visited = 0;
    while (!queue.empty()) {
        const std::string cur = queue.back();
        queue.pop_back();
        ++visited;
        for (const auto& c : children[cur]) {
            if (--indeg[c] == 0) queue.push_back(c);
        }
    }
    if (visited != s.nodes.size()) return fail("RED:cycle");
    if (err) err->clear();
    return true;
}

} // namespace

const char* node_state_name(NodeState state) noexcept {
    switch (state) {
        case NodeState::Pending:   return "Pending";
        case NodeState::Ready:     return "Ready";
        case NodeState::Running:   return "Running";
        case NodeState::Succeeded: return "Succeeded";
        case NodeState::Failed:    return "Failed";
        case NodeState::Skipped:   return "Skipped";
        case NodeState::Cancelled: return "Cancelled";
        case NodeState::Count:     break;
    }
    return "Unknown";
}

const char* workflow_priority_name(WorkflowPriority priority) noexcept {
    switch (priority) {
        case WorkflowPriority::P0_SAFETY_CANARY:   return "P0_SAFETY_CANARY";
        case WorkflowPriority::P1_SELF_HEAL:       return "P1_SELF_HEAL";
        case WorkflowPriority::P2_SLA_CRITICAL:    return "P2_SLA_CRITICAL";
        case WorkflowPriority::P3_ACTIVE_EVOLVE:   return "P3_ACTIVE_EVOLVE";
        case WorkflowPriority::P4_DISCOVERY_SPEC:  return "P4_DISCOVERY_SPEC";
        case WorkflowPriority::P5_BACKGROUND_SYNC: return "P5_BACKGROUND_SYNC";
        case WorkflowPriority::Count:              break;
    }
    return "Unknown";
}

/* ===========================================================================
 * Impl
 * ========================================================================= */

struct SessionDag::Impl {
    DagSpec      spec;
    Executor     executor;
    std::string  state_db;

    mutable std::mutex      mu;
    std::condition_variable cv;

    sqlite3*    db = nullptr;
    bool        opened = false;
    std::string dag_id;

    struct NodeRt {
        DagNode                       node;
        NodeState                     state = NodeState::Pending;
        uint32_t                      attempts = 0;
        std::string                   nodata;
        std::string                   instruction_next;
        std::vector<NodeArtifact>     artifacts;
        std::vector<cyber::retry::Attempt> history;
    };

    std::vector<NodeRt>                        rt;
    std::map<std::string, std::size_t>          index;
    std::map<std::string, std::vector<std::string>> dependents;
    std::map<std::string, int>                  priority;
    std::map<std::string, int>                  remaining;
    std::set<std::string>                      ready;
    std::set<std::string>                      paused_nodes;
    std::set<std::string>                      deferred_cancel;
    std::set<std::string>                      deferred_park;
    std::map<std::string, std::string>          deferred_skip;

    /* Workflow composition state (Plan 30 REQ-30-52). The registry is keyed by
     * barrier_id; barrier_state_map holds the persisted "open"/"blocked"
     * value, and preemption_cursor is the last node admitted at a checkpoint.
     * Both survive resume() through the SQLite checkpoint. */
    std::map<std::string, WorkflowBarrier> barriers;
    std::map<std::string, std::string>     barrier_state_map;
    std::string                           preemption_cursor;
    int                                   preemption_cursor_priority = 0;

    struct SteerCmd { std::string node_id; std::string command; };
    std::deque<SteerCmd> steer_queue;
    uint64_t             steer_seq = 0;
    uint64_t             applied_seq = 0;

    bool        abort_flag = false;
    std::string abort_error;
    std::size_t active = 0;
    std::size_t max_seen = 0;
    std::vector<std::string> completed_ids;
    bool        deadline_hit = false;
    bool        ran = false;
    /* Executors that exceeded their node timeout: their results are refused,
     * but they are joined before execute() returns so they can never outlive
     * the state they captured. */
    std::vector<std::future<NodeResult>> outstanding;

    /* --------------------------------------------------------------- db -- */

    bool open_db(std::string& err) {
        if (opened) return true;
        const auto& api = Api::get();
        sqlite3* handle = nullptr;
        const int rc = api.open_v2(state_db.c_str(), &handle,
                                   SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE |
                                       SQLITE_OPEN_FULLMUTEX,
                                   nullptr);
        if (rc != SQLITE_OK || handle == nullptr) {
            err = std::string("session_dag: cannot open ") + state_db + ": " +
                  (handle ? std::string(api.errmsg(handle)) : std::string("open failed"));
            if (handle) api.close_v2(handle);
            return false;
        }
        api.busy_timeout(handle, 5000);
        db = handle;
        opened = true;

        static const char* const kSchema =
            "CREATE TABLE IF NOT EXISTS dag_meta ("
            " dag_id TEXT PRIMARY KEY,"
            " name TEXT NOT NULL,"
            " spec_sha256 TEXT NOT NULL,"
            " status TEXT NOT NULL,"
            " created_ns INTEGER NOT NULL);"
            "CREATE TABLE IF NOT EXISTS dag_nodes ("
            " dag_id TEXT NOT NULL,"
            " node_id TEXT NOT NULL,"
            " state INTEGER NOT NULL,"
            " attempts INTEGER NOT NULL,"
            " session_id TEXT NOT NULL,"
            " context_epoch TEXT NOT NULL,"
            " sha256 TEXT NOT NULL,"
            " nodata TEXT NOT NULL,"
            " instruction_next TEXT NOT NULL,"
            " artifacts TEXT NOT NULL,"
            " history TEXT NOT NULL,"
            " PRIMARY KEY (dag_id, node_id));"
            "CREATE TABLE IF NOT EXISTS dag_barriers ("
            " dag_id TEXT NOT NULL,"
            " barrier_id TEXT NOT NULL,"
            " wait_for TEXT NOT NULL,"
            " serial_priority_hpc INTEGER NOT NULL,"
            " block_self_restart INTEGER NOT NULL,"
            " state TEXT NOT NULL,"
            " PRIMARY KEY (dag_id, barrier_id));"
            "CREATE TABLE IF NOT EXISTS dag_cursor ("
            " dag_id TEXT PRIMARY KEY,"
            " cursor TEXT NOT NULL,"
            " cursor_priority INTEGER NOT NULL,"
            " serial_hpc INTEGER NOT NULL);";
        if (!exec_sql(db, "PRAGMA journal_mode=WAL;", err) ||
            !exec_sql(db, "PRAGMA synchronous=FULL;", err) ||
            !exec_sql(db, kSchema, err)) {
            return false;
        }
        return true;
    }

    void close_db() {
        if (db) {
            Api::get().close_v2(db);
            db = nullptr;
        }
        opened = false;
    }

    void persist_meta_locked(const char* status) {
        std::string err;
        Stmt stmt;
        if (!prepare(db,
                     "INSERT OR REPLACE INTO dag_meta"
                     " (dag_id, name, spec_sha256, status, created_ns) VALUES (?1,?2,?3,?4,?5)",
                     stmt, err)) {
            return;
        }
        const auto& api = Api::get();
        bind_text(stmt.get(), 1, dag_id);
        bind_text(stmt.get(), 2, spec.name);
        bind_text(stmt.get(), 3, dag_id);
        bind_text(stmt.get(), 4, status);
        api.bind_int64(stmt.get(), 5, static_cast<int64_t>(steady_now_ns()));
        api.step(stmt.get());
    }

    void persist_node_locked(std::size_t idx) {
        if (!db) return;
        NodeRt& r = rt[idx];
        std::string err;
        Stmt stmt;
        if (!prepare(db,
                     "INSERT OR REPLACE INTO dag_nodes"
                     " (dag_id, node_id, state, attempts, session_id, context_epoch,"
                     "  sha256, nodata, instruction_next, artifacts, history)"
                     " VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
                     stmt, err)) {
            return;
        }
        const auto& api = Api::get();
        bind_text(stmt.get(), 1, dag_id);
        bind_text(stmt.get(), 2, r.node.id);
        api.bind_int(stmt.get(), 3, static_cast<int>(r.state));
        api.bind_int(stmt.get(), 4, static_cast<int>(r.attempts));
        bind_text(stmt.get(), 5, r.node.session_id);
        bind_text(stmt.get(), 6, r.node.context_epoch);
        bind_text(stmt.get(), 7, r.node.sha256);
        bind_text(stmt.get(), 8, r.nodata);
        bind_text(stmt.get(), 9, r.instruction_next);
        bind_text(stmt.get(), 10, encode_artifacts(r.artifacts));
        bind_text(stmt.get(), 11, encode_history(r.history));
        api.step(stmt.get());
    }

    /* -------------------------------------------------- barriers/cursor -- */

    /* SEALED = Succeeded with a receipt; PARKED = Skipped with a "PARKED:"
     * reason (an intentional park, never a failure). */
    bool node_settled_locked(const NodeRt& r) const {
        if (r.state == NodeState::Succeeded) return !r.node.sha256.empty();
        return r.state == NodeState::Skipped && r.nodata.rfind("PARKED:", 0) == 0;
    }

    bool barrier_open_locked(const std::string& barrier_id) const {
        const auto it = barriers.find(barrier_id);
        if (it == barriers.end()) return false;
        for (const auto& req : it->second.wait_for) {
            const auto nit = index.find(req);
            if (nit == index.end()) return false;
            if (!node_settled_locked(rt[nit->second])) return false;
        }
        return true;
    }

    bool persist_barrier_locked(const std::string& barrier_id) {
        if (!db) return false;
        const auto it = barriers.find(barrier_id);
        if (it == barriers.end()) return false;
        std::string err;
        Stmt stmt;
        if (!prepare(db,
                     "INSERT OR REPLACE INTO dag_barriers"
                     " (dag_id, barrier_id, wait_for, serial_priority_hpc,"
                     "  block_self_restart, state) VALUES (?1,?2,?3,?4,?5,?6)",
                     stmt, err)) {
            return false;
        }
        const auto& api = Api::get();
        const auto& b = it->second;
        bind_text(stmt.get(), 1, dag_id);
        bind_text(stmt.get(), 2, b.barrier_id);
        bind_text(stmt.get(), 3, encode_wait_for(b.wait_for));
        api.bind_int(stmt.get(), 4, b.serial_priority_hpc ? 1 : 0);
        api.bind_int(stmt.get(), 5, b.block_self_restart ? 1 : 0);
        const auto sit = barrier_state_map.find(barrier_id);
        bind_text(stmt.get(), 6, sit == barrier_state_map.end() ? "blocked" : sit->second);
        return api.step(stmt.get()) == SQLITE_DONE;
    }

    void persist_cursor_locked() {
        if (!db) return;
        std::string err;
        Stmt stmt;
        if (!prepare(db,
                     "INSERT OR REPLACE INTO dag_cursor"
                     " (dag_id, cursor, cursor_priority, serial_hpc) VALUES (?1,?2,?3,?4)",
                     stmt, err)) {
            return;
        }
        const auto& api = Api::get();
        bind_text(stmt.get(), 1, dag_id);
        bind_text(stmt.get(), 2, preemption_cursor);
        api.bind_int(stmt.get(), 3, preemption_cursor_priority);
        api.bind_int(stmt.get(), 4, spec.serial_priority_hpc ? 1 : 0);
        api.step(stmt.get());
    }

    /* Recompute every barrier's live state and persist each transition. Called
     * only at node checkpoints (admission boundaries), never mid-node. */
    void refresh_barriers_locked() {
        for (const auto& [id, b] : barriers) {
            (void)b;
            const std::string state = barrier_open_locked(id) ? "open" : "blocked";
            const auto it = barrier_state_map.find(id);
            if (it == barrier_state_map.end() || it->second != state) {
                barrier_state_map[id] = state;
                persist_barrier_locked(id);
            }
        }
    }

    /* Fresh run: the spec's registry replaces whatever this dag_id held. */
    void seed_barriers_locked() {
        barriers.clear();
        barrier_state_map.clear();
        for (const auto& b : spec.barriers) barriers[b.barrier_id] = b;
        for (const auto& [id, b] : barriers) {
            (void)b;
            barrier_state_map[id] = barrier_open_locked(id) ? "open" : "blocked";
            persist_barrier_locked(id);
        }
        preemption_cursor.clear();
        preemption_cursor_priority = 0;
        persist_cursor_locked();
    }

    /* Resume: the checkpoint is authoritative. A barrier present only in the
     * current spec (e.g. an older checkpoint) is still registered. */
    bool load_barriers_locked(std::string& err) {
        const auto& api = Api::get();
        barriers.clear();
        barrier_state_map.clear();
        {
            Stmt stmt;
            if (!prepare(db,
                         "SELECT barrier_id, wait_for, serial_priority_hpc,"
                         " block_self_restart, state FROM dag_barriers WHERE dag_id = ?1",
                         stmt, err)) {
                return false;
            }
            bind_text(stmt.get(), 1, dag_id);
            int rc = api.step(stmt.get());
            while (rc == SQLITE_ROW) {
                WorkflowBarrier b;
                b.barrier_id = column_text(stmt.get(), 0);
                if (!decode_wait_for(column_text(stmt.get(), 1), b.wait_for)) {
                    err = "NODATA:corrupt-barrier:" + b.barrier_id;
                    return false;
                }
                b.serial_priority_hpc = api.column_int(stmt.get(), 2) != 0;
                b.block_self_restart = api.column_int(stmt.get(), 3) != 0;
                barrier_state_map[b.barrier_id] = column_text(stmt.get(), 4);
                barriers[b.barrier_id] = std::move(b);
                rc = api.step(stmt.get());
            }
            if (rc != SQLITE_DONE) {
                err = std::string("NODATA:corrupt-checkpoint:") + api.errmsg(db);
                return false;
            }
        }
        for (const auto& b : spec.barriers) {
            if (barriers.find(b.barrier_id) == barriers.end()) {
                barriers[b.barrier_id] = b;
                barrier_state_map[b.barrier_id] =
                    barrier_open_locked(b.barrier_id) ? "open" : "blocked";
                persist_barrier_locked(b.barrier_id);
            }
        }
        {
            Stmt stmt;
            if (!prepare(db,
                         "SELECT cursor, cursor_priority FROM dag_cursor WHERE dag_id = ?1",
                         stmt, err)) {
                return false;
            }
            bind_text(stmt.get(), 1, dag_id);
            const int rc = api.step(stmt.get());
            if (rc == SQLITE_ROW) {
                preemption_cursor = column_text(stmt.get(), 0);
                preemption_cursor_priority = api.column_int(stmt.get(), 1);
            } else if (rc == SQLITE_DONE) {
                preemption_cursor.clear();
                preemption_cursor_priority = 0;
            } else {
                err = std::string("NODATA:corrupt-checkpoint:") + api.errmsg(db);
                return false;
            }
        }
        return true;
    }

    /* ------------------------------------------------------------ state -- */

    std::string node_record_sha(const NodeRt& r) const {
        std::string p = "dag-node-v1\n";
        p += tagged("id", r.node.id);
        p += tagged("state", node_state_name(r.state));
        p += tagged("attempts", std::to_string(r.attempts));
        p += tagged("nodata", r.nodata);
        p += tagged("instruction_next", r.instruction_next);
        p += tagged("artifacts", std::to_string(r.artifacts.size()));
        for (const auto& a : r.artifacts) {
            p += tagged("node_id", a.node_id);
            p += tagged("name", a.name);
            p += tagged("sha256", a.sha256);
            p += tagged("text", a.text);
        }
        return cyber::core::sha256_hex(p);
    }

    void finalize_locked(std::size_t idx) {
        NodeRt& r = rt[idx];
        r.node.state = r.state;
        r.node.sha256 = node_record_sha(r);
    }

    bool is_terminal(NodeState s) const {
        return s == NodeState::Succeeded || s == NodeState::Failed ||
               s == NodeState::Skipped || s == NodeState::Cancelled;
    }

    std::size_t terminal_count_locked() const {
        std::size_t n = 0;
        for (const auto& r : rt) if (is_terminal(r.state)) ++n;
        return n;
    }

    void init_runtime_locked() {
        rt.assign(spec.nodes.size(), NodeRt{});
        index.clear();
        dependents.clear();
        priority.clear();
        for (std::size_t i = 0; i < spec.nodes.size(); ++i) {
            rt[i].node = spec.nodes[i];
            rt[i].state = NodeState::Pending;
            rt[i].node.state = NodeState::Pending;
            index[rt[i].node.id] = i;
            priority[rt[i].node.id] = priority_weight(rt[i].node.workflow_priority);
        }
        for (const auto& n : spec.nodes) {
            for (const auto& d : n.depends_on) dependents[d].push_back(n.id);
        }
        for (auto& [k, v] : dependents) {
            (void)k;
            std::sort(v.begin(), v.end());
        }
        for (std::size_t i = 0; i < rt.size(); ++i) {
            rt[i].node.session_id = session_id_for(spec, rt[i].node);
            rt[i].node.context_epoch = context_epoch_for(rt[i].node);
            finalize_locked(i);
        }
    }

    void ensure_runtime_locked() {
        if (rt.size() != spec.nodes.size()) init_runtime_locked();
        /* A declared barrier is queryable before the first run; execute()
         * (re)seeds and persists the registry on a fresh run and resume()
         * loads the checkpoint's authoritative copy. */
        if (barriers.empty()) {
            for (const auto& b : spec.barriers) {
                barriers[b.barrier_id] = b;
                barrier_state_map[b.barrier_id] =
                    barrier_open_locked(b.barrier_id) ? "open" : "blocked";
            }
        }
    }

    bool load_checkpoint_locked(std::string& err) {
        const auto& api = Api::get();
        {
            Stmt stmt;
            if (!prepare(db, "SELECT spec_sha256 FROM dag_meta WHERE dag_id = ?1", stmt, err)) {
                return false;
            }
            bind_text(stmt.get(), 1, dag_id);
            const int rc = api.step(stmt.get());
            if (rc == SQLITE_DONE) {
                err = "NODATA:no-checkpoint";
                return false;
            }
            if (rc != SQLITE_ROW) {
                err = std::string("session_dag: meta read failed: ") + api.errmsg(db);
                return false;
            }
            if (column_text(stmt.get(), 0) != dag_id) {
                err = "NODATA:spec-mismatch";
                return false;
            }
        }
        Stmt stmt;
        if (!prepare(db,
                     "SELECT node_id, state, attempts, session_id, context_epoch, sha256,"
                     " nodata, instruction_next, artifacts, history"
                     " FROM dag_nodes WHERE dag_id = ?1",
                     stmt, err)) {
            return false;
        }
        bind_text(stmt.get(), 1, dag_id);
        int rc = api.step(stmt.get());
        while (rc == SQLITE_ROW) {
            const std::string node_id = column_text(stmt.get(), 0);
            const auto it = index.find(node_id);
            if (it == index.end()) {
                err = "NODATA:unknown-node-in-checkpoint:" + node_id;
                return false;
            }
            NodeRt& r = rt[it->second];
            const int st = api.column_int(stmt.get(), 1);
            if (st < 0 || st >= static_cast<int>(NodeState::Count)) {
                err = "NODATA:corrupt-state:" + node_id + ":" + std::to_string(st);
                return false;
            }
            r.state = static_cast<NodeState>(st);
            const int attempts = api.column_int(stmt.get(), 2);
            if (attempts < 0) {
                err = "NODATA:corrupt-attempts:" + node_id;
                return false;
            }
            r.attempts = static_cast<uint32_t>(attempts);
            r.node.session_id = column_text(stmt.get(), 3);
            r.node.context_epoch = column_text(stmt.get(), 4);
            r.node.sha256 = column_text(stmt.get(), 5);
            r.nodata = column_text(stmt.get(), 6);
            r.instruction_next = column_text(stmt.get(), 7);
            r.artifacts.clear();
            if (!decode_artifacts(column_text(stmt.get(), 8), r.artifacts)) {
                err = "NODATA:corrupt-artifacts:" + node_id;
                return false;
            }
            r.history.clear();
            if (!decode_history(column_text(stmt.get(), 9), r.history)) {
                err = "NODATA:corrupt-history:" + node_id;
                return false;
            }
            rc = api.step(stmt.get());
        }
        /* A read that stops on an error (e.g. SQLITE_CORRUPT from a truncated
         * page) must refuse, never quietly resume with the rows seen so far. */
        if (rc != SQLITE_DONE) {
            err = std::string("NODATA:corrupt-checkpoint:") + api.errmsg(db);
            return false;
        }
        return true;
    }

    void cascade_skip_locked(const std::string& root, const std::string& prefix) {
        std::vector<std::string> stack{root};
        std::set<std::string> visited;
        while (!stack.empty()) {
            const std::string cur = stack.back();
            stack.pop_back();
            if (!visited.insert(cur).second) continue;
            const auto it = dependents.find(cur);
            if (it == dependents.end()) continue;
            for (const auto& dep_id : it->second) {
                const auto dit = index.find(dep_id);
                if (dit == index.end()) continue;
                NodeRt& d = rt[dit->second];
                if (is_terminal(d.state)) continue;
                if (d.state == NodeState::Running) {
                    deferred_skip[dep_id] = prefix + root;
                    continue;
                }
                d.state = NodeState::Skipped;
                d.nodata = prefix + root;
                d.instruction_next.clear();
                ready.erase(dep_id);
                finalize_locked(dit->second);
                persist_node_locked(dit->second);
                stack.push_back(dep_id);
            }
        }
    }

    void apply_steering_locked() {
        while (!steer_queue.empty()) {
            const SteerCmd cmd = steer_queue.front();
            steer_queue.pop_front();
            const auto it = index.find(cmd.node_id);
            if (it == index.end()) continue;
            NodeRt& r = rt[it->second];
            if (cmd.command == "pause") {
                paused_nodes.insert(cmd.node_id);
            } else if (cmd.command == "resume") {
                paused_nodes.erase(cmd.node_id);
            } else if (cmd.command.rfind("reprioritize:", 0) == 0) {
                try {
                    priority[cmd.node_id] = std::stoi(cmd.command.substr(13));
                } catch (...) {
                    /* malformed priority: ignore, never crash */
                }
            } else if (cmd.command == "cancel") {
                if (is_terminal(r.state)) continue;
                if (r.state == NodeState::Running) {
                    deferred_cancel.insert(cmd.node_id);
                    continue;
                }
                r.state = NodeState::Cancelled;
                r.nodata = "NODATA:cancelled";
                r.instruction_next.clear();
                ready.erase(cmd.node_id);
                finalize_locked(it->second);
                persist_node_locked(it->second);
                cascade_skip_locked(cmd.node_id, "NODATA:upstream-cancelled:");
            } else if (cmd.command == "park") {
                /* An intentional park, applied at a checkpoint. A running
                 * executor is never interrupted: the park lands when it
                 * returns. */
                if (is_terminal(r.state)) continue;
                if (r.state == NodeState::Running) {
                    deferred_park.insert(cmd.node_id);
                    continue;
                }
                r.state = NodeState::Skipped;
                r.nodata = "PARKED:operator";
                r.instruction_next.clear();
                ready.erase(cmd.node_id);
                finalize_locked(it->second);
                persist_node_locked(it->second);
                cascade_skip_locked(cmd.node_id, "NODATA:upstream-parked:");
            }
        }
        applied_seq = steer_seq;
        cv.notify_all();
    }

    std::vector<NodeArtifact> collect_inputs_locked(const std::string& id) const {
        std::vector<NodeArtifact> out;
        const auto it = index.find(id);
        if (it == index.end()) return out;
        const NodeRt& r = rt[it->second];
        for (const auto& dep : r.node.depends_on) {
            const auto dit = index.find(dep);
            if (dit == index.end()) continue;
            const NodeRt& d = rt[dit->second];
            if (d.state != NodeState::Succeeded) continue; /* never leak non-deps */
            for (const auto& a : d.artifacts) out.push_back(a);
        }
        return out;
    }

    bool deps_succeeded_locked(const std::string& id) const {
        const auto it = index.find(id);
        if (it == index.end()) return false;
        for (const auto& dep : rt[it->second].node.depends_on) {
            const auto dit = index.find(dep);
            if (dit == index.end() || rt[dit->second].state != NodeState::Succeeded) {
                return false;
            }
        }
        return true;
    }

    /* Remaining unsatisfied dependencies, or a terminal-bad state to cascade. */
    void prepare_schedule_locked() {
        remaining.clear();
        ready.clear();
        for (std::size_t i = 0; i < rt.size(); ++i) {
            NodeRt& r = rt[i];
            if (is_terminal(r.state)) continue;
            /* A node left Ready/Running by a crash is re-admitted as Pending.
             * The interrupted attempt is kept in `attempts`/`history` (it did
             * happen), but any artifacts on the row are partial output and are
             * DISCARDED - never resumed. instruction_next stays as the next
             * attempt's input. */
            if (r.state == NodeState::Ready || r.state == NodeState::Running) {
                r.state = NodeState::Pending;
                r.artifacts.clear();
                finalize_locked(i);
                persist_node_locked(i);
            }
        }
        /* Opt-in: a cooperative cancellation is an interruption, not a
         * failure. Re-admit Cancelled nodes and nodes that were skipped only
         * because an upstream was cancelled. Attempts and history are kept;
         * partial artifacts are discarded like a crash-interrupted row. */
        if (spec.resume_cancelled) {
            for (std::size_t i = 0; i < rt.size(); ++i) {
                NodeRt& r = rt[i];
                const bool cancelled = r.state == NodeState::Cancelled;
                const bool upstream_cancelled =
                    r.state == NodeState::Skipped &&
                    r.nodata.rfind("NODATA:upstream-cancelled:", 0) == 0;
                if (!cancelled && !upstream_cancelled) continue;
                r.state = NodeState::Pending;
                r.nodata.clear();
                r.artifacts.clear();
                r.instruction_next.clear();
                finalize_locked(i);
                persist_node_locked(i);
            }
        }
        /* Propagate any terminal-bad upstream state before scheduling. */
        bool changed = true;
        while (changed) {
            changed = false;
            for (std::size_t i = 0; i < rt.size(); ++i) {
                NodeRt& r = rt[i];
                if (is_terminal(r.state) || r.state == NodeState::Running) continue;
                for (const auto& dep : r.node.depends_on) {
                    const auto dit = index.find(dep);
                    if (dit == index.end()) continue;
                    const NodeRt& d = rt[dit->second];
                    std::string reason;
                    if (d.state == NodeState::Failed) reason = "NODATA:upstream-failed:" + d.node.id;
                    else if (d.state == NodeState::Skipped) reason = d.nodata;
                    else if (d.state == NodeState::Cancelled) reason = "NODATA:upstream-cancelled:" + d.node.id;
                    if (!reason.empty()) {
                        r.state = NodeState::Skipped;
                        r.nodata = reason;
                        r.instruction_next.clear();
                        finalize_locked(i);
                        persist_node_locked(i);
                        changed = true;
                        break;
                    }
                }
            }
        }
        for (std::size_t i = 0; i < rt.size(); ++i) {
            NodeRt& r = rt[i];
            if (is_terminal(r.state)) continue;
            int rem = 0;
            for (const auto& dep : r.node.depends_on) {
                const auto dit = index.find(dep);
                if (dit == index.end() || rt[dit->second].state != NodeState::Succeeded) ++rem;
            }
            remaining[r.node.id] = rem;
            if (rem == 0 && r.state == NodeState::Pending) ready.insert(r.node.id);
        }
    }

    /* Highest-priority admissible ready node, without removing it. A node
     * whose barrier is still closed is skipped and reported through `blocked`.
     * Priorities are compared here, at an admission boundary: a running node
     * is never displaced mid-node. */
    std::string peek_ready_locked(std::string* blocked) const {
        std::string best;
        int bestp = std::numeric_limits<int>::min();
        for (const auto& id : ready) {
            if (paused_nodes.count(id) != 0) continue;
            const auto it = index.find(id);
            if (it != index.end() && !rt[it->second].node.barrier_id.empty() &&
                !barrier_open_locked(rt[it->second].node.barrier_id)) {
                if (blocked && blocked->empty()) *blocked = "BLOCKED:barrier-open";
                continue;
            }
            const auto pit = priority.find(id);
            const int p = pit == priority.end() ? 0 : pit->second;
            if (best.empty() || p > bestp || (p == bestp && id < best)) {
                best = id;
                bestp = p;
            }
        }
        return best;
    }

    /* One deliverable at a time under serial-priority HPC mode, either global
     * or declared by the barrier that scopes this node. */
    std::size_t admission_cap_locked(const std::string& id) const {
        if (spec.serial_priority_hpc) return 1;
        const auto it = index.find(id);
        if (it != index.end() && !rt[it->second].node.barrier_id.empty()) {
            const auto b = barriers.find(rt[it->second].node.barrier_id);
            if (b != barriers.end() && b->second.serial_priority_hpc) return 1;
        }
        return spec.max_parallel;
    }

    void on_succeeded_locked(const std::string& id) {
        const auto it = index.find(id);
        if (it == index.end()) return;
        for (const auto& dep_id : dependents[id]) {
            const auto dit = index.find(dep_id);
            if (dit == index.end()) continue;
            if (is_terminal(rt[dit->second].state)) continue;
            auto rem = remaining.find(dep_id);
            if (rem != remaining.end() && rem->second > 0) --rem->second;
            if (rem != remaining.end() && rem->second == 0 &&
                rt[dit->second].state == NodeState::Pending) {
                ready.insert(dep_id);
            }
        }
    }

    void finish_worker_locked(const std::string& id) {
        --active;
        completed_ids.push_back(id);
        cv.notify_all();
    }

    /* ----------------------------------------------------------- worker -- */

    void execute_node(const std::string& id) {
        std::size_t idx = 0;
        uint32_t declared_max_attempts = 0;
        {
            std::lock_guard lk(mu);
            idx = index[id];
            declared_max_attempts = rt[idx].node.max_attempts;
        }

        /* A node left at the DagNode default did not choose its own ceiling, so
         * the process-wide retry.max_attempts knob governs it. */
        uint32_t max_attempts = std::max<uint32_t>(1, declared_max_attempts);
        if (declared_max_attempts == DagNode{}.max_attempts) {
            const auto tunable = cyber::tune::harness_tunables().get("retry.max_attempts");
            if (tunable) {
                max_attempts = static_cast<uint32_t>(std::max(1.0, tunable->value));
            }
        }

        cyber::retry::RetryPolicy policy;
        policy.max_attempts = max_attempts;
        policy.jitter = 0.0;
        policy.no_progress_limit = 2;
        policy.backoff_base_ms = 0;
        policy.backoff_max_ms = 0;
        cyber::retry::RetryBudget budget;
        budget.max_total_attempts = policy.max_attempts;
        cyber::retry::RetryController ctrl(policy, budget, seed_from(spec.seed, id));
        {
            std::lock_guard lk(mu);
            for (const auto& h : rt[idx].history) ctrl.record(h);
        }

        try {
            for (;;) {
                DagNode exec_node;
                std::vector<NodeArtifact> inputs;
                std::string instruction;
                {
                    std::lock_guard lk(mu);
                    if (abort_flag) {
                        finish_worker_locked(id);
                        return;
                    }
                    if (!deps_succeeded_locked(id)) {
                        NodeRt& r = rt[idx];
                        r.state = NodeState::Skipped;
                        r.nodata = "NODATA:upstream-not-succeeded";
                        finalize_locked(idx);
                        persist_node_locked(idx);
                        finish_worker_locked(id);
                        return;
                    }
                    instruction = rt[idx].instruction_next.empty()
                                      ? rt[idx].node.prompt
                                      : rt[idx].instruction_next;
                    rt[idx].attempts += 1;
                    rt[idx].state = NodeState::Running;
                    exec_node = rt[idx].node;
                    exec_node.prompt = instruction;
                    exec_node.state = NodeState::Running;
                    inputs = collect_inputs_locked(id);
                    finalize_locked(idx);
                    persist_node_locked(idx);
                }

                bool timed_out = false;
                NodeResult res = run_bounded(executor, exec_node, inputs, exec_node.timeout_ns,
                                             timed_out, outstanding);

                /* A timeout or an over-cap artifact is a typed, non-retryable
                 * attempt failure. Neither is curable by the retry ladder: the
                 * executor is not preempted, and the artifact size is a
                 * property of its output. The refused blob is dropped here and
                 * can never reach r.artifacts/SQLite. */
                std::string refusal;
                if (timed_out) {
                    refusal = "NODATA:node-timeout";
                } else if (res.ok) {
                    refusal = artifact_refusal(res);
                    if (!refusal.empty()) res.artifacts.clear();
                }

                std::lock_guard lk(mu);
                if (abort_flag) {
                    finish_worker_locked(id);
                    return;
                }
                NodeRt& r = rt[idx];
                if (res.cancelled) {
                    /* A cooperative stop, not a failure: the node is
                     * Cancelled, its dependents are skipped as
                     * upstream-cancelled, and resume_cancelled may retry it. */
                    r.state = NodeState::Cancelled;
                    r.nodata = res.nodata.empty() ? std::string("NODATA:cancelled")
                                                  : res.nodata;
                    r.artifacts.clear();
                    r.instruction_next.clear();
                    finalize_locked(idx);
                    persist_node_locked(idx);
                    cascade_skip_locked(id, "NODATA:upstream-cancelled:");
                    finish_worker_locked(id);
                    return;
                }
                if (res.ok && refusal.empty()) {
                    const bool cancel = deferred_cancel.erase(id) != 0;
                    const bool park = deferred_park.erase(id) != 0;
                    const auto skip = deferred_skip.find(id);
                    if (cancel) {
                        r.state = NodeState::Cancelled;
                        r.nodata = "NODATA:cancelled";
                        r.artifacts.clear();
                        r.instruction_next.clear();
                        finalize_locked(idx);
                        persist_node_locked(idx);
                        cascade_skip_locked(id, "NODATA:upstream-cancelled:");
                    } else if (park) {
                        r.state = NodeState::Skipped;
                        r.nodata = "PARKED:operator";
                        r.artifacts.clear();
                        r.instruction_next.clear();
                        finalize_locked(idx);
                        persist_node_locked(idx);
                        cascade_skip_locked(id, "NODATA:upstream-parked:");
                    } else if (skip != deferred_skip.end()) {
                        r.state = NodeState::Skipped;
                        r.nodata = skip->second;
                        r.artifacts.clear();
                        r.instruction_next.clear();
                        deferred_skip.erase(skip);
                        finalize_locked(idx);
                        persist_node_locked(idx);
                        cascade_skip_locked(id, "NODATA:upstream-skipped:");
                    } else {
                        r.state = NodeState::Succeeded;
                        r.nodata.clear();
                        r.artifacts = std::move(res.artifacts);
                        r.instruction_next = std::move(res.instruction_next);
                        finalize_locked(idx);
                        persist_node_locked(idx);
                        on_succeeded_locked(id);
                    }
                    finish_worker_locked(id);
                    return;
                }

                cyber::retry::Attempt a;
                a.n = r.attempts;
                a.instruction = instruction;
                a.diagnostics = !refusal.empty()
                                    ? refusal
                                    : (res.nodata.empty() ? std::string("executor-failed")
                                                          : res.nodata);
                a.outcome = refusal.empty() ? cyber::retry::AttemptOutcome::Retryable
                                            : cyber::retry::AttemptOutcome::Fatal;
                a.elapsed_ms = 0; /* deterministic receipt: never a measured duration */
                ctrl.record(a);
                r.history.push_back(a);

                std::string why;
                const bool retry = refusal.empty() && ctrl.should_retry(a, &why);
                if (retry) {
                    r.instruction_next = ctrl.next_instruction(a);
                    r.state = NodeState::Pending;
                    finalize_locked(idx);
                    persist_node_locked(idx);
                    continue;
                }
                r.state = NodeState::Failed;
                r.nodata = !refusal.empty()
                               ? refusal
                               : (res.nodata.empty() ? ("NODATA:" + why) : res.nodata);
                r.instruction_next.clear();
                finalize_locked(idx);
                persist_node_locked(idx);
                cascade_skip_locked(id, "NODATA:upstream-failed:");
                finish_worker_locked(id);
                return;
            }
        } catch (const std::exception& e) {
            std::lock_guard lk(mu);
            abort_flag = true;
            abort_error = std::string("NODATA:executor-exception:") + e.what();
            finish_worker_locked(id);
        } catch (...) {
            std::lock_guard lk(mu);
            abort_flag = true;
            abort_error = "NODATA:executor-exception:unknown";
            finish_worker_locked(id);
        }
    }

    /* ------------------------------------------------------------- run -- */

    bool execute(bool resume_mode, std::string* err) {
        if (err) err->clear();
        std::string local_err;
        std::string& e = err ? *err : local_err;

        std::unique_lock lk(mu);
        if (!validate_spec(spec, static_cast<bool>(executor), &e)) return false;
        if (!open_db(e)) return false;

        dag_id = cyber::core::sha256_hex(canonical_spec(spec));

        /* Clear per-run control state. */
        abort_flag = false;
        abort_error.clear();
        active = 0;
        max_seen = 0;
        completed_ids.clear();
        steer_queue.clear();
        steer_seq = 0;
        applied_seq = 0;
        paused_nodes.clear();
        deferred_cancel.clear();
        deferred_park.clear();
        deferred_skip.clear();
        deadline_hit = false;
        priority.clear();
        outstanding.clear();
        barriers.clear();
        barrier_state_map.clear();
        preemption_cursor.clear();
        preemption_cursor_priority = 0;

        if (resume_mode) {
            if (rt.size() != spec.nodes.size()) init_runtime_locked();
            if (!load_checkpoint_locked(e)) {
                /* Never expose a half-loaded checkpoint: reset to the clean
                 * spec state and keep the typed refusal in `e`. */
                init_runtime_locked();
                return false;
            }
            /* Barrier registry, persisted states and the preemption cursor are
             * restored from the same checkpoint before any node is admitted. */
            if (!load_barriers_locked(e)) {
                init_runtime_locked();
                barriers.clear();
                barrier_state_map.clear();
                return false;
            }
        } else {
            init_runtime_locked();
            if (!exec_sql(db, "BEGIN IMMEDIATE;", e)) return false;
            {
                Stmt del;
                if (!prepare(db, "DELETE FROM dag_nodes WHERE dag_id = ?1", del, e)) {
                    std::string ignored;
                    exec_sql(db, "ROLLBACK;", ignored);
                    return false;
                }
                bind_text(del.get(), 1, dag_id);
                if (Api::get().step(del.get()) != SQLITE_DONE) {
                    e = std::string("session_dag: reset failed: ") + Api::get().errmsg(db);
                    std::string ignored;
                    exec_sql(db, "ROLLBACK;", ignored);
                    return false;
                }
            }
            for (const char* sql : {"DELETE FROM dag_barriers WHERE dag_id = ?1",
                                    "DELETE FROM dag_cursor WHERE dag_id = ?1"}) {
                Stmt del;
                if (!prepare(db, sql, del, e)) {
                    std::string ignored;
                    exec_sql(db, "ROLLBACK;", ignored);
                    return false;
                }
                bind_text(del.get(), 1, dag_id);
                if (Api::get().step(del.get()) != SQLITE_DONE) {
                    e = std::string("session_dag: reset failed: ") + Api::get().errmsg(db);
                    std::string ignored;
                    exec_sql(db, "ROLLBACK;", ignored);
                    return false;
                }
            }
            if (!exec_sql(db, "COMMIT;", e)) return false;
            for (std::size_t i = 0; i < rt.size(); ++i) persist_node_locked(i);
            seed_barriers_locked();
        }

        /* Ensure session identity is content-addressed and stable. On resume
         * the persisted identity is VERIFIED, never silently overwritten: a
         * corrupted session id or context epoch is a typed refusal, not a
         * partial resume under a wrong identity. */
        for (std::size_t i = 0; i < rt.size(); ++i) {
            const std::string persisted_sid = rt[i].node.session_id;
            const std::string persisted_epoch = rt[i].node.context_epoch;
            const std::string sid = session_id_for(spec, rt[i].node);
            if (resume_mode && persisted_sid != sid) {
                e = "NODATA:checkpoint-session-mismatch:" + rt[i].node.id;
                init_runtime_locked();
                return false;
            }
            rt[i].node.session_id = sid;
            const std::string epoch = context_epoch_for(rt[i].node);
            if (resume_mode && persisted_epoch != epoch) {
                e = "NODATA:checkpoint-epoch-mismatch:" + rt[i].node.id;
                init_runtime_locked();
                return false;
            }
            rt[i].node.context_epoch = epoch;
        }
        persist_meta_locked("running");
        prepare_schedule_locked();
        ran = true;

        std::vector<std::pair<std::string, std::future<void>>> futures;
        bool stopped = false;

        for (;;) {
            apply_steering_locked();
            refresh_barriers_locked();

            if (!deadline_hit && spec.deadline_ns != 0 && steady_now_ns() >= spec.deadline_ns) {
                deadline_hit = true;
                for (std::size_t i = 0; i < rt.size(); ++i) {
                    if (is_terminal(rt[i].state) || rt[i].state == NodeState::Running) continue;
                    rt[i].state = NodeState::Skipped;
                    rt[i].nodata = "NODATA:deadline";
                    rt[i].instruction_next.clear();
                    ready.erase(rt[i].node.id);
                    finalize_locked(i);
                    persist_node_locked(i);
                }
            }

            if (abort_flag) {
                stopped = true;
                break;
            }

            std::string blocked;
            if (!deadline_hit) {
                for (;;) {
                    /* The highest-priority admissible node is chosen at this
                     * checkpoint. A lower-priority ready node is never started
                     * ahead of a higher-priority one. */
                    const std::string next = peek_ready_locked(&blocked);
                    if (next.empty()) break;
                    if (active >= admission_cap_locked(next)) break;
                    ready.erase(next);
                    ++active;
                    if (active > max_seen) max_seen = active;
                    if (active > spec.max_parallel) {
                        abort_flag = true;
                        abort_error = "RED:parallel-bound-exceeded";
                        break;
                    }
                    /* Preemption cursor: the last node admitted at a boundary.
                     * Persisted so a restart resumes the same position. */
                    preemption_cursor = next;
                    preemption_cursor_priority =
                        priority.count(next) ? priority[next] : 0;
                    persist_cursor_locked();
                    futures.emplace_back(next, std::async(std::launch::async, [this, next] {
                        execute_node(next);
                    }));
                }
            }

            const bool all_terminal = terminal_count_locked() == rt.size();
            if (active == 0) {
                if (all_terminal) break;
                if (!blocked.empty()) {
                    /* Nothing runnable: every ready node waits on a barrier
                     * whose prerequisites are not SEALED/PARKED. Typed, never a
                     * silent hang or a generic deadlock. */
                    e = blocked;
                    stopped = true;
                    break;
                }
                if (ready.empty() && !deadline_hit) {
                    e = "NODATA:deadlock";
                    stopped = true;
                    break;
                }
                if (deadline_hit) {
                    /* Everything that could run has run. */
                    break;
                }
            }

            cv.wait(lk, [&] {
                return abort_flag || !completed_ids.empty() || steer_seq != applied_seq;
            });
            std::vector<std::string> done = std::move(completed_ids);
            completed_ids.clear();
            lk.unlock();
            for (const auto& id : done) {
                for (auto it = futures.begin(); it != futures.end(); ++it) {
                    if (it->first == id) {
                        it->second.get();
                        futures.erase(it);
                        break;
                    }
                }
            }
            lk.lock();
        }

        lk.unlock();
        for (auto& f : futures) f.second.get();
        futures.clear();
        for (auto& f : outstanding) f.wait();
        outstanding.clear();
        lk.lock();

        if (abort_flag) {
            persist_meta_locked("aborted");
            e = abort_error.empty() ? std::string("NODATA:aborted") : abort_error;
            return false;
        }
        if (stopped) {
            persist_meta_locked("stopped");
            return false;
        }
        persist_meta_locked("complete");
        return true;
    }

    /* --------------------------------------------------------- receipt -- */

    std::string receipt_locked() const {
        std::vector<std::string> ids;
        ids.reserve(rt.size());
        for (const auto& r : rt) ids.push_back(r.node.id);
        std::sort(ids.begin(), ids.end());

        std::size_t succeeded = 0, failed = 0, skipped = 0, cancelled = 0, pending = 0, running = 0;
        std::string nodes_json;
        for (std::size_t k = 0; k < ids.size(); ++k) {
            const auto it = index.find(ids[k]);
            if (it == index.end()) continue;
            const NodeRt& r = rt[it->second];
            switch (r.state) {
                case NodeState::Succeeded: ++succeeded; break;
                case NodeState::Failed: ++failed; break;
                case NodeState::Skipped: ++skipped; break;
                case NodeState::Cancelled: ++cancelled; break;
                case NodeState::Running: ++running; break;
                default: ++pending; break;
            }
            if (k != 0) nodes_json += ',';
            nodes_json += '{';
            nodes_json += "\"attempts\":" + std::to_string(r.attempts);
            nodes_json += ",\"artifacts\":[";
            std::vector<NodeArtifact> arts = r.artifacts;
            std::sort(arts.begin(), arts.end(), [](const NodeArtifact& a, const NodeArtifact& b) {
                if (a.name != b.name) return a.name < b.name;
                if (a.sha256 != b.sha256) return a.sha256 < b.sha256;
                return a.node_id < b.node_id;
            });
            for (std::size_t j = 0; j < arts.size(); ++j) {
                if (j != 0) nodes_json += ',';
                nodes_json += "{\"name\":" + json_str(arts[j].name);
                nodes_json += ",\"node_id\":" + json_str(arts[j].node_id);
                nodes_json += ",\"sha256\":" + json_str(arts[j].sha256);
                nodes_json += ",\"text\":" + json_str(arts[j].text) + '}';
            }
            nodes_json += ']';
            nodes_json += ",\"context_epoch\":" + json_str(r.node.context_epoch);
            nodes_json += ",\"depends_on\":[";
            for (std::size_t j = 0; j < r.node.depends_on.size(); ++j) {
                if (j != 0) nodes_json += ',';
                nodes_json += json_str(r.node.depends_on[j]);
            }
            nodes_json += ']';
            nodes_json += ",\"id\":" + json_str(r.node.id);
            nodes_json += ",\"kind\":" + json_str(r.node.kind);
            nodes_json += ",\"nodata\":" + json_str(r.nodata);
            nodes_json += ",\"session_id\":" + json_str(r.node.session_id);
            nodes_json += ",\"sha256\":" + json_str(node_record_sha(r));
            nodes_json += ",\"state\":" + json_str(node_state_name(r.state));
            nodes_json += '}';
        }

        std::string out = "{";
        out += "\"dag\":" + json_str(spec.name);
        out += ",\"max_parallel\":" + std::to_string(spec.max_parallel);
        out += ",\"nodes\":[" + nodes_json + ']';
        out += ",\"seed\":" + json_str(spec.seed);
        out += ",\"spec_sha256\":" + json_str(dag_id.empty()
                                                   ? cyber::core::sha256_hex(canonical_spec(spec))
                                                   : dag_id);
        out += ",\"summary\":{";
        out += "\"cancelled\":" + std::to_string(cancelled);
        out += ",\"failed\":" + std::to_string(failed);
        out += ",\"pending\":" + std::to_string(pending);
        out += ",\"running\":" + std::to_string(running);
        out += ",\"skipped\":" + std::to_string(skipped);
        out += ",\"succeeded\":" + std::to_string(succeeded);
        out += ",\"total\":" + std::to_string(rt.size());
        out += '}';
        out += ",\"version\":1";
        out += '}';
        return out;
    }
};

/* ===========================================================================
 * SessionDag
 * ========================================================================= */

SessionDag::SessionDag(DagSpec spec, Executor executor, std::string state_db)
    : impl_(std::make_unique<Impl>()) {
    impl_->spec = std::move(spec);
    impl_->executor = std::move(executor);
    impl_->state_db = std::move(state_db);
}

SessionDag::~SessionDag() { if (impl_) impl_->close_db(); }
SessionDag::SessionDag(SessionDag&&) noexcept = default;
SessionDag& SessionDag::operator=(SessionDag&&) noexcept = default;

bool SessionDag::validate(std::string* err) const {
    std::lock_guard lk(impl_->mu);
    return validate_spec(impl_->spec, static_cast<bool>(impl_->executor), err);
}

bool SessionDag::run(std::string* err) { return impl_->execute(false, err); }

bool SessionDag::resume(std::string* err) { return impl_->execute(true, err); }

bool SessionDag::steer(const std::string& node_id, const std::string& command) {
    std::lock_guard lk(impl_->mu);
    if (impl_->index.find(node_id) == impl_->index.end()) return false;
    const bool known = command == "pause" || command == "resume" || command == "cancel" ||
                       command == "park" || command.rfind("reprioritize:", 0) == 0;
    if (!known) return false;
    impl_->steer_queue.push_back(Impl::SteerCmd{node_id, command});
    ++impl_->steer_seq;
    impl_->cv.notify_all();
    return true;
}

bool SessionDag::register_barrier(WorkflowBarrier barrier, std::string* err) {
    std::lock_guard lk(impl_->mu);
    impl_->ensure_runtime_locked();
    if (barrier.barrier_id.empty()) {
        if (err) *err = "RED:empty-barrier-id";
        return false;
    }
    for (const auto& wait : barrier.wait_for) {
        if (impl_->index.find(wait) == impl_->index.end()) {
            if (err) *err = "RED:unknown-barrier-node:" + wait;
            return false;
        }
    }
    impl_->barriers[barrier.barrier_id] = barrier;
    impl_->barrier_state_map[barrier.barrier_id] =
        impl_->barrier_open_locked(barrier.barrier_id) ? "open" : "blocked";
    /* Keep the declared spec in sync so a fresh run reseeds this registry. */
    bool found = false;
    for (auto& b : impl_->spec.barriers) {
        if (b.barrier_id == barrier.barrier_id) {
            b = barrier;
            found = true;
        }
    }
    if (!found) impl_->spec.barriers.push_back(barrier);
    if (impl_->db && !impl_->dag_id.empty()) {
        impl_->persist_barrier_locked(barrier.barrier_id);
    }
    if (err) err->clear();
    return true;
}

std::string SessionDag::barrier_check(const std::string& barrier_id) const {
    std::lock_guard lk(impl_->mu);
    impl_->ensure_runtime_locked();
    if (impl_->barriers.find(barrier_id) == impl_->barriers.end()) {
        return "NODATA:unknown-barrier:" + barrier_id;
    }
    return impl_->barrier_open_locked(barrier_id) ? std::string()
                                                  : std::string("BLOCKED:barrier-open");
}

std::string SessionDag::barrier_state(const std::string& barrier_id) const {
    std::lock_guard lk(impl_->mu);
    impl_->ensure_runtime_locked();
    const auto it = impl_->barrier_state_map.find(barrier_id);
    if (it == impl_->barrier_state_map.end()) {
        if (impl_->barriers.find(barrier_id) == impl_->barriers.end()) {
            return "NODATA:unknown-barrier:" + barrier_id;
        }
        return impl_->barrier_open_locked(barrier_id) ? "open" : "blocked";
    }
    return it->second;
}

std::string SessionDag::preemption_cursor() const {
    std::lock_guard lk(impl_->mu);
    return impl_->preemption_cursor;
}

bool SessionDag::serial_priority_hpc() const {
    std::lock_guard lk(impl_->mu);
    if (impl_->spec.serial_priority_hpc) return true;
    for (const auto& [id, b] : impl_->barriers) {
        (void)id;
        if (b.serial_priority_hpc) return true;
    }
    return false;
}

std::vector<DagNode> SessionDag::nodes() const {
    std::lock_guard lk(impl_->mu);
    impl_->ensure_runtime_locked();
    std::vector<DagNode> out;
    out.reserve(impl_->rt.size());
    for (const auto& r : impl_->rt) {
        DagNode n = r.node;
        n.state = r.state;
        n.sha256 = r.node.sha256;
        out.push_back(std::move(n));
    }
    return out;
}

std::string SessionDag::receipt() const {
    std::lock_guard lk(impl_->mu);
    impl_->ensure_runtime_locked();
    return impl_->receipt_locked();
}

std::size_t SessionDag::max_parallel_observed() const {
    std::lock_guard lk(impl_->mu);
    return impl_->max_seen;
}

const DagSpec& SessionDag::spec() const { return impl_->spec; }

} // namespace cyber::dag
