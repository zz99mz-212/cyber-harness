#include "cyber/runtime.hpp"
#include "cyber/leases_commit.hpp"

#include "cyber/child_env.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstring>
#include <fcntl.h>
#include <spawn.h>
#include <sstream>
#include <sys/types.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

extern char** environ;

namespace cyber::runtime {

namespace {

std::string trim_whitespace(std::string s) {
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ' || s.back() == '\t')) {
        s.pop_back();
    }
    size_t start = 0;
    while (start < s.size() && (s[start] == ' ' || s[start] == '\t' || s[start] == '\n' || s[start] == '\r')) {
        ++start;
    }
    return s.substr(start);
}

bool is_child_scope(std::string_view child, std::string_view parent) noexcept {
    if (child.size() <= parent.size() + 2) {
        return false;
    }
    return child.compare(0, parent.size(), parent) == 0 &&
           child[parent.size()] == ':' &&
           child[parent.size() + 1] == ':';
}

int ensure_task_exists_sql(sqlite3* db,
                           const std::string& task_id,
                           const std::string& target_path,
                           int32_t priority_q16,
                           uint64_t now_ns,
                           std::string& err) {
    const auto& api = cyber::sqlite::Api::get();
    static constexpr const char* kSql =
        "INSERT OR IGNORE INTO tasks "
        "(task_id, dedup_key, phase, granularity, status, pillar, target_path, "
        " target_cid, priority_q16, attempts, max_attempts, created_ns, updated_ns) "
        "VALUES (?, ?, 'P4', 'SYMBOL', 'READY', 'core', ?, 0, ?, 0, 5, ?, ?);";

    sqlite3_stmt* stmt = nullptr;
    int rc = api.prepare_v2(db, kSql, -1, &stmt, nullptr);
    if (rc != SQLITE_OK) {
        err = api.errmsg(db);
        return rc;
    }

    const std::string dedup = cyber::core::sha256_hex("lease_task|" + task_id);
    api.bind_text(stmt, 1, task_id.c_str(), static_cast<int>(task_id.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_text(stmt, 2, dedup.c_str(), static_cast<int>(dedup.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_text(stmt, 3, target_path.c_str(), static_cast<int>(target_path.size()), CYBER_SQLITE_TRANSIENT);
    api.bind_int(stmt, 4, priority_q16);
    api.bind_int64(stmt, 5, static_cast<int64_t>(now_ns));
    api.bind_int64(stmt, 6, static_cast<int64_t>(now_ns));

    rc = api.step(stmt);
    api.finalize(stmt);
    if (rc != SQLITE_DONE) {
        err = api.errmsg(db);
        return rc;
    }
    return SQLITE_OK;
}

} // namespace

/* ============================================================================
 * 1. 5-Mode ASTScopeLeaseManager & StaleLeaseReaper
 * ============================================================================ */

std::string_view lease_mode_name(LeaseMode mode) noexcept {
    switch (mode) {
        case LeaseMode::READ_SHARED:     return "READ_SHARED";
        case LeaseMode::INTENT_READ:     return "INTENT_READ";
        case LeaseMode::INTENT_WRITE:    return "INTENT_WRITE";
        case LeaseMode::AST_SYMBOL_EXCL: return "AST_SYMBOL_EXCL";
        case LeaseMode::WHOLE_FILE_EXCL: return "WHOLE_FILE_EXCL";
    }
    return "UNKNOWN";
}

std::string_view lease_mode_sql_class(LeaseMode mode) noexcept {
    switch (mode) {
        case LeaseMode::READ_SHARED:
        case LeaseMode::INTENT_READ:
        case LeaseMode::INTENT_WRITE:
            return "SHARED";
        case LeaseMode::AST_SYMBOL_EXCL:
        case LeaseMode::WHOLE_FILE_EXCL:
            return "EXCLUSIVE";
    }
    return "EXCLUSIVE";
}

ASTScopeLeaseManager::ASTScopeLeaseManager(cyber::storage::AsyncWalWriter* wal) noexcept
    : wal_(wal) {}

bool ASTScopeLeaseManager::modes_compatible(LeaseMode held, LeaseMode requested) noexcept {
    /*
     * 5x5 Multi-Granularity AST Lock Compatibility Matrix (same scope):
     *                  RS     IR     IW    SYM_X  FILE_X
     *   READ_SHARED    yes    yes    no     no      no
     *   INTENT_READ    yes    yes    yes    no      no
     *   INTENT_WRITE   no     yes    yes    no      no
     *   AST_SYMBOL_X   no     no     no     no      no
     *   WHOLE_FILE_X   no     no     no     no      no
     */
    static constexpr bool kMatrix[5][5] = {
        /* READ_SHARED     */ { true,  true,  false, false, false },
        /* INTENT_READ     */ { true,  true,  true,  false, false },
        /* INTENT_WRITE    */ { false, true,  true,  false, false },
        /* AST_SYMBOL_EXCL */ { false, false, false, false, false },
        /* WHOLE_FILE_EXCL */ { false, false, false, false, false },
    };
    const auto h = static_cast<size_t>(held);
    const auto r = static_cast<size_t>(requested);
    if (h >= 5 || r >= 5) {
        return false;
    }
    return kMatrix[h][r];
}

bool ASTScopeLeaseManager::scopes_overlap(std::string_view held_scope,
                                          LeaseMode held_mode,
                                          std::string_view req_scope,
                                          LeaseMode req_mode) noexcept {
    if (held_scope == req_scope) {
        return !modes_compatible(held_mode, req_mode);
    }

    if (is_child_scope(req_scope, held_scope)) {
        if (held_mode == LeaseMode::WHOLE_FILE_EXCL) {
            return true;
        }
        if (held_mode == LeaseMode::READ_SHARED &&
            (req_mode == LeaseMode::AST_SYMBOL_EXCL ||
             req_mode == LeaseMode::WHOLE_FILE_EXCL ||
             req_mode == LeaseMode::INTENT_WRITE)) {
            return true;
        }
        return false;
    }

    if (is_child_scope(held_scope, req_scope)) {
        if (req_mode == LeaseMode::WHOLE_FILE_EXCL) {
            return true;
        }
        if (req_mode == LeaseMode::READ_SHARED &&
            (held_mode == LeaseMode::AST_SYMBOL_EXCL ||
             held_mode == LeaseMode::WHOLE_FILE_EXCL ||
             held_mode == LeaseMode::INTENT_WRITE)) {
            return true;
        }
        return false;
    }

    return false;
}

bool ASTScopeLeaseManager::persist_lease_locked(const ScopeLease& lease) {
    if (!wal_) {
        return true;
    }
    auto res = wal_->run_sync([&lease](sqlite3* db, std::string& err) -> int {
        int rc = ensure_task_exists_sql(db, lease.task_id, lease.scope_path, 32768, lease.acquired_ns, err);
        if (rc != SQLITE_OK) {
            return rc;
        }
        const auto& api = cyber::sqlite::Api::get();
        static constexpr const char* kSql =
            "INSERT OR REPLACE INTO scope_leases "
            "(lease_id, task_id, scope_path, holder_id, lease_mode, acquired_ns, expires_ns) "
            "VALUES (?, ?, ?, ?, ?, ?, ?);";
        sqlite3_stmt* stmt = nullptr;
        rc = api.prepare_v2(db, kSql, -1, &stmt, nullptr);
        if (rc != SQLITE_OK) {
            err = api.errmsg(db);
            return rc;
        }
        const std::string_view sql_mode = lease_mode_sql_class(lease.mode);
        api.bind_text(stmt, 1, lease.lease_id.c_str(), static_cast<int>(lease.lease_id.size()), CYBER_SQLITE_TRANSIENT);
        api.bind_text(stmt, 2, lease.task_id.c_str(), static_cast<int>(lease.task_id.size()), CYBER_SQLITE_TRANSIENT);
        api.bind_text(stmt, 3, lease.scope_path.c_str(), static_cast<int>(lease.scope_path.size()), CYBER_SQLITE_TRANSIENT);
        api.bind_text(stmt, 4, lease.holder_id.c_str(), static_cast<int>(lease.holder_id.size()), CYBER_SQLITE_TRANSIENT);
        api.bind_text(stmt, 5, sql_mode.data(), static_cast<int>(sql_mode.size()), CYBER_SQLITE_TRANSIENT);
        api.bind_int64(stmt, 6, static_cast<int64_t>(lease.acquired_ns));
        api.bind_int64(stmt, 7, static_cast<int64_t>(lease.expires_ns));
        rc = api.step(stmt);
        api.finalize(stmt);
        if (rc != SQLITE_DONE) {
            err = api.errmsg(db);
            return rc;
        }
        return SQLITE_OK;
    });
    return res.ok();
}

bool ASTScopeLeaseManager::update_lease_expiry_locked(const ScopeLease& lease) {
    if (!wal_) {
        return true;
    }
    auto res = wal_->run_sync([&lease](sqlite3* db, std::string& err) -> int {
        const auto& api = cyber::sqlite::Api::get();
        static constexpr const char* kSql =
            "UPDATE scope_leases SET expires_ns = ? WHERE lease_id = ?;";
        sqlite3_stmt* stmt = nullptr;
        int rc = api.prepare_v2(db, kSql, -1, &stmt, nullptr);
        if (rc != SQLITE_OK) {
            err = api.errmsg(db);
            return rc;
        }
        api.bind_int64(stmt, 1, static_cast<int64_t>(lease.expires_ns));
        api.bind_text(stmt, 2, lease.lease_id.c_str(), static_cast<int>(lease.lease_id.size()), CYBER_SQLITE_TRANSIENT);
        rc = api.step(stmt);
        api.finalize(stmt);
        if (rc != SQLITE_DONE) {
            err = api.errmsg(db);
            return rc;
        }
        return SQLITE_OK;
    });
    return res.ok();
}

bool ASTScopeLeaseManager::delete_lease_locked(std::string_view lease_id) {
    if (!wal_) {
        return true;
    }
    std::string id(lease_id);
    auto res = wal_->run_sync([id = std::move(id)](sqlite3* db, std::string& err) -> int {
        const auto& api = cyber::sqlite::Api::get();
        static constexpr const char* kSql = "DELETE FROM scope_leases WHERE lease_id = ?;";
        sqlite3_stmt* stmt = nullptr;
        int rc = api.prepare_v2(db, kSql, -1, &stmt, nullptr);
        if (rc != SQLITE_OK) {
            err = api.errmsg(db);
            return rc;
        }
        api.bind_text(stmt, 1, id.c_str(), static_cast<int>(id.size()), CYBER_SQLITE_TRANSIENT);
        rc = api.step(stmt);
        api.finalize(stmt);
        if (rc != SQLITE_DONE) {
            err = api.errmsg(db);
            return rc;
        }
        return SQLITE_OK;
    });
    return res.ok();
}

LeaseAcquireResult ASTScopeLeaseManager::acquire(const std::string& task_id,
                                                 const std::string& scope_path,
                                                 const std::string& holder_id,
                                                 LeaseMode mode,
                                                 uint64_t ttl_ns,
                                                 uint64_t now_ns) {
    LeaseAcquireResult out;
    if (task_id.empty() || scope_path.empty() || holder_id.empty() || ttl_ns == 0) {
        out.granted = false;
        out.reason = "INVALID_LEASE_PARAMETERS";
        return out;
    }

    const uint64_t ts = (now_ns != 0) ? now_ns : cyber::core::now_ns();
    std::lock_guard<std::mutex> lk(mu_);

    std::unordered_set<std::string> blockers;
    for (const auto& [_, existing] : leases_) {
        if (existing.holder_id == holder_id) {
            continue;
        }
        if (scopes_overlap(existing.scope_path, existing.mode, scope_path, mode)) {
            blockers.insert(existing.holder_id);
        }
    }

    if (!blockers.empty()) {
        auto& edges = wait_for_[holder_id];
        for (const auto& b : blockers) {
            edges.insert(b);
            out.conflicting_holders.push_back(b);
        }
        std::sort(out.conflicting_holders.begin(), out.conflicting_holders.end());
        out.granted = false;
        out.reason = "LEASE_CONFLICT";
        return out;
    }

    wait_for_.erase(holder_id);

    const uint64_t token = fence_counter_.fetch_add(1, std::memory_order_acq_rel) + 1;
    ScopeLease lease;
    lease.lease_id    = "lease_" + std::to_string(token) + "_" + cyber::core::generate_ulid();
    lease.task_id     = task_id;
    lease.scope_path  = scope_path;
    lease.holder_id   = holder_id;
    lease.mode        = mode;
    lease.fence_token = token;
    lease.acquired_ns = ts;
    lease.expires_ns  = ts + ttl_ns;

    if (!persist_lease_locked(lease)) {
        out.granted = false;
        out.reason = "SQLITE_PERSIST_FAILED";
        return out;
    }

    leases_.emplace(lease.lease_id, lease);
    out.granted = true;
    out.lease = std::move(lease);
    out.reason = "GRANTED";
    return out;
}

bool ASTScopeLeaseManager::renew(std::string_view lease_id, uint64_t ttl_ns, uint64_t now_ns) {
    if (ttl_ns == 0) {
        return false;
    }
    const uint64_t ts = (now_ns != 0) ? now_ns : cyber::core::now_ns();
    std::lock_guard<std::mutex> lk(mu_);
    auto it = leases_.find(std::string(lease_id));
    if (it == leases_.end()) {
        return false;
    }
    if (it->second.expires_ns <= ts) {
        return false;
    }
    it->second.expires_ns = ts + ttl_ns;
    return update_lease_expiry_locked(it->second);
}

bool ASTScopeLeaseManager::release(std::string_view lease_id) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = leases_.find(std::string(lease_id));
    if (it == leases_.end()) {
        return false;
    }
    const std::string holder = it->second.holder_id;
    leases_.erase(it);
    delete_lease_locked(lease_id);

    /* Remove wait-for edges pointing to holder if holder holds no remaining leases */
    bool still_holds = false;
    for (const auto& [_, l] : leases_) {
        if (l.holder_id == holder) {
            still_holds = true;
            break;
        }
    }
    if (!still_holds) {
        for (auto wit = wait_for_.begin(); wit != wait_for_.end(); ) {
            wit->second.erase(holder);
            if (wit->second.empty()) {
                wit = wait_for_.erase(wit);
            } else {
                ++wit;
            }
        }
    }
    return true;
}

uint32_t ASTScopeLeaseManager::release_holder(std::string_view holder_id) {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<std::string> to_remove;
    for (const auto& [id, lease] : leases_) {
        if (lease.holder_id == holder_id) {
            to_remove.push_back(id);
        }
    }
    for (const auto& id : to_remove) {
        leases_.erase(id);
        delete_lease_locked(id);
    }
    wait_for_.erase(std::string(holder_id));
    for (auto wit = wait_for_.begin(); wit != wait_for_.end(); ) {
        wit->second.erase(std::string(holder_id));
        if (wit->second.empty()) {
            wit = wait_for_.erase(wit);
        } else {
            ++wit;
        }
    }
    return static_cast<uint32_t>(to_remove.size());
}

std::vector<std::vector<std::string>> ASTScopeLeaseManager::detect_wait_for_cycles() const {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<std::string> nodes;
    nodes.reserve(wait_for_.size());
    for (const auto& [u, _] : wait_for_) {
        nodes.push_back(u);
    }
    std::sort(nodes.begin(), nodes.end());

    std::unordered_map<std::string, uint8_t> color; /* 0=white, 1=gray, 2=black */
    std::vector<std::string> stack;
    std::vector<std::vector<std::string>> cycles;
    std::unordered_set<std::string> seen_sigs;

    std::function<void(const std::string&)> dfs = [&](const std::string& u) {
        color[u] = 1;
        stack.push_back(u);

        auto it = wait_for_.find(u);
        if (it != wait_for_.end()) {
            std::vector<std::string> nbrs(it->second.begin(), it->second.end());
            std::sort(nbrs.begin(), nbrs.end());
            for (const auto& v : nbrs) {
                uint8_t c = color[v];
                if (c == 0) {
                    dfs(v);
                } else if (c == 1) {
                    auto pos = std::find(stack.begin(), stack.end(), v);
                    if (pos != stack.end()) {
                        std::vector<std::string> cyc(pos, stack.end());
                        auto min_it = std::min_element(cyc.begin(), cyc.end());
                        std::rotate(cyc.begin(), min_it, cyc.end());
                        std::ostringstream sig;
                        for (const auto& n : cyc) sig << n << "->";
                        if (seen_sigs.insert(sig.str()).second) {
                            cyc.push_back(cyc.front());
                            cycles.push_back(std::move(cyc));
                        }
                    }
                }
            }
        }

        stack.pop_back();
        color[u] = 2;
    };

    for (const auto& n : nodes) {
        if (color[n] == 0) {
            dfs(n);
        }
    }
    return cycles;
}

bool ASTScopeLeaseManager::has_wait_for_cycle() const {
    return !detect_wait_for_cycles().empty();
}

void ASTScopeLeaseManager::clear_wait_edges(std::string_view holder_id) {
    std::lock_guard<std::mutex> lk(mu_);
    wait_for_.erase(std::string(holder_id));
}

ReapReport ASTScopeLeaseManager::reap_expired(uint64_t now_ns) {
    const uint64_t ts = (now_ns != 0) ? now_ns : cyber::core::now_ns();
    ReapReport rep;

    std::lock_guard<std::mutex> lk(mu_);
    std::vector<std::string> expired_ids;
    for (const auto& [id, lease] : leases_) {
        if (lease.expires_ns <= ts) {
            expired_ids.push_back(id);
            rep.reaped_lease_ids.push_back(id);
            rep.reaped_task_ids.push_back(lease.task_id);
        }
    }

    for (const auto& id : expired_ids) {
        leases_.erase(id);
    }
    rep.reaped_count = static_cast<uint32_t>(expired_ids.size());

    if (wal_) {
        wal_->run_sync([ts](sqlite3* db, std::string& err) -> int {
            const auto& api = cyber::sqlite::Api::get();
            static constexpr const char* kSql = "DELETE FROM scope_leases WHERE expires_ns <= ?;";
            sqlite3_stmt* stmt = nullptr;
            int rc = api.prepare_v2(db, kSql, -1, &stmt, nullptr);
            if (rc != SQLITE_OK) {
                err = api.errmsg(db);
                return rc;
            }
            api.bind_int64(stmt, 1, static_cast<int64_t>(ts));
            rc = api.step(stmt);
            api.finalize(stmt);
            if (rc != SQLITE_DONE) {
                err = api.errmsg(db);
                return rc;
            }
            return SQLITE_OK;
        });
    }

    return rep;
}

std::optional<ScopeLease> ASTScopeLeaseManager::get_lease(std::string_view lease_id) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = leases_.find(std::string(lease_id));
    if (it == leases_.end()) {
        return std::nullopt;
    }
    return it->second;
}

size_t ASTScopeLeaseManager::active_lease_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return leases_.size();
}

ReapReport StaleLeaseReaper::reap_expired(uint64_t now_ns) {
    ReapReport rep = manager_.reap_expired(now_ns);
    if (rep.reaped_count > 0) {
        total_reaped_.fetch_add(rep.reaped_count, std::memory_order_acq_rel);
    }
    return rep;
}

/* ============================================================================
 * 2. Real Git CommitCoordinator
 * ============================================================================ */

CommitCoordinator::CommitCoordinator(std::string repo_dir,
                                     cyber::storage::AsyncWalWriter* wal,
                                     cyber::core::LamportClock* clock)
    : repo_dir_(std::move(repo_dir)), wal_(wal), clock_(clock) {}

CommitCoordinator::CmdOutput CommitCoordinator::run_git(const std::vector<std::string>& args) const {
    CmdOutput out;
    int stdout_pipe[2] = {-1, -1};
    int stderr_pipe[2] = {-1, -1};
    if (pipe(stdout_pipe) != 0) {
        out.stderr_str = "pipe(stdout) failed";
        return out;
    }
    if (pipe(stderr_pipe) != 0) {
        close(stdout_pipe[0]);
        close(stdout_pipe[1]);
        out.stderr_str = "pipe(stderr) failed";
        return out;
    }

    std::vector<std::string> argv_storage;
    argv_storage.reserve(args.size() + 3);
    argv_storage.emplace_back("git");
    argv_storage.emplace_back("-C");
    argv_storage.push_back(repo_dir_);
    for (const auto& a : args) {
        argv_storage.push_back(a);
    }

    std::vector<char*> argv;
    argv.reserve(argv_storage.size() + 1);
    for (auto& s : argv_storage) {
        argv.push_back(s.data());
    }
    argv.push_back(nullptr);

    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) != 0) {
        close(stdout_pipe[0]);
        close(stdout_pipe[1]);
        close(stderr_pipe[0]);
        close(stderr_pipe[1]);
        out.stderr_str = "posix_spawn_file_actions_init() failed";
        return out;
    }
    (void)posix_spawn_file_actions_adddup2(&actions, stdout_pipe[1], STDOUT_FILENO);
    (void)posix_spawn_file_actions_adddup2(&actions, stderr_pipe[1], STDERR_FILENO);
    (void)posix_spawn_file_actions_addclose(&actions, stdout_pipe[0]);
    (void)posix_spawn_file_actions_addclose(&actions, stdout_pipe[1]);
    (void)posix_spawn_file_actions_addclose(&actions, stderr_pipe[0]);
    (void)posix_spawn_file_actions_addclose(&actions, stderr_pipe[1]);
    /* No addchdir_np here: argv already carries `git -C repo_dir_`, and a
     * second chdir resolves repo_dir_ AGAIN from inside itself when the path
     * is relative (repo_dir_/repo_dir_). One resolution, from the caller's
     * cwd, is exactly what `git -C` specifies. */

    pid_t pid = -1;
    /* Zero-trust child environment: git never inherits a SKIP_* hatch. */
    const cyber::childenv::ChildEnv child_env(environ);
    const int spawn_rc =
        posix_spawnp(&pid, "git", &actions, nullptr, argv.data(), child_env.data());
    posix_spawn_file_actions_destroy(&actions);
    if (spawn_rc != 0) {
        close(stdout_pipe[0]);
        close(stdout_pipe[1]);
        close(stderr_pipe[0]);
        close(stderr_pipe[1]);
        out.stderr_str = std::string("posix_spawn(git) failed: ") + std::strerror(spawn_rc);
        return out;
    }

    close(stdout_pipe[1]);
    close(stderr_pipe[1]);

    auto read_all = [](int fd) -> std::string {
        std::string buf;
        char chunk[4096];
        for (;;) {
            ssize_t n = read(fd, chunk, sizeof(chunk));
            if (n > 0) {
                buf.append(chunk, static_cast<size_t>(n));
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else {
                break;
            }
        }
        return buf;
    };

    out.stdout_str = read_all(stdout_pipe[0]);
    out.stderr_str = read_all(stderr_pipe[0]);
    close(stdout_pipe[0]);
    close(stderr_pipe[0]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            break;
        }
    }
    if (WIFEXITED(status)) {
        out.exit_code = WEXITSTATUS(status);
    } else {
        out.exit_code = -1;
    }
    return out;
}

std::string CommitCoordinator::head_sha() const {
    auto r = run_git({"rev-parse", "HEAD"});
    return (r.exit_code == 0) ? trim_whitespace(r.stdout_str) : std::string();
}

std::string CommitCoordinator::tree_sha() const {
    auto r = run_git({"rev-parse", "HEAD^{tree}"});
    return (r.exit_code == 0) ? trim_whitespace(r.stdout_str) : std::string();
}

bool CommitCoordinator::is_self_upgrade_path(std::string_view rel_path) noexcept {
    while (rel_path.size() >= 2 && rel_path[0] == '.' && rel_path[1] == '/') {
        rel_path.remove_prefix(2);
    }
    return rel_path.starts_with("src/") ||
           rel_path.starts_with("include/") ||
           rel_path.starts_with("gui/avalonia/");
}

bool CommitCoordinator::rollback_to(std::string_view pre_head_sha, bool clean_untracked) const {
    auto co = run_git({"checkout", "--", "."});
    auto rs = run_git({"reset", "--hard", std::string(pre_head_sha)});
    bool ok = (co.exit_code == 0) && (rs.exit_code == 0);
    if (clean_untracked) {
        auto cl = run_git({"clean", "-fd"});
        ok = ok && (cl.exit_code == 0);
    }
    return ok;
}

bool CommitCoordinator::mark_pending_restart() {
    if (!wal_) {
        return true;
    }
    cyber::core::LamportClock& clk = clock_ ? *clock_ : fallback_clock_;
    /* A busy/locked WAL is transient (a checkpoint or a reader). Dropping the
     * flag would leave a newer binary on disk behind an old running daemon,
     * so retry the transient codes instead of failing on the first one. */
    for (int attempt = 0; attempt < 3; ++attempt) {
        const uint64_t seq = clk.tick();
        const uint64_t ts  = cyber::core::now_ns();
        auto res = wal_->run_sync([seq, ts](sqlite3* db, std::string& err) -> int {
            const auto& api = cyber::sqlite::Api::get();
            static constexpr const char* kSql =
                "INSERT INTO daemon_state (key, value, lamport_seq, updated_ns) "
                "VALUES ('pending_restart', '1', ?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value='1', lamport_seq=excluded.lamport_seq, "
                "updated_ns=excluded.updated_ns;";
            sqlite3_stmt* stmt = nullptr;
            int rc = api.prepare_v2(db, kSql, -1, &stmt, nullptr);
            if (rc != SQLITE_OK) {
                err = api.errmsg(db);
                return rc;
            }
            api.bind_int64(stmt, 1, static_cast<int64_t>(seq));
            api.bind_int64(stmt, 2, static_cast<int64_t>(ts));
            rc = api.step(stmt);
            api.finalize(stmt);
            if (rc != SQLITE_DONE) {
                err = api.errmsg(db);
                return rc;
            }
            return SQLITE_OK;
        });
        if (res.ok()) {
            return true;
        }
        if (res.rc != SQLITE_BUSY && res.rc != SQLITE_LOCKED) {
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return false;
}

CommitResult CommitCoordinator::commit_or_rollback(const CommitRequest& req) {
    CommitResult res;
    res.pre_head_sha = head_sha();
    res.pre_tree_sha = tree_sha();
    if (res.pre_head_sha.empty()) {
        res.error = "GIT_HEAD_UNAVAILABLE";
        return res;
    }

    const bool gate_ok = req.gate_passed && (!req.gate_fn || req.gate_fn());
    if (!gate_ok) {
        res.rolled_back   = rollback_to(res.pre_head_sha, req.clean_untracked_on_rollback);
        res.post_head_sha = head_sha();
        res.post_tree_sha = tree_sha();
        res.error         = "GATE_FAILED_ROLLED_BACK";
        return res;
    }

    CmdOutput add_out;
    if (req.stage_paths.empty()) {
        add_out = run_git({"add", "-A"});
    } else {
        std::vector<std::string> args = {"add", "--"};
        for (const auto& p : req.stage_paths) {
            args.push_back(p);
        }
        add_out = run_git(args);
    }
    if (add_out.exit_code != 0) {
        res.rolled_back   = rollback_to(res.pre_head_sha, req.clean_untracked_on_rollback);
        res.post_head_sha = head_sha();
        res.post_tree_sha = tree_sha();
        res.error         = "GIT_ADD_FAILED:" + trim_whitespace(add_out.stderr_str);
        return res;
    }

    auto diff_out = run_git({"diff", "--cached", "--name-only"});
    if (diff_out.exit_code == 0) {
        std::istringstream iss(diff_out.stdout_str);
        std::string line;
        while (std::getline(iss, line)) {
            line = trim_whitespace(line);
            if (!line.empty()) {
                if (is_self_upgrade_path(line)) {
                    res.self_upgrade_touched = true;
                }
                res.touched_paths.push_back(std::move(line));
            }
        }
    }

    if (res.touched_paths.empty()) {
        res.post_head_sha = res.pre_head_sha;
        res.post_tree_sha = res.pre_tree_sha;
        res.error         = "NOTHING_STAGED_TO_COMMIT";
        return res;
    }

    const std::string msg = req.commit_message.empty() ? "atomic harness seal" : req.commit_message;
    auto commit_out = run_git({"commit", "-m", msg});
    if (commit_out.exit_code != 0) {
        res.rolled_back   = rollback_to(res.pre_head_sha, req.clean_untracked_on_rollback);
        res.post_head_sha = head_sha();
        res.post_tree_sha = tree_sha();
        res.error         = "GIT_COMMIT_FAILED:" + trim_whitespace(commit_out.stderr_str);
        return res;
    }

    res.committed     = true;
    res.post_head_sha = head_sha();
    res.post_tree_sha = tree_sha();

    if (res.self_upgrade_touched && !mark_pending_restart()) {
        /* The commit landed, but the daemon cannot be told to restart. That is
         * never silent: a newer binary on disk behind an old running process
         * would keep executing stale code. */
        res.error = "PENDING_RESTART_PERSIST_FAILED";
    }
    return res;
}

/* ============================================================================
 * 3. NCR_FILED Blocker
 * ============================================================================ */

NcrBlockStatus NcrBlocker::check_open_ncrs() const {
    NcrBlockStatus status;
    auto ro = wal_.open_reader();
    std::vector<std::vector<std::string>> rows;
    std::string err;
    int rc = ro.query_rows(
        "SELECT task_id FROM tasks WHERE status = 'NCR_FILED' ORDER BY created_ns ASC, task_id ASC;",
        rows, &err);
    if (rc == SQLITE_OK) {
        for (const auto& r : rows) {
            if (!r.empty()) {
                status.ncr_task_ids.push_back(r[0]);
            }
        }
    }
    status.open_count = static_cast<uint32_t>(status.ncr_task_ids.size());
    status.blocked    = (status.open_count > 0);
    return status;
}

bool NcrBlocker::blocks_transition(cyber::control::CpnTransition tr) const {
    if (tr != cyber::control::CpnTransition::T5_VERIFY &&
        tr != cyber::control::CpnTransition::T6_SEAL_EVOLVE) {
        return false;
    }
    return check_open_ncrs().blocked;
}

/* ============================================================================
 * 4. Deterministic DisagreementAdjudicator
 * ============================================================================ */

std::string_view adjudication_outcome_name(AdjudicationOutcome outcome) noexcept {
    switch (outcome) {
        case AdjudicationOutcome::APPROVE_UNANIMOUS:       return "APPROVE_UNANIMOUS";
        case AdjudicationOutcome::APPROVE_ADJUDICATED:     return "APPROVE_ADJUDICATED";
        case AdjudicationOutcome::REJECT_SELF_GRADING:     return "REJECT_SELF_GRADING";
        case AdjudicationOutcome::REJECT_SAFETY_VETO:      return "REJECT_SAFETY_VETO";
        case AdjudicationOutcome::REJECT_VERIFIER_DISSENT: return "REJECT_VERIFIER_DISSENT";
        case AdjudicationOutcome::ESCALATE_ENGINE_A:       return "ESCALATE_ENGINE_A";
    }
    return "UNKNOWN";
}

AdjudicationResult DisagreementAdjudicator::adjudicate(const std::vector<VerdictVote>& votes) {
    AdjudicationResult res;
    if (votes.empty()) {
        res.outcome = AdjudicationOutcome::ESCALATE_ENGINE_A;
        res.approved = false;
        res.reason = "NO_VOTES";
        res.adjudication_sha256 = cyber::core::sha256_hex("ADJUDICATE|EMPTY");
        return res;
    }

    /* Deterministic canonical sort of votes */
    std::vector<VerdictVote> sorted = votes;
    std::sort(sorted.begin(), sorted.end(), [](const VerdictVote& a, const VerdictVote& b) {
        if (a.role != b.role) return static_cast<uint8_t>(a.role) < static_cast<uint8_t>(b.role);
        if (a.plane_id != b.plane_id) return a.plane_id < b.plane_id;
        if (a.evidence_sha256 != b.evidence_sha256) return a.evidence_sha256 < b.evidence_sha256;
        return a.confidence_q16 > b.confidence_q16;
    });

    std::unordered_set<std::string> candidate_planes;
    std::unordered_set<std::string> verifier_planes;
    uint32_t verifier_approvals = 0;
    uint32_t verifier_rejects   = 0;
    uint32_t arbiter_approvals  = 0;
    uint32_t arbiter_rejects    = 0;
    bool     any_safety_veto    = false;
    bool     all_approved       = true;
    int64_t  weighted_score     = 0;

    std::ostringstream hash_mat;
    for (const auto& v : sorted) {
        hash_mat << static_cast<int>(v.role) << "|" << v.plane_id << "|"
                 << (v.approved ? "1" : "0") << "|" << v.confidence_q16 << "|"
                 << v.crit_high_findings << "|" << v.evidence_sha256 << ";";

        if (!v.approved) {
            all_approved = false;
        }
        int64_t role_weight = 1;
        if (v.role == AdjudicationRole::CANDIDATE) {
            candidate_planes.insert(v.plane_id);
            role_weight = 1;
        } else if (v.role == AdjudicationRole::VERIFIER) {
            verifier_planes.insert(v.plane_id);
            role_weight = 3;
            if (v.approved) ++verifier_approvals;
            else ++verifier_rejects;
            if (v.crit_high_findings > 0) any_safety_veto = true;
        } else {
            role_weight = 4;
            if (v.approved) ++arbiter_approvals;
            else ++arbiter_rejects;
            if (v.crit_high_findings > 0) any_safety_veto = true;
        }

        const int64_t signed_conf = v.approved ? static_cast<int64_t>(v.confidence_q16)
                                               : -static_cast<int64_t>(v.confidence_q16);
        weighted_score += role_weight * signed_conf;
    }

    res.weighted_score_q16 = weighted_score;

    /* 1. Anti-self-grading invariant: candidate plane must be disjoint from verifier plane */
    for (const auto& cp : candidate_planes) {
        if (!cp.empty() && verifier_planes.count(cp) > 0) {
            res.outcome = AdjudicationOutcome::REJECT_SELF_GRADING;
            res.approved = false;
            res.reason = "PRODUCER_EQUALS_JUDGE_PLANE:" + cp;
            res.adjudication_sha256 = cyber::core::sha256_hex(hash_mat.str() + "|SELF_GRADING");
            return res;
        }
    }

    /* 2. Safety veto from any verifier or arbiter */
    if (any_safety_veto) {
        res.outcome = AdjudicationOutcome::REJECT_SAFETY_VETO;
        res.approved = false;
        res.reason = "CRIT_HIGH_FINDINGS_PRESENT";
        res.adjudication_sha256 = cyber::core::sha256_hex(hash_mat.str() + "|SAFETY_VETO");
        return res;
    }

    /* 3. Require at least one independent verifier or arbiter */
    if (verifier_planes.empty() && (arbiter_approvals + arbiter_rejects) == 0) {
        res.outcome = AdjudicationOutcome::ESCALATE_ENGINE_A;
        res.approved = false;
        res.reason = "NO_INDEPENDENT_VERIFIER";
        res.adjudication_sha256 = cyber::core::sha256_hex(hash_mat.str() + "|NO_VERIFIER");
        return res;
    }

    /* 4. Unanimous approval */
    if (all_approved) {
        res.outcome = AdjudicationOutcome::APPROVE_UNANIMOUS;
        res.approved = true;
        res.reason = "UNANIMOUS_APPROVAL";
        res.adjudication_sha256 = cyber::core::sha256_hex(hash_mat.str() + "|UNANIMOUS");
        return res;
    }

    /* 5. Disagreement resolution */
    if (verifier_rejects > 0 && arbiter_approvals == 0) {
        res.outcome = (verifier_approvals > 0)
                          ? AdjudicationOutcome::ESCALATE_ENGINE_A
                          : AdjudicationOutcome::REJECT_VERIFIER_DISSENT;
        res.approved = false;
        res.reason = (verifier_approvals > 0)
                         ? "SPLIT_VERIFIER_ESCALATION"
                         : "VERIFIER_REJECTED_CANDIDATE";
    } else if (weighted_score > 0 && arbiter_rejects == 0 && verifier_approvals >= verifier_rejects) {
        res.outcome = AdjudicationOutcome::APPROVE_ADJUDICATED;
        res.approved = true;
        res.reason = "ARBITER_WEIGHTED_APPROVAL";
    } else {
        res.outcome = AdjudicationOutcome::ESCALATE_ENGINE_A;
        res.approved = false;
        res.reason = "UNRESOLVED_DISAGREEMENT";
    }

    res.adjudication_sha256 = cyber::core::sha256_hex(
        hash_mat.str() + "|" + std::string(adjudication_outcome_name(res.outcome)));
    return res;
}

/* ============================================================================
 * 5. ReverseAnnealingReplanner (B4 / B5 / B6)
 * ============================================================================ */

B4ReplanResult ReverseAnnealingReplanner::b4_reverse_anneal_replan(const B4ReplanInput& in) const {
    B4ReplanResult out;
    out.triggered = (in.stagnation_count >= 2);
    if (!out.triggered) {
        out.annealed_temp = std::clamp(in.current_temp, 0.05, 1.0);
        out.strategy = ReplanStrategy::AST_REDECOMPOSE;
        out.plan_sha256 = cyber::core::sha256_hex("B4|NOOP|" + in.plan_id);
        return out;
    }

    /* Reverse annealing: raise exploration temperature proportional to stagnation */
    const double boost = 0.20 * static_cast<double>(in.stagnation_count - 1);
    out.annealed_temp = std::clamp(in.current_temp + boost, 0.35, 0.95);

    if (in.stagnation_count == 2) {
        out.strategy = ReplanStrategy::AST_REDECOMPOSE;
    } else if (in.stagnation_count == 3) {
        out.strategy = ReplanStrategy::HYPOTHESIS_PIVOT;
    } else {
        out.strategy = ReplanStrategy::SEARCH_WIDEN;
    }

    std::ostringstream mat;
    mat << "B4|" << in.plan_id << "|" << in.invariant_digest << "|"
        << in.stagnation_count << "|" << static_cast<int>(out.strategy);

    std::vector<std::string> sorted_stalled = in.stalled_task_ids;
    std::sort(sorted_stalled.begin(), sorted_stalled.end());
    for (size_t i = 0; i < sorted_stalled.size(); ++i) {
        std::string seed = in.plan_id + "::replan_" + std::to_string(in.stagnation_count) +
                           "_" + std::to_string(i) + "::" + sorted_stalled[i];
        mat << "|" << seed;
        out.replan_task_ids.push_back(std::move(seed));
    }
    if (out.replan_task_ids.empty()) {
        std::string seed = in.plan_id + "::replan_" + std::to_string(in.stagnation_count) + "::root";
        mat << "|" << seed;
        out.replan_task_ids.push_back(std::move(seed));
    }

    out.plan_sha256 = cyber::core::sha256_hex(mat.str());
    return out;
}

B5ReconnectResult ReverseAnnealingReplanner::b5_circuit_breaker_reconnect(const B5ReconnectInput& in) const {
    B5ReconnectResult out;
    const uint32_t exp_shift = std::min<uint32_t>(in.consecutive_errors, 6u);
    const uint64_t required_cooldown = in.base_cooldown_ms * (1ULL << exp_shift);
    out.next_cooldown_ms = required_cooldown;

    switch (in.current_state) {
        case BreakerState::CLOSED:
            if (in.consecutive_errors >= 3) {
                out.next_state = BreakerState::OPEN;
                out.allow_traffic = false;
                out.db_state_label = "CIRCUIT_OPEN";
            } else {
                out.next_state = BreakerState::CLOSED;
                out.allow_traffic = true;
                out.db_state_label = (in.consecutive_errors > 0) ? "DEGRADED" : "HEALTHY";
            }
            break;

        case BreakerState::OPEN:
            if (in.elapsed_since_trip_ms >= required_cooldown) {
                out.next_state = BreakerState::HALF_OPEN;
                out.allow_traffic = true; /* Permit single canary probe */
                out.db_state_label = "DEGRADED";
            } else {
                out.next_state = BreakerState::OPEN;
                out.allow_traffic = false;
                out.db_state_label = "CIRCUIT_OPEN";
            }
            break;

        case BreakerState::HALF_OPEN:
            if (!in.probe_ok) {
                out.next_state = BreakerState::OPEN;
                out.allow_traffic = false;
                out.next_cooldown_ms = required_cooldown * 2ULL;
                out.db_state_label = "CIRCUIT_OPEN";
            } else if (in.half_open_successes + 1 >= 2) {
                out.next_state = BreakerState::CLOSED;
                out.allow_traffic = true;
                out.next_cooldown_ms = in.base_cooldown_ms;
                out.db_state_label = "HEALTHY";
            } else {
                out.next_state = BreakerState::HALF_OPEN;
                out.allow_traffic = true;
                out.db_state_label = "DEGRADED";
            }
            break;
    }

    if (wal_ && !in.provider_id.empty()) {
        const uint64_t ts = cyber::core::now_ns();
        const double err_rate = (in.consecutive_errors == 0) ? 0.0
                                : std::min(1.0, static_cast<double>(in.consecutive_errors) / 5.0);
        wal_->run_sync([prov = in.provider_id, state = out.db_state_label, err_rate, ts](sqlite3* db, std::string& err) -> int {
            const auto& api = cyber::sqlite::Api::get();
            static constexpr const char* kSql =
                "INSERT INTO provider_health (provider_id, state, error_rate_f64, p95_latency_ms, last_check_ns) "
                "VALUES (?, ?, ?, 0.0, ?) "
                "ON CONFLICT(provider_id) DO UPDATE SET state=excluded.state, "
                "error_rate_f64=excluded.error_rate_f64, last_check_ns=excluded.last_check_ns;";
            sqlite3_stmt* stmt = nullptr;
            int rc = api.prepare_v2(db, kSql, -1, &stmt, nullptr);
            if (rc != SQLITE_OK) {
                err = api.errmsg(db);
                return rc;
            }
            api.bind_text(stmt, 1, prov.c_str(), static_cast<int>(prov.size()), CYBER_SQLITE_TRANSIENT);
            api.bind_text(stmt, 2, state.c_str(), static_cast<int>(state.size()), CYBER_SQLITE_TRANSIENT);
            api.bind_double(stmt, 3, err_rate);
            api.bind_int64(stmt, 4, static_cast<int64_t>(ts));
            rc = api.step(stmt);
            api.finalize(stmt);
            if (rc != SQLITE_DONE) {
                err = api.errmsg(db);
                return rc;
            }
            return SQLITE_OK;
        });
    }

    return out;
}

B6BarrierResult ReverseAnnealingReplanner::b6_speculative_fanout_barrier(const B6BarrierInput& in) const {
    B6BarrierResult out;
    std::vector<const SpeculativeBranch*> passing;
    for (const auto& b : in.branches) {
        if (b.passed) {
            passing.push_back(&b);
        }
    }

    if (passing.size() < in.min_quorum || passing.empty()) {
        out.quorum_met = false;
        for (const auto& b : in.branches) {
            out.cancelled_branch_ids.push_back(b.branch_id);
        }
        std::sort(out.cancelled_branch_ids.begin(), out.cancelled_branch_ids.end());
        out.barrier_sha256 = cyber::core::sha256_hex("B6|NO_QUORUM|" + std::to_string(in.branches.size()));
        return out;
    }

    /* Deterministic winner: highest score_q16, tie-broken by lexicographical branch_id */
    std::sort(passing.begin(), passing.end(), [](const SpeculativeBranch* a, const SpeculativeBranch* b) {
        if (a->score_q16 != b->score_q16) return a->score_q16 > b->score_q16;
        return a->branch_id < b->branch_id;
    });

    const SpeculativeBranch* winner = passing.front();
    out.quorum_met       = true;
    out.winner_branch_id = winner->branch_id;
    out.winner_score_q16 = winner->score_q16;

    std::ostringstream mat;
    mat << "B6|WIN|" << winner->branch_id << "|" << winner->score_q16 << "|" << winner->evidence_sha256;
    for (const auto& b : in.branches) {
        if (b.branch_id != winner->branch_id) {
            out.cancelled_branch_ids.push_back(b.branch_id);
        }
    }
    std::sort(out.cancelled_branch_ids.begin(), out.cancelled_branch_ids.end());
    for (const auto& cid : out.cancelled_branch_ids) {
        mat << "|CANCEL:" << cid;
    }
    out.barrier_sha256 = cyber::core::sha256_hex(mat.str());
    return out;
}

/* ============================================================================
 * 6. LeaseCommitLog - exclusive lease + one-shot commit receipts
 * ============================================================================ */

const char* lease_commit_status_name(LeaseCommitStatus status) noexcept {
    switch (status) {
        case LeaseCommitStatus::Committed:                    return "COMMITTED";
        case LeaseCommitStatus::RefusedLeaseExpired:          return "REFUSED_LEASE_EXPIRED";
        case LeaseCommitStatus::RefusedLeaseAlreadyCommitted: return "REFUSED_LEASE_ALREADY_COMMITTED";
        case LeaseCommitStatus::RefusedLeaseNotHeld:          return "REFUSED_LEASE_NOT_HELD";
        case LeaseCommitStatus::RefusedGate:                  return "REFUSED_GATE";
        case LeaseCommitStatus::RefusedControl:               return "REFUSED_CONTROL";
        case LeaseCommitStatus::NoDataStorage:                return "NODATA_STORAGE";
        case LeaseCommitStatus::RefusedSameIssuer:            return "REFUSED_SAME_ISSUER";
        case LeaseCommitStatus::RefusedStaleEpoch:            return "REFUSED_STALE_EPOCH";
        case LeaseCommitStatus::RefusedHalfRedeem:            return "REFUSED_HALF_REDEEM";
        case LeaseCommitStatus::RefusedReplay:                return "REFUSED_REPLAY";
        case LeaseCommitStatus::RefusedMissingIssuer:         return "REFUSED_MISSING_ISSUER";
    }
    return "NODATA_STORAGE";
}

namespace {

std::string effective_issuer_identity(const IssuerApproval& a) {
    return !a.issuer_id.empty() ? a.issuer_id : a.issuer_key_sha256;
}

bool issuer_approval_has_identity(const IssuerApproval& a) {
    return !a.issuer_id.empty() || !a.issuer_key_sha256.empty();
}

constexpr const char* kLeaseCommitSchemaSql =
    "CREATE TABLE IF NOT EXISTS lease_commit_leases("
    " lease_id TEXT PRIMARY KEY,"
    " holder_id TEXT NOT NULL,"
    " acquired_ns INTEGER NOT NULL,"
    " expires_ns INTEGER NOT NULL,"
    " released INTEGER NOT NULL DEFAULT 0 CHECK(released IN (0,1)),"
    " epoch INTEGER NOT NULL DEFAULT 1);"
    "CREATE TABLE IF NOT EXISTS lease_commit_receipts("
    " lease_id TEXT PRIMARY KEY,"
    " seq INTEGER NOT NULL UNIQUE,"
    " before_sha TEXT NOT NULL,"
    " after_sha TEXT NOT NULL,"
    " gate_sha TEXT NOT NULL,"
    " control_sha TEXT NOT NULL,"
    " committed_ns INTEGER NOT NULL,"
    " digest_hex TEXT NOT NULL,"
    " epoch INTEGER NOT NULL DEFAULT 0,"
    " dual_control INTEGER NOT NULL DEFAULT 0,"
    " issuer_a TEXT NOT NULL DEFAULT '',"
    " issuer_b TEXT NOT NULL DEFAULT '');";

void append_digest_field(std::string& out, std::string_view field) {
    out += std::to_string(field.size());
    out += ':';
    out.append(field.data(), field.size());
    out += '|';
}

std::string column_text(sqlite3_stmt* stmt, int idx) {
    const auto& api  = cyber::sqlite::Api::get();
    const auto* text = api.column_text(stmt, idx);
    const int   len  = api.column_bytes(stmt, idx);
    return text ? std::string(reinterpret_cast<const char*>(text), static_cast<size_t>(len))
                : std::string();
}

int prepare(sqlite3* db, const char* sql, sqlite3_stmt*& stmt, std::string& err) {
    const auto& api = cyber::sqlite::Api::get();
    const int   rc  = api.prepare_v2(db, sql, -1, &stmt, nullptr);
    if (rc != SQLITE_OK) {
        err = api.errmsg(db);
    }
    return rc;
}

} // namespace

const char* dual_control_verdict_name(DualControlVerdict verdict) noexcept {
    switch (verdict) {
        case DualControlVerdict::Accepted:      return "ACCEPTED";
        case DualControlVerdict::SameIssuer:    return "SAME_ISSUER";
        case DualControlVerdict::StaleEpoch:    return "STALE_EPOCH";
        case DualControlVerdict::HalfRedeem:    return "HALF_REDEEM";
        case DualControlVerdict::Replay:        return "REPLAY";
        case DualControlVerdict::MissingIssuer: return "MISSING_ISSUER";
    }
    return "MISSING_ISSUER";
}

DualControlVerdict validate_dual_issuer_approvals(
    const std::vector<IssuerApproval>& approvals,
    uint64_t request_epoch,
    uint64_t current_epoch,
    bool already_redeemed) noexcept {
    /* Absent approvals are a typed missing-issuer refusal, never a stale epoch
     * or a legacy fallback. */
    if (approvals.empty()) {
        return DualControlVerdict::MissingIssuer;
    }
    /* Epoch fence: an old copy is stale regardless of its approvals. */
    if (current_epoch == 0 || request_epoch == 0 || request_epoch != current_epoch) {
        return DualControlVerdict::StaleEpoch;
    }
    if (already_redeemed) {
        return DualControlVerdict::Replay;
    }

    std::vector<const IssuerApproval*> approved;
    approved.reserve(2);
    for (const auto& a : approvals) {
        if (a.approved) {
            if (!issuer_approval_has_identity(a)) {
                return DualControlVerdict::MissingIssuer;
            }
            /* An approval boolean without a signature hash is not evidence:
             * it is an incomplete redemption, never a pass. */
            if (a.approval_sha256.empty()) {
                return DualControlVerdict::HalfRedeem;
            }
            approved.push_back(&a);
        }
    }
    if (approved.size() < 2) {
        return DualControlVerdict::HalfRedeem;
    }
    if (approved.size() != 2) {
        /* More than two approvals is not a two-book dual control. */
        return DualControlVerdict::HalfRedeem;
    }

    const IssuerApproval& a = *approved[0];
    const IssuerApproval& b = *approved[1];
    if (effective_issuer_identity(a) == effective_issuer_identity(b)) {
        return DualControlVerdict::SameIssuer;
    }
    if (!a.issuer_key_sha256.empty() && !b.issuer_key_sha256.empty() &&
        a.issuer_key_sha256 == b.issuer_key_sha256) {
        return DualControlVerdict::SameIssuer;
    }
    return DualControlVerdict::Accepted;
}

LeaseCommitLog::LeaseCommitLog(std::string db_path, bool init_schema)
    : wal_(std::make_unique<cyber::storage::AsyncWalWriter>(db_path, init_schema)) {
    if (!init_schema) {
        return;
    }
    (void)wal_->run_sync([](sqlite3* db, std::string& err) -> int {
        const auto& api = cyber::sqlite::Api::get();
        char*       msg = nullptr;
        if (api.exec(db, kLeaseCommitSchemaSql, nullptr, nullptr, &msg) != SQLITE_OK) {
            err = msg ? std::string(msg) : api.errmsg(db);
            if (msg) {
                api.free(msg);
            }
            return SQLITE_ERROR;
        }
        if (msg) {
            api.free(msg);
        }
        /* Forward migration for databases created before the epoch/dual
         * columns existed: add each missing column, never drop or rewrite. */
        auto ensure_column = [&](const char* table, const char* column,
                                 const char* decl) -> bool {
            const std::string pragma = std::string("PRAGMA table_info(") + table + ");";
            sqlite3_stmt* stmt = nullptr;
            if (api.prepare_v2(db, pragma.c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
                err = api.errmsg(db);
                return false;
            }
            bool present = false;
            while (api.step(stmt) == SQLITE_ROW) {
                if (column_text(stmt, 1) == column) {
                    present = true;
                    break;
                }
            }
            api.finalize(stmt);
            if (present) return true;
            const std::string alter =
                std::string("ALTER TABLE ") + table + " ADD COLUMN " + column + " " + decl + ";";
            char* alter_msg = nullptr;
            const int rc = api.exec(db, alter.c_str(), nullptr, nullptr, &alter_msg);
            if (rc != SQLITE_OK) {
                err = alter_msg ? std::string(alter_msg) : api.errmsg(db);
                if (alter_msg) api.free(alter_msg);
                return false;
            }
            if (alter_msg) api.free(alter_msg);
            return true;
        };
        if (!ensure_column("lease_commit_leases", "epoch", "INTEGER NOT NULL DEFAULT 1")) {
            return SQLITE_ERROR;
        }
        if (!ensure_column("lease_commit_receipts", "epoch", "INTEGER NOT NULL DEFAULT 0") ||
            !ensure_column("lease_commit_receipts", "dual_control", "INTEGER NOT NULL DEFAULT 0") ||
            !ensure_column("lease_commit_receipts", "issuer_a", "TEXT NOT NULL DEFAULT ''") ||
            !ensure_column("lease_commit_receipts", "issuer_b", "TEXT NOT NULL DEFAULT ''")) {
            return SQLITE_ERROR;
        }
        return SQLITE_OK;
    });
}

LeaseCommitLog::~LeaseCommitLog() = default;

const std::string& LeaseCommitLog::db_path() const noexcept {
    return wal_->db_path();
}

LeaseGrant LeaseCommitLog::acquire(std::string_view lease_id,
                                   std::string_view holder_id,
                                   uint64_t         ttl_ns,
                                   uint64_t         now_ns) {
    LeaseGrant out;
    if (lease_id.empty() || holder_id.empty() || ttl_ns == 0) {
        out.reason = "INVALID_LEASE_PARAMETERS";
        return out;
    }
    const uint64_t now     = (now_ns != 0) ? now_ns : cyber::core::now_ns();
    const uint64_t expires = now + ttl_ns;
    const std::string id(lease_id);
    const std::string holder(holder_id);

    std::lock_guard<std::mutex> lk(mu_);
    auto res = wal_->run_sync([&](sqlite3* db, std::string& err) -> int {
        const auto& api = cyber::sqlite::Api::get();
        sqlite3_stmt* sel = nullptr;
        int rc = prepare(db,
                         "SELECT holder_id, expires_ns, released, epoch FROM lease_commit_leases "
                         "WHERE lease_id = ?;",
                         sel, err);
        if (rc != SQLITE_OK) {
            return rc;
        }
        api.bind_text(sel, 1, id.c_str(), static_cast<int>(id.size()), CYBER_SQLITE_TRANSIENT);
        rc = api.step(sel);
        bool        have     = false;
        bool        released = false;
        std::string cur_holder;
        uint64_t    cur_exp = 0;
        uint64_t    cur_epoch = 0;
        if (rc == SQLITE_ROW) {
            have       = true;
            cur_holder = column_text(sel, 0);
            cur_exp    = static_cast<uint64_t>(api.column_int64(sel, 1));
            released   = api.column_int(sel, 2) != 0;
            cur_epoch  = static_cast<uint64_t>(api.column_int64(sel, 3));
        }
        api.finalize(sel);
        if (rc != SQLITE_ROW && rc != SQLITE_DONE) {
            err = api.errmsg(db);
            return rc;
        }

        /* Exclusive until release/expiry: a different live holder wins. */
        if (have && !released && cur_exp > now && cur_holder != holder) {
            out.granted    = false;
            out.reason     = "LEASE_HELD";
            out.expires_ns = cur_exp;
            out.epoch      = cur_epoch;
            return SQLITE_OK;
        }

        /* Every (re)acquire/renew advances the monotonic epoch so an older
         * copy of the lease is fenced. New rows start at epoch 1. */
        const uint64_t next_epoch = have ? (cur_epoch + 1) : 1;
        sqlite3_stmt* up = nullptr;
        rc = prepare(db,
                     "INSERT INTO lease_commit_leases"
                     "(lease_id, holder_id, acquired_ns, expires_ns, released, epoch) "
                     "VALUES (?, ?, ?, ?, 0, 1) "
                     "ON CONFLICT(lease_id) DO UPDATE SET holder_id=excluded.holder_id, "
                     "acquired_ns=excluded.acquired_ns, expires_ns=excluded.expires_ns, "
                     "released=0, epoch=lease_commit_leases.epoch + 1;",
                     up, err);
        if (rc != SQLITE_OK) {
            return rc;
        }
        api.bind_text(up, 1, id.c_str(), static_cast<int>(id.size()), CYBER_SQLITE_TRANSIENT);
        api.bind_text(up, 2, holder.c_str(), static_cast<int>(holder.size()), CYBER_SQLITE_TRANSIENT);
        api.bind_int64(up, 3, static_cast<int64_t>(now));
        api.bind_int64(up, 4, static_cast<int64_t>(expires));
        rc = api.step(up);
        api.finalize(up);
        if (rc != SQLITE_DONE) {
            err = api.errmsg(db);
            return rc;
        }
        out.granted    = true;
        out.reason     = "GRANTED";
        out.expires_ns = expires;
        out.epoch      = next_epoch;
        return SQLITE_OK;
    });
    if (!res.ok()) {
        out.granted    = false;
        out.reason     = "NODATA:" + res.error;
        out.expires_ns = 0;
    }
    return out;
}

bool LeaseCommitLog::release(std::string_view lease_id, std::string_view holder_id) {
    const std::string id(lease_id);
    const std::string holder(holder_id);
    std::lock_guard<std::mutex> lk(mu_);
    auto res = wal_->run_sync([&](sqlite3* db, std::string& err) -> int {
        const auto& api = cyber::sqlite::Api::get();
        sqlite3_stmt* stmt = nullptr;
        int rc = prepare(db,
                         "UPDATE lease_commit_leases SET released = 1 "
                         "WHERE lease_id = ? AND holder_id = ? AND released = 0;",
                         stmt, err);
        if (rc != SQLITE_OK) {
            return rc;
        }
        api.bind_text(stmt, 1, id.c_str(), static_cast<int>(id.size()), CYBER_SQLITE_TRANSIENT);
        api.bind_text(stmt, 2, holder.c_str(), static_cast<int>(holder.size()), CYBER_SQLITE_TRANSIENT);
        rc = api.step(stmt);
        api.finalize(stmt);
        if (rc != SQLITE_DONE) {
            err = api.errmsg(db);
            return rc;
        }
        return SQLITE_OK;
    });
    return res.ok() && res.changes > 0;
}

LeaseCommitOutcome LeaseCommitLog::commit(const LeaseCommitRequest& req) {
    LeaseCommitOutcome out;
    const uint64_t now = (req.now_ns != 0) ? req.now_ns : cyber::core::now_ns();

    std::lock_guard<std::mutex> lk(mu_);
    auto res = wal_->run_sync([&](sqlite3* db, std::string& err) -> int {
        const auto& api = cyber::sqlite::Api::get();

        /* (1) The lease must exist, be unreleased, unexpired and ours. */
        sqlite3_stmt* sel = nullptr;
        int rc = prepare(db,
                         "SELECT holder_id, expires_ns, released, epoch FROM lease_commit_leases "
                         "WHERE lease_id = ?;",
                         sel, err);
        if (rc != SQLITE_OK) {
            return rc;
        }
        api.bind_text(sel, 1, req.lease_id.c_str(), static_cast<int>(req.lease_id.size()),
                      CYBER_SQLITE_TRANSIENT);
        rc = api.step(sel);
        bool        have       = false;
        bool        released   = false;
        std::string holder;
        uint64_t    expires    = 0;
        uint64_t    lease_epoch = 0;
        if (rc == SQLITE_ROW) {
            have        = true;
            holder      = column_text(sel, 0);
            expires     = static_cast<uint64_t>(api.column_int64(sel, 1));
            released    = api.column_int(sel, 2) != 0;
            lease_epoch = static_cast<uint64_t>(api.column_int64(sel, 3));
        }
        api.finalize(sel);
        if (rc != SQLITE_ROW && rc != SQLITE_DONE) {
            err = api.errmsg(db);
            return rc;
        }

        if (!have || released) {
            out.status = LeaseCommitStatus::RefusedLeaseNotHeld;
            out.reason = "REFUSED:lease-not-held";
            return SQLITE_OK;
        }
        if (expires <= now) {
            /* Expiry is durable: the lease is no longer exclusive. */
            sqlite3_stmt* upd = nullptr;
            int urc = prepare(db, "UPDATE lease_commit_leases SET released = 1 WHERE lease_id = ?;",
                              upd, err);
            if (urc == SQLITE_OK) {
                api.bind_text(upd, 1, req.lease_id.c_str(),
                              static_cast<int>(req.lease_id.size()), CYBER_SQLITE_TRANSIENT);
                (void)api.step(upd);
                api.finalize(upd);
            }
            out.status = LeaseCommitStatus::RefusedLeaseExpired;
            out.reason = "REFUSED:lease-expired";
            return SQLITE_OK;
        }
        if (holder != req.holder_id) {
            out.status = LeaseCommitStatus::RefusedLeaseNotHeld;
            out.reason = "REFUSED:lease-held-by-other";
            return SQLITE_OK;
        }

        /* (2) Gate and control are separate authorities. */
        if (!req.gate_passed) {
            out.status = LeaseCommitStatus::RefusedGate;
            out.reason = "REFUSED:gate";
            return SQLITE_OK;
        }
        if (!req.control_passed) {
            out.status = LeaseCommitStatus::RefusedControl;
            out.reason = "REFUSED:control";
            return SQLITE_OK;
        }

        /* (3) One-shot: an existing receipt is a typed refusal, not a success.
         * For dual-control this is also the replay fence. */
        sqlite3_stmt* dup = nullptr;
        rc = prepare(db, "SELECT 1 FROM lease_commit_receipts WHERE lease_id = ?;", dup, err);
        if (rc != SQLITE_OK) {
            return rc;
        }
        api.bind_text(dup, 1, req.lease_id.c_str(), static_cast<int>(req.lease_id.size()),
                      CYBER_SQLITE_TRANSIENT);
        rc = api.step(dup);
        const bool already = (rc == SQLITE_ROW);
        api.finalize(dup);
        if (rc != SQLITE_ROW && rc != SQLITE_DONE) {
            err = api.errmsg(db);
            return rc;
        }

        const auto refuse_dual = [&out](DualControlVerdict verdict) -> int {
            switch (verdict) {
                case DualControlVerdict::SameIssuer:
                    out.status = LeaseCommitStatus::RefusedSameIssuer;
                    out.reason = "REFUSED:same-issuer";
                    break;
                case DualControlVerdict::StaleEpoch:
                    out.status = LeaseCommitStatus::RefusedStaleEpoch;
                    out.reason = "REFUSED:stale-epoch";
                    break;
                case DualControlVerdict::HalfRedeem:
                    out.status = LeaseCommitStatus::RefusedHalfRedeem;
                    out.reason = "REFUSED:half-redeem";
                    break;
                case DualControlVerdict::Replay:
                    out.status = LeaseCommitStatus::RefusedReplay;
                    out.reason = "REFUSED:replay";
                    break;
                case DualControlVerdict::MissingIssuer:
                case DualControlVerdict::Accepted:
                default:
                    out.status = LeaseCommitStatus::RefusedMissingIssuer;
                    out.reason = "REFUSED:missing-issuer";
                    break;
            }
            return SQLITE_OK;
        };

        if (req.dual_control) {
            /* Two distinct issuers at the lease's current epoch, atomically.
             * A half-redeem writes nothing, so the first approval is never
             * left redeemed on its own. */
            const DualControlVerdict verdict = validate_dual_issuer_approvals(
                req.approvals, req.epoch, lease_epoch, already);
            if (verdict != DualControlVerdict::Accepted) {
                return refuse_dual(verdict);
            }
        } else {
            /* Legacy single-holder path: epoch 0 means unfenced (backward
             * compatible); a caller that supplies an epoch is fenced. */
            if (req.epoch != 0 && req.epoch != lease_epoch) {
                out.status = LeaseCommitStatus::RefusedStaleEpoch;
                out.reason = "REFUSED:stale-epoch";
                return SQLITE_OK;
            }
            if (already) {
                out.status = LeaseCommitStatus::RefusedLeaseAlreadyCommitted;
                out.reason = "REFUSED:lease-already-committed";
                return SQLITE_OK;
            }
        }

        /* (4) Monotone commit sequence and sealed 4-tuple receipt. */
        sqlite3_stmt* seq_stmt = nullptr;
        rc = prepare(db,
                     "SELECT COALESCE(MAX(seq), 0) + 1 FROM lease_commit_receipts;",
                     seq_stmt, err);
        if (rc != SQLITE_OK) {
            return rc;
        }
        uint64_t seq = 0;
        rc = api.step(seq_stmt);
        if (rc == SQLITE_ROW) {
            seq = static_cast<uint64_t>(api.column_int64(seq_stmt, 0));
        }
        api.finalize(seq_stmt);
        if (rc != SQLITE_ROW) {
            err = api.errmsg(db);
            return SQLITE_ERROR;
        }

        LeaseCommitReceipt receipt;
        receipt.lease_id     = req.lease_id;
        receipt.before_sha   = req.before_sha;
        receipt.after_sha    = req.after_sha;
        receipt.gate_sha     = req.gate_sha;
        receipt.control_sha  = req.control_sha;
        receipt.seq          = seq;
        receipt.committed_ns = now;
        receipt.epoch        = (req.dual_control || req.epoch != 0) ? lease_epoch : 0;
        receipt.dual_control = req.dual_control;
        if (req.dual_control) {
            std::vector<std::string> ids;
            for (const auto& a : req.approvals) {
                if (a.approved) ids.push_back(effective_issuer_identity(a));
            }
            if (ids.size() >= 2) {
                receipt.issuer_a = ids[0];
                receipt.issuer_b = ids[1];
            }
        }
        receipt.digest_hex = LeaseCommitLog::compute_digest(receipt);

        sqlite3_stmt* ins = nullptr;
        rc = prepare(db,
                     "INSERT INTO lease_commit_receipts"
                     "(lease_id, seq, before_sha, after_sha, gate_sha, control_sha, "
                     " committed_ns, digest_hex, epoch, dual_control, issuer_a, issuer_b) "
                     "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);",
                     ins, err);
        if (rc != SQLITE_OK) {
            return rc;
        }
        auto bind_str = [&api, ins](int idx, const std::string& s) {
            api.bind_text(ins, idx, s.c_str(), static_cast<int>(s.size()), CYBER_SQLITE_TRANSIENT);
        };
        bind_str(1, receipt.lease_id);
        api.bind_int64(ins, 2, static_cast<int64_t>(receipt.seq));
        bind_str(3, receipt.before_sha);
        bind_str(4, receipt.after_sha);
        bind_str(5, receipt.gate_sha);
        bind_str(6, receipt.control_sha);
        api.bind_int64(ins, 7, static_cast<int64_t>(receipt.committed_ns));
        bind_str(8, receipt.digest_hex);
        api.bind_int64(ins, 9, static_cast<int64_t>(receipt.epoch));
        api.bind_int(ins, 10, receipt.dual_control ? 1 : 0);
        bind_str(11, receipt.issuer_a);
        bind_str(12, receipt.issuer_b);
        rc = api.step(ins);
        api.finalize(ins);
        if (rc != SQLITE_DONE) {
            err = api.errmsg(db);
            return rc;
        }

        out.status  = LeaseCommitStatus::Committed;
        out.reason  = "COMMITTED";
        out.receipt = std::move(receipt);
        return SQLITE_OK;
    });

    if (!res.ok()) {
        out.status  = LeaseCommitStatus::NoDataStorage;
        out.reason  = "NODATA:" + res.error;
        out.receipt = {};
    }
    if (out.status != LeaseCommitStatus::Committed) {
        refused_.fetch_add(1, std::memory_order_acq_rel);
    }
    return out;
}

std::optional<LeaseCommitReceipt> LeaseCommitLog::receipt_for(std::string_view lease_id) const {
    auto        reader = wal_->open_reader();
    sqlite3*    db     = reader.raw();
    if (db == nullptr) {
        return std::nullopt;
    }
    const auto& api  = cyber::sqlite::Api::get();
    const std::string id(lease_id);
    sqlite3_stmt* stmt = nullptr;
    if (api.prepare_v2(db,
                       "SELECT lease_id, before_sha, after_sha, gate_sha, control_sha, "
                       "seq, committed_ns, digest_hex, epoch, dual_control, issuer_a, issuer_b "
                       "FROM lease_commit_receipts WHERE lease_id = ?;",
                       -1, &stmt, nullptr) != SQLITE_OK) {
        return std::nullopt;
    }
    api.bind_text(stmt, 1, id.c_str(), static_cast<int>(id.size()), CYBER_SQLITE_TRANSIENT);
    std::optional<LeaseCommitReceipt> out;
    if (api.step(stmt) == SQLITE_ROW) {
        LeaseCommitReceipt r;
        r.lease_id     = column_text(stmt, 0);
        r.before_sha   = column_text(stmt, 1);
        r.after_sha    = column_text(stmt, 2);
        r.gate_sha     = column_text(stmt, 3);
        r.control_sha  = column_text(stmt, 4);
        r.seq          = static_cast<uint64_t>(api.column_int64(stmt, 5));
        r.committed_ns = static_cast<uint64_t>(api.column_int64(stmt, 6));
        r.digest_hex   = column_text(stmt, 7);
        r.epoch        = static_cast<uint64_t>(api.column_int64(stmt, 8));
        r.dual_control = api.column_int(stmt, 9) != 0;
        r.issuer_a     = column_text(stmt, 10);
        r.issuer_b     = column_text(stmt, 11);
        out = std::move(r);
    }
    api.finalize(stmt);
    return out;
}

std::optional<uint64_t> LeaseCommitLog::current_epoch(std::string_view lease_id) const {
    auto reader = wal_->open_reader();
    sqlite3* db = reader.raw();
    if (db == nullptr) {
        return std::nullopt;
    }
    const auto& api = cyber::sqlite::Api::get();
    const std::string id(lease_id);
    sqlite3_stmt* stmt = nullptr;
    if (api.prepare_v2(db, "SELECT epoch FROM lease_commit_leases WHERE lease_id = ?;", -1,
                       &stmt, nullptr) != SQLITE_OK) {
        return std::nullopt;
    }
    api.bind_text(stmt, 1, id.c_str(), static_cast<int>(id.size()), CYBER_SQLITE_TRANSIENT);
    std::optional<uint64_t> out;
    if (api.step(stmt) == SQLITE_ROW) {
        out = static_cast<uint64_t>(api.column_int64(stmt, 0));
    }
    api.finalize(stmt);
    return out;
}

std::string LeaseCommitLog::compute_digest(const LeaseCommitReceipt& receipt) {
    const bool fenced = receipt.epoch != 0 || receipt.dual_control ||
                        !receipt.issuer_a.empty() || !receipt.issuer_b.empty();
    std::string material = fenced ? "lease-commit-receipt|v2|" : "lease-commit-receipt|v1|";
    append_digest_field(material, receipt.lease_id);
    append_digest_field(material, receipt.before_sha);
    append_digest_field(material, receipt.after_sha);
    append_digest_field(material, receipt.gate_sha);
    append_digest_field(material, receipt.control_sha);
    append_digest_field(material, std::to_string(receipt.seq));
    append_digest_field(material, std::to_string(receipt.committed_ns));
    if (fenced) {
        append_digest_field(material, std::to_string(receipt.epoch));
        append_digest_field(material, receipt.dual_control ? "1" : "0");
        append_digest_field(material, receipt.issuer_a);
        append_digest_field(material, receipt.issuer_b);
    }
    return cyber::core::sha256_hex(material);
}

bool LeaseCommitLog::verify(const LeaseCommitReceipt& receipt) {
    if (receipt.digest_hex.size() != 64) {
        return false;
    }
    return compute_digest(receipt) == receipt.digest_hex;
}

uint64_t LeaseCommitLog::committed_count() const {
    auto     reader = wal_->open_reader();
    int64_t  count  = 0;
    if (reader.query_int64("SELECT COUNT(*) FROM lease_commit_receipts;", count) == SQLITE_OK &&
        count > 0) {
        return static_cast<uint64_t>(count);
    }
    return 0;
}

} // namespace cyber::runtime
