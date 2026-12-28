#include "cyber/worktree_sandbox.hpp"

#include "cyber/accounting.hpp"
#include "cyber/child_env.hpp"
#include "cyber/entropy_ratchet.hpp"
#include "cyber/safe_fs.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <fstream>
#include <mutex>
#include <set>
#include <spawn.h>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <vector>

extern char** environ;

namespace cyber::sandbox {
namespace {

namespace fs = std::filesystem;

/* One process-wide lock for every mutating git admin operation (worktree
 * add/remove/prune, branch delete) and one for the MergeQueue itself. Lock
 * order is always merge -> git; no path takes them the other way round. */
std::mutex& git_admin_mutex() {
    static std::mutex m;
    return m;
}

std::mutex& merge_queue_mutex() {
    static std::mutex m;
    return m;
}

std::atomic<uint32_t> g_in_flight{0};
std::atomic<uint32_t> g_peak_in_flight{0};
std::atomic<uint64_t> g_merged{0};

struct InFlightGuard {
    ~InFlightGuard() { g_in_flight.fetch_sub(1, std::memory_order_acq_rel); }
};

uint64_t now_mono_ns() {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
                                    std::chrono::steady_clock::now().time_since_epoch())
                                    .count());
}

void trim_eol(std::string& s) {
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) {
        s.pop_back();
    }
}

/* Minimal JSON string escaping for the gate receipt. */
std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (const char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:   out.push_back(c); break;
        }
    }
    return out;
}

/* posix_spawnp("git", ...) with no shell. When `out` is non-null stdout is
 * captured through a pipe; stderr is inherited so failures stay visible. */
int run_git(const fs::path& cwd, const std::vector<std::string>& args, std::string* out) {
    std::vector<std::string> full;
    full.reserve(args.size() + 3);
    full.emplace_back("git");
    full.emplace_back("-C");
    full.emplace_back(cwd.string());
    full.insert(full.end(), args.begin(), args.end());

    std::vector<char*> argv;
    argv.reserve(full.size() + 1);
    for (auto& s : full) {
        argv.push_back(s.data());
    }
    argv.push_back(nullptr);

    int pipefd[2] = {-1, -1};
    posix_spawn_file_actions_t actions;
    bool have_actions = false;
    if (out != nullptr) {
        if (::pipe(pipefd) != 0) {
            return -1;
        }
        if (posix_spawn_file_actions_init(&actions) != 0) {
            ::close(pipefd[0]);
            ::close(pipefd[1]);
            return -1;
        }
        have_actions = true;
        (void)posix_spawn_file_actions_adddup2(&actions, pipefd[1], STDOUT_FILENO);
        (void)posix_spawn_file_actions_addclose(&actions, pipefd[0]);
        (void)posix_spawn_file_actions_addclose(&actions, pipefd[1]);
    }

    pid_t pid = -1;
    /* Zero-trust child environment: no inherited SKIP_* escape hatch reaches
     * git. Everything else is preserved byte-for-byte. */
    const cyber::childenv::ChildEnv child_env(environ);
    const int spawn_rc = posix_spawnp(&pid, "git", have_actions ? &actions : nullptr, nullptr,
                                     argv.data(), child_env.data());
    if (have_actions) {
        posix_spawn_file_actions_destroy(&actions);
    }
    if (spawn_rc != 0) {
        if (out != nullptr) {
            ::close(pipefd[0]);
            ::close(pipefd[1]);
        }
        return -1;
    }

    if (out != nullptr) {
        ::close(pipefd[1]);
        out->clear();
        char buf[4096];
        for (;;) {
            const ssize_t n = ::read(pipefd[0], buf, sizeof(buf));
            if (n > 0) {
                out->append(buf, static_cast<std::size_t>(n));
            } else if (n == 0) {
                break;
            } else if (errno != EINTR) {
                break;
            }
        }
        ::close(pipefd[0]);
    }

    int status = 0;
    if (::waitpid(pid, &status, 0) < 0) {
        return -1;
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

bool older_than(const fs::path& p, uint64_t max_age_ns) {
    struct stat st {};
    if (::stat(p.c_str(), &st) != 0) {
        return false;
    }
    const int64_t mtime_ns = static_cast<int64_t>(st.st_mtim.tv_sec) * 1000000000LL +
                            static_cast<int64_t>(st.st_mtim.tv_nsec);
    const int64_t now_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                              std::chrono::system_clock::now().time_since_epoch())
                              .count();
    if (now_ns <= mtime_ns) {
        return false;
    }
    return static_cast<uint64_t>(now_ns - mtime_ns) > max_age_ns;
}

std::vector<fs::path> registered_worktrees(const fs::path& repo) {
    std::vector<fs::path> paths;
    std::string listing;
    if (run_git(repo, {"worktree", "list", "--porcelain"}, &listing) != 0) {
        return paths;
    }
    std::size_t pos = 0;
    while (pos < listing.size()) {
        const std::size_t nl = listing.find('\n', pos);
        const std::string line = listing.substr(
            pos, nl == std::string::npos ? std::string::npos : nl - pos);
        if (line.rfind("worktree ", 0) == 0) {
            paths.emplace_back(line.substr(std::strlen("worktree ")));
        }
        if (nl == std::string::npos) {
            break;
        }
        pos = nl + 1;
    }
    return paths;
}

bool same_path(const fs::path& a, const fs::path& b) {
    std::error_code ec;
    const auto ra = fs::weakly_canonical(a, ec);
    if (ec) {
        return a.lexically_normal() == b.lexically_normal();
    }
    ec.clear();
    const auto rb = fs::weakly_canonical(b, ec);
    if (ec) {
        return ra == b.lexically_normal();
    }
    return ra == rb;
}

/* -------------------- pre-merge gates (Plan 30 W2 E4) -------------------- */

bool is_cpp_source_ext(std::string_view rel) {
    const std::string ext = fs::path(rel).extension().string();
    return ext == ".cpp" || ext == ".cc" || ext == ".cxx" || ext == ".c" ||
           ext == ".hpp" || ext == ".hh" || ext == ".hxx" || ext == ".h" ||
           ext == ".inl";
}

/* Production means the same file set the entropy ratchet scans: src/ and
 * include/ C/C++ sources and headers. */
bool is_production_path(std::string_view rel) {
    return (rel.rfind("src/", 0) == 0 || rel.rfind("include/", 0) == 0) &&
           is_cpp_source_ext(rel);
}

std::vector<std::string> lines_of(const std::string& text) {
    std::vector<std::string> out;
    std::istringstream in(text);
    std::string line;
    while (std::getline(in, line)) {
        trim_eol(line);
        if (!line.empty()) out.push_back(line);
    }
    return out;
}

std::string join_some(const std::vector<std::string>& values, std::size_t limit) {
    std::string out;
    for (std::size_t i = 0; i < values.size() && i < limit; ++i) {
        if (!out.empty()) out += ',';
        out += values[i];
    }
    if (values.size() > limit) out += ",...";
    return out;
}

/* Files this candidate changes relative to the current main HEAD. The rebase
 * above makes main_head an ancestor of the worktree HEAD, so this is the net
 * candidate delta, not a two-sided diff. */
bool changed_paths(const fs::path& worktree, const std::string& main_head,
                   std::vector<std::string>* out) {
    std::string listing;
    if (run_git(worktree, {"diff", "--name-only", "--no-renames", main_head, "HEAD"},
                &listing) != 0) {
        return false;
    }
    *out = lines_of(listing);
    return true;
}

struct GateVerdict {
    bool        ok{true};
    std::string code;
    std::string detail;
};

/* U20 entropy ratchet over the candidate. The baseline is the receipted ratchet
 * when one is supplied, else the current main tree. A metric that cannot be
 * computed is recorded as NODATA in the detail; only a real regression blocks.
 *
 * Caller chain (honest): merge_and_commit() -> entropy_gate() ->
 * scan_entropy()/EntropyRatchet. merge_and_commit() is the MergeQueue's only
 * entry point; until a production supervisor (cyberd / engineering_pool) calls
 * it, the ratchet is reachable only from the worktree test. This file cannot
 * create that caller (it lives in another lane's file), but it can make the
 * gate's own state durable so a real merge leaves a receipted ratchet behind. */
GateVerdict entropy_gate(const fs::path& main_root, const fs::path& wt_root,
                         const std::vector<std::string>& changed,
                         const MergeGateConfig& gates, std::string* receipt) {
    GateVerdict v;
    std::vector<std::string> production;
    for (const std::string& rel : changed) {
        if (is_production_path(rel)) production.push_back(rel);
    }
    if (production.empty()) {
        v.detail = "entropy:skipped:no-production-cpp-delta";
        return v;
    }

    cyber::arch::EntropyRatchet ratchet;
    if (!gates.ratchet_baseline.empty()) {
        std::string err;
        std::optional<cyber::arch::EntropyRatchet> loaded =
            cyber::arch::EntropyRatchet::load(gates.ratchet_baseline, &err);
        if (!loaded) {
            v.ok = false;
            v.code = "NODATA:entropy-baseline:" + err;
            v.detail = gates.ratchet_baseline.string();
            return v;
        }
        ratchet = std::move(*loaded);
    } else {
        cyber::arch::EntropyScanInputs base_inputs;
        base_inputs.repo_root = main_root.string();
        const cyber::arch::EntropyScan base = cyber::arch::scan_entropy(base_inputs);
        if (!base.vector.unreachable_prod_symbols.ok()) {
            v.ok = false;
            v.code =
                "NODATA:entropy-baseline:" + base.vector.unreachable_prod_symbols.nodata;
            return v;
        }
        ratchet = cyber::arch::EntropyRatchet(base.vector);
    }

    cyber::arch::EntropyScanInputs observed_inputs;
    observed_inputs.repo_root = wt_root.string();
    const cyber::arch::EntropyScan observed = cyber::arch::scan_entropy(observed_inputs);
    if (!observed.vector.unreachable_prod_symbols.ok()) {
        v.ok = false;
        v.code =
            "NODATA:entropy-observed:" + observed.vector.unreachable_prod_symbols.nodata;
        return v;
    }
    const cyber::arch::EntropyRatchet::Verdict verdict = ratchet.observe(observed.vector);
    if (receipt != nullptr) *receipt = ratchet.receipt_sha256();
    v.detail = std::string("entropy:") +
               cyber::arch::EntropyRatchet::status_name(verdict.status);
    if (!verdict.code.empty()) v.detail += ":" + verdict.code;
    if (!verdict.detail.empty()) v.detail += ":" + verdict.detail;
    if (verdict.status == cyber::arch::EntropyRatchet::Status::Blocked) {
        v.ok = false;
        v.code = verdict.code.empty() ? "RED:entropy-regression" : verdict.code;
        if (!observed.unreachable_symbols.empty()) {
            v.detail += ":unreachable=" + join_some(observed.unreachable_symbols, 3);
        }
    }

    /* Durable gate evidence: every observation writes its typed verdict, the
     * ratchet receipt and the canonical observed vector. A refusal therefore
     * leaves a receipt, not only a console line. The write is bounded and
     * deterministic. */
    const fs::path entropy_dir = main_root / ".cyber" / "entropy";
    std::error_code ec;
    fs::create_directories(entropy_dir, ec);
    {
        const fs::path observation_path = entropy_dir / "last_gate.json";
        std::ofstream obs(observation_path, std::ios::binary | std::ios::trunc);
        if (!obs) {
            v.detail += ":NODATA:entropy-receipt-write";
        } else {
            obs << "{\"schema\":\"cyber.entropy.gate.v1\""
                << ",\"status\":\""
                << cyber::arch::EntropyRatchet::status_name(verdict.status) << "\""
                << ",\"code\":\"" << json_escape(verdict.code) << "\""
                << ",\"detail\":\"" << json_escape(verdict.detail) << "\""
                << ",\"receipt_sha256\":\""
                << json_escape(receipt != nullptr ? *receipt : std::string()) << "\""
                << ",\"observed\":" << observed.vector.to_json() << "}\n";
        }
    }

    /* Persist the ratcheted baseline after a Pass/Warn. `entropy_receipt` above
     * names exactly this state, so the next merge can load it as its baseline
     * instead of re-scanning main. A failed save is a typed NODATA appended to
     * the detail - the observation was real, so the verdict stands, but the
     * durable ratchet is honestly reported missing. A Blocked or NoData
     * observation leaves the baseline untouched and is never saved. */
    if (verdict.status == cyber::arch::EntropyRatchet::Status::Pass ||
        verdict.status == cyber::arch::EntropyRatchet::Status::Warn) {
        const fs::path baseline_path = entropy_dir / "ratchet.json";
        std::string save_err;
        if (ratchet.save(baseline_path, &save_err)) {
            v.detail += ":persisted=" + baseline_path.string();
        } else {
            v.detail += ":NODATA:ratchet-persist:" +
                        (save_err.empty() ? std::string("unknown") : save_err);
        }
    }
    return v;
}

std::vector<std::string> default_accounting_excludes() {
    return {"build", "build_priv", ".git", ".cyber", "third_party",
            "vendor", "node_modules", "packs"};
}

cyber::acct::AccountingConfig accounting_config(const fs::path& root,
                                                const MergeGateConfig& gates) {
    cyber::acct::AccountingConfig cfg;
    /* One root at the repository root so Entity::file is the same
     * repository-relative path git reports. */
    cfg.roots = {root.string()};
    cfg.excludes = gates.accounting_excludes.empty() ? default_accounting_excludes()
                                                    : gates.accounting_excludes;
    cfg.max_files = 20000;
    return cfg;
}

/* U20 zero-orphan audit: every removed/renamed symbol needs a ledger
 * disposition, and an unaccounted entity in a changed file blocks. */
GateVerdict accounting_gate(const fs::path& main_root, const fs::path& wt_root,
                            const std::vector<std::string>& changed,
                            const MergeGateConfig& gates) {
    GateVerdict v;
    if (std::none_of(changed.begin(), changed.end(),
                     [](const std::string& rel) { return is_cpp_source_ext(rel); })) {
        v.detail = "accounting:skipped:no-cpp-delta";
        return v;
    }

    std::string err;
    const cyber::acct::AccountingReport base =
        cyber::acct::account(accounting_config(main_root, gates), &err);
    if (!err.empty()) {
        v.ok = false;
        v.code = "NODATA:accounting-baseline:" + err;
        return v;
    }
    const cyber::acct::AccountingReport changed_report =
        cyber::acct::account(accounting_config(wt_root, gates), &err);
    if (!err.empty()) {
        v.ok = false;
        v.code = "NODATA:accounting-changed:" + err;
        return v;
    }

    /* The ledger may be part of the candidate itself (a rename commit carries
     * its own dispositions), so the worktree copy wins over the main copy. */
    fs::path ledger_path = gates.disposition_ledger;
    std::error_code ec;
    if (ledger_path.empty()) {
        ledger_path = wt_root / ".cyber" / "accounting" / "dispositions.json";
        if (!fs::exists(ledger_path, ec)) {
            ledger_path = main_root / ".cyber" / "accounting" / "dispositions.json";
        }
    }
    cyber::acct::DispositionLedger ledger;
    if (fs::exists(ledger_path, ec)) {
        std::string ledger_err;
        std::optional<cyber::acct::DispositionLedger> loaded =
            cyber::acct::load_disposition_ledger(ledger_path.string(), &ledger_err);
        if (!loaded) {
            v.ok = false;
            v.code = "NODATA:accounting-ledger:" + ledger_err;
            v.detail = ledger_path.string();
            return v;
        }
        ledger = std::move(*loaded);
    }

    const cyber::acct::DispositionAudit audit =
        cyber::acct::audit_removed_symbols(base, changed_report, ledger);
    if (!audit.undisposed.empty()) {
        v.ok = false;
        v.code = "RED:accounting-orphaned-symbol";
        v.detail = "removed-without-disposition=" + join_some(audit.undisposed, 3);
        return v;
    }

    /* Zero-orphan check scoped to changed files: a pre-existing orphan
     * elsewhere in the tree is not this merge's regression. */
    const std::set<std::string> changed_set(changed.begin(), changed.end());
    for (const cyber::acct::Entity& e : changed_report.unaccounted) {
        if (changed_set.count(e.file) == 0) continue;
        v.ok = false;
        v.code = "RED:accounting-orphaned-symbol";
        v.detail = "unaccounted-in-changed-file=" + cyber::acct::symbol_key(e) + "@" +
                   e.file + ":" + std::to_string(e.line);
        return v;
    }
    v.detail = "accounting:pass:removed=" + std::to_string(audit.removed.size());
    return v;
}

} // namespace

MergeQueueStats merge_queue_stats() {
    return MergeQueueStats{g_merged.load(std::memory_order_relaxed),
                           g_peak_in_flight.load(std::memory_order_relaxed)};
}

void reset_merge_queue_stats() {
    g_merged.store(0, std::memory_order_relaxed);
    g_peak_in_flight.store(0, std::memory_order_relaxed);
}

WorktreeSandboxManager::WorktreeSandboxManager(fs::path repo_root, fs::path wt_base)
    : repo_root_(std::move(repo_root)), wt_base_(std::move(wt_base)) {
    std::error_code ec;
    fs::create_directories(wt_base_, ec);
}

std::expected<WorktreeLease, std::string> WorktreeSandboxManager::checkout(
    std::string_view task_id) {
    if (task_id.empty()) {
        return std::unexpected("NODATA:empty-task-id");
    }
    WorktreeLease lease;
    lease.task_id = std::string(task_id);
    lease.branch_name = "cyber/wt/" + lease.task_id;
    lease.wt_path = wt_base_ / lease.task_id;
    lease.build_dir = lease.wt_path / "build_priv";

    std::lock_guard<std::mutex> lk(git_admin_mutex());

    std::error_code ec;
    if (fs::exists(lease.wt_path, ec)) {
        dispose_locked(lease, /*archive_diff_as_baseline=*/false);
    }
    (void)run_git(repo_root_, {"worktree", "prune"}, nullptr);
    /* A crashed run may have left the branch behind. Recreate it cleanly. */
    if (run_git(repo_root_, {"rev-parse", "--verify", "--quiet", lease.branch_name}, nullptr) ==
        0) {
        (void)run_git(repo_root_, {"branch", "-D", lease.branch_name}, nullptr);
    }

    std::string head;
    if (run_git(repo_root_, {"rev-parse", "HEAD"}, &head) != 0) {
        return std::unexpected("NODATA:rev-parse-failed:" + lease.task_id);
    }
    trim_eol(head);

    if (run_git(repo_root_, {"worktree", "add", "-b", lease.branch_name, lease.wt_path.string(),
                             "HEAD"},
                nullptr) != 0) {
        return std::unexpected("NODATA:worktree-checkout-failed:" + lease.task_id);
    }
    lease.base_head_sha = head;
    lease.created_ns = now_mono_ns();
    fs::create_directories(lease.build_dir, ec);
    return lease;
}

MergeOutcome WorktreeSandboxManager::merge_and_commit(const WorktreeLease& lease,
                                                      std::string_view commit_msg,
                                                      std::string_view receipt_sha256,
                                                      const MergeGateConfig& gates) {
    std::lock_guard<std::mutex> merge_lk(merge_queue_mutex()); // strict single writer
    std::lock_guard<std::mutex> git_lk(git_admin_mutex());

    const uint32_t in_flight = g_in_flight.fetch_add(1, std::memory_order_acq_rel) + 1;
    uint32_t peak = g_peak_in_flight.load(std::memory_order_relaxed);
    while (in_flight > peak &&
           !g_peak_in_flight.compare_exchange_weak(peak, in_flight, std::memory_order_relaxed)) {
    }
    const InFlightGuard in_flight_guard;

    MergeOutcome out;
    out.receipt_sha256 = std::string(receipt_sha256);

    if (run_git(lease.wt_path, {"add", "-A"}, nullptr) != 0) {
        out.nodata_reason = "NODATA:worktree-stage-failed";
        return out;
    }
    /* diff --cached --quiet: 0 = nothing staged, 1 = changes staged. */
    if (run_git(lease.wt_path, {"diff", "--cached", "--quiet"}, nullptr) == 0) {
        out.nodata_reason = "NODATA:worktree-empty-commit";
        return out;
    }

    std::string msg(commit_msg);
    msg += "\n\nCyber-Receipt-SHA256: ";
    msg += out.receipt_sha256;
    msg += "\n";
    if (run_git(lease.wt_path, {"commit", "-m", msg}, nullptr) != 0) {
        out.nodata_reason = "NODATA:worktree-commit-failed";
        return out;
    }

    std::string main_head;
    if (run_git(repo_root_, {"rev-parse", "HEAD"}, &main_head) != 0) {
        out.nodata_reason = "NODATA:rev-parse-failed";
        dispose_locked(lease, /*archive_diff_as_baseline=*/true);
        return out;
    }
    trim_eol(main_head);

    /* Rebase the shadow branch onto the *current* main HEAD (not the shadow
     * branch's own HEAD, which would be a no-op). */
    if (run_git(lease.wt_path, {"rebase", main_head}, nullptr) != 0) {
        (void)run_git(lease.wt_path, {"rebase", "--abort"}, nullptr);
        out.nodata_reason = "NODATA:merge-conflict";
        dispose_locked(lease, /*archive_diff_as_baseline=*/true);
        return out;
    }

    /* Plan 30 W2 E4: after the rebase and before the fast-forward, the
     * candidate must not regress the U20 entropy ratchet and must not orphan a
     * symbol. A refusal disposes the worktree and returns; the main HEAD has
     * not been touched, so it stays bit-clean. */
    std::vector<std::string> changed;
    if (!changed_paths(lease.wt_path, main_head, &changed)) {
        out.nodata_reason = "NODATA:diff-unavailable";
        out.refusal_code = out.nodata_reason;
        dispose_locked(lease, /*archive_diff_as_baseline=*/true);
        return out;
    }

    auto refuse = [&](const GateVerdict& gate) {
        out.nodata_reason = gate.code;
        out.refusal_code = gate.code;
        if (!out.gate_detail.empty()) out.gate_detail += "; ";
        out.gate_detail += gate.detail;
        dispose_locked(lease, /*archive_diff_as_baseline=*/true);
    };

    if (gates.entropy_ratchet) {
        const GateVerdict gate =
            entropy_gate(repo_root_, lease.wt_path, changed, gates,
                         &out.entropy_receipt_sha256);
        if (!gate.ok) {
            refuse(gate);
            return out;
        }
        out.gate_detail = gate.detail;
    }
    if (gates.accounting_audit) {
        const GateVerdict gate = accounting_gate(repo_root_, lease.wt_path, changed, gates);
        if (!gate.ok) {
            refuse(gate);
            return out;
        }
        if (!out.gate_detail.empty()) out.gate_detail += "; ";
        out.gate_detail += gate.detail;
    }

    if (run_git(repo_root_, {"merge", "--ff-only", lease.branch_name}, nullptr) != 0) {
        out.nodata_reason = "NODATA:ff-merge-failed";
        dispose_locked(lease, /*archive_diff_as_baseline=*/true);
        return out;
    }

    std::string new_head;
    if (run_git(repo_root_, {"rev-parse", "HEAD"}, &new_head) == 0) {
        trim_eol(new_head);
        out.new_head_sha = new_head;
    }
    out.merged = true;
    g_merged.fetch_add(1, std::memory_order_relaxed);
    return out;
}

void WorktreeSandboxManager::dispose(const WorktreeLease& lease, bool archive_diff_as_baseline) {
    std::lock_guard<std::mutex> lk(git_admin_mutex());
    dispose_locked(lease, archive_diff_as_baseline);
}

void WorktreeSandboxManager::dispose_locked(const WorktreeLease& lease,
                                            bool archive_diff_as_baseline) {
    if (archive_diff_as_baseline) {
        std::error_code ec;
        fs::create_directories(wt_base_, ec);
        const fs::path patch_out = wt_base_ / ("baseline_" + lease.task_id + ".patch");
        /* rc 1 just means "differences exist"; both are fine here. */
        (void)run_git(lease.wt_path, {"diff", "HEAD", "--output=" + patch_out.string()}, nullptr);
        /* After an aborted conflicted rebase HEAD already contains the
         * candidate's own commit, so `diff HEAD` is empty. Fall back to the
         * lease base so the loser's change is archived instead of a 0-byte
         * baseline. */
        std::error_code size_ec;
        const auto size = fs::file_size(patch_out, size_ec);
        if ((size_ec || size == 0) && !lease.base_head_sha.empty()) {
            (void)run_git(
                lease.wt_path,
                {"diff", lease.base_head_sha, "HEAD", "--output=" + patch_out.string()},
                nullptr);
        }
    }

    std::error_code exists_ec;
    if (fs::exists(lease.wt_path, exists_ec)) {
        if (run_git(repo_root_, {"worktree", "remove", "--force", lease.wt_path.string()},
                    nullptr) != 0) {
            /* Unregistered leftover directory: move it to the XDG trash. This
             * module never unlinks a worktree path. */
            const auto trashed = cyber::safefs::safe_remove(lease.wt_path);
            (void)trashed;
        }
    }
    if (run_git(repo_root_, {"rev-parse", "--verify", "--quiet", lease.branch_name}, nullptr) ==
        0) {
        (void)run_git(repo_root_, {"branch", "-D", lease.branch_name}, nullptr);
    }
    (void)run_git(repo_root_, {"worktree", "prune"}, nullptr);
}

void WorktreeSandboxManager::sweep_orphans(uint64_t max_age_ns) {
    std::lock_guard<std::mutex> lk(git_admin_mutex());
    (void)run_git(repo_root_, {"worktree", "prune"}, nullptr);

    const std::vector<fs::path> registered = registered_worktrees(repo_root_);
    for (const auto& wt : registered) {
        if (!cyber::safefs::path_within(wt_base_, wt) || same_path(wt, wt_base_)) {
            continue;
        }
        if (!older_than(wt, max_age_ns)) {
            continue;
        }
        std::string branch;
        if (run_git(wt, {"rev-parse", "--abbrev-ref", "HEAD"}, &branch) == 0) {
            trim_eol(branch);
        }
        (void)run_git(repo_root_, {"worktree", "remove", "--force", wt.string()}, nullptr);
        if (!branch.empty() && branch != "HEAD") {
            (void)run_git(repo_root_, {"branch", "-D", branch}, nullptr);
        }
    }
    (void)run_git(repo_root_, {"worktree", "prune"}, nullptr);

    /* Directories git no longer knows about: trash them, never unlink. */
    std::error_code ec;
    fs::directory_iterator it(wt_base_, ec);
    const fs::directory_iterator end;
    if (ec) {
        return;
    }
    std::vector<fs::path> strays;
    for (; it != end; it.increment(ec)) {
        if (ec) {
            break;
        }
        std::error_code sec;
        if (!it->is_directory(sec)) {
            continue;
        }
        if (!older_than(it->path(), max_age_ns)) {
            continue;
        }
        const bool known = std::any_of(registered.begin(), registered.end(),
                                       [&](const fs::path& p) { return same_path(p, it->path()); });
        if (!known) {
            strays.push_back(it->path());
        }
    }
    for (const auto& p : strays) {
        const auto trashed = cyber::safefs::safe_remove(p);
        (void)trashed;
    }
}

} // namespace cyber::sandbox
