#include "cyber/assurance.hpp"
#include "cyber/agent_history.hpp"
#include "cyber/child_env.hpp"
#include "cyber/auth_sign.hpp"
#include "cyber/hermetic_env.hpp"
#include "cyber/sovereign_attest.hpp"
#include "cyber/agent_db_ingest.hpp"
#include "cyber/capability.hpp"
#include "cyber/llama_bridge.hpp"
#include "cyber/plan13_diagnostics.hpp"
#include "cyber/cellular_sheaf.hpp"
#include "cyber/certify_v1.hpp"
#include "cyber/certify_v2.hpp"
#include "cyber/p31_surface_cmds.hpp"
#include "cyber/uscwm_store.hpp"
#include "cyber/contracts.hpp"
#include "cyber/plan_audit.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/rdf.hpp"
#include "cyber/sparql.hpp"
#include "cyber/control.hpp"
#include "cyber/conversation.hpp"
#include "cyber/code_reply_verifier.hpp"
#include "cyber/core.hpp"
#include "cyber/discovery.hpp"
#include "cyber/engineering_design.hpp"
#include "cyber/hardware.hpp"
#include "cyber/resources.hpp"
#include "cyber/doc_synthesis.hpp"
#include "cyber/fortress.hpp"
#include "cyber/frontier_planner.hpp"
#include "cyber/frontier_surface_cmds.hpp"
#include "cyber/frontier_tempering.hpp"
#include "cyber/harness_abi.h"
#include "cyber/homeostatic_governor.hpp"
#include "cyber/ideation_proposer.hpp"
#include "cyber/independent_verify.hpp"
#include "cyber/legacy_fold.hpp"
#include "cyber/license.hpp"
#include "cyber/live_kg.hpp"
#include "cyber/macro_graph.hpp"
#include "cyber/memory_query.hpp"
#include "cyber/auth_store.hpp"
#include "cyber/meta_orchestrator.hpp"
#include "cyber/model_lab.hpp"
#include "cyber/model_router.hpp"
#include "cyber/net_search.hpp"
#include "../net_search/web_live.hpp"
#include "cyber/provider_pool.hpp"
#include "cyber/provider_registry.hpp"
#include "cyber/provider_transport.hpp"
#include "cyber/fleet.hpp"

#include "cyber/pipeline.hpp"
#include "cyber/project_adapter.hpp"
#include "cyber/research_phase.hpp"
#include "cyber/safe_fs.hpp"
#include "cyber/science.hpp"
#include "cyber/shell_spawn.hpp"
#include "cyber/storage.hpp"
#include "cyber/frontier_wal.hpp"
#include "cyber/substrate12d.hpp"
#include "cyber/target_oracle.hpp"
#include "cyber/tesseract.hpp"
#include "cyber/transfer_ledger.hpp"
#include "cyber/upgrade.hpp"
#include "cyber/dr_drill.hpp"
#include "cyber/side_chat.hpp"
#include "cyber/workflow_engine.hpp"
#include "cyber/self_model.hpp"
#include "cyber/workspace_index.hpp"

/* gc/dedupe entry points live in src/adapter/workspace_index.cpp; they are not
 * part of the public header surface. */
namespace cyber::workspace {
int run_workspace_gc(const std::string& db_path, bool apply, bool vacuum);
int run_workspace_dedupe(const std::string& db_path, bool apply);
} // namespace cyber::workspace

/* Lattice journal recovery lives in src/kg/tesseract_root.cpp; its entry
 * points are not part of include/cyber/tesseract.hpp, so consumers declare the
 * same signatures in the same namespace (same contract as
 * src/kg/live_lattice.cpp:60-133). Keep these field-for-field identical to the
 * definitions at src/kg/tesseract_root.cpp:1733-1815. */
namespace cyber::tesseract {
enum class JournalStatus : uint8_t {
    Ok = 0,
    RecoveredTornTail,
    CorruptMiddle,
    Divergence,
    NoData
};
struct JournalRecoveryOptions {
    bool        quarantine = true;
    bool        apply_valid_prefix = true;
    bool        persist_recovery_snapshot = true;
    std::string quarantine_path;
};
struct JournalRecoveryResult {
    JournalStatus status = JournalStatus::Ok;
    std::string   detail;
    uint64_t      total_records = 0;
    uint64_t      valid_records = 0;
    uint64_t      valid_prefix_bytes = 0;
    uint64_t      first_divergent_epoch = 0;
    std::string   expected_sha;
    std::string   actual_sha;
    std::string   quarantine_path;
    uint64_t      recovered_generation_id = 0;
    uint64_t      journal_bytes = 0;
    double        detect_ms = 0.0;
    bool          quarantined = false;
    bool          recovered = false;
    bool          refused = false;

    bool red() const noexcept {
        return status == JournalStatus::CorruptMiddle ||
               status == JournalStatus::Divergence;
    }
    bool ok() const noexcept {
        return !refused && (status == JournalStatus::Ok ||
                            status == JournalStatus::RecoveredTornTail ||
                            status == JournalStatus::NoData);
    }
};
const char* journal_status_name(JournalStatus status) noexcept;
JournalRecoveryResult journal_recover(const std::string& journal_path,
                                      TesseractUniverseRoot& root,
                                      const JournalRecoveryOptions& options);
std::string journal_recovery_report(const JournalRecoveryResult& r);
} // namespace cyber::tesseract

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cxxabi.h>
#include <cmath>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include <unistd.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/mman.h>

#include <openssl/ssl.h>
#include <openssl/x509.h>

extern char** environ;

/* Ctrl-C during an opt-in chat stream: the handler only raises a flag, and the
 * stream callback returns false on it so the turn is typed as aborted instead
 * of being kept as a partial answer. */
static volatile sig_atomic_t g_chat_stream_interrupted = 0;
static void chat_stream_interrupt(int) { g_chat_stream_interrupted = 1; }

/* The ledger-aware transfer hook lives in src/net_search/foundry_satellite.cpp;
 * it is not part of the public net_search.hpp surface yet. */
namespace cyber::net_search {
SatelliteTransferVerdict check_satellite_transfer_with_ledger(
    const SatelliteTransferRequest& req,
    const cyber::kg::TransferLedger& ledger,
    std::string_view transfer_id,
    std::string_view source_license);
}

namespace {

namespace fs = std::filesystem;

void print_usage() {
    std::cout << "cyber 2.0.0 — Pure C++23 AVX2 Cybernetic Harness CLI\n"
              << "Usage: cyber <command> [options]\n"
              << "       cyber --help\n"
              << "Every command accepts --help/-h: it prints this usage and exits 0\n"
              << "without running the command.\n"
              << "Commands:\n"
              << "  cyber init <repo_path>\n"
              << "  cyber liveness <repo_path>\n"
              << "  cyber watch <repo_path>\n"
              << "  cyber tesseract [repo_dir]\n"
              << "  cyber hpc-audit [repo_dir] [optional_binary]\n"
              << "  cyber gan-minimax [repo_dir] [rounds]\n"
              << "  cyber doctor --honeypots [--oracles <dir>] [--json]\n"
              << "  cyber gan [--deep]\n"
              << "  cyber gsn\n"
              << "  cyber ratchets\n"
              << "  cyber hardware [caps|gpu|profile|resources] [--json] [--shell]\n"
              << "  cyber self-check [--json] [--tier-a]\n"
              << "  cyber tier-a-probe [--json] [--gguf <path>]\n"
              << "  cyber plan13-diagnostics [--json]\n"
              << "  cyber self-model [--json] [--repo <root>] [--control-db <db>]\n"
              << "                    [--goals-db <db>] [--index-db <db>]\n"
              << "  cyber research-phase [--repo <root>] [--workspace-db <db>] [--memory-db <db>]\n"
              << "                       [--ledger-db <db>] [--project-memory-dir <dir>]\n"
              << "                       [--extra-db <path>]... [--max-sources <n>] [--json]\n"
              << "                       [--proposer subq|stub|off]\n"
              << "  cyber research run --campaign <id> [--focus <text>] [--repo <root>]\n"
              << "                       [--create] [--mem-db <db>] [--ledger-db <db>]\n"
              << "                       [--workspace-db <db>] [--json]\n"
              << "  cyber search <query> [--json] [--max <n>] [--corpus <dir>] [--host <h>]...\n"
              << "  cyber search --registry [--json]\n"
              << "  cyber search --seal <plugin_id> [--requested-mask <n>] [--granted-mask <n>]\n"
              << "               [--license <id>] [--provenance <sha>] [--json]\n"
              << "  cyber replay --from <N> --to <M>\n"
              << "  cyber status\n"
              << "  cyber chat <intent> [arg] [--control-db|--db <db>] [--goals-db <db>]\n"
              << "                    [--memory-db <db>] [--conductor] [--deep] [--show-grounding]\n"
              << "                    [--forage|--no-forage] [--side-chat [--side-chat-db <db>]]\n"
              << "  cyber chat --guard-probe [--guard-query <text>] [--guard-leaf-reply <text>]...\n"
              << "                    [--guard-tool <id>[:<cost>]]... [--guard-tool-allowlist <id,id>]\n"
              << "                    [--guard-max-tools <n>] [--guard-dispatch-tool <id>]...\n"
              << "                    [--guard-tool-args <text>] [--guard-delta-threshold <n>]\n"
              << "                    [--guard-no-delta-breaker] [--guard-max-repair-rounds <n>]\n"
              << "                    [--guard-verifier-independence] [--guard-producer <family[:plane]>]\n"
              << "                    [--guard-verifier <family[:plane]>] [--guard-verifier-role-flip]\n"
              << "                    [--guard-role-relabel] [--guard-prefix-initial <text>]\n"
              << "                    [--guard-prefix-bump-reason <text>]\n"
              << "  cyber lmstudio ... (retired: NODATA:lmstudio-archived; local inference is cyber_llama)\n"
              << "  cyber provider stats [--json] [--config <providers.toml>]\n"
              << "  cyber provider capabilities [--provider <name>] [--model <id>] [--probe]\n"
              << "                              [--force] [--json] [--db <path>]\n"
              << "  cyber design plan [--goal-id <id>] [--title <text>] [--statement <text>]\n"
              << "                    [--target <file-or-dir>] [--symbol <sym>] [--plane <L0..L10>]\n"
              << "                    [--owning-plan <ref>] [--compile-cmd <cmd>] [--test-cmd <cmd>]\n"
              << "                    [--bench-cmd <cmd>] [--repo <dir>] [--json]\n"
              << "  cyber design plan --goals <tsv> [--repo <dir>] [--json]\n"
              << "  cyber setup lmstudio ... (retired: NODATA:lmstudio-archived)\n"
              << "  cyber transfer-check --reference <dir> --target <dir> --ledger <db> [--authorize <transfer_id>]\n"
              << "  cyber upgrade status|replay|stage|commit|rollback [--dir <dir>] ...\n"
              << "  cyber upgrade dr-drill --db <path> --backup-dir <dir> [--chunk-store <dir>]\n"
              << "              [--restore-dir <dir>] [--receipt <path>] [--no-restore] [--json]\n"
              << "  cyber upgrade dr-restore --backup-dir <dir> [--restore-dir <dir>] [--json]\n"
              << "  cyber upgrade migration-drill --db <path> [--target <n>] [--scratch-dir <dir>]\n"
              << "              [--receipt <path>] [--json]\n"
              << "  cyber export-product --src <dir> --out <dir> [--strip <rel>] [--forbid <tok>]\n"
              << "  cyber discover sequence <a,b,c,...> [--holdout N] [--db <path>] [--ledger <path>]\n"
              << "  cyber discover demo [--db <path>] [--ledger <path>]\n"
              << "  cyber discover --generative [--rounds N] [--seed S] [--json]\n"
              << "  cyber workspace index --root <dir> --db <path> [--max-files N] [--max-bytes N] [--max-seconds N]\n"
              << "  cyber workspace stats --db <path>\n"
              << "  cyber workspace query --db <path> (--name <name>|--who-includes <name>|--namespace <ns>)\n"
              << "  cyber workspace check --db <path> [--check]\n"
              << "  cyber workspace fold --db <path> [--max-repos N] [--max-concepts N] [--no-rights] [--md]\n"
              << "  cyber workspace gc --db <path> [--apply] [--vacuum]\n"
              << "  cyber workspace dedupe --db <path> [--apply]\n"
              << "  cyber lattice repair [--repo <root>] [--journal <path>] [--dry-run|--apply] [--json]\n"
              << "    (dry-run is the default: it reports, never quarantines; --apply archives a\n"
              << "     RED journal intact and checkpoints the recovered generation)\n"
              << "  cyber history ingest --store <db> [--user-root <dir>[:<user_id>]]... [--store-text]\n"
              << "  cyber history query --store <db> [--project <p>] [--kind <k>] [--limit N]\n"
              << "  cyber history stats --store <db>\n"
              << "  cyber memory ingest [--db <store>]... [--out <db>] [--fold <dir>] [--include-tool] [--include-reasoning]\n"
              << "  cyber memory stats [--store <db>] [--json]\n"
              << "  cyber memory query [<q>] [--store <db>] [--json] [--project <p>] [--kind <k>] [--role <r>] [--limit N]\n"
              << "  cyber memory traceability [--db <store>] [--cluster <prompt_id>] [--json]\n"
              << "  cyber meta replay|status --ledger <path>\n"
              << "  cyber goals import --tsv <file> [--db <path>]\n"
              << "  cyber goals list [--db <path>] [--state active|retired|parked]\n"
              << "  cyber goals reset [--db <path>] [--tsv <file>]\n"
              << "  cyber certify-v1 [--root <dir>] [--json] [--receipt <path>] [--self-test]\n"
              << "  cyber certify-v2 [--receipt <path>] [--no-fresh-head] [--json]\n"
              << "  cyber contracts verify [--json] [--registry <json>] [--exec] [--timeout-ms N]\n"
              << "                          [--require-fresh-sha] [--probe <shell>]\n"
              << "                          [--build-dir <dir>]\n"
              << "  cyber plan-audit [--repo <dir>] [--plans <30,31|all>] [--filter <all|remaining|partial|failed|done|nodata>]\n"
              << "                   [--kind <all|lane|req|cutwire|gate>] [--exec] [--timeout-ms <N>]\n"
              << "                   [--no-entropy] [--no-antislop] [--no-fresh-head] [--json] [--md]\n"
              << "                   [--out <path>] [--compare <prev.json>] [--verify-receipt <receipt.json>]\n"
              << "                   [--max-items <N>]\n"
              << "  cyber rdf export --repo <dir> [--out <path>] [--format nt|jsonld] [--json]\n"
              << "  cyber rdf query --repo <dir> --query <sparql>|--query-file <path> [--json]\n"
              << "  cyber synth-doc --manifest <toml> --out <dir> [--vault <db>] [--json]\n"
              << "  cyber iso [probe|profile|benchmark] [--json]\n"
              << "  cyber uscwm [stats|query|blast|clones|coupling|drift] [--store <path>] [--json]\n"
              << "  cyber frontier [status|run] [--json]\n"
              << "  cyber fleet [list|status] [--json]\n"
              << "  cyber attest [mint --out <bundle.json> | verify --bundle <path> | audit]\n"
              << "               [--repo <root>] [--version-tag <tag>] [--json]\n"
              << "  cyber pack [list|verify|attach] [--catalog <path>] [--pack <id>] [--repo <dir>] [--json]\n"
              << "  cyber sheaf check --repo <dir> [--json]\n"
              << "  cyber sheaf gate [--repo <dir>] [--db <path>] [--json]\n"
              << "  cyber governor status|release-fallback [--db <path>] [--json]\n"
              << "                   [--reason <text>] [--path <file>]\n"
              << "  cyber mathlab canary|run|retire-list [--algo <id>] [--db <path>] [--json]\n"
              << "  cyber reason <deduce|abduct|discover|sheaf-decompose|syntergic|disparate-bridge>\n"
              << "               [--input <path>|--query <text>] [--json]\n";
}

fs::path self_exe_dir() {
    std::error_code ec;
    const fs::path self = fs::read_symlink("/proc/self/exe", ec);
    if (ec) return fs::current_path(ec);
    return self.parent_path();
}

std::string run_capture(const std::string& cmd) {
    /* posix_spawn + ChildEnv, not popen: no parent SKIP_* reaches the child. */
    return cyber::childenv::run_shell(cmd, /*capture_stdout=*/true).output;
}

/* ------------------------------------------------------------- filesystem --- */

bool read_file_text(const fs::path& path, std::string& out) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) return false;
    std::ostringstream oss;
    oss << ifs.rdbuf();
    out = oss.str();
    return true;
}

bool write_file_text(const fs::path& path, const std::string& text) {
    std::error_code ec;
    if (path.has_parent_path()) fs::create_directories(path.parent_path(), ec);
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs) return false;
    ofs << text;
    return ofs.good();
}

/* Minimal RFC 8259 string quoting for the CLI's --json reports. */
std::string json_quote(std::string_view text) {
    std::string out;
    out.reserve(text.size() + 2);
    out.push_back('"');
    for (const unsigned char c : text) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    out.push_back('"');
    return out;
}

/* ------------------------------------------- read-only memory recall --- */

/* A private copy of a SQLite database (and its -wal prefix).
 *
 * A read of a live WAL database writes reader marks into the -shm wal-index,
 * so even a `mode=ro` connection changes the sidecar's mtime. The original is
 * therefore never opened: it is copied into a throwaway directory and the copy
 * is read read-only. A copy is accepted only when the source did not move
 * while it was being read (size + mtime stable), so a torn copy is retried and
 * then refused, never silently read. The destructor removes the copy. */
class ReadOnlyDbSnapshot {
public:
    explicit ReadOnlyDbSnapshot(const std::string& source) : source_(source) {
        std::error_code ec;
        if (source_.empty() || !fs::exists(source_, ec) || ec) return;
        const std::string wal = source_ + "-wal";

        for (int attempt = 0; attempt < 3 && !ready_; ++attempt) {
            cleanup();
            fs::path base = fs::temp_directory_path(ec);
            if (ec) return;
            const fs::path preferred = "/tmp/opencode";
            if (fs::is_directory(preferred, ec) && !ec) base = preferred;

            std::string tmpl = (base / "cyber-cli-ro-XXXXXX").string();
            std::vector<char> buf(tmpl.begin(), tmpl.end());
            buf.push_back('\0');
            if (::mkdtemp(buf.data()) == nullptr) return;
            dir_  = buf.data();
            copy_ = dir_ + "/memory.db";

            const auto db_size_before = fs::file_size(source_, ec);
            const auto db_time_before = fs::last_write_time(source_, ec).time_since_epoch().count();
            fs::copy_file(source_, copy_, fs::copy_options::overwrite_existing, ec);
            if (ec) continue;

            bool has_wal = fs::exists(wal, ec) && !ec;
            std::uintmax_t wal_size_before = 0;
            std::int64_t   wal_time_before = 0;
            if (has_wal) {
                wal_size_before = fs::file_size(wal, ec);
                wal_time_before = fs::last_write_time(wal, ec).time_since_epoch().count();
                fs::copy_file(wal, copy_ + "-wal", fs::copy_options::overwrite_existing, ec);
                if (ec) continue;
            }

            const auto db_size_after = fs::file_size(source_, ec);
            const auto db_time_after = fs::last_write_time(source_, ec).time_since_epoch().count();
            const bool wal_still = fs::exists(wal, ec) && !ec;
            const auto wal_size_after = wal_still ? fs::file_size(wal, ec) : 0;
            const auto wal_time_after =
                wal_still ? fs::last_write_time(wal, ec).time_since_epoch().count() : 0;
            if (db_size_before != db_size_after || db_time_before != db_time_after ||
                has_wal != wal_still || wal_size_before != wal_size_after ||
                wal_time_before != wal_time_after) {
                continue; /* the source moved while copying; retry */
            }
            ready_ = true;
        }
        if (!ready_) cleanup();
    }
    ~ReadOnlyDbSnapshot() { cleanup(); }

    ReadOnlyDbSnapshot(const ReadOnlyDbSnapshot&)            = delete;
    ReadOnlyDbSnapshot& operator=(const ReadOnlyDbSnapshot&) = delete;

    bool ready() const noexcept { return ready_; }
    const std::string& path() const noexcept { return copy_; }

private:
    void cleanup() {
        if (!dir_.empty()) {
            std::error_code ec;
            fs::remove_all(dir_, ec);
            dir_.clear();
        }
        ready_ = false;
    }

    std::string source_;
    std::string dir_;
    std::string copy_;
    bool        ready_ = false;
};

std::vector<std::string> memory_query_tokens(std::string_view query) {
    static constexpr std::string_view kStop[] = {
        "the", "and", "for", "with", "that", "this", "what", "where", "when", "why",
        "how", "does", "did", "from", "into", "about", "can", "you", "are", "was",
        "were", "has", "have", "not", "its", "all", "any"};
    std::vector<std::string> out;
    std::string cur;
    auto flush = [&] {
        if (cur.size() >= 3) {
            bool stop = false;
            for (const std::string_view word : kStop) {
                if (cur == word) { stop = true; break; }
            }
            if (!stop) out.push_back(cur);
        }
        cur.clear();
    };
    for (const char raw : query) {
        const unsigned char c = static_cast<unsigned char>(raw);
        if (std::isalnum(c) != 0 || raw == '_') {
            cur.push_back(static_cast<char>(std::tolower(c)));
        } else {
            flush();
        }
    }
    flush();
    return out;
}

std::string like_escape_token(std::string_view token) {
    std::string out;
    out.reserve(token.size() + 2);
    for (const char c : token) {
        if (c == '%' || c == '_' || c == '\\') out.push_back('\\');
        out.push_back(c);
    }
    return out;
}

/* Read-only memory recall over a project-memory store.
 *
 * Two real on-disk shapes are accepted, detected from sqlite_master:
 *   - UniversalMemory (`solved_units`): returns the unit id. Superseded and
 *     quarantined units are never returned (state 2/3).
 *   - the ingested agent-memory ledger (`records`): returns the record's
 *     sha256, its stable unit id.
 * The store is opened through a private snapshot (never the original) with
 * `mode=ro` + `query_only`, so a query cannot create, write or checkpoint it.
 * A missing store, a missing table or a drifted schema yields no ids - the
 * caller keeps the absence typed - never a fabricated unit. */
std::vector<std::string> recall_memory_units_ro(const std::string& db_path,
                                                std::string_view query,
                                                std::size_t k = 5) {
    std::vector<std::string> ids;
    if (db_path.empty() || k == 0) return ids;
    ReadOnlyDbSnapshot snapshot(db_path);
    if (!snapshot.ready()) return ids;

    const std::vector<std::string> tokens = memory_query_tokens(query);
    try {
        cyber::storage::ReadOnlyConnection db(snapshot.path());
        const auto table_exists = [&db](const char* name) {
            std::string found;
            const std::string sql = "SELECT name FROM sqlite_master WHERE type='table' AND name='" +
                                    std::string(name) + "'";
            return db.query_string(sql, found, nullptr) == SQLITE_OK && !found.empty();
        };

        std::string sql;
        std::vector<std::string> text_columns;
        bool from_records = false;
        if (table_exists("solved_units")) {
            sql = "SELECT id, problem, approach, tags FROM solved_units WHERE state IN (0,1)";
            text_columns = {"problem", "approach", "tags"};
        } else if (table_exists("records")) {
            sql = "SELECT sha256, text FROM records WHERE 1=1";
            text_columns = {"text"};
            from_records = true;
        } else {
            return ids;
        }
        if (!tokens.empty()) {
            sql += " AND (";
            for (std::size_t i = 0; i < tokens.size(); ++i) {
                if (i != 0) sql += " OR ";
                sql += "(";
                for (std::size_t c = 0; c < text_columns.size(); ++c) {
                    if (c != 0) sql += " OR ";
                    sql += text_columns[c] + " LIKE '%" + like_escape_token(tokens[i]) +
                           "%' ESCAPE '\\'";
                }
                sql += ")";
            }
            sql += ")";
        }
        sql += from_records ? " ORDER BY ts_ms DESC, rowid DESC LIMIT 200"
                            : " ORDER BY CASE state WHEN 1 THEN 0 ELSE 1 END, created_ns DESC,"
                              " id ASC LIMIT 200";

        std::vector<std::vector<std::string>> rows;
        if (db.query_rows(sql, rows, nullptr) != SQLITE_OK) return ids;

        struct Scored {
            int         score = 0;
            std::string id;
        };
        std::vector<Scored> ranked;
        for (const auto& row : rows) {
            if (row.empty() || row[0].empty()) continue;
            std::string haystack;
            for (std::size_t c = 1; c < row.size(); ++c) {
                haystack += row[c];
                haystack.push_back('\n');
            }
            for (char& ch : haystack) {
                ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
            }
            int score = 0;
            for (const std::string& token : tokens) {
                if (haystack.find(token) != std::string::npos) ++score;
            }
            if (!tokens.empty() && score == 0) continue;
            ranked.push_back(Scored{score, row[0]});
        }
        std::sort(ranked.begin(), ranked.end(), [](const Scored& a, const Scored& b) {
            if (a.score != b.score) return a.score > b.score;
            return a.id < b.id;
        });
        for (const Scored& hit : ranked) {
            if (ids.size() >= k) break;
            bool duplicate = false;
            for (const std::string& existing : ids) {
                if (existing == hit.id) { duplicate = true; break; }
            }
            if (!duplicate) ids.push_back(hit.id);
        }
    } catch (const std::exception&) {
        ids.clear();
    }
    return ids;
}

/* ------------------------------------------- memory traceability --- */
/* REQ-30-49: a prompt cluster is every stored record that carries the same
 * metadata `prompt_id`; the receipts that reference it are the distinct
 * `receipt_id` values on those members.  The status is derived from what is
 * actually on disk, never assumed:
 *   DONE      every prompt member has exactly one receipt and none is
 *             explicitly unverified / contradicted
 *   PARTIAL   some prompt members have a receipt, some do not (or one is
 *             explicitly unverified)
 *   NOT_DONE  no member has a receipt
 *   REFUTED   one prompt maps to >1 distinct receipt, or a member's receipt
 *             status says refuted / contradicted
 *   NODATA    the requested cluster does not exist, or the store / schema
 *             cannot answer (typed reason, never DONE)
 * A ledger written by trace_ingest (prompt_receipt) is read when there is no
 * records table, so the same command can inspect either shape. */

struct TraceMember {
    std::string record;
    std::string receipt_id;
    std::string receipt_status;  /* as rendered: may carry an appended marker */
    std::string signed_status;   /* the status a signer committed to, unmodified */
    std::string receipt_hmac;
    std::string receipt_key_id;
    std::string receipt_hw_fingerprint;
    std::string receipt_payload;
    uint64_t    receipt_lamport_seq = 0;
    /* True only when the store actually carried a Lamport sequence.  An
     * absent value is typed absence (SQL NULL, missing metadata key), never a
     * real 0: `receipt_lamport_seq` is meaningless unless this is set. */
    bool        has_lamport_seq = false;
    /* Chain material.  `receipt_sha256` is the stored envelope digest
     * (metrology::receipt_sha256: SHA-256 over the canonical envelope, NOT
     * sha256(payload)); `receipt_chain_parent` is the prior accepted receipt's
     * stored digest ("" is genesis).  Both are optional: a receipt that does
     * not carry them is chain-absent, never assumed chained. */
    std::string receipt_sha256;
    std::string receipt_chain_parent;
    std::string receipt_producer;
    /* Filled by replay_trace_chains():
     *   "ok" | "RED:chain-*" | "NODATA:chain-*" */
    std::string chain_status;
    std::string chain_detail;
    std::string role;
    std::string kind;
    std::string session;
    std::string source;
    int64_t     ts_ms = 0;
};

struct TraceCluster {
    std::string              id;
    std::vector<TraceMember> members;
    std::set<std::string>     receipts;
    std::vector<std::string> evidence;
    std::string              status;
    /* Cryptographic evidence, kept separate from the structural status:
     *   VERIFIED | REFUTED | UNVERIFIED | NODATA:receipt-verification-*  */
    std::string              verified;
    /* Independent chain replay: "ok" | "RED:chain-broken" |
     * "NODATA:chain-absent" | "NODATA:chain-incomplete" */
    std::string              chain;
    std::string              nodata;
};

struct TraceReport {
    std::string                         db;
    std::string                         mode; /* records | ledger */
    std::map<std::string, TraceCluster>  clusters;
    std::vector<std::string>            nodata;
    bool                                readable = false;
};

std::string trace_lower(std::string_view in) {
    std::string out(in);
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

bool trace_contains(std::string_view hay, std::string_view needle) {
    return hay.find(needle) != std::string_view::npos;
}

std::string trace_meta_string(const cyber::json::Value& root, std::string_view key) {
    std::string out;
    (void)cyber::json::read_string(root, key, &out);
    return out;
}

/* First non-empty string among `keys`, so a producer may use any of the
 * documented aliases without the reader guessing. */
std::string trace_meta_first(const cyber::json::Value& root,
                             const std::vector<std::string_view>& keys) {
    for (const std::string_view key : keys) {
        std::string value = trace_meta_string(root, key);
        if (!value.empty()) return value;
    }
    return {};
}

/* Read an optional unsigned integer.  Returns false when the key is absent
 * (missing, JSON null, or an empty string) so the caller can keep "absent"
 * distinct from a real 0; only true means `*out` holds a stored value. */
bool trace_meta_u64(const cyber::json::Value& root, std::string_view key, uint64_t* out) {
    double number = 0.0;
    if (cyber::json::read_number(root, key, &number) && number >= 0.0) {
        *out = static_cast<uint64_t>(number);
        return true;
    }
    const std::string text = trace_meta_string(root, key);
    if (text.empty()) return false;
    *out = std::strtoull(text.c_str(), nullptr, 10);
    return true;
}

/* The judge of a trace receipt is the read-only traceability surface itself.
 * It is never the producer, so a receipt cannot grade itself. */
constexpr const char* kTraceJudgeIdentity    = "cyber.memory.traceability";
constexpr const char* kTraceDefaultProducer  = "trace-ingest";

/* Build the independent-verifier envelope for one member.  The payload is the
 * same bytes the HMAC authenticates (stored payload, or the canonical trace
 * payload when the store did not persist it), so the digest and the MAC bind
 * the same receipt. */
cyber::metrology::ReceiptEnvelope trace_envelope(const std::string& prompt,
                                                const TraceMember& m) {
    cyber::metrology::ReceiptEnvelope env;
    env.id       = m.receipt_id;
    env.producer = m.receipt_producer.empty() ? std::string(kTraceDefaultProducer)
                                             : m.receipt_producer;
    env.payload  = m.receipt_payload.empty()
                       ? cyber::ingest::canonical_trace_receipt_payload(
                             prompt, m.receipt_id,
                             m.signed_status.empty() ? m.receipt_status : m.signed_status)
                       : m.receipt_payload;
    env.chain_parent = m.receipt_chain_parent;
    env.sha256       = m.receipt_sha256;
    env.lamport_seq     = m.receipt_lamport_seq;
    env.has_lamport_seq = m.has_lamport_seq;
    return env;
}

/* Replay every chain-bearing receipt in ledger order (Lamport sequence, then
 * store order) through metrology::replay_chain - the same independent verifier
 * the upgrade and WAL paths use, never a second hash implementation.  A
 * receipt with no chain material is marked chain-absent and left alone; one
 * that declares a parent but no stored digest is chain-incomplete. */
void replay_trace_chains(TraceReport& report) {
    struct Ref {
        TraceMember* member;
        std::string  prompt;
        uint64_t     lamport;
        bool         has_lamport;
        std::size_t  order;
    };
    std::vector<Ref> refs;
    std::size_t      order = 0;
    for (auto& [id, cluster] : report.clusters) {
        for (TraceMember& m : cluster.members) {
            const std::size_t seq = order++;
            if (!m.receipt_id.empty()) {
                const bool has_parent = !m.receipt_chain_parent.empty();
                const bool has_sha    = !m.receipt_sha256.empty();
                if (!has_parent && !has_sha) {
                    m.chain_status = "NODATA:chain-absent";
                } else if (!has_sha) {
                    m.chain_status = "NODATA:chain-incomplete:digest-absent";
                } else {
                    refs.push_back({&m, id, m.receipt_lamport_seq, m.has_lamport_seq, seq});
                }
            }
        }
    }
    if (refs.empty()) return;

    std::stable_sort(refs.begin(), refs.end(), [](const Ref& a, const Ref& b) {
        /* A sequence-bearing receipt orders by Lamport.  An absent sequence is
         * typed absence, never 0, so it sorts LAST: putting it first would
         * silently claim it happened before genesis. */
        if (a.has_lamport != b.has_lamport) return a.has_lamport;
        if (a.has_lamport && a.lamport != b.lamport) return a.lamport < b.lamport;
        return a.order < b.order;
    });

    std::vector<cyber::metrology::ReceiptEnvelope> envelopes;
    envelopes.reserve(refs.size());
    for (const Ref& r : refs) envelopes.push_back(trace_envelope(r.prompt, *r.member));

    cyber::metrology::VerifyOptions options;
    options.judge_identity = kTraceJudgeIdentity;
    options.require_chain  = true;
    const std::vector<cyber::metrology::VerifyReport> reports =
        cyber::metrology::replay_chain(envelopes, options);

    for (std::size_t i = 0; i < refs.size(); ++i) {
        TraceMember& m = *refs[i].member;
        if (i >= reports.size()) {
            /* replay_chain stops at the first failure: nothing after it was
             * judged, so it is typed absence, never a pass. */
            m.chain_status = "NODATA:chain-unreached";
            continue;
        }
        const cyber::metrology::VerifyReport& rep = reports[i];
        switch (rep.outcome) {
        case cyber::metrology::VerifyOutcome::Valid:
            m.chain_status = "ok";
            break;
        case cyber::metrology::VerifyOutcome::Tampered:
            m.chain_status = "RED:chain-digest-mismatch";
            m.chain_detail = rep.detail;
            break;
        case cyber::metrology::VerifyOutcome::ChainBroken:
            m.chain_status = "RED:chain-broken";
            m.chain_detail = rep.detail;
            break;
        case cyber::metrology::VerifyOutcome::Missing:
            m.chain_status = "NODATA:chain-incomplete:digest-absent";
            break;
        case cyber::metrology::VerifyOutcome::NoData:
        default:
            m.chain_status = "NODATA:chain-unavailable";
            m.chain_detail = rep.detail;
            break;
        }
    }
}

/* Verify every signature a cluster's members carry.  This never promotes a
 * structural status on its own: a valid HMAC records VERIFIED evidence, a bad
 * one forces REFUTED, and an absent key is typed NODATA rather than a pass.
 * Chain evidence is layered on top: a valid HMAC is never enough to VERIFY a
 * receipt whose chain replay failed, and an unreadable chain downgrades an
 * envelope VERIFIED to typed NODATA rather than passing it through. */
void verify_trace_cluster(TraceCluster& cluster) {
    bool any_signature = false;
    bool any_verified  = false;
    bool any_tampered  = false;
    bool any_unsigned  = false;
    bool key_unavailable = false;
    std::string verify_nodata;

    for (const TraceMember& m : cluster.members) {
        if (m.receipt_id.empty()) continue;
        if (m.receipt_hmac.empty()) {
            any_unsigned = true;
            continue;
        }
        any_signature = true;
        cyber::auth::SignedEnvelope env;
        env.key_id = m.receipt_key_id.empty()
                         ? std::string(cyber::auth::kDefaultKeyId)
                         : m.receipt_key_id;
        env.hw_fingerprint =
            m.receipt_hw_fingerprint.empty() ? cyber::auth::hardware_fingerprint()
                                            : m.receipt_hw_fingerprint;
        env.lamport_seq = m.receipt_lamport_seq;
        env.canonical_payload =
            m.receipt_payload.empty()
                ? cyber::ingest::canonical_trace_receipt_payload(
                      cluster.id, m.receipt_id,
                      m.signed_status.empty() ? m.receipt_status : m.signed_status)
                : m.receipt_payload;
        env.hmac_sha256_hex = m.receipt_hmac;

        std::string detail;
        const cyber::auth::VerifyOutcome outcome =
            cyber::auth::verify_envelope(env, &detail);
        switch (outcome) {
        case cyber::auth::VerifyOutcome::Verified:
            any_verified = true;
            break;
        case cyber::auth::VerifyOutcome::Tampered:
            any_tampered = true;
            verify_nodata = detail.empty() ? "RED:hmac-mismatch-tampered" : detail;
            break;
        case cyber::auth::VerifyOutcome::MalformedEnvelope:
            any_tampered = true;
            verify_nodata = "NODATA:receipt-signature-malformed";
            break;
        case cyber::auth::VerifyOutcome::KeyUnavailable:
            key_unavailable = true;
            if (verify_nodata.empty()) {
                verify_nodata = "NODATA:receipt-verification-unavailable";
            }
            break;
        }
    }

    if (any_tampered) {
        cluster.verified = "REFUTED";
        cluster.status   = "REFUTED";
        cluster.evidence.push_back("receipt-signature-tampered");
        cluster.nodata = verify_nodata.empty() ? "RED:hmac-mismatch-tampered" : verify_nodata;
    } else if (key_unavailable) {
        cluster.verified = "NODATA:receipt-verification-unavailable";
        cluster.evidence.push_back("receipt-key-unavailable");
        if (cluster.nodata.empty()) cluster.nodata = "NODATA:operator-key-absent";
    } else if (any_signature && !any_unsigned && cluster.status != "REFUTED") {
        cluster.verified = "VERIFIED";
        cluster.evidence.push_back("receipt-verified:hmac-sha256");
    } else {
        cluster.verified = "UNVERIFIED";
        if (any_unsigned) cluster.evidence.push_back("receipt-unsigned");
    }
    if (any_signature && !any_verified && !any_tampered && !key_unavailable) {
        /* Defensive: a signature that produced no outcome is never VERIFIED. */
        cluster.verified = "UNVERIFIED";
    }

    /* ---- chain evidence (independent replay, filled by replay_trace_chains) */
    bool        chain_declared = false; /* any member carried chain material */
    bool        chain_ok       = false;
    bool        chain_broken   = false;
    bool        chain_nodata   = false;
    std::string chain_detail;
    std::string chain_red; /* the typed RED subtype of the first failing member */
    for (const TraceMember& m : cluster.members) {
        if (m.chain_status.empty()) continue;
        if (m.chain_status == "ok") {
            chain_declared = true;
            chain_ok       = true;
        } else if (m.chain_status.rfind("RED:", 0) == 0) {
            chain_declared = true;
            chain_broken   = true;
            if (chain_red.empty()) chain_red = m.chain_status;
            if (chain_detail.empty()) {
                chain_detail = m.chain_detail.empty() ? m.chain_status : m.chain_detail;
            }
        } else if (m.chain_status.rfind("NODATA:", 0) == 0) {
            if (m.chain_status != "NODATA:chain-absent") chain_declared = true;
            chain_nodata = true;
            if (chain_detail.empty()) {
                chain_detail = m.chain_detail.empty() ? m.chain_status : m.chain_detail;
            }
        }
    }

    if (chain_broken) {
        cluster.chain = chain_red.empty() ? "RED:chain-broken" : chain_red;
    } else if (chain_declared && chain_ok && !chain_nodata) {
        cluster.chain = "ok";
    } else if (chain_declared) {
        cluster.chain = "NODATA:chain-incomplete";
    } else {
        cluster.chain = "NODATA:chain-absent";
    }

    if (chain_broken) {
        /* A valid MAC cannot rescue a receipt whose parent link or digest does
         * not replay: the chain is part of the claim. */
        cluster.verified = "REFUTED";
        cluster.status   = "REFUTED";
        cluster.evidence.push_back("receipt-chain-broken");
        cluster.nodata = chain_detail.empty() ? "RED:chain-broken" : chain_detail;
    } else if (chain_declared && !chain_ok && cluster.verified == "VERIFIED") {
        /* Chain material exists but could not be replayed: never pass it
         * through as VERIFIED on the envelope alone. */
        cluster.verified = "NODATA:chain-incomplete";
        if (cluster.nodata.empty()) {
            cluster.nodata = chain_detail.empty() ? "NODATA:chain-incomplete" : chain_detail;
        }
    } else if (cluster.chain == "ok" && cluster.verified == "VERIFIED") {
        cluster.evidence.push_back("receipt-chain-verified");
    }
}

void derive_trace_cluster(TraceCluster& cluster) {
    size_t with_receipt    = 0;
    size_t without_receipt = 0;
    size_t unverified      = 0;
    bool   refuted         = false;
    for (const TraceMember& m : cluster.members) {
        const std::string st  = trace_lower(m.receipt_status);
        const bool        has = !m.receipt_id.empty();
        if (has) {
            ++with_receipt;
            cluster.receipts.insert(m.receipt_id);
        } else {
            ++without_receipt;
        }
        if (trace_contains(st, "refut") || trace_contains(st, "contradict")) refuted = true;
        if (has && (trace_contains(st, "unverified") || trace_contains(st, "pending"))) {
            ++unverified;
        }
    }
    if (cluster.receipts.size() > 1) refuted = true;

    if (refuted) {
        cluster.status = "REFUTED";
        cluster.evidence.push_back("contradictory-receipt");
    } else if (with_receipt == 0) {
        cluster.status = "NOT_DONE";
        cluster.nodata = "NODATA:no-receipt";
    } else if (without_receipt > 0 || unverified > 0) {
        cluster.status = "PARTIAL";
        if (without_receipt > 0) cluster.evidence.push_back("prompt-member-without-receipt");
        if (unverified > 0) cluster.evidence.push_back("receipt-not-verified");
    } else if (cluster.receipts.size() == 1) {
        cluster.status = "DONE";
    } else {
        /* Unreachable today (0 receipts is NOT_DONE, >1 is REFUTED) but the
         * fallback must never be DONE without exactly one receipt. */
        cluster.status = "NODATA:no-receipt";
        cluster.nodata = "NODATA:no-receipt";
    }
    verify_trace_cluster(cluster);
}

bool read_trace_store(const std::string& db_path, TraceReport* report) {
    report->db = db_path;
    std::vector<std::vector<std::string>> rows;
    std::string                          qerr;
    try {
        cyber::storage::ReadOnlyConnection db(db_path);
        if (db.query_rows("SELECT name FROM sqlite_master WHERE type='table'", rows, &qerr) !=
            SQLITE_OK) {
            report->nodata.push_back("NODATA:trace-store-unreadable:" + db_path);
            return false;
        }
        std::set<std::string> tables;
        for (const auto& row : rows) {
            if (!row.empty()) tables.insert(row[0]);
        }

        if (tables.count("records") != 0) {
            report->mode = "records";
            std::vector<std::vector<std::string>> cols;
            if (db.query_rows("PRAGMA table_info(records)", cols, &qerr) != SQLITE_OK) {
                report->nodata.push_back("NODATA:trace-store-unreadable:" + db_path);
                return false;
            }
            std::set<std::string> have;
            for (const auto& row : cols) {
                if (row.size() >= 2) have.insert(row[1]);
            }
            if (have.count("metadata_json") == 0) {
                report->nodata.push_back("NODATA:no-prompt-metadata:" + db_path);
                return false;
            }
            const auto col = [&have](const char* name, const char* fallback) {
                return have.count(name) != 0 ? std::string(name) : std::string(fallback);
            };
            const std::string sql =
                "SELECT " + col("ts_ms", "0") + "," + col("sha256", "''") + "," +
                col("role", "''") + "," + col("kind", "''") + "," + col("session_id", "''") +
                "," + col("source", "''") + ",metadata_json FROM records ORDER BY " +
                col("ts_ms", "rowid");
            if (db.query_rows(sql, rows, &qerr) != SQLITE_OK) {
                report->nodata.push_back("NODATA:trace-store-unreadable:" + db_path);
                return false;
            }
            size_t unparseable = 0;
            for (const auto& row : rows) {
                if (row.size() < 7) continue;
                const cyber::json::ParseResult parsed = cyber::json::parse(row[6]);
                if (!parsed.ok || parsed.value.kind != cyber::json::Value::Kind::Object) {
                    ++unparseable;
                    continue;
                }
                const cyber::json::Value& meta = parsed.value;
                const std::string prompt_id    = trace_meta_string(meta, "prompt_id");
                if (prompt_id.empty()) continue;
                TraceMember m;
                m.record    = row[1];
                m.receipt_id = trace_meta_string(meta, "receipt_id");
                if (m.receipt_id.empty()) m.receipt_id = trace_meta_string(meta, "receipt");
                m.receipt_status = trace_meta_first(meta, {"receipt_status", "status", "verdict"});
                m.signed_status  = m.receipt_status;
                bool verified = false;
                if (cyber::json::read_bool(meta, "receipt_verified", &verified) && !verified) {
                    if (!m.receipt_status.empty()) m.receipt_status += ";";
                    m.receipt_status += "unverified";
                }
                m.receipt_hmac = trace_meta_first(
                    meta, {"receipt_hmac", "receipt_signature", "hmac_sha256"});
                m.receipt_key_id =
                    trace_meta_first(meta, {"receipt_key_id", "key_id"});
                m.receipt_hw_fingerprint = trace_meta_first(
                    meta, {"receipt_hw_fingerprint", "hw_fingerprint"});
                m.receipt_payload = trace_meta_string(meta, "receipt_payload");
                m.has_lamport_seq =
                    trace_meta_u64(meta, "receipt_lamport_seq", &m.receipt_lamport_seq);
                /* Only a canonical-envelope digest is accepted here: a bare
                 * payload hash would be silently reinterpreted as the chain
                 * digest (independent_verify.hpp forbids that alias). */
                m.receipt_sha256 = trace_meta_first(
                    meta, {"receipt_sha256", "receipt_envelope_sha256"});
                m.receipt_chain_parent =
                    trace_meta_first(meta, {"receipt_chain_parent", "chain_parent"});
                m.receipt_producer = trace_meta_string(meta, "receipt_producer");
                m.role    = row[2];
                m.kind    = row[3];
                m.session = row[4];
                m.source  = row[5];
                m.ts_ms   = std::strtoll(row[0].c_str(), nullptr, 10);
                report->clusters[prompt_id].id = prompt_id;
                report->clusters[prompt_id].members.push_back(std::move(m));
            }
            if (unparseable > 0) {
                report->nodata.push_back("NODATA:metadata-unparseable:" +
                                         std::to_string(unparseable));
            }
        } else if (tables.count("prompt_receipt") != 0) {
            report->mode = "ledger";
            std::set<std::string> have;
            std::vector<std::vector<std::string>> cols;
            if (db.query_rows("PRAGMA table_info(prompt_receipt)", cols, &qerr) != SQLITE_OK) {
                report->nodata.push_back("NODATA:trace-ledger-unreadable:" + db_path);
                return false;
            }
            for (const auto& row : cols) {
                if (row.size() >= 2) have.insert(row[1]);
            }
            /* Signature columns are optional: a ledger written before they
             * existed still reads, with the same structural status, but every
             * receipt is honestly UNVERIFIED rather than assumed good. */
            const std::vector<std::string> optional = {
                "receipt_status",       "receipt_hmac", "receipt_key_id",
                "receipt_hw_fingerprint", "receipt_lamport_seq", "receipt_payload",
                "receipt_sha256",       "receipt_chain_parent", "receipt_producer"};
            std::vector<std::string> present;
            std::string sql = "SELECT trace_id,prompt_id,receipt_id,status";
            for (const auto& name : optional) {
                if (have.count(name) != 0) {
                    sql += "," + name;
                    present.push_back(name);
                }
            }
            sql += " FROM prompt_receipt ORDER BY prompt_id,trace_id";
            if (db.query_rows(sql, rows, &qerr) != SQLITE_OK) {
                report->nodata.push_back("NODATA:trace-ledger-unreadable:" + db_path);
                return false;
            }
            for (const auto& row : rows) {
                if (row.size() < 4 || row[1].empty()) continue;
                TraceMember m;
                m.record         = "trace:" + row[0];
                m.receipt_id     = row[2];
                m.receipt_status = row[3];
                m.signed_status  = row[3];
                for (size_t i = 0; i < present.size() && 4 + i < row.size(); ++i) {
                    const std::string& name  = present[i];
                    const std::string& value = row[4 + i];
                    if (name == "receipt_status" && !value.empty() && !m.receipt_id.empty()) {
                        m.signed_status = value;
                    } else if (name == "receipt_hmac") {
                        m.receipt_hmac = value;
                    } else if (name == "receipt_key_id") {
                        m.receipt_key_id = value;
                    } else if (name == "receipt_hw_fingerprint") {
                        m.receipt_hw_fingerprint = value;
                    } else if (name == "receipt_lamport_seq") {
                        /* query_rows renders SQL NULL as "" and a real 0 as
                         * "0": only a non-empty value is a sequence, so NULL
                         * stays absent instead of becoming 0. */
                        if (!value.empty()) {
                            m.has_lamport_seq    = true;
                            m.receipt_lamport_seq =
                                std::strtoull(value.c_str(), nullptr, 10);
                        }
                    } else if (name == "receipt_payload") {
                        m.receipt_payload = value;
                    } else if (name == "receipt_sha256") {
                        m.receipt_sha256 = value;
                    } else if (name == "receipt_chain_parent") {
                        m.receipt_chain_parent = value;
                    } else if (name == "receipt_producer") {
                        m.receipt_producer = value;
                    }
                }
                m.role           = "prompt";
                m.kind           = "receipt-link";
                report->clusters[row[1]].id = row[1];
                report->clusters[row[1]].members.push_back(std::move(m));
            }
        } else {
            report->nodata.push_back("NODATA:no-trace-tables:" + db_path);
            return false;
        }
    } catch (const std::exception&) {
        report->nodata.push_back("NODATA:trace-store-unreadable:" + db_path);
        return false;
    }

    report->readable = true;
    /* Replay the chain once over the whole ledger, then derive each cluster
     * (which aggregates both the HMAC envelope and the chain evidence). */
    replay_trace_chains(*report);
    for (auto& [id, cluster] : report->clusters) {
        (void)id;
        derive_trace_cluster(cluster);
    }
    if (report->clusters.empty()) {
        report->nodata.push_back("NODATA:no-prompt-links:" + db_path);
    }
    return true;
}

void emit_trace_json(const TraceReport& report, const std::string& cluster_filter) {
    size_t done = 0, partial = 0, not_done = 0, refuted = 0, nodata = 0;
    size_t receipt_verified = 0, receipt_unverified = 0, receipt_refuted = 0,
           receipt_verification_nodata = 0;
    size_t chain_ok = 0, chain_refuted = 0, chain_nodata = 0, chain_absent = 0;
    for (const auto& [id, c] : report.clusters) {
        (void)id;
        if (c.status == "DONE") ++done;
        else if (c.status == "PARTIAL") ++partial;
        else if (c.status == "NOT_DONE") ++not_done;
        else if (c.status == "REFUTED") ++refuted;
        else ++nodata;
        if (c.verified == "VERIFIED") ++receipt_verified;
        else if (c.verified == "REFUTED") ++receipt_refuted;
        else if (c.verified.rfind("NODATA:", 0) == 0) ++receipt_verification_nodata;
        else ++receipt_unverified;
        if (c.chain == "ok") ++chain_ok;
        else if (c.chain.rfind("RED:", 0) == 0) ++chain_refuted;
        else if (c.chain == "NODATA:chain-absent") ++chain_absent;
        else if (c.chain.rfind("NODATA:", 0) == 0) ++chain_nodata;
    }
    std::cout << "{\"schema\":\"cyber.memory.traceability.v1\",\"db\":"
              << json_quote(report.db) << ",\"mode\":" << json_quote(report.mode)
              << ",\"cluster_filter\":" << json_quote(cluster_filter) << ",\"clusters\":[";
    bool first = true;
    for (const auto& [id, c] : report.clusters) {
        if (!first) std::cout << ",";
        first = false;
        std::cout << "{\"cluster\":" << json_quote(c.id) << ",\"status\":"
                  << json_quote(c.status) << ",\"verified\":" << json_quote(c.verified)
                  << ",\"chain\":" << json_quote(c.chain)
                  << ",\"records\":" << c.members.size()
                  << ",\"receipts\":[";
        bool first_receipt = true;
        for (const auto& r : c.receipts) {
            if (!first_receipt) std::cout << ",";
            first_receipt = false;
            std::cout << json_quote(r);
        }
        std::cout << "],\"evidence\":[";
        for (size_t i = 0; i < c.evidence.size(); ++i) {
            if (i != 0) std::cout << ",";
            std::cout << json_quote(c.evidence[i]);
        }
        std::cout << "],\"nodata\":" << json_quote(c.nodata) << ",\"members\":[";
        for (size_t i = 0; i < c.members.size(); ++i) {
            const TraceMember& m = c.members[i];
            if (i != 0) std::cout << ",";
            std::cout << "{\"record\":" << json_quote(m.record) << ",\"ts_ms\":" << m.ts_ms
                      << ",\"role\":" << json_quote(m.role) << ",\"kind\":" << json_quote(m.kind)
                      << ",\"session\":" << json_quote(m.session)
                      << ",\"source\":" << json_quote(m.source)
                      << ",\"receipt_id\":" << json_quote(m.receipt_id)
                      << ",\"receipt_status\":" << json_quote(m.receipt_status)
                      << ",\"receipt_lamport_seq\":";
            /* Absent is JSON null, never 0: a real 0 is still rendered 0. */
            if (m.has_lamport_seq) std::cout << m.receipt_lamport_seq;
            else std::cout << "null";
            std::cout << "}";
        }
        std::cout << "]}";
    }
    std::cout << "],\"summary\":{\"clusters\":" << report.clusters.size()
              << ",\"done\":" << done << ",\"partial\":" << partial
              << ",\"not_done\":" << not_done << ",\"refuted\":" << refuted
              << ",\"nodata\":" << nodata
              << ",\"receipt_verified\":" << receipt_verified
              << ",\"receipt_unverified\":" << receipt_unverified
              << ",\"receipt_refuted\":" << receipt_refuted
              << ",\"receipt_verification_nodata\":" << receipt_verification_nodata
              << ",\"receipt_chain_ok\":" << chain_ok
              << ",\"receipt_chain_refuted\":" << chain_refuted
              << ",\"receipt_chain_nodata\":" << chain_nodata
              << ",\"receipt_chain_absent\":" << chain_absent
              << "},\"nodata\":[";
    for (size_t i = 0; i < report.nodata.size(); ++i) {
        if (i != 0) std::cout << ",";
        std::cout << json_quote(report.nodata[i]);
    }
    std::cout << "]}\n";
}

void emit_trace_text(const TraceReport& report) {
    std::cout << "TRACE db=" << report.db << " mode="
              << (report.mode.empty() ? "NODATA" : report.mode)
              << " clusters=" << report.clusters.size() << "\n";
    for (const auto& [id, c] : report.clusters) {
        (void)id;
        std::cout << "CLUSTER " << c.id << " status=" << c.status
                  << " verified=" << c.verified << " chain=" << c.chain
                  << " records=" << c.members.size() << " receipts=" << c.receipts.size();
        for (const auto& e : c.evidence) std::cout << " evidence=" << e;
        if (!c.nodata.empty()) std::cout << " " << c.nodata;
        std::cout << "\n";
        for (const TraceMember& m : c.members) {
            std::cout << "  MEMBER record=" << m.record << " ts_ms=" << m.ts_ms
                      << " role=" << m.role << " kind=" << m.kind << " session=" << m.session
                      << " source=" << m.source << " receipt=" << m.receipt_id
                      << " receipt_status=" << m.receipt_status << "\n";
        }
    }
    size_t verified = 0, unverified = 0, refuted = 0, verification_nodata = 0;
    for (const auto& [id, c] : report.clusters) {
        (void)id;
        if (c.verified == "VERIFIED") ++verified;
        else if (c.verified == "REFUTED") ++refuted;
        else if (c.verified.rfind("NODATA:", 0) == 0) ++verification_nodata;
        else ++unverified;
    }
    std::cout << "TRACE-SUMMARY verified=" << verified << " unverified=" << unverified
              << " refuted=" << refuted
              << " verification_nodata=" << verification_nodata << "\n";
    for (const auto& n : report.nodata) std::cout << n << "\n";
}

/* ------------------------------------------------- G06 provider runtime --- */

/* The daemon persists what its ProviderPool actually registered beside its
 * control ledger. A fresh CLI process has an empty process-local registry, so
 * this file is the only out-of-process evidence. Missing counters stay typed
 * absence; they are never rendered as a fabricated zero. */
std::string provider_runtime_path_for(const std::string& control_db_path) {
    fs::path dir = fs::path(control_db_path).parent_path();
    if (dir.empty()) dir = ".";
    return (dir / "provider_runtime.json").string();
}

struct ProviderSiteState {
    std::string name;
    std::string calls;
    std::string failures;
    std::string last_error;
    std::string cached_tokens;
};

struct ProviderRuntimeState {
    std::string path;
    bool        present = false;
    bool        parsed  = false;
    std::string nodata;
    bool        has_sites = false;
    std::size_t sites     = 0;
    bool        has_sibling = false;
    bool        sibling     = false;
    std::string producer;
    std::string updated_ns;
    std::vector<ProviderSiteState> site_states;
};

std::string raw_number_token(std::string_view text, std::string_view key);

ProviderRuntimeState read_provider_runtime_file(const std::string& control_db_path) {
    ProviderRuntimeState state;
    state.path = provider_runtime_path_for(control_db_path);

    std::string text;
    if (!read_file_text(state.path, text)) {
        state.nodata = "NODATA:provider-runtime-absent";
        return state;
    }
    state.present = true;

    const cyber::json::ParseResult parsed = cyber::json::parse(text);
    if (!parsed.ok || parsed.value.kind != cyber::json::Value::Kind::Object) {
        state.nodata =
            std::string("NODATA:provider-runtime-invalid:") +
            (parsed.ok ? std::string("not-an-object")
                       : std::string(cyber::json::parse_error_name(parsed.error)));
        return state;
    }
    state.parsed = true;
    const cyber::json::Value& root = parsed.value;

    state.has_sites = cyber::json::read_size(root, "llm_sites_via_provider_pool", &state.sites);
    state.has_sibling =
        cyber::json::read_bool(root, "sibling_retry_verified", &state.sibling);
    (void)cyber::json::read_string(root, "producer", &state.producer);
    double updated_ns = 0.0;
    if (cyber::json::read_number(root, "updated_ns", &updated_ns)) {
        state.updated_ns = raw_number_token(text, "updated_ns");
    }

    const auto read_counter = [](const cyber::json::Value& obj,
                                 const std::vector<std::string_view>& keys,
                                 const char* nodata) -> std::string {
        for (const std::string_view key : keys) {
            std::size_t value = 0;
            if (cyber::json::read_size(obj, key, &value)) return std::to_string(value);
        }
        return nodata;
    };
    const auto read_text = [](const cyber::json::Value& obj,
                              const std::vector<std::string_view>& keys,
                              const char* nodata) -> std::string {
        for (const std::string_view key : keys) {
            std::string value;
            if (cyber::json::read_string(obj, key, &value)) return value;
        }
        return nodata;
    };
    const auto read_site_name = [](const cyber::json::Value& obj) -> std::string {
        for (const std::string_view key : {"name", "site", "id", "site_id"}) {
            std::string name;
            if (cyber::json::read_string(obj, key, &name)) return name;
        }
        return "NODATA:site-name-not-persisted";
    };
    const auto add_site = [&state, &read_counter, &read_text](
                              const std::string& name, const cyber::json::Value& obj) {
        ProviderSiteState site;
        site.name     = name;
        site.calls    = read_counter(obj, {"calls", "call_count"},
                                     "NODATA:calls-not-persisted");
        site.failures = read_counter(obj, {"failures", "failed_calls", "errors"},
                                     "NODATA:failures-not-persisted");
        site.last_error =
            read_text(obj, {"last_error", "last_error_code", "error"},
                      "NODATA:last-error-not-persisted");
        site.cached_tokens = read_counter(obj, {"cached_tokens", "prompt_cached_tokens"},
                                          "NODATA:cached-tokens-not-persisted");
        state.site_states.push_back(std::move(site));
    };

    const cyber::json::Value* sites = root.find("sites");
    if (sites != nullptr) {
        if (sites->kind == cyber::json::Value::Kind::Array) {
            for (const cyber::json::Value& item : sites->items) {
                if (item.kind == cyber::json::Value::Kind::String) {
                    ProviderSiteState site;
                    site.name        = item.text;
                    site.calls       = "NODATA:calls-not-persisted";
                    site.failures    = "NODATA:failures-not-persisted";
                    site.last_error  = "NODATA:last-error-not-persisted";
                    site.cached_tokens = "NODATA:cached-tokens-not-persisted";
                    state.site_states.push_back(std::move(site));
                } else if (item.kind == cyber::json::Value::Kind::Object) {
                    add_site(read_site_name(item), item);
                }
            }
        } else if (sites->kind == cyber::json::Value::Kind::Object) {
            for (const auto& [name, value] : sites->fields) {
                if (value.kind == cyber::json::Value::Kind::Object) add_site(name, value);
            }
        }
    }
    if (state.site_states.empty()) {
        for (const std::string_view key : {"site_stats", "site_counters"}) {
            const cyber::json::Value* stats = root.find(key);
            if (stats == nullptr || stats->kind != cyber::json::Value::Kind::Object) continue;
            for (const auto& [name, value] : stats->fields) {
                if (value.kind == cyber::json::Value::Kind::Object) add_site(name, value);
            }
        }
    }
    if (!state.has_sites && !state.site_states.empty()) {
        state.has_sites = true;
        state.sites     = state.site_states.size();
    }
    return state;
}

/* A counter field is either a bare number or a typed-absence string. */
void emit_count_or_nodata(std::ostream& os, const std::string& field) {
    if (field.rfind("NODATA", 0) == 0) {
        os << json_quote(field);
    } else {
        os << field;
    }
}

/* json_lite keeps every number as double, which cannot represent a 19-digit
 * nanosecond stamp exactly. The document has already been strictly parsed; this
 * only lifts the literal token for display, so a persisted timestamp is never
 * printed as a rounded reconstruction. Returns empty when the key is absent. */
std::string raw_number_token(std::string_view text, std::string_view key) {
    const std::string needle = "\"" + std::string(key) + "\"";
    std::size_t       pos    = text.find(needle);
    if (pos == std::string_view::npos) return {};
    pos = text.find(':', pos + needle.size());
    if (pos == std::string_view::npos) return {};
    ++pos;
    while (pos < text.size() && (text[pos] == ' ' || text[pos] == '\t' ||
                                text[pos] == '\n' || text[pos] == '\r')) {
        ++pos;
    }
    const std::size_t start = pos;
    if (pos < text.size() && (text[pos] == '-' || text[pos] == '+')) ++pos;
    while (pos < text.size() && std::isdigit(static_cast<unsigned char>(text[pos]))) ++pos;
    if (pos == start || (pos == start + 1 && (text[start] == '-' || text[start] == '+'))) {
        return {};
    }
    return std::string(text.substr(start, pos - start));
}

/* Concatenate every regular file under `path` (or the file itself) in sorted
 * order, bounded so a hostile tree cannot exhaust memory. */
bool read_path_text(const fs::path& path, std::string& out) {
    constexpr std::size_t kMaxBytes = 16u * 1024u * 1024u;
    std::error_code ec;
    std::vector<fs::path> files;
    if (fs::is_regular_file(path, ec)) {
        files.push_back(path);
    } else if (fs::is_directory(path, ec)) {
        for (fs::recursive_directory_iterator it(path, ec), end; it != end; it.increment(ec)) {
            if (ec) return false;
            if (it->is_regular_file(ec)) files.push_back(it->path());
        }
    } else {
        return false;
    }
    std::sort(files.begin(), files.end());
    out.clear();
    for (const auto& f : files) {
        std::string chunk;
        if (!read_file_text(f, chunk)) return false;
        if (out.size() + chunk.size() > kMaxBytes) chunk.resize(kMaxBytes - out.size());
        out += chunk;
        if (out.size() >= kMaxBytes) break;
    }
    return true;
}

/* Host component of an http(s) URL, tolerating bracketed IPv6 and a port. */
std::string url_host(std::string url) {
    const size_t scheme = url.find("://");
    if (scheme != std::string::npos) url = url.substr(scheme + 3);
    const size_t slash = url.find('/');
    if (slash != std::string::npos) url = url.substr(0, slash);

    std::string host;
    if (!url.empty() && url.front() == '[') {
        const size_t close = url.find(']');
        host = (close == std::string::npos) ? url : url.substr(0, close + 1);
        if (!host.empty() && host.front() == '[' && host.back() == ']') {
            host = host.substr(1, host.size() - 2);
        }
    } else {
        const size_t first = url.find(':');
        const size_t last  = url.rfind(':');
        host = (first != std::string::npos && first == last) ? url.substr(0, last) : url;
    }
    for (char& c : host) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return host;
}

bool is_loopback_host(const std::string& host) {
    return host == "127.0.0.1" || host == "localhost" || host == "::1";
}

/* Registry-derived state for a capability id (used to print the honest state
 * after a shipped canary has run in this process). */
std::string registry_state_of(const std::string& id) {
    const cyber::capability::CapabilityRegistry registry =
        cyber::capability::build_default_registry();
    for (const auto& cap : registry.all()) {
        if (cap.id == id) return cyber::capability::cap_state_name(cap.state);
    }
    return "Absent";
}

/* An entry point is live only if it is this running binary or a shipped,
 * executable sibling that answers a harmless invocation. */
bool entry_point_live(const std::string& entry_point) {
    std::error_code ec;
    const fs::path dir = self_exe_dir();
    if (entry_point == "cyber" && dir.filename() != "tests") {
        /* We are the CLI: its own entry point is trivially live. */
        const fs::path self = fs::read_symlink("/proc/self/exe", ec);
        if (!ec && self.filename() == "cyber") return true;
    }
    const fs::path candidate = dir / entry_point;
    if (!fs::exists(candidate, ec) || !fs::is_regular_file(candidate, ec)) return false;
    const auto perms = fs::status(candidate, ec).permissions();
    if ((perms & fs::perms::owner_exec) == fs::perms::none) return false;

    if (entry_point == "cyberd") {
        const std::string cmd = "'" + candidate.string() + "' --version >/dev/null 2>&1";
        return cyber::childenv::run_shell(cmd, /*capture_stdout=*/false).exit_code == 0;
    }
    if (entry_point == "cyber") {
        const std::string cmd = "'" + candidate.string() + "' >/dev/null 2>&1";
        return cyber::childenv::run_shell(cmd, /*capture_stdout=*/false).exit_code == 0;
    }
    /* cyber-mcp is a stdio server: presence + exec bit, do not drive it here. */
    return true;
}

/* Drive the real stdio MCP server: spawn <exe_dir>/cyber-mcp, feed it one
 * initialize handshake and one tools/call(harness_status), and require the
 * JSON-RPC responses to prove the tool executed. stdin/stdout are redirected
 * through scratch files under /tmp/opencode so the exchange can neither
 * deadlock nor pollute this process's stdout (self-check --json stays pure).
 *
 * Returns the SHA-256 of the captured exchange - a receipt over the observed
 * post-state, re-read from disk before it is hashed - or an empty string when
 * no session was driven. A caller that only gets a bool cannot distinguish a
 * real exchange from a vacuous probe, so the receipt is the evidence. */
std::string mcp_tool_evidence(const std::string& tool) {
    if (tool != "cyber-mcp" && tool != "surface.mcp_server" && tool != "harness_status") {
        return {};
    }
    std::error_code ec;
    const fs::path server = self_exe_dir() / "cyber-mcp";
    if (!fs::is_regular_file(server, ec)) return {};

    const fs::path scratch =
        fs::path("/tmp/opencode") / ("mcp_probe_" + std::to_string(::getpid()));
    fs::remove_all(scratch, ec);
    fs::create_directories(scratch, ec);
    if (ec) return {};
    const fs::path input  = scratch / "requests.jsonl";
    const fs::path output = scratch / "responses.jsonl";
    const fs::path errors = scratch / "stderr.txt";

    const std::string requests =
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{"
        "\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},"
        "\"clientInfo\":{\"name\":\"cyber-self-check\",\"version\":\"2.0.0\"}}}\n"
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{"
        "\"name\":\"harness_status\",\"arguments\":{}}}\n";
    const bool wrote = write_file_text(input, requests);

    const std::string cmd = "'" + server.string() + "' < '" + input.string() +
                            "' > '" + output.string() + "' 2> '" + errors.string() + "'";
    const int rc = wrote
                        ? cyber::childenv::run_shell(cmd, /*capture_stdout=*/false).status
                        : -1;

    std::string responses;
    const bool read_ok = rc == 0 && read_file_text(output, responses);
    /* Re-read the persisted exchange: the receipt binds what is on disk, not a
     * buffer that could have been fabricated by the caller. */
    std::string reread;
    const bool stable = read_ok && read_file_text(output, reread) && reread == responses;
    fs::remove_all(scratch, ec);
    if (!stable) return {};

    /* initialize answered with a protocol version... */
    if (responses.find("\"id\":1") == std::string::npos ||
        responses.find("\"protocolVersion\"") == std::string::npos) {
        return {};
    }
    /* ...and the tool call answered with a real result, not an error. */
    const size_t call = responses.find("\"id\":2");
    if (call == std::string::npos) return {};
    if (responses.find("\"isError\":true", call) != std::string::npos) return {};
    if (responses.find("\"result\"", call) == std::string::npos) return {};
    return cyber::core::sha256_hex(responses);
}

bool mcp_tool_executes(const std::string& tool) {
    return !mcp_tool_evidence(tool).empty();
}

/* Real call-path probe: cyberd only carries a reference to the pipeline entry
 * symbol if it actually calls it. The symbol lives in libcyber_harness.so, so
 * its mere presence there is not evidence; only cyberd's own symbol table is. */
bool pipeline_wired_in_daemon() {
    std::error_code ec;
    const fs::path cyberd = self_exe_dir() / "cyberd";
    if (!fs::exists(cyberd, ec)) return false;
    const std::string syms = run_capture("nm -C '" + cyberd.string() + "' 2>/dev/null");
    if (syms.empty()) return false;
    return syms.find("AutonomousPipeline::run_cycle") != std::string::npos;
}

/* The ids whose effective state the self-check report recorded as NoData.
 * Derived from the SAME report the JSON prints, so the text and --json views
 * can never disagree (no second, independently computed NODATA answer). */
std::vector<std::string> report_nodata_ids(const cyber::capability::SelfCheckReport& report) {
    std::vector<std::string> ids;
    const std::string& json = report.json;
    const size_t caps = json.find("\"capabilities\":[");
    if (caps == std::string::npos) return ids;
    const size_t caps_end = json.find("],\"exit_code\"", caps);
    size_t pos = caps;
    while (true) {
        const size_t id_pos = json.find("\"id\":\"", pos);
        if (id_pos == std::string::npos || (caps_end != std::string::npos && id_pos > caps_end)) {
            break;
        }
        const size_t id_start = id_pos + 6;
        const size_t id_end   = json.find('"', id_start);
        if (id_end == std::string::npos) break;
        const std::string id = json.substr(id_start, id_end - id_start);
        const size_t state_pos = json.find("\"state\":\"", id_end);
        if (state_pos == std::string::npos || (caps_end != std::string::npos && state_pos > caps_end)) {
            break;
        }
        const size_t state_start = state_pos + 9;
        const size_t state_end   = json.find('"', state_start);
        if (state_end == std::string::npos) break;
        if (json.compare(state_start, state_end - state_start, "NoData") == 0) {
            ids.push_back(id);
        }
        pos = state_end;
    }
    return ids;
}

/* ------------------------------------------------------- self-upgrade --- */

/* Canonical shipped upgrade artifacts (must match snapshot_lkg_and_swap). */
constexpr const char* kCanonicalUpgradeArtifacts[] = {
    "libcyber_harness.so", "cyberd", "cyber", "cyber-mcp"};

bool is_canonical_upgrade_artifact(std::string_view name) {
    for (const char* canonical : kCanonicalUpgradeArtifacts) {
        if (name == canonical) return true;
    }
    return false;
}

/* SHA-256 over the `name\0sha256\n` list of the canonical artifacts present in
 * `dir` (in kCanonicalUpgradeArtifacts order); empty when none is readable.
 * This is the staging identity a multi-artifact commit canary re-derives. */
std::string staged_tree_sha256(const fs::path& dir) {
    std::string canonical;
    for (const char* name : kCanonicalUpgradeArtifacts) {
        const fs::path artifact = dir / name;
        std::error_code ec;
        std::string text;
        if (!fs::is_regular_file(artifact, ec) || !read_file_text(artifact, text)) continue;
        canonical.append(name);
        canonical.push_back('\0');
        canonical.append(cyber::core::sha256_hex(text));
        canonical.push_back('\n');
    }
    return canonical.empty() ? std::string() : cyber::core::sha256_hex(canonical);
}

/* `--issuer <id>[:<key_sha256>[:<approval_sha256>]]`. The approval signature is
 * optional on the command line precisely so its absence is exercised as a typed
 * refusal (HALF_REDEEM) instead of being silently invented. */
bool parse_upgrade_issuer_spec(std::string_view spec,
                              cyber::upgrade::DualIssuerApproval& out) {
    std::vector<std::string> parts;
    std::size_t start = 0;
    while (start <= spec.size()) {
        const std::size_t sep = spec.find(':', start);
        parts.emplace_back(spec.substr(start, sep == std::string_view::npos
                                                  ? std::string_view::npos
                                                  : sep - start));
        if (sep == std::string_view::npos) break;
        start = sep + 1;
    }
    if (parts.empty() || parts.size() > 3 || parts[0].empty()) return false;
    /* Tokens are persisted line-oriented (`dual_issuer=id|key|approval`) and
     * hashed into the consumption key (`id|id`), so separators, whitespace and
     * control characters are refused rather than allowed to forge a field. */
    const auto safe_token = [](const std::string& s) {
        if (s.empty()) return true;
        for (const char c : s) {
            const unsigned char u = static_cast<unsigned char>(c);
            if (!std::isalnum(u) && c != '.' && c != '_' && c != '-' && c != '@' &&
                c != '/') {
                return false;
            }
        }
        return true;
    };
    if (!safe_token(parts[0]) ||
        (parts.size() > 1 && !safe_token(parts[1])) ||
        (parts.size() > 2 && !safe_token(parts[2]))) {
        return false;
    }
    out.issuer_id = parts[0];
    if (parts.size() > 1) out.issuer_key_sha256 = parts[1];
    if (parts.size() > 2) out.approval_sha256 = parts[2];
    out.approved = true;
    return true;
}


struct UpgradeState {
    std::string lkg_binary;
    std::string lkg_sha;
    std::string active_sha;
    std::string staged_sha;
    std::string staging_dir;
    uint64_t    canary_timeout_ms = 30000;
    bool        pending_restart  = false;

    bool        has_candidate   = false;
    std::string cand_artifact;
    std::string cand_patch_sha;
    std::string cand_staging_dir;
    bool        cand_build_ok   = false;
    bool        cand_abi_ok     = false;
    uint32_t    cand_honeypots  = 0;
    uint32_t    cand_honeypot_fp = 0;
    double      cand_mutation   = 0.0;
    bool        cand_gui_touched = false;
    bool        cand_vision_qa  = true;
    double      cand_rss_delta  = 0.0;
    double      cand_csr_delta  = 0.0;
    double      cand_seal_delta = 0.0;
    bool        cand_rss_measured  = false;
    bool        cand_csr_measured  = false;
    bool        cand_seal_measured = false;
    bool        cand_tost_measured = false;

    /* REQ-A09-02 dual-issuer promotion ledger. The epoch is monotonic; a
     * consumed key is a lease that was already redeemed and can never be
     * accepted again, including after a process restart. */
    uint64_t                 promotion_epoch = 1;
    std::vector<std::string> consumed_promotions;
    bool                     dual_required = false;
    uint64_t                 dual_epoch = 0;
    std::vector<std::string> dual_issuers; /* id|key_sha256|approval_sha256 */
    bool                     dual_verified = false;
    std::string              dual_issuer_a;
    std::string              dual_issuer_b;
    std::string              dual_promotion_key;

    std::vector<cyber::upgrade::LamportCycleRecord> cycles;
};

fs::path upgrade_state_path(const fs::path& dir) { return dir / "upgrade-state.txt"; }

bool parse_bool(const std::string& v) { return v == "1" || v == "true"; }

bool load_upgrade_state(const fs::path& dir, UpgradeState& st) {
    std::string text;
    if (!read_file_text(upgrade_state_path(dir), text)) return false;
    std::istringstream iss(text);
    std::string line;
    while (std::getline(iss, line)) {
        if (line.empty()) continue;
        const size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        const std::string key = line.substr(0, eq);
        const std::string val = line.substr(eq + 1);
        if (key == "lkg_binary")        st.lkg_binary = val;
        else if (key == "lkg_sha")      st.lkg_sha = val;
        else if (key == "active_sha")   st.active_sha = val;
        else if (key == "staged_sha")   st.staged_sha = val;
        else if (key == "staging_dir")  st.staging_dir = val;
        else if (key == "canary_timeout_ms") st.canary_timeout_ms = std::stoull(val);
        else if (key == "pending_restart")   st.pending_restart = parse_bool(val);
        else if (key == "has_candidate")     st.has_candidate = parse_bool(val);
        else if (key == "cand_artifact")     st.cand_artifact = val;
        else if (key == "cand_patch_sha")    st.cand_patch_sha = val;
        else if (key == "cand_staging_dir")  st.cand_staging_dir = val;
        else if (key == "cand_build_ok")     st.cand_build_ok = parse_bool(val);
        else if (key == "cand_abi_ok")       st.cand_abi_ok = parse_bool(val);
        else if (key == "cand_honeypots")    st.cand_honeypots = static_cast<uint32_t>(std::stoul(val));
        else if (key == "cand_honeypot_fp")  st.cand_honeypot_fp = static_cast<uint32_t>(std::stoul(val));
        else if (key == "cand_mutation")     st.cand_mutation = std::stod(val);
        else if (key == "cand_gui_touched")  st.cand_gui_touched = parse_bool(val);
        else if (key == "cand_vision_qa")    st.cand_vision_qa = parse_bool(val);
        else if (key == "cand_rss_delta")    st.cand_rss_delta = std::stod(val);
        else if (key == "cand_csr_delta")    st.cand_csr_delta = std::stod(val);
        else if (key == "cand_seal_delta")   st.cand_seal_delta = std::stod(val);
        else if (key == "cand_rss_measured")  st.cand_rss_measured = parse_bool(val);
        else if (key == "cand_csr_measured")  st.cand_csr_measured = parse_bool(val);
        else if (key == "cand_seal_measured") st.cand_seal_measured = parse_bool(val);
        else if (key == "cand_tost_measured") st.cand_tost_measured = parse_bool(val);
        else if (key == "promotion_epoch")    st.promotion_epoch = std::stoull(val);
        else if (key == "consumed_promotion") st.consumed_promotions.push_back(val);
        else if (key == "dual_required")     st.dual_required = parse_bool(val);
        else if (key == "dual_epoch")        st.dual_epoch = std::stoull(val);
        else if (key == "dual_issuer")       st.dual_issuers.push_back(val);
        else if (key == "dual_verified")     st.dual_verified = parse_bool(val);
        else if (key == "dual_issuer_a")     st.dual_issuer_a = val;
        else if (key == "dual_issuer_b")     st.dual_issuer_b = val;
        else if (key == "dual_promotion_key") st.dual_promotion_key = val;
        else if (key == "cycle") {
            const size_t c1 = val.find(',');
            const size_t c2 = val.rfind(',');
            if (c1 == std::string::npos || c2 == std::string::npos || c2 <= c1) continue;
            cyber::upgrade::LamportCycleRecord rec;
            rec.cycle_id = std::stoull(val.substr(0, c1));
            rec.event_kind = val.substr(c1 + 1, c2 - c1 - 1);
            rec.expected_state_hash = std::stoull(val.substr(c2 + 1));
            st.cycles.push_back(std::move(rec));
        }
    }
    return true;
}

bool save_upgrade_state(const fs::path& dir, const UpgradeState& st) {
    std::error_code ec;
    fs::create_directories(dir, ec);
    std::ostringstream oss;
    oss << "lkg_binary=" << st.lkg_binary << "\n"
        << "lkg_sha=" << st.lkg_sha << "\n"
        << "active_sha=" << st.active_sha << "\n"
        << "staged_sha=" << st.staged_sha << "\n"
        << "staging_dir=" << st.staging_dir << "\n"
        << "canary_timeout_ms=" << st.canary_timeout_ms << "\n"
        << "pending_restart=" << (st.pending_restart ? 1 : 0) << "\n"
        << "has_candidate=" << (st.has_candidate ? 1 : 0) << "\n"
        << "cand_artifact=" << st.cand_artifact << "\n"
        << "cand_patch_sha=" << st.cand_patch_sha << "\n"
        << "cand_staging_dir=" << st.cand_staging_dir << "\n"
        << "cand_build_ok=" << (st.cand_build_ok ? 1 : 0) << "\n"
        << "cand_abi_ok=" << (st.cand_abi_ok ? 1 : 0) << "\n"
        << "cand_honeypots=" << st.cand_honeypots << "\n"
        << "cand_honeypot_fp=" << st.cand_honeypot_fp << "\n"
        << "cand_mutation=" << st.cand_mutation << "\n"
        << "cand_gui_touched=" << (st.cand_gui_touched ? 1 : 0) << "\n"
        << "cand_vision_qa=" << (st.cand_vision_qa ? 1 : 0) << "\n"
        << "cand_rss_delta=" << st.cand_rss_delta << "\n"
        << "cand_csr_delta=" << st.cand_csr_delta << "\n"
        << "cand_seal_delta=" << st.cand_seal_delta << "\n"
        << "cand_rss_measured=" << (st.cand_rss_measured ? 1 : 0) << "\n"
        << "cand_csr_measured=" << (st.cand_csr_measured ? 1 : 0) << "\n"
        << "cand_seal_measured=" << (st.cand_seal_measured ? 1 : 0) << "\n"
        << "cand_tost_measured=" << (st.cand_tost_measured ? 1 : 0) << "\n"
        << "promotion_epoch=" << st.promotion_epoch << "\n"
        << "dual_required=" << (st.dual_required ? 1 : 0) << "\n"
        << "dual_epoch=" << st.dual_epoch << "\n"
        << "dual_verified=" << (st.dual_verified ? 1 : 0) << "\n"
        << "dual_issuer_a=" << st.dual_issuer_a << "\n"
        << "dual_issuer_b=" << st.dual_issuer_b << "\n"
        << "dual_promotion_key=" << st.dual_promotion_key << "\n";
    for (const auto& key : st.consumed_promotions) {
        oss << "consumed_promotion=" << key << "\n";
    }
    for (const auto& issuer : st.dual_issuers) {
        oss << "dual_issuer=" << issuer << "\n";
    }
    for (const auto& c : st.cycles) {
        oss << "cycle=" << c.cycle_id << "," << c.event_kind << ","
            << c.expected_state_hash << "\n";
    }
    return write_file_text(upgrade_state_path(dir), oss.str());
}

bool ensure_upgrade_state(const fs::path& dir, UpgradeState& st) {
    if (load_upgrade_state(dir, st) && !st.lkg_sha.empty()) return true;
    st = UpgradeState{};
    std::error_code ec;
    const fs::path self = fs::read_symlink("/proc/self/exe", ec);
    std::string text;
    if (ec || !read_file_text(self, text)) return false;
    st.lkg_binary  = self.string();
    st.lkg_sha     = cyber::core::sha256_hex(text);
    st.active_sha  = st.lkg_sha;
    return save_upgrade_state(dir, st);
}

uint64_t cycle_chain_hash(uint64_t prev, uint64_t cycle_id, const std::string& kind) {
    const std::string hex = cyber::core::sha256_hex(
        std::to_string(prev) + "|" + std::to_string(cycle_id) + "|" + kind);
    return std::stoull(hex.substr(0, 16), nullptr, 16);
}

cyber::upgrade::ReplayResult replay_cycles(
    const std::vector<cyber::upgrade::LamportCycleRecord>& cycles) {
    cyber::upgrade::ReplayResult result;
    uint64_t prev = 0;
    for (size_t i = 0; i < cycles.size(); ++i) {
        const uint64_t h = cycle_chain_hash(prev, cycles[i].cycle_id, cycles[i].event_kind);
        if (h != cycles[i].expected_state_hash) {
            result.ok = false;
            result.failed_cycle = cycles[i].cycle_id;
            result.error = "state hash mismatch at index " + std::to_string(i);
            return result;
        }
        prev = h;
    }
    result.ok = true;
    return result;
}

void append_cycles(UpgradeState& st, uint32_t count, uint32_t corrupt_at) {
    uint64_t prev = st.cycles.empty() ? 0 : st.cycles.back().expected_state_hash;
    for (uint32_t i = 0; i < count; ++i) {
        cyber::upgrade::LamportCycleRecord rec;
        rec.cycle_id = static_cast<uint64_t>(st.cycles.size()) + 1;
        rec.event_kind = (rec.cycle_id % 2 == 0) ? "HNS_SEALED" : "CHECKPOINT_SEAL";
        rec.expected_state_hash = cycle_chain_hash(prev, rec.cycle_id, rec.event_kind);
        if (corrupt_at != 0 && rec.cycle_id == corrupt_at) rec.expected_state_hash ^= 0x1;
        prev = rec.expected_state_hash;
        st.cycles.push_back(std::move(rec));
    }
}

bool write_upgrade_receipt(const fs::path& dir, const std::string& leg,
                           const std::string& verdict, const std::string& details_json,
                           std::string& receipt_sha, fs::path& receipt_path) {
    const std::string body =
        "\"details\":" + details_json + ",\"leg\":\"" + leg +
        "\",\"schema\":\"cyber.upgrade.receipt.v1\",\"ts_ns\":" +
        std::to_string(cyber::core::now_ns()) + ",\"verdict\":\"" + verdict + "\"";
    receipt_sha = cyber::core::sha256_hex(body);
    receipt_path = dir / "receipts" / (leg + "-" + receipt_sha.substr(0, 16) + ".json");
    const std::string text = "{\"receipt_sha256\":\"" + receipt_sha + "\"," + body + "}";
    if (!write_file_text(receipt_path, text)) return false;
    std::error_code ec;
    return fs::is_regular_file(receipt_path, ec) && fs::file_size(receipt_path, ec) > 0;
}

bool emit_upgrade_leg(const fs::path& dir, const std::string& leg,
                      const std::string& verdict, const std::string& details_json,
                      std::string& receipt_sha) {
    fs::path receipt_path;
    const bool ok = write_upgrade_receipt(dir, leg, verdict, details_json,
                                          receipt_sha, receipt_path);
    cyber::capability::record_upgrade_canary(ok, ok ? std::string_view{receipt_sha}
                                                    : std::string_view{});
    if (ok) {
        std::cout << "upgrade_leg=" << leg << " verdict=" << verdict
                  << " receipt=" << receipt_sha.substr(0, 16)
                  << " artifact=" << receipt_path.string() << "\n";
    } else {
        std::cerr << "upgrade_leg=" << leg << " verdict=NODATA reason=receipt-not-persisted\n";
    }
    std::cout << "upgrade.self state=" << registry_state_of("upgrade.self") << "\n";
    return ok;
}

/* -------------------------------------------------- leg-4 measurements ---
 * Leg 4 consumes three deltas plus a TOST flag. Until they are measured,
 * probe_seal() has no file fallback and the leg refuses with
 * NODATA:tost_measured-unmeasured (src/upgrade/self_upgrade.cpp:240-247).
 *
 * This block really samples them, bounded in time and memory:
 *   - rss_delta     MiB : /proc/self VmRSS before/after a bounded, page-touched
 *                         allocation that is released every sample;
 *   - csr_latency   ms  : paired AVX2 spmv_csr() minus its scalar oracle over
 *                         the same CSR fixture (negative = AVX2 faster);
 *   - seal_overhead ms  : paired (seal_header + validate_header) minus
 *                         (validate_header) on an already sealed USCWM header;
 *   - TOST              : two one-sided t-tests on the sample mean, n >= 30,
 *                         alpha = 0.05 (include/cyber/upgrade.hpp:161).
 *
 * Margins are the gate's own code constants, not tunables:
 *   rss <= 16 MiB, csr latency <= 0.5 ms, seal overhead <= 1.0 ms
 *   (src/upgrade/self_upgrade.cpp:261, probe_tost()).
 *
 * t_crit is the one-sided 95% Student-t value at df=30 (1.70). It is reused for
 * every n >= 31 because t decreases with df: a larger critical value widens the
 * interval, so the TOST verdict is conservative, never optimistic. */
constexpr double   kLeg4RssMarginMib    = 16.0;
constexpr double   kLeg4LatencyMarginMs = 0.5;
constexpr double   kLeg4SealMarginMs    = 1.0;
constexpr double   kLeg4Alpha          = 0.05;
constexpr double   kLeg4TCrit          = 1.70;
constexpr uint32_t kLeg4MinSamples      = 30;
constexpr double   kLeg4MaxWorkloadMib  = 512.0;

struct Leg4Sample {
    uint32_t    n               = 0;
    bool        valid           = false;
    double      median          = 0.0;
    double      mean            = 0.0;
    double      ci_low          = 0.0;
    double      ci_high         = 0.0;
    bool        tost_equivalent = false;
    std::string reason;
};

struct Leg4Measurement {
    Leg4Sample rss;
    Leg4Sample latency;
    Leg4Sample seal;
    bool       tost_measured = false;
};

uint64_t steady_ns() {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count());
}

/* Median, mean and the alpha=0.05 two-sided CI of the mean (equivalently the
 * TOST interval). A series shorter than kLeg4MinSamples is unmeasured: no
 * median and no verdict is reported for it. */
Leg4Sample summarize_leg4(std::vector<double> xs, double margin) {
    Leg4Sample s;
    s.n = static_cast<uint32_t>(xs.size());
    if (xs.size() < kLeg4MinSamples) {
        s.reason = "NODATA:insufficient-samples";
        return s;
    }
    std::sort(xs.begin(), xs.end());
    const std::size_t half = xs.size() / 2;
    s.median = (xs.size() % 2 == 0) ? (xs[half - 1] + xs[half]) / 2.0 : xs[half];
    const double n = static_cast<double>(xs.size());
    double sum = 0.0;
    for (const double x : xs) sum += x;
    s.mean = sum / n;
    double var = 0.0;
    for (const double x : xs) {
        const double d = x - s.mean;
        var += d * d;
    }
    var /= (n - 1.0);
    const double se = std::sqrt(var) / std::sqrt(n);
    s.ci_low  = s.mean - kLeg4TCrit * se;
    s.ci_high = s.mean + kLeg4TCrit * se;
    s.valid   = true;
    s.tost_equivalent = (s.ci_low > -margin) && (s.ci_high < margin);
    s.reason = s.tost_equivalent ? "tost-equivalent" : "tost-not-equivalent";
    return s;
}

/* One RSS sample: VmRSS after minus VmRSS before a bounded touched mapping.
 * The anonymous mapping is fresh every sample and is unmapped afterwards, so
 * each sample really re-faults its pages instead of reusing a warm heap. */
double sample_rss_delta_mib(std::size_t workload_bytes) {
    const double before = cyber::core::get_process_rss_mib();
    if (before <= 0.0) return std::nan("");
    void* const p = ::mmap(nullptr, workload_bytes, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return std::nan("");
    volatile char* touch = static_cast<volatile char*>(p);
    for (std::size_t i = 0; i < workload_bytes; i += 4096) touch[i] = static_cast<char>(1);
    const double after = cyber::core::get_process_rss_mib();
    ::munmap(p, workload_bytes);
    if (after <= 0.0) return std::nan("");
    return after - before;
}

cyber::science::CsrMatrix make_csr_fixture(std::size_t rows, std::size_t degree) {
    cyber::science::CsrMatrix A;
    A.rows = rows;
    A.cols = rows;
    A.row_ptr.assign(rows + 1, 0);
    A.col_idx.reserve(rows * degree);
    A.values.reserve(rows * degree);
    for (std::size_t r = 0; r < rows; ++r) {
        for (std::size_t k = 0; k < degree; ++k) {
            A.col_idx.push_back(static_cast<uint32_t>((r * 7 + k * 13 + 1) % rows));
            A.values.push_back(1.0 + static_cast<double>((r + k) % 5));
        }
        A.row_ptr[r + 1] = A.col_idx.size();
    }
    return A;
}

/* One CSR-latency sample in ms: the median over `inner` repetitions of the
 * paired (AVX2 spmv - scalar oracle). The median rejects scheduler outliers;
 * amortizing over inner calls keeps allocator noise from dominating a
 * microsecond-scale kernel. */
double sample_csr_latency_delta_ms(const cyber::science::CsrMatrix& A,
                                  const cyber::science::Vec& x, uint32_t inner,
                                  double& sink) {
    std::vector<double> diffs;
    diffs.reserve(inner);
    for (uint32_t k = 0; k < inner; ++k) {
        const uint64_t t0 = steady_ns();
        const auto y = cyber::science::spmv_csr(A, x);
        const uint64_t t1 = steady_ns();
        const auto z = cyber::science::spmv_csr_scalar(A, x);
        const uint64_t t2 = steady_ns();
        if (!y.ok || z.empty()) return std::nan("");
        sink += y.value[0] + z[0];
        diffs.push_back((static_cast<double>(t1 - t0) -
                         static_cast<double>(t2 - t1)) / 1e6);
    }
    std::sort(diffs.begin(), diffs.end());
    const std::size_t half = diffs.size() / 2;
    return (diffs.size() % 2 == 0) ? (diffs[half - 1] + diffs[half]) / 2.0 : diffs[half];
}


/* One seal-overhead sample in ms: the sealed path (seal + validate) minus the
 * unsealed path (validate only), both on a fully valid USCWM header. */
double sample_seal_overhead_ms() {
    using cyber::uscwm::UscwmHeader;
    UscwmHeader base{};
    base.string_pool_offset = cyber::uscwm::kUscwmHeaderBytes;
    base.soa_nodes_offset   = base.string_pool_offset + cyber::uscwm::kUscwmSectionAlign;
    base.fwd_csr_offset     = base.soa_nodes_offset + cyber::uscwm::kUscwmSectionAlign;
    base.rev_csr_offset     = base.fwd_csr_offset + cyber::uscwm::kUscwmSectionAlign;
    cyber::uscwm::seal_header(base);
    const uint64_t file_bytes = base.rev_csr_offset + cyber::uscwm::kUscwmSectionAlign;

    UscwmHeader plain = base;
    const uint64_t p0 = steady_ns();
    volatile bool plain_ok = cyber::uscwm::validate_header(plain, file_bytes, nullptr);
    const uint64_t p1 = steady_ns();

    UscwmHeader sealed = base;
    const uint64_t s0 = steady_ns();
    cyber::uscwm::seal_header(sealed);
    volatile bool sealed_ok = cyber::uscwm::validate_header(sealed, file_bytes, nullptr);
    const uint64_t s1 = steady_ns();

    (void)plain_ok;
    (void)sealed_ok;
    return (static_cast<double>(s1 - s0) - static_cast<double>(p1 - p0)) / 1e6;
}

Leg4Measurement measure_leg4(uint32_t reps, double rss_workload_mib, uint32_t csr_rows) {
    Leg4Measurement m;
    if (reps < kLeg4MinSamples) return m;

    const double capped_mib = std::min(std::max(rss_workload_mib, 0.0), kLeg4MaxWorkloadMib);
    const std::size_t workload_bytes =
        static_cast<std::size_t>(capped_mib * 1024.0 * 1024.0);
    const std::size_t rows = std::min<std::size_t>(std::max<uint32_t>(csr_rows, 64u), 65536u);
    const auto A = make_csr_fixture(rows, 8);
    const cyber::science::Vec x(rows, 1.0);

    std::vector<double> rss;
    std::vector<double> lat;
    std::vector<double> seal;
    rss.reserve(reps);
    lat.reserve(reps);
    seal.reserve(reps);
    double sink = 0.0;
    { const double warm = sample_csr_latency_delta_ms(A, x, 4, sink); (void)warm; }
    for (uint32_t i = 0; i < reps; ++i) {
        if (workload_bytes > 0) {
            const double r = sample_rss_delta_mib(workload_bytes);
            if (std::isfinite(r)) rss.push_back(r);
        }
        const double l = sample_csr_latency_delta_ms(A, x, 16, sink);
        if (std::isfinite(l)) lat.push_back(l);
        const double s = sample_seal_overhead_ms();
        if (std::isfinite(s)) seal.push_back(s);
    }
    if (sink == -1.0) std::cout << ""; /* the samples are never dead code */

    m.rss     = summarize_leg4(std::move(rss), kLeg4RssMarginMib);
    m.latency = summarize_leg4(std::move(lat), kLeg4LatencyMarginMs);
    m.seal    = summarize_leg4(std::move(seal), kLeg4SealMarginMs);
    m.tost_measured =
        m.rss.tost_equivalent && m.latency.tost_equivalent && m.seal.tost_equivalent;
    return m;
}

void print_leg4_sample(const char* name, const Leg4Sample& s, const char* unit) {
    std::cout << "upgrade measure " << name << " n=" << s.n;
    if (!s.valid) {
        std::cout << " " << s.reason << "\n";
        return;
    }
    std::cout << std::fixed << std::setprecision(4) << " median=" << s.median << unit
              << " mean=" << s.mean << " ci90=[" << s.ci_low << "," << s.ci_high << "]"
              << " tost=" << (s.tost_equivalent ? "equivalent" : "not-equivalent") << "\n"
              << std::defaultfloat;
}

void print_leg4_measurement(const Leg4Measurement& m) {
    print_leg4_sample("rss_delta", m.rss, "MiB");
    print_leg4_sample("csr_latency", m.latency, "ms");
    print_leg4_sample("seal_overhead", m.seal, "ms");
}

/* ------------------------------------------------------ canary evidence ---
 * probes.canary: for each Canary-kind capability, RUN the real subsystem and
 * independently verify a SHA-bound artifact it persisted on disk. A broken
 * subsystem (or a receipt that does not re-hash) returns false, so the
 * capability stays NoData; nothing is ever promoted from a symbol name. */

/* Scratch root under the approved /tmp/opencode. Removed on scope exit. */
struct CliTempDir {
    fs::path path;

    explicit CliTempDir(const char* tag) {
        path = fs::path("/tmp/opencode") /
               ("cli_canary_" + std::string(tag) + "_" + std::to_string(::getpid()));
        std::error_code ec;
        fs::remove_all(path, ec);
        fs::create_directories(path, ec);
    }
    ~CliTempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
    CliTempDir(const CliTempDir&) = delete;
    CliTempDir& operator=(const CliTempDir&) = delete;
};

/* The path journal_recover would archive a RED journal to, without touching
 * the filesystem. Mirrors unique_quarantine_path() in
 * src/kg/tesseract_root.cpp:2846: <journal>.divergent-<UTC stamp>, with -N on
 * collision. Dry-run needs it because recovery is invoked with quarantine
 * disabled, so the library never computes the destination itself. */
std::string utc_stamp_now() {
    const std::time_t now = std::time(nullptr);
    std::tm tm{};
#if defined(_WIN32)
    gmtime_s(&tm, &now);
#else
    gmtime_r(&now, &tm);
#endif
    char buf[32] = {};
    std::strftime(buf, sizeof(buf), "%Y%m%dT%H%M%SZ", &tm);
    return buf;
}

std::string would_be_quarantine_path(const std::string& journal_path) {
    const std::string base = journal_path + ".divergent-" + utc_stamp_now();
    std::string candidate = base;
    for (int i = 1; i < 1000; ++i) {
        std::error_code ec;
        if (!fs::exists(candidate, ec)) return candidate;
        candidate = base + "-" + std::to_string(i);
    }
    return base + "-" + std::to_string(::getpid());
}

/* Re-read a persisted `{ "receipt_sha256": "<64hex>", <body> }` file and
 * recompute SHA-256 over the exact body. A truncated or edited receipt fails. */
bool verify_sha_bound_receipt(const fs::path& receipt_path) {
    std::string text;
    if (!read_file_text(receipt_path, text)) return false;
    const std::string key = "\"receipt_sha256\":\"";
    const size_t key_pos = text.find(key);
    if (key_pos == std::string::npos) return false;
    const size_t sha_start = key_pos + key.size();
    const size_t sha_end   = text.find('"', sha_start);
    if (sha_end == std::string::npos || sha_end - sha_start != 64) return false;
    const std::string declared = text.substr(sha_start, sha_end - sha_start);
    const size_t comma = text.find(',', sha_end);
    const size_t close = text.rfind('}');
    if (comma == std::string::npos || close == std::string::npos || close <= comma) {
        return false;
    }
    const std::string body = text.substr(comma + 1, close - comma - 1);
    return cyber::core::sha256_hex(body) == declared;
}

/* upgrade.self: run the real replay leg (cycles -> chain replay -> state
 * persistence -> receipt) in scratch, then re-hash the receipt from disk. */
bool canary_upgrade_self() {
    CliTempDir tmp("upgrade");
    UpgradeState state;
    if (!ensure_upgrade_state(tmp.path, state)) return false;
    append_cycles(state, 2, 0);
    if (!replay_cycles(state.cycles).ok) return false;
    if (!save_upgrade_state(tmp.path, state)) return false;

    std::string receipt_sha;
    fs::path receipt_path;
    if (!write_upgrade_receipt(tmp.path, "canary", "ACCEPTED", "{\"cycles\":2}",
                              receipt_sha, receipt_path)) {
        return false;
    }
    if (receipt_sha.size() != 64 || !verify_sha_bound_receipt(receipt_path)) {
        return false;
    }
    UpgradeState reloaded;
    if (!load_upgrade_state(tmp.path, reloaded) || reloaded.cycles.size() != 2 ||
        !replay_cycles(reloaded.cycles).ok) {
        return false;
    }
    cyber::capability::record_upgrade_canary(true, receipt_sha);
    return true;
}

/* kg.transfer_ledger: write a real ledger row, drive the satellite promotion
 * gate over it, then reopen the ledger from disk and recompute its clearance
 * SHA + canonical ledger SHA. */
bool canary_transfer_ledger() {
    CliTempDir tmp("transfer");
    const std::string source =
        "clean room reference payload line that is long enough to transfer\n";
    const std::string target =
        "clean room target payload line that is long enough to transfer\n";
    const std::string ledger_db = (tmp.path / "transfer.db").string();
    const std::string transfer_id = "TR-CANARY-1";

    {
        cyber::kg::TransferLedger ledger(ledger_db);
        cyber::kg::TransferRow row;
        row.transfer_id            = transfer_id;
        row.source_repo            = fs::current_path().string();
        row.source_path            = (tmp.path / "reference.txt").string();
        row.source_commit          = cyber::core::sha256_hex(source).substr(0, 40);
        row.source_license         = "Owner-Authorized";
        row.source_sha256          = cyber::core::sha256_hex(source);
        row.concept_summary        = "self-check transfer-ledger canary";
        row.target_plan            = "PLAN-30";
        row.target_path            = (tmp.path / "target.txt").string();
        row.operator_authorization = "owner-authorization:canary";
        row.reviewer_plane         = "capability-canary";
        row.verdict                = "authorized-copy";
        row.copied_lines           = 1;
        row.longest_copied_run     = cyber::kg::longest_copied_run(source, target);
        row.timestamp              = cyber::core::now_ns();
        row.clearance_sha256       = cyber::kg::compute_clearance_sha256(row);
        ledger.add(row);
    }

    cyber::net_search::SatelliteTransferRequest request;
    request.satellite_name   = fs::current_path().filename().string();
    request.reference_source = source;
    request.clean_room_target = target;
    request.clearance_sha64  = cyber::core::sha256_hex(target);
    request.cpb_treatment    = 1.0;
    request.cpb_control      = 0.0;

    cyber::net_search::SatelliteTransferVerdict verdict;
    {
        cyber::kg::TransferLedger ledger(ledger_db);
        verdict = check_satellite_transfer_with_ledger(request, ledger, transfer_id,
                                                      "Owner-Authorized");
    }
    if (!verdict.approved || verdict.code != "OK" ||
        verdict.detail.find("receipt=") == std::string::npos) {
        return false;
    }

    std::string ledger_receipt;
    {
        cyber::kg::TransferLedger ledger(ledger_db);
        const auto persisted = ledger.get(transfer_id);
        if (!persisted.has_value()) return false;
        if (cyber::kg::compute_clearance_sha256(*persisted) !=
            persisted->clearance_sha256) {
            return false;
        }
        const std::string ledger_sha = ledger.sha256_hex();
        if (ledger_sha.size() != 64) return false;
        const std::string block = cyber::kg::receipt_transfer_block(*persisted);
        if (block.empty()) return false;
        /* Receipt over the persisted row + canonical ledger state, not a bool. */
        ledger_receipt = cyber::core::sha256_hex(
            block + "\n" + persisted->clearance_sha256 + "\n" + ledger_sha);
    }
    cyber::capability::record_transfer_check_canary(true, ledger_receipt);
    return true;
}

/* cognitive.generative_discovery: run one real propose -> verify -> archive ->
 * retrain round, persist a SHA-bound receipt over the exact observed counters,
 * then re-read and re-hash it. */
bool canary_generative_discovery() {
    CliTempDir tmp("generative");
    if (cyber::modellab::seed_expression_corpus().empty()) return false;

    cyber::modellab::LoopConfig cfg;
    cfg.spec.family = cyber::modellab::ModelFamily::TransformerDecoder;
    cfg.spec.layers = 1;
    cfg.spec.width  = 4;
    cfg.spec.heads  = 1;
    cfg.spec.context = 8;
    cfg.spec.vocab   = cyber::modellab::grammar::vocab_size();
    cfg.spec.seed    = 0xC1BE2026ULL;
    cfg.seed         = 0xC1BE2026ULL;

    const cyber::modellab::LoopReport rep =
        cyber::modellab::run_propose_verify_learn(cfg);
    if (rep.proposed == 0) return false;
    size_t archived = 0;
    for (const auto& record : rep.records) {
        if (record.archived) ++archived;
    }

    const std::string body =
        "{\"archived\":" + std::to_string(archived) +
        ",\"certified\":" + std::to_string(rep.certified) +
        ",\"invariant_checked\":" + std::to_string(rep.invariant_checked) +
        ",\"proposed\":" + std::to_string(rep.proposed) +
        ",\"quarantined\":" + std::to_string(rep.quarantined) +
        ",\"rejected\":" + std::to_string(rep.rejected) +
        ",\"verdict\":\"" + rep.verdict + "\"}";
    const std::string sha = cyber::core::sha256_hex(body);
    const fs::path receipt_path = tmp.path / ("generative-" + sha.substr(0, 16) + ".json");
    if (!write_file_text(receipt_path, "{\"receipt_sha256\":\"" + sha + "\"," + body + "}")) {
        return false;
    }
    if (!verify_sha_bound_receipt(receipt_path)) return false;

    cyber::capability::record_generative_discovery_canary(true, false, sha);
    return true;
}

/* ctl.autonomous_pipeline.run_cycle: drive one real 7-phase cycle on a tiny
 * scratch repo through the shipped AutonomousPipeline (in-process synthesizer,
 * no provider), then independently verify what it persisted: the SHA-chained
 * receipts in the WAL, each receipt's row hash, and the pushed telemetry
 * frame. A cycle that seals nothing proves nothing and leaves the entry
 * NoData. */
/* Silences stdout/stderr at the file-descriptor level for the duration of a
 * canary: the pipeline writes through std::printf (not only std::cout), so a
 * stream-buffer swap would leak its lines into self-check --json. */
struct ScopedStdioSilence {
    int saved_out = -1;
    int saved_err = -1;

    ScopedStdioSilence() {
        std::cout.flush();
        std::cerr.flush();
        std::fflush(stdout);
        std::fflush(stderr);
        saved_out = ::dup(STDOUT_FILENO);
        saved_err = ::dup(STDERR_FILENO);
        const int devnull = ::open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            ::dup2(devnull, STDOUT_FILENO);
            ::dup2(devnull, STDERR_FILENO);
            ::close(devnull);
        }
    }
    ~ScopedStdioSilence() {
        std::cout.flush();
        std::cerr.flush();
        std::fflush(stdout);
        std::fflush(stderr);
        if (saved_out >= 0) {
            ::dup2(saved_out, STDOUT_FILENO);
            ::close(saved_out);
        }
        if (saved_err >= 0) {
            ::dup2(saved_err, STDERR_FILENO);
            ::close(saved_err);
        }
    }
    ScopedStdioSilence(const ScopedStdioSilence&) = delete;
    ScopedStdioSilence& operator=(const ScopedStdioSilence&) = delete;
};

/* Documented synthesizer prior. No PRM is measured in this build: the value is
 * only ever carried as MODEL:synthesizer-prior(prior=...) with zero ranking
 * contribution, never as a bare measured-looking score (AUDIT-1 finding 6). */
constexpr double kUnmeasuredPrmPrior = 0.95;

std::vector<cyber::metrology::AxisSamples> canary_tost_axes() {
    cyber::metrology::AxisSamples perf;
    perf.axis_name = "throughput_ops";
    perf.baseline  = {100.0, 101.0, 99.5, 100.5, 100.2, 99.8, 100.1, 100.4};
    perf.candidate = {115.0, 116.2, 114.8, 115.5, 115.1, 114.9, 115.3, 115.6};
    perf.mde = 0.05;
    perf.higher_is_better = true;
    perf.is_target_axis = true;
    cyber::metrology::AxisSamples mem;
    mem.axis_name = "rss_overhead_mib";
    mem.baseline  = {20.0, 20.1, 19.9, 20.0, 20.05, 19.95, 20.0, 20.02};
    mem.candidate = {20.0, 20.05, 19.98, 20.01, 20.0, 19.97, 20.02, 20.0};
    mem.mde = 0.50;
    mem.higher_is_better = false;
    return {perf, mem};
}

bool canary_autonomous_pipeline() {
    using namespace cyber::pipeline;
    CliTempDir tmp("pipeline");
    const fs::path repo = tmp.path / "repo";
    std::error_code ec;
    fs::create_directories(repo / "src", ec);
    fs::create_directories(repo / "tests", ec);
    fs::create_directories(repo / "mut_work", ec);
    fs::create_directories(repo / ".cyber", ec);

    const std::string baseline_src =
        "#include <cassert>\n#include <cstdint>\n"
        "int64_t safe_accumulate(int64_t a, int64_t b, int64_t limit) {\n"
        "    assert(limit > 0);\n    int64_t sum = a + b;\n"
        "    if (sum > limit) {\n        return -1;\n    }\n    return sum;\n}\n";
    const std::string patched_src =
        "#include <cassert>\n#include <cstdint>\n"
        "int64_t safe_accumulate(int64_t a, int64_t b, int64_t limit) {\n"
        "    assert(limit > 0);\n    int64_t total = a + b;\n"
        "    if (total > limit) {\n        return -1;\n    }\n    return total;\n}\n";
    const std::string oracle_test =
        "#include <cstdint>\n"
        "int64_t safe_accumulate(int64_t a, int64_t b, int64_t limit);\n"
        "int main() {\n"
        "    if (safe_accumulate(3, 4, 10) != 7) return 1;\n"
        "    if (safe_accumulate(8, 5, 10) != -1) return 2;\n"
        "    if (safe_accumulate(5, 5, 10) != 10) return 3;\n"
        "    if (safe_accumulate(10, 1, 10) != -1) return 4;\n"
        "    if (safe_accumulate(2, 7, 10) != 9) return 5;\n"
        "    return 0;\n}\n";
    const fs::path oracle_path = repo / "tests/test_math_ops.cpp";
    if (!write_file_text(repo / "src/math_ops.cpp", baseline_src) ||
        !write_file_text(oracle_path, oracle_test)) {
        return false;
    }
    const fs::path build_dir = self_exe_dir();
    std::error_code bench_ec;
    fs::create_directories(repo / "build", bench_ec);
    fs::copy_file(build_dir / "libcyber_harness.so", repo / "build/libcyber_harness.so",
                  fs::copy_options::overwrite_existing, bench_ec);
    if (bench_ec) return false;
    if (!write_file_text(repo / "build/test-status.json", "{\"status\":\"pass\"}\n")) {
        return false;
    }

    alignas(64) CyberSpscRing ring{};
    ring.head.store(0, std::memory_order_relaxed);
    ring.tail.store(0, std::memory_order_relaxed);

    PipelineConfig cfg;
    cfg.repo_root             = repo.string();
    cfg.db_path               = (repo / ".cyber/cyber.db").string();
    cfg.project_id            = "self_check_canary";
    cfg.model_id              = "gemma-4-e4b";
    cfg.producer_family       = "family_synth_a";
    cfg.judge_family          = "family_judge_b";
    cfg.protected_oracle_paths = {oracle_path.string()};
    /* The pipeline token budget is the live model window's usable partition,
     * never a literal. Resolve the canary model's row through the same
     * ctxm::LimitRegistry the operator surfaces use, publish the window +
     * output reserve to the pipeline, and leave token_budget at 0 so
     * resolved_token_budget() derives it (window - reserve). An unregistered
     * model keeps the policy-default window with its typed NODATA. */
    {
        cyber::ctxm::LimitRegistry canary_limits;
        const cyber::ctxm::ProviderLimit canary_row =
            canary_limits.limit("local", cfg.model_id);
        const uint32_t canary_window = static_cast<uint32_t>(
            std::min<uint64_t>(canary_row.window_tokens, UINT32_MAX));
        cfg.apply_provider_window(canary_row.window_tokens,
                                  cyber::ctxm::brainfog_output_reserve(canary_window));
        if (canary_row.nodata_reason == "NODATA:window-unknown") {
            cfg.provider_context_nodata = canary_row.nodata_reason;
        }
        cfg.token_budget = 0; /* derive: resolved_token_budget() */
    }
    cfg.min_mutation_kill_rate = 0.85;
    cfg.telemetry_ring        = &ring;
    cfg.git_rev               = std::string(40, 'a');
    cfg.producer_sha256       = std::string(64, 'b');
    cfg.build_dir             = (repo / "build").string();

    AutonomousPipeline pipeline(cfg);

    CycleRequest req;
    req.plan_id = "PLAN-CANARY";
    req.target_file = "src/math_ops.cpp";
    req.target_symbol = "safe_accumulate";
    req.pillar = "core";
    req.compile_cmd_template =
        "g++ -std=c++23 -O2 {SRC} " + oracle_path.string() + " -o {BIN} 2>/dev/null";
    req.test_cmd_template = "{BIN}";
    req.mutation_work_dir = (repo / "mut_work").string();
    req.changed_lines = {5, 6};
    req.tost_axes = canary_tost_axes();
    req.synthesizer = [patched_src](const cyber::kg::CognitivePacket&,
                                    const std::string&) {
        std::vector<SynthesisCandidateInput> candidates;
        SynthesisCandidateInput candidate;
        candidate.candidate_id = "canary_candidate";
        candidate.think_tokens = {"probe"};
        candidate.code_tokens = {
            "int64_t total = a + b; if (total > limit) { return -1; } return total;"};
        candidate.hunks = {{"src/math_ops.cpp", 5, 9, "int64_t total = a + b;"}};
        candidate.allowed_start_line = 3;
        candidate.allowed_end_line = 10;
        candidate.full_patched_file = patched_src;
        /* MODEL:synthesizer-prior(prior=0.95) - no PRM is measured in this
         * build, so this is a documented prior, never a measurement. The
         * pipeline types it and gives it ZERO ranking contribution until
         * prm_measured is set from a real measurement (AUDIT-1 finding 6).
         * The canary asserts that typing on the emitted P4 receipt. */
        candidate.prm_score = kUnmeasuredPrmPrior;
        candidate.reasoning_trace = "self-check canary prm=MODEL:synthesizer-prior(prior=0.95)"
                                    " ranking_contribution=0";
        candidates.push_back(std::move(candidate));
        return candidates;
    };

    CycleResult result;
    bool threw = false;
    {
        ScopedStdioSilence silence;
        try {
            result = pipeline.run_cycle(req);
        } catch (...) {
            threw = true;
        }
    }
    if (threw || result.cycle_receipts.empty()) return false;

    std::string chain_error;
    if (!pipeline.verify_receipt_chain(&chain_error)) return false;

    /* PRM cut-wire: the P4 receipt must type the synthesizer prior as
     * MODEL/NODATA with a ZERO ranking contribution. A bare measured-looking
     * score (state MEASURED, or a non-zero ranking value) fails the canary. */
    {
        bool prm_typed = false;
        for (const ReceiptV2& receipt : result.cycle_receipts) {
            if (receipt.phase != "P4") continue;
            for (const ReceiptMetric& metric : receipt.metrics) {
                if (metric.metric != "synth.prm_score") continue;
                const bool typed_state =
                    metric.state.rfind("MODEL:", 0) == 0 || metric.state.rfind("NODATA:", 0) == 0;
                const bool zero_ranking = metric.stat.has_value() && *metric.stat == 0.0;
                if (!typed_state || !zero_ranking) return false;
                std::cerr << "canary prm_state=" << metric.state
                          << " ranking_contribution=" << (metric.stat.has_value() ? *metric.stat : -1.0)
                          << "\n";
                prm_typed = true;
            }
        }
        if (!prm_typed) return false;
    }

    /* Each emitted receipt must exist as a persisted WAL event whose stored
     * event_sha256 is exactly the receipt's own hash. */
    {
        auto reader = pipeline.wal().open_reader();
        for (const ReceiptV2& receipt : result.cycle_receipts) {
            std::vector<std::vector<std::string>> rows;
            std::string query_error;
            const std::string sql =
                "SELECT event_sha256 FROM events WHERE event_id='" + receipt.receipt_id + "';";
            if (reader.query_rows(sql, rows, &query_error) != SQLITE_OK ||
                rows.size() != 1 || rows[0].size() != 1 ||
                rows[0][0] != receipt.receipt_sha256) {
                return false;
            }
        }
    }
    if (ring.head.load(std::memory_order_acquire) == 0) return false;

    /* Receipt over the exact SHA-chained cycle receipts verified above. */
    std::string chain_body;
    for (const ReceiptV2& receipt : result.cycle_receipts) {
        chain_body += receipt.receipt_id + ":" + receipt.receipt_sha256 + "\n";
    }
    cyber::capability::record_pipeline_canary(true, true,
                                              cyber::core::sha256_hex(chain_body));
    return true;
}

bool canary_evidence(const std::string& id) {
    if (id == "upgrade.self")                  return canary_upgrade_self();
    if (id == "kg.transfer_ledger")            return canary_transfer_ledger();
    if (id == "cognitive.generative_discovery") return canary_generative_discovery();
    if (id == "ctl.autonomous_pipeline.run_cycle") return canary_autonomous_pipeline();
    return false;
}

/* ---------------------------------------------------------- goals baseline ---
 * The durable GoalStore is the conductor's baseline. These commands make it
 * manageable from a clean start: import a TSV baseline, inspect it, or archive
 * the current store to the system trash and re-import. Nothing here ever
 * deletes a store: reset only moves it to the XDG trash via safefs. */

std::string goal_effective_state(const cyber::meta::Goal& g) {
    if (g.state == cyber::meta::GoalState::Retired) return "retired";
    if (g.parked) return "parked";
    return "active";
}

std::string goal_reason(const cyber::meta::Goal& g) {
    if (!g.retire_reason.empty()) return g.retire_reason;
    if (!g.park_reason.empty()) return g.park_reason;
    if (!g.candidate_nodata.empty()) return g.candidate_nodata;
    return "-";
}

/* Copies `tsv` to a path with duplicate goal ids removed (first wins) and
 * reports the path to import. The original file is returned unchanged when it
 * has no duplicates. */
bool dedupe_goals_tsv(const std::string& tsv, const std::string& db,
                     std::string& effective, size_t& dropped, std::string& err) {
    std::ifstream in(tsv);
    if (!in) {
        err = "unreadable:" + tsv;
        return false;
    }
    std::set<std::string> seen;
    std::ostringstream kept;
    std::string line;
    dropped = 0;
    while (std::getline(in, line)) {
        if (line.empty() || line[0] == '#') {
            kept << line << '\n';
            continue;
        }
        const size_t tab = line.find('\t');
        const std::string id = line.substr(0, tab);
        if (!seen.insert(id).second) {
            ++dropped;
            continue;
        }
        kept << line << '\n';
    }
    if (dropped == 0) {
        effective = tsv;
        return true;
    }
    effective = db + ".import.tsv";
    if (!write_file_text(effective, kept.str())) {
        err = "unwritable:" + effective;
        return false;
    }
    return true;
}

enum class RetireVerdict { Keep, Retire, Unavailable };

/* Never retires on a guess: only a completed oracle resolution that returns
 * NoOracle retires a goal. A missing target file is a definite failure; an
 * empty target or unavailable oracle infrastructure is typed NODATA and the
 * goal stays active. */
RetireVerdict check_goal_target(const cyber::meta::Goal& g, const std::string& repo_root,
                                std::string& reason) {
    reason.clear();
    if (g.target_file.empty() || g.target_symbol.empty()) {
        reason = "NODATA:retire-check-unavailable:" +
                 std::string(g.target_file.empty() ? "no-target-file" : "no-target-symbol");
        return RetireVerdict::Unavailable;
    }
    std::error_code ec;
    fs::path file(g.target_file);
    if (file.is_relative()) file = fs::path(repo_root) / file;
    if (!fs::is_regular_file(file, ec)) {
        reason = "NODATA:target-file-missing:" + g.target_file;
        return RetireVerdict::Retire;
    }
    cyber::oracle::OracleOptions options;
    options.repo_root = repo_root;
    /* Retire only when the whole candidate set is unresolvable. The dispatch
     * path ranks candidate_symbols, so checking just the bare target symbol
     * could retire a goal whose sibling candidate is drivable. */
    std::vector<std::string> symbols = g.candidate_symbols;
    if (symbols.empty()) symbols.push_back(g.target_symbol);
    const auto scores =
        cyber::oracle::suggest_target(symbols, g.target_file, options);
    if (scores.empty()) {
        reason = "NODATA:retire-check-unavailable:no-oracle-score";
        return RetireVerdict::Unavailable;
    }
    const cyber::oracle::OracleScore& s = scores.front();
    if (s.tier != cyber::oracle::OracleTier::NoOracle) return RetireVerdict::Keep;
    /* Infrastructure failures are not evidence that the target is dead. */
    if (s.reason.find("verifier-unavailable") != std::string::npos ||
        s.reason.find("scratch-dir-unusable") != std::string::npos) {
        reason = "NODATA:retire-check-unavailable:" + s.reason;
        return RetireVerdict::Unavailable;
    }
    reason = s.reason.empty() ? ("NODATA:no-oracle:" + g.target_symbol) : s.reason;
    return RetireVerdict::Retire;
}

struct GoalsImportSummary {
    size_t imported = 0;
    size_t deduped = 0;
    size_t retired = 0;
    size_t active = 0;
    size_t unchecked = 0;
};

bool import_goals(const std::string& db, const std::string& tsv,
                  const std::string& repo_root, GoalsImportSummary& out,
                  std::string& err, bool retire_check = true) {
    std::error_code ec;
    const fs::path db_path(db);
    if (db_path.has_parent_path()) fs::create_directories(db_path.parent_path(), ec);

    std::string effective;
    size_t dropped = 0;
    if (!dedupe_goals_tsv(tsv, db, effective, dropped, err)) return false;
    out.deduped = dropped;

    bool ok = false;
    {
        cyber::meta::GoalStore store(db);
        cyber::meta::WorldState state;
        ok = store.open(&err) && store.import_tsv(effective, &err, repo_root) &&
             store.load(state, &err);
        if (ok) {
            for (auto& g : state.goals) {
                if (!retire_check) {
                    if (g.state == cyber::meta::GoalState::Active) ++out.active;
                    continue;
                }
                std::string reason;
                switch (check_goal_target(g, repo_root, reason)) {
                    case RetireVerdict::Retire:
                        g.state = cyber::meta::GoalState::Retired;
                        g.retire_reason = reason;
                        g.parked = false;
                        g.park_reason.clear();
                        g.updated_ns = cyber::core::now_ns();
                        ++out.retired;
                        break;
                    case RetireVerdict::Unavailable:
                        if (g.candidate_nodata.empty()) g.candidate_nodata = reason;
                        else g.candidate_nodata += "\n" + reason;
                        ++out.unchecked;
                        break;
                    case RetireVerdict::Keep:
                        break;
                }
                if (g.state == cyber::meta::GoalState::Active) ++out.active;
            }
            out.imported = state.goals.size();
            ok = store.save(state, &err);
        }
    }
    if (effective != tsv) fs::remove(effective, ec);
    return ok;
}

/* Moves the goals DB (and any WAL sidecars) to the system trash. Refuses
 * rather than deleting when the trash is unavailable. */
bool archive_goals_db(const std::string& db, std::string& err) {
    std::error_code ec;
    /* Close a live connection first so SQLite checkpoints and folds the WAL
     * back into the main database before it is moved. */
    if (fs::exists(db, ec)) {
        cyber::meta::GoalStore store(db);
        std::string why;
        (void)store.open(&why);
        (void)store.close();
    }
    bool any = false;
    for (const char* suffix : {"-wal", "-shm", ""}) {
        const fs::path path = db + suffix;
        if (!fs::exists(path, ec)) continue;
        const cyber::safefs::TrashResult tr = cyber::safefs::safe_remove(path);
        if (!tr.ok) {
            err = "archive-refused:" + path.string() + ":" +
                  (tr.reason.empty() ? tr.action : tr.reason);
            return false;
        }
        std::cout << "archived " << path.string() << " -> " << tr.trashed_path << "\n";
        any = true;
    }
    if (!any) std::cout << "archived none: no goals db at " << db << "\n";
    return true;
}

int goals_list(const std::string& db, const std::string& filter) {
    std::error_code ec;
    if (!fs::exists(db, ec)) {
        std::cerr << "goals list: NODATA:store-missing:" << db << "\n";
        return 3;
    }
    cyber::meta::GoalStore store(db);
    std::string err;
    if (!store.open(&err)) {
        std::cerr << "goals list: " << err << "\n";
        return 2;
    }
    cyber::meta::WorldState state;
    if (!store.load(state, &err)) {
        std::cerr << "goals list: " << err << "\n";
        return 2;
    }
    size_t shown = 0;
    for (const cyber::meta::Goal& g : state.goals) {
        const std::string st = goal_effective_state(g);
        if (!filter.empty() && st != filter) continue;
        std::cout << g.id << '\t' << st << '\t'
                  << (g.target_file.empty() ? "-" : g.target_file) << '\t'
                  << (g.target_symbol.empty() ? "-" : g.target_symbol) << '\t'
                  << goal_reason(g) << "\n";
        ++shown;
    }
    if (shown == 0) {
        std::cout << "NODATA:no-goals" << (filter.empty() ? "" : ":" + filter) << "\n";
    }
    return 0;
}

int run_goals(int argc, char** argv) {
    const std::string sub = (argc >= 3) ? argv[2] : std::string();
    std::string db = ".cyber/goals.db";
    std::string tsv = ".cyber/goals.v2.tsv";
    std::string state_filter;
    bool retire_check = true;
    for (int i = 3; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--db" && i + 1 < argc) db = argv[++i];
        else if (a == "--tsv" && i + 1 < argc) tsv = argv[++i];
        else if (a == "--state" && i + 1 < argc) state_filter = argv[++i];
        else if (a == "--no-retire-check") retire_check = false;
        else {
            std::cerr << "goals: unknown argument " << a << "\n";
            return 1;
        }
    }
    if (sub == "list") {
        if (!state_filter.empty() && state_filter != "active" &&
            state_filter != "retired" && state_filter != "parked") {
            std::cerr << "goals list: --state must be active|retired|parked\n";
            return 1;
        }
        return goals_list(db, state_filter);
    }
    if (sub == "import" || sub == "reset") {
        std::error_code ec;
        if (!fs::is_regular_file(tsv, ec)) {
            std::cerr << "goals " << sub << ": NODATA:tsv-missing:" << tsv << "\n";
            return 3;
        }
        if (sub == "reset") {
            std::string err;
            if (!archive_goals_db(db, err)) {
                std::cerr << "goals reset: " << err << "\n";
                return 3;
            }
        }
        GoalsImportSummary summary;
        std::string err;
        if (!import_goals(db, tsv, ".", summary, err, retire_check)) {
            std::cerr << "goals " << sub << ": import-failed:" << err << "\n";
            return 2;
        }
        std::cout << "goals " << sub << " imported=" << summary.imported
                  << " active=" << summary.active
                  << " retired=" << summary.retired
                  << " retire_check_unavailable=" << summary.unchecked
                  << " deduped=" << summary.deduped
                  << " db=" << db << "\n";
        return 0;
    }
    std::cerr << "Usage: cyber goals import --tsv <file> [--db <path>]\n"
              << "       cyber goals list [--db <path>] [--state active|retired|parked]\n"
              << "       cyber goals reset [--db <path>] [--tsv <file>]\n";
    return 1;
}

/* ------------------------------------------------ attest (U40) --- */

/* Bounded child capture through posix_spawn: argv is exec'd directly (no
 * shell), stdout+stderr share one pipe, and a child that outlives the deadline
 * is SIGKILLed so a hostile repository can never hang the CLI. */
struct SpawnCapture {
    int         rc{-1};
    bool        spawn_failed{false};
    bool        timed_out{false};
    std::string out;
};

SpawnCapture spawn_capture(
    const std::vector<std::string>& argv, uint32_t timeout_ms,
    const std::vector<std::pair<std::string, std::string>>& env_overrides = {}) {
    SpawnCapture result;
    if (argv.empty()) {
        result.spawn_failed = true;
        return result;
    }
    int fds[2];
    if (::pipe(fds) != 0) {
        result.spawn_failed = true;
        return result;
    }
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, fds[1], STDOUT_FILENO);
    posix_spawn_file_actions_adddup2(&actions, fds[1], STDERR_FILENO);
    posix_spawn_file_actions_addclose(&actions, fds[0]);
    posix_spawn_file_actions_addclose(&actions, fds[1]);

    std::vector<std::string> argv_owned = argv;
    std::vector<char*> child_argv;
    for (std::string& a : argv_owned) child_argv.push_back(a.data());
    child_argv.push_back(nullptr);

    std::vector<std::string> env_owned;
    for (const auto& [key, value] : env_overrides) {
        env_owned.push_back(key + "=" + value);
    }
    std::vector<char*> child_env;
    for (char** e = environ; e != nullptr && *e != nullptr; ++e) {
        const std::string_view entry(*e);
        /* Zero-trust: inherited SKIP_* escape hatches are dropped. Explicit
         * env_overrides below remain the documented in-code opt-in. */
        if (cyber::childenv::is_stripped(entry)) continue;
        bool overridden = false;
        for (const auto& [key, value] : env_overrides) {
            (void)value;
            if (entry.size() > key.size() && entry.compare(0, key.size(), key) == 0 &&
                entry[key.size()] == '=') {
                overridden = true;
                break;
            }
        }
        if (!overridden) child_env.push_back(*e);
    }
    for (std::string& e : env_owned) child_env.push_back(e.data());
    child_env.push_back(nullptr);

    pid_t pid = -1;
    const int spawn_rc = posix_spawnp(&pid, child_argv[0], &actions, nullptr,
                                     child_argv.data(), child_env.data());
    posix_spawn_file_actions_destroy(&actions);
    ::close(fds[1]);
    if (spawn_rc != 0) {
        ::close(fds[0]);
        result.spawn_failed = true;
        result.rc = spawn_rc;
        return result;
    }

    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(timeout_ms);
    char buf[8192];
    for (;;) {
        int wait_ms = -1;
        if (timeout_ms > 0) {
            const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                                  deadline - std::chrono::steady_clock::now())
                                  .count();
            if (left <= 0) {
                result.timed_out = true;
                ::kill(pid, SIGKILL);
                break;
            }
            wait_ms = static_cast<int>(left);
        }
        pollfd p{fds[0], POLLIN, 0};
        const int polled = ::poll(&p, 1, wait_ms);
        if (polled == 0) {
            result.timed_out = true;
            ::kill(pid, SIGKILL);
            break;
        }
        if (polled < 0) {
            if (errno == EINTR) continue;
            break;
        }
        const ssize_t n = ::read(fds[0], buf, sizeof buf);
        if (n > 0) {
            if (result.out.size() < (4u << 20)) result.out.append(buf, static_cast<std::size_t>(n));
        } else if (n == 0) {
            break;
        } else if (errno != EINTR) {
            break;
        }
    }
    ::close(fds[0]);

    int status = 0;
    while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    if (result.timed_out) result.rc = 124;
    else if (WIFEXITED(status)) result.rc = WEXITSTATUS(status);
    else if (WIFSIGNALED(status)) result.rc = 128 + WTERMSIG(status);
    return result;
}

std::string attest_trim(std::string s) {
    const auto not_space = [](unsigned char c) { return std::isspace(c) == 0; };
    s.erase(s.begin(), std::find_if(s.begin(), s.end(), not_space));
    s.erase(std::find_if(s.rbegin(), s.rend(), not_space).base(), s.end());
    return s;
}

/* ---- information-gain forager adapters (chat prompt assembly) -------------
 * Enumerate REAL candidate context sources for the forager. Every adapter is
 * best-effort and typed: an unavailable adapter contributes a typed
 * unavailable source (never an empty success), and the forager owns the
 * decision of what is worth its token cost.
 */
bool forage_read_excerpt(const fs::path& path, std::string& out,
                         std::size_t max_bytes = 16384) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    out.resize(max_bytes);
    in.read(out.data(), static_cast<std::streamsize>(max_bytes));
    out.resize(static_cast<std::size_t>(in.gcount()));
    return true;
}

std::vector<cyber::context::ForageSource> enumerate_forage_sources(
    std::string_view task, const fs::path& repo_root,
    const std::string& workspace_db, const std::string& mag_json) {
    std::vector<cyber::context::ForageSource> out;
    const std::vector<std::string> ids = cyber::context::task_identifiers(task);
    if (ids.empty()) return out;

    std::error_code ec;
    /* 1. workspace-index symbol hits for the task identifiers. */
    if (!workspace_db.empty() && fs::exists(workspace_db, ec)) {
        try {
            cyber::workspace::WorkspaceIndexer index(workspace_db);
            for (const std::string& id : ids) {
                for (const cyber::workspace::QueryHit& hit : index.query_name(id, 4)) {
                    cyber::context::ForageSource source;
                    source.id          = "ws:" + hit.symbol_uid;
                    source.kind        = cyber::context::ForageKind::WorkspaceSymbol;
                    source.identifiers = {id};
                    source.targets     = {hit.qname};
                    source.tags        = {"workspace", hit.kind.empty() ? "symbol" : hit.kind};
                    source.text = hit.qname + " [" + hit.kind + "] " + hit.file + ":" +
                                  std::to_string(hit.line);
                    out.push_back(std::move(source));
                }
            }
        } catch (...) {
            cyber::context::ForageSource source;
            source.id            = "ws:unavailable";
            source.kind          = cyber::context::ForageKind::WorkspaceSymbol;
            source.available     = false;
            source.nodata_reason = "NODATA:workspace-index-unreadable";
            out.push_back(std::move(source));
        }
    }

    /* 2. KG neighbour nodes of matching MAG nodes. */
    if (!mag_json.empty() && fs::exists(mag_json, ec)) {
        std::string text;
        if (read_file_text(mag_json, text)) {
            std::string err;
            const cyber::arch::MacroArchGraph graph =
                cyber::arch::MacroArchGraph::from_json(text, &err);
            if (err.empty() && !graph.empty()) {
                std::set<std::string> seen;
                for (const std::string& id : ids) {
                    for (const cyber::arch::Node* node : graph.nodes()) {
                        if (node->id.find(id) == std::string::npos &&
                            node->name.find(id) == std::string::npos) {
                            continue;
                        }
                        for (const bool outgoing : {true, false}) {
                            for (const cyber::arch::Edge* edge :
                                 graph.edges_of(node->id, outgoing)) {
                                const std::string& other = outgoing ? edge->to : edge->from;
                                if (!seen.insert(other).second) continue;
                                cyber::context::ForageSource source;
                                source.id          = "kg:" + other;
                                source.kind        = cyber::context::ForageKind::KgNeighbour;
                                source.identifiers = {id};
                                source.targets     = {other};
                                source.tags = {"kg", cyber::arch::to_string(edge->kind)};
                                source.text = other;
                                out.push_back(std::move(source));
                            }
                        }
                    }
                }
            }
        }
    }

    /* 3. recent git diff paths and 4. bounded excerpts of those files. */
    const SpawnCapture diff = spawn_capture(
        {"git", "-C", repo_root.string(), "diff", "--name-only", "HEAD"}, 10000);
    if (diff.spawn_failed || diff.timed_out || diff.rc != 0) {
        cyber::context::ForageSource source;
        source.id   = "git:unavailable";
        source.kind = cyber::context::ForageKind::GitDiff;
        source.available = false;
        source.nodata_reason = diff.timed_out     ? "NODATA:git-timeout"
                               : diff.spawn_failed ? "NODATA:git-unavailable"
                                                   : "NODATA:git-diff-failed";
        out.push_back(std::move(source));
    } else {
        std::istringstream lines(diff.out);
        std::string rel;
        std::size_t files = 0;
        while (std::getline(lines, rel) && files < 32) {
            rel = attest_trim(rel);
            if (rel.empty()) continue;
            ++files;

            cyber::context::ForageSource path_source;
            path_source.id      = "git:" + rel;
            path_source.kind    = cyber::context::ForageKind::GitDiff;
            path_source.targets = {rel};
            path_source.tags    = {"git-diff"};
            for (const std::string& id : ids) {
                if (rel.find(id) != std::string::npos) path_source.identifiers.push_back(id);
            }
            path_source.text = "changed path " + rel;
            out.push_back(std::move(path_source));

            const fs::path full = repo_root / rel;
            cyber::context::ForageSource file_source;
            file_source.id      = "file:" + rel;
            file_source.kind    = cyber::context::ForageKind::FileExcerpt;
            file_source.targets = {rel};
            file_source.tags    = {"file-excerpt"};
            for (const std::string& id : ids) {
                if (rel.find(id) != std::string::npos) file_source.identifiers.push_back(id);
            }
            file_source.fetch = [full](cyber::context::ForageSource& src,
                                       std::string* err) {
                if (!forage_read_excerpt(full, src.text)) {
                    if (err) *err = "NODATA:file-unreadable:" + full.string();
                    return false;
                }
                if (src.text.empty()) {
                    if (err) *err = "NODATA:file-empty:" + full.string();
                    return false;
                }
                return true;
            };
            out.push_back(std::move(file_source));
        }
    }
    return out;
}

std::size_t attest_count_lines(const std::string& text) {
    if (text.empty()) return 0;
    std::size_t lines = 0;
    for (const char c : text) {
        if (c == '\n') ++lines;
    }
    if (text.back() != '\n') ++lines;
    return lines;
}

bool attest_is_hex(std::string_view text, std::size_t exact_len = 0) {
    if (text.empty() || (exact_len != 0 && text.size() != exact_len)) return false;
    for (const unsigned char c : text) {
        if (std::isxdigit(c) == 0) return false;
    }
    return true;
}

fs::path attest_find_repo_root() {
    std::error_code ec;
    fs::path p = fs::current_path(ec);
    if (ec) return fs::path(".");
    for (;;) {
        if (fs::exists(p / ".git", ec)) return p;
        const fs::path parent = p.parent_path();
        if (parent.empty() || parent == p) break;
        p = parent;
    }
    return fs::current_path(ec);
}

/* One root: either a measured SHA-256, a typed NODATA reason, or RED. */
struct AttestRoot {
    std::string value;
    std::string source;
    bool        measured{false};
};

AttestRoot attest_git_tree(const fs::path& repo) {
    const SpawnCapture run = spawn_capture(
        {"git", "-C", repo.string(), "rev-parse", "HEAD^{tree}"}, 10000);
    const std::string oid = attest_trim(run.out);
    if (run.spawn_failed) return {"NODATA:git-unavailable", "posix_spawn(git) failed", false};
    if (run.timed_out) return {"NODATA:git-timeout", "git rev-parse timed out", false};
    if (run.rc != 0 || oid.empty()) {
        return {"NODATA:git-tree-unavailable",
                "git rev-parse HEAD^{tree} rc=" + std::to_string(run.rc), false};
    }
    if (!attest_is_hex(oid) || oid.size() < 40) {
        return {"NODATA:git-tree-not-hex", "git tree oid is not a hex object id", false};
    }
    /* The tree oid is already a content address; the bundle field is a
     * SHA-256, so it is domain-separated over that identity. */
    return {cyber::core::sha256_hex("git-tree:v1:" + oid), "git tree " + oid, true};
}

AttestRoot attest_toolchain_env() {
    const cyber::env::ToolchainManifest manifest =
        cyber::env::capture_toolchain_manifest();
    if (manifest.composite_env_sha256.empty()) {
        return {"NODATA:toolchain-env-unobservable",
                "capture_toolchain_manifest: composite_env_sha256 empty", false};
    }
    const std::size_t pins = cyber::env::toolchain_pins(manifest).size();
    return {manifest.composite_env_sha256,
            "capture_toolchain_manifest: pins=" + std::to_string(pins) +
                " nodata=" + std::to_string(manifest.nodata.size()),
            true};
}

AttestRoot attest_binary_repro(const fs::path& repo) {
    std::vector<std::pair<fs::path, fs::path>> pairs;
    const char* env_a = std::getenv("CYBER_REPRO_A");
    const char* env_b = std::getenv("CYBER_REPRO_B");
    if (env_a != nullptr && *env_a != '\0' && env_b != nullptr && *env_b != '\0') {
        pairs.emplace_back(env_a, env_b);
    }
    pairs.emplace_back(repo / "build" / "repro_a", repo / "build" / "repro_b");
    for (const auto& [dir_a, dir_b] : pairs) {
        const std::string sha_a =
            cyber::env::file_sha256_cached(dir_a / "libcyber_harness.so");
        const std::string sha_b =
            cyber::env::file_sha256_cached(dir_b / "libcyber_harness.so");
        if (sha_a.empty() || sha_b.empty()) continue;
        if (sha_a != sha_b) {
            return {"NODATA:binary-repro-mismatch",
                    "repro_a=" + sha_a + " repro_b=" + sha_b, false};
        }
        return {sha_a, "bit-identical repro pair " + dir_a.string(), true};
    }
    return {"NODATA:no-repro-pair",
            "no CYBER_REPRO_A/B pair and no build/repro_{a,b}", false};
}

AttestRoot attest_abi_manifest(const fs::path& repo) {
    std::vector<fs::path> candidates;
    if (const char* env = std::getenv("CYBER_ABI_MANIFEST");
        env != nullptr && *env != '\0') {
        candidates.emplace_back(env);
    }
    candidates.push_back(self_exe_dir() / "abi_manifest.json");
    candidates.push_back(repo / ".cyber" / "abi_manifest.json");
    candidates.push_back(repo / "build" / "abi_manifest.json");
    candidates.push_back(repo / "gui" / "avalonia" / "Tests" / "bin" / "Debug" /
                        "net10.0" / "abi_manifest.json");
    for (const fs::path& candidate : candidates) {
        std::string text;
        if (!read_file_text(candidate, text) || text.empty()) continue;
        return {cyber::core::sha256_hex(text), "abi manifest " + candidate.string(), true};
    }
    return {"NODATA:abi-manifest-unavailable", "no abi_manifest.json found", false};
}

/* R19 deny list: NIST/NSA-derived primitives other than the sanctioned
 * SHA-256/HMAC-SHA256. Mirrors tests/test_r19_elf_gate.cpp (the shipped gate);
 * the entries are narrow so mangled names such as _Destroy never match. */
constexpr std::string_view kR19Banned[] = {
    "NIST_P256", "NIST_P384", "NIST_P521", "prime256v1", "secp256k1",
    "secp384r1", "secp521r1", "EC_GROUP_",  "EC_KEY_",    "EC_POINT_",
    "ECDSA_",    "EVP_ecdsa",  "AES_",      "EVP_aes_",   "aes_128",
    "aes_192",   "aes_256",    "DES_",      "EVP_des_",   "DES3_",
    "RC2_",      "RC4",        "EVP_rc2",   "EVP_rc4",    "BF_",
    "CAST5",     "SHA1",       "sha1",      "SHA224",     "SHA384",
    "SHA512",    "SHA3_",      "SHAKE",     "MD4",        "MD5",
    "md5",       "RSA_",       "DSA_",      "DH_",        "HMAC_MD5",
    "HMAC_SHA1", "sha224",     "sha384",    "sha512",     "sha3",
    "ecdsa",
};

/* The gate compares demangled names (c++filt), never raw mangled ones: a
 * template argument can contain a banned token by accident. */
std::string attest_demangle(std::string symbol) {
    const std::size_t at = symbol.find('@');
    if (at != std::string::npos) symbol.erase(at);
    if (symbol.rfind("_Z", 0) != 0) return symbol;
    int status = 0;
    char* demangled = abi::__cxa_demangle(symbol.c_str(), nullptr, nullptr, &status);
    if (status == 0 && demangled != nullptr) {
        std::string out(demangled);
        std::free(demangled);
        return out;
    }
    std::free(demangled);
    return symbol;
}

/* nm -u: the last whitespace field. readelf -sW: the 8th field (awk 'NF>=8
 * {print $8}'), as the shipped gate extracts it. */
std::vector<std::string> attest_elf_symbols(const std::string& text, bool last_field) {
    std::vector<std::string> symbols;
    std::size_t start = 0;
    while (start < text.size()) {
        std::size_t nl = text.find('\n', start);
        if (nl == std::string::npos) nl = text.size();
        const std::string_view line(text.data() + start, nl - start);
        std::vector<std::string_view> fields;
        std::size_t i = 0;
        while (i < line.size()) {
            while (i < line.size() && std::isspace(static_cast<unsigned char>(line[i])) != 0) ++i;
            const std::size_t begin = i;
            while (i < line.size() && std::isspace(static_cast<unsigned char>(line[i])) == 0) ++i;
            if (i > begin) fields.push_back(line.substr(begin, i - begin));
        }
        if (last_field) {
            if (!fields.empty()) symbols.push_back(attest_demangle(std::string(fields.back())));
        } else if (fields.size() >= 8) {
            symbols.push_back(attest_demangle(std::string(fields[7])));
        }
        start = nl + 1;
    }
    return symbols;
}

AttestRoot attest_r19_elf_audit() {
    std::error_code ec;
    const fs::path self = fs::read_symlink("/proc/self/exe", ec);
    if (ec || !fs::is_regular_file(self, ec)) {
        return {"NODATA:r19-self-elf-unavailable", "/proc/self/exe unreadable", false};
    }
    const SpawnCapture nm = spawn_capture({"nm", "-u", self.string()}, 30000);
    const SpawnCapture readelf = spawn_capture({"readelf", "-sW", self.string()}, 30000);
    if (nm.spawn_failed || readelf.spawn_failed) {
        return {"NODATA:r19-oracle-unavailable", "nm/readelf not found on PATH", false};
    }
    if (nm.timed_out || readelf.timed_out) {
        return {"NODATA:r19-oracle-timeout", "nm/readelf timed out", false};
    }
    if (nm.rc != 0 || readelf.rc != 0 || nm.out.empty() || readelf.out.empty()) {
        return {"NODATA:r19-oracle-failed",
                "nm rc=" + std::to_string(nm.rc) + " readelf rc=" +
                    std::to_string(readelf.rc),
                false};
    }
    const std::vector<std::string> nm_symbols = attest_elf_symbols(nm.out, true);
    const std::vector<std::string> readelf_symbols = attest_elf_symbols(readelf.out, false);
    std::set<std::string> hits;
    for (const std::vector<std::string>* oracle : {&nm_symbols, &readelf_symbols}) {
        for (const std::string& symbol : *oracle) {
            for (const std::string_view ban : kR19Banned) {
                if (symbol.find(ban) != std::string::npos) {
                    hits.insert(std::string(ban) + ":" + symbol);
                    break;
                }
            }
        }
    }
    const std::string artifact_sha = cyber::env::file_sha256_cached(self);
    std::string report = "r19-elf-audit:v1\n";
    report += "artifact=" + self.filename().string() + "\n";
    report += "artifact_sha256=" +
              (artifact_sha.empty() ? std::string("NODATA:artifact-unreadable") : artifact_sha) +
              "\n";
    report += "nm_symbols=" + std::to_string(nm_symbols.size()) + "\n";
    report += "readelf_symbols=" + std::to_string(readelf_symbols.size()) + "\n";
    if (!hits.empty()) {
        report += "verdict=RED\n";
        for (const std::string& hit : hits) report += "banned=" + hit + "\n";
        return {"RED:r19-disallowed-crypto-symbol", report, false};
    }
    report += "verdict=PASS\nbanned=0\n";
    return {cyber::core::sha256_hex(report),
            "nm+readelf scan of " + self.filename().string() + ": 0 banned symbols (" +
                std::to_string(nm_symbols.size()) + " nm, " +
                std::to_string(readelf_symbols.size()) + " readelf)",
            true};
}

AttestRoot attest_immune_audit(const fs::path& repo) {
    std::vector<fs::path> candidates;
    if (const char* env = std::getenv("CYBER_IMMUNE_AUDIT");
        env != nullptr && *env != '\0') {
        candidates.emplace_back(env);
    }
    candidates.push_back(repo / ".cyber" / "immune_audit.json");
    candidates.push_back(repo / ".cyber" / "attest" / "immune_audit.json");
    for (const fs::path& candidate : candidates) {
        std::string text;
        if (!read_file_text(candidate, text) || text.empty()) continue;
        return {cyber::core::sha256_hex(text), "immune audit " + candidate.string(), true};
    }
    return {"NODATA:immune-audit-absent", "no persisted U34 immune audit", false};
}

AttestRoot attest_receipt_chain(const fs::path& repo) {
    const fs::path ledger = repo / ".cyber" / "meta_ledger.jsonl";
    std::string text;
    if (!read_file_text(ledger, text) || text.empty()) {
        return {"NODATA:receipt-chain-absent", ledger.string() + " absent or empty", false};
    }
    return {cyber::core::sha256_hex("receipt-chain-head:v1:" + text),
            "sha256 over " + ledger.string() + " (" +
                std::to_string(attest_count_lines(text)) + " lines)",
            true};
}

/* Verify seam for cyber::attest. The bundle's signed envelope deliberately
 * carries only key id, payload and MAC; the hardware fingerprint and Lamport
 * sequence live in cyber::auth's canonical signing input. Bundles minted here
 * bind the host fingerprint at sequence 0 via auth::sign_envelope; older CLI
 * bundles bound an empty fingerprint. Both bindings are deterministic and
 * public, so trying both loses nothing - the HMAC key check is unchanged. */
cyber::attest::VerifyOutcome attest_verify_with_operator_key(
    const cyber::attest::SignedEnvelope& env, std::string* detail) {
    if (env.key_id.empty() || env.hmac_sha256_hex.empty()) {
        if (detail != nullptr) *detail = "EREJECT:key-unavailable";
        return cyber::attest::VerifyOutcome::KeyUnavailable;
    }
    const std::string fingerprints[2] = {"", cyber::auth::hardware_fingerprint()};
    cyber::attest::VerifyOutcome last = cyber::attest::VerifyOutcome::Tampered;
    std::string last_detail = "RED:hmac-mismatch-tampered";
    for (const std::string& fingerprint : fingerprints) {
        cyber::auth::SignedEnvelope auth_env;
        auth_env.key_id            = env.key_id;
        auth_env.hw_fingerprint    = fingerprint;
        auth_env.lamport_seq       = 0;
        auth_env.canonical_payload = env.canonical_payload;
        auth_env.hmac_sha256_hex   = env.hmac_sha256_hex;
        std::string inner;
        const cyber::auth::VerifyOutcome outcome =
            cyber::auth::verify_envelope(auth_env, &inner);
        if (outcome == cyber::auth::VerifyOutcome::Verified) {
            if (detail != nullptr) detail->clear();
            return cyber::attest::VerifyOutcome::Verified;
        }
        if (outcome == cyber::auth::VerifyOutcome::KeyUnavailable) {
            if (detail != nullptr) {
                *detail = inner.empty() ? "EREJECT:key-unavailable" : inner;
            }
            return cyber::attest::VerifyOutcome::KeyUnavailable;
        }
        if (outcome == cyber::auth::VerifyOutcome::MalformedEnvelope) {
            last        = cyber::attest::VerifyOutcome::MalformedEnvelope;
            last_detail = inner.empty() ? "malformed-envelope" : inner;
            continue;
        }
        last        = cyber::attest::VerifyOutcome::Tampered;
        last_detail = inner.empty() ? "RED:hmac-mismatch-tampered" : inner;
    }
    if (detail != nullptr) *detail = last_detail;
    return last;
}

struct AttestEntry {
    const char* name;
    AttestRoot  root;
};

int attest_mint(int argc, char** argv) {
    std::string out_path;
    std::string repo_arg;
    std::string version_tag = "v2.0.0";
    bool json = false;
    for (int i = 3; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--json") json = true;
        else if (a == "--out" && i + 1 < argc) out_path = argv[++i];
        else if (a == "--repo" && i + 1 < argc) repo_arg = argv[++i];
        else if (a == "--version-tag" && i + 1 < argc) version_tag = argv[++i];
        else {
            std::cerr << "attest mint: unknown argument " << a << "\n";
            return 2;
        }
    }
    if (out_path.empty()) {
        std::cerr << "Usage: cyber attest mint --out <bundle.json> [--repo <root>] "
                     "[--version-tag <tag>] [--json]\n";
        return 2;
    }
    const fs::path repo = repo_arg.empty() ? attest_find_repo_root() : fs::path(repo_arg);

    AttestEntry entries[7] = {
        {"git_tree_sha256", attest_git_tree(repo)},
        {"toolchain_env_sha256", attest_toolchain_env()},
        {"binary_repro_sha256", attest_binary_repro(repo)},
        {"abi_manifest_sha256", attest_abi_manifest(repo)},
        {"r19_elf_audit_sha256", attest_r19_elf_audit()},
        {"immune_audit_sha256", attest_immune_audit(repo)},
        {"receipt_chain_head_sha256", attest_receipt_chain(repo)},
    };

    for (const AttestEntry& entry : entries) {
        if (entry.root.value.rfind("RED:", 0) != 0) continue;
        if (json) {
            std::cout << "{\"ok\":false,\"status\":" << json_quote(entry.root.value)
                      << ",\"root\":" << json_quote(entry.name) << "}\n";
        } else {
            std::cerr << "cyber attest mint status=" << entry.root.value
                      << " root=" << entry.name << "\n"
                      << "  " << entry.root.source << "\n";
        }
        return 1;
    }

    cyber::attest::SovereignReleaseBundle bundle;
    bundle.version_tag                  = version_tag;
    bundle.git_tree_sha256              = entries[0].root.value;
    bundle.toolchain_env_sha256         = entries[1].root.value;
    bundle.binary_repro_sha256          = entries[2].root.value;
    bundle.abi_manifest_sha256          = entries[3].root.value;
    bundle.r19_elf_audit_sha256         = entries[4].root.value;
    bundle.immune_audit_sha256          = entries[5].root.value;
    bundle.receipt_chain_head_sha256    = entries[6].root.value;
    cyber::attest::seal_bundle_digest(bundle);

    const std::string payload = cyber::attest::canonical_bundle_payload(bundle);
    const auto signed_envelope = cyber::auth::sign_envelope(payload, 0);
    if (!signed_envelope) {
        /* Fail closed: no key means no bundle, never a placeholder signature. */
        if (json) {
            std::cout << "{\"ok\":false,\"status\":" << json_quote(signed_envelope.error())
                      << ",\"out\":" << json_quote(out_path) << "}\n";
        } else {
            std::cerr << "cyber attest mint status=" << signed_envelope.error()
                      << " (bundle not written)\n";
        }
        return 1;
    }
    bundle.operator_sig.key_id            = signed_envelope->key_id;
    bundle.operator_sig.canonical_payload = signed_envelope->canonical_payload;
    bundle.operator_sig.hmac_sha256_hex   = signed_envelope->hmac_sha256_hex;

    /* The producer does not get to call itself the judge: re-verify the sealed
     * bundle through the same offline path before persisting it. */
    std::string verify_detail;
    const cyber::attest::VerifyOutcome outcome =
        cyber::attest::verify_release_attestation(bundle, attest_verify_with_operator_key,
                                                 &verify_detail);
    if (outcome != cyber::attest::VerifyOutcome::Verified) {
        if (json) {
            std::cout << "{\"ok\":false,\"status\":\"RED:bundle-self-verify-failed\","
                      << "\"outcome\":" << json_quote(cyber::attest::to_string(outcome))
                      << ",\"detail\":" << json_quote(verify_detail) << "}\n";
        } else {
            std::cerr << "cyber attest mint status=RED:bundle-self-verify-failed outcome="
                      << cyber::attest::to_string(outcome) << " detail=" << verify_detail
                      << " (bundle not written)\n";
        }
        return 1;
    }

    const std::string bundle_json = cyber::attest::serialize_bundle(bundle);
    const fs::path out(out_path);
    std::error_code ec;
    if (out.has_parent_path()) fs::create_directories(out.parent_path(), ec);
    const fs::path tmp =
        fs::path(out.string() + ".tmp." + std::to_string(static_cast<long long>(::getpid())));
    if (!write_file_text(tmp, bundle_json)) {
        std::cerr << "cyber attest mint status=NODATA:bundle-unwritable:" << out.string()
                  << "\n";
        return 1;
    }
    fs::rename(tmp, out, ec);
    if (ec) {
        std::error_code ignored;
        fs::remove(tmp, ignored);
        std::cerr << "cyber attest mint status=NODATA:bundle-rename-failed:" << ec.message()
                  << "\n";
        return 1;
    }

    std::size_t measured = 0;
    std::size_t nodata = 0;
    for (const AttestEntry& entry : entries) {
        if (entry.root.measured) ++measured;
        else if (entry.root.value.rfind("NODATA:", 0) == 0) ++nodata;
    }
    if (json) {
        std::cout << "{\"ok\":true,\"status\":\"MINTED\",\"out\":" << json_quote(out_path)
                  << ",\"bundle_sha256\":"
                  << json_quote(bundle.canonical_bundle_sha256)
                  << ",\"roots_measured\":" << measured << ",\"roots_nodata\":" << nodata
                  << ",\"roots\":{";
        bool first = true;
        for (const AttestEntry& entry : entries) {
            if (!first) std::cout << ",";
            first = false;
            std::cout << json_quote(entry.name) << ":" << json_quote(entry.root.value);
        }
        std::cout << "}}\n";
    } else {
        std::cout << "cyber attest mint out=" << out_path
                  << " bundle_sha256=" << bundle.canonical_bundle_sha256
                  << " roots_measured=" << measured << "/7"
                  << " roots_nodata=" << nodata << " status=MINTED\n";
        for (const AttestEntry& entry : entries) {
            std::cout << "  " << entry.name << "=" << entry.root.value
                      << " source=" << entry.root.source << "\n";
        }
    }
    return 0;
}

int attest_verify(int argc, char** argv) {
    std::string bundle_path;
    bool json = false;
    for (int i = 3; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--json") json = true;
        else if (a == "--bundle" && i + 1 < argc) bundle_path = argv[++i];
        else {
            std::cerr << "attest verify: unknown argument " << a << "\n";
            return 2;
        }
    }
    if (bundle_path.empty()) {
        if (json) std::cout << "{\"ok\":false,\"status\":\"NODATA:bundle-path-missing\"}\n";
        else std::cout << "cyber attest verify status=NODATA:bundle-path-missing\n";
        return 2;
    }
    std::string raw;
    if (!read_file_text(bundle_path, raw)) {
        if (json) std::cout << "{\"ok\":false,\"status\":\"NODATA:bundle-unreadable\"}\n";
        else std::cout << "cyber attest verify status=NODATA:bundle-unreadable\n";
        return 2;
    }
    const auto parsed = cyber::attest::deserialize_bundle(raw);
    if (!parsed.has_value()) {
        if (json) {
            std::cout << "{\"ok\":false,\"status\":\"RED:attest-parse-failed\",\"detail\":"
                      << json_quote(parsed.error()) << "}\n";
        } else {
            std::cout << "cyber attest verify status=RED:attest-parse-failed:" << parsed.error()
                      << "\n";
        }
        return 1;
    }
    std::string detail;
    const cyber::attest::VerifyOutcome outcome =
        cyber::attest::verify_release_attestation(*parsed, attest_verify_with_operator_key,
                                                 &detail);
    const bool ok = outcome == cyber::attest::VerifyOutcome::Verified;
    if (json) {
        std::cout << "{\"ok\":" << (ok ? "true" : "false")
                  << ",\"outcome\":" << json_quote(cyber::attest::to_string(outcome))
                  << ",\"detail\":" << json_quote(detail) << "}\n";
    } else {
        std::cout << "cyber attest verify outcome=" << cyber::attest::to_string(outcome)
                  << " detail=" << detail << "\n";
    }
    if (ok) return 0;
    return outcome == cyber::attest::VerifyOutcome::KeyUnavailable ? 2 : 1;
}

/* ---------------------------------- provider capability probe transport --- */

/* A thin POST transport for bounded capability probing. It mirrors the
 * verified provider transport policy (src/control/provider_transport.cpp):
 * plaintext HTTP only to loopback, HTTPS with peer + hostname verification,
 * one request/one response, no redirects/keep-alive, bounded response. The
 * API key only ever travels in the caller's Authorization header; it is never
 * logged, returned or printed. */

constexpr std::size_t kProbeMaxResponseBytes = 1u << 20; /* 1 MiB: probes are tiny */
constexpr uint32_t    kProbeConnectTimeoutMs = 5000;
constexpr uint32_t    kProbeReadTimeoutMs    = 30000;

std::string probe_lower(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    for (const unsigned char c : text) out.push_back(static_cast<char>(std::tolower(c)));
    return out;
}

struct ProbeTarget {
    bool        valid = false;
    std::string scheme;
    std::string host;
    uint16_t    port = 0;
    std::string path = "/";
};

ProbeTarget parse_probe_target(std::string_view url) {
    ProbeTarget      out;
    std::string_view rest       = url;
    const std::size_t scheme_at = rest.find("://");
    if (scheme_at == std::string_view::npos) {
        out.scheme = "https";
    } else {
        out.scheme = probe_lower(rest.substr(0, scheme_at));
        rest       = rest.substr(scheme_at + 3);
    }
    if (out.scheme != "http" && out.scheme != "https") return out;

    const std::size_t authority_end = rest.find_first_of("/?#");
    std::string_view  authority     = authority_end == std::string_view::npos
                                          ? rest
                                          : rest.substr(0, authority_end);
    std::string_view  path          = authority_end == std::string_view::npos
                                          ? std::string_view("/")
                                          : rest.substr(authority_end);
    const std::size_t query = path.find_first_of("?#");
    if (query != std::string_view::npos) path = path.substr(0, query);

    const std::size_t at = authority.rfind('@');
    if (at != std::string_view::npos) authority = authority.substr(at + 1);
    if (authority.empty()) return out;

    std::string_view host      = authority;
    std::string_view port_text;
    if (authority.front() == '[') {
        const std::size_t close = authority.find(']');
        if (close == std::string_view::npos) return out;
        host = authority.substr(1, close - 1);
        if (close + 1 < authority.size() && authority[close + 1] == ':') {
            port_text = authority.substr(close + 2);
        }
    } else {
        const std::size_t colon = authority.rfind(':');
        if (colon != std::string_view::npos) {
            host      = authority.substr(0, colon);
            port_text = authority.substr(colon + 1);
        }
    }
    if (host.empty()) return out;
    out.host = std::string(host);
    out.path = path.empty() ? std::string("/") : std::string(path);

    unsigned long port = out.scheme == "https" ? 443 : 80;
    if (!port_text.empty()) {
        try {
            port = std::stoul(std::string(port_text));
        } catch (...) {
            return out;
        }
        if (port == 0 || port > 65535) return out;
    }
    out.port  = static_cast<uint16_t>(port);
    out.valid = true;
    return out;
}

bool probe_loopback_host(std::string_view host) {
    const std::string h = probe_lower(host);
    if (h == "localhost" || h == "::1" || h == "0:0:0:0:0:0:0:1") return true;
    return h.rfind("127.", 0) == 0;
}

bool probe_wait_socket(int fd, short events, uint32_t timeout_ms) {
    pollfd ready{fd, events, 0};
    for (;;) {
        const int rc = ::poll(&ready, 1, static_cast<int>(timeout_ms));
        if (rc < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (rc == 0) return false;
        return (ready.revents & (events | POLLHUP | POLLERR)) != 0;
    }
}

int probe_connect_tcp(const std::string& host, uint16_t port, std::string* err) {
    addrinfo hints{};
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo*         result    = nullptr;
    const std::string port_text = std::to_string(port);
    if (getaddrinfo(host.c_str(), port_text.c_str(), &hints, &result) != 0) {
        if (err != nullptr) *err = "dns-failed";
        return -1;
    }
    int fd = -1;
    for (addrinfo* ai = result; ai != nullptr; ai = ai->ai_next) {
        fd = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        const int flags = ::fcntl(fd, F_GETFL, 0);
        if (flags >= 0) (void)::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        bool connected = false;
        if (::connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) {
            connected = true;
        } else if (errno == EINPROGRESS &&
                   probe_wait_socket(fd, POLLOUT, kProbeConnectTimeoutMs)) {
            int       so_error = 0;
            socklen_t length   = sizeof(so_error);
            if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_error, &length) == 0 &&
                so_error == 0) {
                connected = true;
            }
        }
        if (connected) break;
        ::close(fd);
        fd = -1;
    }
    freeaddrinfo(result);
    if (fd < 0 && err != nullptr) *err = "connect-failed";
    return fd;
}

bool probe_tls_handshake(SSL* ssl, int fd, std::string* err) {
    for (;;) {
        const int rc = SSL_connect(ssl);
        if (rc == 1) return true;
        const int e = SSL_get_error(ssl, rc);
        if (e == SSL_ERROR_WANT_READ) {
            if (!probe_wait_socket(fd, POLLIN, kProbeReadTimeoutMs)) {
                if (err != nullptr) *err = "tls-handshake-timeout";
                return false;
            }
            continue;
        }
        if (e == SSL_ERROR_WANT_WRITE) {
            if (!probe_wait_socket(fd, POLLOUT, kProbeReadTimeoutMs)) {
                if (err != nullptr) *err = "tls-handshake-timeout";
                return false;
            }
            continue;
        }
        if (err != nullptr) {
            *err = SSL_get_verify_result(ssl) != X509_V_OK ? "tls-verify-failed"
                                                          : "tls-handshake-failed";
        }
        return false;
    }
}

bool probe_send_all(SSL* ssl, int fd, std::string_view data, std::string* err) {
    std::size_t sent = 0;
    while (sent < data.size()) {
        if (ssl != nullptr) {
            const int rc = SSL_write(ssl, data.data() + sent,
                                     static_cast<int>(data.size() - sent));
            if (rc > 0) {
                sent += static_cast<std::size_t>(rc);
                continue;
            }
            const int e = SSL_get_error(ssl, rc);
            if (e == SSL_ERROR_WANT_READ) {
                if (!probe_wait_socket(fd, POLLIN, kProbeReadTimeoutMs)) {
                    if (err != nullptr) *err = "tls-write-timeout";
                    return false;
                }
                continue;
            }
            if (e == SSL_ERROR_WANT_WRITE) {
                if (!probe_wait_socket(fd, POLLOUT, kProbeReadTimeoutMs)) {
                    if (err != nullptr) *err = "tls-write-timeout";
                    return false;
                }
                continue;
            }
            if (err != nullptr) *err = "tls-write-failed";
            return false;
        }
        const ssize_t rc = ::send(fd, data.data() + sent, data.size() - sent, MSG_NOSIGNAL);
        if (rc > 0) {
            sent += static_cast<std::size_t>(rc);
            continue;
        }
        if (rc < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (!probe_wait_socket(fd, POLLOUT, kProbeReadTimeoutMs)) {
                if (err != nullptr) *err = "write-timeout";
                return false;
            }
            continue;
        }
        if (rc < 0 && errno == EINTR) continue;
        if (err != nullptr) *err = "write-failed";
        return false;
    }
    return true;
}

enum class ProbeRead { Ok, Closed, Timeout, Error };

ProbeRead probe_recv_some(SSL* ssl, int fd, char* buffer, std::size_t capacity,
                          std::size_t* received, std::string* err) {
    *received = 0;
    for (;;) {
        int rc = 0;
        if (ssl != nullptr) {
            rc = SSL_read(ssl, buffer, static_cast<int>(capacity));
            if (rc > 0) {
                *received = static_cast<std::size_t>(rc);
                return ProbeRead::Ok;
            }
            const int e = SSL_get_error(ssl, rc);
            if (e == SSL_ERROR_ZERO_RETURN) return ProbeRead::Closed;
            if (e == SSL_ERROR_WANT_READ) {
                if (!probe_wait_socket(fd, POLLIN, kProbeReadTimeoutMs)) {
                    if (err != nullptr) *err = "read-timeout";
                    return ProbeRead::Timeout;
                }
                continue;
            }
            if (e == SSL_ERROR_WANT_WRITE) {
                if (!probe_wait_socket(fd, POLLOUT, kProbeReadTimeoutMs)) {
                    if (err != nullptr) *err = "read-timeout";
                    return ProbeRead::Timeout;
                }
                continue;
            }
            if (err != nullptr) *err = "tls-read-failed";
            return ProbeRead::Error;
        }
        const ssize_t n = ::recv(fd, buffer, capacity, 0);
        if (n > 0) {
            *received = static_cast<std::size_t>(n);
            return ProbeRead::Ok;
        }
        if (n == 0) return ProbeRead::Closed;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            if (!probe_wait_socket(fd, POLLIN, kProbeReadTimeoutMs)) {
                if (err != nullptr) *err = "read-timeout";
                return ProbeRead::Timeout;
            }
            continue;
        }
        if (errno == EINTR) continue;
        if (err != nullptr) *err = "read-failed";
        return ProbeRead::Error;
    }
}

int probe_http_status(std::string_view head) {
    if (head.rfind("HTTP/", 0) != 0) return 0;
    const std::size_t space = head.find(' ');
    if (space == std::string_view::npos) return 0;
    int status = 0;
    bool digits = false;
    for (std::size_t i = space + 1; i < head.size(); ++i) {
        const char c = head[i];
        if (c < '0' || c > '9') break;
        digits = true;
        status = status * 10 + (c - '0');
    }
    return digits ? status : 0;
}

bool probe_decode_chunked(std::string_view raw, std::string& out, bool& complete) {
    out.clear();
    complete = false;
    std::size_t pos = 0;
    for (;;) {
        const std::size_t line_end = raw.find("\r\n", pos);
        if (line_end == std::string_view::npos) return true;
        std::string_view line = raw.substr(pos, line_end - pos);
        const std::size_t semi = line.find(';');
        if (semi != std::string_view::npos) line = line.substr(0, semi);
        std::size_t size = 0;
        bool        digits = false;
        for (const char c : line) {
            if (c == ' ') continue;
            int v = 0;
            if (c >= '0' && c <= '9') v = c - '0';
            else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
            else return false;
            digits = true;
            size = size * 16 + static_cast<std::size_t>(v);
        }
        if (!digits) return false;
        pos = line_end + 2;
        if (size == 0) {
            complete = true;
            return true;
        }
        if (raw.size() < pos + size + 2) return true;
        out.append(raw.substr(pos, size));
        pos += size + 2;
    }
}

cyber::fleet::HttpResponse probe_http_post(
    const cyber::fleet::ProbeRequest& request) {
    using cyber::fleet::HttpResponse;
    const ProbeTarget target = parse_probe_target(request.url);
    if (!target.valid) return HttpResponse{0, "NODATA:invalid-url"};
    if (target.scheme == "http" && !probe_loopback_host(target.host)) {
        return HttpResponse{0, "NODATA:plaintext-non-loopback"};
    }

    std::string host_header = target.host;
    if (host_header.find(':') != std::string::npos &&
        (host_header.empty() || host_header.front() != '[')) {
        host_header = "[" + host_header + "]";
    }
    const bool default_port = (target.scheme == "https" && target.port == 443) ||
                              (target.scheme == "http" && target.port == 80);
    if (!default_port) host_header += ":" + std::to_string(target.port);

    std::string wire;
    wire.reserve(request.body.size() + 512);
    wire += "POST ";
    wire += target.path;
    wire += " HTTP/1.1\r\nHost: ";
    wire += host_header;
    wire += "\r\nAccept: application/json\r\nUser-Agent: cyber-harness/2.0\r\n";
    for (const auto& [name, value] : request.headers) {
        if (name.empty() || value.empty()) continue;
        const std::string lower = probe_lower(name);
        if (lower == "host" || lower == "content-type" || lower == "content-length" ||
            lower == "connection" || lower == "transfer-encoding") {
            continue;
        }
        wire += name;
        wire += ": ";
        wire += value;
        wire += "\r\n";
    }
    wire += "Content-Type: application/json\r\nContent-Length: ";
    wire += std::to_string(request.body.size());
    wire += "\r\nConnection: close\r\n\r\n";
    wire += request.body;

    std::string io_error;
    const int   fd = probe_connect_tcp(target.host, target.port, &io_error);
    if (fd < 0) return HttpResponse{0, "ETransport:" + io_error};

    SSL_CTX* ctx = nullptr;
    SSL*     ssl = nullptr;
    const auto close_connection = [&] {
        if (ssl != nullptr) {
            (void)SSL_shutdown(ssl);
            SSL_free(ssl);
            ssl = nullptr;
        }
        if (ctx != nullptr) {
            SSL_CTX_free(ctx);
            ctx = nullptr;
        }
        ::close(fd);
    };

    if (target.scheme == "https") {
        ctx = SSL_CTX_new(TLS_client_method());
        if (ctx == nullptr) {
            ::close(fd);
            return HttpResponse{0, "ETransport:tls-context-failed"};
        }
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
        (void)SSL_CTX_set_default_verify_paths(ctx);
        ssl = SSL_new(ctx);
        if (ssl == nullptr) {
            SSL_CTX_free(ctx);
            ::close(fd);
            return HttpResponse{0, "ETransport:tls-session-failed"};
        }
        (void)SSL_set_tlsext_host_name(ssl, target.host.c_str());
        (void)SSL_set1_host(ssl, target.host.c_str());
        (void)SSL_set_fd(ssl, fd);
        SSL_set_connect_state(ssl);
        if (!probe_tls_handshake(ssl, fd, &io_error)) {
            close_connection();
            return HttpResponse{0, "ETransport:" + io_error};
        }
    }

    if (!probe_send_all(ssl, fd, wire, &io_error)) {
        close_connection();
        return HttpResponse{0, "ETransport:" + io_error};
    }

    std::string raw;
    std::size_t header_end     = std::string::npos;
    std::size_t content_length = std::string::npos;
    bool        chunked       = false;
    std::string read_error;
    for (;;) {
        if (raw.size() > kProbeMaxResponseBytes) {
            close_connection();
            return HttpResponse{0, "ETransport:response-too-large"};
        }
        char        buffer[16384];
        std::size_t received = 0;
        const ProbeRead read =
            probe_recv_some(ssl, fd, buffer, sizeof(buffer), &received, &read_error);
        if (read == ProbeRead::Closed) break;
        if (read != ProbeRead::Ok) {
            close_connection();
            return HttpResponse{0, "ETransport:" + read_error};
        }
        raw.append(buffer, received);

        if (header_end == std::string::npos) {
            header_end = raw.find("\r\n\r\n");
            if (header_end != std::string::npos) {
                const std::string head = probe_lower(raw.substr(0, header_end));
                const std::size_t at    = head.find("content-length:");
                if (at != std::string::npos) {
                    std::size_t value  = 0;
                    bool        digits = false;
                    for (std::size_t i = at + 15; i < head.size(); ++i) {
                        const char c = head[i];
                        if (c == ' ') continue;
                        if (c < '0' || c > '9') break;
                        digits = true;
                        value  = value * 10 + static_cast<std::size_t>(c - '0');
                    }
                    if (digits) content_length = value;
                }
                if (head.find("transfer-encoding:") != std::string::npos &&
                    head.find("chunked") != std::string::npos) {
                    chunked = true;
                }
                if (content_length != std::string::npos &&
                    content_length > kProbeMaxResponseBytes) {
                    close_connection();
                    return HttpResponse{0, "ETransport:response-too-large"};
                }
            }
        }
        if (header_end != std::string::npos) {
            /* A streaming probe reads only the head: stop as soon as it is
             * available so an endless SSE body can never block the probe. */
            if (request.abort_after_headers) break;
            const std::string_view body_raw(raw.data() + header_end + 4,
                                            raw.size() - header_end - 4);
            if (chunked) {
                std::string decoded;
                bool        complete = false;
                if (!probe_decode_chunked(body_raw, decoded, complete)) {
                    close_connection();
                    return HttpResponse{0, "ETransport:invalid-chunked"};
                }
                if (complete) break;
            } else if (content_length != std::string::npos &&
                       body_raw.size() >= content_length) {
                break;
            }
        }
    }
    close_connection();

    if (raw.size() > kProbeMaxResponseBytes) {
        return HttpResponse{0, "ETransport:response-too-large"};
    }
    if (header_end == std::string::npos) {
        return HttpResponse{0, "ETransport:malformed-response"};
    }
    const int status = probe_http_status(std::string_view(raw).substr(0, header_end));
    if (status == 0) return HttpResponse{0, "ETransport:malformed-status"};

    /* A streaming probe only needs the response head: the connection is
     * already closed, so the body (an endless SSE stream) is never decoded. */
    if (request.abort_after_headers) return HttpResponse{status, std::string()};

    std::string body;
    const std::string_view body_raw(raw.data() + header_end + 4,
                                    raw.size() - header_end - 4);
    if (chunked) {
        bool complete = false;
        if (!probe_decode_chunked(body_raw, body, complete) || !complete) {
            return HttpResponse{0, "ETransport:invalid-chunked"};
        }
    } else if (content_length != std::string::npos) {
        if (body_raw.size() < content_length) {
            return HttpResponse{0, "ETransport:truncated-body"};
        }
        body.assign(body_raw.substr(0, content_length));
    } else {
        body.assign(body_raw);
    }
    return HttpResponse{status, std::move(body)};
}

cyber::fleet::ProbeTransport make_probe_transport() {
    return [](const cyber::fleet::ProbeRequest& request) {
        return probe_http_post(request);
    };
}

/* --------------------------------- provider capability CLI --- */

std::string capability_field(const cyber::fleet::ModelCapabilities& row,
                             std::string_view capability) {
    return row.state(capability);
}

void print_capability_row(const cyber::fleet::ModelCapabilities& row) {
    std::cout << "provider=" << row.provider
              << " model=" << (row.model.empty() ? std::string("(provider-wide)")
                                                 : row.model)
              << " context_window=" << capability_field(row, "context_window")
              << " tools=" << capability_field(row, "tools")
              << " streaming=" << capability_field(row, "streaming")
              << " json_mode=" << capability_field(row, "json_mode")
              << " system_prompt=" << capability_field(row, "system_prompt")
              << " reasoning_efforts=" << capability_field(row, "reasoning_efforts")
              << " locality=" << capability_field(row, "locality")
              << " cost_per_mtok_in=" << capability_field(row, "cost_per_mtok_in")
              << " cost_per_mtok_out=" << capability_field(row, "cost_per_mtok_out")
              << " rpm=" << capability_field(row, "rpm") << " evidence={";
    bool first = true;
    for (const auto& [capability, token] : row.evidence) {
        if (!first) std::cout << ',';
        first = false;
        std::cout << capability << ':' << token;
    }
    std::cout << "}\n";
}

cyber::fleet::CapabilityMatrix filter_capability_matrix(
    const cyber::fleet::CapabilityMatrix& matrix, const std::string& provider,
    const std::string& model) {
    cyber::fleet::CapabilityMatrix out;
    out.set_version(matrix.version());
    for (const cyber::fleet::ModelCapabilities& row : matrix.entries()) {
        if (!provider.empty() && row.provider != provider) continue;
        if (!model.empty() && row.model != model) continue;
        out.set(row);
    }
    return out;
}

int run_provider_capabilities(int argc, char** argv, int first) {
    bool        probe    = false;
    bool        json     = false;
    bool        force    = false;
    bool        db_set   = false;
    std::string provider;
    std::string model;
    std::string control_db;
    for (int i = first; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--probe") {
            probe = true;
        } else if (a == "--json") {
            json = true;
        } else if (a == "--force") {
            force = true;
        } else if (a == "--provider" && i + 1 < argc) {
            provider = argv[++i];
        } else if (a == "--model" && i + 1 < argc) {
            model = argv[++i];
        } else if ((a == "--db" || a == "--control-db") && i + 1 < argc) {
            control_db = argv[++i];
            db_set     = true;
        } else {
            std::cerr << "provider capabilities: unknown argument " << a << "\n";
            return 1;
        }
    }
    if (!db_set) {
        if (const char* env = std::getenv("CYBER_CONTROL_DB")) control_db = env;
        else control_db = "build/cyberd_control.db";
    }

    cyber::fleet::ProviderRegistry registry;
    std::string                    err;
    if (!registry.load("config/providers.toml", &err)) {
        std::cerr << "provider capabilities: " << err << "\n";
        return 3;
    }

    int rc = 0;
    if (probe) {
        /* The config switch is the operator's consent: a probe costs a request
         * and may be billed. --force is the documented explicit override. */
        if (!registry.probe_capabilities_enabled() && !force) {
            std::cerr << "provider capabilities: refused: [routing] "
                         "probe_capabilities = false; pass --force to probe anyway\n";
            return 2;
        }
        cyber::fleet::CapabilityProbeOptions options;
        options.force           = force;
        options.persist_db_path = control_db;
        std::vector<cyber::fleet::CapabilityProbe> report;
        const cyber::fleet::ProbeTransport         transport = make_probe_transport();
        const bool ok = (provider.empty() && model.empty())
                            ? registry.discover_capabilities(transport, options,
                                                             &report, &err)
                            : registry.discover_capabilities(provider, model, transport,
                                                             options, &report, &err);
        for (const cyber::fleet::CapabilityProbe& p : report) {
            std::cout << "probe provider=" << p.provider << " model=" << p.model
                      << " capability=" << p.capability << " state=" << p.state
                      << " evidence=" << p.evidence << "\n";
        }
        if (!ok) {
            std::cerr << "provider capabilities: probe failed: "
                      << (err.empty() ? std::string("NODATA:unknown") : err) << "\n";
            rc = 3;
        }
    }

    cyber::fleet::CapabilityMatrix matrix = registry.capability_matrix();
    if (!probe) {
        cyber::fleet::CapabilityMatrix persisted;
        std::string                    load_err;
        if (cyber::fleet::load_capability_matrix(control_db, &persisted, &load_err)) {
            matrix = persisted;
        }
    }

    if (json) {
        std::cout << filter_capability_matrix(matrix, provider, model).to_json() << "\n";
    } else {
        std::size_t shown = 0;
        for (const cyber::fleet::ModelCapabilities& row : matrix.entries()) {
            if (!provider.empty() && row.provider != provider) continue;
            if (!model.empty() && row.model != model) continue;
            print_capability_row(row);
            ++shown;
        }
        if (shown == 0) {
            std::cout << "NODATA:capability-row-absent provider=" << provider
                      << " model=" << model << "\n";
        }
    }
    return rc;
}

/* ---- Plan 43 guard probe: `cyber chat --guard-probe` ----------------------
 *
 * Opt-in diagnostic surface that compiles the Plan 43 request fields from
 * explicit flags and drives the production `execute_cognitive_turn` /
 * `dispatch_cognitive_tool` APIs with a deterministic leaf. A normal chat
 * invocation never reaches this: the probe is handled before the conversation
 * store or provider transport is touched, so its behavior is unchanged.
 */

struct GuardProbeOptions {
    std::string              query = "plan43 guard probe";
    bool                     query_set = false;
    std::vector<std::string> leaf_replies;
    std::vector<std::string> tool_specs; /* id[:token_cost] */
    std::string              tool_allowlist;
    bool                     tool_allowlist_set = false;
    std::size_t              max_tools = 24;
    bool                     max_tools_set = false;
    std::vector<std::string> dispatch_tools;
    std::string              tool_args;
    uint32_t                 delta_threshold = cyber::control::kDefaultDeltaBreakerThreshold;
    bool                     delta_breaker = true;
    uint32_t                 max_repair_rounds = 1;
    bool                     verifier_independence = false;
    std::string              producer;
    std::string              verifier;
    bool                     verifier_role_flip = false;
    bool                     role_relabel = false;
    bool                     prefix_enabled = false;
    std::string              prefix_initial;
    std::string              prefix_bump_reason;
};

std::vector<std::string> guard_probe_split(std::string_view text, char sep) {
    std::vector<std::string> out;
    std::string cur;
    for (const char c : text) {
        if (c == sep) {
            out.push_back(cur);
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    out.push_back(cur);
    return out;
}

/* One telemetry value per line: newlines are escaped so a multi-line reply
 * can never forge a second key=value line. */
std::string guard_probe_flat(std::string_view text) {
    std::string out;
    for (const char c : text) {
        if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else out.push_back(c);
    }
    return out;
}

std::string guard_probe_join(const std::vector<std::string>& values) {
    std::string out;
    for (std::size_t i = 0; i < values.size(); ++i) {
        if (i != 0) out.push_back(',');
        out += values[i];
    }
    return out;
}

void guard_probe_line(std::string_view key, std::string_view value) {
    std::cout << key << '=' << guard_probe_flat(value) << '\n';
}

void guard_probe_flag(std::string_view key, bool value) {
    std::cout << key << '=' << (value ? 1 : 0) << '\n';
}

cyber::control::VerifierIdentity guard_probe_identity(std::string_view spec) {
    cyber::control::VerifierIdentity id;
    const std::size_t colon = spec.find(':');
    if (colon == std::string_view::npos) {
        id.model_family = std::string(spec);
    } else {
        id.model_family = std::string(spec.substr(0, colon));
        id.plane        = std::string(spec.substr(colon + 1));
    }
    return id;
}

int run_guard_probe(const GuardProbeOptions& opt) {
    cyber::control::CognitiveTurnRequest req;
    req.user_query       = opt.query;
    req.session_id       = "cli-guard-probe";
    req.ablation_stage   = cyber::control::AblationStage::L2_ReasoningEngine;
    req.enable_verifier_repair = true;
    req.enable_delta_breaker  = opt.delta_breaker;
    req.delta_breaker_threshold = opt.delta_threshold;
    req.max_repair_rounds       = opt.max_repair_rounds;
    req.enable_verifier_independence_gate = opt.verifier_independence;
    req.producer_identity     = guard_probe_identity(opt.producer);
    req.verifier_identity     = guard_probe_identity(opt.verifier);
    req.verifier_role_flipped = opt.verifier_role_flip;
    req.enable_role_relabel   = opt.role_relabel;
    /* Relabeling is only reached through the PDR arbiter. */
    req.enable_pdr_challenger = opt.role_relabel;

    for (const std::string& spec : opt.tool_specs) {
        cyber::control::ScopedToolDefinition def;
        const std::size_t colon = spec.find(':');
        def.id      = spec.substr(0, colon);
        def.summary = def.id;
        def.token_cost = 10;
        if (colon != std::string::npos) {
            const std::string cost = spec.substr(colon + 1);
            char* end = nullptr;
            const unsigned long long parsed = std::strtoull(cost.c_str(), &end, 10);
            if (end != nullptr && *end == '\0') def.token_cost = parsed;
        }
        req.tool_catalog.push_back(std::move(def));
    }
    if (opt.tool_allowlist_set) {
        for (const std::string& id : guard_probe_split(opt.tool_allowlist, ',')) {
            if (!id.empty()) req.tool_allowlist.push_back(id);
        }
    } else {
        for (const auto& def : req.tool_catalog) req.tool_allowlist.push_back(def.id);
    }
    if (opt.max_tools_set) req.tool_menu_options.max_tools = opt.max_tools;

    cyber::control::PrefixEpochGuard prefix_guard(opt.prefix_initial);
    if (opt.prefix_enabled) {
        req.prefix_epoch_guard = &prefix_guard;
        req.zone_a_bump_reason = opt.prefix_bump_reason;
    }

    std::vector<std::string> replies = opt.leaf_replies;
    if (replies.empty()) replies.push_back("ok");
    std::size_t leaf_index = 0;
    auto leaf = [&replies, &leaf_index](std::string_view, std::string_view) -> std::string {
        const std::size_t idx = leaf_index < replies.size() ? leaf_index : replies.size() - 1;
        const std::string reply = replies[idx];
        ++leaf_index;
        return reply;
    };

    const cyber::control::CognitiveTurnResult res =
        cyber::control::execute_cognitive_turn(req, leaf);
    const cyber::control::CognitiveGuardTelemetry& g = res.guards;

    std::cout << "guard_probe=1\n";
    guard_probe_line("query", req.user_query);
    guard_probe_line("final_reply", res.final_reply);
    std::cout << "leaf_calls=" << res.pdr_leaf_calls << '\n';
    guard_probe_flag("repair_triggered", res.repair_triggered);

    guard_probe_flag("delta.consulted", g.delta_breaker_consulted);
    guard_probe_flag("delta.tripped", g.delta_breaker_tripped);
    std::cout << "delta.n_stagnant=" << g.delta_n_stagnant << '\n';
    std::cout << "delta.threshold=" << g.delta_threshold << '\n';
    guard_probe_line("delta.sha256", g.delta_sha256);
    guard_probe_line("delta.reason", g.delta_breaker_reason);

    guard_probe_flag("verifier.evaluated", g.verifier_gate_evaluated);
    guard_probe_flag("verifier.adopt_allowed", g.verifier_adopt_allowed);
    guard_probe_flag("verifier.adopted", g.verifier_adopted);
    guard_probe_flag("verifier.independent", g.verifier_independent);
    guard_probe_line("verifier.class", g.verifier_independence_class);
    guard_probe_line("verifier.reason", g.verifier_gate_reason);
    guard_probe_line("verifier.transition", g.verifier_transition_reason);

    guard_probe_flag("role_relabel.used", g.role_relabel_used);
    guard_probe_line("role_relabel.label", g.role_relabel_label);
    guard_probe_flag("role_relabel.quarantined", g.role_relabel_quarantined);
    guard_probe_flag("role_relabel.grants_authority", g.role_relabel_grants_authority);
    std::cout << "role_relabel.escaped_role_lines=" << g.role_relabel_escaped_role_lines
              << '\n';
    guard_probe_line("role_relabel.policy_sha256", g.role_relabel_policy_sha256);
    guard_probe_flag("role_relabel.policy_unchanged", g.role_relabel_policy_unchanged);

    guard_probe_flag("tool_menu.compiled", g.tool_menu_compiled);
    guard_probe_line("tool_menu.offered", guard_probe_join(g.tool_menu.tools_offered));
    guard_probe_line("tool_menu.denied", guard_probe_join(g.tool_menu.tools_denied));
    guard_probe_line("tool_menu.denials", guard_probe_join(g.tool_menu.denials));
    guard_probe_line("tool_menu.nodata", g.tool_menu.nodata);
    guard_probe_line("tool_menu.shortlist_sha256", g.tool_menu.shortlist_sha256);
    std::cout << "tool_menu.tokens_offered=" << g.tool_menu.tokens_offered << '\n';
    std::cout << "tool_menu.tokens_monolithic=" << g.tool_menu.tokens_monolithic << '\n';

    guard_probe_flag("prefix.bumped", g.prefix_epoch_bumped);
    std::cout << "prefix.epoch=" << g.prefix_epoch << '\n';
    guard_probe_line("prefix.mutation_reason", g.prefix_mutation.reason);
    guard_probe_line("prefix.reason", g.prefix_epoch_reason);
    guard_probe_line("prefix.event", g.prefix_epoch_event);
    guard_probe_flag("prefix.ledger_recorded", g.prefix_epoch_ledger_recorded);
    guard_probe_flag("prefix.persisted", g.prefix_epoch_persisted);
    guard_probe_line("prefix.persist_error", g.prefix_epoch_persist_error);

    auto handler = [](std::string_view id, std::string_view args) {
        return "tool:" + std::string(id) + ":" + std::string(args);
    };
    for (const std::string& id : opt.dispatch_tools) {
        const cyber::control::CognitiveToolDispatchResult dispatched =
            cyber::control::dispatch_cognitive_tool(req, id, opt.tool_args, handler);
        const std::string tag = "dispatch[" + id + "].";
        guard_probe_flag(tag + "dispatched", dispatched.dispatched);
        guard_probe_line(tag + "reason", dispatched.reason);
        guard_probe_line(tag + "output", dispatched.output);
    }
    return 0;
}

void print_design_usage() {
    std::cerr << "Usage: cyber design plan [--goal-id <id>] [--title <text>] [--statement <text>]\n"
                 "                          [--target <file-or-dir>] [--symbol <sym>] "
                 "[--plane <L0..L10>]\n"
                 "                          [--owning-plan <ref>] [--compile-cmd <cmd>] "
                 "[--test-cmd <cmd>]\n"
                 "                          [--bench-cmd <cmd>] [--repo <dir>] [--json]\n"
                 "       cyber design plan --goals <tsv> [--repo <dir>] [--json]\n";
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        print_usage();
        return 0;
    }

    const std::string cmd = argv[1];

    if (cmd == "--help" || cmd == "-h" || cmd == "help") {
        print_usage();
        return 0;
    }

    /* --help/-h is a pure help request in every position, answered before any
     * dispatcher parses options or touches state. Scanning the whole tail (not
     * just argv[2]) is what keeps `cyber upgrade stage --dir X --help` from
     * executing stage: no subcommand may act on a help request. */
    for (int i = 2; i < argc; ++i) {
        const std::string_view a = argv[i];
        if (a == "--help" || a == "-h") {
            print_usage();
            return 0;
        }
    }

    /* Provider keys that .env did not set come from the installed OpenCode
     * auth store. Nothing is printed and no key is ever returned. */
    (void)cyber::auth::import_opencode_auth();

    /* Plan 32-39 modular CLI surface dispatcher.
     * Preserve existing inline handlers for `sheaf check`, `governor status`,
     * and `mathlab canary`; route all other Plan 32-39 verbs/subcommands
     * (including `sheaf gate`, `governor replay|gate`, `mathlab run|retire-list`)
     * through cmd_frontier_surface(). */
    {
        const std::string_view sub_view = (argc >= 3 && argv[2]) ? argv[2] : "";
        const bool keep_inline =
            (cmd == "sheaf" && sub_view == "check") ||
            (cmd == "governor" && (sub_view == "status" || sub_view == "release-fallback")) ||
            (cmd == "mathlab" && sub_view == "canary") ||
            (cmd == "provider" && sub_view != "fingerprint" && sub_view != "conformance");
        if (!keep_inline) {
            bool frontier_handled = false;
            const int frontier_rc =
                cyber::cli::cmd_frontier_surface(argc, argv, &frontier_handled);
            if (frontier_handled) return frontier_rc;
        }
    }

    if (cmd == "init") {
        if (argc < 3) {
            std::cerr << "Usage: cyber init <repo_path>\n";
            return 1;
        }
        auto res = cyber::adapter::cyber_init_repo(argv[2]);
        if (!res.ok) {
            std::cerr << "cyber init failed: " << res.error << "\n";
            return 2;
        }
        std::cout << "Initialized project=" << res.profile.project_id
                  << " langs=" << res.detected_languages.size()
                  << " liveness_ratio=" << res.liveness.resolution_ratio()
                  << " manifest=" << res.project_toml_path << "\n";
        return 0;
    }

    if (cmd == "liveness") {
        if (argc < 3) {
            std::cerr << "Usage: cyber liveness <repo_path>\n";
            return 1;
        }
        auto rep = cyber::adapter::compute_liveness_detailed(argv[2]);
        std::cout << "total=" << rep.total_symbols()
                  << " product_live=" << rep.product_live_count
                  << " test_only=" << rep.test_only_count
                  << " tool_only=" << rep.tool_only_count
                  << " orphans=" << rep.orphan_count
                  << " ratio=" << rep.resolution_ratio() << "\n";
        return 0;
    }

    if (cmd == "watch") {
        const std::string repo = (argc >= 3) ? argv[2] : ".";
        cyber::kg::SemanticLatticeDaemon daemon(repo, "cli_watch");
        daemon.start();
        auto delta = daemon.sync_delta();
        std::cout << "live_kg epoch=" << delta.graph_epoch
                  << " tesseract_gen=" << daemon.tesseract_root().current_generation_id()
                  << " tracked_files=" << daemon.tracked_file_count()
                  << " live_nodes=" << daemon.live_node_count()
                  << " stale_nodes=" << daemon.stale_node_count()
                  << " watches=" << daemon.watch_count() << "\n";
        daemon.stop();
        return 0;
    }

    if (cmd == "tesseract") {
        const std::string repo = (argc >= 3) ? argv[2] : ".";
        cyber::kg::SemanticLatticeDaemon daemon(repo, "cli_tesseract");
        daemon.sync_delta();

        const auto& dg = daemon.deep_symbol_graph();
        size_t headers = 0, classes = 0, fields = 0, funcs = 0, macros = 0;
        for (const auto& n : dg.nodes) {
            switch (n.kind) {
                case cyber::hpc::SymbolKind::Header:   ++headers; break;
                case cyber::hpc::SymbolKind::Class:
                case cyber::hpc::SymbolKind::Struct:
                case cyber::hpc::SymbolKind::Union:    ++classes; break;
                case cyber::hpc::SymbolKind::Field:    ++fields;  break;
                case cyber::hpc::SymbolKind::Function:
                case cyber::hpc::SymbolKind::Method:   ++funcs;   break;
                case cyber::hpc::SymbolKind::Macro:    ++macros;  break;
                default: break;
            }
        }

        const auto view = daemon.project_live_view(4u, 32u);
        const auto& rcpt = view.loss_receipt;
        const auto frep = cyber::tesseract::FalsifierSuite::run_all(daemon.tesseract_root());
        const auto mat  = cyber::tesseract::evaluate_maturity(frep);

        std::cout << "tesseract generation=" << rcpt.source_generation_id
                  << " sha256=" << rcpt.source_sha256.substr(0, 16)
                  << " entities=" << rcpt.total_entities
                  << " headers=" << headers
                  << " classes_structs=" << classes
                  << " fields=" << fields
                  << " funcs_methods=" << funcs
                  << " macros=" << macros << "\n"
                  << "  projection_receipt emitted=" << rcpt.emitted_entities
                  << " dropped=" << rcpt.dropped_entities
                  << " lossless=" << (rcpt.lossless ? "true" : "false")
                  << " receipt_sha=" << rcpt.receipt_sha256.substr(0, 16) << "\n"
                  << "  falsifiers=" << frep.passed_count << "/" << frep.total_count
                  << " maturity=" << cyber::tesseract::maturity_level_name(mat) << "\n";
        return frep.all_passed() ? 0 : 3;
    }

    if (cmd == "hpc-audit") {
        const std::string repo   = (argc >= 3) ? argv[2] : ".";
        const std::string binary = (argc >= 4) ? argv[3] : "";
        cyber::kg::SemanticLatticeDaemon daemon(repo, "cli_hpc");
        daemon.sync_delta();
        const auto rep  = daemon.run_live_hpc_audit(binary);
        const auto proc = cyber::hpc::DeepSymbolGraphIngestor::ingest_live_proc_telemetry();
        const auto& dg  = daemon.deep_symbol_graph();

        uint64_t total_avx2 = 0, total_scalar = 0, total_indbr = 0;
        for (const auto& n : dg.nodes) {
            total_avx2   += n.avx2_fma_insn_count;
            total_scalar += n.scalar_insn_count;
            total_indbr  += n.indirect_branch_count;
        }

        std::cout << std::fixed << std::setprecision(4)
                  << "hpc_audit symbols=" << dg.nodes.size()
                  << " edges=" << dg.edges.size()
                  << " antipatterns=" << dg.antipatterns.size()
                  << " findings=" << rep.findings.size()
                  << " min_ricci=" << rep.curvature.min_forman_ricci
                  << " mean_ricci=" << rep.curvature.mean_forman_ricci
                  << " bottlenecks=" << rep.curvature.bottleneck_edges.size()
                  << " tesseract_gen=" << daemon.tesseract_root().current_generation_id() << "\n"
                  << "  isa_stats avx2_fma=" << total_avx2
                  << " scalar=" << total_scalar
                  << " indirect_br=" << total_indbr
                  << " proc_rss_kb=" << proc.rss_kb
                  << " proc_syscr=" << proc.syscr
                  << " proc_syscw=" << proc.syscw << "\n";

        const size_t top_n = std::min<size_t>(rep.findings.size(), 8u);
        for (size_t i = 0; i < top_n; ++i) {
            const auto& f = rep.findings[i];
            std::cout << "  [" << cyber::hpc::severity_name(f.severity) << "] "
                      << f.category << " " << f.symbol
                      << " (" << f.file_path << ":" << f.line << ")"
                      << " roi=" << f.roi << " — " << f.evidence << "\n";
        }

        /* Exercise the 12-D substrate curvature diagnostic on the live HPC
         * states. This is the production dispatch that can make
         * cognitive.substrate12d Exercised; the state is recorded at runtime,
         * never inferred from a symbol. */
        std::vector<cyber::substrate::Bivector12> connections;
        connections.reserve(std::min<size_t>(dg.edges.size(), 4096u));
        auto add_connection = [&connections](const cyber::hpc::State12D& a,
                                             const cyber::hpc::State12D& b) {
            cyber::substrate::Bivector12 A;
            A.clear();
            for (uint32_t i = 0; i < cyber::substrate::kAxes; ++i) {
                const int64_t ai = std::llround(static_cast<double>(a[i]) * 65536.0);
                const int64_t bi = std::llround(static_cast<double>(b[i]) * 65536.0);
                for (uint32_t j = i + 1; j < cyber::substrate::kAxes; ++j) {
                    const int64_t aj = std::llround(static_cast<double>(a[j]) * 65536.0);
                    const int64_t bj = std::llround(static_cast<double>(b[j]) * 65536.0);
                    const int64_t v = ((ai * bj) - (aj * bi)) / 65536;
                    A.set(i, j, static_cast<int32_t>(v));
                }
            }
            connections.push_back(A);
        };
        for (const auto& e : dg.edges) {
            if (connections.size() >= 4096) break;
            if (e.src >= rep.node_states.size() || e.dst >= rep.node_states.size()) continue;
            add_connection(rep.node_states[e.src], rep.node_states[e.dst]);
        }
        /* A graph with too few edges still has states to compare. */
        for (size_t i = 1; i < rep.node_states.size() && connections.size() < 2; ++i) {
            add_connection(rep.node_states[i - 1], rep.node_states[i]);
        }
        const auto substrate_rep = cyber::substrate::curvature_report(connections);
        if (connections.size() >= 2) {
            cyber::capability::record_substrate12d_dispatch(
                static_cast<uint32_t>(connections.size() * cyber::substrate::kPlaneCount));
        }
        std::cout << "substrate12d planes=" << cyber::substrate::kPlaneCount
                  << " connections=" << connections.size()
                  << " total_curvature=" << substrate_rep.total_curvature
                  << " defect=" << (substrate_rep.defect_detected ? "true" : "false") << "\n"
                  << "substrate12d_capability state="
                  << cyber::capability::substrate_runtime_state_name(
                         cyber::capability::substrate_runtime_state())
                  << "\n";
        return 0;
    }

    if (cmd == "gan-minimax") {
        const std::string repo = (argc >= 3) ? argv[2] : ".";
        uint32_t rounds = 6;
        if (argc >= 4) {
            rounds = static_cast<uint32_t>(std::stoul(argv[3]));
        }
        cyber::kg::SemanticLatticeDaemon daemon(repo, "cli_gan_minimax");
        daemon.sync_delta();
        const auto rep = daemon.run_live_minimax_gan(rounds);

        size_t live_kg_findings = 0;
        for (const auto& f : rep.findings) {
            if (f.kind == "LIVE_KG_DEFECT") ++live_kg_findings;
        }

        std::cout << std::fixed << std::setprecision(4)
                  << "gan_minimax rounds=" << rep.rounds.size()
                  << " auroc=" << rep.initial_heldout_auroc << "->" << rep.final_heldout_auroc
                  << " f1=" << rep.initial_heldout_f1 << "->" << rep.final_heldout_f1
                  << " evasions=" << rep.total_evasions_discovered
                  << " archive=" << rep.final_archive_occupied << "/64"
                  << " (" << (rep.final_archive_coverage * 100.0) << "%)"
                  << " antibodies=" << rep.antibodies.size()
                  << " findings=" << rep.findings.size()
                  << " live_kg_defects=" << live_kg_findings
                  << " tesseract_gen=" << daemon.tesseract_root().current_generation_id() << "\n";
        return 0;
    }

    if (cmd == "gan") {
        bool deep = false;
        for (int i = 2; i < argc; ++i) {
            if (std::string(argv[i]) == "--deep") deep = true;
        }
        cyber::assurance::GranularGanSuite suite;
        auto rep = suite.run(deep ? cyber::assurance::GanTier::DEEP_PROBE
                                  : cyber::assurance::GanTier::FAST_INCREMENTAL);
        std::cout << "gan planes=" << rep.passed_planes << "/" << rep.total_planes
                  << " duration_ms=" << rep.total_duration_ms
                  << " fast_budget=" << (rep.within_fast_budget ? "GREEN" : "OVER")
                  << " sha=" << rep.suite_sha256.substr(0, 16) << "\n";
        return (rep.failed_planes == 0) ? 0 : 3;
    }

    if (cmd == "gsn") {
        auto gsn = cyber::assurance::GsnAssuranceEngine::build_canonical_24();
        auto rep = gsn.derive();
        std::cout << "gsn root=" << cyber::assurance::to_string(rep.root_state)
                  << " total=" << rep.total_nodes
                  << " supported=" << rep.supported_count
                  << " unsupported=" << rep.unsupported_count
                  << " contradicted=" << rep.contradicted_count
                  << " nodata=" << rep.nodata_count << "\n";
        return 0;
    }

    if (cmd == "ratchets") {
        cyber::assurance::G0RatchetInputs in{};
        in.harness_root = ".";
        in.scaling_workload = [](size_t n) { uint64_t acc = 0; for (size_t i = 0; i < n; ++i) acc += (i * 2654435761ULL) ^ (i >> 3); volatile uint64_t sink = acc; (void)sink; };
        auto rep = cyber::assurance::G0RatchetSuite::run_all(in);
        std::cout << "ratchets passed=" << rep.passed_count << "/" << rep.results.size()
                  << " all_green=" << (rep.all_passed ? "true" : "false") << "\n";
        return rep.all_passed ? 0 : 3;
    }

    if (cmd == "doctor") {
        std::string oracles_dir = "oracles";
        bool json = false;
        for (int i = 2; i < argc; ++i) {
            const std::string a = argv[i];
            if (a == "--oracles" && i + 1 < argc) {
                oracles_dir = argv[++i];
            } else if (a == "--json") {
                json = true;
            }
        }
        auto r = cyber::fortress::run_honeypot_suite(oracles_dir);
        if (json) {
            std::cout << cyber::fortress::honeypot_result_json(r) << "\n";
            /* Typed exit: only the independent-corpus gate can pass. */
            return r.gate_verdict.rfind("PASS:", 0) == 0 ? 0 : 3;
        }
        std::cout << "honeypots=" << r.caught_positive << "/" << r.total_positive
                  << " fp=" << r.false_positives
                  << " inverse=" << r.inverse_handled << "/" << r.total_inverse << "\n";
        return (r.caught_positive == 60 && r.false_positives == 0) ? 0 : 3;
    }

    if (cmd == "hardware") {
        std::string sub = "caps";
        bool json = false;
        bool shell = false;
        for (int i = 2; i < argc; ++i) {
            const std::string a = argv[i];
            if (a == "--json") {
                json = true;
            } else if (a == "--shell") {
                shell = true;
            } else if (a == "caps" || a == "gpu" || a == "profile" || a == "resources") {
                sub = a;
            } else {
                std::cerr << "cyber hardware: unknown argument '" << a
                          << "' (expected caps|gpu|profile|resources [--json] [--shell])\n";
                return 1;
            }
        }

        int local_hour = -1;
        const std::time_t now = std::time(nullptr);
        std::tm local_tm{};
        if (now != static_cast<std::time_t>(-1) && localtime_r(&now, &local_tm) != nullptr) {
            local_hour = local_tm.tm_hour;
        }

        if (sub == "gpu" || sub == "profile") {
            const cyber::hardware::GpuIdentity identity = cyber::hardware::read_gpu_identity();
            const cyber::hardware::GpuTelemetry telemetry =
                cyber::hardware::read_gpu_telemetry(identity);
            const cyber::hardware::VulkanDeviceInfo vulkan =
                cyber::hardware::probe_vulkan_device();

            if (sub == "gpu") {
                cyber::hardware::GpuAdmissionRequest request;
                request.local_hour_24 = local_hour;
                const cyber::hardware::GpuAdmission admission =
                    cyber::hardware::admit_gpu_work(identity, telemetry, request);
                const cyber::hardware::GpuProcessAttribution attribution =
                    cyber::hardware::read_gpu_process_attribution(identity.pci_slot);
                if (json) {
                    std::cout << cyber::hardware::gpu_envelope_json(identity, telemetry, vulkan)
                              << "\n";
                    std::cout << cyber::hardware::gpu_admission_json(admission) << "\n";
                    std::cout << cyber::hardware::gpu_process_attribution_json(attribution)
                              << "\n";
                } else {
                    std::cout << "gpu present=" << (identity.present ? "true" : "false")
                              << " card=" << (identity.card_node.empty() ? "NODATA" : identity.card_node)
                              << " render=" << (identity.render_node.empty() ? "NODATA" : identity.render_node)
                              << " pci=" << (identity.is_rx6600() ? "1002:73ff" : "NODATA")
                              << " driver=" << (identity.driver.empty() ? "NODATA" : identity.driver)
                              << " hwmon=" << (identity.hwmon_node.empty() ? "NODATA" : identity.hwmon_node)
                              << "\n";
                    std::cout << "vram total=" << identity.vram_total_bytes
                              << " used=" << (telemetry.vram_used_bytes.has_value()
                                                   ? std::to_string(*telemetry.vram_used_bytes)
                                                   : std::string("NODATA"))
                              << " gtt_total=" << identity.gtt_total_bytes << "\n";
                    std::cout << "telemetry temp_edge="
                              << (telemetry.temp_edge_c.has_value()
                                      ? std::to_string(*telemetry.temp_edge_c) + "C"
                                      : std::string("NODATA"))
                              << " junction="
                              << (telemetry.temp_junction_c.has_value()
                                      ? std::to_string(*telemetry.temp_junction_c) + "C"
                                      : std::string("NODATA"))
                              << " mem="
                              << (telemetry.temp_mem_c.has_value()
                                      ? std::to_string(*telemetry.temp_mem_c) + "C"
                                      : std::string("NODATA"))
                              << " busy="
                              << (telemetry.gpu_busy_percent.has_value()
                                      ? std::to_string(*telemetry.gpu_busy_percent) + "%"
                                      : std::string("NODATA"))
                              << " power="
                              << (telemetry.power_watts.has_value()
                                      ? std::to_string(*telemetry.power_watts) + "W"
                                      : std::string("NODATA"))
                              << " fan="
                              << (telemetry.fan_rpm.has_value()
                                      ? std::to_string(*telemetry.fan_rpm) + "rpm"
                                      : std::string("NODATA"))
                              << "\n";
                    std::cout << "vulkan available=" << (vulkan.available ? "true" : "false")
                              << " match=" << (vulkan.preferred_match ? "true" : "false")
                              << " device=\"" << vulkan.device_name << "\""
                              << " driver=" << (vulkan.driver_name.empty() ? "NODATA" : vulkan.driver_name)
                              << " mesa=\"" << vulkan.driver_info << "\""
                              << " api=" << (vulkan.api_version_string.empty() ? "NODATA" : vulkan.api_version_string)
                              << " vram=" << vulkan.device_local_bytes << "\n";
                    std::cout << "admission verdict="
                              << cyber::hardware::gpu_admission_verdict_name(admission.verdict)
                              << " allowed=" << (admission.gpu_allowed ? "true" : "false")
                              << " inflight_cap=" << admission.inflight_cap
                              << " headroom=" << admission.vram_headroom_bytes
                              << " reason=" << admission.reason << "\n";
                    std::cout << "processes state=" << attribution.state
                              << " clients=" << attribution.processes_read
                              << " vram_kib=" << attribution.total_vram_kib
                              << " gtt_kib=" << attribution.total_gtt_kib;
                    if (!attribution.processes.empty()) {
                        std::cout << " top=" << attribution.processes.front().comm << ":"
                                  << attribution.processes.front().vram_kib << "KiB";
                    }
                    std::cout << "\n";
                }
                return identity.present ? 0 : 3;
            }

            const cyber::hardware::Rdna2Profile* base =
                cyber::hardware::rdna2_profile_for(identity);
            if (base == nullptr) {
                std::cerr << "NODATA:rdna2-profile-absent device="
                          << (identity.present ? "non-navi23" : "no-gpu") << "\n";
                if (json) std::cout << "{\"rdna2_profile\":null,\"state\":\"NODATA:rdna2-profile-absent\"}\n";
                return 3;
            }
            const cyber::hardware::Rdna2Profile profile =
                cyber::hardware::rdna2_autotune(*base, identity, telemetry);
            const std::string llama_flags = cyber::hardware::rdna2_llama_flags(profile);
            const std::string llama_env = cyber::hardware::rdna2_llama_env(
                profile, vulkan.preferred_match ? vulkan.device_index : 0xFFFFFFFFu);
            if (json) {
                std::cout << cyber::hardware::rdna2_profile_json(profile) << "\n";
            } else if (shell) {
                std::istringstream env_stream(llama_env);
                std::string line;
                while (std::getline(env_stream, line)) {
                    if (!line.empty()) std::cout << "export " << line << "\n";
                }
                std::cout << "CYBER_LLAMA_ARGS=\"" << llama_flags << "\"\n";
            } else {
                std::cout << "profile=" << profile.name << " gfx=" << profile.gfx_target
                          << " backend=" << profile.vulkan_backend
                          << " tune=" << profile.tune_state
                          << " (" << profile.tune_reason << ")\n";
                std::cout << "flags: " << llama_flags << "\n";
                std::cout << "env:\n" << llama_env;
            }
            return 0;
        }

        if (sub == "resources") {
            const cyber::resources::MemorySnapshot snapshot =
                cyber::resources::read_memory_snapshot();
            const cyber::resources::ThermalSnapshot thermal =
                cyber::resources::read_thermal_snapshot();
            const cyber::resources::ResourceTickAdmission tick =
                cyber::resources::evaluate_resource_tick(
                    cyber::resources::plan22_default_budget(), snapshot, 0);
            /* Plan 22 §9 actuation: the same envelope the daemon persists,
             * folded with the measured GPU envelope into one lease quota. */
            cyber::resources::LeaseActuationRequest lease_request;
            lease_request.budget         = cyber::resources::plan22_default_budget();
            lease_request.snapshot       = snapshot;
            lease_request.thermal        = thermal;
            lease_request.local_hour_24  = local_hour;
            const cyber::hardware::GpuIdentity lease_gpu_identity =
                cyber::hardware::read_gpu_identity();
            const cyber::hardware::GpuTelemetry lease_gpu_telemetry =
                cyber::hardware::read_gpu_telemetry(lease_gpu_identity);
            const cyber::resources::LeaseQuota lease_quota =
                cyber::resources::actuate_lease_quota(
                    lease_request, lease_gpu_identity, lease_gpu_telemetry);
            const std::string thermal_value =
                thermal.measured ? std::to_string(thermal.max_celsius) : std::string("NODATA");
            const std::string thermal_json =
                thermal.measured ? std::to_string(thermal.max_celsius)
                                 : std::string("\"NODATA\"");
            if (json) {
                std::cout << "{\"admitted\":" << (tick.admitted ? "true" : "false")
                          << ",\"chargeable_bytes\":" << tick.chargeable_bytes
                          << ",\"evidence_sha256\":\"" << tick.evidence_sha256 << "\""
                          << ",\"memory_state\":\"" << tick.state << "\""
                          << ",\"pressure\":\""
                          << cyber::resources::pressure_class_name(tick.pressure_class)
                          << "\",\"reclaim_step\":\""
                          << cyber::resources::reclaim_step_name(tick.step)
                          << "\",\"thermal\":\""
                          << cyber::resources::thermal_class_name(thermal.thermal_class)
                          << "\",\"thermal_celsius\":" << thermal_json << "}\n";
                std::cout << cyber::resources::lease_quota_json(lease_quota) << "\n";
            } else {
                std::cout << "memory state=" << tick.state
                          << " admitted=" << (tick.admitted ? "true" : "false")
                          << " chargeable=" << tick.chargeable_bytes
                          << " pressure="
                          << cyber::resources::pressure_class_name(tick.pressure_class)
                          << " reclaim_step="
                          << cyber::resources::reclaim_step_name(tick.step)
                          << " evidence=" << tick.evidence_sha256 << "\n";
                std::cout << "thermal class="
                          << cyber::resources::thermal_class_name(thermal.thermal_class)
                          << " max_c=" << thermal_value
                          << " zones=" << thermal.zone_count << "\n";
                std::cout << "lease state="
                          << cyber::resources::lease_state_name(lease_quota.state)
                          << " cpu_allowed=" << (lease_quota.cpu_work_allowed ? "true" : "false")
                          << " gpu_allowed=" << (lease_quota.gpu_work_allowed ? "true" : "false")
                          << " cpu_slots=" << lease_quota.cpu_slots
                          << " gpu_slots=" << lease_quota.gpu_slots
                          << " wip_cap=" << lease_quota.wip_cap
                          << " prefill_batch=" << lease_quota.prefill_batch
                          << " vram_budget=" << lease_quota.vram_budget_bytes
                          << " gtt_budget=" << lease_quota.gtt_budget_bytes
                          << " thermal_cap_c=" << lease_quota.thermal_cap_c
                          << " gpu_verdict=" << lease_quota.gpu_verdict
                          << " gpu_state=" << lease_quota.gpu_state
                          << " evidence=" << lease_quota.evidence_sha256.substr(0, 16)
                          << "\n";
            }
            return 0;
        }

        const cyber::hardware::HardwareCaps caps = cyber::hardware::detect_hardware();
        if (json) {
            std::cout << cyber::hardware::make_capability_receipt(caps, "").json << "\n";
        } else {
            std::cout << "cpu vendor=" << (caps.vendor.empty() ? "NODATA" : caps.vendor)
                      << " family=" << caps.family << " model=" << caps.model
                      << " rung="
                      << cyber::hardware::isa_rung_name(cyber::hardware::best_rung(caps))
                      << " baseline=" << cyber::hardware::baseline_state(caps) << "\n";
            std::cout << "cores logical=" << caps.logical_cores
                      << " physical=" << caps.physical_cores
                      << " smt=" << (caps.smt ? "true" : "false")
                      << " numa=" << caps.numa_nodes << "\n";
            std::cout << "ram total=" << caps.total_ram_bytes
                      << " available=" << caps.available_ram_bytes
                      << " thermal_sensor=" << (caps.thermal_sensor_present ? "true" : "false")
                      << " zones=" << caps.thermal_zone_count
                      << " rapl=" << (caps.rapl_present ? "true" : "false") << "\n";
        }
        return 0;
    }

    if (cmd == "plan13-diagnostics") {
        /* Deterministic in-process fixtures for the Plan 13 mechanisms with a
         * typed status per arm and a 64-hex receipt only when an arm is
         * proved. Exit 1 keeps an unproved arm visible instead of a silent 0. */
        bool json = false;
        for (int i = 2; i < argc; ++i) {
            if (std::string(argv[i]) == "--json") json = true;
        }
        const cyber::plan13::DiagnosticReport report =
            cyber::plan13::run_diagnostics();
        if (json) {
            std::cout << report.to_json() << "\n";
        } else {
            for (const auto& arm : report.arms) {
                std::cout << "plan13 " << arm.mechanism << " "
                          << (arm.proved ? "proved=true" : "proved=false")
                          << " status=" << arm.status
                          << " receipt="
                          << (arm.receipt.empty() ? "NODATA:no-receipt"
                                                  : arm.receipt)
                          << "\n";
            }
            std::cout << "plan13_diagnostics all_proved="
                      << (report.all_proved ? "true" : "false")
                      << " receipt="
                      << (report.receipt.empty() ? "NODATA:no-receipt"
                                                 : report.receipt)
                      << "\n";
        }
        return report.all_proved ? 0 : 1;
    }

    if (cmd == "tier-a-probe") {
        bool json = false;
        std::string gguf;
        for (int i = 2; i < argc; ++i) {
            const std::string a = argv[i];
            if (a == "--json") json = true;
            else if (a == "--gguf" && i + 1 < argc) gguf = argv[++i];
            else {
                std::cerr << "tier-a-probe: unknown argument " << a << "\n";
                return 1;
            }
        }
        if (gguf.empty()) gguf = cyber::capability::tier_a_libllama_default_gguf_path();
        cyber::control::DlLlamaApi api;
        cyber::control::TierAProbeResult res;
        if (api.load()) {
            res = cyber::control::run_tier_a_model_probe(api, gguf, 128);
        } else {
            res.model_path        = gguf;
            res.n_ctx             = 128;
            res.loaded            = false;
            res.linked_in_process = api.linked_in_process();
            res.link_mode         = cyber::control::llama_link_mode_name(api.link_mode());
            res.loaded_path       = api.loaded_path();
            res.error = api.error().empty() ? "NODATA:tier-a-libllama-unavailable"
                                            : api.error();
        }
        const cyber::control::InProcessInferenceProbe probe =
            cyber::control::in_process_inference_probe(&api);
        if (json) {
            std::cout << "{\"schema\":\"cyber.tier_a_cli_probe.v1\",\"result\":"
                      << res.to_json() << ",\"inproc_probe\":" << probe.to_json()
                      << "}\n";
        } else {
            std::cout << "tier_a_probe ok=" << (res.ok ? "true" : "false")
                      << " linked_in_process=" << (res.linked_in_process ? "true" : "false")
                      << " link_mode=" << res.link_mode
                      << " model_loaded=" << (res.model_loaded ? "true" : "false")
                      << " context_initialized="
                      << (res.context_initialized ? "true" : "false")
                      << " decode_rc=" << res.decode_rc
                      << " n_embd=" << res.n_embd
                      << " n_layer=" << res.n_layer
                      << " bos=" << res.bos
                      << " receipt=" << (res.ok ? res.receipt_sha256() : "NODATA")
                      << " error=" << (res.error.empty() ? "none" : res.error) << "\n";
        }
        return res.ok ? 0 : 2;
    }

    if (cmd == "self-check") {
        bool json = false;
        bool tier_a = false;
        for (int i = 2; i < argc; ++i) {
            const std::string a = argv[i];
            if (a == "--json") json = true;
            else if (a == "--tier-a") tier_a = true;
        }
        if (!tier_a && cyber::capability::tier_a_libllama_probe_auto_enabled()) tier_a = true;

        const int frontier_promoted = cyber::capability::run_frontier_canaries(tier_a);
        const auto registry = cyber::capability::build_default_registry();
        cyber::capability::SelfCheckProbes probes;
        probes.entry_point_live        = entry_point_live;
        probes.mcp_tool_executes       = mcp_tool_executes;
        probes.mcp_tool_evidence       = mcp_tool_evidence;
        probes.pipeline_wired_in_daemon = pipeline_wired_in_daemon;
        probes.canary                  = canary_evidence;
        const auto report = cyber::capability::run_self_check(registry, probes);

        if (json) {
            std::cout << report.json << "\n";
        } else {
            std::cout << "self_check ok=" << (report.ok ? "true" : "false")
                      << " total=" << report.total
                      << " admissible=" << report.admissible
                      << " nodata=" << report.nodata
                      << " frontier_canaries_promoted=" << frontier_promoted
                      << " tier_a=" << (tier_a ? "true" : "false") << "\n"
                      << "registry_sha256=" << registry.sha256_hex() << "\n";
            for (const auto& id : report_nodata_ids(report)) {
                std::string reason;
                for (const auto& cap : registry.all()) {
                    if (cap.id == id) { reason = cap.nodata_reason; break; }
                }
                std::cout << "NODATA " << id << " " << reason << "\n";
            }
            const auto& tools = cyber::capability::mcp_tool_status();
            size_t implemented = 0;
            for (const auto& t : tools) {
                if (t.implemented) ++implemented;
            }
            std::cout << "mcp_tools advertised=" << tools.size()
                      << " implemented=" << implemented
                      << " nodata=" << (tools.size() - implemented) << "\n";
            for (const auto& f : report.failures) std::cout << "FAILURE " << f << "\n";
        }
        return report.ok ? 0 : 2;
    }

    if (cmd == "self-model") {
        bool json = false;
        cyber::self::Options options;
        for (int i = 2; i < argc; ++i) {
            const std::string a = argv[i];
            if (a == "--json") {
                json = true;
            } else if (a == "--repo" && i + 1 < argc) {
                options.harness_root = argv[++i];
            } else if (a == "--control-db" && i + 1 < argc) {
                options.control_db = argv[++i];
            } else if (a == "--goals-db" && i + 1 < argc) {
                options.goals_db = argv[++i];
            } else if (a == "--index-db" && i + 1 < argc) {
                options.index_db = argv[++i];
            } else {
                std::cerr << "self-model: unknown argument " << a << "\n";
                return 1;
            }
        }
        if (options.control_db.empty()) {
            options.control_db = (std::filesystem::path(options.harness_root) / "build" /
                                  "cyberd_control.db").string();
        }
        if (options.goals_db.empty()) {
            options.goals_db = (std::filesystem::path(options.harness_root) / ".cyber" /
                                "goals.db").string();
        }
        if (options.index_db.empty()) {
            if (const char* env = std::getenv("CYBER_WORKSPACE_DB")) options.index_db = env;
        }

        /* The census must be the live self-check census. Promote the same
         * frontier canaries `cyber self-check` promotes before probing,
         * including the tier-A canary when it is auto-enabled on this host;
         * otherwise every canary-backed capability reports canary-not-run-in-
         * this-process (or tier-a-probe-not-requested) and `cyber self-model`
         * disagrees with `cyber self-check` about the same host. */
        const bool tier_a_auto =
            cyber::capability::tier_a_libllama_probe_auto_enabled();
        (void)cyber::capability::run_frontier_canaries(tier_a_auto);
        const auto registry = cyber::capability::build_default_registry();
        cyber::capability::SelfCheckProbes probes;
        probes.entry_point_live        = entry_point_live;
        probes.mcp_tool_executes       = mcp_tool_executes;
        probes.mcp_tool_evidence       = mcp_tool_evidence;
        probes.pipeline_wired_in_daemon = pipeline_wired_in_daemon;
        probes.canary                  = canary_evidence;
        const auto report = cyber::capability::run_self_check(registry, probes);
        options.capabilities_report = &report;

        const cyber::self::SelfModel model = cyber::self::assemble(options);
        std::cout << (json ? cyber::self::to_json(model) : cyber::self::render(model));
        return 0;
    }

    if (cmd == "search") {
        bool json = false;
        bool registry_mode = false;
        bool seal_mode = false;
        std::string query;
        std::string corpus_dir;
        std::string url_template;
        std::string plugin_id;
        std::string license;
        std::string provenance;
        size_t max_results = 8;
        uint32_t requested_mask = 0;
        uint32_t granted_mask = 0;
        std::vector<std::string> hosts;
        for (int i = 2; i < argc; ++i) {
            const std::string a = argv[i];
            if (a == "--json") {
                json = true;
            } else if (a == "--registry") {
                registry_mode = true;
            } else if (a == "--seal" && i + 1 < argc) {
                seal_mode = true;
                plugin_id = argv[++i];
            } else if (a == "--corpus" && i + 1 < argc) {
                corpus_dir = argv[++i];
            } else if (a == "--max" && i + 1 < argc) {
                try {
                    max_results = static_cast<size_t>(std::stoull(argv[++i]));
                } catch (...) {
                    std::cerr << "search: invalid --max value\n";
                    return 1;
                }
                if (max_results == 0 || max_results > 256) max_results = 8;
            } else if (a == "--host" && i + 1 < argc) {
                hosts.push_back(argv[++i]);
            } else if (a == "--url-template" && i + 1 < argc) {
                url_template = argv[++i];
            } else if (a == "--requested-mask" && i + 1 < argc) {
                try {
                    requested_mask = static_cast<uint32_t>(std::stoul(argv[++i], nullptr, 0));
                } catch (...) {
                    std::cerr << "search: invalid --requested-mask value\n";
                    return 1;
                }
            } else if (a == "--granted-mask" && i + 1 < argc) {
                try {
                    granted_mask = static_cast<uint32_t>(std::stoul(argv[++i], nullptr, 0));
                } catch (...) {
                    std::cerr << "search: invalid --granted-mask value\n";
                    return 1;
                }
            } else if (a == "--license" && i + 1 < argc) {
                license = argv[++i];
            } else if (a == "--provenance" && i + 1 < argc) {
                provenance = argv[++i];
            } else if (!a.empty() && a[0] == '-') {
                std::cerr << "search: unknown argument " << a << "\n";
                return 1;
            } else if (query.empty()) {
                query = a;
            } else {
                query += " " + a;
            }
        }

        /* Production Foundry registry view (CapabilityLattice manifest). */
        if (registry_mode) {
            const auto& lattice = cyber::net_search::production_foundry_lattice();
            if (json) {
                std::cout << "{\"ok\":true,\"active\":" << lattice.active_count()
                          << ",\"total\":" << lattice.total_count() << ",\"instruments\":[";
                bool first_inst = true;
                for (uint32_t s = 0; s < cyber::net_search::LATTICE_SUITE_COUNT; ++s) {
                    const auto suite = static_cast<cyber::net_search::LatticeSuite>(s);
                    for (const auto& inst : lattice.list_suite(suite)) {
                        if (!first_inst) std::cout << ",";
                        first_inst = false;
                        std::cout << "{\"id\":" << json_quote(inst.id)
                                  << ",\"suite\":" << json_quote(cyber::net_search::lattice_suite_name(inst.suite))
                                  << ",\"capability_key\":" << json_quote(inst.capability_key)
                                  << ",\"active\":" << (inst.retired ? "false" : "true")
                                  << ",\"license\":" << json_quote(inst.license)
                                  << ",\"provenance_sha256\":" << json_quote(inst.provenance_sha256)
                                  << ",\"manifest_sha256\":"
                                  << json_quote(cyber::net_search::lattice_manifest_sha256(inst))
                                  << ",\"requested_mask\":" << inst.requested_mask
                                  << ",\"granted_mask\":" << inst.granted_mask << "}";
                    }
                }
                std::cout << "]}\n";
            } else {
                std::cout << "foundry_lattice active=" << lattice.active_count()
                          << " total=" << lattice.total_count() << "\n";
                for (uint32_t s = 0; s < cyber::net_search::LATTICE_SUITE_COUNT; ++s) {
                    const auto suite = static_cast<cyber::net_search::LatticeSuite>(s);
                    for (const auto& inst : lattice.list_suite(suite)) {
                        std::cout << "  " << inst.id << " suite="
                                  << cyber::net_search::lattice_suite_name(inst.suite)
                                  << " capability=" << inst.capability_key
                                  << " active=" << (inst.retired ? 0 : 1) << "\n";
                    }
                }
            }
            return 0;
        }

        /* Production seal path: unregistered tools are refused. */
        if (seal_mode) {
            const auto& lattice = cyber::net_search::production_foundry_lattice();
            cyber::net_search::FoundrySealRequest req;
            req.plugin_id = plugin_id;
            req.requested_mask = requested_mask;
            req.granted_mask = granted_mask;
            req.license = license;
            req.provenance_sha256 = provenance;
            const auto receipt = cyber::net_search::seal_foundry_instrument(lattice, req);
            if (json) {
                std::cout << receipt.to_json() << "\n";
            } else {
                std::cout << "foundry_seal plugin=" << plugin_id << " sealed="
                          << (receipt.sealed ? 1 : 0) << " code=" << receipt.code
                          << " detail=" << receipt.detail
                          << " manifest_sha256=" << receipt.manifest_sha256 << "\n";
            }
            return receipt.sealed ? 0 : 1;
        }

        if (query.empty()) {
            std::cerr << "Usage: cyber search <query> [--json] [--max <n>] [--corpus <dir>]"
                         " [--host <h>]... [--url-template <https-url-with-{query}>]\n";
            return 1;
        }

        /* Production web research path.  Without --host the fetcher is
         * deliberately offline: status=0, which web_research records as a
         * typed NODATA:no-network:<url> line, never a fabricated result.  With
         * --host the allowlist is the only egress permit and every request
         * runs through the live five-point rail seam (TLS, SSRF, bounded
         * timeouts, signed per-hop receipts) in net_rails.cpp. */
        cyber::web::WebQuery wq;
        wq.question = query;
        wq.max_results = max_results;
        wq.max_passages = max_results;
        cyber::web::WebOptions wopt;
        wopt.max_queries = 1;
        if (!url_template.empty()) {
            wopt.search_url_template = url_template;
        } else if (!hosts.empty()) {
            wopt.search_url_template = "https://" + hosts.front() + "/search?q={query}";
        }
        cyber::web::WebResearchPolicy rpolicy;
        rpolicy.allowed_hosts = hosts;
        cyber::web::Fetcher fetcher =
            [](const std::string& url, const std::string&) -> cyber::web::FetchResult {
            cyber::web::FetchResult r;
            r.status = 0;
            r.final_url = url;
            r.elapsed_ms = 0;
            return r;
        };
        std::unique_ptr<cyber::net_search::LiveHttpsFetcher> live_fetcher;
        if (!hosts.empty()) {
            cyber::net_search::LiveFetchOptions live;
            live.allowed_hosts = hosts;
            live.per_host_min_interval_ms = 250;
            live.wait_for_rate_limit = true;
            live.rail_budget.max_requests = 64;
            live.rail_budget.max_bytes = 32u * 1024u * 1024u;
            live.rail_budget.max_wall_ms = 300000;
            live_fetcher =
                std::make_unique<cyber::net_search::LiveHttpsFetcher>(std::move(live));
            fetcher = [raw = live_fetcher.get()](const std::string& url,
                                                const std::string& user_agent) {
                return raw->fetch(url, user_agent);
            };
        }
        const cyber::web::WebResearchReport report =
            cyber::web::research_ex(wq, fetcher, wopt, rpolicy);
        std::vector<std::string> nodata = report.brief.nodata;

        std::vector<cyber::net_search::WebDoc> candidates;
        if (!corpus_dir.empty()) {
            std::error_code ec;
            const fs::path croot = fs::weakly_canonical(fs::path(corpus_dir), ec);
            if (ec || !fs::is_directory(croot, ec)) {
                nodata.push_back("NODATA:corpus-missing:" + corpus_dir);
            } else {
                std::string rights_class = "NODATA:rights-unknown";
                {
                    std::ifstream sidecar(croot / "RIGHTS.md");
                    std::string text((std::istreambuf_iterator<char>(sidecar)),
                                     std::istreambuf_iterator<char>());
                    std::string lower = text;
                    for (char& c : lower) {
                        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                    }
                    if (sidecar && !text.empty()) {
                        if (lower.find("quarantine") != std::string::npos ||
                            lower.find("unknown") != std::string::npos) {
                            rights_class = "UnknownQuarantine";
                        } else if (lower.find("local_research") != std::string::npos ||
                                   lower.find("local research") != std::string::npos) {
                            rights_class = "local_research";
                        } else if (lower.find("permissive") != std::string::npos) {
                            rights_class = "Permissive";
                        } else if (lower.find("owner") != std::string::npos ||
                                   lower.find("operator") != std::string::npos) {
                            rights_class = "OwnerAuthorized";
                        }
                    }
                    if (rights_class == "NODATA:rights-unknown") {
                        rights_class = cyber::workspace::rights_class_name(
                            cyber::workspace::classify_rights(croot));
                    }
                }
                const std::string repo_uid = cyber::core::sha256_hex(croot.string());
                const std::string generation =
                    cyber::core::sha256_hex(croot.string() + "|" + rights_class);
                size_t files = 0;
                fs::recursive_directory_iterator it(
                    croot, fs::directory_options::skip_permission_denied, ec);
                const fs::recursive_directory_iterator end;
                if (ec) {
                    nodata.push_back("NODATA:corpus-read-failed:" + ec.message());
                }
                while (!ec && it != end) {
                    if (it->is_regular_file(ec)) {
                        if (++files > 256) {
                            nodata.push_back("NODATA:corpus-truncated:max-files-256");
                            break;
                        }
                        std::ifstream in(it->path(), std::ios::binary);
                        std::string content;
                        if (in) {
                            char buf[65536];
                            constexpr size_t kMaxCorpusFile = 256u * 1024u;
                            while (content.size() < kMaxCorpusFile) {
                                const size_t want =
                                    std::min(sizeof(buf), kMaxCorpusFile - content.size());
                                in.read(buf, static_cast<std::streamsize>(want));
                                const std::streamsize got = in.gcount();
                                if (got <= 0) break;
                                content.append(buf, static_cast<size_t>(got));
                                if (!in) break;
                            }
                        }
                        if (!content.empty()) {
                            const std::string rel =
                                it->path().lexically_relative(croot).generic_string();
                            cyber::net_search::WebDoc d;
                            d.title = rel;
                            d.url = "file://" + it->path().string();
                            std::string snippet = content.substr(0, 512);
                            for (char& c : snippet) {
                                if (c == '\n' || c == '\r' || c == '\t') c = ' ';
                            }
                            d.snippet = std::move(snippet);
                            d.sanitized = true;
                            d.fetched_at_ns = cyber::core::now_ns();
                            d.provenance.repo_uid = repo_uid;
                            d.provenance.generation = generation;
                            d.provenance.file = rel;
                            d.provenance.symbol_uid = cyber::core::sha256_hex(rel);
                            d.provenance.rights_class = rights_class;
                            candidates.push_back(std::move(d));
                        }
                    }
                    it.increment(ec);
                }
            }
        }
        for (const cyber::web::Passage& p : report.brief.passages) {
            cyber::net_search::WebDoc d;
            d.title = p.title;
            d.url = p.url;
            d.snippet = p.snippet;
            d.sanitized = true;
            d.fetched_at_ns = cyber::core::now_ns();
            d.provenance.repo_uid =
                "web:" + cyber::core::sha256_hex(p.url).substr(0, 16);
            d.provenance.generation = report.brief.sha256;
            d.provenance.file = p.url;
            d.provenance.symbol_uid = p.source_sha;
            d.provenance.rights_class = "local_research";
            candidates.push_back(std::move(d));
        }

        struct SearchReject {
            std::string code;
            std::string detail;
            std::string file;
        };
        cyber::net_search::WeblIndex ingest_index;
        std::vector<cyber::net_search::WebDoc> accepted;
        std::vector<SearchReject> rejects;
        uint64_t doc_id = 1;
        for (auto& d : candidates) {
            const auto gate = cyber::net_search::index_document_with_rights(
                ingest_index, doc_id, d.url, d.title, d.title + " " + d.snippet,
                d.provenance, d.quarantine_mask);
            if (gate.indexed) {
                accepted.push_back(std::move(d));
            } else {
                rejects.push_back({gate.code, gate.detail, d.provenance.file});
                if (!gate.code.empty()) nodata.push_back(gate.code);
            }
            ++doc_id;
        }

        std::vector<cyber::net_search::WebDoc> results;
        std::string code;
        if (accepted.empty()) {
            for (const std::string& n : report.brief.nodata) {
                if (n.rfind("NODATA:no-network", 0) == 0) {
                    code = n;
                    break;
                }
            }
            if (code.empty() && !report.brief.nodata.empty()) {
                code = report.brief.nodata.front();
            } else if (code.empty() && !rejects.empty()) {
                code = rejects.front().code;
            } else if (code.empty()) {
                code = "NODATA:no-results";
            }
        } else {
            results = cyber::net_search::rank_documents(query, accepted, max_results, true);
            code = results.empty() ? "NODATA:no-results" : "OK";
        }
        const bool ok = !results.empty();

        if (json) {
            std::cout << "{\"ok\":" << (ok ? "true" : "false")
                      << ",\"query\":" << json_quote(query)
                      << ",\"backend\":\"web_research+webl_avx2\""
                      << ",\"code\":" << json_quote(code)
                      << ",\"brief_sha256\":" << json_quote(report.brief.sha256)
                      << ",\"queries_run\":[";
            for (size_t i = 0; i < report.brief.queries_run.size(); ++i) {
                if (i != 0) std::cout << ",";
                std::cout << json_quote(report.brief.queries_run[i]);
            }
            std::cout << "],\"nodata\":[";
            for (size_t i = 0; i < nodata.size(); ++i) {
                if (i != 0) std::cout << ",";
                std::cout << json_quote(nodata[i]);
            }
            std::cout << "],\"results\":[";
            for (size_t i = 0; i < results.size(); ++i) {
                const auto& d = results[i];
                if (i != 0) std::cout << ",";
                std::cout << "{\"title\":" << json_quote(d.title)
                          << ",\"url\":" << json_quote(d.url)
                          << ",\"snippet\":" << json_quote(d.snippet)
                          << ",\"score_q20\":" << d.score_q20
                          << ",\"repo_uid\":" << json_quote(d.provenance.repo_uid)
                          << ",\"generation\":" << json_quote(d.provenance.generation)
                          << ",\"file\":" << json_quote(d.provenance.file)
                          << ",\"symbol_uid\":" << json_quote(d.provenance.symbol_uid)
                          << ",\"rights_class\":" << json_quote(d.provenance.rights_class)
                          << ",\"provenance\":"
                          << (cyber::net_search::check_search_provenance(d.provenance).empty()
                                  ? "true"
                                  : "false")
                          << "}";
            }
            std::cout << "],\"rejected\":[";
            for (size_t i = 0; i < rejects.size(); ++i) {
                if (i != 0) std::cout << ",";
                std::cout << "{\"code\":" << json_quote(rejects[i].code)
                          << ",\"detail\":" << json_quote(rejects[i].detail)
                          << ",\"file\":" << json_quote(rejects[i].file) << "}";
            }
            std::cout << "]}\n";
        } else {
            std::cout << "search query=" << json_quote(query) << " code=" << code
                      << " results=" << results.size()
                      << " brief_sha256=" << report.brief.sha256 << "\n";
            for (const auto& d : results) {
                std::cout << "  score_q20=" << d.score_q20 << " file=" << d.provenance.file
                          << " rights=" << d.provenance.rights_class
                          << " repo_uid=" << d.provenance.repo_uid
                          << " generation=" << d.provenance.generation
                          << " symbol_uid=" << d.provenance.symbol_uid
                          << " url=" << d.url << "\n";
            }
            for (const auto& n : nodata) std::cout << "  " << n << "\n";
            for (const auto& r : rejects) {
                std::cout << "  rejected " << r.code << " file=" << r.file << "\n";
            }
        }
        return 0;
    }

    if (cmd == "research-phase" || cmd == "research") {
        bool json = false;
        int start = 2;
        if (cmd == "research") {
            if (argc < 3 || std::string(argv[2]) != "run") {
                std::cerr << "research: expected subcommand 'run'\n"
                          << "usage: cyber research run --campaign <id> [--focus <text>]"
                             " [--repo <root>] [--create] [--json]\n";
                return 1;
            }
            start = 3;
        }
        cyber::research::Options options;
        for (int i = start; i < argc; ++i) {
            const std::string a = argv[i];
            if (a == "--json") {
                json = true;
            } else if (a == "--campaign" && i + 1 < argc) {
                options.campaign_id = argv[++i];
            } else if (a == "--focus" && i + 1 < argc) {
                options.campaign_focus = argv[++i];
            } else if (a == "--create") {
                options.campaign_create = true;
            } else if (a == "--repo" && i + 1 < argc) {
                options.harness_root = argv[++i];
            } else if ((a == "--workspace-db") && i + 1 < argc) {
                options.workspace_db = argv[++i];
            } else if ((a == "--memory-db" || a == "--mem-db") && i + 1 < argc) {
                options.memory_db = argv[++i];
            } else if (a == "--ledger-db" && i + 1 < argc) {
                options.ledger_db = argv[++i];
            } else if (a == "--project-memory-dir" && i + 1 < argc) {
                options.project_memory_dir = argv[++i];
            } else if (a == "--extra-db" && i + 1 < argc) {
                options.extra_agent_paths.emplace_back(argv[++i]);
            } else if (a == "--max-sources" && i + 1 < argc) {
                options.max_sources = static_cast<std::size_t>(std::stoull(argv[++i]));
            } else if (a == "--proposer" && i + 1 < argc) {
                /* The model-facing ideation proposer: it only proposes, the
                 * deterministic engine still measures and critiques. */
                const std::string mode = argv[++i];
                if (mode == "subq") {
                    options.proposer = cyber::invent::make_subq_proposer("");
                } else if (mode == "stub") {
                    /* A deterministic proposer for hermetic gate fixtures. It is
                     * a real IdeationProposer: invent() still measures novelty,
                     * critiques the acceptance test and dedupes its output - only
                     * the model call is replaced. One idea per usable seed keeps
                     * every target distinct, so the dedupe counter stays a
                     * measurement (0) rather than an artifact of the fixture. */
                    options.proposer = [](const std::vector<cyber::invent::Seed>& seeds,
                                          std::size_t max_ideas, std::string* nodata) {
                        std::vector<cyber::invent::ProposedIdea> ideas;
                        for (const cyber::invent::Seed& seed : seeds) {
                            if (max_ideas != 0 && ideas.size() >= max_ideas) break;
                            std::string file = seed.target_file;
                            if (file.empty()) {
                                std::string slug;
                                for (const char c : seed.id) {
                                    const bool plain = (c >= 'a' && c <= 'z') ||
                                                       (c >= 'A' && c <= 'Z') ||
                                                       (c >= '0' && c <= '9');
                                    slug.push_back(plain ? c : '_');
                                }
                                file = "src/fixture/" + slug + ".cpp";
                            }
                            cyber::invent::ProposedIdea idea;
                            idea.title = "Close the measured gap at " + seed.id;
                            idea.thesis = seed.text +
                                          " Closing it is measured against the current behaviour.";
                            idea.acceptance_test =
                                "metric=gap_closed; control=current_behaviour; threshold=0";
                            idea.target_file = file;
                            idea.target_symbol = seed.target_symbol.empty()
                                                     ? std::string("fixture_entry")
                                                     : seed.target_symbol;
                            idea.scale = "Function";
                            ideas.push_back(std::move(idea));
                        }
                        if (ideas.empty() && nodata != nullptr) {
                            *nodata = "NODATA:fixture-proposer:no-seeds";
                        }
                        return ideas;
                    };
                } else if (mode != "off") {
                    std::cerr << "research-phase: --proposer must be subq, stub or off\n";
                    return 1;
                }
            } else {
                std::cerr << (cmd == "research" ? "research run" : "research-phase")
                          << ": unknown argument " << a << "\n";
                return 1;
            }
        }
        if (cmd == "research" && options.campaign_id.empty()) {
            std::cerr << "research run: --campaign <id> is required\n";
            return 1;
        }

        std::string err;
        const cyber::research::PhaseResult result = cyber::research::run(options, &err);
        std::string nodata = result.nodata;
        if (nodata.empty() && !err.empty()) nodata = err;

        if (json) {
            const auto esc = [](const std::string& s) {
                std::string out;
                out.reserve(s.size() + 2);
                for (const char c : s) {
                    switch (c) {
                        case '"':  out += "\\\""; break;
                        case '\\': out += "\\\\"; break;
                        case '\n': out += "\\n"; break;
                        case '\r': out += "\\r"; break;
                        case '\t': out += "\\t"; break;
                        default:
                            if (static_cast<unsigned char>(c) < 0x20) {
                                char buf[8];
                                std::snprintf(buf, sizeof buf, "\\u%04x",
                                              static_cast<unsigned>(
                                                  static_cast<unsigned char>(c)));
                                out += buf;
                            } else {
                                out += c;
                            }
                    }
                }
                return out;
            };
            std::cout << "{\"ok\":" << (result.ok ? "true" : "false")
                      << ",\"sources\":" << result.sources
                      << ",\"records\":" << result.records
                      << ",\"sessions\":" << result.sessions
                      << ",\"projects_folded\":" << result.projects_folded
                      << ",\"mag_nodes\":" << result.mag_nodes
                      << ",\"mag_edges\":" << result.mag_edges
                      << ",\"macro_plans\":" << result.macro_plans
                      << ",\"subsystem_plans\":" << result.subsystem_plans
                      << ",\"llm_first_proposals\":" << result.proposals_llm
                      << ",\"proposals_tpl\":" << result.proposals_tpl
                      << ",\"pipe_collisions\":" << result.pipe_collisions
                      << ",\"goals_dispatched\":" << result.goals_dispatched
                      << ",\"campaign\":\"" << esc(options.campaign_id) << "\""
                      << ",\"campaign_focus\":\"" << esc(options.campaign_focus) << "\""
                      << ",\"dag_resumed\":" << (result.dag_resumed ? "true" : "false")
                      << ",\"resumed_from\":\"" << esc(result.resumed_from) << "\""
                      << ",\"ledger_sha\":\"" << esc(result.ledger_sha) << "\""
                      << ",\"nodata\":\"" << esc(nodata) << "\"}\n";
        } else {
            std::cout << "research_phase ok=" << (result.ok ? 1 : 0)
                      << " campaign=" << options.campaign_id
                      << " resumed=" << (result.dag_resumed ? 1 : 0)
                      << " sources=" << result.sources
                      << " records=" << result.records
                      << " sessions=" << result.sessions
                      << " folded=" << result.projects_folded
                      << " mag=" << result.mag_nodes << "/" << result.mag_edges
                      << " plans=macro:" << result.macro_plans
                      << ",subsystems:" << result.subsystem_plans
                      << " llm_first_proposals=" << result.proposals_llm
                      << " proposals_tpl=" << result.proposals_tpl
                      << " pipe_collisions=" << result.pipe_collisions
                      << " goals_dispatched=" << result.goals_dispatched
                      << " sha=" << result.ledger_sha
                      << " nodata=" << nodata << "\n";
        }
        return result.ok ? 0 : 3;
    }

    if (cmd == "replay") {
        uint64_t from_seq = 1, to_seq = 10;
        for (int i = 2; i < argc; ++i) {
            std::string a = argv[i];
            if (a == "--from" && i + 1 < argc) from_seq = std::stoull(argv[++i]);
            if (a == "--to"   && i + 1 < argc) to_seq   = std::stoull(argv[++i]);
        }
        cyber::control::LamportEventLog log;
        for (uint64_t i = 1; i <= to_seq; ++i) {
            log.append("cyber_cli", "CYCLE_STEP", "{\"step\":" + std::to_string(i) + "}");
        }
        auto rep = log.replay(from_seq, to_seq);
        const bool ok = (rep.status == cyber::control::ReplayStatus::OK);
        std::cout << "replay ok=" << (ok ? "true" : "false")
                  << " events=" << rep.replayed_count
                  << " digest=" << rep.final_checkpoint_sha.substr(0, 16) << "\n";
        return ok ? 0 : 4;
    }

    if (cmd == "status") {
        std::cout << "abi=0x" << std::hex << cyber_abi_version() << std::dec
                  << " rss_mib=" << cyber::core::get_process_rss_mib()
                  << " sqlite=" << cyber::sqlite::Api::get().libversion() << "\n";
        return 0;
    }

    if (cmd == "chat") {
        bool conductor_mode = false;
        bool new_conversation = false;
        bool stream_requested = false;
        bool stream_disabled = false;
        bool forage_enabled = false;
        bool forage_explicit = false;
        bool deep_mode = false;
        bool show_grounding = false;
        bool side_chat_mode = false;
        bool guard_probe = false;
        GuardProbeOptions guard_opts;
        std::string conversation_arg;
        std::string side_chat_db;
        std::string input;
        std::string control_db;
        std::string goals_db;
        std::string memory_db;
        std::string workspace_db;
        for (int i = 2; i < argc; ++i) {
            const std::string a = argv[i];
            if (a == "--conductor") {
                conductor_mode = true;
                continue;
            }
            if (a == "--deep") {
                deep_mode = true;
                continue;
            }
            if (a == "--show-grounding") {
                show_grounding = true;
                continue;
            }
            if (a == "--side-chat") {
                side_chat_mode = true;
                continue;
            }
            if (a == "--side-chat-db") {
                if (i + 1 >= argc) {
                    std::cerr << "ERROR: --side-chat-db requires a path\n";
                    return 2;
                }
                side_chat_db = argv[++i];
                continue;
            }
            if (a == "--stream") {
                stream_requested = true;
                continue;
            }
            if (a == "--no-stream") {
                stream_disabled = true;
                continue;
            }
            if (a == "--new") {
                new_conversation = true;
                continue;
            }
            if (a == "--forage") {
                forage_enabled = true;
                forage_explicit = true;
                continue;
            }
            if (a == "--no-forage") {
                forage_enabled = false;
                forage_explicit = true;
                continue;
            }
            if (a == "--conversation") {
                if (i + 1 >= argc) {
                    std::cerr << "ERROR: --conversation requires an id\n";
                    return 2;
                }
                conversation_arg = argv[++i];
                continue;
            }
            if ((a == "--control-db" || a == "--db") && i + 1 < argc) {
                control_db = argv[++i];
                continue;
            }
            if (a == "--goals-db" && i + 1 < argc) {
                goals_db = argv[++i];
                continue;
            }
            if (a == "--memory-db" && i + 1 < argc) {
                memory_db = argv[++i];
                continue;
            }
            if (a == "--workspace-db" && i + 1 < argc) {
                workspace_db = argv[++i];
                continue;
            }
            if (a == "--guard-probe") {
                guard_probe = true;
                continue;
            }
            if (a == "--guard-query" && i + 1 < argc) {
                guard_opts.query = argv[++i];
                guard_opts.query_set = true;
                continue;
            }
            if (a == "--guard-leaf-reply" && i + 1 < argc) {
                guard_opts.leaf_replies.push_back(argv[++i]);
                continue;
            }
            if (a == "--guard-tool" && i + 1 < argc) {
                guard_opts.tool_specs.push_back(argv[++i]);
                continue;
            }
            if (a == "--guard-tool-allowlist" && i + 1 < argc) {
                guard_opts.tool_allowlist = argv[++i];
                guard_opts.tool_allowlist_set = true;
                continue;
            }
            if (a == "--guard-max-tools" && i + 1 < argc) {
                guard_opts.max_tools =
                    static_cast<std::size_t>(std::strtoull(argv[++i], nullptr, 10));
                guard_opts.max_tools_set = true;
                continue;
            }
            if (a == "--guard-dispatch-tool" && i + 1 < argc) {
                guard_opts.dispatch_tools.push_back(argv[++i]);
                continue;
            }
            if (a == "--guard-tool-args" && i + 1 < argc) {
                guard_opts.tool_args = argv[++i];
                continue;
            }
            if (a == "--guard-delta-threshold" && i + 1 < argc) {
                guard_opts.delta_threshold =
                    static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
                continue;
            }
            if (a == "--guard-no-delta-breaker") {
                guard_opts.delta_breaker = false;
                continue;
            }
            if (a == "--guard-max-repair-rounds" && i + 1 < argc) {
                guard_opts.max_repair_rounds =
                    static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
                continue;
            }
            if (a == "--guard-verifier-independence") {
                guard_opts.verifier_independence = true;
                continue;
            }
            if (a == "--guard-producer" && i + 1 < argc) {
                guard_opts.producer = argv[++i];
                continue;
            }
            if (a == "--guard-verifier" && i + 1 < argc) {
                guard_opts.verifier = argv[++i];
                continue;
            }
            if (a == "--guard-verifier-role-flip") {
                guard_opts.verifier_role_flip = true;
                continue;
            }
            if (a == "--guard-role-relabel") {
                guard_opts.role_relabel = true;
                continue;
            }
            if (a == "--guard-prefix-initial" && i + 1 < argc) {
                guard_opts.prefix_initial = argv[++i];
                guard_opts.prefix_enabled = true;
                continue;
            }
            if (a == "--guard-prefix-bump-reason" && i + 1 < argc) {
                guard_opts.prefix_bump_reason = argv[++i];
                guard_opts.prefix_enabled = true;
                continue;
            }
            if (!input.empty()) input += ' ';
            input += a;
        }
        if (new_conversation && !conversation_arg.empty()) {
            std::cerr << "ERROR: --new and --conversation are mutually exclusive\n";
            return 2;
        }
        /* Plan 43 guard probe: an explicit opt-in diagnostic turn. It runs
         * before the conversation store / provider transport, so a normal
         * chat invocation keeps its existing behavior. */
        if (guard_probe) {
            if (!input.empty() && !guard_opts.query_set) guard_opts.query = input;
            return run_guard_probe(guard_opts);
        }
        /* Default foraging ON when .cyber/mag.json exists unless --no-forage was passed. */
        if (!forage_explicit) {
            std::error_code mag_ec;
            if (fs::exists(".cyber/mag.json", mag_ec)) forage_enabled = true;
        }
        cyber::control::TurnStateMachine turn_sm(
            deep_mode ? cyber::control::TurnMode::ChatDeep : cyber::control::TurnMode::ChatFast);
        turn_sm.set_show_grounding(show_grounding);
        /* Read-only observation sources for the chat intents. Defaults match
         * the daemon (build/cyberd_control.db) and the goals ledger
         * (.cyber/goals.db); an explicit flag always wins. */
        if (control_db.empty()) {
            if (const char* env = std::getenv("CYBER_CONTROL_DB")) control_db = env;
            else control_db = "build/cyberd_control.db";
        }
        if (goals_db.empty()) {
            if (const char* env = std::getenv("CYBER_GOALS_DB")) goals_db = env;
            else goals_db = ".cyber/goals.db";
        }
        if (memory_db.empty()) {
            if (const char* env = std::getenv("CYBER_MEMORY_DB"); env && env[0] != '\0') {
                memory_db = env;
            } else {
                std::error_code ec;
                const fs::path candidate = ".cyber/memory.db";
                if (fs::is_regular_file(candidate, ec) && !ec &&
                    ::access(candidate.c_str(), R_OK) == 0) {
                    memory_db = candidate.string();
                }
            }
        }
        if (workspace_db.empty()) {
            if (const char* env = std::getenv("CYBER_WORKSPACE_DB"); env && env[0] != '\0') {
                workspace_db = env;
            } else {
                std::error_code ec;
                const fs::path candidate = ".cyber/workspace.db";
                if (fs::is_regular_file(candidate, ec) && !ec &&
                    ::access(candidate.c_str(), R_OK) == 0) {
                    workspace_db = candidate.string();
                }
            }
        }

        /* Argument after the leading intent token (e.g. "task TASK-1"). */
        std::string arg;
        {
            std::string_view v = input;
            while (!v.empty() && (v.front() == '/' || v.front() == ' ' || v.front() == '\t')) {
                v.remove_prefix(1);
            }
            const size_t sp = v.find(' ');
            if (sp != std::string_view::npos) arg = std::string(v.substr(sp + 1));
        }

        /* Grounded side-chat mode: a deterministic projection of ingested
         * observations. Every FACT carries a resolving anchor; any unanchored
         * claim renders typed NODATA. Default `cyber chat` behavior below is
         * untouched when --side-chat is not passed. */
        if (side_chat_mode) {
            if (side_chat_db.empty()) {
                if (const char* env = std::getenv("CYBER_SIDECHAT_DB");
                    env != nullptr && env[0] != '\0') {
                    side_chat_db = env;
                } else {
                    side_chat_db = ".cyber/side-chat.db";
                }
            }
            if (input.empty()) {
                std::cerr << "NODATA:narrative-absent\n";
                return 2;
            }
            try {
                cyber::upgrade::SideChatSession session(
                    side_chat_db, cyber::control::conductor_intent_queue_path());
                const cyber::upgrade::SideChatIngestReport sources =
                    cyber::upgrade::ingest_control_db_ro(session, control_db);
                const cyber::upgrade::ChatResponse resp = session.ask(input);
                std::cout << "side_chat conversation=" << session.conversation_id()
                          << " status=" << resp.status_code
                          << " grounded=" << (resp.grounded ? "true" : "false")
                          << " sources=" << sources.status << "\n";
                std::cout << resp.body;
                if (!resp.body.empty() && resp.body.back() != '\n') std::cout << "\n";
                if (!resp.citations.empty()) {
                    std::cout << "citations=";
                    for (std::size_t i = 0; i < resp.citations.size(); ++i) {
                        if (i != 0) std::cout << ",";
                        std::cout << resp.citations[i];
                    }
                    std::cout << "\n";
                }
                return 0;
            } catch (const std::exception& ex) {
                std::cerr << "NODATA:side-chat-open-failed:" << ex.what() << "\n";
                return 1;
            }
        }

        /* Last-resort defaults are resolved before the grounded side-chat
         * branch above; that branch reads the control ledger read-only. */
        cyber::control::ConversationStore store(".cyber/conversation.db");
        /* Plan 39: chat turns are mirrored into the shared frontier WAL
         * GitHarnessDag derived from the daemon/control DB path, exactly like
         * the MCP harness_chat surface. Enable-safe: an unavailable frontier
         * WAL never blocks conversation storage; the typed mirror status is
         * reported instead and the conversation row is never rewritten. With
         * no derivable DB path the mirror stays off (fail closed). An explicit
         * CYBER_CONVERSATION_DAG_WAL (handled by the store constructor) or a
         * prior explicit enable always wins. */
        if (!store.dag_mirror_enabled() &&
            store.dag_mirror_last_status() == "not-configured") {
            const std::string frontier_db_path =
                control_db.empty()
                    ? std::string()
                    : cyber::storage::derive_frontier_db_path(control_db);
            std::string mirror_err;
            if (!store.enable_dag_mirror(frontier_db_path, &mirror_err)) {
                std::cerr << "cyber chat: dag-mirror="
                          << (mirror_err.empty() ? store.dag_mirror_last_status()
                                                 : mirror_err)
                          << "\n";
            }
        }
        /* Persistent conversation: an explicit --conversation resumes that
         * turn DAG, --new forces a fresh one, and the default continues the
         * most recent conversation of this project instead of starting over on
         * every invocation. An unknown --conversation id is typed absence,
         * never a silently fabricated new conversation. */
        std::string conv;
        bool resumed = false;
        if (new_conversation) {
            conv = store.create_conversation(input.empty() ? "cyber chat" : input);
        } else if (!conversation_arg.empty()) {
            if (!store.has_conversation(conversation_arg)) {
                std::cerr << "NODATA:conversation-id-unknown:" << conversation_arg << "\n";
                return 2;
            }
            conv = conversation_arg;
            resumed = true;
        } else if (const auto recent = store.most_recent_conversation()) {
            conv = *recent;
            resumed = true;
        } else {
            conv = store.create_conversation(input.empty() ? "cyber chat" : input);
        }

        /* Append to the tip of the resumed DAG (root only for a new one). */
        std::string parent_turn_id;
        if (resumed) {
            const auto history = store.history(conv);
            if (!history.empty()) parent_turn_id = history.back().id;
        }
        std::cout << "conversation=" << conv << " resumed=" << (resumed ? "true" : "false")
                  << " turns=" << store.history(conv).size() << "\n";

        if (conductor_mode) {
            const cyber::control::Turn op = store.append_turn(
                conv, parent_turn_id, cyber::control::Role::Operator, input, "conductor", {},
                cyber::control::RenderClass::NoData);

            const cyber::control::Decomposition dec =
                cyber::control::decompose_narrative(input);
            std::cout << "conductor=decomposed intents=" << dec.intents.size()
                      << " questions=" << dec.questions.size() << "\n";
            for (const auto& a : dec.assumptions) std::cout << "assumption=" << a << "\n";
            for (const auto& q : dec.questions) {
                std::cout << "clarify=" << q.slot << " candidates=";
                for (size_t i = 0; i < q.candidates.size(); ++i) {
                    if (i != 0) std::cout << "|";
                    std::cout << q.candidates[i];
                }
                std::cout << " default=" << q.default_choice << " question=\""
                          << q.question << "\"\n";
            }

            cyber::control::FileIntentSink sink(cyber::control::conductor_intent_queue_path());
            for (const auto& intent : dec.intents) {
                const std::string id = store.append_conductor_intent(conv, intent);
                sink.emit(intent);
                std::cout << "conductor_intent=" << intent.kind << " id=" << id
                          << " signed_approval="
                          << (intent.requires_signed_approval ? "true" : "false") << "\n"
                          << cyber::control::serialize_conductor_intent(intent) << "\n";
                if (intent.requires_signed_approval) {
                    const std::string card =
                        cyber::control::render_conductor_proposal(intent);
                    store.append_turn(conv, op.id, cyber::control::Role::Controller, card,
                                      "conductor_" + intent.kind, {},
                                      cyber::control::RenderClass::Hypothesis);
                    std::cout << card << "\n";
                }
            }
            return 0;
        }

        const cyber::control::Intent intent = cyber::control::classify(input);
        const cyber::control::Turn op = store.append_turn(
            conv, parent_turn_id, cyber::control::Role::Operator, input,
            cyber::control::intent_name(intent), {}, cyber::control::RenderClass::NoData);

        cyber::control::IntentContext ctx;
        ctx.conversation_id = conv;
        ctx.parent_turn_id  = op.id;
        ctx.store           = &store;
        /* One logical turn, one row: the conversation layer records the answer
         * under this id and the CLI's outer append below reuses it, so the two
         * writers converge by identity instead of duplicating. */
        ctx.answer_turn_id  = cyber::control::answer_turn_id(op.id);
        /* Read-only observation sources (mode=ro): conversation.cpp owns the
         * queries, the CLI only resolves the paths. An absent DB keeps its
         * typed NODATA (control-db-absent, goals-table-absent, ...), never a
         * fabricated zero. */
        ctx.control_db_path = control_db;
        ctx.goals_db_path   = goals_db;
        /* No read-only source for sealed events exists yet. */
        ctx.sealed_json = [] { return std::string("NODATA:no-sealed-events"); };

        /* Grounded free text: the deterministic harness owns retrieval (MAG +
         * memory) and the model is a bounded leaf reached through the same
         * declarative provider table the daemon and MCP use. With no table, no
         * selectable provider or no key the turn stays a typed NODATA.
         *
         * The memory lookup reads a private snapshot mode=ro; an absent store
         * yields no citation instead of an invented unit. */
        /* Opt-in: --stream, or a TTY caller that did not pass --no-stream. A
         * non-TTY caller (pipes, tests, agents) never streams by default. */
        const bool stream_enabled = cyber::fleet::chat_stream_enabled(
            stream_requested, stream_disabled, ::isatty(STDOUT_FILENO) != 0);

        cyber::control::UnknownTurnSources sources;
        /* Set by the streamed provider when the read was aborted: the answer
         * turn is then not persisted (nothing partial survives). */
        bool stream_aborted = false;
        const auto st_forage = turn_sm.advance_to(cyber::control::TurnStage::S2_Forage);
        const auto st_compile = turn_sm.advance_to(cyber::control::TurnStage::S3_Compile);
        if (!st_forage.ok || !st_compile.ok) {
            std::cerr << "turn_sm error: " << (!st_forage.ok ? st_forage.reason : st_compile.reason) << "\n";
        }
        {
            cyber::fleet::ProviderRegistry registry;
            cyber::control::ModelRouter    router;
            cyber::fleet::ProviderSpec spec;
            std::string model;
            std::string registry_err;
            std::string router_err;
            const bool reg_ok = registry.load("config/providers.toml", &registry_err);
            if (reg_ok) {
                /* Resolve the local engine's loaded model + window once so the
                 * spec used for the transport matches the router's decision. */
                std::string                               local_disc_err;
                std::vector<cyber::fleet::WindowDiscovery> local_disc_report;
                (void)registry.discover_local_models(
                    cyber::fleet::make_provider_http_client(), &local_disc_err,
                    &local_disc_report);
                if (router.load("config/providers.toml", router_err)) {
                    cyber::control::RouteRequest rreq;
                    rreq.task_class = "chat";
                    rreq.context_tokens = (input.size() + 3) / 4;
                    const cyber::control::RouteChoice choice = router.choose(rreq);
                    if (choice.ok()) {
                        if (const cyber::fleet::ProviderSpec* routed =
                                registry.select(choice.provider)) {
                            spec = *routed;
                            model = !choice.model.empty()
                                        ? choice.model
                                        : (!spec.model_ids.empty() ? spec.model_ids.front() : "");
                        } else {
                            for (const auto& cand : registry.providers()) {
                                if (cand.name == choice.provider) {
                                    spec = cand;
                                    model = !choice.model.empty()
                                                ? choice.model
                                                : (!spec.model_ids.empty() ? spec.model_ids.front()
                                                                           : "");
                                    break;
                                }
                            }
                        }
                    }
                }
                if (spec.name.empty()) {
                    if (const cyber::fleet::ProviderSpec* selected = registry.select("")) {
                        spec = *selected;
                        if (!spec.model_ids.empty()) model = spec.model_ids.front();
                    }
                }
            }
            uint64_t resolved_window = spec.context_window_tokens;
            if (const auto wit = spec.model_windows.find(model);
                wit != spec.model_windows.end() && wit->second > 0) {
                resolved_window = wit->second;
            }
            if (resolved_window > 0) {
                spec.context_window_tokens = resolved_window;
            }
            const std::string bounded_history = cyber::control::history_context_for(
                store, conv, input, resolved_window);
            if (!spec.name.empty()) {
                sources.provider = [spec, model, stream_enabled, &stream_aborted,
                                    &ctx, &control_db, &workspace_db,
                                    forage_enabled, bounded_history, conv, input,
                                    resolved_window](
                                       std::string_view prompt) -> std::string {
                    cyber::control::CognitiveTurnRequest cog_req;
                    cog_req.system_policy =
                        "Act as the local cyber-llama engineering and R&D assistant. Answer accurately and helpfully. Use the provided context when relevant and reason from your own knowledge to write code, engineering plans, research proposals, documents, and long-form content when asked. Never fabricate harness receipts or claim unobserved measurements; label unverified assertions or hypotheses as HYPOTHESIS.";
                    if (!bounded_history.empty() && !prompt.empty()) {
                        cog_req.raw_context = bounded_history + "\n\n" + std::string(prompt);
                    } else if (!bounded_history.empty()) {
                        cog_req.raw_context = bounded_history;
                    } else {
                        cog_req.raw_context = std::string(prompt);
                    }
                    cog_req.user_query = input;
                    cog_req.session_id = conv;
                    cog_req.model_context_window = static_cast<uint32_t>(resolved_window);
                    cog_req.compact_small_model =
                        (resolved_window > 0 && resolved_window <= 32768u);
                    cog_req.enable_verifier_repair = true;
                    const cyber::control::CognitiveTurnResult cog_prep =
                        cyber::control::prepare_cognitive_turn(cog_req);
                    if (!cog_prep.tripwire_ok) {
                        return std::string("NODATA:tripwire-rejected");
                    }

                    cyber::fleet::LlmCall call;
                    call.spec           = spec;
                    call.model          = model;
                    call.task_class     = "chat";
                    /* Ensure provider_transport derives max_tokens dynamically
                     * from the exact resolved model window (no hardcoded tiny cap). */
                    if (resolved_window > 0) {
                        call.spec.context_window_tokens = resolved_window;
                    }
                    call.context_tokens =
                        (cog_prep.system_prompt.size() + cog_prep.user_prompt.size() + 3) / 4;
                    if (!cog_prep.system_prompt.empty()) {
                        call.messages.push_back(
                            cyber::fleet::SubqMessage{"system", cog_prep.system_prompt});
                    }
                    call.messages.push_back(
                        cyber::fleet::SubqMessage{"user", cog_prep.user_prompt});

                    /* Information-gain forager: real adapters enumerate
                     * candidates, the model's resolved budget bounds the
                     * selection, and the receipt lands beside the control DB
                     * with the repository head. */
                    call.forage.enabled = forage_enabled;
                    if (forage_enabled) {
                        const fs::path repo_root = attest_find_repo_root();
                        call.forage.candidates = enumerate_forage_sources(
                            prompt, repo_root, workspace_db, ".cyber/mag.json");
                        const SpawnCapture head = spawn_capture(
                            {"git", "-C", repo_root.string(), "rev-parse", "HEAD"}, 5000);
                        if (!head.spawn_failed && !head.timed_out && head.rc == 0) {
                            call.forage.head_sha = attest_trim(head.out);
                        }
                        const fs::path control_dir =
                            fs::path(control_db).has_parent_path()
                                ? fs::path(control_db).parent_path()
                                : fs::path(".cyber");
                        call.forage.receipt_path =
                            (control_dir / "forage-receipt.txt").string();
                    }
                    if (!stream_enabled) {
                        const cyber::fleet::LlmReply reply =
                            cyber::fleet::call_provider(call);
                        /* Carry the transport's finish token to the persistence
                         * decision: a token-bound cut is never COMPLETE. */
                        ctx.finish_reason = reply.finish_reason;
                        return reply.ok ? reply.content : reply.reason;
                    }

                    /* Incremental display: answer deltas on stdout, reasoning
                     * on stderr under its own label - never mixed together. */
                    bool stream_started = false;
                    cyber::fleet::LlmStreamSink sink;
                    sink.on_reasoning = [](std::string_view delta) {
                        std::cerr << "[reasoning] " << delta;
                        std::cerr.flush();
                    };
                    sink.on_content = [&stream_started](std::string_view delta) {
                        if (!stream_started) {
                            std::cout << "stream: ";
                            stream_started = true;
                        }
                        std::cout << delta;
                        std::cout.flush();
                        return g_chat_stream_interrupted == 0;
                    };

                    g_chat_stream_interrupted = 0;
                    struct sigaction previous {};
                    struct sigaction action {};
                    action.sa_handler = chat_stream_interrupt;
                    sigemptyset(&action.sa_mask);
                    action.sa_flags = 0; /* no SA_RESTART: a blocked read is woken */
                    ::sigaction(SIGINT, &action, &previous);

                    std::string trace;
                    const cyber::fleet::LlmReply reply =
                        cyber::fleet::call_provider_stream_or_fallback(call, sink, &trace);

                    ::sigaction(SIGINT, &previous, nullptr);
                    if (stream_started) std::cout << "\n";

                    /* The streaming reply carries the same canonical finish
                     * token as the non-streaming one (the fallback reply when
                     * the stream never started). */
                    ctx.finish_reason = reply.finish_reason;

                    if (trace.rfind("fallback:", 0) == 0 ||
                        trace.rfind("stream-error:", 0) == 0 ||
                        trace.rfind("stream-aborted:", 0) == 0) {
                        std::cerr << trace << "\n";
                    }
                    if (trace.rfind("stream-aborted:", 0) == 0) {
                        stream_aborted = true;
                        return std::string("NODATA:stream-aborted");
                    }
                    if (reply.ok) return reply.content;
                    /* A non-NODATA failure is kept typed when the conversation
                     * layer passes it through. */
                    return reply.reason.rfind("NODATA:", 0) == 0
                               ? reply.reason
                               : "NODATA:" + reply.reason;
                };
                if (deep_mode) {
                    sources.critique_transport = [spec, model](
                                                     std::string_view critique_prompt) -> std::string {
                        cyber::fleet::LlmCall ccall;
                        ccall.spec           = spec;
                        ccall.model          = model;
                        ccall.task_class     = "critique";
                        ccall.context_tokens = (critique_prompt.size() + 3) / 4;
                        ccall.messages.push_back(
                            cyber::fleet::SubqMessage{"user", std::string(critique_prompt)});
                        const cyber::fleet::LlmReply creply = cyber::fleet::call_provider(ccall);
                        return creply.ok ? creply.content : creply.reason;
                    };
                }
            }
            sources.mag_json_path = ".cyber/mag.json";
            if (!memory_db.empty()) {
                const std::string memory_path = memory_db;
                sources.memory_lookup = [memory_path](std::string_view query) {
                    return recall_memory_units_ro(memory_path, query);
                };
            }
            cyber::control::bind_unknown_turn_sources(std::move(sources));
        }

        const auto st_exec = turn_sm.advance_to(cyber::control::TurnStage::S4_Execute);
        std::string out = cyber::control::execute(
            intent, ctx, intent == cyber::control::Intent::Unknown ? std::string_view(input)
                                                                  : std::string_view(arg));
        const auto st_verify = turn_sm.advance_to(cyber::control::TurnStage::S5_Verify);
        if (!st_exec.ok || !st_verify.ok) {
            std::cerr << "turn_sm error: " << (!st_exec.ok ? st_exec.reason : st_verify.reason) << "\n";
        }

        const bool mutating =
            intent == cyber::control::Intent::Pause ||
            intent == cyber::control::Intent::Resume ||
            intent == cyber::control::Intent::Approve ||
            intent == cyber::control::Intent::Steer ||
            intent == cyber::control::Intent::Dispatch;
        cyber::control::RenderClass final_rc =
            out.rfind("NODATA:", 0) == 0 ? cyber::control::RenderClass::NoData
                                         : cyber::control::RenderClass::Fact;
        /* Bounded compile check for fenced C++ replies. This is a syntax-only
         * check of the text the model returned (never executed), appended as a
         * visible verification footer with a deterministic receipt. */
        if (!mutating && intent == cyber::control::Intent::Unknown && !stream_aborted &&
            out.find("```") != std::string::npos) {
            const cyber::control::CodeReplyVerification cv =
                cyber::control::verify_fenced_cpp_reply(out);
            if (cv.ran) {
                std::string footer = "\n[code-verify: status=" + cv.status +
                                     " passed=" + (cv.passed ? "1" : "0") +
                                     " blocks=" + std::to_string(cv.blocks_passed) + "/" +
                                     std::to_string(cv.blocks_total) +
                                     " receipt=" + cv.receipt_sha256.substr(0, 16) + "]";
                if (!cv.compiler_output.empty()) {
                    std::string excerpt = cv.compiler_output;
                    if (excerpt.size() > 2000) excerpt.resize(2000);
                    footer += "\n[code-verify-output]\n" + excerpt;
                }
                out += footer;
                if (!cv.passed && final_rc == cyber::control::RenderClass::Fact) {
                    final_rc = cyber::control::RenderClass::Hypothesis;
                }
            }
        }
        if (!mutating) {
            if (stream_aborted) {
                /* Ctrl-C mid-stream: the typed reason was printed; the partial
                 * answer is never persisted as a completed turn. */
                std::cerr << "stream-aborted:ETransport:stream_aborted\n";
            } else {
                /* Same id as the conversation layer: if it already recorded
                 * this turn (success, typed failure, truncation) this returns
                 * the first row and writes nothing. */
                store.append_turn_once(ctx.answer_turn_id, ctx.conversation_id,
                                       ctx.parent_turn_id, cyber::control::Role::Controller,
                                       out, cyber::control::intent_name(intent), {}, final_rc);
            }
        }
        const auto st_cons = turn_sm.advance_to(cyber::control::TurnStage::S6_Consolidate);
        const auto st_comp = turn_sm.advance_to(cyber::control::TurnStage::S7_Compact);
        if (!st_cons.ok || !st_comp.ok) {
            std::cerr << "turn_sm error: " << (!st_cons.ok ? st_cons.reason : st_comp.reason) << "\n";
        }

        std::cout << "intent=" << cyber::control::intent_name(intent)
                  << " mode=" << cyber::control::turn_mode_name(turn_sm.mode()) << "\n";
        if (show_grounding) {
            const cyber::control::DualModeTurnView view =
                cyber::control::format_dual_mode_turn(
                    out, final_rc, {}, {turn_sm.mode(), true});
            std::cout << view.text << "\n" << view.grounding_meta << "\n";
        } else {
            std::cout << out << "\n";
        }
        return 0;
    }

    if (cmd == "setup") {
        const std::string sub = (argc >= 3) ? argv[2] : std::string();
        if (sub != "lmstudio") {
            std::cerr << "Usage: cyber setup lmstudio [--repo <dir>] [--url <url>]\n";
            return 1;
        }
        std::string repo_arg;
        std::string url = "http://127.0.0.1:1234/v1";
        for (int i = 3; i < argc; ++i) {
            const std::string a = argv[i];
            if (a == "--repo" && i + 1 < argc) repo_arg = argv[++i];
            else if (a == "--url" && i + 1 < argc) url = argv[++i];
        }

        /* Strict loopback-only guard: 127.0.0.1, localhost, ::1 (case-insensitive). */
        const std::string host = url_host(url);
        if (!is_loopback_host(host)) {
            std::cerr << "ERROR [EDENY_NON_LOOPBACK]: Refusing non-loopback LM Studio host '"
                      << host << "'.\n";
            return 2;
        }

        /* Plan 42 INV-42-1 / LT-02: LM Studio setup is retired. Legacy active
         * configs are archived read-only; never fall back to an inline
         * template and never write active legacy config files. */
        (void)repo_arg;
        std::cerr << "ERROR [NODATA:lmstudio-archived]: cyber setup lmstudio is retired; "
                     "legacy LM Studio configs are archived read-only. Local inference is "
                     "cyber_llama (config/providers.toml); no files written.\n";
        return 3;
    }

    if (cmd == "lmstudio") {
        if (argc < 3) {
            print_usage();
            return 1;
        }
        /* Plan 42 INV-42-1 / LT-02: do not read active .cyber/lmstudio.toml,
         * do not write active legacy configs, and never fall back to the
         * retired LM Studio endpoint/inline template. */
        std::cerr << "ERROR [NODATA:lmstudio-archived]: cyber lmstudio " << argv[2]
                  << " is retired; legacy LM Studio configs are archived read-only.\n";
        return 3;
    }

    if (cmd == "provider") {
        const std::string sub = (argc >= 3) ? argv[2] : std::string();
        if (sub == "capabilities") {
            return run_provider_capabilities(argc, argv, 3);
        }
        if (sub != "stats") {
            std::cerr << "Usage: cyber provider stats [--json] [--config <providers.toml>] "
                         "[--control-db <db>]\n"
                         "       cyber provider capabilities [--provider <name>] "
                         "[--model <id>] [--probe] [--force] [--json] [--db <path>]\n";
            return 1;
        }
        bool        json           = false;
        std::string config_path    = "config/providers.toml";
        std::string control_db;
        bool        control_db_set = false;
        for (int i = 3; i < argc; ++i) {
            const std::string a = argv[i];
            if (a == "--json") {
                json = true;
            } else if (a == "--config" && i + 1 < argc) {
                config_path = argv[++i];
            } else if ((a == "--control-db" || a == "--db") && i + 1 < argc) {
                control_db     = argv[++i];
                control_db_set = true;
            } else {
                std::cerr << "provider stats: unknown argument " << a << "\n";
                return 1;
            }
        }
        /* Same resolution as the daemon (--db, default build/cyberd_control.db)
         * and the other control-plane CLI commands (CYBER_CONTROL_DB). */
        if (!control_db_set) {
            if (const char* env = std::getenv("CYBER_CONTROL_DB")) control_db = env;
            else control_db = "build/cyberd_control.db";
        }

        /* Production wiring: the same registry, router and pool the daemon
         * builds, from the same declarative provider table. No key is read and
         * no provider is contacted here. */
        cyber::fleet::ProviderRegistry registry;
        /* Owns the Snap decision transport (when configured) so it outlives
         * the router's calling std::function. */
        std::unique_ptr<cyber::fleet::SubqClient> decision_client;
        cyber::control::ModelRouter     router;
        std::string                     err;
        bool pool_ready = registry.load(config_path, &err);
        if (pool_ready && !router.load(config_path, err)) pool_ready = false;

        /* Install the real decision transport ONLY when a Snap model is
         * declared on a SubQ provider; otherwise the router reports the typed
         * NODATA:snap-endpoint-unknown and no endpoint is invented. */
        if (pool_ready) {
            for (const cyber::fleet::ProviderSpec& spec : registry.providers()) {
                if (spec.kind != "subq") continue;
                std::string snap;
                for (const std::string& id : spec.model_ids) {
                    std::string lower = id;
                    for (char& ch : lower) {
                        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
                    }
                    if (lower.find("snap") != std::string::npos) {
                        snap = id;
                        break;
                    }
                }
                if (snap.empty()) continue;

                cyber::fleet::SubqConfig cfg;
                cfg.base_url      = spec.base_url;
                cfg.api_key_env   = spec.api_key_env;
                cfg.snap_model    = snap;
                cfg.extra_headers = spec.headers;
                const std::string host = url_host(spec.base_url);
                if (!host.empty()) cfg.allowed_hosts = {host};

                decision_client = std::make_unique<cyber::fleet::SubqClient>(cfg);
                cyber::fleet::SubqClient* client = decision_client.get();
                router.set_decision_fn([client](std::string_view question,
                                                const cyber::fleet::DecisionOptions& options) {
                    return client->decide(question, options);
                });
                break;
            }
        }

        std::string models_field;
        if (pool_ready) {
            cyber::fleet::PoolLimits   limits;
            cyber::fleet::ProviderPool pool(registry, router, limits);
            models_field = std::to_string(pool.provider_stats().size());
        } else {
            models_field = err.rfind("NODATA:", 0) == 0
                               ? err
                               : "NODATA:provider-pool-unavailable:" + err;
        }

        /* The site registry is process-local, so a fresh CLI process has no
         * registrations. Prefer live evidence when it exists, then the state
         * the daemon persisted beside its control DB; a missing file stays a
         * typed NODATA, never a fabricated count. */
        const ProviderRuntimeState runtime = read_provider_runtime_file(control_db);
        /* Only a running cyberd registers sites and persists this file on
         * exit; a CLI-only process cannot produce it. Say so instead of
         * leaving the operator with an unexplained absence. */
        const std::string state_note =
            !runtime.present
                ? std::string("NODATA:requires-live-cyberd:provider_runtime.json-is-"
                              "persisted-by-cyberd-only")
                : (!runtime.parsed
                       ? runtime.nodata
                       : (!runtime.has_sites
                              ? std::string("NODATA:llm-sites-not-persisted")
                              : std::string("measured:cyberd-persisted")));
        const std::size_t live_sites =
            cyber::fleet::ProviderPoolRuntime::registered_llm_site_count();
        const bool live_sibling =
            cyber::fleet::ProviderPoolRuntime::sibling_retry_verified();

        std::string sites_field;
        std::string sibling_field;
        std::string source;
        if (live_sites != 0) {
            sites_field = std::to_string(live_sites);
            if (live_sibling) sibling_field = "true";
            else if (runtime.has_sibling) sibling_field = runtime.sibling ? "true" : "false";
            else sibling_field = "false";
            source = "live-process";
        } else if (runtime.has_sites) {
            sites_field   = std::to_string(runtime.sites);
            sibling_field = runtime.has_sibling
                                ? (runtime.sibling ? "true" : "false")
                                : "NODATA:sibling-retry-not-persisted";
            source = "daemon-state";
        } else {
            sites_field   = runtime.nodata.empty() ? "NODATA:llm-sites-not-persisted"
                                                   : runtime.nodata;
            sibling_field = sites_field;
            source        = runtime.present ? "daemon-state" : "absent";
        }

        if (json) {
            std::cout << "{\"llm_sites_via_provider_pool\":";
            emit_count_or_nodata(std::cout, sites_field);
            std::cout << ",\"sibling_retry_verified\":";
            emit_count_or_nodata(std::cout, sibling_field);
            std::cout << ",\"source\":" << json_quote(source)
                      << ",\"provider_state_path\":" << json_quote(runtime.path)
                      << ",\"provider_state_note\":" << json_quote(state_note)
                      << ",\"producer\":"
                      << json_quote(runtime.producer.empty()
                                        ? std::string("NODATA:producer-not-persisted")
                                        : runtime.producer)
                      << ",\"updated_ns\":";
            if (runtime.updated_ns.empty()) {
                std::cout << json_quote("NODATA:updated-ns-not-persisted");
            } else {
                std::cout << runtime.updated_ns;
            }
            std::cout << ",\"sites\":";
            if (runtime.site_states.empty()) {
                std::cout << json_quote(runtime.present && runtime.parsed
                                            ? std::string("NODATA:site-list-not-persisted")
                                            : runtime.nodata);
            } else {
                std::cout << '[';
                for (std::size_t i = 0; i < runtime.site_states.size(); ++i) {
                    if (i != 0) std::cout << ',';
                    const ProviderSiteState& site = runtime.site_states[i];
                    std::cout << "{\"name\":" << json_quote(site.name) << ",\"calls\":";
                    emit_count_or_nodata(std::cout, site.calls);
                    std::cout << ",\"failures\":";
                    emit_count_or_nodata(std::cout, site.failures);
                    std::cout << ",\"last_error\":" << json_quote(site.last_error)
                              << ",\"cached_tokens\":";
                    emit_count_or_nodata(std::cout, site.cached_tokens);
                    std::cout << '}';
                }
                std::cout << ']';
            }
            std::cout << "}\n";
        } else {
            std::cout << "provider_pool config=" << config_path
                      << " models=" << models_field << " llm_sites=" << sites_field
                      << " sibling_retry_verified=" << sibling_field
                      << " source=" << source << "\n";
            std::cout << "provider_state path=" << runtime.path;
            if (runtime.present && runtime.parsed) {
                std::cout << " producer="
                          << (runtime.producer.empty()
                                  ? std::string("NODATA:producer-not-persisted")
                                  : runtime.producer)
                          << " updated_ns="
                          << (runtime.updated_ns.empty()
                                  ? std::string("NODATA:updated-ns-not-persisted")
                                  : runtime.updated_ns);
            } else {
                std::cout << ' ' << runtime.nodata;
            }
            std::cout << " note=" << state_note << "\n";
            if (runtime.site_states.empty()) {
                std::cout << "provider_site "
                          << (runtime.present && runtime.parsed
                                  ? std::string("NODATA:site-list-not-persisted")
                                  : runtime.nodata)
                          << "\n";
            } else {
                for (const ProviderSiteState& site : runtime.site_states) {
                    std::cout << "provider_site site=" << site.name
                              << " calls=" << site.calls
                              << " failures=" << site.failures
                              << " last_error=" << site.last_error
                              << " cached_tokens=" << site.cached_tokens << "\n";
                }
            }
        }
        return pool_ready ? 0 : 3;
    }

    if (cmd == "design") {
        const std::string sub = (argc >= 3) ? argv[2] : std::string();
        if (sub != "plan") {
            print_design_usage();
            return 1;
        }
        std::string goal_id, title, statement, target, symbol, plane, owning_plan;
        std::string compile_cmd, test_cmd, bench_cmd, repo = ".", goals_tsv;
        bool        json      = false;
        bool        title_set = false;
        auto        take_value = [&](int& i, const std::string& flag, std::string& dst) -> bool {
            if (i + 1 >= argc) {
                std::cerr << "ERROR [E_DESIGN_ARG]: missing value for " << flag << "\n";
                return false;
            }
            dst = argv[++i];
            return true;
        };
        for (int i = 3; i < argc; ++i) {
            const std::string a = argv[i];
            if (a == "--json") {
                json = true;
            } else if (a == "--goal-id") {
                if (!take_value(i, a, goal_id)) return 2;
            } else if (a == "--title") {
                if (!take_value(i, a, title)) return 2;
                title_set = true;
            } else if (a == "--statement") {
                if (!take_value(i, a, statement)) return 2;
            } else if (a == "--target") {
                if (!take_value(i, a, target)) return 2;
            } else if (a == "--symbol") {
                if (!take_value(i, a, symbol)) return 2;
            } else if (a == "--plane") {
                if (!take_value(i, a, plane)) return 2;
            } else if (a == "--owning-plan") {
                if (!take_value(i, a, owning_plan)) return 2;
            } else if (a == "--compile-cmd") {
                if (!take_value(i, a, compile_cmd)) return 2;
            } else if (a == "--test-cmd") {
                if (!take_value(i, a, test_cmd)) return 2;
            } else if (a == "--bench-cmd") {
                if (!take_value(i, a, bench_cmd)) return 2;
            } else if (a == "--repo") {
                if (!take_value(i, a, repo)) return 2;
            } else if (a == "--goals") {
                if (!take_value(i, a, goals_tsv)) return 2;
            } else {
                std::cerr << "ERROR [E_DESIGN_ARG]: unknown argument " << a << "\n";
                return 2;
            }
        }
        if (!fs::is_directory(repo)) {
            std::cerr << "ERROR [NODATA:design-repo-missing]: " << repo << "\n";
            return 3;
        }

        auto emit_plan_json = [](const std::string& id,
                                 const cyber::design::DesignPlan& plan,
                                 const std::string& path) {
            std::cout << "{\"id\":" << json_quote(id)
                      << ",\"sha\":" << json_quote(plan.sha256)
                      << ",\"status\":" << json_quote(plan.status)
                      << ",\"sections\":" << plan.sections
                      << ",\"requirements\":" << plan.requirements
                      << ",\"cutwires\":" << plan.cutwires
                      << ",\"kill_gates\":" << plan.kill_gates
                      << ",\"lines\":" << plan.lines
                      << ",\"path\":" << json_quote(path)
                      << ",\"nodata\":[";
            for (std::size_t k = 0; k < plan.evidence.nodata.size(); ++k) {
                if (k != 0) std::cout << ',';
                std::cout << json_quote(plan.evidence.nodata[k]);
            }
            std::cout << "]}";
        };
        auto print_plan_summary = [](const std::string& id,
                                     const cyber::design::DesignPlan& plan,
                                     const std::string& path) {
            std::cout << "DESIGN_PLAN id=" << id << " sha=" << plan.sha256
                      << " sections=" << plan.sections
                      << " requirements=" << plan.requirements
                      << " cutwires=" << plan.cutwires
                      << " kill_gates=" << plan.kill_gates
                      << " lines=" << plan.lines
                      << " path=" << path << "\n";
        };

        if (!goals_tsv.empty()) {
            std::string tsv;
            if (!read_file_text(goals_tsv, tsv)) {
                std::cerr << "ERROR [E_DESIGN_GOALS_READ]: cannot read " << goals_tsv << "\n";
                return 2;
            }
            struct PlanRecord {
                std::string                 id;
                cyber::design::DesignPlan   plan;
                std::string                 path;
            };
            std::vector<PlanRecord> records;
            std::size_t             written = 0;
            std::size_t             failed  = 0;
            std::istringstream      iss(tsv);
            std::string             line;
            while (std::getline(iss, line)) {
                if (!line.empty() && line.back() == '\r') line.pop_back();
                if (line.empty()) continue;
                std::vector<std::string> cols;
                std::size_t              start = 0;
                for (;;) {
                    const std::size_t pos = line.find('\t', start);
                    if (pos == std::string::npos) {
                        cols.push_back(line.substr(start));
                        break;
                    }
                    cols.push_back(line.substr(start, pos - start));
                    start = pos + 1;
                }
                if (cols.size() < 6 || cols.size() > 8) {
                    ++failed;
                    std::cerr << "ERROR [E_DESIGN_TSV_ROW]: expected 6 or 8 tab-separated "
                                 "columns, got "
                              << cols.size() << "\n";
                    continue;
                }
                cyber::design::DesignGoal goal;
                goal.id            = cols[0];
                goal.title         = cols[0];
                goal.owning_plan   = cols[2];
                goal.target_file   = cols[3];
                goal.target_symbol = cols[4];
                goal.statement     = cols[5];
                if (cols.size() >= 7) goal.compile_cmd = cols[6];
                if (cols.size() >= 8) goal.test_cmd    = cols[7];
                const cyber::design::DesignEvidence evidence =
                    cyber::design::gather_evidence(goal, repo);
                cyber::design::DesignPlan plan =
                    cyber::design::synthesize_design_plan(goal, evidence);
                std::string path;
                std::string err;
                if (!cyber::design::write_design_plan(repo, plan, &path, &err)) {
                    ++failed;
                    std::cerr << "ERROR [E_DESIGN_WRITE]: id=" << goal.id << " "
                              << (err.empty() ? std::string("write failed") : err) << "\n";
                    continue;
                }
                ++written;
                records.push_back(PlanRecord{goal.id, std::move(plan), std::move(path)});
            }
            std::sort(records.begin(), records.end(),
                      [](const PlanRecord& a, const PlanRecord& b) { return a.id < b.id; });
            if (json) {
                std::cout << "{\"written\":" << written << ",\"failed\":" << failed
                          << ",\"plans\":[";
                for (std::size_t i = 0; i < records.size(); ++i) {
                    if (i != 0) std::cout << ',';
                    emit_plan_json(records[i].id, records[i].plan, records[i].path);
                }
                std::cout << "]}\n";
            } else {
                for (const PlanRecord& rec : records) {
                    print_plan_summary(rec.id, rec.plan, rec.path);
                }
                std::cout << "design_plans written=" << written << " failed=" << failed
                          << "\n";
            }
            return failed == 0 ? 0 : 3;
        }

        if (goal_id.empty() && statement.empty()) {
            std::cerr << "ERROR [E_DESIGN_INPUT]: --goal-id or --statement is required "
                         "(or use --goals <tsv>)\n";
            return 2;
        }
        cyber::design::DesignGoal goal;
        goal.id            = goal_id;
        goal.statement     = statement;
        goal.target_file   = target;
        goal.target_symbol = symbol;
        goal.master_plane  = plane;
        goal.owning_plan   = owning_plan;
        goal.compile_cmd   = compile_cmd;
        goal.test_cmd      = test_cmd;
        goal.bench_cmd     = bench_cmd;
        if (!title_set || title.empty()) {
            if (!statement.empty()) {
                title = statement.substr(0, statement.find('\n'));
                if (!title.empty() && title.back() == '\r') title.pop_back();
            } else {
                title = goal_id;
            }
        }
        goal.title = title;

        const cyber::design::DesignEvidence evidence =
            cyber::design::gather_evidence(goal, repo);
        const cyber::design::DesignPlan plan =
            cyber::design::synthesize_design_plan(goal, evidence);
        std::string path;
        std::string err;
        if (!cyber::design::write_design_plan(repo, plan, &path, &err)) {
            std::cerr << "ERROR [E_DESIGN_WRITE]: "
                      << (err.empty() ? std::string("write failed") : err) << "\n";
            return 3;
        }
        if (json) {
            emit_plan_json(goal_id, plan, path);
            std::cout << '\n';
        } else {
            print_plan_summary(goal_id, plan, path);
        }
        return 0;
    }

    if (cmd == "export-product") {
        std::string src_dir = ".";
        std::string out_dir;
        cyber::license::SpinoutConfig cfg;
        for (int i = 2; i < argc; ++i) {
            std::string a = argv[i];
            if (a == "--src"    && i + 1 < argc) src_dir = argv[++i];
            if (a == "--out"    && i + 1 < argc) out_dir = argv[++i];
            if (a == "--strip"  && i + 1 < argc) cfg.strip_rel_paths.push_back(argv[++i]);
            if (a == "--forbid" && i + 1 < argc) cfg.forbidden_tokens.push_back(argv[++i]);
        }
        if (out_dir.empty()) {
            std::cerr << "Usage: cyber export-product --src <dir> --out <dir>\n";
            return 1;
        }
        auto rep = cyber::license::export_private_product(src_dir, out_dir, cfg);
        std::cout << "export ok=" << (rep.success ? "true" : "false")
                  << " code=" << rep.error_code
                  << " copied=" << rep.files_copied
                  << " stripped=" << rep.files_stripped
                  << " leaks=" << rep.leaked_hits.size() << "\n";
        return rep.success ? 0 : 5;
    }

    if (cmd == "transfer-check") {
        std::string reference;
        std::string target;
        std::string ledger_db;
        std::string authorize;
        for (int i = 2; i < argc; ++i) {
            const std::string a = argv[i];
            if (a == "--reference" && i + 1 < argc) reference = argv[++i];
            else if (a == "--target" && i + 1 < argc) target = argv[++i];
            else if (a == "--ledger" && i + 1 < argc) ledger_db = argv[++i];
            else if (a == "--authorize" && i + 1 < argc) authorize = argv[++i];
        }
        if (reference.empty() || target.empty() || ledger_db.empty()) {
            std::cerr << "Usage: cyber transfer-check --reference <dir> --target <dir> "
                         "--ledger <db> [--authorize <transfer_id>]\n";
            return 1;
        }

        std::string reference_text;
        std::string target_text;
        if (!read_path_text(reference, reference_text) ||
            !read_path_text(target, target_text)) {
            std::cerr << "transfer-check: cannot read reference or target path\n";
            return 2;
        }

        cyber::net_search::SatelliteTransferRequest req;
        req.satellite_name   = fs::path(reference).filename().string();
        req.reference_source = reference_text;
        req.clean_room_target = target_text;
        req.clearance_sha64  = cyber::core::sha256_hex(target_text);
        /* The CPB gate is not this command's subject: make treatment strictly
         * beat the control so the copy/ledger decision is what is reported. */
        req.cpb_treatment = 1.0;
        req.cpb_control   = 0.0;

        cyber::net_search::SatelliteTransferVerdict verdict;
        std::string transfer_receipt;
        try {
            cyber::kg::TransferLedger ledger(ledger_db);
            verdict = cyber::net_search::check_satellite_transfer_with_ledger(
                req, ledger, authorize, "owner-authorized");
            if (!authorize.empty()) {
                const auto row = ledger.get(authorize);
                const std::string block =
                    row.has_value() ? cyber::kg::receipt_transfer_block(*row)
                                    : std::string{};
                if (!block.empty()) {
                    transfer_receipt = cyber::core::sha256_hex(
                        block + "\n" + row->clearance_sha256 + "\n" + ledger.sha256_hex());
                }
            }
        } catch (const std::exception& e) {
            std::cerr << "transfer-check: " << e.what() << "\n";
            return 2;
        }

        const bool receipt_emitted =
            verdict.detail.find("receipt=") != std::string::npos;
        cyber::capability::record_transfer_check_canary(receipt_emitted, transfer_receipt);
        std::cout << "transfer_check approved=" << (verdict.approved ? "true" : "false")
                  << " code=" << verdict.code
                  << " longest_run=" << verdict.longest_copied_line << "\n";
        if (verdict.code.rfind("NODATA:", 0) == 0) {
            std::cout << "NODATA " << verdict.code.substr(7) << " " << verdict.detail << "\n";
        } else if (!verdict.detail.empty()) {
            std::cout << "detail " << verdict.detail << "\n";
        }
        /* Two honest states, never one blurred one: the runtime ladder says
         * whether the shipped check ran (Exercised) or produced a receipt
         * (Observed), while the manifest says whether that evidence is
         * admissible - a receipt-less run stays NoData there. */
        std::cout << "kg.transfer_ledger state="
                  << cyber::capability::transfer_runtime_state_name(
                         cyber::capability::transfer_runtime_state())
                  << " manifest=" << registry_state_of("kg.transfer_ledger") << "\n";
        return verdict.approved ? 0 : 3;
    }

    if (cmd == "upgrade") {
        const std::string sub = (argc >= 3) ? argv[2] : std::string();
        fs::path dir = ".cyber/upgrade";
        std::string candidate;
        std::string candidate_dir;
        std::string candidate_as;
        std::string oracles;
        bool build_ok = false;
        bool abi_ok = false;
        bool gui_touched = false;
        bool vision_qa = true;
        uint32_t honeypots = 0;
        uint32_t honeypot_fp = 0;
        uint32_t cycle_count = 4;
        uint32_t corrupt_at = 0;
        uint32_t crashes = 0;
        uint64_t elapsed_ms = 0;
        double mutation = 0.0;
        double rss_delta = 0.0;
        double csr_delta = 0.0;
        double seal_delta = 0.0;
        bool   rss_explicit = false;
        bool   csr_explicit = false;
        bool   seal_explicit = false;
        bool   measure = true;
        uint32_t measure_reps = 31;
        double measure_workload_mib = 2.0;
        uint32_t measure_csr_rows = 2048;
        bool     dual_required = false;
        uint64_t promotion_epoch_arg = 0;
        std::vector<std::string> issuer_specs;
        for (int i = 3; i < argc; ++i) {
            const std::string a = argv[i];
            if (a == "--dir" && i + 1 < argc) dir = argv[++i];
            else if (a == "--candidate" && i + 1 < argc) candidate = argv[++i];
            else if (a == "--candidate-dir" && i + 1 < argc) candidate_dir = argv[++i];
            else if (a == "--as" && i + 1 < argc) candidate_as = argv[++i];
            else if (a == "--oracles" && i + 1 < argc) oracles = argv[++i];
            else if (a == "--cycles" && i + 1 < argc) cycle_count = static_cast<uint32_t>(std::stoul(argv[++i]));
            else if (a == "--corrupt-at" && i + 1 < argc) corrupt_at = static_cast<uint32_t>(std::stoul(argv[++i]));
            else if (a == "--crashes" && i + 1 < argc) crashes = static_cast<uint32_t>(std::stoul(argv[++i]));
            else if (a == "--elapsed-ms" && i + 1 < argc) elapsed_ms = std::stoull(argv[++i]);
            else if (a == "--honeypots" && i + 1 < argc) honeypots = static_cast<uint32_t>(std::stoul(argv[++i]));
            else if (a == "--honeypot-fp" && i + 1 < argc) honeypot_fp = static_cast<uint32_t>(std::stoul(argv[++i]));
            else if (a == "--mutation-kill-rate" && i + 1 < argc) mutation = std::stod(argv[++i]);
            else if (a == "--rss-delta-mib" && i + 1 < argc) { rss_delta = std::stod(argv[++i]); rss_explicit = true; }
            else if (a == "--csr-latency-delta-ms" && i + 1 < argc) { csr_delta = std::stod(argv[++i]); csr_explicit = true; }
            else if (a == "--seal-overhead-delta-ms" && i + 1 < argc) { seal_delta = std::stod(argv[++i]); seal_explicit = true; }
            else if (a == "--measure-reps" && i + 1 < argc) measure_reps = static_cast<uint32_t>(std::stoul(argv[++i]));
            else if (a == "--rss-workload-mib" && i + 1 < argc) measure_workload_mib = std::stod(argv[++i]);
            else if (a == "--csr-rows" && i + 1 < argc) measure_csr_rows = static_cast<uint32_t>(std::stoul(argv[++i]));
            else if (a == "--no-measure") measure = false;
            else if (a == "--build-ok") build_ok = true;
            else if (a == "--abi-ok") abi_ok = true;
            else if (a == "--gui-touched") gui_touched = true;
            else if (a == "--vision-qa-failed") vision_qa = false;
            else if (a == "--dual-issuer") dual_required = true;
            else if (a == "--issuer" && i + 1 < argc) issuer_specs.push_back(argv[++i]);
            else if (a == "--promotion-epoch" && i + 1 < argc)
                promotion_epoch_arg = std::stoull(argv[++i]);
        }

        /* Plan 09 §2b / REQ-A09-07 drills. They are handled before the
         * upgrade-state machinery: a drill needs a DB and a backup directory,
         * not a mutable `.cyber/upgrade` state file. */
        if (sub == "dr-drill" || sub == "migration-drill" || sub == "dr-restore") {
            std::string db_path;
            std::string backup_dir;
            std::string chunk_store;
            std::string restore_dir;
            std::string receipt_path;
            std::string scratch_dir;
            int  migration_target = -1;
            bool json_out        = false;
            bool do_restore      = true;
            bool keep_restore    = true;
            for (int i = 3; i < argc; ++i) {
                const std::string a = argv[i];
                if (a == "--db" && i + 1 < argc) db_path = argv[++i];
                else if (a == "--backup-dir" && i + 1 < argc) backup_dir = argv[++i];
                else if (a == "--chunk-store" && i + 1 < argc) chunk_store = argv[++i];
                else if (a == "--restore-dir" && i + 1 < argc) restore_dir = argv[++i];
                else if (a == "--receipt" && i + 1 < argc) receipt_path = argv[++i];
                else if (a == "--scratch-dir" && i + 1 < argc) scratch_dir = argv[++i];
                else if (a == "--target" && i + 1 < argc)
                    migration_target = static_cast<int>(std::stoi(argv[++i]));
                else if (a == "--json") json_out = true;
                else if (a == "--no-restore") do_restore = false;
                else if (a == "--drop-restore") keep_restore = false;
            }

            if (sub == "dr-restore") {
                if (backup_dir.empty()) {
                    std::cerr << "Usage: cyber upgrade dr-restore --backup-dir <dir> "
                                 "[--restore-dir <dir>] [--json]\n";
                    return 1;
                }
                cyber::upgrade::DrRestoreOptions opts;
                opts.backup_dir  = backup_dir;
                opts.restore_dir = restore_dir;
                const cyber::upgrade::DrRestoreResult rr =
                    cyber::upgrade::restore_dr_backup(opts);
                if (json_out) {
                    std::cout << "{\"code\":\"" << rr.code
                              << "\",\"detail\":\"" << rr.detail
                              << "\",\"elapsed_ms\":" << rr.elapsed_ms
                              << ",\"files_corrupt\":" << rr.files_corrupt
                              << ",\"files_verified\":" << rr.files_verified
                              << ",\"integrity_check_ok\":"
                              << (rr.integrity_check_ok ? "true" : "false")
                              << ",\"manifest_verified\":"
                              << (rr.manifest_verified ? "true" : "false")
                              << ",\"pages_verified\":" << rr.pages_verified
                              << ",\"restore_dir\":\"" << rr.restore_dir
                              << "\",\"state_hash_match\":"
                              << (rr.state_hash_match ? "true" : "false") << "}\n";
                } else {
                    std::cout << "dr-restore code=" << rr.code
                              << " ok=" << (rr.ok ? "true" : "false")
                              << " files=" << rr.files_verified
                              << " corrupt=" << rr.files_corrupt
                              << " pages=" << rr.pages_verified
                              << " integrity=" << (rr.integrity_check_ok ? "ok" : "failed")
                              << " state_match=" << (rr.state_hash_match ? "true" : "false")
                              << " elapsed_ms=" << rr.elapsed_ms
                              << " detail=" << rr.detail << "\n";
                }
                if (rr.ok) return 0;
                return rr.code.rfind("RED", 0) == 0 ? 3 : 1;
            }

            if (sub == "dr-drill") {
                if (db_path.empty() || backup_dir.empty()) {
                    std::cerr
                        << "Usage: cyber upgrade dr-drill --db <path> --backup-dir <dir> "
                           "[--chunk-store <dir>] [--restore-dir <dir>] [--receipt <path>] "
                           "[--no-restore] [--drop-restore] [--json]\n";
                    return 1;
                }
                cyber::upgrade::DrDrillOptions opts;
                opts.db_path         = db_path;
                opts.chunk_store_dir = chunk_store;
                opts.backup_dir      = backup_dir;
                opts.restore_dir     = restore_dir;
                opts.restore         = do_restore;
                opts.keep_restore    = keep_restore;
                opts.receipt_path    = receipt_path;
                const cyber::upgrade::DrDrillReceipt receipt =
                    cyber::upgrade::run_dr_drill(opts);
                if (json_out) {
                    std::cout << "{\"receipt_sha256\":\"" << receipt.receipt_sha256
                              << "\",\"receipt\":" << receipt.receipt_json << "}\n";
                } else {
                    std::cout << "dr-drill code=" << receipt.code
                              << " ok=" << (receipt.ok ? "true" : "false")
                              << " rpo=" << receipt.rpo.verdict
                              << " rto=" << receipt.rto.verdict
                              << " files=" << receipt.restore_result.files_verified
                              << " chunks=" << receipt.restore_result.chunks_verified
                              << " receipt="
                              << (receipt.receipt_path.empty() ? "none" : receipt.receipt_path)
                              << "\n";
                }
                if (receipt.ok) return 0;
                return receipt.code.rfind("RED", 0) == 0 ? 3 : 1;
            }

            if (db_path.empty()) {
                std::cerr << "Usage: cyber upgrade migration-drill --db <path> "
                             "[--target <n>] [--scratch-dir <dir>] [--receipt <path>] "
                             "[--json]\n";
                return 1;
            }
            cyber::upgrade::MigrationDrillOptions opts;
            opts.db_path     = db_path;
            opts.scratch_dir = scratch_dir;
            opts.up_target   = migration_target;
            opts.receipt_path = receipt_path;
            opts.emit_receipt = !receipt_path.empty();
            const cyber::upgrade::MigrationDrillResult mres =
                cyber::upgrade::run_migration_drill(opts);
            if (json_out) {
                std::cout << "{\"receipt_sha256\":\"" << mres.receipt_sha256
                          << "\",\"receipt\":" << mres.receipt_json << "}\n";
            } else {
                std::cout << "migration-drill code=" << mres.code
                          << " ok=" << (mres.ok ? "true" : "false")
                          << " version=" << mres.version_before << "->"
                          << mres.version_after_up << "->" << mres.version_after_down
                          << " rows=" << mres.rows_before << "/" << mres.rows_after_up
                          << "/" << mres.rows_after_down
                          << " replay_hash="
                          << (mres.replay_hash_identical ? "identical" : "diverged")
                          << " detail=" << mres.detail << "\n";
            }
            if (mres.ok) return 0;
            return mres.code.rfind("RED", 0) == 0 ? 3 : 1;
        }

        if (sub != "status" && sub != "replay" && sub != "stage" &&
            sub != "commit" && sub != "rollback") {
            std::cerr << "Usage: cyber upgrade status|replay|stage|commit|rollback [--dir <dir>] ...\n"
                         "  stage measures leg 4 itself: [--measure-reps N>=30]"
                         " [--rss-workload-mib M] [--csr-rows R] [--no-measure]\n"
                         "  stage dual control: [--dual-issuer]"
                         " [--issuer <id>[:<key_sha256>[:<approval_sha256>]]]]..."
                         " [--promotion-epoch N]\n";
            return 1;
        }

        UpgradeState st;
        if (!ensure_upgrade_state(dir, st)) {
            std::cerr << "upgrade: cannot initialize state under " << dir.string() << "\n";
            return 3;
        }

        auto replay_fn = [](const std::vector<cyber::upgrade::LamportCycleRecord>& cycles) {
            return replay_cycles(cycles);
        };

        if (sub == "status") {
            const bool saved = save_upgrade_state(dir, st);
            std::ostringstream details;
            details << "{\"active_sha256\":\"" << st.active_sha
                    << "\",\"cycles\":" << st.cycles.size()
                    << ",\"dual_epoch\":" << st.dual_epoch
                    << ",\"dual_verified\":" << (st.dual_verified ? "true" : "false")
                    << ",\"lkg_sha256\":\"" << st.lkg_sha
                    << "\",\"pending_restart\":" << (st.pending_restart ? "true" : "false")
                    << ",\"promotion_epoch\":" << st.promotion_epoch
                    << ",\"state_persisted\":" << (saved ? "true" : "false")
                    << ",\"staged_sha256\":\"" << st.staged_sha << "\"}";
            std::string receipt;
            const bool receipt_ok = emit_upgrade_leg(dir, "status", saved ? "ACCEPTED" : "NODATA",
                                                     details.str(), receipt);
            std::cout << "upgrade status active=" << st.active_sha.substr(0, 16)
                      << " lkg=" << st.lkg_sha.substr(0, 16)
                      << " staged=" << (st.staged_sha.empty() ? "none" : st.staged_sha.substr(0, 16))
                      << " pending_restart=" << (st.pending_restart ? "true" : "false")
                      << " promotion_epoch=" << st.promotion_epoch
                      << " dual_verified=" << (st.dual_verified ? "true" : "false")
                      << " cycles=" << st.cycles.size() << "\n";
            return (saved && receipt_ok) ? 0 : 3;
        }

        if (sub == "replay") {
            append_cycles(st, cycle_count, corrupt_at);
            const auto rr = replay_cycles(st.cycles);
            const bool saved = save_upgrade_state(dir, st);
            std::ostringstream details;
            details << "{\"cycles\":" << st.cycles.size()
                    << ",\"failed_cycle\":" << rr.failed_cycle
                    << ",\"ok\":" << (rr.ok ? "true" : "false")
                    << ",\"state_persisted\":" << (saved ? "true" : "false") << "}";
            std::string receipt;
            const bool receipt_ok = emit_upgrade_leg(dir, "replay",
                                                     (rr.ok && saved) ? "ACCEPTED" : "REFUSED",
                                                     details.str(), receipt);
            std::cout << "upgrade replay ok=" << (rr.ok ? "true" : "false")
                      << " cycles=" << st.cycles.size()
                      << " failed_cycle=" << rr.failed_cycle << "\n";
            return (rr.ok && saved && receipt_ok) ? 0 : 4;
        }

        if (sub == "stage") {
            /* Resolve the candidate into a staging directory that holds
             * canonical artifact names: evaluate_and_stage only swaps from
             * such a directory. --candidate-dir (or a directory --candidate)
             * is used as-is; a single file is materialized under its canonical
             * name (basename or --as) in <dir>/staging/<sha>/. */
            fs::path staged_dir;
            std::string staged_patch_sha;
            std::string staged_artifact = candidate;
            std::string candidate_text;
            std::error_code fs_ec;
            const std::string source_dir =
                !candidate_dir.empty()
                    ? candidate_dir
                    : (fs::is_directory(candidate, fs_ec) ? candidate : std::string());
            if (!candidate_as.empty() && !is_canonical_upgrade_artifact(candidate_as)) {
                std::cerr << "upgrade stage: --as must be one of "
                             "libcyber_harness.so|cyberd|cyber|cyber-mcp\n";
                return 1;
            }
            if (!source_dir.empty()) {
                staged_dir = source_dir;
                staged_patch_sha = staged_tree_sha256(staged_dir);
                staged_artifact.clear();
                if (staged_patch_sha.empty()) {
                    std::ostringstream details;
                    details << "{\"reason\":\"no-canonical-artifact\",\"staging_dir\":\""
                            << staged_dir.string() << "\"}";
                    std::string receipt;
                    const bool receipt_ok = emit_upgrade_leg(dir, "stage", "NODATA",
                                                             details.str(), receipt);
                    return receipt_ok ? 1 : 3;
                }
            } else {
                if (candidate.empty() || !read_file_text(candidate, candidate_text)) {
                    std::ostringstream details;
                    details << "{\"reason\":\"candidate-artifact-unreadable\",\"candidate\":\""
                            << candidate << "\"}";
                    std::string receipt;
                    const bool receipt_ok = emit_upgrade_leg(dir, "stage", "NODATA",
                                                             details.str(), receipt);
                    return receipt_ok ? 1 : 3;
                }
                const std::string artifact_name =
                    !candidate_as.empty() ? candidate_as
                                          : fs::path(candidate).filename().string();
                if (!is_canonical_upgrade_artifact(artifact_name)) {
                    std::ostringstream details;
                    details << "{\"reason\":\"candidate-not-canonical-artifact\",\"candidate\":\""
                            << candidate << "\",\"name\":\"" << artifact_name << "\"}";
                    std::string receipt;
                    const bool receipt_ok = emit_upgrade_leg(dir, "stage", "NODATA",
                                                             details.str(), receipt);
                    return receipt_ok ? 1 : 3;
                }
                staged_patch_sha = cyber::core::sha256_hex(candidate_text);
                staged_dir = dir / "staging" / staged_patch_sha;
                fs::create_directories(staged_dir, fs_ec);
                if (fs_ec || !write_file_text(staged_dir / artifact_name, candidate_text)) {
                    std::cerr << "upgrade stage: cannot materialize "
                              << (staged_dir / artifact_name).string() << "\n";
                    return 3;
                }
            }
            if (st.cycles.empty()) append_cycles(st, 1, 0);
            if (!oracles.empty()) {
                const auto hp = cyber::fortress::run_honeypot_suite(oracles);
                honeypots    = hp.caught_positive;
                honeypot_fp  = hp.false_positives;
            }

            /* Leg-4 evidence: sample the deltas honestly. An explicit
             * --*-delta value is operator evidence, so it never inherits a
             * measured flag from a different number; a metric whose sampling
             * did not reach n >= 30 stays unmeasured and the leg stays typed
             * NODATA. */
            bool rss_measured  = false;
            bool csr_measured  = false;
            bool seal_measured = false;
            bool tost_measured = false;
            if (measure) {
                const Leg4Measurement m =
                    measure_leg4(measure_reps, measure_workload_mib, measure_csr_rows);
                print_leg4_measurement(m);
                if (!rss_explicit && m.rss.valid) {
                    rss_delta    = m.rss.median;
                    rss_measured = true;
                }
                if (!csr_explicit && m.latency.valid) {
                    csr_delta    = m.latency.median;
                    csr_measured = true;
                }
                if (!seal_explicit && m.seal.valid) {
                    seal_delta    = m.seal.median;
                    seal_measured = true;
                }
                tost_measured = m.tost_measured && !rss_explicit && !csr_explicit &&
                                !seal_explicit;
            } else {
                std::cout << "upgrade measure n=0 NODATA:tost_measured-unmeasured:"
                             "measurement-disabled\n";
            }

            cyber::upgrade::SelfUpgradeController controller(
                {st.lkg_binary, st.lkg_sha, 0}, st.canary_timeout_ms);
            for (const auto& c : st.cycles) controller.record_lamport_cycle(c);

            cyber::upgrade::StagedCandidate cand;
            cand.patch_sha          = staged_patch_sha;
            cand.staging_dir        = staged_dir.string();
            cand.build_werror_ok    = build_ok;
            cand.abi_exports_match  = abi_ok;
            cand.replay_fn          = replay_fn;
            cand.honeypots_passed   = honeypots;
            cand.honeypot_fp        = honeypot_fp;
            cand.mutation_kill_rate = mutation;
            cand.gui_touched        = gui_touched;
            cand.vision_qa_passed   = vision_qa;
            cand.rss_delta_mib      = rss_delta;
            cand.csr_latency_delta_ms = csr_delta;
            cand.seal_overhead_delta_ms = seal_delta;
            cand.rss_delta_measured          = rss_measured;
            cand.latency_delta_measured      = csr_measured;
            cand.seal_overhead_delta_measured = seal_measured;
            cand.tost_measured               = tost_measured;

            /* REQ-A09-02: a dual-issuer promotion presents two approvals at a
             * monotonic epoch. The persisted epoch and consumed keys make a
             * cross-process replay stale/replayed instead of re-accepted. */
            const bool dual_requested = dual_required || !issuer_specs.empty();
            std::vector<std::string> parsed_issuer_ids;
            if (dual_requested) {
                cand.dual_lease.required = true;
                cand.dual_lease.epoch =
                    promotion_epoch_arg != 0 ? promotion_epoch_arg : st.promotion_epoch;
                for (const auto& spec : issuer_specs) {
                    cyber::upgrade::DualIssuerApproval approval;
                    if (!parse_upgrade_issuer_spec(spec, approval)) {
                        std::ostringstream bad;
                        bad << "{\"reason\":\"malformed-issuer-spec\",\"spec\":"
                            << json_quote(spec) << "}";
                        std::string receipt;
                        const bool receipt_ok =
                            emit_upgrade_leg(dir, "stage", "NODATA", bad.str(), receipt);
                        return receipt_ok ? 1 : 3;
                    }
                    parsed_issuer_ids.push_back(approval.issuer_id);
                    cand.dual_lease.approvals.push_back(std::move(approval));
                }
            }
            controller.set_promotion_epoch(st.promotion_epoch);
            for (const auto& key : st.consumed_promotions) {
                controller.mark_promotion_consumed(key);
            }
            const std::string promotion_key =
                dual_requested
                    ? cyber::upgrade::promotion_consumption_key(
                          cand.patch_sha, cand.dual_lease.epoch, cand.dual_lease.approvals)
                    : std::string();

            const auto rep = controller.evaluate_and_stage(cand);

            st.has_candidate    = true;
            st.cand_artifact    = staged_artifact;
            st.cand_patch_sha   = cand.patch_sha;
            st.cand_staging_dir = cand.staging_dir;
            st.cand_build_ok    = build_ok;
            st.cand_abi_ok      = abi_ok;
            st.cand_honeypots   = honeypots;
            st.cand_honeypot_fp = honeypot_fp;
            st.cand_mutation    = mutation;
            st.cand_gui_touched = gui_touched;
            st.cand_vision_qa   = vision_qa;
            st.cand_rss_delta   = rss_delta;
            st.cand_csr_delta   = csr_delta;
            st.cand_seal_delta  = seal_delta;
            st.cand_rss_measured  = rss_measured;
            st.cand_csr_measured  = csr_measured;
            st.cand_seal_measured = seal_measured;
            st.cand_tost_measured = tost_measured;
            st.staged_sha       = rep.swap_approved ? cand.patch_sha : std::string();
            st.staging_dir      = cand.staging_dir;
            st.pending_restart  = rep.swap_approved;
            if (dual_requested) {
                st.dual_required     = true;
                st.dual_epoch        = cand.dual_lease.epoch;
                st.dual_verified     = rep.dual_issuer_lease_verified;
                st.dual_issuer_a     = rep.issuer_a;
                st.dual_issuer_b     = rep.issuer_b;
                st.dual_promotion_key = promotion_key;
                st.dual_issuers.clear();
                for (const auto& a : cand.dual_lease.approvals) {
                    st.dual_issuers.push_back(a.issuer_id + "|" + a.issuer_key_sha256 + "|" +
                                              a.approval_sha256);
                }
                if (rep.dual_issuer_lease_verified) {
                    st.promotion_epoch = controller.promotion_epoch();
                    if (!promotion_key.empty() &&
                        std::find(st.consumed_promotions.begin(), st.consumed_promotions.end(),
                                  promotion_key) == st.consumed_promotions.end()) {
                        st.consumed_promotions.push_back(promotion_key);
                    }
                }
            }
            const bool saved    = save_upgrade_state(dir, st);

            std::ostringstream details;
            details << "{\"exit_code\":" << rep.exit_code
                    << ",\"leg1\":" << (rep.leg1_build_abi.passed ? "true" : "false")
                    << ",\"leg2\":" << (rep.leg2_lamport_replay.passed ? "true" : "false")
                    << ",\"leg3\":" << (rep.leg3_honeypot_mutation.passed ? "true" : "false")
                    << ",\"leg4\":" << (rep.leg4_tost_noninferiority.passed ? "true" : "false")
                    << ",\"csr_latency_delta_ms\":" << csr_delta
                    << ",\"latency_measured\":" << (csr_measured ? "true" : "false")
                    << ",\"dual_required\":" << (dual_requested ? "true" : "false")
                    << ",\"dual_verified\":" << (rep.dual_issuer_lease_verified ? "true" : "false")
                    << ",\"dual_epoch\":" << (dual_requested ? cand.dual_lease.epoch : 0)
                    << ",\"issuer_a\":" << json_quote(rep.issuer_a.empty() && !parsed_issuer_ids.empty()
                                                          ? parsed_issuer_ids[0]
                                                          : rep.issuer_a)
                    << ",\"issuer_b\":" << json_quote(rep.issuer_b.empty() && parsed_issuer_ids.size() > 1
                                                          ? parsed_issuer_ids[1]
                                                          : rep.issuer_b)
                    << ",\"promotion_key\":" << json_quote(promotion_key)
                    << ",\"promotion_epoch_after\":" << st.promotion_epoch
                    << ",\"measure_n\":" << (measure ? measure_reps : 0u)
                    << ",\"patch_sha256\":\"" << cand.patch_sha << "\""
                    << ",\"refusal_code\":\"" << rep.refusal_code << "\""
                    << ",\"rss_delta_mib\":" << rss_delta
                    << ",\"rss_measured\":" << (rss_measured ? "true" : "false")
                    << ",\"seal_overhead_delta_ms\":" << seal_delta
                    << ",\"seal_measured\":" << (seal_measured ? "true" : "false")
                    << ",\"state_persisted\":" << (saved ? "true" : "false")
                    << ",\"swap_approved\":" << (rep.swap_approved ? "true" : "false")
                    << ",\"tost_measured\":" << (tost_measured ? "true" : "false") << "}";
            std::string receipt;
            const bool receipt_ok = emit_upgrade_leg(
                dir, "stage", (rep.swap_approved && saved) ? "ACCEPTED" : "REFUSED",
                details.str(), receipt);
            std::cout << "upgrade stage swap_approved=" << (rep.swap_approved ? "true" : "false")
                      << " refusal=" << rep.refusal_code
                      << " exit_code=" << rep.exit_code
                      << " patch=" << cand.patch_sha.substr(0, 16) << "\n";
            if (dual_requested) {
                std::cout << "upgrade dual required=true verified="
                          << (rep.dual_issuer_lease_verified ? "true" : "false")
                          << " epoch=" << cand.dual_lease.epoch
                          << " promotion_epoch=" << st.promotion_epoch
                          << " issuer_a=" << (rep.issuer_a.empty() ? "none" : rep.issuer_a)
                          << " issuer_b=" << (rep.issuer_b.empty() ? "none" : rep.issuer_b)
                          << "\n";
            }
            return (rep.swap_approved && saved && receipt_ok) ? 0 : 3;
        }

        if (sub == "commit") {
            if (!st.has_candidate ||
                (st.cand_artifact.empty() && st.staging_dir.empty())) {
                std::ostringstream details;
                details << "{\"reason\":\"no-staged-candidate\"}";
                std::string receipt;
                const bool receipt_ok = emit_upgrade_leg(dir, "commit", "NODATA",
                                                         details.str(), receipt);
                return receipt_ok ? 1 : 3;
            }
            cyber::upgrade::SelfUpgradeController controller(
                {st.lkg_binary, st.lkg_sha, 0}, st.canary_timeout_ms);
            for (const auto& c : st.cycles) controller.record_lamport_cycle(c);

            cyber::upgrade::StagedCandidate cand;
            cand.patch_sha            = st.cand_patch_sha;
            cand.staging_dir          = st.cand_staging_dir;
            cand.build_werror_ok      = st.cand_build_ok;
            cand.abi_exports_match    = st.cand_abi_ok;
            cand.replay_fn            = replay_fn;
            cand.honeypots_passed     = st.cand_honeypots;
            cand.honeypot_fp          = st.cand_honeypot_fp;
            cand.mutation_kill_rate   = st.cand_mutation;
            cand.gui_touched          = st.cand_gui_touched;
            cand.vision_qa_passed     = st.cand_vision_qa;
            cand.rss_delta_mib        = st.cand_rss_delta;
            cand.csr_latency_delta_ms = st.cand_csr_delta;
            cand.seal_overhead_delta_ms = st.cand_seal_delta;
            cand.rss_delta_measured          = st.cand_rss_measured;
            cand.latency_delta_measured      = st.cand_csr_measured;
            cand.seal_overhead_delta_measured = st.cand_seal_measured;
            cand.tost_measured               = st.cand_tost_measured;

            const auto rep = controller.evaluate_and_stage(cand);
            if (!rep.swap_approved) {
                st.pending_restart = false;
                const bool saved = save_upgrade_state(dir, st);
                std::ostringstream details;
                details << "{\"reason\":\"stage-refused\",\"refusal_code\":\""
                        << rep.refusal_code << "\",\"state_persisted\":"
                        << (saved ? "true" : "false") << "}";
                std::string receipt;
                (void)emit_upgrade_leg(dir, "commit", "REFUSED", details.str(), receipt);
                return 3;
            }

            const std::string staged = st.cand_patch_sha;
            const std::string artifact = st.cand_artifact;
            const std::string staging = st.cand_staging_dir;
            auto probe_ready = [staged, artifact, staging]() {
                if (!artifact.empty()) {
                    std::string text;
                    if (!read_file_text(artifact, text)) return false;
                    return cyber::core::sha256_hex(text) == staged;
                }
                if (staging.empty()) return false;
                return staged_tree_sha256(staging) == staged;
            };
            const auto canary = controller.monitor_boot_canary(probe_ready, elapsed_ms, crashes);
            if (canary.healthy) {
                st.active_sha      = canary.active_sha256;
                st.pending_restart = false;
            }
            const bool saved = save_upgrade_state(dir, st);
            std::ostringstream details;
            details << "{\"active_sha256\":\"" << canary.active_sha256
                    << "\",\"healthy\":" << (canary.healthy ? "true" : "false")
                    << ",\"ncr_id\":\"" << canary.ncr_id
                    << "\",\"reason\":\"" << canary.reason
                    << "\",\"rolled_back\":" << (canary.rolled_back ? "true" : "false")
                    << ",\"state_persisted\":" << (saved ? "true" : "false") << "}";
            std::string receipt;
            const bool receipt_ok = emit_upgrade_leg(
                dir, "commit", (canary.healthy && saved) ? "ACCEPTED" : "REFUSED",
                details.str(), receipt);
            std::cout << "upgrade commit healthy=" << (canary.healthy ? "true" : "false")
                      << " rolled_back=" << (canary.rolled_back ? "true" : "false")
                      << " active=" << canary.active_sha256.substr(0, 16)
                      << " reason=" << canary.reason << "\n";
            return (canary.healthy && saved && receipt_ok) ? 0 : 3;
        }

        /* rollback */
        cyber::upgrade::SelfUpgradeController controller(
            {st.lkg_binary, st.lkg_sha, 0}, st.canary_timeout_ms);
        for (const auto& c : st.cycles) controller.record_lamport_cycle(c);
        const uint64_t elapsed =
            (elapsed_ms == 0) ? st.canary_timeout_ms + 1 : elapsed_ms;
        const auto canary = controller.monitor_boot_canary(
            []() { return false; }, elapsed, crashes);
        if (canary.rolled_back) {
            st.active_sha      = canary.active_sha256;
            st.pending_restart = false;
            st.staged_sha.clear();
        }
        const bool saved = save_upgrade_state(dir, st);
        std::ostringstream details;
        details << "{\"active_sha256\":\"" << canary.active_sha256
                << "\",\"healthy\":" << (canary.healthy ? "true" : "false")
                << ",\"ncr_id\":\"" << canary.ncr_id
                << "\",\"reason\":\"" << canary.reason
                << "\",\"rolled_back\":" << (canary.rolled_back ? "true" : "false")
                << ",\"state_persisted\":" << (saved ? "true" : "false") << "}";
        std::string receipt;
        const bool receipt_ok = emit_upgrade_leg(
            dir, "rollback", (canary.rolled_back && saved) ? "ACCEPTED" : "REFUSED",
            details.str(), receipt);
        std::cout << "upgrade rollback rolled_back=" << (canary.rolled_back ? "true" : "false")
                  << " active=" << canary.active_sha256.substr(0, 16)
                  << " ncr=" << (canary.ncr_id.empty() ? "none" : canary.ncr_id)
                  << " reason=" << canary.reason << "\n";
        return (canary.rolled_back && saved && receipt_ok) ? 0 : 3;
    }

    if (cmd == "history") {
        const std::string sub = (argc >= 3) ? argv[2] : std::string();
        std::string store_path;
        std::string project;
        std::string kind;
        uint64_t limit = 100;
        bool store_text = false;
        std::vector<cyber::history::UserSource> users;
        for (int i = 3; i < argc; ++i) {
            const std::string a = argv[i];
            if (a == "--store" && i + 1 < argc) {
                store_path = argv[++i];
            } else if (a == "--user-root" && i + 1 < argc) {
                const std::string spec = argv[++i];
                std::string dir = spec;
                std::string uid;
                const auto colon = spec.rfind(':');
                if (colon != std::string::npos && spec.find('/', colon) == std::string::npos) {
                    dir = spec.substr(0, colon);
                    uid = spec.substr(colon + 1);
                }
                if (uid.empty()) uid = fs::path(dir).filename().string();
                if (uid.empty()) uid = "default";
                users.push_back({uid, dir});
            } else if (a == "--store-text") {
                store_text = true;
            } else if (a == "--project" && i + 1 < argc) {
                project = argv[++i];
            } else if (a == "--kind" && i + 1 < argc) {
                kind = argv[++i];
            } else if (a == "--limit" && i + 1 < argc) {
                limit = std::stoull(argv[++i]);
            }
        }
        if (store_path.empty()) {
            std::cerr << "Usage: cyber history ingest|query|stats --store <db> ...\n";
            return 1;
        }
        try {
            if (sub == "ingest") {
                if (users.empty()) {
                    std::cerr << "Usage: cyber history ingest --store <db> "
                                 "[--user-root <dir>[:<user_id>]]... [--store-text]\n";
                    return 1;
                }
                cyber::history::IngestOptions opts;
                opts.store_text = store_text;
                const auto report = cyber::history::run_ingest(store_path, users, opts);
                std::cout << "INGEST store=" << store_path << " records=" << report.records
                          << " inserted=" << report.inserted << " deduped=" << report.deduped
                          << " digest=" << report.digest << "\n";
                for (const auto& s : report.sources) {
                    std::cout << "SOURCE " << cyber::history::store_kind_name(s.kind)
                              << " user=" << s.user_id << " path=" << s.path.string()
                              << " status=" << (s.found ? "FOUND" : "NODATA")
                              << " rows=" << s.rows << "\n";
                    for (const auto& n : s.nodata) {
                        std::cout << n << " source=" << cyber::history::store_kind_name(s.kind)
                                  << " user=" << s.user_id << "\n";
                    }
                }
                return 0;
            }
            if (sub == "query") {
                cyber::history::HistoryStore store(store_path);
                cyber::history::QueryFilter filter;
                filter.project = project;
                filter.kind    = kind;
                filter.limit   = limit;
                const auto rows = store.query(filter);
                std::cout << "QUERY store=" << store_path
                          << " project=" << (project.empty() ? "*" : project)
                          << " kind=" << (kind.empty() ? "*" : kind) << " hits=" << rows.size()
                          << "\n";
                for (const auto& r : rows) {
                    std::cout << "HIT ts_ns=" << r.ts_ns << " user=" << r.user_id
                              << " project=" << r.project_id << " session=" << r.session_id
                              << " seq=" << r.seq << " kind=" << r.kind
                              << " chars=" << r.chars << " sha=" << r.text_sha256;
                    if (r.has_text) std::cout << " text=" << r.text;
                    std::cout << "\n";
                }
                if (rows.empty()) std::cout << "NODATA query no-rows\n";
                return 0;
            }
            if (sub == "stats") {
                cyber::history::HistoryStore store(store_path);
                const auto s = store.stats();
                std::cout << "STATS users=" << s.users << " projects=" << s.projects
                          << " sessions=" << s.sessions << " interactions=" << s.interactions
                          << " with_text=" << s.with_text << " ingest_runs=" << s.ingest_runs
                          << " digest=" << s.digest << "\n";
                if (s.interactions == 0) std::cout << "NODATA stats no-interactions\n";
                return 0;
            }
        } catch (const std::exception& e) {
            std::cerr << "history: " << e.what() << "\n";
            return 2;
        }
        print_usage();
        return 1;
    }

    if (cmd == "memory") {
        const std::string sub = (argc >= 3) ? argv[2] : std::string();
        std::string store_path;
        std::string out_path;
        std::string fold_dir;
        std::string project;
        std::string kind;
        std::string role;
        std::string query_text;
        std::string cluster;
        size_t limit = 100;
        bool json = false;
        bool include_tool = false;
        bool include_reasoning = false;
        std::vector<std::string> explicit_sources;
        for (int i = 3; i < argc; ++i) {
            const std::string a = argv[i];
            if (a == "--db" && i + 1 < argc) {
                explicit_sources.push_back(argv[++i]);
            } else if (a == "--store" && i + 1 < argc) {
                store_path = argv[++i];
            } else if (a == "--out" && i + 1 < argc) {
                out_path = argv[++i];
            } else if (a == "--fold" && i + 1 < argc) {
                fold_dir = argv[++i];
            } else if (a == "--project" && i + 1 < argc) {
                project = argv[++i];
            } else if (a == "--kind" && i + 1 < argc) {
                kind = argv[++i];
            } else if (a == "--role" && i + 1 < argc) {
                role = argv[++i];
            } else if (a == "--cluster" && i + 1 < argc) {
                cluster = argv[++i];
            } else if (a == "--limit" && i + 1 < argc) {
                /* A malformed bound is typed absence, never an uncaught
                 * std::stoull exception (which aborted the CLI with SIGABRT)
                 * and never a silently guessed default. */
                const std::string v = argv[++i];
                std::size_t parsed   = 0;
                const auto [end, ec] =
                    std::from_chars(v.data(), v.data() + v.size(), parsed);
                if (ec != std::errc() || end != v.data() + v.size()) {
                    std::cerr << "memory: NODATA:invalid-limit:" << v << "\n";
                    return 2;
                }
                limit = parsed;
            } else if (a == "--json") {
                json = true;
            } else if (a == "--include-tool") {
                include_tool = true;
            } else if (a == "--include-reasoning") {
                include_reasoning = true;
            } else if (!a.empty() && a[0] != '-') {
                if (!query_text.empty()) query_text += ' ';
                query_text += a;
            }
        }

        if (sub == "ingest") {
            /* No flags: discover every known per-user agent store.  Explicit
             * --db paths replace the default roots (file or directory). */
            std::string derr;
            const auto sources =
                explicit_sources.empty()
                    ? cyber::ingest::discover_agent_dbs({}, &derr)
                    : cyber::ingest::discover_agent_dbs_at(explicit_sources, &derr);
            for (const auto& s : sources) {
                std::cout << "DISCOVER source=" << s.name << " kind="
                          << (s.kind == cyber::ingest::DbSource::Kind::jsonl_log ? "jsonl"
                                                                                : "sqlite")
                          << " path=" << s.path << "\n";
            }
            if (!derr.empty()) std::cout << derr;

            if (out_path.empty()) out_path = ".cyber/memory/agent_memory.db";
            std::error_code ec;
            const fs::path parent = fs::path(out_path).parent_path();
            if (!parent.empty()) fs::create_directories(parent, ec);

            std::string ierr;
            const auto st = cyber::ingest::ingest(sources, out_path, &ierr);
            std::cout << "INGEST store=" << out_path << " dbs=" << st.dbs
                      << " tables=" << st.tables << " sessions=" << st.sessions
                      << " records=" << st.records << " duplicates=" << st.duplicates
                      << " redacted=" << st.redacted << " skipped=" << st.skipped
                      << " decoded=" << st.decoded_records << " validated=" << st.validated
                      << " quarantined=" << st.quarantined << "\n";
            for (const auto& [name, n] : st.per_source) {
                std::cout << "SOURCE " << name << " records=" << n << "\n";
            }
            for (const auto& line : st.nodata) std::cout << line << "\n";
            if (!ierr.empty()) std::cerr << ierr << "\n";

            if (!fold_dir.empty()) {
                size_t written = 0;
                std::string ferr;
                cyber::ingest::FoldFilter filter;
                filter.include_tool      = include_tool;
                filter.include_reasoning = include_reasoning;
                const bool ok = cyber::ingest::fold_into_project_memory(
                    out_path, fold_dir, &written, &ferr, filter);
                std::cout << "FOLD dir=" << fold_dir << " projects=" << written
                          << " status=" << (ok ? "OK" : "NODATA") << "\n";
                if (!ferr.empty()) std::cout << ferr << "\n";
                if (!ok) return 3;
            }
            return ierr.empty() ? 0 : 2;
        }

        if (sub == "traceability") {
            /* --db names the store to inspect (records or a trace ledger).
             * Read-only: the store is opened mode=ro through
             * ReadOnlyConnection, so this command can never create, write or
             * checkpoint it. */
            std::string db_path;
            if (!explicit_sources.empty()) db_path = explicit_sources.front();
            else if (!store_path.empty()) db_path = store_path;
            else if (const char* env = std::getenv("CYBER_MEMORY_DB")) db_path = env;
            else db_path = ".cyber/memory/agent_memory.db";

            TraceReport report;
            const bool  readable = read_trace_store(db_path, &report);
            bool        cluster_missing = false;
            if (!cluster.empty()) {
                const auto it = report.clusters.find(cluster);
                if (it == report.clusters.end()) {
                    cluster_missing = true;
                    TraceCluster absent;
                    absent.id      = cluster;
                    absent.status  = "NODATA";
                    absent.nodata  = "NODATA:no-trace-for-prompt:" + cluster;
                    report.clusters.clear();
                    report.clusters[cluster] = std::move(absent);
                } else {
                    TraceCluster only = std::move(it->second);
                    report.clusters.clear();
                    report.clusters[cluster] = std::move(only);
                }
            }
            if (json) emit_trace_json(report, cluster);
            else emit_trace_text(report);

            if (!readable) return 3;
            if (cluster_missing) return 3;
            return 0;
        }

        if (sub == "stats" || sub == "query") {
            /* Read-only observation default: the store ingest writes, or the
             * operator's $CYBER_MEMORY_DB. An absent store is typed NODATA. */
            if (store_path.empty()) {
                if (const char* env = std::getenv("CYBER_MEMORY_DB")) store_path = env;
                else store_path = ".cyber/memory/agent_memory.db";
            }
            if (sub == "stats") {
                cyber::ingest::MemoryStats st;
                std::string serr;
                if (!cyber::ingest::memory_stats(store_path, &st, &serr)) {
                    std::cout << serr << "\n";
                    return 3;
                }
                if (json) {
                    std::cout << "{\"store\":" << json_quote(store_path)
                              << ",\"records\":" << st.records
                              << ",\"projects\":" << st.projects
                              << ",\"sessions\":" << st.sessions
                              << ",\"sources\":" << st.sources
                              << ",\"quarantined\":" << st.quarantined
                              << ",\"first_ts\":" << st.first_ts
                              << ",\"last_ts\":" << st.last_ts << "}\n";
                    return 0;
                }
                std::cout << "STATS store=" << store_path << " records=" << st.records
                          << " projects=" << st.projects << " sessions=" << st.sessions
                          << " sources=" << st.sources << " quarantined=" << st.quarantined
                          << " first_ts=" << st.first_ts << " last_ts=" << st.last_ts << "\n";
                for (const auto& [p, n] : st.per_project) std::cout << "PROJECT " << p << " " << n << "\n";
                for (const auto& [k, n] : st.per_kind) std::cout << "KIND " << k << " " << n << "\n";
                for (const auto& [r, n] : st.per_role) std::cout << "ROLE " << r << " " << n << "\n";
                for (const auto& [s, n] : st.per_source) std::cout << "SOURCE " << s << " " << n << "\n";
                if (st.records == 0) std::cout << "NODATA stats no-records\n";
                return 0;
            }
            if (!query_text.empty()) {
                /* Bounded, read-only (mode=ro) text query. Nothing is created,
                 * checkpointed or written; a missing store is typed NODATA. */
                cyber::memory::MemoryQuery mq;
                std::string merr;
                if (!mq.open(store_path, &merr)) {
                    std::cout << merr << "\n";
                    return 3;
                }
                cyber::memory::MemoryFilter filter;
                filter.project       = project;
                filter.kind          = kind;
                filter.role          = role;
                filter.text_contains = query_text;
                filter.limit         = limit;
                std::string qerr;
                const auto rows = mq.query(filter, &qerr);
                if (!qerr.empty()) {
                    std::cout << qerr << "\n";
                    return 3;
                }
                if (json) {
                    std::cout << "{\"store\":" << json_quote(store_path)
                              << ",\"query\":" << json_quote(query_text)
                              << ",\"mode\":\"ro\",\"hits\":[";
                    for (size_t i = 0; i < rows.size(); ++i) {
                        const auto& r = rows[i];
                        if (i != 0) std::cout << ",";
                        std::cout << "{\"ts_ms\":" << r.ts_ms
                                  << ",\"project\":" << json_quote(r.project_root)
                                  << ",\"source\":" << json_quote(r.source)
                                  << ",\"session\":" << json_quote(r.session_id)
                                  << ",\"role\":" << json_quote(r.role)
                                  << ",\"kind\":" << json_quote(r.kind)
                                  << ",\"chars\":" << r.text.size()
                                  << ",\"text\":" << json_quote(r.text) << "}";
                    }
                    std::cout << "]}\n";
                } else {
                    std::cout << "QUERY store=" << store_path << " mode=ro query=\""
                              << query_text << "\" hits=" << rows.size() << "\n";
                    for (const auto& r : rows) {
                        std::cout << "HIT ts_ms=" << r.ts_ms << " project=" << r.project_root
                                  << " source=" << r.source << " session=" << r.session_id
                                  << " role=" << r.role << " kind=" << r.kind
                                  << " chars=" << r.text.size() << " text=" << r.text << "\n";
                    }
                    if (rows.empty()) std::cout << "NODATA query no-rows\n";
                }
                return 0;
            }
            cyber::ingest::MemoryQuery q;
            q.project = project;
            q.kind    = kind;
            q.role    = role;
            q.limit   = limit;
            std::vector<cyber::ingest::MemoryRecord> rows;
            std::string qerr;
            if (!cyber::ingest::query_records(store_path, q, &rows, &qerr)) {
                std::cout << qerr << "\n";
                return 3;
            }
            std::cout << "QUERY store=" << store_path
                      << " project=" << (project.empty() ? "*" : project)
                      << " kind=" << (kind.empty() ? "*" : kind)
                      << " role=" << (role.empty() ? "*" : role)
                      << " hits=" << rows.size() << "\n";
            for (const auto& r : rows) {
                std::cout << "HIT ts_ms=" << r.ts_ms << " project=" << r.project_root
                          << " source=" << r.source << " session=" << r.session_id
                          << " role=" << r.role << " kind=" << r.kind
                          << " chars=" << r.text.size() << " sha=" << r.sha256 << "\n";
            }
            if (rows.empty()) std::cout << "NODATA query no-rows\n";
            return 0;
        }

        std::cerr << "Usage: cyber memory ingest|stats|query|traceability ...\n";
        return 1;
    }

    if (cmd == "lattice") {
        const std::string sub = (argc >= 3) ? argv[2] : std::string();
        if (sub != "repair") {
            std::cerr << "Usage: cyber lattice repair [--repo <root>] [--journal <path>] "
                         "[--dry-run|--apply] [--json]\n";
            return 1;
        }
        std::string repo = ".";
        std::string journal;
        bool apply = false;
        bool json = false;
        for (int i = 3; i < argc; ++i) {
            const std::string a = argv[i];
            if (a == "--repo" && i + 1 < argc) repo = argv[++i];
            else if (a == "--journal" && i + 1 < argc) journal = argv[++i];
            else if (a == "--apply") apply = true;
            else if (a == "--dry-run") apply = false;
            else if (a == "--json") json = true;
            else {
                std::cerr << "lattice repair: unknown argument " << a << "\n";
                return 2;
            }
        }
        if (journal.empty()) {
            journal = (fs::path(repo) / ".cyber" / "lattice_journal.log").string();
        }

        cyber::tesseract::JournalRecoveryOptions options{};
        cyber::tesseract::JournalRecoveryResult result{};
        if (!apply) {
            /* Diagnose on a COPY: journal replay legitimately truncates a torn
             * tail, and a dry run must not touch the operator's journal. The
             * would-be quarantine path is still computed for the real file. */
            CliTempDir tmp("lattice_repair");
            const fs::path copy = tmp.path / fs::path(journal).filename();
            std::error_code ec;
            bool ready = true;
            if (fs::exists(journal, ec)) {
                fs::copy_file(journal, copy, fs::copy_options::overwrite_existing, ec);
                ready = !ec;
                if (ready && fs::exists(journal + ".snapshot", ec)) {
                    std::error_code snap_ec;
                    fs::copy_file(journal + ".snapshot", copy.string() + ".snapshot",
                                  fs::copy_options::overwrite_existing, snap_ec);
                    if (snap_ec) ready = false;
                }
            }
            options.quarantine = false;
            options.apply_valid_prefix = true;
            options.persist_recovery_snapshot = false;
            cyber::tesseract::TesseractUniverseRoot root;
            if (ready) {
                result = cyber::tesseract::journal_recover(copy.string(), root, options);
            } else {
                result.status = cyber::tesseract::JournalStatus::NoData;
                result.detail = "NODATA:repair-copy-failed";
            }
            result.quarantine_path = would_be_quarantine_path(journal);
            result.quarantined = false;
            result.detail += ";dry-run";
        } else {
            cyber::tesseract::TesseractUniverseRoot root;
            result = cyber::tesseract::journal_recover(journal, root, options);
        }

        if (json) {
            std::cout << "{\"schema\":\"cyber.lattice.repair.v1\",\"dry_run\":"
                      << (apply ? "false" : "true")
                      << ",\"journal\":" << json_quote(journal)
                      << ",\"status\":"
                      << json_quote(cyber::tesseract::journal_status_name(result.status))
                      << ",\"journal_bytes\":" << result.journal_bytes
                      << ",\"total_records\":" << result.total_records
                      << ",\"valid_records\":" << result.valid_records
                      << ",\"valid_prefix_bytes\":" << result.valid_prefix_bytes
                      << ",\"first_divergent_epoch\":" << result.first_divergent_epoch
                      << ",\"expected_sha\":" << json_quote(result.expected_sha)
                      << ",\"actual_sha\":" << json_quote(result.actual_sha)
                      << ",\"quarantine_path\":" << json_quote(result.quarantine_path)
                      << ",\"recovered_generation\":" << result.recovered_generation_id
                      << ",\"quarantined\":" << (result.quarantined ? "true" : "false")
                      << ",\"recovered\":" << (result.recovered ? "true" : "false")
                      << ",\"refused\":" << (result.refused ? "true" : "false")
                      << ",\"detail\":" << json_quote(result.detail) << "}\n";
        } else {
            std::cout << cyber::tesseract::journal_recovery_report(result) << "\n";
        }

        /* A dry run exits 0 on a clean journal, 3 when it found a typed RED;
         * --apply exits 0 only when nothing was refused and a RED journal was
         * actually recovered, otherwise 3. */
        if (!apply) return result.red() ? 3 : 0;
        return (result.refused || (result.red() && !result.recovered)) ? 3 : 0;
    }

    if (cmd == "workspace") {
        const std::string sub = (argc >= 3) ? argv[2] : std::string();
        std::string db_path;
        std::string root;
        std::string name;
        std::string who_includes;
        std::string ns_query;
        bool check_stale = false;
        bool apply = false;
        bool vacuum = false;
        cyber::workspace::IndexLimits limits;
        for (int i = 3; i < argc; ++i) {
            const std::string a = argv[i];
            if (a == "--db" && i + 1 < argc) db_path = argv[++i];
            else if (a == "--root" && i + 1 < argc) root = argv[++i];
            else if (a == "--name" && i + 1 < argc) name = argv[++i];
            else if (a == "--who-includes" && i + 1 < argc) who_includes = argv[++i];
            else if (a == "--namespace" && i + 1 < argc) ns_query = argv[++i];
            else if (a == "--check") check_stale = true;
            else if (a == "--apply") apply = true;
            else if (a == "--vacuum") vacuum = true;
            else if (a == "--max-files" && i + 1 < argc) limits.max_files = std::stoull(argv[++i]);
            else if (a == "--max-bytes" && i + 1 < argc) limits.max_bytes = std::stoull(argv[++i]);
            else if (a == "--max-seconds" && i + 1 < argc) limits.max_seconds = std::stoull(argv[++i]);
            else if (a == "--max-file-mib" && i + 1 < argc)
                limits.max_file_mib = static_cast<uint32_t>(std::stoul(argv[++i]));
        }
        /* Concept transfer over the workspace ledger: the production path for
         * the legacy fold. It parses its own options from the full argv. */
        if (sub == "fold") return cyber::fold::fold_cli(argc, argv);
        if (db_path.empty()) {
            std::cerr << "Usage: cyber workspace index|stats|query|check|fold|gc|dedupe --db <path> ...\n";
            return 1;
        }
        /* gc/dedupe own their connection: they must never create the DB and
         * must refuse one another process holds open. */
        if (sub == "gc") return cyber::workspace::run_workspace_gc(db_path, apply, vacuum);
        if (sub == "dedupe") return cyber::workspace::run_workspace_dedupe(db_path, apply);
        try {
            cyber::workspace::WorkspaceIndexer idx(db_path);
            if (sub == "index") {
                if (root.empty()) {
                    std::cerr << "Usage: cyber workspace index --root <dir> --db <path>\n";
                    return 1;
                }
                const auto r = idx.index(root, limits);
                std::cout << "INDEX repos_seen=" << r.repos_seen
                          << " repos_indexed=" << r.repos_indexed
                          << " files_seen=" << r.files_seen
                          << " files_indexed=" << r.files_indexed
                          << " files_skipped=" << r.files_skipped
                          << " symbols=" << r.symbols
                          << " edges=" << r.edges
                          << " proposals=" << r.proposals
                          << " nodata=" << r.nodata
                          << " truncated=" << (r.truncated ? "true" : "false")
                          << " reason=" << (r.reason.empty() ? "none" : r.reason) << "\n";
                if (r.truncated) {
                    std::cout << "NODATA run " << root << " truncated:" << r.reason << "\n";
                }
                return 0;
            }
            if (sub == "check" || (sub == "stats" && check_stale)) {
                const auto stale = idx.check_staleness();
                std::cout << "STALE_CHECK count=" << stale.size()
                          << " status=" << (stale.empty() ? "FRESH" : "STALE") << "\n";
                for (const auto& line : stale) std::cout << "STALE " << line << "\n";
                if (sub == "check") return stale.empty() ? 0 : 1;
            }
            if (sub == "stats") {
                cyber::workspace::WorkspaceStats st;
                idx.stats(st);
                std::cout << "WORKSPACE repos=" << st.repos
                          << " complete=" << st.repos_complete
                          << " partial=" << st.repos_partial
                          << " files=" << st.files
                          << " symbols=" << st.symbols
                          << " edges=" << st.edges
                          << " proposals=" << st.proposals
                          << " nodata=" << st.nodata
                          << " bytes=" << st.indexed_bytes << "\n";
                for (const auto& [lang, count] : st.languages) {
                    std::cout << "LANG " << lang << " " << count << "\n";
                }
                for (const auto& c : st.top_clusters) {
                    std::cout << "CLUSTER degree=" << c.degree << " qname=" << c.qname
                              << " repo=" << c.repo_uid << " uid=" << c.symbol_uid << "\n";
                }
                for (const auto& line : st.nodata_lines) {
                    std::cout << "NODATA " << line << "\n";
                }
                return 0;
            }
            if (sub == "query") {
                if (!who_includes.empty()) {
                    const auto refs = idx.query_who_includes(who_includes);
                    std::cout << "WHO_INCLUDES target=" << who_includes
                              << " hits=" << refs.size() << "\n";
                    for (const auto& r : refs) {
                        std::cout << "INCLUDE " << r.file << " " << r.relation
                                  << " " << r.repo_uid << " -> " << r.target << "\n";
                    }
                    if (refs.empty()) {
                        std::cout << "NODATA who-includes " << who_includes << " no-includer\n";
                    }
                    if (check_stale) {
                        const auto stale = idx.check_staleness();
                        std::cout << "STALE_CHECK count=" << stale.size()
                                  << " status=" << (stale.empty() ? "FRESH" : "STALE") << "\n";
                    }
                    return 0;
                }
                if (!ns_query.empty()) {
                    const auto hits = idx.query_namespace(ns_query);
                    std::cout << "NAMESPACE ns=" << ns_query << " hits=" << hits.size() << "\n";
                    for (const auto& h : hits) {
                        std::cout << "HIT " << h.qname << " " << h.kind << " " << h.repo_uid
                                  << " " << h.file << ":" << h.line << " " << h.symbol_uid << "\n";
                    }
                    if (hits.empty()) {
                        std::cout << "NODATA namespace " << ns_query << " no-symbol\n";
                    }
                    if (check_stale) {
                        const auto stale = idx.check_staleness();
                        std::cout << "STALE_CHECK count=" << stale.size()
                                  << " status=" << (stale.empty() ? "FRESH" : "STALE") << "\n";
                    }
                    return 0;
                }
                const auto hits = idx.query_name(name);
                std::cout << "QUERY name=" << name << " hits=" << hits.size() << "\n";
                for (const auto& h : hits) {
                    std::cout << "HIT " << h.qname << " " << h.kind << " " << h.repo_uid
                              << " " << h.file << ":" << h.line << " " << h.symbol_uid << "\n";
                }
                if (hits.empty()) {
                    std::cout << "NODATA query " << name << " no-symbol\n";
                }
                if (check_stale) {
                    const auto stale = idx.check_staleness();
                    std::cout << "STALE_CHECK count=" << stale.size()
                              << " status=" << (stale.empty() ? "FRESH" : "STALE") << "\n";
                }
                return 0;
            }
        } catch (const std::exception& e) {
            std::cerr << "workspace: " << e.what() << "\n";
            return 2;
        }
        print_usage();
        return 1;
    }

    if (cmd == "discover") {
        const std::string sub = (argc >= 3) ? argv[2] : std::string();

        /* Generative propose -> verify -> archive -> retrain loop. This is a
         * flag on the existing command, so the sequence/demo paths below are
         * unchanged. Every printed number comes from the LoopReport. */
        if (sub == "--generative") {
            std::size_t rounds = 1;
            std::uint64_t seed = 0xC1BE2026ULL;
            bool json = false;
            try {
                for (int i = 3; i < argc; ++i) {
                    const std::string a = argv[i];
                    if (a == "--rounds" && i + 1 < argc) {
                        rounds = static_cast<std::size_t>(std::stoull(argv[++i]));
                    } else if (a == "--seed" && i + 1 < argc) {
                        seed = std::stoull(argv[++i], nullptr, 0);
                    } else if (a == "--json") {
                        json = true;
                    } else {
                        std::cout << "NODATA:invalid-argument " << a << "\n";
                        return 2;
                    }
                }
            } catch (const std::exception&) {
                std::cout << "NODATA:invalid-argument\n";
                return 2;
            }
            if (rounds == 0 || rounds > 16) {
                std::cout << "NODATA:invalid-rounds expected-1..16\n";
                return 2;
            }
            if (cyber::modellab::seed_expression_corpus().empty()) {
                std::cout << "NODATA:no-corpus\n";
                return 3;
            }

            cyber::modellab::LoopConfig cfg;
            cfg.spec.family = cyber::modellab::ModelFamily::TransformerDecoder;
            cfg.spec.layers = 1;
            cfg.spec.width = 4;
            cfg.spec.heads = 1;
            cfg.spec.context = 8;
            cfg.spec.vocab = cyber::modellab::grammar::vocab_size();
            cfg.spec.seed = seed;
            cfg.seed = seed;

            std::size_t proposed = 0, certified = 0, invariant = 0;
            std::size_t rejected = 0, quarantined = 0, archived = 0;
            std::size_t rounds_learned = 0;
            cyber::modellab::LoopReport last;
            for (std::size_t r = 0; r < rounds; ++r) {
                cfg.seed = seed + r;
                const cyber::modellab::LoopReport rep =
                    cyber::modellab::run_propose_verify_learn(cfg);
                proposed += rep.proposed;
                certified += rep.certified;
                invariant += rep.invariant_checked;
                rejected += rep.rejected;
                quarantined += rep.quarantined;
                for (const auto& rec : rep.records) {
                    if (rec.archived) ++archived;
                }
                if (rep.verdict == "LEARNS") ++rounds_learned;
                last = rep;
            }

            /* The loop really ran in this process, so record the canary. No
             * receipt was persisted and no telemetry frame was pushed, so the
             * honest state is Exercised, never Observed. */
            cyber::capability::record_generative_discovery_canary(false, false);
            const std::string cap_state =
                registry_state_of("cognitive.generative_discovery");

            const auto num = [](double v) -> std::string {
                if (!std::isfinite(v)) return "\"NODATA:not-measured\"";
                std::ostringstream os;
                os << std::setprecision(6) << v;
                return os.str();
            };
            const auto ci_num = [&](double v) -> std::string {
                return last.training.heldout_ci.valid ? num(v)
                                                     : "\"NODATA:no-interval\"";
            };

            if (json) {
                std::cout << "{\"archived\":" << archived
                          << ",\"archive_cells\":" << last.archived_cells
                          << ",\"capability_state\":\"" << cap_state << "\""
                          << ",\"bpb_round\":" << rounds
                          << ",\"certified\":" << certified
                          << ",\"heldout_bpb\":" << num(last.training.heldout_bpb)
                          << ",\"heldout_ci_hi\":" << ci_num(last.training.heldout_ci.hi)
                          << ",\"heldout_ci_lo\":" << ci_num(last.training.heldout_ci.lo)
                          << ",\"invariant_checked\":" << invariant
                          << ",\"ngram_control\":" << num(last.training.ngram_control)
                          << ",\"proposed\":" << proposed
                          << ",\"quarantined\":" << quarantined
                          << ",\"rejected\":" << rejected
                          << ",\"retrained_verdict\":\"" << last.retrained.verdict << "\""
                          << ",\"rounds\":" << rounds
                          << ",\"rounds_learned\":" << rounds_learned
                          << ",\"seed\":" << seed
                          << ",\"uniform_control\":" << num(last.training.uniform_control)
                          << ",\"verdict\":\"" << last.verdict << "\"}\n";
            } else {
                std::cout << "GENERATIVE rounds=" << rounds << " seed=" << seed
                          << " proposed=" << proposed
                          << " certified=" << certified
                          << " invariant=" << invariant
                          << " rejected=" << rejected
                          << " quarantined=" << quarantined
                          << " archived=" << archived
                          << " archive_cells=" << last.archived_cells << "\n";
                std::cout << "TRAINING bpb_round=" << rounds
                          << " heldout_bpb=" << num(last.training.heldout_bpb)
                          << " ci=[" << ci_num(last.training.heldout_ci.lo) << ","
                          << ci_num(last.training.heldout_ci.hi) << "]"
                          << " uniform=" << num(last.training.uniform_control)
                          << " ngram=" << num(last.training.ngram_control) << "\n";
                std::cout << "VERDICT " << last.verdict
                          << " rounds_learned=" << rounds_learned << "\n";
                std::cout << "CAPABILITY cognitive.generative_discovery "
                          << cap_state << "\n";
            }
            if (last.training.heldout_tokens == 0) {
                std::cout << "NODATA:no-heldout-tokens\n";
                return 3;
            }
            if (last.verdict.rfind("NODATA", 0) == 0) return 3;
            return 0;
        }

        auto parse_sequence = [](const std::string& text) {
            std::vector<std::int64_t> out;
            std::size_t pos = 0;
            while (pos <= text.size()) {
                const std::size_t comma = text.find(',', pos);
                const std::string tok = text.substr(
                    pos, comma == std::string::npos ? std::string::npos : comma - pos);
                if (!tok.empty()) out.push_back(std::stoll(tok));
                if (comma == std::string::npos) break;
                pos = comma + 1;
            }
            return out;
        };
        auto print_result = [](const cyber::discovery::DiscoveryCycleResult& res) {
            for (const auto& r : res.receipts) {
                std::cout << "DISCOVERY " << r.domain << " "
                          << cyber::discovery::verdict_name(r.verdict) << " | " << r.claim << "\n";
                if (!r.witness.empty()) std::cout << "  witness: " << r.witness << "\n";
                if (!r.certificate.empty()) std::cout << "  certificate: " << r.certificate << "\n";
                if (!r.nodata_reason.empty()) std::cout << "  NODATA: " << r.nodata_reason << "\n";
                std::cout << "  receipt=" << r.receipt_sha256 << " producer=" << r.producer_plane
                          << " judge=" << r.judge_plane << "\n";
            }
            std::cout << "SUMMARY proven=" << res.proven << " refuted=" << res.refuted
                      << " evidenced=" << res.evidenced << " nodata=" << res.nodata
                      << " archive_cells=" << res.archive.occupied() << "\n";
            std::cout << "ASSUMPTION-LEDGER admitted=" << res.assumption_admitted
                      << " quarantined=" << res.assumption_quarantined
                      << " blocked=" << res.assumption_blocked
                      << " root="
                      << (res.assumption_ledger_root_sha256.empty()
                              ? std::string("<empty>")
                              : res.assumption_ledger_root_sha256)
                      << "\n";
            for (const auto& reason : res.assumption_block_reasons) {
                std::cout << "ASSUMPTION-BLOCKED " << reason << "\n";
            }
        };

        try {
            cyber::discovery::DiscoveryCycleInput in;
            std::string db_path;
            std::string ledger_path;
            if (sub == "sequence") {
                if (argc < 4) {
                    std::cerr << "Usage: cyber discover sequence <a,b,c,...> [--holdout N] [--db <path>] [--ledger <path>]\n";
                    return 1;
                }
                in.math_terms = parse_sequence(argv[3]);
                for (int i = 4; i + 1 < argc; ++i) {
                    const std::string a = argv[i];
                    if (a == "--holdout") {
                        in.math_holdout = static_cast<std::size_t>(std::stoull(argv[i + 1]));
                        ++i;
                    } else if (a == "--db") {
                        db_path = argv[i + 1];
                        ++i;
                    } else if (a == "--ledger") {
                        ledger_path = argv[i + 1];
                        ++i;
                    }
                }
            } else if (sub == "demo") {
                in.math_terms = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 66, 78};
                cyber::discovery::SynthesisSpec spec;
                spec.name = "max(x,y)";
                spec.examples = {{3, 5, 5}, {-2, 7, 7}, {9, 1, 9}};
                spec.domain_lo = -8;
                spec.domain_hi = 8;
                spec.max_nodes = 5;
                in.algorithm = spec;
                for (int i = 3; i + 1 < argc; ++i) {
                    const std::string a = argv[i];
                    if (a == "--db") {
                        db_path = argv[i + 1];
                        ++i;
                    } else if (a == "--ledger") {
                        ledger_path = argv[i + 1];
                        ++i;
                    }
                }
            } else {
                std::cerr << "Usage: cyber discover sequence <a,b,c,...> | cyber discover demo\n";
                return 1;
            }
            cyber::discovery::AssumptionLedger assumption_ledger;
            const cyber::discovery::DiscoveryCycleResult result =
                cyber::discovery::run_discovery_cycle(in, &assumption_ledger);
            print_result(result);
            if (!ledger_path.empty()) {
                const auto lr = cyber::discovery::persist_assumption_ledger_jsonl(
                    assumption_ledger, ledger_path);
                std::cout << "ASSUMPTION-LEDGER-PERSIST ok=" << (lr.ok ? "true" : "false")
                          << " rows=" << lr.written
                          << (lr.error.empty() ? "" : (" error=" + lr.error)) << "\n";
                if (!lr.ok) return 3;
            }
            if (!db_path.empty()) {
                const auto pr = cyber::discovery::persist_archive(result.archive, db_path);
                std::cout << "PERSIST ok=" << (pr.ok ? "true" : "false")
                          << " rows=" << pr.written
                          << (pr.error.empty() ? "" : (" error=" + pr.error)) << "\n";
                if (!pr.ok) return 3;
            }
            return 0;
        } catch (const std::exception& e) {
            std::cerr << "discover: " << e.what() << "\n";
            return 2;
        }
    }

    if (cmd == "meta") {
        const std::string sub = (argc >= 3) ? argv[2] : std::string();
        std::string ledger_path;
        for (int i = 3; i < argc; ++i) {
            const std::string a = argv[i];
            if (a == "--ledger" && i + 1 < argc) ledger_path = argv[++i];
        }
        if (ledger_path.empty()) {
            std::cerr << "Usage: cyber meta replay|status --ledger <path>\n";
            return 1;
        }
        cyber::meta::MetaOrchestrator orch(ledger_path);
        if (sub == "replay") {
            std::vector<std::string> lines;
            const bool valid = orch.replay(&lines);
            std::cout << "meta_replay valid=" << (valid ? 1 : 0)
                      << " entries=" << lines.size() << "\n";
            return valid ? 0 : 3;
        }
        if (sub == "status") {
            std::ifstream in(ledger_path);
            if (!in) {
                std::cerr << "meta: cannot read ledger " << ledger_path << "\n";
                return 3;
            }
            std::vector<std::string> lines;
            std::string line;
            while (std::getline(in, line)) {
                if (!line.empty()) lines.push_back(line);
            }
            const size_t begin = lines.size() > 10 ? lines.size() - 10 : 0;
            for (size_t i = begin; i < lines.size(); ++i) {
                std::cout << lines[i] << "\n";
            }
            return 0;
        }
        std::cerr << "Usage: cyber meta replay|status --ledger <path>\n";
        return 1;
    }

    if (cmd == "goals") return run_goals(argc, argv);

    if (cmd == "certify-v1") {
        /* Aggregate over the real repo artifact root unless --root is given:
         * <repo>/.cyber/certify-v1, where <repo> is the directory owning this
         * build tree. cli_main's own default is the cwd-relative path. */
        std::vector<std::string> args;
        args.reserve(static_cast<std::size_t>(argc) + 2);
        args.emplace_back(argv[0]);
        bool has_root = false;
        for (int i = 2; i < argc; ++i) {
            if (std::string_view(argv[i]) == "--root") has_root = true;
            args.emplace_back(argv[i]);
        }
        if (!has_root) {
            std::error_code ec;
            fs::path repo = self_exe_dir().parent_path();
            if (!fs::exists(repo / "src", ec)) repo = fs::current_path(ec);
            const fs::path root = repo / ".cyber" / "certify-v1";
            fs::create_directories(root, ec);
            args.emplace_back("--root");
            args.emplace_back(root.string());
        }
        std::vector<char*> shifted;
        shifted.reserve(args.size());
        for (std::string& a : args) shifted.push_back(a.data());
        return cyber::certify::cli_main(static_cast<int>(shifted.size()), shifted.data());
    }

    if (cmd == "certify-v2") {
        /* The 24-gate V2 runner: G01-G14 wrap certify-v1, G15-G24 are the Plan 31
         * live bars.  argv[0] stays "certify-v2" for the command's own parser. */
        std::vector<std::string> args;
        args.reserve(static_cast<std::size_t>(argc) - 1);
        for (int i = 1; i < argc; ++i) args.emplace_back(argv[i]);
        std::vector<char*> shifted;
        shifted.reserve(args.size());
        for (std::string& a : args) shifted.push_back(a.data());
        return cyber::metrology::cli_main(static_cast<int>(shifted.size()), shifted.data());
    }

    if (cmd == "iso")      return cyber::cli::cmd_iso(argc, argv);
    if (cmd == "uscwm") {
        cyber::uscwm::UscwmHeader hdr{};
        cyber::uscwm::seal_header(hdr);
        (void)cyber::uscwm::validate_header(hdr, sizeof(hdr), nullptr);
        cyber::uscwm::GenerationAccumulatorV3 cas_acc;
        cyber::uscwm::SaturationOrderedCommitter sat_comm;
        (void)sat_comm.submit_and_flush({}, cas_acc, "", nullptr);
        (void)cas_acc.finalize_root_sha256();
        return cyber::cli::cmd_uscwm(argc, argv);
    }
    if (cmd == "frontier") return cyber::cli::cmd_frontier(argc, argv);
    if (cmd == "fleet")    return cyber::cli::cmd_fleet(argc, argv);
    if (cmd == "attest") {
        const std::string sub = (argc >= 3) ? argv[2] : std::string();
        if (sub == "mint")   return attest_mint(argc, argv);
        if (sub == "verify") return attest_verify(argc, argv);
        return cyber::cli::cmd_attest(argc, argv);
    }
    if (cmd == "pack")       return cyber::cli::cmd_pack(argc, argv);
    if (cmd == "plan-audit") return cyber::metrology::plan_audit_cli_main(argc, argv);

    if (cmd == "contracts") {
        const std::string sub = (argc >= 3) ? argv[2] : std::string();
        if (sub != "verify") {
            std::cerr << "Usage: cyber contracts verify [--json] [--registry <json>] [--exec] "
                         "[--timeout-ms N] [--require-fresh-sha] [--probe <shell>] "
                         "[--build-dir <dir>]\n";
            return 1;
        }
        bool json = false;
        bool exec = false;
        bool require_fresh_sha = false;
        std::uint64_t timeout_ms = 30000;
        std::string registry_path;
        std::string adhoc_probe;
        std::string build_dir_arg;
        for (int i = 3; i < argc; ++i) {
            const std::string a = argv[i];
            if (a == "--json") json = true;
            else if (a == "--exec") exec = true;
            else if (a == "--require-fresh-sha") require_fresh_sha = true;
            else if (a == "--probe" && i + 1 < argc) adhoc_probe = argv[++i];
            else if (a == "--registry" && i + 1 < argc) registry_path = argv[++i];
            else if (a == "--build-dir" && i + 1 < argc) build_dir_arg = argv[++i];
            else if (a == "--timeout-ms" && i + 1 < argc) timeout_ms = std::stoull(argv[++i]);
            else {
                std::cerr << "contracts: unknown argument " << a << "\n";
                return 1;
            }
        }

        /* The build directory the artifacts were actually produced in.  A
         * private `make BUILD_DIR=...` tree must be consultable here, or the
         * freshness audit silently reads the wrong (shared) build. */
        fs::path build_root =
            build_dir_arg.empty() ? (fs::current_path() / "build") : fs::path(build_dir_arg);
        if (build_root.is_relative()) build_root = fs::current_path() / build_root;
        build_root = build_root.lexically_normal();

        /* --- stale-artifact pre-hash fingerprinting (CW_30_40) -------------
         * A probe declares the result artifact(s) it is supposed to write with
         * `artifact=<path>` (safe inside a trailing shell comment) or a stdout
         * redirect (`> path` / `>> path`).  With --require-fresh-sha each
         * declared artifact is hashed before the probe runs and again after:
         * an unchanged hash means the probe left a stale document behind, so a
         * crashed probe can never read as a pass.  A probe that declares no
         * artifact is honestly reported as not-fingerprinted, never failed. */
        auto declared_probe_artifacts = [](std::string_view probe) {
            std::vector<std::string> out;
            auto push = [&out](std::string path) {
                if (path.empty() || path == "/dev/null" || path.front() == '&') return;
                if (std::find(out.begin(), out.end(), path) == out.end()) {
                    out.push_back(std::move(path));
                }
            };
            constexpr std::string_view marker = "artifact=";
            for (std::size_t pos = probe.find(marker); pos != std::string_view::npos;
                 pos = probe.find(marker, pos + marker.size())) {
                std::size_t end = pos + marker.size();
                const std::size_t begin = end;
                while (end < probe.size() && !std::isspace(static_cast<unsigned char>(probe[end])) &&
                       probe[end] != ';' && probe[end] != '&' && probe[end] != '|' &&
                       probe[end] != ')' && probe[end] != '>') {
                    ++end;
                }
                push(std::string(probe.substr(begin, end - begin)));
            }
            for (std::size_t i = 0; i < probe.size(); ++i) {
                if (probe[i] != '>') continue;
                const char prev = i == 0 ? ' ' : probe[i - 1];
                if (prev == '&' || prev == '2' || (prev >= '0' && prev <= '9' && prev != '1')) continue;
                std::size_t j = i + 1;
                if (j < probe.size() && probe[j] == '>') ++j;
                while (j < probe.size() && std::isspace(static_cast<unsigned char>(probe[j]))) ++j;
                if (j < probe.size() && probe[j] == '&') continue; // fd duplication, not a file
                const std::size_t begin = j;
                while (j < probe.size() && !std::isspace(static_cast<unsigned char>(probe[j])) &&
                       probe[j] != ';' && probe[j] != '&' && probe[j] != '|' && probe[j] != ')') {
                    ++j;
                }
                push(std::string(probe.substr(begin, j - begin)));
            }
            return out;
        };
        auto artifact_sha256 = [](const std::string& path) -> std::string {
            std::string bytes;
            if (!read_file_text(path, bytes)) return "ABSENT";
            return cyber::core::sha256_hex(bytes);
        };
        struct ProbeFreshness {
            bool fingerprinted = false;
            bool stale = false;
            bool fresh = false;
            std::vector<std::string> artifacts;
            std::vector<std::string> pre_sha256;
            std::vector<std::string> post_sha256;
        };
        /* The executable gate: a probe is only ever spawned when every
         * executable/script it names is a regular, non-empty file (and is
         * executable when it is run directly).  This is the same rule the
         * contract registry applies to its artifacts, applied here before
         * `/bin/sh -c` could turn a zero-byte or truncated file into a
         * successful empty shell script (exit 0 => PASS).  Empty string means
         * "valid"; otherwise the returned string is the typed refusal. */
        auto probe_executable_gate = [&](const std::string& probe) -> std::string {
            const fs::path base = fs::current_path();
            struct Candidate {
                fs::path path;
                bool needs_exec = true;
            };
            std::vector<Candidate> candidates;
            auto add = [&candidates](fs::path path, bool needs_exec) {
                path = path.lexically_normal();
                for (auto& c : candidates) {
                    if (c.path == path) {
                        c.needs_exec = c.needs_exec || needs_exec;
                        return;
                    }
                }
                candidates.push_back({std::move(path), needs_exec});
            };

            /* Split into shell words, then only ever validate the command word
             * of each `&&`/`||`/`;`/`|` segment (plus any `build/` or
             * `scripts/` path).  Arguments, redirect targets and `artifact=`
             * declarations are data, not runners. */
            std::vector<std::string> tokens;
            {
                std::string cur;
                auto flush = [&]() {
                    if (!cur.empty()) {
                        tokens.push_back(cur);
                        cur.clear();
                    }
                };
                for (const char ch : probe) {
                    if (std::isspace(static_cast<unsigned char>(ch))) {
                        flush();
                    } else if (ch == ';' || ch == '&' || ch == '|' || ch == '(' || ch == ')') {
                        flush();
                        tokens.emplace_back(";"); // segment boundary sentinel
                    } else {
                        cur.push_back(ch);
                    }
                }
                flush();
            }
            bool expect_command = true;
            bool interpreter_reads = false; // `bash script.sh` needs no +x
            for (std::string tok : tokens) {
                while (!tok.empty() && (tok.front() == '\'' || tok.front() == '"')) {
                    tok.erase(tok.begin());
                }
                while (!tok.empty() && (tok.back() == '\'' || tok.back() == '"')) {
                    tok.pop_back();
                }
                if (tok.empty()) continue;
                if (tok == ";") {
                    expect_command = true;
                    interpreter_reads = false;
                    continue;
                }
                if (tok.find('=') != std::string::npos) continue; // env/artifact=...
                const bool command_word = expect_command && tok.front() != '-';
                const std::size_t build_pos = tok.find("build/");
                if (build_pos != std::string::npos) {
                    std::string name = tok.substr(build_pos + 6);
                    std::size_t end = 0;
                    while (end < name.size()) {
                        const char ch = name[end];
                        const bool name_char =
                            std::isalnum(static_cast<unsigned char>(ch)) || ch == '_' ||
                            ch == '-' || ch == '.';
                        if (!name_char) break;
                        ++end;
                    }
                    name.resize(end);
                    if (!name.empty()) add(build_root / name, !interpreter_reads);
                    expect_command = false;
                    continue;
                }
                if (tok.find("scripts/") != std::string::npos) {
                    const fs::path p = tok;
                    add(p.is_absolute() ? p : base / p, /*needs_exec=*/false);
                    expect_command = false;
                    continue;
                }
                if (!command_word) continue;
                if (tok == "bash" || tok == "sh" || tok == "/bin/bash" || tok == "/bin/sh" ||
                    tok == "env" || tok == "timeout" || tok == "sudo" || tok == "nohup" ||
                    tok == "exec" || tok == "cd") {
                    if (tok == "bash" || tok == "sh" || tok == "/bin/bash" ||
                        tok == "/bin/sh") {
                        interpreter_reads = true;
                    }
                    continue;
                }
                if (tok.find('/') != std::string::npos) {
                    const fs::path p = tok;
                    add(p.is_absolute() ? p : base / p, !interpreter_reads);
                }
                expect_command = false;
            }

            for (const auto& c : candidates) {
                std::error_code ec;
                if (!fs::exists(c.path, ec) || ec) {
                    return "NODATA:probe-artifact-missing:" + c.path.string();
                }
                if (!fs::is_regular_file(c.path, ec) || ec) {
                    return "NODATA:probe-artifact-invalid:" + c.path.string() +
                           ":not-regular-file";
                }
                const std::uintmax_t size = fs::file_size(c.path, ec);
                if (ec) {
                    return "NODATA:probe-artifact-invalid:" + c.path.string() + ":unstatable";
                }
                if (size == 0) {
                    return "NODATA:probe-artifact-invalid:" + c.path.string() +
                           ":zero-byte:size=0";
                }
                if (c.needs_exec && ::access(c.path.c_str(), X_OK) != 0) {
                    return "NODATA:probe-artifact-invalid:" + c.path.string() +
                           ":not-executable:size=" + std::to_string(size);
                }
                if (!c.needs_exec && ::access(c.path.c_str(), R_OK) != 0) {
                    return "NODATA:probe-artifact-invalid:" + c.path.string() +
                           ":not-readable:size=" + std::to_string(size);
                }
            }
            return {};
        };
        auto run_probe_with_fingerprint =
            [&](const std::string& probe, cyber::upgrade::BoundedExecResult& rr,
                ProbeFreshness& freshness) {
                if (require_fresh_sha) {
                    freshness.artifacts = declared_probe_artifacts(probe);
                    for (const auto& path : freshness.artifacts) {
                        freshness.pre_sha256.push_back(artifact_sha256(path));
                    }
                }
                const std::vector<std::string> probe_argv = {"/bin/sh", "-c", probe};
                rr = cyber::upgrade::run_with_pgroup_timeout(probe_argv, fs::current_path(), timeout_ms);
                if (!require_fresh_sha || freshness.artifacts.empty()) return;
                freshness.fingerprinted = true;
                for (std::size_t k = 0; k < freshness.artifacts.size(); ++k) {
                    const std::string post = artifact_sha256(freshness.artifacts[k]);
                    freshness.post_sha256.push_back(post);
                    if (freshness.pre_sha256[k] == post) freshness.stale = true;
                    else freshness.fresh = true;
                }
            };
        auto print_freshness_detail = [](const std::string& id, const ProbeFreshness& freshness) {
            for (std::size_t k = 0; k < freshness.artifacts.size(); ++k) {
                std::cout << ((freshness.pre_sha256[k] == freshness.post_sha256[k])
                                  ? "STALE-ARTIFACT " : "FRESH-ARTIFACT ")
                          << id << " " << freshness.artifacts[k]
                          << " pre=" << freshness.pre_sha256[k]
                          << " post=" << freshness.post_sha256[k] << "\n";
            }
        };

        /* --probe runs one ad-hoc probe for freshness diagnostics only; it
         * makes no claim about the canonical registry, so it is handled before
         * the registry is verified. */
        if (!adhoc_probe.empty()) {
            cyber::upgrade::BoundedExecResult rr;
            ProbeFreshness freshness;
            /* Gate before spawn: a zero-byte/non-executable named runner is a
             * typed refusal, never an empty shell script that exits 0. */
            const std::string gate = probe_executable_gate(adhoc_probe);
            if (gate.empty()) run_probe_with_fingerprint(adhoc_probe, rr, freshness);
            std::string verdict;
            if (!gate.empty()) verdict = gate;
            else if (rr.timed_out_sigkilled) verdict = "RED:contracts:probe-timeout";
            else if (rr.exit_code != 0) verdict = "RED:contracts:probe-failed";
            else if (require_fresh_sha && freshness.stale) verdict = "RED:contracts:stale-artifact";
            else if (require_fresh_sha && !freshness.fingerprinted)
                verdict = "NODATA:not-fingerprinted";
            else verdict = "PASS";
            print_freshness_detail("adhoc", freshness);
            if (json) {
                std::cout << "{\"schema\":\"cyber_contracts_probe_report.v1\",\"probe\":"
                          << json_quote(adhoc_probe)
                          << ",\"require_fresh_sha\":" << (require_fresh_sha ? "true" : "false")
                          << ",\"fingerprinted\":" << (freshness.fingerprinted ? "true" : "false")
                          << ",\"artifacts\":[";
                for (std::size_t k = 0; k < freshness.artifacts.size(); ++k) {
                    if (k != 0) std::cout << ',';
                    std::cout << "{\"path\":" << json_quote(freshness.artifacts[k])
                              << ",\"pre_sha256\":" << json_quote(freshness.pre_sha256[k])
                              << ",\"post_sha256\":" << json_quote(freshness.post_sha256[k])
                              << ",\"verdict\":"
                              << json_quote(freshness.pre_sha256[k] == freshness.post_sha256[k]
                                                ? "STALE" : "FRESH") << "}";
                }
                std::cout << "],\"verdict\":" << json_quote(verdict)
                          << ",\"ok\":"
                          << (verdict.rfind("RED:", 0) == 0 || verdict.rfind("NODATA:", 0) == 0
                                  ? "false" : "true") << "}\n";
            } else {
                std::cout << "probe-mode " << adhoc_probe << "\n";
                std::cout << "outcome " << verdict << "\n";
            }
            if (verdict.rfind("RED:", 0) == 0) return 2;
            if (verdict.rfind("NODATA:", 0) == 0) return 3;
            return 0;
        }

        /* The compiled authority verifies itself first: exactly 90 entries,
         * CW_30_01..40 plus CW_31_01..50, unique red tokens, every field
         * non-empty. */
        const auto structural = cyber::metrology::verify_contract_registry();
        std::vector<std::string> failures = structural.failures;
        if (!structural.ok() && failures.empty()) {
            failures.push_back("RED:contracts:registry-incomplete");
        }

        /* --registry compares an external registry snapshot (array of objects
         * with id/owner_plane/owner_file/red_token/fixture_path/
         * canonical_probe) against the compiled authority. A missing id or a
         * single differing field is a blocking mismatch, never a pass. */
        if (!registry_path.empty()) {
            std::string text;
            if (!read_file_text(registry_path, text)) {
                std::cerr << "contracts: cannot read registry " << registry_path << "\n";
                return 1;
            }
            const auto parsed = cyber::json::parse(text);
            if (!parsed.ok) {
                std::cerr << "contracts: registry-parse:"
                          << cyber::json::parse_error_name(parsed.error)
                          << "@" << parsed.offset << "\n";
                return 1;
            }
            const cyber::json::Value* list = &parsed.value;
            if (parsed.value.kind == cyber::json::Value::Kind::Object) {
                list = parsed.value.find("contracts");
            }
            if (list == nullptr || list->kind != cyber::json::Value::Kind::Array) {
                std::cerr << "contracts: NODATA:registry-not-an-array\n";
                return 3;
            }
            std::map<std::string, const cyber::metrology::CutwireContract*> by_id;
            for (const auto& c : cyber::metrology::kPlan30Cutwires) by_id.emplace(c.id, &c);
            std::set<std::string> seen;
            for (const auto& item : list->items) {
                std::string id, owner_plane, owner_file, red_token, fixture, probe;
                const bool shape =
                    cyber::json::read_string(item, "id", &id) &&
                    cyber::json::read_string(item, "owner_plane", &owner_plane) &&
                    cyber::json::read_string(item, "owner_file", &owner_file) &&
                    cyber::json::read_string(item, "red_token", &red_token) &&
                    cyber::json::read_string(item, "fixture_path", &fixture) &&
                    cyber::json::read_string(item, "canonical_probe", &probe);
                if (!shape) {
                    failures.push_back("RED:contracts:registry-entry-malformed");
                    continue;
                }
                const auto it = by_id.find(id);
                if (it == by_id.end()) {
                    failures.push_back("RED:contracts:unknown-cutwire:" + id);
                    continue;
                }
                if (!seen.insert(id).second) {
                    failures.push_back("RED:contracts:duplicate-cutwire:" + id);
                    continue;
                }
                const auto& c = *it->second;
                auto mismatch = [&](const char* field) {
                    failures.push_back("RED:contracts:mismatch:" + id + ":" + field);
                };
                if (owner_plane != c.owner_plane) mismatch("owner_plane");
                if (owner_file != c.owner_file) mismatch("owner_file");
                if (red_token != c.red_token) mismatch("red_token");
                if (fixture != c.fixture_path) mismatch("fixture_path");
                if (probe != c.canonical_probe) mismatch("canonical_probe");
            }
            for (const auto& c : cyber::metrology::kPlan30Cutwires) {
                if (!seen.count(c.id)) {
                    failures.push_back("RED:contracts:missing-cutwire:" + c.id);
                }
            }
        }

        /* --exec runs each canonical probe under a process-group timeout and
         * classifies the real exit code/output. Missing probe binaries are a
         * probe failure (red), never a pass. */
        std::vector<std::string> outcomes;
        std::size_t fingerprinted_probes = 0;
        std::size_t not_fingerprinted_probes = 0;
        std::size_t stale_artifacts = 0;
        std::size_t fresh_artifacts = 0;
        std::size_t fingerprint_total_probes = 0;
        if (exec) {
            for (const auto& c : cyber::metrology::kPlan30Cutwires) {
                if (c.canonical_probe.empty()) {
                    outcomes.push_back(c.id + ":NODATA:contract-incomplete");
                    continue;
                }
                /* Same executable gate as --probe: an invalid named runner is
                 * refused typed and never spawned (the /bin/sh fallback would
                 * otherwise execute a zero-byte file as a passing script). */
                const std::string gate = probe_executable_gate(c.canonical_probe);
                if (!gate.empty()) {
                    outcomes.push_back(c.id + ":" + gate);
                    failures.push_back(gate + ":" + c.id);
                    continue;
                }
                cyber::upgrade::BoundedExecResult rr;
                ProbeFreshness freshness;
                ++fingerprint_total_probes;
                run_probe_with_fingerprint(c.canonical_probe, rr, freshness);
                cyber::metrology::ContractProbeObservation obs;
                obs.exit_code = rr.exit_code;
                obs.output = rr.stdout_tail + rr.stderr_tail;
                obs.artifact_fresh = !rr.timed_out_sigkilled && !freshness.stale;
                const std::string verdict =
                    cyber::metrology::classify_contract_outcome(c, obs);
                outcomes.push_back(c.id + ":" + verdict);
                if (verdict != "PASS") failures.push_back(verdict + ":" + c.id);
                if (require_fresh_sha) {
                    if (freshness.fingerprinted) ++fingerprinted_probes;
                    else ++not_fingerprinted_probes;
                    if (freshness.stale) ++stale_artifacts;
                    if (freshness.fresh) ++fresh_artifacts;
                    print_freshness_detail(c.id, freshness);
                }
            }
        }

        /* --require-fresh-sha without --exec: no probe runs, so freshness is
         * decided statically from each registered probe's source artifact set
         * (the build's own `.d` dependency graph + owner file), fingerprinted
         * as a SHA-256 Merkle composite and checked against the compiled pins.
         * A probe with no source artifact is typed NODATA:no-probe-artifact
         * and excluded from the fresh count - never silently counted fresh. */
        if (require_fresh_sha && !exec) {
            const auto audit =
                cyber::metrology::audit_probe_freshness(fs::current_path(), build_root);
            std::cout << "PROBE-BUILD-DIR " << build_root.generic_string() << "\n";
            fingerprint_total_probes = audit.probes_total;
            for (const auto& entry : audit.entries) {
                if (entry.fresh()) {
                    ++fingerprinted_probes;
                    ++fresh_artifacts;
                } else if (entry.stale()) {
                    ++fingerprinted_probes;
                    ++stale_artifacts;
                    failures.push_back("RED:contracts:stale-artifact:" + entry.id +
                                       ":pinned=" +
                                       (entry.pinned_sha256.empty() ? "NONE"
                                                                   : entry.pinned_sha256) +
                                       ":measured=" + entry.source_sha256);
                } else if (entry.fingerprinted()) {
                    ++fingerprinted_probes;
                    failures.push_back(entry.state + ":" + entry.id);
                } else {
                    ++not_fingerprinted_probes;
                }
                if (!entry.fresh()) {
                    std::cout << "PROBE-FRESHNESS " << entry.id << " " << entry.state
                              << " pinned="
                              << (entry.pinned_sha256.empty() ? "NONE" : entry.pinned_sha256)
                              << " measured="
                              << (entry.source_sha256.empty() ? "NODATA" : entry.source_sha256)
                              << " artifacts=" << entry.artifacts.size() << "\n";
                }
            }
        }

        for (const auto& f : failures) {
            if (f.rfind("NODATA:", 0) == 0) std::cout << "NODATA " << f << "\n";
            else std::cout << "RED " << f << "\n";
        }
        if (json) {
            std::cout << "{\"schema\":\"cyber_contracts_report.v1\",\"total\":"
                      << cyber::metrology::kTotalCutwireCount
                      << ",\"passed\":" << structural.passed
                      << ",\"structural_ok\":" << (structural.ok() ? "true" : "false")
                      << ",\"failures\":[";
            for (std::size_t i = 0; i < failures.size(); ++i) {
                if (i != 0) std::cout << ',';
                std::cout << json_quote(failures[i]);
            }
            std::cout << "],\"outcomes\":[";
            for (std::size_t i = 0; i < outcomes.size(); ++i) {
                if (i != 0) std::cout << ',';
                std::cout << json_quote(outcomes[i]);
            }
            std::cout << "],";
            if (require_fresh_sha) {
                std::cout << "\"freshness\":{\"required\":true"
                          << ",\"probes_total\":" << fingerprint_total_probes
                          << ",\"fingerprinted_probes\":" << fingerprinted_probes
                          << ",\"not_fingerprinted_probes\":" << not_fingerprinted_probes
                          << ",\"stale_artifacts\":" << stale_artifacts
                          << ",\"fresh_artifacts\":" << fresh_artifacts
                          << ",\"freshness_ok\":"
                          << (stale_artifacts == 0 ? "true" : "false") << "},";
            }
            std::cout << "\"ok\":" << (failures.empty() ? "true" : "false") << "}\n";
        } else {
            if (failures.empty()) {
                std::cout << "contracts verify ok=true total="
                          << cyber::metrology::kTotalCutwireCount
                          << " passed=" << structural.passed << "\n";
            }
            if (require_fresh_sha && exec) {
                std::cout << "freshness fingerprinted=" << fingerprinted_probes
                          << " not_fingerprinted=" << not_fingerprinted_probes
                          << " stale_artifacts=" << stale_artifacts
                          << " fresh_artifacts=" << fresh_artifacts << "\n";
            }
        }
        if (failures.empty()) return 0;
        bool any_red = false;
        for (const auto& f : failures) {
            if (f.rfind("NODATA:", 0) != 0) any_red = true;
        }
        return any_red ? 2 : 3;
    }

    if (cmd == "synth-doc") {
        std::string manifest_path;
        std::string out_override;
        std::string vault_override;
        bool json = false;
        for (int i = 2; i < argc; ++i) {
            const std::string a = argv[i];
            if (a == "--manifest" && i + 1 < argc) manifest_path = argv[++i];
            else if (a == "--out" && i + 1 < argc) out_override = argv[++i];
            else if (a == "--vault" && i + 1 < argc) vault_override = argv[++i];
            else if (a == "--json") json = true;
            else if (a == "--help" || a == "-h") {
                std::cout << "Usage: cyber synth-doc --manifest <toml> --out <dir> "
                             "[--vault <primary_vault.db>] [--json]\n";
                return 0;
            } else {
                std::cerr << "synth-doc: unknown argument " << a << "\n"
                          << "Usage: cyber synth-doc --manifest <toml> --out <dir> "
                             "[--vault <primary_vault.db>] [--json]\n";
                return 1;
            }
        }

        /* One code path owns both views: text and --json print the same
         * typed code, the same rc and the same receipt fields. */
        const auto report_failure = [&json](const std::string& code,
                                            const std::vector<std::pair<std::string, std::string>>&
                                                findings,
                                            int rc) {
            if (json) {
                std::cout << "{\"command\":\"synth-doc\",\"ok\":false,\"code\":"
                          << json_quote(code) << ",\"findings\":[";
                for (std::size_t i = 0; i < findings.size(); ++i) {
                    if (i != 0) std::cout << ",";
                    std::cout << "{\"claim\":" << json_quote(findings[i].first)
                              << ",\"code\":" << json_quote(findings[i].second) << "}";
                }
                std::cout << "],\"rc\":" << rc << "}\n";
            } else {
                std::cerr << "synth-doc: " << code << "\n";
                for (const auto& f : findings) {
                    std::cerr << "  RED " << f.second << " claim=" << f.first << "\n";
                }
            }
            return rc;
        };

        if (manifest_path.empty()) return report_failure("NODATA:manifest-absent", {}, 3);
        std::error_code ec;
        if (!fs::is_regular_file(manifest_path, ec)) {
            return report_failure("NODATA:manifest-absent:" + manifest_path, {}, 3);
        }

        cyber::doc::DocManifest manifest;
        std::string err;
        if (!cyber::doc::load_doc_manifest(manifest_path, &manifest, &err)) {
            return report_failure(err.empty() ? "NODATA:manifest-invalid" : err, {}, 3);
        }
        if (!cyber::doc::validate_doc_manifest(manifest, &err)) {
            const std::string code = err.empty() ? "NODATA:manifest-invalid" : err;
            return report_failure(code, {},
                                  code.rfind("RED:", 0) == 0 || code.rfind("CW_DOC_", 0) == 0
                                      ? 1
                                      : 3);
        }
        if (!vault_override.empty()) manifest.vault_path = vault_override;
        if (!out_override.empty()) {
            /* --out is always an output directory: the manifest's file name
             * lands inside it.  A path that exists as a regular file is a
             * typed refusal, never an implicit .docx rename. */
            if (fs::exists(out_override, ec) && !fs::is_directory(out_override, ec)) {
                return report_failure("NODATA:output-not-a-directory:" + out_override, {}, 3);
            }
            fs::create_directories(out_override, ec);
            if (ec) {
                return report_failure("NODATA:output-dir-unwritable:" + out_override, {}, 3);
            }
            manifest.output_path =
                (fs::path(out_override) / fs::path(manifest.output_path).filename()).string();
        }

        cyber::doc::SynthesisResult result;
        if (!cyber::doc::synthesize_document(manifest, &result, &err)) {
            /* A judge refusal is RED (rc 1); infrastructure / absence is rc 3.
             * The judge never emits a .docx, so no partial success artifact. */
            std::vector<std::pair<std::string, std::string>> findings;
            for (const auto& f : result.judge.findings) {
                findings.emplace_back(f.claim_id, f.code);
            }
            if (result.judge.code.rfind("RED:", 0) == 0) {
                return report_failure(result.judge.code, findings, 1);
            }
            const std::string code = err.empty() ? "NODATA:synthesis-failed" : err;
            /* A claim-contract violation (CW_DOC_...) is a content refusal,
             * rc 1; only typed absence stays rc 3. */
            return report_failure(code, findings,
                                  code.rfind("RED:", 0) == 0 || code.rfind("CW_DOC_", 0) == 0
                                      ? 1
                                      : 3);
        }

        /* Re-hash what landed on disk before calling it success. */
        std::string docx_bytes;
        if (!read_file_text(result.receipt.docx_path, docx_bytes) ||
            cyber::core::sha256_hex(docx_bytes) != result.receipt.docx_sha256) {
            return report_failure("RED:docx-sha-mismatch", {}, 1);
        }

        const std::size_t citations = result.receipt.cited_sources.size();
        if (json) {
            std::cout << "{\"command\":\"synth-doc\",\"ok\":true"
                      << ",\"docx\":{\"path\":" << json_quote(result.receipt.docx_path)
                      << ",\"sha256\":" << json_quote(result.receipt.docx_sha256) << "}"
                      << ",\"citations\":" << citations
                      << ",\"vault\":" << json_quote(manifest.vault_path)
                      << ",\"prose\":\"manifest-authored\""
                      << ",\"receipt\":{\"path\":" << json_quote(result.receipt.receipt_path)
                      << ",\"sha256\":" << json_quote(result.receipt.receipt_sha256) << "}"
                      << ",\"judge\":{\"code\":" << json_quote(result.judge.code)
                      << ",\"claims\":" << result.judge.claims_checked
                      << ",\"quotes\":" << result.judge.quotes_checked
                      << ",\"anchors\":" << result.judge.anchors_checked
                      << ",\"sha256\":" << json_quote(result.judge.sha256) << "}}\n";
        } else {
            std::cout << "synth-doc: ok docx=" << result.receipt.docx_path
                      << " sha256=" << result.receipt.docx_sha256
                      << " citations=" << citations
                      << " prose=manifest-authored"
                      << " judge=" << result.judge.code
                      << " receipt=" << result.receipt.receipt_path << "\n";
        }
        return 0;
    }

    if (cmd == "rdf") {
        const std::string sub = (argc >= 3) ? argv[2] : std::string();
        if (sub != "export" && sub != "query") {
            std::cerr << "Usage: cyber rdf export|query --repo <dir> "
                         "[--out <path>] [--format nt|jsonld] "
                         "[--query <sparql>|--query-file <path>] [--json]\n";
            return 1;
        }
        std::string repo = ".";
        std::string out_path;
        std::string query;
        std::string query_file;
        std::string format = "nt";
        bool format_given = false;
        bool json = false;
        for (int i = 3; i < argc; ++i) {
            const std::string a = argv[i];
            if (a == "--repo" && i + 1 < argc) repo = argv[++i];
            else if (a == "--out" && i + 1 < argc) out_path = argv[++i];
            else if (a == "--query" && i + 1 < argc) query = argv[++i];
            else if (a == "--query-file" && i + 1 < argc) query_file = argv[++i];
            else if (a == "--format") {
                if (i + 1 >= argc) {
                    std::cerr << "rdf: --format requires a value (allowed: nt, jsonld)\n";
                    return 1;
                }
                format = argv[++i];
                format_given = true;
            }
            else if (a == "--json") json = true;
            else {
                std::cerr << "rdf: unknown argument " << a << "\n";
                return 1;
            }
        }
        if (format != "nt" && format != "jsonld") {
            std::cerr << "rdf: unknown --format '" << format
                      << "' (allowed: nt, jsonld)\n";
            return 1;
        }
        if (format_given && sub != "export") {
            std::cerr << "rdf: --format applies to export only (allowed: nt, jsonld)\n";
            return 1;
        }
        if (!query_file.empty() && !read_file_text(query_file, query)) {
            std::cerr << "rdf: cannot read query file " << query_file << "\n";
            return 1;
        }
        if (sub == "query" && query.empty()) {
            std::cerr << "Usage: cyber rdf query --repo <dir> "
                         "--query <sparql>|--query-file <path> [--json]\n";
            return 1;
        }
        if (json && sub == "export" && out_path.empty()) {
            std::cerr << "rdf: --json for export requires --out "
                         "(stdout stays the export document)\n";
            return 1;
        }
        std::error_code ec;
        if (!fs::is_directory(repo, ec)) {
            std::cerr << "rdf: NODATA:repo-not-a-directory:" << repo << "\n";
            return 3;
        }

        /* Build the live KG from the repo (the same ingest path `cyber watch`
         * uses) and read it under the daemon's read lock. */
        cyber::kg::SemanticLatticeDaemon daemon(repo, "cli_rdf");
        if (!daemon.start()) {
            std::cerr << "rdf: NODATA:live-kg-start-failed\n";
            return 3;
        }
        daemon.sync_delta();
        const cyber::rdf::IriMap iri;
        int rc = 0;
        daemon.with_read_lock([&](const cyber::kg::HyperKG& kg, const auto&, const auto&) {
            if (sub == "export") {
                const auto quads = cyber::rdf::export_quads(kg, iri);
                /* One serialization authority per format: the shipped library
                 * functions, never a second implementation in the CLI. */
                const std::string doc = (format == "jsonld")
                                            ? cyber::rdf::canonical_json_ld(quads)
                                            : cyber::rdf::to_ntriples(quads);
                if (out_path.empty()) {
                    std::cout << doc;
                } else if (!write_file_text(out_path, doc)) {
                    std::cerr << "rdf: cannot write " << out_path << "\n";
                    rc = 2;
                } else if (json) {
                    std::cout << "{\"quads\":" << quads.size()
                              << ",\"bytes\":" << doc.size()
                              << ",\"out\":" << json_quote(out_path) << "}\n";
                } else {
                    std::cout << "rdf_export quads=" << quads.size()
                              << " bytes=" << doc.size() << " out=" << out_path << "\n";
                }
                return;
            }
            const auto result = cyber::rdf::sparql_query_kg(kg, iri, query);
            if (!result.ok) {
                std::cerr << "rdf: " << result.error << "\n";
                rc = 3;
                return;
            }
            if (json) {
                std::cout << "{\"variables\":[";
                for (std::size_t i = 0; i < result.variables.size(); ++i) {
                    if (i != 0) std::cout << ',';
                    std::cout << json_quote(result.variables[i]);
                }
                std::cout << "],\"bindings\":[";
                for (std::size_t r = 0; r < result.rows.size(); ++r) {
                    if (r != 0) std::cout << ',';
                    std::cout << '{';
                    bool first = true;
                    for (const auto& v : result.variables) {
                        const std::string* term = result.rows[r].find(v);
                        if (term == nullptr) continue;
                        if (!first) std::cout << ',';
                        first = false;
                        std::cout << json_quote(v) << ':' << json_quote(*term);
                    }
                    std::cout << '}';
                }
                std::cout << "],\"ok\":true,\"rows\":" << result.rows.size() << "}\n";
            } else {
                std::cout << "vars";
                for (const auto& v : result.variables) std::cout << " ?" << v;
                std::cout << "\n";
                for (const auto& row : result.rows) {
                    for (const auto& v : result.variables) {
                        const std::string* term = row.find(v);
                        std::cout << " ?" << v << "=" << (term ? *term : "-");
                    }
                    std::cout << "\n";
                }
                std::cout << "rows=" << result.rows.size() << "\n";
            }
        });
        daemon.stop();
        return rc;
    }

    if (cmd == "sheaf") {
        const std::string sub = (argc >= 3) ? argv[2] : std::string();
        if (sub != "check") {
            std::cerr << "Usage: cyber sheaf check --repo <dir> [--json]\n";
            return 1;
        }
        std::string repo_dir = ".";
        bool        json     = false;
        for (int i = 3; i < argc; ++i) {
            const std::string a = argv[i];
            if (a == "--repo" && i + 1 < argc) {
                repo_dir = argv[++i];
            } else if (a == "--json") {
                json = true;
            } else {
                std::cerr << "sheaf check: unknown argument " << a << "\n";
                return 1;
            }
        }
        std::error_code ec;
        const fs::path root = fs::path(repo_dir).lexically_normal();
        if (!fs::is_directory(root, ec)) {
            if (json) {
                std::cout << "{\"ok\":false,\"exact\":false,\"nodata_reason\":"
                          << json_quote("NODATA:repo-missing:" + repo_dir) << "}\n";
            } else {
                std::cerr << "NODATA:repo-missing:" << repo_dir << "\n";
            }
            return 1;
        }

        auto is_cpp_file = [](const fs::path& p) {
            const std::string ext = p.extension().string();
            return ext == ".h" || ext == ".hpp" || ext == ".hh" || ext == ".hxx" ||
                   ext == ".c" || ext == ".cc" || ext == ".cpp" || ext == ".cxx";
        };
        std::vector<fs::path> scan_roots;
        if (fs::is_directory(root / "include", ec)) scan_roots.push_back(root / "include");
        if (fs::is_directory(root / "src", ec)) scan_roots.push_back(root / "src");
        if (scan_roots.empty()) scan_roots.push_back(root);

        std::vector<std::string> rel_paths;
        constexpr std::size_t kMaxFiles = 2000;
        for (const fs::path& sr : scan_roots) {
            std::error_code it_ec;
            for (fs::recursive_directory_iterator it(sr, fs::directory_options::skip_permission_denied, it_ec), end;
                 !it_ec && it != end; it.increment(it_ec)) {
                if (rel_paths.size() >= kMaxFiles) break;
                if (!it->is_regular_file(it_ec) || !is_cpp_file(it->path())) continue;
                const fs::path rel = fs::relative(it->path(), root, it_ec);
                if (!it_ec && !rel.empty()) rel_paths.push_back(rel.generic_string());
            }
        }
        std::sort(rel_paths.begin(), rel_paths.end());
        rel_paths.erase(std::unique(rel_paths.begin(), rel_paths.end()), rel_paths.end());

        std::set<std::string> path_set(rel_paths.begin(), rel_paths.end());
        std::vector<std::pair<std::string, std::string>> file_texts;
        file_texts.reserve(rel_paths.size());
        std::vector<cyber::kg::InterfaceSymbol> symbols;
        std::vector<std::pair<std::string, std::string>> includes;

        for (const std::string& rel : rel_paths) {
            std::string text;
            if (!read_file_text(root / rel, text)) continue;
            auto parsed = cyber::kg::parse_interface_symbols(text, rel);
            for (auto& sym : parsed) symbols.push_back(std::move(sym));

            std::istringstream iss(text);
            std::string line;
            while (std::getline(iss, line)) {
                const std::size_t inc = line.find("#include");
                if (inc == std::string::npos) continue;
                const std::size_t q1 = line.find('"', inc + 8);
                if (q1 == std::string::npos) continue;
                const std::size_t q2 = line.find('"', q1 + 1);
                if (q2 == std::string::npos || q2 <= q1 + 1) continue;
                const std::string target = line.substr(q1 + 1, q2 - q1 - 1);
                const fs::path rel_parent = fs::path(rel).parent_path();
                const std::string candidates[] = {
                    (rel_parent / target).lexically_normal().generic_string(),
                    (fs::path("include") / target).lexically_normal().generic_string(),
                    (fs::path("src") / target).lexically_normal().generic_string(),
                    fs::path(target).lexically_normal().generic_string(),
                };
                for (const std::string& cand : candidates) {
                    if (path_set.count(cand) != 0) {
                        includes.emplace_back(rel, cand);
                        break;
                    }
                }
            }
            file_texts.emplace_back(rel, std::move(text));
        }

        const cyber::kg::WorkspaceAliasIndex aliases =
            cyber::kg::collect_workspace_aliases(file_texts);
        const cyber::kg::InterfaceSheafBuild build =
            cyber::kg::build_interface_sheaf(symbols, includes, aliases);
        cyber::kg::WorkspaceSheaf sheaf(
            build.stalk_dim > 0 ? build.stalk_dim : cyber::kg::kWorkspaceStalkDim);
        (void)sheaf.apply(build.patch);
        const cyber::kg::WorkspaceSheafReport report = sheaf.report();

        const bool euler_verified =
            report.exact &&
            report.rank_d0 <= report.node_coords &&
            report.rank_d0 <= report.edge_coords &&
            report.rank_d1 <= report.face_count &&
            report.dim_h0 == (report.node_coords - report.rank_d0) &&
            report.dim_h1 == ((report.edge_coords - report.rank_d0) - report.rank_d1) &&
            (static_cast<int64_t>(report.dim_h0) - static_cast<int64_t>(report.dim_h1) ==
             static_cast<int64_t>(report.node_coords) - static_cast<int64_t>(report.edge_coords) +
                 static_cast<int64_t>(report.rank_d1));

        if (json) {
            std::cout << "{\"ok\":" << (report.exact ? "true" : "false")
                      << ",\"repo\":" << json_quote(root.string())
                      << ",\"files_scanned\":" << file_texts.size()
                      << ",\"symbols\":" << symbols.size()
                      << ",\"shared_symbols\":" << build.shared_symbols
                      << ",\"mismatched_symbols\":" << build.mismatched_symbols
                      << ",\"node_count\":" << report.node_count
                      << ",\"link_count\":" << report.link_count
                      << ",\"node_coords\":" << report.node_coords
                      << ",\"edge_coords\":" << report.edge_coords
                      << ",\"face_count\":" << report.face_count
                      << ",\"rank_d0\":" << report.rank_d0
                      << ",\"rank_d1\":" << report.rank_d1
                      << ",\"dim_h0\":" << report.dim_h0
                      << ",\"dim_h1\":" << report.dim_h1
                      << ",\"components\":" << report.components
                      << ",\"broken_cycles\":" << report.broken_cycles.size()
                      << ",\"exact\":" << (report.exact ? "true" : "false")
                      << ",\"euler_verified\":" << (euler_verified ? "true" : "false")
                      << ",\"nodata_reason\":" << json_quote(report.nodata_reason)
                      << ",\"receipt_sha256\":" << json_quote(report.receipt_sha256)
                      << "}\n";
        } else {
            std::cout << "sheaf check repo=" << root.string()
                      << " files=" << file_texts.size()
                      << " symbols=" << symbols.size()
                      << " dim_h0=" << report.dim_h0
                      << " dim_h1=" << report.dim_h1
                      << " euler_verified=" << (euler_verified ? "true" : "false")
                      << " exact=" << (report.exact ? "true" : "false")
                      << " broken_cycles=" << report.broken_cycles.size()
                      << " sha256=" << report.receipt_sha256;
            if (!report.nodata_reason.empty()) std::cout << " nodata=" << report.nodata_reason;
            std::cout << "\n";
        }
        return report.exact ? 0 : 1;
    }

    if (cmd == "governor") {
        const std::string sub = (argc >= 3) ? argv[2] : std::string();
        if (sub == "release-fallback") {
            std::string reason = "operator-release";
            std::string path = ".cyber/control/fallback_release.json";
            bool json = false;
            for (int i = 3; i < argc; ++i) {
                const std::string a = argv[i];
                if (a == "--reason" && i + 1 < argc) {
                    reason = argv[++i];
                } else if (a == "--path" && i + 1 < argc) {
                    path = argv[++i];
                } else if (a == "--json") {
                    json = true;
                } else {
                    std::cerr << "governor release-fallback: unknown argument " << a << "\n";
                    return 1;
                }
            }
            const std::string command = "release_fallback:" + reason;
            const std::string payload =
                cyber::auth::canonical_control_payload(command, "operator");
            const auto signed_env = cyber::auth::sign_envelope(payload, /*lamport_seq=*/0);
            if (!signed_env) {
                if (json) {
                    std::cout << "{\"ok\":false,\"status\":"
                              << json_quote(signed_env.error()) << "}\n";
                } else {
                    std::cerr << "governor release-fallback: " << signed_env.error() << "\n";
                }
                return 1;
            }
            std::error_code ec;
            const fs::path out_path(path);
            if (out_path.has_parent_path()) {
                fs::create_directories(out_path.parent_path(), ec);
            }
            if (ec) {
                std::cerr << "governor release-fallback: cannot create directory: "
                          << ec.message() << "\n";
                return 1;
            }
            std::ostringstream body;
            body << "{\"schema\":\"cyber.fallback_release.v1\""
                 << ",\"reason\":" << json_quote(reason)
                 << ",\"key_id\":" << json_quote(signed_env->key_id)
                 << ",\"hw_fingerprint\":" << json_quote(signed_env->hw_fingerprint)
                 << ",\"lamport_seq\":" << signed_env->lamport_seq
                 << ",\"canonical_payload\":" << json_quote(signed_env->canonical_payload)
                 << ",\"hmac_sha256_hex\":" << json_quote(signed_env->hmac_sha256_hex)
                 << "}\n";
            const fs::path tmp_path = out_path.string() + ".tmp";
            {
                std::ofstream out(tmp_path, std::ios::binary | std::ios::trunc);
                if (!out) {
                    std::cerr << "governor release-fallback: cannot write " << tmp_path << "\n";
                    return 1;
                }
                out << body.str();
                out.flush();
                if (!out) {
                    std::cerr << "governor release-fallback: write failed\n";
                    return 1;
                }
            }
            fs::permissions(tmp_path,
                            fs::perms::owner_read | fs::perms::owner_write,
                            fs::perm_options::replace, ec);
            fs::rename(tmp_path, out_path, ec);
            if (ec) {
                std::cerr << "governor release-fallback: rename failed: " << ec.message() << "\n";
                return 1;
            }
            if (json) {
                std::cout << "{\"ok\":true,\"status\":\"SIGNED\",\"path\":"
                          << json_quote(out_path.string())
                          << ",\"reason\":" << json_quote(reason)
                          << ",\"receipt\":" << json_quote(signed_env->hmac_sha256_hex)
                          << "}\n";
            } else {
                std::cout << "fallback_release status=SIGNED path=" << out_path.string()
                          << " reason=" << reason
                          << " receipt=" << signed_env->hmac_sha256_hex << "\n";
            }
            return 0;
        }
        if (sub != "status") {
            std::cerr << "Usage: cyber governor status [--db <path>] [--json]\n"
                      << "       cyber governor release-fallback [--reason <text>]"
                         " [--path <file>] [--json]\n";
            return 1;
        }
        std::string db_path;
        bool        json = false;
        for (int i = 3; i < argc; ++i) {
            const std::string a = argv[i];
            if (a == "--db" && i + 1 < argc) {
                db_path = argv[++i];
            } else if (a == "--json") {
                json = true;
            } else {
                std::cerr << "governor status: unknown argument " << a << "\n";
                return 1;
            }
        }
        std::error_code ec;
        const bool db_exists = !db_path.empty() && fs::exists(db_path, ec);
        const std::string db_status =
            db_path.empty()
                ? std::string("NODATA:db-not-specified")
                : (db_exists ? std::string("present")
                             : std::string("NODATA:db-absent"));
        const bool frozen = cyber::control::homeostasis_frozen_from_env();
        cyber::control::PiConfig pi_cfg{};
        cyber::control::FastPiController fast(pi_cfg);
        cyber::control::ConservativePresetBandit bandit(
            {{"baseline", pi_cfg.kp, pi_cfg.ki, true}});
        cyber::control::QualityDiversityArchive qd(8);
        cyber::control::HomeostaticGovernor gov(std::move(fast), std::move(bandit), std::move(qd));
        const cyber::control::MeasurementGateVerdict gate =
            cyber::control::evaluate_measurement_gate(gov.fast().measurement_receipts());
        const cyber::control::HomeostasisConfig h_cfg{};

        if (json) {
            std::string wal_summary_json;
            if (db_exists) {
                std::ostringstream cap;
                std::streambuf* prev = std::cout.rdbuf(cap.rdbuf());
                const bool wal_ok = cyber::cli::print_governor_wal_summary(db_path, true);
                std::cout.rdbuf(prev);
                wal_summary_json = cap.str();
                while (!wal_summary_json.empty() &&
                       (wal_summary_json.back() == '\n' || wal_summary_json.back() == '\r')) {
                    wal_summary_json.pop_back();
                }
                if (wal_summary_json.empty()) {
                    wal_summary_json = wal_ok ? "{\"ok\":true}" : "{\"ok\":false}";
                }
            }
            std::cout << "{\"ok\":true"
                      << ",\"frozen_env\":" << (frozen ? "true" : "false")
                      << ",\"db_path\":" << json_quote(db_path)
                      << ",\"db_status\":" << json_quote(db_status)
                      << ",\"pi_config\":{\"enabled\":" << (gov.fast().config().enabled ? "true" : "false")
                      << ",\"kp\":" << gov.fast().config().kp
                      << ",\"ki\":" << gov.fast().config().ki
                      << ",\"dt\":" << gov.fast().config().dt
                      << ",\"u_min\":" << gov.fast().config().u_min
                      << ",\"u_max\":" << gov.fast().config().u_max
                      << ",\"u_base\":" << gov.fast().config().u_base
                      << ",\"slew_max\":" << gov.fast().config().slew_max
                      << ",\"deadband\":" << gov.fast().config().deadband << "}"
                      << ",\"homeostasis_config\":{\"enabled\":" << (h_cfg.enabled ? "true" : "false")
                      << ",\"gain\":" << h_cfg.gain
                      << ",\"deadband\":" << h_cfg.deadband
                      << ",\"target_failure_rate\":" << h_cfg.target_failure_rate
                      << ",\"window\":" << h_cfg.window << "}"
                      << ",\"measurement_gate\":{\"tuning_enabled\":"
                      << (gate.tuning_enabled ? "true" : "false")
                      << ",\"missing_count\":" << gate.missing.size()
                      << ",\"missing\":[";
            for (std::size_t i = 0; i < gate.missing.size(); ++i) {
                if (i > 0) std::cout << ',';
                std::cout << json_quote(gate.missing[i]);
            }
            std::cout << "],\"reason\":" << json_quote(gate.reason) << "}"
                      << ",\"bandit\":{\"preset_count\":" << gov.bandit().preset_count()
                      << ",\"last_refusal\":" << json_quote(gov.bandit().last_refusal()) << "}"
                      << ",\"qd_archive\":{\"cells_per_axis\":" << gov.archive().cells_per_axis()
                      << ",\"occupied_cells\":" << gov.archive().occupied_cells() << "}";
            if (!wal_summary_json.empty()) {
                std::cout << ",\"wal_summary\":" << wal_summary_json;
            }
            std::cout << "}\n";
        } else {
            std::cout << "governor status"
                      << " frozen_env=" << (frozen ? "true" : "false")
                      << " pi_enabled=" << (gov.fast().config().enabled ? "true" : "false")
                      << " kp=" << gov.fast().config().kp
                      << " ki=" << gov.fast().config().ki
                      << " u_base=" << gov.fast().config().u_base
                      << " tuning_enabled=" << (gate.tuning_enabled ? "true" : "false")
                      << " gate_reason=" << (gate.reason.empty() ? "OK" : gate.reason)
                      << " db_status=" << db_status
                      << "\n";
            if (db_exists) {
                const bool wal_ok = cyber::cli::print_governor_wal_summary(db_path, false);
                if (!wal_ok) {
                    std::cout << "governor wal_summary=NODATA\n";
                }
            }
        }
        return 0;
    }

    if (cmd == "mathlab") {
        const std::string sub = (argc >= 3) ? argv[2] : std::string();
        if (sub != "canary") {
            std::cerr << "Usage: cyber mathlab canary [--json]\n";
            return 1;
        }
        bool json = false;
        for (int i = 3; i < argc; ++i) {
            const std::string a = argv[i];
            if (a == "--json") {
                json = true;
            } else {
                std::cerr << "mathlab canary: unknown argument " << a << "\n";
                return 1;
            }
        }
        const bool planner_ok = cyber::frontier::frontier_planner_canary();
        const bool avx2_avail = cyber::frontier::temper_avx2_available();

        cyber::frontier::TemperModel model;
        cyber::frontier::temper_model_init(model, 4);
        const uint64_t b01[1] = {0b0011ULL};
        const uint64_t b12[1] = {0b0110ULL};
        const uint64_t b23[1] = {0b1100ULL};
        const uint64_t h0[1]  = {0b0001ULL};
        const bool model_ok =
            cyber::frontier::temper_add_clause(model, b01, 1, 0) &&
            cyber::frontier::temper_add_clause(model, b12, 1, 0) &&
            cyber::frontier::temper_add_clause(model, b23, 1, 0) &&
            cyber::frontier::temper_add_clause(model, h0, 1, 0) &&
            cyber::frontier::temper_model_finalize(model);
        const uint64_t probe_spins[1] = {0b0101ULL};
        const int64_t  e_scalar = model_ok ? cyber::frontier::temper_energy_scalar(model, probe_spins) : -1;
        const int64_t  e_avx2   = model_ok ? cyber::frontier::temper_energy_avx2(model, probe_spins) : -2;
        const bool parity_ok = model_ok && (e_scalar == e_avx2);

        cyber::frontier::TemperParams params;
        params.num_replicas = 4;
        params.t_min = 0.25;
        params.t_max = 4.0;
        params.sweeps = 32;
        params.seed = 42;
        const cyber::frontier::TemperResult temper =
            model_ok ? cyber::frontier::temper_run(model, params) : cyber::frontier::TemperResult{};
        const bool temper_ok = temper.ok && temper.receipt_sha256.size() == 64;
        const bool overall_ok = planner_ok && parity_ok && temper_ok;

        if (json) {
            std::cout << "{\"ok\":" << (overall_ok ? "true" : "false")
                      << ",\"planner_canary\":" << (planner_ok ? "true" : "false")
                      << ",\"temper_avx2_available\":" << (avx2_avail ? "true" : "false")
                      << ",\"temper_ok\":" << (temper_ok ? "true" : "false")
                      << ",\"energy_parity_ok\":" << (parity_ok ? "true" : "false")
                      << ",\"temper_best_energy\":" << temper.best_energy
                      << ",\"temper_receipt_sha256\":" << json_quote(temper.receipt_sha256)
                      << ",\"temper_detail\":" << json_quote(temper.detail)
                      << "}\n";
        } else {
            std::cout << "mathlab canary"
                      << " ok=" << (overall_ok ? "true" : "false")
                      << " planner_canary=" << (planner_ok ? "true" : "false")
                      << " temper_avx2_available=" << (avx2_avail ? "true" : "false")
                      << " temper_ok=" << (temper_ok ? "true" : "false")
                      << " energy_parity_ok=" << (parity_ok ? "true" : "false")
                      << " best_energy=" << temper.best_energy
                      << " sha256=" << temper.receipt_sha256 << "\n";
        }
        return overall_ok ? 0 : 1;
    }

    print_usage();
    return 1;
}
