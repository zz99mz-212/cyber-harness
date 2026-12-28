#include "cyber/cockpit_bridge.hpp"

#include "cyber/core.hpp"
#include "cyber/harness_abi.h"
#include "cyber/mag_builder.hpp"
#include "cyber/provider_registry.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

namespace cyber::bridge {
namespace {

using cyber::sqlite::Api;

constexpr std::string_view kSchema = "cyber.cockpit.snapshot.v2";

/* ------------------------------------------------------------------ strings */

bool is_word(char c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}

char lower_byte(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

std::string lower(std::string_view s) {
    std::string out(s);
    for (char& c : out) c = lower_byte(c);
    return out;
}

bool starts_with_ci(std::string_view hay, std::size_t at, std::string_view needle) noexcept {
    if (at + needle.size() > hay.size()) return false;
    for (std::size_t i = 0; i < needle.size(); ++i) {
        if (lower_byte(hay[at + i]) != lower_byte(needle[i])) return false;
    }
    return true;
}

bool is_token_byte(char c) noexcept {
    return is_word(c) || c == '-' || c == '+' || c == '/' || c == '.' || c == '=' || c == ':' ||
           c == '~';
}

constexpr std::string_view kSensitiveKeys[] = {
    "api_key", "apikey", "subq_api_key", "access_key", "secret_key", "private_key",
    "client_secret", "password", "passwd", "authorization", "bearer", "credential",
    "token", "secret"};

bool sensitive_key(std::string_view word) noexcept {
    for (std::string_view k : kSensitiveKeys) {
        if (word.size() == k.size()) {
            bool same = true;
            for (std::size_t i = 0; i < k.size(); ++i) {
                if (lower_byte(word[i]) != lower_byte(k[i])) { same = false; break; }
            }
            if (same) return true;
        }
    }
    return false;
}

bool is_delimiter(char c) noexcept {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '"' || c == '\'' || c == ',' ||
           c == ';' || c == '&' || c == '}' || c == ']' || c == ')' || c == '|';
}

/* Key=value / Bearer <token> pass.  Zero regex: a keyword with a separator is
 * followed by its value, which is replaced wholesale. */
std::string redact_key_values(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    std::size_t i = 0;
    while (i < in.size()) {
        const bool boundary = i == 0 || !is_word(in[i - 1]);
        if (!boundary || !is_word(in[i])) {
            out.push_back(in[i++]);
            continue;
        }
        std::size_t end = i;
        while (end < in.size() && is_word(in[end])) ++end;
        const std::string_view word = in.substr(i, end - i);
        if (!sensitive_key(word)) {
            out.append(in.substr(i, end - i));
            i = end;
            continue;
        }
        std::size_t j = end;
        while (j < in.size() && (in[j] == ' ' || in[j] == '\t')) ++j;
        bool separator = false;
        if (j < in.size() && (in[j] == '=' || in[j] == ':')) {
            separator = true;
            ++j;
            while (j < in.size() && (in[j] == ' ' || in[j] == '\t')) ++j;
        } else if (lower_byte(word[0]) == 'b' && lower(word) == "bearer") {
            separator = true;
        }
        if (!separator) {
            out.append(in.substr(i, end - i));
            i = end;
            continue;
        }
        char quote = '\0';
        if (j < in.size() && (in[j] == '"' || in[j] == '\'' || in[j] == '`')) {
            quote = in[j];
            ++j;
        }
        std::size_t v = j;
        while (v < in.size()) {
            const char c = in[v];
            if (quote != '\0') {
                if (c == quote) break;
            } else if (is_delimiter(c)) {
                break;
            }
            ++v;
        }
        if (v - j >= 4) {
            out.append(in.substr(i, end - i));
            out += "[REDACTED:secret]";
            i = v;
            if (i < in.size() && quote != '\0' && in[i] == quote) ++i;
        } else {
            out.append(in.substr(i, end - i));
            i = end;
        }
    }
    return out;
}

struct PrefixPattern {
    std::string_view prefix;
};

constexpr PrefixPattern kTokenPrefixes[] = {
    {"sk-"},      {"sk_live_"}, {"sk_test_"}, {"AKIA"}, {"ghp_"},  {"gho_"},
    {"xoxb-"},    {"xoxp-"},    {"AIza"},     {"eyJ"},  {"glpat-"}, {"SG."},
};

/* Bare high-entropy tokens with a known provider prefix. */
std::string redact_token_prefixes(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    std::size_t i = 0;
    while (i < in.size()) {
        bool matched = false;
        for (const PrefixPattern& p : kTokenPrefixes) {
            if (starts_with_ci(in, i, p.prefix)) {
                std::size_t end = i + p.prefix.size();
                while (end < in.size() && is_token_byte(in[end])) ++end;
                if (end - i >= p.prefix.size() + 4) {
                    out += "[REDACTED:api_key]";
                    i = end;
                    matched = true;
                }
                break;
            }
        }
        if (!matched) out.push_back(in[i++]);
    }
    return out;
}

/* Private-key blocks are never partially emitted. */
bool has_private_key_marker(std::string_view in) {
    const std::string l = lower(in);
    return l.find("begin private key") != std::string::npos ||
           l.find("begin rsa private key") != std::string::npos ||
           l.find("begin openssh private key") != std::string::npos ||
           l.find("begin ec private key") != std::string::npos;
}

std::string redact(std::string_view in) {
    if (in.empty()) return {};
    if (has_private_key_marker(in)) return "[REDACTED:private_key]";
    return redact_token_prefixes(redact_key_values(in));
}

/* Redact first, then cap: a truncated secret fragment can never survive. */
std::string sanitize(std::string_view in, uint32_t max_len, uint64_t* truncated_strings) {
    std::string s = redact(in);
    if (max_len > 0 && s.size() > max_len) {
        s.resize(max_len);
        s += "...";
        if (truncated_strings != nullptr) ++*truncated_strings;
    }
    return s;
}

/* ------------------------------------------------------------------- sqlite */

struct DbHandle {
    sqlite3* db = nullptr;
    DbHandle() = default;
    ~DbHandle() {
        if (db != nullptr) Api::get().close_v2(db);
    }
    DbHandle(const DbHandle&) = delete;
    DbHandle& operator=(const DbHandle&) = delete;
};

struct Stmt {
    sqlite3_stmt* st = nullptr;
    Stmt() = default;
    ~Stmt() {
        if (st != nullptr) Api::get().finalize(st);
    }
    Stmt(const Stmt&) = delete;
    Stmt& operator=(const Stmt&) = delete;
};

bool path_exists(const std::string& p) {
    std::error_code ec;
    return !p.empty() && std::filesystem::exists(p, ec) && !ec;
}

bool open_ro(const std::string& path, DbHandle& out, std::string& why) {
    if (path.empty()) {
        why = "not-configured";
        return false;
    }
    if (!path_exists(path)) {
        why = "store-missing";
        return false;
    }
    sqlite3* raw = nullptr;
    const int rc = Api::get().open_v2(path.c_str(), &raw, SQLITE_OPEN_READONLY, nullptr);
    if (rc != SQLITE_OK) {
        if (raw != nullptr) Api::get().close_v2(raw);
        why = "open-failed";
        return false;
    }
    out.db = raw;
    return true;
}

bool prepare(sqlite3* db, const std::string& sql, Stmt& out) {
    sqlite3_stmt* st = nullptr;
    if (Api::get().prepare_v2(db, sql.c_str(), -1, &st, nullptr) != SQLITE_OK) {
        if (st != nullptr) Api::get().finalize(st);
        return false;
    }
    out.st = st;
    return true;
}

std::string col_text(sqlite3_stmt* st, int col) {
    const unsigned char* t = Api::get().column_text(st, col);
    if (t == nullptr) return {};
    const int n = Api::get().column_bytes(st, col);
    if (n <= 0) return {};
    /* Bounded read: a hostile/oversized cell can never make the bridge
     * allocate unbounded memory.  The cap is far above max_string. */
    constexpr int kMaxRawString = 64 * 1024;
    const std::size_t len = static_cast<std::size_t>(std::min(n, kMaxRawString));
    return std::string(reinterpret_cast<const char*>(t), len);
}

bool scalar_u64(sqlite3* db, const std::string& sql, uint64_t& out) {
    Stmt st;
    if (!prepare(db, sql, st)) return false;
    if (Api::get().step(st.st) != SQLITE_ROW) return false;
    const int64_t v = Api::get().column_int64(st.st, 0);
    out = v < 0 ? 0 : static_cast<uint64_t>(v);
    return true;
}

/* ------------------------------------------------------------------- helpers */

void add_nodata(CockpitSnapshot& snap, std::string_view area, std::string_view reason) {
    snap.nodata.push_back("NODATA:" + std::string(area) + ":" + std::string(reason));
}

uint64_t cap_limit(uint32_t v) noexcept {
    return v == 0 ? 0 : static_cast<uint64_t>(v);
}

void apply_cap(std::size_t scanned, uint64_t total, const char* key, bool& truncated,
               std::map<std::string, uint64_t>& dropped) {
    if (total > scanned) {
        truncated = true;
        dropped[key] = total - static_cast<uint64_t>(scanned);
    }
}

/* ------------------------------------------------------------------------- KG */

void read_kg(const SnapshotSource& src, CockpitSnapshot& snap, bool& any,
             uint64_t& truncated_strings) {
    DbHandle db;
    std::string why;
    if (!open_ro(src.kg_db, db, why)) {
        add_nodata(snap, "kg", why);
        return;
    }
    any = true;

    uint64_t total_nodes = 0;
    const bool have_nodes = scalar_u64(db.db, "SELECT COUNT(*) FROM symbols", total_nodes);
    if (!have_nodes) {
        add_nodata(snap, "kg", "symbols-table-missing");
    } else {
        Stmt st;
        const std::string sql =
            "SELECT symbol_uid, kind, qname, file, line, repo_uid FROM symbols"
            " ORDER BY symbol_uid LIMIT " + std::to_string(cap_limit(src.max_nodes));
        if (!prepare(db.db, sql, st)) {
            add_nodata(snap, "kg", "symbols-read-failed");
        } else {
            uint64_t scanned = 0;
            while (Api::get().step(st.st) == SQLITE_ROW) {
                ++scanned;
                KgNode n;
                n.id    = sanitize(col_text(st.st, 0), src.max_string, &truncated_strings);
                n.kind  = sanitize(col_text(st.st, 1), src.max_string, &truncated_strings);
                n.label = sanitize(col_text(st.st, 2), src.max_string, &truncated_strings);
                if (n.label.empty()) n.label = n.id;
                n.attrs["file"] = sanitize(col_text(st.st, 3), src.max_string, &truncated_strings);
                n.attrs["line"] = sanitize(std::to_string(Api::get().column_int64(st.st, 4)),
                                          src.max_string, &truncated_strings);
                n.attrs["repo"] = sanitize(col_text(st.st, 5), src.max_string, &truncated_strings);
                if (n.id.empty()) {
                    snap.dropped["nodes_invalid"] += 1;
                    continue;
                }
                snap.nodes.push_back(std::move(n));
            }
            apply_cap(scanned, total_nodes, "nodes", snap.truncated, snap.dropped);
        }
    }

    uint64_t total_edges = 0;
    const bool have_edges = scalar_u64(db.db, "SELECT COUNT(*) FROM edges", total_edges);
    if (!have_edges) {
        add_nodata(snap, "kg", "edges-table-missing");
    } else {
        Stmt st;
        const std::string sql =
            "SELECT from_uid, to_uid, relation, confidence FROM edges"
            " ORDER BY from_uid, to_uid, relation LIMIT " + std::to_string(cap_limit(src.max_edges));
        if (!prepare(db.db, sql, st)) {
            add_nodata(snap, "kg", "edges-read-failed");
        } else {
            uint64_t scanned = 0;
            while (Api::get().step(st.st) == SQLITE_ROW) {
                ++scanned;
                KgEdge e;
                e.from = sanitize(col_text(st.st, 0), src.max_string, &truncated_strings);
                e.to   = sanitize(col_text(st.st, 1), src.max_string, &truncated_strings);
                e.kind = sanitize(col_text(st.st, 2), src.max_string, &truncated_strings);
                e.weight = Api::get().column_double(st.st, 3);
                if (e.from.empty() || e.to.empty()) {
                    snap.dropped["edges_invalid"] += 1;
                    continue;
                }
                snap.edges.push_back(std::move(e));
            }
            apply_cap(scanned, total_edges, "edges", snap.truncated, snap.dropped);
        }
    }
}

/* ------------------------------------------------------------------------ MAG */

void read_mag(const SnapshotSource& src, CockpitSnapshot& snap, bool& any) {
    const std::string db_path = src.mag_db.empty() ? src.kg_db : src.mag_db;
    if (db_path.empty()) {
        add_nodata(snap, "mag", "not-configured");
        return;
    }
    if (!path_exists(db_path)) {
        add_nodata(snap, "mag", "store-missing");
        return;
    }
    arch::MacroArchGraph graph;
    arch::MagBuildStats stats;
    std::string err;
    if (!arch::build_mag_from_workspace_db(db_path, graph, &stats, &err, src.max_nodes,
                                          src.architecture_root)) {
        add_nodata(snap, "mag", stats.nodata_reason.empty() ? "unreadable" : stats.nodata_reason);
        return;
    }
    any = true;
    snap.mag["components"]   = std::to_string(stats.repos);
    snap.mag["source_units"] = std::to_string(stats.files);
    snap.mag["symbols"]      = std::to_string(stats.symbols);
    snap.mag["edges"]        = std::to_string(stats.edges);
    snap.mag["skipped"]      = std::to_string(stats.skipped);
    snap.mag["state"]        = "OK";
    if (snap.mag.size() > src.max_mag_entries) {
        snap.truncated = true;
        snap.dropped["mag"] = snap.mag.size() - src.max_mag_entries;
        while (snap.mag.size() > src.max_mag_entries) {
            snap.mag.erase(std::prev(snap.mag.end()));
        }
    }
}

/* ------------------------------------------------------------------- receipts */

void read_receipts(const SnapshotSource& src, CockpitSnapshot& snap, bool& any,
                   uint64_t& truncated_strings) {
    DbHandle db;
    std::string why;
    if (!open_ro(src.receipts_db, db, why)) {
        add_nodata(snap, "receipts", why);
        return;
    }
    any = true;
    uint64_t kept = 0;

    uint64_t total_mutation = 0;
    if (!scalar_u64(db.db, "SELECT COUNT(*) FROM mutation_receipts", total_mutation)) {
        add_nodata(snap, "receipts", "mutation_receipts-table-missing");
    } else {
        Stmt st;
        const std::string sql =
            "SELECT receipt_sha256 FROM mutation_receipts"
            " ORDER BY ts_ns DESC, receipt_sha256 ASC LIMIT " +
            std::to_string(cap_limit(src.max_receipts));
        if (!prepare(db.db, sql, st)) {
            add_nodata(snap, "receipts", "mutation_receipts-read-failed");
        } else {
            while (Api::get().step(st.st) == SQLITE_ROW) {
                snap.receipts.push_back(sanitize("mutation:" + col_text(st.st, 0), src.max_string,
                                                &truncated_strings));
                ++kept;
            }
            apply_cap(static_cast<std::size_t>(kept), total_mutation, "receipts",
                      snap.truncated, snap.dropped);
        }
    }

    const uint64_t remaining =
        cap_limit(src.max_receipts) > kept ? cap_limit(src.max_receipts) - kept : 0;
    uint64_t total_net = 0;
    if (!scalar_u64(db.db, "SELECT COUNT(*) FROM net_call_receipts", total_net)) {
        add_nodata(snap, "receipts", "net_call_receipts-table-missing");
    } else if (remaining == 0) {
        if (total_net > 0) {
            snap.truncated = true;
            snap.dropped["receipts"] += total_net;
        }
    } else {
        Stmt st;
        const std::string sql =
            "SELECT call_id FROM net_call_receipts"
            " ORDER BY ts_ns DESC, call_id ASC LIMIT " + std::to_string(remaining);
        if (!prepare(db.db, sql, st)) {
            add_nodata(snap, "receipts", "net_call_receipts-read-failed");
        } else {
            uint64_t net_kept = 0;
            while (Api::get().step(st.st) == SQLITE_ROW) {
                snap.receipts.push_back(sanitize("net:" + col_text(st.st, 0), src.max_string,
                                                &truncated_strings));
                ++net_kept;
            }
            if (total_net > net_kept) {
                snap.truncated = true;
                snap.dropped["receipts"] += total_net - net_kept;
            }
        }
    }
}

/* ------------------------------------------------------------ context budget */

void read_context(const SnapshotSource& src, CockpitSnapshot& snap, bool& any) {
    DbHandle db;
    std::string why;
    if (!open_ro(src.context_epoch_db, db, why)) {
        add_nodata(snap, "context", why);
        return;
    }
    any = true;
    uint64_t epochs = 0, head = 0, pinned = 0;
    {
        Stmt st;
        if (!prepare(db.db,
                     "SELECT COUNT(*), COALESCE(MAX(epoch),0), COALESCE(SUM(pinned),0) FROM epochs",
                     st)) {
            add_nodata(snap, "context", "epochs-table-missing");
            return;
        }
        if (Api::get().step(st.st) == SQLITE_ROW) {
            epochs = static_cast<uint64_t>(std::max<int64_t>(0, Api::get().column_int64(st.st, 0)));
            head   = static_cast<uint64_t>(std::max<int64_t>(0, Api::get().column_int64(st.st, 1)));
            pinned = static_cast<uint64_t>(std::max<int64_t>(0, Api::get().column_int64(st.st, 2)));
        }
    }
    snap.context_budget["epochs"]        = epochs;
    snap.context_budget["head_epoch"]    = head;
    snap.context_budget["pinned_epochs"] = pinned;

    uint64_t baseline_bytes = 0, snapshot_bytes = 0, message_bytes = 0, total_message_bytes = 0;
    if (head > 0 && scalar_u64(db.db,
                               "SELECT length(baseline_sha256) FROM epochs WHERE epoch = " +
                                   std::to_string(head),
                               baseline_bytes) &&
        scalar_u64(db.db,
                   "SELECT length(snapshot_sha256) FROM epochs WHERE epoch = " + std::to_string(head),
                   snapshot_bytes) &&
        scalar_u64(db.db,
                   "SELECT length(system_messages) FROM epochs WHERE epoch = " + std::to_string(head),
                   message_bytes) &&
        scalar_u64(db.db, "SELECT COALESCE(SUM(length(system_messages)),0) FROM epochs",
                   total_message_bytes)) {
        snap.context_budget["head_baseline_sha_bytes"] = baseline_bytes;
        snap.context_budget["head_snapshot_sha_bytes"] = snapshot_bytes;
        snap.context_budget["head_system_message_bytes"] = message_bytes;
        snap.context_budget["total_system_message_bytes"] = total_message_bytes;
    } else if (head > 0) {
        add_nodata(snap, "context", "head-row-unreadable");
    }

    uint64_t floor_epoch = 0;
    if (scalar_u64(db.db, "SELECT CAST(value AS INTEGER) FROM meta WHERE key = 'compaction_floor'",
                   floor_epoch)) {
        snap.context_budget["compaction_floor"] = floor_epoch;
    }
}

/* --------------------------------------------------------------------- ingest */

void read_ingest(const SnapshotSource& src, CockpitSnapshot& snap, bool& any,
                 uint64_t& truncated_strings) {
    DbHandle db;
    std::string why;
    if (!open_ro(src.ingest_db, db, why)) {
        add_nodata(snap, "ingest", why);
        return;
    }
    any = true;
    uint64_t records = 0;
    if (!scalar_u64(db.db, "SELECT COUNT(*) FROM records", records)) {
        add_nodata(snap, "ingest", "records-table-missing");
        return;
    }
    snap.ingest["records"] = records;
    uint64_t v = 0;
    if (scalar_u64(db.db, "SELECT COUNT(*) FROM projects", v)) snap.ingest["projects"] = v;
    else add_nodata(snap, "ingest", "projects-table-missing");
    if (scalar_u64(db.db, "SELECT COUNT(DISTINCT session_id) FROM records", v)) {
        snap.ingest["sessions"] = v;
    }
    if (scalar_u64(db.db, "SELECT COUNT(DISTINCT source) FROM records", v)) {
        snap.ingest["sources"] = v;
    }
    if (scalar_u64(db.db, "SELECT COUNT(*) FROM records WHERE text LIKE '%[REDACTED:%'", v)) {
        snap.ingest["redacted_records"] = v;
    }
    if (scalar_u64(db.db, "SELECT COALESCE(MAX(ts_ms),0) FROM records", v)) {
        snap.ingest["latest_ts_ms"] = v;
    }

    Stmt st;
    const std::string sql =
        "SELECT source, COUNT(*) FROM records GROUP BY source ORDER BY source LIMIT " +
        std::to_string(cap_limit(src.max_ingest_entries));
    if (prepare(db.db, sql, st)) {
        uint64_t sources_kept = 0;
        while (Api::get().step(st.st) == SQLITE_ROW) {
            const std::string key =
                sanitize("source:" + col_text(st.st, 0), src.max_string, &truncated_strings);
            snap.ingest[key] = static_cast<uint64_t>(std::max<int64_t>(0, Api::get().column_int64(st.st, 1)));
            ++sources_kept;
        }
        uint64_t total_sources = 0;
        if (scalar_u64(db.db, "SELECT COUNT(DISTINCT source) FROM records", total_sources) &&
            total_sources > sources_kept) {
            snap.truncated = true;
            snap.dropped["ingest_sources"] = total_sources - sources_kept;
        }
    } else {
        add_nodata(snap, "ingest", "source-group-read-failed");
    }
}

/* -------------------------------------------------------------------- goals */

/* The durable goal store feeds three cockpit panels: goal state counts, plan
 * counts per architecture level (distinct owning plan per master plane) and
 * the prerequisite chain census.  A missing table is a typed NODATA, never a
 * zero. */
void read_goals(const SnapshotSource& src, CockpitSnapshot& snap, bool& any,
                uint64_t& truncated_strings) {
    DbHandle db;
    std::string why;
    if (!open_ro(src.goals_db, db, why)) {
        add_nodata(snap, "goals", why);
        snap.prerequisites.state = "NODATA:prerequisites:" + why;
        return;
    }
    any = true;

    {
        Stmt st;
        if (!prepare(db.db,
                     "SELECT COALESCE(state,'unknown'), COUNT(*) FROM goals"
                     " GROUP BY 1 ORDER BY 1",
                     st)) {
            add_nodata(snap, "goals", "goals-table-missing");
        } else {
            while (Api::get().step(st.st) == SQLITE_ROW) {
                const std::string key =
                    sanitize(col_text(st.st, 0), src.max_string, &truncated_strings);
                snap.goals[key] = static_cast<uint64_t>(
                    std::max<int64_t>(0, Api::get().column_int64(st.st, 1)));
            }
        }
    }

    {
        Stmt st;
        if (!prepare(db.db,
                     "SELECT COALESCE(NULLIF(master_plane,''),'unassigned'),"
                     " COUNT(DISTINCT owning_plan) FROM goals"
                     " WHERE owning_plan IS NOT NULL AND owning_plan <> ''"
                     " GROUP BY 1 ORDER BY 1",
                     st)) {
            add_nodata(snap, "plans", "goals-table-missing");
        } else {
            while (Api::get().step(st.st) == SQLITE_ROW) {
                const std::string key =
                    sanitize(col_text(st.st, 0), src.max_string, &truncated_strings);
                snap.plans[key] = static_cast<uint64_t>(
                    std::max<int64_t>(0, Api::get().column_int64(st.st, 1)));
            }
        }
    }

    uint64_t created = 0, resumed = 0, parked = 0;
    const bool ok =
        scalar_u64(db.db,
                   "SELECT COUNT(*) FROM goals WHERE prerequisite_of IS NOT NULL"
                   " AND prerequisite_of <> ''",
                   created) &&
        scalar_u64(db.db,
                   "SELECT COUNT(*) FROM goals WHERE prerequisite_done = 1"
                   " AND prerequisite_ok = 1",
                   resumed) &&
        scalar_u64(db.db, "SELECT COUNT(*) FROM goals WHERE parked = 1", parked);
    if (!ok) {
        add_nodata(snap, "prerequisites", "goals-table-missing");
        snap.prerequisites.state = "NODATA:prerequisites:goals-table-missing";
        return;
    }
    snap.prerequisites.state   = "OK";
    snap.prerequisites.created = created;
    snap.prerequisites.resumed = resumed;
    snap.prerequisites.parked  = parked;
}

/* ---------------------------------------------------------------- discovery */

/* The MAP-Elites archive is the persisted discovery output (one row per
 * occupied behavior cell).  Hypotheses = occupied cells; the winner is the
 * highest-fitness cell with a deterministic key tie-break. */
void read_discovery(const SnapshotSource& src, CockpitSnapshot& snap, bool& any,
                    uint64_t& truncated_strings) {
    DbHandle db;
    std::string why;
    if (!open_ro(src.receipts_db, db, why)) {
        add_nodata(snap, "discovery", why);
        snap.discovery.state = "NODATA:discovery:" + why;
        return;
    }
    uint64_t cells = 0;
    if (!scalar_u64(db.db, "SELECT COUNT(*) FROM map_elites_archive", cells)) {
        add_nodata(snap, "discovery", "map_elites_archive-table-missing");
        snap.discovery.state = "NODATA:discovery:map_elites_archive-table-missing";
        return;
    }
    any = true;
    snap.discovery.state      = "OK";
    snap.discovery.cells      = cells;
    snap.discovery.hypotheses = cells;

    Stmt st;
    if (!prepare(db.db,
                 "SELECT cell_key, fitness_f64 FROM map_elites_archive"
                 " ORDER BY fitness_f64 DESC, cell_key ASC LIMIT 1",
                 st)) {
        add_nodata(snap, "discovery", "archive-read-failed");
        snap.discovery.state = "NODATA:discovery:archive-read-failed";
        return;
    }
    if (Api::get().step(st.st) == SQLITE_ROW) {
        snap.discovery.winner =
            sanitize(col_text(st.st, 0), src.max_string, &truncated_strings);
        snap.discovery.winner_fitness = Api::get().column_double(st.st, 1);
        if (snap.discovery.winner.empty()) snap.discovery.winner = "NODATA:winner-empty";
    } else {
        snap.discovery.winner = "NODATA:archive-empty";
    }
}

/* --------------------------------------------------------------------- seal */

/* Seal census over the persisted model-run ledger: every pipeline attempt is
 * a cycle, a recorded "sealed" outcome is a seal, everything else is a refusal
 * keyed by its recorded outcome. */
void read_seal(const SnapshotSource& src, CockpitSnapshot& snap, bool& any,
               uint64_t& truncated_strings) {
    DbHandle db;
    std::string why;
    if (!open_ro(src.model_runs_db, db, why)) {
        add_nodata(snap, "seal", why);
        snap.seal.state = "NODATA:seal:" + why;
        return;
    }
    uint64_t attempted = 0;
    if (!scalar_u64(db.db,
                    "SELECT COUNT(*) FROM model_runs WHERE task_class LIKE 'pipeline.%'",
                    attempted)) {
        add_nodata(snap, "seal", "model_runs-table-missing");
        snap.seal.state = "NODATA:seal:model_runs-table-missing";
        return;
    }
    any = true;

    uint64_t sealed = 0, refused = 0, truncated = 0;
    Stmt st;
    if (!prepare(db.db,
                 "SELECT outcome, COUNT(*) FROM model_runs"
                 " WHERE task_class LIKE 'pipeline.%' GROUP BY outcome ORDER BY outcome",
                 st)) {
        add_nodata(snap, "seal", "census-read-failed");
        snap.seal.state = "NODATA:seal:census-read-failed";
        return;
    }
    while (Api::get().step(st.st) == SQLITE_ROW) {
        const std::string outcome =
            sanitize(col_text(st.st, 0), src.max_string, &truncated_strings);
        const uint64_t n =
            static_cast<uint64_t>(std::max<int64_t>(0, Api::get().column_int64(st.st, 1)));
        if (outcome == "sealed") {
            sealed += n;
            continue;
        }
        refused += n;
        const std::string key = outcome.empty() ? "none" : outcome;
        if (snap.seal.per_reason.size() < static_cast<std::size_t>(src.max_seal_reasons) ||
            snap.seal.per_reason.count(key) != 0) {
            snap.seal.per_reason[key] += n;
        } else {
            truncated += n;
        }
    }
    if (sealed > attempted) sealed = attempted;
    snap.seal.state     = "OK";
    snap.seal.cycles    = attempted;
    snap.seal.sealed    = sealed;
    snap.seal.refused   = refused;
    snap.seal.truncated = truncated;
    snap.seal.seal_rate = attempted == 0 ? 0.0
                                        : static_cast<double>(sealed) /
                                              static_cast<double>(attempted);
    if (truncated != 0) {
        snap.truncated = true;
        snap.dropped["seal_reasons"] = truncated;
    }
}

/* ---------------------------------------------------------------- synthesis */

std::string recovery_state(const std::string& outcome) {
    const std::string l = lower(outcome);
    if (l.find("failover") != std::string::npos) return "failover";
    if (l.find("recover") != std::string::npos) return "true";
    if (l == "sealed") return "false";
    return "NODATA:recovered-not-recorded";
}

/* The last N synthesis/repair attempts from the model-run ledger, newest
 * first.  The ledger records the outcome and token usage; it does not record
 * a separate finish reason or a recovery flag, so those are mapped honestly
 * (finish = outcome, recovered = typed NODATA unless the outcome says so). */
void read_synthesis(const SnapshotSource& src, CockpitSnapshot& snap, bool& any,
                    uint64_t& truncated_strings) {
    DbHandle db;
    std::string why;
    if (!open_ro(src.model_runs_db, db, why)) {
        add_nodata(snap, "synthesis", why);
        return;
    }
    uint64_t total = 0;
    if (!scalar_u64(db.db,
                    "SELECT COUNT(*) FROM model_runs WHERE task_class IN"
                    " ('pipeline.synthesis','pipeline.repair')",
                    total)) {
        add_nodata(snap, "synthesis", "model_runs-table-missing");
        return;
    }
    any = true;
    if (total == 0) return;
    if (src.max_synthesis_attempts == 0) {
        snap.truncated = true;
        snap.dropped["synthesis"] = total;
        return;
    }

    Stmt st;
    const std::string sql =
        "SELECT task_class, provider, model, tokens_in, tokens_out, outcome, ts_ns"
        " FROM model_runs WHERE task_class IN ('pipeline.synthesis','pipeline.repair')"
        " ORDER BY ts_ns DESC, run_id ASC LIMIT " +
        std::to_string(static_cast<uint64_t>(src.max_synthesis_attempts));
    if (!prepare(db.db, sql, st)) {
        add_nodata(snap, "synthesis", "attempts-read-failed");
        return;
    }
    uint64_t kept = 0;
    while (Api::get().step(st.st) == SQLITE_ROW) {
        SynthesisAttemptView v;
        v.task_class = sanitize(col_text(st.st, 0), src.max_string, &truncated_strings);
        v.provider   = sanitize(col_text(st.st, 1), src.max_string, &truncated_strings);
        v.model      = sanitize(col_text(st.st, 2), src.max_string, &truncated_strings);
        v.tokens_in  = static_cast<uint32_t>(
            std::max<int64_t>(0, Api::get().column_int64(st.st, 3)));
        v.tokens_out = static_cast<uint32_t>(
            std::max<int64_t>(0, Api::get().column_int64(st.st, 4)));
        v.outcome       = sanitize(col_text(st.st, 5), src.max_string, &truncated_strings);
        v.finish_reason = v.outcome;
        v.recovered     = recovery_state(v.outcome);
        snap.synthesis.push_back(std::move(v));
        ++kept;
    }
    if (total > kept) {
        snap.truncated = true;
        snap.dropped["synthesis"] = total - kept;
    }
}

/* ----------------------------------------------------------------- tunables */

std::vector<std::string_view> split_tabs(std::string_view line) {
    std::vector<std::string_view> parts;
    std::size_t start = 0;
    while (start <= line.size()) {
        const std::size_t pos = line.find('\t', start);
        if (pos == std::string_view::npos) {
            parts.push_back(line.substr(start));
            break;
        }
        parts.push_back(line.substr(start, pos - start));
        start = pos + 1;
    }
    return parts;
}

/* Persisted tunables document (see include/cyber/tunables.hpp):
 *   cyber-tunables<TAB>1
 *   <name><TAB><value><TAB><source><TAB><revision>
 * Rows are de-duplicated by name (last wins), sorted by name and capped. */
void read_tunables(const SnapshotSource& src, CockpitSnapshot& snap, bool& any,
                   uint64_t& truncated_strings) {
    if (src.tunables_tsv.empty()) {
        add_nodata(snap, "tunables", "not-configured");
        return;
    }
    std::ifstream in(src.tunables_tsv, std::ios::binary);
    if (!in) {
        add_nodata(snap, "tunables", "store-missing");
        return;
    }
    any = true;
    std::string line;
    if (!std::getline(in, line) || line != "cyber-tunables\t1") {
        add_nodata(snap, "tunables", "bad-header");
        return;
    }
    std::map<std::string, TunableView> rows;
    uint64_t invalid = 0;
    while (std::getline(in, line)) {
        if (line.empty()) continue;
        const std::vector<std::string_view> parts = split_tabs(line);
        if (parts.size() < 3 || parts[0].empty()) {
            ++invalid;
            continue;
        }
        TunableView t;
        t.name   = sanitize(parts[0], src.max_string, &truncated_strings);
        t.value  = sanitize(parts[1], src.max_string, &truncated_strings);
        t.source = sanitize(parts[2], src.max_string, &truncated_strings);
        if (t.name.empty()) {
            ++invalid;
            continue;
        }
        rows[t.name] = std::move(t);
    }
    uint64_t dropped = 0;
    while (rows.size() > static_cast<std::size_t>(src.max_tunables)) {
        rows.erase(std::prev(rows.end()));
        ++dropped;
    }
    for (auto& [name, row] : rows) {
        (void)name;
        snap.tunables.push_back(std::move(row));
    }
    if (dropped != 0) {
        snap.truncated = true;
        snap.dropped["tunables"] = dropped;
    }
    if (invalid != 0) {
        add_nodata(snap, "tunables", "invalid-rows");
        snap.dropped["tunables_invalid"] = invalid;
    }
}

/* ---------------------------------------------------------------- providers */

/* Reads the selection receipt's `selection` object. The receipt is produced by
 * this same registry, so the fields are plain short tokens; the extraction is
 * bounded and never invents a value. */
std::string receipt_selection_field(const std::string& receipt, std::string_view field) {
    const std::string needle = "\"" + std::string(field) + "\":\"";
    const std::size_t at = receipt.find(needle);
    if (at == std::string::npos) return {};
    std::size_t i = at + needle.size();
    std::string out;
    while (i < receipt.size() && receipt[i] != '"' && out.size() < 128) {
        if (receipt[i] == '\\' && i + 1 < receipt.size()) ++i;
        out.push_back(receipt[i]);
        ++i;
    }
    return out;
}

/* Deterministic provider selection/failover over config/providers.toml. The
 * registry is the existing reader; no key is ever read from the environment
 * here, so nothing secret can enter the snapshot. */
void read_providers(const SnapshotSource& src, CockpitSnapshot& snap, bool& any,
                    uint64_t& truncated_strings) {
    if (src.providers_toml.empty()) {
        add_nodata(snap, "providers", "not-configured");
        snap.providers.state = "NODATA:providers:not-configured";
        return;
    }
    if (!path_exists(src.providers_toml)) {
        add_nodata(snap, "providers", "store-missing");
        snap.providers.state = "NODATA:providers:store-missing";
        return;
    }
    cyber::fleet::ProviderRegistry registry;
    std::string perr;
    if (!registry.load(src.providers_toml, &perr)) {
        const std::string reason = perr.empty() ? "load-failed" : perr;
        add_nodata(snap, "providers", reason);
        snap.providers.state = reason;
        return;
    }
    any = true;
    const cyber::fleet::ProviderSpec* selected = registry.select();
    const std::vector<cyber::fleet::ProviderSpec> order = registry.failover_order();
    const std::string receipt = registry.receipt();

    snap.providers.state    = "OK";
    snap.providers.selected = selected != nullptr
                                  ? sanitize(selected->name, src.max_string, &truncated_strings)
                                  : "NODATA:no-provider-available";
    snap.providers.reason =
        sanitize(receipt_selection_field(receipt, "reason"), src.max_string, &truncated_strings);
    if (snap.providers.reason.empty()) snap.providers.reason = "NODATA:reason-not-recorded";
    snap.providers.skipped =
        sanitize(receipt_selection_field(receipt, "skipped"), src.max_string, &truncated_strings);

    uint64_t dropped = 0;
    for (const cyber::fleet::ProviderSpec& p : order) {
        if (snap.providers.failover.size() >= static_cast<std::size_t>(src.max_providers)) {
            ++dropped;
            continue;
        }
        snap.providers.failover.push_back(
            sanitize(p.name, src.max_string, &truncated_strings));
    }
    for (const cyber::fleet::ProviderSpec& p : registry.providers()) {
        if (snap.providers.providers.size() >= static_cast<std::size_t>(src.max_providers)) {
            ++dropped;
            continue;
        }
        ProviderView v;
        v.name     = sanitize(p.name, src.max_string, &truncated_strings);
        v.kind     = sanitize(p.kind, src.max_string, &truncated_strings);
        v.priority = p.priority;
        bool invalid_expiry = false;
        const bool expired = cyber::fleet::provider_expired(p, 0, &invalid_expiry);
        const bool available =
            std::any_of(order.begin(), order.end(),
                        [&p](const cyber::fleet::ProviderSpec& o) { return o.name == p.name; });
        if (!p.enabled) {
            v.state = "disabled";
        } else if (expired) {
            v.state = invalid_expiry ? "expired-invalid" : "expired";
        } else if (available) {
            v.state = "available";
        } else {
            v.state = "unavailable";
        }
        snap.providers.providers.push_back(std::move(v));
    }
    if (dropped != 0) {
        snap.truncated = true;
        snap.dropped["providers"] = dropped;
    }
}

/* ----------------------------------------------------------------------- JSON */

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (const char c : s) {
        const unsigned char u = static_cast<unsigned char>(c);
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (u < 0x20) {
                    static const char* hex = "0123456789abcdef";
                    out += "\\u00";
                    out += hex[(u >> 4) & 0x0F];
                    out += hex[u & 0x0F];
                } else {
                    out += c;
                }
        }
    }
    return out;
}

void json_string(std::string& out, std::string_view s) {
    out += '"';
    out += json_escape(s);
    out += '"';
}

std::string json_number(double v) {
    if (!std::isfinite(v) || v == 0.0) return "0";
    char buf[64];
    const auto res = std::to_chars(buf, buf + sizeof(buf), v);
    if (res.ec != std::errc{}) return "0";
    return std::string(buf, res.ptr);
}

void json_string_map(std::string& out, const std::map<std::string, std::string>& m) {
    out += '{';
    bool first = true;
    for (const auto& [k, v] : m) {
        if (!first) out += ',';
        first = false;
        json_string(out, k);
        out += ':';
        json_string(out, v);
    }
    out += '}';
}

void json_u64_map(std::string& out, const std::map<std::string, uint64_t>& m) {
    out += '{';
    bool first = true;
    for (const auto& [k, v] : m) {
        if (!first) out += ',';
        first = false;
        json_string(out, k);
        out += ':';
        out += std::to_string(v);
    }
    out += '}';
}

void json_seal(std::string& out, const SealCensusView& s) {
    out += "{\"state\":";
    json_string(out, s.state);
    out += ",\"seal_rate\":";
    out += json_number(s.seal_rate);
    out += ",\"cycles\":";
    out += std::to_string(s.cycles);
    out += ",\"sealed\":";
    out += std::to_string(s.sealed);
    out += ",\"refused\":";
    out += std::to_string(s.refused);
    out += ",\"truncated\":";
    out += std::to_string(s.truncated);
    out += ",\"per_reason\":";
    json_u64_map(out, s.per_reason);
    out += '}';
}

void json_discovery(std::string& out, const DiscoveryView& d) {
    out += "{\"state\":";
    json_string(out, d.state);
    out += ",\"hypotheses\":";
    out += std::to_string(d.hypotheses);
    out += ",\"cells\":";
    out += std::to_string(d.cells);
    out += ",\"winner\":";
    json_string(out, d.winner);
    out += ",\"winner_fitness\":";
    out += json_number(d.winner_fitness);
    out += '}';
}

void json_prerequisites(std::string& out, const PrerequisiteView& p) {
    out += "{\"state\":";
    json_string(out, p.state);
    out += ",\"created\":";
    out += std::to_string(p.created);
    out += ",\"resumed\":";
    out += std::to_string(p.resumed);
    out += ",\"parked\":";
    out += std::to_string(p.parked);
    out += '}';
}

void json_synthesis(std::string& out, const std::vector<SynthesisAttemptView>& rows) {
    out += '[';
    for (std::size_t i = 0; i < rows.size(); ++i) {
        if (i != 0) out += ',';
        const SynthesisAttemptView& v = rows[i];
        out += "{\"task_class\":";
        json_string(out, v.task_class);
        out += ",\"provider\":";
        json_string(out, v.provider);
        out += ",\"model\":";
        json_string(out, v.model);
        out += ",\"finish_reason\":";
        json_string(out, v.finish_reason);
        out += ",\"tokens_in\":";
        out += std::to_string(v.tokens_in);
        out += ",\"tokens_out\":";
        out += std::to_string(v.tokens_out);
        out += ",\"recovered\":";
        json_string(out, v.recovered);
        out += ",\"outcome\":";
        json_string(out, v.outcome);
        out += '}';
    }
    out += ']';
}

void json_tunables(std::string& out, const std::vector<TunableView>& rows) {
    out += '[';
    for (std::size_t i = 0; i < rows.size(); ++i) {
        if (i != 0) out += ',';
        out += "{\"name\":";
        json_string(out, rows[i].name);
        out += ",\"value\":";
        json_string(out, rows[i].value);
        out += ",\"source\":";
        json_string(out, rows[i].source);
        out += '}';
    }
    out += ']';
}

void json_providers(std::string& out, const ProviderSelectionView& p) {
    out += "{\"state\":";
    json_string(out, p.state);
    out += ",\"selected\":";
    json_string(out, p.selected);
    out += ",\"reason\":";
    json_string(out, p.reason);
    out += ",\"skipped\":";
    json_string(out, p.skipped);
    out += ",\"failover\":[";
    for (std::size_t i = 0; i < p.failover.size(); ++i) {
        if (i != 0) out += ',';
        json_string(out, p.failover[i]);
    }
    out += "],\"providers\":[";
    for (std::size_t i = 0; i < p.providers.size(); ++i) {
        if (i != 0) out += ',';
        const ProviderView& v = p.providers[i];
        out += "{\"name\":";
        json_string(out, v.name);
        out += ",\"kind\":";
        json_string(out, v.kind);
        out += ",\"state\":";
        json_string(out, v.state);
        out += ",\"priority\":";
        out += std::to_string(v.priority);
        out += '}';
    }
    out += "]}";
}

std::string to_json_impl(const CockpitSnapshot& snap, bool include_sha) {
    std::string out;
    out.reserve(256 + snap.nodes.size() * 96 + snap.edges.size() * 64);
    out += "{\"schema\":";
    json_string(out, kSchema);

    out += ",\"nodes\":[";
    for (std::size_t i = 0; i < snap.nodes.size(); ++i) {
        if (i != 0) out += ',';
        const KgNode& n = snap.nodes[i];
        out += "{\"id\":";
        json_string(out, n.id);
        out += ",\"kind\":";
        json_string(out, n.kind);
        out += ",\"label\":";
        json_string(out, n.label);
        out += ",\"attrs\":";
        json_string_map(out, n.attrs);
        out += '}';
    }
    out += ']';

    out += ",\"edges\":[";
    for (std::size_t i = 0; i < snap.edges.size(); ++i) {
        if (i != 0) out += ',';
        const KgEdge& e = snap.edges[i];
        out += "{\"from\":";
        json_string(out, e.from);
        out += ",\"to\":";
        json_string(out, e.to);
        out += ",\"kind\":";
        json_string(out, e.kind);
        out += ",\"weight\":";
        out += json_number(e.weight);
        out += '}';
    }
    out += ']';

    out += ",\"mag\":";
    json_string_map(out, snap.mag);
    out += ",\"receipts\":[";
    for (std::size_t i = 0; i < snap.receipts.size(); ++i) {
        if (i != 0) out += ',';
        json_string(out, snap.receipts[i]);
    }
    out += ']';
    out += ",\"context_budget\":";
    json_u64_map(out, snap.context_budget);
    out += ",\"ingest\":";
    json_u64_map(out, snap.ingest);
    out += ",\"seal\":";
    json_seal(out, snap.seal);
    out += ",\"discovery\":";
    json_discovery(out, snap.discovery);
    out += ",\"prerequisites\":";
    json_prerequisites(out, snap.prerequisites);
    out += ",\"goals\":";
    json_u64_map(out, snap.goals);
    out += ",\"plans\":";
    json_u64_map(out, snap.plans);
    out += ",\"synthesis\":";
    json_synthesis(out, snap.synthesis);
    out += ",\"tunables\":";
    json_tunables(out, snap.tunables);
    out += ",\"providers\":";
    json_providers(out, snap.providers);
    out += ",\"truncated\":";
    out += snap.truncated ? "true" : "false";
    out += ",\"dropped\":";
    json_u64_map(out, snap.dropped);
    out += ",\"nodata\":[";
    for (std::size_t i = 0; i < snap.nodata.size(); ++i) {
        if (i != 0) out += ',';
        json_string(out, snap.nodata[i]);
    }
    out += ']';
    if (include_sha) {
        out += ",\"sha256\":";
        json_string(out, snap.sha256.empty() ? std::string_view("NODATA:sha-not-computed")
                                             : std::string_view(snap.sha256));
    }
    out += '}';
    return out;
}

} // namespace

bool read_snapshot(const SnapshotSource& src, CockpitSnapshot* out, std::string* err) {
    if (out == nullptr) {
        if (err != nullptr) *err = "NODATA:bridge:null-output";
        return false;
    }
    if (err != nullptr) err->clear();
    *out = CockpitSnapshot{};

    bool any = false;
    uint64_t truncated_strings = 0;
    try {
        read_kg(src, *out, any, truncated_strings);
        read_mag(src, *out, any);
        read_receipts(src, *out, any, truncated_strings);
        read_context(src, *out, any);
        read_ingest(src, *out, any, truncated_strings);
        read_goals(src, *out, any, truncated_strings);
        read_discovery(src, *out, any, truncated_strings);
        read_seal(src, *out, any, truncated_strings);
        read_synthesis(src, *out, any, truncated_strings);
        read_tunables(src, *out, any, truncated_strings);
        read_providers(src, *out, any, truncated_strings);
    } catch (const std::exception& e) {
        add_nodata(*out, "bridge", std::string("exception:") + e.what());
        any = false;
    } catch (...) {
        add_nodata(*out, "bridge", "exception:unknown");
        any = false;
    }

    if (truncated_strings != 0) {
        out->truncated = true;
        out->dropped["strings"] = truncated_strings;
    }

    std::sort(out->nodata.begin(), out->nodata.end());
    out->nodata.erase(std::unique(out->nodata.begin(), out->nodata.end()), out->nodata.end());

    const std::string payload = to_json_impl(*out, false);
    out->sha256 = cyber::core::sha256_hex(payload);

    if (!any) {
        if (err != nullptr) *err = "NODATA:bridge:no-source-readable";
        return false;
    }
    return true;
}

std::string to_json(const CockpitSnapshot& snap) {
    return to_json_impl(snap, true);
}

bool write_snapshot_atomic(const CockpitSnapshot& snap, const std::string& path,
                           std::string* err) {
    if (err != nullptr) err->clear();
    if (path.empty()) {
        if (err != nullptr) *err = "NODATA:write:empty-path";
        return false;
    }
    std::error_code ec;
    const std::filesystem::path target(path);
    if (target.has_parent_path()) {
        std::filesystem::create_directories(target.parent_path(), ec);
        if (ec) {
            if (err != nullptr) *err = "NODATA:write:mkdir-failed";
            return false;
        }
    }
    const std::string tmp = path + ".tmp." + std::to_string(static_cast<long long>(::getpid()));
    const std::string body = to_json(snap) + "\n";
    {
        std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
        if (!f) {
            if (err != nullptr) *err = "NODATA:write:open-failed";
            return false;
        }
        f.write(body.data(), static_cast<std::streamsize>(body.size()));
        f.flush();
        if (!f) {
            f.close();
            std::filesystem::remove(tmp, ec);
            if (err != nullptr) *err = "NODATA:write:short-write";
            return false;
        }
    }
    const int fd = ::open(tmp.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        (void)::fsync(fd);
        (void)::close(fd);
    }
    std::filesystem::rename(tmp, target, ec);
    if (ec) {
        std::filesystem::remove(tmp, ec);
        if (err != nullptr) *err = "NODATA:write:rename-failed";
        return false;
    }
    return true;
}

namespace {

std::string join_path(const std::string& root, std::string_view rel) {
    return (std::filesystem::path(root) / std::filesystem::path(std::string(rel))).string();
}

/* Deterministic choice among build/workspace-*.db: lexicographically first.
 * Falls back to build/workspace.db so a missing index is a typed NODATA from
 * the reader, not a silent empty path. */
std::string resolve_workspace_db(const std::string& repo_root) {
    const std::filesystem::path dir = std::filesystem::path(repo_root) / "build";
    std::vector<std::string> hits;
    std::error_code ec;
    for (std::filesystem::directory_iterator it(dir, ec), end; !ec && it != end;
         it.increment(ec)) {
        const std::filesystem::path p = it->path();
        if (p.extension() != ".db") continue;
        const std::string name = p.filename().string();
        if (name.rfind("workspace-", 0) == 0) hits.push_back(p.string());
    }
    std::sort(hits.begin(), hits.end());
    if (!hits.empty()) return hits.front();
    return (dir / "workspace.db").string();
}

/* ---------------------------------------------------------------------------
 * SPSC flight-recorder exposure (Plan 30 §6.10).
 *
 * The ring is read-only here: the newest 64-byte slot is copied, re-checked
 * against head for a torn read, and decoded as the layout its tag announces.
 * Values are surfaced under `mag["telemetry.*"]` (the snapshot's only string
 * map) and every unmeasured field is a typed NODATA, never a zero.
 * Ring path: CYBER_MCP_RING_PATH (the existing ring override) or
 * CYBER_TELEMETRY_RING, else <repo_root>/build/cyberd_ring.shm.
 * ------------------------------------------------------------------------- */
std::string telemetry_ring_path(const std::string& repo_root) {
    for (const char* name : {"CYBER_MCP_RING_PATH", "CYBER_TELEMETRY_RING"}) {
        if (const char* env = std::getenv(name); env != nullptr && env[0] != '\0') {
            return env;
        }
    }
    return join_path(repo_root, "build/cyberd_ring.shm");
}

/* Typed absence for the ring: the state field is NODATA:<reason>, never a
 * fabricated zero frame. */
void telemetry_nodata(CockpitSnapshot& snap, const char* reason) {
    snap.mag["telemetry.state"] = std::string("NODATA:") + reason;
    add_nodata(snap, "telemetry", reason);
}

void read_telemetry_ring(const std::string& path, CockpitSnapshot& snap, bool& any) {
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        telemetry_nodata(snap, "ring-absent");
        return;
    }
    struct stat st {};
    if (::fstat(fd, &st) != 0 ||
        static_cast<std::size_t>(st.st_size) < sizeof(CyberSpscRing)) {
        ::close(fd);
        telemetry_nodata(snap, "ring-too-small");
        return;
    }
    void* map = ::mmap(nullptr, sizeof(CyberSpscRing), PROT_READ, MAP_SHARED, fd, 0);
    ::close(fd);
    if (map == MAP_FAILED) {
        telemetry_nodata(snap, "ring-mmap-failed");
        return;
    }
    const auto* ring = static_cast<const CyberSpscRing*>(map);
    const uint64_t head = ring->head.load(std::memory_order_acquire);
    if (head == 0) {
        telemetry_nodata(snap, "ring-empty");
        ::munmap(map, sizeof(CyberSpscRing));
        return;
    }
    const CyberTelemetryFrame raw =
        ring->slots[(head - 1u) & (CYBER_SPSC_RING_SLOTS - 1u)];
    if (ring->head.load(std::memory_order_acquire) - head >= CYBER_SPSC_RING_SLOTS) {
        telemetry_nodata(snap, "ring-frame-torn");
        ::munmap(map, sizeof(CyberSpscRing));
        return;
    }
    ::munmap(map, sizeof(CyberSpscRing));

    auto put = [&snap](const std::string& key, const std::string& value) {
        snap.mag["telemetry." + key] = value;
    };
    auto put_u32 = [&](const char* key, uint32_t value) {
        if (cyber_telemetry_u32_measured(value)) {
            put(key, std::to_string(value));
        } else {
            put(key, std::string("NODATA:") + key + "-sentinel");
            add_nodata(snap, "telemetry", std::string(key) + "-sentinel");
        }
    };
    auto put_u64 = [&](const char* key, uint64_t value) {
        if (cyber_telemetry_u64_measured(value)) {
            put(key, std::to_string(value));
        } else {
            put(key, std::string("NODATA:") + key + "-sentinel");
            add_nodata(snap, "telemetry", std::string(key) + "-sentinel");
        }
    };

    put("state", "LIVE");
    put("lamport_seq", std::to_string(raw.lamport_seq));
    if (cyber_frame_is_v2(&raw)) {
        cyber_telemetry_frame_v2_t f{};
        std::memcpy(&f, &raw, sizeof f);
        put("layout", "v2");
        put("event_kind", std::to_string(f.event_kind & CYBER_EVT_KIND_MASK));
        put("ts_mono_ns", std::to_string(f.ts_mono_ns));
        put_u32("phase_id", f.phase_id);
        put_u32("rss_mib", f.rss_mib);
        put_u32("vram_used_mib", f.vram_used_mib);
        put_u32("gpu_temp_deci_c", f.gpu_temp_deci_c);
        put_u32("tokens_per_sec_x10", f.tokens_per_sec_x10);
        put_u64("energy_uj_delta", f.energy_uj_delta);
        put_u64("heap_alloc_count", f.heap_alloc_count);
        if (f.payload_hash_lo != 0) {
            put("payload_hash_lo", std::to_string(f.payload_hash_lo));
        } else {
            put("payload_hash_lo", "NODATA:payload-hash-absent");
            add_nodata(snap, "telemetry", "payload-hash-absent");
        }
    } else {
        put("layout", "v1");
        put("event_kind", std::to_string(raw.event_kind));
        put("ts_ns", std::to_string(raw.ts_ns));
        for (const char* field : {"phase_id", "vram_used_mib", "gpu_temp_deci_c",
                                  "tokens_per_sec_x10", "energy_uj_delta",
                                  "heap_alloc_count"}) {
            put(field, std::string("NODATA:abi-v1-no-") + field);
            add_nodata(snap, "telemetry", std::string("abi-v1-no-") + field);
        }
        put("rss_mib", "NODATA:abi-v1-no-rss-mib");
        add_nodata(snap, "telemetry", "abi-v1-no-rss-mib");
    }
    any = true;
}

/* ---------------------------------------------------------------------------
 * U35 SPMC broadcast fabric (Plan 31 C09 / §9 item 1).
 *
 * The fabric mirrors the same telemetry frames as the SPSC ring but gives every
 * client its own cursor.  A FabricFrame64 field that was not measured carries
 * the ABI sentinel / NaN, so it is surfaced as a typed NODATA, never a zero.
 * ------------------------------------------------------------------------- */
void put_telemetry_nodata(CockpitSnapshot& snap, const char* key) {
    snap.mag[std::string("telemetry.") + key] = std::string("NODATA:") + key + "-sentinel";
    add_nodata(snap, "telemetry", std::string(key) + "-sentinel");
}

void apply_fabric_frame(CockpitSnapshot& snap, const ipc::FabricFrame64& f) {
    snap.mag["telemetry.state"]  = "LIVE";
    snap.mag["telemetry.layout"] = "fabric";
    snap.mag["telemetry.seq"]     = std::to_string(f.seq);
    snap.mag["telemetry.ts_mono_ns"] = std::to_string(f.ts_ns);

    if (cyber_telemetry_u32_measured(f.phase_id)) {
        snap.mag["telemetry.phase_id"] = std::to_string(f.phase_id);
    } else {
        put_telemetry_nodata(snap, "phase_id");
    }
    if (cyber_telemetry_u32_measured(f.governor_tier)) {
        snap.mag["telemetry.governor_tier"] = std::to_string(f.governor_tier);
    } else {
        put_telemetry_nodata(snap, "governor_tier");
    }
    if (cyber_telemetry_u32_measured(f.active_lanes)) {
        snap.mag["telemetry.active_lanes"] = std::to_string(f.active_lanes);
    } else {
        put_telemetry_nodata(snap, "active_lanes");
    }
    if (cyber_telemetry_u32_measured(f.sealed_total)) {
        snap.mag["telemetry.sealed_total"] = std::to_string(f.sealed_total);
    } else {
        put_telemetry_nodata(snap, "sealed_total");
    }
    if (cyber_telemetry_u32_measured(f.immune_frozen)) {
        snap.mag["telemetry.immune_frozen"] = std::to_string(f.immune_frozen);
    } else {
        put_telemetry_nodata(snap, "immune_frozen");
    }
    if (cyber_telemetry_u64_measured(f.rss_bytes)) {
        snap.mag["telemetry.rss_mib"] = std::to_string(f.rss_bytes >> 20);
    } else {
        put_telemetry_nodata(snap, "rss_mib");
    }
    const auto put_float = [&snap](const char* key, float value, float scale, bool integer) {
        if (!std::isfinite(value)) {
            put_telemetry_nodata(snap, key);
            return;
        }
        snap.mag[std::string("telemetry.") + key] =
            integer ? std::to_string(static_cast<long long>(std::llround(value * scale)))
                    : std::to_string(value * scale);
    };
    put_float("gpu_temp_deci_c", f.gpu_temp_c, 10.0f, true);
    put_float("tokamak_q", f.tokamak_q, 1.0f, false);
    put_float("cmbei_latest", f.cmbei_latest, 1.0f, false);
}

/* Prefer the multi-consumer fabric when cyberd published it; otherwise keep the
 * legacy single-consumer SPSC flight recorder.  A fabric that exists but
 * delivers nothing is a typed NODATA and still falls back to the SPSC ring, so
 * an old daemon keeps the cockpit alive.
 *
 * This attaches as client_kind=1 (Avalonia) and detaches before returning: the
 * attach is independent of every other cockpit/MCP/CLI cursor. */
void read_telemetry(const std::string& ring_path, CockpitSnapshot& snap, bool& any) {
    const std::string fabric_path = fabric_path_for_ring(ring_path);
    bool fabric_delivered = false;
    if (!fabric_path.empty() && path_exists(fabric_path)) {
        const FabricTelemetryView view =
            read_fabric_telemetry(fabric_path, ipc::FabricClientKind::Avalonia);
        snap.mag["telemetry.fabric.path"]             = view.path;
        snap.mag["telemetry.fabric.state"]            = view.state;
        snap.mag["telemetry.fabric.client_kind"]      = std::to_string(view.client_kind);
        snap.mag["telemetry.fabric.head_seq"]         = std::to_string(view.head_seq);
        snap.mag["telemetry.fabric.consumer_tail"]    = std::to_string(view.consumer_tail);
        snap.mag["telemetry.fabric.frames_received"]  = std::to_string(view.frames_received);
        snap.mag["telemetry.fabric.dropped_overruns"] = std::to_string(view.dropped_overruns);
        if (view.latest_valid) {
            snap.mag["telemetry.fabric.latest_seq"] = std::to_string(view.latest.seq);
            apply_fabric_frame(snap, view.latest);
            any = true;
            fabric_delivered = true;
        } else {
            add_nodata(snap, "telemetry", view.state.substr(std::string("NODATA:").size()));
        }
    } else {
        snap.mag["telemetry.fabric.state"] = "NODATA:fabric-absent";
        add_nodata(snap, "telemetry", "fabric-absent");
    }
    if (fabric_delivered) return;
    read_telemetry_ring(ring_path, snap, any);
}

} // namespace

std::string fabric_path_for_ring(const std::string& spsc_ring_path) {
    return spsc_ring_path.empty() ? std::string() : spsc_ring_path + ".fabric";
}

FabricConsumer::~FabricConsumer() { detach(); }

FabricConsumer::FabricConsumer(FabricConsumer&& other) noexcept
    : ring_(other.ring_), addr_(other.addr_), bytes_(other.bytes_), cid_(other.cid_),
      path_(std::move(other.path_)) {
    other.ring_ = nullptr;
    other.addr_ = nullptr;
    other.bytes_ = 0;
    other.cid_ = -1;
    other.path_.clear();
}

FabricConsumer& FabricConsumer::operator=(FabricConsumer&& other) noexcept {
    if (this == &other) return *this;
    detach();
    ring_  = other.ring_;
    addr_  = other.addr_;
    bytes_ = other.bytes_;
    cid_   = other.cid_;
    path_  = std::move(other.path_);
    other.ring_ = nullptr;
    other.addr_ = nullptr;
    other.bytes_ = 0;
    other.cid_ = -1;
    other.path_.clear();
    return *this;
}

bool FabricConsumer::attach(const std::string& fabric_path, ipc::FabricClientKind kind,
                            std::string* err) {
    if (err != nullptr) err->clear();
    detach();
    if (fabric_path.empty()) {
        if (err != nullptr) *err = "empty-path";
        return false;
    }
    const int fd = ::open(fabric_path.c_str(), O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        if (err != nullptr) *err = "region-absent";
        return false;
    }
    struct stat st {};
    if (::fstat(fd, &st) != 0 ||
        static_cast<std::size_t>(st.st_size) < sizeof(ipc::CyberSpmcBroadcastRing)) {
        ::close(fd);
        if (err != nullptr) *err = "region-too-small";
        return false;
    }
    void* map = ::mmap(nullptr, sizeof(ipc::CyberSpmcBroadcastRing), PROT_READ | PROT_WRITE,
                       MAP_SHARED, fd, 0);
    const int saved = errno;
    ::close(fd);
    if (map == MAP_FAILED) {
        if (err != nullptr) *err = "mmap-failed:" + std::to_string(saved);
        return false;
    }
    auto* ring = static_cast<ipc::CyberSpmcBroadcastRing*>(map);
    const int cid = ring->attach_consumer(static_cast<uint32_t>(kind));
    if (cid < 0) {
        ::munmap(map, sizeof(ipc::CyberSpmcBroadcastRing));
        if (err != nullptr) *err = "consumers-exhausted";
        return false;
    }
    ring_  = ring;
    addr_  = map;
    bytes_ = sizeof(ipc::CyberSpmcBroadcastRing);
    cid_   = cid;
    path_  = fabric_path;
    return true;
}

void FabricConsumer::detach() noexcept {
    if (ring_ != nullptr && cid_ >= 0) (void)ring_->detach_consumer(cid_);
    if (addr_ != nullptr) ::munmap(addr_, bytes_);
    ring_  = nullptr;
    addr_  = nullptr;
    bytes_ = 0;
    cid_   = -1;
    path_.clear();
}

void FabricConsumer::seek_recent() noexcept {
    if (!attached()) return;
    const uint64_t head = ring_->head.load(std::memory_order_acquire);
    const uint64_t oldest =
        head >= ipc::kFabricRingSlots ? head - (ipc::kFabricRingSlots - 1u) : 0u;
    /* Our own cursor line only: the producer head and sibling cursors are
     * never written by a consumer. */
    ring_->consumers[cid_].tail.store(oldest, std::memory_order_release);
}

bool FabricConsumer::poll(ipc::FabricFrame64* out) noexcept {
    if (!attached() || out == nullptr) return false;
    return ring_->poll_consumer(cid_, out);
}

uint64_t FabricConsumer::drain(ipc::FabricFrame64* latest, uint64_t max_frames) noexcept {
    if (!attached()) return 0;
    uint64_t received = 0;
    ipc::FabricFrame64 frame{};
    while (received < max_frames && ring_->poll_consumer(cid_, &frame)) {
        if (latest != nullptr) *latest = frame;
        ++received;
    }
    return received;
}

uint32_t FabricConsumer::client_kind() const noexcept {
    return ring_ != nullptr && cid_ >= 0 ? ring_->consumer_kind(cid_) : 0u;
}

uint64_t FabricConsumer::head_seq() const noexcept {
    return ring_ != nullptr ? ring_->head_seq() : 0u;
}

uint64_t FabricConsumer::tail() const noexcept {
    return ring_ != nullptr && cid_ >= 0 ? ring_->consumer_tail(cid_) : 0u;
}

uint64_t FabricConsumer::dropped() const noexcept {
    return ring_ != nullptr && cid_ >= 0 ? ring_->consumer_dropped(cid_) : 0u;
}

FabricTelemetryView read_fabric_telemetry(const std::string& fabric_path,
                                          ipc::FabricClientKind kind) {
    FabricTelemetryView view;
    view.path = fabric_path;
    view.client_kind = static_cast<uint32_t>(kind);
    FabricConsumer consumer;
    std::string why;
    if (!consumer.attach(fabric_path, kind, &why)) {
        view.state = "NODATA:fabric:" + (why.empty() ? std::string("attach-failed") : why);
        return view;
    }
    consumer.seek_recent();
    ipc::FabricFrame64 latest{};
    const uint64_t received = consumer.drain(&latest, ipc::kFabricRingSlots);
    view.head_seq         = consumer.head_seq();
    view.consumer_tail    = consumer.tail();
    view.dropped_overruns = consumer.dropped();
    view.frames_received  = received;
    if (received == 0) {
        view.state = "NODATA:fabric:no-frame";
        return view;
    }
    view.state        = "LIVE";
    view.latest_valid = true;
    view.latest       = latest;
    return view;
}

SnapshotOverrides snapshot_overrides_from_args(int argc, const char* const* argv) {
    SnapshotOverrides o;
    if (argv == nullptr) return o;
    auto take = [&](int& i, std::string_view inline_value, std::string& dst) {
        if (!inline_value.empty()) {
            dst = std::string(inline_value);
            return;
        }
        if (i + 1 >= argc || argv[i + 1] == nullptr) return;
        dst = argv[i + 1];
        ++i;
    };
    for (int i = 1; i < argc; ++i) {
        if (argv[i] == nullptr) continue;
        const std::string_view arg = argv[i];
        const std::size_t eq = arg.find('=');
        const std::string_view name = arg.substr(0, eq);
        const std::string_view value = eq == std::string_view::npos ? std::string_view{}
                                                                   : arg.substr(eq + 1);
        if (name == "--db") {
            take(i, value, o.receipts_db);
        } else if (name == "--workspace-db") {
            take(i, value, o.kg_db);
        } else if (name == "--mag-db") {
            take(i, value, o.mag_db);
        } else if (name == "--meta-store") {
            take(i, value, o.goals_db);
        } else if (name == "--architecture-root") {
            take(i, value, o.architecture_root);
        } else if (name == "--context-epoch-db") {
            take(i, value, o.context_epoch_db);
        } else if (name == "--ingest-db") {
            take(i, value, o.ingest_db);
        } else if (name == "--model-runs-db") {
            take(i, value, o.model_runs_db);
        } else if (name == "--tunables-tsv") {
            take(i, value, o.tunables_tsv);
        } else if (name == "--providers-toml") {
            take(i, value, o.providers_toml);
        } else if (name == "--telemetry-ring") {
            take(i, value, o.telemetry_ring);
        }
    }
    return o;
}

bool write_snapshot_with_defaults(const std::string& repo_root,
                                  const std::string& out_path,
                                  const SnapshotOverrides& overrides,
                                  std::string* err) {
    if (err != nullptr) err->clear();
    if (repo_root.empty()) {
        if (err != nullptr) *err = "NODATA:producer:empty-repo-root";
        return false;
    }

    SnapshotSource src;
    src.kg_db            = resolve_workspace_db(repo_root);
    src.mag_db           = src.kg_db;
    src.receipts_db      = join_path(repo_root, "build/cyberd_control.db");
    src.context_epoch_db = join_path(repo_root, ".cyber/context_epochs.db");
    src.ingest_db        = join_path(repo_root, ".cyber/memory/agent_memory.db");
    src.goals_db         = join_path(repo_root, ".cyber/goals.db");
    src.model_runs_db    = join_path(repo_root, ".cyber/model_runs.db");
    src.tunables_tsv     = join_path(repo_root, ".cyber/tunables.tsv");
    src.providers_toml   = join_path(repo_root, "config/providers.toml");

    /* Active CLI overrides win over the resolved defaults; an empty field
     * means "not supplied" and keeps the default. */
    if (!overrides.kg_db.empty()) {
        src.kg_db = overrides.kg_db;
        if (overrides.mag_db.empty()) src.mag_db = overrides.kg_db;
    }
    if (!overrides.mag_db.empty())           src.mag_db = overrides.mag_db;
    if (!overrides.receipts_db.empty())      src.receipts_db = overrides.receipts_db;
    if (!overrides.context_epoch_db.empty()) src.context_epoch_db = overrides.context_epoch_db;
    if (!overrides.ingest_db.empty())        src.ingest_db = overrides.ingest_db;
    if (!overrides.goals_db.empty())         src.goals_db = overrides.goals_db;
    if (!overrides.model_runs_db.empty())    src.model_runs_db = overrides.model_runs_db;
    if (!overrides.tunables_tsv.empty())     src.tunables_tsv = overrides.tunables_tsv;
    if (!overrides.providers_toml.empty())   src.providers_toml = overrides.providers_toml;
    src.architecture_root = overrides.architecture_root;

    CockpitSnapshot snap;
    std::string read_err;
    bool readable = read_snapshot(src, &snap, &read_err);

    /* Append the read-only telemetry view (U35 SPMC fabric when present, else
     * the legacy SPSC flight recorder) and re-seal the snapshot digest so the
     * sha256 still matches the serialized payload. */
    bool telemetry_any = false;
    read_telemetry(overrides.telemetry_ring.empty()
                       ? telemetry_ring_path(repo_root)
                       : overrides.telemetry_ring,
                   snap, telemetry_any);
    if (telemetry_any) readable = true;
    std::sort(snap.nodata.begin(), snap.nodata.end());
    snap.nodata.erase(std::unique(snap.nodata.begin(), snap.nodata.end()), snap.nodata.end());
    snap.sha256 = cyber::core::sha256_hex(to_json_impl(snap, false));

    std::string write_err;
    if (!write_snapshot_atomic(snap, out_path, &write_err)) {
        if (err != nullptr) *err = write_err;
        return false;
    }
    if (!readable && err != nullptr) *err = read_err;
    return true;
}

bool write_snapshot_with_defaults(const std::string& repo_root,
                                  const std::string& out_path,
                                  std::string* err) {
    return write_snapshot_with_defaults(repo_root, out_path, SnapshotOverrides{}, err);
}

} // namespace cyber::bridge
