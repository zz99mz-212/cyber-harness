#include "cyber/mag_builder.hpp"

#include "cyber/json_lite.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <filesystem>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace cyber::arch {
namespace {

using cyber::sqlite::Api;

constexpr const char* kNodataDb = "NODATA:workspace-db-unavailable";
constexpr const char* kNodataSchema = "NODATA:workspace-db-schema";

/* RAII around the dynamically loaded SQLite API (dlopen, no link dependency). */
struct DbHandle {
    sqlite3* db = nullptr;
    DbHandle() = default;
    ~DbHandle() {
        if (db != nullptr) Api::get().close_v2(db);
    }
    DbHandle(const DbHandle&) = delete;
    DbHandle& operator=(const DbHandle&) = delete;
};

struct Statement {
    sqlite3_stmt* st = nullptr;
    Statement() = default;
    ~Statement() {
        if (st != nullptr) Api::get().finalize(st);
    }
    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;
};

std::string col_text(sqlite3_stmt* s, int c) {
    const unsigned char* t = Api::get().column_text(s, c);
    if (t == nullptr) return {};
    const int n = Api::get().column_bytes(s, c);
    return std::string(reinterpret_cast<const char*>(t), static_cast<std::size_t>(n));
}

bool open_readonly(const std::string& path, DbHandle& out) {
    sqlite3* raw = nullptr;
    const int rc = Api::get().open_v2(path.c_str(), &raw, SQLITE_OPEN_READONLY,
                                     nullptr);
    if (rc != SQLITE_OK) {
        if (raw != nullptr) Api::get().close_v2(raw);
        return false;
    }
    out.db = raw;
    return true;
}

bool prepare(sqlite3* db, const char* sql, Statement& out) {
    sqlite3_stmt* st = nullptr;
    if (Api::get().prepare_v2(db, sql, -1, &st, nullptr) != SQLITE_OK) {
        if (st != nullptr) Api::get().finalize(st);
        return false;
    }
    out.st = st;
    return true;
}

bool file_exists(const std::string& root, const std::string& rel) {
    if (root.empty() || rel.empty()) return false;
    std::error_code ec;
    const std::filesystem::path p = std::filesystem::path(root) / rel;
    const bool ok = std::filesystem::exists(p, ec);
    return ok && !ec;
}

void set_evidence(Node& n, bool observed, std::string_view nodata_reason) {
    if (observed) {
        n.evidence = EvidenceState::Observed;
        n.evidence_reason.clear();
        n.attrs["evidence_state"] = "Observed";
    } else {
        n.evidence = EvidenceState::NoData;
        n.evidence_reason = std::string(nodata_reason);
        n.attrs["evidence_state"] = "NoData";
    }
}

/* Documented mapping of workspace-index `symbols.kind` values to MAG node
 * kinds. `index_kind` is always preserved in attrs so a granular node can be
 * traced back to the row that produced it. A kind not listed here is NOT
 * dropped: it becomes a typed NODATA Symbol node carrying
 * `NODATA:symbol-kind:<kind>`. */
bool symbol_kind_map(std::string_view k, NodeKind& out) {
    struct Row { const char* index_kind; NodeKind mag_kind; };
    static const Row kRows[] = {
        {"function", NodeKind::Function},    {"method", NodeKind::Function},
        {"pinvoke", NodeKind::Function},     {"module", NodeKind::Module},
        {"import", NodeKind::Module},        {"include", NodeKind::Module},
        {"build_target", NodeKind::Module},  {"class", NodeKind::Class},
        {"type", NodeKind::Class},           {"struct", NodeKind::Struct},
        {"record", NodeKind::Struct},        {"interface", NodeKind::Trait},
        {"trait", NodeKind::Trait},          {"enum", NodeKind::Enum},
        {"property", NodeKind::Field},       {"field", NodeKind::Field},
        {"namespace", NodeKind::Namespace},  {"macro", NodeKind::Macro},
        {"sql_table", NodeKind::Table},      {"table", NodeKind::Table},
        {"route", NodeKind::Route},          {"config_key", NodeKind::ConfigKey},
        {"xaml_binding", NodeKind::ConfigKey},
        {"test_oracle", NodeKind::Test},
    };
    for (const Row& r : kRows) {
        if (k == r.index_kind) { out = r.mag_kind; return true; }
    }
    return false;
}

bool is_symbol_kind(NodeKind k) noexcept {
    switch (k) {
        case NodeKind::Symbol:
        case NodeKind::Class:
        case NodeKind::Function:
        case NodeKind::Field:
        case NodeKind::Namespace:
        case NodeKind::Module:
        case NodeKind::Macro:
        case NodeKind::Enum:
        case NodeKind::Struct:
        case NodeKind::Trait:
        case NodeKind::Table:
        case NodeKind::Route:
        case NodeKind::ConfigKey:
        case NodeKind::Test:
            return true;
        default:
            return false;
    }
}

} // namespace

MagBuildStats summarize(const MacroArchGraph& g) {
    MagBuildStats s;
    for (const Node* n : g.nodes()) {
        if (n->kind == NodeKind::Component) {
            ++s.repos;
        } else if (n->kind == NodeKind::SourceUnit) {
            ++s.files;
        } else if (is_symbol_kind(n->kind)) {
            ++s.symbols;
        }
    }
    s.edges = g.edge_count();
    return s;
}

std::string normalize_root(const std::string& p) {
    if (p.empty()) return {};
    std::error_code ec;
    // weakly_canonical resolves every symlink on the existing prefix (so a
    // repo addressed through a link compares equal to its real path) and still
    // normalizes a not-yet-existing suffix instead of failing.
    const std::filesystem::path canonical = std::filesystem::weakly_canonical(p, ec);
    std::string s = (ec ? std::filesystem::path(p).lexically_normal() : canonical).string();
    while (s.size() > 1 && s.back() == '/') s.pop_back();
    return s;
}

/* A single-quoted SQL text literal; identifiers are never interpolated raw. */
std::string sql_quote(std::string_view text) {
    std::string out;
    out.reserve(text.size() + 2);
    out.push_back('\'');
    for (char c : text) {
        if (c == '\'') out.push_back('\'');
        out.push_back(c);
    }
    out.push_back('\'');
    return out;
}

struct ArchTag {
    const char* plane = "";
    const char* plan  = "";
};

/* The master plane/plan crosswalk for this repository's own source tree.
 * Only nodes from `architecture_root` are tagged - an indexed third-party repo
 * keeps empty plane/plan rather than being mapped onto our architecture. */
ArchTag tag_for_path(const std::string& rel) {
    struct Rule {
        const char* prefix;
        const char* plane;
        const char* plan;
    };
    static const Rule kRules[] = {
        {"src/adapter/workspace", "L0", "19"},
        {"src/adapter/", "L0", "01"},
        {"src/core/", "L1", "03"},
        {"src/storage/", "L1", "03"},
        {"src/control/", "L2", "02"},
        {"src/kg/", "L3", "04"},
        {"src/cognitive/", "L3", "04"},
        {"src/fleet/", "L4", "05"},
        {"src/fortress/", "L5", "06"},
        {"src/metrology/", "L5", "07"},
        {"src/sandbox/", "L5", "07"},
        {"src/license/", "L6", "10"},
        {"src/net_search/", "L6", "08"},
        {"src/upgrade/", "L7", "09"},
        {"src/surfaces/", "L8", "23"},
        {"gui/", "L9", "10"},
        {"plans/", "L10", "00"},
    };
    for (const Rule& r : kRules) {
        if (rel.rfind(r.prefix, 0) == 0) return ArchTag{r.plane, r.plan};
    }
    return ArchTag{};
}

bool build_mag_from_workspace_db(const std::string& db_path, MacroArchGraph& out,
                                 MagBuildStats* stats, std::string* err,
                                 size_t max_symbols,
                                 const std::string& architecture_root) {
    MagBuildStats local;

    std::set<std::string, std::less<>> unmapped_kinds;
    std::size_t edge_endpoint_missing = 0;

    const auto fail = [&](const char* nodata, std::string message) {
        local.nodata_reason = nodata;
        if (stats != nullptr) *stats = local;
        if (err != nullptr) *err = std::move(message);
        return false;
    };

    {
        std::error_code ec;
        if (!std::filesystem::exists(db_path, ec) || ec) return fail(kNodataDb, kNodataDb);
    }

    DbHandle db;
    if (!open_readonly(db_path, db)) return fail(kNodataDb, kNodataDb);

    // Build into a local graph: a failure must never publish a partial graph.
    MacroArchGraph g;
    std::map<std::string, std::string> repo_roots;   // repo_uid -> root_path
    std::map<std::string, bool>       file_present;  // file id   -> exists on disk
    const std::string arch_root = normalize_root(architecture_root);
    std::map<std::string, bool>       arch_repos;    // repo_uid -> belongs to architecture_root
    std::map<std::string, bool>       external_repos; // repo_uid -> indexed elsewhere

    /* Per-repo mass, so every workspace repo is visible as a component even
     * when the symbol sample is bounded. Missing tables simply omit the attrs. */
    std::map<std::string, uint64_t> file_counts;
    std::map<std::string, uint64_t> symbol_counts;
    std::map<std::string, std::map<std::string, uint64_t>> language_counts;
    {
        Statement st;
        if (prepare(db.db, "SELECT repo_uid, COUNT(*) FROM files GROUP BY repo_uid", st)) {
            while (Api::get().step(st.st) == SQLITE_ROW) {
                file_counts[col_text(st.st, 0)] = std::stoull(col_text(st.st, 1));
            }
        }
        Statement st2;
        if (prepare(db.db, "SELECT repo_uid, COUNT(*) FROM symbols GROUP BY repo_uid", st2)) {
            while (Api::get().step(st2.st) == SQLITE_ROW) {
                symbol_counts[col_text(st2.st, 0)] = std::stoull(col_text(st2.st, 1));
            }
        }
        Statement st3;
        if (prepare(db.db, "SELECT repo_uid, language, COUNT(*) FROM files GROUP BY repo_uid, language",
                    st3)) {
            while (Api::get().step(st3.st) == SQLITE_ROW) {
                language_counts[col_text(st3.st, 0)][col_text(st3.st, 1)] =
                    std::stoull(col_text(st3.st, 2));
            }
        }
    }

    /* ---------------------------------------------------------------- repos */
    {
        Statement st;
        if (!prepare(db.db, "SELECT repo_uid, root_path FROM repos ORDER BY repo_uid", st)) {
            return fail(kNodataSchema, kNodataSchema);
        }
        int rc = 0;
        while ((rc = Api::get().step(st.st)) == SQLITE_ROW) {
            const std::string uid = col_text(st.st, 0);
            const std::string root = col_text(st.st, 1);
            if (uid.empty()) {
                ++local.skipped;
                continue;
            }
            const bool in_scope = arch_root.empty() || normalize_root(root) == arch_root;
            if (!in_scope) {
                /* Other workspace repos are summarized as external Components:
                 * they stay out of this project's file/symbol projection (and
                 * never inherit our plane/plan tags) but their mass and the
                 * cross-repo capability edges to us remain visible. */
                external_repos[uid] = true;
                Node n;
                n.id = "repo:" + uid;
                n.name = uid;
                n.kind = NodeKind::Component;
                set_evidence(n, true, {});
                n.attrs["repo_uid"] = uid;
                n.attrs["root_path"] = root;
                n.attrs["scope"] = "external";
                if (auto fc = file_counts.find(uid); fc != file_counts.end()) {
                    n.attrs["files"] = std::to_string(fc->second);
                }
                if (auto sc = symbol_counts.find(uid); sc != symbol_counts.end()) {
                    n.attrs["symbols"] = std::to_string(sc->second);
                }
                if (auto lc = language_counts.find(uid); lc != language_counts.end()) {
                    for (const auto& [language, count] : lc->second) {
                        if (language.empty()) continue;
                        n.attrs["language." + language] = std::to_string(count);
                    }
                }
                if (g.add_node(std::move(n))) {
                    ++local.repos;
                } else {
                    ++local.skipped;
                }
                continue;
            }
            repo_roots.emplace(uid, root);
            if (!arch_root.empty()) arch_repos[uid] = true;
            Node n;
            n.id = "repo:" + uid;
            n.name = uid;
            n.kind = NodeKind::Component;
            set_evidence(n, true, {});
            n.attrs["repo_uid"] = uid;
            n.attrs["root_path"] = root;
            if (auto fc = file_counts.find(uid); fc != file_counts.end()) {
                n.attrs["files"] = std::to_string(fc->second);
            }
            if (auto sc = symbol_counts.find(uid); sc != symbol_counts.end()) {
                n.attrs["symbols"] = std::to_string(sc->second);
            }
            if (g.add_node(std::move(n))) {
                ++local.repos;
            } else {
                ++local.skipped;
            }
        }
        if (rc != SQLITE_DONE) return fail(kNodataSchema, kNodataSchema);
    }

    /* The in-scope repo set, pushed into SQL: the row loops would skip the
     * same rows anyway, but a filtered scan avoids sorting the whole
     * workspace index for one project's architecture. An empty set is
     * `WHERE 0`, never an unfiltered scan. */
    std::string repo_filter;
    if (repo_roots.empty()) {
        repo_filter = " WHERE 0";
    } else {
        repo_filter = " WHERE repo_uid IN (";
        bool first = true;
        for (const auto& entry : repo_roots) {
            if (!first) repo_filter += ',';
            repo_filter += sql_quote(entry.first);
            first = false;
        }
        repo_filter += ")";
    }

    /* Symbol uids actually projected into the graph: the edge scan is pushed
     * down onto them so unrelated workspace edges are never materialized. */
    std::vector<std::string> included_symbols;

    /* ---------------------------------------------------------------- files */
    {
        Statement st;
        if (!prepare(db.db,
                     ("SELECT repo_uid, rel_path, language, parse_state FROM files" + repo_filter +
                      " ORDER BY repo_uid, rel_path")
                         .c_str(),
                     st)) {
            return fail(kNodataSchema, kNodataSchema);
        }
        int rc = 0;
        while ((rc = Api::get().step(st.st)) == SQLITE_ROW) {
            const std::string repo = col_text(st.st, 0);
            const std::string rel = col_text(st.st, 1);
            const std::string language = col_text(st.st, 2);
            const std::string parse_state = col_text(st.st, 3);
            if (repo.empty() || rel.empty()) {
                ++local.skipped;
                continue;
            }
            if (repo_roots.find(repo) == repo_roots.end()) continue;
            const std::string id = "file:" + repo + ":" + rel;
            const auto root_it = repo_roots.find(repo);
            const bool have_root = root_it != repo_roots.end();
            const bool present = have_root && file_exists(root_it->second, rel);
            file_present[id] = present;

            Node n;
            n.id = id;
            n.name = rel;
            n.kind = NodeKind::SourceUnit;
            if (present) {
                /* A row on disk is not a parsed unit: the index records why a
                 * file has no symbols ("NODATA:no-parser", oversize, sparse,
                 * binary...). Presenting it as Observed would claim an
                 * architecture view the harness never built. */
                if (parse_state.rfind("NODATA", 0) == 0) {
                    set_evidence(n, false, parse_state);
                } else {
                    set_evidence(n, true, {});
                }
            } else if (!have_root) {
                set_evidence(n, false, "NODATA:repo-root-missing");
            } else {
                set_evidence(n, false, "NODATA:file-missing");
            }
            n.attrs["rel_path"] = rel;
            n.attrs["language"] = language;
            n.attrs["repo_uid"] = repo;
            if (arch_repos.count(repo) != 0) {
                const ArchTag tag = tag_for_path(rel);
                n.master_plane = tag.plane;
                n.owning_plan = tag.plan;
            }
            if (!g.add_node(std::move(n))) {
                ++local.skipped;
                continue;
            }
            ++local.files;

            if (have_root) {
                Edge e;
                e.from = "repo:" + repo;
                e.to = id;
                e.kind = EdgeKind::Owns;
                if (g.add_edge(std::move(e))) {
                    ++local.edges;
                } else {
                    ++local.skipped;
                }
            }
        }
        if (rc != SQLITE_DONE) return fail(kNodataSchema, kNodataSchema);
    }

    /* -------------------------------------------------------------- symbols */
    {
        Statement st;
        std::string symbol_sql =
            "SELECT symbol_uid, repo_uid, file, qname, kind, language FROM symbols" +
            repo_filter + " ORDER BY repo_uid, symbol_uid";
        if (max_symbols > 0 && !repo_roots.empty()) {
            /* Fair sample: every repo keeps its head symbols instead of one
             * repo consuming the whole global cap. */
            const size_t per_repo =
                std::max<size_t>(1, max_symbols / repo_roots.size());
            symbol_sql =
                "SELECT symbol_uid, repo_uid, file, qname, kind, language FROM ("
                "SELECT symbol_uid, repo_uid, file, qname, kind, language, "
                "ROW_NUMBER() OVER (PARTITION BY repo_uid ORDER BY symbol_uid) AS rn "
                "FROM symbols" + repo_filter + ") WHERE rn <= " + std::to_string(per_repo) +
                " ORDER BY repo_uid, symbol_uid";
        }
        if (!prepare(db.db, symbol_sql.c_str(), st)) {
            return fail(kNodataSchema, kNodataSchema);
        }
        int rc = 0;
        while ((rc = Api::get().step(st.st)) == SQLITE_ROW) {
            const std::string uid = col_text(st.st, 0);
            const std::string repo = col_text(st.st, 1);
            const std::string rel = col_text(st.st, 2);
            const std::string qname = col_text(st.st, 3);
            const std::string kind = col_text(st.st, 4);
            const std::string language = col_text(st.st, 5);
            if (uid.empty()) {
                ++local.skipped;
                continue;
            }
            if (repo_roots.find(repo) == repo_roots.end()) continue;
            const std::string file_id = "file:" + repo + ":" + rel;
            const auto fp = file_present.find(file_id);
            const bool present = fp != file_present.end() && fp->second;

            Node n;
            n.id = "sym:" + uid;
            n.name = qname.empty() ? uid : qname;
            NodeKind mag_kind = NodeKind::Symbol;
            const bool mapped = symbol_kind_map(kind, mag_kind);
            n.kind = mapped ? mag_kind : NodeKind::Symbol;
            if (!mapped) {
                /* An unmapped index kind is a typed absence, never a silent
                 * drop: the node survives with a NODATA reason. */
                const std::string label = kind.empty() ? std::string("<empty>") : kind;
                set_evidence(n, false, "NODATA:symbol-kind:" + label);
                unmapped_kinds.insert(label);
            } else if (present) {
                set_evidence(n, true, {});
            } else if (fp == file_present.end()) {
                set_evidence(n, false, "NODATA:source-unit-missing");
            } else {
                set_evidence(n, false, "NODATA:file-missing");
            }
            n.attrs["qname"] = qname;
            n.attrs["index_kind"] = kind;
            n.attrs["mag_kind"] = node_kind_name(n.kind);
            n.attrs["language"] = language;
            n.attrs["repo_uid"] = repo;
            n.attrs["rel_path"] = rel;
            if (arch_repos.count(repo) != 0) {
                const ArchTag tag = tag_for_path(rel);
                n.master_plane = tag.plane;
                n.owning_plan = tag.plan;
            }
            if (!g.add_node(std::move(n))) {
                ++local.skipped;
                continue;
            }
            ++local.symbols;
            included_symbols.push_back(uid);

            if (g.node(file_id) != nullptr) {
                Edge e;
                e.from = file_id;
                e.to = "sym:" + uid;
                e.kind = EdgeKind::Implements;
                if (g.add_edge(std::move(e))) {
                    ++local.edges;
                } else {
                    ++local.skipped;
                }
            }
        }
        if (rc != SQLITE_DONE) return fail(kNodataSchema, kNodataSchema);
    }

    /* ---------------------------------------------------------------- edges */
    /* Only edges whose source symbol was actually projected can become a MAG
     * edge, so the filter is pushed into SQL (chunked to keep the statement
     * bounded) instead of scanning and discarding the whole workspace. */
    constexpr std::size_t kEdgeUidChunk = 256;
    for (std::size_t base = 0; base < included_symbols.size(); base += kEdgeUidChunk) {
        const std::size_t end = std::min(included_symbols.size(), base + kEdgeUidChunk);
        std::string edge_sql =
            "SELECT from_uid, to_uid, relation, confidence, evidence FROM edges WHERE from_uid IN (";
        for (std::size_t i = base; i < end; ++i) {
            if (i != base) edge_sql += ',';
            edge_sql += sql_quote(included_symbols[i]);
        }
        edge_sql += ") ORDER BY from_uid, to_uid, relation";
        Statement st;
        if (!prepare(db.db, edge_sql.c_str(), st)) {
            return fail(kNodataSchema, kNodataSchema);
        }
        int rc = 0;
        while ((rc = Api::get().step(st.st)) == SQLITE_ROW) {
            const std::string from_uid = col_text(st.st, 0);
            const std::string to_uid = col_text(st.st, 1);
            const std::string relation = col_text(st.st, 2);
            const std::string confidence = col_text(st.st, 3);
            const std::string evidence = col_text(st.st, 4);
            const std::string from = "sym:" + from_uid;
            const std::string to = "sym:" + to_uid;
            if (from_uid.empty() || to_uid.empty() || from == to ||
                g.node(from) == nullptr || g.node(to) == nullptr) {
                if (!from_uid.empty() && !to_uid.empty()) ++edge_endpoint_missing;
                ++local.skipped;
                continue;
            }
            Edge e;
            e.from = from;
            e.to = to;
            e.kind = EdgeKind::DependsOn;
            e.attrs["relation"] = relation;
            e.attrs["confidence"] = confidence;
            e.attrs["evidence"] = evidence;
            if (g.add_edge(std::move(e))) {
                ++local.edges;
            } else {
                ++local.skipped;
            }
        }
        if (rc != SQLITE_DONE) return fail(kNodataSchema, kNodataSchema);
    }

    /* Cross-repo capability edges. A symbol edge whose endpoints live in two
     * different repos becomes one Component -> Component dependency. The join
     * only runs when external summary nodes exist: the in-scope graph already
     * carries its own symbol edges. */
    if (!external_repos.empty()) {
        Statement st;
        if (prepare(db.db,
                    "SELECT a.repo_uid, b.repo_uid, COUNT(*) FROM edges e "
                    "JOIN symbols a ON a.symbol_uid = e.from_uid "
                    "JOIN symbols b ON b.symbol_uid = e.to_uid "
                    "WHERE a.repo_uid <> b.repo_uid "
                    "GROUP BY a.repo_uid, b.repo_uid ORDER BY a.repo_uid, b.repo_uid",
                    st)) {
            while (Api::get().step(st.st) == SQLITE_ROW) {
                const std::string from_repo = col_text(st.st, 0);
                const std::string to_repo = col_text(st.st, 1);
                const std::string symbol_edges = col_text(st.st, 2);
                if (external_repos.count(from_repo) == 0 &&
                    external_repos.count(to_repo) == 0) {
                    continue;
                }
                const std::string from = "repo:" + from_repo;
                const std::string to = "repo:" + to_repo;
                if (g.node(from) == nullptr || g.node(to) == nullptr) continue;
                Edge e;
                e.from = from;
                e.to = to;
                e.kind = EdgeKind::DependsOn;
                e.attrs["relation"] = "cross_repo_capability";
                e.attrs["symbol_edges"] = symbol_edges;
                if (g.add_edge(std::move(e))) {
                    ++local.edges;
                } else {
                    ++local.skipped;
                }
            }
        }
    }

    if (!unmapped_kinds.empty() || edge_endpoint_missing > 0) {
        std::string reason = "NODATA:mag-partial";
        if (!unmapped_kinds.empty()) {
            reason += ":unmapped-symbol-kinds=";
            bool first = true;
            for (const std::string& k : unmapped_kinds) {
                if (!first) reason += ",";
                reason += k;
                first = false;
            }
        }
        if (edge_endpoint_missing > 0) {
            reason += ":edge-endpoints-absent=" + std::to_string(edge_endpoint_missing);
        }
        local.nodata_reason = std::move(reason);
    }

    out = std::move(g);
    if (stats != nullptr) *stats = local;
    if (err != nullptr) err->clear();
    return true;
}

/* ============================================================================
 * Self-index parity
 * ========================================================================== */

namespace {

std::string parity_nodata(const MagBuildStats& stats, const std::string& err) {
    if (!stats.nodata_reason.empty()) return stats.nodata_reason;
    if (!err.empty()) return err;
    return "NODATA:mag-build-failed";
}

void collect_parity_diff(const MacroArchGraph& a, const MacroArchGraph& b, MagParity& out) {
    constexpr std::size_t kMaxDiff = 16;
    std::set<std::string, std::less<>> an;
    std::set<std::string, std::less<>> bn;
    for (const Node* n : a.nodes()) an.insert(n->id);
    for (const Node* n : b.nodes()) bn.insert(n->id);
    for (const std::string& id : an) {
        if (out.only_incremental.size() >= kMaxDiff) break;
        if (!bn.contains(id)) out.only_incremental.push_back("node:" + id);
    }
    for (const std::string& id : bn) {
        if (out.only_full.size() >= kMaxDiff) break;
        if (!an.contains(id)) out.only_full.push_back("node:" + id);
    }
    std::set<std::string, std::less<>> ae;
    std::set<std::string, std::less<>> be;
    const auto label = [](const Edge& e) {
        return e.from + "->" + e.to + "(" + to_string(e.kind) + ")";
    };
    for (const Edge* e : a.edges()) ae.insert(label(*e));
    for (const Edge* e : b.edges()) be.insert(label(*e));
    for (const std::string& l : ae) {
        if (out.only_incremental.size() >= kMaxDiff) break;
        if (!be.contains(l)) out.only_incremental.push_back("edge:" + l);
    }
    for (const std::string& l : be) {
        if (out.only_full.size() >= kMaxDiff) break;
        if (!ae.contains(l)) out.only_full.push_back("edge:" + l);
    }
}

json::Value parity_string(std::string_view s) {
    json::Value v;
    v.kind = json::Value::Kind::String;
    v.text = std::string(s);
    return v;
}

json::Value parity_bool(bool b) {
    json::Value v;
    v.kind = json::Value::Kind::Bool;
    v.boolean = b;
    return v;
}

json::Value parity_number(std::size_t n) {
    json::Value v;
    v.kind = json::Value::Kind::Number;
    v.literal = std::to_string(n);
    v.number = static_cast<double>(n);
    return v;
}

json::Value parity_strings(const std::vector<std::string>& items) {
    json::Value v;
    v.kind = json::Value::Kind::Array;
    for (const std::string& s : items) v.items.push_back(parity_string(s));
    return v;
}

} // namespace

MagParity check_mag_parity(const std::string& incremental_db,
                           const std::string& full_rebuild_db,
                           std::size_t max_symbols,
                           const std::string& architecture_root) {
    MagParity p;
    MacroArchGraph inc;
    MacroArchGraph full;
    MagBuildStats inc_stats;
    MagBuildStats full_stats;
    std::string inc_err;
    std::string full_err;
    if (!build_mag_from_workspace_db(incremental_db, inc, &inc_stats, &inc_err, max_symbols,
                                     architecture_root)) {
        p.nodata_reason = "NODATA:incremental:" + parity_nodata(inc_stats, inc_err);
        return p;
    }
    if (!build_mag_from_workspace_db(full_rebuild_db, full, &full_stats, &full_err, max_symbols,
                                     architecture_root)) {
        p.nodata_reason = "NODATA:full-rebuild:" + parity_nodata(full_stats, full_err);
        return p;
    }
    p.checked = true;
    p.incremental_sha256 = inc.canonical_sha256();
    p.full_sha256 = full.canonical_sha256();
    p.incremental_nodes = inc.node_count();
    p.full_nodes = full.node_count();
    p.incremental_edges = inc.edge_count();
    p.full_edges = full.edge_count();
    p.equal = inc == full && p.incremental_sha256 == p.full_sha256;
    if (!p.equal) collect_parity_diff(inc, full, p);
    return p;
}

std::string MagParity::to_json() const {
    json::Value obj;
    obj.kind = json::Value::Kind::Object;
    const auto add = [&obj](std::string_view key, json::Value v) {
        obj.fields.emplace_back(std::string(key), std::move(v));
    };
    add("checked", parity_bool(checked));
    add("equal", parity_bool(equal));
    add("incremental_sha256", parity_string(incremental_sha256));
    add("full_sha256", parity_string(full_sha256));
    add("nodata_reason", parity_string(nodata_reason));
    add("incremental_nodes", parity_number(incremental_nodes));
    add("full_nodes", parity_number(full_nodes));
    add("incremental_edges", parity_number(incremental_edges));
    add("full_edges", parity_number(full_edges));
    add("only_incremental", parity_strings(only_incremental));
    add("only_full", parity_strings(only_full));
    std::string out;
    if (!json::serialize(obj, &out)) out.clear();
    return out;
}

} // namespace cyber::arch
