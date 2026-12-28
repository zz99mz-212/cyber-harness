#include "cyber/research_brief.hpp"

#include "cyber/core.hpp"
#include "cyber/pipeline_templates.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace cyber::research {
namespace {

namespace fs = std::filesystem;
using cyber::sqlite::Api;

/* Collectors gather up to this many rows per kind and let finalize() apply the
 * caller's configured cap.  That way the truncation marker can report an exact
 * dropped count instead of stopping early and hiding the overflow. */
constexpr std::size_t kHardCollect = 4096;

/* ============================================================================
 * 1. Small deterministic text helpers
 * ========================================================================== */

std::string trim(std::string_view s) {
    std::size_t b = 0;
    std::size_t e = s.size();
    while (b < e && std::isspace(static_cast<unsigned char>(s[b])) != 0) ++b;
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1])) != 0) --e;
    return std::string(s.substr(b, e - b));
}

std::string lower(std::string_view s) {
    std::string out(s);
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

bool contains_ci(std::string_view haystack, std::string_view needle) {
    if (needle.empty()) return false;
    return lower(haystack).find(lower(needle)) != std::string::npos;
}

std::string basename_of(std::string_view path) {
    const std::size_t pos = path.find_last_of('/');
    return std::string(pos == std::string_view::npos ? path : path.substr(pos + 1));
}

std::string stem_of(std::string_view path) {
    std::string base = basename_of(path);
    const std::size_t dot = base.find_last_of('.');
    return dot == std::string::npos ? base : base.substr(0, dot);
}

std::string truncate(std::string_view s, std::size_t max) {
    std::string t = trim(s);
    if (t.size() <= max) return t;
    return t.substr(0, max) + "...";
}

std::string sha(std::string_view s) { return cyber::core::sha256_hex(s); }

std::string rel_or_abs(const fs::path& p) {
    std::error_code ec;
    const fs::path cwd = fs::current_path(ec);
    if (ec) return p.string();
    const fs::path rel = fs::relative(p, cwd, ec);
    if (ec || rel.empty()) return p.string();
    return rel.string();
}

bool read_file_bounded(const fs::path& path, std::size_t max_bytes, std::string* out) {
    std::error_code ec;
    if (!fs::is_regular_file(path, ec) || ec) return false;
    const auto size = fs::file_size(path, ec);
    if (ec) return false;
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) return false;
    const std::size_t want =
        static_cast<std::size_t>(std::min<uintmax_t>(size, static_cast<uintmax_t>(max_bytes)));
    out->resize(want);
    if (want > 0) ifs.read(out->data(), static_cast<std::streamsize>(want));
    out->resize(static_cast<std::size_t>(ifs.gcount()));
    return true;
}

/* First line (1-based) containing `needle`, with its text. */
std::optional<std::pair<std::uint32_t, std::string>> find_line(const std::string& content,
                                                              const std::string& needle) {
    if (needle.empty()) return std::nullopt;
    std::istringstream is(content);
    std::string line;
    std::uint32_t n = 0;
    while (std::getline(is, line)) {
        ++n;
        if (line.find(needle) != std::string::npos) return std::make_pair(n, line);
    }
    return std::nullopt;
}

std::string line_at(const std::string& content, std::uint32_t want) {
    std::istringstream is(content);
    std::string line;
    std::uint32_t n = 0;
    while (std::getline(is, line)) {
        ++n;
        if (n == want) return line;
    }
    return {};
}

bool ends_with(std::string_view s, std::string_view suffix) {
    return s.size() >= suffix.size() && s.substr(s.size() - suffix.size()) == suffix;
}

/* ============================================================================
 * 2. Read-only SQLite helpers
 * ========================================================================== */

struct SqliteDb {
    sqlite3* h = nullptr;
    SqliteDb() = default;
    ~SqliteDb() {
        if (h != nullptr) Api::get().close_v2(h);
    }
    SqliteDb(const SqliteDb&)            = delete;
    SqliteDb& operator=(const SqliteDb&) = delete;
};

struct SqliteStmt {
    sqlite3_stmt* st = nullptr;
    SqliteStmt()     = default;
    ~SqliteStmt() {
        if (st != nullptr) Api::get().finalize(st);
    }
    SqliteStmt(const SqliteStmt&)            = delete;
    SqliteStmt& operator=(const SqliteStmt&) = delete;
};

bool open_readonly(const std::string& path, SqliteDb& db) {
    if (path.empty()) return false;
    std::error_code ec;
    if (!fs::is_regular_file(path, ec) || ec) return false;
    return Api::get().open_v2(path.c_str(), &db.h, SQLITE_OPEN_READONLY, nullptr) == SQLITE_OK &&
           db.h != nullptr;
}

bool prepare(sqlite3* db, const char* sql, SqliteStmt& out) {
    return Api::get().prepare_v2(db, sql, -1, &out.st, nullptr) == SQLITE_OK && out.st != nullptr;
}

void bind_text(sqlite3_stmt* st, int idx, const std::string& v) {
    Api::get().bind_text(st, idx, v.c_str(), static_cast<int>(v.size()), CYBER_SQLITE_TRANSIENT);
}

void bind_i64(sqlite3_stmt* st, int idx, int64_t v) { Api::get().bind_int64(st, idx, v); }

bool step_row(sqlite3_stmt* st) { return Api::get().step(st) == SQLITE_ROW; }

std::string col_text(sqlite3_stmt* st, int i) {
    const unsigned char* t = Api::get().column_text(st, i);
    if (t == nullptr) return {};
    return std::string(reinterpret_cast<const char*>(t),
                       static_cast<std::size_t>(Api::get().column_bytes(st, i)));
}

int64_t col_i64(sqlite3_stmt* st, int i) { return Api::get().column_int64(st, i); }

/* ============================================================================
 * 3. Collector
 * ========================================================================== */

struct Collector {
    std::vector<Evidence> items;

    void add(std::string kind, std::string source, std::string summary, std::string sha256,
             std::string confidence) {
        items.push_back(Evidence{std::move(kind), std::move(source), std::move(summary),
                                 std::move(sha256), std::move(confidence)});
    }

    std::size_t count(std::string_view kind) const {
        std::size_t n = 0;
        for (const auto& e : items) {
            if (e.kind == kind) ++n;
        }
        return n;
    }
};

/* ============================================================================
 * 4. Definition
 * ========================================================================== */

bool collect_definition(const ResearchInputs& in, Collector& c, std::vector<std::string>& notes) {
    std::error_code ec;
    if (in.target_file.empty() || !fs::is_regular_file(in.target_file, ec) || ec) {
        notes.push_back("NODATA:target-missing");
        return false;
    }
    std::string content;
    if (!read_file_bounded(in.target_file, in.max_file_bytes, &content)) {
        notes.push_back("NODATA:target-unreadable");
        return false;
    }
    if (content.empty()) {
        /* An empty file has no line 1: never fabricate a definition anchor. */
        notes.push_back("NODATA:target-empty");
        return false;
    }
    std::string needle = in.target_symbol;
    std::optional<std::pair<std::uint32_t, std::string>> hit;
    if (!needle.empty()) {
        hit = find_line(content, needle);
        if (!hit && needle.find("::") != std::string::npos) {
            hit = find_line(content, needle.substr(needle.find_last_of(':') + 1));
        }
    }
    if (!hit) {
        const std::string stem = stem_of(in.target_file);
        hit = find_line(content, stem);
    }
    std::uint32_t line_no = 1;
    std::string line_text = line_at(content, 1);
    std::string confidence = "file-only";
    if (hit) {
        line_no    = hit->first;
        line_text  = hit->second;
        confidence = in.target_symbol.empty() ? "file-anchor" : "exact";
    } else if (!in.target_symbol.empty()) {
        notes.push_back("definition:symbol-not-found");
    }
    if (line_text.empty()) line_text = content.substr(0, content.find('\n'));
    c.add("definition", in.target_file + ":" + std::to_string(line_no),
          (in.target_symbol.empty() ? std::string("file anchor")
                                    : "definition of '" + in.target_symbol + "'") +
              " at " + in.target_file + ":" + std::to_string(line_no),
          sha(line_text), confidence);
    return true;
}

/* ============================================================================
 * 5. Workspace index (symbol row, callers, includers)
 * ========================================================================== */

struct TargetSymbol {
    std::string uid;
    std::string repo_uid;
    std::string qname;
    std::string file;
    std::uint32_t line = 0;
};

void collect_workspace(const ResearchInputs& in, Collector& c,
                       std::vector<std::string>& notes) {
    if (in.workspace_db.empty()) {
        notes.push_back("NODATA:workspace-db-not-supplied");
        return;
    }
    SqliteDb db;
    if (!open_readonly(in.workspace_db, db)) {
        notes.push_back("NODATA:workspace-db-unreadable");
        return;
    }

    const std::string base = basename_of(in.target_file);
    std::vector<TargetSymbol> targets;

    {
        SqliteStmt st;
        if (!prepare(db.h,
                     "SELECT symbol_uid,repo_uid,qname,file,line FROM symbols "
                     "WHERE file=?1 OR file LIKE ?2 OR (?3<>'' AND (qname=?3 OR qname LIKE ?4)) "
                     "ORDER BY qname,symbol_uid LIMIT 64",
                     st)) {
            notes.push_back("NODATA:workspace-schema-missing");
            return;
        }
        bind_text(st.st, 1, in.target_file);
        bind_text(st.st, 2, "%/" + base);
        bind_text(st.st, 3, in.target_symbol);
        bind_text(st.st, 4, "%" + in.target_symbol);
        while (step_row(st.st) && targets.size() < 32) {
            TargetSymbol t;
            t.uid      = col_text(st.st, 0);
            t.repo_uid = col_text(st.st, 1);
            t.qname    = col_text(st.st, 2);
            t.file     = col_text(st.st, 3);
            t.line     = static_cast<std::uint32_t>(col_i64(st.st, 4));
            if (!t.uid.empty()) targets.push_back(std::move(t));
        }
    }

    if (targets.empty()) {
        notes.push_back("workspace:no-symbol-row");
    }

    /* repo_uid -> root_path, so a caller line can be read and hashed. */
    std::map<std::string, std::string> repo_roots;
    {
        SqliteStmt st;
        if (prepare(db.h, "SELECT repo_uid,root_path FROM repos", st)) {
            while (step_row(st.st)) repo_roots.emplace(col_text(st.st, 0), col_text(st.st, 1));
        }
    }

    auto resolve_path = [&](const std::string& repo_uid, const std::string& file) {
        fs::path p(file);
        if (p.is_relative()) {
            auto it = repo_roots.find(repo_uid);
            if (it != repo_roots.end() && !it->second.empty()) p = fs::path(it->second) / p;
        }
        return p;
    };
    auto sha_of_line = [&](const fs::path& p, std::uint32_t line) -> std::optional<std::string> {
        std::string content;
        if (!read_file_bounded(p, in.max_file_bytes, &content)) return std::nullopt;
        const std::string text = line_at(content, line);
        if (text.empty()) return std::nullopt;
        return sha(text);
    };

    std::set<std::string> seen;
    std::size_t caller_count = 0;
    for (const auto& t : targets) {
        if (caller_count >= kHardCollect) {
            notes.push_back("truncated:caller:hard-limit");
            break;
        }
        SqliteStmt st;
        if (!prepare(db.h,
                     "SELECT s.file,s.line,s.qname,s.repo_uid FROM edges e "
                     "JOIN symbols s ON s.symbol_uid=e.from_uid "
                     "WHERE e.to_uid=?1 AND e.relation='calls' "
                     "ORDER BY s.file,s.line,s.qname LIMIT ?2",
                     st)) {
            notes.push_back("NODATA:workspace-edges-unreadable");
            return;
        }
        bind_text(st.st, 1, t.uid);
        bind_i64(st.st, 2, static_cast<int64_t>(kHardCollect));
        while (step_row(st.st) && caller_count < kHardCollect) {
            const std::string file = col_text(st.st, 0);
            const auto line = static_cast<std::uint32_t>(col_i64(st.st, 1));
            const std::string qname = col_text(st.st, 2);
            const std::string repo = col_text(st.st, 3);
            const std::string key = "call:" + file + ":" + std::to_string(line) + ":" + qname;
            if (!seen.insert(key).second) continue;
            const fs::path p = resolve_path(repo, file);
            const auto digest = sha_of_line(p, line);
            c.add("caller", rel_or_abs(p) + ":" + std::to_string(line),
                  qname + " calls " + (t.qname.empty() ? in.target_symbol : t.qname),
                  digest ? *digest : sha(key), digest ? "call-edge" : "call-edge-db-only");
            ++caller_count;
        }
    }

    /* Files that include the target: include edges whose destination is any
     * symbol declared in the target file. */
    if (caller_count < kHardCollect) {
        SqliteStmt st;
        if (prepare(db.h,
                    "SELECT DISTINCT s.file,s.line,s.qname,s.repo_uid FROM edges e "
                    "JOIN symbols s ON s.symbol_uid=e.from_uid "
                    "WHERE e.relation='includes' AND e.to_uid IN "
                    "  (SELECT symbol_uid FROM symbols WHERE file=?1 OR file LIKE ?2) "
                    "ORDER BY s.file,s.line,s.qname LIMIT ?3",
                    st)) {
            bind_text(st.st, 1, in.target_file);
            bind_text(st.st, 2, "%/" + base);
            bind_i64(st.st, 3, static_cast<int64_t>(kHardCollect));
            while (step_row(st.st) && caller_count < kHardCollect) {
                const std::string file = col_text(st.st, 0);
                const auto line = static_cast<std::uint32_t>(col_i64(st.st, 1));
                const std::string qname = col_text(st.st, 2);
                const std::string repo = col_text(st.st, 3);
                const std::string key =
                    "inc:" + file + ":" + std::to_string(line) + ":" + qname;
                if (!seen.insert(key).second) continue;
                const fs::path p = resolve_path(repo, file);
                const auto digest = sha_of_line(p, line);
                c.add("caller", rel_or_abs(p) + ":" + std::to_string(line),
                      qname + " includes " + in.target_file,
                      digest ? *digest : sha(key),
                      digest ? "include-edge" : "include-edge-db-only");
                ++caller_count;
            }
        }
    }

    if (caller_count == 0) notes.push_back("caller:none-found");
}

/* ============================================================================
 * 6. Tests
 * ========================================================================== */

void collect_tests(const ResearchInputs& in, Collector& c, std::vector<std::string>& notes) {
    if (in.tests_root.empty()) {
        notes.push_back("NODATA:tests-root-not-supplied");
        return;
    }
    std::error_code ec;
    if (!fs::is_directory(in.tests_root, ec) || ec) {
        notes.push_back("NODATA:tests-root-missing");
        return;
    }
    const std::string stem = stem_of(in.target_file);
    std::size_t found = 0;
    std::size_t visited = 0;
    constexpr std::size_t kMaxVisited = 5000;
    for (auto it = fs::recursive_directory_iterator(
             in.tests_root, fs::directory_options::skip_permission_denied, ec);
         !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
        if (++visited > kMaxVisited) {
            notes.push_back("tests:walk-truncated");
            break;
        }
        if (!it->is_regular_file(ec) || ec) continue;
        const fs::path& p = it->path();
        const std::string name = p.filename().string();
        if (name.find(stem) == std::string::npos) continue;
        if (name.find("test") == std::string::npos && p.parent_path().string().find("test") ==
                                                          std::string::npos) {
            continue;
        }
        std::string content;
        if (!read_file_bounded(p, in.max_file_bytes, &content)) continue;
        std::string needle = in.target_symbol.empty() ? stem : in.target_symbol;
        auto hit = find_line(content, needle);
        if (!hit) hit = find_line(content, stem);
        const std::string line_text = hit ? hit->second : line_at(content, 1);
        c.add("test", rel_or_abs(p),
              "test file for '" + stem + "'" + (hit ? " (mentions '" + needle + "')" : ""),
              sha(line_text), hit ? "symbol-match" : "name-match");
        if (++found >= kHardCollect) {
            notes.push_back("truncated:test:hard-limit");
            break;
        }
    }
    if (found == 0) notes.push_back("test:none-found");
}

/* ============================================================================
 * 7. Corpus (bounded grep)
 * ========================================================================== */

void collect_corpus(const ResearchInputs& in, Collector& c, std::vector<std::string>& notes) {
    if (in.corpus_root.empty()) {
        notes.push_back("NODATA:corpus-root-not-supplied");
        return;
    }
    std::error_code ec;
    if (!fs::is_directory(in.corpus_root, ec) || ec) {
        notes.push_back("NODATA:corpus-root-missing");
        return;
    }
    std::vector<std::string> terms;
    if (!in.target_symbol.empty()) terms.push_back(in.target_symbol);
    const std::string stem = stem_of(in.target_file);
    if (!stem.empty()) terms.push_back(stem);

    std::size_t hits = 0;
    std::size_t visited = 0;
    constexpr std::size_t kMaxVisited = 5000;
    for (auto it = fs::recursive_directory_iterator(
             in.corpus_root, fs::directory_options::skip_permission_denied, ec);
         !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
        if (++visited > kMaxVisited) {
            notes.push_back("corpus:walk-truncated");
            break;
        }
        if (!it->is_regular_file(ec) || ec) continue;
        const fs::path& p = it->path();
        if (p.filename().string().rfind(".git", 0) == 0) continue;
        std::string content;
        if (!read_file_bounded(p, in.max_file_bytes, &content)) continue;
        for (const auto& term : terms) {
            auto hit = find_line(content, term);
            if (!hit) continue;
            std::size_t occurrences = 0;
            std::size_t pos = 0;
            while ((pos = content.find(term, pos)) != std::string::npos) {
                ++occurrences;
                pos += term.size();
            }
            c.add("corpus", rel_or_abs(p),
                  "grep hit '" + term + "' x" + std::to_string(occurrences), sha(hit->second),
                  "grep");
            ++hits;
            break;
        }
        if (hits >= kHardCollect) {
            notes.push_back("truncated:corpus:hard-limit");
            break;
        }
    }
    if (hits == 0) notes.push_back("corpus:no-hits");
}

/* ============================================================================
 * 8. Prior failures (pipeline ledger)
 * ========================================================================== */

bool is_failure_action(const std::string& action, const std::string& reason) {
    static const std::set<std::string> kActions = {"retry",  "escalate", "reject",
                                                   "rollback", "quarantine", "abort", "fail"};
    if (kActions.count(action) != 0) return true;
    static const char* kMarks[] = {"FAIL",         "REJECT", "CONTROL_GATE_HELD",
                                   "SABOTAGE",     "NO_MUTANTS", "NO_DIFF",
                                   "TOST",         "NOSPLICE", "COMPILE"};
    for (const char* m : kMarks) {
        if (reason.find(m) != std::string::npos) return true;
    }
    return false;
}

void collect_failures(const ResearchInputs& in, Collector& c,
                      std::vector<std::string>& notes) {
    if (in.ledger_jsonl.empty()) {
        notes.push_back("NODATA:ledger-not-supplied");
        return;
    }
    std::string content;
    if (!read_file_bounded(in.ledger_jsonl, in.max_file_bytes, &content)) {
        notes.push_back("NODATA:ledger-unreadable");
        return;
    }
    const std::string base = basename_of(in.target_file);
    struct Family {
        std::string action;
        std::uint32_t count = 0;
        std::string reason;
        std::string raw;
        std::uint32_t line = 0;
    };
    std::map<std::string, Family> families;
    std::istringstream is(content);
    std::string line;
    std::uint32_t lineno = 0;
    while (std::getline(is, line)) {
        ++lineno;
        if (line.empty()) continue;
        cyber::templates::UsageEvent ev;
        if (!cyber::templates::parse_ledger_line(line, &ev)) continue;
        const bool target_match =
            (!ev.target_file.empty() &&
             (ev.target_file == in.target_file || ends_with(ev.target_file, "/" + base) ||
              ev.target_file == base)) ||
            (!in.target_symbol.empty() &&
             (ev.target_symbol == in.target_symbol ||
              ev.reason.find(in.target_symbol) != std::string::npos));
        if (!target_match) continue;
        if (!is_failure_action(ev.action, ev.reason)) continue;
        Family& f = families[ev.action];
        if (f.count == 0) {
            f.action = ev.action;
            f.reason = ev.reason;
            f.raw    = line;
            f.line   = lineno;
        }
        ++f.count;
    }
    for (const auto& [action, f] : families) {
        c.add("prior-failure", "ledger:" + std::to_string(f.line) + ":" + action,
              "family=" + action + " count=" + std::to_string(f.count) +
                  " reason=" + truncate(f.reason, 120),
              sha(f.raw), "ledger");
    }
    if (families.empty()) notes.push_back("prior-failure:none-found");
}

/* ============================================================================
 * 9. Plan / REQ context from the MAG
 * ========================================================================== */

bool node_matches_target(const arch::Node& n, const ResearchInputs& in) {
    const std::string base = basename_of(in.target_file);
    const std::string stem = stem_of(in.target_file);
    if (!in.target_symbol.empty() &&
        (n.name == in.target_symbol || n.name.find(in.target_symbol) != std::string::npos)) {
        return true;
    }
    if (!stem.empty() && n.name.find(stem) != std::string::npos) return true;
    for (const auto& [k, v] : n.attrs) {
        (void)k;
        if (v.find(in.target_file) != std::string::npos || (!base.empty() && v.find(base) !=
                                                                             std::string::npos) ||
            (!in.target_symbol.empty() && v.find(in.target_symbol) != std::string::npos)) {
            return true;
        }
    }
    return false;
}

void collect_mag(const ResearchInputs& in, Collector& c, std::vector<std::string>& notes) {
    if (in.mag == nullptr) {
        notes.push_back("NODATA:mag-not-supplied");
        return;
    }
    std::size_t added = 0;
    for (const arch::Node* n : in.mag->nodes()) {
        if (n == nullptr) continue;
        if (!node_matches_target(*n, in)) continue;
        if (!n->owning_plan.empty()) {
            c.add("plan-req", n->owning_plan,
                  "owning plan for MAG node " + n->id + " (" + n->name + ")", sha(n->id + "|" +
                                                                                   n->owning_plan),
                  "mag-owner");
            ++added;
        }
        for (const arch::Edge* e : in.mag->edges_of(n->id, true)) {
            if (e == nullptr) continue;
            if (e->kind != arch::EdgeKind::HasRequirement &&
                e->kind != arch::EdgeKind::Implements &&
                e->kind != arch::EdgeKind::HasInvariant) {
                continue;
            }
            const arch::Node* to = in.mag->node(e->to);
            if (to == nullptr) continue;
            c.add("plan-req", to->id,
                  std::string(arch::edge_kind_name(e->kind)) + " " + to->name + " for " + n->id,
                  sha(to->id + "|" + to->name), "mag-edge");
            ++added;
        }
        if (added >= kHardCollect) {
            notes.push_back("truncated:plan-req:hard-limit");
            break;
        }
    }
    if (added == 0) notes.push_back("plan-req:none-found");
}

/* ============================================================================
 * 10. History themes (agent-history store, read-only)
 * ========================================================================== */

void collect_history(const ResearchInputs& in, Collector& c,
                     std::vector<std::string>& notes) {
    if (in.history_db.empty()) {
        notes.push_back("NODATA:history-db-not-supplied");
        return;
    }
    SqliteDb db;
    if (!open_readonly(in.history_db, db)) {
        notes.push_back("NODATA:history-db-unreadable");
        return;
    }
    SqliteStmt st;
    if (!prepare(db.h,
                 "SELECT session_id,text_sha256,text,has_text FROM interactions "
                 "ORDER BY ts_ns,user_id,session_id,seq LIMIT 2000",
                 st)) {
        notes.push_back("NODATA:history-schema-missing");
        return;
    }
    /* The scan is hard-capped at 2000 rows; say so instead of silently
     * dropping the remainder. */
    {
        SqliteStmt cnt;
        if (prepare(db.h, "SELECT COUNT(*) FROM interactions", cnt) && step_row(cnt.st)) {
            const int64_t rows = col_i64(cnt.st, 0);
            if (rows > 2000) {
                notes.push_back("truncated:history-theme:" + std::to_string(rows - 2000));
            }
        }
    }
    std::vector<std::string> terms;
    if (!in.target_symbol.empty()) terms.push_back(in.target_symbol);
    const std::string stem = stem_of(in.target_file);
    if (!stem.empty()) terms.push_back(stem);
    std::size_t total = 0;
    std::size_t with_text = 0;
    std::size_t matched = 0;
    std::set<std::string> seen;
    while (step_row(st.st)) {
        ++total;
        const std::string session = col_text(st.st, 0);
        const std::string text_sha = col_text(st.st, 1);
        const std::string text = col_text(st.st, 2);
        const bool has_text = col_i64(st.st, 3) != 0 && !text.empty();
        if (has_text) ++with_text;
        if (!has_text) continue;
        bool match = terms.empty();
        for (const auto& t : terms) {
            if (contains_ci(text, t)) {
                match = true;
                break;
            }
        }
        if (!match) continue;
        const std::string digest = text_sha.empty() ? sha(text) : text_sha;
        if (!seen.insert(digest).second) continue;
        c.add("history-theme", "history:" + session + ":" + digest.substr(0, 12),
              truncate(text, 160), digest, "text");
        if (++matched >= kHardCollect) {
            notes.push_back("truncated:history-theme:hard-limit");
            break;
        }
    }
    if (total > 0 && with_text == 0) notes.push_back("NODATA:hashes-only");
    else if (matched == 0) notes.push_back("history:no-matching-theme");
}

/* ============================================================================
 * 11. Build evidence (manifests near the target)
 * ========================================================================== */

void collect_build(const ResearchInputs& in, Collector& c, std::vector<std::string>& notes) {
    static const char* kManifests[] = {"CMakeLists.txt",      "Makefile",
                                      "makefile",            "GNUmakefile",
                                      "meson.build",         "BUILD",
                                      "BUILD.bazel",         "package.json",
                                      "compile_commands.json", "CMakePresets.json"};
    fs::path dir = fs::path(in.target_file).parent_path();
    if (dir.empty()) dir = ".";
    std::error_code ec;
    std::size_t added = 0;
    for (int depth = 0; depth < 6 && added < kHardCollect; ++depth) {
        for (const char* name : kManifests) {
            const fs::path p = dir / name;
            if (!fs::is_regular_file(p, ec) || ec) continue;
            std::string content;
            if (!read_file_bounded(p, in.max_file_bytes, &content)) continue;
            c.add("build-evidence", rel_or_abs(p),
                  std::string("manifest ") + name + " governs " + in.target_file, sha(content),
                  "manifest");
            if (++added >= kHardCollect) {
                notes.push_back("truncated:build-evidence:hard-limit");
                break;
            }
        }
        if (fs::is_directory(dir / ".git", ec) && !ec) break;
        const fs::path parent = dir.parent_path();
        if (parent.empty() || parent == dir) break;
        dir = parent;
    }
    if (added == 0) notes.push_back("build-evidence:none-found");
}

/* ============================================================================
 * 12. Finalize: cap, sort, sufficiency, digest
 * ========================================================================== */

std::size_t cap_for(std::string_view kind, const ResearchInputs& in) {
    if (kind == "caller") return in.max_callers;
    if (kind == "test") return in.max_tests;
    if (kind == "corpus") return in.max_corpus;
    if (kind == "history-theme") return in.max_history;
    if (kind == "prior-failure") return in.max_failures;
    if (kind == "plan-req") return in.max_plan_refs;
    if (kind == "build-evidence") return in.max_build_evidence;
    return 8; /* definition has at most one, but the cap is explicit */
}

void push_unique(std::vector<std::string>& v, const std::string& s) {
    if (std::find(v.begin(), v.end(), s) == v.end()) v.push_back(s);
}

ResearchBrief finalize(ResearchBrief brief, Collector& c, std::vector<std::string> notes,
                       const ResearchInputs& in, const std::string& target_nodata) {
    std::map<std::string, std::vector<Evidence>> by_kind;
    for (auto& e : c.items) by_kind[e.kind].push_back(std::move(e));

    std::vector<Evidence> kept;
    for (auto& [kind, rows] : by_kind) {
        std::sort(rows.begin(), rows.end(), [](const Evidence& a, const Evidence& b) {
            if (a.source != b.source) return a.source < b.source;
            if (a.sha256 != b.sha256) return a.sha256 < b.sha256;
            return a.summary < b.summary;
        });
        rows.erase(std::unique(rows.begin(), rows.end(),
                               [](const Evidence& a, const Evidence& b) {
                                   return a.source == b.source && a.sha256 == b.sha256 &&
                                          a.summary == b.summary;
                               }),
                   rows.end());
        const std::size_t cap = cap_for(kind, in);
        if (rows.size() > cap) {
            notes.push_back("truncated:" + kind + ":" + std::to_string(rows.size() - cap));
            rows.resize(cap);
        }
        kept.insert(kept.end(), rows.begin(), rows.end());
    }
    std::sort(kept.begin(), kept.end(), [](const Evidence& a, const Evidence& b) {
        if (a.kind != b.kind) return a.kind < b.kind;
        if (a.source != b.source) return a.source < b.source;
        return a.sha256 < b.sha256;
    });
    brief.evidence = std::move(kept);

    bool has_def = false;
    bool has_test = false;
    bool has_ctx = false;
    for (const auto& e : brief.evidence) {
        if (e.kind == "definition") has_def = true;
        else if (e.kind == "test") has_test = true;
        else if (e.kind == "prior-failure" || e.kind == "plan-req" || e.kind == "corpus") {
            has_ctx = true;
        }
    }

    std::vector<std::string> missing;
    if (!target_nodata.empty()) {
        brief.sufficiency = target_nodata;
        push_unique(missing, "target-file");
    } else if (has_def && has_test && has_ctx) {
        brief.sufficiency = "sufficient";
    } else {
        std::vector<std::string> need;
        if (!has_def) need.push_back("definition");
        if (!has_test) need.push_back("test");
        if (!has_ctx) need.push_back("context");
        brief.sufficiency = "need-more:" + need.front();
        for (const auto& n : need) push_unique(missing, n);
    }
    for (const auto& n : notes) push_unique(missing, n);
    brief.missing = std::move(missing);
    brief.brief_sha256 = sha(canonical_brief(brief));
    return brief;
}

} // namespace

/* ============================================================================
 * Canonical serialization
 * ========================================================================== */

std::string canonical_brief(const ResearchBrief& brief) {
    std::ostringstream os;
    auto put = [&os](std::string_view key, std::string_view value) {
        os << key << '=' << value.size() << ':' << value << '\n';
    };
    put("target_file", brief.target_file);
    put("target_symbol", brief.target_symbol);
    put("sufficiency", brief.sufficiency);
    os << "missing=" << brief.missing.size() << '\n';
    for (const auto& m : brief.missing) put("missing", m);
    os << "evidence=" << brief.evidence.size() << '\n';
    for (const auto& e : brief.evidence) {
        put("kind", e.kind);
        put("source", e.source);
        put("summary", e.summary);
        put("sha256", e.sha256);
        put("confidence", e.confidence);
        os << "--\n";
    }
    return os.str();
}

ResearchBrief compile_brief(const ResearchInputs& in) {
    ResearchBrief brief;
    brief.target_file   = in.target_file;
    brief.target_symbol = in.target_symbol;

    Collector c;
    std::vector<std::string> notes;

    const bool target_present = collect_definition(in, c, notes);

    /* No target, no brief: never research around a file that is not there. */
    if (!target_present) {
        std::string reason = "NODATA:target-missing";
        for (const auto& n : notes) {
            if (n.rfind("NODATA:target-", 0) == 0) reason = n;
        }
        return finalize(std::move(brief), c, std::move(notes), in, reason);
    }

    try {
        collect_workspace(in, c, notes);
    } catch (const std::exception&) {
        notes.push_back("NODATA:workspace-sqlite-unavailable");
    }
    collect_tests(in, c, notes);
    collect_corpus(in, c, notes);
    collect_failures(in, c, notes);
    collect_mag(in, c, notes);
    try {
        collect_history(in, c, notes);
    } catch (const std::exception&) {
        notes.push_back("NODATA:history-sqlite-unavailable");
    }
    collect_build(in, c, notes);

    return finalize(std::move(brief), c, std::move(notes), in, std::string{});
}

} // namespace cyber::research
