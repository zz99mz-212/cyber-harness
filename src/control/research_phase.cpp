#include "cyber/research_phase.hpp"

#include "cyber/agent_db_ingest.hpp"
#include "cyber/cellular_sheaf.hpp"
#include "cyber/core.hpp"
#include "cyber/corpus_seeds.hpp"
#include "cyber/fortress.hpp"
#include "cyber/mag_builder.hpp"
#include "cyber/memory_query.hpp"
#include "cyber/native_gaps.hpp"
#include "cyber/net_search.hpp"
#include "cyber/session_bus.hpp"
#include "cyber/session_dag.hpp"
#include "cyber/sqlite_dyn.hpp"
#include "cyber/substrate12d.hpp"
#include "cyber/universal_memory.hpp"
#include "cyber/web_research.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <map>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::research {

namespace {

namespace fs = std::filesystem;
namespace invent = cyber::invent;
using cyber::sqlite::Api;

/* ============================================================================
 * Small SQLite / text helpers
 * ========================================================================== */

struct Db {
    sqlite3* h = nullptr;
    ~Db() { if (h) Api::get().close_v2(h); }
    Db() = default;
    Db(const Db&) = delete;
    Db& operator=(const Db&) = delete;
};

bool open_db(const std::string& path, int flags, Db& db) {
    const auto& api = Api::get();
    if (api.open_v2(path.c_str(), &db.h, flags, nullptr) != SQLITE_OK) {
        if (db.h) { api.close_v2(db.h); db.h = nullptr; }
        return false;
    }
    return db.h != nullptr;
}

bool exec(sqlite3* db, const char* sql, std::string* err) {
    const auto& api = Api::get();
    char* msg = nullptr;
    if (api.exec(db, sql, nullptr, nullptr, &msg) != SQLITE_OK) {
        if (err) *err = msg ? std::string(msg) : std::string("sqlite exec failed");
        if (msg) api.free(msg);
        return false;
    }
    if (msg) api.free(msg);
    return true;
}

void bind_text(sqlite3_stmt* stmt, int idx, std::string_view v) {
    Api::get().bind_text(stmt, idx, v.data(), static_cast<int>(v.size()),
                         CYBER_SQLITE_TRANSIENT);
}

std::string column_text(sqlite3_stmt* stmt, int col) {
    const auto& api = Api::get();
    const unsigned char* t = api.column_text(stmt, col);
    if (!t) return {};
    const int n = api.column_bytes(stmt, col);
    return std::string(reinterpret_cast<const char*>(t), static_cast<std::size_t>(n));
}

/* Runs one parameterised statement. */
bool run_stmt(sqlite3* db, const char* sql,
              const std::vector<std::string>& params, std::string* err) {
    const auto& api = Api::get();
    sqlite3_stmt* raw = nullptr;
    if (api.prepare_v2(db, sql, -1, &raw, nullptr) != SQLITE_OK || raw == nullptr) {
        if (err) *err = db ? std::string(api.errmsg(db)) : std::string("prepare failed");
        if (raw) api.finalize(raw);
        return false;
    }
    for (std::size_t i = 0; i < params.size(); ++i) {
        bind_text(raw, static_cast<int>(i) + 1, params[i]);
    }
    const int rc = api.step(raw);
    api.finalize(raw);
    if (rc != SQLITE_DONE) {
        if (err) *err = db ? std::string(api.errmsg(db)) : std::string("step failed");
        return false;
    }
    return true;
}

/* True when `table` already has `column`; used to migrate a ledger written by
 * an older binary instead of swallowing every ALTER error. */
bool has_column(sqlite3* db, const char* table, const char* column) {
    const auto& api = Api::get();
    const std::string sql = std::string("PRAGMA table_info(") + table + ")";
    sqlite3_stmt* raw = nullptr;
    if (api.prepare_v2(db, sql.c_str(), -1, &raw, nullptr) != SQLITE_OK || raw == nullptr) {
        if (raw) api.finalize(raw);
        return false;
    }
    bool found = false;
    while (api.step(raw) == SQLITE_ROW) {
        if (column_text(raw, 1) == column) { found = true; break; }
    }
    api.finalize(raw);
    return found;
}

bool table_exists(sqlite3* db, const char* table) {
    const auto& api = Api::get();
    sqlite3_stmt* raw = nullptr;
    if (api.prepare_v2(db, "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1",
                      -1, &raw, nullptr) != SQLITE_OK ||
        raw == nullptr) {
        if (raw) api.finalize(raw);
        return false;
    }
    bind_text(raw, 1, table);
    const bool found = api.step(raw) == SQLITE_ROW;
    api.finalize(raw);
    return found;
}

std::string join_counts(const std::map<std::string, std::size_t>& m) {
    std::string out;
    for (const auto& [k, v] : m) {
        if (!out.empty()) out += ',';
        out += k + "=" + std::to_string(v);
    }
    return out;
}

/* Non-overlapping occurrences of `needle` in `haystack`; 0 for an empty
 * needle (so a typed reason that is absent is never counted as one). */
std::size_t count_occurrences(std::string_view haystack, std::string_view needle) {
    if (needle.empty()) return 0;
    std::size_t n = 0;
    std::size_t pos = 0;
    while ((pos = haystack.find(needle, pos)) != std::string_view::npos) {
        ++n;
        pos += needle.size();
    }
    return n;
}

/* Six-decimal rendering of a measured score (never a claim by itself). */
std::string fixed6(double v) {
    char buf[32];
    std::snprintf(buf, sizeof buf, "%.6f", v);
    return buf;
}

/* Shortest round-trip rendering of a double: a serialized candidate must
 * measure to the same value after a resume. */
std::string roundtrip(double v) {
    char buf[40];
    std::snprintf(buf, sizeof buf, "%.17g", v);
    return buf;
}

void append_reason(std::string& out, const std::string& reason) {
    if (reason.empty()) return;
    if (!out.empty()) out += ' ';
    out += reason;
}

/* ============================================================================
 * R9 proposed-plan target grounding (opt-in via validate_plan_targets)
 * ========================================================================== */

std::string trim_copy(std::string_view text) {
    std::size_t begin = 0;
    std::size_t end = text.size();
    while (begin < end && std::isspace(static_cast<unsigned char>(text[begin])) != 0) ++begin;
    while (end > begin && std::isspace(static_cast<unsigned char>(text[end - 1])) != 0) --end;
    return std::string(text.substr(begin, end - begin));
}

/* Strip a MAG/workspace repository prefix of the form `repo_<alnum-or-hex>:`
 * in place. A workspace node path that still carries the synthetic prefix is
 * not a filesystem path; stripping it yields the relative path under the repo
 * root. Returns true when one prefix was removed. */
bool strip_mag_repo_prefix(std::string& text) {
    constexpr std::string_view kPrefix = "repo_";
    if (text.size() <= kPrefix.size() ||
        text.compare(0, kPrefix.size(), kPrefix) != 0) {
        return false;
    }
    const std::size_t colon = text.find(':');
    if (colon == std::string::npos || colon <= kPrefix.size()) return false;
    for (std::size_t i = kPrefix.size(); i < colon; ++i) {
        const unsigned char c = static_cast<unsigned char>(text[i]);
        if (std::isalnum(c) == 0 && c != '_' && c != '-') return false;
    }
    text.erase(0, colon + 1);
    return true;
}

std::string normalize_plan_target_file(const std::string& raw) {
    std::string text = trim_copy(raw);
    while (strip_mag_repo_prefix(text)) text = trim_copy(text);
    return text;
}

bool looks_synthetic_target_symbol(const std::string& raw) {
    const std::string sym = trim_copy(raw);
    if (sym.empty()) return false;
    if (sym.rfind("NODATA:", 0) == 0) return true;
    std::string stripped = sym;
    if (strip_mag_repo_prefix(stripped)) return true;
    /* A residual synthetic prefix carrying a colon is not a symbol name. */
    if (stripped.rfind("repo_", 0) == 0 && stripped.find(':') != std::string::npos) return true;
    return false;
}

constexpr std::size_t kMaxTargetReasonPath = 160;

std::string bounded_target_label(const std::string& text) {
    if (text.empty()) return "unset";
    if (text.size() <= kMaxTargetReasonPath) return text;
    return text.substr(0, kMaxTargetReasonPath) + "...";
}

struct PlanTargetCheck {
    bool        ok = false;
    std::string target_file; /* normalized target on success (may stay empty) */
    std::string reason;      /* typed NODATA:<category>:<bounded-path> on failure */
    std::string category;    /* bounded category for kv skip counts */
};

bool path_within_root(const fs::path& root, const fs::path& candidate) {
    auto r = root.begin();
    auto c = candidate.begin();
    for (; r != root.end(); ++r, ++c) {
        if (c == candidate.end() || *r != *c) return false;
    }
    return true;
}

/* Resolves and validates a proposed plan target under harness_root. When
 * require_target is true, an empty target_file with no symbol is rejected;
 * a symbol-only target keeps legacy behaviour (never fabricates a path)
 * unless the symbol is clearly synthetic. */
PlanTargetCheck validate_plan_target(const fs::path& harness_root,
                                     const std::string& raw_file,
                                     const std::string& raw_symbol,
                                     const std::string& fallback_label,
                                     bool require_target) {
    PlanTargetCheck out;
    const std::string raw = trim_copy(raw_file);
    const std::string file = normalize_plan_target_file(raw_file);
    const std::string symbol = trim_copy(raw_symbol);

    if (file.empty()) {
        if (!raw.empty()) {
            out.category = "target-file-missing";
            out.reason = "NODATA:target-file-missing:" + bounded_target_label(raw);
            return out;
        }
        if (!symbol.empty()) {
            if (looks_synthetic_target_symbol(symbol)) {
                out.category = "synthetic-target";
                out.reason = "NODATA:target-file-missing:" + bounded_target_label(symbol);
                return out;
            }
            /* Symbol-only target: legacy behaviour, no fabricated path. */
            out.ok = true;
            return out;
        }
        if (require_target) {
            out.category = "target-file-missing";
            out.reason = "NODATA:target-file-missing:" +
                         bounded_target_label(fallback_label);
            return out;
        }
        out.ok = true;
        return out;
    }

    if (file.find(':') != std::string::npos) {
        out.category = "synthetic-target";
        out.reason = "NODATA:target-file-missing:" + bounded_target_label(raw);
        return out;
    }

    std::error_code ec;
    fs::path root_canon = fs::weakly_canonical(harness_root, ec);
    if (ec) root_canon = harness_root.lexically_normal();
    const fs::path provided(file);
    const fs::path resolved = provided.is_absolute() ? provided : (root_canon / provided);
    ec.clear();
    const fs::path canon = fs::weakly_canonical(resolved, ec);
    if (ec || !path_within_root(root_canon, canon)) {
        out.category = "not-harness-scope";
        out.reason = "NODATA:not-harness-scope:" + bounded_target_label(file);
        return out;
    }
    ec.clear();
    const bool exists = fs::exists(canon, ec);
    if (ec || !exists) {
        out.category = "target-file-missing";
        out.reason = "NODATA:target-file-missing:" + bounded_target_label(file);
        return out;
    }
    ec.clear();
    const bool regular = fs::is_regular_file(canon, ec);
    if (ec || !regular) {
        out.category = "not-a-regular-file";
        out.reason = "NODATA:not-a-regular-file:" + bounded_target_label(file);
        return out;
    }
    out.ok = true;
    out.target_file = provided.lexically_normal().generic_string();
    if (out.target_file == ".") out.target_file.clear();
    return out;
}

/* ============================================================================
 * Length-prefixed field encoding (unambiguous for any byte content)
 * ========================================================================== */

void put_field(std::string& out, std::string_view key, std::string_view value) {
    out += key;
    out += '=';
    out += std::to_string(value.size());
    out += ':';
    out.append(value.data(), value.size());
    out += '\n';
}

bool take_field(std::string_view in, std::size_t& pos, std::string& key, std::string& value) {
    if (pos >= in.size()) return false;
    const std::size_t eq = in.find('=', pos);
    if (eq == std::string_view::npos) return false;
    key.assign(in.substr(pos, eq - pos));
    std::size_t i = eq + 1;
    std::size_t len = 0;
    bool any = false;
    while (i < in.size() && in[i] != ':') {
        const char c = in[i];
        if (c < '0' || c > '9') return false;
        len = len * 10 + static_cast<std::size_t>(c - '0');
        any = true;
        ++i;
    }
    if (!any || i >= in.size()) return false;
    ++i;
    if (i + len > in.size()) return false;
    value.assign(in.substr(i, len));
    pos = i + len;
    if (pos >= in.size() || in[pos] != '\n') return false;
    ++pos;
    return true;
}

std::map<std::string, std::string> parse_fields(std::string_view text) {
    std::map<std::string, std::string> out;
    std::size_t pos = 0;
    std::string key, value;
    while (take_field(text, pos, key, value)) out[key] = std::move(value);
    return out;
}

/* ============================================================================
 * Files (per-node persistence)
 * ========================================================================== */

std::string read_file(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

bool write_file(const fs::path& path, std::string_view text) {
    std::error_code ec;
    fs::create_directories(path.parent_path(), ec);
    const fs::path tmp = path.string() + ".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) return false;
        out.write(text.data(), static_cast<std::streamsize>(text.size()));
        if (!out) return false;
    }
    /* Atomic replace: a crash never leaves a half-written node artifact. */
    fs::rename(tmp, path, ec);
    if (ec) {
        fs::remove(tmp, ec);
        return false;
    }
    return true;
}

/* ============================================================================
 * Goals and restatement (unchanged semantics)
 * ========================================================================== */

struct GoalRow {
    std::string id;
    std::string statement;
    std::string target_file;
    std::string target_symbol;
    std::string compile_cmd;
    std::string test_cmd;
};

/* Sorted unique lowercase alnum words of length >= 3. */
std::vector<std::string> bag_of_words(const std::string& text) {
    std::vector<std::string> out;
    std::string cur;
    const auto flush = [&out, &cur]() {
        if (cur.size() >= 3) out.push_back(cur);
        cur.clear();
    };
    for (const char ch : text) {
        const unsigned char uc = static_cast<unsigned char>(ch);
        if (std::isalnum(uc) != 0) {
            cur.push_back(static_cast<char>(std::tolower(uc)));
        } else {
            flush();
        }
    }
    flush();
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

double token_jaccard(const std::vector<std::string>& a, const std::vector<std::string>& b) {
    if (a.empty() || b.empty()) return 0.0;
    std::size_t inter = 0;
    std::size_t i = 0;
    std::size_t j = 0;
    while (i < a.size() && j < b.size()) {
        if (a[i] == b[j]) {
            ++inter;
            ++i;
            ++j;
        } else if (a[i] < b[j]) {
            ++i;
        } else {
            ++j;
        }
    }
    const std::size_t uni = a.size() + b.size() - inter;
    return uni == 0 ? 0.0 : static_cast<double>(inter) / static_cast<double>(uni);
}

constexpr double kRestatementJaccard = 0.6;

const GoalRow* restated_goal(const invent::Candidate& item,
                            const std::vector<GoalRow>& goals) {
    const bool has_target = !item.target_file.empty() || !item.target_symbol.empty();
    const std::string target = item.target_file + "|" + item.target_symbol;
    const std::vector<std::string> text = bag_of_words(item.title + " " + item.thesis);
    for (const GoalRow& goal : goals) {
        if (has_target && target == goal.target_file + "|" + goal.target_symbol) return &goal;
        if (token_jaccard(text, bag_of_words(goal.statement)) >= kRestatementJaccard) return &goal;
    }
    return nullptr;
}

struct PriorPlan {
    std::string plan_id;
    std::string title;
    std::string statement;
    std::string target_file;
    std::string target_symbol;
};

const PriorPlan* restated_prior(const invent::Candidate& item,
                               const std::vector<PriorPlan>& prior) {
    const bool has_target = !item.target_file.empty() || !item.target_symbol.empty();
    const std::string target = item.target_file + "|" + item.target_symbol;
    const std::vector<std::string> text = bag_of_words(item.title + " " + item.thesis);
    for (const PriorPlan& p : prior) {
        if (has_target && target == p.target_file + "|" + p.target_symbol) return &p;
        if (token_jaccard(text, bag_of_words(p.title + " " + p.statement)) >=
            kRestatementJaccard) {
            return &p;
        }
    }
    return nullptr;
}

/* ============================================================================
 * Evidence seeds from a corpus
 * ========================================================================== */

struct EvidenceSeeds {
    std::vector<invent::Seed> seeds;
    std::size_t               files = 0;
    /* True when a cancel request stopped the scan: the seeds above are the
     * ones decided so far and the caller must type the node as cancelled. */
    bool                      cancelled = false;
};

/* Dependency caches and VCS metadata are never the operator's own work.
 * Component-wise (never a substring), matching cyber::kg::source_is_local in
 * src/kg/transfer_ledger.cpp. */
bool path_has_excluded_component(const fs::path& p) {
    for (const auto& part : p) {
        std::string component = part.string();
        for (char& c : component) {
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        }
        if (component == "node_modules" || component == "vendor" ||
            component == "third_party" || component == "third-party" ||
            component == ".nuget" || component == ".git") {
            return true;
        }
    }
    return false;
}

/* True when `dir` is the operator's own local tree: it resolves under $HOME and
 * no component is a dependency cache or VCS metadata directory. This is the
 * same ownership resolution as cyber::kg::source_is_local
 * (src/kg/transfer_ledger.cpp). A local workspace repo is operator-owned even
 * without a RIGHTS.md sidecar; material outside that boundary keeps the
 * default-deny rights path unchanged. */
bool workspace_dir_is_operator_owned(const std::string& dir) {
    if (dir.empty()) return false;
    const char* home = std::getenv("HOME");
    if (home == nullptr || home[0] == '\0') return false;
    std::error_code ec;
    const fs::path root = fs::weakly_canonical(fs::path(dir), ec);
    if (ec) return false;
    const fs::path canonical_home = fs::weakly_canonical(fs::path(home), ec);
    if (ec) return false;
    auto rit = root.begin();
    for (auto hit = canonical_home.begin(); hit != canonical_home.end(); ++hit, ++rit) {
        if (rit == root.end() || *hit != *rit) return false;
    }
    return !path_has_excluded_component(root);
}

/* ------------------------------------------------------ streaming mining */
/* corpus::mine_mechanisms materialises a whole file and then a lowercased
 * copy of it: 2x the largest transcript in anonymous RSS (a 967 MB project
 * memory file peaked at ~1.9 GB during daemon startup).  The mechanism counts
 * are exactly the same word-boundary occurrences, produced here from a fixed
 * window - one chunk plus W+2 bytes of carry (W = longest vocabulary term) - so
 * memory is independent of file size.
 *
 * A match is counted in exactly one window: the first one where the byte
 * after it is visible.  The scan always advances past a match exactly like the
 * whole-file counter (`pos = pos + term.size()`), so overlapping occurrences
 * are treated identically, and every window starts where the previous
 * counting region ended (no gap, no double count). */

bool corpus_word_char(char ch) {
    const unsigned char uc = static_cast<unsigned char>(ch);
    return std::isalnum(uc) != 0 || ch == '_';
}

std::uint32_t count_term_window(std::string_view hay, std::string_view term,
                                std::size_t lower, std::size_t upper) {
    if (term.empty()) return 0;
    std::uint32_t count = 0;
    std::size_t   pos   = 0;
    for (;;) {
        pos = hay.find(term, pos);
        if (pos == std::string_view::npos) break;
        const std::size_t after = pos + term.size();
        if (pos >= lower && pos < upper) {
            const bool left_ok  = pos == 0 || !corpus_word_char(hay[pos - 1]);
            const bool right_ok = after >= hay.size() || !corpus_word_char(hay[after]);
            if (left_ok && right_ok) ++count;
        }
        pos = after;
    }
    return count;
}

/* Per-term occurrences of one file, streamed.  An unreadable file yields all
 * zeros (the whole-file miner skips it too).  `cancel` is polled once per
 * window: a cancelled scan returns the counts decided so far and sets
 * `*cancelled`, so a multi-GB transcript stops within one window. */
std::vector<std::uint64_t> stream_term_counts(const std::string& path,
                                              const std::vector<std::string>& terms,
                                              std::size_t max_term_len,
                                              const std::function<bool()>& cancel,
                                              bool* cancelled) {
    std::vector<std::uint64_t> counts(terms.size(), 0);
    std::ifstream in(path, std::ios::binary);
    if (!in) return counts;
    const std::size_t W            = std::max<std::size_t>(max_term_len, 1);
    const std::size_t carry_target = W + 2;
    const std::size_t chunk        = std::max<std::size_t>(1u << 20, W * 2 + 8);
    std::string window;
    window.reserve(carry_target + chunk);
    std::string buf(chunk, '\0');
    bool        first = true;
    for (;;) {
        if (cancel && cancel()) {
            if (cancelled) *cancelled = true;
            break;
        }
        in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
        const std::streamsize got = in.gcount();
        const bool eof = got == 0 || in.eof() ||
                         static_cast<std::size_t>(got) < buf.size();
        for (std::streamsize i = 0; i < got; ++i) {
            window.push_back(static_cast<char>(std::tolower(
                static_cast<unsigned char>(buf[static_cast<std::size_t>(i)]))));
        }
        if (window.empty() && eof) break;
        /* [lower, upper) is this window's undecided region: both neighbours
         * of every match in it are visible (upper leaves W+1 bytes of right
         * context; lower skips what the previous window already decided). */
        const std::size_t lower = first ? 0 : 1;
        const std::size_t upper =
            eof ? window.size()
                : (window.size() > W + 1 ? window.size() - W - 1 : 0);
        for (std::size_t t = 0; t < terms.size(); ++t) {
            counts[t] += count_term_window(window, terms[t], lower, upper);
        }
        if (eof) break;
        window.erase(0, window.size() - carry_target);
        first = false;
    }
    return counts;
}

std::vector<cyber::corpus::MechanismHit> mine_files_streamed(
    const std::vector<cyber::corpus::CorpusFile>& files,
    const std::vector<std::string>& vocabulary,
    const std::function<bool()>& cancel, bool* cancelled) {
    std::vector<std::string> terms;
    for (const std::string& raw : vocabulary) {
        std::string term;
        for (const char c : raw) {
            term.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        }
        while (!term.empty() && std::isspace(static_cast<unsigned char>(term.front()))) {
            term.erase(term.begin());
        }
        while (!term.empty() && std::isspace(static_cast<unsigned char>(term.back()))) {
            term.pop_back();
        }
        if (term.empty()) continue;
        if (std::find(terms.begin(), terms.end(), term) == terms.end()) {
            terms.push_back(std::move(term));
        }
    }
    std::sort(terms.begin(), terms.end());

    struct Aggregate {
        std::uint64_t total = 0;
        std::uint32_t best  = 0;
        std::string   source;
    };
    std::map<std::pair<std::string, std::string>, Aggregate> agg;
    std::size_t max_term_len = 1;
    for (const std::string& term : terms) {
        max_term_len = std::max(max_term_len, term.size());
    }
    for (const cyber::corpus::CorpusFile& file : files) {
        if (cancel && cancel()) {
            if (cancelled) *cancelled = true;
            break;
        }
        if (!file.rights_known) continue;
        bool file_cancelled = false;
        const std::vector<std::uint64_t> counts =
            stream_term_counts(file.path, terms, max_term_len, cancel, &file_cancelled);
        if (file_cancelled) {
            if (cancelled) *cancelled = true;
            break;
        }
        for (std::size_t t = 0; t < terms.size(); ++t) {
            const std::uint32_t count = static_cast<std::uint32_t>(
                std::min<std::uint64_t>(counts[t], 0xffffffffu));
            if (count == 0) continue;
            Aggregate& a = agg[{terms[t], file.discipline}];
            a.total += count;
            if (count > a.best ||
                (count == a.best && (a.source.empty() || file.path < a.source))) {
                a.best   = count;
                a.source = file.path;
            }
        }
    }

    std::vector<cyber::corpus::MechanismHit> hits;
    hits.reserve(agg.size());
    for (const auto& [key, a] : agg) {
        cyber::corpus::MechanismHit hit;
        hit.discipline   = key.second;
        hit.source       = a.source;
        hit.concept_name = key.first;
        hit.math_core    = cyber::corpus::mechanism_math_core(key.first);
        hit.maturity     = cyber::corpus::mechanism_maturity(key.first);
        if (key.second == "syntergic") hit.maturity = "pseudoscience";
        hit.occurrences  = static_cast<std::uint32_t>(
            std::min<std::uint64_t>(a.total, 0xffffffffu));
        hits.push_back(std::move(hit));
    }
    std::sort(hits.begin(), hits.end(),
              [](const cyber::corpus::MechanismHit& a,
                 const cyber::corpus::MechanismHit& b) {
                  if (a.occurrences != b.occurrences) return a.occurrences > b.occurrences;
                  if (a.concept_name != b.concept_name) return a.concept_name < b.concept_name;
                  return a.discipline < b.discipline;
              });
    return hits;
}

EvidenceSeeds mine_files(std::vector<cyber::corpus::CorpusFile> files,
                         const std::string& origin, bool operator_owned,
                         const std::function<bool()>& cancel) {
    EvidenceSeeds out;
    out.files = files.size();
    if (operator_owned) {
        for (cyber::corpus::CorpusFile& f : files) {
            f.rights_known = true;
            f.rights_note = "operator-owned:" + origin;
            f.discipline = origin;
        }
    }
    std::vector<std::string> vocabulary;
    for (const cyber::corpus::MechanismSpec& spec : cyber::corpus::default_mechanisms()) {
        vocabulary.emplace_back(spec.concept_name);
    }
    /* Empty vocabulary keeps the documented discovery path (mine_mechanisms
     * -> discover_mechanisms); the streaming path covers the normal case. */
    bool cancelled = false;
    const std::vector<cyber::corpus::MechanismHit> hits =
        vocabulary.empty() ? cyber::corpus::mine_mechanisms(files, vocabulary, 0)
                           : mine_files_streamed(files, vocabulary, cancel, &cancelled);
    out.cancelled = cancelled;
    out.seeds = cyber::corpus::to_invention_seeds(hits, 0);
    for (invent::Seed& s : out.seeds) s.id = origin + ":" + s.id;
    return out;
}

EvidenceSeeds mechanism_seeds_from(const std::string& dir,
                                   const std::string& origin,
                                   bool operator_owned,
                                   const std::function<bool()>& cancel) {
    if (dir.empty()) return {};
    std::vector<cyber::corpus::CorpusFile> files = cyber::corpus::scan_corpus(dir, 0);
    if (operator_owned) {
        /* An owned root never launders a vendored subtree: dependency caches
         * and VCS metadata are dropped before any file is trusted. */
        std::erase_if(files, [](const cyber::corpus::CorpusFile& f) {
            return path_has_excluded_component(f.path);
        });
    }
    return mine_files(std::move(files), origin, operator_owned, cancel);
}

/* One explicit transcript file, governed as operator-owned project memory. */
EvidenceSeeds mechanism_seeds_from_files(const std::vector<std::string>& paths,
                                         const std::string& origin,
                                         const std::function<bool()>& cancel) {
    std::vector<cyber::corpus::CorpusFile> files;
    for (const std::string& p : paths) {
        std::error_code ec;
        if (!fs::is_regular_file(p, ec) || ec) continue;
        cyber::corpus::CorpusFile f;
        f.path = fs::absolute(p).lexically_normal().string();
        f.discipline = origin;
        f.title = fs::path(p).stem().string();
        f.bytes = static_cast<std::uint64_t>(fs::file_size(p, ec));
        if (ec) f.bytes = 0;
        files.push_back(std::move(f));
    }
    return mine_files(std::move(files), origin, true, cancel);
}

/* ============================================================================
 * Seed / candidate / prior-plan serialization
 * ========================================================================== */

invent::Scale scale_from_text(const std::string& name) {
    for (const invent::Scale s : invent::kAllScales) {
        if (name == invent::scale_name(s)) return s;
    }
    return invent::Scale::Symbol;
}

std::string encode_seeds(const std::vector<invent::Seed>& seeds) {
    std::string out;
    for (const invent::Seed& s : seeds) {
        put_field(out, "record", "seed");
        put_field(out, "id", s.id);
        put_field(out, "kind", s.kind);
        put_field(out, "text", s.text);
        put_field(out, "target_file", s.target_file);
        put_field(out, "target_symbol", s.target_symbol);
        put_field(out, "target_line", s.target_line);
        put_field(out, "enclosing", s.enclosing);
        put_field(out, "plane", s.plane);
        put_field(out, "plan", s.plan);
        put_field(out, "evidence", s.evidence);
        put_field(out, "weight", std::to_string(s.weight));
        put_field(out, "scale", invent::scale_name(s.scale));
        put_field(out, "end", "1");
    }
    return out;
}

bool decode_seeds(std::string_view text, std::vector<invent::Seed>& out) {
    std::size_t pos = 0;
    std::string key, value;
    while (pos < text.size()) {
        if (!take_field(text, pos, key, value) || key != "record" || value != "seed") return false;
        invent::Seed s;
        bool ended = false;
        while (take_field(text, pos, key, value)) {
            if (key == "end") { ended = true; break; }
            if (key == "id") s.id = value;
            else if (key == "kind") s.kind = value;
            else if (key == "text") s.text = value;
            else if (key == "target_file") s.target_file = value;
            else if (key == "target_symbol") s.target_symbol = value;
            else if (key == "target_line") s.target_line = value;
            else if (key == "enclosing") s.enclosing = value;
            else if (key == "plane") s.plane = value;
            else if (key == "plan") s.plan = value;
            else if (key == "evidence") s.evidence = value;
            else if (key == "weight") s.weight = static_cast<std::uint32_t>(std::stoul(value));
            else if (key == "scale") s.scale = scale_from_text(value);
        }
        if (!ended) return false;
        out.push_back(std::move(s));
    }
    return true;
}

std::string encode_candidates(const std::vector<invent::Candidate>& candidates) {
    std::string out;
    for (const invent::Candidate& c : candidates) {
        put_field(out, "record", "candidate");
        put_field(out, "id", c.id);
        put_field(out, "title", c.title);
        put_field(out, "thesis", c.thesis);
        put_field(out, "operator", c.operator_name);
        put_field(out, "scale", invent::scale_name(c.scale));
        put_field(out, "plane", c.plane);
        put_field(out, "plan", c.plan);
        put_field(out, "target_file", c.target_file);
        put_field(out, "target_symbol", c.target_symbol);
        put_field(out, "target_line", c.target_line);
        put_field(out, "enclosing", c.enclosing);
        put_field(out, "novelty", roundtrip(c.novelty));
        put_field(out, "feasibility", roundtrip(c.feasibility));
        put_field(out, "value", roundtrip(c.value));
        put_field(out, "score", roundtrip(c.score));
        put_field(out, "acceptance", c.acceptance_test);
        put_field(out, "verdict", c.verdict);
        std::string parents;
        for (const std::string& p : c.parent_seeds) { parents += p; parents += '\x1f'; }
        put_field(out, "parents", parents);
        std::string notes;
        for (const std::string& n : c.critique) { notes += n; notes += '\x1f'; }
        put_field(out, "critique", notes);
        put_field(out, "end", "1");
    }
    return out;
}

std::vector<std::string> split_us(std::string_view text) {
    std::vector<std::string> out;
    std::size_t begin = 0;
    while (begin <= text.size()) {
        std::size_t end = text.find('\x1f', begin);
        if (end == std::string_view::npos) end = text.size();
        if (end > begin) out.emplace_back(text.substr(begin, end - begin));
        if (end == text.size()) break;
        begin = end + 1;
    }
    return out;
}

bool decode_candidates(std::string_view text, std::vector<invent::Candidate>& out) {
    std::size_t pos = 0;
    std::string key, value;
    while (pos < text.size()) {
        if (!take_field(text, pos, key, value) || key != "record" || value != "candidate") {
            return false;
        }
        invent::Candidate c;
        bool ended = false;
        while (take_field(text, pos, key, value)) {
            if (key == "end") { ended = true; break; }
            if (key == "id") c.id = value;
            else if (key == "title") c.title = value;
            else if (key == "thesis") c.thesis = value;
            else if (key == "operator") c.operator_name = value;
            else if (key == "scale") c.scale = scale_from_text(value);
            else if (key == "plane") c.plane = value;
            else if (key == "plan") c.plan = value;
            else if (key == "target_file") c.target_file = value;
            else if (key == "target_symbol") c.target_symbol = value;
            else if (key == "target_line") c.target_line = value;
            else if (key == "enclosing") c.enclosing = value;
            else if (key == "novelty") c.novelty = std::stod(value);
            else if (key == "feasibility") c.feasibility = std::stod(value);
            else if (key == "value") c.value = std::stod(value);
            else if (key == "score") c.score = std::stod(value);
            else if (key == "acceptance") c.acceptance_test = value;
            else if (key == "verdict") c.verdict = value;
            else if (key == "parents") c.parent_seeds = split_us(value);
            else if (key == "critique") c.critique = split_us(value);
        }
        if (!ended) return false;
        out.push_back(std::move(c));
    }
    return true;
}

std::string encode_prior_plans(const std::vector<PriorPlan>& plans) {
    std::string out;
    for (const PriorPlan& p : plans) {
        put_field(out, "record", "prior");
        put_field(out, "plan_id", p.plan_id);
        put_field(out, "title", p.title);
        put_field(out, "statement", p.statement);
        put_field(out, "target_file", p.target_file);
        put_field(out, "target_symbol", p.target_symbol);
        put_field(out, "end", "1");
    }
    return out;
}

std::vector<PriorPlan> decode_prior_plans(std::string_view text) {
    std::vector<PriorPlan> out;
    std::size_t pos = 0;
    std::string key, value;
    while (pos < text.size()) {
        if (!take_field(text, pos, key, value) || key != "record" || value != "prior") break;
        PriorPlan p;
        bool ended = false;
        while (take_field(text, pos, key, value)) {
            if (key == "end") { ended = true; break; }
            if (key == "plan_id") p.plan_id = value;
            else if (key == "title") p.title = value;
            else if (key == "statement") p.statement = value;
            else if (key == "target_file") p.target_file = value;
            else if (key == "target_symbol") p.target_symbol = value;
        }
        if (!ended) break;
        out.push_back(std::move(p));
    }
    return out;
}

/* ============================================================================
 * 12-D session clustering (a mathematical index, never spacetime)
 * ========================================================================== */

/* Twelve documented semantic axes. A token is projected onto the first axis
 * whose keyword it contains; unmatched tokens land on the last axis. The
 * coordinate is min(31, count), so the cell is a coarse 5-bit bin. This is a
 * keyword projection, a MODEL of the text, not an embedding claim. */
const std::array<std::vector<std::string>, 12>& axis_keywords() {
    static const std::array<std::vector<std::string>, 12> table = {{
        {"code", "compile", "build", "source", "symbol", "function", "class", "header", "module"},
        {"test", "verify", "assert", "oracle", "receipt", "proof", "check", "canary"},
        {"plan", "architecture", "goal", "requirement", "roadmap", "design", "spec"},
        {"memory", "session", "context", "recall", "ingest", "store", "database", "sqlite"},
        {"search", "index", "graph", "mag", "kg", "query", "retrieval", "fts"},
        {"model", "llm", "prompt", "token", "inference", "provider", "subq", "context_window"},
        {"performance", "latency", "throughput", "roofline", "avx", "vector", "cache", "benchmark"},
        {"security", "rights", "license", "quarantine", "injection", "sandbox", "landlock", "secret"},
        {"error", "failure", "bug", "fix", "crash", "regression", "broken", "missing"},
        {"data", "dataset", "corpus", "file", "record", "json", "schema", "table"},
        {"tool", "workflow", "pipeline", "dag", "scheduler", "hook", "cli", "mcp"},
        {"frontier", "quantum", "sheaf", "topology", "physics", "math", "hpc", "discovery"},
    }};
    return table;
}

uint64_t embed_12d(std::string_view text) {
    std::array<std::uint32_t, 12> counts{};
    const auto& keywords = axis_keywords();
    std::string cur;
    auto flush = [&]() {
        if (cur.empty()) return;
        std::size_t axis = 11;
        for (std::size_t a = 0; a < keywords.size(); ++a) {
            bool hit = false;
            for (const std::string& kw : keywords[a]) {
                if (cur.find(kw) != std::string::npos) { hit = true; break; }
            }
            if (hit) { axis = a; break; }
        }
        ++counts[axis];
        cur.clear();
    };
    for (const char ch : text) {
        const unsigned char uc = static_cast<unsigned char>(ch);
        if (std::isalnum(uc) != 0 || ch == '_') {
            cur.push_back(static_cast<char>(std::tolower(uc)));
        } else {
            flush();
        }
    }
    flush();
    std::uint8_t coords[cyber::substrate::kAxes]{};
    for (std::size_t a = 0; a < cyber::substrate::kAxes; ++a) {
        coords[a] = static_cast<std::uint8_t>(std::min<std::uint32_t>(31u, counts[a]));
    }
    return cyber::substrate::pack_12d(coords);
}

/* ============================================================================
 * Node driver
 * ========================================================================== */

constexpr const char* kNodeIds[] = {
    "R0_IngestDelta",   "R1_SessionCluster",     "R2_WorkspaceRefresh",
    "R3_WebSurvey",     "R4_BlackboardSurvey",   "R5_SheafAudit",
    "R6_FrontierIdeationNode", "R7_AdversarialCritique", "R8_ScopeExpansion",
    "R9_PlanSynthesis", "R10_BlackboardPublish"};

struct Session {
    Options     opt;
    fs::path    root;
    std::string memory_db;
    std::string ledger_db;
    std::string pmem_dir;
    std::string dag_db;
    std::string run_key;
    fs::path    dag_dir;
    /* Named-campaign focus, "" when none. focus_sha256 is derived once in
     * run() so every node checkpoint and the receipt bind the same value. */
    std::string focus;
    std::string focus_sha256;
    /* Cooperative stop authority, never empty (run() installs the caller's
     * Options::cancel or the process-wide ingest token). It is the ONLY
     * cancellation source for every node: no node installs a handler. */
    std::function<bool()> cancel;

    std::string node_path(const std::string& node, const std::string& suffix) const {
        return (dag_dir / (node + suffix)).string();
    }

    std::map<std::string, std::string> read_kv(const std::string& node) const {
        return parse_fields(read_file(node_path(node, ".kv")));
    }
};

struct NodeOutcome {
    bool         ok = true;
    /* A cancel request stopped this node: the run must be typed as cancelled,
     * never as complete, whatever the node managed to persist. */
    bool         cancelled = false;
    /* False once this attempt performed a side effect a retry would not
     * reproduce exactly (revision bumps, new ledger rows, new bus findings).
     * It is checkpointed with the node so a resume can refuse to retry an
     * interrupted non-idempotent node instead of duplicating work. */
    bool         resume_safe = true;
    std::string  nodata;
    std::map<std::string, std::string> kv;

    void add(std::string reason) { append_reason(nodata, reason); }
    void set(std::string key, std::string value) { kv[std::move(key)] = std::move(value); }
    void set(std::string key, std::size_t value) { kv[std::move(key)] = std::to_string(value); }
    void non_idempotent() { resume_safe = false; }
};

/* The one cancellation check every node uses. `s.cancel` is installed by
 * run(); it is empty only before that, which is never a cancel. */
bool cancel_requested(const Session& s) { return s.cancel && s.cancel(); }

/* Typed cancellation: the node is not ok, it records which node was reached,
 * and the reason is the same string the run-level receipt carries. */
void mark_cancelled(NodeOutcome& o, const std::string& node) {
    o.ok = false;
    o.cancelled = true;
    o.add("NODATA:research-cancelled:" + node);
}

std::string steady_now_ns_text() {
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    return std::to_string(
        static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(now).count()));
}

std::uint64_t steady_now_ns() {
    return static_cast<std::uint64_t>(std::stoull(steady_now_ns_text()));
}

std::string sanitize_project_component(std::string project) {
    for (char& c : project) {
        if (c == '/' || c == '\\' || c == ':' || c == '\0') c = '_';
    }
    while (!project.empty() && project.front() == '_') project.erase(project.begin());
    if (project.empty()) project = "UNSCOPED";
    return project;
}

/* ============================================================================
 * R0 - ingest delta
 * ========================================================================== */

NodeOutcome node_r0(Session& s) {
    NodeOutcome o;
    std::string discover_err;
    std::vector<cyber::ingest::DbSource> sources =
        cyber::ingest::discover_agent_dbs(s.opt.extra_agent_paths, &discover_err);
    if (!discover_err.empty()) o.add("NODATA:discover:" + discover_err);
    if (s.opt.max_sources != 0 && sources.size() > s.opt.max_sources) {
        sources.resize(s.opt.max_sources);
    }
    o.set("sources", sources.size());

    cyber::ingest::IngestStats stats;
    if (!sources.empty()) {
        std::string ierr;
        stats = cyber::ingest::ingest(sources, s.memory_db, &ierr);
        if (!ierr.empty()) o.add("NODATA:ingest:" + ierr);
        /* Per-source refusals (size/row/byte bounds, schema, ...) are part of
         * the run summary, never swallowed: a bounded ingest must be visible. */
        std::size_t bounded = 0;
        for (const auto& nd : stats.nodata) {
            o.add(nd);
            if (nd.find("agent-db:row-bound") != std::string::npos ||
                nd.find("agent-db:byte-bound") != std::string::npos) {
                ++bounded;
            }
        }
        o.set("bounded_sources", bounded);
        o.set("records", stats.records);
        o.set("sessions", stats.sessions);
        /* The committed rows and the cancelled receipt stay; the run is
         * typed as cancelled and the fold below is skipped. */
        if (stats.cancelled) {
            o.set("ingest_cancelled", stats.cancelled_sources);
            mark_cancelled(o, "R0_IngestDelta");
        }
    } else {
        o.add("NODATA:no-agent-sources");
    }

    std::size_t written = 0;
    std::string ferr;
    if (o.cancelled) {
        o.add("NODATA:fold-skipped:cancelled");
    } else if (cyber::ingest::fold_into_project_memory(s.memory_db, s.pmem_dir, &written, &ferr)) {
        o.set("projects_folded", written);
    } else {
        o.add("NODATA:fold:" + ferr);
    }

    o.set("memory_sha",
          cyber::core::sha256_hex(std::to_string(sources.size()) + "|" +
                                  std::to_string(stats.records) + "|" +
                                  std::to_string(stats.sessions) + "|" +
                                  join_counts(stats.per_source)));
    return o;
}

/* ============================================================================
 * R1 - session cluster
 * ========================================================================== */

NodeOutcome node_r1(Session& s) {
    NodeOutcome o;

    std::vector<cyber::memory::MemoryRecord> rows;
    cyber::memory::MemoryQuery query;
    std::string qerr;
    if (query.open(s.memory_db, &qerr)) {
        cyber::memory::MemoryFilter filter;
        filter.role = "user";
        filter.limit = cyber::memory::MemoryQuery::kMaxLimit;
        if (!s.opt.project_root.empty()) filter.project = s.opt.project_root;
        rows = query.query(filter, &qerr);
        rows.erase(std::remove_if(rows.begin(), rows.end(),
                                  [](const cyber::memory::MemoryRecord& r) {
                                      return r.kind == "auto_dispatch";
                                  }),
                   rows.end());
    } else {
        o.add("NODATA:memory-query:" + qerr);
    }
    std::set<uint64_t> cells;
    for (const auto& row : rows) cells.insert(embed_12d(row.text));
    o.set("memory_records", rows.size());
    o.set("session_clusters", cells.size());

    std::vector<std::string> transcripts;
    if (!s.opt.project_root.empty()) {
        const fs::path expected =
            fs::path(s.pmem_dir) / (sanitize_project_component(s.opt.project_root) + ".md");
        std::error_code ec;
        if (fs::is_regular_file(expected, ec) && !ec) {
            transcripts.push_back(expected.string());
        } else {
            o.add("NODATA:project-root-not-in-memory:" + s.opt.project_root);
        }
    } else {
        std::error_code ec;
        if (fs::is_directory(s.pmem_dir, ec) && !ec) {
            std::vector<std::string> all;
            for (const auto& entry : fs::directory_iterator(s.pmem_dir, ec)) {
                if (entry.is_regular_file() && entry.path().extension() == ".md") {
                    all.push_back(entry.path().string());
                }
            }
            std::sort(all.begin(), all.end());
            transcripts = std::move(all);
        } else {
            o.add("NODATA:no-session-transcripts");
        }
    }

    const EvidenceSeeds ev = mechanism_seeds_from_files(transcripts, "sessions", s.cancel);
    write_file(s.node_path("R1_SessionCluster", ".seeds"), encode_seeds(ev.seeds));
    o.set("session_seed_files", ev.files);
    o.set("session_seeds", ev.seeds.size());
    if (ev.cancelled) mark_cancelled(o, "R1_SessionCluster");

    std::string origin;
    put_field(origin, "origin", "sessions");
    put_field(origin, "files", std::to_string(ev.files));
    put_field(origin, "seeds", std::to_string(ev.seeds.size()));
    put_field(origin, "project", s.opt.project_root);
    write_file(s.node_path("R1_SessionCluster", ".origin"), origin);
    return o;
}

/* ============================================================================
 * R2 - workspace refresh
 * ========================================================================== */

NodeOutcome node_r2(Session& s) {
    NodeOutcome o;
    if (s.opt.workspace_db.empty()) {
        o.add("NODATA:workspace-db-not-configured");
        o.set("mag_nodes", 0);
        o.set("mag_edges", 0);
        return o;
    }
    cyber::arch::MacroArchGraph mag;
    cyber::arch::MagBuildStats mst;
    std::string merr;
    /* A failed rebuild must never leave a stale MAG artifact that a later
     * node would mistake for this run's observation. */
    std::error_code rmec;
    fs::remove(s.root / ".cyber" / "mag.json", rmec);
    if (cyber::arch::build_mag_from_workspace_db(s.opt.workspace_db, mag, &mst, &merr,
                                                s.opt.max_mag_symbols, s.root.string())) {
        o.set("mag_nodes", mag.node_count());
        o.set("mag_edges", mag.edge_count());
        write_file(s.root / ".cyber" / "mag.json", mag.to_json());
    } else {
        o.add("NODATA:mag:" + merr);
        o.set("mag_nodes", 0);
        o.set("mag_edges", 0);
    }
    return o;
}

/* ============================================================================
 * R3 - web survey (5-point NetRails + WebResearcher + provenance)
 * ========================================================================== */

/* At most `max_bytes` of a framed airlock block, cut on a UTF-8 boundary.
 * Quarantined web content is never written to the ledger verbatim. */
std::string capped_airlock_prefix(const std::string& framed, std::size_t max_bytes = 256) {
    if (framed.size() <= max_bytes) return framed;
    std::size_t n = max_bytes;
    while (n > 0 && n < framed.size() &&
           (static_cast<unsigned char>(framed[n]) & 0xC0u) == 0x80u) {
        --n;
    }
    return framed.substr(0, n);
}

/* A prompt-bound framed block, bounded but still a closed envelope: a cut is
 * terminated explicitly so the data never looks like an unterminated block. */
std::string bounded_framed_block(const std::string& framed, std::size_t max_bytes) {
    if (framed.size() <= max_bytes) return framed;
    std::string out = capped_airlock_prefix(framed, max_bytes);
    out += "\n[TRUNCATED]\n</UNTRUSTED_DATA>";
    return out;
}

NodeOutcome node_r3(Session& s) {
    NodeOutcome o;
    std::vector<invent::Seed> seeds;
    std::string provenance;

    if (s.opt.web_hosts.empty() || !s.opt.web_fetcher) {
        o.add("NODATA:web-survey-not-configured");
        write_file(s.node_path("R3_WebSurvey", ".seeds"), encode_seeds(seeds));
        write_file(s.node_path("R3_WebSurvey", ".provenance"), provenance);
        o.set("web_receipts", 0);
        return o;
    }

    cyber::net_search::NetRails rails("cyber-net-rails-hmac-v2",
                                     cyber::net_search::NetTurnBudget{});
    for (const std::string& host : s.opt.web_hosts) rails.allow_host(host);

    std::map<std::string, std::uint64_t> fetch_ts;
    std::map<std::string, cyber::net_search::NetCallReceipt> receipts;
    std::size_t denials = 0;

    const std::string query_terms = s.opt.web_query;
    cyber::web::Fetcher guarded =
        [&](const std::string& url, const std::string& user_agent) -> cyber::web::FetchResult {
        std::string host;
        std::string reason;
        if (rails.gate_deny_before_resolve(url, host, reason) !=
            cyber::net_search::NetRailError::OK) {
            ++denials;
            return {};
        }
        const std::string ip = s.opt.web_resolve ? s.opt.web_resolve(host) : std::string();
        if (rails.gate_deny_before_connect(ip, reason) !=
            cyber::net_search::NetRailError::OK) {
            ++denials;
            return {};
        }
        if (rails.gate_deny_before_request(query_terms, reason) !=
            cyber::net_search::NetRailError::OK) {
            ++denials;
            return {};
        }
        cyber::web::FetchResult fetched = s.opt.web_fetcher(url, user_agent);
        if (fetched.status == 0) return fetched;
        /* Gate 4/5 and the signed receipt over the actual bytes. */
        const cyber::net_search::NetCallReceipt receipt = rails.audited_fetch(
            url, ip, query_terms, fetched.body, fetched.elapsed_ms);
        receipts[url] = receipt;
        if (receipt.error_code != cyber::net_search::NetRailError::OK) {
            ++denials;
            return {};
        }
        fetch_ts[url] = cyber::core::now_ns();
        return fetched;
    };

    cyber::web::WebQuery q;
    q.question = s.opt.web_query.empty() ? std::string("frontier architecture") : s.opt.web_query;
    q.project = s.opt.project_root;
    cyber::web::WebOptions wopt;
    wopt.search_url_template = s.opt.web_search_url_template;
    cyber::web::WebBrief brief = cyber::web::research(q, guarded, wopt);
    for (const std::string& n : brief.nodata) o.add(n);

    std::size_t claims = 0;
    std::size_t quarantined_claims = 0;
    bool        cancelled = false;
    std::set<std::string> seen_urls;
    for (const cyber::web::Passage& p : brief.passages) {
        if (cancel_requested(s)) { cancelled = true; break; }
        const auto receipt = receipts.find(p.url);
        if (receipt == receipts.end() ||
            receipt->second.error_code != cyber::net_search::NetRailError::OK) {
            continue; /* no rail receipt, no claim */
        }
        const auto ts = fetch_ts.find(p.url);
        if (p.source_sha.size() != 64 || ts == fetch_ts.end() || ts->second == 0) continue;

        /* U08 airlock: a web snippet is untrusted external data.  Nothing but
         * the framed block reaches the provenance ledger or a prompt, and a
         * quarantined snippet is stored only as a bounded redacted prefix. */
        const cyber::fortress::AirlockVerdict airlock =
            cyber::fortress::screen_external_text(
                cyber::fortress::TrustOrigin::ExternalWebFetch, p.snippet);

        put_field(provenance, "record", "claim");
        put_field(provenance, "claim",
                  airlock.quarantined ? capped_airlock_prefix(airlock.framed_data_block)
                                      : airlock.framed_data_block);
        put_field(provenance, "url", p.url);
        put_field(provenance, "fetch_ts", std::to_string(ts->second));
        put_field(provenance, "content_sha256", p.source_sha);
        put_field(provenance, "u08_reason", airlock.reason);
        put_field(provenance, "u08_quarantined", airlock.quarantined ? "1" : "0");
        put_field(provenance, "end", "1");
        ++claims;

        if (airlock.quarantined) {
            ++quarantined_claims;
            o.add("NODATA:web-quarantined:" + p.url + ":" + airlock.reason);
            continue;
        }
        if (!seen_urls.insert(p.url).second) continue;
        invent::Seed seed;
        seed.id = "web:" + cyber::core::sha256_hex(p.url + "|" + p.source_sha).substr(0, 16);
        seed.kind = "web";
        seed.text = bounded_framed_block(airlock.framed_data_block, 240);
        seed.evidence = p.url + " sha256=" + p.source_sha;
        seed.scale = invent::Scale::Component;
        seeds.push_back(std::move(seed));
    }

    /* Production Plan 08 path: rank the fetched passages through the webl
     * AVX2 kernel with the scalar oracle cross-check, so harness_research_phase
     * exercises the shipped search library rather than only the callback. */
    if (!brief.passages.empty()) {
        std::vector<cyber::net_search::WebDoc> rank_candidates;
        rank_candidates.reserve(brief.passages.size());
        for (const cyber::web::Passage& p : brief.passages) {
            cyber::net_search::WebDoc d;
            d.title = p.title;
            d.url = p.url;
            d.snippet = p.snippet;
            d.sanitized = true;
            d.fetched_at_ns = cyber::core::now_ns();
            d.provenance.repo_uid =
                "web:" + cyber::core::sha256_hex(p.url).substr(0, 16);
            d.provenance.generation = brief.sha256;
            d.provenance.file = p.url;
            d.provenance.symbol_uid = p.source_sha;
            d.provenance.rights_class = "local_research";
            rank_candidates.push_back(std::move(d));
        }
        const cyber::net_search::WebSearchRunResult ranked =
            cyber::net_search::run_web_search_production(
                q.question, rank_candidates, brief.passages.size());
        o.set("web_rank_code", ranked.code);
        o.set("web_rank_sha", ranked.ranking_sha256);
        o.set("web_rank_docs", ranked.docs.size());
        o.set("web_rank_parity", ranked.avx2_scalar_parity ? std::size_t{1}
                                                            : std::size_t{0});
    } else {
        o.set("web_rank_code", "NODATA:no-passages");
        o.set("web_rank_sha", "");
        o.set("web_rank_docs", std::size_t{0});
        o.set("web_rank_parity", std::size_t{0});
    }

    write_file(s.node_path("R3_WebSurvey", ".seeds"), encode_seeds(seeds));
    write_file(s.node_path("R3_WebSurvey", ".provenance"), provenance);
    o.set("web_receipts", claims);
    o.set("web_quarantined", quarantined_claims);
    o.set("web_passages", brief.passages.size());
    o.set("web_denials", denials);
    o.set("web_brief_sha", brief.sha256);
    if (claims == 0) o.add("NODATA:web-no-receipts");
    if (cancelled) mark_cancelled(o, "R3_WebSurvey");
    return o;
}

/* ============================================================================
 * R4 - blackboard survey (SessionBus + UniversalMemory + native gaps)
 * ========================================================================== */

invent::Seed seed_from_invention(const invent::InventionSeed& is, const std::string& prefix) {
    invent::Seed s;
    s.id = prefix + ":" + is.id;
    s.kind = "native-gap";
    s.text = is.title.empty() ? is.mechanism : is.title;
    s.evidence = is.mechanism + (is.source.empty() ? "" : "|" + is.source);
    s.scale = invent::Scale::Component;
    return s;
}

NodeOutcome node_r4(Session& s) {
    NodeOutcome o;
    std::vector<invent::Seed> seeds;

    if (!s.opt.session_bus_db.empty()) {
        cyber::bus::SessionBus bus;
        std::string berr;
        if (bus.open(s.opt.session_bus_db, berr)) {
            const std::string scope =
                s.opt.project_root.empty() ? std::string("research") : s.opt.project_root;
            const std::vector<cyber::bus::Finding> findings =
                bus.subscribe(scope, 0, 32);
            for (const cyber::bus::Finding& f : findings) {
                invent::Seed seed;
                seed.id = "bus:" + f.id.substr(0, 16);
                seed.kind = "bus-finding";
                seed.text = f.topic.empty() ? f.text : (f.topic + ": " + f.text);
                if (seed.text.size() > 240) seed.text.resize(240);
                seed.evidence = f.id + ":" + cyber::bus::to_string(f.kind);
                seed.scale = invent::Scale::Component;
                seeds.push_back(std::move(seed));
            }
            o.set("bus_findings", findings.size());
        } else {
            o.add("NODATA:session-bus:" + berr);
        }
    } else {
        o.add("NODATA:session-bus-not-configured");
    }

    if (!s.opt.universal_memory_db.empty()) {
        cyber::umem::UniversalMemory memory;
        std::string uerr;
        if (memory.open(s.opt.universal_memory_db, uerr)) {
            const std::vector<cyber::umem::SolvedUnit> recalled =
                memory.recall(s.opt.project_root.empty() ? std::string("architecture")
                                                        : s.opt.project_root,
                              8);
            for (const cyber::umem::SolvedUnit& u : recalled) {
                invent::Seed seed;
                seed.id = "umem:" + u.id.substr(0, 16);
                seed.kind = "solved-unit";
                seed.text = u.problem.size() > 200 ? u.problem.substr(0, 200) : u.problem;
                seed.evidence = std::string("state=") + cyber::umem::to_string(u.state);
                seed.scale = invent::Scale::Component;
                seeds.push_back(std::move(seed));
            }
            o.set("umem_units", recalled.size());
        } else {
            o.add("NODATA:universal-memory:" + uerr);
        }
    } else {
        o.add("NODATA:universal-memory-not-configured");
    }

    if (!s.opt.native_gaps_ledger.empty()) {
        cyber::gaps::GapInputs inputs;
        inputs.workspace_db = s.opt.workspace_db;
        inputs.session_bus_db = s.opt.session_bus_db;
        inputs.harness_roots = {s.root.string()};
        std::error_code ec;
        if (fs::is_directory(s.pmem_dir, ec) && !ec) {
            for (const auto& entry : fs::directory_iterator(s.pmem_dir, ec)) {
                if (!entry.is_regular_file() || entry.path().extension() != ".md") continue;
                inputs.project_memory_md.push_back(read_file(entry.path()));
            }
        }
        cyber::gaps::GapLedger ledger;
        std::string gerr;
        if (ledger.open(s.opt.native_gaps_ledger, gerr)) {
            cyber::gaps::GapCursor cursor =
                cyber::gaps::GapCursor::load(s.opt.native_gaps_cursor, &gerr);
            const cyber::gaps::GapReport report =
                cyber::gaps::run_incremental(inputs, ledger, &cursor, &gerr);
            if (!s.opt.native_gaps_cursor.empty()) {
                std::string serr;
                (void)cursor.save(s.opt.native_gaps_cursor, &serr);
            }
            for (const std::string& n : report.nodata) o.add(n);
            for (const invent::InventionSeed& is :
                 cyber::gaps::to_invention_seeds(ledger, 0)) {
                seeds.push_back(seed_from_invention(is, "gap"));
            }
            o.set("native_gaps", report.gaps.size());
        } else {
            o.add("NODATA:native-gaps:" + gerr);
        }
    } else {
        o.add("NODATA:native-gaps-not-configured");
    }

    write_file(s.node_path("R4_BlackboardSurvey", ".seeds"), encode_seeds(seeds));
    o.set("blackboard_seeds", seeds.size());
    return o;
}

/* ============================================================================
 * R5 - sheaf audit
 * ========================================================================== */

bool load_mag(const Session& s, cyber::arch::MacroArchGraph& mag, std::string* err) {
    const std::string text = read_file(s.root / ".cyber" / "mag.json");
    if (text.empty()) {
        if (err) *err = "NODATA:mag-artifact-missing";
        return false;
    }
    std::string merr;
    mag = cyber::arch::MacroArchGraph::from_json(text, &merr);
    if (!merr.empty()) {
        if (err) *err = "NODATA:mag-artifact:" + merr;
        return false;
    }
    return true;
}

/* Cycle-space dimension of the undirected 1-skeleton: E - V + C. */
std::size_t skeleton_h1(const cyber::arch::MacroArchGraph& mag) {
    std::map<std::string, std::string> parent;
    std::function<std::string(const std::string&)> find = [&](const std::string& x) {
        auto it = parent.find(x);
        if (it == parent.end() || it->second == x) return x;
        const std::string root = find(it->second);
        parent[x] = root;
        return root;
    };
    for (const cyber::arch::Node* n : mag.nodes()) parent[n->id] = n->id;
    const std::size_t v = parent.size();
    std::size_t e = 0;
    for (const cyber::arch::Edge* edge : mag.edges()) {
        ++e;
        if (parent.count(edge->from) == 0 || parent.count(edge->to) == 0) continue;
        const std::string a = find(edge->from);
        const std::string b = find(edge->to);
        if (a != b) parent[a] = b;
    }
    std::set<std::string> roots;
    for (const auto& [id, _] : parent) {
        (void)_;
        roots.insert(find(id));
    }
    const std::size_t c = roots.size();
    return (e + c > v) ? (e + c - v) : 0;
}

/* ============================================================================
 * R5 spectral auditor: interned cellular sheaf over invariant restriction maps
 *
 * The MAG 1-skeleton is a cellular sheaf with one R^3 stalk per vertex holding
 * the three architectural invariants a node declares:
 *   channel 0  plane   - master_plane (L0..L10)
 *   channel 1  ABI     - abi / abi_hash / language
 *   channel 2  schema  - schema / schema_version / index_kind / mag_kind
 *
 * Every edge stalk is R^3 (row r is channel r on every edge, so the 2-cell
 * boundary d1 is a signed identity and d1 * d0 == 0 exactly). Each vertex v
 * gets ONE diagonal restriction P_v = diag(p_v0, p_v1, p_v2) used for every
 * incident edge (a vertex-only map is what makes the complex exact):
 *   - p_vc = 0 when v declares channel c and some neighbor declares c
 *     incompatibly: the contradicted channel is quarantined at v;
 *   - p_vc = 1 otherwise (agreeing, one-sided or both absent).
 * An edge whose two endpoints are both quarantined on c contributes a zero
 * row, i.e. an irreducible H^1 obstruction rather than a resolvable
 * difference. A consistent graph has no quarantined channel, so H^1 = 0.
 *
 * Cost is bounded: O(|E_window| * 3) assembly and a dense SVD over
 * 3 * |V_window| columns. The window is the deterministic id-ordered prefix of
 * the MAG (Options::sheaf_max_nodes / sheaf_max_edges); beyond it the audit is
 * marked truncated rather than silently claiming the whole graph.
 * ========================================================================== */

constexpr uint16_t kSheafChannels = 3; /* plane, ABI, schema */

std::string attr_first(const cyber::arch::Node& n, std::initializer_list<const char*> keys) {
    for (const char* key : keys) {
        const auto it = n.attrs.find(key);
        if (it != n.attrs.end() && !it->second.empty()) return it->second;
    }
    return {};
}

std::string invariant_value(const cyber::arch::Node& n, uint16_t channel) {
    switch (channel) {
        case 0: return n.master_plane;
        case 1: return attr_first(n, {"abi", "abi_hash", "language"});
        case 2: return attr_first(n, {"schema", "schema_version", "index_kind", "mag_kind"});
        default: return {};
    }
}

/* Typed absence never fabricates a contradiction: only two DECLARED values can
 * disagree. */
bool invariants_agree(const std::string& a, const std::string& b) {
    return a.empty() || b.empty() || a == b;
}

/* Default R5 spectrum: the interned cellular sheaf over the MAG 1-skeleton
 * (Plan 30 §7.3.2 / §9.3.1). A clamped solve is a typed NODATA, never a
 * trusted H^1. */
SheafAudit default_sheaf_audit(const cyber::arch::MacroArchGraph& mag,
                               const Options& opt) {
    SheafAudit audit;

    const std::vector<const cyber::arch::Node*> all_nodes = mag.nodes();
    const std::size_t max_nodes =
        opt.sheaf_max_nodes == 0 ? all_nodes.size() : opt.sheaf_max_nodes;
    const std::size_t node_count = std::min(all_nodes.size(), max_nodes);

    std::set<std::string, std::less<>> window;
    cyber::kg::InternedCellularSheaf sheaf;
    std::map<std::string, uint32_t, std::less<>> ids;
    for (std::size_t i = 0; i < node_count; ++i) {
        const cyber::arch::Node& n = *all_nodes[i];
        window.insert(n.id);
        ids[n.id] = sheaf.intern_node(n.id, n.master_plane, kSheafChannels);
    }

    const std::size_t max_edges =
        opt.sheaf_max_edges == 0 ? mag.edge_count() : opt.sheaf_max_edges;
    std::vector<const cyber::arch::Edge*> window_edges;
    for (const cyber::arch::Edge* edge : mag.edges()) {
        if (window.count(edge->from) == 0 || window.count(edge->to) == 0) continue;
        if (window_edges.size() >= max_edges) break;
        window_edges.push_back(edge);
    }

    /* Pass 1: which (vertex, channel) invariants are contradicted by a
     * neighbor? The quarantine is a property of the vertex alone. */
    std::map<std::string, std::array<bool, kSheafChannels>, std::less<>> quarantined;
    for (const cyber::arch::Edge* edge : window_edges) {
        const cyber::arch::Node* a = mag.node(edge->from);
        const cyber::arch::Node* b = mag.node(edge->to);
        if (a == nullptr || b == nullptr) continue;
        for (uint16_t c = 0; c < kSheafChannels; ++c) {
            const std::string va = invariant_value(*a, c);
            const std::string vb = invariant_value(*b, c);
            if (invariants_agree(va, vb)) continue;
            quarantined[edge->from][c] = true;
            quarantined[edge->to][c] = true;
        }
    }

    /* Pass 2: P_v is the same diagonal map on every incident edge, so the
     * 2-cell boundary satisfies d1 * d0 == 0 exactly. */
    std::size_t used_edges = 0;
    for (const cyber::arch::Edge* edge : window_edges) {
        const auto qa = quarantined.find(edge->from);
        const auto qb = quarantined.find(edge->to);
        std::vector<double> rho_src;
        std::vector<double> rho_dst;
        for (uint16_t c = 0; c < kSheafChannels; ++c) {
            const bool bad_a = qa != quarantined.end() && qa->second[c];
            const bool bad_b = qb != quarantined.end() && qb->second[c];
            for (uint16_t k = 0; k < kSheafChannels; ++k) {
                rho_src.push_back((!bad_a && k == c) ? 1.0 : 0.0);
                rho_dst.push_back((!bad_b && k == c) ? 1.0 : 0.0);
            }
        }
        cyber::kg::SheafEdge se;
        se.src_node = ids.at(edge->from);
        se.dst_node = ids.at(edge->to);
        se.rho_src = sheaf.intern_map(rho_src, kSheafChannels, kSheafChannels);
        se.rho_dst = sheaf.intern_map(rho_dst, kSheafChannels, kSheafChannels);
        sheaf.add_edge(se, edge->from + "->" + edge->to);
        ++used_edges;
    }

    audit.audited_nodes = window.size();
    audit.audited_edges = used_edges;
    audit.window_truncated = node_count < all_nodes.size() || used_edges < mag.edge_count();

    const cyber::kg::SheafCohomologyReport report =
        sheaf.compute_cohomology(opt.sheaf_rank_tol);
    audit.gap0 = report.gap0;
    audit.gap1 = report.gap1;
    audit.complex_error = report.complex_error;
    audit.sheaf_clamped = report.h1_clamped;
    if (report.h1_clamped) {
        audit.model = report.nodata_reason.empty()
                          ? "NODATA:cellular-sheaf-clamped"
                          : "NODATA:cellular-sheaf-clamped:" + report.nodata_reason;
        return audit;
    }
    audit.h1 = report.dim_h1;
    audit.sheaf_dim_h1 = report.dim_h1;
    audit.model = "MODEL:cellular-sheaf-invariants";
    audit.obstruction_ids = report.obstruction_witnesses;
    audit.sheaf_witnesses = report.obstruction_witnesses;
    return audit;
}

SheafAudit audit_mag(const cyber::arch::MacroArchGraph& mag, const SheafAuditor& hook,
                     const Options& opt) {
    SheafAudit audit;
    audit.h1 = skeleton_h1(mag);
    audit.contradictions = mag.contradictions().size();
    audit.unwired = mag.unwired_capabilities().size();
    audit.orphans = mag.orphans().size();
    audit.cycles = mag.find_cycles().size();
    for (const std::string& id : mag.contradictions()) audit.obstruction_ids.push_back(id);
    for (const std::string& id : mag.unwired_capabilities()) audit.obstruction_ids.push_back(id);
    for (const std::string& id : mag.orphans()) audit.obstruction_ids.push_back(id);
    // The interned cellular sheaf is the R5 spectrum: an injected auditor
    // (Options::sheaf_audit) overrides the default projection, never the
    // reverse. A report tagged NODATA (clamped/clamped-by-cap) is not trusted
    // for h1 or witnesses - the combinatorial invariant stays.
    const SheafAudit spectral = hook ? hook(mag) : default_sheaf_audit(mag, opt);
    audit.gap0 = spectral.gap0;
    audit.gap1 = spectral.gap1;
    audit.complex_error = spectral.complex_error;
    audit.model = spectral.model.empty() ? "MODEL:injected-cellular-sheaf" : spectral.model;
    audit.sheaf_clamped = spectral.sheaf_clamped;
    audit.audited_nodes = spectral.audited_nodes;
    audit.audited_edges = spectral.audited_edges;
    audit.window_truncated = spectral.window_truncated;
    const bool trusted = audit.model.rfind("NODATA:", 0) != 0;
    if (trusted) {
        if (spectral.h1 != 0) audit.h1 = spectral.h1;
        audit.sheaf_dim_h1 =
            spectral.sheaf_dim_h1 != 0 ? spectral.sheaf_dim_h1 : spectral.h1;
        for (const std::string& id : spectral.obstruction_ids) audit.obstruction_ids.push_back(id);
        audit.sheaf_witnesses = spectral.sheaf_witnesses;
    }
    /* Bounded reconciliation: never more than the configured witness budget. */
    if (audit.sheaf_witnesses.size() > opt.sheaf_max_witnesses) {
        audit.sheaf_witnesses.resize(opt.sheaf_max_witnesses);
    }
    std::sort(audit.obstruction_ids.begin(), audit.obstruction_ids.end());
    audit.obstruction_ids.erase(
        std::unique(audit.obstruction_ids.begin(), audit.obstruction_ids.end()),
        audit.obstruction_ids.end());
    return audit;
}

NodeOutcome node_r5(Session& s) {
    NodeOutcome o;
    cyber::arch::MacroArchGraph mag;
    std::string merr;
    if (s.opt.workspace_db.empty()) {
        o.add("NODATA:workspace-db-not-configured");
    } else if (!load_mag(s, mag, &merr)) {
        o.add(merr);
    }
    const SheafAudit audit = audit_mag(mag, s.opt.sheaf_audit, s.opt);
    o.set("h1", audit.h1);
    o.set("contradictions", audit.contradictions);
    o.set("unwired", audit.unwired);
    o.set("orphans", audit.orphans);
    o.set("cycles", audit.cycles);
    o.set("gap0", roundtrip(audit.gap0));
    o.set("gap1", roundtrip(audit.gap1));
    o.set("complex_error", roundtrip(audit.complex_error));
    o.set("model", audit.model);
    o.set("sheaf_dim_h1", audit.sheaf_dim_h1);
    o.set("sheaf_clamped", audit.sheaf_clamped ? std::size_t{1} : std::size_t{0});
    o.set("sheaf_witnesses", audit.sheaf_witnesses.size());
    o.set("sheaf_window_nodes", audit.audited_nodes);
    o.set("sheaf_window_edges", audit.audited_edges);
    o.set("sheaf_window_truncated", audit.window_truncated ? std::size_t{1} : std::size_t{0});

    /* Typed honesty: an empty window, a clamped solve or a measured zero is
     * recorded as a reason, never as a made-up obstruction. */
    if (mag.node_count() == 0 || mag.edge_count() == 0) {
        o.add("NODATA:sheaf-no-obstruction");
    } else if (audit.sheaf_clamped) {
        o.add("NODATA:sheaf-clamped");
    } else if (audit.sheaf_dim_h1 == 0) {
        o.add("NODATA:sheaf-no-obstruction");
    } else if (audit.sheaf_witnesses.empty()) {
        o.add("NODATA:sheaf-h1-without-witness");
    }

    std::vector<invent::Seed> seeds;
    for (const std::string& id : audit.obstruction_ids) {
        invent::Seed seed;
        seed.id = "audit:" + cyber::core::sha256_hex(id).substr(0, 16);
        seed.kind = "audit";
        seed.text = "resolve the MAG obstruction at " + id;
        seed.evidence = "sheaf:h1=" + std::to_string(audit.h1);
        const cyber::arch::Node* node = mag.node(id);
        if (node != nullptr) {
            seed.target_file = node->attrs.count("target_file") ? node->attrs.at("target_file")
                                                                : std::string();
            seed.target_symbol = node->attrs.count("target_symbol")
                                     ? node->attrs.at("target_symbol")
                                     : std::string();
            seed.plane = node->master_plane;
            seed.plan = node->owning_plan;
            seed.scale = invent::scale_for_node_kind(node->kind);
        } else {
            seed.scale = invent::Scale::Component;
        }
        seeds.push_back(std::move(seed));
    }
    write_file(s.node_path("R5_SheafAudit", ".seeds"), encode_seeds(seeds));

    /* Witnesses are persisted verbatim so R9 can emit one reconciliation plan
     * per highest-energy obstruction without re-solving the sheaf. */
    std::string witness_text;
    for (const std::string& witness : audit.sheaf_witnesses) {
        put_field(witness_text, "record", "sheaf-witness");
        put_field(witness_text, "witness", witness);
        put_field(witness_text, "end", "1");
    }
    write_file(s.node_path("R5_SheafAudit", ".witnesses"), witness_text);
    return o;
}

/* One decoded R5 obstruction witness. The witness string is the sheaf's own
 * `key=value|key=value|...` format; a value may contain '=' but not '|'. */
struct SheafWitness {
    std::string witness;
    std::string plane_a;
    std::string plane_b;
    std::string node_a;
    std::string node_b;
    std::string edge;
    std::string residual;
};

std::vector<SheafWitness> decode_sheaf_witnesses(std::string_view text) {
    std::vector<SheafWitness> out;
    std::size_t pos = 0;
    std::string key;
    std::string value;
    while (pos < text.size()) {
        if (!take_field(text, pos, key, value) || key != "record" || value != "sheaf-witness") {
            break;
        }
        SheafWitness w;
        bool ended = false;
        while (take_field(text, pos, key, value)) {
            if (key == "end") { ended = true; break; }
            if (key == "witness") {
                w.witness = value;
                std::size_t begin = 0;
                while (begin <= value.size()) {
                    std::size_t end = value.find('|', begin);
                    if (end == std::string::npos) end = value.size();
                    const std::string part = value.substr(begin, end - begin);
                    const std::size_t eq = part.find('=');
                    if (eq != std::string::npos) {
                        const std::string k = part.substr(0, eq);
                        const std::string v = part.substr(eq + 1);
                        if (k == "plane_a") w.plane_a = v;
                        else if (k == "plane_b") w.plane_b = v;
                        else if (k == "node_a") w.node_a = v;
                        else if (k == "node_b") w.node_b = v;
                        else if (k == "edge") w.edge = v;
                        else if (k == "residual") w.residual = v;
                    }
                    if (end == value.size()) break;
                    begin = end + 1;
                }
            }
        }
        if (!ended) break;
        out.push_back(std::move(w));
    }
    return out;
}

/* Lowercase ASCII slug: every run of non-alphanumerics becomes one '-'. */
std::string slugify(std::string_view text) {
    std::string out;
    for (const char ch : text) {
        const unsigned char uc = static_cast<unsigned char>(ch);
        if (std::isalnum(uc) != 0) {
            out.push_back(static_cast<char>(std::tolower(uc)));
        } else if (!out.empty() && out.back() != '-') {
            out.push_back('-');
        }
    }
    while (!out.empty() && out.back() == '-') out.pop_back();
    return out.empty() ? std::string("unknown") : out;
}

/* Stable dedupe key for a sheaf witness: planes + nodes + a hash of the edge
 * (the residual is measured energy, not identity, so it is excluded). */
std::string sheaf_title_slug(const SheafWitness& w) {
    return "sheaf-h1-" + slugify(w.plane_a) + "-" + slugify(w.plane_b) + "-" +
           slugify(w.node_a) + "-" + slugify(w.node_b) + "-" +
           cyber::core::sha256_hex(w.edge).substr(0, 8);
}

/* ============================================================================
 * R6 - frontier ideation node
 * ========================================================================== */

struct FrontierPart {
    std::string              id;
    std::string              question;
    std::string              answer;
    std::vector<std::string> evidence;
    std::string              status; /* Answered | NODATA:<reason> */
};

struct FrontierReport {
    std::vector<FrontierPart> parts;
    std::vector<invent::Seed> seeds;
    std::string              sha256;
};

bool has_hype_claim(std::string_view text) {
    const std::string lower = [&] {
        std::string out;
        for (char c : text) out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        return out;
    }();
    return lower.find("room-temperature quantum") != std::string::npos ||
           lower.find("physical spacetime") != std::string::npos ||
           lower.find("quantum speedup") != std::string::npos ||
           lower.find("faster than light") != std::string::npos;
}

FrontierReport run_frontier_mandate(const Session& s,
                                    const std::vector<invent::Seed>& base,
                                    std::size_t mag_nodes,
                                    std::size_t mag_edges,
                                    std::size_t sources,
                                    std::size_t records,
                                    std::size_t prior_plans) {
    FrontierReport report;
    auto add_part = [&report](std::string id, std::string question) -> FrontierPart& {
        FrontierPart part;
        part.id = std::move(id);
        part.question = std::move(question);
        report.parts.push_back(std::move(part));
        return report.parts.back();
    };

    /* (1) What a top professional does that you did not ask for. */
    {
        FrontierPart& part = add_part(
            "1-unasked-professional",
            "Which non-obvious, load-bearing system is missing even though nobody asked?");
        std::set<std::string> unwired;
        cyber::arch::MacroArchGraph mag;
        std::string merr;
        if (load_mag(s, mag, &merr)) {
            for (const std::string& id : mag.unwired_capabilities()) unwired.insert(id);
        }
        for (const std::string& id : unwired) {
            invent::Seed seed;
            seed.id = "frontier:1:" + cyber::core::sha256_hex(id).substr(0, 16);
            seed.kind = "frontier:unasked-professional";
            seed.text = "close the production call path for " + id;
            seed.evidence = "MAG capability with no Evidences/WiredTo edge";
            seed.scale = invent::Scale::Component;
            report.seeds.push_back(std::move(seed));
        }
        part.answer = "unwired_capabilities=" + std::to_string(unwired.size());
        part.status = unwired.empty() ? "NODATA:no-unwired-capabilities" : "Answered";
    }

    /* (2) The rawest materials to start from. */
    {
        FrontierPart& part =
            add_part("2-rawest-materials", "Which raw materials are actually available?");
        part.answer = "agent_sources=" + std::to_string(sources) +
                      "; records=" + std::to_string(records);
        if (sources > 0) {
            invent::Seed seed;
            seed.id = "frontier:2:raw-agent-stores";
            seed.kind = "frontier:raw-materials";
            seed.text = "mine raw agent session tables directly instead of pre-digested summaries";
            seed.evidence = "sources=" + std::to_string(sources);
            seed.scale = invent::Scale::Component;
            report.seeds.push_back(std::move(seed));
            part.status = "Answered";
        } else {
            part.status = "NODATA:no-agent-sources";
        }
    }

    /* (3) Specific methods and tools. */
    {
        FrontierPart& part =
            add_part("3-methods-tools", "Which methods and tools does the MAG already expose?");
        part.answer = "mag_nodes=" + std::to_string(mag_nodes) +
                      "; mag_edges=" + std::to_string(mag_edges);
        part.status = (mag_nodes > 0) ? "Answered" : "NODATA:no-mag";
    }

    /* (4) Independent falsifiable evidence. */
    {
        FrontierPart& part = add_part(
            "4-independent-evidence",
            "Does every idea carry a target and a test that could fail independently?");
        std::size_t unresolved = 0;
        for (const invent::Seed& seed : base) {
            if (!seed.target_file.empty() || !seed.target_symbol.empty()) continue;
            ++unresolved;
            invent::Seed fix;
            fix.id = "frontier:4:" + seed.id;
            fix.kind = "frontier:independent-evidence";
            fix.text = "resolve a concrete target and a falsifiable acceptance test for " + seed.id;
            fix.evidence = "seed has no target_file/target_symbol";
            fix.plane = seed.plane;
            fix.plan = seed.plan;
            fix.scale = seed.scale;
            report.seeds.push_back(std::move(fix));
        }
        part.answer = "seeds=" + std::to_string(base.size()) +
                      "; unresolved_targets=" + std::to_string(unresolved);
        part.status = base.empty() ? "NODATA:no-seeds" : "Answered";
    }

    /* (5) Challenge the industry narrative, push the true frontier. */
    {
        FrontierPart& part = add_part(
            "5-challenge-narrative",
            "Is every frontier claim matched by a control and a pre-registered kill line?");
        std::size_t hype = 0;
        for (const invent::Seed& seed : base) {
            if (!has_hype_claim(seed.text + " " + seed.evidence)) continue;
            ++hype;
            invent::Seed control;
            control.id = "frontier:5:" + seed.id;
            control.kind = "frontier:matched-control";
            control.text = "pre-register a matched control and a kill line for " + seed.id;
            control.evidence = "hype-class claim without a control";
            control.plane = seed.plane;
            control.plan = seed.plan;
            control.scale = seed.scale;
            report.seeds.push_back(std::move(control));
        }
        part.answer = "hype_claims=" + std::to_string(hype);
        part.status = base.empty() ? "NODATA:no-seeds" : "Answered";
    }

    /* (6) Dynamic, self-tuning unified architecture. */
    {
        FrontierPart& part = add_part(
            "6-dynamic-architecture",
            "Is every work item bound to a master plane and an owning plan?");
        std::size_t unbound = 0;
        for (const invent::Seed& seed : base) {
            if (!seed.plane.empty() && !seed.plan.empty()) continue;
            ++unbound;
            invent::Seed bind;
            bind.id = "frontier:6:" + seed.id;
            bind.kind = "frontier:plan-binding";
            bind.text = "bind " + seed.id + " to a master plane and an owning plan (CW_R20_NO_ORPHAN_WORK)";
            bind.evidence = "plane=" + (seed.plane.empty() ? "NODATA" : seed.plane) +
                            "; plan=" + (seed.plan.empty() ? "NODATA" : seed.plan);
            bind.target_file = seed.target_file;
            bind.target_symbol = seed.target_symbol;
            bind.scale = seed.scale;
            report.seeds.push_back(std::move(bind));
        }
        part.answer = "seeds=" + std::to_string(base.size()) +
                      "; unbound=" + std::to_string(unbound) +
                      "; prior_plans=" + std::to_string(prior_plans);
        part.status = base.empty() ? "NODATA:no-seeds" : "Answered";
    }

    std::string canonical = "frontier-mandate-v1\n";
    for (const FrontierPart& part : report.parts) {
        put_field(canonical, "part", part.id);
        put_field(canonical, "question", part.question);
        put_field(canonical, "answer", part.answer);
        put_field(canonical, "status", part.status);
    }
    for (const invent::Seed& seed : report.seeds) put_field(canonical, "seed", seed.id);
    report.sha256 = cyber::core::sha256_hex(canonical);
    return report;
}

std::string encode_frontier(const FrontierReport& report) {
    std::string out;
    for (const FrontierPart& part : report.parts) {
        put_field(out, "record", "frontier-part");
        put_field(out, "id", part.id);
        put_field(out, "question", part.question);
        put_field(out, "answer", part.answer);
        put_field(out, "status", part.status);
        put_field(out, "end", "1");
    }
    put_field(out, "record", "frontier-sha");
    put_field(out, "sha256", report.sha256);
    put_field(out, "end", "1");
    return out;
}

NodeOutcome node_r6(Session& s) {
    NodeOutcome o;
    std::vector<invent::Seed> seeds;
    std::size_t mag_seed_count = 0;

    cyber::arch::MacroArchGraph mag;
    std::string merr;
    const bool have_mag = !s.opt.workspace_db.empty() && load_mag(s, mag, &merr);
    if (!have_mag && !s.opt.workspace_db.empty()) o.add(merr);

    {
        std::vector<cyber::arch::Node> nodes;
        for (const cyber::arch::Node* n : mag.nodes()) nodes.push_back(*n);
        std::vector<invent::Seed> mag_seeds = invent::collect_mag_seeds(
            nodes, mag.contradictions(), mag.unwired_capabilities());
        mag_seed_count = mag_seeds.size();
        for (invent::Seed& seed : mag_seeds) seeds.push_back(std::move(seed));
    }

    auto append_file = [&seeds, &o](const std::string& path, const char* label) {
        std::vector<invent::Seed> more;
        if (!decode_seeds(read_file(path), more)) {
            o.add(std::string("NODATA:seed-artifact:") + label);
            return;
        }
        for (invent::Seed& seed : more) seeds.push_back(std::move(seed));
    };
    append_file(s.node_path("R1_SessionCluster", ".seeds"), "R1");
    append_file(s.node_path("R3_WebSurvey", ".seeds"), "R3");
    append_file(s.node_path("R4_BlackboardSurvey", ".seeds"), "R4");
    append_file(s.node_path("R5_SheafAudit", ".seeds"), "R5");

    std::vector<std::pair<std::string, std::pair<std::size_t, std::size_t>>> origins;
    bool mining_cancelled = false;

    const std::string plans_dir =
        s.opt.plans_dir.empty() ? (s.root / "plans").string() : s.opt.plans_dir;
    {
        const EvidenceSeeds ev = mechanism_seeds_from(plans_dir, "plans", true, s.cancel);
        for (const invent::Seed& seed : ev.seeds) seeds.push_back(seed);
        origins.push_back({"plans", {ev.files, ev.seeds.size()}});
        mining_cancelled = mining_cancelled || ev.cancelled;
    }
    {
        /* Operator-owned resolution, not a hardcoded trust flag: a local
         * workspace repo under $HOME (with no dependency-cache component) is
         * the operator's own material; anything else keeps the default-deny
         * RIGHTS sidecar path. */
        const bool workspace_owned = workspace_dir_is_operator_owned(s.opt.corpus_dir);
        const EvidenceSeeds ev =
            mechanism_seeds_from(s.opt.corpus_dir, "workspace", workspace_owned, s.cancel);
        for (const invent::Seed& seed : ev.seeds) seeds.push_back(seed);
        origins.push_back({"workspace", {ev.files, ev.seeds.size()}});
        mining_cancelled = mining_cancelled || ev.cancelled;
    }
    /* The R1 origin file, so the ledger records it even on a resumed run. */
    {
        const auto fields = parse_fields(read_file(s.node_path("R1_SessionCluster", ".origin")));
        const auto files = fields.find("files");
        const auto count = fields.find("seeds");
        const auto project = fields.find("project");
        origins.push_back({"sessions",
                           {files == fields.end() ? 0 : std::stoull(files->second),
                            count == fields.end() ? 0 : std::stoull(count->second)}});
        std::string origin_text;
        put_field(origin_text, "origin", "sessions");
        put_field(origin_text, "files", files == fields.end() ? "0" : files->second);
        put_field(origin_text, "seeds", count == fields.end() ? "0" : count->second);
        put_field(origin_text, "project", project == fields.end() ? "" : project->second);
        write_file(s.node_path("R6_FrontierIdeationNode", ".session-origin"), origin_text);
    }

    /* Prior sessions' plans: iterate, never overwrite blindly. Only proposed
     * rows are read back; macro/constraint rows are this run's baseline. */
    std::vector<PriorPlan> prior;
    std::size_t prior_findings = 0;
    {
        Db ldb;
        std::error_code ec;
        if (fs::exists(s.ledger_db, ec) && !ec &&
            open_db(s.ledger_db, SQLITE_OPEN_READONLY, ldb)) {
            const auto& api = Api::get();
            if (table_exists(ldb.h, "architecture_plan")) {
                sqlite3_stmt* raw = nullptr;
                if (api.prepare_v2(ldb.h,
                                   "SELECT plan_id,title,statement,target_file,target_symbol"
                                   " FROM architecture_plan WHERE status='proposed'"
                                   " ORDER BY plan_id",
                                   -1, &raw, nullptr) == SQLITE_OK &&
                    raw != nullptr) {
                    while (api.step(raw) == SQLITE_ROW) {
                        prior.push_back(PriorPlan{column_text(raw, 0), column_text(raw, 1),
                                                  column_text(raw, 2), column_text(raw, 3),
                                                  column_text(raw, 4)});
                    }
                    api.finalize(raw);
                }
            }
            if (table_exists(ldb.h, "architecture_finding")) {
                sqlite3_stmt* raw = nullptr;
                if (api.prepare_v2(ldb.h,
                                   "SELECT COUNT(*) FROM architecture_finding"
                                   " WHERE kind='ideated_delta'",
                                   -1, &raw, nullptr) == SQLITE_OK &&
                    raw != nullptr) {
                    if (api.step(raw) == SQLITE_ROW) prior_findings = static_cast<std::size_t>(api.column_int64(raw, 0));
                    api.finalize(raw);
                }
            }
        }
    }
    write_file(s.node_path("R6_FrontierIdeationNode", ".prior"), encode_prior_plans(prior));
    o.set("prior_plans", prior.size());
    o.set("prior_findings", prior_findings);

    const auto r0_fields = s.read_kv("R0_IngestDelta");
    const auto count_of = [](const std::map<std::string, std::string>& fields, const char* key) {
        const auto it = fields.find(key);
        if (it == fields.end()) return std::size_t{0};
        try { return static_cast<std::size_t>(std::stoull(it->second)); } catch (...) { return std::size_t{0}; }
    };
    const FrontierReport frontier =
        run_frontier_mandate(s, seeds, mag.node_count(), mag.edge_count(),
                             count_of(r0_fields, "sources"), count_of(r0_fields, "records"),
                             prior.size());
    for (const invent::Seed& seed : frontier.seeds) seeds.push_back(seed);
    write_file(s.node_path("R6_FrontierIdeationNode", ".frontier"), encode_frontier(frontier));
    std::size_t frontier_parts = 0;
    for (const FrontierPart& part : frontier.parts) {
        if (part.status == "Answered") ++frontier_parts;
    }
    o.set("frontier_parts", frontier_parts);
    o.set("frontier_sha", frontier.sha256);

    /* Campaign focus: an explicit ideation input, injected as a seed so both
     * the model proposer and the deterministic templates see it. Its digest is
     * checkpointed with this node, so a run can prove which focus produced it. */
    if (!s.focus.empty()) {
        invent::Seed focus_seed;
        focus_seed.id = "campaign-focus:" + s.focus_sha256.substr(0, 16);
        focus_seed.kind = "campaign-focus";
        focus_seed.text = s.focus;
        focus_seed.evidence = "named research campaign focus (focus-v1)";
        focus_seed.scale = invent::Scale::Plan;
        seeds.push_back(std::move(focus_seed));
    }

    std::sort(seeds.begin(), seeds.end(),
              [](const invent::Seed& a, const invent::Seed& b) { return a.id < b.id; });
    seeds.erase(std::unique(seeds.begin(), seeds.end(),
                            [](const invent::Seed& a, const invent::Seed& b) {
                                return a.id == b.id;
                            }),
                seeds.end());
    o.set("seeds", seeds.size());
    o.set("mag_seeds", mag_seed_count);
    o.set("evidence_seeds", seeds.size() > mag_seed_count ? seeds.size() - mag_seed_count : 0);

    std::string origin_text;
    for (const auto& [name, counts] : origins) {
        put_field(origin_text, "record", "origin");
        put_field(origin_text, "origin", name);
        put_field(origin_text, "files", std::to_string(counts.first));
        put_field(origin_text, "seeds", std::to_string(counts.second));
        put_field(origin_text, "end", "1");
    }
    write_file(s.node_path("R6_FrontierIdeationNode", ".origins"), origin_text);

    std::vector<invent::Candidate> ideated;
    /* G05 counters (Plan 30 §7.1.2), measured from the ideation call:
     *   proposals_llm   ideas the proposer returned (wrapper count);
     *   pipe_collisions the "NODATA:proposal:duplicate" drops the dedupe key
     *                   produced inside invent() (minus any the proposer itself
     *                   reported, so its own note is never double counted);
     *   proposals_tpl   template candidates that survived ranking (a proposed
     *                   candidate is the only one with operator PROPOSER). */
    std::size_t proposals_llm = 0;
    std::size_t proposals_tpl = 0;
    std::size_t pipe_collisions = 0;
    bool        node_cancelled = mining_cancelled;
    if (node_cancelled || cancel_requested(s)) {
        node_cancelled = true;
        o.add("NODATA:ideation-skipped:cancelled");
    } else if (seeds.empty()) {
        o.add("NODATA:no-seeds");
    } else {
        const std::vector<std::string> signatures = invent::collect_plan_signatures(plans_dir);
        std::string ideate_nodata;
        std::string proposer_nodata;
        bool        proposer_cancelled = false;
        invent::IdeationProposer measured = s.opt.proposer;
        if (measured) {
            /* The proposer is the long pole of ideation (it may be an LLM
             * call), so the cancel authority is polled immediately before and
             * after it. invent() itself is a bounded deterministic pass and is
             * not preemptible: the check after it bounds the rest. */
            measured = [base = s.opt.proposer, &proposals_llm, &proposer_nodata,
                        &s, &proposer_cancelled](
                           const std::vector<invent::Seed>& usable, std::size_t max_ideas,
                           std::string* nodata) {
                if (cancel_requested(s)) {
                    proposer_cancelled = true;
                    if (nodata != nullptr) {
                        *nodata += "NODATA:research-cancelled:R6_FrontierIdeationNode";
                    }
                    return std::vector<invent::ProposedIdea>{};
                }
                std::vector<invent::ProposedIdea> ideas = base(usable, max_ideas, nodata);
                proposals_llm += ideas.size();
                if (nodata != nullptr) proposer_nodata += *nodata;
                if (cancel_requested(s)) proposer_cancelled = true;
                return ideas;
            };
        }
        ideated = invent::invent(seeds, signatures, s.opt.max_ideation_candidates,
                                 &ideate_nodata, measured);
        if (!ideate_nodata.empty()) o.add(ideate_nodata);
        const std::size_t dropped =
            count_occurrences(ideate_nodata, "NODATA:proposal:duplicate");
        const std::size_t proposer_dropped =
            count_occurrences(proposer_nodata, "NODATA:proposal:duplicate");
        pipe_collisions = dropped > proposer_dropped ? dropped - proposer_dropped : 0;
        for (const invent::Candidate& c : ideated) {
            if (c.operator_name != "PROPOSER") ++proposals_tpl;
        }
        if (proposer_cancelled || cancel_requested(s)) {
            node_cancelled = true;
            o.add("NODATA:ideation-incomplete:cancelled");
        }
    }
    if (!s.opt.proposer) o.add("NODATA:no-llm-proposer");
    o.set("proposals_llm", proposals_llm);
    o.set("proposals_tpl", proposals_tpl);
    o.set("pipe_collisions", pipe_collisions);
    o.set("ideated_candidates", ideated.size());
    if (node_cancelled) mark_cancelled(o, "R6_FrontierIdeationNode");
    write_file(s.node_path("R6_FrontierIdeationNode", ".candidates"), encode_candidates(ideated));
    {
        std::string focus_text;
        put_field(focus_text, "record", "research-focus");
        put_field(focus_text, "node", "R6_FrontierIdeationNode");
        put_field(focus_text, "identity", "focus-v1");
        put_field(focus_text, "focus", s.focus);
        put_field(focus_text, "focus_sha256", s.focus_sha256);
        write_file(s.node_path("R6_FrontierIdeationNode", ".focus"), focus_text);
    }
    o.set("focus_sha256",
          s.focus.empty() ? std::string("NODATA:focus-not-consumed") : s.focus_sha256);
    return o;
}

/* ============================================================================
 * R7 - adversarial critique
 * ========================================================================== */

struct AcceptanceParts {
    std::string metric;
    std::string control;
    std::string threshold;
};

AcceptanceParts parse_acceptance(const std::string& text) {
    AcceptanceParts parts;
    std::size_t begin = 0;
    while (begin <= text.size()) {
        std::size_t end = text.find(';', begin);
        if (end == std::string::npos) end = text.size();
        std::string part = text.substr(begin, end - begin);
        const std::size_t eq = part.find('=');
        if (eq != std::string::npos) {
            std::string key = part.substr(0, eq);
            std::string value = part.substr(eq + 1);
            const auto trim = [](std::string& v) {
                while (!v.empty() && std::isspace(static_cast<unsigned char>(v.front()))) v.erase(v.begin());
                while (!v.empty() && std::isspace(static_cast<unsigned char>(v.back()))) v.pop_back();
            };
            trim(key);
            trim(value);
            if (key == "metric") parts.metric = value;
            else if (key == "control") parts.control = value;
            else if (key == "threshold") parts.threshold = value;
        }
        if (end == text.size()) break;
        begin = end + 1;
    }
    return parts;
}

std::string normalize_acceptance(const std::string& text) {
    std::string out;
    bool pending = false;
    for (char ch : text) {
        const unsigned char uc = static_cast<unsigned char>(ch);
        if (std::isalnum(uc) != 0) {
            if (pending && !out.empty()) out.push_back(' ');
            pending = false;
            out.push_back(static_cast<char>(std::tolower(uc)));
        } else {
            pending = true;
        }
    }
    return out;
}

NodeOutcome node_r7(Session& s) {
    NodeOutcome o;
    std::vector<invent::Candidate> in;
    if (!decode_candidates(read_file(s.node_path("R6_FrontierIdeationNode", ".candidates")),
                           in)) {
        o.add("NODATA:candidate-artifact");
    }
    std::vector<invent::Candidate> kept;
    std::map<std::string, std::size_t> rejection_counts;
    bool        cancelled = false;
    for (invent::Candidate& c : in) {
        if (cancel_requested(s)) { cancelled = true; break; }
        std::vector<std::string> reasons;
        if (c.acceptance_test.empty()) {
            reasons.push_back("NODATA:no-acceptance-test");
        } else {
            const AcceptanceParts parts = parse_acceptance(c.acceptance_test);
            if (parts.control.empty()) reasons.push_back("NODATA:no-control");
            if (!parts.metric.empty() && !parts.control.empty() &&
                normalize_acceptance(parts.metric) == normalize_acceptance(parts.control)) {
                reasons.push_back("NODATA:control-equals-candidate");
            }
        }
        if (has_hype_claim(c.thesis)) reasons.push_back("QUARANTINE:frontier-hype-no-control");
        if (s.opt.critic) {
            try {
                for (const std::string& reason : s.opt.critic(c)) reasons.push_back(reason);
            } catch (const std::exception& e) {
                reasons.push_back(std::string("NODATA:critic-exception:") + e.what());
            } catch (...) {
                reasons.push_back("NODATA:critic-exception");
            }
        }
        if (reasons.empty()) {
            kept.push_back(std::move(c));
        } else {
            /* Count rejections by reason; the unbounded per-candidate list
             * would overflow the DAG node output and starve R8/R9 on large
             * ideation runs. The full candidate set stays on disk. */
            for (const std::string& reason : reasons) ++rejection_counts[reason];
        }
    }
    write_file(s.node_path("R7_AdversarialCritique", ".candidates"), encode_candidates(kept));
    o.set("critiqued", in.size());
    o.set("kept", kept.size());
    o.set("rejected", in.size() - kept.size());
    if (!rejection_counts.empty()) {
        std::ostringstream summary;
        summary << "NODATA:critique-rejected";
        for (const auto& [reason, count] : rejection_counts) {
            summary << ":" << reason << "=" << count;
        }
        o.add(summary.str());
    }
    if (cancelled) {
        o.set("critiqued_completed", kept.size());
        mark_cancelled(o, "R7_AdversarialCritique");
    }
    return o;
}

/* ============================================================================
 * R8 - scope expansion (ResearchWorkflow campaign, max_depth = 2)
 * ========================================================================== */

invent::CampaignKind campaign_kind_for(invent::Scale scale) {
    switch (scale) {
        case invent::Scale::Plane:
        case invent::Scale::Plan:
        case invent::Scale::Section: return invent::CampaignKind::Architecture;
        case invent::Scale::Module:
        case invent::Scale::Component: return invent::CampaignKind::Discovery;
        case invent::Scale::File:
        case invent::Scale::Class: return invent::CampaignKind::Verification;
        case invent::Scale::Function:
        case invent::Scale::Symbol: return invent::CampaignKind::Kernel;
        case invent::Scale::Field:
        case invent::Scale::ConfigKey: return invent::CampaignKind::Memory;
        case invent::Scale::Route:
        case invent::Scale::Table: return invent::CampaignKind::Simulation;
    }
    return invent::CampaignKind::Discovery;
}

NodeOutcome node_r8(Session& s) {
    NodeOutcome o;
    std::vector<invent::Candidate> candidates;
    if (!decode_candidates(read_file(s.node_path("R7_AdversarialCritique", ".candidates")),
                           candidates)) {
        o.add("NODATA:candidate-artifact");
    }

    Hooks hooks = s.opt.campaign_hooks;
    hooks.expand = [&s, inner = hooks.expand, candidates](
                       const ResearchCampaign& campaign, std::size_t round,
                       const std::vector<ResearchArtifact>& prior) {
        /* The campaign's expand hook is the per-round admission point, so the
         * cancel authority is polled there: a cancelled campaign stops
         * expanding instead of running every remaining round. */
        if (cancel_requested(s)) return std::vector<invent::InventionSeed>{};
        if (inner) return inner(campaign, round, prior);
        std::vector<invent::InventionSeed> out;
        for (const invent::Candidate& c : candidates) {
            invent::InventionSeed seed;
            seed.id = c.id;
            seed.title = c.title.empty() ? c.id : c.title;
            seed.mechanism = c.operator_name + ":" + c.verdict;
            seed.source = c.target_file.empty() ? std::string("w1:research")
                                                : ("w1:" + c.target_file);
            seed.kind = campaign_kind_for(c.scale);
            seed.evidence = c.parent_seeds;
            if (!s.focus.empty()) seed.evidence.push_back("focus-v1:" + s.focus);
            out.push_back(std::move(seed));
        }
        return out;
    };

    ResearchConfig config;
    config.project = s.opt.project_root;
    ResearchWorkflow workflow(config, hooks);

    ResearchCampaign campaign;
    campaign.id = "w1-" + s.run_key.substr(0, 12);
    campaign.question = s.opt.project_root.empty()
                            ? std::string("close the research delta for the cyber harness")
                            : ("close the research delta for " + s.opt.project_root);
    campaign.project = s.opt.project_root;
    campaign.rounds = s.opt.campaign_rounds;
    campaign.breadth = s.opt.campaign_breadth;
    campaign.max_expansions = s.opt.campaign_max_expansions;
    campaign.max_depth = 2; /* Plan 30 W1 R8: ScopeNeed recursion depth */
    /* The campaign focus is an explicit input of scope expansion: it steers
     * the campaign question and every expansion seed's evidence. */
    if (!s.focus.empty()) campaign.question += "; focus-v1: " + s.focus;

    const CampaignReport report = workflow.run_campaign(campaign);
    o.set("campaign_stop", report.stop_reason);
    o.set("campaign_rounds", report.rounds_run);
    o.set("campaign_axes", report.axes_explored);
    o.set("campaign_expansions", report.expansions.size());
    o.set("campaign_expansions_built", report.expansions_built);
    o.set("campaign_sub_questions", report.sub_questions.size());
    o.set("campaign_sha", report.sha256);
    o.set("campaign_information_gain_bits", roundtrip(report.information_gain_bits));
    {
        std::string focus_text;
        put_field(focus_text, "record", "research-focus");
        put_field(focus_text, "node", "R8_ScopeExpansion");
        put_field(focus_text, "identity", "focus-v1");
        put_field(focus_text, "focus", s.focus);
        put_field(focus_text, "focus_sha256", s.focus_sha256);
        write_file(s.node_path("R8_ScopeExpansion", ".focus"), focus_text);
    }
    o.set("focus_sha256",
          s.focus.empty() ? std::string("NODATA:focus-not-consumed") : s.focus_sha256);
    if (report.expansions.empty()) o.add("NODATA:no-scope-expansion");
    if (cancel_requested(s)) {
        o.add("NODATA:campaign-stopped:cancelled");
        mark_cancelled(o, "R8_ScopeExpansion");
    }
    return o;
}

/* ============================================================================
 * R9 - plan synthesis
 * ========================================================================== */

/* G05 raw artifact (Plan 30 §12.2): the research loop's measured counters,
 * written beside the architecture ledger - the directory the gate producer
 * reads ($OUT_DIR/G05/injection.json when the ledger is
 * $OUT_DIR/G05/architecture_ledger.db). Every field is this run's measurement
 * or a typed NODATA: a counter that was never measured is never written as a
 * zero. Deterministic apart from `receipt_sha256`, which binds the run. */
void emit_injection_artifact(const Session& s, std::size_t proposals_llm,
                             std::size_t proposals_tpl, std::size_t pipe_collisions,
                             bool ideation_measured, std::size_t goals_dispatched,
                             bool goals_measured, const std::string& receipt_sha256,
                             NodeOutcome& o) {
    /* A counter that was never measured is a typed NODATA, never a zero. The
     * ideation counters are measured iff R6 actually ran invent() (it reports
     * NODATA:no-seeds when the MAG/corpus produced no seed). */
    const std::string unmeasured = "\"NODATA:no-seeds\"";
    std::string body = "{";
    body += "\"llm_first_proposals\":";
    body += ideation_measured ? std::to_string(proposals_llm) : unmeasured;
    body += ",\"template_fallback_proposals\":";
    body += ideation_measured ? std::to_string(proposals_tpl) : unmeasured;
    body += ",\"pipe_collisions\":";
    body += ideation_measured ? std::to_string(pipe_collisions) : unmeasured;
    body += ",\"goals_dispatched\":";
    body += goals_measured ? std::to_string(goals_dispatched)
                           : std::string("\"NODATA:goals-db-unreadable\"");
    std::error_code ec;
    const bool ledger_present = fs::exists(s.ledger_db, ec) && !ec;
    body += ",\"ledger_db_present\":";
    body += ledger_present ? "true" : "false";
    body += ",\"receipt_sha256\":";
    body += receipt_sha256.empty() ? std::string("\"NODATA:ledger-receipt-not-derived\"")
                                  : "\"" + receipt_sha256 + "\"";
    body += "}\n";
    if (!write_file(fs::path(s.ledger_db).parent_path() / "injection.json", body)) {
        o.add("NODATA:injection-artifact-write");
    }
}

NodeOutcome node_r9(Session& s) {
    NodeOutcome o;
    if (cancel_requested(s)) {
        /* No plan row, no run row: nothing was synthesized, and the DAG
         * checkpoint records the node itself as cancelled. */
        mark_cancelled(o, "R9_PlanSynthesis");
        return o;
    }

    std::vector<invent::Candidate> candidates;
    if (!decode_candidates(read_file(s.node_path("R7_AdversarialCritique", ".candidates")),
                           candidates)) {
        o.add("NODATA:candidate-artifact");
    }
    const invent::ArchitectureDelta delta = invent::unify(candidates);
    o.set("delta_items", delta.items.size());
    if (!delta.items.empty()) o.set("delta_sha", delta.delta_sha256);
    o.set("delta_id", delta.id);

    Db db;
    if (!open_db(s.ledger_db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, db)) {
        o.ok = false;
        o.add("NODATA:ledger-open-failed");
        return o;
    }
    std::string serr;
    const char* schema =
        "PRAGMA journal_mode=WAL;"
        "CREATE TABLE IF NOT EXISTS research_run("
        " run_id TEXT PRIMARY KEY, ts_ns INTEGER NOT NULL, sources INTEGER NOT NULL,"
        " records INTEGER NOT NULL, sessions INTEGER NOT NULL,"
        " projects_folded INTEGER NOT NULL, mag_nodes INTEGER NOT NULL,"
        " mag_edges INTEGER NOT NULL, memory_sha TEXT NOT NULL,"
        " status TEXT NOT NULL, nodata TEXT NOT NULL);"
        "CREATE TABLE IF NOT EXISTS architecture_plan("
        " plan_id TEXT PRIMARY KEY, revision INTEGER NOT NULL, scale TEXT NOT NULL,"
        " parent_id TEXT NOT NULL, title TEXT NOT NULL, statement TEXT NOT NULL,"
        " target_file TEXT NOT NULL, target_symbol TEXT NOT NULL, acceptance TEXT NOT NULL,"
        " status TEXT NOT NULL,"
        " novelty TEXT NOT NULL DEFAULT 'NODATA:not-measured',"
        " origin TEXT NOT NULL DEFAULT '',"
        " scope_level TEXT NOT NULL DEFAULT '',"
        " title_slug TEXT NOT NULL DEFAULT '',"
        " rationale TEXT NOT NULL DEFAULT '',"
        " sha256 TEXT NOT NULL, updated_ns INTEGER NOT NULL);"
        "CREATE TABLE IF NOT EXISTS architecture_finding("
        " finding_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, kind TEXT NOT NULL,"
        " subject TEXT NOT NULL, statement TEXT NOT NULL, evidence TEXT NOT NULL);";
    if (!exec(db.h, schema, &serr)) {
        o.ok = false;
        o.add("NODATA:ledger-schema");
        return o;
    }
    if (!has_column(db.h, "architecture_plan", "novelty")) {
        if (!exec(db.h,
                  "ALTER TABLE architecture_plan ADD COLUMN novelty TEXT NOT NULL"
                  " DEFAULT 'NODATA:not-measured';",
                  &serr)) {
            o.add("NODATA:ledger-migrate-novelty:" + serr);
        }
    }
    /* Reconciliation columns (Plan 30 §7.1.2). An older ledger is migrated in
     * place; a failure is typed, never silently swallowed. */
    for (const auto& [column, ddl] :
         std::vector<std::pair<const char*, const char*>>{
             {"origin", "ALTER TABLE architecture_plan ADD COLUMN origin TEXT NOT NULL DEFAULT '';"},
             {"scope_level",
              "ALTER TABLE architecture_plan ADD COLUMN scope_level TEXT NOT NULL DEFAULT '';"},
             {"title_slug",
              "ALTER TABLE architecture_plan ADD COLUMN title_slug TEXT NOT NULL DEFAULT '';"},
             {"rationale",
              "ALTER TABLE architecture_plan ADD COLUMN rationale TEXT NOT NULL DEFAULT '';"}}) {
        if (!has_column(db.h, "architecture_plan", column) && !exec(db.h, ddl, &serr)) {
            o.add(std::string("NODATA:ledger-migrate-") + column + ":" + serr);
        }
    }
    /* G05 research-loop counters (Plan 30 §7.1.2). The base research_run DDL
     * stays canonical; an older ledger is extended in place by the same
     * PRAGMA-guarded idempotent migration, never by swallowing an ALTER error. */
    for (const auto& [column, ddl] :
         std::vector<std::pair<const char*, const char*>>{
             {"proposals_llm",
              "ALTER TABLE research_run ADD COLUMN proposals_llm INTEGER NOT NULL DEFAULT 0;"},
             {"proposals_tpl",
              "ALTER TABLE research_run ADD COLUMN proposals_tpl INTEGER NOT NULL DEFAULT 0;"},
             {"pipe_collisions",
              "ALTER TABLE research_run ADD COLUMN pipe_collisions INTEGER NOT NULL DEFAULT 0;"},
             {"goals_dispatched",
              "ALTER TABLE research_run ADD COLUMN goals_dispatched INTEGER NOT NULL DEFAULT 0;"}}) {
        if (!has_column(db.h, "research_run", column) && !exec(db.h, ddl, &serr)) {
            o.add(std::string("NODATA:research-run-migrate-") + column + ":" + serr);
        }
    }
    /* U12 versioned schema. Version 2 is the Plan-30 §7.1.2 baseline; version 3
     * adds the G05 counters. A ledger written by a newer binary is refused
     * (fail closed), never silently downgraded. */
    {
        constexpr long long kLedgerSchemaVersion = 3;
        constexpr long long kLedgerMinReaderVersion = 2;
        if (!exec(db.h,
                  "CREATE TABLE IF NOT EXISTS schema_meta("
                  " schema_name TEXT PRIMARY KEY, schema_version INTEGER NOT NULL,"
                  " updated_ts_ns INTEGER NOT NULL, min_reader_ver INTEGER NOT NULL);",
                  &serr)) {
            o.add("NODATA:schema-meta:" + serr);
        } else {
            long long stored = 0;
            {
                const auto& api = Api::get();
                sqlite3_stmt* raw = nullptr;
                if (api.prepare_v2(db.h,
                                  "SELECT schema_version FROM schema_meta"
                                  " WHERE schema_name='architecture_ledger'",
                                  -1, &raw, nullptr) == SQLITE_OK &&
                    raw != nullptr) {
                    if (api.step(raw) == SQLITE_ROW) stored = api.column_int64(raw, 0);
                    api.finalize(raw);
                }
            }
            if (stored > kLedgerSchemaVersion) {
                o.ok = false;
                o.add("NODATA:schema-downgrade-refused:stored=" + std::to_string(stored));
                return o;
            }
            const std::string ts = std::to_string(cyber::core::now_ns());
            const std::string version = std::to_string(kLedgerSchemaVersion);
            const std::string reader = std::to_string(kLedgerMinReaderVersion);
            if (!exec(db.h,
                      ("INSERT OR IGNORE INTO schema_meta VALUES('architecture_ledger'," +
                       version + "," + ts + "," + reader + ");")
                          .c_str(),
                      &serr) ||
                !exec(db.h,
                      ("UPDATE schema_meta SET schema_version=" + version +
                       ", updated_ts_ns=" + ts +
                       " WHERE schema_name='architecture_ledger' AND schema_version<" +
                       version + ";")
                          .c_str(),
                      &serr)) {
                o.add("NODATA:schema-meta-write:" + serr);
            }
        }
    }
    /* Dedupe key for sheaf reconciliation rows: (target_file, target_symbol,
     * title_slug) is unique among origin='sheaf_h1' rows, so the same run twice
     * revises instead of duplicating. A partial index leaves legacy rows alone. */
    if (!exec(db.h,
              "CREATE UNIQUE INDEX IF NOT EXISTS idx_arch_plan_sheaf_dedupe"
              " ON architecture_plan(target_file,target_symbol,title_slug)"
              " WHERE origin='sheaf_h1';",
              &serr)) {
        o.add("NODATA:ledger-sheaf-index:" + serr);
    }

    /* Counters from completed upstream nodes (read from their artifacts so a
     * resumed run reports the same values as an uninterrupted one). */
    const auto r0 = s.read_kv("R0_IngestDelta");
    const auto r2 = s.read_kv("R2_WorkspaceRefresh");
    const auto r6 = s.read_kv("R6_FrontierIdeationNode");
    const auto r5 = s.read_kv("R5_SheafAudit");
    const auto r8 = s.read_kv("R8_ScopeExpansion");
    const auto num = [](const std::map<std::string, std::string>& kv, const char* key) {
        const auto it = kv.find(key);
        if (it == kv.end()) return std::size_t{0};
        try { return static_cast<std::size_t>(std::stoull(it->second)); } catch (...) { return std::size_t{0}; }
    };
    const auto text = [](const std::map<std::string, std::string>& kv, const char* key) {
        const auto it = kv.find(key);
        return it == kv.end() ? std::string() : it->second;
    };

    const std::size_t sources = num(r0, "sources");
    const std::size_t records = num(r0, "records");
    const std::size_t sessions = num(r0, "sessions");
    const std::size_t folded = num(r0, "projects_folded");
    const std::size_t mag_nodes = num(r2, "mag_nodes");
    const std::size_t mag_edges = num(r2, "mag_edges");
    const std::string memory_sha = text(r0, "memory_sha");
    const std::size_t proposals_llm = num(r6, "proposals_llm");
    const std::size_t proposals_tpl = num(r6, "proposals_tpl");
    const std::size_t pipe_collisions = num(r6, "pipe_collisions");
    o.set("sources", sources);
    o.set("records", records);
    o.set("sessions", sessions);
    o.set("projects_folded", folded);
    o.set("mag_nodes", mag_nodes);
    o.set("mag_edges", mag_edges);

    const std::uint64_t now = cyber::core::now_ns();
    const std::string run_id = "rr-" + cyber::core::sha256_hex(
        std::to_string(now) + "|" + memory_sha + "|" + std::to_string(mag_nodes)).substr(0, 16);
    const std::string macro_id = "macro:cyber-harness-v1";
    const std::string macro_statement =
        "Complete V1 architecture of the cyber harness: " + std::to_string(mag_nodes) +
        " MAG nodes, " + std::to_string(mag_edges) + " edges, folded from " +
        std::to_string(sessions) + " lifetime sessions across " + std::to_string(sources) +
        " agent stores.";

    auto upsert_plan = [&](const std::string& id, const std::string& scale,
                          const std::string& parent, const std::string& title,
                          const std::string& statement, const std::string& file,
                          const std::string& symbol, const std::string& acceptance,
                          const std::string& status, const std::string& novelty,
                          const std::string& origin, const std::string& scope_level,
                          const std::string& title_slug, const std::string& rationale,
                          std::string* uerr) {
        return run_stmt(
            db.h,
            "INSERT INTO architecture_plan(plan_id,revision,scale,parent_id,title,statement,"
            "target_file,target_symbol,acceptance,status,novelty,origin,scope_level,"
            "title_slug,rationale,sha256,updated_ns)"
            " VALUES(?1,1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)"
            " ON CONFLICT(plan_id) DO UPDATE SET revision=revision+1,"
            " statement=excluded.statement, acceptance=excluded.acceptance,"
            " status=excluded.status, novelty=excluded.novelty,"
            " origin=excluded.origin, scope_level=excluded.scope_level,"
            " title_slug=excluded.title_slug, rationale=excluded.rationale,"
            " sha256=excluded.sha256, updated_ns=excluded.updated_ns",
            {id, scale, parent, title, statement, file, symbol, acceptance, status, novelty,
             origin, scope_level, title_slug, rationale,
             cyber::core::sha256_hex(id + "|" + statement + "|" + acceptance + "|" + novelty +
                                     "|" + origin + "|" + title_slug),
             std::to_string(now)},
            uerr);
    };

    std::size_t macro_plans = 0;
    if (upsert_plan(macro_id, "macro", "", "Cyber Harness V1", macro_statement, "", "",
                    "cyber self-check", "planning", "NODATA:not-ideated",
                    "template_fallback", "macro", "", "", &serr)) {
        macro_plans = 1;
    } else {
        o.add("NODATA:macro-plan:" + serr);
    }
    o.set("macro_plans", macro_plans);

    std::vector<GoalRow> goals;
    /* Plans the architecture-ledger bridge actually promoted into the durable
     * GoalStore (source='architecture_ledger:<plan_id>'). The GoalStore is the
     * judge; the ledger's own status column is only a claim. */
    std::size_t goals_dispatched = 0;
    /* True only when the GoalStore count query actually returned a row: an
     * unreadable store leaves goals_dispatched unmeasured, which the G05
     * artifact reports as a typed NODATA instead of a zero. */
    bool goals_dispatched_measured = false;
    {
        Db goals_db;
        const std::string goals_path = (s.root / ".cyber" / "goals.db").string();
        if (open_db(goals_path, SQLITE_OPEN_READONLY, goals_db)) {
            sqlite3_stmt* raw = nullptr;
            if (Api::get().prepare_v2(
                    goals_db.h,
                    "SELECT id,statement,target_file,target_symbol,compile_cmd,test_cmd"
                    " FROM goals WHERE state='active' ORDER BY id",
                    -1, &raw, nullptr) == SQLITE_OK && raw != nullptr) {
                const auto& api = Api::get();
                while (api.step(raw) == SQLITE_ROW) {
                    goals.push_back(GoalRow{column_text(raw, 0), column_text(raw, 1),
                                            column_text(raw, 2), column_text(raw, 3),
                                            column_text(raw, 4), column_text(raw, 5)});
                }
                api.finalize(raw);
            }
            raw = nullptr;
            if (Api::get().prepare_v2(
                    goals_db.h,
                    "SELECT COUNT(*) FROM goals WHERE state='active'"
                    " AND source LIKE 'architecture_ledger:%'",
                    -1, &raw, nullptr) == SQLITE_OK && raw != nullptr) {
                if (Api::get().step(raw) == SQLITE_ROW) {
                    goals_dispatched =
                        static_cast<std::size_t>(Api::get().column_int64(raw, 0));
                    goals_dispatched_measured = true;
                }
                Api::get().finalize(raw);
            }
        } else {
            o.add("NODATA:goals-db-unreadable");
        }
    }
    o.set("goals_dispatched", goals_dispatched);
    std::size_t constraint_plans = 0;
    for (const GoalRow& goal : goals) {
        std::string uerr;
        const std::string acceptance = goal.test_cmd.empty() ? goal.compile_cmd : goal.test_cmd;
        if (upsert_plan("constraint:" + goal.id, "constraint", macro_id, goal.id,
                        goal.statement, goal.target_file, goal.target_symbol, acceptance,
                        "legacy", "NODATA:not-ideated", "template_fallback", "component", "",
                        "", &uerr)) {
            ++constraint_plans;
        } else {
            o.add("NODATA:constraint-plan:" + uerr);
        }
    }
    o.set("constraint_plans", constraint_plans);

    /* Earlier sessions' proposed plans: re-read from the live ledger so the
     * restatement check sees rows another session appended since R6. */
    std::vector<PriorPlan> prior = decode_prior_plans(
        read_file(s.node_path("R6_FrontierIdeationNode", ".prior")));
    {
        const auto& api = Api::get();
        sqlite3_stmt* raw = nullptr;
        if (table_exists(db.h, "architecture_plan") &&
            api.prepare_v2(db.h,
                           "SELECT plan_id,title,statement,target_file,target_symbol"
                           " FROM architecture_plan WHERE status='proposed'"
                           " ORDER BY plan_id",
                           -1, &raw, nullptr) == SQLITE_OK &&
            raw != nullptr) {
            prior.clear();
            while (api.step(raw) == SQLITE_ROW) {
                prior.push_back(PriorPlan{column_text(raw, 0), column_text(raw, 1),
                                          column_text(raw, 2), column_text(raw, 3),
                                          column_text(raw, 4)});
            }
            api.finalize(raw);
        }
    }

    std::size_t proposed = 0;
    bool        plan_loop_cancelled = false;
    std::size_t target_validation_skips = 0;
    std::size_t sheaf_target_skips = 0;
    std::map<std::string, std::size_t> target_skip_categories;
    std::set<std::string> recorded_target_skip_reasons;
    const auto record_target_skip = [&](const std::string& category,
                                        const std::string& reason) {
        ++target_validation_skips;
        ++target_skip_categories[category.empty() ? std::string("unknown") : category];
        if (recorded_target_skip_reasons.insert(reason).second) o.add(reason);
    };
    for (const invent::Candidate& item : delta.items) {
        if (cancel_requested(s)) { plan_loop_cancelled = true; break; }
        if (item.acceptance_test.empty()) {
            o.add("NODATA:no-acceptance-test:" + item.id);
            continue;
        }
        invent::Candidate validated;
        const invent::Candidate* plan_item = &item;
        if (s.opt.validate_plan_targets) {
            const PlanTargetCheck tc = validate_plan_target(
                s.root, item.target_file, item.target_symbol, item.id, true);
            if (!tc.ok) {
                record_target_skip(tc.category, tc.reason);
                continue;
            }
            if (tc.target_file != item.target_file) {
                validated = item;
                validated.target_file = tc.target_file;
                plan_item = &validated;
            }
        }
        if (const GoalRow* goal = restated_goal(*plan_item, goals); goal != nullptr) {
            o.add("NODATA:restates-goal:" + goal->id + ":" + plan_item->id);
            continue;
        }
        if (const PriorPlan* p = restated_prior(*plan_item, prior); p != nullptr) {
            o.add("NODATA:restates-prior-plan:" + p->plan_id + ":" + plan_item->id);
            continue;
        }
        if (!plan_item->target_file.empty()) {
            const fs::path target(plan_item->target_file);
            std::error_code sec;
            const fs::path canon =
                fs::weakly_canonical(target.is_absolute() ? target : s.root / target, sec);
            const std::string root_s = s.root.string();
            const std::string can_s = canon.string();
            const bool inside =
                !sec && (can_s == root_s ||
                         can_s.rfind(root_s + std::string(1, fs::path::preferred_separator), 0) == 0);
            if (!inside) {
                o.add("NODATA:not-harness-scope:" + plan_item->target_file);
                continue;
            }
        }
        const std::string novelty = fixed6(plan_item->novelty);
        std::string uerr;
        if (!upsert_plan("idea:" + plan_item->id, invent::scale_name(plan_item->scale), macro_id,
                         plan_item->title.empty() ? plan_item->id : plan_item->title,
                         plan_item->thesis, plan_item->target_file, plan_item->target_symbol,
                         plan_item->acceptance_test, "proposed", novelty,
                         s.opt.proposer ? "llm_frontier" : "template_fallback", "subsystem",
                         "", "", &uerr)) {
            o.add("NODATA:ideated-plan:" + uerr);
            continue;
        }
        ++proposed;
        const std::string fid = "rf-" + cyber::core::sha256_hex(
            run_id + "|ideated_delta|" + plan_item->id).substr(0, 16);
        if (!run_stmt(db.h,
                      "INSERT OR REPLACE INTO architecture_finding"
                      "(finding_id,run_id,kind,subject,statement,evidence)"
                      " VALUES(?1,?2,?3,?4,?5,?6)",
                      {fid, run_id, "ideated_delta", plan_item->id,
                       "ideated_delta=" + delta.delta_sha256 + " item=" + plan_item->id,
                       "novelty=" + novelty + ";score=" + fixed6(plan_item->score) + ";scale=" +
                           invent::scale_name(plan_item->scale) + ";operator=" +
                           plan_item->operator_name + ";status=proposed"},
                      &serr)) {
            o.add("NODATA:ideated-finding:" + serr);
        }
    }
    o.set("subsystem_plans", proposed);
    if (proposed == 0) o.add("NODATA:no-proposed-plans");
    if (plan_loop_cancelled) {
        /* The rows already persisted are legitimate; the phase is not. A
         * retry would bump every upserted revision and mint a new run_id, so
         * this checkpoint is not safe to resume. */
        o.add("NODATA:plan-loop-incomplete:cancelled");
        o.non_idempotent();
        mark_cancelled(o, "R9_PlanSynthesis");
    }

    /* Sheaf H^1 reconciliation (Plan 30 §5.1/§9.3.1): one plan per
     * highest-energy obstruction witness from R5, capped by the witness
     * budget. The stable title_slug is the dedupe key, so a second run revises
     * the same row instead of duplicating it. */
    std::size_t sheaf_plans = 0;
    {
        std::vector<SheafWitness> witnesses = decode_sheaf_witnesses(
            read_file(s.node_path("R5_SheafAudit", ".witnesses")));
        if (witnesses.size() > s.opt.sheaf_max_witnesses) {
            witnesses.resize(s.opt.sheaf_max_witnesses);
        }
        cyber::arch::MacroArchGraph mag;
        std::string mag_err;
        const bool have_mag = !s.opt.workspace_db.empty() && load_mag(s, mag, &mag_err);
        bool witness_cancelled = false;
        for (const SheafWitness& w : witnesses) {
            if (cancel_requested(s)) { witness_cancelled = true; break; }
            if (w.node_a.empty() && w.node_b.empty()) {
                o.add("NODATA:sheaf-witness-parse");
                continue;
            }
            std::string target_file;
            std::string target_symbol;
            if (have_mag) {
                const cyber::arch::Node* node = mag.node(w.node_a);
                if (node != nullptr) {
                    target_file =
                        attr_first(*node, {"target_file", "rel_path", "file", "path"});
                    target_symbol =
                        attr_first(*node, {"target_symbol", "qname", "symbol", "name"});
                }
                if (s.opt.validate_plan_targets &&
                    (target_file.empty() || target_symbol.empty())) {
                    const cyber::arch::Node* alt = mag.node(w.node_b);
                    if (alt != nullptr) {
                        if (target_file.empty()) {
                            target_file =
                                attr_first(*alt, {"target_file", "rel_path", "file", "path"});
                        }
                        if (target_symbol.empty()) {
                            target_symbol =
                                attr_first(*alt, {"target_symbol", "qname", "symbol", "name"});
                        }
                    }
                }
            }
            if (s.opt.validate_plan_targets) {
                const std::string fallback =
                    !w.node_a.empty() ? w.node_a : w.node_b;
                const PlanTargetCheck tc = validate_plan_target(
                    s.root, target_file, target_symbol, fallback, true);
                if (!tc.ok) {
                    record_target_skip(tc.category, tc.reason);
                    ++sheaf_target_skips;
                    continue;
                }
                target_file = tc.target_file;
            }
            const std::string slug = sheaf_title_slug(w);
            const std::string plan_id =
                "sheaf:" + cyber::core::sha256_hex(target_file + "|" + target_symbol +
                                                  "|" + slug).substr(0, 16);
            const std::string plane_a = w.plane_a.empty() ? std::string("-") : w.plane_a;
            const std::string plane_b = w.plane_b.empty() ? std::string("-") : w.plane_b;
            const std::string title =
                "Reconcile H^1 obstruction: " + plane_a + " vs " + plane_b +
                " at " + w.node_a;
            const std::string statement =
                "The cellular-sheaf audit found an irreducible cross-plane contract"
                " obstruction (H^1) between " + plane_a + " (" + w.node_a + ") and " +
                plane_b + " (" + w.node_b + ") on edge " + w.edge + "; residual=" +
                w.residual +
                ". The plane/ABI/schema restriction maps admit no global consistent"
                " section on this edge.";
            const std::string acceptance =
                "metric=sheaf_h1_count; control=mag-skeleton-h1; threshold=0";
            std::string uerr;
            if (!upsert_plan(plan_id, "subsystem", macro_id, title, statement, target_file,
                             target_symbol, acceptance, "proposed", "NODATA:not-measured",
                             "sheaf_h1", "subsystem", slug, w.witness, &uerr)) {
                o.add("NODATA:sheaf-plan:" + uerr);
                continue;
            }
            ++sheaf_plans;
        }
        if (witness_cancelled && !o.cancelled) {
            o.add("NODATA:sheaf-plans-incomplete:cancelled");
            o.non_idempotent();
            mark_cancelled(o, "R9_PlanSynthesis");
        }
    }
    o.set("sheaf_plans", sheaf_plans);
    o.set("target_validation_skips", target_validation_skips);
    o.set("sheaf_target_skips", sheaf_target_skips);
    if (!target_skip_categories.empty()) {
        o.set("target_validation_reasons", join_counts(target_skip_categories));
    }
    if (target_validation_skips > recorded_target_skip_reasons.size()) {
        o.add("NODATA:target-validation-skipped:" +
              std::to_string(target_validation_skips));
    }
    if (sheaf_plans == 0 && num(r5, "sheaf_witnesses") > 0) o.add("NODATA:sheaf-plans");

    /* Findings: the measured gaps that justify the plans. */
    const std::vector<std::pair<std::string, std::string>> findings = {
        {"memory:sessions", "Lifetime agent sessions ingested into shared project memory."},
        {"code:mag", "Local workspace projected into the macro architecture graph."},
        {"plan:constraints", "Every active goal is a constraint row, never the plan."},
    };
    for (const auto& [kind, statement] : findings) {
        const std::string fid = "rf-" + cyber::core::sha256_hex(run_id + "|" + kind).substr(0, 16);
        (void)run_stmt(db.h,
                       "INSERT OR REPLACE INTO architecture_finding"
                       "(finding_id,run_id,kind,subject,statement,evidence)"
                       " VALUES(?1,?2,?3,?4,?5,?6)",
                       {fid, run_id, kind, macro_id, statement,
                        "sources=" + std::to_string(sources) +
                            " records=" + std::to_string(records) +
                            " mag=" + std::to_string(mag_nodes)},
                       &serr);
    }

    /* Evidence receipt per origin: how much was read and how many mechanism
     * seeds it distilled. A store with no files or no recognized mechanism
     * writes no row (its absence is already typed in the run's NODATA), and no
     * row ever carries corpus text. */
    {
        std::string origin_text = read_file(s.node_path("R6_FrontierIdeationNode", ".origins"));
        origin_text += read_file(s.node_path("R6_FrontierIdeationNode", ".session-origin"));
        std::size_t pos = 0;
        std::string key, value;
        std::map<std::string, std::pair<std::size_t, std::size_t>> origins;
        std::map<std::string, std::string> projects;
        while (take_field(origin_text, pos, key, value)) {
            if (key == "origin") {
                const std::string name = value;
                std::string files = "0", seeds = "0", project;
                while (take_field(origin_text, pos, key, value) && key != "end") {
                    if (key == "files") files = value;
                    else if (key == "seeds") seeds = value;
                    else if (key == "project") project = value;
                }
                origins[name] = {std::stoull(files), std::stoull(seeds)};
                projects[name] = project;
            }
        }
        for (const auto& [origin, counts] : origins) {
            if (counts.first == 0 || counts.second == 0) continue;
            const std::string kind = "evidence:" + origin;
            const std::string fid = "rf-" + cyber::core::sha256_hex(run_id + "|" + kind).substr(0, 16);
            std::string evidence = "files=" + std::to_string(counts.first) +
                                   " seeds=" + std::to_string(counts.second);
            if (!projects[origin].empty()) evidence += " project=" + projects[origin];
            (void)run_stmt(db.h,
                           "INSERT OR REPLACE INTO architecture_finding"
                           "(finding_id,run_id,kind,subject,statement,evidence)"
                           " VALUES(?1,?2,?3,?4,?5,?6)",
                           {fid, run_id, kind, origin,
                            "Mechanism themes distilled from " + origin +
                                " as ideation evidence (never copied into a plan).",
                            evidence},
                           &serr);
        }
    }

    /* Node findings: only a real signal writes a row, so an empty campaign
     * leaves the first-run finding set exactly as it was. */
    auto add_finding = [&](const std::string& kind, const std::string& subject,
                           const std::string& statement, const std::string& evidence) {
        const std::string fid =
            "rf-" + cyber::core::sha256_hex(run_id + "|" + kind + "|" + subject).substr(0, 16);
        (void)run_stmt(db.h,
                       "INSERT OR REPLACE INTO architecture_finding"
                       "(finding_id,run_id,kind,subject,statement,evidence)"
                       " VALUES(?1,?2,?3,?4,?5,?6)",
                       {fid, run_id, kind, subject, statement, evidence},
                       &serr);
    };

    const std::size_t frontier_parts = num(r6, "frontier_parts");
    if (frontier_parts > 0) {
        add_finding("frontier:mandate", macro_id,
                    "6-Part Frontier Mandate answered " + std::to_string(frontier_parts) +
                        "/6 parts.",
                    "sha256=" + text(r6, "frontier_sha"));
    }
    const std::size_t h1 = num(r5, "h1");
    const std::size_t contradictions = num(r5, "contradictions");
    const std::size_t unwired = num(r5, "unwired");
    const std::size_t orphans = num(r5, "orphans");
    const std::size_t cycles = num(r5, "cycles");
    if (h1 + contradictions + unwired + orphans + cycles > 0) {
        add_finding("sheaf:h1", macro_id,
                    "MAG audit: cross-plane obstructions and unreachable modules.",
                    "h1=" + std::to_string(h1) +
                        ";contradictions=" + std::to_string(contradictions) +
                        ";unwired=" + std::to_string(unwired) +
                        ";orphans=" + std::to_string(orphans) +
                        ";cycles=" + std::to_string(cycles) + ";model=" + text(r5, "model"));
    }
    const std::size_t expansions = num(r8, "campaign_expansions");
    if (expansions > 0) {
        add_finding("campaign:scope", macro_id,
                    "ScopeNeed expansion recorded prerequisite work instead of dropping axes.",
                    "stop=" + text(r8, "campaign_stop") +
                        ";expansions=" + std::to_string(expansions) +
                        ";built=" + text(r8, "campaign_expansions_built") +
                        ";depth=2;sha256=" + text(r8, "campaign_sha"));
    }
    const std::size_t prior_plans = num(r6, "prior_plans");
    const std::size_t prior_findings = num(r6, "prior_findings");
    if (prior_plans > 0 || prior_findings > 0) {
        add_finding("iteration:prior-plans", macro_id,
                    "Earlier sessions' proposed plans were read back before proposing.",
                    "prior_plans=" + std::to_string(prior_plans) +
                        ";prior_findings=" + std::to_string(prior_findings));
    }

    std::string plan_summary = "plans=macro:" + std::to_string(macro_plans) +
                               ",proposed:" + std::to_string(proposed) +
                               ",constraints:" + std::to_string(constraint_plans);
    o.set("plan_summary", plan_summary);

    /* The run row summarises every completed node, not just this one. */
    std::string run_nodata = o.nodata;
    for (const char* node : kNodeIds) {
        if (std::string_view(node) == "R9_PlanSynthesis") continue;
        const auto fields = s.read_kv(node);
        const auto it = fields.find("nodata");
        if (it != fields.end()) append_reason(run_nodata, it->second);
    }
    const std::string status = run_nodata.empty() && o.ok ? "ok" : "partial";
    if (!run_stmt(db.h,
                  "INSERT OR REPLACE INTO research_run"
                  "(run_id,ts_ns,sources,records,sessions,projects_folded,mag_nodes,"
                  " mag_edges,memory_sha,status,nodata,proposals_llm,proposals_tpl,"
                  " pipe_collisions,goals_dispatched)"
                  " VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
                  {run_id, std::to_string(now), std::to_string(sources),
                   std::to_string(records), std::to_string(sessions), std::to_string(folded),
                   std::to_string(mag_nodes), std::to_string(mag_edges), memory_sha, status,
                   run_nodata, std::to_string(proposals_llm), std::to_string(proposals_tpl),
                   std::to_string(pipe_collisions), std::to_string(goals_dispatched)},
                  &serr)) {
        o.add("NODATA:run-row:" + serr);
    }

    o.set("run_id", run_id);
    const std::string delta_sha =
        o.kv.count("delta_sha") ? o.kv.at("delta_sha") : text(r6, "delta_sha");
    const std::string ledger_sha =
        cyber::core::sha256_hex(run_id + "|" + status + "|" + plan_summary + "|" +
                                delta_sha + "|" + memory_sha + "|sheaf:" +
                                std::to_string(sheaf_plans));
    o.set("ledger_sha", ledger_sha);
    const bool ideation_measured =
        !r6.empty() && text(r6, "nodata").find("NODATA:no-seeds") == std::string::npos;
    emit_injection_artifact(s, proposals_llm, proposals_tpl, pipe_collisions,
                            ideation_measured, goals_dispatched,
                            goals_dispatched_measured, ledger_sha, o);
    return o;
}

/* ============================================================================
 * R10 - blackboard publish
 * ========================================================================== */

NodeOutcome node_r10(Session& s) {
    NodeOutcome o;
    const auto r9 = s.read_kv("R9_PlanSynthesis");
    const auto field = [&r9](const char* key) {
        const auto it = r9.find(key);
        return it == r9.end() ? std::string() : it->second;
    };
    const std::string ledger_sha = field("ledger_sha");
    const std::string plan_summary = field("plan_summary");
    std::size_t published = 0;

    if (!s.opt.session_bus_db.empty()) {
        cyber::bus::SessionBus bus;
        std::string berr;
        if (bus.open(s.opt.session_bus_db, berr)) {
            cyber::bus::Finding finding;
            finding.session = "research";
            finding.project = s.opt.project_root;
            finding.topic = "research.plan";
            finding.text = "Research plan revision: " + plan_summary;
            finding.evidence = "ledger_sha=" + ledger_sha;
            finding.kind = cyber::bus::FindingKind::Discovery;
            finding.tags = {"research", "w1", "session-dag"};
            const std::string id = bus.publish(finding, berr);
            if (!id.empty()) ++published;
            else o.add("NODATA:session-bus-publish:" + berr);
        } else {
            o.add("NODATA:session-bus:" + berr);
        }
    } else {
        o.add("NODATA:session-bus-not-configured");
    }

    if (!s.opt.universal_memory_db.empty()) {
        cyber::umem::UniversalMemory memory;
        std::string uerr;
        if (memory.open(s.opt.universal_memory_db, uerr)) {
            cyber::umem::SolvedUnit unit;
            unit.project = s.opt.project_root;
            unit.problem = "W1 research plan revision";
            unit.approach = "SessionDag R0-R10";
            unit.result = plan_summary;
            unit.evidence = "ledger_sha=" + ledger_sha;
            unit.tags = {"research", "w1", "session-dag"};
            const std::string id = memory.remember(unit, uerr);
            if (!id.empty()) ++published;
            else o.add("NODATA:universal-memory-remember:" + uerr);
        } else {
            o.add("NODATA:universal-memory:" + uerr);
        }
    } else {
        o.add("NODATA:universal-memory-not-configured");
    }

    if (s.opt.publish_snapshot) {
        std::string snapshot = "{\"workflow\":\"W1\",\"plan_summary\":\"";
        snapshot += plan_summary;
        snapshot += "\",\"ledger_sha\":\"";
        snapshot += ledger_sha;
        snapshot += "\"}";
        try {
            s.opt.publish_snapshot(snapshot);
            ++published;
        } catch (...) {
            o.add("NODATA:snapshot-publish-exception");
        }
    }

    o.set("published", published);
    return o;
}

NodeOutcome dispatch_node(Session& s, const std::string& id) {
    if (id == "R0_IngestDelta") return node_r0(s);
    if (id == "R1_SessionCluster") return node_r1(s);
    if (id == "R2_WorkspaceRefresh") return node_r2(s);
    if (id == "R3_WebSurvey") return node_r3(s);
    if (id == "R4_BlackboardSurvey") return node_r4(s);
    if (id == "R5_SheafAudit") return node_r5(s);
    if (id == "R6_FrontierIdeationNode") return node_r6(s);
    if (id == "R7_AdversarialCritique") return node_r7(s);
    if (id == "R8_ScopeExpansion") return node_r8(s);
    if (id == "R9_PlanSynthesis") return node_r9(s);
    if (id == "R10_BlackboardPublish") return node_r10(s);
    NodeOutcome o;
    o.ok = false;
    o.add("NODATA:unknown-node:" + id);
    return o;
}

cyber::dag::NodeResult execute_node(Session& s, const cyber::dag::DagNode& node,
                                    const std::vector<cyber::dag::NodeArtifact>& inputs) {
    (void)inputs;
    NodeOutcome outcome;
    /* One admission check, one post check: a cancel that arrives between nodes
     * is never let through to the next node's work, and a node that completed
     * despite a late cancel is still honestly reported as completed (with
     * cancel_seen) instead of being relabelled. */
    if (cancel_requested(s)) {
        mark_cancelled(outcome, node.id);
        outcome.set("cancel_stage", "admission");
    } else {
        try {
            outcome = dispatch_node(s, node.id);
        } catch (const std::exception& e) {
            outcome = NodeOutcome{};
            outcome.ok = false;
            outcome.add(std::string("NODATA:node-exception:") + e.what());
        } catch (...) {
            outcome = NodeOutcome{};
            outcome.ok = false;
            outcome.add("NODATA:node-exception");
        }
        if (!outcome.cancelled && cancel_requested(s)) {
            outcome.set("cancel_seen", "1");
        }
    }
    outcome.set("status", outcome.cancelled ? "cancelled" : (outcome.ok ? "ok" : "failed"));
    if (outcome.cancelled) {
        outcome.set("cancelled", "1");
        /* The resume policy reads this: "0" means a retry could duplicate
         * side effects and the checkpoint must be resumed by a fresh run. */
        outcome.set("resume_safe", outcome.resume_safe ? "1" : "0");
    }
    outcome.set("nodata", outcome.nodata);

    std::string encoded;
    for (const auto& [key, value] : outcome.kv) put_field(encoded, key, value);
    write_file(s.node_path(node.id, ".kv"), encoded);

    cyber::dag::NodeResult result;
    result.ok = outcome.ok;
    result.cancelled = outcome.cancelled;
    result.nodata = outcome.nodata;
    cyber::dag::NodeArtifact artifact;
    artifact.node_id = node.id;
    artifact.name = "summary";
    artifact.text = encoded;
    artifact.sha256 = cyber::core::sha256_hex(encoded);
    result.artifacts.push_back(std::move(artifact));
    return result;
}

/* ============================================================================
 * Spec, run key, merge
 * ========================================================================== */

cyber::dag::DagSpec build_spec(const Session& s) {
    cyber::dag::DagSpec spec;
    spec.name = "w1-research-dag";
    spec.seed = s.run_key;
    spec.max_parallel = s.opt.dag_max_parallel == 0 ? 1 : s.opt.dag_max_parallel;
    auto add = [&spec](const char* id, std::vector<std::string> deps, const char* prompt) {
        cyber::dag::DagNode node;
        node.id = id;
        node.kind = "research";
        node.prompt = prompt;
        node.depends_on = std::move(deps);
        node.outputs = {"summary"};
        node.max_attempts = 1;
        spec.nodes.push_back(std::move(node));
    };
    add("R0_IngestDelta", {}, "ingest agent session delta and fold project memory");
    add("R1_SessionCluster", {"R0_IngestDelta"}, "cluster genuine prompts in 12-D and mine session seeds");
    add("R2_WorkspaceRefresh", {"R0_IngestDelta"}, "refresh the workspace MAG");
    add("R3_WebSurvey", {"R0_IngestDelta"}, "allowlisted web survey with provenance receipts");
    add("R4_BlackboardSurvey", {"R0_IngestDelta"}, "survey session bus, universal memory and native gaps");
    add("R5_SheafAudit", {"R1_SessionCluster", "R2_WorkspaceRefresh", "R3_WebSurvey",
                         "R4_BlackboardSurvey"},
        "audit the MAG 1-skeleton for H^1 obstructions");
    add("R6_FrontierIdeationNode", {"R5_SheafAudit"},
        "execute the 6-Part Frontier Mandate and invent candidates");
    add("R7_AdversarialCritique", {"R6_FrontierIdeationNode"},
        "independently critique every candidate");
    add("R8_ScopeExpansion", {"R7_AdversarialCritique"},
        "expand scope needs to depth 2");
    add("R9_PlanSynthesis", {"R8_ScopeExpansion"}, "synthesize versioned plan rows");
    add("R10_BlackboardPublish", {"R9_PlanSynthesis"}, "publish to the blackboard and cockpit");
    return spec;
}

std::string compute_run_key(const Session& s) {
    std::string text = "w1-research-dag-v1\n";
    put_field(text, "root", s.root.string());
    put_field(text, "memory_db", s.memory_db);
    put_field(text, "ledger_db", s.ledger_db);
    put_field(text, "project_memory_dir", s.pmem_dir);
    put_field(text, "dag_state_db", s.dag_db);
    put_field(text, "project_root", s.opt.project_root);
    put_field(text, "workspace_db", s.opt.workspace_db);
    put_field(text, "plans_dir", s.opt.plans_dir);
    put_field(text, "corpus_dir", s.opt.corpus_dir);
    put_field(text, "max_mag_symbols", std::to_string(s.opt.max_mag_symbols));
    put_field(text, "max_sources", std::to_string(s.opt.max_sources));
    put_field(text, "max_ideation_candidates", std::to_string(s.opt.max_ideation_candidates));
    put_field(text, "proposer", s.opt.proposer ? "1" : "0");
    put_field(text, "critic", s.opt.critic ? "1" : "0");
    for (const std::string& host : s.opt.web_hosts) put_field(text, "web_host", host);
    put_field(text, "web_query", s.opt.web_query);
    put_field(text, "web_search_url_template", s.opt.web_search_url_template);
    put_field(text, "web_fetcher", s.opt.web_fetcher ? "1" : "0");
    put_field(text, "web_resolve", s.opt.web_resolve ? "1" : "0");
    put_field(text, "session_bus_db", s.opt.session_bus_db);
    put_field(text, "universal_memory_db", s.opt.universal_memory_db);
    put_field(text, "native_gaps_ledger", s.opt.native_gaps_ledger);
    put_field(text, "native_gaps_cursor", s.opt.native_gaps_cursor);
    put_field(text, "campaign_rounds", std::to_string(s.opt.campaign_rounds));
    put_field(text, "campaign_breadth", std::to_string(s.opt.campaign_breadth));
    put_field(text, "campaign_max_expansions",
              std::to_string(s.opt.campaign_max_expansions));
    put_field(text, "campaign_expand", s.opt.campaign_hooks.expand ? "1" : "0");
    put_field(text, "campaign_scope", s.opt.campaign_hooks.scope ? "1" : "0");
    put_field(text, "campaign_build_scope", s.opt.campaign_hooks.build_scope ? "1" : "0");
    put_field(text, "campaign_simulate", s.opt.campaign_hooks.simulate ? "1" : "0");
    put_field(text, "campaign_experiment", s.opt.campaign_hooks.experiment ? "1" : "0");
    put_field(text, "campaign_verify", s.opt.campaign_hooks.verify ? "1" : "0");
    put_field(text, "campaign_control", s.opt.campaign_hooks.control ? "1" : "0");
    /* Versioned focus identity. An absent focus writes nothing, so a
     * checkpoint made before the focus existed keeps the legacy identity and
     * still resumes; a present focus is bound into the DAG identity. */
    if (!s.focus.empty()) put_field(text, "campaign_focus_v1", s.focus);
    put_field(text, "snapshot", s.opt.publish_snapshot ? "1" : "0");
    put_field(text, "sheaf", s.opt.sheaf_audit ? "1" : "0");
    put_field(text, "sheaf_max_nodes", std::to_string(s.opt.sheaf_max_nodes));
    put_field(text, "sheaf_max_edges", std::to_string(s.opt.sheaf_max_edges));
    put_field(text, "sheaf_max_witnesses", std::to_string(s.opt.sheaf_max_witnesses));
    put_field(text, "sheaf_rank_tol", roundtrip(s.opt.sheaf_rank_tol));
    return cyber::core::sha256_hex(text);
}

void merge_kv(PhaseResult& r, const std::map<std::string, std::string>& kv) {
    const auto num = [&kv](const char* key, std::size_t& dst) {
        const auto it = kv.find(key);
        if (it == kv.end()) return;
        try { dst = static_cast<std::size_t>(std::stoull(it->second)); } catch (...) {}
    };
    const auto str = [&kv](const char* key, std::string& dst) {
        const auto it = kv.find(key);
        if (it != kv.end()) dst = it->second;
    };
    num("sources", r.sources);
    num("records", r.records);
    num("sessions", r.sessions);
    num("projects_folded", r.projects_folded);
    num("mag_nodes", r.mag_nodes);
    num("mag_edges", r.mag_edges);
    num("macro_plans", r.macro_plans);
    num("subsystem_plans", r.subsystem_plans);
    num("constraint_plans", r.constraint_plans);
    num("evidence_seeds", r.evidence_seeds);
    num("ideated_candidates", r.ideated_candidates);
    num("delta_items", r.delta_items);
    num("prior_plans", r.prior_plans);
    num("prior_findings", r.prior_findings);
    num("frontier_parts", r.frontier_parts);
    num("web_receipts", r.web_receipts);
    num("campaign_expansions", r.campaign_expansions);
    num("session_clusters", r.session_clusters);
    num("h1", r.sheaf_h1);
    num("sheaf_dim_h1", r.sheaf_h1);
    num("sheaf_plans", r.sheaf_plans);
    num("proposals_llm", r.proposals_llm);
    num("proposals_tpl", r.proposals_tpl);
    num("pipe_collisions", r.pipe_collisions);
    num("goals_dispatched", r.goals_dispatched);
    str("delta_sha", r.delta_sha);
    str("campaign_sha", r.campaign_sha);
    str("plan_summary", r.plan_summary);
    str("ledger_sha", r.ledger_sha);
    const auto it = kv.find("nodata");
    if (it != kv.end() && !it->second.empty()) append_reason(r.nodata, it->second);
}

/* ============================================================================
 * Named research campaign persistence
 *
 * A campaign is a directory under .cyber/research/campaigns/<id>/ holding the
 * record (campaign.kv), the DAG checkpoint (dag/ + dag.db) and the run receipt
 * (receipt.kv). The record is the identity a rerun resumes from; the focus is
 * a versioned component of that identity and an explicit R6/R8 input.
 * ========================================================================== */

bool campaign_id_valid(const std::string& id) {
    if (id.empty() || id.size() > 128 || id == "." || id == "..") return false;
    for (const char c : id) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
        if (!ok) return false;
    }
    return true;
}

struct CampaignRecord {
    bool          exists = false;
    std::string   id;
    std::string   focus;
    std::string   dag_dir;
    std::string   dag_db;
    std::string   status;
    /* Versioned DAG identity component: "legacy" when no focus was ever
     * supplied, otherwise "focus-v1:<sha256>". Empty means a checkpoint made
     * before the focus existed. */
    std::string   dag_focus_identity;
    std::uint64_t created_ns = 0;
    std::uint64_t updated_ns = 0;
    std::uint64_t runs = 0;
};

std::string focus_identity(const std::string& focus) {
    return focus.empty() ? std::string("legacy")
                         : ("focus-v1:" + cyber::core::sha256_hex(focus));
}

std::uint64_t field_u64(const std::map<std::string, std::string>& fields, const char* key) {
    const auto it = fields.find(key);
    if (it == fields.end()) return 0;
    try {
        return std::stoull(it->second);
    } catch (...) {
        return 0;
    }
}

CampaignRecord read_campaign(const fs::path& dir) {
    CampaignRecord c;
    const auto fields = parse_fields(read_file(dir / "campaign.kv"));
    const auto get = [&fields](const char* key) {
        const auto it = fields.find(key);
        return it == fields.end() ? std::string() : it->second;
    };
    c.id = get("id");
    c.focus = get("focus");
    c.dag_dir = get("dag_dir");
    c.dag_db = get("dag_db");
    c.status = get("status");
    c.dag_focus_identity = get("dag_focus_identity");
    c.created_ns = field_u64(fields, "created_ns");
    c.updated_ns = field_u64(fields, "updated_ns");
    c.runs = field_u64(fields, "runs");
    c.exists = !c.id.empty();
    return c;
}

bool write_campaign(const fs::path& dir, const CampaignRecord& c) {
    std::string text;
    put_field(text, "record", "campaign");
    put_field(text, "id", c.id);
    put_field(text, "focus", c.focus);
    put_field(text, "status", c.status);
    put_field(text, "dag_dir", c.dag_dir);
    put_field(text, "dag_db", c.dag_db);
    put_field(text, "dag_focus_identity", c.dag_focus_identity);
    put_field(text, "created_ns", std::to_string(c.created_ns));
    put_field(text, "updated_ns", std::to_string(c.updated_ns));
    put_field(text, "runs", std::to_string(c.runs));
    put_field(text, "end", "1");
    return write_file(dir / "campaign.kv", text);
}

} // namespace

PhaseResult run(const Options& options, std::string* err) {
    PhaseResult r;
    if (err) err->clear();

    Session s;
    s.opt = options;
    s.root = fs::absolute(options.harness_root);
    s.memory_db = options.memory_db.empty() ? (s.root / ".cyber" / "project_memory.db").string()
                                           : options.memory_db;
    s.ledger_db = options.ledger_db.empty() ? (s.root / ".cyber" / "architecture_ledger.db").string()
                                           : options.ledger_db;
    s.pmem_dir = options.project_memory_dir.empty()
                     ? (s.root / ".cyber" / "project_memory").string()
                     : options.project_memory_dir;
    s.dag_db = options.dag_state_db.empty()
                   ? (s.root / ".cyber" / "research_dag.db").string()
                   : options.dag_state_db;
    std::error_code ec;

    /* A named campaign owns its DAG identity: its checkpoint directory, its
     * SQLite state and its record live together. An unknown campaign is
     * refused before a single node runs (the negative control), unless the
     * caller explicitly asked to create it. */
    const bool     campaign_active = !options.campaign_id.empty();
    fs::path       campaign_dir;
    CampaignRecord campaign;
    bool           campaign_resume = false;
    if (campaign_active) {
        if (!campaign_id_valid(options.campaign_id)) {
            r.nodata = "NODATA:campaign-id-invalid:" + options.campaign_id;
            if (err) *err = r.nodata;
            return r;
        }
        campaign_dir = s.root / ".cyber" / "research" / "campaigns" / options.campaign_id;
        campaign = read_campaign(campaign_dir);
        if (!campaign.exists && !options.campaign_create) {
            r.nodata = "NODATA:unknown-campaign:" + options.campaign_id;
            if (err) *err = r.nodata;
            return r;
        }
        if (!campaign.exists) {
            campaign.id = options.campaign_id;
            campaign.created_ns = cyber::core::now_ns();
            campaign.status = "created";
        }
        if (!options.campaign_focus.empty()) campaign.focus = options.campaign_focus;
        campaign.dag_dir = (campaign_dir / "dag").string();
        campaign.dag_db = (campaign_dir / "dag.db").string();
        campaign.updated_ns = cyber::core::now_ns();
        /* Focus-aware resume. The DAG identity carries a versioned focus
         * component, so a checkpoint is only resumed under the identity that
         * produced it:
         *   - an unchanged focus resumes;
         *   - a legacy checkpoint (no stored identity) is the legacy identity
         *     and resumes only while the focus is still absent;
         *   - a changed focus is incompatible: the stale checkpoint tree is
         *     dropped and a fresh DAG run starts (the old dag.db rows stay
         *     under their old content-addressed dag_id, never reused). */
        const std::string identity = focus_identity(campaign.focus);
        const bool has_checkpoint = fs::exists(campaign.dag_db, ec) && !ec;
        bool focus_compatible = true;
        if (has_checkpoint) {
            focus_compatible = campaign.dag_focus_identity.empty()
                                   ? identity == "legacy"
                                   : campaign.dag_focus_identity == identity;
        }
        campaign_resume = has_checkpoint && focus_compatible;
        if (has_checkpoint && !focus_compatible) {
            append_reason(r.nodata, "NODATA:campaign-focus-changed:fresh-run");
            fs::remove_all(campaign_dir / "dag", ec);
        }
        campaign.dag_focus_identity = identity;
        s.dag_db = campaign.dag_db;
    }

    s.focus = campaign_active ? campaign.focus : std::string();
    s.focus_sha256 = s.focus.empty() ? std::string() : cyber::core::sha256_hex(s.focus);

    fs::create_directories(fs::path(s.memory_db).parent_path(), ec);
    fs::create_directories(fs::path(s.ledger_db).parent_path(), ec);
    fs::create_directories(fs::path(s.dag_db).parent_path(), ec);

    s.run_key = compute_run_key(s);
    s.dag_dir = campaign_active
                    ? fs::path(campaign.dag_dir)
                    : s.root / ".cyber" / "research" / s.run_key.substr(0, 16);
    const bool resume = options.resume_dag || campaign_resume;
    if (!resume) fs::remove_all(s.dag_dir, ec);
    fs::create_directories(s.dag_dir, ec);
    if (campaign_active) {
        campaign.status = "running";
        ++campaign.runs;
        write_campaign(campaign_dir, campaign);
    }

    /* One cancellation authority for the whole DAG. The caller's predicate
     * wins; otherwise the process-wide ingest token - the one cyberd's SIGTERM
     * handler sets - is the authority. Only its cancel flag is read: a bounded
     * ingest deadline must not cancel a later research run, while a shutdown
     * request must. No signal handler is installed here. */
    s.cancel = options.cancel;
    if (!s.cancel) {
        s.cancel = [] {
            return cyber::ingest::ingest_control().cancel.load(std::memory_order_relaxed);
        };
    }

    std::map<std::string, std::map<std::string, std::string>> kv;
    auto reload_kv = [&]() {
        for (const char* node : kNodeIds) {
            const std::string text = read_file(s.node_path(node, ".kv"));
            if (!text.empty()) kv[node] = parse_fields(text);
        }
    };
    reload_kv();
    const bool resumed = resume && !kv.empty();

    /* A cancelled run may be resumed only when every cancelled node's
     * checkpoint is safe to retry. The earliest cancelled node is what the run
     * resumes from; its original reason is preserved in resume.receipt. A node
     * that recorded non-idempotent partial side effects (resume_safe=0) refuses
     * the whole resume: retrying it would duplicate work, so a fresh run is
     * required. */
    std::string resume_from;
    std::string resume_prior_reason;
    std::string refused_node;
    if (resumed) {
        std::vector<std::string> cancelled_nodes;
        for (const char* node : kNodeIds) {
            const auto it = kv.find(node);
            if (it == kv.end()) continue;
            const auto c = it->second.find("cancelled");
            if (c == it->second.end() || c->second != "1") continue;
            cancelled_nodes.emplace_back(node);
            const auto safe = it->second.find("resume_safe");
            if (safe != it->second.end() && safe->second == "0" && refused_node.empty()) {
                refused_node = node;
            }
        }
        if (!cancelled_nodes.empty()) {
            resume_from = cancelled_nodes.front();
            const auto receipt = parse_fields(read_file(s.dag_dir / "cancel.receipt"));
            const auto rn = receipt.find("node");
            const auto rr = receipt.find("reason");
            resume_prior_reason = rn != receipt.end() && rn->second == resume_from &&
                                          rr != receipt.end()
                                      ? rr->second
                                      : "NODATA:research-cancelled:" + resume_from;
        }
        if (!refused_node.empty()) {
            append_reason(r.nodata, "NODATA:resume-node-not-idempotent:" + refused_node);
            if (err) *err = r.nodata;
            return r;
        }
    }

    cyber::dag::DagSpec spec = build_spec(s);
    /* Opt-in resume semantics: a Cancelled node is an interruption, so this
     * resume retries it (and its cancelled-cascade dependents) while every
     * Succeeded node keeps its checkpoint. */
    spec.resume_cancelled = resumed;
    if (options.dag_deadline_ns != 0) {
        const fs::path deadline_file = s.dag_dir / "deadline_ns.txt";
        std::uint64_t absolute = 0;
        if (resume) {
            const std::string saved = read_file(deadline_file);
            if (!saved.empty()) {
                try { absolute = std::stoull(saved); } catch (...) { absolute = 0; }
            }
        }
        if (absolute == 0) {
            absolute = steady_now_ns() + options.dag_deadline_ns;
            write_file(deadline_file, std::to_string(absolute));
        }
        spec.deadline_ns = absolute;
    }

    cyber::dag::SessionDag dag(
        spec,
        [&s](const cyber::dag::DagNode& node,
             const std::vector<cyber::dag::NodeArtifact>& inputs) {
            return execute_node(s, node, inputs);
        },
        s.dag_db);

    std::string derr;
    const bool dag_ok = resumed ? dag.resume(&derr) : dag.run(&derr);

    reload_kv();
    for (const char* node : kNodeIds) {
        const auto it = kv.find(node);
        if (it != kv.end()) merge_kv(r, it->second);
    }

    r.dag_resumed = resumed;
    r.resumed_from = resume_from;
    r.prior_cancel_reason = resume_prior_reason;
    for (const cyber::dag::DagNode& node : dag.nodes()) {
        if (node.state == cyber::dag::NodeState::Succeeded) ++r.dag_nodes;
    }
    if (!dag_ok) {
        if (derr.rfind("NODATA:", 0) == 0) append_reason(r.nodata, derr);
        else append_reason(r.nodata, "NODATA:dag:" + derr);
    }

    /* Cancellation receipt. The DAG SQLite checkpoint holds every node's
     * terminal state and the per-node .kv artifacts hold their summaries; this
     * file is the run-level receipt: which node was reached and how many nodes
     * had completed. Written only when the run was actually cancelled, so a
     * normal run leaves no such artifact. */
    for (const char* node : kNodeIds) {
        if (r.cancelled) break;
        const auto it = kv.find(node);
        if (it == kv.end()) continue;
        const auto c = it->second.find("cancelled");
        if (c != it->second.end() && c->second == "1") {
            r.cancelled = true;
            r.cancelled_node = node;
        }
    }
    if (r.cancelled) {
        std::string receipt;
        put_field(receipt, "record", "research-cancel");
        put_field(receipt, "status", "cancelled");
        put_field(receipt, "node", r.cancelled_node);
        put_field(receipt, "reason", "NODATA:research-cancelled:" + r.cancelled_node);
        put_field(receipt, "completed_nodes", std::to_string(r.dag_nodes));
        put_field(receipt, "total_nodes",
                  std::to_string(sizeof(kNodeIds) / sizeof(kNodeIds[0])));
        put_field(receipt, "resumed", resumed ? "1" : "0");
        put_field(receipt, "end", "1");
        write_file(s.dag_dir / "cancel.receipt", receipt);
        if (r.nodata.find("NODATA:research-cancelled:" + r.cancelled_node) ==
            std::string::npos) {
            append_reason(r.nodata, "NODATA:research-cancelled:" + r.cancelled_node);
        }
    }

    /* Resume receipt: what was retried and the reason the previous run was
     * cancelled. Written even when the resumed run is cancelled again, so the
     * original reason is never lost to an overwritten cancel.receipt. */
    if (!resume_from.empty()) {
        std::string receipt;
        put_field(receipt, "record", "research-resume");
        put_field(receipt, "status", r.cancelled ? "cancelled-again" : "resumed");
        put_field(receipt, "resumed_from", resume_from);
        put_field(receipt, "prior_reason", resume_prior_reason);
        put_field(receipt, "completed_nodes", std::to_string(r.dag_nodes));
        put_field(receipt, "total_nodes",
                  std::to_string(sizeof(kNodeIds) / sizeof(kNodeIds[0])));
        put_field(receipt, "end", "1");
        write_file(s.dag_dir / "resume.receipt", receipt);
    }

    /* A cancelled run is never ok, even when R9 had already persisted the
     * macro plan before the stop. */
    r.ok = r.macro_plans == 1 && !r.cancelled;

    /* Was the focus actually observed at the two consuming nodes? A resumed
     * node keeps its checkpoint; a legacy checkpoint has no focus digest, so
     * this is how a run proves whether its focus reached R6/R8. */
    bool focus_observed = false;
    if (campaign_active && !campaign.focus.empty()) {
        const auto observed_at = [&kv, want = s.focus_sha256](const char* node) {
            const auto it = kv.find(node);
            if (it == kv.end()) return false;
            const auto f = it->second.find("focus_sha256");
            return f != it->second.end() && f->second == want;
        };
        focus_observed = observed_at("R6_FrontierIdeationNode") &&
                         observed_at("R8_ScopeExpansion");
    }

    /* Campaign record + receipt. A focus is never pretended to be consumed:
     * an empty focus is NODATA:focus-not-consumed, and so is a non-empty focus
     * that did not reach R6/R8 or had no proposer to interpret it. */
    if (campaign_active) {
        if (campaign.focus.empty()) {
            append_reason(r.nodata, "NODATA:focus-not-consumed");
        } else if (!focus_observed) {
            append_reason(r.nodata, "NODATA:focus-not-consumed:not-observed");
        } else if (!s.opt.proposer) {
            append_reason(r.nodata, "NODATA:focus-not-consumed:no-proposer");
        }
        campaign.updated_ns = cyber::core::now_ns();
        campaign.status = r.cancelled ? "cancelled" : (r.ok ? "completed" : "failed");
        write_campaign(campaign_dir, campaign);

        std::string receipt;
        put_field(receipt, "record", "research-campaign-receipt");
        put_field(receipt, "campaign", campaign.id);
        put_field(receipt, "focus", campaign.focus);
        put_field(receipt, "focus_sha256",
                  campaign.focus.empty() ? std::string("NODATA:focus-not-consumed")
                                         : s.focus_sha256);
        put_field(receipt, "focus_identity", campaign.dag_focus_identity);
        put_field(receipt, "focus_observed", focus_observed ? "1" : "0");
        put_field(receipt, "status", campaign.status);
        put_field(receipt, "ok", r.ok ? "1" : "0");
        put_field(receipt, "run_key", s.run_key);
        put_field(receipt, "dag_dir", s.dag_dir.string());
        put_field(receipt, "dag_nodes", std::to_string(r.dag_nodes));
        put_field(receipt, "dag_resumed", r.dag_resumed ? "1" : "0");
        put_field(receipt, "resumed_from", r.resumed_from);
        put_field(receipt, "macro_plans", std::to_string(r.macro_plans));
        put_field(receipt, "subsystem_plans", std::to_string(r.subsystem_plans));
        put_field(receipt, "constraint_plans", std::to_string(r.constraint_plans));
        put_field(receipt, "proposals_llm", std::to_string(r.proposals_llm));
        put_field(receipt, "proposals_tpl", std::to_string(r.proposals_tpl));
        put_field(receipt, "pipe_collisions", std::to_string(r.pipe_collisions));
        put_field(receipt, "goals_dispatched", std::to_string(r.goals_dispatched));
        put_field(receipt, "ledger_sha", r.ledger_sha);
        put_field(receipt, "nodata", r.nodata);
        put_field(receipt, "end", "1");
        write_file(campaign_dir / "receipt.kv", receipt);
    }

    if (err && !r.nodata.empty()) *err = r.nodata;
    return r;
}

} // namespace cyber::research
