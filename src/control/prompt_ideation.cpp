#include "cyber/prompt_ideation.hpp"

#include "cyber/core.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <filesystem>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <unordered_set>
#include <vector>

namespace cyber::ideate {
namespace {

/* ============================================================================
 * Small deterministic string helpers
 * ========================================================================== */

std::string_view trim_view(std::string_view s) {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front())) != 0) {
        s.remove_prefix(1);
    }
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back())) != 0) {
        s.remove_suffix(1);
    }
    return s;
}

std::string trim_copy(std::string_view s) { return std::string(trim_view(s)); }

std::string lower_ascii(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (const char c : s) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return out;
}

bool is_word_char(unsigned char c) {
    return std::isalnum(c) != 0 || c == '+' || c == '#' || c == '_' || c == '-';
}

std::vector<std::string> tokenize(std::string_view text) {
    std::vector<std::string> out;
    std::string cur;
    for (const char raw : text) {
        const unsigned char c = static_cast<unsigned char>(raw);
        if (is_word_char(c)) {
            cur.push_back(static_cast<char>(std::tolower(c)));
        } else if (!cur.empty()) {
            out.push_back(cur);
            cur.clear();
        }
    }
    if (!cur.empty()) out.push_back(cur);
    return out;
}

/* Lowercase, non-alphanumeric -> single space, trimmed. Used for phrases. */
std::string phrase_text(std::string_view text) {
    std::string out;
    bool pending_space = false;
    for (const char raw : text) {
        const unsigned char c = static_cast<unsigned char>(raw);
        if (std::isalnum(c) != 0 || c == '+') {
            if (pending_space && !out.empty()) out.push_back(' ');
            pending_space = false;
            out.push_back(static_cast<char>(std::tolower(c)));
        } else {
            pending_space = true;
        }
    }
    return out;
}

bool has_token(const std::vector<std::string>& tokens, std::string_view token) {
    return std::find(tokens.begin(), tokens.end(), token) != tokens.end();
}

bool phrase_present(const std::string& padded, std::string_view phrase) {
    const std::string needle = " " + std::string(phrase) + " ";
    return padded.find(needle) != std::string::npos;
}

std::string join(const std::vector<std::string>& parts, std::string_view sep) {
    std::string out;
    for (std::size_t i = 0; i < parts.size(); ++i) {
        if (i != 0) out.append(sep);
        out.append(parts[i]);
    }
    return out;
}

std::string truncate(std::string_view s, std::size_t n) {
    if (s.size() <= n) return std::string(s);
    return std::string(s.substr(0, n)) + "...";
}

std::string fmt_fixed(double value, int decimals) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.*f", decimals, value);
    return std::string(buf);
}

double round6(double v) { return std::round(v * 1e6) / 1e6; }

/* ============================================================================
 * Vocabularies
 * ========================================================================== */

bool is_stopword(std::string_view w) {
    static const std::unordered_set<std::string_view> kStop = {
        "the",   "a",     "an",    "and",   "or",    "of",    "to",     "in",
        "on",    "for",   "with",  "that",  "this",  "is",    "are",    "be",
        "it",    "as",    "by",    "from",  "at",    "we",    "you",    "i",
        "can",   "should","must",  "will",  "would", "then",  "than",   "so",
        "if",    "else",  "but",   "not",   "no",    "all",   "any",    "each",
        "every", "into",  "over",  "under", "up",    "down",  "out",    "about",
        "just",  "also",  "do",    "does",  "did",   "have",  "has",    "had",
        "want",  "wants", "need",  "needs", "like",  "use",   "using",  "them",
        "they",  "their","there", "here",  "what",  "which", "who",    "how",
        "when",  "where", "why",   "my",    "me",    "our",   "your",   "its",
    };
    return kStop.count(w) != 0;
}

bool is_directive(std::string_view w) {
    static const std::unordered_set<std::string_view> kDirectives = {
        "build",    "implement", "ensure",    "upgrade",  "prove",    "measure",
        "add",      "create",    "fix",       "refactor", "wire",     "test",
        "verify",   "design",    "decompose", "rank",     "classify", "extract",
        "remove",   "document",  "optimize",  "support",  "handle",   "expose",
        "enforce",  "validate",  "mine",      "derive",   "unify",    "pursue",
        "generate", "write",     "make",      "keep",     "avoid",    "reduce",
        "expand",   "connect",   "split",     "merge",    "compare",  "trace",
    };
    return kDirectives.count(w) != 0;
}

struct ConstraintTerm {
    std::string_view term;
    bool             phrase;
};

const std::vector<ConstraintTerm>& constraint_terms() {
    static const std::vector<ConstraintTerm> kTerms = {
        {"bounded", false},       {"honest", false},        {"receipt", false},
        {"avx2", false},          {"12d", false},           {"deterministic", false},
        {"nodata", false},        {"rights", false},        {"falsifiable", false},
        {"proof", false},         {"test", false},          {"werror", false},
        {"reproducible", false},  {"typed", false},         {"no network", true},
        {"matched control", true},{"kill line", true},     {"scalar parity", true},
        {"pre-registered", false},
    };
    return kTerms;
}

bool constraint_present(const std::string& padded, const std::vector<std::string>& tokens,
                        const ConstraintTerm& c) {
    return c.phrase ? phrase_present(padded, c.term) : has_token(tokens, c.term);
}

/* ============================================================================
 * Domain lexicon
 * ========================================================================== */

struct LexEntry {
    std::string_view term;
    Domain           domain;
    double           weight;
    bool             phrase;
};

const std::vector<LexEntry>& lexicon() {
    static const std::vector<LexEntry> kLex = {
        /* Technology */
        {"build", Domain::Technology, 1.0, false},
        {"implement", Domain::Technology, 1.0, false},
        {"compiler", Domain::Technology, 2.0, false},
        {"avx2", Domain::Technology, 2.0, false},
        {"simd", Domain::Technology, 2.0, false},
        {"c++", Domain::Technology, 2.0, false},
        {"library", Domain::Technology, 1.0, false},
        {"binary", Domain::Technology, 1.0, false},
        {"linker", Domain::Technology, 2.0, false},
        {"kernel", Domain::Technology, 1.5, false},
        {"sqlite", Domain::Technology, 1.5, false},
        {"json", Domain::Technology, 1.0, false},
        {"mcp", Domain::Technology, 1.5, false},
        {"cli", Domain::Technology, 1.5, false},
        {"daemon", Domain::Technology, 1.0, false},
        {"thread", Domain::Technology, 1.0, false},
        {"api", Domain::Technology, 1.0, false},
        {"refactor", Domain::Technology, 1.5, false},
        {"code", Domain::Technology, 1.0, false},
        {"function", Domain::Technology, 1.0, false},
        {"header", Domain::Technology, 1.0, false},
        {"runtime", Domain::Technology, 1.0, false},
        {"cpu", Domain::Technology, 1.5, false},
        {"gpu", Domain::Technology, 1.5, false},
        {"protocol", Domain::Technology, 1.0, false},
        {"unit test", Domain::Technology, 1.5, true},
        {"pull request", Domain::Technology, 1.0, true},
        /* Physics */
        {"physics", Domain::Physics, 2.5, false},
        {"quantum", Domain::Physics, 2.5, false},
        {"plasma", Domain::Physics, 2.5, false},
        {"energy", Domain::Physics, 1.5, false},
        {"momentum", Domain::Physics, 2.0, false},
        {"entropy", Domain::Physics, 1.5, false},
        {"particle", Domain::Physics, 2.0, false},
        {"relativity", Domain::Physics, 2.0, false},
        {"thermodynamic", Domain::Physics, 2.0, false},
        {"photon", Domain::Physics, 2.0, false},
        {"hamiltonian", Domain::Physics, 2.0, false},
        {"lagrangian", Domain::Physics, 2.0, false},
        {"tensor", Domain::Physics, 1.5, false},
        {"crystal", Domain::Physics, 1.5, false},
        {"field", Domain::Physics, 0.5, false},
        {"wave", Domain::Physics, 1.0, false},
        {"measure", Domain::Physics, 1.0, false},
        {"time crystal", Domain::Physics, 2.5, true},
        {"room temperature", Domain::Physics, 1.5, true},
        /* Math */
        {"theorem", Domain::Math, 2.5, false},
        {"lemma", Domain::Math, 2.0, false},
        {"proof", Domain::Math, 2.0, false},
        {"prove", Domain::Math, 2.0, false},
        {"topology", Domain::Math, 2.0, false},
        {"topological", Domain::Math, 2.0, false},
        {"manifold", Domain::Math, 2.0, false},
        {"braid", Domain::Math, 2.0, false},
        {"tesseract", Domain::Math, 2.0, false},
        {"algebra", Domain::Math, 2.0, false},
        {"eigenvalue", Domain::Math, 2.0, false},
        {"matrix", Domain::Math, 1.5, false},
        {"polynomial", Domain::Math, 1.5, false},
        {"combinatorics", Domain::Math, 2.0, false},
        {"geometry", Domain::Math, 1.5, false},
        {"axiom", Domain::Math, 2.0, false},
        {"invariant", Domain::Math, 1.0, false},
        {"dimension", Domain::Math, 1.0, false},
        {"12d", Domain::Math, 2.0, false},
        {"probability", Domain::Math, 1.5, false},
        {"graph", Domain::Math, 1.0, false},
        /* Systems */
        {"system", Domain::Systems, 1.0, false},
        {"architecture", Domain::Systems, 1.5, false},
        {"plane", Domain::Systems, 1.5, false},
        {"pipeline", Domain::Systems, 1.5, false},
        {"scheduler", Domain::Systems, 2.0, false},
        {"storage", Domain::Systems, 1.5, false},
        {"database", Domain::Systems, 1.5, false},
        {"wal", Domain::Systems, 2.0, false},
        {"kg", Domain::Systems, 1.5, false},
        {"receipt", Domain::Systems, 1.5, false},
        {"ledger", Domain::Systems, 1.5, false},
        {"mission", Domain::Systems, 1.0, false},
        {"conductor", Domain::Systems, 2.0, false},
        {"orchestrator", Domain::Systems, 2.0, false},
        {"fleet", Domain::Systems, 1.5, false},
        {"workspace", Domain::Systems, 1.5, false},
        {"adapter", Domain::Systems, 1.0, false},
        {"governor", Domain::Systems, 1.5, false},
        {"control plane", Domain::Systems, 2.0, true},
        {"knowledge graph", Domain::Systems, 2.0, true},
        /* Meta */
        {"agent", Domain::Meta, 1.5, false},
        {"prompt", Domain::Meta, 1.5, false},
        {"model", Domain::Meta, 1.5, false},
        {"llm", Domain::Meta, 2.5, false},
        {"reasoning", Domain::Meta, 1.5, false},
        {"session", Domain::Meta, 1.0, false},
        {"chat", Domain::Meta, 1.5, false},
        {"subagent", Domain::Meta, 2.0, false},
        {"tool", Domain::Meta, 1.0, false},
        {"instructions", Domain::Meta, 1.0, false},
        {"context", Domain::Meta, 1.0, false},
        {"token", Domain::Meta, 1.0, false},
        {"conversation", Domain::Meta, 1.5, false},
        {"opencode", Domain::Meta, 2.0, false},
        {"history", Domain::Meta, 1.0, false},
        {"ideation", Domain::Meta, 1.0, false},
    };
    return kLex;
}

std::size_t domain_index(Domain d) { return static_cast<std::size_t>(d); }

double domain_rank_weight(Domain d) {
    switch (d) {
        case Domain::Technology: return 1.00;
        case Domain::Systems:    return 0.95;
        case Domain::Math:       return 0.90;
        case Domain::Physics:    return 0.85;
        case Domain::Meta:       return 0.80;
        case Domain::Unknown:    return 0.25;
    }
    return 0.25;
}

/* ============================================================================
 * SQLite helpers for load_prompt_text
 * ========================================================================== */

struct DbHandle {
    sqlite3*     db = nullptr;
    const sqlite::Api* api = nullptr;
    ~DbHandle() {
        if (db != nullptr && api != nullptr) api->close_v2(db);
    }
    DbHandle() = default;
    DbHandle(const DbHandle&) = delete;
    DbHandle& operator=(const DbHandle&) = delete;
};

struct StmtHandle {
    sqlite3_stmt*     st = nullptr;
    const sqlite::Api* api = nullptr;
    ~StmtHandle() {
        if (st != nullptr && api != nullptr) api->finalize(st);
    }
    StmtHandle() = default;
    StmtHandle(const StmtHandle&) = delete;
    StmtHandle& operator=(const StmtHandle&) = delete;
};

std::string column_text(sqlite3_stmt* st, int col) {
    const unsigned char* p = sqlite::Api::get().column_text(st, col);
    const int n = sqlite::Api::get().column_bytes(st, col);
    if (p == nullptr || n <= 0) return {};
    return std::string(reinterpret_cast<const char*>(p), static_cast<std::size_t>(n));
}

} // namespace

/* ============================================================================
 * Domain names and classification
 * ========================================================================== */

const char* domain_name(Domain domain) noexcept {
    switch (domain) {
        case Domain::Technology: return "Technology";
        case Domain::Physics:    return "Physics";
        case Domain::Math:       return "Math";
        case Domain::Systems:    return "Systems";
        case Domain::Meta:       return "Meta";
        case Domain::Unknown:    return "Unknown";
    }
    return "Unknown";
}

DomainClassification classify_domain(std::string_view text) {
    const std::vector<std::string> tokens = tokenize(text);
    const std::string padded = " " + phrase_text(text) + " ";

    std::array<double, 6> scores{};
    std::vector<std::string> evidence;

    for (const LexEntry& entry : lexicon()) {
        const bool hit = entry.phrase ? phrase_present(padded, entry.term)
                                     : has_token(tokens, entry.term);
        if (!hit) continue;
        scores[domain_index(entry.domain)] += entry.weight;
        if (std::find(evidence.begin(), evidence.end(), entry.term) == evidence.end()) {
            evidence.emplace_back(entry.term);
        }
    }

    DomainClassification out;
    out.evidence_terms = evidence;

    double total = 0.0;
    for (const double s : scores) total += s;

    double best = 0.0;
    std::size_t best_count = 0;
    Domain best_domain = Domain::Unknown;
    for (std::size_t i = 0; i < scores.size(); ++i) {
        if (scores[i] > best + 1e-9) {
            best = scores[i];
            best_count = 1;
            best_domain = static_cast<Domain>(i);
        } else if (std::abs(scores[i] - best) <= 1e-9 && scores[i] > 0.0) {
            ++best_count;
            if (best_count == 1) best_domain = static_cast<Domain>(i);
        }
    }

    constexpr double kMinEvidence = 1.0;
    if (best < kMinEvidence || best_count != 1) {
        out.domain = Domain::Unknown;
        out.confidence = 0.0;
    } else {
        out.domain = best_domain;
        out.confidence = round6((best / total) * (best / (best + 2.0)));
    }

    for (std::size_t i = 0; i < scores.size(); ++i) {
        if (scores[i] <= 0.0) continue;
        out.scores.emplace_back(domain_name(static_cast<Domain>(i)), round6(scores[i]));
    }
    std::sort(out.scores.begin(), out.scores.end(), [](const auto& a, const auto& b) {
        if (std::abs(a.second - b.second) > 1e-9) return a.second > b.second;
        return a.first < b.first;
    });
    return out;
}

/* ============================================================================
 * Clause decomposition
 * ========================================================================== */

namespace {

std::string strip_list_marker(std::string s) {
    s = trim_copy(s);
    for (;;) {
        if (s.empty()) return s;
        const char c = s.front();
        if (c == '-' || c == '*' || c == '#' || c == '+') {
            s.erase(s.begin());
            s = trim_copy(s);
            continue;
        }
        if (std::isdigit(static_cast<unsigned char>(c)) != 0) {
            std::size_t j = 0;
            while (j < s.size() && std::isdigit(static_cast<unsigned char>(s[j])) != 0) ++j;
            if (j < s.size() && (s[j] == '.' || s[j] == ')')) {
                s.erase(0, j + 1);
                s = trim_copy(s);
                continue;
            }
        }
        return s;
    }
}

std::vector<std::string> split_raw_clauses(std::string_view text) {
    std::vector<std::string> out;
    std::string cur;
    for (std::size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        bool boundary = false;
        if (c == '\n' || c == ';' || c == '!' || c == '?') {
            boundary = true;
        } else if (c == '.') {
            const char next = (i + 1 < text.size()) ? text[i + 1] : '\0';
            if (next == '\0' || std::isspace(static_cast<unsigned char>(next)) != 0) {
                boundary = true;
            }
        }
        if (boundary) {
            const std::string piece = strip_list_marker(cur);
            if (!piece.empty()) out.push_back(piece);
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    const std::string piece = strip_list_marker(cur);
    if (!piece.empty()) out.push_back(piece);
    return out;
}

} // namespace

std::vector<Clause> decompose_clauses(std::string_view text) {
    std::vector<Clause> out;
    std::set<std::string> seen;

    for (const std::string& raw : split_raw_clauses(text)) {
        const std::vector<std::string> tokens = tokenize(raw);
        std::vector<std::string> normalized_tokens;
        for (const std::string& t : tokens) {
            if (!is_stopword(t)) normalized_tokens.push_back(t);
        }
        if (normalized_tokens.empty()) continue;
        const std::string normalized = join(normalized_tokens, " ");
        if (!seen.insert(normalized).second) continue;

        Clause clause;
        clause.raw = raw;
        clause.normalized = normalized;

        std::set<std::string> directive_set;
        for (const std::string& t : normalized_tokens) {
            if (is_directive(t) && directive_set.insert(t).second) {
                clause.directives.push_back(t);
            }
        }

        const std::string padded = " " + phrase_text(raw) + " ";
        std::set<std::string> constraint_set;
        for (const ConstraintTerm& c : constraint_terms()) {
            if (constraint_present(padded, tokens, c) && constraint_set.insert(std::string(c.term)).second) {
                clause.constraints.emplace_back(c.term);
            }
        }

        std::set<std::string> object_set;
        for (const std::string& t : normalized_tokens) {
            if (t.size() < 2) continue;
            if (is_directive(t)) continue;
            if (constraint_set.count(t) != 0) continue;
            if (object_set.insert(t).second) clause.objects.push_back(t);
            if (clause.objects.size() >= 8) break;
        }

        out.push_back(std::move(clause));
    }
    return out;
}

/* ============================================================================
 * Prompt loading
 * ========================================================================== */

bool load_prompt_text(const std::string& history_db, std::vector<PromptRecord>* out,
                      std::string* nodata) {
    if (out != nullptr) out->clear();
    if (nodata != nullptr) nodata->clear();

    const auto fail = [nodata](const std::string& reason) {
        if (nodata != nullptr) *nodata = "NODATA:" + reason;
        return false;
    };

    if (history_db.empty()) return fail("history-db-unset");
    std::error_code ec;
    if (!std::filesystem::exists(history_db, ec) || ec) return fail("history-db-missing");

    DbHandle handle;
    try {
        handle.api = &sqlite::Api::get();
        if (handle.api->open_v2(history_db.c_str(), &handle.db, SQLITE_OPEN_READONLY, nullptr) !=
                SQLITE_OK ||
            handle.db == nullptr) {
            return fail("history-db-unreadable");
        }
        handle.api->busy_timeout(handle.db, 1000);

        StmtHandle count;
        count.api = handle.api;
        /* The ledger also stores assistant_final and tool_call rows with text
         * (agent_history: user_prompt | assistant_final | tool_call). Count
         * them separately so an absence is reported with its real reason. */
        if (handle.api->prepare_v2(
                handle.db,
                "SELECT COUNT(*), "
                "COALESCE(SUM(CASE WHEN has_text=1 AND length(text)>0 THEN 1 ELSE 0 END),0), "
                "COALESCE(SUM(CASE WHEN has_text=1 AND length(text)>0 AND kind='user_prompt' "
                "THEN 1 ELSE 0 END),0) "
                "FROM interactions",
                -1, &count.st, nullptr) != SQLITE_OK) {
            return fail("history-schema-missing");
        }
        uint64_t total_rows = 0;
        uint64_t text_rows = 0;
        uint64_t user_prompt_text_rows = 0;
        if (handle.api->step(count.st) == SQLITE_ROW) {
            total_rows = static_cast<uint64_t>(handle.api->column_int64(count.st, 0));
            text_rows = static_cast<uint64_t>(handle.api->column_int64(count.st, 1));
            user_prompt_text_rows = static_cast<uint64_t>(handle.api->column_int64(count.st, 2));
        }

        StmtHandle query;
        query.api = handle.api;
        if (handle.api->prepare_v2(
                handle.db,
                "SELECT user_id, project_id, session_id, ts_ns, text_sha256, text, "
                "project_path "
                "FROM interactions WHERE has_text=1 AND length(text)>0 "
                "AND kind='user_prompt' "
                "ORDER BY user_id, session_id, seq, text_sha256",
                -1, &query.st, nullptr) != SQLITE_OK) {
            return fail("history-schema-missing");
        }

        std::vector<PromptRecord> loaded;
        int rc = SQLITE_OK;
        while ((rc = handle.api->step(query.st)) == SQLITE_ROW) {
            PromptRecord r;
            r.user_id = column_text(query.st, 0);
            r.project = column_text(query.st, 1);
            r.session = column_text(query.st, 2);
            /* ts_ns is a signed SQLite INTEGER held in a uint64_t: clamp an
             * invalid negative epoch to 0 (unknown/oldest) rather than
             * wrapping it into a huge future timestamp that would dominate
             * recency decay for every other candidate. */
            const int64_t ts_ns = handle.api->column_int64(query.st, 3);
            r.ts_ns = ts_ns < 0 ? 0 : static_cast<uint64_t>(ts_ns);
            r.sha256 = column_text(query.st, 4);
            r.text = column_text(query.st, 5);
            r.project_path = column_text(query.st, 6);
            if (r.text.empty()) continue;
            if (r.sha256.empty()) r.sha256 = core::sha256_hex(r.text);
            loaded.push_back(std::move(r));
        }
        if (rc != SQLITE_DONE) return fail("history-query-failed");

        if (loaded.empty()) {
            if (total_rows == 0) return fail("history-empty");
            if (text_rows == 0) return fail("hashes-only");
            if (user_prompt_text_rows == 0) return fail("no-user-prompts");
            return fail("history-query-failed");
        }
        if (out != nullptr) *out = std::move(loaded);
        return true;
    } catch (const std::exception&) {
        return fail("sqlite-unavailable");
    }
}

/* ============================================================================
 * Candidate construction
 * ========================================================================== */

namespace {

std::vector<std::string> extract_paths(std::string_view raw) {
    static const std::vector<std::string> kExts = {
        ".cpp", ".hpp", ".h",   ".cc",  ".c",   ".md",  ".py",  ".json", ".toml",
        ".sql", ".cs",  ".ts",  ".rs",  ".go",  ".sh",  ".mk",  ".txt",  ".yaml",
        ".yml", ".xml", ".tsx", ".jsx", ".js",
    };

    std::vector<std::string> out;
    std::string cur;
    const auto flush = [&]() {
        std::string t = trim_copy(cur);
        cur.clear();
        while (!t.empty() && (t.front() == '"' || t.front() == '\'' || t.front() == '`' ||
                              t.front() == '(' || t.front() == '[' || t.front() == '<')) {
            t.erase(t.begin());
        }
        const auto strip_tail = [&]() {
            bool changed = true;
            while (changed && !t.empty()) {
                changed = false;
                const char c = t.back();
                if (c == '"' || c == '\'' || c == '`' || c == ')' || c == ']' || c == '>' ||
                    c == ',' || c == ':') {
                    t.pop_back();
                    changed = true;
                } else if (c == '.') {
                    const std::string without = t.substr(0, t.size() - 1);
                    for (const std::string& ext : kExts) {
                        if (without.size() >= ext.size() &&
                            without.compare(without.size() - ext.size(), ext.size(), ext) == 0) {
                            t = without;
                            changed = true;
                            break;
                        }
                    }
                }
            }
        };
        strip_tail();
        if (t.empty()) return;
        if (t.rfind("http", 0) == 0) return;
        bool has_ext = false;
        for (const std::string& ext : kExts) {
            if (t.size() >= ext.size() &&
                t.compare(t.size() - ext.size(), ext.size(), ext) == 0) {
                has_ext = true;
                break;
            }
        }
        const bool has_slash = t.find('/') != std::string::npos;
        if (!has_ext && !has_slash) return;
        if (t.find('.') == std::string::npos && !has_slash) return;
        out.push_back(t);
    };

    for (const char c : raw) {
        const unsigned char u = static_cast<unsigned char>(c);
        if (std::isspace(u) != 0 || c == ',' || c == ';' || c == '(' || c == ')' || c == '[' ||
            c == ']' || c == '<' || c == '>' || c == '`' || c == '"' || c == '\'') {
            flush();
        } else {
            cur.push_back(c);
        }
    }
    flush();

    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    if (out.size() > 4) out.resize(4);
    return out;
}

std::string resolve_plane(Domain domain, const std::vector<std::string>& known) {
    std::vector<std::string> preferred;
    switch (domain) {
        case Domain::Technology: preferred = {"L6", "L4", "L10", "L2", "L5"}; break;
        case Domain::Physics:    preferred = {"L5", "L13", "L6"}; break;
        case Domain::Math:       preferred = {"L5", "L4", "L13"}; break;
        case Domain::Systems:    preferred = {"L2", "L3", "L1", "L0"}; break;
        case Domain::Meta:       preferred = {"L0", "L1", "L2"}; break;
        case Domain::Unknown:    break;
    }
    for (const std::string& token : preferred) {
        for (const std::string& k : known) {
            if (k == token) return k;
        }
        for (const std::string& k : known) {
            if (k.size() > token.size() && k.compare(0, token.size(), token) == 0 &&
                std::isalnum(static_cast<unsigned char>(k[token.size()])) == 0) {
                return k;
            }
        }
    }
    return {};
}

std::string plan_for(Domain domain) {
    switch (domain) {
        case Domain::Technology: return "24";
        case Domain::Physics:    return "13";
        case Domain::Math:       return "25";
        case Domain::Systems:    return "02";
        case Domain::Meta:       return "18";
        case Domain::Unknown:    return {};
    }
    return {};
}

/* ============================================================================
 * Scope helpers
 * ========================================================================== */

std::filesystem::path resolve_scope_path(const ScopePolicy& scope, const std::string& p) {
    const std::filesystem::path path(p);
    if (path.is_absolute()) return path.lexically_normal();
    return (std::filesystem::path(scope.harness_root) / path).lexically_normal();
}

bool path_is_under(const std::filesystem::path& root, const std::filesystem::path& child) {
    if (root.empty()) return false;
    const std::filesystem::path r = root.lexically_normal();
    const std::filesystem::path c = child.lexically_normal();
    auto ri = r.begin();
    auto ci = c.begin();
    for (; ri != r.end(); ++ri, ++ci) {
        if (ci == c.end() || *ri != *ci) return false;
    }
    return true;
}

/* Names the project a foreign target belongs to: walk above common source
 * directories and use the first meaningful component. */
std::string target_project(const std::string& target, const std::string& fallback) {
    static const std::set<std::string> kNoise = {
        "src", "include", "tests", "test", "lib", "app", "pkg",
        "source", "sources", "bin", "build", "docs", "examples"};
    std::filesystem::path dir = std::filesystem::path(target).parent_path();
    while (!dir.empty()) {
        const std::string name = dir.filename().string();
        if (!name.empty() && kNoise.count(name) == 0) return name;
        dir = dir.parent_path();
    }
    return fallback;
}

struct Agg {
    uint64_t occurrences = 0;
    std::set<std::string> projects;
    std::map<std::string, uint32_t> project_counts;
    std::set<std::string> shas;
    std::vector<std::string> raws;
    std::vector<std::string> local_raws;
    std::set<std::string> foreign_projects;
    uint64_t latest_ts = 0;
    bool has_local = false;
};

std::string dominant_project(const Agg& agg) {
    std::string best;
    uint32_t best_count = 0;
    for (const auto& [project, count] : agg.project_counts) {
        if (count > best_count || (count == best_count && (best.empty() || project < best))) {
            best = project;
            best_count = count;
        }
    }
    return best;
}

/* Empty when in scope, otherwise the typed reason to put in the verdict. */
std::string scope_reason_for(const ScopePolicy& scope, const IdeationCandidate& c) {
    if (c.target_files_guess.empty()) {
        if (c.source_scope == "external-capability" &&
            c.verdict == "NODATA:target-unresolved") {
            return {};
        }
        return "NODATA:target-unresolved";
    }
    if (scope.harness_root.empty()) return "NODATA:scope-unresolved";
    for (const std::string& target : c.target_files_guess) {
        if (!path_is_under(scope.harness_root, resolve_scope_path(scope, target))) {
            return "NODATA:out-of-scope-project:" +
                   target_project(target, c.source_project);
        }
    }
    return {};
}

} // namespace

std::string origin_scope_for(const ScopePolicy& scope, const PromptRecord& record) {
    if (!record.project_path.empty()) {
        if (!scope.harness_root.empty() &&
            path_is_under(scope.harness_root, resolve_scope_path(scope, record.project_path))) {
            return "local";
        }
        return "foreign";
    }
    if (!scope.harness_project_id.empty() && record.project == scope.harness_project_id) {
        return "local";
    }
    return "foreign";
}

void assign_origin_scopes(std::vector<PromptRecord>& records, const ScopePolicy& scope) {
    for (PromptRecord& record : records) record.origin_scope = origin_scope_for(scope, record);
}

bool in_scope(const ScopePolicy& scope, const IdeationCandidate& candidate) {
    return scope_reason_for(scope, candidate).empty();
}

std::vector<IdeationCandidate> decompose_prompts(const std::vector<PromptRecord>& prompts,
                                                 const std::vector<std::string>& known_planes,
                                                 const ScopePolicy& scope,
                                                 std::size_t max_candidates) {
    std::map<std::string, Agg> aggregates;
    uint64_t max_ts = 0;

    for (const PromptRecord& prompt : prompts) {
        const uint64_t ts = prompt.ts_ns;
        max_ts = std::max(max_ts, ts);
        const std::string sha =
            prompt.sha256.empty() ? core::sha256_hex(prompt.text) : prompt.sha256;
        const bool local = origin_scope_for(scope, prompt) == "local";

        std::set<std::string> seen_in_prompt;
        for (const Clause& clause : decompose_clauses(prompt.text)) {
            if (clause.normalized.empty()) continue;
            if (!seen_in_prompt.insert(clause.normalized).second) continue;
            Agg& agg = aggregates[clause.normalized];
            ++agg.occurrences;
            agg.projects.insert(prompt.project);
            ++agg.project_counts[prompt.project];
            agg.shas.insert(sha);
            agg.raws.push_back(clause.raw);
            agg.latest_ts = std::max(agg.latest_ts, ts);
            if (local) {
                agg.has_local = true;
                agg.local_raws.push_back(clause.raw);
            } else {
                agg.foreign_projects.insert(prompt.project);
            }
        }
    }

    constexpr double kHalfLifeNs = 30.0 * 24.0 * 3600.0 * 1e9;

    std::vector<IdeationCandidate> out;
    out.reserve(aggregates.size());

    for (auto& [normalized, agg] : aggregates) {
        std::sort(agg.raws.begin(), agg.raws.end());
        agg.raws.erase(std::unique(agg.raws.begin(), agg.raws.end()), agg.raws.end());
        const std::string combined = join(agg.raws, " ");
        const DomainClassification cls = classify_domain(combined);

        double decay = 1.0;
        if (max_ts != 0 && agg.latest_ts != 0) {
            const double age = static_cast<double>(max_ts - std::min(max_ts, agg.latest_ts));
            decay = std::exp(-age / kHalfLifeNs);
        }
        const double diversity = 1.0 + 0.5 * static_cast<double>(agg.projects.size() - 1);
        const double score = round6(static_cast<double>(agg.occurrences) *
                                    domain_rank_weight(cls.domain) * diversity * decay);

        IdeationCandidate c;
        c.id = "idc-" + core::sha256_hex(normalized).substr(0, 16);
        c.title = truncate(normalized, 72);
        c.domain_name = domain_name(cls.domain);
        c.source_project = dominant_project(agg);
        c.source_prompt_sha = agg.shas.empty() ? std::string() : *agg.shas.begin();
        c.evidence_terms = cls.evidence_terms;
        std::sort(c.evidence_terms.begin(), c.evidence_terms.end());
        c.evidence_terms.erase(std::unique(c.evidence_terms.begin(), c.evidence_terms.end()),
                              c.evidence_terms.end());
        c.source_scope = agg.has_local ? "local" : "external-capability";
        /* Only a local prompt may name a target. A foreign prompt contributes a
         * theme; its paths never survive into the target list. */
        if (!agg.local_raws.empty()) {
            std::sort(agg.local_raws.begin(), agg.local_raws.end());
            agg.local_raws.erase(std::unique(agg.local_raws.begin(), agg.local_raws.end()),
                                 agg.local_raws.end());
            c.target_files_guess = extract_paths(join(agg.local_raws, " "));
        }
        c.proposed_plane = resolve_plane(cls.domain, known_planes);
        c.proposed_plan = plan_for(cls.domain);
        c.score = score;
        c.occurrences = static_cast<uint32_t>(agg.occurrences);
        c.example_shas.assign(agg.shas.begin(), agg.shas.end());
        if (c.example_shas.size() > 8) c.example_shas.resize(8);

        if (cls.domain == Domain::Unknown) {
            c.verdict = "NODATA:domain-unresolved";
        } else if (c.proposed_plane.empty()) {
            c.verdict = "NODATA:plane-unresolved";
        } else if (c.target_files_guess.empty()) {
            c.verdict = "NODATA:target-unresolved";
        } else {
            const std::string reason = scope_reason_for(scope, c);
            c.verdict = reason.empty() ? "CANDIDATE" : reason;
        }

        std::vector<std::string> directives;
        std::vector<std::string> constraints;
        for (const Clause& clause : decompose_clauses(combined)) {
            for (const std::string& d : clause.directives) {
                if (std::find(directives.begin(), directives.end(), d) == directives.end()) {
                    directives.push_back(d);
                }
            }
            for (const std::string& k : clause.constraints) {
                if (std::find(constraints.begin(), constraints.end(), k) == constraints.end()) {
                    constraints.push_back(k);
                }
            }
        }

        c.narrative = "Clause '" + c.title + "' observed " + std::to_string(c.occurrences) +
                      " time(s) across " + std::to_string(agg.projects.size()) +
                      " project(s). Domain=" + c.domain_name +
                      " confidence=" + fmt_fixed(cls.confidence, 3) + ". Directives=[" +
                      join(directives, ",") + "]. Constraints=[" + join(constraints, ",") +
                      "]. Proposed plane=" +
                      (c.proposed_plane.empty() ? "NODATA:plane-unresolved" : c.proposed_plane) +
                      "; plan heuristic=" +
                      (c.proposed_plan.empty() ? "NODATA:plan-unresolved" : c.proposed_plan) +
                      ". This is a candidate, not an implemented capability.";
        if (!agg.foreign_projects.empty()) {
            std::vector<std::string> foreign(agg.foreign_projects.begin(),
                                             agg.foreign_projects.end());
            if (c.source_scope == "external-capability") {
                c.narrative = "Borrowed theme from external project(s) [" + join(foreign, ",") +
                              "]: '" + c.title +
                              "'. Harness-local application: adapt the technique inside the "
                              "cyber harness, never port the external project or its paths. " +
                              c.narrative;
            } else {
                c.narrative = "Theme also observed in external project(s) [" +
                              join(foreign, ",") +
                              "]; only the harness-local application is targeted. " + c.narrative;
            }
        }

        const std::vector<AssumptionChallenge> challenges = challenge_assumptions(c);
        c.frontier_score = round6(static_cast<double>(c.occurrences) * diversity *
                                  (1.0 + 0.1 * static_cast<double>(challenges.size())));
        out.push_back(std::move(c));
    }

    std::sort(out.begin(), out.end(), [](const IdeationCandidate& a, const IdeationCandidate& b) {
        if (std::abs(a.frontier_score - b.frontier_score) > 1e-9) {
            return a.frontier_score > b.frontier_score;
        }
        if (std::abs(a.score - b.score) > 1e-9) return a.score > b.score;
        return a.id < b.id;
    });
    if (max_candidates != 0 && out.size() > max_candidates) out.resize(max_candidates);
    return out;
}

/* ============================================================================
 * Canonical JSON / batch digest
 * ========================================================================== */

namespace {

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (const char raw : s) {
        const unsigned char c = static_cast<unsigned char>(raw);
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(raw);
                }
        }
    }
    return out;
}

std::string json_string(std::string_view s) { return "\"" + json_escape(s) + "\""; }

std::string json_string_array(const std::vector<std::string>& values) {
    std::string out = "[";
    for (std::size_t i = 0; i < values.size(); ++i) {
        if (i != 0) out += ",";
        out += json_string(values[i]);
    }
    out += "]";
    return out;
}

} // namespace

std::string to_canonical_json(const IdeationCandidate& c) {
    std::string out = "{";
    out += "\"domain_name\":" + json_string(c.domain_name);
    out += ",\"evidence_terms\":" + json_string_array(c.evidence_terms);
    out += ",\"example_shas\":" + json_string_array(c.example_shas);
    out += ",\"frontier_score\":" + fmt_fixed(c.frontier_score, 6);
    out += ",\"id\":" + json_string(c.id);
    out += ",\"narrative\":" + json_string(c.narrative);
    out += ",\"occurrences\":" + std::to_string(c.occurrences);
    out += ",\"proposed_plane\":" + json_string(c.proposed_plane);
    out += ",\"proposed_plan\":" + json_string(c.proposed_plan);
    out += ",\"score\":" + fmt_fixed(c.score, 6);
    out += ",\"source_project\":" + json_string(c.source_project);
    out += ",\"source_prompt_sha\":" + json_string(c.source_prompt_sha);
    out += ",\"source_scope\":" + json_string(c.source_scope);
    out += ",\"target_files_guess\":" + json_string_array(c.target_files_guess);
    out += ",\"title\":" + json_string(c.title);
    out += ",\"verdict\":" + json_string(c.verdict);
    out += "}";
    return out;
}

std::string batch_digest(const std::vector<IdeationCandidate>& candidates) {
    std::vector<std::pair<std::string, std::string>> entries;
    entries.reserve(candidates.size());
    for (const IdeationCandidate& c : candidates) {
        entries.emplace_back(c.id, to_canonical_json(c));
    }
    std::sort(entries.begin(), entries.end(),
              [](const auto& a, const auto& b) { return a.first < b.first; });
    std::string joined;
    for (const auto& [id, json] : entries) {
        joined += id;
        joined += '\n';
        joined += json;
        joined += '\n';
    }
    return core::sha256_hex(joined);
}

/* ============================================================================
 * Overdelivery
 * ========================================================================== */

std::vector<Overdelivery> overdeliver(const IdeationCandidate& candidate) {
    std::vector<Overdelivery> out;
    std::set<std::string> seen;

    const auto add = [&](const std::string& beyond, const std::string& justification,
                         const std::string& test) {
        if (beyond.empty() || test.empty()) return;
        if (out.size() >= 4) return;
        if (!seen.insert(beyond).second) return;
        Overdelivery o;
        o.ask = candidate.title;
        o.beyond_ask = beyond;
        o.justification = justification + " Proposed only; not implemented.";
        o.proposed_test = test;
        out.push_back(std::move(o));
    };

    const std::string haystack = lower_ascii(candidate.title + " " + candidate.narrative);
    const auto mentions = [&](std::string_view term) {
        return phrase_present(" " + phrase_text(haystack) + " ", term);
    };

    switch (classify_domain(candidate.title).domain) {
        case Domain::Technology:
            add("Add a cut-wire canary and a negative test for the new path",
                "A passing positive test does not prove the failure mode is caught.",
                "Inject the failure mode (unset plane, empty target, malformed input) and "
                "assert the code returns a typed NODATA verdict instead of a silent default.");
            break;
        case Domain::Physics:
            add("Add a matched control and a pre-registered kill line",
                "A single-arm measurement cannot separate the mechanism from the substrate.",
                "Run treatment and matched control over the same seeds; retire the idea if the "
                "effect is below the pre-registered MDE or the control shows the same effect.");
            break;
        case Domain::Math:
            add("Search for a boundary counterexample before proving the general claim",
                "A proof that never tested its edge cases is a conjecture with formatting.",
                "Property-test the claim over generated boundary inputs; any counterexample "
                "fails the candidate, and N clean samples is evidence, not proof.");
            break;
        case Domain::Systems:
            add("Add a determinism replay test and a receipt for every state change",
                "A system change that cannot be replayed cannot be audited or rolled back.",
                "Run the same input twice and assert byte-identical canonical output and a "
                "matching receipt digest; mutate one input and assert the digest changes.");
            break;
        case Domain::Meta:
            add("Add provenance and an independent criterion for the idea",
                "An idea generated and judged by the same agent is self-critique.",
                "Re-run ideation with the proposer and critic forced to the same session; the "
                "candidate must be rejected, not accepted.");
            break;
        case Domain::Unknown:
            add("Run one minimal discriminating probe before any build",
                "An unresolved domain cannot be architecture-mapped; a probe is cheaper than "
                "a wrong build.",
                "The probe must return exactly one domain with at least two evidence terms, "
                "or report NODATA:ambiguous.");
            break;
    }

    if (mentions("receipt")) {
        add("Bind every claim to a SHA-bound receipt",
            "An unreceipted claim is indistinguishable from a guess.",
            "Delete the receipt and assert the claim is refused rather than reported as done.");
    }
    if (mentions("bounded")) {
        add("Prove the bound with an adversarial input",
            "A bound that was never stressed is a hope.",
            "Feed more items than the cap and assert the output is truncated to the bound and "
            "the remainder is reported, not silently dropped.");
    }
    if (mentions("avx2")) {
        add("Add a scalar parity oracle for the AVX2 path",
            "Vector code can be fast and wrong at the same time.",
            "Compare AVX2 and scalar outputs bit-for-bit over randomized inputs; any mismatch "
            "fails.");
    }
    if (mentions("12d")) {
        add("Add a dimensional consistency check",
            "A dimensional claim that is never projected is untested.",
            "Project the claim to each dimension and assert the invariant holds or is reported "
            "as NODATA, never silently dropped.");
    }
    if (mentions("deterministic")) {
        add("Add a two-run digest equality check",
            "Determinism is a property that must be observed, not asserted.",
            "Run twice in separate processes and assert identical canonical digests.");
    }
    if (mentions("nodata") || mentions("honest")) {
        add("Add the typed-absence path",
            "A missing input that becomes a zero is a fake green.",
            "Force the data source to be missing and assert NODATA:<reason>, never a zero or a "
            "pass.");
    }
    if (mentions("proof")) {
        add("Register the claim as PROOF-OBL until a receipt exists",
            "A proof obligation is not a proof.",
            "Assert the claim cannot be marked GREEN without a receipt.");
    }
    if (mentions("test")) {
        add("Add the cut-wire that proves the test can fail",
            "A test that cannot fail is decoration.",
            "Break the implementation deliberately and assert the test fails.");
    }
    return out;
}

/* ============================================================================
 * Assumption challenge
 * ========================================================================== */

namespace {

Domain domain_from_name(const std::string& name) {
    for (int i = 0; i < 6; ++i) {
        const Domain d = static_cast<Domain>(i);
        if (name == domain_name(d)) return d;
    }
    return Domain::Unknown;
}

} // namespace

std::vector<AssumptionChallenge> challenge_assumptions(const IdeationCandidate& candidate) {
    std::vector<AssumptionChallenge> out;
    std::set<std::string> seen;

    const auto add = [&](std::string assumption, std::string why, std::string experiment,
                         std::string recommendation) {
        if (out.size() >= 6) return;
        if (assumption.empty() || experiment.empty()) return;
        if (!seen.insert(assumption).second) return;
        out.push_back({std::move(assumption), std::move(why), std::move(experiment),
                       std::move(recommendation)});
    };

    /* Always attack the operator's own framing first. */
    add("The operator's ask is the real goal",
        "The literal ask can be a proxy: satisfying the words may miss the underlying need, "
        "and the operator's framing may already contain the answer it expects.",
        "Restate the ask as an underlying goal, ship the literal ask behind a flag, and compare "
        "operator reconstruction of intent with and without the next-generation design; prefer "
        "the next generation only if it is admissible in the MAG and receipted.",
        "Treat the literal ask as the acceptance floor, not the ceiling.");

    const Domain domain = domain_from_name(candidate.domain_name);
    switch (domain) {
        case Domain::Technology:
            add("A green build means the feature works",
                "Compilation proves syntax, not behavior, and a passing unit test can exercise a "
                "stub that is not wired into the production path.",
                "Build with the feature disabled and assert its canary fails; enable it and "
                "assert the canary passes only through the production call path.",
                "Gate on an exercised canary, not on a build.");
            break;
        case Domain::Physics:
            add("The measured effect is real, not substrate noise",
                "A single-arm measurement cannot separate the mechanism from the environment or "
                "from the analyst's expectation.",
                "Run a matched control with the same seeds and budget; retire the idea if the "
                "effect is below the pre-registered MDE or the control shows the same effect.",
                "Pre-register the kill line before measuring.");
            break;
        case Domain::Math:
            add("The theorem's hypotheses are necessary and sufficient",
                "A proof often hides an unused assumption or a boundary case where the claim "
                "fails.",
                "Search the boundary cases for a counterexample; if one is found, strengthen the "
                "hypothesis and re-prove, otherwise record the search as evidence.",
                "Treat the result as a proof obligation until it is machine-checked.");
            break;
        case Domain::Systems:
            add("The system invariants hold under every schedule",
                "Happy-path tests never exercise crash, replay, or partial-write interleavings.",
                "Inject a crash between the WAL write and the receipt, then assert recovery is "
                "byte-identical or returns a typed NODATA - never a silent partial state.",
                "Replay from receipts and compare state hashes.");
            break;
        case Domain::Meta:
            add("The model's reasoning is the loop",
                "A model can narrate progress without changing any state; the deterministic "
                "policy may be doing all the work.",
                "Replace the model with a deterministic policy on the same input; if the outcome "
                "is unchanged, the model was not load-bearing.",
                "Keep the model a bounded leaf, never the loop.");
            break;
        case Domain::Unknown:
            add("The domain is what it appears to be",
                "Surface vocabulary can mislead; an unresolved domain cannot be "
                "architecture-mapped.",
                "Run a discriminating probe and require exactly one domain with at least two "
                "evidence terms, or report NODATA:ambiguous.",
                "Do not build before the probe.");
            break;
    }

    const std::string haystack = lower_ascii(candidate.title + " " + candidate.narrative);
    const std::string padded = " " + phrase_text(haystack) + " ";
    const auto mentions = [&](std::string_view term) { return phrase_present(padded, term); };

    if (mentions("industry") || mentions("standard")) {
        add("Industry practice is the correct baseline",
            "Industry defaults encode other systems' constraints, incentives and scale; copying "
            "them can import assumptions that do not hold here.",
            "Implement the standard approach and a first-principles alternative on the same "
            "fixture; keep the standard only if it wins on a pre-registered metric.",
            "Use the standard as a baseline to beat, not as the specification.");
    }
    if (mentions("narrative")) {
        add("The narrative is the specification",
            "A narrative is a compressed intent; its claims may be inconsistent or untestable "
            "as written.",
            "Extract every claim from the narrative and give it a falsifiable test; demote any "
            "claim without a test to a parked idea.",
            "Compile the narrative into intent slots before work.");
    }
    if (mentions("assume") || mentions("why")) {
        add("The stated premise is load-bearing",
            "A premise that is never negated may be decoration, and the conclusion may survive "
            "without it.",
            "Negate the premise and run the same pipeline; if the result does not change, the "
            "premise was not load-bearing and should be removed.",
            "Name the premise explicitly and test its removal.");
    }
    if (mentions("impossible")) {
        add("The task is impossible as stated",
            "Impossibility is usually a hidden constraint, not a property of the goal.",
            "Relax exactly one constraint at a time and record which relaxation makes the task "
            "possible; that constraint is the real cost.",
            "Attack the binding constraint instead of the goal.");
    }
    if (mentions("parallel")) {
        add("More parallelism is better",
            "Parallelism adds coordination, nondeterminism and memory pressure; the bottleneck "
            "may be elsewhere.",
            "Sweep worker count and measure throughput, latency and correctness; keep the "
            "smallest count that meets the bar.",
            "Optimize the measured bottleneck, not the worker count.");
    }
    if (mentions("files") || mentions("module")) {
        add("More files means more capability",
            "A file that is never wired is dead weight; capability comes from a reachable call "
            "path, not from file count.",
            "Remove one file's wiring and assert the capability canary fails; if it still "
            "passes, the file was not load-bearing.",
            "Count exercised capabilities, not files.");
    }
    if (mentions("test")) {
        add("A passing test means the capability is wired",
            "Tests can pass against a stub, a mock, or a dead branch that never reaches "
            "production.",
            "Delete the production wiring while keeping the test; the test must fail, otherwise "
            "it is testing a stub.",
            "Add a cut-wire that proves the test can fail.");
    }
    if (mentions("fast") || mentions("performance")) {
        add("Faster is automatically better",
            "Speed without a matched baseline or correctness check can trade away the property "
            "that mattered.",
            "Measure the matched baseline and the new path on the same workload; require a "
            "pre-registered MDE and no correctness regression.",
            "Optimize only against a measured baseline.");
    }
    return out;
}

/* ============================================================================
 * Latent intent
 * ========================================================================== */

namespace {

/* Minimal deterministic stemmer: only the suffixes that collapse the common
 * paraphrases in a prompt corpus (ing/ed/es/s). It is deliberately weak - a
 * theme key is a grouping aid, never a linguistic claim. */
std::string stem_word(std::string w) {
    const auto ends = [&](std::string_view suffix) {
        return w.size() > suffix.size() + 2 &&
               w.compare(w.size() - suffix.size(), suffix.size(), suffix) == 0;
    };
    if (ends("ing")) {
        w.resize(w.size() - 3);
    } else if (ends("ed")) {
        w.resize(w.size() - 2);
    } else if (ends("es")) {
        w.resize(w.size() - 2);
    } else if (w.size() > 3 && w.back() == 's' && w[w.size() - 2] != 's') {
        w.pop_back();
    }
    return w;
}

/* Lowercase, stopwords removed, minimally stemmed, deduped, sorted. */
std::string normalize_theme_key(std::string_view text) {
    std::vector<std::string> tokens;
    for (std::string t : tokenize(text)) {
        if (t.size() < 2 || is_stopword(t)) continue;
        t = stem_word(t);
        if (std::find(tokens.begin(), tokens.end(), t) == tokens.end()) {
            tokens.push_back(std::move(t));
        }
    }
    std::sort(tokens.begin(), tokens.end());
    return join(tokens, " ");
}

/* A prefix of a trimmed clause: still a real substring of the input. */
std::string quote_prefix(std::string_view clause, std::size_t max_chars) {
    std::string t = trim_copy(clause);
    if (max_chars != 0 && t.size() > max_chars) t.resize(max_chars);
    return t;
}

struct SignalRule {
    std::string_view phrase;
    const char*      theme;
    const char*      need;
};

const std::vector<SignalRule>& signal_rules() {
    static const std::vector<SignalRule> kRules = {
        /* quality-bar verbs and adverbs */
        {"ensure", "completeness",
         "guarantee the property for every case, not a sample: add the cut-wire that proves it"},
        {"properly", "completeness",
         "the current path is only superficially correct; make it correct end to end"},
        {"completely", "completeness",
         "finish the whole path; a partial implementation is the failure mode"},
        {"end to end", "completeness",
         "wire the full production call path, not just the leaf"},
        {"high fidelity", "frontier",
         "raise the fidelity of the model or measurement, not only its resolution"},
        {"advanced", "frontier",
         "move past the baseline mechanism to the advanced one"},
        {"next generation", "frontier",
         "the operator wants the next generation, not an increment on the current one"},
        {"unified", "unification",
         "collapse parallel variants into one authority and one path"},
        {"deterministic", "determinism",
         "byte-identical output under replay; remove order- and timing-dependent state"},
        {"clean room", "isolation",
         "isolate the work so it cannot leak state or rights across the boundary"},
        {"verify", "verification",
         "prove the claim with a receipt rather than asserting it"},
        {"prove", "verification",
         "prove the claim; a conjecture with formatting is not a proof"},
        {"measure", "measurement",
         "measure before claiming; add the matched control and the pre-registered metric"},
        {"never", "invariant",
         "make the forbidden state impossible, not merely unlikely"},
        {"always", "invariant",
         "make the property an invariant of every path"},
        {"must", "invariant",
         "treat the requirement as a hard invariant with a canary"},
        /* universal quantifiers -> completeness */
        {"everything", "completeness", "cover everything; nothing may be silently dropped"},
        {"every last", "completeness", "cover every last case, including the boundary"},
        {"every", "completeness", "cover every case; enumerate them"},
        {"all", "completeness", "cover all cases; a sampled path is not completeness"},
        {"whole", "completeness", "treat the whole system, not one file"},
        /* process words -> autonomy */
        {"orchestrate", "autonomy",
         "the operator wants the harness to orchestrate the work, not be driven by hand"},
        {"fan out", "autonomy",
         "fan the work out across workers while keeping one deterministic authority"},
        {"in parallel", "autonomy",
         "run the work in parallel without losing determinism or a single writer"},
        {"monitor", "autonomy",
         "monitor the running system and report its real state"},
        {"relaunch", "autonomy",
         "relaunch and recover automatically instead of requiring a human restart"},
        {"dev mode", "autonomy",
         "make development mode a first-class, observable path"},
    };
    return kRules;
}

bool theme_has(const std::string& theme, std::initializer_list<std::string_view> words) {
    for (const std::string_view w : words) {
        if (theme.find(w) != std::string::npos) return true;
    }
    return false;
}

/* Documented routing hint (MODEL, never a capability claim). */
std::vector<std::string> modules_for(const std::string& theme) {
    if (theme_has(theme, {"determin", "replay", "reproduc"})) {
        return {"src/core", "src/metrology"};
    }
    if (theme_has(theme, {"verif", "proof", "prove", "test", "receipt", "valid"})) {
        return {"src/metrology/verifier.cpp", "src/metrology"};
    }
    if (theme_has(theme, {"autonom", "orchestr", "parallel", "monitor", "relaunch"})) {
        return {"src/control/meta_orchestrator.cpp", "src/control/session_dag.cpp"};
    }
    if (theme_has(theme, {"unif", "consolidat", "merge", "authorit"})) {
        return {"src/control/plan_router.cpp", "src/control"};
    }
    if (theme_has(theme, {"complet", "everyth", "whole", "end to end", "proper", "ensure"})) {
        return {"src/control/plan_router.cpp", "src/storage"};
    }
    if (theme_has(theme, {"frontier", "advanced", "generation", "fidelity"})) {
        return {"src/cognitive/model_lab.cpp", "src/fortress"};
    }
    if (theme_has(theme, {"measur", "metric", "bench"})) {
        return {"src/metrology", "src/metrology/tost_pmu.cpp"};
    }
    if (theme_has(theme, {"honest", "nodata", "absence"})) {
        return {"src/core", "src/metrology"};
    }
    if (theme_has(theme, {"isolat", "clean room", "sandbox"})) {
        return {"src/fortress", "src/sandbox"};
    }
    if (theme_has(theme, {"invariant", "never", "always", "must"})) {
        return {"src/core", "src/metrology"};
    }
    if (theme_has(theme, {"correct", "wrong", "again"})) {
        return {"src/metrology/verifier.cpp", "src/control"};
    }
    return {"src/control"};
}

struct ContrastMatch {
    std::string x, y;
};

/* "not just X but Y" / "not only X but (also) Y" / "instead of X[, Y]". */
std::vector<ContrastMatch> extract_contrasts(const std::string& phrase) {
    std::vector<ContrastMatch> out;
    const auto push = [&](std::string x, std::string y) {
        x = trim_copy(x);
        y = trim_copy(y);
        if (x.empty() && y.empty()) return;
        for (const ContrastMatch& c : out) {
            if (c.x == x && c.y == y) return;
        }
        out.push_back({std::move(x), std::move(y)});
    };

    std::size_t p = phrase.find("not just ");
    if (p != std::string::npos) {
        const std::size_t b = phrase.find(" but ", p);
        if (b != std::string::npos) {
            push(phrase.substr(p + 9, b - (p + 9)), phrase.substr(b + 5));
        }
    }
    p = phrase.find("not only ");
    if (p != std::string::npos) {
        const std::size_t b = phrase.find(" but ", p);
        if (b != std::string::npos) {
            std::string y = trim_copy(phrase.substr(b + 5));
            if (y.rfind("also ", 0) == 0) y = trim_copy(y.substr(5));
            push(phrase.substr(p + 9, b - (p + 9)), y);
        } else {
            push(phrase.substr(p + 9), {});
        }
    }
    p = phrase.find("instead of ");
    if (p != std::string::npos) {
        const std::string rest = phrase.substr(p + 11);
        const std::size_t comma = rest.find(',');
        if (comma == std::string::npos) {
            push(rest, {});
        } else {
            push(rest.substr(0, comma), rest.substr(comma + 1));
        }
    }
    return out;
}

std::string intent_canonical(const LatentIntent& in) {
    std::string s;
    s += in.id;
    s += '\n';
    s += in.theme;
    s += '\n';
    s += in.inferred_need;
    s += '\n';
    s += in.evidence_quote;
    s += '\n';
    s += std::to_string(in.occurrences);
    s += '\n';
    s += fmt_fixed(in.confidence, 6);
    s += '\n';
    s += join(in.target_modules, ",");
    s += '\n';
    s += join(in.contexts, "|");
    return s;
}

std::string report_digest(const IntentReport& report) {
    std::vector<std::pair<std::string, std::string>> entries;
    entries.reserve(report.intents.size());
    for (const LatentIntent& in : report.intents) {
        entries.emplace_back(in.id, intent_canonical(in));
    }
    std::sort(entries.begin(), entries.end(),
              [](const auto& a, const auto& b) { return a.first < b.first; });
    std::string s;
    for (const auto& [id, canonical] : entries) {
        s += id;
        s += '\n';
        s += canonical;
        s += '\n';
    }
    s += "dropped\n";
    for (const auto& [theme, count] : report.dropped) {
        s += theme;
        s += ':';
        s += std::to_string(count);
        s += '\n';
    }
    s += "nodata\n";
    std::vector<std::string> nodata = report.nodata;
    std::sort(nodata.begin(), nodata.end());
    for (const std::string& line : nodata) {
        s += line;
        s += '\n';
    }
    return core::sha256_hex(s);
}

struct IntentAgg {
    std::size_t              occurrences = 0;
    std::set<std::string>     prompt_hashes;
    std::set<std::string>     contexts;
    std::vector<std::string> quotes;
    std::vector<double>      positions;
    std::string              need;
    std::vector<std::string> modules;
};

} // namespace

IntentReport infer_latent_intents(const std::vector<std::string>& prompts,
                                  const IntentConfig& config) {
    IntentReport report;

    std::size_t non_empty = 0;
    for (const std::string& prompt : prompts) {
        if (!trim_copy(prompt).empty()) ++non_empty;
    }
    if (non_empty == 0) {
        report.nodata.push_back("NODATA:no-prompts");
        report.sha256 = report_digest(report);
        return report;
    }

    std::map<std::string, IntentAgg> aggs;
    const std::size_t n = prompts.size();

    for (std::size_t i = 0; i < n; ++i) {
        const std::string& text = prompts[i];
        if (trim_copy(text).empty()) continue;
        const std::string prompt_sha = core::sha256_hex(text);

        /* One entry per theme per prompt: a theme repeated inside one prompt is
         * one occurrence, and the best quote from that prompt is kept. */
        std::map<std::string, std::string> per_prompt;

        const auto note = [&](const std::string& theme, const std::string& quote,
                              const std::string& need,
                              const std::vector<std::string>& modules) {
            if (theme.empty() || quote.empty()) return;
            const auto it = per_prompt.find(theme);
            if (it == per_prompt.end() || quote < it->second) per_prompt[theme] = quote;
            IntentAgg& agg = aggs[theme];
            if (agg.need.empty() || need < agg.need) agg.need = need;
            if (agg.modules.empty()) agg.modules = modules;
            agg.quotes.push_back(quote);
        };

        for (const std::string& clause : split_raw_clauses(text)) {
            const std::string phr = phrase_text(clause);
            if (phr.empty()) continue;
            const std::string padded = " " + phr + " ";
            const std::vector<std::string> tokens = tokenize(clause);
            const std::string quote = quote_prefix(clause, config.max_quote_chars);

            for (const SignalRule& rule : signal_rules()) {
                if (!phrase_present(padded, rule.phrase)) continue;
                note(rule.theme, quote, rule.need, modules_for(rule.theme));
            }

            /* Corrections: a leading "no", or "wrong"/"again" anywhere. */
            if ((!tokens.empty() && tokens.front() == "no") ||
                phrase_present(padded, "wrong") || phrase_present(padded, "again")) {
                note("correction", quote,
                     "the harness keeps missing this theme; add the canary that catches the "
                     "repeat",
                     modules_for("correction"));
            }

            for (const ContrastMatch& contrast : extract_contrasts(phr)) {
                const std::string y_key = normalize_theme_key(contrast.y);
                const std::string x_key = normalize_theme_key(contrast.x);
                const std::string theme = !y_key.empty() ? y_key : ("replace " + x_key);
                if (theme.empty()) continue;
                std::string need;
                if (!y_key.empty()) {
                    need = "operator contrasts '" + contrast.x + "' with '" + contrast.y +
                           "': deliver " + contrast.y + ", not merely " + contrast.x;
                } else {
                    need = "operator rejects '" + contrast.x +
                           "': replace it with the harness-native mechanism";
                }
                note(theme, quote, need, modules_for(theme + " " + y_key + " " + x_key));
            }
        }

        for (const auto& [theme, quote] : per_prompt) {
            IntentAgg& agg = aggs[theme];
            ++agg.occurrences;
            agg.prompt_hashes.insert(prompt_sha);
            agg.contexts.insert(quote_prefix(phrase_text(quote), 120));
            agg.positions.push_back(n <= 1 ? 1.0
                                          : static_cast<double>(i) / static_cast<double>(n - 1));
        }
    }

    std::vector<LatentIntent> kept;
    for (auto& [theme, agg] : aggs) {
        if (agg.occurrences < config.min_occurrences || agg.quotes.empty()) {
            report.dropped[theme] += agg.occurrences == 0 ? 1 : agg.occurrences;
            continue;
        }

        LatentIntent in;
        in.theme = theme;
        in.id = "li-" + core::sha256_hex(theme).substr(0, 16);

        std::sort(agg.quotes.begin(), agg.quotes.end(),
                  [](const std::string& a, const std::string& b) {
                      if (a.size() != b.size()) return a.size() < b.size();
                      return a < b;
                  });
        in.evidence_quote = agg.quotes.front();
        in.occurrences = agg.occurrences;

        const double frequency = std::min(1.0, static_cast<double>(agg.occurrences) / 5.0);
        const double diversity = std::min(1.0, static_cast<double>(agg.contexts.size()) / 3.0);
        double recency = 1.0;
        if (!agg.positions.empty()) {
            double sum = 0.0;
            for (const double p : agg.positions) sum += p;
            recency = sum / static_cast<double>(agg.positions.size());
        }
        in.confidence = round6(0.50 * frequency + 0.30 * diversity + 0.20 * recency);

        in.inferred_need =
            agg.need.empty() ? ("upgrade the harness for '" + theme + "'") : agg.need;
        in.target_modules =
            agg.modules.empty() ? std::vector<std::string>{"src/control"} : agg.modules;
        in.contexts.assign(agg.contexts.begin(), agg.contexts.end());
        if (config.max_contexts != 0 && in.contexts.size() > config.max_contexts) {
            in.contexts.resize(config.max_contexts);
        }
        kept.push_back(std::move(in));
    }

    std::sort(kept.begin(), kept.end(), [](const LatentIntent& a, const LatentIntent& b) {
        if (std::abs(a.confidence - b.confidence) > 1e-9) return a.confidence > b.confidence;
        if (a.occurrences != b.occurrences) return a.occurrences > b.occurrences;
        return a.id < b.id;
    });
    if (config.max_intents != 0 && kept.size() > config.max_intents) {
        for (std::size_t i = config.max_intents; i < kept.size(); ++i) {
            report.dropped[kept[i].theme] += kept[i].occurrences;
        }
        kept.resize(config.max_intents);
    }
    report.intents = std::move(kept);

    if (report.intents.empty() && report.dropped.empty()) {
        report.nodata.push_back("NODATA:no-intent-signals");
    }
    report.sha256 = report_digest(report);
    return report;
}

} // namespace cyber::ideate
