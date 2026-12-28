#include "cyber/legacy_fold.hpp"

#include "cyber/export_rights_guard.hpp"
#include "cyber/workspace.hpp"

#include <sqlite3.h>

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string_view>
#include <tuple>
#include <unordered_set>
#include <utility>
#include <vector>

namespace cyber::fold {

namespace {

namespace ws = cyber::workspace;
namespace fs = std::filesystem;

constexpr size_t kMaxSymbolsPerRepo = 200;
constexpr size_t kMaxFileRowsPerRepo = 512;
constexpr size_t kMaxModuleConcepts = 128;
constexpr size_t kMaxDocFilesPerRepo = 8;
constexpr size_t kMaxDocBytes = 64 * 1024;
constexpr size_t kMaxEvidence = 16;
constexpr size_t kMaxConceptChars = 120;

/* --------------------------------------------------------------- helpers */

std::string lower_ascii(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    for (char c : in) out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    return out;
}

std::string_view trim_view(std::string_view s) {
    size_t b = 0;
    size_t e = s.size();
    while (b < e && std::isspace(static_cast<unsigned char>(s[b])) != 0) ++b;
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1])) != 0) --e;
    return s.substr(b, e - b);
}

std::string collapse_ws(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    bool pending = false;
    for (char c : s) {
        if (std::isspace(static_cast<unsigned char>(c)) != 0) {
            pending = !out.empty();
            continue;
        }
        if (pending) out.push_back(' ');
        pending = false;
        out.push_back(c);
    }
    return out;
}

bool word_char(unsigned char c) { return std::isalnum(c) != 0; }

/* Splits on non-alphanumerics and on camelCase / acronym boundaries.  Digits
 * stay attached so `avx2` and `sha256` survive as single words. */
std::vector<std::string> split_words(std::string_view text) {
    std::vector<std::string> words;
    std::string cur;
    auto flush = [&words, &cur]() {
        if (!cur.empty()) {
            words.push_back(cur);
            cur.clear();
        }
    };
    for (size_t i = 0; i < text.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(text[i]);
        if (!word_char(c)) {
            flush();
            continue;
        }
        if (!cur.empty()) {
            const unsigned char prev = static_cast<unsigned char>(cur.back());
            const bool next_lower =
                i + 1 < text.size() &&
                std::islower(static_cast<unsigned char>(text[i + 1])) != 0;
            if (std::isupper(c) != 0 &&
                (std::islower(prev) != 0 || std::isdigit(prev) != 0)) {
                flush();
            } else if (std::isupper(c) != 0 && std::isupper(prev) != 0 && next_lower) {
                flush();
            }
        }
        cur.push_back(static_cast<char>(std::tolower(c)));
    }
    flush();
    return words;
}

std::string normalize_phrase(std::string_view text) {
    const std::vector<std::string> words = split_words(text);
    std::string out;
    for (const std::string& w : words) {
        if (!out.empty()) out.push_back(' ');
        out.append(w);
        if (out.size() >= kMaxConceptChars) break;
    }
    if (out.size() > kMaxConceptChars) {
        const size_t cut = out.rfind(' ', kMaxConceptChars);
        out.resize(cut == std::string::npos ? kMaxConceptChars : cut);
    }
    return out;
}

/* ------------------------------------------------------------- taxonomy */

struct KindRule {
    const char*              kind;
    std::vector<std::string>  keywords;
};

const std::vector<KindRule>& taxonomy() {
    static const std::vector<KindRule> rules = {
        {"verification",
         {"test", "tests", "spec", "oracle", "assert", "fuzz", "bench", "verify", "proof",
          "property", "invariant", "receipt", "audit", "grade", "grader", "eval", "metric",
          "check"}},
        {"kernel",
         {"avx", "avx2", "avx512", "simd", "sse", "neon", "vector", "vectorize", "kernel",
          "fma", "cache", "pipeline", "thread", "atomic", "lock", "mmap", "syscall", "socket",
          "cpu", "gpu", "cuda", "hip", "opencl", "matmul", "gemm", "tensor"}},
        {"memory",
         {"memory", "alloc", "arena", "pool", "buffer", "ring", "slab", "heap", "page",
          "storage", "wal", "journal", "sqlite", "kv", "btree", "lsm", "db", "database",
          "persist"}},
        {"architecture",
         {"graph", "kg", "knowledge", "node", "edge", "index", "hnsw", "schema", "model",
          "orchestrator", "scheduler", "agent", "plan", "architecture", "module", "interface",
          "api", "protocol", "rpc", "mcp", "factory", "widget", "view", "service"}},
        {"math",
         {"math", "matrix", "eigen", "fft", "transform", "geometry", "metric", "distance",
          "cosine", "probability", "stat", "linear", "algebra", "numeric", "complex",
          "quaternion", "braid", "tesseract", "topology", "quantum", "gradient", "descent",
          "optimizer"}},
        {"tooling",
         {"cli", "tool", "script", "build", "cmake", "make", "docker", "ci", "deploy", "config",
          "parser", "lint", "format", "doc", "docs", "generator", "plugin", "extension", "ide",
          "editor", "readme"}},
    };
    return rules;
}

std::string target_kind_for(const std::string& concept_text) {
    const std::vector<std::string> words = split_words(concept_text);
    const std::set<std::string> set(words.begin(), words.end());
    size_t best_score = 0;
    std::string best = "tooling";
    for (const KindRule& rule : taxonomy()) {
        size_t score = 0;
        for (const std::string& kw : rule.keywords) {
            if (set.count(kw) != 0) ++score;
        }
        if (score > best_score) {
            best_score = score;
            best = rule.kind;
        }
    }
    return best;
}

/* ------------------------------------------------------------- languages */

std::string normalize_language(std::string_view lang) {
    const std::string l = lower_ascii(lang);
    if (l == "c++" || l == "cpp" || l == "cxx" || l == "cpp23") return "cpp";
    if (l == "c#" || l == "cs" || l == "csharp") return "csharp";
    if (l == "ts" || l == "typescript") return "typescript";
    if (l == "js" || l == "javascript") return "javascript";
    if (l == "py" || l == "python") return "python";
    if (l == "rs" || l == "rust") return "rust";
    if (l == "f90" || l == "f" || l == "fortran") return "fortran";
    if (l.empty()) return "unknown";
    return l;
}

std::string language_for_ext(std::string_view ext_in) {
    const std::string ext = lower_ascii(ext_in);
    if (ext == ".cpp" || ext == ".cc" || ext == ".cxx" || ext == ".hpp" || ext == ".hh" ||
        ext == ".hxx" || ext == ".h" || ext == ".c") {
        return "cpp";
    }
    if (ext == ".cs") return "csharp";
    if (ext == ".py") return "python";
    if (ext == ".rs") return "rust";
    if (ext == ".ts" || ext == ".tsx") return "typescript";
    if (ext == ".js" || ext == ".jsx") return "javascript";
    if (ext == ".f90" || ext == ".f" || ext == ".f95") return "fortran";
    if (ext == ".java") return "java";
    if (ext == ".go") return "go";
    if (ext == ".md" || ext == ".markdown") return "markdown";
    if (ext == ".xaml") return "xaml";
    if (ext == ".sh" || ext == ".bash") return "shell";
    if (ext == ".sql") return "sql";
    if (ext == ".lua") return "lua";
    if (ext == ".rb") return "ruby";
    if (ext == ".php") return "php";
    if (ext == ".kt") return "kotlin";
    if (ext == ".swift") return "swift";
    if (ext == ".txt") return "text";
    return "unknown";
}

bool is_target_language(const std::string& lang, const std::vector<std::string>& targets) {
    for (const std::string& raw : targets) {
        const std::string t = normalize_language(raw);
        if (t == lang) return true;
        /* The stack is named cpp23 while the index records `cpp`. */
        if (t == "cpp" && lang == "cpp") return true;
    }
    return false;
}

bool is_text_ext(std::string_view ext) {
    const std::string e = lower_ascii(ext);
    return e == ".cpp" || e == ".cc" || e == ".cxx" || e == ".hpp" || e == ".hh" ||
           e == ".hxx" || e == ".h" || e == ".c" || e == ".cs" || e == ".py" ||
           e == ".rs" || e == ".ts" || e == ".tsx" || e == ".js" || e == ".jsx" ||
           e == ".java" || e == ".go" || e == ".md" || e == ".markdown" ||
           e == ".xaml" || e == ".sh" || e == ".bash" || e == ".sql" || e == ".txt";
}

enum class DocStyle { None, Markdown, Hash, Slash };

DocStyle doc_style_for(const std::string& language) {
    if (language == "markdown") return DocStyle::Markdown;
    if (language == "python" || language == "shell" || language == "ruby" ||
        language == "yaml") {
        return DocStyle::Hash;
    }
    if (language == "cpp" || language == "csharp" || language == "java" ||
        language == "typescript" || language == "javascript" || language == "rust" ||
        language == "go" || language == "swift" || language == "kotlin") {
        return DocStyle::Slash;
    }
    return DocStyle::None;
}

bool plausible_phrase(std::string_view phrase) {
    if (phrase.size() < 3 || phrase.size() > 160) return false;
    if (split_words(phrase).size() < 2) return false;
    bool alpha = false;
    for (char c : phrase) {
        if (std::isalpha(static_cast<unsigned char>(c)) != 0) {
            alpha = true;
            break;
        }
    }
    if (!alpha) return false;
    if (phrase.front() == '@' || phrase.front() == '\\') return false;
    static const char* const kCodeMarkers[] = {"#include", "#define", "#pragma", "TODO",
                                               "FIXME", "http://", "https://"};
    for (const char* marker : kCodeMarkers) {
        if (phrase.find(marker) != std::string_view::npos) return false;
    }
    return true;
}

/* Extracts heading / comment phrases from one text file.  Code bodies are
 * never returned: only line-leading documentation and comment text. */
void extract_doc_phrases(const std::string& content, const std::string& language,
                         std::vector<std::string>& out) {
    const DocStyle style = doc_style_for(language);
    if (style == DocStyle::None) return;
    size_t pos = 0;
    while (pos <= content.size()) {
        const size_t nl = content.find('\n', pos);
        std::string_view line(content.data() + pos,
                              (nl == std::string::npos ? content.size() : nl) - pos);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        line = trim_view(line);
        std::string_view phrase;
        if (style == DocStyle::Markdown) {
            if (!line.empty() && line.front() == '#') {
                size_t i = 0;
                while (i < line.size() && line[i] == '#') ++i;
                phrase = trim_view(line.substr(i));
            }
        } else if (style == DocStyle::Hash) {
            if (line.size() >= 1 && line.front() == '#' && line.substr(0, 2) != "#!") {
                phrase = trim_view(line.substr(1));
            }
        } else { /* Slash */
            if (line.substr(0, 3) == "///") {
                phrase = trim_view(line.substr(3));
            } else if (line.substr(0, 3) == "//!") {
                phrase = trim_view(line.substr(3));
            } else if (line.substr(0, 2) == "//") {
                phrase = trim_view(line.substr(2));
            } else if (line.substr(0, 2) == "/*") {
                phrase = trim_view(line.substr(2));
            } else if (!line.empty() && line.front() == '*') {
                phrase = trim_view(line.substr(1));
            }
            if (phrase.size() >= 2 && phrase.substr(phrase.size() - 2) == "*/") {
                phrase.remove_suffix(2);
            }
        }
        if (!phrase.empty()) {
            const std::string collapsed = collapse_ws(phrase);
            if (plausible_phrase(collapsed)) out.push_back(collapsed);
        }
        if (nl == std::string::npos) break;
        pos = nl + 1;
    }
}

std::string read_bounded(const fs::path& path, size_t limit) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    std::string buf(limit, '\0');
    in.read(buf.data(), static_cast<std::streamsize>(limit));
    const std::streamsize got = in.gcount();
    buf.resize(got > 0 ? static_cast<size_t>(got) : 0);
    return buf;
}

/* ---------------------------------------------------------- clean room */

uint64_t fnv1a64(std::string_view s) {
    uint64_t h = 1469598103934665603ull;
    for (unsigned char c : s) {
        h ^= c;
        h *= 1099511628211ull;
    }
    return h;
}

/* 40-gram hash set over a repository's source-derived text.  A hash hit is
 * verified with the exact DP, so a hash collision can never cause a false
 * rejection and an identical run can never be missed. */
struct VerbatimGuard {
    std::unordered_set<uint64_t> grams;
    const std::vector<std::string>* sources = nullptr;

    void build(const std::vector<std::string>& src) {
        sources = &src;
        grams.clear();
        for (const std::string& s : src) add(s);
    }

    void add(const std::string& s) {
        if (s.size() < kVerbatimRun) return;
        for (size_t i = 0; i + kVerbatimRun <= s.size(); ++i) {
            grams.insert(fnv1a64(std::string_view(s).substr(i, kVerbatimRun)));
        }
    }

    size_t worst_run(const std::string& text) const {
        if (sources == nullptr || text.size() < kVerbatimRun) return 0;
        for (size_t i = 0; i + kVerbatimRun <= text.size(); ++i) {
            if (grams.count(fnv1a64(std::string_view(text).substr(i, kVerbatimRun))) == 0) {
                continue;
            }
            /* Hash hit: verify exactly and extend around the matched 40-gram.
             * A hash collision simply fails the find() and is ignored. */
            size_t best = 0;
            for (const std::string& src : *sources) {
                const size_t at = src.find(text.substr(i, kVerbatimRun));
                if (at == std::string::npos) continue;
                size_t left = i;
                size_t src_left = at;
                while (left > 0 && src_left > 0 && text[left - 1] == src[src_left - 1]) {
                    --left;
                    --src_left;
                }
                size_t right = i + kVerbatimRun;
                size_t src_right = at + kVerbatimRun;
                while (right < text.size() && src_right < src.size() &&
                       text[right] == src[src_right]) {
                    ++right;
                    ++src_right;
                }
                best = std::max(best, right - left);
            }
            if (best >= kVerbatimRun) return best;
        }
        return 0;
    }
};

/* ---------------------------------------------------------------- sqlite */

struct DbHandle {
    sqlite3* db = nullptr;
    ~DbHandle() {
        if (db != nullptr) sqlite3_close(db);
    }
};

struct StmtHandle {
    sqlite3_stmt* st = nullptr;
    ~StmtHandle() {
        if (st != nullptr) sqlite3_finalize(st);
    }
};

std::string uri_encode(const std::string& path) {
    static const char* const hex = "0123456789ABCDEF";
    std::string out;
    out.reserve(path.size() + 16);
    for (unsigned char c : path) {
        if (c <= 0x20 || c == '%' || c == '?' || c == '#') {
            out.push_back('%');
            out.push_back(hex[c >> 4]);
            out.push_back(hex[c & 0x0F]);
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    return out;
}

bool open_readonly(const std::string& path, sqlite3** out, std::string* err) {
    const std::string uri = "file:" + uri_encode(path) + "?mode=ro";
    const int rc = sqlite3_open_v2(uri.c_str(), out,
                                  SQLITE_OPEN_READONLY | SQLITE_OPEN_URI, nullptr);
    if (rc != SQLITE_OK) {
        const std::string msg = *out != nullptr ? sqlite3_errmsg(*out) : "open failed";
        if (*out != nullptr) {
            sqlite3_close(*out);
            *out = nullptr;
        }
        if (err != nullptr) *err = "NODATA:workspace-db-unreadable:" + msg;
        return false;
    }
    /* Defence in depth: this handle can never write. */
    sqlite3_exec(*out, "PRAGMA query_only=ON", nullptr, nullptr, nullptr);
    return true;
}

bool prepare(sqlite3* db, const char* sql, sqlite3_stmt** st) {
    return sqlite3_prepare_v2(db, sql, -1, st, nullptr) == SQLITE_OK;
}

std::string col_text(sqlite3_stmt* st, int col) {
    const unsigned char* t = sqlite3_column_text(st, col);
    if (t == nullptr) return {};
    return std::string(reinterpret_cast<const char*>(t),
                       static_cast<size_t>(sqlite3_column_bytes(st, col)));
}

void bind_text(sqlite3_stmt* st, int idx, const std::string& value) {
    sqlite3_bind_text(st, idx, value.c_str(), static_cast<int>(value.size()),
                      SQLITE_TRANSIENT);
}

/* ------------------------------------------------------------- concepts */

struct RawConcept {
    LegacyConcept c;
    uint64_t      mtime = 0;
};

std::vector<std::string> make_evidence(std::vector<std::string> ev) {
    std::sort(ev.begin(), ev.end());
    ev.erase(std::unique(ev.begin(), ev.end()), ev.end());
    if (ev.size() > kMaxEvidence) ev.resize(kMaxEvidence);
    return ev;
}

struct Agg {
    LegacyConcept            c;
    std::set<std::string>     repos;
    std::set<std::string>     evidence;
    size_t                   support = 0;
    uint64_t                 mtime = 0;
    bool                     rights_ok = true;
};

void note(std::string* err, const std::string& s) {
    if (err == nullptr) return;
    if (!err->empty()) err->push_back(';');
    err->append(s);
}

ws::RightsClass parse_rights(const std::string& text) {
    if (text == "OwnerAuthorized") return ws::RightsClass::OwnerAuthorized;
    if (text == "Permissive") return ws::RightsClass::Permissive;
    return ws::RightsClass::UnknownQuarantine;
}

struct RepoFold {
    std::string repo_uid;
    std::string root_path;
    bool        rights_ok = false;
    std::string rights_note;
};

} // namespace

/* ------------------------------------------------------- public helpers */

size_t longest_verbatim_run(const std::string& a, const std::string& b) {
    if (a.empty() || b.empty()) return 0;
    const std::string& s = a.size() <= b.size() ? a : b;
    const std::string& t = a.size() <= b.size() ? b : a;
    std::vector<size_t> prev(t.size() + 1, 0);
    std::vector<size_t> cur(t.size() + 1, 0);
    size_t best = 0;
    for (size_t i = 1; i <= s.size(); ++i) {
        cur[0] = 0;
        for (size_t j = 1; j <= t.size(); ++j) {
            if (s[i - 1] == t[j - 1]) {
                cur[j] = prev[j - 1] + 1;
                if (cur[j] > best) best = cur[j];
            } else {
                cur[j] = 0;
            }
        }
        prev.swap(cur);
    }
    return best;
}

std::vector<LegacyConcept> fold(const FoldOptions& opts, std::string* err) {
    if (err != nullptr) err->clear();
    sqlite3* raw_db = nullptr;
    if (!open_readonly(opts.workspace_db, &raw_db, err)) return {};
    DbHandle db{raw_db};

    sqlite3_stmt* probe = nullptr;
    if (!prepare(db.db, "SELECT repo_uid, root_path FROM repos LIMIT 0", &probe)) {
        note(err, "NODATA:workspace-index-missing-repos-table");
        return {};
    }
    sqlite3_finalize(probe);

    bool rights_available = true;
    sqlite3_stmt* rights_probe = nullptr;
    if (!prepare(db.db, "SELECT rights FROM repos LIMIT 0", &rights_probe)) {
        rights_available = false;
    } else {
        sqlite3_finalize(rights_probe);
    }
    if (!rights_available) note(err, "NODATA:rights-policy-unavailable");

    uint64_t total_repos = 0;
    {
        sqlite3_stmt* st = nullptr;
        if (prepare(db.db, "SELECT count(*) FROM repos", &st)) {
            StmtHandle h{st};
            if (sqlite3_step(h.st) == SQLITE_ROW) {
                total_repos = static_cast<uint64_t>(sqlite3_column_int64(h.st, 0));
            }
        }
    }

    const std::string repo_sql =
        rights_available
            ? "SELECT repo_uid, root_path, rights FROM repos ORDER BY repo_uid LIMIT ?"
            : "SELECT repo_uid, root_path, '' FROM repos ORDER BY repo_uid LIMIT ?";
    sqlite3_stmt* repo_stmt_raw = nullptr;
    if (!prepare(db.db, repo_sql.c_str(), &repo_stmt_raw)) {
        note(err, "NODATA:workspace-index-repos-unreadable");
        return {};
    }
    StmtHandle repo_stmt{repo_stmt_raw};
    sqlite3_bind_int64(repo_stmt.st, 1, static_cast<sqlite3_int64>(opts.max_repos));

    std::map<std::pair<std::string, std::string>, Agg> aggs;
    size_t reject_count = 0;
    size_t reject_max = 0;
    size_t rights_gated = 0;
    /* A missing files/symbols table is a typed absence, not an empty success.
     * It is reported once per fold, not once per repository. */
    bool files_unreadable_noted = false;
    bool symbols_unreadable_noted = false;

    while (sqlite3_step(repo_stmt.st) == SQLITE_ROW) {
        RepoFold repo;
        repo.repo_uid = col_text(repo_stmt.st, 0);
        repo.root_path = col_text(repo_stmt.st, 1);
        const std::string rights_text = col_text(repo_stmt.st, 2);

        if (!rights_available) {
            repo.rights_ok = false;
            repo.rights_note = "NODATA:rights-policy-unavailable";
        } else {
            ws::RepoEntry entry;
            entry.repo_uid = repo.repo_uid;
            entry.root_path = repo.root_path;
            entry.rights = parse_rights(rights_text);
            std::error_code ec;
            entry.present = !repo.root_path.empty() && fs::exists(repo.root_path, ec) &&
                            !ec;
            const ws::RightsDecision decision =
                ws::decide_use(ws::basis_for(entry), ws::UsePurpose::Transfer);
            repo.rights_ok = decision == ws::RightsDecision::Allow;
            if (!repo.rights_ok) {
                repo.rights_note =
                    std::string("NODATA:rights-decision:") + ws::rights_decision_name(decision);
            } else {
                /* The use policy allows locally-owned material for Transfer.  The
                 * fold packs concepts into project memory, so the stricter
                 * export-purpose gate applies on top: unknown, unlicensed or
                 * copyleft material is refused regardless of ownership
                 * (Plan 19 §2.4 / CW_A19_RIGHTS_NODATA_EXPORT). */
                export_rights::ExportEvidence ev;
                ev.repo_uid = repo.repo_uid;
                ev.material_id = repo.repo_uid;
                ev.operator_owned = entry.present;
                switch (entry.rights) {
                    case ws::RightsClass::OwnerAuthorized:
                        ev.rights = export_rights::MaterialRights::OwnerAuthorized;
                        break;
                    case ws::RightsClass::Permissive:
                        ev.rights = export_rights::MaterialRights::Permissive;
                        break;
                    case ws::RightsClass::UnknownQuarantine:
                        ev.rights = export_rights::MaterialRights::UnknownQuarantine;
                        break;
                }
                const export_rights::ExportVerdict verdict =
                    export_rights::decide_export_rights(
                        ev, export_rights::ExportPurpose::Pack);
                if (!verdict.allowed) {
                    repo.rights_ok = false;
                    repo.rights_note = verdict.state;
                }
            }
        }
        if (!repo.rights_ok && opts.require_rights) {
            ++rights_gated;
            continue;
        }

        /* File rows: module words, mtimes and the bounded doc corpus. */
        struct FileRow {
            std::string rel_path;
            std::string language;
            uint64_t    mtime = 0;
        };
        std::vector<FileRow> file_rows;
        {
            sqlite3_stmt* st = nullptr;
            if (prepare(db.db,
                        "SELECT rel_path, language, mtime_ns FROM files WHERE repo_uid=? "
                        "ORDER BY rel_path LIMIT ?",
                        &st)) {
                StmtHandle h{st};
                bind_text(h.st, 1, repo.repo_uid);
                sqlite3_bind_int64(h.st, 2, static_cast<sqlite3_int64>(kMaxFileRowsPerRepo));
                while (sqlite3_step(h.st) == SQLITE_ROW) {
                    FileRow row;
                    row.rel_path = col_text(h.st, 0);
                    row.language = normalize_language(col_text(h.st, 1));
                    if (row.language == "unknown") {
                        row.language = language_for_ext(fs::path(row.rel_path).extension().string());
                    }
                    row.mtime = static_cast<uint64_t>(sqlite3_column_int64(h.st, 2));
                    file_rows.push_back(std::move(row));
                }
            } else if (!files_unreadable_noted) {
                note(err, "NODATA:workspace-index-files-unreadable");
                files_unreadable_noted = true;
            }
        }
        std::map<std::string, uint64_t> mtime_by_file;
        for (const FileRow& row : file_rows) mtime_by_file[row.rel_path] = row.mtime;

        struct SymbolRow {
            std::string qname;
            std::string language;
            std::string file;
        };
        std::vector<SymbolRow> symbol_rows;
        {
            sqlite3_stmt* st = nullptr;
            if (prepare(db.db,
                        "SELECT qname, language, file FROM symbols WHERE repo_uid=? "
                        "ORDER BY file, qname LIMIT ?",
                        &st)) {
                StmtHandle h{st};
                bind_text(h.st, 1, repo.repo_uid);
                sqlite3_bind_int64(h.st, 2, static_cast<sqlite3_int64>(kMaxSymbolsPerRepo));
                while (sqlite3_step(h.st) == SQLITE_ROW) {
                    SymbolRow row;
                    row.qname = col_text(h.st, 0);
                    row.language = normalize_language(col_text(h.st, 1));
                    row.file = col_text(h.st, 2);
                    symbol_rows.push_back(std::move(row));
                }
            } else if (!symbols_unreadable_noted) {
                note(err, "NODATA:workspace-index-symbols-unreadable");
                symbols_unreadable_noted = true;
            }
        }

        /* Bounded documentation/comment read. */
        std::vector<std::string> doc_texts;
        std::vector<FileRow> doc_files;
        std::error_code ec;
        for (const FileRow& row : file_rows) {
            if (doc_files.size() >= kMaxDocFilesPerRepo) break;
            if (!is_text_ext(fs::path(row.rel_path).extension().string())) continue;
            const fs::path full = fs::path(repo.root_path) / row.rel_path;
            if (!fs::is_regular_file(full, ec) || ec) continue;
            std::string text = read_bounded(full, kMaxDocBytes);
            if (text.empty()) continue;
            doc_files.push_back(row);
            doc_texts.push_back(std::move(text));
        }

        /* Source-derived corpus for the clean-room guard.  It is exactly what
         * the index already holds verbatim plus the bounded doc text read
         * above; concept bodies are never added to it. */
        std::vector<std::string> guard_sources;
        guard_sources.reserve(symbol_rows.size() + file_rows.size() + doc_texts.size());
        for (const SymbolRow& row : symbol_rows) guard_sources.push_back(row.qname);
        for (const FileRow& row : file_rows) guard_sources.push_back(row.rel_path);
        for (const std::string& text : doc_texts) guard_sources.push_back(text);
        VerbatimGuard guard;
        guard.build(guard_sources);

        const std::string target =
            opts.target_languages.empty() ? "none" : opts.target_languages.front();

        auto push_concept = [&](const std::string& concept_in, const std::string& path,
                                const std::string& symbol, const std::string& language,
                                uint64_t mtime, const std::string& origin,
                                const std::string& text_evidence) {
            const std::string concept_text = normalize_phrase(concept_in);
            if (concept_text.empty()) return;
            std::vector<std::string> ev;
            ev.push_back("origin:" + origin);
            ev.push_back("text:" + text_evidence);
            ev.push_back("source-language:" + language);
            if (!is_target_language(language, opts.target_languages)) {
                ev.push_back("re-express-in:" + target);
            }
            if (!repo.rights_ok) ev.push_back(repo.rights_note);
            const size_t run = guard.worst_run(text_evidence);
            if (run >= kVerbatimRun) {
                ++reject_count;
                reject_max = std::max(reject_max, run);
                return;
            }
            RawConcept raw;
            raw.c.repo = repo.repo_uid;
            raw.c.path = path;
            raw.c.symbol = symbol;
            raw.c.source_language = language;
            raw.c.concept_text = concept_text;
            raw.c.target_kind = target_kind_for(concept_text);
            raw.c.rights_ok = repo.rights_ok;
            raw.c.evidence = make_evidence(std::move(ev));
            raw.mtime = mtime;
            const auto key = std::make_pair(raw.c.concept_text, raw.c.target_kind);
            auto it = aggs.find(key);
            if (it == aggs.end()) {
                Agg agg;
                agg.c = raw.c;
                agg.repos.insert(raw.c.repo);
                agg.evidence.insert(raw.c.evidence.begin(), raw.c.evidence.end());
                agg.support = 1;
                agg.mtime = raw.mtime;
                agg.rights_ok = raw.c.rights_ok;
                aggs.emplace(key, std::move(agg));
            } else {
                Agg& agg = it->second;
                agg.repos.insert(raw.c.repo);
                agg.evidence.insert(raw.c.evidence.begin(), raw.c.evidence.end());
                ++agg.support;
                agg.mtime = std::max(agg.mtime, raw.mtime);
                agg.rights_ok = agg.rights_ok && raw.c.rights_ok;
                if (std::tie(raw.c.repo, raw.c.path, raw.c.symbol) <
                    std::tie(agg.c.repo, agg.c.path, agg.c.symbol)) {
                    agg.c = raw.c;
                }
            }
        };

        for (const SymbolRow& row : symbol_rows) {
            const std::string last = [&row]() {
                size_t cut = row.qname.find_last_of(":.");
                if (cut == std::string::npos) return row.qname;
                return row.qname.substr(cut + 1);
            }();
            const std::string lang =
                row.language == "unknown"
                    ? language_for_ext(fs::path(row.file).extension().string())
                    : row.language;
            uint64_t mtime = 0;
            const auto mit = mtime_by_file.find(row.file);
            if (mit != mtime_by_file.end()) mtime = mit->second;
            push_concept(last, row.file, row.qname, lang, mtime, "symbol",
                         normalize_phrase(last));
        }
        size_t module_count = 0;
        for (const FileRow& row : file_rows) {
            if (module_count >= kMaxModuleConcepts) break;
            const fs::path rel(row.rel_path);
            std::string words = rel.parent_path().generic_string();
            words.push_back(' ');
            words.append(rel.stem().string());
            const std::string concept_text = normalize_phrase(words);
            if (concept_text.empty()) continue;
            ++module_count;
            push_concept(concept_text, row.rel_path, "", row.language, row.mtime, "module",
                         concept_text);
        }
        for (size_t i = 0; i < doc_files.size(); ++i) {
            std::vector<std::string> phrases;
            extract_doc_phrases(doc_texts[i], doc_files[i].language, phrases);
            std::sort(phrases.begin(), phrases.end());
            phrases.erase(std::unique(phrases.begin(), phrases.end()), phrases.end());
            for (const std::string& phrase : phrases) {
                push_concept(phrase, doc_files[i].rel_path, "", doc_files[i].language,
                             doc_files[i].mtime, "doc", phrase);
            }
        }
    }

    if (total_repos > opts.max_repos) {
        note(err, "cap:max_repos=" + std::to_string(opts.max_repos));
    }
    if (rights_gated > 0) {
        note(err, "rights-gate:" + std::to_string(rights_gated));
    }
    if (reject_count > 0) {
        note(err, "REJECT:verbatim-run:" + std::to_string(reject_max) +
                      ":count=" + std::to_string(reject_count));
    }
    /* Relevance MODEL and deterministic projection. */
    uint64_t min_mtime = UINT64_MAX;
    uint64_t max_mtime = 0;
    for (const auto& kv : aggs) {
        min_mtime = std::min(min_mtime, kv.second.mtime);
        max_mtime = std::max(max_mtime, kv.second.mtime);
    }
    if (aggs.empty()) min_mtime = 0;

    std::vector<LegacyConcept> out;
    out.reserve(aggs.size());
    for (auto& kv : aggs) {
        Agg& agg = kv.second;
        const double reuse = std::min(1.0, static_cast<double>(agg.repos.size() - 1) / 4.0);
        const double support =
            std::min(1.0, std::log1p(static_cast<double>(agg.support)) / std::log1p(20.0));
        double recency = 0.0;
        if (max_mtime > min_mtime && agg.mtime > min_mtime) {
            recency = static_cast<double>(agg.mtime - min_mtime) /
                      static_cast<double>(max_mtime - min_mtime);
        } else if (max_mtime == min_mtime && !aggs.empty()) {
            recency = 0.5;
        }
        double relevance = 0.5 * reuse + 0.3 * support + 0.2 * recency;
        relevance = std::round(relevance * 1e6) / 1e6;
        agg.c.relevance = relevance;
        agg.c.rights_ok = agg.rights_ok;
        agg.evidence.insert("MODEL:relevance-v1");
        agg.evidence.insert("reuse:" + std::to_string(agg.repos.size()));
        agg.evidence.insert("support:" + std::to_string(agg.support));
        std::vector<std::string> ev(agg.evidence.begin(), agg.evidence.end());
        if (!agg.rights_ok) {
            bool has_nodata = false;
            for (const std::string& e : ev) {
                if (e.rfind("NODATA:", 0) == 0) {
                    has_nodata = true;
                    break;
                }
            }
            if (!has_nodata) ev.push_back("NODATA:rights-not-local");
        }
        std::sort(ev.begin(), ev.end());
        ev.erase(std::unique(ev.begin(), ev.end()), ev.end());
        if (ev.size() > kMaxEvidence) ev.resize(kMaxEvidence);
        agg.c.evidence = std::move(ev);
        out.push_back(agg.c);
    }

    std::sort(out.begin(), out.end(), [](const LegacyConcept& a, const LegacyConcept& b) {
        if (a.relevance != b.relevance) return a.relevance > b.relevance;
        if (a.concept_text != b.concept_text) return a.concept_text < b.concept_text;
        if (a.target_kind != b.target_kind) return a.target_kind < b.target_kind;
        return a.repo < b.repo;
    });
    if (out.size() > opts.max_concepts) {
        out.resize(opts.max_concepts);
        note(err, "cap:max_concepts=" + std::to_string(opts.max_concepts));
    }
    return out;
}

std::string to_markdown(const std::vector<LegacyConcept>& concepts, size_t max_lines) {
    std::map<std::string, size_t> by_kind;
    std::map<std::string, size_t> by_language;
    for (const LegacyConcept& c : concepts) {
        ++by_kind[c.target_kind];
        ++by_language[c.source_language];
    }
    std::string out = "# Legacy fold summary\n\n";
    out += "MODEL: relevance is a heuristic score (0.5*reuse+0.3*support+0.2*recency), "
           "not a measurement.\n\n";
    out += "concepts: " + std::to_string(concepts.size()) + "\n";
    out += "by target kind:";
    for (const auto& kv : by_kind) out += " " + kv.first + "=" + std::to_string(kv.second);
    out += "\nby source language:";
    for (const auto& kv : by_language) out += " " + kv.first + "=" + std::to_string(kv.second);
    out += "\n\n";

    std::map<std::string, std::map<std::string, std::vector<const LegacyConcept*>>> groups;
    for (const LegacyConcept& c : concepts) {
        groups[c.repo][c.target_kind].push_back(&c);
    }
    size_t rendered = 0;
    for (const auto& repo : groups) {
        out += "## repo:" + repo.first + "\n";
        for (const auto& kind : repo.second) {
            out += "### " + kind.first + "\n";
            for (const LegacyConcept* c : kind.second) {
                if (rendered >= max_lines) {
                    out += "- ...\n";
                    out += "\n(truncated at " + std::to_string(max_lines) + " bullets)\n";
                    return out;
                }
                char rel[32];
                std::snprintf(rel, sizeof(rel), "%.6f", c->relevance);
                out += "- " + c->concept_text + " - relevance " + rel +
                       (c->rights_ok ? " (rights ok)" : " (rights NODATA)") +
                       (c->source_language.empty() ? "" : " [" + c->source_language + "]");
                if (!c->path.empty()) out += " `" + c->path + "`";
                out += "\n";
                ++rendered;
            }
        }
    }
    return out;
}

int fold_cli(int argc, char** argv) {
    FoldOptions opts;
    bool markdown = false;
    for (int i = 3; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--db" && i + 1 < argc) {
            opts.workspace_db = argv[++i];
        } else if ((a == "--max-repos" || a == "--max-concepts") && i + 1 < argc) {
            size_t value = 0;
            try {
                value = static_cast<size_t>(std::stoull(argv[++i]));
            } catch (const std::exception&) {
                std::cerr << "NODATA:invalid-number:" << a << "\n";
                return 2;
            }
            if (a == "--max-repos") opts.max_repos = value;
            else opts.max_concepts = value;
        } else if (a == "--no-rights") {
            opts.require_rights = false;
        } else if (a == "--md") {
            markdown = true;
        } else {
            std::cerr << "Usage: cyber workspace fold --db <path> [--max-repos N]"
                         " [--max-concepts N] [--no-rights] [--md]\n";
            return 2;
        }
    }
    if (opts.workspace_db.empty()) {
        std::cerr << "Usage: cyber workspace fold --db <path> [--max-repos N]"
                     " [--max-concepts N] [--no-rights] [--md]\n";
        return 2;
    }

    std::string err;
    const std::vector<LegacyConcept> concepts = fold(opts, &err);
    if (markdown) {
        std::cout << to_markdown(concepts);
    } else {
        std::map<std::string, size_t> by_kind;
        size_t rights_ok = 0;
        for (const LegacyConcept& c : concepts) {
            ++by_kind[c.target_kind];
            if (c.rights_ok) ++rights_ok;
        }
        std::cout << "FOLD db=" << opts.workspace_db << " concepts=" << concepts.size()
                  << " rights_ok=" << rights_ok
                  << " notes=" << (err.empty() ? "none" : err) << "\n";
        for (const auto& kv : by_kind) {
            std::cout << "KIND " << kv.first << " " << kv.second << "\n";
        }
    }
    /* A completed fold with just typed notes is a success; an unreadable
     * ledger that produced nothing is not. */
    if (concepts.empty() && err.rfind("NODATA:", 0) == 0) return 3;
    return 0;
}

} // namespace cyber::fold
