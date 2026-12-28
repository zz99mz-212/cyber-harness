#include "cyber/doc_synthesis.hpp"

#include "cyber/core.hpp"

#include <sqlite3.h>
#include <zlib.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::doc {

namespace {

namespace fs = std::filesystem;

bool fail(std::string* err, const std::string& reason) {
    if (err != nullptr) *err = reason;
    return false;
}

/* ------------------------------------------------------------- text ---- */

std::string trim_copy(std::string s) {
    size_t b = 0;
    size_t e = s.size();
    while (b < e && std::isspace(static_cast<unsigned char>(s[b])) != 0) ++b;
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1])) != 0) --e;
    return s.substr(b, e - b);
}

/* Collapse every whitespace run to one space and trim.  "Verbatim" is judged
 * on this folded form so a hard-wrapped primary source still matches the
 * quotation, while a single altered word cannot.
 */
std::string normalize_ws(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    bool pending_space = false;
    for (const unsigned char c : in) {
        if (std::isspace(c) != 0) {
            pending_space = !out.empty();
            continue;
        }
        if (pending_space) {
            out.push_back(' ');
            pending_space = false;
        }
        out.push_back(static_cast<char>(c));
    }
    return out;
}

/* Fold the typographic characters a real manuscript uses onto ASCII so quote
 * extraction and ellipsis splitting have one representation. */
std::string fold_typography(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    for (size_t i = 0; i < in.size();) {
        const unsigned char c = static_cast<unsigned char>(in[i]);
        if (c == 0xE2 && i + 2 < in.size()) {
            const unsigned char b = static_cast<unsigned char>(in[i + 1]);
            const unsigned char d = static_cast<unsigned char>(in[i + 2]);
            if (b == 0x80 && (d == 0x9C || d == 0x9D)) { /* curly double quote */
                out.push_back('"');
                i += 3;
                continue;
            }
            if (b == 0x80 && d == 0xA6) { /* horizontal ellipsis */
                out += "...";
                i += 3;
                continue;
            }
        }
        out.push_back(in[i]);
        ++i;
    }
    return out;
}

struct QuoteExtraction {
    std::vector<std::string> quotes;
    bool                     balanced = true;
};

QuoteExtraction extract_quotes(std::string_view text) {
    const std::string folded = fold_typography(text);
    QuoteExtraction out;
    std::string current;
    bool in_quote = false;
    for (const char c : folded) {
        if (c == '"') {
            if (in_quote) {
                out.quotes.push_back(current);
                current.clear();
            }
            in_quote = !in_quote;
            continue;
        }
        if (in_quote) current.push_back(c);
    }
    out.balanced = !in_quote;
    return out;
}

/* Split a quote on a declared ellipsis: every fragment must appear in order. */
std::vector<std::string> split_ellipsis(std::string_view quote) {
    std::vector<std::string> fragments;
    std::string current;
    for (size_t i = 0; i < quote.size();) {
        if (quote.compare(i, 3, "...") == 0) {
            fragments.push_back(current);
            current.clear();
            i += 3;
            continue;
        }
        current.push_back(quote[i]);
        ++i;
    }
    fragments.push_back(current);
    return fragments;
}

/* Verbatim test against one already whitespace-normalized vault row. */
bool quote_in_row(std::string_view quote, const std::string& row_normalized) {
    size_t from = 0;
    bool any = false;
    for (const std::string& fragment : split_ellipsis(fold_typography(quote))) {
        const std::string needle = normalize_ws(fragment);
        if (needle.empty()) continue;
        any = true;
        const size_t at = row_normalized.find(needle, from);
        if (at == std::string::npos) return false;
        from = at + needle.size();
    }
    return any;
}

bool has_alpha_run(const std::string& token) {
    size_t run = 0;
    for (const unsigned char c : token) {
        if (std::isalpha(c) != 0) {
            if (++run >= 2) return true;
        } else {
            run = 0;
        }
    }
    return false;
}

std::vector<std::string> split_ws(const std::string& text) {
    std::vector<std::string> out;
    std::string current;
    for (const char c : text) {
        if (std::isspace(static_cast<unsigned char>(c)) != 0) {
            if (!current.empty()) {
                out.push_back(current);
                current.clear();
            }
            continue;
        }
        current.push_back(c);
    }
    if (!current.empty()) out.push_back(current);
    return out;
}

/* Raw reference-number lists ("Gen 1:1; Ex 2:3", "[1] [2] [3]") carry no
 * prose: after dropping quoted spans and bracketed numerals every remaining
 * alphabetic token is a book-like name immediately followed by a number.
 * Anything with a real prose word is not a bare list.
 */
bool is_bare_reference_list(const std::string& text) {
    const std::string folded = fold_typography(text);
    std::string outside;
    bool in_quote = false;
    for (const char c : folded) {
        if (c == '"') {
            in_quote = !in_quote;
            continue;
        }
        if (!in_quote) outside.push_back(c);
    }

    std::string cleaned;
    for (size_t i = 0; i < outside.size();) {
        if (outside[i] == '[') {
            const size_t close = outside.find(']', i);
            if (close != std::string::npos) {
                bool numeric = true;
                for (size_t k = i + 1; k < close; ++k) {
                    const char c = outside[k];
                    if (std::isdigit(static_cast<unsigned char>(c)) == 0 && c != ':' &&
                        c != '.' && c != ',' && c != '-') {
                        numeric = false;
                        break;
                    }
                }
                if (numeric) {
                    i = close + 1;
                    continue;
                }
            }
        }
        cleaned.push_back(outside[i]);
        ++i;
    }

    size_t digits = 0;
    for (const char c : cleaned) {
        if (std::isdigit(static_cast<unsigned char>(c)) != 0) ++digits;
    }
    if (digits == 0) return false; /* nothing reference-like: not a list */

    const std::vector<std::string> tokens = split_ws(cleaned);
    for (size_t t = 0; t < tokens.size(); ++t) {
        if (!has_alpha_run(tokens[t])) continue;
        const bool book_name =
            t + 1 < tokens.size() &&
            std::isdigit(static_cast<unsigned char>(tokens[t + 1].front())) != 0;
        if (!book_name) return false; /* a real prose word survives */
    }
    return true;
}

bool is_placeholder_stub(const std::string& text) {
    std::string lower;
    lower.reserve(text.size());
    for (const unsigned char c : text) {
        lower.push_back(static_cast<char>(std::tolower(c)));
    }
    for (const char* token : {"todo", "tbd", "fixme", "lorem ipsum", "placeholder"}) {
        if (lower.find(token) != std::string::npos) return true;
    }
    return false;
}

/* ------------------------------------------------------------- XML ----- */

std::string xml_escape(std::string_view in) {
    std::string out;
    out.reserve(in.size() + 16);
    for (const unsigned char c : in) {
        switch (c) {
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '"': out += "&quot;"; break;
            case '\'': out += "&apos;"; break;
            default:
                if (c < 0x20 && c != '\t' && c != '\n' && c != '\r') {
                    out.push_back(' ');
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

std::string json_escape(std::string_view in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (const unsigned char c : in) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    out.push_back(' ');
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

/* ------------------------------------------------------- ZIP writer ---- */

void append_u16(std::string* out, uint16_t v) {
    out->push_back(static_cast<char>(v & 0xFF));
    out->push_back(static_cast<char>((v >> 8) & 0xFF));
}

void append_u32(std::string* out, uint32_t v) {
    out->push_back(static_cast<char>(v & 0xFF));
    out->push_back(static_cast<char>((v >> 8) & 0xFF));
    out->push_back(static_cast<char>((v >> 16) & 0xFF));
    out->push_back(static_cast<char>((v >> 24) & 0xFF));
}

/* Deterministic OOXML container: fixed 1980-01-01 DOS timestamp, raw DEFLATE
 * via zlib when it shrinks the part, store otherwise, no extra fields.  The
 * same parts always produce the same bytes, so the receipt SHA-256 is
 * meaningful. */
bool raw_deflate(const std::string& in, std::string* out) {
    z_stream strm{};
    if (deflateInit2(&strm, Z_BEST_COMPRESSION, Z_DEFLATED, -MAX_WBITS, 8,
                     Z_DEFAULT_STRATEGY) != Z_OK) {
        return false;
    }
    const uLong bound = compressBound(static_cast<uLong>(in.size()));
    out->assign(bound, '\0');
    strm.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(in.data()));
    strm.avail_in = static_cast<uInt>(in.size());
    strm.next_out = reinterpret_cast<Bytef*>(out->data());
    strm.avail_out = static_cast<uInt>(bound);
    const int rc = deflate(&strm, Z_FINISH);
    const uLong produced = strm.total_out;
    deflateEnd(&strm);
    if (rc != Z_STREAM_END) return false;
    out->resize(produced);
    return true;
}

class ZipWriter {
public:
    void add(const std::string& name, const std::string& data) {
        Entry e;
        e.name = name;
        e.uncompressed = static_cast<uint32_t>(data.size());
        std::string deflated;
        if (raw_deflate(data, &deflated) && deflated.size() < data.size()) {
            e.payload = std::move(deflated);
            e.method = 8;
        } else {
            e.payload = data;
            e.method = 0;
        }
        e.compressed = static_cast<uint32_t>(e.payload.size());
        e.crc = static_cast<uint32_t>(
            crc32(0L, reinterpret_cast<const Bytef*>(data.data()),
                  static_cast<uInt>(data.size())));
        e.offset = static_cast<uint32_t>(out_.size());
        append_u32(&out_, 0x04034b50u);    /* local file header */
        append_u16(&out_, 20);             /* version needed */
        append_u16(&out_, 0);              /* flags */
        append_u16(&out_, e.method);
        append_u16(&out_, 0);              /* mod time */
        append_u16(&out_, 0x0021);         /* mod date: 1980-01-01 */
        append_u32(&out_, e.crc);
        append_u32(&out_, e.compressed);
        append_u32(&out_, e.uncompressed);
        append_u16(&out_, static_cast<uint16_t>(e.name.size()));
        append_u16(&out_, 0);              /* extra length */
        out_ += e.name;
        out_ += e.payload;
        entries_.push_back(std::move(e));
    }

    std::string finish() {
        const uint32_t central_offset = static_cast<uint32_t>(out_.size());
        for (const Entry& e : entries_) {
            append_u32(&out_, 0x02014b50u); /* central directory header */
            append_u16(&out_, 20);          /* version made by */
            append_u16(&out_, 20);          /* version needed */
            append_u16(&out_, 0);           /* flags */
            append_u16(&out_, e.method);
            append_u16(&out_, 0);           /* mod time */
            append_u16(&out_, 0x0021);      /* mod date */
            append_u32(&out_, e.crc);
            append_u32(&out_, e.compressed);
            append_u32(&out_, e.uncompressed);
            append_u16(&out_, static_cast<uint16_t>(e.name.size()));
            append_u16(&out_, 0);           /* extra */
            append_u16(&out_, 0);           /* comment */
            append_u16(&out_, 0);           /* disk */
            append_u16(&out_, 0);           /* internal attrs */
            append_u32(&out_, 0);           /* external attrs */
            append_u32(&out_, e.offset);
            out_ += e.name;
        }
        const uint32_t central_size = static_cast<uint32_t>(out_.size()) - central_offset;
        append_u32(&out_, 0x06054b50u); /* end of central directory */
        append_u16(&out_, 0);
        append_u16(&out_, 0);
        append_u16(&out_, static_cast<uint16_t>(entries_.size()));
        append_u16(&out_, static_cast<uint16_t>(entries_.size()));
        append_u32(&out_, central_size);
        append_u32(&out_, central_offset);
        append_u16(&out_, 0);           /* comment length */
        return out_;
    }

private:
    struct Entry {
        std::string name;
        std::string payload;
        uint32_t    crc = 0;
        uint32_t    compressed = 0;
        uint32_t    uncompressed = 0;
        uint32_t    offset = 0;
        uint16_t    method = 0;
    };
    std::string        out_;
    std::vector<Entry> entries_;
};

/* --------------------------------------------------------- SQLite ----- */

bool exec_sql(sqlite3* db, const char* sql, std::string* err) {
    char* msg = nullptr;
    const int rc = sqlite3_exec(db, sql, nullptr, nullptr, &msg);
    if (rc != SQLITE_OK) {
        const std::string reason = "NODATA:vault-sql:" +
                                   std::string(msg != nullptr ? msg : sqlite3_errmsg(db));
        sqlite3_free(msg);
        return fail(err, reason);
    }
    sqlite3_free(msg);
    return true;
}

void bind_text(sqlite3_stmt* stmt, int index, const std::string& value) {
    sqlite3_bind_text(stmt, index, value.c_str(), static_cast<int>(value.size()),
                      SQLITE_TRANSIENT);
}

std::string column_text(sqlite3_stmt* stmt, int index) {
    const unsigned char* text = sqlite3_column_text(stmt, index);
    return text == nullptr ? std::string()
                           : std::string(reinterpret_cast<const char*>(text));
}

std::string corpus_locus(const Citation& c) {
    return c.corpus_id + ":" + c.locus_key;
}

std::string status_name(JudgeStatus s) {
    switch (s) {
        case JudgeStatus::Pass: return "Pass";
        case JudgeStatus::Fail: return "Fail";
        case JudgeStatus::NoData: break;
    }
    return "NoData";
}

std::string report_digest(const JudgeReport& r) {
    std::string pre = "doc-judge-v1\n";
    pre += "status=" + status_name(r.status) + "\n";
    pre += "code=" + r.code + "\n";
    pre += "claims=" + std::to_string(r.claims_checked) + "\n";
    pre += "quotes=" + std::to_string(r.quotes_checked) + "\n";
    pre += "anchors=" + std::to_string(r.anchors_checked) + "\n";
    pre += "power=" + std::to_string(r.verifier_power) + "\n";
    for (const JudgeFinding& f : r.findings) {
        pre += "finding=" + f.claim_id + ":" + f.code + ":" + f.detail + "\n";
    }
    return cyber::core::sha256_hex(pre);
}

} // namespace

/* ============================================================= DOC0 ==== */

struct PrimaryVault::Impl {
    sqlite3*    db = nullptr;
    bool        locked = false;
    bool        fts = false;
    std::string path;

    ~Impl() {
        if (db != nullptr) {
            if (locked) sqlite3_exec(db, "ROLLBACK;", nullptr, nullptr, nullptr);
            sqlite3_close(db);
        }
    }
};

PrimaryVault::PrimaryVault() : impl_(std::make_unique<Impl>()) {}

PrimaryVault::~PrimaryVault() = default;

bool PrimaryVault::open(const std::string& db_path, std::string* err) {
    if (err != nullptr) err->clear();
    if (impl_->db != nullptr) return fail(err, "ERR:vault-already-open");
    if (db_path.empty()) return fail(err, "NODATA:empty-vault-path");

    const fs::path file(db_path);
    if (!file.parent_path().empty()) {
        std::error_code ec;
        fs::create_directories(file.parent_path(), ec);
        if (ec) return fail(err, "NODATA:vault-dir-unwritable:" + ec.message());
    }

    sqlite3* db = nullptr;
    const int rc = sqlite3_open_v2(db_path.c_str(), &db,
                                  SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr);
    if (rc != SQLITE_OK) {
        const std::string reason = "NODATA:vault-open:" +
                                   std::string(db != nullptr ? sqlite3_errmsg(db)
                                                             : "out of memory");
        if (db != nullptr) sqlite3_close(db);
        return fail(err, reason);
    }
    sqlite3_busy_timeout(db, 5000);
    if (!exec_sql(db, "PRAGMA journal_mode=WAL;", err) ||
        !exec_sql(db, "PRAGMA synchronous=FULL;", err) ||
        !exec_sql(db,
                  "CREATE TABLE IF NOT EXISTS primary_sources ("
                  " corpus_id TEXT NOT NULL, locus_key TEXT NOT NULL,"
                  " verbatim_text TEXT NOT NULL, sha256 TEXT NOT NULL,"
                  " PRIMARY KEY(corpus_id, locus_key));",
                  err)) {
        sqlite3_close(db);
        return false;
    }
    impl_->db = db;
    impl_->path = db_path;
    /* FTS5 is an optional SQLite module: absence is a typed NODATA for
     * `search`, never a reason to refuse exact-locus grounding. */
    impl_->fts = exec_sql(db,
                          "CREATE VIRTUAL TABLE IF NOT EXISTS primary_sources_fts"
                          " USING fts5(corpus_id UNINDEXED, locus_key UNINDEXED,"
                          " verbatim_text);",
                          nullptr);
    return true;
}

bool PrimaryVault::open_for_project(const std::string& project_root, std::string* err) {
    if (project_root.empty()) return fail(err, "NODATA:empty-project-root");
    return open((fs::path(project_root) / ".cyber" / "primary_vault.db").string(), err);
}

bool PrimaryVault::ingest(const std::string& corpus_id, const std::string& locus_key,
                          const std::string& verbatim_text, std::string* err) {
    if (err != nullptr) err->clear();
    if (impl_->db == nullptr) return fail(err, "NODATA:vault-not-open");
    if (impl_->locked) return fail(err, "NODATA:vault-locked");
    if (corpus_id.empty()) return fail(err, "NODATA:empty-corpus-id");
    if (locus_key.empty()) return fail(err, "NODATA:empty-locus-key");
    if (verbatim_text.empty()) return fail(err, "NODATA:empty-verbatim-text");

    sqlite3* db = impl_->db;
    if (!exec_sql(db, "BEGIN IMMEDIATE;", err)) return false;

    const std::string sha = cyber::core::sha256_hex(verbatim_text);
    sqlite3_stmt* stmt = nullptr;
    bool ok = false;
    do {
        if (sqlite3_prepare_v2(
                db,
                "INSERT INTO primary_sources(corpus_id, locus_key, verbatim_text, sha256)"
                " VALUES(?1,?2,?3,?4)"
                " ON CONFLICT(corpus_id, locus_key) DO UPDATE SET"
                " verbatim_text=excluded.verbatim_text, sha256=excluded.sha256;",
                -1, &stmt, nullptr) != SQLITE_OK) {
            fail(err, "NODATA:vault-prepare:" + std::string(sqlite3_errmsg(db)));
            break;
        }
        bind_text(stmt, 1, corpus_id);
        bind_text(stmt, 2, locus_key);
        bind_text(stmt, 3, verbatim_text);
        bind_text(stmt, 4, sha);
        if (sqlite3_step(stmt) != SQLITE_DONE) {
            fail(err, "NODATA:vault-write:" + std::string(sqlite3_errmsg(db)));
            break;
        }
        sqlite3_finalize(stmt);
        stmt = nullptr;

        if (impl_->fts) {
            if (sqlite3_prepare_v2(db,
                                  "DELETE FROM primary_sources_fts"
                                  " WHERE corpus_id=?1 AND locus_key=?2;",
                                  -1, &stmt, nullptr) != SQLITE_OK) {
                fail(err, "NODATA:fts-prepare:" + std::string(sqlite3_errmsg(db)));
                break;
            }
            bind_text(stmt, 1, corpus_id);
            bind_text(stmt, 2, locus_key);
            if (sqlite3_step(stmt) != SQLITE_DONE) {
                fail(err, "NODATA:fts-write:" + std::string(sqlite3_errmsg(db)));
                break;
            }
            sqlite3_finalize(stmt);
            stmt = nullptr;

            if (sqlite3_prepare_v2(db,
                                  "INSERT INTO primary_sources_fts(corpus_id, locus_key,"
                                  " verbatim_text) VALUES(?1,?2,?3);",
                                  -1, &stmt, nullptr) != SQLITE_OK) {
                fail(err, "NODATA:fts-prepare:" + std::string(sqlite3_errmsg(db)));
                break;
            }
            bind_text(stmt, 1, corpus_id);
            bind_text(stmt, 2, locus_key);
            bind_text(stmt, 3, verbatim_text);
            if (sqlite3_step(stmt) != SQLITE_DONE) {
                fail(err, "NODATA:fts-write:" + std::string(sqlite3_errmsg(db)));
                break;
            }
        }
        ok = true;
    } while (false);

    if (stmt != nullptr) sqlite3_finalize(stmt);
    if (!ok) {
        sqlite3_exec(db, "ROLLBACK;", nullptr, nullptr, nullptr);
        return false;
    }
    if (!exec_sql(db, "COMMIT;", err)) {
        sqlite3_exec(db, "ROLLBACK;", nullptr, nullptr, nullptr);
        return false;
    }
    return true;
}

bool PrimaryVault::lock(std::string* err) {
    if (err != nullptr) err->clear();
    if (impl_->db == nullptr) return fail(err, "NODATA:vault-not-open");
    if (impl_->locked) return true;
    /* Seal: fold the WAL back into the main file, move to rollback-journal
     * mode (where a reader's SHARED lock excludes writers), then open a read
     * transaction and touch the table so the lock is actually held. */
    if (!exec_sql(impl_->db, "PRAGMA wal_checkpoint(TRUNCATE);", err)) return false;
    if (!exec_sql(impl_->db, "PRAGMA journal_mode=DELETE;", err)) return false;
    if (!exec_sql(impl_->db, "PRAGMA query_only=1;", err)) return false;
    if (!exec_sql(impl_->db, "BEGIN;", err)) return false;
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(impl_->db, "SELECT count(*) FROM primary_sources;", -1,
                          &stmt, nullptr) != SQLITE_OK ||
        sqlite3_step(stmt) != SQLITE_ROW) {
        if (stmt != nullptr) sqlite3_finalize(stmt);
        sqlite3_exec(impl_->db, "ROLLBACK;", nullptr, nullptr, nullptr);
        return fail(err, "NODATA:vault-lock:" +
                             std::string(sqlite3_errmsg(impl_->db)));
    }
    sqlite3_finalize(stmt);
    impl_->locked = true;
    return true;
}

bool PrimaryVault::is_locked() const noexcept { return impl_->locked; }

bool PrimaryVault::is_open() const noexcept { return impl_->db != nullptr; }

bool PrimaryVault::lookup(const Citation& citation, VaultRow* out, std::string* err) const {
    if (err != nullptr) err->clear();
    if (out == nullptr) return fail(err, "NODATA:null-out");
    if (impl_->db == nullptr) return fail(err, "NODATA:vault-not-open");
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(impl_->db,
                          "SELECT verbatim_text, sha256 FROM primary_sources"
                          " WHERE corpus_id=?1 AND locus_key=?2;",
                          -1, &stmt, nullptr) != SQLITE_OK) {
        return fail(err, "NODATA:vault-prepare:" +
                             std::string(sqlite3_errmsg(impl_->db)));
    }
    bind_text(stmt, 1, citation.corpus_id);
    bind_text(stmt, 2, citation.locus_key);
    const int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        out->corpus_id = citation.corpus_id;
        out->locus_key = citation.locus_key;
        out->verbatim_text = column_text(stmt, 0);
        out->sha256 = column_text(stmt, 1);
        sqlite3_finalize(stmt);
        return true;
    }
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) {
        return fail(err, "NODATA:vault-select:" +
                             std::string(sqlite3_errmsg(impl_->db)));
    }
    return fail(err, "NODATA:vault-miss:" + corpus_locus(citation));
}

bool PrimaryVault::search(const std::string& query, std::vector<VaultRow>* out,
                          std::string* err) const {
    if (err != nullptr) err->clear();
    if (out == nullptr) return fail(err, "NODATA:null-out");
    out->clear();
    if (impl_->db == nullptr) return fail(err, "NODATA:vault-not-open");
    if (!impl_->fts) return fail(err, "NODATA:fts-unavailable");
    if (query.empty()) return fail(err, "NODATA:empty-query");
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(
            impl_->db,
            "SELECT p.corpus_id, p.locus_key, p.verbatim_text, p.sha256"
            " FROM primary_sources_fts JOIN primary_sources p"
            " ON p.corpus_id = primary_sources_fts.corpus_id"
            " AND p.locus_key = primary_sources_fts.locus_key"
            " WHERE primary_sources_fts MATCH ?1"
            " ORDER BY p.corpus_id, p.locus_key LIMIT 32;",
            -1, &stmt, nullptr) != SQLITE_OK) {
        return fail(err, "NODATA:fts-prepare:" +
                             std::string(sqlite3_errmsg(impl_->db)));
    }
    bind_text(stmt, 1, query);
    int rc = SQLITE_ROW;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        VaultRow row;
        row.corpus_id = column_text(stmt, 0);
        row.locus_key = column_text(stmt, 1);
        row.verbatim_text = column_text(stmt, 2);
        row.sha256 = column_text(stmt, 3);
        out->push_back(std::move(row));
    }
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) return fail(err, "NODATA:fts-query");
    return true;
}

bool PrimaryVault::row_count(uint64_t* out, std::string* err) const {
    if (err != nullptr) err->clear();
    if (out == nullptr) return fail(err, "NODATA:null-out");
    if (impl_->db == nullptr) return fail(err, "NODATA:vault-not-open");
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(impl_->db, "SELECT count(*) FROM primary_sources;", -1,
                          &stmt, nullptr) != SQLITE_OK) {
        return fail(err, "NODATA:vault-prepare:" +
                             std::string(sqlite3_errmsg(impl_->db)));
    }
    if (sqlite3_step(stmt) != SQLITE_ROW) {
        sqlite3_finalize(stmt);
        return fail(err, "NODATA:vault-count");
    }
    *out = static_cast<uint64_t>(sqlite3_column_int64(stmt, 0));
    sqlite3_finalize(stmt);
    return true;
}

std::string PrimaryVault::path() const { return impl_->path; }

/* ============================================================= DOC1 ==== */

std::vector<std::string> ClaimGraph::sections() const {
    std::vector<std::string> out;
    std::set<std::string> seen;
    for (const ClaimNode& claim : claims) {
        if (seen.insert(claim.section).second) out.push_back(claim.section);
    }
    return out;
}

bool build_claim_graph(const ClaimGraph& outline, const PrimaryVault& vault,
                       ClaimGraph* out, std::string* err) {
    if (err != nullptr) err->clear();
    if (out == nullptr) return fail(err, "NODATA:null-out");
    if (!vault.is_open()) return fail(err, "NODATA:vault-not-open");

    ClaimGraph graph;
    graph.title = outline.title;
    std::set<std::string> ids;
    for (const ClaimNode& claim : outline.claims) {
        if (claim.id.empty()) return fail(err, "NODATA:empty-claim-id");
        if (!ids.insert(claim.id).second) {
            return fail(err, "NODATA:duplicate-claim-id:" + claim.id);
        }
        if (trim_copy(claim.text).empty()) {
            return fail(err, "NODATA:empty-claim-text:" + claim.id);
        }
        if (claim.anchors.empty()) {
            return fail(err, std::string(kUnanchoredClaim) + ":" + claim.id);
        }
        for (const Citation& anchor : claim.anchors) {
            VaultRow row;
            std::string lookup_err;
            if (!vault.lookup(anchor, &row, &lookup_err)) {
                return fail(err, std::string(kUnanchoredClaim) + ":" + claim.id + ":" +
                                    corpus_locus(anchor) + ":" + lookup_err);
            }
        }
        ClaimNode copy = claim;
        if (copy.section.empty()) copy.section = "Body";
        graph.claims.push_back(std::move(copy));
    }
    *out = std::move(graph);
    return true;
}

/* ============================================================= DOC3 ==== */

namespace {

void add_finding(JudgeReport* report, const std::string& claim_id, const char* code,
                 const std::string& detail) {
    report->findings.push_back(JudgeFinding{claim_id, code, detail});
}

} // namespace

JudgeReport judge_document(const ClaimGraph& graph, const PrimaryVault& vault) {
    JudgeReport report;
    if (!vault.is_open()) {
        report.code = "NODATA:vault-not-open";
        report.sha256 = report_digest(report);
        return report;
    }
    if (!vault.is_locked()) {
        report.code = "NODATA:vault-not-locked";
        report.sha256 = report_digest(report);
        return report;
    }
    if (graph.claims.empty()) {
        report.code = "NODATA:empty-claim-graph";
        report.sha256 = report_digest(report);
        return report;
    }

    bool unreadable = false;
    /* Cross-chapter consistency: one verbatim quote may appear in several
     * chapters, but it must not be attributed to disjoint primary sources in
     * different chapters (that would cite one text to two unrelated origins). */
    std::map<std::string, std::pair<std::string, std::set<std::string>>> quote_origin;
    for (const ClaimNode& claim : graph.claims) {
        ++report.claims_checked;

        std::vector<std::string> rows;
        for (const Citation& anchor : claim.anchors) {
            ++report.anchors_checked;
            VaultRow row;
            std::string lookup_err;
            if (!vault.lookup(anchor, &row, &lookup_err)) {
                if (lookup_err.rfind("NODATA:vault-miss:", 0) == 0) {
                    add_finding(&report, claim.id, kCitationMismatch,
                                "anchor-not-in-vault:" + corpus_locus(anchor));
                } else {
                    unreadable = true;
                }
                continue;
            }
            rows.push_back(normalize_ws(fold_typography(row.verbatim_text)));
        }

        const QuoteExtraction quotes = extract_quotes(claim.text);
        if (!quotes.balanced) {
            add_finding(&report, claim.id, kCitationMismatch, "unclosed-quote");
        }
        if (quotes.quotes.empty()) {
            add_finding(&report, claim.id, kCitationMismatch,
                        "claim-has-no-verbatim-quote");
        }
        for (const std::string& quote : quotes.quotes) {
            ++report.quotes_checked;
            if (normalize_ws(quote).empty()) {
                add_finding(&report, claim.id, kCitationMismatch, "empty-quote");
                continue;
            }
            bool matched = false;
            for (const std::string& row : rows) {
                if (quote_in_row(quote, row)) {
                    matched = true;
                    break;
                }
            }
            if (!matched) {
                add_finding(&report, claim.id, kCitationMismatch,
                            "quote-not-verbatim:" + quote);
            }
            const std::string qnorm = normalize_ws(quote);
            if (!qnorm.empty()) {
                std::set<std::string> labels;
                for (const Citation& anchor : claim.anchors) labels.insert(corpus_locus(anchor));
                const auto [it, inserted] = quote_origin.emplace(
                    qnorm, std::make_pair(claim.section, labels));
                if (!inserted && it->second.first != claim.section) {
                    bool disjoint = true;
                    for (const std::string& label : labels) {
                        if (it->second.second.count(label) != 0) {
                            disjoint = false;
                            break;
                        }
                    }
                    if (disjoint) {
                        add_finding(&report, claim.id, kCrossChapterInconsistent,
                                    "quote:" + qnorm + ":sections:" + it->second.first +
                                        "|" + claim.section);
                    }
                }
            }
        }
        if (is_placeholder_stub(claim.text)) {
            add_finding(&report, claim.id, kPlaceholderStub, "placeholder-token");
        }
        if (is_bare_reference_list(claim.text)) {
            add_finding(&report, claim.id, kBareReferenceDump, "bare-reference-list");
        }
    }

    if (!report.findings.empty()) {
        report.status = JudgeStatus::Fail;
        report.code = report.findings.front().code;
    } else if (unreadable) {
        report.status = JudgeStatus::NoData;
        report.code = "NODATA:vault-unreadable";
    } else {
        report.status = JudgeStatus::Pass;
        report.code = kPass;
    }
    report.sha256 = report_digest(report);
    return report;
}

JudgeReport calibrate_judge(const ClaimGraph& graph, const PrimaryVault& vault) {
    JudgeReport out;
    if (!vault.is_locked()) {
        out.code = "NODATA:vault-not-locked";
        out.sha256 = report_digest(out);
        return out;
    }
    const JudgeReport baseline = judge_document(graph, vault);
    if (baseline.status != JudgeStatus::Pass) {
        out.status = JudgeStatus::NoData;
        out.code = "NODATA:calibration-baseline-not-pass";
        add_finding(&out, "", kCitationMismatch, "baseline:" + baseline.code);
        out.sha256 = report_digest(out);
        return out;
    }

    /* Perturbation 1: one altered word inside a real quotation. */
    ClaimGraph wrong_word = graph;
    std::string first_quote;
    for (ClaimNode& claim : wrong_word.claims) {
        std::string folded = claim.text;
        const size_t open = folded.find('"');
        if (open == std::string::npos) continue;
        const size_t close = folded.find('"', open + 1);
        if (close == std::string::npos) continue;
        first_quote = folded.substr(open + 1, close - open - 1);
        folded.replace(open + 1, close - open - 1, "zzz-corrupted-verse-word-zzz");
        claim.text = folded;
        break;
    }

    /* Perturbation 2: one invented statute/anchor. */
    ClaimGraph invented_anchor = graph;
    if (!invented_anchor.claims.empty()) {
        const std::string corpus = invented_anchor.claims.front().anchors.empty()
                                       ? std::string("test")
                                       : invented_anchor.claims.front().anchors.front().corpus_id;
        invented_anchor.claims.front().anchors.push_back(
            Citation{corpus, "Nonexistent Statute 99:99"});
    }

    /* Perturbation 3: a bare reference-number dump around a real quote. */
    ClaimGraph bare_list = graph;
    if (!bare_list.claims.empty()) {
        ClaimNode claim;
        claim.id = "calibration-bare-list";
        claim.section = "Calibration";
        claim.text = "\"" + first_quote + "\" 1:1; 2:3; 4:5; 8:13";
        claim.anchors = bare_list.claims.front().anchors;
        bare_list.claims.push_back(std::move(claim));
    }

    const auto caught = [](const JudgeReport& report, const char* code) {
        if (report.status != JudgeStatus::Fail) return false;
        for (const JudgeFinding& finding : report.findings) {
            if (finding.code == code) return true;
        }
        return false;
    };

    const JudgeReport r1 = judge_document(wrong_word, vault);
    const JudgeReport r2 = judge_document(invented_anchor, vault);
    const JudgeReport r3 = judge_document(bare_list, vault);
    const bool c1 = caught(r1, kCitationMismatch);
    const bool c2 = caught(r2, kCitationMismatch);
    const bool c3 = caught(r3, kBareReferenceDump);
    const int hits = static_cast<int>(c1) + static_cast<int>(c2) + static_cast<int>(c3);

    out.claims_checked = 3;
    out.verifier_power = static_cast<double>(hits) / 3.0;
    add_finding(&out, "perturb-1-wrong-verse-word", c1 ? "CAUGHT" : "MISSED", r1.code);
    add_finding(&out, "perturb-2-invented-statute", c2 ? "CAUGHT" : "MISSED", r2.code);
    add_finding(&out, "perturb-3-bare-number-list", c3 ? "CAUGHT" : "MISSED", r3.code);
    if (out.verifier_power >= 0.67) {
        out.status = JudgeStatus::Pass;
        out.code = "ENFORCED:verifier-power";
    } else {
        out.status = JudgeStatus::Fail;
        out.code = "RED:verifier-underpowered";
    }
    out.sha256 = report_digest(out);
    return out;
}

/* ============================================================= DOC4 ==== */

namespace {

std::string document_xml(const ClaimGraph& graph, const JudgeReport& report) {
    std::string body;
    body += "<w:p><w:pPr><w:pStyle w:val=\"Title\"/></w:pPr><w:r><w:t xml:space=\"preserve\">";
    body += xml_escape(graph.title.empty() ? "Untitled" : graph.title);
    body += "</w:t></w:r></w:p>";

    std::string section;
    for (const ClaimNode& claim : graph.claims) {
        if (claim.section != section) {
            section = claim.section;
            body += "<w:p><w:pPr><w:pStyle w:val=\"Heading1\"/></w:pPr><w:r><w:t "
                    "xml:space=\"preserve\">";
            body += xml_escape(section);
            body += "</w:t></w:r></w:p>";
        }
        body += "<w:p>";
        /* Prose runs: quoted spans are italic (primary text), the rest is
         * interpretation. */
        std::string plain;
        size_t i = 0;
        while (i < claim.text.size()) {
            const char c = claim.text[i];
            if (c != '"') {
                plain.push_back(c);
                ++i;
                continue;
            }
            const size_t close = claim.text.find('"', i + 1);
            if (close == std::string::npos) {
                plain.append(claim.text.substr(i));
                break;
            }
            if (!plain.empty()) {
                body += "<w:r><w:t xml:space=\"preserve\">" + xml_escape(plain) +
                        "</w:t></w:r>";
                plain.clear();
            }
            body += "<w:r><w:rPr><w:i/></w:rPr><w:t xml:space=\"preserve\">";
            body += xml_escape(claim.text.substr(i, close - i + 1));
            body += "</w:t></w:r>";
            i = close + 1;
        }
        if (!plain.empty()) {
            body += "<w:r><w:t xml:space=\"preserve\">" + xml_escape(plain) +
                    "</w:t></w:r>";
        }
        /* Inline provenance for anchors not already named in the prose. */
        for (const Citation& anchor : claim.anchors) {
            const std::string label = corpus_locus(anchor);
            if (claim.text.find(label) != std::string::npos ||
                claim.text.find(anchor.locus_key) != std::string::npos) {
                continue;
            }
            body += "<w:r><w:t xml:space=\"preserve\"> [" + xml_escape(label) +
                    "]</w:t></w:r>";
        }
        body += "</w:p>";
    }

    body += "<w:p><w:r><w:t xml:space=\"preserve\">Verification: " +
            xml_escape(report.code) + " (claims=" + std::to_string(report.claims_checked) +
            ", quotes=" + std::to_string(report.quotes_checked) +
            ", anchors=" + std::to_string(report.anchors_checked) +
            ", report-sha256=" + xml_escape(report.sha256) + ")</w:t></w:r></w:p>";
    body += "<w:sectPr><w:pgSz w:w=\"12240\" w:h=\"15840\"/><w:pgMar w:top=\"1440\" "
            "w:right=\"1440\" w:bottom=\"1440\" w:left=\"1440\" w:header=\"720\" "
            "w:footer=\"720\" w:gutter=\"0\"/></w:sectPr>";

    return "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
           "<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">"
           "<w:body>" +
           body + "</w:body></w:document>";
}

std::string content_types_xml() {
    return "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
           "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">"
           "<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>"
           "<Default Extension=\"xml\" ContentType=\"application/xml\"/>"
           "<Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/>"
           "<Override PartName=\"/docProps/core.xml\" ContentType=\"application/vnd.openxmlformats-package.core-properties+xml\"/>"
           "<Override PartName=\"/docProps/app.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.extended-properties+xml\"/>"
           "</Types>";
}

std::string root_rels_xml() {
    return "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
           "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">"
           "<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/>"
           "<Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties\" Target=\"docProps/core.xml\"/>"
           "<Relationship Id=\"rId3\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties\" Target=\"docProps/app.xml\"/>"
           "</Relationships>";
}

std::string core_properties_xml(const std::string& title) {
    return "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
           "<cp:coreProperties xmlns:cp=\"http://schemas.openxmlformats.org/package/2006/metadata/core-properties\" "
           "xmlns:dc=\"http://purl.org/dc/elements/1.1/\" "
           "xmlns:dcterms=\"http://purl.org/dc/terms/\" "
           "xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">"
           "<dc:title>" + xml_escape(title) + "</dc:title>"
           "<dc:creator>cyber-harness</dc:creator>"
           "<cp:lastModifiedBy>cyber-harness</cp:lastModifiedBy>"
           "</cp:coreProperties>";
}

std::string app_properties_xml() {
    return "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
           "<Properties xmlns=\"http://schemas.openxmlformats.org/officeDocument/2006/extended-properties\">"
           "<Application>cyber-harness doc_synthesis</Application></Properties>";
}

} // namespace

bool emit_docx(const ClaimGraph& graph, const PrimaryVault& vault,
               const JudgeReport& report, const std::string& out_path,
               DocxReceipt* receipt, std::string* err) {
    if (err != nullptr) err->clear();
    if (receipt == nullptr) return fail(err, "NODATA:null-out");
    if (report.status != JudgeStatus::Pass) {
        return fail(err, "NODATA:judge-not-passed:" + report.code);
    }
    if (graph.claims.empty()) return fail(err, "NODATA:empty-claim-graph");
    if (out_path.empty()) return fail(err, "NODATA:empty-output-path");

    /* Resolve every cited primary-source SHA-256 before writing anything: a
     * receipt that cannot name its sources is not a receipt. */
    std::vector<std::pair<std::string, std::string>> cited;
    std::set<std::string> seen;
    for (const ClaimNode& claim : graph.claims) {
        for (const Citation& anchor : claim.anchors) {
            const std::string label = corpus_locus(anchor);
            if (!seen.insert(label).second) continue;
            VaultRow row;
            std::string lookup_err;
            if (!vault.lookup(anchor, &row, &lookup_err)) {
                return fail(err, "NODATA:cited-source-unresolved:" + label + ":" +
                                    lookup_err);
            }
            cited.emplace_back(label, row.sha256);
        }
    }

    ZipWriter zip;
    zip.add("[Content_Types].xml", content_types_xml());
    zip.add("_rels/.rels", root_rels_xml());
    zip.add("word/document.xml", document_xml(graph, report));
    zip.add("docProps/core.xml", core_properties_xml(graph.title));
    zip.add("docProps/app.xml", app_properties_xml());
    const std::string bytes = zip.finish();

    const fs::path path(out_path);
    if (!path.parent_path().empty()) {
        std::error_code ec;
        fs::create_directories(path.parent_path(), ec);
        if (ec) return fail(err, "NODATA:output-dir-unwritable:" + ec.message());
    }
    {
        std::ofstream out(out_path, std::ios::binary | std::ios::trunc);
        if (!out) return fail(err, "NODATA:output-unwritable:" + out_path);
        out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
        if (!out) return fail(err, "NODATA:output-write-failed:" + out_path);
    }

    receipt->docx_path = out_path;
    receipt->docx_sha256 = cyber::core::sha256_hex(bytes);
    receipt->cited_sources = cited;
    receipt->receipt_path = out_path + ".receipt.v3.json";

    std::string json = "{\n";
    json += "  \"schema\": \"receipt.v3\",\n";
    json += "  \"kind\": \"doc_synthesis\",\n";
    json += "  \"docx\": {\"path\": \"" + json_escape(out_path) + "\", \"sha256\": \"" +
            receipt->docx_sha256 + "\"},\n";
    json += "  \"judge\": {\"status\": \"" + status_name(report.status) +
            "\", \"code\": \"" + json_escape(report.code) + "\", \"claims_checked\": " +
            std::to_string(report.claims_checked) + ", \"quotes_checked\": " +
            std::to_string(report.quotes_checked) + ", \"anchors_checked\": " +
            std::to_string(report.anchors_checked) + ", \"sha256\": \"" +
            json_escape(report.sha256) + "\"},\n";
    json += "  \"citations\": [\n";
    for (size_t i = 0; i < cited.size(); ++i) {
        json += "    {\"locus\": \"" + json_escape(cited[i].first) + "\", \"sha256\": \"" +
                cited[i].second + "\"}" + (i + 1 == cited.size() ? "" : ",") + "\n";
    }
    json += "  ]\n";
    json += "}\n";
    {
        std::ofstream out(receipt->receipt_path, std::ios::binary | std::ios::trunc);
        if (!out) {
            return fail(err, "NODATA:receipt-unwritable:" + receipt->receipt_path);
        }
        out.write(json.data(), static_cast<std::streamsize>(json.size()));
        if (!out) return fail(err, "NODATA:receipt-write-failed");
    }
    receipt->receipt_sha256 = cyber::core::sha256_hex(json);
    return true;
}

bool verify_docx_receipt(const DocxReceipt& receipt, const PrimaryVault& vault,
                         std::string* err) {
    if (err != nullptr) err->clear();
    if (receipt.docx_path.empty()) return fail(err, "NODATA:empty-docx-path");
    if (!vault.is_open()) return fail(err, "NODATA:vault-not-open");

    std::ifstream doc(receipt.docx_path, std::ios::binary);
    if (!doc) return fail(err, "NODATA:docx-unreadable:" + receipt.docx_path);
    const std::string bytes((std::istreambuf_iterator<char>(doc)),
                            std::istreambuf_iterator<char>());
    if (cyber::core::sha256_hex(bytes) != receipt.docx_sha256) {
        return fail(err, "RED:docx-receipt-mismatch");
    }

    if (!receipt.receipt_path.empty() && !receipt.receipt_sha256.empty()) {
        std::ifstream in(receipt.receipt_path, std::ios::binary);
        if (!in) return fail(err, "NODATA:receipt-unreadable:" + receipt.receipt_path);
        const std::string json((std::istreambuf_iterator<char>(in)),
                               std::istreambuf_iterator<char>());
        if (cyber::core::sha256_hex(json) != receipt.receipt_sha256) {
            return fail(err, "RED:receipt-mismatch");
        }
    }

    for (const auto& [label, sha] : receipt.cited_sources) {
        const size_t colon = label.find(':');
        if (colon == std::string::npos || colon == 0 || colon + 1 >= label.size()) {
            return fail(err, "NODATA:bad-citation-label:" + label);
        }
        const Citation citation{label.substr(0, colon), label.substr(colon + 1)};
        VaultRow row;
        std::string lookup_err;
        if (!vault.lookup(citation, &row, &lookup_err)) {
            return fail(err, "RED:cited-source-unresolved:" + label + ":" + lookup_err);
        }
        if (row.sha256 != sha) {
            return fail(err, "RED:cited-source-drift:" + label);
        }
    }
    return true;
}

/* ================================================== TOL-10 pack shape == */

JudgeReport DocSynthesisPack::calibrate(const ClaimGraph& graph,
                                        const PrimaryVault& vault) const {
    return calibrate_judge(graph, vault);
}

JudgeReport DocSynthesisPack::verify(const ClaimGraph& graph,
                                     const PrimaryVault& vault) const {
    return judge_document(graph, vault);
}

/* =========================================================== manifest == */

namespace {

std::string strip_comment(const std::string& line) {
    bool in_str = false;
    for (size_t i = 0; i < line.size(); ++i) {
        const char c = line[i];
        if (in_str && c == '\\') {
            ++i;
            continue;
        }
        if (c == '"') {
            in_str = !in_str;
        } else if (c == '#' && !in_str) {
            return line.substr(0, i);
        }
    }
    return line;
}

bool parse_quoted(const std::string& raw, std::string* out) {
    const std::string t = trim_copy(raw);
    if (t.size() < 2 || t.front() != '"' || t.back() != '"') return false;
    std::string value;
    for (size_t i = 1; i + 1 < t.size(); ++i) {
        const char c = t[i];
        if (c == '\\' && i + 2 < t.size()) {
            const char n = t[++i];
            switch (n) {
                case 'n': value.push_back('\n'); break;
                case 't': value.push_back('\t'); break;
                case '"': value.push_back('"'); break;
                case '\\': value.push_back('\\'); break;
                default: value.push_back(n);
            }
            continue;
        }
        value.push_back(c);
    }
    *out = value;
    return true;
}

bool parse_string_array(const std::string& raw, std::vector<std::string>* out) {
    const std::string t = trim_copy(raw);
    if (t.size() < 2 || t.front() != '[' || t.back() != ']') return false;
    std::vector<std::string> values;
    size_t i = 1;
    while (i + 1 < t.size()) {
        while (i + 1 < t.size() && (std::isspace(static_cast<unsigned char>(t[i])) != 0 ||
                                   t[i] == ',')) {
            ++i;
        }
        if (i + 1 >= t.size() || t[i] == ']') break;
        if (t[i] != '"') return false;
        size_t close = i + 1;
        while (close < t.size() && t[close] != '"') {
            if (t[close] == '\\') ++close;
            ++close;
        }
        if (close >= t.size()) return false;
        std::string value;
        if (!parse_quoted(t.substr(i, close - i + 1), &value)) return false;
        values.push_back(std::move(value));
        i = close + 1;
    }
    *out = std::move(values);
    return true;
}

bool split_anchor(const std::string& text, Citation* out) {
    const size_t colon = text.find(':');
    if (colon == std::string::npos || colon == 0 || colon + 1 >= text.size()) return false;
    out->corpus_id = trim_copy(text.substr(0, colon));
    out->locus_key = trim_copy(text.substr(colon + 1));
    return !out->corpus_id.empty() && !out->locus_key.empty();
}

} // namespace

bool load_doc_manifest(const std::string& path, DocManifest* out, std::string* err) {
    if (err != nullptr) err->clear();
    if (out == nullptr) return fail(err, "NODATA:null-out");

    std::ifstream in(path);
    if (!in) return fail(err, "NODATA:manifest-unreadable:" + path);

    DocManifest manifest;
    std::string section = "document";
    VaultRow* source = nullptr;
    ClaimNode* claim = nullptr;
    std::string line;
    uint64_t lineno = 0;
    const fs::path base = fs::path(path).parent_path();

    while (std::getline(in, line)) {
        ++lineno;
        const std::string text = trim_copy(strip_comment(line));
        if (text.empty()) continue;
        if (text.front() == '[') {
            const bool array = text.rfind("[[", 0) == 0;
            const std::string close_tok = array ? "]]" : "]";
            const size_t close = text.find(close_tok);
            if (close == std::string::npos) {
                return fail(err, "NODATA:manifest-bad-header:" + std::to_string(lineno));
            }
            section = trim_copy(text.substr(array ? 2 : 1, close - (array ? 2 : 1)));
            source = nullptr;
            claim = nullptr;
            if (array && section == "sources") {
                manifest.sources.push_back(VaultRow{});
                source = &manifest.sources.back();
            } else if (array && section == "claims") {
                manifest.outline.claims.push_back(ClaimNode{});
                claim = &manifest.outline.claims.back();
            }
            continue;
        }
        const size_t eq = text.find('=');
        if (eq == std::string::npos) {
            return fail(err, "NODATA:manifest-bad-line:" + std::to_string(lineno));
        }
        const std::string key = trim_copy(text.substr(0, eq));
        const std::string val = trim_copy(text.substr(eq + 1));

        std::string sval;
        if (section == "document") {
            if (key == "title" && parse_quoted(val, &sval)) manifest.title = sval;
            else if (key == "output" && parse_quoted(val, &sval)) manifest.output_path = sval;
            else if (key == "vault" && parse_quoted(val, &sval)) manifest.vault_path = sval;
        } else if (section == "sources" && source != nullptr) {
            if (key == "corpus_id" && parse_quoted(val, &sval)) source->corpus_id = sval;
            else if (key == "locus_key" && parse_quoted(val, &sval)) source->locus_key = sval;
            else if (key == "text" && parse_quoted(val, &sval)) source->verbatim_text = sval;
            else if (key == "path" && parse_quoted(val, &sval)) {
                std::ifstream src( (base / sval).string() );
                if (!src) return fail(err, "NODATA:source-unreadable:" + sval);
                source->verbatim_text = std::string(
                    (std::istreambuf_iterator<char>(src)), std::istreambuf_iterator<char>());
                if (source->locus_key.empty()) source->locus_key = fs::path(sval).stem().string();
            }
        } else if (section == "claims" && claim != nullptr) {
            if (key == "id" && parse_quoted(val, &sval)) claim->id = sval;
            else if (key == "section" && parse_quoted(val, &sval)) claim->section = sval;
            else if (key == "text" && parse_quoted(val, &sval)) claim->text = sval;
            else if (key == "synthesize") {
                /* A request for model-written prose.  Parsed honestly so the
                 * validator can refuse it typed instead of silently ignoring
                 * it and shipping operator text as if a model wrote it. */
                if (val == "true") claim->prose_requested = true;
                else if (val == "false") claim->prose_requested = false;
                else return fail(err, "NODATA:manifest-bad-value:" + key);
            } else if (key == "anchors") {
                std::vector<std::string> anchors;
                if (!parse_string_array(val, &anchors)) {
                    return fail(err, "NODATA:manifest-bad-value:" + key);
                }
                for (const std::string& a : anchors) {
                    Citation c;
                    if (!split_anchor(a, &c)) {
                        return fail(err, "NODATA:manifest-bad-anchor:" + a);
                    }
                    claim->anchors.push_back(std::move(c));
                }
            }
        }
    }

    manifest.outline.title = manifest.title;
    /* Each source needs a SHA-256 as soon as it is known: the vault recomputes
     * it on ingest, but the manifest carries it for the caller's provenance. */
    for (VaultRow& s : manifest.sources) s.sha256 = cyber::core::sha256_hex(s.verbatim_text);

    *out = std::move(manifest);
    return true;
}

bool validate_doc_manifest(const DocManifest& manifest, std::string* err) {
    if (err != nullptr) err->clear();
    if (trim_copy(manifest.title).empty()) return fail(err, "NODATA:manifest-untitled");
    if (manifest.sources.empty()) return fail(err, "NODATA:manifest-no-sources");
    if (manifest.outline.claims.empty()) return fail(err, "NODATA:manifest-no-claims");

    std::set<std::string> loci;
    for (size_t i = 0; i < manifest.sources.size(); ++i) {
        const VaultRow& source = manifest.sources[i];
        if (trim_copy(source.corpus_id).empty() || trim_copy(source.locus_key).empty()) {
            return fail(err, "NODATA:manifest-source-incomplete:" + std::to_string(i));
        }
        const std::string label = source.corpus_id + ":" + source.locus_key;
        if (trim_copy(source.verbatim_text).empty()) {
            return fail(err, "NODATA:manifest-source-empty-text:" + label);
        }
        if (!loci.insert(label).second) {
            return fail(err, std::string(kDuplicateLocus) + ":" + label);
        }
    }

    std::set<std::string> ids;
    std::set<std::string> closed_sections;
    std::string current_section;
    for (const ClaimNode& claim : manifest.outline.claims) {
        if (claim.id.empty()) return fail(err, "NODATA:manifest-claim-without-id");
        if (!ids.insert(claim.id).second) {
            return fail(err, "NODATA:duplicate-claim-id:" + claim.id);
        }
        if (claim.prose_requested) {
            return fail(err, std::string(kProseProviderUnavailable) + ":" + claim.id);
        }
        if (trim_copy(claim.text).empty()) {
            return fail(err, "NODATA:manifest-claim-empty-text:" + claim.id);
        }
        if (claim.anchors.empty()) {
            return fail(err, std::string(kUnanchoredClaim) + ":" + claim.id);
        }
        const std::string section = claim.section.empty() ? "Body" : claim.section;
        if (section != current_section) {
            if (!current_section.empty()) closed_sections.insert(current_section);
            if (closed_sections.count(section) != 0) {
                return fail(err, "RED:section-order-inconsistent:" + section);
            }
            current_section = section;
        }
    }
    return true;
}

bool synthesize_document(const DocManifest& manifest, SynthesisResult* out,
                         std::string* err) {
    if (err != nullptr) err->clear();
    if (out == nullptr) return fail(err, "NODATA:null-out");
    if (!validate_doc_manifest(manifest, err)) return false;

    PrimaryVault vault;
    if (!vault.open(manifest.vault_path, err)) return false;
    for (const VaultRow& source : manifest.sources) {
        if (!vault.ingest(source.corpus_id, source.locus_key, source.verbatim_text, err)) {
            return false;
        }
    }
    if (!vault.lock(err)) return false;

    ClaimGraph graph;
    if (!build_claim_graph(manifest.outline, vault, &graph, err)) return false;

    JudgeReport report = judge_document(graph, vault);
    out->judge = report;
    if (report.status != JudgeStatus::Pass) {
        return fail(err, "NODATA:judge-not-passed:" + report.code);
    }
    if (!emit_docx(graph, vault, report, manifest.output_path, &out->receipt, err)) {
        return false;
    }
    return true;
}

} // namespace cyber::doc
