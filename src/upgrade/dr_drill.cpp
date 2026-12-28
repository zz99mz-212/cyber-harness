/* Plan 09 §2b / REQ-A09-07: disaster-recovery and reversible-migration drills.
 *
 * Every verdict in this file is either measured (with the measurement in the
 * receipt), RED (a checksum/integrity/replay mismatch) or typed NODATA. There
 * is no path that returns OK without a validated restore whose logical state
 * hash equals the pre-backup hash.
 */

#include "cyber/dr_drill.hpp"

#include "cyber/core.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <map>
#include <sstream>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

namespace fs = std::filesystem;

namespace cyber::upgrade {
namespace {

using SqliteApi = cyber::sqlite::Api;

constexpr const char* kManifestMagic = "CYBER-DR-MANIFEST v1";
constexpr const char* kPagesMagic    = "CYBER-DR-PAGES v1";
constexpr size_t      kIoBlock       = 1ull << 20;

/* ------------------------------------------------------------------ text --- */

std::string dr_json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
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
                    std::snprintf(buf, sizeof(buf), "\\u%04x",
                                  static_cast<unsigned>(static_cast<unsigned char>(c)));
                    out += buf;
                } else {
                    out.push_back(c);
                }
        }
    }
    return out;
}

std::string dr_json_str(std::string_view s) {
    return "\"" + dr_json_escape(s) + "\"";
}

bool dr_is_sha256_hex(std::string_view s) {
    if (s.size() != 64) return false;
    for (const char c : s) {
        const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!hex) return false;
    }
    return true;
}

std::string dr_one_line(std::string s) {
    for (char& c : s) {
        if (c == '\n' || c == '\r') c = ';';
    }
    return s;
}

/* ------------------------------------------------------------------- io ----- */

bool dr_regular_file(const fs::path& p) {
    std::error_code ec;
    return fs::is_regular_file(p, ec);
}

bool dr_read_file(const fs::path& path, std::string& out) {
    out.clear();
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    std::ostringstream oss;
    oss << in.rdbuf();
    if (in.bad()) return false;
    out = oss.str();
    return true;
}

bool dr_write_file(const fs::path& path, std::string_view bytes) {
    std::error_code ec;
    if (!path.parent_path().empty()) fs::create_directories(path.parent_path(), ec);
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    out.flush();
    return static_cast<bool>(out);
}

bool dr_copy_file(const fs::path& src, const fs::path& dst) {
    std::error_code ec;
    if (!dst.parent_path().empty()) fs::create_directories(dst.parent_path(), ec);
    std::ifstream in(src, std::ios::binary);
    if (!in) return false;
    std::ofstream out(dst, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    std::array<char, kIoBlock> buf{};
    while (in) {
        in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
        const std::streamsize n = in.gcount();
        if (n > 0) out.write(buf.data(), n);
    }
    out.flush();
    return !in.bad() && static_cast<bool>(out);
}

/* Recursively copy `src` into `dst`, preserving relative paths. Returns the
 * number of files copied, or -1 when a file could not be copied. */
int64_t dr_copy_tree(const fs::path& src, const fs::path& dst) {
    std::error_code ec;
    if (!fs::is_directory(src, ec)) return -1;
    int64_t copied = 0;
    for (const auto& entry : fs::recursive_directory_iterator(src, ec)) {
        if (ec) return -1;
        if (!entry.is_regular_file()) continue;
        const fs::path rel = fs::relative(entry.path(), src, ec);
        if (ec) return -1;
        if (!dr_copy_file(entry.path(), dst / rel)) return -1;
        ++copied;
    }
    return copied;
}

/* Real streaming SHA-256 without an incremental API: mmap the file so the
 * product's scalar SHA-256 sees one contiguous buffer with bounded heap. */
std::string dr_sha256_file(const fs::path& path, uint64_t* size_out = nullptr) {
    if (size_out != nullptr) *size_out = 0;
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return {};
    struct stat st {};
    if (::fstat(fd, &st) != 0 || st.st_size < 0) {
        ::close(fd);
        return {};
    }
    const uint64_t size = static_cast<uint64_t>(st.st_size);
    if (size_out != nullptr) *size_out = size;
    if (size == 0) {
        ::close(fd);
        return cyber::core::sha256_hex(std::string_view{});
    }
    void* map = ::mmap(nullptr, static_cast<size_t>(size), PROT_READ, MAP_PRIVATE, fd, 0);
    ::close(fd);
    if (map == MAP_FAILED) return {};
    const auto digest = cyber::core::sha256_scalar(map, static_cast<size_t>(size));
    ::munmap(map, static_cast<size_t>(size));
    return cyber::core::sha256_hex(digest);
}

/* ---------------------------------------------------------------- sqlite --- */

int dr_exec(sqlite3* db, const char* sql, std::string& err) {
    const auto& api = SqliteApi::get();
    char* msg = nullptr;
    const int rc = api.exec(db, sql, nullptr, nullptr, &msg);
    if (msg != nullptr) {
        err = msg;
        api.free(msg);
    } else if (rc != SQLITE_OK) {
        err = api.errmsg(db);
    }
    return rc;
}

std::string dr_quote_ident(std::string_view name) {
    std::string out = "\"";
    for (const char c : name) {
        if (c == '"') out += "\"\"";
        else out.push_back(c);
    }
    out += "\"";
    return out;
}

std::string dr_quote_text(std::string_view text) {
    std::string out = "'";
    for (const char c : text) {
        if (c == '\'') out += "''";
        else out.push_back(c);
    }
    out += "'";
    return out;
}

sqlite3* dr_open(const std::string& path, int flags, std::string& err, int& rc_out) {
    const auto& api = SqliteApi::get();
    sqlite3* db = nullptr;
    rc_out = api.open_v2(path.c_str(), &db, flags, nullptr);
    if (rc_out != SQLITE_OK || db == nullptr) {
        err = db != nullptr ? api.errmsg(db) : "sqlite3_open_v2 failed";
        if (db != nullptr) api.close_v2(db);
        return nullptr;
    }
    (void)api.busy_timeout(db, 5000);
    return db;
}

int dr_user_version(sqlite3* db, int& out, std::string& err) {
    out = 0;
    const auto& api = SqliteApi::get();
    sqlite3_stmt* stmt = nullptr;
    int rc = api.prepare_v2(db, "PRAGMA user_version;", -1, &stmt, nullptr);
    if (rc != SQLITE_OK) {
        err = api.errmsg(db);
        return rc;
    }
    rc = api.step(stmt);
    if (rc == SQLITE_ROW) {
        out = api.column_int(stmt, 0);
        rc = SQLITE_OK;
    } else {
        err = rc == SQLITE_DONE ? "PRAGMA user_version returned no row" : api.errmsg(db);
        if (rc == SQLITE_DONE) rc = SQLITE_ERROR;
    }
    api.finalize(stmt);
    return rc;
}

/* Every user table except the migration bookkeeping table. */
bool dr_list_tables(sqlite3* db, std::vector<std::string>& tables, std::string& err) {
    tables.clear();
    const auto& api = SqliteApi::get();
    sqlite3_stmt* stmt = nullptr;
    const char* sql =
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' "
        "ORDER BY name;";
    if (api.prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        err = api.errmsg(db);
        return false;
    }
    int rc = SQLITE_OK;
    while ((rc = api.step(stmt)) == SQLITE_ROW) {
        const unsigned char* text = api.column_text(stmt, 0);
        const int len = api.column_bytes(stmt, 0);
        std::string name = text != nullptr
                               ? std::string(reinterpret_cast<const char*>(text),
                                             static_cast<size_t>(len))
                               : std::string();
        if (name == "schema_migrations") continue;
        tables.push_back(std::move(name));
    }
    const bool ok = rc == SQLITE_DONE;
    if (!ok) err = api.errmsg(db);
    api.finalize(stmt);
    return ok;
}

bool dr_table_columns(sqlite3* db, const std::string& table,
                      std::vector<std::string>& columns, std::string& err) {
    columns.clear();
    const auto& api = SqliteApi::get();
    const std::string sql = "PRAGMA table_info(" + dr_quote_ident(table) + ");";
    sqlite3_stmt* stmt = nullptr;
    if (api.prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
        err = api.errmsg(db);
        return false;
    }
    int rc = SQLITE_OK;
    while ((rc = api.step(stmt)) == SQLITE_ROW) {
        const unsigned char* text = api.column_text(stmt, 1);
        const int len = api.column_bytes(stmt, 1);
        columns.push_back(text != nullptr
                              ? std::string(reinterpret_cast<const char*>(text),
                                            static_cast<size_t>(len))
                              : std::string());
    }
    const bool ok = rc == SQLITE_DONE;
    if (!ok) err = api.errmsg(db);
    api.finalize(stmt);
    return ok;
}

void dr_append_u64(std::string& out, uint64_t v) {
    for (int shift = 56; shift >= 0; shift -= 8) {
        out.push_back(static_cast<char>((v >> shift) & 0xffu));
    }
}

void dr_append_field(std::string& out, char tag, const void* data, size_t len) {
    out.push_back(tag);
    dr_append_u64(out, len);
    if (len > 0) out.append(static_cast<const char*>(data), len);
}

std::string dr_cell_encoding(sqlite3_stmt* stmt, int col) {
    const auto& api = SqliteApi::get();
    std::string out;
    switch (api.column_type(stmt, col)) {
        case SQLITE_INTEGER: {
            const int64_t v = api.column_int64(stmt, col);
            dr_append_field(out, 'i', &v, sizeof(v));
            break;
        }
        case SQLITE_FLOAT: {
            const double v = api.column_double(stmt, col);
            dr_append_field(out, 'f', &v, sizeof(v));
            break;
        }
        case SQLITE_TEXT: {
            const unsigned char* t = api.column_text(stmt, col);
            const int len = api.column_bytes(stmt, col);
            dr_append_field(out, 't', t, static_cast<size_t>(len));
            break;
        }
        case SQLITE_BLOB: {
            const void* b = api.column_text(stmt, col); /* same pointer accessor */
            const int len = api.column_bytes(stmt, col);
            dr_append_field(out, 'b', b, static_cast<size_t>(len));
            break;
        }
        default: out.push_back('n'); break;
    }
    return out;
}

/* Canonical logical scan. `hash` chains one SHA-256 per schema row / data row;
 * `rows` counts every row of every user table (schema_migrations excluded). */
bool dr_ledger_scan(sqlite3* db, std::string* hash, uint64_t* rows,
                    std::string& err) {
    const auto& api = SqliteApi::get();
    std::string state = "cyber.dr.state.v1";
    uint64_t row_count = 0;

    int version = 0;
    if (dr_user_version(db, version, err) != SQLITE_OK) return false;
    state = cyber::core::sha256_hex(state + ":user_version:" + std::to_string(version));

    /* Schema: every object except sqlite internals and the migration
     * bookkeeping table/its autoindexes. */
    {
        sqlite3_stmt* stmt = nullptr;
        const char* sql =
            "SELECT type, name, COALESCE(sql,'') FROM sqlite_master "
            "WHERE name NOT LIKE 'sqlite_%' AND name <> 'schema_migrations' "
            "ORDER BY type, name;";
        if (api.prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) {
            err = api.errmsg(db);
            return false;
        }
        int rc = SQLITE_OK;
        while ((rc = api.step(stmt)) == SQLITE_ROW) {
            std::string enc;
            for (int c = 0; c < 3; ++c) {
                const unsigned char* t = api.column_text(stmt, c);
                const int len = api.column_bytes(stmt, c);
                dr_append_field(enc, 's', t, static_cast<size_t>(len));
            }
            state = cyber::core::sha256_hex(state + enc);
        }
        const bool ok = rc == SQLITE_DONE;
        if (!ok) err = api.errmsg(db);
        api.finalize(stmt);
        if (!ok) return false;
    }

    std::vector<std::string> tables;
    if (!dr_list_tables(db, tables, err)) return false;
    for (const std::string& table : tables) {
        std::vector<std::string> columns;
        if (!dr_table_columns(db, table, columns, err)) return false;
        if (columns.empty()) continue;

        std::ostringstream select;
        select << "SELECT ";
        for (size_t i = 0; i < columns.size(); ++i) {
            if (i != 0) select << ',';
            select << dr_quote_ident(columns[i]);
        }
        select << " FROM " << dr_quote_ident(table);

        sqlite3_stmt* stmt = nullptr;
        std::string sql = select.str() + " ORDER BY rowid;";
        if (api.prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
            stmt = nullptr;
            sql = select.str() + ";";
            if (api.prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
                err = "RED:state-hash-query-failed:" + table + ":" + api.errmsg(db);
                return false;
            }
        }
        state = cyber::core::sha256_hex(state + "T" + table);
        int rc = SQLITE_OK;
        while ((rc = api.step(stmt)) == SQLITE_ROW) {
            std::string row;
            for (size_t c = 0; c < columns.size(); ++c) {
                row += dr_cell_encoding(stmt, static_cast<int>(c));
            }
            state = cyber::core::sha256_hex(state + row);
            ++row_count;
        }
        const bool ok = rc == SQLITE_DONE;
        if (!ok) err = "RED:state-hash-read-failed:" + table + ":" + api.errmsg(db);
        api.finalize(stmt);
        if (!ok) return false;
    }

    if (hash != nullptr) *hash = state;
    if (rows != nullptr) *rows = row_count;
    return true;
}

/* -------------------------------------------------------------- manifest --- */

struct DrParsedManifest {
    DrBackupManifest m;
    std::string      db_file;
    std::string      body;
};

std::string dr_manifest_body(const DrBackupManifest& m, const std::string& db_file) {
    std::ostringstream oss;
    oss << kManifestMagic << "\n"
        << "created_ns " << m.created_ns << "\n"
        << "source_db " << m.source_db << "\n"
        << "db_file " << db_file << "\n"
        << "source_db_state_sha256 " << m.source_db_state_sha256 << "\n"
        << "checkpoint " << dr_one_line(m.checkpoint_detail) << "\n"
        << "rpo_checkpoints " << m.rpo_checkpoints << "\n"
        << "chunk_store_root " << (m.chunk_store_root.empty() ? "-" : m.chunk_store_root)
        << "\n";
    for (const auto& f : m.files) {
        oss << "file " << f.sha256 << " " << f.size_bytes << " " << f.rel_path << "\n";
    }
    return oss.str();
}

bool dr_write_manifest(const fs::path& path, const DrBackupManifest& m,
                       const std::string& db_file, std::string& self_sha,
                       std::string& err) {
    const std::string body = dr_manifest_body(m, db_file);
    self_sha = cyber::core::sha256_hex(body);
    if (!dr_write_file(path, body + "manifest_sha256 " + self_sha + "\n")) {
        err = "manifest-write-failed";
        return false;
    }
    return true;
}

bool dr_parse_manifest(const std::string& text, DrParsedManifest& out, std::string& err) {
    out = DrParsedManifest{};
    const size_t marker = text.rfind("manifest_sha256 ");
    if (marker == std::string::npos || (marker != 0 && text[marker - 1] != '\n')) {
        err = "manifest-self-hash-missing";
        return false;
    }
    out.body = text.substr(0, marker);
    std::string declared = text.substr(marker + std::strlen("manifest_sha256 "));
    while (!declared.empty() && (declared.back() == '\n' || declared.back() == '\r')) {
        declared.pop_back();
    }
    out.m.manifest_sha256 = declared;
    if (!dr_is_sha256_hex(declared) || cyber::core::sha256_hex(out.body) != declared) {
        err = "manifest-self-hash-mismatch";
        return false;
    }

    std::istringstream iss(out.body);
    std::string line;
    bool magic_ok = false;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line == kManifestMagic) {
            magic_ok = true;
            continue;
        }
        const size_t sp = line.find(' ');
        const std::string key = sp == std::string::npos ? line : line.substr(0, sp);
        const std::string rest = sp == std::string::npos ? std::string() : line.substr(sp + 1);
        if (key == "created_ns") {
            out.m.created_ns = std::strtoull(rest.c_str(), nullptr, 10);
        } else if (key == "source_db") {
            out.m.source_db = rest;
        } else if (key == "db_file") {
            out.db_file = rest;
        } else if (key == "source_db_state_sha256") {
            out.m.source_db_state_sha256 = rest;
        } else if (key == "checkpoint") {
            out.m.checkpoint_detail = rest;
        } else if (key == "rpo_checkpoints") {
            out.m.rpo_checkpoints = std::strtoull(rest.c_str(), nullptr, 10);
        } else if (key == "chunk_store_root") {
            out.m.chunk_store_root = rest == "-" ? std::string() : rest;
        } else if (key == "file") {
            std::istringstream rs(rest);
            DrFileDigest f;
            rs >> f.sha256 >> f.size_bytes;
            std::string rel;
            std::getline(rs, rel);
            if (!rel.empty() && rel.front() == ' ') rel.erase(0, 1);
            f.rel_path = rel;
            if (!dr_is_sha256_hex(f.sha256) || f.rel_path.empty()) {
                err = "manifest-file-row-invalid";
                return false;
            }
            out.m.files.push_back(std::move(f));
        }
    }
    if (!magic_ok) {
        err = "manifest-magic-missing";
        return false;
    }
    if (out.db_file.empty() || out.m.files.empty()) {
        err = "manifest-incomplete";
        return false;
    }
    return true;
}

/* ---------------------------------------------------------- page digests --- */

uint16_t dr_be16(const unsigned char* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

bool dr_sqlite_page_size(const fs::path& db_path, uint32_t& page_size, std::string& err) {
    std::ifstream in(db_path, std::ios::binary);
    if (!in) {
        err = "db-unreadable";
        return false;
    }
    std::array<unsigned char, 100> header{};
    in.read(reinterpret_cast<char*>(header.data()),
            static_cast<std::streamsize>(header.size()));
    if (in.gcount() < 100 ||
        std::memcmp(header.data(), "SQLite format 3\0", 16) != 0) {
        err = "not-a-sqlite-db";
        return false;
    }
    const uint16_t raw = dr_be16(header.data() + 16);
    page_size = raw == 1 ? 65536u : static_cast<uint32_t>(raw);
    if (page_size < 512 || (page_size & (page_size - 1)) != 0) {
        err = "invalid-page-size";
        return false;
    }
    return true;
}

bool dr_write_page_digests(const fs::path& db_path, const fs::path& out_path,
                           uint32_t& pages_out, std::string& err) {
    pages_out = 0;
    uint32_t page_size = 0;
    if (!dr_sqlite_page_size(db_path, page_size, err)) return false;
    std::ifstream in(db_path, std::ios::binary);
    if (!in) {
        err = "db-unreadable";
        return false;
    }
    std::vector<unsigned char> page(page_size);
    std::ostringstream oss;
    oss << kPagesMagic << "\npage_size " << page_size << "\n";
    uint32_t index = 0;
    while (in) {
        in.read(reinterpret_cast<char*>(page.data()),
                static_cast<std::streamsize>(page_size));
        const std::streamsize n = in.gcount();
        if (n <= 0) break;
        const auto digest =
            cyber::core::sha256_scalar(page.data(), static_cast<size_t>(n));
        oss << index << " " << cyber::core::sha256_hex(digest) << "\n";
        ++index;
    }
    oss << "pages " << index << "\n";
    pages_out = index;
    if (!dr_write_file(out_path, oss.str())) {
        err = "page-digest-write-failed";
        return false;
    }
    return true;
}

bool dr_verify_page_digests(const fs::path& db_path, const fs::path& pages_path,
                            uint32_t& verified, std::string& err) {
    verified = 0;
    std::string text;
    if (!dr_read_file(pages_path, text)) {
        err = "page-digest-file-missing";
        return false;
    }
    std::istringstream iss(text);
    std::string line;
    uint32_t page_size = 0;
    uint64_t declared_pages = 0;
    std::map<uint32_t, std::string> expected;
    while (std::getline(iss, line)) {
        if (line.rfind("page_size ", 0) == 0) {
            page_size = static_cast<uint32_t>(std::strtoul(line.c_str() + 10, nullptr, 10));
        } else if (line.rfind("pages ", 0) == 0) {
            declared_pages = std::strtoull(line.c_str() + 6, nullptr, 10);
        } else if (!line.empty() && line[0] >= '0' && line[0] <= '9') {
            std::istringstream rs(line);
            uint32_t idx = 0;
            std::string sha;
            rs >> idx >> sha;
            expected[idx] = sha;
        }
    }
    if (page_size == 0 || expected.size() != declared_pages) {
        err = "page-digest-file-invalid";
        return false;
    }
    std::ifstream in(db_path, std::ios::binary);
    if (!in) {
        err = "db-unreadable";
        return false;
    }
    std::vector<unsigned char> page(page_size);
    uint32_t index = 0;
    while (in) {
        in.read(reinterpret_cast<char*>(page.data()),
                static_cast<std::streamsize>(page_size));
        const std::streamsize n = in.gcount();
        if (n <= 0) break;
        const auto digest =
            cyber::core::sha256_scalar(page.data(), static_cast<size_t>(n));
        const std::string actual = cyber::core::sha256_hex(digest);
        const auto it = expected.find(index);
        if (it == expected.end() || it->second != actual) {
            err = "page-checksum-mismatch:" + std::to_string(index);
            return false;
        }
        ++verified;
        ++index;
    }
    if (verified != declared_pages) {
        err = "page-count-mismatch:" + std::to_string(verified) + "!=" +
              std::to_string(declared_pages);
        return false;
    }
    return true;
}

/* --------------------------------------------------------- chunk verify ---- */

/* Mirrors the on-disk header written by src/storage/chunk_store.cpp. The
 * payload SHA-256 is the chunk's identity; the CRC32C guards framing. */
struct DrChunkHeader {
    char     magic[14];
    uint16_t flags;
    uint64_t payload_len;
    uint32_t payload_crc32c;
    uint32_t reserved;
    uint8_t  sha256[32];
};
static_assert(sizeof(DrChunkHeader) == 64, "chunk header layout drifted");

bool dr_verify_chunk_store(const fs::path& root, uint32_t& chunks_verified,
                           std::vector<std::string>& corrupt, std::string& err) {
    chunks_verified = 0;
    corrupt.clear();
    std::error_code ec;
    const fs::path manifests = root / "manifests";
    if (!fs::is_directory(manifests, ec)) {
        err = "chunk-store-manifests-absent";
        return false;
    }
    for (const auto& entry : fs::directory_iterator(manifests, ec)) {
        if (ec) {
            err = "chunk-store-iterate-failed";
            return false;
        }
        if (!entry.is_regular_file()) continue;
        const std::string name = entry.path().filename().string();
        if (name.size() < 10 || name.substr(name.size() - 9) != ".manifest") continue;
        const std::string blob = name.substr(0, name.size() - 9);
        std::string text;
        if (!dr_read_file(entry.path(), text)) {
            corrupt.push_back("manifest-unreadable:" + blob);
            continue;
        }
        std::istringstream iss(text);
        std::string magic;
        std::getline(iss, magic);
        if (magic != "SYN-CCHUNK-V2") {
            corrupt.push_back("manifest-magic:" + blob);
            continue;
        }
        uint64_t total_len = 0;
        if (!(iss >> total_len)) {
            corrupt.push_back("manifest-length:" + blob);
            continue;
        }
        std::string chunk_sha;
        uint64_t chunk_len = 0;
        while (iss >> chunk_sha >> chunk_len) {
            if (!dr_is_sha256_hex(chunk_sha)) {
                corrupt.push_back("manifest-chunk-id:" + blob);
                break;
            }
            const fs::path chunk_path =
                root / "chunks" / chunk_sha.substr(0, 2) / (chunk_sha + ".chunk");
            std::ifstream in(chunk_path, std::ios::binary);
            if (!in) {
                corrupt.push_back("chunk-missing:" + chunk_sha);
                continue;
            }
            DrChunkHeader hdr{};
            in.read(reinterpret_cast<char*>(&hdr), sizeof(hdr));
            if (!in || std::memcmp(hdr.magic, "SYN-CCHUNK-V2\n", 14) != 0) {
                corrupt.push_back("chunk-header:" + chunk_sha);
                continue;
            }
            if (hdr.payload_len != chunk_len || hdr.payload_len > (4ull << 20)) {
                corrupt.push_back("chunk-length:" + chunk_sha);
                continue;
            }
            std::vector<unsigned char> payload(static_cast<size_t>(hdr.payload_len));
            if (!payload.empty()) {
                in.read(reinterpret_cast<char*>(payload.data()),
                        static_cast<std::streamsize>(payload.size()));
            }
            if (!in) {
                corrupt.push_back("chunk-truncated:" + chunk_sha);
                continue;
            }
            const uint32_t crc =
                cyber::core::crc32c_hw(payload.data(), payload.size(), 0);
            const std::string actual =
                cyber::core::sha256_hex(cyber::core::sha256_scalar(payload.data(),
                                                                   payload.size()));
            if (crc != hdr.payload_crc32c || actual != chunk_sha) {
                corrupt.push_back("chunk-sha256:" + chunk_sha);
                continue;
            }
            ++chunks_verified;
        }
    }
    return true;
}

/* ----------------------------------------------------------------- clock --- */

uint64_t dr_now_ms() {
    using namespace std::chrono;
    return static_cast<uint64_t>(
        duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
}

uint64_t dr_elapsed_ms(uint64_t start_ms) {
    const uint64_t now = dr_now_ms();
    return now >= start_ms ? now - start_ms : 0;
}

/* ------------------------------------------------------------------ bars --- */

DrBar dr_make_bar(const char* name, uint64_t target, bool measured, uint64_t observed,
                  const std::string& unit, const std::string& nodata_reason) {
    DrBar bar;
    bar.name = name;
    bar.target = "<=" + std::to_string(target) + " " + unit;
    if (!measured) {
        bar.observed = nodata_reason;
        bar.verdict = "NODATA";
    } else {
        bar.observed = std::to_string(observed) + " " + unit;
        bar.verdict = observed <= target ? "MEETS" : "EXCEEDS";
    }
    return bar;
}

std::string dr_bar_json(const DrBar& bar) {
    return "{\"name\":" + dr_json_str(bar.name) + ",\"target\":" + dr_json_str(bar.target) +
           ",\"observed\":" + dr_json_str(bar.observed) + ",\"verdict\":" +
           dr_json_str(bar.verdict) + "}";
}

} // namespace

/* ============================================================================
 * Public: logical ledger identity
 * ========================================================================== */

std::string database_state_sha256(sqlite3* db, std::string* err) {
    std::string local_err;
    std::string hash;
    if (db == nullptr) {
        local_err = "NODATA:state-hash-null-db";
    } else if (!dr_ledger_scan(db, &hash, nullptr, local_err)) {
        hash.clear();
    }
    if (err != nullptr) *err = local_err;
    return hash;
}

std::string database_state_sha256(const std::string& db_path, std::string* err) {
    std::string local_err;
    std::string hash;
    if (!fs::exists(db_path)) {
        local_err = "NODATA:drill-db-absent";
    } else {
        int rc = 0;
        sqlite3* db = dr_open(db_path, SQLITE_OPEN_READONLY, local_err, rc);
        if (db == nullptr) {
            if (local_err.empty()) local_err = "NODATA:drill-db-unopenable";
        } else {
            hash = database_state_sha256(db, &local_err);
            SqliteApi::get().close_v2(db);
        }
    }
    if (err != nullptr) *err = local_err;
    return hash;
}

uint64_t database_total_rows(sqlite3* db, std::string* err) {
    std::string local_err;
    uint64_t rows = 0;
    if (db == nullptr) {
        local_err = "NODATA:row-count-null-db";
    } else if (!dr_ledger_scan(db, nullptr, &rows, local_err)) {
        rows = 0;
    }
    if (err != nullptr) *err = local_err;
    return rows;
}

/* ============================================================================
 * Public: backup
 * ========================================================================== */

DrBackupResult create_dr_backup(const DrBackupOptions& options) {
    DrBackupResult result;
    if (options.db_path.empty()) {
        result.code = "NODATA:drill-db-unconfigured";
        return result;
    }
    if (options.backup_dir.empty()) {
        result.code = "NODATA:drill-backup-dir-unconfigured";
        return result;
    }
    if (!fs::exists(options.db_path)) {
        result.code = "NODATA:drill-db-absent";
        result.detail = options.db_path;
        return result;
    }

    const fs::path backup = options.backup_dir;
    std::error_code ec;
    fs::create_directories(backup / "files", ec);
    fs::create_directories(backup / "meta", ec);
    if (ec) {
        result.code = "NODATA:drill-backup-dir-unwritable";
        result.detail = ec.message();
        return result;
    }

    /* 1. WAL checkpoint: the RPO bound. A truncate checkpoint leaves 0 frames
     * (RPO 0 checkpoints); a busy checkpoint is still bounded by the copied
     * WAL (RPO 1 checkpoint). */
    std::string err;
    int open_rc = 0;
    sqlite3* db = dr_open(options.db_path, SQLITE_OPEN_READWRITE, err, open_rc);
    if (db == nullptr) {
        result.code = "NODATA:drill-db-unopenable";
        result.detail = err + ":rc=" + std::to_string(open_rc);
        return result;
    }
    const auto& api = SqliteApi::get();
    int log_frames = -1;
    int ckpt_frames = -1;
    const int ckpt_rc = api.wal_checkpoint_v2(db, "main", SQLITE_CHECKPOINT_TRUNCATE,
                                              &log_frames, &ckpt_frames);
    const bool wal_path_present = dr_regular_file(fs::path(options.db_path + "-wal"));
    const int64_t wal_bytes = wal_path_present
                                  ? static_cast<int64_t>(fs::file_size(options.db_path + "-wal", ec))
                                  : 0;
    const bool wal_remaining =
        ckpt_rc == SQLITE_BUSY ||
        (ckpt_rc == SQLITE_OK && (log_frames > 0 || (wal_path_present && wal_bytes > 0)));
    if (ckpt_rc != SQLITE_OK && ckpt_rc != SQLITE_BUSY) {
        api.close_v2(db);
        result.code = "NODATA:drill-checkpoint-failed";
        result.detail = "rc=" + std::to_string(ckpt_rc);
        return result;
    }

    /* 2. Pre-backup state hash (the replay reference) and page digests. */
    std::string state_err;
    const std::string state = database_state_sha256(db, &state_err);
    if (!dr_is_sha256_hex(state)) {
        api.close_v2(db);
        result.code = state_err.empty() ? "NODATA:drill-state-hash-unmeasured" : state_err;
        return result;
    }

    /* 3. Copy DB (+ WAL/SHM) into the clean backup tree. */
    const std::string db_name = fs::path(options.db_path).filename().string();
    const std::string db_rel = "files/" + db_name;
    if (!dr_copy_file(options.db_path, backup / db_rel)) {
        api.close_v2(db);
        result.code = "NODATA:drill-db-copy-failed";
        return result;
    }
    bool wal_copied = false;
    if (options.copy_wal && dr_regular_file(fs::path(options.db_path + "-wal"))) {
        if (!dr_copy_file(fs::path(options.db_path + "-wal"),
                          backup / "files" / (db_name + "-wal"))) {
            api.close_v2(db);
            result.code = "NODATA:drill-wal-copy-failed";
            return result;
        }
        wal_copied = true;
    }
    if (options.copy_shm && dr_regular_file(fs::path(options.db_path + "-shm"))) {
        if (!dr_copy_file(fs::path(options.db_path + "-shm"),
                          backup / "files" / (db_name + "-shm"))) {
            api.close_v2(db);
            result.code = "NODATA:drill-shm-copy-failed";
            return result;
        }
    }
    api.close_v2(db);

    uint64_t rpo = 0;
    if (wal_remaining) {
        if (!wal_copied) {
            result.code = "NODATA:drill-wal-not-copied";
            result.detail = "checkpoint left frames and copy_wal is false";
            return result;
        }
        rpo = 1;
    }

    /* 4. Chunk store (optional), copied whole. */
    std::string chunk_root_rel;
    if (!options.chunk_store_dir.empty()) {
        if (!fs::is_directory(options.chunk_store_dir, ec)) {
            result.code = "NODATA:drill-chunk-store-absent";
            result.detail = options.chunk_store_dir;
            return result;
        }
        chunk_root_rel = "files/chunk_store";
        if (dr_copy_tree(options.chunk_store_dir, backup / chunk_root_rel) < 0) {
            result.code = "NODATA:drill-chunk-store-copy-failed";
            return result;
        }
    }

    /* 5. Page digests of the backed-up DB copy. */
    const fs::path pages_path = backup / "meta" / "pages.sha256";
    uint32_t pages = 0;
    std::string page_err;
    if (!dr_write_page_digests(backup / db_rel, pages_path, pages, page_err)) {
        result.code = "NODATA:drill-page-checksum-unmeasured";
        result.detail = page_err;
        return result;
    }

    /* 6. Per-file SHA-256 manifest over every backed-up byte. */
    DrBackupManifest manifest;
    manifest.created_ns = cyber::core::now_ns();
    manifest.source_db = options.db_path;
    manifest.source_db_state_sha256 = state;
    manifest.checkpoint_detail =
        "wal_checkpoint=TRUNCATE rc=" + std::to_string(ckpt_rc) +
        " log_frames=" + std::to_string(log_frames) +
        " ckpt_frames=" + std::to_string(ckpt_frames) +
        " wal_remaining=" + (wal_remaining ? "true" : "false");
    manifest.rpo_checkpoints = rpo;
    manifest.chunk_store_root = chunk_root_rel;

    const std::array<fs::path, 2> roots = {backup / "files", backup / "meta"};
    for (const fs::path& root : roots) {
        if (!fs::is_directory(root, ec)) continue;
        for (const auto& entry : fs::recursive_directory_iterator(root, ec)) {
            if (ec) {
                result.code = "NODATA:drill-manifest-iterate-failed";
                return result;
            }
            if (!entry.is_regular_file()) continue;
            const fs::path rel = fs::relative(entry.path(), backup, ec);
            if (ec) {
                result.code = "NODATA:drill-manifest-iterate-failed";
                return result;
            }
            DrFileDigest digest;
            digest.rel_path = rel.generic_string();
            digest.sha256 = dr_sha256_file(entry.path(), &digest.size_bytes);
            if (!dr_is_sha256_hex(digest.sha256)) {
                result.code = "NODATA:drill-file-hash-failed";
                result.detail = digest.rel_path;
                return result;
            }
            result.bytes_hashed += digest.size_bytes;
            ++result.files_hashed;
            manifest.files.push_back(std::move(digest));
        }
    }
    if (manifest.files.empty()) {
        result.code = "NODATA:drill-backup-empty";
        return result;
    }

    std::string manifest_sha;
    if (!dr_write_manifest(backup / "manifest.txt", manifest, db_rel, manifest_sha, err)) {
        result.code = "NODATA:drill-manifest-write-failed";
        result.detail = err;
        return result;
    }
    manifest.manifest_sha256 = manifest_sha;

    result.ok = true;
    result.code = "OK";
    result.manifest = std::move(manifest);
    result.pages_path = pages_path.string();
    return result;
}

/* ============================================================================
 * Public: restore + validation
 * ========================================================================== */

DrRestoreResult restore_dr_backup(const DrRestoreOptions& options) {
    DrRestoreResult result;
    const uint64_t started = dr_now_ms();
    const fs::path backup = options.backup_dir;
    const fs::path restore = options.restore_dir;
    if (options.backup_dir.empty()) {
        result.code = "NODATA:drill-backup-dir-unconfigured";
        return result;
    }
    if (options.restore_dir.empty()) {
        result.code = "NODATA:drill-restore-dir-unconfigured";
        return result;
    }

    std::string text;
    if (!dr_read_file(backup / "manifest.txt", text)) {
        result.code = "NODATA:drill-no-backup-manifest";
        return result;
    }
    DrParsedManifest parsed;
    std::string err;
    if (!dr_parse_manifest(text, parsed, err)) {
        result.code = "RED:CORRUPT_LEDGER";
        result.detail = "manifest:" + err;
        return result;
    }
    result.manifest_verified = true;
    result.pre_backup_state_sha256 = parsed.m.source_db_state_sha256;

    std::error_code ec;
    if (fs::exists(restore, ec)) {
        bool empty = true;
        for (const auto& entry : fs::directory_iterator(restore, ec)) {
            (void)entry;
            empty = false;
            break;
        }
        if (ec || !empty) {
            result.code = "NODATA:drill-restore-dir-not-clean";
            result.detail = restore.string();
            return result;
        }
    }
    fs::create_directories(restore, ec);
    if (ec) {
        result.code = "NODATA:drill-restore-dir-unwritable";
        result.detail = ec.message();
        return result;
    }

    /* 1. Copy every manifested file and verify its SHA-256. */
    for (const auto& f : parsed.m.files) {
        const fs::path src = backup / f.rel_path;
        const fs::path dst = restore / f.rel_path;
        if (!dr_regular_file(src)) {
            result.files_corrupt++;
            result.corrupt_files.push_back(f.rel_path + ":missing");
            continue;
        }
        if (!dr_copy_file(src, dst)) {
            result.files_corrupt++;
            result.corrupt_files.push_back(f.rel_path + ":copy-failed");
            continue;
        }
        uint64_t size = 0;
        const std::string sha = dr_sha256_file(dst, &size);
        if (sha != f.sha256 || size != f.size_bytes) {
            result.files_corrupt++;
            result.corrupt_files.push_back(f.rel_path + ":sha256-mismatch");
            continue;
        }
        ++result.files_verified;
    }
    if (result.files_corrupt > 0) {
        result.code = "RED:CORRUPT_LEDGER";
        result.detail = "backup-file-checksum:" + result.corrupt_files.front();
        result.elapsed_ms = dr_elapsed_ms(started);
        return result;
    }

    /* 2. Per-page checksums against the digests taken at backup time. The
     * check runs on the raw restored file, before SQLite replays any WAL. */
    const fs::path restored_db = restore / parsed.db_file;
    uint32_t pages_checked = 0;
    std::string page_err;
    if (!dr_verify_page_digests(restored_db, restore / "meta" / "pages.sha256",
                                pages_checked, page_err)) {
        result.code = "RED:CORRUPT_LEDGER";
        result.detail = "page-checksum:" + page_err;
        result.elapsed_ms = dr_elapsed_ms(started);
        return result;
    }
    result.pages_verified = pages_checked;

    /* 3. PRAGMA integrity_check + the replay hash on the restored ledger. */
    int open_rc = 0;
    sqlite3* db = dr_open(restored_db.string(), SQLITE_OPEN_READWRITE, err, open_rc);
    if (db == nullptr) {
        result.code = "RED:CORRUPT_LEDGER";
        result.detail = "restored-db-unopenable:" + err;
        result.elapsed_ms = dr_elapsed_ms(started);
        return result;
    }
    {
        const auto& api = SqliteApi::get();
        sqlite3_stmt* stmt = nullptr;
        std::string integrity;
        bool ok = false;
        if (api.prepare_v2(db, "PRAGMA integrity_check;", -1, &stmt, nullptr) == SQLITE_OK) {
            std::string detail;
            int rc = SQLITE_OK;
            uint32_t rows = 0;
            while ((rc = api.step(stmt)) == SQLITE_ROW) {
                const unsigned char* t = api.column_text(stmt, 0);
                const int len = api.column_bytes(stmt, 0);
                if (rows != 0) detail += ";";
                detail += t != nullptr ? std::string(reinterpret_cast<const char*>(t),
                                                    static_cast<size_t>(len))
                                       : std::string();
                ++rows;
            }
            ok = rc == SQLITE_DONE && rows == 1 && detail == "ok";
            integrity = ok ? "ok" : ("RED:integrity_check:" + detail);
            api.finalize(stmt);
        } else {
            integrity = std::string("RED:integrity_check-prepare:") + api.errmsg(db);
        }
        result.integrity_check_ok = ok;
        result.integrity_detail = integrity;
    }
    if (!result.integrity_check_ok) {
        SqliteApi::get().close_v2(db);
        result.code = "RED:CORRUPT_LEDGER";
        result.detail = result.integrity_detail;
        result.elapsed_ms = dr_elapsed_ms(started);
        return result;
    }

    std::string state_err;
    result.restored_state_sha256 = database_state_sha256(db, &state_err);
    SqliteApi::get().close_v2(db);
    if (!dr_is_sha256_hex(result.restored_state_sha256)) {
        result.code = "RED:REPLAY_DIVERGE";
        result.detail = state_err.empty() ? "restored-state-hash-unmeasured" : state_err;
        result.elapsed_ms = dr_elapsed_ms(started);
        return result;
    }
    result.state_hash_match =
        result.restored_state_sha256 == result.pre_backup_state_sha256;
    if (!result.state_hash_match) {
        result.code = "RED:REPLAY_DIVERGE";
        result.detail = "state-hash:" + result.pre_backup_state_sha256.substr(0, 16) + "!=" +
                        result.restored_state_sha256.substr(0, 16);
        result.elapsed_ms = dr_elapsed_ms(started);
        return result;
    }

    /* 4. Chunk-store SHA-256 validation (production chunk layout). */
    if (parsed.m.chunk_store_root.empty()) {
        result.chunk_state = "NODATA:drill-chunk-store-unconfigured";
    } else {
        std::vector<std::string> corrupt;
        std::string chunk_err;
        uint32_t verified = 0;
        const fs::path root = restore / parsed.m.chunk_store_root;
        if (!fs::is_directory(root, ec)) {
            result.chunk_state = "NODATA:drill-chunk-store-unmeasured";
        } else if (!dr_verify_chunk_store(root, verified, corrupt, chunk_err)) {
            result.chunk_state = "NODATA:drill-chunk-store-unmeasured:" + chunk_err;
        } else if (!corrupt.empty()) {
            result.chunks_verified = verified;
            result.chunks_corrupt = static_cast<uint32_t>(corrupt.size());
            result.chunk_state = "RED:CORRUPT_LEDGER:chunk-sha256";
            result.code = "RED:CORRUPT_LEDGER";
            result.detail = "chunk-sha256:" + corrupt.front();
            result.elapsed_ms = dr_elapsed_ms(started);
            return result;
        } else {
            result.chunks_verified = verified;
            result.chunk_state = "VERIFIED";
        }
    }

    result.ok = true;
    result.code = "OK";
    result.detail = "restore-validated";
    result.restore_dir = restore.string();
    result.elapsed_ms = dr_elapsed_ms(started);
    return result;
}

/* ============================================================================
 * Public: drill receipt
 * ========================================================================== */

DrDrillReceipt run_dr_drill(const DrDrillOptions& options) {
    DrDrillReceipt receipt;
    receipt.backup_dir = options.backup_dir;
    receipt.restore_dir =
        options.restore_dir.empty()
            ? (options.backup_dir.empty() ? std::string()
                                          : (fs::path(options.backup_dir) / "restore").string())
            : options.restore_dir;

    DrBackupOptions backup_opts;
    backup_opts.db_path = options.db_path;
    backup_opts.chunk_store_dir = options.chunk_store_dir;
    backup_opts.backup_dir = options.backup_dir;

    receipt.backup = create_dr_backup(backup_opts);
    if (!receipt.backup.ok) {
        receipt.code = receipt.backup.code;
        receipt.rpo = dr_make_bar("rpo", options.targets.rpo_max_checkpoints, false, 0,
                                  "checkpoint", "NODATA:drill-rpo-unmeasured");
        receipt.rto = dr_make_bar("rto", options.targets.rto_max_ms, false, 0, "ms",
                                  "NODATA:drill-rto-unmeasured");
    } else {
        receipt.manifest_sha256 = receipt.backup.manifest.manifest_sha256;
        receipt.rpo_checkpoints = receipt.backup.manifest.rpo_checkpoints;
        receipt.rpo = dr_make_bar("rpo", options.targets.rpo_max_checkpoints, true,
                                  receipt.rpo_checkpoints, "checkpoint",
                                  "NODATA:drill-rpo-unmeasured");

        if (!options.restore) {
            receipt.code = "NODATA:drill-rto-unmeasured";
            receipt.rto = dr_make_bar("rto", options.targets.rto_max_ms, false, 0, "ms",
                                      "NODATA:drill-rto-unmeasured");
        } else {
            DrRestoreOptions restore_opts;
            restore_opts.backup_dir = options.backup_dir;
            restore_opts.restore_dir = receipt.restore_dir;
            receipt.restore_result = restore_dr_backup(restore_opts);
            receipt.restore_performed = true;
            receipt.rto_ms = receipt.restore_result.elapsed_ms;
            receipt.rto = dr_make_bar("rto", options.targets.rto_max_ms, true,
                                      receipt.rto_ms, "ms", "NODATA:drill-rto-unmeasured");
            if (!receipt.restore_result.ok) {
                receipt.code = receipt.restore_result.code;
            } else if (receipt.rpo.verdict != "MEETS") {
                receipt.code = "RED:DR_RPO_EXCEEDED";
            } else if (receipt.rto.verdict != "MEETS") {
                receipt.code = "RED:DR_RTO_EXCEEDED";
            } else {
                receipt.code = "OK";
            }
        }
    }
    receipt.ok = receipt.code == "OK";

    /* Structured receipt: canonical JSON body + its SHA-256. */
    const DrRestoreResult& rr = receipt.restore_result;
    std::ostringstream body;
    body << "{\"schema\":\"cyber.dr.drill.receipt.v1\""
         << ",\"ok\":" << (receipt.ok ? "true" : "false")
         << ",\"code\":" << dr_json_str(receipt.code)
         << ",\"ts_ns\":" << cyber::core::now_ns()
         << ",\"backup_dir\":" << dr_json_str(receipt.backup_dir)
         << ",\"restore_dir\":" << dr_json_str(receipt.restore_dir)
         << ",\"manifest_sha256\":" << dr_json_str(receipt.manifest_sha256)
         << ",\"pre_backup_state_sha256\":" << dr_json_str(rr.pre_backup_state_sha256)
         << ",\"restored_state_sha256\":" << dr_json_str(rr.restored_state_sha256)
         << ",\"replay_hash_match\":" << (rr.state_hash_match ? "true" : "false")
         << ",\"integrity_check\":" << dr_json_str(rr.integrity_detail)
         << ",\"files_verified\":" << rr.files_verified
         << ",\"files_corrupt\":" << rr.files_corrupt
         << ",\"pages_verified\":" << rr.pages_verified
         << ",\"chunks_verified\":" << rr.chunks_verified
         << ",\"chunks_corrupt\":" << rr.chunks_corrupt
         << ",\"chunk_state\":" << dr_json_str(rr.chunk_state)
         << ",\"restore_performed\":" << (receipt.restore_performed ? "true" : "false")
         << ",\"rpo\":" << dr_bar_json(receipt.rpo)
         << ",\"rto\":" << dr_bar_json(receipt.rto)
         << ",\"detail\":" << dr_json_str(receipt.backup.ok ? rr.detail : receipt.backup.detail)
         << "}";
    receipt.receipt_json = body.str();
    receipt.receipt_sha256 = cyber::core::sha256_hex(receipt.receipt_json);

    if (options.emit_receipt && !options.backup_dir.empty()) {
        fs::path path = options.receipt_path.empty()
                            ? fs::path(options.backup_dir) / "dr-drill-receipt.json"
                            : fs::path(options.receipt_path);
        const std::string wrapper =
            "{\"receipt_sha256\":" + dr_json_str(receipt.receipt_sha256) +
            ",\"receipt\":" + receipt.receipt_json + "}\n";
        if (dr_write_file(path, wrapper)) receipt.receipt_path = path.string();
    }

    if (!options.keep_restore && receipt.restore_performed) {
        std::error_code ec;
        fs::remove_all(receipt.restore_dir, ec);
    }
    return receipt;
}

/* ============================================================================
 * Public: reversible migration drill
 * ========================================================================== */

MigrationDrillResult run_migration_drill(const MigrationDrillOptions& options) {
    return run_migration_drill(options, cyber::storage::canonical_schema_migrations());
}

MigrationDrillResult run_migration_drill(
    const MigrationDrillOptions& options,
    const std::vector<cyber::storage::SchemaMigration>& migrations) {
    MigrationDrillResult result;
    if (options.db_path.empty()) {
        result.code = "NODATA:drill-db-unconfigured";
        return result;
    }

    std::vector<cyber::storage::SchemaMigration> registry = migrations;
    std::sort(registry.begin(), registry.end(),
              [](const cyber::storage::SchemaMigration& a,
                 const cyber::storage::SchemaMigration& b) {
                  return a.version < b.version;
              });

    /* 1. Pre-flight: never touch the source unless every migration up to the
     * target declares a down step. This is the CW_SCHEMA_IRREVERSIBLE gate. */
    if (registry.empty()) {
        result.code = "NODATA:drill-migration-registry-empty";
        return result;
    }
    int previous = 0;
    for (const auto& m : registry) {
        if (m.version <= previous || m.version <= 0) {
            result.code = "RED:SCHEMA_IRREVERSIBLE";
            result.detail = "registry-invalid:version=" + std::to_string(m.version);
            return result;
        }
        previous = m.version;
        if (m.up_sql.empty()) {
            result.code = "RED:SCHEMA_IRREVERSIBLE";
            result.detail = "empty-up:" + std::to_string(m.version);
            return result;
        }
        if (m.down_sql.empty()) {
            result.code = "RED:SCHEMA_IRREVERSIBLE";
            result.detail = "non-reversible-migration:" + std::to_string(m.version) + ":" +
                            m.name;
            return result;
        }
    }

    if (!fs::exists(options.db_path)) {
        result.code = "NODATA:drill-db-absent";
        result.detail = options.db_path;
        return result;
    }

    const fs::path scratch = options.scratch_dir.empty()
                                 ? fs::path(options.db_path + ".migration-drill")
                                 : fs::path(options.scratch_dir);
    std::error_code ec;
    if (fs::exists(scratch, ec)) {
        bool empty = true;
        for (const auto& entry : fs::directory_iterator(scratch, ec)) {
            (void)entry;
            empty = false;
            break;
        }
        if (ec || !empty) {
            result.code = "NODATA:drill-scratch-dir-not-clean";
            result.detail = scratch.string();
            return result;
        }
    }
    fs::create_directories(scratch, ec);
    if (ec) {
        result.code = "NODATA:drill-scratch-dir-unwritable";
        result.detail = ec.message();
        return result;
    }

    auto cleanup = [&]() {
        if (!options.keep_scratch) {
            std::error_code rec;
            fs::remove_all(scratch, rec);
        }
    };

    /* 2. Consistent snapshot through SQLite (VACUUM INTO), never a raw copy of
     * a live ledger. The source is opened read-only and is never migrated. */
    std::string err;
    int open_rc = 0;
    sqlite3* src = dr_open(options.db_path, SQLITE_OPEN_READONLY, err, open_rc);
    if (src == nullptr) {
        result.code = "NODATA:drill-db-unopenable";
        result.detail = err;
        cleanup();
        return result;
    }
    int source_version = 0;
    if (dr_user_version(src, source_version, err) != SQLITE_OK) {
        SqliteApi::get().close_v2(src);
        result.code = "NODATA:drill-db-unreadable";
        result.detail = err;
        cleanup();
        return result;
    }
    const fs::path snapshot = scratch / "snapshot.db";
    fs::remove(snapshot, ec);
    {
        const std::string sql = "VACUUM INTO " + dr_quote_text(snapshot.string()) + ";";
        if (dr_exec(src, sql.c_str(), err) != SQLITE_OK) {
            SqliteApi::get().close_v2(src);
            result.code = "NODATA:drill-snapshot-failed";
            result.detail = err;
            cleanup();
            return result;
        }
    }
    SqliteApi::get().close_v2(src);

    sqlite3* db = dr_open(snapshot.string(), SQLITE_OPEN_READWRITE, err, open_rc);
    if (db == nullptr) {
        result.code = "NODATA:drill-snapshot-unopenable";
        result.detail = err;
        cleanup();
        return result;
    }
    auto finish = [&](const std::string& code, const std::string& detail) {
        SqliteApi::get().close_v2(db);
        result.code = code;
        result.detail = detail;
        cleanup();
    };

    /* VACUUM preserves the application schema and rows but user_version is
     * part of the header contract we hash, so re-assert the source value. */
    if (dr_user_version(db, result.version_before, err) != SQLITE_OK ||
        result.version_before != source_version) {
        const std::string pragma =
            "PRAGMA user_version = " + std::to_string(source_version) + ";";
        if (dr_exec(db, pragma.c_str(), err) != SQLITE_OK) {
            finish("NODATA:drill-user-version-unreadable", err);
            return result;
        }
        result.version_before = source_version;
    }
    result.version_after_up = result.version_before;
    result.version_after_down = result.version_before;

    std::string hash_err;
    if (!dr_ledger_scan(db, &result.hash_before, &result.rows_before, hash_err)) {
        finish("NODATA:drill-state-hash-unmeasured", hash_err);
        return result;
    }

    /* 3. up on the copy. */
    const int target = options.up_target < 0 ? registry.back().version
                                             : options.up_target;
    auto up = cyber::storage::schema_migrate(db, target, registry);
    result.up_applied = up.applied_versions;
    result.version_after_up = up.user_version_after;
    if (!up.ok) {
        if (up.error.find("non-reversible") != std::string::npos) {
            finish("RED:SCHEMA_IRREVERSIBLE", up.error);
        } else {
            finish(up.error.rfind("RED:", 0) == 0 ? up.error : "NODATA:drill-up-failed:" + up.error,
                   up.error);
        }
        return result;
    }
    auto verify_up = cyber::storage::schema_verify(db, registry);
    if (!verify_up.ok) {
        finish("NODATA:drill-up-verify-failed", verify_up.error);
        return result;
    }
    if (!dr_ledger_scan(db, &result.hash_after_up, &result.rows_after_up, hash_err)) {
        finish("NODATA:drill-state-hash-unmeasured", hash_err);
        return result;
    }
    if (result.rows_after_up < result.rows_before) {
        finish("RED:ROW_LOSS", "up lost rows: " + std::to_string(result.rows_before) +
                                   "->" + std::to_string(result.rows_after_up));
        return result;
    }

    /* 4. down on the copy. */
    auto down = cyber::storage::schema_rollback(db, result.version_before, registry);
    result.down_applied = down.rolled_back_versions;
    result.version_after_down = down.user_version_after;
    if (!down.ok) {
        if (down.error.find("non-reversible") != std::string::npos) {
            finish("RED:SCHEMA_IRREVERSIBLE", down.error);
        } else {
            finish(down.error.rfind("RED:", 0) == 0
                       ? down.error
                       : "NODATA:drill-down-failed:" + down.error,
                   down.error);
        }
        return result;
    }
    auto verify_down = cyber::storage::schema_verify(db, registry);
    if (!verify_down.ok) {
        finish("NODATA:drill-down-verify-failed", verify_down.error);
        return result;
    }
    if (!dr_ledger_scan(db, &result.hash_after_down, &result.rows_after_down, hash_err)) {
        finish("NODATA:drill-state-hash-unmeasured", hash_err);
        return result;
    }
    if (result.rows_after_down < result.rows_before) {
        finish("RED:ROW_LOSS", "down lost rows: " + std::to_string(result.rows_before) +
                                   "->" + std::to_string(result.rows_after_down));
        return result;
    }
    result.replay_hash_identical = result.hash_after_down == result.hash_before;
    if (!result.replay_hash_identical) {
        finish("RED:SCHEMA_IRREVERSIBLE",
               "replay-hash-diverged:" + result.hash_before.substr(0, 16) + "!=" +
                   result.hash_after_down.substr(0, 16));
        return result;
    }

    result.ok = true;
    finish("OK", "up/down round-trip preserved the replay hash with 0 rows lost");

    std::ostringstream body;
    body << "{\"schema\":\"cyber.migration.drill.receipt.v1\""
         << ",\"ok\":" << (result.ok ? "true" : "false")
         << ",\"code\":" << dr_json_str(result.code)
         << ",\"detail\":" << dr_json_str(result.detail)
         << ",\"version_before\":" << result.version_before
         << ",\"version_after_up\":" << result.version_after_up
         << ",\"version_after_down\":" << result.version_after_down
         << ",\"rows_before\":" << result.rows_before
         << ",\"rows_after_up\":" << result.rows_after_up
         << ",\"rows_after_down\":" << result.rows_after_down
         << ",\"hash_before\":" << dr_json_str(result.hash_before)
         << ",\"hash_after_up\":" << dr_json_str(result.hash_after_up)
         << ",\"hash_after_down\":" << dr_json_str(result.hash_after_down)
         << ",\"replay_hash_identical\":"
         << (result.replay_hash_identical ? "true" : "false") << "}";
    result.receipt_json = body.str();
    result.receipt_sha256 = cyber::core::sha256_hex(result.receipt_json);
    if (options.emit_receipt && !options.receipt_path.empty()) {
        const std::string wrapper =
            "{\"receipt_sha256\":" + dr_json_str(result.receipt_sha256) +
            ",\"receipt\":" + result.receipt_json + "}\n";
        if (dr_write_file(options.receipt_path, wrapper)) {
            result.receipt_path = options.receipt_path;
        }
    }
    return result;
}

} // namespace cyber::upgrade
