#include "cyber/anti_amnesia.hpp"

#include "cyber/core.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::memory {
namespace {

const char* class_prefix(RetentionClass cls) noexcept {
    switch (cls) {
        case RetentionClass::PinnedAxiom: return "axiom:";
        case RetentionClass::RefutedBaseline: return "refuted:";
        case RetentionClass::VerifiedRecipe: return "recipe:";
        case RetentionClass::TransientTrace: return "trace:";
    }
    return "item:";
}

/* Binary Merkle root over every non-evictable item, domain separated, sorted
 * so the root is independent of insertion order. Dropping, mutating or
 * re-classing one pinned row changes it. */
std::string merkle_root(const std::vector<MemoryItem>& items) {
    std::vector<std::string> leaves;
    leaves.reserve(items.size());
    for (const auto& it : items) {
        if (!is_non_evictable(it.cls)) continue;
        leaves.push_back(cyber::core::sha256_hex(
            "AA_LEAF_V1|" + std::to_string(static_cast<unsigned>(it.cls)) + "|" + it.id +
            "|" + it.content_sha256));
    }
    if (leaves.empty()) return cyber::core::sha256_hex("AA_EMPTY_V1");
    std::sort(leaves.begin(), leaves.end());
    while (leaves.size() > 1) {
        std::vector<std::string> next;
        next.reserve((leaves.size() + 1) / 2);
        for (std::size_t i = 0; i + 1 < leaves.size(); i += 2) {
            next.push_back(
                cyber::core::sha256_hex("AA_NODE_V1|" + leaves[i] + leaves[i + 1]));
        }
        if (leaves.size() % 2 != 0) next.push_back(leaves.back());
        leaves = std::move(next);
    }
    return leaves.front();
}

uint64_t count_non_evictable(const std::vector<MemoryItem>& items) {
    uint64_t n = 0;
    for (const auto& it : items) {
        if (is_non_evictable(it.cls)) ++n;
    }
    return n;
}

/* ------------------------- cold archive (SQLite) ------------------------- */

/* Owns one SQLite handle without ever throwing from its destructor. */
struct SqliteHandle {
    sqlite3* db{nullptr};
    int (*close_fn)(sqlite3*){nullptr};

    SqliteHandle() = default;
    SqliteHandle(const SqliteHandle&)            = delete;
    SqliteHandle& operator=(const SqliteHandle&) = delete;
    ~SqliteHandle() {
        if (db != nullptr && close_fn != nullptr) close_fn(db);
    }
};

bool open_archive_db(const std::string& path, bool create, SqliteHandle& out) {
    try {
        const auto& api = cyber::sqlite::Api::get();
        const int   flags =
            SQLITE_OPEN_READWRITE | (create ? SQLITE_OPEN_CREATE : 0);
        sqlite3* db = nullptr;
        if (api.open_v2(path.c_str(), &db, flags, nullptr) != SQLITE_OK) {
            if (db != nullptr) api.close_v2(db);
            return false;
        }
        api.busy_timeout(db, 5000);
        out.db       = db;
        out.close_fn = api.close_v2;
        return true;
    } catch (...) {
        return false;
    }
}

std::string manifest_path(const std::string& dir) {
    return dir + "/cold_archive.db";
}

std::string archive_file_name(std::string_view id) {
    std::string name;
    name.reserve(id.size() + 4);
    for (const char c : id) {
        const auto uc = static_cast<unsigned char>(c);
        name.push_back(std::isalnum(uc) != 0 ? c : '_');
    }
    name += ".bin";
    return name;
}

/* Serialize one item: the content file first, then the manifest row.  A
 * manifest failure removes the orphan file and reports false, so the caller
 * keeps the row (fail closed). */
bool archive_item(const std::string& dir, const MemoryItem& it) {
    const std::string file_name = archive_file_name(it.id);
    const std::string file_path = dir + "/" + file_name;
    {
        std::ofstream out(file_path, std::ios::binary | std::ios::trunc);
        if (!out) return false;
        out.write(it.content.data(), static_cast<std::streamsize>(it.content.size()));
        out.flush();
        if (!out) return false;
    }

    SqliteHandle db;
    if (!open_archive_db(manifest_path(dir), true, db)) return false;
    try {
        const auto&   api = cyber::sqlite::Api::get();
        sqlite3_stmt* st  = nullptr;
        if (api.prepare_v2(db.db,
                          "INSERT OR REPLACE INTO cold_archive"
                          "(id, cls, content_sha256, file_name, byte_size)"
                          " VALUES(?,?,?,?,?)",
                          -1, &st, nullptr) != SQLITE_OK) {
            return false;
        }
        api.bind_text(st, 1, it.id.c_str(), -1, CYBER_SQLITE_TRANSIENT);
        api.bind_int(st, 2, static_cast<int>(it.cls));
        api.bind_text(st, 3, it.content_sha256.c_str(), -1, CYBER_SQLITE_TRANSIENT);
        api.bind_text(st, 4, file_name.c_str(), -1, CYBER_SQLITE_TRANSIENT);
        api.bind_int64(st, 5, static_cast<int64_t>(it.byte_size));
        const int rc = api.step(st);
        api.finalize(st);
        if (rc != SQLITE_DONE) {
            std::error_code ec;
            std::filesystem::remove(file_path, ec);
            return false;
        }
        return true;
    } catch (...) {
        std::error_code ec;
        std::filesystem::remove(file_path, ec);
        return false;
    }
}

} // namespace

const char* retention_class_name(RetentionClass cls) noexcept {
    switch (cls) {
        case RetentionClass::PinnedAxiom: return "PinnedAxiom";
        case RetentionClass::RefutedBaseline: return "RefutedBaseline";
        case RetentionClass::VerifiedRecipe: return "VerifiedRecipe";
        case RetentionClass::TransientTrace: return "TransientTrace";
    }
    return "UnknownRetentionClass";
}

AntiAmnesiaLattice::AntiAmnesiaLattice(std::size_t capacity)
    : capacity_(capacity == 0 ? 1 : capacity) {}

std::string AntiAmnesiaLattice::insert(RetentionClass cls, std::string_view text,
                                       std::string_view provenance_sha,
                                       uint64_t         byte_size) {
    if (items_.size() >= capacity_) return "NODATA:lattice-capacity";

    const std::string content =
        std::string(text) + "|" + std::string(provenance_sha);
    const std::string content_sha = cyber::core::sha256_hex(content);
    const std::string id = std::string(class_prefix(cls)) + content_sha.substr(0, 32);
    for (const auto& it : items_) {
        if (it.id == id) return it.id; /* idempotent */
    }

    MemoryItem item;
    item.id             = id;
    item.cls            = cls;
    item.content        = content;
    item.content_sha256 = content_sha;
    item.byte_size      = byte_size;
    item.last_used_ns   = ++tick_;
    items_.push_back(std::move(item));
    return id;
}

std::string AntiAmnesiaLattice::pin_axiom(std::string_view text,
                                          std::string_view receipt_sha256) {
    if (text.empty() || receipt_sha256.empty()) {
        return "NODATA:pin-requires-text-and-receipt";
    }
    return insert(RetentionClass::PinnedAxiom, text, receipt_sha256,
                  static_cast<uint64_t>(text.size() + receipt_sha256.size()));
}

std::string AntiAmnesiaLattice::pin_refuted_baseline(std::string_view text,
                                                     std::string_view witness_sha256) {
    if (text.empty() || witness_sha256.empty()) {
        return "NODATA:pin-requires-text-and-witness";
    }
    return insert(RetentionClass::RefutedBaseline, text, witness_sha256,
                  static_cast<uint64_t>(text.size() + witness_sha256.size()));
}

std::string AntiAmnesiaLattice::add_verified_recipe(std::string_view text,
                                                    uint64_t         byte_size) {
    return insert(RetentionClass::VerifiedRecipe, text, {}, byte_size);
}

std::string AntiAmnesiaLattice::add_transient_trace(std::string_view text,
                                                    uint64_t         byte_size) {
    return insert(RetentionClass::TransientTrace, text, {}, byte_size);
}

std::vector<std::size_t> AntiAmnesiaLattice::plan_evictions(uint64_t target_bytes) const {
    std::vector<std::size_t> evictable;
    evictable.reserve(items_.size());
    for (std::size_t i = 0; i < items_.size(); ++i) {
        const RetentionClass cls = items_[i].cls;
        if (cls == RetentionClass::TransientTrace || cls == RetentionClass::VerifiedRecipe) {
            evictable.push_back(i);
        }
    }

    /* Transient (enum 3) before Verified (enum 2); oldest first inside a
     * class; index breaks ties deterministically. */
    std::sort(evictable.begin(), evictable.end(), [this](std::size_t a, std::size_t b) {
        const auto ca = static_cast<uint8_t>(items_[a].cls);
        const auto cb = static_cast<uint8_t>(items_[b].cls);
        if (ca != cb) return ca > cb;
        if (items_[a].last_used_ns != items_[b].last_used_ns) {
            return items_[a].last_used_ns < items_[b].last_used_ns;
        }
        return a < b;
    });

    std::vector<std::size_t> plan;
    uint64_t                reclaimed = 0;
    for (const std::size_t idx : evictable) {
        if (reclaimed >= target_bytes) break;
        plan.push_back(idx);
        reclaimed += items_[idx].byte_size;
    }
    return plan;
}

AntiAmnesiaGcReceipt AntiAmnesiaLattice::apply_evictions(
    const std::vector<std::size_t>& evict_indices) {
    AntiAmnesiaGcReceipt rec;
    rec.merkle_pinned_root_before = merkle_root(items_);
    rec.pinned_verified_before    = count_non_evictable(items_);
    rec.cold_archive_status =
        archive_dir_.empty() ? "NODATA:no-cold-archive" : "OK";

    std::vector<std::string> pinned_before_ids;
    pinned_before_ids.reserve(items_.size());
    for (const auto& it : items_) {
        if (is_non_evictable(it.cls)) pinned_before_ids.push_back(it.id);
    }

    std::vector<uint8_t> drop(items_.size(), 0);
    for (const std::size_t idx : evict_indices) {
        if (idx < drop.size()) drop[idx] = 1;
    }

    /* Archive-before-evict: a VerifiedRecipe row leaves only after its
     * serialized copy is durable in the cold archive.  A failed archive write
     * un-drops the row (fail closed) and poisons the receipt status. */
    if (!archive_dir_.empty()) {
        for (std::size_t i = 0; i < items_.size(); ++i) {
            if (drop[i] == 0 || items_[i].cls != RetentionClass::VerifiedRecipe) continue;
            if (archive_item(archive_dir_, items_[i])) {
                ++rec.cold_archived_count;
            } else {
                drop[i] = 0;
                rec.cold_archive_status = "RED:cold-archive-failed";
            }
        }
    }

    std::vector<MemoryItem> kept;
    kept.reserve(items_.size());
    for (std::size_t i = 0; i < items_.size(); ++i) {
        if (!drop[i]) {
            kept.push_back(std::move(items_[i]));
            continue;
        }
        rec.bytes_reclaimed += items_[i].byte_size;
        if (items_[i].cls == RetentionClass::TransientTrace) ++rec.evicted_transient;
        else if (items_[i].cls == RetentionClass::VerifiedRecipe) ++rec.evicted_verified;
        /* A dropped PinnedAxiom/RefutedBaseline is NOT counted as a legal
         * eviction: the audit below turns it into a typed RED. */
    }
    items_ = std::move(kept);

    rec.merkle_pinned_root_after = merkle_root(items_);
    rec.pinned_verified_after    = count_non_evictable(items_);

    /* Name the exact pin the plan lost (also covers re-classing). */
    for (const auto& id : pinned_before_ids) {
        bool still_pinned = false;
        for (const auto& it : items_) {
            if (it.id == id && is_non_evictable(it.cls)) {
                still_pinned = true;
                break;
            }
        }
        if (!still_pinned) {
            rec.missing_pinned_id = id;
            break;
        }
    }

    const bool ok = (rec.merkle_pinned_root_before == rec.merkle_pinned_root_after) &&
                    (rec.pinned_verified_before == rec.pinned_verified_after) &&
                    rec.missing_pinned_id.empty();
    rec.verdict = ok ? "GC_SAFE" : "RED:pinned-amnesia-violation";
    return rec;
}

AntiAmnesiaGcReceipt AntiAmnesiaLattice::run_gc(uint64_t target_bytes) {
    return apply_evictions(plan_evictions(target_bytes));
}

bool AntiAmnesiaLattice::verify_pinned_recall(
    std::span<const std::string> pinned_ids) const {
    for (const auto& id : pinned_ids) {
        bool recalled = false;
        for (const auto& it : items_) {
            if (it.id == id) {
                recalled = is_non_evictable(it.cls);
                break;
            }
        }
        if (!recalled) return false;
    }
    return true;
}

bool AntiAmnesiaLattice::configure_cold_archive(std::string_view dir) {
    archive_dir_.clear();
    if (dir.empty()) return false;

    const std::string root(dir);
    std::error_code   ec;
    std::filesystem::create_directories(std::filesystem::path(root), ec);
    if (ec) return false;

    SqliteHandle db;
    if (!open_archive_db(manifest_path(root), true, db)) return false;
    try {
        const auto& api = cyber::sqlite::Api::get();
        char*       err = nullptr;
        const int   rc  = api.exec(
            db.db,
            "PRAGMA journal_mode=WAL;"
            "CREATE TABLE IF NOT EXISTS cold_archive("
            "id TEXT PRIMARY KEY,"
            "cls INTEGER NOT NULL,"
            "content_sha256 TEXT NOT NULL,"
            "file_name TEXT NOT NULL,"
            "byte_size INTEGER NOT NULL);",
            nullptr, nullptr, &err);
        if (err != nullptr && api.free != nullptr) api.free(err);
        if (rc != SQLITE_OK) return false;
    } catch (...) {
        return false;
    }

    archive_dir_ = root;
    return true;
}

bool AntiAmnesiaLattice::has_cold_archive() const noexcept { return !archive_dir_.empty(); }

std::string AntiAmnesiaLattice::cold_archive_path() const {
    return archive_dir_.empty() ? std::string{} : manifest_path(archive_dir_);
}

RehydrationResult AntiAmnesiaLattice::rehydrate(std::string_view id) const {
    RehydrationResult r;
    r.id = std::string(id);
    if (archive_dir_.empty()) {
        r.status = "NODATA:no-cold-archive";
        return r;
    }

    SqliteHandle db;
    if (!open_archive_db(manifest_path(archive_dir_), false, db)) {
        r.status = "NODATA:cold-archive-unopenable";
        return r;
    }

    std::string file_name;
    try {
        const auto&   api = cyber::sqlite::Api::get();
        sqlite3_stmt* st  = nullptr;
        if (api.prepare_v2(db.db,
                          "SELECT content_sha256, file_name FROM cold_archive WHERE id=?",
                          -1, &st, nullptr) != SQLITE_OK) {
            r.status = "NODATA:cold-archive-query";
            return r;
        }
        api.bind_text(st, 1, r.id.c_str(), -1, CYBER_SQLITE_TRANSIENT);
        if (api.step(st) != SQLITE_ROW) {
            api.finalize(st);
            r.status = "NODATA:archive-miss";
            return r;
        }
        const unsigned char* sha_txt = api.column_text(st, 0);
        r.archived_sha256 = sha_txt != nullptr
                                ? reinterpret_cast<const char*>(sha_txt)
                                : std::string{};
        const unsigned char* fn_txt = api.column_text(st, 1);
        file_name = fn_txt != nullptr ? reinterpret_cast<const char*>(fn_txt) : std::string{};
        api.finalize(st);
    } catch (...) {
        r.status = "NODATA:cold-archive-query";
        return r;
    }

    if (file_name.empty() || r.archived_sha256.empty()) {
        r.status = "NODATA:archive-manifest-incomplete";
        return r;
    }

    std::ifstream in(archive_dir_ + "/" + file_name, std::ios::binary);
    if (!in) {
        r.status = "NODATA:archive-file-missing";
        return r;
    }
    r.content.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    r.recomputed_sha256 = cyber::core::sha256_hex(r.content);

    if (r.recomputed_sha256 != r.archived_sha256) {
        r.status = "RED:archive-sha-mismatch";
        return r;
    }
    r.status = "OK";
    return r;
}

std::string AntiAmnesiaLattice::merkle_pinned_root() const { return merkle_root(items_); }

uint64_t AntiAmnesiaLattice::pinned_verified_count() const {
    return count_non_evictable(items_);
}

uint64_t AntiAmnesiaLattice::total_bytes() const {
    uint64_t total = 0;
    for (const auto& it : items_) total += it.byte_size;
    return total;
}

std::size_t AntiAmnesiaLattice::size() const { return items_.size(); }

std::size_t AntiAmnesiaLattice::capacity() const { return capacity_; }

const std::vector<MemoryItem>& AntiAmnesiaLattice::items() const { return items_; }

} // namespace cyber::memory
