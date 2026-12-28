#include "cyber/storage.hpp"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>

namespace cyber::storage {

namespace fs = std::filesystem;

namespace {

struct alignas(64) ChunkFileHeader {
    char     magic[14];       /* "SYN-CCHUNK-V2\n" */
    uint16_t flags;
    uint64_t payload_len;
    uint32_t payload_crc32c;
    uint32_t reserved;
    uint8_t  sha256[32];
};

static_assert(sizeof(ChunkFileHeader) == 64, "ChunkFileHeader must be 64 bytes");

constexpr const char* kLedgerHeader = "# CYBER-CHUNK-REFLOG v1";
constexpr uint64_t kLedgerCompactThresholdBytes = 4ULL * 1024ULL * 1024ULL;

void fsync_file(const std::string& path) {
    int fd = ::open(path.c_str(), O_RDONLY);
    if (fd >= 0) {
        ::fsync(fd);
        ::close(fd);
    }
}

void fsync_dir(const std::string& path) {
    int fd = ::open(path.c_str(), O_RDONLY | O_DIRECTORY);
    if (fd >= 0) {
        ::fsync(fd);
        ::close(fd);
    }
}

bool write_all(int fd, const char* ptr, size_t len) {
    while (len > 0) {
        ssize_t n = ::write(fd, ptr, len);
        if (n <= 0) return false;
        ptr += n;
        len -= static_cast<size_t>(n);
    }
    return true;
}

bool append_fsync(const std::string& path, const std::string& text) {
    int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) return false;
    bool ok = write_all(fd, text.data(), text.size());
    if (ok) ok = (::fsync(fd) == 0);
    ::close(fd);
    return ok;
}

} // namespace

ChunkStore::ChunkStore(const std::string& root_dir,
                       uint64_t storage_cap_bytes,
                       uint64_t cache_cap_bytes)
    : root_dir_(root_dir),
      storage_cap_bytes_(storage_cap_bytes),
      cache_cap_bytes_(cache_cap_bytes) {
    std::error_code ec;
    fs::create_directories(fs::path(root_dir_) / "chunks", ec);
    fs::create_directories(fs::path(root_dir_) / "manifests", ec);
    fs::create_directories(fs::path(root_dir_) / "ledger", ec);
    fs::create_directories(fs::path(root_dir_) / "economics", ec);
    {
        std::lock_guard<std::mutex> lk(mu_);
        std::string err;
        load_ledger_locked(&err);
    }
    scan_existing_storage();
}

ChunkStore::~ChunkStore() {
    std::lock_guard<std::mutex> lk(mu_);
    if (ledger_fd_ >= 0) {
        ::close(ledger_fd_);
        ledger_fd_ = -1;
    }
}

void ChunkStore::scan_existing_storage() {
    std::lock_guard<std::mutex> lk(mu_);
    stored_bytes_ = 0;
    std::error_code ec;
    fs::path chunks_dir = fs::path(root_dir_) / "chunks";
    if (!fs::exists(chunks_dir, ec)) return;
    for (const auto& entry : fs::recursive_directory_iterator(chunks_dir, ec)) {
        if (entry.is_regular_file(ec)) {
            auto sz = entry.file_size(ec);
            if (!ec) stored_bytes_ += static_cast<uint64_t>(sz);
        }
    }
}

std::string ChunkStore::chunk_path(const std::string& chunk_sha) const {
    std::string prefix = chunk_sha.size() >= 2 ? chunk_sha.substr(0, 2) : "00";
    return (fs::path(root_dir_) / "chunks" / prefix / (chunk_sha + ".chunk")).string();
}

std::string ChunkStore::manifest_path(const std::string& blob_sha) const {
    return (fs::path(root_dir_) / "manifests" / (blob_sha + ".manifest")).string();
}

std::string ChunkStore::ledger_path() const {
    return (fs::path(root_dir_) / "ledger" / "refs.journal").string();
}

std::string ChunkStore::samples_path() const {
    return (fs::path(root_dir_) / "economics" / "samples.tsv").string();
}

std::string ChunkStore::budgets_path() const {
    return (fs::path(root_dir_) / "economics" / "budgets.tsv").string();
}

uint64_t ChunkStore::file_allocated_bytes(const std::string& path) {
    struct stat st {};
    if (::stat(path.c_str(), &st) != 0) return 0;
    return static_cast<uint64_t>(st.st_blocks) * 512ULL;
}

uint64_t ChunkStore::tree_allocated_bytes(const std::string& path) {
    std::error_code ec;
    if (!fs::exists(path, ec)) return 0;
    uint64_t total = 0;
    for (const auto& entry : fs::recursive_directory_iterator(path, ec)) {
        if (entry.is_regular_file(ec)) {
            total += file_allocated_bytes(entry.path().string());
        }
    }
    return total;
}

uint64_t ChunkStore::file_age_seconds(const std::string& path, uint64_t now_ns) {
    struct stat st {};
    if (::stat(path.c_str(), &st) != 0) return 0;
    uint64_t mtime_ns = static_cast<uint64_t>(st.st_mtim.tv_sec) * 1000000000ULL +
                       static_cast<uint64_t>(st.st_mtim.tv_nsec);
    if (now_ns <= mtime_ns) return 0;
    return (now_ns - mtime_ns) / 1000000000ULL;
}

/* ---------------------------------------------------------------------------
 * Refcount ledger: append-only journal of "+ id", "- id", "= id count".
 * A torn trailing record (no newline) is ignored on replay.  Compaction writes
 * a complete replacement journal to a temp file, fsyncs it, and atomically
 * renames it over the old one, so a crash leaves either the old or the new
 * journal, never a double-counted mix.
 * ------------------------------------------------------------------------- */
bool ChunkStore::load_ledger_locked(std::string* err) {
    refcounts_.clear();
    ledger_bytes_ = 0;
    std::ifstream ifs(ledger_path(), std::ios::binary);
    if (!ifs) return true; /* no ledger yet */
    std::ostringstream ss;
    ss << ifs.rdbuf();
    const std::string data = ss.str();
    ledger_bytes_ = data.size();

    size_t last_nl = data.rfind('\n');
    if (!data.empty() && data.back() != '\n') {
        /* Torn tail from a crash mid-append: truncate it so the next append cannot
         * concatenate onto a half-written record.  Never counted. */
        size_t keep = (last_nl == std::string::npos) ? 0 : last_nl + 1;
        if (::truncate(ledger_path().c_str(), static_cast<off_t>(keep)) == 0) {
            ledger_bytes_ = keep;
        }
    }
    if (last_nl == std::string::npos) return true; /* only a torn record */
    size_t pos = 0;
    while (pos <= last_nl) {
        size_t nl = data.find('\n', pos);
        if (nl == std::string::npos || nl > last_nl) break;
        std::string line = data.substr(pos, nl - pos);
        pos = nl + 1;
        if (line.empty() || line[0] == '#') continue;
        char op = line[0];
        if (op != '+' && op != '-' && op != '=') continue;
        size_t sp = line.find(' ');
        if (sp == std::string::npos) continue;
        size_t sp2 = line.find(' ', sp + 1);
        std::string sha = line.substr(sp + 1, (sp2 == std::string::npos ? std::string::npos : sp2 - sp - 1));
        if (sha.size() != 64) continue;
        if (op == '+') {
            refcounts_[sha] += 1;
        } else if (op == '-') {
            auto it = refcounts_.find(sha);
            if (it != refcounts_.end()) {
                if (it->second <= 1) refcounts_.erase(it);
                else it->second -= 1;
            }
        } else { /* '=' */
            if (sp2 == std::string::npos) continue;
            char* end = nullptr;
            unsigned long long v = std::strtoull(line.c_str() + sp2 + 1, &end, 10);
            if (v == 0) refcounts_.erase(sha);
            else refcounts_[sha] = static_cast<uint64_t>(v);
        }
    }
    if (err) err->clear();
    return true;
}

bool ChunkStore::append_ledger_locked(char op, const std::string& blob_sha, uint64_t count) {
    if (ledger_fd_ < 0) {
        ledger_fd_ = ::open(ledger_path().c_str(), O_WRONLY | O_CREAT | O_APPEND, 0644);
        if (ledger_fd_ < 0) return false;
    }
    std::string line(1, op);
    line += ' ';
    line += blob_sha;
    if (op == '=') {
        line += ' ';
        line += std::to_string(count);
    }
    line += '\n';
    if (!write_all(ledger_fd_, line.data(), line.size())) return false;
    if (::fsync(ledger_fd_) != 0) return false;
    ledger_bytes_ += line.size();
    fsync_dir((fs::path(root_dir_) / "ledger").string());
    return true;
}

bool ChunkStore::compact_ledger_locked(std::string* err) {
    std::string path = ledger_path();
    std::string tmp = path + ".tmp";
    std::ostringstream out;
    out << kLedgerHeader << "\n";
    for (const auto& [sha, cnt] : refcounts_) {
        if (cnt > 0) out << "= " << sha << " " << cnt << "\n";
    }
    const std::string content = out.str();
    {
        std::ofstream ofs(tmp, std::ios::binary | std::ios::trunc);
        if (!ofs) {
            if (err) *err = "Failed to open ledger temp";
            return false;
        }
        ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
        ofs.flush();
        if (!ofs) {
            if (err) *err = "Failed to write ledger temp";
            return false;
        }
    }
    fsync_file(tmp);
    if (ledger_fd_ >= 0) {
        ::close(ledger_fd_);
        ledger_fd_ = -1;
    }
    std::error_code ec;
    fs::rename(tmp, path, ec);
    if (ec) {
        fs::remove(tmp, ec);
        if (err) *err = "Failed to commit ledger snapshot";
        return false;
    }
    fsync_dir((fs::path(root_dir_) / "ledger").string());
    ledger_bytes_ = content.size();
    return true;
}

bool ChunkStore::compact_ledger(std::string* err) {
    std::lock_guard<std::mutex> lk(mu_);
    return compact_ledger_locked(err);
}

uint64_t ChunkStore::refcount(const std::string& blob_sha256) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = refcounts_.find(blob_sha256);
    return it == refcounts_.end() ? 0 : it->second;
}

ChunkStore::RefStats ChunkStore::ref_stats() const {
    std::lock_guard<std::mutex> lk(mu_);
    RefStats s;
    s.ledger_entries = refcounts_.size();
    for (const auto& [sha, cnt] : refcounts_) {
        (void)sha;
        if (cnt > 0) {
            s.live_blobs += 1;
            s.total_refs += cnt;
        }
    }
    s.ledger_bytes = ledger_bytes_;
    return s;
}

void ChunkStore::cache_insert_locked(const std::string& chunk_sha, std::vector<uint8_t> data) {
    if (cache_cap_bytes_ == 0 || data.size() > cache_cap_bytes_) return;

    auto it = lru_map_.find(chunk_sha);
    if (it != lru_map_.end()) {
        lru_list_.splice(lru_list_.begin(), lru_list_, it->second);
        return;
    }

    while (cache_bytes_ + data.size() > cache_cap_bytes_ && !lru_list_.empty()) {
        const auto& victim = lru_list_.back();
        cache_bytes_ -= victim.data.size();
        lru_map_.erase(victim.chunk_sha);
        lru_list_.pop_back();
    }

    cache_bytes_ += data.size();
    lru_list_.push_front(CacheEntry{chunk_sha, std::move(data)});
    lru_map_[chunk_sha] = lru_list_.begin();
}

bool ChunkStore::write_chunk_locked(const std::string& chunk_sha,
                                    const uint8_t* ptr,
                                    size_t len,
                                    std::string* err) {
    std::string path = chunk_path(chunk_sha);
    std::error_code ec;
    if (fs::exists(path, ec)) {
        return true; /* Content-addressed dedup hit */
    }

    uint64_t disk_bytes = sizeof(ChunkFileHeader) + len;
    if (stored_bytes_ + disk_bytes > storage_cap_bytes_) {
        rejected_over_cap_++;
        if (err) *err = "ChunkStore over-cap write rejected (fail-closed)";
        return false;
    }

    fs::create_directories(fs::path(path).parent_path(), ec);

    ChunkFileHeader hdr{};
    std::memcpy(hdr.magic, kChunkMagic, kChunkMagicLen);
    hdr.flags          = 0;
    hdr.payload_len    = len;
    hdr.payload_crc32c = cyber::core::crc32c_hw(ptr, len, 0);
    hdr.reserved       = 0;
    auto digest = cyber::core::sha256_scalar(ptr, len);
    std::memcpy(hdr.sha256, digest.data(), 32);

    std::string tmp_path = path + ".tmp";
    {
        std::ofstream ofs(tmp_path, std::ios::binary | std::ios::trunc);
        if (!ofs) {
            if (err) *err = "Failed to open chunk file for write";
            return false;
        }
        ofs.write(reinterpret_cast<const char*>(&hdr), sizeof(hdr));
        if (len > 0) {
            ofs.write(reinterpret_cast<const char*>(ptr), static_cast<std::streamsize>(len));
        }
        ofs.flush();
        if (!ofs) {
            fs::remove(tmp_path, ec);
            if (err) *err = "Failed to write chunk payload";
            return false;
        }
    }
    fsync_file(tmp_path);

    fs::rename(tmp_path, path, ec);
    if (ec) {
        fs::remove(tmp_path, ec);
        if (err) *err = "Failed to commit chunk file";
        return false;
    }
    fsync_dir(fs::path(path).parent_path().string());

    stored_bytes_ += disk_bytes;
    cache_insert_locked(chunk_sha, std::vector<uint8_t>(ptr, ptr + len));
    return true;
}

bool ChunkStore::read_chunk_locked(const std::string& chunk_sha,
                                   std::vector<uint8_t>& out,
                                   std::string* err) {
    auto it = lru_map_.find(chunk_sha);
    if (it != lru_map_.end()) {
        cache_hits_++;
        lru_list_.splice(lru_list_.begin(), lru_list_, it->second);
        out = it->second->data;
        return true;
    }

    cache_misses_++;
    std::string path = chunk_path(chunk_sha);
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) {
        if (err) *err = "Chunk not found: " + chunk_sha;
        return false;
    }

    ChunkFileHeader hdr{};
    ifs.read(reinterpret_cast<char*>(&hdr), sizeof(hdr));
    if (!ifs || std::memcmp(hdr.magic, kChunkMagic, kChunkMagicLen) != 0) {
        if (err) *err = "Invalid chunk magic header";
        return false;
    }
    /* Bound the length before allocating: a corrupted header must not request
     * an unbounded allocation.  Chunks never exceed kChunkSizeBytes. */
    if (hdr.payload_len > kChunkSizeBytes) {
        if (err) *err = "Chunk payload length exceeds maximum chunk size";
        return false;
    }
    std::error_code fec;
    uintmax_t file_size = fs::file_size(path, fec);
    if (fec || file_size < sizeof(hdr) + static_cast<uintmax_t>(hdr.payload_len)) {
        if (err) *err = "Truncated chunk payload";
        return false;
    }

    std::vector<uint8_t> buf(static_cast<size_t>(hdr.payload_len));
    if (hdr.payload_len > 0) {
        ifs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(hdr.payload_len));
        if (!ifs) {
            if (err) *err = "Truncated chunk payload";
            return false;
        }
    }

    uint32_t crc = cyber::core::crc32c_hw(buf.data(), buf.size(), 0);
    if (crc != hdr.payload_crc32c) {
        if (err) *err = "Chunk CRC32C mismatch";
        return false;
    }
    auto actual_sha = cyber::core::sha256_hex(cyber::core::sha256_scalar(buf.data(), buf.size()));
    if (actual_sha != chunk_sha) {
        if (err) *err = "Chunk SHA-256 verification failed";
        return false;
    }

    out = buf;
    cache_insert_locked(chunk_sha, std::move(buf));
    return true;
}

std::string ChunkStore::put(const void* data, size_t len, std::string* err) {
    const auto* bytes = static_cast<const uint8_t*>(data);
    std::string blob_sha = cyber::core::sha256_hex(cyber::core::sha256_scalar(bytes, len));

    std::lock_guard<std::mutex> lk(mu_);

    /* Dedup hit: one physical blob already exists; only the refcount moves. */
    std::error_code mec;
    if (fs::exists(manifest_path(blob_sha), mec)) {
        if (!append_ledger_locked('+', blob_sha)) {
            if (err) *err = "Failed to append refcount increment";
            return {};
        }
        refcounts_[blob_sha] += 1;
        if (ledger_bytes_ > kLedgerCompactThresholdBytes) compact_ledger_locked(nullptr);
        return blob_sha;
    }

    /* Pre-flight storage cap check before writing any chunk (fail-closed). */
    size_t num_chunks = (len == 0) ? 1u : ((len + kChunkSizeBytes - 1u) / kChunkSizeBytes);
    uint64_t new_disk_bytes = 0;
    std::vector<std::pair<std::string, std::pair<size_t, size_t>>> plan;
    plan.reserve(num_chunks);

    for (size_t i = 0; i < num_chunks; ++i) {
        size_t off = i * kChunkSizeBytes;
        size_t clen = (len == 0) ? 0 : std::min<size_t>(kChunkSizeBytes, len - off);
        std::string csha = cyber::core::sha256_hex(cyber::core::sha256_scalar(bytes + off, clen));
        std::error_code ec;
        if (!fs::exists(chunk_path(csha), ec)) {
            new_disk_bytes += sizeof(ChunkFileHeader) + clen;
        }
        plan.push_back({std::move(csha), {off, clen}});
    }

    if (stored_bytes_ + new_disk_bytes > storage_cap_bytes_) {
        rejected_over_cap_++;
        if (err) *err = "ChunkStore over-cap write rejected (fail-closed)";
        return {};
    }

    std::ostringstream manifest;
    manifest << kChunkMagic << len << "\n";
    for (const auto& [csha, range] : plan) {
        if (!write_chunk_locked(csha, bytes + range.first, range.second, err)) {
            return {};
        }
        manifest << csha << " " << range.second << "\n";
    }

    /* The blob (chunks + manifest) is durable BEFORE the ref increment is
     * appended.  A crash in between leaves an unledgered blob: refcount 0,
     * GC-able, never double counted. */
    std::string mpath = manifest_path(blob_sha);
    std::string mtmp  = mpath + ".tmp";
    {
        std::ofstream ofs(mtmp, std::ios::binary | std::ios::trunc);
        if (!ofs) {
            if (err) *err = "Failed to write manifest";
            return {};
        }
        std::string mstr = manifest.str();
        ofs.write(mstr.data(), static_cast<std::streamsize>(mstr.size()));
        ofs.flush();
        if (!ofs) {
            if (err) *err = "Failed to write manifest";
            return {};
        }
    }
    fsync_file(mtmp);
    std::error_code ec;
    fs::rename(mtmp, mpath, ec);
    if (ec) {
        fs::remove(mtmp, ec);
        if (err) *err = "Failed to commit manifest";
        return {};
    }
    fsync_dir((fs::path(root_dir_) / "manifests").string());

    if (!append_ledger_locked('+', blob_sha)) {
        if (err) *err = "Failed to append refcount increment";
        return {};
    }
    refcounts_[blob_sha] += 1;
    if (ledger_bytes_ > kLedgerCompactThresholdBytes) compact_ledger_locked(nullptr);

    return blob_sha;
}

bool ChunkStore::get(const std::string& blob_sha256, std::vector<uint8_t>& out_data, std::string* err) {
    std::lock_guard<std::mutex> lk(mu_);
    out_data.clear();

    std::ifstream ifs(manifest_path(blob_sha256), std::ios::binary);
    if (!ifs) {
        if (err) *err = "Manifest not found: " + blob_sha256;
        return false;
    }

    std::string magic_line;
    if (!std::getline(ifs, magic_line) || (magic_line + "\n") != kChunkMagic) {
        if (err) *err = "Invalid manifest magic";
        return false;
    }

    size_t total_len = 0;
    if (!(ifs >> total_len)) {
        if (err) *err = "Invalid manifest total_len";
        return false;
    }
    out_data.reserve(total_len);

    std::string csha;
    size_t clen = 0;
    while (ifs >> csha >> clen) {
        std::vector<uint8_t> chunk;
        if (!read_chunk_locked(csha, chunk, err)) {
            out_data.clear();
            return false;
        }
        if (chunk.size() != clen) {
            out_data.clear();
            if (err) *err = "Chunk length mismatch vs manifest";
            return false;
        }
        out_data.insert(out_data.end(), chunk.begin(), chunk.end());
    }

    if (out_data.size() != total_len) {
        out_data.clear();
        if (err) *err = "Reconstructed blob size mismatch";
        return false;
    }

    auto actual_blob_sha = cyber::core::sha256_hex(cyber::core::sha256_scalar(out_data.data(), out_data.size()));
    if (actual_blob_sha != blob_sha256) {
        out_data.clear();
        if (err) *err = "Reconstructed blob SHA-256 mismatch";
        return false;
    }

    return true;
}

bool ChunkStore::contains(const std::string& blob_sha256) const {
    std::lock_guard<std::mutex> lk(mu_);
    std::error_code ec;
    return fs::exists(manifest_path(blob_sha256), ec);
}

std::vector<std::string> ChunkStore::manifest_chunks_locked(const std::string& blob_sha) const {
    std::vector<std::string> chunks;
    std::ifstream ifs(manifest_path(blob_sha), std::ios::binary);
    if (!ifs) return chunks;
    std::string magic_line;
    if (!std::getline(ifs, magic_line)) return chunks;
    size_t total = 0;
    if (!(ifs >> total)) return chunks;
    std::string csha;
    size_t clen = 0;
    while (ifs >> csha >> clen) chunks.push_back(csha);
    return chunks;
}

void ChunkStore::sweep_unreferenced_chunks_locked(bool dry_run,
                                                  uint64_t grace_seconds,
                                                  GcResult& out) {
    const uint64_t now_ns = cyber::core::now_ns();
    std::error_code ec;

    fs::path manifests_dir = fs::path(root_dir_) / "manifests";
    std::vector<std::string> keep_manifests;
    std::vector<std::string> drop_manifests;
    if (fs::exists(manifests_dir, ec)) {
        for (const auto& entry : fs::directory_iterator(manifests_dir, ec)) {
            if (!entry.is_regular_file(ec)) continue;
            std::string name = entry.path().filename().string();
            if (name.size() < 10 || name.substr(name.size() - 9) != ".manifest") continue;
            std::string sha = name.substr(0, name.size() - 9);
            auto it = refcounts_.find(sha);
            bool live = it != refcounts_.end() && it->second > 0;
            if (live) {
                keep_manifests.push_back(sha);
            } else if (file_age_seconds(entry.path().string(), now_ns) >= grace_seconds) {
                drop_manifests.push_back(sha);
            } else {
                keep_manifests.push_back(sha); /* quarantined, never freed early */
                out.quarantined += 1;
            }
        }
    }

    std::map<std::string, bool> reachable;
    for (const auto& sha : keep_manifests) {
        for (const auto& c : manifest_chunks_locked(sha)) reachable[c] = true;
    }

    for (const auto& sha : drop_manifests) {
        out.manifests_removed += 1;
        if (!dry_run) {
            std::error_code rec;
            fs::remove(manifest_path(sha), rec);
        }
    }

    fs::path chunks_dir = fs::path(root_dir_) / "chunks";
    if (!fs::exists(chunks_dir, ec)) return;
    for (const auto& entry : fs::recursive_directory_iterator(chunks_dir, ec)) {
        if (!entry.is_regular_file(ec)) continue;
        std::string name = entry.path().filename().string();
        if (name.size() < 7 || name.substr(name.size() - 6) != ".chunk") continue;
        std::string csha = name.substr(0, name.size() - 6);
        if (reachable.find(csha) != reachable.end()) continue;
        if (file_age_seconds(entry.path().string(), now_ns) < grace_seconds) {
            out.quarantined += 1;
            continue;
        }
        uint64_t alloc = file_allocated_bytes(entry.path().string());
        std::error_code sec;
        uintmax_t apparent = entry.file_size(sec);
        out.chunks_removed += 1;
        out.allocated_bytes_freed += alloc;
        if (!dry_run) {
            std::error_code rec;
            fs::remove(entry.path(), rec);
            if (!rec && !sec) {
                stored_bytes_ = (stored_bytes_ > static_cast<uint64_t>(apparent))
                                    ? stored_bytes_ - static_cast<uint64_t>(apparent)
                                    : 0;
            }
        }
    }
}

ChunkStore::GcResult ChunkStore::gc(uint64_t grace_seconds, bool dry_run) {
    std::lock_guard<std::mutex> lk(mu_);
    GcResult r;
    sweep_unreferenced_chunks_locked(dry_run, grace_seconds, r);
    return r;
}

bool ChunkStore::release(const std::string& blob_sha256, std::string* err) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = refcounts_.find(blob_sha256);
    if (it == refcounts_.end() || it->second == 0) {
        if (err) *err = "release: unknown or already-zero blob " + blob_sha256;
        return false;
    }
    if (!append_ledger_locked('-', blob_sha256)) {
        if (err) *err = "release: failed to persist refcount decrement";
        return false;
    }
    if (it->second == 1) {
        refcounts_.erase(it);
        std::error_code ec;
        fs::remove(manifest_path(blob_sha256), ec);
        fsync_dir((fs::path(root_dir_) / "manifests").string());
        GcResult r;
        sweep_unreferenced_chunks_locked(false, 0, r);
    } else {
        it->second -= 1;
    }
    if (ledger_bytes_ > kLedgerCompactThresholdBytes) compact_ledger_locked(nullptr);
    return true;
}

uint64_t ChunkStore::allocated_bytes() const {
    std::lock_guard<std::mutex> lk(mu_);
    return tree_allocated_bytes(root_dir_);
}

void ChunkStore::record_usage(uint64_t epoch_ns) {
    std::lock_guard<std::mutex> lk(mu_);
    std::error_code ec;
    fs::create_directories(fs::path(root_dir_) / "economics", ec);
    uint64_t alloc = tree_allocated_bytes(root_dir_);
    append_fsync(samples_path(), std::to_string(epoch_ns) + "\t" + std::to_string(alloc) + "\n");
}

void ChunkStore::set_class_budget(const std::string& cls, uint64_t budget_bytes) {
    std::lock_guard<std::mutex> lk(mu_);
    class_budgets_[cls] = budget_bytes;
    std::ostringstream out;
    for (const auto& [name, budget] : class_budgets_) out << name << "\t" << budget << "\n";
    std::string path = budgets_path();
    std::string tmp = path + ".tmp";
    {
        std::ofstream ofs(tmp, std::ios::binary | std::ios::trunc);
        if (!ofs) return;
        std::string s = out.str();
        ofs.write(s.data(), static_cast<std::streamsize>(s.size()));
        ofs.flush();
    }
    fsync_file(tmp);
    std::error_code ec;
    fs::rename(tmp, path, ec);
    fsync_dir((fs::path(root_dir_) / "economics").string());
}

ChunkStore::EconomicsReport ChunkStore::economics(uint64_t now_ns) const {
    std::lock_guard<std::mutex> lk(mu_);
    EconomicsReport rep;
    rep.allocated_bytes = tree_allocated_bytes(root_dir_);

    std::vector<std::pair<uint64_t, uint64_t>> samples;
    {
        std::ifstream ifs(samples_path());
        std::string line;
        while (std::getline(ifs, line)) {
            size_t tab = line.find('\t');
            if (tab == std::string::npos) continue;
            try {
                uint64_t t = std::stoull(line.substr(0, tab));
                uint64_t b = std::stoull(line.substr(tab + 1));
                samples.emplace_back(t, b);
            } catch (...) {
                continue; /* torn tail */
            }
        }
    }
    rep.samples = samples.size();
    if (samples.size() < 2) {
        rep.slope_state = "NODATA:no-measurement";
    } else {
        const auto& first = samples.front();
        const auto& last = samples.back();
        rep.last_sample_age_ns = now_ns > last.first ? now_ns - last.first : 0;
        if (last.first <= first.first) {
            rep.slope_state = "NODATA:zero-dt";
        } else {
            double dt_ns = static_cast<double>(last.first - first.first);
            double db = static_cast<double>(last.second) - static_cast<double>(first.second);
            rep.bytes_per_day = db * 86400.0e9 / dt_ns;
            rep.slope_state = "MEASURED";
        }
    }

    std::map<std::string, uint64_t> budgets(class_budgets_.begin(), class_budgets_.end());
    {
        std::ifstream ifs(budgets_path());
        std::string line;
        while (std::getline(ifs, line)) {
            size_t tab = line.find('\t');
            if (tab == std::string::npos) continue;
            try {
                budgets[line.substr(0, tab)] = std::stoull(line.substr(tab + 1));
            } catch (...) {
                continue;
            }
        }
    }

    auto add_class = [&](const std::string& name, uint64_t used) {
        ClassBudget cb;
        cb.name = name;
        cb.used_bytes = used;
        auto it = budgets.find(name);
        if (it == budgets.end()) {
            cb.state = "NODATA:no-budget";
        } else {
            cb.budget_bytes = it->second;
            cb.state = used > it->second ? "OVER" : "UNDER";
        }
        rep.classes.push_back(std::move(cb));
    };
    add_class("chunks", tree_allocated_bytes((fs::path(root_dir_) / "chunks").string()));
    add_class("manifests", tree_allocated_bytes((fs::path(root_dir_) / "manifests").string()));
    add_class("ledger", file_allocated_bytes(ledger_path()));
    add_class("economics", tree_allocated_bytes((fs::path(root_dir_) / "economics").string()));
    add_class("total", rep.allocated_bytes);
    return rep;
}

ChunkStore::ChunkStats ChunkStore::stats() const {
    std::lock_guard<std::mutex> lk(mu_);
    return ChunkStats{
        stored_bytes_,
        storage_cap_bytes_,
        cache_bytes_,
        cache_cap_bytes_,
        cache_hits_,
        cache_misses_,
        rejected_over_cap_
    };
}

/* ---------------------------------------------------------------------------
 * MEM-05 payload-store reconciliation (Plan 30 L7.4 / W13)
 *
 * The workspace index keeps exactly one refcount per distinct live blob: it
 * calls put() only when contains() is false, so identical file payloads (a
 * cloned tree, a duplicated snapshot) cost one physical blob.  This helper
 * closes the other half of the loop: a manifest whose blob no longer appears
 * in the live set is released (after the grace window), so the append-only
 * ledger and the orphan sweep can reclaim the payload of a deleted or
 * replaced file.
 *
 * It is a free function rather than a ChunkStore member because
 * include/cyber/storage.hpp is a shared header outside this lane; the
 * workspace index declares it where it is used.  Returns the number of
 * manifests released.
 * ------------------------------------------------------------------------- */
uint64_t reconcile_chunk_store(ChunkStore& store, const std::string& root_dir,
                               const std::set<std::string>& live_blobs,
                               uint64_t grace_seconds) {
    std::error_code ec;
    const fs::path manifests = fs::path(root_dir) / "manifests";
    if (!fs::exists(manifests, ec)) return 0;
    const uint64_t now_ns = cyber::core::now_ns();
    std::vector<std::string> stale;
    for (const auto& entry : fs::directory_iterator(manifests, ec)) {
        if (!entry.is_regular_file(ec)) continue;
        const std::string name = entry.path().filename().string();
        if (name.size() < 10 || name.substr(name.size() - 9) != ".manifest") continue;
        const std::string sha = name.substr(0, name.size() - 9);
        if (live_blobs.count(sha) != 0) continue;
        struct stat sb {};
        if (::stat(entry.path().c_str(), &sb) != 0) continue;
        const uint64_t mtime_ns = static_cast<uint64_t>(sb.st_mtim.tv_sec) * 1000000000ULL +
                                 static_cast<uint64_t>(sb.st_mtim.tv_nsec);
        if (now_ns > mtime_ns && (now_ns - mtime_ns) / 1000000000ULL < grace_seconds) continue;
        stale.push_back(sha);
    }
    std::sort(stale.begin(), stale.end());
    uint64_t released = 0;
    for (const std::string& sha : stale) {
        std::string err;
        if (store.release(sha, &err)) ++released;
    }
    return released;
}

} // namespace cyber::storage
