#include "cyber/tiered_memory.hpp"

#include "cyber/core.hpp"

#include <cstdio>
#include <cstring>
#include <fstream>
#include <utility>

#if defined(__linux__)
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

#include <vector>
#endif

namespace cyber::memory {

namespace {

#if defined(__linux__)
constexpr std::string_view kPlatformName = "linux";
#elif defined(__APPLE__)
constexpr std::string_view kPlatformName = "macos";
#elif defined(_WIN32)
constexpr std::string_view kPlatformName = "windows";
#elif defined(__FreeBSD__)
constexpr std::string_view kPlatformName = "freebsd";
#else
constexpr std::string_view kPlatformName = "unknown";
#endif

uint64_t round_up(uint64_t value, uint64_t multiple) noexcept {
    if (multiple == 0) return value;
    const uint64_t remainder = value % multiple;
    return remainder == 0 ? value : value + (multiple - remainder);
}

} // namespace

MmapPageSlab::MmapPageSlab() noexcept = default;

MmapPageSlab::MmapPageSlab(uint64_t bytes) {
    if (bytes == 0) {
        nodata_ = NodataReason::ZeroBytes;
        return;
    }
#if defined(__linux__)
    const long page_size = ::sysconf(_SC_PAGESIZE);
    if (page_size <= 0) {
        nodata_ = NodataReason::UnsupportedPlatform;
        return;
    }
    page_bytes_ = static_cast<uint64_t>(page_size);
    const uint64_t mapped = round_up(bytes, page_bytes_);
    void* const p = ::mmap(nullptr, static_cast<size_t>(mapped), PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        nodata_ = NodataReason::MmapFailed;
        return;
    }
    base_  = p;
    bytes_ = mapped;
    /* Sparse access pattern: readahead would only evict useful pages. */
    random_advised_    = ::madvise(base_, static_cast<size_t>(bytes_), MADV_RANDOM) == 0;
    minflt_at_map_     = process_minor_faults();
    minflt_at_map_valid_ = true;
#else
    nodata_ = NodataReason::UnsupportedPlatform;
#endif
}

MmapPageSlab::~MmapPageSlab() { reset(); }

bool MmapPageSlab::open_ro(const std::filesystem::path& path) {
    reset();
    if (path.empty()) {
        nodata_ = NodataReason::ZeroBytes;
        return false;
    }
#if defined(__linux__)
    const long page_size = ::sysconf(_SC_PAGESIZE);
    if (page_size <= 0) {
        nodata_ = NodataReason::UnsupportedPlatform;
        return false;
    }
    page_bytes_ = static_cast<uint64_t>(page_size);
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        nodata_ = NodataReason::FileOpenFailed;
        return false;
    }
    struct stat st {};
    if (::fstat(fd, &st) != 0) {
        ::close(fd);
        nodata_ = NodataReason::FileOpenFailed;
        return false;
    }
    if (st.st_size <= 0) {
        ::close(fd);
        nodata_ = NodataReason::ZeroBytes;
        return false;
    }
    const uint64_t mapped = round_up(static_cast<uint64_t>(st.st_size), page_bytes_);
    void* const p =
        ::mmap(nullptr, static_cast<size_t>(mapped), PROT_READ, MAP_PRIVATE, fd, 0);
    ::close(fd); /* the mapping keeps the file alive */
    if (p == MAP_FAILED) {
        nodata_ = NodataReason::MmapFailed;
        return false;
    }
    base_        = p;
    bytes_       = mapped;
    file_backed_ = true;
    random_advised_ = ::madvise(base_, static_cast<size_t>(bytes_), MADV_RANDOM) == 0;
    minflt_at_map_ = process_minor_faults();
    minflt_at_map_valid_ = true;
    return true;
#else
    nodata_ = NodataReason::UnsupportedPlatform;
    return false;
#endif
}

MmapPageSlab::MmapPageSlab(MmapPageSlab&& other) noexcept { adopt(std::move(other)); }

MmapPageSlab& MmapPageSlab::operator=(MmapPageSlab&& other) noexcept {
    if (this != &other) {
        reset();
        adopt(std::move(other));
    }
    return *this;
}

void MmapPageSlab::adopt(MmapPageSlab&& other) noexcept {
    base_                = other.base_;
    bytes_               = other.bytes_;
    page_bytes_          = other.page_bytes_;
    nodata_              = other.nodata_;
    random_advised_      = other.random_advised_;
    file_backed_         = other.file_backed_;
    minflt_at_map_       = other.minflt_at_map_;
    minflt_at_map_valid_ = other.minflt_at_map_valid_;

    other.base_                = nullptr;
    other.bytes_               = 0;
    other.page_bytes_          = kSlabNominalPageBytes;
    other.nodata_              = NodataReason::None;
    other.random_advised_      = false;
    other.file_backed_         = false;
    other.minflt_at_map_       = 0;
    other.minflt_at_map_valid_ = false;
}

void MmapPageSlab::reset() noexcept {
#if defined(__linux__)
    if (base_ != nullptr) {
        ::munmap(base_, static_cast<size_t>(bytes_));
    }
#endif
    base_                = nullptr;
    bytes_               = 0;
    page_bytes_          = kSlabNominalPageBytes;
    nodata_              = NodataReason::None;
    random_advised_      = false;
    file_backed_         = false;
    minflt_at_map_       = 0;
    minflt_at_map_valid_ = false;
}

std::string_view MmapPageSlab::nodata_reason() const noexcept {
    switch (nodata_) {
        case NodataReason::None:                return {};
        case NodataReason::UnsupportedPlatform: return "NODATA:unsupported-platform";
        case NodataReason::ZeroBytes:           return "NODATA:zero-bytes-requested";
        case NodataReason::MmapFailed:          return "NODATA:mmap-failed";
        case NodataReason::FileOpenFailed:      return "NODATA:file-open-failed";
    }
    return "NODATA:unknown";
}

std::string MmapPageSlab::nodata_string() const {
    const std::string_view reason = nodata_reason();
    if (reason.empty()) return {};
    std::string out(reason);
    if (nodata_ == NodataReason::UnsupportedPlatform) {
        out += ':';
        out += kPlatformName;
    }
    return out;
}

uint64_t MmapPageSlab::release(uint64_t offset, uint64_t len) noexcept {
    if (base_ == nullptr || len == 0) return 0;
    if (offset > bytes_ || len > bytes_ - offset) return 0;
    if (page_bytes_ == 0 || offset % page_bytes_ != 0 || len % page_bytes_ != 0) return 0;
#if defined(__linux__)
    void* const addr = static_cast<char*>(base_) + offset;
    if (::madvise(addr, static_cast<size_t>(len), MADV_DONTNEED) != 0) return 0;
    return len;
#else
    return 0;
#endif
}

void MmapPageSlab::touch_all() noexcept {
    if (base_ == nullptr || page_bytes_ == 0) return;
    auto* const p      = static_cast<volatile unsigned char*>(base_);
    const uint64_t pages = bytes_ / page_bytes_;
    for (uint64_t i = 0; i < pages; ++i) {
        p[i * page_bytes_] = static_cast<unsigned char>(i & 0x7Fu);
    }
}

MmapPageSlab::Stats MmapPageSlab::stats() const {
    Stats s;
    s.mapped_bytes = bytes_;
    if (base_ == nullptr) return s;
#if defined(__linux__)
    const uint64_t pages = bytes_ / page_bytes_;
    if (pages > 0) {
        std::vector<unsigned char> resident(static_cast<size_t>(pages), 0);
        if (::mincore(base_, static_cast<size_t>(bytes_), resident.data()) == 0) {
            uint64_t hot = 0;
            for (const unsigned char page : resident) {
                if ((page & 1u) != 0) ++hot;
            }
            s.resident_pages    = hot;
            s.resident_bytes    = hot * page_bytes_;
            s.resident_measured = true;
        }
    }
#endif
    if (minflt_at_map_valid_) {
        const uint64_t now = process_minor_faults();
        if (now >= minflt_at_map_) {
            s.minor_faults_since_map = now - minflt_at_map_;
            s.faults_measured       = true;
        }
    }
    return s;
}

uint64_t MmapPageSlab::process_minor_faults() noexcept {
#if defined(__linux__) || defined(__APPLE__) || defined(__FreeBSD__)
    struct rusage usage {};
    if (::getrusage(RUSAGE_SELF, &usage) != 0) return 0;
    const long faults = usage.ru_minflt;
    return faults > 0 ? static_cast<uint64_t>(faults) : 0;
#else
    return 0;
#endif
}

std::string_view nodata_reason_name(MmapPageSlab::NodataReason reason) noexcept {
    switch (reason) {
        case MmapPageSlab::NodataReason::None:                return "none";
        case MmapPageSlab::NodataReason::UnsupportedPlatform: return "unsupported-platform";
        case MmapPageSlab::NodataReason::ZeroBytes:           return "zero-bytes";
        case MmapPageSlab::NodataReason::MmapFailed:          return "mmap-failed";
        case MmapPageSlab::NodataReason::FileOpenFailed:      return "file-open-failed";
    }
    return "unknown";
}

/* ---------------------------------------------------------------------------
 * SlabPayloadStore
 * ------------------------------------------------------------------------- */

namespace {

/* Leading \x01 makes a descriptor impossible to confuse with ordinary unit
 * text, and the version tag lets a future layout refuse an old token instead
 * of misreading it. */
constexpr std::string_view kDescriptorPrefix = "\x01umem-slab-v1\x01";
constexpr char kDescriptorSep = '\x01';
constexpr std::string_view kSlabFileName = "payloads.bin";

bool parse_u64(std::string_view text, uint64_t& out) noexcept {
    if (text.empty()) return false;
    uint64_t value = 0;
    for (const char c : text) {
        if (c < '0' || c > '9') return false;
        value = value * 10 + static_cast<uint64_t>(c - '0');
    }
    out = value;
    return true;
}

bool is_hex_sha(std::string_view s) noexcept {
    if (s.size() != 64) return false;
    for (const char c : s) {
        const bool digit = c >= '0' && c <= '9';
        const bool lower = c >= 'a' && c <= 'f';
        if (!digit && !lower) return false;
    }
    return true;
}

} // namespace

std::string_view SlabPayloadStore::descriptor_prefix() noexcept { return kDescriptorPrefix; }

bool SlabPayloadStore::is_descriptor(std::string_view value) noexcept {
    return value.size() > kDescriptorPrefix.size() &&
           value.substr(0, kDescriptorPrefix.size()) == kDescriptorPrefix;
}

SlabPayloadStore::SlabPayloadStore(Config config) : config_(std::move(config)) {
    minflt_at_start_ = MmapPageSlab::process_minor_faults();
}

SlabPayloadStore::~SlabPayloadStore() = default;
SlabPayloadStore::SlabPayloadStore(SlabPayloadStore&&) noexcept = default;
SlabPayloadStore& SlabPayloadStore::operator=(SlabPayloadStore&&) noexcept = default;

uint64_t SlabPayloadStore::page_bytes() const noexcept {
#if defined(__linux__)
    const long page = ::sysconf(_SC_PAGESIZE);
    if (page > 0) return static_cast<uint64_t>(page);
#endif
    return kSlabNominalPageBytes;
}

bool SlabPayloadStore::put(std::string_view payload, std::string& descriptor, std::string& err) {
    err.clear();
    descriptor.clear();
    if (config_.root.empty()) {
        err = "umem-slab: no root directory";
        return false;
    }
    std::error_code ec;
    std::filesystem::create_directories(config_.root, ec);
    if (ec) {
        err = "umem-slab: cannot create " + config_.root.string() + ": " + ec.message();
        return false;
    }
    const std::filesystem::path path = config_.root / std::string(kSlabFileName);
    uint64_t size = 0;
    {
        std::error_code size_ec;
        const auto current = std::filesystem::file_size(path, size_ec);
        if (!size_ec) size = current;
    }
    const uint64_t page = page_bytes();
    const uint64_t offset = round_up(size, page);
    std::ofstream out(path, std::ios::binary | std::ios::app);
    if (!out) {
        err = "umem-slab: cannot open " + path.string();
        return false;
    }
    if (offset > size) {
        const std::string pad(static_cast<std::size_t>(offset - size), '\0');
        out.write(pad.data(), static_cast<std::streamsize>(pad.size()));
    }
    out.write(payload.data(), static_cast<std::streamsize>(payload.size()));
    const uint64_t end = offset + static_cast<uint64_t>(payload.size());
    const uint64_t padded = round_up(end, page);
    if (padded > end) {
        const std::string pad(static_cast<std::size_t>(padded - end), '\0');
        out.write(pad.data(), static_cast<std::streamsize>(pad.size()));
    }
    out.flush();
    if (!out) {
        err = "umem-slab: write failed for " + path.string();
        return false;
    }
    descriptor.assign(kDescriptorPrefix);
    descriptor += kSlabFileName;
    descriptor += kDescriptorSep;
    descriptor += std::to_string(offset);
    descriptor += kDescriptorSep;
    descriptor += std::to_string(payload.size());
    descriptor += kDescriptorSep;
    descriptor += cyber::core::sha256_hex(payload);
    written_bytes_ += static_cast<uint64_t>(payload.size());
    return true;
}

MmapPageSlab* SlabPayloadStore::map_for(const std::string& file) const {
    auto it = slabs_.find(file);
    if (it != slabs_.end()) return it->second.valid() ? &it->second : nullptr;
    auto [pos, inserted] = slabs_.emplace(file, MmapPageSlab{});
    (void)inserted;
    if (!pos->second.open_ro(config_.root / file)) {
        slabs_.erase(pos);
        return nullptr;
    }
    return &pos->second;
}

SlabPayloadStore::ReadStatus SlabPayloadStore::get(std::string_view descriptor, std::string& out,
                                                   std::string& detail) const {
    detail.clear();
    out.clear();
    if (!is_descriptor(descriptor)) {
        out = "RED:slab-malformed";
        detail = "not a slab descriptor";
        return ReadStatus::Malformed;
    }
    std::string_view rest = descriptor.substr(kDescriptorPrefix.size());
    std::string_view parts[4];
    std::size_t count = 0;
    while (count < 4) {
        const std::size_t sep = rest.find(kDescriptorSep);
        if (sep == std::string_view::npos) {
            parts[count++] = rest;
            rest = {};
            break;
        }
        parts[count++] = rest.substr(0, sep);
        rest = rest.substr(sep + 1);
    }
    if (count != 4 || !rest.empty()) {
        out = "RED:slab-malformed";
        detail = "descriptor field count";
        return ReadStatus::Malformed;
    }
    const std::string_view file = parts[0];
    uint64_t offset = 0;
    uint64_t length = 0;
    if (file.empty() || file.find('/') != std::string_view::npos ||
        file.find("..") != std::string_view::npos || !parse_u64(parts[1], offset) ||
        !parse_u64(parts[2], length) || !is_hex_sha(parts[3])) {
        out = "RED:slab-malformed";
        detail = "descriptor fields";
        return ReadStatus::Malformed;
    }
    const std::string file_name(file);
    MmapPageSlab* const slab = map_for(file_name);
    if (slab == nullptr) {
        out = "NODATA:slab-missing";
        detail = "slab file " + file_name + " is absent or unmappable";
        return ReadStatus::Missing;
    }
    std::error_code size_ec;
    const auto file_size = std::filesystem::file_size(config_.root / file_name, size_ec);
    if (size_ec || offset > static_cast<uint64_t>(file_size) ||
        length > static_cast<uint64_t>(file_size) - offset) {
        out = "NODATA:slab-missing";
        detail = "slab range [" + std::to_string(offset) + "," + std::to_string(offset + length) +
                 ") is outside the file";
        return ReadStatus::Missing;
    }
    const char* const base = static_cast<const char*>(slab->data());
    std::string bytes(base + offset, static_cast<std::size_t>(length));
    if (cyber::core::sha256_hex(bytes) != parts[3]) {
        out = "RED:slab-sha-mismatch";
        detail = "slab bytes do not match the recorded digest";
        return ReadStatus::ShaMismatch;
    }
    out = std::move(bytes);
    read_bytes_ += length;
    const uint64_t aligned = round_up(length, page_bytes());
    pending_.push_back(PendingEviction{file_name, offset, aligned});
    pending_bytes_ += aligned;
    if (config_.evict && pending_bytes_ >= config_.evict_budget_bytes) {
        (void)flush_evictions();
    }
    return ReadStatus::Ok;
}

uint64_t SlabPayloadStore::flush_evictions() const noexcept {
    uint64_t released = 0;
    for (const auto& pending : pending_) {
        auto it = slabs_.find(pending.file);
        if (it != slabs_.end() && it->second.valid()) {
            released += it->second.evict_range(pending.offset, pending.length);
        }
    }
    evicted_bytes_ += released;
    pending_.clear();
    pending_bytes_ = 0;
    return released;
}

SlabPayloadStore::Stats SlabPayloadStore::stats() const {
    Stats s;
    s.written_bytes = written_bytes_;
    s.read_bytes = read_bytes_;
    s.evicted_bytes = evicted_bytes_;
    for (const auto& [file, slab] : slabs_) {
        (void)file;
        if (!slab.valid()) continue;
        const MmapPageSlab::Stats one = slab.stats();
        s.mapped_bytes += one.mapped_bytes;
        s.resident_bytes += one.resident_bytes;
        s.resident_measured = s.resident_measured || one.resident_measured;
    }
    const uint64_t now = MmapPageSlab::process_minor_faults();
    if (now >= minflt_at_start_) s.minor_faults = now - minflt_at_start_;
    return s;
}

} // namespace cyber::memory
