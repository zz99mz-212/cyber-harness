// U07 MmapPageSlab: an mmap-backed page slab with explicit page release.
//
// Plan 30 L7.5 · U07. The slab is the physical backing store for cold tensor /
// chunk pages: pages are mapped once, read with MADV_RANDOM (the access pattern
// is sparse, so readahead is waste), and evicted with MADV_DONTNEED (the pages
// are dropped and the next touch re-faults them from the backing store).
//
// Honesty rules (AGENTS.md §2):
//   * A slab that could not be created reports typed absence
//     (`NODATA:unsupported-platform:<os>`, `NODATA:mmap-failed`), never a zero.
//   * Resident bytes come from mincore() and minor faults from getrusage();
//     a platform where either is unreadable reports `measured = false` instead
//     of a fabricated number.
//   * Releasing pages is an operation with a return value: the caller sees the
//     number of bytes actually dropped.
#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::memory {

/* Process-wide minor faults are counted in whole pages; this is the nominal
 * page size used by the tests and by alignment checks. The real page size is
 * queried from the OS at construction. */
inline constexpr uint64_t kSlabNominalPageBytes = 4096;

class MmapPageSlab {
  public:
    enum class NodataReason : uint8_t {
        None = 0,
        UnsupportedPlatform,
        ZeroBytes,
        MmapFailed,
        FileOpenFailed,
    };

    struct Stats {
        uint64_t mapped_bytes{0};
        uint64_t resident_bytes{0};
        uint64_t resident_pages{0};
        /* ru_minflt delta since the mapping was created (process-wide, so it
         * includes unrelated faulting in the same window). */
        uint64_t minor_faults_since_map{0};
        bool     resident_measured{false};
        bool     faults_measured{false};
    };

    MmapPageSlab() noexcept;
    explicit MmapPageSlab(uint64_t bytes);
    ~MmapPageSlab();

    /* Map an existing file read-only (PROT_READ, MAP_PRIVATE, whole file) and
     * advise MADV_RANDOM.  The file descriptor is closed after the mapping is
     * established; the mapping keeps the file alive.  Returns false and sets
     * nodata() on failure.  A destroyed slab can be reopened over the same
     * file and returns identical bytes. */
    bool open_ro(const std::filesystem::path& path);

    MmapPageSlab(MmapPageSlab&& other) noexcept;
    MmapPageSlab& operator=(MmapPageSlab&& other) noexcept;
    MmapPageSlab(const MmapPageSlab&) = delete;
    MmapPageSlab& operator=(const MmapPageSlab&) = delete;

    bool valid() const noexcept { return base_ != nullptr; }
    NodataReason nodata() const noexcept { return nodata_; }
    /* "" when valid, otherwise "NODATA:<reason>". */
    std::string_view nodata_reason() const noexcept;
    std::string nodata_string() const;

    void* data() noexcept { return base_; }
    const void* data() const noexcept { return base_; }
    uint64_t size_bytes() const noexcept { return bytes_; }
    uint64_t page_bytes() const noexcept { return page_bytes_; }

    /* True when MADV_RANDOM was accepted for the whole mapping. */
    bool random_access_advised() const noexcept { return random_advised_; }

    /* MADV_DONTNEED over [offset, offset + len). Returns the number of bytes
     * released, or 0 when the slab is invalid, the range is out of bounds, or
     * the range is not page aligned. */
    uint64_t release(uint64_t offset, uint64_t len) noexcept;
    uint64_t release_all() noexcept { return release(0, bytes_); }

    /* Tile eviction for streaming readers: identical to release() and named
     * after the Plan 30 U07 contract.  Evicting a 32 KiB tile after it has been
     * consumed keeps RSS flat while the mapping stays constant. */
    uint64_t evict_range(uint64_t offset, uint64_t len) noexcept {
        return release(offset, len);
    }

    /* True when the slab is backed by a file (open_ro) rather than anonymous
     * memory. */
    bool file_backed() const noexcept { return file_backed_; }

    /* One getrusage(RUSAGE_SELF).ru_minflt sample (process-wide).  A streaming
     * reader samples it per tile; it is non-decreasing by construction. */
    uint64_t sample_minor_faults() const noexcept { return process_minor_faults(); }

    /* Fault every page in (one byte write per page) so it becomes resident.
     * The written pattern is deterministic: byte 0 of page i becomes i & 0x7F. */
    void touch_all() noexcept;

    Stats stats() const;

    /* Process-wide minor faults (getrusage(RUSAGE_SELF).ru_minflt); 0 when the
     * platform cannot report them. */
    static uint64_t process_minor_faults() noexcept;

  private:
    void reset() noexcept;
    void adopt(MmapPageSlab&& other) noexcept;

    void*        base_{nullptr};
    uint64_t     bytes_{0};
    uint64_t     page_bytes_{kSlabNominalPageBytes};
    NodataReason nodata_{NodataReason::None};
    bool         random_advised_{false};
    bool         file_backed_{false};
    uint64_t     minflt_at_map_{0};
    bool         minflt_at_map_valid_{false};
};

std::string_view nodata_reason_name(MmapPageSlab::NodataReason reason) noexcept;

/*
 * SlabPayloadStore - the cold tier for large payloads.
 *
 * A payload at or above the caller's threshold is appended to a slab file
 * under `root`; the caller keeps only the returned *descriptor* (a short
 * self-describing token) in its hot index.  Reading a descriptor maps the
 * slab file read-only with MADV_RANDOM, copies the range out, and verifies
 * the payload's SHA-256:
 *
 *   Ok          the bytes are returned and their digest matched
 *   Missing     the slab file or range is absent/truncated (NODATA:slab-missing)
 *   ShaMismatch the bytes are there but their digest differs (RED:slab-sha-mismatch)
 *   Malformed   the descriptor itself is not a descriptor this store wrote
 *
 * Touched pages are released with MADV_DONTNEED once `evict_budget_bytes` of
 * them have accumulated, so a streaming reader keeps RSS flat while the
 * mapping (and the file) stay constant.  `evict = false` is the cut-wire: pages
 * stay resident, so a differential run can prove the eviction is what bounds
 * RSS.  Descriptors are opaque to the caller; is_descriptor() tells it whether
 * a stored string was externalized.
 */
class SlabPayloadStore {
  public:
    enum class ReadStatus : uint8_t { Ok = 0, Missing, ShaMismatch, Malformed };

    struct Config {
        std::filesystem::path root;
        uint64_t evict_budget_bytes{16ull * 1024ull * 1024ull};
        bool     evict{true};
    };

    struct Stats {
        uint64_t written_bytes{0};
        uint64_t read_bytes{0};
        uint64_t evicted_bytes{0};
        uint64_t mapped_bytes{0};
        uint64_t resident_bytes{0};
        uint64_t minor_faults{0};
        bool     resident_measured{false};
    };

    explicit SlabPayloadStore(Config config);
    ~SlabPayloadStore();

    SlabPayloadStore(const SlabPayloadStore&) = delete;
    SlabPayloadStore& operator=(const SlabPayloadStore&) = delete;
    SlabPayloadStore(SlabPayloadStore&&) noexcept;
    SlabPayloadStore& operator=(SlabPayloadStore&&) noexcept;

    /* Appends `payload` to the slab file and returns its descriptor.  False
     * (with err set) when the file cannot be written; the caller must then
     * keep the payload inline, never lose it. */
    bool put(std::string_view payload, std::string& descriptor, std::string& err);

    /* Resolves a descriptor.  On failure `out` is a typed marker
     * (NODATA:slab-missing / RED:slab-sha-mismatch / RED:slab-malformed) and
     * `detail` says why; it is never silently empty. */
    ReadStatus get(std::string_view descriptor, std::string& out, std::string& detail) const;

    /* Releases every pending touched range now.  Returns bytes released. */
    uint64_t flush_evictions() const noexcept;

    Stats stats() const;

    const Config& config() const noexcept { return config_; }
    static bool is_descriptor(std::string_view value) noexcept;
    static std::string_view descriptor_prefix() noexcept;

  private:
    struct PendingEviction {
        std::string file;
        uint64_t    offset{0};
        uint64_t    length{0};
    };

    uint64_t page_bytes() const noexcept;
    MmapPageSlab* map_for(const std::string& file) const;

    Config config_;
    /* File name (relative to root) -> read-only mapping.  Mutable because a
     * read is logically const: it only faults pages of an existing file. */
    mutable std::map<std::string, MmapPageSlab> slabs_;
    mutable std::vector<PendingEviction>        pending_;
    mutable uint64_t                           pending_bytes_{0};
    uint64_t                                   written_bytes_{0};
    mutable uint64_t                           read_bytes_{0};
    mutable uint64_t                           evicted_bytes_{0};
    uint64_t                                   minflt_at_start_{0};
};

} // namespace cyber::memory
