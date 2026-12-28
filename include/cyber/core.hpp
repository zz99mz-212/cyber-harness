#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <mutex>
#include <string>
#include <string_view>

#ifndef NDEBUG
#include <bit>
#include <cstdio>
#include <cstdlib>
#endif

namespace cyber::core {

/* 64-byte aligned mmap zero-allocation cycle bump arena (Plan 03 §3) */
class BumpArena {
public:
    explicit BumpArena(size_t capacity_bytes = 32u * 1024u * 1024u);
    ~BumpArena();

    BumpArena(const BumpArena&) = delete;
    BumpArena& operator=(const BumpArena&) = delete;

    void* alloc(size_t bytes, size_t alignment = 64);
    void  reset() noexcept;

    size_t used() const noexcept { return offset_; }
    size_t capacity() const noexcept { return capacity_; }

private:
    uint8_t* base_ = nullptr;
    size_t   capacity_ = 0;
    size_t   offset_ = 0;
};

/* Monotonic Lamport logical clock */
class LamportClock {
public:
    explicit LamportClock(uint64_t init = 0) noexcept : seq_(init) {}
    uint64_t tick() noexcept { return seq_.fetch_add(1, std::memory_order_acq_rel) + 1; }
    uint64_t observe(uint64_t remote_seq) noexcept;
    uint64_t current() const noexcept { return seq_.load(std::memory_order_acquire); }
    void     reset(uint64_t v = 0) noexcept { seq_.store(v, std::memory_order_release); }

private:
    std::atomic<uint64_t> seq_;
};

/* Hardware SSE4.2 CRC32C with scalar parity twin */
uint32_t crc32c_hw(const void* data, size_t len, uint32_t seed = 0) noexcept;
uint32_t crc32c_scalar(const void* data, size_t len, uint32_t seed = 0) noexcept;

/* Scalar SHA-256 and 8-lane AVX2 batch SHA-256 (bit-identical parity) */
using Sha256Digest = std::array<uint8_t, 32>;

Sha256Digest sha256_scalar(const void* data, size_t len) noexcept;
void sha256_batch8_avx2(const uint8_t* const inputs[8],
                        const size_t lengths[8],
                        Sha256Digest out_digests[8]) noexcept;

std::string sha256_hex(const Sha256Digest& digest);
std::string sha256_hex(std::string_view data);

/* HMAC-SHA256 for Capability Airlock & MutationReceipt signing */
Sha256Digest hmac_sha256(std::string_view key, std::string_view msg) noexcept;
std::string  hmac_sha256_hex(std::string_view key, std::string_view msg);

/* Deterministic non-cryptographic hash and byte-encoding helpers (Plan 30
 * R19 foundation).  FNV-1a is only an in-run de-duplication / bucketing key;
 * the persisted identity of a record is always its SHA-256.  `seed` defaults
 * to the FNV offset basis, so fnv1a64(suffix, fnv1a64(prefix)) hashes the
 * concatenation. */
uint64_t fnv1a64(std::string_view data,
                 uint64_t seed = 0xcbf29ce484222325ULL) noexcept;

/* Lowercase hex encode / strict decode.  hex_to_bytes accepts either case,
 * rejects an odd length or a non-hex digit, and on failure clears `out` and
 * returns false. */
std::string to_hex(const void* data, size_t len);
std::string to_hex(std::string_view bytes);
std::string to_hex(const Sha256Digest& digest);
bool        hex_to_bytes(std::string_view hex, std::string& out);

/* Canonical length-prefixed SHA-256: every field is encoded as its 64-bit
 * big-endian length followed by the field bytes.  ("ab","c") and ("a","bc")
 * therefore cannot collide, and a different length framing yields a
 * different digest. */
Sha256Digest sha256_length_prefixed(std::initializer_list<std::string_view> fields);

/* Monotonic timestamp & ULID/hns_* generator */
uint64_t    now_ns() noexcept;
std::string generate_ulid();
std::string generate_hns_id();

/* Live RSS in MiB from /proc/self/status */
double get_process_rss_mib();

} // namespace cyber::core

/* ------------------------------------------------------------------------- */
/* Lock-order tracking (Plan 30 U15).                                        */
/*                                                                           */
/* In debug builds (NDEBUG unset) TrackedMutex maintains the classic lockdep  */
/* invariant: a process-wide directed graph of "lock H was held while lock A  */
/* was acquired" edges plus a per-thread held-lock stack. Acquiring a lock    */
/* that is reachable from the new lock (i.e. adding held -> new would close a */
/* cycle) aborts with exactly `RED:lock-order-inversion` BEFORE blocking, so  */
/* a real AB-BA inversion is reported instead of deadlocking.                 */
/*                                                                           */
/* In release builds (NDEBUG set) the type is a zero-overhead std::mutex      */
/* wrapper: no lock id, no graph, no thread-local state, identical layout.    */
/* ------------------------------------------------------------------------- */
namespace cyber::sync {

#ifndef NDEBUG

namespace detail {

inline constexpr uint32_t kTrackedMaxLocks = 64;
inline constexpr uint32_t kTrackedMaxDepth = 16;

struct TrackedGraph {
    std::mutex mu;
    uint64_t edges[kTrackedMaxLocks]{}; /* edges[i] bit j: i held while acquiring j */

    bool reachable(uint32_t from, uint32_t to) const noexcept {
        uint64_t visited = uint64_t{1} << from;
        uint32_t queue[kTrackedMaxLocks];
        size_t head = 0;
        size_t tail = 0;
        queue[tail++] = from;
        while (head < tail) {
            const uint32_t node = queue[head++];
            const uint64_t succ = edges[node];
            if (succ & (uint64_t{1} << to)) return true;
            uint64_t fresh = succ & ~visited;
            visited |= fresh;
            while (fresh != 0) {
                const uint32_t next = static_cast<uint32_t>(std::countr_zero(fresh));
                fresh &= fresh - 1;
                queue[tail++] = next;
            }
        }
        return false;
    }
};

inline TrackedGraph& tracked_graph() {
    static TrackedGraph graph;
    return graph;
}

inline thread_local uint32_t tracked_held[kTrackedMaxDepth]{};
inline thread_local uint32_t tracked_depth = 0;

[[noreturn]] inline void tracked_abort(const char* message) noexcept {
    std::fprintf(stderr, "%s\n", message);
    std::fflush(stderr);
    std::abort();
}

} // namespace detail

class TrackedMutex {
public:
    explicit TrackedMutex(uint32_t lock_id) noexcept : lock_id_(lock_id) {}

    TrackedMutex(const TrackedMutex&) = delete;
    TrackedMutex& operator=(const TrackedMutex&) = delete;

    void lock() {
        record_acquire(); /* before blocking: an inversion must abort, not deadlock */
        mu_.lock();
        detail::tracked_held[detail::tracked_depth++] = lock_id_;
    }

    bool try_lock() {
        if (!mu_.try_lock()) return false;
        record_acquire();
        detail::tracked_held[detail::tracked_depth++] = lock_id_;
        return true;
    }

    void unlock() noexcept {
        mu_.unlock();
        if (detail::tracked_depth == 0 ||
            detail::tracked_held[detail::tracked_depth - 1] != lock_id_) {
            detail::tracked_abort("RED:tracked-mutex-unlock-mismatch");
        }
        --detail::tracked_depth;
    }

private:
    void record_acquire() {
        if (lock_id_ >= detail::kTrackedMaxLocks) {
            detail::tracked_abort("RED:tracked-mutex-id-out-of-range");
        }
        if (detail::tracked_depth >= detail::kTrackedMaxDepth) {
            detail::tracked_abort("RED:tracked-mutex-depth-overflow");
        }
        detail::TrackedGraph& graph = detail::tracked_graph();
        std::lock_guard<std::mutex> guard(graph.mu);
        for (uint32_t i = 0; i < detail::tracked_depth; ++i) {
            const uint32_t held = detail::tracked_held[i];
            if (held == lock_id_ || graph.reachable(lock_id_, held)) {
                detail::tracked_abort("RED:lock-order-inversion");
            }
        }
        for (uint32_t i = 0; i < detail::tracked_depth; ++i) {
            graph.edges[detail::tracked_held[i]] |= (uint64_t{1} << lock_id_);
        }
    }

    std::mutex mu_;
    uint32_t lock_id_;
};

#else /* NDEBUG: zero-overhead pass-through */

class TrackedMutex {
public:
    explicit TrackedMutex(uint32_t lock_id = 0) noexcept { (void)lock_id; }

    TrackedMutex(const TrackedMutex&) = delete;
    TrackedMutex& operator=(const TrackedMutex&) = delete;

    void lock() noexcept { mu_.lock(); }
    bool try_lock() noexcept { return mu_.try_lock(); }
    void unlock() noexcept { mu_.unlock(); }

private:
    std::mutex mu_;
};

#endif /* NDEBUG */

} // namespace cyber::sync
