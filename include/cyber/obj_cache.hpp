#pragma once

/*
 * U21 - disk-bounded, content-addressed object cache, plus the W5 build/oracle
 * self-healing services (git-bisect driver and repeated-failure watchdog).
 * Plan 30 §8.5 L4.5.
 *
 * Cache identity is content, never a path or a timestamp:
 *
 *     key = SHA-256(compiler_identity || '\0' || flags || '\0' || preprocessed_TU)
 *
 * so a hit is only ever returned for byte-identical compiler input. Payloads
 * (a precompiled header, `oracle_harness_base.o`) live under
 * `/tmp/opencode/objcache/` as `<kind>/<key[0..1]>/<key>.bin` beside a
 * `<key>.meta` record. Every mutation is `tmp + fsync + rename` under an
 * exclusive `flock`, so a crash or a concurrent lane can never observe a torn
 * entry. A byte budget bounds the tree: least-recently-used entries are
 * evicted until the total payload size fits.
 *
 * W5 lives here because both halves are build/oracle-plane services:
 *   - GitBisectDriver runs a real `git bisect` inside a U01 shadow worktree
 *     (WorktreeSandboxManager) so the shared working tree is never touched;
 *   - AutonomousSelfHealWatchdog promotes `>= 3` identical FAILED errors
 *     within 1800 s into a `SELF-HEAL-ERR-<sha10>` repair signal.
 */

#include <cstdint>
#include <expected>
#include <filesystem>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::control {

/* ============================================================================
 * U21 - content-addressed object cache
 * ========================================================================== */

enum class ObjectKind : std::uint8_t { PrecompiledHeader = 0, OracleBaseObject };

const char* to_string(ObjectKind kind) noexcept;

/* The three inputs that define a compiled artifact. */
struct CacheKey {
    std::string compiler_identity; // e.g. "g++ 13.2.0" or a hash of the binary
    std::string flags;             // exact flag string, order preserved
    std::string preprocessed_tu;   // full preprocessed translation unit
};

/* SHA-256(compiler_identity || '\0' || flags || '\0' || preprocessed_tu), hex. */
std::string object_cache_key(const CacheKey& key);

struct CacheEntry {
    ObjectKind kind = ObjectKind::PrecompiledHeader;
    std::string key;
    std::filesystem::path path; // payload (.bin)
    std::uint64_t bytes = 0;
    std::uint64_t last_used_ns = 0;
    std::string metadata;
};

struct ObjCacheStats {
    std::uint64_t hits = 0;
    std::uint64_t misses = 0;
    std::uint64_t stores = 0;
    std::uint64_t evictions = 0;
    std::uint64_t bytes = 0;  // current payload bytes on disk
    std::uint64_t budget = 0; // configured byte budget
};

struct ObjCacheConfig {
    std::filesystem::path root = "/tmp/opencode/objcache";
    std::uint64_t byte_budget = 2ull * 1024 * 1024 * 1024; // 2 GiB
};

class ObjCache {
public:
    explicit ObjCache(ObjCacheConfig config = {});

    ObjCache(const ObjCache&) = delete;
    ObjCache& operator=(const ObjCache&) = delete;

    /* A hit refreshes the LRU stamp and returns the entry; a miss is counted
     * and returns nullopt. Never fabricates an entry from a partial file. */
    std::optional<CacheEntry> lookup(ObjectKind kind, std::string_view key);
    std::optional<std::string> lookup_bytes(ObjectKind kind, std::string_view key);

    /* Atomic store. Returns the entry, or a typed refusal:
     *   "EREJECT:invalid-key"                key is not 64 hex characters
     *   "EREJECT:payload-exceeds-budget"      payload was evicted immediately
     *   "EIO:<step>:<errno>"                  an OS write failed
     */
    std::expected<CacheEntry, std::string> store(ObjectKind kind, std::string_view key,
                                                std::string_view payload,
                                                std::string_view metadata = {});
    std::expected<CacheEntry, std::string> store_file(
        ObjectKind kind, std::string_view key, const std::filesystem::path& payload,
        std::string_view metadata = {});

    /* Evict least-recently-used entries until total payload bytes <= budget.
     * Returns the number of bytes reclaimed. */
    std::uint64_t evict_to_budget();

    std::uint64_t total_bytes() const;
    void clear();
    ObjCacheStats stats() const;
    void reset_stats();
    /* Entries sorted by (last_used_ns, kind, key) - oldest first. */
    std::vector<CacheEntry> entries() const;

    const ObjCacheConfig& config() const noexcept { return config_; }

    static bool valid_key(std::string_view key) noexcept;

private:
    std::filesystem::path kind_dir(ObjectKind kind) const;
    std::filesystem::path payload_path(ObjectKind kind, const std::string& key) const;
    std::filesystem::path meta_path(ObjectKind kind, const std::string& key) const;
    void touch_locked(ObjectKind kind, const std::string& key, CacheEntry& entry);
    std::uint64_t evict_locked();

    ObjCacheConfig config_;
    mutable ObjCacheStats stats_;
};

/* ============================================================================
 * W5 - repeated-failure watchdog
 * ========================================================================== */

struct SelfHealEvent {
    std::string code; // "SELF-HEAL-ERR-<sha10>"
    std::string error;
    std::uint32_t count = 0;
    std::uint64_t first_ns = 0;
    std::uint64_t last_ns = 0;
};

/* Promotes repeated identical failures into one repair signal.
 *
 * A bucket is keyed by the exact error text. The bucket expires when more than
 * `window_ns` (default 1800 s) separates the first and the latest occurrence;
 * the next occurrence then starts a fresh bucket. The event is returned
 * exactly once, on the observation that reaches the threshold (default 3),
 * and never before or after. A success clears every bucket.
 */
class AutonomousSelfHealWatchdog {
public:
    explicit AutonomousSelfHealWatchdog(std::uint32_t threshold = 3,
                                        std::uint64_t window_ns = 1800ull * 1000000000ull);

    std::optional<SelfHealEvent> observe_failure(std::string_view error, std::uint64_t now_ns);
    void observe_success();
    /* Deterministic code for an error: SELF-HEAL-ERR-<first 10 hex of SHA-256>. */
    static std::string error_code(std::string_view error);
    /* Buckets still inside their window at `now_ns`, sorted by error text. */
    std::vector<SelfHealEvent> active(std::uint64_t now_ns) const;
    std::uint32_t threshold() const noexcept { return threshold_; }
    std::uint64_t window_ns() const noexcept { return window_ns_; }

private:
    struct Bucket {
        std::uint64_t first_ns = 0;
        std::uint64_t last_ns = 0;
        std::uint32_t count = 0;
        bool fired = false;
    };
    std::uint32_t threshold_;
    std::uint64_t window_ns_;
    std::map<std::string, Bucket, std::less<>> buckets_;
};

/* ============================================================================
 * W5 - git bisect inside a U01 shadow worktree
 * ========================================================================== */

enum class BisectVerdict { Good, Bad, Skip };

struct BisectOutcome {
    bool found = false;
    std::string first_bad_commit;
    std::uint32_t steps = 0;
    std::vector<std::string> examined; // commits tested, in order
    std::string nodata_reason;         // typed absence when !found
};

/* Runs a real `git bisect` session inside a disposable WorktreeSandboxManager
 * worktree. The predicate receives (worktree path, commit sha) and decides
 * Good / Bad / Skip; `max_steps` bounds the search so a non-monotone predicate
 * cannot spin forever. The worktree is disposed and the bisect session reset
 * on every exit path. Nothing is ever executed in the caller's working tree.
 */
class GitBisectDriver {
public:
    explicit GitBisectDriver(
        std::filesystem::path repo_root,
        std::filesystem::path worktree_base = "/tmp/opencode/worktrees");

    using Predicate =
        std::function<BisectVerdict(const std::filesystem::path& worktree, std::string_view commit)>;

    BisectOutcome bisect(std::string_view good_commit, std::string_view bad_commit,
                         const Predicate& predicate, std::uint32_t max_steps = 64);

    const std::filesystem::path& repo_root() const noexcept { return repo_root_; }
    const std::filesystem::path& worktree_base() const noexcept { return worktree_base_; }

private:
    std::filesystem::path repo_root_;
    std::filesystem::path worktree_base_;
};

} // namespace cyber::control
