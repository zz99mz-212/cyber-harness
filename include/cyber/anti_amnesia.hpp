#pragma once

/*
 * U29 - Provenance-preserving memory GC and anti-amnesia lattice (Plan 31).
 * ========================================================================
 *
 * Long-horizon operation compacts SQLite/HNSW state.  A GC that treats every
 * row as equally evictable eventually drops a signed operator directive or a
 * previously refuted failure baseline, and the system silently re-learns the
 * same mistake ("Alzheimer's drift").  AntiAmnesiaLattice makes the retention
 * class explicit and the GC receipt falsifiable:
 *
 *   PinnedAxiom     never evictable - F01..F10, signed operator directives,
 *                   kill-lines.  `pin_axiom(text, receipt_sha)`.
 *   RefutedBaseline never evictable - a refuted hypothesis is compacted to its
 *                   canonical signature + witness SHA, never forgotten.
 *   VerifiedRecipe  evictable only after every transient trace is gone, and
 *                   oldest-first (utility decay).
 *   TransientTrace  safely evictable under disk/RAM pressure.
 *
 * The invariant is cryptographic, not a counter:
 *
 *   merkle_pinned_root_before == merkle_pinned_root_after
 *   pinned_verified_before    == pinned_verified_after
 *
 * The pinned root is a binary Merkle root over domain-separated leaves of
 * every PinnedAxiom and RefutedBaseline item (class, id, content SHA-256),
 * sorted for order independence, so dropping, mutating or re-classing one
 * pinned row changes the root.  A violated invariant is a typed
 * `RED:pinned-amnesia-violation`, never a silent pass, and the receipt names
 * the exact `missing_pinned_id`.
 *
 * `plan_evictions()` and `apply_evictions()` are separate on purpose: the cut
 * wire feeds `apply_evictions()` a plan with one pinned index injected and the
 * receipt must fail closed.  `run_gc(target)` is exactly
 * `apply_evictions(plan_evictions(target))`.
 *
 * `target_bytes` is the number of bytes to RECLAIM (not the post-GC size); the
 * eviction stops once `bytes_reclaimed >= target_bytes` or nothing evictable
 * is left.
 *
 * Cold archive: when `configure_cold_archive(dir)` has been called, every
 * VerifiedRecipe selected for eviction is serialized to a content file under
 * `dir` and recorded in the SQLite manifest `<dir>/cold_archive.db` BEFORE its
 * row is dropped.  If the archive write fails the row is kept (fail closed)
 * and `cold_archive_status` is `RED:cold-archive-failed`.  Without a
 * configured archive `cold_archived_count` stays 0 and the status is
 * `NODATA:no-cold-archive` rather than a fabricated archive count.
 * `rehydrate(id)` reads the archive back and re-derives the content SHA; a
 * mismatch (e.g. one flipped byte) is `RED:archive-sha-mismatch`, never a
 * silent accept.
 *
 * All SHA-256 goes through cyber::core::sha256_hex (core.hpp); no sibling
 * Merkle implementation is reused.
 */

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::memory {

enum class RetentionClass : uint8_t {
    PinnedAxiom     = 0,
    RefutedBaseline = 1,
    VerifiedRecipe  = 2,
    TransientTrace  = 3,
};

/* Non-evictable classes are exactly PinnedAxiom and RefutedBaseline. */
inline bool is_non_evictable(RetentionClass cls) noexcept {
    return cls == RetentionClass::PinnedAxiom || cls == RetentionClass::RefutedBaseline;
}

const char* retention_class_name(RetentionClass cls) noexcept;

struct MemoryItem {
    std::string    id;
    RetentionClass cls{RetentionClass::TransientTrace};
    /* Exact bytes folded into content_sha256 (the cold archive stores this). */
    std::string    content;
    std::string    content_sha256;
    uint64_t       byte_size{0};
    uint64_t       last_used_ns{0};
};

struct AntiAmnesiaGcReceipt {
    uint64_t pinned_verified_before{0};
    uint64_t pinned_verified_after{0};
    uint64_t bytes_reclaimed{0};
    /* Verified recipes archived before eviction (0 when no archive is wired). */
    uint64_t cold_archived_count{0};
    uint64_t evicted_transient{0};
    uint64_t evicted_verified{0};
    std::string merkle_pinned_root_before;
    std::string merkle_pinned_root_after;
    /* The exact pinned id lost by a violating plan (empty iff the invariant held). */
    std::string missing_pinned_id;
    /* "NODATA:no-cold-archive" | "OK" | "RED:cold-archive-failed" */
    std::string cold_archive_status;
    /* "GC_SAFE" | "RED:pinned-amnesia-violation" */
    std::string verdict;
};

/* Re-hydration from the cold archive. `status` is "OK" only when the stored
 * content still hashes to the SHA recorded at archive time. */
struct RehydrationResult {
    /* "OK" | "RED:archive-sha-mismatch" | "NODATA:..." */
    std::string status;
    std::string id;
    std::string content;
    std::string archived_sha256;
    std::string recomputed_sha256;
};

class AntiAmnesiaLattice {
public:
    static constexpr std::size_t kDefaultCapacity = 1u << 20;

    explicit AntiAmnesiaLattice(std::size_t capacity = kDefaultCapacity);

    /* Pin a signed operator directive. Returns its stable id, or a typed
     * "NODATA:..." id when text or receipt is empty. Idempotent. */
    std::string pin_axiom(std::string_view text, std::string_view receipt_sha256);

    /* Keep a refuted hypothesis forever (canonical signature + witness SHA). */
    std::string pin_refuted_baseline(std::string_view text,
                                    std::string_view witness_sha256);

    std::string add_verified_recipe(std::string_view text, uint64_t byte_size);
    std::string add_transient_trace(std::string_view text, uint64_t byte_size);

    /* Evict transient traces first, then oldest verified recipes, until at
     * least `target_bytes` have been reclaimed. Pinned/refuted are never
     * selected. */
    AntiAmnesiaGcReceipt run_gc(uint64_t target_bytes);

    /* Pure selection over the current store (indices, eviction order). */
    std::vector<std::size_t> plan_evictions(uint64_t target_bytes) const;

    /* Apply an arbitrary plan and audit the pinned invariant. A plan that
     * drops a pinned/refuted row yields RED:pinned-amnesia-violation. */
    AntiAmnesiaGcReceipt apply_evictions(const std::vector<std::size_t>& evict_indices);

    /* True iff every id is present and still PinnedAxiom/RefutedBaseline. */
    bool verify_pinned_recall(std::span<const std::string> pinned_ids) const;

    /* Wire a cold-archive sink: serialized content files plus an SQLite
     * manifest at `<dir>/cold_archive.db`. An empty dir disables it. Returns
     * false (and leaves the archive unset) when the manifest cannot be
     * created. */
    bool        configure_cold_archive(std::string_view dir);
    bool        has_cold_archive() const noexcept;
    std::string cold_archive_path() const;

    /* Read one archived item back, re-deriving its content SHA. */
    RehydrationResult rehydrate(std::string_view id) const;

    std::string merkle_pinned_root() const;
    uint64_t    pinned_verified_count() const;
    uint64_t    total_bytes() const;
    std::size_t size() const;
    std::size_t capacity() const;
    const std::vector<MemoryItem>& items() const;

private:
    std::string insert(RetentionClass cls, std::string_view text,
                       std::string_view provenance_sha, uint64_t byte_size);

    std::vector<MemoryItem> items_;
    std::size_t             capacity_;
    uint64_t                tick_{0};
    std::string             archive_dir_;
};

} // namespace cyber::memory
