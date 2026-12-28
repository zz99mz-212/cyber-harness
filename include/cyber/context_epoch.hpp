#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

/*
 * Context Epoch (concept NH-03, clean-room C++23 reimplementation).
 *
 * The model-visible system context is treated as durable, versioned memory
 * rather than a mutable prompt string.  Each epoch records:
 *   - the identity (SHA-256) of the immutable baseline system context,
 *   - the identity (SHA-256) of the source snapshot it was rendered from,
 *   - the durable mid-conversation system messages admitted since the baseline,
 *   - a parent link and a chain digest that binds the whole record.
 *
 * The chain digest is H(parent_chain || canonical(epoch fields)), so a moved,
 * reordered or edited row is detectable.  Compaction keeps pinned epochs and
 * the most recent N epochs; it never drops a pinned epoch.
 *
 * Honesty note: baseline and snapshot are content-addressed by digest.  The
 * store reconstructs their identity and the exact ordered system messages;
 * it does not store or reconstruct the bytes behind the digests.
 */

namespace cyber::epoch {

struct EpochRecord {
    uint64_t epoch = 0;
    uint64_t parent = 0;
    std::string baseline_sha256;
    std::string snapshot_sha256;
    std::vector<std::string> system_messages;
    std::string notes;
    uint64_t created_ns = 0;
    std::string chain_sha256;
    bool pinned = false;
};

/*
 * Monotone crystal epoch (Plan 30 MEM-03 / REQ-30-45).
 *
 * The durable epoch is the lexicographically ordered pair (turn, cycle).  It is
 * held in ONE row and merged forward-only:
 *
 *     merged = max((local_turn, local_cycle), (durable_turn, durable_cycle))
 *
 * A lower local pair (a rewound clock, a stale process, a cycle counter going
 * backwards) never regresses the durable value.  It is rebased to the durable
 * maximum and exactly one CrystalRebase record is persisted.  The wall clock is
 * untrusted metadata (updated_ns / at_ns); it never decides the ordering.
 */
struct CrystalEpoch {
    uint64_t turn = 0;
    uint64_t cycle = 0;
    uint64_t rebase_count = 0;
    uint64_t updated_ns = 0;
    bool rebased = false;   /* set by advance_epoch when local < durable */
    std::string reason;     /* "CrystalRebase:..." when rebased */
};

/* One persisted rebase record (append-only audit trail). */
struct CrystalRebase {
    uint64_t seq = 0;
    uint64_t local_turn = 0;
    uint64_t local_cycle = 0;
    uint64_t durable_turn = 0;
    uint64_t durable_cycle = 0;
    uint64_t at_ns = 0;
    std::string reason;
    std::string sha256;
};

class ContextEpochStore {
public:
    ContextEpochStore();
    ~ContextEpochStore();
    ContextEpochStore(const ContextEpochStore&) = delete;
    ContextEpochStore& operator=(const ContextEpochStore&) = delete;
    ContextEpochStore(ContextEpochStore&&) noexcept;
    ContextEpochStore& operator=(ContextEpochStore&&) noexcept;

    /* Opens (creating if needed) the SQLite store at `path`. */
    bool open(const std::string& path, std::string& err);
    void close();
    bool is_open() const;

    /* Appends a child of `parent` (0 = genesis root).  The new epoch number is
     * parent + 1.  On failure returns 0 and sets `err`. */
    uint64_t append(uint64_t parent,
                    const std::string& baseline_sha256,
                    const std::string& snapshot_sha256,
                    const std::vector<std::string>& system_messages,
                    const std::string& notes,
                    std::string& err);

    /* Reconstructs the ordered model-visible context for `epoch`:
     *   out[0] = baseline_sha256
     *   out[1] = snapshot_sha256
     *   out[2..] = durable system messages in append order
     * Exact and deterministic for a fixed store. */
    bool reconstruct(uint64_t epoch, std::vector<std::string>* out, std::string& err) const;

    /* Deterministic structural diff of two epochs (baseline/snapshot changes
     * and message additions, removals and replacements). */
    bool diff(uint64_t a, uint64_t b, std::vector<std::string>* out) const;

    bool pin(uint64_t epoch);
    bool unpin(uint64_t epoch);

    /* Verifies every retained row: chain digest recomputation, parent
     * continuity and epoch ordering.  On failure sets `why` to the first bad
     * epoch and returns false. */
    bool verify(std::string* why) const;

    /* Retains pinned epochs plus the most recent `keep_last` epochs.  Returns
     * the number of rows deleted.  Never drops a pinned epoch. */
    std::size_t compact(std::size_t keep_last);

    bool get(uint64_t epoch, EpochRecord& out, std::string& err) const;
    std::vector<uint64_t> epoch_numbers() const;
    uint64_t head() const;
    std::size_t count() const;

    /* Advances the durable crystal epoch to max((local_turn, local_cycle),
     * durable).  A lower local pair is never accepted as a regression: the
     * durable value is kept, exactly one CrystalRebase record is written and
     * out.rebased is set with out.reason describing the rebase.  Returns false
     * (with err) only on storage errors. */
    bool advance_epoch(uint64_t local_turn, uint64_t local_cycle, uint64_t now_ns,
                       CrystalEpoch& out, std::string& err);

    /* Reads the durable crystal epoch (zeros when never advanced). */
    bool crystal_epoch(CrystalEpoch& out, std::string& err) const;

    /* Number of persisted CrystalRebase records. */
    std::size_t rebase_log_count() const;

    /* Reads a persisted rebase record by 0-based insertion order. */
    bool rebase_log_at(std::size_t index, CrystalRebase& out) const;

    /* Row count of the single-row epoch table; the bounded-memory invariant
     * is that it stays 1 no matter how many advances happen. */
    std::size_t crystal_row_count() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace cyber::epoch
