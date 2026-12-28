#pragma once

#include "cyber/model_lab.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

/*
 * Prefix cache - provider-side prompt-prefix warmth.
 *
 * A provider bills (and a model re-reads) the leading part of a prompt every
 * time it is sent.  When the system prompt and the tool schema block are
 * byte-identical to an earlier request on the SAME provider/model, that lead
 * is already warm and only the suffix is new.  The cache records which
 * prefixes are warm:
 *
 *   PrefixKey = (provider, model, system_sha, tools_sha)
 *
 * system_sha / tools_sha are SHA-256 identities of the exact system text and
 * the exact tools block.  Token counts are ESTIMATES supplied by the caller
 * (the context manager's estimator) - the cache never invents them.
 *
 * Reuse is the longest common prefix of system+tools: a differing system
 * block reuses nothing; an equal system block with a differing tools block
 * reuses only the system tokens; an equal tools block reuses both.  Tools are
 * matched as one atomic block (a partial tool list has no stable identity).
 *
 * The cache is bounded: capacity (default 8) entries per store, least
 * recently used evicted first.  It persists to SQLite so warmth survives a
 * restart.  plan() is a pure read: it never mutates the LRU clock.
 */

namespace cyber::control {

struct PrefixKey {
    std::string provider;
    std::string model;
    std::string system_sha;
    std::string tools_sha;

    /* Canonical "provider|model|system_sha|tools_sha" identity.  Every
     * component is escaped ('\' -> "\\", '|' -> "\|"), so two distinct keys
     * can never produce the same identity string.  The store itself is keyed
     * by the four columns, never by this string. */
    std::string identity() const;
};

struct PrefixEntry {
    PrefixKey key;
    std::string prompt_sha;      /* prompt that last warmed this prefix */
    uint64_t    system_tokens = 0;
    uint64_t    tools_tokens  = 0;
    uint64_t    last_used     = 0; /* monotonic LRU clock, larger = warmer */
};

struct PrefixPlan {
    std::string provider;
    std::string model;
    std::string prompt_sha;
    uint64_t    reuse_tokens = 0;
    uint64_t    new_tokens   = 0;
    bool        hit         = false;
    /* "hit" / "NODATA:prefix-cold" / "NODATA:prompt-tokens-unknown". */
    std::string reason;

    /* reuse / (reuse + new); 0 when nothing is known. */
    double reuse_ratio() const;
};

/* Allocation-free projection of plan(): only the token accounting, no
 * strings. A hot compile path that already owns its PrefixKey uses this so a
 * prefix hit performs no C++ heap allocation. */
struct PrefixProbe {
    uint64_t reuse_tokens = 0;
    uint64_t new_tokens   = 0;
    bool     hit         = false;
};

/* Volatile-free prefix text: the value of every telemetry field that changes
 * each tick (age_ms, disk_free_gib, local_hour_24, active_slots, daemon_pid,
 * rss_mib, gpu_temp_c, wall_ts_iso) is masked in the three shapes the harness
 * emits: JSON member `"key": value`, `key=value` and `key: value`. Keys match
 * on word boundaries and the mask contains no volatile key, so stripping is
 * idempotent. Text that is already invalid is best-effort, never an error. */
std::string strip_prefix_volatile(std::string_view text);

/* In-place form: writes the volatile-free text into out, reusing out's
 * capacity. `out` must not alias `text`. This is the form a hot compile path
 * uses so a stable prefix does not allocate on every tick. */
void strip_prefix_volatile(std::string_view text, std::string& out);

/* PrefixCache identity of a T0 prefix: SHA-256 hex over the volatile-free
 * text. Two ticks that differ only in telemetry hash identically, so the
 * local prefix cache stays warm. */
std::string stable_prefix_sha256(std::string_view text);

/* SHA-256 hex of text that is ALREADY volatile-free (the output of
 * strip_prefix_volatile). Writes the 64 hex characters into out, reusing its
 * capacity, so a repeated identity costs no heap allocation once out has
 * grown. */
void stable_prefix_sha256_of_stripped(std::string_view stripped, std::string& out);

class PrefixCache {
public:
    PrefixCache();
    ~PrefixCache();
    PrefixCache(const PrefixCache&)            = delete;
    PrefixCache& operator=(const PrefixCache&) = delete;
    PrefixCache(PrefixCache&&) noexcept;
    PrefixCache& operator=(PrefixCache&&) noexcept;

    /* Opens (creating if needed) the SQLite store at path. */
    bool open(const std::string& path, std::string& err);
    void close();
    bool is_open() const;

    /* Bounded LRU size.  Shrinking evicts immediately.  Default 8. */
    void set_capacity(std::size_t capacity);
    std::size_t capacity() const;
    std::size_t size() const;

    /* Marks a prefix warm (insert or refresh).  prompt_sha is recorded as the
     * request that warmed it.  Returns false with err on a closed store. */
    bool warm(const PrefixKey& key,
              uint64_t         system_tokens,
              uint64_t         tools_tokens,
              const std::string& prompt_sha,
              std::string& err);

    /* Structured plan: longest common prefix of system+tools among entries
     * for key.provider / key.model.  prompt_tokens is the full prompt length;
     * new_tokens = prompt_tokens - reuse (clamped at 0).  When prompt_tokens
     * is 0 the new-token count is unknown and new_tokens stays 0 with
     * reason NODATA:prompt-tokens-unknown. */
    PrefixPlan plan(const PrefixKey& key, uint64_t prompt_tokens) const;

    /* plan() that promotes on a hit: the entry that supplied the reuse
     * becomes most recently used, so a later eviction spares it.  plan()
     * stays a pure read.  A miss promotes nothing.  Token accounting and
     * reason strings are exactly plan()'s. */
    PrefixPlan lookup(const PrefixKey& key, uint64_t prompt_tokens = 0);

    /* plan() without the string fields: longest system+tools reuse for
     * key.provider / key.model. Never mutates the LRU clock. */
    PrefixProbe probe(const PrefixKey& key, uint64_t prompt_tokens) const;

    /* Prompt-indexed plan: resolves prompt_sha to the entry that warmed it on
     * provider/model and delegates to the structured plan.  An unknown
     * prompt_sha is a cold miss (reuse 0, new = prompt_tokens). */
    PrefixPlan plan(const std::string& prompt_sha,
                    const std::string& provider,
                    const std::string& model,
                    uint64_t           prompt_tokens = 0) const;

    /* Entries, most recently used first, then identity ascending. */
    std::vector<PrefixEntry> entries() const;

    /* Total LRU evictions observed by this process (not persisted). */
    std::size_t evictions() const;

    /* KV-eviction backend policy (Plan 13 §5/§6).
     *
     * This store evicts with LRU, the classical matched control.  The request
     * is resolved through cyber::modellab::plan13_select_memory_backend():
     * SDM/Hopfield are retired and can never become the eviction mechanism
     * here, and forcing one returns the typed RED cut-wire with `selected`
     * left None (no advantage claim).  H2O is an admissible Plan 13 control on
     * paper but this store does not implement it, so asking for it is a typed
     * NODATA rather than LRU relabelled as H2O.  Default: LRU, so existing
     * behaviour is unchanged.
     *
     * The returned record is a value; set_eviction_backend() also retains it
     * for eviction_backend() when the store is open.  Before open() the
     * record is computed but not retained. */
    cyber::modellab::Plan13MemorySelection set_eviction_backend(
        cyber::modellab::Plan13MemoryBackend requested,
        bool force_frontier = false);
    cyber::modellab::Plan13MemorySelection eviction_backend() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace cyber::control
