#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace cyber::ctx_os {

struct ContextConfig {
    std::size_t zone_c_char_budget    = 8192;
    std::size_t default_page_in_top_k = 4;
};

struct LedgerEntry {
    uint64_t    entry_id    = 0;
    bool        is_dead_end = false;
    std::string text;
    std::string content_sha256;
};

struct ArchivedTurn {
    uint64_t                 turn_id        = 0;
    std::string              role;
    std::string              content;
    std::size_t              char_count     = 0;
    std::size_t              token_estimate = 0;
    std::string              content_sha256;
    std::vector<std::string> index_terms;
};

struct CompiledContextWindow {
    std::string           zone_a;
    std::string           zone_b;
    std::string           zone_c;
    std::string           paged_in_zone_d;
    std::string           combined_prompt;
    std::string           zone_a_sha256;
    bool                  kv_prefix_preserved  = false;
    bool                  zero_silent_drops    = false;
    bool                  integrity_ok         = false;
    bool                  budget_exceeded      = false;
    std::string           error;
    std::size_t           active_turn_count    = 0;
    std::size_t           spilled_turn_count   = 0;
    std::size_t           total_turn_count     = 0;
    std::size_t           zone_c_omitted_count = 0;
    std::vector<uint64_t> paged_in_turn_ids;
};

/* Deterministic ~4-chars-per-token estimate (0 for empty input). */
std::size_t estimate_tokens(std::size_t char_count) noexcept;

/* Deterministic, locale-independent extractor returning sorted unique index
 * terms (identifiers, symbols, numbers, paths, snake_case sub-tokens). */
std::vector<std::string> extract_index_terms(std::string_view text);

/* Non-truncating 4-Zone Context & Turn Operating System.
 *
 * - Zone A: seal-once immutable prefix (system instructions / laws / contract).
 *           Placed byte-identically at offset 0 of combined_prompt so KV
 *           prefix caching never drifts.
 * - Zone B: append-only SHA-256-verified ledger of pinned invariants and
 *           falsified dead-ends. Never silently evicted.
 * - Zone C: active verbatim working window bounded by zone_c_char_budget.
 * - Zone D: lossless indexed spill archive holding every evicted Zone C turn
 *           with exact bytes, SHA-256 seal, and deterministic inverted index.
 */
class ContextTurnOS {
public:
    explicit ContextTurnOS(ContextConfig config = {});

    const ContextConfig& config() const noexcept { return config_; }

    /* Seal-once immutable prefix. Returns false (fail-closed) with reason in
     * *err if Zone A is already sealed or if turns have already been appended. */
    bool set_zone_a_prefix(std::string prefix, std::string* err = nullptr);

    bool               is_zone_a_sealed() const noexcept { return zone_a_sealed_; }
    const std::string& zone_a_prefix() const noexcept { return zone_a_; }
    const std::string& zone_a_sha256() const noexcept { return zone_a_sha256_; }
    const std::string& kv_prefix_sha256() const noexcept { return zone_a_sha256_; }

    /* Append a SHA-256-verified invariant or falsified dead-end to Zone B.
     * Rejects empty text fail-closed. */
    bool add_zone_b_invariant(std::string text,
                              bool        is_dead_end = false,
                              std::string* err        = nullptr);

    const std::vector<LedgerEntry>& zone_b_entries() const noexcept { return zone_b_; }

    /* Append a verbatim turn to Zone C, losslessly spilling the oldest Zone C
     * turn(s) into Zone D whenever Zone C exceeds zone_c_char_budget.
     * Returns the assigned monotonic turn_id (starting at 0). */
    uint64_t append_turn(std::string role, std::string content);

    /* Render the 4-zone prompt window without silently truncating any zone or
     * turn. Zone A sits verbatim at offset 0 of combined_prompt. If
     * active_query is non-empty and budget remains, top-k verified Zone D
     * turns are paged in verbatim at the tail. */
    CompiledContextWindow compile_window(std::size_t        max_chars,
                                         const std::string& active_query = "") const;

    /* Page in one spilled turn from Zone D after verifying its exact
     * content_sha256, char_count, and token_estimate. Fails closed on tamper,
     * if the turn is still active in Zone C, or if it does not exist. */
    bool page_in_turn(uint64_t      turn_id,
                      ArchivedTurn* out,
                      std::string*  err = nullptr) const;

    /* Deterministic IDF-weighted lexical/symbol/identifier scoring against
     * Zone D index_terms with stable tie-breaking (score DESC, turn_id ASC). */
    std::vector<uint64_t> retrieve_spilled_turns(const std::string& query,
                                                 std::size_t        top_k) const;

    /* Verify Zone A SHA-256, every Zone B and Zone D/C SHA-256 seal, metadata
     * consistency, index term equality, contiguous turn IDs, and
     * active_turn_count + spilled_turn_count == total_turn_count. */
    bool verify_archive_integrity(std::string* err = nullptr) const;

    std::size_t active_turn_count() const noexcept { return zone_c_.size(); }
    std::size_t spilled_turn_count() const noexcept { return zone_d_.size(); }
    std::size_t total_turn_count() const noexcept { return total_turn_count_; }
    std::size_t zone_c_chars() const noexcept { return zone_c_chars_; }
    const std::deque<ArchivedTurn>& active_turns() const noexcept { return zone_c_; }

    /* Canonical JSON export/import using cyber::json (json_lite).
     * import_state_json fails closed on any parse error, schema mismatch,
     * unknown field, count discontinuity, index tamper, or SHA-256 mismatch,
     * leaving *this completely unmodified on failure. */
    std::string export_state_json() const;
    bool        import_state_json(std::string_view json_text,
                                  std::string*     err = nullptr);

private:
    void spill_oldest_zone_c_turn();
    void index_zone_d_record(std::size_t zone_d_idx);
    void rebuild_zone_d_index();

    ContextConfig config_{};

    bool        zone_a_sealed_ = false;
    std::string zone_a_;
    std::string zone_a_sha256_;

    uint64_t                 next_entry_id_ = 0;
    std::vector<LedgerEntry> zone_b_;

    uint64_t                 next_turn_id_     = 0;
    std::size_t              total_turn_count_ = 0;
    std::size_t              zone_c_chars_     = 0;
    std::deque<ArchivedTurn> zone_c_;

    std::vector<ArchivedTurn> zone_d_;
    std::unordered_map<uint64_t, std::size_t>              turn_id_to_zone_d_idx_;
    std::unordered_map<std::string, std::vector<std::size_t>> term_to_zone_d_indices_;
};

} // namespace cyber::ctx_os
