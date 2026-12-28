#pragma once

#include "cyber/prefix_cache.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

/*
 * Context Manager (ctxm) - real memory + long-context management.
 *
 * A repo (or a conversation) will always outgrow any model window, so context
 * is treated as a set of provenance-carrying segments that are ordered,
 * budgeted, truncated or dropped deterministically, and receipted. Nothing is
 * ever silently dropped: every input segment appears in the receipt as kept,
 * truncated or dropped with a reason.
 *
 * Windows are DYNAMIC and keyed per (provider, model) - never assumed for one
 * provider from another. A LimitRegistry holds the live table and can be
 * tuned, discovered into, saved and reloaded. Known rows:
 *
 *   subq / subq-savant-1.4   4,000,000 window, 32,768 reserve (documented)
 *   subq / subq-snap-1.3     whatever the provider reports (tuned/discovered)
 *   lmstudio / <model>      each model's own discovered window
 *   anything else           LimitsConfig policy default, NODATA:window-unknown
 *
 * LimitsConfig default_window_tokens = 131,072 is a POLICY DEFAULT labelled
 * MODEL, not a measurement of any provider. NODATA is still emitted when
 * neither configuration nor discovery supplied a window; the budget then uses
 * that policy default rather than a smaller hardcoded fallback.
 *
 * usable_budget(limit) = window - reserve (clamped at 0). high_water_tokens is
 * floor(usable * high_water_fraction) and is informational, not the assembly
 * ceiling.
 *
 * Token counts are ESTIMATES from a pluggable TokenEstimator. The default is
 * ceil(bytes / 4) + one token per line (a final partial line counts) - a
 * documented heuristic, not a vendor BPE tokenizer. A caller may supply a
 * measured estimator.
 */

namespace cyber::ctxm {

/* ---------------------------------------------------------------------------
 * Provider limits
 * ------------------------------------------------------------------------- */

/* Tunable policy. The 128k default is a POLICY DEFAULT (MODEL), not a
 * measurement. high_water_fraction is clamped to [0, 1] on use. */
struct LimitsConfig {
    uint64_t default_window_tokens = 131'072;
    uint64_t default_reserve_tokens = 8'192;
    double   high_water_fraction = 0.75;
};

struct ProviderLimit {
    std::string provider;
    std::string model;
    uint64_t    window_tokens = 0;
    uint64_t    reserve_tokens = 0;
    /* floor((window - reserve) * high_water_fraction). Informational. */
    uint64_t    high_water_tokens = 0;
    /* Typed absence. Empty when the window is known; otherwise e.g.
     * "NODATA:window-unknown" or "NODATA:reserve-exceeds-window". The limit
     * still carries the policy-default budget. */
    std::string nodata_reason;
};

/* window - reserve, clamped at 0. */
uint64_t usable_budget(const ProviderLimit& limit) noexcept;

/* ---------------------------------------------------------------------------
 * BrainFog window partition
 * ---------------------------------------------------------------------------
 *
 * The output reserve and the prompt-side budget of a model window W:
 *
 *   output_reserve = clamp(W / 8, 1024, 65536)
 *   usable         = W - output_reserve   (W / 2 when reserve >= W)
 *
 * At W = 8,192 that is a 1,024-token reserve and 7,168 usable tokens; at
 * W = 4,000,000 it is 65,536 and 3,934,464. Both are pure and total.
 *
 * The full partition (hot/warm shares, cold citation slots, small-window
 * scaling) is computed inside context_manager.cpp; these two scalar
 * projections are what a dispatch site consumes.
 */

/* clamp(W / 8, 1024, 65536). */
uint64_t brainfog_output_reserve(uint32_t window) noexcept;

/* W - reserve, or W / 2 when the reserve would consume the window. Never
 * exceeds W. */
uint64_t brainfog_usable_tokens(uint32_t window) noexcept;

/* ---------------------------------------------------------------------------
 * Live limit registry
 * ---------------------------------------------------------------------------
 *
 * Thread-safe (a mutex guards the table). Keyed by (provider, model), so two
 * models under the same provider keep independent limits. A change takes
 * effect on the next ContextManager::assemble() call.
 */
class LimitRegistry {
public:
    explicit LimitRegistry(LimitsConfig config = {});

    /* Copy of the current policy. */
    LimitsConfig config() const;
    void         set_config(LimitsConfig config);

    /* Explicit live tuning. window/reserve are stored as given; a reserve
     * that consumes the window yields usable_budget 0 with a typed NODATA
     * rather than a silent zero. */
    void set_limit(const std::string& provider, const std::string& model,
                   uint64_t window, uint64_t reserve);

    /* Discovery hook. The LM Studio client (or any provider adapter) can
     * report its model window from model metadata/config and feed it here.
     * Rejects 0 and an empty provider with a typed error. The reserve already
     * configured for that (provider, model) is kept, else the policy default
     * is used. Returns true on acceptance. */
    bool apply_discovered_window(const std::string& provider,
                                 const std::string& model,
                                 uint64_t window,
                                 std::string* err);

    /* Resolves one (provider, model) row. */
    ProviderLimit limit(const std::string& provider, const std::string& model) const;
    uint64_t       usable_budget(const std::string& provider, const std::string& model) const;

    /* Canonical, deterministically ordered persistence of explicitly
     * configured rows (TSV with a version header). Loading merges the file
     * over the defaults; unlisted rows keep their default/builtin limits. */
    bool save_limits(const std::string& path, std::string* err) const;
    bool load_limits(const std::string& path, std::string* err);

    /* Records a resolved row as-is (used by the ProviderLimit constructor).
     * A row carrying NODATA stays unknown until discovered or tuned. */
    void seed(const ProviderLimit& limit);

    size_t size() const;

private:
    struct Entry {
        uint64_t window = 0;
        uint64_t reserve = 0;
        bool     known = false;
    };

    ProviderLimit resolve_locked(const std::string& provider,
                                 const std::string& model) const;

    mutable std::mutex                                    mutex_;
    LimitsConfig                                          config_;
    std::map<std::pair<std::string, std::string>, Entry>   entries_;
};

/* Convenience rows built from a LimitsConfig. */
ProviderLimit subq_limit(std::string model = "subq-savant-1.4",
                         LimitsConfig config = {});
ProviderLimit lmstudio_limit(uint64_t discovered_window,
                             std::string model = {},
                             LimitsConfig config = {});
ProviderLimit unknown_provider_limit(std::string provider,
                                     std::string model = {},
                                     LimitsConfig config = {});

/* ---------------------------------------------------------------------------
 * Segments
 * ------------------------------------------------------------------------- */

/* Kinds are listed in assembly precedence order (System first). Count is the
 * sentinel, never a real kind. */
enum class SegmentKind : uint8_t {
    System = 0,
    Tools,
    Task,
    Plan,
    FileExcerpt,
    SymbolContext,
    History,
    Evidence,
    Summary,
    Count,
};

const char* segment_kind_name(SegmentKind kind) noexcept;

struct Segment {
    SegmentKind kind = SegmentKind::Task;
    std::string id;       /* unique within a ContextManager */
    std::string text;
    /* Measured token cost. 0 means "estimate from text on add()". */
    uint64_t    tokens = 0;
    /* Larger is more important within a kind. */
    int         priority = 0;
    /* Larger is more recent; used to keep the newest history on compaction. */
    uint64_t    recency = 0;
    bool        pinned = false;
    /* Content address, filled by add() from the text. */
    std::string sha256;
};

/* ---------------------------------------------------------------------------
 * Estimators and summaries
 * ------------------------------------------------------------------------- */

using TokenEstimator = std::function<uint64_t(std::string_view)>;
using Summarizer     = std::function<std::string(const std::string&)>;

/* Default estimate: ceil(bytes / 4) + one token per line (a final partial
 * line counts as a line). Deterministic; documented as an estimate. */
uint64_t default_token_estimate(std::string_view text) noexcept;

/* ---------------------------------------------------------------------------
 * Deterministic observation masking
 * ---------------------------------------------------------------------------
 *
 * Long tool observations degrade reasoning ("context rot"), but ordinary
 * head+tail truncation silently deletes exactly the lines that matter: a
 * compiler diagnostic, a warning, a file path, a diff hunk or an exit code
 * can sit in the middle of a 50k-line log. mask_observation() is a pure,
 * deterministic projection that:
 *
 *   - prefixes every retained line with its 1-based original line number,
 *   - keeps headers (first/last context lines and section headers),
 *   - keeps every error/warning line, file path, diff hunk header, changed
 *     diff line and exit-code line,
 *   - elides runs of ordinary body lines with an explicit
 *     "... N lines elided ..." counter.
 *
 * The receipt carries byte counts, the saving percentage, per-class
 * preservation counts and the SHA-256 of the masked output. `exact` is the
 * result of observation_mask_preserves(): every protected line of the input
 * must survive byte-for-byte (with its line number) in the output; `missing`
 * lists any that did not. This is a lossless-with-respect-to-signal
 * projection, not a tokenizer and not a model call.
 */
struct ObservationMaskOptions {
    /* Lines always kept at the start and end of the observation. */
    uint32_t keep_head_lines = 4;
    uint32_t keep_tail_lines = 4;
    /* A run of unprotected lines at most this long is kept verbatim; longer
     * runs are replaced by one elision marker. */
    uint32_t max_context_run = 2;
};

struct ObservationMaskPreserved {
    uint32_t headers    = 0;
    uint32_t errors     = 0;
    uint32_t warnings   = 0;
    uint32_t paths      = 0;
    uint32_t hunks      = 0;
    uint32_t exit_codes = 0;
    /* Retained lines whose original line number is present in the mask. */
    uint32_t line_numbers = 0;
};

struct ObservationMaskReceipt {
    uint64_t input_bytes  = 0;
    uint64_t output_bytes = 0;
    double   saved_pct    = 0.0;
    ObservationMaskPreserved preserved;
    /* SHA-256 of the masked bytes. */
    std::string sha256;
    bool        exact = false;
    /* "line N: <content>" for every protected line that did not survive. */
    std::vector<std::string> missing;
};

/* Masks one observation. Always writes the canonical mask to `masked`
 * (lines end with '\n'). The receipt's `exact` says whether every protected
 * line survived; a caller that needs a hard guarantee must test it. */
ObservationMaskReceipt mask_observation(std::string_view input,
                                        const ObservationMaskOptions& options,
                                        std::string& masked);

/* Exact preservation check used by the receipt. When `expected` is non-null
 * it receives the protected counts found in the input; `missing` receives one
 * entry per protected line that is absent (content or line number) from
 * `masked`. Returns missing.empty(). */
bool observation_mask_preserves(std::string_view input,
                                std::string_view masked,
                                ObservationMaskPreserved* expected,
                                std::vector<std::string>* missing);

/* ---------------------------------------------------------------------------
 * Assembly
 * ------------------------------------------------------------------------- */

struct AssembleOptions {
    std::string separator = "\n\n";
    /* When true a segment that does not fit is truncated (head + tail + an
     * explicit marker) instead of dropped. */
    bool        truncate_to_fit = true;
    /* Fraction of the remaining budget a non-pinned truncated segment may
     * use; the rest is left for lower-priority segments. Pinned segments may
     * use the whole remaining budget. Clamped to [0, 1]. */
    double      truncate_fraction = 0.5;
    /* A truncation target below this many tokens is not worth a marker: the
     * segment is dropped with a reason instead. */
    uint64_t    min_truncated_tokens = 16;
    /* Try the structured observation mask before head+tail truncation for
     * Tools segments. Default on: the mask is exact for protected lines and
     * is only used when it both fits the room and is smaller than the input;
     * otherwise the ordinary truncation path runs unchanged. */
    bool        mask_observations = true;
    ObservationMaskOptions mask_options;
};

/* Result of compiling the T0 system/MAG prefix through a PrefixCache.
 *
 * The identity is SHA-256 over the VOLATILE-FREE prefix, so two ticks whose
 * only difference is telemetry keep the same key and the KV prefix stays
 * warm. stable_prefix_sha256 views this manager's reusable scratch: valid
 * until the next compile_prefix() call on the same manager. The type is plain
 * data plus views, so a prefix hit allocates nothing. */
struct CompiledPrefix {
    std::string_view stable_prefix_sha256;
    uint64_t    cached_prefix_tokens = 0;
    uint64_t    prompt_tokens        = 0;
    uint64_t    new_tokens           = 0;
    bool        hit                 = false;
    bool        warmed              = false;
    /* "hit", "NODATA:prefix-cold", "NODATA:prefix-cache-unwired", ... */
    const char* reason              = "NODATA:prefix-cache-unwired";
};

/* ---------------------------------------------------------------------------
 * Wave 2 Lane 2B: 3-Zone Prompt Compiler, ChatInject Defense,
 * Per-Model MaskingPolicy, ObservationPtrStore, and harness2 Tripwires
 * ------------------------------------------------------------------------- */

enum class ZoneType : uint8_t {
    PinnedPrefix  = 0, /* Zone A: immutable prefix across turns */
    WorkingSpine  = 1, /* Zone B: ReCAP parent plan stack + spine segments */
    DynamicSuffix = 2, /* Zone C: U-curve salience ordering strictly inside C */
};

const char* zone_type_name(ZoneType z) noexcept;

enum class SegmentChannel : uint8_t {
    SignedPolicy         = 0, /* trusted */
    WorkspaceKG          = 1, /* untrusted */
    BiTemporalEpisodic   = 2, /* untrusted */
    WebEvidence          = 3, /* untrusted */
    ToolOutput           = 4, /* untrusted */
    ParametricHypothesis = 5, /* untrusted */
};

const char* segment_channel_name(SegmentChannel ch) noexcept;
bool segment_channel_is_trusted(SegmentChannel ch) noexcept;

enum class MaskingPolicy : uint8_t {
    Raw       = 0,
    AgeMask   = 1,
    ValueMask = 2,
};

const char* masking_policy_name(MaskingPolicy p) noexcept;

struct PlanStackFrame {
    std::string frame_id;
    std::string goal;
    std::string status;
    uint32_t    depth = 0;
};

struct ZoneSegment {
    ZoneType       zone    = ZoneType::DynamicSuffix;
    SegmentChannel channel = SegmentChannel::ToolOutput;
    std::string    id;
    std::string    text;
    double         salience     = 0.0;
    uint64_t       recency      = 0;
    uint64_t       timestamp_ns = 0;
    std::string    mask_value_placeholder;
};

struct ObservationBlob {
    std::string chunk_id;
    std::string sha256;
    std::string raw_blob;
    uint64_t    bytes        = 0;
    uint64_t    timestamp_ns = 0;
};

/* Thread-safe pointer-addressable raw observation store (chunk_id -> SHA-256
 * + raw blob + bytes). Dereferencing verifies SHA-256 integrity. */
class ObservationPtrStore {
public:
    std::string store(std::string_view chunk_id,
                      std::string_view raw_blob,
                      uint64_t timestamp_ns = 0);
    bool deref(std::string_view chunk_id, ObservationBlob& out) const;
    bool contains(std::string_view chunk_id) const;
    size_t size() const;
    void clear();

private:
    mutable std::mutex                      mutex_;
    std::map<std::string, ObservationBlob>  blobs_;
};

struct ProjectedView {
    std::vector<ZoneSegment> segments;
    MaskingPolicy            applied_policy = MaskingPolicy::Raw;
    size_t                   masked_count   = 0;
    std::vector<std::string> ptr_refs;
};

struct CompiledThreeZonePrompt {
    std::string              zone_a_pinned_prefix;
    std::string              zone_b_working_spine;
    std::string              zone_c_dynamic_suffix;
    std::string              full_prompt;
    std::string              prefix_sha256;
    std::string              spine_sha256;
    std::string              suffix_sha256;
    std::string              session_nonce;
    std::vector<std::string> zone_c_order;
    bool                     zone_a_immutable_ok = false;
    bool                     tripwire_ok         = false;
    std::string              error;
    uint32_t                 overflow_segments_masked = 0;
    bool                     any_truncated = false;
};

struct TripwireResult {
    bool        ok = true;
    std::string code;
    std::string match;
    std::string detail;
};

/* ChatInject defense helpers. */
std::string generate_session_nonce(std::string_view seed = {});
std::string neutralize_chat_delimiters(std::string_view payload,
                                       std::string_view nonce = {});
std::string wrap_channel_segment(SegmentChannel channel,
                                 std::string_view payload,
                                 std::string_view nonce);

/* harness2 grader-verdict tripwire & prompt-leak ban (fail-closed). */
TripwireResult assert_no_grader_verdicts(std::string_view prompt_text);
TripwireResult assert_no_leak_paths(std::string_view prompt_text);

/* Fortress Vault Secret Isolation: detects policy-declared confidential
 * literals and structured API key shapes, replacing every occurrence across
 * trusted policy and untrusted text with opaque deterministic handles
 * ([VAULT_SECRET_0], [VAULT_SECRET_1], ...). */
struct VaultSecretEntry {
    std::string handle;
    std::string original;
    std::string reason;
};

struct VaultRedactionResult {
    std::string                   redacted_text;
    std::string                   redacted_untrusted;
    std::vector<VaultSecretEntry> entries;
    bool                          any_redacted = false;
};

VaultRedactionResult redact_policy_secrets(std::string_view trusted_policy,
                                           std::string_view untrusted_text = {});

/* Restores opaque [VAULT_SECRET_N] handles back to originals ONLY when
 * explicitly authorized by the operator plane. Defaults to false (fail-closed:
 * never restores into untrusted outputs). */
std::string restore_vault_handles(std::string_view text,
                                  const std::vector<VaultSecretEntry>& entries,
                                  bool operator_authorized = false);

/* Ordering policy (deterministic):
 *   1. pinned segments first,
 *   2. then by kind precedence System > Tools > Task > Plan > SymbolContext >
 *      FileExcerpt > Evidence > History > Summary,
 *   3. then higher priority,
 *   4. then higher recency,
 *   5. then id (total tie-break).
 */
class ContextManager {
public:
    /* Compatibility constructor: seeds the registry row for limit.provider /
     * limit.model and uses a private registry. */
    explicit ContextManager(ProviderLimit limit, TokenEstimator estimator = {});

    /* Per-model manager. registry may be shared between managers; a null
     * registry creates a private one with the default LimitsConfig. */
    ContextManager(std::string provider, std::string model,
                   std::shared_ptr<LimitRegistry> registry = {},
                   TokenEstimator estimator = {});

    const std::string& provider() const noexcept { return provider_; }
    const std::string& model() const noexcept { return model_; }
    std::shared_ptr<LimitRegistry> limits_registry() const noexcept { return registry_; }

    /* Live tuning forwards to the shared registry; the next assemble() sees
     * the change. */
    void set_limit(const std::string& provider, const std::string& model,
                   uint64_t window, uint64_t reserve);
    bool apply_discovered_window(const std::string& provider,
                                 const std::string& model,
                                 uint64_t window,
                                 std::string* err);
    ProviderLimit limit(const std::string& provider, const std::string& model) const;
    uint64_t usable_budget(const std::string& provider, const std::string& model) const;
    bool save_limits(const std::string& path, std::string* err) const;
    bool load_limits(const std::string& path, std::string* err);

    /* Prefix cache consulted by assemble()'s T0 compile step. */
    void set_prefix_cache(std::shared_ptr<cyber::control::PrefixCache> cache);
    std::shared_ptr<cyber::control::PrefixCache> prefix_cache() const noexcept {
        return prefix_cache_;
    }

    /* Compiles the T0 system/MAG prefix against `cache`:
     *   1. strip every PREFIX_VOLATILE_KEYS value from the system text,
     *   2. stable_prefix_sha256 = SHA-256 of the stripped bytes,
     *   3. look the (provider, model, system_sha, tools_sha) key up; a hit
     *      reports cached_prefix_tokens,
     *   4. a miss warms the entry.
     * Volatile content is never hashed or cached. The buffers are members, so
     * a hit after the first tick does no heap allocation. */
    CompiledPrefix compile_prefix(cyber::control::PrefixCache& cache,
                                  std::string_view system_prefix,
                                  std::string_view tools_block,
                                  uint64_t prompt_tokens) const;

    /* Same, against the cache wired by set_prefix_cache(); typed NODATA when
     * no cache is wired. */
    CompiledPrefix compile_prefix(std::string_view system_prefix,
                                  std::string_view tools_block,
                                  uint64_t prompt_tokens) const;

    /* Adds a segment. Returns false for an empty id or a duplicate id. Fills
     * tokens (when 0) and sha256 from the text. */
    bool add(Segment segment);

    /* Assembles the ordered prompt text under usable_budget of the current
     * (provider, model) row. Never exceeds the budget. On a pinned overflow
     * sets *err (when non-null) to a typed NODATA reason. Records the receipt
     * for receipt()/evicted(). */
    std::string assemble(AssembleOptions options, std::string* err) const;

    /* JSON receipt of the most recent assemble(): every input segment with
     * status kept|truncated|dropped, reason, tokens before/after, plus budget,
     * used, headroom and provider fields. */
    std::string receipt() const;

    /* Merges the oldest unpinned History segments (keeping the keep_recent
     * most recent) into one Summary segment produced by summarize(). Existing
     * Summaries are folded in so history is represented by exactly one
     * Summary. Returns false when nothing was merged or the summary is empty.
     */
    bool compact_history(uint64_t keep_recent, Summarizer summarize);

    bool pin(std::string_view id);
    bool unpin(std::string_view id);

    /* Segments dropped (not truncated) by the most recent assemble(). */
    size_t evicted() const noexcept { return last_evicted_; }

    size_t size() const noexcept { return segments_.size(); }
    const Segment* find(std::string_view id) const;
    /* Sum of the stored token cost of every segment. */
    uint64_t total_tokens() const noexcept;

    /* ---- Wave 2 Lane 2B: 3-zone compiler, ChatInject defense, masking, tripwires ---- */

    /* Per-model MaskingPolicy (defaults to Raw when unconfigured). */
    void set_masking_policy(const std::string& provider, const std::string& model,
                            MaskingPolicy policy);
    MaskingPolicy masking_policy(const std::string& provider,
                                 const std::string& model) const;

    /* Optional Fortress Vault secret isolation applied inside
     * compile_three_zone_prompt() without altering its signature. */
    void set_vault_redaction(bool enabled);
    bool vault_redaction() const noexcept;
    std::vector<VaultSecretEntry> last_vault_entries() const;

    /* Pointer-addressable raw observation store (never discards raw bytes). */
    ObservationPtrStore& observation_store() noexcept { return obs_store_; }
    const ObservationPtrStore& observation_store() const noexcept { return obs_store_; }

    /* Non-destructive view projection under `policy`. Raw ToolOutput blobs are
     * persisted into obs_store_ before any masking stub is emitted. */
    ProjectedView project_view(const std::vector<ZoneSegment>& input,
                               MaskingPolicy policy,
                               uint64_t now_ns = 0,
                               uint64_t max_age_ns = 0) const;

    /* Compiles a strict 3-zone prompt:
     *   Zone A (PinnedPrefix): immutable prefix; SHA-256 checked against
     *     `expected_prefix_sha256` when non-empty (fails closed on drift).
     *   Zone B (WorkingSpine): ReCAP parent plan stack frames + spine segments.
     *   Zone C (DynamicSuffix): U-curve salience ordering strictly inside Zone C.
     * Untrusted channels are nonce-delimited and delimiter-neutralized.
     * Grader-verdict and leak-path tripwires fail closed. */
    CompiledThreeZonePrompt compile_three_zone_prompt(
        const std::vector<ZoneSegment>& segments,
        const std::vector<PlanStackFrame>& recap_stack,
        std::string_view expected_prefix_sha256 = {},
        std::string_view session_nonce = {},
        uint64_t now_ns = 0,
        uint64_t max_age_ns = 0,
        bool compact_mode = false,
        uint32_t model_context_window = 0) const;

private:
    uint64_t estimate(std::string_view text) const;

    std::string                   provider_;
    std::string                   model_;
    std::shared_ptr<LimitRegistry> registry_;
    TokenEstimator                estimator_;
    std::vector<Segment>          segments_;
    mutable std::string           last_receipt_ = "{\"nodata\":\"NODATA:no-assembly-yet\"}";
    mutable size_t                last_evicted_ = 0;

    std::shared_ptr<cyber::control::PrefixCache> prefix_cache_;
    /* Reusable scratch for compile_prefix(): a prefix hit reuses every buffer
     * (the stable bytes, the identity, the key fields) instead of allocating. */
    mutable std::string            prefix_system_scratch_;
    mutable std::string            prefix_tools_scratch_;
    mutable std::string            prefix_stripped_;
    mutable std::string            prefix_sha_;
    mutable std::string            prefix_tools_sha_;
    mutable std::string            prefix_last_tools_raw_;
    mutable cyber::control::PrefixKey prefix_key_;

    mutable std::mutex             masking_mutex_;
    std::map<std::pair<std::string, std::string>, MaskingPolicy> masking_policies_;
    bool                           vault_redaction_ = false;
    mutable std::vector<VaultSecretEntry> last_vault_entries_;
    mutable ObservationPtrStore    obs_store_;
};

} // namespace cyber::ctxm
