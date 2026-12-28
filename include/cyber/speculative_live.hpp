#pragma once

// Speculative decoding live-engine seam (P2-SPEC2, owned module).
//
// This module is the opt-in policy / gate / rejection-sampling helper layer for
// live self-speculative decoding. It is DEFAULT OFF: resolve_env_config() only
// enables when CYBER_SPEC_LIVE_ENABLE=1 and every parsed field is valid,
// otherwise it fails closed (ok=false, enabled=false, typed reason).
//
// Nothing in the shared harness build or production call path activates this
// module implicitly; legacy defaults are unchanged.

#include <cstdint>
#include <string>
#include <vector>

namespace cyber::spec_live {

enum class DraftKind {
    None = 0,
    NgramSimple,   // prompt-lookup suffix n-gram -> m-gram
    NgramMapK,     // n-gram key -> last accepted m-gram (map)
    NgramMapK4V,   // n-gram key -> up to 4 m-gram values (map)
    NgramMod,      // rolling-hash n-gram pool
    NgramCache,    // context n-gram cache
    Random,        // control: uniform random draft tokens
    Mismatched,    // control: shifted-history mismatched draft
    Unconditional, // control: constant token draft ignoring context
};

const char * draft_kind_name(DraftKind kind);
bool         draft_kind_from_name(const std::string & name, DraftKind & out);

// Rollback capability of the engine context. Mirrors common_context_seq_rm_type.
enum class SeqRmMode {
    No   = 0, // no sequence removal (unsupported / no memory)
    Part = 1, // partial sequence removal supported (dense KV caches)
    Full = 2, // only full-sequence removal; needs state checkpoint/restore (hybrid/recurrent)
};

enum class GateDecision {
    Deny = 0,
    Allow,
    AllowWithCheckpoint,
};

struct LiveSpecConfig {
    bool      enabled          = false; // default OFF
    DraftKind kind             = DraftKind::None;
    uint32_t  draft_max        = 4;
    uint32_t  draft_min        = 0;
    uint32_t  ngram_n          = 3;
    uint32_t  ngram_m          = 4;
    uint32_t  ngram_min_hits   = 1;
    bool      adaptive         = false;
    uint32_t  adaptive_min     = 1;
    uint32_t  adaptive_max     = 8;
    uint32_t  adaptive_start   = 4;
    uint64_t  seed             = 0x9e3779b97f4a7c15ULL;
};

struct ConfigResolution {
    bool           ok      = false;
    bool           enabled = false;
    std::string    status; // "DISABLED" | "ENABLED" | "FAIL_CLOSED"
    std::string    reason; // typed reason / NODATA reason when denied
    LiveSpecConfig config;
};

bool validate_config(const LiveSpecConfig & cfg, std::string * reason = nullptr);

// Environment resolver. Default OFF. Requires CYBER_SPEC_LIVE_ENABLE=1.
// Optional: CYBER_SPEC_LIVE_KIND, _DRAFT_MAX, _DRAFT_MIN, _NGRAM_N, _NGRAM_M,
// _MIN_HITS, _ADAPTIVE, _ADAPTIVE_MIN, _ADAPTIVE_MAX, _ADAPTIVE_START, _SEED.
// Any malformed field or inconsistent config fails closed (ok=false).
ConfigResolution resolve_env_config();

// Engine gate: fail closed when speculation is disabled, kind is None, or the
// context cannot undo unaccepted draft tokens (Part supported directly; Full
// requires checkpoint save/restore support; No is refused).
GateDecision engine_gate(const LiveSpecConfig & cfg,
                         SeqRmMode seq_rm,
                         bool checkpoint_supported,
                         std::string * reason = nullptr);

// Adaptive draft-length AIMD policy (pure helper + state).
//   proposed == 0                    -> unchanged
//   accepted == proposed (full)      -> min(max_k, current + 1)
//   accepted == 0       (zero)       -> max(min_k, current / 2)
//   0 < accepted < proposed (part)   -> max(min_k, current - 1)
// Result is always clamped to [min_k, max_k].
uint32_t adaptive_next_k(uint32_t current,
                         uint32_t min_k,
                         uint32_t max_k,
                         uint32_t proposed,
                         uint32_t accepted);

struct AdaptiveState {
    uint32_t min_k     = 1;
    uint32_t max_k     = 8;
    uint32_t current_k = 4;
    uint64_t rounds             = 0;
    uint64_t full_accept_rounds = 0;
    uint64_t partial_rounds     = 0;
    uint64_t zero_accept_rounds = 0;

    explicit AdaptiveState(const LiveSpecConfig & cfg);
    void observe(uint32_t proposed, uint32_t accepted);
    uint32_t k() const { return current_k; }
};

struct ArmStats {
    uint64_t target_calls        = 0;
    uint64_t target_positions    = 0;
    uint64_t draft_tokens        = 0;
    uint64_t accepted_drafts     = 0;
    uint64_t full_accept_rounds  = 0;
    uint64_t partial_rounds      = 0;
    uint64_t zero_accept_rounds  = 0;
    uint64_t checkpoint_saves    = 0;
    uint64_t checkpoint_restores = 0;
    uint64_t redecode_tokens     = 0;
    uint64_t draft_empty_rounds  = 0;
};

double acceptance_rate(const ArmStats & stats);      // accepted_drafts / draft_tokens (0 if none)
double mean_accepted_length(const ArmStats & stats); // 1 + accepted_drafts / target_calls
double tokens_per_target_call(uint64_t tokens, const ArmStats & stats); // 0 if no calls
double speedup_ratio(double baseline_ms, double arm_ms); // baseline_ms / arm_ms; 0 if arm_ms <= 0

// Distribution / exact speculative rejection-sampling helpers.
// Probabilities are validated: non-empty, finite, non-negative, sum == 1 (1e-5).
bool validate_probs(const std::vector<double> & probs, std::string * reason = nullptr);

struct CategoricalCdf {
    std::vector<double> cdf; // size == probs.size(); last == 1.0
    double              sum = 0.0;
};

bool build_cdf(const std::vector<double> & probs, CategoricalCdf & out, std::string * reason = nullptr);

struct RejectionCdfs {
    CategoricalCdf q;        // proposal CDF
    CategoricalCdf residual; // CDF of normalized max(0, p - q)
    double         residual_mass = 0.0;
};

bool build_rejection_cdfs(const std::vector<double> & p,
                          const std::vector<double> & q,
                          RejectionCdfs & out,
                          std::string * reason = nullptr);

struct RejectionCounters {
    uint64_t draws          = 0;
    uint64_t accepted       = 0;
    uint64_t rejected       = 0;
    uint64_t residual_draws = 0;
};

// Deterministic uniform in [0,1) from 64-bit integer (53-bit precision).
double uniform_from_u64(uint64_t x);
uint32_t sample_cdf(const CategoricalCdf & cdf, double u);
// Exact speculative rejection sample from p using proposal q:
// draw x ~ q; accept with prob min(1, p(x)/q(x)); else draw from residual
// proportional to max(0, p - q). Returns token id and updates counters.
uint32_t rejection_sample(const std::vector<double> & p,
                          const std::vector<double> & q,
                          const RejectionCdfs & cdfs,
                          uint64_t u1,
                          uint64_t u2,
                          uint64_t u3,
                          RejectionCounters & counters);

// Diagnostics (return -1.0 / NaN-free sentinel on invalid input).
double tv_distance(const std::vector<double> & a, const std::vector<double> & b);
double max_bin_z(const std::vector<double> & probs,
                 const std::vector<uint64_t> & counts,
                 uint64_t n);

} // namespace cyber::spec_live
