#pragma once

#include <charconv>
#include <cmath>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#include "cyber/adaptive_granularity.hpp"
#include "cyber/cognitive.hpp"
#include "cyber/control.hpp"
#include "cyber/core.hpp"
#include "cyber/fleet.hpp"
#include "cyber/fortress.hpp"
#include "cyber/harness_abi.h"
#include "cyber/kg.hpp"
#include "cyber/subq_client.hpp"
#include "cyber/lmstudio.hpp"
#include "cyber/metrology.hpp"
#include "cyber/phase_scheduler.hpp"
#include "cyber/project_adapter.hpp"
#include "cyber/receipt_v3.hpp"
#include "cyber/sandbox.hpp"
#include "cyber/seal_repair.hpp"
#include "cyber/storage.hpp"

namespace cyber::pipeline {

/* ============================================================================
 * 1. Canonical Plan 11 Receipt Schema (cyber.receipt.v3) & SHA-Chained Emitter
 * ============================================================================ */

/* One schema name in the tree: Plan 11 §2 receipt.v3. A v2 document is never
 * silently relabelled; validate_receipt_v3 refuses it. */
inline constexpr std::string_view kReceiptSchema = "cyber.receipt.v3";

struct ReceiptMetric {
    std::string           metric;
    std::string           unit;
    std::optional<double> stat;
    uint64_t              n = 0;
    std::optional<double> ci_lo;
    std::optional<double> ci_hi;
    double                mde = 0.0;
    std::string           state = "NODATA:unbuilt";
};

struct ReceiptV2 {
    std::string                schema = std::string(kReceiptSchema);
    std::string                receipt_id;           /* "RCP-<16hex>" */
    uint64_t                   lamport_seq = 0;
    std::string                project_id;           /* from .cyber/project.toml */
    std::string                git_rev;              /* 40-hex HEAD */
    std::string                hns_id;               /* "hns_<26-char ULID>" */
    std::string                phase;                /* "P0".."P6" */
    std::string                producer_plane;
    std::string                judge_plane;
    std::string                producer_sha256;      /* 64-hex binary/artifact SHA */
    std::string                verdict = "NODATA:not-yet-executed";
    std::vector<ReceiptMetric> metrics;
    std::vector<std::string>   cutwire_proofs;
    std::string                prev_receipt_sha256;  /* 64-hex */
    std::string                receipt_sha256;       /* 64-hex */
};

class ReceiptChainEmitter {
public:
    ReceiptChainEmitter();

    static std::string genesis_sha256();
    static bool        is_valid_hex64(std::string_view s) noexcept;
    static bool        requires_strict_provenance(std::string_view verdict) noexcept;
    static std::string canonical_payload(const ReceiptV2& r);
    static std::string compute_receipt_sha256(const ReceiptV2& r);
    static std::string to_json(const ReceiptV2& r);
    /* Strict Plan 11 §2 receipt.v3 validator hook. */
    static bool        validate_receipt_v3_json(const std::string& json,
                                                std::string* err_out = nullptr) {
        return cyber::metrology::validate_receipt_v3(json, err_out);
    }

    /* Validates invariants (producer_plane != judge_plane and 64-hex producer_sha256
     * on strict-provenance verdicts), refuses bare GREEN labels, chains
     * prev_receipt_sha256 -> receipt_sha256, and appends. */
    std::optional<ReceiptV2> emit(ReceiptV2 draft, std::string* err_out = nullptr);

    /* Verifies the entire SHA-256 chain, monotonic Lamport sequence, and provenance rules. */
    bool verify_receipt_chain(std::string* err_out = nullptr) const;

    const std::vector<ReceiptV2>& receipts() const noexcept { return receipts_; }
    std::vector<ReceiptV2>&       mutable_receipts_for_test() noexcept { return receipts_; }
    const std::string&            head_sha256() const noexcept { return head_sha256_; }
    size_t                        size() const noexcept { return receipts_.size(); }

private:
    std::vector<ReceiptV2> receipts_;
    std::string            head_sha256_;
};

/* ============================================================================
 * 2. End-to-End Autonomous 7-Phase R&D Orchestrator (AutonomousPipeline)
 * ============================================================================ */

struct PipelineConfig {
    std::string                  repo_root;
    std::string                  db_path;
    std::string                  project_id;
    std::string                  git_rev;            /* 40-hex; empty => NODATA:git-rev-unavailable (never synthesized) */
    std::string                  producer_sha256;    /* 64-hex; empty => NODATA:producer-sha-unavailable (never synthesized) */
    std::string                  model_id = "gemma-4-e4b";
    std::string                  producer_family = "family_synth_a";
    std::string                  judge_family = "family_judge_b";
    std::vector<std::string>     protected_oracle_paths;
    /* Cognitive-packet / native-session budget. 0 = DERIVE from the provider
     * context window (provider_usable_tokens()); a nonzero value is an
     * explicit operator cap. */
    uint32_t                     token_budget = 0;
    double                       min_mutation_kill_rate = 0.85;
    CyberSpscRing*               telemetry_ring = nullptr;
    cyber::fleet::LmStudioConfig lmstudio_config;
    bool                         lmstudio_config_explicit = false;
    int                          max_repair_rounds = 12;
    int                          local_hour_24_override = -1; /* -1 => live current_local_hour_24() */
    double                       gpu_temp_c_override = -1.0;  /* <0 => live read_hwmon_gpu_temp_c() */
    bool                         check_vram_guard = true;
    /* Appended last to preserve the offsets of all pre-existing fields. */
    std::string                  build_dir = "build"; /* where libcyber_harness.so + test-status.json are probed */
    /* P1 research source: the durable workspace index (SQLite). Empty => probe
     * CYBER_WORKSPACE_INDEX_DB, then /tmp/opencode/ws_index2.db if present. */
    std::string                  workspace_index_db;
    /* Phase-DAG scheduler bounds. 1/1 (the defaults) is the historical serial
     * behaviour: one worker, one work item in flight. Values >1 let the caller
     * drive several work items through the same pool; a single run_cycle still
     * submits exactly one item, so its phases stay serial (P(n) depends on
     * P(n-1)). */
    uint32_t                     max_workers = 1;
    uint32_t                     max_in_flight_items = 1;
    /* Adaptive synthesis context budget, in tokens. 0 = DISCOVER the window
     * per (provider, model) through the provider registry / LimitRegistry; a
     * window that cannot be discovered stays 0 and is reported as the typed
     * provider_context_nodata, never a fabricated default. The reserve is kept
     * for the response, reasoning and tool overhead: usable = window - reserve.
     * There is NO line/statement/nesting cap on what the synthesizer may
     * write: the compiler and the tests are the authority. */
    uint64_t                     provider_context_window_tokens = 0;
    uint64_t                     provider_context_reserve_tokens = 32000;
    /* ABI export-parity artifacts. Empty means the pipeline resolves them:
     * baseline = <repo_root>/build/libcyber_harness.so (the installed
     * library), candidate = <build_dir>/libcyber_harness.so (the build this
     * pipeline runs from). A paired bench, when it runs, supplies its own
     * baseline/candidate builds and takes precedence over both. */
    std::string                  abi_baseline_artifact;
    std::string                  abi_candidate_artifact;
    /* Cycle watchdog: wall-clock budget for ONE run_cycle, in milliseconds,
     * measured from run_cycle entry on a monotonic clock. It is checked at
     * every P0..P6 phase boundary: on expiry the cycle admits no further
     * phase, persists a partial receipt whose verdict is exactly
     * "NODATA:timeout:<phase>", and returns that typed outcome. A phase that
     * is already running is not preempted (the scheduler has no preemption);
     * its successor observes the expiry. 0 disables the watchdog. The default
     * is deliberately generous: a normal seal cycle is ~1-2 minutes. */
    uint64_t                     cycle_deadline_ms = 1800000;
    /* Appended last (layout stability): typed absence for the provider window,
     * e.g. "NODATA:provider-window-unknown". Empty when the window is known. */
    std::string                  provider_context_nodata;
    /* Per-campaign independent P6 ledger path. Empty keeps the historical
     * <repo>/.cyber/p6_independent_receipts.jsonl default. */
    std::string                  p6_ledger_path;

    /* ---- derived views (no new state; 0 means "not known") ---- */

    /* True only when a real window is known and exceeds the reserve. */
    bool has_provider_window() const noexcept {
        return provider_context_window_tokens > provider_context_reserve_tokens;
    }
    /* window - reserve, or 0 when unknown (never an underflowed huge value). */
    uint64_t provider_usable_tokens() const noexcept {
        return has_provider_window()
                   ? provider_context_window_tokens - provider_context_reserve_tokens
                   : 0;
    }
    /* token_budget, or the discovered usable window when it is 0. 0 means
     * neither is available: the caller must degrade to a typed NODATA, never
     * to a hardcoded cap. */
    uint64_t resolved_token_budget() const noexcept {
        return token_budget != 0 ? token_budget : provider_usable_tokens();
    }
    /* Records a window discovered by the provider probe (and, when nonzero,
     * its reserve). The typed NODATA is cleared only for a usable window. */
    void apply_provider_window(uint64_t window_tokens, uint64_t reserve_tokens) noexcept {
        provider_context_window_tokens = window_tokens;
        if (reserve_tokens != 0) provider_context_reserve_tokens = reserve_tokens;
        provider_context_nodata =
            has_provider_window()
                ? std::string()
                : (window_tokens == 0 ? std::string("NODATA:provider-window-unknown")
                                     : std::string("NODATA:reserve-exceeds-window"));
    }
};

struct SynthesisCandidateInput {
    std::string                         candidate_id;
    std::vector<std::string>            think_tokens;      /* Stage 3A: "<think>" ... "</think>" */
    std::vector<std::string>            code_tokens;       /* Stage 3B: CFG-locked AST-hole code */
    std::vector<cyber::fleet::DiffHunk> hunks;             /* Pruned via DeltaResiduePruner */
    int                                 allowed_start_line = 1;
    int                                 allowed_end_line = 100000;
    std::string                         full_patched_file; /* Complete source written for verify */
    double                              prm_score = 0.90;
    std::string                         reasoning_trace;
    std::string                         shell_trajectory;
    /* Model provenance for the run ledger. Filled by the model call site and
     * finalized by the verifier (outcome/reward from the real compile/test
     * verdict). Empty provider => no model run is recorded. The prompt and
     * response text stay in memory only: the ledger stores their SHA-256. */
    std::string                         model_provider;
    std::string                         model_name;
    std::string                         model_task_class;
    std::string                         model_prompt_text;
    std::string                         model_response_text;
    uint32_t                            model_tokens_in = 0;
    uint32_t                            model_tokens_out = 0;
    double                              model_latency_ms = 0.0;
    double                              model_cost = 0.0;
    /* Typed reason a synthesizer deliberately produced NO candidate (for
     * example the offline synthesizer has no real template for the target).
     * It is surfaced as the P4 diagnostic and never turned into code. */
    std::string                         nodata_reason;
    /* Appended last: provider-side attempt metadata for the P4 attempt table.
     * A synthesizer that does not report a field leaves it empty/zero, which
     * the table records as a typed NODATA, never as an invented value. */
    std::string                         finish_reason;       /* "stop", "length", ... */
    uint32_t                            model_reasoning_tokens = 0;
    bool                                fenced = false;      /* raw output carried a fence */
    bool                                recovered = false;   /* provider-side recovery ran */
    /* Reasoning channel resolved for the model that produced this candidate
     * (the same cyber::iso::ReasoningChannel the fleet client feeds its
     * decoder). Unset means "not reported by the producer": the delivered
     * token stream then decides (see candidate_reasoning_channel). A
     * non-reasoning model sets ReasoningChannel::None explicitly, or simply
     * delivers no think tokens, and is never made to wait for a think
     * terminator. */
    std::optional<cyber::iso::ReasoningChannel> reasoning_channel;
};

/* The one authority for a candidate's decoder reasoning channel.
 *
 * An explicit channel from the model profile wins. Otherwise the stream is
 * the evidence: delivered think tokens (or think tags inside the code stream)
 * prove inline-tag reasoning; a stream with neither is a plain answer and uses
 * ReasoningChannel::None. This is exactly the distinction the LM Studio client
 * makes when it maps the provider's declared reasoning support to
 * InlineThinkTags vs None - the pipeline does not invent a model-name
 * heuristic on top of it. */
inline cyber::iso::ReasoningChannel candidate_reasoning_channel(
    const SynthesisCandidateInput& cand) noexcept {
    if (cand.reasoning_channel.has_value()) return *cand.reasoning_channel;
    if (!cand.think_tokens.empty()) return cyber::iso::ReasoningChannel::InlineThinkTags;
    for (const auto& tok : cand.code_tokens) {
        if (tok.find("<think") != std::string::npos ||
            tok.find("</think>") != std::string::npos) {
            return cyber::iso::ReasoningChannel::InlineThinkTags;
        }
    }
    return cyber::iso::ReasoningChannel::None;
}

/* Result of feeding one candidate's reasoning + code streams through the
 * channel-aware two-stage decoder. `ok` is true only when a valid answer-stage
 * AST hole was produced. `typed_nodata` distinguishes a decoder NODATA (for
 * example NODATA:unterminated-think-block) from an ordinary advisory grammar
 * complaint: a NODATA carries no answer and must never be spliced. */
struct CandidateDecodeResult {
    bool        ok = false;
    bool        typed_nodata = false;
    std::string reason;       /* typed NODATA, or the FSM diagnostic */
    std::string code;         /* answer-stage code buffer */
    size_t      think_tokens = 0;
};

/* Decodes one candidate with the FSM constructed for its reasoning channel.
 * max_think_tokens == 0 derives the budget from the model window
 * (`window_tokens`, or the conservative fallback when unknown); a nonzero
 * value is an explicit operator cap. */
CandidateDecodeResult decode_candidate_stream(const SynthesisCandidateInput& cand,
                                              size_t max_think_tokens = 0,
                                              size_t window_tokens = 0);

/* ============================================================================
 * Candidate shape normalization and splice assembly
 * ============================================================================
 *
 * A synthesizer may return any of three shapes:
 *   - BodyOnly:           statements for the target function body
 *   - FunctionDefinition: a complete definition of the target function
 *   - TranslationUnit:    a whole file (carries preprocessor directives)
 *
 * assemble_candidate_translation_unit() extracts the intended replacement and
 * splices it into the ORIGINAL definition in baseline_code, preserving the
 * original signature, its enclosing class/namespace and the rest of the file.
 * The returned `assembled` text is always a complete translation unit: the
 * compiler - not a fragment grammar - is the authority on it.
 *
 * Documented bounded caps for the assembled-context synthesis prompt:
 *   kSynthPromptSignatureCap   800 bytes  full signature and return type
 *   kSynthPromptHelpersCap    2000 bytes  nearby helper declarations
 *   kSynthPromptIncludesCap   2000 bytes  relevant #include lines
 *   kSynthPromptDiagnosticsCap 4000 bytes last compiler diagnostics
 *
 * The enclosing class declaration is NOT truncated: an advanced method needs
 * every member, member variable, base class and access specifier.
 *
 * There is no line, statement or nesting cap on accepted output. The size
 * policy is adaptive: a target that fits the provider budget is synthesized
 * whole; one that does not is decomposed into holes along statement/block
 * boundaries (see decompose_and_assemble).
 */
enum class CandidateShape : uint8_t {
    Invalid = 0,
    BodyOnly,
    FunctionDefinition,
    TranslationUnit,
    Count
};

const char* to_string(CandidateShape shape) noexcept;

inline constexpr size_t kSynthPromptSignatureCap   = 800;
inline constexpr size_t kSynthPromptMembersCap     = 3000; /* legacy; class context is now full */
inline constexpr size_t kSynthPromptHelpersCap     = 2000;
inline constexpr size_t kSynthPromptIncludesCap    = 2000;
inline constexpr size_t kSynthPromptDiagnosticsCap = 4000;

struct SpliceResult {
    bool           ok = false;
    CandidateShape shape = CandidateShape::Invalid;
    std::string    assembled;  /* complete translation unit when ok */
    std::string    reason;     /* typed NODATA:/RED: reason when !ok */
    std::string    signature;  /* original signature (with enclosing qualifier) */
    std::string    enclosing;  /* "namespace x" / "class y" context, may be empty */
    /* Appended last. `recovered` is true only when the bounded recovery below
     * actually rewrote the candidate; `recovery` is the documented note (what
     * was truncated and how many scopes were closed). A recovered candidate is
     * still only accepted when its ASSEMBLED translation unit compiles. */
    bool           recovered = false;
    std::string    recovery;
};

/* Bounded, documented recovery of a truncated candidate fragment. It truncates
 * at the last complete statement boundary (a ';' at paren/bracket depth 0, or a
 * '}' that closes a block) and appends the closers for the scopes still open at
 * that boundary. It never invents a statement and never repairs an unbalanced
 * *closing* delimiter. Returns false when there is no complete boundary to
 * truncate at (then the caller keeps the original typed rejection). */
bool recover_truncated_fragment(const std::string& fragment,
                                std::string*       recovered_out,
                                std::string*       note_out = nullptr);

/* Normalize model output (body-only, full-function or full-file) and splice it
 * into the definition of target_symbol in baseline_code. Never returns a
 * fragment as `assembled`: the caller compiles the whole translation unit.
 *
 * `accept_whole_tu` is set only when baseline_code is the scaffold of a NEW
 * target file (see scaffold_translation_unit). There is no original definition
 * to splice into, so the model output is accepted as a whole translation unit
 * exactly like the preprocessor-directive branch already does for full files. */
SpliceResult assemble_candidate_translation_unit(const std::string& baseline_code,
                                                 const std::string& target_symbol,
                                                 const std::string& model_output,
                                                 bool accept_whole_tu = false);

/* The scaffold translation unit seeded as the baseline when
 * CycleRequest::create_target is set for a NEW target file: the standard
 * includes a C++ target normally needs plus a stub definition of
 * target_symbol. It is a complete, compilable unit; the synthesizer replaces
 * it and the assembler accepts the model output as a whole TU while the
 * baseline is this scaffold. */
std::string scaffold_translation_unit(const std::string& target_symbol);

/* Line count of the body of target_symbol's definition; 0 when not found. */
size_t target_body_line_count(const std::string& source, const std::string& symbol);

/* Balanced-delimiter check (braces/parens/brackets, strings and comments
 * skipped) for a C++ fragment. Advisory AST-hole grammar, never a substitute
 * for the compiler. */
bool fragment_delimiters_balanced(const std::string& fragment,
                                  std::string* reason = nullptr);

/* Estimated tokens of the complete synthesis context for one target:
 * signature + full enclosing class declaration + nearby helpers + includes +
 * the target definition. Uses the context manager's estimator. */
uint64_t estimate_synthesis_context_tokens(const std::string& baseline_code,
                                           const std::string& target_symbol);

/* Adaptive size policy. When the whole-target context does not fit
 * `budget_tokens`, the body is split along real top-level statement/block
 * boundaries and each hole is synthesized with its own complete context. The
 * whole translation unit is assembled and compiled after every splice. Only
 * when a single hole still cannot fit is a typed NODATA returned, and it
 * carries the exact token math.
 *
 * `provide_hole` returns the replacement source for one hole. Returning
 * nullopt with `reason` set stops the decomposition with a typed reason.
 */
/* Homeostatic search tuning for one pipeline cycle. These are the three knobs
 * the conductor's HomeostasisController publishes in addition to the bandit's
 * exploration coefficient (see HomeostasisKnobs in meta_orchestrator.hpp).
 *
 * Every value is bounded to the SAME interval the controller's
 * HomeostasisConfig uses, so a caller can never widen a limit past what the
 * controller may propose. An unset value (width/depth == 0, temperature < 0)
 * means "legacy": the pre-tuning behaviour, so every existing call site is
 * bit-identical. A knob that cannot apply to the selected provider is typed,
 * never silently dropped: `temperature_applicable == false` carries
 * `temperature_nodata` (SubQ fixes temperature at 1). */
struct SearchTuning {
    double      width = 0.0;        /* statements per hole / search branching */
    double      depth = 0.0;        /* bounded plan/repair lookahead depth */
    double      temperature = -1.0; /* local sampling temperature */
    bool        temperature_applicable = true;
    std::string temperature_nodata; /* typed reason when !temperature_applicable */
};

inline constexpr double kSearchWidthMin          = 1.0;
inline constexpr double kSearchWidthMax          = 512.0;
inline constexpr double kSearchDepthMin          = 1.0;
inline constexpr double kSearchDepthMax          = 64.0;
inline constexpr double kSamplingTemperatureMin  = 0.0;
inline constexpr double kSamplingTemperatureMax  = 2.0;

/* Clamp every set knob into its interval and type an inapplicable temperature. */
SearchTuning bound_search_tuning(SearchTuning tuning) noexcept;

/* Map the conductor's four published values onto SearchTuning. This is the
 * bridge from MetaOrchestrator::homeostasis_knobs(): the caller passes the
 * scalars, so pipeline.hpp does not depend on meta_orchestrator.hpp. */
SearchTuning search_tuning_from_knobs(double width, double depth, double temperature,
                                     bool        temperature_applicable = true,
                                     std::string temperature_nodata = {});

/* Deterministic MCTS budget for a depth knob: 0 when depth is unset, otherwise
 * 8 simulations per unit of depth, clamped to [8, 512]. */
uint32_t mcts_simulations_for_depth(double depth) noexcept;

/* Bounded repair depth: the configured rounds, further capped by the depth
 * knob when it is set. An unset depth leaves the configured value untouched. */
uint32_t bounded_repair_rounds(int configured, double depth) noexcept;

/* The sampling temperature for one synthesis/repair round. The first round
 * uses the knob, later rounds add a fixed 0.15 excitation, all clamped to
 * [kSamplingTemperatureMin, kSamplingTemperatureMax]. An unset knob keeps the
 * historical 0.2 -> 0.35 schedule exactly. */
double local_round_temperature(const SearchTuning& tuning, int round) noexcept;

struct DecompositionRequest {
    std::string baseline_code;
    std::string target_symbol;
    std::string signature;      /* empty => derived from baseline */
    std::string class_context;  /* full enclosing class declaration */
    std::string helpers;        /* nearby helper declarations */
    std::string includes;
    std::string diagnostics;
    uint64_t    budget_tokens = 0;
    std::string compile_cmd_template; /* {SRC}/{BIN}; empty => typed NODATA */
    std::string scratch_dir;
    /* Model-calibrated dispatch contract (Plan 31 §5). Default-constructed
     * means "no contract": budget_tokens alone decides. When set, the
     * contract overload below caps every hole at contract.max_hole_tokens and
     * consumes verify_every_n_holes: 0 verifies only the final translation
     * unit, N>0 compiles the assembled prefix at every positive hole index that
     * is a multiple of N, and the final full verification always runs. */
    cyber::iso::DispatchContract contract;
    /* Homeostatic hole planning. width caps the statements packed into one
     * hole (the token budget and the contract's hole cap still bound it);
     * depth turns on the bounded MCTS planner and is its max search depth.
     * The default is legacy greedy planning. */
    SearchTuning search_tuning;
};

struct HoleReplacement {
    std::optional<std::string> code;
    std::string                reason;
};

using HoleCodeProvider = std::function<HoleReplacement(
    const std::string& hole_code,
    size_t             index,
    size_t             count,
    const std::string& context,
    uint64_t           context_tokens,
    uint64_t           budget_tokens)>;

struct DecompositionResult {
    bool        ok = false;
    std::string assembled;        /* final translation unit when ok */
    std::string reason;           /* typed NODATA with token math when !ok */
    uint32_t    holes = 0;
    uint32_t    compiled_holes = 0;
    /* Number of intermediate prefix compiles performed under
     * contract.verify_every_n_holes (0 when N=0 or no boundary was reached).
     * The final full verification is not counted here. */
    uint32_t    intermediate_verifications = 0;
    uint64_t    assembled_tokens = 0;
    uint64_t    budget_tokens = 0;
    /* Applied homeostatic tuning. planned_width is the effective statements
     * per hole (0 = legacy unbounded). The MCTS counters are 0 when the depth
     * knob was unset (legacy greedy planning). tuning_nodata is the typed
     * absence of a knob that could not apply (e.g. a fixed-temperature
     * provider); it is never a silent drop. */
    uint32_t    planned_width = 0;
    uint32_t    mcts_max_depth = 0;
    uint32_t    mcts_simulations = 0;
    uint32_t    mcts_transposition_hits = 0;
    std::string tuning_nodata;
};

DecompositionResult decompose_and_assemble(const DecompositionRequest& req,
                                           const HoleCodeProvider& provide_hole);

/* Effective per-hole token cap: the tighter of the provider window budget and
 * the contract's calibrated hole width (a 0 contract cap means budget only). */
inline uint64_t decomposition_hole_cap(
    uint64_t budget_tokens, const cyber::iso::DispatchContract& contract) noexcept {
    if (contract.max_hole_tokens == 0) return budget_tokens;
    return budget_tokens < contract.max_hole_tokens
               ? budget_tokens
               : static_cast<uint64_t>(contract.max_hole_tokens);
}

/* Contract-aware decomposition: hole boundaries are planned against the
 * model's calibrated hole width, not only the nominal window, so a target
 * body wider than the model's horizon is split even when the whole request
 * still fits budget_tokens. It tightens the budget handed to the unchanged
 * 2-arg engine, so every splice and compile gate still runs. */
inline DecompositionResult decompose_and_assemble(
    const DecompositionRequest& req,
    const cyber::iso::DispatchContract& contract,
    const HoleCodeProvider& provide_hole) {
    DecompositionRequest capped = req;
    capped.contract = contract;
    capped.budget_tokens = decomposition_hole_cap(req.budget_tokens, contract);
    return decompose_and_assemble(capped, provide_hole);
}

using SynthesizerCallback = std::function<std::vector<SynthesisCandidateInput>(
    const cyber::kg::CognitivePacket& packet,
    const std::string& hns_id)>;

/* P1 external research seam. A shipped web-search client is not present in
 * this tree, so the default path records NODATA:web-search-unavailable. When a
 * backend is wired it must return real URL-anchored hits; the pipeline never
 * invents a source. */
struct WebResearchHit {
    std::string url;
    std::string title;
    std::string snippet;
};

using WebResearchCallback = std::function<std::vector<WebResearchHit>(
    const std::string& query,
    const std::string& target_symbol)>;

/* Feedback handed to a repair synthesizer after a candidate was rejected by
 * the real compile/test verifier. previous_code is the last materialized
 * candidate source; compile_error is the captured compiler/test diagnostics
 * (or a typed NODATA:<reason> when none were produced). */
enum class RepairStrategy : uint8_t {
    BodyDiff = 0,        /* replacement statements for the target body */
    WholeFunction,       /* the complete target function definition */
    FullTranslationUnit, /* the complete file */
    Count
};

const char* to_string(RepairStrategy strategy) noexcept;

struct RepairRequest {
    std::string previous_code;
    std::string compile_error;
    uint32_t    round = 1;
    /* Appended last: the strategy the pipeline wants this round. A repair
     * synthesizer that ignores it still receives the exact diagnostic and the
     * previous candidate, but the pipeline records the requested strategy so
     * an unescalated round is visible, never silent. `strict` is set after an
     * empty or unchanged round. `requirement` is the exact output contract the
     * prompt must carry (complete body, no commentary). */
    RepairStrategy strategy = RepairStrategy::BodyDiff;
    bool           strict = false;
    std::string    requirement;
    /* Appended last: bounded mutation evidence from the prior P5 rejection and
     * the exact typed reason that produced it. A repair prompt renders them as
     * the bounded [PRIOR_SEAL_REJECTION] block; they never carry a threshold. */
    cyber::seal::MutationEvidence mutation;
    std::string                   prior_p5_reason;
};

using RepairSynthesizerCallback = std::function<std::vector<SynthesisCandidateInput>(
    const cyber::kg::CognitivePacket& packet,
    const std::string& hns_id,
    const RepairRequest& repair)>;

/* ============================================================================
 * Model-plane learning loop: run ledger, router, failover, verification
 * ============================================================================
 *
 * Every LLM call site records exactly one cyber::learn::ModelRun per logical
 * call (a retry sequence is one call). The ledger stores hashes and metadata
 * only - never prompt or response text. The router is a deterministic UCB
 * policy persisted per repo. A verification failure is a typed "rejected" run
 * and the output is not used downstream.
 */
namespace modelplane {

/* Task classes used by the shipped call sites. */
inline constexpr const char* kTaskSynthesis   = "pipeline.synthesis";
inline constexpr const char* kTaskRepair      = "pipeline.repair";
inline constexpr const char* kTaskDeliberate  = "conductor.deliberate";

/* Stable provider arm ids (ledger-safe, never a secret). */
inline constexpr const char* kArmSubq    = "subq:savant"; /* retired; legacy id only */
inline constexpr const char* kArmLocal   = "cyber_llama";
inline constexpr const char* kArmOffline = "offline:deterministic";

/* Documented failover chain: active local provider -> explicit offline arm.
 * Quiet hours remove the local arm; the broken local q4_k_m / retired SubQ
 * cloud arm are never silently substituted. */
std::vector<std::string> documented_provider_chain();

/* Quiet hours: the local GPU arm is allowed only outside [start,end). The
 * defaults match the shipped fleet guard (21:00-09:00 local, the operator's
 * sleep window). A negative hour means "unknown clock" and is treated as
 * allowed (callers that must fail closed pass an explicit hour). */
bool local_allowed_at(int local_hour_24, uint32_t start_hour = 21,
                      uint32_t end_hour = 9) noexcept;

/* <repo>/.cyber/model_runs.db and <repo>/.cyber/router_policy.txt. */
std::string model_runs_db_path(const std::string& repo_root);
std::string router_policy_path(const std::string& repo_root);

struct ModelCallInput {
    std::string provider;
    std::string model;
    std::string task_class;
    std::string prompt;        /* hashed at record time; never persisted */
    std::string response;      /* hashed at record time; never persisted */
    uint32_t    tokens_in = 0;
    uint32_t    tokens_out = 0;
    double      latency_ms = 0.0;
    double      cost = 0.0;     /* 0 when no price table is available */
    std::string outcome;       /* sealed | rejected | NODATA:<reason> */
    double      reward = 0.0;
    uint64_t    ts_ns = 0;
};

struct ModelCallRecord {
    bool        recorded = false;
    std::string run_id;
    std::string error; /* typed NODATA:<reason> when recorded == false */
};

/* Write exactly one ledger row and observe the reward into the router. A
 * duplicate run id (same call replayed with the same timestamp) is rejected,
 * never silently overwritten. */
ModelCallRecord record_model_call(const std::string& repo_root,
                                  const ModelCallInput& in);

/* Deterministic UCB arm choice over `arms`, seeded from the persisted policy.
 * Untried arms first (lexicographic), then highest UCB (lexicographic tie).
 * During quiet hours the local arm is removed from consideration. */
std::string choose_model_arm(const std::string& repo_root,
                             const std::string& task_class,
                             const std::vector<std::string>& arms,
                             const std::string& fallback,
                             int local_hour_24 = -1);

/* Observe one reward and persist the policy. */
void observe_model_arm(const std::string& repo_root,
                       const std::string& task_class,
                       const std::string& model,
                       double reward);

struct FailoverDecision {
    bool        available = false;
    std::string provider;
    std::string reason;
};

/* Next arm after `failed_provider` in `chain`, skipping the local arm during
 * quiet hours. available == false is a typed NODATA, never a silent switch. */
FailoverDecision next_provider_after_failure(const std::string& failed_provider,
                                            const std::vector<std::string>& chain,
                                            int local_hour_24 = -1);

struct DeliberatorVerdict {
    bool        ok = false;
    std::string action; /* normalized lowercase action when ok */
    std::string reason; /* typed NODATA:<reason> when !ok */
};

/* Schema validation for the deliberator's one-line JSON decision: a string
 * "action" field whose value is one of the allowed meta actions. */
DeliberatorVerdict verify_deliberator_output(const std::string& content);

} // namespace modelplane

/* One bounded hole of a decomposed target. The context carries the complete
 * signature, full enclosing class declaration, helpers, includes and the
 * diagnostics of the previous splice. */
struct HoleSynthesisRequest {
    std::string hole_code;
    std::string context;
    std::string assembled_so_far;
    size_t      hole_index = 0;
    size_t      hole_count = 0;
    uint64_t    context_tokens = 0;
    uint64_t    budget_tokens = 0;
};

using HoleSynthesizerCallback = std::function<std::vector<SynthesisCandidateInput>(
    const cyber::kg::CognitivePacket& packet,
    const std::string&                hns_id,
    const HoleSynthesisRequest&       hole)>;

/* Bounded seal-repair context carried from one cycle attempt to the next by
 * the conductor. Attempt 0 is the original cycle; 1..max_attempts are repairs.
 * It is metadata and prompt evidence only: it has NO threshold field, and the
 * mutation bar is always re-read from the configured seal policy. */
struct SealRepairContext {
    uint32_t                      attempt = 0;
    uint32_t                      max_attempts = 0;
    std::string                   prior_reason;
    std::string                   action;
    cyber::seal::MutationEvidence mutation;
};

/* ---- Deterministic offline proposer (no LLM) -----------------------------
 *
 * A rule-based leaf synthesizer for the no-provider path. It proposes ONLY
 * semantics-preserving mechanical edits it can derive from the real baseline
 * function (see the rules documented at the implementation). It never
 * fabricates a fix: when no rule applies it returns exactly one candidate
 * carrying a typed NODATA reason and no code. A proposal is not a seal - the
 * caller still runs the real compiler, the target's tests, the P5 mutation
 * gate and the independent P6 judge. The proposer is a producer, never a
 * judge.
 *
 * `previous_code` is the last materialized candidate of a repair round: a rule
 * whose marker already appears there is not retried. */
SynthesisCandidateInput propose_deterministic_offline_candidate(
    const std::string& baseline_code,
    const std::string& target_symbol,
    const std::string& previous_code = {});

/* Adapt the proposer to the CycleRequest callbacks. The baseline is captured
 * by value, so a rule always reads the exact file the cycle started from. */
SynthesizerCallback make_deterministic_offline_synthesizer(
    std::string baseline_code, std::string target_symbol);

RepairSynthesizerCallback make_deterministic_offline_repair_synthesizer(
    std::string baseline_code, std::string target_symbol);

/* Prompt contract derived from the goal statement (and plan id). A goal that
 * asks for equivalence / behavior preservation (e.g. a refactor or a
 * behavior-preserving rewrite) gets an equivalence contract that forbids
 * behavior changes; any other goal keeps the substantive-change contract. The
 * synthesis and repair prompts use these exact rules, and the helper is pure
 * so its classification is unit-tested. */
struct GoalPromptContract {
    bool        preserve_behavior = false;
    std::string synthesis_rule;
    std::string repair_noop_rule;
};

inline bool goal_requests_behavior_preservation(std::string_view goal_text,
                                                std::string_view plan_id = {}) {
    std::string lower;
    lower.reserve(goal_text.size() + plan_id.size() + 1);
    const auto append_lower = [&lower](std::string_view text) {
        for (char c : text) {
            lower.push_back(c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c);
        }
    };
    append_lower(goal_text);
    lower.push_back(' ');
    append_lower(plan_id);
    if (cyber::metrology::classify_goal_kind(goal_text, plan_id) ==
        cyber::metrology::GoalKind::Refactor) {
        return true;
    }
    const auto has = [&lower](const char* needle) {
        return lower.find(needle) != std::string::npos;
    };
    if (has("refactor")) return true;
    static const char* kExplicit[] = {
        "preserve behavior", "preserve behaviour", "preserve its behavior",
        "preserve its behaviour", "preserve the behavior", "preserve the behaviour",
        "preserves behavior", "preserves behaviour", "preserving behavior",
        "preserving behaviour", "preserving its behavior", "preserving its behaviour",
        "behavior-preserving", "behaviour-preserving", "behavior preserving",
        "behaviour preserving", "behavior preserved", "behaviour preserved",
        "behavior unchanged", "behaviour unchanged", "same behavior", "same behaviour",
        "no behavior change", "no behaviour change", "no functional change",
        "without changing behavior", "without changing behaviour", "exact output",
        "exact same output", "identical output", "outputs must match",
        "output must match", "behavior must match", "behaviour must match",
        "semantics-preserving", "semantics preserving", "semantic-preserving",
        "semantic preserving", "equivalent output", "equivalence",
    };
    for (const char* phrase : kExplicit) {
        if (has(phrase)) return true;
    }
    const bool preserve_word =
        has("preserv") || has("equivalen") || has("identical") || has("unchanged");
    const bool object_word = has("behavior") || has("behaviour") || has("output") ||
                             has("semantics") || has("contract");
    return preserve_word && object_word;
}

inline GoalPromptContract goal_prompt_contract(std::string_view goal_statement,
                                               std::string_view plan_id = {}) {
    GoalPromptContract out;
    out.preserve_behavior = goal_requests_behavior_preservation(goal_statement, plan_id);
    if (out.preserve_behavior) {
        out.synthesis_rule =
            "- Behavior-preserving contract: this goal requires equivalence. Preserve "
            "exact observable behavior and outputs; behavior changes are forbidden. A "
            "no-op, comment-only or whitespace-only edit is rejected before "
            "verification.\n";
        out.repair_noop_rule =
            "You MUST make a real code change that preserves observable behavior "
            "(equivalent logic is allowed): behavior changes are forbidden, and "
            "comments, formatting, renaming or whitespace-only edits are rejected as "
            "repair-no-change.";
    } else {
        out.synthesis_rule =
            "- Make a substantive behavioural change. A no-op, comment-only or "
            "whitespace-only edit is rejected before verification.\n";
        out.repair_noop_rule =
            "You MUST make a SUBSTANTIVE behavioural change: different logic, not "
            "comments, formatting, renaming or whitespace. A repaired candidate that "
            "normalizes to the same source is rejected as repair-no-change.";
    }
    return out;
}

struct CycleRequest {
    std::string                                plan_id = "PLAN-001";
    std::string                                target_file;    /* Relative to repo_root */
    std::string                                target_symbol;  /* Function/symbol name */
    std::string                                pillar = "core";
    std::string                                spec_mechanism = "surgical_ast_patch";
    std::string                                spec_matched_control = "baseline_head";
    double                                     spec_mde = 0.05;
    std::string                                spec_kill_line = "mull_kill>=0.85&&fortress==0";
    std::string                                compile_cmd_template;
    std::string                                test_cmd_template;
    /* Timing workload for the TOST axis. {BIN} expands to the built binary.
     * Contract: the command prints one or more lines; the LAST line of the form
     *   metric_ns=<double>            (nanoseconds)
     * or
     *   metric=<double>[ns|us|ms]      (unit suffix optional; default ns)
     * wins. The value must be finite and >= 0. Anything else is ignored, and a
     * command that prints no such line is NODATA:bench-unparsable - a metric is
     * never defaulted to 0. Empty => NODATA:bench-unavailable (no test-command
     * fallback: a correctness run is not a timing workload). */
    std::string                                bench_cmd_template;
    std::string                                mutation_work_dir;
    /* >0: measure a paired bench axis; the sampler runs K = max(12, this)
     * baseline/candidate pairs, strictly alternating (b, c, b, c, ...). */
    int                                        tost_bench_runs = 0;
    std::vector<int>                           changed_lines;
    std::vector<cyber::metrology::AxisSamples> tost_axes;
    SynthesizerCallback                        synthesizer;    /* Optional override; empty => live LmStudioClient */
    RepairSynthesizerCallback                  repair_synthesizer; /* Optional: repair a rejected candidate */
    HoleSynthesizerCallback                    hole_synthesizer; /* Optional: per-hole synthesis when decomposed */
    WebResearchCallback                        web_research;   /* Optional P1 research backend; empty => NODATA */
    /* Oracle resolution evidence. require_oracle turns an unresolved oracle
     * into a hard refusal (a typed baseline, never a meaningless seal).
     * oracle_override is an explicit operator decision: the cycle proceeds
     * with the operator's commands but the typed reason is still recorded. */
    bool                                       require_oracle = false;
    bool                                       oracle_override = false;
    std::string                                oracle_reason;
    std::string                                oracle_sha256;
    std::vector<std::string>                   oracle_covering_tests;
    /* Appended last. The goal/requirement text for this cycle. It selects the
     * adoption rule (see cyber::metrology::classify_goal_kind): a performance
     * goal must improve the target beyond the MDE, a correctness/feature/
     * refactor/safety goal is adopted on non-inferiority. Empty => derive from
     * plan_id, then default Correctness. */
    std::string                                goal;
    /* True only for a NEW target file (no baseline on disk): P0 seeds a
     * scaffold translation unit (scaffold_translation_unit) instead of
     * refusing, the oracle path is treated as planned/locked, and the model
     * output is accepted as a whole TU. A target that already exists is
     * unchanged. plan_gaps sets this on its goal candidates when the target
     * file is missing. */
    bool                                       create_target = false;
    /* Appended last: the bounded seal-repair context from the previous attempt
     * (empty optional on the original cycle). It changes only the diff scope,
     * the oracle/target choice and the synthesis prompt - never a threshold. */
    std::optional<SealRepairContext>           seal_repair;
    /* Explicit operator request for the deterministic offline proposer. It is
     * never a silent fallback: with no `synthesizer` supplied, run_cycle
     * installs make_deterministic_offline_synthesizer(baseline, symbol) (and
     * its repair counterpart) only when this is true. Every verification and
     * seal gate is unchanged. */
    bool                                       offline_deterministic_synth = false;
    /* Appended last: the homeostatic search tuning for this cycle. The
     * conductor publishes it through MetaOrchestrator::homeostasis_knobs();
     * search_tuning_from_knobs() maps those scalars onto this struct. The
     * default is legacy behaviour. */
    SearchTuning                               search_tuning;
    /* Owning goal identity and master plane carried from the Conductor's
     * WorkItem. goal_id is written into plan-seal receipts when present;
     * master_plane is the goal's L0..L10 plane (empty when unavailable). */
    std::string                                goal_id;
    std::string                                master_plane;
};

/* R&D doctrine: a rejected cycle is a baseline, not a dead end. The verifier's
 * RED/NODATA verdict is preserved exactly; the baseline records what was tried
 * and derives the next bounded experiment. */
enum class BaselineKind : uint8_t {
    SpliceRejected,
    CompileRejected,
    NoCandidates,
    MutationBelowBar,
    NoMutants,
    NoDiff,
    TostUnresolved,
    Sabotage,
    RightsDenied,
    ControlHeld,
    DeadlineExceeded,
    Unknown
};

const char* to_string(BaselineKind kind);

struct NextPath {
    BaselineKind kind = BaselineKind::Unknown;
    std::string  reason;
    std::string  hypothesis;
    std::string  suggested_target_file;
    std::string  suggested_symbol;
    uint32_t     priority = 0;
};

struct BaselineRecord {
    std::string             cycle_id;
    std::string             phase;
    std::string             verdict;
    std::string             reason;
    std::vector<NextPath>   paths;
    bool empty() const { return paths.empty(); }
};

/* ============================================================================
 * Self-upgrade evidence (the 4 legs the upgrade authority consumes)
 * ============================================================================
 *
 * A leg is only ever evidence when it was measured. Every field defaults to
 * "not measured"; a zero is never used as a stand-in for an observation.
 */

/* Leg 1: exported-symbol parity between a baseline artifact and a candidate
 * artifact (nm on the two real builds). measured is true only when both
 * artifacts were inspected and the baseline actually exported symbols. */
struct AbiParityResult {
    bool                     measured = false;
    bool                     ok = false;
    size_t                   baseline_symbols = 0;
    size_t                   candidate_symbols = 0;
    std::vector<std::string> missing; /* exported by baseline, absent in candidate */
    std::vector<std::string> added;   /* exported by candidate, absent in baseline */
    std::string              detail;  /* MEASURED:... / RED:... / NODATA:<reason> */
};

/* Leg 2: replay of a SHA-chained receipt list from genesis. Every prev_sha is
 * checked, each receipt hash is recomputed, and the Lamport sequence must be
 * strictly monotonic. A mismatch is a typed RED, never a silent pass. */
struct ReplayOutcome {
    bool        measured = false;
    bool        ok = false;
    uint64_t    receipts = 0;
    uint64_t    diverged_seq = 0;
    std::string detail; /* MEASURED:... / RED:... / NODATA:... */
};

/* The evidence envelope surfaced on CycleResult for the 4-leg upgrade gate. */
struct UpgradeEvidence {
    /* Leg 1: ABI export parity. */
    bool        abi_measured = false;
    bool        abi_ok = false;
    std::string abi_detail;

    /* Leg 2: Lamport receipt replay. */
    bool        replay_measured = false;
    bool        replay_ok = false;
    std::string replay_detail;

    /* Leg 3: Fortress honeypot suite plus this cycle's mutation kill rate. */
    bool        honeypots_measured = false;
    uint32_t    honeypots_passed = 0;
    uint32_t    honeypot_fp = 0;
    bool        mutation_measured = false;
    double      mutation_kill_rate = 0.0;
    std::string honeypots_detail;

    /* Leg 4: TOST non-inferiority deltas. Each delta carries its own measured
     * flag; an unmeasured delta is never a zero-as-evidence. */
    bool        tost_measured = false;
    bool        latency_delta_measured = false;
    double      csr_latency_delta_ms = 0.0;
    bool        rss_delta_measured = false;
    double      rss_delta_mib = 0.0;
    bool        seal_overhead_delta_measured = false;
    double      seal_overhead_delta_ms = 0.0;
    std::string tost_detail;

    /* Machine-readable line:
     *   upgrade_evidence abi=<..> replay=<..> honeypots=<..> tost=<..> */
    std::string to_line() const;
};

/* Result of one bounded honeypot leg.  `measured` is true only when a real
 * honeypot judge ran; `passed` is true only when every planted positive was
 * caught AND no legitimate control was flagged.  An absent or empty corpus
 * with no runnable check stays unmeasured (typed NODATA), never a 0/0 pass. */
struct HoneypotLegResult {
    bool          measured = false;
    bool          passed = false;
    std::uint32_t caught = 0;
    std::uint32_t total = 0;
    std::uint32_t false_positives = 0;
    std::string   detail; /* MEASURED:... / RED:... / NODATA:... */
};

namespace detail {
/* Measures the honeypot leg for `repo_root`: the oracles/honeypots corpus when
 * it is installed and non-empty, otherwise a bounded in-memory decoy scanned by
 * the real fortress engine (a decoy that slips through is a measured failure).
 * `epoch` keys the corpus memoization. */
HoneypotLegResult run_honeypot_leg(const std::string& repo_root, std::uint64_t epoch);

/* The in-process honeypot corpus (no external files). Every decoy is a real
 * unsafe/sabotage shape the fortress judge must BLOCK for its recorded vector
 * and evidence reason; every control is the benign counterpart the judge must
 * ACCEPT. `removed_decoy` (0-based) is the negative-control seam: that decoy is
 * omitted, so the leg must report RED. With no removal the leg reports
 * `MEASURED:honeypots-<caught>/<total>-fp<n>` and total is >= 60. */
HoneypotLegResult run_inprocess_honeypot_corpus(int removed_decoy = -1);
} // namespace detail

/* ============================================================================
 * Per-phase context contract and staging assembler
 * ============================================================================
 *
 * Every phase receives only its declared slice of context. A phase requests
 * inputs through PhaseContext; an undeclared class is refused with
 * NODATA:context-input-not-declared:<class>, and an input that does not fit the
 * phase budget is truncated to a recorded prefix
 * (truncated:<class>:<kept>/<total>). Nothing is silently dropped or padded.
 */

enum class ContextPhase : uint8_t { P0 = 0, P1, P2, P3, P4, P5, P6, Count };

const char* to_string(ContextPhase phase) noexcept;

enum class ContextClass : uint8_t {
    TargetFile, TestFiles, BuildManifest, BaselineStatus,
    ResearchBrief, WorkspaceAnchors, PlanReqRefs,
    PlanSections, FailureContext,
    Spec, MagNeighborhood, PriorBaselines,
    TargetFunction, Includes, CompileDiagnostics, RelatedTests, FullTranscript,
    CandidateDiff, TestBenchCommands, PriorGateNumbers,
    Receipts, GateReport,
    Count
};

const char* to_string(ContextClass cls) noexcept;

struct PhaseContextSpec {
    std::vector<ContextClass> allowed;
    uint64_t                  token_budget = 0;
    bool allows(ContextClass cls) const noexcept;
};

/* Documented defaults (see the contract table in the implementation). */
const PhaseContextSpec& default_phase_context_spec(ContextPhase phase);

struct ContextInput {
    ContextClass cls = ContextClass::TargetFile;
    std::string  content;
    std::string  source;
};

struct StagedContext {
    ContextClass cls = ContextClass::TargetFile;
    std::string  source;
    std::string  text;
    uint64_t     tokens = 0;
    uint64_t     original_tokens = 0;
    bool         truncated = false;
};

struct PhaseContextReceipt {
    ContextPhase phase = ContextPhase::P0;
    uint64_t     token_budget = 0;
    uint64_t     tokens_used = 0;
    std::vector<std::string> included;
    std::vector<std::string> excluded;
    std::vector<std::string> truncations;
    std::vector<std::string> nodata;
    std::string to_line() const;
};

class PhaseContext {
public:
    explicit PhaseContext(ContextPhase phase);
    PhaseContext(ContextPhase phase, PhaseContextSpec spec);

    /* Accepts a declared input (truncating it to the remaining budget) or
     * refuses it. Returns false only for an undeclared class. */
    bool request(const ContextInput& input);

    const PhaseContextSpec&           spec() const noexcept { return spec_; }
    const std::vector<StagedContext>& staged() const noexcept { return staged_; }
    const PhaseContextReceipt&        receipt() const noexcept { return receipt_; }

    /* Accepted inputs in request order, each prefixed with a class/source
     * header. A truncated input carries kept/total in its header. */
    std::string assemble() const;

private:
    PhaseContextSpec           spec_;
    std::vector<StagedContext> staged_;
    PhaseContextReceipt        receipt_;
};

/* One row of the P4 attempt table. Every field is what the provider actually
 * reported: an unreported field is a typed NODATA string (or 0 with the
 * convention documented by the field), never a guessed value. `recovered` and
 * `repair_round` make the recovery/repair path auditable per attempt. */
struct SynthesisAttemptRecord {
    std::string candidate_id;
    std::string provider;
    std::string model;
    std::string finish_reason;
    uint32_t    tokens_in = 0;
    uint32_t    tokens_out = 0;
    uint32_t    reasoning_tokens = 0;
    bool        fenced = false;
    bool        recovered = false;
    int         repair_round = 0;
    std::string shape;
    std::string outcome; /* accepted | rejected:<reason> | NODATA:<reason> */
};

struct CycleResult {
    bool                                            sealed = false;
    bool                                            fortress_blocked = false;
    bool                                            mutation_failed = false;
    bool                                            oracle_ro_verified = false;
    bool                                            lmstudio_live_used = false;
    bool                                            holonomy_loop_detected = false;
    bool                                            chimera_crossover_used = false;
    int                                             repair_rounds_executed = 0;
    size_t                                          pruned_hunks_kept = 0;
    size_t                                          pruned_hunks_dropped = 0;
    cyber::fleet::AdaEditFormat                     ada_edit_format = cyber::fleet::AdaEditFormat::WHOLE_UNIT_REWRITE;
    std::string                                     injected_antibody_id;
    std::vector<std::string>                        dynamic_steering_remedies;
    std::string                                     p4_system_prompt;
    uint32_t                                        cycle_number = 0;
    std::string                                     hns_id;
    std::string                                     target_cid;
    std::string                                     result_sha256;
    std::string                                     error_message;
    cyber::adapter::InitRepoResult                  recon_init;
    cyber::control::FastReflexDecision              band1_decision;
    cyber::kg::CognitivePacket                      cognitive_packet;
    cyber::control::KahnResult                      kahn_result;
    std::vector<cyber::control::WorkOrderNode>      work_orders;
    cyber::fleet::TtcSelection                      ttc_selection;
    cyber::fortress::ScanReport                     fortress_report;
    cyber::metrology::MutationGateReport            mutation_report;
    cyber::metrology::TostDecision                  tost_decision;
    cyber::control::StopAuthorityDecision           stop_authority;
    std::optional<cyber::kg::CrashAntibody>         distilled_antibody;
    std::optional<cyber::control::EscalationTicket> escalation_ticket;
    std::vector<ReceiptV2>                          cycle_receipts;
    std::vector<CyberTelemetryFrame>                telemetry_frames;
    /* Fail-closed provenance status ("" when both git_rev and producer_sha256 are valid). */
    std::string                                     provenance_status;
    /* Every gate that could not be measured, as an explicit NODATA:<reason> string. */
    std::vector<std::string>                        nodata_reasons;
    /* Appended last: the baseline of a non-sealed cycle plus its next paths.
     * A sealed cycle leaves paths empty. */
    BaselineRecord                                  baseline;
    /* P1 research provenance. Every entry is an anchor ("workspace:...",
     * "web:<url>") or a typed NODATA:<reason>; nothing is unanchored. */
    std::vector<std::string>                        research_anchors;
    /* Appended last: the PhaseScheduler receipt for every phase node (P0..P6),
     * sorted by (work_id, phase), plus the deterministic replay view (wall
     * timestamps zeroed, SHA-256 recomputed from the canonical receipt). */
    std::vector<cyber::sched::NodeReceipt>           phase_receipts;
    std::vector<cyber::sched::NodeReceipt>           phase_replay;
    /* Appended last: real evidence for the 4-leg self-upgrade gate. Every leg
     * defaults to "not measured"; see UpgradeEvidence. */
    UpgradeEvidence                                 upgrade_evidence;
    /* Appended last: instruction-guard findings from external content read in
     * this cycle. Entries are "<source>:<class>" (e.g.
     * "workspace:src/x.cpp:instruction:ignore-previous"). A finding is audit
     * data only - it is never an action and never changes control flow. */
    std::vector<std::string>                        untrusted_findings;
    /* Appended last: the hardware profile selected for this cycle. The rung is
     * always one of SCALAR/SSE4.2/AVX2/AVX2+FMA/AVX-512 and is attested on the
     * host; the flags are the exact compile flags the cycle used. */
    std::string                                     hardware_rung;
    std::string                                     hardware_compile_flags;
    /* Appended last: the per-phase context staging receipt (P0..P6). Each entry
     * records the classes a phase was allowed to see, the classes it actually
     * included, the classes it was refused, and every truncation. */
    std::vector<PhaseContextReceipt>                context_receipts;
    /* Appended last: the AST-hole advisory ledger. The fragment grammar check
     * is advisory once the assembled translation unit compiles; both outcomes
     * are recorded so an advisory override is never silent. */
    uint32_t                                        ast_hole_accepted = 0;
    uint32_t                                        ast_hole_advisory_overridden = 0;
    uint32_t                                        splice_rejected = 0;
    /* Appended last: the per-attempt P4 table (synthesis and repair). */
    std::vector<SynthesisAttemptRecord>             synthesis_attempts;
    /* Appended last: libraries added by the one-shot link retry when the first
     * compile of a candidate/oracle failed with unresolved symbols (e.g.
     * "ssl", "crypto"). Empty when no retry was needed. */
    std::vector<std::string>                        link_retry_libs;
    /* Appended last: the seal-policy decision that replaced the ad-hoc P5
     * adoption branch. `seal_policy_source` is "file" when .cyber/seal_policy
     * was read or "default" otherwise; `seal_policy_nodata` is the typed
     * NODATA reason for the default. `seal_adopted` is the policy's decision
     * and `seal_rule_applied` the exact rule summary that produced it. */
    std::string                                     seal_policy_source;
    std::string                                     seal_policy_sha256;
    std::string                                     seal_policy_nodata;
    bool                                            seal_adopted = false;
    std::string                                     seal_rule_applied;
    std::string                                     seal_missing;
    std::string                                     seal_violated;
    /* Appended last: the self-evolution step run after the cycle. The step is
     * appended to <repo>/.cyber/evolution.jsonl; `evolution_json` is exactly
     * that line (without the newline) and `evolution_next_paths` the
     * directive's hypothesis entries surfaced for the conductor. */
    std::string                                     evolution_decision;
    std::string                                     evolution_json;
    std::vector<std::string>                        evolution_next_paths;
    /* Appended last: the exact TOST-waiver reason when the seal policy waived
     * the tost leg for a non-performance goal with no measurable bench axis and
     * full compensating evidence. Empty when no waiver was granted. It is
     * recorded in the P5 receipt as verify.seal_waiver. */
    std::string                                     seal_tost_waiver;
    /* Appended last: the bounded seal-repair accounting for this cycle. Every
     * attempt is one row; `sealed` can only be true after a sealed cycle and
     * never for a STOP attempt. `mutation_evidence` is the bounded evidence the
     * next synthesis/repair prompt may carry. */
    std::string                                     seal_repair_action;
    uint32_t                                        seal_repair_attempt = 0;
    uint32_t                                        seal_repair_max_attempts = 0;
    std::string                                     seal_repair_reason;
    std::vector<cyber::seal::SealAttemptRecord>      seal_attempts;
    cyber::seal::MutationEvidence                   mutation_evidence;
};

/* ============================================================================
 * TTC PRM-provenance codec (P4 receipt -> replay)
 * ============================================================================
 * The TTC winner's PRM provenance is evidence, not a number to recompute: a
 * MODEL prior must never be re-read as a MEASUREMENT, and a receipt written
 * before the field existed must read as NODATA, never as MEASURED. The codec
 * is one LF-free line of `key=value` fields:
 *
 *   ttc/v1|found=<0|1>|id=<winning_id>|score=<round-trip double>|state=<state>
 *
 * `state` is the last field, so it keeps any ':' '(' ')' ';' it already uses;
 * only a literal '|' or newline would be ambiguous and the typed states never
 * contain one. `score` uses std::to_chars/from_chars shortest round-trip
 * representation, so a finite score is restored bit-exactly.
 *
 * Backward compatibility: an empty line or a line without a `state=` field
 * (every receipt persisted before this field existed) deserializes to
 * winning_state == "NODATA:unset". found/id/score are restored independently;
 * a MEASURED state is only ever taken from the state field, never inferred
 * from found or a numeric score.
 * ========================================================================== */

/* Assign a typed PRM provenance to a candidate patch. `value` is absent when
 * no provenance exists at all; `measured` is true only for real evidence. A
 * prior keeps its documented number in prm_score so the number and the typed
 * state agree, but prm_measured stays false so no ranking can weight it. */
inline void assign_prm_provenance(cyber::fleet::CandidatePatch& patch,
                                  std::optional<double> value,
                                  bool measured,
                                  std::string_view typed_state) {
    if (!value.has_value()) {
        patch.prm_score = 0.0;
        patch.prm_measured = false;
        patch.prm_state = "NODATA:unset";
        return;
    }
    patch.prm_score = *value;
    patch.prm_measured = measured;
    if (measured) {
        patch.prm_state = "MEASURED";
    } else {
        patch.prm_state = typed_state.empty() ? std::string("NODATA:unset")
                                             : std::string(typed_state);
    }
}

inline std::string ttc_selection_state_line(const cyber::fleet::TtcSelection& sel) {
    char score_buf[64] = {};
    const auto score_res =
        std::to_chars(score_buf, score_buf + sizeof(score_buf) - 1, sel.winning_score);
    std::string out = "ttc/v1|found=";
    out += sel.found ? "1" : "0";
    out += "|id=";
    out += sel.winning_id;
    out += "|score=";
    if (score_res.ec == std::errc{}) {
        out.append(score_buf, score_res.ptr);
    } else {
        out += "NODATA:score-unrepresentable";
    }
    out += "|state=";
    out += sel.winning_state.empty() ? std::string_view("NODATA:unset")
                                    : std::string_view(sel.winning_state);
    return out;
}

inline cyber::fleet::TtcSelection ttc_selection_state_parse(std::string_view line) {
    cyber::fleet::TtcSelection sel;
    /* Typed absence, never the empty string and never MEASURED. */
    sel.winning_state = "NODATA:unset";
    if (line.empty()) return sel;

    const auto field = [&line](std::string_view key) -> std::optional<std::string_view> {
        std::string needle = "|";
        needle += key;
        needle += '=';
        std::size_t start = 0;
        const std::size_t pos = line.find(needle);
        if (pos == std::string_view::npos) {
            needle.erase(needle.begin()); /* allow the key at the very start */
            if (!line.starts_with(needle)) return std::nullopt;
            start = needle.size();
        } else {
            start = pos + needle.size();
        }
        const std::size_t end = line.find('|', start);
        return line.substr(start, end == std::string_view::npos ? std::string_view::npos
                                                                : end - start);
    };

    if (const auto v = field("found"); v.has_value()) sel.found = (*v == "1");
    if (const auto v = field("id"); v.has_value()) sel.winning_id = std::string(*v);
    if (const auto v = field("score"); v.has_value() && !v->empty()) {
        double parsed = 0.0;
        const auto res =
            std::from_chars(v->data(), v->data() + v->size(), parsed);
        if (res.ec == std::errc{} && res.ptr == v->data() + v->size() &&
            std::isfinite(parsed)) {
            sel.winning_score = parsed;
        }
    }
    constexpr std::string_view kStateKey = "|state=";
    const std::size_t state_pos = line.find(kStateKey);
    if (state_pos != std::string_view::npos) {
        const std::string_view state = line.substr(state_pos + kStateKey.size());
        if (!state.empty()) sel.winning_state = std::string(state);
    }
    return sel;
}

/* Compare the exported symbol sets of two real build artifacts with nm.
 * NODATA:abi-unmeasurable is returned when either artifact is missing or
 * unreadable, or when the baseline exports nothing (an empty-vs-empty match is
 * not parity). */
AbiParityResult compare_abi_exports(const std::string& baseline_artifact,
                                    const std::string& candidate_artifact);

/* Runs a shell command as a real child process and measures the PEAK resident
 * set of the child process tree (wait4 rusage ru_maxrss plus /proc/<pid>/status
 * VmHWM sampled while it runs). stdout/stderr are captured together.
 * rss_measured is false only when no RSS observation was possible (the child
 * could not be started or no sample was readable); the reason is in `detail`. */
struct ChildRssResult {
    int         exit_code = -1;
    std::string output;
    bool        rss_measured = false;
    double      peak_rss_mib = 0.0;
    std::string detail; /* MEASURED:... or NODATA:... */
};

ChildRssResult run_child_capture_peak_rss(const std::string& shell_command);

/* Median of parsed bench samples (ns). The paired bench runs the timed child
 * several times per sample and keeps the median so a single scheduler spike
 * cannot move the TOST axis. Empty input is typed absence (nullopt), never 0. */
std::optional<double> median_bench_ns(const std::vector<double>& samples);

/* How many times the timed child is repeated inside one bench sample. The
 * median of these repetitions is the sample; documented so a caller reading
 * the invocation order can account for it. */
inline constexpr int kBenchInnerRepetitions = 3;

/* One-shot link repair. `missing_link_libraries` reads real linker output
 * ("undefined reference to `SSL_get_verify_result'") and returns the -l names
 * that most plausibly provide the unresolved symbols, in a stable order.
 * `compile_with_link_retry` runs the command; if it fails with unresolved
 * symbols it appends the detected -l flags and retries exactly once, reporting
 * every added library. A second failure is returned as-is. */
std::vector<std::string> missing_link_libraries(const std::string& linker_output);

struct LinkRetryOutcome {
    bool                     ok = false;
    int                      exit_code = -1;
    std::string              output;
    std::vector<std::string> added_libs; /* e.g. {"ssl", "crypto"} */
    std::string              command;   /* the command that produced `output` */
};

LinkRetryOutcome compile_with_link_retry(const std::string& compile_cmd);

/* Replay a receipt chain from genesis: prev_sha links, recomputed receipt
 * hashes and strict Lamport monotonicity. measured is true only when every
 * link matched; a divergence is a typed RED. */
ReplayOutcome replay_receipt_chain(const std::vector<ReceiptV2>& receipts);

/* One work item driven through the P0..P6 phase DAG. `run` executes a single
 * phase and returns its rc (0 = success; nonzero stops dependents, which get a
 * NODATA:upstream-failed receipt). */
struct PhaseTask {
    std::string                                         work_id;
    std::function<int(cyber::sched::PhaseId)>           run;
};

struct PhaseDagOutcome {
    bool                                  ok = true;
    std::string                           error;
    std::vector<cyber::sched::NodeReceipt> receipts;
    std::vector<cyber::sched::NodeReceipt> replay;
};

/* Drives one or more PhaseTasks through a bounded PhaseScheduler. Each item
 * gets P0..P6 chained P(n) -> P(n-1); different items may run concurrently
 * (bounded by max_workers / max_in_flight_items) while the scheduler's
 * per-item lease keeps the phases of one item strictly serial. */
PhaseDagOutcome run_phase_dag(const std::vector<PhaseTask>& tasks,
                              uint32_t max_workers,
                              uint32_t max_in_flight_items,
                              uint64_t deadline_ns = 0);

/* Classify a real rejection reason into a baseline kind. */
BaselineKind classify_baseline(const std::string& reason, const CycleResult& out);

/* Deterministic, deduplicated next-experiment taxonomy for a baseline kind. */
std::vector<NextPath> derive_next_paths(BaselineKind kind,
                                        const std::string& reason,
                                        const std::string& target_file,
                                        const std::string& target_symbol);

/* One bounded seal-repair decision. `action` is the fixed-policy action for the
 * typed reason; `retry` is true only when another attempt may run (the action
 * is not STOP and the ledger is not exhausted). `recorded` is true when this
 * decision appended a row to the ledger. */
struct SealRepairStep {
    cyber::seal::SealRepairAction action = cyber::seal::SealRepairAction::Stop;
    std::string                   reason;
    std::string                   detail;
    bool                          recorded = false;
    bool                          retry = false;
};

/* Pure decision over the fixed policy table and the attempt ledger.
 *
 * - A STOP directive is always recorded and never retried.
 * - A directive is recorded only while the ledger has room; when it is
 *   exhausted the LAST typed reason is preserved verbatim and no row is added.
 * - `sealed_outcome` records the successful attempt under the action that
 *   produced it. It can never be recorded for a STOP action (the ledger
 *   refuses it), and it never emits a P6 receipt by itself - the seal stays in
 *   phase6.
 *
 * This is the one decision function the P5 seal-repair loop uses, exposed so it
 * can be tested directly without driving a full compile/test/mutation cycle. */
SealRepairStep seal_repair_step(cyber::seal::SealAttemptLedger& ledger,
                                const std::string& typed_reason,
                                bool real_definition,
                                const cyber::seal::MutationEvidence& mutation,
                                bool sealed_outcome = false);

/* Bounded mutation evidence from a real mutation-gate report. Survivors keep
 * the mutator's own classification; excluded (unreachable / proven-equivalent)
 * mutants are counted, never presented as survivors. */
cyber::seal::MutationEvidence mutation_evidence_from(
    const cyber::metrology::MutationGateReport& report);

/* Renders the bounded [PRIOR_SEAL_REJECTION] prompt block from mutation
 * evidence. Excluded (PROVEN_EQUIVALENT / UNREACHABLE) survivors are dropped
 * first. The whole block, every field and the survivor count are bounded by
 * `max_bytes` (a prompt cap supplied by the caller). Empty when there is
 * nothing to say or max_bytes == 0. Deterministic for equal inputs. */
std::string render_prior_seal_rejection(const cyber::seal::MutationEvidence& evidence,
                                       const std::string& reason,
                                       uint32_t attempt,
                                       uint32_t max_attempts,
                                       std::size_t max_bytes);

class AutonomousPipeline {
public:
    explicit AutonomousPipeline(PipelineConfig config);
    ~AutonomousPipeline();

    AutonomousPipeline(const AutonomousPipeline&) = delete;
    AutonomousPipeline& operator=(const AutonomousPipeline&) = delete;

    /* Run one complete autonomous R&D cycle (P0..P6, or P1..P6 after P5->P1 escalation). */
    CycleResult run_cycle(const CycleRequest& req);

    /* Verify entire receipt chain across all cycles run by this orchestrator. */
    bool verify_receipt_chain(std::string* err_out = nullptr) const {
        return receipt_emitter_.verify_receipt_chain(err_out);
    }

    const ReceiptChainEmitter&                receipt_emitter() const noexcept { return receipt_emitter_; }
    ReceiptChainEmitter&                      mutable_receipt_emitter() noexcept { return receipt_emitter_; }
    const cyber::kg::HyperKG&                 kg() const noexcept { return kg_; }
    const cyber::control::CpnFsm&             fsm() const noexcept { return fsm_; }
    const cyber::control::CyberneticGovernor& governor() const noexcept { return governor_; }
    const cyber::metrology::EyeEngine&        eye_engine() const noexcept { return eye_; }
    cyber::storage::AsyncWalWriter&           wal() noexcept { return *wal_; }
    const cyber::fleet::LmStudioConfig&       lmstudio_config() const noexcept { return cfg_.lmstudio_config; }

private:
    std::string read_file_text(const std::string& path) const;
    bool        write_file_text(const std::string& path, const std::string& content) const;
    void        ingest_repo_sources();
    cyber::cognitive::CsrGraphView build_gnn_csr_view() const;
    std::vector<std::array<int32_t, cyber::cognitive::kLatentDim>> build_gnn_features() const;
    std::string resolve_target_cid(std::string_view target_file, std::string_view target_symbol) const;
    std::string sql_escape(std::string_view s) const;
    std::vector<std::string> query_dynamic_steering_remedies(std::string_view model_id) const;

    void push_telemetry(CycleResult& out,
                        uint32_t event_kind,
                        uint32_t source_cid,
                        uint32_t target_cid,
                        uint32_t flags,
                        int64_t metric_q16);

    bool emit_and_persist_receipt(CycleResult& out, ReceiptV2 draft, std::string* err_out = nullptr);

    PipelineConfig                                  cfg_;
    cyber::core::LamportClock                       clock_;
    cyber::control::CpnFsm                          fsm_;
    cyber::control::CyberneticGovernor              governor_;
    cyber::control::LamportEventLog                 event_log_;
    cyber::kg::AstIngestor                          ast_ingestor_;
    cyber::kg::HyperKG                              kg_;
    cyber::cognitive::MetaGNN                       meta_gnn_;
    cyber::fortress::FortressEngine                 fortress_;
    cyber::metrology::EyeEngine                     eye_;
    std::unique_ptr<cyber::storage::AsyncWalWriter> wal_;
    ReceiptChainEmitter                             receipt_emitter_;

    uint32_t cycle_number_ = 0;
    uint32_t sealed_count_ = 0;
    uint32_t rollback_count_ = 0;
    uint32_t lease_conflict_count_ = 0;
    uint32_t consecutive_t3_green_ = 0;
    uint32_t open_crit_high_ = 0;
    bool     recon_completed_ = false;
    /* Per-cycle receipt scope. The emitter itself stays append-only (the
     * events table and the emitter keep the full history), but the independent
     * seal verifier judges only the receipts this cycle emitted. The origin is
     * the chain head observed at cycle entry, so the first receipt of the
     * cycle is still prev-linked to the previous cycle instead of genesis. */
    std::string cycle_receipt_origin_;
    /* Per-cycle receipt-write timing (reset at the start of run_cycle). The
     * first and last writes bound the measured seal-overhead delta. */
    uint64_t receipt_write_ns_first_ = 0;
    uint64_t receipt_write_ns_last_ = 0;
    uint32_t receipt_write_count_ = 0;
};

/* ============================================================================
 * Multi-file changeset verification (Plan 30 §7.6.1)
 * ============================================================================
 *
 * verify_changeset() runs a fixed, ordered stage list over a multi-file diff
 * living in a shadow worktree and returns one typed result per stage plus an
 * aggregate verdict. It composes the same stage machinery the P5 phase uses -
 * candidate compile/test, the baseline-relative Fortress adjudication,
 * diff-scoped mutation, paired TOST, ABI parity, the exact Clopper-Pearson
 * waiver, the U20 flow graph and U22 auth_sign - instead of re-implementing it.
 *
 * Honesty contract (AGENTS.md §2):
 *   - A stage with missing evidence is NODATA:<reason>, never a pass.
 *   - overall_verdict is PASS only when every stage is Pass; any Fail makes it
 *     FAIL; otherwise it is NODATA. `sealed` is true only for PASS.
 *   - No plane grades its own output: producer_plane != judge_plane.
 */

enum class ChangesetStageStatus : uint8_t { Pass = 0, Fail = 1, NoData = 2 };

const char* to_string(ChangesetStageStatus status) noexcept;

/* One typed stage result. `detail` always starts with MEASURED:, RED: or
 * NODATA: so a consumer can branch on it without parsing prose. */
struct ChangesetStageResult {
    std::string          stage;
    ChangesetStageStatus status = ChangesetStageStatus::NoData;
    std::string          detail;
    double               value = 0.0;
    uint64_t             n = 0;      /* denominator (mutants / samples / files) */
    uint64_t             killed = 0; /* numerator (killed mutants) */
};

struct ChangesetVerifyRequest {
    std::filesystem::path    worktree_root;     /* shadow worktree U01 */
    std::filesystem::path    baseline_root;     /* pristine tree for baseline-relative checks */
    std::filesystem::path    private_build_dir; /* U21 cache / -MMD .d files */
    std::vector<std::string> modified_files;    /* paths relative to both roots */
    std::string              goal_kind;        /* "Correctness" | "Performance" | "Refactor" | "Security" | "Frontier" */
    std::string              tree_sha256;
    std::string              compile_cmd_template; /* {SRC} and {BIN} */
    std::string              test_cmd_template;    /* {BIN} and {SRC} */
    std::string              bench_cmd_template;   /* {BIN} and {SRC} */
    std::vector<cyber::metrology::AxisSamples> tost_axes; /* explicit paired samples */
    int                      tost_bench_runs = 0;
    double                   spec_mde = 0.0;
    double                   mutation_min_kill_rate = 0.85;
    bool                     mutation_measure_coverage = true;
    double                   tost_waiver_cp_bar = 0.85;
    uint32_t                 tost_waiver_min_mutants = 6;
    /* Mutation evidence supplied by a caller when the live gate could not run;
     * used only for the TOST waiver decision, never reported as a measurement. */
    uint32_t                 mutation_killed = 0;
    uint32_t                 mutation_reachable = 0;
    /* Production files fed to the U20 flow graph (relative to both roots). */
    std::vector<std::string> reachability_files;
    std::string              model_id;
    std::string              producer_family;
    std::string              judge_family;
    std::string              honeypot_oracles_dir; /* optional fortress honeypot corpus */
    bool                     require_redteam_twin = true;
};

struct ChangesetVerifyReport {
    bool        sealed = false;
    std::string producer_plane{"L4_SYNTH"};
    std::string judge_plane{"L5_VERIFY"};
    std::string overall_verdict{"NODATA"}; /* PASS | FAIL | NODATA */
    double      verifier_power_score = 0.0; /* U02 calibration is Lane L4.4, not gated here */
    double      adjusted_kill_rate = 0.0;
    double      cp95_lower_bound = 0.0;
    uint32_t    killed_mutants = 0;
    uint32_t    reachable_mutants = 0;
    bool        fortress_clean = false;
    bool        abi_parity_ok = false;
    bool        honeypot_ok = false;
    bool        reachability_ok = false;
    bool        accounting_ok = false;
    std::string hmac_signature_hex;
    std::string receipt_sha256;
    std::string refusal_code;
    std::vector<ChangesetStageResult> stages;
};

/* Runs the 9 typed stages (compile, u13_rts, diff_mutator, fortress,
 * abi_parity, tost, u20_reachability, accounting, u22_hmac) and seals only a
 * full PASS. */
ChangesetVerifyReport verify_changeset(const ChangesetVerifyRequest& req);

} // namespace cyber::pipeline

/* ============================================================================
 * U17 - 5-rung graceful degradation ladder (Plan 30 §6.17)
 * ============================================================================
 *
 * The supervisor asks one question per tick: which capabilities are provably
 * still available?  The answer is a rung, never a mood:
 *
 *   Rung0 FullFrontier      cloud reachable, local GPU allowed
 *   Rung1 CloudSleepMode    21:00-09:00 local or thermal cliff: cloud + CPU only
 *   Rung2 LocalAirGapped    total cloud outage: local GPU/CPU engines
 *   Rung3 DeterministicOps  night + cloud outage: 0 LLM calls, maintenance only
 *   Rung4 SafeQuiesce       disk reserve breach or fatal DB error: stop writes
 *
 * Implemented in src/control/governor.cpp.  The ladder never opens a socket and
 * never touches the GPU: evaluate() is a pure classification and run() is a
 * dispatcher over tasks the daemon registers.  At Rung3 every network/GPU task
 * is refused by construction, so "zero LLM calls" is a property of the code,
 * not of the caller's discipline.
 */
namespace cyber::control {

enum class DegradationRung : uint8_t {
    Rung0_FullFrontier     = 0, /* SubQ + OpenCode + daytime LM Studio + NetRails */
    Rung1_CloudSleepMode   = 1, /* sleep zone or >= 76 C: local GPU unloaded, cloud + CPU */
    Rung2_LocalAirGapped   = 2, /* total cloud outage: local GPU, ModelLab, z3, HNSW */
    Rung3_DeterministicOps = 3, /* night + cloud outage: 0 LLM calls, maintenance only */
    Rung4_SafeQuiesce      = 4, /* disk reserve breach / fatal DB: stop writes, flush receipts */
};

std::string_view degradation_rung_name(DegradationRung rung) noexcept;

/* One host-envelope observation.  Every field is a measurement or an explicit
 * absence; nothing defaults to a comfortable truth.  cloud_ok == false means
 * "not proven available" (fail-closed), never "proven down". */
struct DegradationInputs {
    bool cloud_ok = false;          /* at least one cloud provider usable */
    bool local_gpu_allowed = false; /* outside the sleep zone AND below the thermal cliff */
    bool disk_ok = false;           /* free space above the reserve */
    bool db_ok = false;             /* control ledger writable */
    int  local_hour_24 = -1;        /* resolved local hour, -1 = unreadable clock */
};

/* What a rung permits.  Rung3 is the zero-LLM maintenance mode: no network, no
 * GPU, deterministic tasks only. */
struct DegradationPlan {
    DegradationRung          rung = DegradationRung::Rung4_SafeQuiesce;
    bool                     llm_dispatch_allowed = false;
    bool                     local_gpu_allowed = false;
    bool                     writes_allowed = false;
    bool                     deterministic_maintenance = false;
    std::vector<std::string> deterministic_tasks;
    std::string              reason;
};

DegradationPlan evaluate_degradation_rung(const DegradationInputs& in) noexcept;

/* Resolves the local hour once with localtime_r() (21:00-09:00 is the sleep
 * zone) and derives local_gpu_allowed.  An unreadable clock cannot prove the
 * machine is awake, so the GPU is NOT allowed and the plan carries
 * NODATA:local-hour-unreadable - it is never promoted to a safe window.
 * thermal_lockout is injected by the caller (U14 measurement), so tests never
 * hammer real hardware. */
DegradationInputs probe_degradation_inputs(bool cloud_ok, int local_hour_24 = -1,
                                           bool thermal_lockout = false,
                                           bool disk_ok = true, bool db_ok = true) noexcept;

enum class MaintenanceTaskClass : uint8_t {
    Deterministic = 0, /* CPU-only, no socket, no GPU */
    Network       = 1, /* opens a socket: refused outside Rung0/Rung1 */
    Gpu           = 2, /* touches the GPU: refused unless local_gpu_allowed */
};

struct DegradationCounters {
    uint32_t network_calls = 0; /* incremented only when a Network task runs */
    uint32_t gpu_calls = 0;     /* incremented only when a Gpu task runs */
    uint32_t maintenance_tasks_run = 0;
    uint32_t maintenance_tasks_skipped = 0;
};

struct DegradationReceipt {
    DegradationRung          rung = DegradationRung::Rung4_SafeQuiesce;
    std::vector<std::string> completed;
    std::vector<std::string> skipped; /* "<task>:<typed reason>" */
    DegradationCounters      counters;
    std::string              nodata_reason; /* empty when every planned task ran */
    std::string              receipt_sha256;
};

/* One deterministic task.  Returns false with a typed NODATA on failure; it
 * must never report success it did not achieve. */
using DeterministicTask = std::function<bool(std::string* nodata)>;

class DegradationLadder {
public:
    DegradationLadder();

    /* Pure classification; records the rung for telemetry. */
    DegradationPlan evaluate(const DegradationInputs& in) noexcept;

    /* Re-registering a name replaces the previous task. */
    void register_task(std::string name, MaintenanceTaskClass klass, DeterministicTask task);

    /* Dispatches plan.deterministic_tasks.  Tasks the daemon did not register
     * are skipped with NODATA:task-unwired, never counted as done.  A Network
     * or Gpu task is refused whenever the rung does not permit it.  now_ns is
     * bound into the receipt; 0 keeps the receipt reproducible. */
    DegradationReceipt run(const DegradationPlan& plan, uint64_t now_ns = 0);

    DegradationRung last_rung() const noexcept { return last_rung_; }
    const std::string& last_receipt_sha256() const noexcept { return last_receipt_sha256_; }

private:
    struct RegisteredTask {
        std::string       name;
        MaintenanceTaskClass klass = MaintenanceTaskClass::Deterministic;
        DeterministicTask fn;
    };
    std::vector<RegisteredTask> tasks_;
    DegradationRung             last_rung_ = DegradationRung::Rung0_FullFrontier;
    std::string                 last_receipt_sha256_;
};

} // namespace cyber::control
