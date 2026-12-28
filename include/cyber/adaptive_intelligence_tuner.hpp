#pragma once

/*
 * cyber::Tune* - adaptive closed-loop inference / harness tuner.
 *
 * Complements the static per-model profiles in `model_tuning` (ModelTuner's
 * AIMD dials and the llama.cpp/LM Studio load-profile solver) and the
 * `hybrid_model_router` with a small, deterministic, single-model controller
 * for the *runtime* knobs of one inference loop:
 *
 *   loops          - how many refinement passes the harness allows (1..N)
 *   contrast_beta  - contrast/decode sharpening in [0, 1]
 *   context_tokens - working context window
 *   parallel       - concurrent lanes
 *
 * Every decision is taken inside a hard safety envelope (TuneEnvelope).  The
 * controller is intentionally conservative:
 *
 *   - An unsafe observation (non-finite field, !ok, KL above max_kl, norm
 *     ratio above max_norm_ratio, RSS above max_rss_mib) *fails closed*: the
 *     state and the decision are reset to the conservative minimum corner of
 *     the envelope, `violations` is incremented and `safe`/`fail_closed` are
 *     reported.  The state never drifts into an unsafe corner.
 *   - Otherwise the smoothed quality (EMA) drives an increase only when the
 *     gain exceeds `deadband`, and only by bounded steps (`max_loops_step`,
 *     `max_beta_step` quantized to 0.05).  Context/parallel are raised only
 *     when there is resource headroom (VRAM fraction below 0.85, RSS below the
 *     cap and latency below the target).
 *   - A regression or latency pressure walks every knob back toward the
 *     minimum by bounded steps.
 *   - A quality delta inside +/-deadband holds the current dials, so an
 *     alternating tiny signal cannot make the controller oscillate.
 *
 * Determinism: no clock, no randomness, no globals.  Given the same state and
 * observation stream the decisions are byte-identical, and the JSONL state
 * encoding has a fixed key order and shortest round-trip decimals.
 *
 * This layer is a classical CPU control loop: no quantum speedup is claimed.
 */

#include <cstdint>
#include <string>

namespace cyber {

/* Hard safety envelope for one model's runtime knobs.  The defaults are the
 * ship-safe values used when a caller has nothing better; validate with
 * tune_envelope_valid() before feeding a hand-built envelope to tune_step(). */
struct TuneEnvelope {
    int32_t loops_min = 1, loops_max = 5;
    double contrast_beta_min = 0.0, contrast_beta_max = 1.0;
    uint32_t context_tokens_min = 1024, context_tokens_max = 65536;
    uint32_t parallel_min = 1, parallel_max = 4;
    double max_kl = 0.30;
    double max_norm_ratio = 2.0;
    double max_rss_mib = 250.0;
    double max_latency_ms = 60000.0;
    double deadband = 0.05;
    double max_beta_step = 0.10;
    int32_t max_loops_step = 1;
};

/* One measured outcome of an inference/harness step.  `quality` is the scalar
 * the controller maximizes; kl/norm_ratio/rss_mib are the safety gauges. */
struct TuneObservation {
    bool ok = true;
    double latency_ms = 0;
    double quality = 0.0;
    double kl = 0.0;
    double norm_ratio = 1.0;
    double rss_mib = 0.0;
    double vram_used_fraction = 0.0;
    double acceptance_rate = 0.0;
    double entropy = 0.0;
};

/* Per-model controller state.  Persist it with tune_state_to_jsonl(). */
struct TuneState {
    std::string model_id;
    uint64_t steps = 0;
    double quality_ema = 0.0;
    double latency_ema = 0.0;
    double beta = 0.0;
    int32_t loops = 1;
    uint32_t context_tokens = 4096;
    uint32_t parallel = 1;
    uint32_t violations = 0;
};

/* The knobs to apply for the next inference step.  rationale is a static
 * string literal (never a dangling temporary). */
struct TuneDecision {
    int32_t loops = 1;
    double contrast_beta = 0.0;
    uint32_t context_tokens = 4096;
    uint32_t parallel = 1;
    bool safe = true;
    bool fail_closed = false;
    double quality_target = 0.0;
    const char* rationale = "";
};

/* True when env is internally consistent and finite: every min <= max, the
 * integer/count minima at least 1, and the caps/deadband/step values sane. */
bool tune_envelope_valid(const TuneEnvelope& env) noexcept;

/* Advance the controller by one observation and return the knobs to apply.
 * Mutates st (EMA, dials, steps, violations).  On an unsafe observation the
 * state is forced to the minimum corner and the decision is fail-closed. */
TuneDecision tune_step(TuneState& st, const TuneObservation& obs,
                       const TuneEnvelope& env);

/* Deterministic single-line encoding (no trailing newline):
 *   {"model_id":"...","steps":N,"quality_ema":x,"latency_ema":y,
 *    "beta":z,"loops":L,"context_tokens":C,"parallel":P,"violations":V} */
std::string tune_state_to_jsonl(const TuneState& st);

/* Parse a line produced by tune_state_to_jsonl().  Returns false and leaves
 * *out untouched on malformed JSON, a missing field, a non-finite number, or
 * an unsafe value (negative beta/latency, loops/context/parallel < 1). */
bool tune_state_from_jsonl(const std::string& line, TuneState* out);

/* Execution class tag for receipts: a deterministic classical CPU loop. */
const char* adaptive_tuner_execution_class() noexcept;

/* Deterministic self-contained canary for the adaptive tuner (REQ-44-10).
 * Exercises (a) an improving observation against a matched static/hold
 * control whose dials stay unchanged, (b) fail-closed rejection of a
 * non-finite/unsafe observation, (c) determinism across repeated runs, and
 * (d) the JSONL persistence round-trip.  Returns a typed status
 * ("PASS" | "FAIL:<reason>" | "NODATA:<reason>") and the SHA-256 of the
 * canonical observed artifact.  Classical CPU only; no quantum claim. */
struct AdaptiveTunerCanaryResult {
    bool ok{false};
    std::string status;
    std::string artifact_json;
    std::string artifact_sha256;
    int32_t treatment_loops{0};
    double treatment_beta{0.0};
    int32_t static_control_loops{0};
    double static_control_beta{0.0};
    bool matched_control_ok{false};
    bool fail_closed_ok{false};
    bool nonfinite_input_rejected{false};
    bool deterministic{false};
    bool persistence_roundtrip_ok{false};
    uint32_t nan_inf_count{0};
};

AdaptiveTunerCanaryResult adaptive_tuner_canary();

} // namespace cyber
