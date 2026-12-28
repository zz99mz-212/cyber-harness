#pragma once

/*
 * cyber::iso Layer 2 - universal model capability profile and the online
 * calibration matrix (Plan 31, section 5.3, Appendix A.2, REQ-31-24).
 * ==================================================================
 *
 * Every (provider, model) pair has a ModelIsoProfile. A profile that has
 * never been probed carries Beta(1, 1) priors on every axis, effective
 * context cliff 0 (or the conservative planning prior) and the typed
 * absence marker `NODATA:uncalibrated` - never a zero-as-unknown and never
 * a green assertion.
 *
 * CalibrationMatrix is the single owner of profiles keyed by
 * (provider, model). Live observations update five Beta posteriors, eight
 * context-length accuracy bins and a split-conformal residual series. The
 * matrix serialises to a canonical JSON document whose SHA-256 is stable
 * across save -> destroy -> load.
 *
 * Absence is typed:
 *   - effective_context_cliff == 0        => NODATA:uncalibrated
 *   - effective_horizon_steps == 0        => NODATA:uncalibrated
 *   - calibrated_hole_cap_tok == 0        => NODATA:uncalibrated
 *   - calibration_state begins "NODATA"  => no probe/observation yet
 *
 * The capability lower credible bound is the weighted posterior LCB
 *   C_lcb(m) = 0.30*ast + 0.25*tool + 0.20*compile + 0.15*nonhalluc + 0.10*diff
 * with each axis at z = 1.645 (one-sided 95%).
 */

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::iso {

/* Wire dialect of a provider. Unknown is the default-deny value; the six
 * named families are the dialects DialectCompiler lowers U-Tool-IR into. */
enum class DialectFamily : uint8_t {
    Unknown            = 0,
    LlamaCppGbnf       = 1,
    OpenAiStrictSchema = 2,
    AnthropicMessages  = 3,
    GeminiNative       = 4,
    SubqSavantReasoning = 5,
    OpenAiCompatBearer = 6,
};

const char* dialect_family_name(DialectFamily dialect) noexcept;

/* Where a provider puts chain-of-thought. The decoder must gate on this,
 * never on a hard-coded `</think>`. */
enum class ReasoningChannel : uint8_t {
    None              = 0,
    InlineThinkTags   = 1,
    SeparateField     = 2,
    AnthropicThinking = 3,
    GeminiThought     = 4,
};

const char* reasoning_channel_name(ReasoningChannel channel) noexcept;

/* Beta-Bernoulli posterior. Beta(1, 1) is uniform: mean 0.5, zero trials. */
struct BetaPosterior {
    static constexpr double kDefaultZ = 1.645;

    double alpha = 1.0;
    double beta  = 1.0;

    void update(bool success) noexcept {
        if (success) alpha += 1.0;
        else         beta  += 1.0;
    }

    double mean() const noexcept { return alpha / (alpha + beta); }

    double stddev() const noexcept {
        const double s = alpha + beta;
        return std::sqrt((alpha * beta) / (s * s * (s + 1.0)));
    }

    double lcb(double z = kDefaultZ) const noexcept {
        return std::clamp(mean() - z * stddev(), 0.0, 1.0);
    }

    uint64_t trials() const noexcept {
        return static_cast<uint64_t>(std::max(0.0, (alpha + beta) - 2.0));
    }
};

/* Upper edge of each context-length accuracy bin, in prompt tokens. */
inline constexpr size_t kContextBins = 8;
inline constexpr std::array<uint64_t, kContextBins> kContextBinUpperTokens = {
    4096, 8192, 16384, 32768, 65536, 131072, 262144, 4000000
};

/* A higher bin is "degraded" when its mean accuracy falls below
 * kContextCliffFraction * bin[0] mean with at least kContextCliffMinSamples. */
inline constexpr double kContextCliffFraction  = 0.85;
inline constexpr uint64_t kContextCliffMinSamples = 5;
inline constexpr double kContextBaseAccuracyPrior = 0.80;

/* Split-conformal target miscoverage and its bounded residual window. */
inline constexpr double kConformalAlpha     = 0.10;
inline constexpr double kDefaultConformalQHat = 0.25;
inline constexpr size_t kConformalWindow    = 256;

/* Conservative planning prior until a probe lands. It is an estimate, not a
 * calibration: calibration_state stays NODATA:uncalibrated. */
inline constexpr uint64_t kConservativeNominalWindowTokens = 8192;
inline constexpr uint64_t kConservativeContextCliffTokens  = 6144;

/* Capability LCB weights (Plan 31 section 5.4). */
inline constexpr double kWeightAstPatch    = 0.30;
inline constexpr double kWeightToolIr      = 0.25;
inline constexpr double kWeightFirstCompile = 0.20;
inline constexpr double kWeightNonHalluc   = 0.15;
inline constexpr double kWeightDiffAnchor  = 0.10;

inline constexpr std::string_view kUncalibratedState = "NODATA:uncalibrated";

struct ModelIsoProfile {
    std::string provider;
    std::string model;

    DialectFamily    dialect           = DialectFamily::Unknown;
    ReasoningChannel reasoning_channel = ReasoningChannel::None;

    bool supports_wire_grammar     = false;
    bool supports_wire_json_schema = false;
    bool supports_reasoning_effort = false;
    std::vector<std::string> allowed_efforts;
    std::optional<double>    fixed_temperature;

    uint64_t nominal_window_tokens   = kConservativeNominalWindowTokens;
    uint64_t effective_context_cliff = 0; /* 0 => NODATA:uncalibrated */
    uint32_t effective_horizon_steps = 0; /* 0 => NODATA:uncalibrated */
    uint32_t calibrated_hole_cap_tok = 0; /* 0 => NODATA:uncalibrated */

    BetaPosterior tool_ir_compliance{};
    BetaPosterior ast_patch_accuracy{};
    BetaPosterior diff_anchor_accuracy{};
    BetaPosterior first_try_compile{};
    BetaPosterior non_hallucination{};
    std::array<BetaPosterior, kContextBins> ctx_bin_accuracy{};

    double      conformal_q_hat               = kDefaultConformalQHat;
    double      mean_reasoning_overhead_ratio = 0.0;
    bool        probed                       = false;
    uint64_t    live_observations            = 0;
    std::string probe_receipt_sha256;
    std::string calibration_state            = std::string(kUncalibratedState);

    /* True only when a real cliff was measured. A nonzero conservative prior
     * with a NODATA state is deliberately not "calibrated". */
    bool context_cliff_calibrated() const noexcept {
        return effective_context_cliff != 0 &&
               calibration_state.rfind("NODATA", 0) != 0;
    }

    double capability_lcb() const noexcept {
        return kWeightAstPatch * ast_patch_accuracy.lcb() +
               kWeightToolIr * tool_ir_compliance.lcb() +
               kWeightFirstCompile * first_try_compile.lcb() +
               kWeightNonHalluc * non_hallucination.lcb() +
               kWeightDiffAnchor * diff_anchor_accuracy.lcb();
    }

    /* The calibrated capability index, or nullopt when nothing has been
     * measured. An uncalibrated profile is NODATA, never a prior guess such
     * as 0.5 or 0.9. */
    std::optional<double> capability_index() const noexcept {
        if (calibration_state.rfind("NODATA", 0) == 0) return std::nullopt;
        return capability_lcb();
    }
};

/* One live dispatch outcome. Every axis is a binary success/failure so the
 * posteriors stay conjugate and auditable. */
struct IsoObservation {
    std::string provider;
    std::string model;
    uint64_t    prompt_tokens         = 0;
    uint32_t    reasoning_tokens      = 0;
    uint32_t    code_tokens           = 0;
    bool        tool_ir_valid         = true;
    bool        patch_applied_cleanly = false;
    bool        compiled_first_try    = false;
    bool        hallucinated_symbol   = false;
    bool        p6_sealed             = false;
    double      predicted_p_seal      = 0.5;
};

/* The single owner of calibrated profiles. Not copyable or movable because it
 * holds a lock; load()/from_json() return a unique_ptr.
 *
 * Thread safety: every public method locks mu_. from_json() fills a fresh,
 * unshared instance before returning it, so no lock is needed there.
 */
class CalibrationMatrix {
public:
    CalibrationMatrix() = default;
    ~CalibrationMatrix() = default;

    CalibrationMatrix(const CalibrationMatrix&) = delete;
    CalibrationMatrix& operator=(const CalibrationMatrix&) = delete;
    CalibrationMatrix(CalibrationMatrix&&) = delete;
    CalibrationMatrix& operator=(CalibrationMatrix&&) = delete;

    /* Returns the recorded profile, or the strict conservative prior with
     * NODATA:uncalibrated when the pair was never seen. */
    ModelIsoProfile profile_or_conservative_prior(std::string_view provider,
                                                  std::string_view model) const;

    /* Installs a probed profile (IsoProbeSuite output, SHA-bound receipt). */
    void record_probe(const ModelIsoProfile& probed);

    /* Folds one live observation into posteriors, context bins, the effective
     * cliff and the split-conformal residual quantile. */
    void observe(const IsoObservation& obs);

    /* Canonical, locale-independent JSON. Stable field order, std::map order,
     * shortest round-trip floating-point text. */
    std::string to_json() const;

    /* Strict parse; returns nullptr on malformed input or a schema mismatch.
     * Never returns a partially parsed matrix. */
    static std::unique_ptr<CalibrationMatrix> from_json(std::string_view text);

    /* Named aliases for the canonical in-memory serialization pair: the JSON
     * text is the document, not a side effect of touching the filesystem. */
    std::string save_json() const { return to_json(); }
    static std::unique_ptr<CalibrationMatrix> load_json(std::string_view text) {
        return from_json(text);
    }

    bool save(const std::string& path) const;
    static std::unique_ptr<CalibrationMatrix> load(const std::string& path);

    /* SHA-256 of to_json(); stable across save -> destroy -> load. */
    std::string canonical_sha256() const;

    size_t profile_count() const;
    size_t residual_count(std::string_view provider, std::string_view model) const;

private:
    static ModelIsoProfile conservative_prior(std::string_view provider,
                                              std::string_view model);

    mutable std::mutex mu_;
    std::map<std::pair<std::string, std::string>, ModelIsoProfile> profiles_;
    std::map<std::pair<std::string, std::string>, std::vector<double>> residuals_;
};

} // namespace cyber::iso
