#pragma once

/* ============================================================================
 * One shared typed experiment receipt.
 *
 * The R&D surfaces (benchmark_inventor, frontier_arena, tournament, discovery)
 * each grew their own receipt shape.  They agree on the research-methodology
 * core, so it is factored here once:
 *
 *   hypothesis, metric + direction, pre-registered decision rule,
 *   baseline/matched control, ablations (id -> effect/verdict), seeds,
 *   kill line, retire condition, pre-registration digest,
 *   result verdict (HELD/KILLED/REJECTED/NODATA:<reason>),
 *   evidence references, and a canonical payload SHA-256.
 *
 * Honesty rules:
 *   - A field the surface genuinely does not have is a typed
 *     "NODATA:<reason>" string (or a NaN effect), never a fabricated value.
 *   - The pre-registration digest is sealed BEFORE the result.  Changing the
 *     decision rule (or any design field) after the result makes
 *     validate_experiment_receipt() refuse with a digest mismatch.
 *   - A positive verdict without an evidence reference is refused.
 *   - A missing matched control is refused; NODATA is never a pass.
 *
 * This receipt is carried BESIDE each surface's existing receipt.  It never
 * changes the surface's own content address, so persisted receipts and their
 * hashes stay valid.
 * ========================================================================== */

#include "cyber/core.hpp"

#include <charconv>
#include <cmath>
#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include <algorithm>

namespace cyber::experiment {

inline constexpr char kExperimentReceiptSchema[] = "cyber.experiment_receipt.v2";
inline constexpr char kExperimentReceiptLegacySchema[] = "cyber.experiment_receipt.v1";
inline constexpr char kExperimentMissingPrefix[] = "NODATA:missing-";
inline constexpr double kNoExperimentMeasurement =
    std::numeric_limits<double>::quiet_NaN();

/* Plan 38 five-level external-proof / replication ladder. */
enum class ProofLevel : std::uint8_t {
    SchemaOnly = 0,                  /* N0_SCHEMA_ONLY (no replication evidence) */
    RerunSameBinary = 1,             /* RERUN_SAME_BINARY */
    RerunIndependentHost = 2,        /* RERUN_INDEPENDENT_HOST */
    Reimplemented = 3,               /* REIMPLEMENTED */
    ExternalTasks = 4,               /* EXTERNAL_TASKS */
    MechanismAndPublicNegatives = 5, /* MECHANISM_AND_PUBLIC_NEGATIVES */
};

inline const char* proof_level_name(ProofLevel level) noexcept {
    switch (level) {
        case ProofLevel::SchemaOnly: return "N0_SCHEMA_ONLY";
        case ProofLevel::RerunSameBinary: return "RERUN_SAME_BINARY";
        case ProofLevel::RerunIndependentHost: return "RERUN_INDEPENDENT_HOST";
        case ProofLevel::Reimplemented: return "REIMPLEMENTED";
        case ProofLevel::ExternalTasks: return "EXTERNAL_TASKS";
        case ProofLevel::MechanismAndPublicNegatives: return "MECHANISM_AND_PUBLIC_NEGATIVES";
    }
    return "N0_SCHEMA_ONLY";
}

inline std::optional<ProofLevel> parse_proof_level(std::string_view text) noexcept {
    if (text == "N0_SCHEMA_ONLY" || text == "N0") return ProofLevel::SchemaOnly;
    if (text == "RERUN_SAME_BINARY" || text == "N1" || text == "N1_RERUN_SAME_BINARY")
        return ProofLevel::RerunSameBinary;
    if (text == "RERUN_INDEPENDENT_HOST" || text == "N2" || text == "N2_RERUN_INDEPENDENT_HOST")
        return ProofLevel::RerunIndependentHost;
    if (text == "REIMPLEMENTED" || text == "N3" || text == "N3_REIMPLEMENTED")
        return ProofLevel::Reimplemented;
    if (text == "EXTERNAL_TASKS" || text == "N4" || text == "N4_EXTERNAL_TASKS")
        return ProofLevel::ExternalTasks;
    if (text == "MECHANISM_AND_PUBLIC_NEGATIVES" || text == "N5" ||
        text == "N5_MECHANISM_AND_PUBLIC_NEGATIVES")
        return ProofLevel::MechanismAndPublicNegatives;
    return std::nullopt;
}

inline int proof_level_rank(ProofLevel level) noexcept {
    return static_cast<int>(level);
}

/* Result verdict.  NoData always carries a typed reason in verdict_reason. */
enum class ExperimentVerdict : std::uint8_t {
    Held = 0,     /* the pre-registered decision rule held */
    Killed,       /* the kill line (or an unmet gate) fired */
    Rejected,     /* invalid, tampered or red design */
    NoData,       /* could not be decided; verdict_reason is set */
};

const char* experiment_verdict_name(ExperimentVerdict verdict) noexcept;
std::optional<ExperimentVerdict> parse_experiment_verdict(
    std::string_view text) noexcept;

/* One pre-registered ablation.  `effect` is the measured change relative to
 * the full design (NaN when the surface has no numeric effect), `verdict` is
 * the surface's own typed token (KEPT/DROPPED/REJECTED/PASS/FAIL/NODATA:...). */
struct ExperimentAblation {
    std::string id;
    double      effect = kNoExperimentMeasurement;
    std::string verdict;
    /* Turnover state of this tracked entity (see RetireCondition below). */
    bool        retired = false;
    std::string retire_reason;
};

struct ExperimentReceipt {
    std::string schema{kExperimentReceiptSchema};
    std::string experiment_id;
    std::string hypothesis;
    std::string metric;
    /* "maximize" | "minimize" | "NODATA:<reason>" */
    std::string direction;
    std::string decision_rule;
    /* Matched control / baseline id.  Empty or "NODATA:..." is refused. */
    std::string baseline_id;
    std::vector<ExperimentAblation> ablations;
    /* Typed absence when the surface registered no ablations at all. */
    std::string ablations_nodata;
    std::vector<std::uint64_t> seeds;
    /* Typed absence when the surface has no seed registry. */
    std::string seeds_nodata;
    std::string kill_line;
    std::string retire_condition;
    /* SHA-256 of the design fields, sealed before the result. */
    std::string preregistration_sha256;
    ExperimentVerdict verdict = ExperimentVerdict::NoData;
    /* Free-form detail; mandatory typed reason for a NoData verdict. */
    std::string verdict_reason;
    /* Turnover (retirement) result.  `retired` is true only when a tracked
     * entity was retired by the pre-registered RetireCondition; the reason is
     * then a typed RETIRED:<condition>:<detail> token.  A retirement without a
     * pre-registered condition is refused by the validator. */
    bool        retired = false;
    std::string retire_reason;
    std::vector<std::string> evidence_refs;

    /* ------------------------------------------------------------------
     * Plan 38 eight-property believable receipt fields.
     *
     * Defaults are typed absence (NODATA:missing-*) and null optionals,
     * never fabricated passes.  A legacy v1 receipt migrated into this
     * shape therefore serializes these typed absences and fails
     * validate_experiment_receipt() with NODATA:missing-* until the real
     * evidence is supplied and re-sealed.
     * ------------------------------------------------------------------ */
    /* Property 2: producer != judge */
    std::string producer_plane = "NODATA:missing-producer-plane";
    std::string judge_plane = "NODATA:missing-judge-plane";
    /* Property 5: provenance / REFORMS completeness + proof ladder level */
    std::string code_sha256 = "NODATA:missing-code-sha256";
    std::string config_sha256 = "NODATA:missing-config-sha256";
    std::string model_sha256 = "NODATA:missing-model-sha256";
    std::string harness_sha256 = "NODATA:missing-harness-sha256";
    std::string training_cutoff = "NODATA:missing-training-cutoff";
    std::string contamination_probe = "NODATA:missing-contamination-probe";
    std::string proof_level = "NODATA:missing-proof-level";
    /* Property 6: surface honesty, reported separately (null = not measured) */
    std::optional<bool> surface_a_accepted;
    std::optional<bool> surface_b_bound;
    std::optional<bool> surface_c_hidden_tests_passed;
    /* Property 7: correction honesty */
    std::string correction_tag = "NODATA:missing-correction-tag";
    /* Property 8: fresh-process persisted-artifact verification */
    std::string artifact_path = "NODATA:missing-artifact-path";
    bool fresh_process_verified = false;

    /* SHA-256 over the canonical payload (every field above). */
    std::string payload_sha256;
};

/* Canonical, delimiter-safe serialization of the design (no result fields).
 * Deterministic and platform stable: strings are length-prefixed and doubles
 * use the shortest round-trip form (NaN is the literal "nan"). */
std::string experiment_preregistration_payload(const ExperimentReceipt& receipt);
std::string experiment_preregistration_digest(const ExperimentReceipt& receipt);

/* Canonical payload of the whole receipt (result included, payload_sha256
 * itself excluded). */
std::string experiment_canonical_payload(const ExperimentReceipt& receipt);

/* Seals the receipt in the correct order: pre-registration digest first, then
 * the payload SHA.  Call once the design and the result are final. */
void seal_experiment_receipt(ExperimentReceipt& receipt);

struct ExperimentValidation {
    bool        ok = false;
    /* "RED:<reason>" for a contradiction/tamper, "NODATA:<reason>" for an
     * honest absence.  Empty when ok. */
    std::string reason;
    /* True only when a persisted artifact was re-read and re-hashed in a
     * fresh verifier pass (verify_experiment_receipt_json/file); a pure
     * in-memory struct check leaves this false. */
    bool        fresh_process_verified = false;
    std::string artifact_sha256;

    explicit operator bool() const noexcept { return ok; }
};

/* Refuses:
 *   - an unknown schema or an empty experiment id;
 *   - a missing matched control (empty or typed-NODATA baseline_id);
 *   - a missing decision rule;
 *   - a pre-registration digest that no longer matches the design
 *     (a decision rule changed after the result);
 *   - a payload SHA that no longer matches the content;
 *   - a HELD/KILLED/REJECTED verdict with no evidence reference;
 *   - a NoData verdict with no typed reason.
 * It never promotes a receipt: a clean validation is still only structural. */
/* Legacy-shape detection: a receipt produced before the Plan 38 v2 blocks
 * carries every new field at its typed-missing default.  Such receipts keep
 * structural backward compatibility through validate_experiment_receipt(),
 * but they never earn fresh-process verification (fresh_process_verified is
 * false) and validate_experiment_receipt_strict() / verify_experiment_receipt_*()
 * refuse them with NODATA:missing-*. */
bool experiment_receipt_is_legacy_shape(const ExperimentReceipt& receipt) noexcept;

/* Full Plan 38 eight-property validator.  Missing ANY property is a typed
 * NODATA:<reason>, never a soft pass. */
ExperimentValidation validate_experiment_receipt_strict(const ExperimentReceipt& receipt);

/* Backward-compatible entry point: legacy-shape receipts get the historical
 * structural checks (so existing arena/tournament/discovery/invented-benchmark
 * receipts keep validating), while any receipt carrying v2 blocks is checked
 * strictly. */
ExperimentValidation validate_experiment_receipt(const ExperimentReceipt& receipt);

/* JSON persistence + fresh-process verification (Plan 38 property 8).
 *
 * serialize_experiment_receipt_json() is canonical and emits typed
 * NODATA:missing-* tokens for absent fields (never fabricated values).
 * parse_experiment_receipt_json() accepts the legacy v1 schema, fills
 * absent new blocks with the same typed NODATA:missing-* tokens, and never
 * promotes a legacy receipt to a pass.
 * migrate_legacy_experiment_receipt_json() emits a v2 JSON document sealed
 * over those typed absences (still refused by validation until real evidence
 * replaces them).
 * verify_experiment_receipt_json()/file() re-read only persisted bytes,
 * recompute both hashes from scratch, and enforce all eight properties.  A
 * pure struct-only validate_experiment_receipt() call can never set
 * fresh_process_verified. */
std::string serialize_experiment_receipt_json(const ExperimentReceipt& receipt);
ExperimentValidation parse_experiment_receipt_json(std::string_view json,
                                                   ExperimentReceipt* parsed = nullptr);
ExperimentValidation verify_experiment_receipt_json(std::string_view json,
                                                    ExperimentReceipt* parsed = nullptr);
ExperimentValidation verify_experiment_receipt_file(const std::string& path,
                                                    ExperimentReceipt* parsed = nullptr);
ExperimentValidation migrate_legacy_experiment_receipt_json(std::string_view legacy_json,
                                                            std::string* migrated_json = nullptr);

/* ==========================================================================
 * Retirement / turnover policy
 *
 * A tracked entity (a tournament hypothesis, a frontier ansatz/engine, a
 * discovery claim) is observed once per round.  Each round carries one
 * comparable effect: improvement relative to the baseline, the matched-control
 * effect, or the cell fitness.  An effect at least `min_effect` above the
 * entity's own best effect counts as an improvement and resets the
 * no-improvement counter; anything else (including a NODATA effect) increments
 * it.
 *
 * Documented default policy (deliberately conservative so an improving
 * direction is never cut):
 *   max_rounds_without_improvement = 4
 *   min_effect                     = 0.02
 *   max_age_rounds                 = 64  (0 disables the age bound)
 *   min_evidence                   = 2   (never retire on one observation)
 *   enabled                        = true
 *
 * `enabled = false` is the cut-wire: nothing is ever retired and every
 * selection surface behaves exactly as before retirement existed.
 * ========================================================================== */

struct RetireCondition {
    std::size_t max_rounds_without_improvement = 4;
    double      min_effect = 0.02;
    std::size_t max_age_rounds = 64;
    std::size_t min_evidence = 2;
    bool        enabled = true;

    static RetireCondition defaults() { return RetireCondition{}; }
    static RetireCondition disabled() {
        RetireCondition c;
        c.enabled = false;
        return c;
    }
    bool active() const noexcept { return enabled; }
    /* Typed policy token for a receipt: "RETIRE:..." or
     * "NODATA:retire-policy-disabled" for the cut-wire. */
    std::string describe() const;
};

/* Per-entity turnover state.  `best_effect` is absent until a finite effect
 * was observed; a NODATA round is an observation but never an improvement. */
struct RetireState {
    std::size_t observations = 0;
    std::size_t rounds_without_improvement = 0;
    std::size_t age_rounds = 0;
    std::optional<double> best_effect;
    bool        retired = false;
    std::string retire_reason; /* typed RETIRED:... when retired */
};

struct RetireUpdate {
    RetireState state;
    bool        improved = false;
    bool        retired_now = false; /* transitioned to retired this round */
};

/* Observe one round.  Pure: the caller stores the returned state. */
RetireUpdate observe_retire_round(RetireState state,
                                  const RetireCondition& condition,
                                  double effect);

/* "ACTIVE:..." for a live entity, the typed reason for a retired one. */
std::string retire_state_token(const RetireState& state);

/* Compiled runtime canary exercising seal, tamper/drift/single-seed rejection,
 * missing-control refusal, and observe_retire_round turnover. */
bool experiment_receipt_self_test_canaries();

} // namespace cyber::experiment

namespace cyber::experiment::detail {

inline std::string canonical_double(double value) {
    if (std::isnan(value)) return "nan";
    if (std::isinf(value)) return value > 0 ? "inf" : "-inf";
    char buf[40];
    const auto res = std::to_chars(buf, buf + sizeof buf, value);
    return std::string(buf, res.ptr);
}

inline void field(std::string& out, std::string_view key, std::string_view value) {
    out += key;
    out += '=';
    out += std::to_string(value.size());
    out += ':';
    out.append(value.data(), value.size());
    out += ';';
}

inline void number(std::string& out, std::string_view key, double value) {
    field(out, key, canonical_double(value));
}

inline void count(std::string& out, std::string_view key, std::size_t value) {
    field(out, key, std::to_string(value));
}

inline void opt_bool_field(std::string& out, std::string_view key,
                           const std::optional<bool>& value,
                           std::string_view missing_token) {
    if (!value.has_value()) {
        field(out, key, missing_token);
    } else {
        field(out, key, *value ? "true" : "false");
    }
}

inline bool is_missing_value(std::string_view value) {
    return value.empty() || value.rfind("NODATA:", 0) == 0;
}

inline void design_fields(std::string& out, const ExperimentReceipt& r) {
    field(out, "experiment_id", r.experiment_id);
    field(out, "hypothesis", r.hypothesis);
    field(out, "metric", r.metric);
    field(out, "direction", r.direction);
    field(out, "decision_rule", r.decision_rule);
    field(out, "baseline_id", r.baseline_id);
    count(out, "ablations", r.ablations.size());
    for (const ExperimentAblation& a : r.ablations) field(out, "ablation_id", a.id);
    field(out, "ablations_nodata", r.ablations_nodata);
    count(out, "seeds", r.seeds.size());
    for (std::uint64_t seed : r.seeds) field(out, "seed", std::to_string(seed));
    field(out, "seeds_nodata", r.seeds_nodata);
    field(out, "kill_line", r.kill_line);
    field(out, "retire_condition", r.retire_condition);
    /* Plan 38 properties 2, 5, 6, 7 are sealed into the design digest. */
    field(out, "producer_plane", r.producer_plane);
    field(out, "judge_plane", r.judge_plane);
    field(out, "code_sha256", r.code_sha256);
    field(out, "config_sha256", r.config_sha256);
    field(out, "model_sha256", r.model_sha256);
    field(out, "harness_sha256", r.harness_sha256);
    field(out, "training_cutoff", r.training_cutoff);
    field(out, "contamination_probe", r.contamination_probe);
    field(out, "proof_level", r.proof_level);
    opt_bool_field(out, "surface_a_accepted", r.surface_a_accepted,
                   "NODATA:missing-surface-a-accepted");
    opt_bool_field(out, "surface_b_bound", r.surface_b_bound,
                   "NODATA:missing-surface-b-bound");
    opt_bool_field(out, "surface_c_hidden_tests_passed",
                   r.surface_c_hidden_tests_passed,
                   "NODATA:missing-surface-c-hidden-tests-passed");
    field(out, "correction_tag", r.correction_tag);
}

} // namespace cyber::experiment::detail

namespace cyber::experiment {

inline const char* experiment_verdict_name(ExperimentVerdict verdict) noexcept {
    switch (verdict) {
        case ExperimentVerdict::Held:     return "HELD";
        case ExperimentVerdict::Killed:   return "KILLED";
        case ExperimentVerdict::Rejected: return "REJECTED";
        case ExperimentVerdict::NoData:   return "NODATA";
    }
    return "NODATA";
}

inline std::optional<ExperimentVerdict> parse_experiment_verdict(
    std::string_view text) noexcept {
    if (text == "HELD") return ExperimentVerdict::Held;
    if (text == "KILLED") return ExperimentVerdict::Killed;
    if (text == "REJECTED") return ExperimentVerdict::Rejected;
    if (text == "NODATA") return ExperimentVerdict::NoData;
    return std::nullopt;
}

inline std::string experiment_preregistration_payload(
    const ExperimentReceipt& receipt) {
    std::string out = "EXPERIMENT_PREREG|v1|";
    detail::design_fields(out, receipt);
    return out;
}

inline std::string experiment_preregistration_digest(
    const ExperimentReceipt& receipt) {
    return cyber::core::sha256_hex(
        experiment_preregistration_payload(receipt));
}

inline std::string experiment_canonical_payload(const ExperimentReceipt& receipt) {
    std::string out = "EXPERIMENT_RECEIPT|v2|";
    detail::field(out, "schema", receipt.schema);
    detail::design_fields(out, receipt);
    detail::field(out, "preregistration_sha256",
                  receipt.preregistration_sha256);
    detail::field(out, "verdict",
                  experiment_verdict_name(receipt.verdict));
    detail::field(out, "verdict_reason", receipt.verdict_reason);
    detail::field(out, "retired", receipt.retired ? "true" : "false");
    detail::field(out, "retire_reason", receipt.retire_reason);
    detail::field(out, "artifact_path", receipt.artifact_path);
    detail::field(out, "fresh_process_verified",
                  receipt.fresh_process_verified ? "true" : "false");
    detail::count(out, "evidence_refs", receipt.evidence_refs.size());
    for (const std::string& ref : receipt.evidence_refs) {
        detail::field(out, "evidence_ref", ref);
    }
    detail::count(out, "ablation_results", receipt.ablations.size());
    for (const ExperimentAblation& a : receipt.ablations) {
        detail::field(out, "ablation_result_id", a.id);
        detail::number(out, "ablation_effect", a.effect);
        detail::field(out, "ablation_verdict", a.verdict);
        detail::field(out, "ablation_retired", a.retired ? "true" : "false");
        detail::field(out, "ablation_retire_reason", a.retire_reason);
    }
    return out;
}

inline void seal_experiment_receipt(ExperimentReceipt& receipt) {
    receipt.preregistration_sha256 =
        experiment_preregistration_digest(receipt);
    receipt.payload_sha256 =
        cyber::core::sha256_hex(experiment_canonical_payload(receipt));
}

inline std::string RetireCondition::describe() const {
    if (!enabled) return "NODATA:retire-policy-disabled";
    std::string out = "RETIRE";
    out += ":max_rounds_without_improvement=" +
           std::to_string(max_rounds_without_improvement);
    out += ";min_effect=" + detail::canonical_double(min_effect);
    out += ";max_age_rounds=" + std::to_string(max_age_rounds);
    out += ";min_evidence=" + std::to_string(min_evidence);
    return out;
}

inline RetireUpdate observe_retire_round(RetireState state,
                                         const RetireCondition& condition,
                                         double effect) {
    RetireUpdate update;
    const bool was_retired = state.retired;
    ++state.observations;
    ++state.age_rounds;

    bool improved = false;
    if (std::isfinite(effect)) {
        if (!state.best_effect.has_value() ||
            effect > *state.best_effect + condition.min_effect) {
            improved = true;
            state.best_effect = effect;
        } else if (effect > *state.best_effect) {
            /* A better value that misses min_effect updates the reference but
             * is not an improvement. */
            state.best_effect = effect;
        }
    }
    if (improved) {
        state.rounds_without_improvement = 0;
    } else {
        ++state.rounds_without_improvement;
    }

    const std::size_t floor =
        std::max<std::size_t>(condition.min_evidence, std::size_t{1});
    if (condition.enabled && !state.retired && state.observations >= floor) {
        if (condition.max_rounds_without_improvement > 0 &&
            state.rounds_without_improvement >=
                condition.max_rounds_without_improvement) {
            state.retired = true;
            state.retire_reason =
                "RETIRED:max-rounds-without-improvement:" +
                std::to_string(state.rounds_without_improvement);
        } else if (condition.max_age_rounds > 0 &&
                   state.age_rounds >= condition.max_age_rounds) {
            state.retired = true;
            state.retire_reason =
                "RETIRED:max-age-rounds:" + std::to_string(state.age_rounds);
        }
    }

    update.retired_now = state.retired && !was_retired;
    update.improved = improved;
    update.state = std::move(state);
    return update;
}

inline std::string retire_state_token(const RetireState& state) {
    if (state.retired) {
        return state.retire_reason.empty()
                   ? std::string("RETIRED:reason-absent")
                   : state.retire_reason;
    }
    return "ACTIVE:rounds_without_improvement=" +
           std::to_string(state.rounds_without_improvement) +
           ";observations=" + std::to_string(state.observations);
}

inline bool experiment_receipt_is_legacy_shape(const ExperimentReceipt& receipt) noexcept {
    return detail::is_missing_value(receipt.producer_plane) &&
           detail::is_missing_value(receipt.judge_plane) &&
           detail::is_missing_value(receipt.code_sha256) &&
           detail::is_missing_value(receipt.config_sha256) &&
           detail::is_missing_value(receipt.model_sha256) &&
           detail::is_missing_value(receipt.harness_sha256) &&
           detail::is_missing_value(receipt.training_cutoff) &&
           detail::is_missing_value(receipt.contamination_probe) &&
           detail::is_missing_value(receipt.proof_level) &&
           !receipt.surface_a_accepted.has_value() &&
           !receipt.surface_b_bound.has_value() &&
           !receipt.surface_c_hidden_tests_passed.has_value() &&
           detail::is_missing_value(receipt.correction_tag) &&
           detail::is_missing_value(receipt.artifact_path) &&
           !receipt.fresh_process_verified;
}

inline ExperimentValidation validate_experiment_receipt_strict(
    const ExperimentReceipt& receipt) {
    auto fail = [](std::string reason) {
        return ExperimentValidation{false, std::move(reason), false, {}};
    };
    if (receipt.schema != kExperimentReceiptSchema &&
        receipt.schema != kExperimentReceiptLegacySchema) {
        return fail("RED:schema-unknown:" + receipt.schema);
    }
    if (receipt.experiment_id.empty()) {
        return fail("NODATA:experiment-id-absent");
    }
    if (receipt.baseline_id.empty() ||
        receipt.baseline_id.rfind("NODATA:", 0) == 0) {
        return fail("NODATA:matched-control-absent");
    }
    if (receipt.decision_rule.empty()) {
        return fail("NODATA:decision-rule-absent");
    }
    /* Property 4: >= 2 seeds, unless an explicit NODATA absence is carried
     * (which is itself reported as a typed refusal, never a soft pass). */
    if (receipt.seeds.size() == 1) {
        return fail("RED:single-seed-insufficient");
    }
    if (receipt.seeds.size() < 2) {
        return fail("NODATA:missing-seeds");
    }
    /* Property 2: producer != judge, both named. */
    if (detail::is_missing_value(receipt.producer_plane)) {
        return fail("NODATA:missing-producer-plane");
    }
    if (detail::is_missing_value(receipt.judge_plane)) {
        return fail("NODATA:missing-judge-plane");
    }
    if (receipt.producer_plane == receipt.judge_plane) {
        return fail("RED:producer-is-judge");
    }
    /* Property 5: provenance / REFORMS completeness. */
    if (detail::is_missing_value(receipt.code_sha256)) {
        return fail("NODATA:missing-code-sha256");
    }
    if (detail::is_missing_value(receipt.config_sha256)) {
        return fail("NODATA:missing-config-sha256");
    }
    if (detail::is_missing_value(receipt.model_sha256)) {
        return fail("NODATA:missing-model-sha256");
    }
    if (detail::is_missing_value(receipt.harness_sha256)) {
        return fail("NODATA:missing-harness-sha256");
    }
    if (detail::is_missing_value(receipt.training_cutoff)) {
        return fail("NODATA:missing-training-cutoff");
    }
    if (detail::is_missing_value(receipt.contamination_probe)) {
        return fail("NODATA:missing-contamination-probe");
    }
    if (detail::is_missing_value(receipt.proof_level)) {
        return fail("NODATA:missing-proof-level");
    }
    const auto proof = parse_proof_level(receipt.proof_level);
    if (!proof) {
        return fail("RED:proof-level-unknown:" + receipt.proof_level);
    }
    /* Property 6: surface honesty, separate fields, never blended. */
    if (!receipt.surface_a_accepted.has_value()) {
        return fail("NODATA:missing-surface-a-accepted");
    }
    if (!receipt.surface_b_bound.has_value()) {
        return fail("NODATA:missing-surface-b-bound");
    }
    if (!receipt.surface_c_hidden_tests_passed.has_value()) {
        return fail("NODATA:missing-surface-c-hidden-tests-passed");
    }
    /* Property 7: correction honesty. */
    if (detail::is_missing_value(receipt.correction_tag)) {
        return fail("NODATA:missing-correction-tag");
    }
    if (receipt.correction_tag != "MODEL" &&
        receipt.correction_tag != "EXTERNALLY_CORRECTED" &&
        receipt.correction_tag != "NONE") {
        return fail("RED:correction-tag-invalid");
    }
    if (receipt.correction_tag == "MODEL" &&
        proof_level_rank(*proof) > proof_level_rank(ProofLevel::SchemaOnly)) {
        return fail("NODATA:model-self-review-not-proof");
    }
    if (receipt.correction_tag == "EXTERNALLY_CORRECTED" &&
        proof_level_rank(*proof) < proof_level_rank(ProofLevel::SchemaOnly)) {
        return fail("RED:correction-tag-invalid");
    }
    /* Property 1: pre-registration digest sealed over design fields. */
    if (receipt.preregistration_sha256.empty()) {
        return fail("NODATA:preregistration-digest-absent");
    }
    if (receipt.preregistration_sha256 !=
        experiment_preregistration_digest(receipt)) {
        return fail("RED:preregistration-digest-mismatch");
    }
    /* Property 8: persisted artifact + fresh-process verification flag. */
    if (detail::is_missing_value(receipt.artifact_path)) {
        return fail("NODATA:missing-artifact-path");
    }
    if (!receipt.fresh_process_verified) {
        return fail("NODATA:missing-fresh-process-verify");
    }
    if (receipt.payload_sha256.empty()) {
        return fail("NODATA:payload-sha-absent");
    }
    if (receipt.payload_sha256 !=
        cyber::core::sha256_hex(experiment_canonical_payload(receipt))) {
        return fail("RED:payload-sha-mismatch");
    }
    if (receipt.verdict != ExperimentVerdict::NoData &&
        receipt.evidence_refs.empty()) {
        return fail("NODATA:verdict-without-evidence");
    }
    if (receipt.verdict == ExperimentVerdict::NoData &&
        receipt.verdict_reason.empty()) {
        return fail("NODATA:verdict-reason-absent");
    }
    if (receipt.retired && receipt.retire_reason.empty()) {
        return fail("NODATA:retire-reason-absent");
    }
    if (receipt.retired &&
        (receipt.retire_condition.empty() ||
         receipt.retire_condition.rfind("NODATA:", 0) == 0)) {
        return fail("RED:retired-without-pre-registered-condition");
    }
    for (const ExperimentAblation& a : receipt.ablations) {
        if (a.id.empty()) {
            return fail("NODATA:ablation-id-absent");
        }
        if (a.retired && a.retire_reason.empty()) {
            return fail("NODATA:ablation-retire-reason-absent");
        }
    }
    return ExperimentValidation{true, {}, false, {}};
}


inline ExperimentValidation validate_experiment_receipt(
    const ExperimentReceipt& receipt) {
    if (!experiment_receipt_is_legacy_shape(receipt)) {
        return validate_experiment_receipt_strict(receipt);
    }
    auto fail = [](std::string reason) {
        return ExperimentValidation{false, std::move(reason), false, {}};
    };
    /* Historical structural contract for pre-v2 receipts.  This path never
     * claims the Plan 38 eight-property proof and never sets
     * fresh_process_verified. */
    if (receipt.schema != kExperimentReceiptSchema &&
        receipt.schema != kExperimentReceiptLegacySchema) {
        return fail("RED:schema-unknown:" + receipt.schema);
    }
    if (receipt.experiment_id.empty()) {
        return fail("NODATA:experiment-id-absent");
    }
    if (receipt.baseline_id.empty() ||
        receipt.baseline_id.rfind("NODATA:", 0) == 0) {
        return fail("NODATA:matched-control-absent");
    }
    if (receipt.decision_rule.empty()) {
        return fail("NODATA:decision-rule-absent");
    }
    if (receipt.seeds.size() == 1) {
        return fail("RED:single-seed-insufficient");
    }
    if (receipt.preregistration_sha256.empty()) {
        return fail("NODATA:preregistration-digest-absent");
    }
    if (receipt.preregistration_sha256 !=
        experiment_preregistration_digest(receipt)) {
        return fail("RED:preregistration-digest-mismatch");
    }
    if (receipt.payload_sha256.empty()) {
        return fail("NODATA:payload-sha-absent");
    }
    if (receipt.payload_sha256 !=
        cyber::core::sha256_hex(experiment_canonical_payload(receipt))) {
        return fail("RED:payload-sha-mismatch");
    }
    if (receipt.verdict != ExperimentVerdict::NoData &&
        receipt.evidence_refs.empty()) {
        return fail("NODATA:verdict-without-evidence");
    }
    if (receipt.verdict == ExperimentVerdict::NoData &&
        receipt.verdict_reason.empty()) {
        return fail("NODATA:verdict-reason-absent");
    }
    if (receipt.retired && receipt.retire_reason.empty()) {
        return fail("NODATA:retire-reason-absent");
    }
    if (receipt.retired &&
        (receipt.retire_condition.empty() ||
         receipt.retire_condition.rfind("NODATA:", 0) == 0)) {
        return fail("RED:retired-without-pre-registered-condition");
    }
    for (const ExperimentAblation& a : receipt.ablations) {
        if (a.id.empty()) {
            return fail("NODATA:ablation-id-absent");
        }
        if (a.retired && a.retire_reason.empty()) {
            return fail("NODATA:ablation-retire-reason-absent");
        }
    }
    return ExperimentValidation{true, {}, false, {}};
}
} // namespace cyber::experiment
