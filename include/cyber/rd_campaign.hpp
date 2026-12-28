#pragma once

/*
 * Persistent R&D campaign engine (Plan 25/28 - research loop).
 *
 * A campaign is a bounded, measured experiment loop:
 *
 *   hypothesis -> experiment (with a matched control) -> measurement
 *     -> analysis -> { success receipt | new hypothesis | exhaustion }
 *
 * Discipline (the same laws as the master plan):
 *   - a campaign succeeds only from a *usable* measurement that actually
 *     satisfies the criterion; a NODATA / invalid measurement is never a pass.
 *   - a hypothesis is falsified by evidence, not by a retry: the next
 *     hypothesis changes the mechanism, and its rationale records the
 *     falsification that produced it.
 *   - a matched control is attached to every proposed experiment.  A success
 *     whose control also satisfies the criterion is not attributable to the
 *     mechanism and is rejected.
 *   - budget exhaustion is typed ("budget-exhausted"), never reported as a
 *     success or as a falsification.
 *   - persistence is canonical JSON with a stable key order, so the same
 *     campaign always serialises to the same bytes and the success receipt
 *     (ledger_sha256) is reproducible.
 *
 * A campaign state is pure data; step() is the only driver and performs no
 * I/O, no measurement and no randomness.  The caller measures the experiment
 * step() proposes and appends the Measurement, then calls step() again.
 */

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::rd {

/* Stop rules.  These are policy constants, documented so the report can state
 * exactly why a campaign stopped. */
inline constexpr std::uint32_t kDefaultMaxRounds = 8;
inline constexpr std::uint32_t kFalsifyAfterExperiments = 2;
inline constexpr std::size_t   kMaxHypotheses = 8;

/* ==========================================================================
 * 1. Criterion
 * ========================================================================== */

struct Criterion {
    std::string id;

    enum class Kind : std::uint8_t {
        BelowThreshold,     /* measured <  threshold                        */
        AboveThreshold,     /* measured >  threshold                        */
        Equals,             /* |measured - threshold| <= eps                */
        IntervalClearOfZero,/* a 95% CI from the samples excludes 0 and
                               contains the measured value                  */
        TestPasses          /* every sample is a boolean pass (1.0) and the
                               measured value is >= 0.5                    */
    };

    Kind        kind        = Kind::BelowThreshold;
    double      threshold   = 0.0;
    std::string description;

    /* Honest evaluation.  A non-finite measured value, a non-finite sample, or
     * the absence of the data a kind needs (a CI for IntervalClearOfZero, a
     * boolean sample for TestPasses) is false - never a pass. */
    bool satisfied(double measured, const std::vector<double>& samples) const;
};

const char* criterion_kind_name(Criterion::Kind kind) noexcept;
bool        parse_criterion_kind(std::string_view name, Criterion::Kind& out) noexcept;

/* ==========================================================================
 * 2. Campaign records
 * ========================================================================== */

struct Hypothesis {
    std::string id;
    std::string statement;
    std::string rationale;
    std::string mechanism;
    double      prior = 0.5;
};

struct Experiment {
    std::string id;
    std::string hypothesis_id;
    std::string control;        /* matched control description, or NODATA:<reason> */
    std::string configuration;
};

struct Measurement {
    std::string        experiment_id;
    double             value = 0.0;
    std::vector<double> samples;
    std::string        unit;
    bool               valid = false;
    std::string        nodata_reason;

    /* usable() is the only gate to evidence: valid, finite value and finite
     * samples, and no NODATA reason. */
    bool        usable() const noexcept;
    /* "TARGET" when usable, otherwise "NODATA:<reason>". */
    std::string status() const;
};

struct CampaignState {
    std::string campaign_id;
    std::string target;
    std::string criterion_json;

    std::vector<Hypothesis>  hypotheses;
    std::vector<Experiment>  experiments;
    std::vector<Measurement> measurements;

    std::uint32_t round      = 0;
    std::uint32_t max_rounds = kDefaultMaxRounds;
    std::string   status;      /* running | succeeded | falsified | budget-exhausted */
    std::string   best_config; /* meaningful only when non-empty */
    double        best_value = 0.0;
    std::string   ledger_sha256; /* success receipt; empty otherwise */
};

/* ==========================================================================
 * 3. Canonical JSON persistence
 * ========================================================================== */

std::string criterion_to_json(const Criterion& criterion);
bool criterion_from_json(std::string_view json, Criterion& out, std::string* err = nullptr);

/* Parse the campaign's criterion_json field into a Criterion. */
bool campaign_criterion(const CampaignState& state, Criterion& out, std::string* err = nullptr);

std::string to_canonical_json(const CampaignState& state);
bool        parse_campaign(std::string_view json, CampaignState& out, std::string* err = nullptr);

/* A malformed / unreadable file is a typed error: false + "rd-campaign:<reason>". */
bool load(const std::string& path, CampaignState* out, std::string* err = nullptr);
bool save(const std::string& path, const CampaignState& state, std::string* err = nullptr);

/* ==========================================================================
 * 4. Driver
 * ========================================================================== */

struct StepResult {
    std::string action;          /* propose | measure | analyze | conclude */
    Hypothesis  next_hypothesis; /* set by analyze when a hypothesis is generated */
    Experiment  next_experiment; /* set by propose; the caller must measure it */
    std::string analysis;
    bool        done = false;
    std::string reason;          /* typed reason on conclude / analyze */
};

/* One deterministic iteration over the state:
 *   - success  : a usable measurement satisfies the criterion and its matched
 *                control does not -> status succeeded + ledger receipt;
 *   - analyze  : the active hypothesis is falsified -> a new hypothesis with a
 *                changed mechanism is appended;
 *   - propose  : the next experiment (with a matched control) for the active
 *                hypothesis;
 *   - conclude : succeeded / falsified / budget-exhausted.
 */
StepResult step(CampaignState& state);

/* The deterministic mechanism ladder used when a hypothesis is falsified.
 * "grid:...:step=s" halves s down to 0.25 then becomes "bisect:lo=..:hi=..";
 * an exhausted ladder returns "". */
std::string next_mechanism(std::string_view mechanism);

} // namespace cyber::rd
