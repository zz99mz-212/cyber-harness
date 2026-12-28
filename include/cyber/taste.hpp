#pragma once

/*
 * Taste priors for the invention and tournament loops.
 *
 * The operator's taste is encoded as an explicit, persistent weight per axis
 * plus a rationale. The profile is a plain value (no hidden state), serialized
 * as a small TOML subset and content-addressed by a canonical SHA-256:
 *
 *   [taste]
 *   MechanicalSympathy = 2
 *   MechanicalSympathy.rationale = "..."
 *
 * Canonicalization: axes are emitted in declaration order, weights use the
 * shortest round-trip decimal form and are clamped to [0, 2], and the digest
 * binds name, weight and rationale with length-prefixed fields. Two profiles
 * with the same values therefore have the same sha256 regardless of how the
 * TOML was formatted.
 *
 * Scoring is lexical and evidence-based: a rule fires only when its phrase is
 * actually present in the proposal text, and every hit/miss cites the matched
 * substring. A heuristic score is not a receipt; it ranks proposals, it does
 * not prove one.
 */

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::taste {

enum class TasteAxis {
    MechanicalSympathy,
    MinimalDependencies,
    ZeroCopy,
    HonestEvidence,
    BoundedMemory,
    Deterministic,
    ReceiptDiscipline,
    RefactorNotAccrete,
    MeasuredNotClaimed,
    Simplicity,
    WorkspaceReuse,
    Count
};

inline constexpr std::size_t kTasteAxisCount = static_cast<std::size_t>(TasteAxis::Count);

/* Stable canonical name, e.g. "MechanicalSympathy". */
std::string_view axis_name(TasteAxis axis) noexcept;

/* Parses a canonical name (case-sensitive). Returns false when unknown. */
bool parse_axis(std::string_view name, TasteAxis* out) noexcept;

struct TasteProfile {
    std::array<double, kTasteAxisCount>      weight{};
    std::array<std::string, kTasteAxisCount> rationale{};
    std::string                             sha256;
};

/* All weights in [0, 2] with a short rationale, sha256 filled in. */
TasteProfile default_taste_profile();

/* Canonical digest over (name, clamped weight, rationale) for every axis.
 * Ignores the stored sha256 field. */
std::string taste_sha256(const TasteProfile& profile);

/* Parses the TOML subset. Missing axes keep their default values, present
 * weights are clamped to [0, 2]. On failure returns false and sets *err to a
 * typed error: "PARSE:<line>:<detail>" (or "PARSE:null-output"). */
bool parse_taste(std::string_view text, TasteProfile* out, std::string* err);

/* Reads `path` and parses it. A missing/unreadable file is
 * "NODATA:open-failed:<path>"; parse errors are as above. */
bool load_taste(std::string_view path, TasteProfile* out, std::string* err);

/* Canonical TOML subset for the profile (sha256 is derived, not emitted). */
std::string to_toml(const TasteProfile& profile);

struct TasteScore {
    double                   score = 0;
    std::vector<std::string> hits;
    std::vector<std::string> misses;
    std::string              reason;
};

/* Lexical evidence scoring. Each fired rule contributes its axis weight once,
 * positively for a hit and negatively for a miss; the score is the weighted
 * sum divided by the total weight of fired rules, so it lies in [-1, 1] and is
 * 0 when nothing fired. Entries are formatted as
 *   "<Axis> hit \"<matched phrase>\""  /  "<Axis> miss \"<matched phrase>\""
 * where the quoted phrase is an exact substring of the proposal text. */
TasteScore score_text(const TasteProfile& profile, std::string_view proposal_text);

/* Deterministic aggregate of a score vector: the mean score clamped to
 * [-1, 1] and rounded to 6 decimals. Returns 0 when there are no scores or the
 * profile carries no positive weight. */
double rank(const TasteProfile& profile, const std::vector<TasteScore>& scores);

/* =========================================================================
 * Selection: taste is a TIE-BREAK ONLY
 *
 * The judge is the pre-registered statistical test, never this prior. A
 * candidate is a *clear statistical winner* when its test cleared alpha
 * (`tost_significant`) AND its measured effect reaches its pre-registered
 * MDE. When exactly one candidate clears that bar, `select()` returns it even
 * if the other has a better taste score, a smaller footprint or lower
 * complexity - taste never overrides a statistically clear winner.
 *
 * Only when the statistics tie does taste order the pair. The tie-break is
 * Plan 30 §2.3's efficiency ratio
 *
 *     (delta > MDE) / (bytes * wall_clock * complexity)
 *
 * written continuously so it is defined when both candidates sit below the
 * floor: the numerator is the achieved effect normalised by the MDE and
 * clipped to [0, 1] (full credit at or above the floor, proportional below,
 * never credit for a regression). The larger ratio wins; an equal ratio falls
 * back to the lexical taste score, then to the lexicographically smaller id,
 * so the order is total and deterministic for the same inputs.
 * ========================================================================= */

struct CandidateEvidence {
    std::string id;
    /* Statistical outcome of the pre-registered test (TOST/Holm gate). */
    bool        tost_significant = false;
    double      effect           = 0.0;  // measured effect (e.g. speedup - 1)
    double      mde              = 0.0;  // pre-registered minimum detectable effect
    /* Prior / cost fields: consulted only when the statistics tie. */
    double      taste_score      = 0.0;  // from score_text()/rank()
    double      bytes            = 0.0;  // memory footprint
    double      wall_clock       = 0.0;  // measured wall seconds
    double      complexity       = 0.0;  // complexity units (e.g. cyclomatic)
};

enum class SelectionBasis : std::uint8_t {
    StatisticalWinner = 0,  // a candidate cleared the test; taste was ignored
    TasteTieBreak,          // statistics tied; the efficiency ratio ordered them
    NoEvidence,             // neither a statistic nor a usable ratio
};

struct Selection {
    SelectionBasis basis      = SelectionBasis::NoEvidence;
    bool           a_wins     = false;
    double         efficiency_a = 0.0;
    double         efficiency_b = 0.0;
    std::string    reason;
};

/* Deterministic pairwise selection under the contract above. */
Selection select(const CandidateEvidence& a, const CandidateEvidence& b);

/* =========================================================================
 * Optimization-pattern gate (tess-dagsched loss ledger, Plan 30 §2.3)
 *
 * A proposed optimization is named by a stable pattern id. Ids retired in the
 * compiled ledger (include/cyber/parity_graveyard.hpp) are rejected; ids on
 * the verified-win list are accepted; anything else is typed NODATA because
 * the ledger cannot vouch for it.
 * ========================================================================= */

enum class PatternVerdict : std::uint8_t {
    AcceptedWin = 0,
    RejectedBanned,
    NoDataUnverified,
};

struct PatternGateResult {
    PatternVerdict verdict = PatternVerdict::NoDataUnverified;
    std::string    token;   // "ACCEPTED:verified-win" / "RED:graveyard-pattern-banned" / "NODATA:pattern-unverified"
    std::string    reason;
};

/* Consults the compiled loss ledger and the verified-win list. */
PatternGateResult gate_pattern(std::string_view pattern_id);

} // namespace cyber::taste
