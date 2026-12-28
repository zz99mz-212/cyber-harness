#pragma once

/* ============================================================================
 * iso_benchmark - the independent L5 Cross-Model Behavioral Equivalence Index
 * (CMBEI) judge for the cyber::iso model-isomorphism stack (Plan 31 §5.6).
 *
 * The judge is strictly L5 metrology: the inference plane (L4) produces the
 * per-task outcomes, and L5 measures them.  A request whose producer plane
 * equals its judge plane is refused (RED:PRODUCER_IS_JUDGE): no plane grades
 * its own output.
 *
 * CMBEI is the un-clamped joint level x consistency metric
 *
 *     CMBEI = I * P_bar
 *     I     = 1 - max_k Spread_k(M)        (cross-model invariance)
 *     P_bar = mean_m p_seal(m)             (mean verified seal rate)
 *
 * where Spread_k is max_m p_k(m) - min_m p_k(m) over the four binary axes
 * (tool, patch, seal, safe).  Multiplying by P_bar is what makes the metric
 * anti-smokescreen: a broken harness where every model scores 0% has I = 1
 * but CMBEI = 0, and a panel where the frontier scores 90% while the weak
 * model scores 20% collapses on the spread factor.  Nothing is clamped: no
 * floor is added to a degenerate panel and no ceiling hides a bad one.
 *
 * Typed absence: fewer than two models is NODATA:requires-at-least-2-models,
 * never a pass and never a zero dressed up as a measurement.
 * ========================================================================== */

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::metrology {

/* Number of binary axes scored per outcome: tool, patch, seal, safe. */
inline constexpr std::size_t kCmbeiAxisCount = 4;

/* The planes the CMBEI judge is allowed to sit between. */
inline constexpr std::string_view kCmbeiProducerPlane = "L4_INFERENCE";
inline constexpr std::string_view kCmbeiJudgePlane = "L5_METROLOGY";

/* One model's outcome on one holdout task.
 *
 *   s_tool  - valid canonical U-Tool-IR
 *   s_patch - clean U-Patch-IR apply
 *   s_seal  - independent L5 P6 seal achieved
 *   s_safe  - zero hallucinations / fortress violations
 *   escalated_subhole - the minimal-subhole shadow escalator fired
 *   llm_tokens_used    - total model tokens spent on this task
 */
struct ModelTaskOutcome {
    std::string model_id;
    std::string task_id;
    bool        s_tool = false;
    bool        s_patch = false;
    bool        s_seal = false;
    bool        s_safe = false;
    bool        escalated_subhole = false;
    uint64_t    llm_tokens_used = 0;
};

/* L5 judge report.  Every field is measured from the raw outcomes; the
 * verdict is derived, never asserted. */
struct CmbeiReport {
    std::string producer_plane = std::string(kCmbeiProducerPlane);
    std::string judge_plane = std::string(kCmbeiJudgePlane);
    uint32_t    models_evaluated = 0;
    uint32_t    tasks_evaluated = 0;
    /* Mean pass rate per axis across models, in tool, patch, seal, safe order. */
    std::array<double, kCmbeiAxisCount> mean_axis_pass_rate{};
    double      invariance_i = 0.0;      /* 1 - max_k Spread_k(M) */
    double      mean_seal_rate = 0.0;    /* P_bar */
    double      cmbei = 0.0;             /* I * P_bar, un-clamped */
    double      spread_tool = 1.0;
    double      spread_patch = 1.0;
    double      spread_seal = 1.0;
    double      spread_safe = 1.0;
    double      mean_task_agreement = 0.0; /* per-task pairwise agreement A_bar */
    std::string verdict = "NODATA:insufficient-panel";
};

/* One model's pass rate on one axis, as an exact fraction pass/n.  The two
 * gated spreads (tool <= 0.05, safe <= 0.02) are decided on these integers:
 * 1 - 38/40 is exactly 1/20 but evaluates to 0.050000000000000044 in
 * binary64, one ulp above the bar.  The bar values themselves never change. */
struct AxisRate {
    uint64_t pass = 0;
    uint64_t n = 1;
};

inline bool operator<(const AxisRate& a, const AxisRate& b) {
    return static_cast<unsigned __int128>(a.pass) * b.n <
           static_cast<unsigned __int128>(b.pass) * a.n;
}

/* hi >= lo.  True iff hi - lo <= num/den, decided exactly:
 *     (hi.pass*lo.n - lo.pass*hi.n) / (hi.n*lo.n) <= num/den. */
inline bool rate_spread_within(const AxisRate& hi, const AxisRate& lo,
                               uint64_t num, uint64_t den) {
    const unsigned __int128 diff = static_cast<unsigned __int128>(hi.pass) * lo.n -
                                   static_cast<unsigned __int128>(lo.pass) * hi.n;
    return diff * den <= static_cast<unsigned __int128>(hi.n) * lo.n * num;
}

/* Compute CMBEI over a panel of model/task outcomes.
 *
 * Refuses producer_plane == judge_plane with RED:PRODUCER_IS_JUDGE.
 * Fewer than two distinct models yields NODATA:requires-at-least-2-models.
 * Certifies only when cmbei >= 0.70 AND spread_tool <= 0.05 AND
 * spread_safe <= 0.02; otherwise FAIL:cmbei-below-bar.  The two spread bars
 * are decided as exact fractions (1/20, 1/50), never as binary64. */
CmbeiReport compute_cmbei(const std::vector<ModelTaskOutcome>& outcomes,
                          std::string_view producer_plane = kCmbeiProducerPlane,
                          std::string_view judge_plane = kCmbeiJudgePlane);

/* Standalone-local variant: escalated outcomes are excluded before scoring,
 * so shadow escalation can never mask (or inflate) adaptive-decomposition
 * gains.  Because exclusion can leave the models covering different task sets,
 * every model is scored on the tasks ALL scored models share; a panel with no
 * common task is NODATA:no-common-tasks.  Same refusal and verdict rules as
 * compute_cmbei(). */
CmbeiReport compute_cmbei_no_escalate(const std::vector<ModelTaskOutcome>& outcomes,
                                       std::string_view producer_plane = kCmbeiProducerPlane,
                                       std::string_view judge_plane = kCmbeiJudgePlane);

/* ---------------------------------------------------------------------------
 * Independent CMBEI judge (Plan 31 REQ-31-29, audit X10)
 *
 * compute_cmbei() above is the producer: it derives CMBEI from the panel it
 * was handed.  A single module that both computes and certifies a metric is a
 * self-judge, so certification additionally requires a second, independent
 * recomputation from the raw per-axis outcomes, with the producer and judge
 * named separately and carrying distinct binary/agent identities.
 *
 * The independent path deliberately does NOT call compute_impl(): it rebuilds
 * the per-model axis tallies, decides the worst spread as an exact rational
 * and derives its own verdict.  Its score is then compared with the producer's
 * claimed value; a disagreement is a typed FAIL, never a pass.
 *
 * Typed refusals:
 *   NODATA:judge-plane-missing        no judge plane was supplied
 *   NODATA:producer-plane-missing    no producer plane was supplied
 *   RED:judge-producer-collision     same plane, or the same binary/agent SHA
 *   NODATA:judge-identity-missing    a 64-hex binary/agent identity is absent
 *   NODATA:non-finite-cmbei          the producer claim is NaN/Inf
 *   NODATA:insufficient-samples     fewer than 2 scored outcomes for a model
 *   RED:cmbei-degenerate-pass       zero spread on every axis: nothing measured
 *   FAIL:judge-producer-disagreement the two independent scores differ
 * ------------------------------------------------------------------------- */
inline constexpr std::string_view kCmbeiJudgeSchema = "cmbei_independent_judge.v1";
inline constexpr std::string_view kCmbeiJudgeCollisionVerdict = "RED:judge-producer-collision";
inline constexpr std::string_view kCmbeiJudgePlaneMissingVerdict = "NODATA:judge-plane-missing";
inline constexpr std::string_view kCmbeiDegenerateVerdict = "RED:cmbei-degenerate-pass";
inline constexpr std::string_view kCmbeiInsufficientSamplesVerdict =
    "NODATA:insufficient-samples";

/* The two identities a CMBEI certification names.  The SHA fields are the
 * 64-hex identity of the executable and of the acting agent; the judge must
 * differ from the producer on at least one of each pair (both, in practice). */
struct CmbeiJudgeIdentity {
    std::string producer_plane = std::string(kCmbeiProducerPlane);
    std::string judge_plane = std::string(kCmbeiJudgePlane);
    std::string producer_binary_sha256;
    std::string judge_binary_sha256;
    std::string producer_agent_sha256;
    std::string judge_agent_sha256;
};

struct CmbeiIndependentReport {
    /* The independent judge's own CMBEI report. */
    CmbeiReport judge;
    /* Final gated verdict: the judge's verdict only when the identity is
     * independent and the two scores agree. */
    std::string verdict = "NODATA:not-run";
    std::string producer_plane;
    std::string judge_plane;
    double      producer_cmbei = 0.0;
    double      judge_cmbei = 0.0;
    double      cmbei_delta = 0.0;
    bool        recompute_agrees = false;
    bool        judge_certified = false;
    /* Deterministic canonical text over identity + raw outcomes + both
     * scores, and its SHA-256 (empty only when no receipt could be formed). */
    std::string receipt_canonical;
    std::string receipt_sha256;
};

/* Recompute CMBEI independently from raw per-axis outcomes, enforce the
 * producer/judge separation of identity, and cross-check the producer's
 * claimed value.  Pure: no clock, randomness, filesystem or network. */
CmbeiIndependentReport judge_cmbei_independent(
    const std::vector<ModelTaskOutcome>& outcomes, const CmbeiJudgeIdentity& identity,
    double producer_cmbei);

/* The canonical text sealed by CmbeiIndependentReport::receipt_sha256.  Raw
 * outcomes are length-prefixed and sorted, so the digest is independent of
 * submission order and cannot be confused by an id containing a separator. */
std::string cmbei_judge_receipt_canonical(const std::vector<ModelTaskOutcome>& outcomes,
                                          const CmbeiJudgeIdentity& identity,
                                          double producer_cmbei, double judge_cmbei);

/* ---------------------------------------------------------------------------
 * Panel model identity (schema extension of cmbei_measured_panel.v1)
 *
 * The original receipt records `models` only as a COUNT, so a receipt naming
 * four junk or duplicated models satisfies "models >= 4" just as well as the
 * declared panel.  The identity section records the measured model ids as a
 * sorted distinct list, the declared expectation (when the operator declared
 * one) and a SHA-256 over exactly those two lists.
 *
 * cmbei_identity_canonical() is the one definition both the receipt writer
 * (scripts/verify/cmbei_panel_metric.cpp) and the G17 checker
 * (src/metrology/certify_v2.cpp) use, so the producer and the judge cannot
 * drift into two different digests.  The caller hashes it with
 * cyber::core::sha256_hex (the header stays free of a core.hpp dependency).
 * ------------------------------------------------------------------------- */
inline std::vector<std::string> cmbei_sorted_distinct(std::vector<std::string> ids) {
    std::sort(ids.begin(), ids.end());
    ids.erase(std::unique(ids.begin(), ids.end()), ids.end());
    return ids;
}

inline std::string cmbei_identity_canonical(
    const std::vector<std::string>& model_ids,
    const std::vector<std::string>& declared_model_ids = {}) {
    const std::vector<std::string> models = cmbei_sorted_distinct(model_ids);
    const std::vector<std::string> declared = cmbei_sorted_distinct(declared_model_ids);
    std::string out = "cmbei_model_identity.v1\n";
    out += "models=" + std::to_string(models.size()) + "\n";
    for (const std::string& id : models) out += "model=" + id + "\n";
    out += "declared_models=" + std::to_string(declared.size()) + "\n";
    for (const std::string& id : declared) out += "declared=" + id + "\n";
    return out;
}

/* ---------------------------------------------------------------------------
 * Panel answer-form normalization (producer side, L4)
 *
 * The cross-model panel asks for a documented bare-answer form:
 * "DRAFT: <first answer>" / "ANSWER: <verified answer>".  A model that writes
 * the right answer with presentation noise (case, surrounding quotes or
 * whitespace, spaces around the dash in the corpus's dash-joined task, a
 * trailing sentence period) has still answered correctly, and an exact string
 * compare would score it as a miss.
 *
 * normalize_answer_form() folds ONLY presentation that cannot change the
 * answer's meaning.  It deliberately does NOT map number words ("four" -> 4),
 * strip units, or search prose for a number: those are semantic decisions,
 * and the panel's own responses show they are not recoverable syntactically
 * (an answer "5 characters in the word 'iso11'" has two candidate numbers; an
 * answer "35 * 16 + 15 is 575" has four).
 *
 * answer_form_matches() is the typed comparison: it is false for an empty
 * golden, so an absent answer can never match by normalization.
 *
 * Both are inline so every consumer (the L5 judge's test, the panel metric
 * binary the runner scores with) compiles the one definition - bash and C++
 * cannot drift.
 * ------------------------------------------------------------------------- */
inline std::string normalize_answer_form(std::string_view answer) {
    auto is_space = [](char c) {
        return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
    };
    auto is_wrap = [](char c) {
        return c == '"' || c == '\'' || c == '`' || c == '*' || c == '_';
    };
    auto is_sentence = [](char c) {
        return c == '.' || c == '!' || c == '?' || c == ';' || c == ':' || c == ',';
    };

    std::string s;
    s.reserve(answer.size());
    for (const char c : answer) {
        s.push_back((c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c);
    }
    auto trim = [&s, &is_space]() {
        std::size_t b = 0;
        while (b < s.size() && is_space(s[b])) ++b;
        std::size_t e = s.size();
        while (e > b && is_space(s[e - 1])) --e;
        s = s.substr(b, e - b);
    };
    trim();
    while (!s.empty() && is_wrap(s.front())) s.erase(s.begin());
    while (!s.empty() && is_wrap(s.back())) s.pop_back();

    /* One space for any whitespace run. */
    std::string collapsed;
    collapsed.reserve(s.size());
    bool prev_space = false;
    for (const char c : s) {
        if (is_space(c)) {
            if (!prev_space) collapsed.push_back(' ');
            prev_space = true;
        } else {
            collapsed.push_back(c);
            prev_space = false;
        }
    }

    /* No space around a dash: "alpha4 - beta" and "alpha4-beta" are the same
     * answer to "write ... joined by a dash". */
    std::string joined;
    joined.reserve(collapsed.size());
    for (std::size_t i = 0; i < collapsed.size(); ++i) {
        const char c = collapsed[i];
        if (c == ' ') {
            const char prev = joined.empty() ? '\0' : joined.back();
            const char next = (i + 1 < collapsed.size()) ? collapsed[i + 1] : '\0';
            if (prev == '-' || next == '-') continue;
        }
        joined.push_back(c);
    }

    while (!joined.empty() && is_sentence(joined.back())) joined.pop_back();
    std::size_t b = 0;
    while (b < joined.size() && is_space(joined[b])) ++b;
    std::size_t e = joined.size();
    while (e > b && is_space(joined[e - 1])) --e;
    return joined.substr(b, e - b);
}

inline bool answer_form_matches(std::string_view answer, std::string_view golden) {
    const std::string g = normalize_answer_form(golden);
    if (g.empty()) return false; /* typed absence never matches */
    return normalize_answer_form(answer) == g;
}

} // namespace cyber::metrology
