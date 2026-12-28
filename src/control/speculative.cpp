#include "cyber/speculative.hpp"

#include "cyber/core.hpp"

#include <algorithm>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::spec {

namespace {

/* Content identity: SHA-256 over the emitted tokens as uint32 little-endian. */
std::string tokens_digest(const std::vector<uint32_t>& tokens) {
    std::string bytes;
    bytes.reserve(tokens.size() * 4);
    for (uint32_t t : tokens) {
        bytes.push_back(static_cast<char>(t & 0xffu));
        bytes.push_back(static_cast<char>((t >> 8) & 0xffu));
        bytes.push_back(static_cast<char>((t >> 16) & 0xffu));
        bytes.push_back(static_cast<char>((t >> 24) & 0xffu));
    }
    return core::sha256_hex(std::string_view(bytes));
}

/* ---- Collapse retire gate (SYN-06) --------------------------------------
 *
 * A drafter that keeps proposing tokens the target rejects buys nothing: at
 * acceptance rate a with draft cost r (relative to one target call) the
 * modeled speedup over plain decoding is expected_speedup(a, r, k).  Once
 * enough proposals have been observed to measure a, and that model says the
 * speculation is at or below the breakeven of 1.0, the round loop retires the
 * drafter and decodes with the target alone.
 *
 * The sampled rate is the measured acceptance over the proposals so far (the
 * same counter SpecResult reports), never an estimate.  Retiring changes no
 * output token: the target remains the only authority, so the emitted stream
 * is still identical to plain greedy decoding.  The gate's verdict is the
 * SpecResult::retired flag; it is also observable through the plateau of
 * draft_proposed and the draft-call count of measure().
 */
constexpr double kDraftCostRatio        = 0.10; /* matches measure()'s default */
constexpr size_t kRetireMinProposals    = 12;   /* 3 rounds at draft_k = 4 */
constexpr double kRetireBreakevenSpeedup = 1.0;

bool draft_collapsed(size_t proposed, size_t accepted, size_t draft_k) noexcept {
    if (proposed < kRetireMinProposals) return false;
    const double rate = static_cast<double>(accepted) / static_cast<double>(proposed);
    return expected_speedup(rate, kDraftCostRatio, draft_k) <= kRetireBreakevenSpeedup;
}

} // namespace

SpecResult speculate(const std::vector<uint32_t>& prompt, size_t max_new, size_t draft_k,
                     DraftFn draft, TargetFn target, bool collapse_retire) {
    SpecResult result;
    std::vector<uint32_t> seq = prompt;
    bool retired              = false;

    while (result.tokens.size() < max_new) {
        if (collapse_retire && !retired &&
            draft_collapsed(result.draft_proposed, result.draft_accepted, draft_k)) {
            retired = true; /* acceptance collapsed below the speedup breakeven */
        }
        const size_t remaining = max_new - result.tokens.size();
        const size_t k         = std::min(draft_k, remaining);

        std::vector<uint32_t> drafts;
        if (k > 0 && draft && !retired) drafts = draft(seq, k);
        if (drafts.size() > k) drafts.resize(k);
        result.draft_proposed += drafts.size();

        /* Target predictions for this verification window.  pred[j] is the
         * target's greedy token at position pred_from + j.  The window is
         * fetched lazily so a normal target costs exactly one call per round. */
        std::vector<uint32_t> pred;
        size_t pred_from = 0;

        auto pred_at = [&](size_t pos) -> std::optional<uint32_t> {
            if (pos >= pred_from && pos - pred_from < pred.size()) return pred[pos - pred_from];
            if (!target) return std::nullopt;
            std::vector<uint32_t> p = seq;
            p.insert(p.end(), drafts.begin(), drafts.begin() + static_cast<std::ptrdiff_t>(pos));
            pred = target(p);
            ++result.target_calls;
            pred_from = pos;
            if (pred.empty()) return std::nullopt;
            return pred.front();
        };

        /* Verify: accept the longest matching prefix. */
        size_t accepted         = 0;
        bool rejected           = false;
        bool have_correction    = false;
        uint32_t correction     = 0;
        for (size_t j = 0; j < drafts.size(); ++j) {
            const std::optional<uint32_t> t = pred_at(j);
            if (!t) {
                rejected = true; /* target gave no token - do not invent one */
                break;
            }
            if (drafts[j] != *t) {
                rejected        = true;
                correction      = *t;
                have_correction = true;
                break;
            }
            ++accepted;
        }

        /* The bonus prediction must be taken from the round prefix, before the
         * accepted drafts are appended to seq. */
        std::optional<uint32_t> bonus;
        if (!rejected && result.tokens.size() + accepted < max_new) bonus = pred_at(accepted);

        for (size_t j = 0; j < accepted; ++j) {
            seq.push_back(drafts[j]);
            result.tokens.push_back(drafts[j]);
        }
        result.draft_accepted += accepted;
        bool progressed = accepted > 0;

        if (rejected) {
            if (have_correction && result.tokens.size() < max_new) {
                seq.push_back(correction);
                result.tokens.push_back(correction);
                progressed = true;
            }
        } else if (bonus && result.tokens.size() < max_new) {
            /* Whole window accepted: take the target's bonus token. */
            seq.push_back(*bonus);
            result.tokens.push_back(*bonus);
            progressed = true;
        }

        if (!progressed) break; /* no target output - stop, never fabricate */
    }

    result.acceptance_rate = result.draft_proposed == 0
                                 ? 0.0
                                 : static_cast<double>(result.draft_accepted) /
                                       static_cast<double>(result.draft_proposed);
    result.draft_rejected = result.draft_proposed - result.draft_accepted;
    result.retired        = retired;
    result.sha256         = tokens_digest(result.tokens);
    return result;
}

std::vector<uint32_t> greedy_decode(const std::vector<uint32_t>& prompt, size_t max_new,
                                   const TargetFn& target, size_t* target_calls) {
    std::vector<uint32_t> seq = prompt;
    std::vector<uint32_t> out;
    size_t calls = 0;
    while (out.size() < max_new && target) {
        const std::vector<uint32_t> t = target(seq);
        ++calls;
        if (t.empty()) break;
        seq.push_back(t.front());
        out.push_back(t.front());
    }
    if (target_calls) *target_calls = calls;
    return out;
}

double expected_speedup(double acceptance_rate, double draft_cost_ratio) {
    /* MODEL, unbounded draft window: see the header. */
    constexpr double kAcceptanceCeiling = 0.999; /* a == 1 is a limit */
    const double a = std::clamp(acceptance_rate, 0.0, kAcceptanceCeiling);
    const double r = std::max(draft_cost_ratio, 0.0);

    const double accepted_per_target_call = a / (1.0 - a);
    const double tokens_per_target_call   = 1.0 + accepted_per_target_call;
    const double time_per_target_call     = 1.0 + r * accepted_per_target_call;
    return tokens_per_target_call / time_per_target_call;
}

double expected_speedup(double acceptance_rate, double draft_cost_ratio, size_t draft_k) {
    /* MODEL, finite draft window k: see the header. */
    const double a = std::clamp(acceptance_rate, 0.0, 1.0);
    const double r = std::max(draft_cost_ratio, 0.0);

    double tokens_per_round = 0.0;
    double weight           = 1.0;
    for (size_t i = 0; i <= draft_k; ++i) {
        tokens_per_round += weight;
        weight *= a;
    }
    const double time_per_round = 1.0 + r * static_cast<double>(draft_k);
    return tokens_per_round / time_per_round;
}

DecodeMeasurement measure(const std::vector<uint32_t>& prompt, size_t max_new, size_t draft_k,
                          const DraftFn& draft, const TargetFn& target,
                          double draft_cost_ratio) {
    DecodeMeasurement m;
    m.tokens = max_new;

    size_t plain_calls = 0;
    const std::vector<uint32_t> plain = greedy_decode(prompt, max_new, target, &plain_calls);
    m.plain_target_calls              = plain_calls;

    size_t draft_calls = 0;
    DraftFn counted    = [&](const std::vector<uint32_t>& p, size_t n) {
        ++draft_calls;
        return draft ? draft(p, n) : std::vector<uint32_t>{};
    };
    const SpecResult spec = speculate(prompt, max_new, draft_k, counted, target);

    m.spec_target_calls = spec.target_calls;
    m.draft_calls       = draft_calls;
    m.draft_proposed    = spec.draft_proposed;
    m.draft_accepted    = spec.draft_accepted;
    m.acceptance_rate   = spec.acceptance_rate;
    m.identical         = spec.tokens == plain;
    m.target_call_reduction =
        m.spec_target_calls == 0
            ? 0.0
            : static_cast<double>(m.plain_target_calls) / static_cast<double>(m.spec_target_calls);
    m.modeled_speedup = expected_speedup(m.acceptance_rate, draft_cost_ratio, draft_k);
    return m;
}

} // namespace cyber::spec
