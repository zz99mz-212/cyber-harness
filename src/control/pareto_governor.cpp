/* U33 - 5-axis Pareto frontier governor (Plan 31 Wave 13, CW_31_11).
 *
 * Exact dominance in 5-D, a bounded non-dominated window, and floor-checked
 * tuning proposals.  The governor never includes cyber/tunables.hpp: the real
 * registry is reached through the injected TunableSink, and only propose() is
 * ever used to move a knob.
 *
 * Typed absence is load-bearing here.  A NaN axis (for example an unmeasured
 * joules_per_seal) is NODATA: it is never stored, never scored as zero and
 * never counted as non-dominated.  A floor-lowering delta is refused with
 * RED:honesty-floor-breach before it can reach the sink.
 */

#include "cyber/pareto_governor.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <utility>

namespace cyber::control {
namespace {

/* Per-axis normalization used ONLY by the ranking score.  It never touches
 * dominance: one seals/hour is not one kill-rate point, so the scalarization
 * has to put the axes on comparable scales before weighting them. */
constexpr std::array<double, kFiveAxisCount> kAxisScale{
    1.0,   /* quality_kill_rate */
    100.0, /* seals_per_hour */
    1.0,   /* joules_per_seal */
    0.1,   /* usd_per_seal */
    0.01   /* entropy_delta */
};

/* Predicted effect of a +1.0 move of one tunable, used to build candidate
 * proposals and to predict the 5-axis point of an explicit action.  The
 * numbers are normalized to the scales above; they are MODEL predictions, not
 * measurements, and only rank/compare proposals. */
struct KnobEffect {
    std::string_view name;
    FiveAxisPoint    per_unit;
    double           candidate_delta;
};

constexpr KnobEffect kKnobEffects[] = {
    /* Lowering the kill rate buys speed but attacks F02 (the floor cut-wire). */
    {"mutation.min_kill_rate", {0.5, -200.0, 0.25, 0.0, 0.0}, -0.40},
    /* More parallel seals: faster, hotter and more expensive. */
    {"conductor.max_parallel", {0.0, 15.0, 0.05, 0.0125, 0.0}, 4.0},
    /* Zero-token procedural skills: cheaper and cooler, a little slower. */
    {"u26.skill_min_holdout", {0.1, -250.0, -5.0, -1.0, -0.05}, 0.02},
    /* Daytime local routing: cheaper, cooler, slower. */
    {"model_router.local_share", {0.0, -133.33333333333334, 0.6666666666666666,
                                  -0.06666666666666667, 0.0}, 0.15},
    /* Spending entropy budget pushes entropy_delta above its ceiling. */
    {"u20.entropy_budget", {0.0, 0.0, 0.0, 0.0, 0.01}, 0.5},
};

constexpr std::uint64_t kFnvOffset = 1469598103934665603ull;
constexpr std::uint64_t kFnvPrime  = 1099511628211ull;

/* Recursion budget for exact 5-D hypervolume.  Small frontiers are exact; a
 * pathological frontier becomes NODATA instead of an unbounded stall. */
constexpr std::uint64_t kHypervolumeBudget = 2'000'000;

std::uint64_t bits_of(double value) noexcept {
    std::uint64_t bits = 0;
    static_assert(sizeof(bits) == sizeof(value));
    std::memcpy(&bits, &value, sizeof(bits));
    return bits;
}

std::string hex_bits(double value) {
    char buf[16];
    const std::uint64_t bits = bits_of(value);
    const auto result = std::to_chars(buf, buf + sizeof(buf), bits, 16);
    std::string out(16, '0');
    const std::size_t len = static_cast<std::size_t>(result.ptr - buf);
    out.replace(out.size() - len, len, buf, len);
    return out;
}

/* ---- SHA-256 (self-contained; receipts must be real digests) ------------- */

constexpr std::uint32_t kSha256K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u,
    0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u,
    0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
    0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
    0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au,
    0x5b9cca4fu, 0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};

std::uint32_t rotr(std::uint32_t value, int shift) noexcept {
    return (value >> shift) | (value << (32 - shift));
}

std::string sha256_hex(std::string_view data) {
    std::uint32_t state[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                             0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};

    std::vector<std::uint8_t> message(data.begin(), data.end());
    const std::uint64_t bit_length = static_cast<std::uint64_t>(data.size()) * 8u;
    message.push_back(0x80u);
    while (message.size() % 64u != 56u) message.push_back(0u);
    for (int shift = 56; shift >= 0; shift -= 8) {
        message.push_back(static_cast<std::uint8_t>((bit_length >> shift) & 0xffu));
    }

    for (std::size_t offset = 0; offset < message.size(); offset += 64u) {
        std::uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            const std::size_t j = offset + static_cast<std::size_t>(i) * 4u;
            w[i] = (static_cast<std::uint32_t>(message[j]) << 24) |
                   (static_cast<std::uint32_t>(message[j + 1]) << 16) |
                   (static_cast<std::uint32_t>(message[j + 2]) << 8) |
                   static_cast<std::uint32_t>(message[j + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            const std::uint32_t s0 =
                rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const std::uint32_t s1 =
                rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        std::uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
        std::uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
        for (int i = 0; i < 64; ++i) {
            const std::uint32_t s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const std::uint32_t ch = (e & f) ^ (~e & g);
            const std::uint32_t t1 = h + s1 + ch + kSha256K[i] + w[i];
            const std::uint32_t s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const std::uint32_t t2 = s0 + maj;
            h = g;
            g = f;
            f = e;
            e = d + t1;
            d = c;
            c = b;
            b = a;
            a = t1 + t2;
        }
        state[0] += a;
        state[1] += b;
        state[2] += c;
        state[3] += d;
        state[4] += e;
        state[5] += f;
        state[6] += g;
        state[7] += h;
    }

    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (const std::uint32_t word : state) {
        for (int shift = 28; shift >= 0; shift -= 4) {
            out.push_back(kHex[(word >> shift) & 0xfu]);
        }
    }
    return out;
}

/* ---- dominance helpers --------------------------------------------------- */

/* Minimization orientation: (-quality, -speed, joules, dollars, entropy). */
std::array<double, kFiveAxisCount> min_coords(const FiveAxisPoint& pt) noexcept {
    return {-pt.quality_kill_rate, -pt.seals_per_hour, pt.joules_per_seal,
            pt.usd_per_seal, pt.entropy_delta};
}

const KnobEffect* knob_effect(std::string_view name) noexcept {
    for (const KnobEffect& effect : kKnobEffects) {
        if (effect.name == name) return &effect;
    }
    return nullptr;
}

FiveAxisPoint apply_effect(FiveAxisPoint base, const FiveAxisPoint& per_unit,
                           double delta) noexcept {
    base.quality_kill_rate += per_unit.quality_kill_rate * delta;
    base.seals_per_hour += per_unit.seals_per_hour * delta;
    base.joules_per_seal += per_unit.joules_per_seal * delta;
    base.usd_per_seal += per_unit.usd_per_seal * delta;
    base.entropy_delta += per_unit.entropy_delta * delta;
    return base;
}

/* ---- exact 5-D hypervolume (HSO slicing) --------------------------------- */

using HvPoint = std::array<double, kFiveAxisCount>;

HvPoint normalized_min(const FiveAxisPoint& pt) noexcept {
    const auto min = min_coords(pt);
    HvPoint out{};
    for (std::size_t i = 0; i < kFiveAxisCount; ++i) out[i] = min[i] / kAxisScale[i];
    return out;
}

std::optional<double> hv_rec(int dim, std::vector<HvPoint> points, const HvPoint& ref,
                             std::uint64_t& budget) {
    if (points.empty()) return 0.0;
    if (budget < points.size()) return std::nullopt;
    budget -= points.size();

    if (dim == 1) {
        double best = points.front()[0];
        for (const HvPoint& point : points) best = std::min(best, point[0]);
        return std::max(0.0, ref[0] - best);
    }

    std::sort(points.begin(), points.end(), [dim](const HvPoint& a, const HvPoint& b) {
        return a[static_cast<std::size_t>(dim - 1)] < b[static_cast<std::size_t>(dim - 1)];
    });

    double volume = 0.0;
    double previous = ref[static_cast<std::size_t>(dim - 1)];
    for (std::size_t i = points.size(); i-- > 0;) {
        const double last = points[i][static_cast<std::size_t>(dim - 1)];
        if (!(last < previous)) continue;
        std::vector<HvPoint> projected;
        projected.reserve(i + 1);
        for (std::size_t j = 0; j <= i; ++j) projected.push_back(points[j]);
        const auto sub = hv_rec(dim - 1, std::move(projected), ref, budget);
        if (!sub) return std::nullopt;
        volume += (previous - last) * *sub;
        previous = last;
    }
    return volume;
}

struct HypervolumeGain {
    double      value{std::numeric_limits<double>::quiet_NaN()};
    std::string basis{"NODATA:not-computed"};
};

/* HV(frontier + candidate) - HV(frontier) with one shared reference point.
 * The reference is one normalized unit past the worst coordinate of the union,
 * so the gain is monotone and always >= 0 when it is exact. */
HypervolumeGain hypervolume_gain(std::span<const FiveAxisPoint> frontier,
                                 const FiveAxisPoint& candidate) {
    HypervolumeGain out;
    if (first_nan_axis(candidate)) {
        out.basis = "NODATA:nan-axis";
        return out;
    }

    std::vector<HvPoint> base;
    base.reserve(frontier.size());
    for (const FiveAxisPoint& point : frontier) {
        if (!first_nan_axis(point)) base.push_back(normalized_min(point));
    }
    std::vector<HvPoint> with = base;
    with.push_back(normalized_min(candidate));

    HvPoint ref{};
    for (std::size_t d = 0; d < kFiveAxisCount; ++d) {
        double worst = with.front()[d];
        for (const HvPoint& point : with) worst = std::max(worst, point[d]);
        ref[d] = worst + 1.0;
    }

    std::uint64_t base_budget = kHypervolumeBudget;
    std::uint64_t with_budget = kHypervolumeBudget;
    const auto hv_base = hv_rec(static_cast<int>(kFiveAxisCount), base, ref, base_budget);
    const auto hv_with = hv_rec(static_cast<int>(kFiveAxisCount), with, ref, with_budget);
    if (!hv_base || !hv_with) {
        out.basis = "NODATA:hypervolume-budget";
        return out;
    }
    out.value = std::max(0.0, *hv_with - *hv_base);
    out.basis = "exact";
    return out;
}

/* ---- receipts ------------------------------------------------------------ */

std::string receipt_for(const GovernorActionProposal& proposal,
                        const FiveAxisPoint& predicted, const GovernorWeights& weights) {
    std::string canonical = "PARETO_GOVERNOR_V1|floor=";
    canonical += proposal.floor_safe ? "1" : "0";
    canonical += "|refusal=";
    canonical += proposal.refusal;
    canonical += "|detail=";
    canonical += proposal.breach_detail;
    canonical += "|hv=";
    canonical += hex_bits(proposal.predicted_hypervolume_gain);
    canonical += "|score=";
    canonical += hex_bits(proposal.score);
    canonical += "|pred=";
    canonical += hex_bits(predicted.quality_kill_rate);
    canonical += ',';
    canonical += hex_bits(predicted.seals_per_hour);
    canonical += ',';
    canonical += hex_bits(predicted.joules_per_seal);
    canonical += ',';
    canonical += hex_bits(predicted.usd_per_seal);
    canonical += ',';
    canonical += hex_bits(predicted.entropy_delta);
    canonical += "|weights=";
    canonical += hex_bits(weights.quality);
    canonical += ',';
    canonical += hex_bits(weights.speed);
    canonical += ',';
    canonical += hex_bits(weights.joules);
    canonical += ',';
    canonical += hex_bits(weights.dollars);
    canonical += ',';
    canonical += hex_bits(weights.entropy);
    canonical += "|deltas=";
    for (const auto& [name, delta] : proposal.tunable_deltas) {
        canonical += name;
        canonical += ':';
        canonical += hex_bits(delta);
        canonical += ';';
    }
    return sha256_hex(canonical);
}

} // namespace

const char* five_axis_name(FiveAxis axis) noexcept {
    switch (axis) {
        case FiveAxis::Quality: return "quality_kill_rate";
        case FiveAxis::Speed: return "seals_per_hour";
        case FiveAxis::Joules: return "joules_per_seal";
        case FiveAxis::Dollars: return "usd_per_seal";
        case FiveAxis::Entropy: return "entropy_delta";
        case FiveAxis::Count: break;
    }
    return "unknown";
}

std::optional<FiveAxis> first_nan_axis(const FiveAxisPoint& pt) noexcept {
    if (std::isnan(pt.quality_kill_rate)) return FiveAxis::Quality;
    if (std::isnan(pt.seals_per_hour)) return FiveAxis::Speed;
    if (std::isnan(pt.joules_per_seal)) return FiveAxis::Joules;
    if (std::isnan(pt.usd_per_seal)) return FiveAxis::Dollars;
    if (std::isnan(pt.entropy_delta)) return FiveAxis::Entropy;
    return std::nullopt;
}

bool points_equal(const FiveAxisPoint& a, const FiveAxisPoint& b) noexcept {
    return a.quality_kill_rate == b.quality_kill_rate &&
           a.seals_per_hour == b.seals_per_hour &&
           a.joules_per_seal == b.joules_per_seal &&
           a.usd_per_seal == b.usd_per_seal && a.entropy_delta == b.entropy_delta;
}

bool dominates(const FiveAxisPoint& a, const FiveAxisPoint& b) noexcept {
    if (first_nan_axis(a) || first_nan_axis(b)) return false;
    const auto lhs = min_coords(a);
    const auto rhs = min_coords(b);
    bool strict = false;
    for (std::size_t i = 0; i < kFiveAxisCount; ++i) {
        if (lhs[i] > rhs[i]) return false;
        if (lhs[i] < rhs[i]) strict = true;
    }
    return strict;
}

ParetoFrontierGovernor::ParetoFrontierGovernor(std::size_t window_capacity)
    : capacity_(std::clamp<std::size_t>(window_capacity, 1, kParetoWindowCapacity)),
      knob_fingerprint_(kFnvOffset) {
    window_.reserve(capacity_);
}

void ParetoFrontierGovernor::observe_cycle(
    const FiveAxisPoint& pt, const std::map<std::string, double>& active_knobs) {
    last_nodata_.clear();

    std::uint64_t fingerprint = kFnvOffset;
    for (const auto& [name, value] : active_knobs) {
        for (const char c : name) {
            fingerprint ^= static_cast<std::uint8_t>(c);
            fingerprint *= kFnvPrime;
        }
        fingerprint ^= bits_of(value);
        fingerprint *= kFnvPrime;
    }
    knob_fingerprint_ = fingerprint;

    if (const auto axis = first_nan_axis(pt)) {
        last_nodata_ = std::string(kNodataPrefix);
        last_nodata_ += "nan-axis:";
        last_nodata_ += five_axis_name(*axis);
        return;
    }

    reference_ = pt;
    has_reference_ = true;

    for (const FiveAxisPoint& stored : window_) {
        if (points_equal(stored, pt)) return; /* dedup */
    }
    for (const FiveAxisPoint& stored : window_) {
        if (dominates(stored, pt)) return; /* pruned: never stored */
    }
    std::erase_if(window_, [&pt](const FiveAxisPoint& stored) {
        return dominates(pt, stored);
    });
    if (window_.size() >= capacity_) window_.erase(window_.begin());
    window_.push_back(pt);
}

ParetoVerdict ParetoFrontierGovernor::classify(const FiveAxisPoint& pt) const {
    ParetoVerdict verdict;
    if (const auto axis = first_nan_axis(pt)) {
        verdict.status = ParetoStatus::NoData;
        verdict.reason = std::string(kNodataPrefix);
        verdict.reason += "nan-axis:";
        verdict.reason += five_axis_name(*axis);
        return verdict;
    }
    for (const FiveAxisPoint& stored : window_) {
        if (points_equal(stored, pt)) {
            verdict.equivalent = true;
            continue;
        }
        if (dominates(stored, pt)) ++verdict.dominators;
    }
    verdict.dominated = verdict.dominators > 0;
    return verdict;
}

std::span<const FiveAxisPoint> ParetoFrontierGovernor::frontier() const noexcept {
    return std::span<const FiveAxisPoint>(window_);
}

std::vector<FiveAxisPoint> ParetoFrontierGovernor::frontier_points() const {
    return window_;
}

std::size_t ParetoFrontierGovernor::window_size() const noexcept { return window_.size(); }

std::size_t ParetoFrontierGovernor::capacity() const noexcept { return capacity_; }

const FiveAxisPoint& ParetoFrontierGovernor::reference_point() const noexcept {
    return reference_;
}

bool ParetoFrontierGovernor::has_reference_point() const noexcept { return has_reference_; }

double ParetoFrontierGovernor::score(const FiveAxisPoint& pt,
                                     const GovernorWeights& weights) const noexcept {
    if (first_nan_axis(pt)) return std::numeric_limits<double>::quiet_NaN();
    if (std::isnan(weights.quality) || std::isnan(weights.speed) ||
        std::isnan(weights.joules) || std::isnan(weights.dollars) ||
        std::isnan(weights.entropy)) {
        return std::numeric_limits<double>::quiet_NaN();
    }
    const FiveAxisPoint& ref = reference_;
    double total = 0.0;
    total += weights.quality *
             ((pt.quality_kill_rate - ref.quality_kill_rate) / kAxisScale[0]);
    total += weights.speed * ((pt.seals_per_hour - ref.seals_per_hour) / kAxisScale[1]);
    total += weights.joules *
             ((ref.joules_per_seal - pt.joules_per_seal) / kAxisScale[2]);
    total += weights.dollars * ((ref.usd_per_seal - pt.usd_per_seal) / kAxisScale[3]);
    total += weights.entropy *
             ((ref.entropy_delta - pt.entropy_delta) / kAxisScale[4]);
    return total;
}

GovernorWeights ParetoFrontierGovernor::weights() const noexcept { return weights_; }

void ParetoFrontierGovernor::set_weights(const GovernorWeights& weights) noexcept {
    weights_ = weights;
}

void ParetoFrontierGovernor::set_dollar_weight_multiplier(double multiplier) noexcept {
    dollar_weight_multiplier_ = std::max(0.0, multiplier);
}

double ParetoFrontierGovernor::dollar_weight_multiplier() const noexcept {
    return dollar_weight_multiplier_;
}

GovernorActionProposal ParetoFrontierGovernor::evaluate_action(
    const TunableSink& sink,
    const std::map<std::string, double>& tunable_deltas) const {
    return evaluate_action(sink, tunable_deltas, weights_);
}

GovernorActionProposal ParetoFrontierGovernor::evaluate_action(
    const TunableSink& sink, const std::map<std::string, double>& tunable_deltas,
    const GovernorWeights& weights) const {
    GovernorActionProposal proposal;
    proposal.tunable_deltas = tunable_deltas;

    FiveAxisPoint predicted = reference_;
    bool           floor_breach = false;

    for (const auto& [name, delta] : tunable_deltas) {
        const auto view = sink.get(name);
        if (!view) {
            proposal.floor_safe = false;
            proposal.refusal = std::string(kNodataPrefix) + "unknown-tunable:" + name;
            proposal.breach_detail = name;
            proposal.score = score(predicted, weights);
            const HypervolumeGain hv = hypervolume_gain(frontier(), predicted);
            proposal.predicted_hypervolume_gain = hv.value;
            proposal.hypervolume_basis = hv.basis;
            proposal.receipt_sha256 = receipt_for(proposal, predicted, weights);
            return proposal;
        }

        const double target =
            std::clamp(view->value + delta, view->min_value, view->max_value);
        if (name == "mutation.min_kill_rate" && target < kMutationMinKillRateFloor) {
            floor_breach = true;
            proposal.breach_detail = name;
        }
        if (const KnobEffect* effect = knob_effect(name)) {
            predicted = apply_effect(predicted, effect->per_unit, target - view->value);
        }
    }

    if (predicted.entropy_delta > kEntropyDeltaCeiling &&
        predicted.entropy_delta > reference_.entropy_delta) {
        floor_breach = true;
        if (proposal.breach_detail.empty()) proposal.breach_detail = "entropy_delta";
    }

    proposal.floor_safe = !floor_breach;
    if (floor_breach) proposal.refusal = std::string(kHonestyFloorBreach);
    proposal.score = score(predicted, weights);

    const HypervolumeGain hv = hypervolume_gain(frontier(), predicted);
    proposal.predicted_hypervolume_gain = hv.value;
    proposal.hypervolume_basis = hv.basis;

    proposal.receipt_sha256 = receipt_for(proposal, predicted, weights);
    return proposal;
}

GovernorActionProposal ParetoFrontierGovernor::propose_tuning(const TunableSink& sink,
                                                              double sla_urgency) const {
    GovernorWeights effective = weights_;
    effective.speed *= 1.0 + std::max(0.0, sla_urgency);
    effective.dollars *= dollar_weight_multiplier_;

    std::optional<GovernorActionProposal> best_legal;
    std::optional<GovernorActionProposal> best_refused;

    for (const KnobEffect& effect : kKnobEffects) {
        const auto view = sink.get(effect.name);
        if (!view) continue;
        const double target =
            std::clamp(view->value + effect.candidate_delta, view->min_value, view->max_value);
        if (target == view->value) continue;

        std::map<std::string, double> deltas;
        deltas.emplace(std::string(effect.name), target - view->value);
        GovernorActionProposal proposal = evaluate_action(sink, deltas, effective);

        if (!proposal.floor_safe) {
            if (!best_refused || proposal.score > best_refused->score) {
                best_refused = std::move(proposal);
            }
            continue;
        }
        if (!best_legal || proposal.score > best_legal->score) {
            best_legal = std::move(proposal);
        }
    }

    if (best_legal) return *best_legal;
    if (best_refused) return *best_refused;

    GovernorActionProposal none;
    none.floor_safe = false;
    none.refusal = std::string(kNodataPrefix) + "no-tunable-candidates";
    none.score = score(reference_, effective);
    none.receipt_sha256 = receipt_for(none, reference_, effective);
    return none;
}

bool ParetoFrontierGovernor::apply_proposal(TunableSink& sink,
                                            const GovernorActionProposal& proposal,
                                            double confidence, std::string* err) const {
    if (!proposal.floor_safe) {
        if (err) *err = proposal.refusal.empty() ? std::string(kHonestyFloorBreach)
                                                 : proposal.refusal;
        return false;
    }
    for (const auto& [name, delta] : proposal.tunable_deltas) {
        const auto view = sink.get(name);
        if (!view) {
            if (err) *err = std::string(kNodataPrefix) + "unknown-tunable:" + name;
            return false;
        }
        const double target =
            std::clamp(view->value + delta, view->min_value, view->max_value);
        if (name == "mutation.min_kill_rate" && target < kMutationMinKillRateFloor) {
            if (err) *err = std::string(kHonestyFloorBreach);
            return false;
        }
        if (!sink.propose(name, target, confidence, err)) return false;
    }
    return true;
}

std::uint64_t ParetoFrontierGovernor::active_knob_fingerprint() const noexcept {
    return knob_fingerprint_;
}

const std::string& ParetoFrontierGovernor::last_nodata() const noexcept { return last_nodata_; }

/* ---- homeostatic control law -------------------------------------------- */

namespace {

double clamp01(double x) noexcept { return std::clamp(x, 0.0, 1.0); }

/* Bounded normalization of an unbounded, nonnegative signal into [0,1). */
double soft_ratio(double x) noexcept {
    if (!(x > 0.0)) return 0.0;
    return x / (1.0 + x);
}

int sign_of(double x) noexcept { return x > 0.0 ? 1 : (x < 0.0 ? -1 : 0); }

void append_params(std::string& out, const HomeostasisParams& p) {
    out += hex_bits(p.exploration);
    out += ',';
    out += hex_bits(p.width);
    out += ',';
    out += hex_bits(p.depth);
    out += ',';
    out += hex_bits(p.temperature);
}

std::string homeostasis_receipt(const HomeostasisReceipt& r) {
    std::string canonical = "HOMEOSTASIS_V1|signals=";
    canonical += hex_bits(r.signals.failure_rate);
    canonical += ',';
    canonical += hex_bits(r.signals.archive_occupancy);
    canonical += ',';
    canonical += hex_bits(r.signals.score_spread);
    canonical += ',';
    canonical += hex_bits(r.signals.obstruction_energy);
    canonical += "|old=";
    append_params(canonical, r.old_params);
    canonical += "|new=";
    append_params(canonical, r.new_params);
    canonical += "|delta=";
    append_params(canonical, r.delta);
    canonical += "|reason=";
    canonical += r.reason;
    canonical += "|guard=";
    canonical += r.guard_verdict;
    canonical += "|v=";
    canonical += hex_bits(r.lyapunov_v);
    canonical += "|vprev=";
    canonical += hex_bits(r.lyapunov_prev);
    canonical += "|applied=";
    canonical += r.applied ? '1' : '0';
    return sha256_hex(canonical);
}

} // namespace

double homeostasis_lyapunov(const HomeostasisSignals& signals,
                            const HomeostasisConfig& config) noexcept {
    return config.w_failure * clamp01(signals.failure_rate) +
           config.w_archive * clamp01(1.0 - signals.archive_occupancy) +
           config.w_obstruction * soft_ratio(signals.obstruction_energy);
}

bool homeostasis_frozen_from_env() {
    const char* raw = std::getenv("CYBER_HOMEOSTASIS_FROZEN");
    if (raw == nullptr) return false;
    const std::string_view value(raw);
    return !value.empty() && value != "0" && value != "false";
}

HomeostasisController::HomeostasisController(HomeostasisConfig config)
    : config_(config), params_(config.base) {}

void HomeostasisController::reset(HomeostasisParams params) noexcept {
    params_ = params;
    v_history_.clear();
    direction_history_.clear();
}

HomeostasisReceipt HomeostasisController::step(const HomeostasisSignals& signals) {
    HomeostasisReceipt receipt;
    receipt.signals = signals;
    receipt.old_params = params_;

    const bool finite = std::isfinite(signals.failure_rate) &&
                        std::isfinite(signals.archive_occupancy) &&
                        std::isfinite(signals.score_spread) &&
                        std::isfinite(signals.obstruction_energy);
    if (!finite) {
        /* Typed absence: a NaN is never a zero and never a move. */
        receipt.new_params = params_;
        receipt.reason = "REFUSE:non-finite-signal";
        receipt.guard_verdict = "REFUSE:non-finite-signal";
        receipt.receipt_sha256 = homeostasis_receipt(receipt);
        return receipt;
    }

    const double v = homeostasis_lyapunov(signals, config_);
    receipt.lyapunov_v = v;
    receipt.lyapunov_prev = v_history_.empty() ? v : v_history_.back();

    /* Cut-wire: freeze every knob at its current value, bit-identically. */
    if (!config_.enabled || homeostasis_frozen_from_env()) {
        receipt.new_params = params_;
        receipt.reason = "FROZEN:cutwire";
        receipt.guard_verdict = "FROZEN";
        receipt.receipt_sha256 = homeostasis_receipt(receipt);
        return receipt;
    }

    auto record_v = [&](HomeostasisReceipt& out) -> HomeostasisReceipt {
        v_history_.push_back(v);
        if (v_history_.size() > config_.window) v_history_.erase(v_history_.begin());
        out.receipt_sha256 = homeostasis_receipt(out);
        return out;
    };

    const double fail = clamp01(signals.failure_rate);
    const double spread = soft_ratio(signals.score_spread);
    const double obstruction = soft_ratio(signals.obstruction_energy);
    const double error = fail - config_.target_failure_rate;

    /* Proportional drive per knob.  Exploration and width chase failure rate
     * (plus obstruction / spread respectively); depth chases obstruction;
     * temperature chases dispersion. */
    const double drive_exploration = error + 0.25 * obstruction;
    const double drive_width = error + 0.25 * spread;
    const double drive_depth = 0.10 * error + 0.25 * obstruction;
    const double drive_temperature = 0.50 * error + 0.50 * (spread + obstruction);

    /* Dead-band (hysteresis): a drive inside the band produces no move, and
     * just outside it the move grows continuously from zero. */
    auto shape = [this](double drive) noexcept {
        const double scaled = config_.gain * drive;
        const double magnitude = std::abs(scaled);
        if (magnitude <= config_.deadband) return 0.0;
        return std::copysign(magnitude - config_.deadband, scaled);
    };

    HomeostasisParams normalized{
        std::clamp(shape(drive_exploration), -1.0, 1.0),
        std::clamp(shape(drive_width), -1.0, 1.0),
        std::clamp(shape(drive_depth), -1.0, 1.0),
        std::clamp(shape(drive_temperature), -1.0, 1.0)};

    /* Oscillation detection: count sign flips in the accepted direction
     * history, including the proposal under test. */
    std::size_t flips = 0;
    int previous = 0;
    for (const int direction : direction_history_) {
        if (direction == 0) continue;
        if (previous != 0 && direction != previous) ++flips;
        previous = direction;
    }
    const int proposed_direction =
        sign_of(normalized.exploration + normalized.width + normalized.depth +
                normalized.temperature);
    if (proposed_direction != 0 && previous != 0 && proposed_direction != previous) ++flips;

    bool damped = false;
    if (flips > config_.max_oscillations) {
        const std::size_t excess = flips - config_.max_oscillations;
        if (excess > 2) {
            receipt.new_params = params_;
            receipt.reason = "REFUSE:oscillation-limit";
            receipt.guard_verdict = "REFUSE:oscillation-limit";
            return record_v(receipt);
        }
        const double damping =
            std::pow(config_.oscillation_damping, static_cast<double>(excess));
        normalized.exploration *= damping;
        normalized.width *= damping;
        normalized.depth *= damping;
        normalized.temperature *= damping;
        damped = true;
    }

    /* Lyapunov guard: when V has worsened over the window, only accept a step
     * whose predicted effect on V is non-positive. */
    double v_reference = v;
    if (!v_history_.empty()) {
        v_reference = *std::min_element(v_history_.begin(), v_history_.end());
    }
    const bool worsened = v > v_reference + config_.lyapunov_epsilon;
    const double predicted =
        config_.sensitivity_exploration * normalized.exploration +
        config_.sensitivity_width * normalized.width +
        config_.sensitivity_depth * normalized.depth +
        config_.sensitivity_temperature * normalized.temperature;
    if (worsened && predicted > config_.lyapunov_epsilon) {
        receipt.new_params = params_;
        receipt.reason = "REFUSE:lyapunov-rise";
        receipt.guard_verdict = "REFUSE:lyapunov-rise";
        return record_v(receipt);
    }

    /* Rate limit is already in normalized; hard floors/ceilings clamp the
     * target, never the stored value. */
    HomeostasisParams target{
        std::clamp(params_.exploration + config_.max_step.exploration * normalized.exploration,
                   config_.floor.exploration, config_.ceiling.exploration),
        std::clamp(params_.width + config_.max_step.width * normalized.width,
                   config_.floor.width, config_.ceiling.width),
        std::clamp(params_.depth + config_.max_step.depth * normalized.depth,
                   config_.floor.depth, config_.ceiling.depth),
        std::clamp(
            params_.temperature + config_.max_step.temperature * normalized.temperature,
            config_.floor.temperature, config_.ceiling.temperature)};

    HomeostasisParams applied{target.exploration - params_.exploration,
                              target.width - params_.width,
                              target.depth - params_.depth,
                              target.temperature - params_.temperature};

    const bool nonzero = applied.exploration != 0.0 || applied.width != 0.0 ||
                         applied.depth != 0.0 || applied.temperature != 0.0;
    const bool drive_zero = normalized.exploration == 0.0 && normalized.width == 0.0 &&
                            normalized.depth == 0.0 && normalized.temperature == 0.0;

    if (!nonzero) {
        receipt.new_params = params_;
        receipt.reason = drive_zero ? "HOLD:deadband" : "HOLD:at-bound";
        receipt.guard_verdict = drive_zero ? "HOLD:deadband" : "HOLD:at-bound";
        return record_v(receipt);
    }

    params_ = target;
    receipt.new_params = params_;
    receipt.delta = applied;
    receipt.applied = true;
    if (damped) {
        receipt.reason = "DAMPED:oscillation";
        receipt.guard_verdict = "DAMPED:oscillation";
    } else {
        receipt.reason = "ACCEPT:proportional";
        receipt.guard_verdict = "ACCEPT";
    }
    if (proposed_direction != 0) {
        direction_history_.push_back(proposed_direction);
        if (direction_history_.size() > config_.window) {
            direction_history_.erase(direction_history_.begin());
        }
    }
    return record_v(receipt);
}

} // namespace cyber::control
