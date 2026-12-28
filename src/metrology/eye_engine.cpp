#include "cyber/metrology.hpp"
#include "cyber/core.hpp"
#include "cyber/statistics.hpp"

#include <algorithm>
#include <cmath>
#include <string>
#include <unordered_set>

namespace cyber::metrology {

EyeEngine::EyeEngine(std::vector<std::string> layers,
                     std::vector<std::string> families,
                     std::string expected_git_rev)
    : layers_(std::move(layers)),
      families_(std::move(families)),
      expected_git_rev_(std::move(expected_git_rev)) {
    cells_.reserve(layers_.size() * families_.size());
    for (const auto& l : layers_) {
        for (const auto& f : families_) {
            EyeCell cell;
            cell.layer = l;
            cell.family = f;
            cell.state = "NO_PRODUCER";
            cell.row.metric = l + "." + f;
            cell.row.verdict = "NO_PRODUCER";
            cells_.push_back(std::move(cell));
        }
    }
}

bool EyeEngine::record_metric(const std::string& layer,
                              const std::string& family,
                              const MetricRow& row,
                              std::string_view collector_git_rev) {
    for (auto& cell : cells_) {
        if (cell.layer == layer && cell.family == family) {
            cell.row = row;
            if (collector_git_rev != expected_git_rev_) {
                cell.state = "NODATA";
                cell.row.verdict = "NODATA:stale-binary";
                return false;
            }
            if (row.verdict.rfind("NODATA", 0) == 0) {
                cell.state = "NODATA";
            } else if (row.verdict == "NO_PRODUCER" || row.verdict.empty()) {
                cell.state = "NO_PRODUCER";
                if (cell.row.verdict.empty()) cell.row.verdict = "NO_PRODUCER";
            } else {
                cell.state = "LIVE";
            }
            return true;
        }
    }
    return false;
}

std::vector<NodataRepairTask> EyeEngine::mint_nodata_repair_tasks() {
    std::unordered_set<std::string> existing;
    for (const auto& t : minted_tasks_) {
        existing.insert(t.task_id);
    }

    std::vector<NodataRepairTask> newly_minted;
    for (const auto& cell : cells_) {
        if (cell.state == "NODATA" || cell.state == "NO_PRODUCER") {
            std::string kind = "NODATA";
            if (cell.row.verdict == "NODATA:stale-binary") {
                kind = "STALE_BINARY";
            } else if (cell.row.verdict == "NODATA:rapl-unprivileged") {
                kind = "RAPL_UNPRIVILEGED";
            } else if (cell.state == "NO_PRODUCER") {
                kind = "NO_PRODUCER";
            }
            std::string key = cell.layer + "|" + cell.family + "|" + kind;
            std::string hash12 = cyber::core::sha256_hex(key).substr(0, 12);
            std::string tid = "NODATA_REPAIR::" + kind + "::" + hash12;
            if (existing.insert(tid).second) {
                NodataRepairTask task;
                task.task_id = tid;
                task.kind = kind;
                task.layer = cell.layer;
                task.family = cell.family;
                task.closing_cmd = "cyber metrology collect --layer " + cell.layer +
                                   " --family " + cell.family;
                minted_tasks_.push_back(task);
                newly_minted.push_back(std::move(task));
            }
        }
    }
    return newly_minted;
}

size_t EyeEngine::unscheduled_nodata_count() const {
    std::unordered_set<std::string> scheduled_pairs;
    for (const auto& t : minted_tasks_) {
        scheduled_pairs.insert(t.layer + "|" + t.family);
    }
    size_t unscheduled = 0;
    for (const auto& cell : cells_) {
        if (cell.state == "NODATA" || cell.state == "NO_PRODUCER") {
            if (scheduled_pairs.find(cell.layer + "|" + cell.family) == scheduled_pairs.end()) {
                ++unscheduled;
            }
        }
    }
    return unscheduled;
}

bool EyeEngine::can_converge() const {
    return unscheduled_nodata_count() == 0;
}

/* ------------------------------------------------------------------ */
/* Calibration                                                        */
/* ------------------------------------------------------------------ */

namespace {

bool valid_probability(double p) noexcept {
    return std::isfinite(p) && p >= 0.0 && p <= 1.0;
}

bool valid_binary_dataset(const std::vector<double>& values,
                          const std::vector<uint8_t>& labels) noexcept {
    if (values.size() != labels.size()) return false;
    for (size_t i = 0; i < values.size(); ++i) {
        if (!valid_probability(values[i]) || labels[i] > 1) return false;
    }
    return true;
}

} // namespace

double IsotonicMap::predict(double score) const noexcept {
    if (!valid || upper.empty()) return kEyeNaN;
    if (!std::isfinite(score)) return kEyeNaN;
    const auto it = std::lower_bound(upper.begin(), upper.end(), score);
    if (it == upper.end()) return value.back();
    return value[static_cast<size_t>(it - upper.begin())];
}

IsotonicMap fit_isotonic(const std::vector<double>& scores,
                         const std::vector<uint8_t>& labels) {
    IsotonicMap map;
    if (scores.size() != labels.size() || scores.empty()) return map;

    const size_t n = scores.size();
    std::vector<size_t> order(n);
    for (size_t i = 0; i < n; ++i) {
        if (!std::isfinite(scores[i]) || labels[i] > 1) return map;
        order[i] = i;
    }
    std::stable_sort(order.begin(), order.end(), [&scores](size_t a, size_t b) {
        return scores[a] < scores[b];
    });

    struct Block {
        double upper;
        double sum;
        size_t count;
    };
    std::vector<Block> blocks;
    blocks.reserve(n);

    size_t i = 0;
    while (i < n) {
        const double s = scores[order[i]];
        double sum = 0.0;
        size_t count = 0;
        while (i < n && scores[order[i]] == s) {
            sum += static_cast<double>(labels[order[i]]);
            ++count;
            ++i;
        }
        blocks.push_back(Block{s, sum, count});

        /* Pool adjacent violators until the block rates are nondecreasing. */
        while (blocks.size() >= 2) {
            Block& left = blocks[blocks.size() - 2];
            Block& right = blocks.back();
            const double left_rate = left.sum / static_cast<double>(left.count);
            const double right_rate = right.sum / static_cast<double>(right.count);
            if (left_rate <= right_rate) break;
            Block merged{right.upper, left.sum + right.sum, left.count + right.count};
            blocks.pop_back();
            blocks.pop_back();
            blocks.push_back(merged);
        }
    }

    map.upper.reserve(blocks.size());
    map.value.reserve(blocks.size());
    for (const Block& b : blocks) {
        map.upper.push_back(b.upper);
        map.value.push_back(b.sum / static_cast<double>(b.count));
    }
    map.valid = true;
    return map;
}

CalibrationReport evaluate_calibration(const std::vector<double>& probabilities,
                                       const std::vector<uint8_t>& labels,
                                       uint32_t bins,
                                       double ece_threshold) {
    CalibrationReport report;
    report.bins = bins;
    report.ece_threshold = ece_threshold;
    report.verdict = "NODATA:no-data";
    if (bins == 0 || probabilities.empty() ||
        probabilities.size() != labels.size() ||
        !valid_binary_dataset(probabilities, labels)) {
        if (bins != 0 && !probabilities.empty() &&
            probabilities.size() == labels.size()) {
            report.verdict = "NODATA:invalid-input";
        }
        return report;
    }

    const uint64_t n = static_cast<uint64_t>(probabilities.size());
    report.valid = true;
    report.n = n;
    report.table.assign(bins, ReliabilityBin{});

    std::vector<uint64_t> counts(bins, 0);
    std::vector<double> sum_prob(bins, 0.0);
    std::vector<double> sum_label(bins, 0.0);

    for (size_t i = 0; i < probabilities.size(); ++i) {
        size_t idx = static_cast<size_t>(probabilities[i] * static_cast<double>(bins));
        if (idx >= bins) idx = bins - 1;
        ++counts[idx];
        sum_prob[idx] += probabilities[i];
        sum_label[idx] += static_cast<double>(labels[i]);
    }

    double ece = 0.0;
    double mce = 0.0;
    const double nd = static_cast<double>(n);
    for (uint32_t b = 0; b < bins; ++b) {
        ReliabilityBin& bin = report.table[b];
        bin.lo = static_cast<double>(b) / static_cast<double>(bins);
        bin.hi = static_cast<double>(b + 1) / static_cast<double>(bins);
        bin.n = counts[b];
        if (counts[b] == 0) continue;
        const double cd = static_cast<double>(counts[b]);
        bin.mean_prob = sum_prob[b] / cd;
        bin.frac_positive = sum_label[b] / cd;
        bin.gap = std::abs(bin.mean_prob - bin.frac_positive);
        ece += (cd / nd) * bin.gap;
        if (bin.gap > mce) mce = bin.gap;
    }

    report.ece = ece;
    report.mce = mce;
    report.brier = cyber::stats::brier(probabilities.data(), labels.data(),
                                       probabilities.size());
    report.usable_as_probability =
        std::isfinite(ece) && std::isfinite(ece_threshold) && ece <= ece_threshold;
    report.verdict = report.usable_as_probability
                         ? "CALIBRATED"
                         : "NODATA:uncalibrated-ranking-score";
    return report;
}

ConformalReport evaluate_conformal(const std::vector<double>& cal_scores,
                                   const std::vector<uint8_t>& cal_labels,
                                   const std::vector<double>& test_scores,
                                   const std::vector<uint8_t>& test_labels,
                                   double alpha) {
    ConformalReport report;
    report.alpha = alpha;
    report.nominal_coverage = 1.0 - alpha;
    report.verdict = "NODATA:no-data";
    if (!(alpha > 0.0 && alpha < 1.0)) {
        report.verdict = "NODATA:invalid-alpha";
        return report;
    }
    if (cal_scores.empty() || test_scores.empty() ||
        cal_scores.size() != cal_labels.size() ||
        test_scores.size() != test_labels.size() ||
        !valid_binary_dataset(cal_scores, cal_labels) ||
        !valid_binary_dataset(test_scores, test_labels)) {
        return report;
    }

    report.valid = true;
    report.calib_n = static_cast<uint64_t>(cal_scores.size());
    report.test_n = static_cast<uint64_t>(test_scores.size());

    /* Nonconformity of a labelled calibration point: 1 - p(true label). */
    std::vector<double> nonconformity(cal_scores.size());
    for (size_t i = 0; i < cal_scores.size(); ++i) {
        const double p_true = cal_labels[i] != 0 ? cal_scores[i] : 1.0 - cal_scores[i];
        nonconformity[i] = 1.0 - p_true;
    }
    std::sort(nonconformity.begin(), nonconformity.end());

    const double level = std::ceil((static_cast<double>(cal_scores.size()) + 1.0) *
                                   (1.0 - alpha));
    double quantile = 1.0;
    if (level >= 1.0 && level <= static_cast<double>(cal_scores.size())) {
        quantile = nonconformity[static_cast<size_t>(level) - 1];
    }

    uint64_t covered = 0;
    uint64_t set_total = 0;
    for (size_t i = 0; i < test_scores.size(); ++i) {
        const double s = test_scores[i];
        /* Label y is in the set when 1 - p(y) <= quantile. */
        const bool include_positive = (1.0 - s) <= quantile;
        const bool include_negative = s <= quantile;
        const uint64_t set_size =
            static_cast<uint64_t>(include_positive) + static_cast<uint64_t>(include_negative);
        set_total += set_size;
        if (set_size == 0) {
            ++report.empty_sets;
        } else if (set_size == 1) {
            ++report.singleton_sets;
        } else {
            ++report.doubleton_sets;
        }
        const bool truth_in_set = test_labels[i] != 0 ? include_positive : include_negative;
        if (truth_in_set) ++covered;
    }

    const double test_n = static_cast<double>(test_scores.size());
    report.empirical_coverage = static_cast<double>(covered) / test_n;
    report.coverage_gap = report.empirical_coverage - report.nominal_coverage;
    report.mean_set_size = static_cast<double>(set_total) / test_n;
    /* Measured 2-sigma binomial tolerance for the observed coverage. */
    report.tolerance = 2.0 * std::sqrt(report.empirical_coverage *
                                      (1.0 - report.empirical_coverage) / test_n);
    report.verdict = std::abs(report.coverage_gap) <= report.tolerance
                         ? "COVERED"
                         : "NODATA:coverage-gap-exceeds-tolerance";
    return report;
}

SelectiveReport risk_coverage_curve(const std::vector<double>& probabilities,
                                    const std::vector<uint8_t>& labels,
                                    uint32_t points,
                                    double abstain_confidence) {
    SelectiveReport report;
    report.abstain_confidence = abstain_confidence;
    report.policy = "ABSTAIN->NODATA when max(p,1-p) < " +
                    std::to_string(abstain_confidence);
    if (points == 0 || probabilities.empty() ||
        probabilities.size() != labels.size() ||
        !valid_binary_dataset(probabilities, labels)) {
        return report;
    }

    struct Item {
        double confidence;
        bool correct;
    };
    std::vector<Item> items;
    items.reserve(probabilities.size());
    for (size_t i = 0; i < probabilities.size(); ++i) {
        const double p = probabilities[i];
        const double confidence = std::max(p, 1.0 - p);
        const int predicted = p >= 0.5 ? 1 : 0;
        items.push_back(Item{confidence, predicted == static_cast<int>(labels[i])});
    }
    std::stable_sort(items.begin(), items.end(), [](const Item& a, const Item& b) {
        return a.confidence > b.confidence;
    });

    const size_t n = items.size();
    report.valid = true;
    report.curve.reserve(points);
    for (uint32_t j = 0; j < points; ++j) {
        const double fraction =
            points == 1 ? 1.0
                        : 1.0 - static_cast<double>(j) / static_cast<double>(points - 1);
        uint64_t kept = static_cast<uint64_t>(
            std::llround(fraction * static_cast<double>(n)));
        if (kept < 1) kept = 1;
        if (kept > n) kept = n;

        uint64_t correct = 0;
        for (uint64_t k = 0; k < kept; ++k) {
            if (items[static_cast<size_t>(k)].correct) ++correct;
        }
        RiskCoveragePoint point;
        point.kept = kept;
        point.coverage = static_cast<double>(kept) / static_cast<double>(n);
        point.risk = 1.0 - static_cast<double>(correct) / static_cast<double>(kept);
        report.curve.push_back(point);
    }
    return report;
}

SelectiveDecision selective_decision(double probability, double abstain_confidence) {
    SelectiveDecision decision;
    if (!valid_probability(probability) || !std::isfinite(abstain_confidence)) {
        decision.verdict = "NODATA:invalid-probability";
        return decision;
    }
    decision.confidence = std::max(probability, 1.0 - probability);
    if (decision.confidence < abstain_confidence) {
        decision.abstain = true;
        decision.label = -1;
        decision.verdict = "NODATA:abstain";
        return decision;
    }
    decision.abstain = false;
    if (probability >= 0.5) {
        decision.label = 1;
        decision.verdict = "FINDING:positive";
    } else {
        decision.label = 0;
        decision.verdict = "FINDING:negative";
    }
    return decision;
}

bool EyeEngine::fit_calibration(const std::vector<double>& cal_scores,
                               const std::vector<uint8_t>& cal_labels,
                               const std::vector<double>& holdout_scores,
                               const std::vector<uint8_t>& holdout_labels,
                               uint32_t bins,
                               double ece_threshold) {
    score_map_ = fit_isotonic(cal_scores, cal_labels);
    if (!score_map_.valid) {
        calibration_ = CalibrationReport{};
        calibration_.verdict = "NODATA:calibration-fit";
        return false;
    }
    std::vector<double> holdout_probs(holdout_scores.size(), kEyeNaN);
    for (size_t i = 0; i < holdout_scores.size(); ++i) {
        holdout_probs[i] = score_map_.predict(holdout_scores[i]);
    }
    calibration_ = evaluate_calibration(holdout_probs, holdout_labels, bins, ece_threshold);
    return calibration_.usable_as_probability;
}

double EyeEngine::calibrated_probability(double score) const noexcept {
    if (!calibration_.usable_as_probability || !score_map_.valid) return kEyeNaN;
    return score_map_.predict(score);
}

SelectiveDecision EyeEngine::decide(double score) const {
    const double probability = calibrated_probability(score);
    if (!std::isfinite(probability)) {
        SelectiveDecision decision;
        decision.abstain = true;
        decision.label = -1;
        decision.verdict = "NODATA:uncalibrated";
        return decision;
    }
    return selective_decision(probability, abstain_confidence_);
}

BinomialUpperBound evaluate_binomial_upper_bound(uint64_t events, uint64_t trials,
                                                 double confidence) {
    BinomialUpperBound out;
    out.events = events;
    out.trials = trials;
    out.confidence = confidence;
    if (trials == 0 || events > trials || !valid_probability(confidence) ||
        confidence <= 0.0 || confidence >= 1.0) {
        out.verdict = "NODATA:invalid-binomial-input";
        return out;
    }
    const double bound = cyber::stats::cp_upper_bound(events, trials, confidence);
    if (!std::isfinite(bound) || bound < 0.0 || bound > 1.0) {
        out.verdict = "NODATA:bound-unavailable";
        return out;
    }
    out.valid = true;
    out.point_rate = static_cast<double>(events) / static_cast<double>(trials);
    out.upper_bound = bound;
    out.verdict = "OK";
    return out;
}

HoneypotFpBound evaluate_honeypot_fp_bound(uint64_t false_positives,
                                           uint64_t clean_n,
                                           double confidence,
                                           double claim_upper,
                                           uint64_t min_clean_n) {
    HoneypotFpBound out;
    out.false_positives = false_positives;
    out.clean_n = clean_n;
    out.confidence = confidence;
    out.min_clean_n = min_clean_n;
    if (clean_n == 0 || false_positives > clean_n || !valid_probability(confidence) ||
        confidence <= 0.0 || confidence >= 1.0 || !valid_probability(claim_upper) ||
        claim_upper <= 0.0 || claim_upper >= 1.0 || min_clean_n == 0) {
        out.verdict = "NODATA:invalid-honeypot-bound-input";
        return out;
    }
    const BinomialUpperBound bound =
        evaluate_binomial_upper_bound(false_positives, clean_n, confidence);
    if (!bound.valid) {
        out.verdict = "NODATA:bound-unavailable";
        return out;
    }
    out.valid = true;
    out.point_rate = bound.point_rate;
    out.upper_bound = bound.upper_bound;
    out.required_n = cyber::stats::n_required_upper_bound(claim_upper, confidence);
    out.supports_below_1pct =
        clean_n >= min_clean_n && bound.upper_bound < claim_upper;
    const std::string ratio = std::to_string(false_positives) + "/" +
                              std::to_string(clean_n);
    const std::string ub = std::to_string(bound.upper_bound);
    if (!out.supports_below_1pct && false_positives > 0 &&
        bound.upper_bound >= claim_upper) {
        out.verdict = "RED:fp-upper=" + ub + ">=" + std::to_string(claim_upper) +
                      ":observed=" + ratio;
    } else if (clean_n < min_clean_n) {
        out.verdict = "NODATA:underpowered:observed=" + ratio + ":upper=" + ub +
                      ":min_n=" + std::to_string(min_clean_n);
    } else if (out.supports_below_1pct) {
        out.verdict = "PASS:fp-upper=" + ub + "<" + std::to_string(claim_upper) +
                      ":observed=" + ratio;
    } else {
        out.verdict = "RED:fp-upper=" + ub + ">=" + std::to_string(claim_upper) +
                      ":observed=" + ratio;
    }
    return out;
}

} // namespace cyber::metrology
