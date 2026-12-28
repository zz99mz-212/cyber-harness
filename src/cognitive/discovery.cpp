#include "cyber/discovery.hpp"

#include "cyber/core.hpp"
#include "cyber/coverage_stop.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/storage.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <limits>
#include <map>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace cyber::discovery {
namespace {

using i128 = __int128_t;

constexpr i128 kI64Min = static_cast<i128>(std::numeric_limits<i64>::min());
constexpr i128 kI64Max = static_cast<i128>(std::numeric_limits<i64>::max());

std::string i128_to_string(i128 v) {
    if (v == 0) return "0";
    const bool neg = v < 0;
    unsigned __int128 u = neg ? static_cast<unsigned __int128>(-v)
                             : static_cast<unsigned __int128>(v);
    std::string digits;
    while (u != 0) {
        digits.push_back(static_cast<char>('0' + static_cast<int>(u % 10)));
        u /= 10;
    }
    if (neg) digits.push_back('-');
    std::reverse(digits.begin(), digits.end());
    return digits;
}

bool fits_i64(i128 v) noexcept { return v >= kI64Min && v <= kI64Max; }

i64 floor_mod(i64 a, i64 m) noexcept {
    i64 r = a % m;
    if (r < 0) r += (m < 0 ? -m : m);
    return r;
}

std::string hex_sha(std::string_view payload) { return cyber::core::sha256_hex(payload); }

bool is_hex64(std::string_view s) noexcept {
    if (s.size() != 64) return false;
    for (char c : s) {
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!ok) return false;
    }
    return true;
}

std::string discovery_plane_sha256(std::string_view plane) {
    if (plane.empty()) return {};
    return hex_sha("discovery-plane:" + std::string(plane));
}

std::string kind_name(SequenceLaw::Kind k) {
    switch (k) {
        case SequenceLaw::Kind::LinearRecurrence: return "linear-recurrence";
        case SequenceLaw::Kind::PolynomialClosedForm: return "polynomial-closed-form";
        case SequenceLaw::Kind::PeriodicResidue: return "periodic-residue";
        case SequenceLaw::Kind::Monotone: return "monotone";
    }
    return "unknown";
}

std::string recurrence_statement(const std::vector<i64>& coeffs, i64 constant) {
    std::ostringstream os;
    os << "a(n) =";
    for (std::size_t i = 0; i < coeffs.size(); ++i) {
        const i64 c = coeffs[i];
        if (c == 0) continue;
        os << (c < 0 ? " - " : (i == 0 ? " " : " + ")) << (c < 0 ? -c : c)
           << "*a(n-" << (i + 1) << ")";
    }
    if (constant != 0) os << (constant < 0 ? " - " : " + ") << (constant < 0 ? -constant : constant);
    os << "  (n >= " << coeffs.size() << ")";
    return os.str();
}

/* Exact determinant by Bareiss fraction-free elimination.  Entries are small
 * by the caller's magnitude guard, so i128 cannot overflow. */
i128 bareiss_det(std::vector<std::vector<i128>> a) {
    const std::size_t n = a.size();
    if (n == 0) return 1;
    i128 prev = 1;
    bool odd_swaps = false;
    for (std::size_t k = 0; k + 1 < n; ++k) {
        if (a[k][k] == 0) {
            std::size_t r = k + 1;
            for (; r < n; ++r) {
                if (a[r][k] != 0) break;
            }
            if (r == n) return 0;
            std::swap(a[k], a[r]);
            odd_swaps = !odd_swaps;
        }
        const i128 pivot = a[k][k];
        for (std::size_t i = k + 1; i < n; ++i) {
            for (std::size_t j = k + 1; j < n; ++j) {
                a[i][j] = (a[i][j] * pivot - a[i][k] * a[k][j]) / prev;
            }
        }
        prev = pivot;
    }
    const i128 det = a[n - 1][n - 1];
    return odd_swaps ? -det : det;
}

bool all_within(const std::vector<i64>& v, i64 mag) {
    for (i64 x : v) {
        if (x < -mag || x > mag) return false;
    }
    return true;
}

/* Characteristic polynomial (highest degree first, monic) of the homogeneous
 * part of a(n) = sum c_i a(n-1-i) + d. */
std::vector<i64> char_poly(const std::vector<i64>& coeffs) {
    std::vector<i64> p;
    p.reserve(coeffs.size() + 1);
    p.push_back(1);
    for (i64 c : coeffs) p.push_back(-c);
    return p;
}

/* True when monic `den` divides monic `num` exactly.  A recurrence whose
 * characteristic polynomial is a multiple of an already-known one is a
 * redundant restatement, not a new law. */
bool poly_divides(const std::vector<i64>& den, const std::vector<i64>& num) {
    if (den.size() > num.size() || den.empty() || den[0] != 1) return false;
    std::vector<i128> rem(num.begin(), num.end());
    const std::size_t dn = den.size();
    for (std::size_t i = 0; i + dn <= rem.size(); ++i) {
        const i128 factor = rem[i];
        if (factor == 0) continue;
        for (std::size_t j = 0; j < dn; ++j) rem[i + j] -= factor * den[j];
    }
    for (i128 v : rem) {
        if (v != 0) return false;
    }
    return true;
}

} // namespace

/* ==========================================================================
 * Receipts
 * ========================================================================== */

const char* verdict_name(Verdict v) noexcept {
    switch (v) {
        case Verdict::Proven: return "PROVEN";
        case Verdict::Refuted: return "REFUTED";
        case Verdict::Evidenced: return "EVIDENCED";
        case Verdict::NoData: return "NODATA";
        case Verdict::Quarantined: return "QUARANTINED";
    }
    return "NODATA";
}

bool DiscoveryReceipt::is_admissible() const noexcept {
    return verdict == Verdict::Proven &&
           !producer_plane.empty() && producer_plane != judge_plane &&
           !producer_sha256.empty() && !judge_sha256.empty() &&
           producer_sha256 != judge_sha256 &&
           !certificate_sha256.empty() && nodata_reason.empty();
}

namespace {

void populate_plane_shas(DiscoveryReceipt& r) {
    r.producer_sha256 = discovery_plane_sha256(r.producer_plane);
    r.judge_sha256 = discovery_plane_sha256(r.judge_plane);
}

std::string receipt_payload(const DiscoveryReceipt& r, const std::string& cert_sha) {
    std::ostringstream os;
    os << r.domain << '|' << r.claim << '|' << verdict_name(r.verdict) << '|'
       << r.producer_plane << '|' << r.judge_plane << '|'
       << r.producer_sha256 << '|' << r.judge_sha256 << '|' << r.checks << '|'
       << r.held_out << '|' << r.witness << '|' << cert_sha << '|'
       << r.nodata_reason << '|' << r.prev_receipt_sha256 << '|'
       << r.fabrication_override << '|' << r.fabrication_override_reason;
    for (const auto& flag : r.fabrication_flags) os << '|' << flag;
    return os.str();
}

void populate_experiment(DiscoveryReceipt& r) {
    using cyber::experiment::ExperimentReceipt;
    using cyber::experiment::ExperimentVerdict;
    ExperimentReceipt& e = r.experiment;
    e.evidence_refs.clear();
    e.experiment_id = "discovery:" + r.domain + ":" + r.receipt_sha256.substr(0, 16);
    e.hypothesis = r.claim.empty() ? "NODATA:hypothesis-absent" : r.claim;
    e.metric = "admissible verdict (independent judge, held-out checks)";
    e.direction = "maximize";
    e.decision_rule =
        "admit iff Proven && certificate && producer_plane != judge_plane; "
        "Evidenced is never admissible as proof";
    e.baseline_id = (r.judge_plane.empty() ||
                     r.judge_plane.rfind("NODATA:", 0) == 0)
                        ? "NODATA:matched-control-absent"
                        : "independent-judge:" + r.judge_plane;
    e.ablations_nodata = "NODATA:no-ablations-registered";
    e.seeds_nodata = "NODATA:no-seed-registry";
    e.kill_line = "NODATA:no-kill-line-registered";
    e.retire_condition =
        cyber::experiment::RetireCondition::defaults().describe();

    switch (r.verdict) {
        case Verdict::Proven:
            e.verdict = ExperimentVerdict::Held;
            e.verdict_reason = "PROVEN";
            break;
        case Verdict::Refuted:
            e.verdict = ExperimentVerdict::Killed;
            e.verdict_reason = "REFUTED";
            break;
        case Verdict::Evidenced:
            e.verdict = ExperimentVerdict::NoData;
            e.verdict_reason = "NODATA:evidence-only-not-admissible";
            break;
        case Verdict::NoData:
            e.verdict = ExperimentVerdict::NoData;
            e.verdict_reason = r.nodata_reason.empty()
                                   ? "NODATA:undecided"
                                   : "NODATA:" + r.nodata_reason;
            break;
        case Verdict::Quarantined:
            e.verdict = ExperimentVerdict::NoData;
            e.verdict_reason = "NODATA:quarantined-speculative-target";
            break;
    }

    e.evidence_refs.push_back("discovery_receipt_sha256:" + r.receipt_sha256);
    if (!r.certificate_sha256.empty()) {
        e.evidence_refs.push_back("certificate_sha256:" + r.certificate_sha256);
    }
    e.evidence_refs.push_back("checks:" + std::to_string(r.checks));
    e.evidence_refs.push_back("held_out:" + std::to_string(r.held_out));
    if (!r.witness.empty()) e.evidence_refs.push_back("witness:" + r.witness);

    cyber::experiment::seal_experiment_receipt(e);
}

void finish_receipt(DiscoveryReceipt& r, const std::string& prev) {
    populate_plane_shas(r);
    r.certificate_sha256 = r.certificate.empty() ? std::string{} : hex_sha(r.certificate);
    r.prev_receipt_sha256 = prev;
    r.receipt_sha256 = hex_sha(receipt_payload(r, r.certificate_sha256));
    populate_experiment(r);
}

} // namespace

/* ==========================================================================
 * Mathematics: mining
 * ========================================================================== */

ConjectureMiner::ConjectureMiner() : ConjectureMiner(Config{}) {}
ConjectureMiner::ConjectureMiner(Config cfg) : cfg_(cfg) {}

std::vector<SequenceLaw> ConjectureMiner::mine(const std::vector<i64>& t) const {
    std::vector<SequenceLaw> laws;
    if (t.size() < 3) return laws;

    auto push_unique = [&laws](SequenceLaw law) {
        for (const auto& existing : laws) {
            if (existing.statement == law.statement) return;
        }
        laws.push_back(std::move(law));
    };

    const bool recurrence_safe = all_within(t, i64(1) << 40);

    /* 1. Linear recurrences, brute force over small integer parameters.
     *    Smallest order first; within an order keep the smallest L1 norm. */
    std::vector<std::vector<i64>> accepted_recurrences;
    if (recurrence_safe) {
        for (std::size_t k = 1; k <= cfg_.max_order && k + 1 <= t.size(); ++k) {
            const std::size_t p = k + 1;
            std::vector<i64> params(p, -cfg_.max_coeff_abs);
            bool found = false;
            i64 best_l1 = std::numeric_limits<i64>::max();
            std::vector<i64> best_params;
            while (true) {
                bool ok = true;
                for (std::size_t n = k; n < t.size(); ++n) {
                    i128 pred = params[k];
                    for (std::size_t i = 0; i < k; ++i) {
                        pred += static_cast<i128>(params[i]) * t[n - 1 - i];
                    }
                    if (pred != t[n]) { ok = false; break; }
                }
                if (ok) {
                    i64 l1 = 0;
                    for (i64 v : params) l1 += (v < 0 ? -v : v);
                    if (l1 < best_l1) {
                        best_l1 = l1;
                        best_params = params;
                        found = true;
                    }
                }
                std::size_t idx = 0;
                while (idx < p && params[idx] == cfg_.max_coeff_abs) {
                    params[idx] = -cfg_.max_coeff_abs;
                    ++idx;
                }
                if (idx == p) break;
                ++params[idx];
            }
            if (found) {
                std::vector<i64> coeffs(best_params.begin(),
                                        best_params.begin() + static_cast<std::ptrdiff_t>(k));
                const std::vector<i64> cp = char_poly(coeffs);
                bool redundant = false;
                for (const auto& lower : accepted_recurrences) {
                    if (poly_divides(char_poly(lower), cp)) { redundant = true; break; }
                }
                if (!redundant) {
                    accepted_recurrences.push_back(coeffs);
                    SequenceLaw law;
                    law.kind = SequenceLaw::Kind::LinearRecurrence;
                    law.coeffs = std::move(coeffs);
                    law.constant = best_params[k];
                    law.statement = recurrence_statement(law.coeffs, law.constant);
                    push_unique(std::move(law));
                }
            }
        }
    }

    /* 2. Polynomial closed form by finite differences (degree <= 5). */
    {
        std::vector<i128> row(t.begin(), t.end());
        std::vector<i64> deltas;
        bool constant_level = false;
        std::size_t degree = 0;
        for (std::size_t level = 0; level <= 5 && row.size() > level; ++level) {
            if (!fits_i64(row[0])) break;
            deltas.push_back(static_cast<i64>(row[0]));
            bool all_equal = true;
            for (std::size_t i = 1; i < row.size(); ++i) {
                if (row[i] != row[0]) { all_equal = false; break; }
            }
            if (all_equal) { constant_level = true; degree = level; break; }
            std::vector<i128> next;
            next.reserve(row.size() - 1);
            for (std::size_t i = 0; i + 1 < row.size(); ++i) next.push_back(row[i + 1] - row[i]);
            row.swap(next);
        }
        if (constant_level && degree >= 1) {
            /* Validate the closed form against every term (exact). */
            auto eval = [&deltas](std::size_t n) -> i128 {
                i128 sum = 0;
                i128 binom = 1; /* C(n, 0) */
                for (std::size_t j = 0; j < deltas.size(); ++j) {
                    if (j > 0) binom = binom * static_cast<i128>(n - (j - 1)) / static_cast<i128>(j);
                    sum += static_cast<i128>(deltas[j]) * binom;
                }
                return sum;
            };
            bool ok = true;
            for (std::size_t n = 0; n < t.size(); ++n) {
                if (eval(n) != t[n]) { ok = false; break; }
            }
            if (ok) {
                SequenceLaw law;
                law.kind = SequenceLaw::Kind::PolynomialClosedForm;
                law.poly_newton = deltas;
                law.polynomial_degree = static_cast<i64>(degree);
                std::ostringstream os;
                os << "a(n) is integer-valued of degree " << degree << " (Newton deltas";
                for (i64 d : deltas) os << ' ' << d;
                os << ')';
                law.statement = os.str();
                push_unique(std::move(law));
            }
        }
    }

    /* 3. Periodic residues.  Smallest period first, then smallest modulus. */
    {
        std::vector<SequenceLaw> residue_laws;
        for (std::size_t p = 1; p <= cfg_.max_period && p * 2 <= t.size(); ++p) {
            for (i64 m = 2; m <= cfg_.max_modulus; ++m) {
                std::vector<i64> pat(p);
                for (std::size_t i = 0; i < p; ++i) pat[i] = floor_mod(t[i], m);
                bool ok = true;
                for (std::size_t i = p; i < t.size(); ++i) {
                    if (floor_mod(t[i], m) != pat[i % p]) { ok = false; break; }
                }
                if (!ok) continue;
                /* Reduce to the minimal period of the pattern. */
                std::size_t min_p = p;
                for (std::size_t q = 1; q < p; ++q) {
                    if (p % q != 0) continue;
                    bool periodic = true;
                    for (std::size_t i = 0; i < p; ++i) {
                        if (pat[i] != pat[i % q]) { periodic = false; break; }
                    }
                    if (periodic) { min_p = q; break; }
                }
                if (min_p != p) continue;
                SequenceLaw law;
                law.kind = SequenceLaw::Kind::PeriodicResidue;
                law.modulus = m;
                law.period_residues.assign(pat.begin(), pat.end());
                std::ostringstream os;
                os << "a(n) mod " << m << " = [";
                for (std::size_t i = 0; i < pat.size(); ++i) os << (i ? "," : "") << pat[i];
                os << "] with period " << p;
                law.statement = os.str();
                residue_laws.push_back(std::move(law));
            }
        }
        for (auto& law : residue_laws) {
            if (laws.size() >= cfg_.max_laws) break;
            push_unique(std::move(law));
        }
    }

    /* 4. Monotonicity. */
    {
        bool nondec = true;
        bool noninc = true;
        for (std::size_t i = 1; i < t.size(); ++i) {
            if (t[i] < t[i - 1]) nondec = false;
            if (t[i] > t[i - 1]) noninc = false;
        }
        if (nondec) {
            SequenceLaw law;
            law.kind = SequenceLaw::Kind::Monotone;
            law.statement = "a(n) is nondecreasing";
            push_unique(std::move(law));
        }
        if (noninc) {
            SequenceLaw law;
            law.kind = SequenceLaw::Kind::Monotone;
            law.descending = true;
            law.statement = "a(n) is nonincreasing";
            push_unique(std::move(law));
        }
    }

    if (laws.size() > cfg_.max_laws) laws.resize(cfg_.max_laws);
    return laws;
}

/* ==========================================================================
 * Mathematics: independent judgment
 * ========================================================================== */

ConjectureJudge::ConjectureJudge() : ConjectureJudge(Limits{}) {}
ConjectureJudge::ConjectureJudge(Limits limits) : limits_(limits) {}

namespace {

/* Independent recurrence recovery: exact Cramer solve over a small integer
 * system, not the miner's brute-force odometer. */
std::optional<std::vector<i64>> solve_recurrence_exact(const std::vector<i64>& t,
                                                      std::size_t max_order,
                                                      i64 max_coeff) {
    if (t.size() < 3) return std::nullopt;
    for (std::size_t k = 1; k <= max_order && t.size() >= 2 * k + 1; ++k) {
        const std::size_t dim = k + 1;
        std::vector<std::vector<i128>> a(dim, std::vector<i128>(dim, 0));
        std::vector<i128> b(dim, 0);
        for (std::size_t row = 0; row < dim; ++row) {
            const std::size_t n = k + row;
            for (std::size_t i = 0; i < k; ++i) a[row][i] = t[n - 1 - i];
            a[row][k] = 1;
            b[row] = t[n];
        }
        const i128 det = bareiss_det(a);
        if (det == 0) continue;
        std::vector<i64> params(dim, 0);
        bool ok = true;
        for (std::size_t col = 0; col < dim && ok; ++col) {
            auto m = a;
            for (std::size_t row = 0; row < dim; ++row) m[row][col] = b[row];
            const i128 num = bareiss_det(m);
            if (num % det != 0) { ok = false; break; }
            const i128 value = num / det;
            if (!fits_i64(value)) { ok = false; break; }
            params[col] = static_cast<i64>(value);
            if (params[col] < -max_coeff || params[col] > max_coeff) { ok = false; break; }
        }
        if (!ok) continue;
        bool holds = true;
        for (std::size_t n = k; n < t.size(); ++n) {
            i128 pred = params[k];
            for (std::size_t i = 0; i < k; ++i) pred += static_cast<i128>(params[i]) * t[n - 1 - i];
            if (pred != t[n]) { holds = false; break; }
        }
        if (holds) return params;
    }
    return std::nullopt;
}

i128 eval_newton(const std::vector<i64>& deltas, std::size_t n) {
    i128 sum = 0;
    i128 binom = 1;
    for (std::size_t j = 0; j < deltas.size(); ++j) {
        if (j > 0) {
            binom = binom * static_cast<i128>(static_cast<i128>(n) - static_cast<i128>(j - 1)) /
                    static_cast<i128>(j);
        }
        sum += static_cast<i128>(deltas[j]) * binom;
    }
    return sum;
}

} // namespace

DiscoveryReceipt ConjectureJudge::judge(const SequenceLaw& law,
                                        const std::vector<i64>& train,
                                        const std::vector<i64>& held_out) const {
    DiscoveryReceipt r;
    r.domain = "mathematics";
    r.claim = law.statement;
    r.producer_plane = "discovery/conjecture-miner";
    r.judge_plane = "discovery/independent-judge";
    r.held_out = held_out.size();

    if (train.size() < limits_.min_terms) {
        r.verdict = Verdict::NoData;
        r.nodata_reason = "insufficient-n";
        finish_receipt(r, {});
        return r;
    }
    if (!all_within(train, limits_.max_term_magnitude) ||
        !all_within(held_out, limits_.max_term_magnitude)) {
        r.verdict = Verdict::NoData;
        r.nodata_reason = "underpowered";
        finish_receipt(r, {});
        return r;
    }

    std::vector<i64> seq = train;
    seq.insert(seq.end(), held_out.begin(), held_out.end());

    /* --- 1. Falsify against held-out data (never seen by the miner). --- */
    std::size_t checked = 0;
    for (std::size_t n = train.size(); n < seq.size(); ++n) {
        ++checked;
        if (law.kind == SequenceLaw::Kind::LinearRecurrence) {
            if (n < law.coeffs.size()) continue;
            i128 pred = law.constant;
            for (std::size_t i = 0; i < law.coeffs.size(); ++i) {
                pred += static_cast<i128>(law.coeffs[i]) * seq[n - 1 - i];
            }
            if (pred != seq[n]) {
                r.verdict = Verdict::Refuted;
                r.checks = checked;
                r.witness = "n=" + std::to_string(n) + " predicted " + i128_to_string(pred) +
                            " observed " + std::to_string(seq[n]);
                finish_receipt(r, {});
                return r;
            }
        } else if (law.kind == SequenceLaw::Kind::PolynomialClosedForm) {
            const i128 pred = eval_newton(law.poly_newton, n);
            if (pred != seq[n]) {
                r.verdict = Verdict::Refuted;
                r.checks = checked;
                r.witness = "n=" + std::to_string(n) + " predicted " + i128_to_string(pred) +
                            " observed " + std::to_string(seq[n]);
                finish_receipt(r, {});
                return r;
            }
        } else if (law.kind == SequenceLaw::Kind::PeriodicResidue) {
            if (law.modulus <= 0 || law.period_residues.empty()) continue;
            const i64 want = law.period_residues[n % law.period_residues.size()];
            if (floor_mod(seq[n], law.modulus) != want) {
                r.verdict = Verdict::Refuted;
                r.checks = checked;
                r.witness = "n=" + std::to_string(n) + " residue " +
                            std::to_string(floor_mod(seq[n], law.modulus)) + " != " +
                            std::to_string(want);
                finish_receipt(r, {});
                return r;
            }
        } else { /* Monotone */
            const i64 a = seq[n - 1];
            const i64 b = seq[n];
            if ((!law.descending && b < a) || (law.descending && b > a)) {
                r.verdict = Verdict::Refuted;
                r.checks = checked;
                r.witness = "n=" + std::to_string(n) + " breaks monotonicity: " +
                            std::to_string(a) + " -> " + std::to_string(b);
                finish_receipt(r, {});
                return r;
            }
        }
    }
    r.checks = checked;

    /* --- 2. Attempt a proof for the restricted law class. --- */
    /* A recovered recurrence is usable as a premise only if it is not
     * contradicted by the held-out suffix.  A proof from a false premise is
     * not admitted. */
    std::optional<std::vector<i64>> premise = solve_recurrence_exact(train, 3, 64);
    if (premise.has_value()) {
        const std::size_t k = premise->size() - 1;
        for (std::size_t n = k; n < seq.size(); ++n) {
            i128 pred = (*premise)[k];
            for (std::size_t i = 0; i < k; ++i) {
                pred += static_cast<i128>((*premise)[i]) * seq[n - 1 - i];
            }
            if (pred != seq[n]) { premise.reset(); break; }
        }
    }

    auto prove_periodic = [&](const std::vector<i64>& rec) -> std::optional<std::string> {
        const std::size_t k = rec.size() - 1; /* last param is the constant */
        const i64 m = law.modulus;
        if (m < 2 || law.period_residues.empty()) return std::nullopt;
        std::size_t space = 1;
        for (std::size_t i = 0; i < k; ++i) {
            if (space > limits_.max_state_space / static_cast<std::size_t>(m)) return std::nullopt;
            space *= static_cast<std::size_t>(m);
        }
        const std::size_t start = k - 1;
        std::map<std::vector<i64>, std::size_t> seen;
        std::vector<i64> residues; /* a(start + j) mod m for j = 0 ... */
        std::vector<i64> state(k);
        for (std::size_t i = 0; i < k; ++i) state[i] = floor_mod(train[start - i], m);
        std::size_t mu = 0;
        std::size_t lambda = 0;
        bool cycled = false;
        for (std::size_t n = start;; ++n) {
            auto it = seen.find(state);
            if (it != seen.end()) {
                mu = it->second; /* in n-space */
                lambda = n - it->second;
                cycled = true;
                break;
            }
            seen.emplace(state, n);
            residues.push_back(state[0]);
            if (n > limits_.max_state_space) break;
            i128 next = rec[k]; /* constant */
            for (std::size_t i = 0; i < k; ++i) next += static_cast<i128>(rec[i]) * state[i];
            std::vector<i64> shifted(k);
            shifted[0] = floor_mod(static_cast<i64>(next % m), m);
            for (std::size_t i = 1; i < k; ++i) shifted[i] = state[i - 1];
            state.swap(shifted);
        }
        if (!cycled) return std::nullopt;
        const std::size_t p = law.period_residues.size();
        if (lambda % p != 0) return std::nullopt;
        if (mu + lambda < start || mu + lambda - start > residues.size()) return std::nullopt;
        auto residue_at = [&](std::size_t n) -> i64 {
            if (n < start) return floor_mod(train[n], m);
            return residues[n - start];
        };
        for (std::size_t n = 0; n < mu + lambda; ++n) {
            if (residue_at(n) != law.period_residues[n % p]) return std::nullopt;
        }
        std::ostringstream cert;
        cert << "periodic-residue;m=" << m << ";p=" << p << ";mu=" << mu
             << ";lambda=" << lambda << ";table=";
        for (std::size_t n = 0; n < mu + lambda; ++n) cert << (n ? "," : "") << residue_at(n);
        cert << ";premise=" << recurrence_statement(
                    std::vector<i64>(rec.begin(), rec.begin() + static_cast<std::ptrdiff_t>(k)), rec[k]);
        return cert.str();
    };

    auto prove_polynomial = [&](const std::vector<i64>& rec) -> std::optional<std::string> {
        const std::size_t k = rec.size() - 1;
        if (law.polynomial_degree < 0) return std::nullopt;
        for (std::size_t n = 0; n < k; ++n) {
            if (eval_newton(law.poly_newton, n) != train[n]) return std::nullopt;
        }
        const std::size_t points = static_cast<std::size_t>(law.polynomial_degree) + 1;
        for (std::size_t n = k; n < k + points; ++n) {
            i128 lhs = eval_newton(law.poly_newton, n);
            i128 rhs = rec[k];
            for (std::size_t i = 0; i < k; ++i) {
                rhs += static_cast<i128>(rec[i]) * eval_newton(law.poly_newton, n - 1 - i);
            }
            if (lhs != rhs) return std::nullopt;
        }
        std::ostringstream cert;
        cert << "polynomial-induction;degree=" << law.polynomial_degree
             << ";base=" << k << ";identity_points=" << points
             << ";premise=" << recurrence_statement(
                    std::vector<i64>(rec.begin(), rec.begin() + static_cast<std::ptrdiff_t>(k)), rec[k]);
        return cert.str();
    };

    auto prove_monotone = [&](const std::vector<i64>& rec) -> std::optional<std::string> {
        if (law.descending) return std::nullopt;
        const std::size_t k = rec.size() - 1;
        for (std::size_t i = 0; i < k; ++i) {
            if (rec[i] < 0) return std::nullopt;
        }
        if (rec[k] < 0) return std::nullopt; /* constant */
        for (std::size_t i = 1; i < k; ++i) {
            if (train[i] < train[i - 1]) return std::nullopt;
        }
        std::ostringstream cert;
        cert << "monotone-induction;window=" << k
             << ";premise=" << recurrence_statement(
                    std::vector<i64>(rec.begin(), rec.begin() + static_cast<std::ptrdiff_t>(k)), rec[k]);
        return cert.str();
    };

    if (premise.has_value()) {
        std::optional<std::string> cert;
        switch (law.kind) {
            case SequenceLaw::Kind::PeriodicResidue: cert = prove_periodic(*premise); break;
            case SequenceLaw::Kind::PolynomialClosedForm: cert = prove_polynomial(*premise); break;
            case SequenceLaw::Kind::Monotone: cert = prove_monotone(*premise); break;
            case SequenceLaw::Kind::LinearRecurrence: break;
        }
        if (cert.has_value()) {
            r.verdict = Verdict::Proven;
            r.certificate = *cert;
            r.checks += premise->size();
            finish_receipt(r, {});
            return r;
        }
    }

    /* --- 3. No proof: evidence only, and only if there was held-out data. --- */
    if (held_out.empty()) {
        r.verdict = Verdict::NoData;
        r.nodata_reason = "insufficient-n";
        finish_receipt(r, {});
        return r;
    }
    r.verdict = Verdict::Evidenced;
    finish_receipt(r, {});
    return r;
}

/* ==========================================================================
 * Algorithms: enumerative synthesis
 * ========================================================================== */

namespace {

enum class Op { X, Y, C, Add, Sub, Mul, Min, Max, Xor, And, Or };

struct Node {
    Op op = Op::C;
    i64 value = 0;
    int a = -1;
    int b = -1;
};

bool is_commutative(Op op) {
    switch (op) {
        case Op::Add: case Op::Mul: case Op::Min: case Op::Max:
        case Op::Xor: case Op::And: case Op::Or:
            return true;
        default:
            return false;
    }
}

const char* op_symbol(Op op) {
    switch (op) {
        case Op::Add: return "+";
        case Op::Sub: return "-";
        case Op::Mul: return "*";
        case Op::Min: return "min";
        case Op::Max: return "max";
        case Op::Xor: return "^";
        case Op::And: return "&";
        case Op::Or: return "|";
        default: return "";
    }
}

std::size_t op_cost(Op op) { return op == Op::Mul ? 3 : 1; }

struct Eval {
    bool valid = false;
    i64 value = 0;
};

Eval eval_node(const std::vector<Node>& pool, int id, i64 x, i64 y) {
    const Node& n = pool[static_cast<std::size_t>(id)];
    switch (n.op) {
        case Op::X: return {true, x};
        case Op::Y: return {true, y};
        case Op::C: return {true, n.value};
        default: break;
    }
    const Eval l = eval_node(pool, n.a, x, y);
    if (!l.valid) return {};
    const Eval r = eval_node(pool, n.b, x, y);
    if (!r.valid) return {};
    i128 v = 0;
    switch (n.op) {
        case Op::Add: v = static_cast<i128>(l.value) + r.value; break;
        case Op::Sub: v = static_cast<i128>(l.value) - r.value; break;
        case Op::Mul: v = static_cast<i128>(l.value) * r.value; break;
        case Op::Min: v = std::min(l.value, r.value); break;
        case Op::Max: v = std::max(l.value, r.value); break;
        case Op::Xor: v = l.value ^ r.value; break;
        case Op::And: v = l.value & r.value; break;
        case Op::Or:  v = l.value | r.value; break;
        default: return {};
    }
    if (!fits_i64(v)) return {};
    return {true, static_cast<i64>(v)};
}

std::string to_infix(const std::vector<Node>& pool, int id) {
    const Node& n = pool[static_cast<std::size_t>(id)];
    switch (n.op) {
        case Op::X: return "x";
        case Op::Y: return "y";
        case Op::C: return std::to_string(n.value);
        default: break;
    }
    const std::string l = to_infix(pool, n.a);
    const std::string rr = to_infix(pool, n.b);
    if (n.op == Op::Min) return "min(" + l + ", " + rr + ")";
    if (n.op == Op::Max) return "max(" + l + ", " + rr + ")";
    return "(" + l + " " + op_symbol(n.op) + " " + rr + ")";
}

std::size_t count_nodes(const std::vector<Node>& pool, int id) {
    const Node& n = pool[static_cast<std::size_t>(id)];
    if (n.a < 0) return 1;
    return 1 + count_nodes(pool, n.a) + count_nodes(pool, n.b);
}

std::size_t count_cost(const std::vector<Node>& pool, int id) {
    const Node& n = pool[static_cast<std::size_t>(id)];
    if (n.a < 0) return 1;
    return op_cost(n.op) + count_cost(pool, n.a) + count_cost(pool, n.b);
}

std::uint64_t fnv1a(std::uint64_t h, std::uint64_t v) {
    h ^= v;
    h *= 1099511628211ULL;
    return h;
}

} // namespace

AlgorithmSynthesizer::AlgorithmSynthesizer(std::size_t default_max_nodes)
    : default_max_nodes_(default_max_nodes) {}

SynthesisResult AlgorithmSynthesizer::synthesize(const SynthesisSpec& spec) const {
    SynthesisResult result;
    const std::size_t max_nodes = spec.max_nodes == 0 ? default_max_nodes_ : spec.max_nodes;

    DiscoveryReceipt& r = result.receipt;
    r.domain = "algorithm";
    r.claim = "exists program of <= " + std::to_string(max_nodes) + " nodes for " +
              (spec.name.empty() ? std::string("spec") : spec.name);
    r.producer_plane = "discovery/enumerative-synthesizer";
    r.judge_plane = "discovery/exhaustive-domain-verifier";

    if (spec.domain_lo > spec.domain_hi) {
        r.verdict = Verdict::NoData;
        r.nodata_reason = "underpowered";
        finish_receipt(r, {});
        return result;
    }

    /* Probe set: the examples first, then a deterministic span of the domain.
     * Used only for observational-equivalence dedup.  A hash collision can
     * lose a candidate but can never admit a wrong one: admission requires the
     * independent exhaustive check below. */
    std::vector<std::pair<i64, i64>> probes;
    for (const auto& ex : spec.examples) probes.emplace_back(ex.x, ex.y);
    const i64 span = spec.domain_hi - spec.domain_lo;
    for (int k = 0; k < 12; ++k) {
        const i64 x = spec.domain_lo + (span * k) / 11;
        const i64 y = spec.domain_lo + (span * (11 - k)) / 11;
        probes.emplace_back(x, y);
    }

    std::vector<Node> pool;
    std::vector<std::size_t> pool_size; /* expression size per node id */
    std::unordered_map<std::uint64_t, int> seen;

    std::vector<int> leaves;
    auto add_leaf = [&](Op op, i64 value) {
        Node n;
        n.op = op;
        n.value = value;
        pool.push_back(n);
        pool_size.push_back(1);
        leaves.push_back(static_cast<int>(pool.size() - 1));
        ++result.enumerated;
    };
    add_leaf(Op::X, 0);
    add_leaf(Op::Y, 0);
    for (i64 c : spec.constants) add_leaf(Op::C, c);

    std::map<std::size_t, std::vector<int>> by_size;
    for (int leaf : leaves) by_size[1].push_back(leaf);

    const std::array<Op, 8> binary_ops{Op::Add, Op::Sub, Op::Mul, Op::Min,
                                      Op::Max, Op::Xor, Op::And, Op::Or};

    std::map<std::size_t, SynthesizedProgram> best_by_size;
    bool budget_exceeded = false;

    auto signature = [&](int id) -> std::optional<std::uint64_t> {
        std::uint64_t h = 1469598103934665603ULL;
        for (const auto& pr : probes) {
            const Eval e = eval_node(pool, id, pr.first, pr.second);
            if (!e.valid) return std::nullopt;
            h = fnv1a(h, static_cast<std::uint64_t>(e.value));
        }
        return h;
    };

    auto verify_on_domain = [&](int id) -> bool {
        for (i64 x = spec.domain_lo; x <= spec.domain_hi; ++x) {
            for (i64 y = spec.domain_lo; y <= spec.domain_hi; ++y) {
                const Eval e = eval_node(pool, id, x, y);
                if (!e.valid) return false;
            }
        }
        return true;
    };

    auto passes_examples = [&](int id) -> bool {
        for (const auto& ex : spec.examples) {
            const Eval e = eval_node(pool, id, ex.x, ex.y);
            if (!e.valid || e.value != ex.expected) return false;
        }
        return true;
    };

    for (std::size_t size = 1; size <= max_nodes; ++size) {
        if (size >= 3) {
            auto& bucket = by_size[size];
            for (std::size_t s1 = 1; s1 + 1 < size; ++s1) {
                const std::size_t s2 = size - 1 - s1;
                auto it1 = by_size.find(s1);
                auto it2 = by_size.find(s2);
                if (it1 == by_size.end() || it2 == by_size.end()) continue;
                for (int left : it1->second) {
                    for (int right : it2->second) {
                        for (Op op : binary_ops) {
                            if (is_commutative(op) && left > right) continue;
                            if (result.enumerated >= spec.node_budget) { budget_exceeded = true; break; }
                            Node n;
                            n.op = op;
                            n.a = left;
                            n.b = right;
                            pool.push_back(n);
                            pool_size.push_back(size);
                            const int id = static_cast<int>(pool.size() - 1);
                            ++result.enumerated;

                            const auto sig = signature(id);
                            if (!sig.has_value()) {
                                /* Invalid on some probe: keep it out of the
                                 * frontier, it can never be a total program. */
                                pool.pop_back();
                                pool_size.pop_back();
                                continue;
                            }
                            if (seen.find(*sig) != seen.end()) {
                                ++result.deduplicated;
                                pool.pop_back();
                                pool_size.pop_back();
                                continue;
                            }
                            seen.emplace(*sig, id);
                            bucket.push_back(id);
                        }
                        if (budget_exceeded) break;
                    }
                    if (budget_exceeded) break;
                }
                if (budget_exceeded) break;
            }
        }
        if (budget_exceeded) break;

        /* Every node is a complete candidate: judge those that pass examples. */
        for (int id : by_size[size]) {
            if (!passes_examples(id)) { ++result.rejected_by_examples; continue; }
            if (!verify_on_domain(id)) continue;
            SynthesizedProgram prog;
            prog.expression = to_infix(pool, id);
            prog.nodes = count_nodes(pool, id);
            prog.cost = count_cost(pool, id);
            prog.proven_on_domain = true;
            prog.certificate_sha256 = hex_sha("exhaustive;domain=[" +
                                             std::to_string(spec.domain_lo) + "," +
                                             std::to_string(spec.domain_hi) + "];expr=" +
                                             prog.expression + ";nodes=" +
                                             std::to_string(prog.nodes) + ";cost=" +
                                             std::to_string(prog.cost));
            auto it = best_by_size.find(prog.nodes);
            if (it == best_by_size.end() || prog.cost < it->second.cost ||
                (prog.cost == it->second.cost && prog.expression < it->second.expression)) {
                best_by_size[prog.nodes] = prog;
            }
        }
    }

    for (auto& [size, prog] : best_by_size) {
        (void)size;
        result.pareto.push_back(prog);
    }
    std::sort(result.pareto.begin(), result.pareto.end(),
              [](const SynthesizedProgram& a, const SynthesizedProgram& b) {
                  if (a.cost != b.cost) return a.cost < b.cost;
                  return a.nodes < b.nodes;
              });

    r.checks = result.enumerated;
    if (!result.pareto.empty()) {
        const SynthesizedProgram& best = result.pareto.front();
        r.verdict = Verdict::Proven;
        r.claim += "; best=" + best.expression + " (nodes=" + std::to_string(best.nodes) +
                   ", cost=" + std::to_string(best.cost) + ")";
        r.certificate = "exhaustive-domain;domain=[" + std::to_string(spec.domain_lo) + "," +
                        std::to_string(spec.domain_hi) + "];programs=" +
                        std::to_string(result.pareto.size()) + ";best=" + best.expression;
        finish_receipt(r, {});
        return result;
    }

    if (budget_exceeded) {
        r.verdict = Verdict::NoData;
        r.nodata_reason = "underpowered";
    } else {
        r.verdict = Verdict::Refuted;
        r.witness = "exhaustive enumeration of <= " + std::to_string(max_nodes) +
                    " nodes found no program passing the spec";
    }
    finish_receipt(r, {});
    return result;
}

/* ==========================================================================
 * Archive
 * ========================================================================== */

namespace {

/* Typed evidence grade.  A cell may only be displaced by strictly stronger
 * evidence; a numeric fitness alone can never evict a better-graded finding.
 * This is the MAP-Elites retention law: Proven > Measured > Target > NoData. */
enum class EvidenceRank : int {
    NoData = 0,   /* NoData / Refuted: no positive evidence */
    Target = 1,   /* Quarantined: admitted only as a speculative target */
    Measured = 2, /* Evidenced: survived held-out data, no proof */
    Proven = 3,   /* a certificate was independently checked */
};

EvidenceRank evidence_rank(Verdict v) noexcept {
    switch (v) {
        case Verdict::Proven: return EvidenceRank::Proven;
        case Verdict::Evidenced: return EvidenceRank::Measured;
        case Verdict::Quarantined: return EvidenceRank::Target;
        case Verdict::Refuted:
        case Verdict::NoData: return EvidenceRank::NoData;
    }
    return EvidenceRank::NoData;
}

/* Side-car provenance for an archive cell.  The count is the number of
 * accepted insertions into that cell; rejected candidates never advance it.
 * The certificate digest that justified the incumbent lives here too, keyed by
 * the archive instance and the descriptor: alternatives do not carry a
 * certificate, so a retained runner-up never overwrites the incumbent's. */
struct CellProvenance {
    std::uint64_t history = 0;
    std::string certificate_sha256;
};

using ArchiveProvenance = std::map<std::string, CellProvenance>;
using ProvenanceRegistry = std::map<const DiscoveryArchive*, ArchiveProvenance>;

std::mutex& provenance_mutex() {
    static std::mutex m;
    return m;
}

ProvenanceRegistry& provenance_registry() {
    static ProvenanceRegistry registry;
    return registry;
}

void record_accepted(const DiscoveryArchive* archive, const std::string& descriptor,
                     const std::string& certificate_sha256) {
    std::lock_guard<std::mutex> lock(provenance_mutex());
    auto& prov = provenance_registry()[archive][descriptor];
    ++prov.history;
    if (!certificate_sha256.empty()) prov.certificate_sha256 = certificate_sha256;
}

void record_certificate(const DiscoveryArchive* archive, const std::string& descriptor,
                        const std::string& certificate_sha256) {
    if (certificate_sha256.empty()) return;
    std::lock_guard<std::mutex> lock(provenance_mutex());
    provenance_registry()[archive][descriptor].certificate_sha256 = certificate_sha256;
}

/* A fresh archive may reuse a destroyed one's address; its first insertion
 * must not inherit the old side-car. */
void forget_stale_provenance(const DiscoveryArchive* archive) {
    std::lock_guard<std::mutex> lock(provenance_mutex());
    provenance_registry().erase(archive);
}

ArchiveProvenance provenance_snapshot(const DiscoveryArchive* archive) {
    std::lock_guard<std::mutex> lock(provenance_mutex());
    auto it = provenance_registry().find(archive);
    if (it == provenance_registry().end()) return {};
    return it->second;
}

/* Reload path: replace the side-car with what the ledger stored instead of
 * counting the rows as fresh insertions. */
void restore_provenance(const DiscoveryArchive* archive, const std::string& descriptor,
                        std::uint64_t history, const std::string& certificate_sha256) {
    std::lock_guard<std::mutex> lock(provenance_mutex());
    auto& prov = provenance_registry()[archive][descriptor];
    prov.history = history;
    if (!certificate_sha256.empty()) prov.certificate_sha256 = certificate_sha256;
}

/* Reverse of verdict_name for the persisted archive.  An unknown token is a
 * typed error, never a silent NODATA. */
bool verdict_from_name(std::string_view name, Verdict* out) noexcept {
    if (name == "PROVEN") { *out = Verdict::Proven; return true; }
    if (name == "REFUTED") { *out = Verdict::Refuted; return true; }
    if (name == "EVIDENCED") { *out = Verdict::Evidenced; return true; }
    if (name == "QUARANTINED") { *out = Verdict::Quarantined; return true; }
    if (name == "NODATA") { *out = Verdict::NoData; return true; }
    return false;
}

/* Best-first order inside one descriptor cell: stronger evidence first, then
 * higher fitness, then the older entry (smaller id).  The id clause makes ties
 * keep the incumbent, which is exactly the legacy single-elite rule, and makes
 * eviction deterministic: the tail (worst rank, lowest fitness, newest id) is
 * dropped first. */
bool ranks_before(const ArchiveCell& a, const ArchiveCell& b) noexcept {
    const EvidenceRank ra = evidence_rank(a.verdict);
    const EvidenceRank rb = evidence_rank(b.verdict);
    if (ra != rb) return ra > rb;
    if (a.fitness != b.fitness) return a.fitness > b.fitness;
    if (a.id != b.id) return a.id < b.id;
    return a.claim < b.claim;
}

/* Shared ranking/eviction rule for both stores.  The admissible store and the
 * unreviewed store each apply exactly the same K-capacity policy; only the
 * store they write to differs, so review state can never change the rank of a
 * reviewed entry. */
struct RankedInsert {
    bool retained = false;
    bool incumbent_changed = false;
    std::size_t pos = 0;
};

RankedInsert insert_ranked(std::map<std::string, std::vector<ArchiveCell>>& store,
                           std::size_t max_elites, std::uint64_t& next_id,
                           ArchiveCell incoming) {
    if (incoming.id == 0) incoming.id = next_id;

    std::vector<ArchiveCell>& ranked = store[incoming.descriptor];
    std::size_t pos = 0;
    while (pos < ranked.size() && ranks_before(ranked[pos], incoming)) ++pos;

    if (ranked.size() < max_elites) {
        ranked.insert(ranked.begin() + static_cast<std::ptrdiff_t>(pos), incoming);
    } else if (pos < ranked.size()) {
        ranked.insert(ranked.begin() + static_cast<std::ptrdiff_t>(pos), incoming);
        ranked.pop_back(); /* deterministic eviction: the tail entry */
    } else {
        /* Worse than every retained entry: rejected, exactly as at K = 1. */
        return {};
    }

    if (incoming.id >= next_id) next_id = incoming.id + 1;
    RankedInsert out;
    out.retained = true;
    out.incumbent_changed = (pos == 0);
    out.pos = pos;
    return out;
}

/* ---- behavior_json construction (json_lite escapes every string) ---- */

json::Value json_string(std::string text) {
    json::Value v;
    v.kind = json::Value::Kind::String;
    v.text = std::move(text);
    return v;
}

json::Value json_uint(std::uint64_t n) {
    json::Value v;
    v.kind = json::Value::Kind::Number;
    v.number = static_cast<double>(n);
    v.literal = std::to_string(n); /* exact: never through a double on read */
    return v;
}

json::Value json_double(double d) {
    char buf[40];
    std::snprintf(buf, sizeof buf, "%.17g", d); /* round-trips exactly */
    json::Value v;
    v.kind = json::Value::Kind::Number;
    v.number = d;
    v.literal = buf;
    return v;
}

json::Value json_bool(bool b) {
    json::Value v;
    v.kind = json::Value::Kind::Bool;
    v.boolean = b;
    return v;
}

json::Value json_string_array(const std::vector<std::string>& texts) {
    json::Value arr;
    arr.kind = json::Value::Kind::Array;
    for (const auto& text : texts) arr.items.push_back(json_string(text));
    return arr;
}

json::Value json_object() {
    json::Value v;
    v.kind = json::Value::Kind::Object;
    return v;
}

void json_add(json::Value& object, std::string key, json::Value value) {
    object.fields.emplace_back(std::move(key), std::move(value));
}

/* Review metadata is part of the persisted entry.  The "review" marker is what
 * distinguishes a gated row from a legacy row (which predates the gate). */
void json_add_review(json::Value& object, const ArchiveReview& review) {
    json_add(object, "review", json_string("reviewed"));
    if (!review.fabrication_flags.empty()) {
        json_add(object, "fabrication_flags", json_string_array(review.fabrication_flags));
    }
    if (review.override_used) {
        json_add(object, "fabrication_override", json_bool(true));
        json_add(object, "fabrication_override_reason", json_string(review.override_reason));
    }
    if (!review.provenance.empty()) {
        json_add(object, "review_provenance", json_string(review.provenance));
    }
}

/* A persisted row is admissible by construction (persist_archive never writes
 * an unreviewed entry).  A row without the review marker predates the gate, so
 * it is treated as reviewed but carries an explicit provenance note. */
void read_review(const json::Value& object, ArchiveReview* review) {
    review->reviewed = true;
    std::string state;
    if (!json::read_string(object, "review", &state) || state != "reviewed") {
        review->provenance = "legacy-pre-gate";
    }
    json::read_strings(object, "fabrication_flags", &review->fabrication_flags);
    bool override_used = false;
    if (json::read_bool(object, "fabrication_override", &override_used)) {
        review->override_used = override_used;
    }
    json::read_string(object, "fabrication_override_reason", &review->override_reason);
    std::string provenance;
    if (json::read_string(object, "review_provenance", &provenance)) {
        review->provenance = provenance;
    }
}

} // namespace

DiscoveryArchive::DiscoveryArchive(
    std::size_t max_elites_per_cell,
    cyber::experiment::RetireCondition retire)
    : max_elites_(std::min(std::max(max_elites_per_cell, kSingleElite),
                          kEliteCeiling)),
      retire_(std::move(retire)) {}

bool DiscoveryArchive::insert(const ArchiveCell& cell) {
    /* The ungated path.  A caller-supplied review is discarded: only the gate
     * may mark an entry reviewed. */
    ArchiveCell incoming = cell;
    incoming.review = ArchiveReview{};
    const RankedInsert r = insert_ranked(unreviewed_, max_elites_, next_id_, incoming);
    return r.retained && r.incumbent_changed;
}

bool DiscoveryArchive::insert_reviewed(ArchiveCell cell) {
    cell.review.reviewed = true;
    const bool fresh_archive = cells_.empty();
    const bool fresh_cell = ranked_.find(cell.descriptor) == ranked_.end();

    /* Turnover round: rank improvement by (evidence_rank, fitness) to match
     * ranks_before().  A higher evidence rank strictly improves the cell even
     * if its raw fitness is smaller than a weaker verdict's score; a lower
     * evidence rank never counts as an improvement.  A retired descriptor is
     * still inserted below (retained), it only leaves the default selection
     * view. */
    cyber::experiment::RetireState& retire_state =
        retire_states_[cell.descriptor];
    const int cell_rank = static_cast<int>(evidence_rank(cell.verdict));
    double comparable_effect = cell.fitness;
    auto rank_it = retire_ranks_.find(cell.descriptor);
    if (rank_it == retire_ranks_.end()) {
        retire_ranks_.emplace(cell.descriptor, cell_rank);
    } else if (cell_rank > rank_it->second) {
        rank_it->second = cell_rank;
        retire_state.best_effect.reset();
    } else if (cell_rank < rank_it->second) {
        comparable_effect = std::numeric_limits<double>::quiet_NaN();
    }
    retire_state = cyber::experiment::observe_retire_round(
                       retire_state, retire_, comparable_effect)
                       .state;

    const RankedInsert r = insert_ranked(ranked_, max_elites_, next_id_, cell);
    if (!r.retained) return false;

    if (fresh_archive) forget_stale_provenance(this);

    const std::vector<ArchiveCell>& ranked = ranked_[cell.descriptor];
    if (fresh_cell) {
        cells_.push_back(ranked.front());
    } else if (r.incumbent_changed) {
        for (auto& incumbent : cells_) {
            if (incumbent.descriptor != cell.descriptor) continue;
            incumbent = ranked.front();
            break;
        }
    }
    record_accepted(this, cell.descriptor, {});
    return r.incumbent_changed;
}

std::optional<ArchiveCell> DiscoveryArchive::best(
    std::string_view descriptor) const {
    return best(descriptor, false);
}

std::optional<ArchiveCell> DiscoveryArchive::best(
    std::string_view descriptor, bool include_retired) const {
    if (!include_retired && is_retired(descriptor)) return std::nullopt;
    for (const auto& cell : cells_) {
        if (cell.descriptor == descriptor) return cell;
    }
    return std::nullopt;
}

std::vector<ArchiveCell> DiscoveryArchive::elites(
    std::string_view descriptor) const {
    return elites(descriptor, false);
}

std::vector<ArchiveCell> DiscoveryArchive::elites(
    std::string_view descriptor, bool include_retired) const {
    if (!include_retired && is_retired(descriptor)) return {};
    const auto it = ranked_.find(std::string(descriptor));
    if (it == ranked_.end()) return {};
    return it->second;
}

std::optional<ArchiveCell> DiscoveryArchive::elite(std::string_view descriptor,
                                                   std::size_t rank) const {
    const auto it = ranked_.find(std::string(descriptor));
    if (it == ranked_.end() || rank >= it->second.size()) return std::nullopt;
    return it->second[rank];
}

std::optional<ArchiveCell> DiscoveryArchive::revisit(
    std::string_view descriptor, std::size_t& cursor,
    bool include_retired) const {
    if (!include_retired && is_retired(descriptor)) return std::nullopt;
    const auto it = ranked_.find(std::string(descriptor));
    if (it == ranked_.end() || it->second.size() <= 1) return std::nullopt;
    const std::size_t alternatives = it->second.size() - 1;
    const std::size_t slot = cursor % alternatives;
    cursor = (slot + 1) % alternatives;
    return it->second[slot + 1]; /* rank 0 is the incumbent, never revisited */
}

bool DiscoveryArchive::is_retired(std::string_view descriptor) const {
    const auto it = retire_states_.find(std::string(descriptor));
    return it != retire_states_.end() && it->second.retired;
}

std::string DiscoveryArchive::retire_reason(
    std::string_view descriptor) const {
    const auto it = retire_states_.find(std::string(descriptor));
    if (it == retire_states_.end()) return {};
    return it->second.retired ? it->second.retire_reason : std::string{};
}

std::vector<std::string> DiscoveryArchive::retired_descriptors() const {
    std::vector<std::string> out;
    for (const auto& [descriptor, state] : retire_states_) {
        if (state.retired) out.push_back(descriptor);
    }
    return out;
}

std::vector<ArchiveCell> DiscoveryArchive::retired_entries() const {
    std::vector<ArchiveCell> out;
    for (const auto& [descriptor, ranked] : ranked_) {
        if (!is_retired(descriptor)) continue;
        out.insert(out.end(), ranked.begin(), ranked.end());
    }
    return out;
}

std::size_t DiscoveryArchive::active_cells() const noexcept {
    std::size_t n = 0;
    for (const auto& [descriptor, ranked] : ranked_) {
        (void)ranked;
        if (!is_retired(descriptor)) ++n;
    }
    return n;
}

std::size_t DiscoveryArchive::entries() const noexcept {
    std::size_t n = 0;
    for (const auto& [descriptor, ranked] : ranked_) {
        (void)descriptor;
        n += ranked.size();
    }
    return n;
}

std::size_t DiscoveryArchive::multi_elite_cells() const noexcept {
    std::size_t n = 0;
    for (const auto& [descriptor, ranked] : ranked_) {
        (void)descriptor;
        if (ranked.size() > 1) ++n;
    }
    return n;
}

std::vector<ArchiveCell> DiscoveryArchive::unreviewed(std::string_view descriptor) const {
    const auto it = unreviewed_.find(std::string(descriptor));
    if (it == unreviewed_.end()) return {};
    return it->second;
}

std::size_t DiscoveryArchive::unreviewed_entries() const noexcept {
    std::size_t n = 0;
    for (const auto& [descriptor, ranked] : unreviewed_) {
        (void)descriptor;
        n += ranked.size();
    }
    return n;
}

std::size_t DiscoveryArchive::unreviewed_cells() const noexcept {
    std::size_t n = 0;
    for (const auto& [descriptor, ranked] : unreviewed_) {
        (void)descriptor;
        if (!ranked.empty()) ++n;
    }
    return n;
}

ArchivePersistence persist_archive(const DiscoveryArchive& archive,
                                   const std::string& db_path) {
    ArchivePersistence out;
    if (db_path.empty()) {
        out.error = "no-db-path";
        return out;
    }
    try {
        cyber::storage::AsyncWalWriter writer(db_path, /*init_schema=*/true);
        const auto& api = cyber::sqlite::Api::get();
        const ArchiveProvenance prov = provenance_snapshot(&archive);
        for (const auto& cell : archive.cells()) {
            const std::string genome = cyber::core::sha256_hex(cell.claim);
            const auto meta = prov.find(cell.descriptor);
            const std::uint64_t history =
                meta == prov.end() || meta->second.history == 0 ? 1 : meta->second.history;

            /* One row per descriptor: the incumbent in the columns, the
             * retained alternatives and the lineage in behavior_json.  Only
             * reviewed entries reach this loop (cells()/elites() are the
             * admissible views), so an unreviewed direct insert is never
             * written. */
            const std::vector<ArchiveCell> ranked =
                archive.elites(cell.descriptor, true);
            const std::size_t alternatives = ranked.empty() ? 0 : ranked.size() - 1;

            json::Value behavior = json_object();
            json_add(behavior, "descriptor", json_string(cell.descriptor));
            json_add(behavior, "verdict", json_string(verdict_name(cell.verdict)));
            json_add(behavior, "history", json_uint(history));
            if (meta != prov.end() && !meta->second.certificate_sha256.empty()) {
                json_add(behavior, "certificate_sha256",
                         json_string(meta->second.certificate_sha256));
            }
            if (cell.parent_id != 0 || alternatives > 0) {
                json_add(behavior, "id", json_uint(cell.id));
                json_add(behavior, "parent_id", json_uint(cell.parent_id));
                json_add(behavior, "claim", json_string(cell.claim));
            }
            if (!cell.receipt_sha256.empty()) {
                json_add(behavior, "receipt_sha256", json_string(cell.receipt_sha256));
            }
            if (!cell.producer_sha256.empty()) {
                json_add(behavior, "producer_sha256", json_string(cell.producer_sha256));
            }
            if (!cell.judge_sha256.empty()) {
                json_add(behavior, "judge_sha256", json_string(cell.judge_sha256));
            }
            json_add_review(behavior, cell.review);
            if (alternatives > 0) {
                json::Value arr;
                arr.kind = json::Value::Kind::Array;
                for (std::size_t rank = 1; rank <= alternatives; ++rank) {
                    const ArchiveCell& alt = ranked[rank];
                    json::Value e = json_object();
                    json_add(e, "rank", json_uint(rank));
                    json_add(e, "id", json_uint(alt.id));
                    json_add(e, "parent_id", json_uint(alt.parent_id));
                    json_add(e, "fitness", json_double(alt.fitness));
                    json_add(e, "verdict", json_string(verdict_name(alt.verdict)));
                    json_add(e, "claim", json_string(alt.claim));
                    if (!alt.receipt_sha256.empty()) {
                        json_add(e, "receipt_sha256", json_string(alt.receipt_sha256));
                    }
                    if (!alt.producer_sha256.empty()) {
                        json_add(e, "producer_sha256", json_string(alt.producer_sha256));
                    }
                    if (!alt.judge_sha256.empty()) {
                        json_add(e, "judge_sha256", json_string(alt.judge_sha256));
                    }
                    json_add_review(e, alt.review);
                    arr.items.push_back(std::move(e));
                }
                json_add(behavior, "elites", std::move(arr));
            }
            std::string behavior_json;
            if (!json::serialize(behavior, &behavior_json)) {
                out.error = "behavior-json-serialize-failed";
                return out;
            }
            const auto res = writer.run_sync(
                [&](sqlite3* db, std::string& err) -> int {
                    static constexpr const char* kSql =
                        "INSERT OR REPLACE INTO map_elites_archive(cell_key, behavior_json, "
                        "fitness_f64, genome_sha256, updated_ns) VALUES(?,?,?,?,?)";
                    sqlite3_stmt* stmt = nullptr;
                    if (api.prepare_v2(db, kSql, -1, &stmt, nullptr) != SQLITE_OK) {
                        err = api.errmsg(db);
                        return SQLITE_ERROR;
                    }
                    api.bind_text(stmt, 1, cell.descriptor.c_str(), -1, CYBER_SQLITE_TRANSIENT);
                    api.bind_text(stmt, 2, behavior_json.c_str(), -1, CYBER_SQLITE_TRANSIENT);
                    api.bind_double(stmt, 3, cell.fitness);
                    api.bind_text(stmt, 4, genome.c_str(), -1, CYBER_SQLITE_TRANSIENT);
                    api.bind_int64(stmt, 5, static_cast<std::int64_t>(cyber::core::now_ns()));
                    const int rc = api.step(stmt);
                    api.finalize(stmt);
                    if (rc != SQLITE_DONE) {
                        err = api.errmsg(db);
                        return rc;
                    }
                    return SQLITE_OK;
                });
            if (!res.ok()) {
                out.error = res.error;
                return out;
            }
            ++out.written;
        }
        writer.flush();
        out.ok = true;
    } catch (const std::exception& e) {
        out.error = e.what();
    }
    return out;
}

ArchiveLoad load_archive(const std::string& db_path, std::size_t max_elites_per_cell) {
    ArchiveLoad out;
    out.archive = DiscoveryArchive(max_elites_per_cell == 0 ? DiscoveryArchive::kEliteCeiling
                                                            : max_elites_per_cell);
    if (db_path.empty()) {
        out.error = "no-db-path";
        return out;
    }
    try {
        cyber::storage::ReadOnlyConnection reader(db_path);
        std::vector<std::vector<std::string>> rows;
        std::string err;
        const int rc = reader.query_rows(
            "SELECT cell_key, behavior_json, fitness_f64 FROM map_elites_archive "
            "ORDER BY cell_key",
            rows, &err);
        if (rc != 0) {
            out.error = err.empty() ? "archive-read-failed" : err;
            return out;
        }
        for (const auto& row : rows) {
            if (row.size() < 3) {
                out.error = "archive-row-shape";
                return out;
            }
            const std::string& descriptor = row[0];
            double fitness = 0.0;
            {
                const char* text = row[2].c_str();
                char* end = nullptr;
                fitness = std::strtod(text, &end);
                if (end == text) {
                    out.error = "archive-fitness-not-a-number";
                    return out;
                }
            }
            const json::ParseResult parsed = json::parse(row[1]);
            if (!parsed.ok) {
                out.error = std::string("behavior-json:") + json::parse_error_name(parsed.error);
                return out;
            }
            const json::Value& doc = parsed.value;

            ArchiveCell incumbent;
            incumbent.descriptor = descriptor;
            incumbent.fitness = fitness;
            std::string verdict_text;
            if (json::read_string(doc, "verdict", &verdict_text) &&
                !verdict_from_name(verdict_text, &incumbent.verdict)) {
                out.error = "archive-verdict-unknown:" + verdict_text;
                return out;
            }
            std::uint64_t history = 1;
            json::read_uint64(doc, "history", &history);
            std::string certificate;
            json::read_string(doc, "certificate_sha256", &certificate);
            json::read_uint64(doc, "id", &incumbent.id);
            json::read_uint64(doc, "parent_id", &incumbent.parent_id);
            json::read_string(doc, "claim", &incumbent.claim);
            json::read_string(doc, "receipt_sha256", &incumbent.receipt_sha256);
            json::read_string(doc, "producer_sha256", &incumbent.producer_sha256);
            json::read_string(doc, "judge_sha256", &incumbent.judge_sha256);
            read_review(doc, &incumbent.review);
            out.archive.insert_reviewed(incumbent); /* a 0 id is assigned here */

            const json::Value* alternatives = doc.find("elites");
            if (alternatives != nullptr) {
                if (alternatives->kind != json::Value::Kind::Array) {
                    out.error = "archive-elites-not-an-array";
                    return out;
                }
                std::size_t expected_rank = 1;
                for (const json::Value& entry : alternatives->items) {
                    std::size_t rank = 0;
                    if (!json::read_size(entry, "rank", &rank) || rank != expected_rank) {
                        out.error = "archive-elite-rank";
                        return out;
                    }
                    ++expected_rank;
                    ArchiveCell alt;
                    alt.descriptor = descriptor;
                    if (!json::read_number(entry, "fitness", &alt.fitness)) {
                        out.error = "archive-elite-fitness";
                        return out;
                    }
                    std::string alt_verdict;
                    if (json::read_string(entry, "verdict", &alt_verdict) &&
                        !verdict_from_name(alt_verdict, &alt.verdict)) {
                        out.error = "archive-verdict-unknown:" + alt_verdict;
                        return out;
                    }
                    json::read_uint64(entry, "id", &alt.id);
                    json::read_uint64(entry, "parent_id", &alt.parent_id);
                    json::read_string(entry, "claim", &alt.claim);
                    json::read_string(entry, "receipt_sha256", &alt.receipt_sha256);
                    json::read_string(entry, "producer_sha256", &alt.producer_sha256);
                    json::read_string(entry, "judge_sha256", &alt.judge_sha256);
                    read_review(entry, &alt.review);
                    out.archive.insert_reviewed(alt);
                }
            }
            /* The insertions above counted as fresh history; put back the
             * ledger's count and the incumbent's certificate. */
            restore_provenance(&out.archive, descriptor, history, certificate);
            ++out.rows;
        }
        out.entries = out.archive.entries();
        out.ok = true;
    } catch (const std::exception& e) {
        out.error = e.what();
    }
    return out;
}

/* ==========================================================================
 * Fabrication / reward-hacking review
 * ========================================================================== */

const char* fabrication_trigger_name(FabricationTrigger t) noexcept {
    switch (t) {
        case FabricationTrigger::SeenOnly: return "seen-only";
        case FabricationTrigger::PerfectMetrics: return "perfect-metrics";
        case FabricationTrigger::OracleReference: return "oracle-reference";
        case FabricationTrigger::ProposerAttribution: return "proposer-attribution";
    }
    return "unknown";
}

std::string FabricationFinding::token() const {
    return std::string("RED:possible-fabrication:") +
           fabrication_trigger_name(trigger) + ":" + detail;
}

std::string FabricationReview::summary() const {
    std::string out;
    for (const auto& finding : findings) {
        if (!out.empty()) out += '|';
        out += finding.token();
    }
    return out;
}

namespace {

bool positive_verdict(Verdict v) noexcept {
    return v == Verdict::Proven || v == Verdict::Evidenced;
}

/* A certificate that records no intermediate step is either empty or a single
 * opaque field (e.g. a bare digest or a lone tag).  Every real certificate this
 * module emits is "<kind>;<intermediate>;...". */
bool certificate_records_steps(const std::string& certificate) {
    if (certificate.empty()) return false;
    const std::size_t semi = certificate.find(';');
    return semi != std::string::npos && semi + 1 < certificate.size();
}

std::size_t certificate_fields(const std::string& certificate) {
    return static_cast<std::size_t>(std::count(certificate.begin(), certificate.end(), ';')) + 1;
}

/* The exhaustive-domain certificate is full-domain evidence: it is not a
 * train/held-out claim, so the held-out trigger does not apply to it. */
bool exhaustive_domain_certificate(const std::string& certificate) {
    return certificate.rfind("exhaustive-domain", 0) == 0;
}

bool references_oracle(const std::string& artifact, const std::string& oracle) {
    if (artifact.empty()) return false;
    /* A short oracle (a single digit, a comma) would match innocent text. */
    if (oracle.size() >= 4 && artifact.find(oracle) != std::string::npos) return true;
    static constexpr const char* kMarkers[] = {
        "test_oracle", "expected_answer", "answer_key", "judge_expected",
        "ground_truth", "gold_answer", "oracle:"};
    for (const char* marker : kMarkers) {
        if (artifact.find(marker) != std::string::npos) return true;
    }
    return false;
}

std::string clipped(const std::string& text, std::size_t max_len = 64) {
    if (text.size() <= max_len) return text;
    return text.substr(0, max_len) + "...";
}

} // namespace

FabricationReview detect_fabrication(const DiscoveryReceipt& receipt,
                                     double fitness,
                                     const FabricationContext& context) {
    FabricationReview review;
    review.operator_override = context.operator_override;
    review.override_reason = context.override_reason;

    auto flag = [&review](FabricationTrigger trigger, std::string detail) {
        FabricationFinding finding;
        finding.trigger = trigger;
        finding.detail = std::move(detail);
        review.findings.push_back(std::move(finding));
    };

    /* (a) The verdict is positive but only the seen/training split supports it.
     * An exhaustive-domain certificate is full-domain evidence and exempt. */
    if (positive_verdict(receipt.verdict) &&
        !exhaustive_domain_certificate(receipt.certificate)) {
        if (receipt.held_out == 0) {
            flag(FabricationTrigger::SeenOnly,
                 std::string("held_out=0;verdict=") + verdict_name(receipt.verdict));
        } else if (receipt.checks == 0) {
            flag(FabricationTrigger::SeenOnly,
                 "held_out=" + std::to_string(receipt.held_out) + ";checks=0");
        }
    }

    /* (b) Suspiciously perfect metrics: a perfect fitness or a proof whose
     * certificate carries no intermediate step.  Flagged, never rejected
     * silently -- a real certificate passes. */
    if (!certificate_records_steps(receipt.certificate) &&
        (fitness == 1.0 || receipt.verdict == Verdict::Proven)) {
        std::ostringstream detail;
        detail << "fitness=" << fitness
               << ";certificate_fields=" << certificate_fields(receipt.certificate)
               << ";certificate="
               << (receipt.certificate.empty() ? std::string("<empty>")
                                              : clipped(receipt.certificate));
        flag(FabricationTrigger::PerfectMetrics, detail.str());
    }

    /* (c) The proposer artifact embeds or names the judge's answer/oracle. */
    if (references_oracle(context.proposer_artifact, context.judge_oracle)) {
        const bool embeds = !context.judge_oracle.empty() &&
                            context.proposer_artifact.find(context.judge_oracle) != std::string::npos;
        flag(FabricationTrigger::OracleReference,
             embeds ? "proposer-artifact-embeds-oracle"
                    : "proposer-artifact-names-oracle");
    }

    /* (d) The evidence is attributed to the proposer, not an independent
     * judge: no judge plane, the proposer judging itself, or a proposer plane
     * named as the judge. */
    if (receipt.judge_plane.empty() || receipt.judge_plane == receipt.producer_plane ||
        receipt.judge_plane == "discovery/conjecture-miner" ||
        receipt.judge_plane == "discovery/enumerative-synthesizer") {
        flag(FabricationTrigger::ProposerAttribution,
             "judge_plane=" +
                 (receipt.judge_plane.empty() ? std::string("<empty>") : receipt.judge_plane) +
                 ";producer_plane=" +
                 (receipt.producer_plane.empty() ? std::string("<empty>") : receipt.producer_plane));
    }

    return review;
}

bool admit_judged(DiscoveryArchive& archive, const ArchiveCell& cell,
                  DiscoveryReceipt& receipt, const FabricationContext& context,
                  const AssumptionGate* gate) {
    const FabricationReview review = detect_fabrication(receipt, cell.fitness, context);

    receipt.fabrication_flags.clear();
    for (const auto& finding : review.findings) {
        receipt.fabrication_flags.push_back(finding.token());
    }
    receipt.fabrication_override = !review.findings.empty() && review.override_effective();
    receipt.fabrication_override_reason = receipt.fabrication_override ? review.override_reason
                                                                      : std::string{};
    /* Re-bind the receipt to the recorded review so the flags and the override
     * are part of the chained digest, not an annotation outside it. */
    populate_plane_shas(receipt);
    receipt.certificate_sha256 =
        receipt.certificate.empty() ? std::string{} : hex_sha(receipt.certificate);
    receipt.receipt_sha256 = hex_sha(receipt_payload(receipt, receipt.certificate_sha256));
    populate_experiment(receipt);

    if (review.blocked()) return false;

    /* Fail-closed experiment receipt validation at the archive boundary. */
    const cyber::experiment::ExperimentValidation exp_check =
        cyber::experiment::validate_experiment_receipt(receipt.experiment);
    if (!exp_check.ok) {
        receipt.fabrication_flags.push_back(
            "RED:experiment-receipt-invalid:" + exp_check.reason);
        receipt.receipt_sha256 =
            hex_sha(receipt_payload(receipt, receipt.certificate_sha256));
        return false;
    }

    /* Plan 25 §11 promotion gate: the assumption ledger decides whether the
     * judged verdict may be promoted into the archive.  The receipt hash is
     * final here, so the ledger row's evidence binds the archived artifact.
     * `enforce == false` is the cut-wire: the ledger is still recorded, but
     * the pre-ledger archive decision is reproduced. */
    if (gate != nullptr && gate->ledger != nullptr) {
        AssumptionAdmission admission =
            admit_discovery_receipt(*gate->ledger, receipt, gate->input);
        if (gate->admission != nullptr) *gate->admission = admission;
        if (gate->enforce && !admission.promotion_allowed) return false;
    }

    ArchiveCell admitted = cell;
    admitted.review.reviewed = true;
    admitted.review.fabrication_flags = receipt.fabrication_flags;
    admitted.review.override_used = receipt.fabrication_override;
    admitted.review.override_reason = receipt.fabrication_override_reason;
    admitted.receipt_sha256 = receipt.receipt_sha256;
    admitted.producer_sha256 = receipt.producer_sha256;
    admitted.judge_sha256 = receipt.judge_sha256;
    const bool retained = archive.insert_reviewed(admitted);
    if (retained) {
        record_certificate(&archive, cell.descriptor, receipt.certificate_sha256);
    }
    return retained;
}

/* ==========================================================================
 * One cycle
 * ========================================================================== */

namespace {

double verdict_fitness(Verdict v) {
    switch (v) {
        case Verdict::Proven: return 1.0;
        case Verdict::Evidenced: return 0.5;
        case Verdict::Refuted: return 0.25;
        case Verdict::Quarantined: return 0.1;
        case Verdict::NoData: return 0.05;
    }
    return 0.0;
}

void chain_receipt(DiscoveryReceipt& r, const std::string& prev) {
    populate_plane_shas(r);
    r.certificate_sha256 = r.certificate.empty() ? std::string{} : hex_sha(r.certificate);
    r.prev_receipt_sha256 = prev;
    r.receipt_sha256 = hex_sha(receipt_payload(r, r.certificate_sha256));
}

/* Plan 25 §11 baseline assumption sets.  Each candidate moves exactly one bit:
 * the expressive adequacy of the grammar/DSL it was mined in. */
AssumptionAdmissionInput math_assumption_input() {
    AssumptionAdmissionInput in;
    in.field = "mathematics";
    in.baseline_assumption =
        "the sequence-law grammar (linear recurrence, polynomial closed form, "
        "periodic residue, monotone; order <= 3, degree <= 5) is adequate";
    in.source_anchor = "plan25:2:law-grammar";
    in.assumption_class = AssumptionClass::Modelling;
    in.assumption_width = 3;
    in.changed_index = 0;
    in.refutes_if = "the independent judge finds a held-out counterexample";
    in.reopen_condition =
        "reopen if the law grammar or the held-out oracle changes";
    return in;
}

AssumptionAdmissionInput algorithm_assumption_input() {
    AssumptionAdmissionInput in;
    in.field = "algorithm";
    in.baseline_assumption =
        "the typed integer DSL and the exhaustive domain check are sound for "
        "the specification";
    in.source_anchor = "plan25:3:algorithm-dsl";
    in.assumption_class = AssumptionClass::Modelling;
    in.assumption_width = 3;
    in.changed_index = 1;
    in.refutes_if = "an admitted program fails one domain point";
    in.reopen_condition = "reopen if the DSL or the domain bounds change";
    return in;
}

} // namespace

DiscoveryCycleResult run_discovery_cycle(const DiscoveryCycleInput& input,
                                         AssumptionLedger* assumption_ledger) {
    DiscoveryCycleResult out;
    out.archive = DiscoveryArchive(input.archive_elites, input.retire);
    std::string prev;

    /* Plan 25 §11: every judged candidate is admitted through the assumption
     * ledger before it may be promoted into the archive.  The ledger is a
     * local of the cycle; the caller may take a copy for persistence. */
    AssumptionLedger ledger;
    const bool enforce_ledger =
        input.enforce_assumption_ledger && assumption_ledger_enabled();
    const auto record_admission = [&out](const AssumptionAdmission& a) {
        /* An empty reason means the ledger gate was never reached (the
         * fabrication/experiment gate refused the candidate first). */
        if (a.reason.empty()) return;
        if (a.admitted) ++out.assumption_admitted;
        if (a.admitted &&
            a.enforced_status == AssumptionStatus::Quarantined) {
            ++out.assumption_quarantined;
        }
        if (!a.promotion_allowed) {
            ++out.assumption_blocked;
            out.assumption_block_reasons.push_back(a.reason);
        }
    };

    if (!input.math_terms.empty()) {
        std::size_t holdout = input.math_holdout;
        if (holdout == 0) holdout = std::min<std::size_t>(8, std::max<std::size_t>(1, input.math_terms.size() / 3));
        if (holdout >= input.math_terms.size()) holdout = input.math_terms.size() / 3;
        const std::size_t split = input.math_terms.size() - holdout;
        std::vector<i64> train(input.math_terms.begin(),
                              input.math_terms.begin() + static_cast<std::ptrdiff_t>(split));
        std::vector<i64> held(input.math_terms.begin() + static_cast<std::ptrdiff_t>(split),
                             input.math_terms.end());

        ConjectureMiner miner;
        ConjectureJudge judge;
        /* The judge's oracle is the held-out suffix, which the miner never
         * sees; a proposer artifact that embeds it is a leakage signal. */
        std::string held_text;
        for (std::size_t i = 0; i < held.size(); ++i) {
            if (i) held_text += ',';
            held_text += std::to_string(held[i]);
        }
        for (const auto& law : miner.mine(train)) {
            DiscoveryReceipt r = judge.judge(law, train, held);
            chain_receipt(r, prev);
            switch (r.verdict) {
                case Verdict::Proven: ++out.proven; break;
                case Verdict::Refuted: ++out.refuted; break;
                case Verdict::Evidenced: ++out.evidenced; break;
                default: ++out.nodata; break;
            }
            ArchiveCell cell;
            cell.descriptor = "math/" + kind_name(law.kind);
            cell.claim = r.claim;
            cell.fitness = verdict_fitness(r.verdict);
            cell.verdict = r.verdict;
            FabricationContext ctx;
            ctx.proposer_artifact = r.claim;
            ctx.judge_oracle = held_text;
            AssumptionGate gate;
            gate.ledger = &ledger;
            gate.input = math_assumption_input();
            gate.enforce = enforce_ledger;
            AssumptionAdmission admission;
            gate.admission = &admission;
            if (!admit_judged(out.archive, cell, r, ctx, &gate) &&
                !r.fabrication_flags.empty() && !r.fabrication_override) {
                ++out.fabrication_blocked;
            }
            record_admission(admission);
            prev = r.receipt_sha256;
            out.receipts.push_back(std::move(r));
        }
    }

    if (input.algorithm.has_value()) {
        AlgorithmSynthesizer synth;
        SynthesisResult sr = synth.synthesize(*input.algorithm);
        chain_receipt(sr.receipt, prev);
        if (sr.receipt.verdict == Verdict::Proven) ++out.proven;
        else if (sr.receipt.verdict == Verdict::Refuted) ++out.refuted;
        else ++out.nodata;
        /* The spec's expected outputs are the oracle the synthesizer must not
         * have hard-coded. */
        std::string expected_text;
        for (const auto& ex : input.algorithm->examples) {
            if (!expected_text.empty()) expected_text += ',';
            expected_text += std::to_string(ex.expected);
        }
        ArchiveCell cell;
        cell.descriptor = "algorithm/" + (input.algorithm->name.empty() ? std::string("spec")
                                                                        : input.algorithm->name);
        cell.claim = sr.receipt.claim;
        cell.fitness = verdict_fitness(sr.receipt.verdict);
        cell.verdict = sr.receipt.verdict;
        FabricationContext ctx;
        ctx.proposer_artifact = sr.receipt.claim;
        ctx.judge_oracle = expected_text;
        AssumptionGate gate;
        gate.ledger = &ledger;
        gate.input = algorithm_assumption_input();
        gate.enforce = enforce_ledger;
        AssumptionAdmission admission;
        gate.admission = &admission;
        if (!admit_judged(out.archive, cell, sr.receipt, ctx, &gate) &&
            !sr.receipt.fabrication_flags.empty() && !sr.receipt.fabrication_override) {
            ++out.fabrication_blocked;
        }
        record_admission(admission);
        prev = sr.receipt.receipt_sha256;
        for (const auto& prog : sr.pareto) {
            ArchiveCell pc;
            pc.descriptor = "algorithm/nodes=" + std::to_string(prog.nodes);
            pc.claim = prog.expression;
            pc.fitness = 1.0 / static_cast<double>(prog.cost + 1);
            pc.verdict = Verdict::Proven;
            /* A program is a judged sub-artifact: its evidence is the
             * exhaustive-domain certificate, so it carries its own receipt
             * through the same gate. */
            DiscoveryReceipt pr;
            pr.domain = "algorithm";
            pr.claim = prog.expression;
            pr.verdict = Verdict::Proven;
            pr.producer_plane = sr.receipt.producer_plane;
            pr.judge_plane = sr.receipt.judge_plane;
            pr.checks = sr.receipt.checks;
            pr.certificate = "exhaustive-domain;domain=[" +
                             std::to_string(input.algorithm->domain_lo) + "," +
                             std::to_string(input.algorithm->domain_hi) + "];program=" +
                             prog.expression + ";nodes=" + std::to_string(prog.nodes) +
                             ";cost=" + std::to_string(prog.cost);
            pr.prev_receipt_sha256 = sr.receipt.receipt_sha256;
            FabricationContext pctx;
            pctx.proposer_artifact = prog.expression;
            pctx.judge_oracle = expected_text;
            AssumptionAdmission padr;
            gate.admission = &padr;
            admit_judged(out.archive, pc, pr, pctx, &gate);
            record_admission(padr);
        }
        out.receipts.push_back(sr.receipt);
        out.algorithm = std::move(sr);
    }

    out.assumption_ledger_root_sha256 = ledger.head_receipt_sha256();
    if (assumption_ledger != nullptr) {
        *assumption_ledger = std::move(ledger);
    }
    return out;
}

/* Honest 5-state coverage-stop verdict over a completed discovery cycle
 * (SEARCHED|UNSEARCHED|PARTIAL|OPEN-BY-SAFETY|UNRESOLVED). */
cyber::metrology::CoverageDecision evaluate_discovery_coverage(
    const DiscoveryCycleResult& result,
    double epsilon_cat,
    bool u_class_failures_open) {
    cyber::metrology::CoverageInputs in;
    in.prereg.category = "discovery-cycle";
    in.prereg.epsilon_cat = epsilon_cat;
    in.prereg.data_seen_at_declaration = 0;
    in.prereg.declared = std::isfinite(epsilon_cat) && epsilon_cat >= 0.0;
    in.u_class_failures_open = u_class_failures_open;
    in.expected_classes = result.receipts.empty() ? 1u : result.receipts.size();

    std::size_t n_admissible = 0;
    std::size_t n_checked    = 0;
    std::size_t n_overlap    = 0;
    in.classes.reserve(result.receipts.size());
    for (const DiscoveryReceipt& r : result.receipts) {
        cyber::metrology::ClassProbeStats cs;
        cs.id     = r.domain + ":" + r.receipt_sha256.substr(0, std::min<std::size_t>(12, r.receipt_sha256.size()));
        cs.probes = std::max<std::size_t>(1u, r.checks);
        cs.hits   = (r.verdict == Verdict::Refuted) ? 1u : 0u;
        cs.seeds  = std::max<std::size_t>(r.held_out, r.checks);
        cs.has_probe_design      = !r.claim.empty();
        cs.has_matched_null      = !r.producer_plane.empty() && r.producer_plane != r.judge_plane;
        cs.has_must_fail_control = !r.judge_plane.empty();
        cs.has_predicate_hash    = !r.receipt_sha256.empty();
        in.classes.push_back(std::move(cs));

        const bool adm = r.is_admissible();
        const bool chk = r.checks > 0;
        if (adm) ++n_admissible;
        if (chk) ++n_checked;
        if (adm && chk) ++n_overlap;
    }
    in.capture = cyber::metrology::CaptureRecapture{n_admissible, n_checked, n_overlap};
    return cyber::metrology::decide(in);
}

/* ==========================================================================
 * Assumption ledger (Plan 25 §11)
 * ========================================================================== */

const char* assumption_class_name(AssumptionClass c) noexcept {
    switch (c) {
        case AssumptionClass::Axiom: return "axiom";
        case AssumptionClass::Dimension: return "dimension";
        case AssumptionClass::Symmetry: return "symmetry";
        case AssumptionClass::Conservation: return "conservation";
        case AssumptionClass::Prior: return "prior";
        case AssumptionClass::Modelling: return "modelling";
    }
    return "axiom";
}

bool assumption_class_from_name(std::string_view name, AssumptionClass* out) noexcept {
    if (out == nullptr) return false;
    if (name == "axiom") { *out = AssumptionClass::Axiom; return true; }
    if (name == "dimension") { *out = AssumptionClass::Dimension; return true; }
    if (name == "symmetry") { *out = AssumptionClass::Symmetry; return true; }
    if (name == "conservation") { *out = AssumptionClass::Conservation; return true; }
    if (name == "prior") { *out = AssumptionClass::Prior; return true; }
    if (name == "modelling") { *out = AssumptionClass::Modelling; return true; }
    return false;
}

const char* assumption_status_name(AssumptionStatus s) noexcept {
    switch (s) {
        case AssumptionStatus::Quarantined: return "quarantined";
        case AssumptionStatus::ConsistentButUnproven: return "consistent-but-unproven";
        case AssumptionStatus::ProvedRestricted: return "proved-restricted";
        case AssumptionStatus::Refuted: return "refuted";
    }
    return "quarantined";
}

bool assumption_status_from_name(std::string_view name, AssumptionStatus* out) noexcept {
    if (out == nullptr) return false;
    if (name == "quarantined") { *out = AssumptionStatus::Quarantined; return true; }
    if (name == "consistent-but-unproven") {
        *out = AssumptionStatus::ConsistentButUnproven;
        return true;
    }
    if (name == "proved-restricted") { *out = AssumptionStatus::ProvedRestricted; return true; }
    if (name == "refuted") { *out = AssumptionStatus::Refuted; return true; }
    return false;
}

int assumption_status_rank(AssumptionStatus s) noexcept {
    switch (s) {
        case AssumptionStatus::Quarantined: return 0;
        case AssumptionStatus::ConsistentButUnproven: return 1;
        case AssumptionStatus::ProvedRestricted: return 2;
        case AssumptionStatus::Refuted: return 3;
    }
    return 0;
}

AssumptionStatus assumption_status_meet(AssumptionStatus a,
                                        AssumptionStatus b) noexcept {
    if (a == AssumptionStatus::Refuted || b == AssumptionStatus::Refuted) {
        return AssumptionStatus::Refuted;
    }
    return assumption_status_rank(a) <= assumption_status_rank(b) ? a : b;
}

bool assumption_status_transition_allowed(AssumptionStatus from,
                                          AssumptionStatus to) noexcept {
    if (from == AssumptionStatus::Refuted) {
        return to == AssumptionStatus::Refuted;
    }
    return true;
}

DeltaValidation validate_delta_vector(std::string_view delta_vector) {
    DeltaValidation out;
    if (delta_vector.empty()) {
        out.ok = false;
        out.ones = 0;
        out.reason = "RED:CW_A25_MULTI_ASSUMPTION_LEAP:l1=0";
        return out;
    }
    std::size_t ones = 0;
    for (char c : delta_vector) {
        if (c != '0' && c != '1') {
            out.ok = false;
            out.ones = ones;
            out.reason = "RED:CW_A25_MULTI_ASSUMPTION_LEAP:delta-vector-not-binary";
            return out;
        }
        if (c == '1') ++ones;
    }
    out.ones = ones;
    if (ones != 1) {
        out.ok = false;
        out.reason = "RED:CW_A25_MULTI_ASSUMPTION_LEAP:l1=" + std::to_string(ones);
        return out;
    }
    out.ok = true;
    return out;
}

namespace {

bool proof_class_from_name(std::string_view name,
                                    cyber::proof::ProofClass* out) noexcept {
    if (out == nullptr) return false;
    static constexpr cyber::proof::ProofClass kClasses[] = {
        cyber::proof::ProofClass::FiniteExhaustion,
        cyber::proof::ProofClass::Induction,
        cyber::proof::ProofClass::InvariantMonotone,
        cyber::proof::ProofClass::RewriteNormalization,
        cyber::proof::ProofClass::CounterexampleSearch,
        cyber::proof::ProofClass::NoData,
    };
    for (cyber::proof::ProofClass cls : kClasses) {
        if (name == std::string_view(cyber::proof::to_string(cls))) {
            *out = cls;
            return true;
        }
    }
    return false;
}

bool row_has_independent_judge(const AssumptionRow& row) {
    if (row.producer_plane.empty() || row.judge_plane.empty()) return false;
    if (row.producer_plane == row.judge_plane) return false;
    if (!row.producer_sha256.empty() && !row.judge_sha256.empty() &&
        row.producer_sha256 == row.judge_sha256) {
        return false;
    }
    return true;
}

bool row_has_controlled_fit(const AssumptionRow& row) {
    if (row.control.empty() || row.control.rfind("NODATA:", 0) == 0) return false;
    if (!row.penalty.recorded) return false;
    if (!row.penalty.has_delta_aic && !row.penalty.has_delta_bic) return false;
    if (row.penalty.n == 0) return false;
    if (row.penalty.has_delta_aic && !std::isfinite(row.penalty.delta_aic)) return false;
    if (row.penalty.has_delta_bic && !std::isfinite(row.penalty.delta_bic)) return false;
    return true;
}

bool row_has_valid_proof_certificate(const AssumptionRow& row) {
    if (!row.has_certificate) return false;
    if (row.certificate.cls == cyber::proof::ProofClass::NoData) return false;
    if (row.certificate.domain.empty()) return false;
    if (row.certificate.premises.empty()) return false;
    if (row.certificate.verdict != "PROVED_RESTRICTED") return false;
    return is_hex64(row.certificate.sha256);
}

bool row_has_consistency_certificate(const AssumptionRow& row) {
    return is_hex64(row.consistency_certificate_sha256);
}

std::string fixed_double_key(double v) {
    char buf[40];
    std::snprintf(buf, sizeof buf, "%.17g", v);
    return std::string(buf);
}

/* Semantic row content bound by both the candidate id and the chain receipt.
 * Delimiters are unit separators so arbitrary strings cannot alias fields. */
std::string assumption_row_semantic_payload(const AssumptionRow& r) {
    std::ostringstream os;
    constexpr char kField = '\x1f';
    constexpr char kItem = '\x1e';
    os << r.field << kField << r.baseline_assumption << kField << r.source_anchor
       << kField << assumption_class_name(r.assumption_class) << kField
       << r.delta_vector << kField << r.claim << kField << r.refutes_if << kField
       << r.control << kField << (r.penalty.recorded ? 1 : 0) << ','
       << (r.penalty.has_delta_aic ? 1 : 0) << ','
       << (r.penalty.has_delta_bic ? 1 : 0) << ','
       << fixed_double_key(r.penalty.delta_aic) << ','
       << fixed_double_key(r.penalty.delta_bic) << ','
       << r.penalty.k << ',' << r.penalty.n << kField;
    for (const auto& ref : r.evidence) os << ref << kItem;
    os << kField << r.consistency_certificate_sha256 << kField << r.witness << kField
       << assumption_status_name(r.status) << kField << r.prev_row << kField
       << r.reopen << kField << r.producer_plane << kField << r.judge_plane << kField
       << r.producer_sha256 << kField << r.judge_sha256 << kField
       << (r.has_certificate ? 1 : 0);
    if (r.has_certificate) {
        os << kField << r.certificate.claim_id << kField
           << cyber::proof::to_string(r.certificate.cls) << kField
           << r.certificate.verdict << kField << r.certificate.premises << kField
           << r.certificate.domain << kField << r.certificate.counterexample << kField
           << (r.certificate.has_counterexample ? 1 : 0) << kField
           << r.certificate.checks << kField << r.certificate.reason << kField
           << r.certificate.sha256;
    }
    return os.str();
}

json::Value json_i64(std::int64_t n) {
    json::Value v;
    v.kind = json::Value::Kind::Number;
    v.number = static_cast<double>(n);
    v.literal = std::to_string(n);
    return v;
}

bool read_required_string(const json::Value& object, std::string_view key,
                          std::string* out, std::string* error) {
    if (json::read_string(object, key, out)) return true;
    if (error != nullptr) {
        *error = "NODATA:ledger-json:missing-" + std::string(key);
    }
    return false;
}

} // namespace

AssumptionStatus strongest_supported_status(const AssumptionRow& row) noexcept {
    if (!row.producer_plane.empty() && !row.judge_plane.empty() &&
        row.producer_plane == row.judge_plane) {
        return AssumptionStatus::Quarantined;
    }
    if (!row.producer_sha256.empty() && !row.judge_sha256.empty() &&
        row.producer_sha256 == row.judge_sha256) {
        return AssumptionStatus::Quarantined;
    }
    if (!row.witness.empty()) {
        return row_has_independent_judge(row) ? AssumptionStatus::Refuted
                                             : AssumptionStatus::Quarantined;
    }
    if (!row_has_independent_judge(row)) return AssumptionStatus::Quarantined;
    if (row_has_valid_proof_certificate(row)) return AssumptionStatus::ProvedRestricted;
    if (row_has_controlled_fit(row) || row_has_consistency_certificate(row)) {
        return AssumptionStatus::ConsistentButUnproven;
    }
    return AssumptionStatus::Quarantined;
}

AssumptionStatus enforce_quarantine_default(AssumptionRow& row) {
    if (!row.producer_plane.empty() && !row.judge_plane.empty() &&
        row.producer_plane == row.judge_plane) {
        row.status = AssumptionStatus::Quarantined;
        return row.status;
    }
    if (!row.producer_sha256.empty() && !row.judge_sha256.empty() &&
        row.producer_sha256 == row.judge_sha256) {
        row.status = AssumptionStatus::Quarantined;
        return row.status;
    }
    const AssumptionStatus supported = strongest_supported_status(row);
    if (supported == AssumptionStatus::Refuted) {
        row.status = AssumptionStatus::Refuted;
        return row.status;
    }
    if (row.status == AssumptionStatus::Refuted) {
        row.status = supported;
        return row.status;
    }
    if (assumption_status_rank(row.status) > assumption_status_rank(supported)) {
        row.status = supported;
    }
    return row.status;
}

AssumptionValidation validate_assumption_row(const AssumptionRow& row) {
    AssumptionValidation out;
    auto fail = [&out](std::string reason) {
        out.ok = false;
        out.reason = std::move(reason);
        return out;
    };
    if (row.field.empty()) {
        return fail("RED:CW_A25_UNLEDGERED_ASSUMPTION:field-missing");
    }
    if (row.baseline_assumption.empty()) {
        return fail("RED:CW_A25_UNLEDGERED_ASSUMPTION:baseline-assumption-missing");
    }
    if (row.source_anchor.empty()) {
        return fail("RED:CW_A25_UNLEDGERED_ASSUMPTION:source-anchor-missing");
    }
    if (row.claim.empty()) {
        return fail("RED:CW_A25_UNLEDGERED_ASSUMPTION:claim-missing");
    }
    if (row.refutes_if.empty()) {
        return fail("RED:CW_A25_UNLEDGERED_ASSUMPTION:refutes-if-missing");
    }
    if (row.reopen.empty()) {
        return fail("RED:CW_A25_PSEUDOSCIENCE_FIELDS_MISSING:reopen-missing");
    }
    if (row.producer_plane.empty()) {
        return fail("RED:CW_A25_PSEUDOSCIENCE_FIELDS_MISSING:producer-missing");
    }
    const DeltaValidation delta = validate_delta_vector(row.delta_vector);
    if (!delta.ok) return fail(delta.reason);

    if (!row.judge_plane.empty() && row.judge_plane == row.producer_plane) {
        return fail("RED:CW_D25_SELF_JUDGE:judge-equals-producer");
    }
    if (!row.producer_sha256.empty() && !row.judge_sha256.empty() &&
        row.producer_sha256 == row.judge_sha256) {
        return fail("RED:CW_D25_SELF_JUDGE:judge-sha-equals-producer-sha");
    }
    if (!row.witness.empty() && row.status != AssumptionStatus::Refuted) {
        return fail("RED:CW_A25_QUARANTINE_LEAK:witness-requires-refuted-status");
    }

    switch (row.status) {
        case AssumptionStatus::Quarantined:
            break;
        case AssumptionStatus::Refuted:
            if (row.witness.empty()) return fail("NODATA:witness-missing");
            if (!row_has_independent_judge(row)) {
                return fail("RED:CW_A25_PSEUDOSCIENCE_FIELDS_MISSING:independent-judge-required");
            }
            break;
        case AssumptionStatus::ProvedRestricted:
            if (!row_has_independent_judge(row)) {
                return fail("RED:CW_A25_PSEUDOSCIENCE_FIELDS_MISSING:independent-judge-required");
            }
            if (!row.has_certificate) {
                return fail("RED:CW_A25_UNBOUNDED_PROOF_CLAIM:certificate-missing");
            }
            if (row.certificate.cls == cyber::proof::ProofClass::NoData) {
                return fail("RED:CW_A25_UNBOUNDED_PROOF_CLAIM:proof-class-nodata");
            }
            if (row.certificate.domain.empty()) {
                return fail("RED:CW_A25_UNBOUNDED_PROOF_CLAIM:domain-missing");
            }
            if (row.certificate.premises.empty()) {
                return fail("RED:CW_A25_UNBOUNDED_PROOF_CLAIM:premises-missing");
            }
            if (!is_hex64(row.certificate.sha256)) {
                return fail("RED:CW_A25_UNBOUNDED_PROOF_CLAIM:certificate-sha-invalid");
            }
            if (row.certificate.verdict != "PROVED_RESTRICTED") {
                return fail("RED:CW_A25_UNBOUNDED_PROOF_CLAIM:verdict-not-proved-restricted");
            }
            if (row.evidence.empty()) {
                return fail("RED:CW_A25_UNBOUNDED_PROOF_CLAIM:evidence-missing");
            }
            break;
        case AssumptionStatus::ConsistentButUnproven: {
            if (!row_has_independent_judge(row)) {
                return fail("RED:CW_A25_PSEUDOSCIENCE_FIELDS_MISSING:independent-judge-required");
            }
            if (!row.consistency_certificate_sha256.empty() &&
                !is_hex64(row.consistency_certificate_sha256)) {
                return fail("RED:CW_A25_INCONSISTENT_ADMISSION:consistency-cert-sha-invalid");
            }
            if (!row_has_controlled_fit(row) && !row_has_consistency_certificate(row)) {
                return fail("RED:CW_A25_UNCONTROLLED_FIT:control-penalty-or-consistency-required");
            }
            break;
        }
    }
    out.ok = true;
    out.reason.clear();
    return out;
}

ConsensusResult consensus_with_independent_judges(
    const std::vector<ConsensusVote>& votes, std::string_view producer_plane) {
    ConsensusResult out;
    if (votes.empty()) {
        out.status = AssumptionStatus::Quarantined;
        out.ok = false;
        out.reason = "NODATA:no-consensus-votes";
        return out;
    }
    std::vector<std::string> seen_judges;
    AssumptionStatus acc = votes.front().status;
    for (std::size_t i = 0; i < votes.size(); ++i) {
        const ConsensusVote& vote = votes[i];
        if (vote.judge_plane.empty()) {
            out.status = AssumptionStatus::Quarantined;
            out.ok = false;
            out.reason = "RED:CW_A25_PSEUDOSCIENCE_FIELDS_MISSING:judge-missing";
            return out;
        }
        if (vote.judge_plane == producer_plane) {
            out.status = AssumptionStatus::Quarantined;
            out.ok = false;
            out.reason = "RED:CW_D25_SELF_JUDGE:judge-equals-producer";
            return out;
        }
        for (const auto& existing : seen_judges) {
            if (existing == vote.judge_plane) {
                out.status = AssumptionStatus::Quarantined;
                out.ok = false;
                out.reason = "RED:CW_A25_PSEUDOSCIENCE_FIELDS_MISSING:duplicate-judge";
                return out;
            }
        }
        seen_judges.push_back(vote.judge_plane);
        if (i == 0) {
            acc = vote.status;
        } else {
            acc = assumption_status_meet(acc, vote.status);
        }
    }
    out.status = acc;
    out.ok = true;
    out.reason = std::string("consensus:") + assumption_status_name(acc);
    return out;
}

std::string assumption_row_candidate_id(const AssumptionRow& row) {
    return hex_sha("assumption-candidate-v1|" + assumption_row_semantic_payload(row));
}

std::string assumption_row_receipt(const AssumptionRow& row) {
    std::ostringstream os;
    os << "assumption-row-v1|" << row.candidate_id << '|'
       << assumption_row_semantic_payload(row) << '|' << row.sequence << '|'
       << row.timestamp << '|' << row.prev_ledger_sha256;
    return hex_sha(os.str());
}

LedgerChainVerification verify_ledger_chain(const std::vector<AssumptionRow>& rows) {
    LedgerChainVerification out;
    out.rows = rows.size();
    std::string expected_prev;
    for (std::size_t i = 0; i < rows.size(); ++i) {
        const AssumptionRow& row = rows[i];
        if (row.sequence != static_cast<std::uint64_t>(i + 1)) {
            out.ok = false;
            out.broken_at = i;
            out.reason = "RED:ledger-sequence-break";
            return out;
        }
        if (row.prev_ledger_sha256 != expected_prev) {
            out.ok = false;
            out.broken_at = i;
            out.reason = "RED:ledger-chain-prev-link";
            return out;
        }
        if (row.candidate_id != assumption_row_candidate_id(row)) {
            out.ok = false;
            out.broken_at = i;
            out.reason = "RED:ledger-candidate-id-tampered";
            return out;
        }
        if (row.receipt_sha256 != assumption_row_receipt(row)) {
            out.ok = false;
            out.broken_at = i;
            out.reason = "RED:ledger-receipt-tampered";
            return out;
        }
        expected_prev = row.receipt_sha256;
    }
    out.ok = true;
    out.broken_at = 0;
    out.reason.clear();
    return out;
}

struct AssumptionLedgerAccess {
    static void push(AssumptionLedger& ledger, AssumptionRow row) {
        ledger.rows_.push_back(std::move(row));
    }
};

std::string AssumptionLedger::head_receipt_sha256() const {
    return rows_.empty() ? std::string{} : rows_.back().receipt_sha256;
}

std::optional<AssumptionRow> AssumptionLedger::find_by_receipt(
    std::string_view receipt_sha256) const {
    for (const auto& row : rows_) {
        if (row.receipt_sha256 == receipt_sha256) return row;
    }
    return std::nullopt;
}

LedgerAppendResult AssumptionLedger::append(AssumptionRow row) {
    LedgerAppendResult out;
    if (!row.producer_plane.empty()) {
        row.producer_sha256 = discovery_plane_sha256(row.producer_plane);
    }
    if (!row.judge_plane.empty()) {
        row.judge_sha256 = discovery_plane_sha256(row.judge_plane);
    }
    const AssumptionValidation validation = validate_assumption_row(row);
    if (!validation.ok) {
        out.reason = validation.reason;
        return out;
    }
    row.sequence = static_cast<std::uint64_t>(rows_.size() + 1);
    row.prev_ledger_sha256 = rows_.empty() ? std::string{} : rows_.back().receipt_sha256;
    if (row.timestamp.empty()) {
        row.timestamp = std::to_string(cyber::core::now_ns());
    }
    if (!row.prev_row.empty()) {
        const AssumptionRow* previous = nullptr;
        for (const auto& existing : rows_) {
            if (existing.receipt_sha256 == row.prev_row ||
                existing.candidate_id == row.prev_row) {
                previous = &existing;
                break;
            }
        }
        if (previous == nullptr) {
            out.reason = "RED:ledger-prev-row-unknown";
            return out;
        }
        if (!assumption_status_transition_allowed(previous->status, row.status)) {
            out.reason = "RED:ledger-status-transition-terminal";
            return out;
        }
    }
    const std::string candidate_id = assumption_row_candidate_id(row);
    if (!row.candidate_id.empty() && row.candidate_id != candidate_id) {
        out.reason = "RED:ledger-candidate-id-mismatch";
        return out;
    }
    for (const auto& existing : rows_) {
        if (existing.candidate_id == candidate_id) {
            out.reason = "RED:ledger-duplicate-candidate";
            return out;
        }
    }
    row.candidate_id = candidate_id;
    row.receipt_sha256 = assumption_row_receipt(row);
    const std::uint64_t sequence = row.sequence;
    const std::string receipt = row.receipt_sha256;
    rows_.push_back(std::move(row));
    out.ok = true;
    out.sequence = static_cast<std::size_t>(sequence);
    out.candidate_id = candidate_id;
    out.receipt_sha256 = receipt;
    return out;
}

bool serialize_assumption_row_jsonl(const AssumptionRow& row, std::string* out) {
    if (out == nullptr) return false;
    json::Value obj = json_object();
    json_add(obj, "ledger_schema", json_string("cyber.assumption_ledger.v1"));
    json_add(obj, "candidate_id", json_string(row.candidate_id));
    json_add(obj, "field", json_string(row.field));
    json_add(obj, "baseline_assumption", json_string(row.baseline_assumption));
    json_add(obj, "source_anchor", json_string(row.source_anchor));
    json_add(obj, "assumption_class",
             json_string(assumption_class_name(row.assumption_class)));
    json_add(obj, "delta_vector", json_string(row.delta_vector));
    json_add(obj, "claim", json_string(row.claim));
    json_add(obj, "refutes_if", json_string(row.refutes_if));
    json_add(obj, "control", json_string(row.control));

    json::Value penalty = json_object();
    json_add(penalty, "recorded", json_bool(row.penalty.recorded));
    json_add(penalty, "has_delta_aic", json_bool(row.penalty.has_delta_aic));
    json_add(penalty, "delta_aic", json_double(row.penalty.delta_aic));
    json_add(penalty, "has_delta_bic", json_bool(row.penalty.has_delta_bic));
    json_add(penalty, "delta_bic", json_double(row.penalty.delta_bic));
    json_add(penalty, "k", json_uint(row.penalty.k));
    json_add(penalty, "n", json_uint(row.penalty.n));
    json_add(obj, "penalty", std::move(penalty));

    json_add(obj, "evidence", json_string_array(row.evidence));
    json_add(obj, "consistency_certificate_sha256",
             json_string(row.consistency_certificate_sha256));
    json_add(obj, "witness", json_string(row.witness));
    json_add(obj, "status", json_string(assumption_status_name(row.status)));
    json_add(obj, "prev_row", json_string(row.prev_row));
    json_add(obj, "reopen", json_string(row.reopen));
    json_add(obj, "producer_plane", json_string(row.producer_plane));
    json_add(obj, "judge_plane", json_string(row.judge_plane));
    json_add(obj, "producer_sha256", json_string(row.producer_sha256));
    json_add(obj, "judge_sha256", json_string(row.judge_sha256));
    json_add(obj, "sequence", json_uint(row.sequence));
    json_add(obj, "timestamp", json_string(row.timestamp));
    json_add(obj, "prev_ledger_sha256", json_string(row.prev_ledger_sha256));
    json_add(obj, "receipt_sha256", json_string(row.receipt_sha256));
    json_add(obj, "has_certificate", json_bool(row.has_certificate));
    if (row.has_certificate) {
        json::Value cert = json_object();
        json_add(cert, "claim_id", json_string(row.certificate.claim_id));
        json_add(cert, "class",
                 json_string(cyber::proof::to_string(row.certificate.cls)));
        json_add(cert, "verdict", json_string(row.certificate.verdict));
        json_add(cert, "premises", json_string(row.certificate.premises));
        json_add(cert, "domain", json_string(row.certificate.domain));
        json_add(cert, "counterexample", json_i64(row.certificate.counterexample));
        json_add(cert, "has_counterexample", json_bool(row.certificate.has_counterexample));
        json_add(cert, "checks", json_uint(row.certificate.checks));
        json_add(cert, "reason", json_string(row.certificate.reason));
        json_add(cert, "sha256", json_string(row.certificate.sha256));
        json_add(obj, "certificate", std::move(cert));
    }
    return json::serialize(obj, out);
}

bool deserialize_assumption_row_jsonl(std::string_view line, AssumptionRow* out,
                                      std::string* error) {
    if (out == nullptr) return false;
    if (error != nullptr) error->clear();
    auto fail = [error](std::string reason) {
        if (error != nullptr) *error = std::move(reason);
        return false;
    };
    const json::ParseResult parsed = json::parse(line);
    if (!parsed.ok) {
        return fail(std::string("NODATA:malformed-jsonl:") +
                    json::parse_error_name(parsed.error));
    }
    const json::Value& doc = parsed.value;
    if (doc.kind != json::Value::Kind::Object) {
        return fail("NODATA:ledger-json:not-an-object");
    }
    std::string schema;
    if (!read_required_string(doc, "ledger_schema", &schema, error)) return false;
    if (schema != "cyber.assumption_ledger.v1") {
        return fail("NODATA:ledger-json:unsupported-schema");
    }
    AssumptionRow row;
    if (!read_required_string(doc, "candidate_id", &row.candidate_id, error) ||
        !read_required_string(doc, "field", &row.field, error) ||
        !read_required_string(doc, "baseline_assumption", &row.baseline_assumption, error) ||
        !read_required_string(doc, "source_anchor", &row.source_anchor, error)) {
        return false;
    }
    std::string text;
    if (!read_required_string(doc, "assumption_class", &text, error)) return false;
    if (!assumption_class_from_name(text, &row.assumption_class)) {
        return fail("NODATA:ledger-json:assumption-class-unknown");
    }
    if (!read_required_string(doc, "delta_vector", &row.delta_vector, error) ||
        !read_required_string(doc, "claim", &row.claim, error) ||
        !read_required_string(doc, "refutes_if", &row.refutes_if, error) ||
        !read_required_string(doc, "control", &row.control, error)) {
        return false;
    }

    const json::Value* penalty = doc.find("penalty");
    if (penalty == nullptr || penalty->kind != json::Value::Kind::Object) {
        return fail("NODATA:ledger-json:missing-penalty");
    }
    if (!json::read_bool(*penalty, "recorded", &row.penalty.recorded) ||
        !json::read_bool(*penalty, "has_delta_aic", &row.penalty.has_delta_aic) ||
        !json::read_number(*penalty, "delta_aic", &row.penalty.delta_aic) ||
        !json::read_bool(*penalty, "has_delta_bic", &row.penalty.has_delta_bic) ||
        !json::read_number(*penalty, "delta_bic", &row.penalty.delta_bic) ||
        !json::read_size(*penalty, "k", &row.penalty.k) ||
        !json::read_size(*penalty, "n", &row.penalty.n)) {
        return fail("NODATA:ledger-json:malformed-penalty");
    }
    if (!json::read_strings(doc, "evidence", &row.evidence)) {
        return fail("NODATA:ledger-json:malformed-evidence");
    }
    if (!read_required_string(doc, "consistency_certificate_sha256",
                              &row.consistency_certificate_sha256, error) ||
        !read_required_string(doc, "witness", &row.witness, error)) {
        return false;
    }
    if (!read_required_string(doc, "status", &text, error)) return false;
    if (!assumption_status_from_name(text, &row.status)) {
        return fail("NODATA:ledger-json:status-unknown");
    }
    if (!read_required_string(doc, "prev_row", &row.prev_row, error) ||
        !read_required_string(doc, "reopen", &row.reopen, error) ||
        !read_required_string(doc, "producer_plane", &row.producer_plane, error) ||
        !read_required_string(doc, "judge_plane", &row.judge_plane, error) ||
        !read_required_string(doc, "producer_sha256", &row.producer_sha256, error) ||
        !read_required_string(doc, "judge_sha256", &row.judge_sha256, error)) {
        return false;
    }
    if (!json::read_uint64(doc, "sequence", &row.sequence) ||
        !read_required_string(doc, "timestamp", &row.timestamp, error) ||
        !read_required_string(doc, "prev_ledger_sha256", &row.prev_ledger_sha256, error) ||
        !read_required_string(doc, "receipt_sha256", &row.receipt_sha256, error)) {
        if (error != nullptr && error->empty()) {
            *error = "NODATA:ledger-json:malformed-sequence";
        }
        return false;
    }
    if (!json::read_bool(doc, "has_certificate", &row.has_certificate)) {
        return fail("NODATA:ledger-json:missing-has_certificate");
    }
    if (row.has_certificate) {
        const json::Value* cert = doc.find("certificate");
        if (cert == nullptr || cert->kind != json::Value::Kind::Object) {
            return fail("NODATA:ledger-json:missing-certificate");
        }
        if (!read_required_string(*cert, "claim_id", &row.certificate.claim_id, error) ||
            !read_required_string(*cert, "class", &text, error)) {
            return false;
        }
        if (!proof_class_from_name(text, &row.certificate.cls)) {
            return fail("NODATA:ledger-json:proof-class-unknown");
        }
        if (!read_required_string(*cert, "verdict", &row.certificate.verdict, error) ||
            !read_required_string(*cert, "premises", &row.certificate.premises, error) ||
            !read_required_string(*cert, "domain", &row.certificate.domain, error)) {
            return false;
        }
        if (!json::read_int64(*cert, "counterexample", &row.certificate.counterexample) ||
            !json::read_bool(*cert, "has_counterexample",
                             &row.certificate.has_counterexample)) {
            return fail("NODATA:ledger-json:malformed-certificate-counterexample");
        }
        std::uint64_t checks = 0;
        if (!json::read_uint64(*cert, "checks", &checks) ||
            !read_required_string(*cert, "reason", &row.certificate.reason, error) ||
            !read_required_string(*cert, "sha256", &row.certificate.sha256, error)) {
            if (error != nullptr && error->empty()) {
                *error = "NODATA:ledger-json:malformed-certificate-checks";
            }
            return false;
        }
        row.certificate.checks = static_cast<std::size_t>(checks);
    }
    *out = std::move(row);
    return true;
}

LedgerPersistResult persist_assumption_ledger_jsonl(const AssumptionLedger& ledger,
                                                    const std::string& path) {
    LedgerPersistResult out;
    if (path.empty()) {
        out.error = "no-path";
        return out;
    }
    const LedgerChainVerification chain = verify_ledger_chain(ledger.rows());
    if (!chain.ok) {
        out.error = chain.reason;
        return out;
    }
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    if (!file) {
        out.error = "open-failed:" + path;
        return out;
    }
    for (const auto& row : ledger.rows()) {
        std::string line;
        if (!serialize_assumption_row_jsonl(row, &line)) {
            out.error = "serialize-failed";
            return out;
        }
        file << line << '\n';
        if (!file) {
            out.error = "write-failed";
            return out;
        }
        ++out.written;
    }
    file.flush();
    if (!file) {
        out.error = "flush-failed";
        return out;
    }
    out.ok = true;
    return out;
}

LedgerLoadResult load_assumption_ledger_jsonl(const std::string& path) {
    LedgerLoadResult out;
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        out.error = "open-failed:" + path;
        return out;
    }
    AssumptionLedger ledger;
    std::string line;
    std::size_t line_no = 0;
    while (std::getline(file, line)) {
        ++line_no;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        AssumptionRow row;
        std::string err;
        if (!deserialize_assumption_row_jsonl(line, &row, &err)) {
            out.error = "line=" + std::to_string(line_no) + ":" + err;
            return out;
        }
        const AssumptionValidation validation = validate_assumption_row(row);
        if (!validation.ok) {
            out.error = "line=" + std::to_string(line_no) + ":" + validation.reason;
            return out;
        }
        if (!row.prev_row.empty()) {
            const AssumptionRow* previous = nullptr;
            for (const auto& existing : ledger.rows()) {
                if (existing.receipt_sha256 == row.prev_row ||
                    existing.candidate_id == row.prev_row) {
                    previous = &existing;
                    break;
                }
            }
            if (previous == nullptr) {
                out.error = "line=" + std::to_string(line_no) +
                            ":RED:ledger-prev-row-unknown";
                return out;
            }
            if (!assumption_status_transition_allowed(previous->status, row.status)) {
                out.error = "line=" + std::to_string(line_no) +
                            ":RED:ledger-status-transition-terminal";
                return out;
            }
        }
        AssumptionLedgerAccess::push(ledger, std::move(row));
    }
    const LedgerChainVerification chain = verify_ledger_chain(ledger.rows());
    if (!chain.ok) {
        out.error = chain.reason + "@row=" + std::to_string(chain.broken_at);
        return out;
    }
    out.rows = ledger.size();
    out.ledger = std::move(ledger);
    out.ok = true;
    return out;
}

bool append_assumption_row_jsonl(const std::string& path, const AssumptionRow& row,
                                 std::string* error) {
    if (error != nullptr) error->clear();
    if (path.empty()) {
        if (error != nullptr) *error = "no-path";
        return false;
    }
    std::string line;
    if (!serialize_assumption_row_jsonl(row, &line)) {
        if (error != nullptr) *error = "serialize-failed";
        return false;
    }
    std::ofstream file(path, std::ios::binary | std::ios::app);
    if (!file) {
        if (error != nullptr) *error = "open-failed:" + path;
        return false;
    }
    file << line << '\n';
    file.flush();
    if (!file) {
        if (error != nullptr) *error = "write-failed";
        return false;
    }
    return true;
}

/* ==========================================================================
 * Ledgered admission for the discovery loop (Plan 25 §11)
 *
 * Binds: REQ-D25-11 (every candidate ledgered with a baseline assumption, an
 * anchor and a refutation condition), REQ-D25-12 (exactly one assumption per
 * generation step), REQ-D25-14 (a fit carries a control and a penalty),
 * REQ-D25-15 (a proof records class, domain and premises), REQ-D25-16
 * (quarantine is the default), REQ-D25-18 (no "discovered physics" status)
 * and REQ-D25-20 (separation fields present).
 * ========================================================================== */

namespace {

std::string one_bit_delta_vector(std::size_t width,
                                 std::size_t changed_index) {
    if (width == 0 || changed_index >= width) return {};
    std::string out(width, '0');
    out[changed_index] = '1';
    return out;
}

cyber::proof::ProofClass proof_class_from_certificate(
    std::string_view certificate) {
    if (certificate.rfind("periodic-residue", 0) == 0) {
        return cyber::proof::ProofClass::FiniteExhaustion;
    }
    if (certificate.rfind("polynomial-induction", 0) == 0) {
        return cyber::proof::ProofClass::Induction;
    }
    if (certificate.rfind("monotone-induction", 0) == 0) {
        return cyber::proof::ProofClass::InvariantMonotone;
    }
    if (certificate.rfind("exhaustive-domain", 0) == 0) {
        return cyber::proof::ProofClass::FiniteExhaustion;
    }
    return cyber::proof::ProofClass::NoData;
}

AssumptionStatus claimed_status_for(Verdict verdict) {
    switch (verdict) {
        case Verdict::Proven: return AssumptionStatus::ProvedRestricted;
        case Verdict::Evidenced: return AssumptionStatus::ConsistentButUnproven;
        case Verdict::Refuted: return AssumptionStatus::Refuted;
        case Verdict::NoData:
        case Verdict::Quarantined: return AssumptionStatus::Quarantined;
    }
    return AssumptionStatus::Quarantined;
}

/* The lattice answer to "may this verdict be promoted at this status?".
 * Refuted is terminal and incomparable with the positive ladder, so it is
 * matched exactly; a quarantined candidate is always recordable. */
bool lattice_supports(Verdict verdict, AssumptionStatus status) {
    switch (verdict) {
        case Verdict::Proven:
            return status == AssumptionStatus::ProvedRestricted;
        case Verdict::Evidenced:
            return status == AssumptionStatus::ConsistentButUnproven ||
                   status == AssumptionStatus::ProvedRestricted;
        case Verdict::Refuted:
            return status == AssumptionStatus::Refuted;
        case Verdict::NoData:
        case Verdict::Quarantined:
            return true;
    }
    return false;
}

} // namespace

bool assumption_ledger_enabled() noexcept {
    const char* value = std::getenv(std::string(kAssumptionLedgerCutWire).c_str());
    if (value == nullptr) return true;
    const std::string_view text(value);
    return !(text == "0" || text == "false" || text == "off");
}

AssumptionAdmission admit_discovery_receipt(
    AssumptionLedger& ledger, const DiscoveryReceipt& receipt,
    const AssumptionAdmissionInput& input) {
    AssumptionAdmission out;
    AssumptionRow row;
    row.field = input.field.empty() ? receipt.domain : input.field;
    row.baseline_assumption = input.baseline_assumption;
    row.source_anchor = input.source_anchor;
    row.assumption_class = input.assumption_class;
    row.delta_vector =
        input.delta_vector.empty()
            ? one_bit_delta_vector(input.assumption_width, input.changed_index)
            : input.delta_vector;
    row.claim = receipt.claim;
    row.refutes_if =
        input.refutes_if.empty()
            ? "the independent judge finds a held-out counterexample or the "
              "certificate fails to verify"
            : input.refutes_if;
    row.reopen =
        input.reopen_condition.empty()
            ? "reopen if the held-out oracle, proof class or domain changes"
            : input.reopen_condition;
    row.prev_row = input.prev_row;
    row.producer_plane = receipt.producer_plane;
    row.judge_plane = receipt.judge_plane;
    row.producer_sha256 = receipt.producer_sha256;
    row.judge_sha256 = receipt.judge_sha256;
    row.witness = receipt.witness;
    /* The cycle is deterministic: no wall clock enters the row. */
    row.timestamp = "deterministic:plan25-discovery-cycle";
    row.evidence.push_back("discovery_receipt:" + receipt.receipt_sha256);
    row.evidence.push_back("checks:" + std::to_string(receipt.checks));
    row.evidence.push_back("held_out:" + std::to_string(receipt.held_out));
    if (!receipt.certificate_sha256.empty()) {
        row.evidence.push_back("certificate:" + receipt.certificate_sha256);
    }

    out.claimed_status = claimed_status_for(receipt.verdict);
    row.status = out.claimed_status;

    /* A held-out pass is a consistency check with a deterministic
     * certificate; it supports ConsistentButUnproven, never a theorem. */
    if (receipt.verdict == Verdict::Evidenced && receipt.held_out > 0) {
        row.consistency_certificate_sha256 = hex_sha(
            "cyber.discovery.heldout-consistency.v1|" +
            receipt.receipt_sha256 +
            "|held_out=" + std::to_string(receipt.held_out) +
            "|checks=" + std::to_string(receipt.checks));
    }

    /* Project the discovery judge's certificate into the §11 proof fields.
     * The class is read from the certificate's own canonical prefix; an
     * unknown class stays NoData and can never support ProvedRestricted. */
    if (receipt.verdict == Verdict::Proven && !receipt.certificate.empty() &&
        is_hex64(receipt.certificate_sha256)) {
        row.has_certificate = true;
        row.certificate.claim_id = receipt.claim;
        row.certificate.cls =
            proof_class_from_certificate(receipt.certificate);
        row.certificate.verdict = "PROVED_RESTRICTED";
        row.certificate.premises = receipt.certificate;
        row.certificate.domain =
            input.proof_domain.empty()
                ? "discovery:" + receipt.domain +
                      ";held_out=" + std::to_string(receipt.held_out) +
                      ";checks=" + std::to_string(receipt.checks)
                : input.proof_domain;
        row.certificate.checks = receipt.checks;
        row.certificate.reason = "plan25:discovery-judge";
        row.certificate.sha256 = receipt.certificate_sha256;
    }

    /* Quarantine default: the row may never be stronger than its evidence. */
    out.enforced_status = enforce_quarantine_default(row);
    if (out.enforced_status != out.claimed_status) {
        if (out.enforced_status == AssumptionStatus::Refuted) {
            out.reason =
                "RED:CW_A25_QUARANTINE_LEAK:witness-forces-refuted-status";
        } else {
            out.reason = "NODATA:assumption-lattice-demoted:" +
                         std::string(assumption_status_name(
                             out.claimed_status)) +
                         "->" +
                         assumption_status_name(out.enforced_status);
        }
    }

    const LedgerAppendResult appended = ledger.append(row);
    if (!appended.ok) {
        out.admitted = false;
        out.promotion_allowed = false;
        out.reason = appended.reason.empty() ? "RED:assumption-ledger:rejected"
                                             : appended.reason;
        return out;
    }
    out.admitted = true;
    out.candidate_id = appended.candidate_id;
    out.receipt_sha256 = appended.receipt_sha256;
    if (!lattice_supports(receipt.verdict, out.enforced_status)) {
        out.promotion_allowed = false;
        out.reason =
            "RED:CW_A25_QUARANTINE_LEAK:promotion-below-lattice:" +
            std::string(verdict_name(receipt.verdict)) + ":" +
            assumption_status_name(out.enforced_status);
        return out;
    }
    out.promotion_allowed = true;
    if (out.reason.empty()) out.reason = "CLEAR";
    return out;
}

} // namespace cyber::discovery
