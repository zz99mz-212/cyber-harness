/* Classical mutual-information / correlation coupling tensor kernel.
 * See include/cyber/frontier_mi_coupling.hpp.  Deterministic classical CPU
 * algorithm only; explicitly NOT quantum entanglement and no quantum claim. */

#include "cyber/frontier_mi_coupling.hpp"

#include "cyber/core.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::frontier {

namespace {

constexpr double kEntropyEps = 1.0e-12;

/* Compute MI, NMI and peak PMI in bits from a row-major joint count table. */
int32_t stats_from_counts(const std::vector<double>& joint, uint32_t card_a,
                          uint32_t card_b, double n, double* mi_out, double* nmi_out,
                          double* pmi_out) {
    std::vector<double> pa(card_a, 0.0);
    std::vector<double> pb(card_b, 0.0);
    for (uint32_t i = 0; i < card_a; ++i) {
        double row = 0.0;
        for (uint32_t j = 0; j < card_b; ++j) row += joint[static_cast<size_t>(i) * card_b + j];
        pa[i] = row;
    }
    for (uint32_t j = 0; j < card_b; ++j) {
        double col = 0.0;
        for (uint32_t i = 0; i < card_a; ++i) col += joint[static_cast<size_t>(i) * card_b + j];
        pb[j] = col;
    }

    const double inv_n = 1.0 / n;
    double ha = 0.0;
    double hb = 0.0;
    for (double c : pa) {
        if (c > 0.0) {
            const double p = c * inv_n;
            ha -= p * std::log2(p);
        }
    }
    for (double c : pb) {
        if (c > 0.0) {
            const double p = c * inv_n;
            hb -= p * std::log2(p);
        }
    }

    double mi = 0.0;
    double peak_pmi = 0.0;
    for (uint32_t i = 0; i < card_a; ++i) {
        if (pa[i] <= 0.0) continue;
        for (uint32_t j = 0; j < card_b; ++j) {
            if (pb[j] <= 0.0) continue;
            const double c = joint[static_cast<size_t>(i) * card_b + j];
            if (c <= 0.0) continue;
            const double ratio = (c * n) / (pa[i] * pb[j]);
            const double lp = std::log2(ratio);
            mi += (c * inv_n) * lp;
            if (lp > peak_pmi) peak_pmi = lp;
        }
    }

    if (!std::isfinite(mi) || !std::isfinite(ha) || !std::isfinite(hb) ||
        !std::isfinite(peak_pmi)) {
        return kMiErrLimit;
    }
    if (mi < 0.0) mi = 0.0; /* guard tiny negative round-off */
    if (peak_pmi < 0.0) peak_pmi = 0.0;

    double nmi = 0.0;
    if (ha > kEntropyEps && hb > kEntropyEps) {
        nmi = mi / std::sqrt(ha * hb);
        if (!std::isfinite(nmi)) return kMiErrLimit;
        if (nmi < 0.0) nmi = 0.0;
        if (nmi > 1.0) nmi = 1.0;
    }
    if (mi_out) *mi_out = mi;
    if (nmi_out) *nmi_out = nmi;
    if (pmi_out) *pmi_out = peak_pmi;
    return 0;
}

int32_t stats_from_labels(const uint32_t* la, uint32_t card_a, const uint32_t* lb,
                          uint32_t card_b, size_t n, double* mi_out, double* nmi_out,
                          double* pmi_out) {
    const uint64_t cells = static_cast<uint64_t>(card_a) * static_cast<uint64_t>(card_b);
    if (cells == 0 || cells > kMiMaxJointCells) return kMiErrLimit;
    std::vector<double> joint(static_cast<size_t>(cells), 0.0);
    for (size_t s = 0; s < n; ++s) {
        const uint32_t a = la[s];
        const uint32_t b = lb[s];
        if (a >= card_a || b >= card_b) return kMiErrDomain;
        joint[static_cast<size_t>(a) * card_b + b] += 1.0;
    }
    return stats_from_counts(joint, card_a, card_b, static_cast<double>(n), mi_out,
                             nmi_out, pmi_out);
}

/* Deterministic equal-frequency quantile binning with value-based tie handling.
 * O(n log n): one copy + sort, O(log bins) lookup per sample. */
int32_t quantile_bin(const double* x, size_t n, uint32_t bins, std::vector<uint32_t>& labels) {
    if (bins < 2 || bins > kMiMaxBins) return kMiErrDomain;
    std::vector<double> sorted(x, x + n);
    for (double v : sorted) {
        if (!std::isfinite(v)) return kMiErrNonFinite;
    }
    std::sort(sorted.begin(), sorted.end());
    std::vector<double> edges;
    edges.reserve(bins > 0 ? bins - 1 : 0);
    for (uint32_t k = 1; k < bins; ++k) {
        const size_t idx = (static_cast<size_t>(k) * n) / bins;
        edges.push_back(sorted[idx < n ? idx : n - 1]);
    }
    labels.resize(n);
    for (size_t s = 0; s < n; ++s) {
        /* Number of edges <= x: equal values (including ties) share a bin. */
        const uint32_t bin = static_cast<uint32_t>(
            std::upper_bound(edges.begin(), edges.end(), x[s]) - edges.begin());
        labels[s] = bin;
    }
    return 0;
}

} // namespace

int32_t mutual_information_discrete(const int32_t* a, const int32_t* b, size_t n,
                                    uint32_t card_a, uint32_t card_b, double* out_mi,
                                    double* out_nmi) {
    if (out_mi) *out_mi = 0.0;
    if (out_nmi) *out_nmi = 0.0;
    if (!a || !b || !out_mi || !out_nmi || n == 0) return kMiErrInvalidArg;
    if (card_a == 0 || card_b == 0) return kMiErrDomain;
    if (static_cast<uint64_t>(card_a) > kMiMaxDiscreteCard ||
        static_cast<uint64_t>(card_b) > kMiMaxDiscreteCard) {
        return kMiErrDomain;
    }
    const uint64_t cells = static_cast<uint64_t>(card_a) * static_cast<uint64_t>(card_b);
    if (cells > kMiMaxJointCells) return kMiErrLimit;

    std::vector<double> joint(static_cast<size_t>(cells), 0.0);
    for (size_t s = 0; s < n; ++s) {
        const int32_t va = a[s];
        const int32_t vb = b[s];
        if (va < 0 || vb < 0 || static_cast<uint32_t>(va) >= card_a ||
            static_cast<uint32_t>(vb) >= card_b) {
            return kMiErrDomain;
        }
        joint[static_cast<size_t>(va) * card_b + static_cast<uint32_t>(vb)] += 1.0;
    }
    return stats_from_counts(joint, card_a, card_b, static_cast<double>(n), out_mi, out_nmi,
                             nullptr);
}

int32_t mutual_information_continuous(const double* a, const double* b, size_t n,
                                      uint32_t bins, double* out_mi, double* out_nmi) {
    if (out_mi) *out_mi = 0.0;
    if (out_nmi) *out_nmi = 0.0;
    if (!a || !b || !out_mi || !out_nmi || n == 0) return kMiErrInvalidArg;
    if (bins < 2 || bins > kMiMaxBins) return kMiErrDomain;

    std::vector<uint32_t> la;
    std::vector<uint32_t> lb;
    int32_t rc = quantile_bin(a, n, bins, la);
    if (rc != 0) return rc;
    rc = quantile_bin(b, n, bins, lb);
    if (rc != 0) return rc;
    rc = stats_from_labels(la.data(), bins, lb.data(), bins, n, out_mi, out_nmi, nullptr);
    if (rc != 0) {
        *out_mi = 0.0;
        *out_nmi = 0.0;
    }
    return rc;
}

int32_t compute_mi_coupling(const double* features, size_t n_samples, uint32_t n_features,
                            const MiCouplingConfig& cfg, MiCouplingResult* out) {
    if (!out) return kMiErrInvalidArg;
    *out = MiCouplingResult{};
    out->finite = false;
    if (!features || n_samples == 0 || n_features == 0) return kMiErrInvalidArg;
    if (cfg.max_features == 0 || n_features > cfg.max_features ||
        n_features > kMiHardMaxFeatures) {
        return kMiErrDomain;
    }
    if (cfg.bins < 2 || cfg.bins > kMiMaxBins) return kMiErrDomain;
    if (!std::isfinite(cfg.zero_epsilon) || cfg.zero_epsilon < 0.0) return kMiErrInvalidArg;
    if (n_samples > std::numeric_limits<size_t>::max() / static_cast<size_t>(n_features)) {
        return kMiErrLimit;
    }

    const size_t total = n_samples * static_cast<size_t>(n_features);
    for (size_t k = 0; k < total; ++k) {
        if (!std::isfinite(features[k])) return kMiErrNonFinite;
    }

    /* Extract (and optionally z-score) each feature column. */
    std::vector<std::vector<double>> cols(n_features, std::vector<double>(n_samples));
    for (size_t s = 0; s < n_samples; ++s) {
        for (uint32_t f = 0; f < n_features; ++f) {
            cols[f][s] = features[s * n_features + f];
        }
    }
    if (cfg.normalize) {
        for (uint32_t f = 0; f < n_features; ++f) {
            std::vector<double>& c = cols[f];
            double mean = 0.0;
            for (double v : c) mean += v;
            mean /= static_cast<double>(n_samples);
            double var = 0.0;
            for (double v : c) {
                const double d = v - mean;
                var += d * d;
            }
            var /= static_cast<double>(n_samples);
            const double sd = std::sqrt(var);
            if (sd > 0.0 && std::isfinite(sd)) {
                for (double& v : c) v = (v - mean) / sd;
            } else {
                for (double& v : c) v = 0.0;
            }
        }
    }

    std::vector<std::vector<uint32_t>> labels(n_features);
    for (uint32_t f = 0; f < n_features; ++f) {
        const int32_t rc = quantile_bin(cols[f].data(), n_samples, cfg.bins, labels[f]);
        if (rc != 0) return rc;
    }

    const uint64_t npairs =
        static_cast<uint64_t>(n_features) * static_cast<uint64_t>(n_features - 1) / 2;
    out->pairs.reserve(static_cast<size_t>(npairs));
    double sum_mi = 0.0;
    double max_mi = 0.0;
    uint32_t nnz = 0;

    for (uint32_t i = 0; i < n_features; ++i) {
        for (uint32_t j = i + 1; j < n_features; ++j) {
            MiPair p;
            p.i = i;
            p.j = j;
            const int32_t rc = stats_from_labels(labels[i].data(), cfg.bins, labels[j].data(),
                                                 cfg.bins, n_samples, &p.mi, &p.nmi, &p.pmi);
            if (rc != 0) {
                out->pairs.clear();
                return rc;
            }
            if (!std::isfinite(p.mi) || !std::isfinite(p.nmi) || !std::isfinite(p.pmi)) {
                out->pairs.clear();
                return kMiErrLimit;
            }
            if (p.mi > cfg.zero_epsilon) ++nnz;
            sum_mi += p.mi;
            if (p.mi > max_mi) max_mi = p.mi;
            out->pairs.push_back(p);
        }
    }

    out->n_features = n_features;
    /* n_samples is carried as uint32_t in the result; saturate rather than wrap. */
    out->n_samples = static_cast<uint32_t>(
        std::min<size_t>(n_samples, std::numeric_limits<uint32_t>::max()));
    out->nnz = nnz;
    out->mean_mi = npairs > 0 ? sum_mi / static_cast<double>(npairs) : 0.0;
    out->max_mi = max_mi;
    out->finite = std::isfinite(out->mean_mi) && std::isfinite(out->max_mi);
    return out->finite ? 0 : kMiErrLimit;
}

int32_t verifier_agreement_score(const int32_t* verdicts_a, const int32_t* verdicts_b,
                                 size_t n, uint32_t n_verdict_classes, double* out_agreement,
                                 double* out_mi) {
    if (out_agreement) *out_agreement = 0.0;
    if (out_mi) *out_mi = 0.0;
    if (!verdicts_a || !verdicts_b || !out_agreement || !out_mi || n == 0) {
        return kMiErrInvalidArg;
    }
    if (n_verdict_classes == 0) return kMiErrDomain;
    if (static_cast<uint64_t>(n_verdict_classes) > kMiMaxDiscreteCard) return kMiErrDomain;
    const uint64_t cells =
        static_cast<uint64_t>(n_verdict_classes) * static_cast<uint64_t>(n_verdict_classes);
    if (cells > kMiMaxJointCells) return kMiErrLimit;

    std::vector<double> joint(static_cast<size_t>(cells), 0.0);
    size_t agree = 0;
    for (size_t s = 0; s < n; ++s) {
        const int32_t va = verdicts_a[s];
        const int32_t vb = verdicts_b[s];
        if (va < 0 || vb < 0 || static_cast<uint32_t>(va) >= n_verdict_classes ||
            static_cast<uint32_t>(vb) >= n_verdict_classes) {
            return kMiErrDomain;
        }
        if (va == vb) ++agree;
        joint[static_cast<size_t>(va) * n_verdict_classes + static_cast<uint32_t>(vb)] += 1.0;
    }

    double mi = 0.0;
    const int32_t rc = stats_from_counts(joint, n_verdict_classes, n_verdict_classes,
                                         static_cast<double>(n), &mi, nullptr, nullptr);
    if (rc != 0) return rc;
    if (!std::isfinite(mi)) return kMiErrLimit;
    *out_agreement = static_cast<double>(agree) / static_cast<double>(n);
    *out_mi = mi;
    return 0;
}

const char* mi_coupling_execution_class() {
    return "CLASSICAL-ANALOG:mutual-information-coupling";
}

/* ============================================================================
 * Deterministic probe / canary
 * ========================================================================== */

namespace {

std::string fmt_double(double v) {
    if (!std::isfinite(v)) return "0";
    char buf[48];
    const auto res = std::to_chars(buf, buf + sizeof(buf), v);
    if (res.ec != std::errc{}) return "0";
    return std::string(buf, res.ptr);
}

struct Lcg {
    uint64_t s;
    explicit Lcg(uint64_t seed) : s(seed != 0 ? seed : 0x9e3779b97f4a7c15ull) {}
    uint64_t next() noexcept {
        s = s * 6364136223846793005ull + 1442695040888963407ull;
        return s;
    }
    double unit() noexcept {
        return static_cast<double>(next() >> 11) * (1.0 / 9007199254740992.0);
    }
};

bool same_coupling(const MiCouplingResult& a, const MiCouplingResult& b) {
    if (a.n_features != b.n_features || a.n_samples != b.n_samples ||
        a.nnz != b.nnz || a.mean_mi != b.mean_mi || a.max_mi != b.max_mi ||
        a.finite != b.finite || a.pairs.size() != b.pairs.size()) {
        return false;
    }
    for (size_t k = 0; k < a.pairs.size(); ++k) {
        const MiPair& x = a.pairs[k];
        const MiPair& y = b.pairs[k];
        if (x.i != y.i || x.j != y.j || x.mi != y.mi || x.nmi != y.nmi ||
            x.pmi != y.pmi) {
            return false;
        }
    }
    return true;
}

} // namespace

MiCouplingCanaryResult mi_coupling_canary() {
    MiCouplingCanaryResult out;
    constexpr size_t n = 2048;
    constexpr uint32_t nf = 2;

    /* Coupled fixture: f1 = 3*f0 - 2 (strong deterministic monotone link). */
    std::vector<double> coupled(n * nf);
    for (size_t s = 0; s < n; ++s) {
        const double x = static_cast<double>(s) / static_cast<double>(n);
        coupled[s * nf + 0] = x;
        coupled[s * nf + 1] = 3.0 * x - 2.0;
    }

    /* Independent matched control: f0 linear ramp, f1 deterministic LCG noise. */
    std::vector<double> independent(n * nf);
    Lcg rng(0x51A7ull);
    for (size_t s = 0; s < n; ++s) {
        independent[s * nf + 0] = static_cast<double>(s) / static_cast<double>(n);
        independent[s * nf + 1] = rng.unit();
    }

    MiCouplingConfig cfg;
    cfg.bins = 8;
    cfg.max_features = 64;
    cfg.normalize = true;
    cfg.zero_epsilon = 0.5;

    MiCouplingResult coupled_res;
    MiCouplingResult coupled_again;
    MiCouplingResult independent_res;
    const int32_t rc_coupled =
        compute_mi_coupling(coupled.data(), n, nf, cfg, &coupled_res);
    const int32_t rc_again =
        compute_mi_coupling(coupled.data(), n, nf, cfg, &coupled_again);
    const int32_t rc_indep =
        compute_mi_coupling(independent.data(), n, nf, cfg, &independent_res);
    if (rc_coupled != 0 || rc_again != 0 || rc_indep != 0) {
        out.status = "FAIL:coupling-kernel-error";
        return out;
    }

    /* Discrete XOR (complement) fixture: MI == 1 bit, NMI == 1. */
    constexpr size_t nx = 4096;
    std::vector<int32_t> xa(nx), xb(nx);
    Lcg xr(0x3333ull);
    for (size_t i = 0; i < nx; ++i) {
        const int32_t v = static_cast<int32_t>(xr.next() & 1u);
        xa[i] = v;
        xb[i] = v ^ 1;
    }
    double xor_mi = 0.0, xor_nmi = 0.0;
    const int32_t rc_xor =
        mutual_information_discrete(xa.data(), xb.data(), nx, 2, 2, &xor_mi, &xor_nmi);
    if (rc_xor != 0) {
        out.status = "FAIL:xor-fixture-error";
        return out;
    }

    /* Non-finite fail-closed guard. */
    std::vector<double> bad = coupled;
    bad[1] = std::numeric_limits<double>::quiet_NaN();
    MiCouplingResult rejected;
    const int32_t rc_bad = compute_mi_coupling(bad.data(), n, nf, cfg, &rejected);
    out.nonfinite_input_rejected = rc_bad == kMiErrNonFinite && !rejected.finite;

    out.deterministic = same_coupling(coupled_res, coupled_again);
    out.coupled_max_mi = coupled_res.max_mi;
    out.independent_max_mi = independent_res.max_mi;
    out.coupled_nnz = coupled_res.nnz;
    out.independent_nnz = independent_res.nnz;
    out.xor_mi = xor_mi;
    out.matched_control_ok =
        coupled_res.max_mi > 2.0 && independent_res.max_mi < 0.5 &&
        coupled_res.nnz > independent_res.nnz &&
        xor_mi > 0.95 && xor_mi < 1.05;

    auto check_finite = [&](double v) {
        if (!std::isfinite(v)) ++out.nan_inf_count;
    };
    check_finite(out.coupled_max_mi);
    check_finite(out.independent_max_mi);
    check_finite(out.xor_mi);
    check_finite(xor_nmi);
    check_finite(coupled_res.mean_mi);
    check_finite(independent_res.mean_mi);

    out.artifact_json =
        std::string("{\"module\":\"frontier_mi_coupling\"") +
        ",\"execution_class\":\"" + mi_coupling_execution_class() + "\"" +
        ",\"coupled_max_mi\":" + fmt_double(out.coupled_max_mi) +
        ",\"independent_max_mi\":" + fmt_double(out.independent_max_mi) +
        ",\"xor_mi\":" + fmt_double(out.xor_mi) +
        ",\"coupled_nnz\":" + std::to_string(out.coupled_nnz) +
        ",\"independent_nnz\":" + std::to_string(out.independent_nnz) +
        ",\"matched_control_ok\":" + (out.matched_control_ok ? "true" : "false") +
        ",\"nonfinite_input_rejected\":" +
        (out.nonfinite_input_rejected ? "true" : "false") +
        ",\"deterministic\":" + (out.deterministic ? "true" : "false") +
        ",\"nan_inf_count\":" + std::to_string(out.nan_inf_count) + "}";
    out.artifact_sha256 = cyber::core::sha256_hex(std::string_view(out.artifact_json));

    if (out.nan_inf_count != 0) {
        out.status = "FAIL:non-finite-output";
        return out;
    }
    if (!out.nonfinite_input_rejected) {
        out.status = "FAIL:nonfinite-input-not-rejected";
        return out;
    }
    if (!out.deterministic) {
        out.status = "FAIL:nondeterministic";
        return out;
    }
    if (!out.matched_control_ok) {
        out.status = "FAIL:matched-control-no-difference";
        return out;
    }
    out.ok = true;
    out.status = "PASS";
    return out;
}

} // namespace cyber::frontier
