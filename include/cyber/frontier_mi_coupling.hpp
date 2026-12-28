#pragma once

/* ============================================================================
 * Classical mutual-information / correlation coupling tensor kernel.
 *
 * This is a deterministic CLASSICAL information-theoretic kernel.  It measures
 * statistical dependence between observable variables (branches, tokens, loops
 * or features) using Shannon mutual information.  It is explicitly NOT quantum
 * entanglement, not a Bell/CHSH test, and makes no quantum claim of any kind:
 * the "coupling" is ordinary classical correlation of sampled labels.
 *
 * Units.  Every mutual-information and pointwise-MI value in this header is in
 * BITS (base-2 logarithm).  Entropies use the same base, e.g. for two uniform
 * bits a XOR relation gives MI = 1.0 bit.  NMI is dimensionless:
 *
 *     NMI(a,b) = MI(a,b) / sqrt(H(a) * H(b))       in [0, 1]
 *
 * and is reported as 0.0 when either variable is constant (H <= 1e-12) or when
 * MI itself is 0.  PMI (in MiPair) is the peak pointwise mutual information
 * over occupied joint cells: max log2(p_xy / (p_x * p_y)), clamped >= 0.
 *
 * Error convention (fail-closed): all int32_t entry points return 0 on
 * success and a negative code on failure.  On failure any non-null output
 * pointers are zeroed (and MiCouplingResult::finite is left false) so callers
 * can never mistake stale or partial data for a measurement.
 *
 *     kMiErrInvalidArg = -1   null pointer, n == 0, bad config
 *     kMiErrNonFinite  = -2   NaN / Inf input sample
 *     kMiErrDomain     = -3   label out of range, bins < 2, cap exceeded
 *     kMiErrLimit      = -4   table/allocation limit or non-finite result
 * ========================================================================== */

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace cyber::frontier {

inline constexpr int32_t kMiErrInvalidArg = -1;
inline constexpr int32_t kMiErrNonFinite = -2;
inline constexpr int32_t kMiErrDomain = -3;
inline constexpr int32_t kMiErrLimit = -4;

inline constexpr uint32_t kMiMaxBins = 256;            /* hard cap on bin count */
inline constexpr uint32_t kMiHardMaxFeatures = 1024;   /* hard cap on features */
inline constexpr uint64_t kMiMaxJointCells = 4ull << 20; /* joint table cap */
inline constexpr uint64_t kMiMaxDiscreteCard = 1ull << 20;

struct MiCouplingConfig {
    uint32_t bins = 8;
    uint32_t max_features = 64;
    bool normalize = true;        /* z-score each feature column before binning */
    double zero_epsilon = 1e-12;  /* nnz counts pairs with mi > zero_epsilon */
};

struct MiPair {
    uint32_t i = 0;       /* always i < j (canonical upper triangle) */
    uint32_t j = 0;
    double mi = 0.0;      /* mutual information in bits */
    double nmi = 0.0;     /* MI / sqrt(H_i H_j), in [0, 1] */
    double pmi = 0.0;     /* peak pointwise MI in bits, >= 0 */
};

struct MiCouplingResult {
    uint32_t n_features = 0;
    uint32_t n_samples = 0;
    std::vector<MiPair> pairs;
    uint32_t nnz = 0;     /* pairs with mi > cfg.zero_epsilon */
    double mean_mi = 0.0; /* mean over all upper-triangle pairs */
    double max_mi = 0.0;
    bool finite = true;
};

/* Plug-in discrete mutual information in bits from two label arrays.
 * Labels must lie in [0, card_a) and [0, card_b); out-of-range labels fail
 * closed with kMiErrDomain.  Constant variables give MI = 0, NMI = 0.  The
 * estimator is the maximum-likelihood plug-in estimator on the joint
 * contingency table (biased upward by O((K-1)^2 / (2 n ln 2)) for finite n). */
int32_t mutual_information_discrete(const int32_t* a, const int32_t* b, size_t n,
                                    uint32_t card_a, uint32_t card_b, double* out_mi,
                                    double* out_nmi);

/* Continuous box-counting MI in bits.  Each variable is discretized by
 * deterministic equal-frequency quantile binning: copy + sort the values,
 * form bin edges at sorted[(k*n)/bins] (k = 1..bins-1), and label x by the
 * number of edges <= x.  This is O(n log n), depends only on value order, and
 * keeps tied values in the same bin (ties collapse bins rather than being
 * split by input position).  Non-finite samples fail closed. */
int32_t mutual_information_continuous(const double* a, const double* b, size_t n,
                                      uint32_t bins, double* out_mi, double* out_nmi);

/* Pairwise coupling tensor over n_features objectives/columns.  `features` is
 * row-major n_samples * n_features.  Emits every symmetric upper-triangle
 * pair i < j (ordered deterministically) using continuous box-counting MI.
 * When cfg.normalize is true each column is z-scored first (constant columns
 * become zero); quantile binning itself is monotone-invariant.  Complexity is
 * O(n_features^2 * n log n), bounded by cfg.max_features and the hard caps.
 * nnz counts pairs with mi > cfg.zero_epsilon; all pairs are retained so the
 * caller can apply or audit its own sparsity threshold. */
int32_t compute_mi_coupling(const double* features /*n_samples * n_features row-major*/,
                            size_t n_samples, uint32_t n_features,
                            const MiCouplingConfig& cfg, MiCouplingResult* out);

/* Agreement fraction and mutual information (bits) between two verifier
 * verdict streams over n_verdict_classes classes.  High agreement together
 * with high MI and low accuracy exposes correlated verifier blind spots. */
int32_t verifier_agreement_score(const int32_t* verdicts_a, const int32_t* verdicts_b,
                                 size_t n, uint32_t n_verdict_classes,
                                 double* out_agreement, double* out_mi);

/* Execution-class tag for receipts: deterministic classical CPU algorithm. */
const char* mi_coupling_execution_class();

/* Deterministic probe/canary for the classical MI coupling kernel.
 * Fixed coupled-vs-independent continuous fixtures, a 2-bit XOR discrete
 * fixture, a non-finite input guard and a repeated-run determinism check.
 * Returns a typed status ("PASS" | "FAIL:<reason>" | "NODATA:<reason>") and
 * the SHA-256 of the canonical observed artifact. Explicitly classical
 * statistics (NOT quantum entanglement). */
struct MiCouplingCanaryResult {
    bool ok{false};
    std::string status;
    std::string artifact_json;
    std::string artifact_sha256;
    double coupled_max_mi{0.0};
    double independent_max_mi{0.0};
    double xor_mi{0.0};
    uint32_t coupled_nnz{0};
    uint32_t independent_nnz{0};
    bool matched_control_ok{false};
    bool nonfinite_input_rejected{false};
    bool deterministic{false};
    uint32_t nan_inf_count{0};
};

MiCouplingCanaryResult mi_coupling_canary();

} // namespace cyber::frontier
