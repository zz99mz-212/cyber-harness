#pragma once

// Lorentz-Hyperboloid H^{15}_kappa HS-DTE Index (M3 / Plan 37).
//
// Each point occupies exactly one 64-byte cache line:
//   x[0]     = time coordinate (>= 1 / sqrt(kappa))
//   x[1..15] = 15 spatial coordinates
// satisfying the hyperboloid invariant -x[0]^2 + sum_{i=1}^{15} x[i]^2 = -1/kappa.
//
// Distance uses the bit-stable arsinh rationalization (never arccosh(-kappa<x,y>_L)),
// eliminating catastrophic cancellation down to 1e-8 separation with zero NaN.

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace cyber::frontier {

inline constexpr std::size_t kLorentzAmbientDim = 16;
inline constexpr std::size_t kLorentzSpatialDim = 15;

struct alignas(64) LorentzPoint16 {
    float x[16]{};
};

static_assert(sizeof(LorentzPoint16) == 64, "LorentzPoint16 must fit in one 64B cache line");
static_assert(alignof(LorentzPoint16) == 64, "LorentzPoint16 must be 64B aligned");

// Projects spatial coordinates x[1..15] onto the upper sheet of H^{15}_kappa
// by setting x[0] = sqrt(1/kappa + ||x[1..15]||^2).
void project_to_lorentz(LorentzPoint16& pt, float kappa = 1.0f) noexcept;

// Hyperboloid origin (1/sqrt(kappa), 0, ..., 0).
LorentzPoint16 lorentz_origin(float kappa = 1.0f) noexcept;

// Minkowski inner product <a, b>_L = -a[0]*b[0] + sum_{i=1}^{15} a[i]*b[i].
double lorentz_inner_double(const double a[16], const double b[16]) noexcept;
float lorentz_inner(const LorentzPoint16& a, const LorentzPoint16& b) noexcept;

// Bit-stable geodesic distance on H^{15}_kappa via arsinh + algebraic
// rationalization of (a[0] - b[0]). Zero NaN down to 1e-8 separation.
double lorentz_distance_double(const double a[16], const double b[16],
                               double kappa = 1.0) noexcept;
float lorentz_distance(const LorentzPoint16& a, const LorentzPoint16& b,
                       float kappa = 1.0f) noexcept;

// Hyperboloid constraint residual |-x[0]^2 + ||x[1..15]||^2 + 1/kappa|.
double lorentz_manifold_error(const LorentzPoint16& pt, float kappa = 1.0f) noexcept;

struct HsdteEmbedConfig {
    float kappa{1.0f};
    float edge_scale{1.2f};         // target radial step per tree depth
    float root_cone_rad{1.5707963f}; // angular spread at root (pi/2)
    float cone_decay{0.82f};        // per-depth angular spread contraction
    uint32_t refine_steps{24};      // lightweight Riemannian edge refinement steps
    float refine_lr{0.08f};
    uint64_t seed{0x4853445445ULL}; // deterministic splitmix64 seed ("HSDTE")
};

struct HsdteEmbedding {
    bool ok{false};
    std::string nodata_reason;
    float kappa{1.0f};
    std::vector<LorentzPoint16> points;
    std::vector<uint32_t> depth;
    double mean_edge_error{0.0};
};

// Closed-form HS-DTE tree embedding into H^{15}_kappa followed by lightweight
// deterministic Riemannian edge refinement.
HsdteEmbedding embed_tree_hsdte(
    uint32_t num_nodes,
    std::span<const std::pair<uint32_t, uint32_t>> tree_edges,
    const HsdteEmbedConfig& cfg = {});

struct DistortionReport {
    bool ok{false};
    double mean_distortion{0.0};  // mean(max(d_hat/d_G, d_G/d_hat)) over pairs
    double max_distortion{0.0};   // worst-case multiplicative distortion (scaled)
    double mean_rel_error{0.0};   // mean(|s*d_hat - d_G| / d_G) at optimal scale s
    double optimal_scale{1.0};
    std::size_t pairs_evaluated{0};
};

// Evaluates multiplicative distortion between Lorentz distances and exact
// unweighted shortest-path graph distances (optimal global scale factor).
DistortionReport evaluate_lorentz_distortion(
    std::span<const LorentzPoint16> points,
    float kappa,
    std::span<const std::pair<uint32_t, uint32_t>> graph_edges);

struct LorentzNeighbor {
    uint32_t id{0};
    float distance{0.0f};
};

// Exact k-NN index over cache-line-aligned LorentzPoint16 vectors.
class LorentzIndex {
public:
    bool build(std::span<const LorentzPoint16> points, float kappa = 1.0f);
    void clear() noexcept;

    std::size_t size() const noexcept { return points_.size(); }
    float kappa() const noexcept { return kappa_; }
    const LorentzPoint16& at(std::size_t i) const { return points_[i]; }

    // Deterministic k-NN ordered by (distance asc, id asc).
    std::vector<LorentzNeighbor> query_knn(const LorentzPoint16& query,
                                           std::size_t k) const;

private:
    float kappa_{1.0f};
    std::vector<LorentzPoint16> points_;
};

} // namespace cyber::frontier
