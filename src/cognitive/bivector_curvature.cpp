#include "cyber/hpc_kg.hpp"

#include "cyber/cognitive.hpp"
#include "cyber/substrate12d.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <immintrin.h>
#include <mutex>
#include <sstream>
#include <unordered_set>
#include <utility>

/* Plan 30 REQ-30-29 (RT-4): per-function ISA dispatch. The TU baseline is the
 * scalar reference; every AVX2/FMA kernel carries its own target attribute so
 * this file still compiles with -mno-avx2. Each kernel re-checks the attested
 * rung at runtime (std::call_once) and delegates to its bit-identical scalar
 * twin when AVX2 is unavailable, so the global -mavx2 flag is no longer what
 * makes the file correct. */
#if defined(__x86_64__) || defined(__i386__)
#define CYBER_BIV_AVX2 __attribute__((target("avx2,fma")))
#else
#define CYBER_BIV_AVX2
#endif

namespace cyber::hpc {

namespace {

/* ============================================================================
 * Canonical 66-Plane Index Table (0 <= i < j < 12)
 * ========================================================================== */

struct PlanePair {
    uint8_t i;
    uint8_t j;
};

/* The 12-D substrate is the single source of truth for the canonical
 * antisymmetric plane index. Keeping the table keyed by substrate::plane_index
 * means the HPC bivector algebra and the substrate kernels cannot silently
 * disagree about which plane a component belongs to. */
static_assert(cyber::substrate::kAxes == kStateDim, "substrate axes must match HPC state dim");
static_assert(cyber::substrate::kPlaneCount == kBivectorPlanes,
              "substrate plane count must match HPC bivector planes");

constexpr std::array<PlanePair, kBivectorPlanes> make_plane_pairs() noexcept {
    std::array<PlanePair, kBivectorPlanes> tbl{};
    for (uint32_t i = 0; i < kStateDim; ++i) {
        for (uint32_t j = i + 1; j < kStateDim; ++j) {
            tbl[cyber::substrate::plane_index(i, j)] = {static_cast<uint8_t>(i), static_cast<uint8_t>(j)};
        }
    }
    return tbl;
}

inline constexpr auto kPlanes = make_plane_pairs();

inline float sat01(float x) noexcept {
    if (x <= 0.0f) return 0.0f;
    return x / (1.0f + x);
}

inline float squash01(float z) noexcept {
    float az = (z < 0.0f) ? -z : z;
    return 0.5f + 0.5f * (z / (1.0f + az));
}

inline uint64_t splitmix64(uint64_t& state) noexcept {
    uint64_t z = (state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

inline float rand_sym_float(uint64_t& state, float scale) noexcept {
    uint32_t u = static_cast<uint32_t>(splitmix64(state) >> 40); // 24-bit mantissa
    float f = (static_cast<float>(u) / static_cast<float>(1u << 23)) - 1.0f; // [-1, 1)
    return f * scale;
}

/* Runtime rung check, resolved once per process. avx2_attested() validates
 * CPUID (AVX2 + OSXSAVE) and XCR0 YMM state, and honours the test-only
 * CYBER_ISA_RUNG=scalar override; it can never force a rung *up*. */
bool avx2_ok() noexcept {
    static std::once_flag once;
    static bool enabled = false;
    std::call_once(once, [] { enabled = cyber::cognitive::avx2_attested(); });
    return enabled;
}

/* ============================================================================
 * Bit-Identical 8-Lane Reduction & MatVec Helpers (AVX2 vs Scalar)
 * ========================================================================== */

inline float reduce8_exact(const float lanes[8]) noexcept {
    float s = lanes[0];
    s = s + lanes[1];
    s = s + lanes[2];
    s = s + lanes[3];
    s = s + lanes[4];
    s = s + lanes[5];
    s = s + lanes[6];
    s = s + lanes[7];
    return s;
}

// Computes y[0..15] = relu(W_self * x_self + W_msg * x_msg + b)
// For D = 12 (8 + 4 tail) or D = 16 (8 + 8)
void layer1_step_scalar(const float* w_self,
                        const float* w_msg,
                        const float* b,
                        const float* x_self,
                        const float* x_msg,
                        float* y_out) noexcept {
    for (uint32_t o = 0; o < 16; ++o) {
        const float* ws = w_self + o * 12;
        const float* wm = w_msg + o * 12;
        float lanes[8];
        for (uint32_t k = 0; k < 8; ++k) {
            lanes[k] = (ws[k] * x_self[k]) + (wm[k] * x_msg[k]);
        }
        float acc = reduce8_exact(lanes);
        for (uint32_t k = 8; k < 12; ++k) {
            acc = acc + ((ws[k] * x_self[k]) + (wm[k] * x_msg[k]));
        }
        acc = acc + b[o];
        y_out[o] = (acc > 0.0f) ? acc : 0.0f;
    }
}

CYBER_BIV_AVX2 void layer1_step_avx2(const float* w_self,
                      const float* w_msg,
                      const float* b,
                      const float* x_self,
                      const float* x_msg,
                      float* y_out) noexcept {
    if (!avx2_ok()) {
        layer1_step_scalar(w_self, w_msg, b, x_self, x_msg, y_out);
        return;
    }
    const __m256 vxs = _mm256_loadu_ps(x_self);
    const __m256 vxm = _mm256_loadu_ps(x_msg);
    alignas(32) float lanes[8];

    for (uint32_t o = 0; o < 16; ++o) {
        const float* ws = w_self + o * 12;
        const float* wm = w_msg + o * 12;
        __m256 p1 = _mm256_mul_ps(_mm256_loadu_ps(ws), vxs);
        __m256 p2 = _mm256_mul_ps(_mm256_loadu_ps(wm), vxm);
        __m256 sum = _mm256_add_ps(p1, p2);
        _mm256_store_ps(lanes, sum);
        float acc = reduce8_exact(lanes);
        for (uint32_t k = 8; k < 12; ++k) {
            acc = acc + ((ws[k] * x_self[k]) + (wm[k] * x_msg[k]));
        }
        acc = acc + b[o];
        y_out[o] = (acc > 0.0f) ? acc : 0.0f;
    }
}

void layer2_step_scalar(const float* w_self,
                        const float* w_msg,
                        const float* b,
                        const float* h_self,
                        const float* h_msg,
                        float* y_out) noexcept {
    for (uint32_t o = 0; o < 16; ++o) {
        const float* ws = w_self + o * 16;
        const float* wm = w_msg + o * 16;
        float lanes[8];
        for (uint32_t k = 0; k < 8; ++k) {
            float lo = (ws[k] * h_self[k]) + (wm[k] * h_msg[k]);
            float hi = (ws[k + 8] * h_self[k + 8]) + (wm[k + 8] * h_msg[k + 8]);
            lanes[k] = lo + hi;
        }
        float acc = reduce8_exact(lanes) + b[o] + h_self[o]; // residual connection
        y_out[o] = (acc > 0.0f) ? acc : 0.0f;
    }
}

CYBER_BIV_AVX2 void layer2_step_avx2(const float* w_self,
                      const float* w_msg,
                      const float* b,
                      const float* h_self,
                      const float* h_msg,
                      float* y_out) noexcept {
    if (!avx2_ok()) {
        layer2_step_scalar(w_self, w_msg, b, h_self, h_msg, y_out);
        return;
    }
    const __m256 vhs0 = _mm256_loadu_ps(h_self);
    const __m256 vhs1 = _mm256_loadu_ps(h_self + 8);
    const __m256 vhm0 = _mm256_loadu_ps(h_msg);
    const __m256 vhm1 = _mm256_loadu_ps(h_msg + 8);
    alignas(32) float lanes[8];

    for (uint32_t o = 0; o < 16; ++o) {
        const float* ws = w_self + o * 16;
        const float* wm = w_msg + o * 16;
        __m256 lo = _mm256_add_ps(_mm256_mul_ps(_mm256_loadu_ps(ws), vhs0),
                                  _mm256_mul_ps(_mm256_loadu_ps(wm), vhm0));
        __m256 hi = _mm256_add_ps(_mm256_mul_ps(_mm256_loadu_ps(ws + 8), vhs1),
                                  _mm256_mul_ps(_mm256_loadu_ps(wm + 8), vhm1));
        _mm256_store_ps(lanes, _mm256_add_ps(lo, hi));
        float acc = reduce8_exact(lanes) + b[o] + h_self[o];
        y_out[o] = (acc > 0.0f) ? acc : 0.0f;
    }
}

float dot16_scalar(const float* a, const float* b) noexcept {
    float lanes[8];
    for (uint32_t k = 0; k < 8; ++k) {
        lanes[k] = (a[k] * b[k]) + (a[k + 8] * b[k + 8]);
    }
    return reduce8_exact(lanes);
}

CYBER_BIV_AVX2 float dot16_avx2(const float* a, const float* b) noexcept {
    if (!avx2_ok()) return dot16_scalar(a, b);
    alignas(32) float lanes[8];
    __m256 lo = _mm256_mul_ps(_mm256_loadu_ps(a), _mm256_loadu_ps(b));
    __m256 hi = _mm256_mul_ps(_mm256_loadu_ps(a + 8), _mm256_loadu_ps(b + 8));
    _mm256_store_ps(lanes, _mm256_add_ps(lo, hi));
    return reduce8_exact(lanes);
}

} // namespace

/* ============================================================================
 * 1. Exact 66-Plane Wedge Product & Bivector Norm (AVX2 + Scalar Twin)
 * ========================================================================== */

Bivector66 wedge_scalar(const State12D& u, const State12D& v) noexcept {
    Bivector66 out{};
    for (uint32_t p = 0; p < kBivectorPlanes; ++p) {
        const uint8_t i = kPlanes[p].i;
        const uint8_t j = kPlanes[p].j;
        out.b[p] = (u.v[i] * v.v[j]) - (u.v[j] * v.v[i]);
    }
    return out;
}

CYBER_BIV_AVX2 Bivector66 wedge_avx2(const State12D& u, const State12D& v) noexcept {
    if (!avx2_ok()) return wedge_scalar(u, v);
    Bivector66 out{};
    // 64 lanes in 8 AVX2 batches of 8 floats (no FMA -> 0 ULP parity with scalar)
    for (uint32_t p = 0; p < 64; p += 8) {
        __m256 vui = _mm256_setr_ps(
            u.v[kPlanes[p + 0].i], u.v[kPlanes[p + 1].i], u.v[kPlanes[p + 2].i], u.v[kPlanes[p + 3].i],
            u.v[kPlanes[p + 4].i], u.v[kPlanes[p + 5].i], u.v[kPlanes[p + 6].i], u.v[kPlanes[p + 7].i]);
        __m256 vvj = _mm256_setr_ps(
            v.v[kPlanes[p + 0].j], v.v[kPlanes[p + 1].j], v.v[kPlanes[p + 2].j], v.v[kPlanes[p + 3].j],
            v.v[kPlanes[p + 4].j], v.v[kPlanes[p + 5].j], v.v[kPlanes[p + 6].j], v.v[kPlanes[p + 7].j]);
        __m256 vuj = _mm256_setr_ps(
            u.v[kPlanes[p + 0].j], u.v[kPlanes[p + 1].j], u.v[kPlanes[p + 2].j], u.v[kPlanes[p + 3].j],
            u.v[kPlanes[p + 4].j], u.v[kPlanes[p + 5].j], u.v[kPlanes[p + 6].j], u.v[kPlanes[p + 7].j]);
        __m256 vvi = _mm256_setr_ps(
            v.v[kPlanes[p + 0].i], v.v[kPlanes[p + 1].i], v.v[kPlanes[p + 2].i], v.v[kPlanes[p + 3].i],
            v.v[kPlanes[p + 4].i], v.v[kPlanes[p + 5].i], v.v[kPlanes[p + 6].i], v.v[kPlanes[p + 7].i]);

        __m256 diff = _mm256_sub_ps(_mm256_mul_ps(vui, vvj), _mm256_mul_ps(vuj, vvi));
        _mm256_storeu_ps(&out.b[p], diff);
    }
    // Tail 2 planes (64, 65)
    for (uint32_t p = 64; p < kBivectorPlanes; ++p) {
        const uint8_t i = kPlanes[p].i;
        const uint8_t j = kPlanes[p].j;
        out.b[p] = (u.v[i] * v.v[j]) - (u.v[j] * v.v[i]);
    }
    return out;
}

float bivector_norm_scalar(const Bivector66& bv) noexcept {
    float acc[8] = {0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f};
    for (uint32_t p = 0; p < 64; p += 8) {
        for (uint32_t k = 0; k < 8; ++k) {
            float x = bv.b[p + k];
            acc[k] = acc[k] + (x * x);
        }
    }
    float sum = reduce8_exact(acc);
    sum = sum + (bv.b[64] * bv.b[64]);
    sum = sum + (bv.b[65] * bv.b[65]);
    return std::sqrt(sum);
}

CYBER_BIV_AVX2 float bivector_norm_avx2(const Bivector66& bv) noexcept {
    if (!avx2_ok()) return bivector_norm_scalar(bv);
    __m256 vacc = _mm256_setzero_ps();
    for (uint32_t p = 0; p < 64; p += 8) {
        __m256 vx = _mm256_loadu_ps(&bv.b[p]);
        vacc = _mm256_add_ps(vacc, _mm256_mul_ps(vx, vx));
    }
    alignas(32) float acc[8];
    _mm256_store_ps(acc, vacc);
    float sum = reduce8_exact(acc);
    sum = sum + (bv.b[64] * bv.b[64]);
    sum = sum + (bv.b[65] * bv.b[65]);
    return std::sqrt(sum);
}

/* ============================================================================
 * 2. GraphCurvatureEngine: Forman-Ricci + 3-Hop Cycle Holonomy
 * ========================================================================== */

CurvatureReport GraphCurvatureEngine::analyze(const DeepSymbolGraph& graph,
                                              const std::vector<State12D>& states,
                                              bool use_avx2) {
    CurvatureReport rep;
    const size_t n = graph.nodes.size();
    const size_t m = graph.edges.size();
    if (n == 0 || m == 0) return rep;

    // Build deduplicated undirected neighbor sets & directed adjacency lists
    std::vector<std::vector<uint32_t>> undir_adj(n);
    std::vector<std::vector<std::pair<uint32_t, EdgeKind>>> dir_adj(n);

    for (const auto& e : graph.edges) {
        if (e.src >= n || e.dst >= n || e.src == e.dst) continue;
        undir_adj[e.src].push_back(e.dst);
        undir_adj[e.dst].push_back(e.src);
        dir_adj[e.src].push_back({e.dst, e.kind});
    }
    for (size_t i = 0; i < n; ++i) {
        auto& u = undir_adj[i];
        std::sort(u.begin(), u.end());
        u.erase(std::unique(u.begin(), u.end()), u.end());

        auto& d = dir_adj[i];
        std::sort(d.begin(), d.end(), [](const auto& a, const auto& b) {
            return a.first < b.first || (a.first == b.first && static_cast<uint8_t>(a.second) < static_cast<uint8_t>(b.second));
        });
        d.erase(std::unique(d.begin(), d.end(), [](const auto& a, const auto& b) {
            return a.first == b.first && a.second == b.second;
        }), d.end());
    }

    auto count_common_neighbors = [&](uint32_t u, uint32_t v) -> uint32_t {
        const auto& a = undir_adj[u];
        const auto& b = undir_adj[v];
        size_t ia = 0, ib = 0;
        uint32_t cnt = 0;
        while (ia < a.size() && ib < b.size()) {
            if (a[ia] == b[ib]) {
                ++cnt;
                ++ia;
                ++ib;
            } else if (a[ia] < b[ib]) {
                ++ia;
            } else {
                ++ib;
            }
        }
        return cnt;
    };

    rep.edge_curvatures.reserve(m);
    float sum_ricci = 0.0f;
    float min_ricci = 0.0f;
    bool first_edge = true;

    for (size_t ei = 0; ei < m; ++ei) {
        const auto& e = graph.edges[ei];
        if (e.src >= n || e.dst >= n) continue;

        uint32_t du = static_cast<uint32_t>(undir_adj[e.src].size());
        uint32_t dv = static_cast<uint32_t>(undir_adj[e.dst].size());
        uint32_t tri = (e.src == e.dst) ? 0u : count_common_neighbors(e.src, e.dst);

        // Augmented Forman-Ricci curvature: F(e) = 4 - deg(u) - deg(v) + 3 * triangles(e)
        float fr = 4.0f - static_cast<float>(du) - static_cast<float>(dv) + 3.0f * static_cast<float>(tri);

        float shear = 0.0f;
        if (e.src < states.size() && e.dst < states.size()) {
            Bivector66 bv = use_avx2 ? wedge_avx2(states[e.src], states[e.dst])
                                     : wedge_scalar(states[e.src], states[e.dst]);
            shear = use_avx2 ? bivector_norm_avx2(bv) : bivector_norm_scalar(bv);
        }

        EdgeCurvature ec;
        ec.edge_index = static_cast<uint32_t>(ei);
        ec.src = e.src;
        ec.dst = e.dst;
        ec.kind = e.kind;
        ec.forman_ricci = fr;
        ec.bivector_shear = shear;
        rep.edge_curvatures.push_back(ec);

        if (first_edge || fr < min_ricci) {
            min_ricci = fr;
            first_edge = false;
        }
        sum_ricci += fr;

        if (fr < 0.0f) {
            rep.bottleneck_edges.push_back(static_cast<uint32_t>(ei));
        }
    }

    if (!rep.edge_curvatures.empty()) {
        rep.min_forman_ricci = min_ricci;
        rep.mean_forman_ricci = sum_ricci / static_cast<float>(rep.edge_curvatures.size());
    }

    // Sort bottleneck edges by most negative Forman-Ricci curvature first
    std::sort(rep.bottleneck_edges.begin(), rep.bottleneck_edges.end(),
              [&](uint32_t a, uint32_t b) {
                  // Map edge_index to position (or compare directly)
                  float fa = 0.0f, fb = 0.0f;
                  for (const auto& ec : rep.edge_curvatures) {
                      if (ec.edge_index == a) { fa = ec.forman_ricci; break; }
                  }
                  for (const auto& ec : rep.edge_curvatures) {
                      if (ec.edge_index == b) { fb = ec.forman_ricci; break; }
                  }
                  if (fa != fb) return fa < fb;
                  return a < b;
              });

    // Helper: fast check if directed edge u -> v exists
    auto has_dir_edge = [&](uint32_t u, uint32_t v) -> bool {
        const auto& d = dir_adj[u];
        auto it = std::lower_bound(d.begin(), d.end(), v,
                                   [](const auto& p, uint32_t val) { return p.first < val; });
        return it != d.end() && it->first == v;
    };

    // Detect directed 3-hop cycles `a -> b -> c -> a` (with canonical min-node a)
    // Cap at 512 cycles for bounded runtime on very large graphs
    constexpr size_t kMaxCycles = 512;
    for (uint32_t a = 0; a < n && rep.cycles.size() < kMaxCycles; ++a) {
        for (const auto& [b, k_ab] : dir_adj[a]) {
            if (b <= a) continue;
            for (const auto& [c, k_bc] : dir_adj[b]) {
                if (c <= a || c == b) continue;
                if (has_dir_edge(c, a)) {
                    // Directed 3-cycle a -> b -> c -> a found!
                    Bivector66 h{};
                    if (a < states.size() && b < states.size() && c < states.size()) {
                        Bivector66 ab = use_avx2 ? wedge_avx2(states[a], states[b]) : wedge_scalar(states[a], states[b]);
                        Bivector66 bc = use_avx2 ? wedge_avx2(states[b], states[c]) : wedge_scalar(states[b], states[c]);
                        Bivector66 ca = use_avx2 ? wedge_avx2(states[c], states[a]) : wedge_scalar(states[c], states[a]);
                        for (uint32_t p = 0; p < kBivectorPlanes; ++p) {
                            h.b[p] = (ab.b[p] + bc.b[p]) + ca.b[p];
                        }
                    }
                    float hnorm = use_avx2 ? bivector_norm_avx2(h) : bivector_norm_scalar(h);
                    EdgeKind dom = (k_ab == EdgeKind::Includes || k_bc == EdgeKind::Includes)
                                       ? EdgeKind::Includes
                                       : k_ab;
                    rep.cycles.push_back({{a, b, c}, hnorm, true, dom});
                    rep.directed_cycle_count++;
                    if (rep.cycles.size() >= kMaxCycles) break;
                }
            }
            if (rep.cycles.size() >= kMaxCycles) break;
        }
    }

    return rep;
}

/* ============================================================================
 * 3. HpcMetaGnnScorer: 12D Feature Extraction + 2-Layer AVX2/Scalar GNN
 * ========================================================================== */

HpcMetaGnnScorer::HpcMetaGnnScorer(uint64_t seed) {
    uint64_t rng = seed;
    const float s1 = 0.25f;
    const float s2 = 0.20f;
    for (auto& w : w1_self_) w = rand_sym_float(rng, s1);
    for (auto& w : w1_msg_)  w = rand_sym_float(rng, s1);
    for (auto& b : b1_)      b = rand_sym_float(rng, 0.05f);

    for (auto& w : w2_self_) w = rand_sym_float(rng, s2);
    for (auto& w : w2_msg_)  w = rand_sym_float(rng, s2);
    for (auto& b : b2_)      b = rand_sym_float(rng, 0.05f);

    for (auto& w : w_roi_)   w = rand_sym_float(rng, 0.30f);
    for (auto& w : w_risk_)  w = rand_sym_float(rng, 0.30f);
    b_roi_  = -0.10f;
    b_risk_ = -0.15f;
}

std::vector<State12D> HpcMetaGnnScorer::extract_node_states(
    const DeepSymbolGraph& graph,
    const LiveProcTelemetry* proc) {
    const size_t n = graph.nodes.size();
    std::vector<State12D> states(n);
    if (n == 0) return states;

    // Precompute degree & antipattern counts per node
    std::vector<uint32_t> deg(n, 0);
    for (const auto& e : graph.edges) {
        if (e.src < n) deg[e.src]++;
        if (e.dst < n) deg[e.dst]++;
    }

    std::vector<uint32_t> ap_count(n, 0);
    for (const auto& ap : graph.antipatterns) {
        if (ap.symbol_id < n) ap_count[ap.symbol_id]++;
    }

    float proc_mem_bias = 0.0f;
    float proc_io_bias = 0.0f;
    if (proc != nullptr) {
        if (proc->smaps_ok && proc->rss_kb > 0) {
            proc_mem_bias = sat01(static_cast<float>(proc->private_dirty_kb) /
                                  static_cast<float>(proc->rss_kb + 1u));
        }
        if (proc->io_ok) {
            proc_io_bias = sat01(static_cast<float>(proc->syscr + proc->syscw) / 10000.0f);
        }
    }

    for (size_t i = 0; i < n; ++i) {
        const auto& nd = graph.nodes[i];
        State12D s{};

        // 0: ComputeIntensity
        float comp_raw = static_cast<float>(nd.fn.max_loop_depth) * 0.45f +
                         static_cast<float>(nd.avx2_fma_insn_count + nd.scalar_insn_count) / 400.0f +
                         static_cast<float>(nd.fn.branch_count) * 0.05f;
        s[ComputeIntensity] = sat01(comp_raw);

        // 1: MemBwPressure
        float mem_raw = static_cast<float>(nd.layout.cache_line_span) * 0.25f +
                        static_cast<float>(nd.fn.estimated_stack_bytes) / 4096.0f +
                        static_cast<float>(nd.fn.pointer_chase_count) * 0.40f +
                        0.10f * proc_mem_bias;
        s[MemBwPressure] = sat01(mem_raw);

        // 2: CacheStraddleRisk
        float pad_ratio = (nd.layout.total_size_bytes > 0)
            ? static_cast<float>(nd.layout.internal_padding_bytes + nd.layout.tail_padding_bytes) /
              static_cast<float>(nd.layout.total_size_bytes)
            : 0.0f;
        float straddle_raw = static_cast<float>(nd.layout.straddle_field_count) * 0.90f +
                             (nd.layout.has_false_sharing_risk ? 1.20f : 0.0f) +
                             pad_ratio * 0.50f;
        s[CacheStraddleRisk] = sat01(straddle_raw);

        // 3: IoSyscallDensity
        float io_raw = static_cast<float>(nd.fn.loop_io_syscall_count) * 1.10f +
                       static_cast<float>(nd.fn.loop_lock_count) * 0.65f +
                       0.05f * proc_io_bias;
        s[IoSyscallDensity] = sat01(io_raw);

        // 4: AllocChurn
        float alloc_raw = static_cast<float>(nd.fn.loop_alloc_count) * 1.10f +
                          static_cast<float>(nd.fn.pointer_chase_count) * 0.35f;
        s[AllocChurn] = sat01(alloc_raw);

        // 5: VecCoverage
        if (nd.avx2_fma_insn_count + nd.scalar_insn_count > 0) {
            s[VecCoverage] = nd.simd_utilization_ratio;
        } else if (nd.vec_optimized_count + nd.vec_missed_count > 0) {
            s[VecCoverage] = static_cast<float>(nd.vec_optimized_count) /
                             static_cast<float>(nd.vec_optimized_count + nd.vec_missed_count);
        } else {
            s[VecCoverage] = 0.0f;
        }

        // 6: BranchEntropy
        s[BranchEntropy] = sat01(static_cast<float>(nd.fn.branch_count) * 0.12f +
                                 static_cast<float>(nd.indirect_branch_count) * 0.30f);

        // 7: IncludeFanout
        s[IncludeFanout] = std::max(nd.header_bloat_score,
                                    sat01(static_cast<float>(nd.include_fanout) * 0.10f));

        // 8: CouplingCentrality
        s[CouplingCentrality] = sat01(static_cast<float>(deg[i]) * 0.12f);

        // 9: DefectDensity
        float def_raw = static_cast<float>(ap_count[i]) * 0.85f +
                        static_cast<float>(nd.vec_missed_count) * 0.35f;
        s[DefectDensity] = sat01(def_raw);

        // 10: AuthorityDistance
        switch (nd.kind) {
            case SymbolKind::Header:
            case SymbolKind::Struct:
            case SymbolKind::Class:
                s[AuthorityDistance] = 0.20f;
                break;
            case SymbolKind::Method:
            case SymbolKind::Function:
                s[AuthorityDistance] = 0.50f;
                break;
            default:
                s[AuthorityDistance] = 0.75f;
                break;
        }

        // 11: Staleness (lower when backed by real compiler/ELF telemetry)
        bool has_live_bin = (nd.elf_size_bytes > 0) || (nd.vec_optimized_count + nd.vec_missed_count > 0);
        s[Staleness] = has_live_bin ? 0.10f : 0.40f;

        states[i] = s;
    }
    return states;
}

HpcGnnReport HpcMetaGnnScorer::score_avx2(const DeepSymbolGraph& graph,
                                          const LiveProcTelemetry* proc) const {
    return score_impl(graph, proc, /*use_avx2=*/true);
}

HpcGnnReport HpcMetaGnnScorer::score_scalar(const DeepSymbolGraph& graph,
                                            const LiveProcTelemetry* proc) const {
    return score_impl(graph, proc, /*use_avx2=*/false);
}

HpcGnnReport HpcMetaGnnScorer::score_impl(const DeepSymbolGraph& graph,
                                          const LiveProcTelemetry* proc,
                                          bool use_avx2) const {
    HpcGnnReport rep;
    const size_t n = graph.nodes.size();
    if (n == 0) return rep;

    rep.node_states = extract_node_states(graph, proc);
    rep.curvature = GraphCurvatureEngine::analyze(graph, rep.node_states, use_avx2);

    // Build weighted undirected adjacency using bivector shear & Forman-Ricci curvature
    struct WEdge {
        uint32_t neighbor;
        float    weight;
        float    ricci;
        float    shear;
    };
    std::vector<std::vector<WEdge>> adj(n);
    std::vector<float> sum_curv(n, 0.0f);
    std::vector<uint32_t> cnt_curv(n, 0);
    std::vector<float> max_shear(n, 0.0f);

    for (const auto& ec : rep.curvature.edge_curvatures) {
        if (ec.src >= n || ec.dst >= n) continue;
        float neg_curv_boost = (ec.forman_ricci < 0.0f) ? (-ec.forman_ricci * 0.05f) : 0.0f;
        float w = 1.0f + (0.5f * ec.bivector_shear) + neg_curv_boost;
        adj[ec.src].push_back({ec.dst, w, ec.forman_ricci, ec.bivector_shear});
        if (ec.src != ec.dst) {
            adj[ec.dst].push_back({ec.src, w, ec.forman_ricci, ec.bivector_shear});
        }
        sum_curv[ec.src] += ec.forman_ricci;
        cnt_curv[ec.src]++;
        if (ec.bivector_shear > max_shear[ec.src]) max_shear[ec.src] = ec.bivector_shear;
        if (ec.src != ec.dst) {
            sum_curv[ec.dst] += ec.forman_ricci;
            cnt_curv[ec.dst]++;
            if (ec.bivector_shear > max_shear[ec.dst]) max_shear[ec.dst] = ec.bivector_shear;
        }
    }

    // Layer 1: 12D -> 16D message passing
    std::vector<std::array<float, kHiddenDim>> h1(n);
    for (size_t u = 0; u < n; ++u) {
        alignas(32) float msg[kStateDim] = {};
        float wsum = 0.0f;
        for (const auto& we : adj[u]) {
            wsum += we.weight;
            const auto& ns = rep.node_states[we.neighbor].v;
            for (uint32_t d = 0; d < kStateDim; ++d) {
                msg[d] = msg[d] + (we.weight * ns[d]);
            }
        }
        if (wsum > 0.0f) {
            float inv = 1.0f / wsum;
            for (uint32_t d = 0; d < kStateDim; ++d) msg[d] = msg[d] * inv;
        }

        if (use_avx2) {
            layer1_step_avx2(w1_self_.data(), w1_msg_.data(), b1_.data(),
                             rep.node_states[u].v.data(), msg, h1[u].data());
        } else {
            layer1_step_scalar(w1_self_.data(), w1_msg_.data(), b1_.data(),
                               rep.node_states[u].v.data(), msg, h1[u].data());
        }
    }

    // Layer 2: 16D -> 16D message passing with residual
    std::vector<std::array<float, kHiddenDim>> h2(n);
    for (size_t u = 0; u < n; ++u) {
        alignas(32) float msg[kHiddenDim] = {};
        float wsum = 0.0f;
        for (const auto& we : adj[u]) {
            wsum += we.weight;
            const auto& nh = h1[we.neighbor];
            for (uint32_t d = 0; d < kHiddenDim; ++d) {
                msg[d] = msg[d] + (we.weight * nh[d]);
            }
        }
        if (wsum > 0.0f) {
            float inv = 1.0f / wsum;
            for (uint32_t d = 0; d < kHiddenDim; ++d) msg[d] = msg[d] * inv;
        }

        if (use_avx2) {
            layer2_step_avx2(w2_self_.data(), w2_msg_.data(), b2_.data(),
                             h1[u].data(), msg, h2[u].data());
        } else {
            layer2_step_scalar(w2_self_.data(), w2_msg_.data(), b2_.data(),
                               h1[u].data(), msg, h2[u].data());
        }
    }

    // Readout per-symbol hpc_opt_roi and io_mem_risk strictly in (0, 1)
    rep.scores.reserve(n);
    for (size_t u = 0; u < n; ++u) {
        const auto& s = rep.node_states[u];
        float gnn_roi = (use_avx2 ? dot16_avx2(w_roi_.data(), h2[u].data())
                                  : dot16_scalar(w_roi_.data(), h2[u].data())) + b_roi_;
        float gnn_risk = (use_avx2 ? dot16_avx2(w_risk_.data(), h2[u].data())
                                   : dot16_scalar(w_risk_.data(), h2[u].data())) + b_risk_;

        // Combine GNN structural signal with grounded 12D HPC/Mem/IO signals
        float roi_logit = 0.35f * gnn_roi +
                          1.40f * s[DefectDensity] +
                          1.10f * s[CacheStraddleRisk] +
                          0.90f * s[AllocChurn] +
                          0.80f * s[IoSyscallDensity] +
                          0.60f * s[ComputeIntensity] * (1.0f - s[VecCoverage]) +
                          0.35f * s[IncludeFanout] - 0.85f;

        float risk_logit = 0.35f * gnn_risk +
                           1.50f * s[IoSyscallDensity] +
                           1.40f * s[AllocChurn] +
                           1.20f * s[CacheStraddleRisk] +
                           0.70f * s[MemBwPressure] - 0.90f;

        SymbolHpcScore sc;
        sc.node_id = static_cast<uint32_t>(u);
        sc.qname = graph.nodes[u].qname;
        sc.file_path = graph.nodes[u].file_path;
        sc.line = graph.nodes[u].start_line;
        sc.hpc_opt_roi = squash01(roi_logit);
        sc.io_mem_risk = squash01(risk_logit);
        sc.mean_incident_curvature = (cnt_curv[u] > 0)
            ? (sum_curv[u] / static_cast<float>(cnt_curv[u]))
            : 0.0f;
        sc.max_bivector_shear = max_shear[u];
        sc.state = s;
        rep.scores.push_back(std::move(sc));
    }

    // Emit ranked HpcFindings from anti-patterns, compiler/ELF telemetry, bottlenecks, and cycles
    for (const auto& ap : graph.antipatterns) {
        Severity sev = Severity::Medium;
        switch (ap.kind) {
            case AntiPatternKind::LoopHeapAlloc:
            case AntiPatternKind::LoopSyscallIo:
            case AntiPatternKind::LoopLockAcquire:
            case AntiPatternKind::FalseSharingRisk:
                sev = Severity::Critical;
                break;
            case AntiPatternKind::CacheLineStraddle:
            case AntiPatternKind::LoopUnreservedGrow:
            case AntiPatternKind::LoopStringConcat:
            case AntiPatternKind::LargeStackFrame:
                sev = Severity::High;
                break;
            case AntiPatternKind::PointerChaseAos:
                sev = Severity::Medium;
                break;
        }
        float roi = (ap.symbol_id < rep.scores.size()) ? rep.scores[ap.symbol_id].hpc_opt_roi : 0.7f;
        rep.findings.push_back({
            ap.file_path,
            ap.symbol_qname,
            ap.line,
            std::string(antipattern_kind_name(ap.kind)),
            sev,
            roi,
            ap.detail
        });
    }

    for (size_t u = 0; u < n; ++u) {
        const auto& nd = graph.nodes[u];
        const auto& sc = rep.scores[u];

        if (nd.vec_missed_count > 0) {
            rep.findings.push_back({
                nd.file_path,
                nd.qname,
                nd.start_line,
                "missed_vectorization",
                (nd.vec_missed_count >= 3) ? Severity::High : Severity::Medium,
                sc.hpc_opt_roi,
                "g++ -fopt-info reported " + std::to_string(nd.vec_missed_count) +
                    " missed vectorization site(s) vs " + std::to_string(nd.vec_optimized_count) + " optimized"
            });
        }

        if (nd.fn.max_loop_depth > 0 && nd.elf_size_bytes >= 128 && nd.simd_utilization_ratio < 0.05f) {
            rep.findings.push_back({
                nd.file_path,
                nd.qname,
                nd.start_line,
                "low_simd_utilization",
                Severity::Medium,
                sc.hpc_opt_roi,
                "ELF symbol size " + std::to_string(nd.elf_size_bytes) + "B with loop depth " +
                    std::to_string(nd.fn.max_loop_depth) + " has " +
                    std::to_string(nd.avx2_fma_insn_count) + " AVX2/FMA vs " +
                    std::to_string(nd.scalar_insn_count) + " scalar insns"
            });
        }

        if ((nd.kind == SymbolKind::Header || nd.kind == SymbolKind::File) &&
            nd.header_bloat_score >= 0.45f) {
            rep.findings.push_back({
                nd.file_path,
                nd.qname,
                nd.start_line,
                "include_bloat",
                Severity::Low,
                sc.hpc_opt_roi,
                "transitive include fan-out = " + std::to_string(nd.include_fanout) +
                    ", header_bloat_score = " + std::to_string(nd.header_bloat_score)
            });
        }
    }

    // Top negative-curvature structural bottlenecks (up to 5)
    size_t bn_limit = std::min<size_t>(rep.curvature.bottleneck_edges.size(), 5);
    for (size_t k = 0; k < bn_limit; ++k) {
        uint32_t ei = rep.curvature.bottleneck_edges[k];
        if (ei >= graph.edges.size()) continue;
        const auto& e = graph.edges[ei];
        float fr = 0.0f;
        float shear = 0.0f;
        for (const auto& ec : rep.curvature.edge_curvatures) {
            if (ec.edge_index == ei) {
                fr = ec.forman_ricci;
                shear = ec.bivector_shear;
                break;
            }
        }
        if (fr <= -6.0f) {
            rep.findings.push_back({
                graph.nodes[e.src].file_path,
                graph.nodes[e.src].qname + " -> " + graph.nodes[e.dst].qname,
                e.line,
                "structural_bottleneck",
                (fr <= -15.0f) ? Severity::High : Severity::Medium,
                rep.scores[e.src].hpc_opt_roi,
                "Forman-Ricci curvature = " + std::to_string(fr) +
                    ", 66-plane bivector shear = " + std::to_string(shear)
            });
        }
    }

    // Directed 3-hop circular feedback loops
    for (const auto& cyc : rep.curvature.cycles) {
        if (!cyc.is_directed_cycle) continue;
        uint32_t a = cyc.nodes[0];
        uint32_t b = cyc.nodes[1];
        uint32_t c = cyc.nodes[2];
        if (a >= n || b >= n || c >= n) continue;
        rep.findings.push_back({
            graph.nodes[a].file_path,
            graph.nodes[a].qname + " -> " + graph.nodes[b].qname + " -> " + graph.nodes[c].qname,
            graph.nodes[a].start_line,
            "cyclic_feedback_loop",
            (cyc.dominant_kind == EdgeKind::Includes) ? Severity::High : Severity::Medium,
            rep.scores[a].hpc_opt_roi,
            "3-hop directed cycle holonomy norm = " + std::to_string(cyc.holonomy_norm)
        });
    }

    // Deterministic ranking: severity desc, roi desc, file asc, line asc
    std::sort(rep.findings.begin(), rep.findings.end(),
              [](const HpcFinding& a, const HpcFinding& b) {
                  if (a.severity != b.severity) {
                      return static_cast<uint8_t>(a.severity) > static_cast<uint8_t>(b.severity);
                  }
                  if (a.roi != b.roi) return a.roi > b.roi;
                  if (a.file_path != b.file_path) return a.file_path < b.file_path;
                  return a.line < b.line;
              });

    return rep;
}

} // namespace cyber::hpc

/* ============================================================================
 * Plan 30 §9.3.2 / Plan 13 §10-§11 · 12-D mathematical invariant layer.
 *
 * Dense double-precision helpers the Q16 66-plane algebra does not carry:
 * the full 12x12 matrix view of a Bivector12, the SO(12) rotor exponential,
 * the Riemann-like tensor of a metric supplied with its first and second
 * derivatives, and the sectional curvature.
 *
 * Everything here is a classical mathematical invariant of a chosen metric on
 * the 12-axis state space. The 12 axes are independent state variables, NOT
 * spacetime coordinates, and a nonzero Riemann component is a path-dependence
 * diagnostic, never gravity (plans/recon/DIMENSIONALITY.md, AGENTS.md §7).
 *
 * The entry points live in cyber::substrate::detail with external linkage -
 * the same convention substrate12d.cpp uses for the rotor/metrology kernels -
 * so this lane does not change the public header. The double geometry path is
 * deliberately scalar: it is a verification path, not a hot production loop.
 * ========================================================================== */
namespace cyber::substrate::detail {

namespace {

inline constexpr uint32_t dense_index(uint32_t i, uint32_t j) noexcept { return i * kAxes + j; }

/* Deterministic RNG for the synthetic-metric generator (own copy: the
 * splitmix64 in cyber::hpc's anonymous namespace is a different TU entity). */
inline uint64_t detail_splitmix64(uint64_t& state) noexcept {
    uint64_t z = (state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

inline double detail_uniform(uint64_t& state, double lo, double hi) noexcept {
    const uint64_t u = detail_splitmix64(state) >> 11; // 53 mantissa bits
    const double t = static_cast<double>(u) * (1.0 / 9007199254740992.0); // [0,1)
    return lo + (hi - lo) * t;
}

/* C = A * B for 12x12 row-major matrices. C must not alias A or B. */
void mat12_mul(const double A[kGen2Slots], const double B[kGen2Slots], double C[kGen2Slots]) noexcept {
    for (uint32_t i = 0; i < kAxes; ++i) {
        for (uint32_t j = 0; j < kAxes; ++j) {
            double acc = 0.0;
            for (uint32_t k = 0; k < kAxes; ++k) acc += A[dense_index(i, k)] * B[dense_index(k, j)];
            C[dense_index(i, j)] = acc;
        }
    }
}

/* Gauss-Jordan inverse with partial pivoting. Returns false on a singular
 * matrix (the caller then reports NODATA rather than a fabricated number). */
bool invert12(const double g[kGen2Slots], double inv[kGen2Slots]) noexcept {
    double a[kAxes][2 * kAxes];
    for (uint32_t i = 0; i < kAxes; ++i) {
        for (uint32_t j = 0; j < kAxes; ++j) a[i][j] = g[dense_index(i, j)];
        for (uint32_t j = 0; j < kAxes; ++j) a[i][kAxes + j] = (i == j) ? 1.0 : 0.0;
    }
    for (uint32_t col = 0; col < kAxes; ++col) {
        uint32_t piv = col;
        double best = std::abs(a[col][col]);
        for (uint32_t r = col + 1; r < kAxes; ++r) {
            const double v = std::abs(a[r][col]);
            if (v > best) { best = v; piv = r; }
        }
        if (!(best > 1e-12)) return false;
        if (piv != col) {
            for (uint32_t c = 0; c < 2 * kAxes; ++c) std::swap(a[col][c], a[piv][c]);
        }
        const double d = a[col][col];
        for (uint32_t c = 0; c < 2 * kAxes; ++c) a[col][c] /= d;
        for (uint32_t r = 0; r < kAxes; ++r) {
            if (r == col) continue;
            const double f = a[r][col];
            if (f == 0.0) continue;
            for (uint32_t c = 0; c < 2 * kAxes; ++c) a[r][c] -= f * a[col][c];
        }
    }
    for (uint32_t i = 0; i < kAxes; ++i) {
        for (uint32_t j = 0; j < kAxes; ++j) inv[dense_index(i, j)] = a[i][kAxes + j];
    }
    return true;
}

} // namespace

/* Full 12x12 matrix of a Bivector12 in its Q16 integer units:
 * out[i*12+j] = B.at(i,j), so out is exactly antisymmetric by construction. */
void bivector12_dense(const Bivector12& B, double out[kGen2Slots]) noexcept {
    for (uint32_t i = 0; i < kAxes; ++i) {
        for (uint32_t j = 0; j < kAxes; ++j) out[dense_index(i, j)] = static_cast<double>(B.at(i, j));
    }
}

/* Exact integer bilinear form u^T B v (Q16 B, raw integer vectors, int64). */
int64_t bivector12_bilinear(const Bivector12& B, const int32_t u[kAxes], const int32_t v[kAxes]) noexcept {
    int64_t acc = 0;
    for (uint32_t i = 0; i < kAxes; ++i) {
        int64_t row = 0;
        for (uint32_t j = 0; j < kAxes; ++j) {
            row += static_cast<int64_t>(B.at(i, j)) * static_cast<int64_t>(v[j]);
        }
        acc += static_cast<int64_t>(u[i]) * row;
    }
    return acc;
}

/* exp(A) for a 12x12 real matrix by scaling and squaring with a 20-term Taylor
 * series. Returns false if A is not finite or the result overflows to inf/nan
 * (typed absence instead of a silent number). */
bool matrix12_exp(const double A[kGen2Slots], double R[kGen2Slots]) noexcept {
    for (uint32_t p = 0; p < kGen2Slots; ++p) {
        if (!std::isfinite(A[p])) return false;
    }
    double anorm = 0.0;
    for (uint32_t i = 0; i < kAxes; ++i) {
        double row = 0.0;
        for (uint32_t j = 0; j < kAxes; ++j) row += std::abs(A[dense_index(i, j)]);
        if (row > anorm) anorm = row;
    }
    if (anorm > 1e6) return false;
    int s = 0;
    while (anorm > 0.5) { anorm *= 0.5; ++s; }
    const double scale = std::ldexp(1.0, -s);

    double As[kGen2Slots];
    for (uint32_t p = 0; p < kGen2Slots; ++p) As[p] = A[p] * scale;

    double term[kGen2Slots];
    double sum[kGen2Slots];
    for (uint32_t p = 0; p < kGen2Slots; ++p) { term[p] = 0.0; sum[p] = 0.0; }
    for (uint32_t i = 0; i < kAxes; ++i) { term[dense_index(i, i)] = 1.0; sum[dense_index(i, i)] = 1.0; }

    for (int n = 1; n <= 20; ++n) {
        double prod[kGen2Slots];
        mat12_mul(term, As, prod);
        const double inv_n = 1.0 / static_cast<double>(n);
        for (uint32_t p = 0; p < kGen2Slots; ++p) {
            term[p] = prod[p] * inv_n;
            sum[p] += term[p];
        }
    }
    for (int t = 0; t < s; ++t) {
        double sq[kGen2Slots];
        mat12_mul(sum, sum, sq);
        for (uint32_t p = 0; p < kGen2Slots; ++p) sum[p] = sq[p];
    }
    for (uint32_t p = 0; p < kGen2Slots; ++p) {
        if (!std::isfinite(sum[p])) return false;
        R[p] = sum[p];
    }
    return true;
}

/* exp(theta * B) for a Bivector12 B interpreted as a Q16 fixed-point angle
 * (one unit = 1/65536 radian) and a real angle scale theta in radians.
 * The dense Q16 matrix is converted to radians in double *before* the
 * exponential, so the result is an accurate SO(12) element for theta = O(1);
 * exponentiating the raw Q16 integers would need ~20 squarings and lose ~10
 * digits to round-off. */
bool bivector12_rotor_exp(const Bivector12& B, double theta, double R[kGen2Slots]) noexcept {
    double A[kGen2Slots];
    bivector12_dense(B, A);
    const double scale = theta / static_cast<double>(kOneQ16);
    for (uint32_t p = 0; p < kGen2Slots; ++p) A[p] *= scale;
    return matrix12_exp(A, R);
}

/* A metric and its exact first/second coordinate derivatives at one point. */
struct MetricJet12 {
    double g[kGen2Slots]{};                 // g_ij
    double dg[kAxes][kGen2Slots]{};         // dg[k][i*12+j] = d_k g_ij
    double d2g[kAxes][kAxes][kGen2Slots]{}; // d2g[k][l][i*12+j] = d_k d_l g_ij
};

/* Stereographic chart of the round 12-sphere of the given radius embedded in
 * R^13: g_ij(x) = lambda(x) delta_ij with lambda = 4 R^4 / (R^2 + |x|^2)^2.
 * The derivatives are the closed-form ones of lambda (no finite differences):
 *   d_i lambda     = -16 R^4 x_i / s^3
 *   d_i d_j lambda = -16 R^4 / s^3 delta_ij + 96 R^4 x_i x_j / s^4,  s = R^2+|x|^2. */
void sphere_metric12_jet(const double x[kAxes], double radius, MetricJet12& m) noexcept {
    const double R2 = radius * radius;
    const double R4 = R2 * R2;
    double r2 = 0.0;
    for (uint32_t k = 0; k < kAxes; ++k) r2 += x[k] * x[k];
    const double s = R2 + r2;
    const double s3 = s * s * s;
    const double s4 = s3 * s;
    const double lam = 4.0 * R4 / (s * s);

    double dlam[kAxes];
    for (uint32_t i = 0; i < kAxes; ++i) dlam[i] = -16.0 * R4 * x[i] / s3;

    for (uint32_t i = 0; i < kAxes; ++i) {
        for (uint32_t j = 0; j < kAxes; ++j) {
            const uint32_t p = dense_index(i, j);
            const double delta = (i == j) ? 1.0 : 0.0;
            m.g[p] = lam * delta;
            for (uint32_t k = 0; k < kAxes; ++k) m.dg[k][p] = dlam[k] * delta;
            for (uint32_t k = 0; k < kAxes; ++k) {
                for (uint32_t l = 0; l < kAxes; ++l) {
                    const double d2lam = -16.0 * R4 / s3 * ((k == l) ? 1.0 : 0.0) +
                                         96.0 * R4 * x[k] * x[l] / s4;
                    m.d2g[k][l][p] = d2lam * delta;
                }
            }
        }
    }
}

/* Random analytic metric at x, from the quadratic polynomial
 *   g_ij(x) = A_ij + B_ijk x_k + C_ijkl x_k x_l
 * with A symmetric and diagonally dominant (SPD at small x), B symmetric in
 * (i,j), C symmetric in (i,j) and (k,l). The jet is exact for that polynomial:
 *   dg[k] = B_k + 2 C_kl x_l,   d2g[k][l] = 2 C_kl. */
void random_metric12_jet(uint64_t& rng, const double x[kAxes], MetricJet12& m) noexcept {
    double A[kGen2Slots];
    double B[kAxes][kGen2Slots];
    double C[kAxes][kAxes][kGen2Slots];
    for (uint32_t i = 0; i < kAxes; ++i) {
        for (uint32_t j = i; j < kAxes; ++j) {
            const double a = 4.0 * ((i == j) ? 1.0 : 0.0) + detail_uniform(rng, -0.2, 0.2);
            A[dense_index(i, j)] = a;
            A[dense_index(j, i)] = a;
            for (uint32_t k = 0; k < kAxes; ++k) {
                const double b = detail_uniform(rng, -0.05, 0.05);
                B[k][dense_index(i, j)] = b;
                B[k][dense_index(j, i)] = b;
            }
            for (uint32_t k = 0; k < kAxes; ++k) {
                for (uint32_t l = k; l < kAxes; ++l) {
                    const double c = detail_uniform(rng, -0.02, 0.02);
                    C[k][l][dense_index(i, j)] = c;
                    C[k][l][dense_index(j, i)] = c;
                    C[l][k][dense_index(i, j)] = c;
                    C[l][k][dense_index(j, i)] = c;
                }
            }
        }
    }
    for (uint32_t i = 0; i < kAxes; ++i) {
        for (uint32_t j = 0; j < kAxes; ++j) {
            const uint32_t p = dense_index(i, j);
            double g = A[p];
            for (uint32_t k = 0; k < kAxes; ++k) g += B[k][p] * x[k];
            for (uint32_t k = 0; k < kAxes; ++k) {
                for (uint32_t l = 0; l < kAxes; ++l) g += C[k][l][p] * x[k] * x[l];
            }
            m.g[p] = g;
            for (uint32_t k = 0; k < kAxes; ++k) {
                double d = B[k][p];
                for (uint32_t l = 0; l < kAxes; ++l) d += (C[k][l][p] + C[l][k][p]) * x[l];
                m.dg[k][p] = d;
                for (uint32_t l = 0; l < kAxes; ++l) m.d2g[k][l][p] = C[k][l][p] + C[l][k][p];
            }
        }
    }
}

/* Riemann tensor from a metric jet:
 *   Gamma^i_jk    = 1/2 g^im (d_j g_km + d_k g_jm - d_m g_jk)
 *   R^i_jkl       = d_k Gamma^i_lj - d_l Gamma^i_kj + Gamma^i_km Gamma^m_lj
 *                                                     - Gamma^i_lm Gamma^m_kj
 *   R_ijkl        = g_im R^m_jkl        (fully lowered, stored [i][j][k][l])
 * This is the Levi-Civita (torsion-free) convention for which the round sphere
 * has positive sectional curvature +1/R^2. Returns false if g is singular. */
bool riemann12_from_jet(const MetricJet12& m, double R[kAxes][kAxes][kAxes][kAxes]) noexcept {
    double ginv[kGen2Slots];
    if (!invert12(m.g, ginv)) return false;

    double G[kAxes][kAxes][kAxes];          // G[i][j][k] = Gamma^i_jk
    for (uint32_t i = 0; i < kAxes; ++i) {
        for (uint32_t j = 0; j < kAxes; ++j) {
            for (uint32_t k = 0; k < kAxes; ++k) {
                double acc = 0.0;
                for (uint32_t mm = 0; mm < kAxes; ++mm) {
                    const double term = m.dg[j][dense_index(k, mm)] +
                                        m.dg[k][dense_index(j, mm)] -
                                        m.dg[mm][dense_index(j, k)];
                    acc += ginv[dense_index(i, mm)] * term;
                }
                G[i][j][k] = 0.5 * acc;
            }
        }
    }

    double dG[kAxes][kAxes][kAxes][kAxes]; // dG[d][i][j][k] = d_d Gamma^i_jk
    for (uint32_t d = 0; d < kAxes; ++d) {
        for (uint32_t i = 0; i < kAxes; ++i) {
            for (uint32_t j = 0; j < kAxes; ++j) {
                for (uint32_t k = 0; k < kAxes; ++k) {
                    double acc = 0.0;
                    for (uint32_t mm = 0; mm < kAxes; ++mm) {
                        double dginv = 0.0; // d_d g^im = -g^ia (d_d g_ab) g^bm
                        for (uint32_t a = 0; a < kAxes; ++a) {
                            for (uint32_t b = 0; b < kAxes; ++b) {
                                dginv -= ginv[dense_index(i, a)] *
                                         m.dg[d][dense_index(a, b)] *
                                         ginv[dense_index(b, mm)];
                            }
                        }
                        const double term = m.dg[j][dense_index(k, mm)] +
                                            m.dg[k][dense_index(j, mm)] -
                                            m.dg[mm][dense_index(j, k)];
                        const double dterm = m.d2g[d][j][dense_index(k, mm)] +
                                             m.d2g[d][k][dense_index(j, mm)] -
                                             m.d2g[d][mm][dense_index(j, k)];
                        acc += dginv * term + ginv[dense_index(i, mm)] * dterm;
                    }
                    dG[d][i][j][k] = 0.5 * acc;
                }
            }
        }
    }

    double Rup[kAxes][kAxes][kAxes][kAxes]; // R^i_jkl
    for (uint32_t i = 0; i < kAxes; ++i) {
        for (uint32_t j = 0; j < kAxes; ++j) {
            for (uint32_t k = 0; k < kAxes; ++k) {
                for (uint32_t l = 0; l < kAxes; ++l) {
                    double acc = dG[k][i][l][j] - dG[l][i][k][j];
                    for (uint32_t mm = 0; mm < kAxes; ++mm) {
                        acc += G[i][k][mm] * G[mm][l][j] - G[i][l][mm] * G[mm][k][j];
                    }
                    Rup[i][j][k][l] = acc;
                }
            }
        }
    }
    for (uint32_t i = 0; i < kAxes; ++i) {
        for (uint32_t j = 0; j < kAxes; ++j) {
            for (uint32_t k = 0; k < kAxes; ++k) {
                for (uint32_t l = 0; l < kAxes; ++l) {
                    double acc = 0.0;
                    for (uint32_t mm = 0; mm < kAxes; ++mm) {
                        acc += m.g[dense_index(i, mm)] * Rup[mm][j][k][l];
                    }
                    R[i][j][k][l] = acc;
                }
            }
        }
    }
    return true;
}

/* K(u,v) = R_ijkl u^i v^j u^k v^l / (|u|^2 |v|^2 - <u,v>^2) with the g-norms.
 * Returns false for a degenerate (linearly dependent or null) section, which
 * the caller must report as NODATA rather than as a curvature value. */
bool sectional_curvature12(const double R[kAxes][kAxes][kAxes][kAxes],
                           const double g[kGen2Slots],
                           const double u[kAxes], const double v[kAxes],
                           double& K) noexcept {
    double num = 0.0;
    for (uint32_t i = 0; i < kAxes; ++i) {
        for (uint32_t j = 0; j < kAxes; ++j) {
            for (uint32_t k = 0; k < kAxes; ++k) {
                for (uint32_t l = 0; l < kAxes; ++l) {
                    num += R[i][j][k][l] * u[i] * v[j] * u[k] * v[l];
                }
            }
        }
    }
    double uu = 0.0, vv = 0.0, uv = 0.0;
    for (uint32_t i = 0; i < kAxes; ++i) {
        for (uint32_t j = 0; j < kAxes; ++j) {
            const double gij = g[dense_index(i, j)];
            uu += gij * u[i] * u[j];
            vv += gij * v[i] * v[j];
            uv += gij * u[i] * v[j];
        }
    }
    const double den = uu * vv - uv * uv;
    if (!(den > 1e-30)) return false;
    K = num / den;
    return true;
}

} // namespace cyber::substrate::detail
