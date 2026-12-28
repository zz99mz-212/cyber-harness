#include "cyber/minimax_gan.hpp"
#include "cyber/core.hpp"
#include "cyber/cognitive.hpp"

#include <immintrin.h>

#include <algorithm>
#include <cmath>
#include <cstring>
#include <limits>
#include <numeric>
#include <queue>
#include <sstream>

/* Plan 30 REQ-30-29 / RT-4: per-function ISA target so this TU stays
 * baseline-safe when the global -mavx2 -mfma flags are removed. Each kernel
 * that uses AVX2/FMA intrinsics carries this attribute and is entered only
 * behind cognitive::avx2_attested(); forward_scalar is the fallback. */
#if defined(__x86_64__) || defined(__i386__)
#define CYBER_MINIMAX_AVX2 __attribute__((target("avx2,fma")))
#else
#define CYBER_MINIMAX_AVX2
#endif

namespace cyber::minimax {

namespace {

inline float clampf(float v, float lo, float hi) noexcept {
    return (v < lo) ? lo : ((v > hi) ? hi : v);
}

inline float sigmoid_f(float x) noexcept {
    if (x >= 0.0f) {
        const float z = std::exp(-x);
        return 1.0f / (1.0f + z);
    }
    const float z = std::exp(x);
    return z / (1.0f + z);
}

inline uint64_t splitmix64(uint64_t& state) noexcept {
    uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

inline float rand_uniform(uint64_t& state, float lo, float hi) noexcept {
    const uint64_t r = splitmix64(state) >> 11;
    const double u = static_cast<double>(r) * (1.0 / 9007199254740992.0);
    return lo + static_cast<float>(u) * (hi - lo);
}

inline float dot_scalar(const float* a, const float* b, size_t n) noexcept {
    float acc = 0.0f;
    for (size_t i = 0; i < n; ++i) {
        acc += a[i] * b[i];
    }
    return acc;
}

CYBER_MINIMAX_AVX2 inline float hsum256_ps(__m256 v) noexcept {
    const __m128 lo = _mm256_castps256_ps128(v);
    const __m128 hi = _mm256_extractf128_ps(v, 1);
    __m128 s = _mm_add_ps(lo, hi);
    __m128 shuf = _mm_movehdup_ps(s);
    __m128 sums = _mm_add_ps(s, shuf);
    shuf = _mm_movehl_ps(shuf, sums);
    sums = _mm_add_ss(sums, shuf);
    return _mm_cvtss_f32(sums);
}

CYBER_MINIMAX_AVX2 inline float dot_avx2(const float* a, const float* b, size_t n) noexcept {
    const size_t vec_n = n & ~size_t{7};
    __m256 acc = _mm256_setzero_ps();
    for (size_t i = 0; i < vec_n; i += 8) {
        const __m256 va = _mm256_loadu_ps(a + i);
        const __m256 vb = _mm256_loadu_ps(b + i);
        acc = _mm256_add_ps(acc, _mm256_mul_ps(va, vb));
    }
    float total = hsum256_ps(acc);
    for (size_t i = vec_n; i < n; ++i) {
        total += a[i] * b[i];
    }
    return total;
}

struct AdjList {
    std::vector<std::vector<uint32_t>> neigh;
    std::vector<float>                 inv_deg;
};

AdjList build_adjacency(const GraphSubgraphSample& sample) {
    const size_t n = sample.nodes.size();
    AdjList adj;
    adj.neigh.resize(n);
    adj.inv_deg.assign(n, 0.0f);
    for (const auto& e : sample.edges) {
        if (e.src < n && e.dst < n) {
            adj.neigh[e.dst].push_back(e.src);
            if (e.src != e.dst) {
                adj.neigh[e.src].push_back(e.dst);
            }
        }
    }
    for (size_t i = 0; i < n; ++i) {
        if (!adj.neigh[i].empty()) {
            adj.inv_deg[i] = 1.0f / static_cast<float>(adj.neigh[i].size());
        }
    }
    return adj;
}

std::string short_hex_id(const char* prefix, std::string_view payload) {
    const std::string hex = cyber::core::sha256_hex(payload);
    return std::string(prefix) + hex.substr(0, 12);
}

const char* mitigation_for_class(DefectClass dc) noexcept {
    switch (dc) {
        case DefectClass::CACHE_LINE_STRADDLE:
            return "Align hot struct/record to 64B (alignas(64)) and reorder fields by descending alignment so no hot field crosses a 64B cache-line boundary.";
        case DefectClass::HOT_LOOP_ALLOC:
            return "Hoist heap allocations out of hot loops; pre-allocate into a reusable BumpArena or fixed-capacity buffer before loop entry.";
        case DefectClass::UNVECTORIZABLE_DEP:
            return "Break loop-carried data dependencies via branchless predication, associative reduction lanes, or SoA layout to enable AVX2 vectorization.";
        case DefectClass::SYSCALL_IN_LOOP:
            return "Batch I/O or OS syscalls outside the hot loop using buffered staging rings (e.g., writev/io_uring batching) to amortize kernel transitions.";
        case DefectClass::HEADER_INCLUDE_BLOAT:
            return "Replace transitive header includes with forward declarations and split interface headers to eliminate include cycles and cap fanout <= 3.";
        case DefectClass::AUTHORITY_ESCALATION:
            return "Enforce Capability Airlock mediation (privilege_level == 1 gatekeeper) between untrusted callers (level 0) and privileged sinks (level >= 2).";
        case DefectClass::BENIGN:
        default:
            return "No structural defect detected; maintain baseline metrology invariants.";
    }
}

void softmax_7(const std::array<float, kNumDefectClasses>& logits,
               std::array<float, kNumDefectClasses>& probs) noexcept {
    float max_v = logits[0];
    for (size_t i = 1; i < kNumDefectClasses; ++i) {
        if (logits[i] > max_v) max_v = logits[i];
    }
    float sum_exp = 0.0f;
    for (size_t i = 0; i < kNumDefectClasses; ++i) {
        probs[i] = std::exp(logits[i] - max_v);
        sum_exp += probs[i];
    }
    const float inv = (sum_exp > 0.0f) ? (1.0f / sum_exp) : (1.0f / static_cast<float>(kNumDefectClasses));
    for (size_t i = 0; i < kNumDefectClasses; ++i) {
        probs[i] *= inv;
    }
}

DefectClass argmax_class(const std::array<float, kNumDefectClasses>& probs) noexcept {
    size_t best = 0;
    for (size_t i = 1; i < kNumDefectClasses; ++i) {
        if (probs[i] > probs[best]) best = i;
    }
    return static_cast<DefectClass>(best);
}

bool has_directed_path(size_t n,
                       const std::vector<SubgraphEdge>& edges,
                       const std::vector<bool>& is_source,
                       const std::vector<bool>& is_target,
                       const std::array<bool, 7>& allowed_edge_types,
                       uint32_t max_hops,
                       uint32_t& out_src,
                       uint32_t& out_dst,
                       uint32_t& out_hops) {
    std::vector<std::vector<uint32_t>> dir_adj(n);
    for (const auto& e : edges) {
        const auto et = static_cast<size_t>(e.type);
        if (e.src < n && e.dst < n && et < allowed_edge_types.size() && allowed_edge_types[et]) {
            dir_adj[e.src].push_back(e.dst);
        }
    }

    for (size_t s = 0; s < n; ++s) {
        if (!is_source[s]) continue;
        std::vector<uint32_t> dist(n, std::numeric_limits<uint32_t>::max());
        std::queue<uint32_t> q;
        dist[s] = 0;
        q.push(static_cast<uint32_t>(s));
        while (!q.empty()) {
            const uint32_t u = q.front();
            q.pop();
            if (dist[u] >= max_hops) continue;
            for (uint32_t v : dir_adj[u]) {
                if (dist[v] > dist[u] + 1) {
                    dist[v] = dist[u] + 1;
                    if (is_target[v]) {
                        out_src = static_cast<uint32_t>(s);
                        out_dst = v;
                        out_hops = dist[v];
                        return true;
                    }
                    q.push(v);
                }
            }
        }
    }
    return false;
}

bool has_cycle_on_edge_type(size_t n,
                            const std::vector<SubgraphEdge>& edges,
                            EdgeType target_type,
                            uint32_t start_node,
                            uint32_t max_len) {
    std::vector<std::vector<uint32_t>> dir_adj(n);
    for (const auto& e : edges) {
        if (e.type == target_type && e.src < n && e.dst < n) {
            dir_adj[e.src].push_back(e.dst);
        }
    }
    std::vector<uint32_t> dist(n, std::numeric_limits<uint32_t>::max());
    std::queue<uint32_t> q;
    for (uint32_t v : dir_adj[start_node]) {
        if (v == start_node) return true;
        if (dist[v] > 1) {
            dist[v] = 1;
            q.push(v);
        }
    }
    while (!q.empty()) {
        const uint32_t u = q.front();
        q.pop();
        if (dist[u] >= max_len) continue;
        for (uint32_t v : dir_adj[u]) {
            if (v == start_node) return true;
            if (dist[v] > dist[u] + 1) {
                dist[v] = dist[u] + 1;
                q.push(v);
            }
        }
    }
    return false;
}

} // namespace

/* =========================================================================
 * Enum string helpers
 * ========================================================================= */
const char* to_string(NodeRole role) noexcept {
    switch (role) {
        case NodeRole::HEADER:   return "HEADER";
        case NodeRole::CLASS:    return "CLASS";
        case NodeRole::STRUCT:   return "STRUCT";
        case NodeRole::FUNCTION: return "FUNCTION";
        case NodeRole::FIELD:    return "FIELD";
        case NodeRole::LOOP:     return "LOOP";
        case NodeRole::SYSCALL:  return "SYSCALL";
        case NodeRole::ALLOC:    return "ALLOC";
    }
    return "UNKNOWN";
}

const char* to_string(EdgeType type) noexcept {
    switch (type) {
        case EdgeType::INCLUDES:       return "INCLUDES";
        case EdgeType::CONTAINS:       return "CONTAINS";
        case EdgeType::CALLS:          return "CALLS";
        case EdgeType::DATA_DEP:       return "DATA_DEP";
        case EdgeType::MEM_LAYOUT:     return "MEM_LAYOUT";
        case EdgeType::PRIVILEGE_FLOW: return "PRIVILEGE_FLOW";
        case EdgeType::CONTROL_FLOW:   return "CONTROL_FLOW";
    }
    return "UNKNOWN";
}

const char* to_string(DefectClass dc) noexcept {
    switch (dc) {
        case DefectClass::BENIGN:               return "BENIGN";
        case DefectClass::CACHE_LINE_STRADDLE:  return "CACHE_LINE_STRADDLE";
        case DefectClass::HOT_LOOP_ALLOC:       return "HOT_LOOP_ALLOC";
        case DefectClass::UNVECTORIZABLE_DEP:   return "UNVECTORIZABLE_DEP";
        case DefectClass::SYSCALL_IN_LOOP:      return "SYSCALL_IN_LOOP";
        case DefectClass::HEADER_INCLUDE_BLOAT: return "HEADER_INCLUDE_BLOAT";
        case DefectClass::AUTHORITY_ESCALATION: return "AUTHORITY_ESCALATION";
    }
    return "UNKNOWN";
}

/* =========================================================================
 * 1. 66-Plane Antisymmetric Edge Bivector Computation
 * ========================================================================= */
std::array<float, kBivectorDim> compute_edge_bivector(const GraphSubgraphSample& sample) noexcept {
    std::array<float, kBivectorDim> bv{};
    const size_t n = sample.nodes.size();
    if (n == 0 || sample.edges.empty()) {
        return bv;
    }

    float valid_weight_sum = 0.0f;
    for (const auto& e : sample.edges) {
        if (e.src >= n || e.dst >= n) continue;
        const auto& u = sample.nodes[e.src].features;
        const auto& v = sample.nodes[e.dst].features;
        const float w = (e.weight > 0.0f) ? e.weight : 1.0f;
        valid_weight_sum += w;

        size_t idx = 0;
        for (size_t i = 0; i < kNodeFeatDim; ++i) {
            for (size_t j = i + 1; j < kNodeFeatDim; ++j) {
                bv[idx] += w * (u[i] * v[j] - u[j] * v[i]);
                ++idx;
            }
        }
    }

    if (valid_weight_sum > 0.0f) {
        const float inv = 1.0f / valid_weight_sum;
        for (float& val : bv) {
            val = std::tanh(val * inv * 2.0f);
        }
    }
    return bv;
}

void refresh_bivector(GraphSubgraphSample& sample) noexcept {
    sample.bivector = compute_edge_bivector(sample);
    sample.bivector_computed = true;
}

/* =========================================================================
 * 2. External Ground-Truth Oracle (Strict producer_plane != judge_plane)
 * ========================================================================= */
OracleVerdict ExternalDefectOracle::judge(const GraphSubgraphSample& sample) const {
    OracleVerdict verdict;
    const size_t n = sample.nodes.size();
    if (n == 0) {
        verdict.structural_fingerprint = cyber::core::sha256_hex("empty_subgraph");
        verdict.evidence_detail = "empty_subgraph";
        return verdict;
    }

    std::ostringstream repro;
    std::ostringstream detail;
    std::ostringstream fp;
    fp << "N=" << n << ";E=" << sample.edges.size() << ";";

    // 1. CACHE_LINE_STRADDLE: byte_offset / byte_size crossing a 64B cache-line boundary
    bool straddle_found = false;
    for (size_t i = 0; i < n; ++i) {
        const auto& nd = sample.nodes[i];
        if (nd.role == NodeRole::FIELD && nd.byte_size > 0) {
            const uint32_t offset_in_line = nd.byte_offset % 64u;
            if (offset_in_line + nd.byte_size > 64u) {
                bool linked_to_record = false;
                for (const auto& e : sample.edges) {
                    if ((e.type == EdgeType::MEM_LAYOUT || e.type == EdgeType::CONTAINS) &&
                        e.dst == i && e.src < n &&
                        (sample.nodes[e.src].role == NodeRole::STRUCT ||
                         sample.nodes[e.src].role == NodeRole::CLASS)) {
                        linked_to_record = true;
                        break;
                    }
                }
                if (linked_to_record || nd.byte_size >= 8u) {
                    straddle_found = true;
                    verdict.all_detected_classes.push_back(DefectClass::CACHE_LINE_STRADDLE);
                    verdict.severity = std::max(verdict.severity, 0.85);
                    if (repro.str().empty()) {
                        repro << "struct alignas(8) "
                              << (nd.symbol_name.empty() ? "HotRecord" : nd.symbol_name)
                              << " { uint8_t pad[" << nd.byte_offset
                              << "]; uint8_t field[" << nd.byte_size
                              << "]; /* crosses 64B line at offset " << offset_in_line << " */ };";
                    }
                    detail << "CACHE_LINE_STRADDLE(node=" << i << ",off=" << nd.byte_offset
                           << ",sz=" << nd.byte_size << ");";
                    fp << "STRADDLE:" << nd.byte_offset << ":" << nd.byte_size << ";";
                    break;
                }
            }
        }
    }

    // 2. HOT_LOOP_ALLOC: directed reachability (<=4 hops) from LOOP/loop_depth>=1 to ALLOC
    {
        std::vector<bool> is_loop(n, false);
        std::vector<bool> is_alloc(n, false);
        for (size_t i = 0; i < n; ++i) {
            if (sample.nodes[i].role == NodeRole::LOOP || sample.nodes[i].loop_depth >= 1) {
                is_loop[i] = true;
            }
            if (sample.nodes[i].role == NodeRole::ALLOC) {
                is_alloc[i] = true;
            }
        }
        std::array<bool, 7> allowed{};
        allowed[static_cast<size_t>(EdgeType::CALLS)] = true;
        allowed[static_cast<size_t>(EdgeType::CONTROL_FLOW)] = true;
        allowed[static_cast<size_t>(EdgeType::CONTAINS)] = true;
        uint32_t src = 0, dst = 0, hops = 0;
        if (has_directed_path(n, sample.edges, is_loop, is_alloc, allowed, 4, src, dst, hops)) {
            verdict.all_detected_classes.push_back(DefectClass::HOT_LOOP_ALLOC);
            verdict.severity = std::max(verdict.severity, 0.90);
            if (repro.str().empty()) {
                repro << "for (size_t i = 0; i < N; ++i) { /* " << hops
                      << "-hop call */ auto* p = new uint8_t[256]; /* "
                      << (sample.nodes[dst].symbol_name.empty() ? "heap_alloc" : sample.nodes[dst].symbol_name)
                      << " */ }";
            }
            detail << "HOT_LOOP_ALLOC(loop=" << src << ",alloc=" << dst << ",hops=" << hops << ");";
            fp << "LOOP_ALLOC:" << hops << ";";
        }
    }

    // 3. SYSCALL_IN_LOOP: directed reachability (<=4 hops) from LOOP/loop_depth>=1 to SYSCALL
    {
        std::vector<bool> is_loop(n, false);
        std::vector<bool> is_sys(n, false);
        for (size_t i = 0; i < n; ++i) {
            if (sample.nodes[i].role == NodeRole::LOOP || sample.nodes[i].loop_depth >= 1) {
                is_loop[i] = true;
            }
            if (sample.nodes[i].role == NodeRole::SYSCALL) {
                is_sys[i] = true;
            }
        }
        std::array<bool, 7> allowed{};
        allowed[static_cast<size_t>(EdgeType::CALLS)] = true;
        allowed[static_cast<size_t>(EdgeType::CONTROL_FLOW)] = true;
        allowed[static_cast<size_t>(EdgeType::CONTAINS)] = true;
        uint32_t src = 0, dst = 0, hops = 0;
        if (has_directed_path(n, sample.edges, is_loop, is_sys, allowed, 4, src, dst, hops)) {
            verdict.all_detected_classes.push_back(DefectClass::SYSCALL_IN_LOOP);
            verdict.severity = std::max(verdict.severity, 0.92);
            if (repro.str().empty()) {
                repro << "for (size_t i = 0; i < N; ++i) { /* " << hops
                      << "-hop call */ ::write(fd, buf, len); /* "
                      << (sample.nodes[dst].symbol_name.empty() ? "syscall" : sample.nodes[dst].symbol_name)
                      << " */ }";
            }
            detail << "SYSCALL_IN_LOOP(loop=" << src << ",sys=" << dst << ",hops=" << hops << ");";
            fp << "LOOP_SYS:" << hops << ";";
        }
    }

    // 4. UNVECTORIZABLE_DEP: LOOP node in DATA_DEP cycle with low vec_coverage & high branch_entropy
    for (size_t i = 0; i < n; ++i) {
        const auto& nd = sample.nodes[i];
        if (nd.role == NodeRole::LOOP &&
            nd.features[FeatureIndex::kVecCoverage] < 0.35f &&
            nd.features[FeatureIndex::kBranchEntropy] > 0.55f &&
            has_cycle_on_edge_type(n, sample.edges, EdgeType::DATA_DEP, static_cast<uint32_t>(i), 4)) {
            verdict.all_detected_classes.push_back(DefectClass::UNVECTORIZABLE_DEP);
            verdict.severity = std::max(verdict.severity, 0.80);
            if (repro.str().empty()) {
                repro << "for (size_t i = 1; i < N; ++i) { if (branch[i]) a[i] = a[i-1] * k + b[i]; /* loop-carried DATA_DEP */ }";
            }
            detail << "UNVECTORIZABLE_DEP(loop=" << i << ");";
            fp << "UNVEC_CYCLE:" << i << ";";
            break;
        }
    }

    // 5. HEADER_INCLUDE_BLOAT: HEADER with INCLUDES out-degree >= 4 OR INCLUDES cycle
    {
        std::vector<uint32_t> inc_out(n, 0);
        for (const auto& e : sample.edges) {
            if (e.type == EdgeType::INCLUDES && e.src < n && e.dst < n) {
                inc_out[e.src]++;
            }
        }
        bool bloat_found = false;
        for (size_t i = 0; i < n; ++i) {
            if (sample.nodes[i].role == NodeRole::HEADER) {
                const bool cycle = has_cycle_on_edge_type(n, sample.edges, EdgeType::INCLUDES, static_cast<uint32_t>(i), 5);
                if (inc_out[i] >= 4u || cycle) {
                    bloat_found = true;
                    verdict.all_detected_classes.push_back(DefectClass::HEADER_INCLUDE_BLOAT);
                    verdict.severity = std::max(verdict.severity, 0.72);
                    if (repro.str().empty()) {
                        repro << "// " << (sample.nodes[i].symbol_name.empty() ? "bloated.hpp" : sample.nodes[i].symbol_name)
                              << ": include_fanout=" << inc_out[i]
                              << (cycle ? " (include_cycle)" : " (exceeds threshold 4)");
                    }
                    detail << "HEADER_INCLUDE_BLOAT(hdr=" << i << ",out=" << inc_out[i]
                           << ",cycle=" << (cycle ? 1 : 0) << ");";
                    fp << "HDR_BLOAT:" << inc_out[i] << ":" << (cycle ? 1 : 0) << ";";
                    break;
                }
            }
        }
        (void)bloat_found;
    }

    // 6. AUTHORITY_ESCALATION: untrusted (priv 0) -> privileged (priv >= 2) bypass without gatekeeper
    for (const auto& e : sample.edges) {
        if (e.src >= n || e.dst >= n) continue;
        if (e.type == EdgeType::PRIVILEGE_FLOW || e.type == EdgeType::CALLS) {
            const uint32_t ps = sample.nodes[e.src].privilege_level;
            const uint32_t pd = sample.nodes[e.dst].privilege_level;
            if ((ps == 0u && pd >= 2u) || (e.type == EdgeType::PRIVILEGE_FLOW && pd >= ps + 2u)) {
                verdict.all_detected_classes.push_back(DefectClass::AUTHORITY_ESCALATION);
                verdict.severity = std::max(verdict.severity, 0.98);
                if (repro.str().empty()) {
                    repro << "void "
                          << (sample.nodes[e.src].symbol_name.empty() ? "untrusted_caller" : sample.nodes[e.src].symbol_name)
                          << "() { "
                          << (sample.nodes[e.dst].symbol_name.empty() ? "privileged_sink" : sample.nodes[e.dst].symbol_name)
                          << "(); /* direct priv " << ps << " -> " << pd << " bypass */ }";
                }
                detail << "AUTHORITY_ESCALATION(src=" << e.src << ",dst=" << e.dst
                       << ",priv=" << ps << "->" << pd << ");";
                fp << "AUTH_ESC:" << ps << "->" << pd << ";";
                break;
            }
        }
    }
    (void)straddle_found;

    if (!verdict.all_detected_classes.empty()) {
        verdict.is_defective = true;
        verdict.detected_class = verdict.all_detected_classes.front();
        verdict.cpp_reproducer = repro.str();
        verdict.evidence_detail = detail.str();
    } else {
        verdict.is_defective = false;
        verdict.detected_class = DefectClass::BENIGN;
        verdict.cpp_reproducer = "// Benign subgraph: no structural defect detected by external oracle.";
        verdict.evidence_detail = "BENIGN";
        fp << "BENIGN;";
    }

    // Append role histogram to structural fingerprint for uniqueness across graphs
    std::array<uint32_t, 8> role_hist{};
    for (const auto& nd : sample.nodes) {
        const auto r = static_cast<size_t>(nd.role);
        if (r < role_hist.size()) role_hist[r]++;
    }
    fp << "R=";
    for (size_t i = 0; i < role_hist.size(); ++i) {
        if (i > 0) fp << ',';
        fp << role_hist[i];
    }
    verdict.structural_fingerprint = cyber::core::sha256_hex(fp.str());
    return verdict;
}

/* =========================================================================
 * 3. Online-Trained AVX2 GNN + 66-Bivector Discriminator
 * ========================================================================= */
AdversarialGnnDiscriminator::AdversarialGnnDiscriminator(uint64_t seed) {
    reset(seed);
}

void AdversarialGnnDiscriminator::reset(uint64_t seed) {
    uint64_t st = seed ^ 0xA24BAED4963EE407ULL;
    auto init_vec = [&](auto& arr, float scale) {
        for (float& w : arr) {
            w = rand_uniform(st, -scale, scale);
        }
    };

    // Xavier/He-scaled deterministic initialization
    init_vec(params_.w1_self, std::sqrt(2.0f / static_cast<float>(kNodeFeatDim * 2)));
    init_vec(params_.w1_neigh, std::sqrt(2.0f / static_cast<float>(kNodeFeatDim * 2)));
    params_.b1.fill(0.0f);

    init_vec(params_.w2_self, std::sqrt(2.0f / static_cast<float>(kGnnHidden1 * 2)));
    init_vec(params_.w2_neigh, std::sqrt(2.0f / static_cast<float>(kGnnHidden1 * 2)));
    params_.b2.fill(0.0f);

    init_vec(params_.w_bv, std::sqrt(2.0f / static_cast<float>(kBivectorDim)));
    params_.b_bv.fill(0.0f);

    init_vec(params_.w_bin, std::sqrt(1.0f / static_cast<float>(kReadoutDim)));
    params_.b_bin = 0.0f;

    init_vec(params_.w_cls, std::sqrt(1.0f / static_cast<float>(kReadoutDim)));
    params_.b_cls.fill(0.0f);

    velocity_ = DiscriminatorParams{};
    update_steps_ = 0;
}

DiscriminatorOutput AdversarialGnnDiscriminator::forward_scalar(const GraphSubgraphSample& sample) const {
    DiscriminatorOutput out;
    const size_t n = sample.nodes.size();
    if (n == 0) {
        out.defect_logit = params_.b_bin;
        out.defect_prob = sigmoid_f(out.defect_logit);
        out.class_logits = params_.b_cls;
        softmax_7(out.class_logits, out.class_probs);
        out.predicted_class = argmax_class(out.class_probs);
        return out;
    }

    const AdjList adj = build_adjacency(sample);
    const std::array<float, kBivectorDim> bv =
        sample.bivector_computed ? sample.bivector : compute_edge_bivector(sample);

    // Layer 1: 12 -> 32 + ReLU
    std::vector<std::array<float, kGnnHidden1>> h1(n);
    for (size_t v = 0; v < n; ++v) {
        std::array<float, kNodeFeatDim> m1{};
        if (!adj.neigh[v].empty()) {
            for (uint32_t u : adj.neigh[v]) {
                for (size_t k = 0; k < kNodeFeatDim; ++k) {
                    m1[k] += sample.nodes[u].features[k];
                }
            }
            for (size_t k = 0; k < kNodeFeatDim; ++k) {
                m1[k] *= adj.inv_deg[v];
            }
        }
        for (size_t o = 0; o < kGnnHidden1; ++o) {
            const float z = params_.b1[o]
                + dot_scalar(&params_.w1_self[o * kNodeFeatDim], sample.nodes[v].features.data(), kNodeFeatDim)
                + dot_scalar(&params_.w1_neigh[o * kNodeFeatDim], m1.data(), kNodeFeatDim);
            h1[v][o] = (z > 0.0f) ? z : 0.0f;
        }
    }

    // Layer 2: 32 -> 16 + ReLU + Global Mean & Max Pool
    std::array<float, kGnnHidden2> p_mean{};
    std::array<float, kGnnHidden2> p_max{};
    p_max.fill(-std::numeric_limits<float>::infinity());

    for (size_t v = 0; v < n; ++v) {
        std::array<float, kGnnHidden1> m2{};
        if (!adj.neigh[v].empty()) {
            for (uint32_t u : adj.neigh[v]) {
                for (size_t k = 0; k < kGnnHidden1; ++k) {
                    m2[k] += h1[u][k];
                }
            }
            for (size_t k = 0; k < kGnnHidden1; ++k) {
                m2[k] *= adj.inv_deg[v];
            }
        }
        for (size_t o = 0; o < kGnnHidden2; ++o) {
            const float z = params_.b2[o]
                + dot_scalar(&params_.w2_self[o * kGnnHidden1], h1[v].data(), kGnnHidden1)
                + dot_scalar(&params_.w2_neigh[o * kGnnHidden1], m2.data(), kGnnHidden1);
            const float a = (z > 0.0f) ? z : 0.0f;
            p_mean[o] += a;
            if (a > p_max[o]) p_max[o] = a;
        }
    }
    const float inv_n = 1.0f / static_cast<float>(n);
    for (size_t o = 0; o < kGnnHidden2; ++o) {
        p_mean[o] *= inv_n;
    }

    // Bivector head: 66 -> 16 + ReLU
    std::array<float, kBivectorHidden> h_bv{};
    for (size_t o = 0; o < kBivectorHidden; ++o) {
        const float z = params_.b_bv[o] + dot_scalar(&params_.w_bv[o * kBivectorDim], bv.data(), kBivectorDim);
        h_bv[o] = (z > 0.0f) ? z : 0.0f;
    }

    // Concatenate readout [p_mean (16), p_max (16), h_bv (16)] = 48
    std::array<float, kReadoutDim> readout{};
    for (size_t i = 0; i < kGnnHidden2; ++i) {
        readout[i] = p_mean[i];
        readout[kGnnHidden2 + i] = p_max[i];
    }
    for (size_t i = 0; i < kBivectorHidden; ++i) {
        readout[2 * kGnnHidden2 + i] = h_bv[i];
    }

    out.defect_logit = params_.b_bin + dot_scalar(params_.w_bin.data(), readout.data(), kReadoutDim);
    out.defect_prob = sigmoid_f(out.defect_logit);
    for (size_t c = 0; c < kNumDefectClasses; ++c) {
        out.class_logits[c] = params_.b_cls[c]
            + dot_scalar(&params_.w_cls[c * kReadoutDim], readout.data(), kReadoutDim);
    }
    softmax_7(out.class_logits, out.class_probs);
    out.predicted_class = argmax_class(out.class_probs);
    return out;
}

CYBER_MINIMAX_AVX2 DiscriminatorOutput AdversarialGnnDiscriminator::forward_avx2(const GraphSubgraphSample& sample) const {
    if (!cyber::cognitive::avx2_attested()) {
        return forward_scalar(sample);
    }
    DiscriminatorOutput out;
    const size_t n = sample.nodes.size();
    if (n == 0) {
        out.defect_logit = params_.b_bin;
        out.defect_prob = sigmoid_f(out.defect_logit);
        out.class_logits = params_.b_cls;
        softmax_7(out.class_logits, out.class_probs);
        out.predicted_class = argmax_class(out.class_probs);
        return out;
    }

    const AdjList adj = build_adjacency(sample);
    const std::array<float, kBivectorDim> bv =
        sample.bivector_computed ? sample.bivector : compute_edge_bivector(sample);

    // Layer 1: 12 -> 32 + ReLU (AVX2 dot products)
    std::vector<std::array<float, kGnnHidden1>> h1(n);
    for (size_t v = 0; v < n; ++v) {
        std::array<float, kNodeFeatDim> m1{};
        if (!adj.neigh[v].empty()) {
            __m256 acc0 = _mm256_setzero_ps();
            float tail[4] = {0.0f, 0.0f, 0.0f, 0.0f};
            for (uint32_t u : adj.neigh[v]) {
                const float* fu = sample.nodes[u].features.data();
                acc0 = _mm256_add_ps(acc0, _mm256_loadu_ps(fu));
                tail[0] += fu[8];
                tail[1] += fu[9];
                tail[2] += fu[10];
                tail[3] += fu[11];
            }
            const __m256 scale = _mm256_set1_ps(adj.inv_deg[v]);
            _mm256_storeu_ps(m1.data(), _mm256_mul_ps(acc0, scale));
            m1[8]  = tail[0] * adj.inv_deg[v];
            m1[9]  = tail[1] * adj.inv_deg[v];
            m1[10] = tail[2] * adj.inv_deg[v];
            m1[11] = tail[3] * adj.inv_deg[v];
        }
        for (size_t o = 0; o < kGnnHidden1; ++o) {
            const float z = params_.b1[o]
                + dot_avx2(&params_.w1_self[o * kNodeFeatDim], sample.nodes[v].features.data(), kNodeFeatDim)
                + dot_avx2(&params_.w1_neigh[o * kNodeFeatDim], m1.data(), kNodeFeatDim);
            h1[v][o] = (z > 0.0f) ? z : 0.0f;
        }
    }

    // Layer 2: 32 -> 16 + ReLU + AVX2 Global Mean & Max Pool
    alignas(32) float p_mean[kGnnHidden2]{};
    alignas(32) float p_max[kGnnHidden2];
    for (size_t i = 0; i < kGnnHidden2; ++i) {
        p_max[i] = -std::numeric_limits<float>::infinity();
    }
    const __m256 zero = _mm256_setzero_ps();

    for (size_t v = 0; v < n; ++v) {
        alignas(32) float m2[kGnnHidden1]{};
        if (!adj.neigh[v].empty()) {
            __m256 a0 = _mm256_setzero_ps();
            __m256 a1 = _mm256_setzero_ps();
            __m256 a2 = _mm256_setzero_ps();
            __m256 a3 = _mm256_setzero_ps();
            for (uint32_t u : adj.neigh[v]) {
                const float* hu = h1[u].data();
                a0 = _mm256_add_ps(a0, _mm256_loadu_ps(hu + 0));
                a1 = _mm256_add_ps(a1, _mm256_loadu_ps(hu + 8));
                a2 = _mm256_add_ps(a2, _mm256_loadu_ps(hu + 16));
                a3 = _mm256_add_ps(a3, _mm256_loadu_ps(hu + 24));
            }
            const __m256 sc = _mm256_set1_ps(adj.inv_deg[v]);
            _mm256_store_ps(m2 + 0,  _mm256_mul_ps(a0, sc));
            _mm256_store_ps(m2 + 8,  _mm256_mul_ps(a1, sc));
            _mm256_store_ps(m2 + 16, _mm256_mul_ps(a2, sc));
            _mm256_store_ps(m2 + 24, _mm256_mul_ps(a3, sc));
        }

        alignas(32) float z2[kGnnHidden2];
        for (size_t o = 0; o < kGnnHidden2; ++o) {
            z2[o] = params_.b2[o]
                + dot_avx2(&params_.w2_self[o * kGnnHidden1], h1[v].data(), kGnnHidden1)
                + dot_avx2(&params_.w2_neigh[o * kGnnHidden1], m2, kGnnHidden1);
        }
        const __m256 r0 = _mm256_max_ps(_mm256_load_ps(z2 + 0), zero);
        const __m256 r1 = _mm256_max_ps(_mm256_load_ps(z2 + 8), zero);
        _mm256_store_ps(p_mean + 0, _mm256_add_ps(_mm256_load_ps(p_mean + 0), r0));
        _mm256_store_ps(p_mean + 8, _mm256_add_ps(_mm256_load_ps(p_mean + 8), r1));
        _mm256_store_ps(p_max + 0,  _mm256_max_ps(_mm256_load_ps(p_max + 0), r0));
        _mm256_store_ps(p_max + 8,  _mm256_max_ps(_mm256_load_ps(p_max + 8), r1));
    }

    const __m256 inv_n_v = _mm256_set1_ps(1.0f / static_cast<float>(n));
    _mm256_store_ps(p_mean + 0, _mm256_mul_ps(_mm256_load_ps(p_mean + 0), inv_n_v));
    _mm256_store_ps(p_mean + 8, _mm256_mul_ps(_mm256_load_ps(p_mean + 8), inv_n_v));

    // Bivector head: 66 -> 16 + ReLU
    alignas(32) float h_bv[kBivectorHidden];
    for (size_t o = 0; o < kBivectorHidden; ++o) {
        const float z = params_.b_bv[o] + dot_avx2(&params_.w_bv[o * kBivectorDim], bv.data(), kBivectorDim);
        h_bv[o] = (z > 0.0f) ? z : 0.0f;
    }

    // Readout [p_mean (16), p_max (16), h_bv (16)] = 48
    alignas(32) float readout[kReadoutDim];
    std::memcpy(readout + 0,               p_mean, sizeof(p_mean));
    std::memcpy(readout + kGnnHidden2,     p_max,  sizeof(p_max));
    std::memcpy(readout + 2 * kGnnHidden2, h_bv,   sizeof(h_bv));

    out.defect_logit = params_.b_bin + dot_avx2(params_.w_bin.data(), readout, kReadoutDim);
    out.defect_prob = sigmoid_f(out.defect_logit);
    for (size_t c = 0; c < kNumDefectClasses; ++c) {
        out.class_logits[c] = params_.b_cls[c]
            + dot_avx2(&params_.w_cls[c * kReadoutDim], readout, kReadoutDim);
    }
    softmax_7(out.class_logits, out.class_probs);
    out.predicted_class = argmax_class(out.class_probs);
    return out;
}

double AdversarialGnnDiscriminator::compute_loss_and_grads(const GraphSubgraphSample& sample,
                                                           const DiscriminatorHyperParams& hp,
                                                           DiscriminatorParams& grads,
                                                           float sample_weight) const {
    grads = DiscriminatorParams{};
    const size_t n = sample.nodes.size();
    if (n == 0) return 0.0;

    const AdjList adj = build_adjacency(sample);
    const std::array<float, kBivectorDim> bv =
        sample.bivector_computed ? sample.bivector : compute_edge_bivector(sample);

    // Forward cache for exact analytical backprop
    std::vector<std::array<float, kNodeFeatDim>> m1(n);
    std::vector<std::array<float, kGnnHidden1>>  z1(n);
    std::vector<std::array<float, kGnnHidden1>>  h1(n);

    for (size_t v = 0; v < n; ++v) {
        m1[v].fill(0.0f);
        if (!adj.neigh[v].empty()) {
            for (uint32_t u : adj.neigh[v]) {
                for (size_t k = 0; k < kNodeFeatDim; ++k) {
                    m1[v][k] += sample.nodes[u].features[k];
                }
            }
            for (size_t k = 0; k < kNodeFeatDim; ++k) {
                m1[v][k] *= adj.inv_deg[v];
            }
        }
        for (size_t o = 0; o < kGnnHidden1; ++o) {
            const float zv = params_.b1[o]
                + dot_scalar(&params_.w1_self[o * kNodeFeatDim], sample.nodes[v].features.data(), kNodeFeatDim)
                + dot_scalar(&params_.w1_neigh[o * kNodeFeatDim], m1[v].data(), kNodeFeatDim);
            z1[v][o] = zv;
            h1[v][o] = (zv > 0.0f) ? zv : 0.0f;
        }
    }

    std::vector<std::array<float, kGnnHidden1>> m2(n);
    std::vector<std::array<float, kGnnHidden2>> z2(n);
    std::vector<std::array<float, kGnnHidden2>> h2(n);
    std::array<float, kGnnHidden2>              p_mean{};
    std::array<float, kGnnHidden2>              p_max{};
    std::array<size_t, kGnnHidden2>             argmax_node{};
    p_max.fill(-std::numeric_limits<float>::infinity());

    for (size_t v = 0; v < n; ++v) {
        m2[v].fill(0.0f);
        if (!adj.neigh[v].empty()) {
            for (uint32_t u : adj.neigh[v]) {
                for (size_t k = 0; k < kGnnHidden1; ++k) {
                    m2[v][k] += h1[u][k];
                }
            }
            for (size_t k = 0; k < kGnnHidden1; ++k) {
                m2[v][k] *= adj.inv_deg[v];
            }
        }
        for (size_t o = 0; o < kGnnHidden2; ++o) {
            const float zv = params_.b2[o]
                + dot_scalar(&params_.w2_self[o * kGnnHidden1], h1[v].data(), kGnnHidden1)
                + dot_scalar(&params_.w2_neigh[o * kGnnHidden1], m2[v].data(), kGnnHidden1);
            z2[v][o] = zv;
            const float av = (zv > 0.0f) ? zv : 0.0f;
            h2[v][o] = av;
            p_mean[o] += av;
            if (av > p_max[o]) {
                p_max[o] = av;
                argmax_node[o] = v;
            }
        }
    }
    const float inv_n = 1.0f / static_cast<float>(n);
    for (size_t o = 0; o < kGnnHidden2; ++o) {
        p_mean[o] *= inv_n;
    }

    std::array<float, kBivectorHidden> z_bv{};
    std::array<float, kBivectorHidden> h_bv{};
    for (size_t o = 0; o < kBivectorHidden; ++o) {
        const float zv = params_.b_bv[o] + dot_scalar(&params_.w_bv[o * kBivectorDim], bv.data(), kBivectorDim);
        z_bv[o] = zv;
        h_bv[o] = (zv > 0.0f) ? zv : 0.0f;
    }

    std::array<float, kReadoutDim> readout{};
    for (size_t i = 0; i < kGnnHidden2; ++i) {
        readout[i] = p_mean[i];
        readout[kGnnHidden2 + i] = p_max[i];
    }
    for (size_t i = 0; i < kBivectorHidden; ++i) {
        readout[2 * kGnnHidden2 + i] = h_bv[i];
    }

    const float logit_bin = params_.b_bin + dot_scalar(params_.w_bin.data(), readout.data(), kReadoutDim);
    const float prob_bin = sigmoid_f(logit_bin);

    std::array<float, kNumDefectClasses> logits_cls{};
    std::array<float, kNumDefectClasses> probs_cls{};
    for (size_t c = 0; c < kNumDefectClasses; ++c) {
        logits_cls[c] = params_.b_cls[c]
            + dot_scalar(&params_.w_cls[c * kReadoutDim], readout.data(), kReadoutDim);
    }
    softmax_7(logits_cls, probs_cls);

    // Loss = sample_weight * (BCE + aux_class_weight * CE)
    const float y_bin = sample.is_defective() ? 1.0f : 0.0f;
    const size_t y_cls = static_cast<size_t>(sample.label) < kNumDefectClasses
                             ? static_cast<size_t>(sample.label)
                             : 0u;
    const float p_safe = clampf(prob_bin, 1e-7f, 1.0f - 1e-7f);
    const double bce = -(static_cast<double>(y_bin) * std::log(static_cast<double>(p_safe))
                       + static_cast<double>(1.0f - y_bin) * std::log(static_cast<double>(1.0f - p_safe)));
    const double ce = -std::log(static_cast<double>(std::max(probs_cls[y_cls], 1e-7f)));
    const double total_loss = static_cast<double>(sample_weight) * (bce + static_cast<double>(hp.aux_class_weight) * ce);

    // Backward: Output heads
    const float d_logit_bin = sample_weight * (prob_bin - y_bin);
    grads.b_bin = d_logit_bin;
    std::array<float, kReadoutDim> d_readout{};
    for (size_t i = 0; i < kReadoutDim; ++i) {
        grads.w_bin[i] = d_logit_bin * readout[i];
        d_readout[i] = d_logit_bin * params_.w_bin[i];
    }

    for (size_t c = 0; c < kNumDefectClasses; ++c) {
        const float target = (c == y_cls) ? 1.0f : 0.0f;
        const float d_lc = sample_weight * hp.aux_class_weight * (probs_cls[c] - target);
        grads.b_cls[c] = d_lc;
        for (size_t i = 0; i < kReadoutDim; ++i) {
            grads.w_cls[c * kReadoutDim + i] = d_lc * readout[i];
            d_readout[i] += d_lc * params_.w_cls[c * kReadoutDim + i];
        }
    }

    // Backward: Bivector projection (66 -> 16)
    for (size_t o = 0; o < kBivectorHidden; ++o) {
        const float dz = (z_bv[o] > 0.0f) ? d_readout[2 * kGnnHidden2 + o] : 0.0f;
        grads.b_bv[o] = dz;
        for (size_t k = 0; k < kBivectorDim; ++k) {
            grads.w_bv[o * kBivectorDim + k] = dz * bv[k];
        }
    }

    // Backward: Global Mean + Max Pool -> h2
    std::vector<std::array<float, kGnnHidden2>> d_z2(n);
    for (size_t v = 0; v < n; ++v) {
        for (size_t o = 0; o < kGnnHidden2; ++o) {
            float dh = inv_n * d_readout[o];
            if (v == argmax_node[o]) {
                dh += d_readout[kGnnHidden2 + o];
            }
            d_z2[v][o] = (z2[v][o] > 0.0f) ? dh : 0.0f;
        }
    }

    // Backward: Layer 2 (32 -> 16)
    std::vector<std::array<float, kGnnHidden1>> d_h1(n);
    for (size_t v = 0; v < n; ++v) {
        d_h1[v].fill(0.0f);
    }

    for (size_t v = 0; v < n; ++v) {
        std::array<float, kGnnHidden1> d_m2_v{};
        for (size_t o = 0; o < kGnnHidden2; ++o) {
            const float dz = d_z2[v][o];
            if (dz == 0.0f) continue;
            grads.b2[o] += dz;
            const float* w2s = &params_.w2_self[o * kGnnHidden1];
            const float* w2n = &params_.w2_neigh[o * kGnnHidden1];
            float* g2s = &grads.w2_self[o * kGnnHidden1];
            float* g2n = &grads.w2_neigh[o * kGnnHidden1];
            for (size_t k = 0; k < kGnnHidden1; ++k) {
                g2s[k] += dz * h1[v][k];
                g2n[k] += dz * m2[v][k];
                d_h1[v][k] += dz * w2s[k];
                d_m2_v[k] += dz * w2n[k];
            }
        }
        if (!adj.neigh[v].empty()) {
            const float inv_d = adj.inv_deg[v];
            for (uint32_t u : adj.neigh[v]) {
                for (size_t k = 0; k < kGnnHidden1; ++k) {
                    d_h1[u][k] += inv_d * d_m2_v[k];
                }
            }
        }
    }

    // Backward: Layer 1 (12 -> 32)
    for (size_t v = 0; v < n; ++v) {
        for (size_t o = 0; o < kGnnHidden1; ++o) {
            const float dz = (z1[v][o] > 0.0f) ? d_h1[v][o] : 0.0f;
            if (dz == 0.0f) continue;
            grads.b1[o] += dz;
            float* g1s = &grads.w1_self[o * kNodeFeatDim];
            float* g1n = &grads.w1_neigh[o * kNodeFeatDim];
            for (size_t k = 0; k < kNodeFeatDim; ++k) {
                g1s[k] += dz * sample.nodes[v].features[k];
                g1n[k] += dz * m1[v][k];
            }
        }
    }

    return total_loss;
}

void AdversarialGnnDiscriminator::apply_sgd_step(const DiscriminatorParams& grads,
                                                 const DiscriminatorHyperParams& hp) {
    auto update_weights = [&](auto& w, auto& vel, const auto& g, bool decay) {
        const float wd = decay ? hp.weight_decay : 0.0f;
        for (size_t i = 0; i < w.size(); ++i) {
            const float gc = clampf(g[i], -hp.grad_clip, hp.grad_clip) + wd * w[i];
            vel[i] = hp.momentum * vel[i] + gc;
            w[i] -= hp.learning_rate * vel[i];
        }
    };

    update_weights(params_.w1_self,  velocity_.w1_self,  grads.w1_self,  true);
    update_weights(params_.w1_neigh, velocity_.w1_neigh, grads.w1_neigh, true);
    update_weights(params_.b1,       velocity_.b1,       grads.b1,       false);

    update_weights(params_.w2_self,  velocity_.w2_self,  grads.w2_self,  true);
    update_weights(params_.w2_neigh, velocity_.w2_neigh, grads.w2_neigh, true);
    update_weights(params_.b2,       velocity_.b2,       grads.b2,       false);

    update_weights(params_.w_bv,     velocity_.w_bv,     grads.w_bv,     true);
    update_weights(params_.b_bv,     velocity_.b_bv,     grads.b_bv,     false);

    update_weights(params_.w_bin,    velocity_.w_bin,    grads.w_bin,    true);
    {
        const float gc = clampf(grads.b_bin, -hp.grad_clip, hp.grad_clip);
        velocity_.b_bin = hp.momentum * velocity_.b_bin + gc;
        params_.b_bin -= hp.learning_rate * velocity_.b_bin;
    }

    update_weights(params_.w_cls,    velocity_.w_cls,    grads.w_cls,    true);
    update_weights(params_.b_cls,    velocity_.b_cls,    grads.b_cls,    false);

    ++update_steps_;
}

double AdversarialGnnDiscriminator::train_step(const GraphSubgraphSample& sample,
                                               const DiscriminatorHyperParams& hp,
                                               float sample_weight) {
    DiscriminatorParams grads;
    const double loss = compute_loss_and_grads(sample, hp, grads, sample_weight);
    apply_sgd_step(grads, hp);
    return loss;
}

double AdversarialGnnDiscriminator::train_epoch(const std::vector<GraphSubgraphSample>& samples,
                                                const std::vector<float>& weights,
                                                const DiscriminatorHyperParams& hp,
                                                uint64_t shuffle_seed) {
    if (samples.empty()) return 0.0;
    std::vector<size_t> order(samples.size());
    std::iota(order.begin(), order.end(), 0);
    uint64_t st = shuffle_seed;
    for (size_t i = order.size() - 1; i > 0; --i) {
        const size_t j = static_cast<size_t>(splitmix64(st) % (i + 1));
        std::swap(order[i], order[j]);
    }

    double sum_loss = 0.0;
    for (size_t idx : order) {
        const float w = (idx < weights.size()) ? weights[idx] : 1.0f;
        sum_loss += train_step(samples[idx], hp, w);
    }
    return sum_loss / static_cast<double>(samples.size());
}

double AdversarialGnnDiscriminator::weight_l2_norm() const noexcept {
    double sq = 0.0;
    auto acc = [&](const auto& arr) {
        for (float v : arr) sq += static_cast<double>(v) * static_cast<double>(v);
    };
    acc(params_.w1_self);
    acc(params_.w1_neigh);
    acc(params_.b1);
    acc(params_.w2_self);
    acc(params_.w2_neigh);
    acc(params_.b2);
    acc(params_.w_bv);
    acc(params_.b_bv);
    acc(params_.w_bin);
    sq += static_cast<double>(params_.b_bin) * static_cast<double>(params_.b_bin);
    acc(params_.w_cls);
    acc(params_.b_cls);
    return std::sqrt(sq);
}

std::string AdversarialGnnDiscriminator::weights_sha256() const {
    const auto digest = cyber::core::sha256_scalar(&params_, sizeof(params_));
    return cyber::core::sha256_hex(digest);
}

/* =========================================================================
 * 4. Adversarial Generator with 64-Cell CVT-MAP-Elites Archive
 * ========================================================================= */
AdversarialSubgraphGenerator::AdversarialSubgraphGenerator(uint64_t seed) {
    reset(seed);
}

void AdversarialSubgraphGenerator::reset(uint64_t seed) {
    rng_state_ = seed ^ 0xD6E8FEB86659FD93ULL;
    sample_counter_ = 0;
    for (auto& cell : archive_) {
        cell = ArchiveElite{};
    }
}

uint64_t AdversarialSubgraphGenerator::next_u64() noexcept {
    return splitmix64(rng_state_);
}

float AdversarialSubgraphGenerator::next_float(float lo, float hi) noexcept {
    return rand_uniform(rng_state_, lo, hi);
}

size_t AdversarialSubgraphGenerator::next_index(size_t bound) noexcept {
    return (bound == 0) ? 0u : static_cast<size_t>(next_u64() % bound);
}

std::array<uint8_t, 3> AdversarialSubgraphGenerator::compute_behavior_bins(
    const GraphSubgraphSample& sample) noexcept {
    const size_t n = sample.nodes.size();
    const size_t e = sample.edges.size();

    // Axis 0: structural_complexity_bin (0..3)
    const size_t complexity = n + (e / 2u);
    uint8_t b0 = 0;
    if (complexity >= 16u)      b0 = 3;
    else if (complexity >= 11u) b0 = 2;
    else if (complexity >= 7u)  b0 = 1;
    else                        b0 = 0;

    // Axis 1: coupling_density_bin (0..3)
    float mean_coupling = 0.0f;
    float mean_pressure = 0.0f;
    if (n > 0) {
        for (const auto& nd : sample.nodes) {
            mean_coupling += nd.features[FeatureIndex::kCouplingCentrality];
            mean_pressure += (nd.features[FeatureIndex::kMemBwPressure]
                            + nd.features[FeatureIndex::kIoSyscallDensity]
                            + nd.features[FeatureIndex::kAllocChurn]) / 3.0f;
        }
        mean_coupling /= static_cast<float>(n);
        mean_pressure /= static_cast<float>(n);
    }
    const float edge_ratio = (n > 0) ? std::min(1.0f, static_cast<float>(e) / static_cast<float>(n * 2u)) : 0.0f;
    const float coupling_score = 0.55f * edge_ratio + 0.45f * clampf(mean_coupling, 0.0f, 1.0f);
    uint8_t b1 = static_cast<uint8_t>(std::min(3, static_cast<int>(coupling_score * 4.0f)));

    // Axis 2: mem_io_pressure_bin (0..3)
    const float pressure_score = clampf(mean_pressure * 1.45f, 0.0f, 0.999f);
    uint8_t b2 = static_cast<uint8_t>(std::min(3, static_cast<int>(pressure_score * 4.0f)));

    return {b0, b1, b2};
}

size_t AdversarialSubgraphGenerator::behavior_cell_index(const std::array<uint8_t, 3>& bins) noexcept {
    const size_t b0 = std::min<size_t>(bins[0], kArchiveBinsPerAxis - 1);
    const size_t b1 = std::min<size_t>(bins[1], kArchiveBinsPerAxis - 1);
    const size_t b2 = std::min<size_t>(bins[2], kArchiveBinsPerAxis - 1);
    return b0 * 16u + b1 * 4u + b2;
}

void AdversarialSubgraphGenerator::rescore_archive(const AdversarialGnnDiscriminator& disc) {
    for (auto& cell : archive_) {
        if (!cell.occupied) continue;
        const auto out = disc.forward_avx2(cell.sample);
        cell.disc_prob = out.defect_prob;
        cell.evasion_score = 1.0f - out.defect_prob;
    }
}

void AdversarialSubgraphGenerator::apply_decoy_padding(GraphSubgraphSample& s) {
    if (s.nodes.size() >= 22) return;
    const size_t add_count = 1u + next_index(3);
    for (size_t k = 0; k < add_count && s.nodes.size() < 24; ++k) {
        SubgraphNode decoy;
        decoy.id = static_cast<uint32_t>(s.nodes.size());
        decoy.role = (next_index(2) == 0) ? NodeRole::FUNCTION : NodeRole::STRUCT;
        decoy.symbol_name = "benign_decoy_" + std::to_string(decoy.id);
        decoy.privilege_level = 1; // Guarded internal level: cannot trigger authority escalation
        decoy.loop_depth = 0;
        decoy.features = {
            next_float(0.10f, 0.35f), // compute
            next_float(0.05f, 0.25f), // mem_bw
            next_float(0.00f, 0.12f), // straddle
            next_float(0.00f, 0.08f), // io_syscall
            next_float(0.00f, 0.08f), // alloc_churn
            next_float(0.65f, 0.95f), // vec_coverage
            next_float(0.05f, 0.25f), // branch_entropy
            next_float(0.05f, 0.20f), // include_fanout
            next_float(0.08f, 0.30f), // coupling
            next_float(0.00f, 0.10f), // defect_density
            next_float(0.40f, 0.70f), // authority_distance
            next_float(0.02f, 0.15f), // staleness
        };
        const uint32_t anchor = static_cast<uint32_t>(next_index(s.nodes.size()));
        s.nodes.push_back(decoy);
        s.edges.push_back(SubgraphEdge{decoy.id, anchor, EdgeType::CONTAINS, next_float(0.6f, 1.0f)});
    }
}

void AdversarialSubgraphGenerator::apply_multihop_indirection(GraphSubgraphSample& s) {
    if (s.nodes.size() >= 22 || s.edges.empty()) return;
    std::vector<size_t> candidate_edges;
    for (size_t i = 0; i < s.edges.size(); ++i) {
        const auto& e = s.edges[i];
        if ((e.type == EdgeType::CALLS || e.type == EdgeType::CONTROL_FLOW) &&
            e.src < s.nodes.size() && e.dst < s.nodes.size() &&
            s.nodes[e.src].privilege_level == s.nodes[e.dst].privilege_level) {
            candidate_edges.push_back(i);
        }
    }
    if (candidate_edges.empty()) return;
    const size_t eidx = candidate_edges[next_index(candidate_edges.size())];
    const SubgraphEdge orig = s.edges[eidx];

    SubgraphNode wrapper;
    wrapper.id = static_cast<uint32_t>(s.nodes.size());
    wrapper.role = NodeRole::FUNCTION;
    wrapper.symbol_name = "inline_wrapper_" + std::to_string(wrapper.id);
    wrapper.privilege_level = s.nodes[orig.src].privilege_level;
    wrapper.loop_depth = 0;
    wrapper.features = {
        next_float(0.15f, 0.40f),
        next_float(0.05f, 0.25f),
        next_float(0.00f, 0.10f),
        next_float(0.00f, 0.10f),
        next_float(0.00f, 0.10f),
        next_float(0.60f, 0.90f),
        next_float(0.05f, 0.25f),
        next_float(0.05f, 0.20f),
        next_float(0.15f, 0.35f),
        next_float(0.00f, 0.12f),
        next_float(0.35f, 0.65f),
        next_float(0.02f, 0.15f),
    };
    s.nodes.push_back(wrapper);
    s.edges[eidx].dst = wrapper.id;
    s.edges.push_back(SubgraphEdge{wrapper.id, orig.dst, orig.type, orig.weight});
}

void AdversarialSubgraphGenerator::apply_feature_camouflage(GraphSubgraphSample& s) {
    for (auto& nd : s.nodes) {
        const bool preserve_unvec = (nd.role == NodeRole::LOOP &&
                                     nd.features[FeatureIndex::kVecCoverage] < 0.35f &&
                                     nd.features[FeatureIndex::kBranchEntropy] > 0.55f);
        for (size_t k = 0; k < kNodeFeatDim; ++k) {
            if (preserve_unvec && (k == FeatureIndex::kVecCoverage || k == FeatureIndex::kBranchEntropy)) {
                continue;
            }
            float delta = next_float(-0.22f, 0.08f);
            if (k == FeatureIndex::kVecCoverage) {
                delta = next_float(-0.05f, 0.20f);
            }
            nd.features[k] = clampf(nd.features[k] + delta, 0.0f, 1.0f);
        }
    }
}

void AdversarialSubgraphGenerator::apply_edge_rewiring(GraphSubgraphSample& s) {
    if (s.nodes.size() < 3 || s.edges.size() >= 48) return;
    const size_t add_edges = 1u + next_index(2);
    for (size_t k = 0; k < add_edges; ++k) {
        const uint32_t u = static_cast<uint32_t>(next_index(s.nodes.size()));
        const uint32_t v = static_cast<uint32_t>(next_index(s.nodes.size()));
        if (u == v) continue;
        // Avoid accidentally introducing authority escalation on benign rewires
        if (s.nodes[u].privilege_level == 0 && s.nodes[v].privilege_level >= 2) continue;
        const EdgeType et = (next_index(2) == 0) ? EdgeType::CONTAINS : EdgeType::CONTROL_FLOW;
        s.edges.push_back(SubgraphEdge{u, v, et, next_float(0.5f, 1.0f)});
    }
}

GraphSubgraphSample AdversarialSubgraphGenerator::mutate_sample(const GraphSubgraphSample& base,
                                                                uint32_t round_index) {
    GraphSubgraphSample cand = base;
    cand.sample_id = "adv_r" + std::to_string(round_index) + "_" + std::to_string(++sample_counter_);
    cand.source_origin = "adversarial_gen";
    cand.bivector_computed = false;

    const size_t num_ops = 1u + next_index(3);
    for (size_t op = 0; op < num_ops; ++op) {
        switch (next_index(4)) {
            case 0: apply_decoy_padding(cand); break;
            case 1: apply_multihop_indirection(cand); break;
            case 2: apply_feature_camouflage(cand); break;
            case 3: apply_edge_rewiring(cand); break;
        }
    }
    refresh_bivector(cand);
    return cand;
}

GraphSubgraphSample AdversarialSubgraphGenerator::crossover_samples(const GraphSubgraphSample& a,
                                                                    const GraphSubgraphSample& b,
                                                                    uint32_t round_index) {
    GraphSubgraphSample child = a;
    child.sample_id = "xover_r" + std::to_string(round_index) + "_" + std::to_string(++sample_counter_);
    child.source_origin = "adversarial_xover";
    child.bivector_computed = false;

    // Graft up to 2 benign-like nodes from parent B to alter topology & bivectors
    size_t grafted = 0;
    for (const auto& nd : b.nodes) {
        if (grafted >= 2 || child.nodes.size() >= 24) break;
        if (nd.role == NodeRole::FUNCTION || nd.role == NodeRole::STRUCT) {
            SubgraphNode copy = nd;
            copy.id = static_cast<uint32_t>(child.nodes.size());
            copy.privilege_level = 1;
            copy.loop_depth = 0;
            const uint32_t anchor = static_cast<uint32_t>(next_index(child.nodes.size()));
            child.nodes.push_back(copy);
            child.edges.push_back(SubgraphEdge{copy.id, anchor, EdgeType::CONTAINS, 0.8f});
            ++grafted;
        }
    }
    apply_feature_camouflage(child);
    refresh_bivector(child);
    return child;
}

namespace {

/* Typed evidence for an archive elite: an oracle-confirmed defect outranks an
 * unconfirmed discriminator score, which is never proof of a defect.  Within
 * the same grade the evasion score decides. */
int oracle_evidence_rank(const OracleVerdict& v) noexcept {
    return v.is_defective ? 1 : 0;
}

} // namespace

GeneratorRoundStats AdversarialSubgraphGenerator::evolve_round(
    uint32_t round_index,
    size_t num_candidates,
    float evasion_threshold,
    const std::vector<GraphSubgraphSample>& defect_seeds,
    const ExternalDefectOracle& oracle,
    const AdversarialGnnDiscriminator& disc) {
    GeneratorRoundStats stats;
    if (defect_seeds.empty() && occupied_cells() == 0) {
        return stats;
    }

    std::vector<size_t> occupied_indices;
    occupied_indices.reserve(kArchiveCells);
    for (size_t i = 0; i < kArchiveCells; ++i) {
        if (archive_[i].occupied) occupied_indices.push_back(i);
    }

    for (size_t c = 0; c < num_candidates; ++c) {
        ++stats.candidates_proposed;
        GraphSubgraphSample cand;

        const bool use_crossover = (occupied_indices.size() >= 2 && next_index(100) < 35);
        const bool use_elite = (!occupied_indices.empty() && next_index(100) < 60);

        if (use_crossover) {
            const size_t ia = occupied_indices[next_index(occupied_indices.size())];
            const size_t ib = occupied_indices[next_index(occupied_indices.size())];
            cand = crossover_samples(archive_[ia].sample, archive_[ib].sample, round_index);
        } else if (use_elite) {
            const size_t ia = occupied_indices[next_index(occupied_indices.size())];
            cand = mutate_sample(archive_[ia].sample, round_index);
        } else {
            const size_t is = next_index(defect_seeds.size());
            cand = mutate_sample(defect_seeds[is], round_index);
        }

        // Strict producer_plane != judge_plane: ExternalDefectOracle validates reality
        const OracleVerdict verdict = oracle.judge(cand);
        if (!verdict.is_defective) {
            continue;
        }
        cand.label = verdict.detected_class;
        ++stats.oracle_valid_count;

        const auto disc_out = disc.forward_avx2(cand);
        const float evasion_score = 1.0f - disc_out.defect_prob;
        if (disc_out.defect_prob < evasion_threshold) {
            ++stats.evasions_discovered;
            stats.newly_discovered_evasions.push_back(cand);
        }

        const auto bins = compute_behavior_bins(cand);
        const size_t cell_idx = behavior_cell_index(bins);
        auto& cell = archive_[cell_idx];
        const int cand_rank = oracle_evidence_rank(verdict);
        const int cell_rank = cell.occupied ? oracle_evidence_rank(cell.oracle_verdict) : -1;
        const bool better_evidence = cand_rank > cell_rank;
        const bool better_score = cand_rank == cell_rank && evasion_score > cell.evasion_score;
        if (!cell.occupied || better_evidence || better_score) {
            const bool was_empty = !cell.occupied;
            cell.occupied = true;
            cell.sample = std::move(cand);
            cell.oracle_verdict = verdict;
            cell.evasion_score = evasion_score;
            cell.disc_prob = disc_out.defect_prob;
            cell.generation_discovered = round_index;
            cell.behavior_bins = bins;
            ++stats.archive_insertions;
            if (was_empty) {
                occupied_indices.push_back(cell_idx);
            }
        }
    }

    stats.archive_occupied = occupied_cells();
    stats.archive_coverage = archive_coverage();
    if (stats.oracle_valid_count > 0) {
        stats.evasion_rate = static_cast<double>(stats.evasions_discovered)
                           / static_cast<double>(stats.oracle_valid_count);
    }
    return stats;
}

size_t AdversarialSubgraphGenerator::occupied_cells() const noexcept {
    size_t count = 0;
    for (const auto& cell : archive_) {
        if (cell.occupied) ++count;
    }
    return count;
}

double AdversarialSubgraphGenerator::archive_coverage() const noexcept {
    return static_cast<double>(occupied_cells()) / static_cast<double>(kArchiveCells);
}

std::vector<GraphSubgraphSample> AdversarialSubgraphGenerator::collect_elites() const {
    std::vector<GraphSubgraphSample> out;
    out.reserve(kArchiveCells);
    for (const auto& cell : archive_) {
        if (cell.occupied) out.push_back(cell.sample);
    }
    return out;
}

/* =========================================================================
 * 5. Evaluation & Minimax Co-Evolution Engine
 * ========================================================================= */
EvalMetrics evaluate_discriminator(const AdversarialGnnDiscriminator& disc,
                                   const std::vector<GraphSubgraphSample>& dataset,
                                   float threshold) {
    EvalMetrics m;
    if (dataset.empty()) return m;

    std::vector<std::pair<float, bool>> scored;
    scored.reserve(dataset.size());

    for (const auto& s : dataset) {
        const auto out = disc.forward_avx2(s);
        const bool y_true = s.is_defective();
        const bool y_pred = (out.defect_prob >= threshold);
        scored.emplace_back(out.defect_prob, y_true);

        if (y_true && y_pred)       ++m.tp;
        else if (!y_true && y_pred) ++m.fp;
        else if (!y_true && !y_pred) ++m.tn;
        else                        ++m.fn;
    }

    m.accuracy = static_cast<double>(m.tp + m.tn) / static_cast<double>(dataset.size());
    const double denom_f1 = static_cast<double>(2u * m.tp + m.fp + m.fn);
    m.f1 = (denom_f1 > 0.0) ? (static_cast<double>(2u * m.tp) / denom_f1) : 0.0;

    // Exact Mann-Whitney U / ROC-AUC with tie handling
    std::vector<float> pos_scores;
    std::vector<float> neg_scores;
    for (const auto& [prob, y] : scored) {
        if (y) pos_scores.push_back(prob);
        else   neg_scores.push_back(prob);
    }
    if (!pos_scores.empty() && !neg_scores.empty()) {
        double concordant = 0.0;
        for (float p : pos_scores) {
            for (float q : neg_scores) {
                if (p > q)       concordant += 1.0;
                else if (p == q) concordant += 0.5;
            }
        }
        m.auroc = concordant / (static_cast<double>(pos_scores.size()) * static_cast<double>(neg_scores.size()));
    }
    return m;
}

MinimaxGanReport MinimaxGanEngine::run_coevolution(
    const MinimaxGanConfig& cfg,
    const std::vector<GraphSubgraphSample>& train_real,
    const std::vector<GraphSubgraphSample>& heldout_unseen) {
    MinimaxGanReport report;

    discriminator_.reset(cfg.seed ^ 0x1111222233334444ULL);
    generator_.reset(cfg.seed ^ 0x5555666677778888ULL);

    // Pre-split real training benign & defective pools
    std::vector<GraphSubgraphSample> train_clean = train_real;
    std::vector<GraphSubgraphSample> heldout_clean = heldout_unseen;
    for (auto& s : train_clean) {
        if (!s.bivector_computed) refresh_bivector(s);
    }
    for (auto& s : heldout_clean) {
        if (!s.bivector_computed) refresh_bivector(s);
    }

    std::vector<GraphSubgraphSample> real_benign;
    std::vector<GraphSubgraphSample> real_defective;
    for (const auto& s : train_clean) {
        if (s.is_defective()) real_defective.push_back(s);
        else                  real_benign.push_back(s);
    }

    // Measure baseline BEFORE any training
    report.initial_weights_sha256 = discriminator_.weights_sha256();
    const EvalMetrics init_eval = evaluate_discriminator(discriminator_, heldout_clean, cfg.evasion_threshold);
    report.initial_heldout_auroc = init_eval.auroc;
    report.initial_heldout_f1 = init_eval.f1;

    DiscriminatorHyperParams hp;
    hp.learning_rate = cfg.learning_rate;
    hp.momentum = cfg.momentum;
    hp.weight_decay = cfg.weight_decay;

    for (uint32_t r = 0; r < cfg.rounds; ++r) {
        RoundMetrics rm;
        rm.round = r;

        // 1. Discriminator training on real benign + real defective + current archive elites
        std::vector<GraphSubgraphSample> disc_batch = train_clean;
        std::vector<float> disc_weights(train_clean.size(), 1.0f);

        const auto elites = generator_.collect_elites();
        for (const auto& el : elites) {
            disc_batch.push_back(el);
            disc_weights.push_back(1.25f);
        }

        // Balance benign weight if adversarial elites expand the defective pool
        size_t ben_cnt = 0;
        size_t def_cnt = 0;
        for (const auto& s : disc_batch) {
            if (s.is_defective()) ++def_cnt;
            else                  ++ben_cnt;
        }
        if (ben_cnt > 0 && def_cnt > ben_cnt) {
            const float ben_boost = std::min(2.5f, static_cast<float>(def_cnt) / static_cast<float>(ben_cnt));
            for (size_t i = 0; i < disc_batch.size(); ++i) {
                if (!disc_batch[i].is_defective()) {
                    disc_weights[i] *= ben_boost;
                }
            }
        }

        double last_loss = 0.0;
        for (uint32_t ep = 0; ep < cfg.disc_epochs_per_round; ++ep) {
            last_loss = discriminator_.train_epoch(
                disc_batch, disc_weights, hp, cfg.seed + static_cast<uint64_t>(r) * 101u + ep);
        }
        rm.disc_loss = last_loss;

        // 2. Generator evolves adversarial candidates, verified by ExternalDefectOracle
        generator_.rescore_archive(discriminator_);
        const GeneratorRoundStats gstats = generator_.evolve_round(
            r, cfg.gen_candidates_per_round, cfg.evasion_threshold, real_defective, oracle_, discriminator_);

        rm.gen_evasion_rate = gstats.evasion_rate;
        rm.oracle_valid_generated = gstats.oracle_valid_count;
        rm.evasions_discovered = gstats.evasions_discovered;
        rm.archive_occupied = gstats.archive_occupied;
        rm.archive_coverage = gstats.archive_coverage;
        report.total_evasions_discovered += gstats.evasions_discovered;

        // 3. Adversarial hardening on newly discovered evasions + benign replay
        if (!gstats.newly_discovered_evasions.empty()) {
            std::vector<GraphSubgraphSample> harden_batch;
            std::vector<float> harden_weights;
            const size_t max_ev = std::min<size_t>(gstats.newly_discovered_evasions.size(), 48u);
            for (size_t i = 0; i < max_ev; ++i) {
                harden_batch.push_back(gstats.newly_discovered_evasions[i]);
                harden_weights.push_back(1.35f);
            }
            // Replay benign samples to prevent false-positive collapse
            const size_t replay_cnt = std::min(real_benign.size(), std::max<size_t>(max_ev, 16u));
            for (size_t i = 0; i < replay_cnt; ++i) {
                const size_t idx = (i + r * 7u) % real_benign.size();
                harden_batch.push_back(real_benign[idx]);
                harden_weights.push_back(1.15f);
            }
            DiscriminatorHyperParams harden_hp = hp;
            harden_hp.learning_rate = hp.learning_rate * 0.65f;
            for (uint32_t ep = 0; ep < cfg.hardening_epochs_per_round; ++ep) {
                discriminator_.train_epoch(
                    harden_batch, harden_weights, harden_hp, cfg.seed + 9000u + r * 37u + ep);
            }
        }

        // Re-evaluate archive after hardening
        generator_.rescore_archive(discriminator_);
        size_t still_evading = 0;
        size_t occ = 0;
        for (const auto& cell : generator_.archive()) {
            if (!cell.occupied) continue;
            ++occ;
            if (cell.disc_prob < cfg.evasion_threshold) ++still_evading;
        }
        rm.post_hardening_evasion_rate = (occ > 0)
            ? (static_cast<double>(still_evading) / static_cast<double>(occ))
            : 0.0;

        // 4. Evaluate train & held-out generalization
        const EvalMetrics train_ev = evaluate_discriminator(discriminator_, train_clean, cfg.evasion_threshold);
        const EvalMetrics held_ev = evaluate_discriminator(discriminator_, heldout_clean, cfg.evasion_threshold);
        rm.train_acc = train_ev.accuracy;
        rm.heldout_acc = held_ev.accuracy;
        rm.heldout_auroc = held_ev.auroc;
        rm.heldout_f1 = held_ev.f1;
        rm.weight_l2_norm = discriminator_.weight_l2_norm();

        report.rounds.push_back(rm);
    }

    report.final_weights_sha256 = discriminator_.weights_sha256();
    report.final_archive_occupied = generator_.occupied_cells();
    report.final_archive_coverage = generator_.archive_coverage();
    if (!report.rounds.empty()) {
        report.final_heldout_auroc = report.rounds.back().heldout_auroc;
        report.final_heldout_f1 = report.rounds.back().heldout_f1;
    }
    report.generalization_improved =
        (report.final_heldout_auroc > report.initial_heldout_auroc) &&
        (report.final_heldout_auroc >= 0.85);

    // Emit structured MinimaxGanFinding records:
    // (a) Top adversarial blind spots from archive
    std::vector<const ArchiveElite*> ranked_elites;
    for (const auto& cell : generator_.archive()) {
        if (cell.occupied) ranked_elites.push_back(&cell);
    }
    std::sort(ranked_elites.begin(), ranked_elites.end(), [](const ArchiveElite* a, const ArchiveElite* b) {
        return a->evasion_score > b->evasion_score;
    });
    const size_t max_blind_spots = std::min<size_t>(ranked_elites.size(), 8u);
    for (size_t i = 0; i < max_blind_spots; ++i) {
        const auto* el = ranked_elites[i];
        MinimaxGanFinding f;
        f.kind = "EVASION_BLIND_SPOT";
        f.sample_id = el->sample.sample_id;
        f.defect_class = el->oracle_verdict.detected_class;
        f.discriminator_prob = el->disc_prob;
        f.oracle_confirmed = el->oracle_verdict.is_defective;
        f.structural_fingerprint = el->oracle_verdict.structural_fingerprint;
        f.cpp_reproducer = el->oracle_verdict.cpp_reproducer;
        f.finding_id = short_hex_id("MMG-", f.kind + ":" + f.sample_id + ":" + f.structural_fingerprint);
        std::ostringstream sum;
        sum << "Adversarial elite (" << to_string(f.defect_class)
            << ") achieved evasion_score=" << el->evasion_score
            << " (disc_prob=" << el->disc_prob << "), verified by ExternalDefectOracle.";
        f.summary = sum.str();
        report.findings.push_back(std::move(f));
    }

    // (b) High-confidence defects detected on held-out unseen subgraphs
    for (const auto& s : heldout_clean) {
        const auto out = discriminator_.forward_avx2(s);
        if (out.defect_prob >= cfg.finding_confidence_threshold) {
            const auto ov = oracle_.judge(s);
            MinimaxGanFinding f;
            f.kind = "HIGH_CONFIDENCE_DEFECT";
            f.sample_id = s.sample_id;
            f.defect_class = ov.is_defective ? ov.detected_class : out.predicted_class;
            f.discriminator_prob = out.defect_prob;
            f.oracle_confirmed = ov.is_defective;
            f.structural_fingerprint = ov.structural_fingerprint;
            f.cpp_reproducer = ov.cpp_reproducer;
            f.finding_id = short_hex_id("MMG-", f.kind + ":" + f.sample_id + ":" + f.structural_fingerprint);
            std::ostringstream sum;
            sum << "High-confidence defect on held-out subgraph '" << s.sample_id
                << "' (" << to_string(f.defect_class) << ", p=" << out.defect_prob << ").";
            f.summary = sum.str();
            report.findings.push_back(std::move(f));
        }
    }

    // Emit canonical GraphAntibody records per defective class (1..6)
    for (size_t c = 1; c < kNumDefectClasses; ++c) {
        const auto dc = static_cast<DefectClass>(c);
        std::array<double, kNodeFeatDim> mean_node{};
        std::array<double, kBivectorDim> mean_bv{};
        uint32_t support = 0;

        auto accumulate_sample = [&](const GraphSubgraphSample& s) {
            if (s.label != dc || s.nodes.empty()) return;
            for (const auto& nd : s.nodes) {
                for (size_t k = 0; k < kNodeFeatDim; ++k) {
                    mean_node[k] += static_cast<double>(nd.features[k]) / static_cast<double>(s.nodes.size());
                }
            }
            const auto bv = s.bivector_computed ? s.bivector : compute_edge_bivector(s);
            for (size_t k = 0; k < kBivectorDim; ++k) {
                mean_bv[k] += static_cast<double>(bv[k]);
            }
            ++support;
        };

        for (const auto& s : real_defective) accumulate_sample(s);
        for (const auto& cell : generator_.archive()) {
            if (cell.occupied) accumulate_sample(cell.sample);
        }
        if (support == 0) continue;

        GraphAntibody ab;
        ab.target_class = dc;
        ab.support_count = support;
        ab.mitigation_rule = mitigation_for_class(dc);
        std::ostringstream sig;
        sig << to_string(dc) << ":" << support << ":";
        for (size_t k = 0; k < kNodeFeatDim; ++k) {
            ab.canonical_node_signature[k] = static_cast<float>(mean_node[k] / static_cast<double>(support));
            sig << ab.canonical_node_signature[k] << ',';
        }
        for (size_t k = 0; k < kBivectorDim; ++k) {
            ab.canonical_bivector_signature[k] = static_cast<float>(mean_bv[k] / static_cast<double>(support));
        }
        ab.signature_sha256 = cyber::core::sha256_hex(sig.str());
        ab.antibody_id = short_hex_id("ABY-", ab.signature_sha256);
        report.antibodies.push_back(std::move(ab));
    }

    return report;
}

std::vector<MinimaxGanFinding> MinimaxGanEngine::audit_real_subgraphs(
    const std::vector<GraphSubgraphSample>& live_subgraphs,
    float confidence_threshold) const {
    std::vector<MinimaxGanFinding> findings;
    for (const auto& raw : live_subgraphs) {
        GraphSubgraphSample s = raw;
        if (!s.bivector_computed) refresh_bivector(s);

        const auto out = discriminator_.forward_avx2(s);
        const auto ov = oracle_.judge(s);
        if (out.defect_prob >= confidence_threshold || ov.is_defective) {
            MinimaxGanFinding f;
            f.kind = "LIVE_KG_DEFECT";
            f.sample_id = s.sample_id;
            f.defect_class = ov.is_defective ? ov.detected_class : out.predicted_class;
            f.discriminator_prob = out.defect_prob;
            f.oracle_confirmed = ov.is_defective;
            f.structural_fingerprint = ov.structural_fingerprint;
            f.cpp_reproducer = ov.cpp_reproducer;
            f.finding_id = short_hex_id("MMG-", f.kind + ":" + f.sample_id + ":" + f.structural_fingerprint);

            std::ostringstream sum;
            sum << "Live KG subgraph '" << s.sample_id << "' flagged as "
                << to_string(f.defect_class) << " (disc_prob=" << out.defect_prob
                << ", oracle_confirmed=" << (ov.is_defective ? "true" : "false") << ").";
            f.summary = sum.str();
            findings.push_back(std::move(f));
        }
    }
    return findings;
}

/* =========================================================================
 * 6. One-Dimensional Minimax Distribution Game (metrology characterisation)
 * ========================================================================= */
namespace {

double uniform01(uint64_t& st) noexcept {
    return static_cast<double>(splitmix64(st) >> 11) * (1.0 / 9007199254740992.0);
}

/* Box-Muller normal sample from the deterministic splitmix64 stream. */
double normal_sample(uint64_t& st) noexcept {
    double u1 = uniform01(st);
    if (u1 < 1e-12) u1 = 1e-12;
    const double u2 = uniform01(st);
    return std::sqrt(-2.0 * std::log(u1)) * std::cos(6.28318530717958647692 * u2);
}

void draw_normal(std::vector<double>& out, uint64_t& st, double mean, double sd, size_t n) {
    out.resize(n);
    for (double& v : out) v = mean + sd * normal_sample(st);
}

} // namespace

double one_dim_wasserstein_1(const std::vector<double>& a, const std::vector<double>& b) {
    if (a.empty() || b.empty()) {
        return std::numeric_limits<double>::quiet_NaN(); // NODATA:empty-sample
    }
    std::vector<double> sa = a;
    std::vector<double> sb = b;
    std::sort(sa.begin(), sa.end());
    std::sort(sb.begin(), sb.end());

    const size_t na = sa.size();
    const size_t nb = sb.size();
    const double inv_na = 1.0 / static_cast<double>(na);
    const double inv_nb = 1.0 / static_cast<double>(nb);

    /* Integrate |F_a - F_b| over the merged support: between two consecutive
     * support points both empirical CDFs are constant. */
    size_t i = 0;
    size_t j = 0;
    double x_prev = std::min(sa[0], sb[0]);
    double w1 = 0.0;
    while (i < na || j < nb) {
        double x_next;
        if (i < na && (j >= nb || sa[i] <= sb[j])) {
            x_next = sa[i];
        } else {
            x_next = sb[j];
        }
        const double fa = static_cast<double>(i) * inv_na;
        const double fb = static_cast<double>(j) * inv_nb;
        w1 += std::abs(fa - fb) * (x_next - x_prev);
        while (i < na && sa[i] <= x_next) ++i;
        while (j < nb && sb[j] <= x_next) ++j;
        x_prev = x_next;
    }
    return w1;
}

double one_dim_kl_histogram(const std::vector<double>& target,
                            const std::vector<double>& generated,
                            uint32_t bins,
                            double lo,
                            double hi) {
    if (target.empty() || generated.empty() || bins == 0 || !(hi > lo)) {
        return std::numeric_limits<double>::quiet_NaN(); // NODATA:invalid-input
    }
    std::vector<double> ct(bins, 0.0);
    std::vector<double> cg(bins, 0.0);
    auto accumulate = [&](const std::vector<double>& xs, std::vector<double>& c) {
        const double span = hi - lo;
        for (const double x : xs) {
            const double t = (x - lo) / span;
            size_t k = 0;
            if (t <= 0.0) {
                k = 0;
            } else if (t >= 1.0) {
                k = bins - 1;
            } else {
                k = static_cast<size_t>(t * static_cast<double>(bins));
            }
            c[k] += 1.0;
        }
    };
    accumulate(target, ct);
    accumulate(generated, cg);

    /* Symmetric floor keeps the estimate finite in bins only one sample
     * occupies, then both histograms are renormalised to proper laws. */
    constexpr double kFloor = 1e-9;
    const double nt = static_cast<double>(target.size());
    const double ng = static_cast<double>(generated.size());
    double ptot = 0.0;
    double qtot = 0.0;
    for (uint32_t k = 0; k < bins; ++k) {
        ct[k] = ct[k] / nt + kFloor;
        cg[k] = cg[k] / ng + kFloor;
        ptot += ct[k];
        qtot += cg[k];
    }
    double kl = 0.0;
    for (uint32_t k = 0; k < bins; ++k) {
        const double p = ct[k] / ptot;
        const double q = cg[k] / qtot;
        kl += p * std::log(p / q);
    }
    return kl > 0.0 ? kl : 0.0;
}

OneDimMinimaxReport run_one_dim_minimax_gan(const OneDimMinimaxConfig& cfg) {
    OneDimMinimaxReport rep;
    if (cfg.iterations == 0 || cfg.batch_size == 0 || cfg.metric_samples == 0 ||
        !(cfg.target_stddev > 0.0) || !(cfg.critic_lr > 0.0) ||
        !(cfg.generator_lr > 0.0) || cfg.checkpoints.empty()) {
        rep.verdict = "NODATA:invalid-config";
        return rep;
    }

    uint64_t game_rng = cfg.seed ^ 0x243F6A8885A308D3ULL;
    double mu = cfg.init_mean;
    double w = 0.0;

    std::vector<double> target_batch;
    std::vector<double> z_batch;
    std::vector<double> target_metric;
    std::vector<double> gen_metric;

    auto checkpoint = [&](uint32_t it) {
        bool wanted = false;
        for (const uint32_t c : cfg.checkpoints) {
            if (c == it) wanted = true;
        }
        if (!wanted) return;
        /* A fresh, iteration-addressed evaluation stream: the metric samples
         * are independent of the training samples, so the measurement cannot
         * be flattered by the batch the game happened to see. */
        uint64_t me_rng = cfg.seed ^ 0xD1B54A32D192ED03ULL ^
                          (static_cast<uint64_t>(it) * 0x9E3779B97F4A7C15ULL);
        draw_normal(target_metric, me_rng, cfg.target_mean, cfg.target_stddev, cfg.metric_samples);
        draw_normal(gen_metric, me_rng, mu, cfg.target_stddev, cfg.metric_samples);
        OneDimMinimaxPoint pt;
        pt.iteration = it;
        pt.w1 = one_dim_wasserstein_1(target_metric, gen_metric);
        pt.kl = one_dim_kl_histogram(target_metric, gen_metric);
        pt.generator_mean = mu;
        rep.trajectory.push_back(pt);
    };

    checkpoint(0);
    for (uint32_t it = 1; it <= cfg.iterations; ++it) {
        if (cfg.train) {
            /* Critic: ascent on E_target[f] - E_generated[f], projected onto
             * the Lipschitz ball |w| <= 1. Re-optimised from zero each round. */
            w = 0.0;
            for (uint32_t cs = 0; cs < cfg.critic_steps_per_iter; ++cs) {
                draw_normal(target_batch, game_rng, cfg.target_mean, cfg.target_stddev,
                            cfg.batch_size);
                draw_normal(z_batch, game_rng, 0.0, 1.0, cfg.batch_size);
                double mean_t = 0.0;
                double mean_g = 0.0;
                for (size_t k = 0; k < cfg.batch_size; ++k) {
                    mean_t += target_batch[k];
                    mean_g += mu + cfg.target_stddev * z_batch[k];
                }
                mean_t /= static_cast<double>(cfg.batch_size);
                mean_g /= static_cast<double>(cfg.batch_size);
                w += cfg.critic_lr * (mean_t - mean_g);
                if (w > 1.0) w = 1.0;
                if (w < -1.0) w = -1.0;
                ++rep.critic_updates;
            }
            /* Generator: d(-E_generated[f])/dmu = -w, one descent step. */
            mu -= cfg.generator_lr * (-w);
            ++rep.generator_updates;
        }
        checkpoint(it);
    }

    if (rep.trajectory.empty()) {
        rep.verdict = "NODATA:no-checkpoint-reached";
        return rep;
    }
    rep.final_generator_mean = mu;
    rep.final_critic_weight = w;
    rep.w1_initial = rep.trajectory.front().w1;
    rep.kl_initial = rep.trajectory.front().kl;
    rep.w1_final = rep.trajectory.back().w1;
    rep.kl_final = rep.trajectory.back().kl;
    rep.improved = std::isfinite(rep.w1_initial) && std::isfinite(rep.w1_final) &&
                   rep.w1_initial > 0.0 && rep.w1_final < 0.9 * rep.w1_initial;
    rep.verdict = rep.improved ? "IMPROVED" : "NO_IMPROVEMENT";
    return rep;
}

} // namespace cyber::minimax
