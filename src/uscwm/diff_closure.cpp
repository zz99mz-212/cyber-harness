// src/uscwm/diff_closure.cpp
//
// Plan 31 · Wave 8 · Lane L8.2 (REQ-31-17). Differential-v4 hybrid reverse
// closure: sparse sorted-ordinal levels until the frontier exceeds N/64, then
// a 256-bit dense bitset sweep. The scalar word loop is the parity oracle for
// the AVX2 kernel.

#include "cyber/uscwm_store.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <vector>

#if defined(__x86_64__)
#include <immintrin.h>
#endif

namespace cyber::uscwm {

#if defined(__x86_64__)
__attribute__((target("avx2,fma")))
static uint64_t bitset_or_andnot_avx2(uint64_t* visited, const uint64_t* frontier,
                                     uint64_t* next_frontier, size_t n_words) noexcept {
    uint64_t added_any = 0;
    size_t i = 0;
    for (; i + 4 <= n_words; i += 4) {
        const __m256i v = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(visited + i));
        const __m256i f = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(frontier + i));
        const __m256i newly = _mm256_andnot_si256(v, f);
        const __m256i updated = _mm256_or_si256(v, newly);
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(visited + i), updated);
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(next_frontier + i), newly);
        if (!_mm256_testz_si256(newly, newly)) added_any = 1;
    }
    for (; i < n_words; ++i) {
        const uint64_t newly = frontier[i] & ~visited[i];
        visited[i] |= newly;
        next_frontier[i] = newly;
        if (newly != 0) added_any = 1;
    }
    return added_any;
}
#endif

ClosureResult compute_reverse_closure_hybrid(uint32_t num_nodes,
                                             const uint32_t* rev_row_ptr,
                                             const UscwmEdge* rev_edges,
                                             const std::vector<uint32_t>& seed_changed_nodes,
                                             bool allow_avx2) {
    ClosureResult res{};
    if (num_nodes == 0 || rev_row_ptr == nullptr || seed_changed_nodes.empty()) return res;
    if (rev_edges == nullptr && rev_row_ptr[num_nodes] != 0) return res;

    const size_t n_words = (static_cast<size_t>(num_nodes) + 63u) / 64u;
    std::vector<uint64_t> visited(n_words, 0);
    std::vector<uint32_t> frontier;
    frontier.reserve(seed_changed_nodes.size() * 2u);

    for (uint32_t seed : seed_changed_nodes) {
        if (seed >= num_nodes) continue;
        const uint64_t mask = 1ULL << (seed & 63u);
        if ((visited[seed >> 6u] & mask) == 0) {
            visited[seed >> 6u] |= mask;
            frontier.push_back(seed);
            res.impacted_nodes.push_back(seed);
        }
    }

    // Switch to the dense sweep once a level is wider than N/64 ordinals.
    const size_t dense_threshold = static_cast<size_t>(num_nodes) / 64u;
    std::vector<uint64_t> candidate_bits;
    std::vector<uint64_t> next_bits;

    while (!frontier.empty()) {
        ++res.bfs_depth;
        if (frontier.size() <= dense_threshold) {
            // Sparse sorted-ordinal merge.
            std::vector<uint32_t> next;
            for (const uint32_t node : frontier) {
                for (uint32_t e = rev_row_ptr[node]; e < rev_row_ptr[node + 1]; ++e) {
                    const uint32_t pred = rev_edges[e].dst_node;
                    if (pred >= num_nodes) continue;
                    const uint64_t mask = 1ULL << (pred & 63u);
                    if ((visited[pred >> 6u] & mask) == 0) {
                        visited[pred >> 6u] |= mask;
                        next.push_back(pred);
                        res.impacted_nodes.push_back(pred);
                    }
                }
            }
            std::sort(next.begin(), next.end());
            next.erase(std::unique(next.begin(), next.end()), next.end());
            frontier = std::move(next);
        } else {
            // Dense bitset mode over the whole ordinal space.
            candidate_bits.assign(n_words, 0);
            next_bits.assign(n_words, 0);
            for (const uint32_t node : frontier) {
                for (uint32_t e = rev_row_ptr[node]; e < rev_row_ptr[node + 1]; ++e) {
                    const uint32_t pred = rev_edges[e].dst_node;
                    if (pred < num_nodes) candidate_bits[pred >> 6u] |= (1ULL << (pred & 63u));
                }
            }
            uint64_t any = 0;
#if defined(__x86_64__)
            if (allow_avx2) {
                res.used_dense_avx2 = true;
                any = bitset_or_andnot_avx2(visited.data(), candidate_bits.data(),
                                           next_bits.data(), n_words);
            } else
#endif
            {
                (void)allow_avx2;
                for (size_t w = 0; w < n_words; ++w) {
                    const uint64_t newly = candidate_bits[w] & ~visited[w];
                    visited[w] |= newly;
                    next_bits[w] = newly;
                    if (newly != 0) any = 1;
                }
            }
            frontier.clear();
            if (any == 0) break;
            for (size_t w = 0; w < n_words; ++w) {
                uint64_t bits = next_bits[w];
                while (bits != 0) {
                    const unsigned tz = static_cast<unsigned>(__builtin_ctzll(bits));
                    const uint32_t pred = static_cast<uint32_t>((w << 6u) + tz);
                    if (pred < num_nodes) {
                        frontier.push_back(pred);
                        res.impacted_nodes.push_back(pred);
                    }
                    bits &= (bits - 1ULL);
                }
            }
        }
    }

    std::sort(res.impacted_nodes.begin(), res.impacted_nodes.end());
    res.impacted_nodes.erase(
        std::unique(res.impacted_nodes.begin(), res.impacted_nodes.end()),
        res.impacted_nodes.end());
    return res;
}

}  // namespace cyber::uscwm
