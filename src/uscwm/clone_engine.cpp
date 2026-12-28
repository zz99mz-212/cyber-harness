// USCWM P4: three-stage Type 1-4 clone engine.
//   Stage 1  bottom-up Merkle AST hashes (T1 exact, T2 normalized identifiers,
//            T3 normalized identifiers + literals)
//   Stage 2  64-hash MinHash (AVX2 _mm256_min_epu32 + scalar oracle),
//            32x2 LSH banding and SA-IS / Kasai O(n) LCP token matching
//   Stage 3  weighted Zhang-Shasha tree edit distance on LSH candidates only
// See include/cyber/clone_engine.hpp for the contract.

#include "cyber/clone_engine.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <map>
#include <stdexcept>
#include <unordered_map>
#include <utility>
#include <vector>

#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>
#endif

namespace cyber::uscwm {
namespace {

constexpr uint32_t kIdentifierSentinel = 0xFFFFFFFFu;
constexpr uint32_t kLiteralSentinel    = 0xFFFFFFFEu;
constexpr uint32_t kMinHashHashes      = 64;

uint64_t mix64(uint64_t x) noexcept {
    x ^= x >> 30;
    x *= 0xBF58476D1CE4E5B9ULL;
    x ^= x >> 27;
    x *= 0x94D049BB133111EBULL;
    x ^= x >> 31;
    return x;
}

constexpr uint32_t mix32(uint32_t x) noexcept {
    x ^= x >> 16;
    x *= 0x7FEB352DU;
    x ^= x >> 15;
    x *= 0x846CA68BU;
    x ^= x >> 16;
    return x;
}

struct SeedTable {
    uint32_t v[kMinHashHashes];
};

constexpr SeedTable make_seeds() noexcept {
    SeedTable table{};
    for (uint32_t i = 0; i < kMinHashHashes; ++i) {
        table.v[i] = mix32(0x9E3779B9u * (i + 1u));
    }
    return table;
}

constexpr SeedTable kSeeds = make_seeds();

uint32_t structural_token(const AstNode& node) noexcept {
    return mix32(node.kind ^ (static_cast<uint32_t>(node.role) * 0x9E3779B9u));
}

// Post-order of the subtree rooted at `root` (global node ids, children first).
std::vector<uint32_t> postorder_subtree(const Ast& ast, uint32_t root) {
    std::vector<uint32_t> order;
    if (ast.nodes.empty() || root >= ast.nodes.size()) return order;
    order.reserve(ast.nodes.size());
    std::vector<std::pair<uint32_t, size_t>> stack{{root, 0}};
    while (!stack.empty()) {
        auto& [u, child] = stack.back();
        if (child < ast.nodes[u].children.size()) {
            const uint32_t v = ast.nodes[u].children[child++];
            if (v >= ast.nodes.size()) {
                throw std::invalid_argument("Ast child index out of range");
            }
            stack.push_back({v, 0});
        } else {
            order.push_back(u);
            stack.pop_back();
        }
    }
    return order;
}

uint64_t merkle_node(uint32_t kind, uint32_t role, uint32_t label,
                     const std::vector<uint32_t>& children,
                     const std::vector<uint64_t>& child_hash) noexcept {
    uint64_t x = mix64(0x9E3779B97F4A7C15ULL ^ kind);
    x          = mix64(x ^ (static_cast<uint64_t>(role) << 32) ^ label);
    x          = mix64(x ^ static_cast<uint64_t>(children.size()));
    for (const uint32_t c : children) x = mix64(x ^ child_hash[c]);
    return x;
}

/* ============================ MinHash kernels ========================== */

#if defined(__x86_64__) || defined(__i386__)
__attribute__((target("avx2"))) void minhash64_avx2_impl(const uint32_t* tokens, size_t n,
                                                        uint32_t out[64]) noexcept {
    __m256i acc[8];
    const __m256i ones = _mm256_set1_epi32(-1);
    for (int lane = 0; lane < 8; ++lane) acc[lane] = ones;

    const __m256i mul1 = _mm256_set1_epi32(static_cast<int>(0x7FEB352DU));
    const __m256i mul2 = _mm256_set1_epi32(static_cast<int>(0x846CA68BU));

    for (size_t t = 0; t < n; ++t) {
        const __m256i token = _mm256_set1_epi32(static_cast<int>(tokens[t]));
        for (int lane = 0; lane < 8; ++lane) {
            __m256i h = _mm256_xor_si256(
                token, _mm256_loadu_si256(reinterpret_cast<const __m256i*>(kSeeds.v + lane * 8)));
            h = _mm256_xor_si256(h, _mm256_srli_epi32(h, 16));
            h = _mm256_mullo_epi32(h, mul1);
            h = _mm256_xor_si256(h, _mm256_srli_epi32(h, 15));
            h = _mm256_mullo_epi32(h, mul2);
            h = _mm256_xor_si256(h, _mm256_srli_epi32(h, 16));
            acc[lane] = _mm256_min_epu32(acc[lane], h);
        }
    }
    for (int lane = 0; lane < 8; ++lane) {
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(out + lane * 8), acc[lane]);
    }
}
#endif

/* ============================== SA-IS ================================= */

std::vector<int> sa_is_int(const std::vector<int>& s, int upper) {
    const int n = static_cast<int>(s.size());
    if (n == 0) return {};
    if (n == 1) return {0};
    if (n == 2) return s[0] < s[1] ? std::vector<int>{0, 1} : std::vector<int>{1, 0};

    std::vector<int>  sa(n, -1);
    std::vector<bool> ls(n, false);
    for (int i = n - 2; i >= 0; --i) {
        ls[i] = (s[i] == s[i + 1]) ? ls[i + 1] : (s[i] < s[i + 1]);
    }

    std::vector<int> sum_l(static_cast<size_t>(upper) + 1, 0);
    std::vector<int> sum_s(static_cast<size_t>(upper) + 1, 0);
    for (int i = 0; i < n; ++i) {
        if (!ls[i]) {
            ++sum_s[s[i]];
        } else {
            ++sum_l[s[i] + 1];
        }
    }
    for (int i = 0; i <= upper; ++i) {
        sum_s[i] += sum_l[i];
        if (i < upper) sum_l[i + 1] += sum_s[i];
    }

    auto induce = [&](const std::vector<int>& lms) {
        std::fill(sa.begin(), sa.end(), -1);
        std::vector<int> buf(static_cast<size_t>(upper) + 1, 0);
        std::copy(sum_s.begin(), sum_s.end(), buf.begin());
        for (const int d : lms) {
            if (d == n) continue;
            sa[buf[s[d]]++] = d;
        }
        std::copy(sum_l.begin(), sum_l.end(), buf.begin());
        sa[buf[s[n - 1]]++] = n - 1;
        for (int i = 0; i < n; ++i) {
            const int v = sa[i];
            if (v >= 1 && !ls[v - 1]) sa[buf[s[v - 1]]++] = v - 1;
        }
        std::copy(sum_l.begin(), sum_l.end(), buf.begin());
        for (int i = n - 1; i >= 0; --i) {
            const int v = sa[i];
            if (v >= 1 && ls[v - 1]) sa[--buf[s[v - 1] + 1]] = v - 1;
        }
    };

    std::vector<int> lms_map(static_cast<size_t>(n) + 1, -1);
    int              m = 0;
    for (int i = 1; i < n; ++i) {
        if (!ls[i - 1] && ls[i]) lms_map[i] = m++;
    }
    std::vector<int> lms;
    lms.reserve(static_cast<size_t>(m));
    for (int i = 1; i < n; ++i) {
        if (!ls[i - 1] && ls[i]) lms.push_back(i);
    }
    induce(lms);

    if (m > 0) {
        std::vector<int> sorted_lms;
        sorted_lms.reserve(static_cast<size_t>(m));
        for (const int v : sa) {
            if (v >= 0 && lms_map[v] != -1) sorted_lms.push_back(v);
        }
        std::vector<int> rec_s(static_cast<size_t>(m), 0);
        int              rec_upper = 0;
        rec_s[lms_map[sorted_lms[0]]] = 0;
        for (int i = 1; i < m; ++i) {
            int l = sorted_lms[i - 1];
            int r = sorted_lms[i];
            const int end_l = (lms_map[l] + 1 < m) ? lms[lms_map[l] + 1] : n;
            const int end_r = (lms_map[r] + 1 < m) ? lms[lms_map[r] + 1] : n;
            bool same = true;
            if (end_l - l != end_r - r) {
                same = false;
            } else {
                while (l < end_l) {
                    if (s[l] != s[r]) break;
                    ++l;
                    ++r;
                }
                if (l == n || s[l] != s[r]) same = false;
            }
            if (!same) ++rec_upper;
            rec_s[lms_map[sorted_lms[i]]] = rec_upper;
        }
        const std::vector<int> rec_sa = sa_is_int(rec_s, rec_upper);
        for (int i = 0; i < m; ++i) sorted_lms[i] = lms[rec_sa[i]];
        induce(sorted_lms);
    }
    return sa;
}

/* ============================== TED =================================== */

struct SubtreeIndex {
    std::vector<uint32_t> po;  // global node ids, post-order
    std::vector<uint32_t> lmd; // 1-based, parallel to po
};

SubtreeIndex index_subtree(const Ast& ast, uint32_t root) {
    SubtreeIndex idx;
    idx.po = postorder_subtree(ast, root);
    const uint32_t n = static_cast<uint32_t>(idx.po.size());
    idx.lmd.assign(n + 1, 0);
    if (n == 0) return idx;

    std::vector<uint32_t> pos(ast.nodes.size(), 0);
    for (uint32_t i = 1; i <= n; ++i) pos[idx.po[i - 1]] = i;
    for (uint32_t i = 1; i <= n; ++i) {
        const AstNode& node = ast.nodes[idx.po[i - 1]];
        idx.lmd[i] = node.children.empty() ? i : idx.lmd[pos[node.children.front()]];
    }
    return idx;
}

std::vector<uint32_t> keyroots_of(const std::vector<uint32_t>& lmd) {
    const uint32_t n = static_cast<uint32_t>(lmd.size()) - 1;
    std::vector<uint32_t> last(n + 1, 0);
    for (uint32_t i = 1; i <= n; ++i) last[lmd[i]] = i;
    std::vector<uint32_t> keyroots;
    for (uint32_t i = 1; i <= n; ++i) {
        if (last[lmd[i]] == i) keyroots.push_back(i);
    }
    return keyroots;
}

} // namespace

/* ============================ MinHash API ============================= */

void minhash64_scalar(const uint32_t* tokens, size_t n, uint32_t out[64]) noexcept {
    for (uint32_t i = 0; i < kMinHashHashes; ++i) out[i] = std::numeric_limits<uint32_t>::max();
    for (size_t t = 0; t < n; ++t) {
        const uint32_t token = tokens[t];
        for (uint32_t i = 0; i < kMinHashHashes; ++i) {
            out[i] = std::min(out[i], mix32(token ^ kSeeds.v[i]));
        }
    }
}

void minhash64_avx2(const uint32_t* tokens, size_t n, uint32_t out[64]) noexcept {
#if defined(__x86_64__) || defined(__i386__)
    if (__builtin_cpu_supports("avx2")) {
        minhash64_avx2_impl(tokens, n, out);
        return;
    }
#endif
    minhash64_scalar(tokens, n, out);
}

double minhash_jaccard(const uint32_t sig_a[64], const uint32_t sig_b[64]) noexcept {
    uint32_t matches = 0;
    for (uint32_t i = 0; i < kMinHashHashes; ++i) {
        if (sig_a[i] == sig_b[i]) ++matches;
    }
    return static_cast<double>(matches) / static_cast<double>(kMinHashHashes);
}

/* ============================= suffix array =========================== */

std::vector<uint32_t> sais_suffix_array(const std::vector<uint32_t>& s) {
    if (s.empty()) return {};
    std::vector<uint32_t> alphabet = s;
    std::sort(alphabet.begin(), alphabet.end());
    alphabet.erase(std::unique(alphabet.begin(), alphabet.end()), alphabet.end());

    std::vector<int> mapped(s.size(), 0);
    for (size_t i = 0; i < s.size(); ++i) {
        const auto it = std::lower_bound(alphabet.begin(), alphabet.end(), s[i]);
        mapped[i] = static_cast<int>(it - alphabet.begin());
    }
    const int upper = static_cast<int>(alphabet.size()) - 1;
    const std::vector<int> sa = sa_is_int(mapped, upper);
    std::vector<uint32_t> out(sa.size(), 0);
    for (size_t i = 0; i < sa.size(); ++i) out[i] = static_cast<uint32_t>(sa[i]);
    return out;
}

std::vector<uint32_t> kasai_lcp(const std::vector<uint32_t>& s,
                               const std::vector<uint32_t>& sa) {
    const size_t n = s.size();
    std::vector<uint32_t> lcp(n, 0);
    if (n == 0 || sa.size() != n) return lcp;
    std::vector<uint32_t> rank(n, 0);
    for (size_t i = 0; i < n; ++i) rank[sa[i]] = static_cast<uint32_t>(i);
    uint32_t h = 0;
    for (size_t i = 0; i < n; ++i) {
        const uint32_t r = rank[i];
        if (r == 0) {
            h = 0;
            continue;
        }
        const size_t j = sa[r - 1];
        while (i + h < n && j + h < n && s[i + h] == s[j + h]) ++h;
        lcp[r] = h;
        if (h > 0) --h;
    }
    return lcp;
}

uint32_t longest_common_substring(const std::vector<uint32_t>& a,
                                  const std::vector<uint32_t>& b) {
    if (a.empty() || b.empty()) return 0;
    uint32_t max_token = 0;
    for (const uint32_t t : a) max_token = std::max(max_token, t);
    for (const uint32_t t : b) max_token = std::max(max_token, t);
    // Two distinct separators larger than every token (tokens are AST ids).
    const uint32_t sep_a = max_token + 1;
    const uint32_t sep_b = max_token + 2;

    std::vector<uint32_t> joined;
    joined.reserve(a.size() + b.size() + 2);
    joined.insert(joined.end(), a.begin(), a.end());
    joined.push_back(sep_a);
    joined.insert(joined.end(), b.begin(), b.end());
    joined.push_back(sep_b);

    std::vector<uint8_t> origin(joined.size(), 0);
    for (size_t i = 0; i < a.size(); ++i) origin[i] = 1;
    for (size_t i = 0; i < b.size(); ++i) origin[a.size() + 1 + i] = 2;

    const std::vector<uint32_t> sa = sais_suffix_array(joined);
    const std::vector<uint32_t> lcp = kasai_lcp(joined, sa);
    uint32_t best = 0;
    for (size_t i = 1; i < joined.size(); ++i) {
        const uint8_t o1 = origin[sa[i - 1]];
        const uint8_t o2 = origin[sa[i]];
        if (o1 != 0 && o2 != 0 && o1 != o2) best = std::max(best, lcp[i]);
    }
    return best;
}

/* ============================ Merkle hashes =========================== */

MerkleHashes compute_merkle_hashes(const Ast& ast) {
    MerkleHashes hashes;
    const size_t n = ast.nodes.size();
    hashes.t1.assign(n, 0);
    hashes.t2.assign(n, 0);
    hashes.t3.assign(n, 0);
    hashes.subtree_size.assign(n, 0);
    hashes.tin.assign(n, 0);
    hashes.tout.assign(n, 0);
    if (n == 0) return hashes;

    std::vector<uint32_t>          order;
    std::vector<uint8_t>           state(n, 0);
    std::vector<std::pair<uint32_t, size_t>> stack;
    order.reserve(n);
    uint32_t timer = 0;

    state[0]      = 1;
    hashes.tin[0] = timer++;
    stack.push_back({0, 0});
    while (!stack.empty()) {
        auto& [u, child] = stack.back();
        if (child < ast.nodes[u].children.size()) {
            const uint32_t v = ast.nodes[u].children[child++];
            if (v >= n) throw std::invalid_argument("Ast child index out of range");
            if (state[v] == 1) throw std::invalid_argument("Ast contains a cycle");
            if (state[v] == 0) {
                state[v]      = 1;
                hashes.tin[v] = timer++;
                stack.push_back({v, 0});
            }
        } else {
            order.push_back(u);
            hashes.tout[u] = timer++;
            state[u]       = 2;
            stack.pop_back();
        }
    }
    if (order.size() != n) throw std::invalid_argument("Ast must be one rooted tree");

    for (const uint32_t u : order) {
        const AstNode& node = ast.nodes[u];
        uint32_t       size = 1;
        for (const uint32_t c : node.children) size += hashes.subtree_size[c];
        hashes.subtree_size[u] = size;

        hashes.t1[u] = merkle_node(node.kind, static_cast<uint32_t>(node.role), node.label,
                                   node.children, hashes.t1);

        const uint32_t label_t2 =
            node.role == NodeRole::Identifier ? kIdentifierSentinel : node.label;
        hashes.t2[u] = merkle_node(node.kind, static_cast<uint32_t>(node.role), label_t2,
                                   node.children, hashes.t2);

        uint32_t label_t3 = node.label;
        if (node.role == NodeRole::Identifier) {
            label_t3 = kIdentifierSentinel;
        } else if (node.role == NodeRole::Literal) {
            label_t3 = kLiteralSentinel;
        }
        hashes.t3[u] = merkle_node(node.kind, static_cast<uint32_t>(node.role), label_t3,
                                   node.children, hashes.t3);
    }
    return hashes;
}

bool is_ancestor(const MerkleHashes& hashes, uint32_t ancestor, uint32_t node) noexcept {
    if (ancestor >= hashes.tin.size() || node >= hashes.tin.size()) return false;
    if (ancestor == node) return true;
    return hashes.tin[ancestor] <= hashes.tin[node] && hashes.tout[node] <= hashes.tout[ancestor];
}

std::vector<uint32_t> subtree_tokens(const Ast& ast, uint32_t root) {
    std::vector<uint32_t> tokens;
    for (const uint32_t u : postorder_subtree(ast, root)) {
        tokens.push_back(structural_token(ast.nodes[u]));
    }
    return tokens;
}

/* =============================== TED ================================== */

double zhang_shasha_ted(const Ast& a, uint32_t root_a, const Ast& b, uint32_t root_b,
                        const TedWeights& weights) {
    if (a.nodes.empty() || b.nodes.empty()) return 0.0;
    const SubtreeIndex ia = index_subtree(a, root_a);
    const SubtreeIndex ib = index_subtree(b, root_b);
    const uint32_t     n  = static_cast<uint32_t>(ia.po.size());
    const uint32_t     m  = static_cast<uint32_t>(ib.po.size());
    if (n == 0 || m == 0) return 0.0;

    const size_t stride = static_cast<size_t>(m) + 1;
    std::vector<double> fd(static_cast<size_t>(n + 1) * stride, 0.0);
    std::vector<double> td(static_cast<size_t>(n + 1) * stride, 0.0);
    auto at = [&](uint32_t i, uint32_t j) -> double& {
        return fd[static_cast<size_t>(i) * stride + j];
    };
    auto dist = [&](uint32_t i, uint32_t j) -> double& {
        return td[static_cast<size_t>(i) * stride + j];
    };

    const std::vector<uint32_t> kr_a = keyroots_of(ia.lmd);
    const std::vector<uint32_t> kr_b = keyroots_of(ib.lmd);

    auto relabel_cost = [&](uint32_t di, uint32_t dj) noexcept {
        const AstNode& x = a.nodes[ia.po[di - 1]];
        const AstNode& y = b.nodes[ib.po[dj - 1]];
        if (x.kind != y.kind) return weights.relabel_diff_kind;
        if (x.role != y.role) return weights.relabel_diff_role;
        if (x.label == y.label) return 0.0;
        return weights.relabel_same_role;
    };

    for (const uint32_t ki : kr_a) {
        for (const uint32_t kj : kr_b) {
            const uint32_t li = ia.lmd[ki];
            const uint32_t lj = ib.lmd[kj];
            at(li - 1, lj - 1) = 0.0;
            for (uint32_t di = li; di <= ki; ++di) {
                at(di, lj - 1) = at(di - 1, lj - 1) + weights.delete_node;
            }
            for (uint32_t dj = lj; dj <= kj; ++dj) {
                at(li - 1, dj) = at(li - 1, dj - 1) + weights.insert_node;
            }
            for (uint32_t di = li; di <= ki; ++di) {
                for (uint32_t dj = lj; dj <= kj; ++dj) {
                    double best = std::min(at(di - 1, dj) + weights.delete_node,
                                           at(di, dj - 1) + weights.insert_node);
                    if (ia.lmd[di] == li && ib.lmd[dj] == lj) {
                        best = std::min(best, at(di - 1, dj - 1) + relabel_cost(di, dj));
                    } else {
                        best = std::min(best,
                                        at(ia.lmd[di] - 1, ib.lmd[dj] - 1) + dist(di, dj));
                    }
                    at(di, dj) = best;
                }
            }
            dist(ki, kj) = at(ki, kj);
        }
    }
    return dist(n, m);
}

double tree_similarity(double ted, uint32_t size_a, uint32_t size_b) noexcept {
    const uint32_t denom = std::max(size_a, size_b);
    if (denom == 0) return 1.0;
    const double sim = 1.0 - ted / static_cast<double>(denom);
    return std::clamp(sim, 0.0, 1.0);
}

/* =============================== LSH ================================== */

std::vector<LshCandidate> lsh_candidates(std::span<const uint32_t> signatures,
                                        uint32_t                   count,
                                        const MinHashConfig&       config) {
    std::vector<LshCandidate> out;
    if (count < 2 || config.rows == 0 || config.bands == 0) return out;
    if (signatures.size() < static_cast<size_t>(count) * kMinHashHashes) return out;

    std::map<std::pair<uint32_t, uint64_t>, std::vector<uint32_t>> buckets;
    std::map<std::pair<uint32_t, uint32_t>, uint32_t>              hits;

    for (uint32_t band = 0; band < config.bands; ++band) {
        buckets.clear();
        for (uint32_t i = 0; i < count; ++i) {
            uint64_t key = 0xCBF29CE484222325ULL ^ band;
            for (uint32_t r = 0; r < config.rows; ++r) {
                const uint32_t idx = (band * config.rows + r) % kMinHashHashes;
                key = (key ^ signatures[static_cast<size_t>(i) * kMinHashHashes + idx]) *
                      0x100000001B3ULL;
            }
            buckets[{band, key}].push_back(i);
        }
        for (const auto& [key, bucket] : buckets) {
            (void)key;
            for (size_t x = 0; x < bucket.size(); ++x) {
                for (size_t y = x + 1; y < bucket.size(); ++y) {
                    uint32_t lo = std::min(bucket[x], bucket[y]);
                    uint32_t hi = std::max(bucket[x], bucket[y]);
                    ++hits[{lo, hi}];
                }
            }
        }
    }

    for (const auto& [pair, band_hits] : hits) {
        if (band_hits < config.band_hits) continue;
        LshCandidate candidate;
        candidate.a         = pair.first;
        candidate.b         = pair.second;
        candidate.band_hits = band_hits;
        candidate.jaccard   = minhash_jaccard(signatures.data() + pair.first * kMinHashHashes,
                                             signatures.data() + pair.second * kMinHashHashes);
        out.push_back(candidate);
    }
    std::sort(out.begin(), out.end(), [](const LshCandidate& x, const LshCandidate& y) {
        if (x.a != y.a) return x.a < y.a;
        return x.b < y.b;
    });
    return out;
}

/* ============================= classifier ============================= */

CloneType classify_pair(const Ast& ast, const MerkleHashes& hashes, uint32_t a, uint32_t b,
                        const CloneConfig& config, ClonePair* detail) {
    const uint32_t n = static_cast<uint32_t>(ast.nodes.size());
    if (a >= n || b >= n || a == b) return CloneType::None;
    if (hashes.subtree_size[a] < config.min_nodes ||
        hashes.subtree_size[b] < config.min_nodes) {
        return CloneType::None;
    }

    const uint32_t lo = std::min(a, b);
    const uint32_t hi = std::max(a, b);
    CloneType      type = CloneType::None;
    if (hashes.t1[a] == hashes.t1[b]) {
        type = CloneType::Type1;
    } else if (hashes.t2[a] == hashes.t2[b]) {
        type = CloneType::Type2;
    } else if (hashes.t3[a] == hashes.t3[b]) {
        type = CloneType::Type3;
    }

    if (detail != nullptr) {
        *detail            = ClonePair{};
        detail->a          = lo;
        detail->b          = hi;
        detail->type       = type;
        detail->jaccard    = type == CloneType::None ? 0.0 : 1.0;
    }
    if (type != CloneType::None) return type;

    const std::vector<uint32_t> tokens_a = subtree_tokens(ast, a);
    const std::vector<uint32_t> tokens_b = subtree_tokens(ast, b);
    uint32_t                   sig_a[64];
    uint32_t                   sig_b[64];
    minhash64_scalar(tokens_a.data(), tokens_a.size(), sig_a);
    minhash64_scalar(tokens_b.data(), tokens_b.size(), sig_b);
    const double   jaccard = minhash_jaccard(sig_a, sig_b);
    const uint32_t lcp     = longest_common_substring(tokens_a, tokens_b);
    const double   ted     = zhang_shasha_ted(ast, a, ast, b);
    const double   sim = tree_similarity(ted, hashes.subtree_size[a], hashes.subtree_size[b]);

    if (detail != nullptr) {
        detail->jaccard    = jaccard;
        detail->ted        = ted;
        detail->lcp_tokens = lcp;
    }
    if (jaccard >= config.min_jaccard && lcp >= config.min_lcp_tokens &&
        sim >= config.ted_similarity) {
        if (detail != nullptr) detail->type = CloneType::Type4;
        return CloneType::Type4;
    }
    return CloneType::None;
}

std::vector<ClonePair> detect_clones(const Ast& ast, const CloneConfig& config) {
    std::vector<ClonePair> out;
    if (ast.nodes.empty()) return out;
    const MerkleHashes hashes = compute_merkle_hashes(ast);
    const uint32_t     n      = static_cast<uint32_t>(ast.nodes.size());

    std::vector<uint32_t> roots;
    for (uint32_t i = 0; i < n; ++i) {
        if (hashes.subtree_size[i] >= config.min_nodes) roots.push_back(i);
    }
    if (roots.size() < 2) return out;

    std::map<std::pair<uint32_t, uint32_t>, ClonePair> best;
    auto record = [&](const std::pair<uint32_t, uint32_t>& key, const ClonePair& pair) {
        const auto it = best.find(key);
        if (it == best.end() ||
            static_cast<uint8_t>(pair.type) < static_cast<uint8_t>(it->second.type)) {
            best[key] = pair;
        }
    };

    auto maximal_in_group = [&](std::vector<uint32_t> group) {
        std::sort(group.begin(), group.end(), [&](uint32_t x, uint32_t y) {
            return hashes.tin[x] < hashes.tin[y];
        });
        std::vector<uint32_t> maximal;
        std::vector<uint32_t> stack;
        for (const uint32_t u : group) {
            while (!stack.empty() && hashes.tout[stack.back()] < hashes.tin[u]) {
                stack.pop_back();
            }
            if (stack.empty()) maximal.push_back(u);
            stack.push_back(u);
        }
        return maximal;
    };

    auto process_hash = [&](const std::vector<uint64_t>& hash, CloneType type) {
        std::map<uint64_t, std::vector<uint32_t>> groups;
        for (const uint32_t r : roots) groups[hash[r]].push_back(r);
        for (const auto& [value, group] : groups) {
            (void)value;
            if (group.size() < 2) continue;
            const std::vector<uint32_t> maximal = maximal_in_group(group);
            for (size_t i = 0; i < maximal.size(); ++i) {
                for (size_t j = i + 1; j < maximal.size(); ++j) {
                    const uint32_t lo = std::min(maximal[i], maximal[j]);
                    const uint32_t hi = std::max(maximal[i], maximal[j]);
                    ClonePair      pair;
                    pair.a       = lo;
                    pair.b       = hi;
                    pair.type    = type;
                    pair.jaccard = 1.0;
                    record({lo, hi}, pair);
                }
            }
        }
    };

    process_hash(hashes.t1, CloneType::Type1);
    process_hash(hashes.t2, CloneType::Type2);
    process_hash(hashes.t3, CloneType::Type3);

    /* Stage 2: bottom-up MinHash signatures (min over children + own token is
     * exactly MinHash of the subtree multiset), then 32x2 LSH banding. */
    const std::vector<std::pair<uint32_t, size_t>> order = [&] {
        std::vector<std::pair<uint32_t, size_t>> o;
        o.reserve(n);
        std::vector<std::pair<uint32_t, size_t>> stack{{0, 0}};
        while (!stack.empty()) {
            auto& [u, child] = stack.back();
            if (child < ast.nodes[u].children.size()) {
                stack.push_back({ast.nodes[u].children[child++], 0});
            } else {
                o.push_back({u, 0});
                stack.pop_back();
            }
        }
        return o;
    }();

    std::vector<uint32_t> sigs(static_cast<size_t>(n) * kMinHashHashes, 0);
    std::vector<uint32_t> token_of(n, 0);
    for (const auto& [u, unused] : order) {
        (void)unused;
        token_of[u]      = structural_token(ast.nodes[u]);
        uint32_t* sig    = sigs.data() + static_cast<size_t>(u) * kMinHashHashes;
        for (uint32_t h = 0; h < kMinHashHashes; ++h) sig[h] = mix32(token_of[u] ^ kSeeds.v[h]);
        for (const uint32_t child : ast.nodes[u].children) {
            const uint32_t* csig = sigs.data() + static_cast<size_t>(child) * kMinHashHashes;
            for (uint32_t h = 0; h < kMinHashHashes; ++h) sig[h] = std::min(sig[h], csig[h]);
        }
    }

    std::vector<uint32_t> root_sigs(roots.size() * kMinHashHashes, 0);
    for (size_t i = 0; i < roots.size(); ++i) {
        const uint32_t* sig = sigs.data() + static_cast<size_t>(roots[i]) * kMinHashHashes;
        std::copy(sig, sig + kMinHashHashes, root_sigs.begin() + static_cast<ptrdiff_t>(i) * kMinHashHashes);
    }
    const std::vector<LshCandidate> candidates =
        lsh_candidates(root_sigs, static_cast<uint32_t>(roots.size()), config.minhash);

    const std::vector<uint32_t> postorder = [&] {
        std::vector<uint32_t> o;
        o.reserve(n);
        for (const auto& [u, unused] : order) {
            (void)unused;
            o.push_back(u);
        }
        return o;
    }();
    std::vector<uint32_t> post_pos(n, 0);
    for (uint32_t i = 0; i < n; ++i) post_pos[postorder[i]] = i;

    auto subtree_token_range = [&](uint32_t root) {
        const uint32_t pos   = post_pos[root];
        const uint32_t size  = hashes.subtree_size[root];
        const uint32_t start = pos + 1 - size;
        std::vector<uint32_t> tokens;
        tokens.reserve(size);
        for (uint32_t i = start; i <= pos; ++i) tokens.push_back(token_of[postorder[i]]);
        return tokens;
    };

    for (const LshCandidate& candidate : candidates) {
        const uint32_t a = roots[candidate.a];
        const uint32_t b = roots[candidate.b];
        const uint32_t lo = std::min(a, b);
        const uint32_t hi = std::max(a, b);
        if (is_ancestor(hashes, lo, hi)) continue;
        if (best.find({lo, hi}) != best.end()) continue;
        if (candidate.jaccard < config.min_jaccard) continue;

        const std::vector<uint32_t> tokens_a = subtree_token_range(lo);
        const std::vector<uint32_t> tokens_b = subtree_token_range(hi);
        const uint32_t lcp = longest_common_substring(tokens_a, tokens_b);
        if (lcp < config.min_lcp_tokens) continue;

        const double ted = zhang_shasha_ted(ast, lo, ast, hi);
        const double sim = tree_similarity(ted, hashes.subtree_size[lo], hashes.subtree_size[hi]);
        if (sim < config.ted_similarity) continue;

        ClonePair pair;
        pair.a          = lo;
        pair.b          = hi;
        pair.type       = CloneType::Type4;
        pair.jaccard    = candidate.jaccard;
        pair.ted        = ted;
        pair.lcp_tokens = lcp;
        record({lo, hi}, pair);
    }

    out.reserve(best.size());
    for (const auto& [key, pair] : best) {
        (void)key;
        out.push_back(pair);
    }
    return out;
}

} // namespace cyber::uscwm
