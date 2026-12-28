#include "cyber/embedding_retrieval_gate.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstring>
#include <limits>

namespace cyber::retrieval_gate {

namespace {

/* ---------------- minimal standalone SHA-256 ---------------- */
struct Sha256 {
    uint32_t h[8];
    uint64_t bits = 0;
    uint8_t buf[64]{};
    size_t buf_len = 0;
    Sha256() {
        h[0] = 0x6a09e667u; h[1] = 0xbb67ae85u; h[2] = 0x3c6ef372u; h[3] = 0xa54ff53au;
        h[4] = 0x510e527fu; h[5] = 0x9b05688cu; h[6] = 0x1f83d9abu; h[7] = 0x5be0cd19u;
    }
    static uint32_t rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }
    void block(const uint8_t* p) {
        static constexpr uint32_t k[64] = {
            0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
            0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
            0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
            0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
            0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
            0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
            0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
            0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u};
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(p[i * 4]) << 24) |
                   (static_cast<uint32_t>(p[i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(p[i * 4 + 2]) << 8) |
                   static_cast<uint32_t>(p[i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            const uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i) {
            const uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const uint32_t ch = (e & f) ^ ((~e) & g);
            const uint32_t t1 = hh + S1 + ch + k[i] + w[i];
            const uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    void update(const uint8_t* data, size_t len) {
        bits += static_cast<uint64_t>(len) * 8ull;
        while (len > 0) {
            const size_t take = std::min(len, sizeof(buf) - buf_len);
            std::memcpy(buf + buf_len, data, take);
            buf_len += take;
            data += take;
            len -= take;
            if (buf_len == sizeof(buf)) {
                block(buf);
                buf_len = 0;
            }
        }
    }
    std::string finish_hex() {
        const uint64_t total_bits = bits;
        const uint8_t one = 0x80;
        update(&one, 1);
        const uint8_t zero = 0;
        while (buf_len != 56) update(&zero, 1);
        uint8_t lenb[8];
        for (int i = 0; i < 8; ++i)
            lenb[i] = static_cast<uint8_t>((total_bits >> (56 - 8 * i)) & 0xffu);
        update(lenb, 8);
        static constexpr char hex[] = "0123456789abcdef";
        std::string out;
        out.reserve(64);
        for (int i = 0; i < 8; ++i) {
            for (int shift = 28; shift >= 0; shift -= 4)
                out.push_back(hex[(h[i] >> shift) & 0xfu]);
        }
        return out;
    }
};

void append_u32(std::string& out, uint32_t v) {
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<char>((v >> (8 * i)) & 0xffu));
}
void append_u64(std::string& out, uint64_t v) {
    for (int i = 0; i < 8; ++i) out.push_back(static_cast<char>((v >> (8 * i)) & 0xffu));
}
void append_dvec(std::string& out, const std::vector<double>& v) {
    append_u64(out, static_cast<uint64_t>(v.size()));
    for (double x : v) {
        uint64_t b = 0;
        std::memcpy(&b, &x, sizeof(double));
        append_u64(out, b);
    }
}
bool all_finite(const std::vector<double>& v) {
    for (double x : v) if (!std::isfinite(x)) return false;
    return true;
}
bool all_finite(const std::vector<float>& v) {
    for (float x : v) if (!std::isfinite(x)) return false;
    return true;
}
bool all_finite(const double* v, size_t n) {
    if (v == nullptr && n > 0) return false;
    for (size_t i = 0; i < n; ++i) if (!std::isfinite(v[i])) return false;
    return true;
}
bool all_finite(const float* v, size_t n) {
    if (v == nullptr && n > 0) return false;
    for (size_t i = 0; i < n; ++i) if (!std::isfinite(v[i])) return false;
    return true;
}

std::string rerank_canonical(const RerankModel& m) {
    std::string s = "cyber.retrieval_gate.rerank.v1|";
    append_u32(s, m.n_features);
    append_dvec(s, m.mean);
    append_dvec(s, m.stddev);
    append_dvec(s, m.weights);
    uint64_t b = 0;
    std::memcpy(&b, &m.bias, sizeof(double));
    append_u64(s, b);
    return s;
}
std::string hybrid_canonical(const HybridRrfConfig& c) {
    std::string s = "cyber.retrieval_gate.hybrid.v1|";
    uint64_t wb = 0, kb = 0;
    std::memcpy(&wb, &c.weight, sizeof(double));
    std::memcpy(&kb, &c.rrf_k, sizeof(double));
    append_u64(s, wb);
    append_u64(s, kb);
    return s;
}
std::string prefix_canonical(const PrefixBridgeModel& m) {
    std::string s = "cyber.retrieval_gate.prefix.v1|";
    append_u32(s, m.in_dim);
    append_u32(s, m.out_dim);
    append_dvec(s, m.mean_in);
    append_dvec(s, m.matrix);
    append_dvec(s, m.bias);
    return s;
}

} // namespace

std::string sha256_hex(std::string_view data) {
    Sha256 s;
    s.update(reinterpret_cast<const uint8_t*>(data.data()), data.size());
    return s.finish_hex();
}

/* ---------------- rerank ---------------- */
void seal_rerank_model(RerankModel& m) { m.sha256 = sha256_hex(rerank_canonical(m)); }

bool verify_rerank_model(const RerankModel& m, std::string* reason) {
    const uint32_t n = m.n_features;
    if (n == 0 || n > kMaxFeatures) {
        if (reason) *reason = "NODATA:rerank-feature-count-out-of-range";
        return false;
    }
    if (m.mean.size() != n || m.stddev.size() != n || m.weights.size() != n) {
        if (reason) *reason = "NODATA:rerank-vector-size-mismatch";
        return false;
    }
    if (!all_finite(m.mean) || !all_finite(m.stddev) || !all_finite(m.weights) ||
        !std::isfinite(m.bias)) {
        if (reason) *reason = "NODATA:rerank-non-finite";
        return false;
    }
    for (double s : m.stddev) if (s < 0.0) {
        if (reason) *reason = "NODATA:rerank-negative-stddev";
        return false;
    }
    if (m.sha256.size() != 64) {
        if (reason) *reason = "NODATA:rerank-unsealed";
        return false;
    }
    if (sha256_hex(rerank_canonical(m)) != m.sha256) {
        if (reason) *reason = "NODATA:rerank-tamper";
        return false;
    }
    return true;
}

double rerank_eval_unsealed(const RerankModel& m, const double* f) noexcept {
    if (f == nullptr || m.n_features == 0 || m.mean.size() != m.n_features ||
        m.stddev.size() != m.n_features || m.weights.size() != m.n_features)
        return 0.0;
    double z = m.bias;
    for (uint32_t j = 0; j < m.n_features; ++j) {
        const double sd = m.stddev[j];
        const double scaled = (sd > 1e-12) ? (f[j] - m.mean[j]) / sd : 0.0;
        z += m.weights[j] * scaled;
    }
    return z;
}

/* ---------------- hybrid RRF ---------------- */
void seal_hybrid_rrf_config(HybridRrfConfig& c) { c.sha256 = sha256_hex(hybrid_canonical(c)); }

bool verify_hybrid_rrf_config(const HybridRrfConfig& c, std::string* reason) {
    if (!std::isfinite(c.weight) || !std::isfinite(c.rrf_k) ||
        c.weight < 0.0 || c.weight > kMaxHybridWeight ||
        c.rrf_k < 1.0 || c.rrf_k > static_cast<double>(kMaxFusionK)) {
        if (reason) *reason = "NODATA:hybrid-param-out-of-range";
        return false;
    }
    if (c.sha256.size() != 64) {
        if (reason) *reason = "NODATA:hybrid-unsealed";
        return false;
    }
    if (sha256_hex(hybrid_canonical(c)) != c.sha256) {
        if (reason) *reason = "NODATA:hybrid-tamper";
        return false;
    }
    return true;
}

/* ---------------- binary index ---------------- */
std::vector<uint8_t> serialize_binary_index(const BinaryIndex& index) {
    std::vector<uint8_t> out;
    const char magic[8] = {'C','Y','B','R','I','D','X','1'};
    out.insert(out.end(), magic, magic + 8);
    auto put_u32 = [&](uint32_t v) {
        for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xffu));
    };
    auto put_u64 = [&](uint64_t v) {
        for (int i = 0; i < 8; ++i) out.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xffu));
    };
    put_u32(index.dim);
    put_u32(index.rows);
    put_u32(static_cast<uint32_t>(index.mean.size()));
    for (double d : index.mean) {
        uint64_t b = 0;
        std::memcpy(&b, &d, sizeof(double));
        put_u64(b);
    }
    put_u64(static_cast<uint64_t>(index.packed.size()));
    out.insert(out.end(), index.packed.begin(), index.packed.end());
    return out;
}

BinaryIndex build_binary_index(const float* rows, uint32_t n_rows, uint32_t dim,
                               const BinaryIndexBuildConfig& cfg) {
    BinaryIndex idx;
    if (cfg.max_dim == 0 || cfg.max_rows == 0 || dim == 0 || dim > cfg.max_dim ||
        dim > kMaxEmbeddingDim) {
        idx.reason = "NODATA:binary-dim-limit";
        return idx;
    }
    if (n_rows == 0 || n_rows > cfg.max_rows || n_rows > kMaxCandidates) {
        idx.reason = "NODATA:binary-rows-limit";
        return idx;
    }
    if (rows == nullptr) {
        idx.reason = "NODATA:binary-null-rows";
        return idx;
    }
    if (!all_finite(rows, static_cast<size_t>(n_rows) * dim)) {
        idx.reason = "NODATA:binary-non-finite";
        return idx;
    }
    idx.dim = dim;
    idx.rows = n_rows;
    idx.mean.assign(dim, 0.0);
    for (uint32_t i = 0; i < n_rows; ++i) {
        const float* r = rows + static_cast<size_t>(i) * dim;
        for (uint32_t j = 0; j < dim; ++j) idx.mean[j] += static_cast<double>(r[j]);
    }
    for (double& m : idx.mean) m /= static_cast<double>(n_rows);
    const uint32_t bytes_per_row = (dim + 7u) / 8u;
    idx.packed.assign(static_cast<size_t>(n_rows) * bytes_per_row, 0);
    for (uint32_t i = 0; i < n_rows; ++i) {
        const float* r = rows + static_cast<size_t>(i) * dim;
        uint8_t* out = idx.packed.data() + static_cast<size_t>(i) * bytes_per_row;
        for (uint32_t j = 0; j < dim; ++j) {
            if (static_cast<double>(r[j]) - idx.mean[j] > 0.0)
                out[j / 8] |= static_cast<uint8_t>(1u << (j % 8));
        }
    }
    idx.header_bytes = 8 + 4 + 4 + 4 + 8; /* magic+dim+rows+mean_len+packed_len */
    idx.mean_bytes = static_cast<uint64_t>(dim) * 8ull;
    idx.payload_bytes = static_cast<uint64_t>(idx.packed.size());
    const auto ser = serialize_binary_index(idx);
    idx.sha256 = sha256_hex(std::string_view(reinterpret_cast<const char*>(ser.data()), ser.size()));
    idx.ok = true;
    return idx;
}

bool verify_binary_index(const BinaryIndex& idx, std::string* reason) {
    if (!idx.ok) {
        if (reason) *reason = idx.reason.empty() ? "NODATA:binary-index-not-ok" : idx.reason;
        return false;
    }
    if (idx.dim == 0 || idx.dim > kMaxEmbeddingDim || idx.rows == 0 || idx.rows > kMaxCandidates) {
        if (reason) *reason = "NODATA:binary-dim-or-rows-limit";
        return false;
    }
    if (idx.mean.size() != idx.dim || !all_finite(idx.mean)) {
        if (reason) *reason = "NODATA:binary-mean-invalid";
        return false;
    }
    const uint64_t expected_payload = static_cast<uint64_t>(idx.rows) * ((idx.dim + 7u) / 8u);
    if (idx.packed.size() != expected_payload) {
        if (reason) *reason = "NODATA:binary-payload-size-mismatch";
        return false;
    }
    if (idx.sha256.size() != 64) {
        if (reason) *reason = "NODATA:binary-unsealed";
        return false;
    }
    const auto ser = serialize_binary_index(idx);
    if (sha256_hex(std::string_view(reinterpret_cast<const char*>(ser.data()), ser.size())) != idx.sha256) {
        if (reason) *reason = "NODATA:binary-tamper";
        return false;
    }
    return true;
}

bool binary_encode_query(const BinaryIndex& index, const float* query, uint32_t dim,
                         std::vector<uint8_t>& packed, std::string* reason) {
    if (!verify_binary_index(index, reason)) return false;
    if (dim != index.dim || query == nullptr) {
        if (reason) *reason = "NODATA:binary-query-dim-mismatch";
        return false;
    }
    if (!all_finite(query, dim)) {
        if (reason) *reason = "NODATA:binary-query-non-finite";
        return false;
    }
    const uint32_t bytes_per_row = (dim + 7u) / 8u;
    packed.assign(bytes_per_row, 0);
    for (uint32_t j = 0; j < dim; ++j) {
        if (static_cast<double>(query[j]) - index.mean[j] > 0.0)
            packed[j / 8] |= static_cast<uint8_t>(1u << (j % 8));
    }
    return true;
}

namespace {
inline uint32_t popcount64(uint64_t v) {
#if defined(__GNUC__) || defined(__clang__)
    return static_cast<uint32_t>(__builtin_popcountll(v));
#else
    uint32_t c = 0;
    while (v) { v &= (v - 1); ++c; }
    return c;
#endif
}
uint32_t hamming_packed(const uint8_t* a, const uint8_t* b, uint32_t bytes, uint32_t nbits) {
    uint32_t h = 0;
    uint32_t full = bytes / 8u;
    for (uint32_t i = 0; i < full; ++i) {
        uint64_t av = 0, bv = 0;
        std::memcpy(&av, a + static_cast<size_t>(i) * 8, 8);
        std::memcpy(&bv, b + static_cast<size_t>(i) * 8, 8);
        h += popcount64(av ^ bv);
    }
    for (uint32_t i = full * 8u; i < bytes; ++i)
        h += static_cast<uint32_t>(__builtin_popcount(static_cast<unsigned>(a[i] ^ b[i])));
    const uint32_t pad_bits = bytes * 8u - nbits;
    if (pad_bits > 0 && bytes > 0) {
        /* mask unused high bits of last byte in both compare using only valid nbits */
        (void)pad_bits;
    }
    return h;
}
} // namespace

bool binary_search(const BinaryIndex& index, const std::vector<uint8_t>& query_packed,
                   std::vector<double>& scores, std::string* reason) {
    if (!verify_binary_index(index, reason)) return false;
    const size_t bytes_per_row = (index.dim + 7u) / 8u;
    if (query_packed.size() != bytes_per_row) {
        if (reason) *reason = "NODATA:binary-query-size-mismatch";
        return false;
    }
    scores.assign(index.rows, 0.0);
    /* mask padding bits of query to avoid miscount (padding bits are zero anyway) */
    for (uint32_t i = 0; i < index.rows; ++i) {
        const uint8_t* row = index.packed.data() + static_cast<size_t>(i) * bytes_per_row;
        const uint32_t h = hamming_packed(query_packed.data(), row,
                                          static_cast<uint32_t>(bytes_per_row), index.dim);
        scores[i] = (static_cast<double>(index.dim) - 2.0 * static_cast<double>(h)) /
                    static_cast<double>(index.dim);
    }
    return true;
}

bool binary_search_query(const BinaryIndex& index, const float* query, uint32_t dim,
                         std::vector<double>& scores, std::string* reason) {
    std::vector<uint8_t> packed;
    if (!binary_encode_query(index, query, dim, packed, reason)) return false;
    return binary_search(index, packed, scores, reason);
}

/* ---------------- prefix bridge ---------------- */
void seal_prefix_bridge_model(PrefixBridgeModel& m) { m.sha256 = sha256_hex(prefix_canonical(m)); }

bool verify_prefix_bridge_model(const PrefixBridgeModel& m, std::string* reason) {
    if (m.in_dim == 0 || m.out_dim == 0 || m.in_dim > kMaxEmbeddingDim ||
        m.out_dim > kMaxEmbeddingDim) {
        if (reason) *reason = "NODATA:prefix-dim-limit";
        return false;
    }
    if (m.mean_in.size() != m.in_dim ||
        m.matrix.size() != static_cast<size_t>(m.out_dim) * m.in_dim ||
        (!m.bias.empty() && m.bias.size() != m.out_dim)) {
        if (reason) *reason = "NODATA:prefix-vector-size-mismatch";
        return false;
    }
    if (!all_finite(m.mean_in) || !all_finite(m.matrix) || !all_finite(m.bias)) {
        if (reason) *reason = "NODATA:prefix-non-finite";
        return false;
    }
    if (m.sha256.size() != 64) {
        if (reason) *reason = "NODATA:prefix-unsealed";
        return false;
    }
    if (sha256_hex(prefix_canonical(m)) != m.sha256) {
        if (reason) *reason = "NODATA:prefix-tamper";
        return false;
    }
    return true;
}

bool apply_prefix_bridge_model(const PrefixBridgeModel& m, const float* input,
                               std::vector<float>& out, std::string* reason) {
    if (!verify_prefix_bridge_model(m, reason)) return false;
    if (input == nullptr) {
        if (reason) *reason = "NODATA:prefix-null-input";
        return false;
    }
    if (!all_finite(input, m.in_dim)) {
        if (reason) *reason = "NODATA:prefix-input-non-finite";
        return false;
    }
    out.assign(m.out_dim, 0.0f);
    for (uint32_t r = 0; r < m.out_dim; ++r) {
        double acc = (m.bias.empty() ? 0.0 : m.bias[r]);
        const double* row = m.matrix.data() + static_cast<size_t>(r) * m.in_dim;
        for (uint32_t c = 0; c < m.in_dim; ++c)
            acc += row[c] * (static_cast<double>(input[c]) - m.mean_in[c]);
        out[r] = static_cast<float>(acc);
    }
    if (!all_finite(out)) {
        if (reason) *reason = "NODATA:prefix-output-non-finite";
        return false;
    }
    return true;
}

/* ---------------- gate facade ---------------- */
ScoreResult RetrievalGate::rerank(const std::vector<double>& raw_scores, const double* features_flat,
                                  uint32_t n_candidates, uint32_t n_features) const {
    ScoreResult res;
    if (n_candidates == 0 || raw_scores.size() != n_candidates ||
        n_candidates > cfg_.limits.max_candidates) {
        res.reason = "NODATA:gate-rerank-candidate-size";
        return res;
    }
    if (!cfg_.enabled || !cfg_.rerank_enabled) {
        res.ok = true;
        res.identity = true;
        res.scores = raw_scores;
        return res;
    }
    std::string verr;
    if (!verify_rerank_model(cfg_.rerank, &verr)) {
        res.reason = verr;
        return res;
    }
    if (n_features != cfg_.rerank.n_features || n_features > cfg_.limits.max_features) {
        res.reason = "NODATA:gate-rerank-feature-dim-mismatch";
        return res;
    }
    if (features_flat == nullptr ||
        !all_finite(features_flat, static_cast<size_t>(n_candidates) * n_features)) {
        res.reason = "NODATA:gate-rerank-non-finite";
        return res;
    }
    res.scores.resize(n_candidates);
    for (uint32_t i = 0; i < n_candidates; ++i) {
        const double* f = features_flat + static_cast<size_t>(i) * n_features;
        res.scores[i] = rerank_eval_unsealed(cfg_.rerank, f);
    }
    res.ok = true;
    res.identity = false;
    return res;
}

ScoreResult RetrievalGate::hybrid_rrf(const std::vector<double>& dense_scores,
                                      const std::vector<double>& lexical_scores) const {
    ScoreResult res;
    const size_t n = dense_scores.size();
    if (n == 0 || lexical_scores.size() != n || n > cfg_.limits.max_candidates) {
        res.reason = "NODATA:gate-hybrid-size-mismatch";
        return res;
    }
    if (!all_finite(dense_scores) || !all_finite(lexical_scores)) {
        res.reason = "NODATA:gate-hybrid-non-finite";
        return res;
    }
    if (!cfg_.enabled || !cfg_.hybrid_enabled) {
        res.ok = true;
        res.identity = true;
        res.scores = dense_scores;
        return res;
    }
    std::string verr;
    if (!verify_hybrid_rrf_config(cfg_.hybrid, &verr)) {
        res.reason = verr;
        return res;
    }
    const uint32_t un = static_cast<uint32_t>(n);
    std::vector<uint32_t> order(un);
    for (uint32_t i = 0; i < un; ++i) order[i] = i;
    std::vector<uint32_t> rd(un), rl(un);
    std::stable_sort(order.begin(), order.end(), [&](uint32_t a, uint32_t b) {
        if (dense_scores[a] != dense_scores[b]) return dense_scores[a] > dense_scores[b];
        return a < b;
    });
    for (uint32_t r = 0; r < un; ++r) rd[order[r]] = r + 1;
    std::stable_sort(order.begin(), order.end(), [&](uint32_t a, uint32_t b) {
        if (lexical_scores[a] != lexical_scores[b]) return lexical_scores[a] > lexical_scores[b];
        return a < b;
    });
    for (uint32_t r = 0; r < un; ++r) rl[order[r]] = r + 1;
    res.scores.resize(n);
    for (uint32_t i = 0; i < un; ++i) {
        res.scores[i] = 1.0 / (cfg_.hybrid.rrf_k + static_cast<double>(rd[i])) +
                        cfg_.hybrid.weight / (cfg_.hybrid.rrf_k + static_cast<double>(rl[i]));
    }
    res.ok = true;
    res.identity = false;
    return res;
}

CompressedBatch RetrievalGate::compress(const float* rows, uint32_t n_rows, uint32_t dim) const {
    CompressedBatch res;
    if (n_rows == 0 || dim == 0 || n_rows > cfg_.limits.max_candidates ||
        dim > cfg_.limits.max_dim) {
        res.reason = "NODATA:gate-compress-size";
        return res;
    }
    if (rows == nullptr || !all_finite(rows, static_cast<size_t>(n_rows) * dim)) {
        res.reason = "NODATA:gate-compress-non-finite";
        return res;
    }
    res.rows = n_rows;
    res.dim = dim;
    res.input_bytes = static_cast<uint64_t>(n_rows) * dim * sizeof(float);
    if (!cfg_.enabled || !cfg_.compression_enabled) {
        res.ok = true;
        res.identity = true;
        res.f32.assign(rows, rows + static_cast<size_t>(n_rows) * dim);
        res.total_bytes = res.input_bytes;
        res.dim_padded = dim;
        return res;
    }
    BinaryIndexBuildConfig spec = cfg_.compression;
    spec.max_dim = std::min(spec.max_dim, cfg_.limits.max_dim);
    spec.max_rows = std::min(spec.max_rows, cfg_.limits.max_candidates);
    BinaryIndex idx = build_binary_index(rows, n_rows, dim, spec);
    if (!idx.ok) {
        res.reason = idx.reason;
        return res;
    }
    std::string verr;
    if (!verify_binary_index(idx, &verr)) {
        res.reason = verr;
        return res;
    }
    res.ok = true;
    res.identity = false;
    res.dim_padded = ((dim + 7u) / 8u) * 8u;
    res.header_bytes = idx.header_bytes;
    res.mean_bytes = idx.mean_bytes;
    res.payload_bytes = idx.payload_bytes;
    res.total_bytes = idx.header_bytes + idx.mean_bytes + idx.payload_bytes;
    res.mean = idx.mean;
    res.packed = idx.packed;
    res.index_sha256 = idx.sha256;
    return res;
}

BridgeBatchResult RetrievalGate::prefix_bridge(const float* rows, uint32_t n_rows,
                                                uint32_t in_dim) const {
    BridgeBatchResult res;
    if (n_rows == 0 || in_dim == 0 || in_dim > cfg_.limits.max_dim ||
        n_rows > cfg_.limits.max_candidates) {
        res.reason = "NODATA:gate-prefix-size";
        return res;
    }
    if (rows == nullptr || !all_finite(rows, static_cast<size_t>(n_rows) * in_dim)) {
        res.reason = "NODATA:gate-prefix-non-finite";
        return res;
    }
    res.rows = n_rows;
    res.in_dim = in_dim;
    if (!cfg_.enabled || !cfg_.prefix_bridge_enabled) {
        res.ok = true;
        res.identity = true;
        res.out_dim = in_dim;
        res.values.assign(rows, rows + static_cast<size_t>(n_rows) * in_dim);
        return res;
    }
    std::string verr;
    if (!verify_prefix_bridge_model(cfg_.prefix_bridge, &verr)) {
        res.reason = verr;
        return res;
    }
    if (in_dim != cfg_.prefix_bridge.in_dim) {
        res.reason = "NODATA:gate-prefix-dim-mismatch";
        return res;
    }
    res.out_dim = cfg_.prefix_bridge.out_dim;
    res.values.resize(static_cast<size_t>(n_rows) * res.out_dim);
    for (uint32_t i = 0; i < n_rows; ++i) {
        std::vector<float> o;
        std::string r;
        if (!apply_prefix_bridge_model(cfg_.prefix_bridge,
                                       rows + static_cast<size_t>(i) * in_dim, o, &r)) {
            res.ok = false;
            res.values.clear();
            res.reason = r;
            return res;
        }
        std::copy(o.begin(), o.end(), res.values.begin() + static_cast<size_t>(i) * res.out_dim);
    }
    res.ok = true;
    res.identity = false;
    return res;
}

/* ---------------- canary ---------------- */
GateSelfCheck run_gate_canary() {
    GateSelfCheck sc;
    auto check = [&](bool cond, const std::string& name) {
        if (cond) { ++sc.checks_passed; sc.details.push_back("PASS " + name); }
        else { ++sc.checks_failed; sc.details.push_back("FAIL " + name); }
    };

    /* 1. default-off identity across all components */
    {
        RetrievalGate g; /* default config */
        std::vector<double> raw = {0.1, 0.9, 0.5};
        double feats[9] = {1,2,3, 4,5,6, 7,8,9};
        auto rr = g.rerank(raw, feats, 3, 3);
        check(rr.ok && rr.identity && rr.scores == raw, "canary_default_off_rerank_identity");
        std::vector<double> lex = {0.2, 0.4, 0.8};
        auto hy = g.hybrid_rrf(raw, lex);
        check(hy.ok && hy.identity && hy.scores == raw, "canary_default_off_hybrid_identity");
        std::vector<float> rows = {1,0, 0,1, 1,1, -1,0};
        auto cp = g.compress(rows.data(), 4, 2);
        check(cp.ok && cp.identity && cp.f32 == rows && cp.total_bytes == rows.size() * 4,
              "canary_default_off_compression_identity");
        auto pb = g.prefix_bridge(rows.data(), 4, 2);
        check(pb.ok && pb.identity && pb.values == rows && pb.out_dim == 2,
              "canary_default_off_prefix_identity");
    }
    /* 2. rerank enabled sealed model matches manual + tamper rejected */
    {
        RerankModel m;
        m.n_features = 2;
        m.mean = {1.0, -1.0};
        m.stddev = {2.0, 0.5};
        m.weights = {1.5, -0.75};
        m.bias = 0.25;
        seal_rerank_model(m);
        std::string err;
        check(verify_rerank_model(m, &err), "canary_rerank_seal_verify");
        std::vector<double> raw = {0.0, 0.0, 0.0};
        std::vector<double> F = {3.0, 0.0, 1.0, -1.0, -1.0, 1.0};
        RetrievalGateConfig cfg;
        cfg.enabled = true; cfg.rerank_enabled = true; cfg.rerank = m;
        RetrievalGate g(cfg);
        auto out = g.rerank(raw, F.data(), 3, 2);
        bool match = out.ok && !out.identity && out.scores.size() == 3;
        if (match) {
            for (int i = 0; i < 3; ++i) {
                double z = 0.25 + 1.5 * ((F[i*2] - 1.0) / 2.0) - 0.75 * ((F[i*2+1] + 1.0) / 0.5);
                if (std::fabs(out.scores[i] - z) > 1e-12) match = false;
            }
        }
        check(match, "canary_rerank_matches_reference");
        /* wrong feature count fails closed */
        auto badf = g.rerank(raw, F.data(), 3, 1);
        check(!badf.ok && badf.reason.find("NODATA:") == 0, "canary_rerank_wrong_feature_dim");
        /* tanmpered model rejected */
        RerankModel tam = m;
        tam.weights[0] += 0.1;
        cfg.rerank = tam;
        RetrievalGate g2(cfg);
        auto tamp = g2.rerank(raw, F.data(), 3, 2);
        check(!tamp.ok && tamp.reason == "NODATA:rerank-tamper", "canary_rerank_tamper_reject");
        /* non-finite features rejected */
        std::vector<double> badF = F;
        badF[0] = std::numeric_limits<double>::quiet_NaN();
        auto nf = g.rerank(raw, badF.data(), 3, 2);
        check(!nf.ok && nf.reason.find("non-finite") != std::string::npos,
              "canary_rerank_non_finite_reject");
    }
    /* 3. hybrid RRF enabled matches reference + tamper */
    {
        HybridRrfConfig hc;
        hc.weight = 1.0; hc.rrf_k = 60.0;
        seal_hybrid_rrf_config(hc);
        std::vector<double> dense = {0.9, 0.5, 0.1};
        std::vector<double> lex = {0.1, 0.8, 0.2};
        RetrievalGateConfig cfg;
        cfg.enabled = true; cfg.hybrid_enabled = true; cfg.hybrid = hc;
        RetrievalGate g(cfg);
        auto out = g.hybrid_rrf(dense, lex);
        /* dense ranks: 1,2,3; lex ranks: doc1=1 doc2=2 doc0=3 */
        bool match = out.ok && !out.identity && out.scores.size() == 3;
        if (match) {
            if (std::fabs(out.scores[0] - (1.0/61.0 + 1.0/63.0)) > 1e-12) match = false;
            if (std::fabs(out.scores[1] - (1.0/62.0 + 1.0/61.0)) > 1e-12) match = false;
            if (std::fabs(out.scores[2] - (1.0/63.0 + 1.0/62.0)) > 1e-12) match = false;
        }
        check(match, "canary_hybrid_rrf_reference");
        auto bad = g.hybrid_rrf(dense, {0.1, 0.2});
        check(!bad.ok && bad.reason.find("NODATA:") == 0, "canary_hybrid_size_guard");
        HybridRrfConfig tam = hc;
        tam.weight = 2.0;
        cfg.hybrid = tam;
        RetrievalGate g2(cfg);
        auto t = g2.hybrid_rrf(dense, lex);
        check(!t.ok && t.reason == "NODATA:hybrid-tamper", "canary_hybrid_tamper_reject");
    }
    /* 4. binary index encode/search/bytes/tamper/dim guards */
    {
        const uint32_t dim = 12;
        const uint32_t n = 5;
        std::vector<float> rows(static_cast<size_t>(n) * dim);
        for (uint32_t i = 0; i < n; ++i)
            for (uint32_t j = 0; j < dim; ++j)
                rows[i * dim + j] = (i == j % n) ? 2.0f : -0.5f;
        BinaryIndex idx = build_binary_index(rows.data(), n, dim);
        std::string err;
        check(idx.ok && verify_binary_index(idx, &err), "canary_binary_build_verify");
        check(idx.payload_bytes == static_cast<uint64_t>(n) * ((dim + 7u) / 8u),
              "canary_binary_exact_payload_bytes");
        std::vector<double> scores;
        std::vector<float> q(dim);
        for (uint32_t j = 0; j < dim; ++j) q[j] = rows[2 * dim + j];
        bool okq = binary_search_query(idx, q.data(), dim, scores, &err);
        check(okq && scores.size() == n && scores[2] > 0.0, "canary_binary_query_search");
        auto badq = binary_search_query(idx, q.data(), dim - 1, scores, &err);
        check(!badq && err.find("NODATA:") == 0, "canary_binary_query_dim_guard");
        BinaryIndex tam = idx;
        tam.packed[0] ^= 0x01u;
        auto tv = verify_binary_index(tam, &err);
        check(!tv && err == "NODATA:binary-tamper", "canary_binary_tamper_reject");
        auto ser = serialize_binary_index(idx);
        check(ser.size() >= 8 && std::memcmp(ser.data(), "CYBRIDX1", 8) == 0,
              "canary_binary_header_magic");
        /* enabled gate compression returns packed index (not identity) */
        RetrievalGateConfig cfg;
        cfg.enabled = true; cfg.compression_enabled = true;
        RetrievalGate g(cfg);
        auto cp = g.compress(rows.data(), n, dim);
        check(cp.ok && !cp.identity && cp.packed.size() == idx.packed.size() &&
              cp.index_sha256 == idx.sha256,
              "canary_gate_compress_enabled");
        auto zerocp = g.compress(rows.data(), 0, dim);
        check(!zerocp.ok && zerocp.reason.find("NODATA:") == 0, "canary_gate_compress_zero_guard");
    }
    /* 5. prefix bridge identity/affine/tamper/dim guard */
    {
        PrefixBridgeModel pm;
        pm.in_dim = 2; pm.out_dim = 2;
        pm.mean_in = {0.5, -0.5};
        pm.matrix = {2.0, 0.0, 0.0, 3.0}; /* 2x2 row-major */
        pm.bias = {0.25, -0.25};
        seal_prefix_bridge_model(pm);
        std::string err;
        check(verify_prefix_bridge_model(pm, &err), "canary_prefix_seal_verify");
        float x[2] = {1.5f, 0.5f};
        std::vector<float> y;
        bool okp = apply_prefix_bridge_model(pm, x, y, &err);
        check(okp && y.size() == 2 && std::fabs(y[0] - 2.25f) < 1e-5f &&
              std::fabs(y[1] - 2.75f) < 1e-5f, "canary_prefix_affine_reference");
        PrefixBridgeModel tam = pm;
        tam.matrix[0] += 0.5;
        auto tv = verify_prefix_bridge_model(tam, &err);
        check(!tv && err == "NODATA:prefix-tamper", "canary_prefix_tamper_reject");
        RetrievalGateConfig cfg;
        cfg.enabled = true; cfg.prefix_bridge_enabled = true; cfg.prefix_bridge = pm;
        RetrievalGate g(cfg);
        auto b = g.prefix_bridge(x, 1, 2);
        check(b.ok && !b.identity && b.out_dim == 2 && std::fabs(b.values[0] - 2.25f) < 1e-5f,
              "canary_gate_prefix_enabled");
        float x3[3] = {1.5f, 0.5f, 0.0f};
        auto bd = g.prefix_bridge(x3, 1, 3);
        check(!bd.ok && bd.reason.find("NODATA:") == 0, "canary_gate_prefix_dim_guard");
    }
    sc.ok = sc.checks_failed == 0 && sc.checks_passed > 0;
    return sc;
}

} // namespace cyber::retrieval_gate
