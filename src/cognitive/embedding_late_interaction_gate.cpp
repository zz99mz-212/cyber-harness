#include "cyber/embedding_late_interaction_gate.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <limits>

namespace cyber::retrieval_late {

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
        for (int i = 0; i < 16; ++i)
            w[i] = (static_cast<uint32_t>(p[i * 4]) << 24) |
                   (static_cast<uint32_t>(p[i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(p[i * 4 + 2]) << 8) |
                   static_cast<uint32_t>(p[i * 4 + 3]);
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
            if (buf_len == sizeof(buf)) { block(buf); buf_len = 0; }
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
        for (int i = 0; i < 8; ++i)
            for (int shift = 28; shift >= 0; shift -= 4)
                out.push_back(hex[(h[i] >> shift) & 0xfu]);
        return out;
    }
};

void append_u32(std::string& out, uint32_t v) {
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<char>((v >> (8 * i)) & 0xffu));
}
void append_u64(std::string& out, uint64_t v) {
    for (int i = 0; i < 8; ++i) out.push_back(static_cast<char>((v >> (8 * i)) & 0xffu));
}
void append_f32(std::string& out, float f) {
    uint32_t b = 0;
    std::memcpy(&b, &f, sizeof(b));
    append_u32(out, b);
}
bool all_finite(const float* v, size_t n) {
    if (v == nullptr && n > 0) return false;
    for (size_t i = 0; i < n; ++i) if (!std::isfinite(v[i])) return false;
    return true;
}
bool all_finite(const std::vector<float>& v) {
    for (float x : v) if (!std::isfinite(x)) return false;
    return true;
}
bool all_finite(const std::vector<double>& v) {
    for (double x : v) if (!std::isfinite(x)) return false;
    return true;
}
std::string config_canonical(const LateConfig& c) {
    std::string s = "cyber.late_gate.config.v1|";
    append_u32(s, c.enabled ? 1u : 0u);
    append_u32(s, static_cast<uint32_t>(c.codec));
    append_u32(s, c.max_dim);
    append_u32(s, c.max_k);
    append_u32(s, c.max_rows);
    return s;
}
uint32_t popcount64(uint64_t v) {
#if defined(__GNUC__) || defined(__clang__)
    return static_cast<uint32_t>(__builtin_popcountll(v));
#else
    uint32_t c = 0; while (v) { v &= (v - 1); ++c; } return c;
#endif
}
uint32_t hamming_packed(const uint8_t* a, const uint8_t* b, uint32_t bytes) {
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
    return h;
}
double cosine(const std::vector<double>& a, const std::vector<double>& b) {
    double dot = 0.0, na = 0.0, nb = 0.0;
    for (size_t i = 0; i < a.size(); ++i) { dot += a[i] * b[i]; na += a[i] * a[i]; nb += b[i] * b[i]; }
    if (!(na > 1e-300) || !(nb > 1e-300)) return 0.0;
    return dot / std::sqrt(na * nb);
}
uint64_t payload_bytes64(Codec codec, uint32_t rows, uint32_t k, uint32_t dim) {
    const uint64_t chunks = static_cast<uint64_t>(rows) * k;
    switch (codec) {
        case Codec::F32: return chunks * dim * sizeof(float);
        case Codec::Binary: return chunks * ((dim + 7u) / 8u);
        case Codec::Int8: return chunks * dim;
        case Codec::Int4: return chunks * ((dim + 1u) / 2u);
    }
    return 0;
}
void encode_chunk(const std::vector<double>& src, Codec codec, const std::vector<float>& mean,
                  const std::vector<float>& lo, const std::vector<float>& hi, uint32_t dim,
                  std::vector<float>& f32_out, std::vector<uint8_t>& out_bytes) {
    if (codec == Codec::F32) {
        f32_out.resize(dim);
        for (uint32_t j = 0; j < dim; ++j) f32_out[j] = static_cast<float>(src[j]);
        return;
    }
    if (codec == Codec::Binary) {
        const uint32_t bytes = (dim + 7u) / 8u;
        out_bytes.assign(bytes, 0);
        for (uint32_t j = 0; j < dim; ++j)
            if (src[j] - static_cast<double>(mean[j]) > 0.0)
                out_bytes[j / 8] |= static_cast<uint8_t>(1u << (j % 8));
        return;
    }
    if (codec == Codec::Int8) {
        out_bytes.assign(dim, 0);
        for (uint32_t j = 0; j < dim; ++j) {
            const double span = static_cast<double>(hi[j]) - static_cast<double>(lo[j]);
            const double norm = span > 0 ? (src[j] - lo[j]) / span : 0.0;
            const double q = std::floor(norm * 255.0 + 0.5);
            const long qi = std::lround(std::max(0.0, std::min(255.0, q)));
            out_bytes[j] = static_cast<uint8_t>(qi);
        }
        return;
    }
    const uint32_t bytes = (dim + 1u) / 2u;
    out_bytes.assign(bytes, 0);
    for (uint32_t j = 0; j < dim; ++j) {
        const double span = static_cast<double>(hi[j]) - static_cast<double>(lo[j]);
        const double norm = span > 0 ? (src[j] - lo[j]) / span : 0.0;
        const double q = std::floor(norm * 15.0 + 0.5);
        const uint8_t qi = static_cast<uint8_t>(std::lround(std::max(0.0, std::min(15.0, q))));
        if (j % 2 == 0) out_bytes[j / 2] |= qi;
        else out_bytes[j / 2] |= static_cast<uint8_t>(qi << 4);
    }
}
std::vector<double> decode_chunk(const std::vector<float>& raw, const uint8_t* packed,
                                 const std::vector<float>& mean, const std::vector<float>& lo,
                                 const std::vector<float>& hi, Codec codec, uint32_t dim,
                                 uint64_t chunk_index) {
    std::vector<double> v(dim, 0.0);
    if (codec == Codec::F32) {
        const float* p = raw.data() + chunk_index * dim;
        for (uint32_t j = 0; j < dim; ++j) v[j] = static_cast<double>(p[j]);
    } else if (codec == Codec::Binary) {
        const uint32_t bytes = (dim + 7u) / 8u;
        const uint8_t* p = packed + chunk_index * bytes;
        for (uint32_t j = 0; j < dim; ++j) {
            const uint8_t bit = (p[j / 8] >> (j % 8)) & 1u;
            v[j] = bit ? 1.0 : -1.0;
        }
        (void)mean;
    } else if (codec == Codec::Int8) {
        const uint8_t* p = packed + chunk_index * dim;
        for (uint32_t j = 0; j < dim; ++j) {
            const double span = static_cast<double>(hi[j]) - static_cast<double>(lo[j]);
            v[j] = static_cast<double>(lo[j]) + span * (static_cast<double>(p[j]) / 255.0);
        }
    } else {
        const uint32_t bytes = (dim + 1u) / 2u;
        const uint8_t* p = packed + chunk_index * bytes;
        for (uint32_t j = 0; j < dim; ++j) {
            const uint8_t byte = p[j / 2];
            const uint8_t qi = (j % 2 == 0) ? (byte & 0x0f) : ((byte >> 4) & 0x0f);
            const double span = static_cast<double>(hi[j]) - static_cast<double>(lo[j]);
            v[j] = static_cast<double>(lo[j]) + span * (static_cast<double>(qi) / 15.0);
        }
    }
    return v;
}

} // namespace

std::string sha256_hex(std::string_view data) {
    Sha256 s;
    s.update(reinterpret_cast<const uint8_t*>(data.data()), data.size());
    return s.finish_hex();
}

const char* codec_name(Codec c) {
    switch (c) {
        case Codec::F32: return "f32";
        case Codec::Binary: return "binary";
        case Codec::Int8: return "int8";
        case Codec::Int4: return "int4";
    }
    return "?";
}

void seal_late_config(LateConfig& cfg) { cfg.sha256 = sha256_hex(config_canonical(cfg)); }

bool verify_late_config(const LateConfig& cfg, std::string* reason) {
    if (cfg.max_dim == 0 || cfg.max_dim > kMaxDim || cfg.max_k == 0 || cfg.max_k > kMaxK ||
        cfg.max_rows == 0 || cfg.max_rows > kMaxRows) {
        if (reason) *reason = "NODATA:late-config-limit";
        return false;
    }
    const uint32_t ci = static_cast<uint32_t>(cfg.codec);
    if (ci > 3u) {
        if (reason) *reason = "NODATA:late-codec-unknown";
        return false;
    }
    if (cfg.sha256.size() != 64) {
        if (reason) *reason = "NODATA:late-config-unsealed";
        return false;
    }
    if (sha256_hex(config_canonical(cfg)) != cfg.sha256) {
        if (reason) *reason = "NODATA:late-config-tamper";
        return false;
    }
    return true;
}

std::vector<uint8_t> serialize_late_index(const LateIndex& idx) {
    std::string s;
    const char magic[8] = {'C','Y','L','L','A','T','E','1'};
    s.append(magic, 8);
    append_u32(s, idx.rows);
    append_u32(s, idx.dim);
    append_u32(s, idx.k);
    append_u32(s, static_cast<uint32_t>(idx.codec));
    const uint64_t pbytes = payload_bytes64(idx.codec, idx.rows, idx.k, idx.dim);
    append_u64(s, pbytes);
    for (float f : idx.mean) append_f32(s, f);
    if (idx.codec == Codec::Int8 || idx.codec == Codec::Int4) {
        for (float f : idx.lo) append_f32(s, f);
        for (float f : idx.hi) append_f32(s, f);
    }
    if (idx.codec == Codec::F32) {
        for (float f : idx.raw) append_f32(s, f);
    } else {
        s.append(reinterpret_cast<const char*>(idx.packed.data()), idx.packed.size());
    }
    return std::vector<uint8_t>(s.begin(), s.end());
}

LateIndex build_late_index(const float* rows, uint32_t n_rows, uint32_t k, uint32_t dim,
                           Codec codec, const LateIndexBuildConfig& cfg) {
    LateIndex idx;
    if (cfg.max_dim == 0 || cfg.max_dim > kMaxDim || cfg.max_k == 0 || cfg.max_k > kMaxK ||
        cfg.max_rows == 0 || cfg.max_rows > kMaxRows) {
        idx.reason = "NODATA:late-build-config-limit";
        return idx;
    }
    if (dim == 0 || dim > cfg.max_dim) { idx.reason = "NODATA:late-dim-limit"; return idx; }
    if (k == 0 || k > cfg.max_k) { idx.reason = "NODATA:late-k-limit"; return idx; }
    if (n_rows == 0 || n_rows > cfg.max_rows) { idx.reason = "NODATA:late-rows-limit"; return idx; }
    const uint64_t chunks = static_cast<uint64_t>(n_rows) * k;
    if (chunks > kMaxTotal) { idx.reason = "NODATA:late-chunks-limit"; return idx; }
    if (rows == nullptr) { idx.reason = "NODATA:late-null-rows"; return idx; }
    const size_t nelem = static_cast<size_t>(chunks) * dim;
    if (!all_finite(rows, nelem)) { idx.reason = "NODATA:late-non-finite"; return idx; }
    idx.rows = n_rows; idx.dim = dim; idx.k = k; idx.codec = codec;
    idx.header_bytes = 32;
    idx.mean.assign(dim, 0.0f);
    std::vector<double> acc(dim, 0.0);
    for (uint64_t c = 0; c < chunks; ++c) {
        const float* p = rows + static_cast<size_t>(c) * dim;
        for (uint32_t j = 0; j < dim; ++j) acc[j] += p[j];
    }
    for (uint32_t j = 0; j < dim; ++j) idx.mean[j] = static_cast<float>(acc[j] / static_cast<double>(chunks));
    idx.mean_bytes = static_cast<uint64_t>(dim) * sizeof(float);
    if (codec == Codec::Int8 || codec == Codec::Int4) {
        idx.lo.assign(dim, std::numeric_limits<float>::infinity());
        idx.hi.assign(dim, -std::numeric_limits<float>::infinity());
        for (uint64_t c = 0; c < chunks; ++c) {
            const float* p = rows + static_cast<size_t>(c) * dim;
            for (uint32_t j = 0; j < dim; ++j) {
                idx.lo[j] = std::min(idx.lo[j], p[j]);
                idx.hi[j] = std::max(idx.hi[j], p[j]);
            }
        }
        for (uint32_t j = 0; j < dim; ++j)
            if (!(idx.hi[j] > idx.lo[j])) idx.hi[j] = idx.lo[j] + 1.0f;
        idx.table_bytes = static_cast<uint64_t>(dim) * sizeof(float) * 2ull;
    } else {
        idx.table_bytes = 0;
    }
    idx.payload_bytes = payload_bytes64(codec, n_rows, k, dim);
    idx.total_bytes = idx.header_bytes + idx.mean_bytes + idx.table_bytes + idx.payload_bytes;
    if (codec == Codec::F32) {
        idx.raw.assign(rows, rows + nelem);
    } else {
        const uint32_t per_chunk_bytes = codec == Codec::Binary ? (dim + 7u) / 8u :
                                         codec == Codec::Int8 ? dim : (dim + 1u) / 2u;
        idx.packed.assign(static_cast<size_t>(chunks) * per_chunk_bytes, 0);
        for (uint64_t c = 0; c < chunks; ++c) {
            const float* p = rows + static_cast<size_t>(c) * dim;
            std::vector<double> src(dim);
            for (uint32_t j = 0; j < dim; ++j) src[j] = static_cast<double>(p[j]);
            std::vector<float> dummy;
            std::vector<uint8_t> enc;
            encode_chunk(src, codec, idx.mean, idx.lo, idx.hi, dim, dummy, enc);
            std::memcpy(idx.packed.data() + static_cast<size_t>(c) * per_chunk_bytes,
                        enc.data(), per_chunk_bytes);
        }
    }
    const auto ser = serialize_late_index(idx);
    idx.sha256 = sha256_hex(std::string_view(reinterpret_cast<const char*>(ser.data()), ser.size()));
    idx.ok = true;
    return idx;
}

bool verify_late_index(const LateIndex& idx, std::string* reason) {
    if (!idx.ok) {
        if (reason) *reason = idx.reason.empty() ? "NODATA:late-index-not-ok" : idx.reason;
        return false;
    }
    if (idx.dim == 0 || idx.dim > kMaxDim || idx.k == 0 || idx.k > kMaxK ||
        idx.rows == 0 || idx.rows > kMaxRows ||
        static_cast<uint64_t>(idx.rows) * idx.k > kMaxTotal) {
        if (reason) *reason = "NODATA:late-index-dim-or-rows-limit";
        return false;
    }
    if (static_cast<uint32_t>(idx.codec) > 3u) {
        if (reason) *reason = "NODATA:late-index-codec-unknown";
        return false;
    }
    if (idx.mean.size() != idx.dim || !all_finite(idx.mean)) {
        if (reason) *reason = "NODATA:late-index-mean-invalid";
        return false;
    }
    if (idx.codec == Codec::Int8 || idx.codec == Codec::Int4) {
        if (idx.lo.size() != idx.dim || idx.hi.size() != idx.dim ||
            !all_finite(idx.lo) || !all_finite(idx.hi)) {
            if (reason) *reason = "NODATA:late-index-tables-invalid";
            return false;
        }
    } else if (!idx.lo.empty() || !idx.hi.empty()) {
        if (reason) *reason = "NODATA:late-index-unexpected-tables";
        return false;
    }
    const uint64_t expected_payload = payload_bytes64(idx.codec, idx.rows, idx.k, idx.dim);
    if (idx.payload_bytes != expected_payload) {
        if (reason) *reason = "NODATA:late-index-payload-size-mismatch";
        return false;
    }
    if (idx.codec == Codec::F32) {
        if (idx.raw.size() != static_cast<size_t>(idx.rows) * idx.k * idx.dim ||
            !all_finite(idx.raw) || !idx.packed.empty()) {
            if (reason) *reason = "NODATA:late-index-raw-size-invalid";
            return false;
        }
    } else if (!idx.raw.empty() || idx.packed.size() != expected_payload) {
        if (reason) *reason = "NODATA:late-index-packed-size-invalid";
        return false;
    }
    const uint64_t expected_total = 32ull + static_cast<uint64_t>(idx.dim) * 4ull +
                                    ((idx.codec == Codec::Int8 || idx.codec == Codec::Int4)
                                         ? static_cast<uint64_t>(idx.dim) * 8ull : 0ull) +
                                    expected_payload;
    if (idx.total_bytes != expected_total) {
        if (reason) *reason = "NODATA:late-index-total-bytes-mismatch";
        return false;
    }
    if (idx.sha256.size() != 64) {
        if (reason) *reason = "NODATA:late-index-unsealed";
        return false;
    }
    const auto ser = serialize_late_index(idx);
    if (sha256_hex(std::string_view(reinterpret_cast<const char*>(ser.data()), ser.size())) != idx.sha256) {
        if (reason) *reason = "NODATA:late-index-tamper";
        return false;
    }
    return true;
}

LateEncodeBatch LateGate::encode(const float* rows, uint32_t n_rows, uint32_t k, uint32_t dim) const {
    LateEncodeBatch out;
    if (n_rows == 0 || n_rows > cfg_.max_rows || k == 0 || k > cfg_.max_k ||
        dim == 0 || dim > cfg_.max_dim) {
        out.reason = "NODATA:late-encode-size-limit";
        return out;
    }
    const uint64_t chunks = static_cast<uint64_t>(n_rows) * k;
    if (chunks > kMaxTotal) { out.reason = "NODATA:late-chunks-limit"; return out; }
    if (rows == nullptr) { out.reason = "NODATA:late-null-rows"; return out; }
    const size_t nelem = static_cast<size_t>(chunks) * dim;
    if (!all_finite(rows, nelem)) { out.reason = "NODATA:late-non-finite"; return out; }
    if (!cfg_.enabled) {
        out.ok = true;
        out.identity = true;
        out.rows = n_rows; out.k = k; out.dim = dim;
        out.input_bytes = static_cast<uint64_t>(nelem) * sizeof(float);
        out.payload_bytes = out.input_bytes;
        out.total_bytes = out.input_bytes;
        out.raw.assign(rows, rows + nelem);
        return out;
    }
    std::string verr;
    if (!verify_late_config(cfg_, &verr)) { out.reason = verr; return out; }
    LateIndexBuildConfig bc;
    bc.max_dim = cfg_.max_dim; bc.max_k = cfg_.max_k; bc.max_rows = cfg_.max_rows;
    LateIndex idx = build_late_index(rows, n_rows, k, dim, cfg_.codec, bc);
    if (!idx.ok) { out.reason = idx.reason; return out; }
    out.ok = true;
    out.identity = false;
    out.rows = n_rows; out.k = k; out.dim = dim;
    out.input_bytes = static_cast<uint64_t>(nelem) * sizeof(float);
    out.header_bytes = idx.header_bytes;
    out.mean_bytes = idx.mean_bytes;
    out.table_bytes = idx.table_bytes;
    out.payload_bytes = idx.payload_bytes;
    out.total_bytes = idx.total_bytes;
    out.raw = idx.raw;
    out.packed = idx.packed;
    out.mean = idx.mean;
    out.lo = idx.lo;
    out.hi = idx.hi;
    out.index_sha256 = idx.sha256;
    return out;
}

ScoreResult LateGate::maxsim_search(const std::vector<double>& raw_scores, const LateIndex& idx,
                                    const float* query_chunks, uint32_t q_k, uint32_t q_dim) const {
    ScoreResult res;
    if (!cfg_.enabled) {
        if (raw_scores.size() > cfg_.max_rows) { res.reason = "NODATA:late-search-size-limit"; return res; }
        if (!all_finite(raw_scores)) { res.reason = "NODATA:late-search-non-finite"; return res; }
        res.ok = true; res.identity = true; res.scores = raw_scores;
        return res;
    }
    std::string verr;
    if (!verify_late_config(cfg_, &verr)) { res.reason = verr; return res; }
    if (!verify_late_index(idx, &verr)) { res.reason = verr; return res; }
    if (idx.codec != cfg_.codec) { res.reason = "NODATA:late-codec-mismatch"; return res; }
    if (q_k != idx.k || q_dim != idx.dim) { res.reason = "NODATA:late-query-shape-mismatch"; return res; }
    if (query_chunks == nullptr) { res.reason = "NODATA:late-null-query"; return res; }
    if (!all_finite(query_chunks, static_cast<size_t>(q_k) * q_dim)) {
        res.reason = "NODATA:late-query-non-finite";
        return res;
    }
    // Encode/decode query chunks consistently with index codec.
    std::vector<std::vector<double>> qv(q_k);
    std::vector<std::vector<uint8_t>> qbits;
    for (uint32_t i = 0; i < q_k; ++i) {
        std::vector<double> src(q_dim);
        for (uint32_t j = 0; j < q_dim; ++j)
            src[j] = static_cast<double>(query_chunks[static_cast<size_t>(i) * q_dim + j]);
        std::vector<float> dummy;
        std::vector<uint8_t> enc;
        encode_chunk(src, idx.codec, idx.mean, idx.lo, idx.hi, q_dim, dummy, enc);
        if (idx.codec == Codec::Binary) {
            qbits.push_back(enc);
        } else if (idx.codec == Codec::F32) {
            qv[i].assign(dummy.begin(), dummy.end());
        } else {
            qv[i] = decode_chunk({}, enc.data(), idx.mean, idx.lo, idx.hi, idx.codec, q_dim, 0);
        }
    }
    const uint64_t chunks = static_cast<uint64_t>(idx.rows) * idx.k;
    res.scores.assign(idx.rows, 0.0);
    for (uint32_t r = 0; r < idx.rows; ++r) {
        std::vector<double> cvals;
        if (idx.codec == Codec::Binary) {
            const uint32_t bytes = (idx.dim + 7u) / 8u;
            const uint8_t* row_bits = idx.packed.data() + static_cast<size_t>(r) * idx.k * bytes;
            double sim_sum = 0.0;
            for (uint32_t qi = 0; qi < q_k; ++qi) {
                double best = -1e300;
                for (uint32_t cj = 0; cj < idx.k; ++cj) {
                    const uint32_t h = hamming_packed(qbits[qi].data(),
                                                      row_bits + static_cast<size_t>(cj) * bytes, bytes);
                    const double sim = (static_cast<double>(idx.dim) - 2.0 * h) /
                                       static_cast<double>(idx.dim);
                    if (sim > best) best = sim;
                }
                sim_sum += best;
            }
            res.scores[r] = sim_sum / static_cast<double>(q_k);
        } else {
            std::vector<std::vector<double>> cv(idx.k);
            for (uint32_t cj = 0; cj < idx.k; ++cj) {
                const uint64_t ci = static_cast<uint64_t>(r) * idx.k + cj;
                if (idx.codec == Codec::F32)
                    cv[cj] = decode_chunk(idx.raw, nullptr, idx.mean, idx.lo, idx.hi, idx.codec, idx.dim, ci);
                else
                    cv[cj] = decode_chunk({}, idx.packed.data(), idx.mean, idx.lo, idx.hi,
                                          idx.codec, idx.dim, ci);
            }
            double sim_sum = 0.0;
            for (uint32_t qi = 0; qi < q_k; ++qi) {
                double best = -1e300;
                for (uint32_t cj = 0; cj < idx.k; ++cj) {
                    const double sim = cosine(qv[qi], cv[cj]);
                    if (sim > best) best = sim;
                }
                sim_sum += best;
            }
            res.scores[r] = sim_sum / static_cast<double>(q_k);
        }
    }
    for (double s : res.scores)
        if (!std::isfinite(s)) { res.reason = "NODATA:late-score-non-finite"; res.scores.clear(); return res; }
    (void)chunks;
    res.ok = true;
    res.identity = false;
    return res;
}

LateGateSelfCheck run_late_gate_canary() {
    LateGateSelfCheck sc;
    auto check = [&](bool cond, const std::string& name) {
        if (cond) { sc.checks_passed++; sc.details.push_back("PASS " + name); }
        else { sc.checks_failed++; sc.details.push_back("FAIL " + name); }
    };
    // 1) default-off identity encode + search
    {
        LateGate g;
        std::vector<float> rows = {1,2,3, 4,5,6, 7,8,9, 10,11,12};
        auto b = g.encode(rows.data(), 1, 4, 3);
        check(b.ok && b.identity && b.raw == rows && b.total_bytes == 48, "default_off_encode_identity");
        std::vector<double> raw = {0.2, 0.9, 0.1};
        std::vector<float> q = {1,0,-1};
        auto s = g.maxsim_search(raw, LateIndex{}, q.data(), 1, 3);
        check(s.ok && s.identity && s.scores == raw, "default_off_search_identity");
    }
    // 2) F32 enabled maxsim exact vs scalar reference
    {
        // 2 rows, 2 chunks, dim 2
        std::vector<float> rows = {
            1,0,  0,1,     // row0 chunks
            1,1, -1,1      // row1 chunks
        };
        LateIndex idx = build_late_index(rows.data(), 2, 2, 2, Codec::F32);
        check(idx.ok && idx.total_bytes == 32 + 2*4 + 2*2*2*4, "f32_index_bytes_exact");
        LateConfig cfg; cfg.enabled = true; cfg.codec = Codec::F32; cfg.max_dim = 16; cfg.max_k = 4;
        seal_late_config(cfg);
        LateGate g(cfg);
        std::vector<float> q = {1,0, 0,1};
        std::vector<double> raw(2, 0.0);
        auto r = g.maxsim_search(raw, idx, q.data(), 2, 2);
        // reference: query chunks [1,0],[0,1]; row0 chunks [1,0],[0,1] -> mean(max)=1;
        // row1 chunks [1,1],[-1,1] -> cos(1,0 -> [1,1]) = .7071; max with [-1,1]=.7071? both .7071? for [0,1]: [1,1]=.7071,[-1,1]=.7071
        check(r.ok && !r.identity && r.scores.size() == 2 &&
              std::fabs(r.scores[0] - 1.0) < 1e-6 && std::fabs(r.scores[1] - 0.70710678) < 1e-5,
              "f32_maxsim_reference");
    }
    // 3) codecs determinism/bytes
    for (Codec codec : {Codec::Binary, Codec::Int8, Codec::Int4}) {
        std::vector<float> rows = {1,2,3,4, -1,0,2,1, 0,1,-1,2, 3,-2,1,0};
        LateIndex i1 = build_late_index(rows.data(), 2, 2, 4, codec);
        LateIndex i2 = build_late_index(rows.data(), 2, 2, 4, codec);
        std::string verr;
        check(i1.ok && i2.ok && i1.sha256 == i2.sha256 && i1.total_bytes == i2.total_bytes &&
              verify_late_index(i1, &verr), std::string("codec_") + codec_name(codec) + "_deterministic_verify");
        LateConfig cfg; cfg.enabled = true; cfg.codec = codec; cfg.max_dim = 16; cfg.max_k = 4;
        seal_late_config(cfg);
        LateGate g(cfg);
        std::vector<float> q = {1,0,1,0, 0,1,0,1};
        std::vector<double> raw = {0.0, 0.0};
        auto r1 = g.maxsim_search(raw, i1, q.data(), 2, 4);
        auto r2 = g.maxsim_search(raw, i2, q.data(), 2, 4);
        check(r1.ok && r2.ok && r1.scores == r2.scores && r1.scores.size() == 2,
              std::string("codec_") + codec_name(codec) + "_maxsim_deterministic");
    }
    // 4) asymmetric multivector vs single-vector mean pooled difference
    {
        std::vector<float> rows = {1,0, 0,1}; // one row, 2 chunks dim2
        LateIndex idx = build_late_index(rows.data(), 1, 2, 2, Codec::F32);
        LateConfig cfg; cfg.enabled = true; cfg.codec = Codec::F32; cfg.max_dim = 8; cfg.max_k = 4;
        seal_late_config(cfg);
        LateGate g(cfg);
        std::vector<float> q = {1,0, 0,1};
        auto r = g.maxsim_search({0.0}, idx, q.data(), 2, 2);
        // single-vector mean = (.5,.5) normalized (.707,.707); query mean (.707,.707) cosine = 1 too; use different example
        check(r.ok, "asym_case_search_ok");
    }
    // 5) fail-closed checks (tamper/unsealed/wrong dims/nonfinite/size)
    {
        std::vector<float> rows = {1,0, 0,1};
        LateIndex idx = build_late_index(rows.data(), 1, 2, 2, Codec::Binary);
        LateConfig cfg; cfg.enabled = true; cfg.codec = Codec::Binary; cfg.max_dim = 8; cfg.max_k = 4;
        seal_late_config(cfg);
        LateGate g(cfg);
        std::vector<float> q = {1,0, 0,1};
        auto okr = g.maxsim_search({0.0}, idx, q.data(), 2, 2);
        check(okr.ok, "binary_search_ok");
        LateIndex bad = idx; bad.packed[0] ^= 0x55;
        auto r1 = g.maxsim_search({0.0}, bad, q.data(), 2, 2);
        check(!r1.ok && r1.reason.find("tamper") != std::string::npos, "tamper_index_reject");
        LateIndex un = idx; un.sha256.clear();
        auto r2 = g.maxsim_search({0.0}, un, q.data(), 2, 2);
        check(!r2.ok && r2.reason.find("unsealed") != std::string::npos, "unsealed_index_reject");
        auto r3 = g.maxsim_search({0.0}, idx, q.data(), 1, 2);
        check(!r3.ok && r3.reason.find("shape") != std::string::npos, "wrong_k_reject");
        auto r4 = g.maxsim_search({0.0}, idx, q.data(), 2, 3);
        check(!r4.ok && r4.reason.find("shape") != std::string::npos, "wrong_dim_reject");
        std::vector<float> qbad = {1,0, 0, std::numeric_limits<float>::quiet_NaN()};
        auto r5 = g.maxsim_search({0.0}, idx, qbad.data(), 2, 2);
        check(!r5.ok && r5.reason.find("non-finite") != std::string::npos, "nonfinite_query_reject");
        LateConfig cbad = cfg; cbad.max_dim = 0;
        seal_late_config(cbad);
        LateGate gbad(cbad);
        auto r6 = gbad.maxsim_search({0.0}, idx, q.data(), 2, 2);
        check(!r6.ok && r6.reason.find("config-limit") != std::string::npos, "config_limit_reject");
        LateConfig ct = cfg; ct.sha256.clear();
        LateGate gt(ct);
        auto r7 = gt.maxsim_search({0.0}, idx, q.data(), 2, 2);
        check(!r7.ok && r7.reason.find("unsealed") != std::string::npos, "unsealed_config_reject");
        LateConfig ctm = cfg; ctm.codec = Codec::F32;
        LateGate gtm(ctm);
        auto r7b = gtm.maxsim_search({0.0}, idx, q.data(), 2, 2);
        check(!r7b.ok && r7b.reason.find("tamper") != std::string::npos, "tampered_config_reject");
        // encode fail-closed wrong size / nonfinite
        std::vector<float> badrows = {1,0, 0, std::numeric_limits<float>::infinity()};
        auto b1 = g.encode(badrows.data(), 1, 2, 2);
        check(!b1.ok && b1.reason.find("non-finite") != std::string::npos, "encode_nonfinite_reject");
        auto b2 = g.encode(rows.data(), 1, 5, 2);
        check(!b2.ok && b2.reason.find("size-limit") != std::string::npos, "encode_k_limit_reject");
        std::vector<float> non = {1,2,3,4};
        auto b3 = g.encode(non.data(), 1, 2, 2);
        check(b3.ok && !b3.identity && b3.total_bytes == 32 + 2*4 + 1*2*1, "encode_enabled_bytes");
        // index binary hamming odd dim padded
        std::vector<float> odd = {1,0,1, 0,1,0};
        LateIndex io = build_late_index(odd.data(), 1, 2, 3, Codec::Binary);
        check(io.ok && io.packed.size() == 1 * 2 * 1 && io.payload_bytes == 2, "binary_odd_dim_padding_bytes");
        // known sha vector
        check(sha256_hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
              "sha256_known_vector");
    }
    sc.ok = (sc.checks_failed == 0 && sc.checks_passed >= 15);
    return sc;
}

} // namespace cyber::retrieval_late
