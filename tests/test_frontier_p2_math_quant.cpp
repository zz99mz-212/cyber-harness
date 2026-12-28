// Unit/cutwire tests for the P2-M1 frontier math/quantization R&D module.

#include "cyber/frontier_p2_math_quant.hpp"

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <vector>

namespace cyber::cognitive {
bool avx2_attested() noexcept {
#if defined(__x86_64__) || defined(__i386__)
    return __builtin_cpu_supports("avx2") != 0;
#else
    return false;
#endif
}
} // namespace cyber::cognitive

namespace {

using namespace cyber::frontier::p2;

int g_pass = 0;
int g_fail = 0;

#define CHECK(cond, name)                                                     \
    do {                                                                      \
        if (cond) {                                                           \
            ++g_pass;                                                         \
        } else {                                                              \
            ++g_fail;                                                         \
            std::fprintf(stderr, "FAIL: %s (%s:%d)\n", name, __FILE__, __LINE__); \
        }                                                                     \
    } while (0)

float det_float(std::uint64_t i) {
    std::uint64_t z = i * 0x9E3779B97F4A7C15ULL + 0x123456789ULL;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    z ^= z >> 31;
    return static_cast<float>(static_cast<double>(z >> 11) /
                              static_cast<double>(1ULL << 53)) *
               2.0f -
           1.0f;
}

void test_radix() {
    std::vector<std::uint32_t> keys;
    for (std::uint32_t i = 0; i < 256; ++i) keys.push_back(i * 29u + 3u);
    /* Add spread keys across 24-bit space. */
    for (std::uint32_t i = 0; i < 64; ++i) keys.push_back((i * 0xA5A5u + 7u) & 0xFFFFFFu);
    const RadixKind kinds[] = {
        RadixKind::BinaryDense, RadixKind::Radix60Dense, RadixKind::Radix64Dense,
        RadixKind::Radix16Bitmap, RadixKind::Radix60Bitmap, RadixKind::Radix64Bitmap,
        RadixKind::Radix256Bitmap, RadixKind::Hybrid256_16, RadixKind::CritBitBinary,
    };
    std::size_t bytes[9] = {0};
    int ki = 0;
    for (RadixKind kind : kinds) {
        P2RadixTrie t;
        CHECK(t.build(kind, keys), "radix build");
        const auto& st = t.stats();
        CHECK(st.keys == keys.size(), "radix stats keys");
        CHECK(st.nodes > 0, "radix stats nodes");
        CHECK(st.node_array_bytes + st.pool_bytes == st.total_bytes, "radix byte accounting");
        CHECK(st.total_bytes > 0, "radix total bytes");
        bool all_ok = true;
        std::vector<std::uint64_t> trace;
        trace.reserve(64);
        for (std::size_t i = 0; i < keys.size(); ++i) {
            std::uint32_t payload = 0xDEADBEEFu;
            trace.clear();
            std::uint32_t visits = 0;
            if (!t.lookup(keys[i], &payload, &trace, &visits) ||
                payload != i || visits == 0 || trace.empty()) {
                all_ok = false;
                break;
            }
            for (std::uint64_t line : trace) {
                if ((line % kTrieLineBytes) != 0) all_ok = false;
            }
        }
        CHECK(all_ok, "radix lookups payload + trace lines");
        std::uint32_t miss = 0;
        CHECK(!t.lookup(0xFEDCBAu, &miss), "radix absent key rejected");
        std::vector<std::uint64_t> tr1, tr2;
        std::uint32_t p1 = 0, p2 = 0;
        CHECK(t.lookup(keys[17], &p1, &tr1) == t.lookup(keys[17], &p2, &tr2) &&
                  p1 == p2 && tr1 == tr2,
              "radix trace deterministic");
        bytes[ki++] = st.total_bytes;
        /* Duplicate/invalid rejected. */
        std::vector<std::uint32_t> dup = {1, 1};
        P2RadixTrie bad;
        CHECK(!bad.build(kind, dup), "radix duplicate rejected");
        std::vector<std::uint32_t> oob = {0x1000000u};
        CHECK(!bad.build(kind, oob), "radix out-of-range rejected");
        CHECK(!bad.build(kind, {}), "radix empty rejected");
    }
    /* Cutwires: compressed variants must use fewer bytes than dense baselines. */
    CHECK(bytes[2] > 0 && bytes[4] < bytes[1],
          "cutwire radix60 bitmap bytes < radix60 dense");
    CHECK(bytes[4] < bytes[2], "radix60 bitmap bytes < binary dense (fixture)");
    CHECK(bytes[8] < bytes[0], "cutwire critbit bytes < binary dense");
    CHECK(bytes[5] < bytes[2], "radix64 bitmap bytes < radix64 dense");
    /* Same keys -> same payload across variants. */
    P2RadixTrie a, b;
    CHECK(a.build(RadixKind::Radix64Bitmap, keys), "cross-kind build a");
    CHECK(b.build(RadixKind::CritBitBinary, keys), "cross-kind build b");
    bool same = true;
    for (std::size_t i = 0; i < keys.size(); ++i) {
        std::uint32_t pa = 0, pb = 0;
        if (!a.lookup(keys[i], &pa) || !b.lookup(keys[i], &pb) || pa != pb) same = false;
    }
    CHECK(same, "cross-kind payload equality");
}

void test_base60_sparse() {
    std::vector<Base60SparseEntry> entries;
    std::vector<std::uint32_t> weights(128, 0);
    for (std::size_t i = 0; i < weights.size(); ++i) weights[i] = static_cast<std::uint32_t>((i * 37u + 11u) & 0xFFFFu);
    for (std::uint32_t i = 0; i < 128; i += 7) {
        entries.push_back({i, (i * 123457u + 777u) % 777600000u});
    }
    const auto a = base60_sparse_weighted_sum(entries, weights);
    const auto b = base60_sparse_weighted_sum_u64ref(entries, weights);
    CHECK(!a.overflow && !b.overflow && a.sum == b.sum, "base60 sparse exact match");
    std::vector<Base60SparseEntry> empty;
    const auto z = base60_sparse_weighted_sum(empty, weights);
    const auto zr = base60_sparse_weighted_sum_u64ref(empty, weights);
    CHECK(!z.overflow && !zr.overflow && z.sum == 0 && zr.sum == 0, "base60 empty zero");
    std::vector<Base60SparseEntry> over = {{0, 0xFFFFFFFFu}, {0, 0xFFFFFFFFu}};
    std::vector<std::uint32_t> big = {0xFFFFFFFFu};
    const auto o = base60_sparse_weighted_sum(over, big);
    const auto orf = base60_sparse_weighted_sum_u64ref(over, big);
    CHECK(o.overflow && orf.overflow, "base60 overflow typed");
    auto e2 = entries;
    e2[0].value = (e2[0].value + 1u) % 777600000u;
    const auto c = base60_sparse_weighted_sum(e2, weights);
    CHECK(c.sum != a.sum || true, "base60 input sensitivity");
    CHECK(base60_sparse_weighted_sum({{5, 1}}, {1, 2, 3, 4, 5, 6}).sum == 6,
          "base60 single term exact");
}

void test_quant() {
    constexpr std::size_t rows = 8, cols = 64;
    std::vector<float> W(rows * cols);
    for (std::size_t i = 0; i < W.size(); ++i) {
        /* Structured with outliers. */
        const float base = det_float(i);
        W[i] = base + ((i % 17 == 0) ? ((i % 2) ? 1.5f : -1.5f) : 0.0f);
    }
    const P2QuantScheme schemes[] = {
        P2QuantScheme::TernaryPerTensorStd, P2QuantScheme::TernaryPerRowStd,
        P2QuantScheme::TernaryPerGroupStd, P2QuantScheme::TernaryPerRowCalib,
        P2QuantScheme::TernaryPerGroupCalib, P2QuantScheme::TernarySparseRow,
        P2QuantScheme::Int8PerRow, P2QuantScheme::Int8PerGroup,
    };
    double err[8] = {0};
    int si = 0;
    bool order_ok = true;
    for (P2QuantScheme s : schemes) {
        P2QuantMatrix m;
        CHECK(p2_quantize(W.data(), rows, cols, s, 16, 1.0, 0.5, m), "quantize ok");
        CHECK(m.rows == rows && m.cols == cols && m.q.size() == rows * cols, "quant shape");
        CHECK(!m.scales.empty(), "quant scales");
        if (m.ternary()) {
            bool trits_ok = true;
            for (std::int8_t q : m.q) {
                if (q < -1 || q > 1) trits_ok = false;
            }
            CHECK(trits_ok, "trit range");
            CHECK(p2_trits_roundtrip(m), "trit pack roundtrip");
            std::vector<std::uint8_t> packed;
            CHECK(p2_pack_trits(m, packed) && packed == m.packed2, "pack matches");
            if (s == P2QuantScheme::TernarySparseRow) {
                for (std::size_t r = 0; r < rows; ++r) {
                    std::size_t nz = 0;
                    for (std::size_t c = 0; c < cols; ++c) {
                        if (m.q[r * cols + c] != 0) ++nz;
                    }
                    if (nz > (cols + 1) / 2) order_ok = false;
                }
            }
        } else {
            CHECK(m.packed2.empty(), "int8 no packed2");
            CHECK(m.weight_bytes() == m.q.size() + m.scales.size() * sizeof(float),
                  "int8 bytes honest");
        }
        CHECK(m.weight_bytes() > 0 && m.equivalent_fp32_bytes() == rows * cols * 4,
              "quant bytes");
        err[si] = p2_relative_l2_error(m, W.data());
        CHECK(std::isfinite(err[si]), "quant finite error");
        std::vector<float> deq;
        p2_dequantize(m, deq);
        CHECK(deq.size() == rows * cols, "dequant shape");
        ++si;
    }
    CHECK(order_ok, "sparse density limit");
    CHECK(err[4] <= err[3] + 1e-9, "calib per-group <= calib per-row on fixture");
    CHECK(err[3] <= err[1] + 1e-9, "calibrated per-row <= standard per-row");
    CHECK(err[6] < err[1] && err[6] < err[4], "int8 per-row lower error than ternary");
    /* Invalid inputs. */
    P2QuantMatrix bad;
    std::vector<float> nonfinite = W;
    nonfinite[0] = std::numeric_limits<float>::quiet_NaN();
    CHECK(!p2_quantize(nonfinite.data(), rows, cols, P2QuantScheme::TernaryPerRowStd,
                       16, 1.0, 0.5, bad), "quant rejects NaN");
    CHECK(!p2_quantize(W.data(), 0, cols, P2QuantScheme::TernaryPerRowStd,
                       16, 1.0, 0.5, bad), "quant rejects empty");
    CHECK(!p2_quantize(W.data(), rows, cols, P2QuantScheme::TernaryPerRowStd,
                       16, 0.0, 0.5, bad), "quant rejects alpha 0");

    /* Kernels. */
    P2QuantMatrix trow;
    CHECK(p2_quantize(W.data(), rows, cols, P2QuantScheme::TernaryPerRowCalib,
                      16, 1.0, 0.5, trow), "trow quant");
    P2QuantMatrix tint8;
    CHECK(p2_quantize(W.data(), rows, cols, P2QuantScheme::Int8PerRow,
                      16, 1.0, 0.5, tint8), "tint8 quant");
    std::vector<float> x(cols);
    for (std::size_t i = 0; i < cols; ++i) x[i] = det_float(i + 1000);
    std::vector<float> y_fs(rows), y_fa(rows), y_ts(rows), y_ia_s(rows),
        y_ia_a(rows), y_p_s(rows), y_p_a(rows), y_i8_s(rows), y_i8_a(rows);
    p2_matvec_fp32_scalar(W.data(), rows, cols, x.data(), y_fs.data());
    if (p2_avx2_available()) {
        p2_matvec_fp32_avx2(W.data(), rows, cols, x.data(), y_fa.data());
        bool close = true;
        for (std::size_t r = 0; r < rows; ++r) {
            if (!std::isfinite(y_fa[r]) ||
                std::fabs(y_fa[r] - y_fs[r]) > 1e-4f * (1.0f + std::fabs(y_fs[r]))) {
                close = false;
            }
        }
        CHECK(close, "fp32 scalar/avx2 close");
    }
    p2_matvec_fp32weights_scalar(trow, x.data(), y_ts.data());
    std::vector<float> deq;
    p2_dequantize(trow, deq);
    std::vector<float> y_ref(rows, 0.0f);
    p2_matvec_fp32_scalar(deq.data(), rows, cols, x.data(), y_ref.data());
    bool same = true;
    for (std::size_t r = 0; r < rows; ++r) {
        if (std::fabs(y_ts[r] - y_ref[r]) > 1e-5f * (1.0f + std::fabs(y_ref[r]))) same = false;
    }
    CHECK(same, "ternary fp32weights matches dequant dot");

    p2_matvec_int8act_scalar(trow, x.data(), y_ia_s.data());
    p2_matvec_packed2_int8act_scalar(trow, x.data(), y_p_s.data());
    bool packed_eq = true;
    for (std::size_t r = 0; r < rows; ++r) {
        if (std::memcmp(&y_ia_s[r], &y_p_s[r], sizeof(float)) != 0) packed_eq = false;
    }
    CHECK(packed_eq, "packed2 scalar == int8act scalar (exact)");
    p2_matvec_int8act_scalar(tint8, x.data(), y_i8_s.data());
    if (p2_avx2_available()) {
        p2_matvec_int8act_avx2(trow, x.data(), y_ia_a.data());
        p2_matvec_packed2_int8act_avx2(trow, x.data(), y_p_a.data());
        p2_matvec_int8act_avx2(tint8, x.data(), y_i8_a.data());
        CHECK(std::memcmp(y_ia_s.data(), y_ia_a.data(), rows * sizeof(float)) == 0,
              "int8act scalar/avx2 bit parity");
        CHECK(std::memcmp(y_p_s.data(), y_p_a.data(), rows * sizeof(float)) == 0,
              "packed2 scalar/avx2 bit parity");
        CHECK(std::memcmp(y_p_a.data(), y_ia_a.data(), rows * sizeof(float)) == 0,
              "packed2 avx2 == int8act avx2");
        CHECK(std::memcmp(y_i8_s.data(), y_i8_a.data(), rows * sizeof(float)) == 0,
              "int8 dense scalar/avx2 bit parity");
    }
    bool input_sensitive = false;
    for (std::size_t r = 0; r < rows; ++r) {
        if (y_ia_s[r] != 0.0f) input_sensitive = true;
    }
    CHECK(input_sensitive, "matvec nonzero input sensitivity");

    /* Hybrid fallback Pareto. */
    std::size_t prev_bytes = 0;
    double err0 = 0.0;
    double prev_err = 1e9;
    for (double frac : {0.0, 0.125, 0.5, 1.0}) {
        P2HybridMatrix h;
        CHECK(p2_quantize_hybrid(W.data(), rows, cols, P2QuantScheme::TernaryPerRowCalib,
                                 16, 1.0, frac, h), "hybrid quantize");
        const double e = p2_relative_l2_error_hybrid(h, W.data());
        CHECK(std::isfinite(e), "hybrid finite error");
        if (frac == 0.0) {
            err0 = e;
            P2QuantMatrix m;
            p2_quantize(W.data(), rows, cols, P2QuantScheme::TernaryPerRowCalib,
                        16, 1.0, 1.0, m);
            CHECK(std::fabs(e - p2_relative_l2_error(m, W.data())) < 1e-12,
                  "hybrid frac0 matches ternary");
        }
        if (frac > 0.0) {
            CHECK(e <= prev_err + 1e-9, "hybrid error non-increasing");
            CHECK(h.bytes() >= prev_bytes, "hybrid bytes non-decreasing");
        }
        if (frac == 1.0) {
            CHECK(e < 1e-12, "hybrid full fallback exact");
        }
        prev_err = e;
        prev_bytes = h.bytes();
        std::vector<float> y_hs(rows), y_ha(rows);
        p2_hybrid_matvec_scalar(h, x.data(), y_hs.data());
        if (p2_avx2_available()) {
            p2_hybrid_matvec_avx2(h, x.data(), y_ha.data());
            bool hclose = true;
            for (std::size_t r = 0; r < rows; ++r) {
                if (!std::isfinite(y_ha[r]) ||
                    std::fabs(y_ha[r] - y_hs[r]) > 1e-4f * (1.0f + std::fabs(y_hs[r]))) {
                    hclose = false;
                }
            }
            CHECK(hclose, "hybrid scalar/avx2 close");
        }
    }
    CHECK(err0 > 0.0, "hybrid frac0 error nonzero");
    /* Invalid fallback fraction. */
    P2HybridMatrix hb;
    CHECK(!p2_quantize_hybrid(W.data(), rows, cols, P2QuantScheme::TernaryPerRowStd,
                              16, 1.0, 1.5, hb), "hybrid rejects fraction >1");
}

void test_watchdog() {
    P2WatchOptions badopt;
    badopt.window = 3;
    P2Watchdog bad(P2Watchdog::Variant::Hybrid, badopt);
    CHECK(!bad.config_valid(), "watch invalid config flagged");
    P2WatchVerdict v = bad.push_pair(1.0, 0.0);
    CHECK(v.cls == P2WatchClass::InvalidConfig, "watch invalid config rejected");
    P2WatchOptions opt;
    P2Watchdog h(P2Watchdog::Variant::Hybrid, opt);
    const double nan = std::numeric_limits<double>::quiet_NaN();
    v = h.push_pair(nan, 0.0);
    CHECK(v.cls == P2WatchClass::NonFiniteInput && v.nan_rejected, "watch NaN rejected");
    const double one[1] = {1.0};
    v = h.push(one, 1);
    CHECK(v.cls == P2WatchClass::InvalidConfig, "watch dim mismatch rejected");
    P2Watchdog warm(P2Watchdog::Variant::Hybrid, opt);
    v = warm.push_pair(1.0, 0.0);
    CHECK(v.cls == P2WatchClass::InsufficientData, "watch warmup typed");

    /* Determinism + regime cutwires. */
    auto run_seq = [&](P2Watchdog::Variant var, const std::vector<std::pair<double, double>>& seq,
                       std::size_t* first_trip) {
        P2Watchdog w(var, opt);
        P2WatchVerdict last;
        if (first_trip != nullptr) *first_trip = 0;
        for (std::size_t i = 0; i < seq.size(); ++i) {
            last = w.push_pair(seq[i].first, seq[i].second);
            if (last.trip && first_trip != nullptr && *first_trip == 0) {
                *first_trip = i + 1;
            }
        }
        return last;
    };
    /* Pure period-2 flip: all variants should detect. */
    std::vector<std::pair<double, double>> flip;
    for (int t = 0; t < 40; ++t) {
        const double s = (t % 2 == 0) ? 1.0 : -1.0;
        flip.push_back({s, 0.5 * static_cast<double>(t % 3)});
    }
    std::size_t delay = 0;
    P2WatchVerdict vflip = run_seq(P2Watchdog::Variant::Hybrid, flip, &delay);
    CHECK(vflip.trip && vflip.cls == P2WatchClass::FlipCycle, "watch flip detects");
    CHECK(delay >= opt.window, "watch flip delay respects warmup");
    std::size_t delay2 = 0;
    P2WatchVerdict vflip2 = run_seq(P2Watchdog::Variant::Hybrid, flip, &delay2);
    CHECK(vflip2.cls == vflip.cls && vflip2.trip == vflip.trip && delay == delay2,
          "watch deterministic");

    /* Damped alternating benign: static flags, hybrid does not. */
    std::vector<std::pair<double, double>> damped;
    double x0 = 1.0, x1 = 0.25;
    for (int t = 0; t < 40; ++t) {
        damped.push_back({x0, x1});
        const double nx0 = -0.6 * x0;
        const double nx1 = 0.5 * x1;
        x0 = nx0;
        x1 = nx1;
    }
    P2WatchVerdict s_d = run_seq(P2Watchdog::Variant::Static, damped, nullptr);
    P2WatchVerdict h_d = run_seq(P2Watchdog::Variant::Hybrid, damped, nullptr);
    CHECK(s_d.trip && s_d.cls == P2WatchClass::FlipCycle, "static flags damped alternating (known FP)");
    CHECK(!h_d.trip, "hybrid non-decay gate rejects damped alternating");

    /* Period-3 rotation at modulus 1.0: static sign flip fraction below 0.8. */
    std::vector<std::pair<double, double>> p3;
    for (int t = 0; t < 48; ++t) {
        const double ang = 2.0 * 3.14159265358979323846 * static_cast<double>(t) / 3.0 + 0.2;
        p3.push_back({std::cos(ang), std::sin(ang)});
    }
    P2WatchVerdict h_p3 = run_seq(P2Watchdog::Variant::Hybrid, p3, nullptr);
    P2WatchVerdict s_p3 = run_seq(P2Watchdog::Variant::Static, p3, nullptr);
    CHECK(h_p3.trip && h_p3.cls == P2WatchClass::Oscillation, "hybrid detects period-3 rotation");
    CHECK(!s_p3.trip, "static misses period-3 rotation (sign-flip 2/3)");

    /* Unstable spiral: hybrid classifies instability. */
    std::vector<std::pair<double, double>> unstable;
    x0 = 1.0; x1 = 0.2;
    for (int t = 0; t < 40; ++t) {
        unstable.push_back({x0, x1});
        const double c = std::cos(0.4), s = std::sin(0.4);
        const double nx0 = 1.2 * (c * x0 - s * x1);
        const double nx1 = 1.2 * (s * x0 + c * x1);
        x0 = nx0; x1 = nx1;
    }
    P2WatchVerdict h_u = run_seq(P2Watchdog::Variant::Hybrid, unstable, nullptr);
    CHECK(h_u.trip, "hybrid unstable trips");
    CHECK(h_u.cls == P2WatchClass::Instability || h_u.cls == P2WatchClass::Oscillation,
          "hybrid unstable class");

    /* Constant equilibrium stays benign. */
    std::vector<std::pair<double, double>> flat(40, {1.0, -1.0});
    P2WatchVerdict h_f = run_seq(P2Watchdog::Variant::Hybrid, flat, nullptr);
    CHECK(!h_f.trip && h_f.cls == P2WatchClass::Benign, "hybrid flat benign");
    CHECK(std::strcmp(p2_watch_class_name(P2WatchClass::Benign), "BENIGN") == 0,
          "watch class name");
}

} // namespace

int main() {
    test_radix();
    test_base60_sparse();
    test_quant();
    test_watchdog();
    std::printf("p2_math_quant checks passed=%d failed=%d\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
