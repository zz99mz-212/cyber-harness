// Unit tests for P2-M3 frontier math/quantization R&D module.
#include "cyber/frontier_p2m3_math_quant.hpp"

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

using namespace cyber::frontier::p2m3;

namespace {
int g_checks = 0;
int g_fail = 0;
void check(bool cond, const std::string& name) {
    ++g_checks;
    if (!cond) {
        ++g_fail;
        std::printf("FAIL %s\n", name.c_str());
    }
}
std::uint32_t fnv(const std::uint8_t* d, std::size_t n) {
    std::uint32_t h = 2166136261u;
    for (std::size_t i = 0; i < n; ++i) { h ^= d[i]; h *= 16777619u; }
    return h;
}
void patch_crc(std::vector<std::uint8_t>& b) {
    const std::uint32_t h = fnv(b.data(), b.size() - 4);
    b[b.size() - 4] = static_cast<std::uint8_t>(h & 255);
    b[b.size() - 3] = static_cast<std::uint8_t>((h >> 8) & 255);
    b[b.size() - 2] = static_cast<std::uint8_t>((h >> 16) & 255);
    b[b.size() - 1] = static_cast<std::uint8_t>((h >> 24) & 255);
}
std::uint32_t getu32(const std::vector<std::uint8_t>& b, std::size_t o) {
    return static_cast<std::uint32_t>(b[o]) |
           static_cast<std::uint32_t>(b[o + 1]) << 8 |
           static_cast<std::uint32_t>(b[o + 2]) << 16 |
           static_cast<std::uint32_t>(b[o + 3]) << 24;
}
} // namespace

int main() {
    /* ---------------- Section A: quantization formats ---------------- */
    const std::size_t rows = 16, cols = 64;
    std::vector<float> W(rows * cols);
    std::uint64_t st = 0x12345678ULL;
    auto rnd = [&]() {
        std::uint64_t z = (st += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return static_cast<double>(z >> 11) / static_cast<double>(1ULL << 53);
    };
    for (std::size_t r = 0; r < rows; ++r) {
        const float sc = 0.5f + static_cast<float>(r % 5) * 0.3f;
        for (std::size_t c = 0; c < cols; ++c) {
            const double u1 = std::max(1e-12, rnd());
            const double u2 = rnd();
            double g = std::sqrt(-2.0 * std::log(u1)) *
                       std::cos(6.283185307179586 * u2);
            if ((r * cols + c) % 37u == 0u) g *= 5.0;
            W[r * cols + c] = static_cast<float>(g * sc);
        }
    }
    std::vector<float> x(cols);
    for (std::size_t c = 0; c < cols; ++c)
        x[c] = static_cast<float>((rnd() * 2.0 - 1.0));
    struct FmtCase {
        M3Format f;
        M3QuantParams p;
        const char* name;
    };
    std::vector<FmtCase> fmts;
    fmts.push_back({M3Format::DenseTernaryRow, {1.0, 16, 128, 0}, "dense_tern"});
    for (double d : {0.10, 0.25, 0.50, 1.0})
        fmts.push_back({M3Format::SparseBitpacked, {d, 16, 128, 0}, "sparse_bp"});
    for (double d : {0.25, 0.50})
        fmts.push_back({M3Format::SparseBlock16Group, {d, 16, 32, 0}, "block16g"});
    for (double d : {0.25, 0.50})
        fmts.push_back({M3Format::SparseOutlierHybrid, {d, 16, 128, 4}, "hybrid"});
    fmts.push_back({M3Format::Int8Dense, {1.0, 16, 128, 0}, "int8_dense"});
    fmts.push_back({M3Format::Int8Group, {1.0, 16, 32, 0}, "int8_group"});
    for (double d : {0.25, 0.50})
        fmts.push_back({M3Format::Int8SparseBitpacked, {d, 16, 128, 0}, "int8_sparse"});
    std::vector<float> yref(rows, 0.0f), yq(rows, 0.0f), yf(rows, 0.0f);
    for (const auto& fc : fmts) {
        M3QuantMatrix m;
        const bool ok = m3_quantize_ptq(W.data(), rows, cols, fc.f, fc.p, m);
        check(ok, std::string(fc.name) + "_quantize");
        if (!ok) continue;
        check(m3_validate(m), std::string(fc.name) + "_validate");
        check(m.total_bytes() == m.header_bytes + m.meta_bytes +
                                     m.payload_bytes + m.padding_bytes +
                                     m.checksum_bytes,
              std::string(fc.name) + "_byte_accounting");
        check(m.total_bytes() > 48u + 4u, std::string(fc.name) + "_bytes_pos");
        check(m.bits_per_weight() > 0.0 && m.bits_per_weight() < 40.0,
              std::string(fc.name) + "_bpw");
        check(m.nnz_total > 0, std::string(fc.name) + "_nnz");
        M3QuantMatrix m2;
        check(m3_quantize_ptq(W.data(), rows, cols, fc.f, fc.p, m2) &&
                  m2.bytes == m.bytes,
              std::string(fc.name) + "_deterministic");
        std::vector<float> dq;
        check(m3_dequantize(m, dq) && dq.size() == rows * cols,
              std::string(fc.name) + "_dequant");
        const double werr = m3_weight_rel_l2(m, W.data());
        check(std::isfinite(werr) && werr >= 0.0 && werr < 2.0,
              std::string(fc.name) + "_weight_err");
        /* fp32weights matvec vs dequant dense fp32 reference. */
        std::vector<float> ydr(rows, 0.0f);
        for (std::size_t r = 0; r < rows; ++r) {
            float acc = 0.0f;
            for (std::size_t c = 0; c < cols; ++c)
                acc += dq[r * cols + c] * x[c];
            ydr[r] = acc;
        }
        m3_matvec_fp32weights_scalar(m, x.data(), yf.data());
        double max_rel = 0.0;
        for (std::size_t r = 0; r < rows; ++r) {
            const double den = std::max(1e-6, std::fabs(static_cast<double>(ydr[r])));
            const double e = std::fabs(static_cast<double>(yf[r]) - ydr[r]) / den;
            if (e > max_rel) max_rel = e;
        }
        check(max_rel < 1e-3, std::string(fc.name) + "_fp32_matvec");
        check(m3_matvec_int8act_scalar(m, x.data(), yq.data()),
              std::string(fc.name) + "_int8act_ok");
        bool finite = true;
        for (std::size_t r = 0; r < rows; ++r)
            finite = finite && std::isfinite(yq[r]);
        check(finite, std::string(fc.name) + "_int8act_finite");
        /* int8-activation vs fp32 weights reasonably close (x quantized). */
        double num = 0.0, den = 0.0;
        for (std::size_t r = 0; r < rows; ++r) {
            const double e = yq[r] - yf[r];
            num += e * e; den += static_cast<double>(yf[r]) * yf[r];
        }
        check(den > 0.0 && std::sqrt(num / den) < 0.12,
              std::string(fc.name) + "_int8act_close");
        /* corruption / truncation cutwires */
        M3QuantMatrix bad = m;
        bad.bytes[bad.bytes.size() - 1] ^= 0x5Au;
        check(!m3_validate(bad), std::string(fc.name) + "_corrupt_rejected");
        M3QuantMatrix trunc = m;
        trunc.bytes.resize(trunc.bytes.size() / 2);
        check(!m3_validate(trunc), std::string(fc.name) + "_trunc_rejected");
        /* structural tamper with recomputed CRC must be rejected. */
        if (fc.f == M3Format::DenseTernaryRow ||
            fc.f == M3Format::SparseBitpacked ||
            fc.f == M3Format::SparseBlock16Group) {
            M3QuantMatrix tam = m;
            const std::size_t meta = getu32(tam.bytes, 40);
            const std::size_t pay_off = 48u + meta;
            bool mutated = false;
            if (fc.f == M3Format::DenseTernaryRow) {
                tam.bytes[pay_off] =
                    static_cast<std::uint8_t>((tam.bytes[pay_off] & ~3u) | 3u);
                mutated = true;
            } else if (fc.f == M3Format::SparseBitpacked) {
                /* mark an unsorted index if there are >=2 entries */
                const std::size_t k_row = getu32(tam.bytes, 28);
                if (k_row >= 2) {
                    /* force first 9-bit index to 0xFFF pattern via bit ops is
                       complex; instead corrupt trit code to 3 at value area */
                    const std::size_t idx_bytes = (k_row * 6 + 7) / 8;
                    tam.bytes[pay_off + idx_bytes] =
                        static_cast<std::uint8_t>(
                            (tam.bytes[pay_off + idx_bytes] & ~3u) | 3u);
                    mutated = true;
                }
            } else {
                /* block group: set an out-of-range bit above cols in mask */
                /* cols=64 -> all bits valid for 16-block; use trit code 3 */
                const std::size_t blocks = (cols + 15) / 16;
                const std::size_t tpos = pay_off + blocks * 2;
                tam.bytes[tpos] =
                    static_cast<std::uint8_t>((tam.bytes[tpos] & ~3u) | 3u);
                mutated = true;
            }
            if (mutated) {
                patch_crc(tam.bytes);
                check(!m3_validate(tam),
                      std::string(fc.name) + "_structural_tamper_rejected");
            }
        }
    }
    /* invalid parameters */
    {
        M3QuantMatrix m;
        M3QuantParams p;
        p.density = 0.0;
        check(!m3_quantize_ptq(W.data(), rows, cols,
                               M3Format::SparseBitpacked, p, m),
              "density_zero_rejected");
        p.density = 1.0;
        check(!m3_quantize_ptq(nullptr, rows, cols,
                               M3Format::DenseTernaryRow, p, m),
              "null_rejected");
        std::vector<float> Wn = W;
        Wn[3] = std::nanf("");
        check(!m3_quantize_ptq(Wn.data(), rows, cols,
                               M3Format::DenseTernaryRow, p, m),
              "nan_rejected");
        p.density = 0.5;
        p.block_size = 8;
        check(!m3_quantize_ptq(W.data(), rows, cols,
                               M3Format::SparseBlock16Group, p, m),
              "bad_block_rejected");
        p.block_size = 16;
        p.group_size = 0;
        check(!m3_quantize_ptq(W.data(), rows, cols,
                               M3Format::SparseBlock16Group, p, m),
              "bad_group_rejected");
    }
    /* outlier hybrid should reduce weight error vs sparse backbone at same d */
    {
        M3QuantMatrix sp, hy;
        M3QuantParams p1{0.25, 16, 128, 0};
        M3QuantParams p2{0.25, 16, 128, 8};
        check(m3_quantize_ptq(W.data(), rows, cols, M3Format::SparseBitpacked,
                              p1, sp), "hybrid_ctrl_sparse");
        check(m3_quantize_ptq(W.data(), rows, cols,
                              M3Format::SparseOutlierHybrid, p2, hy),
              "hybrid_ctrl_hybrid");
        const double e1 = m3_weight_rel_l2(sp, W.data());
        const double e2 = m3_weight_rel_l2(hy, W.data());
        check(e2 < e1, "hybrid_reduces_error_vs_sparse");
        check(hy.total_bytes() > sp.total_bytes(), "hybrid_costs_bytes");
    }
    /* ---------------- Section A: QAT/STE ---------------- */
    {
        const std::size_t qrows = 4, qcols = 16, ntr = 48, nte = 24;
        std::vector<float> Wt(qrows * qcols);
        for (std::size_t i = 0; i < Wt.size(); ++i)
            Wt[i] = static_cast<float>(rnd() * 2.0 - 1.0);
        std::vector<float> Xtr(ntr * qcols), Xte(nte * qcols);
        std::vector<int> ytr(ntr), yte(nte);
        auto make_set = [&](std::vector<float>& X, std::vector<int>& y,
                            std::size_t n) {
            for (std::size_t t = 0; t < n; ++t) {
                for (std::size_t c = 0; c < qcols; ++c)
                    X[t * qcols + c] = static_cast<float>(rnd() * 2.0 - 1.0);
                std::vector<float> lg(qrows, 0.0f);
                m3_linear_logits(Wt.data(), qrows, qcols, &X[t * qcols], 1,
                                 lg.data());
                int best = 0;
                for (std::size_t r = 1; r < qrows; ++r)
                    if (lg[r] > lg[best]) best = static_cast<int>(r);
                y[t] = best;
            }
        };
        make_set(Xtr, ytr, ntr);
        make_set(Xte, yte, nte);
        const M3QatMode modes[] = {
            M3QatMode::Fp32, M3QatMode::Int8DenseRow, M3QatMode::Int8Group,
            M3QatMode::TernaryDenseRow, M3QatMode::TernarySparseD25,
            M3QatMode::TernarySparseD50, M3QatMode::TernaryHybridOutlierD25,
            M3QatMode::TernaryHybridOutlierD50,
        };
        for (M3QatMode mode : modes) {
            M3QatResult r1, r2;
            char buf[128];
            std::snprintf(buf, sizeof(buf), "qat_%s",
                          m3_qat_mode_name(mode));
            check(m3_qat_train(Xtr.data(), ytr.data(), ntr, Xte.data(),
                               yte.data(), nte, qrows, qcols, mode, 0x77ULL,
                               20, 0.1, r1),
                  std::string(buf) + "_run");
            check(m3_qat_train(Xtr.data(), ytr.data(), ntr, Xte.data(),
                               yte.data(), nte, qrows, qcols, mode, 0x77ULL,
                               20, 0.1, r2),
                  std::string(buf) + "_run2");
            check(r1.test_accuracy == r2.test_accuracy &&
                      r1.serialized_bytes == r2.serialized_bytes,
                  std::string(buf) + "_deterministic");
            check(r1.final_wq.size() == qrows * qcols,
                  std::string(buf) + "_weights");
            check(r1.test_accuracy >= 0.0 && r1.test_accuracy <= 1.0,
                  std::string(buf) + "_acc_range");
            check(std::isfinite(r1.train_accuracy), std::string(buf) + "_train");
            if (mode != M3QatMode::Fp32) {
                check(r1.has_serialized, std::string(buf) + "_serialized");
                check(m3_validate(r1.serialized), std::string(buf) + "_valid");
                check(r1.serialized_bytes == r1.serialized.total_bytes(),
                      std::string(buf) + "_bytes");
            } else {
                check(r1.serialized_bytes == qrows * qcols * 4,
                      "qat_fp32_bytes");
            }
        }
        M3QatResult rf, ri, rt, rh;
        check(m3_qat_train(Xtr.data(), ytr.data(), ntr, Xte.data(), yte.data(),
                           nte, qrows, qcols, M3QatMode::Fp32, 0x99ULL, 30,
                           0.1, rf), "qat_cmp_fp32");
        if (m3_qat_train(Xtr.data(), ytr.data(), ntr, Xte.data(), yte.data(),
                         nte, qrows, qcols, M3QatMode::Int8DenseRow, 0x99ULL,
                         30, 0.1, ri) &&
            m3_qat_train(Xtr.data(), ytr.data(), ntr, Xte.data(), yte.data(),
                         nte, qrows, qcols, M3QatMode::TernaryDenseRow,
                         0x99ULL, 30, 0.1, rt) &&
            m3_qat_train(Xtr.data(), ytr.data(), ntr, Xte.data(), yte.data(),
                         nte, qrows, qcols,
                         M3QatMode::TernaryHybridOutlierD25, 0x99ULL, 30, 0.1,
                         rh)) {
            check(rt.serialized_bytes < ri.serialized_bytes,
                  "qat_ternary_fewer_bytes_int8");
            check(rh.serialized_bytes < ri.serialized_bytes,
                  "qat_hybrid_fewer_bytes_int8");
            check(rf.test_accuracy > 0.0, "qat_fp32_learns");
        }
    }
    /* ---------------- Section B: watchdog ---------------- */
    {
        const M3WatchKind kinds[] = {
            M3WatchKind::FusionConservative, M3WatchKind::FusionAdaptive,
            M3WatchKind::CusumRegime, M3WatchKind::EnsembleVote,
            M3WatchKind::LatchedConservative, M3WatchKind::MultiscalePeak,
        };
        auto run_seq = [&](const M3WatchConfig& cfg, bool flip) {
            M3Watchdog w(cfg);
            bool ever = false;
            int first = 0;
            for (int t = 0; t < 64; ++t) {
                double x0, x1;
                if (flip) {
                    x0 = (t % 2 == 0) ? 1.0 : -1.0;
                    x1 = std::pow(0.8, t);
                } else {
                    const double a = 0.3 * t;
                    x0 = std::pow(0.85, t) * std::cos(a);
                    x1 = std::pow(0.85, t) * std::sin(a);
                }
                const auto v = w.push_pair(x0, x1);
                if (v.trip) {
                    ever = true;
                    if (!first) first = t + 1;
                }
            }
            return std::pair<bool, int>{ever, first};
        };
        for (M3WatchKind kind : kinds) {
            M3WatchConfig c;
            c.kind = kind;
            c.window = 24;
            c.short_window = 12;
            M3Watchdog w(c);
            check(w.config_valid(), std::string(m3_watch_kind_name(kind)) +
                                        "_cfg_valid");
            bool bad_cfg = false;
            {
                M3WatchConfig b = c;
                b.window = 5;
                M3Watchdog wb(b);
                bad_cfg = !wb.config_valid();
            }
            check(bad_cfg, std::string(m3_watch_kind_name(kind)) +
                               "_bad_cfg_rejected");
            double st[2] = {1.0, 0.0};
            double st3[3] = {1.0, 0.0, 0.0};
            check(w.push(st3, 3).invalid,
                  std::string(m3_watch_kind_name(kind)) + "_dim_rejected");
            const double nanv[2] = {std::nan(""), 0.0};
            check(w.push(nanv, 2).nan_rejected,
                  std::string(m3_watch_kind_name(kind)) + "_nan_rejected");
            M3Watchdog warm(c);
            const auto v0 = warm.push_pair(1.0, 0.0);
            check(v0.insufficient && !v0.trip,
                  std::string(m3_watch_kind_name(kind)) + "_warmup");
            const auto flipres = run_seq(c, true);
            check(flipres.first && flipres.second > 0,
                  std::string(m3_watch_kind_name(kind)) + "_trips_flip");
            const auto benignres = run_seq(c, false);
            check(!benignres.first,
                  std::string(m3_watch_kind_name(kind)) + "_no_benign_trip");
            (void)st;
        }
        /* hysteresis latch: alarm stays tripped through clean windows. */
        M3WatchConfig lat;
        lat.kind = M3WatchKind::LatchedConservative;
        lat.window = 24;
        lat.short_window = 12;
        lat.consec_on = 1;
        lat.consec_off = 8;
        M3Watchdog lw(lat);
        bool tripped_once = false, still_tripped = false;
        for (int t = 0; t < 64; ++t) {
            const double x0 = (t % 2 == 0) ? 1.0 : -1.0;
            const double x1 = std::pow(0.85, t);
            const auto v = lw.push_pair(x0, x1);
            if (v.trip) tripped_once = true;
            if (t == 50) still_tripped = v.trip && tripped_once;
        }
        check(tripped_once, "latch_trips");
        check(still_tripped, "latch_persists_clean_window");
    }
    /* ---------------- Section C: cache prototypes ---------------- */
    {
        const M3CacheKind kinds[] = {
            M3CacheKind::BucketedSorted, M3CacheKind::SortedBinary,
            M3CacheKind::CritBitU16, M3CacheKind::CritBitU16Prefetch,
            M3CacheKind::ArtCompact, M3CacheKind::Radix16x6Compact,
        };
        const std::size_t n = 128;
        for (bool scattered : {false, true}) {
            std::vector<std::uint32_t> keys(n);
            for (std::size_t i = 0; i < n; ++i) {
                keys[i] = scattered
                    ? static_cast<std::uint32_t>(
                          (static_cast<std::uint64_t>(i) * 2654435761ULL) &
                          0xFFFFFFULL)
                    : static_cast<std::uint32_t>(i * 17 + 5);
            }
            for (M3CacheKind kind : kinds) {
                const std::string nm = std::string(m3_cache_kind_name(kind)) +
                    (scattered ? "_sc" : "_ct");
                M3Cache c;
                check(c.build(kind, keys), nm + "_build");
                const auto& s = c.stats();
                check(s.node_struct_bytes + s.pool_bytes + s.padding_bytes ==
                          s.total_bytes,
                      nm + "_byte_accounting");
                check(s.total_bytes > 0 && s.nodes > 0 &&
                          s.pool_entries * 4u == s.pool_bytes,
                      nm + "_stats");
                check(s.base_address != 0 && (s.base_address & 63u) == 0u,
                      nm + "_align64");
                bool all_ok = true;
                bool trace_ok = true;
                std::uint64_t prev_base = 0;
                for (std::size_t i = 0; i < n; ++i) {
                    std::uint32_t p1 = 0, p2 = 0;
                    std::vector<std::uint64_t> l1, l2;
                    std::uint32_t visits = 0;
                    const bool a = c.lookup(keys[i], &p1, &l1, &visits);
                    const bool b = c.lookup(keys[i], &p2, &l2);
                    if (!a || !b || p1 != static_cast<std::uint32_t>(i) ||
                        p2 != p1 || l1 != l2 || l1.empty() || visits == 0) {
                        all_ok = false;
                    }
                    if (!l1.empty()) {
                        if (prev_base == 0) prev_base = l1[0];
                    }
                    for (std::uint64_t la : l1)
                        if ((la & 63ULL) != 0ULL) trace_ok = false;
                }
                check(all_ok, nm + "_lookup_all");
                check(trace_ok, nm + "_line_aligned_trace");
                std::uint32_t p = 0;
                check(!c.lookup(0xFFFFFEu, &p), nm + "_miss");
                check(!c.lookup(kM3KeyLimit, &p), nm + "_key_limit");
                /* build determinism: same stats bytes */
                M3Cache c2;
                check(c2.build(kind, keys), nm + "_build2");
                check(c2.stats().total_bytes == s.total_bytes &&
                          c2.stats().nodes == s.nodes,
                      nm + "_build_deterministic");
                /* move semantics */
                M3Cache cm(std::move(c2));
                check(!cm.empty(), nm + "_move");
                std::uint32_t pm = 0;
                check(cm.lookup(keys[3], &pm) &&
                          pm == 3u, nm + "_move_lookup");
            }
        }
        /* invalid builds */
        M3Cache c;
        check(!c.build(M3CacheKind::CritBitU16, {}), "cache_empty_reject");
        std::vector<std::uint32_t> dup = {1, 2, 1};
        check(!c.build(M3CacheKind::ArtCompact, dup), "cache_dup_reject");
        std::vector<std::uint32_t> bad = {1, kM3KeyLimit};
        check(!c.build(M3CacheKind::Radix16x6Compact, bad),
              "cache_keylimit_reject");
    }
    std::printf("checks=%d failed=%d\n", g_checks, g_fail);
    return g_fail == 0 ? 0 : 1;
}
