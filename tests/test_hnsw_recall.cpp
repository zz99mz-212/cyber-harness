// Plan 30 lane HNSW-RECALL-E2E: end-to-end invariances for the HNSW ANN index
// (include/cyber/hnsw.hpp) and the 10,000-bit binary HDC coarse pre-filter that
// L7.3 wired in front of it (src/cognitive/hdc_kernels.cpp).
//
// What is measured, never asserted from a symbol table:
//   1. recall@10 >= 0.95 on a deterministic 20k x 64 clustered dataset against
//      exact brute-force ground truth (the exact value is printed),
//   2. AVX2 vs scalar search parity: the same workload is re-executed in a child
//      process with CYBER_ISA_RUNG=scalar and the neighbour ids and float
//      distances are compared bit-for-bit over 120 queries (the rung actually
//      taken is attested through the HDC dispatch counters, not assumed),
//   3. HDC pre-filter ON vs OFF: shortlist recall against exact Hamming top-k,
//      wall time for prefilter+HNSW vs HNSW alone, and the prefilter's own
//      branch-and-bound speedup against a full Hamming scan. The Plan 30
//      §13.2 kill line (speedup < 1.15x or recall drop > 0.01) is evaluated
//      and reported honestly as RETIRE-CANDIDATE when it fires,
//   4. degenerate inputs: empty index, one vector, duplicate vectors and a
//      query identical to a stored vector - typed behaviour, no crash,
//   5. a negative control: corrupting one stored vector must change the query
//      result (the search is not returning a constant).
//
// Build (private build dir; never the shared build/):
//   make BUILD_DIR=build/hre -j2 build/hre/libcyber_harness.so
//   g++ -std=c++23 -O2 -mavx2 -mfma -fno-fast-math -ffp-contract=off
//       -Wall -Wextra -Werror -fPIC -Iinclude tests/test_hnsw_recall.cpp
//       -Lbuild/hre -lcyber_harness -Wl,-rpath,$PWD/build/hre
//       -ldl -lpthread -lssl -lcrypto -lsqlite3 -lz3 -lz -o /tmp/opencode/hre/test_hnsw_recall
//   /tmp/opencode/hre/test_hnsw_recall
//
// Scratch files land in fs::temp_directory_path()/test_hnsw_<pid>/ and are
// removed on success. Nothing is written into the source tree.

#include "cyber/hardware.hpp"
#include "cyber/hnsw.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

/* ---------------------------------------------------------------------------
 * Forward declarations of the 10k-bit binary HDC pre-filter.
 *
 * HOOK (parent): these symbols are defined in src/cognitive/hdc_kernels.cpp
 * inside `namespace cyber::hdc::binary` but are declared in NO public header.
 * The definitions below are copied verbatim from that TU so the test can link
 * against the shipped implementation. They should move into a header
 * (e.g. include/cyber/cognitive.hpp) - until then this is a test-side
 * duplication and the API is not reachable from any production call path.
 * ------------------------------------------------------------------------ */
namespace cyber::hdc::binary {

inline constexpr size_t kHv10kBits  = 10000;
inline constexpr size_t kHv10kWords = (kHv10kBits + 63) / 64; // 157

struct Hv10k {
    static constexpr size_t kBits  = kHv10kBits;
    static constexpr size_t kWords = kHv10kWords;
    std::array<uint64_t, kWords> words{};
    bool operator==(const Hv10k&) const noexcept = default;
};

struct PrefilterStats {
    size_t screened{0};
    size_t prefix_pruned{0};
    size_t full_evaluated{0};
};

uint32_t                hamming10k_scalar(const Hv10k& a, const Hv10k& b) noexcept;
uint32_t                hamming10k(const Hv10k& a, const Hv10k& b) noexcept;
Hv10k                   encode_tokens(const std::vector<std::string>& tokens);
std::vector<uint32_t>   prefilter_topk(const Hv10k& q, const std::vector<Hv10k>& db, size_t k,
                                      PrefilterStats* stats = nullptr);
std::vector<std::pair<uint32_t, float>> hnsw_search_prefiltered(
    const ::cyber::ann::HnswIndex& index, const Hv10k& q, const std::vector<Hv10k>& db, size_t k,
    size_t ef, size_t candidate_cap, PrefilterStats* stats = nullptr);

} // namespace cyber::hdc::binary

namespace {

using cyber::ann::HnswConfig;
using cyber::ann::HnswIndex;
using cyber::ann::Metric;

namespace pf = cyber::hdc::binary;

int g_passed = 0;
int g_failed = 0;

void check(bool condition, const std::string& message) {
    if (condition) {
        ++g_passed;
    } else {
        ++g_failed;
        std::printf("[FAIL] %s\n", message.c_str());
    }
}

/* Deterministic SplitMix64 + Box-Muller (the generator used by test_hnsw). */
struct Rng {
    uint64_t state;

    uint64_t next_u64() noexcept {
        uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }
    double uniform() noexcept {
        return static_cast<double>(next_u64() >> 11) * (1.0 / 9007199254740992.0);
    }
    double gauss() noexcept {
        double u1 = uniform();
        if (u1 < 1e-12) u1 = 1e-12;
        const double u2 = uniform();
        return std::sqrt(-2.0 * std::log(u1)) * std::cos(6.283185307179586 * u2);
    }
    float gauss_f() noexcept { return static_cast<float>(gauss()); }
};

std::filesystem::path scratch_dir() {
    static const std::filesystem::path dir =
        std::filesystem::temp_directory_path() / ("test_hnsw_" + std::to_string(::getpid()));
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    return dir;
}

template <class F>
double time_seconds(F&& f) {
    const auto t0 = std::chrono::steady_clock::now();
    f();
    const auto t1 = std::chrono::steady_clock::now();
    return std::chrono::duration<double>(t1 - t0).count();
}

/* ---------------------------------------------------------------------------
 * Dataset: 10 Gaussian clusters + isotropic noise, fixed seed.
 * ------------------------------------------------------------------------ */
struct Dataset {
    size_t             n  = 0;
    size_t             dim = 0;
    size_t             nq = 0;
    std::vector<float> data;
    std::vector<float> queries;
};

Dataset make_clustered(size_t n, size_t dim, size_t nq, size_t clusters, float noise,
                       uint64_t seed) {
    Rng rng{seed};
    std::vector<std::vector<float>> centers(clusters, std::vector<float>(dim));
    for (auto& c : centers) {
        for (float& x : c) x = 4.0f * rng.gauss_f();
    }

    Dataset ds;
    ds.n   = n;
    ds.dim = dim;
    ds.nq  = nq;
    ds.data.resize(n * dim);
    for (size_t i = 0; i < n; ++i) {
        const size_t c = static_cast<size_t>(rng.next_u64() % clusters);
        float*       v = ds.data.data() + i * dim;
        for (size_t d = 0; d < dim; ++d) v[d] = centers[c][d] + noise * rng.gauss_f();
    }
    ds.queries.resize(nq * dim);
    for (size_t q = 0; q < nq; ++q) {
        const size_t c = q % clusters;
        float*       v = ds.queries.data() + q * dim;
        for (size_t d = 0; d < dim; ++d) v[d] = centers[c][d] + noise * rng.gauss_f();
    }
    return ds;
}

/* Exhaustive exact top-k (squared L2, rung-independent scalar oracle). */
std::vector<uint32_t> exact_topk_l2(const std::vector<float>& data, size_t n, size_t dim,
                                   const float* q, size_t k) {
    std::vector<std::pair<float, uint32_t>> scored(n);
    for (uint32_t i = 0; i < n; ++i) {
        scored[i] = {HnswIndex::l2_sq_scalar(q, data.data() + static_cast<size_t>(i) * dim, dim), i};
    }
    const size_t kk = std::min(k, n);
    std::partial_sort(scored.begin(), scored.begin() + static_cast<std::ptrdiff_t>(kk), scored.end(),
                      [](const auto& x, const auto& y) {
                          if (x.first != y.first) return x.first < y.first;
                          return x.second < y.second;
                      });
    std::vector<uint32_t> out(kk);
    for (size_t i = 0; i < kk; ++i) out[i] = scored[i].second;
    return out;
}

size_t intersect_count(const std::vector<std::pair<uint32_t, float>>& got,
                       const std::vector<uint32_t>&                  want) {
    size_t hits = 0;
    for (const auto& g : got) {
        if (std::find(want.begin(), want.end(), g.first) != want.end()) ++hits;
    }
    return hits;
}

/* ---------------------------------------------------------------------------
 * 1. recall@10 >= 0.95 on the clustered dataset.
 * ------------------------------------------------------------------------ */
void test_recall_clustered() {
    constexpr size_t n        = 20000;
    constexpr size_t dim      = 64;
    constexpr size_t nq       = 200;
    constexpr size_t k        = 10;
    constexpr size_t clusters = 10;
    constexpr float  noise    = 0.75f;

    const Dataset ds = make_clustered(n, dim, nq, clusters, noise, 0xE2E0C0FFEEULL);

    const HnswConfig cfg; // documented defaults: M=16, Mmax0=32, efc=200, ef_search=82
    HnswIndex        index(cfg);
    const double build_s = time_seconds([&] {
        for (uint32_t i = 0; i < n; ++i) {
            index.insert(i, ds.data.data() + static_cast<size_t>(i) * dim, dim);
        }
    });
    check(index.size() == n, "recall: index size after inserts");

    std::vector<std::vector<uint32_t>> exact(nq);
    for (size_t q = 0; q < nq; ++q) {
        exact[q] = exact_topk_l2(ds.data, n, dim, ds.queries.data() + q * dim, k);
    }

    size_t hits = 0;
    for (size_t q = 0; q < nq; ++q) {
        const auto r = index.search(ds.queries.data() + q * dim, dim, k, cfg.ef_search);
        hits += intersect_count(r, exact[q]);
    }
    const double recall = static_cast<double>(hits) / static_cast<double>(nq * k);
    std::printf("recall@10 clustered: N=%zu dim=%zu queries=%zu clusters=%zu noise=%.2f "
                "ef_search=%zu -> %.4f (build %.2fs)\n",
                n, dim, nq, clusters, static_cast<double>(noise), cfg.ef_search, recall, build_s);
    check(recall >= 0.95, "recall@10 on the clustered dataset is below 0.95 (measured " +
                              std::to_string(recall) + ")");
}

/* ---------------------------------------------------------------------------
 * 2. AVX2 vs scalar parity.
 *
 * The ISA rung is latched once per process (std::call_once), so the two paths
 * cannot be forced in one process. The test re-executes itself with
 * CYBER_ISA_RUNG=scalar and compares the recorded results bit-for-bit.
 * ------------------------------------------------------------------------ */
std::string probe_rung() {
    cyber::hdc::reset_hdc_dispatch_counters();
    cyber::hdc::Hv a{};
    cyber::hdc::Hv b{};
    a.words[0] = 0x0123456789ABCDEFULL;
    b.words[0] = 0xFEDCBA9876543210ULL;
    (void)cyber::hdc::hamming(a, b); // dispatches through avx2_rung_enabled()
    const cyber::hdc::HdcDispatchCounters c = cyber::hdc::hdc_dispatch_counters();
    if (c.avx2_calls > 0) return "avx2";
    if (c.avx2_fallback_calls > 0) return "scalar";
    return "unknown";
}

/* Builds the parity workload from scratch (deterministic) and dumps every
 * neighbour id and the raw float bits of every distance to `path` as text. */
void write_parity_dump(const std::string& path) {
    constexpr size_t n   = 2000;
    constexpr size_t dim = 64;
    constexpr size_t nq  = 120;
    constexpr size_t k   = 10;
    constexpr size_t ef  = 82;

    const Dataset ds = make_clustered(n, dim, nq, 8, 0.75f, 0xA5C0DE5EEDULL);

    HnswConfig cfg;
    cfg.M               = 16;
    cfg.Mmax0           = 32;
    cfg.ef_construction = 120;
    cfg.ef_search       = ef;
    cfg.seed            = 0x5EEDF00D;
    HnswIndex index(cfg);
    for (uint32_t i = 0; i < n; ++i) {
        index.insert(i, ds.data.data() + static_cast<size_t>(i) * dim, dim);
    }

    /* HDC pre-filter workload: token sequences over a 48-token vocabulary. */
    constexpr size_t hv_n    = 200;
    constexpr size_t hv_seq  = 6;
    constexpr size_t hv_vocab = 48;
    constexpr size_t hv_cap  = 16;
    constexpr size_t hv_nq   = 20;

    auto tokens_for = [&](size_t id, size_t mutate_slot, size_t mutate_to) {
        std::vector<std::string> toks;
        uint64_t                 s = static_cast<uint64_t>(id) * 0x9E3779B97F4A7C15ULL + 0xD1CE;
        for (size_t j = 0; j < hv_seq; ++j) {
            s = Rng{s}.next_u64(); // deterministic per slot
            size_t t = static_cast<size_t>(s % hv_vocab);
            if (j == mutate_slot) t = mutate_to;
            toks.push_back("tok" + std::to_string(t));
        }
        return toks;
    };

    std::vector<pf::Hv10k> db(hv_n);
    for (size_t i = 0; i < hv_n; ++i) db[i] = pf::encode_tokens(tokens_for(i, hv_seq, 0));

    std::vector<pf::Hv10k> queries(hv_nq);
    for (size_t q = 0; q < hv_nq; ++q) {
        const size_t source = (q * 37) % hv_n;
        queries[q] = pf::encode_tokens(tokens_for(source, q % hv_seq, (source + 7) % hv_vocab));
    }

    std::ofstream os(path, std::ios::trunc);
    os << "rung " << probe_rung() << "\n";
    os << "hnsw " << nq << " " << k << "\n";
    for (size_t q = 0; q < nq; ++q) {
        const auto r = index.search(ds.queries.data() + q * dim, dim, k, ef);
        for (const auto& h : r) {
            os << h.first << " " << std::hex << std::bit_cast<uint32_t>(h.second) << std::dec << "\n";
        }
    }
    os << "hdc " << hv_nq << " " << hv_cap << "\n";
    for (size_t q = 0; q < hv_nq; ++q) {
        const auto ids = pf::prefilter_topk(queries[q], db, hv_cap);
        for (uint32_t id : ids) {
            os << id << " " << pf::hamming10k_scalar(queries[q], db[id]) << "\n";
        }
    }
    os << "end\n";
}

std::string read_file(const std::string& path) {
    std::ifstream     is(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(is), std::istreambuf_iterator<char>());
}

void test_avx2_scalar_parity(const std::string& self) {
    const cyber::hardware::HardwareCaps caps = cyber::hardware::detect_hardware();
    const cyber::hardware::IsaRung rung = cyber::hardware::select_dispatch_rung(caps);
    std::printf("parity: host dispatch rung = %s\n",
                std::string(cyber::hardware::isa_rung_name(rung)).c_str());

    const std::string parent_rung = probe_rung();
    if (parent_rung != "avx2") {
        std::printf("parity: NODATA:unsupported-baseline (host rung %s, no AVX2 path to compare)\n",
                    parent_rung.c_str());
        return;
    }

    const std::filesystem::path dir = scratch_dir();
    const std::string avx2_path = (dir / "parity_avx2.txt").string();
    const std::string scalar_path = (dir / "parity_scalar.txt").string();

    write_parity_dump(avx2_path);

    std::string self_path = self;
    {
        std::error_code ec;
        const std::filesystem::path canon = std::filesystem::canonical(self, ec);
        if (!ec) self_path = canon.string();
    }

    const pid_t pid = ::fork();
    if (pid == 0) {
        ::setenv("CYBER_ISA_RUNG", "scalar", 1);
        ::execl(self_path.c_str(), self_path.c_str(), "--parity-child", scalar_path.c_str(),
                static_cast<char*>(nullptr));
        ::_exit(127);
    }
    if (pid < 0) {
        check(false, "parity: fork failed");
        return;
    }
    int status = 0;
    const pid_t waited = ::waitpid(pid, &status, 0);
    check(waited == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "parity: scalar child did not exit cleanly");

    const std::string a = read_file(avx2_path);
    const std::string b = read_file(scalar_path);
    check(!a.empty() && !b.empty(), "parity: empty dump");

    auto first_line = [](const std::string& s) { return s.substr(0, s.find('\n')); };
    const std::string rung_a = first_line(a);
    const std::string rung_b = first_line(b);
    check(rung_a == "rung avx2", "parity: parent did not attest the avx2 rung (" + rung_a + ")");
    check(rung_b == "rung scalar", "parity: child did not attest the scalar rung (" + rung_b + ")");

    const std::string payload_a = a.substr(a.find('\n') + 1);
    const std::string payload_b = b.substr(b.find('\n') + 1);
    check(payload_a == payload_b,
          "parity: AVX2 and scalar neighbour ids/distances are not bit-identical");
    std::printf("parity: 120 HNSW queries x 10 neighbours + 20 HDC queries x 16 ids compared "
                "%s across %s/%s (%zu payload bytes)\n",
                payload_a == payload_b ? "bit-identical" : "MISMATCHED", rung_a.c_str(),
                rung_b.c_str(), payload_a.size());
    if (payload_a != payload_b) {
        size_t line = 1;
        size_t pa = 0, pb = 0;
        while (pa < payload_a.size() && pb < payload_b.size()) {
            const size_t ea = payload_a.find('\n', pa);
            const size_t eb = payload_b.find('\n', pb);
            if (payload_a.compare(pa, ea - pa, payload_b, pb, eb - pb) != 0) {
                std::printf("[FAIL] parity: first differing record at line %zu: '%s' vs '%s'\n",
                            line, payload_a.substr(pa, ea - pa).c_str(),
                            payload_b.substr(pb, eb - pb).c_str());
                break;
            }
            pa = ea + 1;
            pb = eb + 1;
            ++line;
        }
    }

    /* Independent kernel-level bit comparisons (rung-independent: the scalar
     * entry points are explicit oracles). */
    Rng rng{0xFEEDFACE};
    size_t mismatched_l2 = 0;
    size_t mismatched_cos = 0;
    for (size_t t = 0; t < 128; ++t) {
        const size_t           d = 1 + (t * 7) % 130;
        std::vector<float>     x(d), y(d);
        for (float& v : x) v = rng.gauss_f();
        for (float& v : y) v = rng.gauss_f();
        const float l2s = HnswIndex::l2_sq_scalar(x.data(), y.data(), d);
        const float l2v = HnswIndex::l2_sq_avx2(x.data(), y.data(), d);
        if (std::bit_cast<uint32_t>(l2s) != std::bit_cast<uint32_t>(l2v)) ++mismatched_l2;
        const float cs = HnswIndex::cosine_scalar(x.data(), y.data(), d);
        const float cv = HnswIndex::cosine_avx2(x.data(), y.data(), d);
        if (std::bit_cast<uint32_t>(cs) != std::bit_cast<uint32_t>(cv)) ++mismatched_cos;
    }
    std::printf("parity: 128 kernel pairs bit-identical? l2 mismatches=%zu, cosine mismatches=%zu\n",
                mismatched_l2, mismatched_cos);
    check(mismatched_l2 == 0, "parity: L2 AVX2 kernel is not bit-identical to its scalar oracle");
    check(mismatched_cos == 0, "parity: cosine AVX2 kernel is not bit-identical to its scalar oracle");
}

/* ---------------------------------------------------------------------------
 * 3. HDC pre-filter ON vs OFF.
 * ------------------------------------------------------------------------ */
struct HdcFixture {
    std::vector<pf::Hv10k> db;
    std::vector<pf::Hv10k> queries;
    std::vector<std::vector<float>> db_float; // ±1 bits, 10000-d, for HNSW
    std::vector<std::vector<float>> query_float;
};

HdcFixture make_hdc_fixture(size_t n, size_t nq, uint64_t seed) {
    constexpr size_t seq   = 6;
    constexpr size_t vocab = 48;
    HdcFixture       fx;
    fx.db.resize(n);
    fx.queries.resize(nq);

    auto tokens_for = [&](size_t id, size_t slot, size_t to) {
        std::vector<std::string> toks;
        uint64_t                 s = static_cast<uint64_t>(id) * 0x9E3779B97F4A7C15ULL + seed;
        for (size_t j = 0; j < seq; ++j) {
            s = Rng{s}.next_u64();
            size_t t = static_cast<size_t>(s % vocab);
            if (j == slot) t = to;
            toks.push_back("tok" + std::to_string(t));
        }
        return toks;
    };

    for (size_t i = 0; i < n; ++i) fx.db[i] = pf::encode_tokens(tokens_for(i, seq, 0));
    for (size_t q = 0; q < nq; ++q) {
        const size_t source = (q * 37) % n;
        fx.queries[q] = pf::encode_tokens(tokens_for(source, q % seq, (source + 7) % vocab));
    }

    auto to_float = [](const pf::Hv10k& h) {
        std::vector<float> v(pf::kHv10kBits);
        for (size_t bit = 0; bit < pf::kHv10kBits; ++bit) {
            v[bit] = ((h.words[bit / 64] >> (bit % 64)) & 1ULL) ? 1.0f : -1.0f;
        }
        return v;
    };
    fx.db_float.reserve(n);
    for (const auto& h : fx.db) fx.db_float.push_back(to_float(h));
    fx.query_float.reserve(nq);
    for (const auto& h : fx.queries) fx.query_float.push_back(to_float(h));
    return fx;
}

std::vector<uint32_t> exact_hamming_topk(const pf::Hv10k& q, const std::vector<pf::Hv10k>& db,
                                        size_t k) {
    std::vector<std::pair<uint32_t, uint32_t>> scored(db.size());
    for (uint32_t i = 0; i < db.size(); ++i) {
        scored[i] = {pf::hamming10k_scalar(q, db[i]), i};
    }
    const size_t kk = std::min(k, db.size());
    std::partial_sort(scored.begin(), scored.begin() + static_cast<std::ptrdiff_t>(kk), scored.end(),
                      [](const auto& x, const auto& y) {
                          if (x.first != y.first) return x.first < y.first;
                          return x.second < y.second;
                      });
    std::vector<uint32_t> out(kk);
    for (size_t i = 0; i < kk; ++i) out[i] = scored[i].second;
    return out;
}

void test_hdc_prefilter() {
    constexpr size_t n   = 1000;
    constexpr size_t nq  = 100;
    constexpr size_t k   = 10;
    constexpr size_t cap = 64;
    constexpr size_t ef  = 82;

    const HdcFixture fx = make_hdc_fixture(n, nq, 0xD1CEBEEF);

    /* AVX2 vs scalar Hamming parity (in-process: the scalar entry point is an
     * explicit oracle, independent of the latched rung). */
    size_t hamming_mismatch = 0;
    for (size_t i = 0; i < n; ++i) {
        if (pf::hamming10k(fx.queries[i % nq], fx.db[i]) !=
            pf::hamming10k_scalar(fx.queries[i % nq], fx.db[i])) {
            ++hamming_mismatch;
        }
    }
    check(hamming_mismatch == 0, "hdc: hamming10k AVX2 != scalar oracle");
    std::printf("hdc: hamming10k vs scalar oracle over %zu pairs: %zu mismatches\n", n,
                hamming_mismatch);

    /* Shortlist recall: exact branch-and-bound top-cap vs brute-force top-cap. */
    size_t shortlist_hits = 0;
    size_t shortlist_total = 0;
    for (size_t q = 0; q < nq; ++q) {
        const auto exact = exact_hamming_topk(fx.queries[q], fx.db, cap);
        const auto got   = pf::prefilter_topk(fx.queries[q], fx.db, cap);
        for (uint32_t id : got) {
            if (std::find(exact.begin(), exact.end(), id) != exact.end()) ++shortlist_hits;
        }
        shortlist_total += exact.size();
    }
    const double shortlist_recall =
        static_cast<double>(shortlist_hits) / static_cast<double>(shortlist_total);
    std::printf("hdc: candidate shortlist recall@%zu = %.4f\n", cap, shortlist_recall);
    check(shortlist_recall >= 0.95, "hdc: shortlist recall below 0.95");

    /* Prefilter-only speedup: branch-and-bound vs a full Hamming scan, at two
     * shortlist sizes so the verdict does not hinge on one cap. */
    volatile uint64_t sink = 0;
    double            prefilter_speedup = 0.0;
    size_t            best_cap = 0;
    for (const size_t pk : {size_t{16}, size_t{64}}) {
        pf::PrefilterStats stats{};
        const double t_pre = time_seconds([&] {
            for (size_t q = 0; q < nq; ++q) {
                const auto ids = pf::prefilter_topk(fx.queries[q], fx.db, pk, &stats);
                sink += ids.size();
            }
        });
        const double t_scan = time_seconds([&] {
            for (size_t q = 0; q < nq; ++q) {
                const auto ids = exact_hamming_topk(fx.queries[q], fx.db, pk);
                sink += ids.size();
            }
        });
        const double sp = t_scan / t_pre;
        std::printf("hdc: prefilter-only k=%zu: %.1f ms vs full scan %.1f ms -> %.2fx "
                    "(screened=%zu prefix_pruned=%zu full_evaluated=%zu)\n",
                    pk, t_pre * 1e3, t_scan * 1e3, sp, stats.screened, stats.prefix_pruned,
                    stats.full_evaluated);
        if (sp > prefilter_speedup) {
            prefilter_speedup = sp;
            best_cap        = pk;
        }
    }
    std::printf("hdc: best prefilter-only speedup %.2fx at k=%zu\n", prefilter_speedup, best_cap);

    /* Build the HNSW index over the ±1 bit vectors (float L2 is 4*Hamming). */
    HnswConfig cfg;
    cfg.M               = 16;
    cfg.Mmax0           = 32;
    cfg.ef_construction = 100;
    cfg.ef_search       = ef;
    cfg.seed            = 0x0DC0FFEE;
    HnswIndex index(cfg);
    const double build_s = time_seconds([&] {
        for (uint32_t i = 0; i < n; ++i) index.insert(i, fx.db_float[i].data(), pf::kHv10kBits);
    });

    /* Exact Hamming top-k for end-to-end recall. */
    std::vector<std::vector<uint32_t>> exact(nq);
    for (size_t q = 0; q < nq; ++q) exact[q] = exact_hamming_topk(fx.queries[q], fx.db, k);

    /* OFF: plain HNSW search. */
    std::vector<std::vector<std::pair<uint32_t, float>>> off(nq);
    const double t_off = time_seconds([&] {
        for (size_t q = 0; q < nq; ++q) {
            off[q] = index.search(fx.query_float[q].data(), pf::kHv10kBits, k, ef);
        }
    });

    /* ON: HDC pre-filter in front of HNSW. */
    std::vector<std::vector<std::pair<uint32_t, float>>> on(nq);
    pf::PrefilterStats on_stats{};
    const double t_on = time_seconds([&] {
        for (size_t q = 0; q < nq; ++q) {
            on[q] = pf::hnsw_search_prefiltered(index, fx.queries[q], fx.db, k, ef, cap, &on_stats);
        }
    });

    size_t hits_on = 0;
    size_t hits_off = 0;
    for (size_t q = 0; q < nq; ++q) {
        hits_on += intersect_count(on[q], exact[q]);
        hits_off += intersect_count(off[q], exact[q]);
    }
    const double recall_on  = static_cast<double>(hits_on) / static_cast<double>(nq * k);
    const double recall_off = static_cast<double>(hits_off) / static_cast<double>(nq * k);
    const double on_off_speedup = t_off / t_on;

    std::printf("hdc: HNSW over %zu x %zu-d (build %.2fs) OFF recall@%zu=%.4f (%.1f ms) "
                "ON recall@%zu=%.4f (%.1f ms) -> ON/OFF speedup %.2fx\n",
                n, pf::kHv10kBits, build_s, k, recall_off, t_off * 1e3, k, recall_on, t_on * 1e3,
                on_off_speedup);
    std::printf("hdc: ON prefilter screened=%zu prefix_pruned=%zu full_evaluated=%zu\n",
                on_stats.screened, on_stats.prefix_pruned, on_stats.full_evaluated);

    /* Kill line (Plan 30 §13.2): recall may drop by at most 0.01. */
    check(recall_on >= recall_off - 0.01,
          "hdc: pre-filter dropped recall by more than the 0.01 kill line");
    /* The 1.15x speedup half of the kill line is a measurement, not an
     * invariant: report the verdict honestly instead of faking a win. */
    if (on_off_speedup < 1.15) {
        std::printf("hdc: RETIRE-CANDIDATE - end-to-end ON/OFF speedup %.2fx < 1.15x kill line "
                    "(HnswIndex::search has no candidate-mask hook, so the pre-filter cannot "
                    "prune the graph traversal)\n",
                    on_off_speedup);
    } else {
        std::printf("hdc: KEEP - end-to-end ON/OFF speedup %.2fx >= 1.15x kill line\n",
                    on_off_speedup);
    }
    if (prefilter_speedup < 1.15) {
        std::printf("hdc: RETIRE-CANDIDATE - prefilter pruning speedup %.2fx < 1.15x kill line\n",
                    prefilter_speedup);
    } else {
        std::printf("hdc: KEEP - prefilter pruning speedup %.2fx >= 1.15x kill line\n",
                    prefilter_speedup);
    }
    (void)sink;
}

/* ---------------------------------------------------------------------------
 * 4. Degenerate inputs.
 * ------------------------------------------------------------------------ */
void test_degenerate() {
    constexpr size_t dim = 8;
    Rng              rng{0xD0E0};

    std::vector<float> q(dim);
    for (float& x : q) x = rng.gauss_f();

    HnswIndex empty;
    check(empty.size() == 0, "degenerate: empty size");
    check(empty.search(q.data(), dim, 5, 32).empty(), "degenerate: empty index search is not empty");
    check(empty.search(nullptr, dim, 5, 32).empty(), "degenerate: null query is not empty");
    check(empty.search(q.data(), dim, 0, 32).empty(), "degenerate: k=0 is not empty");

    std::vector<float> v(dim);
    for (float& x : v) x = rng.gauss_f();
    HnswIndex one;
    one.insert(0, v.data(), dim);
    const auto r1 = one.search(v.data(), dim, 5, 32);
    check(r1.size() == 1 && r1[0].first == 0, "degenerate: single-vector index result");
    check(r1.size() == 1 && r1[0].second == 0.0f, "degenerate: self distance is not zero");

    /* Duplicate vectors under distinct ids: no crash, all at distance 0. */
    HnswIndex dup;
    for (uint32_t i = 0; i < 50; ++i) dup.insert(i, v.data(), dim);
    const auto rd = dup.search(v.data(), dim, 10, 64);
    check(rd.size() == 10, "degenerate: duplicate-vector search did not return k results");
    bool all_zero = true;
    for (const auto& h : rd) all_zero = all_zero && h.second == 0.0f;
    check(all_zero, "degenerate: duplicate vectors did not all report distance 0");

    /* Query identical to a stored vector returns that id at distance 0. */
    HnswIndex ident;
    std::vector<std::vector<float>> vecs;
    for (uint32_t i = 0; i < 32; ++i) {
        vecs.emplace_back(dim);
        for (float& x : vecs.back()) x = rng.gauss_f();
        ident.insert(i, vecs.back().data(), dim);
    }
    for (uint32_t i : {uint32_t{0}, uint32_t{7}, uint32_t{31}}) {
        const auto r = ident.search(vecs[i].data(), dim, 1, 64);
        check(r.size() == 1 && r[0].first == i && r[0].second == 0.0f,
              "degenerate: query identical to stored vector " + std::to_string(i));
    }

    /* Typed errors, not crashes. */
    bool threw_dim = false;
    try {
        std::vector<float> wrong(dim + 1, 0.0f);
        ident.insert(100, wrong.data(), dim + 1);
    } catch (const std::invalid_argument&) {
        threw_dim = true;
    }
    check(threw_dim, "degenerate: dimension mismatch did not throw std::invalid_argument");

    bool threw_empty = false;
    try {
        ident.insert(101, nullptr, dim);
    } catch (const std::invalid_argument&) {
        threw_empty = true;
    }
    check(threw_empty, "degenerate: null vector did not throw std::invalid_argument");
}

/* ---------------------------------------------------------------------------
 * 5. Negative control: corrupting one stored vector changes the result.
 * ------------------------------------------------------------------------ */
void test_negative_control() {
    constexpr size_t dim = 16;
    constexpr size_t n   = 64;
    Rng              rng{0xBAD0C0DE};

    std::vector<std::vector<float>> vecs(n, std::vector<float>(dim));
    HnswIndex index;
    for (uint32_t i = 0; i < n; ++i) {
        for (float& x : vecs[i]) x = rng.gauss_f();
        index.insert(i, vecs[i].data(), dim);
    }

    const uint32_t victim = 3;
    const auto before = index.search(vecs[victim].data(), dim, 5, 64);
    check(!before.empty() && before[0].first == victim,
          "negative control: self query did not return the victim first");

    /* insert() with an existing id overwrites the stored vector in place. */
    std::vector<float> corrupted = vecs[victim];
    for (float& x : corrupted) x += 1000.0f;
    index.insert(victim, corrupted.data(), dim);

    const auto after = index.search(vecs[victim].data(), dim, 5, 64);
    check(after != before, "negative control: corrupting a stored vector did not change the result");
    check(after.empty() || after[0].first != victim,
          "negative control: corrupted vector is still the nearest neighbour");
    float before_dist = -1.0f;
    for (const auto& h : before) {
        if (h.first == victim) before_dist = h.second;
    }
    float after_dist = -1.0f;
    for (const auto& h : after) {
        if (h.first == victim) after_dist = h.second;
    }
    check(before_dist == 0.0f && after_dist != 0.0f,
          "negative control: the victim distance did not change");
}

} // namespace

int main(int argc, char** argv) {
    if (argc == 3 && std::string(argv[1]) == "--parity-child") {
        write_parity_dump(argv[2]);
        return 0;
    }

    std::printf("=== test_hnsw_recall (Plan 30 HNSW-RECALL-E2E) ===\n");
    std::printf("isa rung: %s\n",
                std::string(cyber::hardware::isa_rung_name(
                                cyber::hardware::select_dispatch_rung(
                                    cyber::hardware::detect_hardware())))
                    .c_str());

    test_recall_clustered();
    test_avx2_scalar_parity(argc > 0 ? argv[0] : "");
    test_hdc_prefilter();
    test_degenerate();
    test_negative_control();

    std::printf("=== test_hnsw_recall summary: %d passed, %d failed ===\n", g_passed, g_failed);
    if (g_failed == 0) {
        std::error_code ec;
        std::filesystem::remove_all(scratch_dir(), ec);
    } else {
        std::printf("scratch kept at %s\n", scratch_dir().string().c_str());
    }
    return g_failed == 0 ? 0 : 1;
}
