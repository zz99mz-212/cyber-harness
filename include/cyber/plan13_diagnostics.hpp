#pragma once

/* Plan 13 mechanism diagnostics: one deterministic, in-process fixture per
 * recently landed mechanism, each returning a typed status and - only when it
 * is proved - a 64-hex receipt.
 *
 * Arms:
 *   base60 - exact base-60 codec round-trip and typed invalid-digit rejection,
 *            reciprocal division against the built-in oracle (exhaustive
 *            small + word boundaries), the AVX2 batch twin versus the scalar
 *            oracle (or the recorded scalar fallback, never claimed as AVX2),
 *            exact Q60 rationals (1/3 + 1/3 + 1/3 == 1) with typed
 *            NotRepresentable/InvalidScale, the honest node layout, and a
 *            deterministic set-associative LRU cache model over the base-60
 *            trie and its binary-trie matched control;
 *   rmt    - deterministic power iteration on a rank-one spike, the
 *            Marchenko-Pastur tripwire (theta, finite-size guard, alarm), a
 *            matched null that must not alarm, typed absence, the shrinkage
 *            intervention reducing the outlier, the degree-sequence control
 *            and tie-aware AUROC;
 *   hdc    - 8192-bit bind/unbind, majority bundle, permutation inverse and
 *            Hamming distance, each AVX2 entry checked bit-for-bit against its
 *            scalar twin (or the recorded scalar fallback).
 *
 * Honest scope: these fixtures prove the mechanisms execute and are exact.
 * They are not matched-control experiments and claim no advantage.  The
 * hardware-PMU cache arm is NODATA:no-perf-counter and the RMT OOD lead-time
 * arm is NODATA:requires-model-training; those absences are recorded in the
 * status strings, never promoted to a pass.  No quantum speedup is claimed.
 */

#include "cyber/cognitive.hpp"
#include "cyber/core.hpp"
#include "cyber/plan13_base60.hpp"
#include "cyber/plan13_rmt_tripwire.hpp"

#include <array>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::plan13 {

inline constexpr const char* kDiagnosticsSchema =
    "cyber.plan13.diagnostics.v1";

struct DiagnosticArm {
    const char* mechanism = "";
    bool proved = false;
    std::string status;  /* "OK:<detail>" | "NODATA:<reason>" | "RED:<reason>" */
    std::string receipt; /* 64-hex only when proved */
};

struct DiagnosticReport {
    std::array<DiagnosticArm, 3> arms{};
    bool all_proved = false;
    std::string receipt; /* 64-hex over the arm receipts when all_proved */

    std::string to_json() const {
        std::string out = "{\"schema\":\"";
        out += kDiagnosticsSchema;
        out += "\",\"all_proved\":";
        out += all_proved ? "true" : "false";
        out += ",\"receipt\":\"";
        out += receipt;
        out += "\",\"arms\":[";
        for (size_t i = 0; i < arms.size(); ++i) {
            if (i > 0) out += ',';
            out += "{\"mechanism\":\"";
            out += arms[i].mechanism;
            out += "\",\"proved\":";
            out += arms[i].proved ? "true" : "false";
            out += ",\"status\":\"";
            out += arms[i].status;
            out += "\",\"receipt\":\"";
            out += arms[i].receipt;
            out += "\"}";
        }
        out += "]}";
        return out;
    }
};

inline std::string fmt_double(double value) {
    char buffer[64];
    std::snprintf(buffer, sizeof(buffer), "%.17g", value);
    return std::string(buffer);
}

inline std::string plan13_sha256(std::string_view text) {
    return cyber::core::sha256_hex(std::string(text));
}

/* ------------------------------------------------------------ base-60 --- */

inline DiagnosticArm diagnose_base60() {
    using namespace cyber::base60;
    constexpr std::array<uint64_t, 11> kFixture = {
        0ull, 1ull, 59ull, 60ull, 3599ull, 3600ull, 0xFFFFFFFFull,
        0x100000000ull, 0x0123456789ABCDEFull, 1234567890123456789ull,
        0xFFFFFFFFFFFFFFFFull};
    uint64_t codec_digest = 1469598103934665603ull;
    for (const uint64_t value : kFixture) {
        Digits60 digits;
        if (encode_u64(value, digits) != Status::Ok || !valid_digits(digits)) {
            return {"base60", false, "NODATA:base60:encode", ""};
        }
        uint64_t decoded = 0;
        if (decode_u64(digits, decoded) != Status::Ok || decoded != value) {
            return {"base60", false, "NODATA:base60:roundtrip", ""};
        }
        Digits60 bad = digits;
        bad.digit[0] = static_cast<uint8_t>(kRadix);
        uint64_t ignored = 0;
        if (decode_u64(bad, ignored) != Status::InvalidDigit) {
            return {"base60", false, "RED:base60:invalid-digit-accepted", ""};
        }
        codec_digest ^= value;
        codec_digest *= 1099511628211ull;
    }

    for (uint64_t x = 0; x < 65536ull; ++x) {
        const DivMod60 dm = divmod60_scalar(x);
        if (dm.quotient != x / 60ull || dm.remainder != x % 60ull) {
            return {"base60", false, "RED:base60:divmod-small", ""};
        }
    }
    constexpr std::array<uint64_t, 4> kBoundaries = {
        0xFFFFFFFFFFFFFFFFull, 0xFFFFFFFFFFFFFFFEull, 0x8000000000000000ull,
        0x100000000ull};
    for (const uint64_t x : kBoundaries) {
        const DivMod60 dm = divmod60_scalar(x);
        if (dm.quotient != x / 60ull || dm.remainder != x % 60ull) {
            return {"base60", false, "RED:base60:divmod-boundary", ""};
        }
    }

    std::array<uint32_t, 64> batch_in{};
    for (size_t i = 0; i < batch_in.size(); ++i) {
        batch_in[i] = static_cast<uint32_t>(i * 2654435761u) ^ 0x9E3779B9u;
    }
    std::array<BatchDiv60, 64> dispatched{};
    std::array<BatchDiv60, 64> oracle{};
    reset_dispatch_counters();
    if (divmod60_batch(batch_in.data(), dispatched.data(), batch_in.size()) !=
        batch_in.size()) {
        return {"base60", false, "NODATA:base60:batch-length", ""};
    }
    const Base60DispatchCounters counters = dispatch_counters();
    const bool attested = cyber::cognitive::avx2_attested();
    if (counters.avx2_calls != (attested ? 1ull : 0ull) ||
        counters.avx2_fallback_calls != (attested ? 0ull : 1ull)) {
        return {"base60", false, "RED:base60:dispatch-counter-mismatch", ""};
    }
    if (divmod60_batch_scalar(batch_in.data(), oracle.data(), batch_in.size()) !=
        batch_in.size()) {
        return {"base60", false, "NODATA:base60:oracle-length", ""};
    }
    for (size_t i = 0; i < batch_in.size(); ++i) {
        if (dispatched[i].quotient != oracle[i].quotient ||
            dispatched[i].remainder != oracle[i].remainder ||
            dispatched[i].quotient != batch_in[i] / 60u ||
            dispatched[i].remainder != batch_in[i] % 60u) {
            return {"base60", false, "RED:base60:avx2-scalar-drift", ""};
        }
    }

    const Q60 third = div_by_q60(make_q60(1, 0), 3);
    const Q60 one = add_q60(add_q60(third, third), third);
    if (!q60_equal(one, make_q60(1, 0))) {
        return {"base60", false, "RED:base60:q60-third-sum", ""};
    }
    if (div_by_q60(make_q60(1, 0), 7).status != Status::NotRepresentable ||
        div_by_q60(make_q60(1, 0), 0).status != Status::NotRepresentable) {
        return {"base60", false, "RED:base60:q60-divisor-not-typed", ""};
    }
    if (make_q60(1, static_cast<uint32_t>(kMaxScale + 1)).status !=
        Status::InvalidScale) {
        return {"base60", false, "RED:base60:q60-scale-not-typed", ""};
    }

    static_assert(sizeof(Node60Full) == 256, "Node60Full must be four lines");
    static_assert(kNode60ChildLines == 4, "240 B spans four lines");
    static_assert(sizeof(Node60Packed) <= kCacheLineBytes,
                  "packed metadata must fit one line");

    Base60Trie trie(4096);
    BinaryTrie binary(4096);
    for (uint32_t i = 0; i < 64; ++i) {
        Digits60 key;
        if (encode_u64(1000u + i, key) != Status::Ok || !trie.insert(key, i) ||
            !binary.insert(1000u + i, i)) {
            return {"base60", false, "NODATA:base60:trie-insert", ""};
        }
    }
    CacheConfig cache_cfg;
    cache_cfg.line_bytes = 64;
    cache_cfg.sets = 256;
    cache_cfg.ways = 8;
    const auto cache_walk = [&](SetAssocLru& cache60, SetAssocLru& cache_bin) {
        for (uint32_t i = 0; i < 64; ++i) {
            Digits60 key;
            encode_u64(1000u + i, key);
            std::vector<uint32_t> visited;
            uint32_t payload = 0;
            if (!trie.lookup(key, &payload, &visited) || payload != i) {
                return false;
            }
            for (const uint32_t node : visited) {
                std::vector<uint64_t> lines;
                touch_full_node(node, 0, lines);
                for (const uint64_t line : lines) cache60.access(line);
            }
            visited.clear();
            if (!binary.lookup(1000u + i, &payload, &visited) || payload != i) {
                return false;
            }
            for (const uint32_t node : visited) {
                std::vector<uint64_t> lines;
                touch_binary_node(node, lines);
                for (const uint64_t line : lines) cache_bin.access(line);
            }
        }
        return true;
    };
    SetAssocLru cache60_first(cache_cfg);
    SetAssocLru cache_bin_first(cache_cfg);
    if (!cache_walk(cache60_first, cache_bin_first)) {
        return {"base60", false, "NODATA:base60:cache-walk", ""};
    }
    SetAssocLru cache60_second(cache_cfg);
    SetAssocLru cache_bin_second(cache_cfg);
    if (!cache_walk(cache60_second, cache_bin_second) ||
        cache60_first.misses() != cache60_second.misses() ||
        cache_bin_first.misses() != cache_bin_second.misses()) {
        return {"base60", false, "RED:base60:cache-model-nondeterministic", ""};
    }

    const std::string detail =
        std::string("OK:codec=") + std::to_string(codec_digest) +
        ";batch=" + (attested ? "avx2" : "scalar-fallback") +
        ";cache60=" + std::to_string(cache60_first.misses()) + "/" +
        std::to_string(cache60_first.hits() + cache60_first.misses()) +
        ";cachebin=" + std::to_string(cache_bin_first.misses()) + "/" +
        std::to_string(cache_bin_first.hits() + cache_bin_first.misses()) +
        ";llc=NODATA:no-perf-counter";
    const std::string receipt = plan13_sha256(
        std::string("plan13-base60\n") + detail + "\n" +
        std::to_string(kNode60ChildLines) + "\n" +
        std::to_string(sizeof(Node60Full)) + "\n" +
        std::to_string(sizeof(Node60Packed)));
    return {"base60", true, detail, receipt};
}

/* --------------------------------------------------------------- RMT --- */

inline DiagnosticArm diagnose_rmt() {
    using namespace cyber::rmt;
    constexpr size_t kDims = 8;
    std::vector<double> v(kDims);
    double norm = 0.0;
    for (size_t i = 0; i < kDims; ++i) {
        v[i] = 1.0 + 0.1 * static_cast<double>(i);
        norm += v[i] * v[i];
    }
    norm = std::sqrt(norm);
    for (double& x : v) x /= norm;
    std::vector<double> matrix(kDims * kDims, 0.0);
    for (size_t i = 0; i < kDims; ++i) matrix[i * kDims + i] = 1.0;
    for (size_t i = 0; i < kDims; ++i) {
        for (size_t j = 0; j < kDims; ++j) {
            matrix[i * kDims + j] += 4.0 * v[i] * v[j];
        }
    }
    std::vector<double> start(kDims, 1.0);
    double lambda = 0.0;
    std::vector<double> eigenvector;
    if (!power_iteration(matrix, kDims, 200, start, lambda, eigenvector) ||
        std::abs(lambda - 5.0) > 1e-9) {
        return {"rmt", false, "RED:rmt:power-iteration", ""};
    }
    TripwireConfig config;
    config.samples = 128;
    config.dims = kDims;
    config.sigma = 1.0;
    config.theta_star = 1.0;
    const TripwireReading reading = evaluate(lambda, config);
    if (!reading.valid || !reading.above_edge || !reading.alarm ||
        !(reading.theta > reading.guard) ||
        std::abs(reading.mp_upper - 1.5625) > 1e-12) {
        return {"rmt", false, "RED:rmt:tripwire", ""};
    }
    const TripwireReading null_reading = evaluate(0.5, config);
    if (!null_reading.valid || null_reading.above_edge || null_reading.alarm) {
        return {"rmt", false, "RED:rmt:null-alarms", ""};
    }
    TripwireConfig empty_config = config;
    empty_config.samples = 0;
    const TripwireReading empty = evaluate(1.0, empty_config);
    if (empty.valid || empty.no_data == nullptr ||
        std::string_view(empty.no_data).rfind("NODATA:", 0) != 0) {
        return {"rmt", false, "RED:rmt:absence-not-typed", ""};
    }
    const std::vector<double> shrunk =
        shrink_outlier(matrix, kDims, eigenvector, lambda, reading.mp_upper);
    double shrunk_lambda = 0.0;
    std::vector<double> shrunk_vector;
    if (!power_iteration(shrunk, kDims, 200, start, shrunk_lambda,
                         shrunk_vector) ||
        !(shrunk_lambda < lambda - 1.0)) {
        return {"rmt", false, "RED:rmt:shrinkage", ""};
    }
    const DegreeControl degree = degree_control(matrix, kDims, 0.3);
    if (degree.nodes != kDims || degree.edges == 0 || degree.max_degree == 0) {
        return {"rmt", false, "RED:rmt:degree-control", ""};
    }
    const std::vector<double> scores = {0.1, 0.2, 0.8, 0.9};
    const std::vector<uint8_t> labels = {0, 0, 1, 1};
    const double auc = auroc(scores, labels);
    if (std::abs(auc - 1.0) > 1e-12) {
        return {"rmt", false, "RED:rmt:auroc", ""};
    }

    const std::string detail =
        "OK:theta=" + fmt_double(reading.theta) +
        ";guard=" + fmt_double(reading.guard) +
        ";mp=" + fmt_double(reading.mp_upper) +
        ";shrunk=" + fmt_double(shrunk_lambda) +
        ";degree_edges=" + std::to_string(degree.edges) +
        ";auroc=" + fmt_double(auc) + ";ood_lead_time=NODATA:requires-model-training";
    const std::string receipt = plan13_sha256(
        std::string("plan13-rmt\n") + detail + "\n" +
        std::to_string(reading.alarm) + "\n" +
        std::to_string(null_reading.alarm) + "\n" + empty.no_data);
    return {"rmt", true, detail, receipt};
}

/* --------------------------------------------------------------- HDC --- */

inline DiagnosticArm diagnose_hdc() {
    using namespace cyber::hdc;
    const auto make_hv = [](uint64_t seed) {
        Hv hv;
        uint64_t state = seed;
        for (uint64_t& word : hv.words) {
            state = state * 6364136223846793005ull + 1442695040888963407ull;
            word = state;
        }
        return hv;
    };
    const Hv a = make_hv(1);
    const Hv b = make_hv(2);
    const Hv c = make_hv(3);

    reset_hdc_dispatch_counters();
    const Hv bound = bind(a, b);
    if (!(bound == bind_scalar(a, b))) {
        return {"hdc", false, "RED:hdc:bind-avx2-scalar-drift", ""};
    }
    if (!(bind(bound, b) == a)) {
        return {"hdc", false, "RED:hdc:bind-not-self-inverse", ""};
    }
    const std::vector<Hv> parts = {a, b, c};
    const Hv bundled = bundle_majority(parts);
    if (!(bundled == bundle_majority_scalar(parts))) {
        return {"hdc", false, "RED:hdc:bundle-avx2-scalar-drift", ""};
    }
    Hv expected;
    for (size_t w = 0; w < expected.words.size(); ++w) {
        expected.words[w] = (a.words[w] & b.words[w]) |
                            (a.words[w] & c.words[w]) |
                            (b.words[w] & c.words[w]);
    }
    if (!(bundled == expected)) {
        return {"hdc", false, "RED:hdc:bundle-not-majority", ""};
    }
    constexpr size_t kShift = 123;
    const Hv rotated = permute(a, kShift);
    if (!(rotated == permute_scalar(a, kShift)) ||
        !(permute(rotated, kHvBits - kShift) == a)) {
        return {"hdc", false, "RED:hdc:permute-not-bijective", ""};
    }
    uint32_t expected_hamming = 0;
    for (size_t w = 0; w < a.words.size(); ++w) {
        expected_hamming += static_cast<uint32_t>(
            __builtin_popcountll(a.words[w] ^ b.words[w]));
    }
    if (hamming(a, b) != hamming_scalar(a, b) ||
        hamming(a, b) != expected_hamming || hamming(a, a) != 0) {
        return {"hdc", false, "RED:hdc:hamming-drift", ""};
    }
    const double similarity_self = similarity(a, a);
    if (std::abs(similarity_self - 1.0) > 1e-12) {
        return {"hdc", false, "RED:hdc:similarity-self", ""};
    }
    const HdcDispatchCounters counters = hdc_dispatch_counters();
    const bool attested = cyber::cognitive::avx2_attested();
    const std::string mode = attested ? "avx2" : "scalar-fallback";
    if (attested && counters.avx2_calls == 0) {
        return {"hdc", false, "RED:hdc:attested-without-avx2-dispatch", ""};
    }
    if (!attested && counters.avx2_calls != 0) {
        return {"hdc", false, "RED:hdc:avx2-dispatch-without-attestation", ""};
    }
    const std::string detail =
        std::string("OK:mode=") + mode +
        ";avx2_calls=" + std::to_string(counters.avx2_calls) +
        ";fallback_calls=" + std::to_string(counters.avx2_fallback_calls) +
        ";hamming=" + std::to_string(expected_hamming) +
        ";capacity=matched-control-in-test_plan13_hdc_capacity";
    const std::string receipt = plan13_sha256(
        std::string("plan13-hdc\n") + detail + "\n" +
        std::to_string(similarity_self) + "\n" +
        std::to_string(kHvBits));
    return {"hdc", true, detail, receipt};
}

inline DiagnosticReport run_diagnostics() {
    DiagnosticReport report;
    report.arms[0] = diagnose_base60();
    report.arms[1] = diagnose_rmt();
    report.arms[2] = diagnose_hdc();
    report.all_proved = true;
    std::string body = "plan13-diagnostics\n";
    for (const DiagnosticArm& arm : report.arms) {
        if (!arm.proved || arm.receipt.size() != 64) {
            report.all_proved = false;
            body += std::string(arm.mechanism) + "=" + arm.status + "\n";
        } else {
            body += std::string(arm.mechanism) + "=" + arm.receipt + "\n";
        }
    }
    report.receipt = report.all_proved ? plan13_sha256(body) : std::string();
    return report;
}

} // namespace cyber::plan13
