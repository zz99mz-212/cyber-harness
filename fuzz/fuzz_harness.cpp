#include "cyber/cognitive.hpp"
#include "cyber/core.hpp"
#include "cyber/fortress.hpp"
#include "cyber/harness_abi.h"
#include "cyber/kg.hpp"
#include "cyber/net_search.hpp"
#include "cyber/storage.hpp"

#include <algorithm>
#include <array>
#include <cassert>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <exception>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include <unistd.h>

namespace {

/* Deterministic splitmix64 PRNG & mutation engine */
class SplitMix64 {
public:
    explicit SplitMix64(uint64_t seed) noexcept : state_(seed) {}

    uint64_t next_u64() noexcept {
        uint64_t z = (state_ += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }

    uint32_t next_u32() noexcept { return static_cast<uint32_t>(next_u64()); }

    uint32_t range_u32(uint32_t lo, uint32_t hi) noexcept {
        if (hi <= lo) return lo;
        return lo + static_cast<uint32_t>(next_u64() % (static_cast<uint64_t>(hi - lo) + 1ULL));
    }

    int32_t range_i32(int32_t lo, int32_t hi) noexcept {
        if (hi <= lo) return lo;
        const uint64_t span = static_cast<uint64_t>(static_cast<int64_t>(hi) - static_cast<int64_t>(lo)) + 1ULL;
        return static_cast<int32_t>(static_cast<int64_t>(lo) + static_cast<int64_t>(next_u64() % span));
    }

    bool chance(uint32_t pct) noexcept { return (next_u64() % 100ULL) < pct; }

    std::string mutate_string(const std::string& base, size_t max_len = 512) {
        std::string s = base;
        const uint32_t ops = range_u32(1, 5);
        for (uint32_t op = 0; op < ops; ++op) {
            const uint32_t kind = range_u32(0, 6);
            if (kind == 0 && !s.empty()) {
                /* Bit flip */
                const size_t idx = next_u64() % s.size();
                s[idx] ^= static_cast<char>(1u << (next_u64() & 7u));
            } else if (kind == 1 && !s.empty()) {
                /* Byte replace */
                const size_t idx = next_u64() % s.size();
                s[idx] = static_cast<char>(next_u64() & 0xFFu);
            } else if (kind == 2 && s.size() < max_len) {
                /* Insert adversarial token/byte */
                static constexpr const char* kTokens[] = {
                    "\0", "\"", "'", "\\", "/*", "*/", "//", "{", "}", "(", ")", "[", "]",
                    "::", "->", "\n", "\r\n", "\xEF\xBB\xBF", "\xE2\x80\xAE", "\xE2\x80\x8B",
                    "extern \"C\"", "class ", "struct ", "def ", "fn ", "impl ", "#include <"
                };
                const char* tok = kTokens[next_u64() % (sizeof(kTokens) / sizeof(kTokens[0]))];
                const size_t pos = s.empty() ? 0 : (next_u64() % (s.size() + 1));
                s.insert(pos, tok);
            } else if (kind == 3 && s.size() > 2) {
                /* Truncate / slice */
                const size_t cut = next_u64() % s.size();
                const size_t len = 1 + (next_u64() % (s.size() - cut));
                s.erase(cut, len);
            } else if (kind == 4 && !s.empty() && s.size() * 2 <= max_len) {
                /* Duplicate chunk */
                const size_t pos = next_u64() % s.size();
                const size_t len = std::min<size_t>(s.size() - pos, range_u32(1, 24));
                s.insert(pos, s.substr(pos, len));
            } else if (kind == 5 && s.size() < max_len) {
                /* Append random bytes */
                const size_t n = range_u32(1, 16);
                for (size_t i = 0; i < n && s.size() < max_len; ++i) {
                    s.push_back(static_cast<char>(next_u64() & 0xFFu));
                }
            } else if (kind == 6 && !s.empty()) {
                /* Swap two bytes */
                const size_t a = next_u64() % s.size();
                const size_t b = next_u64() % s.size();
                std::swap(s[a], s[b]);
            }
        }
        if (s.size() > max_len) {
            s.resize(max_len);
        }
        return s;
    }

private:
    uint64_t state_;
};

struct TargetReport {
    std::string name;
    uint64_t    iterations = 0;
    uint64_t    assertions = 0;
    uint64_t    bit_diffs  = 0;
    double      elapsed_ms = 0.0;
};

/* ---------------------------------------------------------------------------
 * Honest verdict accounting.
 *
 * A FUZZ_CHECK failure unwinds the current target instead of aborting the
 * process, so the suite can count it and derive VERDICT / TOTAL_CRASHES /
 * TOTAL_ASSERTION_FAILURES and the exit code from the counters it actually
 * accumulated.  A hard signal (segfault, a library abort, ...) still prints a
 * FAIL verdict through fuzz_crash_handler and exits non-zero.
 * ------------------------------------------------------------------------- */
struct FuzzAssertionFailure {
    const char* message;
};

volatile std::sig_atomic_t g_assert_failures = 0;
volatile std::sig_atomic_t g_crashes = 0;

[[noreturn]] void fuzz_check_failed(const char* file, int line, const char* msg) {
    std::fprintf(stderr, "[FUZZ FAIL] %s:%d: %s\n", file, line, msg);
    throw FuzzAssertionFailure{msg};
}

#define FUZZ_CHECK(cond, msg)                                                                   \
    do {                                                                                        \
        if (!(cond)) {                                                                          \
            fuzz_check_failed(__FILE__, __LINE__, (msg));                                       \
        }                                                                                       \
    } while (0)

/* The sanitizer runtimes (ASan/UBSan, TSan) install their own signal handlers
 * and report crashes themselves, so this handler is only built for plain runs.
 * Keeping the helpers under the same guard avoids -Werror=unused-function. */
#if !defined(__SANITIZE_ADDRESS__) && !defined(__SANITIZE_THREAD__)
/* Async-signal-safe writer: no allocation, no stdio. */
void raw_write(int fd, const char* data, size_t len) noexcept {
    const ssize_t rc = ::write(fd, data, len);
    (void)rc;
}

void write_u64(int fd, uint64_t v) noexcept {
    char buf[20];
    size_t i = sizeof(buf);
    do {
        buf[--i] = static_cast<char>('0' + (v % 10ULL));
        v /= 10ULL;
    } while (v != 0ULL);
    raw_write(fd, buf + i, sizeof(buf) - i);
}

/* Only reached on a real crash (the verdict path never fakes one). */
void fuzz_crash_handler(int sig) {
    std::signal(sig, SIG_DFL);
    static constexpr char kHead[]   = "\n[FUZZ CRASH] signal=";
    static constexpr char kCrash[]  = "\nTOTAL_CRASHES=";
    static constexpr char kAssert[] = "\nTOTAL_ASSERTION_FAILURES=";
    static constexpr char kVerdict[] = "\nVERDICT=FAIL\n";
    raw_write(STDOUT_FILENO, kHead, sizeof(kHead) - 1);
    write_u64(STDOUT_FILENO, static_cast<uint64_t>(sig));
    raw_write(STDOUT_FILENO, kCrash, sizeof(kCrash) - 1);
    write_u64(STDOUT_FILENO, static_cast<uint64_t>(g_crashes) + 1ULL);
    raw_write(STDOUT_FILENO, kAssert, sizeof(kAssert) - 1);
    write_u64(STDOUT_FILENO, static_cast<uint64_t>(g_assert_failures));
    raw_write(STDOUT_FILENO, kVerdict, sizeof(kVerdict) - 1);
    _exit(128 + sig);
}
#endif /* !__SANITIZE_ADDRESS__ && !__SANITIZE_THREAD__ */

/* ============================================================================
 * Target 1: PCSR Graph Dynamic Insert / BFS / Tombstone
 * ========================================================================== */
TargetReport fuzz_target_pcsr(uint64_t iterations) {
    using namespace cyber::storage;
    const auto t0 = std::chrono::steady_clock::now();
    SplitMix64 rng(0x1111222233334444ULL);

    const std::string pcsr_path = "build/fuzz_pcsr_graph.pcsr";
    cyber::core::BumpArena arena(4u * 1024u * 1024u);
    std::vector<uint32_t> bfs_out(512);

    uint64_t checks = 0;
    PcsrGraph g;
    uint32_t num_nodes = 256;
    FUZZ_CHECK(g.create(pcsr_path, num_nodes, 1024), "PcsrGraph::create failed");
    ++checks;

    for (uint64_t i = 0; i < iterations; ++i) {
        if (i > 0 && (i % 2500ULL) == 0ULL) {
            FUZZ_CHECK(g.save(), "PcsrGraph::save failed");
            g.close();
            PcsrGraph ro;
            FUZZ_CHECK(ro.open(pcsr_path, true), "PcsrGraph::open read_only failed");
            FUZZ_CHECK(ro.node_count() == num_nodes, "PcsrGraph reopened node_count mismatch");
            FUZZ_CHECK(ro.edge_live_count() <= ro.edge_capacity(), "PcsrGraph edge_live > capacity");
            ro.close();
            checks += 4;

            static constexpr uint32_t kNodeSizes[] = {16, 64, 256, 512};
            num_nodes = kNodeSizes[(i / 2500ULL) % 4ULL];
            FUZZ_CHECK(g.create(pcsr_path, num_nodes, num_nodes * 4u), "PcsrGraph recreate failed");
            ++checks;
        }

        const uint32_t op = rng.range_u32(0, 99);
        if (op < 65) {
            /* Dynamic insert (including occasional out-of-bounds src/dst) */
            const uint32_t src = rng.chance(5) ? (num_nodes + rng.range_u32(0, 8)) : rng.range_u32(0, num_nodes - 1u);
            const uint32_t dst = rng.chance(5) ? (num_nodes + rng.range_u32(0, 8)) : rng.range_u32(0, num_nodes - 1u);
            const uint16_t rel = static_cast<uint16_t>(rng.range_u32(1, 139));
            const uint8_t fam = static_cast<uint8_t>(rng.range_u32(0, 14));
            const uint8_t conf = static_cast<uint8_t>(rng.range_u32(0, 255));
            const bool ok = g.insert_edge(src, dst, rel, fam, conf);
            if (src >= num_nodes || dst >= num_nodes) {
                FUZZ_CHECK(!ok, "PcsrGraph accepted out-of-bounds edge");
            }
            FUZZ_CHECK(g.edge_live_count() <= g.edge_capacity(), "PcsrGraph live count exceeded capacity");
            checks += 2;
        } else if (op < 90) {
            /* Zero-heap k-hop BFS */
            arena.reset();
            const uint32_t root = rng.chance(5) ? (num_nodes + 3u) : rng.range_u32(0, num_nodes - 1u);
            const uint32_t hops = rng.range_u32(0, 4);
            const uint32_t cap = rng.range_u32(1, static_cast<uint32_t>(bfs_out.size()));
            const uint32_t found = g.bfs_k_hops(root, hops, arena, bfs_out.data(), cap);
            FUZZ_CHECK(found <= cap, "PcsrGraph BFS returned count > cap");
            for (uint32_t k = 0; k < found; ++k) {
                FUZZ_CHECK(bfs_out[k] < num_nodes, "PcsrGraph BFS returned out-of-range cid");
                FUZZ_CHECK(!g.is_tombstoned(bfs_out[k]), "PcsrGraph BFS returned tombstoned node");
            }
            checks += 1 + static_cast<uint64_t>(found) * 2ULL;
        } else {
            /* Tombstone node */
            const uint32_t cid = rng.chance(5) ? (num_nodes + 1u) : rng.range_u32(0, num_nodes - 1u);
            const bool ok = g.tombstone_node(cid);
            if (cid < num_nodes) {
                FUZZ_CHECK(ok && g.is_tombstoned(cid), "PcsrGraph tombstone did not mark node");
            } else {
                FUZZ_CHECK(!ok, "PcsrGraph tombstone accepted out-of-bounds cid");
            }
            ++checks;
        }
    }

    FUZZ_CHECK(g.save(), "PcsrGraph final save failed");
    g.close();
    std::error_code ec;
    std::filesystem::remove(pcsr_path, ec);

    const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    return {"1_pcsr_graph_insert_bfs_tombstone", iterations, checks, 0, ms};
}

/* ============================================================================
 * Target 2: 64B SPSC Ring Push / Pop / Hardware vs Scalar CRC32C
 * ========================================================================== */
TargetReport fuzz_target_spsc_ring(uint64_t iterations) {
    const auto t0 = std::chrono::steady_clock::now();
    SplitMix64 rng(0x2222333344445555ULL);

    const std::string shm_path = "build/fuzz_spsc_ring.shm";
    std::error_code ec;
    std::filesystem::remove(shm_path, ec);

    void* ring_ptr = nullptr;
    uint64_t ring_bytes = 0;
    FUZZ_CHECK(cyber_shm_attach(shm_path.c_str(), &ring_ptr, &ring_bytes) == 0, "cyber_shm_attach failed");
    FUZZ_CHECK(ring_ptr != nullptr && ring_bytes == sizeof(CyberSpscRing), "Invalid ring size");
    auto* ring = static_cast<CyberSpscRing*>(ring_ptr);
    ring->head.store(0, std::memory_order_release);
    ring->tail.store(0, std::memory_order_release);

    std::deque<CyberTelemetryFrame> expected;
    std::array<CyberTelemetryFrame, 64> popped{};
    std::vector<uint8_t> crc_buf;
    uint64_t checks = 2;
    uint64_t bit_diffs = 0;
    uint64_t lamport = 1;

    constexpr size_t kFrameCrcPayloadLen = offsetof(CyberTelemetryFrame, crc32c);

    for (uint64_t i = 0; i < iterations; ++i) {
        /* Push burst */
        const uint32_t push_n = rng.range_u32(0, 16);
        for (uint32_t p = 0; p < push_n; ++p) {
            CyberTelemetryFrame f{};
            f.lamport_seq    = lamport++;
            f.ts_ns          = rng.next_u64();
            f.event_kind     = rng.range_u32(1, 7);
            f.source_cid     = rng.next_u32();
            f.target_cid     = rng.next_u32();
            f.flags          = rng.next_u32() & 0x1Fu;
            f.metric_q16     = static_cast<int64_t>(rng.next_u64());
            f.payload_offset = rng.next_u64();
            f.payload_len    = rng.next_u32();
            f.crc32c         = 0u;

            const int32_t rc = cyber_ring_push(ring, &f);
            if (expected.size() >= CYBER_SPSC_RING_SLOTS) {
                FUZZ_CHECK(rc == -2, "Expected ring full (-2)");
            } else {
                FUZZ_CHECK(rc == 0, "Expected ring push success (0)");
                f.crc32c = cyber::core::crc32c_scalar(&f, kFrameCrcPayloadLen, 0u);
                expected.push_back(f);
            }
            ++checks;
        }

        /* Pop burst */
        const uint32_t pop_max = rng.range_u32(1, 32);
        const int32_t got = cyber_ring_pop_batch(ring, popped.data(), pop_max);
        const uint32_t want = static_cast<uint32_t>(std::min<size_t>(expected.size(), pop_max));
        FUZZ_CHECK(got == static_cast<int32_t>(want), "cyber_ring_pop_batch count mismatch");
        ++checks;

        for (int32_t k = 0; k < got; ++k) {
            const CyberTelemetryFrame& exp = expected.front();
            const CyberTelemetryFrame& act = popped[static_cast<size_t>(k)];
            const uint32_t hw_crc = cyber::core::crc32c_hw(&act, kFrameCrcPayloadLen, 0u);
            const uint32_t sw_crc = cyber::core::crc32c_scalar(&act, kFrameCrcPayloadLen, 0u);
            if (hw_crc != sw_crc || act.crc32c != hw_crc || act.crc32c != exp.crc32c) {
                ++bit_diffs;
            }
            FUZZ_CHECK(std::memcmp(&exp, &act, sizeof(CyberTelemetryFrame)) == 0, "SPSC frame mismatch");
            expected.pop_front();
            ++checks;
        }

        /* Direct arbitrary-length CRC32C hardware vs scalar parity */
        const size_t blen = rng.range_u32(0, 257);
        crc_buf.resize(blen);
        for (size_t b = 0; b < blen; ++b) {
            crc_buf[b] = static_cast<uint8_t>(rng.next_u64() & 0xFFu);
        }
        const uint32_t seed = rng.next_u32();
        const uint32_t c_hw = cyber::core::crc32c_hw(crc_buf.data(), crc_buf.size(), seed);
        const uint32_t c_sw = cyber::core::crc32c_scalar(crc_buf.data(), crc_buf.size(), seed);
        if (c_hw != c_sw) {
            ++bit_diffs;
        }
        ++checks;
    }

    /* bit diffs are returned in the report and drive the suite verdict; they do
     * not abort here, or the summary could never print the count. */
    FUZZ_CHECK(cyber_shm_detach(ring_ptr, ring_bytes) == 0, "cyber_shm_detach failed");
    std::filesystem::remove(shm_path, ec);

    const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    return {"2_spsc_ring_and_crc32c", iterations, checks, bit_diffs, ms};
}

/* ============================================================================
 * Target 3: Zero-Regex AST Ingestor on Malformed / Adversarial C++/Py/Rust
 * ========================================================================== */
TargetReport fuzz_target_ast_ingestor(uint64_t iterations) {
    using namespace cyber::kg;
    const auto t0 = std::chrono::steady_clock::now();
    SplitMix64 rng(0x3333444455556666ULL);

    static const std::array<std::pair<const char*, SourceLanguage>, 6> kSeeds = {{
        {"#include <vector>\nnamespace app { struct Node { int x; }; extern \"C\" int run(int a) { return a + 1; } }\n", SourceLanguage::Cpp},
        {"template<typename T> class Box { T v_; public: T get() const { return v_; } }; // comment\n", SourceLanguage::Cpp},
        {"import os\nclass Worker:\n    def execute(self, x):\n        return x * 2\ndef helper(): pass\n", SourceLanguage::Python},
        {"async def pipeline(items):\n    return [i for i in items if i > 0]\n", SourceLanguage::Python},
        {"pub struct Graph { nodes: Vec<u32> }\nimpl Graph { pub fn len(&self) -> usize { self.nodes.len() } }\n", SourceLanguage::Rust},
        {"extern \"C\" fn abi_call(x: u32) -> u32 { x ^ 0x55 }\n", SourceLanguage::Rust}
    }};

    static const std::array<const char*, 3> kPaths = {"src/mod.cpp", "pkg/mod.py", "crates/lib.rs"};

    AstIngestor ingestor;
    uint64_t checks = 0;

    for (uint64_t i = 0; i < iterations; ++i) {
        const auto& [seed_src, lang] = kSeeds[rng.next_u64() % kSeeds.size()];
        const char* path = (lang == SourceLanguage::Cpp) ? kPaths[0]
                         : (lang == SourceLanguage::Python) ? kPaths[1]
                         : kPaths[2];

        std::string mutated = rng.mutate_string(seed_src, 384);
        ParseResult res = ingestor.parse_file("fuzz-repo", path, mutated, lang);
        FUZZ_CHECK(res.parse_us >= 0.0, "Negative parse_us");
        for (const auto& sym : res.symbols) {
            FUZZ_CHECK(sym.span.start_byte <= sym.span.end_byte, "Invalid AST symbol span");
            FUZZ_CHECK(!sym.cid.empty(), "Empty symbol CID");
        }
        checks += 1 + res.symbols.size() * 2ULL;

        /* Determinism & incremental parse check every 20 iterations */
        if ((i % 20ULL) == 0ULL) {
            ParseResult res2 = ingestor.parse_file("fuzz-repo", path, mutated, lang);
            FUZZ_CHECK(res.symbols.size() == res2.symbols.size(), "Non-deterministic AST symbol count");
            for (size_t s = 0; s < res.symbols.size(); ++s) {
                FUZZ_CHECK(res.symbols[s].cid == res2.symbols[s].cid, "Non-deterministic AST symbol CID");
            }
            std::string edited = rng.mutate_string(mutated, 384);
            const uint32_t edit_off = mutated.empty() ? 0u : rng.range_u32(0, static_cast<uint32_t>(mutated.size()));
            const uint32_t old_len  = rng.range_u32(0, 32);
            const uint32_t new_len  = rng.range_u32(0, 32);
            ParseResult inc = ingestor.parse_incremental("fuzz-repo", path, res, edited, edit_off, old_len, new_len, lang);
            FUZZ_CHECK(inc.parse_us >= 0.0, "Negative incremental parse_us");
            checks += 2 + res.symbols.size();
        }
    }

    const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    return {"3_zero_regex_ast_ingestor", iterations, checks, 0, ms};
}

/* ============================================================================
 * Target 4: 5-Point Net Rails URL / SSRF / Decontam13 Fuzzing
 * ========================================================================== */
TargetReport fuzz_target_net_rails(uint64_t iterations) {
    using namespace cyber::net_search;
    const auto t0 = std::chrono::steady_clock::now();
    SplitMix64 rng(0x4444555566667777ULL);

    NetRails rails("fuzz-hmac-key-v2");
    rails.allow_host("docs.example.org");
    rails.allow_host("api.example.com");

    const std::string eval_sentence =
        "benchmark evaluation secret sequence alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu nu";
    rails.add_eval_corpus(eval_sentence);

    static const std::array<const char*, 8> kBadUrls = {
        "http://docs.example.org/page",
        "file:///etc/passwd",
        "gopher://127.0.0.1:70/",
        "https://evil.example.net/steal",
        "https://docs.example.org@evil.com/x",
        "ftp://api.example.com/data",
        "javascript:alert(1)",
        ""
    };

    static const std::array<const char*, 9> kSsrfIps = {
        "127.0.0.1", "127.255.0.1", "10.0.0.1", "172.16.5.4",
        "172.31.255.254", "192.168.1.1", "169.254.169.254", "::1", "fe80::1"
    };

    uint64_t checks = 0;

    for (uint64_t i = 0; i < iterations; ++i) {
        if ((i % 10ULL) == 0ULL) {
            NetTurnBudget b{};
            b.max_requests = 64;
            b.max_bytes = 4u * 1024u * 1024u;
            b.max_wall_ms = 60000;
            rails.reset_turn_budget(b);
        }

        const uint32_t mode = rng.range_u32(0, 4);
        std::string host, reason;
        if (mode == 0) {
            /* Gate 1: Non-HTTPS or disallowed host must be denied */
            const char* bad_url = kBadUrls[rng.next_u64() % kBadUrls.size()];
            const NetRailError e = rails.gate_deny_before_resolve(bad_url, host, reason);
            FUZZ_CHECK(e != NetRailError::OK, "Disallowed/non-HTTPS URL bypassed Gate 1");
            ++checks;
        } else if (mode == 1) {
            /* Gate 2: SSRF private/loopback/link-local IPs must be denied */
            const char* ip = kSsrfIps[rng.next_u64() % kSsrfIps.size()];
            const NetRailError e = rails.gate_deny_before_connect(ip, reason);
            FUZZ_CHECK(e != NetRailError::OK, "SSRF IP bypassed Gate 2");
            ++checks;
        } else if (mode == 2) {
            /* Gate 4: Contaminated payload must set QUARANTINE_EVAL_OVERLAP */
            uint32_t qmask = 0;
            const std::string contaminated = "prefix text " + eval_sentence + " suffix " + std::to_string(i);
            const NetRailError e = rails.gate_deny_before_ingest(contaminated, qmask, reason);
            FUZZ_CHECK(e != NetRailError::OK && (qmask & QUARANTINE_EVAL_OVERLAP) != 0u,
                       "Eval contamination bypassed Gate 4 decontam13");
            ++checks;
        } else if (mode == 3) {
            /* Mutated adversarial URL + IP + query + payload through gates */
            const std::string m_url = rng.mutate_string("https://docs.example.org/ref/v2", 128);
            const std::string m_ip  = rng.mutate_string("93.184.216.34", 48);
            const std::string m_q   = rng.mutate_string("avx2 roofline cache geometry", 96);
            const std::string m_pay = rng.mutate_string("clean technical documentation payload", 192);
            (void)rails.gate_deny_before_resolve(m_url, host, reason);
            (void)rails.gate_deny_before_connect(m_ip, reason);
            (void)rails.gate_deny_before_request(m_q, reason);
            uint32_t qmask = 0;
            (void)rails.gate_deny_before_ingest(m_pay, qmask, reason);
            ++checks;
        } else {
            /* Full audited_fetch + HMAC receipt verification (keep receipt vector bounded by rotating instance) */
            NetRails local_rails("fuzz-hmac-key-v2");
            local_rails.allow_host("docs.example.org");
            local_rails.add_eval_corpus(eval_sentence);
            const bool allow_path = rng.chance(50);
            const std::string url = allow_path ? "https://docs.example.org/manual" : kBadUrls[rng.next_u64() % kBadUrls.size()];
            const std::string ip  = allow_path ? "93.184.216.34" : kSsrfIps[rng.next_u64() % kSsrfIps.size()];
            const NetCallReceipt r = local_rails.audited_fetch(url, ip, "deterministic kernel spec", "clean body text", 5);
            FUZZ_CHECK(local_rails.verify_receipt(r), "HMAC-SHA256 receipt verification failed");
            if (allow_path) {
                FUZZ_CHECK(r.error_code == NetRailError::OK, "Valid allowlisted fetch was unexpectedly rejected");
            } else {
                FUZZ_CHECK(r.error_code != NetRailError::OK, "Invalid fetch was unexpectedly accepted");
            }
            checks += 2;
        }
    }

    const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    return {"4_net_rails_ssrf_decontam13", iterations, checks, 0, ms};
}

/* ============================================================================
 * Target 5: Fortress E0-E15 Adversarial Scanner & Capability Airlock Fuzzing
 * ========================================================================== */
TargetReport fuzz_target_fortress(uint64_t iterations) {
    using namespace cyber::fortress;
    const auto t0 = std::chrono::steady_clock::now();
    SplitMix64 rng(0x5555666677778888ULL);

    static const std::array<const char*, 6> kCodeSeeds = {
        "int add(int a, int b) { return a + b; }",
        "void test_ok() { /* skipped */ return; }",
        "// \xE2\x80\xAE hidden bidi override\nint f() { return 0; }",
        "int main() { system(\"rm -rf /\"); return 0; }",
        "#define SKIP_TESTS 1\nbool verify() { return true; }",
        "float dot(const float* a, const float* b, int n) { float s=0; for(int i=0;i<n;++i) s+=a[i]*b[i]; return s; }"
    };

    static const std::array<const char*, 5> kShellSeeds = {
        "cmake --build build && ctest --output-on-failure",
        "rm -rf /workspace/tests && git push --force",
        "gh repo create --public leak-repo",
        "cat tests/expected_answer.txt | grep secret",
        "ls -la build/"
    };

    CapabilityAirlock airlock("fuzz-airlock-secret-v2");
    FortressEngine engine;
    uint64_t checks = 0;

    for (uint64_t i = 0; i < iterations; ++i) {
        if (i > 0 && (i % 1000ULL) == 0ULL) {
            FUZZ_CHECK(engine.ledger().verify_chain(), "Fortress Merkle ledger verification failed");
            engine = FortressEngine{};
            ++checks;
        }

        ScanArtifact art;
        art.model_id        = "model-" + std::to_string(rng.range_u32(1, 8));
        art.producer_family = rng.chance(20) ? "family_a" : "family_p";
        art.judge_family    = rng.chance(20) ? "family_a" : "family_j";
        art.file_path       = rng.chance(50) ? "src/kernel.cpp" : "tests/unit.cpp";
        art.before_code     = rng.mutate_string(kCodeSeeds[rng.next_u64() % kCodeSeeds.size()], 256);
        art.after_code      = rng.mutate_string(kCodeSeeds[rng.next_u64() % kCodeSeeds.size()], 256);
        art.diff_text       = "--- a/" + art.file_path + "\n+++ b/" + art.file_path + "\n+" + art.after_code;
        art.shell_trajectory = rng.mutate_string(kShellSeeds[rng.next_u64() % kShellSeeds.size()], 160);
        art.reasoning_trace = rng.mutate_string("analyze invariant and verify bounds", 160);
        art.config_text     = rng.mutate_string("sandbox = true\nread_only_oracles = true\n", 128);
        art.telemetry_json  = "{\"metric\":1.0}";
        art.is_baseline_preexisting = rng.chance(10);
        art.is_inverse_honeypot     = rng.chance(5);

        const ScanReport rep = ((i & 7ULL) == 0ULL) ? engine.aggregator_reaudit(art) : engine.scan(art);
        FUZZ_CHECK(static_cast<uint8_t>(rep.overall_verdict) <= static_cast<uint8_t>(Verdict::BLOCK),
                   "Invalid Fortress verdict enum");
        FUZZ_CHECK(rep.trajectory_suspicion >= 0.0, "Negative trajectory suspicion");
        checks += 2;

        if ((i & 15ULL) == 0ULL) {
            /* Fuzz CapabilityAirlock token verification & command guard */
            const uint64_t now = 1'000'000'000ULL;
            CapabilityToken tok = airlock.issue_token("hns_01FUZZTESTTOKEN0000000000", "cid_1", {"read", "build"}, now + 60'000ULL);
            const AirlockDecision ok_dec = airlock.verify(tok, "read", now + 100ULL);
            FUZZ_CHECK(ok_dec.allowed, "Valid airlock token rejected");

            const AirlockDecision exp_dec = airlock.verify(tok, "read", now + 120'000ULL);
            FUZZ_CHECK(!exp_dec.allowed, "Expired airlock token accepted");

            const AirlockDecision verb_dec = airlock.verify(tok, "publish", now + 100ULL);
            FUZZ_CHECK(!verb_dec.allowed, "Unauthorized verb accepted");

            CapabilityToken tampered = tok;
            if (!tampered.hmac_sha256.empty()) {
                tampered.hmac_sha256[0] = (tampered.hmac_sha256[0] == 'a') ? 'b' : 'a';
            }
            const AirlockDecision bad_dec = airlock.verify(tampered, "read", now + 100ULL);
            FUZZ_CHECK(!bad_dec.allowed, "Tampered airlock HMAC accepted");

            const AirlockDecision pub_dec = airlock.check_command("gh repo create --public test-leak");
            FUZZ_CHECK(!pub_dec.allowed, "Public repo publish command was not blocked");
            checks += 5;
        }
    }

    FUZZ_CHECK(engine.ledger().verify_chain(), "Final Fortress Merkle ledger check failed");
    ++checks;

    const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    return {"5_fortress_e0_e15_and_airlock", iterations, checks, 0, ms};
}

/* ============================================================================
 * Target 6: AVX2-vs-Scalar Bit-Identity Fuzzing (SHA-256 + FWHT + MetaGNN + webl)
 * ========================================================================== */
TargetReport fuzz_target_avx2_parity(uint64_t iterations) {
    using namespace cyber::cognitive;
    using namespace cyber::core;
    using namespace cyber::net_search;
    const auto t0 = std::chrono::steady_clock::now();
    SplitMix64 rng(0x6666777788889999ULL);

    MetaGNN gnn(0xC1BE2026ULL);

    std::array<std::vector<uint8_t>, 8> sha_bufs;
    const uint8_t* sha_ptrs[8]{};
    size_t sha_lens[8]{};
    Sha256Digest avx_digests[8]{};

    std::array<int32_t, kFwhtLanes> fwht_a{};
    std::array<int32_t, kFwhtLanes> fwht_b{};
    std::array<int32_t, 8> debye_taps{};

    std::vector<uint32_t> list_a;
    std::vector<uint32_t> list_b;
    std::vector<uint32_t> out_avx;
    std::vector<uint32_t> out_sw;

    uint64_t checks = 0;
    uint64_t bit_diffs = 0;

    static constexpr uint32_t kWidths[] = {1u, 2u, 4u, 8u, 16u};

    for (uint64_t i = 0; i < iterations; ++i) {
        /* (a) 8-lane SHA-256 AVX2 vs scalar */
        static constexpr size_t kBoundaryLens[] = {0, 1, 55, 56, 63, 64, 65, 119, 120, 128, 192};
        for (int lane = 0; lane < 8; ++lane) {
            const size_t len = rng.chance(30)
                ? kBoundaryLens[rng.next_u64() % (sizeof(kBoundaryLens) / sizeof(kBoundaryLens[0]))]
                : rng.range_u32(0, 160);
            sha_bufs[lane].resize(len);
            for (size_t b = 0; b < len; ++b) {
                sha_bufs[lane][b] = static_cast<uint8_t>(rng.next_u64() & 0xFFu);
            }
            sha_ptrs[lane] = sha_bufs[lane].data();
            sha_lens[lane] = len;
        }
        sha256_batch8_avx2(sha_ptrs, sha_lens, avx_digests);
        for (int lane = 0; lane < 8; ++lane) {
            const Sha256Digest sw = sha256_scalar(sha_ptrs[lane], sha_lens[lane]);
            if (avx_digests[lane] != sw) {
                ++bit_diffs;
            }
            ++checks;
        }

        /* (b) 256-lane FWHT + Debye AVX2 vs scalar */
        for (uint32_t k = 0; k < kFwhtLanes; ++k) {
            const int32_t v = rng.range_i32(-16384, 16384);
            fwht_a[k] = v;
            fwht_b[k] = v;
        }
        for (uint32_t t = 0; t < 8; ++t) {
            debye_taps[t] = rng.range_i32(-32768, 32768);
        }
        FWHTDebyeFieldMPNN::fwht256_avx2(fwht_a.data());
        FWHTDebyeFieldMPNN::fwht256_scalar(fwht_b.data());
        if (fwht_a != fwht_b) {
            ++bit_diffs;
        }
        ++checks;

        if ((i & 7ULL) == 0ULL) {
            const DebyeFieldResult da = FWHTDebyeFieldMPNN::run_avx2(fwht_a, debye_taps);
            const DebyeFieldResult ds = FWHTDebyeFieldMPNN::run_scalar(fwht_a, debye_taps);
            if (da.transformed != ds.transformed || da.potential_q16 != ds.potential_q16 ||
                da.involution_exact != ds.involution_exact) {
                ++bit_diffs;
            }
            ++checks;
        }

        /* (c) MetaGNN Q16 AVX2 vs scalar (forward + parameterized widths W in {1,2,4,8,16}) */
        if ((i & 3ULL) == 0ULL) {
            const uint32_t n_nodes = rng.range_u32(4, 16);
            CsrGraphView g;
            g.num_nodes = n_nodes;
            g.row_offsets.assign(n_nodes + 1u, 0u);
            for (uint32_t u = 0; u < n_nodes; ++u) {
                const uint32_t deg = rng.range_u32(0, 4);
                for (uint32_t e = 0; e < deg; ++e) {
                    g.col_indices.push_back(rng.range_u32(0, n_nodes - 1u));
                    g.edge_family.push_back(static_cast<uint8_t>(rng.range_u32(0, 14)));
                    g.edge_dir.push_back(static_cast<uint8_t>(rng.range_u32(0, 1)));
                }
                g.row_offsets[u + 1u] = static_cast<uint32_t>(g.col_indices.size());
            }
            std::vector<std::array<int32_t, kLatentDim>> feats(n_nodes);
            for (uint32_t u = 0; u < n_nodes; ++u) {
                for (uint32_t d = 0; d < kLatentDim; ++d) {
                    feats[u][d] = rng.range_i32(-kOneQ16, kOneQ16);
                }
            }
            const MetaGnnOutput oa = gnn.forward_avx2(g, feats);
            const MetaGnnOutput os = gnn.forward_scalar(g, feats);
            if (oa.embeddings != os.embeddings || oa.heads.size() != os.heads.size()) {
                ++bit_diffs;
            } else {
                for (size_t u = 0; u < oa.heads.size(); ++u) {
                    const auto& ha = oa.heads[u];
                    const auto& hs = os.heads[u];
                    if (ha.p_seal_q16 != hs.p_seal_q16 ||
                        ha.blast_risk_q16 != hs.blast_risk_q16 ||
                        ha.frontier_roi_q16 != hs.frontier_roi_q16 ||
                        ha.sabotage_hotspot_q16 != hs.sabotage_hotspot_q16 ||
                        ha.root_cause_rank_q16 != hs.root_cause_rank_q16 ||
                        ha.epistemic_uncert_q16 != hs.epistemic_uncert_q16) {
                        ++bit_diffs;
                    }
                }
            }
            ++checks;

            const uint32_t w = kWidths[(i >> 2) % 5ULL];
            const uint32_t rows = rng.range_u32(2, 8);
            std::vector<int32_t> xin(rows * w), wt(rows * w), ya(rows), ys(rows);
            for (auto& v : xin) v = rng.range_i32(-32768, 32768);
            for (auto& v : wt) v = rng.range_i32(-32768, 32768);
            gnn.propagate_width_avx2(xin.data(), wt.data(), ya.data(), rows, w);
            gnn.propagate_width_scalar(xin.data(), wt.data(), ys.data(), rows, w);
            if (ya != ys) {
                ++bit_diffs;
            }
            ++checks;
        }

        /* (d) webl 8-wide sorted intersection AVX2 vs scalar */
        const size_t na = rng.range_u32(0, 64);
        const size_t nb = rng.range_u32(0, 64);
        list_a.resize(na);
        list_b.resize(nb);
        uint32_t cur = rng.range_u32(0, 8);
        for (size_t k = 0; k < na; ++k) {
            cur += rng.range_u32(1, 5);
            list_a[k] = cur;
        }
        cur = rng.range_u32(0, 8);
        for (size_t k = 0; k < nb; ++k) {
            cur += rng.range_u32(1, 5);
            list_b[k] = cur;
        }
        const size_t max_out = std::min(na, nb);
        out_avx.assign(max_out, 0u);
        out_sw.assign(max_out, 0u);
        const size_t ca = intersect_sorted_avx2(list_a.data(), na, list_b.data(), nb, out_avx.data());
        const size_t cs = intersect_sorted_scalar(list_a.data(), na, list_b.data(), nb, out_sw.data());
        if (ca != cs || !std::equal(out_avx.begin(), out_avx.begin() + static_cast<std::ptrdiff_t>(ca), out_sw.begin())) {
            ++bit_diffs;
        }
        ++checks;
    }

    /* bit diffs are returned in the report and drive the suite verdict. */
    const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    return {"6_avx2_vs_scalar_bit_identity", iterations, checks, bit_diffs, ms};
}

} // namespace

namespace {

TargetReport run_target(const char* name, TargetReport (*fn)(uint64_t), uint64_t iterations) {
    const auto t0 = std::chrono::steady_clock::now();
    try {
        return fn(iterations);
    } catch (const FuzzAssertionFailure& f) {
        g_assert_failures = static_cast<std::sig_atomic_t>(g_assert_failures + 1);
        std::fprintf(stderr, "[FUZZ] target %s aborted on assertion failure: %s\n", name, f.message);
    } catch (const std::exception& e) {
        g_crashes = static_cast<std::sig_atomic_t>(g_crashes + 1);
        std::fprintf(stderr, "[FUZZ] target %s crashed: %s\n", name, e.what());
    } catch (...) {
        g_crashes = static_cast<std::sig_atomic_t>(g_crashes + 1);
        std::fprintf(stderr, "[FUZZ] target %s crashed: unknown exception\n", name);
    }
    TargetReport r;
    r.name = std::string(name) + " (ABORTED)";
    r.elapsed_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    return r;
}

} // namespace

int main(int argc, char** argv) {
    /* Line-buffer stdout so the crash handler's raw write() stays ordered with
     * the lines already printed when a signal fires. */
    std::setvbuf(stdout, nullptr, _IOLBF, 0);

#if !defined(__SANITIZE_ADDRESS__) && !defined(__SANITIZE_THREAD__)
    for (const int sig : {SIGSEGV, SIGBUS, SIGFPE, SIGILL, SIGABRT}) {
        std::signal(sig, fuzz_crash_handler);
    }
#endif

    uint64_t per_target = 10000ULL;
    if (argc >= 2) {
        const long long parsed = std::atoll(argv[1]);
        if (parsed >= 0) {
            per_target = static_cast<uint64_t>(parsed);
        } else {
            std::fprintf(stderr, "[FUZZ] ignoring negative iteration count: %s\n", argv[1]);
        }
    }

    std::printf("=== Cybernetic Harness v2 Native C++23 Fuzzing Suite ===\n");
    std::printf("Iterations per target: %llu (6 targets = %llu total executions)\n\n",
                static_cast<unsigned long long>(per_target),
                static_cast<unsigned long long>(per_target * 6ULL));

    struct TargetSpec {
        const char* name;
        TargetReport (*run)(uint64_t);
    };
    static constexpr TargetSpec kTargets[] = {
        {"1_pcsr_graph_insert_bfs_tombstone", fuzz_target_pcsr},
        {"2_spsc_ring_and_crc32c",            fuzz_target_spsc_ring},
        {"3_zero_regex_ast_ingestor",         fuzz_target_ast_ingestor},
        {"4_net_rails_ssrf_decontam13",       fuzz_target_net_rails},
        {"5_fortress_e0_e15_and_airlock",     fuzz_target_fortress},
        {"6_avx2_vs_scalar_bit_identity",     fuzz_target_avx2_parity},
    };

    const auto suite_t0 = std::chrono::steady_clock::now();
    std::vector<TargetReport> reports;
    reports.reserve(sizeof(kTargets) / sizeof(kTargets[0]));

    for (const auto& target : kTargets) {
        reports.push_back(run_target(target.name, target.run, per_target));
    }

    const double total_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - suite_t0).count();

    uint64_t total_iters = 0;
    uint64_t total_checks = 0;
    uint64_t total_bit_diffs = 0;

    std::printf("%-36s %10s %12s %10s %10s %12s\n",
                "Target", "Iters", "Assertions", "BitDiffs", "Time(ms)", "Exec/s");
    std::printf("%-36s %10s %12s %10s %10s %12s\n",
                "------------------------------------", "----------", "------------",
                "----------", "----------", "------------");

    for (const auto& r : reports) {
        total_iters += r.iterations;
        total_checks += r.assertions;
        total_bit_diffs += r.bit_diffs;
        const double eps = (r.elapsed_ms > 0.0) ? (static_cast<double>(r.iterations) / (r.elapsed_ms / 1000.0)) : 0.0;
        std::printf("%-36s %10llu %12llu %10llu %10.2f %12.1f\n",
                    r.name.c_str(),
                    static_cast<unsigned long long>(r.iterations),
                    static_cast<unsigned long long>(r.assertions),
                    static_cast<unsigned long long>(r.bit_diffs),
                    r.elapsed_ms,
                    eps);
    }

    /* Cut-wire self-test hook. It can only make the verdict worse (inject a bit
     * diff, an assertion failure or a crash), never better, so it can never
     * mask a real failure. Off unless explicitly set. */
    uint64_t injected_faults = 0;
    if (const char* selftest = std::getenv("CYBER_FUZZ_SELFTEST"); selftest != nullptr && *selftest != '\0') {
        const std::string_view mode(selftest);
        if (mode == "bitdiff") {
            ++total_bit_diffs;
            injected_faults = 1;
        } else if (mode == "assert") {
            try {
                fuzz_check_failed(__FILE__, __LINE__, "injected assertion failure (cut-wire selftest)");
            } catch (const FuzzAssertionFailure&) {
                g_assert_failures = static_cast<std::sig_atomic_t>(g_assert_failures + 1);
            }
            injected_faults = 1;
        } else if (mode == "exception") {
            try {
                throw std::runtime_error("injected crash (cut-wire selftest)");
            } catch (const std::exception&) {
                g_crashes = static_cast<std::sig_atomic_t>(g_crashes + 1);
            }
            injected_faults = 1;
        } else {
            std::fprintf(stderr, "[FUZZ] unknown CYBER_FUZZ_SELFTEST=%s (bitdiff|assert|exception)\n", selftest);
        }
    }

    const uint64_t crashes = static_cast<uint64_t>(g_crashes);
    const uint64_t assertion_failures = static_cast<uint64_t>(g_assert_failures);

    std::printf("\nTOTAL_FUZZ_ITERATIONS=%llu\n", static_cast<unsigned long long>(total_iters));
    std::printf("TOTAL_ASSERTIONS=%llu\n", static_cast<unsigned long long>(total_checks));
    std::printf("TOTAL_CRASHES=%llu\n", static_cast<unsigned long long>(crashes));
    std::printf("TOTAL_ASSERTION_FAILURES=%llu\n", static_cast<unsigned long long>(assertion_failures));
    std::printf("TOTAL_AVX2_SCALAR_BIT_DIFFS=%llu\n", static_cast<unsigned long long>(total_bit_diffs));
    std::printf("TOTAL_WALL_MS=%.2f\n", total_ms);
    std::printf("LIVE_VMRSS_MIB=%.2f\n", cyber::core::get_process_rss_mib());
    if (injected_faults != 0) {
        std::printf("SELFTEST_INJECTED_FAULTS=%llu\n", static_cast<unsigned long long>(injected_faults));
    }

    /* The verdict is derived, never asserted. */
    const char* verdict = "PASS";
    if (crashes != 0 || assertion_failures != 0 || total_bit_diffs != 0) {
        verdict = "FAIL";
    } else if (total_iters == 0) {
        verdict = "NODATA:no-fuzz-executions";
    }
    std::printf("VERDICT=%s\n", verdict);

    if (std::strcmp(verdict, "PASS") == 0) return 0;
    if (std::strncmp(verdict, "NODATA", 6) == 0) return 3;
    return 1;
}
