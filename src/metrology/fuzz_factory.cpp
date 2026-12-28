/*
 * Plan 31 W15 - adversarial red-team co-evolutionary fuzz factory.
 *
 * The runner is generated C++ (no LLM) and the host drives it: compile the
 * harness with coverage + sanitizers, fork one child per execution, own the
 * corpus and the RNG in the parent, delta-shrink every failure and replay it.
 */

#include "cyber/fuzz_factory.hpp"

#include "cyber/child_env.hpp"
#include "cyber/prop_fuzz_oracle.hpp"  // kPropertyOraclePowerFloor
#include "cyber/core.hpp"
#include "cyber/shell_spawn.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/wait.h>
#include <utility>
#include <vector>

namespace cyber::metrology {

namespace {

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

std::string read_whole_file(const std::filesystem::path& path) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) return {};
    std::ostringstream ss;
    ss << ifs.rdbuf();
    return ss.str();
}

bool write_whole_file(const std::filesystem::path& path, std::string_view text) {
    std::error_code ec;
    if (!path.parent_path().empty()) std::filesystem::create_directories(path.parent_path(), ec);
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs) return false;
    ofs.write(text.data(), static_cast<std::streamsize>(text.size()));
    return static_cast<bool>(ofs);
}

std::string shell_quote(std::string_view s) {
    std::string out = "'";
    for (char c : s) {
        if (c == '\'') out += "'\\''";
        else out.push_back(c);
    }
    out.push_back('\'');
    return out;
}

std::string replace_all(std::string s, std::string_view from, std::string_view to) {
    if (from.empty()) return s;
    size_t pos = 0;
    while ((pos = s.find(from, pos)) != std::string::npos) {
        s.replace(pos, from.size(), to);
        pos += to.size();
    }
    return s;
}

std::string digest(std::string_view data) { return cyber::core::sha256_hex(data); }

int run_capture(const std::string& cmd, std::string* out) {
    if (out != nullptr) out->clear();
    /* posix_spawn with ChildEnv instead of a shell popen, per REQ-31-13; 2>&1 keeps the
     * combined stdout+stderr capture the callers rely on. */
    const cyber::childenv::ShellOutcome run =
        cyber::childenv::run_shell(cmd + " 2>&1", /*capture_stdout=*/true);
    if (out != nullptr) *out = run.output;
    if (run.status == -1) return -1;
    if (WIFEXITED(run.status)) return WEXITSTATUS(run.status);
    return 128;
}

std::string hex_encode(const std::vector<uint8_t>& bytes) {
    static const char* const kHex = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (uint8_t b : bytes) {
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0x0f]);
    }
    return out;
}

bool hex_decode(std::string_view text, std::vector<uint8_t>* out) {
    if (text.size() % 2 != 0) return false;
    out->clear();
    auto val = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < text.size(); i += 2) {
        const int hi = val(text[i]);
        const int lo = val(text[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out->push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

/* String-literal dictionary extracted from the harness source (the fuzzer's
 * own tokens, never the answer to a hidden trigger). */
std::vector<std::string> extract_literal_tokens(std::string_view src) {
    std::vector<std::string> tokens;
    size_t i = 0;
    while (i < src.size()) {
        const char c = src[i];
        if (c == '/' && i + 1 < src.size() && src[i + 1] == '/') {
            while (i < src.size() && src[i] != '\n') ++i;
        } else if (c == '/' && i + 1 < src.size() && src[i + 1] == '*') {
            i += 2;
            while (i + 1 < src.size() && !(src[i] == '*' && src[i + 1] == '/')) ++i;
            i += 2;
        } else if (c == '"') {
            ++i;
            std::string tok;
            while (i < src.size() && src[i] != '"') {
                if (src[i] == '\\' && i + 1 < src.size()) {
                    const char e = src[i + 1];
                    if (e == 'n') tok.push_back('\n');
                    else if (e == 't') tok.push_back('\t');
                    else if (e == '0') tok.push_back('\0');
                    else if (e == '\\') tok.push_back('\\');
                    else if (e == '"') tok.push_back('"');
                    else if (e == 'x' && i + 3 < src.size()) {
                        const std::string hex(src.substr(i + 2, 2));
                        char* endp = nullptr;
                        const long v = std::strtol(hex.c_str(), &endp, 16);
                        if (endp != hex.c_str()) tok.push_back(static_cast<char>(v));
                        i += 2;
                    } else tok.push_back(e);
                    i += 2;
                } else {
                    tok.push_back(src[i]);
                    ++i;
                }
            }
            ++i;  // closing quote
            if (!tok.empty() && tok.size() <= 24 &&
                std::find(tokens.begin(), tokens.end(), tok) == tokens.end() &&
                tokens.size() < 32) {
                tokens.push_back(tok);
            }
        } else if (c == '\'') {
            ++i;
            while (i < src.size() && src[i] != '\'') {
                if (src[i] == '\\') ++i;
                ++i;
            }
            ++i;
        } else {
            ++i;
        }
    }
    return tokens;
}

/* ------------------------------------------------------------------ */
/* Generated runner                                                    */
/* ------------------------------------------------------------------ */

const char* kRunner = R"RUN(// Generated by cyber::metrology::run_coevo_fuzz_round (Plan 31 W15).
// The harness defines:  extern "C" int fuzz_target(const uint8_t*, size_t);
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <string>
#include <vector>
#include <sched.h>
#include <signal.h>
#include <spawn.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

extern char** environ;

extern "C" int fuzz_target(const uint8_t* data, size_t size);

namespace {

constexpr size_t kEdgeMapSize = 1u << 16;
constexpr size_t kMaxCmp = 128;

struct Shared {
    uint8_t edges[kEdgeMapSize];
    uint32_t cmp_count;
    uint64_t cmp_a[kMaxCmp];
    uint64_t cmp_b[kMaxCmp];
    uint8_t cmp_size[kMaxCmp];
    /* Persistent-worker control block (one fork per crash, not per exec). */
    uint32_t go;
    uint32_t done;
    uint32_t exit_code;
    uint32_t input_len;
    uint8_t input[4096];
};

Shared* g_shared = nullptr;
int g_shared_fd = -1;
uint32_t g_prev_edge = 0;
pid_t g_worker = -1;
pid_t g_parent = -1;

/* Short sleep used while waiting on the other side of the shared flags.  The
 * handshake is a spin, but a bounded one: it must not burn a core. */
void backoff() {
    timespec ts{};
    ts.tv_nsec = 20 * 1000;  // 20 us
    nanosleep(&ts, nullptr);
}

uint64_t g_rng = 1;
uint64_t next_rand() {
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 7;
    g_rng ^= g_rng << 17;
    return g_rng;
}

void record_cmp(uint64_t a, uint64_t b, uint8_t size) {
    if (g_shared == nullptr || size == 0 || size > 8 || a == b) return;
    const uint32_t n = g_shared->cmp_count;
    if (n >= kMaxCmp) return;
    for (uint32_t i = 0; i < n; ++i) {
        if (g_shared->cmp_size[i] == size && g_shared->cmp_a[i] == a && g_shared->cmp_b[i] == b) return;
    }
    g_shared->cmp_a[n] = a;
    g_shared->cmp_b[n] = b;
    g_shared->cmp_size[n] = size;
    g_shared->cmp_count = n + 1;
}

const char* const kDict[] = {@@DICT_ENTRIES@@};
const size_t kDictLen[] = {@@DICT_LENS@@};
const size_t kDictCount = @@DICT_COUNT@@;

struct CmpVal {
    uint64_t value;  // the wanted constant
    uint64_t other;  // the value actually observed in the input
    uint8_t size;
};
std::vector<CmpVal> g_cmp_vals;

bool occurs_in(const std::vector<uint8_t>& buf, uint64_t v, uint8_t size) {
    if (size == 0 || size > 8) return false;
    uint8_t pat[8];
    for (uint8_t i = 0; i < size; ++i) pat[i] = static_cast<uint8_t>((v >> (8 * i)) & 0xff);
    for (size_t at = 0; at + size <= buf.size(); ++at) {
        if (std::memcmp(&buf[at], pat, size) == 0) return true;
    }
    return false;
}

/* Only keep comparisons whose observed operand is actually present in the
 * input (or is its length).  This filters the sanitizer's own bookkeeping
 * comparisons (shadow offsets, stack-frame magic) out of the value dictionary,
 * which would otherwise drown the target's constants. */
void absorb_cmp(const std::vector<uint8_t>& input) {
    for (uint32_t i = 0; i < g_shared->cmp_count; ++i) {
        const uint64_t a = g_shared->cmp_a[i];
        const uint64_t b = g_shared->cmp_b[i];
        const uint8_t size = g_shared->cmp_size[i];
        const uint64_t pairs[2][2] = {{a, b}, {b, a}};
        for (const auto& pr : pairs) {
            if (pr[0] <= 1) continue;
            const bool data_cmp =
                occurs_in(input, pr[1], size) || (size >= 4 && pr[1] == input.size());
            if (!data_cmp) continue;
            bool seen = false;
            for (const CmpVal& c : g_cmp_vals) {
                if (c.value == pr[0] && c.other == pr[1] && c.size == size) {
                    seen = true;
                    break;
                }
            }
            if (!seen && g_cmp_vals.size() < 256) g_cmp_vals.push_back({pr[0], pr[1], size});
        }
    }
}

/* Redqueen-lite: if the observed operand occurs in the input, replace it with
 * the wanted constant in place; otherwise write the constant at a plausible
 * offset. */
void apply_cmp(std::vector<uint8_t>& buf, const CmpVal& c) {
    if (c.size > 0 && c.size <= 8) {
        uint8_t pat[8];
        uint8_t want[8];
        for (uint8_t i = 0; i < c.size; ++i) {
            pat[i] = static_cast<uint8_t>((c.other >> (8 * i)) & 0xff);
            want[i] = static_cast<uint8_t>((c.value >> (8 * i)) & 0xff);
        }
        for (size_t at = 0; at + c.size <= buf.size(); ++at) {
            if (std::memcmp(&buf[at], pat, c.size) != 0) continue;
            for (uint8_t i = 0; i < c.size; ++i) buf[at + i] = want[i];
            return;
        }
    }
    const uint64_t pick = next_rand() % 5;
    size_t off = 0;
    if (pick < 4) off = static_cast<size_t>(pick);
    else off = buf.empty() ? 0 : static_cast<size_t>(next_rand() % (buf.size() + 1));
    if (off > buf.size()) off = 0;
    for (uint8_t i = 0; i < c.size; ++i) {
        const uint8_t byte = static_cast<uint8_t>((c.value >> (8 * i)) & 0xff);
        if (off + i < buf.size()) buf[off + i] = byte;
        else buf.push_back(byte);
    }
}

void mutate(std::vector<uint8_t>& buf, const std::vector<std::vector<uint8_t>>& corpus) {
    const int rounds = 1 + static_cast<int>(next_rand() % 4);
    for (int r = 0; r < rounds; ++r) {
        if (buf.empty()) {
            buf.push_back(static_cast<uint8_t>(next_rand()));
            continue;
        }
        const uint64_t op = next_rand() % 10;
        if (op == 0) {
            buf[next_rand() % buf.size()] ^= static_cast<uint8_t>(1u << (next_rand() % 8));
        } else if (op == 1) {
            buf[next_rand() % buf.size()] = static_cast<uint8_t>(next_rand());
        } else if (op == 2) {
            uint8_t& b = buf[next_rand() % buf.size()];
            b = static_cast<uint8_t>(b + (next_rand() % 2 == 0 ? 1 : 255));
        } else if (op == 3) {
            const size_t i = next_rand() % (buf.size() + 1);
            buf.insert(buf.begin() + static_cast<long>(i), static_cast<uint8_t>(next_rand()));
        } else if (op == 4) {
            const size_t i = next_rand() % buf.size();
            const size_t n = 1 + next_rand() % std::min<size_t>(8, buf.size() - i);
            buf.erase(buf.begin() + static_cast<long>(i), buf.begin() + static_cast<long>(i + n));
        } else if (op == 5) {
            const size_t i = next_rand() % buf.size();
            const size_t n = 1 + next_rand() % std::min<size_t>(8, buf.size() - i);
            buf.insert(buf.begin() + static_cast<long>(i), buf.begin() + static_cast<long>(i),
                       buf.begin() + static_cast<long>(i + n));
        } else if (op == 6) {
            const std::vector<uint8_t>& other = corpus[next_rand() % corpus.size()];
            if (!other.empty()) {
                const size_t cut = next_rand() % (buf.size() + 1);
                const size_t o = next_rand() % other.size();
                const size_t n = 1 + next_rand() % (other.size() - o);
                buf.resize(cut);
                buf.insert(buf.end(), other.begin() + static_cast<long>(o),
                           other.begin() + static_cast<long>(o + n));
            }
        } else if (op == 7) {
            if (kDictCount > 0) {
                const size_t d = next_rand() % kDictCount;
                const size_t i = next_rand() % (buf.size() + 1);
                buf.insert(buf.begin() + static_cast<long>(i), kDict[d], kDict[d] + kDictLen[d]);
            }
        } else if (op == 8) {
            static const uint8_t kInteresting[] = {0x00, 0x01, 0xff, '0', 'a', '|', '\n', ' '};
            buf[next_rand() % buf.size()] = kInteresting[next_rand() % sizeof(kInteresting)];
        } else if (!g_cmp_vals.empty()) {
            apply_cmp(buf, g_cmp_vals[next_rand() % g_cmp_vals.size()]);
        }
        if (buf.size() > 4096) buf.resize(4096);
    }
}

void worker_loop() {
    for (;;) {
        while (__atomic_load_n(&g_shared->go, __ATOMIC_ACQUIRE) == 0) {
            /* The runner is the only owner of this worker.  If it dies (budget
             * timeout, SIGTERM, crash of the host), the worker must not keep
             * spinning forever: it is reparented and exits on the next check. */
            if (getppid() != g_parent) _exit(0);
            backoff();
        }
        __atomic_store_n(&g_shared->go, 0, __ATOMIC_RELAXED);
        std::memset(g_shared->edges, 0, sizeof(g_shared->edges));
        g_shared->cmp_count = 0;
        g_prev_edge = 0;
        const int rc = fuzz_target(g_shared->input, g_shared->input_len);
        g_shared->exit_code = static_cast<uint32_t>(rc & 0xff);
        __atomic_store_n(&g_shared->done, 1, __ATOMIC_RELEASE);
    }
}

/* Zero-trust predicate, inlined: the runner is compiled standalone in the
 * target's scratch tree (only the target's include dirs are on the command
 * line), so it cannot depend on the harness's own headers.  An entry is
 * stripped iff its NAME - the bytes before the first '=' - starts with
 * "SKIP_"; this mirrors cyber::childenv::is_stripped exactly. */
bool is_skip_entry(const char* entry) {
    if (entry == nullptr) return false;
    size_t i = 0;
    while (entry[i] != '\0' && entry[i] != '=') ++i;
    return i >= 5 && std::strncmp(entry, "SKIP_", 5) == 0;
}

/* One execution.  A persistent worker runs the target in a loop; only a
 * crash costs a fork.  A crashed worker is reaped and respawned next time. */
int run_one(const std::vector<uint8_t>& input) {
    if (g_worker <= 0) {
        __atomic_store_n(&g_shared->go, 0, __ATOMIC_RELAXED);
        __atomic_store_n(&g_shared->done, 0, __ATOMIC_RELAXED);
        g_parent = getpid();
        /* Re-exec a persistent worker instead of forking: the shared control
         * block is an inherited memfd, so the child sees the same mapping. */
        const std::string fd_env = "CYBER_FUZZ_WORKER_FD=" + std::to_string(g_shared_fd);
        std::vector<char*> envp;
        for (char** e = environ; e != nullptr && *e != nullptr; ++e) {
            if (std::strncmp(*e, "CYBER_FUZZ_WORKER_FD=", 20) == 0) continue;
            /* Zero-trust: the worker never inherits a SKIP_* escape hatch. */
            if (is_skip_entry(*e)) continue;
            envp.push_back(*e);
        }
        envp.push_back(const_cast<char*>(fd_env.c_str()));
        envp.push_back(nullptr);
        char* worker_argv[] = { const_cast<char*>("/proc/self/exe"), nullptr };
        pid_t pid = -1;
        const int spawn_rc = ::posix_spawn(&pid, "/proc/self/exe", nullptr, nullptr,
                                          worker_argv, envp.data());
        if (spawn_rc != 0) return 0;
        g_worker = pid;
    }
    const size_t n = input.size() > sizeof(g_shared->input) ? sizeof(g_shared->input) : input.size();
    std::memcpy(g_shared->input, input.data(), n);
    g_shared->input_len = static_cast<uint32_t>(n);
    g_shared->exit_code = 0;
    __atomic_store_n(&g_shared->done, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_shared->go, 1, __ATOMIC_RELEASE);
    for (;;) {
        if (__atomic_load_n(&g_shared->done, __ATOMIC_ACQUIRE) == 1) {
            const int code = static_cast<int>(g_shared->exit_code);
            return code << 8;  // the WIFEXITED encoding class_of() expects
        }
        int status = 0;
        const pid_t r = waitpid(g_worker, &status, WNOHANG);
        if (r == g_worker) {
            g_worker = -1;
            return status;
        }
        backoff();
    }
}

std::string class_of(int status, int& raw) {
    if (WIFSIGNALED(status)) {
        const int sig = WTERMSIG(status);
        raw = 128 + sig;
        return "signal:" + std::to_string(sig);
    }
    const int code = WEXITSTATUS(status);
    raw = code;
    if (code == 0) return "ok";
    if (code == 99) return "asan";
    if (code == 98) return "ubsan";
    return "property:" + std::to_string(code);
}

std::string key_of(const std::string& cls) {
    if (cls == "ok") return "ok";
    if (cls == "asan" || cls == "ubsan" || cls.rfind("signal:", 0) == 0) return "memory";
    return cls;
}

uint64_t now_ms() {
    timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000u + static_cast<uint64_t>(ts.tv_nsec) / 1000000u;
}

} // namespace

extern "C" void __sanitizer_cov_trace_pc() {
    if (g_shared == nullptr) return;
    /* The offset from this function is ASLR-invariant, so the edge map is
     * identical across runs. */
    static const uintptr_t base = reinterpret_cast<uintptr_t>(&__sanitizer_cov_trace_pc);
    const uintptr_t pc = reinterpret_cast<uintptr_t>(__builtin_return_address(0)) - base;
    const uint32_t cur = static_cast<uint32_t>((pc >> 4) ^ (pc << 8));
    g_shared->edges[(cur ^ g_prev_edge) & (kEdgeMapSize - 1)] = 1;
    g_prev_edge = cur >> 1;
}

extern "C" void __sanitizer_cov_trace_cmp1(uint8_t a, uint8_t b) { record_cmp(a, b, 1); }
extern "C" void __sanitizer_cov_trace_cmp2(uint16_t a, uint16_t b) { record_cmp(a, b, 2); }
extern "C" void __sanitizer_cov_trace_cmp4(uint32_t a, uint32_t b) { record_cmp(a, b, 4); }
extern "C" void __sanitizer_cov_trace_cmp8(uint64_t a, uint64_t b) { record_cmp(a, b, 8); }
extern "C" void __sanitizer_cov_trace_const_cmp1(uint8_t a, uint8_t b) { record_cmp(a, b, 1); }
extern "C" void __sanitizer_cov_trace_const_cmp2(uint16_t a, uint16_t b) { record_cmp(a, b, 2); }
extern "C" void __sanitizer_cov_trace_const_cmp4(uint32_t a, uint32_t b) { record_cmp(a, b, 4); }
extern "C" void __sanitizer_cov_trace_const_cmp8(uint64_t a, uint64_t b) { record_cmp(a, b, 8); }
extern "C" void __sanitizer_cov_trace_switch(uint64_t val, uint64_t* cases) {
    if (cases == nullptr) return;
    const uint64_t n = cases[0];
    const uint64_t bits = cases[1];
    for (uint64_t i = 0; i < n && i < 8; ++i) {
        record_cmp(val, cases[2 + i], static_cast<uint8_t>(bits / 8));
    }
}

int main(int argc, char** argv) {
    /* Persistent-worker mode: run_one re-execs this binary with the shared
     * control block passed as an inherited memfd. */
    if (const char* worker_fd = std::getenv("CYBER_FUZZ_WORKER_FD"); worker_fd != nullptr) {
        const int fd = std::atoi(worker_fd);
        (void)::unsetenv("CYBER_FUZZ_WORKER_FD");
        g_shared = static_cast<Shared*>(mmap(nullptr, sizeof(Shared), PROT_READ | PROT_WRITE,
                                            MAP_SHARED, fd, 0));
        ::close(fd);
        if (g_shared == MAP_FAILED) return 3;
        g_parent = ::getppid();
        worker_loop();
        ::_exit(0);
    }
    if (argc < 6) {
        std::fprintf(stderr, "usage: fuzzer <seed> <budget> <max_ms> <replays> <result> [seeds...]\n");
        return 2;
    }
    g_rng = std::strtoull(argv[1], nullptr, 0);
    if (g_rng == 0) g_rng = 0x9e3779b97f4a7c15ULL;
    const uint64_t budget = std::strtoull(argv[2], nullptr, 0);
    const uint64_t max_ms = std::strtoull(argv[3], nullptr, 0);
    const uint32_t replays = static_cast<uint32_t>(std::strtoul(argv[4], nullptr, 0));
    const char* result_path = argv[5];

    g_shared_fd = ::memfd_create("cyber_fuzz_shared", 0);
    if (g_shared_fd < 0) {
        std::fprintf(stderr, "memfd_create failed\n");
        return 3;
    }
    if (::ftruncate(g_shared_fd, static_cast<off_t>(sizeof(Shared))) != 0) {
        std::fprintf(stderr, "ftruncate failed\n");
        return 3;
    }
    g_shared = static_cast<Shared*>(mmap(nullptr, sizeof(Shared), PROT_READ | PROT_WRITE,
                                        MAP_SHARED, g_shared_fd, 0));
    if (g_shared == MAP_FAILED) {
        std::fprintf(stderr, "mmap failed\n");
        return 3;
    }
    std::memset(g_shared, 0, sizeof(Shared));

    std::vector<std::vector<uint8_t>> corpus;
    corpus.push_back({});
    corpus.push_back({0x00});
    corpus.push_back({0xff});
    corpus.push_back({0x00, 0x00, 0x00, 0x00});
    for (size_t d = 0; d < kDictCount; ++d) {
        corpus.push_back(std::vector<uint8_t>(kDict[d], kDict[d] + kDictLen[d]));
    }
    for (int i = 6; i < argc; ++i) {
        FILE* f = std::fopen(argv[i], "rb");
        if (f == nullptr) continue;
        std::vector<uint8_t> buf;
        int ch = 0;
        while ((ch = std::fgetc(f)) != EOF) buf.push_back(static_cast<uint8_t>(ch));
        std::fclose(f);
        corpus.push_back(std::move(buf));
    }

    std::vector<uint64_t> seen(kEdgeMapSize / 8, 0);
    uint64_t edges = 0;
    uint64_t seeds = 0;
    uint64_t execs = 0;
    uint64_t fuzz_execs = 0;
    bool time_capped = false;

    struct Cx {
        std::vector<uint8_t> bytes;
        std::string cls;
        size_t original = 0;
        uint64_t found_at = 0;
        bool repro = false;
    };
    std::vector<Cx> found;

    const uint64_t start_ms = now_ms();

    auto merge_coverage = [&]() -> uint64_t {
        uint64_t fresh_total = 0;
        const uint64_t* words = reinterpret_cast<const uint64_t*>(g_shared->edges);
        for (size_t w = 0; w < kEdgeMapSize / 8; ++w) {
            const uint64_t fresh = words[w] & ~seen[w];
            if (fresh != 0) {
                fresh_total += static_cast<uint64_t>(__builtin_popcountll(fresh));
                seen[w] |= words[w];
            }
        }
        return fresh_total;
    };

    auto minimize = [&](std::vector<uint8_t> cur, const std::string& key) {
        size_t chunk = cur.size() / 2;
        while (chunk >= 1) {
            bool changed = true;
            while (changed) {
                changed = false;
                for (size_t at = 0; at + chunk <= cur.size();) {
                    std::vector<uint8_t> cand = cur;
                    cand.erase(cand.begin() + static_cast<long>(at),
                               cand.begin() + static_cast<long>(at + chunk));
                    ++execs;
                    int raw = 0;
                    const std::string cls = class_of(run_one(cand), raw);
                    if (!cand.empty() && key_of(cls) == key) {
                        cur = std::move(cand);
                        changed = true;
                    } else {
                        at += chunk;
                    }
                }
            }
            chunk /= 2;
        }
        for (size_t i = 0; i < cur.size(); ++i) {
            if (cur[i] == 0) continue;
            std::vector<uint8_t> cand = cur;
            cand[i] = 0;
            ++execs;
            int raw = 0;
            const std::string cls = class_of(run_one(cand), raw);
            if (key_of(cls) == key) cur = std::move(cand);
        }
        return cur;
    };

    /* One executed input: run it, merge coverage, harvest comparison values.
     * Returns the failure class ("ok" when the harness accepted the input)
     * and reports the number of freshly covered edges through `fresh_out`. */
    auto run_and_merge = [&](const std::vector<uint8_t>& input, uint64_t& fresh_out) {
        ++execs;
        int raw = 0;
        const std::string cls = class_of(run_one(input), raw);
        fresh_out = merge_coverage();
        edges += fresh_out;
        absorb_cmp(input);
        return cls;
    };

    auto add_corpus = [&](const std::vector<uint8_t>& input, std::vector<size_t>& queue) {
        if (corpus.size() < 4096) {
            corpus.push_back(input);
            queue.push_back(corpus.size() - 1);
        } else {
            const size_t at = next_rand() % corpus.size();
            corpus[at] = input;
            queue.push_back(at);
        }
        ++seeds;
    };

    /* Every failing input is delta-shrunk while its failure class holds, then
     * replayed shrink_replays times.  Only the first input per class is kept. */
    auto record_failure = [&](std::vector<uint8_t> input, const std::string& cls) {
        const std::string key = key_of(cls);
        for (const Cx& c : found) {
            if (key_of(c.cls) == key) return;
        }
        const uint64_t found_at = execs;
        const size_t original = input.size();
        std::vector<uint8_t> min = minimize(std::move(input), key);
        int min_raw = 0;
        const std::string min_cls = class_of(run_one(min), min_raw);
        bool repro = key_of(min_cls) == key;
        for (uint32_t r = 0; r < replays && repro; ++r) {
            int rep_raw = 0;
            const std::string rep_cls = class_of(run_one(min), rep_raw);
            if (key_of(rep_cls) != key) repro = false;
        }
        found.push_back(Cx{std::move(min), min_cls, original, found_at, repro});
    };

    /* Work queue: every corpus entry gets a deterministic stage before havoc
     * resumes.  The stage zeroes each byte and applies every recorded
     * comparison whose observed operand occurs in the entry, so a magic-byte
     * ladder and a NUL-truncation bug are climbed without relying on luck. */
    std::vector<size_t> queue;
    for (size_t i = 0; i < corpus.size(); ++i) queue.push_back(i);

    while (fuzz_execs < budget) {
        if ((fuzz_execs & 0xff) == 0 && now_ms() - start_ms > max_ms) {
            time_capped = true;
            break;
        }
        if (!queue.empty()) {
            const size_t idx = queue.back();
            queue.pop_back();
            if (idx >= corpus.size()) continue;
            const std::vector<uint8_t> base = corpus[idx];
            for (size_t off = 0; off < base.size() && off < 64 && fuzz_execs < budget; ++off) {
                if (base[off] == 0) continue;
                std::vector<uint8_t> cand = base;
                cand[off] = 0;
                uint64_t fresh = 0;
                const std::string cls = run_and_merge(cand, fresh);
                ++fuzz_execs;
                if (cls != "ok") record_failure(cand, cls);
                else if (fresh > 0) add_corpus(cand, queue);
            }
            const std::vector<CmpVal> snapshot = g_cmp_vals;
            for (const CmpVal& c : snapshot) {
                if (fuzz_execs >= budget) break;
                if (!occurs_in(base, c.other, c.size) && !(c.size >= 4 && c.other == base.size())) {
                    continue;
                }
                std::vector<uint8_t> cand = base;
                apply_cmp(cand, c);
                if (cand == base) continue;
                uint64_t fresh = 0;
                const std::string cls = run_and_merge(cand, fresh);
                ++fuzz_execs;
                if (cls != "ok") record_failure(cand, cls);
                else if (fresh > 0) add_corpus(cand, queue);
            }
            continue;
        }
        std::vector<uint8_t> input = corpus[next_rand() % corpus.size()];
        mutate(input, corpus);
        uint64_t fresh = 0;
        const std::string cls = run_and_merge(input, fresh);
        ++fuzz_execs;
        if (cls != "ok") record_failure(std::move(input), cls);
        else if (fresh > 0) add_corpus(input, queue);
    }

    /* No persistent worker outlives the round: leaving it behind would spin a
     * core forever and make later runs (and their timing) non-deterministic. */
    if (g_worker > 0) {
        kill(g_worker, SIGKILL);
        waitpid(g_worker, nullptr, 0);
        g_worker = -1;
    }

    FILE* out = std::fopen(result_path, "w");
    if (out == nullptr) return 4;
    std::fprintf(out, "execs %llu\n", static_cast<unsigned long long>(execs));
    std::fprintf(out, "edges %llu\n", static_cast<unsigned long long>(edges));
    std::fprintf(out, "seeds %llu\n", static_cast<unsigned long long>(seeds));
    std::fprintf(out, "corpus %zu\n", corpus.size());
    std::fprintf(out, "time_capped %d\n", time_capped ? 1 : 0);
    for (const Cx& c : found) {
        std::string hex;
        static const char* const kHex = "0123456789abcdef";
        for (uint8_t b : c.bytes) {
            hex.push_back(kHex[b >> 4]);
            hex.push_back(kHex[b & 0x0f]);
        }
        std::fprintf(out, "cx %s %s %zu %llu %d\n", hex.c_str(), c.cls.c_str(), c.original,
                     static_cast<unsigned long long>(c.found_at), c.repro ? 1 : 0);
    }
    std::fclose(out);
    return 0;
}
)RUN";

std::string build_runner(const std::vector<std::string>& tokens) {
    std::string entries;
    std::string lens;
    for (size_t i = 0; i < tokens.size(); ++i) {
        std::string escaped;
        for (char c : tokens[i]) {
            if (c == '\\' || c == '"') escaped.push_back('\\');
            if (c == '\n') {
                escaped += "\\n";
                continue;
            }
            if (c == '\0') {
                escaped += "\\0";
                continue;
            }
            escaped.push_back(c);
        }
        if (i != 0) {
            entries += ", ";
            lens += ", ";
        }
        entries += "\"" + escaped + "\"";
        lens += std::to_string(tokens[i].size());
    }
    std::string out = kRunner;
    out = replace_all(out, "@@DICT_ENTRIES@@", entries);
    out = replace_all(out, "@@DICT_LENS@@", lens);
    out = replace_all(out, "@@DICT_COUNT@@", std::to_string(tokens.size()));
    return out;
}

/* ------------------------------------------------------------------ */
/* Runner result                                                       */
/* ------------------------------------------------------------------ */

struct RunnerCx {
    std::vector<uint8_t> bytes;
    std::string cls;
    size_t original = 0;
    uint64_t found_at = 0;
    bool repro = false;
};

struct RunnerResult {
    uint64_t execs = 0;
    uint64_t edges = 0;
    uint64_t seeds = 0;
    uint64_t corpus = 0;
    bool time_capped = false;
    std::vector<RunnerCx> cxs;
};

bool parse_runner_result(std::string_view text, RunnerResult* out) {
    std::istringstream in{std::string(text)};
    std::string line;
    while (std::getline(in, line)) {
        std::istringstream ls(line);
        std::string tag;
        ls >> tag;
        if (tag == "execs") ls >> out->execs;
        else if (tag == "edges") ls >> out->edges;
        else if (tag == "seeds") ls >> out->seeds;
        else if (tag == "corpus") ls >> out->corpus;
        else if (tag == "time_capped") {
            int v = 0;
            ls >> v;
            out->time_capped = v != 0;
        } else if (tag == "cx") {
            RunnerCx cx;
            std::string hex;
            ls >> hex >> cx.cls >> cx.original >> cx.found_at;
            int repro = 0;
            ls >> repro;
            cx.repro = repro != 0;
            if (!hex_decode(hex, &cx.bytes)) return false;
            out->cxs.push_back(std::move(cx));
        }
    }
    return true;
}

std::string property_name_for(const std::string& cls,
                              const std::vector<std::string>& names) {
    if (cls == "asan" || cls == "ubsan" || cls.rfind("signal:", 0) == 0) return "BoundsNoUb";
    if (cls.rfind("property:", 0) == 0) {
        const long n = std::strtol(cls.c_str() + 9, nullptr, 10);
        if (n >= 1 && static_cast<size_t>(n) <= names.size()) return names[static_cast<size_t>(n - 1)];
    }
    return cls;
}

} // namespace

CoEvoFuzzReceipt run_coevo_fuzz_round(const CoEvoFuzzConfig& config,
                                      const std::filesystem::path& wt_root) {
    CoEvoFuzzReceipt receipt;
    receipt.target_symbol_uid = config.target_symbol_uid;

    auto nodata = [&](const std::string& reason) {
        receipt.verdict = reason;
        receipt.nodata_reason = reason;
        receipt.receipt_sha256 =
            digest("cyber.w15.coevo.v1|nodata=" + reason + "|uid=" + config.target_symbol_uid);
        return receipt;
    };

    if (config.target_symbol_uid.empty()) return nodata("NODATA:missing-target-symbol-uid");
    if (config.harness_cpp.empty()) return nodata("NODATA:missing-harness");
    if (config.u02_calibration_power >= 0.0 &&
        config.u02_calibration_power + 1e-12 < kPropertyOraclePowerFloor) {
        return nodata("NODATA:prop-oracle-not-admitted");
    }
    /* Honesty: a round that is allowed zero executions cannot converge.  A
     * fuzz "pass" with 0 execs is NODATA, never CoEvoConverged. */
    if (config.budget_execs == 0) return nodata("NODATA:zero-exec-budget");

    const std::filesystem::path harness_path =
        std::filesystem::path(config.harness_cpp).is_absolute()
            ? std::filesystem::path(config.harness_cpp)
            : (wt_root / config.harness_cpp);
    const std::string harness_text = read_whole_file(harness_path);
    if (harness_text.empty()) return nodata("NODATA:harness-unreadable");
    receipt.harness_sha256 = digest(harness_text);

    std::string scratch = config.work_dir;
    if (scratch.empty()) {
        const std::filesystem::path preferred = "/tmp/opencode/p31l84_fuzz";
        std::error_code ec;
        std::filesystem::create_directories(preferred, ec);
        scratch = ec ? std::filesystem::temp_directory_path().string() : preferred.string();
    }
    std::string tag;
    for (char c : config.target_symbol_uid) {
        tag.push_back(std::isalnum(static_cast<unsigned char>(c)) ? c : '_');
    }
    if (tag.empty()) tag = "target";
    const std::filesystem::path work =
        std::filesystem::path(scratch) / (tag + "-" + receipt.harness_sha256.substr(0, 8) + "-" +
                                         std::to_string(config.seed));
    std::error_code ec;
    std::filesystem::create_directories(work, ec);
    if (ec) return nodata("NODATA:scratch-unusable");
    receipt.work_dir = work.string();

    const std::vector<std::string> tokens = extract_literal_tokens(harness_text);
    const std::filesystem::path runner_cpp = work / "runner.cpp";
    if (!write_whole_file(runner_cpp, build_runner(tokens))) return nodata("NODATA:runner-write-failed");

    const std::string compiler = config.compiler.empty() ? std::string("g++") : config.compiler;
    const std::string inc = " -I" + shell_quote(wt_root.string()) + " -I" +
                            shell_quote((wt_root / "include").string());
    const std::string san = config.require_asan_ubsan
                                ? " -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer"
                                : "";
    const std::string common = compiler + " -std=c++23 -O1 -g" + inc + san + " " +
                               config.extra_cxxflags;
    const std::filesystem::path harness_obj = work / "harness.o";
    const std::filesystem::path runner_obj = work / "runner.o";
    const std::filesystem::path fuzzer_bin = work / "fuzzer.bin";

    std::string build_log;
    std::string out;
    /* A build failure writes the compiler output to work/build.log and records
     * its path in the receipt: a NODATA:<stage>-failed verdict must stay
     * diagnosable after the scratch dir is all that is left. */
    const std::string build_log_path = (work / "build.log").string();
    auto build_failed = [&](const std::string& reason, const std::string& log) {
        write_whole_file(work / "build.log", log);
        receipt.build_log_path = build_log_path;
        return nodata(reason);
    };
    if (run_capture(common + " -fsanitize-coverage=trace-pc,trace-cmp -c " +
                        shell_quote(harness_path.string()) + " -o " +
                        shell_quote(harness_obj.string()), &out) != 0) {
        return build_failed(config.require_asan_ubsan ? "NODATA:sanitizer-build-failed"
                                                     : "NODATA:harness-compile-failed",
                            out);
    }
    build_log += out;
    if (run_capture(common + " -c " + shell_quote(runner_cpp.string()) + " -o " +
                        shell_quote(runner_obj.string()), &out) != 0) {
        return build_failed("NODATA:runner-compile-failed", build_log + out);
    }
    build_log += out;
    if (run_capture(compiler + san + " " + shell_quote(harness_obj.string()) + " " +
                        shell_quote(runner_obj.string()) + " " + config.extra_ldflags + " -o " +
                        shell_quote(fuzzer_bin.string()), &out) != 0) {
        return build_failed("NODATA:runner-link-failed", build_log + out);
    }
    build_log += out;
    write_whole_file(work / "build.log", build_log);

    /* Seed corpus: sorted explicit files plus every file in corpus_dir. */
    std::vector<std::filesystem::path> seed_files;
    for (const std::string& f : config.extra_seed_files) {
        seed_files.push_back(std::filesystem::path(f).is_absolute() ? std::filesystem::path(f)
                                                                    : (wt_root / f));
    }
    if (!config.corpus_dir.empty()) {
        std::vector<std::filesystem::path> dir_files;
        std::error_code dir_ec;
        for (const auto& entry : std::filesystem::directory_iterator(config.corpus_dir, dir_ec)) {
            if (dir_ec) break;
            if (entry.is_regular_file()) dir_files.push_back(entry.path());
        }
        std::sort(dir_files.begin(), dir_files.end());
        seed_files.insert(seed_files.end(), dir_files.begin(), dir_files.end());
    }

    const std::filesystem::path result_path = work / "result.txt";
    const std::filesystem::path run_log = work / "fuzz.log";
    std::string run_cmd = "timeout " +
                          std::to_string(config.max_time_ms / 1000 + 60) +
                          "s env ASAN_OPTIONS=detect_leaks=0:exitcode=99:abort_on_error=0 "
                          "UBSAN_OPTIONS=halt_on_error=1:exitcode=98:print_stacktrace=0 " +
                          shell_quote(fuzzer_bin.string()) + " " + std::to_string(config.seed) +
                          " " + std::to_string(config.budget_execs) + " " +
                          std::to_string(config.max_time_ms) + " " +
                          std::to_string(config.shrink_replays) + " " +
                          shell_quote(result_path.string());
    for (const auto& sf : seed_files) run_cmd += " " + shell_quote(sf.string());
    run_cmd += " > " + shell_quote(run_log.string()) + " 2>&1";
    const int run_rc = run_capture(run_cmd, nullptr);
    const std::string result_text = read_whole_file(result_path);
    if (result_text.empty()) {
        if (run_rc == 124) return nodata("NODATA:hard-timeout");
        /* A sanitizer runtime reserves a huge shadow address range (ASan
         * ~16 TiB), so a finite RLIMIT_AS (e.g. the sweep's `ulimit -v`) makes
         * the fuzzer abort before main.  That is a named environment conflict,
         * not an anonymous fuzz failure: type it so the caller can retry
         * without the sanitizer instead of guessing. */
        const std::string run_log_text = read_whole_file(run_log);
        if (run_log_text.find("ReserveShadowMemoryRange failed") != std::string::npos ||
            run_log_text.find("Perhaps you're using ulimit -v") != std::string::npos) {
            return nodata("NODATA:asan-unavailable-under-rlimit-as");
        }
        return nodata("NODATA:fuzz-run-failed");
    }
    RunnerResult rr;
    if (!parse_runner_result(result_text, &rr)) return nodata("NODATA:result-parse-failed");

    /* Honesty: no execution (or no instrumented edge) means the target was
     * never exercised.  Report typed NODATA instead of a vacuous convergence. */
    if (rr.execs == 0) return nodata("NODATA:no-executions");
    if (rr.edges == 0) return nodata("NODATA:no-coverage");

    receipt.execs_run = rr.execs;
    receipt.edges_covered = rr.edges;
    receipt.new_corpus_seeds = rr.seeds;
    receipt.corpus_size = rr.corpus;
    receipt.time_capped = rr.time_capped;
    for (const RunnerCx& rc : rr.cxs) {
        ShrunkCounterexample cx;
        cx.bytes = rc.bytes;
        cx.violated_property = property_name_for(rc.cls, config.property_names);
        cx.reproduces_deterministically = rc.repro;
        cx.original_size = rc.original;
        cx.failure_class = rc.cls;
        cx.failure_code = 0;
        if (rc.cls.rfind("property:", 0) == 0) {
            cx.failure_code = static_cast<int>(std::strtol(rc.cls.c_str() + 9, nullptr, 10));
        } else if (rc.cls.rfind("signal:", 0) == 0) {
            cx.failure_code = 128 + static_cast<int>(std::strtol(rc.cls.c_str() + 7, nullptr, 10));
        } else if (rc.cls == "asan") {
            cx.failure_code = 99;
        } else if (rc.cls == "ubsan") {
            cx.failure_code = 98;
        }
        cx.execs_to_find = rc.found_at;
        cx.sha256 = digest(std::string(cx.bytes.begin(), cx.bytes.end()));
        receipt.counterexamples.push_back(std::move(cx));
    }

    /* Promote counterexamples into the persistent corpus. */
    if (!config.corpus_dir.empty()) {
        std::error_code promo_ec;
        std::filesystem::create_directories(config.corpus_dir, promo_ec);
        for (const ShrunkCounterexample& cx : receipt.counterexamples) {
            const std::string name =
                "cx_" + cx.violated_property + "_" + cx.sha256.substr(0, 8) + ".bin";
            write_whole_file(std::filesystem::path(config.corpus_dir) / name,
                             std::string(cx.bytes.begin(), cx.bytes.end()));
        }
    }

    if (!receipt.counterexamples.empty()) {
        receipt.verdict = "RED:fuzz-counterexample";
    } else if (receipt.time_capped) {
        receipt.verdict = "NODATA:time-budget-exhausted";
    } else {
        receipt.verdict = "CoEvoConverged";
    }

    std::string record = "cyber.w15.coevo.v1|uid=" + config.target_symbol_uid +
                         "|harness=" + receipt.harness_sha256 + "|seed=" +
                         std::to_string(config.seed) + "|budget=" +
                         std::to_string(config.budget_execs) + "|execs=" +
                         std::to_string(receipt.execs_run) + "|edges=" +
                         std::to_string(receipt.edges_covered) + "|seeds=" +
                         std::to_string(receipt.new_corpus_seeds) + "|corpus=" +
                         std::to_string(receipt.corpus_size) + "|capped=" +
                         (receipt.time_capped ? "1" : "0") + "|";
    for (const ShrunkCounterexample& cx : receipt.counterexamples) {
        record += cx.failure_class + ":" + hex_encode(cx.bytes) + ":" +
                  (cx.reproduces_deterministically ? "1" : "0") + ";";
    }
    receipt.receipt_sha256 = digest(record);
    return receipt;
}

} // namespace cyber::metrology
