/* ThreadSanitizer harness for the LM Studio residency registry and shared
 * dwell state.
 *
 * Why this exists: the process-wide ResidencyRegistry (mutex + map of
 * owner tokens) and the shared 120 s dwell map were added so that
 * unload_resident_model() sees locks held by OTHER in-process LmStudioClient
 * instances.  That was asserted by construction, not measured under a race
 * detector.  This file measures it.
 *
 * It is opt-in: it is NOT part of TEST_BINS.  Build/run it through
 *   make BUILD_DIR=build/pB42 test-lmstudio-tsan
 * which recursively builds the library and this binary with -fsanitize=thread.
 *
 * The workload is bounded by fixed iteration counts (no wall-clock
 * assertions), and every invariant is checked after the worker threads join:
 *   A. same-path GpuVramLock churn   -> registry balances back to 0 owners
 *   B. distinct-path + path churn    -> no leaked map entries
 *   C. acquire_if_unowned exclusivity-> never two owners in the critical section
 *   D. concurrent unload + mock HTTP -> only OK / ELOCK_BUSY, registry drains
 *   E. shared dwell hammer           -> map + atomic file replace stay coherent
 *
 * A GpuVramLock object is single-thread-owned by contract (like a std::vector);
 * every thread constructs its own.  Only the process-wide registry and dwell
 * state are shared, and those are the things under test.
 */

#include "cyber/lmstudio.hpp"

#include "scratch_root.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

namespace fs = std::filesystem;
using cyber::fleet::GpuVramLock;
using cyber::fleet::LmStudioClient;
using cyber::fleet::LmStudioConfig;
using cyber::fleet::LmStudioStatus;
using cyber::fleet::read_shared_dwell_ns;
using cyber::fleet::write_shared_dwell_ns;

std::atomic<int> g_fail{0};
std::mutex       g_log_mutex;
std::vector<std::string> g_log;

void fail(int line, const std::string& what) {
    g_fail.fetch_add(1, std::memory_order_relaxed);
    std::lock_guard<std::mutex> lk(g_log_mutex);
    g_log.push_back("FAIL line " + std::to_string(line) + ": " + what);
}

#define CHECK(cond)                                     \
    do {                                                \
        if (!(cond)) fail(__LINE__, #cond);              \
    } while (0)

fs::path scratch_dir() {
    static test_support::ScratchRoot root;
    return root.path();
}

/* Minimal LM Studio stand-in.  Single accept loop, state behind a mutex, so
 * the harness itself contributes no races of its own.  An empty resident set
 * makes unload_resident_model() do exactly one GET and return OK. */
class MockLmStudioServer {
public:
    ~MockLmStudioServer() { stop(); }

    bool start() {
        listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        if (listen_fd_ < 0) return false;
        int opt = 1;
        ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(0);
        ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
        if (::bind(listen_fd_, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) < 0) {
            return false;
        }
        socklen_t len = sizeof(addr);
        if (::getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&addr), &len) < 0) return false;
        port_ = ntohs(addr.sin_port);
        if (::listen(listen_fd_, 16) < 0) return false;
        running_.store(true);
        thread_ = std::thread([this] { serve(); });
        return true;
    }

    void stop() {
        if (!running_.exchange(false)) return;
        if (thread_.joinable()) thread_.join();
        if (listen_fd_ >= 0) {
            ::close(listen_fd_);
            listen_fd_ = -1;
        }
    }

    std::string base_url() const {
        return "http://127.0.0.1:" + std::to_string(port_) + "/v1";
    }

    size_t connections() const { return accepts_.load(); }

private:
    void serve() {
        while (running_.load()) {
            pollfd p{listen_fd_, POLLIN, 0};
            if (::poll(&p, 1, 50) <= 0) continue;
            const int fd = ::accept(listen_fd_, nullptr, nullptr);
            if (fd < 0) continue;
            accepts_.fetch_add(1);
            handle(fd);
            ::close(fd);
        }
    }

    void handle(int fd) {
        std::string raw;
        char        buf[4096];
        size_t      hdr_end = std::string::npos;
        for (;;) {
            const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
            if (n <= 0) break;
            raw.append(buf, static_cast<size_t>(n));
            if (hdr_end == std::string::npos) hdr_end = raw.find("\r\n\r\n");
            if (hdr_end != std::string::npos) break; // GET-only in this mock
        }
        if (hdr_end == std::string::npos) return;

        std::string method;
        std::string path;
        {
            std::istringstream line(raw.substr(0, hdr_end));
            line >> method >> path;
        }

        const std::string payload = "{\"data\":[]}";
        std::ostringstream resp;
        resp << "HTTP/1.1 200 OK\r\n"
             << "Content-Type: application/json\r\n"
             << "Content-Length: " << payload.size() << "\r\n"
             << "Connection: close\r\n\r\n"
             << payload;
        const std::string out = resp.str();
        size_t            sent = 0;
        while (sent < out.size()) {
            const ssize_t n = ::send(fd, out.data() + sent, out.size() - sent, MSG_NOSIGNAL);
            if (n <= 0) break;
            sent += static_cast<size_t>(n);
        }
    }

    int               listen_fd_ = -1;
    uint16_t          port_      = 0;
    std::atomic<bool> running_{false};
    std::atomic<size_t> accepts_{0};
    std::thread       thread_;
};

constexpr int kThreads     = 8;
constexpr int kLockIters   = 600;
constexpr int kPathIters   = 200;
constexpr int kClaimIters  = 2000;
constexpr int kUnloadIters = 25;
constexpr int kDwellIters  = 400;

/* A. Every thread hammers ONE shared lock path with its own lock objects.
 * Plain acquire()/release() must leave the registry balanced. */
void test_same_path_churn(const fs::path& dir) {
    const std::string path = (dir / "shared.lock").string();
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([path, t] {
            for (int i = 0; i < kLockIters; ++i) {
                GpuVramLock lk(path);
                std::string err;
                if (!lk.acquire(false, &err)) {
                    fail(__LINE__, "acquire failed: " + err);
                    continue;
                }
                /* Nested lock on the same path: also a distinct owner token. */
                GpuVramLock nested(path);
                (void)nested.acquire(false);
                nested.release();
                lk.release();
                (void)t;
            }
        });
    }
    for (auto& th : threads) th.join();

    GpuVramLock probe(path);
    (void)probe.acquire(false);
    probe.release();
    /* A leaked owner would make the unload path refuse forever. */
    LmStudioConfig cfg;
    cfg.vram_lock_path = path;
    LmStudioClient client(cfg);
    const auto res = client.unload_resident_model("tsan:balanced", path, 22, 55.0);
    CHECK(res.status != LmStudioStatus::ELOCK_BUSY);
}

/* B. Many distinct paths, created and destroyed while other threads do the
 * same, catches map insert/erase races and key lifetime bugs. */
void test_path_churn(const fs::path& dir) {
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([dir, t] {
            for (int i = 0; i < kPathIters; ++i) {
                const std::string path =
                    (dir / ("churn_" + std::to_string(t) + "_" +
                            std::to_string(i % 16) + ".lock")).string();
                GpuVramLock lk(path);
                if (!lk.acquire(false)) fail(__LINE__, "path-churn acquire failed");
                lk.release();
            }
        });
    }
    for (auto& th : threads) th.join();
}

/* C. acquire_if_unowned is the atomic check-and-claim.  Two owners on the same
 * path at once would mean the claim is not exclusive. */
void test_claim_exclusivity(const fs::path& dir) {
    const std::string path = (dir / "claim.lock").string();
    std::atomic<bool> in_critical{false};
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([path, &in_critical] {
            for (int i = 0; i < kClaimIters; ++i) {
                GpuVramLock lk(path);
                if (!lk.acquire_if_unowned(false)) continue; // busy: expected
                if (in_critical.exchange(true)) {
                    fail(__LINE__, "two owners inside acquire_if_unowned");
                }
                /* Touch shared-but-guarded work while holding the claim. */
                (void)read_shared_dwell_ns("", path);
                in_critical.store(false);
                lk.release();
            }
        });
    }
    for (auto& th : threads) th.join();
    CHECK(!in_critical.load());
}

/* D. Concurrent unload_resident_model() on separate client instances, each
 * with its own lock path, against the mock transport.  The registry must
 * either grant the lock (OK) or refuse it (ELOCK_BUSY) - never anything else -
 * and must drain back to empty. */
void test_concurrent_unload(const fs::path& dir, MockLmStudioServer& srv) {
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([dir, &srv, t] {
            LmStudioConfig cfg;
            cfg.base_url = srv.base_url();
            cfg.vram_lock_path = (dir / ("unload_" + std::to_string(t) + ".lock")).string();
            cfg.dwell_state_path = (dir / "dwell_unload.json").string();
            LmStudioClient client(cfg);
            for (int i = 0; i < kUnloadIters; ++i) {
                const auto res = client.unload_resident_model(
                    "tsan:unload", cfg.vram_lock_path, 22, 55.0);
                if (res.status != LmStudioStatus::OK &&
                    res.status != LmStudioStatus::ELOCK_BUSY) {
                    fail(__LINE__, "unexpected unload status: " + res.diagnostic);
                }
                if (res.status == LmStudioStatus::OK && !res.residency_verified_empty) {
                    fail(__LINE__, "OK unload without verified-empty");
                }
            }
            /* No lock may outlive the client. */
            const auto after = client.unload_resident_model(
                "tsan:after", cfg.vram_lock_path, 22, 55.0);
            if (after.status == LmStudioStatus::ELOCK_BUSY) {
                fail(__LINE__, "registry leaked an owner after unload threads");
            }
        });
    }
    for (auto& th : threads) th.join();
    CHECK(srv.connections() > 0);
}

/* E. Shared dwell state: same key and distinct keys, with and without a
 * persisted file.  Reads must always be >= what this thread wrote (the map is
 * authoritative in-process), and writes must never observe a torn value. */
void test_dwell_hammer(const fs::path& dir) {
    const std::string dwell_path = (dir / "dwell_shared.json").string();
    const std::string shared_key = (dir / "shared.lock").string();
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([dwell_path, shared_key, t, dir] {
            const std::string own_key =
                (dir / ("own_" + std::to_string(t) + ".lock")).string();
            /* Half the threads persist, half stay in-memory. */
            const std::string path = (t % 2 == 0) ? dwell_path : std::string();
            for (int i = 0; i < kDwellIters; ++i) {
                const uint64_t stamp =
                    1'000'000 + static_cast<uint64_t>(t) * 100'000 + static_cast<uint64_t>(i);
                (void)write_shared_dwell_ns(path, own_key, stamp);
                (void)write_shared_dwell_ns(path, shared_key, stamp);
                const uint64_t own = read_shared_dwell_ns(path, own_key);
                const uint64_t shared = read_shared_dwell_ns(path, shared_key);
                if (own < stamp) fail(__LINE__, "dwell read lost this thread's write");
                if (shared == 0) fail(__LINE__, "dwell shared key never observed");
            }
        });
    }
    for (auto& th : threads) th.join();

    /* Post-join the in-process map is authoritative: every key this run wrote
     * must still be readable.  (The persisted file is a best-effort mirror;
     * concurrent read-modify-write across threads can lose entries, which is
     * documented behaviour, so its byte content is not asserted here.) */
    CHECK(read_shared_dwell_ns(dwell_path, shared_key) > 0);
    for (int t = 0; t < kThreads; ++t) {
        const std::string own_key =
            (dir / ("own_" + std::to_string(t) + ".lock")).string();
        CHECK(read_shared_dwell_ns(dwell_path, own_key) > 0);
    }
}

} // namespace

int main() {
    const fs::path dir = scratch_dir();

    MockLmStudioServer srv;
    if (!srv.start()) {
        std::cerr << "mock server failed to start\n";
        return 2;
    }

    test_same_path_churn(dir);
    test_path_churn(dir);
    test_claim_exclusivity(dir);
    test_concurrent_unload(dir, srv);
    test_dwell_hammer(dir);

    srv.stop();

    {
        std::lock_guard<std::mutex> lk(g_log_mutex);
        for (const auto& line : g_log) std::cerr << line << "\n";
    }
    if (g_fail.load() != 0) {
        std::cerr << "\n" << g_fail.load() << " lmstudio TSan check(s) failed\n";
        return 1;
    }
    std::cout << "\nALL LMSTUDIO TSAN STRESS CHECKS PASSED\n";
    return 0;
}
