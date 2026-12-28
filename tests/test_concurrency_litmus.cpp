// tests/test_concurrency_litmus.cpp - Plan 30 U15 (6.15 / 8.1 Lane L0.5).
//
// Proofs:
//   1. 10M-op 2-thread SPSC acquire/release litmus through the SHIPPED ring:
//      the producer pushes 10,000,000 CyberTelemetryFrame values with the real
//      cyber_ring_push() and the consumer drains them with the real
//      cyber_ring_pop_batch(). Every consumed frame must be seen exactly once,
//      in order, with lamport_seq strictly monotonic 1..10M, every 64-byte field
//      agreeing with that sequence number (no torn frame), and a valid CRC32C.
//      Runs in both debug and release builds; wall time is reported.
//   2. Cache-line separation of the ring's head/tail: offsetof assertions prove
//      the producer-written head and consumer-written tail never share a line.
//   3. cyber::sync::TrackedMutex lock-order graph (debug only, NDEBUG unset):
//      - negative control: a deliberate AB-BA inversion must abort on run 1 with
//        exactly RED:lock-order-inversion (run in a forked child, stderr captured);
//      - positive control: consistent A->B nesting must NOT fire.
//   4. Release overhead: with NDEBUG, TrackedMutex is a std::mutex pass-through;
//      static_asserts prove identical size/alignment and the detector controls are
//      honestly reported as not-run, never as passed.
//
// TSan: run this binary built with -fsanitize=thread (make test-tsan) under
// `setarch -R` for 0 reported races.

#include "cyber/core.hpp"
#include "cyber/harness_abi.h"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#ifndef NDEBUG
#include <barrier>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "scratch_root.hpp"

// CW_30_39 violating fixture: the AB-BA inversion and its matched control live
// in tests/fixtures/abba_lock_inversion_neg_ctrl.cpp and are compiled into this
// binary (the fixture has no main of its own).
#include "fixtures/abba_lock_inversion_neg_ctrl.cpp"
#endif

namespace {

test_support::ScratchRoot g_scratch;

int g_failures = 0;

void check(bool cond, const char* what) {
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", what);
        ++g_failures;
    }
}

// ---------------------------------------------------------------------------
// 0. Cache-line separation of the shipped ring (layout is a compile-time fact).
// ---------------------------------------------------------------------------
static_assert(sizeof(CyberTelemetryFrame) == 64, "telemetry frame must be one cache line");
static_assert(alignof(CyberSpscRing) == 64, "ring must be cache-line aligned");
static_assert(offsetof(CyberSpscRing, head) == 0, "head must start the first cache line");
static_assert(offsetof(CyberSpscRing, tail) == 64,
              "head and tail must live on different cache lines (no false sharing)");
static_assert(offsetof(CyberSpscRing, slots) == 128,
              "slots must start after the two cursor cache lines");

// ---------------------------------------------------------------------------
// 1. 10M-op SPSC acquire/release litmus through the real ring ABI.
// ---------------------------------------------------------------------------
constexpr uint64_t kSpscOps = 10'000'000ULL;

// Every field is a deterministic function of the sequence number, so a frame
// assembled from two different pushes (torn) cannot pass verification.
void fill_frame(CyberTelemetryFrame& f, uint64_t seq) noexcept {
    std::memset(&f, 0, sizeof f);
    f.lamport_seq = seq;
    f.ts_ns = seq * 1'000u;
    f.event_kind = CYBER_EVT_PHASE;
    f.source_cid = 1;
    f.target_cid = 2;
    f.flags = 0;
    f.metric_q16 = -static_cast<int64_t>(seq);
    f.payload_offset = seq * 8u;
    f.payload_len = 8;
    f.crc32c = 0; // cyber_ring_push() seals it with the hardware CRC32C
}

enum class FrameVerdict { ok, torn, order, crc };

FrameVerdict verify_frame(const CyberTelemetryFrame& f, uint64_t expected) noexcept {
    if (f.lamport_seq != expected) return FrameVerdict::order;
    if (f.ts_ns != expected * 1'000u || f.metric_q16 != -static_cast<int64_t>(expected) ||
        f.payload_offset != expected * 8u || f.payload_len != 8u ||
        f.event_kind != CYBER_EVT_PHASE || f.source_cid != 1 || f.target_cid != 2) {
        return FrameVerdict::torn;
    }
    const uint32_t want_crc =
        cyber::core::crc32c_hw(&f, offsetof(CyberTelemetryFrame, crc32c), 0u);
    if (f.crc32c != want_crc) return FrameVerdict::crc;
    return FrameVerdict::ok;
}

void run_spsc_10m() {
    CyberSpscRing ring{}; // 64-byte aligned; head and tail on separate lines
    uint64_t produced = 0;
    int      push_errors = 0;
    uint64_t torn = 0;
    uint64_t out_of_order = 0;
    uint64_t bad_crc = 0;

    const auto t0 = std::chrono::steady_clock::now();
    std::thread producer([&] {
        for (uint64_t i = 1; i <= kSpscOps; ++i) {
            CyberTelemetryFrame frame;
            fill_frame(frame, i);
            int32_t rc = 0;
            while ((rc = cyber_ring_push(&ring, &frame)) == -2) {
                std::this_thread::yield(); // ring full: back-pressure, never drop
            }
            if (rc != 0) { // -1 is an invalid argument, never expected here
                ++push_errors;
                return;
            }
            ++produced;
        }
    });
    std::thread consumer([&] {
        CyberTelemetryFrame batch[CYBER_SPSC_RING_SLOTS];
        uint64_t expected = 1;
        uint64_t last_seq = 0;
        while (expected <= kSpscOps) {
            const int32_t n = cyber_ring_pop_batch(&ring, batch, CYBER_SPSC_RING_SLOTS);
            for (int32_t i = 0; i < n; ++i) {
                const CyberTelemetryFrame& f = batch[static_cast<size_t>(i)];
                if (f.lamport_seq <= last_seq) ++out_of_order; // strict monotonicity
                last_seq = f.lamport_seq;
                switch (verify_frame(f, expected)) {
                    case FrameVerdict::torn: ++torn; break;
                    case FrameVerdict::order: ++out_of_order; break;
                    case FrameVerdict::crc: ++bad_crc; break;
                    case FrameVerdict::ok: break;
                }
                ++expected;
            }
            if (n == 0) std::this_thread::yield();
        }
    });
    producer.join();
    consumer.join();
    const auto t1 = std::chrono::steady_clock::now();
    const double seconds = std::chrono::duration<double>(t1 - t0).count();

    CyberTelemetryFrame drained{};
    const int32_t leftover = cyber_ring_pop_batch(&ring, &drained, 1);

    check(produced == kSpscOps, "SPSC producer pushed all 10M frames");
    check(push_errors == 0, "SPSC producer saw no cyber_ring_push errors");
    check(torn == 0, "SPSC zero torn frames (every field agrees with lamport_seq)");
    check(out_of_order == 0, "SPSC lamport_seq strictly monotonic 1..10M (no loss/duplication)");
    check(bad_crc == 0, "SPSC every consumed frame has a valid CRC32C");
    check(leftover == 0, "SPSC ring is empty after 10M consumed frames");
    std::printf("SPSC_10M frames=%llu seconds=%.3f Mframes_per_s=%.2f\n",
                static_cast<unsigned long long>(produced), seconds,
                seconds > 0.0 ? static_cast<double>(produced) / seconds / 1e6 : 0.0);
}

// ---------------------------------------------------------------------------
// 2. TrackedMutex lock-order controls (debug builds only)
// ---------------------------------------------------------------------------
#ifdef NDEBUG
// Release proof of zero tracking overhead: same size and alignment as std::mutex.
static_assert(sizeof(cyber::sync::TrackedMutex) == sizeof(std::mutex),
              "release TrackedMutex must add zero bytes over std::mutex");
static_assert(alignof(cyber::sync::TrackedMutex) == alignof(std::mutex),
              "release TrackedMutex must not change std::mutex alignment");
#else
// Debug proof that tracking state actually exists in the type.
static_assert(sizeof(cyber::sync::TrackedMutex) > sizeof(std::mutex),
              "debug TrackedMutex must carry lock-order tracking state");

struct ChildResult {
    bool aborted = false;
    bool timed_out = false;
    std::string stderr_text;
};

// CPU time (utime+stime, clock ticks) of a live child, or -1 when unreadable.
// /proc/<pid>/stat fields after the comm field: state is field 3, utime is 14
// and stime is 15, i.e. indices 11 and 12 after the closing ')'.
long long child_cpu_ticks(pid_t pid) {
    char path[64];
    std::snprintf(path, sizeof path, "/proc/%d/stat", static_cast<int>(pid));
    FILE* f = std::fopen(path, "r");
    if (f == nullptr) return -1;
    char buf[1024];
    const size_t n = std::fread(buf, 1, sizeof buf - 1, f);
    std::fclose(f);
    if (n == 0) return -1;
    buf[n] = '\0';
    const char* rp = std::strrchr(buf, ')');
    if (rp == nullptr) return -1;
    long long values[13];
    int       got = 0;
    const char* p = rp + 1;
    while (got < 13 && *p != '\0') {
        while (*p == ' ') ++p;
        if (*p == '\0') break;
        char* end = nullptr;
        const long long v = std::strtoll(p, &end, 10);
        if (end == p) { ++p; continue; }
        values[got++] = v;
        p = end;
    }
    if (got < 13) return -1;
    return values[11] + values[12];
}

// Fork a child, capture its stderr, and require that fn() aborts it. A missed
// inversion deadlocks: the child then stops consuming CPU, so the watchdog is
// progress-based rather than a fixed wall clock. TSan instrumentation makes a
// live child tens of times slower but it keeps burning CPU, so it is never
// mistaken for a deadlock; a real AB-BA deadlock stops both threads and is
// killed after the stall window. The absolute wall cap is a second, finite
// backstop. Both windows are longer under TSan only because its threads start
// and abort more slowly - the deadlock verdict itself is unchanged.
template <typename Fn>
ChildResult run_child_expecting_abort(Fn&& fn) {
    const std::string litmus_dir = (g_scratch / "l0_5").string();
    (void)::mkdir(litmus_dir.c_str(), 0700); // EEXIST is fine
    std::string tmpl = litmus_dir + "/abba_stderr_XXXXXX";
    std::vector<char> path(tmpl.begin(), tmpl.end());
    path.push_back('\0');
    const int fd = ::mkstemp(path.data());
    ChildResult result;
    if (fd < 0) {
        result.stderr_text = "mkstemp failed";
        return result;
    }
    std::fflush(nullptr);
    const pid_t pid = ::fork();
    if (pid == 0) {
        if (::dup2(fd, STDERR_FILENO) < 0) std::_Exit(97);
        ::close(fd);
        fn();
        std::_Exit(0); // the detector must have fired before this point
    }
    ::close(fd);
    if (pid < 0) {
        ::unlink(path.data());
        result.stderr_text = "fork failed";
        return result;
    }
#if defined(__SANITIZE_THREAD__)
    constexpr bool kTsan = true;
#elif defined(__has_feature)
    constexpr bool kTsan = __has_feature(thread_sanitizer);
#else
    constexpr bool kTsan = false;
#endif
    /* A deadlocked child makes no CPU progress; a TSan-slow child keeps
     * making it. The stall window is the deadlock verdict (5 s natively, the
     * old watchdog, and 30 s under TSan's slower thread startup); the wall cap
     * is a finite backstop. */
    const auto stall_window = std::chrono::seconds(kTsan ? 30 : 5);
    const auto wall_cap     = std::chrono::seconds(kTsan ? 300 : 60);

    int status = 0;
    bool reaped = false;
    const auto start = std::chrono::steady_clock::now();
    auto last_progress = start;
    long long last_cpu = -1;
    for (;;) {
        if (::waitpid(pid, &status, WNOHANG) == pid) {
            reaped = true;
            break;
        }
        const auto now = std::chrono::steady_clock::now();
        const long long cpu = child_cpu_ticks(pid);
        if (cpu > last_cpu) {
            last_cpu = cpu;
            last_progress = now;
        }
        if (now - last_progress > stall_window || now - start > wall_cap) {
            ::kill(pid, SIGKILL);
            ::waitpid(pid, &status, 0);
            result.timed_out = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    result.aborted = reaped && WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT;
    if (FILE* f = std::fopen(path.data(), "rb"); f != nullptr) {
        char buf[512];
        const size_t n = std::fread(buf, 1, sizeof buf, f);
        result.stderr_text.assign(buf, n);
        std::fclose(f);
    }
    ::unlink(path.data());
    return result;
}

bool is_exact_inversion_message(const std::string& text) {
    std::string trimmed = text;
    while (!trimmed.empty() && (trimmed.back() == '\n' || trimmed.back() == '\r')) {
        trimmed.pop_back();
    }
    return trimmed == "RED:lock-order-inversion";
}

void run_lock_order_controls() {
    // Negative control 1: single-thread edge cycle A->B then B->A. This is the
    // deterministic run-1 detector path: no scheduling luck is involved.
    const ChildResult sequential = run_child_expecting_abort([] {
        cyber::sync::TrackedMutex a{20};
        cyber::sync::TrackedMutex b{21};
        {
            std::lock_guard first(a);
            std::lock_guard second(b);
        } // records A->B
        {
            std::lock_guard first(b);
            std::lock_guard second(a); // B->A closes the cycle -> abort
        }
    });
    check(sequential.aborted, "AB-BA negative control (sequential inversion) aborts");
    check(!sequential.timed_out, "AB-BA negative control terminates (no deadlock)");
    check(is_exact_inversion_message(sequential.stderr_text),
          "AB-BA abort message is exactly RED:lock-order-inversion");

    // Negative control 2: real two-thread AB-BA. Both threads hold one lock at
    // the barrier, then each requests the other's lock. Whichever thread records
    // second observes the first edge and must abort.
    const ChildResult cross = run_child_expecting_abort([] {
        cyber::sync::TrackedMutex a{30};
        cyber::sync::TrackedMutex b{31};
        std::barrier rendezvous(2);
        std::thread t1([&] {
            std::lock_guard first(a);
            rendezvous.arrive_and_wait();
            std::lock_guard second(b); // records A->B, then blocks on b
        });
        std::thread t2([&] {
            std::lock_guard first(b);
            rendezvous.arrive_and_wait();
            std::lock_guard second(a); // observes A->B and must abort
        });
        t1.join();
        t2.join();
    });
    check(cross.aborted, "AB-BA negative control (two-thread inversion) aborts");
    check(!cross.timed_out, "two-thread AB-BA terminates (detector fires instead of deadlock)");
    check(is_exact_inversion_message(cross.stderr_text),
          "two-thread abort message is exactly RED:lock-order-inversion");

    // Positive control: consistent A->B nesting on two threads must not fire.
    {
        cyber::sync::TrackedMutex a{40};
        cyber::sync::TrackedMutex b{41};
        auto worker = [&] {
            for (int i = 0; i < 200000; ++i) {
                std::lock_guard first(a);
                std::lock_guard second(b);
            }
        };
        std::thread t1(worker);
        std::thread t2(worker);
        t1.join();
        t2.join();
        std::puts("TEST_LOCK_ORDER_POSITIVE_CONTROL_PASS (consistent A->B: no inversion fired)");
    }
}

// CW_30_39 cut-wire: the AB-BA inversion from the checked-in fixture must
// abort a CHILD process with exactly RED:lock-order-inversion, and the
// matched consistent-order control from the same fixture must not abort.
// The runner itself is never aborted: both bodies execute only after fork().
void run_abba_must_abort_case() {
    const ChildResult inverted = run_child_expecting_abort(abba_fixture::abba_lock_inversion_body);
    check(inverted.aborted, "AB-BA fixture child aborts");
    check(!inverted.timed_out, "AB-BA fixture child terminates (detector fires, no deadlock)");
    check(is_exact_inversion_message(inverted.stderr_text),
          "AB-BA fixture abort message is exactly RED:lock-order-inversion");

    // Non-vacuity: the same fixture with a consistent A->B order must NOT abort,
    // so the abort above is evidence of the inversion, not of any child death.
    const ChildResult consistent =
        run_child_expecting_abort(abba_fixture::consistent_lock_order_body);
    check(!consistent.aborted, "consistent A->B control does not abort");
    check(!consistent.timed_out, "consistent A->B control terminates");
    check(consistent.stderr_text.empty(), "consistent A->B control writes no RED to stderr");
}

#endif // NDEBUG

} // namespace

int main(int argc, char** argv) {
    std::string case_name;
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::string(argv[i]) == "--case") case_name = argv[i + 1];
    }
    if (!case_name.empty()) {
        if (case_name == "abba_must_abort") {
#ifndef NDEBUG
            run_abba_must_abort_case();
            if (g_failures != 0) {
                std::fprintf(stderr, "RED:sync:ab-ba-lock-inversion-missed-or-tsan-race\n");
                return 1;
            }
            std::puts("PASS:abba_must_abort");
            return 0;
#else
            // Typed absence, never a vacuous pass: NDEBUG erases the detector.
            std::puts("NODATA:lock-order-controls-compiled-out-in-NDEBUG");
            return 2;
#endif
        }
        std::fprintf(stderr, "unknown --case %s\n", case_name.c_str());
        return 2;
    }

    run_spsc_10m();
#ifndef NDEBUG
    run_lock_order_controls();
#else
    std::puts("NODATA:lock-order-controls-compiled-out-in-NDEBUG (release: TrackedMutex is a "
              "zero-overhead std::mutex pass-through; run the debug build for the AB-BA abort proofs)");
#endif
    if (g_failures != 0) {
        std::fprintf(stderr, "TEST_CONCURRENCY_LITMUS_FAIL: %d failure(s)\n", g_failures);
        return 1;
    }
    std::puts("TEST_CONCURRENCY_LITMUS_PASS");
    return 0;
}
