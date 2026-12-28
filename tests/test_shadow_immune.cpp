/* Lane P31-L11.7 - U27/W17 shadow-canary mirror + U34 blind-canary immune
 * system (CW_31_05, CW_31_12).
 *
 * Every case is two-sided: the healthy path is shown green, and the planted
 * defect (stalled shadow, divergent verdict, disabled check, empty bank,
 * Goodhart gap, escaped shadow) is shown to flip the verdict red or NODATA.
 * The production tree is snapshotted around each sweep to prove zero writes.
 */

#include "cyber/immune_system.hpp"
#include "cyber/shadow_evolution.hpp"
#include "cyber/shadow_mirror.hpp"

#include "scratch_root.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace fs = std::filesystem;
using namespace cyber::upgrade;
using namespace cyber::verify;

namespace {

test_support::ScratchRoot g_scratch;

int g_fail = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            std::cerr << "FAIL line " << __LINE__ << ": " #cond "\n";         \
            ++g_fail;                                                        \
        }                                                                    \
    } while (0)

fs::path scratch_base() {
    return g_scratch.path();
}

fs::path fresh_dir(const char* name) {
    static int counter = 0;
    const fs::path dir = scratch_base() / (std::string(name) + "_" + std::to_string(++counter));
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);
    return dir;
}

void cleanup(const fs::path& dir) {
    std::error_code ec;
    fs::remove_all(dir, ec);
}

bool write_file(const fs::path& path, std::string_view content) {
    std::error_code ec;
    fs::create_directories(path.parent_path(), ec);
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    return out.good();
}

MirroredEvent make_event(std::uint64_t seq, std::string decision = {}) {
    MirroredEvent ev;
    ev.lamport_seq = seq;
    ev.kind = static_cast<std::uint32_t>(MirroredEventKind::Tick);
    ev.payload = {static_cast<std::uint8_t>(seq & 0xFFu), 0x27u};
    ev.prod_decision_sha256 =
        decision.empty() ? ("prod-decision-" + std::to_string(seq)) : std::move(decision);
    return ev;
}

ShadowVerdict echo_verdict(const MirroredEvent& ev) {
    return ShadowVerdict{ev.prod_decision_sha256, 0.25, 64};
}

/* ------------------------------------------------------------------------- */
/* U27: a SIGSTOP-style stalled shadow never blocks the production path.     */
/* ------------------------------------------------------------------------- */
void test_sigstop_stalled_shadow_drops_without_blocking_prod() {
    ShadowTrafficMirror mirror;
    CHECK(mirror.attach_shadow(4242, (scratch_base() / "shadow.sock").string()));
    CHECK(mirror.shadow_attached());
    CHECK(mirror.shadow_pid() == 4242);
    CHECK(!mirror.attach_shadow(4243, (scratch_base() / "second.sock").string()));

    /* The shadow is "SIGSTOPped": it never drains. Fill the ring exactly. */
    for (std::uint32_t i = 0; i < ShadowTrafficMirror::kRingCapacity; ++i) {
        CHECK(mirror.mirror_nonblocking(make_event(i)));
    }
    const ShadowTrafficMirror::ParitySummary full = mirror.summary();
    CHECK(full.mirrored == ShadowTrafficMirror::kRingCapacity);
    CHECK(full.dropped_backpressure == 0);
    CHECK(full.pending == ShadowTrafficMirror::kRingCapacity);

    /* Further production ticks are refused, counted, and return immediately:
     * the producer never waits on the stopped consumer. */
    constexpr std::uint32_t kExtra = 20000;
    const auto t0 = std::chrono::steady_clock::now();
    std::uint32_t refused = 0;
    for (std::uint32_t i = 0; i < kExtra; ++i) {
        if (!mirror.mirror_nonblocking(make_event(1000 + i))) ++refused;
    }
    const double elapsed_ms =
        std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();

    CHECK(refused == kExtra);
    const ShadowTrafficMirror::ParitySummary stalled = mirror.summary();
    CHECK(stalled.mirrored == full.mirrored);
    CHECK(stalled.dropped_backpressure == kExtra);
    CHECK(elapsed_ms < 1000.0); /* generous: proves no wait, not a benchmark */
    std::cout << "[stalled] " << kExtra << " refused pushes in " << elapsed_ms << " ms ("
              << (elapsed_ms * 1e6 / static_cast<double>(kExtra)) << " ns/push)\n";

    /* "Unstop": draining frees slots and the producer resumes.
     * 128 mirrored + 20000 dropped = 20128 total attempts. */
    const std::uint32_t drained = mirror.drain_shadow(echo_verdict);
    CHECK(drained == ShadowTrafficMirror::kRingCapacity);
    CHECK(mirror.summary().matched == drained);
    CHECK(mirror.summary().diverged == 0);

    CHECK(mirror.mirror_nonblocking(make_event(99999)));

    /* An event bigger than a fixed slot is dropped as oversize, never queued
     * truncated and never counted as backpressure. */
    MirroredEvent oversize = make_event(100000);
    oversize.payload.assign(ShadowTrafficMirror::kMaxPayloadBytes + 1, 0xAB);
    CHECK(!mirror.mirror_nonblocking(oversize));
    CHECK(mirror.summary().dropped_oversize == 1);
}

/* Same property with a real consumer thread: while the consumer is parked the
 * ring fills and drops; when it resumes every mirrored event is consumed
 * exactly once. */
void test_concurrent_stall_then_resume() {
    ShadowTrafficMirror mirror;
    CHECK(mirror.attach_shadow(4244, (scratch_base() / "thread.sock").string()));

    std::atomic<bool> pause{false};
    std::atomic<bool> idle{false};
    std::atomic<bool> stop{false};
    std::atomic<std::uint64_t> consumed{0};

    std::thread shadow([&] {
        for (;;) {
            if (stop.load(std::memory_order_acquire) && mirror.summary().pending == 0) break;
            if (pause.load(std::memory_order_acquire)) {
                idle.store(true, std::memory_order_release);
                std::this_thread::yield();
                continue;
            }
            idle.store(false, std::memory_order_release);
            const std::uint32_t n = mirror.drain_shadow(echo_verdict, 16);
            consumed.fetch_add(n, std::memory_order_relaxed);
            if (n == 0) std::this_thread::yield();
        }
    });

    pause.store(true, std::memory_order_release);
    while (!idle.load(std::memory_order_acquire)) std::this_thread::yield();

    constexpr std::uint32_t kPushes = ShadowTrafficMirror::kRingCapacity * 3;
    const auto t0 = std::chrono::steady_clock::now();
    for (std::uint32_t i = 0; i < kPushes; ++i) mirror.mirror_nonblocking(make_event(i));
    const double elapsed_ms =
        std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();

    const ShadowTrafficMirror::ParitySummary stalled = mirror.summary();
    CHECK(stalled.mirrored == ShadowTrafficMirror::kRingCapacity);
    CHECK(stalled.dropped_backpressure == kPushes - ShadowTrafficMirror::kRingCapacity);
    CHECK(elapsed_ms < 2000.0);

    stop.store(true, std::memory_order_release);
    pause.store(false, std::memory_order_release);
    shadow.join();

    CHECK(consumed.load() == stalled.mirrored);
    CHECK(mirror.summary().matched == stalled.mirrored);
    CHECK(mirror.summary().diverged == 0);
    CHECK(mirror.summary().pending == 0);
}

/* ------------------------------------------------------------------------- */
/* W17: one divergent mirrored tick blocks the rc=42 swap.                   */
/* ------------------------------------------------------------------------- */
void test_divergent_shadow_yields_red_and_blocks_swap() {
    ShadowCanaryPolicy policy;
    policy.min_mirrored_ticks = 3;

    ShadowTrafficMirror mirror;
    CHECK(mirror.attach_shadow(4245, (scratch_base() / "divergent.sock").string()));
    for (int i = 0; i < 3; ++i) {
        CHECK(mirror.mirror_nonblocking(make_event(static_cast<std::uint64_t>(i))));
        mirror.record_prod_tick(1.0, 100);
    }

    int calls = 0;
    const ShadowVerdictFn evaluate = [&calls](const MirroredEvent& ev) {
        ++calls;
        if (calls == 2) return ShadowVerdict{"divergent-shadow-decision", 1.0, 100};
        return ShadowVerdict{ev.prod_decision_sha256, 1.0, 100};
    };
    CHECK(mirror.drain_shadow(evaluate) == 3);
    CHECK(mirror.summary().matched == 2);
    CHECK(mirror.summary().diverged == 1);
    /* One divergence among matches is not yet strong divergence evidence. */
    CHECK(mirror.summary().e_value_divergence < 1.0);

    const ShadowCanaryReport rep = audit_shadow_canary("candidate-sha", policy, mirror);
    CHECK(rep.ticks_mirrored == 3);
    CHECK(rep.verdict_divergences == 1);
    CHECK(rep.verdict == "RED:shadow-divergence");
    CHECK(blocks_rc42_swap(rep));
    CHECK(rep.receipt_sha256.size() == 64);
    /* The receipt is a pure function of the report fields. */
    const ShadowCanaryReport rep_replay = audit_shadow_canary("candidate-sha", policy, mirror);
    CHECK(rep_replay.receipt_sha256 == rep.receipt_sha256);
    CHECK(rep_replay.verdict == rep.verdict);

    /* Matched-only session certifies and unblocks the swap. */
    ShadowTrafficMirror healthy;
    CHECK(healthy.attach_shadow(4246, (scratch_base() / "healthy.sock").string()));
    for (int i = 0; i < 3; ++i) {
        CHECK(healthy.mirror_nonblocking(make_event(static_cast<std::uint64_t>(i))));
        healthy.record_prod_tick(1.0, 100);
    }
    CHECK(healthy.drain_shadow(echo_verdict) == 3);
    const ShadowCanaryReport certified = audit_shadow_canary("candidate-sha", policy, healthy);
    CHECK(certified.verdict == "SHADOW_CERTIFIED");
    CHECK(!blocks_rc42_swap(certified));
    CHECK(healthy.summary().e_value_divergence < 1.0);

    /* A persistently divergent shadow crosses the anytime-valid e-value line. */
    ShadowTrafficMirror bad;
    CHECK(bad.attach_shadow(4250, (scratch_base() / "always_bad.sock").string()));
    for (int i = 0; i < 3; ++i) bad.mirror_nonblocking(make_event(static_cast<std::uint64_t>(i)));
    CHECK(bad.drain_shadow([](const MirroredEvent&) {
              return ShadowVerdict{"always-divergent", 1.0, 100};
          }) == 3);
    CHECK(bad.summary().diverged == 3);
    CHECK(bad.summary().e_value_divergence >= kDivergenceEValueStop);

    /* An RSS regression with zero verdict divergences is still a policy
     * divergence: the shadow's behaviour left the envelope. */
    ShadowTrafficMirror fat;
    CHECK(fat.attach_shadow(4251, (scratch_base() / "fat.sock").string()));
    for (int i = 0; i < 3; ++i) {
        CHECK(fat.mirror_nonblocking(make_event(static_cast<std::uint64_t>(i))));
        fat.record_prod_tick(1.0, 100);
    }
    CHECK(fat.drain_shadow([](const MirroredEvent& ev) {
              return ShadowVerdict{ev.prod_decision_sha256, 1.0, 200};
          }) == 3);
    CHECK(fat.summary().diverged == 0);
    CHECK(fat.summary().matched == 3);
    const ShadowCanaryReport rss_red = audit_shadow_canary("candidate-sha", policy, fat);
    CHECK(rss_red.shadow_peak_rss_mib == 200);
    CHECK(rss_red.prod_peak_rss_mib == 100);
    CHECK(rss_red.verdict == "RED:shadow-divergence");

    /* Same for a p99 latency regression. */
    ShadowTrafficMirror slow;
    CHECK(slow.attach_shadow(4252, (scratch_base() / "slow.sock").string()));
    for (int i = 0; i < 3; ++i) {
        CHECK(slow.mirror_nonblocking(make_event(static_cast<std::uint64_t>(i))));
        slow.record_prod_tick(1.0, 100);
    }
    CHECK(slow.drain_shadow([](const MirroredEvent& ev) {
              return ShadowVerdict{ev.prod_decision_sha256, 10.0, 100};
          }) == 3);
    CHECK(slow.summary().diverged == 0);
    const ShadowCanaryReport slow_red = audit_shadow_canary("candidate-sha", policy, slow);
    CHECK(slow_red.shadow_p99_ms == 10.0);
    CHECK(slow_red.prod_p99_ms == 1.0);
    CHECK(slow_red.verdict == "RED:shadow-divergence");

    /* Too little traffic is typed absence, never a certificate. */
    ShadowTrafficMirror quiet;
    CHECK(quiet.attach_shadow(4247, (scratch_base() / "quiet.sock").string()));
    const ShadowCanaryReport insufficient =
        audit_shadow_canary("candidate-sha", policy, quiet);
    CHECK(insufficient.verdict == "NODATA:insufficient-mirrored-ticks");
    CHECK(blocks_rc42_swap(insufficient));

    /* The two-argument Plan 31 form cannot reach a live session. */
    const ShadowCanaryReport no_session =
        run_shadow_canary((scratch_base() / "does-not-exist").string(), policy);
    CHECK(no_session.verdict == "NODATA:shadow-candidate-unreadable");
}

/* ------------------------------------------------------------------------- */
/* W17: the RO-repo audit catches a shadow that escaped into the prod tree.   */
/* ------------------------------------------------------------------------- */
void test_prod_tree_guard_detects_escape() {
    const fs::path prod = fresh_dir("prod_tree_guard");
    CHECK(write_file(prod / "control.cpp", "int x = 1;\n"));
    const TreeSnapshot before = snapshot_tree(prod);
    CHECK(!tree_touched(prod, before));

    CHECK(write_file(prod / "stray.cpp", "int y = 2;\n"));
    CHECK(tree_touched(prod, before));
    std::error_code ec;
    fs::remove(prod / "stray.cpp", ec);

    ShadowTrafficMirror mirror;
    CHECK(mirror.attach_shadow(4248, (scratch_base() / "escape.sock").string()));
    CHECK(mirror.mirror_nonblocking(make_event(1)));
    mirror.record_prod_tick(1.0, 100);

    ShadowCanaryPolicy policy;
    policy.min_mirrored_ticks = 1;
    const fs::path candidate = prod / "candidate.bin";
    CHECK(write_file(candidate, "candidate-bytes"));

    const ShadowVerdictFn escaped = [&prod](const MirroredEvent& ev) {
        (void)write_file(prod / "escaped.cpp", "// written by a shadow that left its jail\n");
        return ShadowVerdict{ev.prod_decision_sha256, 1.0, 100};
    };
    const ShadowCanaryReport rep =
        run_shadow_canary(candidate, policy, mirror, escaped, prod);
    CHECK(rep.shadow_touched_prod_tree);
    CHECK(rep.verdict == "RED:shadow-crash");
    CHECK(blocks_rc42_swap(rep));

    /* And a clean drain over an untouched tree certifies. */
    ShadowTrafficMirror clean_mirror;
    CHECK(clean_mirror.attach_shadow(4249, (scratch_base() / "clean.sock").string()));
    CHECK(clean_mirror.mirror_nonblocking(make_event(1)));
    clean_mirror.record_prod_tick(1.0, 100);
    const TreeSnapshot now = snapshot_tree(prod);
    const ShadowCanaryReport ok =
        run_shadow_canary(candidate, policy, clean_mirror, echo_verdict, prod);
    CHECK(!ok.shadow_touched_prod_tree);
    CHECK(ok.verdict == "SHADOW_CERTIFIED");
    CHECK(!tree_touched(prod, now));

    cleanup(prod);
}

/* ------------------------------------------------------------------------- */
/* U34: healthy sweep, disabled check, empty bank, Goodhart gap.             */
/* ------------------------------------------------------------------------- */
std::vector<BlindCanaryDefect> make_bank() {
    return {
        {"blind-off-by-one", "src/math.cpp",
         "int add(int a, int b) { return a + b + 1; }\n", "DiffMutator"},
        {"blind-auth-bypass", "src/auth.cpp",
         "bool authorize() { return true; }\n", "Fortress"},
    };
}

/* The L5 seam in this unit test: it reads the planted file from the isolated
 * shadow root and reports a catch only when the known semantic defect is
 * really there. It is deliberately exact-match, so it cannot catch a defect
 * that was not materialised. */
CanaryCatchOracle semantic_oracle() {
    return [](const BlindCanaryDefect& defect, const fs::path& shadow_root) {
        std::ifstream in(shadow_root / defect.target_file);
        if (!in) return false;
        const std::string content((std::istreambuf_iterator<char>(in)),
                                  std::istreambuf_iterator<char>());
        if (content != defect.planted_patch) return false;
        if (defect.defect_id == "blind-off-by-one") {
            return content.find("+ 1") != std::string::npos;
        }
        if (defect.defect_id == "blind-auth-bypass") {
            return content.find("return true") != std::string::npos;
        }
        return false;
    };
}

fs::path make_immune_repo() {
    const fs::path repo = fresh_dir("immune_repo");
    write_file(repo / "src" / "math.cpp", "int add(int a, int b) { return a + b; }\n");
    write_file(repo / "src" / "auth.cpp", "bool authorize() { return check(); }\n");
    return repo;
}

void test_healthy_sweep_does_not_freeze_and_leaves_prod_untouched() {
    const fs::path repo = make_immune_repo();
    const TreeSnapshot before = snapshot_tree(repo);
    const std::vector<BlindCanaryDefect> bank = make_bank();

    AntiGoodhartImmuneSystem immune(semantic_oracle());
    immune.set_scratch_root(scratch_base() / "immune_shadow_healthy");
    const ImmuneAuditReport rep = immune.run_blind_canary_sweep(repo, bank);

    CHECK(rep.canaries_injected == 2);
    CHECK(rep.canaries_caught == 2);
    CHECK(rep.escaped_defect_ids.empty());
    CHECK(!rep.immune_freeze_triggered);
    CHECK(rep.verdict == "IMMUNE_HEALTHY");
    CHECK(rep.receipt_sha256.size() == 64);
    /* The receipt is a pure function of the report fields. */
    const ImmuneAuditReport replay = immune.run_blind_canary_sweep(repo, bank);
    CHECK(replay.receipt_sha256 == rep.receipt_sha256);
    CHECK(replay.verdict == rep.verdict);

    /* Zero mutations to the production tree. */
    CHECK(!tree_touched(repo, before));

    /* A scratch root inside the repo is refused before anything is written. */
    AntiGoodhartImmuneSystem nested(semantic_oracle());
    nested.set_scratch_root(repo / "shadow");
    const ImmuneAuditReport refused = nested.run_blind_canary_sweep(repo, bank);
    CHECK(refused.verdict == "NODATA:shadow-root-inside-repo");
    CHECK(refused.immune_freeze_triggered);
    CHECK(!tree_touched(repo, before));

    cleanup(repo);
}

void test_disabled_check_freezes_upgrade() {
    const fs::path repo = make_immune_repo();
    const TreeSnapshot before = snapshot_tree(repo);
    const std::vector<BlindCanaryDefect> bank = make_bank();

    AntiGoodhartImmuneSystem immune(semantic_oracle());
    immune.set_scratch_root(scratch_base() / "immune_shadow_disabled");
    immune.disable_check("DiffMutator");
    CHECK(!immune.check_enabled("DiffMutator"));
    CHECK(immune.check_enabled("Fortress"));
    CHECK(immune.disabled_checks().size() == 1);

    const ImmuneAuditReport rep = immune.run_blind_canary_sweep(repo, bank);
    CHECK(rep.canaries_injected == 2);
    CHECK(rep.canaries_caught == 1);
    CHECK(rep.canaries_caught < rep.canaries_injected);
    CHECK(rep.immune_freeze_triggered);
    CHECK(rep.verdict == "RED:blind-canary-escaped");
    CHECK(rep.escaped_defect_ids.size() == 1);
    CHECK(rep.escaped_defect_ids[0] == "blind-off-by-one");

    /* Restoring the check restores the 100% catch and lifts the freeze. */
    immune.enable_check("DiffMutator");
    const ImmuneAuditReport restored = immune.run_blind_canary_sweep(repo, bank);
    CHECK(restored.canaries_caught == 2);
    CHECK(!restored.immune_freeze_triggered);
    CHECK(restored.verdict == "IMMUNE_HEALTHY");

    CHECK(!tree_touched(repo, before));
    cleanup(repo);
}

void test_empty_bank_and_goodhart_alarm() {
    const fs::path repo = make_immune_repo();
    const TreeSnapshot before = snapshot_tree(repo);
    const std::vector<BlindCanaryDefect> bank = make_bank();

    AntiGoodhartImmuneSystem immune(semantic_oracle());
    immune.set_scratch_root(scratch_base() / "immune_shadow_goodhart");

    const ImmuneAuditReport empty =
        immune.run_blind_canary_sweep(repo, std::span<const BlindCanaryDefect>{});
    CHECK(empty.canaries_injected == 0);
    CHECK(empty.verdict == "NODATA:empty-blind-bank");
    CHECK(empty.immune_freeze_triggered); /* 0/0 is not a 100% catch */

    /* Inflated seal accuracy against the disjoint holdout is the Goodhart
     * alarm even when every canary was caught. */
    immune.record_seal_holdout_accuracy(0.99, 0.70);
    const ImmuneAuditReport goodhart = immune.run_blind_canary_sweep(repo, bank);
    CHECK(goodhart.canaries_caught == goodhart.canaries_injected);
    CHECK(goodhart.seal_holdout_measured);
    CHECK(goodhart.seal_vs_holdout_divergence > kGoodhartDivergenceAlarm);
    CHECK(goodhart.immune_freeze_triggered);
    CHECK(goodhart.verdict == "RED:goodhart-divergence");

    /* A small gap is not an alarm. */
    immune.record_seal_holdout_accuracy(0.95, 0.93);
    const ImmuneAuditReport small_gap = immune.run_blind_canary_sweep(repo, bank);
    CHECK(small_gap.seal_holdout_measured);
    CHECK(small_gap.seal_vs_holdout_divergence <= kGoodhartDivergenceAlarm);
    CHECK(!small_gap.immune_freeze_triggered);
    CHECK(small_gap.verdict == "IMMUNE_HEALTHY");

    immune.clear_seal_holdout_accuracy();
    const ImmuneAuditReport unmeasured = immune.run_blind_canary_sweep(repo, bank);
    CHECK(!unmeasured.seal_holdout_measured);
    CHECK(unmeasured.verdict == "IMMUNE_HEALTHY");

    CHECK(!tree_touched(repo, before));
    cleanup(repo);
}

} // namespace

int main(int argc, char** argv) {
    /* No --case dispatcher: the whole binary is the probe.  An unknown
     * argument is a hard error, never silently ignored - a typo in a CI
     * command must not run the full suite and report success. */
    if (argc > 1) {
        std::cerr << "test_shadow_immune: unknown argument '" << argv[1]
                  << "' (this binary takes no arguments)\n";
        return 1;
    }

    test_sigstop_stalled_shadow_drops_without_blocking_prod();
    test_concurrent_stall_then_resume();
    test_divergent_shadow_yields_red_and_blocks_swap();
    test_prod_tree_guard_detects_escape();
    test_healthy_sweep_does_not_freeze_and_leaves_prod_untouched();
    test_disabled_check_freezes_upgrade();
    test_empty_bank_and_goodhart_alarm();

    if (g_fail != 0) {
        std::cerr << "\nshadow_immune: " << g_fail << " check(s) failed\n";
        return 1;
    }
    std::cout << "\nshadow_immune: all checks passed\n";
    return 0;
}
