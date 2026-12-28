#include "cyber/bootstrap.hpp"
#include "cyber/core.hpp"
#include "cyber/harness_abi.h"
#include "cyber/json_lite.hpp"
#include "cyber/upgrade.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <limits>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <sqlite3.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <unistd.h>

using namespace cyber::upgrade;
namespace fs = std::filesystem;

namespace {

int g_passed = 0;
int g_failed = 0;

#if defined(__SANITIZE_THREAD__)
constexpr bool kThreadSanitizer = true;
#else
constexpr bool kThreadSanitizer = false;
#endif

/* A sanitizer's shadow mapping and quarantine are part of this process's RSS.
 * When one is active the RSS leg is measured as a delta against a pre-probe
 * baseline, so the fixed 16 MiB TOST margin judges the candidate's growth
 * instead of the sanitizer's footprint. The native lane keeps the historical
 * zero baseline. */
#if defined(__SANITIZE_THREAD__) || defined(__SANITIZE_ADDRESS__)
constexpr bool kSanitizerRssBaseline = true;
#else
constexpr bool kSanitizerRssBaseline = false;
#endif

/* ---------------------------------------------------------- artifact emit --
 * `--emit-json <dir>` writes <dir>/upgrade.json, the raw artifact certify-v1's
 * G09 probe consumes:
 *   sovereignty_legs_passed      Number  four-leg control: measured && ok legs
 *   build_ok / abi_ok            Bool    leg 1: candidate ELF + U12 ABI parity
 *                                       (cyberd --version / abi.status stamp)
 *   replay_ok                    Bool    leg 2: independent_verify chain replay
 *                                       of the control receipt ledger
 *   constitution_ok              Bool    leg 3: 10 honesty floors + R19 ELF scan
 *                                       run by the LKG verifier
 *   self_check_ok                Bool    leg 4: candidate `cyber self-check`
 *                                       zero failures, no admissible drop
 *   first_failing_leg            String  the first leg that was not measured or
 *                                       failed ("" iff all four passed)
 *   abi_torn_wal_fuzz_passed     Bool    torn-WAL checkpoint refusal + torn
 *                                       atomic-swap commit rollback + byte-
 *                                       identical transaction rollback
 *   handoff_checkpoint_present   Bool    U09 handoff.json written, hash-bound
 *   exit_code                    Number  the boot-canary/rollback child's exit
 *                                       (HARNESS_RESTART_RC, rc=42)
 *   boot_canary_passed           Bool    healthy canary commits + receipts
 *   upgrade_committed            Bool    valid candidate yields UPGRADE_COMMITTED
 *   upgrade_rolled_back          Bool    crashing candidate yields
 *                                       UPGRADE_ROLLED_BACK
 *   lkg_restore_byte_identical   Bool    crashed canary restores the LKG SHA
 * Every Bool above is a typed NODATA:<reason> string until the check that
 * measures it really ran; nothing defaults to a pass. Nothing is written when
 * a check failed (the process still exits non-zero). */
/* A boolean fact that distinguishes "measured false" from "never exercised".
 * The default is unset, so an artifact field is a typed NODATA string unless a
 * check really ran and assigned it - it can never default to false (or true). */
struct FactBool {
    int state = -1; /* -1 unset, 0 measured-false, 1 measured-true */

    FactBool& operator=(bool value) {
        state = value ? 1 : 0;
        return *this;
    }
    bool known() const { return state >= 0; }
    bool value() const { return state == 1; }
};

struct EmitFacts {
    int      sovereignty_legs_passed = -1;
    FactBool build_ok;
    FactBool abi_ok;
    FactBool replay_ok;
    FactBool constitution_ok;
    FactBool self_check_ok;
    bool     first_failing_leg_measured = false;
    std::string first_failing_leg;
    FactBool wal_torn_refused;
    FactBool torn_commit_rolled_back;
    FactBool txn_rollback_identical;
    FactBool handoff_checkpoint_present;
    int      exit_code = -1;
    FactBool boot_canary_passed;
    FactBool upgrade_committed;
    FactBool upgrade_rolled_back;
    FactBool lkg_restore_byte_identical;
    FactBool canary_rollback_verified;
};
EmitFacts g_emit;

std::string number_or_nodata(int value, const char* reason) {
    return value < 0 ? std::string("\"NODATA:") + reason + "\"" : std::to_string(value);
}

const char* bool_text(bool value) { return value ? "true" : "false"; }

/* A measured false stays false; an unexercised fact is typed NODATA, never a
 * silent false and never a true. */
std::string bool_or_nodata(const FactBool& fact, const char* reason) {
    if (!fact.known()) return std::string("\"NODATA:") + reason + "\"";
    return bool_text(fact.value());
}

bool write_text_file(const fs::path& path, const std::string& text) {
    std::error_code ec;
    if (!path.parent_path().empty()) fs::create_directories(path.parent_path(), ec);
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
    return static_cast<bool>(out);
}

bool write_g09_artifact(const fs::path& dir) {
    std::string torn_wal;
    if (g_emit.wal_torn_refused.known() && g_emit.torn_commit_rolled_back.known() &&
        g_emit.txn_rollback_identical.known()) {
        torn_wal = bool_text(g_emit.wal_torn_refused.value() &&
                             g_emit.torn_commit_rolled_back.value() &&
                             g_emit.txn_rollback_identical.value());
    } else {
        torn_wal = "\"NODATA:torn-wal-fuzz-not-exercised\"";
    }
    std::string doc = "{";
    doc += "\"sovereignty_legs_passed\":";
    doc += number_or_nodata(g_emit.sovereignty_legs_passed, "four-leg-control-not-run");
    doc += ",\"build_ok\":";
    doc += bool_or_nodata(g_emit.build_ok, "build-leg-not-measured");
    doc += ",\"abi_ok\":";
    doc += bool_or_nodata(g_emit.abi_ok, "abi-leg-not-measured");
    doc += ",\"replay_ok\":";
    doc += bool_or_nodata(g_emit.replay_ok, "replay-leg-not-measured");
    doc += ",\"constitution_ok\":";
    doc += bool_or_nodata(g_emit.constitution_ok, "constitution-leg-not-measured");
    doc += ",\"self_check_ok\":";
    doc += bool_or_nodata(g_emit.self_check_ok, "self-check-leg-not-measured");
    doc += ",\"first_failing_leg\":";
    if (g_emit.first_failing_leg_measured) {
        doc += "\"" + g_emit.first_failing_leg + "\"";
    } else {
        doc += "\"NODATA:four-leg-control-not-run\"";
    }
    doc += ",\"abi_torn_wal_fuzz_passed\":";
    doc += torn_wal;
    doc += ",\"handoff_checkpoint_present\":";
    doc += bool_or_nodata(g_emit.handoff_checkpoint_present, "handoff-checkpoint-not-exercised");
    doc += ",\"exit_code\":";
    doc += number_or_nodata(g_emit.exit_code, "canary-exit-not-observed");
    doc += ",\"boot_canary_passed\":";
    doc += bool_or_nodata(g_emit.boot_canary_passed, "boot-canary-not-exercised");
    doc += ",\"upgrade_committed\":";
    doc += bool_or_nodata(g_emit.upgrade_committed, "upgrade-commit-not-exercised");
    doc += ",\"upgrade_rolled_back\":";
    doc += bool_or_nodata(g_emit.upgrade_rolled_back, "upgrade-rollback-not-exercised");
    doc += ",\"lkg_restore_byte_identical\":";
    doc += bool_or_nodata(g_emit.lkg_restore_byte_identical, "lkg-restore-not-exercised");
    doc += ",\"canary_rollback_verified\":";
    doc += bool_or_nodata(g_emit.canary_rollback_verified, "canary-rollback-not-exercised");
    doc += ",\"torn_wal_refused\":";
    doc += bool_or_nodata(g_emit.wal_torn_refused, "torn-wal-not-exercised");
    doc += ",\"torn_commit_rolled_back\":";
    doc += bool_or_nodata(g_emit.torn_commit_rolled_back, "torn-commit-not-exercised");
    doc += ",\"txn_rollback_identical\":";
    doc += bool_or_nodata(g_emit.txn_rollback_identical, "txn-rollback-not-exercised");
    doc += "}";
    if (!write_text_file(dir / "upgrade.json", doc)) {
        std::cerr << "test_self_upgrade: cannot write " << (dir / "upgrade.json") << "\n";
        return false;
    }
    std::cout << "G09 artifact: " << (dir / "upgrade.json") << "\n";
    return true;
}

/* ---- per-process scratch -------------------------------------------------
 * Every fixture lives under <tmp>/cyber_self_upgrade.<pid>/, so two copies of
 * this binary (or another lane's run) can never share - and therefore never
 * delete - each other's files. fresh_dir() adds a monotonic counter, so one
 * case never reuses a sibling case's directory either. The root is removed on
 * exit by ScratchRootGuard in main(). */

fs::path scratch_root() {
    static const fs::path root = [] {
        std::error_code ec;
        fs::path base = fs::temp_directory_path(ec);
        if (ec || base.empty()) base = "/tmp";
        const fs::path p = base / ("cyber_self_upgrade." + std::to_string(::getpid()));
        fs::remove_all(p, ec);
        fs::create_directories(p, ec);
        return p;
    }();
    return root;
}

fs::path fresh_dir(const std::string& name) {
    static std::atomic<std::uint64_t> seq{0};
    const fs::path p = scratch_root() /
                       (std::to_string(seq.fetch_add(1, std::memory_order_relaxed)) + "-" + name);
    std::error_code ec;
    fs::remove_all(p, ec);
    fs::create_directories(p, ec);
    return p;
}

struct ScratchRootGuard {
    ~ScratchRootGuard() {
        std::error_code ec;
        fs::remove_all(scratch_root(), ec);
    }
    ScratchRootGuard()                              = default;
    ScratchRootGuard(const ScratchRootGuard&)       = delete;
    ScratchRootGuard& operator=(const ScratchRootGuard&) = delete;
};

#define CHECK(cond, msg)                                                           \
    do {                                                                           \
        if (!(cond)) {                                                             \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << (msg) \
                      << "\n";                                                     \
            ++g_failed;                                                            \
            return false;                                                          \
        }                                                                          \
    } while (0)

LegEvidence leg(UpgradeLeg l, bool measured, bool ok, double value = 0.0,
                std::string reason = {}) {
    return LegEvidence{l, LegProbe{measured, ok, value, std::move(reason)}};
}

/* Classic legs only: the next-generation legs are opt-in by supplying their
 * evidence, so a legacy fixture still exercises the classic approval path. */
StagedCandidate fully_evidenced() {
    StagedCandidate c;
    c.patch_sha   = "staged_sha_full";
    c.staging_dir = (scratch_root() / "fixture-staging").string();
    for (uint32_t i = 0; i <= static_cast<uint32_t>(UpgradeLeg::CanaryBoot); ++i) {
        c.leg_probes.push_back(
            leg(static_cast<UpgradeLeg>(i), true, true, 1.0, "fixture-measured"));
    }
    return c;
}

/* An LKG descriptor rooted in this process's scratch, never a shared path. */
LkgSnapshot lkg_fixture(std::string receipt_dir = {}) {
    return LkgSnapshot{(scratch_root() / "lkg").string(), "lkg_sha_0001", 100,
                       std::move(receipt_dir)};
}

Constitution without_invariant(InvariantId id) {
    Constitution c = canonical_constitution();
    c.invariants.erase(std::remove_if(c.invariants.begin(), c.invariants.end(),
                                     [id](const ConstitutionInvariant& inv) {
                                         return inv.id == id;
                                     }),
                       c.invariants.end());
    c.schema_hash = constitution_schema_hash(c);
    return c;
}

void set_leg(StagedCandidate& c, UpgradeLeg l, bool measured, bool ok, double value = 0.0) {
    for (auto& e : c.leg_probes) {
        if (e.leg == l) {
            e.probe = LegProbe{measured, ok, value, "fixture-override"};
            return;
        }
    }
    c.leg_probes.push_back(leg(l, measured, ok, value, "fixture-override"));
}

/* A candidate with one failing leg is refused and that leg is named. */
bool test_one_failing_leg_named() {
    SelfUpgradeController ctrl(lkg_fixture(), 1000);

    StagedCandidate failing = fully_evidenced();
    set_leg(failing, UpgradeLeg::Honeypots, true, false, 59.0);

    const UpgradeGateReport rep = ctrl.evaluate_and_stage(failing);
    CHECK(!rep.swap_approved, "a failing leg never approves a swap");
    CHECK(rep.first_missing_leg == "honeypots", "the failing leg is named");
    CHECK(rep.refusal_code.find("honeypots") != std::string::npos,
          "the refusal code names the failing leg");
    CHECK(!ctrl.pending_restart(), "no restart is armed on refusal");

    /* An unmeasured leg is refused too, and is named in stable order. */
    StagedCandidate unmeasured = fully_evidenced();
    set_leg(unmeasured, UpgradeLeg::MutationKill, false, false);
    const UpgradeGateReport rep2 = ctrl.evaluate_and_stage(unmeasured);
    CHECK(!rep2.swap_approved, "an unmeasured leg never approves a swap");
    CHECK(rep2.first_missing_leg == "mutation_kill", "the unmeasured leg is named");
    CHECK(rep2.refusal_code == "NODATA:mutation_kill-unmeasured",
          "an unmeasured leg is typed NODATA:<leg>-unmeasured");
    return true;
}

/* Only a fully evidenced candidate is approved. */
bool test_only_fully_evidenced_approved() {
    SelfUpgradeController ctrl(lkg_fixture(), 1000);
    const UpgradeGateReport rep = ctrl.evaluate_and_stage(fully_evidenced());
    CHECK(rep.swap_approved, "a fully evidenced candidate is approved");
    CHECK(rep.exit_code == HARNESS_RESTART_RC, "approval returns HARNESS_RESTART_RC");
    CHECK(rep.refusal_code == "OK", "approval has an OK refusal code");
    CHECK(rep.first_missing_leg.empty(), "approval has no missing leg");
    CHECK(rep.legs.size() == static_cast<std::size_t>(UpgradeLeg::Count),
          "the report carries every named leg");
    CHECK(ctrl.pending_restart(), "approval arms the boot canary");
    return true;
}

/* A leg cannot be forced true: an unmeasured override wins over legacy flags. */
bool test_leg_cannot_be_forced_true() {
    SelfUpgradeController ctrl(lkg_fixture(), 1000);

    StagedCandidate c;
    c.build_werror_ok          = true;
    c.abi_exports_match        = true;
    c.replay_fn                = [](const std::vector<LamportCycleRecord>&) {
        return ReplayResult{true, 0, ""};
    };
    c.honeypots_passed         = 60;
    c.honeypot_fp              = 0;
    c.mutation_kill_rate       = 0.9;
    c.rss_delta_measured       = true;
    c.latency_delta_measured   = true;
    c.seal_overhead_delta_measured = true;
    c.tost_measured            = true;
    c.leg_probes.push_back(leg(UpgradeLeg::CanaryBoot, false, false));

    const UpgradeGateReport rep = ctrl.evaluate_and_stage(c);
    CHECK(!rep.swap_approved, "an unmeasured override is never promoted");
    CHECK(rep.first_missing_leg == "canary_boot", "the unmeasured override is named");
    CHECK(rep.refusal_code == "NODATA:canary_boot-unmeasured", "the refusal is typed");

    /* Defaulted zero TOST deltas are not evidence: no measured flag, no pass. */
    SelfUpgradeController ctrl2(lkg_fixture(), 1000);
    StagedCandidate zeros;
    zeros.build_werror_ok   = true;
    zeros.abi_exports_match = true;
    zeros.replay_fn         = [](const std::vector<LamportCycleRecord>&) {
        return ReplayResult{true, 0, ""};
    };
    zeros.honeypots_passed   = 60;
    zeros.mutation_kill_rate = 0.9;
    const UpgradeGateReport rep2 = ctrl2.evaluate_and_stage(zeros);
    CHECK(!rep2.swap_approved, "zero deltas without a measured flag are refused");
    CHECK(rep2.first_missing_leg == "tost_measured", "TOST is the first missing leg");
    return true;
}

/* Canary failure rolls back to LKG and persists a rollback receipt; a healthy
 * canary confirms the staged tree and persists a canary receipt. */
bool test_canary_and_rollback_receipts() {
    const fs::path dir = fresh_dir("receipts");

    const LkgSnapshot lkg = lkg_fixture(dir.string());

    {
        SelfUpgradeController ctrl(lkg, 1000);
        StagedCandidate c = fully_evidenced();
        c.patch_sha = "staged_sha_new";
        CHECK(ctrl.evaluate_and_stage(c).swap_approved, "fixture stages before the canary");

        const BootCanaryResult bad = ctrl.monitor_boot_canary([] { return false; }, 1500, 0);
        CHECK(!bad.healthy, "a timed-out canary is not healthy");
        CHECK(bad.rolled_back, "a timed-out canary rolls back");
        CHECK(bad.lkg_verified, "the rollback restored a verified LKG");
        CHECK(bad.active_sha256 == "lkg_sha_0001", "rollback restores the LKG tree");
        CHECK(bad.reason == "CW_BOOT_CANARY_TIMEOUT", "rollback names the timeout");
        CHECK(!bad.ncr_id.empty(), "rollback files a P0 NCR");
        CHECK(!bad.receipt_path.empty() && fs::exists(bad.receipt_path),
              "rollback persists a receipt");
        g_emit.canary_rollback_verified =
            !bad.healthy && bad.rolled_back && bad.lkg_verified &&
            bad.active_sha256 == "lkg_sha_0001" && !bad.receipt_path.empty() &&
            fs::exists(bad.receipt_path);
    }

    {
        SelfUpgradeController ctrl(lkg, 1000);
        StagedCandidate c = fully_evidenced();
        c.patch_sha = "staged_sha_new";
        CHECK(ctrl.evaluate_and_stage(c).swap_approved, "fixture stages before the canary");

        const BootCanaryResult good = ctrl.monitor_boot_canary([] { return true; }, 100, 0);
        CHECK(good.healthy && !good.rolled_back, "a ready canary is healthy");
        CHECK(good.active_sha256 == "staged_sha_new", "a healthy canary activates the staged tree");
        CHECK(good.reason == "CANARY_CONFIRMED", "a healthy canary is confirmed");
        CHECK(!good.receipt_path.empty() && fs::exists(good.receipt_path),
              "a healthy canary persists a receipt");
    }

    /* An unverifiable LKG refuses to claim a rollback. */
    {
        SelfUpgradeController ctrl(
            {(scratch_root() / "lkg").string(), "", 0, ""}, 1000);
        const BootCanaryResult res = ctrl.monitor_boot_canary([] { return false; }, 1500, 0);
        CHECK(!res.rolled_back, "an empty LKG cannot be rolled back");
        CHECK(res.reason == "RED:LKG_MISMATCH", "an unverifiable LKG is named");
    }
    return true;
}

/* Real in-process probes: /proc RSS + CPU-time baselines, and a bounded boot
 * of an actual staged binary. No override is used for these legs. */
bool test_real_probes() {
    const fs::path dir = fresh_dir("probe");
    {
        /* The RSS leg is a *delta* against this baseline. Zero makes the delta
         * the absolute footprint, and a sanitizer's shadow mapping is part of
         * that footprint; record the real pre-probe RSS so the product's
         * unchanged 16 MiB TOST margin measures growth, not the sanitizer's
         * baseline. The native lane keeps the historical zero baseline. */
        const double rss_baseline =
            kSanitizerRssBaseline ? cyber::core::get_process_rss_mib() : 0.0;
        std::ofstream(dir / "rss_baseline_mib") << rss_baseline << "\n";
        std::ofstream(dir / "cpu_baseline_ms") << "100000\n";
    }

    StagedCandidate c;
    c.patch_sha                    = "staged_sha_probe";
    c.staging_dir                  = dir.string();
    c.build_werror_ok              = true;
    c.abi_exports_match            = true;
    c.replay_fn                    = [](const std::vector<LamportCycleRecord>&) {
        return ReplayResult{true, 0, ""};
    };
    c.honeypots_passed             = 60;
    c.honeypot_fp                  = 0;
    c.mutation_kill_rate           = 0.9;
    c.seal_overhead_delta_measured = true;
    c.canary_binary                = "/bin/true";

    SelfUpgradeController ctrl(lkg_fixture(), 2000);
    const UpgradeGateReport rep = ctrl.evaluate_and_stage(c);
    CHECK(rep.swap_approved, "real /proc and canary probes can approve a candidate");
    CHECK(rep.legs[static_cast<std::size_t>(UpgradeLeg::RssDelta)].probe.measured,
          "RSS is measured from /proc against a baseline");
    CHECK(rep.legs[static_cast<std::size_t>(UpgradeLeg::LatencyDelta)].probe.measured,
          "latency is measured from /proc CPU time against a baseline");
    CHECK(rep.legs[static_cast<std::size_t>(UpgradeLeg::CanaryBoot)].probe.measured,
          "the staged binary is actually booted");

    /* A binary that exits nonzero is measured but refused. */
    SelfUpgradeController ctrl2(lkg_fixture(), 2000);
    StagedCandidate bad = c;
    bad.canary_binary = "/bin/false";
    const UpgradeGateReport rep2 = ctrl2.evaluate_and_stage(bad);
    CHECK(!rep2.swap_approved, "a failing canary boot refuses the swap");
    CHECK(rep2.first_missing_leg == "canary_boot", "the failing canary is named");
    CHECK(rep2.refusal_code == "canary_boot-failed", "a measured failure is not NODATA");
    return true;
}

/* The LKG snapshot round-trips through its persisted JSON. */
bool test_lkg_round_trip() {
    const LkgSnapshot a{(scratch_root() / "a b" / "cyberd").string(), "sha\"x\n", 42,
                        (scratch_root() / "receipts").string()};
    const std::string json = lkg_to_json(a);

    LkgSnapshot b;
    CHECK(lkg_from_json(json, b), "a well-formed LKG JSON parses");
    CHECK(b.binary_path == a.binary_path, "binary_path round-trips");
    CHECK(b.code_tree_sha256 == a.code_tree_sha256, "code_tree_sha256 round-trips");
    CHECK(b.snapshot_ts_ns == a.snapshot_ts_ns, "snapshot_ts_ns round-trips");
    CHECK(b.receipt_dir == a.receipt_dir, "receipt_dir round-trips");

    LkgSnapshot untouched;
    CHECK(!lkg_from_json("{\"binary_path\":\"x\"}", untouched),
          "an incomplete LKG JSON is refused");
    return true;
}

/* The same candidate always produces the same evidence report. */
bool test_determinism() {
    StagedCandidate c = fully_evidenced();
    set_leg(c, UpgradeLeg::Honeypots, true, false, 0.0);

    SelfUpgradeController a(lkg_fixture(), 1000);
    SelfUpgradeController b(lkg_fixture(), 1000);
    const UpgradeGateReport ra = a.evaluate_and_stage(c);
    const UpgradeGateReport rb = b.evaluate_and_stage(c);

    CHECK(ra.swap_approved == rb.swap_approved, "approval is deterministic");
    CHECK(ra.refusal_code == rb.refusal_code, "refusal code is deterministic");
    CHECK(ra.first_missing_leg == rb.first_missing_leg, "first missing leg is deterministic");
    CHECK(ra.legs.size() == rb.legs.size(), "leg count is deterministic");
    for (std::size_t i = 0; i < ra.legs.size(); ++i) {
        CHECK(ra.legs[i].leg == rb.legs[i].leg, "leg order is deterministic");
        CHECK(ra.legs[i].probe.measured == rb.legs[i].probe.measured,
              "measured flag is deterministic");
        CHECK(ra.legs[i].probe.ok == rb.legs[i].probe.ok, "verdict is deterministic");
    }
    return true;
}

/* ------------------------------------------------- next-generation legs --- */

/* The canonical constitution passes against itself, and a removed invariant is
 * a hard refusal that names the invariant id. */
bool test_constitution_removal_refused() {
    SelfUpgradeController ctrl(lkg_fixture(), 1000);
    CHECK(check_constitution(canonical_constitution(), canonical_constitution()).verdict ==
              ConstitutionVerdict::Pass,
          "the canonical constitution upholds itself");

    StagedCandidate c = fully_evidenced();
    c.constitution    = without_invariant(InvariantId::RightsDefaultDenyExport);

    const UpgradeGateReport rep = ctrl.evaluate_and_stage(c);
    CHECK(!rep.swap_approved, "a removed invariant refuses the swap");
    CHECK(rep.first_missing_leg == "constitution_check", "the constitution leg is named");
    CHECK(rep.refusal_code == "RED:CONSTITUTION_VIOLATION:rights_default_deny_export",
          "the refusal names the removed invariant");
    return true;
}

/* An invariant the candidate cannot measure is NODATA and refuses. */
bool test_constitution_unmeasurable_nodata() {
    SelfUpgradeController ctrl(lkg_fixture(), 1000);
    StagedCandidate c = fully_evidenced();
    Constitution cons = canonical_constitution();
    for (auto& inv : cons.invariants) {
        if (inv.id == InvariantId::RingAbiLayout) inv.measurable = false;
    }
    cons.schema_hash = constitution_schema_hash(cons);
    c.constitution   = cons;

    const UpgradeGateReport rep = ctrl.evaluate_and_stage(c);
    CHECK(!rep.swap_approved, "an unmeasurable invariant refuses the swap");
    CHECK(rep.first_missing_leg == "constitution_check", "the constitution leg is named");
    CHECK(rep.refusal_code == "NODATA:constitution-unmeasured:ring_abi_layout",
          "the refusal is typed NODATA with the invariant id");
    return true;
}

/* A shadow-equal fixture passes; the numeric path is exercised by echo. */
bool test_shadow_equal_passes() {
    SelfUpgradeController ctrl(lkg_fixture(), 1000);
    StagedCandidate c = fully_evidenced();
    c.constitution    = canonical_constitution();
    c.shadow_configured          = true;
    c.shadow.old_binary          = "/bin/echo";
    c.shadow.new_binary          = "/bin/echo";
    c.shadow.fixture.argv        = {"42"};
    c.shadow.fixture.repetitions = 3;
    c.shadow.tost_margin        = 0.05;
    /* The stdout TOST above stays exact (identical binaries, margin 0.05). The
     * telemetry leg compares child CPU time, which is noisy on a loaded
     * multi-lane host; a wide MDE keeps that leg a real measurement instead of
     * a scheduler-dependent coin flip. */
    c.shadow.telemetry_margin_ms = 1000.0;

    const UpgradeGateReport rep = ctrl.evaluate_and_stage(c);
    CHECK(rep.swap_approved,
          "a constitution-preserving, shadow-equal candidate is approved: " +
              rep.first_missing_leg + ":" + rep.refusal_code);
    CHECK(rep.legs[static_cast<std::size_t>(UpgradeLeg::ShadowRun)].probe.measured,
          "the shadow leg is measured");
    CHECK(ctrl.belief_ledger().size() == 1, "the shadow run records one belief entry");
    CHECK(ctrl.belief_ledger().back().decision == "accept", "equivalence accepts the hypothesis");
    CHECK(ctrl.belief_ledger().back().posterior > ctrl.belief_ledger().back().prior,
          "equivalence raises the posterior");

    const ShadowRunResult direct = run_shadow(c.shadow);
    CHECK(direct.code == "OK" && direct.equivalent, "the shadow run reports equivalence");
    CHECK(direct.pairs == 3, "every paired run is counted");
    return true;
}

/* A divergent exit code blocks the swap and is typed. */
bool test_shadow_divergence_blocks() {
    SelfUpgradeController ctrl(lkg_fixture(), 1000);
    StagedCandidate c = fully_evidenced();
    c.shadow_configured          = true;
    c.shadow.old_binary          = "/bin/true";
    c.shadow.new_binary          = "/bin/false";
    c.shadow.fixture.repetitions = 3;

    const UpgradeGateReport rep = ctrl.evaluate_and_stage(c);
    CHECK(!rep.swap_approved, "a divergent shadow run blocks the swap");
    CHECK(rep.first_missing_leg == "shadow_run", "the shadow leg is named");
    CHECK(rep.refusal_code == "RED:SHADOW_DIVERGENCE:exit_code",
          "the divergence is typed by field");
    CHECK(ctrl.belief_ledger().size() == 1, "the divergent run still records a belief entry");
    CHECK(ctrl.belief_ledger().back().decision == "reject", "divergence rejects the hypothesis");
    return true;
}

/* A binary that cannot run is NODATA, never a pass. */
bool test_shadow_unrunnable_nodata() {
    SelfUpgradeController ctrl(lkg_fixture(), 1000);
    StagedCandidate c = fully_evidenced();
    c.shadow_configured          = true;
    c.shadow.old_binary          = "/bin/true";
    c.shadow.new_binary          = (scratch_root() / "definitely-not-a-binary").string();
    c.shadow.fixture.repetitions = 3;

    const UpgradeGateReport rep = ctrl.evaluate_and_stage(c);
    CHECK(!rep.swap_approved, "an unrunnable binary refuses the swap");
    CHECK(rep.first_missing_leg == "shadow_run", "the shadow leg is named");
    CHECK(rep.refusal_code == "NODATA:shadow-new-binary-unrunnable",
          "the refusal is typed NODATA");
    return true;
}

/* A lowered strength is a weakening and is refused. */
bool test_constitution_weakening_refused() {
    SelfUpgradeController ctrl(lkg_fixture(), 1000);
    StagedCandidate c = fully_evidenced();
    Constitution cons = canonical_constitution();
    for (auto& inv : cons.invariants) {
        if (inv.id == InvariantId::NoUnsignedMutation) inv.strength = 0;
    }
    cons.schema_hash = constitution_schema_hash(cons);
    c.constitution   = cons;

    const UpgradeGateReport rep = ctrl.evaluate_and_stage(c);
    CHECK(!rep.swap_approved, "a weakened invariant refuses the swap");
    CHECK(rep.refusal_code == "RED:CONSTITUTION_VIOLATION:no_unsigned_mutation",
          "the weakened invariant is named");
    return true;
}

/* The constitution and shadow decisions are deterministic. */
bool test_next_gen_determinism() {
    StagedCandidate c = fully_evidenced();
    c.constitution    = canonical_constitution();
    c.shadow_configured          = true;
    c.shadow.old_binary          = "/bin/echo";
    c.shadow.new_binary          = "/bin/echo";
    c.shadow.fixture.argv        = {"7"};
    c.shadow.fixture.repetitions = 3;
    c.shadow.telemetry_margin_ms = 1000.0; /* CPU-time telemetry is load-noisy */

    SelfUpgradeController a(lkg_fixture(), 1000);
    SelfUpgradeController b(lkg_fixture(), 1000);
    const UpgradeGateReport ra = a.evaluate_and_stage(c);
    const UpgradeGateReport rb = b.evaluate_and_stage(c);
    CHECK(ra.swap_approved == rb.swap_approved, "next-gen approval is deterministic");
    CHECK(ra.refusal_code == rb.refusal_code, "next-gen refusal code is deterministic");
    CHECK(a.belief_ledger().size() == b.belief_ledger().size(),
          "belief-ledger size is deterministic");
    CHECK(a.belief_ledger().back().decision == b.belief_ledger().back().decision,
          "belief decision is deterministic");
    return true;
}

/* ---------------------------------------------- four-leg receipt gate --- */

struct FakeRunner {
    std::map<std::string, CommandResult> results;

    CommandRunner fn() {
        return [this](const std::string& cmd) -> CommandResult {
            const auto it = results.find(cmd);
            if (it == results.end()) {
                return CommandResult{false, -1, false, 0, "", "", "cannot-exec"};
            }
            return it->second;
        };
    }
};

CommandResult ok_cmd(const std::string& out = {}) {
    return CommandResult{true, 0, false, 0, out, "", "exited"};
}

DualIssuerApproval dual_approval(const std::string& issuer_id) {
    DualIssuerApproval a;
    a.issuer_id         = issuer_id;
    a.issuer_key_sha256 = cyber::core::sha256_hex("upgrade-key|" + issuer_id);
    a.approval_sha256   = cyber::core::sha256_hex("upgrade-approve|" + issuer_id);
    a.approved          = true;
    return a;
}

Proposal base_proposal() {
    Proposal p;
    p.id             = "prop-1";
    p.proposer       = "builder";
    p.verifier       = "independent-judge";
    p.candidate_dir  = (scratch_root() / "cand").string();
    p.baseline_dir   = (scratch_root() / "base").string();
    p.artifact_path  = (scratch_root() / "artifact").string();
    p.backup_dir     = (scratch_root() / "backup").string();
    p.epoch          = 1;
    p.issuers        = {dual_approval("issuer-a"), dual_approval("issuer-b")};
    p.sha256         = proposal_sha256(p);
    return p;
}

GateConfig base_gate() {
    GateConfig cfg;
    cfg.build_command = "build";
    cfg.abi_command   = "abi";
    cfg.test_command  = "test";
    cfg.bench_command = "bench";
    cfg.bench_baseline = 100.0;
    cfg.bench_mde      = 10.0;
    return cfg;
}

FakeRunner good_runner() {
    FakeRunner r;
    r.results["build"] = ok_cmd();
    r.results["abi"]   = ok_cmd();
    r.results["test"]  = ok_cmd();
    r.results["bench"] = ok_cmd("125\n");
    return r;
}

std::vector<LegReceipt> chained(std::vector<LegReceipt> rs, const Proposal& p) {
    for (auto& r : rs) r.sha256 = receipt_sha256(r, proposal_sha256(p));
    return rs;
}

bool test_gate_all_legs_approved() {
    const Proposal p = base_proposal();
    GateConfig cfg   = base_gate();
    FakeRunner run   = good_runner();
    cfg.runner       = run.fn();

    const auto receipts = chained(measure_legs(p, cfg), p);
    std::string why;
    CHECK(verify_proposal(p, receipts, &why), "all four measured legs approve");
    CHECK(why.empty(), "approval leaves no refusal reason");
    CHECK(receipts.size() == static_cast<std::size_t>(GateLeg::Count),
          "one receipt per gate leg");
    for (const auto& r : receipts) CHECK(r.measured && r.ok, "every leg is measured and ok");
    return true;
}

bool test_gate_unmeasured_leg_refused() {
    const Proposal p = base_proposal();
    GateConfig cfg   = base_gate();
    FakeRunner run   = good_runner();
    run.results.erase("abi");
    cfg.runner = run.fn();

    const auto receipts = chained(measure_legs(p, cfg), p);
    std::string why;
    CHECK(!verify_proposal(p, receipts, &why), "an unmeasured leg blocks approval");
    CHECK(why == "NODATA:abi:NODATA:abi:cannot-exec",
          "the refusal is typed NODATA:<leg>:<reason>");
    return true;
}

bool test_gate_tampered_receipt_refused() {
    const Proposal p = base_proposal();
    GateConfig cfg   = base_gate();
    FakeRunner run   = good_runner();
    cfg.runner       = run.fn();

    auto receipts = chained(measure_legs(p, cfg), p);
    CHECK(verify_proposal(p, receipts, nullptr), "the untampered set verifies");
    receipts[2].evidence = "test:ok-but-lied"; /* sha no longer matches */
    std::string why;
    CHECK(!verify_proposal(p, receipts, &why), "a tampered receipt is refused");
    CHECK(why == "RED:TAMPERED_RECEIPT:test", "the first bad leg is named");
    return true;
}

bool test_gate_bench_within_noise() {
    const Proposal p = base_proposal();
    GateConfig cfg   = base_gate();
    FakeRunner run   = good_runner();
    run.results["bench"] = ok_cmd("105\n"); /* +5 vs baseline 100, MDE 10 */
    cfg.runner           = run.fn();

    const auto receipts = chained(measure_legs(p, cfg), p);
    std::string why;
    CHECK(!verify_proposal(p, receipts, &why), "a bench inside the noise band is not approved");
    CHECK(why.find("within-noise") != std::string::npos,
          "the bench refusal names the noise band");
    return true;
}

bool test_gate_proposal_sha_determinism() {
    const Proposal a = base_proposal();
    Proposal b       = a;
    b.sha256.clear();
    CHECK(proposal_sha256(a) == proposal_sha256(b),
          "the proposal sha is deterministic over the same fields");
    b.candidate_dir = (scratch_root() / "cand-other").string();
    CHECK(proposal_sha256(a) != proposal_sha256(b),
          "a changed field changes the proposal sha");
    return true;
}

bool test_gate_verifier_equals_proposer() {
    Proposal p  = base_proposal();
    GateConfig cfg = base_gate();
    FakeRunner run = good_runner();
    cfg.runner     = run.fn();
    auto receipts  = chained(measure_legs(p, cfg), p);

    p.verifier = p.proposer;
    p.sha256   = proposal_sha256(p);
    for (auto& r : receipts) r.sha256 = receipt_sha256(r, proposal_sha256(p));

    std::string why;
    CHECK(!verify_proposal(p, receipts, &why), "the producer may not judge itself");
    CHECK(why == "RED:PRODUCER_IS_JUDGE", "self-verification is named and refused");
    return true;
}

/* REQ-A09-02: promotion requires two DISTINCT issuers at the current epoch. */
bool test_gate_dual_issuer_lease_refusals() {
    GateConfig cfg   = base_gate();
    FakeRunner run   = good_runner();
    cfg.runner       = run.fn();

    {
        Proposal p = base_proposal();
        const auto receipts = chained(measure_legs(p, cfg), p);
        std::string why;
        CHECK(verify_proposal(p, receipts, &why),
              "two distinct issuers at the current epoch approve");
        CHECK(why.empty(), "approval leaves no refusal reason");
    }
    /* Same issuer id twice is refused. */
    {
        Proposal p = base_proposal();
        p.issuers = {dual_approval("issuer-a"), dual_approval("issuer-a")};
        p.sha256  = proposal_sha256(p);
        const auto receipts = chained(measure_legs(p, cfg), p);
        std::string why;
        CHECK(!verify_proposal(p, receipts, &why), "a same-issuer pair is refused");
        CHECK(why == "RED:DUAL_ISSUER:SAME_ISSUER", "same issuer is named");
    }
    /* Distinct ids sharing one key fingerprint is the same issuer. */
    {
        Proposal p = base_proposal();
        const std::string shared_key = cyber::core::sha256_hex("shared-upgrade-key");
        p.issuers = {dual_approval("issuer-a"), dual_approval("issuer-b")};
        p.issuers[0].issuer_key_sha256 = shared_key;
        p.issuers[1].issuer_key_sha256 = shared_key;
        p.sha256 = proposal_sha256(p);
        const auto receipts = chained(measure_legs(p, cfg), p);
        std::string why;
        CHECK(!verify_proposal(p, receipts, &why), "a shared issuer key is refused");
        CHECK(why == "RED:DUAL_ISSUER:SAME_ISSUER", "shared key is same issuer");
    }
    /* Half-redeem: only one approval is actually approved. */
    {
        Proposal p = base_proposal();
        p.issuers[1].approved = false;
        p.sha256 = proposal_sha256(p);
        const auto receipts = chained(measure_legs(p, cfg), p);
        std::string why;
        CHECK(!verify_proposal(p, receipts, &why), "a half-approved pair is refused");
        CHECK(why == "RED:DUAL_ISSUER:HALF_REDEEM", "half-redeem is named");
    }
    /* Missing issuers fail closed with typed NODATA. */
    {
        Proposal p = base_proposal();
        p.issuers.clear();
        p.sha256 = proposal_sha256(p);
        const auto receipts = chained(measure_legs(p, cfg), p);
        std::string why;
        CHECK(!verify_proposal(p, receipts, &why), "missing issuers are refused");
        CHECK(why == "NODATA:DUAL_ISSUER:MISSING_ISSUER", "missing issuer is typed NODATA");
    }
    /* Stale epoch: proposal epoch 1 presented when current epoch is 2. */
    {
        Proposal p = base_proposal();
        p.epoch  = 1;
        p.sha256 = proposal_sha256(p);
        const auto receipts = chained(measure_legs(p, cfg), p);
        std::string why;
        CHECK(!verify_proposal(p, receipts, &why, 2), "a stale epoch is refused");
        CHECK(why == "RED:DUAL_ISSUER:STALE_EPOCH", "stale epoch is named");
    }
    return true;
}

/* REQ-A09-02 in the staged-candidate promotion path: dual-issuer lease at the
 * controller's current epoch, fail closed on same-issuer / half-redeem /
 * stale-epoch / replay, and legacy candidates without lease fields unchanged. */
bool test_evaluate_dual_issuer_lease_promotion() {
    auto dual_candidate = [](uint64_t epoch, const char* issuer_a, const char* issuer_b) {
        StagedCandidate c = fully_evidenced();
        c.patch_sha = "staged_sha_dual";
        c.dual_lease.required = true;
        c.dual_lease.epoch    = epoch;
        c.dual_lease.approvals = {dual_approval(issuer_a), dual_approval(issuer_b)};
        return c;
    };

    /* Same issuer refused. */
    {
        SelfUpgradeController ctrl(lkg_fixture(), 1000);
        const UpgradeGateReport rep =
            ctrl.evaluate_and_stage(dual_candidate(ctrl.promotion_epoch(), "issuer-a", "issuer-a"));
        CHECK(!rep.swap_approved, "same-issuer dual lease never promotes");
        CHECK(rep.refusal_code == "RED:DUAL_ISSUER:SAME_ISSUER",
              "same issuer refusal is typed");
        CHECK(!rep.dual_issuer_lease_verified, "no lease verification on refusal");
        CHECK(!ctrl.pending_restart(), "no restart armed on refusal");
        CHECK(ctrl.promotion_epoch() == 1, "epoch does not advance on refusal");
    }
    /* Half-redeem refused. */
    {
        SelfUpgradeController ctrl(lkg_fixture(), 1000);
        StagedCandidate c = dual_candidate(ctrl.promotion_epoch(), "issuer-a", "issuer-b");
        c.dual_lease.approvals[1].approved = false;
        const UpgradeGateReport rep = ctrl.evaluate_and_stage(c);
        CHECK(!rep.swap_approved, "half-redeem dual lease never promotes");
        CHECK(rep.refusal_code == "RED:DUAL_ISSUER:HALF_REDEEM",
              "half-redeem refusal is typed");
        CHECK(!ctrl.pending_restart(), "no restart armed on half-redeem");
    }
    /* Stale epoch refused (old epoch after promotion advanced it). */
    {
        SelfUpgradeController ctrl(lkg_fixture(), 1000);
        StagedCandidate first = dual_candidate(ctrl.promotion_epoch(), "issuer-a", "issuer-b");
        const UpgradeGateReport ok = ctrl.evaluate_and_stage(first);
        CHECK(ok.swap_approved, "distinct issuers at current epoch approve");
        CHECK(ok.dual_issuer_lease_verified, "dual lease evidence is recorded");
        CHECK(ok.issuer_a == "issuer-a" && ok.issuer_b == "issuer-b",
              "issuer identities are recorded on the report");
        CHECK(ok.promotion_epoch == 1, "approval reports the used epoch");
        CHECK(ctrl.promotion_epoch() == 2, "approval advances the promotion epoch");

        /* Replaying the exact same request is refused. */
        const UpgradeGateReport replay = ctrl.evaluate_and_stage(first);
        CHECK(!replay.swap_approved, "replayed promotion is refused");
        CHECK(replay.refusal_code == "RED:DUAL_ISSUER:REPLAY",
              "replay refusal is typed");

        /* A new candidate presenting the stale epoch is refused. */
        StagedCandidate stale = dual_candidate(1, "issuer-a", "issuer-b");
        stale.patch_sha = "staged_sha_dual_stale";
        const UpgradeGateReport stale_rep = ctrl.evaluate_and_stage(stale);
        CHECK(!stale_rep.swap_approved, "stale-epoch promotion is refused");
        CHECK(stale_rep.refusal_code == "RED:DUAL_ISSUER:STALE_EPOCH",
              "stale epoch refusal is typed");

        /* A fresh controller restoring the persisted consumption key refuses
         * the same lease as a replay across process restarts. */
        const std::string accepted_key = promotion_consumption_key(
            first.patch_sha, first.dual_lease.epoch, first.dual_lease.approvals);
        CHECK(!accepted_key.empty(), "an accepted lease reports its consumption key");
        CHECK(accepted_key != promotion_consumption_key(
                                   first.patch_sha, first.dual_lease.epoch + 1,
                                   first.dual_lease.approvals),
              "the consumption key is epoch-bound");
        SelfUpgradeController restored(lkg_fixture(), 1000);
        restored.set_promotion_epoch(1);
        restored.mark_promotion_consumed(accepted_key);
        CHECK(restored.consumed_promotions().count(accepted_key) == 1,
              "the consumption key is restorable");
        const UpgradeGateReport restored_replay = restored.evaluate_and_stage(first);
        CHECK(!restored_replay.swap_approved, "a restored consumption key refuses replay");
        CHECK(restored_replay.refusal_code == "RED:DUAL_ISSUER:REPLAY",
              "cross-process replay refusal is typed");
    }
    /* Missing issuers fail closed; controller policy enforces dual control. */
    {
        SelfUpgradeController ctrl(lkg_fixture(), 1000);
        StagedCandidate c = fully_evidenced();
        c.dual_lease.required = true;
        c.dual_lease.epoch    = ctrl.promotion_epoch();
        const UpgradeGateReport rep = ctrl.evaluate_and_stage(c);
        CHECK(!rep.swap_approved, "missing issuers never promote");
        CHECK(rep.refusal_code == "NODATA:DUAL_ISSUER:MISSING_ISSUER",
              "missing issuers are typed NODATA");

        /* Two issuers but one unsigned approval is a half redemption. */
        StagedCandidate sig = fully_evidenced();
        sig.dual_lease.required = true;
        sig.dual_lease.epoch    = ctrl.promotion_epoch();
        sig.dual_lease.approvals = {dual_approval("issuer-a"), dual_approval("issuer-b")};
        sig.dual_lease.approvals[1].approval_sha256.clear();
        const UpgradeGateReport sig_rep = ctrl.evaluate_and_stage(sig);
        CHECK(!sig_rep.swap_approved, "an unsigned approval never promotes");
        CHECK(sig_rep.refusal_code == "RED:DUAL_ISSUER:HALF_REDEEM",
              "missing signature is a typed half-redeem");
        CHECK(ctrl.promotion_epoch() == 1, "refusals never advance the epoch");

        SelfUpgradeController strict(lkg_fixture(), 1000);
        strict.set_require_dual_issuer_leases(true);
        CHECK(strict.require_dual_issuer_leases(), "strict dual-control policy is set");
        const UpgradeGateReport strict_rep = strict.evaluate_and_stage(fully_evidenced());
        CHECK(!strict_rep.swap_approved, "strict controller refuses unleased promotion");
        CHECK(strict_rep.refusal_code == "NODATA:DUAL_ISSUER:MISSING_ISSUER",
              "strict controller fails closed with typed NODATA");
    }
    /* Legacy controller default path remains backward compatible. */
    {
        SelfUpgradeController legacy(lkg_fixture(), 1000);
        const UpgradeGateReport rep = legacy.evaluate_and_stage(fully_evidenced());
        CHECK(rep.swap_approved, "legacy single-verifier promotion still approves");
        CHECK(!rep.dual_issuer_lease_verified, "legacy path records no dual lease");
    }
    return true;
}

bool test_transaction_rollback_byte_identical() {
    const fs::path dir = fresh_dir("txn");

    const std::string artifact = (dir / "cyberd").string();
    const std::string candidate = (dir / "cyberd.new").string();
    const std::string backup    = (dir / "lkg").string();
    const std::string original  = "ORIGINAL-LKG-BYTES\n";
    const std::string next      = "CANDIDATE-BYTES\n";
    {
        std::ofstream(artifact, std::ios::binary) << original;
        std::ofstream(candidate, std::ios::binary) << next;
    }

    UpgradeTransaction tx(artifact, backup);
    std::string err;
    CHECK(tx.stage(candidate, &err), "stage snapshots and stages");
    CHECK(tx.has_snapshot(), "stage records a snapshot");
    CHECK(tx.snapshot_sha256() == cyber::core::sha256_hex(original),
          "the snapshot sha is the live artifact sha");
    CHECK(fs::exists(fs::path(backup) / "last-known-good"), "the snapshot is persisted");
    CHECK(fs::exists(fs::path(backup) / "snapshot-receipt.json"), "the snapshot receipt is persisted");

    std::string live;
    {
        std::ifstream in(artifact, std::ios::binary);
        live.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    }
    CHECK(live == original, "stage does not mutate the live artifact");

    CHECK(tx.commit(&err), "commit installs the candidate");
    {
        std::ifstream in(artifact, std::ios::binary);
        live.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    }
    CHECK(live == next, "commit replaced the live artifact");

    /* A leg fails after staging: the caller rolls back. */
    CHECK(tx.rollback(&err), "rollback restores the snapshot");
    {
        std::ifstream in(artifact, std::ios::binary);
        live.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    }
    CHECK(live == original, "rollback restores the tree byte-identically");
    CHECK(cyber::core::sha256_hex(live) == tx.snapshot_sha256(),
          "the restored sha matches the snapshot");
    CHECK(fs::exists(fs::path(backup) / "last-known-good"),
          "rollback never deletes the baseline artifact");
    g_emit.txn_rollback_identical =
        live == original && cyber::core::sha256_hex(live) == tx.snapshot_sha256();
    return true;
}

bool test_transaction_rollback_without_snapshot() {
    const fs::path dir = fresh_dir("txn_empty");
    {
        std::ofstream(dir / "cyberd") << "LIVE\n";
    }
    UpgradeTransaction tx((dir / "cyberd").string(), (dir / "lkg").string());
    std::string err;
    CHECK(!tx.rollback(&err), "rollback without a snapshot is refused");
    CHECK(err == "NODATA:rollback-no-snapshot", "the refusal is typed");
    return true;
}

/* ------------------------------- header API helpers ---------------------- */

std::string read_all(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

void write_all(const fs::path& p, std::string_view data) {
    std::error_code ec;
    fs::create_directories(p.parent_path(), ec);
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    out.write(data.data(), static_cast<std::streamsize>(data.size()));
}

/* Directory holding the four shipped artifacts, resolved explicitly:
 *   1. $CYBER_TEST_ARTIFACT_DIR - this test's focused-run override;
 *   2. $CYBER_BUILD_DIR         - the repo-wide build-directory convention;
 *   3. this executable's own directory - `make test` builds `all` there.
 * The directory is then validated by artifact_dir_problem(): a stale sibling
 * binary is a named refusal, never a flaky four-leg outcome. */
std::string full_artifact_dir() {
    if (const char* env = std::getenv("CYBER_TEST_ARTIFACT_DIR"); env != nullptr && *env) {
        return env;
    }
    if (const char* env = std::getenv("CYBER_BUILD_DIR"); env != nullptr && *env) {
        return env;
    }
    std::error_code ec;
    const fs::path exe = fs::read_symlink("/proc/self/exe", ec);
    if (ec) return {};
    return exe.parent_path().string();
}

#if defined(__SANITIZE_THREAD__) || defined(__SANITIZE_ADDRESS__)
/* Sanitizer build artifacts carry hundreds of MiB to 1.4 GiB of debug info (the
 * instrumented libcyber_harness.so is ~350 MiB under TSan and ~1.4 GiB under
 * ASan). Every four-leg and CLI case hashes/copies them repeatedly (tree_sha,
 * candidate manifest, LKG snapshot, CLI stage), and that hashing/copying - not
 * a hang - is what exceeds the sanitizer sweep cap (measured test_self_upgrade
 * TIMED_OUT at 900 s under ASan). Strip only the debug sections into a scratch
 * copy once: code, symbol table, ABI stamp, canary behaviour and every
 * assertion are unchanged, only the input is smaller. The native lane keeps
 * the full artifacts. */
std::string reduced_artifact_dir(const std::string& full) {
    if (full.empty()) return full;
    const fs::path dst = scratch_root() / "artifacts-reduced";
    std::error_code ec;
    fs::create_directories(dst, ec);
    for (const char* name : {"libcyber_harness.so", "cyberd", "cyber", "cyber-mcp"}) {
        const fs::path out = dst / name;
        fs::copy_file(fs::path(full) / name, out, fs::copy_options::overwrite_existing, ec);
        if (ec) {
            std::cerr << "test_self_upgrade: reduced artifacts: copy failed for " << name
                      << ": " << ec.message() << " (using full artifacts)\n";
            return full;
        }
        /* Debug sections only: the R19 scan reads the symbol table with nm,
         * so --strip-unneeded would turn leg 3 into r19-oracle-empty. */
        const std::string cmd = "strip --strip-debug '" + out.string() + "' 2>/dev/null";
        if (std::system(cmd.c_str()) != 0) {
            std::cerr << "test_self_upgrade: reduced artifacts: strip failed for " << name
                      << " (using full artifacts)\n";
            return full;
        }
    }
    std::cout << "test_self_upgrade: sanitizer reduced artifacts at " << dst << "\n";
    return dst.string();
}
#endif

std::string artifact_dir() {
    const std::string full = full_artifact_dir();
#if defined(__SANITIZE_THREAD__) || defined(__SANITIZE_ADDRESS__)
    static const std::string reduced = reduced_artifact_dir(full);
    return reduced;
#else
    return full;
#endif
}

/* Directory holding test fixtures. Resolved explicitly so the canonical
 * `./build/test_self_upgrade --case ...` probe (cwd = repo root) and a
 * `make test` run agree:
 *   1. $CYBER_TEST_FIXTURE_DIR - focused-run override;
 *   2. tests/fixtures relative to the current directory;
 *   3. tests/fixtures found by walking up from this executable's directory.
 * Empty means unresolved, which the caller reports as a typed NODATA. */
std::string fixture_dir() {
    if (const char* env = std::getenv("CYBER_TEST_FIXTURE_DIR"); env != nullptr && *env) {
        return env;
    }
    std::error_code ec;
    if (fs::is_directory("tests/fixtures", ec)) return "tests/fixtures";
    const fs::path exe = fs::read_symlink("/proc/self/exe", ec);
    if (ec) return {};
    for (fs::path p = exe.parent_path();; p = p.parent_path()) {
        if (fs::is_directory(p / "tests/fixtures", ec)) return (p / "tests/fixtures").string();
        if (p == p.parent_path() || p.empty()) break;
    }
    return {};
}

std::string captured_stdout(const std::string& cmd) {
    std::string out;
    FILE* pipe = ::popen(cmd.c_str(), "r");
    if (pipe == nullptr) return out;
    char buf[4096];
    std::size_t n = 0;
    while ((n = std::fread(buf, 1, sizeof buf, pipe)) > 0) out.append(buf, n);
    ::pclose(pipe);
    return out;
}

/* Empty when `dir` holds a complete, coherent artifact set; otherwise the
 * typed reason. Coherent means cyberd runs and reports the ABI this test was
 * compiled against, so a stale sibling can never masquerade as a candidate. */
std::string artifact_dir_problem(const std::string& dir) {
    if (dir.empty()) return "NODATA:artifact-dir-unresolved";
    for (const char* name : {"libcyber_harness.so", "cyberd", "cyber", "cyber-mcp"}) {
        if (!fs::is_regular_file(fs::path(dir) / name)) {
            return std::string("NODATA:artifact-absent:") + name;
        }
    }
    const std::string out = captured_stdout("'" + dir + "/cyberd' --version 2>/dev/null");
    const std::string token = "abi=";
    const std::size_t pos = out.find(token);
    if (pos == std::string::npos) return "NODATA:cyberd-abi-unreported";
    std::size_t end = pos + token.size();
    while (end < out.size() && !std::isspace(static_cast<unsigned char>(out[end]))) ++end;
    const std::string raw = out.substr(pos + token.size(), end - pos - token.size());
    char* parse_end = nullptr;
    const unsigned long abi = std::strtoul(raw.c_str(), &parse_end, 0);
    if (parse_end == raw.c_str() || *parse_end != '\0') {
        return "NODATA:cyberd-abi-unparseable:" + raw;
    }
    if (abi != CYBER_HARNESS_ABI_VERSION) {
        std::ostringstream oss;
        oss << "RED:stale-artifacts:cyberd-abi=" << raw << "!=0x" << std::hex
            << CYBER_HARNESS_ABI_VERSION
            << " (set CYBER_TEST_ARTIFACT_DIR or rebuild all)";
        return oss.str();
    }
    return {};
}

bool is_hex64(const std::string& s) {
    return s.size() == 64 && std::all_of(s.begin(), s.end(), [](char c) {
               return std::isxdigit(static_cast<unsigned char>(c)) != 0;
           });
}

std::optional<bool> json_bool_field(const std::string& text, const std::string& key) {
    const std::string needle = "\"" + key + "\"";
    std::size_t p = text.find(needle);
    if (p == std::string::npos) return std::nullopt;
    p = text.find(':', p + needle.size());
    if (p == std::string::npos) return std::nullopt;
    ++p;
    while (p < text.size() && std::isspace(static_cast<unsigned char>(text[p]))) ++p;
    if (text.compare(p, 4, "true") == 0) return true;
    if (text.compare(p, 5, "false") == 0) return false;
    return std::nullopt;
}

/* Runs fn in a child so a function that std::exit()s (the boot canary) can be
 * observed. Returns the raw waitpid status. */
int run_in_child(const std::function<void()>& fn) {
    std::cout.flush();
    std::cerr.flush();
    const pid_t pid = ::fork();
    if (pid == 0) {
        fn();
        std::_Exit(0);
    }
    if (pid < 0) return -1;
    int status = 0;
    if (::waitpid(pid, &status, 0) < 0) return -1;
    return status;
}

/* ------------------------- four-leg sovereignty API ---------------------- */

/* The canonical receipt preimage is public (independent_verify.hpp); the test
 * reproduces it with core.hpp's sha256 so a real, verifiable ledger can be
 * written without pulling in any implementation header. */
std::string canonical_receipt_sha(const std::string& id, const std::string& producer,
                                 const std::string& payload, const std::string& parent) {
    const auto field = [](std::string& out, const char* name, const std::string& value) {
        out += name;
        out += '=';
        out += std::to_string(value.size());
        out += ':';
        out += value;
        out += '\n';
    };
    std::string bytes = "cyber.receipt.v1\n";
    field(bytes, "id", id);
    field(bytes, "producer", producer);
    field(bytes, "payload", payload);
    field(bytes, "chain_parent", parent);
    return cyber::core::sha256_hex(bytes);
}

std::string receipt_line(const std::string& id, const std::string& producer,
                         const std::string& payload, const std::string& parent,
                         bool honest_sha = true) {
    std::string sha = canonical_receipt_sha(id, producer, payload, parent);
    if (!honest_sha) sha = std::string(64, 'e');
    return "{\"id\":\"" + id + "\",\"producer\":\"" + producer + "\",\"payload\":\"" +
           payload + "\",\"sha256\":\"" + sha + "\",\"chain_parent\":\"" + parent + "\"}\n";
}

void write_ledger(const fs::path& path, bool valid_chain) {
    const std::string sha0 = canonical_receipt_sha("r0", "cyberd", "p0", "");
    const std::string parent1 = valid_chain ? sha0 : std::string(64, 'd');
    write_all(path, receipt_line("r0", "cyberd", "p0", "") +
                        receipt_line("r1", "cyberd", "p1", parent1));
}

FourLegOptions full_leg_options(const std::string& lkg, const fs::path& upgrade) {
    FourLegOptions o;
    o.lkg_build_dir                    = lkg;
    o.upgrade_dir                      = upgrade.string();
    o.mutation_kill_rate               = 0.9;
    o.verifier_power_score             = 0.8;
    o.tost_measured                    = true;
    o.tost_equivalent                  = true;
    o.provenance_key_verified_measured = true;
    o.provenance_key_verified          = true;
    o.oracle_isolation_measured        = true;
    o.oracle_isolation_verified        = true;
    o.self_check_baseline_admissible   = 1;
    /* A liveness bound, not a performance assertion: the real self-check boots
     * several canaries, so a loaded machine must not turn a slow-but-correct
     * run into a leg-4 timeout. A genuine hang is still killed and refused.
     * TSan instruments every probe: the same self-check measured 133 s under
     * TSan (vs ~13 s native), so the bound is scaled for the sanitizer lane. */
    o.timeout_ms = kThreadSanitizer ? 300000 : 120000;
    return o;
}

std::string describe(const FourLegEvidence& ev) {
    return "first=" + (ev.first_failing_leg.empty() ? std::string("-") : ev.first_failing_leg) +
           " leg1=" + ev.leg1_build_and_abi.code + " leg2=" + ev.leg2_replay.code +
           " leg3=" + ev.leg3_constitution.code + " leg4=" + ev.leg4_self_check.code;
}

/* Measured && ok legs, exactly what all_passed() requires of each one. */
int passed_leg_count(const FourLegEvidence& ev) {
    int n = 0;
    for (const FourLegResult* leg : {&ev.leg1_build_and_abi, &ev.leg2_replay,
                                     &ev.leg3_constitution, &ev.leg4_self_check}) {
        if (leg->measured && leg->ok) ++n;
    }
    return n;
}

/* Records one really measured four-leg control into the G09 artifact facts.
 * Each leg is typed from its probe, so a NODATA leg stays NODATA instead of
 * becoming a pass. Leg 1 folds build and ABI together: its detail says which
 * half failed ("build_not_ok:..." vs "abi_ok:..."), and the other half is then
 * honestly left unmeasured. */
void record_four_leg(const FourLegEvidence& ev) {
    const FourLegResult& l1 = ev.leg1_build_and_abi;
    if (l1.measured && l1.ok) {
        g_emit.build_ok = true;
        g_emit.abi_ok   = true;
    } else if (l1.measured && l1.detail.rfind("abi_ok", 0) == 0) {
        g_emit.build_ok = true;  /* the artifacts built and ran... */
        g_emit.abi_ok   = false; /* ...but the ABI stamp mismatched */
    } else if (l1.measured) {
        g_emit.build_ok = false;
    }
    if (ev.leg2_replay.measured) g_emit.replay_ok = ev.leg2_replay.ok;
    if (ev.leg3_constitution.measured) g_emit.constitution_ok = ev.leg3_constitution.ok;
    if (ev.leg4_self_check.measured) g_emit.self_check_ok = ev.leg4_self_check.ok;
    g_emit.sovereignty_legs_passed   = passed_leg_count(ev);
    g_emit.first_failing_leg_measured = true;
    g_emit.first_failing_leg         = ev.first_failing_leg;
}

/* One four-leg case with its own inputs: a fresh control-ledger repo, upgrade
 * state root, LKG tree and candidate tree. The two trees link the one validated
 * artifact set (every leg only reads them), so a case never inherits a sibling
 * case's leftovers and never shares a scratch path with another process. */
struct FourLegCase {
    fs::path repo;
    fs::path upgrade;
    fs::path lkg;
    fs::path candidate;
    fs::path ledger;

    FourLegOptions options() const { return full_leg_options(lkg.string(), upgrade); }
};

FourLegCase make_four_leg_case(const std::string& label, const std::string& artifacts,
                               bool candidate_has_artifacts = true) {
    FourLegCase c;
    const fs::path root = fresh_dir(label);
    c.repo              = root / "repo";
    c.upgrade           = root / "upgrade";
    c.lkg               = root / "lkg";
    c.candidate         = root / "candidate";
    std::error_code ec;
    for (const fs::path& d : {c.repo, c.upgrade, c.lkg, c.candidate}) {
        fs::create_directories(d, ec);
    }
    for (const char* name : {"libcyber_harness.so", "cyberd", "cyber", "cyber-mcp"}) {
        const fs::path source = fs::absolute(fs::path(artifacts) / name, ec);
        for (const fs::path& dest : {c.lkg / name,
                                     candidate_has_artifacts ? c.candidate / name : fs::path{}}) {
            if (dest.empty()) continue;
            std::error_code link_ec;
            fs::create_symlink(source, dest, link_ec);
            if (link_ec) {
                fs::copy_file(source, dest, fs::copy_options::overwrite_existing, link_ec);
            }
        }
    }
    c.ledger = c.repo / "receipts.jsonl";
    write_ledger(c.ledger, true);
    /* A benign text artifact in the upgrade root keeps F10 measured even when
     * every candidate file is an ELF. */
    write_all(c.upgrade / "notes.txt", "benign fixture text\n");
    return c;
}

/* Each of the four legs failing is named, and a NODATA leg is never a pass. */
bool test_four_leg_each_failure_named() {
    const std::string artifacts = artifact_dir();
    const std::string problem   = artifact_dir_problem(artifacts);
    CHECK(problem.empty(), problem);

    /* Negative control: with full evidence the same call passes, so the
     * failure assertions below are not vacuous. */
    {
        const FourLegCase c      = make_four_leg_case("fourleg/control", artifacts);
        const FourLegEvidence ev = measure_all_four_legs(c.repo, c.candidate, c.ledger, c.options());
        CHECK(ev.all_passed(),
              "control: a fully evidenced candidate passes all four legs: " + describe(ev));
        CHECK(ev.first_failing_leg.empty(), "control: a passing candidate names no failing leg");
        CHECK(is_hex64(ev.receipt_sha256), "the evidence is bound by a receipt");
        CHECK(is_hex64(ev.candidate_sha256), "the candidate manifest is hashed");
        record_four_leg(ev);
    }

    /* Leg 1: an empty candidate directory is unmeasured, and it is named. */
    {
        const FourLegCase c = make_four_leg_case("fourleg/leg1", artifacts, false);
        const FourLegEvidence ev =
            measure_all_four_legs(c.repo, c.candidate, c.ledger, c.options());
        CHECK(!ev.all_passed(), "a missing candidate never passes");
        CHECK(ev.first_failing_leg == "build_and_abi", "a leg 1 failure is named: " + describe(ev));
        CHECK(ev.leg1_build_and_abi.code.rfind("NODATA:", 0) == 0, "leg 1 is typed NODATA");
    }

    /* Leg 2: a broken chain is a typed RED and is named. */
    {
        FourLegCase c = make_four_leg_case("fourleg/leg2-red", artifacts);
        write_ledger(c.ledger, false);
        const FourLegEvidence ev =
            measure_all_four_legs(c.repo, c.candidate, c.ledger, c.options());
        CHECK(ev.first_failing_leg == "replay", "a leg 2 failure is named: " + describe(ev));
        CHECK(ev.leg2_replay.code.rfind("RED:", 0) == 0, "a broken chain is a typed RED");
    }

    /* Leg 2 NODATA: an absent ledger is unmeasured, never a pass. */
    {
        const FourLegCase c = make_four_leg_case("fourleg/leg2-nodata", artifacts);
        const FourLegEvidence ev =
            measure_all_four_legs(c.repo, c.candidate, c.repo / "absent.db", c.options());
        CHECK(ev.first_failing_leg == "replay", "an unmeasured leg 2 is named: " + describe(ev));
        CHECK(!ev.leg2_replay.measured && !ev.leg2_replay.ok,
              "an absent ledger is neither measured nor ok");
        CHECK(ev.leg2_replay.code.rfind("NODATA:", 0) == 0, "leg 2 is typed NODATA");
    }

    /* Leg 3: a floor breach is a typed RED and is named. */
    {
        const FourLegCase c = make_four_leg_case("fourleg/leg3", artifacts);
        FourLegOptions o    = c.options();
        o.mutation_kill_rate = 0.5;
        const FourLegEvidence ev =
            measure_all_four_legs(c.repo, c.candidate, c.ledger, o);
        CHECK(ev.first_failing_leg == "constitution_and_r19",
              "a leg 3 failure is named: " + describe(ev));
        CHECK(ev.leg3_constitution.code.rfind("RED:", 0) == 0, "leg 3 is a typed RED");
    }

    /* Leg 4: an unsatisfiable admissible baseline is a typed RED and is named. */
    {
        const FourLegCase c = make_four_leg_case("fourleg/leg4", artifacts);
        FourLegOptions o    = c.options();
        o.self_check_baseline_admissible = std::numeric_limits<uint64_t>::max();
        const FourLegEvidence ev =
            measure_all_four_legs(c.repo, c.candidate, c.ledger, o);
        CHECK(ev.first_failing_leg == "self_check", "a leg 4 failure is named: " + describe(ev));
        CHECK(ev.leg4_self_check.code.rfind("RED:", 0) == 0, "leg 4 is a typed RED");
        CHECK(ev.leg4_self_check.code.find("admissible-drop") != std::string::npos,
              "the admissible drop is named: " + ev.leg4_self_check.code);
    }
    return true;
}

/* A leg 2 ledger whose lines carry (or omit) a Lamport sequence.  The receipt
 * digest is over the canonical fields only, so adding lamport_seq never
 * changes the sha/parent links: the Lamport guard is the only thing that can
 * reject such a chain. */
void write_lamport_ledger(const fs::path& path,
                          const std::vector<std::optional<uint64_t>>& seqs,
                          bool numeric = false) {
    std::string out;
    std::string parent;
    for (std::size_t i = 0; i < seqs.size(); ++i) {
        const std::string id      = "r" + std::to_string(i);
        const std::string payload = "p" + std::to_string(i);
        const std::string sha     = canonical_receipt_sha(id, "cyberd", payload, parent);
        out += "{\"id\":\"" + id + "\",\"producer\":\"cyberd\",\"payload\":\"" + payload +
               "\",\"sha256\":\"" + sha + "\",\"chain_parent\":\"" + parent + "\"";
        if (seqs[i].has_value()) {
            const std::string v = std::to_string(*seqs[i]);
            out += numeric ? ",\"lamport_seq\":" + v : ",\"lamport_seq\":\"" + v + "\"";
        }
        out += "}\n";
        parent = sha;
    }
    write_all(path, out);
}

/* Leg 2 reads a real receipt chain through load_receipt_envelopes.  If that
 * loader drops lamport_seq, replay_chain's monotonicity guard can only check
 * sha/parent and is vacuous for this leg.  These cases prove the sequence is
 * carried: a decreasing chain is rejected with the typed reason, while the
 * same chain without sequences (what the pre-fix loader saw) still passes. */
bool test_leg2_lamport_replay_guard() {
    const std::string artifacts = artifact_dir();
    const std::string problem   = artifact_dir_problem(artifacts);
    CHECK(problem.empty(), problem);

    FourLegCase c = make_four_leg_case("lamport/replay", artifacts);
    const auto leg2 = [&](const std::vector<std::optional<uint64_t>>& seqs, bool numeric = false) {
        write_lamport_ledger(c.ledger, seqs, numeric);
        return measure_all_four_legs(c.repo, c.candidate, c.ledger, c.options()).leg2_replay;
    };

    {
        const FourLegResult r = leg2({1, 2, 3});
        CHECK(r.measured && r.ok, "a monotonic Lamport chain passes: " + r.code);
    }
    {
        const FourLegResult r = leg2({1, 2, 3}, /*numeric=*/true);
        CHECK(r.measured && r.ok, "a bare-number Lamport chain passes: " + r.code);
    }
    {
        const FourLegResult r = leg2({5, 3});
        CHECK(r.measured && !r.ok, "a decreasing Lamport chain is rejected: " + r.code);
        CHECK(r.code.find("replay-non-monotonic-lamport") != std::string::npos,
              "the rejection is the typed Lamport reason: " + r.code);
        std::cout << "leg2 decreasing: " << r.code << "\n";
    }
    {
        /* Negative control: absent sequences are exactly what the pre-fix
         * loader left behind (it dropped the field), and that chain passed.
         * So the rejection above is caused by carrying the sequence, not by a
         * pre-existing chain defect. */
        const FourLegResult r = leg2({std::nullopt, std::nullopt});
        CHECK(r.measured && r.ok,
              "negative control: the same chain without sequences passed before the fix: " +
                  r.code);
    }
    {
        const FourLegResult r = leg2({1, std::nullopt});
        CHECK(r.measured && !r.ok, "a Lamport gap is not a pass: " + r.code);
        CHECK(r.code.find("NODATA:lamport-absent") != std::string::npos,
              "an absent sequence is typed absent: " + r.code);
        CHECK(r.code.find("replay-non-monotonic-lamport") == std::string::npos,
              "an absent sequence is not a monotonicity failure: " + r.code);
    }
    {
        const std::string sha = canonical_receipt_sha("r0", "cyberd", "p0", "");
        const std::string line = "{\"id\":\"r0\",\"producer\":\"cyberd\",\"payload\":\"p0\","
                                 "\"sha256\":\"" + sha +
                                 "\",\"chain_parent\":\"\",\"lamport_seq\":\"7\"}\n";
        write_all(c.ledger, line + line);
        const FourLegResult r =
            measure_all_four_legs(c.repo, c.candidate, c.ledger, c.options()).leg2_replay;
        CHECK(r.measured && !r.ok, "an exact duplicate line is rejected: " + r.code);
        CHECK(r.code.find("replay-duplicate") != std::string::npos,
              "a duplicate is typed as replay, never idempotence: " + r.code);
    }
    return true;
}

/* Every leg is measured even when an earlier one fails: no leg is skipped,
 * and the first failure is named in stable order. */
bool test_four_leg_measures_all_and_names_first() {
    const std::string artifacts = artifact_dir();
    const std::string problem   = artifact_dir_problem(artifacts);
    CHECK(problem.empty(), problem);

    FourLegCase c = make_four_leg_case("fourleg/all-measured", artifacts);
    write_ledger(c.ledger, false); /* leg 2: broken receipt chain */
    FourLegOptions o     = c.options();
    o.mutation_kill_rate = 0.5;    /* leg 3: honesty-floor breach */
    o.self_check_baseline_admissible = std::numeric_limits<uint64_t>::max(); /* leg 4 */

    const FourLegEvidence ev = measure_all_four_legs(c.repo, c.candidate, c.ledger, o);
    CHECK(!ev.all_passed(), "a multi-leg failure never passes");
    CHECK(ev.first_failing_leg == "replay",
          "the first failing leg is named in stable order: " + describe(ev));
    CHECK(ev.leg1_build_and_abi.measured && ev.leg1_build_and_abi.ok,
          "leg 1 was measured and passed: " + ev.leg1_build_and_abi.code);
    CHECK(ev.leg2_replay.measured && !ev.leg2_replay.ok, "leg 2 was measured and failed");
    CHECK(ev.leg3_constitution.measured && !ev.leg3_constitution.ok,
          "leg 3 is still measured after leg 2 failed: " + ev.leg3_constitution.code);
    CHECK(ev.leg4_self_check.measured && !ev.leg4_self_check.ok,
          "leg 4 is still measured after legs 2 and 3 failed: " + ev.leg4_self_check.code);
    for (const FourLegResult* leg : {&ev.leg1_build_and_abi, &ev.leg2_replay,
                                     &ev.leg3_constitution, &ev.leg4_self_check}) {
        CHECK(leg->code.rfind("OK", 0) == 0 || leg->code.rfind("RED:", 0) == 0 ||
                  leg->code.rfind("NODATA:", 0) == 0,
              "every leg carries a typed code: " + leg->code);
    }
    return true;
}

/* all_passed() requires measured AND ok on every leg: a NODATA leg dressed as
 * ok=true is still not a pass. */
bool test_all_passed_requires_measurement() {
    FourLegEvidence ev;
    FourLegResult* legs[4] = {&ev.leg1_build_and_abi, &ev.leg2_replay,
                             &ev.leg3_constitution, &ev.leg4_self_check};
    const FourLegId ids[4] = {FourLegId::BuildAndAbi, FourLegId::Replay,
                              FourLegId::Constitution, FourLegId::SelfCheck};
    for (int i = 0; i < 4; ++i) {
        legs[i]->leg      = ids[i];
        legs[i]->name     = four_leg_name(ids[i]);
        legs[i]->measured = true;
        legs[i]->ok       = true;
        legs[i]->code     = "OK";
    }
    CHECK(ev.all_passed(), "control: four measured ok legs pass");
    CHECK(four_leg_name(FourLegId::BuildAndAbi) == std::string("build_and_abi"),
          "the stable leg name is build_and_abi");
    CHECK(four_leg_name(FourLegId::Constitution) == std::string("constitution_and_r19"),
          "the stable leg name is constitution_and_r19");

    for (int i = 0; i < 4; ++i) {
        legs[i]->measured = false; /* NODATA, but ok is deliberately left true */
        CHECK(!ev.all_passed(), "measured=false never passes even when ok=true");
        CHECK(legs[i]->ok, "the negative control really has ok=true");
        legs[i]->measured = true;
        legs[i]->ok       = false;
        CHECK(!ev.all_passed(), "a measured failing leg never passes");
        legs[i]->ok       = true;
        CHECK(ev.all_passed(), "control: restoring the leg passes again");
    }
    return true;
}

/* --------------------------- LKG atomic swap ----------------------------- */

bool test_snapshot_byte_identical_and_commit_rollback() {
    const std::vector<std::string> names = {"cyberd", "cyber"};

    /* Snapshot is byte-identical and the live tree is the candidate. */
    {
        const fs::path root = fresh_dir("swap/ok");
        const fs::path live = root / "build";
        const fs::path cand = root / "cand";
        const fs::path up   = root / "upgrade";
        for (const auto& n : names) {
            write_all(live / n, "LKG-BYTES-" + n + "\n");
            write_all(cand / n, "CAND-BYTES-" + n + "\n");
        }
        AtomicSwapOptions o;
        o.artifacts = names;
        const AtomicSwapResult r =
            snapshot_lkg_and_swap(live.string(), cand.string(), up.string(), "abc123", o);
        CHECK(r.ok, "the swap commits");
        CHECK(r.lkg_sha256 == "abc123", "the LKG directory is content addressed");
        CHECK(fs::is_regular_file(fs::path(r.lkg_dir) / "manifest.json"),
              "the LKG manifest is persisted");
        for (const auto& n : names) {
            CHECK(read_all(fs::path(r.lkg_dir) / n) == "LKG-BYTES-" + n + "\n",
                  "the LKG snapshot is byte-identical to the pre-stage binary");
            CHECK(read_all(live / n) == "CAND-BYTES-" + n + "\n",
                  "the live binary is the candidate");
            CHECK(read_all(fs::path(r.lkg_dir) / n) != read_all(cand / n),
                  "the snapshot is the LKG, not the candidate");
        }
    }

    /* A forced commit fault rolls every committed artifact back. */
    bool torn_commit_ok = false;
    {
        const fs::path root = fresh_dir("swap/torn");
        const fs::path live = root / "build";
        const fs::path cand = root / "cand";
        const fs::path up   = root / "upgrade";
        for (const auto& n : names) {
            write_all(live / n, "LKG-BYTES-" + n + "\n");
            write_all(cand / n, "CAND-BYTES-" + n + "\n");
        }
        AtomicSwapOptions o;
        o.artifacts = names;
        o.fault     = [](const std::string& name, const std::string& phase) {
            return phase == "commit" && name == "cyber";
        };
        const AtomicSwapResult r =
            snapshot_lkg_and_swap(live.string(), cand.string(), up.string(), "deadbeef", o);
        CHECK(!r.ok, "a torn commit refuses");
        CHECK(r.code.find("swap-commit-fault-injected") != std::string::npos,
              "the torn commit is named");
        CHECK(r.detail.find("rolled-back") != std::string::npos,
              "the rollback is reported, not hidden");
        bool all_restored = true;
        for (const auto& n : names) {
            CHECK(read_all(live / n) == "LKG-BYTES-" + n + "\n",
                  "every already-committed artifact is rolled back to the LKG");
            all_restored = all_restored && read_all(live / n) == "LKG-BYTES-" + n + "\n";
        }
        CHECK(read_all(fs::path(r.lkg_dir) / "cyberd") == "LKG-BYTES-cyberd\n",
              "the LKG snapshot survives a torn commit");
        torn_commit_ok = !r.ok && r.code.find("swap-commit-fault-injected") != std::string::npos &&
                         r.detail.find("rolled-back") != std::string::npos && all_restored;
    }
    g_emit.torn_commit_rolled_back = torn_commit_ok;
    return true;
}

/* --------------------------- bounded pgroup exec ------------------------- */

bool test_pgroup_timeout_kills_group() {
    const fs::path cwd    = fresh_dir("pgroup");
    const fs::path marker = cwd / "late.marker";
    {
        const std::vector<std::string> argv = {"/bin/sh", "-c",
                                              "echo hello; echo oops >&2; exit 3"};
        const BoundedExecResult r = run_with_pgroup_timeout(argv, cwd, 5000);
        CHECK(!r.timed_out_sigkilled, "control: a fast command is not killed");
        CHECK(r.exit_code == 3, "the child exit code is captured");
        CHECK(r.stdout_tail.find("hello") != std::string::npos, "stdout is captured");
        CHECK(r.stderr_tail.find("oops") != std::string::npos, "stderr is captured");
    }
    {
        const std::string cmd =
            "(sleep 2; echo late > '" + marker.string() + "') & sleep 30";
        const std::vector<std::string> argv = {"/bin/sh", "-c", cmd};
        const BoundedExecResult r = run_with_pgroup_timeout(argv, cwd, 300);
        CHECK(r.timed_out_sigkilled, "a hung process group is killed");
        CHECK(r.exit_code == 124, "a timeout is exit 124");
        CHECK(r.elapsed_ms <= 300 + 500, "the kill happens within timeout + 500 ms");
        std::this_thread::sleep_for(std::chrono::milliseconds(2500));
        CHECK(!fs::exists(marker), "the whole group is SIGKILLed, including grandchildren");
    }
    return true;
}

/* -------------------------- drain / handoff.json ------------------------- */

bool open_wal_db(const fs::path& db, sqlite3** handle) {
    if (sqlite3_open(db.string().c_str(), handle) != SQLITE_OK) return false;
    char* err = nullptr;
    const bool ok =
        sqlite3_exec(*handle, "PRAGMA journal_mode=WAL;", nullptr, nullptr, &err) == SQLITE_OK &&
        sqlite3_exec(*handle, "CREATE TABLE t(x INTEGER); INSERT INTO t VALUES (1),(2),(3);",
                     nullptr, nullptr, &err) == SQLITE_OK;
    if (err != nullptr) sqlite3_free(err);
    return ok;
}

bool test_drain_atomic_handoff() {
    const fs::path up = fresh_dir("drain/upgrade");
    const fs::path db = up / "control.db";

    sqlite3* writer = nullptr;
    CHECK(open_wal_db(db, &writer), "the fixture WAL database is created");
    CHECK(fs::exists(db.string() + "-wal"), "the fixture has a live -wal");

    DrainInputs in;
    in.db_paths                     = {db.string()};
    in.checkpoint.active_project_id  = "proj-1";
    in.checkpoint.active_dag_id      = "dag-9";
    in.checkpoint.parked_node_ids    = {"n1", "n2"};
    in.checkpoint.lkg_backup_dir     = (scratch_root() / "lkg").string();
    in.checkpoint.candidate_sha256   = std::string(64, 'a');
    in.checkpoint.sla_deadline_ns    = 18446744073709551614ULL;
    in.checkpoint.cycles_used        = 9007199254740993ULL;
    in.checkpoint.pending_canary     = true;
    in.quiesce = [](uint64_t) { return true; };

    const auto first = drain_and_checkpoint(up, in, 5000);
    CHECK(first.has_value(), "the drain succeeds");
    sqlite3_close(writer);

    std::error_code ec;
    const auto wal_bytes = fs::is_regular_file(db.string() + "-wal", ec)
                               ? fs::file_size(db.string() + "-wal", ec)
                               : 0;
    CHECK(wal_bytes == 0, "the WAL is truncated by the checkpoint");

    const std::string text = read_all(up / "handoff.json");
    const std::string key  = "\"handoff_sha256\":\"";
    const std::size_t pos  = text.find(key);
    CHECK(pos != std::string::npos, "the handoff carries its hash");
    const std::string sha = text.substr(pos + key.size(), 64);
    CHECK(is_hex64(sha), "the handoff hash is a 64-hex digest");
    const std::size_t after = pos + key.size() + 64;
    CHECK(after < text.size() && text[after] == '"', "the handoff hash is a JSON string");
    const std::size_t comma = text.find(',', after);
    CHECK(comma != std::string::npos, "the handoff body follows the hash");
    const std::string body = "{" + text.substr(comma + 1);
    CHECK(cyber::core::sha256_hex(body) == sha, "the handoff hash binds the whole body");
    CHECK(text.find("\"schema\":\"cyber.upgrade.handoff.v1\"") != std::string::npos,
          "the handoff is schema-tagged");
    CHECK(text.find("\"active_project_id\":\"proj-1\"") != std::string::npos,
          "the active project round-trips");
    CHECK(text.find("\"sla_deadline_ns\":18446744073709551614") != std::string::npos,
          "the uint64 deadline is exact");
    CHECK(text.find("\"cycles_used\":9007199254740993") != std::string::npos,
          "the uint64 cycle count is exact");
    CHECK(text.find("\"pending_canary\":true") != std::string::npos,
          "the pending canary flag round-trips");

    /* Torn write: a held write transaction makes the checkpoint busy, so the
     * old handoff must stay byte-identical and no temp file may leak. */
    sqlite3* blocker = nullptr;
    CHECK(sqlite3_open(db.string().c_str(), &blocker) == SQLITE_OK, "the blocker opens");
    char* err = nullptr;
    CHECK(sqlite3_exec(blocker, "BEGIN IMMEDIATE; INSERT INTO t VALUES (99);", nullptr, nullptr,
                       &err) == SQLITE_OK,
          "the blocker holds a write transaction");
    if (err != nullptr) sqlite3_free(err);

    DrainInputs in2 = in;
    in2.checkpoint.active_project_id = "proj-2";
    const auto second = drain_and_checkpoint(up, in2, 500);
    CHECK(!second.has_value(), "a busy checkpoint refuses");
    CHECK(second.error().find("wal-checkpoint-busy") != std::string::npos,
          "the refusal is typed wal-checkpoint-busy");
    CHECK(read_all(up / "handoff.json") == text, "a torn drain leaves the old handoff byte-identical");
    CHECK(!fs::exists(up / "handoff.json.tmp"), "no partial temp file is left behind");
    g_emit.wal_torn_refused = !second.has_value() &&
                              second.error().find("wal-checkpoint-busy") != std::string::npos &&
                              read_all(up / "handoff.json") == text &&
                              !fs::exists(up / "handoff.json.tmp");

    sqlite3_exec(blocker, "ROLLBACK;", nullptr, nullptr, nullptr);
    sqlite3_close(blocker);

    /* Convenience overload: state.json supplies the DB and the checkpoint. */
    write_all(up / "state.json",
              "{\"control_db\":\"" + db.string() +
                  "\",\"active_project_id\":\"proj-state\",\"active_dag_id\":\"dag-state\","
                  "\"parked_node_ids\":[\"n9\"],\"lkg_backup_dir\":\"" +
                  (scratch_root() / "lkg").string() +
                  "\",\"candidate_sha256\":\"" + std::string(64, 'b') +
                  "\",\"sla_deadline_ns\":7,\"cycles_used\":8,\"pending_canary\":false}");
    const auto third = drain_and_checkpoint(up, 5000);
    CHECK(third.has_value(), "the state.json form drains");
    const std::string state_text = read_all(up / "handoff.json");
    CHECK(state_text.find("\"active_project_id\":\"proj-state\"") != std::string::npos,
          "state.json fields are carried into the handoff");
    CHECK(json_bool_field(state_text, "pending_canary") == std::optional<bool>(false),
          "the pending canary flag is false, not defaulted to true");
    g_emit.handoff_checkpoint_present =
        fs::exists(up / "handoff.json") && is_hex64(sha) &&
        cyber::core::sha256_hex(body) == sha;
    return true;
}

/* --------------------------- boot canary rollback ------------------------ */

std::string canary_state(const fs::path& lkg, const fs::path& live, const std::string& cand_sha,
                         const std::string& argv_json) {
    return "{\"pending_canary\":true,\"candidate_sha256\":\"" + cand_sha +
           "\",\"lkg_backup_dir\":\"" + lkg.string() + "\",\"restore_root\":\"" + live.string() +
           "\",\"canary_argv\":" + argv_json +
           ",\"canary_timeout_ms\":5000,\"rss_ceiling_mib\":4096}";
}

bool test_boot_canary_rollback_and_blacklist() {
    const std::string cand_sha = std::string(64, 'c');

    /* Failing canary: the function exits 42 after restoring the LKG. */
    {
        const fs::path root = fresh_dir("canary/fail");
        const fs::path up   = root / "upgrade";
        const fs::path live = root / "live";
        const fs::path lkg  = root / "lkg";
        write_all(lkg / "cyberd", "LKG-BYTES\n");
        write_all(live / "cyberd", "BROKEN-CANDIDATE\n");
        write_all(up / "state.json", canary_state(lkg, live, cand_sha, "[\"/bin/false\"]"));

        const int status = run_in_child([&] { (void)run_boot_canary_or_rollback(up); });
        CHECK(status >= 0 && WIFEXITED(status), "the failing canary child exits normally");
        CHECK(WEXITSTATUS(status) == HARNESS_RESTART_RC, "a failing canary exits rc=42");
        CHECK(read_all(live / "cyberd") == "LKG-BYTES\n",
              "the LKG is restored byte-identically");
        CHECK(read_all(up / "blacklist.txt").find(cand_sha) != std::string::npos,
              "the failed candidate is blacklisted");
        CHECK(json_bool_field(read_all(up / "state.json"), "pending_canary") ==
                  std::optional<bool>(false),
              "the pending canary is cleared");
        bool rollback_receipt = false;
        std::error_code ec;
        for (fs::directory_iterator it(up / "receipts", ec), end; !ec && it != end;
             it.increment(ec)) {
            if (it->path().filename().string().rfind("UPGRADE_ROLLED_BACK-", 0) == 0) {
                rollback_receipt = true;
            }
        }
        CHECK(rollback_receipt, "an UPGRADE_ROLLED_BACK receipt is persisted");
    }

    /* Negative control: a healthy canary passes and neither restores nor
     * blacklists the (deliberately different) live tree. */
    {
        const fs::path root = fresh_dir("canary/pass");
        const fs::path up   = root / "upgrade";
        const fs::path live = root / "live";
        const fs::path lkg  = root / "lkg";
        write_all(lkg / "cyberd", "LKG-BYTES\n");
        write_all(live / "cyberd", "CANDIDATE-BYTES\n");
        write_all(up / "state.json", canary_state(lkg, live, cand_sha, "[\"/bin/true\"]"));

        const BootCanaryReport rep = run_boot_canary_or_rollback(up);
        CHECK(rep.passed, "a healthy canary passes");
        CHECK(rep.failure_reason.empty(), "a healthy canary has no failure reason");
        CHECK(read_all(live / "cyberd") == "CANDIDATE-BYTES\n",
              "a healthy canary leaves the live tree alone");
        CHECK(!fs::exists(up / "blacklist.txt"), "a healthy canary blacklists nothing");
        CHECK(json_bool_field(read_all(up / "state.json"), "pending_canary") ==
                  std::optional<bool>(false),
              "a healthy canary clears the pending flag");
    }

    /* An unverifiable LKG is a RED report, not a relaunch loop (no exit 42). */
    {
        const fs::path root = fresh_dir("canary/nolkg");
        const fs::path up   = root / "upgrade";
        const fs::path live = root / "live";
        const fs::path lkg  = root / "absent-lkg";
        write_all(live / "cyberd", "BROKEN\n");
        write_all(up / "state.json", canary_state(lkg, live, cand_sha, "[\"/bin/false\"]"));

        const BootCanaryReport rep = run_boot_canary_or_rollback(up);
        CHECK(!rep.passed, "an unverifiable LKG is not a pass");
        CHECK(rep.failure_reason.find("lkg-absent") != std::string::npos,
              "the missing LKG is named in the report");
        CHECK(read_all(live / "cyberd") == "BROKEN\n",
              "without an LKG nothing is silently restored");
    }
    return true;
}

/* ============================================================================
 * Plan 30 W12: self-upgrade end-to-end.
 *
 * Four-leg gate -> U09 handoff -> atomic swap with LKG backup -> 60 s boot
 * canary -> commit or byte-identical rollback. Every fixture is a throwaway
 * directory with fake binaries; the four-leg control reuses the shipped
 * artifacts only as ELF inputs.
 * ========================================================================== */

/* Content digest of a flat directory: sorted name:sha256 lines, hashed. Used to
 * prove that a measurement never swapped the LKG tree. */
/* ASan-only content-hash memoization by file stat identity.  The reduced
 * sanitizer artifact set is ~888 MiB (808 MiB libcyber_harness.so), and these
 * tests hash the same symlinked LKG tree twice per gate case (measured >10 min
 * stuck in tree_sha).  A changed/replaced file (new inode/size/mtime) is
 * re-hashed; native keeps the direct hash path unchanged. */
std::string tree_file_sha(const fs::path& path) {
#if defined(__SANITIZE_ADDRESS__)
    struct stat st {};
    if (::stat(path.c_str(), &st) == 0) {
        const std::string key =
            std::to_string(static_cast<long long>(st.st_dev)) + ":" +
            std::to_string(static_cast<unsigned long long>(st.st_ino)) + ":" +
            std::to_string(static_cast<long long>(st.st_size)) + ":" +
            std::to_string(static_cast<long long>(st.st_mtim.tv_sec)) + "." +
            std::to_string(static_cast<long long>(st.st_mtim.tv_nsec));
        static std::mutex cache_mu;
        static std::map<std::string, std::string> cache;
        {
            std::lock_guard<std::mutex> lk(cache_mu);
            const auto it = cache.find(key);
            if (it != cache.end()) return it->second;
        }
        const std::string h = cyber::core::sha256_hex(read_all(path));
        {
            std::lock_guard<std::mutex> lk(cache_mu);
            cache[key] = h;
        }
        return h;
    }
#endif
    return cyber::core::sha256_hex(read_all(path));
}

std::string tree_sha(const fs::path& dir) {
    std::vector<std::string> names;
    std::error_code ec;
    for (fs::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec)) {
        if (it->is_regular_file(ec)) names.push_back(it->path().filename().string());
    }
    std::sort(names.begin(), names.end());
    std::string concat;
    for (const auto& n : names) {
        concat += n + ":" + tree_file_sha(dir / n) + "\n";
    }
    return cyber::core::sha256_hex(concat);
}

/* Raw decimal text of a JSON number, so a uint64 is compared exactly (the
 * parser's double representation would lose precision above 2^53). */
std::string raw_number(const std::string& text, const std::string& key) {
    const std::string needle = "\"" + key + "\":";
    const std::size_t p = text.find(needle);
    if (p == std::string::npos) return {};
    std::size_t b = p + needle.size();
    std::size_t e = b;
    while (e < text.size() && std::isdigit(static_cast<unsigned char>(text[e]))) ++e;
    return text.substr(b, e - b);
}

struct HandoffView {
    std::string              handoff_sha256;
    std::string              active_project_id;
    std::string              active_dag_id;
    std::vector<std::string> parked_node_ids;
    std::string              lkg_backup_dir;
    std::string              candidate_sha256;
    std::string              sla_deadline_ns_raw;
    std::string              cycles_used_raw;
    bool                     pending_canary = false;
};

std::optional<HandoffView> parse_handoff(const std::string& text) {
    const cyber::json::ParseResult parsed = cyber::json::parse(text);
    if (!parsed.ok) return std::nullopt;
    const cyber::json::Value& root = parsed.value;
    HandoffView v;
    if (!cyber::json::read_string(root, "handoff_sha256", &v.handoff_sha256)) return std::nullopt;
    if (!cyber::json::read_string(root, "active_project_id", &v.active_project_id)) return std::nullopt;
    if (!cyber::json::read_string(root, "active_dag_id", &v.active_dag_id)) return std::nullopt;
    if (!cyber::json::read_strings(root, "parked_node_ids", &v.parked_node_ids)) return std::nullopt;
    if (!cyber::json::read_string(root, "lkg_backup_dir", &v.lkg_backup_dir)) return std::nullopt;
    if (!cyber::json::read_string(root, "candidate_sha256", &v.candidate_sha256)) return std::nullopt;
    if (!cyber::json::read_bool(root, "pending_canary", &v.pending_canary)) return std::nullopt;
    v.sla_deadline_ns_raw = raw_number(text, "sla_deadline_ns");
    v.cycles_used_raw     = raw_number(text, "cycles_used");
    return v;
}

bool handoff_equal(const HandoffView& a, const HandoffView& b) {
    return a.handoff_sha256 == b.handoff_sha256 && a.active_project_id == b.active_project_id &&
           a.active_dag_id == b.active_dag_id && a.parked_node_ids == b.parked_node_ids &&
           a.lkg_backup_dir == b.lkg_backup_dir && a.candidate_sha256 == b.candidate_sha256 &&
           a.sla_deadline_ns_raw == b.sla_deadline_ns_raw &&
           a.cycles_used_raw == b.cycles_used_raw && a.pending_canary == b.pending_canary;
}

/* 1. Four-leg gate: one failing leg is named exactly and the LKG tree is never
 *    swapped; with all four passing the evidence is complete. */
bool test_four_leg_single_failure_exact_and_never_swaps() {
    const std::string artifacts = artifact_dir();
    const std::string problem   = artifact_dir_problem(artifacts);
    CHECK(problem.empty(), problem);

    /* Leg 1 fails: an empty candidate directory. */
    {
        const FourLegCase c         = make_four_leg_case("w12/leg1", artifacts, false);
        const std::string lkg_before = tree_sha(c.lkg);
        const FourLegEvidence ev = measure_all_four_legs(c.repo, c.candidate, c.ledger, c.options());
        CHECK(!ev.all_passed(), "a failing leg 1 never passes");
        CHECK(ev.first_failing_leg == "build_and_abi",
              "the exact first failing leg is leg 1: " + describe(ev));
        CHECK(ev.leg1_build_and_abi.code.rfind("NODATA:", 0) == 0, "leg 1 is typed NODATA");
        CHECK(tree_sha(c.lkg) == lkg_before, "a refused candidate never swaps the LKG tree");
    }
    /* Leg 2 fails: a broken receipt chain. */
    {
        FourLegCase c = make_four_leg_case("w12/leg2", artifacts);
        write_ledger(c.ledger, false);
        const std::string lkg_before = tree_sha(c.lkg);
        const FourLegEvidence ev = measure_all_four_legs(c.repo, c.candidate, c.ledger, c.options());
        CHECK(!ev.all_passed(), "a failing leg 2 never passes");
        CHECK(ev.first_failing_leg == "replay",
              "the exact first failing leg is leg 2: " + describe(ev));
        CHECK(ev.leg2_replay.code.rfind("RED:", 0) == 0, "a broken chain is a typed RED");
        CHECK(tree_sha(c.lkg) == lkg_before, "a refused candidate never swaps the LKG tree");
    }
    /* Leg 3 fails: a constitution floor breach. */
    {
        const FourLegCase c  = make_four_leg_case("w12/leg3", artifacts);
        FourLegOptions o     = c.options();
        o.mutation_kill_rate = 0.5;
        const std::string lkg_before = tree_sha(c.lkg);
        const FourLegEvidence ev = measure_all_four_legs(c.repo, c.candidate, c.ledger, o);
        CHECK(!ev.all_passed(), "a failing leg 3 never passes");
        CHECK(ev.first_failing_leg == "constitution_and_r19",
              "the exact first failing leg is leg 3: " + describe(ev));
        CHECK(ev.leg3_constitution.code.rfind("RED:", 0) == 0, "leg 3 is a typed RED");
        CHECK(tree_sha(c.lkg) == lkg_before, "a refused candidate never swaps the LKG tree");
    }
    /* Leg 4 fails: an unsatisfiable admissible baseline. */
    {
        const FourLegCase c = make_four_leg_case("w12/leg4", artifacts);
        FourLegOptions o    = c.options();
        o.self_check_baseline_admissible = std::numeric_limits<uint64_t>::max();
        const std::string lkg_before = tree_sha(c.lkg);
        const FourLegEvidence ev = measure_all_four_legs(c.repo, c.candidate, c.ledger, o);
        CHECK(!ev.all_passed(), "a failing leg 4 never passes");
        CHECK(ev.first_failing_leg == "self_check",
              "the exact first failing leg is leg 4: " + describe(ev));
        CHECK(ev.leg4_self_check.code.rfind("RED:", 0) == 0, "leg 4 is a typed RED");
        CHECK(tree_sha(c.lkg) == lkg_before, "a refused candidate never swaps the LKG tree");
    }

    /* Positive control: all four legs measured and passing proceeds. */
    {
        const FourLegCase c = make_four_leg_case("w12/control", artifacts);
        const std::string lkg_before = tree_sha(c.lkg);
        const FourLegEvidence ok = measure_all_four_legs(c.repo, c.candidate, c.ledger, c.options());
        CHECK(ok.all_passed(), "control: all four passing legs proceed: " + describe(ok));
        CHECK(ok.first_failing_leg.empty(), "a passing candidate names no failing leg");
        CHECK(is_hex64(ok.receipt_sha256), "the passing evidence is bound by a receipt");
        CHECK(tree_sha(c.lkg) == lkg_before, "a passing gate never swaps the LKG tree either");
        record_four_leg(ok);
    }
    return true;
}

/* 2. U09 handoff: atomic, complete, stable across reads, and a leftover temp
 *    file from an interrupted write is ignored rather than half-parsed. */
bool test_handoff_second_read_identical_and_stale_temp_ignored() {
    const fs::path up = fresh_dir("w12/handoff/upgrade");
    const fs::path db = up / "control.db";

    sqlite3* writer = nullptr;
    CHECK(open_wal_db(db, &writer), "the fixture WAL database is created");
    DrainInputs in;
    in.db_paths                    = {db.string()};
    in.checkpoint.active_project_id = "proj-w12";
    in.checkpoint.active_dag_id     = "dag-w12";
    in.checkpoint.parked_node_ids   = {"node-a", "node-b"};
    in.checkpoint.lkg_backup_dir    = (scratch_root() / "w12-lkg").string();
    in.checkpoint.candidate_sha256  = std::string(64, 'd');
    in.checkpoint.sla_deadline_ns   = 18446744073709551614ULL;
    in.checkpoint.cycles_used       = 9007199254740993ULL;
    in.checkpoint.pending_canary    = true;
    in.quiesce                      = [](uint64_t) { return true; };

    const auto first = drain_and_checkpoint(up, in, 5000);
    CHECK(first.has_value(), "the drain writes a handoff");
    sqlite3_close(writer);

    const std::string text1 = read_all(up / "handoff.json");
    const auto view1        = parse_handoff(text1);
    CHECK(view1.has_value(), "the handoff is strict JSON");
    CHECK(view1->active_project_id == "proj-w12", "the active project is carried");
    CHECK(view1->active_dag_id == "dag-w12", "the active DAG is carried");
    CHECK(view1->parked_node_ids == std::vector<std::string>({"node-a", "node-b"}),
          "the parked DAG nodes are carried in order");
    CHECK(view1->lkg_backup_dir == (scratch_root() / "w12-lkg").string(), "the LKG backup path is carried");
    CHECK(view1->candidate_sha256 == std::string(64, 'd'), "the candidate sha is carried");
    CHECK(view1->sla_deadline_ns_raw == "18446744073709551614", "the uint64 SLA is exact");
    CHECK(view1->cycles_used_raw == "9007199254740993", "the uint64 cycle count is exact");
    CHECK(view1->pending_canary, "the pending canary flag is carried");
    CHECK(view1->handoff_sha256 == first->handoff_sha256, "the persisted hash is the returned hash");

    const std::string key = "\"handoff_sha256\":\"";
    const std::size_t pos = text1.find(key);
    CHECK(pos != std::string::npos, "the handoff carries its hash");
    const std::size_t after = pos + key.size() + 64;
    CHECK(after < text1.size() && text1[after] == '"', "the handoff hash is a JSON string");
    const std::size_t comma = text1.find(',', after);
    CHECK(comma != std::string::npos, "the handoff body follows the hash");
    CHECK(cyber::core::sha256_hex("{" + text1.substr(comma + 1)) == view1->handoff_sha256,
          "the handoff hash binds the whole body");

    /* A second independent read parses to exactly the same fields. */
    const auto view2 = parse_handoff(read_all(up / "handoff.json"));
    CHECK(view2.has_value() && handoff_equal(*view1, *view2),
          "a second read parses identically");

    /* Interrupted write: a temp left behind by a killed writer is never read. */
    write_all(up / "handoff.json.tmp.424242",
              "{\"handoff_sha256\":\"deadbeef\",\"active_project_id\":\"HALF");
    const auto view3 = parse_handoff(read_all(up / "handoff.json"));
    CHECK(view3.has_value() && handoff_equal(*view1, *view3),
          "a leftover temp file is ignored, never half-parsed");
    CHECK(view3->active_project_id != "HALF", "the half-written temp never becomes the handoff");

    /* A fresh drain replaces the handoff atomically; the stale temp is inert. */
    DrainInputs in2 = in;
    in2.checkpoint.active_project_id = "proj-w12b";
    const auto second = drain_and_checkpoint(up, in2, 5000);
    CHECK(second.has_value(), "a second drain succeeds");
    const std::string text2 = read_all(up / "handoff.json");
    CHECK(text2 != text1, "the handoff was replaced");
    const auto view4 = parse_handoff(text2);
    CHECK(view4.has_value() && view4->active_project_id == "proj-w12b",
          "the replacement parses completely");
    CHECK(fs::exists(up / "handoff.json.tmp.424242"),
          "the interrupted temp is still on disk and was never consumed");
    return true;
}

/* U09 zero-loss drain -> relaunch: a fresh process context must resume exactly
 * the parked DAG nodes and preserve the uint64 cycles/SLA byte-identically.
 * The same verifier is applied to a deliberately lossy handoff (one parked
 * node dropped, hash recomputed so it is otherwise well formed) and must
 * reject it - otherwise the positive case would prove nothing. */
bool verify_drained_handoff(const fs::path& upgrade_dir,
                            const std::vector<std::string>& expected_nodes,
                            const std::vector<std::string>& db_paths,
                            const std::string& expected_cycles_raw,
                            const std::string& expected_sla_raw) {
    auto fail = [](const char* why) {
        std::cerr << "[verify] " << why << "\n";
        return false;
    };
    const std::string text = read_all(upgrade_dir / "handoff.json");
    const auto view = parse_handoff(text);
    if (!view.has_value()) return fail("parse");
    if (view->parked_node_ids != expected_nodes) return fail("nodes");
    if (view->cycles_used_raw != expected_cycles_raw) return fail("cycles-raw");
    if (view->sla_deadline_ns_raw != expected_sla_raw) return fail("sla-raw");

    /* Every checkpointed database has a fully truncated WAL. */
    for (const std::string& db : db_paths) {
        std::error_code ec;
        const std::string wal = db + "-wal";
        const bool regular = fs::is_regular_file(wal, ec);
        /* An absent -wal is a fully truncated one; only a real I/O error or a
         * non-zero size fails the zero-loss check. */
        if (ec == std::errc::no_such_file_or_directory) ec.clear();
        const uintmax_t bytes = regular && !ec ? fs::file_size(wal, ec) : 0;
        if (ec || bytes != 0) return fail("wal");
    }

    /* Simulated relaunch: a new process context reads handoff.json. */
    const cyber::boot::HandoffRead hr = cyber::boot::read_handoff_json(upgrade_dir);
    if (!hr.ok) return fail("read");
    if (hr.state.parked_node_ids != expected_nodes) return fail("read-nodes");
    /* Byte-identical: the decimal rendering of the restored uint64 is the
     * exact decimal text the drain wrote (no double round-trip). */
    if (std::to_string(hr.state.cycles_used) != expected_cycles_raw) return fail("read-cycles");
    if (std::to_string(hr.state.sla_deadline_ns) != expected_sla_raw) return fail("read-sla");

    std::vector<std::string> invoked;
    const cyber::boot::ResumeReport rep = cyber::boot::resume_handoff(
        upgrade_dir, {}, [&invoked](const std::string& id) {
            invoked.push_back(id);
            return true;
        });
    if (!rep.ok || rep.reason != "OK:resumed") return fail("resume");
    if (invoked != expected_nodes) return fail("invoked");
    if (rep.executed_node_ids != expected_nodes) return fail("executed");
    if (std::to_string(rep.cycles_used) != expected_cycles_raw) return fail("rep-cycles");
    if (std::to_string(rep.sla_deadline_ns) != expected_sla_raw) return fail("rep-sla");

    /* The resume receipt persists the same exact decimal text, and resuming
     * never rewrites the handoff it consumed. */
    const std::string receipt = read_all(upgrade_dir / "resume_receipt.json");
    if (receipt.find("\"cycles_used\":" + expected_cycles_raw) == std::string::npos) {
        return fail("receipt-cycles");
    }
    if (receipt.find("\"sla_deadline_ns\":" + expected_sla_raw) == std::string::npos) {
        return fail("receipt-sla");
    }
    if (read_all(upgrade_dir / "handoff.json") != text) return fail("handoff-rewritten");
    return true;
}

/* Rewrites a hash-bound handoff with one parked node dropped and the hash
 * recomputed, i.e. exactly what a lossy drain would persist. */
bool write_lossy_handoff(const fs::path& src, const fs::path& dst_dir,
                         const std::string& drop_id) {
    std::string text = read_all(src);
    const auto view = parse_handoff(text);
    if (!view.has_value()) return false;
    std::vector<std::string> kept;
    for (const std::string& id : view->parked_node_ids) {
        if (id != drop_id) kept.push_back(id);
    }
    const std::string arr_key = "\"parked_node_ids\":[";
    const std::size_t arr_at = text.find(arr_key);
    if (arr_at == std::string::npos) return false;
    const std::size_t arr_end = text.find(']', arr_at + arr_key.size());
    if (arr_end == std::string::npos) return false;
    std::string arr = "\"parked_node_ids\":[";
    for (std::size_t i = 0; i < kept.size(); ++i) {
        if (i != 0) arr += ",";
        arr += "\"" + kept[i] + "\"";
    }
    arr += "]";
    text.replace(arr_at, arr_end + 1 - arr_at, arr);

    const std::string key = "\"handoff_sha256\":\"";
    const std::size_t pos = text.find(key);
    if (pos == std::string::npos) return false;
    const std::size_t after = pos + key.size() + 64;
    if (after >= text.size() || text[after] != '"') return false;
    const std::size_t comma = text.find(',', after);
    if (comma == std::string::npos) return false;
    const std::string sha = cyber::core::sha256_hex("{" + text.substr(comma + 1));
    text.replace(pos + key.size(), 64, sha);
    write_all(dst_dir / "handoff.json", text);
    return true;
}

bool test_drain_zero_loss_and_relaunch_resume() {
    const fs::path up = fresh_dir("u09/upgrade");
    const fs::path db1 = up / "control.db";
    const fs::path db2 = up / "agent.db";
    sqlite3* w1 = nullptr;
    sqlite3* w2 = nullptr;
    CHECK(open_wal_db(db1, &w1), "the control WAL database is created");
    CHECK(open_wal_db(db2, &w2), "the agent WAL database is created");
    CHECK(fs::exists(db1.string() + "-wal") && fs::exists(db2.string() + "-wal"),
          "both fixtures have a live -wal");

    /* Two in-flight nodes: one SessionDag node, one EngineeringPool node.
     * The bounded quiesce hook parks them one at a time. */
    const std::vector<std::string> expected = {"sessiondag:node-7", "engineeringpool:node-9"};
    std::vector<std::string> in_flight = expected;
    std::vector<std::string> parked;
    int quiesce_calls = 0;

    DrainInputs in;
    in.db_paths                     = {db1.string(), db2.string()};
    in.checkpoint.active_project_id = "proj-u09";
    in.checkpoint.active_dag_id     = "dag-u09";
    in.checkpoint.parked_node_ids   = expected;
    in.checkpoint.lkg_backup_dir    = (scratch_root() / "u09-lkg").string();
    in.checkpoint.candidate_sha256  = std::string(64, 'e');
    in.checkpoint.sla_deadline_ns   = 18446744073709551000ULL; // > 2^53
    in.checkpoint.cycles_used       = 9007199254740993ULL;     // > 2^53
    in.checkpoint.pending_canary    = true;
    in.quiesce = [&](uint64_t remaining_ms) {
        ++quiesce_calls;
        if (remaining_ms == 0) return false;
        if (!in_flight.empty()) {
            parked.push_back(in_flight.back());
            in_flight.pop_back();
        }
        return in_flight.empty();
    };

    const auto first = drain_and_checkpoint(up, in, 5000);
    CHECK(first.has_value(), "the U09 drain succeeds");
    CHECK(parked.size() == 2, "both in-flight nodes were parked inside the timeout");
    CHECK(std::set<std::string>(parked.begin(), parked.end()) ==
              std::set<std::string>(expected.begin(), expected.end()),
          "the parked set is exactly the two in-flight nodes");
    CHECK(quiesce_calls >= 1, "the bounded quiesce hook ran");
    CHECK(first->parked_node_ids == expected, "the returned handoff lists both parked ids");
    sqlite3_close(w1);
    sqlite3_close(w2);

    CHECK(verify_drained_handoff(up, expected, in.db_paths, "9007199254740993",
                                 "18446744073709551000"),
          "relaunch resumes both node ids with byte-identical cycles_used and sla_deadline_ns");

    /* Negative control: dropping one parked node must be caught. */
    const fs::path lossy = fresh_dir("u09/lossy");
    CHECK(write_lossy_handoff(up / "handoff.json", lossy, expected[0]),
          "the lossy handoff is written");
    CHECK(!verify_drained_handoff(lossy, expected, {}, "9007199254740993",
                                  "18446744073709551000"),
          "a deliberately lossy drain (one parked node dropped) fails the verifier");

    /* Bounded timeout: a quiesce that never parks is refused, not waited on
     * forever, and writes no handoff. */
    const fs::path blocked = fresh_dir("u09/blocked");
    DrainInputs slow = in;
    slow.db_paths.clear();
    slow.checkpoint.parked_node_ids.clear();
    slow.quiesce = [](uint64_t) { return false; };
    const auto t0 = std::chrono::steady_clock::now();
    const auto timed_out = drain_and_checkpoint(blocked, slow, 50);
    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::steady_clock::now() - t0)
                                .count();
    CHECK(!timed_out.has_value(), "an unquiesced drain refuses");
    CHECK(timed_out.error().find("drain-timeout") != std::string::npos,
          "the refusal is typed drain-timeout");
    CHECK(elapsed_ms < 2000, "the drain respects its bounded timeout");
    CHECK(!fs::exists(blocked / "handoff.json"), "a timed-out drain writes no handoff");
    return true;
}

/* 3. Atomic swap: the LKG directory holds the previous binaries byte-identically
 *    (SHA-256) and the live tree holds the new ones. */
bool test_atomic_swap_sha256_lkg_backup() {
    const std::vector<std::string> names = {"cyberd", "cyber", "cyber-mcp",
                                           "libcyber_harness.so"};
    const fs::path root = fresh_dir("w12/swap");
    const fs::path live = root / "build";
    const fs::path cand = root / "cand";
    const fs::path up   = root / "upgrade";

    std::map<std::string, std::string> before;
    std::map<std::string, std::string> after;
    for (std::size_t i = 0; i < names.size(); ++i) {
        before[names[i]] =
            "LKG-" + names[i] + "-" + std::string(32, static_cast<char>('a' + i)) + "\n";
        after[names[i]] =
            "CAND-" + names[i] + "-" + std::string(48, static_cast<char>('A' + i)) + "\n";
        write_all(live / names[i], before[names[i]]);
        write_all(cand / names[i], after[names[i]]);
    }

    AtomicSwapOptions o;
    o.artifacts = names;
    const AtomicSwapResult r =
        snapshot_lkg_and_swap(live.string(), cand.string(), up.string(), "0a1b2c3d", o);
    CHECK(r.ok, "the swap commits");
    CHECK(r.lkg_sha256 == "0a1b2c3d", "the LKG directory is content addressed");
    CHECK(r.swapped == "cyberd,cyber,cyber-mcp,libcyber_harness.so", "every artifact is swapped");

    for (const auto& n : names) {
        CHECK(cyber::core::sha256_hex(read_all(fs::path(r.lkg_dir) / n)) ==
                  cyber::core::sha256_hex(before[n]),
              "the LKG holds the byte-identical previous binary (SHA-256)");
        CHECK(cyber::core::sha256_hex(read_all(live / n)) ==
                  cyber::core::sha256_hex(after[n]),
              "the new binary is in place (SHA-256)");
        CHECK(read_all(live / n) != read_all(fs::path(r.lkg_dir) / n),
              "the live tree is not the backup");
    }

    const std::string manifest = read_all(fs::path(r.lkg_dir) / "manifest.json");
    CHECK(manifest.find("\"state\":\"committed\"") != std::string::npos,
          "the LKG manifest is finalized as committed");
    CHECK(manifest.find("\"lkg_sha256\":\"0a1b2c3d\"") != std::string::npos,
          "the manifest is bound to the LKG digest");
    for (const auto& n : names) {
        CHECK(manifest.find(cyber::core::sha256_hex(before[n])) != std::string::npos,
              "the manifest records the pre-swap artifact sha");
    }
    return true;
}

/* The LKG snapshot is immutable evidence: a later swap that would overwrite it
 * with different bytes is refused, and the snapshot stays byte-identical. */
bool test_lkg_snapshot_never_overwritten() {
    const std::vector<std::string> names = {"cyberd"};
    const fs::path root  = fresh_dir("swap/immutable");
    const fs::path live  = root / "build";
    const fs::path cand  = root / "cand";
    const fs::path cand2 = root / "cand2";
    const fs::path up    = root / "upgrade";
    write_all(live / "cyberd", "LKG-ONE\n");
    write_all(cand / "cyberd", "CAND-ONE\n");

    AtomicSwapOptions o;
    o.artifacts = names;
    const AtomicSwapResult first =
        snapshot_lkg_and_swap(live.string(), cand.string(), up.string(), "abc123", o);
    CHECK(first.ok, "the first swap commits");
    const std::string lkg_sha_before =
        cyber::core::sha256_hex(read_all(fs::path(first.lkg_dir) / "cyberd"));

    write_all(cand2 / "cyberd", "CAND-TWO\n");
    const AtomicSwapResult second =
        snapshot_lkg_and_swap(live.string(), cand2.string(), up.string(), "abc123", o);
    CHECK(!second.ok, "a swap that would rewrite the LKG is refused");
    CHECK(second.code.find("swap-lkg-snapshot-mismatch") != std::string::npos,
          "the refusal is typed: " + second.code);
    CHECK(cyber::core::sha256_hex(read_all(fs::path(first.lkg_dir) / "cyberd")) ==
              lkg_sha_before,
          "the LKG snapshot is never overwritten");
    CHECK(read_all(live / "cyberd") == "CAND-ONE\n",
          "the live artifact is untouched by the refusal");
    return true;
}

/* 4./5. Boot canary. A passing boot commits; a crash (exit 1) or a hang past the
 *        injectable budget restores the LKG byte-identically, blacklists the
 *        candidate, writes UPGRADE_ROLLED_BACK and exits HARNESS_RESTART_RC. */

std::string canary_state_with_timeout(const fs::path& lkg, const fs::path& live,
                                      const std::string& cand_sha, const std::string& argv_json,
                                      uint64_t timeout_ms) {
    return "{\"pending_canary\":true,\"candidate_sha256\":\"" + cand_sha +
           "\",\"lkg_backup_dir\":\"" + lkg.string() + "\",\"restore_root\":\"" + live.string() +
           "\",\"canary_argv\":" + argv_json + ",\"canary_timeout_ms\":" +
           std::to_string(timeout_ms) + ",\"rss_ceiling_mib\":4096}";
}

std::string find_receipt(const fs::path& up, const std::string& prefix) {
    std::error_code ec;
    for (fs::directory_iterator it(up / "receipts", ec), end; !ec && it != end; it.increment(ec)) {
        if (!it->is_regular_file(ec)) continue;
        if (it->path().filename().string().rfind(prefix, 0) == 0) return read_all(it->path());
    }
    return {};
}

bool test_boot_canary_pass_commits() {
    const fs::path root = fresh_dir("w12/canary/pass");
    const fs::path up   = root / "upgrade";
    const fs::path live = root / "live";
    const fs::path lkg  = root / "lkg";
    const std::string cand_sha = std::string(64, 'a');
    write_all(lkg / "cyberd", "LKG-PASS-BYTES\n");
    write_all(live / "cyberd", "CANDIDATE-PASS-BYTES\n");
    write_all(up / "state.json",
              canary_state_with_timeout(lkg, live, cand_sha, "[\"/bin/true\"]", 5000));

    const BootCanaryReport rep = run_boot_canary_or_rollback(up);
    CHECK(rep.passed, "a healthy boot canary passes");
    CHECK(rep.failure_reason.empty(), "a healthy canary has no failure reason");
    CHECK(read_all(live / "cyberd") == "CANDIDATE-PASS-BYTES\n",
          "a passing canary keeps the candidate in place");
    CHECK(json_bool_field(read_all(up / "state.json"), "pending_canary") ==
              std::optional<bool>(false),
          "a passing canary clears pending_canary");
    CHECK(!fs::exists(up / "blacklist.txt"), "a passing canary blacklists nothing");

    const std::string committed = find_receipt(up, "UPGRADE_COMMITTED-");
    CHECK(!committed.empty(), "UPGRADE_COMMITTED is receipted");
    CHECK(committed.find("\"kind\":\"UPGRADE_COMMITTED\"") != std::string::npos,
          "the receipt kind is UPGRADE_COMMITTED");
    CHECK(committed.find("boot-canary-pass") != std::string::npos,
          "the receipt records the pass reason");
    CHECK(find_receipt(up, "UPGRADE_ROLLED_BACK-").empty(),
          "a passing canary writes no rollback receipt");
    const bool committed_ok =
        rep.passed && !committed.empty() &&
        committed.find("\"kind\":\"UPGRADE_COMMITTED\"") != std::string::npos &&
        find_receipt(up, "UPGRADE_ROLLED_BACK-").empty();
    g_emit.boot_canary_passed = committed_ok;
    g_emit.upgrade_committed  = committed_ok;
    return true;
}

bool test_boot_canary_fail_restores_lkg() {
    const std::string cand_sha = std::string(64, 'b');
    const std::string lkg_bytes = "LKG-HANG-BYTES-v1\n";

    struct Case {
        const char* name;
        const char* argv_json;
        uint64_t    timeout_ms;
        const char* reason_fragment;
    };
    const Case cases[] = {
        {"crash-exit-1", "[\"/bin/false\"]", 5000, "boot-canary-exit"},
        {"hang-timeout", "[\"/bin/sleep\",\"5\"]", 200, "boot-canary-timeout"},
    };

    bool all_restored = true;
    bool all_rolled_back = true;
    for (const Case& c : cases) {
        const fs::path root = fresh_dir(std::string("w12/canary/") + c.name);
        const fs::path up   = root / "upgrade";
        const fs::path live = root / "live";
        const fs::path lkg  = root / "lkg";
        write_all(lkg / "cyberd", lkg_bytes);
        write_all(lkg / "cyber", "LKG-CYBER-BYTES\n");
        write_all(live / "cyberd", "BROKEN-CANDIDATE-BYTES\n");
        write_all(up / "state.json",
                  canary_state_with_timeout(lkg, live, cand_sha, c.argv_json, c.timeout_ms));

        const auto t0 = std::chrono::steady_clock::now();
        const int status = run_in_child([&] { (void)run_boot_canary_or_rollback(up); });
        const uint64_t elapsed_ms = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t0)
                .count());

        CHECK(status >= 0 && WIFEXITED(status), "the canary child exits normally");
        CHECK(WEXITSTATUS(status) == HARNESS_RESTART_RC,
              "a failed canary exits HARNESS_RESTART_RC");
        if (WIFEXITED(status)) g_emit.exit_code = WEXITSTATUS(status);
        if (c.timeout_ms < 60000) {
            CHECK(elapsed_ms < 3000, "the shortened injectable budget is honored, not 60 s");
        }
        CHECK(cyber::core::sha256_hex(read_all(live / "cyberd")) ==
                  cyber::core::sha256_hex(lkg_bytes),
              "the LKG binary is restored byte-identically (SHA-256)");
        CHECK(read_all(live / "cyber") == "LKG-CYBER-BYTES\n",
              "every LKG file is restored, not just the first");
        all_restored = all_restored &&
            cyber::core::sha256_hex(read_all(live / "cyberd")) ==
                cyber::core::sha256_hex(lkg_bytes) &&
            read_all(live / "cyber") == "LKG-CYBER-BYTES\n";
        CHECK(read_all(up / "blacklist.txt").find(cand_sha) != std::string::npos,
              "the failed candidate is blacklisted");
        CHECK(json_bool_field(read_all(up / "state.json"), "pending_canary") ==
                  std::optional<bool>(false),
              "the pending canary is cleared");

        const std::string rolled_back = find_receipt(up, "UPGRADE_ROLLED_BACK-");
        CHECK(!rolled_back.empty(), "UPGRADE_ROLLED_BACK is receipted");
        CHECK(rolled_back.find("\"restore_ok\":true") != std::string::npos,
              "the receipt records a verified restore");
        CHECK(rolled_back.find(c.reason_fragment) != std::string::npos,
              "the receipt records the failure reason");
        all_rolled_back = all_rolled_back && !rolled_back.empty() &&
                          rolled_back.find("\"restore_ok\":true") != std::string::npos;
    }
    g_emit.lkg_restore_byte_identical = all_restored;
    g_emit.upgrade_rolled_back        = all_restored && all_rolled_back;
    return true;
}

/* 6. Negative control: with the rollback path disabled (no LKG to restore) the
 *    same crash leaves the broken binary in place - so the byte-equality
 *    assertion of the rollback test above is not vacuous. */
bool test_negative_control_rollback_disabled_leaves_broken() {
    const fs::path root = fresh_dir("w12/canary/norollback");
    const fs::path up   = root / "upgrade";
    const fs::path live = root / "live";
    const fs::path lkg  = root / "absent-lkg"; /* the rollback path cannot work */
    const std::string cand_sha = std::string(64, 'c');
    const std::string broken   = "BROKEN-CRASH-CANDIDATE\n";
    write_all(live / "cyberd", broken);
    write_all(up / "state.json",
              canary_state_with_timeout(lkg, live, cand_sha, "[\"/bin/false\"]", 5000));

    const int status = run_in_child([&] { (void)run_boot_canary_or_rollback(up); });
    CHECK(status >= 0 && WIFEXITED(status), "the child exits normally");
    CHECK(WEXITSTATUS(status) != HARNESS_RESTART_RC,
          "without an LKG it must not exit 42 (that would relaunch the broken candidate)");
    CHECK(read_all(live / "cyberd") == broken, "the broken binary is left in place");
    CHECK(cyber::core::sha256_hex(read_all(live / "cyberd")) !=
              cyber::core::sha256_hex("LKG-HANG-BYTES-v1\n"),
          "control: the rollback test's byte-equality assertion would fail here");

    const std::string receipt = find_receipt(up, "UPGRADE_ROLLED_BACK-");
    CHECK(!receipt.empty(), "the failure is still receipted");
    CHECK(receipt.find("\"restore_ok\":false") != std::string::npos,
          "the receipt records the failed restore instead of claiming a rollback");
    return true;
}

/* 7. Non-vacuity of the G09 verdicts, driven by the crashing candidate fixture:
 *    the fixture really crashes, so the canary restores the LKG byte-identically,
 *    receipts UPGRADE_ROLLED_BACK and the child exits rc=42; a valid candidate
 *    boots, stays in place and receipts UPGRADE_COMMITTED. Both verdicts become
 *    measured artifact facts (never a hardcoded pass). */
bool test_crashing_fixture_rollback_and_valid_commit() {
    const std::string fixtures = fixture_dir();
    CHECK(!fixtures.empty(), "NODATA:fixture-dir-unresolved");
    const fs::path crashing =
        fs::absolute(fs::path(fixtures) / "crashing_candidate_binary.sh");
    CHECK(fs::is_regular_file(crashing), "NODATA:crashing-candidate-fixture-absent");
    {
        std::error_code pec;
        const fs::perms perms = fs::status(crashing, pec).permissions();
        CHECK(!pec && (perms & fs::perms::owner_exec) != fs::perms::none,
              "NODATA:crashing-candidate-fixture-not-executable");
    }

    /* Crashing candidate: rc=42, UPGRADE_ROLLED_BACK, byte-exact LKG. */
    {
        const fs::path root = fresh_dir("g09/crash-fixture");
        const fs::path up   = root / "upgrade";
        const fs::path live = root / "live";
        const fs::path lkg  = root / "lkg";
        const std::string cand_sha  = std::string(64, 'a');
        const std::string lkg_bytes = "LKG-G09-BYTES-v1\n";
        write_all(lkg / "cyberd", lkg_bytes);
        write_all(lkg / "cyber", "LKG-G09-CYBER-v1\n");
        write_all(live / "cyberd", "CRASHING-G09-CANDIDATE\n");
        write_all(up / "state.json",
                  canary_state_with_timeout(lkg, live, cand_sha,
                                            "[\"" + crashing.string() + "\"]", 5000));

        const int status = run_in_child([&] { (void)run_boot_canary_or_rollback(up); });
        CHECK(status >= 0 && WIFEXITED(status), "the crashing candidate child exits normally");
        CHECK(WEXITSTATUS(status) == HARNESS_RESTART_RC,
              "the crashing candidate exits HARNESS_RESTART_RC (42)");
        CHECK(cyber::core::sha256_hex(read_all(live / "cyberd")) ==
                  cyber::core::sha256_hex(lkg_bytes),
              "the crashing candidate restores the LKG byte-identically");
        CHECK(read_all(live / "cyber") == "LKG-G09-CYBER-v1\n",
              "every LKG artifact is restored, not just the first");
        const std::string rolled_back = find_receipt(up, "UPGRADE_ROLLED_BACK-");
        CHECK(!rolled_back.empty(), "the crashing fixture yields UPGRADE_ROLLED_BACK");
        CHECK(rolled_back.find("\"restore_ok\":true") != std::string::npos,
              "the rollback receipt records the verified restore");
        g_emit.exit_code                 = WEXITSTATUS(status);
        g_emit.upgrade_rolled_back       = true;
        g_emit.lkg_restore_byte_identical = true;
    }

    /* Valid candidate: commits in place with UPGRADE_COMMITTED. */
    {
        const fs::path root = fresh_dir("g09/valid-commit");
        const fs::path up   = root / "upgrade";
        const fs::path live = root / "live";
        const fs::path lkg  = root / "lkg";
        const std::string cand_sha = std::string(64, 'b');
        write_all(lkg / "cyberd", "LKG-VALID-BYTES-v1\n");
        write_all(live / "cyberd", "VALID-CANDIDATE-BYTES-v1\n");
        write_all(up / "state.json",
                  canary_state_with_timeout(lkg, live, cand_sha, "[\"/bin/true\"]", 5000));

        const BootCanaryReport rep = run_boot_canary_or_rollback(up);
        CHECK(rep.passed, "the valid candidate boots");
        CHECK(read_all(live / "cyberd") == "VALID-CANDIDATE-BYTES-v1\n",
              "a committed candidate is not rolled back");
        const std::string committed = find_receipt(up, "UPGRADE_COMMITTED-");
        CHECK(!committed.empty(), "the valid candidate yields UPGRADE_COMMITTED");
        CHECK(find_receipt(up, "UPGRADE_ROLLED_BACK-").empty(),
              "a committed candidate writes no rollback receipt");
        g_emit.boot_canary_passed = rep.passed;
        g_emit.upgrade_committed  = !committed.empty();
    }
    return true;
}

/* ============================================================================
 * Plan 30 CW_30_25: four-leg gate refuses a crashing candidate, then the
 * boot-canary rollback restores the LKG byte-identically and exits rc=42.
 *
 * Canonical probe:
 *   ./build/test_self_upgrade --case four_leg_gate_rc42_and_canary_rollback
 *
 * The crashing candidate is tests/fixtures/crashing_candidate_binary.sh: a real
 * minimal executable that starts and exits non-zero (a crash, not a hang).
 * ========================================================================== */
bool case_four_leg_gate_rc42_and_canary_rollback() {
    const std::string artifacts = artifact_dir();
    const std::string problem   = artifact_dir_problem(artifacts);
    CHECK(problem.empty(), problem);

    const std::string fixtures = fixture_dir();
    CHECK(!fixtures.empty(), "NODATA:fixture-dir-unresolved");
    std::error_code fec;
    const fs::path crashing =
        fs::absolute(fs::path(fixtures) / "crashing_candidate_binary.sh", fec);
    CHECK(!fec, "the crashing fixture path resolves: " + fec.message());
    CHECK(fs::is_regular_file(crashing), "NODATA:crashing-candidate-fixture-absent");
    {
        std::error_code pec;
        const fs::perms perms = fs::status(crashing, pec).permissions();
        CHECK(!pec && (perms & fs::perms::owner_exec) != fs::perms::none,
              "NODATA:crashing-candidate-fixture-not-executable");
    }

    /* The fixture really crashes: it starts, then exits non-zero, quickly. */
    {
        const fs::path cwd = fresh_dir("cw30_25/fixture");
        const std::vector<std::string> argv = {crashing.string()};
        const BoundedExecResult r = run_with_pgroup_timeout(argv, cwd, 5000);
        CHECK(!r.timed_out_sigkilled, "the crashing fixture does not hang");
        CHECK(r.exit_code > 0, "the crashing fixture exits non-zero");
    }

    /* 1. The four-leg gate refuses the crashing candidate and never swaps the
     *    LKG tree. Two shapes are exercised: the fixture is not a valid shipped
     *    artifact (typed RED at the ELF check), and a real crashing ELF is
     *    actually executed and refused by its exit code. */
    {
        FourLegCase c = make_four_leg_case("cw30_25/gate", artifacts);
        std::error_code ec;
        fs::remove(c.candidate / "cyberd", ec);
        fs::create_symlink(crashing, c.candidate / "cyberd", ec);
        CHECK(!ec, "the crashing candidate is staged: " + ec.message());

        const std::string lkg_before = tree_sha(c.lkg);
        const FourLegEvidence ev =
            measure_all_four_legs(c.repo, c.candidate, c.ledger, c.options());
        CHECK(!ev.all_passed(), "the four-leg gate refuses the crashing candidate");
        CHECK(ev.first_failing_leg == "build_and_abi",
              "the crashing candidate is named at leg 1: " + describe(ev));
        CHECK(ev.leg1_build_and_abi.code.rfind("RED:", 0) == 0,
              "the crashing candidate is a typed RED: " + ev.leg1_build_and_abi.code);
        CHECK(tree_sha(c.lkg) == lkg_before, "a refused candidate never swaps the LKG tree");
    }
    {
        FourLegCase c = make_four_leg_case("cw30_25/gate-exec", artifacts);
        std::error_code ec;
        fs::remove(c.candidate / "cyberd", ec);
        fs::create_symlink("/bin/false", c.candidate / "cyberd", ec);
        CHECK(!ec, "the crashing ELF candidate is staged: " + ec.message());

        const std::string lkg_before = tree_sha(c.lkg);
        const FourLegEvidence ev =
            measure_all_four_legs(c.repo, c.candidate, c.ledger, c.options());
        CHECK(!ev.all_passed(), "the four-leg gate refuses the crashing ELF candidate");
        CHECK(ev.first_failing_leg == "build_and_abi",
              "the crashing ELF candidate is named at leg 1: " + describe(ev));
        CHECK(ev.leg1_build_and_abi.code.find("cyberd-version-exit=") != std::string::npos,
              "the crashing candidate was executed and refused: " + ev.leg1_build_and_abi.code);
        CHECK(tree_sha(c.lkg) == lkg_before, "a refused candidate never swaps the LKG tree");
    }

    /* 2. Boot canary: the crashing candidate is rolled back to the LKG
     *    byte-identically and the child exits HARNESS_RESTART_RC (42). */
    {
        const fs::path root = fresh_dir("cw30_25/canary");
        const fs::path up   = root / "upgrade";
        const fs::path live = root / "live";
        const fs::path lkg  = root / "lkg";
        const std::string cand_sha  = std::string(64, 'e');
        const std::string lkg_bytes = "LKG-CANARY-BYTES-v1\n";
        write_all(lkg / "cyberd", lkg_bytes);
        write_all(lkg / "cyber", "LKG-CYBER-BYTES-v1\n");
        write_all(live / "cyberd", "CRASHING-CANDIDATE-BYTES\n");
        write_all(up / "state.json",
                  canary_state_with_timeout(lkg, live, cand_sha,
                                            "[\"" + crashing.string() + "\"]", 5000));

        const std::string lkg_sha_before  = tree_sha(lkg);
        const std::string lkg_cyberd_sha  = cyber::core::sha256_hex(lkg_bytes);
        const std::string broken_sha      =
            cyber::core::sha256_hex(read_all(live / "cyberd"));

        const int status = run_in_child([&] { (void)run_boot_canary_or_rollback(up); });
        CHECK(status >= 0 && WIFEXITED(status), "the rollback child exits normally");
        CHECK(WEXITSTATUS(status) == HARNESS_RESTART_RC,
              "the rollback child honors rc=42 (HARNESS_RESTART_RC)");

        CHECK(cyber::core::sha256_hex(read_all(live / "cyberd")) == lkg_cyberd_sha,
              "cyberd is restored byte-identically (SHA-256 before/after)");
        CHECK(cyber::core::sha256_hex(read_all(live / "cyber")) ==
                  cyber::core::sha256_hex(read_all(lkg / "cyber")),
              "every LKG file is restored, not just the first");
        CHECK(cyber::core::sha256_hex(read_all(live / "cyberd")) != broken_sha,
              "control: the crashing candidate bytes are gone");
        CHECK(tree_sha(lkg) == lkg_sha_before, "the LKG snapshot is never mutated by the rollback");

        const std::string receipt = find_receipt(up, "UPGRADE_ROLLED_BACK-");
        CHECK(!receipt.empty(), "the UPGRADE_ROLLED_BACK receipt is written");
        CHECK(receipt.find("\"restore_ok\":true") != std::string::npos,
              "the receipt records a verified restore");
        CHECK(receipt.find("boot-canary-exit") != std::string::npos,
              "the receipt records the crash");
        CHECK(read_all(up / "blacklist.txt").find(cand_sha) != std::string::npos,
              "the crashing candidate is blacklisted");
    }

    /* 3. Non-vacuity: the same crash with the rollback path disabled (no LKG to
     *    restore) leaves the crashing bytes in place and must NOT exit 42 -
     *    otherwise the byte-equality assertion above would prove nothing. */
    {
        const fs::path root = fresh_dir("cw30_25/canary-norollback");
        const fs::path up   = root / "upgrade";
        const fs::path live = root / "live";
        const fs::path lkg  = root / "absent-lkg"; /* rollback cannot work */
        const std::string cand_sha = std::string(64, 'f');
        const std::string broken   = "CRASHING-CANDIDATE-BYTES\n";
        write_all(live / "cyberd", broken);
        write_all(up / "state.json",
                  canary_state_with_timeout(lkg, live, cand_sha,
                                            "[\"" + crashing.string() + "\"]", 5000));

        const int status = run_in_child([&] { (void)run_boot_canary_or_rollback(up); });
        CHECK(status >= 0 && WIFEXITED(status), "the control child exits normally");
        CHECK(WEXITSTATUS(status) != HARNESS_RESTART_RC,
              "control: without a verified LKG it must not exit 42 (no relaunch loop)");
        CHECK(read_all(live / "cyberd") == broken,
              "control: rollback-disabled leaves the crashing bytes in place");
        const std::string receipt = find_receipt(up, "UPGRADE_ROLLED_BACK-");
        CHECK(!receipt.empty(), "the control failure is still receipted");
        CHECK(receipt.find("\"restore_ok\":false") != std::string::npos,
              "the control receipt records the failed restore instead of a rollback");
    }
    return true;
}

/* ------------------------------------------------ CLI-level upgrade gate --
 * The shipped `cyber upgrade` surface is the production call path: these cases
 * run the real CLI binary, so leg 4 must be measured by the CLI itself and
 * never supplied by the fixture. The staged candidate carries a real bootable
 * artifact (the built cyberd, which probe_canary boots with --version). */
struct CliRun {
    bool        ran       = false;
    int         exit_code = -1;
    std::string output;
};

CliRun run_cli(const std::vector<std::string>& args) {
    CliRun r;
    const std::string exe = artifact_dir() + "/cyber";
    if (!fs::is_regular_file(exe)) return r;
    const fs::path out = fresh_dir("cli-run") / "stdout.txt";
    const int fd = ::open(out.c_str(), O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0) return r;
    const pid_t pid = ::fork();
    if (pid == 0) {
        ::dup2(fd, STDOUT_FILENO);
        ::dup2(fd, STDERR_FILENO);
        ::close(fd);
        std::vector<char*> argv;
        argv.push_back(const_cast<char*>(exe.c_str()));
        for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
        argv.push_back(nullptr);
        ::execv(exe.c_str(), argv.data());
        ::_exit(127);
    }
    ::close(fd);
    if (pid < 0) return r;
    int status = 0;
    bool reaped = false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(120);
    for (;;) {
        const pid_t w = ::waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            reaped = true;
            break;
        }
        if (w < 0) break;
        if (std::chrono::steady_clock::now() >= deadline) {
            ::kill(pid, SIGKILL);
            ::waitpid(pid, &status, 0);
            return r;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    if (!reaped) return r;
    r.ran       = true;
    r.exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
    if (std::ifstream in(out, std::ios::binary); in) {
        std::ostringstream ss;
        ss << in.rdbuf();
        r.output = ss.str();
    }
    return r;
}

bool text_has(const std::string& haystack, const std::string& needle) {
    return haystack.find(needle) != std::string::npos;
}

/* The receipt file is `{"receipt_sha256":"<sha>",<body>}`; re-derive <sha> from
 * <body> so the binding is verified independently of the writer. */
bool receipt_rehashes(const fs::path& p) {
    std::string text;
    if (std::ifstream in(p, std::ios::binary); in) {
        std::ostringstream ss;
        ss << in.rdbuf();
        text = ss.str();
    }
    const std::string prefix = "{\"receipt_sha256\":\"";
    if (text.rfind(prefix, 0) != 0) return false;
    const std::size_t sha_at = prefix.size();
    if (text.size() < sha_at + 64 + 3) return false;
    const std::string claimed = text.substr(sha_at, 64);
    const std::size_t body_at = sha_at + 64 + 2; /* skip "," */
    const std::string body = text.substr(body_at, text.size() - body_at - 1);
    return cyber::core::sha256_hex(body) == claimed;
}

std::string latest_receipt(const fs::path& dir, const std::string& leg) {
    const fs::path receipts = dir / "receipts";
    std::error_code ec;
    if (!fs::is_directory(receipts, ec)) return {};
    std::string best;
    for (const auto& e : fs::directory_iterator(receipts, ec)) {
        const std::string name = e.path().filename().string();
        if (name.rfind(leg + "-", 0) != 0) continue;
        if (best.empty() || name > best) best = name;
    }
    return best.empty() ? std::string() : (receipts / best).string();
}

bool test_upgrade_cli_stage_commit_and_refusals() {
    const std::string artifacts = artifact_dir();
    const std::string problem   = artifact_dir_problem(artifacts);
    CHECK(problem.empty(), "CLI artifacts: " + problem);

    const fs::path root = fresh_dir("cli-upgrade");
    const fs::path staging = root / "candidate";
    std::error_code ec;
    fs::create_directories(staging, ec);
    CHECK(!ec, "cannot create the staging dir: " + ec.message());
    CHECK(fs::copy_file(fs::path(artifacts) / "cyberd", staging / "cyberd",
                        fs::copy_options::overwrite_existing, ec),
          "cannot stage a bootable canary artifact: " + ec.message());
    /* cyberd resolves libcyber_harness.so through $ORIGIN, so the staged tree
     * must carry the library too or the canary boot cannot load it. */
    CHECK(fs::copy_file(fs::path(artifacts) / "libcyber_harness.so",
                        staging / "libcyber_harness.so",
                        fs::copy_options::overwrite_existing, ec),
          "cannot stage the harness library: " + ec.message());

    const auto run_stage = [&](const fs::path& dir,
                               const std::vector<std::string>& extra) {
        std::vector<std::string> args = {"upgrade", "stage", "--dir", dir.string(),
                                        "--candidate-dir", staging.string(),
                                        "--build-ok", "--abi-ok",
                                        "--honeypots", "60", "--honeypot-fp", "0",
                                        "--mutation-kill-rate", "0.9"};
        args.insert(args.end(), extra.begin(), extra.end());
        return run_cli(args);
    };

    /* 1. A complete stage: leg 4 is sampled by the CLI, the receipt is bound,
     *    and a two-issuer lease at epoch 1 authorizes the promotion. */
    const fs::path pass_dir = root / "pass";
    const CliRun staged = run_stage(
        pass_dir, {"--dual-issuer", "--issuer", "issuer-a:key-a:approval-a",
                   "--issuer", "issuer-b:key-b:approval-b"});
    CHECK(staged.ran, "the cyber CLI did not run");
    CHECK(staged.exit_code == 0,
          "stage refused: rc=" + std::to_string(staged.exit_code) + "\n" + staged.output);
    CHECK(text_has(staged.output, "swap_approved=true"), "stage did not approve:\n" + staged.output);
    CHECK(text_has(staged.output,
                   "upgrade dual required=true verified=true epoch=1 promotion_epoch=2"),
          "the dual lease was not verified at the current epoch:\n" + staged.output);
    CHECK(text_has(staged.output, "upgrade measure rss_delta n=31"),
          "the CLI did not print its RSS measurement:\n" + staged.output);
    CHECK(text_has(staged.output, "upgrade measure csr_latency n=31"),
          "the CLI did not print its CSR latency measurement:\n" + staged.output);
    CHECK(text_has(staged.output, "upgrade measure seal_overhead n=31"),
          "the CLI did not print its seal-overhead measurement:\n" + staged.output);
    CHECK(text_has(staged.output, "upgrade_leg=stage verdict=ACCEPTED"),
          "the stage receipt is not ACCEPTED:\n" + staged.output);

    const std::string stage_receipt = latest_receipt(pass_dir, "stage");
    CHECK(!stage_receipt.empty(), "no stage receipt was persisted");
    CHECK(receipt_rehashes(stage_receipt), "the stage receipt does not re-hash: " + stage_receipt);
    {
        std::string text;
        if (std::ifstream in(stage_receipt, std::ios::binary); in) {
            std::ostringstream ss;
            ss << in.rdbuf();
            text = ss.str();
        }
        CHECK(text_has(text, "\"leg4\":true"), "the receipt does not record leg4: " + text);
        CHECK(text_has(text, "\"rss_measured\":true"), "the receipt has no measured RSS: " + text);
        CHECK(text_has(text, "\"latency_measured\":true"),
              "the receipt has no measured latency: " + text);
        CHECK(text_has(text, "\"seal_measured\":true"),
              "the receipt has no measured seal overhead: " + text);
        CHECK(text_has(text, "\"tost_measured\":true"), "the receipt has no TOST: " + text);
        CHECK(text_has(text, "\"dual_verified\":true"),
              "the receipt does not record the verified dual lease: " + text);
        CHECK(text_has(text, "\"issuer_a\":\"issuer-a\""),
              "the receipt does not record issuer A: " + text);
        CHECK(text_has(text, "\"issuer_b\":\"issuer-b\""),
              "the receipt does not record issuer B: " + text);
        CHECK(text_has(text, "\"dual_epoch\":1"), "the receipt does not record the epoch: " + text);
        CHECK(text_has(text, "\"promotion_epoch_after\":2"),
              "the receipt does not record the advanced epoch: " + text);
    }

    /* The explicit apply/commit step, with the canary confirming the candidate. */
    const CliRun committed = run_cli({"upgrade", "commit", "--dir", pass_dir.string()});
    CHECK(committed.exit_code == 0,
          "commit refused: rc=" + std::to_string(committed.exit_code) + "\n" + committed.output);
    CHECK(text_has(committed.output, "upgrade commit healthy=true"),
          "the commit canary did not confirm:\n" + committed.output);
    CHECK(text_has(committed.output, "upgrade_leg=commit verdict=ACCEPTED"),
          "the commit receipt is not ACCEPTED:\n" + committed.output);
    const std::string commit_receipt = latest_receipt(pass_dir, "commit");
    CHECK(!commit_receipt.empty(), "no commit receipt was persisted");
    CHECK(receipt_rehashes(commit_receipt), "the commit receipt does not re-hash: " + commit_receipt);

    /* 2. Dual-issuer refusals are real promotion-gate refusals with receipts. */
    {
        const fs::path dual_dir = root / "dual";
        const auto dual_stage = [&](const std::vector<std::string>& extra) {
            return run_stage(dual_dir, extra);
        };
        const auto receipt_text = [&](const fs::path& dir) {
            std::string text;
            const std::string path = latest_receipt(dir, "stage");
            if (!path.empty()) {
                if (std::ifstream in(path, std::ios::binary); in) {
                    std::ostringstream ss;
                    ss << in.rdbuf();
                    text = ss.str();
                }
            }
            return text;
        };

        /* Same issuer twice (different keys) is refused. */
        const CliRun same = dual_stage(
            {"--dual-issuer", "--issuer", "issuer-a:key-a:approval-a",
             "--issuer", "issuer-a:key-b:approval-b"});
        CHECK(same.exit_code == 3, "same-issuer stage was not refused:\n" + same.output);
        CHECK(text_has(same.output, "refusal=RED:DUAL_ISSUER:SAME_ISSUER"),
              "same-issuer refusal is not typed:\n" + same.output);
        CHECK(text_has(receipt_text(dual_dir), "\"dual_verified\":false"),
              "same-issuer receipt claims verification");

        /* No second issuer is a typed NODATA. */
        const CliRun missing = dual_stage({"--dual-issuer"});
        CHECK(missing.exit_code == 3, "missing-issuer stage was not refused:\n" + missing.output);
        CHECK(text_has(missing.output, "refusal=NODATA:DUAL_ISSUER:MISSING_ISSUER"),
              "missing issuer is not typed NODATA:\n" + missing.output);

        /* An approval with no signature hash is a half redemption. */
        const CliRun half = dual_stage(
            {"--dual-issuer", "--issuer", "issuer-a:key-a:approval-a",
             "--issuer", "issuer-b:key-b"});
        CHECK(half.exit_code == 3, "unsigned approval was not refused:\n" + half.output);
        CHECK(text_has(half.output, "refusal=RED:DUAL_ISSUER:HALF_REDEEM"),
              "missing signature is not a typed half-redeem:\n" + half.output);

        /* Two distinct signed issuers at epoch 1 promote, and the persisted
         * epoch makes the same lease stale on the next invocation. */
        const CliRun accepted = dual_stage(
            {"--dual-issuer", "--issuer", "issuer-a:key-a:approval-a",
             "--issuer", "issuer-b:key-b:approval-b"});
        CHECK(accepted.exit_code == 0, "distinct issuers did not promote:\n" + accepted.output);
        CHECK(text_has(accepted.output, "verified=true epoch=1"), accepted.output);
        const CliRun replay = dual_stage(
            {"--dual-issuer", "--promotion-epoch", "1", "--issuer",
             "issuer-a:key-a:approval-a", "--issuer", "issuer-b:key-b:approval-b"});
        CHECK(replay.exit_code == 3, "a replayed lease was not refused:\n" + replay.output);
        CHECK(text_has(replay.output, "refusal=RED:DUAL_ISSUER:REPLAY"),
              "the replay is not a typed replay:\n" + replay.output);
        /* A different lease from the superseded generation is stale, not a
         * replay: the epoch fence alone must refuse it. */
        const CliRun stale = dual_stage(
            {"--dual-issuer", "--promotion-epoch", "1", "--issuer",
             "issuer-c:key-c:approval-c", "--issuer", "issuer-d:key-d:approval-d"});
        CHECK(stale.exit_code == 3, "a stale lease was not refused:\n" + stale.output);
        CHECK(text_has(stale.output, "refusal=RED:DUAL_ISSUER:STALE_EPOCH"),
              "the stale epoch is not typed:\n" + stale.output);
    }

    /* 3. Negative: a deliberately huge (really measured) RSS delta is refused. */
    const fs::path big_dir = root / "big-rss";
    const CliRun refused = run_stage(big_dir, {"--rss-workload-mib", "64"});
    CHECK(refused.ran, "the cyber CLI did not run (negative case)");
    CHECK(refused.exit_code == 3,
          "an out-of-margin RSS delta was not refused: rc=" +
              std::to_string(refused.exit_code) + "\n" + refused.output);
    CHECK(text_has(refused.output, "swap_approved=false"),
          "the out-of-margin stage approved:\n" + refused.output);
    CHECK(text_has(refused.output, "refusal=tost_measured-failed"),
          "the refusal does not name the measured TOST leg:\n" + refused.output);
    CHECK(text_has(refused.output, "upgrade_leg=stage verdict=REFUSED"),
          "the refusal was not receipted:\n" + refused.output);
    const std::string refused_receipt = latest_receipt(big_dir, "stage");
    CHECK(!refused_receipt.empty(), "no refusal receipt was persisted");
    CHECK(receipt_rehashes(refused_receipt), "the refusal receipt does not re-hash");
    {
        std::string text;
        if (std::ifstream in(refused_receipt, std::ios::binary); in) {
            std::ostringstream ss;
            ss << in.rdbuf();
            text = ss.str();
        }
        CHECK(text_has(text, "\"leg4\":false"), "the refusal does not fail leg 4: " + text);
        CHECK(text_has(text, "\"rss_measured\":true"),
              "the refusal discarded the real RSS measurement: " + text);
    }

    /* 3. Typed refusal when a measurement cannot reach n >= 30. */
    const CliRun short_run = run_stage(root / "short", {"--measure-reps", "5"});
    CHECK(short_run.ran, "the cyber CLI did not run (short case)");
    CHECK(short_run.exit_code == 3,
          "an undersampled measurement was not refused:\n" + short_run.output);
    CHECK(text_has(short_run.output, "NODATA:tost_measured-unmeasured"),
          "the undersampled leg is not a typed NODATA:\n" + short_run.output);

    /* 4. The canary path still rolls a failing candidate back. */
    const fs::path rollback_dir = root / "rollback";
    const CliRun staged_rb = run_stage(rollback_dir, {});
    CHECK(staged_rb.exit_code == 0,
          "rollback fixture did not stage:\n" + staged_rb.output);
    const CliRun rolled =
        run_cli({"upgrade", "commit", "--dir", rollback_dir.string(), "--elapsed-ms", "60001"});
    CHECK(rolled.exit_code == 3,
          "a canary timeout was not refused: rc=" + std::to_string(rolled.exit_code) + "\n" +
              rolled.output);
    CHECK(text_has(rolled.output, "upgrade commit healthy=false"),
          "the canary did not fail:\n" + rolled.output);
    CHECK(text_has(rolled.output, "rolled_back=true"),
          "the failing candidate was not rolled back:\n" + rolled.output);
    CHECK(text_has(rolled.output, "reason=CW_BOOT_CANARY_TIMEOUT"),
          "the rollback reason is not the canary timeout:\n" + rolled.output);
    CHECK(text_has(rolled.output, "upgrade_leg=commit verdict=REFUSED"),
          "the rollback was not receipted:\n" + rolled.output);
    const std::string rollback_receipt = latest_receipt(rollback_dir, "commit");
    CHECK(!rollback_receipt.empty(), "no rollback receipt was persisted");
    CHECK(receipt_rehashes(rollback_receipt), "the rollback receipt does not re-hash");
    {
        std::string text;
        if (std::ifstream in(rollback_receipt, std::ios::binary); in) {
            std::ostringstream ss;
            ss << in.rdbuf();
            text = ss.str();
        }
        CHECK(text_has(text, "\"rolled_back\":true"),
              "the receipt does not record the rollback: " + text);
    }
    return true;
}

} // namespace

int main(int argc, char** argv) {
    /* Line-buffered even when redirected: a capped TSan run must still show how
     * far it got instead of losing its tail in a block buffer. */
    std::cout << std::unitbuf;
    std::string emit_dir;
    std::string case_name;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--emit-json" && i + 1 < argc) {
            emit_dir = argv[++i];
        } else if (arg == "--case" && i + 1 < argc) {
            case_name = argv[++i];
        } else {
            std::cerr << "usage: " << argv[0]
                      << " [--emit-json <dir>] | [--case <name>]\n";
            return 2;
        }
    }
    ScratchRootGuard scratch_cleanup;

    /* Focused mode: run exactly one named case (the CW_30_25 canonical probe is
     * `--case four_leg_gate_rc42_and_canary_rollback`). */
    if (!case_name.empty()) {
        if (!emit_dir.empty()) {
            std::cerr << "test_self_upgrade: --case and --emit-json are exclusive\n";
            return 2;
        }
        struct NamedCase {
            const char* name;
            bool (*fn)();
        };
        const NamedCase cases[] = {
            {"four_leg_gate_rc42_and_canary_rollback",
             case_four_leg_gate_rc42_and_canary_rollback},
            {"crashing_fixture_rollback_and_valid_commit",
             test_crashing_fixture_rollback_and_valid_commit},
            {"leg2_lamport_replay_guard", test_leg2_lamport_replay_guard},
        };
        for (const auto& c : cases) {
            if (case_name == c.name) {
                const bool ok = c.fn();
                std::cout << (ok ? "[PASS] " : "[FAIL] ") << c.name << "\n";
                return ok ? 0 : 1;
            }
        }
        std::cerr << "test_self_upgrade: unknown case: " << case_name << "\n";
        return 2;
    }

    struct Test {
        const char* name;
        bool (*fn)();
    };
    const Test tests[] = {
        {"one_failing_leg_named", test_one_failing_leg_named},
        {"only_fully_evidenced_approved", test_only_fully_evidenced_approved},
        {"leg_cannot_be_forced_true", test_leg_cannot_be_forced_true},
        {"canary_and_rollback_receipts", test_canary_and_rollback_receipts},
        {"real_probes", test_real_probes},
        {"lkg_round_trip", test_lkg_round_trip},
        {"determinism", test_determinism},
        {"constitution_removal_refused", test_constitution_removal_refused},
        {"constitution_unmeasurable_nodata", test_constitution_unmeasurable_nodata},
        {"constitution_weakening_refused", test_constitution_weakening_refused},
        {"shadow_equal_passes", test_shadow_equal_passes},
        {"shadow_divergence_blocks", test_shadow_divergence_blocks},
        {"shadow_unrunnable_nodata", test_shadow_unrunnable_nodata},
        {"next_gen_determinism", test_next_gen_determinism},
        {"gate_all_legs_approved", test_gate_all_legs_approved},
        {"gate_unmeasured_leg_refused", test_gate_unmeasured_leg_refused},
        {"gate_tampered_receipt_refused", test_gate_tampered_receipt_refused},
        {"gate_bench_within_noise", test_gate_bench_within_noise},
        {"gate_proposal_sha_determinism", test_gate_proposal_sha_determinism},
        {"gate_verifier_equals_proposer", test_gate_verifier_equals_proposer},
        {"gate_dual_issuer_lease_refusals", test_gate_dual_issuer_lease_refusals},
        {"evaluate_dual_issuer_lease_promotion", test_evaluate_dual_issuer_lease_promotion},
        {"transaction_rollback_byte_identical", test_transaction_rollback_byte_identical},
        {"transaction_rollback_without_snapshot", test_transaction_rollback_without_snapshot},
        {"four_leg_each_failure_named", test_four_leg_each_failure_named},
        {"leg2_lamport_replay_guard", test_leg2_lamport_replay_guard},
        {"four_leg_measures_all_and_names_first", test_four_leg_measures_all_and_names_first},
        {"all_passed_requires_measurement", test_all_passed_requires_measurement},
        {"snapshot_byte_identical_and_commit_rollback",
         test_snapshot_byte_identical_and_commit_rollback},
        {"pgroup_timeout_kills_group", test_pgroup_timeout_kills_group},
        {"drain_atomic_handoff", test_drain_atomic_handoff},
        {"boot_canary_rollback_and_blacklist", test_boot_canary_rollback_and_blacklist},
        {"four_leg_single_failure_exact_and_never_swaps",
         test_four_leg_single_failure_exact_and_never_swaps},
        {"handoff_second_read_identical_and_stale_temp_ignored",
         test_handoff_second_read_identical_and_stale_temp_ignored},
        {"drain_zero_loss_and_relaunch_resume", test_drain_zero_loss_and_relaunch_resume},
        {"atomic_swap_sha256_lkg_backup", test_atomic_swap_sha256_lkg_backup},
        {"lkg_snapshot_never_overwritten", test_lkg_snapshot_never_overwritten},
        {"boot_canary_pass_commits", test_boot_canary_pass_commits},
        {"boot_canary_fail_restores_lkg", test_boot_canary_fail_restores_lkg},
        {"negative_control_rollback_disabled_leaves_broken",
         test_negative_control_rollback_disabled_leaves_broken},
        {"crashing_fixture_rollback_and_valid_commit",
         test_crashing_fixture_rollback_and_valid_commit},
        {"upgrade_cli_stage_commit_and_refusals",
         test_upgrade_cli_stage_commit_and_refusals},
    };
    for (const auto& t : tests) {
        if (t.fn()) {
            ++g_passed;
            std::cout << "[PASS] " << t.name << "\n";
        }
    }
    std::cout << "self_upgrade: " << g_passed << " passed, " << g_failed << " failed\n";
    if (!emit_dir.empty()) {
        if (g_failed == 0) {
            (void)write_g09_artifact(fs::path(emit_dir));
        } else {
            std::cerr << "test_self_upgrade: not writing G09 artifact: " << g_failed
                      << " failure(s)\n";
        }
    }
    return g_failed == 0 ? 0 : 1;
}
