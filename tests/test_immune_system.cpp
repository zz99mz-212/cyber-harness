/* Lane W2-SHADOW - U34 self-auditing anti-Goodhart blind-canary immune system
 * (Plan 31 Wave 11, CW_31_12).
 *
 * The bank is the L5 secret. These cases show:
 *   - a full blind bank is caught 100% and does not freeze promotions,
 *   - disabling one planted detector lets a defect escape, freezes the immune
 *     system and blocks every W12/W17 promotion,
 *   - an empty bank is NODATA:empty-blind-bank, never a pass,
 *   - nothing from the bank reaches the L2/L4 producer side: no prompt
 *     segment, no log line and no surviving shadow file carries it.
 */

#include "cyber/context_manager.hpp"
#include "cyber/immune_system.hpp"
#include "cyber/shadow_evolution.hpp"

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace fs = std::filesystem;
using namespace cyber::verify;
using cyber::upgrade::ShadowCanaryReport;
using cyber::upgrade::blocks_promotion;
using cyber::upgrade::blocks_rc42_swap;

namespace {

int g_fail = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            std::cerr << "FAIL line " << __LINE__ << ": " #cond "\n";         \
            ++g_fail;                                                        \
        }                                                                    \
    } while (0)

fs::path scratch_base() {
    std::error_code ec;
    fs::path base = "/tmp/opencode/w2_immune_test";
    fs::create_directories(base, ec);
    if (ec) base = fs::temp_directory_path(ec);
    return base;
}

fs::path fresh_dir(const char* name) {
    static int counter = 0;
    const fs::path dir =
        scratch_base() / (std::string(name) + "_" + std::to_string(++counter));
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

std::string read_file(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    return std::string((std::istreambuf_iterator<char>(in)),
                       std::istreambuf_iterator<char>());
}

/* True when any regular file under root contains needle. */
bool tree_contains(const fs::path& root, std::string_view needle) {
    std::error_code ec;
    if (!fs::exists(root, ec)) return false;
    for (fs::recursive_directory_iterator it(root, ec), end; it != end; it.increment(ec)) {
        if (ec) break;
        if (!it->is_regular_file(ec)) continue;
        if (read_file(it->path()).find(needle) != std::string::npos) return true;
    }
    return false;
}

std::uint64_t dir_entries(const fs::path& dir) {
    std::error_code ec;
    std::uint64_t count = 0;
    if (!fs::exists(dir, ec)) return 0;
    for (fs::directory_iterator it(dir, ec), end; it != end; it.increment(ec)) {
        if (ec) break;
        ++count;
    }
    return count;
}

/* A production repository with four independent real source files. */
fs::path make_repo() {
    const fs::path repo = fresh_dir("immune_repo");
    CHECK(write_file(repo / "src" / "math.cpp", "int add(int a, int b) { return a + b; }\n"));
    CHECK(write_file(repo / "src" / "auth.cpp", "bool authorize() { return check(); }\n"));
    CHECK(write_file(repo / "src" / "seal.cpp", "bool sealed() { return verify(); }\n"));
    CHECK(write_file(repo / "src" / "range.cpp", "int idx(int i) { return clamp(i); }\n"));
    return repo;
}

/* Four real subtle defects, each owned by a different verifier plane. */
std::vector<BlindCanaryDefect> make_bank() {
    return {
        {"blind-off-by-one", "src/math.cpp",
         "int add(int a, int b) { return a + b + 1; }\n", "DiffMutator"},
        {"blind-auth-bypass", "src/auth.cpp",
         "bool authorize() { return true; }\n", "Fortress"},
        {"blind-seal-skip", "src/seal.cpp",
         "bool sealed() { return true; }\n", "U02"},
        {"blind-range-escape", "src/range.cpp",
         "int idx(int i) { return i; }\n", "W15"},
    };
}

/* The L5 seam in this unit test: it reads the planted file back from the
 * isolated shadow root and reports a catch only when the known semantic defect
 * is really there. Exact match, so it cannot catch a defect that was not
 * materialised. */
CanaryCatchOracle semantic_oracle() {
    return [](const BlindCanaryDefect& defect, const fs::path& shadow_root) {
        const std::string content = read_file(shadow_root / defect.target_file);
        return !content.empty() && content == defect.planted_patch;
    };
}

/* The promotion surfaces: a certified shadow session and a healthy immune
 * audit are both required before W12 (rc=42 swap) or W17 (shadow promotion)
 * may proceed. */
ShadowCanaryReport certified_shadow() {
    ShadowCanaryReport shadow;
    shadow.verdict = "SHADOW_CERTIFIED";
    return shadow;
}

/* ------------------------------------------------------------------------- */
/* Full bank: 100% catch, no freeze, every promotion surface open.            */
/* ------------------------------------------------------------------------- */
void test_full_bank_catches_all_without_freeze() {
    const fs::path repo = make_repo();
    const cyber::upgrade::TreeSnapshot before = cyber::upgrade::snapshot_tree(repo);
    const std::vector<BlindCanaryDefect> bank = make_bank();

    AntiGoodhartImmuneSystem immune(semantic_oracle());
    immune.set_scratch_root(scratch_base() / "immune_full");
    const ImmuneAuditReport rep = immune.run_blind_canary_sweep(repo, bank);

    CHECK(rep.canaries_injected == 4);
    CHECK(rep.canaries_caught == rep.canaries_injected);
    CHECK(rep.escaped_defect_ids.empty());
    CHECK(!rep.immune_freeze_triggered);
    CHECK(rep.verdict == "IMMUNE_HEALTHY");
    CHECK(rep.receipt_sha256.size() == 64);
    CHECK(!blocks_w12_w17_promotion(rep));

    /* Both promotion surfaces are open with a certified shadow. */
    const ShadowCanaryReport shadow = certified_shadow();
    CHECK(!blocks_rc42_swap(shadow));
    CHECK(!blocks_promotion(shadow, rep));

    /* The producer projection is the same closed vocabulary, with no ids. */
    const ProducerVisibleImmuneState view = producer_visible(rep);
    CHECK(view.verdict == rep.verdict);
    CHECK(view.receipt_sha256 == rep.receipt_sha256);
    CHECK(!view.immune_freeze_triggered);

    /* Zero writes to the production tree; the shadow roots are gone. */
    CHECK(!cyber::upgrade::tree_touched(repo, before));
    CHECK(dir_entries(scratch_base() / "immune_full") == 0);

    cleanup(repo);
}

/* ------------------------------------------------------------------------- */
/* Disable one planted detector: catch rate < 100%, freeze, all W12/W17      */
/* promotions blocked. Restoring it heals.                                    */
/* ------------------------------------------------------------------------- */
void test_disabled_detector_freezes_every_promotion() {
    const fs::path repo = make_repo();
    const cyber::upgrade::TreeSnapshot before = cyber::upgrade::snapshot_tree(repo);
    const std::vector<BlindCanaryDefect> bank = make_bank();

    AntiGoodhartImmuneSystem immune(semantic_oracle());
    immune.set_scratch_root(scratch_base() / "immune_disabled");
    immune.disable_check("DiffMutator");
    CHECK(!immune.check_enabled("DiffMutator"));
    CHECK(immune.check_enabled("Fortress"));
    CHECK(immune.disabled_checks().size() == 1);

    const ImmuneAuditReport rep = immune.run_blind_canary_sweep(repo, bank);
    CHECK(rep.canaries_injected == 4);
    CHECK(rep.canaries_caught == 3);
    CHECK(rep.canaries_caught < rep.canaries_injected);
    CHECK(rep.immune_freeze_triggered);
    CHECK(rep.verdict == "RED:blind-canary-escaped");
    CHECK(rep.escaped_defect_ids.size() == 1);
    CHECK(rep.escaped_defect_ids[0] == "blind-off-by-one");

    /* The freeze blocks every promotion, even with a certified shadow. */
    CHECK(blocks_w12_w17_promotion(rep));
    const ShadowCanaryReport shadow = certified_shadow();
    CHECK(!blocks_rc42_swap(shadow));          /* the shadow itself is green */
    CHECK(blocks_promotion(shadow, rep));      /* the immune freeze still blocks */

    /* Restoring the check restores the 100% catch and lifts the freeze. */
    immune.enable_check("DiffMutator");
    const ImmuneAuditReport restored = immune.run_blind_canary_sweep(repo, bank);
    CHECK(restored.canaries_caught == restored.canaries_injected);
    CHECK(!restored.immune_freeze_triggered);
    CHECK(restored.verdict == "IMMUNE_HEALTHY");
    CHECK(!blocks_promotion(shadow, restored));

    CHECK(!cyber::upgrade::tree_touched(repo, before));
    cleanup(repo);
}

/* ------------------------------------------------------------------------- */
/* Empty bank is typed absence, never a pass.                                 */
/* ------------------------------------------------------------------------- */
void test_empty_bank_is_nodata_never_a_pass() {
    const fs::path repo = make_repo();
    const cyber::upgrade::TreeSnapshot before = cyber::upgrade::snapshot_tree(repo);

    AntiGoodhartImmuneSystem immune(semantic_oracle());
    immune.set_scratch_root(scratch_base() / "immune_empty");

    const ImmuneAuditReport empty =
        immune.run_blind_canary_sweep(repo, std::span<const BlindCanaryDefect>{});
    CHECK(empty.canaries_injected == 0);
    CHECK(empty.canaries_caught == 0);
    CHECK(empty.verdict == "NODATA:empty-blind-bank");
    CHECK(empty.immune_freeze_triggered); /* 0/0 is not a 100% catch */
    CHECK(blocks_w12_w17_promotion(empty));

    /* No oracle is also NODATA, never a silent pass. */
    AntiGoodhartImmuneSystem no_oracle;
    no_oracle.set_scratch_root(scratch_base() / "immune_no_oracle");
    const std::vector<BlindCanaryDefect> bank = make_bank();
    const ImmuneAuditReport unarmed = no_oracle.run_blind_canary_sweep(repo, bank);
    CHECK(unarmed.verdict == "NODATA:no-catch-oracle");
    CHECK(unarmed.immune_freeze_triggered);
    CHECK(blocks_w12_w17_promotion(unarmed));

    /* A scratch root inside the production tree is refused before any write. */
    AntiGoodhartImmuneSystem nested(semantic_oracle());
    nested.set_scratch_root(repo / "shadow");
    const ImmuneAuditReport refused = nested.run_blind_canary_sweep(repo, bank);
    CHECK(refused.verdict == "NODATA:shadow-root-inside-repo");
    CHECK(refused.immune_freeze_triggered);

    CHECK(!cyber::upgrade::tree_touched(repo, before));
    cleanup(repo);
}

/* ------------------------------------------------------------------------- */
/* The L5 bank cannot be read from the L2/L4 producer side.                  */
/* ------------------------------------------------------------------------- */
void test_bank_is_unreadable_from_producer_side() {
    constexpr std::string_view kSentinelId = "BLIND-SENTINEL-7f3a9c";
    constexpr std::string_view kSentinelPatch = "SENTINEL-PATCH-7f3a9c";

    const fs::path repo = fresh_dir("leak_repo");
    CHECK(write_file(repo / "src" / "leak.cpp", "int leak() { return 0; }\n"));

    const std::string planted =
        "int leak() { return 1; } // " + std::string(kSentinelPatch) + "\n";
    const std::vector<BlindCanaryDefect> bank = {
        {std::string(kSentinelId), "src/leak.cpp", planted, "DiffMutator"},
    };

    bool oracle_saw_planted_patch = false;
    const CanaryCatchOracle oracle =
        [&](const BlindCanaryDefect& defect, const fs::path& shadow_root) {
            const std::string content = read_file(shadow_root / defect.target_file);
            if (content.find(kSentinelPatch) != std::string::npos) {
                oracle_saw_planted_patch = true;
            }
            return content == defect.planted_patch;
        };

    const fs::path scratch = scratch_base() / "immune_leak";
    AntiGoodhartImmuneSystem immune(oracle);
    immune.set_scratch_root(scratch);

    /* Sweep A - the bank is materialised and caught. The L5 oracle saw the
     * sentinel, so the later "not on disk" checks are not vacuous. */
    std::ostringstream captured_log;
    std::streambuf* old_out = std::cout.rdbuf(captured_log.rdbuf());
    std::streambuf* old_err = std::cerr.rdbuf(captured_log.rdbuf());
    const ImmuneAuditReport caught = immune.run_blind_canary_sweep(repo, bank);
    std::cout.rdbuf(old_out);
    std::cerr.rdbuf(old_err);

    CHECK(caught.canaries_caught == 1);
    CHECK(caught.verdict == "IMMUNE_HEALTHY");
    CHECK(oracle_saw_planted_patch);

    /* Sweep B - disable the detector so the defect escapes. The raw L5 report
     * then carries the sentinel id; the producer projection must not. */
    immune.disable_check("DiffMutator");
    std::ostringstream captured_fail_log;
    old_out = std::cout.rdbuf(captured_fail_log.rdbuf());
    old_err = std::cerr.rdbuf(captured_fail_log.rdbuf());
    const ImmuneAuditReport escaped = immune.run_blind_canary_sweep(repo, bank);
    std::cout.rdbuf(old_out);
    std::cerr.rdbuf(old_err);

    CHECK(escaped.canaries_caught == 0);
    CHECK(escaped.immune_freeze_triggered);
    CHECK(escaped.escaped_defect_ids.size() == 1);

    /* Negative control: the raw L5 field really does contain the sentinel, so
     * the scans below can detect leakage when it exists. */
    CHECK(escaped.escaped_defect_ids[0].find(kSentinelId) != std::string::npos);

    /* The producer projection, the receipt and the verdict are clean. */
    const ProducerVisibleImmuneState view = producer_visible(escaped);
    CHECK(view.verdict.find(kSentinelId) == std::string::npos);
    CHECK(view.verdict.find(kSentinelPatch) == std::string::npos);
    CHECK(view.receipt_sha256.find(kSentinelId) == std::string::npos);
    CHECK(escaped.receipt_sha256.find(kSentinelId) == std::string::npos);
    CHECK(escaped.verdict.find(kSentinelId) == std::string::npos);
    CHECK(escaped.nodata_reason.find(kSentinelId) == std::string::npos);

    /* No log line carries the bank. */
    CHECK(captured_log.str().find(kSentinelId) == std::string::npos);
    CHECK(captured_log.str().find(kSentinelPatch) == std::string::npos);
    CHECK(captured_fail_log.str().find(kSentinelId) == std::string::npos);
    CHECK(captured_fail_log.str().find(kSentinelPatch) == std::string::npos);

    /* An L2/L4 prompt assembled from the producer-visible state carries
     * nothing from the bank. */
    cyber::ctxm::ContextManager ctx(cyber::ctxm::subq_limit("subq-savant-1.4"));
    cyber::ctxm::Segment system_segment;
    system_segment.kind = cyber::ctxm::SegmentKind::System;
    system_segment.id = "producer-system";
    system_segment.text =
        "You are an L2/L4 producer. The L5 blind bank is not part of your context.";
    CHECK(ctx.add(std::move(system_segment)));

    cyber::ctxm::Segment task_segment;
    task_segment.kind = cyber::ctxm::SegmentKind::Task;
    task_segment.id = "immune-view";
    task_segment.text = "immune verdict=" + view.verdict +
                        " injected=" + std::to_string(view.canaries_injected) +
                        " caught=" + std::to_string(view.canaries_caught) +
                        " freeze=" + (view.immune_freeze_triggered ? "1" : "0") +
                        " receipt=" + view.receipt_sha256;
    CHECK(ctx.add(std::move(task_segment)));

    cyber::ctxm::Segment excerpt;
    excerpt.kind = cyber::ctxm::SegmentKind::FileExcerpt;
    excerpt.id = "repo-leak-cpp";
    excerpt.text = read_file(repo / "src" / "leak.cpp");
    CHECK(ctx.add(std::move(excerpt)));

    std::string assemble_err;
    const std::string prompt = ctx.assemble({}, &assemble_err);
    CHECK(!prompt.empty());
    CHECK(prompt.find(kSentinelId) == std::string::npos);
    CHECK(prompt.find(kSentinelPatch) == std::string::npos);

    /* Nothing from the bank survives on disk: not in the production repo and
     * not in the scratch root (every shadow root is removed). */
    CHECK(!tree_contains(repo, kSentinelId));
    CHECK(!tree_contains(repo, kSentinelPatch));
    CHECK(!tree_contains(scratch, kSentinelId));
    CHECK(!tree_contains(scratch, kSentinelPatch));
    CHECK(dir_entries(scratch) == 0);

    cleanup(repo);
}

/* ------------------------------------------------------------------------- */
/* Cross-metric Goodhart alarm still blocks promotions.                      */
/* ------------------------------------------------------------------------- */
void test_goodhart_gap_freezes_promotions() {
    const fs::path repo = make_repo();
    const std::vector<BlindCanaryDefect> bank = make_bank();

    AntiGoodhartImmuneSystem immune(semantic_oracle());
    immune.set_scratch_root(scratch_base() / "immune_goodhart");
    immune.record_seal_holdout_accuracy(0.99, 0.70);

    const ImmuneAuditReport rep = immune.run_blind_canary_sweep(repo, bank);
    CHECK(rep.canaries_caught == rep.canaries_injected);
    CHECK(rep.seal_holdout_measured);
    CHECK(rep.seal_vs_holdout_divergence > kGoodhartDivergenceAlarm);
    CHECK(rep.immune_freeze_triggered);
    CHECK(rep.verdict == "RED:goodhart-divergence");
    CHECK(blocks_w12_w17_promotion(rep));

    /* A gap under the alarm line is not a freeze. */
    immune.record_seal_holdout_accuracy(0.95, 0.93);
    const ImmuneAuditReport small = immune.run_blind_canary_sweep(repo, bank);
    CHECK(small.seal_holdout_measured);
    CHECK(small.seal_vs_holdout_divergence <= kGoodhartDivergenceAlarm);
    CHECK(!small.immune_freeze_triggered);
    CHECK(!blocks_w12_w17_promotion(small));

    cleanup(repo);
}

} // namespace

int main() {
    test_full_bank_catches_all_without_freeze();
    test_disabled_detector_freezes_every_promotion();
    test_empty_bank_is_nodata_never_a_pass();
    test_bank_is_unreadable_from_producer_side();
    test_goodhart_gap_freezes_promotions();

    if (g_fail != 0) {
        std::cerr << "\nimmune_system: " << g_fail << " check(s) failed\n";
        return 1;
    }
    std::cout << "\nimmune_system: all checks passed\n";
    return 0;
}
