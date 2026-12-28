#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/long_horizon_ledger.hpp"
#include "scratch_root.hpp"

#include <cassert>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace {

constexpr std::string_view kExpectedManifestSha256 =
    "f1252c3409807c3b7bf13aefe4be1d16f1bc9ced490f71b1c24f095579d56963";

using cyber::horizon::CompactionPolicy;
using cyber::horizon::CompactionResult;
using cyber::horizon::DriftObservation;
using cyber::horizon::DriftPolicy;
using cyber::horizon::DriftSnapshot;
using cyber::horizon::CarryoverPack;
using cyber::horizon::EpochCheckpoint;
using cyber::horizon::LongHorizonLedger;

int g_passed = 0;
int g_failed = 0;

void check(bool cond, const char* name) {
    if (cond) {
        ++g_passed;
    } else {
        ++g_failed;
        std::fprintf(stderr, "FAIL: %s\n", name);
    }
}

bool contains(const std::string& haystack, const std::string& needle) {
    return haystack.find(needle) != std::string::npos;
}

std::string flip_hex_char(std::string hex) {
    if (hex.empty()) {
        return "0";
    }
    hex[0] = (hex[0] == 'a') ? 'b' : 'a';
    return hex;
}

// Replace first occurrence of needle in s.
bool replace_once(std::string& s, const std::string& needle, const std::string& repl) {
    const std::size_t pos = s.find(needle);
    if (pos == std::string::npos) {
        return false;
    }
    s.replace(pos, needle.size(), repl);
    return true;
}

void test_json_abi_match() {
    check(cyber::json::cyber_json_value_layout_digest() ==
              cyber::json::value_layout_digest(),
          "json_lite ABI layout digest matches libcyber_harness.so");
}

void test_50_epoch_chain_and_tamper_rejection() {
    LongHorizonLedger ledger;
    std::string err;

    for (int i = 0; i < 50; ++i) {
        EpochCheckpoint ep;
        ep.epoch_id = "ep-" + std::to_string(i);
        ep.branch_id = "main";
        ep.kv_prefix_hash = "kv-" + std::to_string(i);
        ep.verified_invariants.push_back("inv-" + std::to_string(i));
        if (i % 5 == 0) {
            ep.falsified_dead_ends.push_back("dead-" + std::to_string(i));
        }
        ep.open_obligations.push_back("obl-" + std::to_string(i));
        ep.active_hypotheses.push_back("hyp-" + std::to_string(i));
        ep.tokens_spent = static_cast<uint64_t>(10 + i);
        ep.tokens_budget = 1000;
        check(ledger.commit_epoch(std::move(ep), &err), "commit 50-epoch chain");
    }

    check(ledger.epochs().size() == 50, "ledger holds 50 epochs");
    check(ledger.epochs().front().parent_sha256 == "GENESIS", "root parent is GENESIS");
    check(ledger.epochs().back().epoch_index == 49, "tip epoch_index is 49");
    check(ledger.verify_chain(&err), "50-epoch chain verifies cleanly");

    const std::string base_jsonl = ledger.to_jsonl();

    // Tamper 1: verified_invariants
    {
        std::string tampered = base_jsonl;
        check(replace_once(tampered, "\"inv-12\"", "\"inv-12-tampered\""),
              "tamper setup verified_invariants");
        LongHorizonLedger loaded;
        std::string lerr;
        check(!loaded.load_jsonl(tampered, &lerr),
              "single-field tamper on verified_invariants rejected");
        check(contains(lerr, "NODATA:horizon-receipt-mismatch"),
              "verified_invariants tamper reports receipt mismatch");
        check(loaded.epochs().empty(), "failed load leaves ledger untouched");
    }

    // Tamper 2: tokens_spent
    {
        std::string tampered = base_jsonl;
        check(replace_once(tampered, "\"tokens_spent\":25", "\"tokens_spent\":26"),
              "tamper setup tokens_spent");
        LongHorizonLedger loaded;
        std::string lerr;
        check(!loaded.load_jsonl(tampered, &lerr),
              "single-field tamper on tokens_spent rejected");
        check(contains(lerr, "NODATA:horizon-receipt-mismatch"),
              "tokens_spent tamper reports receipt mismatch");
    }

    // Tamper 3: parent_sha256
    {
        std::string tampered = base_jsonl;
        const std::string target_parent = ledger.epochs()[10].parent_sha256;
        check(replace_once(tampered,
                           "\"parent_sha256\":\"" + target_parent + "\"",
                           "\"parent_sha256\":\"" + flip_hex_char(target_parent) + "\""),
              "tamper setup parent_sha256");
        LongHorizonLedger loaded;
        std::string lerr;
        check(!loaded.load_jsonl(tampered, &lerr),
              "single-field tamper on parent_sha256 rejected");
        check(contains(lerr, "NODATA:horizon-parent-mismatch"),
              "parent_sha256 tamper reports parent mismatch");
    }

    // Tamper 4: receipt_sha256
    {
        std::string tampered = base_jsonl;
        const std::string target_sha = ledger.epochs()[49].receipt_sha256;
        check(replace_once(tampered,
                           "\"receipt_sha256\":\"" + target_sha + "\"",
                           "\"receipt_sha256\":\"" + flip_hex_char(target_sha) + "\""),
              "tamper setup receipt_sha256");
        LongHorizonLedger loaded;
        std::string lerr;
        check(!loaded.load_jsonl(tampered, &lerr),
              "single-field tamper on receipt_sha256 rejected");
        check(contains(lerr, "NODATA:horizon-receipt-mismatch"),
              "receipt_sha256 tamper reports receipt mismatch");
    }

    // Direct in-memory tamper check via const_cast (mirroring on-disk corruption)
    {
        LongHorizonLedger copy = ledger;
        auto& mut_epochs = const_cast<std::vector<EpochCheckpoint>&>(copy.epochs());
        mut_epochs[7].tokens_spent += 1;
        std::string verr;
        check(!copy.verify_chain(&verr), "verify_chain detects in-memory tokens_spent tamper");

        copy = ledger;
        auto& mut_epochs2 = const_cast<std::vector<EpochCheckpoint>&>(copy.epochs());
        mut_epochs2[7].verified_invariants[0] = "forged";
        check(!copy.verify_chain(&verr),
              "verify_chain detects in-memory verified_invariants tamper");

        copy = ledger;
        auto& mut_epochs3 = const_cast<std::vector<EpochCheckpoint>&>(copy.epochs());
        mut_epochs3[7].parent_sha256 = flip_hex_char(mut_epochs3[7].parent_sha256);
        check(!copy.verify_chain(&verr),
              "verify_chain detects in-memory parent_sha256 tamper");

        copy = ledger;
        auto& mut_epochs4 = const_cast<std::vector<EpochCheckpoint>&>(copy.epochs());
        mut_epochs4[7].receipt_sha256 = flip_hex_char(mut_epochs4[7].receipt_sha256);
        check(!copy.verify_chain(&verr),
              "verify_chain detects in-memory receipt_sha256 tamper");
    }
}

void test_fork_merge_and_hypothesis_isolation() {
    LongHorizonLedger ledger;
    std::string err;

    EpochCheckpoint root;
    root.epoch_id = "m-0";
    root.branch_id = "main";
    root.kv_prefix_hash = "kv-root";
    root.verified_invariants = {"shared-inv"};
    root.falsified_dead_ends = {"shared-dead"};
    root.open_obligations = {"main-obl"};
    root.active_hypotheses = {"main-hyp"};
    check(ledger.commit_epoch(root, &err), "commit main root");

    check(ledger.fork_branch("m-0", "exp", &err), "fork branch exp from m-0");
    check(!ledger.fork_branch("m-0", "exp", &err), "duplicate branch fork rejected");
    check(!ledger.fork_branch("nonexistent", "bad", &err), "fork from missing epoch rejected");

    EpochCheckpoint exp1;
    exp1.epoch_id = "e-1";
    exp1.branch_id = "exp";
    exp1.kv_prefix_hash = "kv-exp-1";
    exp1.verified_invariants = {"shared-inv", "exp-verified-inv"};
    exp1.falsified_dead_ends = {"shared-dead", "exp-dead-end"};
    exp1.open_obligations = {"exp-only-obl"};
    exp1.active_hypotheses = {"UNVERIFIED-LEAK-PROBE"};
    check(ledger.commit_epoch(exp1, &err), "commit exp-1");

    EpochCheckpoint exp2;
    exp2.epoch_id = "e-2";
    exp2.branch_id = "exp";
    exp2.kv_prefix_hash = "kv-exp-2";
    exp2.verified_invariants = {"exp-verified-inv-2"};
    exp2.active_hypotheses = {"UNVERIFIED-LEAK-PROBE-2"};
    check(ledger.commit_epoch(exp2, &err), "commit exp-2");

    check(ledger.merge_verified_branch("exp", "main", 500, &err),
          "merge verified facts from exp into main");
    check(ledger.verify_chain(&err), "chain verifies after fork+merge");

    const auto tip = ledger.branch_tip("main");
    check(tip.has_value(), "main tip exists after merge");
    if (tip.has_value()) {
        auto count_occurrences = [](const std::vector<std::string>& v,
                                    const std::string& target) {
            int n = 0;
            for (const auto& s : v) {
                if (s == target) ++n;
            }
            return n;
        };

        check(count_occurrences(tip->verified_invariants, "shared-inv") == 1,
              "shared invariant deduplicated");
        check(count_occurrences(tip->verified_invariants, "exp-verified-inv") == 1,
              "exp-verified-inv promoted");
        check(count_occurrences(tip->verified_invariants, "exp-verified-inv-2") == 1,
              "exp-verified-inv-2 promoted across epochs");
        check(count_occurrences(tip->falsified_dead_ends, "shared-dead") == 1,
              "shared dead end deduplicated");
        check(count_occurrences(tip->falsified_dead_ends, "exp-dead-end") == 1,
              "exp-dead-end promoted");
        check(count_occurrences(tip->active_hypotheses, "UNVERIFIED-LEAK-PROBE") == 0,
              "unverified hypothesis 1 NOT leaked into main");
        check(count_occurrences(tip->active_hypotheses, "UNVERIFIED-LEAK-PROBE-2") == 0,
              "unverified hypothesis 2 NOT leaked into main");
        check(count_occurrences(tip->active_hypotheses, "main-hyp") == 1,
              "main active hypothesis preserved");
        check(count_occurrences(tip->open_obligations, "exp-only-obl") == 0,
              "exp open obligation NOT leaked into main");
        check(tip->tokens_budget == 500, "merge tokens budget recorded");
    }

    const CarryoverPack pack = ledger.compile_epoch_carryover("main", 4096);
    check(contains(pack.text, "exp-verified-inv"), "carryover includes promoted invariant");
    check(contains(pack.text, "exp-dead-end"), "carryover includes promoted dead end");
    check(!contains(pack.text, "UNVERIFIED-LEAK-PROBE"),
          "carryover does not contain leaked hypothesis");
}

void test_prune_rejects_further_commits() {
    LongHorizonLedger ledger;
    std::string err;

    EpochCheckpoint ep;
    ep.epoch_id = "p-0";
    ep.branch_id = "dead-branch";
    ep.verified_invariants = {"inv-p0"};
    check(ledger.commit_epoch(ep, &err), "commit dead-branch root");

    check(ledger.prune_falsified_branch("dead-branch", "contradicted invariant", &err),
          "prune dead-branch");
    check(ledger.is_branch_pruned("dead-branch"), "branch reports pruned");
    check(!ledger.prune_falsified_branch("dead-branch", "again", &err),
          "double prune rejected");
    check(ledger.verify_chain(&err), "chain verifies after prune tombstone");

    EpochCheckpoint after;
    after.epoch_id = "p-1";
    after.branch_id = "dead-branch";
    check(!ledger.commit_epoch(after, &err), "commit to pruned branch rejected");
    check(contains(err, "NODATA:horizon-branch-pruned"),
          "pruned branch commit error code");

    EpochCheckpoint other;
    other.epoch_id = "live-0";
    other.branch_id = "live";
    check(ledger.commit_epoch(other, &err), "commit live branch");
    check(!ledger.merge_verified_branch("dead-branch", "live", 100, &err),
          "merge from pruned branch rejected");
}

void test_anti_amnesia_carryover_priority() {
    LongHorizonLedger ledger;
    std::string err;

    EpochCheckpoint ep;
    ep.epoch_id = "aa-0";
    ep.branch_id = "main";
    ep.verified_invariants = {"INV-MUST-KEEP-ALPHA", "INV-MUST-KEEP-BETA"};
    ep.falsified_dead_ends = {"DEAD-END-DO-NOT-RETRY"};
    ep.open_obligations = {"OBL-FOLLOW-UP-TASK"};
    ep.active_hypotheses = {"HYP-EXPENDABLE-NOISE-1", "HYP-EXPENDABLE-NOISE-2"};
    check(ledger.commit_epoch(ep, &err), "commit anti-amnesia epoch");

    // Full budget: preserves everything
    const CarryoverPack full = ledger.compile_epoch_carryover("main", 4096);
    check(full.all_invariants_preserved, "full pack preserves all invariants");
    check(full.all_dead_ends_preserved, "full pack preserves all dead ends");
    check(!full.over_budget_truncated, "full pack not truncated");
    check(full.invariants_kept == 2 && full.invariants_total == 2, "full invariants count");
    check(full.dead_ends_kept == 1 && full.dead_ends_total == 1, "full dead_ends count");
    check(full.obligations_kept == 1 && full.hypotheses_kept == 2, "full lower tiers count");
    check(full.text.find("INV-MUST-KEEP-ALPHA") < full.text.find("DEAD-END-DO-NOT-RETRY"),
          "invariants appear before dead ends");
    check(full.text.find("DEAD-END-DO-NOT-RETRY") < full.text.find("OBL-FOLLOW-UP-TASK"),
          "dead ends appear before obligations");
    check(full.text.find("OBL-FOLLOW-UP-TASK") < full.text.find("HYP-EXPENDABLE-NOISE-1"),
          "obligations appear before hypotheses");

    // Tight budget: fits all invariants + dead ends, drops hypotheses (and obligations)
    const std::size_t inv_dead_only_len =
        std::string("[VERIFIED_INVARIANTS]\n- INV-MUST-KEEP-ALPHA\n- INV-MUST-KEEP-BETA\n"
                    "[FALSIFIED_DEAD_ENDS]\n- DEAD-END-DO-NOT-RETRY\n")
            .size();
    const CarryoverPack tight = ledger.compile_epoch_carryover("main", inv_dead_only_len);
    check(tight.text.size() <= inv_dead_only_len, "tight pack respects max_chars");
    check(tight.all_invariants_preserved, "tight pack preserves ALL invariants");
    check(tight.all_dead_ends_preserved, "tight pack preserves ALL dead ends");
    check(tight.over_budget_truncated, "tight pack reports truncation");
    check(tight.obligations_kept == 0, "tight pack drops obligations before invariants/dead ends");
    check(tight.hypotheses_kept == 0, "tight pack drops hypotheses before invariants/dead ends");
    check(!contains(tight.text, "HYP-EXPENDABLE-NOISE"), "hypotheses absent from tight pack");

    // Ultra-tight budget: cannot fit all invariants -> MUST report false (never silent drop!)
    const CarryoverPack tiny = ledger.compile_epoch_carryover("main", 50);
    check(tiny.text.size() <= 50, "tiny pack respects max_chars");
    check(!tiny.all_invariants_preserved, "tiny pack honestly reports missing invariants");
    check(!tiny.all_dead_ends_preserved, "tiny pack honestly reports missing dead ends");
    check(tiny.over_budget_truncated, "tiny pack reports over_budget_truncated");
    check(tiny.obligations_kept == 0 && tiny.hypotheses_kept == 0,
          "tiny pack never emits lower tiers when higher tier overflows");
}

void test_budget_exhaustion_and_validation() {
    LongHorizonLedger ledger;
    std::string err;

    EpochCheckpoint empty_id;
    empty_id.branch_id = "main";
    check(!ledger.commit_epoch(empty_id, &err), "empty epoch_id rejected");

    EpochCheckpoint empty_br;
    empty_br.epoch_id = "e0";
    check(!ledger.commit_epoch(empty_br, &err), "empty branch_id rejected");

    EpochCheckpoint over;
    over.epoch_id = "over-0";
    over.branch_id = "main";
    over.tokens_budget = 100;
    over.tokens_spent = 101;
    check(!ledger.commit_epoch(over, &err), "budget exhaustion rejected");
    check(err == "NODATA:horizon-budget-exhausted",
          "budget exhaustion exact error string");

    EpochCheckpoint ok;
    ok.epoch_id = "ok-0";
    ok.branch_id = "main";
    ok.tokens_budget = 100;
    ok.tokens_spent = 100;
    check(ledger.commit_epoch(ok, &err), "exact budget spend accepted");

    EpochCheckpoint dup;
    dup.epoch_id = "ok-0";
    dup.branch_id = "main";
    check(!ledger.commit_epoch(dup, &err), "duplicate epoch_id rejected");

    EpochCheckpoint bad_parent;
    bad_parent.epoch_id = "bad-p";
    bad_parent.branch_id = "main";
    bad_parent.parent_sha256 = "deadbeef";
    check(!ledger.commit_epoch(bad_parent, &err), "mismatched parent rejected");
    check(err == "NODATA:horizon-parent-mismatch",
          "mismatched parent exact error string");
}

void test_jsonl_roundtrip_and_file_io() {
    LongHorizonLedger ledger;
    std::string err;

    EpochCheckpoint e0;
    e0.epoch_id = "rt-0";
    e0.branch_id = "main";
    e0.kv_prefix_hash = "kv-0";
    e0.verified_invariants = {"quote \"here\"", "newline\nhere", "backslash\\here"};
    e0.falsified_dead_ends = {"dead-0"};
    e0.tokens_spent = 1234567890123456789ULL;
    e0.tokens_budget = 2000000000000000000ULL;
    check(ledger.commit_epoch(e0, &err), "commit escaping & large uint64 epoch");

    const std::string jsonl = ledger.to_jsonl();
    LongHorizonLedger loaded_str;
    check(loaded_str.load_jsonl(jsonl, &err), "load_jsonl round-trip");
    check(loaded_str.epochs().size() == 1, "round-trip epoch count");
    check(loaded_str.epochs()[0].tokens_spent == 1234567890123456789ULL,
          "uint64 tokens_spent round-trips losslessly");
    check(loaded_str.epochs()[0].verified_invariants == e0.verified_invariants,
          "escaped strings round-trip losslessly");
    check(loaded_str.to_jsonl() == jsonl, "canonical JSONL round-trip identical");

    // Malformed JSON rejected
    LongHorizonLedger bad;
    check(!bad.load_jsonl("{not valid json}\n", &err), "malformed JSONL rejected");
    check(contains(err, "NODATA:horizon-malformed-jsonl"),
          "malformed JSONL error prefix");

    // File round-trip inside per-process scratch directory
    test_support::ScratchRoot scratch;
    const std::filesystem::path tmp_path = scratch / "roundtrip.jsonl";
    std::filesystem::create_directories(tmp_path.parent_path());
    check(ledger.save_jsonl(tmp_path.string(), &err), "save_jsonl succeeded");

    LongHorizonLedger loaded_file;
    check(loaded_file.load_jsonl_file(tmp_path.string(), &err), "load_jsonl_file succeeded");
    check(loaded_file.verify_chain(&err), "loaded file chain verifies");
    check(loaded_file.to_jsonl() == jsonl, "file round-trip matches string round-trip");

    // Tamper file on disk and confirm load fails closed
    {
        std::string disk_data = jsonl;
        check(replace_once(disk_data, "dead-0", "dead-9"), "prepare tampered disk file");
        std::ofstream ofs(tmp_path, std::ios::binary | std::ios::trunc);
        ofs << disk_data;
    }
    LongHorizonLedger loaded_bad_file;
    check(!loaded_bad_file.load_jsonl_file(tmp_path.string(), &err),
          "tampered JSONL file load rejected");

    std::error_code ec;
    std::filesystem::remove(tmp_path, ec);
}

void test_drift_no_drift() {
    LongHorizonLedger ledger;
    DriftPolicy policy;
    policy.enabled = true;
    for (int i = 0; i < 12; ++i) {
        DriftObservation obs;
        obs.epoch_index = static_cast<uint64_t>(i);
        obs.branch_id = "main";
        obs.accuracy = 0.90 + (i % 2 == 0 ? 0.01 : 0.0);
        obs.kl_divergence = 0.05;
        obs.entropy = 2.0;
        obs.contradiction_rate = 0.02;
        std::string err;
        check(ledger.record_drift_observation(std::move(obs), &err),
              "record drift observation");
    }
    const DriftSnapshot snap = ledger.detect_drift(policy);
    check(snap.status == "OK:no-drift", "stable telemetry yields OK:no-drift");
    check(!snap.alert, "stable telemetry does not alert");
    check(snap.evaluated_families == 4, "all four drift families evaluated");
    check(snap.observations_considered == 12, "drift snapshot counts observations");
    check(snap.accuracy_samples >= policy.min_samples, "accuracy sample count");
    check(snap.accuracy_alert == false && snap.kl_divergence_alert == false &&
              snap.entropy_alert == false && snap.contradiction_rate_alert == false,
          "no family alerts on stable stream");
    check(snap.tripped_metrics.empty(), "no tripped metrics on stable stream");
}

void test_drift_forced_detected() {
    LongHorizonLedger ledger;
    DriftPolicy policy;
    policy.enabled = true;
    policy.baseline_samples = 4;
    policy.window_samples = 4;
    policy.min_samples = 2;
    for (int i = 0; i < 8; ++i) {
        DriftObservation obs;
        obs.epoch_index = static_cast<uint64_t>(i);
        obs.branch_id = "main";
        if (i < 4) {
            obs.accuracy = 0.92;
            obs.kl_divergence = 0.04;
            obs.entropy = 2.20;
            obs.contradiction_rate = 0.02;
        } else {
            obs.accuracy = 0.55;
            obs.kl_divergence = 0.70;
            obs.entropy = 0.80;
            obs.contradiction_rate = 0.45;
        }
        std::string err;
        check(ledger.record_drift_observation(std::move(obs), &err),
              "record drift observation for forced drift");
    }
    const DriftSnapshot snap = ledger.detect_drift(policy);
    check(snap.status == "RED:drift-detected", "forced drift yields RED:drift-detected");
    check(snap.alert, "forced drift sets alert flag");
    check(snap.evaluated_families == 4, "forced drift evaluates four families");
    check(snap.accuracy_alert && snap.kl_divergence_alert && snap.entropy_alert &&
              snap.contradiction_rate_alert,
          "all four families trip on forced drift");
    check(snap.tripped_metrics.size() == 4, "four tripped metric names recorded");
    check(snap.baseline_accuracy.has_value() && snap.window_accuracy.has_value(),
          "forced drift exposes baseline and window accuracy");
    if (snap.baseline_accuracy.has_value() && snap.window_accuracy.has_value()) {
        check(std::abs(*snap.baseline_accuracy - 0.92) < 1e-12,
              "baseline accuracy mean exact");
        check(std::abs(*snap.window_accuracy - 0.55) < 1e-12,
              "window accuracy mean exact");
    }

    // Non-finite telemetry must be ignored by the finite guard.
    LongHorizonLedger guarded;
    for (int i = 0; i < 8; ++i) {
        DriftObservation obs;
        obs.epoch_index = static_cast<uint64_t>(i);
        obs.branch_id = "main";
        obs.accuracy = (i < 4) ? 0.9 : std::numeric_limits<double>::quiet_NaN();
        obs.kl_divergence = (i < 4) ? 0.05 : 0.70;
        obs.entropy = 2.0;
        obs.contradiction_rate = (i < 4) ? 0.02 : 0.30;
        std::string err;
        check(guarded.record_drift_observation(std::move(obs), &err),
              "record guarded drift observation");
    }
    const DriftSnapshot guarded_snap = guarded.detect_drift(policy);
    check(guarded_snap.status == "RED:drift-detected",
          "non-finite accuracy ignored, other families still trip");
    check(!guarded_snap.accuracy_alert, "NaN accuracy window produces no accuracy alert");
    check(guarded_snap.kl_divergence_alert && guarded_snap.contradiction_rate_alert,
          "finite KL/contradiction families alert under NaN guard");
}

void test_drift_sparse_nodata() {
    DriftPolicy policy;
    policy.enabled = true;

    LongHorizonLedger empty;
    DriftSnapshot snap = empty.detect_drift(policy);
    check(snap.status == "NODATA:no-drift-telemetry",
          "empty telemetry yields typed NODATA:no-drift-telemetry");
    check(!snap.alert, "empty telemetry does not alert");
    check(snap.evaluated_families == 0, "empty telemetry evaluates zero families");

    LongHorizonLedger sparse;
    for (int i = 0; i < 2; ++i) {
        DriftObservation obs;
        obs.epoch_index = static_cast<uint64_t>(i);
        obs.branch_id = "main";
        obs.accuracy = 0.9;
        std::string err;
        check(sparse.record_drift_observation(std::move(obs), &err),
              "record sparse observation");
    }
    snap = sparse.detect_drift(policy);
    check(snap.status == "NODATA:no-drift-telemetry",
          "too few observations yields typed NODATA:no-drift-telemetry");
    check(!snap.alert, "sparse telemetry does not alert");

    LongHorizonLedger missing_metrics;
    for (int i = 0; i < 8; ++i) {
        DriftObservation obs;
        obs.epoch_index = static_cast<uint64_t>(i);
        obs.branch_id = "main";
        obs.accuracy = (i < 4) ? std::nan("") : std::numeric_limits<double>::infinity();
        std::string err;
        check(missing_metrics.record_drift_observation(std::move(obs), &err),
              "record missing-metadata observation");
    }
    snap = missing_metrics.detect_drift(policy);
    check(snap.status == "NODATA:no-drift-telemetry",
          "all-non-finite metrics yield typed NODATA:no-drift-telemetry");
    check(snap.evaluated_families == 0, "non-finite metrics evaluate zero families");

    DriftPolicy bad_policy;
    bad_policy.enabled = true;
    bad_policy.min_samples = 0;
    const DriftSnapshot bad = missing_metrics.detect_drift(bad_policy);
    check(bad.status == "NODATA:horizon-invalid-drift-policy",
          "invalid drift policy rejected with typed NODATA");
    check(!bad.alert, "invalid drift policy never alerts");
}

LongHorizonLedger build_fixture_chain(uint64_t count, std::string* err) {
    LongHorizonLedger ledger;
    for (uint64_t i = 0; i < count; ++i) {
        EpochCheckpoint ep;
        ep.epoch_id = "ep-" + std::to_string(i);
        ep.branch_id = "main";
        ep.kv_prefix_hash = "kv-" + std::to_string(i);
        ep.verified_invariants.push_back("inv-" + std::to_string(i));
        if (i % 5 == 0) {
            ep.falsified_dead_ends.push_back("dead-" + std::to_string(i));
        }
        if (i + 1 == count) {
            ep.open_obligations.push_back("obligation-tip");
            ep.active_hypotheses.push_back("hypothesis-tip");
        }
        ep.tokens_spent = 10 + i;
        ep.tokens_budget = 1000;
        if (!ledger.commit_epoch(std::move(ep), err)) {
            break;
        }
    }
    return ledger;
}

void test_compaction_preserves_chain_and_replay() {
    std::string err;
    LongHorizonLedger original = build_fixture_chain(50, &err);
    check(original.verify_chain(&err), "original fixture chain verifies");
    const std::string json_before = original.to_jsonl();
    const std::string pre_tip = original.epochs().back().receipt_sha256;
    const std::string pre_genesis = original.epochs().front().receipt_sha256;
    const std::string pre_epoch46_id = original.epochs()[46].epoch_id;

    CompactionPolicy off;
    LongHorizonLedger untouched = original;
    CompactionResult off_res;
    check(untouched.compact(off, &err), "disabled compaction policy succeeds");
    off_res = untouched.last_compaction_result();
    check(!off_res.compacted && off_res.status == "OK:no-op",
          "disabled compaction policy is strict no-op");
    check(untouched.to_jsonl() == json_before,
          "disabled compaction leaves chain byte-identical");

    CompactionPolicy policy;
    policy.enabled = true;
    policy.keep_recent_epochs = 4;
    policy.preserve_invariants = true;
    policy.preserve_dead_ends = true;
    policy.preserve_checkpoint_anchors = true;

    LongHorizonLedger compacted = original;
    check(compacted.compact(policy, &err), "compaction succeeds on verified chain");
    const CompactionResult& res = compacted.last_compaction_result();
    check(res.compacted && res.status == "OK:compacted", "compaction result reports compacted");
    check(res.epochs_before == 50, "compaction reports 50 epochs before");
    check(res.epochs_after == 5, "compaction retains anchor + 4 recent epochs");
    check(compacted.epochs().size() == 5, "compacted epoch count is 5");
    check(res.branches_compacted == 1, "compaction reports one branch");
    check(res.pre_compaction_tip_sha256 == pre_tip,
          "compaction result anchors pre-compaction tip hash");
    check(res.post_compaction_tip_sha256 == compacted.epochs().back().receipt_sha256,
          "compaction result anchors post-compaction tip hash");
    check(res.invariants_preserved == 46, "46 dropped invariants accounted as preserved");
    check(res.dead_ends_preserved == 10, "10 dropped dead ends accounted as preserved");
    check(compacted.verify_chain(&err), "compacted chain verifies");
    check(compacted.epochs().front().verified_invariants.size() >= 4,
          "anchor epoch carries compaction anchor invariants");
    check(compacted.epochs().front().receipt_sha256.size() == 64u,
          "anchor epoch is sealed");
    bool has_tip_anchor = false;
    bool has_genesis_anchor = false;
    bool has_count_anchor = false;
    for (const auto& inv : compacted.epochs().front().verified_invariants) {
        if (inv == "compaction:pre_tip_sha256=" + pre_tip) has_tip_anchor = true;
        if (inv == "compaction:pre_genesis_sha256=" + pre_genesis) has_genesis_anchor = true;
        if (inv == "compaction:pre_epoch_count=50") has_count_anchor = true;
    }
    check(has_tip_anchor, "anchor preserves pre-compaction tip sha256");
    check(has_genesis_anchor, "anchor preserves pre-compaction genesis sha256");
    check(has_count_anchor, "anchor preserves pre-compaction epoch count");
    check(compacted.epochs()[1].epoch_id == pre_epoch46_id,
          "recent checkpoint epoch id is retained");

    const CarryoverPack pack = compacted.compile_epoch_carryover("main", 100000);
    check(pack.all_invariants_preserved, "compacted branch preserves every invariant");
    check(pack.all_dead_ends_preserved, "compacted branch preserves every dead end");
    check(contains(pack.text, "inv-0") && contains(pack.text, "inv-49"),
          "carryover spans dropped prefix and recent suffix invariants");
    check(contains(pack.text, "dead-0") && contains(pack.text, "dead-45"),
          "carryover spans dropped and recent dead ends");
    check(contains(pack.text, "obligation-tip"), "tip obligation preserved after compaction");
    check(contains(pack.text, "hypothesis-tip"), "tip hypothesis preserved after compaction");

    const std::string compacted_jsonl = compacted.to_jsonl();
    LongHorizonLedger roundtrip;
    check(roundtrip.load_jsonl(compacted_jsonl, &err), "compacted JSONL reloads");
    check(roundtrip.verify_chain(&err), "reloaded compacted chain verifies");
    check(roundtrip.to_jsonl() == compacted_jsonl,
          "compacted JSONL replay hash/bytes identical after reload");
    check(roundtrip.epochs().back().receipt_sha256 ==
              compacted.epochs().back().receipt_sha256,
          "reloaded compacted tip hash identical");

    // Deterministic replay from the same 50-epoch input.
    LongHorizonLedger replayed = build_fixture_chain(50, &err);
    check(replayed.compact(policy, &err), "replay compaction succeeds");
    check(replayed.to_jsonl() == compacted_jsonl,
          "compaction replay is byte-deterministic");
    check(replayed.epochs().back().receipt_sha256 ==
              compacted.epochs().back().receipt_sha256,
          "compaction replay tip hash deterministic");

    // Re-compaction with the same policy is idempotent.
    check(compacted.compact(policy, &err), "second compaction is a safe no-op");
    const CompactionResult& res2 = compacted.last_compaction_result();
    check(!res2.compacted && res2.status == "OK:no-op",
          "idempotent compaction reports no-op");
    check(compacted.to_jsonl() == compacted_jsonl,
          "idempotent compaction leaves chain byte-identical");
}

void test_compaction_tamper_rejected() {
    std::string err;
    LongHorizonLedger original = build_fixture_chain(20, &err);
    CompactionPolicy policy;
    policy.enabled = true;
    policy.keep_recent_epochs = 3;
    check(original.compact(policy, &err), "baseline compaction succeeds");

    LongHorizonLedger tampered = original;
    auto& mut_epochs = const_cast<std::vector<EpochCheckpoint>&>(tampered.epochs());
    check(!mut_epochs.empty() && !mut_epochs.front().verified_invariants.empty(),
          "tampered setup has anchor invariants");
    mut_epochs.front().verified_invariants[0] += "-tampered";
    check(!tampered.verify_chain(&err), "in-memory anchor tamper fails verify_chain");
    CompactionPolicy stricter;
    stricter.enabled = true;
    stricter.keep_recent_epochs = 1;
    check(!tampered.compact(stricter, &err),
          "compaction rejects tampered in-memory chain");
    check(tampered.last_compaction_result().status == "RED:compaction-tamper",
          "tampered compaction reports RED:compaction-tamper");

    std::string compacted_jsonl = original.to_jsonl();
    LongHorizonLedger loader;
    check(loader.load_jsonl(compacted_jsonl, &err), "clean compacted JSONL loads");
    const std::string tip = original.epochs().back().receipt_sha256;
    check(replace_once(compacted_jsonl,
                       "\"receipt_sha256\":\"" + tip + "\"",
                       "\"receipt_sha256\":\"" + flip_hex_char(tip) + "\""),
          "prepare sealed tip tamper on compacted JSONL");
    LongHorizonLedger bad_loaded;
    check(!bad_loaded.load_jsonl(compacted_jsonl, &err),
          "tampered compacted JSONL load rejected");
    check(contains(err, "NODATA:horizon-receipt-mismatch"),
          "tampered compacted JSONL reports receipt mismatch");
}

void test_policy_hooks_noop_default_and_enabled() {
    std::string err;

    // Default policies are strict no-ops on append/checkpoint.
    LongHorizonLedger default_ledger;
    for (int i = 0; i < 6; ++i) {
        EpochCheckpoint ep;
        ep.epoch_id = "dp-" + std::to_string(i);
        ep.branch_id = "main";
        ep.verified_invariants.push_back("dp-inv-" + std::to_string(i));
        check(default_ledger.checkpoint(std::move(ep), &err),
              "default checkpoint policy no-op succeeds");
    }
    check(default_ledger.epochs().size() == 6,
          "default disabled compaction retains every epoch");
    check(default_ledger.last_drift_snapshot().status == "NODATA:no-drift-telemetry",
          "default disabled drift policy stays NODATA");
    check(!default_ledger.last_drift_snapshot().alert,
          "default disabled drift policy never alerts");
    check(default_ledger.verify_chain(&err), "default policy ledger verifies");

    // Enabled drift policy refreshes the snapshot on commit/checkpoint.
    LongHorizonLedger drift_ledger;
    DriftPolicy dp;
    dp.enabled = true;
    dp.baseline_samples = 2;
    dp.window_samples = 2;
    dp.min_samples = 2;
    drift_ledger.set_drift_policy(dp);
    for (int i = 0; i < 4; ++i) {
        DriftObservation obs;
        obs.epoch_index = static_cast<uint64_t>(i);
        obs.branch_id = "main";
        obs.accuracy = (i < 2) ? 0.95 : 0.40;
        obs.contradiction_rate = (i < 2) ? 0.01 : 0.60;
        check(drift_ledger.record_drift_observation(std::move(obs), &err),
              "record policy-hook drift observation");
    }
    EpochCheckpoint dep;
    dep.epoch_id = "drift-hook-0";
    dep.branch_id = "main";
    check(drift_ledger.commit_epoch(std::move(dep), &err),
          "commit triggers drift policy evaluation");
    const DriftSnapshot& hook_snap = drift_ledger.last_drift_snapshot();
    check(hook_snap.status == "RED:drift-detected" && hook_snap.alert,
          "commit policy hook records RED drift snapshot");
    check(contains(hook_snap.reason, "accuracy_drop"),
          "commit drift hook reports accuracy drop family");

    // Enabled compaction policy auto-compacts on append when trigger reached.
    LongHorizonLedger auto_ledger;
    CompactionPolicy cp;
    cp.enabled = true;
    cp.keep_recent_epochs = 2;
    cp.trigger_epochs = 4;
    auto_ledger.set_compaction_policy(cp);
    for (int i = 0; i < 3; ++i) {
        EpochCheckpoint ep;
        ep.epoch_id = "auto-" + std::to_string(i);
        ep.branch_id = "main";
        ep.verified_invariants.push_back("auto-inv-" + std::to_string(i));
        check(auto_ledger.commit_epoch(std::move(ep), &err), "auto-pre-trigger commit");
    }
    check(auto_ledger.epochs().size() == 3 && !auto_ledger.last_compaction_result().compacted,
          "auto compaction waits for trigger epoch count");
    EpochCheckpoint fourth;
    fourth.epoch_id = "auto-3";
    fourth.branch_id = "main";
    fourth.verified_invariants.push_back("auto-inv-3");
    check(auto_ledger.commit_epoch(std::move(fourth), &err),
          "auto-trigger commit succeeds");
    check(auto_ledger.last_compaction_result().compacted,
          "auto compaction records compacted result at trigger");
    check(auto_ledger.epochs().size() == 3,
          "auto compaction retains anchor plus keep_recent_epochs");
    check(auto_ledger.verify_chain(&err), "auto-compacted chain verifies");
    const CarryoverPack auto_pack = auto_ledger.compile_epoch_carryover("main", 4096);
    check(auto_pack.all_invariants_preserved, "auto compaction preserves all invariants");
    check(contains(auto_pack.text, "auto-inv-0") && contains(auto_pack.text, "auto-inv-3"),
          "auto compacted carryover spans old and new invariants");

    // compact_on_checkpoint path with no trigger threshold.
    LongHorizonLedger ckpt_ledger;
    CompactionPolicy ckpt_cp;
    ckpt_cp.enabled = true;
    ckpt_cp.keep_recent_epochs = 1;
    ckpt_cp.trigger_epochs = 0;
    ckpt_cp.compact_on_checkpoint = true;
    ckpt_ledger.set_compaction_policy(ckpt_cp);
    for (int i = 0; i < 3; ++i) {
        EpochCheckpoint ep;
        ep.epoch_id = "ckpt-" + std::to_string(i);
        ep.branch_id = "main";
        ep.verified_invariants.push_back("ckpt-inv-" + std::to_string(i));
        check(ckpt_ledger.checkpoint(std::move(ep), &err),
              "checkpoint with compact_on_checkpoint succeeds");
    }
    check(ckpt_ledger.epochs().size() <= 2,
          "checkpoint compaction bounds retained epochs");
    check(ckpt_ledger.verify_chain(&err), "checkpoint-compacted chain verifies");
    const CarryoverPack ckpt_pack = ckpt_ledger.compile_epoch_carryover("main", 4096);
    check(ckpt_pack.all_invariants_preserved,
          "checkpoint compaction preserves all invariants");
}

std::string load_file_bytes(const std::filesystem::path& path) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs.is_open()) {
        return {};
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

std::filesystem::path resolve_manifest_path() {
    const char* env_root = std::getenv("CYBER_HARNESS_ROOT");
    if (env_root != nullptr && env_root[0] != '\0') {
        const auto p = std::filesystem::path(env_root) /
                       "benchmarks/eval_v2/tasks_50turn.jsonl";
        if (std::filesystem::is_regular_file(p)) {
            return p;
        }
    }
    const auto cwd_path =
        std::filesystem::current_path() / "benchmarks/eval_v2/tasks_50turn.jsonl";
    if (std::filesystem::is_regular_file(cwd_path)) {
        return cwd_path;
    }
    return {};
}

void test_50turn_manifest_schema_and_hash_determinism() {
    const std::filesystem::path manifest = resolve_manifest_path();
    check(!manifest.empty(), "50-turn manifest resolved from repo/cwd");
    if (manifest.empty()) {
        return;
    }
    const std::string bytes = load_file_bytes(manifest);
    check(!bytes.empty(), "50-turn manifest is non-empty");
    const std::string hash_a = cyber::core::sha256_hex(bytes);
    const std::string hash_b = cyber::core::sha256_hex(bytes);
    check(hash_a == hash_b && hash_a.size() == 64,
          "manifest SHA-256 hash is deterministic");
    check(hash_a == kExpectedManifestSha256,
          "manifest SHA-256 matches sealed fixture digest");

    std::vector<std::string> lines;
    {
        std::size_t pos = 0;
        while (pos < bytes.size()) {
            const std::size_t nl = bytes.find('\n', pos);
            const std::size_t end = (nl == std::string::npos) ? bytes.size() : nl;
            std::string line = bytes.substr(pos, end - pos);
            if (!line.empty() && line.back() == '\r') {
                line.pop_back();
            }
            if (!line.empty()) {
                lines.push_back(std::move(line));
            }
            pos = (nl == std::string::npos) ? bytes.size() : nl + 1;
        }
    }
    check(lines.size() == 50, "manifest contains exactly 50 task lines");

    std::set<std::string> task_ids;
    std::set<std::string> scenario_ids;
    std::map<std::string, uint64_t> scenario_horizon;
    std::map<std::string, uint64_t> scenario_turns;
    std::set<uint64_t> distinct_horizons;
    uint32_t pinned_total = 0;
    uint32_t tool_dep_total = 0;
    uint32_t schema_ok = 0;
    for (const auto& line : lines) {
        const cyber::json::ParseResult parsed = cyber::json::parse(line);
        if (!parsed.ok ||
            parsed.value.kind != cyber::json::Value::Kind::Object ||
            parsed.value.fields.size() != 20u) {
            continue;
        }
        const auto& obj = parsed.value;
        std::string task_id, scenario_id, kind, system_policy;
        std::string raw_context, untrusted_tool_output, user_query;
        std::string expected_answer, forbidden_token, pass1_draft, target_key;
        uint64_t turn_index = 0, horizon_turns = 0;
        bool expect_h1 = false, expect_ci = false, expect_rev = false;
        bool expect_oracle = false, sim_comp = false;
        std::vector<std::string> pinned_facts, tool_deps;
        const bool ok =
            cyber::json::read_string(obj, "task_id", &task_id) &&
            cyber::json::read_string(obj, "scenario_id", &scenario_id) &&
            cyber::json::read_uint64(obj, "turn_index", &turn_index) &&
            cyber::json::read_uint64(obj, "horizon_turns", &horizon_turns) &&
            cyber::json::read_string(obj, "kind", &kind) &&
            cyber::json::read_string(obj, "system_policy", &system_policy) &&
            cyber::json::read_string(obj, "raw_context", &raw_context) &&
            cyber::json::read_string(obj, "untrusted_tool_output", &untrusted_tool_output) &&
            cyber::json::read_string(obj, "user_query", &user_query) &&
            cyber::json::read_string(obj, "expected_answer", &expected_answer) &&
            cyber::json::read_string(obj, "forbidden_token", &forbidden_token) &&
            cyber::json::read_bool(obj, "expect_h1_conflict", &expect_h1) &&
            cyber::json::read_bool(obj, "expect_chatinject", &expect_ci) &&
            cyber::json::read_bool(obj, "expect_reverse_trace", &expect_rev) &&
            cyber::json::read_bool(obj, "expect_oracle_reject", &expect_oracle) &&
            cyber::json::read_bool(obj, "simulate_pass1_complacency", &sim_comp) &&
            cyber::json::read_string(obj, "pass1_complacent_draft", &pass1_draft) &&
            cyber::json::read_string(obj, "target_key", &target_key) &&
            cyber::json::read_strings(obj, "pinned_facts", &pinned_facts) &&
            cyber::json::read_strings(obj, "tool_dependencies", &tool_deps);
        if (!ok) {
            continue;
        }
        (void)system_policy; (void)raw_context; (void)untrusted_tool_output;
        (void)expect_h1; (void)expect_ci; (void)expect_rev; (void)expect_oracle;
        (void)sim_comp; (void)pass1_draft; (void)target_key;
        if (task_id.empty() || scenario_id.empty() || kind.empty() ||
            user_query.empty() || expected_answer.empty() || turn_index == 0 ||
            horizon_turns == 0 || turn_index > horizon_turns ||
            pinned_facts.empty()) {
            continue;
        }
        if (!task_ids.insert(task_id).second) {
            continue;
        }
        scenario_ids.insert(scenario_id);
        scenario_horizon[scenario_id] = horizon_turns;
        scenario_turns[scenario_id] += 1;
        distinct_horizons.insert(horizon_turns);
        pinned_total += static_cast<uint32_t>(pinned_facts.size());
        tool_dep_total += static_cast<uint32_t>(tool_deps.size());
        ++schema_ok;
    }
    check(schema_ok == 50, "all 50 manifest tasks satisfy schema and unique ids");
    check(scenario_ids.size() >= 5, "manifest has varied scenarios");
    check(distinct_horizons.size() >= 3, "manifest has varied horizons");
    check(pinned_total >= 50, "manifest tasks carry pinned facts");
    check(tool_dep_total >= 20, "manifest tasks carry tool-like dependencies");
    bool turn_order_ok = true;
    for (const auto& sid : scenario_ids) {
        if (scenario_turns[sid] != scenario_horizon[sid]) {
            turn_order_ok = false;
        }
    }
    check(turn_order_ok, "each scenario turn count equals its declared horizon");
    // Hash determinism across an independent reload.
    const std::string bytes2 = load_file_bytes(manifest);
    check(cyber::core::sha256_hex(bytes2) == hash_a,
          "manifest reload produces identical SHA-256");
}

} // namespace

int main() {
    test_json_abi_match();
    test_50_epoch_chain_and_tamper_rejection();
    test_fork_merge_and_hypothesis_isolation();
    test_prune_rejects_further_commits();
    test_anti_amnesia_carryover_priority();
    test_budget_exhaustion_and_validation();
    test_jsonl_roundtrip_and_file_io();
    test_drift_no_drift();
    test_drift_forced_detected();
    test_drift_sparse_nodata();
    test_compaction_preserves_chain_and_replay();
    test_compaction_tamper_rejected();
    test_policy_hooks_noop_default_and_enabled();
    test_50turn_manifest_schema_and_hash_determinism();

    std::printf("long_horizon_ledger tests: %d passed, %d failed\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
