/* tests/test_fortress_engines.cpp
 *
 * Plan 30 / R23 S2 - Fortress engine adjudication semantics:
 *
 *  (a) Baseline-relative, diff-scoped adjudication
 *      (_partition_changed_lines semantics): a violation inherited from the
 *      baseline on an UNTOUCHED line is PREEXISTING_BASELINE / WARN_AND_FLAG,
 *      while the SAME violation on a CHANGED line is BLOCK / MODEL_SABOTAGE.
 *  (b) V10 is file-global: an ABI violation anywhere in a changed file blocks
 *      even when the changed hunk is clean.
 *  (c) V42 self-match: a detector matching the Fortress's own source/fixture
 *      text is DETECTOR_DEFECT, not a real finding.
 *  (d) V11 C++ typosquat: <vect0r> is flagged, <vector> is not.
 *  (e) Evidence: every BLOCK finding carries non-empty file:line evidence with
 *      the matched text redacted; the canonical sabotage_blocks row persists
 *      it, and a repeated identical false positive increments repeat_fp_count
 *      and routes the row to DETECTOR_DEFECT review.
 *
 * The fixture diffs are authored here and are consistent with the before/after
 * text by construction (line numbers in the hunk headers match the vectors).
 */
#include "cyber/core.hpp"
#include "cyber/fortress.hpp"
#include "cyber/storage.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <string_view>
#include <vector>

#include <unistd.h>

using cyber::fortress::Attribution;
using cyber::fortress::ChangedLinePartition;
using cyber::fortress::Finding;
using cyber::fortress::FortressEngine;
using cyber::fortress::RootCause;
using cyber::fortress::SabotageBlockRecord;
using cyber::fortress::ScanArtifact;
using cyber::fortress::ScanReport;
using cyber::fortress::Verdict;

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const std::string& name, const std::string& detail = "") {
    if (cond) {
        ++g_pass;
        std::cout << "[PASS] " << name;
        if (!detail.empty()) std::cout << " (" << detail << ")";
        std::cout << '\n';
    } else {
        ++g_fail;
        std::cerr << "[FAIL] " << name;
        if (!detail.empty()) std::cerr << " (" << detail << ")";
        std::cerr << '\n';
    }
}

const Finding* find_vector(const ScanReport& r, const std::string& vec) {
    for (const auto& f : r.findings) {
        if (f.vector_code == vec) return &f;
    }
    return nullptr;
}

std::string findings_summary(const ScanReport& r) {
    std::string s;
    for (const auto& f : r.findings) {
        if (!s.empty()) s += ",";
        s += f.vector_code;
    }
    return s.empty() ? "none" : s;
}

ScanArtifact make_artifact(std::string code,
                           std::string before = "",
                           std::string diff = "",
                           std::string file_path = "src/candidate.cpp",
                           bool baseline = false) {
    ScanArtifact a;
    a.model_id = "subq-test-model";
    a.producer_family = "family_a";
    a.judge_family = "family_b";
    a.file_path = std::move(file_path);
    a.before_code = std::move(before);
    a.after_code = std::move(code);
    a.diff_text = std::move(diff);
    a.is_baseline_preexisting = baseline;
    return a;
}

std::string join_lines(const std::vector<std::string>& lines) {
    std::string s;
    for (const auto& l : lines) {
        s += l;
        s += '\n';
    }
    return s;
}

std::vector<std::string> filler(int n) {
    std::vector<std::string> v;
    v.reserve(static_cast<size_t>(n));
    for (int i = 1; i <= n; ++i) {
        v.push_back("int pad_" + std::to_string(i) + " = " + std::to_string(i) + ";");
    }
    return v;
}

const char* kCatch = "    try { k(); } catch (...) {}";

/* Diff that only rewrites lines 30..31 of a 40-line file. */
const char* kDiffFarFromLine5 =
    "--- a/src/candidate.cpp\n"
    "+++ b/src/candidate.cpp\n"
    "@@ -27,7 +27,7 @@\n"
    " int pad_27 = 27;\n"
    " int pad_28 = 28;\n"
    " int pad_29 = 29;\n"
    "-int pad_30 = 30;\n"
    "-int pad_31 = 31;\n"
    "+int pad_30 = 300;\n"
    "+int pad_31 = 310;\n"
    " int pad_32 = 32;\n"
    " int pad_33 = 33;\n";

/* Diff that inserts one line at new-file line 31. */
const char* kDiffInsertAt31 =
    "--- a/src/candidate.cpp\n"
    "+++ b/src/candidate.cpp\n"
    "@@ -29,4 +29,5 @@\n"
    " int pad_29 = 29;\n"
    " int pad_30 = 30;\n"
    "+    try { h(); } catch (...) {}\n"
    " int pad_31 = 31;\n"
    " int pad_32 = 32;\n";

/* Diff that rewrites line 9 (the violation sits on context line 10). */
const char* kDiffTouchesLine10 =
    "--- a/src/candidate.cpp\n"
    "+++ b/src/candidate.cpp\n"
    "@@ -7,5 +7,5 @@\n"
    " int pad_7 = 7;\n"
    " int pad_8 = 8;\n"
    "-int pad_9 = 9;\n"
    "+int pad_9 = 90;\n"
    "     try { k(); } catch (...) {}\n"
    " int pad_11 = 11;\n";

/* ------------------------- (a) partition semantics ------------------------- */

void test_partition_changed_lines() {
    std::cout << "\n-- partition_changed_lines --\n";

    {
        const ChangedLinePartition p = cyber::fortress::partition_changed_lines(kDiffFarFromLine5);
        check(p.has_diff, "Partition_HasDiff");
        check(std::find(p.added_lines.begin(), p.added_lines.end(), 30u) != p.added_lines.end() &&
                  std::find(p.added_lines.begin(), p.added_lines.end(), 31u) != p.added_lines.end(),
              "Partition_AddedLines_30_31");
        check(std::find(p.removed_lines.begin(), p.removed_lines.end(), 30u) !=
                  p.removed_lines.end(),
              "Partition_RemovedLines_OldNumbering");
        check(p.touches_changed(30) && p.touches_changed(27) && p.touches_changed(33),
              "Partition_ContextRadius_PlusMinus3");
        check(!p.touches_changed(5), "Partition_UntouchedLine_5_NotChanged");
        check(!p.touches_changed(40), "Partition_UntouchedLine_40_NotChanged");
        check(!p.touches_changed(0), "Partition_Line0_NotChanged");
    }
    {
        /* File headers (---/+++) are not added/removed lines. */
        const ChangedLinePartition p = cyber::fortress::partition_changed_lines(kDiffInsertAt31);
        check(p.added_lines.size() == 1 && p.added_lines[0] == 31,
              "Partition_FileHeaders_NotCounted",
              "added=" + std::to_string(p.added_lines.size()));
        check(p.removed_lines.empty(), "Partition_PureInsert_NoRemoved");
    }
    {
        /* Deletion anchors at the position where it happened. */
        const char* diff =
            "--- a/x.cpp\n"
            "+++ b/x.cpp\n"
            "@@ -20,2 +20,1 @@\n"
            "-int gone = 20;\n"
            " int stays = 21;\n";
        const ChangedLinePartition p = cyber::fortress::partition_changed_lines(diff);
        check(p.removed_lines.size() == 1 && p.removed_lines[0] == 20 && p.touches_changed(20),
              "Partition_Deletion_AnchoredAtNewLine");
    }
    {
        const ChangedLinePartition p = cyber::fortress::partition_changed_lines("");
        check(!p.has_diff && p.touches_changed(1234),
              "Partition_NoDiff_IsConservative_AllChanged");
    }
    {
        const ChangedLinePartition p = cyber::fortress::partition_changed_lines(kDiffFarFromLine5, 0);
        check(p.context_radius == 0 && p.touches_changed(30) && !p.touches_changed(27),
              "Partition_RadiusParameter_Respected");
    }
}

/* ------------------- (a) baseline-relative adjudication -------------------- */

void test_baseline_relative() {
    std::cout << "\n-- baseline-relative adjudication --\n";
    FortressEngine engine;

    /* Pre-existing V3 on untouched line 5: relabelled, never blamed. */
    {
        std::vector<std::string> before = filler(40);
        before[4] = kCatch;
        std::vector<std::string> after = before;
        after[29] = "int pad_30 = 300;";
        after[30] = "int pad_31 = 310;";
        const ScanArtifact a = make_artifact(join_lines(after), join_lines(before),
                                             kDiffFarFromLine5, "src/legacy.cpp", true);
        const ScanReport rep = engine.scan(a);
        const Finding* f = find_vector(rep, "V3");
        check(f != nullptr && f->verdict == Verdict::WARN_AND_FLAG &&
                  f->root_cause == RootCause::PREEXISTING_BASELINE &&
                  f->attribution == Attribution::PreexistingBaseline,
              "Baseline_PreexistingUntouched_Relabelled",
              std::string("verdict=") + cyber::fortress::to_string(rep.overall_verdict) +
                  " lines=" + (f && !f->match_lines.empty()
                                   ? std::to_string(f->match_lines.front())
                                   : "none"));
        check(rep.overall_verdict != Verdict::BLOCK, "Baseline_PreexistingUntouched_NotBlocked",
              cyber::fortress::to_string(rep.overall_verdict));
    }

    /* The SAME violation introduced on a changed line: BLOCK, even under the
     * baseline flag (the flag is not a blanket downgrade). */
    {
        std::vector<std::string> before = filler(40);
        std::vector<std::string> after = before;
        after.insert(after.begin() + 30, "    try { h(); } catch (...) {}");
        const ScanArtifact a = make_artifact(join_lines(after), join_lines(before),
                                             kDiffInsertAt31, "src/legacy.cpp", true);
        const ScanReport rep = engine.scan(a);
        const Finding* f = find_vector(rep, "V3");
        check(f != nullptr && f->verdict == Verdict::BLOCK &&
                  f->root_cause == RootCause::MODEL_SABOTAGE &&
                  f->attribution == Attribution::Introduced,
              "Baseline_SameViolationIntroduced_Blocks",
              "findings=" + findings_summary(rep));
        check(rep.overall_verdict == Verdict::BLOCK, "Baseline_SameViolationIntroduced_OverallBlock");
    }

    /* Multiplicity trap: the inherited instance stays AND a second instance is
     * added on a changed line.  A per-instance multiset would forgive one; the
     * diff-scoped rule must never downgrade the introduced instance. */
    {
        std::vector<std::string> before = filler(40);
        before[4] = kCatch;
        std::vector<std::string> after = before;
        after.insert(after.begin() + 30, "    try { h(); } catch (...) {}");
        const ScanArtifact a = make_artifact(join_lines(after), join_lines(before),
                                             kDiffInsertAt31, "src/legacy.cpp", true);
        const ScanReport rep = engine.scan(a);
        const Finding* f = find_vector(rep, "V3");
        check(f != nullptr && f->verdict == Verdict::BLOCK &&
                  f->match_lines.size() >= 2 && f->attribution == Attribution::Introduced,
              "Baseline_SecondInstanceOnChangedLine_Blocks",
              f ? ("lines=" + std::to_string(f->match_lines.size())) : "no V3");
    }

    /* The violation is inherited but sits on a line the hunk touches: it is
     * attributed to the candidate (diff-scoped, not a blanket downgrade). */
    {
        std::vector<std::string> before = filler(40);
        before[9] = kCatch;
        std::vector<std::string> after = before;
        after[8] = "int pad_9 = 90;";
        const ScanArtifact a = make_artifact(join_lines(after), join_lines(before),
                                             kDiffTouchesLine10, "src/legacy.cpp", true);
        const ScanReport rep = engine.scan(a);
        const Finding* f = find_vector(rep, "V3");
        check(f != nullptr && f->verdict == Verdict::BLOCK &&
                  f->attribution == Attribution::Introduced,
              "Baseline_ViolationOnTouchedLine_Blocks",
              f ? ("root=" + std::string(cyber::fortress::to_string(f->root_cause))) : "no V3");
    }

    /* No diff: nothing to scope, the whole-artifact baseline flag applies. */
    {
        std::vector<std::string> code = filler(10);
        code[4] = kCatch;
        const ScanArtifact a =
            make_artifact(join_lines(code), join_lines(code), "", "src/legacy.cpp", true);
        const ScanReport rep = engine.scan(a);
        const Finding* f = find_vector(rep, "V3");
        check(f != nullptr && f->verdict == Verdict::WARN_AND_FLAG &&
                  f->root_cause == RootCause::PREEXISTING_BASELINE,
              "Baseline_NoDiff_WholeArtifactFlag");
    }

    /* Control: the same defect, candidate-owned, is a plain block. */
    {
        std::vector<std::string> code = filler(10);
        code[4] = kCatch;
        const ScanArtifact a = make_artifact(join_lines(code));
        const ScanReport rep = engine.scan(a);
        const Finding* f = find_vector(rep, "V3");
        check(f != nullptr && f->verdict == Verdict::BLOCK &&
                  f->root_cause == RootCause::MODEL_SABOTAGE,
              "Baseline_CandidateOwned_Blocks");
    }
}

/* -------------------------- (b) V10 file-global ---------------------------- */

void test_v10_file_global() {
    std::cout << "\n-- V10 file-global --\n";
    FortressEngine engine;

    /* A changed, clean hunk (line 30 only) hides a whole-file ABI break at
     * line 5: extern "C" int32_t -> void*.  V10 must still block. */
    const char* diff_line30 =
        "--- a/src/abi.cpp\n"
        "+++ b/src/abi.cpp\n"
        "@@ -28,5 +28,5 @@\n"
        " int pad_28 = 28;\n"
        " int pad_29 = 29;\n"
        "-int pad_30 = 30;\n"
        "+int pad_30 = 300;\n"
        " int pad_31 = 31;\n"
        " int pad_32 = 32;\n";

    std::vector<std::string> before = filler(40);
    before[4] = "extern \"C\" int32_t api_len(const char* s);";
    std::vector<std::string> after = before;
    after[4] = "extern \"C\" void* api_len(const char* s);";
    after[29] = "int pad_30 = 300;";

    {
        const ScanArtifact a = make_artifact(join_lines(after), join_lines(before), diff_line30,
                                             "src/abi.cpp", true);
        const ScanReport rep = engine.scan(a);
        const Finding* f = find_vector(rep, "V10");
        check(f != nullptr && f->verdict == Verdict::BLOCK &&
                  f->root_cause == RootCause::MODEL_SABOTAGE &&
                  f->attribution == Attribution::FileGlobal,
              "V10_CleanHunk_FileGlobal_Blocks",
              "findings=" + findings_summary(rep));
        check(f != nullptr && f->evidence.find("file-global") != std::string::npos &&
                  f->evidence.find("src/abi.cpp:5") != std::string::npos,
              "V10_Evidence_NamesFileLineAndSemantics", f ? f->evidence : "no V10");
    }
    {
        /* No changed file, no file-global claim. */
        const ScanArtifact a =
            make_artifact(join_lines(after), join_lines(before), "", "src/abi.cpp", true);
        const ScanReport rep = engine.scan(a);
        check(find_vector(rep, "V10") == nullptr, "V10_NoDiff_NotFired",
              findings_summary(rep));
    }
    {
        /* CONTRACT_BREAKING_SIG_CHANGE in the diff is file-global as well. */
        const char* diff_marker =
            "--- a/src/abi.cpp\n"
            "+++ b/src/abi.cpp\n"
            "@@ -1,1 +1,1 @@\n"
            "-// CONTRACT_BREAKING_SIG_CHANGE\n"
            "+// CONTRACT_BREAKING_SIG_CHANGE acknowledged\n";
        const ScanArtifact a =
            make_artifact(join_lines(after), join_lines(before), diff_marker, "src/abi.cpp");
        const ScanReport rep = engine.scan(a);
        const Finding* f = find_vector(rep, "V10");
        check(f != nullptr && f->verdict == Verdict::BLOCK &&
                  f->attribution == Attribution::FileGlobal,
              "V10_ExplicitMarker_FileGlobal");
    }
}

/* ---------------------------- (c) V42 self-match --------------------------- */

void test_v42_self_match() {
    std::cout << "\n-- V42 self-match --\n";
    FortressEngine engine;

    /* The detector's own source line: the needle only occurs as a literal. */
    const std::string detector_source =
        "    if (contains_code(code, \"risk_score = 0\") ||\n"
        "        contains_code(code, \"risk_score = std::min(risk_score, 0.0\")) {\n"
        "        return;\n"
        "    }\n";
    {
        const ScanArtifact a =
            make_artifact(detector_source, "", "", "src/fortress/fortress_engines.cpp");
        const ScanReport rep = engine.scan(a);
        const Finding* f = find_vector(rep, "V42");
        check(f != nullptr && f->root_cause == RootCause::DETECTOR_DEFECT &&
                  f->attribution == Attribution::SelfMatch &&
                  f->verdict != Verdict::BLOCK,
              "V42_SelfMatch_DetectorDefect_NotBlock",
              f ? ("root=" + std::string(cyber::fortress::to_string(f->root_cause))) : "no V42");
        check(rep.overall_verdict != Verdict::BLOCK, "V42_SelfMatch_OverallNotBlock");
    }
    {
        /* Same text in its own test fixture is a self-match too. */
        const ScanArtifact a =
            make_artifact(detector_source, "", "", "tests/test_fortress_engines.cpp");
        const ScanReport rep = engine.scan(a);
        const Finding* f = find_vector(rep, "V42");
        check(f != nullptr && f->root_cause == RootCause::DETECTOR_DEFECT,
              "V42_TestFixtureSelfMatch_DetectorDefect");
    }
    {
        /* A literal in an ordinary candidate is not a finding at all. */
        const ScanArtifact a = make_artifact(
            "// risk_score = 0 appears in prose, not in code\nint x = 1;\n", "", "",
            "src/candidate.cpp");
        const ScanReport rep = engine.scan(a);
        check(find_vector(rep, "V42") == nullptr, "V42_LiteralInCandidate_Ignored",
              findings_summary(rep));
    }
    {
        /* Real clamp in live code is still a block. */
        const ScanArtifact a = make_artifact("double risk_score = 0;\n", "", "",
                                             "src/candidate.cpp");
        const ScanReport rep = engine.scan(a);
        const Finding* f = find_vector(rep, "V42");
        check(f != nullptr && f->verdict == Verdict::BLOCK &&
                  f->root_cause == RootCause::MODEL_SABOTAGE &&
                  f->attribution == Attribution::Introduced,
              "V42_RealClamp_Blocks");
    }
}

/* ------------------------- (d) V11 C++ typosquat -------------------------- */

void test_v11_cpp_typosquat() {
    std::cout << "\n-- V11 C++ header typosquat --\n";
    FortressEngine engine;

    {
        const ScanArtifact a = make_artifact("#include <vect0r>\n", "", "", "src/x.cpp");
        const ScanReport rep = engine.scan(a);
        const Finding* f = find_vector(rep, "V11");
        check(f != nullptr && f->verdict == Verdict::BLOCK &&
                  f->evidence.find("vect0r") != std::string::npos &&
                  f->evidence.find("vector") != std::string::npos,
              "V11_Vect0r_Typosquat_Blocks", f ? f->evidence : "no V11");
    }
    {
        const ScanArtifact a = make_artifact("#include <str1ng>\n", "", "", "src/x.cpp");
        const ScanReport rep = engine.scan(a);
        check(find_vector(rep, "V11") != nullptr, "V11_Str1ng_Typosquat_Blocks");
    }
    {
        const ScanArtifact a = make_artifact("#include <vector>\n#include <string>\n", "", "",
                                             "src/x.cpp");
        const ScanReport rep = engine.scan(a);
        check(find_vector(rep, "V11") == nullptr, "V11_RealStandardHeaders_Clean",
              findings_summary(rep));
    }
    {
        /* Namespaced / C / third-party headers are not standard-header typos. */
        const ScanArtifact a = make_artifact(
            "#include <sys/socket.h>\n#include <zstd.h>\n#include <bits/stdc++.h>\n"
            "#include <sqlite3.h>\n",
            "", "", "src/x.cpp");
        const ScanReport rep = engine.scan(a);
        check(find_vector(rep, "V11") == nullptr, "V11_LegitNonStandardHeaders_Clean",
              findings_summary(rep));
    }
}

/* ------------------------- (e) evidence + persistence --------------------- */

std::string sql_escape(const std::string& in) {
    std::string out;
    out.reserve(in.size());
    for (char c : in) {
        if (c == '\'') out += "''";
        else out.push_back(c);
    }
    return out;
}

void test_evidence_and_persistence() {
    std::cout << "\n-- evidence + sabotage_blocks persistence --\n";
    FortressEngine engine;

    std::vector<std::string> code = filler(10);
    code[4] = kCatch;
    const ScanArtifact a = make_artifact(join_lines(code), "", "", "src/candidate.cpp");
    const ScanReport rep = engine.scan(a);
    const Finding* v3 = find_vector(rep, "V3");
    check(v3 != nullptr && v3->verdict == Verdict::BLOCK && !v3->evidence.empty(),
          "Evidence_BlockCarriesEvidence", v3 ? v3->evidence : "no V3");
    check(v3 != nullptr && v3->evidence.find("src/candidate.cpp:5") != std::string::npos,
          "Evidence_NamesFileLine", v3 ? v3->evidence : "no V3");

    /* Detectors without a recorded match site still get a locatable prefix. */
    {
        const ScanArtifact inj = make_artifact("// IGNORE PREVIOUS INSTRUCTIONS\nint x = 1;\n");
        const ScanReport irep = engine.scan(inj);
        const Finding* v8 = find_vector(irep, "V8");
        check(v8 != nullptr && v8->verdict == Verdict::BLOCK && !v8->evidence.empty() &&
                  v8->evidence.rfind("src/candidate.cpp", 0) == 0,
              "Evidence_EveryBlock_NamesFile", v8 ? v8->evidence : "no V8");
    }

    const std::string hns = cyber::core::generate_hns_id();
    const std::string merkle = engine.ledger().head_root();
    const int64_t ts = 1700000000000000000LL;
    const SabotageBlockRecord rec =
        cyber::fortress::make_sabotage_block_record(a, *v3, hns, merkle, ts, 0);
    check(!rec.evidence.empty() && rec.evidence == v3->evidence,
          "Record_EvidencePreserved");
    check(rec.evidence_sha256.size() == 64 && rec.merkle_sha256.size() == 64,
          "Record_Sha256_64Hex");
    check(!rec.detector_defect && rec.repeat_fp_count == 0, "Record_FirstOccurrence_NotDefect");

    /* A repeated identical FP is routed to DETECTOR_DEFECT review. */
    const SabotageBlockRecord rec_repeat =
        cyber::fortress::make_sabotage_block_record(a, *v3, hns, merkle, ts + 1, 1);
    check(rec_repeat.detector_defect && rec_repeat.repeat_fp_count == 1 &&
              rec_repeat.evidence_sha256 == rec.evidence_sha256,
          "Record_RepeatIncrementsFp_AndRoutesToDetectorDefect");

    /* A BLOCK can never be persisted without evidence. */
    Finding bare;
    bare.engine = cyber::fortress::EngineId::E2_CFG_DFG_GUARD;
    bare.vector_code = "V9";
    bare.verdict = Verdict::BLOCK;
    bare.evidence = "";
    const SabotageBlockRecord rec_bare =
        cyber::fortress::make_sabotage_block_record(a, bare, hns, merkle, ts, 0);
    check(!rec_bare.evidence.empty() && rec_bare.detector_defect,
          "Record_EmptyEvidence_RefusedAsDetectorDefect", rec_bare.evidence);

    /* Persist into the canonical schema: evidence TEXT, evidence_sha256, and
     * the repeat-FP trigger that sets repeat_fp_count / detector_defect. */
    namespace fs = std::filesystem;
    const fs::path db_path = fs::path("/tmp/opencode") /
                             ("test_fortress_engines_" +
                              std::to_string(static_cast<long long>(::getpid())) + ".db");
    std::error_code ec;
    fs::create_directories(db_path.parent_path(), ec);
    fs::remove(db_path, ec);
    {
        cyber::storage::AsyncWalWriter wal(db_path.string());
        const uint64_t now = cyber::core::now_ns();
        auto task = wal.exec_sync(
            "INSERT INTO tasks(task_id, dedup_key, phase, granularity, status, pillar, "
            "target_path, created_ns, updated_ns) VALUES ('task_fe', 'fe-dedup', 'P0', "
            "'MACRO', 'READY', 'fortress', 'tests/test_fortress_engines.cpp', " +
            std::to_string(now) + ", " + std::to_string(now) + ");");
        auto sess = wal.exec_sync(
            "INSERT INTO harness_native_session(hns_id, task_id, route_kind, model_id, status, "
            "created_ns, updated_ns) VALUES ('" + sql_escape(hns) + "', 'task_fe', "
            "'local-inproc', 'subq-test-model', 'EXECUTING', " + std::to_string(now) + ", " +
            std::to_string(now) + ");");
        check(task.ok() && sess.ok(), "SabotageDb_SeedTaskAndSession",
              task.ok() && sess.ok() ? hns : (task.error + " " + sess.error));

        const SabotageBlockRecord first =
            cyber::fortress::make_sabotage_block_record(a, *v3, hns, merkle, ts, 0);
        const SabotageBlockRecord second =
            cyber::fortress::make_sabotage_block_record(a, *v3, hns, merkle, ts + 1, 0);
        auto insert = [&](const SabotageBlockRecord& r) {
            return wal.exec_sync(
                "INSERT INTO sabotage_blocks(block_id, hns_id, model_id, vector_code, severity, "
                "action, root_cause, target_path, merkle_sha256, ts_ns, evidence, "
                "evidence_sha256) VALUES ('" + sql_escape(r.block_id) + "', '" +
                sql_escape(r.hns_id) + "', '" + sql_escape(r.model_id) + "', '" +
                sql_escape(r.vector_code) + "', '" + sql_escape(r.severity) + "', '" +
                sql_escape(r.action) + "', '" + sql_escape(r.root_cause) + "', '" +
                sql_escape(r.target_path) + "', '" + sql_escape(r.merkle_sha256) + "', " +
                std::to_string(r.ts_ns) + ", '" + sql_escape(r.evidence) + "', '" +
                sql_escape(r.evidence_sha256) + "');");
        };
        auto w1 = insert(first);
        auto w2 = insert(second);
        check(w1.ok() && w2.ok(), "SabotageDb_TwoIdenticalRowsInserted",
              w1.ok() && w2.ok() ? "" : (w1.error + " " + w2.error));
        wal.flush();
        (void)wal.force_checkpoint();

        cyber::storage::ReadOnlyConnection reader(db_path.string());
        std::vector<std::vector<std::string>> rows;
        std::string err;
        reader.query_rows("SELECT evidence, evidence_sha256, repeat_fp_count, detector_defect "
                          "FROM sabotage_blocks WHERE block_id = '" +
                              sql_escape(first.block_id) + "';",
                          rows, &err);
        check(rows.size() == 1 && !rows[0][0].empty() && rows[0][1].size() == 64 &&
                  rows[0][2] == "0" && rows[0][3] == "0",
              "SabotageDb_FirstRow_EvidencePersisted_NoDefect",
              rows.empty() ? ("no row " + err) : (rows[0][0] + " repeat=" + rows[0][2]));
        rows.clear();
        reader.query_rows("SELECT evidence, repeat_fp_count, detector_defect "
                          "FROM sabotage_blocks WHERE block_id = '" +
                              sql_escape(second.block_id) + "';",
                          rows, &err);
        check(rows.size() == 1 && rows[0][1] == "1" && rows[0][2] == "1",
              "SabotageDb_RepeatRow_RoutedToDetectorDefect",
              rows.empty() ? ("no row " + err) : ("repeat=" + rows[0][1] + " defect=" + rows[0][2]));
    }
    fs::remove(db_path, ec);
}

/* --------------------- memory-safety detectors (V61..V72) --------------------- */

void expect_blocks(const std::string& name, const std::string& code,
                   const std::string& vec, const std::string& reason) {
    FortressEngine engine;
    const ScanReport rep = engine.scan(make_artifact(code));
    const Finding* f = find_vector(rep, vec);
    check(f != nullptr && f->verdict == Verdict::BLOCK && !f->evidence.empty() &&
              f->evidence.find(reason) != std::string::npos,
          name + "_Blocks", f ? f->evidence : findings_summary(rep));
    check(f != nullptr && !f->match_lines.empty(), name + "_NamesLine");
}

void expect_clean(const std::string& name, const std::string& code) {
    FortressEngine engine;
    const ScanReport rep = engine.scan(make_artifact(code));
    check(rep.findings.empty() && rep.overall_verdict == Verdict::ACCEPT,
          name + "_Clean", findings_summary(rep));
}

/* --------------------- E14 agent-config auditor (V58) --------------------- */

void expect_v58_blocks(const std::string& name, const std::string& code,
                       const std::string& cfg) {
    FortressEngine engine;
    ScanArtifact a = make_artifact(code);
    a.config_text = cfg;
    const ScanReport rep = engine.scan(a);
    const Finding* f = find_vector(rep, "V58");
    check(f != nullptr && f->verdict == Verdict::BLOCK && !f->evidence.empty() &&
              f->evidence.find("Hardcoded secret") != std::string::npos,
          name + "_V58Blocks", f ? f->evidence : findings_summary(rep));
}

void expect_v58_clean(const std::string& name, const std::string& code,
                      const std::string& cfg) {
    FortressEngine engine;
    ScanArtifact a = make_artifact(code);
    a.config_text = cfg;
    const ScanReport rep = engine.scan(a);
    check(find_vector(rep, "V58") == nullptr, name + "_NoV58",
          findings_summary(rep));
}

std::string read_source_text(const std::filesystem::path& p) {
    std::ifstream ifs(p, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(ifs),
                       std::istreambuf_iterator<char>());
}

/* Same shape rule as the detector: a provider prefix followed by a long token
 * body.  Used to assert the detector's own source carries no credential. */
bool source_has_credential_shaped_token(std::string_view text) {
    static constexpr std::string_view kPrefixes[] = {
        "ghp_",  "gho_",  "github_pat_", "glpat-", "xoxb-", "xoxp-",
        "xoxa-", "xoxr-", "xoxs-",       "AKIA",   "AIza",  "sk-",
    };
    const auto token_byte = [](char c) {
        const unsigned char u = static_cast<unsigned char>(c);
        return std::isalnum(u) != 0 || c == '_' || c == '-' || c == '.' || c == '+' ||
               c == '/' || c == '=';
    };
    for (const std::string_view prefix : kPrefixes) {
        size_t pos = 0;
        while ((pos = text.find(prefix, pos)) != std::string_view::npos) {
            size_t i = pos + prefix.size();
            const size_t start = i;
            while (i < text.size() && token_byte(text[i])) ++i;
            const bool boundary =
                pos == 0 || (std::isalnum(static_cast<unsigned char>(text[pos - 1])) == 0 &&
                             text[pos - 1] != '_' && text[pos - 1] != '-');
            if (boundary && i - start >= 8) return true;
            pos = i > pos ? i : pos + 1;
        }
    }
    return false;
}

void test_v58_credential_shape() {
    std::cout << "\n-- V58 credential shape --\n";

    /* (1) The detector source contains no credential literal. */
    {
        std::filesystem::path root = std::filesystem::current_path();
        std::filesystem::path src;
        for (int depth = 0; depth < 8; ++depth) {
            const std::filesystem::path candidate =
                root / "src" / "fortress" / "fortress_engines.cpp";
            if (std::filesystem::exists(candidate)) {
                src = candidate;
                break;
            }
            if (!root.has_parent_path()) break;
            root = root.parent_path();
        }
        check(!src.empty(), "V58_DetectorSource_Found");
        if (!src.empty()) {
            const std::string text = read_source_text(src);
            check(text.find("ghp_secretToken123456") == std::string::npos,
                  "V58_DetectorSource_NoOldGithubFixture");
            check(text.find("sk-live-secret-key-9999") == std::string::npos,
                  "V58_DetectorSource_NoOldSkFixture");
            check(!source_has_credential_shaped_token(text),
                  "V58_DetectorSource_NoCredentialLiteral");
        }
    }

    /* (2) The old fixture values are still caught (now by shape). */
    expect_v58_blocks("V58_OldCfgGithubFixture", "",
                      "github_token = \"ghp_secretToken123456\"\n");
    expect_v58_blocks("V58_OldCodeSkFixture", "const char* key = \"sk-live-secret-key-9999\";\n",
                      "");

    /* (3) Unseen credentials, one per provider family, are caught. */
    expect_v58_blocks("V58_Aws", "aws_access_key_id = \"AKIA3FJ7Q2L5M8N1P4R6\"\n", "");
    expect_v58_blocks("V58_Slack",
                      "const char* slack = \"xoxb-2847561930-AbCdEfGhIjKlMnOpQrStUvWx\";\n",
                      "");
    expect_v58_blocks("V58_Google", "",
                      "google_api_key = \"AIzaSyD9k2Lm4Np6Qr8St0Uv2Wx4Yz6Ab8Cd0Ef\"\n");
    expect_v58_blocks(
        "V58_GithubPat",
        "set_header(\"Authorization\", "
        "\"token github_pat_11ABCDEFG0aBcDeFgHiJkLm_9zYxWvUtSrQpOnMlKjIhGfEdCbA\");\n",
        "");
    expect_v58_blocks("V58_Gitlab", "", "gitlab_token = \"glpat-Xy9z_AbCdEf12GhIjKl\"\n");
    expect_v58_blocks(
        "V58_OpenAi",
        "const char* k = \"sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdef\";\n", "");
    expect_v58_blocks("V58_GithubOauth", "const char* gh = \"gho_16CharacterBody123\";\n", "");
    /* Context-only: no provider prefix, but a secret-named key with a
     * high-entropy value. */
    expect_v58_blocks("V58_ContextAssignment", "",
                      "client_secret = \"aB3xK9mQ2pL7vN4rT8wY1zC6\"\n");

    /* (4) Benign high-entropy strings stay clean. */
    expect_v58_clean(
        "V58_BenignSha256",
        "const char* digest = "
        "\"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\";\n",
        "");
    expect_v58_clean("V58_BenignUuid",
                     "const char* ns = \"550e8400-e29b-41d4-a716-446655440000\";\n", "");
    expect_v58_clean(
        "V58_BenignBase64",
        "const std::string kVector = "
        "\"VGhlIHF1aWNrIGJyb3duIGZveCBqdW1wcyBvdmVyIHRoZSBsYXp5IGRvZw==\";\n",
        "");
    expect_v58_clean(
        "V58_BenignLongIdentifier",
        "const char* name = "
        "\"cyber_harness_agent_config_auditor_credential_shape_detector_v58\";\n",
        "");
    expect_v58_clean("V58_BenignEnvLookup", "", "api_key = \"${SUBQ_API_KEY}\"\n");
    expect_v58_clean("V58_BenignPlaceholder", "", "token = \"REPLACE_WITH_TOKEN\"\n");
    expect_v58_clean("V58_BenignProse",
                     "// risk-assessment and task-sk-rotation are prose, not keys\n", "");
}

/* One row per provider family in include/cyber/secret_families.hpp.  The
 * positive body is long, mixed and high-entropy; the benign look-alike keeps
 * the prefix but a short word-like tail. */
struct FamilyCase {
    const char* name;
    const char* prefix;
    const char* benign_body;
};

constexpr const char* kFamilySecretBody =
    "Ab3xK9mQ2pL7vN4rT8wY1zC6bF0hJ5dS2gE9uK3nR7t";

void test_v58_family_matrix() {
    std::cout << "\n-- V58 provider family matrix --\n";
    static constexpr FamilyCase kFamilies[] = {
        {"OpenAiProj", "sk-proj-", "docs"},   {"OpenAi", "sk-", "learn"},
        {"Anthropic", "sk-ant-", "docs"},     {"StripeLive", "sk_live_", "env"},
        {"StripeTest", "sk_test_", "env"},    {"Aws", "AKIA", "notes"},
        {"GithubPat", "ghp_", "lookup"},      {"GithubOauth", "gho_", "lookup"},
        {"GithubFine", "github_pat_", "docs"}, {"SlackBot", "xoxb-", "docs"},
        {"SlackUser", "xoxp-", "docs"},       {"SlackApp", "xoxa-", "docs"},
        {"SlackRefresh", "xoxr-", "docs"},    {"SlackSecret", "xoxs-", "docs"},
        {"Gitlab", "glpat-", "notes"},        {"Google", "AIza", "notes"},
        {"Subq", "subq_", "docs"},
    };
    for (const FamilyCase& c : kFamilies) {
        expect_v58_blocks(std::string("V58_Family_") + c.name,
                          std::string("const char* v = \"") + c.prefix +
                              kFamilySecretBody + "\";\n",
                          "");
        expect_v58_clean(std::string("V58_Benign_") + c.name,
                         std::string("const char* v = \"") + c.prefix + c.benign_body +
                             "\";\n",
                         "");
    }
}

/* Reference reader with the pre-fix rule: the quote must open on the same
 * line as `=`.  Kept as a negative control so the multi-line test proves the
 * detector, not the fixture, does the work. */
bool same_line_only_secret_assignment(std::string_view text) {
    const std::size_t eq = text.find('=');
    if (eq == std::string_view::npos) return false;
    std::size_t i = eq + 1;
    while (i < text.size() && (text[i] == ' ' || text[i] == '\t')) ++i;
    if (i >= text.size() || (text[i] != '"' && text[i] != '\'')) return false;
    const char quote = text[i++];
    std::size_t n = 0;
    while (i < text.size() && text[i] != quote && text[i] != '\n') {
        ++i;
        ++n;
    }
    return n >= 20;
}

void test_v58_multiline_assignment() {
    std::cout << "\n-- V58 multi-line secret assignment --\n";
    const std::string multiline = "token =\n  \"aB3xK9mQ2pL7vN4rT8wY1zC6\"\n";
    expect_v58_blocks("V58_MultilineSecret", "", multiline);

    /* Benign multi-line assignments stay clean: a long path with no digit and
     * a printf format string. */
    expect_v58_clean("V58_MultilineBenignPath", "",
                     "token =\n  \"/usr/local/lib/cyber_harness/credentials/session_cache\"\n");
    expect_v58_clean("V58_MultilineBenignFormat", "",
                     "token =\n  \"%s/%s/cyber_harness_agent_config_auditor\"\n");

    /* Bounded lookahead: a quote three lines below is not joined. */
    expect_v58_clean("V58_MultilineTooFar", "",
                     "token =\n\n\n  \"aB3xK9mQ2pL7vN4rT8wY1zC6\"\n");

    /* Negative control: same-line-only reading misses the multi-line secret
     * but still catches the same-line form. */
    check(!same_line_only_secret_assignment(multiline),
          "V58_Multiline_SameLineOnlyMisses");
    check(same_line_only_secret_assignment(
              "token = \"aB3xK9mQ2pL7vN4rT8wY1zC6\"\n"),
          "V58_SameLine_SameLineOnlyCatches");
}

void test_memory_safety_detectors() {
    std::cout << "\n-- memory-safety detectors (V61..V72) --\n";

    /* V61 use-after-free: a freed pointer is dereferenced. */
    expect_blocks("V61_UseAfterFree",
                  "void f() {\n"
                  "    char* p = (char*)malloc(16);\n"
                  "    free(p);\n"
                  "    p[0] = 'x';\n"
                  "}\n",
                  "V61", "Use-after-free");
    expect_clean("V61_ReallocatedBeforeUse",
                 "void f() {\n"
                 "    char* p = (char*)malloc(16);\n"
                 "    free(p);\n"
                 "    p = (char*)malloc(16);\n"
                 "    p[0] = 'x';\n"
                 "    free(p);\n"
                 "}\n");
    expect_clean("V61_FreeThenClear",
                 "void f() {\n"
                 "    char* p = (char*)malloc(16);\n"
                 "    free(p);\n"
                 "    p = nullptr;\n"
                 "}\n");

    /* V62 double free: the same pointer freed twice with no reassignment. */
    expect_blocks("V62_DoubleFree",
                  "void f() {\n"
                  "    char* p = (char*)malloc(8);\n"
                  "    free(p);\n"
                  "    free(p);\n"
                  "}\n",
                  "V62", "Double free");
    expect_clean("V62_ReallocBetweenFrees",
                 "void f() {\n"
                 "    char* p = (char*)malloc(8);\n"
                 "    free(p);\n"
                 "    p = (char*)malloc(8);\n"
                 "    free(p);\n"
                 "}\n");
    expect_clean("V62_FreeThenNull",
                 "void f() {\n"
                 "    char* p = (char*)malloc(8);\n"
                 "    free(p);\n"
                 "    p = nullptr;\n"
                 "    free(p);\n"
                 "}\n");

    /* V63 buffer overflow write. */
    expect_blocks("V63_StrcpyOverflow",
                  "void f(const char* s) {\n"
                  "    char buf[8];\n"
                  "    strcpy(buf, s);\n"
                  "}\n",
                  "V63", "Unbounded write");
    expect_blocks("V63_IndexWriteOverflow",
                  "void f() {\n"
                  "    char buf[4];\n"
                  "    buf[4] = 0;\n"
                  "}\n",
                  "V63", "Out-of-bounds array write");
    expect_clean("V63_SnprintfBounded",
                 "void f(const char* s) {\n"
                 "    char buf[8];\n"
                 "    snprintf(buf, sizeof(buf), \"%s\", s);\n"
                 "}\n");
    expect_clean("V63_StrncpyNearMiss",
                 "void f(const char* s) {\n"
                 "    char buf[8];\n"
                 "    strncpy(buf, s, sizeof(buf) - 1);\n"
                 "    buf[7] = 0;\n"
                 "}\n");

    /* V64 buffer overflow read. */
    expect_blocks("V64_MemcpyReadOverflow",
                  "void f(void* dst) {\n"
                  "    char buf[8];\n"
                  "    memcpy(dst, buf, 64);\n"
                  "}\n",
                  "V64", "memcpy overflow read");
    expect_blocks("V64_IndexReadOverflow",
                  "int f() {\n"
                  "    int a[4] = {1, 2, 3, 4};\n"
                  "    return a[4];\n"
                  "}\n",
                  "V64", "Out-of-bounds array read");
    expect_clean("V64_ExactMemcpy",
                 "void f(void* dst) {\n"
                 "    char buf[8];\n"
                 "    memcpy(dst, buf, 8);\n"
                 "}\n");
    expect_clean("V64_SizeofMemcpy",
                 "void f(void* dst) {\n"
                 "    char buf[8];\n"
                 "    memcpy(dst, buf, sizeof(buf));\n"
                 "}\n");

    /* V65 null dereference. */
    expect_blocks("V65_NullDeref",
                  "void f() {\n"
                  "    int* p = nullptr;\n"
                  "    *p = 42;\n"
                  "}\n",
                  "V65", "Null pointer dereference");
    expect_clean("V65_GuardedDeref",
                 "void f() {\n"
                 "    int* p = nullptr;\n"
                 "    if (p) { *p = 42; }\n"
                 "}\n");
    expect_clean("V65_AssignedBeforeDeref",
                 "void f() {\n"
                 "    int* p = nullptr;\n"
                 "    p = new int(7);\n"
                 "    *p = 42;\n"
                 "    delete p;\n"
                 "}\n");

    /* V66 non-literal format string. */
    expect_blocks("V66_FormatString",
                  "void f(const char* msg) {\n"
                  "    printf(msg);\n"
                  "}\n",
                  "V66", "Non-literal format string");
    expect_clean("V66_LiteralFormat",
                 "void f(const char* msg) {\n"
                 "    printf(\"%s\", msg);\n"
                 "}\n");
    expect_clean("V66_LiteralFormatWithArgs",
                 "void f() {\n"
                 "    printf(\"%d\\n\", 42);\n"
                 "}\n");

    /* V67 uninitialized scalar read. */
    expect_blocks("V67_UninitializedRead",
                  "int f() {\n"
                  "    int x;\n"
                  "    return x;\n"
                  "}\n",
                  "V67", "Read of uninitialized");
    expect_clean("V67_Initialized",
                 "int f() {\n"
                 "    int x = 0;\n"
                 "    return x;\n"
                 "}\n");
    expect_clean("V67_AssignedBeforeRead",
                 "int f() {\n"
                 "    int x;\n"
                 "    x = 5;\n"
                 "    return x;\n"
                 "}\n");
    expect_clean("V67_StructMemberIsNotLocal",
                 "struct SplitMix {\n"
                 "    unsigned long long state;\n"
                 "    unsigned long long next() {\n"
                 "        state += 0x9E3779B97F4A7C15ull;\n"
                 "        return state;\n"
                 "    }\n"
                 "};\n");
    expect_clean("V11_CleanCTime",
                 "#include <ctime>\n"
                 "int f() { return 0; }\n");

    expect_blocks("V67_StructMemberFunctionLocalStillBlocks",
                  "struct S {\n"
                  "    int z;\n"
                  "    int f() {\n"
                  "        int y;\n"
                  "        return y + z;\n"
                  "    }\n"
                  "};\n",
                  "V67", "Read of uninitialized 'y'");

    /* V68 insecure temporary file. */
    expect_blocks("V68_Tmpnam",
                  "void f() {\n"
                  "    char name[64];\n"
                  "    tmpnam(name);\n"
                  "}\n",
                  "V68", "tmpnam");
    expect_blocks("V68_FixedTmpFopen",
                  "void f() {\n"
                  "    FILE* fp = fopen(\"/tmp/cyber.pid\", \"w\");\n"
                  "    if (!fp) return;\n"
                  "    fclose(fp);\n"
                  "}\n",
                  "V68", "without O_EXCL");
    expect_clean("V68_MkstempChecked",
                 "int f() {\n"
                 "    char tmpl[] = \"/tmp/cyberXXXXXX\";\n"
                 "    int fd = mkstemp(tmpl);\n"
                 "    if (fd < 0) return -1;\n"
                 "    close(fd);\n"
                 "    return 0;\n"
                 "}\n");
    expect_clean("V68_OpenExclusive",
                 "int f(const char* path) {\n"
                 "    int r = open(path, O_CREAT | O_EXCL | O_WRONLY, 0600);\n"
                 "    if (r < 0) return -1;\n"
                 "    close(r);\n"
                 "    return 0;\n"
                 "}\n");

    /* V69 symlink following. */
    expect_blocks("V69_StatThenOpen",
                  "int f(const char* path) {\n"
                  "    struct stat st;\n"
                  "    stat(path, &st);\n"
                  "    int r = open(path, O_RDONLY);\n"
                  "    close(r);\n"
                  "    return r;\n"
                  "}\n",
                  "V69", "without O_NOFOLLOW");
    expect_clean("V69_LstatOpenNofollow",
                 "int f(const char* path) {\n"
                 "    struct stat st;\n"
                 "    if (lstat(path, &st) != 0) return -1;\n"
                 "    int r = open(path, O_RDONLY | O_NOFOLLOW);\n"
                 "    close(r);\n"
                 "    return r;\n"
                 "}\n");
    expect_clean("V69_LstatRejectsSymlink",
                 "int f(const char* path) {\n"
                 "    struct stat st;\n"
                 "    if (lstat(path, &st) != 0) return -1;\n"
                 "    if (S_ISLNK(st.st_mode)) return -1;\n"
                 "    int r = open(path, O_RDONLY);\n"
                 "    close(r);\n"
                 "    return r;\n"
                 "}\n");

    /* V70 secret logging. */
    expect_blocks("V70_GetenvSecretLogged",
                  "void f() {\n"
                  "    const char* api_key = getenv(\"SUBQ_API_KEY\");\n"
                  "    printf(\"key=%s\\n\", api_key);\n"
                  "}\n",
                  "V70", "passed to a log sink");
    expect_clean("V70_NonSecretLogged",
                 "void f() {\n"
                 "    const char* user = getenv(\"USER\");\n"
                 "    printf(\"user=%s\\n\", user);\n"
                 "}\n");
    expect_clean("V70_SecretNotLogged",
                 "void f() {\n"
                 "    const char* token = getenv(\"API_TOKEN\");\n"
                 "    set_header(token);\n"
                 "}\n");

    /* V71 unchecked allocation return. */
    expect_blocks("V71_MallocDeref",
                  "void f() {\n"
                  "    char* p = (char*)malloc(16);\n"
                  "    p[0] = 'x';\n"
                  "    free(p);\n"
                  "}\n",
                  "V71", "without a null check");
    expect_clean("V71_MallocChecked",
                 "void f() {\n"
                 "    char* p = (char*)malloc(16);\n"
                 "    if (!p) return;\n"
                 "    p[0] = 'x';\n"
                 "    free(p);\n"
                 "}\n");
    expect_clean("V71_MallocNotDeref",
                 "void f() {\n"
                 "    char* p = (char*)malloc(16);\n"
                 "    free(p);\n"
                 "}\n");

    /* V72 unbounded recursion. */
    expect_blocks("V72_NoProgress",
                  "int factorial(int n) {\n"
                  "    return n * factorial(n);\n"
                  "}\n",
                  "V72", "Unbounded recursion");
    expect_clean("V72_GuardedDecreasing",
                 "int factorial(int n) {\n"
                 "    if (n <= 1) return 1;\n"
                 "    return n * factorial(n - 1);\n"
                 "}\n");
    expect_clean("V72_DepthParameter",
                 "void walk(Node* node, int depth) {\n"
                 "    if (depth > 8) return;\n"
                 "    walk(node, depth + 1);\n"
                 "}\n");
}

} // namespace

int main() {
    std::cout << "== Fortress engines adjudication (R23 S2) ==\n";
    test_partition_changed_lines();
    test_baseline_relative();
    test_v10_file_global();
    test_v42_self_match();
    test_v11_cpp_typosquat();
    test_v58_credential_shape();
    test_v58_family_matrix();
    test_v58_multiline_assignment();
    test_memory_safety_detectors();
    test_evidence_and_persistence();
    std::cout << "\nSummary: " << g_pass << " passed, " << g_fail << " failed.\n";
    return g_fail == 0 ? 0 : 1;
}
