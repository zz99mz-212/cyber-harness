#pragma once

/* ============================================================================
 * L5 Plan-vs-Code Completion & Gap Auditor (`cyber::metrology`)
 *
 * Read-only independent judge (producer_plane = "L5_JUDGE") that analyzes
 * architectural plans (Plan 30, Plan 31, and general numbered plans) against
 * the actual repository on disk:
 *   - file existence (including brace/range/glob path expansion),
 *   - Makefile & CMakeLists.txt registration parity,
 *   - build/ binary existence & staleness vs build/libcyber_harness.so & sources,
 *   - production call-graph reachability via EntropyRatchet (built_only_modules,
 *     orphaned_cli_flags, unreachable_prod_symbols),
 *   - VER-09 cut-wire registry reconciliation (CW_30_01..40, CW_31_01..50) with
 *     optional bounded --exec probe execution,
 *   - anti_slop tautology / clamped-assert audit on referenced tests,
 *   - certify-v1 (G01..G14) and certify-v2 (G15..G24) gate receipts with
 *     fresh-HEAD verification.
 *
 * Honesty rules (AGENTS.md §2 & §10):
 *   - Never claims DONE without observed execution (--exec PASS) or a fresh
 *     non-stale PASS gate receipt; fully-wired unexecuted items report
 *     IMPLEMENTED_UNVERIFIED.
 *   - Typed absence is always NODATA:<reason>, never 0 or PASS.
 *   - Every report is bound by a deterministic SHA-256 receipt (R19 compliant);
 *     verify_plan_audit_receipt_json() fails closed on any 1-bit tamper.
 * ========================================================================== */

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::metrology {

enum class AuditItemKind : std::uint8_t {
    Lane = 0,
    Requirement = 1,
    Cutwire = 2,
    Gate = 3,
};

enum class AuditStatus : std::uint8_t {
    Done = 0,
    ImplementedUnverified = 1,
    Partial = 2,
    NotStarted = 3,
    BlockedFail = 4,
    NoData = 5,
};

const char* audit_item_kind_name(AuditItemKind kind) noexcept;
const char* audit_status_name(AuditStatus status) noexcept;

struct PlanAuditItem {
    std::string id;
    std::string plan;
    AuditItemKind kind = AuditItemKind::Lane;
    std::string wave;
    std::string plane;
    std::string title;
    AuditStatus status = AuditStatus::NoData;
    std::string status_reason;
    std::vector<std::string> expected_files;
    std::vector<std::string> present_files;
    std::vector<std::string> missing_files;
    std::vector<std::string> unregistered_files;
    std::vector<std::string> built_only_files;
    std::vector<std::string> stale_binaries;
    std::vector<std::string> linked_cutwires;
    std::vector<std::string> linked_gates;
    std::vector<std::string> anti_slop_issues;
    std::vector<std::string> blockers;
    std::string verify_cmd;
};

struct RepoHygieneReport {
    std::string repo_root;
    std::string git_head_sha;
    std::int64_t git_head_epoch_s = -1;
    std::size_t git_dirty_files = 0;
    std::size_t makefile_lib_count = 0;
    std::size_t cmake_lib_count = 0;
    std::size_t makefile_test_count = 0;
    std::size_t cmake_test_count = 0;
    std::size_t p6_sealed_receipts = 0;
    std::uint64_t project_memory_db_bytes = 0;
    std::optional<std::uint64_t> unreachable_prod_symbols;
    std::string entropy_nodata;
    bool global_mavx2_makefile = false;
    bool global_mavx2_cmake = false;
    std::vector<std::string> unregistered_src_cpp;
    std::vector<std::string> makefile_cmake_drift;
    std::vector<std::string> unbuilt_test_bins;
    std::vector<std::string> stale_binaries;
    std::vector<std::string> built_only_modules;
    std::vector<std::string> orphaned_cli_flags;
    std::vector<std::string> anti_slop_violations;
};

struct PlanSummaryBucket {
    std::size_t total = 0;
    std::size_t done = 0;
    std::size_t implemented_unverified = 0;
    std::size_t partial = 0;
    std::size_t not_started = 0;
    std::size_t blocked_fail = 0;
    std::size_t nodata = 0;
};

struct NextAction {
    int priority = 0; // 1=hygiene/fail, 2=partial, 3=not-started, 4=unverified-ready
    std::string plan;
    std::string wave;
    std::string item_id;
    std::string status;
    std::string summary;
    std::vector<std::string> blockers;
    std::string verify_cmd;
};

struct PlanAuditDiff {
    std::string prev_receipt_sha256;
    std::string curr_receipt_sha256;
    std::vector<std::string> newly_done;
    std::vector<std::string> regressed;
    std::vector<std::string> improved;
    std::vector<std::string> added_items;
    std::vector<std::string> removed_items;
    std::vector<std::string> hygiene_deltas;
};

struct PlanAuditOptions {
    std::string repo_root = ".";
    std::vector<std::string> plans = {"30", "31"};
    std::string filter = "all"; // all|remaining|partial|failed|done|nodata
    std::string kind = "all";   // all|lane|req|cutwire|gate
    bool exec_probes = false;
    std::uint64_t probe_timeout_ms = 30000;
    bool run_entropy_scan = true;
    bool run_anti_slop_scan = true;
    bool require_fresh_head = true;
    std::size_t max_items = 0; // 0 = unlimited
};

struct PlanAuditReport {
    std::string schema = "cyber_plan_audit.v1";
    std::string producer_plane = "L5_JUDGE";
    RepoHygieneReport hygiene;
    PlanSummaryBucket overall;
    std::map<std::string, PlanSummaryBucket> by_plan;
    std::map<std::string, PlanSummaryBucket> by_kind;
    std::vector<PlanAuditItem> items;
    std::vector<NextAction> next_actions;
    std::vector<std::string> nodata;
    std::string receipt_sha256;
};

PlanAuditReport run_plan_audit(const PlanAuditOptions& opts);

std::string render_plan_audit_json(const PlanAuditReport& report,
                                   const PlanAuditOptions& view = {},
                                   const PlanAuditDiff* diff = nullptr);

std::string render_plan_audit_markdown(const PlanAuditReport& report,
                                       const PlanAuditOptions& view = {},
                                       const PlanAuditDiff* diff = nullptr);

std::string render_plan_audit_text(const PlanAuditReport& report,
                                   const PlanAuditOptions& view = {},
                                   const PlanAuditDiff* diff = nullptr);

/* Fail-closed SHA-256 verification of a rendered `cyber_plan_audit.v1` JSON
 * document. Any 1-bit tamper in the payload or receipt_sha256 returns false. */
bool verify_plan_audit_receipt_json(std::string_view json_text, std::string* err = nullptr);

/* Compares a previously saved `cyber_plan_audit.v1` JSON receipt (verified
 * fail-closed first) against `current`. */
bool compare_plan_audit_receipt(const std::string& prev_json_path,
                                const PlanAuditReport& current,
                                PlanAuditDiff& out,
                                std::string* err = nullptr);

/* CLI entrypoint for `cyber plan-audit`. */
int plan_audit_cli_main(int argc, char** argv);

} // namespace cyber::metrology
