#pragma once

/* ============================================================================
 * Deep Engineering Design Plan synthesis (cyber::design)
 *
 * The harness already routes work (plan_router), audits prose plans
 * (plan_audit) and judges architecture proposals (architecture_planner).
 * What it lacked was a production engineering-design step that turns a goal,
 * module or plane into a long-form, evidence-bound systems plan: current-state
 * evidence, architecture boundaries, interfaces/contracts, failure modes and
 * cut-wires, an R&D experiment protocol with matched controls and kill lines,
 * P0-P6 implementation phases, verification/oracle gates and traceability.
 *
 * Honesty rules:
 *   - Every factual line is grounded in a file read from the target repo and
 *     carries its relative path, size and SHA-256. A missing input is a typed
 *     NODATA:<reason>, never an invented fact.
 *   - The emitted document is DESIGN-ONLY. It is a plan, not a receipt: no
 *     execution claim, no fabricated GREEN, no achieved bar. Bar tiers stay
 *     TARGET until a SHA-bound receipt exists.
 *   - Deterministic: equal goal + equal evidence => byte-identical markdown
 *     and SHA-256, independent of directory traversal order.
 * ========================================================================== */

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::design {

struct DesignGoal {
    std::string              id;
    std::string              title;
    std::string              statement;
    std::string              target_file;
    std::string              target_symbol;
    std::string              master_plane;
    std::string              owning_plan;
    std::string              compile_cmd;
    std::string              test_cmd;
    std::string              bench_cmd;
    std::vector<std::string> success_criteria;
};

struct DesignOptions {
    std::vector<std::string> source_roots = {"include/cyber", "src"};
    std::size_t              max_source_files = 48;
    std::size_t              max_test_files   = 32;
    std::size_t              max_header_files = 24;
    std::size_t              max_plan_refs    = 12;
    std::size_t              max_symbols      = 64;
    std::size_t              max_file_bytes   = 512 * 1024;
    std::size_t              max_total_bytes  = 8 * 1024 * 1024;
};

struct EvidenceFact {
    std::string   path;   /* relative to repo root when inside it */
    std::string   kind;   /* source | test | header | plan (+ :truncated) */
    std::uint64_t bytes = 0;
    std::string   sha256;
};

struct DesignEvidence {
    std::string               repo_root;
    std::string               git_head;
    std::string               evidence_sha256;
    std::vector<EvidenceFact> facts;
    std::vector<std::string>  symbols;
    std::vector<std::string>  plan_refs;
    std::vector<std::string>  nodata;
};

struct DesignPlan {
    std::string    plan_id;
    std::string    title;
    std::string    status = "DRAFT:DESIGN-ONLY";
    std::string    sha256;
    std::size_t    sections     = 0;
    std::size_t    requirements = 0;
    std::size_t    cutwires     = 0;
    std::size_t    kill_gates   = 0;
    std::size_t    lines        = 0;
    DesignEvidence evidence;
    std::string    markdown;
};

/* Reads bounded, sorted evidence from the target repository. Never mutates. */
DesignEvidence gather_evidence(const DesignGoal& goal, const std::string& repo_root,
                               const DesignOptions& options = {});

/* Deterministic long-form design document from a goal and its evidence. */
DesignPlan synthesize_design_plan(const DesignGoal& goal, const DesignEvidence& evidence);

/* Writes <repo_root>/.cyber/design_plans/<stable-name>.md atomically. */
bool write_design_plan(const std::string& repo_root, const DesignPlan& plan,
                       std::string* out_path = nullptr, std::string* err = nullptr);

/* Compact engineering contract extracted from a persisted design-plan markdown
 * for injection into synthesis/repair prompts: thesis, architecture
 * boundaries, failure modes/cut-wires, P0-P6 phases, verification/oracle plan
 * and traceability. Bounded to max_bytes; deterministic; empty input returns
 * empty. This is still a plan excerpt, never a receipt or execution claim. */
std::string design_plan_engineering_brief(std::string_view markdown,
                                          std::size_t max_bytes = 7000);

std::string design_plan_filename(const DesignPlan& plan);
std::string slugify(std::string_view text, std::size_t max_len = 40);

} // namespace cyber::design
