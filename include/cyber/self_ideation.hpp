#pragma once

// Self-ideation: the invention engine (Plan 25/26/28 direction, master loop).
//
// The harness should not need a human to name every improvement. This module
// turns the harness's own observations - MAG nodes that are NoData/unwired/
// contradictory, open plan gaps, recurring prompt themes, and clustered ledger
// failures - into seeds, applies a fixed set of ideation operators, critiques
// the results, and unifies the survivors into ONE architecture delta.
//
// The engine is MACRO and GRANULAR: every observation carries a Scale that
// mirrors the MAG NodeKinds (Plane down to Field/ConfigKey/Route/Table), a
// macro candidate decomposes into a bounded candidate TREE at the next scale
// down, and the acceptance test is chosen by scale.
//
// Honesty rules (AGENTS.md section 2):
//   - Novelty is never asserted. It is the measured token distance from the
//     plan corpus at the candidate's own granularity: for a granular candidate
//     the owning plan section/file text is used, with the global corpus as a
//     documented fallback. With no corpus it is NODATA:no-plan-corpus.
//   - Typed absence: empty seeds are NODATA:no-seeds; a seed without text is
//     skipped and reported as NODATA:no-seed-text; a candidate without an
//     acceptance test is rejected as NODATA:no-acceptance-test, and a scale
//     that cannot produce a test as NODATA:test-unresolvable-at-scale:<scale>.
//   - A line is never fabricated: target_line is either an explicit numeric
//     line from a seed or NODATA:line-unresolved.
//   - A candidate and a delta are proposals. The delta is a MAG/plan patch
//     SUMMARY: this module never edits a plan, a source file or the MAG.
//   - Deterministic: containers are ordered, scores are rounded to 6 decimals,
//     the delta hash is a canonical pre-order tree hash, and two equal inputs
//     produce byte-identical output.
//
// Scoring (documented, fixed):
//   score = 0.45 * novelty + 0.30 * value + 0.25 * feasibility
//   novelty     = 1 - max token Jaccard(candidate text, scoped plan signature)
//   feasibility = 0.45 (target exists) or 0.15 (new target) + 0.15 (symbol)
//                 + 0.10 per acceptance-test part (metric/control/threshold)
//                 + 0.05 (plane known) + 0.05 (plan known)
//   value       = 0.60 * min(1, weight/6) + 0.25 * evidence fraction
//                 + 0.15 * min(1, parents/2)
//
// Operators (deterministic mapping, see self_ideation.cpp):
//   INVERT     make the implicit assumption explicit and reverse it
//   GENERALIZE lift a specific fix to a mechanism
//   ANALOGIZE  map a mechanism from a workspace repo theme (a tag, no code)
//   COMBINE    fuse two seeds
//   REMOVE     drop a dependency or assumption
//   SCALE      what breaks at 10x
//   CLOSE-LOOP turn an open observation into a measured control

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "cyber/macro_graph.hpp"
#include "cyber/plan_gaps.hpp"

namespace cyber::invent {

/* ============================================================================
 * 1. Scale - the granularity ladder, mirroring the MAG NodeKinds
 * ========================================================================== */

enum class Scale {
    Plane = 0,
    Plan,
    Section,
    Component,
    Module,
    File,
    Class,
    Function,
    Symbol,
    Field,
    ConfigKey,
    Route,
    Table
};

inline constexpr Scale kAllScales[] = {
    Scale::Plane,    Scale::Plan,    Scale::Section, Scale::Component, Scale::Module,
    Scale::File,     Scale::Class,   Scale::Function, Scale::Symbol,   Scale::Field,
    Scale::ConfigKey, Scale::Route,  Scale::Table};

const char* scale_name(Scale scale) noexcept;

// Decomposition order: Plane(0) -> Plan -> Component -> Section -> Module ->
// File -> Class -> Function -> Symbol -> Field -> ConfigKey -> Route -> Table.
// A child always has a strictly greater rank than its parent.
int scale_rank(Scale scale) noexcept;

// Total mapping: every MAG NodeKind maps to exactly one Scale.
//   Plane->Plane, Plan/Requirement/Goal->Plan, Component/Capability->Component,
//   Section/WorkItem->Section, Module/Namespace->Module, SourceUnit->File,
//   Class/Enum/Struct/Trait->Class, Function/Test/Macro->Function,
//   Symbol/Receipt->Symbol, Field->Field, ConfigKey->ConfigKey, Route->Route,
//   Table->Table, Invariant->Field.
Scale scale_for_node_kind(arch::NodeKind kind) noexcept;

bool is_macro_scale(Scale scale) noexcept;  // Plane, Plan, Component, Section
bool is_file_scale(Scale scale) noexcept;   // Module, File
bool is_class_scale(Scale scale) noexcept;  // Class, Table
bool is_unit_scale(Scale scale) noexcept;   // Function, Symbol, Field, ConfigKey, Route

/* ============================================================================
 * 2. Seeds - the raw observations the engine reasons over
 * ========================================================================== */

struct Seed {
    std::string id;
    // gap | prompt-theme | failure | invariant | capability
    std::string kind;
    std::string text;
    std::string target_file;
    std::string target_symbol;
    // Explicit numeric line when known; empty otherwise (never guessed).
    std::string target_line;
    // Enclosing class/namespace when known; empty otherwise.
    std::string enclosing;
    std::string plane;
    std::string plan;
    std::string evidence;
    std::uint32_t weight = 1;
    Scale scale = Scale::Component;
};

// Project MAG nodes into seeds. A NoData node becomes a `gap` seed, every id in
// `contradiction_ids` an `invariant` seed, every id in `unwired_ids` a
// `capability` seed. Each seed's Scale is scale_for_node_kind(node.kind).
// `target_file`/`symbol`/`line`/`enclosing` are read only from the node attrs
// with those exact keys; nothing is guessed. Result sorted by seed id.
std::vector<Seed> collect_mag_seeds(const std::vector<arch::Node>& nodes,
                                   const std::vector<std::string>& contradiction_ids,
                                   const std::vector<std::string>& unwired_ids);

// Project the sibling plan-gap register (cyber::gaps::PlanGap). IMPLEMENTED rows
// are closed and skipped. Weight: TARGET=3, NODATA=2, PARTIAL=1. Scale is
// Symbol when a target symbol exists, else File when a target file exists, else
// Plan. A trailing `:NN` in the evidence is the only accepted line source.
// Sorted by id.
std::vector<Seed> collect_plan_gap_seeds(const std::vector<gaps::PlanGap>& gaps);

struct PromptTheme {
    std::string title;
    std::string domain;
    std::string evidence;
};

// One `prompt-theme` seed per theme at Section scale, weight 1. Sorted by id.
std::vector<Seed> collect_prompt_theme_seeds(const std::vector<PromptTheme>& themes);

struct FailureFamily {
    std::string family;
    std::string kind;
    std::string target_file;
    std::string target_symbol;
    std::string evidence;
    std::uint32_t count = 1;
};

// One `failure` seed per family, weight = min(5, max(1, count)). Scale is Symbol
// when a target symbol exists, else File when a target file exists, else
// Component. Sorted by id.
std::vector<Seed> collect_failure_seeds(const std::vector<FailureFamily>& families);

// Cheap plan-corpus signature: for every *.md under `plans_dir` (recursive,
// sorted) the file name plus each line starting with '#', limited to the first
// 400 lines of each file. No body prose is read. Unreadable files contribute
// nothing; a missing directory yields an empty vector.
std::vector<std::string> collect_plan_signatures(const std::string& plans_dir);

/* ============================================================================
 * 3. Operators
 * ========================================================================== */

enum class Operator { Invert = 0, Generalize, Analogize, Combine, Remove, Scale, CloseLoop };

const char* operator_name(Operator op) noexcept;

inline constexpr Operator kAllOperators[] = {
    Operator::Invert,   Operator::Generalize, Operator::Analogize, Operator::Combine,
    Operator::Remove,   Operator::Scale,      Operator::CloseLoop};

/* ============================================================================
 * 4. Candidates
 * ========================================================================== */

struct Candidate {
    std::string id;
    std::string title;
    std::string thesis;
    std::string operator_name;
    // Provenance of the idea: "llm_frontier" | "native_gap" | "sheaf_h1" |
    // "template_fallback". A deterministic template is always
    // template_fallback; a proposer idea keeps ProposedIdea::origin (default
    // llm_frontier). Ranking never lets a template displace a proposal.
    std::string origin;
    std::vector<std::string> parent_seeds;
    Scale scale = Scale::Component;
    std::string plane;
    std::string plan;
    std::string target_file;
    std::string target_symbol;
    // Numeric line, or NODATA:line-unresolved. Never fabricated.
    std::string target_line = "NODATA:line-unresolved";
    // Enclosing class/namespace when known; empty otherwise.
    std::string enclosing;
    double novelty = 0.0;
    double feasibility = 0.0;
    double value = 0.0;
    double score = 0.0;
    std::vector<std::string> assumptions;
    std::vector<std::string> critique;
    // Non-empty for a valid candidate: "metric=...; control=...; threshold=...".
    std::string acceptance_test;
    // CANDIDATE | NODATA:<reason>
    std::string verdict;
    // LEAF | DECOMPOSED:<n> | NODATA:no-granular-seeds
    std::string decomposition = "LEAF";
    // Granular children, bounded by kMaxTreeDepth / kMaxTreeNodes.
    std::vector<Candidate> children;
};

// Bounds for hierarchical decomposition (documented, enforced):
//   - the root is depth 0, children go down to depth kMaxTreeDepth;
//   - a whole tree has at most kMaxTreeNodes nodes;
//   - at most kMaxChildrenPerScale children per parent.
inline constexpr std::size_t kMaxTreeDepth = 4;
inline constexpr std::size_t kMaxTreeNodes = 64;
inline constexpr std::size_t kMaxChildrenPerScale = 2;

// 1 - max token Jaccard against the plan signatures, rounded to 6 decimals.
// An empty corpus or empty text returns 0 (typed absence is carried by the
// candidate verdict, never by a novelty claim).
double novelty_distance(const std::string& text, const std::vector<std::string>& plan_signatures);

// Cluster key used by unify(): for a macro scale "<plane>|macro|<target area>",
// for a granular scale "<plane>|<scale>|<file>|<symbol>|<line>|<enclosing>".
std::string cluster_key(const Candidate& candidate);

// Appends three deterministic critics (assumption, evidence, reuse) and sets
// the verdict. An empty acceptance_test is rejected with
// NODATA:no-acceptance-test, or NODATA:test-unresolvable-at-scale:<scale> when
// the candidate has no resolvable target at a unit scale.
void cross_critique(Candidate& candidate, const std::vector<std::string>& plan_signatures);

// An idea proposed by an external ideator (an LLM, a heuristic, a script). It is
// only ever a PROPOSER: the deterministic machinery below still measures
// novelty, feasibility and value, critiques the acceptance test and ranks the
// result. `scale` is a scale name (see scale_name); an unknown or empty name
// defaults to Symbol.
struct ProposedIdea {
    std::string title;
    std::string thesis;
    std::string acceptance_test;
    std::string target_file;
    std::string target_symbol;
    std::string scale;
    std::string rationale;
    // Provenance carried onto the measured Candidate. The plan's vocabulary is
    // llm_frontier | native_gap | sheaf_h1 | template_fallback; a proposer idea
    // defaults to llm_frontier and an empty value is normalized to it.
    std::string origin = "llm_frontier";
};

// Called at most once by invent() with the usable seeds. `max_ideas` mirrors
// max_candidates (0 = unbounded). A typed absence the proposer cannot produce
// may be written to `nodata`; invent() accumulates it with its own reasons.
using IdeationProposer = std::function<std::vector<ProposedIdea>(
    const std::vector<Seed>& seeds, std::size_t max_ideas, std::string* nodata)>;

// Invent up to `max_candidates` (0 = unbounded, and the default: there is no
// static candidate ceiling) deduplicated top-level candidates, each expanded
// into a bounded candidate tree. `nodata`, when non-null, receives a typed
// reason when the pool cannot be measured:
// NODATA:no-seeds, NODATA:no-seed-text, NODATA:no-plan-corpus.
// When `proposer` is set it is called once and every proposal is converted
// through the same measurement path. Proposals are processed FIRST and claim
// their targets; deterministic templates are then built only for seed nodes no
// proposal covered, so a template can never reject or displace a proposal.
// Rejections are accumulated in `nodata`:
// NODATA:proposal:empty (empty title/thesis), NODATA:proposal:vacuous-acceptance
// (missing test, no metric/threshold/control, a control equal to the candidate,
// or a test cross_critique rejects) and NODATA:proposal:duplicate (an earlier
// proposal already produced the same identity). Identity is the real target
// (normalized file + symbol); a macro idea with no target is keyed on its FULL
// normalized title, so distinct macro ideas never collide on a "|||" key while
// an identical (file, symbol, title-slug) still dedupes. Proposals are ranked
// ahead of every template, so a candidate cap can only cut fallback templates.
std::vector<Candidate> invent(const std::vector<Seed>& seeds,
                              const std::vector<std::string>& plan_signatures,
                              std::size_t max_candidates = 0,
                              std::string* nodata = nullptr,
                              const IdeationProposer& proposer = {});

/* ============================================================================
 * 5. Unified architecture delta (summary only - never applied here)
 * ========================================================================== */

struct ArchitectureDelta {
    std::string id;
    std::string rationale;
    std::vector<Candidate> items;
    std::string plan_patch_summary;
    std::string delta_sha256;
};

// Keep the best CANDIDATE per cluster at every level of every tree (score desc,
// then id), sorted by cluster key. The SHA-256 is over a canonical pre-order
// tree text, so it is stable under input order. With nothing to keep the
// rationale and summary are NODATA:no-candidates and the hash is still defined.
ArchitectureDelta unify(const std::vector<Candidate>& candidates);

// Human-readable, deterministic tables for the operator console / receipts.
std::string candidate_table(const std::vector<Candidate>& candidates);
std::string candidate_tree_table(const std::vector<Candidate>& roots);
std::string delta_summary(const ArchitectureDelta& delta);

/* ============================================================================
 * 6. Open-ended R&D campaign portfolio
 *
 * The candidate engine above reasons over one delta at a time. This section
 * turns ideation into a PORTFOLIO: each seed is an invention proposal tagged
 * with a CampaignKind, scored for novelty against the EXISTING corpus (plan
 * titles, recon headlines, KG symbols), feasibility and expected value, then
 * deduplicated and ranked. It never claims a campaign will improve anything:
 * expected_value is a MODEL estimate, and every campaign carries a canary (a
 * cheap measurable check that would falsify it) and a retire condition.
 *
 * Novelty is measured, never asserted. With no corpus it is
 * NODATA:no-existing-corpus (novelty 0), never a pass.
 * ========================================================================== */

// The R&D portfolio. Count is the sentinel, never a campaign kind.
enum class CampaignKind {
    Kernel = 0,
    Memory,
    Verification,
    Discovery,
    Simulation,
    Architecture,
    Audit,
    Frontier,
    Count
};

inline constexpr CampaignKind kAllCampaignKinds[] = {
    CampaignKind::Kernel,    CampaignKind::Memory,    CampaignKind::Verification,
    CampaignKind::Discovery, CampaignKind::Simulation, CampaignKind::Architecture,
    CampaignKind::Audit,     CampaignKind::Frontier};

const char* campaign_kind_name(CampaignKind kind) noexcept;

// Prior weight of a kind in the expected-value MODEL (documented below).
double campaign_kind_prior(CampaignKind kind) noexcept;

// One entry of the existing corpus. `source` is plan | recon | kg.
struct CorpusEntry {
    std::string source;
    std::string text;
};

struct ExistingCorpus {
    std::vector<CorpusEntry> entries;
    std::vector<std::string> read_sources;    // e.g. "plan:/path", "kg:/path"
    std::vector<std::string> missing_sources; // NODATA:<reason>:<path>
};

// Corpus files are read at runtime from caller-supplied paths. Empty paths are
// skipped; an unreadable path is recorded as a typed absence, never as empty
// evidence of novelty. `kg_symbols_file` is one symbol per line.
struct CorpusPaths {
    std::string plans_dir;
    std::string recon_dir;
    std::string kg_symbols_file;
};

ExistingCorpus load_existing_corpus(const CorpusPaths& paths);

// Measured scores. `reason` is one of:
//   MODEL:...                  a real measurement (expected_value is a MODEL)
//   DUPLICATE:...              near/exact duplicate of an existing entry
//   NODATA:no-existing-corpus  novelty could not be measured
//   NODATA:no-seed-text        the seed carries no text
struct NoveltyScore {
    double novelty = 0.0;
    double feasibility = 0.0;
    double expected_value = 0.0;
    std::vector<std::string> nearest_existing;
    std::string reason;
};

struct InventionSeed {
    std::string id;
    std::string title;
    std::string mechanism;
    std::string why_now;
    std::string source;
    CampaignKind kind = CampaignKind::Kernel;
    std::vector<std::string> evidence;
    // Filled by invent(); a caller may pre-register them instead.
    NoveltyScore assessment;
    std::string canary;
    std::string retire;
    // Required for a Frontier campaign that carries no evidence.
    std::string kill_line;
};

struct InventOptions {
    std::vector<InventionSeed> seeds;
    ExistingCorpus corpus;
    // 0 = unbounded, matching the candidate engine.
    std::size_t max_campaigns = 16;
    // When true (default) a non-empty seed set is expanded so every
    // CampaignKind has at least one campaign, when sources allow.
    bool complete_portfolio = true;
};

// Documented, fixed MODEL scoring:
//   evidence_strength = 0.5 + 0.5 * min(1, evidence_count / 3)
//   impact            = campaign_kind_prior(kind) * evidence_strength
//   feasibility       = 0.40 * min(1, evidence_count / 3)
//                     + 0.25 * (mechanism non-empty)
//                     + 0.20 * (why_now non-empty)
//                     + 0.15 * (source non-empty)
//   expected_value    = clamp01(novelty * (0.5 + 0.5 * feasibility) * impact)
// expected_value is an ESTIMATE, not a claim: it ranks campaigns, it never
// asserts that one will improve the harness.
NoveltyScore score(const InventionSeed& seed, const ExistingCorpus& corpus);

// Expand (when complete_portfolio), generate canary/retire, reject a campaign
// with no evidence unless it is Frontier with a pre-registered kill line, score
// against the corpus, drop duplicates, dedupe, then sort by
// (expected_value desc, novelty desc, id) and cap at max_campaigns.
std::vector<InventionSeed> invent(const InventOptions& options);

// Ranked campaign receipt: kind | novelty | feasibility | expected value | title.
std::string campaign_table(const std::vector<InventionSeed>& campaigns);

// Raw observations that become InventionSeeds. Each list maps to a kind:
// bottlenecks -> Memory, recon mechanisms -> Discovery, KG gaps (symbols with
// no test) -> Verification, failed builds -> Kernel, operator prompts ->
// Architecture. Deterministic and sorted by id.
struct InventionSources {
    std::vector<std::string> bottlenecks;
    std::vector<std::string> recon_mechanisms;
    std::vector<std::string> kg_gap_symbols;
    std::vector<std::string> failed_builds;
    std::vector<std::string> operator_prompts;
};

std::vector<InventionSeed> collect_invention_seeds(const InventionSources& sources);

} // namespace cyber::invent
