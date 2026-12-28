#pragma once

/*
 * Plan 41 residual closure: persistent long-horizon autonomous R&D loop.
 *
 * This module composes already-shipped Plan 41 primitives into a bounded,
 * multi-cycle R&D campaign with explicit Planner / Executor / Verifier / Memory
 * artifacts:
 *
 *   - ExperimentSpec (LH-05): hypothesis, matched control, kill line, retire
 *     condition, pre-registered alpha, max horizon, frozen `spec_sha256`;
 *     post-registration threshold edits fail closed.
 *   - E-value gate (LH-06): delegates to cyber::rd::evaluate_campaign for the
 *     anytime-valid sequential e-value over paired discordant outcomes.
 *   - Producer != judge (LH-07): the verifier refuses a self-graded adoption
 *     with "FAIL:producer-is-judge"; independent L5 verification also exists
 *     outside this TU (scripts/verify/verify_plan41_autonomous_rd_campaign.py).
 *   - Long-horizon Memory (LH-01..04): every cycle commits one sealed epoch
 *     into cyber::horizon::LongHorizonLedger (hash chain, invariants, dead
 *     ends, obligations, active hypotheses, token budget) and persists it as
 *     JSONL so a fresh process can verify the chain and resume.
 *   - Rights/export guard (Plan 19/41 law 6): every campaign artifact is
 *     screened by cyber::export_rights::assemble_export_manifest before a
 *     cycle is accepted; UnknownQuarantine / missing grant / secrets refuse.
 *
 * The campaign measures a real deterministic delayed-recall mechanism on an
 * owned repository corpus: ledger=ON retains facts across a long turn stream
 * through the real LongHorizonLedger; ledger=OFF keeps only a naive last-W
 * window. This is a classical CPU mechanism check, not a claim of LLM
 * reasoning or quantum speedup. A live-model / Vulkan autotune arm remains
 * typed NODATA in the closure receipt until a real measurement exists.
 */

#include "cyber/experiment_receipt.hpp"
#include "cyber/export_rights_guard.hpp"
#include "cyber/long_horizon_ledger.hpp"
#include "cyber/rd_experiment_loop.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::plan41::rdloop {

/* --------------------------------------------------------------- verdicts */

enum class LoopVerdict : std::uint8_t {
    Continue = 0,
    Adopt,
    RetireKill,
    NoDataInsufficientData,
    InvalidDesign,
};

using Verdict = LoopVerdict;

const char* loop_verdict_name(LoopVerdict v) noexcept;
LoopVerdict map_campaign_verdict(cyber::rd::CampaignVerdict v) noexcept;

struct ExperimentSpec;

/* LH-05/06 explicit e-value state over the pre-registered experiment spec.
 * The actual anytime-valid sequential e-value arithmetic stays in
 * cyber::rd::evaluate_campaign; this carries its state alongside the frozen
 * spec so the verifier/adoption gate can name it explicitly. */
struct EValueState {
    double      e_value = 1.0;
    double      threshold = 10.0;
    double      pre_registered_alpha = 0.10;
    bool        passed = false;
    std::uint32_t n_trials = 0;
    std::uint32_t discordant_wins = 0;
    std::uint32_t discordant_losses = 0;
    std::string verdict;
};

EValueState e_value_state_from_report(const ExperimentSpec& spec,
                                      const cyber::rd::CampaignReport& report);

struct ProducerJudgeCheck {
    bool        ok = false;
    std::string reason;
};

/* Plan 41 LH-07: producer and judge must be distinct non-empty planes.
 * Returns ok=false with reason "FAIL:producer-is-judge" when equal. */
ProducerJudgeCheck check_producer_judge(std::string_view producer_plane,
                                        std::string_view judge_plane);

/* --------------------------------------------------------- pre-registered */

struct ExperimentSpec {
    std::string campaign_id;
    std::string hypothesis_id;
    std::string knob_name = "ledger=ON";
    std::string matched_control_id = "ledger=OFF";
    double      min_lift_pp = 5.0;
    double      kill_line_pp = -5.0;
    double      alpha_e_threshold = 10.0;
    double      pre_registered_alpha = 0.10;
    std::uint32_t min_trials = 60;
    std::uint32_t max_truncated = 0;
    std::uint32_t max_horizon_rounds = 4;
    std::uint32_t trials_per_cycle = 16;
    std::uint32_t context_window = 8;
    std::uint64_t token_budget = 50000;
    std::uint64_t base_seed = 41001;
    std::string kill_line = "lift_pp <= 0 after min_trials or per-family regression below kill_line_pp";
    std::string retire_condition =
        "retire when lift <= 0 after min_trials; stop at max_horizon_rounds or token budget";
    std::vector<std::string> corpus_paths;
    std::vector<std::string> symbols;
    std::string corpus_snapshot_sha256;
    std::string spec_sha256;
};

std::string compute_spec_sha256(const ExperimentSpec& spec);
bool        seal_spec(ExperimentSpec& spec);
bool        verify_spec(const ExperimentSpec& spec, std::string* reason = nullptr);
std::string serialize_spec_json(const ExperimentSpec& spec);
bool        parse_spec_json(const std::string& json_text, ExperimentSpec& out,
                            std::string* err = nullptr);

/* ------------------------------------------------------------- workspace */

struct CorpusFile {
    std::string path;
    std::string sha256;
    std::uint64_t bytes = 0;
    std::uint64_t lines = 0;
    bool        pragma_once = false;
    std::vector<std::string> symbols_present;
};

struct CorpusSnapshot {
    std::vector<std::string> symbols;
    std::vector<CorpusFile>  files;
    std::string              payload_sha256;
};

bool        build_corpus_snapshot(const std::string& repo_root,
                                  const std::vector<std::string>& paths,
                                  const std::vector<std::string>& symbols,
                                  CorpusSnapshot* out,
                                  std::string* err = nullptr);
bool        verify_corpus_against_disk(const std::string& repo_root,
                                       const CorpusSnapshot& snap,
                                       std::string* err = nullptr);
std::string serialize_corpus_snapshot_json(const CorpusSnapshot& snap);
bool        parse_corpus_snapshot_json(const std::string& json_text,
                                       CorpusSnapshot& out,
                                       std::string* err = nullptr);

struct TrialTask {
    std::string task_id;
    std::string family;
    std::string key;
    std::string expected_value;
    std::uint32_t introduced_at = 0;
    std::uint32_t queried_at = 0;
    bool        delayed = false;
    std::uint64_t seed = 0;
};

struct TrialRecord {
    std::string task_id;
    std::string family;
    std::string key;
    std::string expected_value;
    std::uint32_t introduced_at = 0;
    std::uint32_t queried_at = 0;
    bool        delayed = false;
    std::uint64_t seed = 0;
    std::string on_answer;
    std::string off_answer;
    bool        on_pass = false;
    bool        off_pass = false;
    bool        truncated = false;
    std::uint64_t tokens = 0;
    std::string receipt_sha256;
};

bool        generate_tasks(const ExperimentSpec& spec,
                           const CorpusSnapshot& snap,
                           std::vector<TrialTask>* out,
                           std::string* err = nullptr);
bool        execute_trial(const TrialTask& task,
                          std::uint32_t context_window,
                          bool null_control,
                          TrialRecord* out,
                          std::string* err = nullptr);
bool        verify_trial_record(const TrialTask& task,
                                const TrialRecord& rec,
                                const CorpusSnapshot& snap,
                                std::uint32_t context_window,
                                bool null_control,
                                std::string* reason = nullptr);
std::string serialize_trial_json(const TrialRecord& rec);
bool        parse_trial_json(std::string_view line, TrialRecord& out,
                             std::string* err = nullptr);

/* --------------------------------------------------------------- campaign */

struct RightsGateResult {
    bool        allowed = false;
    std::string state;
};

/* Explicit export gate used for campaign artifacts and cut-wire tests. */
RightsGateResult gate_export(const std::string& material_id,
                             const std::string& content_sha256,
                             const std::string& provenance_sha256,
                             cyber::export_rights::MaterialRights rights,
                             bool owner_grant,
                             bool attribution_present,
                             std::uint64_t secret_findings,
                             bool export_eligible_claim = false);

struct CampaignOptions {
    std::string  repo_root = ".";
    std::string  dir; /* campaign artifact directory */
    ExperimentSpec spec;
    bool         resume = false;
    bool         null_control = false;
    /* 0 = run until a natural stop; >0 = pause after this many cycles in this
     * process (restart/resume evidence uses a fresh process for the rest). */
    std::uint32_t cycles_this_process = 0;
    std::string  producer_plane = "L2-autonomous-rd-executor";
    std::string  judge_plane = "L5-independent-verifier";
};

struct CycleSummary {
    std::uint32_t cycle = 0;
    std::string   verdict;
    std::string   plan41_verdict;
    double        e_value = 0.0;
    double        lift_pp = 0.0;
    std::uint32_t n_trials = 0;
    std::uint32_t cycle_trials = 0;
    std::uint64_t tokens_total = 0;
    std::string   epoch_id;
    std::string   epoch_receipt_sha256;
    std::string   verifier_payload_sha256;
    std::string   status;
};

struct CampaignResult {
    bool          ok = false;
    std::string   campaign_id;
    std::string   status;
    std::string   reason;
    std::string   spec_sha256;
    std::string   verdict;
    std::string   plan41_verdict;
    double        e_value = 1.0;
    double        lift_pp = 0.0;
    std::uint32_t n_trials = 0;
    std::uint32_t cycles_completed = 0;
    bool          resumed = false;
    std::uint64_t tokens_spent = 0;
    std::uint64_t tokens_budget = 0;
    std::string   ledger_tip_sha256;
    std::uint64_t ledger_epochs = 0;
    std::string   trials_sha256;
    std::string   artifacts_dir;
    std::vector<CycleSummary> cycles;
};

CampaignResult run_autonomous_campaign(const CampaignOptions& options,
                                       std::string* err = nullptr);
std::string    campaign_result_json(const CampaignResult& result);

} // namespace cyber::plan41::rdloop
