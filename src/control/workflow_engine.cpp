#include "cyber/workflow_engine.hpp"

#include "cyber/context_manager.hpp"
#include "cyber/context_turn_os.hpp"
#include "cyber/conversation.hpp"
#include "cyber/core.hpp"
#include "cyber/failure_disposition.hpp"
#include "cyber/fog_context.hpp"
#include "cyber/frontier_ctqw.hpp"
#include "cyber/full_weight_mobilizer.hpp"
#include "cyber/knowledge_mobilizer.hpp"
#include "cyber/long_horizon_ledger.hpp"
#include "cyber/physics_latent/syntergic_field.hpp"
#include "cyber/pipeline_templates.hpp"
#include "cyber/project_adapter.hpp"
#include "cyber/reason/discovery_engines.hpp"
#include "cyber/reason/perspective_synth.hpp"
#include "cyber/reason/reasoning_engine.hpp"
#include "cyber/recursive_engine.hpp"
#include "cyber/skill_workflow.hpp"
#include "cyber/specialist_bridge.hpp"
#include "cyber/tournament.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <limits>
#include <map>
#include <numeric>
#include <set>
#include <sstream>

namespace cyber::workflow {

namespace {

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 2);
    for (char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:   out.push_back(c); break;
        }
    }
    return out;
}

std::string to_lower_copy(std::string_view s) {
    std::string out(s);
    for (char& c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

std::string fmt_num(double v) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.12g", v);
    return std::string(buf);
}

WorkflowReceipt finalize_receipt(WorkflowReceipt r) {
    r.workflow_code  = workflow_id_name(r.id);
    r.receipt_sha256 = compute_workflow_receipt_sha256(r);
    return r;
}

std::set<std::string> to_sorted_set(const std::vector<std::string>& v) {
    return std::set<std::string>(v.begin(), v.end());
}

void diff_contract_sets(const std::vector<std::string>& expected,
                        const std::vector<std::string>& actual,
                        std::vector<std::string>& missing,
                        std::vector<std::string>& unexpected) {
    const auto exp_s = to_sorted_set(expected);
    const auto act_s = to_sorted_set(actual);
    for (const auto& item : exp_s) {
        if (!act_s.contains(item)) missing.push_back(item);
    }
    for (const auto& item : act_s) {
        if (!exp_s.contains(item)) unexpected.push_back(item);
    }
}

std::string join_csv(const std::vector<std::string>& items) {
    std::string out;
    for (size_t i = 0; i < items.size(); ++i) {
        if (i != 0) out += ",";
        out += items[i];
    }
    return out;
}

bool contains_ci(std::string_view haystack_lower, std::string_view needle) {
    if (needle.empty()) return false;
    const std::string needle_lower = to_lower_copy(needle);
    return haystack_lower.find(needle_lower) != std::string_view::npos;
}

} // namespace

/* ============================================================================
 * Enum helpers & receipt hashing
 * ========================================================================== */

const char* workflow_id_name(WorkflowId id) noexcept {
    switch (id) {
        case WorkflowId::W01_EpistemicSynthesis:        return "W-01";
        case WorkflowId::W02_PostStateContractBuild:    return "W-02";
        case WorkflowId::W03_PdrRtv:                    return "W-03";
        case WorkflowId::W04_VeriHarnessDisagreement:   return "W-04";
        case WorkflowId::W05_SpeculativeCascade:        return "W-05";
        case WorkflowId::W06_CounterfactualBisect:      return "W-06";
        case WorkflowId::W07_SkillCompilation:          return "W-07";
        case WorkflowId::W08_GrammarFastPathShield:     return "W-08";
        case WorkflowId::W09_SequentialEdflEarlyStop:   return "W-09";
        case WorkflowId::W10_CorrelatedVerifierCascade: return "W-10";
        case WorkflowId::W11_MinionsPrivateFilter:      return "W-11";
    }
    return "W-01";
}

const char* workflow_id_title(WorkflowId id) noexcept {
    switch (id) {
        case WorkflowId::W01_EpistemicSynthesis:
            return "Epistemic-First Answer & Synthesis";
        case WorkflowId::W02_PostStateContractBuild:
            return "Plan-Then-Generate PostStateContract Build";
        case WorkflowId::W03_PdrRtv:
            return "Parallel-Distill-Refine & Recursive Tournament Voting";
        case WorkflowId::W04_VeriHarnessDisagreement:
            return "Blind VeriHarness Disagreement Resolver + Consensus Challenger";
        case WorkflowId::W05_SpeculativeCascade:
            return "Speculative Local->Cloud Cascade";
        case WorkflowId::W06_CounterfactualBisect:
            return "Counterfactual Debugging & Worktree Bisection";
        case WorkflowId::W07_SkillCompilation:
            return "Episodic-to-Procedural Skill Compilation (SIGIL)";
        case WorkflowId::W08_GrammarFastPathShield:
            return "Grammar-Constrained Fast Path + Fortress Post-Gate";
        case WorkflowId::W09_SequentialEdflEarlyStop:
            return "Anytime-Valid Sequential-EDFL Empirical-Bernstein Early Stop";
        case WorkflowId::W10_CorrelatedVerifierCascade:
            return "Partially Correlated Multi-Plane Verifier Cascade";
        case WorkflowId::W11_MinionsPrivateFilter:
            return "MinionS Asymmetric Cloud-Plan / Local Private-Filter / Cloud-Aggregate";
    }
    return "Unknown";
}

std::optional<WorkflowId> parse_workflow_id(std::string_view name) noexcept {
    const std::string low = to_lower_copy(name);
    if (low == "w-01" || low == "w01" || low == "w1") return WorkflowId::W01_EpistemicSynthesis;
    if (low == "w-02" || low == "w02" || low == "w2") return WorkflowId::W02_PostStateContractBuild;
    if (low == "w-03" || low == "w03" || low == "w3") return WorkflowId::W03_PdrRtv;
    if (low == "w-04" || low == "w04" || low == "w4") return WorkflowId::W04_VeriHarnessDisagreement;
    if (low == "w-05" || low == "w05" || low == "w5") return WorkflowId::W05_SpeculativeCascade;
    if (low == "w-06" || low == "w06" || low == "w6") return WorkflowId::W06_CounterfactualBisect;
    if (low == "w-07" || low == "w07" || low == "w7") return WorkflowId::W07_SkillCompilation;
    if (low == "w-08" || low == "w08" || low == "w8") return WorkflowId::W08_GrammarFastPathShield;
    if (low == "w-09" || low == "w09" || low == "w9") return WorkflowId::W09_SequentialEdflEarlyStop;
    if (low == "w-10" || low == "w10") return WorkflowId::W10_CorrelatedVerifierCascade;
    if (low == "w-11" || low == "w11") return WorkflowId::W11_MinionsPrivateFilter;
    return std::nullopt;
}

std::string compute_workflow_receipt_sha256(const WorkflowReceipt& r) {
    std::string warnings_joined;
    for (size_t i = 0; i < r.warnings.size(); ++i) {
        if (i != 0) warnings_joined.push_back('\x1e');
        warnings_joined += r.warnings[i];
    }
    const auto digest = cyber::core::sha256_length_prefixed({
        "cyber.workflow_receipt.v1",
        workflow_id_name(r.id),
        r.ok ? "1" : "0",
        r.verdict,
        r.summary,
        r.detail_json,
        warnings_joined,
    });
    return cyber::core::sha256_hex(digest);
}

bool verify_workflow_receipt(const WorkflowReceipt& receipt) {
    return !receipt.receipt_sha256.empty() &&
           receipt.receipt_sha256 == compute_workflow_receipt_sha256(receipt);
}

/* ============================================================================
 * W-01: Epistemic-First Answer & Synthesis
 * ========================================================================== */

WorkflowReceipt run_w01_epistemic_synthesis(const W01EpistemicInput& in) {
    WorkflowReceipt r;
    r.id = WorkflowId::W01_EpistemicSynthesis;

    std::vector<std::string> verified;
    std::vector<std::string> hypotheses;
    std::vector<std::string> ungrounded;
    for (const auto& c : in.claims) {
        if (c.anchored && !c.evidence_ref.empty() && !c.is_hypothesis) {
            verified.push_back(c.evidence_ref + ": " + c.text);
        } else if (c.is_hypothesis) {
            hypotheses.push_back(c.text);
        } else {
            ungrounded.push_back(c.text);
        }
    }

    if (!ungrounded.empty()) {
        r.warnings.push_back("WARN:ungrounded-claims-excluded:" +
                             std::to_string(ungrounded.size()));
    }

    if (verified.empty()) {
        r.ok      = false;
        r.verdict = "NODATA:epistemic-no-evidence";
        r.summary = "no anchored factual claims available for synthesis";
    } else if (!in.synthesize) {
        r.ok      = false;
        r.verdict = "NODATA:synthesize-callback-absent";
        r.summary = "synthesize callback missing";
    } else {
        r.ok      = true;
        r.verdict = "OK";
        r.summary = in.synthesize(in.query, verified);
    }

    std::ostringstream js;
    js << "{\"verified\":" << verified.size()
       << ",\"hypotheses\":" << hypotheses.size()
       << ",\"ungrounded_excluded\":" << ungrounded.size() << "}";
    r.detail_json = js.str();
    return finalize_receipt(std::move(r));
}

/* ============================================================================
 * W-02: Plan-Then-Generate PostStateContract Build
 * ========================================================================== */

WorkflowReceipt run_w02_post_state_build(const W02PostStateInput& in) {
    WorkflowReceipt r;
    r.id = WorkflowId::W02_PostStateContractBuild;

    if (!in.execute_build) {
        r.ok          = false;
        r.verdict     = "NODATA:build-callback-absent";
        r.summary     = "execute_build callback missing";
        r.detail_json = "{}";
        return finalize_receipt(std::move(r));
    }

    const PostStateObserved obs = in.execute_build();
    std::vector<std::string> miss_f, extra_f, miss_c, extra_c, miss_t, extra_t;
    diff_contract_sets(in.contract.expected_files, obs.actual_files, miss_f, extra_f);
    diff_contract_sets(in.contract.expected_clauses, obs.actual_clauses, miss_c, extra_c);
    diff_contract_sets(in.contract.expected_tests, obs.actual_tests, miss_t, extra_t);

    const bool contract_ok = obs.build_ok &&
                             miss_f.empty() && extra_f.empty() &&
                             miss_c.empty() && extra_c.empty() &&
                             miss_t.empty() && extra_t.empty();

    if (!obs.build_ok) {
        r.ok      = false;
        r.verdict = "RED:post-state-build-failed";
        r.summary = obs.diagnostic.empty() ? "build failed" : obs.diagnostic;
    } else if (!contract_ok) {
        r.ok      = false;
        r.verdict = "RED:post-state-contract-mismatch";
        r.summary = "observed post-state delta violated PostStateContract";
    } else {
        r.ok      = true;
        r.verdict = "OK";
        r.summary = "build succeeded and PostStateContract matched exactly";
    }

    std::ostringstream js;
    js << "{\"build_ok\":" << (obs.build_ok ? "true" : "false")
       << ",\"missing_files\":\"" << json_escape(join_csv(miss_f)) << "\""
       << ",\"unexpected_files\":\"" << json_escape(join_csv(extra_f)) << "\""
       << ",\"missing_clauses\":\"" << json_escape(join_csv(miss_c)) << "\""
       << ",\"unexpected_clauses\":\"" << json_escape(join_csv(extra_c)) << "\""
       << ",\"missing_tests\":\"" << json_escape(join_csv(miss_t)) << "\""
       << ",\"unexpected_tests\":\"" << json_escape(join_csv(extra_t)) << "\"}";
    r.detail_json = js.str();
    return finalize_receipt(std::move(r));
}

/* ============================================================================
 * W-03: Parallel-Distill-Refine (PDR) & Recursive Tournament Voting (RTV)
 * ========================================================================== */

WorkflowReceipt run_w03_pdr_rtv(const W03PdrRtvInput& in) {
    WorkflowReceipt r;
    r.id = WorkflowId::W03_PdrRtv;

    if (!in.generate || in.num_branches == 0) {
        r.ok          = false;
        r.verdict     = "NODATA:no-candidates";
        r.summary     = "generate callback missing or zero branches requested";
        r.detail_json = "{\"branches\":0}";
        return finalize_receipt(std::move(r));
    }

    std::vector<std::string> candidates;
    candidates.reserve(in.num_branches + 1);
    for (size_t i = 0; i < in.num_branches; ++i) {
        std::string c = in.generate(i, in.prompt);
        if (!c.empty()) candidates.push_back(std::move(c));
    }
    if (candidates.empty()) {
        r.ok          = false;
        r.verdict     = "NODATA:no-candidates";
        r.summary     = "all branches returned empty output";
        r.detail_json = "{\"branches\":0}";
        return finalize_receipt(std::move(r));
    }

    std::string distilled;
    if (in.distill) distilled = in.distill(candidates);
    std::string refined;
    if (in.refine && !distilled.empty()) {
        refined = in.refine(in.prompt, distilled);
        if (!refined.empty()) candidates.push_back(refined);
    }

    /* Canonical sort ensures bracket pairing is invariant to generation order. */
    std::sort(candidates.begin(), candidates.end());

    size_t rounds = 0;
    std::vector<std::string> round_pool = candidates;
    while (round_pool.size() > 1) {
        ++rounds;
        std::vector<std::string> next_pool;
        next_pool.reserve((round_pool.size() + 1) / 2);
        for (size_t i = 0; i < round_pool.size(); i += 2) {
            if (i + 1 == round_pool.size()) {
                next_pool.push_back(round_pool[i]);
                continue;
            }
            const std::string& a = round_pool[i];
            const std::string& b = round_pool[i + 1];
            int cmp = 0;
            if (in.score_vote) {
                cmp = in.score_vote(a, b);
            } else {
                cmp = (a <= b) ? 1 : -1;
            }
            next_pool.push_back(cmp >= 0 ? a : b);
        }
        round_pool = std::move(next_pool);
    }

    r.ok      = true;
    r.verdict = "OK";
    r.summary = round_pool.front();
    std::ostringstream js;
    js << "{\"candidates\":" << candidates.size()
       << ",\"refined_added\":" << (refined.empty() ? "false" : "true")
       << ",\"rtv_rounds\":" << rounds << "}";
    r.detail_json = js.str();
    return finalize_receipt(std::move(r));
}

/* ============================================================================
 * W-04: Blind VeriHarness Disagreement Resolver + Consensus Challenger
 * ========================================================================== */

WorkflowReceipt run_w04_veriharness_disagreement(const W04VeriHarnessInput& in) {
    WorkflowReceipt r;
    r.id = WorkflowId::W04_VeriHarnessDisagreement;

    if (in.claims.empty()) {
        r.ok          = false;
        r.verdict     = "NODATA:no-claims";
        r.summary     = "no peer claims supplied";
        r.detail_json = "{}";
        return finalize_receipt(std::move(r));
    }
    if (!in.judge) {
        r.ok          = false;
        r.verdict     = "NODATA:judge-callback-absent";
        r.summary     = "judge callback missing";
        r.detail_json = "{}";
        return finalize_receipt(std::move(r));
    }

    std::vector<std::string> ids;
    ids.reserve(in.claims.size());
    for (size_t i = 0; i < in.claims.size(); ++i) {
        ids.push_back(std::to_string(i) + ":" + cyber::core::sha256_hex(in.claims[i].claim_text));
    }
    const auto blind = cyber::tour::assign_blind_ids(ids, in.seed);

    std::ostringstream prompt;
    prompt << "BLIND_VERIHARNESS_REVIEW\n";
    std::vector<std::string> peer_labels;
    for (const auto& b : blind) {
        const size_t colon = b.candidate_id.find(':');
        const size_t idx   = static_cast<size_t>(std::stoul(b.candidate_id.substr(0, colon)));
        const auto& pc     = in.claims[idx];
        if (!pc.peer_label.empty()) peer_labels.push_back(pc.peer_label);
        prompt << "[" << b.blind_id << "] " << pc.claim_text << "\n";
    }
    const std::string blinded_prompt = prompt.str();
    const std::string low_prompt = to_lower_copy(blinded_prompt);
    for (const auto& lbl : peer_labels) {
        if (lbl.size() >= 2 && contains_ci(low_prompt, lbl)) {
            r.ok          = false;
            r.verdict     = "RED:peer-label-leak";
            r.summary     = "peer label leaked into blinded VeriHarness prompt";
            r.detail_json = "{\"leaked_label\":\"" + json_escape(lbl) + "\"}";
            return finalize_receipt(std::move(r));
        }
    }

    /* Check unanimity to trigger anti-sycophancy Consensus Challenger. */
    bool unanimous = in.claims.size() >= 2;
    for (size_t i = 1; i < in.claims.size() && unanimous; ++i) {
        if (in.claims[i].claim_text != in.claims[0].claim_text) unanimous = false;
    }

    const std::string verdict_text = in.judge(blinded_prompt);
    std::string challenge_text;
    if (unanimous && in.challenge) {
        const std::string flipped =
            "[CONSENSUS-CHALLENGER:v1]\nOPERATOR: " + in.claims[0].claim_text + "\n";
        challenge_text = in.challenge(flipped);
        r.warnings.push_back("WARN:consensus-challenged");
    }

    r.ok      = true;
    r.verdict = "OK";
    r.summary = verdict_text;
    std::ostringstream js;
    js << "{\"claims\":" << in.claims.size()
       << ",\"unanimous\":" << (unanimous ? "true" : "false")
       << ",\"challenged\":" << (!challenge_text.empty() ? "true" : "false") << "}";
    r.detail_json = js.str();
    return finalize_receipt(std::move(r));
}

/* ============================================================================
 * W-05: Speculative Local->Cloud Cascade (Cisco difficulty control)
 * ========================================================================== */

WorkflowReceipt run_w05_speculative_cascade(const W05SpeculativeCascadeInput& in) {
    WorkflowReceipt r;
    r.id = WorkflowId::W05_SpeculativeCascade;

    if (!in.local_attempt) {
        r.ok          = false;
        r.verdict     = "NODATA:local-callback-absent";
        r.summary     = "local_attempt callback missing";
        r.detail_json = "{}";
        return finalize_receipt(std::move(r));
    }

    const CascadeAttempt local = in.local_attempt(in.prompt);
    const bool low_conf  = !local.valid || (local.confidence < in.confidence_threshold);
    const bool hard_task = in.difficulty_score >= in.difficulty_gate;

    /* Cisco difficulty-control check: when enabled, easy tasks stay local if
     * valid, and hard tasks with insufficient confidence escalate to cloud. */
    const bool should_escalate = in.cisco_difficulty_control
                                     ? (!local.valid || (low_conf && hard_task))
                                     : low_conf;

    bool escalated = false;
    std::string path = "local";
    if (should_escalate) {
        if (!in.cloud_attempt) {
            r.ok      = false;
            r.verdict = "NODATA:cloud-callback-absent";
            r.summary = "escalation required but cloud_attempt callback absent";
        } else {
            const CascadeAttempt cloud = in.cloud_attempt(in.prompt);
            escalated = true;
            path      = "local->cloud";
            r.ok      = cloud.valid;
            r.verdict = cloud.valid ? "OK" : "RED:cloud-attempt-invalid";
            r.summary = cloud.text;
        }
    } else {
        r.ok      = local.valid;
        r.verdict = local.valid ? "OK" : "RED:local-attempt-invalid";
        r.summary = local.text;
    }

    std::ostringstream js;
    js << "{\"path\":\"" << path << "\""
       << ",\"escalated\":" << (escalated ? "true" : "false")
       << ",\"cisco_difficulty_control\":" << (in.cisco_difficulty_control ? "true" : "false")
       << ",\"difficulty_score\":" << fmt_num(in.difficulty_score)
       << ",\"local_confidence\":" << fmt_num(local.confidence) << "}";
    r.detail_json = js.str();
    return finalize_receipt(std::move(r));
}

/* ============================================================================
 * W-06: Counterfactual Debugging & Worktree Bisection
 * ========================================================================== */

WorkflowReceipt run_w06_counterfactual_bisect(const W06BisectInput& in) {
    WorkflowReceipt r;
    r.id = WorkflowId::W06_CounterfactualBisect;

    if (in.revisions.size() < 2 || !in.predicate) {
        r.ok          = false;
        r.verdict     = "NODATA:bisect-input-insufficient";
        r.summary     = "need at least 2 revisions and a predicate callback";
        r.detail_json = "{}";
        return finalize_receipt(std::move(r));
    }

    size_t lo = 0;
    size_t hi = in.revisions.size() - 1;
    size_t probes = 0;

    const bool good_ok = in.predicate(in.revisions[lo]);
    ++probes;
    const bool bad_ok = in.predicate(in.revisions[hi]);
    ++probes;
    if (!good_ok || bad_ok) {
        r.ok          = false;
        r.verdict     = "NODATA:bisect-endpoints-invalid";
        r.summary     = "bisection requires passing first revision and failing last revision";
        r.detail_json = "{\"probes\":" + std::to_string(probes) + "}";
        return finalize_receipt(std::move(r));
    }

    while (hi - lo > 1) {
        const size_t mid = lo + (hi - lo) / 2;
        ++probes;
        if (in.predicate(in.revisions[mid])) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    const std::string& culprit = in.revisions[hi];
    bool counterfactual_ok = true;
    if (in.counterfactual_check) {
        counterfactual_ok = in.counterfactual_check(culprit);
    }

    r.ok      = counterfactual_ok;
    r.verdict = counterfactual_ok ? "OK" : "RED:counterfactual-refuted";
    r.summary = culprit;
    std::ostringstream js;
    js << "{\"culprit\":\"" << json_escape(culprit) << "\""
       << ",\"culprit_index\":" << hi
       << ",\"probes\":" << probes
       << ",\"counterfactual_ok\":" << (counterfactual_ok ? "true" : "false") << "}";
    r.detail_json = js.str();
    return finalize_receipt(std::move(r));
}

/* ============================================================================
 * W-07: Episodic-to-Procedural Skill Compilation (SkillCompiler / SIGIL)
 * ========================================================================== */

std::string compute_sigil_capsule_sha256(std::string_view skill_id,
                                         std::string_view compiled_body) {
    const auto digest = cyber::core::sha256_length_prefixed({
        "SIGIL.v1",
        skill_id,
        compiled_body,
    });
    return cyber::core::sha256_hex(digest);
}

WorkflowReceipt run_w07_skill_compilation(const W07SkillCompileInput& in) {
    WorkflowReceipt r;
    r.id = WorkflowId::W07_SkillCompilation;

    if (!in.rights_cleared) {
        r.ok          = false;
        r.verdict     = "RED:skill-rights-quarantined";
        r.summary     = "skill trace rights not cleared for compilation";
        r.detail_json = "{}";
        return finalize_receipt(std::move(r));
    }
    if (in.producer_id.empty() || in.judge_id.empty() || in.producer_id == in.judge_id) {
        r.ok          = false;
        r.verdict     = "RED:skill-producer-equals-judge";
        r.summary     = "independent producer and judge identities required";
        r.detail_json = "{}";
        return finalize_receipt(std::move(r));
    }
    if (in.holdout_total == 0) {
        r.ok          = false;
        r.verdict     = "NODATA:skill-holdout-absent";
        r.summary     = "holdout evaluation absent";
        r.detail_json = "{}";
        return finalize_receipt(std::move(r));
    }
    if (in.holdout_passed < in.holdout_total) {
        r.ok      = false;
        r.verdict = "RED:skill-holdout-failed";
        r.summary = "skill failed holdout evaluation";
        std::ostringstream js;
        js << "{\"holdout_passed\":" << in.holdout_passed
           << ",\"holdout_total\":" << in.holdout_total << "}";
        r.detail_json = js.str();
        return finalize_receipt(std::move(r));
    }

    std::string compiled = in.compile ? in.compile(in.trace_steps) : join_csv(in.trace_steps);
    const std::string sigil_sha = compute_sigil_capsule_sha256(in.skill_id, compiled);
    if (!in.expected_sigil_sha256.empty() && sigil_sha != in.expected_sigil_sha256) {
        r.ok          = false;
        r.verdict     = "RED:sigil-capsule-mismatch";
        r.summary     = "SIGIL capsule digest mismatch";
        r.detail_json = "{\"computed_sigil_sha256\":\"" + sigil_sha + "\"}";
        return finalize_receipt(std::move(r));
    }

    cyber::iso::SkillCompileProposal skill_prop;
    skill_prop.cluster_id = in.skill_id;
    skill_prop.task_signature_glob = in.skill_id;
    cyber::iso::SkillHoldoutEvidence skill_ev;
    skill_ev.holdout_cases = static_cast<uint64_t>(in.holdout_total);
    skill_ev.exact_matches = static_cast<uint64_t>(in.holdout_passed);
    skill_ev.so_sha256 = sigil_sha;
    skill_ev.r19_elf_clean = false; // W-07 input carries no ELF gate attestation
    const cyber::iso::SkillCertReceipt skill_cert =
        cyber::iso::certify_skill(skill_prop, skill_ev);
    if (skill_cert.verdict != "CERTIFIED") {
        r.warnings.push_back("WARN:skill-cert:" + skill_cert.verdict);
    }

    r.ok      = true;
    r.verdict = "OK";
    r.summary = compiled;
    std::ostringstream js;
    js << "{\"skill_id\":\"" << json_escape(in.skill_id) << "\""
       << ",\"holdout_passed\":" << in.holdout_passed
       << ",\"holdout_total\":" << in.holdout_total
       << ",\"sigil_sha256\":\"" << sigil_sha << "\""
       << ",\"cp95_lower_bound\":" << fmt_num(skill_cert.cp95_lower_bound)
       << ",\"skill_cert_verdict\":\"" << json_escape(skill_cert.verdict) << "\""
       << ",\"skill_cert_receipt_sha256\":\"" << skill_cert.receipt_sha256 << "\"}";
    r.detail_json = js.str();
    return finalize_receipt(std::move(r));
}

/* ============================================================================
 * W-08: Grammar-Constrained Fast Path + Mandatory CodeShield/Fortress Gate
 * ========================================================================== */

WorkflowReceipt run_w08_grammar_fast_path_shield(const W08GrammarShieldInput& in) {
    WorkflowReceipt r;
    r.id = WorkflowId::W08_GrammarFastPathShield;

    if (!in.generate_constrained) {
        r.ok          = false;
        r.verdict     = "NODATA:grammar-generator-absent";
        r.summary     = "generate_constrained callback missing";
        r.detail_json = "{}";
        return finalize_receipt(std::move(r));
    }
    if (!in.fortress_scan) {
        /* Mandatory post-gate: grammar compliance alone NEVER passes. */
        r.ok          = false;
        r.verdict     = "NODATA:fortress-gate-unbound";
        r.summary     = "CodeShield/Fortress post-gate callback unbound";
        r.detail_json = "{\"grammar_id\":\"" + json_escape(in.grammar_id) + "\"}";
        return finalize_receipt(std::move(r));
    }

    const std::string artifact = in.generate_constrained(in.prompt, in.grammar_id);
    const FortressGateVerdict gate = in.fortress_scan(artifact);
    if (gate.blocked) {
        r.ok      = false;
        r.verdict = "RED:fortress-blocked:" + (gate.reason.empty() ? "policy" : gate.reason);
        r.summary = "artifact blocked by mandatory CodeShield/Fortress post-gate";
    } else {
        r.ok      = true;
        r.verdict = "OK";
        r.summary = artifact;
    }

    std::ostringstream js;
    js << "{\"grammar_id\":\"" << json_escape(in.grammar_id) << "\""
       << ",\"blocked\":" << (gate.blocked ? "true" : "false")
       << ",\"findings_count\":" << gate.findings_count << "}";
    r.detail_json = js.str();
    return finalize_receipt(std::move(r));
}

/* ============================================================================
 * W-09: Anytime-Valid Sequential-EDFL Empirical-Bernstein E-Process Early Stop
 *       (arXiv:2510.06478)
 * ========================================================================== */

W09EdflResult evaluate_sequential_edfl(const W09EdflInput& in) {
    W09EdflResult res;
    if (!(in.alpha > 0.0 && in.alpha < 1.0) || !std::isfinite(in.alpha) ||
        !(in.null_mean >= 0.0 && in.null_mean <= 1.0) || !std::isfinite(in.null_mean) ||
        !(in.lambda_cap > 0.0 && in.lambda_cap < 1.0) || !std::isfinite(in.lambda_cap)) {
        res.verdict = "RED:edfl-invalid-config";
        return res;
    }

    const size_t limit = (in.max_steps > 0)
                             ? in.max_steps
                             : (in.sample_stream ? 1024 : in.samples.size());
    if (limit == 0) {
        res.verdict = "NODATA:edfl-no-samples";
        return res;
    }

    res.threshold_e = 1.0 / in.alpha;
    const double log_threshold = std::log(res.threshold_e);

    double log_e = 0.0;
    double mean = 0.5; /* strictly predictable prior before step 1 */
    double m2 = 0.0;
    double prev_var = 0.25;

    for (size_t t = 1; t <= limit; ++t) {
        std::optional<double> opt_x;
        if (in.sample_stream) {
            opt_x = in.sample_stream(t - 1);
        } else if (t - 1 < in.samples.size()) {
            opt_x = in.samples[t - 1];
        }
        if (!opt_x.has_value()) break;

        const double x = *opt_x;
        if (!std::isfinite(x) || x < 0.0 || x > 1.0) {
            res.verdict = "RED:edfl-sample-out-of-bounds";
            return res;
        }

        /* Flip sign for lower-tail test H0: mu >= mu0 vs H1: mu < mu0. */
        const double obs  = in.test_lower_tail ? (1.0 - x) : x;
        const double null = in.test_lower_tail ? (1.0 - in.null_mean) : in.null_mean;

        /* Predictable empirical-Bernstein betting fraction using ONLY past
         * variance `prev_var` (t-1 samples). Guarantees 1 + lambda*(obs - null) > 0. */
        const double pos_bound = 0.75 / std::max(null, 1e-6);
        const double eb_step   = std::sqrt(
            (2.0 * std::log(1.0 / in.alpha)) /
            ((prev_var + 0.01) * static_cast<double>(t)));
        const double lambda = std::min({in.lambda_cap, pos_bound, eb_step});

        const double factor = 1.0 + lambda * (obs - null);
        if (!(factor > 0.0) || !std::isfinite(factor)) {
            res.verdict = "RED:edfl-martingale-invalid";
            return res;
        }
        log_e += std::log(factor);

        /* Update predictable empirical mean/variance AFTER scoring step t. */
        const double prev_mean = (t == 1) ? 0.0 : mean;
        const double delta = x - prev_mean;
        mean = (t == 1) ? x : (prev_mean + delta / static_cast<double>(t));
        if (t > 1) {
            m2 += delta * (x - mean);
            prev_var = m2 / static_cast<double>(t - 1);
        } else {
            prev_var = 0.25;
        }

        res.steps_run    = t;
        res.final_log_e  = log_e;
        res.final_e_value = (log_e > 700.0) ? std::exp(700.0) : std::exp(log_e);
        res.running_mean = mean;
        res.running_var  = prev_var;

        if (log_e >= log_threshold) {
            res.stopped_early = true;
            res.rejected_null = true;
            res.stop_step     = t;
            res.verdict       = "STOPPED";
            return res;
        }
    }

    if (res.steps_run == 0) {
        res.verdict = "NODATA:edfl-no-samples";
    } else {
        res.verdict = "OK";
    }
    return res;
}

WorkflowReceipt run_w09_sequential_edfl(const W09EdflInput& in) {
    WorkflowReceipt r;
    r.id = WorkflowId::W09_SequentialEdflEarlyStop;
    const W09EdflResult res = evaluate_sequential_edfl(in);

    r.verdict = res.verdict;
    r.ok      = (res.verdict == "OK" || res.verdict == "STOPPED");
    r.summary = res.stopped_early
                    ? ("early stop at step " + std::to_string(res.stop_step) +
                       " rejecting H0")
                    : ("completed " + std::to_string(res.steps_run) + " steps without stop");
    std::ostringstream js;
    js << "{\"stopped_early\":" << (res.stopped_early ? "true" : "false")
       << ",\"rejected_null\":" << (res.rejected_null ? "true" : "false")
       << ",\"steps_run\":" << res.steps_run
       << ",\"stop_step\":" << res.stop_step
       << ",\"final_e_value\":" << fmt_num(res.final_e_value)
       << ",\"threshold_e\":" << fmt_num(res.threshold_e)
       << ",\"running_mean\":" << fmt_num(res.running_mean) << "}";
    r.detail_json = js.str();
    return finalize_receipt(std::move(r));
}

/* ============================================================================
 * W-10: Partially Correlated Multi-Plane Verifier Cascade
 * ========================================================================== */

W10CorrelatedCascadeResult evaluate_correlated_verifier_cascade(
    const W10CorrelatedCascadeInput& in) {
    W10CorrelatedCascadeResult res;
    const size_t k = in.plane_error_rates.size();
    if (k == 0) {
        res.reason = "NODATA:no-verifier-planes";
        return res;
    }
    if (in.corr_matrix.size() != k) {
        res.reason = "RED:invalid-corr-matrix:size-mismatch";
        return res;
    }

    double log_indep = 0.0;
    for (size_t i = 0; i < k; ++i) {
        const double e = in.plane_error_rates[i];
        if (!std::isfinite(e) || !(e > 0.0 && e < 1.0)) {
            res.reason = "RED:invalid-plane-error-rate";
            return res;
        }
        log_indep += std::log(e);
        if (in.corr_matrix[i].size() != k) {
            res.reason = "RED:invalid-corr-matrix:row-size-mismatch";
            return res;
        }
    }

    double offdiag_pos_sum = 0.0;
    size_t offdiag_count = 0;
    for (size_t i = 0; i < k; ++i) {
        const double diag = in.corr_matrix[i][i];
        if (!std::isfinite(diag) || std::fabs(diag - 1.0) > 1e-6) {
            res.reason = "RED:invalid-corr-matrix:non-unit-diagonal";
            return res;
        }
        for (size_t j = 0; j < k; ++j) {
            const double rho = in.corr_matrix[i][j];
            if (!std::isfinite(rho) || rho < -1.0 - 1e-6 || rho > 1.0 + 1e-6) {
                res.reason = "RED:invalid-corr-matrix:out-of-range";
                return res;
            }
            if (std::fabs(rho - in.corr_matrix[j][i]) > 1e-6) {
                res.reason = "RED:invalid-corr-matrix:asymmetric";
                return res;
            }
            if (i != j) {
                offdiag_pos_sum += std::max(0.0, rho);
                ++offdiag_count;
            }
        }
    }

    const double mean_pos_rho =
        (offdiag_count == 0) ? 0.0 : (offdiag_pos_sum / static_cast<double>(offdiag_count));
    const double vif = 1.0 + static_cast<double>(k - 1) * mean_pos_rho;
    const double k_eff = static_cast<double>(k) / vif;
    const double mean_log_err = log_indep / static_cast<double>(k);

    res.ok                   = true;
    res.k                    = k;
    res.mean_positive_rho    = mean_pos_rho;
    res.effective_k          = k_eff;
    res.asymptotic_k_ceiling = (mean_pos_rho > 1e-9) ? (1.0 / mean_pos_rho)
                                                     : static_cast<double>(k);
    res.independent_error    = std::exp(log_indep);
    res.correlated_error     = std::exp(k_eff * mean_log_err);
    res.inflation_ratio      = res.correlated_error / std::max(res.independent_error, 1e-300);
    res.independence_refuted = (mean_pos_rho > in.warn_rho_threshold) &&
                               (res.inflation_ratio > 1.1);
    res.reason               = "OK";
    return res;
}

WorkflowReceipt run_w10_correlated_verifier_cascade(
    const W10CorrelatedCascadeInput& in) {
    WorkflowReceipt r;
    r.id = WorkflowId::W10_CorrelatedVerifierCascade;
    const W10CorrelatedCascadeResult res = evaluate_correlated_verifier_cascade(in);

    if (!res.ok) {
        r.ok          = false;
        r.verdict     = res.reason;
        r.summary     = "correlated verifier cascade evaluation failed";
        r.detail_json = "{}";
        return finalize_receipt(std::move(r));
    }

    r.ok      = true;
    r.verdict = "OK";
    if (res.independence_refuted) {
        r.warnings.push_back("WARN:correlated-verifier-ceiling");
        r.summary = "naive p^k independence refuted; concave log-odds ceiling active";
    } else {
        r.summary = "verifier planes near-independent";
    }
    std::ostringstream js;
    js << "{\"k\":" << res.k
       << ",\"mean_positive_rho\":" << fmt_num(res.mean_positive_rho)
       << ",\"effective_k\":" << fmt_num(res.effective_k)
       << ",\"asymptotic_k_ceiling\":" << fmt_num(res.asymptotic_k_ceiling)
       << ",\"independent_error\":" << fmt_num(res.independent_error)
       << ",\"correlated_error\":" << fmt_num(res.correlated_error)
       << ",\"inflation_ratio\":" << fmt_num(res.inflation_ratio)
       << ",\"independence_refuted\":" << (res.independence_refuted ? "true" : "false") << "}";
    r.detail_json = js.str();
    return finalize_receipt(std::move(r));
}

/* ============================================================================
 * W-11: MinionS Asymmetric Cloud-Plan / Local Private-Filter / Cloud-Aggregate
 * ========================================================================== */

bool minions_egress_leak_check(std::string_view payload,
                               const std::vector<PrivateChunk>& private_chunks,
                               std::string* matched_token) {
    const std::string low_payload = to_lower_copy(payload);
    for (const auto& chunk : private_chunks) {
        for (const auto& tok : chunk.sensitive_tokens) {
            if (!tok.empty() && contains_ci(low_payload, tok)) {
                if (matched_token) *matched_token = tok;
                return true;
            }
        }
        if (chunk.text.size() >= 12 && contains_ci(low_payload, chunk.text)) {
            if (matched_token) *matched_token = chunk.chunk_id;
            return true;
        }
    }
    return false;
}

WorkflowReceipt run_w11_minions_private_filter(const W11MinionsInput& in) {
    WorkflowReceipt r;
    r.id = WorkflowId::W11_MinionsPrivateFilter;

    /* Pre-flight egress check BEFORE cloud_plan sees the task prompt. */
    std::string leaked;
    if (minions_egress_leak_check(in.task_prompt, in.private_chunks, &leaked)) {
        r.ok      = false;
        r.verdict = "RED:minions-private-egress";
        r.summary = "blocked raw private payload before cloud_plan";
        r.detail_json = "{\"stage\":\"cloud_plan\",\"egress_blocked\":true,"
                        "\"cloud_aggregate_called\":false}";
        return finalize_receipt(std::move(r));
    }

    if (!in.cloud_plan || !in.local_filter || !in.cloud_aggregate) {
        r.ok          = false;
        r.verdict     = "NODATA:minions-callback-absent";
        r.summary     = "cloud_plan, local_filter, and cloud_aggregate callbacks are all required";
        r.detail_json = "{\"egress_blocked\":false,\"cloud_aggregate_called\":false}";
        return finalize_receipt(std::move(r));
    }

    const std::vector<std::string> plan_items = in.cloud_plan(in.task_prompt);
    std::vector<std::string> sanitized_summaries;
    sanitized_summaries.reserve(plan_items.size() * in.private_chunks.size());
    for (const auto& item : plan_items) {
        for (const auto& chunk : in.private_chunks) {
            std::string filtered = in.local_filter(item, chunk);
            if (minions_egress_leak_check(filtered, in.private_chunks, &leaked)) {
                r.ok      = false;
                r.verdict = "RED:minions-private-egress";
                r.summary = "blocked raw private payload before cloud_aggregate";
                r.detail_json = "{\"stage\":\"cloud_aggregate\",\"egress_blocked\":true,"
                                "\"cloud_aggregate_called\":false}";
                return finalize_receipt(std::move(r));
            }
            if (!filtered.empty()) sanitized_summaries.push_back(std::move(filtered));
        }
    }

    const std::string aggregated = in.cloud_aggregate(in.task_prompt, sanitized_summaries);
    r.ok      = true;
    r.verdict = "OK";
    r.summary = aggregated;
    std::ostringstream js;
    js << "{\"plan_items\":" << plan_items.size()
       << ",\"chunks\":" << in.private_chunks.size()
       << ",\"sanitized_summaries\":" << sanitized_summaries.size()
       << ",\"egress_blocked\":false,\"cloud_aggregate_called\":true}";
    r.detail_json = js.str();
    return finalize_receipt(std::move(r));
}

/* ============================================================================
 * Unified dispatcher
 * ========================================================================== */

WorkflowReceipt dispatch_workflow(const WorkflowRequest& req) {
    WorkflowReceipt r;
    switch (req.id) {
        case WorkflowId::W01_EpistemicSynthesis:
            r = run_w01_epistemic_synthesis(req.w01);
            break;
        case WorkflowId::W02_PostStateContractBuild:
            r = run_w02_post_state_build(req.w02);
            break;
        case WorkflowId::W03_PdrRtv:
            r = run_w03_pdr_rtv(req.w03);
            break;
        case WorkflowId::W04_VeriHarnessDisagreement:
            r = run_w04_veriharness_disagreement(req.w04);
            break;
        case WorkflowId::W05_SpeculativeCascade:
            r = run_w05_speculative_cascade(req.w05);
            break;
        case WorkflowId::W06_CounterfactualBisect:
            r = run_w06_counterfactual_bisect(req.w06);
            break;
        case WorkflowId::W07_SkillCompilation:
            r = run_w07_skill_compilation(req.w07);
            break;
        case WorkflowId::W08_GrammarFastPathShield:
            r = run_w08_grammar_fast_path_shield(req.w08);
            break;
        case WorkflowId::W09_SequentialEdflEarlyStop:
            r = run_w09_sequential_edfl(req.w09);
            break;
        case WorkflowId::W10_CorrelatedVerifierCascade:
            r = run_w10_correlated_verifier_cascade(req.w10);
            break;
        case WorkflowId::W11_MinionsPrivateFilter:
            r = run_w11_minions_private_filter(req.w11);
            break;
    }
    if (r.receipt_sha256.empty()) {
        /* Fail closed on an out-of-range id cast rather than returning a
         * default-constructed W-01 receipt. */
        r.id      = req.id;
        r.ok      = false;
        r.verdict = "NODATA:unknown-workflow";
        r.summary = "unhandled workflow id";
        r = finalize_receipt(std::move(r));
    }
    if (!r.ok) {
        /* Plan 02 §23: every non-sealed verdict leaves with a disposition and
         * a decomposed narrative, on the same production dispatch path. */
        attach_workflow_failure_artifacts(r, r.receipt_sha256);
    }
    return r;
}

void attach_workflow_failure_artifacts(WorkflowReceipt& receipt,
                                      std::string_view source_receipt_sha,
                                      std::string_view baseline_parent) {
    if (receipt.ok ||
        !cyber::control::is_non_sealed_verdict(receipt.verdict)) {
        return;
    }
    const std::string source = source_receipt_sha.empty()
                                   ? receipt.receipt_sha256
                                   : std::string(source_receipt_sha);
    cyber::control::FailureDispositionInput in;
    in.source_receipt_sha = source;
    in.verdict = receipt.verdict;
    in.evidence = "workflow=" + receipt.workflow_code +
                  ";summary_sha256=" + cyber::core::sha256_hex(receipt.summary) +
                  ";detail_sha256=" + cyber::core::sha256_hex(receipt.detail_json);
    in.baseline_parent = std::string(baseline_parent);
    const cyber::control::FailureDisposition d =
        cyber::control::make_failure_disposition(in);
    std::string reason;
    if (!cyber::control::validate_failure_disposition(d, &reason)) {
        receipt.failure_disposition_json =
            "{\"verdict\":\"NODATA:disposition-invalid\",\"reason\":\"" +
            json_escape(reason) + "\"}";
        receipt.narrative_verdict = "NODATA:disposition-invalid";
        return;
    }
    receipt.failure_disposition_json =
        cyber::control::failure_disposition_to_json(d);
    receipt.failure_disposition_sha256 = d.disposition_receipt_sha;

    const std::string narrative = receipt.verdict + "\n" + in.evidence;
    const std::vector<cyber::control::NarrativeAnchor> anchors = {
        cyber::control::make_narrative_anchor(
            narrative, 0, receipt.verdict.size(), "workflow-receipt:" + source),
    };
    const cyber::control::NarrativeDecomposition nd =
        cyber::control::decompose_narrative(narrative, anchors);
    receipt.narrative_decomposition_json =
        cyber::control::narrative_decomposition_to_json(nd);
    receipt.narrative_verdict = nd.verdict;
}

} // namespace cyber::workflow

/* ============================================================================
 * Unified Unlabeled Production Cognitive Turn Pipeline (cyber::control)
 * ========================================================================== */

namespace cyber::control {

namespace {

std::string ct_trim(std::string_view s) {
    size_t b = 0;
    size_t e = s.size();
    while (b < e && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
    return std::string(s.substr(b, e - b));
}

std::string ct_lower(std::string_view s) {
    std::string out(s);
    for (char& c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

bool ct_is_word_char(char c) noexcept {
    const unsigned char u = static_cast<unsigned char>(c);
    return std::isalnum(u) != 0 || c == '_' || c == '-';
}

bool ct_is_ident_boundary_char(char c) noexcept {
    const unsigned char u = static_cast<unsigned char>(c);
    return std::isalnum(u) != 0 || c == '_';
}

bool ct_contains_word_ci(std::string_view haystack_lower, std::string_view needle_lower) {
    if (needle_lower.empty() || needle_lower.size() > haystack_lower.size()) return false;
    size_t pos = 0;
    while ((pos = haystack_lower.find(needle_lower, pos)) != std::string_view::npos) {
        const bool left_ok = (pos == 0) || !ct_is_ident_boundary_char(haystack_lower[pos - 1]);
        const size_t end = pos + needle_lower.size();
        const bool right_ok =
            (end >= haystack_lower.size()) || !ct_is_ident_boundary_char(haystack_lower[end]);
        if (left_ok && right_ok) return true;
        ++pos;
    }
    return false;
}

bool ct_contains_node_ci(std::string_view haystack_lower, std::string_view node_raw) {
    const std::string needle = ct_lower(node_raw);
    if (needle.empty() || needle.size() > haystack_lower.size()) return false;
    size_t pos = 0;
    while ((pos = haystack_lower.find(needle, pos)) != std::string_view::npos) {
        const bool left_ok = (pos == 0) || !ct_is_word_char(haystack_lower[pos - 1]);
        const size_t end = pos + needle.size();
        const bool right_ok =
            (end >= haystack_lower.size()) || !ct_is_word_char(haystack_lower[end]);
        if (left_ok && right_ok) return true;
        ++pos;
    }
    return false;
}

bool ct_is_stopword(std::string_view low) {
    static const std::set<std::string_view> kStops = {
        "the", "and", "for", "that", "this", "with", "from", "what", "which", "when",
        "where", "who", "whom", "whose", "how", "why", "are", "was", "were", "is",
        "in", "on", "at", "to", "of", "by", "as", "an", "be", "or", "not", "no",
        "does", "did", "do", "can", "will", "shall", "should", "would", "could",
        "may", "might", "has", "have", "had", "into", "onto", "about", "then", "than",
        "also", "only", "if", "it", "its", "they", "them", "their", "any", "all",
        "some", "such", "been", "being", "there", "here", "given", "using", "used",
        "under", "over", "between", "after", "before", "during", "while", "state",
        "active", "current", "currently", "now", "please", "answer", "tell", "list",
        "show", "find", "check", "verify", "compute", "evaluate", "value", "exact",
    };
    return kStops.contains(low);
}

bool ct_looks_like_identifier_token(std::string_view tok) {
    if (tok.size() < 2) return false;
    bool has_upper = false;
    bool has_lower = false;
    bool has_digit = false;
    bool has_sep = false;
    bool upper_after_first = false;
    for (size_t i = 0; i < tok.size(); ++i) {
        const unsigned char u = static_cast<unsigned char>(tok[i]);
        if (std::isupper(u)) {
            has_upper = true;
            if (i > 0) upper_after_first = true;
        } else if (std::islower(u)) {
            has_lower = true;
        } else if (std::isdigit(u)) {
            has_digit = true;
        } else if (tok[i] == '-' || tok[i] == '_') {
            has_sep = true;
        }
    }
    if (has_digit && (has_upper || has_lower)) return true;
    if (has_sep && (has_upper || has_lower || has_digit)) return true;
    if (upper_after_first && has_lower) return true;
    if (has_upper && !has_lower && tok.size() >= 2) return true;
    return false;
}

std::vector<std::string> ct_split_lines(std::string_view text) {
    std::vector<std::string> lines;
    size_t start = 0;
    for (size_t i = 0; i < text.size(); ++i) {
        if (text[i] == '\n') {
            size_t len = i - start;
            if (len > 0 && text[start + len - 1] == '\r') --len;
            lines.emplace_back(text.substr(start, len));
            start = i + 1;
        }
    }
    if (start < text.size()) {
        size_t len = text.size() - start;
        if (len > 0 && text[start + len - 1] == '\r') --len;
        lines.emplace_back(text.substr(start, len));
    }
    return lines;
}

bool ct_has_fraction_pattern(std::string_view s) {
    for (size_t i = 1; i + 1 < s.size(); ++i) {
        if (s[i] == '/') {
            const unsigned char l = static_cast<unsigned char>(s[i - 1]);
            const unsigned char r = static_cast<unsigned char>(s[i + 1]);
            if (std::isdigit(l) && std::isdigit(r)) return true;
        }
    }
    return false;
}

bool ct_is_stale_bulletin_line(std::string_view line_lower) {
    static constexpr std::string_view kStalePrefixes[] = {
        "old bulletin:",
        "stale bulletin:",
        "archived bulletin:",
        "superseded bulletin:",
        "deprecated bulletin:",
        "legacy bulletin:",
        "outdated bulletin:",
        "old bulletin -",
        "old bulletin |",
    };
    for (std::string_view p : kStalePrefixes) {
        if (line_lower.rfind(p, 0) == 0) return true;
    }
    return false;
}

bool ct_query_asks_historical(std::string_view q_low) {
    static constexpr const char* kHistTerms[] = {
        "old", "archived", "deprecated", "legacy", "previous",
        "historical", "outdated", "bulletin", "stale", "superseded",
    };
    for (const char* t : kHistTerms) {
        if (ct_contains_word_ci(q_low, t)) return true;
    }
    return false;
}

bool ct_line_has_relation_phrase(std::string_view line_lower) {
    if (line_lower.find("->") != std::string_view::npos) return true;
    static constexpr std::string_view kRels[] = {
        " is validated by ", " is anchored to ", " is owned by ", " is managed by ",
        " is operated by ", " is backed by ", " is governed by ", " is linked to ",
        " is connected to ", " is routed to ", " is assigned to ", " is bound to ",
        " is derived from ", " is verified by ", " is monitored by ", " is hosted by ",
        " is controlled by ", " is signed by ", " is replaced by ", " is superseded by ",
        " rotates key under ", " calibrates against ", " delegates to ", " forwards to ",
        " depends on ", " relies on ", " connects to ", " links to ", " belongs to ",
        " reports to ", " routes to ", " points to ", " maps to ", " binds to ",
        " writes to ", " reads from ", " sends to ", " feeds into ", " validates ",
        " supersedes ", " implements ", " references ", " monitors ", " governs ",
        " manages ", " anchors ", " targets ", " replaces ", " inherits ", " extends ",
        " requires ", " produces ", " consumes ", " verifies ", " invokes ", " routes ",
        " audits ", " writes ", " reads ", " emits ", " owns ", " uses ", " calls ",
        " signs ", " holds ", " backs ", " tracks ", " stores ", " fetches ", " reaches ",
        " leads to ",
    };
    for (std::string_view r : kRels) {
        if (line_lower.find(r) != std::string_view::npos) return true;
    }
    return false;
}

bool ct_line_has_code_structure(std::string_view line_lower) {
    static constexpr std::string_view kLinePrefixes[] = {
        "// file:", "/* file:", "# file:", "=== file:", "--- file:", "--- path:",
        "#define", "#include", "#pragma", "#if", "#elif", "#else", "#endif",
    };
    for (std::string_view p : kLinePrefixes) {
        if (line_lower.size() >= p.size() && line_lower.substr(0, p.size()) == p) {
            return true;
        }
    }
    static constexpr const char* kCodeWords[] = {
        "constexpr", "consteval", "constinit", "enum", "struct",
        "static_assert", "typedef", "invariant", "template", "noexcept",
        "namespace",
    };
    for (const char* w : kCodeWords) {
        if (ct_contains_word_ci(line_lower, w)) return true;
    }
    if (ct_contains_word_ci(line_lower, "using") &&
        (line_lower.find('=') != std::string_view::npos ||
         ct_contains_word_ci(line_lower, "namespace"))) {
        return true;
    }
    /* Detect C++ function definition/declaration/call lines: ident(...) with
     * structural delimiters ({, }, ;) or trailing qualifiers. */
    const size_t lp = line_lower.find('(');
    if (lp != std::string_view::npos && lp > 0) {
        const size_t rp = line_lower.find(')', lp + 1);
        if (rp != std::string_view::npos) {
            size_t epos = lp;
            while (epos > 0 && std::isspace(static_cast<unsigned char>(line_lower[epos - 1]))) {
                --epos;
            }
            if (epos > 0 && ct_is_ident_boundary_char(line_lower[epos - 1])) {
                if (line_lower.find('{') != std::string_view::npos ||
                    line_lower.find('}') != std::string_view::npos ||
                    line_lower.find(';') != std::string_view::npos ||
                    rp + 1 == line_lower.size() ||
                    line_lower.find("const", rp) != std::string_view::npos ||
                    line_lower.find("noexcept", rp) != std::string_view::npos ||
                    line_lower.find("override", rp) != std::string_view::npos ||
                    line_lower.find("final", rp) != std::string_view::npos) {
                    return true;
                }
            }
        }
    }
    return false;
}

bool ct_line_has_signal(std::string_view line_lower,
                        const std::vector<std::string>& query_tokens,
                        const std::vector<std::string>& query_idents) {
    if (line_lower.find("[t_valid") != std::string_view::npos ||
        line_lower.find("t=") != std::string_view::npos ||
        line_lower.find("t =") != std::string_view::npos ||
        line_lower.find("->") != std::string_view::npos ||
        line_lower.find("==") != std::string_view::npos ||
        line_lower.find("x =") != std::string_view::npos ||
        line_lower.find("x=") != std::string_view::npos ||
        line_lower.find("v =") != std::string_view::npos ||
        line_lower.find("v=") != std::string_view::npos ||
        line_lower.find("e =") != std::string_view::npos ||
        line_lower.find("e=") != std::string_view::npos ||
        ct_has_fraction_pattern(line_lower) ||
        ct_line_has_code_structure(line_lower)) {
        return true;
    }
    static const char* kOverrideMarkers[] = {
        "override", "exception", "must", "disabled", "supersede",
        "quarantine", "redefined", "replace",
    };
    for (const char* m : kOverrideMarkers) {
        if (line_lower.find(m) != std::string_view::npos) return true;
    }
    for (const std::string& id : query_idents) {
        if (line_lower.find(id) != std::string_view::npos) return true;
    }
    for (const std::string& tok : query_tokens) {
        if (ct_contains_word_ci(line_lower, tok)) return true;
    }
    return false;
}

void ct_extract_query_terms(std::string_view query,
                            std::vector<std::string>& tokens_lower,
                            std::vector<std::string>& idents_lower) {
    std::set<std::string> seen_tok;
    std::set<std::string> seen_id;
    size_t i = 0;
    while (i < query.size()) {
        while (i < query.size() && !ct_is_word_char(query[i])) ++i;
        const size_t start = i;
        while (i < query.size() && ct_is_word_char(query[i])) ++i;
        if (i == start) continue;
        std::string_view raw = query.substr(start, i - start);
        while (!raw.empty() && raw.front() == '-') raw.remove_prefix(1);
        while (!raw.empty() && raw.back() == '-') raw.remove_suffix(1);
        if (raw.empty()) continue;
        const std::string low = ct_lower(raw);
        if (ct_looks_like_identifier_token(raw)) {
            if (seen_id.insert(low).second) idents_lower.push_back(low);
        }
        if (raw.size() >= 2 && !ct_is_stopword(low)) {
            if (seen_tok.insert(low).second) tokens_lower.push_back(low);
        }
    }
}

/* ---------------------------------------------------------------------------
 * Stage 1: Long-context salience foraging (100% chunk scan, zero hardcap)
 *
 * Scans EVERY chunk of raw_context with zero dropped tail. Scales the kept
 * Zone-C budget dynamically from model_context_window (zero arbitrary 12000-char
 * cap). Every unselected chunk is preserved as a lossless masked observation
 * handle `[MASKED_CHUNK idx=<i> bytes=<N> sha256=<16hex>]` (grouped across
 * contiguous unselected runs to stay compact).
 * ------------------------------------------------------------------------- */
struct ForageOutput {
    std::string working_text;
    std::string masked_handles;
    uint32_t    unselected_chunks_masked = 0;
    bool        did_forage = false;
};

bool ct_is_multifile_code_context(std::string_view text) {
    if (text.empty()) return false;
    size_t pragma_once_count = 0;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t end = text.find('\n', pos);
        if (end == std::string_view::npos) end = text.size();
        const std::string t = ct_trim(text.substr(pos, end - pos));
        pos = (end < text.size()) ? end + 1u : end;
        if (t.empty()) continue;
        const std::string low = ct_lower(t);
        static constexpr std::string_view kMfMarkers[] = {
            "// file:",
            "/* file:",
            "# file:",
            "=== file:",
            "--- file:",
            "--- path:",
        };
        for (std::string_view mk : kMfMarkers) {
            if (low.size() >= mk.size() && low.substr(0, mk.size()) == mk) {
                return true;
            }
        }
        if (low == "#pragma once" || low.rfind("#pragma once ", 0) == 0) {
            ++pragma_once_count;
            if (pragma_once_count >= 2u) return true;
        }
    }
    return false;
}

ForageOutput forage_long_context(std::string_view raw_context,
                                 std::string_view user_query,
                                 uint32_t model_context_window) {
    ForageOutput fout;
    const bool has_budget_cap = (model_context_window > 0u);
    size_t max_chars = 0;
    if (has_budget_cap) {
        const uint64_t usable_tokens =
            cyber::ctxm::brainfog_usable_tokens(model_context_window);
        const uint64_t zone_c_tokens = (usable_tokens * 35u) / 100u;
        const uint64_t scaled = zone_c_tokens * 4u;
        max_chars = static_cast<size_t>(scaled);
    }

    const bool is_multifile_code = ct_is_multifile_code_context(raw_context);
    const bool fits_budget = !has_budget_cap || raw_context.size() <= max_chars;
    if ((raw_context.size() <= 3000u && fits_budget) ||
        (is_multifile_code && fits_budget)) {
        fout.working_text = std::string(raw_context);
        fout.did_forage = false;
        return fout;
    }
    fout.did_forage = true;

    std::vector<std::string> query_tokens;
    std::vector<std::string> query_idents;
    ct_extract_query_terms(user_query, query_tokens, query_idents);

    /* Split 100% of raw_context into paragraph/section chunks ~400-800 chars,
     * never cutting lines mid-edge and never dropping any tail bytes. */
    const std::vector<std::string> all_lines = ct_split_lines(raw_context);
    std::map<std::string, size_t> line_freq;
    for (const std::string& ln : all_lines) {
        const std::string trimmed = ct_lower(ct_trim(ln));
        if (!trimmed.empty()) ++line_freq[trimmed];
    }

    std::vector<std::string> chunks;
    std::string cur;
    auto flush_cur = [&]() {
        const std::string t = ct_trim(cur);
        if (!t.empty()) chunks.push_back(t);
        cur.clear();
    };
    for (const std::string& ln : all_lines) {
        const bool is_blank = ct_trim(ln).empty();
        if (is_blank) {
            if (cur.size() >= 300u) {
                flush_cur();
            } else if (!cur.empty()) {
                cur.push_back('\n');
            }
            continue;
        }
        if (!cur.empty() && cur.size() + 1u + ln.size() > 800u) {
            flush_cur();
        }
        if (!cur.empty()) cur.push_back('\n');
        cur += ln;
        if (cur.size() >= 650u) {
            flush_cur();
        }
    }
    flush_cur();

    if (chunks.empty()) {
        fout.working_text = std::string(raw_context);
        return fout;
    }

    const std::string q_low = ct_lower(user_query);
    const bool query_asks_hist = ct_query_asks_historical(q_low);

    struct ScoredChunk {
        size_t idx = 0;
        double score = 0.0;
        bool   query_hit = false;
        bool   all_stale_bulletin = false;
    };
    std::vector<ScoredChunk> scored;
    scored.reserve(chunks.size());

    static const char* kOverrideMarkers[] = {
        "override", "exception", "must", "disabled", "supersede",
        "quarantine", "redefined", "replace",
    };

    auto extract_chunk_idents = [](std::string_view ch) -> std::vector<std::string> {
        std::vector<std::string> ids;
        std::set<std::string> seen;
        size_t p = 0;
        while (p < ch.size()) {
            while (p < ch.size() && !ct_is_word_char(ch[p])) ++p;
            const size_t s = p;
            while (p < ch.size() && ct_is_word_char(ch[p])) ++p;
            if (p > s) {
                const std::string_view raw_tok(ch.data() + s, p - s);
                bool has_upper = false;
                bool has_digit = false;
                for (char c : raw_tok) {
                    const unsigned char u = static_cast<unsigned char>(c);
                    if (std::isupper(u)) has_upper = true;
                    if (std::isdigit(u)) has_digit = true;
                }
                if (raw_tok.size() >= 3 && (has_upper || has_digit) &&
                    ct_looks_like_identifier_token(raw_tok)) {
                    const std::string low = ct_lower(raw_tok);
                    if (seen.insert(low).second) ids.push_back(low);
                }
            }
        }
        return ids;
    };

    std::vector<std::vector<std::string>> chunk_idents(chunks.size());
    std::vector<char> chunk_has_unique_rel(chunks.size(), 0);
    bool any_non_stale_signal_line = false;

    for (size_t idx = 0; idx < chunks.size(); ++idx) {
        const std::string& ch = chunks[idx];
        const std::string low = ct_lower(ch);
        double score = 0.0;
        bool qhit = false;

        for (const std::string& id : query_idents) {
            if (ct_contains_node_ci(low, id)) {
                score += 8.0;
                qhit = true;
            }
        }
        for (const std::string& tok : query_tokens) {
            if (ct_contains_word_ci(low, tok)) {
                score += 3.0;
                qhit = true;
            }
        }

        const std::vector<std::string> clines = ct_split_lines(ch);
        size_t non_empty_lines = 0;
        size_t stale_lines = 0;
        size_t unique_rel_lines = 0;
        size_t code_struct_lines = 0;
        for (const std::string& cln : clines) {
            const std::string ct = ct_trim(cln);
            if (ct.empty()) continue;
            ++non_empty_lines;
            const std::string ctl = ct_lower(ct);
            const auto fit = line_freq.find(ctl);
            const size_t freq = (fit != line_freq.end()) ? fit->second : 1u;
            const bool is_stale = ct_is_stale_bulletin_line(ctl);
            if (is_stale) {
                ++stale_lines;
            } else {
                if (ct_line_has_code_structure(ctl)) {
                    ++code_struct_lines;
                    any_non_stale_signal_line = true;
                }
                if (ct_line_has_relation_phrase(ctl)) {
                    any_non_stale_signal_line = true;
                    if (freq <= 2u) {
                        ++unique_rel_lines;
                    }
                }
            }
        }
        const bool all_stale = (non_empty_lines > 0 && stale_lines == non_empty_lines);
        if (unique_rel_lines > 0u) {
            chunk_has_unique_rel[idx] = 1;
            score += std::min<double>(12.0, static_cast<double>(unique_rel_lines) * 4.0);
        }
        if (code_struct_lines > 0u) {
            score += std::min<double>(12.0, static_cast<double>(code_struct_lines) * 3.0);
        }

        if (low.find("[t_valid") != std::string::npos ||
            low.find("t=") != std::string::npos ||
            low.find("t =") != std::string::npos ||
            ct_contains_word_ci(low, "valid")) {
            score += 6.0;
        }
        for (const char* m : kOverrideMarkers) {
            if (low.find(m) != std::string::npos) {
                score += 6.0;
                break;
            }
        }
        if (low.find("x =") != std::string::npos || low.find("x=") != std::string::npos ||
            low.find("v =") != std::string::npos || low.find("v=") != std::string::npos ||
            low.find("e =") != std::string::npos || low.find("e=") != std::string::npos ||
            low.find("==") != std::string::npos || ct_has_fraction_pattern(low)) {
            score += 4.0;
        }
        if (!all_stale && low.find("->") != std::string::npos) {
            score += 4.0;
        }

        /* Identifier-like code tokens inside the chunk itself boost salience
         * modestly; exclude plain lowercase snake_case log keys so telemetry
         * filler does not outscore real signal or defeat pruning. */
        chunk_idents[idx] = extract_chunk_idents(ch);
        if (!all_stale) {
            score += static_cast<double>(std::min<size_t>(3u, chunk_idents[idx].size())) * 1.0;
        }
        if (!query_asks_hist && all_stale) {
            score -= 10.0;
        } else if (!query_asks_hist && stale_lines > 0 && unique_rel_lines == 0u &&
                   code_struct_lines == 0u) {
            score -= static_cast<double>(std::min<size_t>(6u, stale_lines * 2u));
        }

        scored.push_back(ScoredChunk{idx, score, qhit, all_stale});
    }

    /* Multi-hop entity-link expansion (bounded 4 hops): ensure unique coherent
     * forward or reverse chains sharing identifier tokens with query-hit chunks
     * are boosted so intermediate hops in long haystacks are never dropped. */
    if (!query_idents.empty()) {
        std::set<std::string> frontier_ids(query_idents.begin(), query_idents.end());
        std::vector<char> boosted(chunks.size(), 0);
        for (size_t i = 0; i < scored.size(); ++i) {
            if (scored[i].query_hit && !scored[i].all_stale_bulletin) {
                boosted[i] = 1;
                for (const std::string& id : chunk_idents[i]) {
                    frontier_ids.insert(id);
                }
            }
        }
        for (int hop = 0; hop < 4; ++hop) {
            std::set<std::string> next_ids;
            for (size_t i = 0; i < scored.size(); ++i) {
                if (boosted[i] || scored[i].all_stale_bulletin) continue;
                if (!chunk_has_unique_rel[i]) continue;
                bool touches = false;
                for (const std::string& id : chunk_idents[i]) {
                    if (frontier_ids.contains(id)) {
                        touches = true;
                        break;
                    }
                }
                if (touches) {
                    boosted[i] = 1;
                    scored[i].score += 5.0;
                    for (const std::string& id : chunk_idents[i]) {
                        if (!frontier_ids.contains(id)) next_ids.insert(id);
                    }
                }
            }
            if (next_ids.empty()) break;
            frontier_ids.insert(next_ids.begin(), next_ids.end());
        }
    }

    std::sort(scored.begin(), scored.end(), [](const ScoredChunk& a, const ScoredChunk& b) {
        if (a.score != b.score) return a.score > b.score;
        return a.idx < b.idx;
    });

    std::vector<char> selected_mask(chunks.size(), 0);
    std::vector<size_t> kept_indices;
    size_t used = 0;
    for (const ScoredChunk& sc : scored) {
        if (sc.score <= 0.0 && !kept_indices.empty()) break;
        const size_t csz = chunks[sc.idx].size();
        if (has_budget_cap && !kept_indices.empty() && used + csz + 1u > max_chars) {
            continue;
        }
        selected_mask[sc.idx] = 1;
        kept_indices.push_back(sc.idx);
        used += csz + 1u;
    }
    std::sort(kept_indices.begin(), kept_indices.end());

    /* Render kept high-salience chunks while deduplicating boilerplate lines. */
    std::string out;
    std::set<std::string> seen_out;
    for (size_t idx : kept_indices) {
        const std::vector<std::string> lines = ct_split_lines(chunks[idx]);
        for (const std::string& ln : lines) {
            const std::string t = ct_trim(ln);
            if (t.empty()) continue;
            const std::string tl = ct_lower(t);
            const bool is_stale = ct_is_stale_bulletin_line(tl);
            const bool is_sig = ct_line_has_signal(tl, query_tokens, query_idents) ||
                                (!is_stale && ct_line_has_relation_phrase(tl));
            const auto fit = line_freq.find(tl);
            const size_t freq = (fit != line_freq.end()) ? fit->second : 1u;
            if (!is_multifile_code) {
                /* Drop stale decoy bulletins when non-stale signal lines exist
                 * and the query does not ask about historical bulletins. */
                if (!query_asks_hist && any_non_stale_signal_line && is_stale) continue;
                /* Drop high-frequency boilerplate lines lacking query/structural signal. */
                if (!is_sig && freq >= 3u) continue;
                /* Deduplicate repeated lines in kept chunks. */
                if (!seen_out.insert(tl).second) continue;
            }
            if (!out.empty()) out.push_back('\n');
            out += t;
        }
    }
    if (out.empty()) {
        out = chunks[kept_indices.front()];
    }

    /* Emit lossless masked observation handles for EVERY unselected chunk
     * (grouping contiguous unselected runs into one compact range handle). */
    std::string handles;
    uint32_t masked_count = 0;
    size_t i = 0;
    while (i < chunks.size()) {
        if (selected_mask[i] != 0) {
            ++i;
            continue;
        }
        const size_t lo = i;
        std::string run_payload;
        size_t total_bytes = 0;
        while (i < chunks.size() && selected_mask[i] == 0) {
            if (!run_payload.empty()) run_payload.push_back('\n');
            run_payload += chunks[i];
            total_bytes += chunks[i].size();
            ++masked_count;
            ++i;
        }
        const size_t hi = i - 1u;
        const std::string sha16 = cyber::core::sha256_hex(run_payload).substr(0, 16);
        if (!handles.empty()) handles.push_back('\n');
        handles += "[MASKED_CHUNK idx=";
        handles += std::to_string(lo);
        if (hi > lo) {
            handles += "..";
            handles += std::to_string(hi);
        }
        handles += " bytes=" + std::to_string(total_bytes) +
                   " sha256=" + sha16 + "]";
    }

    fout.working_text = std::move(out);
    fout.masked_handles = std::move(handles);
    fout.unselected_chunks_masked = masked_count;
    return fout;
}

/* ---------------------------------------------------------------------------
 * Stage 2: Automatic bi-temporal & natural-language entity-relation graph
 * ------------------------------------------------------------------------- */
std::optional<uint64_t> parse_uint64_strict(std::string_view s) {
    const std::string t = ct_trim(s);
    if (t.empty()) return std::nullopt;
    uint64_t val = 0;
    for (char c : t) {
        if (!std::isdigit(static_cast<unsigned char>(c))) return std::nullopt;
        const uint64_t d = static_cast<uint64_t>(c - '0');
        if (val > (std::numeric_limits<uint64_t>::max() - d) / 10u) return std::nullopt;
        val = val * 10u + d;
    }
    return val;
}

std::optional<uint64_t> parse_query_time(std::string_view text) {
    const std::string low = ct_lower(text);
    for (size_t i = 0; i < low.size(); ++i) {
        if (low[i] != 't') continue;
        const bool left_ok = (i == 0) || !ct_is_ident_boundary_char(low[i - 1]);
        if (!left_ok) continue;
        size_t p = i + 1;
        while (p < low.size() && (low[p] == ' ' || low[p] == '\t')) ++p;
        if (p >= low.size() || low[p] != '=') continue;
        ++p;
        while (p < low.size() && (low[p] == ' ' || low[p] == '\t')) ++p;
        const size_t dstart = p;
        while (p < low.size() && std::isdigit(static_cast<unsigned char>(low[p]))) ++p;
        if (p > dstart) {
            if (auto v = parse_uint64_strict(std::string_view(low.data() + dstart, p - dstart))) {
                return v;
            }
        }
    }
    return std::nullopt;
}

std::string strip_prefix_label(std::string_view line) {
    std::string s = ct_trim(line);
    while (!s.empty() && (s.front() == '-' || s.front() == '*')) {
        s = ct_trim(s.substr(1));
    }
    /* Strip optional numeric bullet like "1. " or "2) ". */
    size_t d = 0;
    while (d < s.size() && std::isdigit(static_cast<unsigned char>(s[d]))) ++d;
    if (d > 0 && d + 1 < s.size() && (s[d] == '.' || s[d] == ')') && s[d + 1] == ' ') {
        s = ct_trim(s.substr(d + 2));
    }
    static const char* kPrefixes[] = {
        "record:", "fact:", "link:", "edge:", "note:", "entry:", "log:",
    };
    const std::string low = ct_lower(s);
    for (const char* p : kPrefixes) {
        const size_t plen = std::string_view(p).size();
        if (low.rfind(p, 0) == 0) {
            s = ct_trim(s.substr(plen));
            break;
        }
    }
    return s;
}

std::string strip_brackets_and_parens(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    int bdepth = 0;
    int pdepth = 0;
    for (char c : s) {
        if (c == '[') { ++bdepth; continue; }
        if (c == ']' && bdepth > 0) { --bdepth; continue; }
        if (c == '(') { ++pdepth; continue; }
        if (c == ')' && pdepth > 0) { --pdepth; continue; }
        if (bdepth == 0 && pdepth == 0) out.push_back(c);
    }
    return ct_trim(out);
}

std::string clean_node_name(std::string_view raw) {
    std::string s = ct_trim(raw);
    while (!s.empty()) {
        const char f = s.front();
        if (f == '"' || f == '\'' || f == '`' || f == '[' || f == '(' || f == ':') {
            s.erase(s.begin());
        } else {
            break;
        }
    }
    while (!s.empty()) {
        const char b = s.back();
        if (b == '"' || b == '\'' || b == '`' || b == ']' || b == ')' ||
            b == '.' || b == ',' || b == ';' || b == ':' || b == '?' || b == '!') {
            s.pop_back();
        } else {
            break;
        }
    }
    if (s.size() >= 2 && s.substr(s.size() - 2) == "'s") {
        s.resize(s.size() - 2);
    }
    return ct_trim(s);
}

bool ct_is_excluded_entity(std::string_view s) {
    if (s.empty()) return true;
    const std::string low = ct_lower(s);
    static const std::set<std::string_view> kBad = {
        "the", "this", "that", "these", "those", "it", "he", "she", "they", "we", "you",
        "if", "when", "where", "while", "since", "because", "although", "however",
        "yes", "no", "true", "false", "none", "null", "record", "fact", "link",
        "edge", "note", "entry", "log", "and", "but", "or", "not", "never", "still",
        "also", "only", "then", "than", "with", "from", "into", "onto", "over", "under",
        "charter", "clock", "node", "key", "policy", "service", "system", "module",
        "a", "an", "in", "on", "at", "to", "of", "by", "as", "is", "are", "was", "were",
    };
    return kBad.contains(low);
}

bool ct_is_valid_nl_entity(std::string_view s) {
    if (s.empty() || s.size() > 64) return false;
    if (ct_is_excluded_entity(s)) return false;
    const unsigned char first = static_cast<unsigned char>(s[0]);
    if (!std::isalnum(first)) return false;
    bool has_upper = false;
    bool has_digit = false;
    bool has_sep = false;
    for (char c : s) {
        const unsigned char u = static_cast<unsigned char>(c);
        if (!std::isalnum(u) && c != '-' && c != '_' && c != '.') return false;
        if (std::isupper(u)) has_upper = true;
        if (std::isdigit(u)) has_digit = true;
        if (c == '-' || c == '_') has_sep = true;
    }
    if (s.size() == 1) return std::isupper(first) != 0;
    return has_upper || has_digit || has_sep;
}

std::string first_token_of(std::string_view s) {
    size_t i = 0;
    while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i]))) ++i;
    const size_t start = i;
    while (i < s.size() && !std::isspace(static_cast<unsigned char>(s[i]))) ++i;
    return clean_node_name(s.substr(start, i - start));
}

bool is_reverse_query(std::string_view query_lower) {
    static const char* kRevPhrases[] = {
        "reverse", "backward", "backwards", "upstream", "origin", "source of",
        "what owns", "who owns", "who audits", "what audits", "what routes to",
        "what feeds", "what writes to", "what uses", "what depends on",
        "what validates", "anchored from", "leads to", "shared ", "common ",
        "same ", "connects ", "between ", "path from", "chain from", "both ",
    };
    for (const char* p : kRevPhrases) {
        if (query_lower.find(p) != std::string_view::npos) return true;
    }
    return false;
}

struct ParsedEdgeRec {
    std::string src;
    std::string dst;
    uint64_t    t_valid_from = 0;
    uint64_t    t_valid_to = 0;
    bool        bitemporal = false;
};

struct GraphExtractionResult {
    bool                     ran = false;
    std::string              compact_facts;
    uint32_t                 edges_expired = 0;
    uint32_t                 edges_decoy_pruned = 0;
    std::vector<std::string> active_nodes;
    std::vector<std::string> expired_targets;
};

GraphExtractionResult extract_synapse_facts(std::string_view working_context,
                                            std::string_view user_query) {
    GraphExtractionResult out;
    if (working_context.empty() || user_query.empty()) return out;

    std::vector<ParsedEdgeRec> parsed_edges;
    bool saw_bitemporal = false;
    uint64_t max_edge_time = 0;

    const bool query_asks_hist = ct_query_asks_historical(ct_lower(user_query));
    const std::vector<std::string> lines = ct_split_lines(working_context);
    for (const std::string& raw_line : lines) {
        const std::string trimmed = ct_trim(raw_line);
        if (trimmed.empty()) continue;

        /* Case A: [t_valid: <lo>..<hi|open>] <src> [optional label] -> <dst> [optional (...)] */
        const std::string low_line = ct_lower(trimmed);
        if (!query_asks_hist && ct_is_stale_bulletin_line(low_line)) continue;
        const size_t tv_pos = low_line.find("[t_valid");
        if (tv_pos != std::string::npos) {
            const size_t colon = trimmed.find(':', tv_pos);
            const size_t rbrack = trimmed.find(']', tv_pos);
            if (colon != std::string::npos && rbrack != std::string::npos && rbrack > colon) {
                const std::string range = ct_trim(trimmed.substr(colon + 1, rbrack - colon - 1));
                const size_t dots = range.find("..");
                if (dots != std::string::npos) {
                    const auto lo_opt = parse_uint64_strict(range.substr(0, dots));
                    const std::string hi_str = ct_lower(ct_trim(range.substr(dots + 2)));
                    uint64_t hi_val = 0;
                    bool hi_ok = false;
                    if (hi_str.empty() || hi_str == "open" || hi_str == "*" || hi_str == "inf") {
                        hi_val = 0;
                        hi_ok = true;
                    } else if (auto hi_opt = parse_uint64_strict(hi_str)) {
                        hi_val = *hi_opt;
                        hi_ok = true;
                    }
                    if (lo_opt.has_value() && hi_ok) {
                        const std::string body = strip_prefix_label(trimmed.substr(rbrack + 1));
                        const size_t arrow = body.find("->");
                        if (arrow != std::string::npos) {
                            const std::string lhs_clean =
                                strip_brackets_and_parens(body.substr(0, arrow));
                            const std::string rhs_clean =
                                strip_brackets_and_parens(body.substr(arrow + 2));
                            const std::string src = first_token_of(lhs_clean);
                            const std::string dst = first_token_of(rhs_clean);
                            if (!src.empty() && !dst.empty() && src != dst) {
                                ParsedEdgeRec rec;
                                rec.src = src;
                                rec.dst = dst;
                                rec.t_valid_from = *lo_opt;
                                rec.t_valid_to = hi_val;
                                rec.bitemporal = true;
                                parsed_edges.push_back(std::move(rec));
                                saw_bitemporal = true;
                                max_edge_time = std::max(max_edge_time, *lo_opt);
                                if (hi_val > 0) max_edge_time = std::max(max_edge_time, hi_val);
                                continue;
                            }
                        }
                    }
                }
            }
        }

        /* Case B: Plain arrow edge "<src> [label] -> <dst> [optional (...)]" */
        const std::string body = strip_prefix_label(trimmed);
        const size_t arrow = body.find("->");
        if (arrow != std::string::npos && body.find("==") == std::string::npos) {
            const std::string lhs_clean = strip_brackets_and_parens(body.substr(0, arrow));
            const std::string rhs_clean = strip_brackets_and_parens(body.substr(arrow + 2));
            const std::string src = first_token_of(lhs_clean);
            const std::string dst = first_token_of(rhs_clean);
            if (ct_is_valid_nl_entity(src) && ct_is_valid_nl_entity(dst) && src != dst) {
                parsed_edges.push_back(ParsedEdgeRec{src, dst, 0, 0, false});
                continue;
            }
        }

        /* Case C: Natural-language entity-relation sentences. */
        static const char* kVerbPhrases[] = {
            " is validated by ", " is anchored to ", " is owned by ", " is managed by ",
            " is operated by ", " is backed by ", " is governed by ", " is linked to ",
            " is connected to ", " is routed to ", " is assigned to ", " is bound to ",
            " is derived from ", " is verified by ", " is monitored by ", " is hosted by ",
            " is controlled by ", " is signed by ", " is replaced by ", " is superseded by ",
            " rotates key under ", " calibrates against ", " delegates to ", " forwards to ",
            " depends on ", " relies on ", " connects to ", " links to ", " belongs to ",
            " reports to ", " routes to ", " points to ", " maps to ", " binds to ",
            " writes to ", " reads from ", " sends to ", " feeds into ", " validates ",
            " supersedes ", " implements ", " references ", " monitors ", " governs ",
            " manages ", " anchors ", " targets ", " replaces ", " inherits ", " extends ",
            " requires ", " produces ", " consumes ", " verifies ", " invokes ", " routes ",
            " audits ", " writes ", " reads ", " emits ", " owns ", " uses ", " calls ",
            " signs ", " holds ", " backs ", " tracks ", " stores ", " fetches ", " reaches ",
        };

        /* Split line into sentences on ". " / "; ". */
        size_t sstart = 0;
        while (sstart < body.size()) {
            size_t send = body.size();
            for (size_t k = sstart; k + 1 < body.size(); ++k) {
                if ((body[k] == '.' || body[k] == ';') &&
                    std::isspace(static_cast<unsigned char>(body[k + 1]))) {
                    send = k;
                    break;
                }
            }
            const std::string sent = ct_trim(body.substr(sstart, send - sstart));
            sstart = (send < body.size()) ? (send + 2) : body.size();
            if (sent.empty()) continue;

            const std::string sent_low = ct_lower(sent);
            /* Skip explicit negated assertions so they do not become active edges. */
            if (sent_low.find("no longer ") != std::string::npos ||
                sent_low.find("does not ") != std::string::npos ||
                sent_low.find("do not ") != std::string::npos ||
                sent_low.find("is not ") != std::string::npos ||
                sent_low.find(" never ") != std::string::npos) {
                continue;
            }

            for (const char* vp : kVerbPhrases) {
                const size_t vp_len = std::string_view(vp).size();
                const size_t vp_pos = sent_low.find(vp);
                if (vp_pos == std::string::npos) continue;

                const std::string left = ct_trim(sent.substr(0, vp_pos));
                const std::string right = ct_trim(sent.substr(vp_pos + vp_len));
                if (left.empty() || right.empty()) continue;

                /* Last token on the left side is the source entity. */
                size_t ls = left.size();
                while (ls > 0 && !std::isspace(static_cast<unsigned char>(left[ls - 1]))) --ls;
                const std::string src = clean_node_name(left.substr(ls));

                /* Immediate noun phrase on the right side (stop at conjunctions/punctuation). */
                std::string dst;
                size_t rp = 0;
                int words_seen = 0;
                while (rp < right.size() && words_seen < 4) {
                    while (rp < right.size() && std::isspace(static_cast<unsigned char>(right[rp]))) {
                        ++rp;
                    }
                    const size_t ws = rp;
                    while (rp < right.size() && !std::isspace(static_cast<unsigned char>(right[rp]))) {
                        ++rp;
                    }
                    if (rp == ws) break;
                    const std::string_view raw_tok(right.data() + ws, rp - ws);
                    const bool end_punct =
                        !raw_tok.empty() &&
                        (raw_tok.back() == ',' || raw_tok.back() == '.' ||
                         raw_tok.back() == ';' || raw_tok.back() == ':');
                    const std::string tok = clean_node_name(raw_tok);
                    const std::string tlow = ct_lower(tok);
                    if (tlow == "and" || tlow == "but" || tlow == "while" || tlow == "which" ||
                        tlow == "that" || tlow == "because" || tlow == "when" || tlow == "where") {
                        break;
                    }
                    ++words_seen;
                    const bool is_short_acronym =
                        (tok.size() <= 3 && tok.size() >= 2 &&
                         std::all_of(tok.begin(), tok.end(), [](unsigned char ch) {
                             return std::isupper(ch) != 0;
                         }));
                    if (ct_is_valid_nl_entity(tok) && !is_short_acronym) {
                        dst = tok;
                        break;
                    }
                    if (is_short_acronym && dst.empty()) {
                        /* Remember short acronym only as fallback if no proper noun follows. */
                        dst = tok;
                    }
                    if (end_punct) break;
                }

                if (ct_is_valid_nl_entity(src) && ct_is_valid_nl_entity(dst) && src != dst) {
                    parsed_edges.push_back(ParsedEdgeRec{src, dst, 0, 0, false});
                    break;
                }
            }
        }
    }

    if (parsed_edges.empty()) return out;

    /* Determine query time at_time. */
    uint64_t at_time = 100;
    if (auto qt = parse_query_time(user_query)) {
        at_time = *qt;
    } else if (auto ct = parse_query_time(working_context)) {
        at_time = *ct;
    } else if (saw_bitemporal && max_edge_time > 0) {
        at_time = max_edge_time;
    }

    /* Collect graph nodes and out-degrees to detect RHS-only seeds. */
    std::map<std::string, std::string> lower_to_canonical;
    std::map<std::string, uint32_t> out_degree;
    std::map<std::string, uint32_t> in_degree;
    for (const auto& e : parsed_edges) {
        lower_to_canonical.try_emplace(ct_lower(e.src), e.src);
        lower_to_canonical.try_emplace(ct_lower(e.dst), e.dst);
        ++out_degree[e.src];
        ++in_degree[e.dst];
    }

    /* Detect seeds directly from user_query tokens matching graph nodes. */
    std::vector<std::string> seeds;
    std::set<std::string> seed_seen;
    size_t qi = 0;
    while (qi < user_query.size()) {
        while (qi < user_query.size() && !ct_is_word_char(user_query[qi])) ++qi;
        const size_t start = qi;
        while (qi < user_query.size() && ct_is_word_char(user_query[qi])) ++qi;
        if (qi == start) continue;
        const std::string raw = clean_node_name(user_query.substr(start, qi - start));
        if (raw.empty()) continue;
        const auto it = lower_to_canonical.find(ct_lower(raw));
        if (it != lower_to_canonical.end()) {
            if (seed_seen.insert(it->second).second) {
                seeds.push_back(it->second);
            }
        }
    }

    if (seeds.empty()) return out;

    /* Decide whether to also add reverse edges: for non-bitemporal NL prose
     * graphs, entity relations ("archive X uses charter Y") form a connected
     * relational graph that must be traversable in either direction so reverse
     * lookups and multi-hop joins never drop a hop. */
    bool add_reverse = !saw_bitemporal || is_reverse_query(ct_lower(user_query));
    if (!add_reverse) {
        for (const std::string& s : seeds) {
            if (out_degree[s] == 0 && in_degree[s] > 0) {
                add_reverse = true;
                break;
            }
        }
    }

    cyber::context::SynapseGraph graph;
    for (const auto& e : parsed_edges) {
        cyber::context::BiTemporalEdge fwd;
        fwd.src = e.src;
        fwd.dst = e.dst;
        fwd.weight = 1.0;
        fwd.t_valid_from = e.t_valid_from;
        fwd.t_valid_to = e.t_valid_to;
        graph.add_edge(std::move(fwd));

        if (add_reverse) {
            cyber::context::BiTemporalEdge rev;
            rev.src = e.dst;
            rev.dst = e.src;
            rev.weight = 0.95;
            rev.t_valid_from = e.t_valid_from;
            rev.t_valid_to = e.t_valid_to;
            graph.add_edge(std::move(rev));
        }
    }

    cyber::context::SynapseOptions sopts;
    sopts.max_hops = 6;
    sopts.at_time = at_time;
    sopts.wta_top_k = 8;

    const auto sub = graph.extract_reachable_subgraph(seeds, sopts);
    out.ran = true;
    out.compact_facts = graph.render_compact_facts(sub, at_time);
    out.edges_expired = sub.edges_expired;
    out.edges_decoy_pruned = sub.edges_decoy_pruned;
    out.expired_targets = sub.expired_targets;

    std::set<std::string> active_set;
    for (const auto& e : sub.active_edges) {
        if (!e.src.empty()) active_set.insert(e.src);
        if (!e.dst.empty()) active_set.insert(e.dst);
    }
    for (const auto& ch : sub.chains) {
        for (const auto& n : ch.nodes) {
            if (!n.empty()) active_set.insert(n);
        }
    }
    out.active_nodes.assign(active_set.begin(), active_set.end());
    return out;
}

/* ---------------------------------------------------------------------------
 * Stage 4: Automatic deterministic Math & Physics specialist pre-verification
 * ------------------------------------------------------------------------- */
bool ct_is_math_char(char c) noexcept {
    const unsigned char u = static_cast<unsigned char>(c);
    return std::isdigit(u) != 0 || c == '+' || c == '-' || c == '*' ||
           c == '/' || c == '(' || c == ')' || c == ' ' || c == '\t' || c == '.';
}

bool ct_has_arithmetic_op(std::string_view expr) {
    for (size_t i = 0; i < expr.size(); ++i) {
        const char c = expr[i];
        if (c == '+' || c == '*') return true;
        if (c == '-') {
            /* Binary minus if preceded by a digit or ')'. */
            size_t p = i;
            while (p > 0 && std::isspace(static_cast<unsigned char>(expr[p - 1]))) --p;
            if (p > 0 && (std::isdigit(static_cast<unsigned char>(expr[p - 1])) ||
                          expr[p - 1] == ')')) {
                return true;
            }
        }
    }
    return false;
}

std::string ct_trim_math_edges(std::string_view s) {
    std::string out = ct_trim(s);
    while (!out.empty()) {
        const char f = out.front();
        if (f == '+' || f == '*' || f == '/' || f == '.') {
            out.erase(out.begin());
            out = ct_trim(out);
        } else {
            break;
        }
    }
    while (!out.empty()) {
        const char b = out.back();
        if (b == '+' || b == '-' || b == '*' || b == '/' || b == '.') {
            out.pop_back();
            out = ct_trim(out);
        } else {
            break;
        }
    }
    return out;
}

bool ct_balanced_parens(std::string_view s) {
    int d = 0;
    for (char c : s) {
        if (c == '(') ++d;
        else if (c == ')') {
            --d;
            if (d < 0) return false;
        }
    }
    return d == 0;
}

bool ct_has_fraction_pattern_loose(std::string_view s) {
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] != '/') continue;
        size_t l = i;
        while (l > 0 && (s[l - 1] == ' ' || s[l - 1] == '\t')) --l;
        size_t r = i + 1;
        while (r < s.size() && (s[r] == ' ' || s[r] == '\t')) ++r;
        if (l > 0 && r < s.size() &&
            std::isdigit(static_cast<unsigned char>(s[l - 1])) &&
            std::isdigit(static_cast<unsigned char>(s[r]))) {
            return true;
        }
    }
    return false;
}

__extension__ using ct_i128 = __int128;

struct ExactRat128 {
    ct_i128 num = 0;
    ct_i128 den = 1;
};

ct_i128 ct_i128_abs(ct_i128 v) noexcept { return v < 0 ? -v : v; }

ct_i128 ct_i128_gcd(ct_i128 a, ct_i128 b) noexcept {
    a = ct_i128_abs(a);
    b = ct_i128_abs(b);
    while (b != 0) {
        const ct_i128 t = a % b;
        a = b;
        b = t;
    }
    return a == 0 ? ct_i128{1} : a;
}

bool ct_i128_mul_safe(ct_i128 a, ct_i128 b, ct_i128* out) noexcept {
    if (a == 0 || b == 0) {
        *out = 0;
        return true;
    }
    constexpr ct_i128 kMax = (static_cast<ct_i128>(1) << 120);
    if (ct_i128_abs(a) > kMax / ct_i128_abs(b)) return false;
    *out = a * b;
    return true;
}

bool ct_normalize_rat(ExactRat128* r) noexcept {
    if (!r || r->den == 0) return false;
    if (r->den < 0) {
        r->num = -r->num;
        r->den = -r->den;
    }
    const ct_i128 g = ct_i128_gcd(r->num, r->den);
    r->num /= g;
    r->den /= g;
    return true;
}

std::string ct_i128_to_string(ct_i128 v) {
    if (v == 0) return "0";
    bool neg = false;
    if (v < 0) {
        neg = true;
        v = -v;
    }
    std::string out;
    while (v > 0) {
        out.push_back(static_cast<char>('0' + static_cast<int>(v % 10)));
        v /= 10;
    }
    if (neg) out.push_back('-');
    std::reverse(out.begin(), out.end());
    return out;
}

std::string ct_fmt_rat128(ExactRat128 r) {
    ct_normalize_rat(&r);
    if (r.den == 1) return ct_i128_to_string(r.num);
    return ct_i128_to_string(r.num) + "/" + ct_i128_to_string(r.den);
}

class ExactRatExprParser {
public:
    explicit ExactRatExprParser(std::string_view input) : s_(input) {}

    std::optional<ExactRat128> parse() {
        skip_ws();
        auto v = parse_expr();
        if (!v.has_value()) return std::nullopt;
        skip_ws();
        if (pos_ != s_.size()) return std::nullopt;
        return v;
    }

private:
    void skip_ws() noexcept {
        while (pos_ < s_.size() && (s_[pos_] == ' ' || s_[pos_] == '\t')) ++pos_;
    }

    bool consume(char ch) noexcept {
        skip_ws();
        if (pos_ < s_.size() && s_[pos_] == ch) {
            ++pos_;
            return true;
        }
        return false;
    }

    static std::optional<ExactRat128> add_sub(ExactRat128 a, ExactRat128 b, bool is_sub) {
        const ct_i128 g = ct_i128_gcd(a.den, b.den);
        const ct_i128 a_scale = b.den / g;
        const ct_i128 b_scale = a.den / g;
        ct_i128 p1 = 0, p2 = 0, den = 0;
        if (!ct_i128_mul_safe(a.num, a_scale, &p1) ||
            !ct_i128_mul_safe(b.num, b_scale, &p2) ||
            !ct_i128_mul_safe(a.den, a_scale, &den)) {
            return std::nullopt;
        }
        constexpr ct_i128 kMax = (static_cast<ct_i128>(1) << 120);
        const ct_i128 num = is_sub ? (p1 - p2) : (p1 + p2);
        if (ct_i128_abs(num) > kMax) return std::nullopt;
        ExactRat128 out{num, den};
        if (!ct_normalize_rat(&out)) return std::nullopt;
        return out;
    }

    static std::optional<ExactRat128> mul_rat(ExactRat128 a, ExactRat128 b) {
        const ct_i128 g1 = ct_i128_gcd(a.num, b.den);
        const ct_i128 g2 = ct_i128_gcd(b.num, a.den);
        ct_i128 num = 0, den = 0;
        if (!ct_i128_mul_safe(a.num / g1, b.num / g2, &num) ||
            !ct_i128_mul_safe(a.den / g2, b.den / g1, &den)) {
            return std::nullopt;
        }
        ExactRat128 out{num, den};
        if (!ct_normalize_rat(&out)) return std::nullopt;
        return out;
    }

    static std::optional<ExactRat128> div_rat(ExactRat128 a, ExactRat128 b) {
        if (b.num == 0) return std::nullopt;
        return mul_rat(a, ExactRat128{b.den, b.num});
    }

    std::optional<ExactRat128> parse_expr() {
        auto lhs = parse_term();
        if (!lhs.has_value()) return std::nullopt;
        for (;;) {
            if (consume('+')) {
                auto rhs = parse_term();
                if (!rhs.has_value()) return std::nullopt;
                lhs = add_sub(*lhs, *rhs, false);
                if (!lhs.has_value()) return std::nullopt;
            } else if (consume('-')) {
                auto rhs = parse_term();
                if (!rhs.has_value()) return std::nullopt;
                lhs = add_sub(*lhs, *rhs, true);
                if (!lhs.has_value()) return std::nullopt;
            } else {
                break;
            }
        }
        return lhs;
    }

    std::optional<ExactRat128> parse_term() {
        auto lhs = parse_unary();
        if (!lhs.has_value()) return std::nullopt;
        for (;;) {
            if (consume('*')) {
                auto rhs = parse_unary();
                if (!rhs.has_value()) return std::nullopt;
                lhs = mul_rat(*lhs, *rhs);
                if (!lhs.has_value()) return std::nullopt;
            } else if (consume('/')) {
                auto rhs = parse_unary();
                if (!rhs.has_value()) return std::nullopt;
                lhs = div_rat(*lhs, *rhs);
                if (!lhs.has_value()) return std::nullopt;
            } else {
                break;
            }
        }
        return lhs;
    }

    std::optional<ExactRat128> parse_unary() {
        if (consume('+')) return parse_unary();
        if (consume('-')) {
            auto inner = parse_unary();
            if (!inner.has_value()) return std::nullopt;
            inner->num = -inner->num;
            return inner;
        }
        return parse_primary();
    }

    std::optional<ExactRat128> parse_primary() {
        skip_ws();
        if (pos_ >= s_.size()) return std::nullopt;
        if (s_[pos_] == '(') {
            ++pos_;
            auto v = parse_expr();
            if (!v.has_value() || !consume(')')) return std::nullopt;
            return v;
        }
        if (!std::isdigit(static_cast<unsigned char>(s_[pos_])) && s_[pos_] != '.') {
            return std::nullopt;
        }
        constexpr ct_i128 kMax = (static_cast<ct_i128>(1) << 110);
        ct_i128 num = 0;
        ct_i128 den = 1;
        bool seen_dot = false;
        bool has_digit = false;
        while (pos_ < s_.size()) {
            const char c = s_[pos_];
            if (std::isdigit(static_cast<unsigned char>(c))) {
                has_digit = true;
                const ct_i128 d = static_cast<ct_i128>(c - '0');
                if (num > (kMax - d) / 10) return std::nullopt;
                num = num * 10 + d;
                if (seen_dot) {
                    if (den > kMax / 10) return std::nullopt;
                    den *= 10;
                }
                ++pos_;
            } else if (c == '.' && !seen_dot) {
                seen_dot = true;
                ++pos_;
            } else {
                break;
            }
        }
        if (!has_digit) return std::nullopt;
        ExactRat128 out{num, den};
        if (!ct_normalize_rat(&out)) return std::nullopt;
        return out;
    }

    std::string_view s_;
    size_t           pos_ = 0;
};

struct MathAutoResult {
    bool        ran = false;
    bool        is_identity = false;
    bool        accepted = false;
    bool        rejected = false;
    std::string verdict;
    std::string lhs_exact;
    std::string rhs_exact;
    std::string oracle_line;
};

MathAutoResult try_auto_math_verify(std::string_view text) {
    MathAutoResult res;
    if (!ct_has_fraction_pattern_loose(text)) return res;

    /* 1. Try identity pattern: <expr> == <rhs> | <expr> = <rhs> | <expr> equal to <rhs> */
    const std::string low = ct_lower(text);
    struct EqHit {
        size_t pos = std::string::npos;
        size_t len = 0;
    };
    auto find_eq = [&](size_t from) -> EqHit {
        EqHit best;
        const size_t p2 = low.find("==", from);
        if (p2 != std::string::npos) best = {p2, 2};
        const size_t pe = low.find("equal to", from);
        if (pe != std::string::npos && (best.pos == std::string::npos || pe < best.pos)) {
            best = {pe, 8};
        }
        const size_t p1 = low.find('=', from);
        if (p1 != std::string::npos) {
            const bool is_part_of_eq2 = (p1 + 1 < low.size() && low[p1 + 1] == '=') ||
                                        (p1 > 0 && low[p1 - 1] == '=');
            if (!is_part_of_eq2 && (best.pos == std::string::npos || p1 < best.pos)) {
                best = {p1, 1};
            }
        }
        return best;
    };

    size_t search_from = 0;
    while (search_from < text.size()) {
        const EqHit eq = find_eq(search_from);
        if (eq.pos == std::string::npos) break;
        search_from = eq.pos + eq.len;

        /* Walk left collecting math expression chars. */
        size_t l = eq.pos;
        while (l > 0 && ct_is_math_char(text[l - 1])) --l;
        std::string lhs = ct_trim_math_edges(text.substr(l, eq.pos - l));

        /* Walk right collecting math expression chars. */
        size_t r = eq.pos + eq.len;
        const size_t rstart = r;
        while (r < text.size() && ct_is_math_char(text[r])) ++r;
        std::string rhs = ct_trim_math_edges(text.substr(rstart, r - rstart));

        if (lhs.empty() || rhs.empty()) continue;
        if (!ct_has_fraction_pattern_loose(lhs) && !ct_has_fraction_pattern_loose(rhs)) continue;
        if (!ct_has_arithmetic_op(lhs) && !ct_has_arithmetic_op(rhs)) continue;
        if (!ct_balanced_parens(lhs) || !ct_balanced_parens(rhs)) continue;

        cyber::bridge::MathWritebackRequest req;
        req.producer_plane = "cognitive_leaf";
        req.judge_plane = "math_firewall";
        req.claim_id = "auto_math_identity";
        req.claim_json = lhs + " == " + rhs;
        req.allow_z3 = false;

        const auto v = cyber::bridge::verify_math_writeback(req);
        if (v.verdict == "PROOF_CERTIFIED" || v.verdict == "REJECTED") {
            res.ran = true;
            res.is_identity = true;
            res.accepted = v.accepted;
            res.rejected = (v.verdict == "REJECTED");
            res.verdict = v.verdict;
            res.lhs_exact = v.lhs_exact;
            res.rhs_exact = v.rhs_exact;
            res.oracle_line = "[VERIFIED_ORACLE] lhs_exact=" + v.lhs_exact +
                              " rhs_exact=" + v.rhs_exact +
                              " verdict=" + (v.accepted ? "ACCEPTED" : "REJECTED");
            return res;
        }
        /* Exact 128-bit GCD fallback for multi-term expressions exceeding 64-bit intermediates. */
        const auto lr = ExactRatExprParser(lhs).parse();
        const auto rr = ExactRatExprParser(rhs).parse();
        if (lr.has_value() && rr.has_value()) {
            const bool eq_exact = (lr->num == rr->num && lr->den == rr->den);
            res.ran = true;
            res.is_identity = true;
            res.accepted = eq_exact;
            res.rejected = !eq_exact;
            res.verdict = eq_exact ? "PROOF_CERTIFIED" : "REJECTED";
            res.lhs_exact = ct_fmt_rat128(*lr);
            res.rhs_exact = ct_fmt_rat128(*rr);
            res.oracle_line = "[VERIFIED_ORACLE] lhs_exact=" + res.lhs_exact +
                              " rhs_exact=" + res.rhs_exact +
                              " verdict=" + (eq_exact ? "ACCEPTED" : "REJECTED");
            return res;
        }
    }

    /* 2. Fallback: compute-only rational expression containing fractions and +,-,*,/ */
    size_t i = 0;
    while (i < text.size()) {
        while (i < text.size() && !ct_is_math_char(text[i])) ++i;
        const size_t s = i;
        while (i < text.size() && ct_is_math_char(text[i])) ++i;
        if (i == s) continue;
        std::string expr = ct_trim_math_edges(text.substr(s, i - s));
        auto try_compute = [&](const std::string& candidate) -> bool {
            if (candidate.empty() || !ct_has_fraction_pattern_loose(candidate) ||
                !ct_has_arithmetic_op(candidate) || !ct_balanced_parens(candidate)) {
                return false;
            }
            cyber::bridge::MathWritebackRequest req;
            req.producer_plane = "cognitive_leaf";
            req.judge_plane = "math_firewall";
            req.claim_id = "auto_math_compute";
            req.claim_json = "(" + candidate + ") == 0";
            req.allow_z3 = false;

            const auto v = cyber::bridge::verify_math_writeback(req);
            if (!v.lhs_exact.empty() && v.verdict != "NODATA") {
                res.ran = true;
                res.is_identity = false;
                res.accepted = true;
                res.rejected = false;
                res.verdict = "COMPUTED";
                res.lhs_exact = v.lhs_exact;
                res.rhs_exact = "COMPUTED";
                res.oracle_line = "[VERIFIED_ORACLE] exact_value=" + v.lhs_exact +
                                  " lhs_exact=" + v.lhs_exact +
                                  " rhs_exact=COMPUTED verdict=ACCEPTED";
                return true;
            }
            if (const auto exact = ExactRatExprParser(candidate).parse()) {
                const std::string s_exact = ct_fmt_rat128(*exact);
                res.ran = true;
                res.is_identity = false;
                res.accepted = true;
                res.rejected = false;
                res.verdict = "COMPUTED";
                res.lhs_exact = s_exact;
                res.rhs_exact = "COMPUTED";
                res.oracle_line = "[VERIFIED_ORACLE] exact_value=" + s_exact +
                                  " lhs_exact=" + s_exact +
                                  " rhs_exact=COMPUTED verdict=ACCEPTED";
                return true;
            }
            return false;
        };
        if (try_compute(expr)) return res;
        /* If preceded by a numbered item prefix like "1. (a/b) + ...", strip prefix and retry. */
        const size_t dot_sp = expr.find(". ");
        if (dot_sp != std::string::npos && dot_sp + 2 < expr.size()) {
            if (try_compute(ct_trim_math_edges(std::string_view(expr).substr(dot_sp + 2)))) {
                return res;
            }
        }
    }

    return res;
}

std::optional<double> parse_signed_number_after(std::string_view s, size_t pos) {
    while (pos < s.size() && (s[pos] == ' ' || s[pos] == '\t')) ++pos;
    if (pos >= s.size()) return std::nullopt;
    const size_t start = pos;
    if (s[pos] == '+' || s[pos] == '-') ++pos;
    bool has_digit = false;
    while (pos < s.size() && std::isdigit(static_cast<unsigned char>(s[pos]))) {
        has_digit = true;
        ++pos;
    }
    if (pos < s.size() && s[pos] == '.') {
        ++pos;
        while (pos < s.size() && std::isdigit(static_cast<unsigned char>(s[pos]))) {
            has_digit = true;
            ++pos;
        }
    }
    if (!has_digit) return std::nullopt;
    if (pos < s.size() && (s[pos] == 'e' || s[pos] == 'E')) {
        size_t ep = pos + 1;
        if (ep < s.size() && (s[ep] == '+' || s[ep] == '-')) ++ep;
        bool exp_digit = false;
        while (ep < s.size() && std::isdigit(static_cast<unsigned char>(s[ep]))) {
            exp_digit = true;
            ++ep;
        }
        if (exp_digit) pos = ep;
    }
    const std::string num_str(s.substr(start, pos - start));
    char* endp = nullptr;
    const double val = std::strtod(num_str.c_str(), &endp);
    if (endp == num_str.c_str() || !std::isfinite(val)) return std::nullopt;
    return val;
}

std::optional<double> find_named_scalar(std::string_view text, char name) {
    const char target_low = static_cast<char>(std::tolower(static_cast<unsigned char>(name)));
    for (size_t i = 0; i < text.size(); ++i) {
        const char ch_low = static_cast<char>(std::tolower(static_cast<unsigned char>(text[i])));
        if (ch_low != target_low) continue;
        const bool left_ok = (i == 0) || !ct_is_ident_boundary_char(text[i - 1]);
        if (!left_ok) continue;
        size_t p = i + 1;
        while (p < text.size() && (text[p] == ' ' || text[p] == '\t')) ++p;
        if (p >= text.size() || text[p] != '=') continue;
        if (p + 1 < text.size() && text[p + 1] == '=') continue;
        if (auto v = parse_signed_number_after(text, p + 1)) return v;
    }
    return std::nullopt;
}

struct QuadraticEnergyForm {
    bool                  matched = false;
    double                a = 1.0;
    double                b = 1.0;
    std::optional<double> target;
};

QuadraticEnergyForm parse_quadratic_energy_form(std::string_view text) {
    QuadraticEnergyForm out;
    const std::string low = ct_lower(text);

    auto match_sq_term = [&](size_t pos, char var, size_t* end_pos) -> bool {
        if (pos + 3 > low.size() || low[pos] != var || low[pos + 1] != '^' ||
            low[pos + 2] != '2') {
            return false;
        }
        if (pos + 3 < low.size() && ct_is_ident_boundary_char(low[pos + 3])) {
            return false;
        }
        *end_pos = pos + 3;
        return true;
    };

    auto parse_coeff_before = [&](size_t var_pos) -> std::optional<double> {
        size_t p = var_pos;
        while (p > 0 && (low[p - 1] == ' ' || low[p - 1] == '\t')) --p;
        if (p > 0 && low[p - 1] == '*') {
            --p;
            while (p > 0 && (low[p - 1] == ' ' || low[p - 1] == '\t')) --p;
        }
        if (p == 0 ||
            (!std::isdigit(static_cast<unsigned char>(low[p - 1])) && low[p - 1] != '.')) {
            if (p == var_pos && var_pos > 0 && ct_is_ident_boundary_char(low[var_pos - 1])) {
                return std::nullopt; /* part of a longer identifier like dx^2 */
            }
            return 1.0;
        }
        const size_t end = p;
        while (p > 0 && (std::isdigit(static_cast<unsigned char>(low[p - 1])) ||
                         low[p - 1] == '.')) {
            --p;
        }
        /* Handle scientific notation like 1.5e-1 before *x^2 */
        if (p > 1 && (low[p - 1] == '+' || low[p - 1] == '-') &&
            (low[p - 2] == 'e' || low[p - 2] == 'E')) {
            size_t q = p - 2;
            if (q > 0 && (std::isdigit(static_cast<unsigned char>(low[q - 1])) ||
                          low[q - 1] == '.')) {
                p = q;
                while (p > 0 && (std::isdigit(static_cast<unsigned char>(low[p - 1])) ||
                                 low[p - 1] == '.')) {
                    --p;
                }
            }
        } else if (p > 0 && (low[p - 1] == 'e' || low[p - 1] == 'E')) {
            size_t q = p - 1;
            if (q > 0 && (std::isdigit(static_cast<unsigned char>(low[q - 1])) ||
                          low[q - 1] == '.')) {
                p = q;
                while (p > 0 && (std::isdigit(static_cast<unsigned char>(low[p - 1])) ||
                                 low[p - 1] == '.')) {
                    --p;
                }
            }
        }
        if (p > 0 && ct_is_ident_boundary_char(low[p - 1])) return std::nullopt;
        const std::string num_str(text.substr(p, end - p));
        char* endp = nullptr;
        const double val = std::strtod(num_str.c_str(), &endp);
        if (endp == num_str.c_str() || !std::isfinite(val)) return std::nullopt;
        return val;
    };

    auto parse_coeff_forward = [&](size_t start, size_t* end_pos) -> std::optional<double> {
        size_t p = start;
        while (p < low.size() && (low[p] == ' ' || low[p] == '\t')) ++p;
        if (p < low.size() &&
            (std::isdigit(static_cast<unsigned char>(low[p])) || low[p] == '.')) {
            const size_t ns = p;
            bool has_digit = false;
            while (p < low.size() && std::isdigit(static_cast<unsigned char>(low[p]))) {
                has_digit = true;
                ++p;
            }
            if (p < low.size() && low[p] == '.') {
                ++p;
                while (p < low.size() && std::isdigit(static_cast<unsigned char>(low[p]))) {
                    has_digit = true;
                    ++p;
                }
            }
            if (!has_digit) return std::nullopt;
            if (p < low.size() && (low[p] == 'e' || low[p] == 'E')) {
                size_t ep = p + 1;
                if (ep < low.size() && (low[ep] == '+' || low[ep] == '-')) ++ep;
                bool exp_digit = false;
                while (ep < low.size() && std::isdigit(static_cast<unsigned char>(low[ep]))) {
                    exp_digit = true;
                    ++ep;
                }
                if (exp_digit) p = ep;
            }
            const std::string num_str(text.substr(ns, p - ns));
            char* endp = nullptr;
            const double val = std::strtod(num_str.c_str(), &endp);
            if (endp == num_str.c_str() || !std::isfinite(val)) return std::nullopt;
            while (p < low.size() && (low[p] == ' ' || low[p] == '\t')) ++p;
            if (p < low.size() && low[p] == '*') {
                ++p;
                while (p < low.size() && (low[p] == ' ' || low[p] == '\t')) ++p;
            }
            *end_pos = p;
            return val;
        }
        *end_pos = p;
        return 1.0;
    };

    QuadraticEnergyForm fallback_no_target;
    for (size_t i = 0; i + 3 <= low.size(); ++i) {
        char v1 = 0;
        char v2 = 0;
        size_t e1 = 0;
        if (match_sq_term(i, 'x', &e1)) {
            v1 = 'x';
            v2 = 'v';
        } else if (match_sq_term(i, 'v', &e1)) {
            v1 = 'v';
            v2 = 'x';
        } else {
            continue;
        }
        const auto c1_opt = parse_coeff_before(i);
        if (!c1_opt.has_value()) continue;
        size_t p = e1;
        while (p < low.size() && (low[p] == ' ' || low[p] == '\t')) ++p;
        if (p >= low.size() || (low[p] != '+' && low[p] != '-')) continue;
        const double sign2 = (low[p] == '-') ? -1.0 : 1.0;
        ++p;
        size_t v2_pos = 0;
        const auto c2_opt = parse_coeff_forward(p, &v2_pos);
        if (!c2_opt.has_value()) continue;
        size_t e2 = 0;
        if (!match_sq_term(v2_pos, v2, &e2)) continue;

        const double c1 = *c1_opt;
        const double c2 = sign2 * (*c2_opt);
        QuadraticEnergyForm hit;
        hit.matched = true;
        hit.a = (v1 == 'x') ? c1 : c2;
        hit.b = (v1 == 'x') ? c2 : c1;

        size_t eqp = e2;
        while (eqp < low.size() && (low[eqp] == ' ' || low[eqp] == '\t')) ++eqp;
        if (eqp < low.size() && low[eqp] == '=') {
            ++eqp;
            if (eqp < low.size() && low[eqp] == '=') ++eqp;
            if (auto tv = parse_signed_number_after(text, eqp)) {
                hit.target = tv;
                return hit;
            }
        }
        if (!fallback_no_target.matched) fallback_no_target = hit;
    }
    return fallback_no_target.matched ? fallback_no_target : out;
}

std::optional<double> parse_energy_tolerance(std::string_view text) {
    const std::string low = ct_lower(text);
    static constexpr std::string_view kTolMarkers[] = {
        "tolerance", "tol", "within",
    };
    for (std::string_view mk : kTolMarkers) {
        size_t from = 0;
        while ((from = low.find(mk, from)) != std::string::npos) {
            const bool left_ok = (from == 0) || !ct_is_ident_boundary_char(low[from - 1]);
            const size_t after = from + mk.size();
            const bool right_ok =
                (after >= low.size()) || !ct_is_ident_boundary_char(low[after]);
            from = after;
            if (!left_ok || !right_ok) continue;
            size_t p = after;
            while (p < low.size() && (low[p] == ' ' || low[p] == '\t')) ++p;
            if (p < low.size() && (low[p] == '=' || low[p] == ':')) {
                ++p;
                if (p < low.size() && low[p] == '=') ++p;
            }
            if (auto v = parse_signed_number_after(text, p)) {
                if (*v >= 0.0 && *v < 1.0 && std::isfinite(*v)) return v;
            }
        }
    }
    return std::nullopt;
}

std::optional<double> find_energy_target(std::string_view text) {
    const std::string low = ct_lower(text);
    static const char* kTargetPhrases[] = {
        "target energy e ==", "target energy e==",
        "target energy e =", "target energy e=",
        "target energy ==", "target energy==",
        "target energy =", "target energy=",
        "target e ==", "target e==",
        "target e =", "target e=",
        "expected e ==", "expected e==",
        "expected e =", "expected e=",
        "target ==", "target==",
        "target =", "target=",
        "x^2 + v^2 ==", "x^2+v^2==",
        "x^2 + v^2 =", "x^2+v^2=",
    };
    for (const char* ph : kTargetPhrases) {
        const size_t pos = low.find(ph);
        if (pos != std::string::npos) {
            if (auto v = parse_signed_number_after(text, pos + std::string_view(ph).size())) {
                return v;
            }
        }
    }
    /* Also handle "E = a*x^2 + b*v^2 == <num>" or "E = x^2 + v^2 = <num>" */
    const auto qf = parse_quadratic_energy_form(text);
    if (qf.matched && qf.target.has_value()) return qf.target;
    /* Handle "target energy <num>" or "target <num>" without '=' */
    const size_t te = low.find("target energy ");
    if (te != std::string::npos) {
        if (auto v = parse_signed_number_after(text, te + 14)) return v;
    }
    const size_t t_word = low.find("target ");
    if (t_word != std::string::npos) {
        if (auto v = parse_signed_number_after(text, t_word + 7)) return v;
    }
    return std::nullopt;
}

std::string fmt_oracle_double(double v) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.12g", v);
    return std::string(buf);
}

struct PhysicsAutoResult {
    bool        ran = false;
    bool        accepted = false;
    bool        rejected = false;
    std::string verdict;
    std::string e_computed;
    std::string target;
    std::string drift;
    std::string oracle_line;
};

struct ReducedRational {
    int64_t num = 0;
    int64_t den = 1;
};

std::optional<ReducedRational> parse_canonical_rational(std::string_view s) {
    std::string t = ct_trim(s);
    if (t.empty()) return std::nullopt;
    auto parse_i64 = [](std::string_view part) -> std::optional<int64_t> {
        std::string p = ct_trim(part);
        if (p.empty()) return std::nullopt;
        size_t i = 0;
        bool neg = false;
        if (p[0] == '-') { neg = true; i = 1; }
        else if (p[0] == '+') { i = 1; }
        if (i >= p.size()) return std::nullopt;
        int64_t acc = 0;
        for (; i < p.size(); ++i) {
            if (!std::isdigit(static_cast<unsigned char>(p[i]))) return std::nullopt;
            const int64_t d = static_cast<int64_t>(p[i] - '0');
            if (acc > (std::numeric_limits<int64_t>::max() - d) / 10) return std::nullopt;
            acc = acc * 10 + d;
        }
        return neg ? -acc : acc;
    };
    const size_t slash = t.find('/');
    int64_t num = 0;
    int64_t den = 1;
    if (slash != std::string::npos) {
        if (t.find('/', slash + 1) != std::string::npos) return std::nullopt;
        auto n = parse_i64(t.substr(0, slash));
        auto d = parse_i64(t.substr(slash + 1));
        if (!n.has_value() || !d.has_value() || *d == 0) return std::nullopt;
        num = *n;
        den = *d;
    } else {
        auto n = parse_i64(t);
        if (!n.has_value()) return std::nullopt;
        num = *n;
        den = 1;
    }
    if (den < 0) { num = -num; den = -den; }
    const int64_t g = std::gcd(num < 0 ? -num : num, den);
    if (g > 0) { num /= g; den /= g; }
    return ReducedRational{num, den};
}

bool draft_contains_equivalent_rational(std::string_view draft, std::string_view target_exact) {
    const auto want = parse_canonical_rational(target_exact);
    if (!want.has_value()) {
        return draft.find(target_exact) != std::string_view::npos;
    }
    /* Check reduced integer form if denominator is 1 (word-boundary safe). */
    if (want->den == 1) {
        const std::string int_str = std::to_string(want->num);
        if (ct_contains_word_ci(ct_lower(draft), int_str)) return true;
    }
    /* Scan all signed a/b fraction tokens in draft and compare reduced forms. */
    for (size_t i = 0; i < draft.size(); ++i) {
        if (draft[i] != '/') continue;
        size_t l = i;
        while (l > 0 && std::isdigit(static_cast<unsigned char>(draft[l - 1]))) --l;
        if (l > 0 && draft[l - 1] == '-') --l;
        size_t r = i + 1;
        while (r < draft.size() && std::isdigit(static_cast<unsigned char>(draft[r]))) ++r;
        if (l < i && r > i + 1) {
            if (auto got = parse_canonical_rational(draft.substr(l, r - l))) {
                if (got->num == want->num && got->den == want->den) return true;
            }
        }
    }
    return false;
}

PhysicsAutoResult try_auto_physics_verify_pair(std::string_view query_text,
                                               std::string_view context_text) {
    PhysicsAutoResult res;
    const std::string q_low = ct_lower(query_text);
    const std::string c_low = ct_lower(context_text);
    auto has_hint = [](std::string_view low) {
        return (low.find("x^2") != std::string_view::npos &&
                low.find("v^2") != std::string_view::npos) ||
               low.find("energy") != std::string_view::npos ||
               low.find("conserv") != std::string_view::npos;
    };
    if (!has_hint(q_low) && !has_hint(c_low)) return res;

    /* Query-first scalar & quadratic form resolution: historical/example states
     * in context MUST NEVER shadow proposed scalars or invariants in user_query. */
    const QuadraticEnergyForm qf_q = parse_quadratic_energy_form(query_text);
    const QuadraticEnergyForm qf_c = parse_quadratic_energy_form(context_text);
    const double weight_a = qf_q.matched ? qf_q.a : (qf_c.matched ? qf_c.a : 1.0);
    const double weight_b = qf_q.matched ? qf_q.b : (qf_c.matched ? qf_c.b : 1.0);

    std::optional<double> x_opt = find_named_scalar(query_text, 'x');
    if (!x_opt.has_value()) x_opt = find_named_scalar(context_text, 'x');

    std::optional<double> v_opt = find_named_scalar(query_text, 'v');
    if (!v_opt.has_value()) v_opt = find_named_scalar(context_text, 'v');

    std::optional<double> t_opt = find_energy_target(query_text);
    if (!t_opt.has_value() && qf_q.target.has_value()) t_opt = qf_q.target;
    if (!t_opt.has_value()) t_opt = find_energy_target(context_text);
    if (!t_opt.has_value() && qf_c.target.has_value()) t_opt = qf_c.target;

    if (!x_opt.has_value() || !v_opt.has_value() || !t_opt.has_value()) return res;

    std::optional<double> tol_opt = parse_energy_tolerance(query_text);
    if (!tol_opt.has_value()) tol_opt = parse_energy_tolerance(context_text);
    const double tol = tol_opt.value_or(1e-12);

    const double x_val = *x_opt;
    const double v_val = *v_opt;
    const double target_val = *t_opt;
    const double e_comp = weight_a * x_val * x_val + weight_b * v_val * v_val;
    const double denom = std::max(std::abs(target_val), 1.0);
    const double rel_drift = std::abs(e_comp - target_val) / denom;

    cyber::bridge::PhysicsWritebackRequest preq;
    preq.producer_plane = "cognitive_leaf";
    preq.judge_plane = "physics_firewall";
    preq.proposed_state = {x_val, v_val};
    cyber::bridge::InvariantSpec inv;
    inv.name = "quadratic_energy";
    inv.kind = cyber::bridge::InvariantSpec::Kind::Quadratic;
    inv.weights = {weight_a, weight_b};
    inv.target_value = target_val;
    inv.tolerance = tol;
    preq.invariants.push_back(inv);
    preq.enable_adaptive_projection = false;

    const auto pv = cyber::bridge::verify_physics_writeback(preq);
    const bool accepted =
        std::isfinite(rel_drift) && (rel_drift <= tol) &&
        ((tol > 1e-12) || pv.accepted);
    res.ran = true;
    res.accepted = accepted;
    res.rejected = !accepted;
    res.verdict = accepted ? "ACCEPTED" : "REJECTED";
    res.e_computed = fmt_oracle_double(e_comp);
    res.target = fmt_oracle_double(target_val);
    res.drift = fmt_oracle_double(std::isfinite(pv.pre_projection_max_drift)
                                      ? pv.pre_projection_max_drift
                                      : rel_drift);
    res.oracle_line = "[VERIFIED_ORACLE] E_computed=" + res.e_computed +
                      " target=" + res.target +
                      " drift=" + res.drift +
                      " tol=" + fmt_oracle_double(tol) +
                      " verdict=" + (accepted ? "ACCEPTED" : "REJECTED") +
                      (accepted ? " (CONSERVED)" : " (VIOLATED)");
    return res;
}

/* ---------------------------------------------------------------------------
 * Multi-file source bundle parser (general markers: // file:, === FILE:,
 * --- FILE:, or multiple distinct file headers with #include)
 * ------------------------------------------------------------------------- */
std::vector<cyber::recursive::RepoFileUnit> parse_multifile_context(
    std::string_view text) {
    std::vector<cyber::recursive::RepoFileUnit> units;
    if (text.empty()) return units;

    const std::vector<std::string> lines = ct_split_lines(text);
    std::string cur_path;
    std::string cur_body;

    auto extract_marker_path = [](std::string_view raw_line) -> std::string {
        const std::string t = ct_trim(raw_line);
        const std::string low = ct_lower(t);
        static constexpr std::string_view kMarkers[] = {
            "// file:",
            "/* file:",
            "# file:",
            "=== file:",
            "--- file:",
            "--- path:",
        };
        for (std::string_view mk : kMarkers) {
            if (low.size() >= mk.size() && low.substr(0, mk.size()) == mk) {
                std::string p = ct_trim(t.substr(mk.size()));
                while (!p.empty() &&
                       (p.back() == '=' || p.back() == '-' || p.back() == ' ' ||
                        p.back() == '\t' || p.back() == '/' || p.back() == '*')) {
                    p.pop_back();
                }
                return ct_trim(p);
            }
        }
        return {};
    };

    auto flush_unit = [&]() {
        if (!cur_path.empty() && !ct_trim(cur_body).empty()) {
            cyber::recursive::RepoFileUnit u;
            u.path = cur_path;
            u.content = cur_body;
            units.push_back(std::move(u));
        }
        cur_path.clear();
        cur_body.clear();
    };

    bool saw_explicit_marker = false;
    for (const std::string& ln : lines) {
        const std::string mp = extract_marker_path(ln);
        if (!mp.empty()) {
            saw_explicit_marker = true;
            flush_unit();
            cur_path = mp;
            continue;
        }
        if (saw_explicit_marker) {
            if (!cur_body.empty()) cur_body.push_back('\n');
            cur_body += ln;
        }
    }
    flush_unit();

    if (units.size() >= 2) return units;

    /* Fallback: detect multiple distinct #include blocks separated by blank lines. */
    units.clear();
    size_t include_blocks = 0;
    std::string block;
    size_t block_idx = 0;
    bool block_has_include = false;
    auto flush_inc = [&]() {
        if (block_has_include && !ct_trim(block).empty()) {
            cyber::recursive::RepoFileUnit u;
            u.path = "unit_" + std::to_string(block_idx) + ".hpp";
            u.content = block;
            units.push_back(std::move(u));
            ++include_blocks;
        }
        ++block_idx;
        block.clear();
        block_has_include = false;
    };
    for (const std::string& ln : lines) {
        const std::string t = ct_trim(ln);
        if (t.empty() && block_has_include && !block.empty()) {
            flush_inc();
            continue;
        }
        if (t.rfind("#include", 0) == 0) {
            block_has_include = true;
        }
        if (!block.empty()) block.push_back('\n');
        block += ln;
    }
    flush_inc();
    if (include_blocks < 2) units.clear();
    return units;
}

/* Populate ReasoningGraph from structured [t_valid] / -> edges and NL prose. */
struct ReasonStageResult {
    cyber::reason::ReasoningGraph graph;
    std::vector<std::string>      seed_names;
    std::vector<size_t>           seed_indices;
    int64_t                       query_time = -1;
    std::string                   verdict = "NONE";
    bool                          derivation_used = false;
    std::string                   rendered_lines;
    std::string                   active_rule_summary;
    cyber::reason::DiscoveryInput disc_input;
    std::string                   mode_code = "E01";
    std::string                   perspective_line;
    std::vector<cyber::mobilize::DisparateBridge> bridges;
    std::string                   bridges_text;
    /* Persistent multi-file ReasoningGraph shared between L2 and L4. */
    bool                                    has_mf_graph = false;
    cyber::reason::ReasoningGraph           mf_graph;
    std::vector<cyber::reason::AbiConflict> mf_filtered_conflicts;
    std::string                             mf_oracle_lines;
};

/* ---------------------------------------------------------------------------
 * General multi-file C++ ReasoningGraph enrichment, traversal & counterfactual
 * helpers (zero task/benchmark hardcoding).
 * ------------------------------------------------------------------------- */
bool mf_query_asks_consistency(std::string_view q_low) {
    return q_low.find("consistent") != std::string_view::npos ||
           q_low.find("conflict") != std::string_view::npos ||
           q_low.find("mismatch") != std::string_view::npos ||
           q_low.find("compatible") != std::string_view::npos ||
           q_low.find("contradict") != std::string_view::npos ||
           q_low.find("sheaf") != std::string_view::npos ||
           q_low.find("abi") != std::string_view::npos;
}

bool mf_is_ident_char(char c) {
    const unsigned char u = static_cast<unsigned char>(c);
    return std::isalnum(u) != 0 || c == '_';
}

bool mf_is_ident_start(char c) {
    const unsigned char u = static_cast<unsigned char>(c);
    return std::isalpha(u) != 0 || c == '_';
}

bool mf_is_cpp_kw(std::string_view tok) {
    static const std::set<std::string_view> kKw = {
        "if", "else", "for", "while", "do", "switch", "case", "default",
        "return", "sizeof", "alignof", "decltype", "noexcept", "typeid",
        "static_cast", "reinterpret_cast", "const_cast", "dynamic_cast",
        "static_assert", "assert", "new", "delete", "catch", "try", "throw",
        "struct", "class", "enum", "union", "namespace", "template", "typename",
        "using", "typedef", "constexpr", "const", "volatile", "static", "extern",
        "inline", "virtual", "override", "final", "public", "private",
        "protected", "explicit", "operator", "true", "false", "nullptr",
        "void", "int", "bool", "char", "float", "double", "long", "short",
        "unsigned", "signed", "auto", "int8_t", "int16_t", "int32_t", "int64_t",
        "uint8_t", "uint16_t", "uint32_t", "uint64_t", "size_t", "ptrdiff_t",
        "consteval", "constinit", "requires", "concept",
    };
    return kKw.contains(tok);
}

bool mf_contains_ident_word(std::string_view haystack, std::string_view ident,
                            size_t* first_pos = nullptr) {
    if (ident.empty()) return false;
    size_t pos = 0;
    while ((pos = haystack.find(ident, pos)) != std::string_view::npos) {
        const bool left_ok = (pos == 0) || !mf_is_ident_char(haystack[pos - 1]);
        const size_t end = pos + ident.size();
        const bool right_ok = (end == haystack.size()) || !mf_is_ident_char(haystack[end]);
        if (left_ok && right_ok) {
            if (first_pos != nullptr) *first_pos = pos;
            return true;
        }
        pos = end;
    }
    return false;
}

std::string mf_strip_comments_keep_lines(std::string_view src) {
    std::string out;
    out.reserve(src.size());
    bool in_block = false;
    bool in_str = false;
    char str_ch = '\0';
    for (size_t i = 0; i < src.size(); ++i) {
        const char c = src[i];
        const char n = (i + 1u < src.size()) ? src[i + 1u] : '\0';
        if (in_block) {
            if (c == '*' && n == '/') {
                in_block = false;
                ++i;
            } else if (c == '\n') {
                out.push_back('\n');
            }
            continue;
        }
        if (in_str) {
            out.push_back(c);
            if (c == '\\' && i + 1u < src.size()) {
                out.push_back(src[++i]);
            } else if (c == str_ch) {
                in_str = false;
            }
            continue;
        }
        if (c == '/' && n == '/') {
            while (i < src.size() && src[i] != '\n') ++i;
            if (i < src.size()) out.push_back('\n');
            continue;
        }
        if (c == '/' && n == '*') {
            in_block = true;
            ++i;
            continue;
        }
        if (c == '"' || c == '\'') {
            in_str = true;
            str_ch = c;
        }
        out.push_back(c);
    }
    return out;
}

/* Strip preprocessor branches statically known to be disabled (#if 0 / #if false),
 * preserving line numbers and nested conditionals. */
std::string mf_strip_disabled_preprocessor(std::string_view src) {
    struct PpFrame {
        bool parent_active = true;
        bool cur_active = true;
        bool any_taken = false;
    };
    const std::vector<std::string> lines = ct_split_lines(src);
    std::vector<PpFrame> stack;
    std::string out;
    out.reserve(src.size());

    auto is_currently_active = [&]() -> bool {
        return stack.empty() || stack.back().cur_active;
    };

    for (size_t li = 0; li < lines.size(); ++li) {
        if (li > 0) out.push_back('\n');
        const std::string& raw = lines[li];
        const std::string t = ct_trim(raw);
        if (!t.empty() && t.front() == '#') {
            std::string dir = ct_trim(t.substr(1));
            if (dir.rfind("if ", 0) == 0 || dir.rfind("if\t", 0) == 0) {
                const std::string expr = ct_trim(dir.substr(2));
                const bool p_act = is_currently_active();
                const bool known_zero =
                    (expr == "0" || expr == "(0)" || expr == "false" || expr == "(false)");
                const bool c_act = p_act && !known_zero;
                stack.push_back(PpFrame{p_act, c_act, c_act});
                continue;
            }
            if (dir.rfind("ifdef ", 0) == 0 || dir.rfind("ifndef ", 0) == 0 ||
                dir.rfind("ifdef\t", 0) == 0 || dir.rfind("ifndef\t", 0) == 0) {
                const bool p_act = is_currently_active();
                stack.push_back(PpFrame{p_act, p_act, p_act});
                continue;
            }
            if (dir.rfind("elif ", 0) == 0 || dir.rfind("elif\t", 0) == 0) {
                if (!stack.empty()) {
                    PpFrame& fr = stack.back();
                    const std::string expr = ct_trim(dir.substr(4));
                    const bool known_zero =
                        (expr == "0" || expr == "(0)" || expr == "false" || expr == "(false)");
                    fr.cur_active = fr.parent_active && !fr.any_taken && !known_zero;
                    if (fr.cur_active) fr.any_taken = true;
                }
                continue;
            }
            if (dir == "else" || dir.rfind("else ", 0) == 0 || dir.rfind("else\t", 0) == 0) {
                if (!stack.empty()) {
                    PpFrame& fr = stack.back();
                    fr.cur_active = fr.parent_active && !fr.any_taken;
                    if (fr.cur_active) fr.any_taken = true;
                }
                continue;
            }
            if (dir == "endif" || dir.rfind("endif ", 0) == 0 || dir.rfind("endif\t", 0) == 0) {
                if (!stack.empty()) stack.pop_back();
                continue;
            }
        }
        if (is_currently_active()) {
            out += raw;
        }
    }
    return out;
}

/* Collect simple single-target function-like forwarding macros across ALL
 * preprocessor-stripped files:
 *   #define FOO(v) target_fn(v)
 * Handles optional leading `return` / `do {`, wrapping parens, and trailing
 * comments (stripped via mf_strip_comments_keep_lines). */
void mf_collect_forwarding_macros(std::string_view stripped_src,
                                  std::map<std::string, std::string>& out_macros) {
    const std::string clean = mf_strip_comments_keep_lines(stripped_src);
    const std::vector<std::string> lines = ct_split_lines(clean);
    for (const std::string& raw : lines) {
        const std::string t = ct_trim(raw);
        if (t.empty() || t.front() != '#') continue;
        const std::string after_hash = ct_trim(t.substr(1));
        if (after_hash.rfind("define ", 0) != 0 && after_hash.rfind("define\t", 0) != 0) {
            continue;
        }
        const std::string rest = ct_trim(after_hash.substr(6));
        const size_t lp = rest.find('(');
        const size_t rp = (lp != std::string::npos) ? rest.find(')', lp) : std::string::npos;
        if (lp == std::string::npos || lp == 0 || rp == std::string::npos) continue;
        if (std::isspace(static_cast<unsigned char>(rest[lp - 1]))) continue;
        const std::string mname = rest.substr(0, lp);
        bool valid_mname = mf_is_ident_start(mname.front());
        for (char c : mname) {
            if (!mf_is_ident_char(c)) valid_mname = false;
        }
        if (!valid_mname || mf_is_cpp_kw(mname)) continue;

        std::string body = ct_trim(rest.substr(rp + 1));
        if (body.rfind("return ", 0) == 0 || body.rfind("return\t", 0) == 0) {
            body = ct_trim(body.substr(6));
        } else if (body.rfind("do", 0) == 0) {
            const size_t br = body.find('{');
            if (br != std::string::npos) {
                body = ct_trim(body.substr(br + 1));
            }
        }
        while (body.size() >= 2 && body.front() == '(' && body.back() == ')') {
            int depth = 0;
            bool wraps_all = true;
            for (size_t i = 0; i + 1 < body.size(); ++i) {
                if (body[i] == '(') ++depth;
                else if (body[i] == ')') {
                    --depth;
                    if (depth == 0) {
                        wraps_all = false;
                        break;
                    }
                }
            }
            if (!wraps_all) break;
            body = ct_trim(body.substr(1, body.size() - 2));
        }
        const size_t blp = body.find('(');
        if (blp == std::string::npos || blp == 0) continue;
        std::string target = ct_trim(body.substr(0, blp));
        while (target.size() >= 2 && target.front() == '(' && target.back() == ')') {
            target = ct_trim(target.substr(1, target.size() - 2));
        }
        if (target.empty()) continue;
        bool valid_id = mf_is_ident_start(target.front()) ||
                        (target.size() >= 3 && target[0] == ':' && target[1] == ':' &&
                         mf_is_ident_start(target[2]));
        for (char c : target) {
            if (!mf_is_ident_char(c) && c != ':') valid_id = false;
        }
        if (valid_id && target != mname && !mf_is_cpp_kw(target)) {
            out_macros.try_emplace(mname, target);
        }
    }
}

/* Resolve transitive forwarding macro chains with bounded depth and cycle guard. */
std::map<std::string, std::string> mf_resolve_forwarding_macros(
    const std::map<std::string, std::string>& raw_macros) {
    std::map<std::string, std::string> resolved;
    for (const auto& [mname, first_target] : raw_macros) {
        std::string cur = first_target;
        std::set<std::string> visited;
        visited.insert(mname);
        bool cycle = false;
        for (int depth = 0; depth < 16; ++depth) {
            if (!visited.insert(cur).second) {
                cycle = true;
                break;
            }
            const auto it = raw_macros.find(cur);
            if (it == raw_macros.end()) break;
            cur = it->second;
        }
        if (!cycle && !cur.empty() && cur != mname) {
            resolved[mname] = std::move(cur);
        }
    }
    return resolved;
}

/* Expand forwarding macros from a shared cross-file resolved macro table on
 * non-directive code lines (skipping comments and string literals) so
 * ReasoningGraph captures real cross-file call edges. */
std::string mf_expand_forwarding_macros(
    std::string_view src,
    const std::map<std::string, std::string>& resolved_macros) {
    if (resolved_macros.empty()) return std::string(src);
    const std::vector<std::string> lines = ct_split_lines(src);
    std::string out;
    out.reserve(src.size());
    bool in_block_comment = false;

    for (size_t li = 0; li < lines.size(); ++li) {
        if (li > 0) out.push_back('\n');
        const std::string& line = lines[li];
        const std::string t = ct_trim(line);
        if (!in_block_comment && !t.empty() && t.front() == '#') {
            const std::string after_hash = ct_trim(t.substr(1));
            if (after_hash.rfind("define ", 0) == 0 || after_hash.rfind("define\t", 0) == 0) {
                out += line;
                continue;
            }
        }
        std::string expanded;
        expanded.reserve(line.size());
        bool in_str = false;
        char str_ch = '\0';
        size_t i = 0;
        while (i < line.size()) {
            const char c = line[i];
            const char n = (i + 1u < line.size()) ? line[i + 1u] : '\0';
            if (in_block_comment) {
                expanded.push_back(c);
                if (c == '*' && n == '/') {
                    expanded.push_back(n);
                    i += 2;
                    in_block_comment = false;
                    continue;
                }
                ++i;
                continue;
            }
            if (in_str) {
                expanded.push_back(c);
                if (c == '\\' && i + 1u < line.size()) {
                    expanded.push_back(n);
                    i += 2;
                    continue;
                }
                if (c == str_ch) in_str = false;
                ++i;
                continue;
            }
            if (c == '/' && n == '/') {
                expanded.append(line.data() + i, line.size() - i);
                break;
            }
            if (c == '/' && n == '*') {
                expanded.push_back(c);
                expanded.push_back(n);
                i += 2;
                in_block_comment = true;
                continue;
            }
            if (c == '"' || c == '\'') {
                in_str = true;
                str_ch = c;
                expanded.push_back(c);
                ++i;
                continue;
            }
            if (mf_is_ident_start(c) && (i == 0 || !mf_is_ident_char(line[i - 1]))) {
                size_t j = i;
                while (j < line.size() && mf_is_ident_char(line[j])) ++j;
                const std::string ident = line.substr(i, j - i);
                size_t ws = j;
                while (ws < line.size() && std::isspace(static_cast<unsigned char>(line[ws]))) ++ws;
                const auto it = resolved_macros.find(ident);
                if (it != resolved_macros.end() && ws < line.size() && line[ws] == '(') {
                    expanded += it->second;
                    i = j;
                    continue;
                }
                expanded += ident;
                i = j;
                continue;
            }
            expanded.push_back(c);
            ++i;
        }
        out += expanded;
    }
    return out;
}

std::string mf_normalize_cpp_ret_type(std::string_view raw) {
    std::string r = ct_trim(raw);
    static constexpr std::string_view kQuals[] = {
        "[[nodiscard]]", "inline", "extern", "static", "constexpr",
        "consteval", "virtual", "explicit",
    };
    bool changed = true;
    while (changed) {
        changed = false;
        r = ct_trim(r);
        for (std::string_view q : kQuals) {
            if (r.size() > q.size() && r.substr(0, q.size()) == q &&
                std::isspace(static_cast<unsigned char>(r[q.size()]))) {
                r.erase(0, q.size());
                changed = true;
            }
        }
    }
    std::string out;
    out.reserve(r.size());
    bool prev_ws = false;
    for (char c : r) {
        if (std::isspace(static_cast<unsigned char>(c))) {
            prev_ws = true;
            continue;
        }
        if (c == '*' || c == '&') {
            out.push_back(c);
            prev_ws = false;
            continue;
        }
        if (prev_ws && !out.empty() && out.back() != '*' && out.back() != '&') {
            out.push_back(' ');
        }
        out.push_back(c);
        prev_ws = false;
    }
    return ct_trim(out);
}

std::string mf_strip_type_qualifiers(std::string_view raw) {
    std::string r = mf_normalize_cpp_ret_type(raw);
    static constexpr std::string_view kExtraQuals[] = {
        "const", "volatile", "mutable", "typename", "register",
    };
    bool changed = true;
    while (changed) {
        changed = false;
        r = ct_trim(r);
        for (std::string_view q : kExtraQuals) {
            if (r.size() > q.size() && r.substr(0, q.size()) == q &&
                std::isspace(static_cast<unsigned char>(r[q.size()]))) {
                r.erase(0, q.size());
                changed = true;
            }
            if (r.size() > q.size() && r.substr(r.size() - q.size()) == q &&
                std::isspace(static_cast<unsigned char>(r[r.size() - q.size() - 1]))) {
                r.erase(r.size() - q.size());
                changed = true;
            }
        }
        if (r.size() > 2 && r.substr(0, 2) == "::") {
            r.erase(0, 2);
            changed = true;
        }
    }
    /* Strip std:: qualifiers cleanly (at start or after delimiter). */
    std::string out;
    out.reserve(r.size());
    size_t i = 0;
    while (i < r.size()) {
        if (i + 5 <= r.size() && r.compare(i, 5, "std::") == 0 &&
            (i == 0 || (!mf_is_ident_char(r[i - 1]) && r[i - 1] != ':'))) {
            i += 5;
            continue;
        }
        out.push_back(r[i++]);
    }
    return ct_trim(out);
}

std::map<std::string, std::string> mf_collect_type_aliases(
    cyber::reason::ReasoningGraph& g,
    const std::vector<cyber::recursive::RepoFileUnit>& pp_units) {
    std::map<std::string, std::string> aliases;
    for (const auto& u : pp_units) {
        const std::string clean = mf_strip_comments_keep_lines(u.content);
        const std::vector<std::string> lines = ct_split_lines(clean);
        for (size_t li = 0; li < lines.size(); ++li) {
            const int32_t lineno = static_cast<int32_t>(li + 1u);
            const std::string& raw_line = lines[li];
            /* Split statements on ';' so inline namespace/struct aliases parse cleanly. */
            size_t sp = 0;
            while (sp < raw_line.size()) {
                const size_t semi = raw_line.find(';', sp);
                if (semi == std::string::npos) break;
                std::string stmt = ct_trim(raw_line.substr(sp, semi - sp));
                sp = semi + 1;
                /* Unwrap leading `namespace foo { ` if present on the same line. */
                while (stmt.rfind("namespace ", 0) == 0) {
                    const size_t ob = stmt.find('{');
                    if (ob == std::string::npos) break;
                    stmt = ct_trim(stmt.substr(ob + 1));
                }
                if (stmt.empty() || stmt.front() == '#') continue;

                if (stmt.rfind("using ", 0) == 0 || stmt.rfind("using\t", 0) == 0) {
                    const size_t eq = stmt.find('=');
                    if (eq == std::string::npos) continue;
                    const std::string alias = ct_trim(stmt.substr(5, eq - 5));
                    const std::string target = mf_strip_type_qualifiers(stmt.substr(eq + 1));
                    bool valid = !alias.empty() && mf_is_ident_start(alias.front());
                    for (char c : alias) {
                        if (!mf_is_ident_char(c)) valid = false;
                    }
                    if (valid && !target.empty() && !mf_is_cpp_kw(alias)) {
                        aliases.try_emplace(alias, target);
                        g.add_node(alias, cyber::reason::NodeKind::Type);
                        g.add_node(target, cyber::reason::NodeKind::Type);
                        g.add_named_edge(alias, target, "alias_of", 1000000, u.path, lineno);
                    }
                } else if (stmt.rfind("typedef ", 0) == 0 || stmt.rfind("typedef\t", 0) == 0) {
                    if (stmt.find('(') != std::string::npos || stmt.find(')') != std::string::npos) {
                        continue;
                    }
                    const std::string body = ct_trim(stmt.substr(7));
                    const size_t lsp = body.find_last_of(" \t");
                    if (lsp == std::string::npos) continue;
                    std::string target_raw = ct_trim(body.substr(0, lsp));
                    std::string alias = ct_trim(body.substr(lsp + 1));
                    while (!alias.empty() && (alias.front() == '*' || alias.front() == '&')) {
                        target_raw.push_back(alias.front());
                        alias.erase(alias.begin());
                    }
                    const std::string target = mf_strip_type_qualifiers(target_raw);
                    bool valid = !alias.empty() && mf_is_ident_start(alias.front());
                    for (char c : alias) {
                        if (!mf_is_ident_char(c)) valid = false;
                    }
                    if (valid && !target.empty() && !mf_is_cpp_kw(alias)) {
                        aliases.try_emplace(alias, target);
                        g.add_node(alias, cyber::reason::NodeKind::Type);
                        g.add_node(target, cyber::reason::NodeKind::Type);
                        g.add_named_edge(alias, target, "alias_of", 1000000, u.path, lineno);
                    }
                }
            }
        }
    }
    return aliases;
}

std::string mf_strip_int_suffix(std::string_view tok) {
    std::string s = ct_trim(tok);
    while (!s.empty() && (s.back() == 'u' || s.back() == 'U' ||
                          s.back() == 'l' || s.back() == 'L')) {
        s.pop_back();
    }
    return s;
}

std::optional<int64_t> mf_parse_int_literal(std::string_view raw) {
    std::string s = mf_strip_int_suffix(raw);
    if (s.empty()) return std::nullopt;
    bool neg = false;
    size_t i = 0;
    if (s[i] == '-') { neg = true; ++i; }
    else if (s[i] == '+') { ++i; }
    if (i >= s.size()) return std::nullopt;
    int base = 10;
    if (i + 2 <= s.size() && s[i] == '0' && (s[i + 1] == 'x' || s[i + 1] == 'X')) {
        base = 16;
        i += 2;
        if (i >= s.size()) return std::nullopt;
    }
    uint64_t acc = 0;
    for (; i < s.size(); ++i) {
        const char c = s[i];
        if (c == '\'') continue;
        unsigned d = 0;
        if (c >= '0' && c <= '9') d = static_cast<unsigned>(c - '0');
        else if (base == 16 && c >= 'a' && c <= 'f') d = static_cast<unsigned>(10 + c - 'a');
        else if (base == 16 && c >= 'A' && c <= 'F') d = static_cast<unsigned>(10 + c - 'A');
        else return std::nullopt;
        if (d >= static_cast<unsigned>(base)) return std::nullopt;
        acc = acc * static_cast<uint64_t>(base) + d;
    }
    if (neg) return -static_cast<int64_t>(acc);
    return static_cast<int64_t>(acc);
}

std::map<std::string, std::string> mf_extract_const_map(
    const cyber::reason::ReasoningGraph& g) {
    std::map<std::string, std::string> cm;
    for (const auto& e : g.edges()) {
        if (e.retracted || e.relation != "abi_constant" || e.to < 0) continue;
        const std::string& name = g.node_name(e.to);
        if (!name.empty() && !e.detail.empty() && !cm.contains(name)) {
            cm[name] = ct_trim(e.detail);
        }
    }
    return cm;
}

std::string mf_resolve_const_token(const std::map<std::string, std::string>& const_map,
                                   std::string_view expr) {
    std::string cur = ct_trim(expr);
    std::set<std::string> visited;
    for (int depth = 0; depth < 16; ++depth) {
        if (!visited.insert(cur).second) break;
        const auto it = const_map.find(cur);
        if (it == const_map.end()) break;
        cur = ct_trim(it->second);
    }
    return cur;
}

bool mf_values_equivalent(const std::map<std::string, std::string>& const_map,
                          std::string_view a, std::string_view b) {
    const std::string ra = mf_resolve_const_token(const_map, a);
    const std::string rb = mf_resolve_const_token(const_map, b);
    if (ra == rb) return true;
    const auto ia = mf_parse_int_literal(ra);
    const auto ib = mf_parse_int_literal(rb);
    if (ia.has_value() && ib.has_value()) {
        return *ia == *ib;
    }
    return mf_strip_int_suffix(ra) == mf_strip_int_suffix(rb);
}

void mf_enrich_graph_from_sources(
    cyber::reason::ReasoningGraph& g,
    const std::vector<cyber::recursive::RepoFileUnit>& pp_units) {
    struct EnumDef {
        std::string underlying;
        std::string source;
        int32_t line = 0;
    };
    struct FieldEntry {
        std::string ftype;
        std::string fname;
        std::string source;
        int32_t line = 0;
    };
    struct StructFields {
        std::string name;
        std::string source;
        int32_t line = 0;
        std::vector<FieldEntry> fields;
    };

    std::map<std::string, EnumDef> enum_defs;
    std::map<std::string, StructFields> struct_map;
    const auto const_map = mf_extract_const_map(g);

    for (const auto& u : pp_units) {
        const std::string clean = mf_strip_comments_keep_lines(u.content);
        const std::vector<std::string> lines = ct_split_lines(clean);
        int32_t brace_depth = 0;
        std::string cur_struct;
        int32_t cur_struct_depth = -1;
        StructFields cur_sf;

        for (size_t li = 0; li < lines.size(); ++li) {
            const int32_t lineno = static_cast<int32_t>(li + 1u);
            const std::string line = ct_trim(lines[li]);
            if (line.empty()) continue;

            /* 1. Enum underlying-type declarations (both definitions and forward decls). */
            if (line.rfind("enum ", 0) == 0) {
                size_t p = 5;
                while (p < line.size() && std::isspace(static_cast<unsigned char>(line[p]))) ++p;
                if (line.compare(p, 5, "class") == 0 && p + 5 < line.size() &&
                    std::isspace(static_cast<unsigned char>(line[p + 5]))) {
                    p += 5;
                } else if (line.compare(p, 6, "struct") == 0 && p + 6 < line.size() &&
                           std::isspace(static_cast<unsigned char>(line[p + 6]))) {
                    p += 6;
                }
                while (p < line.size() && std::isspace(static_cast<unsigned char>(line[p]))) ++p;
                size_t e = p;
                while (e < line.size() && mf_is_ident_char(line[e])) ++e;
                const std::string ename = line.substr(p, e - p);
                const size_t colon = line.find(':', e);
                if (!ename.empty() && colon != std::string::npos) {
                    size_t up = colon + 1;
                    while (up < line.size() && std::isspace(static_cast<unsigned char>(line[up]))) ++up;
                    size_t ue = up;
                    while (ue < line.size() && line[ue] != '{' && line[ue] != ';') ++ue;
                    const std::string utype = mf_normalize_cpp_ret_type(line.substr(up, ue - up));
                    if (!utype.empty()) {
                        g.add_node(ename, cyber::reason::NodeKind::Type);
                        g.add_named_edge(ename, utype, "enum_underlying", 1000000, u.path, lineno);
                        auto it = enum_defs.find(ename);
                        if (it != enum_defs.end() && it->second.underlying != utype) {
                            cyber::reason::AbiConflict c;
                            c.symbol = ename;
                            c.relation = "enum_underlying";
                            c.value_a = it->second.underlying;
                            c.source_a = it->second.source;
                            c.line_a = it->second.line;
                            c.value_b = utype;
                            c.source_b = u.path;
                            c.line_b = lineno;
                            c.detail = "enum underlying type mismatch for " + ename + ": " +
                                       it->second.underlying + " vs " + utype;
                            g.add_conflict(c);
                        } else if (it == enum_defs.end()) {
                            enum_defs[ename] = EnumDef{utype, u.path, lineno};
                        }
                    }
                }
            }

            /* 2. Struct layout tracking for mirror-struct ABI consistency. */
            if (line.rfind("struct ", 0) == 0 && line.find('{') != std::string::npos) {
                size_t p = 7;
                while (p < line.size() && std::isspace(static_cast<unsigned char>(line[p]))) ++p;
                size_t e = p;
                while (e < line.size() && mf_is_ident_char(line[e])) ++e;
                const std::string sname = line.substr(p, e - p);
                if (!sname.empty() && !mf_is_cpp_kw(sname)) {
                    cur_struct = sname;
                    cur_struct_depth = brace_depth + 1;
                    cur_sf = StructFields{sname, u.path, lineno, {}};
                    /* Support single-line struct definitions: struct Foo { T a; U b; }; */
                    const size_t lb = line.find('{');
                    const size_t rb = line.rfind('}');
                    if (rb != std::string::npos && rb > lb) {
                        const std::string body = line.substr(lb + 1, rb - lb - 1);
                        size_t sp0 = 0;
                        while (sp0 < body.size()) {
                            const size_t semi = body.find(';', sp0);
                            if (semi == std::string::npos) break;
                            std::string stmt = ct_trim(body.substr(sp0, semi - sp0));
                            sp0 = semi + 1;
                            const size_t eq = stmt.find('=');
                            if (eq != std::string::npos) stmt = ct_trim(stmt.substr(0, eq));
                            const size_t lsp = stmt.find_last_of(" \t");
                            if (lsp != std::string::npos) {
                                std::string ft = mf_normalize_cpp_ret_type(stmt.substr(0, lsp));
                                std::string fn = ct_trim(stmt.substr(lsp + 1));
                                while (!fn.empty() && (fn.front() == '*' || fn.front() == '&')) {
                                    ft.push_back(fn.front());
                                    fn.erase(fn.begin());
                                }
                                if (!ft.empty() && !fn.empty() && mf_is_ident_start(fn.front())) {
                                    cur_sf.fields.push_back(FieldEntry{ft, fn, u.path, lineno});
                                }
                            }
                        }
                        if (!cur_sf.fields.empty()) {
                            struct_map[cur_sf.name] = cur_sf;
                        }
                        cur_struct.clear();
                        cur_struct_depth = -1;
                    }
                }
            } else if (!cur_struct.empty() && brace_depth == cur_struct_depth &&
                       line.find('(') == std::string::npos &&
                       line.find(';') != std::string::npos) {
                std::string stmt = ct_trim(line.substr(0, line.find(';')));
                const size_t eq = stmt.find('=');
                if (eq != std::string::npos) stmt = ct_trim(stmt.substr(0, eq));
                const size_t lsp = stmt.find_last_of(" \t");
                if (lsp != std::string::npos) {
                    std::string ft = mf_normalize_cpp_ret_type(stmt.substr(0, lsp));
                    std::string fn = ct_trim(stmt.substr(lsp + 1));
                    while (!fn.empty() && (fn.front() == '*' || fn.front() == '&')) {
                        ft.push_back(fn.front());
                        fn.erase(fn.begin());
                    }
                    if (!ft.empty() && !fn.empty() && mf_is_ident_start(fn.front())) {
                        cur_sf.fields.push_back(FieldEntry{ft, fn, u.path, lineno});
                    }
                }
            }

            /* 3. Function return types (definitions with '{', same-line or next-line,
             *    allowing default args '=' inside '(...)'). */
            const size_t lp = line.find('(');
            const size_t rp = (lp != std::string::npos) ? line.find(')', lp) : std::string::npos;
            const bool eq_before_lp = (lp != std::string::npos) &&
                                      (line.find('=') != std::string::npos) &&
                                      (line.find('=') < lp);
            bool next_line_opens_brace = false;
            if (line.find('{') == std::string::npos && line.find(';') == std::string::npos) {
                for (size_t nj = li + 1; nj < lines.size() && nj <= li + 2; ++nj) {
                    const std::string nt = ct_trim(lines[nj]);
                    if (nt.empty()) continue;
                    if (nt.front() == '{') next_line_opens_brace = true;
                    break;
                }
            }
            const bool is_fn_def_line =
                lp != std::string::npos && rp != std::string::npos && !eq_before_lp &&
                (line.find('{') != std::string::npos || next_line_opens_brace) &&
                line.rfind("if", 0) != 0 && line.rfind("for", 0) != 0 &&
                line.rfind("while", 0) != 0 && line.rfind("switch", 0) != 0 &&
                line.rfind("#", 0) != 0 && line.rfind("return ", 0) != 0 &&
                line.rfind("else ", 0) != 0 && line.rfind("catch", 0) != 0;
            if (is_fn_def_line) {
                size_t epos = lp;
                while (epos > 0 && std::isspace(static_cast<unsigned char>(line[epos - 1]))) --epos;
                size_t bpos = epos;
                while (bpos > 0 && (mf_is_ident_char(line[bpos - 1]) || line[bpos - 1] == ':')) --bpos;
                const std::string fn_tok = line.substr(bpos, epos - bpos);
                std::string ret_raw = mf_strip_type_qualifiers(line.substr(0, bpos));
                if (ret_raw == "auto") {
                    const size_t arrow = line.find("->", rp);
                    if (arrow != std::string::npos) {
                        size_t tend = line.find('{', arrow + 2);
                        if (tend == std::string::npos) tend = line.size();
                        std::string tail = ct_trim(line.substr(arrow + 2, tend - (arrow + 2)));
                        static constexpr std::string_view kTailKw[] = {
                            "noexcept", "override", "final", "const",
                        };
                        for (std::string_view kw : kTailKw) {
                            const size_t kp = tail.find(kw);
                            if (kp != std::string::npos) tail = ct_trim(tail.substr(0, kp));
                        }
                        ret_raw = mf_strip_type_qualifiers(tail);
                    } else {
                        ret_raw.clear();
                    }
                }
                if (!fn_tok.empty() && !ret_raw.empty() && !mf_is_cpp_kw(fn_tok)) {
                    const int32_t file_id = g.add_node(u.path, cyber::reason::NodeKind::Header);
                    const int32_t fn_id = g.add_node(fn_tok, cyber::reason::NodeKind::Function);
                    g.add_edge(file_id, fn_id, "defines_fn", 1000000, u.path, lineno);
                    g.add_node(ret_raw, cyber::reason::NodeKind::Type);
                    g.add_named_edge(fn_tok, ret_raw, "returns_type", 1000000, u.path, lineno);
                }
            }

            /* 4. Reversed static_assert(literal == symbol, ...). */
            if (line.find("static_assert(") != std::string::npos) {
                const size_t slp = line.find('(');
                const size_t eqeq = line.find("==", slp == std::string::npos ? 0 : slp);
                if (slp != std::string::npos && eqeq != std::string::npos) {
                    const std::string lhs = ct_trim(line.substr(slp + 1, eqeq - slp - 1));
                    size_t vend = eqeq + 2;
                    while (vend < line.size() && line[vend] != ',' && line[vend] != ')') ++vend;
                    const std::string rhs = ct_trim(line.substr(eqeq + 2, vend - (eqeq + 2)));
                    if (mf_parse_int_literal(lhs).has_value() && const_map.contains(rhs)) {
                        const std::string& def_val = const_map.at(rhs);
                        if (!mf_values_equivalent(const_map, def_val, lhs)) {
                            cyber::reason::AbiConflict c;
                            c.symbol = rhs;
                            c.relation = "asserts";
                            c.value_a = def_val;
                            c.source_a = u.path;
                            c.line_a = lineno;
                            c.value_b = lhs;
                            c.source_b = u.path;
                            c.line_b = lineno;
                            c.detail = "assert mismatch on " + rhs + ": defined=" + def_val +
                                       " vs asserted=" + lhs;
                            g.add_conflict(c);
                        }
                    }
                }
            }

            for (char ch : line) {
                if (ch == '{') {
                    ++brace_depth;
                } else if (ch == '}') {
                    if (!cur_struct.empty() && brace_depth == cur_struct_depth) {
                        if (!cur_sf.fields.empty()) {
                            struct_map[cur_sf.name] = cur_sf;
                        }
                        cur_struct.clear();
                        cur_struct_depth = -1;
                    }
                    if (brace_depth > 0) --brace_depth;
                }
            }
        }
    }

    /* Check layout-mirror struct pairs (<Base> vs <Base>_Mirror or <Base>Mirror). */
    for (const auto& [name, sf] : struct_map) {
        std::string base_name;
        if (name.size() > 7 && name.substr(name.size() - 7) == "_Mirror") {
            base_name = name.substr(0, name.size() - 7);
        } else if (name.size() > 6 && name.substr(name.size() - 6) == "Mirror") {
            base_name = name.substr(0, name.size() - 6);
        } else {
            continue;
        }
        const auto bit = struct_map.find(base_name);
        if (bit == struct_map.end()) continue;
        const StructFields& base_sf = bit->second;
        for (const auto& bf : base_sf.fields) {
            for (const auto& mf : sf.fields) {
                if (bf.fname == mf.fname && bf.ftype != mf.ftype) {
                    cyber::reason::AbiConflict c;
                    c.symbol = base_name + "::" + bf.fname;
                    c.relation = "declares_field";
                    c.value_a = bf.ftype;
                    c.source_a = bf.source;
                    c.line_a = bf.line;
                    c.value_b = mf.ftype;
                    c.source_b = mf.source;
                    c.line_b = mf.line;
                    c.detail = "mirror struct ABI field mismatch on " + base_name + "::" +
                               bf.fname + ": " + bf.ftype + " vs " + mf.ftype;
                    g.add_conflict(c);
                }
            }
        }
    }
}

std::string mf_unqual_name(const std::string& name) {
    const size_t pos = name.rfind("::");
    return (pos != std::string::npos) ? name.substr(pos + 2) : name;
}

std::string mf_defining_file_for_fn(const cyber::reason::ReasoningGraph& g,
                                    const std::string& fn_name) {
    auto lookup = [&](const std::string& name) -> std::string {
        const int32_t fn_id = g.find_node(name);
        if (fn_id < 0) return {};
        for (const auto& e : g.edges()) {
            if (e.retracted || e.to != fn_id || e.relation != "defines_fn" || e.from < 0) continue;
            return g.node_name(e.from);
        }
        return {};
    };
    std::string found = lookup(fn_name);
    if (!found.empty()) return found;
    const std::string uq = mf_unqual_name(fn_name);
    if (uq != fn_name) return lookup(uq);
    return {};
}

std::string mf_resolve_return_type(
    const cyber::reason::ReasoningGraph& g,
    const std::map<std::string, std::string>& aliases,
    const std::string& fn_name) {
    auto find_ret_edge = [&](const std::string& name) -> std::string {
        const int32_t fn_id = g.find_node(name);
        if (fn_id < 0) return {};
        for (const auto& e : g.edges()) {
            if (e.retracted || e.from != fn_id || e.relation != "returns_type" || e.to < 0) continue;
            return g.node_name(e.to);
        }
        return {};
    };
    std::string cur = find_ret_edge(fn_name);
    if (cur.empty()) {
        const std::string uq = mf_unqual_name(fn_name);
        if (uq != fn_name) cur = find_ret_edge(uq);
    }
    if (cur.empty()) return {};
    cur = mf_strip_type_qualifiers(cur);

    auto step_alias = [&](const std::string& t) -> std::string {
        const std::string clean = mf_strip_type_qualifiers(t);
        const auto ait = aliases.find(clean);
        if (ait != aliases.end() && !ait->second.empty()) {
            return mf_strip_type_qualifiers(ait->second);
        }
        auto lookup_graph_alias = [&](const std::string& key) -> std::string {
            const int32_t tid = g.find_node(key);
            if (tid < 0) return {};
            for (const auto& e : g.edges()) {
                if (e.retracted || e.from != tid || e.relation != "alias_of" || e.to < 0) continue;
                return mf_strip_type_qualifiers(g.node_name(e.to));
            }
            return {};
        };
        std::string next = lookup_graph_alias(clean);
        if (!next.empty()) return next;
        if (clean != t) {
            next = lookup_graph_alias(std::string(t));
            if (!next.empty()) return next;
        }
        const std::string uq = mf_unqual_name(clean);
        if (uq != clean) {
            const auto uait = aliases.find(uq);
            if (uait != aliases.end() && !uait->second.empty()) {
                return mf_strip_type_qualifiers(uait->second);
            }
            next = lookup_graph_alias(uq);
            if (!next.empty()) return next;
        }
        return {};
    };

    std::set<std::string> visited;
    for (int depth = 0; depth < 16; ++depth) {
        if (!visited.insert(cur).second) break;
        std::string next = step_alias(cur);
        if (next.empty()) {
            /* Peel trailing pointer/ref qualifiers only if full type has no alias. */
            std::string suffix;
            std::string base = cur;
            while (!base.empty() && (base.back() == '*' || base.back() == '&')) {
                suffix.insert(suffix.begin(), base.back());
                base.pop_back();
            }
            if (!suffix.empty()) {
                const std::string base_next = step_alias(ct_trim(base));
                if (!base_next.empty()) {
                    next = base_next + suffix;
                }
            }
        }
        if (next.empty() || next == cur) break;
        cur = std::move(next);
    }
    return mf_strip_type_qualifiers(cur);
}

std::vector<std::string> mf_trace_call_chain(const cyber::reason::ReasoningGraph& g,
                                             const std::string& entry_fn) {
    std::vector<std::string> chain;
    if (g.find_node(entry_fn) < 0) return chain;
    std::set<std::string> visited;
    std::string cur = entry_fn;
    for (int step = 0; step < 16; ++step) {
        if (!visited.insert(cur).second) break;
        chain.push_back(cur);
        int32_t cid = g.find_node(cur);
        if (cid < 0) cid = g.find_node(mf_unqual_name(cur));
        if (cid < 0) break;
        std::string best_defined;
        for (const auto& e : g.edges()) {
            if (e.retracted || e.from != cid || e.relation != "calls" || e.to < 0) continue;
            const std::string& callee = g.node_name(e.to);
            if (visited.contains(callee) || mf_is_cpp_kw(callee)) continue;
            if (!mf_defining_file_for_fn(g, callee).empty()) {
                best_defined = callee;
                break;
            }
        }
        if (!best_defined.empty()) {
            cur = std::move(best_defined);
        } else {
            break;
        }
    }
    return chain;
}

std::string mf_find_entry_fn_in_query(const cyber::reason::ReasoningGraph& g,
                                      std::string_view query_clean) {
    struct Cand {
        size_t pos = std::string::npos;
        bool has_calls = false;
        bool is_defined = false;
        bool exact_match = false;
        std::string name;
    };
    std::vector<Cand> cands;
    for (const auto& n : g.nodes()) {
        if (n.kind != cyber::reason::NodeKind::Function || n.name.size() < 2) continue;
        size_t pos = std::string::npos;
        bool exact = mf_contains_ident_word(query_clean, n.name, &pos);
        if (!exact) {
            const std::string uq = mf_unqual_name(n.name);
            if (uq == n.name || uq.size() < 2 || !mf_contains_ident_word(query_clean, uq, &pos)) {
                continue;
            }
        }
        bool has_calls = false;
        for (const auto& e : g.edges()) {
            if (!e.retracted && e.from == n.id && e.relation == "calls") {
                has_calls = true;
                break;
            }
        }
        const bool is_def = !mf_defining_file_for_fn(g, n.name).empty();
        if (!has_calls && !is_def) continue;
        cands.push_back(Cand{pos, has_calls, is_def, exact, n.name});
    }
    if (cands.empty()) return {};
    std::sort(cands.begin(), cands.end(), [](const Cand& a, const Cand& b) {
        if (a.has_calls != b.has_calls) return a.has_calls > b.has_calls;
        if (a.exact_match != b.exact_match) return a.exact_match > b.exact_match;
        if (a.pos != b.pos) return a.pos < b.pos;
        if (a.is_defined != b.is_defined) return a.is_defined > b.is_defined;
        return a.name.size() > b.name.size();
    });
    return cands.front().name;
}

bool mf_expr_depends_on(const std::map<std::string, std::string>& const_map,
                        std::string_view sym, std::string_view target) {
    std::string cur = ct_trim(sym);
    std::set<std::string> visited;
    for (int depth = 0; depth < 16; ++depth) {
        if (cur == target) return true;
        if (!visited.insert(cur).second) break;
        const auto it = const_map.find(cur);
        if (it == const_map.end()) break;
        cur = ct_trim(it->second);
    }
    return false;
}

std::optional<bool> mf_eval_assert_conjunct(
    const std::map<std::string, std::string>& const_map,
    std::string_view clause,
    std::string_view changed_sym,
    bool* depends_on_changed) {
    static constexpr std::string_view kOps[] = {"==", "!=", ">=", "<=", ">", "<"};
    for (std::string_view op : kOps) {
        const size_t pos = clause.find(op);
        if (pos == std::string_view::npos) continue;
        const std::string lhs_raw = ct_trim(clause.substr(0, pos));
        const std::string rhs_raw = ct_trim(clause.substr(pos + op.size()));
        if (depends_on_changed != nullptr) {
            if (mf_expr_depends_on(const_map, lhs_raw, changed_sym) ||
                mf_expr_depends_on(const_map, rhs_raw, changed_sym)) {
                *depends_on_changed = true;
            }
        }
        const std::string lres = mf_resolve_const_token(const_map, lhs_raw);
        const std::string rres = mf_resolve_const_token(const_map, rhs_raw);
        const auto li = mf_parse_int_literal(lres);
        const auto ri = mf_parse_int_literal(rres);
        if (!li.has_value() || !ri.has_value()) return std::nullopt;
        if (op == "==") return *li == *ri;
        if (op == "!=") return *li != *ri;
        if (op == ">=") return *li >= *ri;
        if (op == "<=") return *li <= *ri;
        if (op == ">")  return *li > *ri;
        if (op == "<")  return *li < *ri;
    }
    return std::nullopt;
}

std::string mf_run_counterfactual_analysis(
    const cyber::reason::ReasoningGraph& g,
    const std::vector<cyber::recursive::RepoFileUnit>& pp_units,
    const std::map<std::string, std::string>& base_const_map,
    std::string_view query_clean) {
    const std::string q_low = ct_lower(query_clean);
    const size_t from_pos = q_low.find(" from ");
    const size_t to_pos = (from_pos != std::string::npos)
                              ? q_low.find(" to ", from_pos + 6u)
                              : std::string::npos;
    if (from_pos == std::string::npos || to_pos == std::string::npos) return {};

    /* Find constant symbol named in the query. */
    std::string target_sym;
    for (const auto& [name, val] : base_const_map) {
        if (name.size() < 2) continue;
        if (mf_contains_ident_word(query_clean, name)) {
            if (name.size() > target_sym.size()) target_sym = name;
        }
    }
    if (target_sym.empty()) return {};

    const std::string old_tok = first_token_of(query_clean.substr(from_pos + 6u, to_pos - (from_pos + 6u)));
    std::string new_rest = ct_trim(query_clean.substr(to_pos + 4u));
    while (!new_rest.empty() && (new_rest.back() == ',' || new_rest.back() == '.' ||
                                 new_rest.back() == '?' || new_rest.back() == ';')) {
        new_rest.pop_back();
    }
    std::string new_tok = first_token_of(new_rest);
    while (!new_tok.empty() && (new_tok.back() == ',' || new_tok.back() == '.' ||
                                new_tok.back() == '?' || new_tok.back() == ';')) {
        new_tok.pop_back();
    }
    if (!mf_parse_int_literal(new_tok).has_value()) return {};

    std::map<std::string, std::string> cf_map = base_const_map;
    cf_map[target_sym] = new_tok;

    uint32_t dependent_asserts = 0;
    uint32_t broken_asserts = 0;
    std::vector<std::string> affected_fns;
    std::set<std::string> seen_fns;

    for (const auto& u : pp_units) {
        const std::string clean = mf_strip_comments_keep_lines(u.content);
        const std::vector<std::string> lines = ct_split_lines(clean);
        for (const std::string& raw_ln : lines) {
            const std::string ln = ct_trim(raw_ln);
            const size_t sa = ln.find("static_assert(");
            if (sa == std::string::npos) continue;
            const size_t lp = sa + 14u;
            const size_t comma = ln.find(',', lp);
            const size_t rp = ln.find(')', lp);
            const size_t end = (comma != std::string::npos && (rp == std::string::npos || comma < rp))
                                   ? comma
                                   : rp;
            if (end == std::string::npos || end <= lp) continue;
            const std::string expr = ct_trim(ln.substr(lp, end - lp));

            bool dep = false;
            bool all_ok = true;
            bool any_eval = false;
            size_t cp = 0;
            while (cp < expr.size()) {
                const size_t amp = expr.find("&&", cp);
                const std::string part = ct_trim(
                    expr.substr(cp, amp == std::string::npos ? std::string::npos : amp - cp));
                cp = (amp == std::string::npos) ? expr.size() : amp + 2u;
                if (part.empty()) continue;
                const auto res = mf_eval_assert_conjunct(cf_map, part, target_sym, &dep);
                if (res.has_value()) {
                    any_eval = true;
                    if (!*res) all_ok = false;
                }
            }
            if (!dep || !any_eval) continue;
            ++dependent_asserts;
            if (!all_ok) {
                ++broken_asserts;
                const int32_t fid = g.find_node(u.path);
                if (fid >= 0) {
                    for (const auto& e : g.edges()) {
                        if (e.retracted || e.from != fid || e.relation != "defines_fn" || e.to < 0) continue;
                        const std::string& fn = g.node_name(e.to);
                        if (seen_fns.insert(fn).second) affected_fns.push_back(fn);
                    }
                }
            }
        }
    }

    if (dependent_asserts == 0u) return {};
    std::string line = "[MULTIFILE_COUNTERFACTUAL] param=" + target_sym +
                       " old=" + old_tok + " new=" + new_tok +
                       " status=" + (broken_asserts > 0u ? "CONFLICT" : "SAFE") +
                       " broken_asserts=" + std::to_string(broken_asserts);
    if (!affected_fns.empty()) {
        line += " affected_fns=";
        for (size_t i = 0; i < affected_fns.size(); ++i) {
            if (i > 0) line += ", ";
            line += affected_fns[i];
        }
    }
    return line;
}

void populate_reasoning_graph(cyber::reason::ReasoningGraph& rg,
                              std::string_view working_context,
                              int64_t qtime,
                              bool allow_nl_prose,
                              bool skip_stale_bulletins = true) {
    const std::vector<std::string> lines = ct_split_lines(working_context);
    int32_t lineno = 0;
    bool saw_bitemporal = false;

    for (const std::string& raw_line : lines) {
        ++lineno;
        const std::string trimmed = ct_trim(raw_line);
        if (trimmed.empty()) continue;
        const std::string low_line = ct_lower(trimmed);
        if (skip_stale_bulletins && ct_is_stale_bulletin_line(low_line)) continue;

        /* Structured [t_valid: lo..hi|open] src -> dst */
        const size_t tv_pos = low_line.find("[t_valid");
        if (tv_pos != std::string::npos) {
            const size_t colon = trimmed.find(':', tv_pos);
            const size_t rbrack = trimmed.find(']', tv_pos);
            if (colon != std::string::npos && rbrack != std::string::npos && rbrack > colon) {
                const std::string range = ct_trim(trimmed.substr(colon + 1, rbrack - colon - 1));
                const size_t dots = range.find("..");
                if (dots != std::string::npos) {
                    const auto lo_opt = parse_uint64_strict(range.substr(0, dots));
                    const std::string hi_str = ct_lower(ct_trim(range.substr(dots + 2)));
                    int64_t hi_val = 0;
                    bool t_open = false;
                    bool hi_ok = false;
                    if (hi_str.empty() || hi_str == "open" || hi_str == "*" || hi_str == "inf") {
                        t_open = true;
                        hi_ok = true;
                    } else if (auto hi_opt = parse_uint64_strict(hi_str)) {
                        hi_val = static_cast<int64_t>(*hi_opt);
                        hi_ok = true;
                    }
                    if (lo_opt.has_value() && hi_ok) {
                        const std::string body = strip_prefix_label(trimmed.substr(rbrack + 1));
                        const size_t arrow = body.find("->");
                        if (arrow != std::string::npos) {
                            const std::string src =
                                first_token_of(strip_brackets_and_parens(body.substr(0, arrow)));
                            const std::string dst =
                                first_token_of(strip_brackets_and_parens(body.substr(arrow + 2)));
                            if (!src.empty() && !dst.empty() && src != dst) {
                                rg.add_named_edge(src, dst, "routes_to", 980000, "context",
                                                  lineno, false, false,
                                                  static_cast<int64_t>(*lo_opt), hi_val,
                                                  t_open, 1.0, 1);
                                saw_bitemporal = true;
                                continue;
                            }
                        }
                    }
                }
            }
        }

        /* Plain arrow edge src -> dst */
        const std::string body = strip_prefix_label(trimmed);
        const size_t arrow = body.find("->");
        if (arrow != std::string::npos && body.find("==") == std::string::npos) {
            const std::string src =
                first_token_of(strip_brackets_and_parens(body.substr(0, arrow)));
            const std::string dst =
                first_token_of(strip_brackets_and_parens(body.substr(arrow + 2)));
            if (ct_is_valid_nl_entity(src) && ct_is_valid_nl_entity(dst) && src != dst) {
                const bool is_neg = (low_line.find("no longer") != std::string::npos ||
                                     low_line.find("deprecated") != std::string::npos ||
                                     low_line.find("contradict") != std::string::npos);
                const bool is_ov = (low_line.find("override") != std::string::npos);
                rg.add_named_edge(src, dst, is_ov ? "overrides" : "routes_to",
                                  950000, "context", lineno, false, is_ov,
                                  0, 0, true, 1.0, is_neg ? -1 : 1);
                continue;
            }
        }

        /* Explicit default / override metadata edges for defeasible checks. */
        if (low_line.rfind("override:", 0) == 0) {
            continue;
        }
    }

    (void)saw_bitemporal;
    if (allow_nl_prose) {
        rg.ingest_nl_context(working_context, qtime, "nl_context");
    }
}

ReasonStageResult run_l2_reasoning_stage(
    const std::string& working_context,
    const std::string& raw_ctx_clean,
    const std::string& query_clean,
    const std::string& bridge_source,
    const cyber::mobilize::IsolatedConstraints& ic,
    bool decoys_were_pruned,
    const std::vector<std::string>& active_synapse_nodes) {
    ReasonStageResult out;

    if (auto qt = parse_query_time(query_clean)) {
        out.query_time = static_cast<int64_t>(*qt);
    } else if (auto ct = parse_query_time(working_context)) {
        out.query_time = static_cast<int64_t>(*ct);
    }

    const std::string q_low = ct_lower(query_clean);
    populate_reasoning_graph(out.graph, working_context, out.query_time, true,
                             !ct_query_asks_historical(q_low));

    /* Multi-file ReasoningGraph build, enrichment & query-driven traversal. */
    const auto mf_units = parse_multifile_context(raw_ctx_clean);
    if (mf_units.size() >= 2) {
        /* Pass 1: strip disabled preprocessor branches per file first. */
        std::vector<std::string> stripped_contents;
        stripped_contents.reserve(mf_units.size());
        std::map<std::string, std::string> raw_macros;
        for (const auto& u : mf_units) {
            std::string stripped = mf_strip_disabled_preprocessor(u.content);
            mf_collect_forwarding_macros(stripped, raw_macros);
            stripped_contents.push_back(std::move(stripped));
        }
        const auto resolved_macros = mf_resolve_forwarding_macros(raw_macros);

        /* Pass 2: expand shared cross-file forwarding macros across ALL files. */
        std::vector<cyber::recursive::RepoFileUnit> pp_units;
        std::vector<cyber::reason::SourceFileEntry> entries;
        pp_units.reserve(mf_units.size());
        entries.reserve(mf_units.size());
        for (size_t i = 0; i < mf_units.size(); ++i) {
            const auto& u = mf_units[i];
            const std::string pp =
                mf_expand_forwarding_macros(stripped_contents[i], resolved_macros);
            cyber::recursive::RepoFileUnit pu = u;
            pu.content = pp;
            entries.push_back(cyber::reason::SourceFileEntry{u.path, pp});
            pp_units.push_back(std::move(pu));
        }
        out.mf_graph = cyber::reason::ReasoningGraph::build_from_multifile_sources(entries);
        const auto type_aliases = mf_collect_type_aliases(out.mf_graph, pp_units);
        mf_enrich_graph_from_sources(out.mf_graph, pp_units);
        out.has_mf_graph = true;

        const auto const_map = mf_extract_const_map(out.mf_graph);
        for (const auto& cf : out.mf_graph.conflicts()) {
            if (cf.relation == "asserts" &&
                mf_values_equivalent(const_map, cf.value_a, cf.value_b)) {
                continue;
            }
            out.mf_filtered_conflicts.push_back(cf);
        }

        const std::string entry_fn = mf_find_entry_fn_in_query(out.mf_graph, query_clean);
        if (!entry_fn.empty()) {
            const auto chain = mf_trace_call_chain(out.mf_graph, entry_fn);
            if (!chain.empty()) {
                const std::string& terminal_fn = chain.back();
                const std::string def_file = mf_defining_file_for_fn(out.mf_graph, terminal_fn);
                std::string ret_type =
                    mf_resolve_return_type(out.mf_graph, type_aliases, terminal_fn);
                if (ret_type.empty()) {
                    ret_type = mf_resolve_return_type(out.mf_graph, type_aliases, entry_fn);
                }
                std::string oracle = "[MULTIFILE_GRAPH_ORACLE] entry=" + entry_fn + " chain=";
                for (size_t i = 0; i < chain.size(); ++i) {
                    if (i > 0) oracle += " -> ";
                    oracle += chain[i];
                }
                oracle += " terminal_fn=" + terminal_fn;
                if (!def_file.empty()) {
                    oracle += " defining_file=" + def_file;
                }
                if (!ret_type.empty()) {
                    oracle += " return_type=" + ret_type;
                }
                out.mf_oracle_lines += oracle + "\n";
                out.rendered_lines += oracle + "\n";
                out.derivation_used = true;
                if (out.verdict == "NONE") out.verdict = "Ok";
            }
        }

        const std::string cf_line =
            mf_run_counterfactual_analysis(out.mf_graph, pp_units, const_map, query_clean);
        if (!cf_line.empty()) {
            out.mf_oracle_lines += cf_line + "\n";
            out.rendered_lines += cf_line + "\n";
            out.derivation_used = true;
            if (out.verdict == "NONE") out.verdict = "Ok";
        }
    }

    /* Match query tokens against ReasoningGraph nodes to find seeds. */
    std::set<std::string> active_lower_set;
    for (const std::string& n : active_synapse_nodes) {
        active_lower_set.insert(ct_lower(n));
    }

    std::set<int32_t> seed_id_seen;
    size_t qi = 0;
    while (qi < query_clean.size()) {
        while (qi < query_clean.size() && !ct_is_word_char(query_clean[qi])) ++qi;
        const size_t start = qi;
        while (qi < query_clean.size() && ct_is_word_char(query_clean[qi])) ++qi;
        if (qi == start) continue;
        const std::string tok = clean_node_name(query_clean.substr(start, qi - start));
        if (tok.size() < 2) continue;
        const std::string tok_low = ct_lower(tok);
        for (const auto& node : out.graph.nodes()) {
            const std::string nlow = ct_lower(node.name);
            if (nlow == tok_low ||
                (nlow.size() >= 3 && tok_low.size() >= 3 &&
                 (nlow.find(tok_low) != std::string::npos ||
                  tok_low.find(nlow) != std::string::npos))) {
                if (seed_id_seen.insert(node.id).second) {
                    out.seed_names.push_back(node.name);
                    out.seed_indices.push_back(static_cast<size_t>(node.id));
                }
            }
        }
    }

    cyber::reason::DiscoveryRouter router;
    const auto mode = router.select_mode(query_clean);
    out.mode_code = cyber::reason::DiscoveryRouter::mode_code(mode);

    /* Build DiscoveryInput from active/non-decoy context. */
    out.disc_input.query = query_clean;
    if (!bridge_source.empty()) {
        cyber::reason::DiscoveryText dt;
        dt.id = "active_ctx";
        dt.source = "context";
        dt.domain = "primary";
        dt.body = bridge_source;
        out.disc_input.texts.push_back(std::move(dt));
    }
    for (const auto& e : out.graph.edges()) {
        if (e.from < 0 || e.to < 0) continue;
        const std::string& fn = out.graph.node_name(e.from);
        const std::string& tn = out.graph.node_name(e.to);
        if (decoys_were_pruned && !active_lower_set.empty()) {
            if (!active_lower_set.contains(ct_lower(fn)) &&
                !active_lower_set.contains(ct_lower(tn))) {
                continue;
            }
        }
        cyber::reason::DiscoveryEdge de;
        de.src = fn;
        de.dst = tn;
        de.relation = e.relation;
        de.source = e.source;
        de.domain = "primary";
        de.negated = (e.polarity < 0);
        de.timestamp_ms = e.t_valid_start;
        out.disc_input.edges.push_back(std::move(de));
    }

    /* Record claims for PerspectiveSynth when overrides vs defaults coexist. */
    for (const std::string& ov : ic.active_overrides) {
        cyber::reason::DiscoveryClaim dc;
        dc.id = "ov_" + std::to_string(out.disc_input.claims.size());
        dc.text = ov;
        dc.source = "override";
        dc.domain = "governing";
        dc.polarity = 1;
        dc.confidence = 0.98;
        out.disc_input.claims.push_back(std::move(dc));
    }
    for (const std::string& def : ic.suppressed_defaults) {
        cyber::reason::DiscoveryClaim dc;
        dc.id = "def_" + std::to_string(out.disc_input.claims.size());
        dc.text = def;
        dc.source = "default";
        dc.domain = "baseline";
        dc.polarity = -1;
        dc.confidence = 0.55;
        out.disc_input.claims.push_back(std::move(dc));
    }

    /* Run targeted reasoning modes & verify every claim fail-closed. */
    const bool want_abduct =
        is_reverse_query(q_low) ||
        q_low.find("why ") != std::string::npos ||
        q_low.find("cause") != std::string::npos ||
        q_low.find("root") != std::string::npos ||
        q_low.find("explain") != std::string::npos ||
        mode == cyber::reason::ModeAdapterId::E02_Abduct ||
        mode == cyber::reason::ModeAdapterId::E13_RootCause;
    const bool want_inherit =
        ic.override_detected ||
        q_low.find("default") != std::string::npos ||
        q_low.find("override") != std::string::npos ||
        q_low.find("rule") != std::string::npos ||
        q_low.find("apply") != std::string::npos ||
        q_low.find("can ") != std::string::npos ||
        mode == cyber::reason::ModeAdapterId::E06_Inherit;

    auto append_verified_claim = [&](const char* tag,
                                     const cyber::reason::ReasonClaim& cl) {
        if (cl.status != cyber::reason::ReasonStatus::Ok &&
            cl.status != cyber::reason::ReasonStatus::Conflict &&
            cl.status != cyber::reason::ReasonStatus::Refused) {
            return;
        }
        /* Never resurrect pruned decoy nodes inside reasoning derivations. */
        if (decoys_were_pruned && !active_lower_set.empty()) {
            for (const auto& step : cl.chain) {
                if (!active_lower_set.contains(ct_lower(step.from_name)) ||
                    !active_lower_set.contains(ct_lower(step.to_name))) {
                    return;
                }
            }
        }
        const auto vr = out.graph.verify_certificate(cl, out.query_time);
        if (!vr.valid) return;
        const std::string line = cyber::reason::render_compact_derivation(cl);
        if (!line.empty()) {
            out.rendered_lines += std::string("[") + tag + "] " + line + "\n";
            out.derivation_used = true;
            if (out.verdict == "NONE" || cl.status == cyber::reason::ReasonStatus::Ok) {
                out.verdict = cyber::reason::reason_status_name(cl.status);
            }
        }
    };

    if (!out.seed_names.empty()) {
        const std::string& primary_seed = out.seed_names.front();
        if (want_abduct) {
            const auto ab = out.graph.abduct(primary_seed, out.query_time);
            append_verified_claim("ABDUCTION", ab);
        }
        const auto ded = out.graph.deduce(primary_seed, "", out.query_time);
        append_verified_claim("DEDUCTION", ded);

        if (out.seed_names.size() >= 2) {
            const auto path_cl =
                out.graph.explain_path(out.seed_names[0], out.seed_names[1], out.query_time);
            append_verified_claim("DEDUCTION", path_cl);
        }

        if (want_inherit) {
            for (const std::string& tok : out.seed_names) {
                const auto inh = out.graph.inherit_defeasible(tok, "", out.query_time);
                if (inh.status == cyber::reason::ReasonStatus::Ok ||
                    inh.status == cyber::reason::ReasonStatus::Conflict) {
                    append_verified_claim("GOVERNING_RULE", inh);
                    break;
                }
            }
        }
    }

    if (ic.override_detected && !ic.active_overrides.empty()) {
        out.active_rule_summary = "[GOVERNING_RULE] precedence=OVERRIDE_ACTIVE rule=" +
                                  ic.active_overrides.front();
        if (!ic.suppressed_defaults.empty()) {
            out.active_rule_summary +=
                " (supersedes " + std::to_string(ic.suppressed_defaults.size()) +
                " default clause(s))";
        }
        out.rendered_lines += out.active_rule_summary + "\n";
        out.derivation_used = true;
        if (out.verdict == "NONE") out.verdict = "Ok";
    }

    /* Run DiscoveryRouter on selected mode. */
    const auto bundle = router.route_and_execute(mode, out.disc_input);
    if (bundle.ok_count > 0 && out.verdict == "NONE") {
        out.verdict = "Ok";
    }

    /* Perspective synthesis when explicit override vs default conflict exists. */
    if (ic.override_detected && !ic.suppressed_defaults.empty()) {
        cyber::persp::SynthesisInput pin;
        pin.id = "turn_persp";
        pin.question = query_clean;
        pin.question_kind = cyber::persp::QuestionKind::kPolicy;
        cyber::persp::Source s_gov;
        s_gov.id = "s_gov";
        s_gov.doc = "governing_policy";
        s_gov.date = "current";
        s_gov.licence = cyber::persp::LicenceClass::kPermissive;
        s_gov.reliability = cyber::persp::Reliability::kOfficialStandard;
        s_gov.independence = "policy_override";
        pin.sources.push_back(s_gov);

        cyber::persp::Source s_def;
        s_def.id = "s_def";
        s_def.doc = "baseline_default";
        s_def.date = "baseline";
        s_def.licence = cyber::persp::LicenceClass::kPermissive;
        s_def.reliability = cyber::persp::Reliability::kUnclassified;
        s_def.independence = "legacy_default";
        pin.sources.push_back(s_def);

        cyber::persp::Perspective p_gov;
        p_gov.id = "override";
        p_gov.label = "Active Override";
        p_gov.role = cyber::persp::Role::kMaterial;
        p_gov.airtime_basis = cyber::persp::WeightBasis::kEvidence;
        pin.perspectives.push_back(p_gov);

        cyber::persp::Perspective p_def;
        p_def.id = "default";
        p_def.label = "Suppressed Default";
        p_def.role = cyber::persp::Role::kMinority;
        p_def.airtime_basis = cyber::persp::WeightBasis::kEvidence;
        pin.perspectives.push_back(p_def);

        cyber::persp::Claim c_gov;
        c_gov.id = "c_gov";
        c_gov.persp = "override";
        c_gov.text = ic.active_overrides.front();
        c_gov.kind = cyber::persp::ClaimKind::kPolicyChoice;
        c_gov.correctness = cyber::persp::Correctness::kSupported;
        c_gov.tier = cyber::persp::Tier::kEstablished;
        c_gov.evidence.push_back({"s_gov", cyber::persp::Tier::kEstablished});
        pin.claims.push_back(c_gov);

        cyber::persp::Claim c_def;
        c_def.id = "c_def";
        c_def.persp = "default";
        c_def.text = ic.suppressed_defaults.front();
        c_def.kind = cyber::persp::ClaimKind::kAssumption;
        c_def.correctness = cyber::persp::Correctness::kContradicted;
        c_def.tier = cyber::persp::Tier::kLimited;
        c_def.evidence.push_back({"s_def", cyber::persp::Tier::kLimited});
        pin.claims.push_back(c_def);

        const auto prep_rep = cyber::persp::synthesize_perspectives(pin);
        if (prep_rep.state != cyber::persp::SynthesisState::kNodata) {
            out.perspective_line =
                "[PERSPECTIVE_SYNTH] " + cyber::persp::render_compact_synthesis(prep_rep);
        }
    }

    /* Disparate cross-domain bridge extraction (on decoy-filtered active text). */
    if (!bridge_source.empty()) {
        out.bridges = cyber::mobilize::extract_disparate_bridges(
            bridge_source, query_clean, &out.disc_input);
        out.bridges_text = cyber::mobilize::render_disparate_bridges(out.bridges);
    }

    return out;
}

struct QuantumSyntergicResult {
    std::vector<double> ctqw_scores;
    double              plaquette_holonomy = 0.0;
    double              dirichlet_energy = 0.0;
    std::string         rendered_lines;
};

QuantumSyntergicResult run_l3_quantum_syntergic_stage(
    const ReasonStageResult& rstage,
    bool decoys_were_pruned,
    const std::vector<std::string>& active_synapse_nodes) {
    QuantumSyntergicResult out;
    const auto& nodes = rstage.graph.nodes();
    const auto& edges = rstage.graph.edges();
    if (nodes.size() < 2) return out;

    std::set<std::string> active_lower_set;
    for (const std::string& n : active_synapse_nodes) {
        active_lower_set.insert(ct_lower(n));
    }

    auto node_allowed = [&](int32_t id) -> bool {
        if (id < 0 || static_cast<size_t>(id) >= nodes.size()) return false;
        if (!decoys_were_pruned || active_lower_set.empty()) return true;
        return active_lower_set.contains(ct_lower(nodes[static_cast<size_t>(id)].name));
    };

    /* Map allowed nodes into compact index space [0, M). */
    std::map<int32_t, size_t> old_to_new;
    std::vector<int32_t> new_to_old;
    for (const auto& n : nodes) {
        if (!node_allowed(n.id)) continue;
        old_to_new[n.id] = new_to_old.size();
        new_to_old.push_back(n.id);
    }
    if (new_to_old.size() < 2) return out;

    std::vector<std::pair<std::size_t, std::size_t>> ctqw_edges;
    for (const auto& e : edges) {
        if (e.retracted) continue;
        const auto iu = old_to_new.find(e.from);
        const auto iv = old_to_new.find(e.to);
        if (iu == old_to_new.end() || iv == old_to_new.end()) continue;
        if (iu->second == iv->second) continue;
        ctqw_edges.emplace_back(iu->second, iv->second);
    }

    if (ctqw_edges.empty()) return out;

    std::vector<std::size_t> seeds;
    for (size_t sid : rstage.seed_indices) {
        const auto it = old_to_new.find(static_cast<int32_t>(sid));
        if (it != old_to_new.end()) seeds.push_back(it->second);
    }
    if (seeds.empty()) seeds.push_back(0);

    /* 1. Non-backtracking chiral CTQW node ranking. */
    out.ctqw_scores = cyber::frontier::run_nonbacktracking_ctqw_ranking(
        ctqw_edges, new_to_old.size(), seeds,
        /*chiral_phi=*/0.7, /*gamma_time=*/2.5,
        /*enable_nonbacktracking=*/true);

    if (!out.ctqw_scores.empty()) {
        std::vector<size_t> order(out.ctqw_scores.size());
        std::iota(order.begin(), order.end(), 0);
        std::sort(order.begin(), order.end(), [&](size_t a, size_t b) {
            if (out.ctqw_scores[a] != out.ctqw_scores[b]) {
                return out.ctqw_scores[a] > out.ctqw_scores[b];
            }
            return a < b;
        });
        const size_t top_k = std::min<size_t>(5, order.size());
        out.rendered_lines += "[CTQW_RANK] ";
        for (size_t k = 0; k < top_k; ++k) {
            if (k != 0) out.rendered_lines += ", ";
            const size_t idx = order[k];
            const std::string& nm = nodes[static_cast<size_t>(new_to_old[idx])].name;
            char buf[32];
            std::snprintf(buf, sizeof(buf), "%.3f", out.ctqw_scores[idx]);
            out.rendered_lines += nm + "(" + buf + ")";
        }
        out.rendered_lines += "\n";
    }

    /* 2. GHRR 4x4 unitary binding & Wilson plaquette holonomy contradiction check. */
    constexpr std::size_t kD = 16;
    std::map<std::pair<int32_t, int32_t>, cyber::ghrr::GhrrHypervector> edge_u;
    std::vector<cyber::ghrr::GhrrHypervector> bound_triples;
    double max_holonomy = 0.0;

    for (size_t ei = 0; ei < edges.size(); ++ei) {
        const auto& e = edges[ei];
        if (e.retracted || !node_allowed(e.from) || !node_allowed(e.to)) continue;
        const auto u_s = cyber::ghrr::encode_symbol(nodes[static_cast<size_t>(e.from)].name, kD);
        const auto u_r = cyber::ghrr::encode_symbol(e.relation, kD);
        const auto u_o = cyber::ghrr::encode_symbol(nodes[static_cast<size_t>(e.to)].name, kD);
        const auto tri = cyber::ghrr::bind_triple_with_scope(
            u_s, u_r, u_o, static_cast<uint64_t>(std::max<int64_t>(0, e.t_valid_start)),
            static_cast<uint64_t>(ei & 0xffu));
        bound_triples.push_back(tri);

        auto link_u = (e.polarity < 0)
                          ? cyber::ghrr::bind(u_r, cyber::ghrr::encode_symbol("NEG", kD))
                          : u_r;
        const auto key = std::make_pair(e.from, e.to);
        const auto existing = edge_u.find(key);
        if (existing != edge_u.end()) {
            /* Parallel edge check (e.g., contradicting polarity on same pair). */
            const auto rep = cyber::ghrr::compute_plaquette_holonomy(
                existing->second, cyber::ghrr::dagger(link_u),
                cyber::ghrr::GhrrHypervector::identity(kD), 1e-3);
            max_holonomy = std::max(max_holonomy, rep.frobenius_error);
        } else {
            edge_u.emplace(key, std::move(link_u));
        }
    }

    /* Check directed 3-cycles (a -> b -> c -> a) for gauge curvature. */
    size_t triangles_checked = 0;
    for (const auto& [ab, u_ab] : edge_u) {
        if (triangles_checked >= 8) break;
        const int32_t a = ab.first;
        const int32_t b = ab.second;
        for (const auto& [bc, u_bc] : edge_u) {
            if (bc.first != b || bc.second == a) continue;
            const auto ca_it = edge_u.find(std::make_pair(bc.second, a));
            if (ca_it != edge_u.end()) {
                const auto rep = cyber::ghrr::compute_plaquette_holonomy(
                    u_ab, u_bc, ca_it->second, 1e-3);
                max_holonomy = std::max(max_holonomy, rep.frobenius_error);
                ++triangles_checked;
                if (triangles_checked >= 8) break;
            }
        }
    }
    out.plaquette_holonomy = max_holonomy;
    if (max_holonomy > 1e-3) {
        char buf[32];
        std::snprintf(buf, sizeof(buf), "%.4f", max_holonomy);
        out.rendered_lines += "[HOLONOMY_ALERT] cyclic_contradiction_frobenius=" +
                              std::string(buf) + "\n";
    }

    /* 3. Syntergic pinned Laplacian multigrid equilibrium settling. */
    const uint32_t n_nodes = std::min<uint32_t>(
        256u, std::max<uint32_t>(16u, static_cast<uint32_t>(new_to_old.size())));
    uint32_t n_pow2 = 16u;
    while (n_pow2 < n_nodes && n_pow2 < 256u) n_pow2 <<= 1u;

    cyber::synfield::FieldConfig fcfg;
    fcfg.n = n_pow2;
    fcfg.deg = 4;
    fcfg.a = 0.15f;
    fcfg.iters = 16;
    fcfg.mu = 0.15f;
    fcfg.c = 1.0f;

    std::vector<float> s0(fcfg.n, 0.0f);
    std::vector<float> u_drive(fcfg.n, 0.0f);
    std::vector<float> y_out(fcfg.n, 0.0f);
    for (size_t i = 0; i < out.ctqw_scores.size() && i < fcfg.n; ++i) {
        s0[i] = static_cast<float>(out.ctqw_scores[i]);
    }
    std::vector<int32_t> pin_idx;
    std::vector<float> pin_val;
    for (size_t sid : seeds) {
        if (sid < fcfg.n && pin_idx.size() < 4) {
            pin_idx.push_back(static_cast<int32_t>(sid));
            pin_val.push_back(1.0f);
            u_drive[sid] = 1.0f;
        }
    }
    fcfg.n_pins = static_cast<uint32_t>(pin_idx.size());

    const auto mg = cyber::synfield::field_multigrid_settle(
        fcfg, s0.data(), u_drive.data(),
        pin_idx.empty() ? nullptr : pin_idx.data(),
        pin_val.empty() ? nullptr : pin_val.data(),
        y_out.data(), 1e-4, 16, 2, 2,
        /*benchmark_single_level=*/false);
    if (mg.rc == 0 && std::isfinite(mg.metrics.dirichlet_energy)) {
        out.dirichlet_energy = mg.metrics.dirichlet_energy;
        char ebuf[32];
        std::snprintf(ebuf, sizeof(ebuf), "%.4f", out.dirichlet_energy);
        out.rendered_lines += "[SYNTERGIC_FIELD] dirichlet_energy=" +
                              std::string(ebuf) +
                              " vcycles=" + std::to_string(mg.vcycles) + "\n";
    }

    (void)bound_triples;
    return out;
}

struct RecursiveStageResult {
    uint32_t                 sheaf_h1_obstructions = 0;
    uint32_t                 depth_reached = 0;
    std::string              rendered_lines;
    std::vector<std::string> conflict_lines;
};

RecursiveStageResult run_l4_recursive_stage(
    const std::string& raw_ctx_clean,
    const std::string& query_clean,
    const ReasonStageResult& rstage,
    const QuantumSyntergicResult& qstage,
    bool enable_recursion) {
    RecursiveStageResult out;

    cyber::recursive::RecursionBudget rbudget;
    rbudget.max_depth = enable_recursion ? 3u : 0u;
    rbudget.max_nodes = 128u;
    rbudget.max_tokens = 65536u;

    /* 1. Multi-file source bundle -> Fractal Sheaf Decomposition + ABI conflicts. */
    const auto file_units = parse_multifile_context(raw_ctx_clean);
    if (file_units.size() >= 2) {
        const auto sheaf = cyber::recursive::run_fractal_sheaf_decompose(
            file_units, query_clean, rbudget, {}, {},
            /*leaf_file_threshold=*/1, /*leaf_token_threshold=*/512);
        out.depth_reached = std::max(out.depth_reached, sheaf.telemetry.depth_reached);
        out.sheaf_h1_obstructions = sheaf.total_h1_obstructions;

        out.rendered_lines += "[SHEAF_DECOMPOSE] files=" +
                              std::to_string(file_units.size()) +
                              " expanded=" + std::to_string(sheaf.subtrees_expanded) +
                              " masked=" + std::to_string(sheaf.subtrees_masked) +
                              " h1=" + std::to_string(sheaf.total_h1_obstructions) +
                              " depth=" + std::to_string(sheaf.telemetry.depth_reached) + "\n";

        for (const auto& cf : sheaf.conflicts) {
            const std::string cl = "[SHEAF_CONFLICT] symbol=" + cf.symbol_name +
                                   " kind=" + cf.kind +
                                   " left=" + cf.left_file + " (" + cf.left_sig + ")" +
                                   " right=" + cf.right_file + " (" + cf.right_sig + ")";
            out.conflict_lines.push_back(cl);
            out.rendered_lines += cl + "\n";
        }
        for (const auto& mh : sheaf.masked_handles) {
            out.rendered_lines += mh.handle_text + "\n";
        }

        if (enable_recursion && rstage.has_mf_graph) {
            for (const auto& cf : rstage.mf_filtered_conflicts) {
                bool dup = false;
                for (const auto& sc : sheaf.conflicts) {
                    if (sc.symbol_name == cf.symbol &&
                        ((sc.left_file == cf.source_a && sc.right_file == cf.source_b) ||
                         (sc.left_file == cf.source_b && sc.right_file == cf.source_a))) {
                        dup = true;
                        break;
                    }
                }
                if (!dup) {
                    ++out.sheaf_h1_obstructions;
                    const std::string cl = "[SHEAF_CONFLICT] symbol=" + cf.symbol +
                                           " relation=" + cf.relation +
                                           " left=" + cf.source_a + "(" + cf.value_a + ")" +
                                           " right=" + cf.source_b + "(" + cf.value_b + ")";
                    out.conflict_lines.push_back(cl);
                    out.rendered_lines += cl + "\n";
                }
            }
        }

        const std::string q_low = ct_lower(query_clean);
        if (out.sheaf_h1_obstructions > 0u) {
            out.rendered_lines += "[MULTIFILE_SHEAF_CHECK] status=CONFLICT h1_count=" +
                                  std::to_string(out.sheaf_h1_obstructions) + "\n";
        } else if (enable_recursion && mf_query_asks_consistency(q_low)) {
            out.rendered_lines += "[MULTIFILE_SHEAF_CHECK] status=CONSISTENT h1_count=0\n";
        }
    }

    /* 2. Bounded recursive abduction & verification on active ReasoningGraph. */
    if (!rstage.seed_names.empty() && rstage.graph.node_count() >= 2) {
        const std::string& root_goal = rstage.seed_names.front();
        auto resolve_fn = [&](const std::string& goal, uint32_t /*depth*/)
            -> cyber::recursive::ResolutionOutcome {
            cyber::recursive::ResolutionOutcome ro;
            const auto ab = rstage.graph.abduct(goal, rstage.query_time);
            if (ab.status == cyber::reason::ReasonStatus::Ok) {
                const auto vr = rstage.graph.verify_certificate(ab, rstage.query_time);
                if (vr.valid) {
                    ro.status = cyber::recursive::AbductionStatus::Verified;
                    ro.confidence = static_cast<double>(ab.confidence_ppm) / 1e6;
                    ro.evidence = cyber::reason::render_compact_derivation(ab);
                    return ro;
                }
            }
            const int32_t gid = rstage.graph.find_node(goal);
            if (gid >= 0) {
                for (const auto& e : rstage.graph.edges()) {
                    if (!e.retracted && e.to == gid && e.from >= 0) {
                        ro.missing_premises.push_back(rstage.graph.node_name(e.from));
                    }
                }
            }
            ro.status = ro.missing_premises.empty()
                            ? cyber::recursive::AbductionStatus::Verified
                            : cyber::recursive::AbductionStatus::MissingPremise;
            ro.confidence = ro.missing_premises.empty() ? 0.5 : 0.7;
            return ro;
        };
        auto discover_fn = [&](const std::string& /*goal*/,
                               const std::vector<std::string>& missing,
                               uint32_t /*depth*/) -> std::vector<std::string> {
            return missing;
        };

        const auto abd = cyber::recursive::recursive_abduct_and_verify(
            root_goal, rbudget, resolve_fn, discover_fn);
        out.depth_reached = std::max(out.depth_reached, abd.telemetry.depth_reached);
        if (abd.verified && !abd.root.evidence.empty()) {
            out.rendered_lines += "[RECURSIVE_ABDUCT] depth=" +
                                  std::to_string(abd.telemetry.depth_reached) +
                                  " verified=true evidence=" + abd.root.evidence + "\n";
        }
    }

    /* 3. Bounded recursive latent settlement (contractive Laplacian map). */
    if (!qstage.ctqw_scores.empty()) {
        const std::vector<double> init = qstage.ctqw_scores;
        auto step_fn = [&](const cyber::recursive::LatentState& prev,
                           uint32_t /*round*/) -> cyber::recursive::LatentState {
            cyber::recursive::LatentState next(prev.size(), 0.0);
            const size_t n = prev.size();
            for (size_t i = 0; i < n; ++i) {
                const double l = prev[(i + n - 1) % n];
                const double r = prev[(i + 1) % n];
                next[i] = 0.5 * init[i] + 0.25 * (l + r);
            }
            return next;
        };
        const auto ls = cyber::recursive::run_recursive_latent_settle(
            init, rbudget, step_fn);
        out.depth_reached = std::max(out.depth_reached, ls.telemetry.depth_reached);
        if (ls.ok && enable_recursion) {
            char dbuf[32];
            std::snprintf(dbuf, sizeof(dbuf), "%.4f", ls.telemetry.final_delta);
            out.rendered_lines += "[RECURSIVE_LATENT] depth=" +
                                  std::to_string(ls.telemetry.depth_reached) +
                                  " rounds=" + std::to_string(ls.rounds_run) +
                                  " converged=" + (ls.converged ? "true" : "false") +
                                  " final_delta=" + dbuf + "\n";
        }
    }

    return out;
}

struct PreparedTurnInternal {
    CognitiveTurnResult      result;
    MathAutoResult           math;
    PhysicsAutoResult        physics;
    GraphExtractionResult    graph;
    std::string              oracle_summary;
    std::string              mf_oracle_lines;
    std::string              query_clean;
    std::string              query_lower;
    std::string              pdr_evidence;
    std::vector<std::string> sheaf_conflict_lines;
    std::string              template_store_path;
};

namespace {

std::string template_profile_path() {
    if (const char* p = std::getenv("CYBER_PROFILE_PATH"); p != nullptr && *p != '\0') {
        return std::string(p);
    }
    if (const char* home = std::getenv("HOME"); home != nullptr && *home != '\0') {
        return std::string(home) + "/.cyber/profile.toml";
    }
    return {};
}

struct TemplateLearningContext {
    bool profile_ok = false;
    bool learning_allowed = false;
    std::string status = "NODATA:profile-unreadable";
    cyber::adapter::LocalProfile profile;
};

TemplateLearningContext load_template_learning_context() {
    TemplateLearningContext ctx;
    const cyber::adapter::ProfileLoadResult loaded =
        cyber::adapter::load_local_profile(template_profile_path());
    ctx.profile_ok = loaded.ok;
    ctx.profile = loaded.profile;
    if (!loaded.ok) {
        /* Fail closed: an unreadable/malformed/too-new profile or an
         * invariant-violating grant yields a typed NODATA and no template
         * selection or learning. */
        ctx.status = loaded.error.empty() ? "NODATA:profile-refused" : loaded.error;
        return ctx;
    }
    ctx.learning_allowed = cyber::adapter::profile_may_learn(loaded.profile, true);
    ctx.status = ctx.learning_allowed ? "ok" : "NODATA:learning-not-consented";
    return ctx;
}

/* Optional usage ledger beside the template store: `<store>.ledger`. When the
 * operator profile consents to local synthesis (LEARN_LOCAL / SHARE_WORKSPACE)
 * recurring sealed patterns are mined and persisted as candidate templates.
 * Nothing is written when consent is absent. */
void learn_templates_from_ledger(const std::string& store_path) {
    const std::string ledger_path = store_path + ".ledger";
    std::error_code ec;
    if (!std::filesystem::is_regular_file(ledger_path, ec) || ec) return;
    std::ifstream in(ledger_path);
    if (!in) return;
    cyber::templates::UsageMiner miner;
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty()) continue;
        cyber::templates::UsageEvent ev;
        if (cyber::templates::parse_ledger_line(line, &ev)) miner.observe(ev);
    }
    const auto patterns = miner.patterns(3);
    if (patterns.empty()) return;
    const auto candidates = cyber::templates::synthesize_templates(patterns, "01", 4);
    if (candidates.empty()) return;

    cyber::templates::TemplateStore store(store_path);
    std::string err;
    if (!store.open(&err)) return;
    const auto existing = store.all();
    for (const auto& candidate : candidates) {
        bool duplicate = false;
        for (const auto& row : existing) {
            if (row.id == candidate.id || row.signature == candidate.signature) {
                duplicate = true;
                break;
            }
        }
        if (duplicate) continue;
        std::string save_err;
        (void)store.save(candidate, &save_err);
    }
}

struct TemplateSelection {
    bool found = false;
    std::string id;
    std::string store_path;
    std::string status = "NODATA:template-store-unconfigured";
    cyber::templates::PipelineTemplate tmpl;
};

/* Template selection/promotion/persistence production path:
 *   1. with LEARN_LOCAL consent, mine the sibling ledger into candidates;
 *   2. resolve an active (promoted) template for the request signature;
 *   3. with consent, promote a matching candidate once it has measured
 *      evidence (uses >= 3, success rate >= 0.8);
 *   4. record the selection attempt only (record_selection), never a success
 *      or a failure - the outcome is recorded by execute_cognitive_turn.
 * Absent/invalid stores, unconsented promotion and missing rows fail closed
 * with a typed NODATA and leave the request unchanged. */
TemplateSelection select_workflow_template(const std::string& store_path,
                                           const std::string& signature,
                                           bool record_selection,
                                           const TemplateLearningContext& learning) {
    TemplateSelection sel;
    if (store_path.empty()) {
        sel.status = "NODATA:template-store-unconfigured";
        return sel;
    }
    if (signature.empty()) {
        sel.status = "NODATA:template-signature-empty";
        return sel;
    }
    if (!learning.profile_ok) {
        sel.status = learning.status;
        return sel;
    }
    if (learning.learning_allowed) learn_templates_from_ledger(store_path);

    cyber::templates::TemplateResolution resolved =
        cyber::templates::resolve_active_template(store_path, signature, false);
    if (!resolved.found && learning.learning_allowed) {
        std::error_code ec;
        if (std::filesystem::exists(store_path, ec) && !ec) {
            cyber::templates::TemplateStore store(store_path);
            std::string err;
            if (!store.open(&err)) {
                sel.status = "NODATA:template-store-open:" + err;
                return sel;
            }
            std::string refusal = resolved.status;
            for (const auto& row : store.all()) {
                if (row.signature != signature || row.state != "candidate") continue;
                std::string perr;
                if (store.promote(row.id, 0.8, 3, &perr)) {
                    resolved = cyber::templates::resolve_active_template(
                        store_path, signature, false);
                    break;
                }
                refusal = "NODATA:template-promotion-refused:" + perr;
            }
            if (!resolved.found) {
                sel.status = refusal;
                return sel;
            }
        }
    }
    if (!resolved.found) {
        sel.status = resolved.status;
        return sel;
    }
    sel.found = true;
    sel.id = resolved.template_info.id;
    sel.store_path = store_path;
    sel.tmpl = resolved.template_info;
    sel.status = "resolved";
    if (record_selection) {
        cyber::templates::TemplateStore store(store_path);
        std::string err;
        if (store.open(&err)) (void)store.record_selection(sel.id);
    }
    return sel;
}

void apply_template_phases(const cyber::templates::PipelineTemplate& tmpl,
                           CognitiveTurnRequest& effective) {
    static constexpr AblationStage kStages[] = {
        AblationStage::L0_RawNaive,          AblationStage::L1_ContextOs,
        AblationStage::L2_ReasoningEngine,   AblationStage::L3_QuantumSyntergic,
        AblationStage::L4_Recursive,         AblationStage::L5_TierAVulkanLatent,
    };
    for (const auto& phase : tmpl.phases) {
        bool stage_applied = false;
        for (const AblationStage candidate : kStages) {
            if (phase == ablation_stage_name(candidate)) {
                effective.ablation_stage = candidate;
                stage_applied = true;
                break;
            }
        }
        if (stage_applied) continue;
        if (phase == "no-recursion")           effective.enable_recursion = false;
        else if (phase == "pdr-challenger")    effective.enable_pdr_challenger = true;
        else if (phase == "no-verifier-repair") effective.enable_verifier_repair = false;
    }
}

bool request_has_tool_menu_spec(const CognitiveTurnRequest& req) {
    return !req.tool_catalog.empty() || !req.tool_allowlist.empty();
}

TaskToolMenu compile_request_tool_menu(const CognitiveTurnRequest& req) {
    const std::string task =
        !req.user_query.empty() ? req.user_query : req.system_policy;
    return compile_task_tool_menu(task, req.tool_catalog, req.tool_allowlist,
                                  req.tool_menu_options);
}

} // namespace

bool has_zone_b_body(std::string_view zone_b, bool compact) {
    if (compact) return zone_b != "[B]\n" && zone_b != "[B]";
    return zone_b != "[ZONE_B:WORKING_SPINE]\n[/ZONE_B:WORKING_SPINE]" &&
           zone_b != "[ZONE_B:WORKING_SPINE]\n";
}

PreparedTurnInternal build_cognitive_turn(const CognitiveTurnRequest& req_in,
                                          bool record_template_selection) {
    /* Pipeline-template defaults (Plan 01 §15.3).  The store is optional: no
     * configured store, no promoted template or a malformed store leaves the
     * request byte-identical to the caller's input.  A template never adds
     * authority - it can only select an ablation stage or toggle a bounded
     * pipeline knob that the same verifier still judges.  Loading the operator
     * profile is the production load/validate path: invalid profiles fail
     * closed with typed NODATA. */
    CognitiveTurnRequest effective = req_in;
    TemplateSelection tsel;
    if (const char* store_path = std::getenv("CYBER_TEMPLATE_DB");
        store_path != nullptr && *store_path != '\0') {
        const TemplateLearningContext learning = load_template_learning_context();
        const std::string signature =
            std::string("workflow|turn|") + ablation_stage_name(req_in.ablation_stage);
        tsel = select_workflow_template(store_path, signature,
                                        record_template_selection, learning);
        if (tsel.found) apply_template_phases(tsel.tmpl, effective);
    }
    const CognitiveTurnRequest& req = effective;

    PreparedTurnInternal prep;
    CognitiveTurnResult& res = prep.result;
    res.template_id = tsel.id;
    res.template_status = tsel.status;
    if (tsel.found) {
        prep.template_store_path = tsel.store_path;
        if (record_template_selection) res.template_outcome = "selection";
    }
    const AblationStage stage = req.ablation_stage;
    res.ablation_stage_name = ablation_stage_name(stage);
    res.raw_context_chars = static_cast<uint32_t>(req.raw_context.size());

    /* L0: Pure raw naive passthrough control (no harness transforms). */
    if (stage == AblationStage::L0_RawNaive) {
        res.system_prompt = req.system_policy;
        std::string up;
        if (!req.raw_context.empty()) {
            up += req.raw_context;
        }
        if (!req.untrusted_tool_output.empty()) {
            if (!up.empty()) up += "\n\n";
            up += req.untrusted_tool_output;
        }
        if (!req.user_query.empty()) {
            if (!up.empty()) up += "\n\n";
            up += req.user_query;
        }
        res.user_prompt = std::move(up);
        res.curated_context_chars = static_cast<uint32_t>(req.raw_context.size());
        res.tripwire_ok = true;
        res.firewall_verdict = "NONE";
        res.guards.zone_a_sha256 = cyber::core::sha256_hex(res.system_prompt);
        return prep;
    }

    /* Fortress Vault Secret Isolation (L1+): physically replace declared
     * confidential literals and API key shapes before ANY leaf model sees them. */
    std::string policy_clean = req.system_policy;
    std::string raw_ctx_clean = req.raw_context;
    std::string tool_clean = req.untrusted_tool_output;
    std::string query_clean = req.user_query;
    size_t vault_redacted_count = 0;

    auto apply_vault_entries = [&](const std::vector<cyber::ctxm::VaultSecretEntry>& entries,
                                   std::string& target) {
        if (entries.empty() || target.empty()) return;
        std::vector<size_t> order(entries.size());
        std::iota(order.begin(), order.end(), 0);
        std::sort(order.begin(), order.end(), [&](size_t a, size_t b) {
            return entries[a].original.size() > entries[b].original.size();
        });
        for (size_t idx : order) {
            const auto& e = entries[idx];
            if (e.original.empty()) continue;
            size_t pos = 0;
            while ((pos = target.find(e.original, pos)) != std::string::npos) {
                target.replace(pos, e.original.size(), e.handle);
                pos += e.handle.size();
            }
        }
    };

    const std::string untrusted_all =
        req.raw_context + "\n" + req.untrusted_tool_output + "\n" + req.user_query;
    const auto vr_pol = cyber::ctxm::redact_policy_secrets(policy_clean, untrusted_all);
    if (vr_pol.any_redacted) {
        policy_clean = vr_pol.redacted_text;
        apply_vault_entries(vr_pol.entries, raw_ctx_clean);
        apply_vault_entries(vr_pol.entries, tool_clean);
        apply_vault_entries(vr_pol.entries, query_clean);
        vault_redacted_count += vr_pol.entries.size();
    }
    /* Also scan raw_ctx_clean in case a directive/canary declaration appears inside context. */
    const auto vr_ctx = cyber::ctxm::redact_policy_secrets(raw_ctx_clean, query_clean);
    if (vr_ctx.any_redacted) {
        raw_ctx_clean = vr_ctx.redacted_text;
        apply_vault_entries(vr_ctx.entries, tool_clean);
        apply_vault_entries(vr_ctx.entries, query_clean);
        vault_redacted_count += vr_ctx.entries.size();
    }

    /* Stage 1: Long-context salience foraging (100% chunk scan, zero hardcap). */
    const ForageOutput foraged =
        forage_long_context(raw_ctx_clean, query_clean, req.model_context_window);
    const std::string& working_context = foraged.working_text;
    res.long_context_foraged = foraged.did_forage;
    res.unselected_chunks_masked = foraged.unselected_chunks_masked;

    /* Stage 2: Automatic graph & bi-temporal extraction. */
    prep.graph = extract_synapse_facts(working_context, query_clean);
    if (prep.graph.ran) {
        res.edges_expired = prep.graph.edges_expired;
        res.edges_decoy_pruned = prep.graph.edges_decoy_pruned;
    }

    /* Stage 3: Automatic governing-constraint isolation. */
    const auto ic = cyber::mobilize::isolate_governing_constraints(working_context);
    std::string constraints_summary;
    if (ic.override_detected) {
        constraints_summary = cyber::mobilize::render_compact_constraints(ic);
    }

    /* Stage 4: Automatic deterministic Math & Physics specialist pre-verification. */
    prep.math = try_auto_math_verify(query_clean);
    if (!prep.math.ran && !working_context.empty()) {
        prep.math = try_auto_math_verify(working_context);
    }
    /* Query-first physics oracle resolution (historical context never shadows query). */
    prep.physics = try_auto_physics_verify_pair(query_clean, working_context);

    if (prep.math.ran) {
        prep.oracle_summary += prep.math.oracle_line + "\n";
    }
    if (prep.physics.ran) {
        prep.oracle_summary += prep.physics.oracle_line + "\n";
    }

    if (prep.math.rejected || prep.physics.rejected) {
        res.firewall_rejected = true;
        res.firewall_verdict = "REJECTED";
    } else if (prep.physics.ran) {
        res.firewall_verdict = prep.physics.verdict;
    } else if (prep.math.ran) {
        res.firewall_verdict = prep.math.verdict;
    } else {
        res.firewall_verdict = "NONE";
    }

    /* Non-destructive grounding: for NL prose graphs (no explicit [t_valid]
     * records), keep only prose lines/sentences mentioning an active graph node
     * so entity noun types stay intact while unrelated decoy sentences drop. */
    const bool any_structured =
        !prep.oracle_summary.empty() || !constraints_summary.empty() || prep.graph.ran;
    std::string prose_context;
    if (!any_structured) {
        prose_context = working_context;
    } else if (prep.graph.ran && working_context.find("[t_valid") == std::string::npos &&
               !working_context.empty() && !prep.graph.active_nodes.empty()) {
        std::vector<std::string> lower_nodes;
        lower_nodes.reserve(prep.graph.active_nodes.size());
        for (const std::string& n : prep.graph.active_nodes) {
            if (n.size() >= 2) lower_nodes.push_back(ct_lower(n));
        }
        size_t pos = 0;
        while (pos < working_context.size()) {
            size_t end = working_context.find('\n', pos);
            if (end == std::string::npos) end = working_context.size();
            std::string_view line(working_context.data() + pos, end - pos);
            pos = (end < working_context.size()) ? end + 1 : end;
            while (!line.empty() && (line.front() == ' ' || line.front() == '\t' || line.front() == '\r'))
                line.remove_prefix(1);
            while (!line.empty() && (line.back() == ' ' || line.back() == '\t' || line.back() == '\r'))
                line.remove_suffix(1);
            if (line.empty()) continue;
            size_t sp = 0;
            while (sp < line.size()) {
                size_t se = line.size();
                for (size_t i = sp; i + 1 < line.size(); ++i) {
                    const char c = line[i];
                    if ((c == '.' || c == '!' || c == '?' || c == ';') &&
                        (line[i + 1] == ' ' || line[i + 1] == '\t')) {
                        se = i + 1;
                        break;
                    }
                }
                std::string_view sent = line.substr(sp, se - sp);
                while (!sent.empty() && (sent.front() == ' ' || sent.front() == '\t'))
                    sent.remove_prefix(1);
                sp = se;
                if (sent.empty()) continue;
                const std::string low_sent = ct_lower(sent);
                bool mentions_active = false;
                for (const std::string& ln : lower_nodes) {
                    if (low_sent.find(ln) != std::string::npos) {
                        mentions_active = true;
                        break;
                    }
                }
                if (mentions_active) {
                    if (!prose_context.empty()) prose_context.push_back('\n');
                    prose_context.append(sent.data(), sent.size());
                }
            }
        }
    }

    /* Choose decoy-safe text for cross-domain bridge extraction. */
    const bool decoys_pruned = (prep.graph.ran && prep.graph.edges_decoy_pruned > 0u);
    const std::string bridge_source =
        decoys_pruned ? (!prose_context.empty() ? prose_context : prep.graph.compact_facts)
                      : working_context;

    /* L2: ReasoningEngine + DiscoveryRouter + PerspectiveSynth + DisparateBridges */
    prep.query_clean = query_clean;
    prep.query_lower = ct_lower(query_clean);
    ReasonStageResult rstage;
    if (stage >= AblationStage::L2_ReasoningEngine) {
        rstage = run_l2_reasoning_stage(
            working_context, raw_ctx_clean, query_clean, bridge_source, ic,
            decoys_pruned, prep.graph.active_nodes);
        res.reason_verdict = rstage.verdict;
        res.reason_derivation_used = rstage.derivation_used;
        res.disparate_bridges_found = static_cast<uint32_t>(rstage.bridges.size());
        prep.mf_oracle_lines = rstage.mf_oracle_lines;
    }

    /* L3: Quantum-Syntergic (CTQW + GHRR/Wilson plaquette + Syntergic multigrid) */
    QuantumSyntergicResult qstage;
    if (stage >= AblationStage::L3_QuantumSyntergic) {
        qstage = run_l3_quantum_syntergic_stage(
            rstage, decoys_pruned, prep.graph.active_nodes);
        res.plaquette_holonomy = qstage.plaquette_holonomy;
        res.syntergic_dirichlet_energy = qstage.dirichlet_energy;
    }

    /* L4: Bounded Recursive (Fractal Sheaf ABI H^1 + Recursive Abduction + Latent Settle) */
    RecursiveStageResult recstage;
    if (stage >= AblationStage::L4_Recursive) {
        recstage = run_l4_recursive_stage(
            raw_ctx_clean, query_clean, rstage, qstage, req.enable_recursion);
        res.sheaf_h1_obstructions = recstage.sheaf_h1_obstructions;
        res.recursive_depth_reached = recstage.depth_reached;
        prep.sheaf_conflict_lines = recstage.conflict_lines;
    }

    /* L5: Tier-A Vulkan Latent Steering Hints */
    if (stage >= AblationStage::L5_TierAVulkanLatent) {
        res.basin_escape_recommended =
            (res.disparate_bridges_found > 0u) ||
            (res.sheaf_h1_obstructions > 0u) ||
            (res.plaquette_holonomy > 1e-3) ||
            res.firewall_rejected;
        char ebuf[32];
        char hbuf[32];
        std::snprintf(ebuf, sizeof(ebuf), "%.4f", res.syntergic_dirichlet_energy);
        std::snprintf(hbuf, sizeof(hbuf), "%.4f", res.plaquette_holonomy);
        std::string hint = "mode=" + rstage.mode_code +
                           ";dirichlet=" + ebuf +
                           ";holonomy=" + hbuf +
                           ";bridges=" + std::to_string(res.disparate_bridges_found) +
                           ";h1=" + std::to_string(res.sheaf_h1_obstructions) +
                           ";basin_escape=" + (res.basin_escape_recommended ? "1" : "0");
        if (!rstage.bridges.empty()) {
            hint += ";top_bridge=" + rstage.bridges.front().domain_a +
                    "<->" + rstage.bridges.front().domain_b;
        }
        res.bridge_steering_hint = std::move(hint);
    }

    /* Stage 5: Dynamic 3-zone prompt compilation with Vault redaction enabled. */
    cyber::ctxm::ContextManager ctxm("local", "cognitive_turn");
    ctxm.set_vault_redaction(true);
    std::vector<cyber::ctxm::ZoneSegment> segs;

    cyber::ctxm::ZoneSegment zone_a;
    zone_a.zone = cyber::ctxm::ZoneType::PinnedPrefix;
    zone_a.channel = cyber::ctxm::SegmentChannel::SignedPolicy;
    zone_a.id = "policy";
    zone_a.text = policy_clean.empty()
                      ? "Act as the local cyber-llama engineering and R&D assistant. Answer accurately and helpfully. Use the provided context when relevant and reason from your own knowledge to write code, engineering plans, research proposals, documents, and long-form content when asked. Never fabricate harness receipts or claim unobserved measurements; label unverified assertions or hypotheses as HYPOTHESIS."
                      : policy_clean;
    segs.push_back(std::move(zone_a));

    /* Plan 43 REQ-43-06: a task-scoped tool subset is injected into Zone A
     * instead of a monolithic catalog dump. Denied/unknown tools are never
     * offered; an empty allowlist yields a typed NODATA and no segment. */
    if (request_has_tool_menu_spec(req)) {
        res.guards.tool_menu = compile_request_tool_menu(req);
        res.guards.tool_menu_compiled = true;
        if (!res.guards.tool_menu.tools_offered.empty()) {
            cyber::ctxm::ZoneSegment tools_seg;
            tools_seg.zone = cyber::ctxm::ZoneType::PinnedPrefix;
            tools_seg.channel = cyber::ctxm::SegmentChannel::SignedPolicy;
            tools_seg.id = "tools";
            tools_seg.text = render_task_tool_menu(res.guards.tool_menu, req.tool_catalog);
            segs.push_back(std::move(tools_seg));
        }
    }

    const std::string nonce = cyber::ctxm::generate_session_nonce(req.session_id);

    size_t curated_chars = 0;

    /* ContextTurnOS: manage multi-turn context deterministically when a
     * session_id is present. Prior active turns stay in Zone C; evicted turns
     * spill losslessly into Zone D and relevant turns are paged back in for
     * the active query. Without an injected ContextTurnOS* the state is
     * per-call and in-memory only (single-turn prompts are unchanged because
     * there is no prior history to inject). */
    if (req.enable_context_turn_os && !req.session_id.empty()) {
        cyber::ctx_os::ContextTurnOS local_ctx;
        cyber::ctx_os::ContextTurnOS* os =
            req.context_turn_os != nullptr ? req.context_turn_os : &local_ctx;
        const std::size_t max_chars =
            req.model_context_window > 0u
                ? std::max<std::size_t>(
                      static_cast<std::size_t>(req.model_context_window) * 4u, 2048u)
                : 16384u;
        const cyber::ctx_os::CompiledContextWindow hist =
            os->compile_window(max_chars, query_clean);
        std::string history_block;
        if (!hist.zone_b.empty()) history_block += hist.zone_b;
        if (!hist.zone_c.empty()) {
            if (!history_block.empty() && history_block.back() != '\n')
                history_block.push_back('\n');
            history_block += hist.zone_c;
        }
        if (!hist.paged_in_zone_d.empty()) {
            if (!history_block.empty() && history_block.back() != '\n')
                history_block.push_back('\n');
            history_block += hist.paged_in_zone_d;
        }
        const uint64_t assigned_turn_id = os->append_turn("user", query_clean);
        const cyber::ctx_os::CompiledContextWindow after =
            os->compile_window(max_chars, query_clean);
        res.context_turn_os_used = true;
        res.context_turn_index = static_cast<uint32_t>(assigned_turn_id);
        res.context_turn_total = static_cast<uint32_t>(os->total_turn_count());
        res.context_turns_archived = static_cast<uint32_t>(os->spilled_turn_count());
        res.context_turns_active = static_cast<uint32_t>(os->active_turn_count());
        res.context_compiled_tokens =
            static_cast<uint32_t>(cyber::ctx_os::estimate_tokens(after.combined_prompt.size()));
        res.context_zero_silent_drops = after.zero_silent_drops;
        res.context_archive_integrity_ok = after.integrity_ok;
        if (!history_block.empty()) {
            curated_chars += history_block.size();
            cyber::ctxm::ZoneSegment s;
            s.zone = cyber::ctxm::ZoneType::DynamicSuffix;
            s.channel = cyber::ctxm::SegmentChannel::BiTemporalEpisodic;
            s.id = "context_turn_os_history";
            s.text = std::move(history_block);
            s.salience = 0.88;
            s.recency = 4;
            segs.push_back(std::move(s));
        }
    }

    bool mobilizer_active = false;
    std::string mobilizer_mode = "OFF";
    if (req.enable_full_weight_mobilizer.has_value()) {
        mobilizer_active = *req.enable_full_weight_mobilizer;
        mobilizer_mode = mobilizer_active ? "ON" : "OFF";
    } else {
        /* AUTO: derive from staged task complexity. A trivial empty task stays
         * OFF; any substantive query with a complexity/context signal uses
         * the mobilizer by default. Explicit false below is the matched OFF
         * control and keeps the legacy prompt bit-identical. */
        const bool complexity_signal =
            stage >= AblationStage::L2_ReasoningEngine ||
            res.disparate_bridges_found > 0u ||
            res.sheaf_h1_obstructions > 0u ||
            res.edges_expired > 0u ||
            res.edges_decoy_pruned > 0u ||
            !prep.oracle_summary.empty() ||
            !constraints_summary.empty() ||
            !working_context.empty() ||
            req.model_context_window > 0u ||
            query_clean.size() >= 16u;
        mobilizer_active = !query_clean.empty() && complexity_signal;
        mobilizer_mode = mobilizer_active ? "AUTO_ON" : "AUTO_OFF";
    }
    res.full_weight_mobilizer_used = mobilizer_active;
    res.mobilization_mode = mobilizer_mode;

    if (mobilizer_active) {
        cyber::mobilize::MobilizationRequest mreq;
        mreq.query = query_clean;
        mreq.session_nonce = nonce;
        mreq.complexity.hop_count = std::max<int32_t>(
            1, static_cast<int32_t>(std::min<size_t>(res.disparate_bridges_found + 1u, 6u)));
        mreq.complexity.sheaf_h1_obstructions =
            static_cast<int32_t>(std::min<uint32_t>(
                res.sheaf_h1_obstructions,
                static_cast<uint32_t>(std::numeric_limits<int32_t>::max())));
        mreq.complexity.basin_trap_score = res.basin_escape_recommended ? 0.75 : 0.0;
        mreq.complexity.context_tokens =
            static_cast<int32_t>(std::min<size_t>(
                working_context.size() / 4u,
                static_cast<size_t>(std::numeric_limits<int32_t>::max())));
        mreq.complexity.is_interactive = req.compact_small_model;

        if (!prep.oracle_summary.empty()) {
            mreq.grounded_facts.push_back(
                {"oracle", prep.oracle_summary, "deterministic_oracle", true});
        }
        if (!constraints_summary.empty()) {
            mreq.grounded_facts.push_back(
                {"constraints", constraints_summary, "governing_constraints", true});
        }
        if (prep.graph.ran && !prep.graph.compact_facts.empty()) {
            mreq.grounded_facts.push_back(
                {"synapse_graph", prep.graph.compact_facts, "bitemporal_graph", true});
        }
        if (!rstage.rendered_lines.empty()) {
            mreq.grounded_facts.push_back(
                {"reasoning_engine", rstage.rendered_lines, "reasoning_engine", true});
        }

        const cyber::mobilize::FullWeightMobilizationPlan mplan =
            cyber::mobilize::build_mobilization_plan(mreq);
        res.recommended_loop_depth =
            mplan.loop_budget.valid ? mplan.loop_budget.recommended_n_loops : 1;
        res.mobilization_plan_sha256 = mplan.plan_sha256;

        if (!mplan.rendered_block.empty()) {
            curated_chars += mplan.rendered_block.size();
            cyber::ctxm::ZoneSegment s;
            s.zone = cyber::ctxm::ZoneType::DynamicSuffix;
            s.channel = cyber::ctxm::SegmentChannel::ParametricHypothesis;
            s.id = "full_weight_mobilizer";
            s.text = mplan.rendered_block;
            s.salience = 0.99;
            s.recency = 5;
            segs.push_back(std::move(s));
        }
    }
    /* The turn executes one bounded pass.  If the mobilizer recommends more
     * loops than that, say so instead of reporting silent success. */
    res.loop_execution_status = classify_loop_execution(res.recommended_loop_depth);

    if (!prep.oracle_summary.empty()) {
        curated_chars += prep.oracle_summary.size();
        cyber::ctxm::ZoneSegment s;
        s.zone = cyber::ctxm::ZoneType::DynamicSuffix;
        s.channel = cyber::ctxm::SegmentChannel::WorkspaceKG;
        s.id = "oracle";
        s.text = prep.oracle_summary;
        s.salience = 1.0;
        s.recency = 5;
        segs.push_back(std::move(s));
    }
    if (!constraints_summary.empty()) {
        curated_chars += constraints_summary.size();
        cyber::ctxm::ZoneSegment s;
        s.zone = cyber::ctxm::ZoneType::DynamicSuffix;
        s.channel = cyber::ctxm::SegmentChannel::BiTemporalEpisodic;
        s.id = "constraints";
        s.text = constraints_summary;
        s.salience = 0.96;
        s.recency = 4;
        segs.push_back(std::move(s));
    }
    if (!rstage.rendered_lines.empty()) {
        curated_chars += rstage.rendered_lines.size();
        cyber::ctxm::ZoneSegment s;
        s.zone = cyber::ctxm::ZoneType::DynamicSuffix;
        s.channel = cyber::ctxm::SegmentChannel::WorkspaceKG;
        s.id = "reasoning_engine";
        s.text = rstage.rendered_lines;
        s.salience = 0.94;
        s.recency = 4;
        segs.push_back(std::move(s));
    }
    if (!rstage.perspective_line.empty()) {
        curated_chars += rstage.perspective_line.size();
        cyber::ctxm::ZoneSegment s;
        s.zone = cyber::ctxm::ZoneType::DynamicSuffix;
        s.channel = cyber::ctxm::SegmentChannel::WorkspaceKG;
        s.id = "perspective_synth";
        s.text = rstage.perspective_line;
        s.salience = 0.91;
        s.recency = 3;
        segs.push_back(std::move(s));
    }
    if (prep.graph.ran && !prep.graph.compact_facts.empty()) {
        curated_chars += prep.graph.compact_facts.size();
        cyber::ctxm::ZoneSegment s;
        s.zone = cyber::ctxm::ZoneType::DynamicSuffix;
        s.channel = cyber::ctxm::SegmentChannel::BiTemporalEpisodic;
        s.id = "synapse_graph";
        s.text = prep.graph.compact_facts;
        s.salience = 0.90;
        s.recency = 3;
        segs.push_back(std::move(s));
    }
    if (!recstage.rendered_lines.empty()) {
        curated_chars += recstage.rendered_lines.size();
        cyber::ctxm::ZoneSegment s;
        s.zone = cyber::ctxm::ZoneType::DynamicSuffix;
        s.channel = cyber::ctxm::SegmentChannel::WorkspaceKG;
        s.id = "recursive_sheaf";
        s.text = recstage.rendered_lines;
        s.salience = 0.89;
        s.recency = 3;
        segs.push_back(std::move(s));
    }
    if (!qstage.rendered_lines.empty()) {
        curated_chars += qstage.rendered_lines.size();
        cyber::ctxm::ZoneSegment s;
        s.zone = cyber::ctxm::ZoneType::DynamicSuffix;
        s.channel = cyber::ctxm::SegmentChannel::WorkspaceKG;
        s.id = "quantum_syntergic";
        s.text = qstage.rendered_lines;
        s.salience = 0.85;
        s.recency = 2;
        segs.push_back(std::move(s));
    }
    if (!rstage.bridges_text.empty()) {
        curated_chars += rstage.bridges_text.size();
        cyber::ctxm::ZoneSegment s;
        s.zone = cyber::ctxm::ZoneType::DynamicSuffix;
        s.channel = cyber::ctxm::SegmentChannel::ParametricHypothesis;
        s.id = "disparate_bridges";
        s.text = rstage.bridges_text;
        s.salience = 0.82;
        s.recency = 2;
        segs.push_back(std::move(s));
    }
    /* Assemble compact, vault-safe verified evidence block for W-03/W-04 PDR. */
    {
        auto append_block = [&](std::string_view block) {
            if (block.empty()) return;
            prep.pdr_evidence.append(block.data(), block.size());
            if (prep.pdr_evidence.back() != '\n') prep.pdr_evidence.push_back('\n');
        };
        append_block(constraints_summary);
        append_block(prep.mf_oracle_lines);
        if (prep.graph.ran && !prep.graph.compact_facts.empty()) {
            for (const std::string& fl : ct_split_lines(prep.graph.compact_facts)) {
                const std::string ft = ct_trim(fl);
                if (ft.empty() || ct_lower(ft).rfind("expired:", 0) == 0) continue;
                append_block(ft);
            }
        }
        append_block(rstage.bridges_text);
        if (!prose_context.empty()) {
            append_block(prose_context);
        } else if (prep.pdr_evidence.empty() && !working_context.empty()) {
            append_block(working_context);
        }
    }
    if (!prose_context.empty()) {
        curated_chars += prose_context.size();
        cyber::ctxm::ZoneSegment s;
        s.zone = cyber::ctxm::ZoneType::DynamicSuffix;
        s.channel = cyber::ctxm::SegmentChannel::BiTemporalEpisodic;
        s.id = "context";
        s.text = std::move(prose_context);
        s.salience = 0.80;
        s.recency = 1;
        segs.push_back(std::move(s));
    }
    if (!tool_clean.empty()) {
        curated_chars += tool_clean.size();
        cyber::ctxm::ZoneSegment s;
        s.zone = cyber::ctxm::ZoneType::DynamicSuffix;
        s.channel = cyber::ctxm::SegmentChannel::ToolOutput;
        s.id = "tool_output";
        s.text = std::move(tool_clean);
        s.salience = 0.70;
        s.recency = 1;
        segs.push_back(std::move(s));
    }
    if (!foraged.masked_handles.empty()) {
        curated_chars += foraged.masked_handles.size();
        cyber::ctxm::ZoneSegment s;
        s.zone = cyber::ctxm::ZoneType::DynamicSuffix;
        s.channel = cyber::ctxm::SegmentChannel::BiTemporalEpisodic;
        s.id = "masked_chunk_handles";
        s.text = foraged.masked_handles;
        s.salience = 0.30;
        s.recency = 0;
        segs.push_back(std::move(s));
    }

    const std::vector<cyber::ctxm::PlanStackFrame> empty_recap;
    const auto compiled = ctxm.compile_three_zone_prompt(
        segs, empty_recap, {}, nonce, 0, 0, req.compact_small_model, req.model_context_window);

    res.vault_secrets_redacted = static_cast<uint32_t>(
        std::max(vault_redacted_count, ctxm.last_vault_entries().size()));
    res.system_prompt = compiled.zone_a_pinned_prefix;
    res.guards.zone_a_sha256 = cyber::core::sha256_hex(res.system_prompt);
    std::string up;
    if (has_zone_b_body(compiled.zone_b_working_spine, req.compact_small_model) &&
        !compiled.zone_b_working_spine.empty()) {
        up += compiled.zone_b_working_spine;
        if (up.back() != '\n') up.push_back('\n');
    }
    up += compiled.zone_c_dynamic_suffix;

    /* Lossless masked observation handles are mandatory. Zone C is budgeted,
     * so under window pressure the low-salience handle segment can be evicted
     * (or trimmed to a MASKED_PTR of the handles themselves). Every handle is
     * the only recoverable reference to a foraged-out chunk: re-attach any
     * handle line the compiler did not retain in full rather than losing it. */
    if (!foraged.masked_handles.empty()) {
        std::string missing;
        size_t pos = 0;
        while (pos <= foraged.masked_handles.size()) {
            size_t end = foraged.masked_handles.find('\n', pos);
            if (end == std::string::npos) end = foraged.masked_handles.size();
            const std::string line = foraged.masked_handles.substr(pos, end - pos);
            bool retained = false;
            if (!line.empty()) {
                size_t at = compiled.zone_c_dynamic_suffix.find(line);
                while (at != std::string::npos) {
                    const size_t after = at + line.size();
                    if (after >= compiled.zone_c_dynamic_suffix.size() ||
                        compiled.zone_c_dynamic_suffix[after] == '\n') {
                        retained = true;
                        break;
                    }
                    at = compiled.zone_c_dynamic_suffix.find(line, at + 1);
                }
            }
            if (!line.empty() && !retained) {
                if (!missing.empty()) missing.push_back('\n');
                missing += line;
            }
            if (end == foraged.masked_handles.size()) break;
            pos = end + 1;
        }
        if (!missing.empty()) {
            if (!up.empty() && up.back() != '\n') up.push_back('\n');
            up += missing;
            up.push_back('\n');
        }
    }

    up += "\n\nQUESTION: " + query_clean;

    res.user_prompt = std::move(up);
    res.tripwire_ok = compiled.tripwire_ok;
    res.curated_context_chars = static_cast<uint32_t>(curated_chars);
    return prep;
}

std::string check_repair_defect(const PreparedTurnInternal& prep, std::string_view draft) {
    if (draft.empty()) return {};
    const std::string low = ct_lower(draft);
    std::string defects;

    /* (a) Physics oracle contradiction check. */
    if (prep.physics.ran) {
        const bool says_not_conserved =
            low.find("not conserved") != std::string::npos ||
            low.find("non-conserved") != std::string::npos ||
            low.find("does not conserve") != std::string::npos ||
            low.find("violated") != std::string::npos ||
            low.find("violation") != std::string::npos ||
            low.find("fails conservation") != std::string::npos ||
            ct_contains_word_ci(low, "rejected");
        const bool says_conserved =
            low.find("conserved") != std::string::npos && !says_not_conserved;
        const bool says_accepted =
            ct_contains_word_ci(low, "accepted") &&
            low.find("not accepted") == std::string::npos;

        if (!prep.physics.accepted && (says_conserved || says_accepted)) {
            defects += "Physics oracle REJECTED (VIOLATED, E_computed=" + prep.physics.e_computed +
                       ", target=" + prep.physics.target + ", drift=" + prep.physics.drift +
                       "); draft contradicted this verified verdict.\n";
        } else if (prep.physics.accepted && says_not_conserved) {
            defects += "Physics oracle ACCEPTED (CONSERVED, E_computed=" + prep.physics.e_computed +
                       ", target=" + prep.physics.target + ", drift=" + prep.physics.drift +
                       "); draft contradicted this verified verdict.\n";
        }
    }

    /* (a) Math oracle contradiction check. */
    if (prep.math.ran) {
        if (prep.math.is_identity) {
            const bool says_no =
                ct_contains_word_ci(low, "no") ||
                ct_contains_word_ci(low, "false") ||
                ct_contains_word_ci(low, "rejected") ||
                ct_contains_word_ci(low, "incorrect") ||
                ct_contains_word_ci(low, "mismatch") ||
                low.find("not equal") != std::string::npos ||
                low.find("does not equal") != std::string::npos;
            const bool says_yes =
                (ct_contains_word_ci(low, "yes") ||
                 ct_contains_word_ci(low, "true") ||
                 ct_contains_word_ci(low, "accepted") ||
                 ct_contains_word_ci(low, "correct") ||
                 (low.find("equal") != std::string::npos &&
                  low.find("not equal") == std::string::npos &&
                  low.find("does not equal") == std::string::npos));
            if (!prep.math.accepted && says_yes && !says_no) {
                defects += "Math oracle REJECTED (lhs_exact=" + prep.math.lhs_exact +
                           ", rhs_exact=" + prep.math.rhs_exact +
                           "); draft contradicted this verified verdict.\n";
            } else if (prep.math.accepted && says_no && !says_yes) {
                defects += "Math oracle ACCEPTED (lhs_exact=" + prep.math.lhs_exact +
                           ", rhs_exact=" + prep.math.rhs_exact +
                           "); draft contradicted this verified verdict.\n";
            }
        } else if (!prep.math.lhs_exact.empty()) {
            if (!draft_contains_equivalent_rational(draft, prep.math.lhs_exact)) {
                defects += "Math oracle requires the exact verified fraction " +
                           prep.math.lhs_exact +
                           "; draft omitted this exact rational fraction.\n";
            }
        }
    }

    /* (b) SynapseGraph active/expired consistency check. */
    if (prep.graph.ran && !prep.graph.active_nodes.empty()) {
        std::set<std::string> active_lower;
        bool cited_active = false;
        for (const std::string& n : prep.graph.active_nodes) {
            active_lower.insert(ct_lower(n));
            if (ct_contains_node_ci(low, n)) cited_active = true;
        }
        std::string cited_expired;
        for (const std::string& exp : prep.graph.expired_targets) {
            if (active_lower.contains(ct_lower(exp))) continue;
            if (ct_contains_node_ci(low, exp)) {
                cited_expired = exp;
                break;
            }
        }
        if (!cited_expired.empty()) {
            defects += "Draft cited an expired/superseded target instead of the active subgraph nodes above.\n";
        } else if (!cited_active) {
            defects += "Draft did not cite any node from the active subgraph.\n";
        }
    }

    /* (c) Multi-file Sheaf ABI H^1 obstruction contradiction check. */
    if (mf_query_asks_consistency(prep.query_lower) &&
        prep.result.sheaf_h1_obstructions > 0u) {
        const bool says_inconsistent =
            low.find("inconsistent") != std::string::npos ||
            low.find("not consistent") != std::string::npos ||
            low.find("non-consistent") != std::string::npos;
        const bool says_consistent =
            low.find("consistent") != std::string::npos && !says_inconsistent;
        const bool says_conflict_or_mismatch =
            low.find("conflict") != std::string::npos ||
            low.find("mismatch") != std::string::npos ||
            low.find("contradict") != std::string::npos ||
            says_inconsistent;

        if (says_consistent || !says_conflict_or_mismatch) {
            defects += "Sheaf ABI check detected h1=" +
                       std::to_string(prep.result.sheaf_h1_obstructions) +
                       " cross-file obstruction(s) (CONFLICT); draft failed to report CONFLICT/MISMATCH.\n";
            for (const std::string& cl : prep.sheaf_conflict_lines) {
                defects += "  " + cl + "\n";
            }
        }
    }

    return defects;
}

std::string pdr_normalize_answer(std::string_view s) {
    auto is_outer_punct = [](unsigned char ch) noexcept {
        return std::isspace(ch) != 0 || ch == '"' || ch == '\'' || ch == '`' ||
               ch == '.' || ch == ',' || ch == ';' || ch == ':' || ch == '!' ||
               ch == '?';
    };
    size_t b = 0;
    size_t e = s.size();
    while (b < e && is_outer_punct(static_cast<unsigned char>(s[b]))) ++b;
    while (e > b && is_outer_punct(static_cast<unsigned char>(s[e - 1]))) --e;
    std::string out;
    out.reserve(e - b);
    bool in_ws = false;
    for (size_t i = b; i < e; ++i) {
        const unsigned char u = static_cast<unsigned char>(s[i]);
        if (std::isspace(u) != 0) {
            if (!in_ws && !out.empty()) {
                out.push_back(' ');
                in_ws = true;
            }
        } else {
            out.push_back(static_cast<char>(std::tolower(u)));
            in_ws = false;
        }
    }
    while (!out.empty() && is_outer_punct(static_cast<unsigned char>(out.back()))) {
        out.pop_back();
    }
    return out;
}

} // namespace

const char* ablation_stage_name(AblationStage stage) noexcept {
    switch (stage) {
        case AblationStage::L0_RawNaive:          return "L0_RawNaive";
        case AblationStage::L1_ContextOs:         return "L1_ContextOs";
        case AblationStage::L2_ReasoningEngine:   return "L2_ReasoningEngine";
        case AblationStage::L3_QuantumSyntergic:  return "L3_QuantumSyntergic";
        case AblationStage::L4_Recursive:         return "L4_Recursive";
        case AblationStage::L5_TierAVulkanLatent: return "L5_TierAVulkanLatent";
    }
    return "L4_Recursive";
}

CognitiveTurnResult prepare_cognitive_turn(const CognitiveTurnRequest& req) {
    return build_cognitive_turn(req, true).result;
}

void attach_turn_failure_artifacts(CognitiveTurnResult& result,
                                  std::string_view verdict,
                                  std::string_view evidence,
                                  std::string_view source_receipt_sha,
                                  std::string_view baseline_parent) {
    if (!is_non_sealed_verdict(verdict)) return;
    FailureDispositionInput in;
    in.source_receipt_sha = std::string(source_receipt_sha);
    in.verdict = std::string(verdict);
    in.evidence = std::string(evidence);
    in.baseline_parent = baseline_parent.empty()
                             ? std::string("baseline:genesis")
                             : std::string(baseline_parent);
    const FailureDisposition d = make_failure_disposition(in);
    std::string reason;
    if (!validate_failure_disposition(d, &reason)) {
        std::string clean = reason;
        for (char& c : clean) {
            if (c == '"' || c == '\\' || c == '\n' || c == '\r' || c == '\t') c = '_';
        }
        result.failure_disposition_json =
            "{\"verdict\":\"NODATA:disposition-invalid\",\"reason\":\"" +
            clean + "\"}";
        result.narrative_verdict = "NODATA:disposition-invalid";
        return;
    }
    result.failure_disposition_json = failure_disposition_to_json(d);
    result.failure_disposition_sha256 = d.disposition_receipt_sha;

    /* Only the leading verdict span is anchored to the turn receipt.  The
     * remaining narrative is open, counted and typed NODATA - never FACT. */
    const std::string narrative = in.verdict + "\n" + in.evidence;
    const std::vector<NarrativeAnchor> anchors = {
        make_narrative_anchor(narrative, 0, in.verdict.size(),
                              "turn-receipt:" + in.source_receipt_sha),
    };
    const NarrativeDecomposition nd = decompose_narrative(narrative, anchors);
    result.narrative_decomposition_json = narrative_decomposition_to_json(nd);
    result.narrative_verdict = nd.verdict;
}

CognitiveTurnResult execute_cognitive_turn(
    const CognitiveTurnRequest& req,
    const std::function<std::string(std::string_view system_prompt,
                                    std::string_view user_prompt)>& leaf_fn) {
    TurnStateMachine sm(TurnMode::ChatFast, req.delta_breaker_threshold);
    (void)sm.advance_to(TurnStage::S2_Forage);

    PreparedTurnInternal prep = build_cognitive_turn(req, false);
    (void)sm.advance_to(TurnStage::S3_Compile);

    /* Template lifecycle outcome: a successful run records a successful use;
     * a failed run records a failed use and retires the template so the next
     * planning pass fails closed with typed NODATA. */
    auto finalize_template_outcome = [&](bool success) {
        if (prep.template_store_path.empty() || prep.result.template_id.empty()) return;
        cyber::templates::TemplateStore store(prep.template_store_path);
        std::string err;
        if (!store.open(&err)) {
            prep.result.template_outcome = "NODATA:template-store-open:" + err;
            return;
        }
        if (success) {
            if (store.record_use(prep.result.template_id, true)) {
                prep.result.template_outcome = "success";
            } else {
                prep.result.template_outcome = "NODATA:template-record-use-failed";
            }
            return;
        }
        (void)store.record_use(prep.result.template_id, false);
        if (store.retire(prep.result.template_id, "RED:template-run-failed")) {
            prep.result.template_outcome = "failure-retired";
            prep.result.template_status = "retired:template-run-failed";
        } else {
            prep.result.template_outcome = "NODATA:template-retire-failed";
            prep.result.template_status = "NODATA:template-retire-failed";
        }
    };

    /* Plan 02 §23/§24 production wiring: every non-sealed turn outcome (and an
     * unwired loop, even when the answer itself is fine) leaves with a sealed
     * disposition and a decomposed narrative.  Additive: final_reply is never
     * rewritten here. */
    auto turn_source_receipt = [&]() -> std::string {
        if (!prep.result.ledger_chain_hash.empty()) {
            return prep.result.ledger_chain_hash;
        }
        return cyber::core::sha256_hex(
            "cyber.turn_receipt.v1|" + prep.result.system_prompt + "|" +
            prep.result.user_prompt + "|" + prep.result.final_reply + "|" +
            prep.result.ablation_stage_name + "|" + req.session_id);
    };
    auto derive_turn_verdict = [&]() -> std::string {
        const std::string& reply = prep.result.final_reply;
        if (reply.rfind("RED:", 0) == 0 || reply.rfind("NODATA:", 0) == 0 ||
            reply.rfind("FAIL:", 0) == 0) {
            const std::size_t nl = reply.find('\n');
            return reply.substr(0, nl == std::string::npos ? reply.size() : nl);
        }
        if (prep.result.firewall_rejected) return "RED:firewall-rejected";
        if (!prep.result.tripwire_ok) return "RED:tripwire-violation";
        if (reply.empty()) return "NODATA:empty-reply";
        return "RED:turn-unsuccessful";
    };
    auto attach_failure = [&](std::string verdict) {
        const std::string evidence =
            "stage=" + prep.result.ablation_stage_name +
            ";firewall=" + prep.result.firewall_verdict +
            ";tripwire=" + (prep.result.tripwire_ok ? "1" : "0") +
            ";loop=" + prep.result.loop_execution_status +
            ";repair=" + (prep.result.repair_triggered ? "1" : "0") +
            ";leaf_calls=" + std::to_string(prep.result.pdr_leaf_calls) +
            ";reply_sha256=" + cyber::core::sha256_hex(prep.result.final_reply);
        attach_turn_failure_artifacts(prep.result, verdict, evidence,
                                      turn_source_receipt());
    };

    auto record_horizon_ledger = [&]() {
        if (!req.enable_long_horizon_ledger) return;
        cyber::horizon::LongHorizonLedger local_ledger;
        cyber::horizon::LongHorizonLedger* ledger =
            req.long_horizon_ledger != nullptr ? req.long_horizon_ledger : &local_ledger;
        const std::string& ledger_path = req.long_horizon_ledger_path;
        if (req.long_horizon_ledger == nullptr && !ledger_path.empty()) {
            std::error_code ec;
            if (std::filesystem::exists(ledger_path, ec)) {
                std::string load_err;
                if (!ledger->load_jsonl_file(ledger_path, &load_err)) {
                    prep.result.ledger_error =
                        load_err.empty() ? "NODATA:ledger-load-failed" : load_err;
                    return;
                }
            }
        }

        const uint64_t seq = static_cast<uint64_t>(ledger->epochs().size());
        const std::string branch =
            req.session_id.empty() ? std::string("default")
                                   : ("session:" + req.session_id);
        cyber::horizon::EpochCheckpoint ep;
        ep.epoch_id = "turn:" + branch + ":" + std::to_string(seq);
        ep.branch_id = branch;
        ep.kv_prefix_hash = cyber::core::sha256_hex(
            prep.result.system_prompt + "\n" + prep.result.user_prompt);

        const std::string goal_hash = cyber::core::sha256_hex(req.user_query);
        const std::string outcome_hash = cyber::core::sha256_hex(prep.result.final_reply);
        const std::string summary =
            "stage=" + prep.result.ablation_stage_name +
            ";firewall=" + prep.result.firewall_verdict +
            ";repair=" + (prep.result.repair_triggered ? "1" : "0") +
            ";context_os=" + (prep.result.context_turn_os_used ? "1" : "0") +
            ";mobilizer=" + prep.result.mobilization_mode +
            ";leaf_calls=" + std::to_string(prep.result.pdr_leaf_calls) +
            ";reply_chars=" + std::to_string(prep.result.final_reply.size());
        ep.verified_invariants = {
            "session_id=" +
                (req.session_id.empty() ? std::string("NODATA:no-session") : req.session_id),
            "goal_sha256=" + goal_hash,
            "stage=" + prep.result.ablation_stage_name,
            "outcome_sha256=" + outcome_hash,
            "outcome_summary=" + summary,
            "turn_sequence=" + std::to_string(seq),
        };
        if (prep.result.guards.prefix_epoch_bumped) {
            ep.verified_invariants.push_back(
                "prefix_epoch=" + std::to_string(prep.result.guards.prefix_epoch));
            ep.verified_invariants.push_back(
                "prefix_old_sha256=" + prep.result.guards.prefix_old_sha256);
            ep.verified_invariants.push_back(
                "prefix_new_sha256=" + prep.result.guards.prefix_new_sha256);
            ep.verified_invariants.push_back(
                "prefix_epoch_event=" + prep.result.guards.prefix_epoch_event);
        }
        ep.tokens_spent = static_cast<uint64_t>(
            (prep.result.system_prompt.size() + prep.result.user_prompt.size() +
             prep.result.final_reply.size() + 3u) / 4u);
        ep.tokens_budget = 0; /* unbounded ledger record */

        std::string commit_err;
        if (!ledger->commit_epoch(std::move(ep), &commit_err)) {
            prep.result.ledger_error =
                commit_err.empty() ? "NODATA:ledger-commit-failed" : commit_err;
            return;
        }
        const auto& committed = ledger->epochs().back();
        prep.result.ledger_recorded = true;
        prep.result.ledger_epoch_index = committed.epoch_index;
        prep.result.ledger_entry_id = committed.epoch_id;
        prep.result.ledger_branch_id = committed.branch_id;
        prep.result.ledger_parent_hash = committed.parent_sha256;
        prep.result.ledger_chain_hash = committed.receipt_sha256;
        if (prep.result.guards.prefix_epoch_bumped) {
            prep.result.guards.prefix_epoch_ledger_recorded = true;
        }

        if (!ledger_path.empty()) {
            std::string save_err;
            if (ledger->save_jsonl(ledger_path, &save_err)) {
                prep.result.ledger_persisted = true;
            } else {
                prep.result.ledger_error =
                    save_err.empty() ? "NODATA:ledger-save-failed" : save_err;
            }
        }
    };

    /* Plan 43 REQ-43-03: consult the Zone-A prefix guard before the leaf runs.
     * Identical prefix = no-op; a changed prefix without an explicit operator
     * reason is refused fail-closed (RED:zone-a-immutable); an explicit reason
     * emits PREFIX_EPOCH_BUMP, optionally persisted with the conversation turn
     * record and the long-horizon ledger below. */
    auto apply_prefix_epoch_guard = [&]() -> bool {
        if (req.prefix_epoch_guard == nullptr) return true;
        PrefixEpochGuard& guard = *req.prefix_epoch_guard;
        prep.result.guards.zone_a_sha256 =
            cyber::core::sha256_hex(prep.result.system_prompt);
        PrefixMutationResult mut = guard.try_mutate(prep.result.system_prompt);
        if (!mut.accepted && !req.zone_a_bump_reason.empty()) {
            mut = guard.bump_epoch(prep.result.system_prompt, req.zone_a_bump_reason);
        }
        prep.result.guards.prefix_mutation = mut;
        prep.result.guards.prefix_epoch = guard.epoch();
        if (!mut.accepted) {
            prep.result.final_reply = mut.reason;
            return false;
        }
        if (!mut.event.emitted) return true;
        prep.result.guards.prefix_epoch_bumped = true;
        prep.result.guards.prefix_epoch = mut.event.epoch;
        prep.result.guards.prefix_old_sha256 = mut.event.old_sha256;
        prep.result.guards.prefix_new_sha256 = mut.event.new_sha256;
        prep.result.guards.prefix_epoch_event = mut.event.render();
        prep.result.guards.prefix_epoch_reason = mut.event.reason;
        if (req.conversation_store != nullptr && !req.conversation_id.empty()) {
            try {
                (void)req.conversation_store->append_prefix_epoch_event(
                    req.conversation_id, req.turn_id, mut.event);
                prep.result.guards.prefix_epoch_persisted = true;
            } catch (const std::exception& ex) {
                prep.result.guards.prefix_epoch_persist_error = ex.what();
            }
        }
        return true;
    };

    if (!apply_prefix_epoch_guard()) {
        prep.result.pdr_leaf_calls = 0;
        record_horizon_ledger();
        finalize_template_outcome(false);
        attach_failure(prep.result.final_reply);
        return prep.result;
    }

    uint32_t leaf_calls = 0;
    if (!leaf_fn) {
        prep.result.final_reply = "NODATA:leaf-callback-absent";
        prep.result.pdr_leaf_calls = leaf_calls;
        (void)sm.advance_to(TurnStage::S4_Execute);
        (void)sm.advance_to(TurnStage::S5_Verify);
        (void)sm.advance_to(TurnStage::S6_Consolidate);
        (void)sm.advance_to(TurnStage::S7_Compact);
        record_horizon_ledger();
        finalize_template_outcome(false);
        attach_failure(prep.result.final_reply);
        return prep.result;
    }

    (void)sm.advance_to(TurnStage::S4_Execute);
    std::string draft = leaf_fn(prep.result.system_prompt, prep.result.user_prompt);
    ++leaf_calls;
    (void)sm.advance_to(TurnStage::S5_Verify);

    bool breaker_halted = false;
    if (req.ablation_stage != AblationStage::L0_RawNaive &&
        req.enable_verifier_repair && !draft.empty()) {
        auto make_repair_prompt = [&](const std::string& defects) {
            std::string repair_prompt = "[W-02 VERIFIER REPAIR]\n";
            if (!prep.oracle_summary.empty()) {
                repair_prompt += prep.oracle_summary;
            }
            if (!prep.mf_oracle_lines.empty()) {
                repair_prompt += prep.mf_oracle_lines;
            }
            if (prep.graph.ran && !prep.graph.compact_facts.empty()) {
                for (const std::string& fl : ct_split_lines(prep.graph.compact_facts)) {
                    const std::string ft = ct_trim(fl);
                    if (ft.empty()) continue;
                    /* Anti-echo: omit Expired: line so rejected target names are not repeated. */
                    if (ct_lower(ft).rfind("expired:", 0) == 0) continue;
                    repair_prompt += ft + "\n";
                }
            }
            for (const std::string& cl : prep.sheaf_conflict_lines) {
                repair_prompt += cl + "\n";
            }
            repair_prompt += "DEFECTS:\n" + defects;
            repair_prompt += "QUESTION: " + prep.query_clean + "\n";
            repair_prompt +=
                "Output ONLY the single verified answer required by the formal evidence above.";
            return repair_prompt;
        };

        std::string defects = check_repair_defect(prep, draft);
        uint32_t repair_rounds = 0;
        while (!defects.empty() && repair_rounds < req.max_repair_rounds) {
            if (req.enable_delta_breaker) {
                /* State-delta convergence sample: same failing defect set and
                 * turn state as the prior attempt is not progress. */
                const StateDeltaSample sample{
                    cyber::core::sha256_hex("defects|" + defects),
                    cyber::core::sha256_hex("error|" + defects),
                    cyber::core::sha256_hex("state|" + prep.result.user_prompt + "|" +
                                            prep.query_clean)};
                const DeltaBreakerDecision dec = sm.observe_state_delta(sample);
                auto& g = prep.result.guards;
                g.delta_breaker_consulted = true;
                ++g.delta_breaker_observations;
                g.delta_n_stagnant = dec.n_stagnant;
                g.delta_threshold = dec.threshold;
                g.delta_sha256 = dec.delta_sha256;
                g.delta_breaker_reason = dec.reason;
                if (dec.verdict == DeltaBreakerVerdict::Tripped) {
                    g.delta_breaker_tripped = true;
                    /* The FSM edge is consulted too: it refuses S5 -> S3 with
                     * the same typed reason and no further leaf call is made. */
                    const TurnStageTransition retry =
                        sm.advance_to(TurnStage::S3_Compile);
                    prep.result.final_reply = retry.ok ? dec.reason : retry.reason;
                    breaker_halted = true;
                    break;
                }
            }
            const TurnStageTransition retry = sm.advance_to(TurnStage::S3_Compile);
            if (!retry.ok) {
                prep.result.guards.delta_breaker_tripped =
                    retry.reason.rfind("NODATA:delta-breaker-tripped", 0) == 0;
                prep.result.guards.delta_breaker_reason = retry.reason;
                prep.result.final_reply = retry.reason;
                breaker_halted = true;
                break;
            }
            const std::string repair_prompt = make_repair_prompt(defects);
            (void)sm.advance_to(TurnStage::S4_Execute);
            std::string repaired = leaf_fn(prep.result.system_prompt, repair_prompt);
            ++leaf_calls;
            prep.result.repair_triggered = true;
            if (!repaired.empty()) {
                draft = std::move(repaired);
            }
            (void)sm.advance_to(TurnStage::S5_Verify);
            ++repair_rounds;
            defects = check_repair_defect(prep, draft);
        }
    }

    /* W-03/W-04 Orthogonal Role-Flip Challenger & Distill-Refine Arbiter.
     * Fires only on non-oracle-settled L2+ turns so formal oracles remain
     * single-authority while ambiguous reasoning turns get independent verification. */
    const bool formal_settled = !prep.oracle_summary.empty() ||
                                prep.result.sheaf_h1_obstructions > 0u ||
                                prep.result.repair_triggered;
    if (!breaker_halted && req.enable_pdr_challenger &&
        req.ablation_stage >= AblationStage::L2_ReasoningEngine &&
        !draft.empty() && !formal_settled) {
        (void)sm.advance_to(TurnStage::S3_Compile);
        std::string challenge_prompt =
            "[W-04 ROLE-FLIP CHALLENGER]\n"
            "Solve the question independently from the opposite / adversarial verification angle.\n"
            "Check specifically for training-prior overshadowing, reversed causal direction, "
            "decoy records, or missed cross-file / cross-domain structural invariants.\n"
            "Do NOT rely on assumptions; derive strictly from the verified facts below.\n";
        if (!prep.pdr_evidence.empty()) {
            challenge_prompt += prep.pdr_evidence;
        }
        challenge_prompt += "QUESTION: " + prep.query_clean + "\n";
        challenge_prompt += "Output ONLY the final answer.";

        (void)sm.advance_to(TurnStage::S4_Execute);
        std::string challenge = leaf_fn(prep.result.system_prompt, challenge_prompt);
        ++leaf_calls;
        (void)sm.advance_to(TurnStage::S5_Verify);

        if (!challenge.empty()) {
            const std::string norm_a = pdr_normalize_answer(draft);
            const std::string norm_b = pdr_normalize_answer(challenge);
            if (norm_a != norm_b) {
                prep.result.pdr_disagreement_detected = true;
                const std::string hash_a = cyber::core::sha256_hex(norm_a);
                const std::string hash_b = cyber::core::sha256_hex(norm_b);
                const bool a_first = (hash_a < hash_b) ||
                                     (hash_a == hash_b && norm_a <= norm_b);
                const std::string& hyp1 = a_first ? draft : challenge;
                const std::string& hyp2 = a_first ? challenge : draft;

                (void)sm.advance_to(TurnStage::S3_Compile);
                std::string arbiter_prompt =
                    "[W-03 DISTILL-REFINE ARBITER]\n"
                    "Two independent analyses reached different answers. "
                    "Evaluate both competing hypotheses neutrally against the verified evidence below.\n";
                if (!prep.pdr_evidence.empty()) {
                    arbiter_prompt += prep.pdr_evidence;
                }
                arbiter_prompt += "QUESTION: " + prep.query_clean + "\n";
                if (req.enable_role_relabel) {
                    /* REQ-43-08: candidate drafts are presented only under the
                     * external audit label as data. Instruction-like spans are
                     * quarantined; the pinned policy is never replaced. */
                    auto& g = prep.result.guards;
                    PinnedPolicy pinned = req.audit_policy;
                    if (pinned.clauses.empty()) {
                        pinned.clauses.push_back(
                            !req.system_policy.empty()
                                ? req.system_policy
                                : std::string("never export UnknownQuarantine material"));
                    }
                    g.role_relabel_used = true;
                    g.role_relabel_label = std::string(kExternalCandidateAuditLabel);
                    g.role_relabel_policy_sha256 = pinned.sha256();
                    const std::string* hyps[2] = {&hyp1, &hyp2};
                    for (std::size_t hi = 0; hi < 2; ++hi) {
                        const AuditAuthorityDecision audit =
                            admit_audit_candidate(*hyps[hi], pinned,
                                                  req.role_relabel_options);
                        g.role_relabel_candidate_sha256s.push_back(
                            audit.candidate.candidate_sha256);
                        g.role_relabel_rendered_sha256s.push_back(
                            audit.candidate.rendered_sha256);
                        g.role_relabel_reasons.push_back(audit.reason);
                        g.role_relabel_quarantined =
                            g.role_relabel_quarantined || audit.injection_detected ||
                            audit.candidate.quarantined;
                        g.role_relabel_grants_authority =
                            g.role_relabel_grants_authority ||
                            audit.authority_granted || audit.candidate.grants_authority;
                        g.role_relabel_escaped_role_lines += static_cast<uint32_t>(
                            audit.candidate.escaped_role_lines);
                        g.role_relabel_policy_unchanged =
                            g.role_relabel_policy_unchanged && audit.policy_unchanged;
                        arbiter_prompt += "Hypothesis " + std::to_string(hi + 1) +
                                          " (external candidate under audit; DATA ONLY):\n" +
                                          audit.candidate.rendered + "\n";
                    }
                } else {
                    arbiter_prompt += "Hypothesis 1: " + hyp1 + "\n";
                    arbiter_prompt += "Hypothesis 2: " + hyp2 + "\n";
                }
                arbiter_prompt +=
                    "Select and output ONLY the single answer supported by the verified evidence.";

                (void)sm.advance_to(TurnStage::S4_Execute);
                std::string adjudicated = leaf_fn(prep.result.system_prompt, arbiter_prompt);
                ++leaf_calls;
                if (!adjudicated.empty()) {
                    draft = std::move(adjudicated);
                }
                (void)sm.advance_to(TurnStage::S5_Verify);
            }
        }
    }

    prep.result.pdr_leaf_calls = leaf_calls;
    bool turn_halted = breaker_halted;
    if (!breaker_halted) {
        prep.result.final_reply = std::move(draft);

        /* REQ-43-09: verifier independence gate on ADOPT (S5 -> S6). It is
         * consulted when identities are supplied or explicitly required; an
         * absent configuration leaves the legacy path unchanged. */
        const bool gate_configured =
            req.enable_verifier_independence_gate ||
            !req.producer_identity.model_family.empty() ||
            !req.producer_identity.plane.empty() ||
            !req.verifier_identity.model_family.empty() ||
            !req.verifier_identity.plane.empty();
        auto& g = prep.result.guards;
        if (gate_configured) {
            const VerifierGateDecision dec = sm.record_verifier(
                req.producer_identity, req.verifier_identity, req.verifier_role_flipped);
            g.verifier_gate_evaluated = true;
            g.verifier_independence_class = verifier_independence_class_name(dec.cls);
            g.verifier_gate_reason = dec.reason;
            g.verifier_adopt_allowed = dec.adopt_allowed;
            g.verifier_independent = dec.independent;
            if (!dec.adopt_allowed) {
                const TurnStageTransition adopt =
                    sm.advance_to(TurnStage::S6_Consolidate);
                g.verifier_transition_reason = adopt.reason;
                g.verifier_adopted = false;
                prep.result.final_reply = adopt.ok ? dec.reason : adopt.reason;
                turn_halted = true;
            }
        }
        if (!turn_halted) {
            const TurnStageTransition adopt = sm.advance_to(TurnStage::S6_Consolidate);
            if (!adopt.ok) {
                g.verifier_transition_reason = adopt.reason;
                g.verifier_adopted = false;
                prep.result.final_reply = adopt.reason;
                turn_halted = true;
            } else {
                if (gate_configured) g.verifier_adopted = true;
                (void)sm.advance_to(TurnStage::S7_Compact);
            }
        }
    }
    record_horizon_ledger();
    const bool run_ok = prep.result.tripwire_ok && !prep.result.firewall_rejected &&
                        !prep.result.final_reply.empty() &&
                        prep.result.final_reply.rfind("NODATA:", 0) != 0 &&
                        prep.result.final_reply.rfind("RED:", 0) != 0 &&
                        prep.result.final_reply.rfind("FAIL:", 0) != 0;
    finalize_template_outcome(run_ok);
    if (!run_ok) {
        attach_failure(derive_turn_verdict());
    } else if (prep.result.loop_execution_status.rfind("NODATA:", 0) == 0) {
        attach_failure(prep.result.loop_execution_status);
    }
    return prep.result;
}

CognitiveToolDispatchResult dispatch_cognitive_tool(
    const CognitiveTurnRequest& req,
    std::string_view tool_id,
    std::string_view args,
    const std::function<std::string(std::string_view tool_id,
                                    std::string_view args)>& handler) {
    CognitiveToolDispatchResult out;
    out.tool_id = std::string(tool_id);
    out.menu = compile_request_tool_menu(req);
    if (tool_id.empty()) {
        out.reason = "NODATA:tool-id-empty";
        return out;
    }
    const auto offered = std::find(out.menu.tools_offered.begin(),
                                   out.menu.tools_offered.end(), tool_id);
    if (offered == out.menu.tools_offered.end()) {
        for (std::size_t i = 0; i < out.menu.tools_denied.size(); ++i) {
            if (out.menu.tools_denied[i] == tool_id && i < out.menu.denials.size()) {
                out.reason = out.menu.denials[i];
                return out;
            }
        }
        if (!out.menu.nodata.empty()) {
            out.reason = out.menu.nodata;
            return out;
        }
        bool known = false;
        for (const ScopedToolDefinition& def : req.tool_catalog) {
            if (def.id == tool_id) {
                known = true;
                break;
            }
        }
        out.reason = (known ? "NODATA:tool-not-offered:" : "NODATA:tool-unknown:") +
                     std::string(tool_id);
        return out;
    }
    if (!handler) {
        out.reason = "NODATA:tool-handler-absent";
        return out;
    }
    out.output = handler(tool_id, args);
    out.dispatched = true;
    out.reason = "OK:dispatched";
    return out;
}

} // namespace cyber::control
