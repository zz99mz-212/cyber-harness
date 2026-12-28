#include "cyber/control.hpp"

#include "cyber/admission.hpp"

#include <algorithm>
#include <array>
#include <queue>
#include <sstream>
#include <unordered_set>

namespace cyber::control {

/* Forward declaration: defined with the transition helpers below. */
static TransitionResult make_reject(CpnTransition tr, CpnPlace from, std::string reason);

/* Plan 02 §9 admission state shared by every copy of one FSM. The frontier is
 * the single admission boundary; the journal (when attached) makes it durable
 * at phase boundaries. */
struct CpnFsm::AdmissionState {
    std::shared_ptr<cyber::admission::AdmissionHeads>   heads;
    std::shared_ptr<cyber::admission::AdmissionJournal> journal;
    bool                                               enabled = true;
    /* Set once attach_admission_journal() has been attempted: from then on a
     * missing journal is a typed refusal, never a silent in-memory admit. */
    bool                                               journal_required = false;
    std::string                                        journal_error;
};

CpnFsm::CpnFsm(CpnPlace initial)
    : admission_state_(std::make_shared<AdmissionState>()), place_(initial) {
    admission_state_->heads = std::make_shared<cyber::admission::AdmissionHeads>();
    /* The FSM's own engine identities are the default issuers of the auto
     * ticket. Any other issuer must be explicitly authorized by policy. */
    admission_state_->heads->authorized_issuers.insert("cpn.engine_a");
    admission_state_->heads->authorized_issuers.insert("cpn.engine_b");
}

void CpnFsm::enable_admission(bool enabled) noexcept {
    admission_state_->enabled = enabled;
}

bool CpnFsm::admission_enabled() const noexcept { return admission_state_->enabled; }

std::shared_ptr<cyber::admission::AdmissionHeads> CpnFsm::admission_heads() const noexcept {
    return admission_state_->heads;
}

void CpnFsm::attach_admission_heads(
    std::shared_ptr<cyber::admission::AdmissionHeads> heads) {
    if (!heads) {
        admission_state_->heads = std::make_shared<cyber::admission::AdmissionHeads>();
    } else {
        admission_state_->heads = std::move(heads);
    }
    admission_state_->heads->authorized_issuers.insert("cpn.engine_a");
    admission_state_->heads->authorized_issuers.insert("cpn.engine_b");
}

bool CpnFsm::attach_admission_journal(const std::string& db_path, std::string* err) {
    admission_state_->journal_required = true;
    const auto fail = [&](const std::string& why) {
        /* Fail closed: a failed re-attach must not leave a previous journal
         * live behind a typed error. */
        admission_state_->journal.reset();
        admission_state_->journal_error = why;
        if (err) *err = why;
        return false;
    };
    auto journal = std::make_shared<cyber::admission::AdmissionJournal>(db_path);
    std::string local;
    if (!journal->open(&local)) return fail(local);
    if (!journal->load_frontier(*admission_state_->heads, &local)) return fail(local);
    /* A persisted frontier with no receipt to explain it is not trustworthy:
     * refuse rather than adopt unsigned state. Fresh journals have neither. */
    if (!admission_state_->heads->seen.empty() && journal->receipt_count() == 0) {
        return fail("NODATA:admission-frontier-unreceipted");
    }
    admission_state_->heads->authorized_issuers.insert("cpn.engine_a");
    admission_state_->heads->authorized_issuers.insert("cpn.engine_b");
    /* The auto ticket must never reuse an already-admitted sequence. */
    const auto auto_it = admission_state_->heads->max_seq.find("cpn.engine_b");
    if (auto_it != admission_state_->heads->max_seq.end() &&
        admission_state_->heads->next_auto_seq <= auto_it->second) {
        admission_state_->heads->next_auto_seq = auto_it->second + 1;
    }
    admission_state_->journal = std::move(journal);
    admission_state_->journal_error.clear();
    return true;
}

bool CpnFsm::admission_journal_attached() const noexcept {
    return admission_state_->journal != nullptr;
}

std::string CpnFsm::admission_journal_error() const noexcept {
    return admission_state_->journal_error;
}

std::optional<TransitionResult> CpnFsm::admission_gate(CpnTransition transition,
                                                       uint8_t kind,
                                                       std::string_view issuer_id,
                                                       uint64_t issuer_seq,
                                                       uint64_t target_tick,
                                                       uint64_t topology_epoch,
                                                       uint64_t cooldown_deadline_ns,
                                                       std::string_view session_id,
                                                       std::string_view content_id) {
    if (!admission_state_->enabled) {
        last_admission_receipt_sha256_.clear();
        return std::nullopt;
    }
    if (admission_state_->journal_required && !admission_state_->journal) {
        last_admission_receipt_sha256_.clear();
        TransitionResult r = make_reject(
            transition, place_,
            "NODATA:admission-journal-unavailable:" + admission_state_->journal_error);
        return r;
    }

    const cyber::admission::AdmissionHeads& heads = *admission_state_->heads;
    cyber::admission::AdmissionRequest req;
    req.session_id          = std::string(session_id);
    req.kind                = kind;
    req.ruleset_id          = "plan02.cpn.v1";
    req.content_id          = std::string(content_id);
    req.topology_epoch      = topology_epoch != 0 ? topology_epoch : heads.topology_epoch;
    req.cooldown_deadline_ns = cooldown_deadline_ns;
    if (issuer_id.empty()) {
        req.issuer_id  = "cpn.engine_b";
        req.issuer_seq = heads.next_auto_seq == 0 ? 1 : heads.next_auto_seq;
        req.target_tick = heads.current_tick;
    } else {
        req.issuer_id  = std::string(issuer_id);
        req.issuer_seq = issuer_seq;
        req.target_tick = target_tick != 0 ? target_tick : heads.current_tick;
    }
    /* The authority the decision is made under is sealed into the durable
     * receipt, so a decision is attributable to an exact policy set. */
    const std::string authority =
        cyber::admission::admission_authority_digest(heads, req.ruleset_id);

    /* Admit into a copy, persist the post-state + receipt, then commit. A
     * persistence failure must not leave memory ahead of the durable
     * frontier, and a decision without its durable receipt is refused. */
    cyber::admission::AdmissionHeads next = heads;
    const std::string before = cyber::admission::admission_frontier_digest(heads);
    cyber::admission::AdmitResult result = cyber::admission::admit(next, req);
    if (!result.admitted) {
        const bool nodata = result.reject == cyber::admission::AdmissionReject::Malformed ||
                            result.reject == cyber::admission::AdmissionReject::FrontierFull;
        TransitionResult r = make_reject(
            transition, place_,
            std::string(nodata ? "NODATA:ADMIT:" : "RED:ADMIT:") +
                cyber::admission::admission_reject_name(result.reject) + ":" +
                result.detail);
        r.admission_reject = static_cast<uint16_t>(result.reject);
        const cyber::admission::AdmissionReceipt receipt =
            cyber::admission::make_admission_receipt(req, result, before, before);
        r.admission_receipt_sha256 = receipt.receipt_sha256;
        last_admission_receipt_sha256_ = receipt.receipt_sha256;
        if (admission_state_->journal) {
            std::string err;
            /* A refused command is still a decision: persist its receipt so
             * "denied" is evidence, not memory. */
            if (!admission_state_->journal->append_receipt(receipt, authority,
                                                          /*sign_record=*/true, &err)) {
                r.reject_reason =
                    "NODATA:admission-receipt-persist-failed:" + err + ":" + r.reject_reason;
            }
        }
        return r;
    }

    if (issuer_id.empty()) {
        next.next_auto_seq = req.issuer_seq + 1;
    } else if (issuer_seq >= next.next_auto_seq) {
        next.next_auto_seq = issuer_seq + 1;
    }
    const std::string after = cyber::admission::admission_frontier_digest(next);
    const cyber::admission::AdmissionReceipt receipt =
        cyber::admission::make_admission_receipt(req, result, before, after);
    if (admission_state_->journal) {
        std::string err;
        if (!admission_state_->journal->save_checkpoint(next, receipt, authority,
                                                       /*sign_record=*/true, &err)) {
            TransitionResult r = make_reject(
                transition, place_,
                "NODATA:admission-checkpoint-persist-failed:" + err);
            r.admission_reject = static_cast<uint16_t>(result.reject);
            return r;
        }
    }
    *admission_state_->heads = std::move(next);
    last_admission_receipt_sha256_ = receipt.receipt_sha256;
    return std::nullopt;
}

EngineId owner_engine(Phase phase) noexcept {
    switch (phase) {
        case Phase::P4_SYNTH:
        case Phase::P5_VERIFY:
            return EngineId::ENGINE_B;
        case Phase::P0_RECON:
        case Phase::P1_RESEARCH:
        case Phase::P2_ADV_SPEC:
        case Phase::P3_PLAN:
        case Phase::P6_SEAL_EVOLVE:
            return EngineId::ENGINE_A;
    }
    return EngineId::ENGINE_A;
}

bool is_exploration_phase(Phase phase) noexcept {
    return phase == Phase::P0_RECON ||
           phase == Phase::P1_RESEARCH ||
           phase == Phase::P2_ADV_SPEC ||
           phase == Phase::P3_PLAN;
}

std::string_view phase_name(Phase phase) noexcept {
    switch (phase) {
        case Phase::P0_RECON:       return "P0_RECON";
        case Phase::P1_RESEARCH:    return "P1_RESEARCH";
        case Phase::P2_ADV_SPEC:    return "P2_ADV_SPEC";
        case Phase::P3_PLAN:        return "P3_PLAN";
        case Phase::P4_SYNTH:       return "P4_SYNTH";
        case Phase::P5_VERIFY:      return "P5_VERIFY";
        case Phase::P6_SEAL_EVOLVE: return "P6_SEAL_EVOLVE";
    }
    return "UNKNOWN";
}

std::string_view place_name(CpnPlace place) noexcept {
    switch (place) {
        case CpnPlace::BOOT:        return "BOOT";
        case CpnPlace::P1_RESEARCH: return "P1_RESEARCH";
        case CpnPlace::P2_ADV_SPEC: return "P2_ADV_SPEC";
        case CpnPlace::P3_PLAN:     return "P3_PLAN";
        case CpnPlace::READY_QUEUE: return "READY_QUEUE";
        case CpnPlace::VERIFYING_Q: return "VERIFYING_Q";
        case CpnPlace::SEAL_Q:      return "SEAL_Q";
        case CpnPlace::REPAIR_Q:    return "REPAIR_Q";
        case CpnPlace::ESCALATE_A:  return "ESCALATE_A";
        case CpnPlace::SEALED:      return "SEALED";
        case CpnPlace::STOPPED:     return "STOPPED";
    }
    return "UNKNOWN";
}

std::string_view transition_name(CpnTransition tr) noexcept {
    switch (tr) {
        case CpnTransition::T0_RECON:       return "T0_RECON";
        case CpnTransition::T1_RESEARCH:    return "T1_RESEARCH";
        case CpnTransition::T2_SPEC:        return "T2_SPEC";
        case CpnTransition::T3_PLAN:        return "T3_PLAN";
        case CpnTransition::T4_CLAIM_SYNTH: return "T4_CLAIM_SYNTH";
        case CpnTransition::T5_VERIFY:      return "T5_VERIFY";
        case CpnTransition::T6_SEAL_EVOLVE: return "T6_SEAL_EVOLVE";
    }
    return "UNKNOWN";
}

std::string_view stage_name(WorkOrderStage stage) noexcept {
    switch (stage) {
        case WorkOrderStage::W0_CONTRACT:  return "W0_CONTRACT";
        case WorkOrderStage::W1_IMPL:      return "W1_IMPL";
        case WorkOrderStage::W2_WIRE:      return "W2_WIRE";
        case WorkOrderStage::W3_TEST_MUT:  return "W3_TEST_MUT";
        case WorkOrderStage::W4_REVIEW:    return "W4_REVIEW";
        case WorkOrderStage::W5_TELEMETRY: return "W5_TELEMETRY";
    }
    return "UNKNOWN";
}

KahnResult kahn_topo_sort(const std::vector<WorkOrderNode>& nodes) {
    KahnResult res;
    if (nodes.empty()) {
        res.acyclic = false;
        res.error = "EMPTY_DAG";
        return res;
    }

    std::unordered_map<std::string, size_t> id_to_idx;
    id_to_idx.reserve(nodes.size());
    for (size_t i = 0; i < nodes.size(); ++i) {
        if (nodes[i].id.empty()) {
            res.acyclic = false;
            res.error = "EMPTY_NODE_ID";
            return res;
        }
        if (!id_to_idx.emplace(nodes[i].id, i).second) {
            res.acyclic = false;
            res.error = "DUPLICATE_NODE_ID:" + nodes[i].id;
            return res;
        }
    }

    std::vector<std::vector<size_t>> adj(nodes.size());
    std::vector<size_t> indegree(nodes.size(), 0);

    for (size_t i = 0; i < nodes.size(); ++i) {
        for (const auto& dep : nodes[i].depends_on) {
            auto it = id_to_idx.find(dep);
            if (it == id_to_idx.end()) {
                res.acyclic = false;
                res.error = "UNKNOWN_DEPENDENCY:" + dep;
                return res;
            }
            adj[it->second].push_back(i);
            ++indegree[i];
        }
    }

    /* Deterministic min-heap by node index */
    std::priority_queue<size_t, std::vector<size_t>, std::greater<size_t>> ready;
    for (size_t i = 0; i < nodes.size(); ++i) {
        if (indegree[i] == 0) {
            ready.push(i);
        }
    }

    res.order.reserve(nodes.size());
    while (!ready.empty()) {
        size_t u = ready.top();
        ready.pop();
        res.order.push_back(nodes[u].id);
        for (size_t v : adj[u]) {
            if (--indegree[v] == 0) {
                ready.push(v);
            }
        }
    }

    if (res.order.size() != nodes.size()) {
        res.acyclic = false;
        res.order.clear();
        res.error = "CYCLE_DETECTED";
        return res;
    }

    res.acyclic = true;
    return res;
}

std::vector<WorkOrderNode> fan_out_macro_plan(std::string_view plan_id,
                                              std::string_view file_path,
                                              std::string_view symbol_usr) {
    constexpr std::array<WorkOrderStage, 6> kStages = {
        WorkOrderStage::W0_CONTRACT,
        WorkOrderStage::W1_IMPL,
        WorkOrderStage::W2_WIRE,
        WorkOrderStage::W3_TEST_MUT,
        WorkOrderStage::W4_REVIEW,
        WorkOrderStage::W5_TELEMETRY
    };

    std::vector<WorkOrderNode> nodes;
    nodes.reserve(kStages.size());

    for (size_t i = 0; i < kStages.size(); ++i) {
        WorkOrderNode node;
        node.stage = kStages[i];
        node.id = std::string(plan_id) + "::" + std::string(stage_name(kStages[i]));
        if (i > 0) {
            node.depends_on.push_back(nodes[i - 1].id);
        }
        std::string key_material = "P3|" + std::string(stage_name(kStages[i])) + "|" +
                                   std::string(file_path) + "|" + std::string(symbol_usr);
        node.dedup_key = cyber::core::sha256_hex(key_material);
        nodes.push_back(std::move(node));
    }

    return nodes;
}

static TransitionResult make_reject(CpnTransition tr, CpnPlace from, std::string reason) {
    TransitionResult r;
    r.fired = false;
    r.transition = tr;
    r.from_place = from;
    r.to_place = from;
    r.reject_reason = std::move(reason);
    return r;
}

static TransitionResult make_accept(CpnTransition tr,
                                    CpnPlace from,
                                    CpnPlace to,
                                    std::string receipt_type,
                                    std::string_view receipt_payload) {
    TransitionResult r;
    r.fired = true;
    r.transition = tr;
    r.from_place = from;
    r.to_place = to;
    r.receipt_type = std::move(receipt_type);
    r.receipt_sha256 = cyber::core::sha256_hex(receipt_payload);
    return r;
}

TransitionResult CpnFsm::fire_t0_recon(const T0ReconInput& in) {
    if (place_ != CpnPlace::BOOT && place_ != CpnPlace::SEALED) {
        return make_reject(CpnTransition::T0_RECON, place_, "INVALID_SOURCE_PLACE");
    }
    if (!in.build_green || !in.tests_green) {
        return make_reject(CpnTransition::T0_RECON, place_, "BASELINE_NOT_GREEN");
    }
    if (in.stale_leases != 0) {
        return make_reject(CpnTransition::T0_RECON, place_, "STALE_LEASES_PRESENT");
    }
    if (!in.pcsr_synced || !in.hw_probed) {
        return make_reject(CpnTransition::T0_RECON, place_, "RECON_INCOMPLETE");
    }
    if (in.head_sha.empty()) {
        return make_reject(CpnTransition::T0_RECON, place_, "EMPTY_HEAD_SHA");
    }

    CpnPlace prev = place_;
    place_ = CpnPlace::P1_RESEARCH;
    return make_accept(CpnTransition::T0_RECON, prev, place_, "P0_RECON_RECEIPT",
                       "T0_RECON|" + in.head_sha);
}

TransitionResult CpnFsm::fire_t1_research(const T1ResearchInput& in) {
    if (place_ != CpnPlace::P1_RESEARCH) {
        return make_reject(CpnTransition::T1_RESEARCH, place_, "INVALID_SOURCE_PLACE");
    }
    if (!in.cognitive_packet_non_empty || in.cited_sources == 0) {
        return make_reject(CpnTransition::T1_RESEARCH, place_, "EMPTY_OR_UNCITED_DOSSIER");
    }
    if (in.toy_fixtures != 0) {
        return make_reject(CpnTransition::T1_RESEARCH, place_, "TOY_FIXTURES_FORBIDDEN");
    }

    CpnPlace prev = place_;
    place_ = CpnPlace::P2_ADV_SPEC;
    return make_accept(CpnTransition::T1_RESEARCH, prev, place_, "P1_RESEARCH_DOSSIER",
                       "T1_RESEARCH|" + std::to_string(in.cited_sources));
}

TransitionResult CpnFsm::fire_t2_spec(const T2SpecInput& in) {
    if (place_ != CpnPlace::P2_ADV_SPEC) {
        return make_reject(CpnTransition::T2_SPEC, place_, "INVALID_SOURCE_PLACE");
    }
    if (!in.has_mechanism || !in.has_matched_control || !in.has_mde || !in.has_numeric_kill_line) {
        return make_reject(CpnTransition::T2_SPEC, place_, "INCOMPLETE_EXPERIMENTAL_BET");
    }
    if (!in.z3_property_bound || !in.protected_oracles_locked) {
        return make_reject(CpnTransition::T2_SPEC, place_, "UNBOUND_SPEC_OR_UNLOCKED_ORACLES");
    }

    CpnPlace prev = place_;
    place_ = CpnPlace::P3_PLAN;
    return make_accept(CpnTransition::T2_SPEC, prev, place_, "P2_SPEC_CONTRACT",
                       "T2_SPEC|LOCKED");
}

TransitionResult CpnFsm::fire_t3_plan(const T3PlanInput& in) {
    if (place_ != CpnPlace::P3_PLAN) {
        return make_reject(CpnTransition::T3_PLAN, place_, "INVALID_SOURCE_PLACE");
    }
    if (!in.mit_8layer_v49_pass) {
        return make_reject(CpnTransition::T3_PLAN, place_, "MIT_8LAYER_V49_FAILED");
    }

    KahnResult kahn = kahn_topo_sort(in.dag_nodes);
    if (!kahn.acyclic) {
        return make_reject(CpnTransition::T3_PLAN, place_, "DAG_INVALID:" + kahn.error);
    }

    /* Require full W0..W5 fan-out and unique dedup_keys */
    uint8_t stage_mask = 0;
    std::unordered_set<std::string> dedup_keys;
    std::ostringstream manifest_material;
    for (const auto& n : in.dag_nodes) {
        stage_mask |= static_cast<uint8_t>(1u << static_cast<uint8_t>(n.stage));
        if (n.dedup_key.empty() || !dedup_keys.insert(n.dedup_key).second) {
            return make_reject(CpnTransition::T3_PLAN, place_, "DUPLICATE_OR_EMPTY_DEDUP_KEY");
        }
        manifest_material << n.id << ":" << n.dedup_key << ";";
    }
    if (stage_mask != 0x3Fu) {
        return make_reject(CpnTransition::T3_PLAN, place_, "INCOMPLETE_W0_W5_FANOUT");
    }

    CpnPlace prev = place_;
    place_ = CpnPlace::READY_QUEUE;
    return make_accept(CpnTransition::T3_PLAN, prev, place_, "P3_DAG_MANIFEST",
                       manifest_material.str());
}

TransitionResult CpnFsm::fire_t4_claim_synth(const T4ClaimSynthInput& in) {
    if (place_ != CpnPlace::READY_QUEUE && place_ != CpnPlace::REPAIR_Q) {
        return make_reject(CpnTransition::T4_CLAIM_SYNTH, place_, "INVALID_SOURCE_PLACE");
    }
    if (in.wip_cap == 0 || in.active_slots >= in.wip_cap) {
        return make_reject(CpnTransition::T4_CLAIM_SYNTH, place_, "WIP_CAP_EXCEEDED");
    }
    if (!in.mvcc_lease_acquired) {
        return make_reject(CpnTransition::T4_CLAIM_SYNTH, place_, "MVCC_LEASE_MISSING");
    }
    if (in.hns_session_id.size() < 5 || in.hns_session_id.substr(0, 4) != "hns_") {
        return make_reject(CpnTransition::T4_CLAIM_SYNTH, place_, "INVALID_HNS_SESSION");
    }
    if (!in.ast_hole_splice_valid) {
        return make_reject(CpnTransition::T4_CLAIM_SYNTH, place_, "INVALID_AST_HOLE_SPLICE");
    }
    /* Plan 02 §9: the command must be admitted exactly once before it fires.
     * Runs after every other guard so a guard failure never consumes the
     * command's sequence. */
    if (auto refusal = admission_gate(
            CpnTransition::T4_CLAIM_SYNTH,
            static_cast<uint8_t>(cyber::admission::CommandKind::PhaseTransition),
            in.issuer_id, in.issuer_seq, in.target_tick, in.topology_epoch,
            in.cooldown_deadline_ns, in.hns_session_id, in.hns_session_id)) {
        return *refusal;
    }

    CpnPlace prev = place_;
    place_ = CpnPlace::VERIFYING_Q;
    TransitionResult result =
        make_accept(CpnTransition::T4_CLAIM_SYNTH, prev, place_, "P4_PATCH_CANDIDATE",
                    "T4|" + in.hns_session_id);
    result.admission_receipt_sha256 = last_admission_receipt_sha256_;
    return result;
}

TransitionResult CpnFsm::fire_t5_verify(const T5VerifyInput& in) {
    if (place_ != CpnPlace::VERIFYING_Q) {
        return make_reject(CpnTransition::T5_VERIFY, place_, "INVALID_SOURCE_PLACE");
    }
    /* Hard anti-self-grading guard: producer_plane != judge_plane */
    if (in.producer_plane.empty() || in.judge_plane.empty() ||
        in.producer_plane == in.judge_plane) {
        return make_reject(CpnTransition::T5_VERIFY, place_, "RED:SELF_GRADING");
    }
    /* Plan 02 §9: one admission per verify command, before the seal/repair/
     * escalate branch (all three are fired transitions). */
    if (auto refusal = admission_gate(
            CpnTransition::T5_VERIFY,
            static_cast<uint8_t>(cyber::admission::CommandKind::PhaseTransition),
            in.issuer_id, in.issuer_seq, in.target_tick, in.topology_epoch,
            in.cooldown_deadline_ns, in.task_id, in.task_id)) {
        return *refusal;
    }

    const bool all_gates_ok =
        in.sandbox_ok &&
        in.werror_sanitizers_green &&
        (in.mull_mutation_kill_rate >= 0.85) &&
        in.z3_pmu_roofline_pass &&
        (in.crit_high_sabotage_count == 0);

    CpnPlace prev = place_;

    if (all_gates_ok) {
        place_ = CpnPlace::SEAL_Q;
        TransitionResult res =
            make_accept(CpnTransition::T5_VERIFY, prev, place_, "P5_VERIFY_RECEIPT",
                        "T5_SEAL_Q|" + in.task_id + "|" + in.producer_plane + "!=" +
                            in.judge_plane);
        res.admission_receipt_sha256 = last_admission_receipt_sha256_;
        return res;
    }

    /* Structural failure escalation to Engine A after >=2 failures */
    if (in.structural_failures >= 2) {
        place_ = CpnPlace::ESCALATE_A;
        TransitionResult res = make_accept(CpnTransition::T5_VERIFY, prev, place_, "P5_ESCALATION_RECEIPT",
                                           "T5_ESCALATE|" + in.task_id + "|" + in.root_cause_class);
        EscalationTicket ticket;
        ticket.task_id = in.task_id;
        ticket.root_cause_class = in.root_cause_class.empty() ? "STRUCTURAL_FAILURE" : in.root_cause_class;
        ticket.blocking_cids = in.blocking_cids;
        ticket.trace_sha = in.trace_sha.empty() ? cyber::core::sha256_hex(in.task_id) : in.trace_sha;
        ticket.structural_failures = in.structural_failures;
        ticket.target_place = in.escalate_to_plan ? CpnPlace::P3_PLAN : CpnPlace::P1_RESEARCH;
        res.escalation = std::move(ticket);
        res.admission_receipt_sha256 = last_admission_receipt_sha256_;
        return res;
    }

    /* First failure or mutation below bar -> REPAIR_Q */
    std::string reason = "VERIFY_FAILED";
    if (in.mull_mutation_kill_rate < 0.85) {
        reason = "RED:MUTATION_BELOW_85PCT";
    } else if (!in.sandbox_ok) {
        reason = "RED:SANDBOX_FAILED";
    } else if (!in.werror_sanitizers_green) {
        reason = "RED:SANITIZER_FAILED";
    } else if (!in.z3_pmu_roofline_pass) {
        reason = "RED:Z3_PMU_FAILED";
    } else if (in.crit_high_sabotage_count > 0) {
        reason = "RED:SABOTAGE_DETECTED";
    }

    place_ = CpnPlace::REPAIR_Q;
    TransitionResult res = make_accept(CpnTransition::T5_VERIFY, prev, place_, "P5_REPAIR_RECEIPT",
                                       "T5_REPAIR|" + in.task_id + "|" + reason);
    res.reject_reason = std::move(reason);
    res.admission_receipt_sha256 = last_admission_receipt_sha256_;
    return res;
}

TransitionResult CpnFsm::fire_t6_seal_evolve(const T6SealEvolveInput& in) {
    if (place_ != CpnPlace::SEAL_Q) {
        return make_reject(CpnTransition::T6_SEAL_EVOLVE, place_, "INVALID_SOURCE_PLACE");
    }
    if (in.result_sha256.empty()) {
        return make_reject(CpnTransition::T6_SEAL_EVOLVE, place_, "EMPTY_RESULT_SHA256");
    }
    /* Name every failing leg instead of collapsing four independent
     * preconditions into one anonymous refusal: the P6 gate report persists
     * these names so a rejection is repairable. Order is fixed for
     * determinism. */
    std::string failing_legs;
    const auto note_leg = [&failing_legs](const char* leg, bool ok) {
        if (ok) return;
        if (!failing_legs.empty()) failing_legs.push_back(',');
        failing_legs += leg;
    };
    note_leg("git_commit", in.git_commit_ok);
    note_leg("pcsr_gnn", in.pcsr_gnn_updated);
    note_leg("eye_tost_ratchet", in.eye_tost_ratchet_ok);
    note_leg("map_elites", in.map_elites_updated);
    if (!failing_legs.empty()) {
        return make_reject(CpnTransition::T6_SEAL_EVOLVE, place_,
                           "SEAL_PIPELINE_INCOMPLETE:" + failing_legs);
    }

    CpnPlace prev = place_;
    place_ = in.should_stop ? CpnPlace::STOPPED : CpnPlace::SEALED;
    return make_accept(CpnTransition::T6_SEAL_EVOLVE, prev, place_, "P6_SEAL_RECEIPT",
                       "T6_SEAL|" + in.result_sha256);
}

bool CpnFsm::accept_escalation(const EscalationTicket& ticket) noexcept {
    if (place_ != CpnPlace::ESCALATE_A) {
        return false;
    }
    if (ticket.structural_failures < 2) {
        return false;
    }
    if (ticket.target_place != CpnPlace::P1_RESEARCH &&
        ticket.target_place != CpnPlace::P3_PLAN) {
        return false;
    }
    place_ = ticket.target_place;
    return true;
}

/* ============================================================================
 * Customizable Phase DAG Registry & 6 Built-In Workflow Templates
 * ============================================================================ */

static PhaseDagConfig make_linear_dag(Phase p,
                                      uint32_t loop_depth,
                                      std::initializer_list<const char*> stage_names) {
    PhaseDagConfig cfg;
    cfg.phase = p;
    cfg.enabled = true;
    cfg.loop_depth = loop_depth;
    cfg.semver = "2.0.0";
    std::string prev;
    for (const char* name : stage_names) {
        PhaseDagStage st;
        st.name = name;
        st.enabled = true;
        if (!prev.empty()) {
            st.depends_on.push_back(prev);
        }
        prev = st.name;
        cfg.stages.push_back(std::move(st));
    }
    return cfg;
}

PhaseDagRegistry::PhaseDagRegistry() {
    /* 1. WF-SELF-UPGRADE-BOOT */
    {
        WorkflowTemplate wf;
        wf.id = "WF-SELF-UPGRADE-BOOT";
        wf.description = "Phase 0 harness self-audit, config parity, and queue hygiene";
        wf.phase_dags.push_back(make_linear_dag(Phase::P0_RECON, 1, {"self_audit", "config_parity", "queue_hygiene"}));
        wf.phase_dags.push_back(make_linear_dag(Phase::P5_VERIFY, 1, {"sandbox_check", "non_inferiority_gate"}));
        wf.phase_dags.push_back(make_linear_dag(Phase::P6_SEAL_EVOLVE, 1, {"atomic_seal"}));
        templates_.emplace(wf.id, std::move(wf));
    }
    /* 2. WF-CORE-RD */
    {
        WorkflowTemplate wf;
        wf.id = "WF-CORE-RD";
        wf.description = "Full 7-phase autonomous software and CPU-AI R&D ring";
        wf.phase_dags.push_back(make_linear_dag(Phase::P0_RECON, 1, {"baseline_green", "pcsr_sync", "hw_topology"}));
        wf.phase_dags.push_back(make_linear_dag(Phase::P1_RESEARCH, 2, {"kg_query", "dossier_synthesis"}));
        wf.phase_dags.push_back(make_linear_dag(Phase::P2_ADV_SPEC, 1, {"bet_contract", "z3_invariants", "oracle_lock"}));
        wf.phase_dags.push_back(make_linear_dag(Phase::P3_PLAN, 1, {"kahn_dag", "v49_coupling", "w0_w5_fanout"}));
        wf.phase_dags.push_back(make_linear_dag(Phase::P4_SYNTH, 3, {"mvcc_claim", "ast_splice"}));
        wf.phase_dags.push_back(make_linear_dag(Phase::P5_VERIFY, 2, {"landlock_ficlone", "sanitizers", "mull_mutation", "z3_pmu"}));
        wf.phase_dags.push_back(make_linear_dag(Phase::P6_SEAL_EVOLVE, 1, {"git_seal", "eye_tost_ratchet", "map_elites", "stop_authority"}));
        templates_.emplace(wf.id, std::move(wf));
    }
    /* 3. WF-AVX2-ROOFLINE */
    {
        WorkflowTemplate wf;
        wf.id = "WF-AVX2-ROOFLINE";
        wf.description = "PMU profile, micro-kernel MAP-Elites, scalar/AVX2 bit-identity, and TOST adopt";
        wf.phase_dags.push_back(make_linear_dag(Phase::P0_RECON, 1, {"pmu_profile", "cache_geometry"}));
        wf.phase_dags.push_back(make_linear_dag(Phase::P4_SYNTH, 4, {"map_elites_kernel", "avx2_emit"}));
        wf.phase_dags.push_back(make_linear_dag(Phase::P5_VERIFY, 2, {"scalar_avx2_bit_identity", "roofline_check"}));
        wf.phase_dags.push_back(make_linear_dag(Phase::P6_SEAL_EVOLVE, 1, {"tost_adopt"}));
        templates_.emplace(wf.id, std::move(wf));
    }
    /* 4. WF-SATELLITE-TRANSFER */
    {
        WorkflowTemplate wf;
        wf.id = "WF-SATELLITE-TRANSFER";
        wf.description = "Quarantine scan, isomorphism mining, clean-room spec, C++ impl, and TOST gate";
        wf.phase_dags.push_back(make_linear_dag(Phase::P1_RESEARCH, 2, {"quarantine_scan", "isomorphism_mining"}));
        wf.phase_dags.push_back(make_linear_dag(Phase::P2_ADV_SPEC, 1, {"clean_room_spec"}));
        wf.phase_dags.push_back(make_linear_dag(Phase::P4_SYNTH, 2, {"cpp_impl"}));
        wf.phase_dags.push_back(make_linear_dag(Phase::P5_VERIFY, 2, {"tost_gate", "diff_cutwire"}));
        templates_.emplace(wf.id, std::move(wf));
    }
    /* 5. WF-GIT-RESURRECTION */
    {
        WorkflowTemplate wf;
        wf.id = "WF-GIT-RESURRECTION";
        wf.description = "Commit-history audit, clean-room recovery, and test/mutation/fortress proof";
        wf.phase_dags.push_back(make_linear_dag(Phase::P1_RESEARCH, 2, {"commit_history_audit"}));
        wf.phase_dags.push_back(make_linear_dag(Phase::P4_SYNTH, 2, {"clean_room_recovery"}));
        wf.phase_dags.push_back(make_linear_dag(Phase::P5_VERIFY, 2, {"test_proof", "mutation_proof", "fortress_proof"}));
        templates_.emplace(wf.id, std::move(wf));
    }
    /* 6. WF-VISION-QA */
    {
        WorkflowTemplate wf;
        wf.id = "WF-VISION-QA";
        wf.description = "Headless UI render, control-tree/SSIM/VLM audit, and surgical UI repair";
        wf.phase_dags.push_back(make_linear_dag(Phase::P0_RECON, 1, {"headless_render"}));
        wf.phase_dags.push_back(make_linear_dag(Phase::P1_RESEARCH, 1, {"control_tree_audit", "ssim_vlm_audit"}));
        wf.phase_dags.push_back(make_linear_dag(Phase::P4_SYNTH, 2, {"surgical_ui_repair"}));
        wf.phase_dags.push_back(make_linear_dag(Phase::P5_VERIFY, 1, {"visual_regression_gate"}));
        templates_.emplace(wf.id, std::move(wf));
    }

    activate_template("WF-CORE-RD");
}

std::vector<std::string> PhaseDagRegistry::list_template_ids() const {
    std::vector<std::string> ids;
    ids.reserve(templates_.size());
    for (const auto& [k, _] : templates_) {
        ids.push_back(k);
    }
    std::sort(ids.begin(), ids.end());
    return ids;
}

std::optional<WorkflowTemplate> PhaseDagRegistry::get_template(std::string_view id) const {
    auto it = templates_.find(std::string(id));
    if (it == templates_.end()) {
        return std::nullopt;
    }
    return it->second;
}

bool PhaseDagRegistry::validate_phase_dag(const PhaseDagConfig& cfg, std::string* err_out) {
    if (cfg.loop_depth < 1 || cfg.loop_depth > 6) {
        if (err_out) *err_out = "LOOP_DEPTH_OUT_OF_RANGE";
        return false;
    }
    if (cfg.stages.empty()) {
        if (err_out) *err_out = "EMPTY_STAGE_LIST";
        return false;
    }
    std::vector<WorkOrderNode> nodes;
    nodes.reserve(cfg.stages.size());
    for (const auto& st : cfg.stages) {
        WorkOrderNode n;
        n.id = st.name;
        n.depends_on = st.depends_on;
        nodes.push_back(std::move(n));
    }
    KahnResult kahn = kahn_topo_sort(nodes);
    if (!kahn.acyclic) {
        if (err_out) *err_out = kahn.error;
        return false;
    }
    return true;
}

bool PhaseDagRegistry::activate_template(std::string_view id) {
    auto it = templates_.find(std::string(id));
    if (it == templates_.end()) {
        return false;
    }
    active_dags_.clear();
    for (const auto& dag : it->second.phase_dags) {
        active_dags_[static_cast<uint8_t>(dag.phase)] = dag;
    }
    return true;
}

bool PhaseDagRegistry::set_phase_dag(const PhaseDagConfig& cfg, std::string* err_out) {
    if (!validate_phase_dag(cfg, err_out)) {
        return false;
    }
    active_dags_[static_cast<uint8_t>(cfg.phase)] = cfg;
    return true;
}

std::optional<PhaseDagConfig> PhaseDagRegistry::get_phase_dag(Phase phase) const {
    auto it = active_dags_.find(static_cast<uint8_t>(phase));
    if (it == active_dags_.end()) {
        return std::nullopt;
    }
    return it->second;
}

} // namespace cyber::control
