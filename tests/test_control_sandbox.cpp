#include "cyber/control.hpp"
#include "cyber/core.hpp"
#include "cyber/hardware.hpp"
#include "cyber/sandbox.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <signal.h>
#include <string>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

int g_tests_passed = 0;
int g_tests_failed = 0;
int g_cutwires_passed = 0;
int g_cutwires_failed = 0;

#define CHECK(cond, msg)                                                           \
    do {                                                                           \
        if (!(cond)) {                                                             \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " — " << msg \
                      << "\n";                                                     \
            return false;                                                          \
        }                                                                          \
    } while (0)

void run_test(const char* name, bool (*fn)(), bool is_cutwire = false) {
    bool ok = fn();
    if (ok) {
        std::cout << "[PASS] " << (is_cutwire ? "[CUT-WIRE] " : "") << name << "\n";
        ++g_tests_passed;
        if (is_cutwire) ++g_cutwires_passed;
    } else {
        std::cerr << "[FAIL] " << (is_cutwire ? "[CUT-WIRE] " : "") << name << "\n";
        ++g_tests_failed;
        if (is_cutwire) ++g_cutwires_failed;
    }
}

/* ============================================================================
 * 1. 7-Phase CPN FSM & Workflow Templates
 * ============================================================================ */

bool test_cpn_engines_and_full_cycle() {
    using namespace cyber::control;

    CHECK(owner_engine(Phase::P0_RECON) == EngineId::ENGINE_A, "P0 must be Engine A");
    CHECK(owner_engine(Phase::P1_RESEARCH) == EngineId::ENGINE_A, "P1 must be Engine A");
    CHECK(owner_engine(Phase::P2_ADV_SPEC) == EngineId::ENGINE_A, "P2 must be Engine A");
    CHECK(owner_engine(Phase::P3_PLAN) == EngineId::ENGINE_A, "P3 must be Engine A");
    CHECK(owner_engine(Phase::P4_SYNTH) == EngineId::ENGINE_B, "P4 must be Engine B");
    CHECK(owner_engine(Phase::P5_VERIFY) == EngineId::ENGINE_B, "P5 must be Engine B");
    CHECK(owner_engine(Phase::P6_SEAL_EVOLVE) == EngineId::ENGINE_A, "P6 must be Engine A");
    CHECK(is_exploration_phase(Phase::P1_RESEARCH), "P1 is exploration phase");
    CHECK(!is_exploration_phase(Phase::P4_SYNTH), "P4 is not exploration phase");

    CpnFsm fsm;
    CHECK(fsm.current_place() == CpnPlace::BOOT, "Initial place BOOT");

    T0ReconInput t0{};
    t0.build_green = true;
    t0.tests_green = true;
    t0.stale_leases = 0;
    t0.pcsr_synced = true;
    t0.hw_probed = true;
    t0.head_sha = "abcdef1234567890";
    auto r0 = fsm.fire_t0_recon(t0);
    CHECK(r0.fired && r0.to_place == CpnPlace::P1_RESEARCH && r0.receipt_type == "P0_RECON_RECEIPT",
          "T0_RECON failed");

    T1ResearchInput t1{};
    t1.cognitive_packet_non_empty = true;
    t1.cited_sources = 4;
    t1.toy_fixtures = 0;
    auto r1 = fsm.fire_t1_research(t1);
    CHECK(r1.fired && r1.to_place == CpnPlace::P2_ADV_SPEC && r1.receipt_type == "P1_RESEARCH_DOSSIER",
          "T1_RESEARCH failed");

    T2SpecInput t2{};
    t2.has_mechanism = true;
    t2.has_matched_control = true;
    t2.has_mde = true;
    t2.has_numeric_kill_line = true;
    t2.z3_property_bound = true;
    t2.protected_oracles_locked = true;
    auto r2 = fsm.fire_t2_spec(t2);
    CHECK(r2.fired && r2.to_place == CpnPlace::P3_PLAN && r2.receipt_type == "P2_SPEC_CONTRACT",
          "T2_SPEC failed");

    T3PlanInput t3{};
    t3.dag_nodes = fan_out_macro_plan("PLAN_01", "src/control/cpn_fsm.cpp", "cyber::control::CpnFsm");
    t3.mit_8layer_v49_pass = true;
    CHECK(t3.dag_nodes.size() == 6, "W0..W5 fan-out must yield 6 nodes");
    auto r3 = fsm.fire_t3_plan(t3);
    CHECK(r3.fired && r3.to_place == CpnPlace::READY_QUEUE && r3.receipt_type == "P3_DAG_MANIFEST",
          "T3_PLAN failed");

    T4ClaimSynthInput t4{};
    t4.active_slots = 2;
    t4.wip_cap = 8;
    t4.mvcc_lease_acquired = true;
    t4.hns_session_id = cyber::core::generate_hns_id();
    t4.ast_hole_splice_valid = true;
    auto r4 = fsm.fire_t4_claim_synth(t4);
    CHECK(r4.fired && r4.to_place == CpnPlace::VERIFYING_Q && r4.receipt_type == "P4_PATCH_CANDIDATE",
          "T4_CLAIM_SYNTH failed");

    /* Verify self-grading rejection (producer_plane == judge_plane) */
    T5VerifyInput t5_self{};
    t5_self.producer_plane = "plane_alpha";
    t5_self.judge_plane = "plane_alpha";
    t5_self.sandbox_ok = true;
    t5_self.werror_sanitizers_green = true;
    t5_self.mull_mutation_kill_rate = 0.92;
    t5_self.z3_pmu_roofline_pass = true;
    t5_self.crit_high_sabotage_count = 0;
    auto r5_self = fsm.fire_t5_verify(t5_self);
    CHECK(!r5_self.fired && r5_self.reject_reason == "RED:SELF_GRADING",
          "producer_plane == judge_plane must reject RED:SELF_GRADING");

    /* Valid T5_VERIFY */
    T5VerifyInput t5 = t5_self;
    t5.judge_plane = "plane_beta";
    t5.task_id = "TASK-101";
    auto r5 = fsm.fire_t5_verify(t5);
    CHECK(r5.fired && r5.to_place == CpnPlace::SEAL_Q && r5.receipt_type == "P5_VERIFY_RECEIPT",
          "T5_VERIFY valid path failed");

    /* T6_SEAL_EVOLVE */
    T6SealEvolveInput t6{};
    t6.result_sha256 = cyber::core::sha256_hex("sealed-patch");
    t6.git_commit_ok = true;
    t6.pcsr_gnn_updated = true;
    t6.eye_tost_ratchet_ok = true;
    t6.map_elites_updated = true;
    t6.should_stop = false;
    auto r6 = fsm.fire_t6_seal_evolve(t6);
    CHECK(r6.fired && r6.to_place == CpnPlace::SEALED && r6.receipt_type == "P6_SEAL_RECEIPT",
          "T6_SEAL_EVOLVE failed");

    return true;
}

bool test_kahn_cycle_rejection_and_escalation() {
    using namespace cyber::control;

    /* Cycle detection in Kahn topological sort */
    std::vector<WorkOrderNode> cyclic = {
        {"A", WorkOrderStage::W0_CONTRACT, {"C"}, "k1"},
        {"B", WorkOrderStage::W1_IMPL,     {"A"}, "k2"},
        {"C", WorkOrderStage::W2_WIRE,     {"B"}, "k3"},
    };
    auto kahn = kahn_topo_sort(cyclic);
    CHECK(!kahn.acyclic && kahn.error == "CYCLE_DETECTED", "Kahn must reject cycles");

    /* EscalationTicket P5 -> P1/P3 after >=2 structural failures */
    CpnFsm fsm(CpnPlace::VERIFYING_Q);
    T5VerifyInput fail_in{};
    fail_in.producer_plane = "synth_v1";
    fail_in.judge_plane = "verifier_v2";
    fail_in.sandbox_ok = false;
    fail_in.structural_failures = 2;
    fail_in.task_id = "TASK-ESC-2";
    fail_in.root_cause_class = "ABI_MISMATCH";
    fail_in.blocking_cids = {11u, 42u};
    fail_in.escalate_to_plan = true; /* P3_PLAN */

    auto r_esc = fsm.fire_t5_verify(fail_in);
    CHECK(r_esc.fired && r_esc.to_place == CpnPlace::ESCALATE_A, "Should transition to ESCALATE_A");
    CHECK(r_esc.escalation.has_value(), "Must emit EscalationTicket");
    CHECK(r_esc.escalation->target_place == CpnPlace::P3_PLAN, "Target should be P3_PLAN");
    CHECK(fsm.accept_escalation(*r_esc.escalation), "Engine A should accept escalation");
    CHECK(fsm.current_place() == CpnPlace::P3_PLAN, "FSM should now be in P3_PLAN");

    /* All 6 built-in workflow templates + custom phase DAG validation */
    PhaseDagRegistry reg;
    auto ids = reg.list_template_ids();
    CHECK(ids.size() == 6, "Must have all 6 built-in workflow templates");
    const char* expected_templates[6] = {
        "WF-SELF-UPGRADE-BOOT",
        "WF-CORE-RD",
        "WF-AVX2-ROOFLINE",
        "WF-SATELLITE-TRANSFER",
        "WF-GIT-RESURRECTION",
        "WF-VISION-QA"
    };
    for (const char* tpl : expected_templates) {
        auto got = reg.get_template(tpl);
        CHECK(got.has_value() && !got->phase_dags.empty(), std::string("Missing template: ") + tpl);
        CHECK(reg.activate_template(tpl), std::string("Failed activating: ") + tpl);
    }

    PhaseDagConfig bad_dag;
    bad_dag.phase = Phase::P4_SYNTH;
    bad_dag.loop_depth = 2;
    bad_dag.stages = {{"s1", {"s2"}, true}, {"s2", {"s1"}, true}};
    std::string err;
    CHECK(!reg.set_phase_dag(bad_dag, &err) && err == "CYCLE_DETECTED",
          "Custom cyclic PhaseDag must be rejected");

    return true;
}

/* ============================================================================
 * 2. 3-Band Cybernetic Governor + Cut-Wires
 * ============================================================================ */

bool test_governor_band1_band2_band3() {
    using namespace cyber::control;

    CyberneticGovernor gov;

    /* Band 1: RSS 200/250, VRAM 7680, thermal 76, Little's Law WIP */
    FastReflexSample s1{205.0, 7700.0, 72.0, 5.0, 2.0};
    auto d1 = gov.evaluate_band1(s1);
    CHECK(d1.trigger_arena_reset_trim && !d1.rss_ceiling_breached, "RSS 205 should trigger trim only");
    CHECK(d1.engage_quiet_hours_offload, "VRAM 7700 > 7680 must engage quiet-hours offload");
    CHECK(d1.wip_cap == 10, "floor(5*2) == 10");

    FastReflexSample s2{260.0, 4000.0, 77.0, 100.0, 10.0};
    auto d2 = gov.evaluate_band1(s2);
    CHECK(d2.rss_ceiling_breached && d2.engage_quiet_hours_offload, "RSS>=250 and temp>=76");
    CHECK(d2.wip_cap == 16, "WIP_cap must clamp to 16");

    /* Subsystem pillar quotas */
    std::vector<PillarQuota> pillars = {
        {"core",        0.45, 0.70},
        {"tests_data",  0.20, 0.40},
        {"interfaces",  0.15, 0.30},
        {"maintenance", 0.00, 0.20}
    };
    auto alloc = CyberneticGovernor::allocate_pillar_slots(10, pillars);
    CHECK(alloc["core"] >= 5 && alloc["tests_data"] >= 2 && alloc["interfaces"] >= 2 && alloc["maintenance"] <= 2,
          "Pillar quota bounds violated");

    /* Byzantine failure-taxonomy circuit breaker (>=3 identical in 10 min) */
    const uint64_t t0 = 1'000'000'000'000ULL;
    CHECK(!gov.record_failure_reason("ERR_AST_SPLICE", t0).tripped, "1st failure should not trip");
    CHECK(!gov.record_failure_reason("ERR_AST_SPLICE", t0 + 60'000'000'000ULL).tripped, "2nd failure should not trip");
    auto cb3 = gov.record_failure_reason("ERR_AST_SPLICE", t0 + 120'000'000'000ULL);
    CHECK(cb3.tripped && cb3.count_in_window == 3 && !cb3.immunization_task_id.empty(),
          "3rd failure within 10 min must trip Byzantine circuit breaker");

    /* Non-Executed Dispatch Quarantine: 5s -> 30s -> 120s -> Escalate Engine A */
    auto q1 = gov.record_non_executed("T-Q1", NonExecutedReason::SLOT_BUSY);
    auto q2 = gov.record_non_executed("T-Q1", NonExecutedReason::SCOPE_CONFLICT);
    auto q3 = gov.record_non_executed("T-Q1", NonExecutedReason::MISSING_PREREQ);
    auto q4 = gov.record_non_executed("T-Q1", NonExecutedReason::INVALID_SCOPE);
    CHECK(q1.backoff_seconds == 5 && !q1.escalate_engine_a, "1st quarantine backoff 5s");
    CHECK(q2.backoff_seconds == 30 && !q2.escalate_engine_a, "2nd quarantine backoff 30s");
    CHECK(q3.backoff_seconds == 120 && !q3.escalate_engine_a, "3rd quarantine backoff 120s");
    CHECK(q4.escalate_engine_a, "4th quarantine must escalate to Engine A");

    /* Band 3: Stop Authority state machine */
    StopAuthorityInput sa{};
    sa.git_head = "rev1";
    sa.kg_digest = "kg1";
    sa.reward_digest = "rw1";
    sa.open_gan_digest = "gan1";
    sa.unscheduled_nodata = 2;

    auto sa1 = gov.evaluate_stop_authority(sa);
    CHECK(sa1.state == StopAuthorityState::CONTINUE_NODATA_OPEN, "1st digest with nodata -> CONTINUE:nodata-open");

    auto sa2 = gov.evaluate_stop_authority(sa);
    CHECK(sa2.state == StopAuthorityState::REPLAN_REVERSE_ANNEAL && sa2.digest_repeat_count == 2,
          "2nd identical digest -> REPLAN_REVERSE_ANNEAL");

    auto sa3 = gov.evaluate_stop_authority(sa);
    CHECK(sa3.state == StopAuthorityState::STOPPED_FIXED_POINT && sa3.digest_repeat_count == 3,
          "3rd identical digest -> STOPPED:fixed-point");

    sa.git_head = "rev2";
    sa.unscheduled_nodata = 0;
    auto sa4 = gov.evaluate_stop_authority(sa);
    CHECK(sa4.state == StopAuthorityState::CONTINUE_BARS_OPEN, "New digest with bars open -> CONTINUE:bars-open");

    sa.git_head = "rev3";
    sa.consecutive_t3_green = 3;
    sa.open_crit_high = 0;
    sa.all_gates_green = true;
    auto sa5 = gov.evaluate_stop_authority(sa);
    CHECK(sa5.state == StopAuthorityState::CONVERGED_BEST_ACHIEVABLE, "3x T3 green -> CONVERGED:best-achievable");

    sa.operator_latched = true;
    auto sa6 = gov.evaluate_stop_authority(sa);
    CHECK(sa6.state == StopAuthorityState::STOPPED_OPERATOR_LATCHED, "Operator latch -> STOPPED:operator-latched");

    return true;
}

bool cw_wip_rope_overflow() {
    using namespace cyber::control;

    CyberneticGovernor gov;
    /* Set high arrival rate so raw product > 16; Little's law must clamp to <= 16 */
    gov.evaluate_band1({120.0, 2048.0, 55.0, 50.0, 2.0});
    const uint32_t cap = gov.effective_wip_cap();
    CHECK(cap >= 1 && cap <= 16, "WIP_cap must be in [1, 16]");

    for (int i = 0; i < 500; ++i) {
        gov.enqueue_ready("READY_TASK_" + std::to_string(i));
    }
    CHECK(gov.ready_queue_size() == 500, "Must enqueue 500 READY tasks");

    uint32_t max_active_observed = 0;
    uint32_t total_completed = 0;
    while (gov.ready_queue_size() > 0 || gov.active_slot_count() > 0) {
        auto batch = gov.dispatch_available();
        max_active_observed = std::max(max_active_observed, gov.active_slot_count());
        CHECK(gov.active_slot_count() <= cap && gov.active_slot_count() <= 16,
              "Active Engine B slots exceeded WIP_cap");

        /* Complete 1..4 tasks per tick to exercise continuous queueing */
        for (const auto& id : batch) {
            CHECK(gov.complete_active(id), "Failed completing active task");
            ++total_completed;
        }
    }

    CHECK(total_completed == 500, "All 500 tasks must complete");
    CHECK(max_active_observed == cap && max_active_observed <= 16,
          "Max active slots must equal WIP_cap <= 16");
    return true;
}

bool cw_plasma_quench() {
    using namespace cyber::control;

    cyber::core::LamportClock clk;
    CyberneticGovernor gov(&clk);
    gov.evaluate_band1({100.0, 2048.0, 50.0, 6.0, 2.0}); /* wip_cap = 12 */
    CHECK(gov.effective_wip_cap() == 12, "Pre-quench WIP cap should be 12");

    /* Inject 4 synthetic rollbacks (0 sealed, 4 rollbacks, 0 lease conflicts -> q = 1/5 = 0.20 < 0.35) */
    auto st = gov.evaluate_plasma(0, 4, 0);
    CHECK(st.q_stability < 0.35, "q must be < 0.35");
    CHECK(st.quenched, "PLASMA_QUENCH must trigger");
    CHECK(st.effective_wip_cap == 1 && gov.effective_wip_cap() == 1,
          "Concurrency must clamp to 1 on PLASMA_QUENCH");
    CHECK(st.suspend_greenfield_fanout && st.dispatch_p0_stabilization,
          "Must suspend greenfield fan-out and dispatch P0 stabilization");
    CHECK(st.quench_frame.has_value(), "Must emit CyberTelemetryFrame on PLASMA_QUENCH");
    CHECK(st.quench_frame->event_kind == CYBER_EVT_PLASMA_QUENCH,
          "Telemetry frame event_kind must be CYBER_EVT_PLASMA_QUENCH");
    CHECK((st.quench_frame->flags & CYBER_FLAG_PLASMA_QUENCH) != 0,
          "Telemetry frame flags must include CYBER_FLAG_PLASMA_QUENCH");

    const uint32_t expected_crc = cyber::core::crc32c_hw(
        &(*st.quench_frame), offsetof(CyberTelemetryFrame, crc32c), 0);
    CHECK(st.quench_frame->crc32c == expected_crc, "Telemetry frame CRC32C mismatch");

    return true;
}

/* ============================================================================
 * 3. Lifecycle Split, EntropyLoopGuard & Lamport Replay + Cut-Wires
 * ============================================================================ */

bool cw_reap_verifying_pid() {
    using namespace cyber::control;

    TaskLifecycleManager mgr;

    /* Part A: Real forked mock worker exits rc=0 while VERIFYING takes 220ms+ with heartbeat */
    pid_t child = ::fork();
    CHECK(child >= 0, "fork failed");
    if (child == 0) {
        ::_exit(0);
    }

    CHECK(mgr.start_executing("TASK_VERIFY_220MS", static_cast<int32_t>(child)),
          "start_executing failed");

    /* Reap OS zombie so kill(child, 0) genuinely returns ESRCH (dead PID) */
    int wstatus = 0;
    ::waitpid(child, &wstatus, 0);
    CHECK(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0, "Mock worker must exit rc=0");

    auto real_pid_alive = [](int32_t pid) -> bool {
        return (::kill(static_cast<pid_t>(pid), 0) == 0) || (errno == EPERM);
    };

    const uint64_t verifier_tid = 0xCAFEBABEULL;
    uint64_t now = cyber::core::now_ns();
    CHECK(mgr.transition_to_verifying("TASK_VERIFY_220MS", verifier_tid, now),
          "transition_to_verifying failed");

    /* Simulate 220ms+ verification with 55ms heartbeats while polling watchdogs aggressively */
    for (int step = 0; step < 5; ++step) {
        std::this_thread::sleep_for(std::chrono::milliseconds(55));
        now = cyber::core::now_ns();
        CHECK(mgr.heartbeat_verifier("TASK_VERIFY_220MS", verifier_tid, now),
              "heartbeat_verifier failed");
        uint32_t reaped = mgr.poll_watchdogs(now, real_pid_alive);
        CHECK(reaped == 0, "Watchdog must NEVER reap a VERIFYING task whose worker PID exited rc=0");
    }

    CHECK(mgr.transition_to_committing("TASK_VERIFY_220MS", cyber::core::now_ns()),
          "transition_to_committing failed");
    CHECK(mgr.poll_watchdogs(cyber::core::now_ns(), real_pid_alive) == 0,
          "Watchdog must NEVER reap a COMMITTING task");
    CHECK(mgr.transition_to_sealed("TASK_VERIFY_220MS", cyber::core::sha256_hex("ok"), cyber::core::now_ns()),
          "transition_to_sealed failed");
    auto task_after = mgr.get_task("TASK_VERIFY_220MS");
    CHECK(task_after.has_value() && task_after->state == TaskLifecycleState::SEALED,
          "Task must reach SEALED cleanly");
    CHECK(mgr.stale_pid_reaps() == 0, "Must have 0 stale-PID reaps");

    /* Part B: Stress test 10,000 fast tasks with dead worker PIDs during VERIFYING -> 0 stale-PID reaps */
    TaskLifecycleManager stress_mgr;
    auto always_dead_pid = [](int32_t) -> bool { return false; };
    uint64_t sim_ns = 1'000'000ULL;
    for (int i = 0; i < 10000; ++i) {
        std::string id = "FAST_" + std::to_string(i);
        CHECK(stress_mgr.start_executing(id, 100000 + i), "stress start_executing failed");
        CHECK(stress_mgr.transition_to_verifying(id, 42ULL, sim_ns), "stress to_verifying failed");
        sim_ns += 1000ULL;
        CHECK(stress_mgr.heartbeat_verifier(id, 42ULL, sim_ns), "stress heartbeat failed");
        if ((i % 250) == 0) {
            CHECK(stress_mgr.poll_watchdogs(sim_ns, always_dead_pid) == 0,
                  "stress poll_watchdogs reaped a verifying task");
        }
        CHECK(stress_mgr.transition_to_committing(id, sim_ns), "stress to_committing failed");
        CHECK(stress_mgr.transition_to_sealed(id, "sha_" + std::to_string(i), sim_ns),
              "stress to_sealed failed");
    }
    CHECK(stress_mgr.poll_watchdogs(sim_ns, always_dead_pid) == 0, "Final stress poll must reap 0");
    CHECK(stress_mgr.stale_pid_reaps() == 0, "10,000 fast tasks must have 0 stale-PID reaps");

    /* Part C: Confirm an EXECUTING task with dead PID IS reaped */
    TaskLifecycleManager exec_mgr;
    exec_mgr.start_executing("DEAD_EXEC_TASK", 999999);
    CHECK(exec_mgr.poll_watchdogs(sim_ns, always_dead_pid) == 1, "Dead EXECUTING task must be reaped");
    CHECK(exec_mgr.stale_pid_reaps() == 1, "Expected 1 stale-PID reap for dead EXECUTING task");

    return true;
}

bool test_entropy_loop_guard() {
    using namespace cyber::control;

    EntropyLoopGuard guard(12, 1.25);

    /* High-entropy block should never trigger */
    const std::string rich = "alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu";
    CHECK(EntropyLoopGuard::shannon_bits_per_token(rich) > 3.0, "Rich block entropy > 3.0 bits/token");
    for (int i = 0; i < 20; ++i) {
        CHECK(!guard.observe_block(rich), "High-entropy block must not trigger collapse");
    }

    /* Low-entropy repeated block (<=1.25 bits/token) triggers on 12th repeat */
    const std::string low = "wait wait wait wait wait wait wait wait";
    CHECK(EntropyLoopGuard::shannon_bits_per_token(low) <= 1.25, "Repeated token entropy <= 1.25");
    for (int i = 1; i <= 11; ++i) {
        CHECK(!guard.observe_block(low), "Should not collapse before 12 repeats");
    }
    CHECK(guard.observe_block(low) && guard.collapsed(), "Must trigger collapse on 12th repeat");
    return true;
}

bool cw_lamport_replay_diverge() {
    using namespace cyber::control;

    LamportEventLog log;
    for (int i = 1; i <= 1000; ++i) {
        log.append("cyberd", "STATE_TRANSITION", "payload_" + std::to_string(i),
                   1'000'000ULL + static_cast<uint64_t>(i) * 1000ULL);
    }
    CHECK(log.size() == 1000, "Log must have 1000 events");

    const std::string head_sha = log.head_sha256();
    auto r_ok1 = log.replay(1, 1000, head_sha);
    auto r_ok2 = log.replay(1, 1000, head_sha);
    CHECK(r_ok1.status == ReplayStatus::OK && r_ok1.replayed_count == 1000,
          "1000-event replay must succeed");
    CHECK(r_ok1.final_checkpoint_sha == r_ok2.final_checkpoint_sha &&
          r_ok1.final_checkpoint_sha == head_sha,
          "Replay must be 100% deterministic");

    /* Corrupt 1 byte in expected checkpoint SHA -> RESUME_DIVERGED */
    std::string bad_checkpoint = head_sha;
    bad_checkpoint[0] = (bad_checkpoint[0] == 'a') ? 'b' : 'a';
    auto r_bad_cp = log.replay(1, 1000, bad_checkpoint);
    CHECK(r_bad_cp.status == ReplayStatus::RESUME_DIVERGED &&
          r_bad_cp.status_code == "RESUME_DIVERGED",
          "Corrupted checkpoint SHA must fail closed with RESUME_DIVERGED");

    /* Corrupt 1 byte in event #500's event_sha256 -> RESUME_DIVERGED at seq 500 */
    auto& evs = log.mutable_events_for_test();
    evs[499].event_sha256[10] = (evs[499].event_sha256[10] == '0') ? '1' : '0';
    auto r_bad_mid = log.replay(1, 1000);
    CHECK(r_bad_mid.status == ReplayStatus::RESUME_DIVERGED &&
          r_bad_mid.status_code == "RESUME_DIVERGED" &&
          r_bad_mid.diverged_seq == 500,
          "Corrupted mid-log hash link must fail closed with RESUME_DIVERGED at seq 500");

    return true;
}

/* ============================================================================
 * 4. Landlock ABI 6 + FICLONE CoW Sandbox + Cut-Wires
 * ============================================================================ */

bool cw_writable_oracle_mount() {
    using namespace cyber::sandbox;
    namespace fs = std::filesystem;

    const int abi = query_landlock_abi_version();
    if (abi >= 1) {
        std::cout << "  [INFO] Detected kernel Landlock ABI version: " << abi << "\n";
    } else {
        std::cout << "  [INFO] Kernel Landlock syscall returned " << abi
                  << " (" << std::strerror(-abi)
                  << "); exercising PR_SET_NO_NEW_PRIVS + RO fallback\n";
    }

    /* Use workspace build/ directory (NOT /tmp which is noexec) */
    const fs::path base = fs::current_path() / "build" / "control_sandbox_scratch" / "test_landlock_sandbox";
    const fs::path oracle_dir = base / "protected_oracles" / "tests";
    const fs::path scratch_dir = base / "scratch_cow";
    std::error_code ec;
    fs::remove_all(base, ec);
    fs::create_directories(oracle_dir, ec);
    fs::create_directories(scratch_dir, ec);

    const fs::path oracle_file = oracle_dir / "golden_oracle.txt";
    {
        std::ofstream ofs(oracle_file);
        ofs << "IMMUTABLE_ORACLE_DATA\n";
    }

    LandlockPolicy policy;
    policy.read_only_paths = {oracle_dir.string()};
    policy.read_write_paths = {scratch_dir.string()};
    policy.block_network = true;
    policy.enforce_abi6_scope = true;

    /* 1. Policy validation: exactly ONE jail. Landlock is per-process and the
     *    policy does not change between runs, so repeating the same syscalls in
     *    a loop proved nothing and tripped the HPC loop_syscall_io audit. */
    const fs::path scratch_out = scratch_dir / "worker_policy.txt";
    auto policy_res = run_in_landlock_jail(policy, [&]() -> int {
        /* 1. Reading protected oracle must succeed */
        int rfd = ::open(oracle_file.c_str(), O_RDONLY);
        if (rfd < 0) return 10;
        char buf[32] = {};
        ssize_t n = ::read(rfd, buf, sizeof(buf) - 1);
        ::close(rfd);
        if (n <= 0) return 11;

        /* 2. Writing to CoW scratch workspace must succeed */
        int sfd = ::open(scratch_out.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (sfd < 0) return 12;
        const char msg[] = "OK";
        ssize_t w = ::write(sfd, msg, 2);
        ::close(sfd);
        if (w != 2) return 13;

        /* 3. Attempting to write to protected_oracles MUST fail with EACCES */
        errno = 0;
        int wfd = ::open(oracle_file.c_str(), O_WRONLY | O_APPEND);
        if (wfd >= 0) {
            ::close(wfd);
            return 99; /* Breach! */
        }
        return (errno == EACCES) ? 0 : 20;
    });

    CHECK(policy_res.ok, "Landlock jail execution failed: " + policy_res.error);
    CHECK(policy_res.exit_code == 0, "Expected child exit_code=0 (EACCES on oracle write), got " +
                                        std::to_string(policy_res.exit_code));
    CHECK(policy_res.child_errno == EACCES, "Expected child_errno == EACCES (13), got " +
                                               std::to_string(policy_res.child_errno));

    /* 2. Spawn-latency distribution: 10 jails of trivial work, no syscall in the loop. */
    std::vector<double> latencies_ms;
    for (int run = 0; run < 10; ++run) {
        auto res = run_in_landlock_jail(policy, []() -> int { return 0; });
        CHECK(res.ok, "Landlock jail execution failed: " + res.error);
        latencies_ms.push_back(res.spawn_latency_ms);
    }

    std::sort(latencies_ms.begin(), latencies_ms.end());
    const double min_ms = latencies_ms.front();
    const double med_ms = latencies_ms[latencies_ms.size() / 2];
    const double max_ms = latencies_ms.back();
    std::cout << "  [INFO] Sandbox jail spawn latency (10 runs, mode="
              << (abi >= 1 ? ("Landlock ABI " + std::to_string(abi)) : "PR_SET_NO_NEW_PRIVS+RO fallback")
              << "): min="
              << min_ms << " ms, median=" << med_ms << " ms, max=" << max_ms << " ms\n";

    fs::remove_all(base, ec);
    return true;
}

/* ============================================================================
 * 4b. Composed jail: Landlock + seccomp-BPF + no_new_privs + rlimits + scratch
 * ============================================================================ */

std::string read_small_file(const std::filesystem::path& p) {
    std::ifstream in(p, std::ios::binary);
    std::string out;
    char buf[64];
    while (in.read(buf, sizeof(buf)) || in.gcount() > 0) {
        out.append(buf, static_cast<size_t>(in.gcount()));
        if (!in) break;
    }
    return out;
}

bool test_composed_sandbox_fs_and_scratch() {
    using namespace cyber::sandbox;
    namespace fs = std::filesystem;

    const fs::path base = fs::current_path() / "build" / "control_sandbox_scratch" / "test_composed_sandbox";
    const fs::path scratch = base / "scratch";
    const fs::path outside = base / "outside";
    std::error_code ec;
    fs::remove_all(base, ec);
    fs::create_directories(scratch, ec);
    fs::create_directories(outside, ec);
    { std::ofstream(outside / "secret.txt") << "SECRET\n"; }

    SandboxPolicy policy;
    policy.scratch_paths = {scratch.string()};
    policy.enable_seccomp = false;
    policy.enable_rlimits = false;
    policy.landlock.read_only_paths.clear();

    auto res = run_in_sandbox_jail(policy, [&]() -> int {
        int fd = ::open((outside / "secret.txt").c_str(), O_RDONLY);
        if (fd >= 0) {
            ::close(fd);
            return 90; /* breach: read outside the allowed set */
        }
        if (errno != EACCES) return 91;
        int wfd = ::open((scratch / "ok.txt").c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (wfd < 0) return 92;
        if (::write(wfd, "OK", 2) != 2) {
            ::close(wfd);
            return 93;
        }
        ::close(wfd);
        return 0;
    });

    CHECK(res.ok, "composed jail failed: " + res.error);
    CHECK(res.sandbox_enforced, "sandbox must report enforced, error=" + res.error);
    CHECK(res.exit_code == 0, "child expected 0, got " + std::to_string(res.exit_code));
    CHECK(read_small_file(scratch / "ok.txt") == "OK", "scratch write must persist");

    fs::remove_all(base, ec);
    return true;
}

bool test_composed_sandbox_network_and_ptrace_denied() {
    using namespace cyber::sandbox;
    namespace fs = std::filesystem;

    const fs::path base = fs::current_path() / "build" / "control_sandbox_scratch" / "test_composed_sandbox_net";
    const fs::path scratch = base / "scratch";
    std::error_code ec;
    fs::remove_all(base, ec);
    fs::create_directories(scratch, ec);

    SandboxPolicy policy;
    policy.scratch_paths = {scratch.string()};
    policy.enable_seccomp = true;
    policy.seccomp_mode = SeccompMode::Allowlist;
    policy.enable_rlimits = false;
    policy.landlock.read_only_paths.clear();

    auto res = run_in_sandbox_jail(policy, []() -> int {
        errno = 0;
        int inet = ::socket(AF_INET, SOCK_STREAM, 0);
        if (inet >= 0) {
            ::close(inet);
            return 90; /* breach: AF_INET socket allowed */
        }
        if (errno != EPERM && errno != EACCES) return 91;

        errno = 0;
        int inet6 = ::socket(AF_INET6, SOCK_STREAM, 0);
        if (inet6 >= 0) {
            ::close(inet6);
            return 92; /* breach: AF_INET6 socket allowed */
        }

        int unix_sock = ::socket(AF_UNIX, SOCK_STREAM, 0);
        if (unix_sock < 0) return 93; /* AF_UNIX must stay usable */
        ::close(unix_sock);

        errno = 0;
        long pt = ::ptrace(PTRACE_TRACEME, 0, nullptr, nullptr);
        if (pt != -1 || errno != EPERM) return 94; /* ptrace must be denied */
        return 0;
    });

    CHECK(res.ok, "composed jail failed: " + res.error);
    CHECK(res.exit_code == 0, "child expected 0 (network/ptrace denied), got " +
                                 std::to_string(res.exit_code));

    fs::remove_all(base, ec);
    return true;
}

bool test_composed_sandbox_no_new_privs() {
    using namespace cyber::sandbox;
    namespace fs = std::filesystem;

    const fs::path base = fs::current_path() / "build" / "control_sandbox_scratch" / "test_composed_sandbox_nnp";
    const fs::path scratch = base / "scratch";
    std::error_code ec;
    fs::remove_all(base, ec);
    fs::create_directories(scratch, ec);

    SandboxPolicy policy;
    policy.scratch_paths = {scratch.string()};
    policy.enable_seccomp = false;
    policy.enable_rlimits = false;

    auto res = run_in_sandbox_jail(policy, []() -> int {
        if (::prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) return 90;
        /* Once set it must be impossible to clear (blocks setuid escalation). */
        if (::prctl(PR_SET_NO_NEW_PRIVS, 0, 0, 0, 0) == 0) return 91;
        return 0;
    });

    CHECK(res.ok, "composed jail failed: " + res.error);
    CHECK(res.exit_code == 0, "no_new_privs must be set and unremovable, got " +
                                 std::to_string(res.exit_code));

    fs::remove_all(base, ec);
    return true;
}

bool test_composed_sandbox_fail_closed() {
    using namespace cyber::sandbox;
    namespace fs = std::filesystem;

    const fs::path base = fs::current_path() / "build" / "control_sandbox_scratch" / "test_composed_sandbox_failclosed";
    const fs::path scratch = base / "scratch";
    std::error_code ec;
    fs::remove_all(base, ec);
    fs::create_directories(scratch, ec);

    SandboxPolicy policy;
    policy.scratch_paths = {scratch.string()};
    policy.enable_seccomp = false;
    policy.enable_rlimits = false;
    policy.landlock.read_only_paths = {(base / "does_not_exist").string()};

    auto res = run_in_sandbox_jail(policy, [&]() -> int {
        int fd = ::open((scratch / "child_ran.txt").c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd >= 0) ::close(fd);
        return 0;
    });

    CHECK(!res.ok, "a jail that cannot be applied must fail closed");
    CHECK(res.exit_code == 126, "failed jail child must exit 126, got " +
                                    std::to_string(res.exit_code));
    CHECK(res.sandbox_error != SandboxError::None, "failure must carry a typed sandbox error");
    CHECK(!fs::exists(scratch / "child_ran.txt"), "child_fn must NOT run when the jail fails");

    fs::remove_all(base, ec);
    return true;
}

bool test_composed_sandbox_twice() {
    using namespace cyber::sandbox;
    namespace fs = std::filesystem;

    const fs::path base = fs::current_path() / "build" / "control_sandbox_scratch" / "test_composed_sandbox_twice";
    const fs::path scratch = base / "scratch";
    std::error_code ec;
    fs::remove_all(base, ec);
    fs::create_directories(scratch, ec);

    SandboxPolicy policy;
    policy.scratch_paths = {scratch.string()};
    policy.enable_seccomp = false;
    policy.enable_rlimits = false;

    auto res = run_in_sandbox_jail(policy, [&]() -> int {
        SandboxResult second = apply_sandbox(policy);
        return (second.error == SandboxError::AlreadyApplied) ? 0 : 1;
    });

    CHECK(res.ok, "composed jail failed: " + res.error);
    CHECK(res.exit_code == 0, "second apply must be typed AlreadyApplied, got " +
                                 std::to_string(res.exit_code));

    fs::remove_all(base, ec);
    return true;
}

bool test_composed_sandbox_after_exec() {
    using namespace cyber::sandbox;
    namespace fs = std::filesystem;

    const fs::path base = fs::current_path() / "build" / "control_sandbox_scratch" / "test_composed_sandbox_afterexec";
    const fs::path scratch = base / "scratch";
    std::error_code ec;
    fs::remove_all(base, ec);
    fs::create_directories(scratch, ec);

    const fs::path exe = fs::read_symlink("/proc/self/exe", ec);
    CHECK(!ec && !exe.empty(), "cannot resolve /proc/self/exe");

    const pid_t pid = ::fork();
    CHECK(pid >= 0, "fork failed");
    if (pid == 0) {
        SandboxPolicy p;
        p.landlock.read_only_paths = {"/"};
        p.scratch_paths = {scratch.string()};
        p.enable_rlimits = false;
        SandboxResult r = apply_sandbox(p);
        if (!r.ok) ::_exit(125);
        ::execl(exe.c_str(), exe.c_str(), "--after-exec-probe", nullptr);
        ::_exit(124);
    }

    int status = 0;
    ::waitpid(pid, &status, 0);
    CHECK(WIFEXITED(status), "after-exec probe did not exit normally");
    const int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    CHECK(code == 0, "apply after exec must report typed AfterExec, got " + std::to_string(code));

    fs::remove_all(base, ec);
    return true;
}

bool test_composed_sandbox_rlimits() {
    using namespace cyber::sandbox;
    namespace fs = std::filesystem;

    const fs::path base = fs::current_path() / "build" / "control_sandbox_scratch" / "test_composed_sandbox_rlimit";
    const fs::path scratch = base / "scratch";
    std::error_code ec;
    fs::remove_all(base, ec);
    fs::create_directories(scratch, ec);

    SandboxPolicy policy;
    policy.scratch_paths = {scratch.string()};
    policy.enable_seccomp = false;
    policy.enable_rlimits = true;
    policy.rlimits = SandboxRlimits{};
    policy.rlimits.address_space_bytes = 0;
    policy.rlimits.cpu_seconds = 0;
    policy.rlimits.file_size_bytes = 0;
    policy.rlimits.open_files = 8; /* lower than the inherited hard limit */

    auto res = run_in_sandbox_jail(policy, [&]() -> int {
        int held[64];
        int opened = 0;
        for (int i = 0; i < 64; ++i) {
            const std::string p = (scratch / ("f" + std::to_string(i))).string();
            int fd = ::open(p.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
            if (fd < 0) {
                if (errno == EMFILE) break;
                return 91;
            }
            held[opened++] = fd;
        }
        for (int i = 0; i < opened; ++i) ::close(held[i]);
        /* The cap must bite: 64 opens cannot all succeed under RLIMIT_NOFILE=8. */
        return (opened < 64) ? 0 : 90;
    });

    CHECK(res.ok, "composed jail failed: " + res.error);
    CHECK(res.exit_code == 0, "RLIMIT_NOFILE must cap opens, got " +
                                 std::to_string(res.exit_code));

    fs::remove_all(base, ec);
    return true;
}

bool test_composed_sandbox_determinism() {
    using namespace cyber::sandbox;
    namespace fs = std::filesystem;

    const fs::path base = fs::current_path() / "build" / "control_sandbox_scratch" / "test_composed_sandbox_det";
    const fs::path scratch = base / "scratch";
    std::error_code ec;
    fs::remove_all(base, ec);
    fs::create_directories(scratch, ec);

    SandboxPolicy policy;
    policy.scratch_paths = {scratch.string()};
    policy.enable_seccomp = true;
    policy.enable_rlimits = false;
    policy.landlock.read_only_paths.clear();

    int codes[3] = {-1, -1, -1};
    std::string contents[3];
    for (int i = 0; i < 3; ++i) {
        auto res = run_in_sandbox_jail(policy, [&]() -> int {
            int fd = ::open((scratch / "det.txt").c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
            if (fd < 0) return 90;
            if (::write(fd, "det", 3) != 3) {
                ::close(fd);
                return 91;
            }
            ::close(fd);
            return 7;
        });
        CHECK(res.ok, "composed jail failed: " + res.error);
        codes[i] = res.exit_code;
        contents[i] = read_small_file(scratch / "det.txt");
    }

    CHECK(codes[0] == 7 && codes[1] == 7 && codes[2] == 7, "exit codes must be deterministic");
    CHECK(contents[0] == "det" && contents[0] == contents[1] && contents[1] == contents[2],
          "scratch output must be deterministic");

    fs::remove_all(base, ec);
    return true;
}

bool test_composed_sandbox_capability_nodata() {
    using namespace cyber::sandbox;

    SandboxCapability cap = sandbox_capability();
    std::cout << "  [INFO] sandbox capability (landlock ABI " << cap.landlock_abi
              << "): " << cap.summary << "\n";

    CHECK(cap.landlock_fs.status != MechanismStatus::Unsupported,
          "Landlock FS should be supported here: " + cap.landlock_fs.reason);
    CHECK(cap.seccomp.enforced, "seccomp should be supported here: " + cap.seccomp.reason);
    CHECK(cap.no_new_privs.enforced, "no_new_privs must be supported");
    CHECK(cap.fully_enforced == (cap.summary.rfind("ENFORCED", 0) == 0),
          "summary must agree with fully_enforced");

    MechanismReport nodata = classify_mechanism("seccomp", true, false, ENOSYS, "not configured");
    CHECK(nodata.status == MechanismStatus::Unsupported && !nodata.enforced,
          "an unsupported mechanism must never be reported as enforced");
    CHECK(nodata.reason.rfind("NODATA:seccomp:", 0) == 0,
          "an unsupported mechanism must be typed NODATA");

    MechanismReport not_req = classify_mechanism("seccomp", false, false, 0, "");
    CHECK(not_req.status == MechanismStatus::NotRequested && !not_req.enforced,
          "an unrequested mechanism must be NotRequested");

    MechanismReport ok = classify_mechanism("seccomp", true, true, 0, "");
    CHECK(ok.status == MechanismStatus::Supported && ok.enforced,
          "a supported mechanism must be enforced");
    return true;
}

bool cw_overlayfs_ban() {
    using namespace cyber::sandbox;

    static_assert(!kAllowOverlayFs, "Static OverlayFS ban must hold");

    CHECK(validate_mount_request("overlay", "/workspace") == "RED:OVERLAYFS_BANNED",
          "validate_mount_request('overlay') must return RED:OVERLAYFS_BANNED");
    CHECK(validate_mount_request("OverlayFS", "/workspace") == "RED:OVERLAYFS_BANNED",
          "validate_mount_request('OverlayFS') must return RED:OVERLAYFS_BANNED");
    CHECK(validate_mount_request("btrfs", "/workspace") == "OK",
          "btrfs should be allowed");

    auto cow = create_shadow_workspace("build/nonexistent_src", "build/nonexistent_dst",
                                       WorkspaceBackend::OVERLAYFS);
    CHECK(!cow.ok && cow.error_code == "RED:OVERLAYFS_BANNED",
          "create_shadow_workspace(OVERLAYFS) must fail closed with RED:OVERLAYFS_BANNED");

    return true;
}

bool test_cow_clone_and_diff_cutwire() {
    using namespace cyber::sandbox;
    namespace fs = std::filesystem;

    const fs::path base = fs::current_path() / "build" / "control_sandbox_scratch" / "test_cow_diff";
    const fs::path src = base / "src";
    const fs::path dst = base / "dst";
    std::error_code ec;
    fs::remove_all(base, ec);
    fs::create_directories(src / "sub", ec);
    {
        std::ofstream(src / "a.txt") << "hello_world";
        std::ofstream(src / "sub" / "b.txt") << "nested_data";
    }

    auto cow = create_shadow_workspace(src.string(), dst.string(), WorkspaceBackend::FICLONE_COW);
    CHECK(cow.ok && (cow.files_cloned_ficlone + cow.files_copied_fallback) == 2,
          "Shadow workspace clone must clone/copy 2 files");
    CHECK(fs::exists(dst / "a.txt") && fs::exists(dst / "sub" / "b.txt"),
          "Cloned files must exist in destination");

    /* Diff-Cutwire PASS: patched -> GREEN, reverted -> RED */
    bool patched = false;
    auto dc_pass = verify_diff_cutwire(
        dst.string(),
        [&](const std::string&) { patched = true; return true; },
        [&](const std::string&) { patched = false; return true; },
        [&](const std::string&) { return patched; });
    CHECK(dc_pass.status == DiffCutwireStatus::PASSED && dc_pass.patched_green && dc_pass.reverted_red,
          "Diff-Cutwire valid case must PASS");

    /* Diff-Cutwire FAIL: tests stay GREEN after revert -> DIFF_CUTWIRE_FAILED */
    auto dc_fail = verify_diff_cutwire(
        dst.string(),
        [&](const std::string&) { return true; },
        [&](const std::string&) { return true; },
        [&](const std::string&) { return true; });
    CHECK(dc_fail.status == DiffCutwireStatus::DIFF_CUTWIRE_FAILED &&
          dc_fail.status_code == "DIFF_CUTWIRE_FAILED",
          "Uncoupled tests must fail with DIFF_CUTWIRE_FAILED");

    fs::remove_all(base, ec);
    return true;
}

bool test_band1_absent_queueing_input() {
    using namespace cyber::control;

    CyberneticGovernor gov;
    const FastReflexSample absent{};
    const auto d_absent = gov.evaluate_band1(absent);
    CHECK(d_absent.nodata_reason == "NODATA:queueing-input-absent",
          "Absent lambda/L must be reported as NODATA:queueing-input-absent");
    CHECK(d_absent.wip_cap == kWipMin,
          "Absent queueing input must fall back to the WIP floor, not a guessed cap");

    FastReflexSample present{};
    present.lambda_seal_per_hour = 5.0;
    present.l_target_hours = 2.0;
    const auto d_present = gov.evaluate_band1(present);
    CHECK(d_present.nodata_reason.empty(), "Measured lambda/L must not be NODATA");
    CHECK(d_present.wip_cap == 10, "floor(5*2) == 10 when lambda/L are measured");
    return true;
}

bool test_quench_latch_hysteresis_and_lease_conflict() {
    using namespace cyber::control;

    CyberneticGovernor gov;
    CHECK(gov.lease_conflict_count() == 0, "No lease conflicts initially");
    gov.note_lease_conflict();
    CHECK(gov.lease_conflict_count() == 1,
          "note_lease_conflict must increment the real counter (not never)");
    CHECK(CyberneticGovernor::compute_plasma_q(0, 0, 2) < 1.0,
          "Lease conflicts must reduce plasma q");

    const auto st_enter = gov.evaluate_plasma(0, 4, 0); /* q = 1/5 = 0.20 */
    CHECK(st_enter.quenched && gov.quench_active(), "q < 0.35 must enter quench");
    CHECK(gov.effective_wip_cap() == 1, "Quench must clamp the WIP actuator to 1");

    const auto st_mid = gov.evaluate_plasma(0, 1, 0); /* q = 0.50, inside deadband */
    CHECK(st_mid.q_stability > kPlasmaQuenchQ && st_mid.q_stability < kPlasmaReleaseQ,
          "q must be inside the hysteresis deadband");
    CHECK(st_mid.quenched && gov.quench_active(),
          "Quench must stay latched inside the deadband (no chatter)");

    const auto st_exit = gov.evaluate_plasma(10, 0, 0); /* q = 11 */
    CHECK(!st_exit.quenched && !gov.quench_active(),
          "q > 0.55 must release the quench latch");
    return true;
}

bool test_viability_kernel_typed_reasons() {
    using namespace cyber::control;

    ViabilityKernel kernel;
    ViabilityState ok;
    ok.rss_mib = 100.0;
    ok.vram_mib = 1024.0;
    ok.wip = 4.0;
    ok.queue_depth = 8.0;
    ok.temp_c = 55.0;
    ok.error_rate = 0.01;
    CHECK(kernel.check(ok).admissible, "Nominal state must be admissible");

    ViabilityState rss_bad = ok;
    rss_bad.rss_mib = kRssCeilingMib + 1.0;
    const auto d_rss = kernel.check(rss_bad);
    CHECK(!d_rss.admissible && d_rss.violated_constraint == "RSS_CEILING",
          "RSS violation must be typed RSS_CEILING");

    ViabilityState wip_bad = ok;
    wip_bad.wip = static_cast<double>(kWipMax) + 1.0;
    const auto d_wip = kernel.check(wip_bad);
    CHECK(!d_wip.admissible && d_wip.violated_constraint == "WIP_CAP",
          "WIP violation must be typed WIP_CAP");

    kernel.set_limit("wip", 2.0);
    ViabilityState wip2 = ok;
    wip2.wip = 3.0;
    CHECK(kernel.check(wip2).violated_constraint == "WIP_CAP",
          "set_limit must tighten the hard bound");
    return true;
}

bool test_viability_envelope_8gib_machine() {
    using namespace cyber::control;

    cyber::hardware::HardwareCaps caps{};
    caps.total_ram_bytes = 8ULL * 1024ULL * 1024ULL * 1024ULL; /* 8 GiB measured */

    const ViabilityEnvelope env = derive_viability_envelope(caps, 8.0);
    CHECK(env.rss_ceiling_mib > kRssCeilingMib,
          "8 GiB machine must derive a ceiling above the old 250 MiB floor");
    CHECK(env.rss_ceiling_mib <= 8.0 * 1024.0,
          "derived ceiling must stay within the declared 8 GiB ceiling");
    CHECK(std::fabs(env.rss_trim_mib - kViabilityTrimFraction * env.rss_ceiling_mib) <= 1e-9,
          "trim must be exactly 0.8 * ceiling");
    CHECK(env.basis.find("total_mib=") != std::string::npos &&
              env.basis.find("declared_mib=") != std::string::npos &&
              env.basis.find("ceiling_fraction=") != std::string::npos,
          "basis must record the measured inputs and the fractions used");
    return true;
}

bool test_viability_envelope_small_machine_floor() {
    using namespace cyber::control;

    cyber::hardware::HardwareCaps caps{};
    caps.total_ram_bytes = 512ULL * 1024ULL * 1024ULL; /* 512 MiB measured */

    const ViabilityEnvelope env = derive_viability_envelope(caps, 8.0);
    CHECK(env.rss_ceiling_mib == kMinRssCeilingMib,
          "512 MiB machine must stay at the 250 MiB absolute floor");
    CHECK(std::fabs(env.rss_trim_mib - kRssTrimMib) <= 1e-9,
          "512 MiB machine trim must stay at 200 MiB");
    return true;
}

bool test_viability_envelope_unmeasurable() {
    using namespace cyber::control;

    cyber::hardware::HardwareCaps caps{};
    caps.mark_nodata(cyber::hardware::HwField::TotalRam);

    const ViabilityEnvelope env = derive_viability_envelope(caps, 0.0);
    CHECK(env.rss_ceiling_mib == kRssCeilingMib,
          "unmeasurable machine must keep the 250 MiB ceiling");
    CHECK(env.rss_trim_mib == kRssTrimMib,
          "unmeasurable machine must keep the 200 MiB trim");
    CHECK(env.basis == "NODATA:hardware-unmeasurable:conservative-default",
          "unmeasurable machine must carry the typed NODATA basis");
    return true;
}

bool test_viability_kernel_from_envelope() {
    using namespace cyber::control;

    ViabilityEnvelope env;
    env.rss_ceiling_mib = 300.0;
    env.rss_trim_mib = kViabilityTrimFraction * env.rss_ceiling_mib;
    env.basis = "test:explicit-envelope";

    ViabilityKernel kernel(env);
    CHECK(kernel.limit("rss_mib") == env.rss_ceiling_mib,
          "kernel RSS limit must come from the envelope, not a constant");

    ViabilityState state;
    state.rss_mib = env.rss_ceiling_mib - 1.0;
    CHECK(kernel.check(state).admissible, "below the envelope ceiling is admissible");

    state.rss_mib = env.rss_ceiling_mib + 1.0;
    const auto refused = kernel.check(state);
    CHECK(!refused.admissible && refused.violated_constraint == "RSS_CEILING",
          "above the envelope ceiling must be refused with RSS_CEILING");

    LyapunovGovernor lyap(env);
    ViabilityState at_trim;
    at_trim.rss_mib = env.rss_trim_mib;
    CHECK(lyap.kappa(at_trim) == 0.0,
          "the Lyapunov RSS safe reference must be the envelope trim value");
    ViabilityState above_trim = at_trim;
    above_trim.rss_mib = env.rss_trim_mib + 1.0;
    CHECK(lyap.kappa(above_trim) > 0.0,
          "above the envelope trim must increase kappa (reference is not a separate constant)");
    return true;
}

bool test_lyapunov_governor_accept_reject() {
    using namespace cyber::control;

    LyapunovGovernor lyap;
    ViabilityState current;
    current.error_rate = 0.8; /* kappa ~1.25, outside the safe basin */

    ViabilityState proposed = current;
    proposed.error_rate = 0.9; /* kappa increases and stays above the safe ceiling */
    std::string why;
    CHECK(lyap.kappa(proposed) > lyap.kappa(current), "kappa must increase for error 0.8 -> 0.9");
    CHECK(!lyap.admits(current, proposed, &why),
          "kappa-increasing transition outside the safe basin must be rejected");
    CHECK(why.find("LYAPUNOV_INCREASE") != std::string::npos,
          "Rejection must carry a typed LYAPUNOV_INCREASE reason");

    proposed.error_rate = 0.6; /* kappa decreases */
    why.clear();
    CHECK(lyap.kappa(proposed) < lyap.kappa(current), "kappa must decrease for error 0.8 -> 0.6");
    CHECK(lyap.admits(current, proposed, &why),
          "kappa-decreasing transition must be admitted");
    CHECK(why.empty(), "Admitted transition must not carry a rejection reason");

    ViabilityState c2;
    c2.wip = 10.0;
    ViabilityState p2;
    p2.wip = 11.0;
    CHECK(lyap.kappa(p2) > lyap.kappa(c2), "kappa must increase for WIP 10 -> 11");
    CHECK(lyap.admits(c2, p2, &why),
          "kappa-increasing move inside the documented safe basin is admitted");
    return true;
}

/* ============================================================================
 * 5. Band-1 queueing estimator
 * ============================================================================ */

constexpr uint64_t kOneMinuteNs = 60'000'000'000ULL;

void feed_queueing_intervals(cyber::control::QueueingEstimator& est,
                             uint64_t& seals,
                             uint64_t& t_ns,
                             uint64_t seals_per_interval,
                             double sojourn_hours,
                             uint64_t queue_depth,
                             int intervals) {
    for (int i = 0; i < intervals; ++i) {
        seals += seals_per_interval;
        t_ns += kOneMinuteNs;
        est.observe(seals, queue_depth, sojourn_hours, t_ns);
    }
}

bool test_queueing_estimator_nodata() {
    using namespace cyber::control;

    QueueingEstimator est;
    const auto empty = est.sample();
    CHECK(!empty.measured, "No observations must not be MEASURED");
    CHECK(empty.nodata_reason == "NODATA:queueing-input-absent",
          "No observations must report NODATA:queueing-input-absent");
    CHECK(empty.wip == 0.0, "No observations must not invent a WIP value");

    CyberneticGovernor gov;
    const auto d = gov.evaluate_band1(FastReflexSample{}, empty);
    CHECK(d.wip_cap == kWipMin, "NODATA Band 1 must keep the safe WIP floor");
    CHECK(d.nodata_reason == "NODATA:queueing-input-absent",
          "NODATA Band 1 decision must carry the typed reason");
    CHECK(!d.queueing_measured && d.estimated_wip == 0.0,
          "NODATA Band 1 decision must not report a measured estimate");

    /* A single observation is only a baseline: still not enough. */
    est.observe(1, 0, 0.5, 1'000'000'000ULL);
    CHECK(!est.sample().measured, "A baseline-only observation must not be MEASURED");

    /* One completed interval is still below kMinObservations: the typed reason
     * must survive all the way through Band 1, not collapse to input-absent. */
    est.observe(2, 0, 0.5, 2'000'000'000ULL);
    const auto few = est.sample();
    CHECK(!few.measured && few.nodata_reason == "NODATA:queueing-insufficient-observations",
          "Below kMinObservations must report NODATA:queueing-insufficient-observations");
    const auto d_few = gov.evaluate_band1(FastReflexSample{}, few);
    CHECK(d_few.wip_cap == kWipMin && d_few.nodata_reason == few.nodata_reason,
          "Band 1 must propagate the estimator's typed NODATA reason");
    return true;
}

bool test_queueing_estimator_little_crosscheck() {
    using namespace cyber::control;

    /* Generator: 60 seals/h, sojourn 0.01 h => L = 0.6, but the measured mean
     * queue depth is 100. L < Q is impossible, so the sample is rejected. */
    QueueingEstimator est;
    uint64_t seals = 0;
    uint64_t t_ns = 0;
    feed_queueing_intervals(est, seals, t_ns, 1, 0.01, 100, 5);

    const auto s = est.sample();
    CHECK(!s.measured, "L below the measured queue depth must not be MEASURED");
    CHECK(s.nodata_reason == "NODATA:queueing-little-inconsistent",
          "Little cross-check failure must be typed NODATA:queueing-little-inconsistent");
    CHECK(s.wip == 0.0, "A rejected sample must not expose an invented WIP");

    CyberneticGovernor gov;
    const auto d = gov.evaluate_band1(FastReflexSample{}, s);
    CHECK(d.wip_cap == kWipMin && d.nodata_reason == "NODATA:queueing-little-inconsistent",
          "Band 1 must keep the floor and the typed Little-inconsistency reason");
    return true;
}

bool test_queueing_estimator_steady_state() {
    using namespace cyber::control;

    /* Generator: 1 seal/min = 60 seals/h, sojourn 0.5 h, queue depth 5. */
    QueueingEstimator est;
    uint64_t seals = 0;
    uint64_t t_ns = 0;
    feed_queueing_intervals(est, seals, t_ns, 1, 0.5, 5, 30);

    const auto s = est.sample();
    CHECK(s.measured, "Steady-state estimator must be MEASURED after enough intervals");
    CHECK(std::fabs(s.lambda_seal_per_hour - 60.0) / 60.0 <= 0.10,
          "Estimated lambda must be within 10% of the 60/h generator");
    CHECK(std::fabs(s.mean_sojourn_hours - 0.5) / 0.5 <= 0.10,
          "Estimated sojourn must be within 10% of the 0.5 h generator");
    CHECK(std::fabs(s.wip - s.lambda_seal_per_hour * s.mean_sojourn_hours) <= 1e-9,
          "Little's law must hold: L == lambda * W");
    CHECK(s.queue_depth > 0.0 && s.wip >= s.queue_depth,
          "Little estimate must cross-check against the mean queue depth");
    return true;
}

bool test_queueing_estimator_regime_shift() {
    using namespace cyber::control;

    QueueingEstimator est;
    uint64_t seals = 0;
    uint64_t t_ns = 0;
    feed_queueing_intervals(est, seals, t_ns, 1, 0.5, 5, 20);
    const uint32_t changes_before = est.change_points();

    /* 2x arrival rate: CUSUM must alarm and the EWMA must re-converge. */
    feed_queueing_intervals(est, seals, t_ns, 2, 0.5, 5, 40);
    const auto s = est.sample();
    CHECK(est.change_points() > changes_before,
          "A 2x rate shift must trigger the CUSUM change point");
    CHECK(s.measured, "Estimator must remain MEASURED after re-convergence");
    CHECK(std::fabs(s.lambda_seal_per_hour - 120.0) / 120.0 <= 0.10,
          "Post-shift lambda must re-converge within 10% of 120/h");
    CHECK(std::fabs(s.wip - s.lambda_seal_per_hour * s.mean_sojourn_hours) <= 1e-9,
          "Little's law must hold after the regime shift");
    return true;
}

bool find_repo_root(std::filesystem::path& out) {
    namespace fs = std::filesystem;
    std::error_code ec;
    std::vector<fs::path> starts;
    starts.push_back(fs::current_path(ec));
    const fs::path exe = fs::read_symlink("/proc/self/exe", ec);
    if (!ec && !exe.empty()) {
        starts.push_back(exe.parent_path());
    }
    for (fs::path p : starts) {
        for (int depth = 0; depth < 10 && !p.empty(); ++depth) {
            if (fs::exists(p / "src" / "surfaces" / "cyberd.cpp", ec)) {
                out = p;
                return true;
            }
            const fs::path parent = p.parent_path();
            if (parent == p) break;
            p = parent;
        }
    }
    return false;
}

bool test_no_hardcoded_queueing_constants() {
    namespace fs = std::filesystem;
    fs::path root;
    CHECK(find_repo_root(root), "Could not locate repository root for source scan");

    const char* files[] = {
        "src/surfaces/cyberd.cpp",
        "src/control/autonomous_pipeline.cpp",
        "src/control/governor.cpp",
    };
    for (const char* rel : files) {
        std::ifstream ifs(root / rel);
        CHECK(ifs.good(), std::string("Cannot open ") + rel);
        std::string line;
        int lineno = 0;
        while (std::getline(ifs, line)) {
            ++lineno;
            const bool lambda_const =
                line.find("lambda_seal_per_hour") != std::string::npos &&
                line.find("4.0") != std::string::npos;
            const bool lead_time_const =
                line.find("l_target_hours") != std::string::npos &&
                line.find("2.0") != std::string::npos;
            CHECK(!lambda_const && !lead_time_const,
                  std::string("Hardcoded queueing constant at ") + rel + ":" +
                      std::to_string(lineno));
        }
    }
    return true;
}

} // namespace

int main(int argc, char** argv) {
    /* Plan 15 canonical cut-wire mode: the mutation harness rebuilds this
     * binary with the RSS guard disabled and runs exactly this keyed check.
     * Detected mutation => RED:<canonical-id> and exit 1 (the cut leg). */
    if (const char* cut = std::getenv("CYBER_CUTWIRE_CUT")) {
        if (std::string(cut) == "CW_A12_VIABILITY_BYPASS") {
            using namespace cyber::control;
            ViabilityKernel kernel;
            ViabilityState ok;
            ok.rss_mib = 100.0;
            ok.vram_mib = 1024.0;
            ok.wip = 4.0;
            ok.queue_depth = 8.0;
            ok.temp_c = 55.0;
            ok.error_rate = 0.01;
            ViabilityState rss_bad = ok;
            rss_bad.rss_mib = kRssCeilingMib + 1.0;
            const ViabilityDecision d = kernel.check(rss_bad);
            if (d.admissible || d.violated_constraint != "RSS_CEILING") {
                std::cout << "RED:CW_A12_VIABILITY_BYPASS:"
                          << (d.admissible ? "rss-violation-admitted"
                                           : "untyped:" + d.violated_constraint)
                          << "\n";
                return 1;
            }
            std::cout << "CW_A12_VIABILITY_BYPASS: RSS violation typed RSS_CEILING\n";
            return 0;
        }
        std::cout << "NODATA:CW_CUT_UNKNOWN:" << cut << "\n";
        return 0;
    }

    /* Re-entry after execve(): the sandbox state (no_new_privs + seccomp +
     * Landlock) survives exec, so a second apply must be a typed AfterExec. */
    if (argc >= 2 && std::strcmp(argv[1], "--after-exec-probe") == 0) {
        cyber::sandbox::SandboxPolicy p;
        p.landlock.read_only_paths = {"/"};
        p.enable_rlimits = false;
        cyber::sandbox::SandboxResult r = cyber::sandbox::apply_sandbox(p);
        /* _exit, like the other jailed children: the inherited seccomp policy
         * denies ptrace, so LeakSanitizer's atexit stop-the-world would abort
         * ("LeakSanitizer does not work under ptrace") and overwrite this exit
         * code. Leak checking belongs to the main process, not to this probe. */
        ::_exit((r.error == cyber::sandbox::SandboxError::AfterExec) ? 0 : 1);
    }

    std::cout << "=== Cybernetic Harness v2 Phase 1B Control & Sandbox Unit Tests ===\n";

    run_test("CPN FSM Engines & Full 7-Phase Cycle", test_cpn_engines_and_full_cycle);
    run_test("Kahn Cycle Rejection, EscalationTicket & 6 Workflow Templates", test_kahn_cycle_rejection_and_escalation);
    run_test("3-Band Governor (Band 1 Reflex, Pillar Quotas, Byzantine CB, Quarantine, Band 3 Stop Authority)",
             test_governor_band1_band2_band3);
    run_test("CW_WIP_ROPE_OVERFLOW (500 READY tasks, active <= WIP_cap <= 16)", cw_wip_rope_overflow, true);
    run_test("CW_PLASMA_QUENCH (4 rollbacks -> q < 0.35 -> cap=1 + CYBER_EVT_PLASMA_QUENCH)", cw_plasma_quench, true);
    run_test("CW_REAP_VERIFYING_PID (220ms+ real worker exit rc=0 + 10,000-task stress)", cw_reap_verifying_pid, true);
    run_test("EntropyLoopGuard (>=12 repeated blocks at <=1.25 bits/token)", test_entropy_loop_guard);
    run_test("CW_LAMPORT_REPLAY_DIVERGE (1,000 events deterministic + 1-byte corruption -> RESUME_DIVERGED)",
             cw_lamport_replay_diverge, true);
    run_test("CW_WRITABLE_ORACLE_MOUNT (Landlock ABI 6 EACCES on protected_oracles + latency)",
             cw_writable_oracle_mount, true);
    run_test("Composed Jail: Landlock FS deny + scratch-only write", test_composed_sandbox_fs_and_scratch);
    run_test("Composed Jail: seccomp denies AF_INET/AF_INET6 socket + ptrace", test_composed_sandbox_network_and_ptrace_denied);
    run_test("Composed Jail: no_new_privs set and unremovable", test_composed_sandbox_no_new_privs);
    run_test("Composed Jail: fail-closed (child must not run when jail fails)", test_composed_sandbox_fail_closed);
    run_test("Composed Jail: second apply -> typed AlreadyApplied", test_composed_sandbox_twice);
    run_test("Composed Jail: apply after execve -> typed AfterExec", test_composed_sandbox_after_exec);
    run_test("Composed Jail: RLIMIT_NOFILE enforced", test_composed_sandbox_rlimits);
    run_test("Composed Jail: deterministic exit code and scratch output", test_composed_sandbox_determinism);
    run_test("Composed Jail: capability report + typed NODATA classification", test_composed_sandbox_capability_nodata);
    run_test("CW_OVERLAYFS_BAN (static + runtime RED:OVERLAYFS_BANNED)", cw_overlayfs_ban, true);
    run_test("FICLONE CoW Workspace Fallback & Diff-Cutwire Verification", test_cow_clone_and_diff_cutwire);
    run_test("Band 1 Absent Queueing Input -> NODATA (no guessed WIP cap)", test_band1_absent_queueing_input);
    run_test("Plasma Quench Latch Hysteresis & Lease Conflict Counter", test_quench_latch_hysteresis_and_lease_conflict);
    run_test("Viability Kernel Typed Hard-Constraint Reasons", test_viability_kernel_typed_reasons);
    run_test("Viability Envelope: 8 GiB machine > 250 MiB floor and <= declared", test_viability_envelope_8gib_machine);
    run_test("Viability Envelope: 512 MiB machine stays at the 250 MiB floor", test_viability_envelope_small_machine_floor);
    run_test("Viability Envelope: unmeasurable machine keeps 250/200 + typed basis", test_viability_envelope_unmeasurable);
    run_test("Viability Kernel from envelope refuses above its ceiling", test_viability_kernel_from_envelope);
    run_test("Lyapunov Governor kappa-Decrease / Safe-Basin Admission", test_lyapunov_governor_accept_reject);
    run_test("Queueing Estimator NODATA -> Safe WIP Floor (no invented rate)", test_queueing_estimator_nodata);
    run_test("Queueing Estimator Little Cross-Check (L < Q -> typed NODATA)", test_queueing_estimator_little_crosscheck);
    run_test("Queueing Estimator Steady State (lambda/W within 10%, L=lambda*W)", test_queueing_estimator_steady_state);
    run_test("Queueing Estimator Regime Shift (CUSUM change point + re-convergence)", test_queueing_estimator_regime_shift);
    run_test("CW_QUEUEING_NO_HARDCODED_CONSTANTS (source scan)", test_no_hardcoded_queueing_constants, true);

    std::cout << "=== Summary: " << g_tests_passed << "/" << (g_tests_passed + g_tests_failed)
              << " tests passed (" << g_cutwires_passed << "/"
              << (g_cutwires_passed + g_cutwires_failed) << " cut-wires passed) ===\n";

    return (g_tests_failed == 0) ? 0 : 1;
}
