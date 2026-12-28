/*
 * CPN FSM transition laws (Plan 30 REQ-30-12/13, S02/S04).
 *
 *   - an illegal phase transition is rejected with a typed reason and the FSM
 *     does not move;
 *   - the T5 verify transition cannot seal without a judge: an empty judge
 *     plane or producer == judge is RED:SELF_GRADING (producer != judge);
 *   - a successful T5 seal carries a receipt, a refused verification carries a
 *     typed reason and routes to repair, never to SEAL_Q.
 *
 * Honest limit: T5VerifyInput (include/cyber/control.hpp, outside this lane)
 * has no separate judge-receipt field. The judge receipt here is the judge
 * plane identity plus the TransitionResult::receipt_sha256 issued only when the
 * transition is accepted.
 */

#include "cyber/control.hpp"
#include "cyber/core.hpp"

#include <cstdio>
#include <iostream>
#include <string>

using namespace cyber::control;

namespace {

int g_passed = 0;
int g_failed = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            std::cerr << "[FAIL] line " << __LINE__ << ": " #cond "\n";       \
            ++g_failed;                                                      \
        } else {                                                             \
            ++g_passed;                                                      \
        }                                                                    \
    } while (0)

T5VerifyInput passing_verify() {
    T5VerifyInput in;
    in.producer_plane = "synth_v1";
    in.judge_plane = "verifier_v2";
    in.sandbox_ok = true;
    in.werror_sanitizers_green = true;
    in.mull_mutation_kill_rate = 0.92;
    in.z3_pmu_roofline_pass = true;
    in.crit_high_sabotage_count = 0;
    in.task_id = "TASK-JUDGE-1";
    return in;
}

/* 1: an out-of-phase transition is a typed refusal, never a silent move. */
void test_illegal_transition_typed() {
    CpnFsm fsm; /* BOOT */
    T5VerifyInput t5 = passing_verify();
    const TransitionResult r5 = fsm.fire_t5_verify(t5);
    CHECK(!r5.fired);
    CHECK(r5.reject_reason == "INVALID_SOURCE_PLACE");
    CHECK(fsm.current_place() == CpnPlace::BOOT);

    T6SealEvolveInput t6;
    t6.result_sha256 = cyber::core::sha256_hex("x");
    t6.git_commit_ok = true;
    t6.pcsr_gnn_updated = true;
    t6.eye_tost_ratchet_ok = true;
    t6.map_elites_updated = true;
    const TransitionResult r6 = fsm.fire_t6_seal_evolve(t6);
    CHECK(!r6.fired);
    CHECK(r6.reject_reason == "INVALID_SOURCE_PLACE");
    CHECK(fsm.current_place() == CpnPlace::BOOT);
}

/* 2: T5 cannot produce a seal receipt without an independent judge. */
void test_t5_requires_judge() {
    {
        CpnFsm fsm(CpnPlace::VERIFYING_Q);
        T5VerifyInput in = passing_verify();
        in.judge_plane.clear(); /* no judge named */
        const TransitionResult r = fsm.fire_t5_verify(in);
        CHECK(!r.fired);
        CHECK(r.reject_reason == "RED:SELF_GRADING");
        CHECK(r.receipt_sha256.empty());
        CHECK(fsm.current_place() == CpnPlace::VERIFYING_Q);
    }
    {
        CpnFsm fsm(CpnPlace::VERIFYING_Q);
        T5VerifyInput in = passing_verify();
        in.judge_plane = in.producer_plane; /* the producer judging itself */
        const TransitionResult r = fsm.fire_t5_verify(in);
        CHECK(!r.fired);
        CHECK(r.reject_reason == "RED:SELF_GRADING");
        CHECK(r.receipt_sha256.empty());
        CHECK(fsm.current_place() == CpnPlace::VERIFYING_Q);
    }
    {
        CpnFsm fsm(CpnPlace::VERIFYING_Q);
        const TransitionResult r = fsm.fire_t5_verify(passing_verify());
        CHECK(r.fired);
        CHECK(r.to_place == CpnPlace::SEAL_Q);
        CHECK(r.receipt_type == "P5_VERIFY_RECEIPT");
        CHECK(!r.receipt_sha256.empty()); /* a seal is receipt-bound */
        CHECK(fsm.current_place() == CpnPlace::SEAL_Q);
    }
}

/* 3: a failed verification with an independent judge is typed and repairs. */
void test_t5_failure_typed() {
    CpnFsm fsm(CpnPlace::VERIFYING_Q);
    T5VerifyInput in = passing_verify();
    in.mull_mutation_kill_rate = 0.10; /* below the 0.85 hard bar */
    const TransitionResult r = fsm.fire_t5_verify(in);
    CHECK(r.fired);
    CHECK(r.to_place == CpnPlace::REPAIR_Q);
    CHECK(r.receipt_type == "P5_REPAIR_RECEIPT");
    CHECK(r.reject_reason == "RED:MUTATION_BELOW_85PCT");
    CHECK(fsm.current_place() == CpnPlace::REPAIR_Q);
}

/* 4: T6 names every failing leg instead of one anonymous refusal. */
void test_t6_names_each_failing_leg() {
    T6SealEvolveInput base;
    base.result_sha256 = cyber::core::sha256_hex("x");

    {
        CpnFsm fsm(CpnPlace::SEAL_Q);
        const TransitionResult r = fsm.fire_t6_seal_evolve(base);
        CHECK(!r.fired);
        CHECK(r.reject_reason ==
              "SEAL_PIPELINE_INCOMPLETE:git_commit,pcsr_gnn,eye_tost_ratchet,map_elites");
        CHECK(fsm.current_place() == CpnPlace::SEAL_Q);
    }
    {
        CpnFsm fsm(CpnPlace::SEAL_Q);
        T6SealEvolveInput in = base;
        in.git_commit_ok = true;
        in.pcsr_gnn_updated = true;
        in.eye_tost_ratchet_ok = true;
        const TransitionResult r = fsm.fire_t6_seal_evolve(in);
        CHECK(!r.fired);
        CHECK(r.reject_reason == "SEAL_PIPELINE_INCOMPLETE:map_elites");
        CHECK(fsm.current_place() == CpnPlace::SEAL_Q);
    }
    {
        CpnFsm fsm(CpnPlace::SEAL_Q);
        T6SealEvolveInput in = base;
        in.git_commit_ok = true;
        in.pcsr_gnn_updated = true;
        in.eye_tost_ratchet_ok = true;
        in.map_elites_updated = true;
        const TransitionResult r = fsm.fire_t6_seal_evolve(in);
        CHECK(r.fired);
        CHECK(r.to_place == CpnPlace::SEALED);
        CHECK(r.receipt_type == "P6_SEAL_RECEIPT");
        CHECK(fsm.current_place() == CpnPlace::SEALED);
    }
}

} // namespace

int main() {
    test_illegal_transition_typed();
    test_t5_requires_judge();
    test_t5_failure_typed();
    test_t6_names_each_failing_leg();
    std::printf("cpn_fsm: %d passed, %d failed\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
