/*
 * plan18_slo_driver.cpp - emits the Plan 18 SLO + ambiguity measurement as JSON.
 *
 * Runs the real deterministic conversation SLO harness twice with the same
 * configuration (so the sealed receipt can be checked for determinism) and
 * prints one JSON document with both sealed receipts, their in-process
 * verification results and the volatile latency telemetry.
 *
 * The output is consumed by scripts/verify/plan18_slo_ambiguity_gate.py, which
 * validates the bars and (with --seal) writes the SHA-bound closure receipt.
 */

#include "cyber/conversation_slo.hpp"

#include <cstdint>
#include <cstdio>
#include <string>

using namespace cyber::control;

int main() {
    const ConversationSloConfig config; /* defaults: 1,000 turns, all bars */
    const ConversationSloReport first  = run_conversation_slo(config);
    const ConversationSloReport second = run_conversation_slo(config);

    std::string slo_reason;
    const bool slo_verified = verify_conversation_slo_receipt(first, &slo_reason);
    std::string ambiguity_reason;
    const bool ambiguity_verified =
        verify_ambiguity_study_receipt(first.ambiguity, &ambiguity_reason);

    std::printf("{\"schema\":\"cyber.plan18_slo_driver.v1\"");
    std::printf(",\"turns\":%u", first.turns_executed);
    std::printf(",\"slo_ok\":%s", first.ok ? "true" : "false");
    std::printf(",\"slo_deterministic_ok\":%s",
                first.deterministic_ok ? "true" : "false");
    std::printf(",\"slo_receipt\":%s", first.receipt_json.c_str());
    std::printf(",\"slo_verify\":\"%s\"", slo_reason.c_str());
    std::printf(",\"slo_verified\":%s", slo_verified ? "true" : "false");
    std::printf(",\"ambiguity_receipt\":%s", first.ambiguity.receipt_json.c_str());
    std::printf(",\"ambiguity_verify\":\"%s\"", ambiguity_reason.c_str());
    std::printf(",\"ambiguity_verified\":%s",
                ambiguity_verified ? "true" : "false");
    std::printf(",\"determinism\":{\"run1_receipt_sha256\":\"%s\"",
                first.receipt_sha256.c_str());
    std::printf(",\"run2_receipt_sha256\":\"%s\"", second.receipt_sha256.c_str());
    std::printf(",\"identical\":%s}",
                first.receipt_sha256 == second.receipt_sha256 ? "true" : "false");
    std::printf(",\"latency_volatile\":{\"sealed\":false");
    std::printf(",\"n\":%llu",
                static_cast<unsigned long long>(first.turn_latency.n));
    std::printf(",\"p50_ns\":%llu",
                static_cast<unsigned long long>(first.turn_latency.p50_ns));
    std::printf(",\"p95_ns\":%llu",
                static_cast<unsigned long long>(first.turn_latency.p95_ns));
    std::printf(",\"p99_ns\":%llu",
                static_cast<unsigned long long>(first.turn_latency.p99_ns));
    std::printf(",\"max_ns\":%llu",
                static_cast<unsigned long long>(first.turn_latency.max_ns));
    std::printf(",\"status\":\"%s\"}", first.turn_latency.status.c_str());
    std::printf("}\n");
    return 0;
}
