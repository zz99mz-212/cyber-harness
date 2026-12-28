// tests/test_controller_arbiter.cpp - Plan 12 CP7 (audit task 3).
//
// Groups:
//   1. total order: SAFETY > FREEZE > VETO > CAP(min) > SETPOINT, with CAP
//      composing by min and clamping a setpoint.
//   2. permutation invariance: every permutation of a proposal multiset
//      yields the identical final action and control receipt.
//   3. dual authority: equal-class, equal-priority, different-controller,
//      different-value proposals are rejected (typed, sorted reason); CAP is
//      exempt because min is commutative.
//   4. actuator write guard: a write without a matching, verifiable receipt
//      is refused and ActuatorBus records only accepted writes.
//   5. receipt verification: canonical JSON has distinct producer/judge and
//      the SHA is over exactly those bytes; tampering is detected.
//   6. resolve_all: one action per actuator, ascending, independent groups.
//   7. dwell guard: no flap inside the deadband or before min dwell.
//
// Build (registration pending):
//   g++ $CXXFLAGS -Iinclude tests/test_controller_arbiter.cpp
//       src/control/controller_arbiter.cpp src/control/setpoint_registry.cpp
//       -Lbuild -lcyber_harness -Wl,-rpath,$PWD/build
//       -ldl -lpthread -lssl -lcrypto -lsqlite3 -lz3 -lz
//       -o <scratch>/test_controller_arbiter

#include "cyber/controller_arbiter.hpp"
#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <iostream>
#include <numeric>
#include <string>
#include <vector>

using namespace cyber::control;

namespace {

int g_passed = 0;
int g_failed = 0;

#define CHECK(cond, msg)                                                              \
    do {                                                                              \
        if (!(cond)) {                                                                \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << (msg)    \
                      << "\n";                                                        \
            ++g_failed;                                                               \
            return false;                                                             \
        }                                                                             \
    } while (0)

ControllerProposal prop(CvrId actuator, ProposalKind kind, double value,
                        int32_t priority, uint32_t controller) {
    ControllerProposal p;
    p.actuator = actuator;
    p.kind = kind;
    p.value = value;
    p.priority_q16 = priority;
    p.controller_id = controller;
    return p;
}

FinalAction resolve_one(const ControllerArbiter& arbiter, ControllerProposal p) {
    const std::array<ControllerProposal, 1> one = {std::move(p)};
    return arbiter.resolve(one);
}

bool same_action(const FinalAction& a, const FinalAction& b) {
    return a.valid == b.valid && a.actuator == b.actuator && a.value == b.value &&
           a.winning_kind == b.winning_kind &&
           a.winning_controller == b.winning_controller &&
           a.contributing_controllers == b.contributing_controllers &&
           a.code == b.code && a.reason == b.reason &&
           a.proposals_sha256 == b.proposals_sha256 &&
           a.control_receipt_json == b.control_receipt_json &&
           a.control_receipt_sha256 == b.control_receipt_sha256;
}

// ---------------------------------------------------------------- group 1 --

bool test_total_order() {
    const ControllerArbiter arbiter;
    const CvrId actuator = CvrId::kWipCap;

    // SAFETY beats every lower class.
    std::vector<ControllerProposal> proposals = {
        prop(actuator, ProposalKind::kSetpoint, 12.0, 100, 1),
        prop(actuator, ProposalKind::kCap, 10.0, 100, 2),
        prop(actuator, ProposalKind::kVeto, 0.0, 100, 3),
        prop(actuator, ProposalKind::kFreeze, 8.0, 100, 4),
        prop(actuator, ProposalKind::kSafety, 4.0, 100, 5),
    };
    FinalAction action = arbiter.resolve(proposals);
    CHECK(action.valid && action.winning_kind == ProposalKind::kSafety,
          "safety wins");
    CHECK(action.value == 4.0 && action.winning_controller == 5, "safety value");

    // Without safety, freeze wins over veto.
    proposals.pop_back();
    action = arbiter.resolve(proposals);
    CHECK(action.valid && action.winning_kind == ProposalKind::kFreeze && action.value == 8.0,
          "freeze beats veto");

    // Without freeze, veto rejects.
    proposals.pop_back();
    action = arbiter.resolve(proposals);
    CHECK(!action.valid && action.code == "ARBITER_VETO", "veto rejects");

    // Without veto, cap min-composes and clamps the setpoint.
    proposals.pop_back();
    action = arbiter.resolve(proposals);
    CHECK(action.valid && action.winning_kind == ProposalKind::kCap, "cap wins");
    CHECK(action.value == 10.0, "cap is the min");

    // A higher-priority, lower setpoint than the cap wins the clamp.
    proposals.push_back(prop(actuator, ProposalKind::kSetpoint, 6.0, 200, 9));
    action = arbiter.resolve(proposals);
    CHECK(action.value == 6.0 && action.winning_controller == 9, "setpoint clamps under cap");

    // Setpoint alone.
    proposals.clear();
    proposals.push_back(prop(actuator, ProposalKind::kSetpoint, 7.5, 1, 9));
    action = arbiter.resolve(proposals);
    CHECK(action.valid && action.winning_kind == ProposalKind::kSetpoint &&
              action.value == 7.5,
          "setpoint alone");
    return true;
}

bool test_invalid_proposals() {
    const ControllerArbiter arbiter;
    const CvrId actuator = CvrId::kWipCap;

    FinalAction action = arbiter.resolve({});
    CHECK(!action.valid && action.code == "ARBITER_NO_PROPOSAL", "empty is typed");

    const std::array<ControllerProposal, 1> anonymous = {
        prop(actuator, ProposalKind::kSetpoint, 1.0, 1, 0)};
    action = arbiter.resolve(anonymous);
    CHECK(action.code == "ARBITER_INVALID_PROPOSAL" &&
              action.reason.find("anonymous-controller") != std::string::npos,
          "anonymous controller refused");

    const std::array<ControllerProposal, 1> bad_kind = {
        prop(actuator, ProposalKind::kCount, 1.0, 1, 1)};
    action = arbiter.resolve(bad_kind);
    CHECK(action.code == "ARBITER_INVALID_PROPOSAL" &&
              action.reason.find("kind") != std::string::npos,
          "invalid kind refused");

    const std::array<ControllerProposal, 1> nonfinite = {
        prop(actuator, ProposalKind::kSetpoint, std::nan(""), 1, 1)};
    action = arbiter.resolve(nonfinite);
    CHECK(action.code == "ARBITER_INVALID_PROPOSAL" &&
              action.reason.find("nonfinite-value") != std::string::npos,
          "non-finite value refused");

    const std::array<ControllerProposal, 2> two_actuators = {
        prop(CvrId::kWipCap, ProposalKind::kSetpoint, 1.0, 1, 1),
        prop(CvrId::kPlasmaQ, ProposalKind::kSetpoint, 1.0, 1, 1)};
    action = arbiter.resolve(two_actuators);
    CHECK(action.code == "ARBITER_MULTIPLE_ACTUATORS", "mixed actuators refused");
    return true;
}

// ---------------------------------------------------------------- group 2 --
bool test_permutation_invariance() {
    const ControllerArbiter arbiter;
    std::vector<ControllerProposal> base = {
        prop(CvrId::kWipCap, ProposalKind::kSetpoint, 12.0, 10, 1),
        prop(CvrId::kWipCap, ProposalKind::kCap, 9.0, 5, 2),
        prop(CvrId::kWipCap, ProposalKind::kCap, 11.0, 7, 3),
        prop(CvrId::kWipCap, ProposalKind::kSetpoint, 6.0, 20, 4),
        prop(CvrId::kWipCap, ProposalKind::kVeto, 0.0, 1, 5),
    };
    std::vector<size_t> order(base.size());
    std::iota(order.begin(), order.end(), 0);
    const FinalAction reference = [&]() {
        std::vector<ControllerProposal> sorted = base;
        std::sort(sorted.begin(), sorted.end(), [](const auto& a, const auto& b) {
            return a.controller_id < b.controller_id;
        });
        return arbiter.resolve(sorted);
    }();

    size_t permutations = 0;
    do {
        std::vector<ControllerProposal> permuted;
        permuted.reserve(order.size());
        for (const size_t index : order) {
            permuted.push_back(base[index]);
        }
        CHECK(same_action(arbiter.resolve(permuted), reference),
              "permutation changed the action");
        ++permutations;
    } while (std::next_permutation(order.begin(), order.end()));
    CHECK(permutations == 120, "all 5! permutations checked");
    return true;
}

// ---------------------------------------------------------------- group 3 --

bool test_dual_authority() {
    const ControllerArbiter arbiter;
    const CvrId actuator = CvrId::kPlasmaQ;

    const std::vector<ControllerProposal> forward = {
        prop(actuator, ProposalKind::kSafety, 0.2, 10, 7),
        prop(actuator, ProposalKind::kSafety, 0.9, 10, 3),
    };
    std::vector<ControllerProposal> reverse(forward.rbegin(), forward.rend());

    const FinalAction a = arbiter.resolve(forward);
    const FinalAction b = arbiter.resolve(reverse);
    CHECK(!a.valid && a.code == "ARBITER_DUAL_AUTHORITY", "dual authority rejected");
    CHECK(a.reason == b.reason, "reason is order-independent");
    CHECK(a.reason.find("controllers=3,7") != std::string::npos,
          "controller ids are sorted");
    CHECK(same_action(a, b), "rejection is permutation-invariant");

    // A higher priority resolves the same conflict without rejection.
    const std::vector<ControllerProposal> ranked = {
        prop(actuator, ProposalKind::kSafety, 0.2, 10, 7),
        prop(actuator, ProposalKind::kSafety, 0.9, 20, 3),
    };
    const FinalAction ranked_action = arbiter.resolve(ranked);
    CHECK(ranked_action.valid && ranked_action.winning_controller == 3,
          "priority breaks the tie");

    // CAP is exempt: min is commutative.
    const std::vector<ControllerProposal> caps = {
        prop(actuator, ProposalKind::kCap, 0.8, 10, 7),
        prop(actuator, ProposalKind::kCap, 0.3, 10, 3),
    };
    const FinalAction cap_action = arbiter.resolve(caps);
    CHECK(cap_action.valid && cap_action.value == 0.3, "cap composes by min");
    return true;
}

// ---------------------------------------------------------------- group 4 --

bool test_actuator_write_guard() {
    const ControllerArbiter arbiter;
    const FinalAction action =
        resolve_one(arbiter, prop(CvrId::kWipCap, ProposalKind::kSetpoint, 8.0, 1, 1));
    CHECK(action.valid, "action resolves");

    ActuatorWrite write;
    write.actuator = CvrId::kWipCap;
    write.value = 8.0;
    auto verdict = validate_actuator_write(action, write);
    CHECK(!verdict.allowed && verdict.code == "ARBITER_RECEIPT_MISSING",
          "receipt required");

    write.control_receipt_sha256 = "deadbeef";
    verdict = validate_actuator_write(action, write);
    CHECK(!verdict.allowed && verdict.code == "ARBITER_RECEIPT_MALFORMED",
          "receipt must be 64 hex");

    write.control_receipt_sha256 = std::string(64, 'a');
    verdict = validate_actuator_write(action, write);
    CHECK(!verdict.allowed && verdict.code == "ARBITER_RECEIPT_MISMATCH",
          "forged receipt refused");

    write.control_receipt_sha256 = action.control_receipt_sha256;
    write.value = 9.0;
    verdict = validate_actuator_write(action, write);
    CHECK(!verdict.allowed && verdict.code == "ARBITER_VALUE_MISMATCH",
          "value must match the certified action");

    write.value = 8.0;
    write.actuator = CvrId::kPlasmaQ;
    verdict = validate_actuator_write(action, write);
    CHECK(!verdict.allowed && verdict.code == "ARBITER_ACTUATOR_MISMATCH",
          "actuator must match");

    write.actuator = CvrId::kWipCap;
    verdict = validate_actuator_write(action, write);
    CHECK(verdict.allowed, "matching, verified write allowed");

    ActuatorBus bus;
    ActuatorWrite orphan;
    orphan.actuator = CvrId::kWipCap;
    orphan.value = 8.0;
    CHECK(!bus.apply(action, orphan).allowed, "orphan write refused");
    CHECK(bus.write_count() == 0, "nothing recorded");
    CHECK(bus.apply(action, write).allowed, "valid write applied");
    CHECK(bus.write_count() == 1, "one write recorded");
    return true;
}

// ---------------------------------------------------------------- group 5 --

bool test_receipt_verification() {
    const ControllerArbiter arbiter;
    FinalAction action =
        resolve_one(arbiter, prop(CvrId::kWipCap, ProposalKind::kSetpoint, 8.0, 1, 1));
    CHECK(action.valid, "action resolves");

    std::string err;
    CHECK(ControllerArbiter::verify_control_receipt(action, &err), "receipt verifies");

    const cyber::json::ParseResult parsed =
        cyber::json::parse(action.control_receipt_json);
    CHECK(parsed.ok, "receipt is valid JSON");
    std::string producer;
    std::string judge;
    CHECK(cyber::json::read_string(parsed.value, "producer_plane", &producer) &&
              cyber::json::read_string(parsed.value, "judge_plane", &judge),
          "producer/judge fields present");
    CHECK(!producer.empty() && !judge.empty() && producer != judge,
          "producer is not judge");
    CHECK(cyber::core::sha256_hex(action.control_receipt_json) ==
              action.control_receipt_sha256,
          "SHA is over the canonical bytes");

    FinalAction tampered = action;
    tampered.control_receipt_json.push_back(' ');
    CHECK(!ControllerArbiter::verify_control_receipt(tampered, &err),
          "tampered JSON rejected");

    FinalAction value_tampered = action;
    value_tampered.value = 9.0;
    CHECK(!ControllerArbiter::verify_control_receipt(value_tampered, &err),
          "tampered value rejected");

    FinalAction judge_tampered = action;
    judge_tampered.control_receipt_json.replace(
        judge_tampered.control_receipt_json.find("control.arbiter.verify"),
        std::string("control.arbiter.verify").size(), "control.arbiter");
    CHECK(!ControllerArbiter::verify_control_receipt(judge_tampered, &err),
          "producer == judge rejected");
    return true;
}

// ---------------------------------------------------------------- group 6 --

bool test_resolve_all() {
    const ControllerArbiter arbiter;
    const std::vector<ControllerProposal> proposals = {
        prop(CvrId::kRssMib, ProposalKind::kCap, 200.0, 1, 2),
        prop(CvrId::kWipCap, ProposalKind::kSetpoint, 8.0, 1, 1),
        prop(CvrId::kRssMib, ProposalKind::kSetpoint, 180.0, 1, 1),
    };
    const std::vector<FinalAction> actions = arbiter.resolve_all(proposals);
    CHECK(actions.size() == 2, "one action per actuator");
    CHECK(actions[0].actuator == CvrId::kWipCap, "ascending actuator order");
    CHECK(actions[1].actuator == CvrId::kRssMib, "second actuator");
    CHECK(actions[1].value == 180.0, "cap clamped the setpoint");
    CHECK(actions[0].value == 8.0, "independent group");

    std::vector<ControllerProposal> reversed(proposals.rbegin(), proposals.rend());
    CHECK(arbiter.resolve_all(reversed).size() == 2, "reverse input still groups");
    const std::vector<FinalAction> reversed_actions = arbiter.resolve_all(reversed);
    CHECK(same_action(reversed_actions[0], actions[0]) &&
              same_action(reversed_actions[1], actions[1]),
          "grouping is order-independent");
    return true;
}

// ---------------------------------------------------------------- group 7 --

bool test_dwell_guard() {
    const ControllerArbiter arbiter;
    ArbiterDwellConfig config;
    config.min_dwell_ns = 100;
    config.deadband = 1.0;
    ArbiterDwellGuard guard(config);

    const auto action = [&arbiter](double value) {
        return resolve_one(
            arbiter, prop(CvrId::kWipCap, ProposalKind::kSetpoint, value, 1, 1));
    };

    FinalAction current = guard.apply(action(10.0), 0);
    CHECK(!current.held && current.value == 10.0, "first action accepted");

    current = guard.apply(action(10.5), 10);
    CHECK(current.held && current.value == 10.0, "deadband holds");

    current = guard.apply(action(20.0), 10);
    CHECK(current.held && current.value == 10.0, "min dwell holds");

    current = guard.apply(action(20.0), 100);
    CHECK(!current.held && current.value == 20.0, "dwell expired and move accepted");

    current = guard.apply(action(20.5), 101);
    CHECK(current.held && current.value == 20.0, "deadband holds again");

    const FinalAction rejected =
        resolve_one(arbiter, prop(CvrId::kWipCap, ProposalKind::kVeto, 0.0, 1, 2));
    current = guard.apply(rejected, 102);
    CHECK(!current.valid && current.code == "ARBITER_VETO", "rejection is never held");
    return true;
}

} // namespace

int main() {
    struct Case {
        const char* name;
        bool (*fn)();
    };
    const Case cases[] = {
        {"total_order", test_total_order},
        {"invalid_proposals", test_invalid_proposals},
        {"permutation_invariance", test_permutation_invariance},
        {"dual_authority", test_dual_authority},
        {"actuator_write_guard", test_actuator_write_guard},
        {"receipt_verification", test_receipt_verification},
        {"resolve_all", test_resolve_all},
        {"dwell_guard", test_dwell_guard},
    };
    for (const Case& c : cases) {
        const bool ok = c.fn();
        std::cout << (ok ? "[PASS] " : "[FAIL] ") << c.name << "\n";
        if (ok) {
            ++g_passed;
        }
    }
    std::cout << "tests_passed=" << g_passed << " tests_failed=" << g_failed << "\n";
    return g_failed == 0 ? 0 : 1;
}
