#include "cyber/controller_arbiter.hpp"

#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::control {

namespace {

constexpr std::array<std::string_view, 5> kKindNames = {
    "SETPOINT", "CAP", "VETO", "FREEZE", "SAFETY",
};

std::string double_text(double value) {
    if (value == 0.0) {
        return "0";
    }
    char       buf[64];
    const auto result = std::to_chars(buf, buf + sizeof(buf), value);
    if (result.ec != std::errc{}) {
        return "nan";
    }
    return std::string(buf, result.ptr);
}

std::string hex_bits(double value) {
    const uint64_t bits = std::bit_cast<uint64_t>(value == 0.0 ? 0.0 : value);
    char           buf[16];
    const auto     result = std::to_chars(buf, buf + sizeof(buf), bits, 16);
    return result.ec == std::errc{} ? std::string(buf, result.ptr)
                                   : std::string("invalid");
}

bool hex64(std::string_view text) {
    if (text.size() != 64) {
        return false;
    }
    return std::all_of(text.begin(), text.end(), [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}

/* Strict weak order over every proposal field: better proposals sort first. */
bool proposal_better(const ControllerProposal& a, const ControllerProposal& b) {
    const uint8_t ra = proposal_kind_rank(a.kind);
    const uint8_t rb = proposal_kind_rank(b.kind);
    if (ra != rb) {
        return ra > rb;
    }
    if (a.priority_q16 != b.priority_q16) {
        return a.priority_q16 > b.priority_q16;
    }
    if (a.controller_id != b.controller_id) {
        return a.controller_id < b.controller_id;
    }
    const uint64_t ba = std::bit_cast<uint64_t>(a.value == 0.0 ? 0.0 : a.value);
    const uint64_t bb = std::bit_cast<uint64_t>(b.value == 0.0 ? 0.0 : b.value);
    if (ba != bb) {
        return ba < bb;
    }
    return a.why_receipt < b.why_receipt;
}

/* Canonical total order for digests (actuator first, then the full key). */
bool proposal_canonical_less(const ControllerProposal& a, const ControllerProposal& b) {
    if (a.actuator != b.actuator) {
        return static_cast<uint16_t>(a.actuator) < static_cast<uint16_t>(b.actuator);
    }
    const uint8_t ra = proposal_kind_rank(a.kind);
    const uint8_t rb = proposal_kind_rank(b.kind);
    if (ra != rb) {
        return ra > rb;
    }
    if (a.priority_q16 != b.priority_q16) {
        return a.priority_q16 > b.priority_q16;
    }
    if (a.controller_id != b.controller_id) {
        return a.controller_id < b.controller_id;
    }
    const uint64_t ba = std::bit_cast<uint64_t>(a.value == 0.0 ? 0.0 : a.value);
    const uint64_t bb = std::bit_cast<uint64_t>(b.value == 0.0 ? 0.0 : b.value);
    if (ba != bb) {
        return ba < bb;
    }
    return a.why_receipt < b.why_receipt;
}

std::vector<uint32_t> unique_sorted(std::vector<uint32_t> ids) {
    std::sort(ids.begin(), ids.end());
    ids.erase(std::unique(ids.begin(), ids.end()), ids.end());
    return ids;
}

/* ---- canonical JSON helpers ------------------------------------------- */

cyber::json::Value jstr(std::string text) {
    cyber::json::Value value;
    value.kind = cyber::json::Value::Kind::String;
    value.text = std::move(text);
    return value;
}

cyber::json::Value jnum(double number) {
    cyber::json::Value value;
    value.kind = cyber::json::Value::Kind::Number;
    value.number = number;
    value.literal = double_text(number);
    return value;
}

cyber::json::Value juint(uint64_t number) {
    cyber::json::Value value;
    value.kind = cyber::json::Value::Kind::Number;
    value.number = static_cast<double>(number);
    value.literal = std::to_string(number);
    return value;
}

cyber::json::Value jarr(const std::vector<uint32_t>& ids) {
    cyber::json::Value value;
    value.kind = cyber::json::Value::Kind::Array;
    for (const uint32_t id : ids) {
        value.items.push_back(juint(id));
    }
    return value;
}

void add_field(cyber::json::Value& object, std::string key,
               cyber::json::Value value) {
    object.fields.emplace_back(std::move(key), std::move(value));
}

/* Deterministic receipt id: a digest of everything except the id itself. */
std::string receipt_id_for(const ControlReceipt& receipt) {
    const std::string material =
        receipt.schema + "|" + receipt.producer_plane + "|" + receipt.judge_plane +
        "|" + receipt.actuator + "|" + receipt.winning_kind + "|" +
        std::to_string(receipt.winning_controller) + "|" + receipt.verdict + "|" +
        double_text(receipt.value) + "|" + std::to_string(receipt.proposal_count) +
        "|" + receipt.proposals_sha256;
    return "CTL-" + cyber::core::sha256_hex(material).substr(0, 16);
}

void finalize(FinalAction& action, std::span<const ControllerProposal> proposals) {
    action.proposals_sha256 = proposals_digest(proposals);
    action.proposal_count = proposals.size();

    ControlReceipt receipt;
    receipt.actuator = valid_cvr(action.actuator)
                           ? std::string(cvr_id_name(action.actuator))
                           : std::string("invalid_cvr");
    receipt.winning_kind = std::string(proposal_kind_name(action.winning_kind));
    receipt.winning_controller = action.winning_controller;
    receipt.contributing_controllers = action.contributing_controllers;
    receipt.verdict = action.valid ? "RESOLVED" : action.code;
    receipt.value = action.value;
    receipt.proposal_count = action.proposal_count;
    receipt.proposals_sha256 = action.proposals_sha256;
    receipt.receipt_id = receipt_id_for(receipt);
    action.control_receipt_json = canonical_control_receipt_json(receipt);
    action.control_receipt_sha256 = compute_control_receipt_sha256(receipt);
}

} // namespace

std::string_view proposal_kind_name(ProposalKind kind) noexcept {
    const size_t index = static_cast<size_t>(kind);
    return index < kKindNames.size() ? kKindNames[index] : std::string_view("INVALID");
}

uint8_t proposal_kind_rank(ProposalKind kind) noexcept {
    switch (kind) {
        case ProposalKind::kSafety:   return 5;
        case ProposalKind::kFreeze:   return 4;
        case ProposalKind::kVeto:     return 3;
        case ProposalKind::kCap:      return 2;
        case ProposalKind::kSetpoint: return 1;
        case ProposalKind::kCount:    break;
    }
    return 0;
}

std::string proposals_digest(std::span<const ControllerProposal> proposals) {
    std::vector<ControllerProposal> sorted(proposals.begin(), proposals.end());
    std::sort(sorted.begin(), sorted.end(), proposal_canonical_less);
    std::string material;
    for (const ControllerProposal& p : sorted) {
        material += std::string(cvr_id_name(p.actuator)) + "|" +
                    std::string(proposal_kind_name(p.kind)) + "|" +
                    std::to_string(p.priority_q16) + "|" +
                    std::to_string(p.controller_id) + "|" + hex_bits(p.value) + "|" +
                    p.why_receipt + "\n";
    }
    return cyber::core::sha256_hex(material);
}

std::string canonical_control_receipt_json(const ControlReceipt& receipt) {
    cyber::json::Value object;
    object.kind = cyber::json::Value::Kind::Object;
    add_field(object, "schema", jstr(receipt.schema));
    add_field(object, "receipt_id", jstr(receipt.receipt_id));
    add_field(object, "producer_plane", jstr(receipt.producer_plane));
    add_field(object, "judge_plane", jstr(receipt.judge_plane));
    add_field(object, "actuator", jstr(receipt.actuator));
    add_field(object, "winning_kind", jstr(receipt.winning_kind));
    add_field(object, "winning_controller", juint(receipt.winning_controller));
    add_field(object, "contributing_controllers",
              jarr(receipt.contributing_controllers));
    add_field(object, "verdict", jstr(receipt.verdict));
    add_field(object, "value", jnum(receipt.value));
    add_field(object, "proposal_count", juint(receipt.proposal_count));
    add_field(object, "proposals_sha256", jstr(receipt.proposals_sha256));

    std::string out;
    if (!cyber::json::serialize(object, &out)) {
        return {};
    }
    return out;
}

std::string compute_control_receipt_sha256(const ControlReceipt& receipt) {
    const std::string canonical = canonical_control_receipt_json(receipt);
    return canonical.empty() ? std::string()
                             : cyber::core::sha256_hex(canonical);
}

FinalAction ControllerArbiter::resolve(
    std::span<const ControllerProposal> proposals) const {
    FinalAction out;
    if (proposals.empty()) {
        out.code = "ARBITER_NO_PROPOSAL";
        out.reason = "ARBITER_NO_PROPOSAL";
        finalize(out, proposals);
        return out;
    }

    out.actuator = proposals.front().actuator;
    for (const ControllerProposal& p : proposals) {
        if (p.actuator != out.actuator) {
            out.code = "ARBITER_MULTIPLE_ACTUATORS";
            out.reason = "ARBITER_MULTIPLE_ACTUATORS:use-resolve_all";
            out.actuator = CvrId::kMaxCvr;
            finalize(out, proposals);
            return out;
        }
        if (!valid_cvr(p.actuator)) {
            out.code = "ARBITER_INVALID_ACTUATOR";
            out.reason = "ARBITER_INVALID_ACTUATOR";
            finalize(out, proposals);
            return out;
        }
        if (!std::isfinite(p.value) || p.controller_id == 0 ||
            static_cast<size_t>(p.kind) >= static_cast<size_t>(ProposalKind::kCount) ||
            (!p.why_receipt.empty() && !hex64(p.why_receipt))) {
            out.code = "ARBITER_INVALID_PROPOSAL";
            out.reason = !std::isfinite(p.value)
                             ? "ARBITER_INVALID_PROPOSAL:nonfinite-value"
                             : (p.controller_id == 0
                                    ? "ARBITER_INVALID_PROPOSAL:anonymous-controller"
                                    : (static_cast<size_t>(p.kind) >=
                                               static_cast<size_t>(ProposalKind::kCount)
                                           ? "ARBITER_INVALID_PROPOSAL:kind"
                                           : "ARBITER_INVALID_PROPOSAL:why-receipt-not-64-hex"));
            finalize(out, proposals);
            return out;
        }
    }

    std::vector<ControllerProposal> sorted(proposals.begin(), proposals.end());
    std::sort(sorted.begin(), sorted.end(), proposal_better);

    /* Highest class present wins. */
    ProposalKind winning = ProposalKind::kSetpoint;
    for (const ControllerProposal& p : sorted) {
        if (proposal_kind_rank(p.kind) >= proposal_kind_rank(winning)) {
            winning = p.kind;
            break; /* sorted: the first entry has the highest rank */
        }
    }
    out.winning_kind = winning;

    std::vector<const ControllerProposal*> same;
    std::vector<uint32_t>                  same_controllers;
    for (const ControllerProposal& p : sorted) {
        if (p.kind == winning) {
            same.push_back(&p);
            same_controllers.push_back(p.controller_id);
        }
    }
    std::sort(same_controllers.begin(), same_controllers.end());
    same_controllers.erase(
        std::unique(same_controllers.begin(), same_controllers.end()),
        same_controllers.end());

    /* Dual authority: same class, same priority, different controllers and
     * different values. CAP composes by min and is exempt. */
    if (winning != ProposalKind::kCap) {
        std::vector<uint32_t> conflicting;
        for (size_t i = 0; i < same.size(); ++i) {
            for (size_t j = i + 1; j < same.size(); ++j) {
                const ControllerProposal& a = *same[i];
                const ControllerProposal& b = *same[j];
                if (a.controller_id != b.controller_id &&
                    a.priority_q16 == b.priority_q16 &&
                    std::bit_cast<uint64_t>(a.value == 0.0 ? 0.0 : a.value) !=
                        std::bit_cast<uint64_t>(b.value == 0.0 ? 0.0 : b.value)) {
                    conflicting.push_back(a.controller_id);
                    conflicting.push_back(b.controller_id);
                }
            }
        }
        if (!conflicting.empty()) {
            out.valid = false;
            out.value = 0.0;
            out.winning_controller = 0;
            out.contributing_controllers = unique_sorted(std::move(conflicting));
            out.code = "ARBITER_DUAL_AUTHORITY";
            out.reason = "ARBITER_DUAL_AUTHORITY:" +
                         std::string(cvr_id_name(out.actuator)) + ":controllers=";
            for (size_t i = 0; i < out.contributing_controllers.size(); ++i) {
                if (i != 0) {
                    out.reason += ',';
                }
                out.reason += std::to_string(out.contributing_controllers[i]);
            }
            finalize(out, proposals);
            return out;
        }
    }

    switch (winning) {
        case ProposalKind::kSafety:
        case ProposalKind::kFreeze: {
            const ControllerProposal& winner = *same.front();
            out.valid = true;
            out.value = winner.value;
            out.winning_controller = winner.controller_id;
            out.contributing_controllers = same_controllers;
            out.code = "ARBITER_OK";
            out.reason = std::string(proposal_kind_name(winning)) + ":winner=" +
                         std::to_string(winner.controller_id);
            break;
        }
        case ProposalKind::kVeto: {
            const ControllerProposal& winner = *same.front();
            out.valid = false;
            out.value = 0.0;
            out.winning_controller = winner.controller_id;
            out.contributing_controllers = same_controllers;
            out.code = "ARBITER_VETO";
            out.reason = "ARBITER_VETO:controller=" +
                         std::to_string(winner.controller_id);
            break;
        }
        case ProposalKind::kCap: {
            const ControllerProposal* cap_best = same.front();
            for (const ControllerProposal* p : same) {
                if (p->value < cap_best->value ||
                    (p->value == cap_best->value && p->controller_id < cap_best->controller_id)) {
                    cap_best = p;
                }
            }
            double   value = cap_best->value;
            uint32_t controller = cap_best->controller_id;
            std::vector<uint32_t> contributing = same_controllers;

            std::vector<const ControllerProposal*> setpoints;
            for (const ControllerProposal& p : sorted) {
                if (p.kind == ProposalKind::kSetpoint) {
                    setpoints.push_back(&p);
                }
            }
            if (!setpoints.empty()) {
                const ControllerProposal& sp = *setpoints.front();
                if (sp.value < value) {
                    value = sp.value;
                    controller = sp.controller_id;
                }
                contributing.push_back(sp.controller_id);
            }
            out.valid = true;
            out.value = value;
            out.winning_controller = controller;
            out.contributing_controllers = unique_sorted(std::move(contributing));
            out.code = "ARBITER_OK";
            out.reason = "CAP:min-composed";
            break;
        }
        case ProposalKind::kSetpoint: {
            const ControllerProposal& winner = *same.front();
            out.valid = true;
            out.value = winner.value;
            out.winning_controller = winner.controller_id;
            out.contributing_controllers = same_controllers;
            out.code = "ARBITER_OK";
            out.reason = "SETPOINT:winner=" + std::to_string(winner.controller_id);
            break;
        }
        case ProposalKind::kCount:
            out.code = "ARBITER_NO_PROPOSAL";
            out.reason = "ARBITER_NO_PROPOSAL";
            break;
    }

    finalize(out, proposals);
    return out;
}

std::vector<FinalAction> ControllerArbiter::resolve_all(
    std::span<const ControllerProposal> proposals) const {
    std::vector<CvrId> actuators;
    for (const ControllerProposal& p : proposals) {
        actuators.push_back(p.actuator);
    }
    std::sort(actuators.begin(), actuators.end(),
              [](CvrId a, CvrId b) {
                  return static_cast<uint16_t>(a) < static_cast<uint16_t>(b);
              });
    actuators.erase(std::unique(actuators.begin(), actuators.end()), actuators.end());

    std::vector<FinalAction> out;
    out.reserve(actuators.size());
    for (const CvrId actuator : actuators) {
        std::vector<ControllerProposal> subset;
        for (const ControllerProposal& p : proposals) {
            if (p.actuator == actuator) {
                subset.push_back(p);
            }
        }
        out.push_back(resolve(subset));
    }
    return out;
}

bool ControllerArbiter::verify_control_receipt(const FinalAction& action,
                                               std::string* err) {
    const auto fail = [err](const std::string& reason) {
        if (err != nullptr) {
            *err = reason;
        }
        return false;
    };

    cyber::json::ParseResult parsed =
        cyber::json::parse(action.control_receipt_json);
    if (!parsed.ok) {
        return fail("ARBITER_RECEIPT_UNPARSEABLE");
    }
    const cyber::json::Value& object = parsed.value;
    std::string schema;
    std::string receipt_id;
    std::string producer;
    std::string judge;
    std::string actuator;
    std::string winning_kind;
    std::string verdict;
    std::string proposals_sha;
    if (!cyber::json::read_string(object, "schema", &schema) ||
        !cyber::json::read_string(object, "receipt_id", &receipt_id) ||
        !cyber::json::read_string(object, "producer_plane", &producer) ||
        !cyber::json::read_string(object, "judge_plane", &judge) ||
        !cyber::json::read_string(object, "actuator", &actuator) ||
        !cyber::json::read_string(object, "winning_kind", &winning_kind) ||
        !cyber::json::read_string(object, "verdict", &verdict) ||
        !cyber::json::read_string(object, "proposals_sha256", &proposals_sha)) {
        return fail("ARBITER_RECEIPT_FIELD_MISSING");
    }
    if (schema != "cyber.control.receipt.v1") {
        return fail("ARBITER_RECEIPT_SCHEMA_MISMATCH");
    }
    if (producer == judge) {
        return fail("ARBITER_RECEIPT_PRODUCER_IS_JUDGE");
    }
    if (proposals_sha != action.proposals_sha256) {
        return fail("ARBITER_RECEIPT_PROPOSAL_DIGEST_MISMATCH");
    }
    if (actuator != (valid_cvr(action.actuator)
                         ? std::string(cvr_id_name(action.actuator))
                         : std::string("invalid_cvr"))) {
        return fail("ARBITER_RECEIPT_ACTUATOR_MISMATCH");
    }
    if (winning_kind != proposal_kind_name(action.winning_kind)) {
        return fail("ARBITER_RECEIPT_KIND_MISMATCH");
    }
    if (verdict != (action.valid ? "RESOLVED" : action.code)) {
        return fail("ARBITER_RECEIPT_VERDICT_MISMATCH");
    }

    /* Re-derive the full receipt from the action and compare byte-for-byte. */
    ControlReceipt expected;
    expected.actuator = actuator;
    expected.winning_kind = winning_kind;
    expected.winning_controller = action.winning_controller;
    expected.contributing_controllers = action.contributing_controllers;
    expected.verdict = verdict;
    expected.value = action.value;
    expected.proposal_count = action.proposal_count;
    expected.proposals_sha256 = action.proposals_sha256;
    expected.receipt_id = receipt_id_for(expected);
    const std::string expected_json = canonical_control_receipt_json(expected);
    if (expected_json != action.control_receipt_json) {
        return fail("ARBITER_RECEIPT_CANONICAL_MISMATCH");
    }
    if (compute_control_receipt_sha256(expected) != action.control_receipt_sha256) {
        return fail("ARBITER_RECEIPT_SHA_MISMATCH");
    }
    if (err != nullptr) {
        err->clear();
    }
    return true;
}

WriteVerdict validate_actuator_write(const FinalAction& action,
                                     const ActuatorWrite& write) {
    WriteVerdict verdict;
    if (!action.valid) {
        verdict.code = "ARBITER_ACTION_INVALID";
        verdict.reason = "ARBITER_ACTION_INVALID:" + action.code;
        return verdict;
    }
    if (write.actuator != action.actuator) {
        verdict.code = "ARBITER_ACTUATOR_MISMATCH";
        verdict.reason = "ARBITER_ACTUATOR_MISMATCH";
        return verdict;
    }
    const uint64_t action_bits =
        std::bit_cast<uint64_t>(action.value == 0.0 ? 0.0 : action.value);
    const uint64_t write_bits =
        std::bit_cast<uint64_t>(write.value == 0.0 ? 0.0 : write.value);
    if (action_bits != write_bits) {
        verdict.code = "ARBITER_VALUE_MISMATCH";
        verdict.reason = "ARBITER_VALUE_MISMATCH";
        return verdict;
    }
    if (write.control_receipt_sha256.empty()) {
        verdict.code = "ARBITER_RECEIPT_MISSING";
        verdict.reason = "ARBITER_RECEIPT_MISSING";
        return verdict;
    }
    if (!hex64(write.control_receipt_sha256)) {
        verdict.code = "ARBITER_RECEIPT_MALFORMED";
        verdict.reason = "ARBITER_RECEIPT_MALFORMED:not-64-lowercase-hex";
        return verdict;
    }
    if (write.control_receipt_sha256 != action.control_receipt_sha256) {
        verdict.code = "ARBITER_RECEIPT_MISMATCH";
        verdict.reason = "ARBITER_RECEIPT_MISMATCH";
        return verdict;
    }
    std::string err;
    if (!ControllerArbiter::verify_control_receipt(action, &err)) {
        verdict.code = "ARBITER_RECEIPT_UNVERIFIED";
        verdict.reason = "ARBITER_RECEIPT_UNVERIFIED:" + err;
        return verdict;
    }
    verdict.allowed = true;
    verdict.code = "ARBITER_WRITE_ALLOWED";
    verdict.reason.clear();
    return verdict;
}

WriteVerdict ActuatorBus::apply(const FinalAction& action,
                                const ActuatorWrite& write) {
    WriteVerdict verdict = validate_actuator_write(action, write);
    if (verdict.allowed) {
        writes_.push_back(write);
    }
    return verdict;
}

ArbiterDwellGuard::ArbiterDwellGuard(ArbiterDwellConfig config)
    : config_(config) {}

FinalAction ArbiterDwellGuard::apply(const FinalAction& next, uint64_t now_ns) {
    if (!next.valid || !valid_cvr(next.actuator)) {
        holding_ = false;
        return next;
    }
    auto& slot = held_[cvr_index(next.actuator)];
    if (slot.has_value()) {
        const FinalAction& previous = slot->action;
        const bool same_class = previous.valid &&
                                previous.winning_kind == next.winning_kind;
        const double delta = std::abs(next.value - previous.value);
        const bool within_deadband = same_class && delta <= config_.deadband;
        const bool dwell_active =
            config_.min_dwell_ns > 0 &&
            (now_ns < slot->since_ns ||
             now_ns - slot->since_ns < config_.min_dwell_ns);
        if (within_deadband || dwell_active) {
            FinalAction held = previous;
            held.held = true;
            holding_ = true;
            return held;
        }
    }
    slot = Held{next, now_ns};
    holding_ = false;
    return next;
}

void ArbiterDwellGuard::reset() {
    held_.fill(std::nullopt);
    holding_ = false;
}

} // namespace cyber::control
