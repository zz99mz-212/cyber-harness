#include "cyber/seal_policy.hpp"

#include "cyber/core.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <mutex>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace cyber::seal {
namespace {

constexpr std::size_t kMaxPolicyBytes = 1u << 20;

/* Exact one-sided Clopper-Pearson floor for the TOST waiver.
 *
 * A point estimate (e.g. "mutation rate 0.96") is not evidence that the true
 * kill probability clears a bar: with a handful of mutants a perfect score is
 * compatible with a much lower rate.  The waiver therefore uses the exact
 * one-sided 95% Clopper-Pearson LOWER bound of killed/total, which is
 * conservative by construction, and refuses anything with fewer mutants than
 * the documented minimum.  These are floors: a policy may ask for a stricter
 * bound or a larger minimum, never a looser one.
 *
 * Defaults (used when no .cyber/seal_policy floors are present):
 *   tost_waiver_clopper_pearson_lb = 0.85
 *   tost_waiver_confidence        = 0.95
 *   min_mutants_for_waiver       = 6
 * The confidence is also a floor: less than one-sided 95% would loosen the
 * bound, so a policy may raise it but never lower it.
 */
constexpr double kFloorTostWaiverCp95Lb = 0.85;
constexpr double kFloorTostWaiverConfidence = 0.95;
constexpr uint32_t kFloorMinMutantsForWaiver = 6;
constexpr double kDefaultTostWaiverCp95Lb = 0.85;
constexpr double kDefaultTostWaiverConfidence = kFloorTostWaiverConfidence;
constexpr uint32_t kDefaultMinMutantsForWaiver = kFloorMinMutantsForWaiver;

/* Policy metadata (waiver parameters) is carried inside Rule::axis_thresholds
 * under reserved '@'-prefixed names.  They are part of canonical(), hence of
 * the policy identity, but are never treated as measured axes. */
constexpr std::string_view kReservedTostCp95Lb = "@seal.tost_cp95_lb";
constexpr std::string_view kReservedTostConfidence = "@seal.tost_confidence";
constexpr std::string_view kReservedMinMutants = "@seal.min_mutants";
constexpr std::string_view kReservedVerifierPower = "@seal.verifier_power";

bool is_reserved_axis(std::string_view name) {
    return !name.empty() && name.front() == '@';
}

bool iequals(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        const unsigned char ca = static_cast<unsigned char>(a[i]);
        const unsigned char cb = static_cast<unsigned char>(b[i]);
        const auto la = (ca >= 'A' && ca <= 'Z') ? static_cast<unsigned char>(ca - 'A' + 'a') : ca;
        const auto lb = (cb >= 'A' && cb <= 'Z') ? static_cast<unsigned char>(cb - 'A' + 'a') : cb;
        if (la != lb) return false;
    }
    return true;
}

std::string_view trim(std::string_view s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r')) {
        s.remove_suffix(1);
    }
    return s;
}

std::vector<std::string_view> split_view(std::string_view s, char sep) {
    std::vector<std::string_view> out;
    std::size_t start = 0;
    while (true) {
        const std::size_t pos = s.find(sep, start);
        if (pos == std::string_view::npos) {
            out.push_back(s.substr(start));
            break;
        }
        out.push_back(s.substr(start, pos - start));
        start = pos + 1;
    }
    return out;
}

std::string num(double v) {
    if (v == 0.0) return "0";
    char buf[64];
    const auto res = std::to_chars(buf, buf + sizeof(buf), v);
    if (res.ec != std::errc{}) return "nan";
    return std::string(buf, res.ptr);
}

bool parse_double(std::string_view token, double* out) {
    if (token.empty()) return false;
    double v = 0.0;
    const auto res = std::from_chars(token.data(), token.data() + token.size(), v);
    if (res.ec != std::errc{} || res.ptr != token.data() + token.size()) return false;
    if (!std::isfinite(v)) return false;
    *out = v;
    return true;
}

bool parse_u32(std::string_view token, uint32_t* out) {
    if (token.empty()) return false;
    uint32_t v = 0;
    const auto res = std::from_chars(token.data(), token.data() + token.size(), v);
    if (res.ec != std::errc{} || res.ptr != token.data() + token.size()) return false;
    *out = v;
    return true;
}

bool parse_bool(std::string_view token, bool* out) {
    if (iequals(token, "true") || token == "1") {
        *out = true;
        return true;
    }
    if (iequals(token, "false") || token == "0") {
        *out = false;
        return true;
    }
    return false;
}

bool has_leg(const Rule& rule, Leg leg) {
    return std::find(rule.required.begin(), rule.required.end(), leg) != rule.required.end();
}

double rule_meta(const Rule& rule, std::string_view key, double fallback) {
    const auto it = rule.axis_thresholds.find(std::string(key));
    return it == rule.axis_thresholds.end() ? fallback : it->second;
}

double rule_tost_cp95_lb(const Rule& rule) {
    return rule_meta(rule, kReservedTostCp95Lb, kDefaultTostWaiverCp95Lb);
}

double rule_tost_confidence(const Rule& rule) {
    return rule_meta(rule, kReservedTostConfidence, kDefaultTostWaiverConfidence);
}

uint32_t rule_min_mutants(const Rule& rule) {
    const double v = rule_meta(rule, kReservedMinMutants,
                               static_cast<double>(kDefaultMinMutantsForWaiver));
    return static_cast<uint32_t>(v < 0.0 ? 0.0 : v);
}

double rule_verifier_power(const Rule& rule) {
    return rule_meta(rule, kReservedVerifierPower, kFloorVerifierPower);
}

void normalize_rule(Rule& rule) {
    std::sort(rule.required.begin(), rule.required.end());
    rule.required.erase(std::unique(rule.required.begin(), rule.required.end()), rule.required.end());
}

std::string join(const std::vector<std::string>& parts, std::string_view sep) {
    std::string out;
    for (std::size_t i = 0; i < parts.size(); ++i) {
        if (i != 0) out += sep;
        out += parts[i];
    }
    return out;
}

std::string rule_summary(GoalKind kind, const Rule& rule) {
    std::string out = goal_kind_name(kind);
    out += ":tost=";
    out += tost_mode_name(rule.tost_mode);
    out += ":mutation>=";
    out += num(rule.mutation_min_kill_rate);
    out += ":tau=";
    out += num(rule.tau_mde_factor);
    out += ":legs=";
    out += std::to_string(rule.required.size());
    if (!rule.axis_thresholds.empty()) {
        out += ":axis=";
        bool first = true;
        for (const auto& [name, cap] : rule.axis_thresholds) {
            if (is_reserved_axis(name)) continue; /* policy metadata, not an axis */
            if (!first) out.push_back(',');
            first = false;
            out += name;
            out.push_back(':');
            out += num(cap);
        }
    }
    return out;
}

std::string ledger_field(std::string_view value) {
    std::string out;
    out.reserve(value.size());
    for (const char c : value) {
        out.push_back(c == '\t' || c == '\n' || c == '\r' ? ' ' : c);
    }
    if (out.empty()) out = "-";
    return out;
}

struct ReloadState {
    std::filesystem::file_time_type mtime{};
    std::string                     sha;
};

std::mutex                        g_reload_mutex;
std::map<std::string, ReloadState> g_reload_state;

} // namespace

const char* goal_kind_name(GoalKind kind) noexcept {
    switch (kind) {
        case GoalKind::Performance: return "performance";
        case GoalKind::Correctness: return "correctness";
        case GoalKind::Feature:     return "feature";
        case GoalKind::Refactor:    return "refactor";
        case GoalKind::Safety:      return "safety";
        case GoalKind::Count:       break;
    }
    return "unknown";
}

bool goal_kind_from_string(std::string_view name, GoalKind* out) noexcept {
    static constexpr GoalKind kKinds[] = {GoalKind::Performance, GoalKind::Correctness,
                                         GoalKind::Feature, GoalKind::Refactor,
                                         GoalKind::Safety};
    for (const GoalKind kind : kKinds) {
        if (iequals(name, goal_kind_name(kind))) {
            if (out) *out = kind;
            return true;
        }
    }
    return false;
}

const char* leg_name(Leg leg) noexcept {
    switch (leg) {
        case Leg::Compile:   return "compile";
        case Leg::Tests:     return "tests";
        case Leg::Mutation:  return "mutation";
        case Leg::AbiParity: return "abi_parity";
        case Leg::Replay:    return "replay";
        case Leg::Honeypots: return "honeypots";
        case Leg::Tost:      return "tost";
        case Leg::Rollback:  return "rollback";
        case Leg::Count:     break;
    }
    return "unknown";
}

bool leg_from_string(std::string_view name, Leg* out) noexcept {
    for (uint8_t i = 0; i < static_cast<uint8_t>(Leg::Count); ++i) {
        const auto leg = static_cast<Leg>(i);
        if (iequals(name, leg_name(leg))) {
            if (out) *out = leg;
            return true;
        }
    }
    return false;
}

const char* tost_mode_name(TostMode mode) noexcept {
    switch (mode) {
        case TostMode::None:        return "none";
        case TostMode::NonInferior: return "non_inferior";
        case TostMode::Improve:     return "improve";
        case TostMode::Count:       break;
    }
    return "none";
}

bool tost_mode_from_string(std::string_view name, TostMode* out) noexcept {
    for (uint8_t i = 0; i < static_cast<uint8_t>(TostMode::Count); ++i) {
        const auto mode = static_cast<TostMode>(i);
        if (iequals(name, tost_mode_name(mode))) {
            if (out) *out = mode;
            return true;
        }
    }
    return false;
}

void EvidenceSet::set_leg(Leg leg, bool passed, std::string detail) {
    LegEvidence evidence;
    evidence.present = true;
    evidence.passed = passed;
    evidence.detail = std::move(detail);
    legs[leg] = std::move(evidence);
}

void EvidenceSet::set_axis(AxisMeasurement measurement) {
    const std::string name = measurement.axis;
    axes[name] = std::move(measurement);
}

void EvidenceSet::set_mutation_report(double raw_kill_rate, double adjusted_kill_rate,
                                      std::string coverage_status) {
    mutation_measured = true;
    mutation_raw_kill_rate = raw_kill_rate;
    mutation_adjusted_kill_rate = adjusted_kill_rate;
    mutation_coverage_status = std::move(coverage_status);
    /* The single-rate field is the authoritative one: adjusted when coverage
     * is measurable, raw otherwise.  evaluate() re-derives this, so a caller
     * that sets the fields by hand cannot smuggle the raw rate past it. */
    mutation_kill_rate = (mutation_coverage_status == "OK" && adjusted_kill_rate >= 0.0)
                             ? adjusted_kill_rate
                             : raw_kill_rate;
}

SealPolicy default_policy() {
    SealPolicy policy;
    policy.version = kPolicyVersion;
    for (const GoalKind kind : {GoalKind::Performance, GoalKind::Correctness, GoalKind::Feature,
                                GoalKind::Refactor, GoalKind::Safety}) {
        Rule rule;
        for (uint8_t i = 0; i < static_cast<uint8_t>(Leg::Count); ++i) {
            rule.required.push_back(static_cast<Leg>(i));
        }
        rule.mutation_min_kill_rate = 0.90;
        rule.tost_mode = kind == GoalKind::Performance ? TostMode::Improve : TostMode::NonInferior;
        rule.tau_mde_factor = kFloorTauMdeFactor;
        policy.rules[kind] = std::move(rule);
    }
    policy.sha256 = policy_sha256(policy);
    return policy;
}

std::string canonical(const SealPolicy& policy) {
    std::string out = "seal-policy\t";
    out += std::to_string(policy.version);
    out.push_back('\n');
    for (const auto& [kind, rule] : policy.rules) {
        out += "rule\t";
        out += goal_kind_name(kind);
        out += "\tlegs=";
        for (std::size_t i = 0; i < rule.required.size(); ++i) {
            if (i != 0) out.push_back(',');
            out += leg_name(rule.required[i]);
        }
        out += "\ttost=";
        out += tost_mode_name(rule.tost_mode);
        out += "\tmutation=";
        out += num(rule.mutation_min_kill_rate);
        out += "\ttau=";
        out += num(rule.tau_mde_factor);
        out += "\taxis=";
        bool first = true;
        for (const auto& [name, cap] : rule.axis_thresholds) {
            if (!first) out.push_back(',');
            first = false;
            out += name;
            out.push_back(':');
            out += num(cap);
        }
        out.push_back('\n');
    }
    return out;
}

std::string policy_sha256(const SealPolicy& policy) {
    return cyber::core::sha256_hex(canonical(policy));
}

bool validate(const SealPolicy& policy, std::string* err) {
    auto fail = [err](std::string message) {
        if (err) *err = std::move(message);
        return false;
    };
    if (policy.version != kPolicyVersion) {
        return fail("seal-policy:version: unsupported version " +
                    std::to_string(policy.version) + " (want " +
                    std::to_string(kPolicyVersion) + ")");
    }
    if (policy.rules.empty()) {
        return fail("seal-policy:empty: at least one rule is required");
    }
    for (const auto& [kind, rule] : policy.rules) {
        if (kind == GoalKind::Count) {
            return fail("seal-policy:kind: rule for GoalKind::Count is not allowed");
        }
        const std::string who = goal_kind_name(kind);
        for (const Leg leg : rule.required) {
            if (leg == Leg::Count) {
                return fail("seal-policy:leg: '" + who + "' requires Leg::Count");
            }
        }
        if (!has_leg(rule, Leg::Mutation)) {
            return fail("seal-policy:floor:" + who +
                        ": the mutation leg is mandatory (cannot drop it to evade the "
                        "kill-rate floor)");
        }
        if (!(rule.mutation_min_kill_rate >= kFloorMutationKillRate)) {
            return fail("seal-policy:floor:" + who + ": mutation_min_kill_rate " +
                        num(rule.mutation_min_kill_rate) + " < floor " +
                        num(kFloorMutationKillRate));
        }
        if (rule.mutation_min_kill_rate > 1.0) {
            return fail("seal-policy:range:" + who + ": mutation_min_kill_rate " +
                        num(rule.mutation_min_kill_rate) + " > 1");
        }
        if (!(rule.tau_mde_factor >= kFloorTauMdeFactor)) {
            return fail("seal-policy:floor:" + who + ": tau_mde_factor " +
                        num(rule.tau_mde_factor) + " < floor " +
                        num(kFloorTauMdeFactor));
        }
        if (has_leg(rule, Leg::Tost) && rule.tost_mode == TostMode::None) {
            return fail("seal-policy:rule:" + who +
                        ": the tost leg requires tost_mode non_inferior or improve");
        }
        if (kind == GoalKind::Performance && rule.tost_mode != TostMode::Improve) {
            return fail("seal-policy:floor:performance: tost=improve is mandatory "
                        "(a performance goal must improve the target axis by >= MDE)");
        }
        if (kind != GoalKind::Performance && rule.tost_mode == TostMode::None) {
            return fail("seal-policy:floor:" + who +
                        ": at least tost=non_inferior is mandatory (no regression beyond MDE)");
        }
        for (const auto& [axis, cap] : rule.axis_thresholds) {
            if (is_reserved_axis(axis)) {
                if (axis == kReservedTostCp95Lb) {
                    if (!std::isfinite(cap) || cap < kFloorTostWaiverCp95Lb || cap > 1.0) {
                        return fail("seal-policy:floor:" + who + ": tost_waiver_clopper_pearson_lb " +
                                    num(cap) + " outside [" + num(kFloorTostWaiverCp95Lb) +
                                    ", 1]");
                    }
                } else if (axis == kReservedTostConfidence) {
                    if (!std::isfinite(cap) || !(cap >= kFloorTostWaiverConfidence) ||
                        !(cap < 1.0)) {
                        return fail("seal-policy:floor:" + who + ": tost_waiver_confidence " +
                                    num(cap) + " outside [" +
                                    num(kFloorTostWaiverConfidence) + ", 1)");
                    }
                } else if (axis == kReservedMinMutants) {
                    if (!std::isfinite(cap) || cap < static_cast<double>(kFloorMinMutantsForWaiver) ||
                        cap > 1000000.0 || cap != std::floor(cap)) {
                        return fail("seal-policy:floor:" + who + ": min_mutants_for_waiver " +
                                    num(cap) + " must be an integer >= " +
                                    std::to_string(kFloorMinMutantsForWaiver));
                    }
                } else if (axis == kReservedVerifierPower) {
                    if (!std::isfinite(cap) || cap < kFloorVerifierPower || cap > 1.0) {
                        return fail("seal-policy:floor:" + who + ": verifier_calibration_min_power " +
                                    num(cap) + " outside [" + num(kFloorVerifierPower) +
                                    ", 1]");
                    }
                } else {
                    return fail("seal-policy:axis:" + who + ": unknown reserved key '" + axis +
                                "'");
                }
                continue;
            }
            if (axis.empty()) {
                return fail("seal-policy:axis:" + who + ": empty axis name");
            }
            if (!std::isfinite(cap) || !(cap > 0.0)) {
                return fail("seal-policy:axis:" + who + ": cap for '" + axis +
                            "' must be finite and > 0");
            }
        }
    }
    return true;
}

namespace {

/* The documented [floors] keys (.cyber/seal_policy, Plan 30 7.4.1C).  A
 * missing file is not an error at this layer: callers fall back to
 * default_policy() (mutation 0.90, waiver defaults above), which is why the
 * defaults are documented next to the floors.  Every key present in the file
 * is validated here; an unknown key or a bad value is a typed refusal, never a
 * silent fallback to a permissive default. */
struct FloorsConfig {
    bool     present = false;
    bool     has_mutation = false;
    double   mutation = kFloorMutationKillRate;
    double   cp95_lb = kDefaultTostWaiverCp95Lb;
    double   confidence = kDefaultTostWaiverConfidence;
    uint32_t min_mutants = kDefaultMinMutantsForWaiver;
    double   verifier_power = kFloorVerifierPower;
};

bool parse_floors_key(std::string_view key, std::string_view value, FloorsConfig* floors,
                      std::string* why) {
    auto bad = [&](std::string_view what) {
        if (why) {
            *why = "bad value for '" + std::string(key) + "': '" + std::string(value) +
                   "' (" + std::string(what) + ")";
        }
        return false;
    };
    if (key == "mutation_min_kill_rate") {
        double v = 0.0;
        if (!parse_double(value, &v)) return bad("not a finite number");
        if (v < kFloorMutationKillRate || v > 1.0) {
            return bad("below the 0.85 floor or above 1");
        }
        floors->mutation = v;
        floors->has_mutation = true;
    } else if (key == "mutation_use_adjusted_kill_rate") {
        bool b = false;
        if (!parse_bool(value, &b)) return bad("not a bool");
        /* Consumed by the mutation hook in autonomous_pipeline.cpp, not here. */
    } else if (key == "tost_waiver_clopper_pearson_lb") {
        double v = 0.0;
        if (!parse_double(value, &v)) return bad("not a finite number");
        if (v < kFloorTostWaiverCp95Lb || v > 1.0) {
            return bad("below the 0.85 floor or above 1");
        }
        floors->cp95_lb = v;
    } else if (key == "tost_waiver_confidence") {
        double v = 0.0;
        if (!parse_double(value, &v)) return bad("not a finite number");
        if (!(v >= kFloorTostWaiverConfidence) || !(v < 1.0)) {
            return bad("below the 0.95 floor or outside (0, 1)");
        }
        floors->confidence = v;
    } else if (key == "verifier_calibration_min_power") {
        double v = 0.0;
        if (!parse_double(value, &v)) return bad("not a finite number");
        if (v < kFloorVerifierPower || v > 1.0) {
            return bad("below the 0.67 floor or above 1");
        }
        floors->verifier_power = v;
    } else if (key == "min_mutants_for_waiver") {
        uint32_t v = 0;
        if (!parse_u32(value, &v)) return bad("not a uint32");
        if (v < kFloorMinMutantsForWaiver) return bad("below the 6-mutant floor");
        floors->min_mutants = v;
    } else if (key == "require_hmac_receipt_sig") {
        bool b = false;
        if (!parse_bool(value, &b)) return bad("not a bool");
        /* Consumed by the receipt-signing lane, not here. */
    } else if (key == "require_producer_ne_judge") {
        bool b = false;
        if (!parse_bool(value, &b)) return bad("not a bool");
        if (!b) {
            if (why) *why = "producer != judge is an immutable floor and cannot be disabled";
            return false;
        }
    } else {
        if (why) *why = "unknown key '" + std::string(key) + "'";
        return false;
    }
    return true;
}

/* Stores the waiver parameters on every rule.  They live in the reserved
 * '@'-prefixed axis map so canonical() (and therefore the policy identity and
 * hot-reload comparison) covers them; evaluate() never treats them as axes. */
void apply_floors(const FloorsConfig& floors, SealPolicy* policy) {
    for (auto& [kind, rule] : policy->rules) {
        (void)kind;
        rule.axis_thresholds[std::string(kReservedTostCp95Lb)] = floors.cp95_lb;
        rule.axis_thresholds[std::string(kReservedTostConfidence)] = floors.confidence;
        rule.axis_thresholds[std::string(kReservedMinMutants)] =
            static_cast<double>(floors.min_mutants);
        rule.axis_thresholds[std::string(kReservedVerifierPower)] = floors.verifier_power;
    }
}

bool parse_floors_document(const std::vector<std::string_view>& lines, SealPolicy* out,
                           std::string* err) {
    auto fail = [err](std::size_t line, std::string_view message) {
        if (err) {
            *err = "seal-policy:parse:line " + std::to_string(line) + ": " +
                   std::string(message);
        }
        return false;
    };
    FloorsConfig floors;
    floors.present = true;
    bool in_floors = false;
    bool saw_section = false;
    std::vector<std::string> seen;
    for (std::size_t i = 0; i < lines.size(); ++i) {
        const std::size_t line_no = i + 1;
        std::string_view line = trim(lines[i]);
        if (line.empty() || line.front() == '#') continue;
        if (line.front() == '[') {
            if (line.back() != ']') return fail(line_no, "malformed section header");
            const std::string_view section = trim(line.substr(1, line.size() - 2));
            if (section != "floors") {
                return fail(line_no, "unknown section '" + std::string(section) + "'");
            }
            in_floors = true;
            saw_section = true;
            continue;
        }
        const std::size_t hash = line.find('#');
        if (hash != std::string_view::npos) line = trim(line.substr(0, hash));
        const std::size_t eq = line.find('=');
        if (eq == std::string_view::npos) return fail(line_no, "expected 'key = value'");
        if (!in_floors) return fail(line_no, "key outside a [floors] section");
        const std::string_view key = trim(line.substr(0, eq));
        const std::string_view value = trim(line.substr(eq + 1));
        if (key.empty() || value.empty()) return fail(line_no, "empty key or value");
        if (std::find(seen.begin(), seen.end(), key) != seen.end()) {
            return fail(line_no, "duplicate key '" + std::string(key) + "'");
        }
        seen.push_back(std::string(key));
        std::string why;
        if (!parse_floors_key(key, value, &floors, &why)) return fail(line_no, why);
    }
    if (!saw_section) return fail(1, "expected [floors] section");
    SealPolicy policy;
    policy.version = kPolicyVersion;
    policy.rules = default_policy().rules;
    if (floors.has_mutation) {
        for (auto& [kind, rule] : policy.rules) {
            (void)kind;
            rule.mutation_min_kill_rate = floors.mutation;
        }
    }
    apply_floors(floors, &policy);
    *out = std::move(policy);
    return true;
}

bool parse_document(std::string_view text, SealPolicy* out, std::string* err) {
    auto fail = [err](std::size_t line, std::string_view message) {
        if (err) {
            *err = "seal-policy:parse:line " + std::to_string(line) + ": " +
                   std::string(message);
        }
        return false;
    };

    std::vector<std::string_view> lines;
    std::size_t start = 0;
    while (true) {
        const std::size_t nl = text.find('\n', start);
        if (nl == std::string_view::npos) {
            lines.push_back(text.substr(start));
            break;
        }
        lines.push_back(text.substr(start, nl - start));
        start = nl + 1;
    }

    /* A [floors] document (Plan 30 7.4.1C) is recognized by its first content
     * line: a section header or a bare 'key = value'.  The canonical TSV rule
     * document starts with 'seal-policy<TAB><version>'. */
    for (const std::string_view raw : lines) {
        const std::string_view first = trim(raw);
        if (first.empty() || first.front() == '#') continue;
        if (first.front() == '[' ||
            (first.find('=') != std::string_view::npos &&
             first.find('\t') == std::string_view::npos)) {
            return parse_floors_document(lines, out, err);
        }
        break;
    }

    SealPolicy policy;
    policy.version = 0;
    bool header_seen = false;
    FloorsConfig floors;
    std::vector<std::string> floor_keys;

    for (std::size_t i = 0; i < lines.size(); ++i) {
        const std::size_t line_no = i + 1;
        const std::string_view line = trim(lines[i]);
        if (line.empty() || line.front() == '#') continue;

        const std::vector<std::string_view> fields = split_view(line, '\t');
        if (!header_seen) {
            if (fields.size() != 2 || fields[0] != "seal-policy") {
                return fail(line_no, "expected 'seal-policy<TAB><version>' header");
            }
            uint32_t version = 0;
            if (!parse_u32(fields[1], &version)) {
                return fail(line_no, "version is not a uint32");
            }
            if (version != kPolicyVersion) {
                return fail(line_no, "unsupported policy version");
            }
            policy.version = version;
            header_seen = true;
            continue;
        }

        if (fields[0] == "floors") {
            if (floors.present) return fail(line_no, "duplicate 'floors' record");
            floors.present = true;
            for (std::size_t f = 1; f < fields.size(); ++f) {
                const std::string_view field = fields[f];
                const std::size_t eq = field.find('=');
                if (eq == std::string_view::npos) {
                    return fail(line_no, "floors entry must be key=value");
                }
                const std::string_view key = field.substr(0, eq);
                const std::string_view value = field.substr(eq + 1);
                if (std::find(floor_keys.begin(), floor_keys.end(), key) != floor_keys.end()) {
                    return fail(line_no, "duplicate floors key '" + std::string(key) + "'");
                }
                floor_keys.push_back(std::string(key));
                std::string why;
                if (!parse_floors_key(key, value, &floors, &why)) return fail(line_no, why);
            }
            continue;
        }
        if (fields.size() < 2 || fields[0] != "rule") {
            return fail(line_no, "expected 'rule' record");
        }
        GoalKind kind = GoalKind::Count;
        if (!goal_kind_from_string(fields[1], &kind) || kind == GoalKind::Count) {
            return fail(line_no, "unknown goal kind");
        }
        if (policy.rules.find(kind) != policy.rules.end()) {
            return fail(line_no, "duplicate rule for goal kind");
        }

        Rule rule;
        bool saw_legs = false;
        bool saw_tost = false;
        bool saw_mutation = false;
        bool saw_tau = false;
        for (std::size_t f = 2; f < fields.size(); ++f) {
            const std::string_view field = fields[f];
            const std::size_t eq = field.find('=');
            if (eq == std::string_view::npos) {
                return fail(line_no, "expected key=value field");
            }
            const std::string_view key = field.substr(0, eq);
            const std::string_view value = field.substr(eq + 1);

            if (key == "legs") {
                if (saw_legs) return fail(line_no, "duplicate 'legs' field");
                saw_legs = true;
                if (!value.empty()) {
                    for (const std::string_view name : split_view(value, ',')) {
                        Leg leg = Leg::Count;
                        if (!leg_from_string(name, &leg) || leg == Leg::Count) {
                            return fail(line_no, "unknown leg name");
                        }
                        if (has_leg(rule, leg)) {
                            return fail(line_no, "duplicate leg name");
                        }
                        rule.required.push_back(leg);
                    }
                }
            } else if (key == "tost") {
                if (saw_tost) return fail(line_no, "duplicate 'tost' field");
                saw_tost = true;
                if (!tost_mode_from_string(value, &rule.tost_mode)) {
                    return fail(line_no, "unknown tost mode");
                }
            } else if (key == "mutation") {
                if (saw_mutation) return fail(line_no, "duplicate 'mutation' field");
                saw_mutation = true;
                if (!parse_double(value, &rule.mutation_min_kill_rate)) {
                    return fail(line_no, "mutation is not a finite number");
                }
            } else if (key == "tau") {
                if (saw_tau) return fail(line_no, "duplicate 'tau' field");
                saw_tau = true;
                if (!parse_double(value, &rule.tau_mde_factor)) {
                    return fail(line_no, "tau is not a finite number");
                }
            } else if (key == "axis") {
                if (!value.empty()) {
                    for (const std::string_view entry : split_view(value, ',')) {
                        const std::size_t colon = entry.find(':');
                        if (colon == std::string_view::npos || colon == 0) {
                            return fail(line_no, "axis entry must be name:cap");
                        }
                        const std::string name(entry.substr(0, colon));
                        double cap = 0.0;
                        if (!parse_double(entry.substr(colon + 1), &cap)) {
                            return fail(line_no, "axis cap is not a finite number");
                        }
                        if (rule.axis_thresholds.find(name) != rule.axis_thresholds.end()) {
                            return fail(line_no, "duplicate axis threshold");
                        }
                        rule.axis_thresholds[name] = cap;
                    }
                }
            } else {
                return fail(line_no, "unknown field key");
            }
        }
        if (!saw_legs) return fail(line_no, "missing 'legs' field");
        if (!saw_tost) return fail(line_no, "missing 'tost' field");
        if (!saw_mutation) return fail(line_no, "missing 'mutation' field");
        if (!saw_tau) return fail(line_no, "missing 'tau' field");
        normalize_rule(rule);
        policy.rules[kind] = std::move(rule);
    }

    if (!header_seen) return fail(1, "empty document");
    if (floors.present) {
        if (policy.rules.empty()) {
            /* A floors-only document customizes the default rule set. */
            policy.rules = default_policy().rules;
            if (floors.has_mutation) {
                for (auto& [kind, rule] : policy.rules) {
                    (void)kind;
                    rule.mutation_min_kill_rate = floors.mutation;
                }
            }
        } else if (floors.has_mutation) {
            for (const auto& [kind, rule] : policy.rules) {
                if (rule.mutation_min_kill_rate < floors.mutation) {
                    return fail(1, std::string("rule '") + goal_kind_name(kind) +
                                       "' mutation is below the floors value");
                }
            }
        }
        apply_floors(floors, &policy);
    }
    *out = std::move(policy);
    return true;
}

} // namespace

bool load(const std::string& path, SealPolicy* policy, std::string* err) {
    if (policy == nullptr) {
        if (err) *err = "seal-policy:null-policy";
        return false;
    }
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        if (err) *err = "seal-policy:io-open:" + path;
        return false;
    }
    std::string data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (in.bad()) {
        if (err) *err = "seal-policy:io-read:" + path;
        return false;
    }
    if (data.size() > kMaxPolicyBytes) {
        if (err) *err = "seal-policy:too-large:" + std::to_string(data.size());
        return false;
    }
    SealPolicy parsed;
    if (!parse_document(data, &parsed, err)) return false;
    if (!validate(parsed, err)) return false;
    parsed.sha256 = policy_sha256(parsed);
    *policy = std::move(parsed);
    return true;
}

bool load_or_default(const std::string& path, SealPolicy* policy, std::string* status,
                     std::string* err) {
    if (policy == nullptr) {
        if (err) *err = "seal-policy:null-policy";
        return false;
    }
    if (status) status->clear();
    std::error_code ec;
    const bool exists = std::filesystem::exists(path, ec);
    if (ec || !exists) {
        SealPolicy fallback = default_policy();
        std::string floor_err;
        /* The fallback is only allowed to be as weak as the floors permit; a
         * default that ever dropped below them would be a refusal, not a
         * silent weakening. */
        if (!validate(fallback, &floor_err)) {
            if (err) *err = floor_err;
            return false;
        }
        *policy = std::move(fallback);
        if (status) *status = "NODATA:seal-policy-absent:default-policy";
        return true;
    }
    return load(path, policy, err);
}

bool save(const std::string& path, const SealPolicy& policy, std::string* err) {
    std::string reason;
    if (!validate(policy, &reason)) {
        if (err) *err = std::move(reason);
        return false;
    }
    const std::string document = canonical(policy);
    const std::filesystem::path target(path);
    const std::filesystem::path tmp = target.string() + ".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) {
            if (err) *err = "seal-policy:io-open:" + tmp.string();
            return false;
        }
        out.write(document.data(), static_cast<std::streamsize>(document.size()));
        if (!out) {
            if (err) *err = "seal-policy:io-write:" + tmp.string();
            return false;
        }
    }
    std::error_code ec;
    std::filesystem::rename(tmp, target, ec);
    if (ec) {
        std::error_code ignored;
        std::filesystem::remove(tmp, ignored);
        if (err) *err = "seal-policy:io-rename:" + ec.message();
        return false;
    }
    return true;
}

namespace {

double regression_of(const AxisMeasurement& m) {
    return m.higher_is_better ? -m.delta : m.delta;
}

double improvement_of(const AxisMeasurement& m) {
    return m.higher_is_better ? m.delta : -m.delta;
}

/* A leg counts only when it was supplied AND passed: an absent leg is
 * unmeasured evidence, never a pass. */
bool leg_measured_passed(const EvidenceSet& evidence, Leg leg) {
    const auto it = evidence.legs.find(leg);
    return it != evidence.legs.end() && it->second.present && it->second.passed;
}

bool any_measured_axis(const EvidenceSet& evidence) {
    for (const auto& [name, m] : evidence.axes) {
        (void)name;
        if (m.measured) return true;
    }
    return false;
}

/* The mutation rate the policy is allowed to judge.  The raw rate charges
 * uncovered survivors as kills, so it can only overstate the true rate; when
 * the coverage denominator was measurable ("OK") the adjusted rate is the
 * authoritative one and the raw number is never used, even if it is the only
 * thing in the legacy single-rate field.  Supplying the raw rate without the
 * adjusted one under "OK" coverage is refused rather than silently falling
 * back.  Without a coverage denominator the adjusted rate is undefined, so the
 * raw rate is used. */
struct MutationRate {
    double      rate = -1.0;
    bool        known = true;
    std::string nodata;
};

MutationRate authoritative_mutation_rate(const EvidenceSet& evidence) {
    MutationRate out;
    out.rate = evidence.mutation_kill_rate;
    if (evidence.mutation_coverage_status == "OK") {
        if (evidence.mutation_adjusted_kill_rate >= 0.0) {
            out.rate = evidence.mutation_adjusted_kill_rate;
        } else if (evidence.mutation_raw_kill_rate >= 0.0) {
            out.known = false;
            out.rate = -1.0;
            out.nodata = "NODATA:mutation-rate-ambiguous:coverage-ok-without-adjusted";
        }
    } else if (evidence.mutation_raw_kill_rate >= 0.0) {
        out.rate = evidence.mutation_raw_kill_rate;
    }
    return out;
}

} // namespace

/* Exact one-sided Clopper-Pearson lower bound for `killed` successes in
 * `total` trials: the p with P(Bin(total, p) >= killed) == alpha, found by
 * bisection on the exact binomial upper tail (log-gamma PMFs).  alpha is
 * 1 - confidence (0.05 for a 95% one-sided bound).  This is the honest bar for
 * a TOST waiver: a point estimate can look perfect while a small mutant set is
 * still compatible with a much lower true kill probability. */
double clopper_pearson_lower_bound(std::uint32_t killed, std::uint32_t total,
                                   double alpha) noexcept {
    if (total == 0 || killed == 0 || killed > total) return 0.0;
    if (!(alpha > 0.0) || !(alpha < 1.0)) alpha = 0.05;
    const auto upper_tail = [killed, total](double p) {
        if (p <= 0.0) return 0.0;
        if (p >= 1.0) return 1.0;
        const double lg_n1 = std::lgamma(static_cast<double>(total) + 1.0);
        const double lp = std::log(p);
        const double lq = std::log1p(-p);
        double sum = 0.0;
        for (std::uint32_t i = killed; i <= total; ++i) {
            const double log_pmf =
                lg_n1 - std::lgamma(static_cast<double>(i) + 1.0) -
                std::lgamma(static_cast<double>(total - i) + 1.0) +
                static_cast<double>(i) * lp + static_cast<double>(total - i) * lq;
            sum += std::exp(log_pmf);
        }
        return sum;
    };
    double lo = 0.0;
    double hi = 1.0;
    for (int iter = 0; iter < 80; ++iter) {
        const double mid = 0.5 * (lo + hi);
        if (upper_tail(mid) < alpha) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    return lo;
}

namespace {

/* Mutation counts ride in the mutation leg's detail string:
 * "killed=<k>;mutants=<n>" (also accepts total=/denominator= and k=/n=).
 * They are the honest denominator for the Clopper-Pearson waiver; without
 * them the waiver is refused with a typed NODATA reason, never granted from
 * the point estimate alone. */
bool parse_mutation_counts(std::string_view detail, std::uint32_t* killed,
                           std::uint32_t* mutants) {
    bool has_killed = false;
    bool has_mutants = false;
    std::uint32_t k = 0;
    std::uint32_t n = 0;
    std::size_t start = 0;
    while (start < detail.size()) {
        std::size_t end = start;
        while (end < detail.size() && detail[end] != ';' && detail[end] != ',' &&
               detail[end] != ' ') {
            ++end;
        }
        const std::string_view token = detail.substr(start, end - start);
        start = end + 1;
        const std::size_t eq = token.find('=');
        if (eq == std::string_view::npos) continue;
        const std::string_view key = token.substr(0, eq);
        std::uint32_t value = 0;
        if (!parse_u32(token.substr(eq + 1), &value)) continue;
        if (iequals(key, "killed") || iequals(key, "k")) {
            k = value;
            has_killed = true;
        } else if (iequals(key, "mutants") || iequals(key, "total") ||
                   iequals(key, "denominator") || iequals(key, "n")) {
            n = value;
            has_mutants = true;
        }
    }
    if (!has_killed || !has_mutants || k > n) return false;
    *killed = k;
    *mutants = n;
    return true;
}

} // namespace

PolicyDecision evaluate(const SealPolicy& policy, GoalKind kind, const EvidenceSet& evidence) {
    PolicyDecision decision;
    decision.sha256 = policy.sha256.empty() ? policy_sha256(policy) : policy.sha256;

    const auto it = policy.rules.find(kind);
    if (it == policy.rules.end()) {
        decision.adopted = false;
        decision.rule_applied = "none";
        decision.nodata = "NODATA:no-rule-for-goal-kind";
        return decision;
    }
    const Rule& rule = it->second;

    /* Re-check the floors on this single rule: an in-memory policy must not be
     * able to bypass them by never going through load(). */
    SealPolicy single;
    single.version = policy.version;
    single.rules[kind] = rule;
    std::string floor_err;
    if (!validate(single, &floor_err)) {
        decision.adopted = false;
        decision.rule_applied = "invalid";
        decision.violated.push_back("policy-floor");
        decision.nodata = "NODATA:policy-below-floor";
        return decision;
    }

    decision.rule_applied = rule_summary(kind, rule);
    std::string waiver_refusal;
    const MutationRate mutation = authoritative_mutation_rate(evidence);

    for (const Leg leg : rule.required) {
        if (leg == Leg::Mutation) {
            if (!evidence.mutation_measured || mutation.rate < 0.0 || !mutation.known) {
                decision.missing.push_back(leg_name(leg));
            } else if (mutation.rate < rule.mutation_min_kill_rate) {
                decision.violated.push_back(leg_name(leg));
            } else {
                decision.satisfied.push_back(leg_name(leg));
            }
            continue;
        }
        if (leg == Leg::Tost) {
            const bool bench_measurable = evidence.tost_measured || any_measured_axis(evidence);
            if (kind != GoalKind::Performance && rule.tost_mode == TostMode::NonInferior &&
                !bench_measurable) {
                /* No bench axis: waive the tost leg only when every
                 * compensating leg is measured and passing AND the mutation
                 * evidence clears the exact one-sided Clopper-Pearson lower
                 * bound with at least min_mutants_for_waiver mutants.  A point
                 * estimate alone is never sufficient.  A Performance goal
                 * never reaches this branch (tost=improve is mandatory and
                 * unwaivable). */
                const double cp_bar = rule_tost_cp95_lb(rule);
                const double confidence = rule_tost_confidence(rule);
                const uint32_t min_mutants = rule_min_mutants(rule);
                const bool compensates =
                    evidence.mutation_measured && mutation.known &&
                    mutation.rate >= rule.mutation_min_kill_rate &&
                    leg_measured_passed(evidence, Leg::AbiParity) &&
                    leg_measured_passed(evidence, Leg::Replay) &&
                    leg_measured_passed(evidence, Leg::Honeypots) &&
                    leg_measured_passed(evidence, Leg::Rollback);
                bool waived = false;
                std::string refusal;
                std::uint32_t killed = 0;
                std::uint32_t mutants = 0;
                const auto mut_leg = evidence.legs.find(Leg::Mutation);
                const bool counts_ok =
                    mut_leg != evidence.legs.end() &&
                    parse_mutation_counts(mut_leg->second.detail, &killed, &mutants);
                if (compensates) {
                    if (!counts_ok) {
                        refusal = "tost-waiver-refused:no-mutant-counts";
                    } else if (mutants < min_mutants) {
                        refusal = "tost-waiver-refused:insufficient-mutants:" +
                                  std::to_string(mutants) + "<" +
                                  std::to_string(min_mutants);
                    } else {
                        const double lb = clopper_pearson_lower_bound(
                            killed, mutants, 1.0 - confidence);
                        if (lb < cp_bar) {
                            refusal = "tost-waiver-refused:cp95-lb:" + num(lb) + "<" +
                                      num(cp_bar);
                        } else {
                            waived = true;
                            decision.tost_waiver =
                                "tost-waived:no-bench-axis:compensated-by:mutation>=" +
                                num(cp_bar) + ":cp95-lb=" + num(lb) +
                                ":killed=" + std::to_string(killed) +
                                ":mutants=" + std::to_string(mutants);
                        }
                    }
                } else if (evidence.mutation_measured && mutation.known &&
                           mutation.rate >= 0.0 &&
                           mutation.rate < rule.mutation_min_kill_rate) {
                    /* The mutation honesty floor is the rule that failed, so
                     * name it instead of leaving a bare missing-evidence:tost.
                     * The CP bar and the mutant minimum are not consulted: the
                     * rate itself is below the bar the waiver requires. */
                    refusal = "tost-waiver-refused:honesty-floor:mutation-rate:" +
                              num(mutation.rate) + "<" +
                              num(rule.mutation_min_kill_rate);
                } else {
                    /* No waiver: name the first compensating leg that is not
                     * measured-and-passing.  A FAILED leg (a poisoned
                     * honeypot, a broken ABI/replay/rollback) is a RED
                     * refusal, never a waiver; an absent one stays NODATA. */
                    for (const Leg comp_leg :
                         {Leg::AbiParity, Leg::Replay, Leg::Honeypots, Leg::Rollback}) {
                        const auto comp = evidence.legs.find(comp_leg);
                        if (comp == evidence.legs.end() || !comp->second.present) {
                            refusal = "tost-waiver-refused:compensating-leg-missing:" +
                                      std::string(leg_name(comp_leg));
                            break;
                        }
                        if (!comp->second.passed) {
                            refusal = "tost-waiver-refused:compensating-leg-failed:" +
                                      std::string(leg_name(comp_leg));
                            break;
                        }
                    }
                }
                if (waived) {
                    decision.satisfied.push_back(leg_name(leg));
                } else {
                    decision.missing.push_back(leg_name(leg));
                    if (!refusal.empty()) waiver_refusal = refusal;
                }
                continue;
            }
            if (rule.tost_mode == TostMode::Improve) {
                const auto axis = evidence.axes.find(evidence.target_axis);
                if (evidence.target_axis.empty() || axis == evidence.axes.end() ||
                    !axis->second.measured) {
                    decision.missing.push_back("target_axis");
                } else {
                    const double need = axis->second.mde * rule.tau_mde_factor;
                    if (improvement_of(axis->second) < need) {
                        decision.violated.push_back(leg_name(leg));
                    } else {
                        decision.satisfied.push_back(leg_name(leg));
                    }
                }
            } else if (rule.tost_mode == TostMode::NonInferior) {
                bool any = false;
                bool regressed = false;
                for (const auto& [name, m] : evidence.axes) {
                    (void)name;
                    if (!m.measured) continue;
                    any = true;
                    if (regression_of(m) > m.mde) regressed = true;
                }
                if (!any) {
                    decision.missing.push_back(leg_name(leg));
                } else if (regressed) {
                    decision.violated.push_back(leg_name(leg));
                } else {
                    decision.satisfied.push_back(leg_name(leg));
                }
            }
            continue;
        }

        const auto ev = evidence.legs.find(leg);
        if (ev == evidence.legs.end() || !ev->second.present) {
            decision.missing.push_back(leg_name(leg));
        } else if (!ev->second.passed) {
            decision.violated.push_back(leg_name(leg));
        } else {
            decision.satisfied.push_back(leg_name(leg));
        }
    }

    for (const auto& [axis_name, cap] : rule.axis_thresholds) {
        if (is_reserved_axis(axis_name)) continue; /* policy metadata, not an axis */
        const auto m = evidence.axes.find(axis_name);
        if (m == evidence.axes.end() || !m->second.measured) {
            decision.missing.push_back("axis:" + axis_name);
        } else if (regression_of(m->second) > cap) {
            decision.violated.push_back("axis:" + axis_name);
        } else {
            decision.satisfied.push_back("axis:" + axis_name);
        }
    }

    /* F03: a measured verifier that cannot tell a real fix from a vacuous one
     * must block the seal.  The floor is immutable here; a policy may raise it
     * with '@seal.verifier_power'.  An unmeasured score is not judged by this
     * policy (the verifier lane reports its own NODATA). */
    const double verifier_floor = rule_verifier_power(rule);
    const bool verifier_underpowered =
        evidence.verifier_power >= 0.0 && evidence.verifier_power < verifier_floor;
    if (verifier_underpowered) decision.violated.push_back("verifier_power");

    decision.adopted = decision.missing.empty() && decision.violated.empty();
    if (!decision.missing.empty()) {
        decision.nodata = "NODATA:missing-evidence:" + join(decision.missing, ",");
        if (!mutation.known) {
            decision.nodata += ":" + mutation.nodata;
        } else if (!waiver_refusal.empty()) {
            decision.nodata += ":" + waiver_refusal;
        }
    } else if (verifier_underpowered) {
        decision.nodata = "NODATA:verifier-power-below-floor";
    }
    return decision;
}

namespace {

struct ChangeReport {
    bool                     ok = true;
    std::string              reject;
    std::vector<std::string> changes;
    bool                     any_loosened = false;
};

std::string num_change(std::string_view what, double from, double to) {
    std::string out(what);
    out += ' ';
    out += num(from);
    out += "->";
    out += num(to);
    return out;
}

ChangeReport compare_policies(const SealPolicy& current, const SealPolicy& next) {
    ChangeReport report;
    for (const auto& [kind, cur] : current.rules) {
        const auto it = next.rules.find(kind);
        if (it == next.rules.end()) {
            report.ok = false;
            report.reject = std::string("rule '") + goal_kind_name(kind) + "' removed";
            return report;
        }
        const Rule& nxt = it->second;
        for (const Leg leg : cur.required) {
            if (!has_leg(nxt, leg)) {
                report.ok = false;
                report.reject = std::string("required leg '") + leg_name(leg) +
                                "' dropped for '" + goal_kind_name(kind) + "'";
                return report;
            }
        }
        if (static_cast<uint8_t>(nxt.tost_mode) < static_cast<uint8_t>(cur.tost_mode)) {
            report.ok = false;
            report.reject = std::string("tost mode for '") + goal_kind_name(kind) +
                            "' lowered from " + tost_mode_name(cur.tost_mode) + " to " +
                            tost_mode_name(nxt.tost_mode);
            return report;
        }
        if (nxt.tost_mode != cur.tost_mode) {
            report.changes.push_back(std::string(goal_kind_name(kind)) + " tost " +
                                     tost_mode_name(cur.tost_mode) + "->" +
                                     tost_mode_name(nxt.tost_mode));
        }
        if (nxt.mutation_min_kill_rate != cur.mutation_min_kill_rate) {
            report.changes.push_back(
                num_change(std::string(goal_kind_name(kind)) + " mutation",
                           cur.mutation_min_kill_rate, nxt.mutation_min_kill_rate));
            if (nxt.mutation_min_kill_rate < cur.mutation_min_kill_rate) report.any_loosened = true;
        }
        if (nxt.tau_mde_factor != cur.tau_mde_factor) {
            report.changes.push_back(
                num_change(std::string(goal_kind_name(kind)) + " tau", cur.tau_mde_factor,
                           nxt.tau_mde_factor));
            if (nxt.tau_mde_factor < cur.tau_mde_factor) report.any_loosened = true;
        }
        for (const auto& [axis, cap] : cur.axis_thresholds) {
            const auto nit = nxt.axis_thresholds.find(axis);
            if (nit == nxt.axis_thresholds.end()) {
                report.ok = false;
                report.reject = std::string("axis threshold '") + axis + "' removed for '" +
                                goal_kind_name(kind) + "'";
                return report;
            }
            if (nit->second != cap) {
                report.changes.push_back(num_change(
                    std::string(goal_kind_name(kind)) + " axis " + axis, cap, nit->second));
                if (nit->second > cap) report.any_loosened = true;
            }
        }
        for (const auto& [axis, cap] : nxt.axis_thresholds) {
            if (cur.axis_thresholds.find(axis) == cur.axis_thresholds.end()) {
                report.changes.push_back(std::string(goal_kind_name(kind)) + " axis " + axis +
                                         " +" + num(cap));
            }
        }
        for (const Leg leg : nxt.required) {
            if (!has_leg(cur, leg)) {
                report.changes.push_back(std::string(goal_kind_name(kind)) + " +leg " +
                                         leg_name(leg));
            }
        }
    }
    for (const auto& [kind, rule] : next.rules) {
        if (current.rules.find(kind) == current.rules.end()) {
            report.changes.push_back(std::string("+rule ") + goal_kind_name(kind) + " (" +
                                     rule_summary(kind, rule) + ")");
        }
    }
    if (report.changes.empty()) {
        report.ok = false;
        report.reject = "no-op: the policy is unchanged";
    }
    return report;
}

} // namespace

bool propose_change(const SealPolicy& current, const SealPolicy& next, std::string* why,
                    std::string* err) {
    return propose_change(current, next, std::string(kDefaultLedgerPath), "operator", "", why,
                          err);
}

bool propose_change(const SealPolicy& current, const SealPolicy& next,
                    const std::string& ledger_path, std::string_view who,
                    std::string_view reason, std::string* why, std::string* err) {
    if (why) why->clear();
    if (err) err->clear();

    std::string floor_err;
    if (!validate(next, &floor_err)) {
        if (why) *why = "rejected:" + floor_err;
        return false;
    }

    const ChangeReport report = compare_policies(current, next);
    if (!report.ok) {
        if (why) *why = "rejected:" + report.reject;
        return false;
    }

    if (ledger_path.empty()) {
        if (err) *err = "seal-policy:ledger-path-empty";
        return false;
    }

    const std::string old_sha = policy_sha256(current);
    const std::string new_sha = policy_sha256(next);
    const std::string summary = join(report.changes, "; ");
    const std::string ledger_reason =
        reason.empty() ? summary : std::string(reason) + " [" + summary + "]";

    std::ofstream ledger(ledger_path, std::ios::binary | std::ios::app);
    if (!ledger) {
        if (err) *err = "seal-policy:ledger-open:" + ledger_path;
        return false;
    }
    ledger << old_sha << '\t' << new_sha << '\t' << ledger_field(who) << '\t'
           << ledger_field(ledger_reason) << '\n';
    if (!ledger) {
        if (err) *err = "seal-policy:ledger-write:" + ledger_path;
        return false;
    }

    if (why) {
        *why = std::string(report.any_loosened ? "accepted:within-floor-move:"
                                              : "accepted:stricter:") +
               summary;
    }
    return true;
}

bool reload_if_changed(const std::string& path, SealPolicy* policy, std::string* err) {
    if (policy == nullptr) {
        if (err) *err = "seal-policy:null-policy";
        return false;
    }
    std::error_code ec;
    const auto mtime = std::filesystem::last_write_time(path, ec);
    if (ec) {
        if (err) *err = "seal-policy:io-stat:" + path + ":" + ec.message();
        return false;
    }
    SealPolicy candidate;
    std::string load_err;
    if (!load(path, &candidate, &load_err)) {
        if (err) *err = load_err;
        return false;
    }
    const std::filesystem::path absolute = std::filesystem::absolute(path, ec);
    const std::string key = ec ? path : absolute.lexically_normal().string();

    std::lock_guard<std::mutex> lock(g_reload_mutex);
    const auto it = g_reload_state.find(key);
    if (it != g_reload_state.end() && it->second.mtime == mtime &&
        it->second.sha == candidate.sha256 && policy->sha256 == candidate.sha256) {
        return false;
    }
    ReloadState& state = g_reload_state[key];
    state.mtime = mtime;
    state.sha = candidate.sha256;
    if (policy->sha256 == candidate.sha256) return false;
    *policy = std::move(candidate);
    return true;
}

} // namespace cyber::seal
