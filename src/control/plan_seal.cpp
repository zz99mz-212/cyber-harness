#include "cyber/plan_seal.hpp"

#include "cyber/core.hpp"
#include "cyber/seal_repair.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cmath>
#include <fstream>
#include <initializer_list>
#include <optional>
#include <set>
#include <string_view>
#include <system_error>
#include <utility>

namespace cyber::planseal {
namespace {

constexpr std::string_view kReceiptMagic = "plan-seal-receipt";
constexpr std::string_view kUnnamedCycle = "<unnamed>";

/* Fraction of the seal rate above which the census is considered healthy. */
constexpr double kHealthySealRate = 0.90;

std::string escape_field(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (const char c : s) {
        switch (c) {
            case '\\': out += "\\\\"; break;
            case '\t': out += "\\t"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            default: out.push_back(c); break;
        }
    }
    return out;
}

std::string json_string(std::string_view s) {
    std::string out = "\"";
    out.reserve(s.size() + 2);
    for (const unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    static const char kHex[] = "0123456789abcdef";
                    out += "\\u00";
                    out.push_back(kHex[(c >> 4) & 0xF]);
                    out.push_back(kHex[c & 0xF]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    out.push_back('"');
    return out;
}

/* Shortest round-trip decimal, never locale dependent. */
std::string num_repr(double v) {
    if (!std::isfinite(v)) return "nan";
    char buf[64];
    const auto res = std::to_chars(buf, buf + sizeof(buf), v);
    if (res.ec != std::errc{}) return "nan";
    return std::string(buf, res.ptr);
}

std::string lower(std::string_view s) {
    std::string out(s);
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

bool contains_ci(std::string_view hay, std::string_view needle) {
    return lower(hay).find(lower(needle)) != std::string::npos;
}

std::string line(std::string_view key, std::string_view value) {
    return std::string(key) + '\t' + escape_field(value) + '\n';
}

/* One `reason=count` census detail token back to its reason. Only a trailing
 * decimal count is stripped, so a reason that itself contains '=' survives. */
std::string census_reason(std::string entry) {
    const std::size_t eq = entry.rfind('=');
    if (eq != std::string::npos && eq + 1 < entry.size() &&
        std::all_of(entry.begin() + static_cast<std::ptrdiff_t>(eq) + 1, entry.end(),
                    [](unsigned char c) { return std::isdigit(c) != 0; })) {
        entry.resize(eq);
    }
    return entry;
}

/* Could one more repair round change this census reason? The seal-repair
 * policy is the authority for what an attempt may do:
 *   - a repair-consuming action (splice / new synthesis / narrow diff /
 *     refresh oracle / ...) is exactly what an extra round executes;
 *   - RETARGET_SYMBOL (offline-no-template, no-fixable-structure) and
 *     TRANSPORT_RETRY (provider-unavailable) are not repair rounds: raising
 *     the bound would only repeat the same answer, which is the ratchet the
 *     census observed (4 -> 5 -> 6 -> 7 with no possible effect);
 *   - STOP is no action, but the historical `t4-repair-exhausted` census key
 *     is not parsed by the policy and is the class this dial exists for, so it
 *     stays applicable. */
bool repair_rounds_applicable(std::string_view reason) {
    const cyber::seal::SealRepairDirective directive =
        cyber::seal::directive_for_reason(reason, /*real_definition=*/true);
    switch (directive.action) {
        case cyber::seal::SealRepairAction::RetargetSymbol:
        case cyber::seal::SealRepairAction::TransportRetry:
            return false;
        case cyber::seal::SealRepairAction::Stop:
            return contains_ci(reason, "t4-repair") || contains_ci(reason, "splice");
        default:
            return true;
    }
}

std::string json_array(const std::vector<std::string>& values) {
    std::string out = "[";
    for (std::size_t i = 0; i < values.size(); ++i) {
        if (i != 0) out += ',';
        out += json_string(values[i]);
    }
    out.push_back(']');
    return out;
}

std::vector<std::string> sorted(const std::set<std::string>& values) {
    return std::vector<std::string>(values.begin(), values.end());
}

/* Sum of census refusal reasons matching any needle.  `detail` receives one
 * `reason=count` token per matched reason, sorted by the census map. */
uint64_t sum_reasons(const cyber::metrics::SealCensus& census,
                     std::initializer_list<std::string_view> needles,
                     std::vector<std::string>* detail) {
    uint64_t total = 0;
    for (const auto& [reason, count] : census.per_reason) {
        bool hit = false;
        for (const std::string_view needle : needles) {
            if (contains_ci(reason, needle)) {
                hit = true;
                break;
            }
        }
        if (!hit) continue;
        total += count;
        if (detail != nullptr) {
            detail->push_back((reason.empty() ? std::string("none") : reason) + "=" +
                              std::to_string(count));
        }
    }
    return total;
}

std::string join(const std::vector<std::string>& parts, std::string_view sep) {
    std::string out;
    for (std::size_t i = 0; i < parts.size(); ++i) {
        if (i != 0) out += sep;
        out += parts[i];
    }
    return out;
}

/* A knob lookup that never invents a fallback.  The FIRST declared name in
 * `names` wins, so the list order is the deterministic tie-break; when none is
 * declared the result carries a typed `NODATA:<family>:no-declared-knob`
 * instead of a default borrowed from another family. */
struct KnobPick {
    std::optional<cyber::tune::Tunable> knob;
    std::string                        nodata;
};

KnobPick find_knob(const cyber::tune::TunableRegistry& registry,
                   std::initializer_list<const char*> names, std::string_view family) {
    for (const char* name : names) {
        if (auto t = registry.get(name)) return KnobPick{std::move(t), {}};
    }
    return KnobPick{std::nullopt,
                    "NODATA:" + std::string(family) + ":no-declared-knob"};
}

/* Typed absence row for the dial table: it names no tunable and must never be
 * applied, but it keeps "no knob" visible instead of silently doing nothing. */
Dial nodata_dial(const KnobPick& pick, std::string why) {
    Dial d;
    d.tunable = pick.nodata;
    d.why     = std::move(why);
    return d;
}

/* Raises `t` by `step` (at least 1.5x for wide knobs), clamped to its bounds.
 * Returns nullopt when the knob is already at its maximum. */
std::optional<double> raised(const cyber::tune::Tunable& t, bool multiplicative) {
    double next = t.value + 1.0;
    if (multiplicative) {
        next = std::max(t.value + 8.0, t.value * 1.5);
    }
    next = std::min(t.max_value, std::max(t.min_value, next));
    if (!(next > t.value)) return std::nullopt;
    return next;
}

std::string bounds_text(const cyber::tune::Tunable& t) {
    return "[" + num_repr(t.min_value) + "," + num_repr(t.max_value) + "]";
}

std::string plan_context(const PlanSealReceipt& receipt) {
    if (receipt.plan_id.empty()) return {};
    return "plan=" + receipt.plan_id + " verdict=" + receipt.verdict + " ";
}

Dial make_dial(const cyber::tune::Tunable& t, double next, const std::string& why) {
    Dial d;
    d.tunable = t.name;
    d.value   = next;
    d.min     = t.min_value;
    d.max     = t.max_value;
    d.why     = why;
    return d;
}

/* A repeated gap is one recorded reason seen at least this many times. */
constexpr uint64_t kRepeatThreshold = 3;

/* The typed reason of `violated:<cycle>:<reason>`; empty when there is none. */
std::string violation_reason(const std::string& violated) {
    const std::size_t first = violated.find(':');
    if (first == std::string::npos) return {};
    const std::size_t second = violated.find(':', first + 1);
    if (second == std::string::npos) return {};
    return violated.substr(second + 1);
}

/* Largest census count of a reason matching any violated cycle reason. */
uint64_t repeated_gap_count(const PlanSealReceipt& receipt,
                            const cyber::metrics::SealCensus& census) {
    uint64_t best = 0;
    for (const auto& violated : receipt.violated) {
        const std::string reason = violation_reason(violated);
        if (reason.empty()) continue;
        uint64_t hits = 0;
        for (const auto& [key, count] : census.per_reason) {
            if (key.empty()) continue;
            if (contains_ci(key, reason) || contains_ci(reason, key)) hits += count;
        }
        best = std::max(best, hits);
    }
    return best;
}

/* One policy dial, tightened or loosened by a 0.05 step but never past the
 * registry's declared bounds (which encode the code floors). */
std::optional<Dial> policy_dial(const cyber::tune::TunableRegistry& registry,
                                bool tighten, uint64_t repeat) {
    for (const char* name : {"mutation.min_kill_rate", "tost.mde_factor"}) {
        const auto tunable = registry.get(name);
        if (!tunable) continue;
        double next = 0.0;
        if (tighten) {
            if (!(tunable->value < tunable->max_value)) continue;
            next = std::min(tunable->max_value, tunable->value + 0.05);
        } else {
            if (!(tunable->value > tunable->min_value)) continue;
            next = std::max(tunable->min_value, tunable->value - 0.05);
        }
        if (!(next != tunable->value)) continue;
        const std::string decision = tighten ? "tighten" : "loosen";
        const std::string why =
            "repeat=" + std::to_string(repeat) + " same gap -> " + decision +
            "-policy " + tunable->name + " " + num_repr(tunable->value) + " -> " +
            num_repr(next) + " within " + bounds_text(*tunable) +
            (tighten ? " (stricter evidence)" : " (never below the code floor)");
        return make_dial(*tunable, next, why);
    }
    return std::nullopt;
}

} // namespace

PlanSealReceipt evaluate(const PlanSealRequest& request,
                         const std::vector<CycleReceipt>& cycles) {
    PlanSealReceipt receipt;
    receipt.plan_id = request.plan_id;
    receipt.cycles  = cycles.size();

    std::set<std::string> criteria;
    for (const auto& criterion : request.acceptance_criteria) criteria.insert(criterion);

    std::set<std::string> violated;
    for (const auto& cycle : cycles) {
        if (cycle.sealed) {
            ++receipt.sealed_cycles;
            continue;
        }
        const std::string id = cycle.cycle_id.empty() ? std::string(kUnnamedCycle) : cycle.cycle_id;
        if (!cycle.reason.empty()) {
            violated.insert("violated:" + id + ":" + cycle.reason);
        } else if (request.require_all_cycles) {
            violated.insert("violated:" + id + ":unsealed");
        }
    }

    std::set<std::string> satisfied;
    std::set<std::string> missing;
    for (const auto& criterion : criteria) {
        std::string covering;
        for (const auto& cycle : cycles) {
            if (!cycle.sealed || cycle.criteria_id != criterion) continue;
            /* Deterministic regardless of the order cycles were supplied in. */
            if (covering.empty() || cycle.cycle_id < covering) covering = cycle.cycle_id;
        }
        if (covering.empty()) {
            missing.insert(criterion);
        } else {
            satisfied.insert(criterion);
            receipt.criterion_cycle[criterion] = covering;
        }
    }

    receipt.satisfied = sorted(satisfied);
    receipt.missing   = sorted(missing);
    receipt.violated  = sorted(violated);

    if (criteria.empty()) {
        receipt.verdict = "NODATA:no-acceptance-criteria";
    } else if (!receipt.missing.empty() || !receipt.violated.empty()) {
        receipt.verdict = "REFUSED";
    } else if (receipt.cycles < request.min_cycles) {
        receipt.verdict = "NODATA:insufficient-cycles";
    } else {
        receipt.verdict = "SEALED";
    }
    receipt.sealed = receipt.verdict == "SEALED";
    receipt.sha256 = receipt_sha256(receipt);
    return receipt;
}

std::vector<Dial> propose_dials(const PlanSealReceipt& receipt,
                                const cyber::metrics::SealCensus& census,
                                const cyber::tune::TunableRegistry& registry) {
    std::vector<Dial> dials;

    /* Never tune without evidence: a census with no refusal and no truncation
     * is healthy, whatever the plan receipt says. */
    if (census.refused == 0 && census.truncated == 0) return dials;

    const std::string context = plan_context(receipt);
    const std::string refused = std::to_string(census.refused);
    std::set<std::string> proposed;

    /* 1. Dominant T4/splice refusals -> more repair rounds / attempts.
     *    Only when at least one dominant reason names a class a repair round
     *    can actually act on; a no-template / provider-unavailable reason is
     *    recorded as a typed no-dial instead of ratcheting the bound. */
    {
        std::vector<std::string> detail;
        const uint64_t hits = sum_reasons(census, {"t4", "splice"}, &detail);
        if (hits > 0 && hits * 2 >= census.refused) {
            const KnobPick pick = find_knob(
                registry, {"seal.repair_rounds", "retry.max_attempts"}, "repair-rounds");
            const bool applicable =
                std::any_of(detail.begin(), detail.end(), [](const std::string& entry) {
                    return repair_rounds_applicable(census_reason(entry));
                });
            if (!applicable) {
                KnobPick suppressed = pick;
                suppressed.nodata = "NODATA:repair-rounds:no-applicable-repair-action";
                dials.push_back(nodata_dial(
                    suppressed, context + "census refused=" + refused + " t4/splice=" +
                                    std::to_string(hits) + " (" + join(detail, ",") +
                                    ") dominant (>=half) -> no dial: no-applicable-repair-action"));
            } else if (!pick.knob) {
                dials.push_back(nodata_dial(
                    pick, context + "census refused=" + refused + " t4/splice=" +
                              std::to_string(hits) + " (" + join(detail, ",") +
                              ") dominant (>=half) -> no dial: " + pick.nodata));
            } else if (auto next = raised(*pick.knob, false)) {
                const std::string why =
                    context + "census refused=" + refused + " t4/splice=" +
                    std::to_string(hits) + " (" + join(detail, ",") +
                    ") dominant (>=half) -> raise " + pick.knob->name + " " +
                    num_repr(pick.knob->value) + " -> " + num_repr(*next) +
                    " within " + bounds_text(*pick.knob);
                dials.push_back(make_dial(*pick.knob, *next, why));
                proposed.insert(pick.knob->name);
            }
        }
    }

    /* 2. Conductor DAG node truncation -> more conductor parallelism.
     *    conductor.max_parallel is the parallelism knob; conductor.max_nodes
     *    is a per-plan node ceiling and is deliberately NOT a fallback.  The
     *    ordered list is the tie-break: conductor before tournament. */
    {
        std::vector<std::string> detail;
        const uint64_t hits = sum_reasons(census, {"truncat"}, &detail);
        if (hits > 0) {
            const KnobPick pick = find_knob(
                registry, {"conductor.max_parallel", "tournament.max_parallel"},
                "conductor-parallelism");
            if (!pick.knob) {
                dials.push_back(nodata_dial(
                    pick, context + "census conductor-nodes-truncated=" +
                              std::to_string(hits) + " (" + join(detail, ",") +
                              ") -> no dial: " + pick.nodata +
                              " (conductor.max_nodes is a node ceiling, not parallelism)"));
            } else if (proposed.count(pick.knob->name) == 0) {
                if (auto next = raised(*pick.knob, false)) {
                    const std::string why =
                        context + "census conductor-nodes-truncated=" +
                        std::to_string(hits) + " (" + join(detail, ",") +
                        ") -> raise " + pick.knob->name + " " +
                        num_repr(pick.knob->value) + " -> " + num_repr(*next) +
                        " within " + bounds_text(*pick.knob);
                    dials.push_back(make_dial(*pick.knob, *next, why));
                    proposed.insert(pick.knob->name);
                }
            }
        }
    }

    /* 3. Recall misses / no-oracle refusals -> wider ANN beam and oracle search. */
    {
        std::vector<std::string> detail;
        const uint64_t hits = sum_reasons(census, {"oracle", "recall"}, &detail);
        if (hits > 0 && (census.refused == 0 || hits * 2 >= census.refused)) {
            const KnobPick beam =
                find_knob(registry, {"hnsw.ef_search", "ann.ef_search"}, "ann-beam");
            if (!beam.knob) {
                dials.push_back(nodata_dial(
                    beam, context + "census refused=" + refused + " no-oracle/recall=" +
                              std::to_string(hits) + " (" + join(detail, ",") +
                              ") -> no dial: " + beam.nodata));
            } else if (proposed.count(beam.knob->name) == 0) {
                if (auto next = raised(*beam.knob, true)) {
                    const std::string why =
                        context + "census refused=" + refused + " no-oracle/recall=" +
                        std::to_string(hits) + " (" + join(detail, ",") +
                        ") dominant (>=half) -> raise " + beam.knob->name + " " +
                        num_repr(beam.knob->value) + " -> " + num_repr(*next) +
                        " within " + bounds_text(*beam.knob);
                    dials.push_back(make_dial(*beam.knob, *next, why));
                    proposed.insert(beam.knob->name);
                }
            }
            const KnobPick oracle =
                find_knob(registry, {"oracle.search_width", "oracle.max_candidates"},
                          "oracle-width");
            if (!oracle.knob) {
                dials.push_back(nodata_dial(
                    oracle, context + "census no-oracle/recall=" + std::to_string(hits) +
                                " (" + join(detail, ",") + ") -> no dial: " +
                                oracle.nodata));
            } else if (proposed.count(oracle.knob->name) == 0) {
                if (auto next = raised(*oracle.knob, true)) {
                    const std::string why =
                        context + "census no-oracle/recall=" + std::to_string(hits) +
                        " (" + join(detail, ",") + ") -> widen oracle search " +
                        oracle.knob->name + " " + num_repr(oracle.knob->value) + " -> " +
                        num_repr(*next) + " within " + bounds_text(*oracle.knob);
                    dials.push_back(make_dial(*oracle.knob, *next, why));
                    proposed.insert(oracle.knob->name);
                }
            }
        }
    }

    return dials;
}

bool apply_dials(cyber::tune::TunableRegistry& registry,
                 const std::vector<Dial>& dials, std::string* err) {
    if (err) err->clear();

    /* Validate the whole batch first: a refused batch must not half-apply. */
    for (const Dial& dial : dials) {
        if (dial.tunable.empty()) {
            if (err) *err = "planseal:apply:empty-tunable";
            return false;
        }
        const auto tunable = registry.get(dial.tunable);
        if (!tunable) {
            if (err) *err = "planseal:apply:unknown-tunable:" + dial.tunable;
            return false;
        }
        if (!std::isfinite(dial.value)) {
            if (err) *err = "planseal:apply:non-finite:" + dial.tunable;
            return false;
        }
        if (dial.value < tunable->min_value || dial.value > tunable->max_value) {
            if (err) {
                *err = "planseal:apply:out-of-bounds:" + dial.tunable + ":value=" +
                       num_repr(dial.value) + ":" + bounds_text(*tunable);
            }
            return false;
        }
    }

    for (const Dial& dial : dials) {
        std::string local;
        const std::string reason = dial.why.empty() ? "planseal:measured-dial" : dial.why;
        if (!registry.set(dial.tunable, dial.value, cyber::tune::TuneSource::Measured,
                          reason, &local)) {
            if (err) *err = "planseal:apply:" + dial.tunable + ":" + local;
            return false;
        }
    }
    return true;
}

std::string canonical(const PlanSealReceipt& receipt) {
    std::string out;
    out += std::string(kReceiptMagic) + "\t1\n";
    out += line("plan_id", receipt.plan_id);
    out += line("sealed", receipt.sealed ? "1" : "0");
    out += line("verdict", receipt.verdict);
    out += line("cycles", std::to_string(receipt.cycles));
    out += line("sealed_cycles", std::to_string(receipt.sealed_cycles));
    for (const auto& s : receipt.satisfied) out += line("satisfied", s);
    for (const auto& s : receipt.missing) out += line("missing", s);
    for (const auto& s : receipt.violated) out += line("violated", s);
    for (const auto& [criterion, cycle] : receipt.criterion_cycle) {
        out += "criterion\t" + escape_field(criterion) + '\t' + escape_field(cycle) + '\n';
    }
    return out;
}

std::string receipt_sha256(const PlanSealReceipt& receipt) {
    return cyber::core::sha256_hex(canonical(receipt));
}

std::string to_json(const PlanSealReceipt& receipt) {
    std::string out = "{";
    out += "\"plan_id\":" + json_string(receipt.plan_id);
    out += ",\"sealed\":" + std::string(receipt.sealed ? "true" : "false");
    out += ",\"verdict\":" + json_string(receipt.verdict);
    out += ",\"cycles\":" + std::to_string(receipt.cycles);
    out += ",\"sealed_cycles\":" + std::to_string(receipt.sealed_cycles);
    out += ",\"satisfied\":" + json_array(receipt.satisfied);
    out += ",\"missing\":" + json_array(receipt.missing);
    out += ",\"violated\":" + json_array(receipt.violated);
    out += ",\"criterion_cycle\":{";
    bool first = true;
    for (const auto& [criterion, cycle] : receipt.criterion_cycle) {
        if (!first) out += ',';
        first = false;
        out += json_string(criterion) + ":" + json_string(cycle);
    }
    out += "}";
    out += ",\"sha256\":" + json_string(receipt.sha256);
    out += "}";
    return out;
}

std::string dials_to_json(const std::vector<Dial>& dials) {
    std::string out = "[";
    for (std::size_t i = 0; i < dials.size(); ++i) {
        const Dial& d = dials[i];
        if (i != 0) out += ',';
        out += "{\"tunable\":" + json_string(d.tunable);
        out += ",\"value\":" + num_repr(d.value);
        out += ",\"min\":" + num_repr(d.min);
        out += ",\"max\":" + num_repr(d.max);
        out += ",\"why\":" + json_string(d.why);
        out += "}";
    }
    out.push_back(']');
    return out;
}

ResearchDirective derive_directive(const PlanSealReceipt& receipt,
                                   const cyber::metrics::SealCensus& census,
                                   const cyber::tune::TunableRegistry& registry) {
    ResearchDirective d;
    d.plan_id = receipt.plan_id;

    if (receipt.sealed) {
        d.reason = "SEALED:no-research-needed";
        return d;
    }

    const bool no_criteria =
        receipt.verdict.rfind("NODATA:no-acceptance-criteria", 0) == 0;
    const bool insufficient =
        receipt.verdict.rfind("NODATA:insufficient-cycles", 0) == 0;
    const bool missing = !receipt.missing.empty();

    if (missing) {
        d.gap = "missing:" + receipt.missing.front();
    } else if (!receipt.violated.empty()) {
        d.gap = receipt.violated.front();
    } else {
        d.gap = receipt.verdict;
    }

    d.evidence = "verdict=" + receipt.verdict;
    d.evidence += ";missing=" + join(receipt.missing, ",");
    d.evidence += ";violated=" + join(receipt.violated, ";");
    if (receipt.missing.empty() && receipt.violated.empty()) {
        d.evidence += ";sha256=" + receipt.sha256;
    }

    bool recall_gap = false;
    bool repair_gap = false;
    for (const auto& violated : receipt.violated) {
        const std::string reason = violation_reason(violated);
        if (contains_ci(reason, "oracle") || contains_ci(reason, "recall")) recall_gap = true;
        if (contains_ci(reason, "t4") || contains_ci(reason, "splice") ||
            contains_ci(reason, "repair")) {
            repair_gap = true;
        }
    }

    std::set<std::string> hypotheses;
    if (missing || recall_gap) hypotheses.insert("extend-oracle");
    if (missing || insufficient) hypotheses.insert("add-bench-axis");
    if (no_criteria) hypotheses.insert("tighten-policy");
    if (no_criteria || receipt.violated.empty()) hypotheses.insert("reclassify-goal");
    if (repair_gap || !receipt.violated.empty()) hypotheses.insert("repair-synthesis");
    if (insufficient || receipt.cycles > 1) hypotheses.insert("decompose-target");
    if (hypotheses.empty()) hypotheses.insert("repair-synthesis");
    d.hypothesis_space.assign(hypotheses.begin(), hypotheses.end());

    d.dial_proposals = propose_dials(receipt, census, registry);

    /* Typed NODATA rows are evidence, not levers: keep them out of the dial
     * list so "no knob" can never be mistaken for an applicable dial. */
    std::vector<std::string> dial_nodata;
    {
        std::vector<Dial> usable;
        usable.reserve(d.dial_proposals.size());
        for (Dial& dial : d.dial_proposals) {
            if (dial.tunable.rfind("NODATA:", 0) == 0) {
                dial_nodata.push_back(dial.tunable);
            } else {
                usable.push_back(std::move(dial));
            }
        }
        d.dial_proposals = std::move(usable);
    }
    if (!dial_nodata.empty()) d.evidence += ";nodata=" + join(dial_nodata, ",");

    const uint64_t repeated = repeated_gap_count(receipt, census);
    d.reason = "gap=" + d.gap;
    if (no_criteria && census.refused >= kRepeatThreshold) {
        /* A plan that keeps refusing while accepting no criteria is
         * under-defined: demand stricter evidence before sealing anything. */
        d.reason += ";repeat=" + std::to_string(census.refused);
        if (auto policy = policy_dial(registry, /*tighten=*/true, census.refused)) {
            d.reason += ";decision=tighten";
            d.dial_proposals.push_back(*policy);
        } else {
            d.park = true;
            d.reason += ";decision=park:policy-at-max";
        }
    } else if (repeated >= kRepeatThreshold) {
        d.reason += ";repeat=" + std::to_string(repeated);
        if (!d.dial_proposals.empty()) {
            d.reason += ";decision=keep-dials";
        } else if (auto policy = policy_dial(registry, /*tighten=*/false, repeated)) {
            d.reason += ";decision=loosen";
            d.dial_proposals.push_back(*policy);
        } else if (!dial_nodata.empty()) {
            /* A missing knob is not a dead end: record the typed absence
             * instead of parking a plan we simply cannot dial yet. */
            d.reason += ";decision=nodata";
        } else {
            d.park = true;
            d.reason += ";decision=park:no-dial-and-policy-at-floors";
        }
    } else {
        d.reason += ";decision=none";
    }

    if (!dial_nodata.empty()) d.reason += ";nodata=" + join(dial_nodata, ",");

    if (d.park) d.dial_proposals.clear();

    cyber::metrology::GoalKind kind = cyber::metrology::GoalKind::Correctness;
    if (d.park) {
        kind = cyber::metrology::GoalKind::Refactor;
    } else if (no_criteria) {
        kind = cyber::metrology::GoalKind::Safety;
    } else if (recall_gap) {
        kind = cyber::metrology::GoalKind::Performance;
    }
    d.suggested_goal_kind = cyber::metrology::to_string(kind);
    return d;
}

std::string directive_to_json(const ResearchDirective& directive) {
    std::string out = "{";
    out += "\"plan_id\":" + json_string(directive.plan_id);
    out += ",\"gap\":" + json_string(directive.gap);
    out += ",\"evidence\":" + json_string(directive.evidence);
    out += ",\"hypothesis_space\":" + json_array(directive.hypothesis_space);
    out += ",\"suggested_goal_kind\":" + json_string(directive.suggested_goal_kind);
    out += ",\"dial_proposals\":" + dials_to_json(directive.dial_proposals);
    out += ",\"park\":" + std::string(directive.park ? "true" : "false");
    out += ",\"reason\":" + json_string(directive.reason);
    out += "}";
    return out;
}

/* ================================================================== */
/* Evolution step: read-back of the persisted JSONL line               */
/* ================================================================== */

namespace {

/* A minimal JSON value.  The ledger line is written by to_json(step), so the
 * reader only has to be correct, bounded and deterministic - not fast. */
struct JsonValue {
    enum class Kind { Null, Bool, Number, String, Array, Object };

    Kind          kind    = Kind::Null;
    bool          boolean = false;
    double        number  = 0.0;
    std::string   text;
    std::vector<JsonValue> items;
    std::vector<std::pair<std::string, JsonValue>> fields;

    const JsonValue* find(std::string_view key) const {
        for (const auto& entry : fields) {
            if (entry.first == key) return &entry.second;
        }
        return nullptr;
    }
};

int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

void append_utf8(std::string* out, unsigned codepoint) {
    if (codepoint <= 0x7F) {
        out->push_back(static_cast<char>(codepoint));
    } else if (codepoint <= 0x7FF) {
        out->push_back(static_cast<char>(0xC0 | (codepoint >> 6)));
        out->push_back(static_cast<char>(0x80 | (codepoint & 0x3F)));
    } else if (codepoint <= 0xFFFF) {
        out->push_back(static_cast<char>(0xE0 | (codepoint >> 12)));
        out->push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3F)));
        out->push_back(static_cast<char>(0x80 | (codepoint & 0x3F)));
    } else {
        out->push_back(static_cast<char>(0xF0 | (codepoint >> 18)));
        out->push_back(static_cast<char>(0x80 | ((codepoint >> 12) & 0x3F)));
        out->push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3F)));
        out->push_back(static_cast<char>(0x80 | (codepoint & 0x3F)));
    }
}

class JsonReader {
public:
    explicit JsonReader(std::string_view text) : text_(text) {}

    bool parse(JsonValue* out) {
        skip_ws();
        if (!parse_value(out, 0)) return false;
        skip_ws();
        if (pos_ != text_.size()) return fail("trailing-data");
        return true;
    }

    const std::string& error() const { return error_; }

private:
    bool fail(std::string why) {
        if (error_.empty()) error_ = std::move(why);
        return false;
    }

    void skip_ws() {
        while (pos_ < text_.size()) {
            const char c = text_[pos_];
            if (c != ' ' && c != '\t' && c != '\n' && c != '\r') break;
            ++pos_;
        }
    }

    bool parse_value(JsonValue* out, int depth) {
        if (depth > 64) return fail("depth");
        if (pos_ >= text_.size()) return fail("eof");
        switch (text_[pos_]) {
            case '{': return parse_object(out, depth);
            case '[': return parse_array(out, depth);
            case '"':
                out->kind = JsonValue::Kind::String;
                return parse_string(&out->text);
            case 't':
                if (text_.substr(pos_, 4) == "true") {
                    pos_ += 4;
                    out->kind    = JsonValue::Kind::Bool;
                    out->boolean = true;
                    return true;
                }
                return fail("literal:true");
            case 'f':
                if (text_.substr(pos_, 5) == "false") {
                    pos_ += 5;
                    out->kind    = JsonValue::Kind::Bool;
                    out->boolean = false;
                    return true;
                }
                return fail("literal:false");
            case 'n':
                if (text_.substr(pos_, 4) == "null") {
                    pos_ += 4;
                    out->kind = JsonValue::Kind::Null;
                    return true;
                }
                return fail("literal:null");
            default: return parse_number(out);
        }
    }

    bool parse_number(JsonValue* out) {
        const std::size_t start = pos_;
        while (pos_ < text_.size()) {
            const char c = text_[pos_];
            if ((c >= '0' && c <= '9') || c == '-' || c == '+' || c == '.' || c == 'e' ||
                c == 'E') {
                ++pos_;
            } else {
                break;
            }
        }
        if (pos_ == start) return fail("number");
        double value = 0.0;
        const auto result =
            std::from_chars(text_.data() + start, text_.data() + pos_, value);
        if (result.ec != std::errc{} || result.ptr != text_.data() + pos_ ||
            !std::isfinite(value)) {
            return fail("number");
        }
        out->kind   = JsonValue::Kind::Number;
        out->number = value;
        return true;
    }

    bool parse_hex4(unsigned* out) {
        if (pos_ + 4 > text_.size()) return fail("unicode");
        unsigned value = 0;
        for (int i = 0; i < 4; ++i) {
            const int digit = hex_digit(text_[pos_++]);
            if (digit < 0) return fail("unicode");
            value = (value << 4) | static_cast<unsigned>(digit);
        }
        *out = value;
        return true;
    }

    bool parse_string(std::string* out) {
        if (pos_ >= text_.size() || text_[pos_] != '"') return fail("string-open");
        ++pos_;
        out->clear();
        while (pos_ < text_.size()) {
            const char c = text_[pos_++];
            if (c == '"') return true;
            if (c != '\\') {
                out->push_back(c);
                continue;
            }
            if (pos_ >= text_.size()) return fail("string-escape");
            const char esc = text_[pos_++];
            switch (esc) {
                case '"': out->push_back('"'); break;
                case '\\': out->push_back('\\'); break;
                case '/': out->push_back('/'); break;
                case 'b': out->push_back('\b'); break;
                case 'f': out->push_back('\f'); break;
                case 'n': out->push_back('\n'); break;
                case 'r': out->push_back('\r'); break;
                case 't': out->push_back('\t'); break;
                case 'u': {
                    unsigned codepoint = 0;
                    if (!parse_hex4(&codepoint)) return false;
                    if (codepoint >= 0xD800 && codepoint <= 0xDBFF &&
                        pos_ + 6 <= text_.size() && text_[pos_] == '\\' &&
                        text_[pos_ + 1] == 'u') {
                        const std::size_t save = pos_;
                        pos_ += 2;
                        unsigned low = 0;
                        if (parse_hex4(&low) && low >= 0xDC00 && low <= 0xDFFF) {
                            codepoint = 0x10000 + ((codepoint - 0xD800) << 10) +
                                        (low - 0xDC00);
                        } else {
                            pos_ = save;
                        }
                    }
                    append_utf8(out, codepoint);
                    break;
                }
                default: return fail("string-escape");
            }
        }
        return fail("string-unterminated");
    }

    bool parse_array(JsonValue* out, int depth) {
        ++pos_; /* '[' */
        out->kind = JsonValue::Kind::Array;
        skip_ws();
        if (pos_ < text_.size() && text_[pos_] == ']') {
            ++pos_;
            return true;
        }
        while (true) {
            JsonValue item;
            if (!parse_value(&item, depth + 1)) return false;
            out->items.push_back(std::move(item));
            skip_ws();
            if (pos_ >= text_.size()) return fail("array-eof");
            if (text_[pos_] == ',') {
                ++pos_;
                skip_ws();
                continue;
            }
            if (text_[pos_] == ']') {
                ++pos_;
                return true;
            }
            return fail("array-separator");
        }
    }

    bool parse_object(JsonValue* out, int depth) {
        ++pos_; /* '{' */
        out->kind = JsonValue::Kind::Object;
        skip_ws();
        if (pos_ < text_.size() && text_[pos_] == '}') {
            ++pos_;
            return true;
        }
        while (true) {
            std::string key;
            skip_ws();
            if (!parse_string(&key)) return false;
            skip_ws();
            if (pos_ >= text_.size() || text_[pos_] != ':') return fail("object-colon");
            ++pos_;
            JsonValue value;
            if (!parse_value(&value, depth + 1)) return false;
            out->fields.emplace_back(std::move(key), std::move(value));
            skip_ws();
            if (pos_ >= text_.size()) return fail("object-eof");
            if (text_[pos_] == ',') {
                ++pos_;
                continue;
            }
            if (text_[pos_] == '}') {
                ++pos_;
                return true;
            }
            return fail("object-separator");
        }
    }

    std::string_view text_;
    std::size_t      pos_ = 0;
    std::string      error_;
};

bool read_string(const JsonValue& object, std::string_view key, std::string* out) {
    const JsonValue* value = object.find(key);
    if (value == nullptr || value->kind != JsonValue::Kind::String) return false;
    *out = value->text;
    return true;
}

bool read_bool(const JsonValue& object, std::string_view key, bool* out) {
    const JsonValue* value = object.find(key);
    if (value == nullptr || value->kind != JsonValue::Kind::Bool) return false;
    *out = value->boolean;
    return true;
}

bool read_number(const JsonValue& object, std::string_view key, double* out) {
    const JsonValue* value = object.find(key);
    if (value == nullptr || value->kind != JsonValue::Kind::Number) return false;
    *out = value->number;
    return true;
}

bool read_size(const JsonValue& object, std::string_view key, std::size_t* out) {
    double number = 0.0;
    if (!read_number(object, key, &number)) return false;
    if (!(number >= 0.0) || number != std::floor(number) || number > 1e15) return false;
    *out = static_cast<std::size_t>(number);
    return true;
}

bool read_strings(const JsonValue& object, std::string_view key,
                  std::vector<std::string>* out) {
    const JsonValue* value = object.find(key);
    if (value == nullptr || value->kind != JsonValue::Kind::Array) return false;
    out->clear();
    for (const JsonValue& item : value->items) {
        if (item.kind != JsonValue::Kind::String) return false;
        out->push_back(item.text);
    }
    return true;
}

bool read_dial(const JsonValue& value, Dial* out) {
    if (value.kind != JsonValue::Kind::Object) return false;
    return read_string(value, "tunable", &out->tunable) &&
           read_number(value, "value", &out->value) &&
           read_number(value, "min", &out->min) &&
           read_number(value, "max", &out->max) &&
           read_string(value, "why", &out->why);
}

bool read_dials(const JsonValue& object, std::string_view key, std::vector<Dial>* out) {
    const JsonValue* value = object.find(key);
    if (value == nullptr || value->kind != JsonValue::Kind::Array) return false;
    out->clear();
    for (const JsonValue& item : value->items) {
        Dial dial;
        if (!read_dial(item, &dial)) return false;
        out->push_back(std::move(dial));
    }
    return true;
}

bool read_receipt(const JsonValue& root, PlanSealReceipt* out) {
    const JsonValue* value = root.find("receipt");
    if (value == nullptr || value->kind != JsonValue::Kind::Object) return false;
    PlanSealReceipt receipt;
    if (!read_string(*value, "plan_id", &receipt.plan_id) ||
        !read_bool(*value, "sealed", &receipt.sealed) ||
        !read_string(*value, "verdict", &receipt.verdict) ||
        !read_size(*value, "cycles", &receipt.cycles) ||
        !read_size(*value, "sealed_cycles", &receipt.sealed_cycles) ||
        !read_strings(*value, "satisfied", &receipt.satisfied) ||
        !read_strings(*value, "missing", &receipt.missing) ||
        !read_strings(*value, "violated", &receipt.violated) ||
        !read_string(*value, "sha256", &receipt.sha256)) {
        return false;
    }
    const JsonValue* criterion_cycle = value->find("criterion_cycle");
    if (criterion_cycle == nullptr || criterion_cycle->kind != JsonValue::Kind::Object) {
        return false;
    }
    for (const auto& entry : criterion_cycle->fields) {
        if (entry.second.kind != JsonValue::Kind::String) return false;
        receipt.criterion_cycle[entry.first] = entry.second.text;
    }
    *out = std::move(receipt);
    return true;
}

bool read_directive(const JsonValue& root, ResearchDirective* out) {
    const JsonValue* value = root.find("directive");
    if (value == nullptr || value->kind != JsonValue::Kind::Object) return false;
    ResearchDirective directive;
    if (!read_string(*value, "plan_id", &directive.plan_id) ||
        !read_string(*value, "gap", &directive.gap) ||
        !read_string(*value, "evidence", &directive.evidence) ||
        !read_strings(*value, "hypothesis_space", &directive.hypothesis_space) ||
        !read_string(*value, "suggested_goal_kind", &directive.suggested_goal_kind) ||
        !read_dials(*value, "dial_proposals", &directive.dial_proposals) ||
        !read_bool(*value, "park", &directive.park) ||
        !read_string(*value, "reason", &directive.reason)) {
        return false;
    }
    *out = std::move(directive);
    return true;
}

/* Canonical step document hashed into EvolutionStep::sha256. */
std::string step_document(const EvolutionStep& step) {
    std::string out;
    out += "evolution-step\t1\n";
    out += line("decision", step.decision);
    out += line("receipt", step.receipt.sha256);
    out += line("dials", dials_to_json(step.dials));
    out += line("applied", dials_to_json(step.applied));
    out += line("directive", directive_to_json(step.directive));
    return out;
}

std::string step_sha256(const EvolutionStep& step) {
    return cyber::core::sha256_hex(step_document(step));
}

/* Reads the last non-empty line of `path`.  Only the last 16 MiB are read, so a
 * step line longer than that is truncated and will fail to parse. */
bool read_last_line(const std::string& path, std::string* line_out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    in.seekg(0, std::ios::end);
    const std::streamoff size = in.tellg();
    if (size <= 0) return false;
    constexpr std::streamoff kMaxTail = 16 * 1024 * 1024;
    const std::streamoff begin = size > kMaxTail ? size - kMaxTail : 0;
    in.seekg(begin);
    if (!in) return false;
    std::string data(static_cast<std::size_t>(size - begin), '\0');
    in.read(data.data(), static_cast<std::streamsize>(data.size()));
    data.resize(static_cast<std::size_t>(in.gcount()));
    while (!data.empty() && (data.back() == '\n' || data.back() == '\r')) data.pop_back();
    const std::size_t newline = data.find_last_of('\n');
    std::string last = newline == std::string::npos ? data : data.substr(newline + 1);
    if (last.empty()) return false;
    *line_out = std::move(last);
    return true;
}

/* The floor a dial may never go below: the registry minimum, the code floor
 * for a policy knob, and the SealPolicy rule floor for this goal kind. */
double effective_floor(const cyber::tune::Tunable& tunable,
                       const cyber::seal::SealPolicy& policy,
                       cyber::metrology::GoalKind kind) {
    double floor = tunable.min_value;
    const auto rule = policy.rules.find(kind);
    if (tunable.name == "mutation.min_kill_rate") {
        floor = std::max(floor, cyber::seal::kFloorMutationKillRate);
        if (rule != policy.rules.end()) {
            floor = std::max(floor, rule->second.mutation_min_kill_rate);
        }
    } else if (tunable.name == "tost.mde_factor") {
        floor = std::max(floor, cyber::seal::kFloorTauMdeFactor);
        if (rule != policy.rules.end()) {
            floor = std::max(floor, rule->second.tau_mde_factor);
        }
    }
    return floor;
}

} // namespace

bool dial_allowed(const Dial& dial, const cyber::tune::TunableRegistry& registry,
                  const cyber::seal::SealPolicy& policy,
                  cyber::metrology::GoalKind kind, std::string* reason) {
    if (reason != nullptr) reason->clear();
    const auto refuse = [reason](std::string why) {
        if (reason != nullptr) *reason = std::move(why);
        return false;
    };

    if (dial.tunable.empty()) return refuse("planseal:dial:empty-tunable");
    const auto tunable = registry.get(dial.tunable);
    if (!tunable) return refuse("planseal:dial:unknown-tunable:" + dial.tunable);
    if (!std::isfinite(dial.value)) {
        return refuse("planseal:dial:non-finite:" + dial.tunable);
    }
    /* F02: the mutation kill-rate floor is immutable.  Checked before the
     * generic bounds so a value below 0.85 reports the honesty-floor breach,
     * not a plain out-of-bounds. */
    if (dial.tunable == "mutation.min_kill_rate" &&
        dial.value < cyber::seal::kFloorMutationKillRate) {
        return refuse("planseal:dial:below-floor:RED:honesty-floor-breach:" +
                      dial.tunable + ":value=" + num_repr(dial.value) +
                      ":floor=" + num_repr(cyber::seal::kFloorMutationKillRate));
    }
    if (dial.value < tunable->min_value || dial.value > tunable->max_value) {
        return refuse("planseal:dial:out-of-bounds:" + dial.tunable + ":value=" +
                      num_repr(dial.value) + ":" + bounds_text(*tunable));
    }
    const double floor = effective_floor(*tunable, policy, kind);
    if (dial.value < floor) {
        return refuse("planseal:dial:below-floor:" + dial.tunable + ":value=" +
                      num_repr(dial.value) + ":floor=" + num_repr(floor));
    }
    return true;
}

EvolutionStep evolve_once(const PlanSealRequest& request,
                          const std::vector<CycleReceipt>& cycles,
                          cyber::metrics::SealCensus& census,
                          cyber::tune::TunableRegistry& registry,
                          cyber::seal::SealPolicy& policy) {
    EvolutionStep step;
    step.receipt   = evaluate(request, cycles);
    step.directive = derive_directive(step.receipt, census, registry);

    if (step.receipt.sealed) {
        step.decision = "evolved";
        step.sha256   = step_sha256(step);
        return step;
    }

    step.dials = step.directive.dial_proposals;
    for (Dial& dial : step.dials) {
        std::string reason;
        if (!dial_allowed(dial, registry, policy, request.kind, &reason)) {
            step.directive.evidence += ";refused-dial=" + dial.tunable + ":" + reason;
            dial.why = "refused:" + reason + "; " + dial.why;
            continue;
        }
        std::string err;
        const auto before = registry.get(dial.tunable);
        if (!apply_dials(registry, {dial}, &err)) {
            const std::string detail = err.empty() ? std::string("apply-failed") : err;
            step.directive.evidence += ";refused-dial=" + dial.tunable + ":" + detail;
            dial.why = "refused:" + detail + "; " + dial.why;
            continue;
        }
        /* The registry is the ONLY writer.  An accepted dial must be visible
         * as a bumped revision with the exact requested value: a direct field
         * mutation would bypass both, so it can never be counted as applied. */
        const auto after = registry.get(dial.tunable);
        const bool wrote_through_registry =
            before && after && after->revision > before->revision &&
            after->value == dial.value;
        if (!wrote_through_registry) {
            step.directive.evidence +=
                ";refused-dial=" + dial.tunable + ":registry-not-updated";
            dial.why = "refused:planseal:apply:registry-not-updated; " + dial.why;
            continue;
        }
        step.applied.push_back(dial);
    }

    step.directive.evidence += ";applied=" + std::to_string(step.applied.size()) + "/" +
                              std::to_string(step.dials.size());

    if (step.directive.park) {
        step.decision = "parked";
    } else if (!step.applied.empty()) {
        step.decision = "directed";
    } else {
        step.decision = "held";
    }
    step.sha256 = step_sha256(step);
    return step;
}

std::string to_json(const EvolutionStep& step) {
    std::string out = "{";
    out += "\"version\":1";
    out += ",\"decision\":" + json_string(step.decision);
    out += ",\"receipt\":" + to_json(step.receipt);
    out += ",\"dials\":" + dials_to_json(step.dials);
    out += ",\"applied\":" + dials_to_json(step.applied);
    out += ",\"directive\":" + directive_to_json(step.directive);
    out += ",\"sha256\":" + json_string(step.sha256);
    out += "}";
    return out;
}

bool append_step(const std::string& path, const EvolutionStep& step, std::string* err) {
    if (err != nullptr) err->clear();
    if (path.empty()) {
        if (err != nullptr) *err = "planseal:step:path-empty";
        return false;
    }
    std::ofstream out(path, std::ios::binary | std::ios::app);
    if (!out) {
        if (err != nullptr) *err = "planseal:step:open:" + path;
        return false;
    }
    out << to_json(step) << '\n';
    if (!out) {
        if (err != nullptr) *err = "planseal:step:write:" + path;
        return false;
    }
    return true;
}

bool load_last(const std::string& path, EvolutionStep* step) {
    if (step == nullptr) return false;
    std::string text;
    if (!read_last_line(path, &text)) return false;

    JsonValue root;
    JsonReader reader(text);
    if (!reader.parse(&root) || root.kind != JsonValue::Kind::Object) return false;

    EvolutionStep parsed;
    if (!read_string(root, "decision", &parsed.decision)) return false;
    if (!read_receipt(root, &parsed.receipt)) return false;
    if (!read_dials(root, "dials", &parsed.dials)) return false;
    if (!read_dials(root, "applied", &parsed.applied)) return false;
    if (!read_directive(root, &parsed.directive)) return false;
    if (!read_string(root, "sha256", &parsed.sha256)) return false;
    /* The recorded hash must describe the recorded content. */
    if (step_sha256(parsed) != parsed.sha256) return false;

    *step = std::move(parsed);
    return true;
}

} // namespace cyber::planseal
