#include "cyber/failure_disposition.hpp"

#include "cyber/core.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <sstream>
#include <utility>

namespace cyber::control {

namespace {

bool starts_with(std::string_view s, std::string_view prefix) {
    return s.size() >= prefix.size() && s.substr(0, prefix.size()) == prefix;
}

std::string to_lower(std::string_view s) {
    std::string out(s);
    for (char& c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

bool contains(const std::string& haystack, std::string_view needle) {
    return !needle.empty() && haystack.find(needle) != std::string::npos;
}

std::string trim(std::string_view s) {
    std::size_t b = 0;
    std::size_t e = s.size();
    while (b < e && std::isspace(static_cast<unsigned char>(s[b])) != 0) ++b;
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1])) != 0) --e;
    return std::string(s.substr(b, e - b));
}

std::string join(const std::vector<std::string>& items, char sep) {
    std::string out;
    for (std::size_t i = 0; i < items.size(); ++i) {
        if (i != 0) out.push_back(sep);
        out += items[i];
    }
    return out;
}

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 2);
    for (const char c : s) {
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

std::string json_string(std::string_view s) {
    return "\"" + json_escape(s) + "\"";
}

constexpr std::array<std::string_view, 8> kSlotNames = {
    "what", "why", "subject", "scope", "constraint", "success", "rights",
    "horizon",
};

bool is_known_slot(std::string_view name) {
    return std::find(kSlotNames.begin(), kSlotNames.end(), name) !=
           kSlotNames.end();
}

std::string span_sha(std::string_view text) {
    return cyber::core::sha256_hex(text);
}

std::string claim_evidence_join(const std::vector<std::string>& refs) {
    std::vector<std::string> sorted = refs;
    std::sort(sorted.begin(), sorted.end());
    sorted.erase(std::unique(sorted.begin(), sorted.end()), sorted.end());
    return join(sorted, ',');
}

struct ClaimSpan {
    std::size_t begin = 0;
    std::size_t end = 0;
};

std::vector<ClaimSpan> split_claim_spans(std::string_view text) {
    std::vector<ClaimSpan> spans;
    std::size_t start = 0;
    auto flush = [&](std::size_t raw_end) {
        std::size_t b = start;
        std::size_t e = raw_end;
        while (b < e && std::isspace(static_cast<unsigned char>(text[b])) != 0) ++b;
        while (e > b && std::isspace(static_cast<unsigned char>(text[e - 1])) != 0) --e;
        if (b < e) spans.push_back(ClaimSpan{b, e});
        start = raw_end;
    };
    for (std::size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        bool brk = false;
        if (c == '\n' || c == ';' || c == '!' || c == '?') {
            brk = true;
        } else if (c == '.') {
            /* Do not split decimals ("3.14") or file names ("a.cpp"): a '.'
             * ends a claim only before whitespace or end-of-text. */
            const bool next_ok =
                i + 1 >= text.size() ||
                std::isspace(static_cast<unsigned char>(text[i + 1])) != 0;
            const bool prev_digit =
                i > 0 && std::isdigit(static_cast<unsigned char>(text[i - 1])) != 0;
            const bool next_digit =
                i + 1 < text.size() &&
                std::isdigit(static_cast<unsigned char>(text[i + 1])) != 0;
            brk = next_ok && !(prev_digit && next_digit);
        }
        if (brk) flush(i + 1);
    }
    if (start < text.size()) flush(text.size());
    return spans;
}

std::vector<std::string> find_subject_tokens(std::string_view text) {
    static constexpr std::array<std::string_view, 10> kExtensions = {
        ".cpp", ".hpp", ".h", ".c", ".cc", ".md", ".toml", ".json", ".py", ".cs",
    };
    std::vector<std::string> found;
    auto consider = [&](std::string token) {
        while (!token.empty() &&
               (token.back() == ',' || token.back() == ';' || token.back() == ':' ||
                token.back() == ')' || token.back() == ']' || token.back() == '`')) {
            token.pop_back();
        }
        while (!token.empty() &&
               (token.front() == '(' || token.front() == '[' ||
                token.front() == '`' || token.front() == '"' ||
                token.front() == '\'')) {
            token.erase(token.begin());
        }
        if (token.size() < 3) return;
        for (const std::string_view ext : kExtensions) {
            if (token.size() > ext.size() &&
                token.compare(token.size() - ext.size(), ext.size(), ext) == 0) {
                found.push_back(std::move(token));
                return;
            }
        }
    };
    std::string token;
    auto flush = [&]() {
        if (!token.empty()) consider(token);
        token.clear();
    };
    for (const char c : text) {
        const unsigned char u = static_cast<unsigned char>(c);
        if (std::isalnum(u) != 0 || c == '_' || c == '.' || c == '/' || c == '-' ||
            c == ':') {
            token.push_back(c);
        } else {
            flush();
        }
    }
    flush();
    std::sort(found.begin(), found.end());
    found.erase(std::unique(found.begin(), found.end()), found.end());
    return found;
}

std::string retire_condition_for(DerivationOperator op) {
    switch (op) {
        case DerivationOperator::Repair:
            return "source receipt re-runs sealed (RED/NODATA cleared)";
        case DerivationOperator::Narrow:
            return "failure isolated to one symbol/rights subset with a bounded receipt";
        case DerivationOperator::NewOracle:
            return "an independent oracle discriminates the next attempt";
        case DerivationOperator::NewAxis:
            return "the new axis is covered by a matched control";
        case DerivationOperator::Simulation:
            return "bounded model reaches a decision with a receipt";
        case DerivationOperator::Audit:
            return "audit classifies or retires the failure; no duplicate";
        case DerivationOperator::Count:
            break;
    }
    return "NODATA:unknown-operator";
}

bool path_is_well_formed(const DerivationPath& p) {
    return !p.target_work_item.empty() && !p.expected_receipt.empty() &&
           !p.retire_condition.empty() && p.op != DerivationOperator::Count;
}

std::string expected_narrative_verdict(const NarrativeDecomposition& d) {
    if (d.narrative.empty()) return "NODATA:empty-narrative";
    if (d.claims.empty()) return "NODATA:no-claims";
    if (d.open_claims > 0) {
        return "NODATA:open-claims:" + std::to_string(d.open_claims);
    }
    return "OK";
}

std::string slot_canonical(const IntentSlot& s) {
    return std::string(slot_state_name(s.state)) + "\x1f" + s.name + "\x1f" +
           s.value + "\x1f" + join(s.candidates, '\x1e') + "\x1f" + s.question +
           "\x1f" + s.assumption + "\x1f" + (s.from_narrative ? "1" : "0");
}

} // namespace

/* ============================================================================
 * Failure taxonomy
 * ========================================================================== */

const char* failure_class_name(FailureClass klass) noexcept {
    switch (klass) {
        case FailureClass::Compile:         return "compile";
        case FailureClass::Splice:          return "splice";
        case FailureClass::Mutation:        return "mutation";
        case FailureClass::Tost:            return "TOST";
        case FailureClass::Rights:          return "rights";
        case FailureClass::ControlHeld:     return "control-held";
        case FailureClass::Exception:       return "exception";
        case FailureClass::MissingData:     return "missing-data";
        case FailureClass::AuthorityDenied: return "authority-denied";
        case FailureClass::BudgetExhausted: return "budget-exhausted";
        case FailureClass::Unclassified:    return "NODATA:unclassified";
        case FailureClass::Count:           break;
    }
    return "NODATA:unclassified";
}

std::optional<FailureClass> parse_failure_class(std::string_view name) noexcept {
    for (uint8_t i = 0; i < static_cast<uint8_t>(FailureClass::Count); ++i) {
        const auto klass = static_cast<FailureClass>(i);
        if (name == failure_class_name(klass)) return klass;
    }
    return std::nullopt;
}

bool is_non_sealed_verdict(std::string_view verdict) noexcept {
    return starts_with(verdict, "RED:") || starts_with(verdict, "NODATA:");
}

FailureClass classify_failure(std::string_view verdict, std::string_view evidence) {
    const std::string hay = to_lower(std::string(verdict) + " " + std::string(evidence));

    /* Ordered precedence: the most specific production vocabulary first, so a
     * generic word ("build") never shadows a specific defect ("rights"). */
    struct Hint {
        FailureClass klass;
        std::string_view token;
    };
    static constexpr Hint kHints[] = {
        /* authority before rights: a refusal with both words is a denial. */
        {FailureClass::AuthorityDenied, "authority"},
        {FailureClass::AuthorityDenied, "denied"},
        {FailureClass::AuthorityDenied, "unsigned"},
        {FailureClass::AuthorityDenied, "signature"},
        {FailureClass::AuthorityDenied, "refused"},
        {FailureClass::AuthorityDenied, "firewall"},
        {FailureClass::AuthorityDenied, "forbidden"},
        {FailureClass::AuthorityDenied, "self-grading"},
        {FailureClass::AuthorityDenied, "self_grading"},
        {FailureClass::Rights, "rights"},
        {FailureClass::Rights, "quarantine"},
        {FailureClass::Rights, "license"},
        {FailureClass::Rights, "egress"},
        {FailureClass::Rights, "sandbox_deny"},
        {FailureClass::Rights, "sandbox-deny"},
        {FailureClass::Rights, "landlock"},
        {FailureClass::ControlHeld, "control-gate-held"},
        {FailureClass::ControlHeld, "control_gate_held"},
        {FailureClass::ControlHeld, "control-held"},
        {FailureClass::ControlHeld, "control_held"},
        {FailureClass::ControlHeld, "viability"},
        {FailureClass::ControlHeld, "lyapunov"},
        {FailureClass::ControlHeld, "quench"},
        {FailureClass::ControlHeld, "latch"},
        {FailureClass::ControlHeld, "admission-saturated"},
        {FailureClass::ControlHeld, "capacity-shed"},
        {FailureClass::BudgetExhausted, "budget"},
        {FailureClass::BudgetExhausted, "exhausted"},
        {FailureClass::BudgetExhausted, "quota"},
        {FailureClass::BudgetExhausted, "capacity"},
        {FailureClass::BudgetExhausted, "max-ticks"},
        {FailureClass::Mutation, "mutation"},
        {FailureClass::Mutation, "mutant"},
        {FailureClass::Mutation, "mull"},
        {FailureClass::Splice, "splice"},
        {FailureClass::Splice, "llguidance"},
        {FailureClass::Splice, "ast-hole"},
        {FailureClass::Splice, "ast_hole"},
        {FailureClass::Splice, "invalid_ast"},
        {FailureClass::Splice, "t4_claim_synth_rejected"},
        {FailureClass::Tost, "tost"},
        {FailureClass::Tost, "non-inferior"},
        {FailureClass::Tost, "underpower"},
        {FailureClass::Tost, "mde"},
        {FailureClass::Exception, "exception"},
        {FailureClass::Exception, "watchdog"},
        {FailureClass::Exception, "ipc"},
        {FailureClass::Exception, "socket"},
        {FailureClass::Exception, "segfault"},
        {FailureClass::Exception, "crash"},
        {FailureClass::Exception, "timeout"},
        {FailureClass::Exception, "bad_alloc"},
        /* Explicit typed absences outrank the generic build vocabulary. */
        {FailureClass::MissingData, "absent"},
        {FailureClass::MissingData, "missing"},
        {FailureClass::MissingData, "unavailable"},
        {FailureClass::MissingData, "unconfigured"},
        {FailureClass::MissingData, "not-configured"},
        {FailureClass::MissingData, "unwired"},
        {FailureClass::MissingData, "no-evidence"},
        {FailureClass::MissingData, "no-oracle"},
        {FailureClass::MissingData, "no-mag"},
        {FailureClass::MissingData, "not-supplied"},
        {FailureClass::MissingData, "not-provided"},
    };
    for (const Hint& h : kHints) {
        if (contains(hay, h.token)) return h.klass;
    }
    if (contains(hay, "-werror") || contains(hay, "asan") ||
        contains(hay, "ubsan") || contains(hay, "compile") ||
        contains(hay, "build") || contains(hay, "undefined reference") ||
        contains(hay, "link error") || contains(hay, "syntax error") ||
        contains(hay, "abi")) {
        return FailureClass::Compile;
    }
    if (starts_with(verdict, "NODATA:")) return FailureClass::MissingData;
    return FailureClass::Unclassified;
}

/* ============================================================================
 * Derivation operators
 * ========================================================================== */

const char* derivation_operator_name(DerivationOperator op) noexcept {
    switch (op) {
        case DerivationOperator::Repair:     return "repair";
        case DerivationOperator::Narrow:     return "narrow";
        case DerivationOperator::NewOracle:  return "new-oracle";
        case DerivationOperator::NewAxis:    return "new-axis";
        case DerivationOperator::Simulation: return "simulation";
        case DerivationOperator::Audit:      return "audit";
        case DerivationOperator::Count:      break;
    }
    return "NODATA:unknown-operator";
}

std::optional<DerivationOperator> parse_derivation_operator(
    std::string_view name) noexcept {
    for (uint8_t i = 0; i < static_cast<uint8_t>(DerivationOperator::Count); ++i) {
        const auto op = static_cast<DerivationOperator>(i);
        if (name == derivation_operator_name(op)) return op;
    }
    return std::nullopt;
}

std::vector<DerivationPath> default_derivations(FailureClass klass,
                                               std::string_view failure_id) {
    std::vector<DerivationOperator> ops;
    switch (klass) {
        case FailureClass::Compile:         ops = {DerivationOperator::Repair, DerivationOperator::Narrow}; break;
        case FailureClass::Splice:          ops = {DerivationOperator::Narrow, DerivationOperator::NewAxis}; break;
        case FailureClass::Mutation:        ops = {DerivationOperator::NewOracle, DerivationOperator::Audit}; break;
        case FailureClass::Tost:            ops = {DerivationOperator::Simulation, DerivationOperator::Narrow, DerivationOperator::NewAxis}; break;
        case FailureClass::Rights:          ops = {DerivationOperator::Audit, DerivationOperator::Narrow}; break;
        case FailureClass::ControlHeld:     ops = {DerivationOperator::Simulation, DerivationOperator::Narrow, DerivationOperator::Repair}; break;
        case FailureClass::Exception:       ops = {DerivationOperator::Repair, DerivationOperator::Audit}; break;
        case FailureClass::MissingData:     ops = {DerivationOperator::Repair, DerivationOperator::Audit}; break;
        case FailureClass::AuthorityDenied: ops = {DerivationOperator::Audit, DerivationOperator::Narrow}; break;
        case FailureClass::BudgetExhausted: ops = {DerivationOperator::Narrow, DerivationOperator::Audit}; break;
        case FailureClass::Unclassified:
        case FailureClass::Count:
            ops = {DerivationOperator::Audit};
            break;
    }
    std::vector<DerivationPath> paths;
    paths.reserve(ops.size());
    for (std::size_t i = 0; i < ops.size(); ++i) {
        DerivationPath p;
        p.op = ops[i];
        p.target_work_item =
            "work:" + std::string(failure_id) + ":" + derivation_operator_name(p.op);
        p.expected_receipt =
            "receipt:" + std::string(derivation_operator_name(p.op)) + ":" +
            std::string(failure_id);
        p.retire_condition = retire_condition_for(p.op);
        /* §23.4 weights are TARGET; this is a deterministic rank only. */
        p.priority = 100 - static_cast<int32_t>(10 * i);
        paths.push_back(std::move(p));
    }
    return paths;
}

/* ============================================================================
 * Formal disposition record
 * ========================================================================== */

namespace {

std::string make_failure_id(std::string_view source_receipt_sha,
                            std::string_view verdict,
                            std::string_view evidence) {
    /* Plan 02 asks for a ULID.  A time/random ULID is not replayable, so the
     * id is content-addressed instead: same source receipt -> same id. */
    const std::string digest = cyber::core::sha256_hex(
        std::string("cyber.failure_id.v1") + "\x1f" + std::string(source_receipt_sha) +
        "\x1f" + std::string(verdict) + "\x1f" + std::string(evidence));
    return "failure:" + digest.substr(0, 26);
}

bool validate_fields(const FailureDisposition& d, std::string* reason) {
    auto fail = [&](std::string_view code, std::string_view why) {
        if (reason != nullptr) {
            *reason = std::string(code) + ":" + std::string(why);
        }
        return false;
    };
    if (!is_non_sealed_verdict(d.verdict)) {
        return fail("RED:not-a-failure", "verdict is not RED:*/NODATA:*");
    }
    if (d.failure_id.empty()) return fail("NODATA:no-failure-id", "empty id");
    if (d.source_receipt_sha.empty()) {
        return fail(kCwFailureDispositionUnreceipted, "no source receipt");
    }
    if (d.klass == FailureClass::Count) {
        return fail(kCwFailureClassMislabeled, "class out of range");
    }
    if (classify_failure(d.verdict, d.evidence) != d.klass) {
        return fail(kCwFailureClassMislabeled,
                    "class does not match verdict+evidence");
    }
    if (d.candidate_paths.empty()) {
        return fail(kCwFailureNoPath, "no candidate path");
    }
    std::vector<std::string> targets;
    for (const DerivationPath& p : d.candidate_paths) {
        if (!path_is_well_formed(p)) {
            return fail("NODATA:malformed-path", "path lacks operator/target/receipt/retire");
        }
        targets.push_back(p.target_work_item);
    }
    std::sort(targets.begin(), targets.end());
    if (std::adjacent_find(targets.begin(), targets.end()) != targets.end()) {
        return fail("NODATA:duplicate-path", "two paths share a work item");
    }
    if (d.chosen_experiments.empty()) {
        return fail(kCwFailureNoPath, "no experiment enqueued");
    }
    for (const std::string& chosen : d.chosen_experiments) {
        if (!std::binary_search(targets.begin(), targets.end(), chosen)) {
            return fail("NODATA:chosen-not-a-path", chosen);
        }
    }
    if (d.klass == FailureClass::Unclassified) {
        const bool has_audit = std::any_of(
            d.candidate_paths.begin(), d.candidate_paths.end(),
            [](const DerivationPath& p) {
                return p.op == DerivationOperator::Audit;
            });
        if (!has_audit) {
            return fail(kCwFailureClassMislabeled,
                        "unclassified failure needs an audit derivation");
        }
    }
    if (d.baseline_parent.empty() || d.baseline_child.empty() ||
        d.baseline_parent == d.baseline_child) {
        return fail(kCwBaselineChainBroken, "parent/child missing or equal");
    }
    if (d.baseline_child != compute_baseline_child(d.baseline_parent, d)) {
        return fail(kCwBaselineChainBroken, "child hash does not replay");
    }
    return true;
}

} // namespace

FailureDisposition make_failure_disposition(const FailureDispositionInput& in) {
    FailureDisposition d;
    d.source_receipt_sha = in.source_receipt_sha;
    d.verdict = in.verdict;
    d.evidence = in.evidence;
    d.klass = classify_failure(in.verdict, in.evidence);
    d.failure_id = make_failure_id(in.source_receipt_sha, in.verdict, in.evidence);
    d.candidate_paths = default_derivations(d.klass, d.failure_id);
    d.candidate_paths.insert(d.candidate_paths.end(), in.extra_paths.begin(),
                             in.extra_paths.end());
    std::stable_sort(d.candidate_paths.begin(), d.candidate_paths.end(),
                     [](const DerivationPath& a, const DerivationPath& b) {
                         if (a.priority != b.priority) return a.priority > b.priority;
                         return a.target_work_item < b.target_work_item;
                     });
    d.baseline_parent =
        in.baseline_parent.empty() ? std::string("baseline:genesis")
                                   : in.baseline_parent;
    d.baseline_child = compute_baseline_child(d.baseline_parent, d);
    if (!d.candidate_paths.empty()) {
        d.chosen_experiments = {d.candidate_paths.front().target_work_item};
    }
    (void)seal_failure_disposition(d);
    return d;
}

bool validate_failure_disposition(const FailureDisposition& d,
                                  std::string* reason) {
    if (!validate_fields(d, reason)) return false;
    if (d.disposition_receipt_sha.empty()) {
        if (reason != nullptr) *reason = std::string(kCwFailureDispositionUnreceipted) + ":not-sealed";
        return false;
    }
    if (d.disposition_receipt_sha != compute_failure_disposition_sha256(d)) {
        if (reason != nullptr) *reason = std::string(kCwFailureDispositionUnreceipted) + ":seal-mismatch";
        return false;
    }
    return true;
}

std::string compute_failure_disposition_sha256(const FailureDisposition& d) {
    std::vector<std::string> path_fields;
    path_fields.reserve(d.candidate_paths.size());
    for (const DerivationPath& p : d.candidate_paths) {
        path_fields.push_back(std::string(derivation_operator_name(p.op)) + "\x1f" +
                              p.target_work_item + "\x1f" + p.expected_receipt +
                              "\x1f" + p.retire_condition + "\x1f" +
                              std::to_string(p.priority));
    }
    const std::string paths_joined = join(path_fields, '\x1e');
    const std::string chosen_joined = join(d.chosen_experiments, '\x1e');
    const auto digest = cyber::core::sha256_length_prefixed({
        "cyber.failure_disposition.v1",
        d.failure_id,
        d.source_receipt_sha,
        d.verdict,
        failure_class_name(d.klass),
        d.evidence,
        paths_joined,
        chosen_joined,
        d.baseline_parent,
        d.baseline_child,
    });
    return cyber::core::sha256_hex(digest);
}

bool seal_failure_disposition(FailureDisposition& d) {
    if (!validate_fields(d, nullptr)) return false;
    d.disposition_receipt_sha = compute_failure_disposition_sha256(d);
    return true;
}

bool verify_failure_disposition(const FailureDisposition& d) {
    return !d.disposition_receipt_sha.empty() &&
           d.disposition_receipt_sha == compute_failure_disposition_sha256(d);
}

std::string failure_disposition_to_json(const FailureDisposition& d) {
    std::ostringstream js;
    js << "{\"schema\":\"cyber.failure_disposition.v1\""
       << ",\"failure_id\":" << json_string(d.failure_id)
       << ",\"source_receipt_sha\":" << json_string(d.source_receipt_sha)
       << ",\"verdict\":" << json_string(d.verdict)
       << ",\"class\":" << json_string(failure_class_name(d.klass))
       << ",\"evidence\":" << json_string(d.evidence)
       << ",\"candidate_paths\":[";
    for (std::size_t i = 0; i < d.candidate_paths.size(); ++i) {
        const DerivationPath& p = d.candidate_paths[i];
        if (i != 0) js << ',';
        js << "{\"operator\":" << json_string(derivation_operator_name(p.op))
           << ",\"target_work_item\":" << json_string(p.target_work_item)
           << ",\"expected_receipt\":" << json_string(p.expected_receipt)
           << ",\"retire_condition\":" << json_string(p.retire_condition)
           << ",\"priority\":" << p.priority << '}';
    }
    js << "],\"chosen_experiments\":[";
    for (std::size_t i = 0; i < d.chosen_experiments.size(); ++i) {
        if (i != 0) js << ',';
        js << json_string(d.chosen_experiments[i]);
    }
    js << "],\"baseline_parent\":" << json_string(d.baseline_parent)
       << ",\"baseline_child\":" << json_string(d.baseline_child)
       << ",\"disposition_receipt_sha\":" << json_string(d.disposition_receipt_sha)
       << '}';
    return js.str();
}

std::string compute_baseline_child(std::string_view parent,
                                   const FailureDisposition& d) {
    std::vector<std::string> targets;
    targets.reserve(d.candidate_paths.size());
    for (const DerivationPath& p : d.candidate_paths) {
        targets.push_back(p.target_work_item);
    }
    std::sort(targets.begin(), targets.end());
    const auto digest = cyber::core::sha256_length_prefixed({
        "cyber.baseline.v1",
        parent,
        d.verdict,
        d.evidence,
        failure_class_name(d.klass),
        join(targets, '\x1e'),
    });
    return "baseline:" + cyber::core::sha256_hex(digest).substr(0, 26);
}

bool replay_baseline_chain(const std::vector<FailureDisposition>& chain,
                           std::string* reason) {
    if (chain.empty()) {
        if (reason != nullptr) *reason = "NODATA:empty-chain";
        return false;
    }
    for (std::size_t i = 0; i < chain.size(); ++i) {
        const FailureDisposition& d = chain[i];
        if (!validate_failure_disposition(d, reason)) return false;
        if (i == 0) continue;
        const FailureDisposition& prev = chain[i - 1];
        if (d.baseline_parent != prev.baseline_child) {
            if (reason != nullptr) *reason = std::string(kCwBaselineChainBroken) + ":gap-at-" + std::to_string(i);
            return false;
        }
    }
    return true;
}

std::string classify_loop_execution(int32_t recommended_loop_depth) noexcept {
    if (recommended_loop_depth > 1) {
        /* The turn pipeline executes one bounded pass; a multi-loop
         * recommendation has no production call site yet. */
        return "NODATA:unwired-loop";
    }
    return "single-shot";
}

/* ============================================================================
 * Narrative decomposition
 * ========================================================================== */

const char* slot_state_name(SlotState state) noexcept {
    switch (state) {
        case SlotState::Value:     return "VALUE";
        case SlotState::Unknown:   return "UNKNOWN";
        case SlotState::Ambiguous: return "AMBIGUOUS";
        case SlotState::Count:     break;
    }
    return "UNKNOWN";
}

std::optional<SlotState> parse_slot_state(std::string_view name) noexcept {
    for (uint8_t i = 0; i < static_cast<uint8_t>(SlotState::Count); ++i) {
        const auto state = static_cast<SlotState>(i);
        if (name == slot_state_name(state)) return state;
    }
    return std::nullopt;
}

std::vector<IntentSlot> infer_intent_slots(std::string_view narrative) {
    std::vector<IntentSlot> slots;
    const std::string text = trim(narrative);
    auto add = [&](std::string name, SlotState state) {
        IntentSlot s;
        s.name = std::move(name);
        s.state = state;
        slots.push_back(std::move(s));
    };
    for (const std::string_view name : kSlotNames) add(std::string(name), SlotState::Unknown);

    if (!text.empty()) {
        slots[0].state = SlotState::Value; /* what */
        slots[0].value = text;
        slots[0].from_narrative = true;
    } else {
        slots[0].assumption = "empty-narrative:no-ask";
    }
    slots[1].assumption = "infer-from-narrative:never-block";       /* why */
    const std::vector<std::string> subjects = find_subject_tokens(text);
    if (!subjects.empty()) {
        slots[2].state = SlotState::Value;                          /* subject */
        slots[2].value = join(subjects, ',');
        slots[2].from_narrative = true;
    } else {
        slots[2].assumption = "subject-unspecified:default-whole-project-read-only";
    }
    slots[3].assumption = "narrowest-reversible-scope";             /* scope */
    slots[4].assumption = "project-law-default";                    /* constraint */
    slots[5].assumption = "provisional-criterion:TARGET";           /* success */
    slots[6].assumption = "default-deny:owned-not-assumed";         /* rights */
    slots[7].assumption = "now;park-rest";                          /* horizon */
    return slots;
}

bool validate_intent_slot(const IntentSlot& slot, std::string* reason) {
    auto fail = [&](std::string_view code, std::string_view why) {
        if (reason != nullptr) {
            *reason = std::string(code) + ":" + std::string(why);
        }
        return false;
    };
    if (!is_known_slot(slot.name)) {
        return fail("RED:unknown-slot", slot.name);
    }
    switch (slot.state) {
        case SlotState::Value:
            if (slot.value.empty()) return fail("NODATA:empty-value", slot.name);
            if (!slot.from_narrative && slot.assumption.empty()) {
                return fail(kCwIntentSlotFabricated, "value not grounded and no assumption");
            }
            return true;
        case SlotState::Ambiguous:
            if (!slot.value.empty() && slot.assumption.empty()) {
                return fail(kCwAmbiguityUnresolved, "ambiguous slot silently resolved");
            }
            if (slot.candidates.size() < 2 && slot.question.empty() &&
                slot.assumption.empty()) {
                return fail(kCwAmbiguityUnresolved,
                            "no candidate list, question or assumption");
            }
            return true;
        case SlotState::Unknown:
            if (!slot.value.empty()) {
                return fail(kCwAmbiguityUnresolved, "unknown slot holds a value");
            }
            return true;
        case SlotState::Count:
            break;
    }
    return fail("RED:invalid-slot-state", slot.name);
}

NarrativeAnchor make_narrative_anchor(std::string_view narrative,
                                      std::size_t begin, std::size_t end,
                                      std::string_view evidence_ref) {
    NarrativeAnchor a;
    a.begin = begin;
    a.end = end;
    a.evidence_ref = std::string(evidence_ref);
    if (begin <= end && end <= narrative.size()) {
        a.span_sha256 = span_sha(narrative.substr(begin, end - begin));
    }
    return a;
}

NarrativeDecomposition decompose_narrative(
    std::string_view narrative, const std::vector<NarrativeAnchor>& anchors) {
    NarrativeDecomposition d;
    d.narrative = std::string(narrative);
    d.narrative_sha256 = span_sha(narrative);
    d.slots = infer_intent_slots(narrative);

    std::vector<NarrativeAnchor> accepted;
    for (const NarrativeAnchor& a : anchors) {
        const std::string where = ":" + std::to_string(a.begin) + "-" +
                                  std::to_string(a.end);
        if (a.evidence_ref.empty()) {
            d.rejected_anchors.push_back("NODATA:anchor-no-evidence" + where);
            continue;
        }
        if (a.begin > a.end || a.end > narrative.size()) {
            d.rejected_anchors.push_back("NODATA:anchor-out-of-range" + where);
            continue;
        }
        if (a.span_sha256.empty() ||
            a.span_sha256 != span_sha(narrative.substr(a.begin, a.end - a.begin))) {
            d.rejected_anchors.push_back("RED:anchor-span-mismatch" + where);
            continue;
        }
        accepted.push_back(a);
    }

    for (const ClaimSpan& span : split_claim_spans(narrative)) {
        NarrativeClaim claim;
        claim.begin = span.begin;
        claim.end = span.end;
        claim.text = std::string(narrative.substr(span.begin, span.end - span.begin));
        claim.span_sha256 = span_sha(claim.text);
        std::vector<std::string> refs;
        for (const NarrativeAnchor& a : accepted) {
            if (a.begin >= claim.begin && a.end <= claim.end) {
                refs.push_back(a.evidence_ref);
            }
        }
        claim.anchored = !refs.empty();
        claim.evidence_ref = claim_evidence_join(refs);
        claim.status = claim.anchored ? "FACT" : "NODATA:unanchored";
        if (claim.anchored) {
            ++d.anchored_claims;
        } else {
            ++d.open_claims;
        }
        d.claims.push_back(std::move(claim));
    }

    /* An accepted anchor that no claim contains is not silently dropped. */
    for (const NarrativeAnchor& a : accepted) {
        const bool contained = std::any_of(
            d.claims.begin(), d.claims.end(), [&](const NarrativeClaim& c) {
                return a.begin >= c.begin && a.end <= c.end;
            });
        if (!contained) {
            d.rejected_anchors.push_back(
                "NODATA:anchor-not-contained:" + std::to_string(a.begin) + "-" +
                std::to_string(a.end));
        }
    }
    std::sort(d.rejected_anchors.begin(), d.rejected_anchors.end());
    d.rejected_anchors.erase(
        std::unique(d.rejected_anchors.begin(), d.rejected_anchors.end()),
        d.rejected_anchors.end());

    d.all_claims_traceable = !d.claims.empty() && d.open_claims == 0 &&
                             d.anchored_claims == d.claims.size();
    d.verdict = expected_narrative_verdict(d);
    d.trace_sha256 = compute_narrative_trace_sha256(d);
    return d;
}

std::string compute_narrative_trace_sha256(const NarrativeDecomposition& d) {
    std::vector<std::string> slots;
    slots.reserve(d.slots.size());
    for (const IntentSlot& s : d.slots) slots.push_back(slot_canonical(s));

    std::vector<std::string> claims;
    claims.reserve(d.claims.size());
    for (const NarrativeClaim& c : d.claims) {
        claims.push_back(std::to_string(c.begin) + "\x1f" + std::to_string(c.end) +
                         "\x1f" + c.span_sha256 + "\x1f" +
                         (c.anchored ? "1" : "0") + "\x1f" + c.evidence_ref +
                         "\x1f" + c.status);
    }

    const auto digest = cyber::core::sha256_length_prefixed({
        "cyber.narrative_decomposition.v1",
        d.narrative_sha256,
        join(slots, '\x1e'),
        join(claims, '\x1e'),
        join(d.rejected_anchors, '\x1e'),
        std::to_string(d.anchored_claims),
        std::to_string(d.open_claims),
        d.all_claims_traceable ? "1" : "0",
        d.verdict,
    });
    return cyber::core::sha256_hex(digest);
}

bool verify_narrative_decomposition(const NarrativeDecomposition& d) {
    if (d.narrative_sha256 != span_sha(d.narrative)) return false;
    for (const IntentSlot& s : d.slots) {
        if (!validate_intent_slot(s, nullptr)) return false;
    }

    std::size_t anchored = 0;
    std::size_t open = 0;
    for (const NarrativeClaim& c : d.claims) {
        if (c.begin > c.end || c.end > d.narrative.size()) return false;
        const std::string_view span =
            std::string_view(d.narrative).substr(c.begin, c.end - c.begin);
        if (c.text != span) return false;
        if (c.span_sha256 != span_sha(c.text)) return false;
        if (c.anchored) {
            if (c.evidence_ref.empty() || c.status != "FACT") return false;
            ++anchored;
        } else {
            if (!c.status.empty() && !starts_with(c.status, "NODATA:")) return false;
            ++open;
        }
    }
    if (anchored != d.anchored_claims || open != d.open_claims) return false;
    if (d.all_claims_traceable !=
        (!d.claims.empty() && open == 0 && anchored == d.claims.size())) {
        return false;
    }
    if (d.verdict != expected_narrative_verdict(d)) return false;
    return d.trace_sha256 == compute_narrative_trace_sha256(d);
}

std::string narrative_decomposition_to_json(const NarrativeDecomposition& d) {
    std::ostringstream js;
    js << "{\"schema\":\"cyber.narrative_decomposition.v1\""
       << ",\"narrative_sha256\":" << json_string(d.narrative_sha256)
       << ",\"verdict\":" << json_string(d.verdict)
       << ",\"all_claims_traceable\":" << (d.all_claims_traceable ? "true" : "false")
       << ",\"anchored_claims\":" << d.anchored_claims
       << ",\"open_claims\":" << d.open_claims
       << ",\"rejected_anchors\":[";
    for (std::size_t i = 0; i < d.rejected_anchors.size(); ++i) {
        if (i != 0) js << ',';
        js << json_string(d.rejected_anchors[i]);
    }
    js << "],\"slots\":[";
    for (std::size_t i = 0; i < d.slots.size(); ++i) {
        const IntentSlot& s = d.slots[i];
        if (i != 0) js << ',';
        js << "{\"name\":" << json_string(s.name)
           << ",\"state\":" << json_string(slot_state_name(s.state))
           << ",\"value\":" << json_string(s.value)
           << ",\"candidates\":[";
        for (std::size_t j = 0; j < s.candidates.size(); ++j) {
            if (j != 0) js << ',';
            js << json_string(s.candidates[j]);
        }
        js << "],\"question\":" << json_string(s.question)
           << ",\"assumption\":" << json_string(s.assumption)
           << ",\"from_narrative\":" << (s.from_narrative ? "true" : "false")
           << '}';
    }
    js << "],\"claims\":[";
    for (std::size_t i = 0; i < d.claims.size(); ++i) {
        const NarrativeClaim& c = d.claims[i];
        if (i != 0) js << ',';
        js << "{\"begin\":" << c.begin << ",\"end\":" << c.end
           << ",\"span_sha256\":" << json_string(c.span_sha256)
           << ",\"anchored\":" << (c.anchored ? "true" : "false")
           << ",\"evidence_ref\":" << json_string(c.evidence_ref)
           << ",\"status\":" << json_string(c.status)
           << '}';
    }
    js << "],\"trace_sha256\":" << json_string(d.trace_sha256) << '}';
    return js.str();
}

} // namespace cyber::control
