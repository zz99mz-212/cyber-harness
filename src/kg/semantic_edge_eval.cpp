/*
 * Plan 26 §6 / REQ-A26-12 semantic-edge honesty harness.
 *
 * See the header for the evidence tiers and the typed-absence contract.  This
 * translation unit is pure: no filesystem, no network, no clock, no ledger.
 * Two calls over one request return byte-identical JSON.
 */

#include "cyber/semantic_edge_eval.hpp"

#include "cyber/core.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::kg {
namespace {

/* ------------------------------------------------------------ primitives -- */

bool is_sha256_hex(std::string_view s) noexcept {
    if (s.size() != 64) return false;
    for (const char c : s) {
        const bool digit = c >= '0' && c <= '9';
        const bool lower = c >= 'a' && c <= 'f';
        const bool upper = c >= 'A' && c <= 'F';
        if (!digit && !lower && !upper) return false;
    }
    return true;
}

std::string u64(uint64_t v) { return std::to_string(v); }

std::string fixed6(double v) {
    char buf[64];
    std::snprintf(buf, sizeof buf, "%.6f", v);
    return std::string(buf);
}

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (const char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof buf, "\\u%04x",
                                  static_cast<unsigned>(static_cast<unsigned char>(c)));
                    out += buf;
                } else {
                    out += c;
                }
        }
    }
    return out;
}

std::string json_str(std::string_view s) { return "\"" + json_escape(s) + "\""; }

std::string join(const std::vector<std::string>& parts, std::string_view sep) {
    std::string out;
    for (size_t i = 0; i < parts.size(); ++i) {
        if (i) out += sep;
        out += parts[i];
    }
    return out;
}

/* Length-prefixed field encoding: order-independent and delimiter-free. */
std::string encode_field(std::string_view s) {
    return std::to_string(s.size()) + ":" + std::string(s);
}

/* -------------------------------------------- Clopper-Pearson lower bound -- */

constexpr int    kMaxIter = 200;
constexpr double kEps     = 3.0e-14;
constexpr double kFpMin   = 1.0e-300;

double beta_continued_fraction(double a, double b, double x) {
    const double qab = a + b;
    const double qap = a + 1.0;
    const double qam = a - 1.0;
    double c = 1.0;
    double d = 1.0 - qab * x / qap;
    if (std::fabs(d) < kFpMin) d = kFpMin;
    d = 1.0 / d;
    double h = d;
    for (int m = 1; m <= kMaxIter; ++m) {
        const int m2 = 2 * m;
        double aa = m * (b - m) * x / ((qam + m2) * (a + m2));
        d = 1.0 + aa * d;
        if (std::fabs(d) < kFpMin) d = kFpMin;
        c = 1.0 + aa / c;
        if (std::fabs(c) < kFpMin) c = kFpMin;
        d = 1.0 / d;
        h *= d * c;
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2));
        d = 1.0 + aa * d;
        if (std::fabs(d) < kFpMin) d = kFpMin;
        c = 1.0 + aa / c;
        if (std::fabs(c) < kFpMin) c = kFpMin;
        d = 1.0 / d;
        const double del = d * c;
        h *= del;
        if (std::fabs(del - 1.0) < kEps) break;
    }
    return h;
}

double regularized_incomplete_beta(double a, double b, double x) {
    if (x <= 0.0) return 0.0;
    if (x >= 1.0) return 1.0;
    const double lbeta = std::lgamma(a + b) - std::lgamma(a) - std::lgamma(b);
    const double front = std::exp(lbeta + a * std::log(x) + b * std::log1p(-x));
    if (x < (a + 1.0) / (a + b + 2.0)) {
        return front * beta_continued_fraction(a, b, x) / a;
    }
    return 1.0 - front * beta_continued_fraction(b, a, 1.0 - x) / b;
}

/* ----------------------------------------------------------- confidence --- */

Confidence confidence_for(SemanticEvidenceClass cls) noexcept {
    switch (cls) {
        case SemanticEvidenceClass::LspDefinition:
        case SemanticEvidenceClass::LspReference:
            return Confidence::Exact;
        case SemanticEvidenceClass::CompileCommands:
        case SemanticEvidenceClass::CallSite:
        case SemanticEvidenceClass::DeclaredDependency:
        case SemanticEvidenceClass::PathHeuristic:
            return Confidence::High;
        case SemanticEvidenceClass::BuildGraph:
            return Confidence::Medium;
        case SemanticEvidenceClass::UniqueName:
            return Confidence::Low;
        case SemanticEvidenceClass::None:
            return Confidence::NoData;
    }
    return Confidence::NoData;
}

/* File-level confidence: a path-resolved import is HIGH, build reachability
 * MEDIUM.  Path resolution is the include relation itself, so it is real
 * file-level evidence (unlike a function-to-function guess). */
Confidence file_confidence_for(SemanticEvidenceClass cls) noexcept {
    if (cls == SemanticEvidenceClass::LspDefinition ||
        cls == SemanticEvidenceClass::LspReference) {
        return Confidence::Exact;
    }
    if (cls == SemanticEvidenceClass::BuildGraph ||
        cls == SemanticEvidenceClass::CallSite) {
        return Confidence::Medium;
    }
    return Confidence::High;
}

enum class Provenance { Ok, Missing, Invalid };

Provenance check_provenance(const SemanticCandidate& c) noexcept {
    if (c.producer.empty() || c.evidence_sha256.empty()) return Provenance::Missing;
    if (!is_sha256_hex(c.evidence_sha256)) return Provenance::Invalid;
    return Provenance::Ok;
}

/* ---------------------------------------------------------- one candidate - */

EvaluatedSemanticEdge evaluate_candidate(const SemanticCandidate& c) {
    EvaluatedSemanticEdge e;
    e.edge = c;
    e.counted_precise = false;

    if (c.from_uid.empty() || c.to_uid.empty()) {
        e.verdict = SemanticEdgeVerdict::NoData;
        e.confidence = Confidence::NoData;
        e.state = "NODATA:edge-identity-empty";
        return e;
    }

    const bool file_scope = c.scope == SemanticEdgeScope::FileInclude;

    /* File include/import edges: path resolution is the relation, so it is
     * admissible file-level evidence.  A unique name is still never an edge. */
    if (file_scope) {
        if (c.evidence == SemanticEvidenceClass::None) {
            e.verdict = SemanticEdgeVerdict::NoData;
            e.confidence = Confidence::NoData;
            e.state = "NODATA:no-evidence";
            return e;
        }
        if (c.evidence == SemanticEvidenceClass::UniqueName) {
            if (c.claimed_resolved) {
                e.verdict = SemanticEdgeVerdict::Red;
                e.confidence = Confidence::Low;
                e.state = "RED:semantic-edge-unearned";
            } else {
                e.verdict = SemanticEdgeVerdict::ProposalLow;
                e.confidence = Confidence::Low;
                e.state = "LOW:name-only";
            }
            return e;
        }
        switch (check_provenance(c)) {
            case Provenance::Missing:
                e.verdict = SemanticEdgeVerdict::NoData;
                e.confidence = Confidence::NoData;
                e.state = "NODATA:provenance-absent";
                return e;
            case Provenance::Invalid:
                e.verdict = SemanticEdgeVerdict::Red;
                e.confidence = Confidence::NoData;
                e.state = "RED:evidence-sha-invalid";
                return e;
            case Provenance::Ok:
                break;
        }
        e.verdict = SemanticEdgeVerdict::ResolvedFile;
        e.confidence = file_confidence_for(c.evidence);
        e.state = std::string("RESOLVED_FILE:") + std::string(confidence_name(e.confidence));
        return e;
    }

    /* Function-to-function edges.  Weak evidence is never an edge, whatever
     * the producer claims. */
    if (weak_evidence(c.evidence)) {
        if (c.claimed_resolved) {
            e.verdict = SemanticEdgeVerdict::Red;
            e.confidence = Confidence::Low;
            e.state = "RED:semantic-edge-unearned";
            return e;
        }
        if (c.evidence == SemanticEvidenceClass::None) {
            e.verdict = SemanticEdgeVerdict::NoData;
            e.confidence = Confidence::NoData;
            e.state = "NODATA:no-evidence";
            return e;
        }
        e.verdict = SemanticEdgeVerdict::ProposalLow;
        e.confidence = Confidence::Low;
        e.state = c.evidence == SemanticEvidenceClass::UniqueName ? "LOW:name-only"
                                                                   : "LOW:path-heuristic";
        return e;
    }

    switch (check_provenance(c)) {
        case Provenance::Missing:
            e.verdict = SemanticEdgeVerdict::NoData;
            e.confidence = Confidence::NoData;
            e.state = "NODATA:provenance-absent";
            return e;
        case Provenance::Invalid:
            e.verdict = SemanticEdgeVerdict::Red;
            e.confidence = Confidence::NoData;
            e.state = "RED:evidence-sha-invalid";
            return e;
        case Provenance::Ok:
            break;
    }

    e.confidence = confidence_for(c.evidence);
    if (evidence_backed(c.evidence)) {
        e.verdict = SemanticEdgeVerdict::Resolved;
        e.counted_precise = true;
        e.state = std::string("RESOLVED:") + std::string(confidence_name(e.confidence));
        return e;
    }

    /* Structural evidence (declared dependency / build reachability) is a
     * proposal for a function edge: a build path is not a call. */
    e.verdict = SemanticEdgeVerdict::Proposal;
    e.state = std::string("PROPOSAL:") + std::string(confidence_name(e.confidence)) + ":" +
              semantic_evidence_class_name(c.evidence);
    return e;
}

/* --------------------------------------------------------------- helpers -- */

std::string candidate_key(const SemanticCandidate& c) {
    std::vector<std::string> fields;
    fields.push_back(encode_field(c.from_uid));
    fields.push_back(encode_field(c.to_uid));
    fields.push_back(encode_field(c.relation));
    fields.push_back(encode_field(semantic_edge_scope_name(c.scope)));
    fields.push_back(encode_field(semantic_evidence_class_name(c.evidence)));
    fields.push_back(encode_field(c.basis));
    fields.push_back(encode_field(c.producer));
    fields.push_back(encode_field(c.evidence_sha256));
    fields.push_back(encode_field(c.claimed_resolved ? "1" : "0"));
    return join(fields, "|");
}

std::string labelled_key(const LabelledEdge& l) {
    std::vector<std::string> fields;
    fields.push_back(encode_field(l.from_uid));
    fields.push_back(encode_field(l.to_uid));
    fields.push_back(encode_field(l.is_true_edge ? "1" : "0"));
    return join(fields, "|");
}

std::string edge_row_key(const EvaluatedSemanticEdge& e) {
    std::vector<std::string> fields;
    fields.push_back(encode_field(e.edge.from_uid));
    fields.push_back(encode_field(e.edge.to_uid));
    fields.push_back(encode_field(e.edge.relation));
    fields.push_back(encode_field(e.edge.basis));
    fields.push_back(encode_field(semantic_evidence_class_name(e.edge.evidence)));
    fields.push_back(encode_field(e.state));
    return join(fields, "|");
}

std::string edge_row_json(const EvaluatedSemanticEdge& e) {
    std::vector<std::string> f;
    f.push_back("\"from\":" + json_str(e.edge.from_uid));
    f.push_back("\"to\":" + json_str(e.edge.to_uid));
    f.push_back("\"relation\":" + json_str(e.edge.relation));
    f.push_back("\"scope\":" + json_str(semantic_edge_scope_name(e.edge.scope)));
    f.push_back("\"evidence\":" + json_str(semantic_evidence_class_name(e.edge.evidence)));
    f.push_back("\"basis\":" + json_str(e.edge.basis));
    f.push_back("\"producer\":" + json_str(e.edge.producer));
    f.push_back("\"evidence_sha256\":" + json_str(e.edge.evidence_sha256));
    f.push_back("\"claimed_resolved\":" + std::string(e.edge.claimed_resolved ? "true" : "false"));
    f.push_back("\"verdict\":" + json_str(semantic_edge_verdict_name(e.verdict)));
    f.push_back("\"confidence\":" + json_str(confidence_name(e.confidence)));
    f.push_back("\"state\":" + json_str(e.state));
    f.push_back("\"counted_precise\":" + std::string(e.counted_precise ? "true" : "false"));
    return "{" + join(f, ",") + "}";
}

std::string counts_json(const SemanticEdgeCounts& c) {
    std::vector<std::string> f;
    f.push_back("\"candidates\":" + u64(c.candidates));
    f.push_back("\"file_include_candidates\":" + u64(c.file_include_candidates));
    f.push_back("\"file_include_resolved\":" + u64(c.file_include_resolved));
    f.push_back("\"file_include_low\":" + u64(c.file_include_low));
    f.push_back("\"function_candidates\":" + u64(c.function_candidates));
    f.push_back("\"function_resolved\":" + u64(c.function_resolved));
    f.push_back("\"function_resolved_pairs\":" + u64(c.function_resolved_pairs));
    f.push_back("\"function_structural\":" + u64(c.function_structural));
    f.push_back("\"function_low\":" + u64(c.function_low));
    f.push_back("\"function_nodata\":" + u64(c.function_nodata));
    f.push_back("\"function_red\":" + u64(c.function_red));
    f.push_back("\"unearned_resolved\":" + u64(c.unearned_resolved));
    f.push_back("\"demoted_claims\":" + u64(c.demoted_claims));
    f.push_back("\"provenance_rejected\":" + u64(c.provenance_rejected));
    return "{" + join(f, ",") + "}";
}

std::string corpus_json(const SemanticCorpusFacts& c) {
    std::vector<std::string> f;
    f.push_back("\"lsp_session_available\":" +
                std::string(c.lsp_session_available ? "true" : "false"));
    f.push_back("\"compile_commands_supplied\":" +
                std::string(c.compile_commands_supplied ? "true" : "false"));
    f.push_back("\"repos_with_compile_commands\":" + u64(c.repos_with_compile_commands));
    f.push_back("\"repos_seen\":" + u64(c.repos_seen));
    return "{" + join(f, ",") + "}";
}

std::string metrics_json(const SemanticEdgeBaseline& b) {
    std::vector<std::string> f;
    f.push_back("\"labelled_pairs\":" + u64(b.labelled_pairs));
    f.push_back("\"labelled_true\":" + u64(b.labelled_true));
    f.push_back("\"true_positives\":" + u64(b.true_positives));
    f.push_back("\"false_positives\":" + u64(b.false_positives));
    f.push_back("\"false_negatives\":" + u64(b.false_negatives));
    f.push_back("\"unlabelled_resolved\":" + u64(b.unlabelled_resolved));
    f.push_back("\"precision\":" + fixed6(b.precision));
    f.push_back("\"precision_cp95_lower\":" + fixed6(b.precision_cp95_lower));
    f.push_back("\"recall\":" + fixed6(b.recall));
    f.push_back("\"recall_cp95_lower\":" + fixed6(b.recall_cp95_lower));
    f.push_back("\"precision_state\":" + json_str(b.precision_state));
    f.push_back("\"recall_state\":" + json_str(b.recall_state));
    f.push_back("\"target\":" + fixed6(kSemanticEdgePrecisionTarget));
    return "{" + join(f, ",") + "}";
}

std::string build_report_body(const SemanticEdgeBaseline& b,
                              const std::vector<std::string>& edge_rows) {
    std::vector<std::string> f;
    f.push_back("\"schema\":" + json_str("semantic-edge-baseline/v1"));
    f.push_back("\"state\":" + json_str(b.state));
    f.push_back("\"verdict\":" + json_str(b.verdict));
    f.push_back("\"corpus\":" + corpus_json(b.corpus));
    f.push_back("\"counts\":" + counts_json(b.counts));
    f.push_back("\"metrics\":" + metrics_json(b));
    f.push_back("\"edges\":[" + join(edge_rows, ",") + "]");
    f.push_back("\"fixture_sha256\":" + json_str(b.fixture_sha256));
    return "{" + join(f, ",") + "}";
}

} // namespace

/* ------------------------------------------------------------- names ------ */

const char* semantic_edge_scope_name(SemanticEdgeScope scope) noexcept {
    switch (scope) {
        case SemanticEdgeScope::FileInclude:      return "file-include";
        case SemanticEdgeScope::FunctionSemantic: return "function-semantic";
    }
    return "unknown";
}

const char* semantic_evidence_class_name(SemanticEvidenceClass cls) noexcept {
    switch (cls) {
        case SemanticEvidenceClass::LspDefinition:      return "lsp-definition";
        case SemanticEvidenceClass::LspReference:       return "lsp-reference";
        case SemanticEvidenceClass::CompileCommands:    return "compile-commands";
        case SemanticEvidenceClass::CallSite:           return "call-site";
        case SemanticEvidenceClass::DeclaredDependency: return "declared-dependency";
        case SemanticEvidenceClass::BuildGraph:         return "build-graph";
        case SemanticEvidenceClass::UniqueName:         return "unique-name";
        case SemanticEvidenceClass::PathHeuristic:      return "path-heuristic";
        case SemanticEvidenceClass::None:               return "none";
    }
    return "unknown";
}

bool evidence_backed(SemanticEvidenceClass cls) noexcept {
    switch (cls) {
        case SemanticEvidenceClass::LspDefinition:
        case SemanticEvidenceClass::LspReference:
        case SemanticEvidenceClass::CompileCommands:
        case SemanticEvidenceClass::CallSite:
            return true;
        default:
            return false;
    }
}

bool structural_evidence(SemanticEvidenceClass cls) noexcept {
    return cls == SemanticEvidenceClass::DeclaredDependency ||
           cls == SemanticEvidenceClass::BuildGraph;
}

bool weak_evidence(SemanticEvidenceClass cls) noexcept {
    return !evidence_backed(cls) && !structural_evidence(cls);
}

const char* semantic_edge_verdict_name(SemanticEdgeVerdict verdict) noexcept {
    switch (verdict) {
        case SemanticEdgeVerdict::Resolved:     return "RESOLVED";
        case SemanticEdgeVerdict::ResolvedFile: return "RESOLVED_FILE";
        case SemanticEdgeVerdict::Proposal:     return "PROPOSAL";
        case SemanticEdgeVerdict::ProposalLow:  return "PROPOSAL_LOW";
        case SemanticEdgeVerdict::NoData:       return "NODATA";
        case SemanticEdgeVerdict::Red:          return "RED";
    }
    return "UNKNOWN";
}

/* ------------------------------------------------------- measurement ------ */

double semantic_clopper_pearson_lower(uint64_t successes, uint64_t trials,
                                      double alpha) {
    if (trials == 0 || successes == 0) return 0.0;
    if (successes >= trials) {
        if (alpha <= 0.0) return 1.0;
        return std::pow(alpha, 1.0 / static_cast<double>(trials));
    }
    const double a = static_cast<double>(successes);
    const double b = static_cast<double>(trials - successes + 1);
    double lo = 0.0;
    double hi = 1.0;
    for (int i = 0; i < 200; ++i) {
        const double mid = 0.5 * (lo + hi);
        if (regularized_incomplete_beta(a, b, mid) < alpha) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    return 0.5 * (lo + hi);
}

std::string semantic_fixture_sha256(const std::vector<SemanticCandidate>& candidates,
                                    const std::vector<LabelledEdge>& labelled) {
    std::vector<std::string> rows;
    rows.reserve(candidates.size() + labelled.size());
    for (const auto& c : candidates) rows.push_back("cand|" + candidate_key(c));
    for (const auto& l : labelled) rows.push_back("lab|" + labelled_key(l));
    std::sort(rows.begin(), rows.end());
    std::string canon = "SEF1\n" + std::to_string(rows.size()) + "\n";
    for (const auto& r : rows) canon += r + "\n";
    return core::sha256_hex(canon);
}

SemanticEdgeBaseline evaluate_semantic_edges(const SemanticEdgeRequest& request) {
    SemanticEdgeBaseline b;
    b.corpus = request.corpus;
    b.fixture_sha256 = semantic_fixture_sha256(request.candidates, request.labelled);

    const bool fixture_mismatch =
        !request.expected_fixture_sha256.empty() &&
        request.expected_fixture_sha256 != b.fixture_sha256;

    bool any_red = false;
    std::string first_red = "RED:unknown";

    /* Ground truth.  A conflicting label for one pair is a fixture defect, not
     * a silent last-writer-wins. */
    std::map<std::pair<std::string, std::string>, bool> label_of;
    bool label_conflict = false;
    for (const auto& l : request.labelled) {
        const auto key = std::make_pair(l.from_uid, l.to_uid);
        const auto it = label_of.find(key);
        if (it != label_of.end() && it->second != l.is_true_edge) {
            label_conflict = true;
            continue;
        }
        label_of.emplace(key, l.is_true_edge);
    }
    b.labelled_pairs = label_of.size();
    for (const auto& [pair, truth] : label_of) {
        (void)pair;
        if (truth) ++b.labelled_true;
    }

    b.edges.reserve(request.candidates.size());
    std::set<std::pair<std::string, std::string>> resolved_pairs;
    for (const auto& c : request.candidates) {
        EvaluatedSemanticEdge e = evaluate_candidate(c);
        ++b.counts.candidates;

        if (c.scope == SemanticEdgeScope::FileInclude) {
            ++b.counts.file_include_candidates;
            if (e.verdict == SemanticEdgeVerdict::ResolvedFile) ++b.counts.file_include_resolved;
            if (e.verdict == SemanticEdgeVerdict::ProposalLow) ++b.counts.file_include_low;
        } else {
            ++b.counts.function_candidates;
            switch (e.verdict) {
                case SemanticEdgeVerdict::Resolved:
                    ++b.counts.function_resolved;
                    resolved_pairs.emplace(c.from_uid, c.to_uid);
                    break;
                case SemanticEdgeVerdict::Proposal:     ++b.counts.function_structural; break;
                case SemanticEdgeVerdict::ProposalLow:  ++b.counts.function_low; break;
                case SemanticEdgeVerdict::NoData:       ++b.counts.function_nodata; break;
                case SemanticEdgeVerdict::Red:          ++b.counts.function_red; break;
                case SemanticEdgeVerdict::ResolvedFile: break;
            }
            if (e.verdict == SemanticEdgeVerdict::Proposal && c.claimed_resolved) {
                ++b.counts.demoted_claims;
            }
        }

        if (e.verdict == SemanticEdgeVerdict::Red) {
            if (e.state == "RED:semantic-edge-unearned") ++b.counts.unearned_resolved;
            if (!any_red) first_red = e.state;
            any_red = true;
        }
        if (e.state == "NODATA:provenance-absent") ++b.counts.provenance_rejected;

        b.edges.push_back(std::move(e));
    }
    b.counts.function_resolved_pairs = resolved_pairs.size();

    /* Precision / recall against the labelled set.  Unlabelled resolved pairs
     * count as false positives: the evaluator never assumes a pair correct. */
    if (resolved_pairs.empty()) {
        b.precision_state = "NODATA:semantic-graph-empty";
        b.recall_state = "NODATA:semantic-graph-empty";
        b.verdict = "NODATA:semantic-graph-empty";
    } else if (request.labelled.empty()) {
        b.precision_state = "NODATA:no-labelled-edge-set";
        b.recall_state = "NODATA:no-labelled-edge-set";
        b.verdict = "NODATA:no-labelled-edge-set";
    } else if (label_conflict) {
        b.precision_state = "NODATA:labelled-set-conflict";
        b.recall_state = "NODATA:labelled-set-conflict";
        b.verdict = "RED:labelled-set-conflict";
        any_red = true;
        if (first_red == "RED:unknown") first_red = "RED:labelled-set-conflict";
    } else {
        uint64_t tp = 0;
        uint64_t unlabelled = 0;
        for (const auto& pair : resolved_pairs) {
            const auto it = label_of.find(pair);
            if (it == label_of.end()) {
                ++unlabelled;
            } else if (it->second) {
                ++tp;
            }
        }
        const uint64_t denom = resolved_pairs.size();
        b.true_positives = tp;
        b.false_positives = denom - tp;
        b.unlabelled_resolved = unlabelled;

        uint64_t fn = 0;
        for (const auto& [pair, truth] : label_of) {
            if (truth && resolved_pairs.find(pair) == resolved_pairs.end()) ++fn;
        }
        b.false_negatives = fn;

        b.precision = static_cast<double>(tp) / static_cast<double>(denom);
        b.precision_cp95_lower = semantic_clopper_pearson_lower(tp, denom);
        b.precision_state = "MEASURED:cp95=" + fixed6(b.precision_cp95_lower) +
                            ";n=" + u64(denom) + ";k=" + u64(tp) +
                            ";target=" + fixed6(kSemanticEdgePrecisionTarget);

        const uint64_t recall_denom = tp + fn;
        if (recall_denom == 0) {
            b.recall_state = "NODATA:no-positive-labelled-edge";
        } else {
            b.recall = static_cast<double>(tp) / static_cast<double>(recall_denom);
            b.recall_cp95_lower = semantic_clopper_pearson_lower(tp, recall_denom);
            b.recall_state = "MEASURED:cp95=" + fixed6(b.recall_cp95_lower) +
                             ";n=" + u64(recall_denom) + ";k=" + u64(tp);
        }

        b.verdict = b.precision_cp95_lower >= kSemanticEdgePrecisionTarget
                        ? "PASS:semantic-edge-precision-certified"
                        : "RED:semantic-edge-precision-below-0.99";
    }

    if (fixture_mismatch) {
        b.state = "RED:fixture-tampered";
        b.verdict = "NODATA:fixture-tampered";
    } else if (any_red) {
        b.state = first_red;
    } else if (b.counts.function_resolved == 0) {
        b.state = "NODATA:semantic-graph-empty";
    } else if (request.labelled.empty()) {
        b.state = "NODATA:no-labelled-edge-set";
    } else {
        b.state = b.verdict;
    }

    /* Canonical report: rows sorted by their full key, receipt appended last. */
    std::vector<const EvaluatedSemanticEdge*> ordered;
    ordered.reserve(b.edges.size());
    for (const auto& e : b.edges) ordered.push_back(&e);
    std::sort(ordered.begin(), ordered.end(),
              [](const EvaluatedSemanticEdge* a, const EvaluatedSemanticEdge* b2) {
                  return edge_row_key(*a) < edge_row_key(*b2);
              });
    std::vector<std::string> rows;
    rows.reserve(ordered.size());
    for (const auto* e : ordered) rows.push_back(edge_row_json(*e));

    const std::string body = build_report_body(b, rows);
    b.receipt_sha256 = core::sha256_hex(body);
    b.report_json = body.substr(0, body.size() - 1) +
                    ",\"receipt_sha256\":" + json_str(b.receipt_sha256) + "}";
    return b;
}

bool verify_semantic_edge_receipt(std::string_view report_json) {
    const std::string marker = ",\"receipt_sha256\":\"";
    const size_t pos = report_json.rfind(marker);
    if (pos == std::string_view::npos) return false;
    const size_t sha_begin = pos + marker.size();
    if (report_json.size() < sha_begin + 64 + 2) return false;
    const std::string_view sha = report_json.substr(sha_begin, 64);
    if (!is_sha256_hex(sha)) return false;
    if (report_json[sha_begin + 64] != '"' ||
        report_json[sha_begin + 65] != '}') {
        return false;
    }
    const std::string body = std::string(report_json.substr(0, pos)) + "}";
    return core::sha256_hex(body) == sha;
}

/* -------------------------------------------------------- production seam - */

SemanticCandidate semantic_candidate_from_resolved(const ResolvedEdge& edge) {
    SemanticCandidate c;
    c.from_uid = edge.from_uid;
    c.to_uid = edge.to_uid;
    c.relation = edge.relation;
    c.scope = SemanticEdgeScope::FunctionSemantic;
    c.producer = "symbol_resolver";
    c.basis = edge.evidence;
    c.claimed_resolved = edge.confidence == Confidence::Exact ||
                         edge.confidence == Confidence::High ||
                         edge.confidence == Confidence::Medium;

    switch (edge.confidence) {
        case Confidence::Exact:
            c.evidence = (edge.evidence.find("lsp") != std::string::npos ||
                          edge.evidence.find("usr") != std::string::npos)
                             ? SemanticEvidenceClass::LspDefinition
                             : SemanticEvidenceClass::DeclaredDependency;
            break;
        case Confidence::High:   c.evidence = SemanticEvidenceClass::DeclaredDependency; break;
        case Confidence::Medium: c.evidence = SemanticEvidenceClass::BuildGraph; break;
        case Confidence::Low:    c.evidence = SemanticEvidenceClass::UniqueName; break;
        case Confidence::NoData: c.evidence = SemanticEvidenceClass::None; break;
    }
    if (!edge.evidence.empty()) c.evidence_sha256 = core::sha256_hex(edge.evidence);
    return c;
}

SemanticCandidate semantic_candidate_from_workspace(std::string from_uid,
                                                    std::string to_uid,
                                                    std::string relation,
                                                    Confidence confidence,
                                                    std::string evidence,
                                                    std::string producer) {
    SemanticCandidate c;
    c.from_uid = std::move(from_uid);
    c.to_uid = std::move(to_uid);
    c.relation = std::move(relation);
    c.scope = (c.relation == "includes" || c.relation == "include" ||
               c.relation == "imports" || c.relation == "import" ||
               c.relation == "included-by")
                  ? SemanticEdgeScope::FileInclude
                  : SemanticEdgeScope::FunctionSemantic;
    c.producer = std::move(producer);
    c.basis = evidence;
    c.claimed_resolved = confidence == Confidence::Exact ||
                         confidence == Confidence::High;
    switch (confidence) {
        case Confidence::Exact:
            c.evidence = (evidence.find("lsp") != std::string::npos ||
                          evidence.find("usr") != std::string::npos)
                             ? SemanticEvidenceClass::LspDefinition
                             : SemanticEvidenceClass::PathHeuristic;
            break;
        case Confidence::High:   c.evidence = SemanticEvidenceClass::PathHeuristic; break;
        case Confidence::Medium: c.evidence = SemanticEvidenceClass::BuildGraph; break;
        case Confidence::Low:    c.evidence = SemanticEvidenceClass::UniqueName; break;
        case Confidence::NoData: c.evidence = SemanticEvidenceClass::None; break;
    }
    if (!evidence.empty()) c.evidence_sha256 = core::sha256_hex(evidence);
    return c;
}

std::string render_semantic_edge_receipt(const SemanticEdgeBaseline& b) {
    return "semantic_edges;state=" + b.state + ";verdict=" + b.verdict +
           ";file_include=" + u64(b.counts.file_include_resolved) + "/" +
           u64(b.counts.file_include_candidates) +
           ";function_resolved=" + u64(b.counts.function_resolved) +
           ";function_structural=" + u64(b.counts.function_structural) +
           ";function_low=" + u64(b.counts.function_low) +
           ";unearned=" + u64(b.counts.unearned_resolved) +
           ";labelled_true=" + u64(b.labelled_true) +
           ";tp=" + u64(b.true_positives) +
           ";fp=" + u64(b.false_positives) +
           ";fn=" + u64(b.false_negatives) +
           ";precision=" + fixed6(b.precision) +
           ";precision_cp95=" + fixed6(b.precision_cp95_lower) +
           ";recall=" + fixed6(b.recall) +
           ";recall_cp95=" + fixed6(b.recall_cp95_lower) +
           ";fixture=" + b.fixture_sha256 +
           ";sha256=" + b.receipt_sha256;
}

} // namespace cyber::kg
