#include "cyber/concept_miner.hpp"

#include "cyber/core.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::kg {

namespace {

constexpr uint32_t kWeights[kSignalKindCount] = {300, 350, 200, 150};

struct PreparedNode {
    const ConceptNode* node = nullptr;
    std::vector<std::string> tokens;        /* sorted, unique */
    std::string label;                      /* sorted token labels joined by '_' */
    std::vector<std::string> neigh_labels;  /* sorted, unique */
    std::vector<EvidenceRef> evidence;      /* sorted by id, uids not deduped */
    std::map<std::string, std::string> evidence_by_id;
};

MiningResult fail_result(std::string reason) {
    MiningResult r;
    r.status = "NODATA:" + std::move(reason);
    r.proposed = 0;
    r.promoted = 0;
    return r;
}

bool is_hex_char(char c) noexcept {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

std::string normalize_sha256(std::string_view in) {
    if (in.size() != 64) return {};
    std::string out;
    out.reserve(64);
    for (const char c : in) {
        if (!is_hex_char(c)) return {};
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return out;
}

/* Split an identifier into lowercase tokens on non-alphanumerics and camel
 * case boundaries ("ParseHTTPHeader" -> parse, http, header). */
std::vector<std::string> split_identifier(std::string_view text) {
    std::vector<std::string> out;
    std::string cur;
    const std::size_t n = text.size();
    auto flush = [&]() {
        if (!cur.empty()) {
            out.push_back(cur);
            cur.clear();
        }
    };
    for (std::size_t i = 0; i < n; ++i) {
        const auto uc = static_cast<unsigned char>(text[i]);
        if (!std::isalnum(uc)) {
            flush();
            continue;
        }
        const bool is_upper = std::isupper(uc) != 0;
        const bool prev_lower_or_digit =
            i > 0 && (std::islower(static_cast<unsigned char>(text[i - 1])) != 0 ||
                      std::isdigit(static_cast<unsigned char>(text[i - 1])) != 0);
        const bool prev_upper =
            i > 0 && std::isupper(static_cast<unsigned char>(text[i - 1])) != 0;
        const bool next_lower =
            i + 1 < n && std::islower(static_cast<unsigned char>(text[i + 1])) != 0;
        if (is_upper && (prev_lower_or_digit || (prev_upper && next_lower))) {
            flush();
        }
        cur.push_back(static_cast<char>(std::tolower(uc)));
    }
    flush();
    return out;
}

std::vector<std::string> normalized_tokens(const ConceptNode& node) {
    std::vector<std::string> out = split_identifier(node.name);
    for (const auto& tok : node.tokens) {
        auto extra = split_identifier(tok);
        out.insert(out.end(), extra.begin(), extra.end());
    }
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

std::string token_label(const std::vector<std::string>& tokens) {
    std::string out;
    for (std::size_t i = 0; i < tokens.size(); ++i) {
        if (i != 0) out.push_back('_');
        out += tokens[i];
    }
    return out;
}

uint32_t jaccard_permille(const std::vector<std::string>& a,
                          const std::vector<std::string>& b) {
    if (a.empty() || b.empty()) return 0;
    std::size_t i = 0, j = 0, inter = 0;
    while (i < a.size() && j < b.size()) {
        if (a[i] < b[j]) {
            ++i;
        } else if (b[j] < a[i]) {
            ++j;
        } else {
            ++inter;
            ++i;
            ++j;
        }
    }
    const std::size_t uni = a.size() + b.size() - inter;
    if (uni == 0) return 0;
    return static_cast<uint32_t>((inter * 1000u) / uni);
}

uint32_t edit_similarity_permille(std::string_view a, std::string_view b) {
    if (a.empty() && b.empty()) return 0;
    const std::size_t n = a.size();
    const std::size_t m = b.size();
    const std::size_t max_len = std::max(n, m);
    if (max_len == 0) return 0;
    std::vector<std::size_t> prev(m + 1), cur(m + 1);
    for (std::size_t j = 0; j <= m; ++j) prev[j] = j;
    for (std::size_t i = 1; i <= n; ++i) {
        cur[0] = i;
        for (std::size_t j = 1; j <= m; ++j) {
            const std::size_t sub = prev[j - 1] + (a[i - 1] == b[j - 1] ? 0u : 1u);
            const std::size_t del = prev[j] + 1u;
            const std::size_t ins = cur[j - 1] + 1u;
            cur[j] = std::min({sub, del, ins});
        }
        prev.swap(cur);
    }
    const std::size_t dist = prev[m];
    if (dist >= max_len) return 0;
    return static_cast<uint32_t>(((max_len - dist) * 1000u) / max_len);
}

void append_framed(std::string& out, std::string_view field) {
    const uint64_t n = static_cast<uint64_t>(field.size());
    for (int shift = 56; shift >= 0; shift -= 8) {
        out.push_back(static_cast<char>((n >> static_cast<unsigned>(shift)) & 0xFFu));
    }
    if (!field.empty()) out.append(field.data(), field.size());
}

std::string sha256_framed(const std::vector<std::string_view>& fields) {
    std::string framed;
    std::size_t total = 0;
    for (const auto f : fields) total += 8 + f.size();
    framed.reserve(total);
    for (const auto f : fields) append_framed(framed, f);
    return cyber::core::sha256_hex(framed);
}

/* Full validation + preparation. Returns true on success; on failure `err`
 * is a bare reason (caller prefixes NODATA:). */
bool prepare_corpus(const std::vector<ConceptNode>& source,
                    const std::vector<ConceptNode>& target,
                    std::map<std::string, const ConceptNode*>& union_nodes,
                    std::vector<PreparedNode>& out_source,
                    std::vector<PreparedNode>& out_target,
                    std::string& err) {
    auto validate_node_fields = [&](const ConceptNode& n) -> bool {
        if (n.id.empty()) {
            err = "missing-node-id";
            return false;
        }
        if (n.repo_uid.empty()) {
            err = "missing-repo:" + n.id;
            return false;
        }
        if (n.name.empty()) {
            err = "missing-name:" + n.id;
            return false;
        }
        if (union_nodes.find(n.id) != union_nodes.end()) {
            err = "duplicate-node-id:" + n.id;
            return false;
        }
        union_nodes.emplace(n.id, &n);
        return true;
    };

    for (const auto& n : source) {
        if (!validate_node_fields(n)) return false;
    }
    for (const auto& n : target) {
        if (!validate_node_fields(n)) return false;
    }

    auto prepare_one = [&](const ConceptNode& n, PreparedNode& p) -> bool {
        p.node = &n;
        p.tokens = normalized_tokens(n);
        if (p.tokens.empty()) {
            err = "empty-identifier-tokens:" + n.id;
            return false;
        }
        p.label = token_label(p.tokens);

        for (const auto& ref : n.evidence_refs) {
            if (ref.id.empty()) {
                err = "malformed-evidence:" + n.id;
                return false;
            }
            const std::string norm = normalize_sha256(ref.sha256);
            if (norm.empty()) {
                err = "malformed-evidence:" + n.id;
                return false;
            }
            auto it = p.evidence_by_id.find(ref.id);
            if (it != p.evidence_by_id.end()) {
                if (it->second != norm) {
                    err = "conflicting-evidence:" + n.id;
                    return false;
                }
                continue; /* identical duplicate ref: dedupe */
            }
            p.evidence_by_id.emplace(ref.id, norm);
            p.evidence.push_back(EvidenceRef{ref.id, norm});
        }
        std::sort(p.evidence.begin(), p.evidence.end(),
                  [](const EvidenceRef& a, const EvidenceRef& b) { return a.id < b.id; });

        for (const auto& nbr : n.neighbors) {
            if (nbr.empty()) {
                err = "invalid-neighbor:" + n.id;
                return false;
            }
            if (nbr == n.id) {
                err = "self-neighbor:" + n.id;
                return false;
            }
            auto found = union_nodes.find(nbr);
            if (found == union_nodes.end()) {
                err = "unknown-neighbor:" + n.id + "->" + nbr;
                return false;
            }
            /* Resolve the neighbour to its canonical name label. */
            auto ntok = normalized_tokens(*found->second);
            std::string nlabel = token_label(ntok);
            if (nlabel.empty()) { /* neighbours are validated to have tokens */
                err = "empty-neighbor-label:" + nbr;
                return false;
            }
            p.neigh_labels.push_back(std::move(nlabel));
        }
        std::sort(p.neigh_labels.begin(), p.neigh_labels.end());
        p.neigh_labels.erase(std::unique(p.neigh_labels.begin(), p.neigh_labels.end()),
                             p.neigh_labels.end());
        return true;
    };

    out_source.reserve(source.size());
    out_target.reserve(target.size());
    for (const auto& n : source) {
        PreparedNode p;
        if (!prepare_one(n, p)) return false;
        out_source.push_back(std::move(p));
    }
    for (const auto& n : target) {
        PreparedNode p;
        if (!prepare_one(n, p)) return false;
        out_target.push_back(std::move(p));
    }
    return true;
}

struct PairSignals {
    std::vector<SignalEvidence> signals;
    bool evidence_conflict = false;
};

PairSignals evaluate_pair(const PreparedNode& a, const PreparedNode& b,
                          uint32_t lex_threshold_permille,
                          uint32_t graph_threshold_permille) {
    PairSignals out;
    out.signals.reserve(kSignalKindCount);

    /* 1. Lexical: token Jaccard OR edit similarity on canonical labels. */
    {
        SignalEvidence ev;
        ev.kind = SignalKind::Lexical;
        const uint32_t tok_j = jaccard_permille(a.tokens, b.tokens);
        const uint32_t edit_s = edit_similarity_permille(a.label, b.label);
        ev.score_permille = std::max(tok_j, edit_s);
        ev.fired = ev.score_permille >= lex_threshold_permille && ev.score_permille > 0;
        ev.score = static_cast<double>(ev.score_permille) / 1000.0;
        ev.detail = "tokens=" + std::to_string(a.tokens.size()) + "/" +
                    std::to_string(b.tokens.size()) + ";token_jaccard_permille=" +
                    std::to_string(tok_j) + ";edit_permille=" + std::to_string(edit_s);
        out.signals.push_back(std::move(ev));
    }

    /* 2. Graph neighbourhood: Jaccard of neighbour canonical labels. */
    {
        SignalEvidence ev;
        ev.kind = SignalKind::GraphNeighborhood;
        const uint32_t jac = jaccard_permille(a.neigh_labels, b.neigh_labels);
        ev.score_permille = jac;
        ev.fired = jac >= graph_threshold_permille && jac > 0;
        ev.score = static_cast<double>(ev.score_permille) / 1000.0;
        if (a.neigh_labels.empty() || b.neigh_labels.empty()) {
            ev.detail = "neighborhood_absent;jaccard_permille=0";
        } else {
            std::size_t inter = 0;
            std::size_t i = 0, j = 0;
            while (i < a.neigh_labels.size() && j < b.neigh_labels.size()) {
                if (a.neigh_labels[i] < b.neigh_labels[j]) {
                    ++i;
                } else if (b.neigh_labels[j] < a.neigh_labels[i]) {
                    ++j;
                } else {
                    ++inter;
                    ++i;
                    ++j;
                }
            }
            const std::size_t uni = a.neigh_labels.size() + b.neigh_labels.size() - inter;
            ev.detail = "labels=" + std::to_string(inter) + "/" + std::to_string(uni) +
                        ";jaccard_permille=" + std::to_string(jac);
        }
        out.signals.push_back(std::move(ev));
    }

    /* 3. Type / arity / edge-label signature. Absent never matches. */
    {
        SignalEvidence ev;
        ev.kind = SignalKind::TypeArity;
        const bool a_has = !a.node->type_signature.empty() ||
                           !a.node->edge_label_signature.empty();
        const bool b_has = !b.node->type_signature.empty() ||
                           !b.node->edge_label_signature.empty();
        if (!a_has || !b_has) {
            ev.detail = "signature_absent";
        } else if (a.node->type_signature == b.node->type_signature &&
                   a.node->edge_label_signature == b.node->edge_label_signature &&
                   a.node->arity == b.node->arity) {
            ev.fired = true;
            ev.score_permille = 1000;
            ev.score = 1.0;
            ev.detail = "type=" + a.node->type_signature + ";edge=" +
                        a.node->edge_label_signature + ";arity=" +
                        std::to_string(a.node->arity);
        } else {
            ev.detail = "signature_mismatch";
        }
        out.signals.push_back(std::move(ev));
    }

    /* 4. Independent evidence corroboration. Conflicting digest = tamper. */
    {
        SignalEvidence ev;
        ev.kind = SignalKind::Evidence;
        if (a.evidence_by_id.empty() || b.evidence_by_id.empty()) {
            ev.detail = "no_shared_valid_refs";
        } else {
            std::vector<std::string> shared;
            for (const auto& [id, sha] : a.evidence_by_id) {
                auto it = b.evidence_by_id.find(id);
                if (it == b.evidence_by_id.end()) continue;
                if (it->second != sha) {
                    out.evidence_conflict = true;
                    ev.detail = "evidence_conflict:" + id;
                    break;
                }
                shared.push_back(id);
            }
            if (out.evidence_conflict) {
                ev.fired = false;
                ev.score_permille = 0;
                ev.score = 0.0;
            } else if (!shared.empty()) {
                ev.fired = true;
                ev.score_permille = 1000;
                ev.score = 1.0;
                ev.detail = "shared_refs=" + std::to_string(shared.size());
                for (std::size_t i = 0; i < shared.size(); ++i) {
                    ev.detail += (i == 0 ? ":" : ",") + shared[i];
                }
            } else {
                ev.detail = "no_shared_valid_refs";
            }
        }
        out.signals.push_back(std::move(ev));
    }

    return out;
}

uint32_t weighted_score_ppm(const std::vector<SignalEvidence>& signals) {
    uint64_t total = 0;
    for (std::size_t i = 0; i < signals.size() && i < kSignalKindCount; ++i) {
        if (!signals[i].fired) continue;
        total += static_cast<uint64_t>(kWeights[i]) * signals[i].score_permille;
    }
    if (total > 1000000u) total = 1000000u;
    return static_cast<uint32_t>(total);
}

std::string build_rationale(const std::vector<SignalEvidence>& signals) {
    std::string out = "corroborated:";
    bool first = true;
    for (const auto& s : signals) {
        if (!s.fired) continue;
        if (!first) out.push_back('+');
        out += signal_kind_name(s.kind);
        first = false;
    }
    if (first) out += "none";
    return out;
}

std::string result_digest(const MiningResult& result) {
    std::vector<std::string_view> fields;
    std::vector<std::string> owned;
    owned.reserve(16 + result.candidates.size() * 2);
    auto add = [&](std::string s) {
        owned.push_back(std::move(s));
        fields.push_back(owned.back());
    };
    add("CMINR1");
    add(result.status);
    add(std::to_string(result.pairs_evaluated));
    add(std::to_string(result.same_repo_pairs_skipped));
    add(std::to_string(result.suppressed_total));
    add(std::to_string(result.rejected_tampered));
    add(std::to_string(result.proposed));
    add(std::to_string(result.promoted));
    add(std::to_string(result.candidates.size()));
    for (const auto& c : result.candidates) {
        add(c.source_id);
        add(c.target_id);
        add(c.evidence_sha256);
    }
    add(std::to_string(result.suppressed.size()));
    for (const auto& s : result.suppressed) {
        add(s.source_id);
        add(s.target_id);
        add(s.reason);
        add(std::to_string(s.corroborating_signals));
    }
    /* string_view fields point into `owned`, whose elements are stable after
     * reserve; still rebuild after all pushes to be safe. */
    fields.clear();
    for (const auto& s : owned) fields.push_back(s);
    return sha256_framed(fields);
}

} // namespace

const char* signal_kind_name(SignalKind kind) noexcept {
    switch (kind) {
        case SignalKind::Lexical: return "lexical";
        case SignalKind::GraphNeighborhood: return "graph-neighborhood";
        case SignalKind::TypeArity: return "type-arity";
        case SignalKind::Evidence: return "evidence";
    }
    return "unknown";
}

SignalKind signal_kind_at(std::size_t index) noexcept {
    switch (index) {
        case 0: return SignalKind::Lexical;
        case 1: return SignalKind::GraphNeighborhood;
        case 2: return SignalKind::TypeArity;
        case 3: return SignalKind::Evidence;
        default: return SignalKind::Lexical;
    }
}

const char* promotion_state_name(PromotionState state) noexcept {
    switch (state) {
        case PromotionState::Proposed: return "PROPOSED";
        case PromotionState::Promoted: return "PROMOTED";
    }
    return "UNKNOWN";
}

std::string candidate_digest(const ConceptCandidate& candidate) {
    std::vector<std::string> owned;
    owned.reserve(16 + candidate.signals.size() * 5);
    auto add = [&](std::string s) {
        owned.push_back(std::move(s));
    };
    add("CMINC1");
    add(candidate.source_id);
    add(candidate.target_id);
    add(candidate.source_repo);
    add(candidate.target_repo);
    add(std::to_string(candidate.score_ppm));
    add(std::to_string(candidate.corroborating_signals));
    add(promotion_state_name(candidate.state));
    add(candidate.rationale);
    add(std::to_string(candidate.signals.size()));
    for (const auto& s : candidate.signals) {
        add(signal_kind_name(s.kind));
        add(s.fired ? "1" : "0");
        add(std::to_string(s.score_permille));
        add(s.detail);
    }
    std::vector<std::string_view> fields;
    fields.reserve(owned.size());
    for (const auto& s : owned) fields.push_back(s);
    return sha256_framed(fields);
}

CandidateVerification verify_candidate(const ConceptCandidate& candidate) {
    CandidateVerification out;
    if (candidate.state != PromotionState::Proposed) {
        out.integrity = CandidateIntegrity::Tampered;
        out.detail = "RED:candidate-promoted";
        return out;
    }
    if (candidate.signals.size() != kSignalKindCount) {
        out.integrity = CandidateIntegrity::Tampered;
        out.detail = "RED:candidate-signals-shape";
        return out;
    }
    uint32_t fired = 0;
    for (std::size_t i = 0; i < candidate.signals.size(); ++i) {
        const auto& s = candidate.signals[i];
        if (s.kind != signal_kind_at(i) || s.score_permille > 1000) {
            out.integrity = CandidateIntegrity::Tampered;
            out.detail = "RED:candidate-signals-shape";
            return out;
        }
        if (s.fired) ++fired;
    }
    if (candidate.corroborating_signals < 2 ||
        candidate.corroborating_signals != fired) {
        out.integrity = CandidateIntegrity::Tampered;
        out.detail = "RED:candidate-insufficient-corroboration";
        return out;
    }
    const uint32_t expected_ppm = weighted_score_ppm(candidate.signals);
    if (candidate.score_ppm != expected_ppm) {
        out.integrity = CandidateIntegrity::Tampered;
        out.detail = "RED:candidate-score-mismatch";
        return out;
    }
    const double expected_score = static_cast<double>(expected_ppm) / 1000000.0;
    if (!std::isfinite(candidate.score) ||
        std::fabs(candidate.score - expected_score) > 1e-9) {
        out.integrity = CandidateIntegrity::Tampered;
        out.detail = "RED:candidate-score-mismatch";
        return out;
    }
    if (candidate.evidence_sha256.empty() ||
        candidate_digest(candidate) != candidate.evidence_sha256) {
        out.integrity = CandidateIntegrity::Tampered;
        out.detail = "RED:candidate-tampered";
        return out;
    }
    out.integrity = CandidateIntegrity::Ok;
    out.detail = "OK";
    return out;
}

MiningResult mine_concept_isomorphisms(const std::vector<ConceptNode>& source_nodes,
                                       const std::vector<ConceptNode>& target_nodes,
                                       const MiningConfig& config) {
    if (!std::isfinite(config.lexical_min) || !std::isfinite(config.graph_jaccard_min) ||
        config.lexical_min <= 0.0 || config.lexical_min > 1.0 ||
        config.graph_jaccard_min <= 0.0 || config.graph_jaccard_min > 1.0) {
        return fail_result("invalid-threshold");
    }
    if (config.min_corroborating_signals < 2) {
        return fail_result("min-signals-below-2");
    }
    if (source_nodes.empty()) return fail_result("empty-source");
    if (target_nodes.empty()) return fail_result("empty-target");

    const uint32_t lex_thr =
        static_cast<uint32_t>(std::llround(config.lexical_min * 1000.0));
    const uint32_t graph_thr =
        static_cast<uint32_t>(std::llround(config.graph_jaccard_min * 1000.0));

    std::map<std::string, const ConceptNode*> union_nodes;
    std::vector<PreparedNode> source;
    std::vector<PreparedNode> target;
    std::string err;
    if (!prepare_corpus(source_nodes, target_nodes, union_nodes, source, target, err)) {
        return fail_result(err);
    }

    MiningResult result;
    result.status = "OK";
    result.promoted = 0;

    for (const auto& a : source) {
        for (const auto& b : target) {
            if (a.node->repo_uid == b.node->repo_uid) {
                ++result.same_repo_pairs_skipped;
                continue;
            }
            ++result.pairs_evaluated;
            PairSignals ps = evaluate_pair(a, b, lex_thr, graph_thr);
            uint32_t fired = 0;
            for (const auto& s : ps.signals) {
                if (s.fired) ++fired;
            }
            if (ps.evidence_conflict) {
                ++result.suppressed_total;
                ++result.rejected_tampered;
                if (result.suppressed.size() < config.max_suppressed_details) {
                    SuppressedCandidate sc;
                    sc.source_id = a.node->id;
                    sc.target_id = b.node->id;
                    sc.corroborating_signals = fired;
                    sc.signals = std::move(ps.signals);
                    sc.reason = "NODATA:evidence-tamper";
                    result.suppressed.push_back(std::move(sc));
                }
                continue;
            }
            if (fired >= config.min_corroborating_signals) {
                ConceptCandidate c;
                c.source_id = a.node->id;
                c.target_id = b.node->id;
                c.source_repo = a.node->repo_uid;
                c.target_repo = b.node->repo_uid;
                c.corroborating_signals = fired;
                c.score_ppm = weighted_score_ppm(ps.signals);
                c.score = static_cast<double>(c.score_ppm) / 1000000.0;
                c.rationale = build_rationale(ps.signals);
                c.state = PromotionState::Proposed;
                c.signals = std::move(ps.signals);
                c.evidence_sha256 = candidate_digest(c);
                result.candidates.push_back(std::move(c));
            } else if (fired >= 1) {
                ++result.suppressed_total;
                if (result.suppressed.size() < config.max_suppressed_details) {
                    SuppressedCandidate sc;
                    sc.source_id = a.node->id;
                    sc.target_id = b.node->id;
                    sc.corroborating_signals = fired;
                    sc.signals = std::move(ps.signals);
                    sc.reason = "NODATA:insufficient-corroboration";
                    result.suppressed.push_back(std::move(sc));
                }
            }
        }
    }

    std::sort(result.candidates.begin(), result.candidates.end(),
              [](const ConceptCandidate& x, const ConceptCandidate& y) {
                  if (x.score_ppm != y.score_ppm) return x.score_ppm > y.score_ppm;
                  if (x.source_id != y.source_id) return x.source_id < y.source_id;
                  if (x.target_id != y.target_id) return x.target_id < y.target_id;
                  if (x.source_repo != y.source_repo) return x.source_repo < y.source_repo;
                  return x.target_repo < y.target_repo;
              });
    std::sort(result.suppressed.begin(), result.suppressed.end(),
              [](const SuppressedCandidate& x, const SuppressedCandidate& y) {
                  if (x.source_id != y.source_id) return x.source_id < y.source_id;
                  if (x.target_id != y.target_id) return x.target_id < y.target_id;
                  return x.reason < y.reason;
              });
    result.proposed = result.candidates.size();
    result.promoted = 0;
    result.digest = result_digest(result);
    return result;
}

PromotionAudit promotion_audit(const MiningResult& result) {
    PromotionAudit audit;
    audit.status = result.status;
    audit.proposed = result.proposed;
    audit.promoted = result.promoted;
    audit.suppressed = result.suppressed_total;
    if (!result.ok()) {
        audit.verdict = "NODATA:result-not-ok";
    } else if (result.promoted != 0) {
        audit.verdict = "RED:miner-auto-promoted";
    } else {
        audit.verdict = "PASS:proposal-only";
    }
    audit.row = "status=" + audit.status + ";proposed=" + std::to_string(audit.proposed) +
                ";promoted=" + std::to_string(audit.promoted) + ";suppressed=" +
                std::to_string(audit.suppressed) + ";verdict=" + audit.verdict;
    return audit;
}

} // namespace cyber::kg
