// Plan 19 §12 / Plan 20 §2.9-§3 measurement surface: cross-repository
// precision over a hand-labelled edge set, promotion/triage counts and a
// dry-run replay.  Read-only: consumes snapshots, never mutates them.

#include "cyber/workspace_eval.hpp"

#include "cyber/core.hpp"
#include "cyber/statistics.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace cyber::workspace_eval {

namespace {

constexpr double kNaN = std::numeric_limits<double>::quiet_NaN();

std::string fixed6(double value) {
    char buf[64];
    std::snprintf(buf, sizeof buf, "%.6f", value);
    return buf;
}

std::string u64s(uint64_t value) { return std::to_string(value); }

bool has_control(std::string_view text) {
    for (const char c : text) {
        if (c == '\t' || c == '\n' || c == '\r') return true;
    }
    return false;
}

using Pair = std::pair<std::string, std::string>;

bool less_label(const LabelledEdge& a, const LabelledEdge& b) {
    return std::tie(a.from_uid, a.to_uid, a.accepted, a.basis) <
           std::tie(b.from_uid, b.to_uid, b.accepted, b.basis);
}

std::string labelled_digest(const std::vector<LabelledEdge>& sorted) {
    std::string text = "WEVAL-LABELS1\n";
    for (const auto& e : sorted) {
        text += e.from_uid;
        text += '\t';
        text += e.to_uid;
        text += '\t';
        text += e.accepted ? "1" : "0";
        text += '\t';
        text += e.basis;
        text += '\n';
    }
    return cyber::core::sha256_hex(text);
}

std::string proposed_digest(const std::map<Pair, std::string>& sorted) {
    std::string text = "WEVAL-PROPOSED1\n";
    for (const auto& [pair, basis] : sorted) {
        text += pair.first;
        text += '\t';
        text += pair.second;
        text += '\t';
        text += basis;
        text += '\n';
    }
    return cyber::core::sha256_hex(text);
}

std::string canonical_row(const EvalReceipt& r) {
    std::string s;
    s += "label=" + r.label;
    s += ";labelled=" + u64s(r.labelled);
    s += ";positives=" + u64s(r.positives);
    s += ";proposed=" + u64s(r.proposed);
    s += ";tp=" + u64s(r.true_positives);
    s += ";fp=" + u64s(r.false_positives);
    s += ";fn=" + u64s(r.false_negatives);
    s += ";unlabelled=" + u64s(r.unlabelled);
    s += ";precision=" + fixed6(r.precision);
    s += ";recall=" + fixed6(r.recall);
    s += ";recall_state=" + r.recall_state;
    s += ";cp95_lower=" + fixed6(r.cp95_lower);
    s += ";floor=" + fixed6(r.precision_floor);
    s += ";triage_proposed=" + u64s(r.triage.proposed);
    s += ";triage_promoted=" + u64s(r.triage.promoted);
    s += ";triage_suppressed=" + u64s(r.triage.suppressed);
    s += ";triage_unreceipted=" + u64s(r.triage.unreceipted);
    s += ";triage_state=" + r.triage_state;
    s += ";status=" + r.status;
    s += ";verdict=" + r.verdict;
    return s;
}

/* Seal a receipt: canonical row then SHA over row + sorted input digests. */
void seal(EvalReceipt& r) {
    r.row = canonical_row(r);
    r.receipt_sha256 = cyber::core::sha256_hex(canonical_receipt_input(r));
}

} // namespace

double cp95_lower(uint64_t successes, uint64_t trials) {
    if (trials == 0 || successes > trials) return kNaN;
    /* The one-sided 95 % Clopper-Pearson lower bound equals the lower limit
     * of the two-sided 90 % exact interval: Beta^-1(0.05; k, n-k+1).  Reuse
     * the shared statistics primitive instead of a second implementation. */
    const cyber::stats::Interval interval =
        cyber::stats::clopper_pearson(successes, trials, 0.90);
    return interval.valid ? interval.lo : kNaN;
}

std::string triage_state(const TriageCounts& counts) {
    if (counts.promoted + counts.suppressed != counts.proposed) {
        return "RED:triage-count-mismatch";
    }
    if (counts.unreceipted != 0) return "RED:unreceipted-promotion";
    if (counts.proposed == 0) return "OK:no-proposals";
    if (counts.promoted == 0) return "OK:zero-promoted-baseline";
    return "OK:triage";
}

bool parse_labelled_tsv(std::string_view text,
                        std::vector<LabelledEdge>& out,
                        std::string* error) {
    std::vector<LabelledEdge> parsed;
    std::set<Pair> seen;
    std::size_t line_no = 0;
    std::size_t pos = 0;
    while (pos < text.size()) {
        const std::size_t end = text.find('\n', pos);
        std::string_view line =
            text.substr(pos, end == std::string_view::npos ? std::string_view::npos : end - pos);
        pos = (end == std::string_view::npos) ? text.size() : end + 1;
        ++line_no;
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        if (line.empty() || line.front() == '#') continue;

        std::vector<std::string_view> fields;
        std::size_t start = 0;
        while (true) {
            const std::size_t tab = line.find('\t', start);
            fields.push_back(line.substr(
                start, tab == std::string_view::npos ? std::string_view::npos : tab - start));
            if (tab == std::string_view::npos) break;
            start = tab + 1;
        }
        const auto fail = [error](std::string err) {
            if (error != nullptr) *error = std::move(err);
            return false;
        };
        if (fields.size() < 3 || fields.size() > 4) {
            return fail("NODATA:malformed-labelled-edge:line:" + std::to_string(line_no));
        }
        if (fields[0].empty() || fields[1].empty()) {
            return fail("NODATA:malformed-labelled-edge:line:" + std::to_string(line_no));
        }
        if (has_control(fields[0]) || has_control(fields[1]) ||
            (fields.size() == 4 && has_control(fields[3]))) {
            return fail("NODATA:malformed-labelled-edge:line:" + std::to_string(line_no));
        }
        bool accepted = false;
        if (fields[2] == "1") {
            accepted = true;
        } else if (fields[2] != "0") {
            return fail("NODATA:malformed-labelled-edge:line:" + std::to_string(line_no));
        }
        LabelledEdge edge;
        edge.from_uid = std::string(fields[0]);
        edge.to_uid = std::string(fields[1]);
        edge.accepted = accepted;
        if (fields.size() == 4) edge.basis = std::string(fields[3]);
        if (!seen.insert({edge.from_uid, edge.to_uid}).second) {
            return fail("RED:duplicate-labelled-edge:" + edge.from_uid + ":" + edge.to_uid);
        }
        parsed.push_back(std::move(edge));
    }
    out = std::move(parsed);
    return true;
}

EvalReceipt evaluate_edges(const std::vector<LabelledEdge>& labelled,
                           const std::vector<ProposedEdge>& proposed,
                           EvalConfig config) {
    EvalReceipt r;
    r.label = config.label;
    r.precision_floor = config.precision_floor;
    r.triage = config.triage;
    r.triage_state = triage_state(config.triage);
    r.precision = kNaN;
    r.recall = kNaN;
    r.cp95_lower = kNaN;
    r.recall_state = "NODATA:not-scored";

    /* Canonical order first: every later decision (which error wins, every
     * digest) must not depend on the caller's order. */
    std::vector<LabelledEdge> labels = labelled;
    std::sort(labels.begin(), labels.end(), less_label);
    r.labelled = labels.size();
    r.labelled_sha256 = labelled_digest(labels);

    /* Proposals are a set of edges: duplicates collapse, and the surviving
     * basis is the smallest non-empty one (order-independent). */
    std::map<Pair, std::string> prop;
    for (const auto& p : proposed) {
        std::string& slot = prop[{p.from_uid, p.to_uid}];
        if (slot.empty() || (!p.basis.empty() && p.basis < slot)) slot = p.basis;
    }
    r.proposed = prop.size();
    r.proposed_sha256 = proposed_digest(prop);

    const auto finish = [&r]() {
        seal(r);
        return r;
    };

    /* Malformed labels: empty endpoint or a control character that would
     * break the canonical line framing. */
    for (const auto& e : labels) {
        if (e.from_uid.empty() || e.to_uid.empty() || has_control(e.from_uid) ||
            has_control(e.to_uid) || has_control(e.basis)) {
            r.status = "NODATA:malformed-labelled-edge";
            r.verdict = r.status;
            return finish();
        }
    }
    /* Duplicate labels are contradictory ground truth: one edge cannot be
     * both accepted and rejected, and a repeated row would double count. */
    for (std::size_t i = 1; i < labels.size(); ++i) {
        if (labels[i].from_uid == labels[i - 1].from_uid &&
            labels[i].to_uid == labels[i - 1].to_uid) {
            r.status = "RED:duplicate-labelled-edge:" + labels[i].from_uid + ":" +
                       labels[i].to_uid;
            r.verdict = r.status;
            return finish();
        }
    }
    for (const auto& [pair, basis] : prop) {
        if (pair.first.empty() || pair.second.empty() || has_control(pair.first) ||
            has_control(pair.second) || has_control(basis)) {
            r.status = "NODATA:malformed-proposed-edge";
            r.verdict = r.status;
            return finish();
        }
    }
    if (labels.empty()) {
        r.status = "NODATA:no-labelled-edge-set";
        r.verdict = r.status;
        return finish();
    }

    std::map<Pair, bool> truth;
    for (const auto& e : labels) {
        truth[{e.from_uid, e.to_uid}] = e.accepted;
        if (e.accepted) ++r.positives;
    }

    for (const auto& [pair, basis] : prop) {
        const auto it = truth.find(pair);
        if (it == truth.end()) {
            ++r.unlabelled;
            ++r.false_positives;
        } else if (it->second) {
            ++r.true_positives;
        } else {
            ++r.false_positives;
        }
    }
    for (const auto& [pair, accepted] : truth) {
        if (accepted && prop.find(pair) == prop.end()) ++r.false_negatives;
    }

    if (r.proposed != 0) {
        r.precision = static_cast<double>(r.true_positives) /
                      static_cast<double>(r.proposed);
        r.cp95_lower = cp95_lower(r.true_positives, r.proposed);
    }
    if (r.positives != 0) {
        r.recall = static_cast<double>(r.true_positives) /
                   static_cast<double>(r.positives);
        r.recall_state = "MEASURED:recall";
    } else {
        r.recall_state = "NODATA:no-positive-labels";
    }

    if (!(config.precision_floor > 0.0 && config.precision_floor < 1.0)) {
        r.status = "NODATA:invalid-precision-floor";
        r.verdict = r.status;
    } else if (r.proposed == 0) {
        r.status = "NODATA:no-proposed-edges";
        r.verdict = r.status;
    } else if (r.cp95_lower >= config.precision_floor) {
        r.status = "OK";
        r.verdict = "PASS:cross-repo-precision";
    } else {
        r.status = "RED:cross-repo-precision-below-floor";
        r.verdict = r.status;
    }
    return finish();
}

std::vector<ProposedEdge> proposed_edges_from_proposals(
    const std::vector<cyber::kg::Proposal>& proposals) {
    std::set<Pair> pairs;
    for (const auto& p : proposals) {
        for (const auto& candidate : p.candidate_uids) pairs.emplace(p.ref.from_uid, candidate);
    }
    std::vector<ProposedEdge> out;
    out.reserve(pairs.size());
    for (const auto& pair : pairs) out.push_back({pair.first, pair.second, "proposal"});
    return out;
}

std::vector<ProposedEdge> promoted_edges_from_audit(
    const std::vector<cyber::kg::PromotionAuditRow>& promotions) {
    std::vector<ProposedEdge> out;
    out.reserve(promotions.size());
    for (const auto& row : promotions) out.push_back({row.from_uid, row.to_uid, row.basis});
    return out;
}

TriageCounts snapshot_triage(
    const std::vector<cyber::kg::Proposal>& proposals,
    const std::vector<cyber::kg::PromotionAuditRow>& promotions,
    std::vector<ProposedEdge>* proposed_out) {
    std::set<Pair> open;
    for (const auto& p : proposals) {
        for (const auto& candidate : p.candidate_uids) open.emplace(p.ref.from_uid, candidate);
    }
    std::set<Pair> promoted;
    for (const auto& row : promotions) promoted.emplace(row.from_uid, row.to_uid);

    TriageCounts counts;
    counts.proposed = open.size();
    for (const auto& pair : promoted) {
        if (open.count(pair) != 0) {
            ++counts.promoted;
        } else {
            ++counts.unreceipted;
        }
    }
    counts.suppressed = counts.proposed - counts.promoted;

    if (proposed_out != nullptr) {
        proposed_out->clear();
        proposed_out->reserve(open.size());
        for (const auto& pair : open) proposed_out->push_back({pair.first, pair.second, "proposal"});
    }
    return counts;
}

TriageCounts triage_from_audit(const cyber::kg::PromotionAudit& audit) {
    TriageCounts counts;
    /* The miner's `proposed` counts emitted candidates and `suppressed` the
     * rejected pairs; both entered triage, so the queue is their sum.  A
     * queue entry is `suppressed` exactly when it was not promoted. */
    counts.proposed = audit.proposed + audit.suppressed;
    counts.promoted = audit.promoted;
    counts.suppressed = counts.proposed - counts.promoted;
    counts.unreceipted = audit.promoted; /* a miner promotion has no receipt */
    return counts;
}

EvalReceipt evaluate_workspace_snapshot(
    const std::vector<cyber::kg::Proposal>& proposals,
    const std::vector<cyber::kg::PromotionAuditRow>& promotions,
    const std::vector<LabelledEdge>& labelled,
    EvalConfig config) {
    config.triage = snapshot_triage(proposals, promotions);
    /* The precision certificate covers the promoted edges - the claims the
     * ledger actually committed - not the open proposal queue. */
    return evaluate_edges(labelled, promoted_edges_from_audit(promotions), config);
}

ReplayReceipt dry_run_replay(const std::vector<LabelledEdge>& labelled,
                             const std::vector<ProposedEdge>& proposed,
                             EvalConfig config) {
    ReplayReceipt out;
    out.first = evaluate_edges(labelled, proposed, config);

    std::vector<LabelledEdge> reversed_labels = labelled;
    std::reverse(reversed_labels.begin(), reversed_labels.end());
    std::vector<ProposedEdge> reversed_proposed = proposed;
    std::reverse(reversed_proposed.begin(), reversed_proposed.end());
    out.replay = evaluate_edges(reversed_labels, reversed_proposed, config);

    out.first_sha256 = out.first.receipt_sha256;
    out.replay_sha256 = out.replay.receipt_sha256;
    out.status = (out.first_sha256 == out.replay_sha256) ? "OK"
                                                         : "RED:replay-digest-mismatch";
    return out;
}

std::string canonical_receipt_input(const EvalReceipt& receipt) {
    std::string text = "WEVAL1\n";
    text += receipt.row;
    text += "\nlabelled_sha256=";
    text += receipt.labelled_sha256;
    text += "\nproposed_sha256=";
    text += receipt.proposed_sha256;
    text += '\n';
    return text;
}

bool verify_receipt(const EvalReceipt& receipt) {
    if (receipt.row.empty() || receipt.receipt_sha256.size() != 64) return false;
    for (const char c : receipt.receipt_sha256) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    if (receipt.labelled_sha256.size() != 64 || receipt.proposed_sha256.size() != 64) {
        return false;
    }
    if (canonical_row(receipt) != receipt.row) return false;
    /* Internal arithmetic invariants, checked independently of the SHA. */
    if (receipt.status == "OK" &&
        receipt.true_positives + receipt.false_positives != receipt.proposed) {
        return false;
    }
    if (receipt.triage.promoted + receipt.triage.suppressed != receipt.triage.proposed) {
        return false;
    }
    if (receipt.positives > receipt.labelled) return false;
    return cyber::core::sha256_hex(canonical_receipt_input(receipt)) ==
           receipt.receipt_sha256;
}

} // namespace cyber::workspace_eval
