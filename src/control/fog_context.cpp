#include "cyber/fog_context.hpp"

#include "cyber/core.hpp"
#include "cyber/frontier_sinkhorn_conformal.hpp"
#include "cyber/macro_graph.hpp"
#include "cyber/sheaf_efe_forager.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <limits>
#include <map>
#include <numeric>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace cyber::context {

namespace {

/* ============================================================================
 * Token estimator primitives (see the header contract).
 * ========================================================================== */

constexpr uint64_t kUnitsPerToken = 16;

struct Decoded {
    uint32_t cp  = 0;
    std::size_t len = 1;
};

/* Strict-enough UTF-8 decode: rejects bad lead bytes, truncated sequences,
 * bad continuations, overlong forms, surrogates and out-of-range codepoints.
 * An invalid byte is reported as {0, 1} and costs one byte. */
Decoded decode_utf8(std::string_view s, std::size_t i) {
    const auto b = static_cast<unsigned char>(s[i]);
    if (b < 0x80) return Decoded{b, 1};

    std::size_t len = 0;
    uint32_t    cp  = 0;
    if ((b & 0xE0) == 0xC0) {
        len = 2;
        cp  = b & 0x1F;
    } else if ((b & 0xF0) == 0xE0) {
        len = 3;
        cp  = b & 0x0F;
    } else if ((b & 0xF8) == 0xF0) {
        len = 4;
        cp  = b & 0x07;
    } else {
        return Decoded{0, 1};
    }
    if (i + len > s.size()) return Decoded{0, 1};
    for (std::size_t k = 1; k < len; ++k) {
        const auto c = static_cast<unsigned char>(s[i + k]);
        if ((c & 0xC0) != 0x80) return Decoded{0, 1};
        cp = (cp << 6) | (c & 0x3F);
    }
    if ((len == 2 && cp < 0x80) || (len == 3 && cp < 0x800) ||
        (len == 4 && cp < 0x10000)) {
        return Decoded{0, 1}; // overlong
    }
    if (cp >= 0xD800 && cp <= 0xDFFF) return Decoded{0, 1}; // surrogate
    if (cp > 0x10FFFF) return Decoded{0, 1};
    return Decoded{cp, len};
}

uint64_t ascii_units(unsigned char b) {
    if (b == ' ') return 4; // 4 spaces per token: BPE merges indentation runs
    if (b == '\t') return 6;
    if (b == '\n' || b == '\r') return 8;
    if (b < 0x20 || b == 0x7F) return 8;
    if ((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')) return 4;
    if (b >= '0' && b <= '9') return 5;
    if (b == '_') return 6;
    return 16; // one token per punctuation byte (code tokenizers split operators) ("::", "->", "()")
}

uint64_t codepoint_units(uint32_t cp, std::size_t len) {
    if (cp >= 0x0300 && cp <= 0x036F) return 4; // combining marks
    if (len == 2) return 8;
    if (len == 3) {
        if ((cp >= 0x2E80 && cp <= 0x9FFF) || (cp >= 0xAC00 && cp <= 0xD7AF) ||
            (cp >= 0xF900 && cp <= 0xFAFF)) {
            return 14; // CJK, Hangul, compatibility ideographs
        }
        return 10;
    }
    if (len == 4) return 24;
    return 8;
}

enum class CharClass { Letter, Digit, Space, Other };

CharClass classify(uint32_t cp) {
    if (cp == ' ' || cp == '\t' || cp == '\n' || cp == '\r' || cp == '\v' ||
        cp == '\f') {
        return CharClass::Space;
    }
    if ((cp >= 'A' && cp <= 'Z') || (cp >= 'a' && cp <= 'z')) {
        return CharClass::Letter;
    }
    if (cp >= '0' && cp <= '9') return CharClass::Digit;
    return CharClass::Other;
}

/* ============================================================================
 * Selection primitives.
 * ========================================================================== */

double jaccard(const std::vector<std::string>& a, const std::vector<std::string>& b) {
    if (a.empty() || b.empty()) return 0.0; // no evidence of redundancy
    std::unordered_set<std::string> sa(a.begin(), a.end());
    std::unordered_set<std::string> sb(b.begin(), b.end());
    std::size_t inter = 0;
    for (const auto& t : sa) {
        if (sb.count(t) != 0) ++inter;
    }
    const std::size_t uni = sa.size() + sb.size() - inter;
    return uni == 0 ? 0.0 : static_cast<double>(inter) / static_cast<double>(uni);
}

double recency_factor(const ContextItem& item, const SelectionOptions& options) {
    if (options.now_ns == 0 || options.recency_half_life_ns == 0) return 0.0;
    const uint64_t age = options.now_ns > item.last_seen_ns
                             ? options.now_ns - item.last_seen_ns
                             : 0;
    return std::pow(0.5, static_cast<double>(age) /
                             static_cast<double>(options.recency_half_life_ns));
}

/* Shortest hop distance (both edge directions) from the goal anchor, bounded
 * by max_hops. Reachability weight is 1/(1+hops); unreachable anchors get 0. */
std::map<std::string, uint32_t> anchor_hops(const cyber::arch::MacroArchGraph& mag,
                                           const std::string& root,
                                           uint32_t max_hops) {
    std::map<std::string, uint32_t> hop;
    if (root.empty()) return hop;
    hop.emplace(root, 0);
    std::vector<std::string> frontier{root};
    for (uint32_t h = 1; h <= max_hops && !frontier.empty(); ++h) {
        std::vector<std::string> next;
        for (const std::string& u : frontier) {
            for (bool outgoing : {true, false}) {
                for (const cyber::arch::Edge* e : mag.edges_of(u, outgoing)) {
                    const std::string& v = outgoing ? e->to : e->from;
                    if (hop.emplace(v, h).second) next.push_back(v);
                }
            }
        }
        frontier = std::move(next);
    }
    return hop;
}

std::string sanitize_one_line(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    for (char c : in) {
        out.push_back((c == '\n' || c == '\r' || c == '\t') ? ' ' : c);
    }
    return out;
}

std::string truncate_utf8(std::string s, std::size_t max_bytes) {
    if (s.size() <= max_bytes) return s;
    std::size_t cut = max_bytes;
    while (cut > 0 && (static_cast<unsigned char>(s[cut]) & 0xC0) == 0x80) --cut;
    s.resize(cut);
    return s;
}

Summary summarize_item(const ContextItem& item, std::size_t max_bytes) {
    Summary s;
    s.id = item.id;
    s.anchor = !item.anchor.empty() ? item.anchor
               : (!item.source.empty() ? item.source : "id:" + item.id);
    const std::string base =
        sanitize_one_line(item.digest.empty() ? std::string_view{item.id}
                                             : std::string_view{item.digest});
    const std::string suffix = " [" + s.anchor + "]";
    const std::size_t room =
        max_bytes > suffix.size() + 1 ? max_bytes - suffix.size() : 8;
    s.digest = sanitize_one_line(truncate_utf8(base, room) + suffix);
    s.tokens = estimate_tokens(s.digest);
    if (s.tokens == 0) s.tokens = 1; // a non-empty digest is at least one token
    return s;
}

bool better_pinned(const ContextItem& a, const ContextItem& b, uint64_t budget,
                   const Weights& weights) {
    const double sa = item_score(a, budget, weights);
    const double sb = item_score(b, budget, weights);
    if (sa != sb) return sa > sb;
    return a.id < b.id;
}

} // namespace

/* ============================================================================
 * Token estimator
 * ========================================================================== */

uint64_t estimate_tokens(std::string_view text) noexcept {
    uint64_t units = 0;
    std::size_t i = 0;
    while (i < text.size()) {
        const auto b = static_cast<unsigned char>(text[i]);
        if (b < 0x80) {
            units += ascii_units(b);
            ++i;
            continue;
        }
        const Decoded d = decode_utf8(text, i);
        if (d.len == 1 && d.cp == 0) { // invalid byte
            units += 8;
            ++i;
        } else {
            units += codepoint_units(d.cp, d.len);
            i += d.len;
        }
    }
    if (units == 0) return 0;
    return (units + kUnitsPerToken - 1) / kUnitsPerToken;
}

uint64_t reference_token_count(std::string_view text) noexcept {
    uint64_t count = 0;
    std::size_t i = 0;
    while (i < text.size()) {
        const Decoded first = decode_utf8(text, i);
        const uint32_t first_cp =
            (first.len == 1 && first.cp == 0 && static_cast<unsigned char>(text[i]) >= 0x80)
                ? 0xFFFD
                : first.cp;
        const CharClass cls = classify(first_cp);

        std::size_t j = i;
        std::size_t cps = 0;
        std::size_t bytes = 0;
        while (j < text.size()) {
            const Decoded d = decode_utf8(text, j);
            const uint32_t cp =
                (d.len == 1 && d.cp == 0 && static_cast<unsigned char>(text[j]) >= 0x80)
                    ? 0xFFFD
                    : d.cp;
            if (classify(cp) != cls) break;
            j += d.len;
            bytes += d.len;
            ++cps;
        }
        switch (cls) {
            case CharClass::Letter: count += std::max<std::size_t>(1, (bytes + 3) / 4); break;
            case CharClass::Digit:  count += std::max<std::size_t>(1, (bytes + 2) / 3); break;
            case CharClass::Space:  count += std::max<std::size_t>(1, (bytes + 3) / 4); break;
            case CharClass::Other:  count += std::max<std::size_t>(1, (cps + 1) / 2); break;
        }
        i = j;
    }
    return count;
}

/* ============================================================================
 * Scoring and selection
 * ========================================================================== */

double item_score(const ContextItem& item, uint64_t token_budget, const Weights& weights) {
    const double utility = item.info_gain * weights.info_gain +
                           item.ppr * weights.ppr +
                           item.uncertainty * weights.uncertainty;
    double token_cost = 0.0;
    if (token_budget == 0) {
        token_cost = item.tokens == 0 ? 0.0 : 1.0;
    } else {
        token_cost = static_cast<double>(item.tokens) / static_cast<double>(token_budget);
    }
    return utility - weights.tokens * token_cost - weights.risk * item.risk;
}

Selection select_working_set(std::vector<ContextItem> items, uint64_t token_budget,
                             const Weights& weights,
                             const SelectionOptions& options) {
    Selection selection;

    if (items.empty()) {
        selection.nodata_reason = "NODATA:no-context-items";
        return selection;
    }

    std::vector<std::size_t> pinned;
    std::vector<std::size_t> rest;
    uint64_t pinned_tokens = 0;
    for (std::size_t i = 0; i < items.size(); ++i) {
        if (items[i].pinned) {
            pinned.push_back(i);
            pinned_tokens += items[i].tokens;
        } else {
            rest.push_back(i);
        }
    }

    // Pinned invariants are never evicted. If they alone exceed the budget we
    // return only pinned and say so -- never a silent drop.
    if (pinned_tokens > token_budget) {
        std::sort(pinned.begin(), pinned.end(), [&](std::size_t a, std::size_t b) {
            return better_pinned(items[a], items[b], token_budget, weights);
        });
        for (std::size_t idx : pinned) {
            selection.ids.push_back(items[idx].id);
            selection.tokens_kept += items[idx].tokens;
            selection.score += item_score(items[idx], token_budget, weights);
        }
        selection.tokens_used = selection.tokens_kept;
        selection.kept = static_cast<uint32_t>(pinned.size());
        selection.pinned_preserved = selection.kept;
        selection.over_budget = true;
        selection.nodata_reason = "NODATA:budget-too-small-for-pinned";
        return selection;
    }

    if (token_budget == 0 && pinned.empty()) {
        selection.nodata_reason = "NODATA:zero-budget";
        return selection;
    }

    // Reserve the pinned set first (score desc, id asc), then fill the rest.
    std::sort(pinned.begin(), pinned.end(), [&](std::size_t a, std::size_t b) {
        return better_pinned(items[a], items[b], token_budget, weights);
    });
    std::map<std::string, uint32_t> source_count;
    std::map<std::string, uint64_t> source_tokens;
    for (std::size_t idx : pinned) {
        selection.ids.push_back(items[idx].id);
        selection.tokens_kept += items[idx].tokens;
        selection.score += item_score(items[idx], token_budget, weights);
        if (!items[idx].source.empty()) {
            ++source_count[items[idx].source];
            source_tokens[items[idx].source] += items[idx].tokens;
        }
    }
    uint64_t remaining = token_budget - pinned_tokens;

    uint64_t per_source_cap = options.per_source_token_cap;
    if (per_source_cap == 0 && token_budget > 0) per_source_cap = token_budget / 2;

    std::map<std::string, uint32_t> hops;
    if (options.mag != nullptr) {
        hops = anchor_hops(*options.mag, options.goal_anchor, options.max_anchor_hops);
    }

    // Exact deterministic greedy scan. O(items * kept) with incremental
    // similarity, which is cheap here (the Conductor caps context items) and
    // removes the stale-upper-bound tie ambiguity of a lazy heap.
    std::vector<double> base_static(items.size(), 0.0);
    std::vector<double> similarity(items.size(), 0.0);
    std::vector<char>   alive(items.size(), 0);
    for (std::size_t idx : rest) {
        alive[idx] = 1;
        double base = item_score(items[idx], token_budget, weights);
        base += weights.recency * recency_factor(items[idx], options);
        if (!hops.empty() && !items[idx].anchor.empty()) {
            const auto it = hops.find(items[idx].anchor);
            if (it != hops.end()) {
                base += weights.anchor * (1.0 / (1.0 + static_cast<double>(it->second)));
            }
        }
        base_static[idx] = base;
        for (std::size_t p : pinned) {
            similarity[idx] = std::max(similarity[idx], jaccard(items[idx].tags, items[p].tags));
        }
    }

    std::size_t remaining_items = rest.size();
    while (remaining_items > 0) {
        bool        have       = false;
        double      best_score = 0.0;
        std::size_t best_idx   = items.size();
        for (std::size_t idx : rest) {
            if (alive[idx] == 0) continue;
            double effective = base_static[idx] - weights.redundancy * similarity[idx];
            if (!items[idx].source.empty()) {
                effective -= weights.diversity *
                             static_cast<double>(source_count[items[idx].source]);
            }
            if (!have || effective > best_score ||
                (effective == best_score && items[idx].id < items[best_idx].id)) {
                have       = true;
                best_score = effective;
                best_idx   = idx;
            }
        }
        alive[best_idx] = 0;
        --remaining_items;

        const ContextItem& item = items[best_idx];
        const bool fits = item.tokens <= remaining;
        const bool source_ok =
            item.source.empty() || per_source_cap == 0 ||
            source_tokens[item.source] + item.tokens <= per_source_cap;

        if (fits && source_ok) {
            selection.ids.push_back(item.id);
            selection.tokens_kept += item.tokens;
            remaining -= item.tokens;
            selection.score += best_score;
            if (!item.source.empty()) {
                ++source_count[item.source];
                source_tokens[item.source] += item.tokens;
            }
            for (std::size_t idx : rest) {
                if (alive[idx] != 0) {
                    similarity[idx] =
                        std::max(similarity[idx], jaccard(item.tags, items[idx].tags));
                }
            }
            continue;
        }

        // Over budget (or source-capped): compress to a one-line digest with a
        // provenance anchor rather than dropping outright -- if it can fit at
        // all and the digest fits the remaining budget.
        if (options.summarize_over_budget && item.tokens <= token_budget) {
            Summary summary = summarize_item(item, options.summary_max_bytes);
            if (summary.tokens <= remaining) {
                remaining -= summary.tokens;
                selection.tokens_summarized += summary.tokens;
                selection.summarized.push_back(std::move(summary));
                continue;
            }
        }
        selection.dropped.push_back(item.id);
    }

    selection.tokens_used = selection.tokens_kept + selection.tokens_summarized;
    selection.kept = static_cast<uint32_t>(selection.ids.size());
    selection.summarized_count = static_cast<uint32_t>(selection.summarized.size());
    selection.dropped_count = static_cast<uint32_t>(selection.dropped.size());
    selection.pinned_preserved = static_cast<uint32_t>(pinned.size());
    selection.truncated = selection.summarized_count > 0 || selection.dropped_count > 0;
    return selection;
}

void apply_ttl(std::vector<ContextItem>& items, uint64_t now_ns, uint64_t ttl_ns,
               double decay) {
    const double d = std::clamp(decay, 0.0, 1.0);

    auto it = std::remove_if(items.begin(), items.end(), [&](const ContextItem& item) {
        const uint64_t age = now_ns > item.last_seen_ns ? now_ns - item.last_seen_ns : 0;
        return age > ttl_ns; // ttl_ns == 0 therefore drops every aged item
    });
    items.erase(it, items.end());

    for (auto& item : items) {
        const uint64_t age = now_ns > item.last_seen_ns ? now_ns - item.last_seen_ns : 0;
        if (age == 0 || ttl_ns == 0) continue; // age 0 is fresh; ttl 0 keeps only age 0
        const double fraction =
            static_cast<double>(age) / static_cast<double>(ttl_ns);
        const double factor = std::pow(d, fraction);
        item.uncertainty *= factor;
        item.info_gain   *= factor;
    }
}

std::string serialize_selection(const Selection& selection) {
    std::vector<std::string> ids = selection.ids;
    std::sort(ids.begin(), ids.end());
    std::vector<Summary> summaries = selection.summarized;
    std::sort(summaries.begin(), summaries.end(),
              [](const Summary& a, const Summary& b) { return a.id < b.id; });
    std::vector<std::string> dropped = selection.dropped;
    std::sort(dropped.begin(), dropped.end());

    std::ostringstream out;
    out << "FCE-SELECTION v1\n";
    out << "tokens_used=" << selection.tokens_used << "\n";
    out << "tokens_kept=" << selection.tokens_kept << "\n";
    out << "tokens_summarized=" << selection.tokens_summarized << "\n";
    out << "kept=" << selection.kept << "\n";
    out << "summarized=" << selection.summarized_count << "\n";
    out << "dropped=" << selection.dropped_count << "\n";
    out << "pinned=" << selection.pinned_preserved << "\n";
    out << std::fixed << std::setprecision(6);
    out << "score=" << selection.score << "\n";
    out << "truncated=" << (selection.truncated ? 1 : 0) << "\n";
    out << "over_budget=" << (selection.over_budget ? 1 : 0) << "\n";
    out << "nodata=" << (selection.nodata_reason.empty() ? "-" : selection.nodata_reason)
        << "\n";
    out << "items=" << ids.size() << "\n";
    for (const auto& id : ids) {
        out << "item=" << id << "\n";
    }
    for (const auto& s : summaries) {
        out << "summary=" << s.id << " " << s.tokens << " " << s.digest << "\n";
    }
    for (const auto& id : dropped) {
        out << "dropped=" << id << "\n";
    }

    /* Explicit projection-loss section: every item is represented (kept or
     * projected to a one-line summary) or listed as lost. The counts must
     * agree with the records, otherwise exact=0 -- never a silent remainder.
     * The negative control in tests disables folding: every over-budget item
     * then appears here as loss_item. */
    const std::size_t represented   = ids.size() + summaries.size();
    const std::size_t unrepresented = dropped.size();
    const bool exact = selection.kept == selection.ids.size() &&
                       selection.summarized_count == selection.summarized.size() &&
                       selection.dropped_count == selection.dropped.size() &&
                       represented + unrepresented ==
                           selection.ids.size() + selection.summarized.size() +
                               selection.dropped.size();
    out << "FCE-PROJECTION-LOSS v1\n";
    out << "represented=" << represented << "\n";
    out << "unrepresented=" << unrepresented << "\n";
    out << "accounted=" << (represented + unrepresented) << "\n";
    out << "exact=" << (exact ? 1 : 0) << "\n";
    for (const auto& s : summaries) {
        out << "loss_projection=" << s.id << " " << s.tokens << "\n";
    }
    for (const auto& id : dropped) {
        out << "loss_item=" << id << "\n";
    }
    return out.str();
}

/* ============================================================================
 * Information-gain-driven context acquisition (the forager)
 * ========================================================================== */

const char* forage_kind_name(ForageKind kind) noexcept {
    switch (kind) {
        case ForageKind::WorkspaceSymbol: return "workspace-symbol";
        case ForageKind::KgNeighbour:     return "kg-neighbour";
        case ForageKind::GitDiff:         return "git-diff";
        case ForageKind::FileExcerpt:     return "file-excerpt";
        case ForageKind::ToolOutput:      return "tool-output";
        case ForageKind::Count:           break;
    }
    return "unknown";
}

const char* forage_selector_name(ForageSelector selector) noexcept {
    switch (selector) {
        case ForageSelector::Submodular: return "submodular";
        case ForageSelector::Sinkhorn:   return "sinkhorn";
        case ForageSelector::Count:      break;
    }
    return "unknown";
}

double js_divergence_bernoulli(double p, double q) noexcept {
    /* Single authority: delegate to cyber::sheaf_efe::js_divergence_bernoulli. */
    return cyber::sheaf_efe::js_divergence_bernoulli(p, q);
}

namespace {

uint64_t units_of(std::string_view text, bool in_bytes) {
    return in_bytes ? static_cast<uint64_t>(text.size()) : estimate_tokens(text);
}

/* Largest UTF-8-safe prefix whose unit count fits max_units. Deterministic
 * binary search; never splits a multi-byte sequence. */
std::string clamp_to_units(std::string text, uint64_t max_units, bool in_bytes) {
    if (units_of(text, in_bytes) <= max_units) return text;
    std::size_t lo = 0;
    std::size_t hi = text.size();
    while (lo < hi) {
        const std::size_t mid = lo + (hi - lo + 1) / 2;
        if (units_of(std::string_view(text.data(), mid), in_bytes) <= max_units) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    while (lo > 0 && lo < text.size() &&
           (static_cast<unsigned char>(text[lo]) & 0xC0) == 0x80) {
        --lo;
    }
    text.resize(lo);
    return text;
}

/* Entropy of a uniform choice over `remaining` unresolved targets. */
double unresolved_entropy(std::size_t remaining) {
    if (remaining <= 1) return 0.0;
    return std::log2(static_cast<double>(remaining));
}

double coverage_entropy(std::size_t total, std::size_t covered) {
    const std::size_t remaining = total > covered ? total - covered : 0;
    return unresolved_entropy(total) - unresolved_entropy(remaining);
}

double objective_from_counts(std::size_t ids, std::size_t targets, std::size_t tags,
                             std::size_t total_targets, const ForageWeights& weights) {
    return weights.identifiers * static_cast<double>(ids) +
           weights.targets * coverage_entropy(total_targets, targets) +
           weights.novelty * static_cast<double>(tags);
}

struct Coverage {
    std::set<std::string> identifiers;
    std::set<std::string> targets;
    std::set<std::string> tags;
};

double objective(const Coverage& cov, std::size_t total_targets,
                 const ForageWeights& weights) {
    return objective_from_counts(cov.identifiers.size(), cov.targets.size(),
                                 cov.tags.size(), total_targets, weights);
}

struct Candidate {
    ForageSource src;
    uint64_t     cost          = 0; // content + marker + latency
    uint64_t     content_units = 0; // what the assembled excerpt may use
    uint64_t     marker_units  = 0;
    std::string  marker;
    std::set<std::string> identifiers;
    std::set<std::string> targets;
    std::set<std::string> tags;
    std::map<std::string, double> beliefs; // shared variable -> local posterior p
};

Coverage merged(Coverage cov, const Candidate& candidate) {
    cov.identifiers.insert(candidate.identifiers.begin(), candidate.identifiers.end());
    cov.targets.insert(candidate.targets.begin(), candidate.targets.end());
    cov.tags.insert(candidate.tags.begin(), candidate.tags.end());
    return cov;
}

std::string lower_ascii(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

std::string receipt_body(const ForageReceipt& receipt) {
    std::ostringstream out;
    out << "FORAGE-RECEIPT v1\n";
    out << "unit=" << receipt.unit << "\n";
    out << "budget=" << receipt.budget << "\n";
    out << std::fixed << std::setprecision(6);
    out << "total_value=" << receipt.total_value << "\n";
    out << "total_cost=" << receipt.total_cost << "\n";
    out << "fetched=" << receipt.fetched << "\n";
    out << "failed=" << receipt.failed << "\n";
    out << "nodata=" << (receipt.nodata.empty() ? "-" : receipt.nodata) << "\n";
    out << "selector=" << receipt.selector << "\n";
    out << "sinkhorn_nodata=" << (receipt.sinkhorn_nodata.empty() ? "-" : receipt.sinkhorn_nodata)
        << "\n";
    out << "sinkhorn_converged=" << (receipt.sinkhorn_converged ? 1 : 0)
        << " iterations=" << receipt.sinkhorn_iterations
        << " epsilon=" << receipt.sinkhorn_epsilon
        << " marginal_residual=" << receipt.sinkhorn_marginal_residual
        << " potential_delta=" << receipt.sinkhorn_potential_delta
        << " primal_dual_gap=" << receipt.sinkhorn_primal_dual_gap << "\n";
    for (const SinkhornFacetMass& fm : receipt.sinkhorn_facet_mass) {
        out << "sinkhorn_facet=" << fm.facet << " chunk="
            << (fm.chunk_id.empty() ? "-" : fm.chunk_id) << " mass=" << fm.mass << "\n";
    }
    for (const SinkhornChunkMass& cm : receipt.sinkhorn_chunk_mass) {
        out << "sinkhorn_chunk=" << cm.id << " mass=" << cm.mass << "\n";
    }
    if (receipt.sheaf.active || !receipt.sheaf.nodata.empty()) {
        out << "sheaf_active=" << (receipt.sheaf.active ? 1 : 0)
            << " beta=" << receipt.sheaf.beta
            << " gamma=" << receipt.sheaf.gamma
            << " raw_js=" << receipt.sheaf.raw_js
            << " raw_obstruction=" << receipt.sheaf.raw_obstruction
            << " penalty=" << receipt.sheaf.penalty
            << " overlap_pairs=" << receipt.sheaf.overlap_pairs
            << " overlap_variables=" << receipt.sheaf.overlap_variables
            << " nodata=" << (receipt.sheaf.nodata.empty() ? "-" : receipt.sheaf.nodata)
            << "\n";
        for (const SheafCycleObs& cyc : receipt.sheaf.cycles) {
            out << "sheaf_cycle=" << cyc.name
                << " signed_sum=" << cyc.signed_sum
                << " obstruction=" << cyc.obstruction << "\n";
        }
    }
    out << "persist=" << receipt.persist_status << "\n";
    out << "selected=" << receipt.selected.size() << "\n";
    for (const ForageSelected& s : receipt.selected) {
        out << "sel=" << s.id << " " << forage_kind_name(s.kind)
            << " value=" << s.value << " cost=" << s.cost << " tokens=" << s.tokens
            << " status=" << s.status << " reason=" << s.reason << "\n";
    }
    out << "rejected=" << receipt.rejected_top.size() << "\n";
    for (const ForageRejected& r : receipt.rejected_top) {
        out << "rej=" << r.id << " value=" << r.value << " cost=" << r.cost
            << " why=" << r.why << "\n";
    }
    return out.str();
}

/* Orders a chosen set by decreasing marginal value (ties: id asc), so the
 * assembled context is highest-value-first and deterministic. */
std::vector<std::size_t> order_by_gain(const std::vector<std::size_t>& chosen,
                                      const std::vector<Candidate>& candidates,
                                      std::size_t total_targets,
                                      const ForageWeights& weights) {
    std::vector<std::size_t> remaining = chosen;
    std::vector<std::size_t> out;
    Coverage cov;
    while (!remaining.empty()) {
        std::size_t best = 0;
        double best_marginal = -1.0;
        for (std::size_t k = 0; k < remaining.size(); ++k) {
            const Candidate& c = candidates[remaining[k]];
            const double marginal =
                objective(merged(cov, c), total_targets, weights) -
                objective(cov, total_targets, weights);
            const bool better =
                marginal > best_marginal + 1e-12 ||
                (std::fabs(marginal - best_marginal) <= 1e-12 &&
                 c.src.id < candidates[remaining[best]].src.id);
            if (best_marginal < 0.0 || better) {
                best_marginal = marginal;
                best = k;
            }
        }
        out.push_back(remaining[best]);
        cov = merged(cov, candidates[remaining[best]]);
        remaining.erase(remaining.begin() + static_cast<std::ptrdiff_t>(best));
    }
    return out;
}

/* Density-greedy: each step takes the fitting candidate with the largest
 * marginal value per unit cost. A documented heuristic; the exact branch below
 * is what carries an optimality property. */
std::vector<std::size_t> greedy_select(const std::vector<std::size_t>& eligible,
                                      const std::vector<Candidate>& candidates,
                                      std::size_t total_targets, uint64_t budget,
                                      const ForageWeights& weights) {
    std::vector<char> used(eligible.size(), 0);
    std::vector<std::size_t> out;
    Coverage cov;
    uint64_t spent = 0;
    while (true) {
        std::size_t best = eligible.size();
        double best_density = -1.0;
        double best_marginal = 0.0;
        for (std::size_t k = 0; k < eligible.size(); ++k) {
            if (used[k] != 0) continue;
            const Candidate& c = candidates[eligible[k]];
            if (c.cost > budget - spent) continue;
            const double marginal =
                objective(merged(cov, c), total_targets, weights) -
                objective(cov, total_targets, weights);
            if (marginal <= 1e-12) continue;
            const double density = marginal / static_cast<double>(c.cost);
            const bool better =
                best_density < 0.0 || density > best_density + 1e-12 ||
                (std::fabs(density - best_density) <= 1e-12 &&
                 (marginal > best_marginal + 1e-12 ||
                  (std::fabs(marginal - best_marginal) <= 1e-12 &&
                   c.src.id < candidates[eligible[best]].src.id)));
            if (better) {
                best_density = density;
                best_marginal = marginal;
                best = k;
            }
        }
        if (best == eligible.size()) break;
        used[best] = 1;
        spent += candidates[eligible[best]].cost;
        cov = merged(cov, candidates[eligible[best]]);
        out.push_back(eligible[best]);
    }
    return out;
}

/* Exhaustive subset search over the submodular objective. Exact for small
 * sets; requires every universe to fit a 64-bit mask. Returns indices. */
std::vector<std::size_t> exact_select(const std::vector<std::size_t>& eligible,
                                     const std::vector<Candidate>& candidates,
                                     const std::vector<std::string>& id_universe,
                                     const std::vector<std::string>& target_universe,
                                     const std::vector<std::string>& tag_universe,
                                     std::size_t total_targets, uint64_t budget,
                                     const ForageWeights& weights) {
    const std::size_t n = eligible.size();
    if (n == 0 || n > 20) return {}; // 2^n DP table; larger sets fall back to greedy
    if (id_universe.size() > 64 || target_universe.size() > 64 ||
        tag_universe.size() > 64) {
        return {};
    }
    std::map<std::string, uint32_t> id_bit;
    std::map<std::string, uint32_t> target_bit;
    std::map<std::string, uint32_t> tag_bit;
    for (std::size_t i = 0; i < id_universe.size(); ++i) id_bit[id_universe[i]] = static_cast<uint32_t>(i);
    for (std::size_t i = 0; i < target_universe.size(); ++i) target_bit[target_universe[i]] = static_cast<uint32_t>(i);
    for (std::size_t i = 0; i < tag_universe.size(); ++i) tag_bit[tag_universe[i]] = static_cast<uint32_t>(i);

    std::vector<uint64_t> cmask_id(n, 0), cmask_target(n, 0), cmask_tag(n, 0);
    for (std::size_t k = 0; k < n; ++k) {
        const Candidate& c = candidates[eligible[k]];
        for (const std::string& s : c.identifiers) cmask_id[k] |= (uint64_t{1} << id_bit[s]);
        for (const std::string& s : c.targets) cmask_target[k] |= (uint64_t{1} << target_bit[s]);
        for (const std::string& s : c.tags) cmask_tag[k] |= (uint64_t{1} << tag_bit[s]);
    }

    const std::size_t total = std::size_t{1} << n;
    std::vector<uint64_t> cost(total, 0), mask_id(total, 0), mask_target(total, 0),
        mask_tag(total, 0);
    double best_value = 0.0;
    uint64_t best_cost = 0;
    std::size_t best_mask = 0;
    for (std::size_t mask = 1; mask < total; ++mask) {
        const std::size_t low = mask & (~mask + 1);
        const std::size_t k = static_cast<std::size_t>(__builtin_ctzll(low));
        const std::size_t prev = mask ^ low;
        cost[mask] = cost[prev] + candidates[eligible[k]].cost;
        /* Coverage is propagated for every mask, including over-budget ones:
         * a later mask is built from this one and must not lose its bits. */
        mask_id[mask] = mask_id[prev] | cmask_id[k];
        mask_target[mask] = mask_target[prev] | cmask_target[k];
        mask_tag[mask] = mask_tag[prev] | cmask_tag[k];
        if (cost[mask] > budget) continue;
        const double value = objective_from_counts(
            static_cast<std::size_t>(__builtin_popcountll(mask_id[mask])),
            static_cast<std::size_t>(__builtin_popcountll(mask_target[mask])),
            static_cast<std::size_t>(__builtin_popcountll(mask_tag[mask])),
            total_targets, weights);
        const bool better =
            value > best_value + 1e-12 ||
            (std::fabs(value - best_value) <= 1e-12 &&
             (cost[mask] < best_cost ||
              (cost[mask] == best_cost && mask < best_mask)));
        if (better) {
            best_value = value;
            best_cost = cost[mask];
            best_mask = mask;
        }
    }
    std::vector<std::size_t> out;
    for (std::size_t k = 0; k < n; ++k) {
        if ((best_mask >> k) & 1u) out.push_back(eligible[k]);
    }
    return out;
}

SheafEfeReport evaluate_sheaf_subset(const std::vector<std::size_t>& subset,
                                     const std::vector<Candidate>& candidates,
                                     double beta, double gamma) {
    /* Single authority: delegate JS divergence and cycle obstruction evaluation
     * to cyber::sheaf_efe::evaluate_set() so both APIs share one implementation. */
    std::vector<cyber::sheaf_efe::SheafChunk> chunks;
    chunks.reserve(subset.size());
    for (std::size_t idx : subset) {
        const Candidate& c = candidates[idx];
        cyber::sheaf_efe::SheafChunk ch;
        ch.id = c.src.id;
        ch.tokens = c.cost;
        ch.beliefs.reserve(c.beliefs.size());
        for (const auto& [var, p] : c.beliefs) {
            ch.beliefs.push_back(cyber::sheaf_efe::LocalBelief{var, p});
        }
        chunks.push_back(std::move(ch));
    }
    const cyber::sheaf_efe::SheafEfeReport sr =
        cyber::sheaf_efe::evaluate_set(chunks, beta, gamma);

    SheafEfeReport report;
    report.active            = sr.active;
    report.beta              = sr.beta;
    report.gamma             = sr.gamma;
    report.raw_js            = sr.raw_js;
    report.raw_obstruction   = sr.raw_obstruction;
    report.penalty           = sr.penalty;
    report.overlap_pairs     = sr.overlap_pairs;
    report.overlap_variables = sr.overlap_variables;
    report.cycles.reserve(sr.cycles.size());
    for (const auto& sc : sr.cycles) {
        SheafCycleObs obs;
        obs.nodes       = sc.nodes;
        obs.name        = sc.name;
        obs.signed_sum  = sc.signed_sum;
        obs.obstruction = sc.obstruction;
        report.cycles.push_back(std::move(obs));
    }
    return report;
}

std::vector<std::size_t> sheaf_greedy_select(const std::vector<std::size_t>& eligible,
                                             const std::vector<Candidate>& candidates,
                                             std::size_t total_targets, uint64_t budget,
                                             const ForageWeights& weights,
                                             double beta, double gamma) {
    std::vector<char> used(eligible.size(), 0);
    std::vector<std::size_t> out;
    Coverage cov;
    double cur_penalty = 0.0;
    uint64_t spent = 0;

    while (true) {
        std::size_t best = eligible.size();
        double best_density = -1.0;
        double best_marginal = 0.0;
        double best_next_penalty = 0.0;
        for (std::size_t k = 0; k < eligible.size(); ++k) {
            if (used[k] != 0) continue;
            const Candidate& c = candidates[eligible[k]];
            if (c.cost > budget - spent) continue;
            const double plain_m =
                objective(merged(cov, c), total_targets, weights) -
                objective(cov, total_targets, weights);
            std::vector<std::size_t> trial = out;
            trial.push_back(eligible[k]);
            const double next_penalty =
                evaluate_sheaf_subset(trial, candidates, beta, gamma).penalty;
            const double marginal = plain_m - (next_penalty - cur_penalty);
            if (marginal <= 1e-12) continue;
            const double density = c.cost > 0 ? marginal / static_cast<double>(c.cost) : marginal;
            const bool better =
                best_density < 0.0 || density > best_density + 1e-12 ||
                (std::fabs(density - best_density) <= 1e-12 &&
                 (marginal > best_marginal + 1e-12 ||
                  (std::fabs(marginal - best_marginal) <= 1e-12 &&
                   c.src.id < candidates[eligible[best]].src.id)));
            if (better) {
                best_density = density;
                best_marginal = marginal;
                best_next_penalty = next_penalty;
                best = k;
            }
        }
        if (best == eligible.size()) break;
        used[best] = 1;
        spent += candidates[eligible[best]].cost;
        cov = merged(cov, candidates[eligible[best]]);
        cur_penalty = best_next_penalty;
        out.push_back(eligible[best]);
    }
    return out;
}

struct SinkhornOutcome {
    bool converged = false;
    std::vector<std::size_t> chosen;
    uint32_t iterations = 0;
    double epsilon = 0.0;
    double marginal_residual = 0.0;
    double potential_delta = 0.0;
    double primal_dual_gap = 0.0;
    std::vector<SinkhornFacetMass> facet_mass;
    std::vector<SinkhornChunkMass> chunk_mass;
    std::string nodata;
};

SinkhornOutcome sinkhorn_select(const std::vector<std::size_t>& eligible,
                                const std::vector<Candidate>& candidates,
                                const std::vector<std::string>& id_universe,
                                const std::vector<std::string>& target_universe,
                                uint64_t budget,
                                const SinkhornForageOptions& opts) {
    SinkhornOutcome out;
    std::set<std::string> facet_set(id_universe.begin(), id_universe.end());
    facet_set.insert(target_universe.begin(), target_universe.end());
    const std::vector<std::string> facets(facet_set.begin(), facet_set.end());

    const std::size_t n = facets.size();
    const std::size_t m = eligible.size();
    if (n == 0 || m == 0 || n > cyber::frontier::kMaxSinkhornTasks ||
        m > cyber::frontier::kMaxSinkhornSlots) {
        out.nodata = "NODATA:sinkhorn-nonconverged";
        return out;
    }

    const double uncover = (std::isfinite(opts.uncover_cost) && opts.uncover_cost >= 0.0)
                               ? opts.uncover_cost
                               : 2.0;
    const double tok_w = (std::isfinite(opts.token_weight) && opts.token_weight >= 0.0)
                             ? opts.token_weight
                             : 1.0;

    cyber::frontier::SinkhornProblem prob;
    prob.n_tasks = static_cast<uint32_t>(n);
    prob.m_slots = static_cast<uint32_t>(m);
    prob.demand.assign(n, 1.0f);
    prob.supply.assign(m, 1.0f);
    prob.cost.assign(n * m, 0.0f);

    std::vector<std::vector<char>> covers(n, std::vector<char>(m, 0));
    for (std::size_t i = 0; i < n; ++i) {
        const std::string& f = facets[i];
        for (std::size_t j = 0; j < m; ++j) {
            const Candidate& c = candidates[eligible[j]];
            const bool cov = (c.identifiers.count(f) != 0) || (c.targets.count(f) != 0);
            covers[i][j] = cov ? 1 : 0;
            const double tok_term = budget > 0
                                        ? static_cast<double>(c.cost) / static_cast<double>(budget)
                                        : 1.0;
            const double dist = cov ? 0.0 : uncover;
            prob.cost[i * m + j] = static_cast<float>(dist + tok_w * tok_term);
        }
    }

    const double eps_start =
        std::max(1e-4, std::isfinite(opts.eps_start) ? opts.eps_start : 0.4);
    const double eps_end =
        std::max(1e-4, std::isfinite(opts.eps_end) ? opts.eps_end : 0.1);
    const double tau =
        std::max(1e-4, std::isfinite(opts.tau) ? opts.tau : 1.0);
    const uint32_t stages = std::max<uint32_t>(1, opts.anneal_stages);
    const uint32_t max_iters = std::max<uint32_t>(1, opts.max_iters_per_stage);
    const double tol = (std::isfinite(opts.tol) && opts.tol > 0.0) ? opts.tol : 1e-6;

    cyber::frontier::SinkhornResult last;
    uint32_t total_iters = 0;
    double final_eps = eps_end;
    for (uint32_t s = 0; s < stages; ++s) {
        const double t = (stages == 1) ? 1.0
                                       : static_cast<double>(s) / static_cast<double>(stages - 1);
        const double eps = std::max(1e-4, eps_start * std::pow(eps_end / eps_start, t));
        prob.cfg.eps       = static_cast<float>(eps);
        prob.cfg.tau       = static_cast<float>(tau);
        prob.cfg.max_iters = max_iters;
        prob.cfg.tol       = tol;
        prob.cfg.use_avx2  = opts.use_avx2;
        last = cyber::frontier::solve_unbalanced_sinkhorn(prob);
        total_iters += last.iterations;
        final_eps = eps;
        if (!last.valid || !last.overflow_free) break;
    }

    out.iterations      = total_iters;
    out.epsilon         = final_eps;
    out.potential_delta = last.max_potential_delta;
    out.primal_dual_gap = last.primal_dual_gap;

    double max_residual = std::numeric_limits<double>::infinity();
    std::vector<double> col_sums(m, 0.0);
    if (last.valid && last.overflow_free &&
        last.plan.size() == n * m && last.f.size() == n && last.g.size() == m) {
        max_residual = 0.0;
        for (std::size_t i = 0; i < n; ++i) {
            double rsum = 0.0;
            for (std::size_t j = 0; j < m; ++j) {
                const double p = static_cast<double>(last.plan[i * m + j]);
                rsum += p;
                col_sums[j] += p;
            }
            const double target_r = std::exp(-static_cast<double>(last.f[i]) / tau);
            max_residual = std::max(max_residual, std::fabs(rsum - target_r));
        }
        for (std::size_t j = 0; j < m; ++j) {
            const double target_c = std::exp(-static_cast<double>(last.g[j]) / tau);
            max_residual = std::max(max_residual, std::fabs(col_sums[j] - target_c));
        }
    }
    out.marginal_residual = max_residual;

    const bool converged = last.valid && last.overflow_free && last.converged &&
                           std::isfinite(max_residual) && max_residual <= 1e-3;
    out.converged = converged;
    if (!converged) {
        out.nodata = "NODATA:sinkhorn-nonconverged";
        return out;
    }

    const double refusal = (std::isfinite(opts.refusal_mass) && opts.refusal_mass >= 0.0)
                               ? opts.refusal_mass
                               : 0.10;
    std::vector<char> selected_flag(m, 0);
    uint64_t spent = 0;

    out.facet_mass.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
        bool any_cov = false;
        std::vector<std::size_t> ranked;
        ranked.reserve(m);
        for (std::size_t j = 0; j < m; ++j) {
            if (covers[i][j] != 0) {
                any_cov = true;
                ranked.push_back(j);
            }
        }
        auto rank_cmp = [&](std::size_t a, std::size_t b) {
            const double pa = static_cast<double>(last.plan[i * m + a]);
            const double pb = static_cast<double>(last.plan[i * m + b]);
            if (pa != pb) return pa > pb;
            const Candidate& ca = candidates[eligible[a]];
            const Candidate& cb = candidates[eligible[b]];
            if (ca.cost != cb.cost) return ca.cost < cb.cost;
            return ca.src.id < cb.src.id;
        };
        if (any_cov) {
            std::sort(ranked.begin(), ranked.end(), rank_cmp);
            const std::size_t best_j = ranked.front();
            out.facet_mass.push_back(SinkhornFacetMass{
                facets[i], candidates[eligible[best_j]].src.id,
                static_cast<double>(last.plan[i * m + best_j])});
            for (std::size_t j : ranked) {
                const double mass = static_cast<double>(last.plan[i * m + j]);
                if (mass < refusal) break;
                if (selected_flag[j] != 0) break; // already selected covers this facet
                const uint64_t cost = candidates[eligible[j]].cost;
                if (cost <= budget - spent) {
                    selected_flag[j] = 1;
                    spent += cost;
                    out.chosen.push_back(eligible[j]);
                    break;
                }
            }
        } else {
            double best_mass = 0.0;
            for (std::size_t j = 0; j < m; ++j) {
                best_mass = std::max(best_mass, static_cast<double>(last.plan[i * m + j]));
            }
            out.facet_mass.push_back(SinkhornFacetMass{facets[i], "", best_mass});
        }
    }

    out.chunk_mass.reserve(m);
    for (std::size_t j = 0; j < m; ++j) {
        out.chunk_mass.push_back(
            SinkhornChunkMass{candidates[eligible[j]].src.id, col_sums[j]});
    }
    std::sort(out.chunk_mass.begin(), out.chunk_mass.end(),
              [](const SinkhornChunkMass& a, const SinkhornChunkMass& b) {
                  return a.id < b.id;
              });
    return out;
}

} // namespace

std::vector<std::string> task_identifiers(std::string_view task) {
    static const std::unordered_set<std::string> kStop = {
        "the", "and", "for", "with", "from", "that", "this", "into", "when",
        "then", "than", "all", "any", "not", "but", "use", "using", "must",
        "should", "would", "could", "have", "has", "are", "was", "were", "will",
        "can", "need", "add", "fix", "out", "its", "our", "your", "you",
    };
    std::set<std::string> out;
    auto add = [&out](const std::string& token) {
        if (token.size() < 3) return;
        if (kStop.count(lower_ascii(token)) != 0) return;
        out.insert(token);
    };
    std::size_t i = 0;
    while (i < task.size()) {
        const auto b = static_cast<unsigned char>(task[i]);
        const bool start = (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || b == '_';
        if (!start) {
            ++i;
            continue;
        }
        std::size_t j = i + 1;
        while (j < task.size()) {
            const auto c = static_cast<unsigned char>(task[j]);
            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') || c == '_')) {
                break;
            }
            ++j;
        }
        const std::string token(task.substr(i, j - i));
        add(token);
        std::size_t start_pos = 0;
        while (start_pos <= token.size()) {
            const std::size_t underscore = token.find('_', start_pos);
            if (underscore == std::string::npos) {
                add(token.substr(start_pos));
                break;
            }
            add(token.substr(start_pos, underscore - start_pos));
            start_pos = underscore + 1;
        }
        i = j;
    }
    return {out.begin(), out.end()};
}

std::string ForageReceipt::serialize() const {
    return receipt_body(*this) + "sha256=" + sha256 + "\n";
}

ForageResult forage_context(std::string_view task, std::vector<ForageSource> candidates,
                            const ForageOptions& options, const ForageWeights& weights) {
    ForageResult result;
    ForageReceipt& receipt = result.receipt;
    receipt.unit = options.budget_in_bytes ? "bytes" : "tokens";
    receipt.budget = options.budget;

    std::sort(candidates.begin(), candidates.end(),
              [](const ForageSource& a, const ForageSource& b) { return a.id < b.id; });

    const std::vector<std::string> task_ids = task_identifiers(task);
    std::set<std::string> universe_ids(task_ids.begin(), task_ids.end());
    if (universe_ids.empty()) {
        for (const ForageSource& s : candidates) {
            universe_ids.insert(s.identifiers.begin(), s.identifiers.end());
        }
    }

    auto effective_targets = [](const ForageSource& s) -> const std::vector<std::string>& {
        return s.targets.empty() ? s.identifiers : s.targets;
    };
    auto effective_tags = [&](const ForageSource& s) -> std::vector<std::string> {
        if (!s.tags.empty()) return s.tags;
        return effective_targets(s);
    };

    std::set<std::string> target_universe;
    std::set<std::string> tag_universe;
    for (const ForageSource& s : candidates) {
        for (const std::string& t : effective_targets(s)) target_universe.insert(t);
        for (const std::string& t : effective_tags(s)) tag_universe.insert(t);
    }
    const std::vector<std::string> id_universe(universe_ids.begin(), universe_ids.end());
    const std::vector<std::string> target_list(target_universe.begin(), target_universe.end());
    const std::vector<std::string> tag_list(tag_universe.begin(), tag_universe.end());
    const std::size_t total_targets = target_list.size();

    std::vector<Candidate> parsed;
    std::vector<ForageRejected> pre_rejected;
    std::set<std::string> seen_ids;
    for (ForageSource& s : candidates) {
        if (!seen_ids.insert(s.id).second) {
            ForageRejected r;
            r.id = s.id;
            r.why = "duplicate-id";
            pre_rejected.push_back(std::move(r));
            continue;
        }
        if (!s.available) {
            ForageRejected r;
            r.id = s.id;
            r.why = s.nodata_reason.empty() ? "NODATA:source-unavailable"
                                           : s.nodata_reason;
            pre_rejected.push_back(std::move(r));
            continue;
        }
        Candidate c;
        c.src = std::move(s);
        c.marker = "\n[[id=" + c.src.id + " kind=" + forage_kind_name(c.src.kind) + "]]\n";
        c.marker_units = units_of(c.marker, options.budget_in_bytes);
        const uint64_t bytes = c.src.bytes != 0 ? c.src.bytes : c.src.text.size();
        if (options.budget_in_bytes) {
            c.content_units = bytes;
        } else if (!c.src.text.empty()) {
            c.content_units = estimate_tokens(c.src.text);
        } else {
            c.content_units = (bytes + 3) / 4; // documented byte/4 proxy until fetched
        }
        const uint64_t latency_units =
            options.latency_weight > 0.0
                ? static_cast<uint64_t>(std::llround(options.latency_weight *
                                                    static_cast<double>(c.src.latency_us) /
                                                    1000.0))
                : 0;
        c.cost = c.marker_units + c.content_units + latency_units;
        for (const std::string& id : c.src.identifiers) {
            if (universe_ids.count(id) != 0) c.identifiers.insert(id);
        }
        for (const std::string& t : effective_targets(c.src)) {
            if (target_universe.count(t) != 0) c.targets.insert(t);
        }
        for (const std::string& t : effective_tags(c.src)) {
            if (tag_universe.count(t) != 0) c.tags.insert(t);
        }
        for (const ChunkBelief& b : c.src.beliefs) {
            if (b.variable.empty() || !std::isfinite(b.p)) continue;
            c.beliefs[b.variable] = std::clamp(b.p, 0.0, 1.0);
        }
        parsed.push_back(std::move(c));
    }

    bool any_beliefs = false;
    for (const Candidate& c : parsed) {
        if (!c.beliefs.empty()) {
            any_beliefs = true;
            break;
        }
    }
    const bool sheaf_mode = (options.mode == ForageMode::SheafEfe);
    const double eff_beta =
        (sheaf_mode && std::isfinite(options.sheaf_beta) && options.sheaf_beta > 0.0)
            ? options.sheaf_beta
            : 0.0;
    const double eff_gamma =
        (sheaf_mode && std::isfinite(options.sheaf_gamma) && options.sheaf_gamma > 0.0)
            ? options.sheaf_gamma
            : 0.0;
    const bool sheaf_active = sheaf_mode && (eff_beta > 0.0 || eff_gamma > 0.0) && any_beliefs;
    receipt.sheaf.beta   = eff_beta;
    receipt.sheaf.gamma  = eff_gamma;
    receipt.sheaf.active = sheaf_active;
    if (sheaf_mode && !any_beliefs) {
        receipt.sheaf.nodata = "NODATA:sheaf-no-beliefs";
    }

    std::vector<std::size_t> eligible;
    for (std::size_t i = 0; i < parsed.size(); ++i) {
        if (receipt.budget == 0) break;
        if (parsed[i].cost <= receipt.budget) eligible.push_back(i);
    }

    std::vector<std::size_t> chosen;
    bool exact = false;
    const char* method_label = "density-greedy";
    if (receipt.budget > 0 && !eligible.empty()) {
        if (options.selector == ForageSelector::Sinkhorn) {
            SinkhornOutcome sk = sinkhorn_select(eligible, parsed, id_universe, target_list,
                                                 receipt.budget, options.sinkhorn);
            receipt.sinkhorn_converged         = sk.converged;
            receipt.sinkhorn_iterations        = sk.iterations;
            receipt.sinkhorn_epsilon           = sk.epsilon;
            receipt.sinkhorn_marginal_residual = sk.marginal_residual;
            receipt.sinkhorn_potential_delta   = sk.potential_delta;
            receipt.sinkhorn_primal_dual_gap   = sk.primal_dual_gap;
            receipt.sinkhorn_facet_mass        = std::move(sk.facet_mass);
            receipt.sinkhorn_chunk_mass        = std::move(sk.chunk_mass);
            if (sk.converged) {
                receipt.selector = "sinkhorn";
                receipt.sinkhorn_nodata.clear();
                chosen = order_by_gain(sk.chosen, parsed, total_targets, weights);
                method_label = "sinkhorn";
            } else {
                receipt.selector = "sinkhorn-fallback-submodular";
                receipt.sinkhorn_nodata = sk.nodata.empty() ? "NODATA:sinkhorn-nonconverged"
                                                            : std::move(sk.nodata);
                chosen = greedy_select(eligible, parsed, total_targets, receipt.budget, weights);
                chosen = order_by_gain(chosen, parsed, total_targets, weights);
                method_label = "density-greedy";
            }
        } else if (sheaf_active) {
            chosen = sheaf_greedy_select(eligible, parsed, total_targets, receipt.budget,
                                         weights, eff_beta, eff_gamma);
            method_label = "sheaf-greedy";
        } else {
            if (eligible.size() <= options.exact_max) {
                chosen = exact_select(eligible, parsed, id_universe, target_list, tag_list,
                                      total_targets, receipt.budget, weights);
                exact = !chosen.empty();
            }
            if (chosen.empty()) {
                chosen = greedy_select(eligible, parsed, total_targets, receipt.budget, weights);
                exact = false;
            }
            chosen = order_by_gain(chosen, parsed, total_targets, weights);
            method_label = exact ? "exact-subset" : "density-greedy";
        }
    }

    if (candidates.empty() || parsed.empty()) {
        receipt.nodata = "NODATA:forager-no-context-source";
    } else if (receipt.budget == 0) {
        receipt.nodata = "NODATA:zero-budget";
    } else if (chosen.empty()) {
        receipt.nodata = "NODATA:no-positive-gain";
    }

    Coverage selected_cov;
    std::vector<std::size_t> selected_indices;
    double cur_sheaf_penalty = 0.0;
    uint64_t spent = 0;
    for (std::size_t idx : chosen) {
        const Candidate& c = parsed[idx];
        const Coverage next = merged(selected_cov, c);
        const double plain_marginal = objective(next, total_targets, weights) -
                                      objective(selected_cov, total_targets, weights);
        double sheaf_pen_delta = 0.0;
        if (sheaf_active) {
            selected_indices.push_back(idx);
            const double next_pen =
                evaluate_sheaf_subset(selected_indices, parsed, eff_beta, eff_gamma).penalty;
            sheaf_pen_delta = next_pen - cur_sheaf_penalty;
            cur_sheaf_penalty = next_pen;
        }
        const double marginal = plain_marginal - sheaf_pen_delta;
        const std::size_t new_ids = next.identifiers.size() - selected_cov.identifiers.size();
        const std::size_t new_targets = next.targets.size() - selected_cov.targets.size();
        const std::size_t new_tags = next.tags.size() - selected_cov.tags.size();

        ForageSelected selected;
        selected.id = c.src.id;
        selected.kind = c.src.kind;
        selected.value = marginal;
        selected.sheaf_penalty = sheaf_pen_delta;
        selected.cost = c.cost;
        selected.provenance = c.marker;
        selected.reason = std::string("method=") + method_label +
                          "; covers=ids+" + std::to_string(new_ids) +
                          ",targets+" + std::to_string(new_targets) +
                          ",tags+" + std::to_string(new_tags);

        ForageSource& fetched = parsed[idx].src;
        std::string err;
        bool ok = true;
        if (fetched.fetch) {
            ok = fetched.fetch(fetched, &err);
        } else if (fetched.text.empty()) {
            ok = false;
            err = "NODATA:empty-source";
        }
        if (!ok) {
            selected.status = err.empty() ? "NODATA:fetch-failed"
                            : (err.rfind("NODATA:", 0) == 0 ? err
                                                           : "NODATA:fetch-failed:" + err);
            ++receipt.failed;
        } else {
            std::string content =
                clamp_to_units(fetched.text, c.content_units, options.budget_in_bytes);
            if (fetched.text.empty()) {
                selected.status = "NODATA:empty-source";
                ++receipt.failed;
            } else if (content.empty()) {
                selected.status = "NODATA:zero-content-budget";
                ++receipt.failed;
            } else {
                selected.status = "ok";
                selected.tokens = units_of(content, options.budget_in_bytes);
                result.context += c.marker;
                result.context += content;
                ++receipt.fetched;

                ContextItem item;
                item.id = c.src.id;
                item.tokens = selected.tokens;
                item.info_gain = marginal;
                item.ppr = marginal;
                item.source = c.src.id;
                item.digest = content.substr(0, content.find('\n'));
                item.tags.push_back(std::string("kind:") + forage_kind_name(c.src.kind));
                item.tags.push_back("source:" + c.src.id);
                for (const std::string& t : c.targets) item.tags.push_back("target:" + t);
                result.items.push_back(std::move(item));
            }
        }
        receipt.total_value += marginal;
        receipt.total_cost += c.cost;
        spent += c.cost;
        receipt.selected.push_back(std::move(selected));
        selected_cov = next;
    }

    if (!receipt.selected.empty() && receipt.fetched == 0) {
        receipt.nodata = "NODATA:forager-fetch-failed";
    }

    if (sheaf_active) {
        receipt.sheaf = evaluate_sheaf_subset(selected_indices, parsed, eff_beta, eff_gamma);
    }

    std::vector<ForageRejected> rejected = std::move(pre_rejected);
    for (std::size_t i = 0; i < parsed.size(); ++i) {
        if (std::find(chosen.begin(), chosen.end(), i) != chosen.end()) continue;
        const Candidate& c = parsed[i];
        ForageRejected r;
        r.id = c.src.id;
        r.cost = c.cost;
        const double plain_val = objective(merged(selected_cov, c), total_targets, weights) -
                                 objective(selected_cov, total_targets, weights);
        if (sheaf_active) {
            std::vector<std::size_t> trial = selected_indices;
            trial.push_back(i);
            const double next_pen =
                evaluate_sheaf_subset(trial, parsed, eff_beta, eff_gamma).penalty;
            r.value = plain_val - (next_pen - cur_sheaf_penalty);
        } else {
            r.value = plain_val;
        }
        if (c.cost > receipt.budget) {
            r.why = "over-budget";
        } else if (spent + c.cost > receipt.budget) {
            r.why = "budget-exhausted";
        } else if (sheaf_active && r.value <= 1e-12 && plain_val > 1e-12) {
            r.why = "sheaf-penalty";
        } else {
            r.why = "lower-gain";
        }
        rejected.push_back(std::move(r));
    }
    std::sort(rejected.begin(), rejected.end(),
              [](const ForageRejected& a, const ForageRejected& b) {
                  if (a.value != b.value) return a.value > b.value;
                  if (a.cost != b.cost) return a.cost < b.cost;
                  return a.id < b.id;
              });
    if (options.rejected_top < rejected.size()) rejected.resize(options.rejected_top);
    receipt.rejected_top = std::move(rejected);

    if (options.receipt_path.empty()) {
        receipt.persist_status = "not-requested";
        receipt.sha256 = cyber::core::sha256_hex(receipt_body(receipt));
    } else {
        receipt.persist_status = "written:" + options.receipt_path;
        receipt.sha256 = cyber::core::sha256_hex(receipt_body(receipt));
        std::ofstream out(options.receipt_path, std::ios::binary | std::ios::trunc);
        if (!out) {
            receipt.persist_status = "NODATA:receipt-write-failed";
            receipt.sha256 = cyber::core::sha256_hex(receipt_body(receipt));
        } else {
            out << receipt.serialize();
        }
    }

    result.nodata = receipt.nodata;
    return result;
}

/* ============================================================================
 * SYNAPSE spreading activation + winner-take-all lateral inhibition
 * ========================================================================== */

namespace {

bool bitemporal_edge_active(const BiTemporalEdge& e,
                            uint64_t at_time,
                            bool respect_ingestion) noexcept {
    if (!(std::isfinite(e.weight) && e.weight > 0.0)) return false;
    if (at_time == 0) return true;
    if (e.t_valid_from > at_time) return false;
    if (e.t_valid_to != 0 && at_time >= e.t_valid_to) return false;
    if (respect_ingestion && e.t_ingested > at_time) return false;
    return true;
}

} // namespace

void SynapseGraph::add_edge(BiTemporalEdge edge) {
    edges_.push_back(std::move(edge));
}

std::vector<std::string> SynapseGraph::nodes() const {
    std::set<std::string> uniq;
    for (const BiTemporalEdge& e : edges_) {
        if (!e.src.empty()) uniq.insert(e.src);
        if (!e.dst.empty()) uniq.insert(e.dst);
    }
    return {uniq.begin(), uniq.end()};
}

uint32_t SynapseGraph::degree(std::string_view node, uint64_t at_time) const {
    uint32_t deg = 0;
    for (const BiTemporalEdge& e : edges_) {
        if (!bitemporal_edge_active(e, at_time, false)) continue;
        if (e.src == node || e.dst == node) ++deg;
    }
    return deg;
}

SynapseReport SynapseGraph::spread_activation(const std::vector<std::string>& seeds,
                                              const SynapseOptions& opts) const {
    SynapseReport report;
    if (seeds.empty()) {
        report.nodata = "NODATA:synapse-no-seeds";
        return report;
    }

    constexpr double kLn2 = 0.69314718055994530942;

    struct ActiveEdge {
        std::string dst;
        double      eff_weight = 0.0;
    };
    std::map<std::string, std::vector<ActiveEdge>> adj;
    std::map<std::string, uint32_t> active_deg;

    for (const BiTemporalEdge& e : edges_) {
        ++report.edges_considered;
        if (!bitemporal_edge_active(e, opts.at_time, opts.respect_ingestion_time)) {
            ++report.edges_expired;
            continue;
        }
        double w = e.weight;
        if (opts.temporal_half_life_ns > 0.0 && opts.at_time > e.t_valid_from) {
            const double age = static_cast<double>(opts.at_time - e.t_valid_from);
            w *= std::exp(-kLn2 * age / opts.temporal_half_life_ns);
        }
        if (w <= 0.0 || !std::isfinite(w)) continue;
        adj[e.src].push_back(ActiveEdge{e.dst, w});
        ++active_deg[e.src];
    }

    std::map<std::string, double>   raw_act;
    std::map<std::string, uint32_t> min_hop;
    std::map<std::string, double>   frontier;
    for (const std::string& s : seeds) {
        if (s.empty()) continue;
        raw_act[s]  = 1.0;
        min_hop[s]  = 0;
        frontier[s] = 1.0;
    }
    if (raw_act.empty()) {
        report.nodata = "NODATA:synapse-no-seeds";
        return report;
    }

    const double hop_decay = std::clamp(opts.decay_per_hop, 0.0, 1.0);
    for (uint32_t h = 1; h <= opts.max_hops && !frontier.empty(); ++h) {
        std::map<std::string, double> next_frontier;
        for (const auto& [u, u_act] : frontier) {
            const auto ait = adj.find(u);
            if (ait == adj.end()) continue;
            double hub_damp = 1.0;
            if (opts.suppress_hub_degree && opts.hub_degree_threshold > 0) {
                const uint32_t deg = active_deg[u];
                if (deg > opts.hub_degree_threshold) {
                    hub_damp = std::sqrt(static_cast<double>(opts.hub_degree_threshold) /
                                         static_cast<double>(deg));
                }
            }
            for (const ActiveEdge& e : ait->second) {
                const double flow = u_act * hop_decay * hub_damp * e.eff_weight;
                if (flow < opts.min_activation) continue;
                raw_act[e.dst] += flow;
                next_frontier[e.dst] += flow;
                auto hit = min_hop.find(e.dst);
                if (hit == min_hop.end() || h < hit->second) {
                    min_hop[e.dst] = h;
                }
            }
        }
        frontier = std::move(next_frontier);
    }

    std::vector<SynapseActivation> all;
    all.reserve(raw_act.size());
    for (const auto& [node, val] : raw_act) {
        SynapseActivation sa;
        sa.node           = node;
        sa.raw_activation = val;
        sa.activation     = val;
        sa.hops           = min_hop[node];
        all.push_back(std::move(sa));
    }

    std::sort(all.begin(), all.end(),
              [](const SynapseActivation& a, const SynapseActivation& b) {
                  if (std::fabs(a.raw_activation - b.raw_activation) > 1e-12) {
                      return a.raw_activation > b.raw_activation;
                  }
                  return a.node < b.node;
              });

    /* Winner-Take-All lateral inhibition on nodes ranked >= wta_top_k. */
    const double inh = std::clamp(opts.wta_inhibition, 0.0, 1.0);
    if (opts.wta_top_k > 0 && inh > 0.0 && all.size() > opts.wta_top_k) {
        const double threshold = all[opts.wta_top_k - 1].raw_activation;
        for (size_t i = opts.wta_top_k; i < all.size(); ++i) {
            const double suppressed = std::max(0.0, all[i].raw_activation - inh * threshold);
            if (suppressed < all[i].raw_activation) {
                all[i].activation = suppressed;
                all[i].inhibited  = true;
                ++report.nodes_inhibited;
            }
        }
    }

    std::sort(all.begin(), all.end(),
              [](const SynapseActivation& a, const SynapseActivation& b) {
                  if (std::fabs(a.activation - b.activation) > 1e-12) {
                      return a.activation > b.activation;
                  }
                  return a.node < b.node;
              });
    report.ranked = std::move(all);
    return report;
}

ReachableSubgraph SynapseGraph::extract_reachable_subgraph(
    const std::vector<std::string>& seeds,
    const SynapseOptions& opts) const {
    ReachableSubgraph sub;

    constexpr double   kLn2          = 0.69314718055994530942;
    constexpr size_t   kMaxDfsVisits = 4096;
    constexpr size_t   kMaxRawChains = 256;
    constexpr size_t   kMaxChains    = 64;

    struct TimedEdge {
        BiTemporalEdge edge;
        double         eff_weight = 0.0;
    };

    std::vector<TimedEdge> active_pool;
    std::set<std::string>  active_dsts;
    std::set<std::string>  expired_dsts;

    active_pool.reserve(edges_.size());
    for (const BiTemporalEdge& e : edges_) {
        if (!bitemporal_edge_active(e, opts.at_time, opts.respect_ingestion_time)) {
            ++sub.edges_expired;
            if (!e.dst.empty()) expired_dsts.insert(e.dst);
            continue;
        }
        double w = e.weight;
        if (opts.temporal_half_life_ns > 0.0 && opts.at_time > e.t_valid_from) {
            const double age = static_cast<double>(opts.at_time - e.t_valid_from);
            w *= std::exp(-kLn2 * age / opts.temporal_half_life_ns);
        }
        if (!(std::isfinite(w) && w > 0.0)) {
            ++sub.edges_expired;
            if (!e.dst.empty()) expired_dsts.insert(e.dst);
            continue;
        }
        if (!e.dst.empty()) active_dsts.insert(e.dst);
        active_pool.push_back(TimedEdge{e, w});
    }

    for (const std::string& dst : expired_dsts) {
        if (active_dsts.count(dst) == 0) {
            sub.expired_targets.push_back(dst);
        }
    }

    /* Deduplicate and sort seeds for deterministic traversal. */
    std::set<std::string> seed_set;
    for (const std::string& s : seeds) {
        if (!s.empty()) seed_set.insert(s);
    }
    if (seed_set.empty() || opts.max_hops == 0) {
        sub.edges_decoy_pruned = static_cast<uint32_t>(active_pool.size());
        return sub;
    }

    /* Build outgoing index over active_pool. */
    std::map<std::string, std::vector<size_t>> pool_adj;
    for (size_t i = 0; i < active_pool.size(); ++i) {
        if (!active_pool[i].edge.src.empty() && !active_pool[i].edge.dst.empty()) {
            pool_adj[active_pool[i].edge.src].push_back(i);
        }
    }

    /* Non-backtracking layered BFS from seeds up to opts.max_hops.
     * Forward edges (unvisited target or target at depth h+1) are kept;
     * self-loops, cycle back-edges (depth <= h), and unreachable decoys are pruned. */
    std::map<std::string, uint32_t> min_hop;
    std::vector<std::string>        frontier;
    frontier.reserve(seed_set.size());
    for (const std::string& s : seed_set) {
        min_hop.emplace(s, 0u);
        frontier.push_back(s);
    }

    std::vector<char> edge_kept(active_pool.size(), 0);
    for (uint32_t h = 0; h < opts.max_hops && !frontier.empty(); ++h) {
        std::set<std::string> next_set;
        for (const std::string& u : frontier) {
            const auto ait = pool_adj.find(u);
            if (ait == pool_adj.end()) continue;
            for (size_t idx : ait->second) {
                const std::string& v = active_pool[idx].edge.dst;
                if (v == u) continue; /* self-loop */
                auto hit = min_hop.find(v);
                if (hit == min_hop.end()) {
                    min_hop.emplace(v, h + 1);
                    next_set.insert(v);
                    edge_kept[idx] = 1;
                } else if (hit->second == h + 1) {
                    /* Diamond / parallel forward edge at the exact next layer. */
                    edge_kept[idx] = 1;
                }
            }
        }
        frontier.assign(next_set.begin(), next_set.end());
    }

    struct ReachEdge {
        std::string dst;
        double      eff_weight = 0.0;
    };
    std::map<std::string, std::vector<ReachEdge>> reach_adj;
    for (size_t i = 0; i < active_pool.size(); ++i) {
        if (edge_kept[i] != 0) {
            sub.active_edges.push_back(active_pool[i].edge);
            reach_adj[active_pool[i].edge.src].push_back(
                ReachEdge{active_pool[i].edge.dst, active_pool[i].eff_weight});
        } else {
            ++sub.edges_decoy_pruned;
        }
    }

    for (auto& [node, outs] : reach_adj) {
        (void)node;
        std::sort(outs.begin(), outs.end(),
                  [](const ReachEdge& a, const ReachEdge& b) {
                      if (std::fabs(a.eff_weight - b.eff_weight) > 1e-12) {
                          return a.eff_weight > b.eff_weight;
                      }
                      return a.dst < b.dst;
                  });
    }

    /* Extract maximal non-backtracking chains via bounded cycle-safe DFS. */
    const double hop_decay = std::clamp(opts.decay_per_hop, 0.0, 1.0);
    std::vector<ActiveChain> raw_chains;
    std::set<std::vector<std::string>> seen_paths;
    size_t visits = 0;

    std::vector<std::string> path;
    std::set<std::string>    on_path;
    auto dfs = [&](auto& self, const std::string& u, uint32_t hops, double score) -> void {
        if (visits >= kMaxDfsVisits || raw_chains.size() >= kMaxRawChains) return;
        ++visits;

        bool extended = false;
        if (hops < opts.max_hops) {
            const auto ait = reach_adj.find(u);
            if (ait != reach_adj.end()) {
                for (const ReachEdge& e : ait->second) {
                    if (on_path.count(e.dst) != 0) continue;
                    extended = true;
                    path.push_back(e.dst);
                    on_path.insert(e.dst);
                    self(self, e.dst, hops + 1, score * hop_decay * e.eff_weight);
                    on_path.erase(e.dst);
                    path.pop_back();
                    if (visits >= kMaxDfsVisits || raw_chains.size() >= kMaxRawChains) return;
                }
            }
        }
        if (!extended && hops >= 1) {
            if (seen_paths.insert(path).second) {
                raw_chains.push_back(ActiveChain{path, hops, score});
            }
        }
    };

    for (const std::string& s : seed_set) {
        if (visits >= kMaxDfsVisits || raw_chains.size() >= kMaxRawChains) break;
        path.clear();
        on_path.clear();
        path.push_back(s);
        on_path.insert(s);
        dfs(dfs, s, 0u, 1.0);
    }

    std::sort(raw_chains.begin(), raw_chains.end(),
              [](const ActiveChain& a, const ActiveChain& b) {
                  if (a.hops != b.hops) return a.hops > b.hops;
                  if (std::fabs(a.score - b.score) > 1e-12) return a.score > b.score;
                  return a.nodes < b.nodes;
              });
    if (raw_chains.size() > kMaxChains) raw_chains.resize(kMaxChains);
    sub.chains = std::move(raw_chains);
    return sub;
}

std::string SynapseGraph::render_compact_facts(const ReachableSubgraph& sub,
                                               uint64_t at_time) const {
    std::string out = "Active at t=" + std::to_string(at_time) + ":\n";
    if (!sub.chains.empty()) {
        for (const ActiveChain& ch : sub.chains) {
            if (ch.nodes.size() < 2) continue;
            if (ch.hops == 1 && ch.nodes.size() == 2) {
                out += "Active: " + ch.nodes[0] + " -> " + ch.nodes[1] + "\n";
            } else {
                out += "Chain: ";
                for (size_t i = 0; i < ch.nodes.size(); ++i) {
                    if (i != 0) out += " -> ";
                    out += ch.nodes[i];
                }
                out.push_back('\n');
            }
        }
    } else if (!sub.active_edges.empty()) {
        for (const BiTemporalEdge& e : sub.active_edges) {
            out += "Active: " + e.src + " -> " + e.dst + "\n";
        }
    } else {
        out += "None\n";
    }
    if (!sub.expired_targets.empty()) {
        out += "Expired: ";
        for (size_t i = 0; i < sub.expired_targets.size(); ++i) {
            if (i != 0) out += ", ";
            out += sub.expired_targets[i];
        }
        out.push_back('\n');
    }
    return out;
}

/* ============================================================================
 * Wilsonian RG Kron-Schur spectral coarse-graining (K3)
 * ========================================================================== */

namespace {

using SparseRow = std::vector<std::pair<size_t, double>>;

double dot_vec(const std::vector<double>& a, const std::vector<double>& b) {
    double s = 0.0;
    for (size_t i = 0; i < a.size(); ++i) s += a[i] * b[i];
    return s;
}

void sparse_matvec(const std::vector<SparseRow>& A,
                   const std::vector<double>& x,
                   std::vector<double>& y) {
    y.assign(A.size(), 0.0);
    for (size_t i = 0; i < A.size(); ++i) {
        double sum = 0.0;
        for (const auto& [j, v] : A[i]) sum += v * x[j];
        y[i] = sum;
    }
}

/* Conjugate Gradient solver for symmetric positive-definite sparse matrix A. */
struct CgSolveResult {
    std::vector<double> x;
    double              rel_residual = 0.0;
    uint32_t            iters        = 0;
    bool                converged    = false;
};

CgSolveResult solve_cg_sparse(const std::vector<SparseRow>& A,
                              const std::vector<double>& b,
                              double tol,
                              uint32_t max_iters) {
    const size_t n = A.size();
    CgSolveResult res;
    res.x.assign(n, 0.0);
    if (n == 0) {
        res.converged = true;
        return res;
    }
    const double b_norm = std::sqrt(dot_vec(b, b));
    if (b_norm <= 1e-15) {
        res.converged = true;
        return res;
    }

    std::vector<double> r = b;
    std::vector<double> p = r;
    std::vector<double> Ap;
    double rs_old = dot_vec(r, r);
    const double eff_tol = std::max(1e-14, tol);

    for (uint32_t iter = 0; iter < max_iters; ++iter) {
        sparse_matvec(A, p, Ap);
        const double pAp = dot_vec(p, Ap);
        if (std::fabs(pAp) <= 1e-30) break;
        const double alpha = rs_old / pAp;
        for (size_t i = 0; i < n; ++i) {
            res.x[i] += alpha * p[i];
            r[i]     -= alpha * Ap[i];
        }
        const double rs_new = dot_vec(r, r);
        res.iters = iter + 1;
        res.rel_residual = std::sqrt(rs_new) / b_norm;
        if (res.rel_residual <= eff_tol) {
            res.converged = true;
            return res;
        }
        const double beta = rs_new / rs_old;
        for (size_t i = 0; i < n; ++i) p[i] = r[i] + beta * p[i];
        rs_old = rs_new;
    }
    res.rel_residual = std::sqrt(rs_old) / b_norm;
    res.converged = res.rel_residual <= eff_tol;
    return res;
}

} // namespace

RgCompactResult rg_compact_context(const std::vector<RgChunkNode>& nodes,
                                   const std::vector<RgEdge>& edges,
                                   const RgCompactOptions& opts) {
    RgCompactResult result;
    if (nodes.empty()) {
        result.nodata = "NODATA:rg-no-nodes";
        return result;
    }

    std::vector<size_t> ir_idx;
    std::vector<size_t> uv_idx;
    std::vector<int>    part_pos(nodes.size(), -1);
    std::vector<char>   is_ir(nodes.size(), 0);
    for (size_t i = 0; i < nodes.size(); ++i) {
        if (nodes[i].relevant_ir) {
            part_pos[i] = static_cast<int>(ir_idx.size());
            ir_idx.push_back(i);
            is_ir[i] = 1;
        } else {
            part_pos[i] = static_cast<int>(uv_idx.size());
            uv_idx.push_back(i);
        }
    }
    if (ir_idx.empty()) {
        result.nodata = "NODATA:rg-no-ir-nodes";
        return result;
    }

    const size_t n_ir = ir_idx.size();
    const size_t n_uv = uv_idx.size();
    const double kappa = std::max(1e-6, std::isfinite(opts.kappa) ? opts.kappa : 0.5);
    const double k2    = kappa * kappa;

    /* Assemble full Laplacian diagonals and partitioned sparse blocks. */
    std::vector<double> diag_full(nodes.size(), k2);
    std::vector<std::map<size_t, double>> h_ii_map(n_ir);
    std::vector<std::map<size_t, double>> h_uu_map(n_uv);
    std::vector<std::map<size_t, double>> h_ui_map(n_uv);
    std::vector<std::map<size_t, double>> h_iu_map(n_ir);

    for (const RgEdge& e : edges) {
        if (e.u >= nodes.size() || e.v >= nodes.size() || e.u == e.v) continue;
        if (!(std::isfinite(e.coupling) && e.coupling > 0.0)) continue;
        const double w = e.coupling;
        diag_full[e.u] += w;
        diag_full[e.v] += w;
        const size_t pu = static_cast<size_t>(part_pos[e.u]);
        const size_t pv = static_cast<size_t>(part_pos[e.v]);
        if (is_ir[e.u] && is_ir[e.v]) {
            h_ii_map[pu][pv] -= w;
            h_ii_map[pv][pu] -= w;
        } else if (!is_ir[e.u] && !is_ir[e.v]) {
            h_uu_map[pu][pv] -= w;
            h_uu_map[pv][pu] -= w;
        } else if (is_ir[e.u] && !is_ir[e.v]) {
            h_iu_map[pu][pv] -= w;
            h_ui_map[pv][pu] -= w;
        } else {
            h_ui_map[pu][pv] -= w;
            h_iu_map[pv][pu] -= w;
        }
    }

    for (size_t a = 0; a < n_ir; ++a) h_ii_map[a][a] += diag_full[ir_idx[a]];
    for (size_t p = 0; p < n_uv; ++p) h_uu_map[p][p] += diag_full[uv_idx[p]];

    auto to_sparse = [](const std::vector<std::map<size_t, double>>& maps) {
        std::vector<SparseRow> rows(maps.size());
        for (size_t i = 0; i < maps.size(); ++i) {
            rows[i].reserve(maps[i].size());
            for (const auto& [j, v] : maps[i]) rows[i].emplace_back(j, v);
        }
        return rows;
    };

    const std::vector<SparseRow> H_II = to_sparse(h_ii_map);
    const std::vector<SparseRow> H_UU = to_sparse(h_uu_map);
    const std::vector<SparseRow> H_IU = to_sparse(h_iu_map);

    /* Initialize S_eff = H_II. */
    result.schur_complement.assign(n_ir, std::vector<double>(n_ir, 0.0));
    for (size_t a = 0; a < n_ir; ++a) {
        for (const auto& [b, v] : H_II[a]) {
            result.schur_complement[a][b] = v;
        }
    }

    bool all_converged = true;
    double max_res = 0.0;
    uint32_t total_iters = 0;

    /* Kron-Schur reduction: S_eff = H_II - H_IU * H_UU^-1 * H_UI. */
    if (n_uv > 0) {
        std::vector<double> rhs(n_uv, 0.0);
        for (size_t a = 0; a < n_ir; ++a) {
            std::fill(rhs.begin(), rhs.end(), 0.0);
            for (const auto& [p, v] : H_IU[a]) rhs[p] = v;
            const CgSolveResult sol =
                solve_cg_sparse(H_UU, rhs, opts.cg_tol, opts.cg_max_iters);
            all_converged = all_converged && sol.converged;
            max_res       = std::max(max_res, sol.rel_residual);
            total_iters  += sol.iters;

            for (size_t b = 0; b < n_ir; ++b) {
                double dot = 0.0;
                for (const auto& [p, v] : H_IU[b]) dot += v * sol.x[p];
                result.schur_complement[b][a] -= dot;
            }
        }
        /* Symmetrize numerically. */
        for (size_t a = 0; a < n_ir; ++a) {
            for (size_t b = a + 1; b < n_ir; ++b) {
                const double sym = 0.5 * (result.schur_complement[a][b] +
                                          result.schur_complement[b][a]);
                result.schur_complement[a][b] = sym;
                result.schur_complement[b][a] = sym;
            }
        }
    }

    /* Screened IR resolve: (L_II + kappa^2 I) * phi = m_I. */
    std::vector<std::map<size_t, double>> l_ii_screened(n_ir);
    for (size_t a = 0; a < n_ir; ++a) l_ii_screened[a][a] = k2;
    for (const RgEdge& e : edges) {
        if (e.u >= nodes.size() || e.v >= nodes.size() || e.u == e.v) continue;
        if (!is_ir[e.u] || !is_ir[e.v]) continue;
        if (!(std::isfinite(e.coupling) && e.coupling > 0.0)) continue;
        const size_t pu = static_cast<size_t>(part_pos[e.u]);
        const size_t pv = static_cast<size_t>(part_pos[e.v]);
        l_ii_screened[pu][pu] += e.coupling;
        l_ii_screened[pv][pv] += e.coupling;
        l_ii_screened[pu][pv] -= e.coupling;
        l_ii_screened[pv][pu] -= e.coupling;
    }
    const std::vector<SparseRow> L_II_op = to_sparse(l_ii_screened);
    std::vector<double> mass_ir(n_ir, 0.0);
    for (size_t a = 0; a < n_ir; ++a) mass_ir[a] = nodes[ir_idx[a]].mass;
    const CgSolveResult phi_sol =
        solve_cg_sparse(L_II_op, mass_ir, opts.cg_tol, opts.cg_max_iters);
    all_converged = all_converged && phi_sol.converged;
    max_res       = std::max(max_res, phi_sol.rel_residual);
    total_iters  += phi_sol.iters;

    result.residual_norm = max_res;
    result.cg_iters      = total_iters;
    result.converged     = all_converged;

    result.digest.reserve(n_ir);
    for (size_t a = 0; a < n_ir; ++a) {
        const RgChunkNode& node = nodes[ir_idx[a]];
        RgDigestEntry entry;
        entry.chunk_id = node.chunk_id;
        entry.sha256   = node.sha256.empty()
                             ? cyber::core::sha256_hex(node.chunk_id)
                             : node.sha256;
        entry.is_ir              = true;
        entry.self_coupling      = result.schur_complement[a][a];
        entry.screened_potential = phi_sol.x[a];
        double off = 0.0;
        for (size_t b = 0; b < n_ir; ++b) {
            if (b != a) off += std::fabs(result.schur_complement[a][b]);
        }
        entry.effective_coupling = off;
        result.digest.push_back(std::move(entry));
    }

    std::sort(result.digest.begin(), result.digest.end(),
              [](const RgDigestEntry& a, const RgDigestEntry& b) {
                  if (std::fabs(a.effective_coupling - b.effective_coupling) > 1e-12) {
                      return a.effective_coupling > b.effective_coupling;
                  }
                  return a.chunk_id < b.chunk_id;
              });
    if (opts.max_digest_entries > 0 && result.digest.size() > opts.max_digest_entries) {
        result.digest.resize(opts.max_digest_entries);
    }

    std::ostringstream oss;
    oss << std::fixed << std::setprecision(8);
    oss << "RG-KRON-SCHUR v1 kappa=" << kappa << " converged=" << (result.converged ? 1 : 0)
        << "\n";
    for (const RgDigestEntry& d : result.digest) {
        oss << d.chunk_id << "|" << d.sha256 << "|"
            << d.effective_coupling << "|" << d.self_coupling << "|"
            << d.screened_potential << "\n";
    }
    result.sha256 = cyber::core::sha256_hex(oss.str());
    return result;
}

/* ============================================================================
 * ByteRover 5-tier cheapest-exact memory router
 * ========================================================================== */

const char* memory_tier_name(MemoryTier tier) noexcept {
    switch (tier) {
        case MemoryTier::L0ExactCache:      return "L0-exact-cache";
        case MemoryTier::L1WorkingHot:      return "L1-working-hot";
        case MemoryTier::L2EpisodicWarm:    return "L2-episodic-warm";
        case MemoryTier::L3WorkspaceKgCold: return "L3-workspace-kg-cold";
        case MemoryTier::L4ExternalWeb:     return "L4-external-web";
    }
    return "unknown";
}

MemoryTierRoute route_memory_tier(const MemoryTierQuery& q) noexcept {
    const bool fresh_ok =
        !q.needs_freshness || q.freshness_ttl_ns == 0 || q.age_ns <= q.freshness_ttl_ns;
    const bool conf_ok =
        std::isfinite(q.cached_confidence) && q.cached_confidence >= q.min_confidence;

    if (fresh_ok && conf_ok) {
        if (q.exact_cache_hit) {
            return MemoryTierRoute{MemoryTier::L0ExactCache, 0, true, "exact-cache-hit"};
        }
        if (q.in_working_hot) {
            return MemoryTierRoute{MemoryTier::L1WorkingHot, 1, true, "working-hot-hit"};
        }
        if (q.in_episodic_warm) {
            return MemoryTierRoute{MemoryTier::L2EpisodicWarm, 2, true, "episodic-warm-hit"};
        }
        if (q.in_workspace_kg) {
            return MemoryTierRoute{MemoryTier::L3WorkspaceKgCold, 3, true, "workspace-kg-hit"};
        }
    }

    if (q.external_allowed) {
        return MemoryTierRoute{
            MemoryTier::L4ExternalWeb, 4, false,
            (!fresh_ok ? "stale-requires-web"
                       : (!conf_ok ? "low-confidence-requires-web"
                                   : "miss-requires-web"))};
    }
    if (q.in_workspace_kg) {
        return MemoryTierRoute{MemoryTier::L3WorkspaceKgCold, 3, false,
                               "external-denied-fallback-kg"};
    }
    return MemoryTierRoute{MemoryTier::L3WorkspaceKgCold, 3, false,
                           "NODATA:no-exact-tier-and-external-denied"};
}

/* ============================================================================
 * BoR adaptive tool shortlisting (REQ-33-19)
 * ========================================================================== */

BorShortlist bor_shortlist_tools(std::string_view task,
                                 const std::vector<ToolCandidate>& candidates,
                                 const BorShortlistOptions& options) {
    BorShortlist out;
    const auto canonical_sha = [&out] {
        std::string canon = "bor-v1\n";
        for (const std::string& id : out.tools_offered) canon += id + "\n";
        out.shortlist_sha256 = cyber::core::sha256_hex(canon);
    };
    /* Fail closed on a missing task: an empty query has no bits to offer over
     * random, so every tool is excluded with one typed reason instead of
     * silently returning a cost-ordered menu that looks shortlisted. */
    bool task_empty = true;
    for (const char c : task) {
        if (!std::isspace(static_cast<unsigned char>(c))) {
            task_empty = false;
            break;
        }
    }
    if (task_empty) {
        out.nodata = "NODATA:bor-empty-task";
        for (const ToolCandidate& candidate : candidates) {
            BorToolChoice c;
            c.id = candidate.id;
            c.reason = out.nodata;
            out.ranked.push_back(std::move(c));
        }
        std::stable_sort(out.ranked.begin(), out.ranked.end(),
                         [](const BorToolChoice& a, const BorToolChoice& b) {
                             return a.id < b.id;
                         });
        canonical_sha();
        return out;
    }
    const auto terms = [](std::string_view s) {
        std::vector<std::string> words;
        std::string cur;
        for (const unsigned char c : s) {
            if (std::isalnum(c)) {
                cur.push_back(static_cast<char>(std::tolower(c)));
            } else if (!cur.empty()) {
                words.push_back(cur);
                cur.clear();
            }
        }
        if (!cur.empty()) words.push_back(cur);
        return words;
    };
    const auto is_stop = [](const std::string& w) {
        static const std::set<std::string> kStop = {
            "a", "an", "the", "of", "to", "in", "on", "for", "and", "or", "is",
            "it", "this", "that", "with", "from", "by", "as", "at", "be", "do"};
        return kStop.count(w) != 0;
    };

    std::set<std::string> task_terms;
    for (const std::string& w : terms(task)) {
        if (!is_stop(w)) task_terms.insert(w);
    }

    const std::size_t n = candidates.size();
    std::vector<double> raw(n, 0.0);
    std::vector<std::set<std::string>> tags(n);
    /* A candidate is malformed when it has no stable id or repeats one: the
     * menu and its digest could not name it unambiguously. Malformed entries
     * are typed individually and never offered. */
    std::vector<std::string> invalid(n);
    std::set<std::string> seen_ids;
    for (std::size_t i = 0; i < n; ++i) {
        if (candidates[i].id.empty()) {
            invalid[i] = "NODATA:tool-id-empty";
        } else if (!seen_ids.insert(candidates[i].id).second) {
            invalid[i] = "NODATA:tool-id-duplicate";
        }
    }
    for (std::size_t i = 0; i < n; ++i) {
        std::set<std::string> mentions;
        for (const std::string& w : terms(candidates[i].summary)) {
            if (!is_stop(w)) mentions.insert(w);
        }
        for (const std::string& t : candidates[i].tags) {
            for (const std::string& w : terms(t)) {
                if (!is_stop(w)) {
                    mentions.insert(w);
                    tags[i].insert(w);
                }
            }
        }
        std::size_t matched = 0;
        for (const std::string& m : mentions) {
            if (task_terms.count(m) != 0) ++matched;
        }
        /* One identity bit for being a distinct tool, plus task relevance. */
        raw[i] = 1.0 + options.relevance_weight * static_cast<double>(matched);
    }

    std::vector<bool> selected(n, false);
    std::vector<double> chosen_score(n, 0.0);
    std::vector<double> chosen_penalty(n, 0.0);
    std::set<std::string> selected_tags;
    const std::size_t cap = options.max_tools;
    while (out.tools_offered.size() < cap) {
        std::size_t best = n;
        double best_score = 0.0;
        double best_penalty = 0.0;
        for (std::size_t i = 0; i < n; ++i) {
            if (selected[i] || !candidates[i].available ||
                !invalid[i].empty()) {
                continue;
            }
            std::size_t shared = 0;
            for (const std::string& t : tags[i]) {
                if (selected_tags.count(t) != 0) ++shared;
            }
            const double penalty =
                options.overlap_penalty * static_cast<double>(shared);
            const double score = raw[i] - options.cost_weight *
                                               static_cast<double>(candidates[i].token_cost) -
                                 penalty;
            if (best == n || score > best_score ||
                (score == best_score && candidates[i].id < candidates[best].id)) {
                best = i;
                best_score = score;
                best_penalty = penalty;
            }
        }
        if (best == n) break;
        if (best_score < options.min_score) break;
        selected[best] = true;
        chosen_score[best] = best_score;
        chosen_penalty[best] = best_penalty;
        out.tools_offered.push_back(candidates[best].id);
        out.bor_score += best_score;
        out.overlap_penalty_max =
            std::max(out.overlap_penalty_max, best_penalty);
        for (const std::string& t : tags[best]) selected_tags.insert(t);
    }

    for (std::size_t i = 0; i < n; ++i) {
        BorToolChoice c;
        c.id = candidates[i].id;
        if (!invalid[i].empty()) {
            c.reason = invalid[i];
        } else if (!candidates[i].available) {
            c.reason = candidates[i].nodata_reason.empty()
                           ? std::string("NODATA:tool-unavailable")
                           : candidates[i].nodata_reason;
        } else if (candidates[i].id.empty()) {
            c.reason = "NODATA:tool-id-empty";
        } else if (selected[i]) {
            c.selected = true;
            c.bor_score = chosen_score[i];
            c.overlap_penalty = chosen_penalty[i];
            c.reason = "selected";
        } else {
            std::size_t shared = 0;
            for (const std::string& t : tags[i]) {
                if (selected_tags.count(t) != 0) ++shared;
            }
            c.overlap_penalty = options.overlap_penalty * static_cast<double>(shared);
            c.bor_score = raw[i] - options.cost_weight *
                                       static_cast<double>(candidates[i].token_cost) -
                          c.overlap_penalty;
            c.reason = out.tools_offered.size() >= cap ? "excluded:cap"
                                                      : "excluded:min-score";
        }
        out.ranked.push_back(std::move(c));
    }
    std::stable_sort(out.ranked.begin(), out.ranked.end(),
                     [](const BorToolChoice& a, const BorToolChoice& b) {
                         if (a.selected != b.selected) return a.selected;
                         if (a.bor_score != b.bor_score) return a.bor_score > b.bor_score;
                         return a.id < b.id;
                     });

    canonical_sha();
    std::size_t valid = 0;
    for (std::size_t i = 0; i < n; ++i) {
        if (invalid[i].empty()) ++valid;
    }
    if (n == 0) {
        out.nodata = "NODATA:bor-no-tools";
    } else if (valid == 0) {
        out.nodata = "NODATA:bor-catalog-malformed";
    } else if (out.tools_offered.empty()) {
        out.nodata = "NODATA:bor-no-tool-above-threshold";
    }
    return out;
}

} // namespace cyber::context
