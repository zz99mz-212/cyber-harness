#include "cyber/decompose.hpp"

#include <algorithm>
#include <iterator>
#include <sstream>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <utility>

#include "cyber/core.hpp"
#include "cyber/tokenizer.hpp"

namespace cyber::decomp {
namespace {

constexpr char kUnitSep = '\x1f';
constexpr char kRecordSep = '\x1e';
constexpr std::size_t kIdShaPrefix = 12;

std::string content_sha(const Unit& unit) {
    std::string material;
    material.append(unit.kind);
    material.push_back(kUnitSep);
    material.append(unit.text);
    material.push_back(kUnitSep);
    material.append(unit.acceptance);
    return core::sha256_hex(std::string_view(material));
}

std::string child_id(const std::string& parent_id, std::size_t index, const Unit& child) {
    std::string id = parent_id;
    id.push_back('/');
    id.append(std::to_string(index));
    id.push_back('-');
    id.append(content_sha(child).substr(0, kIdShaPrefix));
    return id;
}

void push_dep(std::vector<std::string>& deps, const std::string& dep) {
    if (dep.empty()) return;
    if (std::find(deps.begin(), deps.end(), dep) == deps.end()) deps.push_back(dep);
}

const char* display_kind(const Unit& unit) {
    return unit.kind.empty() ? "Unit" : unit.kind.c_str();
}

std::string one_line(const std::string& text, std::size_t cap = 120) {
    std::string out;
    out.reserve(std::min(text.size(), cap));
    for (char c : text) {
        if (out.size() >= cap) {
            out.append("...");
            break;
        }
        out.push_back((c == '\n' || c == '\r' || c == '\t') ? ' ' : c);
    }
    return out;
}

/* Canonical digest: every visited unit (id, kind, text, deps, atomic,
 * acceptance) in pre-order, then every NODATA entry, then the root verdict.
 * Field framing makes the serialization unambiguous. The sha256 field itself
 * is never part of the material. */
std::string canonical_sha(const DecompositionResult& result) {
    std::string material;
    const auto field = [&material](std::string_view key, std::string_view value) {
        material.append(key);
        material.push_back('=');
        material.append(value);
        material.push_back(kRecordSep);
    };
    field("ok", result.ok ? "1" : "0");
    for (const Unit& unit : result.all) {
        field("unit.id", unit.id);
        field("unit.kind", unit.kind);
        field("unit.text", unit.text);
        for (const std::string& dep : unit.deps) field("unit.dep", dep);
        field("unit.atomic", unit.atomic ? "1" : "0");
        field("unit.acceptance", unit.acceptance);
    }
    for (const std::string& entry : result.nodata) field("nodata", entry);
    return core::sha256_hex(std::string_view(material));
}

struct Visit {
    bool              accepted = false;
    std::vector<Unit> leaves; /* accepted atomic descendants, pre-order */
};

class Walker {
public:
    Walker(const Decomposer& decomposer,
           const AtomicPredicate& is_atomic,
           const RecompositionCheck& recomposes,
           const DecomposeLimits& limits,
           DecompositionResult& result)
        : decomposer_(decomposer),
          is_atomic_(is_atomic),
          recomposes_(recomposes),
          limits_(limits),
          result_(result) {}

    Visit visit(const Unit& unit, std::size_t depth) {
        result_.all.push_back(unit);

        if (unit.atomic || (is_atomic_ && is_atomic_(unit))) {
            Visit leaf;
            leaf.accepted = true;
            leaf.leaves.push_back(unit);
            return leaf;
        }

        if (depth >= limits_.max_depth) {
            result_.nodata.push_back("NODATA:max-depth:" + unit.id);
            return {};
        }
        if (!decomposer_) {
            result_.nodata.push_back("NODATA:undecomposable:" + unit.id);
            return {};
        }

        std::vector<Unit> children = decomposer_(unit);
        if (children.empty()) {
            result_.nodata.push_back("NODATA:undecomposable:" + unit.id);
            return {};
        }

        bool truncated = false;
        if (children.size() > limits_.max_parallel_branches) {
            const std::size_t dropped = children.size() - limits_.max_parallel_branches;
            result_.nodata.push_back("NODATA:max-branches:" + unit.id + ":" +
                                     std::to_string(dropped));
            children.resize(limits_.max_parallel_branches);
            truncated = true;
        }

        Visit parent;
        bool all_children_accepted = true;
        std::string previous_id;

        for (std::size_t index = 0; index < children.size(); ++index) {
            if (result_.all.size() >= limits_.max_units) {
                if (!units_exhausted_) {
                    result_.nodata.push_back("NODATA:max-units");
                    units_exhausted_ = true;
                }
                truncated = true;
                break;
            }

            Unit child = std::move(children[index]);
            child.id = child_id(unit.id, index, child);
            std::vector<std::string> deps;
            push_dep(deps, unit.id);                 /* containment */
            if (index > 0) push_dep(deps, previous_id); /* sibling order */
            for (const std::string& declared : child.deps) push_dep(deps, declared);
            child.deps = std::move(deps);
            previous_id = child.id;

            Visit sub = visit(child, depth + 1);
            if (!sub.accepted) {
                all_children_accepted = false;
                continue;
            }
            parent.leaves.insert(parent.leaves.end(),
                                 std::make_move_iterator(sub.leaves.begin()),
                                 std::make_move_iterator(sub.leaves.end()));
        }

        /* A truncated parent is incomplete: the limit entry is its typed
         * reason, so no recomposition verdict is fabricated on top of it. */
        if (truncated) return {};

        /* An unresolved child already typed its absence; the parent is not
         * accepted and is not double-typed. */
        if (!all_children_accepted || parent.leaves.empty()) return {};

        if (recomposes_ && !recomposes_(unit, parent.leaves)) {
            result_.nodata.push_back("NODATA:recomposition-unproven:" + unit.id);
            return {};
        }

        parent.accepted = true;
        return parent;
    }

    bool units_exhausted() const noexcept { return units_exhausted_; }

private:
    const Decomposer&         decomposer_;
    const AtomicPredicate&    is_atomic_;
    const RecompositionCheck& recomposes_;
    const DecomposeLimits&    limits_;
    DecompositionResult&      result_;
    bool                      units_exhausted_ = false;
};

} // namespace

const char* to_string(UnitKind kind) noexcept {
    switch (kind) {
        case UnitKind::Goal:     return "Goal";
        case UnitKind::Plan:     return "Plan";
        case UnitKind::Function: return "Function";
        case UnitKind::Repo:     return "Repo";
        case UnitKind::Failure:  return "Failure";
        case UnitKind::Document: return "Document";
        case UnitKind::Count:    break;
    }
    return "Unknown";
}

DecompositionResult decompose(const Unit& root,
                              Decomposer decomposer,
                              AtomicPredicate is_atomic,
                              RecompositionCheck recomposes,
                              const DecomposeLimits& limits) {
    DecompositionResult result;

    Unit start = root;
    if (start.id.empty()) {
        start.id = "root-" + content_sha(start).substr(0, kIdShaPrefix);
    }

    Walker walker(decomposer, is_atomic, recomposes, limits, result);
    Visit visited = walker.visit(start, 0);
    if (visited.accepted) {
        result.leaves = std::move(visited.leaves);
        result.ok = result.nodata.empty();
    }
    result.sha256 = canonical_sha(result);
    return result;
}

std::string to_markdown(const DecompositionResult& result) {
    std::ostringstream out;
    out << "# Decomposition\n\n";
    out << "- ok: " << (result.ok ? "true" : "false") << "\n";
    out << "- sha256: " << result.sha256 << "\n";
    out << "- units: " << result.all.size() << "\n";
    out << "- leaves: " << result.leaves.size() << "\n";

    if (result.all.empty()) {
        out << "\n_(no units)_\n";
    } else {
        /* Rebuild the tree from the deps[0] == parent invariant. */
        std::unordered_map<std::string, std::vector<std::size_t>> children;
        for (std::size_t index = 1; index < result.all.size(); ++index) {
            const std::vector<std::string>& deps = result.all[index].deps;
            const std::string parent = deps.empty() ? std::string() : deps.front();
            children[parent].push_back(index);
        }

        out << "\n## Tree\n\n";
        std::vector<bool> rendered(result.all.size(), false);
        std::vector<std::pair<std::size_t, std::size_t>> stack{{0, 0}};
        while (!stack.empty()) {
            const auto [index, depth] = stack.back();
            stack.pop_back();
            if (index >= result.all.size() || rendered[index]) continue;
            rendered[index] = true;
            const Unit& unit = result.all[index];
            out << std::string(depth * 2, ' ') << "- [" << display_kind(unit) << "] "
                << unit.id;
            if (unit.atomic) out << " (atomic)";
            if (!unit.text.empty()) out << " :: " << one_line(unit.text);
            out << "\n";
            auto it = children.find(unit.id);
            if (it != children.end()) {
                for (auto rit = it->second.rbegin(); rit != it->second.rend(); ++rit) {
                    stack.push_back({*rit, depth + 1});
                }
            }
        }
        /* Defensive: a unit whose parent edge is dangling is still shown. */
        for (std::size_t index = 0; index < result.all.size(); ++index) {
            if (rendered[index]) continue;
            const Unit& unit = result.all[index];
            out << "- [detached] [" << display_kind(unit) << "] " << unit.id
                << " :: " << one_line(unit.text) << "\n";
        }
    }

    if (!result.nodata.empty()) {
        out << "\n## NODATA\n\n";
        for (const std::string& entry : result.nodata) out << "- " << entry << "\n";
    }
    return out.str();
}

/* ============================================================================
 * 2. Token-bounded slicing (Plan 31 §5.4)
 * ========================================================================== */

namespace {

struct TokenSpan {
    std::size_t begin = 0;
    std::size_t end   = 0;
};

/* Recover the byte span of every token from the tokenizer's lossless split:
 * walking the returned tokens in order must reproduce the target exactly. */
bool token_spans(std::string_view target, const std::vector<std::string>& tokens,
                 std::vector<TokenSpan>& spans) {
    spans.clear();
    spans.reserve(tokens.size());
    std::size_t cursor = 0;
    for (const std::string& token : tokens) {
        if (token.empty() || token.size() > target.size() - cursor) return false;
        if (target.compare(cursor, token.size(), token) != 0) return false;
        spans.push_back({cursor, cursor + token.size()});
        cursor += token.size();
    }
    return cursor == target.size();
}

/* Every byte offset at which a line begins (offset 0, and every offset right
 * after '\n'). The scan is split over a FIXED 64-chunk byte layout; each chunk
 * appends its offsets in increasing order and the chunks are concatenated in
 * index order, so the merged list is bit-identical for every worker count. */
std::vector<std::size_t> line_start_offsets(std::string_view text, std::size_t workers) {
    std::vector<std::size_t> starts;
    if (text.empty()) return starts;
    starts.push_back(0);

    constexpr std::size_t kChunks = 64;
    const std::size_t chunks = std::min(kChunks, text.size());
    std::vector<std::vector<std::size_t>> parts(chunks);

    const auto run_chunk = [&](std::size_t chunk) {
        const std::size_t lo = chunk * text.size() / chunks;
        const std::size_t hi = (chunk + 1) * text.size() / chunks;
        for (std::size_t i = std::max<std::size_t>(lo, 1); i < hi; ++i) {
            if (text[i - 1] == '\n') parts[chunk].push_back(i);
        }
    };

    const std::size_t width =
        std::min<std::size_t>(std::max<std::size_t>(workers, 1), chunks);
    if (width <= 1) {
        for (std::size_t chunk = 0; chunk < chunks; ++chunk) run_chunk(chunk);
    } else {
        std::vector<std::thread> pool;
        pool.reserve(width);
        for (std::size_t worker = 0; worker < width; ++worker) {
            pool.emplace_back([&, worker]() {
                for (std::size_t chunk = worker; chunk < chunks; chunk += width) {
                    run_chunk(chunk);
                }
            });
        }
        for (std::thread& thread : pool) thread.join();
    }

    for (const std::vector<std::size_t>& part : parts) {
        starts.insert(starts.end(), part.begin(), part.end());
    }
    return starts;
}

/* First token whose begin is >= offset (spans are sorted and contiguous). */
std::size_t token_at_or_after(const std::vector<TokenSpan>& spans, std::size_t offset) {
    const auto it = std::lower_bound(
        spans.begin(), spans.end(), offset,
        [](const TokenSpan& span, std::size_t value) { return span.begin < value; });
    return static_cast<std::size_t>(it - spans.begin());
}

} // namespace

SliceResult slice_by_tokens(std::string_view target, const SliceLimits& limits,
                            const cyber::control::Tokenizer& tokenizer) {
    SliceResult result;
    result.workers = std::max<std::size_t>(limits.workers, 1);

    if (target.empty()) {
        result.reason = "NODATA:empty-target";
        return result;
    }
    if (limits.hole_cap_tokens == 0) {
        result.reason = "NODATA:zero-hole-cap";
        return result;
    }

    const std::vector<std::string> tokens = tokenizer.split(target);
    std::vector<TokenSpan> spans;
    if (!token_spans(target, tokens, spans)) {
        result.reason = "NODATA:tokenizer-not-lossless";
        return result;
    }
    result.total_tokens = spans.size();
    if (spans.empty()) { /* non-empty target cannot tokenize to nothing */
        result.reason = "NODATA:tokenizer-not-lossless";
        return result;
    }

    const std::vector<std::size_t> line_starts = line_start_offsets(target, result.workers);
    const std::size_t cap = limits.hole_cap_tokens;
    const std::size_t count = spans.size();

    std::size_t start = 0;
    while (start < count) {
        const std::size_t room = count - start;
        std::size_t end = (cap >= room) ? count : start + cap;

        if (end < count) {
            /* The cap boundary sits inside the target. Find the line that
             * contains it and back off to that line's first token boundary,
             * but only when the whole line fits one hole: a line longer than
             * the cap must be split somewhere, and splitting it at the cap is
             * the minimal choice. */
            const std::size_t boundary = spans[end].begin;
            const auto line = std::upper_bound(line_starts.begin(), line_starts.end(),
                                              boundary);
            const std::size_t line_start = *(line - 1);
            const std::size_t line_end =
                (line == line_starts.end()) ? target.size() : *line;
            const std::size_t first = token_at_or_after(spans, line_start);
            const std::size_t after = token_at_or_after(spans, line_end);
            if (first > start && after - first <= cap) end = first;
        }

        Slice slice;
        slice.begin = spans[start].begin;
        slice.end = spans[end - 1].end;
        slice.tokens = end - start;
        result.slices.push_back(slice);
        start = end;
    }

    result.ok = true;
    return result;
}

} // namespace cyber::decomp
