#include <algorithm>
#include <cstdio>
#include <string>
#include <string_view>
#include <vector>

#include "cyber/decompose.hpp"
#include "cyber/tokenizer.hpp"

using cyber::decomp::AtomicPredicate;
using cyber::decomp::DecomposeLimits;
using cyber::decomp::Decomposer;
using cyber::decomp::DecompositionResult;
using cyber::decomp::RecompositionCheck;
using cyber::decomp::Slice;
using cyber::decomp::SliceLimits;
using cyber::decomp::SliceResult;
using cyber::decomp::Unit;
using cyber::decomp::UnitKind;

namespace {

int failures = 0;

void check(bool ok, const std::string& what) {
    std::printf("%s %s\n", ok ? "ok  " : "FAIL", what.c_str());
    if (!ok) ++failures;
}

Unit make_unit(std::string text, std::string kind = "Goal", bool atomic = false) {
    Unit unit;
    unit.text = std::move(text);
    unit.kind = std::move(kind);
    unit.atomic = atomic;
    unit.acceptance = "observable:" + unit.text;
    return unit;
}

bool has_prefix(const std::vector<std::string>& entries, const std::string& prefix) {
    return std::any_of(entries.begin(), entries.end(), [&](const std::string& entry) {
        return entry.rfind(prefix, 0) == 0;
    });
}

bool contains(const std::string& haystack, const std::string& needle) {
    return haystack.find(needle) != std::string::npos;
}

// Goal -> Plan -> Function (atomic). Deterministic fake decomposer.
std::vector<Unit> ladder(const Unit& unit) {
    if (unit.kind == "Goal") {
        return {make_unit(unit.text + " / plan a", "Plan"),
                make_unit(unit.text + " / plan b", "Plan")};
    }
    if (unit.kind == "Plan") {
        return {make_unit(unit.text + " / fn 1", "Function"),
                make_unit(unit.text + " / fn 2", "Function")};
    }
    return {};
}

AtomicPredicate functions_are_atomic() {
    return [](const Unit& unit) { return unit.kind == "Function"; };
}

RecompositionCheck always_recomposes() {
    return [](const Unit& parent, const std::vector<Unit>& leaves) {
        return !parent.text.empty() && !leaves.empty();
    };
}

void test_ladder() {
    const Unit root = make_unit("ship the decomposer");
    const DecompositionResult result =
        cyber::decomp::decompose(root, ladder, functions_are_atomic(), always_recomposes());

    check(result.ok, "ladder: root accepted");
    check(result.nodata.empty(), "ladder: no NODATA");
    check(result.all.size() == 7, "ladder: 1 goal + 2 plans + 4 functions visited");
    check(result.leaves.size() == 4, "ladder: four atomic leaves");
    check(result.sha256.size() == 64, "ladder: sha256 is 64 hex");

    bool all_atomic = std::all_of(result.leaves.begin(), result.leaves.end(),
                                  [](const Unit& unit) { return unit.atomic
                                            || unit.kind == "Function"; });
    check(all_atomic, "ladder: every leaf is atomic");

    // Containment invariant: deps[0] is the parent, deps[1] the previous sibling.
    const Unit& first_plan = result.all[1];
    check(first_plan.deps.size() >= 1 && first_plan.deps[0] == result.all[0].id,
          "ladder: first child depends on its parent");
    const Unit& second_plan = result.all[4];
    check(second_plan.kind == "Plan", "ladder: second plan is at pre-order index 4");
    check(second_plan.deps.size() >= 2 && second_plan.deps[1] == first_plan.id,
          "ladder: second child is sequenced after the first");

    // Determinism: same inputs, same ids and digest.
    const DecompositionResult again =
        cyber::decomp::decompose(root, ladder, functions_are_atomic(), always_recomposes());
    check(again.sha256 == result.sha256, "ladder: digest is deterministic");
    bool same_ids = again.all.size() == result.all.size();
    for (std::size_t i = 0; same_ids && i < result.all.size(); ++i) {
        same_ids = again.all[i].id == result.all[i].id;
    }
    check(same_ids, "ladder: ids are deterministic");
}

void test_undecomposable_is_never_atomic() {
    const Unit root = make_unit("opaque goal");
    const Decomposer empty = [](const Unit&) { return std::vector<Unit>{}; };
    const DecompositionResult result =
        cyber::decomp::decompose(root, empty, AtomicPredicate{}, RecompositionCheck{});

    check(!result.ok, "undecomposable: not ok");
    check(result.leaves.empty(), "undecomposable: never promoted to a leaf");
    check(result.all.size() == 1, "undecomposable: root still visited");
    check(has_prefix(result.nodata, "NODATA:undecomposable:" + root.id),
          "undecomposable: typed NODATA");

    const DecompositionResult missing =
        cyber::decomp::decompose(root, Decomposer{}, AtomicPredicate{}, RecompositionCheck{});
    check(has_prefix(missing.nodata, "NODATA:undecomposable:" + root.id),
          "undecomposable: no decomposer is typed, not atomic");
}

void test_recomposition_unproven() {
    const Unit root = make_unit("goal with a bad split");
    const Decomposer split = [](const Unit& unit) {
        if (unit.kind != "Goal") return std::vector<Unit>{};
        return std::vector<Unit>{make_unit(unit.text + " / atom 1", "Plan", true),
                make_unit(unit.text + " / atom 2", "Plan", true)};
    };
    const RecompositionCheck never = [](const Unit&, const std::vector<Unit>&) {
        return false;
    };
    const DecompositionResult result =
        cyber::decomp::decompose(root, split, AtomicPredicate{}, never);

    check(!result.ok, "recomposition: unproven parent is not ok");
    check(result.leaves.empty(), "recomposition: unproven leaves are not accepted");
    check(has_prefix(result.nodata, "NODATA:recomposition-unproven:" + root.id),
          "recomposition: typed NODATA");

    const RecompositionCheck sees_leaves = [](const Unit&, const std::vector<Unit>& leaves) {
        return leaves.size() == 2;
    };
    const DecompositionResult proven =
        cyber::decomp::decompose(root, split, AtomicPredicate{}, sees_leaves);
    check(proven.ok && proven.leaves.size() == 2,
          "recomposition: check receives the leaves and can accept");
}

void test_depth_cap() {
    const Unit root = make_unit("deep goal");
    DecomposeLimits limits;
    limits.max_depth = 1;
    const DecompositionResult result = cyber::decomp::decompose(
        root, ladder, functions_are_atomic(), always_recomposes(), limits);

    check(!result.ok, "depth: truncated result is not ok");
    check(result.all.size() == 3, "depth: root + two plans");
    check(has_prefix(result.nodata, "NODATA:max-depth:"),
          "depth: typed max-depth");

    const DecompositionResult again = cyber::decomp::decompose(
        root, ladder, functions_are_atomic(), always_recomposes(), limits);
    check(again.sha256 == result.sha256,
          "depth: a bounded decomposition is deterministic");
    check(again.nodata == result.nodata,
          "depth: the typed truncation is deterministic");
}

void test_unit_cap() {
    const Unit root = make_unit("wide goal");
    const Decomposer three = [](const Unit& unit) {
        if (unit.kind != "Goal") return std::vector<Unit>{};
        return std::vector<Unit>{make_unit(unit.text + " / a", "Plan", true),
                                 make_unit(unit.text + " / b", "Plan", true),
                                 make_unit(unit.text + " / c", "Plan", true)};
    };
    DecomposeLimits limits;
    limits.max_units = 3;
    const DecompositionResult result =
        cyber::decomp::decompose(root, three, AtomicPredicate{}, RecompositionCheck{}, limits);

    check(!result.ok, "units: budget-capped result is not ok");
    check(result.all.size() == 3, "units: root + two children");
    check(has_prefix(result.nodata, "NODATA:max-units"), "units: typed max-units");
}

void test_branch_cap() {
    const Unit root = make_unit("branchy goal");
    const Decomposer three = [](const Unit& unit) {
        if (unit.kind != "Goal") return std::vector<Unit>{};
        return std::vector<Unit>{make_unit(unit.text + " / a", "Plan", true),
                                 make_unit(unit.text + " / b", "Plan", true),
                                 make_unit(unit.text + " / c", "Plan", true)};
    };
    DecomposeLimits limits;
    limits.max_parallel_branches = 2;
    const DecompositionResult result =
        cyber::decomp::decompose(root, three, AtomicPredicate{}, RecompositionCheck{}, limits);

    check(!result.ok, "branches: truncated result is not ok");
    check(has_prefix(result.nodata, "NODATA:max-branches:" + result.all[0].id + ":1"),
          "branches: typed max-branches with the dropped count");
}

void test_markdown_tree() {
    const Unit root = make_unit("documented goal");
    const DecompositionResult result =
        cyber::decomp::decompose(root, ladder, functions_are_atomic(), always_recomposes());
    const std::string markdown = cyber::decomp::to_markdown(result);

    check(contains(markdown, "# Decomposition"), "markdown: has a title");
    check(contains(markdown, "- ok: true"), "markdown: reports the verdict");
    check(contains(markdown, result.sha256), "markdown: carries the digest");
    bool every_leaf = true;
    for (const Unit& leaf : result.leaves) {
        every_leaf = every_leaf && contains(markdown, leaf.id);
    }
    check(every_leaf, "markdown: tree contains every leaf id");
    bool every_unit = true;
    for (const Unit& unit : result.all) every_unit = every_unit && contains(markdown, unit.id);
    check(every_unit, "markdown: tree contains every visited unit");
}

void test_root_id_is_content_addressed() {
    const Unit a = make_unit("same");
    const Unit b = make_unit("different");
    const DecompositionResult ra =
        cyber::decomp::decompose(a, ladder, functions_are_atomic(), always_recomposes());
    const DecompositionResult rb =
        cyber::decomp::decompose(b, ladder, functions_are_atomic(), always_recomposes());
    check(ra.all[0].id.rfind("root-", 0) == 0, "id: empty root id is generated");
    check(ra.all[0].id != rb.all[0].id, "id: different content, different id");
    check(ra.sha256 != rb.sha256, "sha: different content, different digest");
}

/* ============================================================================
 * Plan 31 §5.4: token-bounded slicing, exact cover and recomposition
 * ========================================================================== */

/* Build text with EXACTLY `tokens` tokens under the fallback tokenizer: every
 * line is 2*line_tokens tokens ("a", " ", "a", " ", ... with the last token of
 * a full line replaced by '\n'), and every character run is one token. */
std::string make_target(std::size_t tokens, std::size_t line_tokens = 10) {
    std::string text;
    std::size_t emitted = 0;
    while (emitted < tokens) {
        const std::size_t line = std::min(line_tokens, tokens - emitted);
        for (std::size_t i = 0; i < line; ++i) {
            if (i + 1 == line && line == line_tokens) {
                text.push_back('\n');
            } else {
                text.push_back(i % 2 == 0 ? 'a' : ' ');
            }
        }
        emitted += line;
    }
    return text;
}

/* Explicit byte-interval proof: first starts at 0, every slice starts exactly
 * where the previous ended (no gap, no overlap), last ends at the target end,
 * and every interval is non-empty and ordered. */
bool exact_cover(const std::string& text, const std::vector<Slice>& slices) {
    if (slices.empty()) return false;
    if (slices.front().begin != 0) return false;
    if (slices.back().end != text.size()) return false;
    for (std::size_t i = 0; i < slices.size(); ++i) {
        if (slices[i].begin >= slices[i].end) return false;
        if (slices[i].end > text.size()) return false;
        if (i > 0 && slices[i].begin != slices[i - 1].end) return false;
    }
    return true;
}

std::string recompose(const std::string& text, const std::vector<Slice>& slices) {
    std::string out;
    out.reserve(text.size());
    for (const Slice& slice : slices) out.append(text, slice.begin, slice.end - slice.begin);
    return out;
}

bool utf8_boundary(const std::string& text, std::size_t offset) {
    if (offset == 0 || offset >= text.size()) return true;
    return (static_cast<unsigned char>(text[offset]) & 0xC0u) != 0x80u;
}

bool at_line_start(const std::string& text, std::size_t offset) {
    return offset == 0 || (offset <= text.size() && text[offset - 1] == '\n');
}

bool same_boundaries(const SliceResult& a, const SliceResult& b) {
    if (a.slices.size() != b.slices.size()) return false;
    for (std::size_t i = 0; i < a.slices.size(); ++i) {
        if (a.slices[i].begin != b.slices[i].begin) return false;
        if (a.slices[i].end != b.slices[i].end) return false;
        if (a.slices[i].tokens != b.slices[i].tokens) return false;
    }
    return true;
}

void test_slice_exact_cover() {
    const cyber::control::Tokenizer tokenizer;
    const std::size_t targets[] = {100, 450, 2000, 8000};
    const std::size_t caps[] = {180, 350, 760};

    for (const std::size_t target : targets) {
        const std::string text = make_target(target);
        check(tokenizer.count(text).tokens == target,
              "slice: fixture has exactly " + std::to_string(target) + " tokens");
        for (const std::size_t cap : caps) {
            SliceLimits limits;
            limits.hole_cap_tokens = cap;
            const SliceResult result =
                cyber::decomp::slice_by_tokens(text, limits, tokenizer);
            const std::string tag =
                "slice " + std::to_string(target) + "/" + std::to_string(cap);

            check(result.ok, tag + ": ok");
            check(result.reason.empty(), tag + ": no typed reason");
            check(result.total_tokens == target, tag + ": total token count");
            const std::size_t k = (target + cap - 1) / cap;
            check(result.slices.size() >= k,
                  tag + ": at least ceil(len/cap) = " + std::to_string(k) + " slices");

            check(exact_cover(text, result.slices),
                  tag + ": exact byte cover (first=0, last=len, no gap, no overlap)");
            check(recompose(text, result.slices) == text,
                  tag + ": concatenated slices reproduce the target byte-for-byte");

            bool capped = true;
            bool ordered = true;
            bool code_points = true;
            std::size_t token_sum = 0;
            for (std::size_t i = 0; i < result.slices.size(); ++i) {
                const Slice& slice = result.slices[i];
                capped = capped && slice.tokens <= cap;
                code_points = code_points && utf8_boundary(text, slice.begin) &&
                              utf8_boundary(text, slice.end);
                if (i > 0) ordered = ordered && slice.begin >= result.slices[i - 1].end;
                token_sum += slice.tokens;
            }
            check(capped, tag + ": every slice holds at most the hole cap");
            check(ordered, tag + ": slices are ordered and non-overlapping");
            check(token_sum == target, tag + ": slice token counts sum to the total");
            check(code_points, tag + ": boundaries are UTF-8 code point boundaries");
        }
    }
}

void test_slice_determinism() {
    const cyber::control::Tokenizer tokenizer;
    const std::string text = make_target(2000);
    SliceLimits limits;
    limits.hole_cap_tokens = 350;

    const SliceResult baseline = cyber::decomp::slice_by_tokens(text, limits, tokenizer);
    bool five_runs = true;
    for (int run = 0; run < 5; ++run) {
        const SliceResult again = cyber::decomp::slice_by_tokens(text, limits, tokenizer);
        five_runs = five_runs && same_boundaries(baseline, again) &&
                    again.total_tokens == baseline.total_tokens;
    }
    check(five_runs, "determinism: 5 runs give identical slice boundaries");

    const std::size_t worker_counts[] = {1, 2, 4, 8};
    bool workers_agree = true;
    for (const std::size_t workers : worker_counts) {
        limits.workers = workers;
        const SliceResult parallel = cyber::decomp::slice_by_tokens(text, limits, tokenizer);
        workers_agree = workers_agree && same_boundaries(baseline, parallel) &&
                        parallel.workers == workers;
    }
    check(workers_agree, "determinism: workers 1/2/4/8 give identical slice boundaries");
}

void test_slice_edge_cases() {
    const cyber::control::Tokenizer tokenizer;
    SliceLimits limits;
    limits.hole_cap_tokens = 180;

    const std::string short_text = make_target(50);
    const SliceResult one = cyber::decomp::slice_by_tokens(short_text, limits, tokenizer);
    check(one.ok && one.slices.size() == 1,
          "edge: target shorter than the cap yields exactly 1 slice");
    check(one.slices.size() == 1 && one.slices[0].begin == 0 &&
              one.slices[0].end == short_text.size() && one.slices[0].tokens == 50,
          "edge: the single slice covers the whole target");

    const SliceResult empty = cyber::decomp::slice_by_tokens("", limits, tokenizer);
    check(!empty.ok && empty.slices.empty(), "edge: empty target yields 0 slices");
    check(empty.reason == "NODATA:empty-target", "edge: empty target has a typed reason");

    SliceLimits zero;
    zero.hole_cap_tokens = 0;
    const SliceResult refused =
        cyber::decomp::slice_by_tokens(make_target(100), zero, tokenizer);
    check(!refused.ok && refused.slices.empty(), "edge: cap 0 is refused with 0 slices");
    check(refused.reason == "NODATA:zero-hole-cap", "edge: cap 0 has a typed error");

    SliceLimits unit;
    unit.hole_cap_tokens = 1;
    const SliceResult smallest =
        cyber::decomp::slice_by_tokens(make_target(25), unit, tokenizer);
    check(smallest.ok && smallest.slices.size() == 25,
          "edge: cap 1 terminates with one token per slice");
}

void test_slice_utf8() {
    const cyber::control::Tokenizer tokenizer;
    std::string text;
    for (int line = 0; line < 20; ++line) text += "héllo wörld 🚀\n";

    SliceLimits wide;
    wide.hole_cap_tokens = 64; /* every line (10 tokens) fits one hole */
    const SliceResult r = cyber::decomp::slice_by_tokens(text, wide, tokenizer);
    check(r.ok && exact_cover(text, r.slices), "utf8: wide cap exact cover");
    check(recompose(text, r.slices) == text, "utf8: wide cap recomposes");
    bool boundaries = true;
    bool line_starts = true;
    for (const Slice& slice : r.slices) {
        boundaries = boundaries && utf8_boundary(text, slice.begin) &&
                     utf8_boundary(text, slice.end);
        line_starts = line_starts && at_line_start(text, slice.begin);
    }
    check(boundaries, "utf8: every boundary is a code point boundary");
    check(line_starts, "utf8: boundaries land on line starts when the line fits");

    SliceLimits tight;
    tight.hole_cap_tokens = 4; /* each line must be split: mid-line, never mid-code-point */
    const SliceResult t = cyber::decomp::slice_by_tokens(text, tight, tokenizer);
    check(t.ok && exact_cover(text, t.slices), "utf8: tight cap exact cover");
    check(recompose(text, t.slices) == text, "utf8: tight cap recomposes");
    bool tight_boundaries = true;
    bool split_a_line = false;
    for (const Slice& slice : t.slices) {
        tight_boundaries = tight_boundaries && utf8_boundary(text, slice.begin) &&
                           utf8_boundary(text, slice.end);
        split_a_line = split_a_line || !at_line_start(text, slice.begin);
    }
    check(tight_boundaries, "utf8: tight cap never splits a code point");
    check(split_a_line, "utf8: a line longer than the cap is split mid-line");
}

} // namespace

int main() {
    test_ladder();
    test_undecomposable_is_never_atomic();
    test_recomposition_unproven();
    test_depth_cap();
    test_unit_cap();
    test_branch_cap();
    test_markdown_tree();
    test_root_id_is_content_addressed();
    test_slice_exact_cover();
    test_slice_determinism();
    test_slice_edge_cases();
    test_slice_utf8();

    std::printf("\n%s failures=%d\n", failures == 0 ? "PASS" : "FAIL", failures);
    return failures == 0 ? 0 : 1;
}
