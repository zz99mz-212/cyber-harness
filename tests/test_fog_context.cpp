#include "cyber/fog_context.hpp"

#include "cyber/context_manager.hpp"
#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/macro_graph.hpp"
#include "harness_root.hpp"
#include "scratch_root.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

int g_passed = 0;
int g_failed = 0;

bool check(bool cond, const char* msg) {
    if (cond) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << msg << "\n";
    }
    return cond;
}

bool near(double a, double b, double eps = 1e-9) {
    return std::fabs(a - b) <= eps;
}

using cyber::context::ContextItem;
using cyber::context::Selection;
using cyber::context::SelectionOptions;
using cyber::context::Summary;
using cyber::context::Weights;

ContextItem make_item(std::string id, uint64_t tokens, double info_gain,
                      std::vector<std::string> tags = {}) {
    ContextItem item;
    item.id        = std::move(id);
    item.tokens    = tokens;
    item.info_gain = info_gain;
    item.tags      = std::move(tags);
    return item;
}

/* ============================================================================
 * Existing contract checks
 * ========================================================================== */

void budget_never_exceeded() {
    std::vector<ContextItem> items = {
        make_item("a", 40, 1.0), make_item("b", 40, 0.9), make_item("c", 40, 0.8)};
    const Selection sel = cyber::context::select_working_set(items, 100);
    check(sel.tokens_used <= 100, "tokens_used must never exceed the budget");
    check(sel.ids.size() == 2, "budget 100 fits exactly two 40-token items");
    check(sel.truncated, "a third item that does not fit sets truncated");
}

void higher_value_item_wins() {
    std::vector<ContextItem> items = {make_item("low", 1, 0.1), make_item("high", 1, 1.0)};
    const Selection both = cyber::context::select_working_set(items, 2);
    check(both.ids.size() == 2, "both items fit");
    check(!both.ids.empty() && both.ids.front() == "high",
          "higher-value item is selected first when both fit");

    const Selection one = cyber::context::select_working_set(items, 1);
    check(one.ids.size() == 1 && one.ids.front() == "high",
          "with room for one, the higher-value item wins");
}

void deterministic_tie_break_by_id() {
    std::vector<ContextItem> items = {make_item("b", 1, 1.0), make_item("a", 1, 1.0)};
    const Selection first  = cyber::context::select_working_set(items, 10);
    const Selection second = cyber::context::select_working_set(items, 10);
    check(first.ids.size() == 2 && first.ids.front() == "a",
          "exact tie is broken by lexicographically smallest id");
    check(first.ids == second.ids, "selection is deterministic across calls");
}

void oversized_item_skipped() {
    std::vector<ContextItem> items = {make_item("big", 50, 100.0), make_item("small", 10, 1.0)};
    const Selection sel = cyber::context::select_working_set(items, 20);
    check(sel.ids.size() == 1 && sel.ids.front() == "small",
          "oversized item is skipped even when it has the highest score");
    check(sel.truncated, "skipping an oversized item sets truncated");
    check(sel.tokens_used == 10, "only the fitting item is charged to the budget");
}

void redundancy_penalty_prefers_diversity() {
    std::vector<ContextItem> items = {
        make_item("a", 0, 1.0, {"x"}),
        make_item("b", 0, 1.0, {"x"}),
        make_item("c", 0, 0.8, {"y"}),
    };
    const Selection sel = cyber::context::select_working_set(items, 100);
    check(sel.ids.size() == 3, "all zero-token items are selected");
    check(sel.ids.size() >= 2 && sel.ids[0] == "a", "first item selected is the best/tie-broken one");
    check(sel.ids.size() >= 2 && sel.ids[1] == "c",
          "tag-identical duplicate ranks below the diverse third item");
}

void ttl_drops_and_decays() {
    std::vector<ContextItem> items;
    ContextItem fresh = make_item("fresh", 0, 1.0);
    fresh.last_seen_ns  = 1000;
    fresh.uncertainty   = 1.0;
    ContextItem mid = make_item("mid", 0, 1.0);
    mid.last_seen_ns    = 950; // age 50 of ttl 100 -> fraction 0.5
    mid.uncertainty     = 1.0;
    ContextItem stale = make_item("stale", 0, 1.0);
    stale.last_seen_ns  = 899; // age 101 > ttl 100 -> dropped
    stale.uncertainty   = 1.0;
    items = {fresh, mid, stale};

    cyber::context::apply_ttl(items, 1000, 100, 0.5);
    check(items.size() == 2, "items older than the TTL are dropped");
    for (const auto& item : items) {
        check(item.id != "stale", "stale item is gone");
        if (item.id == "fresh") {
            check(near(item.uncertainty, 1.0) && near(item.info_gain, 1.0),
                  "fresh item is untouched");
        }
        if (item.id == "mid") {
            const double expected = std::sqrt(0.5); // 0.5^(50/100)
            check(near(item.uncertainty, expected), "uncertainty decays with age/TTL");
            check(near(item.info_gain, expected), "info_gain decays with age/TTL");
        }
    }
}

void typed_nodata() {
    const Selection empty = cyber::context::select_working_set({}, 10);
    check(empty.nodata_reason == "NODATA:no-context-items", "empty input is typed NODATA");
    check(empty.ids.empty(), "empty input yields no fabricated item");

    const Selection zero = cyber::context::select_working_set({make_item("a", 1, 1.0)}, 0);
    check(zero.nodata_reason == "NODATA:zero-budget", "zero budget is typed NODATA");
    check(zero.ids.empty(), "zero budget yields no fabricated item");
}

void serialization_is_stable() {
    Selection s;
    s.ids         = {"b", "a"};
    s.tokens_used = 7;
    s.score       = 1.5;
    s.truncated   = true;

    const std::string first  = cyber::context::serialize_selection(s);
    const std::string second = cyber::context::serialize_selection(s);
    check(first == second, "serialization is byte-stable across calls");

    Selection reordered = s;
    reordered.ids = {"a", "b"};
    check(cyber::context::serialize_selection(reordered) == first,
          "serialization sorts ids, so insertion order does not matter");
    check(first.find("tokens_used=7") != std::string::npos,
          "serialization carries the token count");
    check(first.find("item=a") != std::string::npos &&
              first.find("item=b") != std::string::npos,
          "serialization carries every selected id");
}

void equal_scores_terminate() {
    /* Regression: equal scores with reversed ids used to ping-pong forever in
     * the lazy heap when the redundancy penalty was zero. */
    ContextItem b;
    b.id = "b";
    b.tokens = 1;
    ContextItem a;
    a.id = "a";
    a.tokens = 1;
    const Selection s = cyber::context::select_working_set({b, a}, 10);
    check(s.ids.size() == 2, "equal-score items are all selected");
    check(s.ids.size() == 2 && s.ids[0] == "a" && s.ids[1] == "b",
          "equal-score ties resolve to the smallest id first");

    /* Same, with a non-zero redundancy penalty: push-backs must still drain. */
    std::vector<ContextItem> items;
    for (const char* id : {"a", "b", "c"}) {
        ContextItem it;
        it.id = id;
        it.tokens = 1;
        it.tags = {"x", "y"};
        items.push_back(it);
    }
    const Selection r = cyber::context::select_working_set(items, 10);
    check(r.ids.size() == 3, "redundant equal-score items all terminate");
}

/* ============================================================================
 * Token estimator
 * ========================================================================== */

void estimator_is_deterministic_and_utf8_aware() {
    using cyber::context::estimate_tokens;
    check(estimate_tokens("") == 0, "empty text is zero tokens");
    check(estimate_tokens("a") >= 1, "one ASCII letter is at least one token");
    check(estimate_tokens("hello world") == estimate_tokens("hello world"),
          "estimator is deterministic");
    check(estimate_tokens(std::string(100, 'a')) > estimate_tokens(std::string(50, 'a')),
          "estimator is monotone in length");

    const uint64_t cjk = estimate_tokens("你好世界");
    const uint64_t naive = (12 + 3) / 4; // ceil(bytes/4) == 3
    check(cjk > naive, "UTF-8 CJK is not the naive bytes/4 count");
    check(estimate_tokens("😀") >= 1, "4-byte emoji costs at least a token");
    check(estimate_tokens(std::string_view("\xFF\xFE", 2)) >= 1,
          "invalid UTF-8 is counted, not dropped");
}

struct CorpusError {
    double   mean_rel = 0.0;
    double   max_rel  = 0.0;
    uint64_t files    = 0;
    uint64_t ref_tokens = 0;
};

CorpusError measure_corpus_error() {
    CorpusError out;
    const std::string root = test_support::harness_root();
    const std::string exts[] = {".md", ".cpp", ".hpp", ".h", ".txt", ".toml", ".json"};
    double sum = 0.0;

    for (const char* dir : {"plans", "src", "include"}) {
        std::error_code ec;
        const std::filesystem::path base = std::filesystem::path(root) / dir;
        if (!std::filesystem::is_directory(base, ec)) continue;
        std::filesystem::recursive_directory_iterator it(base, ec);
        const std::filesystem::recursive_directory_iterator end;
        for (; !ec && it != end; it.increment(ec)) {
            std::error_code fec;
            if (!it->is_regular_file(fec)) continue;
            const std::string ext = it->path().extension().string();
            bool wanted = false;
            for (const auto& e : exts) wanted = wanted || ext == e;
            if (!wanted) continue;

            std::ifstream in(it->path(), std::ios::binary);
            if (!in) continue;
            std::ostringstream buf;
            buf << in.rdbuf();
            const std::string text = buf.str();
            if (text.empty()) continue;

            const uint64_t est = cyber::context::estimate_tokens(text);
            const uint64_t ref = cyber::context::reference_token_count(text);
            if (ref == 0) continue;
            const double rel =
                std::fabs(static_cast<double>(est) - static_cast<double>(ref)) /
                static_cast<double>(ref);
            sum += rel;
            out.max_rel = std::max(out.max_rel, rel);
            ++out.files;
            out.ref_tokens += ref;
        }
    }
    out.mean_rel = out.files == 0 ? 0.0 : sum / static_cast<double>(out.files);
    return out;
}

void estimator_error_is_bounded_and_printed(const CorpusError& err) {
    std::cout << "[estimator] corpus files=" << err.files
              << " reference_tokens=" << err.ref_tokens
              << " mean_rel_err=" << err.mean_rel
              << " max_rel_err=" << err.max_rel << "\n";
    check(err.ref_tokens > 0, "repo corpus produced a reference token count");
    check(err.mean_rel < 0.30, "mean relative estimator error is bounded");
    check(err.max_rel < 0.50, "max per-file relative estimator error is bounded");
}

/* ============================================================================
 * Pinned invariants and accounting
 * ========================================================================== */

void pinned_never_evicted() {
    ContextItem task = make_item("task:42", 50, 0.1);
    task.pinned = true;
    task.pinned_reason = "active task";
    ContextItem approval = make_item("approval:7", 30, 0.1);
    approval.pinned = true;
    approval.pinned_reason = "open approval";
    const std::vector<ContextItem> items = {
        task, make_item("noise", 10, 100.0), approval};

    const Selection sel = cyber::context::select_working_set(items, 100);
    bool has_task = false;
    bool has_approval = false;
    for (const auto& id : sel.ids) {
        has_task = has_task || id == "task:42";
        has_approval = has_approval || id == "approval:7";
    }
    check(sel.pinned_preserved == 2, "both pinned items are preserved");
    check(has_task && has_approval, "pinned ids are always in the kept set");
    check(sel.tokens_used <= 100, "pinned within budget keeps the hard cap");
}

void pinned_overflow_is_typed_nodata() {
    ContextItem goal = make_item("goal-digest", 200, 1.0);
    goal.pinned = true;
    goal.pinned_reason = "current goal/plan digest";
    const std::vector<ContextItem> items = {goal, make_item("noise", 1, 100.0)};

    const Selection sel = cyber::context::select_working_set(items, 100);
    check(sel.nodata_reason == "NODATA:budget-too-small-for-pinned",
          "pinned overflow is typed NODATA");
    check(sel.over_budget, "pinned overflow is explicitly over budget");
    check(sel.ids.size() == 1 && sel.ids.front() == "goal-digest",
          "only pinned is returned on overflow");
    check(sel.tokens_used == 200, "pinned tokens are reported, not hidden");
    check(sel.summarized.empty() && sel.dropped.empty(),
          "pinned overflow never summarizes or drops");
}

void accounting_is_exact() {
    std::vector<ContextItem> items;
    for (int i = 0; i < 50; ++i) {
        ContextItem it = make_item("i" + std::to_string(i), 7 + static_cast<uint64_t>(i % 13),
                                   1.0 / (1.0 + static_cast<double>(i)));
        it.source = "src/file" + std::to_string(i % 5) + ".cpp";
        it.anchor = "node" + std::to_string(i % 7);
        it.last_seen_ns = static_cast<uint64_t>(1000 - i);
        items.push_back(it);
    }
    SelectionOptions opts;
    opts.now_ns = 1000;
    opts.recency_half_life_ns = 200;
    const Selection sel =
        cyber::context::select_working_set(items, 200, Weights{}, opts);

    check(sel.tokens_used <= 200, "hard budget is respected");
    check(sel.tokens_kept + sel.tokens_summarized == sel.tokens_used,
          "kept + summarized == used");
    check(sel.kept == sel.ids.size(), "kept count matches ids");
    check(sel.summarized_count == sel.summarized.size(),
          "summarized count matches records");
    check(sel.dropped_count == sel.dropped.size(), "dropped count matches records");
}

void over_budget_items_are_summarized_with_provenance() {
    std::vector<ContextItem> items;
    for (int i = 0; i < 6; ++i) {
        ContextItem it = make_item("item-" + std::to_string(i), 40, 1.0);
        it.anchor = "mag:node:" + std::to_string(i);
        it.digest = "detail about item " + std::to_string(i);
        items.push_back(it);
    }
    const Selection sel = cyber::context::select_working_set(items, 100);

    check(sel.tokens_used <= 100, "summaries respect the budget");
    check(!sel.summarized.empty(), "over-budget items are summarized, not all dropped");
    for (const auto& s : sel.summarized) {
        check(!s.digest.empty() && s.digest.find("mag:node:") != std::string::npos,
              "every summary carries its provenance anchor");
        check(s.tokens > 0, "a summary is at least one token");
    }
    check(static_cast<uint32_t>(sel.kept + sel.summarized_count + sel.dropped_count) == 6,
          "every item is accounted for exactly once");
}

/* ============================================================================
 * Selection signals
 * ========================================================================== */

void source_diversity_caps_one_file() {
    std::vector<ContextItem> items;
    for (int i = 0; i < 4; ++i) {
        ContextItem it = make_item("a" + std::to_string(i), 30, 1.0);
        it.source = "fileA";
        items.push_back(it);
    }
    ContextItem b = make_item("b0", 30, 0.5);
    b.source = "fileB";
    items.push_back(b);

    SelectionOptions opts;
    opts.per_source_token_cap = 50;
    const Selection sel = cyber::context::select_working_set(items, 100, Weights{}, opts);

    uint64_t a_tokens = 0;
    bool has_b = false;
    for (const auto& id : sel.ids) {
        if (id.rfind("a", 0) == 0) a_tokens += 30;
        if (id == "b0") has_b = true;
    }
    check(a_tokens <= 50, "one source cannot exceed its token cap");
    check(has_b, "a second source is selected even when the first has higher-value items");
}

void mag_anchor_reachability_ranks_near_nodes() {
    cyber::arch::MacroArchGraph g;
    auto add_node = [&](const std::string& id) {
        cyber::arch::Node n;
        n.id = id;
        n.name = id;
        n.kind = cyber::arch::NodeKind::Symbol;
        g.add_node(n);
    };
    for (const char* id : {"goal", "near", "far", "island"}) add_node(id);
    auto add_edge = [&](const std::string& from, const std::string& to) {
        cyber::arch::Edge e;
        e.from = from;
        e.to = to;
        e.kind = cyber::arch::EdgeKind::DependsOn;
        g.add_edge(e);
    };
    add_edge("goal", "near");
    add_edge("near", "far");

    std::vector<ContextItem> items;
    for (const char* id : {"island", "far", "near"}) {
        ContextItem it = make_item(id, 1, 1.0);
        it.anchor = id;
        items.push_back(it);
    }
    SelectionOptions opts;
    opts.mag = &g;
    opts.goal_anchor = "goal";
    opts.max_anchor_hops = 4;
    const Selection sel = cyber::context::select_working_set(items, 100, Weights{}, opts);

    check(sel.ids.size() == 3, "all reachable items fit");
    check(sel.ids.size() == 3 && sel.ids[0] == "near", "hop-1 anchor ranks first");
    check(sel.ids.size() == 3 && sel.ids[1] == "far", "hop-2 anchor ranks second");
    check(sel.ids.size() == 3 && sel.ids[2] == "island", "unreachable anchor ranks last");
}

void recency_prefers_recent_evidence() {
    ContextItem old_item = make_item("old", 1, 1.0);
    old_item.last_seen_ns = 0;
    ContextItem recent_item = make_item("recent", 1, 1.0);
    recent_item.last_seen_ns = 900;

    SelectionOptions opts;
    opts.now_ns = 1000;
    opts.recency_half_life_ns = 100;
    const Selection sel =
        cyber::context::select_working_set({old_item, recent_item}, 100, Weights{}, opts);
    check(sel.ids.size() == 2 && sel.ids.front() == "recent",
          "recent evidence ranks before stale evidence");
}

/* ============================================================================
 * Fixture, determinism and measurement
 * ========================================================================== */

std::vector<ContextItem> make_fixture() {
    std::vector<ContextItem> items;
    items.reserve(1000);
    uint64_t state = 0x9E3779B97F4A7C15ull;
    auto next = [&]() {
        state ^= state >> 30;
        state *= 0xBF58476D1CE4E5B9ull;
        state ^= state >> 27;
        state *= 0x94D049BB133111EBull;
        state ^= state >> 31;
        return state;
    };
    const char* sources[] = {"src/a.cpp", "src/b.cpp", "src/c.cpp", "plan:12", "operator"};
    const char* tag_pool[] = {"kg", "context", "token", "mag", "receipt", "budget"};

    for (int i = 0; i < 1000; ++i) {
        ContextItem it;
        it.id = "item-" + std::to_string(i);
        const uint64_t len = 8 + next() % 120;
        std::string text;
        text.reserve(len);
        for (uint64_t k = 0; k < len; ++k) {
            text.push_back(static_cast<char>('a' + (next() % 26)));
        }
        it.tokens = cyber::context::estimate_tokens(text);
        it.ppr = static_cast<double>(next() % 1000) / 1000.0;
        it.uncertainty = static_cast<double>(next() % 1000) / 1000.0;
        it.info_gain = static_cast<double>(next() % 1000) / 1000.0;
        it.risk = static_cast<double>(next() % 100) / 100.0;
        it.last_seen_ns = next() % 100000;
        it.source = sources[next() % 5];
        it.anchor = "node-" + std::to_string(next() % 40);
        it.digest = "digest " + std::to_string(i);
        it.tags = {tag_pool[next() % 6], tag_pool[next() % 6]};
        it.pinned = (i % 97 == 0);
        if (it.pinned) it.pinned_reason = "fixture pin";
        items.push_back(std::move(it));
    }
    return items;
}

SelectionOptions fixture_options() {
    SelectionOptions opts;
    opts.now_ns = 100000;
    opts.recency_half_life_ns = 25000;
    return opts;
}

void determinism_across_runs_and_permutations() {
    const std::vector<ContextItem> fixture = make_fixture();
    const SelectionOptions opts = fixture_options();

    const Selection a = cyber::context::select_working_set(fixture, 4000, Weights{}, opts);
    const Selection b = cyber::context::select_working_set(fixture, 4000, Weights{}, opts);
    check(a.ids == b.ids && a.dropped == b.dropped, "same input, same selection");
    check(cyber::context::serialize_selection(a) == cyber::context::serialize_selection(b),
          "same input serializes identically");

    std::vector<ContextItem> reversed(fixture.rbegin(), fixture.rend());
    const Selection c = cyber::context::select_working_set(reversed, 4000, Weights{}, opts);
    check(a.ids == c.ids, "selection order is independent of input permutation");
    check(a.tokens_used == c.tokens_used, "token accounting is permutation-independent");
    check(a.summarized_count == c.summarized_count && a.dropped_count == c.dropped_count,
          "compression counts are permutation-independent");

    std::vector<ContextItem> rotated;
    rotated.reserve(fixture.size());
    for (std::size_t i = 0; i < fixture.size(); ++i) {
        rotated.push_back(fixture[(i + 371) % fixture.size()]);
    }
    const Selection d = cyber::context::select_working_set(rotated, 4000, Weights{}, opts);
    check(a.ids == d.ids, "rotation permutation yields the same selection");
}

void fixture_measurement(const CorpusError& err) {
    const std::vector<ContextItem> fixture = make_fixture();
    const SelectionOptions opts = fixture_options();
    const Selection sel = cyber::context::select_working_set(fixture, 4000, Weights{}, opts);

    std::cout << "[fixture] items=1000 budget=4000 tokens_selected=" << sel.tokens_used
              << " tokens_kept=" << sel.tokens_kept
              << " tokens_summarized=" << sel.tokens_summarized
              << " kept=" << sel.kept
              << " summarized=" << sel.summarized_count
              << " dropped=" << sel.dropped_count
              << " pinned_preserved=" << sel.pinned_preserved
              << " est_mean_rel_err=" << err.mean_rel
              << " est_max_rel_err=" << err.max_rel << "\n";

    check(sel.tokens_used <= 4000, "fixture respects the budget");
    check(sel.pinned_preserved == 11, "all 11 pinned fixture items are preserved");
    check(static_cast<uint32_t>(sel.kept + sel.summarized_count + sel.dropped_count) == 1000,
          "fixture accounts for every item");
    check(sel.tokens_kept + sel.tokens_summarized == sel.tokens_used,
          "fixture token accounting is exact");
}

/* ============================================================================
 * P4 synthesis context: window-scaled assembly, measured
 *
 * The operator goal is to actually use a large window for deep architecture
 * work instead of holding 4M tokens and filling a fraction. This fixture is
 * the P4 synthesis prompt for a large target: a 50k-token file excerpt, the
 * 2-hop MAG neighbourhood of the target, prior attempts, diagnostics, the
 * plan, a warm summary, the task brief, system/tools, and pinned operator
 * invariants (one of which cannot fit an 8k window). Both windows assemble
 * the SAME task; only the window differs.
 * ========================================================================== */

using cyber::ctxm::AssembleOptions;
using cyber::ctxm::ContextManager;
using cyber::ctxm::LimitRegistry;
using cyber::ctxm::Segment;
using cyber::ctxm::SegmentKind;

namespace ctxm = cyber::ctxm;

constexpr std::size_t kKinds = static_cast<std::size_t>(SegmentKind::Count);

/* Deterministic code-shaped text whose default-estimator cost reaches at
 * least `tokens`. Estimated per chunk, so it is O(n), not O(n^2). */
std::string synthesis_text(uint64_t tokens, const std::string& tag, uint64_t salt) {
    std::string text;
    uint64_t state = salt * 2 + 1;
    auto next = [&state]() {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        return state * 2685821657736338717ull;
    };
    uint64_t measured = 0;
    uint64_t line = 0;
    while (measured < tokens) {
        std::string chunk;
        for (int k = 0; k < 32; ++k) {
            chunk += "    // " + tag + " " + std::to_string(line++) + " ";
            for (int field = 0; field < 5; ++field) {
                chunk += std::to_string(next() % 1000000) + " ";
            }
            chunk += "\n";
        }
        measured += ctxm::default_token_estimate(chunk);
        text += chunk;
    }
    return text;
}

struct P4Fixture {
    std::vector<Segment>     segments;
    std::vector<std::string> pinned_ids;
    std::map<std::string, uint32_t> hop;
};

P4Fixture make_p4_fixture() {
    P4Fixture f;

    cyber::arch::MacroArchGraph mag;
    auto node = [&](const std::string& id) {
        cyber::arch::Node n;
        n.id   = id;
        n.name = id;
        n.kind = cyber::arch::NodeKind::Symbol;
        mag.add_node(n);
    };
    auto edge = [&](const std::string& from, const std::string& to) {
        cyber::arch::Edge e;
        e.from = from;
        e.to   = to;
        e.kind = cyber::arch::EdgeKind::DependsOn;
        mag.add_edge(e);
    };
    node("p4:target");
    for (int i = 0; i < 6; ++i) {
        node("hop1:" + std::to_string(i));
        edge("p4:target", "hop1:" + std::to_string(i));
    }
    for (int i = 0; i < 12; ++i) {
        node("hop2:" + std::to_string(i));
        edge("hop1:" + std::to_string(i % 6), "hop2:" + std::to_string(i));
    }

    /* 2-hop neighbourhood from the target, both edge directions. */
    f.hop["p4:target"] = 0;
    std::vector<std::string> frontier{"p4:target"};
    for (uint32_t h = 1; h <= 2; ++h) {
        std::vector<std::string> next;
        for (const std::string& u : frontier) {
            for (bool outgoing : {true, false}) {
                for (const cyber::arch::Edge* e : mag.edges_of(u, outgoing)) {
                    const std::string& v = outgoing ? e->to : e->from;
                    if (f.hop.emplace(v, h).second) next.push_back(v);
                }
            }
        }
        frontier = std::move(next);
    }

    uint64_t recency = 1000;
    auto add = [&](SegmentKind kind, std::string id, uint64_t tokens, int priority,
                   bool pinned = false) {
        Segment s;
        s.kind     = kind;
        s.id       = std::move(id);
        s.text     = synthesis_text(tokens, s.id, f.segments.size() + 7);
        s.priority = priority;
        s.recency  = recency--;
        s.pinned   = pinned;
        if (pinned) f.pinned_ids.push_back(s.id);
        f.segments.push_back(std::move(s));
    };

    add(SegmentKind::System, "p4:system", 4'000, 100);
    add(SegmentKind::Tools, "p4:tools", 2'000, 100);
    add(SegmentKind::Task, "p4:task", 8'000, 100);
    add(SegmentKind::Plan, "p4:plan", 40'000, 90);
    add(SegmentKind::FileExcerpt, "p4:file", 200'000, 80);
    for (const auto& [id, h] : f.hop) {
        if (h == 0) continue;
        add(SegmentKind::SymbolContext, "p4:mag:" + id, h == 1 ? 5'000 : 3'000,
            70 - static_cast<int>(h));
    }
    for (int i = 0; i < 3; ++i) {
        add(SegmentKind::History, "p4:attempt:" + std::to_string(i), 40'000, 50);
    }
    add(SegmentKind::Evidence, "p4:diag:compile", 25'000, 55);
    add(SegmentKind::Evidence, "p4:diag:test", 25'000, 55);
    add(SegmentKind::Summary, "p4:summary", 25'000, 40);
    /* Operator invariants. The oversized contract cannot fit an 8k window:
     * at 8k it must survive as a cold citation, at 4M verbatim. */
    add(SegmentKind::Evidence, "p4:pinned:wal", 300, 1000, true);
    add(SegmentKind::Evidence, "p4:pinned:seal", 300, 1000, true);
    add(SegmentKind::Evidence, "p4:pinned:contract", 20'000, 999, true);
    return f;
}

uint64_t json_u64_field(const cyber::json::Value& value, const char* key) {
    uint64_t out = 0;
    (void)cyber::json::read_uint64(value, key, &out);
    return out;
}

struct WindowMeasure {
    uint32_t window          = 0;
    uint64_t usable          = 0;
    uint64_t assembled      = 0;
    uint64_t utilization_ppm = 0;
    uint64_t hot_used        = 0;
    uint64_t warm_used       = 0;
    uint64_t cold_block      = 0;
    uint64_t gist_tokens     = 0;
    uint64_t citation_tokens = 0;
    uint64_t kept            = 0;
    uint64_t truncated       = 0;
    uint64_t dropped         = 0;
    uint64_t loss_in         = 0;
    uint64_t loss_represented = 0;
    uint64_t loss_lost       = 0;
    uint64_t items_cited     = 0;
    uint64_t items_lost      = 0;
    std::array<uint64_t, kKinds> section_in{};
    std::array<uint64_t, kKinds> section_tokens{};
    std::array<uint64_t, kKinds> section_truncated{};
    std::array<uint64_t, kKinds> section_folded{};
    std::array<uint64_t, kKinds> section_lost{};
    std::string receipt;
    std::string err;
    std::string assembled_text;
};

WindowMeasure measure_p4(uint32_t window, const P4Fixture& f,
                         const AssembleOptions& options) {
    WindowMeasure m;
    m.window = window;
    auto registry = std::make_shared<LimitRegistry>();
    registry->set_limit("subq", "savant-p4", window,
                        ctxm::brainfog_output_reserve(window));
    ContextManager mgr("subq", "savant-p4", registry);
    for (const Segment& s : f.segments) check(mgr.add(s), "fixture segment is added");
    m.assembled_text = mgr.assemble(options, &m.err);
    m.receipt        = mgr.receipt();

    const cyber::json::ParseResult parsed = cyber::json::parse(m.receipt);
    check(parsed.ok, "assembly receipt is valid JSON");
    if (!parsed.ok) return m;
    const cyber::json::Value& r = parsed.value;

    m.usable          = json_u64_field(r, "budget_tokens");
    m.assembled       = json_u64_field(r, "used_tokens");
    m.utilization_ppm = json_u64_field(r, "utilization_ppm");
    m.kept            = json_u64_field(r, "kept");
    m.truncated       = json_u64_field(r, "truncated");
    m.dropped         = json_u64_field(r, "dropped");

    if (const cyber::json::Value* tiers = r.find("tiers"); tiers != nullptr) {
        m.hot_used        = json_u64_field(*tiers, "hot_used_tokens");
        m.warm_used       = json_u64_field(*tiers, "warm_used_tokens");
        m.cold_block      = json_u64_field(*tiers, "cold_block_tokens");
        m.gist_tokens     = json_u64_field(*tiers, "gist_tokens");
        m.citation_tokens = json_u64_field(*tiers, "citation_tokens");
    }
    if (const cyber::json::Value* loss = r.find("projection_loss"); loss != nullptr) {
        m.loss_in          = json_u64_field(*loss, "tokens_in");
        m.loss_represented = json_u64_field(*loss, "tokens_represented");
        m.loss_lost        = json_u64_field(*loss, "tokens_lost");
        m.items_cited      = json_u64_field(*loss, "items_cited");
        m.items_lost       = json_u64_field(*loss, "items_lost");
    }
    if (const cyber::json::Value* sections = r.find("sections"); sections != nullptr) {
        for (std::size_t k = 0; k < kKinds; ++k) {
            const char* name = ctxm::segment_kind_name(static_cast<SegmentKind>(k));
            const cyber::json::Value* sec = sections->find(name);
            if (sec == nullptr) continue;
            m.section_in[k]     = json_u64_field(*sec, "tokens_in");
            m.section_tokens[k]    = json_u64_field(*sec, "tokens_kept");
            m.section_truncated[k] = json_u64_field(*sec, "items_truncated");
            m.section_folded[k]    = json_u64_field(*sec, "tokens_folded");
            m.section_lost[k]      = json_u64_field(*sec, "tokens_lost");
        }
    }
    return m;
}

uint64_t entry_field(const std::string& receipt, const std::string& id, const char* field) {
    const cyber::json::ParseResult parsed = cyber::json::parse(receipt);
    if (!parsed.ok) return 0;
    const cyber::json::Value* rows = parsed.value.find("segments");
    if (rows == nullptr) return 0;
    for (const cyber::json::Value& row : rows->items) {
        std::string row_id;
        if (!cyber::json::read_string(row, "id", &row_id) || row_id != id) continue;
        return json_u64_field(row, field);
    }
    return 0;
}

/* Every input id appears exactly once in the receipt with a status, a
 * non-empty reason and its content address. */
bool receipt_covers_every_segment(const std::string& receipt,
                                  const std::vector<Segment>& segments) {
    const cyber::json::ParseResult parsed = cyber::json::parse(receipt);
    if (!parsed.ok) return false;
    const cyber::json::Value* rows = parsed.value.find("segments");
    if (rows == nullptr || rows->kind != cyber::json::Value::Kind::Array) return false;
    std::map<std::string, const cyber::json::Value*> by_id;
    for (const cyber::json::Value& row : rows->items) {
        std::string id;
        if (!cyber::json::read_string(row, "id", &id)) return false;
        if (!by_id.emplace(id, &row).second) return false; /* duplicate */
    }
    if (by_id.size() != segments.size()) return false;
    for (const Segment& s : segments) {
        const auto it = by_id.find(s.id);
        if (it == by_id.end()) return false;
        std::string status;
        std::string reason;
        std::string sha;
        if (!cyber::json::read_string(*it->second, "status", &status)) return false;
        if (!cyber::json::read_string(*it->second, "reason", &reason)) return false;
        if (!cyber::json::read_string(*it->second, "sha256", &sha)) return false;
        if (reason.empty()) return false;
        /* The fixture's own segments never pass through add(), so compare
         * against the content address of the text, not the stored field. */
        if (sha != cyber::core::sha256_hex(s.text)) return false;
        if (status != "kept" && status != "truncated" && status != "dropped") return false;
    }
    return true;
}

struct EntrySums {
    uint64_t kept = 0;
    uint64_t truncated = 0;
    uint64_t dropped = 0;
    uint64_t tokens_before = 0;
    uint64_t tokens_after = 0;
    bool     monotone = true;
};

EntrySums sum_segment_entries(const std::string& receipt) {
    EntrySums sums;
    const cyber::json::ParseResult parsed = cyber::json::parse(receipt);
    if (!parsed.ok) return sums;
    const cyber::json::Value* rows = parsed.value.find("segments");
    if (rows == nullptr || rows->kind != cyber::json::Value::Kind::Array) return sums;
    for (const cyber::json::Value& row : rows->items) {
        std::string status;
        (void)cyber::json::read_string(row, "status", &status);
        const uint64_t before = json_u64_field(row, "tokens_before");
        const uint64_t after  = json_u64_field(row, "tokens_after");
        if (after > before) sums.monotone = false;
        sums.tokens_before += before;
        sums.tokens_after += after;
        if (status == "kept") ++sums.kept;
        else if (status == "truncated") ++sums.truncated;
        else ++sums.dropped;
    }
    return sums;
}

std::string entry_for(const std::string& receipt, const std::string& id) {
    const cyber::json::ParseResult parsed = cyber::json::parse(receipt);
    if (!parsed.ok) return {};
    const cyber::json::Value* rows = parsed.value.find("segments");
    if (rows == nullptr) return {};
    for (const cyber::json::Value& row : rows->items) {
        std::string row_id;
        if (!cyber::json::read_string(row, "id", &row_id)) continue;
        if (row_id != id) continue;
        std::string out;
        return cyber::json::serialize(row, &out) ? out : std::string();
    }
    return {};
}

void p4_synthesis_window_scaling() {
    const P4Fixture f = make_p4_fixture();
    AssembleOptions options;
    options.truncate_to_fit       = true;
    options.truncate_fraction    = 1.0;
    options.min_truncated_tokens = 16;

    const WindowMeasure small = measure_p4(8'192, f, options);
    const WindowMeasure mid   = measure_p4(262'144, f, options);
    const WindowMeasure large = measure_p4(4'000'000, f, options);

    std::cout << "\n[P4 synthesis] same task, three windows\n";
    std::cout << "window usable assembled util_ppm kept trunc folded lost gist cite\n";
    for (const WindowMeasure* m : {&small, &mid, &large}) {
        std::cout << m->window << " " << m->usable << " " << m->assembled << " "
                  << m->utilization_ppm << " " << m->kept << " " << m->truncated
                  << " " << m->dropped << " " << m->items_lost << " " << m->gist_tokens
                  << " " << m->citation_tokens << "\n";
    }
    std::cout << "section tokens (8k -> 4M):\n";
    for (std::size_t k = 0; k < kKinds; ++k) {
        if (small.section_in[k] == 0) continue;
        std::cout << "  " << ctxm::segment_kind_name(static_cast<SegmentKind>(k)) << ": in="
                  << small.section_in[k] << " tokens " << small.section_tokens[k] << " -> "
                  << large.section_tokens[k] << " (8k truncated "
                  << small.section_truncated[k] << ", folded " << small.section_folded[k]
                  << ", lost " << small.section_lost[k] << " tokens)\n";
    }

    check(large.usable > small.usable * 400,
          "a 4M window exposes >400x the usable budget of an 8k window");
    check(large.assembled > small.assembled * 10,
          "the 4M assembly uses >10x the tokens of the 8k assembly for the same task");
    check(mid.assembled > small.assembled * 10,
          "a 256k window already uses >10x the tokens of the 8k assembly");
    check(small.assembled <= small.usable, "8k assembly never exceeds its budget");
    check(mid.assembled <= mid.usable, "256k assembly never exceeds its budget");
    check(large.assembled <= large.usable, "4M assembly never exceeds its budget");
    /* The policy fills the window while material exists: at 8k and 256k the
     * task overflows and the budget is nearly saturated. At 4M the task
     * itself (the fixture) is smaller than the window, so the honest result
     * is full preservation, not padding. */
    check(small.utilization_ppm > 900'000, "8k is filled past 90%");
    check(mid.utilization_ppm > 900'000, "256k is filled past 90%");
    check(small.truncated + small.dropped > 0, "8k really folds or truncates");
    check(mid.truncated + mid.dropped > 0, "256k really folds or truncates");
    check(large.truncated == 0 && large.dropped == 0,
          "4M keeps every section: nothing is folded or truncated");
    check(large.kept == f.segments.size(), "4M keeps every input segment");

    /* Sections scale with the window. */
    bool every_section_scales = true;
    for (std::size_t k = 0; k < kKinds; ++k) {
        if (small.section_in[k] == 0) continue;
        if (large.section_tokens[k] < small.section_tokens[k]) every_section_scales = false;
    }
    check(every_section_scales, "no section gets fewer tokens on the larger window");
    const std::size_t file_kind = static_cast<std::size_t>(SegmentKind::FileExcerpt);
    check(large.section_tokens[file_kind] > small.section_tokens[file_kind],
          "the file section grows with the window");
    bool section_accounting_exact = true;
    for (std::size_t k = 0; k < kKinds; ++k) {
        if (small.section_in[k] == 0) continue;
        if (small.section_tokens[k] + small.section_folded[k] + small.section_lost[k] !=
            small.section_in[k]) {
            section_accounting_exact = false;
        }
    }
    check(section_accounting_exact,
          "every section is kept + folded + lost exactly (no silent tokens)");

    /* No section silently drops; every input is in the receipt. */
    check(receipt_covers_every_segment(small.receipt, f.segments),
          "8k receipt covers every input segment with a status and reason");
    check(receipt_covers_every_segment(large.receipt, f.segments),
          "4M receipt covers every input segment with a status and reason");

    /* Truncation counts are exact. */
    for (const WindowMeasure* m : {&small, &mid, &large}) {
        const EntrySums sums = sum_segment_entries(m->receipt);
        check(sums.kept == m->kept && sums.truncated == m->truncated &&
                  sums.dropped == m->dropped,
              "receipt totals equal the per-entry statuses");
        check(sums.kept + sums.truncated + sums.dropped == f.segments.size(),
              "every segment has exactly one status");
        check(sums.monotone, "no entry represents more tokens than it had");
        check(sums.tokens_before == m->loss_in && sums.tokens_after == m->loss_represented,
              "projection_loss aggregates are the exact sums of the entries");
        check(m->loss_represented + m->loss_lost == m->loss_in,
              "projection loss is exact: represented + lost == input");
    }

    /* Cold folding preserves pinned facts. */
    for (const std::string& id : f.pinned_ids) {
        const std::string entry = entry_for(small.receipt, id);
        check(!entry.empty(), "pinned fact is in the 8k receipt");
        check(entry.find("\"sha256\":\"") != std::string::npos,
              "pinned fact keeps its content address");
        check(entry.find("\"reason\":\"\"") == std::string::npos,
              "pinned fact carries a reason");
    }
    check(small.err == "NODATA:budget-too-small-for-pinned",
          "an oversized pinned fact is typed NODATA, never silent");
    check(small.items_cited > 0, "8k overflow is folded into cold citations");
    check(small.loss_lost > 0 && small.loss_lost == small.loss_in - small.loss_represented,
          "8k reports the exact token loss of the fold");
    check(entry_field(small.receipt, "p4:pinned:contract", "tokens_after") > 0,
          "the oversized pinned fact survives as a cold citation, not a silent drop");

    /* The same pinned contract is verbatim at 4M. */
    check(!entry_for(large.receipt, "p4:pinned:contract").empty(),
          "the oversized pinned contract is kept at 4M");
}

/* Negative control for the loss receipt: with folding disabled every
 * over-budget item is dropped AND listed as loss. With folding enabled the
 * same items are represented as bounded projections. */
void folding_negative_control() {
    std::vector<ContextItem> items;
    for (int i = 0; i < 20; ++i) {
        ContextItem it = make_item("cold:" + std::to_string(i), 40, 1.0);
        it.digest = "c" + std::to_string(i);
        items.push_back(std::move(it));
    }
    SelectionOptions folding; /* summarize_over_budget = true */
    folding.summary_max_bytes = 16;
    const Selection on = cyber::context::select_working_set(items, 100, {}, folding);
    check(on.summarized_count > 0, "folding represents over-budget items");
    const std::string on_text = cyber::context::serialize_selection(on);
    check(on_text.find("FCE-PROJECTION-LOSS v1") != std::string::npos,
          "the loss receipt is emitted");
    check(on_text.find("exact=1") != std::string::npos, "the loss receipt is exact");
    check(on_text.find("unrepresented=" + std::to_string(on.dropped_count)) !=
              std::string::npos,
          "the loss receipt counts the unrepresented items");

    SelectionOptions off;
    off.summarize_over_budget = false;
    const Selection no = cyber::context::select_working_set(items, 100, {}, off);
    check(no.summarized_count == 0, "with folding disabled nothing is projected");
    check(no.dropped_count > 0, "with folding disabled items are dropped");
    const std::string no_text = cyber::context::serialize_selection(no);
    for (const std::string& id : no.dropped) {
        check(no_text.find("loss_item=" + id) != std::string::npos,
              "the loss receipt lists every dropped item");
    }
    check(no_text.find("loss_projection=") == std::string::npos,
          "with folding disabled there is no projection to report");
}

/* Overflow at the extreme: a tiny window with far more material than the cold
 * reserve can cite. Every unrepresented item is listed in the loss receipt. */
void cold_overflow_is_receipted() {
    auto registry = std::make_shared<LimitRegistry>();
    registry->set_limit("local", "tiny", 1'024, 0);
    ContextManager mgr("local", "tiny", registry);
    for (int i = 0; i < 100; ++i) {
        Segment s;
        s.kind     = SegmentKind::History;
        s.id       = "tiny:" + std::to_string(i);
        s.text     = synthesis_text(120, s.id, static_cast<uint64_t>(i) + 3);
        s.priority = i;
        s.recency  = static_cast<uint64_t>(i);
        check(mgr.add(s), "tiny fixture segment is added");
    }
    const std::string out = mgr.assemble(AssembleOptions{}, nullptr);
    const std::string receipt = mgr.receipt();
    const cyber::json::ParseResult parsed = cyber::json::parse(receipt);
    check(parsed.ok, "tiny receipt is valid JSON");
    if (!parsed.ok) return;
    const cyber::json::Value* loss = parsed.value.find("projection_loss");
    check(loss != nullptr, "tiny assembly has a projection loss receipt");
    if (loss == nullptr) return;
    check(json_u64_field(*loss, "items_lost") > 0, "uncited overflow is counted as lost");
    check(json_u64_field(*loss, "tokens_lost") > 0, "lost tokens are reported");
    check(json_u64_field(*loss, "tokens_represented") +
              json_u64_field(*loss, "tokens_lost") ==
          json_u64_field(*loss, "tokens_in"),
          "tiny projection loss is exact");
    const cyber::json::Value* lost = loss->find("lost_items");
    check(lost != nullptr && lost->kind == cyber::json::Value::Kind::Array &&
              lost->items.size() == json_u64_field(*loss, "items_lost"),
          "every lost item is listed in the receipt");
    check(cyber::ctxm::default_token_estimate(out) <= 1'024,
          "the tiny assembly still fits its window");
}

/* ============================================================================
 * Information-gain-driven context acquisition (forager)
 * ========================================================================== */

using cyber::context::ForageKind;
using cyber::context::ForageOptions;
using cyber::context::ForageResult;
using cyber::context::ForageSource;

ForageSource make_source(std::string id, ForageKind kind, std::string text,
                         std::vector<std::string> identifiers,
                         std::vector<std::string> targets = {},
                         std::vector<std::string> tags = {}) {
    ForageSource source;
    source.id          = std::move(id);
    source.kind        = kind;
    source.text        = std::move(text);
    source.bytes       = source.text.size();
    source.identifiers = std::move(identifiers);
    source.targets     = std::move(targets);
    source.tags        = std::move(tags);
    return source;
}

std::vector<std::string> selected_ids(const ForageResult& result) {
    std::vector<std::string> ids;
    for (const auto& entry : result.receipt.selected) ids.push_back(entry.id);
    return ids;
}

const char* kForageTask = "fix sha256_hex in provider_transport";

/* Three sources: two workspace symbol hits (one per task identifier) and a
 * cheap git-diff path that covers neither. The cheap source is a trap for a
 * byte-greedy selector. */
std::vector<ForageSource> forager_fixture() {
    return {
        make_source("ws:symbol:provider_transport", ForageKind::WorkspaceSymbol,
                    std::string(60, 'b'), {"provider_transport"},
                    {"provider_transport"}, {"transport"}),
        /* Cheap but covers nothing: zero marginal gain at any budget. */
        make_source("git:diff", ForageKind::GitDiff, std::string(20, 'c'), {}, {}, {}),
        make_source("ws:symbol:sha256_hex", ForageKind::WorkspaceSymbol,
                    std::string(40, 'a'), {"sha256_hex"}, {"sha256_hex"}, {"crypto"}),
    };
}

void forager_selects_deterministically() {
    ForageOptions options;
    options.budget = 60;
    const ForageResult first  = cyber::context::forage_context(kForageTask, forager_fixture(), options);
    const ForageResult second = cyber::context::forage_context(kForageTask, forager_fixture(), options);
    check(selected_ids(first) == selected_ids(second),
          "forager selection is deterministic across calls");
    check(first.receipt.sha256 == second.receipt.sha256,
          "forager receipt sha is stable across calls");
    check(first.receipt.sha256.size() == 64, "forager receipt sha is a hex digest");

    std::vector<ForageSource> reversed = forager_fixture();
    std::reverse(reversed.begin(), reversed.end());
    const ForageResult permuted =
        cyber::context::forage_context(kForageTask, std::move(reversed), options);
    check(selected_ids(first) == selected_ids(permuted),
          "forager selection is independent of input order");
    check(first.receipt.sha256 == permuted.receipt.sha256,
          "forager receipt sha is independent of input order");
}

void forager_never_exceeds_budget() {
    ForageOptions options;
    options.budget = 60;
    const ForageResult result =
        cyber::context::forage_context(kForageTask, forager_fixture(), options);
    check(result.receipt.total_cost <= options.budget,
          "forager total cost never exceeds the budget");
    uint64_t summed = 0;
    for (const auto& entry : result.receipt.selected) summed += entry.cost;
    check(summed == result.receipt.total_cost,
          "receipt total cost equals the sum of selected costs");
    check(cyber::context::estimate_tokens(result.context) <= options.budget,
          "assembled context (with provenance markers) fits the budget");
}

void forager_prefers_higher_value() {
    ForageOptions options;
    options.budget = 100;
    std::vector<ForageSource> sources = {
        make_source("low", ForageKind::ToolOutput, "xxxxx", {"beta"}, {"beta"}, {"u"}),
        make_source("high", ForageKind::ToolOutput, "xxxxx", {"alpha"}, {"alpha"}, {"t"}),
    };
    const ForageResult result =
        cyber::context::forage_context("fix alpha", std::move(sources), options);
    check(result.receipt.selected.size() == 2, "both equal-cost sources fit");
    if (result.receipt.selected.size() == 2) {
        check(result.receipt.selected[0].id == "high",
              "higher-value source is selected before the lower-value one");
        check(result.receipt.selected[0].value >= result.receipt.selected[1].value,
              "selected order is non-increasing marginal value");
    }
}

void forager_fetch_failure_is_typed() {
    ForageOptions options;
    options.budget = 100;
    ForageSource good = make_source("tool:good", ForageKind::ToolOutput, "", {"alpha"},
                                    {"alpha"}, {"x"});
    good.bytes = 20;
    good.fetch = [](ForageSource& source, std::string*) {
        source.text = std::string(20, 'g');
        return true;
    };
    ForageSource bad = make_source("tool:bad", ForageKind::ToolOutput, "", {"alpha"},
                                   {"alpha"}, {"y"});
    bad.bytes = 20;
    bad.fetch = [](ForageSource&, std::string* err) {
        *err = "NODATA:adapter-offline";
        return false;
    };
    const ForageResult result =
        cyber::context::forage_context("fix alpha", {good, bad}, options);
    check(result.receipt.selected.size() == 2, "both sources are selected");
    bool saw_bad = false;
    bool saw_good = false;
    for (const auto& entry : result.receipt.selected) {
        if (entry.id == "tool:bad") {
            saw_bad = true;
            check(entry.status == "NODATA:adapter-offline",
                  "a failed fetch keeps its typed NODATA status in the receipt");
        }
        if (entry.id == "tool:good") {
            saw_good = true;
            check(entry.status == "ok", "a successful fetch is marked ok");
        }
    }
    check(saw_bad, "a failed source never silently vanishes from the receipt");
    check(saw_good, "the fetched source is receipted");
    check(result.receipt.failed == 1 && result.receipt.fetched == 1,
          "receipt counts fetched and failed sources separately");
    check(result.context.find("tool:bad") == std::string::npos,
          "a failed source contributes no context text");
    check(result.context.find("[[id=tool:good") != std::string::npos,
          "assembled context carries provenance markers");
    check(result.ok(), "one successful fetch means the result is not NODATA");
}

void forager_typed_nodata() {
    ForageOptions options;
    options.budget = 10;
    const ForageResult none = cyber::context::forage_context(kForageTask, {}, options);
    check(none.receipt.nodata == "NODATA:forager-no-context-source",
          "no candidate is typed forager-no-context-source");
    check(none.context.empty(), "no candidate yields no fabricated context");

    ForageSource offline = make_source("index", ForageKind::WorkspaceSymbol, "x", {"sha256_hex"});
    offline.available     = false;
    offline.nodata_reason = "NODATA:index-missing";
    const ForageResult unavailable =
        cyber::context::forage_context(kForageTask, {offline}, options);
    check(unavailable.receipt.nodata == "NODATA:forager-no-context-source",
          "an unavailable source is typed forager-no-context-source");
    check(!unavailable.receipt.rejected_top.empty() &&
              unavailable.receipt.rejected_top[0].why == "NODATA:index-missing",
          "the unavailable source keeps its typed reason in the receipt");

    options.budget = 0;
    const ForageResult zero = cyber::context::forage_context(kForageTask, forager_fixture(), options);
    check(zero.receipt.nodata == "NODATA:zero-budget", "zero budget is typed NODATA");

    options.budget = 100;
    const ForageResult flat = cyber::context::forage_context(
        "fix alpha", {make_source("flat", ForageKind::ToolOutput, "zz", {}, {}, {})}, options);
    check(flat.receipt.nodata == "NODATA:no-positive-gain",
          "a zero-gain source is typed no-positive-gain, not an empty success");
}

void forager_receipt_persists() {
    test_support::ScratchRoot scratch;
    const std::string path = (scratch / "forager_receipt_test.txt").string();

    ForageOptions options;
    options.budget       = 100;
    options.receipt_path = path;
    const ForageResult result =
        cyber::context::forage_context(kForageTask, forager_fixture(), options);
    check(result.receipt.persist_status == "written:" + path,
          "the receipt reports where it was persisted");

    std::ifstream in(path, std::ios::binary);
    std::ostringstream buf;
    buf << in.rdbuf();
    check(in.good() || in.eof(), "the persisted receipt is readable");
    check(buf.str() == result.receipt.serialize(),
          "the persisted receipt is byte-identical to the serialized receipt");
    check(buf.str().find("FORAGE-RECEIPT v1") != std::string::npos,
          "the persisted receipt carries its version header");
    check(buf.str().find("sha256=" + result.receipt.sha256) != std::string::npos,
          "the persisted receipt ends with its own sha");
    std::filesystem::remove(path);
}

void forager_naive_topk_negative_control() {
    ForageOptions options;
    options.budget = 100;
    const ForageResult result =
        cyber::context::forage_context(kForageTask, forager_fixture(), options);
    const std::vector<std::string> chosen = selected_ids(result);

    /* Naive policy: smallest raw payloads first under the same numeric budget. */
    std::vector<ForageSource> sources = forager_fixture();
    std::sort(sources.begin(), sources.end(), [](const ForageSource& a, const ForageSource& b) {
        if (a.bytes != b.bytes) return a.bytes < b.bytes;
        return a.id < b.id;
    });
    std::vector<std::string> naive;
    uint64_t naive_bytes = 0;
    for (const ForageSource& source : sources) {
        if (naive_bytes + source.bytes > options.budget) continue;
        naive_bytes += source.bytes;
        naive.push_back(source.id);
    }

    /* Selection table: every fixture source with its cost/value from the
     * receipt (selected or rejected) and which policy took it. */
    std::map<std::string, std::pair<uint64_t, double>> measured;
    for (const auto& entry : result.receipt.selected) measured[entry.id] = {entry.cost, entry.value};
    for (const auto& entry : result.receipt.rejected_top) measured[entry.id] = {entry.cost, entry.value};
    std::cout << "forager fixture selection table (budget=" << options.budget << " tokens):\n";
    std::cout << "  source                          bytes  cost  value   forager  naive\n";
    for (const ForageSource& source : forager_fixture()) {
        const auto it = measured.find(source.id);
        const uint64_t cost = it == measured.end() ? 0 : it->second.first;
        const double value  = it == measured.end() ? 0.0 : it->second.second;
        const bool in_forager = std::find(chosen.begin(), chosen.end(), source.id) != chosen.end();
        const bool in_naive   = std::find(naive.begin(), naive.end(), source.id) != naive.end();
        std::cout << "  " << std::left << std::setw(31) << source.id << std::right
                  << std::setw(6) << source.bytes << std::setw(6) << cost
                  << std::fixed << std::setprecision(3) << std::setw(7) << value
                  << "   " << (in_forager ? "yes" : " - ") << "      "
                  << (in_naive ? "yes" : " - ") << "\n";
    }

    check(std::find(naive.begin(), naive.end(), "git:diff") != naive.end(),
          "naive byte-greedy takes the cheap low-value source");
    check(std::find(chosen.begin(), chosen.end(), "git:diff") == chosen.end(),
          "gain-driven selection rejects the cheap low-value source");
    check(std::find(chosen.begin(), chosen.end(), "ws:symbol:provider_transport") != chosen.end(),
          "gain-driven selection takes the source covering the second task identifier");
    check(std::find(naive.begin(), naive.end(), "ws:symbol:provider_transport") == naive.end(),
          "naive byte-greedy misses the second task identifier");
    check(chosen != naive, "negative control: naive top-k by bytes differs from the gain-driven choice");
}

void js_divergence_and_selector_name_contracts() {
    using cyber::context::ForageSelector;
    using cyber::context::forage_selector_name;
    using cyber::context::js_divergence_bernoulli;

    check(std::string(forage_selector_name(ForageSelector::Submodular)) == "submodular",
          "forage_selector_name(Submodular)");
    check(std::string(forage_selector_name(ForageSelector::Sinkhorn)) == "sinkhorn",
          "forage_selector_name(Sinkhorn)");

    check(js_divergence_bernoulli(0.5, 0.5) == 0.0, "JS(0.5,0.5) == 0");
    check(js_divergence_bernoulli(0.0, 0.0) == 0.0, "JS(0,0) == 0");
    check(js_divergence_bernoulli(1.0, 1.0) == 0.0, "JS(1,1) == 0");
    check(near(js_divergence_bernoulli(0.0, 1.0), 1.0, 1e-12), "JS(0,1) == 1 bit");
    check(near(js_divergence_bernoulli(1.0, 0.0), 1.0, 1e-12), "JS(1,0) == 1 bit");
    check(js_divergence_bernoulli(0.2, 0.8) == js_divergence_bernoulli(0.8, 0.2),
          "JS is bit-exact symmetric");
    const double nan = std::numeric_limits<double>::quiet_NaN();
    const double inf = std::numeric_limits<double>::infinity();
    check(js_divergence_bernoulli(nan, 0.5) == 0.0, "non-finite JS input maps to 0.5");
    check(near(js_divergence_bernoulli(inf, 0.0), js_divergence_bernoulli(0.5, 0.0), 1e-12),
          "+inf JS input maps to 0.5");
    check(js_divergence_bernoulli(-5.0, 5.0) == 1.0, "out-of-range JS inputs clamp to [0,1]");
}

void sheaf_efe_differential_and_cutwire() {
    using cyber::context::ChunkBelief;
    using cyber::context::ForageMode;

    // Conflict fixture (CW_33_10): chunk_a and chunk_b both cover var "abi"
    // with opposite beliefs (0.95 vs 0.05). chunk_b adds one extra tag so in
    // plain mode (or beta=0, gamma=0) both chunk_a and chunk_b are selected.
    auto make_conflict_sources = []() {
        ForageSource a = make_source("chunk_a", ForageKind::FileExcerpt,
                                     "alpha body text", {"alpha"}, {"alpha"}, {"t1"});
        a.beliefs = {ChunkBelief{"abi", 0.95}};
        ForageSource b = make_source("chunk_b", ForageKind::FileExcerpt,
                                     "stale copy text", {"alpha"}, {"alpha"}, {"t2"});
        b.beliefs = {ChunkBelief{"abi", 0.05}};
        ForageSource c = make_source("chunk_c", ForageKind::FileExcerpt,
                                     "agreeing body", {"alpha"}, {"alpha"}, {"t3"});
        c.beliefs = {ChunkBelief{"abi", 0.95}};
        return std::vector<ForageSource>{a, b, c};
    };

    ForageOptions plain_opts;
    plain_opts.budget = 200;
    plain_opts.mode   = ForageMode::PlainEfe;
    const ForageResult plain =
        cyber::context::forage_context("fix alpha", make_conflict_sources(), plain_opts);

    // Cut-wire: SheafEfe with beta=0, gamma=0 MUST match PlainEfe byte-for-bit.
    ForageOptions zero_sheaf = plain_opts;
    zero_sheaf.mode        = ForageMode::SheafEfe;
    zero_sheaf.sheaf_beta  = 0.0;
    zero_sheaf.sheaf_gamma = 0.0;
    const ForageResult zero_res =
        cyber::context::forage_context("fix alpha", make_conflict_sources(), zero_sheaf);
    check(zero_res.receipt.serialize() == plain.receipt.serialize(),
          "CW_33_10: SheafEfe(beta=0,gamma=0) matches PlainEfe byte-for-byte");
    check(zero_res.receipt.sha256 == plain.receipt.sha256,
          "CW_33_10: SheafEfe(beta=0,gamma=0) matches PlainEfe sha256");

    // Negative weights clamp to 0 and also match plain byte-for-bit.
    ForageOptions neg_sheaf = plain_opts;
    neg_sheaf.mode        = ForageMode::SheafEfe;
    neg_sheaf.sheaf_beta  = -2.0;
    neg_sheaf.sheaf_gamma = -1.0;
    const ForageResult neg_res =
        cyber::context::forage_context("fix alpha", make_conflict_sources(), neg_sheaf);
    check(neg_res.receipt.sha256 == plain.receipt.sha256,
          "SheafEfe negative weights clamp to 0 and match PlainEfe");

    // Flip the knob: beta > 0 penalizes the disagreeing chunk_b and drops it.
    ForageOptions active_sheaf = plain_opts;
    active_sheaf.mode        = ForageMode::SheafEfe;
    active_sheaf.sheaf_beta  = 2.0;
    active_sheaf.sheaf_gamma = 0.0;
    const ForageResult sheaf =
        cyber::context::forage_context("fix alpha", make_conflict_sources(), active_sheaf);
    const std::vector<std::string> plain_ids = selected_ids(plain);
    const std::vector<std::string> sheaf_ids = selected_ids(sheaf);
    check(plain_ids.size() == 3, "plain selects all 3 chunks including conflicting chunk_b");
    check(sheaf.receipt.sheaf.active, "SheafEfe reports active=true when beta>0 and beliefs exist");
    check(sheaf_ids != plain_ids, "CW_33_10: flipping beta>0 changes selection on conflict fixture");
    check(std::find(sheaf_ids.begin(), sheaf_ids.end(), "chunk_b") == sheaf_ids.end(),
          "CW_33_10: conflicting chunk_b is excluded when beta=2.0");
    check(std::find(sheaf_ids.begin(), sheaf_ids.end(), "chunk_a") != sheaf_ids.end() &&
              std::find(sheaf_ids.begin(), sheaf_ids.end(), "chunk_c") != sheaf_ids.end(),
          "agreeing pair chunk_a and chunk_c are kept");
    check(sheaf.receipt.serialize().find("sheaf_active=1") != std::string::npos,
          "active SheafEfe receipt emits sheaf diagnostics");
    check(sheaf.receipt.sha256 != plain.receipt.sha256,
          "active SheafEfe receipt sha differs from PlainEfe");

    // Multi-variable cycle obstruction fixture (non-telescoping signed sum).
    ForageSource n1 = make_source("n1", ForageKind::FileExcerpt, "one", {"alpha"}, {"alpha"}, {"t1"});
    n1.beliefs = {ChunkBelief{"v1", 0.9}, ChunkBelief{"v3", 0.1}};
    ForageSource n2 = make_source("n2", ForageKind::FileExcerpt, "two", {"alpha"}, {"alpha"}, {"t2"});
    n2.beliefs = {ChunkBelief{"v1", 0.2}, ChunkBelief{"v2", 0.8}};
    ForageSource n3 = make_source("n3", ForageKind::FileExcerpt, "three", {"alpha"}, {"alpha"}, {"t3"});
    n3.beliefs = {ChunkBelief{"v2", 0.1}, ChunkBelief{"v3", 0.7}};
    ForageOptions cyc_opts;
    cyc_opts.budget      = 200;
    cyc_opts.mode        = ForageMode::SheafEfe;
    cyc_opts.sheaf_beta  = 0.0;
    cyc_opts.sheaf_gamma = 0.05;
    const ForageResult cyc_res =
        cyber::context::forage_context("fix alpha", {n1, n2, n3}, cyc_opts);
    check(cyc_res.receipt.sheaf.cycles.size() == 1,
          "multi-variable triangle yields exactly one fundamental cycle");
    check(cyc_res.receipt.sheaf.raw_obstruction > 0.1,
          "multi-variable triangle has non-zero obstruction proxy");
    check(cyc_res.receipt.sheaf.penalty > 0.0,
          "gamma>0 produces positive obstruction penalty");

    // No-beliefs typed absence in SheafEfe mode.
    ForageOptions nb_opts;
    nb_opts.budget      = 100;
    nb_opts.mode        = ForageMode::SheafEfe;
    nb_opts.sheaf_beta  = 1.0;
    const ForageResult nb_res =
        cyber::context::forage_context(kForageTask, forager_fixture(), nb_opts);
    check(!nb_res.receipt.sheaf.active, "SheafEfe with no beliefs is inactive");
    check(nb_res.receipt.sheaf.nodata == "NODATA:sheaf-no-beliefs",
          "SheafEfe with no beliefs emits NODATA:sheaf-no-beliefs");
}

void sinkhorn_forage_differential_and_fallback() {
    using cyber::context::ForageSelector;

    // Converged Sinkhorn (CW_37_02): populates real fields and selects covering chunks.
    ForageOptions sk_opts;
    sk_opts.budget   = 100;
    sk_opts.selector = ForageSelector::Sinkhorn;
    sk_opts.sinkhorn.eps_start           = 0.4;
    sk_opts.sinkhorn.eps_end             = 0.1;
    sk_opts.sinkhorn.anneal_stages       = 3;
    sk_opts.sinkhorn.max_iters_per_stage = 200;
    sk_opts.sinkhorn.tau                 = 1.0;
    sk_opts.sinkhorn.tol                 = 1e-6;
    const ForageResult sk =
        cyber::context::forage_context(kForageTask, forager_fixture(), sk_opts);

    check(sk.ok(), "converged Sinkhorn returns ok");
    check(sk.receipt.selector == "sinkhorn", "converged Sinkhorn sets selector=sinkhorn");
    check(sk.receipt.sinkhorn_converged, "converged Sinkhorn sets sinkhorn_converged=true");
    check(sk.receipt.sinkhorn_nodata.empty(), "converged Sinkhorn leaves sinkhorn_nodata empty");
    check(sk.receipt.sinkhorn_iterations > 0, "converged Sinkhorn records iterations > 0");
    check(sk.receipt.sinkhorn_epsilon > 0.0 && sk.receipt.sinkhorn_epsilon <= 0.4,
          "converged Sinkhorn records final annealed epsilon");
    check(sk.receipt.sinkhorn_marginal_residual <= 1e-3,
          "converged Sinkhorn marginal residual <= 1e-3");
    check(!sk.receipt.sinkhorn_facet_mass.empty(), "Sinkhorn populates facet mass evidence");
    check(!sk.receipt.sinkhorn_chunk_mass.empty(), "Sinkhorn populates chunk mass evidence");
    check(sk.receipt.total_cost <= sk_opts.budget, "Sinkhorn respects hard budget");
    const std::vector<std::string> sk_ids = selected_ids(sk);
    check(std::find(sk_ids.begin(), sk_ids.end(), "ws:symbol:sha256_hex") != sk_ids.end() &&
              std::find(sk_ids.begin(), sk_ids.end(), "ws:symbol:provider_transport") != sk_ids.end(),
          "Sinkhorn selects chunks covering both task identifiers");
    check(std::find(sk_ids.begin(), sk_ids.end(), "git:diff") == sk_ids.end(),
          "Sinkhorn refuses the irrelevant git:diff chunk");

    // Flip the knob: max_iters_per_stage = 1 forces non-convergence -> typed fallback.
    ForageOptions nc_opts = sk_opts;
    nc_opts.sinkhorn.max_iters_per_stage = 1;
    const ForageResult nc =
        cyber::context::forage_context(kForageTask, forager_fixture(), nc_opts);
    check(!nc.receipt.sinkhorn_converged, "CW_37_02: max_iter=1 sets sinkhorn_converged=false");
    check(nc.receipt.selector == "sinkhorn-fallback-submodular",
          "CW_37_02: max_iter=1 sets selector=sinkhorn-fallback-submodular");
    check(nc.receipt.sinkhorn_nodata == "NODATA:sinkhorn-nonconverged",
          "CW_37_02: max_iter=1 records NODATA:sinkhorn-nonconverged");
    check(nc.receipt.sinkhorn_facet_mass.empty(),
          "CW_37_02: non-converged Sinkhorn does not emit fabricated facet masses");
    check(!nc.receipt.selected.empty(),
          "CW_37_02: non-converged Sinkhorn falls back cleanly to greedy selection");
    check(nc.receipt.total_cost <= nc_opts.budget,
          "fallback selection respects hard budget");

    // Negative control: refusal_mass above max possible mass yields honest NODATA.
    ForageOptions ref_opts = sk_opts;
    ref_opts.sinkhorn.refusal_mass = 5.0;
    const ForageResult ref =
        cyber::context::forage_context(kForageTask, forager_fixture(), ref_opts);
    check(ref.receipt.sinkhorn_converged, "high refusal_mass solve still converges");
    check(ref.receipt.nodata == "NODATA:no-positive-gain",
          "high refusal_mass refuses all chunks honestly");
}

void synapse_bitemporal_and_wta_inhibition() {
    using cyber::context::BiTemporalEdge;
    using cyber::context::SynapseGraph;
    using cyber::context::SynapseOptions;
    using cyber::context::SynapseReport;

    SynapseGraph g;
    /* Empty seeds -> typed NODATA. */
    const SynapseReport empty = g.spread_activation({});
    check(empty.nodata == "NODATA:synapse-no-seeds", "SYNAPSE empty seeds returns NODATA");

    /* Active fresh edge, older active edge, expired edge, future edge, future-ingested edge. */
    g.add_edge(BiTemporalEdge{"seed", "fresh_node", 1.0, 900, 0, 900});
    g.add_edge(BiTemporalEdge{"seed", "old_active", 1.0, 100, 0, 100});
    g.add_edge(BiTemporalEdge{"seed", "expired_node", 1.0, 100, 500, 100});
    g.add_edge(BiTemporalEdge{"seed", "future_node", 1.0, 2000, 0, 2000});
    g.add_edge(BiTemporalEdge{"seed", "late_ingest", 1.0, 800, 0, 1500});
    /* Extra leaf edges so WTA has candidates below top_k. */
    g.add_edge(BiTemporalEdge{"fresh_node", "leaf_a", 0.5, 900, 0, 900});
    g.add_edge(BiTemporalEdge{"fresh_node", "leaf_b", 0.4, 900, 0, 900});
    g.add_edge(BiTemporalEdge{"old_active", "leaf_c", 0.3, 100, 0, 100});

    SynapseOptions opts;
    opts.at_time                = 1000;
    opts.respect_ingestion_time = true;
    opts.temporal_half_life_ns  = 200.0;
    opts.wta_top_k              = 3;
    opts.wta_inhibition         = 1.0;

    const SynapseReport r = g.spread_activation({"seed"}, opts);
    check(r.nodata.empty(), "SYNAPSE active run returns no nodata");
    check(r.edges_expired == 3, "SYNAPSE filters expired, future, and late-ingested edges");

    auto find_act = [&](const std::string& id) -> const cyber::context::SynapseActivation* {
        for (const auto& a : r.ranked) {
            if (a.node == id) return &a;
        }
        return nullptr;
    };
    check(find_act("expired_node") == nullptr, "expired bi-temporal edge excluded");
    check(find_act("future_node") == nullptr, "future bi-temporal edge excluded");
    check(find_act("late_ingest") == nullptr, "late-ingested edge excluded");
    check(find_act("fresh_node") != nullptr && find_act("old_active") != nullptr,
          "active nodes retained");
    check(find_act("fresh_node")->raw_activation > find_act("old_active")->raw_activation,
          "exponential temporal decay prefers fresher edge");
    check(r.nodes_inhibited > 0, "WTA lateral inhibition suppresses low-ranked nodes");

    /* Differential knob: wta_inhibition = 0 disables suppression. */
    SynapseOptions no_inh = opts;
    no_inh.wta_inhibition = 0.0;
    const SynapseReport r_no_inh = g.spread_activation({"seed"}, no_inh);
    check(r_no_inh.nodes_inhibited == 0, "wta_inhibition=0 inhibits zero nodes");

    /* Differential knob: respect_ingestion_time = false admits late_ingest. */
    SynapseOptions no_ing = opts;
    no_ing.respect_ingestion_time = false;
    const SynapseReport r_no_ing = g.spread_activation({"seed"}, no_ing);
    bool found_late = false;
    for (const auto& a : r_no_ing.ranked) {
        if (a.node == "late_ingest") found_late = true;
    }
    check(found_late, "respect_ingestion_time=false includes late-ingested edge");
}

void rg_kron_schur_coarse_graining() {
    using cyber::context::RgChunkNode;
    using cyber::context::RgCompactOptions;
    using cyber::context::RgCompactResult;
    using cyber::context::RgEdge;

    /* Empty & no-IR typed NODATA. */
    check(cyber::context::rg_compact_context({}, {}).nodata == "NODATA:rg-no-nodes",
          "RG empty graph returns NODATA");
    check(cyber::context::rg_compact_context({{"uv0", "h0", false, 1.0}}, {}).nodata ==
              "NODATA:rg-no-ir-nodes",
          "RG graph with no IR nodes returns NODATA");

    /* Two IR nodes bridged ONLY through two UV nodes (no direct IR-IR edge). */
    const std::string sha_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const std::string sha_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    std::vector<RgChunkNode> nodes = {
        {"chunk:ir_a", sha_a, true, 1.0},
        {"chunk:ir_b", sha_b, true, 2.0},
        {"chunk:uv_1", "uv1", false, 1.0},
        {"chunk:uv_2", "uv2", false, 1.0},
    };
    std::vector<RgEdge> edges = {
        {0, 2, 1.5},
        {2, 3, 2.0},
        {3, 1, 1.5},
    };

    RgCompactOptions opts_low;
    opts_low.kappa = 0.2;
    const RgCompactResult low = cyber::context::rg_compact_context(nodes, edges, opts_low);
    check(low.nodata.empty(), "RG valid graph has no nodata");
    check(low.converged, "RG CG solver converges on diagonally dominant system");
    check(low.digest.size() == 2, "RG digest retains both IR nodes");
    check(low.schur_complement.size() == 2 && low.schur_complement[0].size() == 2,
          "RG Schur complement matches |IR|x|IR|");
    check(std::fabs(low.schur_complement[0][1]) > 1e-4,
          "UV integration induces non-zero effective coupling between IR nodes");

    bool saw_a = false;
    bool saw_b = false;
    for (const auto& d : low.digest) {
        if (d.chunk_id == "chunk:ir_a" && d.sha256 == sha_a) saw_a = true;
        if (d.chunk_id == "chunk:ir_b" && d.sha256 == sha_b) saw_b = true;
    }
    check(saw_a && saw_b, "RG digest preserves exact chunk_id pointers and SHA-256");

    /* Differential knob: changing kappa shifts Schur coupling and digest SHA-256. */
    RgCompactOptions opts_high;
    opts_high.kappa = 2.0;
    const RgCompactResult high = cyber::context::rg_compact_context(nodes, edges, opts_high);
    check(high.converged, "RG CG converges at high kappa");
    check(std::fabs(high.schur_complement[0][1]) < std::fabs(low.schur_complement[0][1]),
          "higher screening kappa attenuates UV-mediated effective coupling");
    check(high.sha256 != low.sha256, "RG receipt sha256 moves with kappa");
}

void byterover_memory_tier_router() {
    using cyber::context::MemoryTier;
    using cyber::context::MemoryTierQuery;
    using cyber::context::route_memory_tier;

    MemoryTierQuery q;
    q.exact_cache_hit  = true;
    q.in_working_hot   = true;
    q.in_episodic_warm = true;
    q.in_workspace_kg  = true;
    check(route_memory_tier(q).tier == MemoryTier::L0ExactCache && route_memory_tier(q).exact,
          "ByteRover picks L0ExactCache first");
    q.exact_cache_hit = false;
    check(route_memory_tier(q).tier == MemoryTier::L1WorkingHot,
          "ByteRover picks L1WorkingHot next");
    q.in_working_hot = false;
    check(route_memory_tier(q).tier == MemoryTier::L2EpisodicWarm,
          "ByteRover picks L2EpisodicWarm next");
    q.in_episodic_warm = false;
    check(route_memory_tier(q).tier == MemoryTier::L3WorkspaceKgCold,
          "ByteRover picks L3WorkspaceKgCold next");
    q.in_workspace_kg = false;
    check(route_memory_tier(q).tier == MemoryTier::L4ExternalWeb && !route_memory_tier(q).exact,
          "ByteRover falls through to L4ExternalWeb on miss");

    /* Freshness expiry escalates even when L0 hit exists. */
    q.exact_cache_hit  = true;
    q.needs_freshness  = true;
    q.age_ns           = 500;
    q.freshness_ttl_ns = 100;
    q.external_allowed = true;
    check(route_memory_tier(q).tier == MemoryTier::L4ExternalWeb,
          "stale cache escalates to L4ExternalWeb when allowed");
    q.external_allowed = false;
    check(route_memory_tier(q).tier == MemoryTier::L3WorkspaceKgCold &&
              route_memory_tier(q).reason.find("NODATA:") == 0,
          "stale cache with external denied returns typed NODATA");
}

void synapse_extract_reachable_subgraph_and_compact_facts() {
    using cyber::context::ActiveChain;
    using cyber::context::BiTemporalEdge;
    using cyber::context::ReachableSubgraph;
    using cyber::context::SynapseGraph;
    using cyber::context::SynapseOptions;

    SynapseGraph g;
    /* Active 3-hop chain: A -> B -> C -> D. */
    g.add_edge(BiTemporalEdge{"A", "B", 1.0, 100, 0, 100});
    g.add_edge(BiTemporalEdge{"B", "C", 0.9, 100, 0, 100});
    g.add_edge(BiTemporalEdge{"C", "D", 0.8, 100, 0, 100});
    /* Active 1-hop branch from A -> E. */
    g.add_edge(BiTemporalEdge{"A", "E", 0.5, 100, 0, 100});
    /* Cycle back-edge C -> B (must not loop or pollute chain). */
    g.add_edge(BiTemporalEdge{"C", "B", 0.9, 100, 0, 100});
    /* Expired edge A -> OLD_TARGET (must be pruned & recorded in expired_targets). */
    g.add_edge(BiTemporalEdge{"A", "OLD_TARGET", 1.0, 100, 500, 100});
    /* Expired edge whose destination D IS still active via C -> D (must NOT be in expired_targets). */
    g.add_edge(BiTemporalEdge{"X", "D", 1.0, 100, 500, 100});
    /* Future edge A -> FUTURE_TARGET (must be expired at t=1000). */
    g.add_edge(BiTemporalEdge{"A", "FUTURE_TARGET", 1.0, 2000, 0, 2000});
    /* Unreachable active decoy component: Z1 -> Z2 -> Z3. */
    g.add_edge(BiTemporalEdge{"Z1", "Z2", 1.0, 100, 0, 100});
    g.add_edge(BiTemporalEdge{"Z2", "Z3", 1.0, 100, 0, 100});

    SynapseOptions opts;
    opts.at_time       = 1000;
    opts.max_hops      = 4;
    opts.decay_per_hop = 0.8;

    const ReachableSubgraph sub = g.extract_reachable_subgraph({"A"}, opts);
    check(sub.edges_expired == 3,
          "extract_reachable_subgraph counts expired and future edges");
    check(sub.edges_decoy_pruned == 3,
          "extract_reachable_subgraph prunes decoy edges and cycle back-edge");
    check(sub.active_edges.size() == 4,
          "extract_reachable_subgraph keeps exact 4 forward active edges");
    check(sub.active_edges.size() + sub.edges_expired + sub.edges_decoy_pruned == g.edge_count(),
          "extract_reachable_subgraph accounts for every edge");

    /* expired_targets contains OLD_TARGET and FUTURE_TARGET, NOT active D. */
    const bool has_old = std::find(sub.expired_targets.begin(), sub.expired_targets.end(),
                                   "OLD_TARGET") != sub.expired_targets.end();
    const bool has_fut = std::find(sub.expired_targets.begin(), sub.expired_targets.end(),
                                   "FUTURE_TARGET") != sub.expired_targets.end();
    const bool has_d   = std::find(sub.expired_targets.begin(), sub.expired_targets.end(),
                                   "D") != sub.expired_targets.end();
    check(has_old && has_fut && !has_d,
          "expired_targets holds only inactive expired/future destinations");

    /* Chains sorted by hop count desc: A -> B -> C -> D first, then A -> E. */
    check(sub.chains.size() == 2,
          "cycle-safe non-backtracking DFS yields exactly 2 maximal chains");
    if (sub.chains.size() == 2) {
        const ActiveChain& c0 = sub.chains[0];
        const ActiveChain& c1 = sub.chains[1];
        check(c0.hops == 3 && c0.nodes == (std::vector<std::string>{"A", "B", "C", "D"}),
              "longest maximal chain A -> B -> C -> D ranks first");
        check(c1.hops == 1 && c1.nodes == (std::vector<std::string>{"A", "E"}),
              "shorter branch A -> E ranks second");
    }

    /* render_compact_facts emits chain, 1-hop active, expired targets, zero decoys. */
    const std::string rendered = g.render_compact_facts(sub, opts.at_time);
    check(rendered.find("Active at t=1000:") != std::string::npos,
          "render_compact_facts includes timestamp header");
    check(rendered.find("Chain: A -> B -> C -> D") != std::string::npos,
          "render_compact_facts emits multi-hop chain");
    check(rendered.find("Active: A -> E") != std::string::npos,
          "render_compact_facts emits 1-hop edge concisely");
    check(rendered.find("OLD_TARGET") != std::string::npos,
          "render_compact_facts lists expired target");
    check(rendered.find("Z1") == std::string::npos &&
              rendered.find("Z2") == std::string::npos &&
              rendered.find("Z3") == std::string::npos,
          "render_compact_facts emits zero decoy edges");

    /* Differential knob: max_hops=2 cuts D out of the reachable subgraph. */
    SynapseOptions hop2 = opts;
    hop2.max_hops = 2;
    const ReachableSubgraph sub2 = g.extract_reachable_subgraph({"A"}, hop2);
    check(sub2.edges_decoy_pruned == sub.edges_decoy_pruned + 1,
          "max_hops=2 prunes the hop-3 edge C -> D");
    check(!sub2.chains.empty() && sub2.chains[0].hops == 2 &&
              sub2.chains[0].nodes == (std::vector<std::string>{"A", "B", "C"}),
          "max_hops=2 truncates maximal chain cleanly to A -> B -> C");
    check(g.render_compact_facts(sub2, hop2.at_time).find("-> D") == std::string::npos,
          "render_compact_facts reflects max_hops=2 pruning");

    /* Empty seeds prune all active edges safely. */
    const ReachableSubgraph no_seed = g.extract_reachable_subgraph({}, opts);
    check(no_seed.active_edges.empty() && no_seed.chains.empty(),
          "empty seeds return empty reachable subgraph");
}

/* BoR adaptive tool shortlisting receipt + negative controls (REQ-33-19). */
void bor_shortlist_receipts_and_negative_controls() {
    using cyber::context::BorShortlist;
    using cyber::context::BorShortlistOptions;
    using cyber::context::ToolCandidate;

    const auto tool = [](std::string id, std::string summary,
                         std::vector<std::string> tags, uint64_t cost,
                         bool available = true) {
        ToolCandidate t;
        t.id = std::move(id);
        t.summary = std::move(summary);
        t.tags = std::move(tags);
        t.token_cost = cost;
        t.available = available;
        if (!available) t.nodata_reason = "NODATA:tool-disabled";
        return t;
    };
    const auto sha_of = [](const std::vector<std::string>& ids) {
        std::string canon = "bor-v1\n";
        for (const std::string& id : ids) canon += id + "\n";
        return cyber::core::sha256_hex(canon);
    };

    /* 125-tool fixture: 3 meaningful tools + 121 noise + 1 unavailable. */
    std::vector<ToolCandidate> catalog;
    catalog.push_back(tool("read_file", "read a file from disk", {"fs", "read"}, 20));
    catalog.push_back(tool("write_file", "write a file to disk", {"fs", "write"}, 20));
    catalog.push_back(tool("git_diff", "show the git diff", {"git"}, 15));
    for (int i = 0; i < 121; ++i) {
        catalog.push_back(tool("noise_" + std::to_string(i),
                               "unrelated operation " + std::to_string(i),
                               {"topic" + std::to_string(i)}, 10));
    }
    catalog.push_back(tool("disabled_tool", "read a file", {"fs"}, 5, false));
    check(catalog.size() == 125, "the fixture is exactly 125 tools");

    BorShortlistOptions opt;
    opt.max_tools = 12;
    const BorShortlist a =
        cyber::context::bor_shortlist_tools("read the file from disk", catalog, opt);
    check(a.tools_offered.size() == 12,
          "the menu is hard-bounded on the 125-tool fixture");
    check(a.tools_offered.size() < catalog.size(),
          "the shortlist is never the full catalog");
    check(!a.tools_offered.empty() && a.tools_offered[0] == "read_file",
          "the task-matching tool ranks first");
    check(a.shortlist_sha256 == sha_of(a.tools_offered),
          "shortlist_sha256 is the canonical offered-id digest");
    check(a.shortlist_sha256.size() == 64, "the digest is 64 hex chars");

    /* Determinism: same input, and input order does not matter (ties break
     * by id, and the score depends only on the selected tag set). */
    const BorShortlist again =
        cyber::context::bor_shortlist_tools("read the file from disk", catalog, opt);
    check(again.shortlist_sha256 == a.shortlist_sha256,
          "same task and catalog yield the same shortlist");
    std::vector<ToolCandidate> reversed(catalog.rbegin(), catalog.rend());
    const BorShortlist rev =
        cyber::context::bor_shortlist_tools("read the file from disk", reversed, opt);
    check(rev.shortlist_sha256 == a.shortlist_sha256,
          "catalog order does not change the shortlist");

    /* Tamper: dropping the top tool must change the digest (the receipt is
     * sensitive to the menu, not a constant). */
    std::vector<ToolCandidate> tampered;
    for (const ToolCandidate& t : catalog) {
        if (t.id != a.tools_offered[0]) tampered.push_back(t);
    }
    const BorShortlist tam =
        cyber::context::bor_shortlist_tools("read the file from disk", tampered, opt);
    check(tam.shortlist_sha256 != a.shortlist_sha256,
          "removing a selected tool changes shortlist_sha256");

    /* Overlap penalty: the second fs tool pays for the shared tag, and the
     * receipt records the maximum. */
    const std::vector<ToolCandidate> pair = {
        tool("read_file", "read a file", {"fs", "read"}, 20),
        tool("write_file", "write a file", {"fs", "write"}, 20),
    };
    const BorShortlist c = cyber::context::bor_shortlist_tools("file", pair, opt);
    double read_penalty = -1.0;
    double write_penalty = -1.0;
    for (const auto& ch : c.ranked) {
        if (ch.id == "read_file") read_penalty = ch.overlap_penalty;
        if (ch.id == "write_file") write_penalty = ch.overlap_penalty;
    }
    check(read_penalty == 0.0, "the first fs tool pays no overlap penalty");
    check(write_penalty > read_penalty, "a redundant tool pays for the shared tag");
    check(c.overlap_penalty_max >= write_penalty,
          "overlap_penalty_max tracks the worst penalty");

    /* Only available tools are offered; unavailable and duplicate ids keep
     * typed reasons instead of disappearing silently. */
    bool disabled_offered = false;
    bool disabled_typed = false;
    for (const std::string& id : a.tools_offered) {
        if (id == "disabled_tool") disabled_offered = true;
    }
    for (const auto& ch : a.ranked) {
        if (ch.id == "disabled_tool") disabled_typed = ch.reason == "NODATA:tool-disabled";
    }
    check(!disabled_offered, "an unavailable tool is never offered");
    check(disabled_typed, "an unavailable tool keeps its typed reason");

    const std::vector<ToolCandidate> dup = {
        tool("same", "one", {"x"}, 1), tool("same", "two", {"y"}, 1)};
    const BorShortlist d = cyber::context::bor_shortlist_tools("same", dup, opt);
    int dup_typed = 0;
    for (const auto& ch : d.ranked) {
        if (ch.reason == "NODATA:tool-id-duplicate") ++dup_typed;
    }
    check(dup_typed == 1, "a duplicate tool id is typed, not silently merged");
    check(std::count(d.tools_offered.begin(), d.tools_offered.end(), "same") == 1,
          "a duplicate id is offered at most once");

    /* Fail-closed absences: empty task, malformed catalog, empty catalog. */
    const BorShortlist blank = cyber::context::bor_shortlist_tools("   ", catalog, opt);
    check(blank.nodata == "NODATA:bor-empty-task" && blank.tools_offered.empty(),
          "a blank task fails closed with no menu");

    const std::vector<ToolCandidate> malformed = {tool("", "no id", {"x"}, 1),
                                                  tool("", "no id either", {"y"}, 1)};
    const BorShortlist bad =
        cyber::context::bor_shortlist_tools("anything", malformed, opt);
    check(bad.nodata == "NODATA:bor-catalog-malformed" && bad.tools_offered.empty(),
          "an id-less catalog is typed malformed, not an empty success");

    const BorShortlist none = cyber::context::bor_shortlist_tools("x", {});
    check(none.nodata == "NODATA:bor-no-tools",
          "an empty catalog is a typed absence, not an empty success");
}

} // namespace

int main() {
    budget_never_exceeded();
    equal_scores_terminate();
    higher_value_item_wins();
    deterministic_tie_break_by_id();
    oversized_item_skipped();
    redundancy_penalty_prefers_diversity();
    ttl_drops_and_decays();
    typed_nodata();
    serialization_is_stable();

    estimator_is_deterministic_and_utf8_aware();
    const CorpusError err = measure_corpus_error();
    estimator_error_is_bounded_and_printed(err);

    pinned_never_evicted();
    pinned_overflow_is_typed_nodata();
    accounting_is_exact();
    over_budget_items_are_summarized_with_provenance();
    source_diversity_caps_one_file();
    mag_anchor_reachability_ranks_near_nodes();
    recency_prefers_recent_evidence();
    determinism_across_runs_and_permutations();
    fixture_measurement(err);

    p4_synthesis_window_scaling();
    folding_negative_control();
    cold_overflow_is_receipted();

    forager_selects_deterministically();
    forager_never_exceeds_budget();
    forager_prefers_higher_value();
    forager_fetch_failure_is_typed();
    forager_typed_nodata();
    forager_receipt_persists();
    forager_naive_topk_negative_control();
    js_divergence_and_selector_name_contracts();
    sheaf_efe_differential_and_cutwire();
    sinkhorn_forage_differential_and_fallback();
    synapse_bitemporal_and_wta_inhibition();
    synapse_extract_reachable_subgraph_and_compact_facts();
    rg_kron_schur_coarse_graining();
    byterover_memory_tier_router();
    bor_shortlist_receipts_and_negative_controls();

    std::cout << "fog_context: " << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
