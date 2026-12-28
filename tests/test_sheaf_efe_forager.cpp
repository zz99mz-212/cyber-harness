#include "cyber/sheaf_efe_forager.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool cond, const char* msg) {
    if (cond) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << msg << "\n";
    }
}

bool near(double a, double b, double eps = 1e-12) {
    return std::fabs(a - b) <= eps;
}

using cyber::sheaf_efe::LocalBelief;
using cyber::sheaf_efe::SheafChunk;
using cyber::sheaf_efe::SheafEfeOptions;
using cyber::sheaf_efe::SheafEfeReport;
using cyber::sheaf_efe::SheafEfeResult;

void test_js_bernoulli_and_categorical() {
    using cyber::sheaf_efe::js_divergence_bernoulli;
    using cyber::sheaf_efe::js_divergence_categorical;

    check(js_divergence_bernoulli(0.0, 0.0) == 0.0, "JS(0,0)==0");
    check(js_divergence_bernoulli(0.3, 0.3) == 0.0, "JS(0.3,0.3)==0");
    check(js_divergence_bernoulli(1.0, 1.0) == 0.0, "JS(1,1)==0");
    check(near(js_divergence_bernoulli(0.0, 1.0), 1.0), "JS(0,1)==1");
    check(near(js_divergence_bernoulli(1.0, 0.0), 1.0), "JS(1,0)==1");
    check(js_divergence_bernoulli(0.15, 0.85) == js_divergence_bernoulli(0.85, 0.15),
          "JS bernoulli is bit-exact symmetric");
    const double nan = std::numeric_limits<double>::quiet_NaN();
    check(js_divergence_bernoulli(nan, 0.5) == 0.0, "JS(NaN,0.5)==0");
    check(js_divergence_bernoulli(-3.0, 4.0) == 1.0, "JS clamps inputs to [0,1]");

    const std::array<double, 3> p{1.0, 0.0, 0.0};
    const std::array<double, 3> q{0.0, 1.0, 0.0};
    const std::array<double, 2> short_p{2.0, 0.0};
    const std::array<double, 3> zero{0.0, 0.0, 0.0};
    check(near(js_divergence_categorical(p, p), 0.0), "JS cat identical == 0");
    check(near(js_divergence_categorical(p, q), 1.0), "JS cat orthogonal == 1");
    check(near(js_divergence_categorical(short_p, q), 1.0),
          "JS cat pads shorter vector and renormalizes");
    check(js_divergence_categorical(p, zero) == 0.0, "JS cat all-zero returns 0");
    check(js_divergence_categorical({}, p) == 0.0, "JS cat empty returns 0");
    check(near(js_divergence_categorical(p, q), js_divergence_categorical(q, p)),
          "JS cat is symmetric");
}

void test_evaluate_set_order_independence_and_cycles() {
    SheafChunk a{"a", 10, 1.0, 0.0, {"v1", "v3"}, {{"v1", 0.9}, {"v3", 0.1}}, true, ""};
    SheafChunk b{"b", 10, 1.0, 0.0, {"v1", "v2"}, {{"v1", 0.2}, {"v2", 0.8}}, true, ""};
    SheafChunk c{"c", 10, 1.0, 0.0, {"v2", "v3"}, {{"v2", 0.1}, {"v3", 0.7}}, true, ""};

    const std::vector<SheafChunk> fwd{a, b, c};
    const std::vector<SheafChunk> rev{c, b, a};
    const SheafEfeReport r1 = cyber::sheaf_efe::evaluate_set(fwd, 1.5, 2.0);
    const SheafEfeReport r2 = cyber::sheaf_efe::evaluate_set(rev, 1.5, 2.0);

    check(r1.active, "evaluate_set reports active=true");
    check(r1.overlap_pairs == 3 && r1.overlap_variables == 3,
          "triangle has 3 overlap pairs and 3 incidences");
    check(r1.cycles.size() == 1, "triangle has 1 fundamental cycle");
    check(r1.cycles[0].name == "a->b->c->a", "cycle name is canonically rotated");
    check(r1.raw_obstruction > 0.0, "multi-variable triangle has non-zero obstruction");
    check(near(r1.raw_js, r2.raw_js) && near(r1.raw_obstruction, r2.raw_obstruction),
          "evaluate_set is order-independent");
    check(near(r1.penalty, 1.5 * r1.raw_js + 2.0 * r1.raw_obstruction),
          "penalty equals beta*raw_js + gamma*raw_obstruction");

    // Single-variable cycle telescopes to zero signed sum.
    SheafChunk s1{"s1", 1, 1.0, 0.0, {}, {{"x", 0.1}}, true, ""};
    SheafChunk s2{"s2", 1, 1.0, 0.0, {}, {{"x", 0.9}}, true, ""};
    SheafChunk s3{"s3", 1, 1.0, 0.0, {}, {{"x", 0.4}}, true, ""};
    const std::vector<SheafChunk> single_var{s1, s2, s3};
    const SheafEfeReport rs = cyber::sheaf_efe::evaluate_set(single_var, 1.0, 1.0);
    check(rs.cycles.size() == 1, "single-variable triangle still names cycle");
    check(near(rs.raw_obstruction, 0.0), "single-variable cycle telescopes to zero");
    check(rs.raw_js > 0.5, "single-variable cycle still incurs JS disagreement");

    // Duplicate variable: last entry wins; empty var and NaN ignored.
    SheafChunk d1{"d1", 1, 1.0, 0.0, {},
                  {{"", 0.9}, {"x", std::numeric_limits<double>::quiet_NaN()}, {"x", 0.0}, {"x", 1.0}},
                  true, ""};
    SheafChunk d2{"d2", 1, 1.0, 0.0, {}, {{"x", 0.0}}, true, ""};
    const std::vector<SheafChunk> dup{d1, d2};
    const SheafEfeReport rd = cyber::sheaf_efe::evaluate_set(dup, 1.0, 0.0);
    check(near(rd.raw_js, 1.0), "duplicate variable last-entry-wins and NaN/empty ignored");
}

void test_cutwire_delegation_and_differential_selection() {
    std::vector<SheafChunk> cands{
        {"a", 10, 1.0, 0.5, {"v1"}, {{"v1", 0.95}}, true, ""},
        {"b", 10, 0.9, 0.5, {"v2"}, {{"v1", 0.05}}, true, ""},
        {"c", 10, 0.8, 0.4, {"v3"}, {{"v1", 0.95}}, true, ""},
    };

    SheafEfeOptions plain_opts;
    plain_opts.token_budget = 50;
    plain_opts.beta         = 0.0;
    plain_opts.gamma        = 0.0;
    const SheafEfeResult plain = cyber::sheaf_efe::select_plain(cands, plain_opts);
    const SheafEfeResult sheaf0 = cyber::sheaf_efe::select_sheaf(cands, plain_opts);

    check(sheaf0.serialize() == plain.serialize(),
          "select_sheaf(beta=0,gamma=0) delegates byte-identically to select_plain");
    check(plain.ids.size() == 3, "plain selects all 3 chunks");

    SheafEfeOptions active = plain_opts;
    active.beta  = 3.0;
    active.gamma = 0.0;
    const SheafEfeResult sheaf = cyber::sheaf_efe::select_sheaf(cands, active);
    check(sheaf.ids != plain.ids, "flipping beta>0 changes selection");
    check(std::find(sheaf.ids.begin(), sheaf.ids.end(), "b") == sheaf.ids.end(),
          "disagreeing chunk b is rejected when beta=3.0");
    check(near(sheaf.sheaf_value,
               sheaf.plain_value - sheaf.report.beta * sheaf.report.raw_js -
                   sheaf.report.gamma * sheaf.report.raw_obstruction),
          "sheaf_value == plain_value - beta*raw_js - gamma*raw_obstruction");
    check(sheaf.stopped_priced, "priced_stop halts when remaining marginal <= 0");
}

void test_priced_stop_and_determinism() {
    std::vector<SheafChunk> cands{
        {"z", 10, 2.0, 0.0, {"u"}, {{"v1", 0.8}}, true, ""},
        {"a", 10, 0.2, 0.0, {"w"}, {{"v1", 0.8}}, true, ""},
        {"m", 10, 1.0, 0.0, {"x"}, {{"v1", 0.8}}, true, ""},
    };
    SheafEfeOptions opts;
    opts.token_budget = 100;
    opts.token_price  = 0.05; // 0.5 per 10-token chunk -> "a" (0.2) has negative marginal
    opts.priced_stop  = true;
    opts.beta         = 0.5;

    const SheafEfeResult stopped = cyber::sheaf_efe::select_sheaf(cands, opts);
    check(stopped.ids.size() == 2 && stopped.stopped_priced,
          "priced_stop excludes negative-marginal chunk 'a'");

    opts.priced_stop = false;
    const SheafEfeResult unstopped = cyber::sheaf_efe::select_sheaf(cands, opts);
    check(unstopped.ids.size() == 3 && !unstopped.stopped_priced,
          "disabling priced_stop continues until budget/candidates exhausted");

    // Input permutation invariance.
    std::vector<SheafChunk> rev(cands.rbegin(), cands.rend());
    opts.priced_stop = true;
    const SheafEfeResult permuted = cyber::sheaf_efe::select_sheaf(rev, opts);
    check(permuted.serialize() == stopped.serialize(),
          "select_sheaf serialization is invariant to input permutation");

    // Typed NODATA paths.
    SheafEfeOptions zero_b;
    zero_b.token_budget = 0;
    check(cyber::sheaf_efe::select_sheaf(cands, zero_b).nodata == "NODATA:zero-budget",
          "zero budget returns NODATA:zero-budget");
    SheafEfeOptions empty_opts;
    empty_opts.token_budget = 50;
    check(cyber::sheaf_efe::select_sheaf({}, empty_opts).nodata == "NODATA:no-context-source",
          "empty candidates return NODATA:no-context-source");

    std::vector<SheafChunk> no_beliefs{
        {"nb", 5, 1.0, 0.0, {"u"}, {}, true, ""},
    };
    SheafEfeOptions nb_opts;
    nb_opts.token_budget = 50;
    nb_opts.beta         = 1.0;
    const SheafEfeResult nb = cyber::sheaf_efe::select_sheaf(no_beliefs, nb_opts);
    check(nb.report.nodata == "NODATA:sheaf-no-beliefs",
          "no usable beliefs reports NODATA:sheaf-no-beliefs");
}

} // namespace

int main() {
    test_js_bernoulli_and_categorical();
    test_evaluate_set_order_independence_and_cycles();
    test_cutwire_delegation_and_differential_selection();
    test_priced_stop_and_determinism();

    std::cout << "sheaf_efe_forager: " << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
