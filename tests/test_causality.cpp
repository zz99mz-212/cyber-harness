/*
 * Standalone tests for cyber::causal.
 *
 * Build (the module is not yet wired into the shared library, so link the
 * translation units directly):
 *   g++ -std=c++23 -O3 -mavx2 -mfma -fno-fast-math -ffp-contract=off \
 *       -Wall -Wextra -Werror -Iinclude tests/test_causality.cpp \
 *       src/cognitive/causality.cpp src/cognitive/science.cpp \
 *       -o /tmp/opencode/test_causality && /tmp/opencode/test_causality
 */

#include "cyber/causality.hpp"
#include "cyber/science.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <fstream>
#include <functional>
#include <limits>
#include <map>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char* name, const char* detail = "") {
    if (cond) {
        ++g_pass;
        std::printf("[PASS] %s%s%s\n", name, *detail ? " (" : "", detail);
        if (*detail) std::printf(")\n");
    } else {
        ++g_fail;
        std::printf("[FAIL] %s%s%s\n", name, *detail ? " (" : "", detail);
        if (*detail) std::printf(")\n");
    }
}

bool near(double a, double b, double tol) {
    return std::isfinite(a) && std::isfinite(b) && std::abs(a - b) <= tol;
}

using Env = std::map<std::string, double>;
using Fn = std::function<double(const Env&)>;

Fn source(const std::string& key) {
    return [key](const Env& e) {
        const auto it = e.find(key);
        return it == e.end() ? 0.0 : it->second;
    };
}

double ols_coef(const std::vector<std::vector<double>>& rows,
                const std::vector<double>& y, std::size_t col) {
    const std::size_t n = rows.size();
    const std::size_t k = rows[0].size();
    std::vector<double> xtx(k * k, 0.0);
    std::vector<double> xty(k, 0.0);
    for (std::size_t r = 0; r < n; ++r) {
        for (std::size_t a = 0; a < k; ++a) {
            xty[a] += rows[r][a] * y[r];
            for (std::size_t b = 0; b < k; ++b) xtx[a * k + b] += rows[r][a] * rows[r][b];
        }
    }
    const auto sol = cyber::science::lu_solve(xtx, xty, k);
    if (!sol.ok) return std::numeric_limits<double>::quiet_NaN();
    return sol.value[col];
}

/* A DAG builder for the graph-only tests. */
cyber::causal::Scm make_graph(
    const std::vector<std::string>& nodes,
    const std::vector<std::pair<std::string, std::string>>& edges) {
    cyber::causal::Scm s;
    for (const std::string& id : nodes) s.add_node(id, source(id));
    for (const auto& [p, c] : edges) s.add_edge(p, c);
    return s;
}

bool set_equals(const std::vector<std::string>& got,
                const std::vector<std::string>& want) {
    std::vector<std::string> a = got;
    std::vector<std::string> b = want;
    std::sort(a.begin(), a.end());
    std::sort(b.begin(), b.end());
    return a == b;
}

} // namespace

int main() {
    using namespace cyber::causal;

    /* ---------------- d-separation: chain / fork / collider ---------------- */
    {
        std::printf("\n-- d-separation --\n");
        /* Print a small table of the three canonical motifs. */
        const char* motifs[3] = {"chain A->B->C", "fork A<-B->C", "collider A->B<-C"};
        const bool marginal[3] = {false, false, true};
        const bool given_b[3] = {true, true, false};

        /* chain */
        Scm chain = make_graph({"A", "B", "C"}, {{"A", "B"}, {"B", "C"}});
        bool m = chain.d_separated({"A"}, {"C"}, {});
        bool g = chain.d_separated({"A"}, {"C"}, {"B"});
        std::printf("   %-18s marginal sep=%d  given B sep=%d\n", motifs[0], m, g);
        check(m == marginal[0], "chain: A not separated from C marginally");
        check(g == given_b[0], "chain: A separated from C given B");

        /* fork */
        Scm fork = make_graph({"A", "B", "C"}, {{"B", "A"}, {"B", "C"}});
        m = fork.d_separated({"A"}, {"C"}, {});
        g = fork.d_separated({"A"}, {"C"}, {"B"});
        std::printf("   %-18s marginal sep=%d  given B sep=%d\n", motifs[1], m, g);
        check(m == marginal[1], "fork: A not separated from C marginally");
        check(g == given_b[1], "fork: A separated from C given B");

        /* collider */
        Scm coll = make_graph({"A", "B", "C"}, {{"A", "B"}, {"C", "B"}});
        m = coll.d_separated({"A"}, {"C"}, {});
        g = coll.d_separated({"A"}, {"C"}, {"B"});
        std::printf("   %-18s marginal sep=%d  given B sep=%d\n", motifs[2], m, g);
        check(m == marginal[2], "collider: A separated from C marginally");
        check(g == given_b[2], "collider: A NOT separated from C given B (opened)");

        std::string err;
        check(!coll.d_separated({"A"}, {"Z"}, {}, &err) && !err.empty(),
              "unknown node is NODATA, not false silently");
    }

    /* ---------------- backdoor sets ---------------- */
    {
        std::printf("\n-- backdoor adjustment --\n");
        /* U confounds X and Y; C is a collider descendant of X and Y. */
        Scm s = make_graph({"U", "X", "Y", "C"},
                           {{"U", "X"}, {"U", "Y"}, {"X", "Y"}, {"X", "C"}, {"Y", "C"}});
        const auto bd = s.backdoor_adjustment_set("X", "Y");
        check(bd.identifiable, "backdoor: confounder graph identifiable");
        check(set_equals(bd.adjustment_set, {"U"}), "backdoor: minimal set is {U}");
        check(!set_equals(bd.adjustment_set, {"C"}),
              "backdoor: collider C is never in the set");
        check(!s.d_separated({"X"}, {"Y"}, {"C"}),
              "backdoor: conditioning on the collider does NOT separate");

        /* Pure collider: no confounder, so the empty set is valid. */
        Scm c = make_graph({"X", "Y", "C"}, {{"X", "C"}, {"Y", "C"}});
        const auto ce = c.backdoor_adjustment_set("X", "Y");
        check(ce.identifiable && ce.adjustment_set.empty(),
              "backdoor: pure collider needs the empty set");

        /* Apply the set: OLS with the adjustment recovers the true effect. */
        cyber::science::Xoshiro256 rng(1234);
        const std::size_t N = 4000;
        std::vector<std::vector<double>> naive;
        std::vector<std::vector<double>> adjusted;
        std::vector<double> yv;
        naive.reserve(N);
        adjusted.reserve(N);
        yv.reserve(N);
        for (std::size_t i = 0; i < N; ++i) {
            const double u = rng.uniform() * 2.0 - 1.0;
            const double nx = rng.uniform() * 2.0 - 1.0;
            const double ny = rng.uniform() * 2.0 - 1.0;
            const double x = u + nx;
            const double y = 2.0 * x + 3.0 * u + ny; /* true ATE of X on Y is 2 */
            naive.push_back({1.0, x});
            adjusted.push_back({1.0, x, u});
            yv.push_back(y);
        }
        const double b_naive = ols_coef(naive, yv, 1);
        const double b_adj = ols_coef(adjusted, yv, 1);
        std::printf("   true ATE=2  naive beta=%.4f  adjusted beta=%.4f\n", b_naive,
                    b_adj);
        check(std::abs(b_naive - 2.0) > 0.5, "backdoor: naive estimate is confounded");
        check(near(b_adj, 2.0, 0.05), "backdoor: adjusting for {U} recovers ATE=2");
    }

    /* ---------------- counterfactuals and do() vs conditioning ---------------- */
    {
        std::printf("\n-- counterfactual --\n");
        Scm s;
        s.add_node("Ux", source("Ux"));
        s.add_node("X", [](const Env& e) { return e.at("Ux"); });
        s.add_node("Y", [](const Env& e) { return 2.0 * e.at("X"); });

        /* Observed Y = 3 while the mechanism predicts 2, so the abduction
         * must recover the additive residual u_Y = 1. */
        const Env obs{{"Ux", 1.0}, {"X", 1.0}, {"Y", 3.0}};
        const auto cf = s.counterfactual(obs, "X", 2.0);
        check(cf.ok, "counterfactual: query succeeds");
        check(near(cf.noise.at("Y"), 1.0, 1e-12), "counterfactual: abducted u_Y = 1");
        check(near(cf.world.at("Y"), 5.0, 1e-12),
              "counterfactual: do(X=2) gives Y=5 (analytic)");

        /* Intervening back to the observed value reproduces the observation. */
        const auto same = s.counterfactual(obs, "X", 1.0);
        check(same.ok && near(same.world.at("Y"), 3.0, 1e-12),
              "counterfactual: do(X=1) recovers the observation Y=3");

        /* do() cuts the confounder; conditioning keeps it. */
        Scm conf;
        conf.add_node("U", source("U"));
        conf.add_node("X", [](const Env& e) { return e.at("U"); });
        conf.add_node("Y", [](const Env& e) { return e.at("X") + e.at("U"); });

        const Env observed = conf.evaluate({{"U", 1.0}});
        const Env intervened = conf.do_intervene({{"U", 1.0}}, "X", 0.0);
        const Env conditioned = conf.evaluate({{"U", 0.0}}); /* X = 0 implies U = 0 */
        std::printf("   observational Y=%.1f  do(X=0) Y=%.1f  cond(X=0) Y=%.1f\n",
                    observed.at("Y"), intervened.at("Y"), conditioned.at("Y"));
        check(near(observed.at("Y"), 2.0, 1e-12), "do/condition: observational Y=2");
        check(near(intervened.at("Y"), 1.0, 1e-12), "do/condition: do(X=0) gives Y=1");
        check(near(conditioned.at("Y"), 0.0, 1e-12),
              "do/condition: conditioning on X=0 gives Y=0");
        check(std::abs(intervened.at("Y") - conditioned.at("Y")) > 0.5,
              "do/condition: do() and conditioning differ");
    }

    /* ---------------- dynamical influence graph + light cone ---------------- */
    {
        std::printf("\n-- dynamical causality --\n");
        const Derivative deriv = [](const cyber::science::Vec& x) {
            return cyber::science::Vec{-x[0] + 0.5 * x[1], -x[1] + 0.5 * x[0]};
        };
        const cyber::science::Vec state{1.0, 1.0};

        const InfluenceGraph g1 = influence_graph(deriv, state, 1e-6, 1e-6);
        const InfluenceGraph g2 = influence_graph(deriv, state, 1e-6, 1e-6);
        check(g1.ok, "influence: graph computed");
        check(g1.jacobian == g2.jacobian && g1.edges == g2.edges,
              "influence: deterministic");
        check(near(g1.jacobian[0 * 2 + 1], 0.5, 1e-6),
              "influence: J_01 = df_0/dx_1 = 0.5");
        check(g1.edges.size() == 4, "influence: 4 edges (both directions + self)");

        const LightConeReport local =
            check_light_cone(g1, {0.0, 0.4}, 1.0, 1.0);
        std::printf("   local:  verdict=%s worst_excess=%.2f\n", local.verdict.c_str(),
                    local.worst_excess);
        check(local.ok && !local.violation,
              "light cone: sub-luminal dependency is consistent");

        const LightConeReport planted =
            check_light_cone(g1, {0.0, 10.0}, 1.0, 1.0);
        std::printf("   planted: verdict=%s worst_excess=%.2f edges=%zu\n",
                    planted.verdict.c_str(), planted.worst_excess,
                    planted.violating_edges.size());
        check(planted.ok && planted.violation,
              "light cone: planted superluminal dependency is RED");
        check(planted.verdict == "RED:causality-violation",
              "light cone: verdict is the typed RED");
        check(planted.violating_edges.size() == 2,
              "light cone: both cross-site edges flagged");
    }

    /* ---------------- Granger causality + transfer entropy ---------------- */
    {
        std::printf("\n-- time-series causality --\n");
        const std::size_t T = 600;
        cyber::science::Xoshiro256 rng(9876);
        cyber::science::Vec x(T, 0.0);
        cyber::science::Vec y(T, 0.0);
        for (std::size_t t = 1; t < T; ++t) {
            const double ex = rng.uniform() * 2.0 - 1.0;
            const double ey = rng.uniform() * 2.0 - 1.0;
            x[t] = 0.5 * x[t - 1] + ex;
            y[t] = 0.4 * x[t - 1] + 0.5 * y[t - 1] + ey;
        }
        const std::vector<cyber::science::Vec> series{x, y};

        const GrangerResult xy = granger_cause(series, 0, 1, 1, 0.05);
        const GrangerResult yx = granger_cause(series, 1, 0, 1, 0.05);
        std::printf("   Granger x->y: F=%.3f p=%.3g detected=%d\n", xy.f_stat,
                    xy.p_value, static_cast<int>(xy.detected));
        std::printf("   Granger y->x: F=%.3f p=%.3g detected=%d\n", yx.f_stat,
                    yx.p_value, static_cast<int>(yx.detected));
        check(xy.ok && xy.detected, "Granger: detects x -> y");
        check(yx.ok && !yx.detected, "Granger: does NOT detect the reverse");

        const TransferEntropy te_xy = transfer_entropy(x, y, 4, 1);
        const TransferEntropy te_yx = transfer_entropy(y, x, 4, 1);
        std::printf("   TE x->y corrected=%.5f bits (plugin %.5f, bias %.5f)\n",
                    te_xy.te_bits, te_xy.te_plugin, te_xy.bias_correction);
        std::printf("   TE y->x corrected=%.5f bits (plugin %.5f, bias %.5f)\n",
                    te_yx.te_bits, te_yx.te_plugin, te_yx.bias_correction);
        check(te_xy.ok && te_yx.ok, "TE: both directions estimated");
        check(te_xy.te_bits > te_yx.te_bits, "TE: x -> y dominates y -> x");

        const GrangerResult xy2 = granger_cause(series, 0, 1, 1, 0.05);
        check(xy.f_stat == xy2.f_stat && xy.p_value == xy2.p_value,
              "time series: deterministic");
    }

    /* ---------------- U04: exact-rational Pearl do-calculus ---------------- */
    {
        std::printf("\n-- U04 exact do-calculus --\n");

        static_assert(std::is_same_v<decltype(ExactRational::num), std::int64_t>,
                      "the exact rational numerator is int64");
        static_assert(std::is_same_v<decltype(ExactRational::den), std::int64_t>,
                      "the exact rational denominator is int64");
        static_assert(!std::is_floating_point_v<decltype(ExactRational{}.num)>,
                      "no floating point in the rational representation");
        static_assert(std::is_same_v<decltype(IdentificationOutcome::effect_size),
                                     std::string>,
                      "identification reports a symbolic effect, never a number");
        static_assert(std::is_same_v<decltype(AttributionResult::effect_delta),
                                     ExactRational>,
                      "attribution effects are exact rationals");
        static_assert(std::is_same_v<decltype(ExactCounterfactual::effect_delta),
                                     ExactRational>,
                      "counterfactual effects are exact rationals");

        const auto observed = [](const std::string& id, bool manipulable = true) {
            CausalVariable v;
            v.id = id;
            v.kind = CausalNodeKind::Observed;
            v.manipulable = manipulable;
            if (!manipulable) v.manipulation_note = id + " is read-only at deployment";
            return v;
        };
        const auto latent = [](const std::string& id) {
            CausalVariable v;
            v.id = id;
            v.kind = CausalNodeKind::Latent;
            v.manipulable = false;
            v.manipulation_note = "latent common cause";
            return v;
        };
        const auto directed = [](const std::string& a, const std::string& b) {
            CausalEdge e;
            e.from = a;
            e.to = b;
            return e;
        };
        const auto bidirected = [](const std::string& a, const std::string& b) {
            CausalEdge e;
            e.from = a;
            e.to = b;
            e.kind = CausalEdgeKind::Bidirected;
            return e;
        };
        const auto contains = [](const std::vector<std::string>& v,
                                 const std::string& s) {
            return std::find(v.begin(), v.end(), s) != v.end();
        };

        /* --- backdoor: classic confounder X <- U -> Y, X -> Y --- */
        {
            CausalGraph g;
            g.add_variable(observed("X"));
            g.add_variable(observed("Y"));
            g.add_variable(observed("U"));
            g.add_edge(directed("U", "X"));
            g.add_edge(directed("U", "Y"));
            g.add_edge(directed("X", "Y"));
            ExactDoCalculusEngine engine(g);
            std::string detail;
            const CausalRefusal shape = engine.validate(&detail);
            check(shape == CausalRefusal::Ok,
                  "backdoor: classic confounder graph validates", detail.c_str());

            const IdentificationOutcome out = engine.identify("X", "Y");
            check(out.status == CausalRefusal::Ok &&
                      out.criterion == CausalCriterion::Backdoor,
                  "backdoor: identified by the backdoor criterion");
            check(set_equals(out.adjustment_set, {"U"}),
                  "backdoor: adjustment set is {U}");
            check(out.effect_size == "NOT_ESTIMABLE",
                  "backdoor: identification never emits a numeric effect");
            check(out.estimand.find("sum_{z") != std::string::npos,
                  "backdoor: estimand is the adjustment formula");

            /* Independent re-check: validity, no-descendant rule, minimality. */
            check(g.d_separated_backdoor("X", {"Y"}, {"U"}),
                  "backdoor: {U} d-separates in the backdoor graph");
            check(!g.d_separated_backdoor("X", {"Y"}, {}),
                  "backdoor: the empty set is invalid here");
            check(!contains(g.descendants("X"), "U"),
                  "backdoor: U is not a descendant of the treatment");
            const std::vector<std::string> desc = g.descendants("X");
            std::vector<std::string> pool;
            for (const std::string& id : g.observed_ids()) {
                if (id != "X" && id != "Y" && !contains(desc, id)) pool.push_back(id);
            }
            bool smaller_valid = false;
            for (std::uint64_t mask = 0; mask < (std::uint64_t{1} << pool.size());
                 ++mask) {
                std::vector<std::string> z;
                for (std::size_t b = 0; b < pool.size(); ++b) {
                    if (mask & (std::uint64_t{1} << b)) z.push_back(pool[b]);
                }
                if (z.size() >= out.adjustment_set.size()) continue;
                if (g.d_separated_backdoor("X", {"Y"}, z)) smaller_valid = true;
            }
            check(!smaller_valid,
                  "backdoor: no strictly smaller valid set exists (minimal)");
        }

        /* --- frontdoor: X <- U -> Y, X -> M -> Y, U unobserved --- */
        {
            CausalGraph g;
            g.add_variable(observed("X"));
            g.add_variable(observed("Y"));
            g.add_variable(observed("M"));
            g.add_variable(latent("U"));
            g.declare_latent("U");
            g.add_edge(directed("U", "X"));
            g.add_edge(directed("U", "Y"));
            g.add_edge(directed("X", "M"));
            g.add_edge(directed("M", "Y"));
            ExactDoCalculusEngine engine(g);
            std::string detail;
            const CausalRefusal shape = engine.validate(&detail);
            check(shape == CausalRefusal::Ok,
                  "frontdoor: declared latent confounder validates", detail.c_str());
            check(!g.d_separated_backdoor("X", {"Y"}, {}),
                  "frontdoor: no backdoor adjustment exists (U is unobserved)");

            const IdentificationOutcome out = engine.identify("X", "Y");
            check(out.status == CausalRefusal::Ok &&
                      out.criterion == CausalCriterion::Frontdoor,
                  "frontdoor: identified by the front-door criterion");
            check(set_equals(out.adjustment_set, {"M"}),
                  "frontdoor: mediator set is {M}");
            check(out.effect_size == "NOT_ESTIMABLE",
                  "frontdoor: identification never emits a numeric effect");
            check(out.estimand.find("sum_m") != std::string::npos,
                  "frontdoor: estimand is the front-door formula");

            /* The two front-door conditions, re-checked independently. */
            check(g.d_separated_backdoor("X", {"M"}, {}),
                  "frontdoor: X -> M is unconfounded");
            check(g.d_separated_backdoor("M", {"Y"}, {"X"}),
                  "frontdoor: M -> Y is unconfounded given X");
        }

        /* --- do() on a non-manipulable variable --- */
        {
            CausalGraph g;
            g.add_variable(observed("X", false));
            g.add_variable(observed("Y"));
            g.add_edge(directed("X", "Y"));
            ExactDoCalculusEngine engine(g);

            const auto refused = engine.mutilate_do("X", ExactRational::make(1, 2));
            check(refused.status == CausalRefusal::NonManipulable,
                  "do(): non-manipulable variable is refused");
            check(refused.code == "NON_MANIPULABLE",
                  "do(): typed machine code NON_MANIPULABLE");
            check(!refused.detail.empty(),
                  "do(): refusal carries the declared reason");
            check(refused.cut_edges.empty() && refused.reachable.empty(),
                  "do(): a refused intervention mutilates nothing");

            const auto unknown = engine.mutilate_do("Z", ExactRational::make(1, 1));
            check(unknown.status == CausalRefusal::VariableIllDefined,
                  "do(): unknown variable is VARIABLE_ILL_DEFINED");

            const auto inexact = engine.mutilate_do("X", ExactRational{1, 0});
            check(inexact.status == CausalRefusal::PrecisionUnsupported,
                  "do(): a non-exact intervention value is PRECISION_UNSUPPORTED");

            CausalGraph gl;
            gl.add_variable(observed("X"));
            gl.add_variable(latent("L"));
            gl.declare_latent("L");
            gl.add_edge(directed("L", "X"));
            ExactDoCalculusEngine el(gl);
            const auto latent_do = el.mutilate_do("L", ExactRational::make(1, 1));
            check(latent_do.status == CausalRefusal::NonManipulable,
                  "do(): a latent variable is NON_MANIPULABLE");

            CausalGraph gd;
            gd.add_variable(observed("U"));
            gd.add_variable(observed("X"));
            gd.add_variable(observed("Y"));
            gd.add_edge(directed("U", "X"));
            gd.add_edge(directed("X", "Y"));
            ExactDoCalculusEngine ed(gd);
            const auto ok = ed.mutilate_do("X", ExactRational::make(3, 4));
            check(ok.status == CausalRefusal::Ok, "do(): manipulable variable accepted");
            check(ok.cut_edges.size() == 1 && ok.cut_edges[0] == "U->X",
                  "do(): incoming edge U->X is cut");
            check(contains(ok.surviving_edges, "X->Y"),
                  "do(): outgoing edge X->Y survives");
            check(ok.detail.find("3/4") != std::string::npos,
                  "do(): exact rational value, no double");
            check(contains(ok.reachable, "Y"),
                  "do(): reachable set follows descendants");
        }

        /* --- an undeclared latent confounder is refused, never invented --- */
        {
            CausalGraph g;
            g.add_variable(observed("A"));
            g.add_variable(observed("B"));
            g.add_edge(bidirected("A", "B"));
            ExactDoCalculusEngine engine(g);
            std::string detail;
            const CausalRefusal shape = engine.validate(&detail);
            check(shape == CausalRefusal::LatentConfounderUndeclared,
                  "latent: undeclared bidirected confounder is refused", detail.c_str());

            const IdentificationOutcome out = engine.identify("A", "B");
            check(out.status == CausalRefusal::LatentConfounderUndeclared,
                  "latent: identify returns LATENT_CONFOUNDER_UNDECLARED");
            check(out.nodata_reason.rfind("NODATA:LATENT_CONFOUNDER_UNDECLARED", 0) == 0,
                  "latent: typed NODATA reason");
            check(out.estimand.empty() && out.effect_size == "NOT_ESTIMABLE",
                  "latent: no effect is fabricated");

            g.declare_latent("A<->B");
            ExactDoCalculusEngine declared(g);
            check(declared.validate() == CausalRefusal::Ok,
                  "latent: declaring A<->B makes the model well-formed");
            const IdentificationOutcome after = declared.identify("A", "B");
            check(after.status == CausalRefusal::CausalModelUnidentified,
                  "latent: A<->B is still unidentified (typed refusal)");
            check(after.effect_size == "NOT_ESTIMABLE",
                  "latent: unidentified never yields an effect");

            CausalGraph gn;
            gn.add_variable(observed("X"));
            gn.add_variable(latent("L"));
            gn.add_edge(directed("L", "X"));
            ExactDoCalculusEngine undeclared_node(gn);
            check(undeclared_node.validate() ==
                      CausalRefusal::LatentConfounderUndeclared,
                  "latent: an undeclared latent NODE is refused too");
        }

        /* --- a cyclic graph is GRAPH_CYCLE, not a silent order --- */
        {
            CausalGraph g;
            g.add_variable(observed("A"));
            g.add_variable(observed("B"));
            g.add_edge(directed("A", "B"));
            g.add_edge(directed("B", "A"));
            ExactDoCalculusEngine engine(g);
            std::string detail;
            const CausalRefusal shape = engine.validate(&detail);
            check(shape == CausalRefusal::GraphCycle,
                  "cycle: validate returns GRAPH_CYCLE", detail.c_str());

            const IdentificationOutcome out = engine.identify("A", "B");
            check(out.status == CausalRefusal::GraphCycle,
                  "cycle: identify returns GRAPH_CYCLE");
            check(out.nodata_reason.rfind("NODATA:GRAPH_CYCLE", 0) == 0,
                  "cycle: typed NODATA reason");
            check(out.estimand.empty() && out.effect_size == "NOT_ESTIMABLE",
                  "cycle: no effect is fabricated");

            const auto out_do = engine.mutilate_do("A", ExactRational::make(1, 1));
            check(out_do.status == CausalRefusal::GraphCycle,
                  "cycle: do() also refuses a cyclic graph");
        }

        /* --- exact rational arithmetic --- */
        {
            check(ExactRational::make(6, -4) == ExactRational{-3, 2},
                  "rational: reduced, positive denominator");
            check(!ExactRational::make(1, 0).valid(),
                  "rational: zero denominator is a typed invalid");
            const auto sum = rat_add(ExactRational{1, 3}, ExactRational{1, 6});
            check(sum && *sum == ExactRational{1, 2},
                  "rational: 1/3 + 1/6 == 1/2 exactly");
            const auto prod = rat_mul(ExactRational{2, 3}, ExactRational{3, 4});
            check(prod && *prod == ExactRational{1, 2},
                  "rational: 2/3 * 3/4 == 1/2 exactly");
            const auto quot = rat_div(ExactRational{1, 3}, ExactRational{2, 3});
            check(quot && *quot == ExactRational{1, 2},
                  "rational: (1/3)/(2/3) == 1/2 exactly");

            const ExactRational big{9007199254740993LL, 1};  /* 2^53 + 1 */
            const ExactRational near{9007199254740992LL, 1}; /* 2^53 */
            check(big != near,
                  "rational: equality distinguishes 2^53+1 from 2^53");
            check(near < big, "rational: comparison cross-multiplies exactly");
            check(static_cast<double>(big.num) == static_cast<double>(near.num),
                  "rational: a double cannot distinguish them - the decision path does");

            check(!rat_mul(ExactRational{std::numeric_limits<std::int64_t>::max(), 1},
                           ExactRational{2, 1}),
                  "rational: overflow is refused (nullopt), never wrapped");
            check(to_string(ExactRational{1, 0}) == "NODATA:precision-unsupported",
                  "rational: an invalid value prints as typed NODATA");
            check(to_string(ExactRational{-3, 2}) == "-3/2",
                  "rational: canonical text form");
        }

        /* --- exact counterfactuals (int64 num/den, cross-multiplied) --- */
        {
            CausalGraph g;
            g.add_variable(observed("X"));
            g.add_variable(observed("Y"));
            g.add_edge(directed("X", "Y"));
            std::map<std::string, StructuralEquation> equations;
            equations["X"] = StructuralEquation{{}, ExactRational{0, 1}};
            equations["Y"] = StructuralEquation{{{"X", ExactRational{1, 3}}},
                                                ExactRational{1, 7}};
            const std::map<std::string, ExactRational> observation{
                {"X", ExactRational{1, 3}}, {"Y", ExactRational{16, 63}}};

            const ExactCounterfactual cf = counterfactual_exact(
                g, equations, observation, "X", ExactRational{1, 2}, "Y");
            check(cf.status == CausalRefusal::Ok && cf.grounded,
                  "counterfactual: exact abduction/action/prediction grounded");
            check(cf.counterfactual_world.at("Y") == ExactRational{13, 42},
                  "counterfactual: Y = (1/3)(1/2) + 1/7 = 13/42 exactly");
            check(cf.effect_delta == ExactRational{1, 18},
                  "counterfactual: delta = 13/42 - 16/63 = 1/18 exactly");

            const ExactCounterfactual ungrounded = counterfactual_exact(
                g, equations, {{"X", ExactRational{1, 3}}}, "X", ExactRational{1, 2}, "Y");
            check(ungrounded.status == CausalRefusal::CounterfactualUngrounded &&
                      !ungrounded.grounded,
                  "counterfactual: a missing observation is a typed refusal");

            std::map<std::string, StructuralEquation> partial;
            partial["X"] = StructuralEquation{{}, ExactRational{0, 1}};
            const ExactCounterfactual missing = counterfactual_exact(
                g, partial, observation, "X", ExactRational{1, 2}, "Y");
            check(missing.status == CausalRefusal::ModelUndefined,
                  "counterfactual: a missing mechanism is MODEL_UNDEFINED");
        }

        /* --- no floating point in the U04 decision path (lexical cut-wire) --- */
        {
            std::ifstream source("src/cognitive/causality.cpp");
            if (!source) {
                std::printf(
                    "[SKIP] U04 no-double guard: NODATA:source-unavailable\n");
            } else {
                bool in_u04 = false;
                std::size_t line_no = 0;
                std::vector<std::string> offences;
                std::string line;
                while (std::getline(source, line)) {
                    ++line_no;
                    if (!in_u04 &&
                        line.find("U04 - exact-rational Pearl do-calculus") !=
                            std::string::npos) {
                        in_u04 = true;
                    }
                    if (!in_u04) continue;
                    if (line.find("double") != std::string::npos ||
                        line.find("float") != std::string::npos) {
                        offences.push_back(std::to_string(line_no) + ": " + line);
                    }
                }
                std::printf("   U04 region scanned for floating-point tokens: %zu offence(s)\n",
                            offences.size());
                for (const std::string& o : offences) std::printf("     %s\n", o.c_str());
                check(in_u04, "U04 no-double guard: implementation region found");
                check(offences.empty(),
                      "U04 no-double guard: no double/float token in the decision path");
            }
        }
    }

    std::printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
