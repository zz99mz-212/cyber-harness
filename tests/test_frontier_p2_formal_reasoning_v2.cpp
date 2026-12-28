/* P2-FORMAL2 owned unit/cutwire tests for the formal reasoning benchmark v2.
 * Private compile:
 *   g++ -std=c++23 -O2 -Wall -Wextra -Werror -Iinclude tests/test_frontier_p2_formal_reasoning_v2.cpp \
 *       src/cognitive/frontier_p2_formal_reasoning_v2.cpp -lz3 -o ...
 */
#include "cyber/frontier_p2_formal_reasoning_v2.hpp"

#include <cmath>
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

using namespace cyber::frontier::p2formal2;

namespace {
int g_checks = 0, g_fail = 0;
void check(bool cond, const std::string& what) {
    ++g_checks;
    if (!cond) { ++g_fail; std::cerr << "FAIL: " << what << "\n"; }
}
const u64 kMaster = 0xF0F2B22026ULL;
} // namespace

int main() {
    /* RNG / models */
    check(splitmix64(1) != splitmix64(2), "splitmix distinct");
    check(derive_seed(7, 0, 0, 3) != derive_seed(7, 1, 0, 3), "family seed disjoint");
    check(derive_seed(7, 0, 0, 3) != derive_seed(7, 0, 1, 3), "split seed disjoint");
    std::vector<std::vector<double>> bx = {{0, 0}, {1, 0}, {0, 1}, {1, 1}};
    std::vector<int> by = {0, 1, 1, 1};
    ModelInfo li;
    TinyLinear lin = train_linear_binary(bx, by, 60, 11, &li, false);
    check(li.params == 3 && li.examples == 4, "linear model meta");
    check(lin.score({1, 1}) > lin.score({0, 0}), "linear learns OR-ish direction");
    TinyLinear lin2 = train_linear_binary(bx, by, 60, 11, nullptr, false);
    check(lin.score({1, 1}) == lin2.score({1, 1}), "linear deterministic");
    TinyLinear shuf = train_linear_binary(bx, by, 60, 11, nullptr, true);
    check(shuf.w.size() == lin.w.size(), "shuffled control param matched");
    TinyMLP mlp = train_mlp_binary(bx, by, 4, 30, 11, nullptr, false);
    check(mlp.param_count() > lin.param_count(), "mlp param count");
    TinyMLP mlp2 = train_mlp_binary(bx, by, 4, 30, 11, nullptr, false);
    check(mlp.score({1, 1}) == mlp2.score({1, 1}), "mlp deterministic");

    /* ---------------- QBF ---------------- */
    std::vector<QbfTask> qdev;
    for (int i = 0; i < 15; ++i) qdev.push_back(make_qbf_task(derive_seed(kMaster, 0, 0, i), i));
    QbfModels qm = train_qbf_models(qdev);
    check(qm.lin_info.params > 0 && qm.mlp_info.params > qm.lin_info.params, "qbf model params");
    for (int i = 0; i < 6; ++i) {
        QbfTask t = qdev[static_cast<std::size_t>(i)];
        bool truth = qbf_truth_exact(t);
        check(truth == t.truth, "qbf exact truth matches stored");
        check(qbf_z3_check(t), "qbf z3 cross-check agrees");
        for (QbfArm arm : {QbfArm::ExactOracle, QbfArm::SystematicMinimax,
                           QbfArm::HeuristicMinimax, QbfArm::LearnedMinimaxMLP,
                           QbfArm::LearnedMinimaxLinear, QbfArm::RandomMinimax}) {
            EvalResult r = solve_qbf(t, arm, qm, 100 + i * 9 + static_cast<int>(arm), 40);
            check(!r.claimed || r.verdict == (truth ? "TRUE" : "FALSE"),
                  "qbf arm verdict sound");
            if (r.claimed && r.cert_present) {
                std::string why;
                check(validate_qbf_certificate(t, r.cert, why), "qbf cert validates: " + why);
            }
            if (!r.claimed) check(!r.cert_present, "qbf unclaimed has no cert");
        }
        EvalResult zr = solve_qbf(t, QbfArm::Z3Oracle, qm, 1, 40);
        check(zr.oracle && zr.claimed && zr.verdict == (truth ? "TRUE" : "FALSE"),
              "qbf z3 oracle verdict");
        EvalResult r1 = solve_qbf(t, QbfArm::LearnedMinimaxMLP, qm, 77, 8);
        EvalResult r2 = solve_qbf(t, QbfArm::LearnedMinimaxMLP, qm, 77, 8);
        check(r1.verdict == r2.verdict && r1.steps == r2.steps && r1.cert == r2.cert,
              "qbf solver deterministic");
        EvalResult r0 = solve_qbf(t, QbfArm::SystematicMinimax, qm, 77, 0);
        check(!r0.claimed, "qbf budget 0 yields unknown");
    }
    {
        /* manual QBF: exists x. P(x), P(0)=1 */
        QbfTask m;
        m.domain = 2; m.nvars = 1; m.nunary = 1;
        m.quant = {1}; m.unary = {{1, 0}}; m.binary = {{0, 0}, {0, 0}};
        m.clauses = {{1}}; m.truth = true;
        std::string why;
        check(validate_qbf_certificate(m, "QBF_STRATEGY TRUE\nS - 0\n", why),
              "qbf manual strategy valid");
        check(!validate_qbf_certificate(m, "QBF_STRATEGY FALSE\nS - 0\n", why),
              "qbf cutwire wrong verdict");
        check(!validate_qbf_certificate(m, "QBF_STRATEGY TRUE\nS - 2\n", why),
              "qbf cutwire out-of-range choice");
        check(!validate_qbf_certificate(m, "QBF_STRATEGY TRUE\n", why),
              "qbf cutwire missing strategy entry");
        check(!validate_qbf_certificate(m, "QBF_STRATEGY MAYBE\nS - 0\n", why),
              "qbf cutwire bad header");
        check(!validate_qbf_certificate(m, "QBF_STRATEGY TRUE\nS - 0\nS - 1\n", why),
              "qbf cutwire duplicate key");
    }

    /* ---------------- DATALOG ---------------- */
    std::vector<DatalogTask> ddev;
    for (int i = 0; i < 15; ++i) ddev.push_back(make_datalog_task(derive_seed(kMaster, 1, 0, i), i));
    int dk = 0;
    DatalogModels dm = train_datalog_models(ddev, &dk);
    check(dk == 4 && dm.lin_info.params > 0 && dm.mlp_info.params > 0, "datalog model meta");
    for (int i = 0; i < 5; ++i) {
        DatalogTask t = ddev[static_cast<std::size_t>(i)];
        bool truth = datalog_closure(t);
        check(truth == t.entailed, "datalog closure matches stored");
        check(datalog_z3_check(t), "datalog z3 unroll agrees closure");
        for (DatalogArm arm : {DatalogArm::FixedpointExact, DatalogArm::SemiNaiveFIFO,
                               DatalogArm::RandomForward, DatalogArm::HeuristicForward,
                               DatalogArm::LearnedLinearForward, DatalogArm::LearnedPremise}) {
            EvalResult r = solve_datalog(t, arm, dm, 300 + i * 7 + static_cast<int>(arm), 100000, 4);
            if (arm == DatalogArm::FixedpointExact) {
                check(r.oracle && r.claimed && r.verdict == (truth ? "PROVED" : "NOT_ENTAILED"),
                      "datalog fixedpoint oracle");
            } else if (arm == DatalogArm::LearnedPremise) {
                if (r.claimed) {
                    check(r.verdict == "PROVED" && truth, "datalog premise arm only claims true proof");
                    std::string why;
                    check(validate_datalog_certificate(t, r.cert, why),
                          "datalog premise cert validates: " + why);
                }
            } else {
                check(r.claimed, "datalog arm solves within large budget");
                check(r.verdict == (truth ? "PROVED" : "NOT_ENTAILED"), "datalog arm verdict sound");
            }
            if (r.claimed && r.cert_present) {
                std::string why;
                check(validate_datalog_certificate(t, r.cert, why), "datalog cert validates: " + why);
            }
        }
        EvalResult zr = solve_datalog(t, DatalogArm::Z3UnrollOracle, dm, 1, 100000, 4);
        check(zr.oracle && zr.claimed && zr.verdict == (truth ? "PROVED" : "NOT_ENTAILED"),
              "datalog z3 oracle verdict");
        EvalResult r1 = solve_datalog(t, DatalogArm::HeuristicForward, dm, 41, 700, 4);
        EvalResult r2 = solve_datalog(t, DatalogArm::HeuristicForward, dm, 41, 700, 4);
        check(r1.verdict == r2.verdict && r1.work == r2.work && r1.cert == r2.cert,
              "datalog solver deterministic");
        EvalResult r0 = solve_datalog(t, DatalogArm::SemiNaiveFIFO, dm, 41, 0, 4);
        check(!r0.claimed, "datalog budget 0 unknown");
    }
    {
        DatalogTask t = ddev[0];
        std::string why;
        check(!validate_datalog_certificate(t, "DATALOG_PROOF\nNODE 0 FACT 999\nROOT 0\n", why),
              "datalog cutwire out-of-range fact");
        check(!validate_datalog_certificate(t, "DATALOG_FALSE_MODEL\nQ(c999)\n", why),
              "datalog cutwire bad constant");
        check(!validate_datalog_certificate(t, "DATALOG_FALSE_MODEL\n", why),
              "datalog cutwire missing query");
        std::string f = "DATALOG_FALSE_MODEL\n" + datalog_atom_str(t.query) + "\n";
        check(!validate_datalog_certificate(t, f, why),
              "datalog cutwire false model omits closure condition");
        check(!validate_datalog_certificate(t, "GARBAGE", why), "datalog cutwire garbage");
    }

    /* ---------------- RANK ---------------- */
    std::vector<RankTask> rdev;
    for (int i = 0; i < 15; ++i) rdev.push_back(make_rank_task(derive_seed(kMaster, 2, 0, i), i));
    RankModels rm = train_rank_models(rdev);
    check(rm.lin_info.params > 0 && rm.mlp_info.params > 0, "rank model params");
    for (int i = 0; i < 6; ++i) {
        RankTask t = rdev[static_cast<std::size_t>(i)];
        bool term = rank_exact_terminates(t);
        check(term == t.terminates, "rank exact termination matches stored");
        check(rank_z3_check(t), "rank z3 existence agrees termination");
        for (RankArm arm : {RankArm::ExactOracle, RankArm::ExhaustiveTemplate,
                            RankArm::HeuristicTemplate, RankArm::LearnedTemplateLinear,
                            RankArm::CegisTemplate, RankArm::Portfolio}) {
            EvalResult r = solve_rank(t, arm, rm, 500 + i * 9 + static_cast<int>(arm), 700);
            check(r.claimed, "rank arm solves with budget 700");
            check(r.verdict == (term ? "TERMINATING" : "NONTERMINATING"), "rank arm verdict sound");
            if (r.claimed && r.cert_present) {
                std::string why;
                check(validate_rank_certificate(t, r.cert, why), "rank cert validates: " + why);
            }
        }
        EvalResult zr = solve_rank(t, RankArm::Z3Oracle, rm, 1, 8);
        check(zr.oracle && zr.claimed && zr.verdict == (term ? "TERMINATING" : "NONTERMINATING"),
              "rank z3 oracle verdict");
        EvalResult r1 = solve_rank(t, RankArm::CegisTemplate, rm, 13, 4);
        EvalResult r2 = solve_rank(t, RankArm::CegisTemplate, rm, 13, 4);
        check(r1.verdict == r2.verdict && r1.steps == r2.steps && r1.cert == r2.cert,
              "rank solver deterministic");
    }
    {
        RankTask m = rdev[0];
        std::string why;
        check(rank_exact_terminates(m), "rank test task 0 terminates");
        check(!validate_rank_certificate(m, "RANK 0 0 -1000", why), "rank cutwire negative rank");
        check(!validate_rank_certificate(m, "RANK 0 0 -9999", why), "rank cutwire more negative rank");
        check(!validate_rank_certificate(m, "LASSO 0,0;1,1", why), "rank cutwire nonrepeat lasso");
        check(!validate_rank_certificate(m, "LASSO 0,0", why), "rank cutwire short lasso");
        check(!validate_rank_certificate(m, "LASSO 99,0;0,0", why), "rank cutwire out-of-box lasso");
        check(!validate_rank_certificate(m, "RANK 1 0", why), "rank cutwire malformed format");
        EvalResult r0 = solve_rank(m, RankArm::ExhaustiveTemplate, rm, 1, 0);
        check(!r0.claimed, "rank budget 0 unknown on terminating task");
    }

    /* ---------------- TEMPORAL ---------------- */
    std::vector<TemporalTask> tdev;
    for (int i = 0; i < 15; ++i) tdev.push_back(make_temporal_task(derive_seed(kMaster, 3, 0, i), i));
    TemporalModels tm = train_temporal_models(tdev);
    check(tm.lin_info.params > 0 && tm.mlp_info.params > 0, "temporal model params");
    for (int i = 0; i < 6; ++i) {
        TemporalTask t = tdev[static_cast<std::size_t>(i)];
        bool truth = temporal_truth_exact(t);
        check(truth == t.truth, "temporal exact truth matches stored");
        check(temporal_z3_check(t), "temporal z3 bmc agrees exact oracle");
        for (TemporalArm arm : {TemporalArm::ExactOracle, TemporalArm::BfsSystematic,
                                TemporalArm::HeuristicSearch, TemporalArm::LearnedLinear,
                                TemporalArm::RandomSearch}) {
            EvalResult r = solve_temporal(t, arm, tm, 900 + i * 11 + static_cast<int>(arm), 30);
            check(r.claimed, "temporal arm solves with budget 30");
            if (r.claimed) {
                std::string expected = t.kind == 0 ? (truth ? "SAFE" : "UNSAFE")
                                                   : (truth ? "REACHABLE" : "UNREACHABLE");
                check(r.verdict == expected, "temporal arm verdict sound");
                if (r.cert_present) {
                    std::string why;
                    check(validate_temporal_certificate(t, r.cert, why),
                          "temporal cert validates: " + why);
                }
            }
        }
        EvalResult zr = solve_temporal(t, TemporalArm::Z3BmcOracle, tm, 1, 2);
        std::string expect_z = t.kind == 0 ? (truth ? "SAFE" : "UNSAFE")
                                          : (truth ? "REACHABLE" : "UNREACHABLE");
        check(zr.oracle && zr.claimed && zr.verdict == expect_z, "temporal z3 oracle verdict");
        EvalResult r1 = solve_temporal(t, TemporalArm::HeuristicSearch, tm, 19, 5);
        EvalResult r2 = solve_temporal(t, TemporalArm::HeuristicSearch, tm, 19, 5);
        check(r1.verdict == r2.verdict && r1.steps == r2.steps && r1.cert == r2.cert,
              "temporal solver deterministic");
    }
    {
        TemporalTask m;
        m.nstates = 2; m.init = 0; m.kind = 0;
        m.labels = {0, 0}; m.succ = {{0, 1}, {1}}; m.truth = true;
        std::string why;
        check(validate_temporal_certificate(m, "INV 0,1", why), "temporal manual invariant valid");
        check(!validate_temporal_certificate(m, "TRACE 0", why),
              "temporal cutwire trace ending non-witness");
        check(!validate_temporal_certificate(m, "TRACE 0,1", why),
              "temporal cutwire trace without witness bit");
        check(!validate_temporal_certificate(m, "INV 0", why),
              "temporal cutwire non-closed invariant");
        check(!validate_temporal_certificate(m, "INV 1", why),
              "temporal cutwire invariant missing init");
        check(!validate_temporal_certificate(m, "TRACE 0,999", why),
              "temporal cutwire out-of-range state");
        check(!validate_temporal_certificate(m, "INV 999", why),
              "temporal cutwire out-of-range invariant");
        check(!validate_temporal_certificate(m, "BOGUS 0", why),
              "temporal cutwire unknown tag");
        TemporalTask t = tdev[0];
        EvalResult r0 = solve_temporal(t, TemporalArm::BfsSystematic, tm, 1, 0);
        check(!r0.claimed, "temporal budget 0 unknown on non-witness init");
    }

    std::cout << "{\"test\":\"frontier_p2_formal_reasoning_v2\",\"checks\":" << g_checks
              << ",\"failures\":" << g_fail << "}\n";
    return g_fail == 0 ? 0 : 1;
}
