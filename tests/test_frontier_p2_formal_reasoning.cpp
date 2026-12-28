/* P2-FORMAL1 owned unit/cutwire tests for the formal reasoning benchmark.
 * Compile privately:
 *   g++ -std=c++23 -O2 -Wall -Wextra -Werror -Iinclude tests/test_frontier_p2_formal_reasoning.cpp \
 *       src/core/core.cpp src/cognitive/frontier_p2_formal_reasoning.cpp -lz3 -o ...
 */
#include "cyber/frontier_p2_formal_reasoning.hpp"

#include <cmath>
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

using namespace cyber::frontier::p2formal;

namespace {
int g_checks = 0;
int g_fail = 0;
void check(bool cond, const std::string& what) {
    ++g_checks;
    if (!cond) {
        ++g_fail;
        std::cerr << "FAIL: " << what << "\n";
    }
}
} // namespace

int main() {
    /* RNG / fractions */
    check(splitmix64(1) != splitmix64(2), "splitmix distinct");
    check(derive_seed(7, 1, 0, 3) != derive_seed(7, 1, 1, 3), "split tag disjoint seeds");
    Frac a(2, 4), b(1, 2);
    check(a == b, "fraction reduction");
    check((Frac(1, 3) + Frac(1, 6)) == Frac(1, 2), "fraction add exact");
    check((Frac(1, 3) - Frac(1, 6)) == Frac(1, 6), "fraction sub exact");
    check((Frac(2, 3) * Frac(3, 4)) == Frac(1, 2), "fraction mul exact");
    check((Frac(1, 2) / Frac(3, 4)) == Frac(2, 3), "fraction div exact");
    check(Frac(0, 5) < Frac(1, 100), "fraction compare");
    Frac parsed;
    check(parse_frac("3/4", parsed) && parsed == Frac(3, 4), "parse fraction");
    check(!parse_frac("bad", parsed), "reject bad fraction");

    /* Tiny models */
    std::vector<std::vector<double>> bx = {{0, 0}, {1, 0}, {0, 1}, {1, 1}};
    std::vector<int> by = {0, 1, 1, 1};
    ModelInfo li;
    TinyLinear lin = train_linear_binary(bx, by, 80, 11, &li, false);
    check(li.params > 0 && li.examples == 4, "linear binary train meta");
    check(lin.score({1, 1}) > lin.score({0, 0}), "linear learns OR-ish direction");
    TinyLinear lin2 = train_linear_binary(bx, by, 80, 11, &li, false);
    check(lin.score({1, 1}) == lin2.score({1, 1}), "linear train deterministic");
    TinyLinear shuf = train_linear_binary(bx, by, 80, 11, nullptr, true);
    check(shuf.w.size() == lin.w.size(), "shuffled control param matched");
    TinyMLP mlp = train_mlp_binary(bx, by, 4, 40, 11, nullptr, false);
    check(mlp.param_count() > lin.param_count(), "mlp has more params");
    std::vector<std::vector<std::vector<double>>> rg = {{{1, 0}, {0, 1}}, {{1, 1}, {0, 0}}};
    std::vector<int> rt = {0, 1};
    ModelInfo ri;
    TinyMLP rm = train_mlp_rank(rg, rt, 4, 40, 11, &ri, false);
    check(ri.params == rm.param_count(), "rank mlp meta params");
    check(rm.score({1, 0}) == train_mlp_rank(rg, rt, 4, 40, 11, nullptr, false).score({1, 0}),
          "rank train deterministic");

    /* PROP */
    for (int i = 0; i < 2; ++i) {
        PropTask t = make_prop_task(derive_seed(0xF0F1A22026ULL, 0, 0, i), i);
        bool tt = prop_truth_table(t);
        check(tt == t.is_sat, "prop truth table matches stored truth");
        check(prop_z3_check(t), "prop z3 agrees truth table");
        PropModels pm = train_prop_models({t});
        for (PropArm arm : {PropArm::SystematicDPLL, PropArm::HeuristicDPLL,
                            PropArm::LearnedDPLLMLP, PropArm::LearnedDPLLLinear}) {
            EvalResult r = solve_prop(t, arm, pm, 123 + i, 24);
            check(!r.claimed || r.verdict == (tt ? "SAT" : "UNSAT"), "prop arm verdict matches truth");
            check(r.verdict == "UNKNOWN" || r.verdict == (tt ? "SAT" : "UNSAT"), "prop verdict vocab");
            if (r.claimed) {
                std::string why;
                check(validate_prop_certificate(t, r.cert, why), "prop cert validates: " + why);
            }
        }
        EvalResult o = solve_prop(t, PropArm::ExhaustiveTT, pm, 1, 24);
        check(o.verdict == (tt ? "SAT" : "UNSAT"), "prop oracle verdict");
        EvalResult s = solve_prop(t, PropArm::SmtOracle, pm, 1, 24);
        check(s.verdict == o.verdict, "prop smt oracle agrees truth");
    }
    {
        /* cert cutwires */
        PropTask t = make_prop_task(0x1234, 1);
        std::string why;
        check(!validate_prop_certificate(t, "SAT 0000", why), "reject short SAT assignment");
        check(!validate_prop_certificate(t, "UNSAT\nROOT 0", why), "reject non-empty root clause");
        check(!validate_prop_certificate(t, "UNSAT\nD 99 0 0 1 1\nROOT 99", why),
              "reject bogus resolution DAG");
    }

    /* EQUAT */
    for (int i = 0; i < 2; ++i) {
        EquatTask t = make_equat_task(derive_seed(0xF0F1A22026ULL, 1, 0, i), i);
        check(equat_truth_table(t) == t.valid, "equat truth table matches stored");
        check(equat_z3_check(t), "equat z3 agrees truth");
        EquatModels em = train_equat_models({t});
        if (t.valid) {
            EvalResult r = solve_equat(t, EquatArm::BFS, em, 7, 300);
            if (r.claimed) {
                std::string why;
                check(validate_equat_certificate(t, r.cert, why), "equat cert validates: " + why);
                EvalResult r2 = solve_equat(t, EquatArm::BFS, em, 7, 300);
                check(r.cert == r2.cert && r.steps == r2.steps, "equat deterministic");
            }
        }
        EvalResult s = solve_equat(t, EquatArm::SmtOracle, em, 7, 300);
        check(s.verdict == (t.valid ? "VALID" : "INVALID"), "equat smt oracle");
        std::string why;
        check(!validate_equat_certificate(t, "EQUAT_CHAIN\nbogus_rule:0:-", why),
              "reject bogus equat chain");
    }

    /* HORN */
    for (int i = 0; i < 2; ++i) {
        HornTask t = make_horn_task(derive_seed(0xF0F1A22026ULL, 2, 0, i), i);
        check(horn_forward_closure(t, nullptr) == t.entailed, "horn closure matches stored");
        check(horn_z3_check(t), "horn z3 agrees closure");
        HornModels hm = train_horn_models({t});
        if (t.entailed) {
            EvalResult r = solve_horn(t, HornArm::OraclePremise, hm, 5, 160, 12);
            check(r.claimed && r.verdict == "PROVED", "horn oracle premise solves planted");
            std::string why;
            check(validate_horn_certificate(t, r.cert, why), "horn cert validates: " + why);
            check(!validate_horn_certificate(t, "HORN_PROOF\nNODE 0 a0 9999\nROOT 0", why),
                  "reject horn bad premise");
        }
        EvalResult s = solve_horn(t, HornArm::Z3Oracle, hm, 5, 160, 12);
        check(s.verdict == (t.entailed ? "PROVED" : "NOT_ENTAILED"), "horn z3 oracle verdict");
    }

    /* LIA */
    for (int i = 0; i < 2; ++i) {
        LiaTask t = make_lia_task(derive_seed(0xF0F1A22026ULL, 3, 0, i), i);
        bool inf = false;
        std::string cert;
        int work = 0;
        check(lia_fm_check(t, true, &inf, &cert, &work), "lia fm exact completes");
        check(inf == t.valid, "lia fm infeasible iff valid");
        check(lia_z3_agree(t), "lia z3 agrees fm/truth");
        LiaModels lm = train_lia_models({t});
        if (t.valid) {
            EvalResult r = solve_lia(t, LiaArm::OracleRelevantFm, lm, 3, 100, 6);
            if (r.claimed && r.verdict == "VALID") {
                std::string why;
                check(validate_lia_farkas(t, r.cert, why), "lia farkas validates: " + why);
                check(!validate_lia_farkas(t, r.cert + ",0:-1/1", why),
                      "reject negative farkas weight");
                check(!validate_lia_farkas(t, "bad", why), "reject malformed farkas");
            }
        }
        EvalResult s = solve_lia(t, LiaArm::SmtOracle, lm, 3, 100, 6);
        check(s.verdict == (t.valid ? "VALID" : "INVALID"), "lia smt oracle");
    }

    /* TYPE */
    for (int i = 0; i < 2; ++i) {
        TypeTask t = make_type_task(derive_seed(0xF0F1A22026ULL, 4, 0, i), i);
        check(type_reachable(t) == t.valid, "type reachability matches stored");
        check(type_z3_check(t), "type z3 agrees reachability");
        TypeModels tm = train_type_models({t});
        if (t.valid) {
            EvalResult r = solve_type(t, TypeArm::BFSFull, tm, 9, 80);
            if (r.claimed) {
                std::string why;
                check(validate_type_certificate(t, r.cert, why), "type cert validates: " + why);
            }
        }
        std::string why;
        check(!validate_type_certificate(t, "TYPE_PATH 999", why), "reject bad type path");
        EvalResult s = solve_type(t, TypeArm::Z3Oracle, tm, 9, 80);
        check(s.verdict == (t.valid ? "VALID" : "INVALID"), "type z3 oracle");
    }

    /* CONTRACT */
    for (int i = 0; i < 4; ++i) {
        ContractTask t = make_contract_task(derive_seed(0xF0F1A22026ULL, 5, 0, i), i);
        std::string witness;
        bool safe = contract_truth(t, &witness);
        check(safe == t.safe, "contract truth matches stored");
        ContractModels cm = train_contract_models({t});
        EvalResult r = solve_contract(t, ContractArm::LearnedCegis, cm, 11, 10);
        if (r.claimed) {
            std::string why;
            int work = 0;
            check(validate_contract_certificate(t, r.cert, why, &work), "contract cert validates: " + why);
            check(r.verdict == (safe ? "SAFE" : "UNSAFE"), "contract learned_cegis verdict truth");
        }
        EvalResult o = solve_contract(t, ContractArm::ExhaustiveOracle, cm, 11, 10);
        check(o.verdict == (safe ? "SAFE" : "UNSAFE"), "contract oracle truth");
        std::string why;
        check(!validate_contract_certificate(t, "INV 1,1,8", why) || safe,
              "safe-only invariant rejected when oracle unsafe");
        if (!safe) {
            check(!validate_contract_certificate(t, "INV 1,0,8;0,1,8;-1,-1,8", why),
                  "unsafe task rejects arbitrary invariant");
            check(validate_contract_certificate(t, witness, why), "unsafe CE witness validates");
        }
    }

    /* SAST */
    for (int i = 0; i < 4; ++i) {
        SastTask t = make_sast_task(derive_seed(0xF0F1A22026ULL, 6, 0, i), i);
        int wx = 0, wy = 0;
        bool safe = sast_truth(t, &wx, &wy);
        check(safe == t.safe, "sast truth matches stored");
        check(sast_z3_check(t), "sast z3 agrees concrete oracle");
        EvalResult iv = solve_sast(t, SastArm::IntervalAI, 1, 0, false);
        EvalResult rel = solve_sast(t, SastArm::RelationalAI, 1, 0, false);
        EvalResult ora = solve_sast(t, SastArm::ExhaustiveOracle, 1, 0, false);
        check(ora.verdict == (safe ? "SAFE" : "UNSAFE"), "sast oracle verdict");
        for (const auto& r : {iv, rel}) {
            if (r.claimed) {
                std::string why;
                check(validate_sast_certificate(t, r.cert, why), "sast cert validates: " + why);
                check(r.verdict == (safe ? "SAFE" : "UNSAFE"),
                      "sound sast arm never claims wrong verdict (false-safe cutwire)");
            }
        }
        if (safe) {
            EvalResult bad = solve_sast(t, SastArm::IntervalAI, 1, 0, true);
            /* unsound cutwire may only trigger when interval alarms; detect any false-safe cert */
            if (bad.claimed && bad.verdict == "SAFE" &&
                bad.cert.find("-24,24,-24,24") != std::string::npos) {
                std::string why;
                bool ok = validate_sast_certificate(t, bad.cert, why);
                check(!ok, "unsound SAST cutwire certificate is rejected");
            }
            {
                std::string why;
                check(!validate_sast_certificate(t, "SAST_BOX -24,24,-24,24", why),
                      "wide box cannot imply non-tautological assertion");
            }
        }
    }
    {
        SastTask t = make_sast_task(derive_seed(0xF0F1A22026ULL, 6, 0, 0), 0);
        std::string why;
        check(!validate_sast_certificate(t, "SAST_CE 9 9", why), "reject out-of-domain witness");
        check(!validate_sast_certificate(t, "SAST_BOX 1,0,0,1", why), "reject empty box");
        check(!validate_sast_certificate(t, "GARBAGE", why), "reject unknown cert");
    }

    /* Arm lists and names */
    check(all_prop_arms().size() == 9, "prop arm count");
    check(all_equat_arms().size() == 10, "equat arm count");
    check(all_horn_arms().size() == 12, "horn arm count");
    check(all_lia_arms().size() == 9, "lia arm count");
    check(all_type_arms().size() == 8, "type arm count");
    check(all_contract_arms().size() == 9, "contract arm count");
    check(all_sast_arms().size() == 6, "sast arm count");
    check(std::string(prop_arm_name(PropArm::LearnedDPLLMLP)) == "learned_dpll_mlp", "arm name");
    check(contract_arm_is_oracle(ContractArm::ExhaustiveOracle), "oracle flag");

    std::cout << "P2-FORMAL1 tests: checks=" << g_checks << " failures=" << g_fail << "\n";
    return g_fail == 0 ? 0 : 1;
}
