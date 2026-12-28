#pragma once

/*
 * P2-FORMAL1 — deterministic formal-reasoning R&D benchmark (owned new module).
 *
 * Seven formal task families with independent exact oracles, budgeted proof
 * search / verification mechanisms, tiny deterministic guidance models trained
 * on DEV only, and independent certificate validators.  No wall-clock or host
 * state enters results; all generators and solvers are deterministic.
 *
 * Family truth semantics:
 *   PROP     is_sat       : exhaustive truth table + Z3 cross-check
 *   EQUAT    valid        : exhaustive truth table over Boolean vars + Z3
 *   HORN     entailed     : forward closure + Z3 ground Horn encoding
 *   LIA      valid        : exact rational Fourier-Motzkin + Z3 QF_LIA/RA
 *   TYPE     valid        : exact reachability on subtype axiom graph + Z3
 *   CONTRACT safe         : exhaustive finite-state reachability over [-4,4]^2
 *   SAST     safe         : exhaustive concrete execution over [-2,2]^2
 *
 * A certificate is always independently re-checked by a validator that does
 * not share search state with the producing arm.  "false_proof" means a claimed
 * proof/valid verdict whose certificate is malformed or contradicts truth.
 */

#include <cstdint>
#include <string>
#include <vector>

namespace cyber::frontier::p2formal {

using u64 = std::uint64_t;

/* ------------------------------------------------------------------ RNG -- */
u64 splitmix64(u64 x) noexcept;
u64 derive_seed(u64 master, int family, int split_tag, int index) noexcept;

/* -------------------------------------------------------------- fractions */
struct Frac {
    std::int64_t n = 0;
    std::int64_t d = 1; /* always > 0, gcd(|n|,d)=1 */
    Frac() = default;
    Frac(std::int64_t num, std::int64_t den = 1);
};
Frac operator+(const Frac& a, const Frac& b);
Frac operator-(const Frac& a, const Frac& b);
Frac operator*(const Frac& a, const Frac& b);
Frac operator/(const Frac& a, const Frac& b);
bool operator==(const Frac& a, const Frac& b);
bool operator<(const Frac& a, const Frac& b);
Frac operator-(const Frac& a);
bool is_zero(const Frac& a);
std::string frac_str(const Frac& a);
bool parse_frac(const std::string& s, Frac& out);

/* ---------------------------------------------------------- tiny models -- */
struct TinyLinear {
    std::vector<double> w;
    double b = 0.0;
    double score(const std::vector<double>& x) const;
    int param_count() const { return static_cast<int>(w.size()) + 1; }
};

struct TinyMLP {
    int din = 0;
    int hidden = 0;
    std::vector<double> w1; /* hidden x din */
    std::vector<double> b1; /* hidden */
    std::vector<double> w2; /* hidden */
    double b2 = 0.0;
    double score(const std::vector<double>& x) const;
    int param_count() const;
};

struct ModelInfo {
    int params = 0;
    int examples = 0;
    int epochs = 0;
    double train_loss = 0.0;
    double train_accuracy = 0.0;
    std::string mode;
};

TinyLinear train_linear_binary(const std::vector<std::vector<double>>& x,
                               const std::vector<int>& y, int epochs, u64 seed,
                               ModelInfo* info = nullptr, bool shuffled_labels = false);
TinyMLP train_mlp_binary(const std::vector<std::vector<double>>& x,
                         const std::vector<int>& y, int hidden, int epochs, u64 seed,
                         ModelInfo* info = nullptr, bool shuffled_labels = false);
TinyLinear train_linear_rank(const std::vector<std::vector<std::vector<double>>>& groups,
                             const std::vector<int>& targets, int epochs, u64 seed,
                             ModelInfo* info = nullptr, bool shuffled_labels = false);
TinyMLP train_mlp_rank(const std::vector<std::vector<std::vector<double>>>& groups,
                       const std::vector<int>& targets, int hidden, int epochs, u64 seed,
                       ModelInfo* info = nullptr, bool shuffled_labels = false);

/* ------------------------------------------------------------ PROP (SAT) -- */
struct PropTask {
    int nvars = 0;
    std::vector<std::vector<int>> clauses; /* literals: +/- (var+1) */
    bool is_sat = false;
};

struct PropModels {
    TinyLinear linear;
    TinyMLP mlp;
    TinyLinear shuffled;
    TinyMLP shuffled_mlp;
    ModelInfo lin_info, mlp_info, shuf_info, shuf_mlp_info;
};

PropTask make_prop_task(u64 seed, int index);
bool prop_truth_table(const PropTask& t);
bool prop_z3_check(const PropTask& t); /* true iff agrees with truth table */
bool validate_prop_certificate(const PropTask& t, const std::string& cert, std::string& why);

PropModels train_prop_models(const std::vector<PropTask>& dev);
enum class PropArm {
    ExhaustiveTT, SmtOracle, SystematicDPLL, RandomDPLL, HeuristicDPLL,
    LearnedDPLLLinear, LearnedDPLLMLP, LearnedShuffled, Portfolio
};
struct EvalResult {
    bool claimed = false;
    std::string verdict;
    std::string cert;
    bool cert_present = false;
    int steps = 0;
    int nodes = 0;
    int checks = 0;
    int work = 0;
    bool oracle = false;
    std::string status = "UNKNOWN";
};
EvalResult solve_prop(const PropTask& t, PropArm arm, const PropModels& m, u64 seed,
                      int budget);

/* --------------------------------------------------------- EQUAT (BOOL) -- */
struct EquatTask {
    std::string lhs;
    std::string rhs;
    bool valid = false;
    std::string planted_cert; /* DEV training only; never serialized as oracle */
};

EquatTask make_equat_task(u64 seed, int index);
bool equat_truth_table(const EquatTask& t);
bool equat_z3_check(const EquatTask& t);
bool validate_equat_certificate(const EquatTask& t, const std::string& cert,
                                std::string& why);

struct EquatModels {
    TinyMLP mlp;
    TinyMLP shuffled;
    ModelInfo info, shuf_info;
};
EquatModels train_equat_models(const std::vector<EquatTask>& dev);
enum class EquatArm {
    ExhaustiveTT, SmtOracle, BFS, RandomSearch, GreedyHeuristic, AStarStructural,
    LearnedGreedy, LearnedShuffled, BidirBFS, Portfolio
};
EvalResult solve_equat(const EquatTask& t, EquatArm arm, const EquatModels& m, u64 seed,
                       int budget);

/* ---------------------------------------------------------- HORN / DATALOG */
struct HornRule {
    std::string head;
    std::vector<std::string> body;
    int id = 0;
    bool fact = false;
};
struct HornTask {
    std::vector<std::string> atoms;
    std::vector<HornRule> premises; /* facts + rules, each with unique id */
    std::string query;
    bool entailed = false;
    std::vector<int> planted_relevant;
};
HornTask make_horn_task(u64 seed, int index);
bool horn_forward_closure(const HornTask& t,
                          std::vector<std::string>* closure_out = nullptr);
bool horn_z3_check(const HornTask& t);
bool validate_horn_certificate(const HornTask& t, const std::string& cert,
                               std::string& why);

struct HornModels {
    TinyLinear premise_lin;
    TinyMLP premise_mlp;
    TinyLinear action_lin;
    TinyMLP action_mlp;
    TinyLinear shuffled;
    ModelInfo prem_lin_info, prem_mlp_info, act_lin_info, act_mlp_info, shuf_info;
};
HornModels train_horn_models(const std::vector<HornTask>& dev, int* top_k_out = nullptr);
enum class HornArm {
    ForwardExact, Z3Oracle, BFSFull, RandomFull, HeuristicFull, LearnedGuidanceFull,
    LearnedPremise, RandomPremise, HeuristicPremise, LearnedShuffled,
    OraclePremise, Portfolio
};
EvalResult solve_horn(const HornTask& t, HornArm arm, const HornModels& m, u64 seed,
                      int budget, int top_k);

/* --------------------------------------------------- LIA (Farkas / FM) --- */
struct Ineq {
    int a = 0, b = 0, c = 0; /* a*x + b*y <= c */
};
struct LiaTask {
    std::vector<Ineq> constraints;
    Ineq goal;
    bool valid = false;
    std::vector<int> planted_relevant;
    bool has_witness = false;
    int wx = 0, wy = 0;
};
LiaTask make_lia_task(u64 seed, int index);
/* Exact rational Fourier-Motzkin. Returns true if system is infeasible, and
 * if infeasible fills cert "idx:num/den,..." weights over constraints+goal
 * negated (index N = negated goal). */
bool lia_fm_check(const LiaTask& t, bool include_goal_neg, bool* infeasible_out,
                  std::string* farkas_cert, int* work_out);
bool lia_z3_agree(const LiaTask& t);
bool validate_lia_farkas(const LiaTask& t, const std::string& cert, std::string& why);

struct LiaModels {
    TinyLinear rel_lin;
    TinyMLP rel_mlp;
    TinyLinear shuffled;
    ModelInfo lin_info, mlp_info, shuf_info;
};
LiaModels train_lia_models(const std::vector<LiaTask>& dev, int* k_out = nullptr);
enum class LiaArm {
    FmFull, SmtOracle, RandomSubset, HeuristicSubset, LearnedSubset,
    LearnedGuidedFm, LearnedShuffled, OracleRelevantFm, Portfolio
};
EvalResult solve_lia(const LiaTask& t, LiaArm arm, const LiaModels& m, u64 seed,
                     int budget, int k);

/* -------------------------------------------------- TYPE / SCHEMA SUBTYPE */
struct TypeAxiom {
    int id = 0;
    std::string from;
    std::string to;
};
struct TypeTask {
    std::vector<TypeAxiom> axioms;
    std::string src;
    std::string dst;
    bool valid = false;
};
TypeTask make_type_task(u64 seed, int index);
bool type_reachable(const TypeTask& t);
bool type_z3_check(const TypeTask& t);
bool validate_type_certificate(const TypeTask& t, const std::string& cert,
                               std::string& why);

struct TypeModels {
    TinyMLP mlp;
    TinyMLP shuffled;
    ModelInfo info, shuf_info;
};
TypeModels train_type_models(const std::vector<TypeTask>& dev);
enum class TypeArm {
    BfsExact, Z3Oracle, BFSFull, RandomFull, HeuristicFull,
    LearnedGuidanceFull, LearnedShuffled, Portfolio
};
EvalResult solve_type(const TypeTask& t, TypeArm arm, const TypeModels& m, u64 seed,
                      int budget);

/* ------------------------------------------- CONTRACT / INVARIANT SYNTH -- */
struct ContractTask {
    int a = 0, b = 0, c = 0, d = 0, e = 0, f = 0; /* clamped affine step */
    Ineq guard; /* true while a*x+b*y <= c */
    Ineq pre;
    Ineq post;
    bool safe = false;
};
ContractTask make_contract_task(u64 seed, int index);
bool contract_truth(const ContractTask& t, std::string* witness_out = nullptr);
bool validate_contract_certificate(const ContractTask& t, const std::string& cert,
                                   std::string& why, int* work_out = nullptr);

struct ContractModels {
    TinyMLP atom_mlp;
    TinyLinear atom_lin;
    TinyMLP shuffled;
    ModelInfo mlp_info, lin_info, shuf_info;
};
ContractModels train_contract_models(const std::vector<ContractTask>& dev);
enum class ContractArm {
    ExhaustiveOracle, ExhaustiveAtom, RandomAtom, HeuristicAtom, LearnedAtom,
    LearnedShuffled, CegisConjRepair, LearnedCegis, Portfolio
};
EvalResult solve_contract(const ContractTask& t, ContractArm arm,
                          const ContractModels& m, u64 seed, int budget);

/* --------------------------------------------------------------- SAST --- */
struct SastOp {
    int head = 0; /* 0 => a, 1 => b */
    int pa = 1, pb = 0, k = 0; /* new_var = pa*a + pb*b + k */
};
struct SastTask {
    std::vector<SastOp> ops;
    Ineq assertion;
    bool safe = false;
};
SastTask make_sast_task(u64 seed, int index);
bool sast_truth(const SastTask& t, int* witness_x = nullptr, int* witness_y = nullptr);
bool sast_z3_check(const SastTask& t);
bool validate_sast_certificate(const SastTask& t, const std::string& cert,
                               std::string& why);
struct SastModels { ModelInfo unused; };

enum class SastArm {
    ExhaustiveOracle, IntervalAI, RelationalAI, FuzzOnly, BmcZ3, Portfolio
};
EvalResult solve_sast(const SastTask& t, SastArm arm, u64 seed, int budget,
                      bool unsound_cutwire = false);

/* -------------------------------------------------- family already names -- */
const char* prop_arm_name(PropArm a) noexcept;
const char* equat_arm_name(EquatArm a) noexcept;
const char* horn_arm_name(HornArm a) noexcept;
const char* lia_arm_name(LiaArm a) noexcept;
const char* type_arm_name(TypeArm a) noexcept;
const char* contract_arm_name(ContractArm a) noexcept;
const char* sast_arm_name(SastArm a) noexcept;
bool prop_arm_is_oracle(PropArm a) noexcept;
bool equat_arm_is_oracle(EquatArm a) noexcept;
bool horn_arm_is_oracle(HornArm a) noexcept;
bool lia_arm_is_oracle(LiaArm a) noexcept;
bool type_arm_is_oracle(TypeArm a) noexcept;
bool contract_arm_is_oracle(ContractArm a) noexcept;
bool sast_arm_is_oracle(SastArm a) noexcept;

/* deterministic arm enumeration for the driver */
std::vector<PropArm> all_prop_arms();
std::vector<EquatArm> all_equat_arms();
std::vector<HornArm> all_horn_arms();
std::vector<LiaArm> all_lia_arms();
std::vector<TypeArm> all_type_arms();
std::vector<ContractArm> all_contract_arms();
std::vector<SastArm> all_sast_arms();

} // namespace cyber::frontier::p2formal
