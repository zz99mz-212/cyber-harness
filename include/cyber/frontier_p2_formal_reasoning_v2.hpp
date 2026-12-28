#pragma once

/*
 * P2-FORMAL2 — deterministic formal logic / verification R&D benchmark v2
 * (owned new module; R&D only, no production call path).
 *
 * Four new task families with independent exact oracles and machine-checkable
 * certificates, plus small deterministic guidance models trained on DEV only:
 *   QBF      finite-domain quantified Boolean formula truth + winning strategy
 *   DATALOG  recursive Datalog entailment + derivation DAG / coinductive false model
 *   RANK     linear ranking-function synthesis for affine guarded integer loops
 *   TEMPORAL finite-Kripke safety (AG !bad) / reachability (EF target) certificates
 *
 * No wall-clock or host state enters results; generators/solvers deterministic.
 */

#include <cstdint>
#include <string>
#include <vector>

namespace cyber::frontier::p2formal2 {

using u64 = std::uint64_t;

/* ------------------------------------------------------------------ RNG -- */
u64 splitmix64(u64 x) noexcept;
u64 derive_seed(u64 master, int family, int split_tag, int index) noexcept;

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
    std::vector<double> b1;
    std::vector<double> w2;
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

struct EvalResult {
    bool claimed = false;
    std::string verdict;
    std::string cert;
    bool cert_present = false;
    int steps = 0;
    int work = 0;
    bool oracle = false;
    std::string status = "UNKNOWN";
};

/* ============================================================ QBF (FOL) -- */
struct QbfTask {
    int domain = 3;
    int nvars = 3;
    int nunary = 2;
    std::vector<int> quant;               /* 0 = forall, 1 = exists */
    std::vector<std::vector<int>> unary;  /* [pred][domain] 0/1 */
    std::vector<std::vector<int>> binary; /* R(a,b) [domain][domain] 0/1 */
    std::vector<std::vector<int>> clauses;/* signed atom ids: +/- (id+1) */
    bool truth = false;
};

QbfTask make_qbf_task(u64 seed, int index);
bool qbf_truth_exact(const QbfTask& t);
bool qbf_z3_check(const QbfTask& t);
bool validate_qbf_certificate(const QbfTask& t, const std::string& cert,
                              std::string& why);

struct QbfModels {
    TinyLinear linear;
    TinyMLP mlp;
    TinyLinear shuffled_linear;
    TinyMLP shuffled_mlp;
    ModelInfo lin_info, mlp_info, shuf_lin_info, shuf_mlp_info;
};
QbfModels train_qbf_models(const std::vector<QbfTask>& dev);
enum class QbfArm {
    ExactOracle, Z3Oracle, SystematicMinimax, RandomMinimax, HeuristicMinimax,
    LearnedMinimaxLinear, LearnedMinimaxMLP, LearnedShuffledControl, Portfolio
};
std::vector<QbfArm> all_qbf_arms();
const char* qbf_arm_name(QbfArm a) noexcept;
bool qbf_arm_is_oracle(QbfArm a) noexcept;
EvalResult solve_qbf(const QbfTask& t, QbfArm arm, const QbfModels& m, u64 seed,
                     int budget);

/* ======================================================== DATALOG (REC) -- */
struct DAtom {
    std::string pred;
    std::vector<std::string> args;
};
struct DFact {
    int id = 0;
    DAtom atom;
};
struct DRule {
    int id = 0;
    DAtom head;
    std::vector<DAtom> body;
};
struct DatalogTask {
    int nconst = 6;
    std::vector<DFact> facts;
    std::vector<DRule> rules;
    DAtom query;
    bool entailed = false;
};

DatalogTask make_datalog_task(u64 seed, int index);
std::string datalog_atom_str(const DAtom& a);
bool datalog_closure(const DatalogTask& t);
bool datalog_z3_check(const DatalogTask& t);
bool validate_datalog_certificate(const DatalogTask& t, const std::string& cert,
                                  std::string& why);

struct DatalogModels {
    TinyLinear linear;
    TinyMLP mlp;
    TinyLinear shuffled_linear;
    ModelInfo lin_info, mlp_info, shuf_info;
};
DatalogModels train_datalog_models(const std::vector<DatalogTask>& dev,
                                   int* top_k_out = nullptr);
enum class DatalogArm {
    FixedpointExact, Z3UnrollOracle, SemiNaiveFIFO, RandomForward,
    HeuristicForward, LearnedLinearForward, LearnedMLPForward,
    LearnedShuffledControl, LearnedPremise, Portfolio
};
std::vector<DatalogArm> all_datalog_arms();
const char* datalog_arm_name(DatalogArm a) noexcept;
bool datalog_arm_is_oracle(DatalogArm a) noexcept;
EvalResult solve_datalog(const DatalogTask& t, DatalogArm arm,
                         const DatalogModels& m, u64 seed, int budget, int top_k);

/* ===================================================== RANK (TERMINATION) -- */
struct RankTask {
    int R = 3;                    /* state box [-R,R]^2 */
    int a = 0, b = 0, e = 0;      /* x' = clamp(a*x + b*y + e) */
    int c = 0, d = 0, f = 0;      /* y' = clamp(c*x + d*y + f) */
    int gx = 0, gy = 0, gc = 0;   /* guard: gx*x + gy*y <= gc */
    bool terminates = false;
};

RankTask make_rank_task(u64 seed, int index);
bool rank_guard(const RankTask& t, int x, int y);
void rank_step(const RankTask& t, int x, int y, int& nx, int& ny);
bool rank_exact_terminates(const RankTask& t, std::vector<std::pair<int, int>>* cycle_out = nullptr);
bool rank_z3_rank_exists(const RankTask& t);
bool rank_z3_check(const RankTask& t);
bool validate_rank_certificate(const RankTask& t, const std::string& cert,
                               std::string& why);
struct RankModels {
    TinyLinear linear;
    TinyMLP mlp;
    TinyLinear shuffled_linear;
    ModelInfo lin_info, mlp_info, shuf_info;
};
RankModels train_rank_models(const std::vector<RankTask>& dev);
enum class RankArm {
    ExactOracle, Z3Oracle, ExhaustiveTemplate, RandomTemplate, HeuristicTemplate,
    LearnedTemplateLinear, LearnedTemplateMLP, LearnedShuffledControl,
    CegisTemplate, LearnedCegis, Portfolio
};
std::vector<RankArm> all_rank_arms();
const char* rank_arm_name(RankArm a) noexcept;
bool rank_arm_is_oracle(RankArm a) noexcept;
EvalResult solve_rank(const RankTask& t, RankArm arm, const RankModels& m, u64 seed,
                      int budget);

/* ===================================================== TEMPORAL (KRIPKE) -- */
struct TemporalTask {
    int nstates = 0;
    int init = 0;
    int kind = 0; /* 0 = safety AG !bad, 1 = reachability EF target */
    std::vector<int> labels; /* bit0 = target, bit1 = bad */
    std::vector<std::vector<int>> succ;
    bool truth = false;
};

TemporalTask make_temporal_task(u64 seed, int index);
bool temporal_truth_exact(const TemporalTask& t);
bool temporal_z3_check(const TemporalTask& t);
bool validate_temporal_certificate(const TemporalTask& t, const std::string& cert,
                                   std::string& why);
struct TemporalModels {
    TinyLinear linear;
    TinyMLP mlp;
    TinyLinear shuffled_linear;
    ModelInfo lin_info, mlp_info, shuf_info;
};
TemporalModels train_temporal_models(const std::vector<TemporalTask>& dev);
enum class TemporalArm {
    ExactOracle, Z3BmcOracle, BfsSystematic, DfsSystematic, RandomSearch,
    HeuristicSearch, LearnedLinear, LearnedMLP, LearnedShuffledControl, Portfolio
};
std::vector<TemporalArm> all_temporal_arms();
const char* temporal_arm_name(TemporalArm a) noexcept;
bool temporal_arm_is_oracle(TemporalArm a) noexcept;
EvalResult solve_temporal(const TemporalTask& t, TemporalArm arm,
                          const TemporalModels& m, u64 seed, int budget);

} // namespace cyber::frontier::p2formal2
