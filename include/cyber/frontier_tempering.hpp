#pragma once

/* ============================================================================
 * Plan 31 (E13 / CW_31_33): bit-packed replica-exchange (parallel tempering)
 * sampler over an Ising/QUBO constraint landscape.
 *
 * CLASSICAL ALGORITHM - exact CPU mapping, no quantum claim.
 *   This is classical Metropolis-Hastings with replica exchange on a CPU.
 *   There is no quantum hardware, no quantum state and NO QUANTUM SPEEDUP.
 *   "Tempering" names a classical importance-sampling trick; the only
 *   hardware is the x86-64 core and its POPCNT / AVX2 integer units
 *   (AGENTS.md section 7, Plan 31 frontier discipline).
 *
 * ---------------------------------------------------------------------------
 * Model. n spins live in ceil(n/64) uint64_t words: 64 spins per word, bit i
 * of word w is spin 64*w + i (0 -> sigma = +1, 1 -> sigma = -1).
 *
 * A constraint clause c selects a set of spins (one mask per 64-spin word),
 * requires their XOR parity to equal target_c in {0,1}, and pays weight w_c
 * whenever it is violated:
 *
 *   E(s) = sum_c w_c * [ parity_c(s) != target_c ]
 *   parity_c(s) = XOR over terms (word, mask) of  popcount(s[word] & mask) & 1
 *
 * This is the QUBO/Max-XOR-SAT form of a spin glass: a clause with two bits
 * and target 0 is a ferromagnetic Ising bond, target 1 an antiferromagnetic
 * one; a one-bit clause is a local field.
 *
 * ---------------------------------------------------------------------------
 * Exact CPU mapping (XOR + POPCNT).
 *   scalar:  p ^= s[word] & mask;  parity = __builtin_parityll(p)   (POPCNT)
 *   AVX2:    _mm256_xor_si256 accumulate 4 clauses at a time,
 *            then nibble-LUT popcount (_mm256_shuffle_epi8 + _mm256_sad_epu8)
 *            and & 1 per 64-bit lane.  The AVX2 kernel is always compiled on
 *            x86_64 via per-function __attribute__((target("avx2,fma")))
 *            (ADR-0004, no global -mavx2 required); temper_avx2_available()
 *            queries runtime CPUID and temper_energy_avx2() dispatches at
 *            runtime, falling back to the scalar oracle otherwise.
 *
 * ---------------------------------------------------------------------------
 * Replica exchange (parallel tempering).  K replicas sit on a geometric
 * temperature ladder T_k = T_min (T_max/T_min)^(k/(K-1)), beta_k = 1/T_k,
 * replica 0 coldest.  Two moves, each a Metropolis-Hastings step on the joint
 * target pi(x_0..x_{K-1}) ~ exp(-sum_k beta_k E(x_k)):
 *
 *   1. single-spin flip in replica k at beta_k:
 *        dE = sum_{c contains i} w_c * (+1 if c satisfied else -1)
 *        accept with min(1, exp(-beta_k dE))
 *   2. swap of neighbouring replicas k, k+1:
 *        accept with min(1, exp((beta_k - beta_{k+1}) (E_k - E_{k+1})))
 *
 * Both moves are reversible with respect to pi, so pi is stationary and the
 * marginal of replica k is exactly Boltzmann(beta_k).  Replica exchange is
 * what lets a cold replica cross barriers that a single-temperature chain
 * cannot: a hot replica explores, and the swap move transports its
 * configuration down the ladder.
 *
 * Determinism: splitmix64 is the only entropy source; the seed is recorded in
 * the result and folded into the receipt.
 * ========================================================================== */

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace cyber::frontier {

/* 64 spins per uint64_t word (the bit-packing invariant). */
inline constexpr uint32_t kTemperSpinsPerWord = 64;
/* AVX2 energy kernel processes 4 clauses at a time (4 x uint64_t lanes). */
inline constexpr uint32_t kTemperAvx2ClauseLanes = 4;

/* ---------------------------------------------------------------------------
 * Model: clauses as CSR term lists plus the derived kernels' index arrays.
 * ------------------------------------------------------------------------- */
struct TemperModel {
    uint32_t num_spins{0};
    uint32_t num_words{0}; /* ceil(num_spins / 64) */

    /* Clause term lists (CSR).  Clause c owns terms [term_ptr[c], term_ptr[c+1]). */
    std::vector<uint32_t> term_ptr;
    std::vector<uint32_t> term_word;
    std::vector<uint64_t> term_mask;

    std::vector<uint32_t> clause_weight;
    std::vector<uint8_t>  clause_target;

    /* Derived by temper_model_finalize(); never hand-edited. */
    uint32_t              num_clause_lanes{0}; /* round_up(num_clauses, 4) */
    std::vector<uint64_t> dense_mask;           /* word-major: [w * lanes + c] */
    std::vector<uint32_t> spin_clause_ptr;      /* num_spins + 1 */
    std::vector<uint32_t> spin_clause_idx;
};

inline uint32_t temper_num_clauses(const TemperModel& model) noexcept {
    return model.term_ptr.empty() ? 0u : static_cast<uint32_t>(model.term_ptr.size() - 1);
}

/* Start a fresh model with num_spins spins (clears every term and derived array). */
void temper_model_init(TemperModel& model, uint32_t num_spins);

/* Append one clause: word_masks has model.num_words entries (a zero entry is
 * skipped).  Returns false for a null mask, an all-zero clause, weight 0,
 * target > 1, or a model that was not initialized.  Clears the derived arrays. */
bool temper_add_clause(TemperModel& model, const uint64_t* word_masks,
                       uint32_t weight, uint8_t target);

/* Build dense_mask / spin_clause_ptr / spin_clause_idx.  Returns false if the
 * model is structurally invalid (a mask reaches past num_spins, a term names a
 * missing word, weights or targets are out of range).  Idempotent. */
bool temper_model_finalize(TemperModel& model);

/* Structural validity (independent of whether finalize() has run). */
bool temper_model_valid(const TemperModel& model) noexcept;

/* True when finalize() produced the sampler index arrays. */
bool temper_model_has_derived(const TemperModel& model) noexcept;

/* Content address of the model (sha256 over a canonical little-endian
 * serialization of the spins, terms, weights and targets). */
std::string temper_model_digest(const TemperModel& model);

/* ---------------------------------------------------------------------------
 * Deterministic PRNG (splitmix64) - the only entropy source.
 * ------------------------------------------------------------------------- */
uint64_t temper_splitmix64(uint64_t& state) noexcept;
double   temper_unit(uint64_t& state) noexcept; /* exact (0,1): (z>>11)/2^53 */

/* Geometric temperature ladder, coldest first: T_k = t_min (t_max/t_min)^(k/(K-1)).
 * K == 1 is a single temperature t_min; t_max is ignored. */
std::vector<double> temper_temperature_ladder(uint32_t num_replicas,
                                              double t_min, double t_max);

/* ---------------------------------------------------------------------------
 * Energy kernels.
 * ------------------------------------------------------------------------- */
/* Scalar XOR+POPCNT energy, exact integer. */
int64_t temper_energy_scalar(const TemperModel& model, const uint64_t* spins) noexcept;
/* AVX2 XOR + nibble-LUT POPCNT energy; bit-identical to the scalar oracle.
 * Dispatches at runtime on x86_64 when CPUID reports AVX2 and the model is
 * finalized; falls back to the scalar oracle otherwise. */
int64_t temper_energy_avx2(const TemperModel& model, const uint64_t* spins) noexcept;
/* Honest capability probe: queries runtime CPUID on x86_64 (never #ifdef __AVX2__). */
bool temper_avx2_available() noexcept;
/* Dispatch counters: avx2_calls increments on real AVX2 kernel entry;
 * scalar_calls increments on scalar fallback inside temper_energy_avx2(). */
uint64_t temper_avx2_calls() noexcept;
uint64_t temper_scalar_calls() noexcept;
void temper_reset_dispatch_counters() noexcept;

/* Energy change of flipping one spin, given the current clause parities:
 * +w_c for every satisfied incident clause (it becomes violated), -w_c for
 * every violated one (it becomes satisfied). */
int64_t temper_flip_delta(const TemperModel& model, const uint8_t* clause_parity,
                          uint32_t spin) noexcept;

/* ---------------------------------------------------------------------------
 * One replica: configuration, per-clause parity cache and cached energy.
 * The cached energy always equals temper_energy_scalar(spins) by construction
 * (it is updated by the exact integer flip delta).
 * ------------------------------------------------------------------------- */
struct TemperReplica {
    std::vector<uint64_t> spins;
    std::vector<uint8_t>  clause_parity;
    int64_t               energy{0};
};

/* Deterministic init: random spins from the seed when start == nullptr, else
 * an exact copy of start (which must have num_words entries). */
void temper_replica_init(const TemperModel& model, TemperReplica& replica,
                         const std::vector<uint64_t>* start, uint64_t seed);

/* One Metropolis single-spin flip at inverse temperature beta.  Advances the
 * PRNG exactly once for the spin choice (and once more for an uphill
 * acceptance draw).  Returns true when the flip was accepted. */
bool temper_metropolis_flip(const TemperModel& model, TemperReplica& replica,
                            uint64_t& rng_state, double beta) noexcept;

/* Metropolis replica swap of two neighbouring temperatures (a is the colder).
 * Accepts with min(1, exp((beta_a - beta_b) (E_a - E_b))); on acceptance the
 * two replicas exchange their whole state.  Returns true when swapped. */
bool temper_replica_swap(TemperReplica& a, double beta_a,
                         TemperReplica& b, double beta_b,
                         uint64_t& rng_state) noexcept;

/* ---------------------------------------------------------------------------
 * Parallel-tempering driver.
 * ------------------------------------------------------------------------- */
struct TemperParams {
    uint32_t num_replicas{8};
    double   t_min{0.25};
    double   t_max{16.0};
    uint32_t sweeps{200};
    uint32_t flips_per_sweep{0};           /* 0 -> num_spins */
    uint64_t seed{0x5EED5EEDULL};
    std::vector<uint64_t> start_spins;     /* empty -> deterministic random */
};

struct TemperResult {
    bool                  ok{false};
    std::string           detail;         /* NODATA:<reason> when !ok */

    std::vector<uint64_t> best_spins;
    int64_t               best_energy{0};
    std::vector<int64_t>  replica_energies;      /* final, coldest first */
    std::vector<double>   replica_temperatures;  /* ladder, coldest first */

    std::vector<uint64_t> swap_proposals;   /* per adjacent pair (K-1) */
    std::vector<uint64_t> swap_accepts;
    uint64_t              flip_proposals{0};
    uint64_t              flip_accepts{0};

    uint64_t              seed{0};
    uint32_t              sweeps{0};
    uint32_t              flips_per_sweep{0};

    std::string           canonical_payload; /* receipt body */
    std::string           receipt_sha256;    /* sha256(canonical_payload) */
};

/* Run the sampler.  Invalid input (unfinalized/invalid model, zero replicas,
 * non-positive temperatures) returns ok == false with a typed detail and no
 * receipt - NODATA is never a pass. */
TemperResult temper_run(const TemperModel& model, const TemperParams& params);

/* ---------------------------------------------------------------------------
 * Single-temperature controls (used by the benchmark and the escape test).
 * ------------------------------------------------------------------------- */
struct TemperChainResult {
    std::vector<uint64_t> best_spins;
    int64_t               best_energy{0};
    int64_t               final_energy{0};
    uint64_t              proposals{0};
    uint64_t              accepts{0};
};

/* Fixed-temperature Metropolis chain for total_flips single-spin proposals. */
TemperChainResult temper_metropolis_run(const TemperModel& model, double temperature,
                                        uint64_t seed, uint64_t total_flips,
                                        const std::vector<uint64_t>* start = nullptr);

/* Geometric cooling from t_start to t_end over total_flips proposals. */
TemperChainResult temper_anneal_run(const TemperModel& model, double t_start,
                                    double t_end, uint64_t seed, uint64_t total_flips,
                                    const std::vector<uint64_t>* start = nullptr);

/* ---------------------------------------------------------------------------
 * Plan 34 §3.2 TSKE -- Tempered Sheaf-Kernel Exchange (REQ-34-13, CW_34_13.
 * Classical CPU kernel only; no quantum state or speedup is claimed.
 *
 * A finite sheaf over a graph of sites:
 *   site i has local states s_i in [0, site.num_states) with local energy
 *   U_i(s_i); each edge e=(u,v) carries two restriction maps
 *   rho_uv: states(u) -> R^dim and rho_vu: states(v) -> R^dim.
 *
 *   D(s) = sum_{e=(u,v)} || rho_uv(s_u) - rho_vu(s_v) ||^2   (defect)
 *   U_beta(s) = sum_i U_i(s_i) + beta * D(s)
 *
 * Flips use the exact Metropolis ratio of U_beta.  Replica swaps use the
 * defect D(s) ONLY: the local term cancels between replicas at different beta,
 * so log alpha_swap = (beta_a - beta_b) * (D(s_a) - D(s_b)).  On a trivial
 * gluing (D == 0) and zero local energy the kernel reduces identically to
 * plain parallel tempering over the flattened energy (matched control
 * tske_plain_pt_run).  Invalid input fails closed with a typed NODATA detail;
 * no receipt is produced.
 * ------------------------------------------------------------------------- */
struct TskeSite {
    uint32_t num_states{1};
    std::vector<double> local_energy; /* num_states entries */
};

struct TskeEdge {
    uint32_t u{0};
    uint32_t v{0};
    uint32_t dim{0};                  /* stalk dimension, >= 0 */
    std::vector<double> rho_uv;       /* sites[u].num_states * dim */
    std::vector<double> rho_vu;       /* sites[v].num_states * dim */
};

struct TskeModel {
    std::vector<TskeSite> sites;
    std::vector<TskeEdge> edges;
};

struct TskeParams {
    uint32_t num_replicas{8};
    double   t_min{0.25};
    double   t_max{4.0};
    uint32_t sweeps{100};
    uint32_t moves_per_sweep{0};       /* 0 -> number of sites */
    uint64_t seed{0x54534B45ULL};      /* "TSKE" */
    std::vector<uint32_t> start_state; /* empty -> deterministic random */
};

struct TskeResult {
    bool        ok{false};
    std::string detail;               /* NODATA:<reason> when !ok */
    std::string algorithm;

    std::vector<uint32_t> best_state;
    double best_defect{0.0};
    double best_local_energy{0.0};

    std::vector<double> replica_defects;
    std::vector<double> replica_local_energies;
    std::vector<double> replica_temperatures;

    uint64_t move_proposals{0};
    uint64_t move_accepts{0};
    uint64_t swap_proposals{0};
    uint64_t swap_accepts{0};
    uint64_t seed{0};
    uint32_t sweeps{0};

    std::string canonical_payload;
    std::string receipt_sha256;
};

/* Structural validity of a TSKE model.  On failure `reason` receives a typed
 * reason token without the leading NODATA: prefix. */
bool tske_model_valid(const TskeModel& model, std::string* reason = nullptr);

/* Exact defect D(state); NaN when the model/state is invalid. */
double tske_defect(const TskeModel& model, const std::vector<uint32_t>& state);
/* Exact local energy sum_i U_i(state_i); NaN when invalid. */
double tske_local_energy(const TskeModel& model, const std::vector<uint32_t>& state);

/* Tempered sheaf-kernel exchange run. */
TskeResult tske_run(const TskeModel& model, const TskeParams& params);

/* Matched control: plain parallel tempering on the flattened energy
 * F(s) = local_energy(s) + defect(s), with single-site flips at beta*F and
 * swap acceptance exp((beta_a - beta_b)(F_a - F_b)).  Same RNG schedule. */
TskeResult tske_plain_pt_run(const TskeModel& model, const TskeParams& params);

} // namespace cyber::frontier
