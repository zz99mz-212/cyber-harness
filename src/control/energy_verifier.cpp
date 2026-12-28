#include "cyber/energy_verifier.hpp"

#include "cyber/core.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <limits>
#include <utility>

namespace cyber::energy {

namespace {

std::string fmt_double(double v) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.17g", v);
    return buf;
}

/* splitmix64 finaliser: the recorded seed derivation. */
std::uint64_t mix_seed(std::uint64_t seed, std::uint64_t a, std::uint64_t b) noexcept {
    std::uint64_t z = seed + 0x9e3779b97f4a7c15ULL * (a + 1) +
                      0xbf58476d1ce4e5b9ULL * (b + 1);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

std::size_t count_occurrences(std::string_view text, std::string_view needle) {
    if (needle.empty()) return 0;
    std::size_t n = 0;
    std::size_t pos = 0;
    while ((pos = text.find(needle, pos)) != std::string_view::npos) {
        ++n;
        pos += needle.size();
    }
    return n;
}

std::string join_tokens(const std::vector<std::string>& toks) {
    std::string out;
    for (const auto& t : toks) {
        if (!out.empty()) out += ",";
        out += t;
    }
    return out;
}

} // namespace

const char* energy_kind_name(EnergyKind kind) noexcept {
    switch (kind) {
        case EnergyKind::ClauseViolation: return "clause";
        case EnergyKind::CompileError: return "compile";
        case EnergyKind::TestFailure: return "test";
        case EnergyKind::KgContradiction: return "kg";
        case EnergyKind::NoData: return "nodata";
        case EnergyKind::BudgetOverrun: return "budget";
        case EnergyKind::ModelScore: return "model";
        case EnergyKind::Count: break;
    }
    return "unknown";
}

std::optional<EnergyKind> parse_energy_kind(std::string_view name) noexcept {
    using E = EnergyKind;
    if (name == "clause") return E::ClauseViolation;
    if (name == "compile") return E::CompileError;
    if (name == "test") return E::TestFailure;
    if (name == "kg") return E::KgContradiction;
    if (name == "nodata") return E::NoData;
    if (name == "budget") return E::BudgetOverrun;
    if (name == "model") return E::ModelScore;
    return std::nullopt;
}

double EnergyWeights::weight_for(EnergyKind kind) const noexcept {
    switch (kind) {
        case EnergyKind::ClauseViolation: return clause;
        case EnergyKind::CompileError: return compile;
        case EnergyKind::TestFailure: return test;
        case EnergyKind::KgContradiction: return kg;
        case EnergyKind::NoData: return nodata;
        case EnergyKind::BudgetOverrun: return budget;
        case EnergyKind::ModelScore: return model;
        case EnergyKind::Count: break;
    }
    return 0.0;
}

bool EnergyWeights::valid() const noexcept {
    const double all[] = {clause, compile, test, kg, nodata, budget, model};
    for (double w : all) {
        if (!std::isfinite(w) || w < 0.0) return false;
    }
    return true;
}

std::string EnergyWeights::describe() const {
    return "clause=" + fmt_double(clause) + ",compile=" + fmt_double(compile) +
           ",test=" + fmt_double(test) + ",kg=" + fmt_double(kg) +
           ",nodata=" + fmt_double(nodata) + ",budget=" + fmt_double(budget) +
           ",model=" + fmt_double(model);
}

double scalarise(const std::vector<EnergyTerm>& terms) noexcept {
    double s = 0.0;
    for (const auto& t : terms) s += t.weight * t.value;
    return s;
}

EvaluatedCandidate evaluate_candidate(const Candidate& candidate,
                                      const Checker& checker,
                                      const EnergyWeights& weights) {
    EvaluatedCandidate out;
    out.candidate = candidate;
    if (checker) out.terms = checker(candidate);
    for (auto& t : out.terms) {
        /* The harness weights win over any checker-supplied weight so the
         * scalarisation a receipt echoes is the scalarisation that ran. */
        t.weight = weights.weight_for(t.kind);
        if (t.provenance == TermProvenance::Model && t.hard) {
            t.hard = false;
            t.demoted_from_hard = true;
        }
        if (!std::isfinite(t.value) || t.value < 0.0) {
            /* A checker that emits nonsense is a violation, never a pass. */
            t.value = 1.0;
            t.hard = t.provenance == TermProvenance::Deterministic;
            if (t.counterexample.empty()) t.counterexample = "non-finite-or-negative-value";
        }
    }
    out.scalar = scalarise(out.terms);
    out.hard_zero = true;
    for (const auto& t : out.terms) {
        if (t.effective_hard() && t.is_violated()) {
            out.hard_zero = false;
            break;
        }
    }
    return out;
}

std::vector<EnergyTerm> failing_hard_terms(const EvaluatedCandidate& evaluated) {
    std::vector<EnergyTerm> out;
    for (const auto& t : evaluated.terms) {
        if (t.effective_hard() && t.is_violated()) out.push_back(t);
    }
    return out;
}

namespace {

void seal_receipt(EnergyReceipt& r) {
    r.sha256 = cyber::core::sha256_hex(r.canonical_payload());
}

} // namespace

EnergyReceipt run_energy_verifier(const EnergyVerifierConfig& config,
                                  const Proposer& proposer,
                                  const Checker& checker) {
    EnergyReceipt receipt;
    receipt.seed = config.seed;
    receipt.weights = config.weights.describe();
    auto finish = [&](std::string verdict) {
        receipt.verdict = verdict;
        receipt.nodata = receipt.accepted_ok() ? std::string{} : verdict;
        seal_receipt(receipt);
        return receipt;
    };

    if (config.k_candidates == 0 || config.repair_width == 0 ||
        config.max_repair_rounds < 0 || !config.weights.valid()) {
        return finish(kVerdictInvalidConfig);
    }
    if (!proposer) return finish(kVerdictNoProposer);
    if (!config.verifier_enabled) {
        /* Cut-wire: accept the first proposal unchecked, exactly like
         * greedy single-pass.  This is the negative control, not a pass
         * claim about the candidate. */
        Candidate c = proposer(0, mix_seed(config.seed, 0, 0), {}, 0);
        receipt.model_calls = 1;
        receipt.rounds_used = 0;
        CandidateRecord rec;
        rec.id = c.id;
        rec.round = 0;
        rec.attempt_index = 0;
        rec.derived_seed = mix_seed(config.seed, 0, 0);
        rec.text_sha256 = cyber::core::sha256_hex(c.text);
        rec.accepted = true;
        receipt.candidates.push_back(std::move(rec));
        receipt.accepted = std::move(c);
        return finish(kVerdictCutWire);
    }
    if (!checker) return finish(kVerdictNoChecker);

    std::vector<EvaluatedCandidate> evaluated;
    std::vector<EnergyTerm> feedback;
    std::size_t attempt = 0;
    bool exhausted = false;

    auto propose_and_evaluate = [&](int round) {
        const std::uint64_t derived = mix_seed(config.seed, static_cast<std::uint64_t>(round + 1), attempt);
        Candidate c = proposer(attempt, derived, feedback, round);
        ++receipt.model_calls;
        ++attempt;
        EvaluatedCandidate ev = evaluate_candidate(c, checker, config.weights);
        CandidateRecord rec;
        rec.id = ev.candidate.id;
        rec.round = round;
        rec.attempt_index = attempt - 1;
        rec.derived_seed = derived;
        rec.text_sha256 = cyber::core::sha256_hex(ev.candidate.text);
        rec.terms = ev.terms;
        rec.scalar = ev.scalar;
        rec.hard_zero = ev.hard_zero;
        receipt.candidates.push_back(std::move(rec));
        evaluated.push_back(std::move(ev));
    };

    auto budget_left = [&]() {
        return config.max_model_calls == 0 || receipt.model_calls < config.max_model_calls;
    };

    for (int round = 0; round <= config.max_repair_rounds && !exhausted; ++round) {
        receipt.rounds_used = round;
        const std::size_t width = round == 0 ? config.k_candidates : config.repair_width;
        for (std::size_t i = 0; i < width; ++i) {
            if (!budget_left()) {
                exhausted = true;
                break;
            }
            propose_and_evaluate(round);
        }
        /* Accept only if some candidate has every hard term zero.  Among
         * eligible candidates the scalar decides search order (tie-break:
         * id, then attempt index) - it can never rescue a hard violation. */
        const EvaluatedCandidate* best_ok = nullptr;
        const EvaluatedCandidate* best_bad = nullptr;
        std::size_t best_ok_idx = 0;
        for (std::size_t i = 0; i < evaluated.size(); ++i) {
            const EvaluatedCandidate& ev = evaluated[i];
            if (ev.hard_zero) {
                if (!best_ok ||
                    std::tie(ev.scalar, ev.candidate.id) <
                        std::tie(best_ok->scalar, best_ok->candidate.id)) {
                    best_ok = &ev;
                    best_ok_idx = i;
                }
            } else if (!best_bad) {
                best_bad = &ev;
            } else {
                const auto bad_key = std::tie(ev.scalar, ev.candidate.id);
                const auto cur_key = std::tie(best_bad->scalar, best_bad->candidate.id);
                if (bad_key < cur_key) best_bad = &ev;
            }
        }
        if (best_ok) {
            /* evaluated[] and receipt.candidates[] are parallel by attempt. */
            receipt.candidates[best_ok_idx].accepted = true;
            receipt.accepted = best_ok->candidate;
            return finish(kVerdictAccepted);
        }
        if (round == config.max_repair_rounds) break;
        if (!best_bad) break; /* no candidates at all (budget was zero-width) */
        feedback = failing_hard_terms(*best_bad);
        if (feedback.empty()) break;
    }
    (void)exhausted;
    return finish(kVerdictExhausted);
}

EnergyReceipt run_greedy_single_pass(const EnergyVerifierConfig& config,
                                     const Proposer& proposer) {
    EnergyVerifierConfig cfg = config;
    cfg.k_candidates = 1;
    cfg.max_repair_rounds = 0;
    cfg.repair_width = 1;
    cfg.verifier_enabled = false;
    EnergyReceipt r = run_energy_verifier(cfg, proposer, Checker{});
    /* The cut-wire verdict is accurate for the mechanism; relabel the
     * baseline arm honestly so fixture tables never confuse the two. */
    if (r.accepted_ok()) {
        r.verdict = "ACCEPTED:greedy-single-pass";
        r.nodata.clear();
        seal_receipt(r);
    }
    return r;
}

Checker make_text_checker(TextVerifierSpec spec) {
    return [spec](const Candidate& cand) {
        std::vector<EnergyTerm> terms;
        auto term = [&](const char* id, EnergyKind kind, double v,
                        std::string ce) {
            EnergyTerm t;
            t.id = id;
            t.kind = kind;
            t.value = v;
            t.weight = 1.0; /* restamped from harness weights at evaluation */
            t.hard = true;
            t.provenance = TermProvenance::Deterministic;
            t.counterexample = std::move(ce);
            terms.push_back(std::move(t));
        };
        std::vector<std::string> missing;
        for (const auto& tok : spec.required_tokens) {
            if (cand.text.find(tok) == std::string::npos) missing.push_back(tok);
        }
        term("clause.required", EnergyKind::ClauseViolation,
             static_cast<double>(missing.size()),
             missing.empty() ? std::string{} : "missing:" + join_tokens(missing));
        std::vector<std::string> present;
        for (const auto& tok : spec.forbidden_tokens) {
            if (cand.text.find(tok) != std::string::npos) present.push_back(tok);
        }
        term("clause.forbidden", EnergyKind::ClauseViolation,
             static_cast<double>(present.size()),
             present.empty() ? std::string{} : "forbidden:" + join_tokens(present));
        std::vector<std::string> contra;
        for (const auto& [a, b] : spec.contradiction_pairs) {
            if (cand.text.find(a) != std::string::npos &&
                cand.text.find(b) != std::string::npos) {
                contra.push_back(a + "&" + b);
            }
        }
        term("kg.contradiction", EnergyKind::KgContradiction,
             static_cast<double>(contra.size()),
             contra.empty() ? std::string{} : "contradiction:" + join_tokens(contra));
        if (spec.check_balanced_brackets) {
            int braces = 0, parens = 0, brackets = 0;
            bool negative = false;
            for (char ch : cand.text) {
                switch (ch) {
                    case '{': ++braces; break;
                    case '}': if (--braces < 0) negative = true; break;
                    case '(': ++parens; break;
                    case ')': if (--parens < 0) negative = true; break;
                    case '[': ++brackets; break;
                    case ']': if (--brackets < 0) negative = true; break;
                    default: break;
                }
            }
            const double bad = (negative || braces != 0 || parens != 0 || brackets != 0) ? 1.0 : 0.0;
            term("compile.syntax", EnergyKind::CompileError, bad,
                 bad ? "unbalanced-brackets" : std::string{});
        }
        if (spec.count_nodata_markers) {
            const std::size_t n = count_occurrences(cand.text, "NODATA:");
            term("nodata.count", EnergyKind::NoData, static_cast<double>(n),
                 n ? "nodata-markers-present" : std::string{});
        }
        if (spec.max_bytes > 0) {
            const double over = cand.text.size() > spec.max_bytes
                                   ? static_cast<double>(cand.text.size() - spec.max_bytes)
                                   : 0.0;
            term("budget.length", EnergyKind::BudgetOverrun, over,
                 over ? "bytes-over-budget" : std::string{});
        }
        return terms;
    };
}

std::string EnergyReceipt::canonical_payload() const {
    std::string out = "energy-verifier/v1\n";
    out += "seed=" + std::to_string(seed) + "\n";
    out += "weights=" + weights + "\n";
    out += "verdict=" + verdict + "\n";
    out += "rounds=" + std::to_string(rounds_used) + "\n";
    out += "model_calls=" + std::to_string(model_calls) + "\n";
    out += "accepted=";
    out += accepted ? accepted->id : "NODATA:none";
    out += "\n";
    for (const auto& rec : candidates) {
        out += "C|" + rec.id + "|round=" + std::to_string(rec.round) +
               "|attempt=" + std::to_string(rec.attempt_index) +
               "|seed=" + std::to_string(rec.derived_seed) + "|" + rec.text_sha256 +
               "|scalar=" + fmt_double(rec.scalar) +
               "|hard_zero=" + (rec.hard_zero ? "1" : "0") +
               "|accepted=" + (rec.accepted ? "1" : "0") + "\n";
        for (const auto& t : rec.terms) {
            out += "T|" + t.id + "|" + energy_kind_name(t.kind) +
                   "|value=" + fmt_double(t.value) +
                   "|weight=" + fmt_double(t.weight) +
                   "|hard=" + (t.effective_hard() ? "1" : "0") +
                   "|demoted=" + (t.demoted_from_hard ? "1" : "0") +
                   "|" + std::string(t.provenance == TermProvenance::Model
                                          ? "MODEL"
                                          : "DETERMINISTIC") +
                   "|" + t.counterexample + "\n";
        }
    }
    return out;
}

std::string EnergyReceipt::energy_table() const {
    std::string out;
    char buf[256];
    for (const auto& rec : candidates) {
        std::snprintf(buf, sizeof(buf),
                      "round=%d attempt=%zu id=%s scalar=%.17g hard_zero=%s accepted=%s terms:",
                      rec.round, rec.attempt_index, rec.id.c_str(), rec.scalar,
                      rec.hard_zero ? "yes" : "no", rec.accepted ? "yes" : "no");
        out += buf;
        for (const auto& t : rec.terms) {
            out += " ";
            out += t.id;
            out += "=";
            out += fmt_double(t.value);
            if (t.effective_hard() && t.is_violated()) out += "(HARD)";
        }
        out += "\n";
    }
    out += "verdict=" + verdict + " rounds=" + std::to_string(rounds_used) +
           " model_calls=" + std::to_string(model_calls) +
           " sha256=" + sha256 + "\n";
    return out;
}

std::string FixtureMeasurement::describe() const {
    auto pct = [](std::size_t passed, std::size_t total) {
        return total ? fmt_double(100.0 * static_cast<double>(passed) /
                                  static_cast<double>(total))
                     : std::string{"NODATA:no-tasks"};
    };
    return "tasks=" + std::to_string(tasks) +
           " greedy_pass=" + std::to_string(greedy_passed) + "(" + pct(greedy_passed, tasks) + "%)" +
           " energy_pass=" + std::to_string(energy_passed) + "(" + pct(energy_passed, tasks) + "%)" +
           " blind_pass=" + std::to_string(blind_passed) + "(" + pct(blind_passed, tasks) + "%)" +
           " greedy_calls=" + std::to_string(greedy_calls) +
           " energy_calls=" + std::to_string(energy_calls) +
           " blind_calls=" + std::to_string(blind_calls);
}

namespace {

/* Deterministic mock producer for the fixture: each attempt independently
 * satisfies the task's required token with probability ~0.35 (splitmix over
 * seed/task/attempt); a repair attempt that receives a clause.required
 * counterexample fixes the missing token.  No RNG state is shared between
 * calls, so every arm sees the identical proposal stream. */
Candidate fixture_proposal(std::uint64_t seed, std::size_t task,
                           std::size_t attempt, bool& blind_ok) {
    const std::uint64_t h = mix_seed(seed, task + 1, attempt + 1);
    const bool good = (h % 100) < 35;
    blind_ok = good;
    Candidate c;
    c.id = "task" + std::to_string(task) + "-att" + std::to_string(attempt);
    c.text = good ? ("answer OK" + std::to_string(task) + " {done}")
                  : ("answer {done}");
    return c;
}

} // namespace

FixtureMeasurement measure_fixture(std::size_t tasks, std::uint64_t seed,
                                   const EnergyVerifierConfig& config) {
    FixtureMeasurement m;
    m.tasks = tasks;
    const std::size_t cap = config.max_model_calls == 0
                                ? config.k_candidates +
                                      static_cast<std::size_t>(config.max_repair_rounds) *
                                          config.repair_width
                                : static_cast<std::size_t>(config.max_model_calls);
    for (std::size_t t = 0; t < tasks; ++t) {
        TextVerifierSpec spec;
        spec.required_tokens = {"OK" + std::to_string(t)};
        Checker checker = make_text_checker(spec);
        auto proposer = [seed, t](std::size_t attempt, std::uint64_t,
                                  const std::vector<EnergyTerm>& ce, int) {
            for (const auto& term : ce) {
                if (term.id == "clause.required") {
                    /* Repair is not an oracle: it fixes the named missing
                     * token with probability ~0.6, else still misses it. */
                    const bool fixed =
                        (mix_seed(seed ^ 0x726570616972ULL, t + 1, attempt + 777) % 100) < 60;
                    Candidate c;
                    c.id = "task" + std::to_string(t) + "-repair" + std::to_string(attempt);
                    c.text = fixed ? ("answer OK" + std::to_string(t) + " {done}")
                                   : "answer {done}";
                    return c;
                }
            }
            bool ok = false;
            return fixture_proposal(seed, t, attempt, ok);
        };
        /* Greedy: first proposal, judged honestly by the same checker. */
        {
            bool ok = false;
            Candidate c = fixture_proposal(seed, t, 0, ok);
            EvaluatedCandidate ev = evaluate_candidate(c, checker, config.weights);
            m.greedy_calls += 1;
            if (ev.hard_zero) ++m.greedy_passed;
        }
        /* Blind best-of-cap: cap samples, take the last one unchecked. */
        {
            Candidate last;
            for (std::size_t i = 0; i < cap; ++i) {
                bool ok = false;
                last = fixture_proposal(seed, t, i, ok);
                ++m.blind_calls;
            }
            EvaluatedCandidate ev = evaluate_candidate(last, checker, config.weights);
            if (ev.hard_zero) ++m.blind_passed;
        }
        /* Energy loop at the same per-task call cap. */
        {
            EnergyVerifierConfig cfg = config;
            cfg.max_model_calls = cap;
            EnergyReceipt r = run_energy_verifier(cfg, proposer, checker);
            m.energy_calls += r.model_calls;
            if (r.accepted_ok()) ++m.energy_passed;
        }
    }
    return m;
}

} // namespace cyber::energy
