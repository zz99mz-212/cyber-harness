/*
 * W14 - autonomous spec-to-formal-proof synthesis (Plan 31 §7.1, REQ-31-43,
 * CW_31_47). See include/cyber/spec_proof.hpp for the contract.
 *
 * Discharge is counterexample-first: the negation of the conjecture is handed
 * to z3 before any proof is attempted. A model refutes; `unknown` is a typed
 * NODATA:solver-timeout; only `unsat` opens the proof path (e-graph
 * saturation for EquationalEGraph, base+step for induction). The deciding
 * queries are then re-run with a distinct random seed and the certificate is
 * only issued when the second run agrees.
 */

#include "cyber/spec_proof.hpp"

#include "cyber/core.hpp"
#include "cyber/egraph.hpp"

#if __has_include(<z3++.h>)
#include <z3++.h>
#define CYBER_SPEC_PROOF_Z3 1
#else
#define CYBER_SPEC_PROOF_Z3 0
#endif

#include <algorithm>
#include <cctype>
#include <charconv>
#include <fstream>
#include <iterator>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::formal {

namespace {

using cyber::cognitive::EClassId;
using cyber::cognitive::EGraphArena;
using cyber::cognitive::EOp;
using cyber::cognitive::RewriteRule;

std::string trim(std::string_view text) {
    std::size_t begin = 0;
    std::size_t end = text.size();
    while (begin < end && std::isspace(static_cast<unsigned char>(text[begin]))) ++begin;
    while (end > begin && std::isspace(static_cast<unsigned char>(text[end - 1]))) --end;
    return std::string(text.substr(begin, end - begin));
}

bool unsigned_from_text(std::string_view text, std::uint32_t& out) {
    const auto [ptr, ec] = std::from_chars(text.data(), text.data() + text.size(), out);
    return ec == std::errc() && ptr == text.data() + text.size();
}

std::string digest(std::string_view text) { return cyber::core::sha256_hex(text); }

/* Length-prefixed field so the receipt material is unambiguous. */
void field(std::string& out, std::string_view tag, std::string_view value) {
    out += tag;
    out += '=';
    out += std::to_string(value.size());
    out += ':';
    out += value;
    out += ';';
}

std::string receipt_material(const FormalObligation& obl, const ProofCertificate& cert) {
    std::string material = "cyber.spec_proof.receipt.v1;";
    field(material, "obligation", obl.obligation_id);
    field(material, "req", obl.req_id);
    field(material, "uid", obl.target_symbol_uid);
    field(material, "kind", to_string(obl.kind));
    field(material, "bmc_bound", std::to_string(obl.bmc_bound));
    field(material, "premise_digest", cert.premise_digest_sha256);
    field(material, "solver_trace", cert.solver_trace_sha256);
    field(material, "verdict", cert.verdict);
    field(material, "witness", cert.witness_model);
    field(material, "rechecked", cert.rechecked_independently ? "1" : "0");
    return material;
}

/* A claim is bounded when the obligation itself fixes a finite domain:
 * an ABI layout is a finite record, a BMC run is bounded by bmc_bound.
 * Everything else (equational, induction, loop invariant) is unbounded and
 * must carry explicit premises. */
bool claim_is_bounded(const FormalObligation& obl) {
    if (obl.kind == ProofKind::AbiLayout) return true;
    if (obl.kind == ProofKind::BoundedModelCheck && obl.bmc_bound > 0) return true;
    return false;
}

#if CYBER_SPEC_PROOF_Z3

/* ------------------------------------------------------------------ z3 --- */

enum class Z3Verdict { Unsat, Sat, Unknown, Error };

struct Z3Answer {
    Z3Verdict   verdict = Z3Verdict::Error;
    std::string model;
    std::string detail;
};

const char* z3_verdict_name(Z3Verdict verdict) {
    switch (verdict) {
        case Z3Verdict::Unsat: return "unsat";
        case Z3Verdict::Sat: return "sat";
        case Z3Verdict::Unknown: return "unknown";
        case Z3Verdict::Error: return "error";
    }
    return "error";
}

/* Fresh context per query: symbols never leak between obligations, and the
 * random seed is a real solver parameter (not a comment). */
Z3Answer run_z3(const std::string& script, std::uint32_t timeout_ms, std::uint64_t seed) {
    Z3Answer answer;
    try {
        z3::context ctx;
        z3::solver solver(ctx);
        z3::params params(ctx);
        if (timeout_ms > 0) params.set("timeout", timeout_ms);
        params.set("random-seed", static_cast<unsigned>(seed & 0xFFFFFFFFu));
        solver.set(params);
        solver.from_string(script.c_str());
        const z3::check_result result = solver.check();
        if (result == z3::unsat) {
            answer.verdict = Z3Verdict::Unsat;
            return answer;
        }
        if (result == z3::unknown) {
            answer.verdict = Z3Verdict::Unknown;
            answer.detail = solver.reason_unknown();
            return answer;
        }
        answer.verdict = Z3Verdict::Sat;
        std::ostringstream model;
        model << solver.get_model();
        answer.model = model.str();
        return answer;
    } catch (const z3::exception& e) {
        answer.verdict = Z3Verdict::Error;
        answer.detail = e.msg();
        return answer;
    }
}

/* Reads the numeral assigned to `name` in a printed z3 model. Handles the
 * `(- 5)` shape z3 uses for negative numerals. */
std::string model_value(const std::string& model, std::string_view name) {
    const std::string needle = "define-fun " + std::string(name) + " () Int";
    std::size_t at = model.find(needle);
    if (at == std::string::npos) return {};
    at += needle.size();
    while (at < model.size() && std::isspace(static_cast<unsigned char>(model[at]))) ++at;
    if (at >= model.size()) return {};
    if (model[at] == '(') {
        const std::size_t close = model.find(')', at);
        if (close == std::string::npos) return {};
        std::string inner = trim(std::string_view(model).substr(at + 1, close - at - 1));
        if (!inner.empty() && inner[0] == '-') {
            const std::size_t space = inner.find(' ');
            if (space != std::string::npos) inner = "-" + trim(std::string_view(inner).substr(space + 1));
        }
        return inner;
    }
    std::size_t end = at;
    while (end < model.size() && !std::isspace(static_cast<unsigned char>(model[end])) &&
           model[end] != ')') {
        ++end;
    }
    return model.substr(at, end - at);
}

struct WitnessSummary {
    std::string value; /* what goes after "witness=" */
    std::string model; /* compact named assignments, may be empty */
};

WitnessSummary summarize_model(const std::string& raw, const std::vector<std::string>& names) {
    WitnessSummary summary;
    std::string joined;
    std::string first;
    int count = 0;
    for (const std::string& name : names) {
        const std::string value = model_value(raw, name);
        if (value.empty()) continue;
        if (first.empty()) first = value;
        if (!joined.empty()) joined += ',';
        joined += name + "=" + value;
        ++count;
    }
    if (count == 1) {
        summary.value = first;
    } else if (count > 1) {
        summary.value = joined;
    } else {
        std::string compact;
        for (const char c : raw) {
            compact += (c == '\n' || c == '\r' || c == '\t') ? ' ' : c;
        }
        compact = trim(compact);
        summary.value = compact.empty() ? "model" : compact;
    }
    summary.model = joined;
    return summary;
}

std::vector<std::string> declared_int_consts(std::string_view smt2) {
    std::vector<std::string> names;
    const std::string text(smt2);
    const auto scan = [&](std::string_view marker, bool function_form) {
        std::size_t at = 0;
        while ((at = text.find(marker, at)) != std::string::npos) {
            std::size_t begin = at + marker.size();
            std::size_t end = begin;
            while (end < text.size() && !std::isspace(static_cast<unsigned char>(text[end])) &&
                   text[end] != '(' && text[end] != ')') {
                ++end;
            }
            const std::string name = text.substr(begin, end - begin);
            std::size_t sort_at = end;
            while (sort_at < text.size() &&
                   std::isspace(static_cast<unsigned char>(text[sort_at]))) {
                ++sort_at;
            }
            std::string sort;
            if (!function_form) {
                std::size_t sort_end = sort_at;
                while (sort_end < text.size() &&
                       !std::isspace(static_cast<unsigned char>(text[sort_end])) &&
                       text[sort_end] != ')') {
                    ++sort_end;
                }
                sort = text.substr(sort_at, sort_end - sort_at);
            } else if (text.compare(sort_at, 2, "()") == 0) {
                std::size_t sort_end = sort_at + 2;
                while (sort_end < text.size() &&
                       std::isspace(static_cast<unsigned char>(text[sort_end]))) {
                    ++sort_end;
                }
                std::size_t token_end = sort_end;
                while (token_end < text.size() &&
                       !std::isspace(static_cast<unsigned char>(text[token_end])) &&
                       text[token_end] != ')') {
                    ++token_end;
                }
                sort = text.substr(sort_end, token_end - sort_end);
            }
            if (sort == "Int" && !name.empty() &&
                std::find(names.begin(), names.end(), name) == names.end()) {
                names.push_back(name);
            }
            at = end;
        }
    };
    scan("(declare-const ", false);
    scan("(declare-fun ", true);
    return names;
}

bool premises_declare(std::string_view premises, std::string_view name) {
    const std::string n(name);
    return premises.find("(declare-const " + n + " Int)") != std::string_view::npos ||
           premises.find("(declare-fun " + n + " () Int)") != std::string_view::npos;
}

std::string with_int_const(std::string premises, std::string_view name) {
    if (premises_declare(premises, name)) return premises;
    if (!premises.empty()) premises += '\n';
    premises += "(declare-const " + std::string(name) + " Int)";
    return premises;
}

/* --------------------------------------------------------- e-graph hook -- */

std::uint64_t fnv1a(std::string_view text) {
    std::uint64_t hash = 1469598103934665603ULL;
    for (const unsigned char c : text) {
        hash ^= c;
        hash *= 1099511628211ULL;
    }
    return hash;
}

/* Parses the small SMT-LIB arithmetic term grammar (+ * numerals symbols)
 * into EGraphArena nodes. Anything outside that grammar is refused (nullopt),
 * never guessed. */
class TermParser {
public:
    TermParser(std::string_view text, EGraphArena& arena) : text_(text), arena_(arena) {}

    bool eat(char c) {
        skip();
        if (peek() != c) return false;
        ++pos_;
        return true;
    }

    std::string atom() {
        skip();
        const std::size_t begin = pos_;
        while (pos_ < text_.size() && !std::isspace(static_cast<unsigned char>(text_[pos_])) &&
               text_[pos_] != '(' && text_[pos_] != ')') {
            ++pos_;
        }
        return std::string(text_.substr(begin, pos_ - begin));
    }

    std::optional<EClassId> term() {
        skip();
        if (pos_ >= text_.size()) return std::nullopt;
        if (text_[pos_] == '(') {
            ++pos_;
            const std::string op = atom();
            std::vector<EClassId> kids;
            for (;;) {
                skip();
                if (pos_ < text_.size() && text_[pos_] == ')') {
                    ++pos_;
                    break;
                }
                const auto kid = term();
                if (!kid) return std::nullopt;
                kids.push_back(*kid);
            }
            const std::span<const EClassId> span(kids.data(), kids.size());
            if (op == "+") return arena_.add_op(EOp::Add, span);
            if (op == "*") return arena_.add_op(EOp::Mul, span);
            return std::nullopt;
        }
        const std::string token = atom();
        if (token.empty()) return std::nullopt;
        std::size_t start = (token[0] == '-') ? 1 : 0;
        bool numeric = start < token.size();
        for (std::size_t i = start; i < token.size() && numeric; ++i) {
            numeric = std::isdigit(static_cast<unsigned char>(token[i])) != 0;
        }
        if (numeric) {
            std::int64_t value = 0;
            const auto [ptr, ec] =
                std::from_chars(token.data(), token.data() + token.size(), value);
            if (ec != std::errc() || ptr != token.data() + token.size()) return std::nullopt;
            return arena_.add_const(value);
        }
        const EClassId leaf =
            arena_.add_const(static_cast<std::int64_t>(fnv1a(token) & 0x7FFFFFFFFFFFFFFFULL));
        const EClassId one[1] = {leaf};
        return arena_.add_op(EOp::Sym, std::span<const EClassId>(one, 1));
    }

    bool at_end() {
        skip();
        return pos_ == text_.size();
    }

private:
    char peek() const { return pos_ < text_.size() ? text_[pos_] : '\0'; }
    void skip() {
        while (pos_ < text_.size() && std::isspace(static_cast<unsigned char>(text_[pos_]))) ++pos_;
    }

    std::string_view text_;
    std::size_t      pos_ = 0;
    EGraphArena&     arena_;
};

std::optional<std::pair<EClassId, EClassId>> parse_equality(std::string_view text,
                                                           EGraphArena& arena) {
    TermParser parser(text, arena);
    if (!parser.eat('(')) return std::nullopt;
    if (parser.atom() != "=") return std::nullopt;
    const auto lhs = parser.term();
    const auto rhs = parser.term();
    if (!lhs || !rhs || !parser.eat(')') || !parser.at_end()) return std::nullopt;
    return std::pair<EClassId, EClassId>{*lhs, *rhs};
}

/* The classical ring laws; each is Z3-guarded inside saturate_and_prove, so an
 * unsound rule can never be applied. */
const RewriteRule kEquationalRules[] = {
    {"add-comm", "Add(x, y)", "Add(y, x)", true},
    {"mul-comm", "Mul(x, y)", "Mul(y, x)", true},
    {"add-assoc", "Add(Add(x, y), z)", "Add(x, Add(y, z))", true},
    {"mul-assoc", "Mul(Mul(x, y), z)", "Mul(x, Mul(y, z))", true},
    {"distribute", "Mul(Add(x, y), z)", "Add(Mul(x, z), Mul(y, z))", true},
};

#endif // CYBER_SPEC_PROOF_Z3

} // namespace

/* ==================================================================== */
/* Vocabulary                                                           */
/* ==================================================================== */

const char* to_string(ProofKind kind) noexcept {
    switch (kind) {
        case ProofKind::EquationalEGraph: return "EquationalEGraph";
        case ProofKind::BoundedModelCheck: return "BoundedModelCheck";
        case ProofKind::StructuralInduction: return "StructuralInduction";
        case ProofKind::LoopInvariant: return "LoopInvariant";
        case ProofKind::AbiLayout: return "AbiLayout";
    }
    return "EquationalEGraph";
}

ProofKind proof_kind_from_string(std::string_view name) noexcept {
    std::string lower;
    lower.reserve(name.size());
    for (const char c : name) lower += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (lower == "equationalegraph" || lower == "equational" || lower == "egraph") {
        return ProofKind::EquationalEGraph;
    }
    if (lower == "boundedmodelcheck" || lower == "bmc" || lower == "bounded") {
        return ProofKind::BoundedModelCheck;
    }
    if (lower == "structuralinduction" || lower == "induction") {
        return ProofKind::StructuralInduction;
    }
    if (lower == "loopinvariant" || lower == "loop-invariant" || lower == "invariant") {
        return ProofKind::LoopInvariant;
    }
    if (lower == "abilayout" || lower == "abi-layout" || lower == "abi") {
        return ProofKind::AbiLayout;
    }
    return ProofKind::EquationalEGraph;
}

/* ==================================================================== */
/* Header extraction                                                    */
/* ==================================================================== */

std::vector<FormalObligation> SpecToProofEngine::extract_from_header(
    const std::filesystem::path& hdr, const std::string& req_id) {
    std::vector<FormalObligation> obligations;
    std::ifstream in(hdr, std::ios::binary);
    if (!in) return obligations;

    FormalObligation current;
    bool             active = false;
    const auto       flush = [&]() {
        if (active) obligations.push_back(current);
        active = false;
    };

    std::string line;
    while (std::getline(in, line)) {
        const std::string text = trim(line);
        constexpr std::string_view kAnnotation = "// @proof-obligation";
        constexpr std::string_view kPremise = "// premise:";
        constexpr std::string_view kConjecture = "// conjecture:";
        if (text.rfind(kAnnotation, 0) == 0) {
            flush();
            current = FormalObligation{};
            current.req_id = req_id;
            active = true;
            std::istringstream tokens(text.substr(kAnnotation.size()));
            std::string token;
            while (tokens >> token) {
                const std::size_t eq = token.find('=');
                if (eq == std::string::npos) continue;
                const std::string key = token.substr(0, eq);
                const std::string value = token.substr(eq + 1);
                if (key == "id") {
                    current.obligation_id = value;
                } else if (key == "req") {
                    if (req_id.empty()) current.req_id = value;
                } else if (key == "uid") {
                    current.target_symbol_uid = value;
                } else if (key == "kind") {
                    current.kind = proof_kind_from_string(value);
                } else if (key == "bmc") {
                    unsigned_from_text(value, current.bmc_bound);
                } else if (key == "timeout") {
                    unsigned_from_text(value, current.z3_timeout_ms);
                }
            }
        } else if (active && text.rfind(kPremise, 0) == 0) {
            if (!current.smt2_premises.empty()) current.smt2_premises += '\n';
            current.smt2_premises += trim(std::string_view(text).substr(kPremise.size()));
        } else if (active && text.rfind(kConjecture, 0) == 0) {
            current.smt2_conjecture = trim(std::string_view(text).substr(kConjecture.size()));
        } else if (active && !text.empty() && text.rfind("//", 0) != 0) {
            /* A real code line closes the annotation block. */
            flush();
        }
    }
    flush();
    return obligations;
}

/* ==================================================================== */
/* Discharge                                                            */
/* ==================================================================== */

bool SpecToProofEngine::z3_compiled_in() noexcept {
#if CYBER_SPEC_PROOF_Z3
    return true;
#else
    return false;
#endif
}

ProofCertificate SpecToProofEngine::discharge(const FormalObligation& obl,
                                              EGraphArena& arena) {
    return discharge(obl, arena, SpecToProofOptions{});
}

ProofCertificate SpecToProofEngine::discharge(const FormalObligation& obl,
                                              EGraphArena& arena,
                                              const SpecToProofOptions& options) {
    ProofCertificate cert;
    cert.obligation_id = obl.obligation_id;
    cert.premise_digest_sha256 = digest(obl.smt2_premises);
    std::string trace;

    const auto finish = [&]() -> ProofCertificate {
        cert.solver_trace_sha256 = digest(trace);
        cert.receipt_sha256 = digest(receipt_material(obl, cert));
        return cert;
    };
    const auto nodata = [&](std::string_view reason) -> ProofCertificate {
        cert.verdict = "NODATA:" + std::string(reason);
        cert.rechecked_independently = false;
        return finish();
    };

    if (obl.smt2_conjecture.empty()) return nodata("invalid-obligation");
    if (obl.smt2_premises.empty() && !claim_is_bounded(obl)) return nodata("unbounded-premise");

#if !CYBER_SPEC_PROOF_Z3
    (void)arena;
    (void)options;
    return nodata("z3-unavailable");
#else
    if (options.force_solver_unavailable) return nodata("z3-unavailable");

    const std::uint32_t timeout = obl.z3_timeout_ms;

    const auto record = [&trace](const char* label, const std::string& script,
                                 const Z3Answer& answer) {
        trace += ";; ";
        trace += label;
        trace += '\n';
        trace += script;
        if (!script.empty() && script.back() != '\n') trace += '\n';
        trace += ";; => ";
        trace += z3_verdict_name(answer.verdict);
        if (!answer.detail.empty()) {
            trace += " (";
            trace += answer.detail;
            trace += ')';
        }
        trace += '\n';
    };
    const auto script = [](const std::string& premises, const std::string& body) {
        return "(set-logic ALL)\n" + premises + "\n" + body + "\n(check-sat)\n";
    };

    const bool inductive_kind = obl.kind == ProofKind::StructuralInduction ||
                                obl.kind == ProofKind::LoopInvariant;

    /* ---- 1. counterexample search (always first) ---- */
    std::string ce_premises = obl.smt2_premises;
    if (inductive_kind) {
        ce_premises = with_int_const(ce_premises, "n");
        ce_premises += "\n(assert (>= n 0))";
    }
    const std::string ce_script =
        script(ce_premises, "(assert (not " + obl.smt2_conjecture + "))");
    const Z3Answer ce = run_z3(ce_script, timeout, options.primary_seed);
    record("counterexample-search", ce_script, ce);

    if (ce.verdict == Z3Verdict::Sat) {
        const WitnessSummary witness = summarize_model(ce.model, declared_int_consts(ce_premises));
        cert.witness_model = witness.model.empty() ? witness.value : witness.model;
        cert.verdict = "REFUTED:witness=" + witness.value;
        const Z3Answer again = run_z3(ce_script, timeout, options.recheck_seed);
        record("counterexample-recheck", ce_script, again);
        cert.rechecked_independently = again.verdict == Z3Verdict::Sat;
        if (!cert.rechecked_independently) return nodata("recheck-disagreement");
        return finish();
    }
    if (ce.verdict == Z3Verdict::Error) return nodata("solver-error");
    /* `unknown` is inconclusive: the counterexample search can only ever
     * refute, so the restricted proof path below still gets to decide. It is
     * reported as NODATA:solver-timeout only if nothing else decides. */
    const bool counterexample_inconclusive = ce.verdict == Z3Verdict::Unknown;

    /* ---- 2. restricted proof attempt ---- */
    bool proved = false;

    if (inductive_kind) {
        const std::string predicate =
            "(define-fun P ((n Int)) Bool " + obl.smt2_conjecture + ")";
        const std::string base_script =
            script(obl.smt2_premises, predicate + "\n(assert (not (P 0)))");
        const Z3Answer base = run_z3(base_script, timeout, options.primary_seed);
        record("induction-base", base_script, base);
        if (base.verdict == Z3Verdict::Sat) {
            cert.verdict = "REFUTED:witness=0";
            cert.witness_model = "n=0";
            return finish();
        }
        if (base.verdict != Z3Verdict::Unsat) {
            return base.verdict == Z3Verdict::Unknown ? nodata("solver-timeout")
                                                      : nodata("solver-error");
        }

        constexpr std::string_view kInductionVar = "__cyber_k";
        const std::string k(kInductionVar);
        const std::string step_script =
            script(obl.smt2_premises, predicate + "\n(declare-const " + k +
                                          " Int)\n(assert (>= " + k + " 0))\n(assert (P " + k +
                                          "))\n(assert (not (P (+ " + k + " 1))))");
        const Z3Answer step = run_z3(step_script, timeout, options.primary_seed);
        record("induction-step", step_script, step);
        if (step.verdict == Z3Verdict::Sat) {
            const std::string k_value = model_value(step.model, k);
            std::uint64_t k_num = 0;
            bool k_ok = false;
            if (!k_value.empty()) {
                const auto [ptr, ec] = std::from_chars(k_value.data(),
                                                      k_value.data() + k_value.size(), k_num);
                k_ok = ec == std::errc() && ptr == k_value.data() + k_value.size();
            }
            const std::string witness = k_ok ? std::to_string(k_num + 1) : "k+1";
            cert.witness_model = k_value.empty() ? "k=?" : "k=" + k_value;
            if (k_ok) {
                /* A step witness is only a counterexample to the *claim* if it
                 * lies in the premise domain; otherwise it is a typed refusal,
                 * not a refutation. */
                const std::string domain_script =
                    script(with_int_const(obl.smt2_premises, "n"),
                           "(assert (= n " + witness + "))\n(assert (not " +
                               obl.smt2_conjecture + "))");
                const Z3Answer domain = run_z3(domain_script, timeout, options.primary_seed);
                record("induction-witness-domain", domain_script, domain);
                if (domain.verdict != Z3Verdict::Sat) {
                    return nodata("induction-witness-outside-premises");
                }
            }
            cert.verdict = "REFUTED:witness=" + witness;
            return finish();
        }
        if (step.verdict != Z3Verdict::Unsat) {
            return step.verdict == Z3Verdict::Unknown ? nodata("solver-timeout")
                                                      : nodata("solver-error");
        }
        proved = true;

        const Z3Answer base_again = run_z3(base_script, timeout, options.recheck_seed);
        record("induction-base-recheck", base_script, base_again);
        const Z3Answer step_again = run_z3(step_script, timeout, options.recheck_seed);
        record("induction-step-recheck", step_script, step_again);
        cert.rechecked_independently =
            base_again.verdict == Z3Verdict::Unsat && step_again.verdict == Z3Verdict::Unsat;
    } else if (obl.kind == ProofKind::EquationalEGraph) {
        const auto equality = parse_equality(obl.smt2_conjecture, arena);
        if (!equality) return nodata("egraph-unparsed");
        const auto saturation =
            arena.saturate_and_prove(equality->first, equality->second, kEquationalRules, 16);
        trace += ";; egraph-saturation\n;; => status=";
        trace += saturation.status;
        trace += " eclasses=";
        trace += std::to_string(saturation.eclasses);
        trace += " enodes=";
        trace += std::to_string(saturation.enodes);
        trace += '\n';
        if (saturation.status != "PROVED_RESTRICTED") {
            if (saturation.status.rfind("NODATA:z3-unknown", 0) == 0 ||
                saturation.status.rfind("NODATA:z3-timeout", 0) == 0) {
                return nodata("solver-timeout");
            }
            return nodata("egraph-incomplete");
        }
        proved = true;
        const Z3Answer again = run_z3(ce_script, timeout, options.recheck_seed);
        record("proof-recheck", ce_script, again);
        cert.rechecked_independently = again.verdict == Z3Verdict::Unsat;
    } else {
        /* BoundedModelCheck / AbiLayout: the premises fix a finite domain and
         * the counterexample search above was exhaustive over it. Without an
         * exhaustive answer the claim is not proved. */
        if (counterexample_inconclusive) return nodata("solver-timeout");
        proved = true;
        const Z3Answer again = run_z3(ce_script, timeout, options.recheck_seed);
        record("proof-recheck", ce_script, again);
        cert.rechecked_independently = again.verdict == Z3Verdict::Unsat;
    }

    if (!proved) return nodata(counterexample_inconclusive ? "solver-timeout" : "not-proved");
    if (!cert.rechecked_independently) return nodata("recheck-disagreement");
    cert.verdict = "PROVED_RESTRICTED";
    return finish();
#endif
}

} // namespace cyber::formal
