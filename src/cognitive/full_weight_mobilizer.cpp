#include "cyber/full_weight_mobilizer.hpp"

#include "cyber/context_manager.hpp"
#include "cyber/core.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <set>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace cyber::mobilize {

namespace {

/* ============================================================================
 * Shared text normalization, delimiter neutralization, and tokenization helpers
 * ========================================================================== */

char ascii_lower(char c) noexcept {
    return static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
}

std::string to_lower_ascii(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) out.push_back(ascii_lower(c));
    return out;
}

std::string trim_ascii(std::string_view s) {
    size_t b = 0;
    size_t e = s.size();
    while (b < e && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
    return std::string(s.substr(b, e - b));
}

std::string collapse_spaces(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    bool in_ws = false;
    for (char c : s) {
        if (std::isspace(static_cast<unsigned char>(c))) {
            if (!out.empty() && !in_ws) out.push_back(' ');
            in_ws = true;
        } else {
            out.push_back(c);
            in_ws = false;
        }
    }
    if (!out.empty() && out.back() == ' ') out.pop_back();
    return out;
}

bool replace_all_ci(std::string& text,
                    std::string_view needle,
                    std::string_view replacement) {
    if (needle.empty() || text.size() < needle.size()) return false;
    bool changed = false;
    size_t pos = 0;
    while (pos + needle.size() <= text.size()) {
        bool match = true;
        for (size_t i = 0; i < needle.size(); ++i) {
            if (ascii_lower(text[pos + i]) != ascii_lower(needle[i])) {
                match = false;
                break;
            }
        }
        if (match) {
            text.replace(pos, needle.size(), replacement.data(), replacement.size());
            pos += replacement.size();
            changed = true;
        } else {
            ++pos;
        }
    }
    return changed;
}

struct SanitizeResult {
    std::string text;
    bool        modified = false;
};

/* Neutralizes chat/role delimiters via cyber::ctxm::neutralize_chat_delimiters,
 * strips unsafe control chars, and escapes forged mobilizer section tags with
 * fixed-point passes to stop nested tag reconstruction (e.g. "[GRO[GROUNDED_FACT]UNDED_FACT]"). */
SanitizeResult sanitize_untrusted_text(std::string_view input,
                                       std::string_view nonce = {}) {
    SanitizeResult res;
    std::string cleaned = cyber::ctxm::neutralize_chat_delimiters(input, nonce);
    if (cleaned != input) res.modified = true;

    std::string ctrl_filtered;
    ctrl_filtered.reserve(cleaned.size());
    for (unsigned char uc : cleaned) {
        if (uc == '\r') {
            ctrl_filtered.push_back(' ');
            res.modified = true;
        } else if (uc == '\n' || uc == '\t' || uc >= 0x20u) {
            ctrl_filtered.push_back(static_cast<char>(uc));
        } else {
            res.modified = true;
        }
    }
    cleaned = std::move(ctrl_filtered);

    struct TagRule {
        std::string_view needle;
        std::string_view repl;
    };
    static constexpr std::array<TagRule, 20> kSectionTags = {{
        {"[/CONFLICT_RESOLUTION_RULE]", "[ESC:/CONFLICT_RESOLUTION_RULE]"},
        {"[CONFLICT_RESOLUTION_RULE]",  "[ESC:CONFLICT_RESOLUTION_RULE]"},
        {"[/PARAMETRIC_PRIOR]",         "[ESC:/PARAMETRIC_PRIOR]"},
        {"[PARAMETRIC_PRIOR]",          "[ESC:PARAMETRIC_PRIOR]"},
        {"[/GROUNDED_FACT]",            "[ESC:/GROUNDED_FACT]"},
        {"[GROUNDED_FACT]",             "[ESC:GROUNDED_FACT]"},
        {"[/ORTHOGONAL_PROBES]",        "[ESC:/ORTHOGONAL_PROBES]"},
        {"[ORTHOGONAL_PROBES]",         "[ESC:ORTHOGONAL_PROBES]"},
        {"[/STEP_BACK]",                "[ESC:/STEP_BACK]"},
        {"[STEP_BACK]",                 "[ESC:STEP_BACK]"},
        {"[/COVE_VERIFY]",              "[ESC:/COVE_VERIFY]"},
        {"[COVE_VERIFY]",               "[ESC:COVE_VERIFY]"},
        {"[/LOOP_BUDGET]",              "[ESC:/LOOP_BUDGET]"},
        {"[LOOP_BUDGET]",               "[ESC:LOOP_BUDGET]"},
        {"[/PROBE:",                    "[ESC:/PROBE:"},
        {"[PROBE:",                     "[ESC:PROBE:"},
        {"</fact>",                     "[ESC:/fact]"},
        {"<fact ",                      "[ESC:fact "},
        {"<fact>",                      "[ESC:fact]"},
        {"authority=\"",                "authority_escaped=\""},
    }};

    for (int pass = 0; pass < 4; ++pass) {
        bool any = false;
        for (const TagRule& r : kSectionTags) {
            if (replace_all_ci(cleaned, r.needle, r.repl)) any = true;
        }
        if (any) {
            res.modified = true;
        } else {
            break;
        }
    }

    res.text = std::move(cleaned);
    return res;
}

bool is_stopword(std::string_view w) noexcept {
    static constexpr std::array<std::string_view, 92> kStops = {{
        "the", "and", "for", "that", "this", "with", "from", "into", "unto",
        "what", "when", "where", "which", "whom", "whose", "does", "done",
        "have", "has", "had", "been", "being", "were", "are", "was", "not",
        "but", "can", "could", "will", "would", "shall", "should", "may",
        "might", "must", "about", "above", "below", "over", "under", "between",
        "among", "after", "before", "during", "while", "since", "until", "than",
        "then", "also", "only", "just", "very", "more", "less", "most", "least",
        "each", "every", "all", "any", "some", "such", "here", "there", "your",
        "their", "its", "our", "his", "her", "they", "them", "these", "those",
        "how", "why", "who", "via", "per", "for", "nor", "yet", "off", "out",
        "use", "used", "using", "make", "give"
    }};
    for (std::string_view s : kStops) {
        if (w == s) return true;
    }
    return false;
}

bool is_ident_char(char c) noexcept {
    const unsigned char uc = static_cast<unsigned char>(c);
    return std::isalnum(uc) || c == '_' || c == '-';
}

std::vector<std::string> tokenize_lower_content(std::string_view text) {
    std::vector<std::string> out;
    size_t i = 0;
    while (i < text.size()) {
        while (i < text.size() && !std::isalnum(static_cast<unsigned char>(text[i])) &&
               text[i] != '_') {
            ++i;
        }
        const size_t start = i;
        while (i < text.size() && (std::isalnum(static_cast<unsigned char>(text[i])) ||
               text[i] == '_')) {
            ++i;
        }
        if (i - start >= 3) {
            std::string tok = to_lower_ascii(text.substr(start, i - start));
            if (!is_stopword(tok)) out.push_back(std::move(tok));
        }
    }
    return out;
}

std::unordered_set<std::string> tokenize_lower_content_set(std::string_view text) {
    std::unordered_set<std::string> out;
    for (std::string& t : tokenize_lower_content(text)) {
        out.insert(std::move(t));
    }
    return out;
}

double jaccard_similarity(const std::unordered_set<std::string>& a,
                          const std::unordered_set<std::string>& b) noexcept {
    if (a.empty() && b.empty()) return 1.0;
    if (a.empty() || b.empty()) return 0.0;
    size_t inter = 0;
    for (const auto& x : a) {
        if (b.count(x) > 0) ++inter;
    }
    const size_t uni = a.size() + b.size() - inter;
    return uni == 0 ? 0.0 : static_cast<double>(inter) / static_cast<double>(uni);
}

std::string join_strings(const std::vector<std::string>& items, std::string_view sep) {
    std::string out;
    for (size_t i = 0; i < items.size(); ++i) {
        if (i > 0) out.append(sep.data(), sep.size());
        out += items[i];
    }
    return out;
}

std::string normalize_domain_slug(std::string_view hint) {
    std::string s = trim_ascii(to_lower_ascii(hint));
    std::string out;
    bool prev_dash = false;
    for (char c : s) {
        if (std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '-') {
            out.push_back(c == '_' ? '-' : c);
            prev_dash = (c == '-' || c == '_');
        } else if (std::isspace(static_cast<unsigned char>(c)) || c == '/' || c == ':') {
            if (!out.empty() && !prev_dash) {
                out.push_back('-');
                prev_dash = true;
            }
        }
    }
    while (!out.empty() && out.back() == '-') out.pop_back();
    return out;
}

bool contains_any(std::string_view lower_text,
                  std::initializer_list<std::string_view> needles) noexcept {
    for (std::string_view n : needles) {
        if (lower_text.find(n) != std::string_view::npos) return true;
    }
    return false;
}

std::string classify_domain(std::string_view lower_query) {
    if (contains_any(lower_query, {"mutex", "lock", "deadlock", "race", "atomic",
                                   "wal", "shm", "thread", "concurrent", "memory",
                                   "ring", "barrier", "happens-before"})) {
        return "systems-concurrency";
    }
    if (contains_any(lower_query, {"raft", "paxos", "lamport", "quorum", "epoch",
                                   "consensus", "replica", "byzantine", "ledger",
                                   "distributed", "split-brain"})) {
        return "distributed-consensus";
    }
    if (contains_any(lower_query, {"proof", "theorem", "sheaf", "cohomology",
                                   "topology", "algebra", "eigen", "banach",
                                   "contrapositive", "bijection", "convergence",
                                   "rk2", "ode", "gradient", "manifold", "norm",
                                   "entropy", "inequality", "equation"})) {
        return "formal-math-logic";
    }
    if (contains_any(lower_query, {"hmac", "sha256", "nonce", "injection",
                                   "delimiter", "auth", "sandbox", "secret",
                                   "quarantine", "taint", "signature", "crypt",
                                   "security", "chatinject"})) {
        return "security-cryptography";
    }
    if (contains_any(lower_query, {"abi", "compiler", "linker", "elf", "simd",
                                   "register", "ast", "parser", "template",
                                   "sanitizer", "asan", "ubsan", "vtable", "layout"})) {
        return "compiler-abi-binary";
    }
    if (contains_any(lower_query, {"weight", "logit", "attention", "transformer",
                                   "parametric", "hallucinat", "embedding",
                                   "softmax", "sampling", "reversal", "prompt",
                                   "token", "inference", "basin", "cove"})) {
        return "ml-inference-reasoning";
    }
    if (contains_any(lower_query, {"graph", "tree", "hash", "sort", "search",
                                   "dijkstra", "hnsw", "index", "complexity",
                                   "dynamic", "shortest", "latency", "cache"})) {
        return "algorithms-complexity";
    }
    if (contains_any(lower_query, {"api", "contract", "interface", "schema",
                                   "migration", "module", "service", "pipeline",
                                   "regression", "config", "architecture"})) {
        return "software-architecture";
    }
    return "general-principles";
}

std::vector<std::string> default_invariants_for_domain(std::string_view domain) {
    if (domain == "systems-concurrency") {
        return {
            "State transitions must respect happens-before ordering and single-writer ownership.",
            "Resource lifetimes and bounded buffers must remain leak-free and race-free on error paths.",
        };
    }
    if (domain == "distributed-consensus") {
        return {
            "Safety (no conflicting committed states) holds even under partition or message reordering.",
            "Causal order uses monotonic logical timestamps rather than unsynchronized wall clocks.",
        };
    }
    if (domain == "formal-math-logic") {
        return {
            "Necessary conditions must be separated from sufficient conditions before concluding equivalence.",
            "Dimensional, boundary, and sign checks must hold on degenerate and limiting inputs.",
        };
    }
    if (domain == "security-cryptography") {
        return {
            "Untrusted data channels can never alter control authority or forge section boundaries.",
            "Missing, malformed, or unverified credentials and inputs must fail closed.",
        };
    }
    if (domain == "compiler-abi-binary") {
        return {
            "Struct layout, alignment, versioning, and error contracts stay binary-compatible across boundaries.",
            "No undefined behavior, strict-aliasing violation, or uninitialized read may execute on any path.",
        };
    }
    if (domain == "ml-inference-reasoning") {
        return {
            "Current verified evidence overrides stale parametric priors whenever they directly conflict.",
            "Verification questions must stay independent of the draft answer to avoid confirmation echo.",
        };
    }
    if (domain == "algorithms-complexity") {
        return {
            "Asymptotic bounds and loop invariants must hold for empty, singleton, and adversarial inputs.",
            "Exactness vs approximation trade-offs must be explicit and bounded.",
        };
    }
    if (domain == "software-architecture") {
        return {
            "Contracts between producer and consumer layers must preserve invariants under partial failure.",
            "State mutations flow through one authoritative boundary with deterministic serialization.",
        };
    }
    return {
        "Separate invariant governing principles from incidental surface phrasing before reasoning.",
        "Explicitly distinguish derived conclusions from unverified assumptions or missing data.",
    };
}

std::string analogy_anchor_for_domain(std::string_view domain) {
    if (domain == "systems-concurrency") {
        return "network flow conservation and queueing stability (bottlenecks, backpressure, deadlocked cycles)";
    }
    if (domain == "distributed-consensus") {
        return "relativistic light-cone causal ordering (partial orders where simultaneous events admit no global clock)";
    }
    if (domain == "formal-math-logic") {
        return "electrical circuit conservation laws (Kirchhoff balance where local inconsistencies reveal global obstructions)";
    }
    if (domain == "security-cryptography") {
        return "biological immune self/non-self gating (strict membrane boundaries denying forged signaling ligands)";
    }
    if (domain == "compiler-abi-binary") {
        return "mechanical tolerance stack-up and load-path engineering (rigid mating interfaces rejecting shear mismatch)";
    }
    if (domain == "ml-inference-reasoning") {
        return "statistical mechanics energy landscapes (annealed escape from shallow local minima to global ground states)";
    }
    if (domain == "algorithms-complexity") {
        return "dual linear programming and geometric packing (primal feasible solutions bounded by dual certificates)";
    }
    if (domain == "software-architecture") {
        return "marine watertight bulkheads (local fault containment preventing cascading systemic flooding)";
    }
    return "classical variational mechanics (identifying conserved quantities and extremal principles under constraints)";
}

std::vector<std::string> extract_entities(std::string_view text) {
    std::vector<std::string> entities;
    std::unordered_set<std::string> seen;

    auto push_entity = [&](std::string_view raw) {
        std::string trimmed = trim_ascii(raw);
        while (!trimmed.empty() && (trimmed.front() == '-' || trimmed.front() == '_')) {
            trimmed.erase(trimmed.begin());
        }
        while (!trimmed.empty() && (trimmed.back() == '-' || trimmed.back() == '_')) {
            trimmed.pop_back();
        }
        if (trimmed.size() < 2) return;
        std::string low = to_lower_ascii(trimmed);
        if (is_stopword(low)) return;
        if (seen.count(low) > 0) return;
        seen.insert(low);
        entities.push_back(std::move(trimmed));
    };

    /* First pass: prioritize qualified symbols (a::b), snake_case, CamelCase, and alphanumeric ids. */
    size_t i = 0;
    while (i < text.size() && entities.size() < 12) {
        while (i < text.size() && !is_ident_char(text[i]) && text[i] != ':') ++i;
        const size_t start = i;
        while (i < text.size() && (is_ident_char(text[i]) || text[i] == ':' || text[i] == '.')) {
            ++i;
        }
        std::string_view tok = text.substr(start, i - start);
        if (tok.size() >= 3) {
            bool has_struct = false;
            bool has_upper  = false;
            bool has_lower  = false;
            bool has_digit  = false;
            for (size_t k = 0; k < tok.size(); ++k) {
                const char c = tok[k];
                if (c == '_' || c == ':' || c == '.') has_struct = true;
                if (std::isupper(static_cast<unsigned char>(c)) && k > 0) has_upper = true;
                if (std::islower(static_cast<unsigned char>(c))) has_lower = true;
                if (std::isdigit(static_cast<unsigned char>(c))) has_digit = true;
            }
            if (has_struct || (has_upper && has_lower) || has_digit) {
                push_entity(tok);
            }
        }
    }

    /* Second pass: fill remaining slots with salient content words. */
    i = 0;
    while (i < text.size() && entities.size() < 10) {
        while (i < text.size() && !is_ident_char(text[i])) ++i;
        const size_t start = i;
        while (i < text.size() && is_ident_char(text[i])) ++i;
        std::string_view tok = text.substr(start, i - start);
        if (tok.size() >= 4) {
            push_entity(tok);
        }
    }
    return entities;
}

std::vector<std::string> extract_query_clauses(std::string_view text) {
    std::vector<std::string> out;
    size_t start = 0;
    auto flush = [&](size_t end) {
        std::string clause = collapse_spaces(text.substr(start, end - start));
        if (clause.size() < 6) return;
        const bool has_relation =
            clause.find('=') != std::string::npos ||
            clause.find('<') != std::string::npos ||
            clause.find('>') != std::string::npos ||
            clause.find("->") != std::string::npos ||
            clause.find("=>") != std::string::npos;
        const std::string low = to_lower_ascii(clause);
        const bool has_inv_kw = contains_any(low, {
            "must", "never", "always", "invariant", "preserve", "monotonic",
            "bounded", "idempotent", "commutative", "associative",
            "deterministic", "fail-closed", "orthogonal", "independent",
            "authoritative", "zero-alloc", "guarantee", "constraint", "holds"
        });
        if (has_relation || has_inv_kw) {
            if (out.size() < 4) out.push_back(std::move(clause));
        }
    };
    for (size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        if (c == ';' || c == '\n' || (c == '.' && i + 1 < text.size() && text[i + 1] == ' ')) {
            flush(i);
            start = i + 1;
        }
    }
    flush(text.size());
    return out;
}

std::string format_double(double v, int prec = 2) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.*f", prec, v);
    return std::string(buf);
}

std::string sanitize_id_attr(std::string_view raw) {
    std::string safe = sanitize_untrusted_text(raw).text;
    std::string out;
    out.reserve(safe.size());
    for (char c : safe) {
        if (c == '"' || c == '\'' || c == '\n' || c == '\t' || c == '<' || c == '>') {
            out.push_back('_');
        } else {
            out.push_back(c);
        }
    }
    return trim_ascii(out);
}

std::string render_loop_budget_block(const LoopBudget& b) {
    std::string out = "[LOOP_BUDGET]\n";
    out += "valid: " + std::string(b.valid ? "true" : "false") + "\n";
    out += "recommended_n_loops: " + std::to_string(b.recommended_n_loops) + "\n";
    out += "mode: " + std::to_string(b.mode) + " (" +
           (b.mode == 0 ? "off" : (b.mode == 1 ? "banach" : "rk2")) + ")\n";
    out += "alpha_0: " + format_double(b.alpha_0, 3) + "\n";
    out += "decay_gamma: " + format_double(b.decay_gamma, 3) + "\n";
    out += "contrast_beta: " + format_double(b.contrast_beta, 3) + "\n";
    out += "rationale: " + b.rationale + "\n";
    out += "[/LOOP_BUDGET]";
    return out;
}

} // namespace

/* ============================================================================
 * 1. StepBackAbstractor
 * ========================================================================== */

StepBackFrame StepBackAbstractor::abstract(std::string_view query,
                                           std::string_view domain_hint) {
    StepBackFrame frame;
    const std::string safe_query = collapse_spaces(sanitize_untrusted_text(query).text);
    const std::string safe_hint  = sanitize_untrusted_text(domain_hint).text;

    if (safe_query.empty()) {
        frame.domain_tag = safe_hint.empty() ? "unspecified" : normalize_domain_slug(safe_hint);
        frame.abstract_principle =
            "NODATA:empty-query — no problem statement provided to abstract.";
        frame.structural_invariants.push_back("no-input:NODATA:empty-query");
        frame.prompt_block =
            "[STEP_BACK]\n"
            "domain: " + frame.domain_tag + "\n"
            "principle: " + frame.abstract_principle + "\n"
            "entities: none\n"
            "invariants:\n"
            "- no-input:NODATA:empty-query\n"
            "[/STEP_BACK]";
        return frame;
    }

    const std::string norm_hint = normalize_domain_slug(safe_hint);
    const std::string low_q     = to_lower_ascii(safe_query);
    frame.domain_tag            = norm_hint.empty() ? classify_domain(low_q) : norm_hint;
    frame.key_entities          = extract_entities(safe_query);

    std::vector<std::string> extracted = extract_query_clauses(safe_query);
    for (std::string& c : extracted) {
        frame.structural_invariants.push_back(std::move(c));
    }
    for (std::string& d : default_invariants_for_domain(frame.domain_tag)) {
        if (frame.structural_invariants.size() < 6) {
            frame.structural_invariants.push_back(std::move(d));
        }
    }

    const std::string entity_summary =
        frame.key_entities.empty() ? std::string("the core variables")
                                   : join_strings(frame.key_entities, ", ");
    frame.abstract_principle =
        "Step back from surface phrasing to first principles in '" + frame.domain_tag +
        "': characterize the governing laws, interfaces, and conservation/boundary "
        "invariants connecting [" + entity_summary + "] before evaluating specific details.";

    frame.prompt_block = "[STEP_BACK]\n";
    frame.prompt_block += "domain: " + frame.domain_tag + "\n";
    frame.prompt_block += "principle: " + frame.abstract_principle + "\n";
    frame.prompt_block += "entities: " +
        (frame.key_entities.empty() ? std::string("none")
                                    : join_strings(frame.key_entities, ", ")) + "\n";
    frame.prompt_block += "invariants:\n";
    for (const std::string& inv : frame.structural_invariants) {
        frame.prompt_block += "- " + inv + "\n";
    }
    frame.prompt_block += "[/STEP_BACK]";
    return frame;
}

/* ============================================================================
 * 2. OrthogonalMultiProbePlanner
 * ========================================================================== */

const char* probe_lens_name(ProbeLens lens) noexcept {
    switch (lens) {
        case ProbeLens::FORWARD_DIRECT:         return "FORWARD_DIRECT";
        case ProbeLens::REVERSE_CONTRAPOSITIVE: return "REVERSE_CONTRAPOSITIVE";
        case ProbeLens::CROSS_DOMAIN_ANALOGY:   return "CROSS_DOMAIN_ANALOGY";
    }
    return "UNKNOWN";
}

bool OrthogonalProbeSet::has_non_trivial_diversity() const noexcept {
    if (probes.size() != 3) return false;
    std::set<ProbeLens> lenses;
    std::set<std::string> headers;
    std::set<std::string> instructions;
    std::vector<std::unordered_set<std::string>> token_sets;
    token_sets.reserve(3);

    for (const OrthogonalProbe& p : probes) {
        if (p.header.empty() || p.instruction.size() < 24) return false;
        if (!lenses.insert(p.lens).second) return false;
        if (!headers.insert(p.header).second) return false;
        if (!instructions.insert(p.instruction).second) return false;
        auto toks = tokenize_lower_content_set(p.instruction);
        if (toks.size() < 5) return false;
        token_sets.push_back(std::move(toks));
    }

    for (size_t i = 0; i < token_sets.size(); ++i) {
        for (size_t j = i + 1; j < token_sets.size(); ++j) {
            if (jaccard_similarity(token_sets[i], token_sets[j]) >= 0.85) {
                return false;
            }
        }
    }
    return true;
}

OrthogonalProbeSet OrthogonalMultiProbePlanner::plan(std::string_view query,
                                                     const StepBackFrame& step_back) {
    OrthogonalProbeSet set;
    const std::string safe_q = collapse_spaces(sanitize_untrusted_text(query).text);
    const std::string domain = step_back.domain_tag.empty() ? "general-principles"
                                                            : step_back.domain_tag;
    const std::string focus  = safe_q.empty() ? std::string("the target problem")
                                              : safe_q;
    const std::string entities = step_back.key_entities.empty()
        ? std::string("core entities")
        : join_strings(step_back.key_entities, ", ");
    const std::string inv_lead = step_back.structural_invariants.empty()
        ? std::string("the primary governing invariant")
        : step_back.structural_invariants.front();
    const std::string analogy = analogy_anchor_for_domain(domain);

    OrthogonalProbe fwd;
    fwd.lens   = ProbeLens::FORWARD_DIRECT;
    fwd.header = "[PROBE:FORWARD_DIRECT]";
    fwd.instruction =
        "Trace forward from the explicit premises governing (" + entities +
        ") toward the conclusion for: \"" + focus + "\". "
        "Justify every causal or deductive link step by step and flag any missing premise.";

    OrthogonalProbe rev;
    rev.lens   = ProbeLens::REVERSE_CONTRAPOSITIVE;
    rev.header = "[PROBE:REVERSE_CONTRAPOSITIVE]";
    rev.instruction =
        "Invert the reasoning arrow (reversal check): assume the expected outcome or "
        "invariant [" + inv_lead + "] FAILS (NOT Q). Deduce which necessary prerequisite "
        "or boundary state (NOT P) would have to break, then test whether the premise holds.";

    OrthogonalProbe ana;
    ana.lens   = ProbeLens::CROSS_DOMAIN_ANALOGY;
    ana.header = "[PROBE:CROSS_DOMAIN_ANALOGY]";
    ana.instruction =
        "Map the abstract structure of domain '" + domain + "' onto an isomorphic model in " +
        analogy + ". Identify what hidden shortcut, failure mode, or conservation constraint "
        "becomes obvious outside local prompt phrasing.";

    set.probes = {std::move(fwd), std::move(rev), std::move(ana)};

    set.prompt_block = "[ORTHOGONAL_PROBES]\n";
    for (const OrthogonalProbe& p : set.probes) {
        set.prompt_block += p.header + "\n" + p.instruction + "\n";
    }
    set.prompt_block += "[/ORTHOGONAL_PROBES]";
    return set;
}

/* ============================================================================
 * 3. GenReadParametricAnchor
 * ========================================================================== */

GenReadAnchor GenReadParametricAnchor::build(std::string_view query,
                                             const StepBackFrame& step_back,
                                             const std::vector<GroundedFact>& grounded_facts,
                                             std::string_view session_nonce) {
    GenReadAnchor anchor;
    const SanitizeResult sq = sanitize_untrusted_text(query, session_nonce);
    if (sq.modified) anchor.delimiters_sanitized = true;

    const std::string safe_q      = collapse_spaces(sq.text);
    const std::string safe_domain = sanitize_untrusted_text(step_back.domain_tag, session_nonce).text;
    const std::string safe_princ  = sanitize_untrusted_text(step_back.abstract_principle, session_nonce).text;
    const std::string domain      = safe_domain.empty() ? "general-principles" : safe_domain;
    const std::string entities    = step_back.key_entities.empty()
        ? std::string("relevant domain concepts")
        : sanitize_untrusted_text(join_strings(step_back.key_entities, ", "), session_nonce).text;

    anchor.parametric_prior_block =
        "[PARAMETRIC_PRIOR]\n"
        "channel_authority: prior-hypothesis (non-authoritative when contradicted by verified facts)\n"
        "domain: " + domain + "\n"
        "recall_directive: Mobilize foundational definitions, theorems, canonical failure modes, "
        "and mechanistic knowledge from full pretrained weights relevant to [" + entities + "]" +
        (safe_q.empty() ? std::string(".") : (" for task: \"" + safe_q + "\".")) + "\n" +
        (safe_princ.empty() ? std::string("") : ("abstraction_cue: " + safe_princ + "\n")) +
        "[/PARAMETRIC_PRIOR]";

    anchor.grounded_fact_block = "[GROUNDED_FACT]\n";
    anchor.grounded_fact_block += "channel_authority: current-context-evidence\n";
    if (!session_nonce.empty()) {
        anchor.grounded_fact_block += "nonce: " + sanitize_id_attr(session_nonce) + "\n";
    }

    size_t emitted = 0;
    size_t verified_count = 0;
    for (const GroundedFact& f : grounded_facts) {
        if (f.content.empty() && f.id.empty()) continue;
        const SanitizeResult sc = sanitize_untrusted_text(f.content, session_nonce);
        const SanitizeResult sp = sanitize_untrusted_text(f.provenance, session_nonce);
        const SanitizeResult si = sanitize_untrusted_text(f.id, session_nonce);
        if (sc.modified || sp.modified || si.modified) anchor.delimiters_sanitized = true;

        const std::string fid  = sanitize_id_attr(si.text.empty() ? ("fact-" + std::to_string(emitted)) : si.text);
        const std::string prov = sanitize_id_attr(sp.text.empty() ? "unspecified-provenance" : sp.text);

        anchor.grounded_fact_block +=
            "<fact id=\"" + fid + "\" provenance=\"" + prov + "\" verified=\"" +
            (f.verified ? "true" : "false") + "\">\n" +
            sc.text + "\n"
            "</fact>\n";
        ++emitted;
        if (f.verified) ++verified_count;
    }

    anchor.has_grounded_facts = (emitted > 0);
    anchor.has_verified_facts = (verified_count > 0);

    if (!anchor.has_grounded_facts) {
        anchor.grounded_fact_block += "NODATA:no-grounded-facts\n";
    }
    anchor.grounded_fact_block += "[/GROUNDED_FACT]";

    anchor.conflict_resolution_rule_block =
        "[CONFLICT_RESOLUTION_RULE]\n"
        "1. Precedence: Verified current GROUNDED_FACT evidence ALWAYS overrides stale or "
        "conflicting PARAMETRIC_PRIOR knowledge.\n"
        "2. Gap Filling: Use PARAMETRIC_PRIOR strictly to fill uncontradicted structural, "
        "mathematical, and mechanistic gaps.\n"
        "3. No Ungrounded Overrides: Never fabricate evidence or assert an ungrounded override "
        "against verified facts; label unresolved conflicts CONTESTED:requires-verification.\n"
        "4. Provenance Honesty: " +
        (anchor.has_verified_facts
             ? ("Cite the relevant verified fact id (" + std::to_string(verified_count) +
                " verified fact(s) present) whenever grounded evidence governs the claim.\n")
             : (anchor.has_grounded_facts
                    ? std::string("Only unverified grounded entries are present; treat conflicts as CONTESTED:requires-verification.\n")
                    : std::string("No grounded facts are supplied (NODATA:no-grounded-facts); clearly label empirical claims as ungrounded priors.\n"))) +
        "[/CONFLICT_RESOLUTION_RULE]";

    anchor.combined_block =
        anchor.parametric_prior_block + "\n\n" +
        anchor.grounded_fact_block + "\n\n" +
        anchor.conflict_resolution_rule_block;
    return anchor;
}

/* ============================================================================
 * 4. CoVeAntiEchoVerifier
 * ========================================================================== */

double CoVeAntiEchoVerifier::compute_echo_overlap_ratio(std::string_view question,
                                                        std::string_view draft_answer,
                                                        std::string_view query) {
    if (question.empty() || draft_answer.empty()) return 0.0;
    const auto q_toks     = tokenize_lower_content_set(question);
    const auto draft_toks = tokenize_lower_content_set(draft_answer);
    const auto query_toks = tokenize_lower_content_set(query);

    std::unordered_set<std::string> draft_only;
    for (const auto& t : draft_toks) {
        if (query_toks.count(t) == 0) draft_only.insert(t);
    }
    if (draft_only.empty()) return 0.0;

    size_t non_query_q = 0;
    size_t overlap     = 0;
    for (const auto& t : q_toks) {
        if (query_toks.count(t) > 0) continue;
        ++non_query_q;
        if (draft_only.count(t) > 0) ++overlap;
    }
    if (non_query_q == 0) return 0.0;
    return static_cast<double>(overlap) / static_cast<double>(non_query_q);
}

CoveVerificationPlan CoVeAntiEchoVerifier::build(
    std::string_view query,
    std::string_view draft_answer,
    const std::vector<GroundedFact>& grounded_facts) {
    CoveVerificationPlan plan;
    const std::string safe_q = collapse_spaces(sanitize_untrusted_text(query).text);
    const std::string low_d  = to_lower_ascii(draft_answer);

    std::vector<std::string> q_entities = extract_entities(safe_q);
    const std::string anchor = q_entities.empty()
        ? std::string("the asked quantity")
        : q_entities.front();

    auto has_digit = [](std::string_view s) noexcept {
        for (char c : s) {
            if (std::isdigit(static_cast<unsigned char>(c))) return true;
        }
        return false;
    };

    const bool want_numeric = has_digit(draft_answer) ||
        contains_any(low_d, {"percent", "bytes", "ms", "ratio", "score", "count"});
    const bool want_causal  = contains_any(low_d, {"because", "causes", "therefore",
                                                   "leads to", "implies", "results in", "due to"});
    const bool want_neg     = contains_any(low_d, {"never", "cannot", "impossible",
                                                   "always", "guaranteed", "must", "only"});
    const bool want_bound   = contains_any(low_d, {"limit", "bound", "max", "min",
                                                   "threshold", "overflow", "clamp",
                                                   "<=", ">=", "edge"});
    const bool want_temp    = contains_any(low_d, {"before", "after", "latest",
                                                   "legacy", "deprecated", "current", "stale"});

    struct CandidateTemplates {
        std::string_view claim_type;
        std::array<std::string, 3> variants;
    };

    std::vector<CandidateTemplates> specs;

    std::string fact_id_hint;
    for (const GroundedFact& f : grounded_facts) {
        if (!f.id.empty() && f.verified) {
            fact_id_hint = sanitize_id_attr(f.id);
            break;
        }
    }

    if (want_numeric) {
        specs.push_back({"numeric", {{
            "From primary specifications alone, what exact numeric magnitude applies to " + anchor + "?",
            "Compute independently from raw measurements what value governs " + anchor + ".",
            "Without reading prior drafts, cite the exact figure recorded for " + anchor + ".",
        }}});
    }
    if (want_causal) {
        specs.push_back({"causality", {{
            "What independent mechanism links the stated premise to the outcome for " + anchor + "?",
            "If the proposed trigger for " + anchor + " were removed, what observable difference appears?",
            "Identify any alternative upstream factor that could explain " + anchor + ".",
        }}});
    }
    if (want_neg) {
        specs.push_back({"negation", {{
            "Does any valid counterexample or exception falsify an unconditional statement about " + anchor + "?",
            "Under what degenerate input or regime does the stated rule for " + anchor + " break?",
            "Check directly whether a witness exists violating the strict constraint on " + anchor + ".",
        }}});
    }
    if (want_bound) {
        specs.push_back({"boundary", {{
            "What happens to " + anchor + " at zero, empty, negative, or extremal inputs?",
            "Specify the valid input domain and failure response for " + anchor + " at saturation.",
            "Evaluate the extremal case of " + anchor + " directly against its specification.",
        }}});
    }
    if (want_temp) {
        specs.push_back({"temporal", {{
            "As of the active workspace revision, which version of " + anchor + " is authoritative?",
            "Verify the effective date and supersession status governing " + anchor + ".",
            "Confirm which revision of " + anchor + " remains active right now.",
        }}});
    }

    /* Always include an independent provenance check and a baseline invariant check. */
    if (!fact_id_hint.empty()) {
        specs.push_back({"provenance", {{
            "Which direct line in verified source '" + fact_id_hint + "' establishes the status of " + anchor + "?",
            "Inspect verified record '" + fact_id_hint + "' verbatim: what does it actually assert about " + anchor + "?",
            "Confirm whether verified entry '" + fact_id_hint + "' settles " + anchor + " directly.",
        }}});
    } else {
        specs.push_back({"provenance", {{
            "Which concrete artifact or primary record independently confirms " + anchor + "?",
            "Name the exact source needed to adjudicate " + anchor + " without relying on memory.",
            "What external check could directly falsify a statement regarding " + anchor + "?",
        }}});
    }

    specs.push_back({"invariant", {{
        "Which governing invariant must remain unbroken for " + anchor + " under composition?",
        "Independently verify what structural property characterizes " + anchor + ".",
        "What testable property distinguishes a correct account of " + anchor + " from a flawed one?",
    }}});

    /* Pick the first neutral phrasing per claim type whose real echo overlap is
     * strictly below kMaxAllowedEchoOverlap; never clamp the reported ratio. */
    size_t idx = 0;
    for (const CandidateTemplates& spec : specs) {
        if (plan.questions.size() >= 6) break;
        std::string chosen = spec.variants[0];
        double best_overlap = compute_echo_overlap_ratio(chosen, draft_answer, safe_q);
        if (best_overlap >= kMaxAllowedEchoOverlap) {
            for (size_t v = 1; v < spec.variants.size(); ++v) {
                const double ov = compute_echo_overlap_ratio(spec.variants[v], draft_answer, safe_q);
                if (ov < best_overlap) {
                    best_overlap = ov;
                    chosen = spec.variants[v];
                }
                if (best_overlap < kMaxAllowedEchoOverlap) break;
            }
        }
        CoveQuestion cq;
        cq.id                 = "cove-" + std::to_string(++idx);
        cq.question           = std::move(chosen);
        cq.target_claim_type  = std::string(spec.claim_type);
        cq.echo_overlap_ratio = best_overlap;
        if (best_overlap > plan.max_echo_overlap_ratio) {
            plan.max_echo_overlap_ratio = best_overlap;
        }
        if (best_overlap >= kMaxAllowedEchoOverlap) {
            plan.anti_echo_ok = false;
        }
        plan.questions.push_back(std::move(cq));
    }

    plan.prompt_block = "[COVE_VERIFY]\n";
    plan.prompt_block += "anti_echo_ok: " + std::string(plan.anti_echo_ok ? "true" : "false") + "\n";
    plan.prompt_block += "max_echo_overlap_ratio: " + format_double(plan.max_echo_overlap_ratio, 4) + "\n";
    for (const CoveQuestion& q : plan.questions) {
        plan.prompt_block += "- [" + q.id + " type=" + q.target_claim_type +
                             " echo=" + format_double(q.echo_overlap_ratio, 4) + "] " +
                             q.question + "\n";
    }
    plan.prompt_block += "[/COVE_VERIFY]";
    return plan;
}

/* ============================================================================
 * 5. LoopDepthBudgetPlanner
 * ========================================================================== */

LoopBudget LoopDepthBudgetPlanner::plan(const TaskComplexitySignal& sig) {
    LoopBudget b;
    auto fail_closed = [&](std::string reason) {
        b.recommended_n_loops = 1;
        b.mode                = 0;
        b.alpha_0             = 0.0;
        b.decay_gamma         = 0.0;
        b.contrast_beta       = 0.0;
        b.valid               = false;
        b.rationale           = "NODATA:invalid-complexity-signal:" + std::move(reason);
        return b;
    };

    if (sig.hop_count < 0)             return fail_closed("negative-hop-count");
    if (sig.sheaf_h1_obstructions < 0) return fail_closed("negative-sheaf-h1");
    if (sig.symbol_depth < 0)          return fail_closed("negative-symbol-depth");
    if (sig.context_tokens < 0)        return fail_closed("negative-context-tokens");
    if (!std::isfinite(sig.prev_entropy) || sig.prev_entropy < 0.0) {
        return fail_closed("invalid-prev-entropy");
    }
    if (!std::isfinite(sig.basin_trap_score) ||
        sig.basin_trap_score < 0.0 ||
        sig.basin_trap_score > 1.0) {
        return fail_closed("invalid-basin-trap-score");
    }

    const int32_t eff_hops  = std::max<int32_t>(1, sig.hop_count);
    const double hop_term   = static_cast<double>(std::min<int32_t>(eff_hops - 1, 6)) * 1.10;
    const double sheaf_term = static_cast<double>(std::min<int32_t>(sig.sheaf_h1_obstructions, 4)) * 1.25;
    const double sym_term   = static_cast<double>(std::min<int32_t>(sig.symbol_depth, 8)) * 0.35;
    const double ent_term   = std::min(sig.prev_entropy, 6.0) * 0.45;
    const double basin_term = sig.basin_trap_score * 2.20;
    const double ctx_term   = sig.context_tokens > 4096
        ? std::min(1.0, static_cast<double>(sig.context_tokens - 4096) / 16384.0) * 0.60
        : 0.0;

    double score = hop_term + sheaf_term + sym_term + ent_term + basin_term + ctx_term;
    if (sig.is_interactive && score < 3.6) {
        score = std::max(0.0, score - 0.40);
    }

    b.valid = true;
    if (score < 1.20) {
        b.recommended_n_loops = 1;
        b.mode                = 0; /* off */
        b.alpha_0             = 0.0;
        b.decay_gamma         = 0.0;
        b.contrast_beta       = 0.0;
    } else if (score < 2.60) {
        b.recommended_n_loops = 2;
        b.mode                = 1; /* banach */
        b.alpha_0             = 0.35;
        b.decay_gamma         = 0.72;
        b.contrast_beta       = std::min(0.60, 0.15 + 0.15 * sig.basin_trap_score);
    } else if (score < 4.50) {
        b.recommended_n_loops = 3;
        b.mode = (sig.sheaf_h1_obstructions >= 2 || sig.basin_trap_score >= 0.65) ? 2 : 1;
        b.alpha_0             = 0.45;
        b.decay_gamma         = 0.78;
        b.contrast_beta       = std::min(0.60, 0.25 + 0.20 * sig.basin_trap_score);
    } else {
        b.recommended_n_loops = 4;
        b.mode                = 2; /* rk2 */
        b.alpha_0             = 0.50;
        b.decay_gamma         = 0.82;
        b.contrast_beta       = std::min(0.60, 0.35 + 0.25 * sig.basin_trap_score);
    }

    char buf[256];
    std::snprintf(buf, sizeof(buf),
                  "score=%.2f hop=%d h1=%d sym=%d ent=%.2f basin=%.2f ctx=%d interactive=%d -> K=%d mode=%d",
                  score, sig.hop_count, sig.sheaf_h1_obstructions, sig.symbol_depth,
                  sig.prev_entropy, sig.basin_trap_score, sig.context_tokens,
                  sig.is_interactive ? 1 : 0, b.recommended_n_loops, b.mode);
    b.rationale = buf;
    return b;
}

/* ============================================================================
 * 6. Unified Entry Point
 * ========================================================================== */

FullWeightMobilizationPlan build_mobilization_plan(const MobilizationRequest& req) {
    FullWeightMobilizationPlan plan;
    plan.step_back         = StepBackAbstractor::abstract(req.query, req.domain_hint);
    plan.orthogonal_probes = OrthogonalMultiProbePlanner::plan(req.query, plan.step_back);
    plan.gen_read_anchor   = GenReadParametricAnchor::build(
        req.query, plan.step_back, req.grounded_facts, req.session_nonce);
    plan.cove_verifier     = CoVeAntiEchoVerifier::build(
        req.query, req.draft_answer, req.grounded_facts);
    plan.loop_budget       = LoopDepthBudgetPlanner::plan(req.complexity);

    plan.rendered_block =
        plan.step_back.prompt_block + "\n\n" +
        plan.orthogonal_probes.prompt_block + "\n\n" +
        plan.gen_read_anchor.combined_block + "\n\n" +
        plan.cove_verifier.prompt_block + "\n\n" +
        render_loop_budget_block(plan.loop_budget);

    const std::string n_loops_s = std::to_string(plan.loop_budget.recommended_n_loops);
    const std::string mode_s    = std::to_string(plan.loop_budget.mode);
    const std::string alpha_s   = format_double(plan.loop_budget.alpha_0, 6);
    const std::string gamma_s   = format_double(plan.loop_budget.decay_gamma, 6);
    const std::string beta_s    = format_double(plan.loop_budget.contrast_beta, 6);
    const std::string flags_s   =
        std::string(plan.loop_budget.valid ? "1" : "0") +
        (plan.cove_verifier.anti_echo_ok ? "1" : "0") +
        (plan.gen_read_anchor.has_grounded_facts ? "1" : "0") +
        (plan.gen_read_anchor.has_verified_facts ? "1" : "0") +
        (plan.gen_read_anchor.delimiters_sanitized ? "1" : "0");

    const cyber::core::Sha256Digest digest = cyber::core::sha256_length_prefixed({
        plan.rendered_block,
        plan.step_back.domain_tag,
        n_loops_s,
        mode_s,
        alpha_s,
        gamma_s,
        beta_s,
        flags_s,
    });
    plan.plan_sha256 = cyber::core::sha256_hex(digest);
    return plan;
}

} // namespace cyber::mobilize
