// src/control/consensus_skill_compiler.cpp - Plan 31 Wave 10, L10.5.
//
// Layer 5 (`cyber::iso::ConsensusEscalator`) and U26/W16
// (`cyber::iso::ProceduralSkillRegistry`) on the C++23 side of the
// model-isomorphism stack.  Every claim below is either a measurement taken
// from an input or a typed NODATA; nothing is promoted from a default.

#include "cyber/consensus_skill_compiler.hpp"

#include "cyber/certify_v1.hpp"
#include "cyber/core.hpp"
#include "cyber/egraph.hpp"
#include "cyber/fleet.hpp"
#include "cyber/hnsw.hpp"
#include "cyber/lmstudio.hpp"
#include "cyber/provider_pool.hpp"
#include "cyber/trajectory_distill.hpp"
#include "cyber/universal_memory.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::iso {
namespace {

constexpr uint64_t kClassSalt   = 0x9E3779B97F4A7C15ull;
constexpr uint64_t kAstSalt     = 0xC2B2AE3D27D4EB4Full;
constexpr uint64_t kPositionSeed = 0x165667B19E3779F9ull;

bool is_hex64(std::string_view s) noexcept {
    if (s.size() != 64) return false;
    for (char c : s) {
        const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!hex) return false;
    }
    return true;
}

bool is_word_char(unsigned char c) noexcept {
    return std::isalnum(c) != 0 || c == '_' || c == '$';
}

/* Byte ranges of code tokens.  Whitespace is the only thing dropped; string
 * and char literals and comments stay single tokens so a slice never cuts
 * through one. */
struct TokenSpan {
    std::size_t begin = 0;
    std::size_t end   = 0;
};

std::vector<TokenSpan> token_spans(std::string_view s) {
    std::vector<TokenSpan> out;
    std::size_t i = 0;
    while (i < s.size()) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        if (std::isspace(c) != 0) {
            ++i;
            continue;
        }
        TokenSpan t{i, i + 1};
        if (c == '/' && i + 1 < s.size() && s[i + 1] == '/') {
            std::size_t j = i + 2;
            while (j < s.size() && s[j] != '\n') ++j;
            t.end = j;
        } else if (c == '/' && i + 1 < s.size() && s[i + 1] == '*') {
            std::size_t j = i + 2;
            while (j + 1 < s.size() && !(s[j] == '*' && s[j + 1] == '/')) ++j;
            t.end = std::min(s.size(), j + 2);
        } else if (c == '"' || c == '\'') {
            const char quote = static_cast<char>(c);
            std::size_t j = i + 1;
            while (j < s.size()) {
                if (s[j] == '\\') {
                    j += 2;
                    continue;
                }
                if (s[j] == quote) {
                    ++j;
                    break;
                }
                ++j;
            }
            t.end = std::min(s.size(), j);
        } else if (is_word_char(c)) {
            std::size_t j = i + 1;
            while (j < s.size() && is_word_char(static_cast<unsigned char>(s[j]))) ++j;
            t.end = j;
        }
        out.push_back(t);
        i = t.end;
    }
    return out;
}

std::string_view token_text(std::string_view s, const TokenSpan& t) noexcept {
    return s.substr(t.begin, t.end - t.begin);
}

std::vector<std::string> identifiers(std::string_view text) {
    std::vector<std::string> out;
    for (const auto& t : token_spans(text)) {
        const auto tok = token_text(text, t);
        if (!tok.empty() && is_word_char(static_cast<unsigned char>(tok.front()))) {
            out.emplace_back(tok);
        }
    }
    return out;
}

bool is_statement_boundary(std::string_view tok) noexcept {
    return tok == ";" || tok == "{" || tok == "}";
}

std::size_t line_of_offset(std::string_view s, std::size_t offset) noexcept {
    std::size_t line = 1;
    for (std::size_t i = 0; i < offset && i < s.size(); ++i) {
        if (s[i] == '\n') ++line;
    }
    return line;
}

/* Parses "line 42" / "42:7" style diagnostics.  Returns 0 when absent. */
std::size_t diagnostic_line(std::string_view diag) {
    for (std::size_t i = 0; i < diag.size(); ++i) {
        if (diag.compare(i, 4, "line") == 0) {
            std::size_t j = i + 4;
            while (j < diag.size() && diag[j] == ' ') ++j;
            std::size_t n = 0;
            bool any = false;
            while (j < diag.size() && std::isdigit(static_cast<unsigned char>(diag[j])) != 0) {
                n = n * 10 + static_cast<std::size_t>(diag[j] - '0');
                any = true;
                ++j;
            }
            if (any) return n;
        }
    }
    for (std::size_t i = 0; i < diag.size(); ++i) {
        if (std::isdigit(static_cast<unsigned char>(diag[i])) == 0) continue;
        std::size_t j = i;
        std::size_t n = 0;
        while (j < diag.size() && std::isdigit(static_cast<unsigned char>(diag[j])) != 0) {
            n = n * 10 + static_cast<std::size_t>(diag[j] - '0');
            ++j;
        }
        if (j < diag.size() && diag[j] == ':') return n;
        i = j;
    }
    return 0;
}

uint64_t fnv1a(std::string_view s) noexcept {
    uint64_t h = 1469598103934665603ull;
    for (unsigned char c : s) {
        h ^= c;
        h *= 1099511628211ull;
    }
    return h;
}

uint64_t splitmix64(uint64_t& state) noexcept {
    state += 0x9E3779B97F4A7C15ull;
    uint64_t z = state;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}

cyber::hdc::Hv token_hv(std::string_view tok, uint64_t salt) noexcept {
    cyber::hdc::Hv hv;
    uint64_t state = fnv1a(tok) ^ salt;
    for (auto& word : hv.words) word = splitmix64(state);
    return hv;
}

bool hv_is_zero(const cyber::hdc::Hv& hv) noexcept {
    for (uint64_t w : hv.words) {
        if (w != 0) return false;
    }
    return true;
}

std::string hv_to_hex(const cyber::hdc::Hv& hv) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(hv.words.size() * 16);
    for (uint64_t w : hv.words) {
        for (int shift = 60; shift >= 0; shift -= 4) {
            out.push_back(kHex[(w >> shift) & 0xF]);
        }
    }
    return out;
}

bool hv_from_hex(std::string_view hex, cyber::hdc::Hv* out) {
    if (out == nullptr || hex.size() != out->words.size() * 16) return false;
    for (std::size_t i = 0; i < out->words.size(); ++i) {
        uint64_t w = 0;
        const auto part = hex.substr(i * 16, 16);
        const auto res = std::from_chars(part.data(), part.data() + part.size(), w, 16);
        if (res.ec != std::errc{} || res.ptr != part.data() + part.size()) return false;
        out->words[i] = w;
    }
    return true;
}

/* Escaping for the line-oriented registry file. */
std::string escape_field(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        switch (c) {
            case '\\': out += "\\\\"; break;
            case '\t': out += "\\t"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            default: out.push_back(c); break;
        }
    }
    return out;
}

std::string unescape_field(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] != '\\' || i + 1 >= s.size()) {
            out.push_back(s[i]);
            continue;
        }
        switch (s[++i]) {
            case '\\': out.push_back('\\'); break;
            case 't': out.push_back('\t'); break;
            case 'n': out.push_back('\n'); break;
            case 'r': out.push_back('\r'); break;
            default: out.push_back(s[i]); break;
        }
    }
    return out;
}

std::vector<std::string> split_tabs(std::string_view line) {
    std::vector<std::string> out;
    std::size_t start = 0;
    for (std::size_t i = 0; i <= line.size(); ++i) {
        if (i == line.size() || line[i] == '\t') {
            out.emplace_back(line.substr(start, i - start));
            start = i + 1;
        }
    }
    return out;
}

uint32_t parse_u32(std::string_view s, uint32_t fallback = 0) noexcept {
    uint32_t v = fallback;
    const auto res = std::from_chars(s.data(), s.data() + s.size(), v);
    return res.ec == std::errc{} ? v : fallback;
}

std::string join(const std::vector<std::string>& parts, char sep) {
    std::string out;
    for (std::size_t i = 0; i < parts.size(); ++i) {
        if (i != 0) out.push_back(sep);
        out += parts[i];
    }
    return out;
}

std::vector<std::string> split_char(std::string_view s, char sep) {
    std::vector<std::string> out;
    if (s.empty()) return out;
    std::size_t start = 0;
    for (std::size_t i = 0; i <= s.size(); ++i) {
        if (i == s.size() || s[i] == sep) {
            out.emplace_back(s.substr(start, i - start));
            start = i + 1;
        }
    }
    return out;
}

std::string skill_identity_sha(const CompiledMicroSkill& s) {
    std::vector<std::string> receipts = s.source_receipt_shas;
    std::sort(receipts.begin(), receipts.end());
    std::string canon = "cyber.skill.v1\x1f";
    canon += s.skill_id;
    canon += '\x1f';
    canon += s.diagnostic_class;
    canon += '\x1f';
    canon += hv_to_hex(s.structural_hv);
    canon += '\x1f';
    canon += s.pre_pattern_ast;
    canon += '\x1f';
    canon += s.patch_template;
    canon += '\x1f';
    canon += s.z3_guard_smt2;
    canon += '\x1f';
    canon += join(receipts, ',');
    return cyber::core::sha256_hex(canon);
}

std::string skill_id_for(std::string_view diagnostic_class, std::string_view ast_signature) {
    const std::string key = "skill\x1f" + std::string(diagnostic_class) + '\x1f' +
                           std::string(ast_signature);
    return "skill-" + cyber::core::sha256_hex(key).substr(0, 24);
}

/* Exact one-sided Clopper-Pearson 95% lower bound over the disjoint holdout
 * outcomes.  Zero trials is typed absence (0.0), never a fabricated pass. */
double cp95_of(uint32_t passes, uint32_t failures) {
    const uint64_t n = static_cast<uint64_t>(passes) + static_cast<uint64_t>(failures);
    if (n == 0) return 0.0;
    return cyber::certify::clopper_pearson_lower(passes, n, 0.95);
}

/* Promotion needs every measured condition: >= 5 P6 confirmations, no holdout
 * failure, and CP95 >= 0.90 on the disjoint holdout. */
bool promotion_ready(const CompiledMicroSkill& s) noexcept {
    return !s.retired && !s.active_rung3 &&
           s.sealed_confirmations >= kPromotionConfirmations &&
           s.holdout_failures == 0 && s.cp95_lower_bound >= kPromotionCp95Floor;
}

/* ---- e-graph arithmetic lowering (congruence-only, sound and narrow) ----- */

class ArithLowering {
public:
    ArithLowering(cyber::cognitive::EGraphArena& arena, std::string_view text)
        : arena_(arena), text_(text) {}

    cyber::cognitive::EClassId run() {
        skip_ws();
        const auto id = expr();
        skip_ws();
        if (!ok_ || pos_ != text_.size()) return cyber::cognitive::kInvalidEClass;
        return id;
    }

private:
    void skip_ws() {
        while (pos_ < text_.size() && std::isspace(static_cast<unsigned char>(text_[pos_])) != 0) {
            ++pos_;
        }
    }
    bool eat(char c) {
        skip_ws();
        if (pos_ < text_.size() && text_[pos_] == c) {
            ++pos_;
            return true;
        }
        return false;
    }

    cyber::cognitive::EClassId expr() {
        auto lhs = term();
        for (;;) {
            skip_ws();
            if (pos_ >= text_.size() || (text_[pos_] != '+' && text_[pos_] != '-')) break;
            const char op = text_[pos_++];
            const auto rhs = term();
            if (!ok_) return cyber::cognitive::kInvalidEClass;
            if (op == '+') {
                const std::array<cyber::cognitive::EClassId, 2> kids{lhs, rhs};
                lhs = arena_.add_op(cyber::cognitive::EOp::Add, kids);
            } else {
                const auto neg_one = arena_.add_const(-1, 1);
                const std::array<cyber::cognitive::EClassId, 2> mul_kids{neg_one, rhs};
                const auto neg = arena_.add_op(cyber::cognitive::EOp::Mul, mul_kids);
                const std::array<cyber::cognitive::EClassId, 2> add_kids{lhs, neg};
                lhs = arena_.add_op(cyber::cognitive::EOp::Add, add_kids);
            }
            if (lhs == cyber::cognitive::kInvalidEClass) {
                ok_ = false;
                return lhs;
            }
        }
        return lhs;
    }

    cyber::cognitive::EClassId term() {
        auto lhs = factor();
        for (;;) {
            skip_ws();
            if (pos_ >= text_.size() || text_[pos_] != '*') break;
            ++pos_;
            const auto rhs = factor();
            if (!ok_) return cyber::cognitive::kInvalidEClass;
            const std::array<cyber::cognitive::EClassId, 2> kids{lhs, rhs};
            lhs = arena_.add_op(cyber::cognitive::EOp::Mul, kids);
            if (lhs == cyber::cognitive::kInvalidEClass) {
                ok_ = false;
                return lhs;
            }
        }
        return lhs;
    }

    cyber::cognitive::EClassId factor() {
        skip_ws();
        if (eat('(')) {
            const auto inner = expr();
            if (!eat(')')) ok_ = false;
            return inner;
        }
        if (eat('-')) {
            const auto inner = factor();
            if (!ok_) return cyber::cognitive::kInvalidEClass;
            const auto neg_one = arena_.add_const(-1, 1);
            const std::array<cyber::cognitive::EClassId, 2> kids{neg_one, inner};
            return arena_.add_op(cyber::cognitive::EOp::Mul, kids);
        }
        bool any = false;
        std::int64_t value = 0;
        while (pos_ < text_.size() && std::isdigit(static_cast<unsigned char>(text_[pos_])) != 0) {
            any = true;
            value = value * 10 + static_cast<std::int64_t>(text_[pos_] - '0');
            ++pos_;
        }
        if (!any) {
            ok_ = false;
            return cyber::cognitive::kInvalidEClass;
        }
        return arena_.add_const(value, 1);
    }

    cyber::cognitive::EGraphArena& arena_;
    std::string_view              text_;
    std::size_t                   pos_ = 0;
    bool                          ok_ = true;
};

bool egraph_proves_equivalent(cyber::cognitive::EGraphArena& arena, std::string_view a,
                              std::string_view b) {
    const auto lhs = ArithLowering(arena, a).run();
    const auto rhs = ArithLowering(arena, b).run();
    if (lhs == cyber::cognitive::kInvalidEClass || rhs == cyber::cognitive::kInvalidEClass) {
        return false;
    }
    arena.rebuild();
    return arena.equivalent(lhs, rhs);
}

} // namespace

// ---------------------------------------------------------------------------
// Barrier detection
// ---------------------------------------------------------------------------

const char* barrier_kind_name(BarrierKind kind) noexcept {
    switch (kind) {
        case BarrierKind::None:                 return "None";
        case BarrierKind::HighLogprobEntropy:   return "HighLogprobEntropy";
        case BarrierKind::RepetitionLoopAbort:  return "RepetitionLoopAbort";
        case BarrierKind::HallucinatedSymbol:   return "HallucinatedSymbol";
        case BarrierKind::LocalizedCompileFail: return "LocalizedCompileFail";
        case BarrierKind::SheafObstructionH1:   return "SheafObstructionH1";
        case BarrierKind::ConformalUncertain:   return "ConformalUncertain";
    }
    return "None";
}

uint64_t count_code_tokens(std::string_view source) noexcept {
    return static_cast<uint64_t>(token_spans(source).size());
}

BarrierSignal detect_barrier_signal(const BarrierInputs& in) {
    BarrierSignal sig;

    if (in.stream != nullptr && in.stream->repetition_loop_aborted) {
        sig.kind      = BarrierKind::RepetitionLoopAbort;
        sig.measured  = true;
        sig.value     = 1.0;
        sig.threshold = 1.0;
        sig.evidence  = "repetition_loop_aborted=true pattern=" + in.stream->repetition_pattern;
        return sig;
    }

    if (in.stream != nullptr && in.stream->logprobs_seen &&
        in.stream->max_entropy_bits > in.entropy_threshold_bits) {
        sig.kind      = BarrierKind::HighLogprobEntropy;
        sig.measured  = true;
        sig.value     = in.stream->max_entropy_bits;
        sig.threshold = in.entropy_threshold_bits;
        sig.evidence  = "max_entropy_bits=" + std::to_string(sig.value) + " > " +
                       std::to_string(sig.threshold) + " (logprobs_seen=true)";
        return sig;
    }

    if (!in.precheck.hallucinated_symbols.empty()) {
        sig.kind      = BarrierKind::HallucinatedSymbol;
        sig.measured  = true;
        sig.value     = static_cast<double>(in.precheck.hallucinated_symbols.size());
        sig.threshold = 0.0;
        sig.evidence  = "hallucinated=" + join(in.precheck.hallucinated_symbols, ',');
        return sig;
    }

    if (in.sheaf_dim_h1.has_value() && *in.sheaf_dim_h1 > in.sheaf_h1_threshold) {
        sig.kind      = BarrierKind::SheafObstructionH1;
        sig.measured  = true;
        sig.value     = *in.sheaf_dim_h1;
        sig.threshold = in.sheaf_h1_threshold;
        sig.evidence  = "dim_h1=" + std::to_string(sig.value) + " > " +
                       std::to_string(sig.threshold);
        return sig;
    }

    if (!in.precheck.ok &&
        (!in.precheck.diagnostic.empty() || !in.precheck.violated_nogoods.empty())) {
        sig.kind      = BarrierKind::LocalizedCompileFail;
        sig.measured  = true;
        sig.value     = 1.0;
        sig.threshold = 1.0;
        sig.evidence  = in.precheck.diagnostic.empty()
                            ? "nogood=" + join(in.precheck.violated_nogoods, ',')
                            : in.precheck.diagnostic;
        return sig;
    }

    if (in.conformal_q_hat.has_value() && *in.conformal_q_hat > in.conformal_threshold) {
        sig.kind      = BarrierKind::ConformalUncertain;
        sig.measured  = true;
        sig.value     = *in.conformal_q_hat;
        sig.threshold = in.conformal_threshold;
        sig.evidence  = "q_hat=" + std::to_string(sig.value) + " > " +
                       std::to_string(sig.threshold);
        return sig;
    }

    return sig; // measured == false: no measured barrier, typed absence
}

std::string slice_minimal_subhole(std::string_view hole_source,
                                  std::string_view causal_diagnostic,
                                  uint64_t*         slice_tokens_out) {
    const auto toks = token_spans(hole_source);
    if (slice_tokens_out != nullptr) *slice_tokens_out = toks.size();
    if (toks.size() <= kMinSubholeTokens) return std::string(hole_source);

    /* 1. Focus: a symbol named in the diagnostic that occurs in the source. */
    std::size_t focus = toks.size() / 2;
    bool        found = false;
    for (const auto& id : identifiers(causal_diagnostic)) {
        for (std::size_t i = 0; i < toks.size(); ++i) {
            if (token_text(hole_source, toks[i]) == id) {
                focus = i;
                found = true;
                break;
            }
        }
        if (found) break;
    }

    /* 2. Focus: the line named in the diagnostic. */
    if (!found) {
        const std::size_t line = diagnostic_line(causal_diagnostic);
        if (line > 0) {
            for (std::size_t i = 0; i < toks.size(); ++i) {
                if (line_of_offset(hole_source, toks[i].begin) >= line) {
                    focus = i;
                    found = true;
                    break;
                }
            }
        }
    }

    std::size_t lo = focus;
    std::size_t hi = focus + 1;
    auto boundary_start = [&](std::size_t idx) {
        return idx >= toks.size() ||
               is_statement_boundary(token_text(hole_source, toks[idx]));
    };
    auto boundary_end = [&](std::size_t last) {
        return is_statement_boundary(token_text(hole_source, toks[last]));
    };

    while (hi - lo < kMaxSubholeTokens && (lo > 0 || hi < toks.size())) {
        if (hi - lo >= kMinSubholeTokens && boundary_start(lo) && boundary_end(hi - 1)) break;
        if ((hi - lo) % 2 == 0 && lo > 0) {
            --lo;
        } else if (hi < toks.size()) {
            ++hi;
        } else if (lo > 0) {
            --lo;
        } else {
            break;
        }
    }

    if (slice_tokens_out != nullptr) *slice_tokens_out = hi - lo;
    const std::size_t begin = toks[lo].begin;
    const std::size_t end   = toks[hi - 1].end;
    return std::string(hole_source.substr(begin, end - begin));
}

std::optional<EscalationSlice> detect_barrier(
    const cyber::fleet::ChatCompletionStreamResult* stream_opt,
    const PrecheckVerdict&           precheck,
    const std::string&                             hole_source,
    const std::string&                             rejected_code,
    const std::string&                             causal_diag,
    const ScopeSymbolTable&                        symbols,
    double                                         conformal_q_hat) {
    BarrierInputs in;
    in.stream                 = stream_opt;
    in.precheck               = precheck;
    in.hole_source            = hole_source;
    in.rejected_code          = rejected_code;
    in.causal_diagnostic      = causal_diag;
    in.symbols                = symbols;
    if (conformal_q_hat > 0.0) in.conformal_q_hat = conformal_q_hat; // 0 == NODATA

    const BarrierSignal sig = detect_barrier_signal(in);
    if (!sig.measured) return std::nullopt;

    EscalationSlice slice;
    slice.barrier            = sig.kind;
    slice.target_file        = symbols.target_file;
    slice.target_symbol      = symbols.target_symbol;
    slice.failing_hole_index = 0;
    slice.minimal_hole_source =
        slice_minimal_subhole(hole_source, causal_diag, &slice.slice_tokens);
    slice.rejected_attempt  = rejected_code;
    slice.causal_diagnostic = causal_diag.empty() ? sig.evidence : causal_diag;
    slice.legal_symbols.assign(symbols.legal_identifiers.begin(),
                               symbols.legal_identifiers.begin() +
                                   static_cast<std::ptrdiff_t>(
                                       std::min<std::size_t>(symbols.legal_identifiers.size(),
                                                            kMaxLegalSymbols)));
    slice.origin_provider = "NODATA:origin-not-supplied";
    slice.origin_model    = "NODATA:origin-not-supplied";
    return slice;
}

// ---------------------------------------------------------------------------
// Minimal-subhole shadow escalation (REQ-31-28 producer)
// ---------------------------------------------------------------------------

namespace {

/* Deterministic surgical prompt: the bounded slice, the causal diagnostic, the
 * legal scope and the rejected attempt.  It asks for the replacement text of
 * the slice only, so the caller can splice it back by byte span. */
std::string build_subhole_prompt(const EscalationSlice& slice) {
    std::string p = "CYBER_SUBHOLE_ESCALATION_V1\n";
    p += "barrier: ";
    p += barrier_kind_name(slice.barrier);
    p += "\n";
    if (!slice.target_file.empty()) {
        p += "file: ";
        p += slice.target_file;
        p += "\n";
    }
    if (!slice.target_symbol.empty()) {
        p += "symbol: ";
        p += slice.target_symbol;
        p += "\n";
    }
    if (!slice.causal_diagnostic.empty()) {
        p += "diagnostic: ";
        p += slice.causal_diagnostic;
        p += "\n";
    }
    if (!slice.legal_symbols.empty()) {
        p += "legal_symbols: ";
        p += join(slice.legal_symbols, ',');
        p += "\n";
    }
    if (!slice.rejected_attempt.empty()) {
        p += "rejected_attempt:\n";
        p += slice.rejected_attempt;
        p += "\n";
    }
    p += "replace_only_the_subhole:\n";
    p += slice.minimal_hole_source;
    p += "\n";
    return p;
}

} // namespace

SubholeEscalation escalate_minimal_subhole(const EscalationSlice&      slice,
                                           std::string_view            surrounding_source,
                                           cyber::fleet::ProviderPool& pool,
                                           SubholeExecutor             executor,
                                           uint64_t                    max_subhole_tokens) {
    SubholeEscalation out;
    out.barrier      = slice.barrier;
    out.task_tokens  = count_code_tokens(surrounding_source);
    out.slice_tokens = slice.slice_tokens != 0
                           ? slice.slice_tokens
                           : count_code_tokens(slice.minimal_hole_source);

    /* A barrier is a measurement; no measurement, no escalation. */
    if (slice.barrier == BarrierKind::None) {
        out.nodata_reason = "NODATA:no-barrier";
        return out;
    }
    if (slice.minimal_hole_source.empty()) {
        out.nodata_reason = "NODATA:empty-subhole";
        return out;
    }
    /* Bound: the slice is minimal and capped (default 120 tokens).  A slice
     * over the bound is typed, never truncated and escalated. */
    if (out.slice_tokens > max_subhole_tokens) {
        out.nodata_reason = "NODATA:subhole-too-large";
        return out;
    }
    /* Never escalate the whole task: that is a full retry, not a sub-hole. */
    if (out.slice_tokens >= out.task_tokens) {
        out.nodata_reason = "NODATA:subhole-not-minimal";
        return out;
    }

    const std::size_t pos = surrounding_source.find(slice.minimal_hole_source);
    if (pos == std::string_view::npos) {
        out.nodata_reason = "NODATA:subhole-not-locatable";
        return out;
    }
    if (surrounding_source.find(slice.minimal_hole_source, pos + 1) != std::string_view::npos) {
        out.nodata_reason = "NODATA:subhole-ambiguous";
        return out;
    }
    out.slice_begin  = pos;
    out.slice_end    = pos + slice.minimal_hole_source.size();
    out.slice_sha256 = cyber::core::sha256_hex(slice.minimal_hole_source);

    SubholeDispatch request;
    request.task_class        = "subhole-escalation";
    request.hole_source       = slice.minimal_hole_source;
    request.causal_diagnostic = slice.causal_diagnostic;
    request.rejected_attempt  = slice.rejected_attempt;
    request.legal_symbols     = slice.legal_symbols;
    request.barrier           = slice.barrier;
    request.prompt            = build_subhole_prompt(slice);
    request.prompt_sha        = cyber::core::sha256_hex(request.prompt);
    request.context_tokens    = count_code_tokens(request.prompt);
    request.id = std::string("subhole:") + barrier_kind_name(slice.barrier) + ":" +
                 request.prompt_sha.substr(0, 16);

    cyber::fleet::PoolDispatch dispatch;
    dispatch.id             = request.id;
    dispatch.task_class     = request.task_class;
    dispatch.prompt_sha     = request.prompt_sha;
    dispatch.context_tokens = request.context_tokens;

    std::mutex                        capture_mutex;
    std::map<std::string, std::string> served_content; /* "provider/model" -> fix */

    const std::vector<cyber::fleet::PoolResult> results = pool.dispatch_all(
        {dispatch},
        [&](const cyber::fleet::PoolDispatch& d, const std::string& provider,
            const std::string& model) -> cyber::fleet::PoolResult {
            cyber::fleet::PoolResult result;
            result.id       = d.id;
            result.provider = provider;
            result.model    = model;
            if (!executor) {
                result.reason = "NODATA:no-executor";
                return result;
            }
            const SubholeReply reply = executor(request, provider, model);
            result.ok        = reply.ok;
            result.reason    = reply.reason.empty()
                                   ? (reply.ok ? std::string("MODEL:served")
                                               : std::string("NODATA:unknown"))
                                   : reply.reason;
            result.elapsed_ms = reply.elapsed_ms;
            if (reply.ok) {
                result.output_sha = cyber::core::sha256_hex(reply.content);
                std::lock_guard<std::mutex> lock(capture_mutex);
                served_content[provider + "/" + model] = reply.content;
            }
            return result;
        });

    if (results.empty()) {
        out.nodata_reason = "NODATA:no-dispatch";
        return out;
    }
    const cyber::fleet::PoolResult& served = results.front();
    if (!served.ok) {
        out.nodata_reason =
            served.reason.empty() ? std::string("NODATA:all-models-failed") : served.reason;
        return out;
    }
    const auto fix = served_content.find(served.provider + "/" + served.model);
    if (fix == served_content.end() || fix->second.empty()) {
        out.nodata_reason = "NODATA:empty-fix";
        return out;
    }

    out.escalated_provider = served.provider;
    out.escalated_model    = served.model;
    out.model_result       = served.reason;
    out.returned_fix       = fix->second;
    out.escalated_tokens   = count_code_tokens(out.returned_fix);

    /* Splice the fix over the exact byte span the slice was cut from. */
    out.spliced_source.assign(surrounding_source.substr(0, out.slice_begin));
    out.spliced_source += out.returned_fix;
    out.spliced_source.append(surrounding_source.substr(out.slice_end));
    out.escalated_subhole = true;
    return out;
}

// ---------------------------------------------------------------------------
// Consensus
// ---------------------------------------------------------------------------

ConsensusResult resolve_consensus(const std::vector<cyber::fleet::CandidatePatch>& candidates,
                                  cyber::cognitive::EGraphArena* egraph,
                                  const ConsensusHooks&          hooks) {
    struct Gated {
        cyber::fleet::CandidatePatch patch;
        double                       score = 0.0;
    };

    std::vector<Gated> gated;
    gated.reserve(candidates.size());
    for (const auto& c : candidates) {
        bool ok = c.compiles && c.tests_pass;
        if (ok && hooks.compiles) ok = hooks.compiles(c.code);
        if (ok && hooks.tests_pass) ok = hooks.tests_pass(c.code);
        if (!ok) continue;
        /* A PRM score is a measurement only when prm_measured; otherwise it is
         * a prior and must not be weighted as evidence. */
        const double prm   = c.prm_measured ? c.prm_score : 0.0;
        const double score = 0.70 * prm + 0.30 * c.mutation_kill_rate;
        gated.push_back(Gated{c, score});
    }

    ConsensusResult result;
    if (gated.empty()) {
        result.nodata_reason = "NODATA:consensus-no-gated-candidate";
        return result;
    }

    std::sort(gated.begin(), gated.end(), [](const Gated& a, const Gated& b) {
        if (a.score != b.score) return a.score > b.score;
        return a.patch.id < b.patch.id;
    });

    auto semantically_equivalent = [&](const Gated& a, const Gated& b) -> bool {
        if (hooks.equivalent && hooks.equivalent(a.patch.code, b.patch.code)) return true;
        if (egraph != nullptr) return egraph_proves_equivalent(*egraph, a.patch.code, b.patch.code);
        return false;
    };

    /* Merge provably equivalent candidates; keep the best representative.
     * This never adds a vote: duplicates cannot outrank a better candidate. */
    std::vector<Gated> reps;
    for (const auto& g : gated) {
        bool merged = false;
        for (const auto& rep : reps) {
            if (semantically_equivalent(rep, g)) {
                merged                     = true;
                result.egraph_equiv_verified = true;
                break;
            }
        }
        if (!merged) reps.push_back(g);
    }

    /* Chimera crossover of the two best distinct-class candidates.  It is
     * admitted only when an independent verifier accepts the merged code:
     * ASTInterferometer's CFG invariant is not a compile receipt. */
    if (reps.size() >= 2 && hooks.compiles && hooks.tests_pass) {
        std::vector<cyber::fleet::CandidatePatch> pair{reps[0].patch, reps[1].patch};
        const auto chimera = cyber::fleet::ASTInterferometer::chimera_crossover(pair);
        if (chimera.merged && !chimera.chimera_code.empty() &&
            hooks.compiles(chimera.chimera_code) && hooks.tests_pass(chimera.chimera_code)) {
            cyber::fleet::CandidatePatch merged = reps[0].patch;
            merged.id               = "chimera:" + reps[0].patch.id + "+" + reps[1].patch.id;
            merged.code             = chimera.chimera_code;
            merged.compiles         = true;
            merged.tests_pass       = true;
            merged.prm_measured     = false;
            merged.prm_state        = "NODATA:chimera-prm";
            merged.prm_score        = 0.0;
            merged.mutation_kill_rate =
                std::max(reps[0].patch.mutation_kill_rate, reps[1].patch.mutation_kill_rate);
            const double score = std::max(reps[0].score, reps[1].score);
            reps.push_back(Gated{merged, score});
            result.chimera_used = true;
        }
    }

    const auto best = std::max_element(reps.begin(), reps.end(), [](const Gated& a, const Gated& b) {
        if (a.score != b.score) return a.score < b.score;
        return a.patch.id > b.patch.id;
    });

    result.selected      = true;
    result.winning_code  = best->patch.code;
    result.winning_origin = best->patch.id;
    result.score         = best->score;

    std::string canon = "consensus\x1f";
    canon += result.winning_origin;
    canon += '\x1f';
    canon += result.winning_code;
    canon += '\x1f';
    canon += std::to_string(result.score);
    canon += '\x1f';
    canon += result.egraph_equiv_verified ? '1' : '0';
    canon += result.chimera_used ? '1' : '0';
    result.receipt_sha256 = cyber::core::sha256_hex(canon);
    return result;
}

// ---------------------------------------------------------------------------
// HDC signature + normalization
// ---------------------------------------------------------------------------

cyber::hdc::Hv structural_hypervector(std::string_view diagnostic_class,
                                     std::string_view ast_signature) {
    std::vector<cyber::hdc::Hv> parts;
    const auto diag_tokens = token_spans(diagnostic_class);
    parts.reserve(diag_tokens.size() + std::min<std::size_t>(ast_signature.size(), 512));
    std::size_t pos = 0;
    for (const auto& t : diag_tokens) {
        const auto tok = token_text(diagnostic_class, t);
        parts.push_back(cyber::hdc::permute(token_hv(tok, kClassSalt),
                                           (pos++ * kPositionSeed) % cyber::hdc::kHvBits));
    }
    std::size_t ast_count = 0;
    for (const auto& t : token_spans(ast_signature)) {
        if (ast_count++ >= 512) break;
        const auto tok = token_text(ast_signature, t);
        parts.push_back(cyber::hdc::permute(token_hv(tok, kAstSalt),
                                           (pos++ * kPositionSeed) % cyber::hdc::kHvBits));
    }
    if (parts.empty()) return cyber::hdc::Hv{}; // typed absence
    return cyber::hdc::bundle_majority(parts);
}

std::string normalize_diagnostic(std::string_view diagnostic) {
    std::string staged;
    staged.reserve(diagnostic.size());
    std::size_t i = 0;
    while (i < diagnostic.size()) {
        const unsigned char c = static_cast<unsigned char>(diagnostic[i]);
        if (std::isxdigit(c) != 0) {
            std::size_t j = i;
            bool        has_digit = false;
            while (j < diagnostic.size() &&
                   std::isxdigit(static_cast<unsigned char>(diagnostic[j])) != 0) {
                if (std::isdigit(static_cast<unsigned char>(diagnostic[j])) != 0) has_digit = true;
                ++j;
            }
            if (j - i >= 8 && has_digit) {
                staged += "<hex>";
            } else {
                staged.append(diagnostic.substr(i, j - i));
            }
            i = j;
            continue;
        }
        staged.push_back(static_cast<char>(c));
        ++i;
    }

    std::string out;
    out.reserve(staged.size());
    bool pending_space = false;
    for (char c : staged) {
        if (std::isdigit(static_cast<unsigned char>(c)) != 0) {
            if (out.empty() || out.back() != '#') out.push_back('#');
            pending_space = false;
            continue;
        }
        if (std::isspace(static_cast<unsigned char>(c)) != 0) {
            pending_space = true;
            continue;
        }
        if (pending_space && !out.empty()) out.push_back(' ');
        pending_space = false;
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return out;
}

namespace {
bool is_cpp_keyword(std::string_view t) noexcept {
    static constexpr std::string_view kKeywords[] = {
        "alignas", "alignof", "auto", "bool", "break", "case", "catch", "char", "class",
        "const", "constexpr", "continue", "default", "delete", "do", "double", "else",
        "enum", "explicit", "false", "float", "for", "friend", "goto", "if", "inline",
        "int", "long", "namespace", "new", "noexcept", "nullptr", "operator", "override",
        "private", "protected", "public", "return", "short", "signed", "sizeof", "static",
        "struct", "switch", "template", "this", "throw", "true", "try", "typename",
        "union", "unsigned", "using", "virtual", "void", "volatile", "while"};
    for (auto k : kKeywords) {
        if (k == t) return true;
    }
    return false;
}
} // namespace

std::string normalize_ast_signature(std::string_view code) {
    std::string out;
    for (const auto& t : token_spans(code)) {
        const auto tok = token_text(code, t);
        if (tok.empty()) continue;
        if (tok.starts_with("//") || tok.starts_with("/*")) continue;
        std::string mapped;
        const unsigned char first = static_cast<unsigned char>(tok.front());
        if (tok.front() == '"' || tok.front() == '\'') {
            mapped = "STR";
        } else if (std::isdigit(first) != 0) {
            mapped = "NUM";
        } else if (is_word_char(first)) {
            mapped = is_cpp_keyword(tok) ? std::string(tok) : "ID";
        } else {
            mapped = std::string(tok);
        }
        if (!out.empty()) out.push_back(' ');
        out += mapped;
    }
    return out;
}

// ---------------------------------------------------------------------------
// ProceduralSkillRegistry
// ---------------------------------------------------------------------------

bool verify_skill_integrity(const CompiledMicroSkill& skill) {
    return is_hex64(skill.skill_sha256) && skill_identity_sha(skill) == skill.skill_sha256;
}

bool ProceduralSkillRegistry::open(const std::string& db_path, std::string* err) {
    db_path_ = db_path;
    skills_.clear();
    pending_export_.clear();
    std::error_code ec;
    const std::filesystem::path path(db_path);
    if (path.has_parent_path()) std::filesystem::create_directories(path.parent_path(), ec);
    if (ec) {
        if (err) *err = "NODATA:registry-parent-unwritable:" + ec.message();
        db_path_.clear();
        return false;
    }
    std::ifstream in(path);
    if (!in) {
        std::ofstream create(path, std::ios::trunc);
        if (!create) {
            if (err) *err = "NODATA:registry-unwritable";
            db_path_.clear();
            return false;
        }
        create << "CYBER_SKILL_REGISTRY_V1\n";
        return true;
    }
    std::string line;
    if (!std::getline(in, line) || line != "CYBER_SKILL_REGISTRY_V1") {
        if (err) *err = "NODATA:registry-bad-header";
        db_path_.clear();
        return false;
    }
    while (std::getline(in, line)) {
        if (line.empty()) continue;
        const auto f = split_tabs(line);
        if (f.size() != 16) {
            if (err) *err = "NODATA:registry-malformed-record";
            db_path_.clear();
            return false;
        }
        CompiledMicroSkill s;
        s.skill_id             = unescape_field(f[0]);
        s.diagnostic_class     = unescape_field(f[1]);
        if (!hv_from_hex(f[2], &s.structural_hv)) {
            if (err) *err = "NODATA:registry-bad-hv";
            db_path_.clear();
            return false;
        }
        s.pre_pattern_ast      = unescape_field(f[3]);
        s.patch_template       = unescape_field(f[4]);
        s.z3_guard_smt2        = unescape_field(f[5]);
        s.sealed_confirmations = parse_u32(f[6]);
        s.holdout_passes       = parse_u32(f[7]);
        s.holdout_failures     = parse_u32(f[8]);
        s.active_rung3         = f[9] == "1";
        s.retired              = f[10] == "1";
        s.ood_fallbacks        = parse_u32(f[11]);
        s.runtime_failures     = parse_u32(f[12]);
        s.source_receipt_shas  = split_char(f[13], ',');
        s.skill_sha256         = unescape_field(f[14]);
        /* f[15] is the persisted CP95 lower bound (legacy "0" = no holdout). */
        s.cp95_lower_bound     = std::strtod(std::string(f[15]).c_str(), nullptr);
        skills_.push_back(std::move(s));
    }
    return true;
}

bool ProceduralSkillRegistry::save(std::string* err) const {
    if (!is_open()) {
        if (err) *err = "NODATA:registry-not-open";
        return false;
    }
    std::ofstream out(db_path_, std::ios::trunc);
    if (!out) {
        if (err) *err = "NODATA:registry-unwritable";
        return false;
    }
    out << "CYBER_SKILL_REGISTRY_V1\n";
    for (const auto& s : skills_) {
        out << escape_field(s.skill_id) << '\t'
            << escape_field(s.diagnostic_class) << '\t'
            << hv_to_hex(s.structural_hv) << '\t'
            << escape_field(s.pre_pattern_ast) << '\t'
            << escape_field(s.patch_template) << '\t'
            << escape_field(s.z3_guard_smt2) << '\t'
            << s.sealed_confirmations << '\t'
            << s.holdout_passes << '\t'
            << s.holdout_failures << '\t'
            << (s.active_rung3 ? '1' : '0') << '\t'
            << (s.retired ? '1' : '0') << '\t'
            << s.ood_fallbacks << '\t'
            << s.runtime_failures << '\t'
            << escape_field(join(s.source_receipt_shas, ',')) << '\t'
            << escape_field(s.skill_sha256) << '\t'
            << std::to_string(s.cp95_lower_bound) << '\n';
    }
    return static_cast<bool>(out);
}

CompiledMicroSkill* ProceduralSkillRegistry::find_by_id(std::string_view id) {
    for (auto& s : skills_) {
        if (s.skill_id == id) return &s;
    }
    return nullptr;
}

const CompiledMicroSkill* ProceduralSkillRegistry::find_by_id(std::string_view id) const {
    for (const auto& s : skills_) {
        if (s.skill_id == id) return &s;
    }
    return nullptr;
}

CompiledMicroSkill* ProceduralSkillRegistry::find_by_class_and_pattern(
    std::string_view diagnostic_class, std::string_view pre_pattern_ast) {
    for (auto& s : skills_) {
        if (s.diagnostic_class == diagnostic_class && s.pre_pattern_ast == pre_pattern_ast) {
            return &s;
        }
    }
    return nullptr;
}

std::optional<CompiledMicroSkill> ProceduralSkillRegistry::match_active(
    std::string_view diagnostic_class, const cyber::hdc::Hv& query_hv,
    double min_similarity) const {
    return match_active(diagnostic_class, std::string_view{}, query_hv, min_similarity);
}

std::optional<CompiledMicroSkill> ProceduralSkillRegistry::match_active(
    std::string_view diagnostic_class, std::string_view ast_signature,
    const cyber::hdc::Hv& query_hv, double min_similarity) const {
    const auto lookup =
        match_active_typed(diagnostic_class, ast_signature, query_hv, min_similarity);
    if (!lookup.matched) return std::nullopt;
    return lookup.skill;
}

SkillLookup ProceduralSkillRegistry::match_active_typed(std::string_view diagnostic_class,
                                                        std::string_view ast_signature,
                                                        const cyber::hdc::Hv& query_hv,
                                                        double min_similarity) const {
    SkillLookup out;
    if (hv_is_zero(query_hv)) {
        out.nodata_reason = "NODATA:skill-ood-fallback";
        return out;
    }
    for (const auto& s : skills_) {
        if (s.retired || !s.active_rung3) continue;
        if (s.diagnostic_class != diagnostic_class) continue;
        if (!ast_signature.empty() && s.pre_pattern_ast != ast_signature) continue;
        const double sim = cyber::hdc::similarity(s.structural_hv, query_hv);
        if (sim < min_similarity) continue;
        if (!out.matched || sim > out.similarity ||
            (sim == out.similarity && s.skill_id < out.skill.skill_id)) {
            out.matched      = true;
            out.skill        = s;
            out.similarity   = sim;
            out.nodata_reason.clear();
        }
    }
    if (!out.matched) out.nodata_reason = "NODATA:skill-ood-fallback";
    return out;
}

SkillDispatch ProceduralSkillRegistry::dispatch_zero_token(std::string_view diagnostic_class,
                                                           std::string_view ast_signature,
                                                           const cyber::hdc::Hv& query_hv,
                                                           double min_similarity) {
    SkillDispatch out;
    const auto lookup =
        match_active_typed(diagnostic_class, ast_signature, query_hv, min_similarity);
    if (!lookup.matched) {
        out.nodata_reason = lookup.nodata_reason;
        for (auto& s : skills_) {
            if (s.active_rung3 && !s.retired && s.diagnostic_class == diagnostic_class) {
                ++s.ood_fallbacks;
            }
        }
        return out;
    }
    out.matched        = true;
    out.skill_id       = lookup.skill.skill_id;
    out.patch_template = lookup.skill.patch_template;
    out.llm_tokens     = 0; // compiled C++23 micro-skill: no model call
    return out;
}

CompileOutcome ProceduralSkillRegistry::ingest_sealed_trace(
    const cyber::distill::DistillTuple& tuple, cyber::umem::UniversalMemory& umem,
    cyber::ann::HnswIndex& recipe_hnsw, const std::filesystem::path& distill_dir) {
    CompileOutcome out;

    if (!cyber::distill::is_exportable_rights(tuple.rights_class)) {
        out.reason = "NODATA:rights-not-cleared";
        return out;
    }
    const std::string* texts[] = {&tuple.receipt_sha256, &tuple.commit_hash, &tuple.rights_class,
                                  &tuple.prompt_context, &tuple.mag_focus,
                                  &tuple.verified_diff, &tuple.refused_diff,
                                  &tuple.oracle_diag, &tuple.producer_plane, &tuple.judge_plane};
    for (const auto* text : texts) {
        if (cyber::distill::has_secret(*text)) {
            out.reason = "NODATA:secret-bearing";
            return out;
        }
    }
    if (!is_hex64(tuple.receipt_sha256) || tuple.commit_hash.empty()) {
        out.reason = "NODATA:unsealed";
        return out;
    }
    if (!tuple.producer_plane.empty() && tuple.producer_plane == tuple.judge_plane) {
        out.reason = "NODATA:producer-equals-judge";
        return out;
    }

    const std::string diag = normalize_diagnostic(tuple.oracle_diag);
    const std::string ast =
        normalize_ast_signature(tuple.refused_diff.empty() ? tuple.prompt_context
                                                           : tuple.refused_diff);
    if (diag.empty() || ast.empty()) {
        out.reason = "NODATA:unclassifiable-trace";
        return out;
    }
    const cyber::hdc::Hv hv = structural_hypervector(diag, ast);
    const auto split = cyber::distill::split_for_commit(tuple.commit_hash);

    if (split == cyber::distill::Split::Holdout) {
        /* A holdout commit only evaluates: it never trains, indexes or exports. */
        auto* existing = find_by_class_and_pattern(diag, ast);
        if (existing == nullptr) {
            out.reason = "NODATA:holdout-no-skill";
            return out;
        }
        out.compiled_skill = true;
        out.skill_id       = existing->skill_id;
        if (tuple.verified_diff == existing->patch_template) {
            ++existing->holdout_passes;
            out.reason = "HOLDOUT-PASS";
        } else {
            ++existing->holdout_failures;
            out.reason = existing->holdout_failures + existing->runtime_failures >=
                                 kAutoRetireFailures
                             ? "RETIRED"
                             : "HOLDOUT-FAIL";
            if (existing->holdout_failures + existing->runtime_failures >=
                kAutoRetireFailures) {
                existing->active_rung3 = false;
                existing->retired      = true;
            }
        }
        out.holdout_failures = existing->holdout_failures;
        /* The exact CP95 bound is recomputed from the disjoint holdout
         * outcomes, then the promotion gate is re-evaluated. */
        existing->cp95_lower_bound =
            cp95_of(existing->holdout_passes, existing->holdout_failures);
        if (promotion_ready(*existing)) {
            existing->active_rung3 = true;
            out.promoted_rung3     = true;
            out.reason             = "PROMOTED";
        }
        std::string err;
        save(&err);
        return out;
    }

    auto* skill = find_by_class_and_pattern(diag, ast);
    if (skill == nullptr) {
        CompiledMicroSkill s;
        s.skill_id             = skill_id_for(diag, ast);
        s.diagnostic_class     = diag;
        s.structural_hv        = hv;
        s.pre_pattern_ast      = ast;
        s.patch_template       = tuple.verified_diff;
        s.sealed_confirmations = 0;
        skills_.push_back(std::move(s));
        skill = &skills_.back();
    }

    const bool already_seen =
        std::find(skill->source_receipt_shas.begin(), skill->source_receipt_shas.end(),
                  tuple.receipt_sha256) != skill->source_receipt_shas.end();
    if (already_seen) {
        out.compiled_skill       = true;
        out.skill_id             = skill->skill_id;
        out.reason               = "DUPLICATE";
        out.sealed_confirmations = skill->sealed_confirmations;
        out.holdout_failures     = skill->holdout_failures;
        return out;
    }
    skill->source_receipt_shas.push_back(tuple.receipt_sha256);
    ++skill->sealed_confirmations;

    bool promoted = false;
    if (promotion_ready(*skill)) {
        skill->active_rung3 = true;
        promoted            = true;
    }
    skill->skill_sha256 = skill_identity_sha(*skill);

    out.compiled_skill       = true;
    out.promoted_rung3       = promoted;
    out.skill_id             = skill->skill_id;
    out.sealed_confirmations = skill->sealed_confirmations;
    out.holdout_failures     = skill->holdout_failures;
    out.reason = promoted ? "PROMOTED" : "COMPILED";

    /* Tier S0/S1/S2: export every train tuple seen so far.  Holdouts never
     * enter pending_export_. */
    pending_export_.push_back(tuple);
    const auto manifest = cyber::distill::export_and_index(distill_dir, pending_export_,
                                                           umem, recipe_hnsw);
    out.export_nodata = manifest.nodata;

    std::string err;
    save(&err);
    (void)err;
    return out;
}

bool ProceduralSkillRegistry::record_outcome(std::string_view skill_id, bool verified_ok) {
    auto* skill = find_by_id(skill_id);
    if (skill == nullptr) return false;
    if (!verified_ok) {
        ++skill->runtime_failures;
        if (skill->holdout_failures + skill->runtime_failures >= kAutoRetireFailures) {
            skill->active_rung3 = false;
            skill->retired      = true;
        }
        std::string err;
        save(&err);
    }
    return true;
}

std::vector<CompiledMicroSkill> ProceduralSkillRegistry::skills() const {
    std::vector<CompiledMicroSkill> out = skills_;
    std::sort(out.begin(), out.end(), [](const CompiledMicroSkill& a, const CompiledMicroSkill& b) {
        return a.skill_id < b.skill_id;
    });
    return out;
}

std::size_t ProceduralSkillRegistry::active_count() const noexcept {
    std::size_t n = 0;
    for (const auto& s : skills_) {
        if (s.active_rung3 && !s.retired) ++n;
    }
    return n;
}

void ProceduralSkillRegistry::clear() noexcept {
    skills_.clear();
    pending_export_.clear();
}

} // namespace cyber::iso
