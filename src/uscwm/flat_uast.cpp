// USCWM P1 (Plan 31 §4.3, Appendix J.1, REQ-31-19):
// FlatUast SoA + AVX2 structural byte pre-scanner + scoped complexity.
//
// Zero <regex>: the builder is a single byte pass with a keyword table and a
// brace-scope stack. Nesting is the stack height, so it strictly decrements on
// scope exit (the repo-awareness monotonic-nesting bug this lane fixes).

#include "cyber/flat_uast.hpp"

#include <algorithm>
#include <cstring>
#include <string_view>

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#define CYBER_FLAT_UAST_X86 1
#endif

namespace cyber::uscwm {

/* ============================================================================
 * FlatUast SoA
 * ========================================================================== */

const char* to_string(UastKind kind) noexcept {
    switch (kind) {
        case UastKind::Root: return "Root";
        case UastKind::Func: return "Func";
        case UastKind::If: return "If";
        case UastKind::Else: return "Else";
        case UastKind::Loop: return "Loop";
        case UastKind::Switch: return "Switch";
        case UastKind::Catch: return "Catch";
        case UastKind::LogicalOp: return "LogicalOp";
        case UastKind::Call: return "Call";
        case UastKind::Return: return "Return";
        case UastKind::Assign: return "Assign";
        case UastKind::Block: return "Block";
        case UastKind::Decl: return "Decl";
    }
    return "Unknown";
}

namespace {

// A node that owns a brace-delimited scope. Root is excluded: depth is measured
// relative to the translation unit, so a top-level construct is nesting 0.
bool opens_scope(UastKind kind) noexcept {
    switch (kind) {
        case UastKind::Func:
        case UastKind::If:
        case UastKind::Else:
        case UastKind::Loop:
        case UastKind::Switch:
        case UastKind::Catch:
        case UastKind::Block:
            return true;
        default:
            return false;
    }
}

}  // namespace

void FlatUast::clear() noexcept {
    kind.clear();
    parent.clear();
    depth.clear();
    span_start.clear();
    span_end.clear();
    token_hash.clear();
}

void FlatUast::reserve(std::size_t n) {
    kind.reserve(n);
    parent.reserve(n);
    depth.reserve(n);
    span_start.reserve(n);
    span_end.reserve(n);
    token_hash.reserve(n);
}

std::uint32_t FlatUast::push_node(UastKind k, std::uint32_t parent_idx, std::uint32_t start,
                                 std::uint32_t end, std::uint64_t hash) {
    const std::uint32_t idx = static_cast<std::uint32_t>(kind.size());
    std::uint8_t depth_val = 0;
    if (idx == 0) {
        parent_idx = 0;
    } else {
        if (parent_idx >= idx) parent_idx = 0;
        depth_val = static_cast<std::uint8_t>(std::min<std::uint32_t>(255u, depth[parent_idx] + 1u));
    }
    kind.push_back(k);
    parent.push_back(parent_idx);
    depth.push_back(depth_val);
    span_start.push_back(start);
    span_end.push_back(end);
    token_hash.push_back(hash);
    return idx;
}

bool FlatUast::validate() const noexcept {
    const std::size_t n = kind.size();
    if (parent.size() != n || depth.size() != n || span_start.size() != n ||
        span_end.size() != n || token_hash.size() != n) {
        return false;
    }
    if (n == 0) return true;
    if (parent[0] != 0) return false;
    for (std::size_t i = 1; i < n; ++i) {
        if (parent[i] >= i) return false;
        if (span_start[i] < span_start[i - 1]) return false;
        if (span_end[i] < span_start[i]) return false;
    }
    return span_end[0] >= span_start[0];
}

void derive_depths(FlatUast& ast) noexcept {
    std::vector<std::uint32_t> ends;
    ends.reserve(16);
    for (std::size_t i = 0; i < ast.kind.size(); ++i) {
        const std::uint32_t start = ast.span_start[i];
        while (!ends.empty() && start >= ends.back()) ends.pop_back();
        ast.depth[i] = static_cast<std::uint8_t>(std::min<std::size_t>(255, ends.size()));
        if (opens_scope(ast.kind[i]) && ast.span_end[i] > start) ends.push_back(ast.span_end[i]);
    }
}

/* ============================================================================
 * Structural byte pre-scanner
 * ========================================================================== */

std::uint64_t ByteClassCounts::total() const noexcept {
    return open_brace + close_brace + open_paren + close_paren + open_bracket + close_bracket +
           semicolon + comma;
}

bool avx2_available() noexcept {
#if defined(CYBER_FLAT_UAST_X86) && (defined(__GNUC__) || defined(__clang__))
    __builtin_cpu_init();
    return __builtin_cpu_supports("avx2") != 0;
#else
    return false;
#endif
}

ByteClassCounts structural_scan_scalar(const std::uint8_t* data, std::size_t len) noexcept {
    ByteClassCounts c{};
    if (data == nullptr) return c;
    for (std::size_t i = 0; i < len; ++i) {
        switch (data[i]) {
            case '{': ++c.open_brace; break;
            case '}': ++c.close_brace; break;
            case '(': ++c.open_paren; break;
            case ')': ++c.close_paren; break;
            case '[': ++c.open_bracket; break;
            case ']': ++c.close_bracket; break;
            case ';': ++c.semicolon; break;
            case ',': ++c.comma; break;
            default: break;
        }
    }
    return c;
}

#if defined(CYBER_FLAT_UAST_X86)
__attribute__((noinline, target("avx2")))
static ByteClassCounts structural_scan_avx2_kernel(const std::uint8_t* data,
                                                   std::size_t len) noexcept {
    ByteClassCounts c{};
    const __m256i v_ob = _mm256_set1_epi8('{');
    const __m256i v_cb = _mm256_set1_epi8('}');
    const __m256i v_op = _mm256_set1_epi8('(');
    const __m256i v_cp = _mm256_set1_epi8(')');
    const __m256i v_ok = _mm256_set1_epi8('[');
    const __m256i v_ck = _mm256_set1_epi8(']');
    const __m256i v_sc = _mm256_set1_epi8(';');
    const __m256i v_cm = _mm256_set1_epi8(',');

    std::size_t i = 0;
    for (; i + 32 <= len; i += 32) {
        const __m256i chunk = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(data + i));
        c.open_brace += static_cast<std::uint32_t>(
            __builtin_popcount(static_cast<std::uint32_t>(
                _mm256_movemask_epi8(_mm256_cmpeq_epi8(chunk, v_ob)))));
        c.close_brace += static_cast<std::uint32_t>(
            __builtin_popcount(static_cast<std::uint32_t>(
                _mm256_movemask_epi8(_mm256_cmpeq_epi8(chunk, v_cb)))));
        c.open_paren += static_cast<std::uint32_t>(
            __builtin_popcount(static_cast<std::uint32_t>(
                _mm256_movemask_epi8(_mm256_cmpeq_epi8(chunk, v_op)))));
        c.close_paren += static_cast<std::uint32_t>(
            __builtin_popcount(static_cast<std::uint32_t>(
                _mm256_movemask_epi8(_mm256_cmpeq_epi8(chunk, v_cp)))));
        c.open_bracket += static_cast<std::uint32_t>(
            __builtin_popcount(static_cast<std::uint32_t>(
                _mm256_movemask_epi8(_mm256_cmpeq_epi8(chunk, v_ok)))));
        c.close_bracket += static_cast<std::uint32_t>(
            __builtin_popcount(static_cast<std::uint32_t>(
                _mm256_movemask_epi8(_mm256_cmpeq_epi8(chunk, v_ck)))));
        c.semicolon += static_cast<std::uint32_t>(
            __builtin_popcount(static_cast<std::uint32_t>(
                _mm256_movemask_epi8(_mm256_cmpeq_epi8(chunk, v_sc)))));
        c.comma += static_cast<std::uint32_t>(
            __builtin_popcount(static_cast<std::uint32_t>(
                _mm256_movemask_epi8(_mm256_cmpeq_epi8(chunk, v_cm)))));
    }
    // Scalar tail (and the only path for len < 32).
    const ByteClassCounts tail = structural_scan_scalar(data + i, len - i);
    c.open_brace += tail.open_brace;
    c.close_brace += tail.close_brace;
    c.open_paren += tail.open_paren;
    c.close_paren += tail.close_paren;
    c.open_bracket += tail.open_bracket;
    c.close_bracket += tail.close_bracket;
    c.semicolon += tail.semicolon;
    c.comma += tail.comma;
    return c;
}
#endif

ByteClassCounts structural_scan_avx2(const std::uint8_t* data, std::size_t len) noexcept {
#if defined(CYBER_FLAT_UAST_X86)
    if (!avx2_available()) return structural_scan_scalar(data, len);
    if (data == nullptr) return ByteClassCounts{};
    return structural_scan_avx2_kernel(data, len);
#else
    return structural_scan_scalar(data, len);
#endif
}

ByteClassCounts structural_scan(const std::uint8_t* data, std::size_t len) noexcept {
    if (avx2_available()) return structural_scan_avx2(data, len);
    return structural_scan_scalar(data, len);
}

/* ============================================================================
 * Zero-regex FlatUast builder
 * ========================================================================== */

namespace {

constexpr std::uint64_t kFnvOffset = 1469598103934665603ull;
constexpr std::uint64_t kFnvPrime = 1099511628211ull;

std::uint64_t fnv1a(const std::uint8_t* data, std::size_t len) noexcept {
    std::uint64_t h = kFnvOffset;
    if (data == nullptr) return h;
    for (std::size_t i = 0; i < len; ++i) {
        h ^= data[i];
        h *= kFnvPrime;
    }
    return h;
}

bool is_ident_start(std::uint8_t c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

bool is_ident_cont(std::uint8_t c) noexcept {
    return is_ident_start(c) || (c >= '0' && c <= '9');
}

UastKind keyword_kind(std::string_view tok) noexcept {
    if (tok == "if") return UastKind::If;
    if (tok == "else") return UastKind::Else;
    if (tok == "for" || tok == "while" || tok == "do" || tok == "loop") return UastKind::Loop;
    if (tok == "switch" || tok == "match") return UastKind::Switch;
    if (tok == "catch" || tok == "except") return UastKind::Catch;
    if (tok == "return") return UastKind::Return;
    if (tok == "fn" || tok == "func" || tok == "function" || tok == "def") return UastKind::Func;
    if (tok == "struct" || tok == "class" || tok == "namespace" || tok == "impl") {
        return UastKind::Block;
    }
    if (tok == "let" || tok == "var" || tok == "const" || tok == "int" || tok == "auto") {
        return UastKind::Decl;
    }
    return UastKind::Call;  // an identifier followed by '(' is promoted to Call
}

}  // namespace

FlatUast build_flat_uast(const std::uint8_t* data, std::size_t len) {
    FlatUast ast;
    if (data == nullptr) return ast;

    const std::uint32_t end32 = len > 0xFFFFFFFFull ? 0xFFFFFFFFu : static_cast<std::uint32_t>(len);
    ast.reserve(64);
    ast.push_node(UastKind::Root, 0, 0, end32, fnv1a(data, len));

    std::vector<std::uint32_t> scope_stack;  // node indices that own an open brace
    scope_stack.reserve(16);
    std::uint32_t pending_scope = 0xFFFFFFFFu;  // last scope keyword awaiting its '{'
    std::uint32_t paren_depth = 0;              // ';' inside for(...) must not clear it

    auto current_parent = [&]() -> std::uint32_t {
        return scope_stack.empty() ? 0u : scope_stack.back();
    };

    std::size_t i = 0;
    while (i < len) {
        const std::uint8_t c = data[i];

        if (c == '{') {
            const std::uint32_t anchor =
                pending_scope != 0xFFFFFFFFu ? pending_scope : current_parent();
            scope_stack.push_back(anchor);
            pending_scope = 0xFFFFFFFFu;
            ++i;
            continue;
        }
        if (c == '}') {
            if (!scope_stack.empty()) {
                const std::uint32_t anchor = scope_stack.back();
                ast.span_end[anchor] = static_cast<std::uint32_t>(
                    std::min<std::size_t>(i + 1, 0xFFFFFFFFull));
                scope_stack.pop_back();
            }
            pending_scope = 0xFFFFFFFFu;
            ++i;
            continue;
        }
        if (c == ';') {
            if (paren_depth == 0) pending_scope = 0xFFFFFFFFu;
            ++i;
            continue;
        }
        if (c == '(') {
            ++paren_depth;
            ++i;
            continue;
        }
        if (c == ')') {
            if (paren_depth > 0) --paren_depth;
            ++i;
            continue;
        }
        if (c == '&' && i + 1 < len && data[i + 1] == '&') {
            const std::uint32_t idx = ast.push_node(
                UastKind::LogicalOp, current_parent(), static_cast<std::uint32_t>(i),
                static_cast<std::uint32_t>(i + 2), fnv1a(data + i, 2));
            ast.depth[idx] = static_cast<std::uint8_t>(std::min<std::size_t>(255, scope_stack.size()));
            i += 2;
            continue;
        }
        if (c == '|' && i + 1 < len && data[i + 1] == '|') {
            const std::uint32_t idx = ast.push_node(
                UastKind::LogicalOp, current_parent(), static_cast<std::uint32_t>(i),
                static_cast<std::uint32_t>(i + 2), fnv1a(data + i, 2));
            ast.depth[idx] = static_cast<std::uint8_t>(std::min<std::size_t>(255, scope_stack.size()));
            i += 2;
            continue;
        }
        if (c == '=' && (i + 1 >= len || data[i + 1] != '=')) {
            const std::uint32_t idx = ast.push_node(
                UastKind::Assign, current_parent(), static_cast<std::uint32_t>(i),
                static_cast<std::uint32_t>(i + 1), fnv1a(data + i, 1));
            ast.depth[idx] = static_cast<std::uint8_t>(std::min<std::size_t>(255, scope_stack.size()));
            ++i;
            continue;
        }
        if (is_ident_start(c)) {
            std::size_t j = i + 1;
            while (j < len && is_ident_cont(data[j])) ++j;
            const std::string_view tok(reinterpret_cast<const char*>(data + i), j - i);
            UastKind k = keyword_kind(tok);
            if (k == UastKind::Call) {
                std::size_t la = j;
                while (la < len && (data[la] == ' ' || data[la] == '\t' || data[la] == '\n' ||
                                    data[la] == '\r')) {
                    ++la;
                }
                if (la >= len || data[la] != '(') {
                    i = j;  // plain identifier: no node
                    continue;
                }
            }
            const std::uint32_t idx = ast.push_node(
                k, current_parent(), static_cast<std::uint32_t>(i), static_cast<std::uint32_t>(j),
                fnv1a(data + i, j - i));
            ast.depth[idx] = static_cast<std::uint8_t>(std::min<std::size_t>(255, scope_stack.size()));
            if (opens_scope(k)) pending_scope = idx;
            i = j;
            continue;
        }
        ++i;
    }
    return ast;
}

/* ============================================================================
 * Scoped complexity
 * ========================================================================== */

ComplexityMetrics compute_scoped_complexity(const FlatUast& ast) noexcept {
    ComplexityMetrics m{};
    std::vector<std::uint32_t> ends;
    ends.reserve(16);
    for (std::size_t i = 0; i < ast.kind.size(); ++i) {
        const std::uint32_t start = ast.span_start[i];
        // Strict pop: a node that starts at or after the enclosing end is not
        // inside it any more. This is the fix for monotonic nesting.
        while (!ends.empty() && start >= ends.back()) ends.pop_back();
        const std::uint32_t nesting = static_cast<std::uint32_t>(ends.size());
        if (nesting > m.max_nesting) m.max_nesting = nesting;

        switch (ast.kind[i]) {
            case UastKind::If:
            case UastKind::Loop:
            case UastKind::Switch:
            case UastKind::Catch:
                ++m.mccabe_cc;
                m.cognitive_cc += 1u + nesting;
                break;
            case UastKind::LogicalOp:
                ++m.mccabe_cc;
                ++m.cognitive_cc;
                break;
            case UastKind::Return:
                ++m.return_count;
                break;
            default:
                break;
        }
        if (opens_scope(ast.kind[i]) && ast.span_end[i] > start) ends.push_back(ast.span_end[i]);
    }
    return m;
}

}  // namespace cyber::uscwm
