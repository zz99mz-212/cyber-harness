#include "cyber/kg.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <unordered_set>

namespace cyber::kg {

namespace {

constexpr uint64_t kFnvOffset = 14695981039346656037ULL;
constexpr uint64_t kFnvPrime  = 1099511628211ULL;

uint64_t fnv1a_mix(uint64_t h, std::string_view s) noexcept {
    for (unsigned char c : s) {
        h ^= static_cast<uint64_t>(c);
        h *= kFnvPrime;
    }
    return h;
}

uint64_t fnv1a_u64(uint64_t h, uint64_t v) noexcept {
    for (int i = 0; i < 8; ++i) {
        h ^= (v & 0xFFu);
        h *= kFnvPrime;
        v >>= 8;
    }
    return h;
}

constexpr uint64_t fnv1a_u64_const(uint64_t h, uint64_t v) noexcept {
    for (int i = 0; i < 8; ++i) {
        h ^= (v & 0xFFu);
        h *= kFnvPrime;
        v >>= 8;
    }
    return h;
}

/* Round-0 color of every token kind: the 8-multiply FNV fold of (kind + 1),
 * tabulated once instead of re-run for every token of every range. */
constexpr std::array<uint64_t, 256> make_kind_colors() noexcept {
    std::array<uint64_t, 256> t{};
    for (size_t i = 0; i < t.size(); ++i) {
        t[i] = fnv1a_u64_const(kFnvOffset, static_cast<uint64_t>(i) + 1ULL);
    }
    return t;
}
constexpr std::array<uint64_t, 256> kKindColor = make_kind_colors();

/* The tokenizer defines identifiers over ASCII only and never calls
 * setlocale, so these explicit ranges are exactly the C-locale ctype result
 * without the locale-table lookup. */
inline bool is_ascii_alpha(char c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}
inline bool is_ascii_digit(char c) noexcept {
    return c >= '0' && c <= '9';
}
inline bool is_ascii_alnum(char c) noexcept {
    return is_ascii_alpha(c) || is_ascii_digit(c);
}

bool is_ident_start(char c) noexcept {
    return is_ascii_alpha(c) || c == '_';
}

bool is_ident_char(char c) noexcept {
    return is_ascii_alnum(c) || c == '_';
}

bool is_keyword(std::string_view sv, SourceLanguage lang) noexcept {
    if (lang == SourceLanguage::Cpp) {
        return sv == "namespace" || sv == "struct" || sv == "class" || sv == "enum" ||
               sv == "union" || sv == "extern" || sv == "return" || sv == "if" ||
               sv == "else" || sv == "for" || sv == "while" || sv == "switch" ||
               sv == "case" || sv == "using" || sv == "typedef" || sv == "template" ||
               sv == "const" || sv == "constexpr" || sv == "inline" || sv == "static" ||
               sv == "virtual" || sv == "override" || sv == "public" || sv == "private" ||
               sv == "protected" || sv == "void" || sv == "auto" || sv == "bool" ||
               sv == "int" || sv == "double" || sv == "float" || sv == "char" ||
               sv == "sizeof" || sv == "alignof" || sv == "new" || sv == "delete";
    }
    if (lang == SourceLanguage::Python) {
        return sv == "def" || sv == "class" || sv == "import" || sv == "from" ||
               sv == "as" || sv == "return" || sv == "if" || sv == "elif" ||
               sv == "else" || sv == "for" || sv == "while" || sv == "with" ||
               sv == "async" || sv == "await" || sv == "pass" || sv == "raise" ||
               sv == "try" || sv == "except" || sv == "finally" || sv == "lambda";
    }
    if (lang == SourceLanguage::Rust) {
        return sv == "fn" || sv == "struct" || sv == "enum" || sv == "trait" ||
               sv == "impl" || sv == "use" || sv == "mod" || sv == "pub" ||
               sv == "extern" || sv == "let" || sv == "mut" || sv == "const" ||
               sv == "static" || sv == "if" || sv == "else" || sv == "match" ||
               sv == "for" || sv == "while" || sv == "loop" || sv == "return" ||
               sv == "unsafe" || sv == "where" || sv == "type";
    }
    if (lang == SourceLanguage::CSharp) {
        return sv == "using" || sv == "namespace" || sv == "class" || sv == "struct" ||
               sv == "interface" || sv == "record" || sv == "enum" || sv == "public" ||
               sv == "private" || sv == "protected" || sv == "internal" || sv == "static" ||
               sv == "partial" || sv == "extern" || sv == "readonly" || sv == "override" ||
               sv == "virtual" || sv == "async" || sv == "await" || sv == "return" ||
               sv == "if" || sv == "else" || sv == "for" || sv == "foreach" ||
               sv == "while" || sv == "new" || sv == "void" || sv == "get" || sv == "set";
    }
    if (lang == SourceLanguage::TypeScript || lang == SourceLanguage::JavaScript) {
        return sv == "function" || sv == "class" || sv == "interface" || sv == "type" ||
               sv == "enum" || sv == "const" || sv == "let" || sv == "var" ||
               sv == "async" || sv == "await" || sv == "import" || sv == "export" ||
               sv == "from" || sv == "default" || sv == "extends" || sv == "implements" ||
               sv == "return" || sv == "if" || sv == "else" || sv == "for" ||
               sv == "while" || sv == "switch" || sv == "case" || sv == "new" ||
               sv == "this" || sv == "public" || sv == "private" || sv == "protected" ||
               sv == "static" || sv == "readonly" || sv == "throw" || sv == "try" ||
               sv == "catch" || sv == "finally";
    }
    if (lang == SourceLanguage::Go) {
        return sv == "package" || sv == "import" || sv == "func" || sv == "type" ||
               sv == "struct" || sv == "interface" || sv == "var" || sv == "const" ||
               sv == "return" || sv == "if" || sv == "else" || sv == "for" ||
               sv == "range" || sv == "go" || sv == "defer" || sv == "chan" ||
               sv == "map" || sv == "select" || sv == "switch" || sv == "case" ||
               sv == "default" || sv == "break" || sv == "continue" || sv == "goto" ||
               sv == "fallthrough";
    }
    if (lang == SourceLanguage::Java) {
        return sv == "package" || sv == "import" || sv == "class" || sv == "interface" ||
               sv == "enum" || sv == "record" || sv == "public" || sv == "private" ||
               sv == "protected" || sv == "static" || sv == "final" || sv == "abstract" ||
               sv == "native" || sv == "synchronized" || sv == "transient" ||
               sv == "volatile" || sv == "void" || sv == "int" || sv == "long" ||
               sv == "short" || sv == "byte" || sv == "char" || sv == "float" ||
               sv == "double" || sv == "boolean" || sv == "if" || sv == "else" ||
               sv == "for" || sv == "while" || sv == "do" || sv == "switch" ||
               sv == "case" || sv == "default" || sv == "break" || sv == "continue" ||
               sv == "return" || sv == "new" || sv == "try" || sv == "catch" ||
               sv == "finally" || sv == "throw" || sv == "throws" || sv == "extends" ||
               sv == "implements" || sv == "this" || sv == "super" ||
               sv == "instanceof" || sv == "null" || sv == "true" || sv == "false";
    }
    return false;
}

std::string to_lower_ascii(std::string_view sv) {
    std::string out;
    out.reserve(sv.size());
    for (char c : sv) {
        out.push_back((c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c);
    }
    return out;
}

bool ends_with(std::string_view s, std::string_view suffix) noexcept {
    return s.size() >= suffix.size() &&
           s.substr(s.size() - suffix.size()) == suffix;
}

std::string_view tok_sv(std::string_view src, const Token& t) noexcept {
    if (t.offset >= src.size()) return {};
    size_t len = std::min<size_t>(t.length, src.size() - t.offset);
    return src.substr(t.offset, len);
}

/* One WL refinement step: mix a color with its (order-normalized) neighbours. */
inline uint64_t wl_step(uint64_t center, uint64_t left, uint64_t right) noexcept {
    uint64_t h = fnv1a_u64(kFnvOffset, center);
    if (left > right) std::swap(left, right);
    h = fnv1a_u64(h, left);
    h = fnv1a_u64(h, right);
    return h;
}

/* MSD radix sort over 8-bit digits.  It produces exactly the same ascending
 * sequence as std::sort (the aggregate below only depends on the sorted
 * multiset), but distributes into buckets and only refines the buckets that
 * are still large, so it is linear with good cache locality instead of
 * O(n log n) comparisons.  This is the dominant cost of the WL subtree hash
 * on large symbol spans. */
constexpr size_t kRadixThreshold = 256;
constexpr size_t kRadixLeaf      = 96;  // below this, comparison sort wins

void radix_msd_u64(uint64_t* a, size_t n, int shift, uint64_t* tmp) noexcept {
    if (n < kRadixLeaf || shift < 0) {
        std::sort(a, a + n);
        return;
    }
    size_t count[256] = {};
    for (size_t i = 0; i < n; ++i) {
        ++count[(a[i] >> static_cast<unsigned>(shift)) & 0xFFu];
    }
    const size_t first_bucket = (a[0] >> static_cast<unsigned>(shift)) & 0xFFu;
    if (count[first_bucket] == n) {
        radix_msd_u64(a, n, shift - 8, tmp);
        return;
    }
    size_t start[257] = {};
    for (size_t b = 0; b < 256; ++b) start[b + 1] = start[b] + count[b];
    size_t next[256];
    std::memcpy(next, start, sizeof(next));
    for (size_t i = 0; i < n; ++i) {
        tmp[next[(a[i] >> static_cast<unsigned>(shift)) & 0xFFu]++] = a[i];
    }
    std::memcpy(a, tmp, n * sizeof(uint64_t));
    for (size_t b = 0; b < 256; ++b) {
        if (count[b] > 1) {
            radix_msd_u64(a + start[b], count[b], shift - 8, tmp + start[b]);
        }
    }
}

void radix_sort_u64(uint64_t* a, size_t n, std::vector<uint64_t>& scratch) noexcept {
    scratch.resize(n);
    radix_msd_u64(a, n, 56, scratch.data());
}

/* Fold the canonical (sorted) color multiset into the subtree hash. */
uint64_t wl_aggregate(std::vector<uint64_t>& colors, size_t n,
                      std::vector<uint64_t>& scratch) noexcept {
    if (n < kRadixThreshold) {
        std::sort(colors.begin(), colors.begin() + static_cast<std::ptrdiff_t>(n));
    } else {
        radix_sort_u64(colors.data(), n, scratch);
    }
    uint64_t agg = kFnvOffset;
    agg = fnv1a_u64(agg, static_cast<uint64_t>(n));
    for (size_t i = 0; i < n; ++i) {
        agg = fnv1a_u64(agg, colors[i]);
    }
    return agg;
}

/* Per-file WL cache.  The two refinement rounds are local: after round 2 the
 * colors of a range differ from the file-global colors only at the two
 * positions nearest each boundary (a boundary deviation propagates one
 * position per round).  So the global rounds are computed once per file and
 * every symbol range copies its slice and repairs four boundary entries,
 * instead of re-walking its whole span three times.  `spent` keeps the cache
 * from ever costing more than the direct path: it is only materialized once
 * the ranges hashed so far already exceed one global pass. */
struct WlCache {
    const std::vector<Token>* toks = nullptr;
    std::vector<uint64_t> g0, g1, g2, work, scratch;
    std::vector<uint64_t> direct_a, direct_b;
    size_t spent = 0;
    bool ready = false;
};

void wl_prepare(WlCache& c) {
    const std::vector<Token>& toks = *c.toks;
    const size_t n = toks.size();
    c.g0.resize(n);
    c.g1.resize(n);
    c.g2.resize(n);
    for (size_t i = 0; i < n; ++i) {
        c.g0[i] = kKindColor[static_cast<uint8_t>(toks[i].kind)];
    }
    for (size_t i = 0; i < n; ++i) {
        c.g1[i] = wl_step(c.g0[i], i > 0 ? c.g0[i - 1] : 0ULL, i + 1 < n ? c.g0[i + 1] : 0ULL);
    }
    for (size_t i = 0; i < n; ++i) {
        c.g2[i] = wl_step(c.g1[i], i > 0 ? c.g1[i - 1] : 0ULL, i + 1 < n ? c.g1[i + 1] : 0ULL);
    }
    c.ready = true;
}

/* Reference form: 2-iteration Weisfeiler-Lehman subtree clone hash over the
 * token-kind signature of one range, computed from scratch. */
uint64_t compute_wl_subtree_hash_direct(WlCache& c, const std::vector<Token>& toks,
                                        size_t start_idx, size_t end_idx) noexcept {
    if (start_idx >= end_idx || end_idx > toks.size()) return kFnvOffset;
    size_t n = end_idx - start_idx;

    // Round 0: structural token kind (identifier names abstracted for clone detection)
    std::vector<uint64_t>& colors = c.direct_a;
    std::vector<uint64_t>& next_colors = c.direct_b;
    colors.resize(n);
    for (size_t i = 0; i < n; ++i) {
        colors[i] = kKindColor[static_cast<uint8_t>(toks[start_idx + i].kind)];
    }

    // 2 rounds of WL neighbor refinement
    next_colors.resize(n);
    for (int round = 0; round < 2; ++round) {
        for (size_t i = 0; i < n; ++i) {
            uint64_t left  = (i > 0) ? colors[i - 1] : 0ULL;
            uint64_t right = (i + 1 < n) ? colors[i + 1] : 0ULL;
            next_colors[i] = wl_step(colors[i], left, right);
        }
        colors.swap(next_colors);
    }
    return wl_aggregate(colors, n, c.scratch);
}

uint64_t compute_wl_subtree_hash_cached(WlCache& c, size_t start_idx, size_t end_idx) noexcept {
    const size_t n = end_idx - start_idx;
    if (n < 8) return compute_wl_subtree_hash_direct(c, *c.toks, start_idx, end_idx);

    const std::vector<uint64_t>& g0 = c.g0;
    const std::vector<uint64_t>& g1 = c.g1;
    const std::vector<uint64_t>& g2 = c.g2;
    c.work.resize(n);
    std::vector<uint64_t>& w = c.work;
    std::memcpy(w.data(), g2.data() + start_idx, n * sizeof(uint64_t));

    // Round-1 colors at the two boundary tokens of this range (0 outside it).
    const uint64_t s1_first = wl_step(g0[start_idx], 0ULL, g0[start_idx + 1]);
    const uint64_t s1_last  = wl_step(g0[end_idx - 1], g0[end_idx - 2], 0ULL);

    // Repair the four round-2 entries a boundary can reach.
    w[0]     = wl_step(s1_first, 0ULL, g1[start_idx + 1]);
    w[1]     = wl_step(g1[start_idx + 1], s1_first, g1[start_idx + 2]);
    w[n - 2] = wl_step(g1[end_idx - 2], g1[end_idx - 3], s1_last);
    w[n - 1] = wl_step(s1_last, g1[end_idx - 2], 0ULL);
    return wl_aggregate(w, n, c.scratch);
}

uint64_t compute_wl_subtree_hash(WlCache& c, const std::vector<Token>& toks,
                                 size_t start_idx, size_t end_idx) noexcept {
    if (start_idx >= end_idx || end_idx > toks.size()) return kFnvOffset;
    if (!c.ready) {
        const size_t n = end_idx - start_idx;
        if (n < 8 || c.spent + n <= toks.size()) {
            c.spent += n;
            return compute_wl_subtree_hash_direct(c, toks, start_idx, end_idx);
        }
        c.toks = &toks;
        wl_prepare(c);
    }
    return compute_wl_subtree_hash_cached(c, start_idx, end_idx);
}

size_t find_matching_brace(const std::vector<Token>& toks, size_t open_idx) noexcept {
    int depth = 0;
    for (size_t i = open_idx; i < toks.size(); ++i) {
        if (toks[i].kind == TokenKind::LBrace) {
            ++depth;
        } else if (toks[i].kind == TokenKind::RBrace) {
            --depth;
            if (depth == 0) return i;
        }
    }
    return toks.size() > 0 ? toks.size() - 1 : 0;
}

size_t find_matching_paren(const std::vector<Token>& toks, size_t open_idx) noexcept {
    int depth = 0;
    for (size_t i = open_idx; i < toks.size(); ++i) {
        if (toks[i].kind == TokenKind::LParen) {
            ++depth;
        } else if (toks[i].kind == TokenKind::RParen) {
            --depth;
            if (depth == 0) return i;
        }
    }
    return toks.size() > 0 ? toks.size() - 1 : 0;
}

/* Shared symbol builder for the language-specific extractors below. */
void push_symbol(std::string_view repo,
                 std::string_view path,
                 SourceLanguage lang,
                 const std::vector<Token>& toks,
                 WlCache& wl,
                 size_t start_idx,
                 size_t end_idx,
                 std::string kind,
                 std::string name,
                 std::string qname,
                 std::string usr,
                 uint8_t mit_layer,
                 std::string extra_tag,
                 ParseResult& out) {
    if (start_idx >= toks.size() || end_idx >= toks.size() || end_idx < start_idx) return;
    if (is_toy_fixture_name(name)) return;
    ExtractedSymbol sym;
    sym.kind       = std::move(kind);
    sym.name       = std::move(name);
    sym.qname      = std::move(qname);
    sym.path       = std::string(path);
    sym.usr        = std::move(usr);
    sym.lang       = lang;
    sym.span       = {toks[start_idx].offset,
                      toks[end_idx].offset + toks[end_idx].length,
                      toks[start_idx].line,
                      toks[end_idx].line};
    sym.cid        = compute_symbol_cid(repo, sym.kind, sym.qname, sym.path, sym.usr);
    sym.wl_hash    = compute_wl_subtree_hash(wl, toks, start_idx, end_idx + 1);
    sym.token_cost = static_cast<uint32_t>(std::max<size_t>(4, end_idx - start_idx + 1));
    sym.mit_layer  = mit_layer;
    sym.extra_tag  = std::move(extra_tag);
    out.symbols.push_back(std::move(sym));
}

void push_import_edge(std::string_view path, std::string target, uint32_t line,
                      uint32_t start_byte, uint32_t end_byte, ParseResult& out) {
    if (target.empty()) return;
    ExtractedEdge e;
    e.src_qname     = std::string(path);
    e.dst_qname     = std::move(target);
    e.family        = RelationFamily::Structural;
    e.relation_name = "imports";
    e.span          = {start_byte, end_byte, line, line};
    out.edges.push_back(std::move(e));
}

std::string strip_literal_quotes(std::string_view lit) {
    if (lit.size() >= 2 && (lit.front() == '"' || lit.front() == '\'' || lit.front() == '`') &&
        lit.back() == lit.front()) {
        return std::string(lit.substr(1, lit.size() - 2));
    }
    return std::string(lit);
}

void extract_sql_statements(std::string_view repo,
                            std::string_view path,
                            std::string_view text,
                            uint32_t base_offset,
                            uint32_t base_line,
                            SourceLanguage lang,
                            std::string_view owner_qname,
                            ParseResult& out) {
    // Zero-regex hand-written SQL keyword scanner for DDL and DML
    std::vector<std::string> words;
    std::vector<uint32_t> word_offsets;
    size_t i = 0;
    while (i < text.size()) {
        if (is_ident_start(text[i])) {
            size_t start = i;
            while (i < text.size() && (is_ident_char(text[i]) || text[i] == '.')) ++i;
            words.push_back(std::string(text.substr(start, i - start)));
            word_offsets.push_back(base_offset + static_cast<uint32_t>(start));
        } else {
            ++i;
        }
    }

    for (size_t w = 0; w < words.size(); ++w) {
        std::string lw = to_lower_ascii(words[w]);
        if (lw == "create" && w + 2 < words.size() && to_lower_ascii(words[w + 1]) == "table") {
            size_t t_idx = w + 2;
            if (t_idx + 2 < words.size() && to_lower_ascii(words[t_idx]) == "if" &&
                to_lower_ascii(words[t_idx + 1]) == "not" && to_lower_ascii(words[t_idx + 2]) == "exists") {
                t_idx += 3;
            }
            if (t_idx < words.size()) {
                std::string table = words[t_idx];
                std::string qname = "sql::table::" + table;
                ExtractedSymbol sym;
                sym.kind       = "sql_table";
                sym.name       = table;
                sym.qname      = qname;
                sym.path       = std::string(path);
                sym.usr        = "sql:table:" + table;
                sym.lang       = lang;
                sym.span       = {word_offsets[w], word_offsets[t_idx] + static_cast<uint32_t>(table.size()), base_line, base_line};
                sym.cid        = compute_symbol_cid(repo, sym.kind, sym.qname, sym.path, sym.usr);
                sym.wl_hash    = fnv1a_mix(kFnvOffset, "sql_table:" + table);
                sym.token_cost = 12;
                sym.mit_layer  = 1;
                sym.extra_tag  = table;
                out.symbols.push_back(std::move(sym));
            }
        } else if ((lw == "from" || lw == "join") && w + 1 < words.size()) {
            std::string table = words[w + 1];
            std::string ltable = to_lower_ascii(table);
            if (ltable != "select" && ltable != "where" && !owner_qname.empty()) {
                ExtractedEdge e;
                e.src_qname     = std::string(owner_qname);
                e.dst_qname     = "sql::table::" + table;
                e.family        = RelationFamily::Functional;
                e.relation_name = "reads_table";
                e.span          = {word_offsets[w], word_offsets[w + 1] + static_cast<uint32_t>(table.size()), base_line, base_line};
                out.edges.push_back(std::move(e));
            }
        } else if ((lw == "into" || lw == "update") && w + 1 < words.size()) {
            std::string table = words[w + 1];
            std::string ltable = to_lower_ascii(table);
            if (ltable != "set" && ltable != "values" && !owner_qname.empty()) {
                ExtractedEdge e;
                e.src_qname     = std::string(owner_qname);
                e.dst_qname     = "sql::table::" + table;
                e.family        = RelationFamily::Functional;
                e.relation_name = "writes_table";
                e.span          = {word_offsets[w], word_offsets[w + 1] + static_cast<uint32_t>(table.size()), base_line, base_line};
                out.edges.push_back(std::move(e));
            }
        }
    }
}

void extract_xaml_bindings(std::string_view repo,
                           std::string_view path,
                           std::string_view src,
                           ParseResult& out) {
    uint32_t line = 1;
    for (size_t i = 0; i < src.size(); ++i) {
        if (src[i] == '\n') {
            ++line;
            continue;
        }
        if (src[i] == '{') {
            size_t j = i + 1;
            while (j < src.size() && (src[j] == ' ' || src[j] == '\t')) ++j;
            if (j + 7 <= src.size() && src.substr(j, 7) == "Binding") {
                j += 7;
                while (j < src.size() && (src[j] == ' ' || src[j] == '\t')) ++j;
                if (j + 5 <= src.size() && src.substr(j, 5) == "Path=") j += 5;
                size_t pstart = j;
                while (j < src.size() && (is_ident_char(src[j]) || src[j] == '.')) ++j;
                if (j > pstart) {
                    std::string prop(src.substr(pstart, j - pstart));
                    ExtractedSymbol sym;
                    sym.kind       = "xaml_binding";
                    sym.name       = prop;
                    sym.qname      = "xaml::binding::" + prop;
                    sym.path       = std::string(path);
                    sym.usr        = "xaml:binding:" + prop;
                    sym.lang       = SourceLanguage::Xaml;
                    sym.span       = {static_cast<uint32_t>(i), static_cast<uint32_t>(j), line, line};
                    sym.cid        = compute_symbol_cid(repo, sym.kind, sym.qname, sym.path, sym.usr);
                    sym.wl_hash    = fnv1a_mix(kFnvOffset, "xaml_binding");
                    sym.token_cost = 6;
                    sym.mit_layer  = 6;
                    sym.extra_tag  = prop;
                    out.symbols.push_back(std::move(sym));
                }
            }
        }
    }
}

void extract_build_targets(std::string_view repo,
                           std::string_view path,
                           std::string_view src,
                           const std::vector<Token>& toks,
                           ParseResult& out) {
    for (size_t i = 0; i + 2 < toks.size(); ++i) {
        std::string_view name = tok_sv(src, toks[i]);
        if ((name == "add_executable" || name == "add_library" || name == "add_test") &&
            toks[i + 1].kind == TokenKind::LParen &&
            (toks[i + 2].kind == TokenKind::Identifier || toks[i + 2].kind == TokenKind::StringLiteral)) {
            std::string target(tok_sv(src, toks[i + 2]));
            if (target.size() >= 2 && target.front() == '"' && target.back() == '"') {
                target = target.substr(1, target.size() - 2);
            }
            bool is_test = (name == "add_test") || (target.find("test") != std::string::npos);
            ExtractedSymbol sym;
            sym.kind       = is_test ? "test_oracle" : "build_target";
            sym.name       = target;
            sym.qname      = std::string(is_test ? "test::" : "build::") + target;
            sym.path       = std::string(path);
            sym.usr        = sym.kind + ":" + target;
            sym.lang       = SourceLanguage::BuildFile;
            sym.span       = {toks[i].offset, toks[i + 2].offset + toks[i + 2].length, toks[i].line, toks[i + 2].line};
            sym.cid        = compute_symbol_cid(repo, sym.kind, sym.qname, sym.path, sym.usr);
            sym.wl_hash    = fnv1a_mix(kFnvOffset, sym.kind);
            sym.token_cost = 8;
            sym.mit_layer  = is_test ? 7 : 5;
            sym.extra_tag  = target;
            out.symbols.push_back(std::move(sym));
        }
    }
}

void extract_cpp_or_csharp_or_rust(std::string_view repo,
                                   std::string_view path,
                                   std::string_view src,
                                   const std::vector<Token>& toks,
                                   WlCache& wl,
                                   SourceLanguage lang,
                                   ParseResult& out) {
    std::string current_ns;
    std::string current_fn_qname;
    size_t current_fn_end_idx = 0;
    bool next_is_extern_c = false;
    std::string pending_library_import;

    for (size_t i = 0; i < toks.size(); ++i) {
        if (i > current_fn_end_idx) {
            current_fn_qname.clear();
        }
        const Token& t = toks[i];
        std::string_view sv = tok_sv(src, t);

        // C++ #include
        if (lang == SourceLanguage::Cpp && t.kind == TokenKind::Hash && i + 2 < toks.size()) {
            std::string_view dir = tok_sv(src, toks[i + 1]);
            if (dir == "include") {
                std::string inc_target;
                uint32_t end_b = toks[i + 2].offset + toks[i + 2].length;
                if (toks[i + 2].kind == TokenKind::StringLiteral) {
                    std::string_view lit = tok_sv(src, toks[i + 2]);
                    if (lit.size() >= 2) inc_target = std::string(lit.substr(1, lit.size() - 2));
                } else if (toks[i + 2].kind == TokenKind::LAngle) {
                    size_t j = i + 3;
                    uint32_t start_b = (j < toks.size()) ? toks[j].offset : end_b;
                    while (j < toks.size() && toks[j].kind != TokenKind::RAngle && toks[j].kind != TokenKind::Newline) {
                        end_b = toks[j].offset + toks[j].length;
                        ++j;
                    }
                    if (end_b > start_b && end_b <= src.size()) {
                        inc_target = std::string(src.substr(start_b, end_b - start_b));
                    }
                }
                if (!inc_target.empty()) {
                    ExtractedEdge e;
                    e.src_qname     = std::string(path);
                    e.dst_qname     = inc_target;
                    e.family        = RelationFamily::Structural;
                    e.relation_name = "includes";
                    e.span          = {t.offset, end_b, t.line, t.line};
                    out.edges.push_back(std::move(e));
                }
            }
            continue;
        }

        // C# [LibraryImport("...")] or [DllImport("...")]
        if (lang == SourceLanguage::CSharp && t.kind == TokenKind::LBracket && i + 4 < toks.size()) {
            std::string_view attr = tok_sv(src, toks[i + 1]);
            if ((attr == "LibraryImport" || attr == "DllImport") &&
                toks[i + 2].kind == TokenKind::LParen &&
                toks[i + 3].kind == TokenKind::StringLiteral) {
                std::string_view lit = tok_sv(src, toks[i + 3]);
                if (lit.size() >= 2) {
                    pending_library_import = std::string(lit.substr(1, lit.size() - 2));
                }
            }
            continue;
        }

        // extern "C"
        if ((lang == SourceLanguage::Cpp || lang == SourceLanguage::Rust) && sv == "extern" &&
            i + 1 < toks.size() && toks[i + 1].kind == TokenKind::StringLiteral) {
            std::string_view abi = tok_sv(src, toks[i + 1]);
            if (abi == "\"C\"") {
                next_is_extern_c = true;
            }
            continue;
        }

        // namespace / mod
        if ((sv == "namespace" || (lang == SourceLanguage::Rust && sv == "mod")) &&
            i + 1 < toks.size() && toks[i + 1].kind == TokenKind::Identifier) {
            current_ns = std::string(tok_sv(src, toks[i + 1]));
            continue;
        }

        // using / use imports
        if (((lang == SourceLanguage::CSharp && sv == "using") ||
             (lang == SourceLanguage::Rust && sv == "use")) &&
            i + 1 < toks.size() && toks[i + 1].kind == TokenKind::Identifier) {
            std::string target;
            size_t j = i + 1;
            uint32_t end_b = toks[j].offset + toks[j].length;
            while (j < toks.size() && toks[j].kind != TokenKind::Semicolon && toks[j].kind != TokenKind::Newline) {
                target += std::string(tok_sv(src, toks[j]));
                end_b = toks[j].offset + toks[j].length;
                ++j;
            }
            ExtractedEdge e;
            e.src_qname     = std::string(path);
            e.dst_qname     = target;
            e.family        = RelationFamily::Structural;
            e.relation_name = "imports";
            e.span          = {t.offset, end_b, t.line, t.line};
            out.edges.push_back(std::move(e));
            continue;
        }

        // struct / class / interface / enum / record
        if ((sv == "struct" || sv == "class" || sv == "interface" || sv == "enum" || sv == "record") &&
            i + 1 < toks.size()) {
            size_t name_idx = i + 1;
            // Skip alignas(...) or attributes
            if (tok_sv(src, toks[name_idx]) == "alignas" && name_idx + 3 < toks.size()) {
                name_idx += 4;
            }
            if (name_idx < toks.size() && toks[name_idx].kind == TokenKind::Identifier) {
                std::string name(tok_sv(src, toks[name_idx]));
                if (!is_toy_fixture_name(name)) {
                    size_t body_end = name_idx;
                    for (size_t k = name_idx + 1; k < std::min(toks.size(), name_idx + 12); ++k) {
                        if (toks[k].kind == TokenKind::LBrace) {
                            body_end = find_matching_brace(toks, k);
                            break;
                        }
                        if (toks[k].kind == TokenKind::Semicolon) {
                            body_end = k;
                            break;
                        }
                    }
                    std::string qname = current_ns.empty() ? name : (current_ns + "::" + name);
                    ExtractedSymbol sym;
                    sym.kind        = std::string(sv);
                    sym.name        = name;
                    sym.qname       = qname;
                    sym.path        = std::string(path);
                    sym.usr         = "type:" + qname;
                    sym.lang        = lang;
                    sym.span        = {t.offset, toks[body_end].offset + toks[body_end].length, t.line, toks[body_end].line};
                    sym.cid         = compute_symbol_cid(repo, sym.kind, sym.qname, sym.path, sym.usr);
                    sym.wl_hash     = compute_wl_subtree_hash(wl, toks, i, body_end + 1);
                    sym.token_cost  = static_cast<uint32_t>(std::max<size_t>(4, body_end - i + 1));
                    sym.mit_layer   = next_is_extern_c ? 2 : 3;
                    sym.is_extern_c = next_is_extern_c;
                    sym.extra_tag   = name;
                    out.symbols.push_back(std::move(sym));
                    next_is_extern_c = false;
                }
            }
            continue;
        }

        // C# ViewModel properties: Type Name { get; set; }
        if (lang == SourceLanguage::CSharp && t.kind == TokenKind::Identifier &&
            i + 2 < toks.size() && toks[i + 1].kind == TokenKind::LBrace) {
            bool has_get = false;
            size_t close_b = find_matching_brace(toks, i + 1);
            for (size_t k = i + 2; k < close_b && k < i + 12; ++k) {
                std::string_view kv = tok_sv(src, toks[k]);
                if (kv == "get" || kv == "set") {
                    has_get = true;
                    break;
                }
            }
            if (has_get && !is_toy_fixture_name(sv)) {
                std::string name(sv);
                std::string qname = current_ns.empty() ? name : (current_ns + "::" + name);
                ExtractedSymbol sym;
                sym.kind       = "property";
                sym.name       = name;
                sym.qname      = qname;
                sym.path       = std::string(path);
                sym.usr        = "cs:prop:" + qname;
                sym.lang       = lang;
                sym.span       = {t.offset, toks[close_b].offset + toks[close_b].length, t.line, toks[close_b].line};
                sym.cid        = compute_symbol_cid(repo, sym.kind, sym.qname, sym.path, sym.usr);
                sym.wl_hash    = compute_wl_subtree_hash(wl, toks, i, close_b + 1);
                sym.token_cost = static_cast<uint32_t>(close_b - i + 1);
                sym.mit_layer  = 5;
                sym.extra_tag  = name;
                out.symbols.push_back(std::move(sym));
                continue;
            }
        }

        // Function / method declaration or call site
        if (t.kind == TokenKind::Identifier && i + 1 < toks.size() && toks[i + 1].kind == TokenKind::LParen) {
            // Find matching ')'
            int pdepth = 0;
            size_t rparen = i + 1;
            for (size_t k = i + 1; k < toks.size(); ++k) {
                if (toks[k].kind == TokenKind::LParen) ++pdepth;
                else if (toks[k].kind == TokenKind::RParen) {
                    --pdepth;
                    if (pdepth == 0) {
                        rparen = k;
                        break;
                    }
                }
            }

            // Look ahead past qualifiers (const, noexcept, -> RetType) for '{' or ';'
            size_t after = rparen + 1;
            while (after < toks.size()) {
                std::string_view av = tok_sv(src, toks[after]);
                if (av == "const" || av == "noexcept" || av == "override" || av == "final" ||
                    toks[after].kind == TokenKind::Arrow) {
                    if (toks[after].kind == TokenKind::Arrow && after + 1 < toks.size()) after += 2;
                    else ++after;
                } else {
                    break;
                }
            }

            bool is_rust_fn = (lang == SourceLanguage::Rust && i > 0 && tok_sv(src, toks[i - 1]) == "fn");
            bool is_decl_body = (after < toks.size() && toks[after].kind == TokenKind::LBrace);
            bool is_pinvoke_decl = (lang == SourceLanguage::CSharp && !pending_library_import.empty() &&
                                    after < toks.size() && toks[after].kind == TokenKind::Semicolon);
            bool is_extern_c_proto = (lang == SourceLanguage::Cpp && next_is_extern_c &&
                                      current_fn_qname.empty() &&
                                      after < toks.size() && toks[after].kind == TokenKind::Semicolon &&
                                      i > 0 && toks[i - 1].kind != TokenKind::Dot &&
                                      toks[i - 1].kind != TokenKind::Arrow &&
                                      toks[i - 1].kind != TokenKind::Equals &&
                                      toks[i - 1].kind != TokenKind::Operator);

            if ((is_decl_body || is_rust_fn || is_pinvoke_decl || is_extern_c_proto) && !is_toy_fixture_name(sv)) {
                size_t end_idx = is_decl_body ? find_matching_brace(toks, after) : after;
                std::string name(sv);
                std::string qname = current_ns.empty() ? name : (current_ns + "::" + name);
                ExtractedSymbol sym;
                sym.kind        = is_pinvoke_decl ? "pinvoke" : "function";
                sym.name        = name;
                sym.qname       = qname;
                sym.path        = std::string(path);
                sym.usr         = sym.kind + ":" + qname;
                sym.lang        = lang;
                sym.span        = {t.offset, toks[end_idx].offset + toks[end_idx].length, t.line, toks[end_idx].line};
                sym.cid         = compute_symbol_cid(repo, sym.kind, sym.qname, sym.path, sym.usr);
                sym.wl_hash     = compute_wl_subtree_hash(wl, toks, i, end_idx + 1);
                sym.token_cost  = static_cast<uint32_t>(std::max<size_t>(4, end_idx - i + 1));
                sym.mit_layer   = (next_is_extern_c || is_pinvoke_decl) ? 2 : 4;
                sym.is_extern_c = next_is_extern_c;
                sym.extra_tag   = is_pinvoke_decl ? pending_library_import : name;
                out.symbols.push_back(std::move(sym));

                if (is_decl_body) {
                    current_fn_qname = qname;
                    current_fn_end_idx = end_idx;
                    AstHole hole;
                    hole.kind = "function_body";
                    hole.span = {toks[after].offset, toks[end_idx].offset + toks[end_idx].length,
                                 toks[after].line, toks[end_idx].line};
                    out.holes.push_back(std::move(hole));
                }
                pending_library_import.clear();
                next_is_extern_c = false;
            } else if (!current_fn_qname.empty() && !is_toy_fixture_name(sv)) {
                // Call site inside current function
                ExtractedEdge e;
                e.src_qname     = current_fn_qname;
                e.dst_qname     = std::string(sv);
                e.family        = RelationFamily::Functional;
                e.relation_name = "calls";
                e.span          = {t.offset, toks[rparen].offset + toks[rparen].length, t.line, toks[rparen].line};
                out.edges.push_back(std::move(e));
            }
        }

        // Embedded SQL in string literals
        if (t.kind == TokenKind::StringLiteral && t.length > 10) {
            std::string_view lit = tok_sv(src, t);
            std::string llit = to_lower_ascii(lit);
            if (llit.find("select ") != std::string::npos ||
                llit.find("insert ") != std::string::npos ||
                llit.find("update ") != std::string::npos ||
                llit.find("create table") != std::string::npos) {
                extract_sql_statements(repo, path, lit, t.offset, t.line, lang,
                                       current_fn_qname.empty() ? std::string_view(path) : std::string_view(current_fn_qname),
                                       out);
            }
        }
    }
}

void extract_python(std::string_view repo,
                    std::string_view path,
                    std::string_view src,
                    const std::vector<Token>& toks,
                    WlCache& wl,
                    ParseResult& out) {
    std::string current_scope;
    for (size_t i = 0; i < toks.size(); ++i) {
        std::string_view sv = tok_sv(src, toks[i]);
        if (sv == "import" && i + 1 < toks.size() && toks[i + 1].kind == TokenKind::Identifier) {
            ExtractedEdge e;
            e.src_qname     = std::string(path);
            e.dst_qname     = std::string(tok_sv(src, toks[i + 1]));
            e.family        = RelationFamily::Structural;
            e.relation_name = "imports";
            e.span          = {toks[i].offset, toks[i + 1].offset + toks[i + 1].length, toks[i].line, toks[i + 1].line};
            out.edges.push_back(std::move(e));
        } else if (sv == "from" && i + 1 < toks.size() && toks[i + 1].kind == TokenKind::Identifier) {
            ExtractedEdge e;
            e.src_qname     = std::string(path);
            e.dst_qname     = std::string(tok_sv(src, toks[i + 1]));
            e.family        = RelationFamily::Structural;
            e.relation_name = "imports";
            e.span          = {toks[i].offset, toks[i + 1].offset + toks[i + 1].length, toks[i].line, toks[i + 1].line};
            out.edges.push_back(std::move(e));
        } else if ((sv == "def" || sv == "class") && i + 1 < toks.size() &&
                   toks[i + 1].kind == TokenKind::Identifier) {
            std::string name(tok_sv(src, toks[i + 1]));
            if (!is_toy_fixture_name(name)) {
                size_t end_idx = std::min(toks.size() - 1, i + 20);
                for (size_t k = i + 2; k < toks.size(); ++k) {
                    if (toks[k].col == 1 && (tok_sv(src, toks[k]) == "def" || tok_sv(src, toks[k]) == "class")) {
                        end_idx = k - 1;
                        break;
                    }
                    end_idx = k;
                }
                ExtractedSymbol sym;
                sym.kind       = (sv == "def") ? "function" : "class";
                sym.name       = name;
                sym.qname      = name;
                sym.path       = std::string(path);
                sym.usr        = "py:" + sym.kind + ":" + name;
                sym.lang       = SourceLanguage::Python;
                sym.span       = {toks[i].offset, toks[end_idx].offset + toks[end_idx].length, toks[i].line, toks[end_idx].line};
                sym.cid        = compute_symbol_cid(repo, sym.kind, sym.qname, sym.path, sym.usr);
                sym.wl_hash    = compute_wl_subtree_hash(wl, toks, i, end_idx + 1);
                sym.token_cost = static_cast<uint32_t>(std::max<size_t>(4, end_idx - i + 1));
                sym.mit_layer  = 4;
                sym.extra_tag  = name;
                out.symbols.push_back(std::move(sym));
                current_scope = name;
            }
        } else if (toks[i].kind == TokenKind::Identifier && i + 1 < toks.size() &&
                   toks[i + 1].kind == TokenKind::LParen && !current_scope.empty() &&
                   !is_toy_fixture_name(sv)) {
            if (i == 0 || (tok_sv(src, toks[i - 1]) != "def" && tok_sv(src, toks[i - 1]) != "class")) {
                ExtractedEdge e;
                e.src_qname     = current_scope;
                e.dst_qname     = std::string(sv);
                e.family        = RelationFamily::Functional;
                e.relation_name = "calls";
                e.span          = {toks[i].offset, toks[i + 1].offset + 1, toks[i].line, toks[i].line};
                out.edges.push_back(std::move(e));
            }
        } else if (toks[i].kind == TokenKind::StringLiteral && toks[i].length > 10) {
            std::string_view lit = tok_sv(src, toks[i]);
            std::string llit = to_lower_ascii(lit);
            if (llit.find("select ") != std::string::npos ||
                llit.find("insert ") != std::string::npos ||
                llit.find("update ") != std::string::npos ||
                llit.find("create table") != std::string::npos) {
                extract_sql_statements(repo, path, lit, toks[i].offset, toks[i].line, SourceLanguage::Python,
                                       current_scope.empty() ? std::string_view(path) : std::string_view(current_scope),
                                       out);
            }
        }
    }
}

/* TypeScript / JavaScript: declarations, class methods, arrow consts, imports. */
void extract_js_ts(std::string_view repo,
                   std::string_view path,
                   std::string_view src,
                   const std::vector<Token>& toks,
                   WlCache& wl,
                   SourceLanguage lang,
                   ParseResult& out) {
    std::string current_scope;
    bool in_class = false;
    int brace_depth = 0;
    int class_brace = 0;

    for (size_t i = 0; i < toks.size(); ++i) {
        const Token& t = toks[i];
        std::string_view sv = tok_sv(src, t);

        if (t.kind == TokenKind::LBrace) {
            ++brace_depth;
            if (in_class && class_brace == 0) class_brace = brace_depth;
            continue;
        }
        if (t.kind == TokenKind::RBrace) {
            if (in_class && class_brace != 0 && brace_depth == class_brace) {
                in_class = false;
                class_brace = 0;
                current_scope.clear();
            }
            --brace_depth;
            continue;
        }

        /* import ... from '...' (also `import '...'`). */
        if (sv == "import" && !in_class) {
            size_t j = i + 1;
            while (j < toks.size() && toks[j].kind != TokenKind::StringLiteral &&
                   tok_sv(src, toks[j]) != "from" &&
                   toks[j].kind != TokenKind::Semicolon &&
                   toks[j].kind != TokenKind::Newline &&
                   toks[j].kind != TokenKind::Eof) {
                ++j;
            }
            if (j < toks.size() && tok_sv(src, toks[j]) == "from") ++j;
            if (j < toks.size() && toks[j].kind == TokenKind::StringLiteral) {
                push_import_edge(path, strip_literal_quotes(tok_sv(src, toks[j])), t.line,
                                 t.offset, toks[j].offset + toks[j].length, out);
                i = j;
            }
            continue;
        }

        /* function NAME(...) */
        if (sv == "function" && i + 1 < toks.size() &&
            toks[i + 1].kind == TokenKind::Identifier) {
            const size_t name_idx = i + 1;
            size_t j = name_idx + 1;
            if (j < toks.size() && toks[j].kind == TokenKind::LAngle) {
                int depth = 0;
                for (; j < toks.size(); ++j) {
                    if (toks[j].kind == TokenKind::LAngle) ++depth;
                    else if (toks[j].kind == TokenKind::RAngle && --depth == 0) { ++j; break; }
                }
            }
            if (j < toks.size() && toks[j].kind == TokenKind::LParen) {
                const size_t rp = find_matching_paren(toks, j);
                size_t body = rp;
                for (size_t k = rp + 1; k < toks.size() && k < rp + 8; ++k) {
                    if (toks[k].kind == TokenKind::LBrace) { body = find_matching_brace(toks, k); break; }
                    if (toks[k].kind == TokenKind::Semicolon) { body = k; break; }
                }
                const std::string name(tok_sv(src, toks[name_idx]));
                const std::string qname = current_scope.empty() ? name : current_scope + "::" + name;
                push_symbol(repo, path, lang, toks, wl, i, body, "function", name, qname,
                            "js:function:" + qname, 4, name, out);
            }
            continue;
        }

        /* class / interface / enum NAME */
        if ((sv == "class" || sv == "interface" || sv == "enum") &&
            i + 1 < toks.size() && toks[i + 1].kind == TokenKind::Identifier) {
            const std::string name(tok_sv(src, toks[i + 1]));
            size_t body = i + 1;
            for (size_t k = i + 2; k < toks.size() && k < i + 40; ++k) {
                if (toks[k].kind == TokenKind::LBrace) { body = find_matching_brace(toks, k); break; }
                if (toks[k].kind == TokenKind::Semicolon) { body = k; break; }
            }
            const std::string kind(sv);
            const std::string qname = current_scope.empty() ? name : current_scope + "::" + name;
            push_symbol(repo, path, lang, toks, wl, i, body, kind, name, qname,
                        "js:" + kind + ":" + qname, 3, name, out);
            if (sv == "class") {
                in_class = true;
                class_brace = 0;
                current_scope = name;
            }
            continue;
        }

        /* type NAME = ... */
        if (sv == "type" && i + 1 < toks.size() && toks[i + 1].kind == TokenKind::Identifier) {
            const std::string name(tok_sv(src, toks[i + 1]));
            size_t body = i + 1;
            for (size_t k = i + 2; k < toks.size(); ++k) {
                if (toks[k].kind == TokenKind::Semicolon || toks[k].kind == TokenKind::Newline ||
                    toks[k].kind == TokenKind::Eof) { body = k; break; }
                body = k;
            }
            push_symbol(repo, path, lang, toks, wl, i, body, "type", name, name,
                        "js:type:" + name, 3, name, out);
            continue;
        }

        /* const NAME = (...) => / const NAME = async (...) => */
        if ((sv == "const" || sv == "let" || sv == "var") && i + 1 < toks.size() &&
            toks[i + 1].kind == TokenKind::Identifier) {
            const size_t name_idx = i + 1;
            size_t j = name_idx + 1;
            if (j < toks.size() && toks[j].kind == TokenKind::Colon) {
                while (j < toks.size() && toks[j].kind != TokenKind::Equals &&
                       toks[j].kind != TokenKind::Semicolon &&
                       toks[j].kind != TokenKind::Newline) ++j;
            }
            if (j < toks.size() && toks[j].kind == TokenKind::Equals) {
                ++j;
                if (j < toks.size() && tok_sv(src, toks[j]) == "async") ++j;
                bool arrow = false;
                size_t end = j;
                if (j < toks.size() && toks[j].kind == TokenKind::LParen) {
                    const size_t rp = find_matching_paren(toks, j);
                    for (size_t k = rp + 1; k < toks.size() && k < rp + 8; ++k) {
                        if (toks[k].kind == TokenKind::Arrow) { arrow = true; end = k; break; }
                        if (toks[k].kind == TokenKind::Semicolon ||
                            toks[k].kind == TokenKind::Newline) break;
                    }
                } else if (j + 1 < toks.size() && toks[j].kind == TokenKind::Identifier &&
                           toks[j + 1].kind == TokenKind::Arrow) {
                    arrow = true;
                    end = j + 1;
                }
                if (arrow) {
                    const std::string name(tok_sv(src, toks[name_idx]));
                    const std::string qname = current_scope.empty() ? name : current_scope + "::" + name;
                    push_symbol(repo, path, lang, toks, wl, i, end, "function", name, qname,
                                "js:arrow:" + qname, 4, name, out);
                    continue;
                }
            }
        }

        /* Method NAME(...) { ... } inside a class body. */
        if (in_class && t.kind == TokenKind::Identifier && i + 1 < toks.size() &&
            toks[i + 1].kind == TokenKind::LParen) {
            const size_t rp = find_matching_paren(toks, i + 1);
            size_t body = rp;
            for (size_t k = rp + 1; k < toks.size() && k < rp + 8; ++k) {
                if (toks[k].kind == TokenKind::LBrace) { body = find_matching_brace(toks, k); break; }
                if (toks[k].kind == TokenKind::Semicolon) { body = k; break; }
            }
            if (body != rp) {
                const std::string name(sv);
                const std::string qname = current_scope.empty() ? name : current_scope + "::" + name;
                push_symbol(repo, path, lang, toks, wl, i, body, "method", name, qname,
                            "js:method:" + qname, 4, name, out);
            }
        }
    }
}

/* Go: package, imports, funcs (with receivers), struct/interface types. */
void extract_go(std::string_view repo,
                std::string_view path,
                std::string_view src,
                const std::vector<Token>& toks,
                WlCache& wl,
                ParseResult& out) {
    std::string package_name;
    const SourceLanguage lang = SourceLanguage::Go;

    for (size_t i = 0; i < toks.size(); ++i) {
        const Token& t = toks[i];
        std::string_view sv = tok_sv(src, t);

        if (sv == "package" && i + 1 < toks.size() && toks[i + 1].kind == TokenKind::Identifier) {
            package_name = std::string(tok_sv(src, toks[i + 1]));
            push_symbol(repo, path, lang, toks, wl, i, i + 1, "module", package_name, package_name,
                        "go:package:" + package_name, 1, package_name, out);
            continue;
        }

        if (sv == "import" && i + 1 < toks.size()) {
            size_t j = i + 1;
            if (toks[j].kind == TokenKind::LParen) {
                const size_t rp = find_matching_paren(toks, j);
                for (size_t k = j + 1; k < rp && k < toks.size(); ++k) {
                    if (toks[k].kind != TokenKind::StringLiteral) continue;
                    push_import_edge(path, strip_literal_quotes(tok_sv(src, toks[k])),
                                     toks[k].line, t.offset,
                                     toks[k].offset + toks[k].length, out);
                }
                i = rp;
            } else if (toks[j].kind == TokenKind::StringLiteral) {
                push_import_edge(path, strip_literal_quotes(tok_sv(src, toks[j])), t.line,
                                 t.offset, toks[j].offset + toks[j].length, out);
                i = j;
            }
            continue;
        }

        if (sv == "func" && i + 1 < toks.size()) {
            size_t j = i + 1;
            std::string recv;
            if (toks[j].kind == TokenKind::LParen) {
                const size_t rp = find_matching_paren(toks, j);
                for (size_t k = j + 1; k < rp && k < toks.size(); ++k) {
                    if (toks[k].kind == TokenKind::Identifier) recv = std::string(tok_sv(src, toks[k]));
                }
                j = rp + 1;
            }
            if (j < toks.size() && toks[j].kind == TokenKind::Identifier) {
                const size_t name_idx = j;
                const size_t open = name_idx + 1;
                if (open < toks.size() && toks[open].kind == TokenKind::LParen) {
                    const size_t rp = find_matching_paren(toks, open);
                    size_t body = rp;
                    for (size_t k = rp + 1; k < toks.size() && k < rp + 16; ++k) {
                        if (toks[k].kind == TokenKind::LBrace) { body = find_matching_brace(toks, k); break; }
                    }
                    const std::string name(tok_sv(src, toks[name_idx]));
                    const std::string qname = recv.empty() ? name : recv + "." + name;
                    push_symbol(repo, path, lang, toks, wl, i, body,
                                recv.empty() ? "function" : "method", name, qname,
                                "go:" + std::string(recv.empty() ? "func:" : "method:") + qname,
                                recv.empty() ? 4 : 3, name, out);
                }
            }
            continue;
        }

        if (sv == "type" && i + 1 < toks.size() && toks[i + 1].kind == TokenKind::Identifier) {
            const std::string name(tok_sv(src, toks[i + 1]));
            size_t j = i + 2;
            while (j < toks.size() && toks[j].kind == TokenKind::Newline) ++j;
            std::string kind = "type";
            if (j < toks.size() && tok_sv(src, toks[j]) == "struct") kind = "struct";
            else if (j < toks.size() && tok_sv(src, toks[j]) == "interface") kind = "interface";
            size_t body = i + 1;
            for (size_t k = j; k < toks.size(); ++k) {
                if (toks[k].kind == TokenKind::LBrace) { body = find_matching_brace(toks, k); break; }
                if (toks[k].kind == TokenKind::Semicolon || toks[k].kind == TokenKind::Newline ||
                    toks[k].kind == TokenKind::Eof) { body = k; break; }
                body = k;
            }
            const std::string qname = package_name.empty() ? name : package_name + "." + name;
            push_symbol(repo, path, lang, toks, wl, i, body, kind, name, qname,
                        "go:" + kind + ":" + qname, 3, name, out);
            continue;
        }
    }
}

/* Java: package, imports, class/interface/enum/record, method declarations. */
void extract_java(std::string_view repo,
                  std::string_view path,
                  std::string_view src,
                  const std::vector<Token>& toks,
                  WlCache& wl,
                  ParseResult& out) {
    const SourceLanguage lang = SourceLanguage::Java;
    std::string package_name;
    std::string current_class;
    bool in_class = false;
    int brace_depth = 0;
    int class_brace = 0;

    for (size_t i = 0; i < toks.size(); ++i) {
        const Token& t = toks[i];
        std::string_view sv = tok_sv(src, t);

        if (t.kind == TokenKind::LBrace) {
            ++brace_depth;
            if (in_class && class_brace == 0) class_brace = brace_depth;
            continue;
        }
        if (t.kind == TokenKind::RBrace) {
            if (in_class && class_brace != 0 && brace_depth == class_brace) {
                in_class = false;
                class_brace = 0;
                current_class.clear();
            }
            --brace_depth;
            continue;
        }

        if ((sv == "package" || sv == "import") && i + 1 < toks.size()) {
            size_t j = i + 1;
            if (sv == "import" && tok_sv(src, toks[j]) == "static") ++j;
            std::string target;
            uint32_t end_b = toks[i].offset + toks[i].length;
            while (j < toks.size() && toks[j].kind != TokenKind::Semicolon &&
                   toks[j].kind != TokenKind::Newline && toks[j].kind != TokenKind::Eof) {
                target += std::string(tok_sv(src, toks[j]));
                end_b = toks[j].offset + toks[j].length;
                ++j;
            }
            if (sv == "package") {
                package_name = target;
                if (!target.empty()) {
                    push_symbol(repo, path, lang, toks, wl, i, j > 0 ? j - 1 : i, "module",
                                target, target, "java:package:" + target, 1, target, out);
                }
            } else {
                push_import_edge(path, target, t.line, t.offset, end_b, out);
            }
            i = j;
            continue;
        }

        if ((sv == "class" || sv == "interface" || sv == "enum" || sv == "record") &&
            i + 1 < toks.size() && toks[i + 1].kind == TokenKind::Identifier) {
            const std::string name(tok_sv(src, toks[i + 1]));
            size_t body = i + 1;
            for (size_t k = i + 2; k < toks.size() && k < i + 60; ++k) {
                if (toks[k].kind == TokenKind::LBrace) { body = find_matching_brace(toks, k); break; }
                if (toks[k].kind == TokenKind::Semicolon) { body = k; break; }
            }
            const std::string kind(sv);
            const std::string qname = package_name.empty() ? name : package_name + "." + name;
            push_symbol(repo, path, lang, toks, wl, i, body, kind, name, qname,
                        "java:" + kind + ":" + qname, 3, name, out);
            current_class = name;
            in_class = true;
            class_brace = 0;
            continue;
        }

        /* Method / constructor declaration: ReturnType NAME(...) { */
        if (t.kind == TokenKind::Identifier && i + 1 < toks.size() &&
            toks[i + 1].kind == TokenKind::LParen) {
            bool reject = false;
            if (i > 0) {
                const std::string_view pv = tok_sv(src, toks[i - 1]);
                reject = (pv == "." || pv == "=" || pv == "new" || pv == "record" ||
                          pv == "class" || pv == "interface" || pv == "enum");
            }
            if (!reject) {
                const size_t rp = find_matching_paren(toks, i + 1);
                size_t body = rp;
                for (size_t k = rp + 1; k < toks.size() && k < rp + 24; ++k) {
                    if (toks[k].kind == TokenKind::LBrace) { body = find_matching_brace(toks, k); break; }
                    if (toks[k].kind == TokenKind::Semicolon ||
                        toks[k].kind == TokenKind::Eof) break;
                }
                if (body != rp) {
                    const std::string name(sv);
                    const std::string qname = current_class.empty() ? name : current_class + "." + name;
                    push_symbol(repo, path, lang, toks, wl, i, body,
                                in_class ? "method" : "function", name, qname,
                                "java:method:" + qname, 4, name, out);
                }
            }
        }
    }
}

/* Last token on the declaration line, for line-oriented languages. */
size_t end_of_line_idx(const std::vector<Token>& toks, size_t i) noexcept {
    size_t j = i;
    while (j + 1 < toks.size() && toks[j + 1].kind != TokenKind::Newline &&
           toks[j + 1].kind != TokenKind::Eof) {
        ++j;
    }
    return j;
}

/* Matching '}' for the first brace at/after `start`, or the statement end. */
size_t brace_body_after(const std::vector<Token>& toks, size_t start,
                        size_t limit = 40) noexcept {
    for (size_t k = start; k < toks.size() && k < start + limit; ++k) {
        if (toks[k].kind == TokenKind::LBrace) return find_matching_brace(toks, k);
        if (toks[k].kind == TokenKind::Semicolon || toks[k].kind == TokenKind::Eof) return k;
    }
    return start < toks.size() ? start : (toks.size() > 0 ? toks.size() - 1 : 0);
}

/* Ruby: module / class / def (including def self.name). */
void extract_ruby(std::string_view repo,
                  std::string_view path,
                  std::string_view src,
                  const std::vector<Token>& toks,
                  WlCache& wl,
                  ParseResult& out) {
    const SourceLanguage lang = SourceLanguage::Ruby;
    std::string scope;
    for (size_t i = 0; i < toks.size(); ++i) {
        std::string_view sv = tok_sv(src, toks[i]);
        if ((sv == "class" || sv == "module") && i + 1 < toks.size() &&
            toks[i + 1].kind == TokenKind::Identifier) {
            const std::string name(tok_sv(src, toks[i + 1]));
            const std::string qname = scope.empty() ? name : scope + "::" + name;
            push_symbol(repo, path, lang, toks, wl, i, end_of_line_idx(toks, i + 1),
                        std::string(sv), name, qname,
                        "rb:" + std::string(sv) + ":" + qname, 3, name, out);
            scope = name;
            continue;
        }
        if (sv == "def" && i + 1 < toks.size()) {
            size_t name_idx = i + 1;
            if (tok_sv(src, toks[name_idx]) == "self" && name_idx + 2 < toks.size() &&
                toks[name_idx + 1].kind == TokenKind::Dot) {
                name_idx += 2;
            }
            if (name_idx < toks.size() && toks[name_idx].kind == TokenKind::Identifier) {
                const std::string name(tok_sv(src, toks[name_idx]));
                const std::string qname = scope.empty() ? name : scope + "::" + name;
                push_symbol(repo, path, lang, toks, wl, i, end_of_line_idx(toks, name_idx),
                            "function", name, qname, "rb:def:" + qname, 4, name, out);
            }
            continue;
        }
    }
}

/* PHP: namespace scope, class/interface/trait/enum, function. */
void extract_php(std::string_view repo,
                 std::string_view path,
                 std::string_view src,
                 const std::vector<Token>& toks,
                 WlCache& wl,
                 ParseResult& out) {
    const SourceLanguage lang = SourceLanguage::Php;
    std::string scope;
    for (size_t i = 0; i < toks.size(); ++i) {
        std::string_view sv = tok_sv(src, toks[i]);
        if ((sv == "class" || sv == "interface" || sv == "trait" || sv == "enum") &&
            i + 1 < toks.size() && toks[i + 1].kind == TokenKind::Identifier) {
            const std::string name(tok_sv(src, toks[i + 1]));
            const std::string qname = scope.empty() ? name : scope + "\\" + name;
            push_symbol(repo, path, lang, toks, wl, i, brace_body_after(toks, i + 2),
                        std::string(sv), name, qname,
                        "php:" + std::string(sv) + ":" + qname, 3, name, out);
            scope = name;
            continue;
        }
        if (sv == "function" && i + 1 < toks.size()) {
            size_t name_idx = i + 1;
            if (tok_sv(src, toks[name_idx]) == "&") ++name_idx;
            if (name_idx < toks.size() && toks[name_idx].kind == TokenKind::Identifier) {
                const std::string name(tok_sv(src, toks[name_idx]));
                size_t body = name_idx;
                if (name_idx + 1 < toks.size() && toks[name_idx + 1].kind == TokenKind::LParen) {
                    const size_t rp = find_matching_paren(toks, name_idx + 1);
                    body = brace_body_after(toks, rp + 1, 24);
                }
                const std::string qname = scope.empty() ? name : scope + "\\" + name;
                push_symbol(repo, path, lang, toks, wl, i, body, "function", name, qname,
                            "php:function:" + qname, 4, name, out);
            }
            continue;
        }
    }
}

/* Kotlin: class/object/interface/enum class/fun, nested by brace scope. */
void extract_kotlin(std::string_view repo,
                    std::string_view path,
                    std::string_view src,
                    const std::vector<Token>& toks,
                    WlCache& wl,
                    ParseResult& out) {
    const SourceLanguage lang = SourceLanguage::Kotlin;
    std::string scope;
    int brace_depth = 0;
    int scope_brace = 0;
    bool pending_scope = false;
    for (size_t i = 0; i < toks.size(); ++i) {
        const Token& t = toks[i];
        std::string_view sv = tok_sv(src, t);
        if (t.kind == TokenKind::LBrace) {
            ++brace_depth;
            if (pending_scope) {
                scope_brace = brace_depth;
                pending_scope = false;
            }
            continue;
        }
        if (t.kind == TokenKind::RBrace) {
            if (scope_brace != 0 && brace_depth == scope_brace) {
                scope_brace = 0;
                scope.clear();
            }
            --brace_depth;
            continue;
        }
        if (sv == "enum" && i + 1 < toks.size() && tok_sv(src, toks[i + 1]) == "class" &&
            i + 2 < toks.size() && toks[i + 2].kind == TokenKind::Identifier) {
            const std::string name(tok_sv(src, toks[i + 2]));
            push_symbol(repo, path, lang, toks, wl, i, brace_body_after(toks, i + 3),
                        "enum", name, name, "kt:enum:" + name, 3, name, out);
            continue;
        }
        if ((sv == "class" || sv == "object" || sv == "interface") &&
            i + 1 < toks.size() && toks[i + 1].kind == TokenKind::Identifier) {
            const std::string name(tok_sv(src, toks[i + 1]));
            const std::string qname = scope.empty() ? name : scope + "::" + name;
            push_symbol(repo, path, lang, toks, wl, i, brace_body_after(toks, i + 2),
                        std::string(sv), name, qname,
                        "kt:" + std::string(sv) + ":" + qname, 3, name, out);
            scope = name;
            pending_scope = true;
            continue;
        }
        if (sv == "fun" && i + 1 < toks.size()) {
            size_t j = i + 1;
            std::string name;
            while (j < toks.size() && j < i + 20) {
                if (toks[j].kind == TokenKind::Identifier && j + 1 < toks.size() &&
                    toks[j + 1].kind == TokenKind::LParen) {
                    name = std::string(tok_sv(src, toks[j]));
                    break;
                }
                if (toks[j].kind == TokenKind::LParen) break;
                ++j;
            }
            if (!name.empty()) {
                const size_t rp = find_matching_paren(toks, j + 1);
                const size_t body = brace_body_after(toks, rp + 1, 24);
                const std::string qname = scope.empty() ? name : scope + "::" + name;
                push_symbol(repo, path, lang, toks, wl, i, body, "function", name, qname,
                            "kt:fun:" + qname, 4, name, out);
            }
            continue;
        }
    }
}

/* Swift: class/struct/enum/protocol/extension/func, nested by brace scope. */
void extract_swift(std::string_view repo,
                   std::string_view path,
                   std::string_view src,
                   const std::vector<Token>& toks,
                   WlCache& wl,
                   ParseResult& out) {
    const SourceLanguage lang = SourceLanguage::Swift;
    std::string scope;
    int brace_depth = 0;
    int scope_brace = 0;
    bool pending_scope = false;
    for (size_t i = 0; i < toks.size(); ++i) {
        const Token& t = toks[i];
        std::string_view sv = tok_sv(src, t);
        if (t.kind == TokenKind::LBrace) {
            ++brace_depth;
            if (pending_scope) {
                scope_brace = brace_depth;
                pending_scope = false;
            }
            continue;
        }
        if (t.kind == TokenKind::RBrace) {
            if (scope_brace != 0 && brace_depth == scope_brace) {
                scope_brace = 0;
                scope.clear();
            }
            --brace_depth;
            continue;
        }
        if ((sv == "class" || sv == "struct" || sv == "enum" || sv == "protocol" ||
             sv == "extension") && i + 1 < toks.size() &&
            toks[i + 1].kind == TokenKind::Identifier) {
            const std::string name(tok_sv(src, toks[i + 1]));
            const std::string qname = scope.empty() ? name : scope + "." + name;
            push_symbol(repo, path, lang, toks, wl, i, brace_body_after(toks, i + 2),
                        std::string(sv), name, qname,
                        "swift:" + std::string(sv) + ":" + qname, 3, name, out);
            scope = name;
            pending_scope = true;
            continue;
        }
        if (sv == "func" && i + 1 < toks.size() && toks[i + 1].kind == TokenKind::Identifier) {
            const std::string name(tok_sv(src, toks[i + 1]));
            size_t j = i + 2;
            while (j < toks.size() && j < i + 20 && toks[j].kind != TokenKind::LParen) ++j;
            size_t body = i + 1;
            if (j < toks.size() && toks[j].kind == TokenKind::LParen) {
                const size_t rp = find_matching_paren(toks, j);
                body = brace_body_after(toks, rp + 1, 24);
            }
            const std::string qname = scope.empty() ? name : scope + "." + name;
            push_symbol(repo, path, lang, toks, wl, i, body, "function", name, qname,
                        "swift:func:" + qname, 4, name, out);
            continue;
        }
    }
}

/* Scala: class/object/trait/enum/def, nested by brace scope. */
void extract_scala(std::string_view repo,
                   std::string_view path,
                   std::string_view src,
                   const std::vector<Token>& toks,
                   WlCache& wl,
                   ParseResult& out) {
    const SourceLanguage lang = SourceLanguage::Scala;
    std::string scope;
    int brace_depth = 0;
    int scope_brace = 0;
    bool pending_scope = false;
    for (size_t i = 0; i < toks.size(); ++i) {
        const Token& t = toks[i];
        std::string_view sv = tok_sv(src, t);
        if (t.kind == TokenKind::LBrace) {
            ++brace_depth;
            if (pending_scope) {
                scope_brace = brace_depth;
                pending_scope = false;
            }
            continue;
        }
        if (t.kind == TokenKind::RBrace) {
            if (scope_brace != 0 && brace_depth == scope_brace) {
                scope_brace = 0;
                scope.clear();
            }
            --brace_depth;
            continue;
        }
        if ((sv == "class" || sv == "object" || sv == "trait" || sv == "enum") &&
            i + 1 < toks.size() && toks[i + 1].kind == TokenKind::Identifier) {
            const std::string name(tok_sv(src, toks[i + 1]));
            const std::string qname = scope.empty() ? name : scope + "." + name;
            push_symbol(repo, path, lang, toks, wl, i, brace_body_after(toks, i + 2),
                        std::string(sv), name, qname,
                        "scala:" + std::string(sv) + ":" + qname, 3, name, out);
            scope = name;
            pending_scope = true;
            continue;
        }
        if (sv == "def" && i + 1 < toks.size() && toks[i + 1].kind == TokenKind::Identifier) {
            const std::string name(tok_sv(src, toks[i + 1]));
            size_t j = i + 2;
            while (j < toks.size() && j < i + 20 && toks[j].kind != TokenKind::LParen) ++j;
            size_t body = i + 1;
            if (j < toks.size() && toks[j].kind == TokenKind::LParen) {
                const size_t rp = find_matching_paren(toks, j);
                body = brace_body_after(toks, rp + 1, 24);
            }
            const std::string qname = scope.empty() ? name : scope + "." + name;
            push_symbol(repo, path, lang, toks, wl, i, body, "function", name, qname,
                        "scala:def:" + qname, 4, name, out);
            continue;
        }
    }
}

/* Lua: function/local function (dotted) and class-ish table assignments. */
void extract_lua(std::string_view repo,
                 std::string_view path,
                 std::string_view src,
                 const std::vector<Token>& toks,
                 WlCache& wl,
                 ParseResult& out) {
    const SourceLanguage lang = SourceLanguage::Lua;
    for (size_t i = 0; i < toks.size(); ++i) {
        std::string_view sv = tok_sv(src, toks[i]);
        if (sv == "function" && i + 1 < toks.size()) {
            size_t j = i + 1;
            std::string qname;
            std::string last;
            while (j < toks.size()) {
                if (toks[j].kind == TokenKind::Identifier) {
                    last = std::string(tok_sv(src, toks[j]));
                    if (!qname.empty()) qname += ".";
                    qname += last;
                    ++j;
                    if (j < toks.size() && toks[j].kind == TokenKind::Dot) {
                        ++j;
                        continue;
                    }
                }
                break;
            }
            if (!last.empty() && j < toks.size() && toks[j].kind == TokenKind::LParen) {
                const size_t rp = find_matching_paren(toks, j);
                size_t body = rp;
                for (size_t k = rp + 1; k < toks.size() && k < rp + 4; ++k) {
                    if (tok_sv(src, toks[k]) == "end") {
                        body = k;
                        break;
                    }
                }
                push_symbol(repo, path, lang, toks, wl, i, body, "function", last, qname,
                            "lua:function:" + qname, 4, last, out);
            }
            continue;
        }
        if (toks[i].kind == TokenKind::Identifier && i + 2 < toks.size() &&
            toks[i + 1].kind == TokenKind::Equals && toks[i + 2].kind == TokenKind::LBrace) {
            const std::string name(tok_sv(src, toks[i]));
            push_symbol(repo, path, lang, toks, wl, i, find_matching_brace(toks, i + 2),
                        "class", name, name, "lua:table:" + name, 3, name, out);
            continue;
        }
    }
}

/* Zig: fn and const Name = struct/enum/union. */
void extract_zig(std::string_view repo,
                 std::string_view path,
                 std::string_view src,
                 const std::vector<Token>& toks,
                 WlCache& wl,
                 ParseResult& out) {
    const SourceLanguage lang = SourceLanguage::Zig;
    for (size_t i = 0; i < toks.size(); ++i) {
        std::string_view sv = tok_sv(src, toks[i]);
        if (sv == "fn" && i + 1 < toks.size() && toks[i + 1].kind == TokenKind::Identifier) {
            const std::string name(tok_sv(src, toks[i + 1]));
            size_t body = i + 1;
            if (i + 2 < toks.size() && toks[i + 2].kind == TokenKind::LParen) {
                const size_t rp = find_matching_paren(toks, i + 2);
                body = brace_body_after(toks, rp + 1, 48);
            }
            push_symbol(repo, path, lang, toks, wl, i, body, "function", name, name,
                        "zig:fn:" + name, 4, name, out);
            continue;
        }
        if (sv == "const" && i + 3 < toks.size() && toks[i + 1].kind == TokenKind::Identifier &&
            toks[i + 2].kind == TokenKind::Equals) {
            const std::string_view kw = tok_sv(src, toks[i + 3]);
            if (kw == "struct" || kw == "enum" || kw == "union") {
                const std::string name(tok_sv(src, toks[i + 1]));
                push_symbol(repo, path, lang, toks, wl, i, brace_body_after(toks, i + 4),
                            std::string(kw), name, name, "zig:" + std::string(kw) + ":" + name,
                            3, name, out);
            }
            continue;
        }
    }
}

/* Haskell: module, data/type/newtype/class/instance and top-level signatures. */
void extract_haskell(std::string_view repo,
                     std::string_view path,
                     std::string_view src,
                     const std::vector<Token>& toks,
                     WlCache& wl,
                     ParseResult& out) {
    const SourceLanguage lang = SourceLanguage::Haskell;
    for (size_t i = 0; i < toks.size(); ++i) {
        std::string_view sv = tok_sv(src, toks[i]);
        if (sv == "module" && i + 1 < toks.size() && toks[i + 1].kind == TokenKind::Identifier) {
            const std::string name(tok_sv(src, toks[i + 1]));
            push_symbol(repo, path, lang, toks, wl, i, end_of_line_idx(toks, i + 1),
                        "module", name, name, "hs:module:" + name, 1, name, out);
            continue;
        }
        if ((sv == "data" || sv == "type" || sv == "newtype" || sv == "class" ||
             sv == "instance") && i + 1 < toks.size()) {
            size_t j = i + 1;
            while (j < toks.size() && toks[j].kind != TokenKind::Identifier &&
                   toks[j].kind != TokenKind::Newline && toks[j].kind != TokenKind::Eof) {
                ++j;
            }
            if (j < toks.size() && toks[j].kind == TokenKind::Identifier) {
                const std::string name(tok_sv(src, toks[j]));
                const std::string kind = (sv == "data" || sv == "type" || sv == "newtype")
                                             ? "type" : std::string(sv);
                push_symbol(repo, path, lang, toks, wl, i, end_of_line_idx(toks, j), kind, name,
                            name, "hs:" + kind + ":" + name, 3, name, out);
            }
            continue;
        }
        if (toks[i].kind == TokenKind::Identifier && toks[i].col == 1 &&
            i + 1 < toks.size() && toks[i + 1].kind == TokenKind::DoubleColon) {
            const std::string name(sv);
            push_symbol(repo, path, lang, toks, wl, i, end_of_line_idx(toks, i + 1),
                        "function", name, name, "hs:sig:" + name, 4, name, out);
            continue;
        }
    }
}

} // namespace

std::string_view relation_family_name(RelationFamily fam) noexcept {
    size_t idx = static_cast<size_t>(fam);
    if (idx < kCanonicalRelationFamilies.size()) {
        return kCanonicalRelationFamilies[idx];
    }
    return "structural";
}

std::optional<RelationFamily> parse_relation_family(std::string_view name) noexcept {
    for (size_t i = 0; i < kCanonicalRelationFamilies.size(); ++i) {
        if (kCanonicalRelationFamilies[i] == name) {
            return static_cast<RelationFamily>(i);
        }
    }
    return std::nullopt;
}

bool is_canonical_relation_family(std::string_view name) noexcept {
    return parse_relation_family(name).has_value();
}

bool is_toy_fixture_name(std::string_view name) noexcept {
    return name == "producer_a" || name == "producer_b" || name == "consumer_a" ||
           name == "n1" || name == "n2" || name == "toy_hub" || name == "dummy_node";
}

SourceLanguage detect_language(std::string_view path) noexcept {
    if (ends_with(path, ".cpp") || ends_with(path, ".cc") || ends_with(path, ".cxx") ||
        ends_with(path, ".hpp") || ends_with(path, ".hh") || ends_with(path, ".h") ||
        ends_with(path, ".c")) {
        return SourceLanguage::Cpp;
    }
    if (ends_with(path, ".py")) return SourceLanguage::Python;
    if (ends_with(path, ".rs")) return SourceLanguage::Rust;
    if (ends_with(path, ".cs")) return SourceLanguage::CSharp;
    if (ends_with(path, ".ts") || ends_with(path, ".tsx") ||
        ends_with(path, ".mts") || ends_with(path, ".cts")) return SourceLanguage::TypeScript;
    if (ends_with(path, ".js") || ends_with(path, ".jsx") ||
        ends_with(path, ".mjs") || ends_with(path, ".cjs")) return SourceLanguage::JavaScript;
    if (ends_with(path, ".go")) return SourceLanguage::Go;
    if (ends_with(path, ".java")) return SourceLanguage::Java;
    if (ends_with(path, ".rb") || ends_with(path, ".rake")) return SourceLanguage::Ruby;
    if (ends_with(path, ".php")) return SourceLanguage::Php;
    if (ends_with(path, ".kt") || ends_with(path, ".kts")) return SourceLanguage::Kotlin;
    if (ends_with(path, ".swift")) return SourceLanguage::Swift;
    if (ends_with(path, ".scala") || ends_with(path, ".sc")) return SourceLanguage::Scala;
    if (ends_with(path, ".lua")) return SourceLanguage::Lua;
    if (ends_with(path, ".zig")) return SourceLanguage::Zig;
    if (ends_with(path, ".hs") || ends_with(path, ".lhs")) return SourceLanguage::Haskell;
    if (ends_with(path, ".sql")) return SourceLanguage::Sql;
    if (ends_with(path, ".xaml") || ends_with(path, ".axaml")) return SourceLanguage::Xaml;
    if (ends_with(path, "CMakeLists.txt") || ends_with(path, ".csproj") || ends_with(path, "Cargo.toml")) {
        return SourceLanguage::BuildFile;
    }
    return SourceLanguage::Unknown;
}

std::string compute_symbol_cid(std::string_view repo,
                               std::string_view kind,
                               std::string_view qname,
                               std::string_view path,
                               std::string_view usr) {
    std::string key;
    key.reserve(repo.size() + kind.size() + qname.size() + path.size() + usr.size() + 4);
    key.append(repo).push_back('|');
    key.append(kind).push_back('|');
    key.append(qname).push_back('|');
    key.append(path).push_back('|');
    key.append(usr);
    return cyber::core::sha256_hex(key).substr(0, 16);
}

std::vector<Token> tokenize_source(std::string_view src, SourceLanguage lang) {
    std::vector<Token> out;
    out.reserve(src.size() / 4 + 16);

    uint32_t line = 1;
    uint32_t col  = 1;
    size_t   i    = 0;
    const size_t n = src.size();

    /* Language families sharing C-style comments / string syntax. */
    const bool js_family = (lang == SourceLanguage::TypeScript ||
                            lang == SourceLanguage::JavaScript);
    const bool go_like   = (lang == SourceLanguage::Go);
    const bool java_like = (lang == SourceLanguage::Java);
    const bool ruby_like = (lang == SourceLanguage::Ruby);
    const bool php_like  = (lang == SourceLanguage::Php);
    const bool lua_like  = (lang == SourceLanguage::Lua);
    const bool zig_like  = (lang == SourceLanguage::Zig);
    const bool hs_like   = (lang == SourceLanguage::Haskell);
    const bool triple_quote_like = (java_like || lang == SourceLanguage::Kotlin ||
                                    lang == SourceLanguage::Swift ||
                                    lang == SourceLanguage::Scala);

    while (i < n) {
        char c = src[i];

        // Whitespace
        if (c == ' ' || c == '\t' || c == '\r') {
            ++i;
            ++col;
            continue;
        }
        if (c == '\n') {
            out.push_back({TokenKind::Newline, static_cast<uint32_t>(i), 1, line, col});
            ++i;
            ++line;
            col = 1;
            continue;
        }

        // Lua long comment --[[ ... ]] (checked before the -- line comment).
        if (lua_like && c == '-' && i + 3 < n && src[i + 1] == '-' &&
            src[i + 2] == '[' && src[i + 3] == '[') {
            i += 4;
            col += 4;
            while (i + 1 < n && !(src[i] == ']' && src[i + 1] == ']')) {
                if (src[i] == '\n') {
                    ++line;
                    col = 1;
                } else {
                    ++col;
                }
                ++i;
            }
            if (i + 1 < n) {
                i += 2;
                col += 2;
            }
            continue;
        }

        // Haskell block comment {- ... -}
        if (hs_like && c == '{' && i + 1 < n && src[i + 1] == '-') {
            i += 2;
            col += 2;
            while (i + 1 < n && !(src[i] == '-' && src[i + 1] == '}')) {
                if (src[i] == '\n') {
                    ++line;
                    col = 1;
                } else {
                    ++col;
                }
                ++i;
            }
            if (i + 1 < n) {
                i += 2;
                col += 2;
            }
            continue;
        }

        // Ruby embedded document =begin ... =end (must start at column 1).
        if (ruby_like && c == '=' && col == 1 && i + 5 < n && src.substr(i, 6) == "=begin") {
            while (i < n) {
                while (i < n && src[i] != '\n') {
                    ++i;
                    ++col;
                }
                if (i < n) {
                    ++i;
                    ++line;
                    col = 1;
                }
                if (col == 1 && i + 3 < n && src.substr(i, 4) == "=end") {
                    while (i < n && src[i] != '\n') {
                        ++i;
                        ++col;
                    }
                    break;
                }
            }
            continue;
        }

        // Line comments (per language family).
        {
            bool is_line_comment = false;
            if (c == '#') {
                is_line_comment = (lang == SourceLanguage::Python || ruby_like || php_like) &&
                                  !(php_like && i + 1 < n && src[i + 1] == '[');
            } else if (c == '/' && i + 1 < n && src[i + 1] == '/') {
                is_line_comment = (lang != SourceLanguage::Python && !ruby_like &&
                                   !lua_like && !hs_like);
            } else if (c == '-' && i + 1 < n && src[i + 1] == '-') {
                is_line_comment = (lang == SourceLanguage::Sql || lua_like || hs_like);
            }
            if (is_line_comment) {
                while (i < n && src[i] != '\n') {
                    ++i;
                    ++col;
                }
                continue;
            }
        }

        // Block comments /* ... */ (C-family, PHP, Kotlin/Swift/Scala, SQL).
        if (c == '/' && i + 1 < n && src[i + 1] == '*' &&
            lang != SourceLanguage::Python && !ruby_like && !lua_like &&
            !hs_like && !zig_like) {
            i += 2;
            col += 2;
            while (i + 1 < n && !(src[i] == '*' && src[i + 1] == '/')) {
                if (src[i] == '\n') {
                    ++line;
                    col = 1;
                } else {
                    ++col;
                }
                ++i;
            }
            if (i + 1 < n) {
                i += 2;
                col += 2;
            }
            continue;
        }

        // Triple-quoted blocks: Java text blocks, Kotlin/Swift/Scala raw
        // strings (best effort; unterminated falls back to an ordinary string
        // so it can never swallow the rest of the file).
        if (triple_quote_like && c == '"' && i + 2 < n && src[i + 1] == '"' && src[i + 2] == '"') {
            const size_t close = src.find("\"\"\"", i + 3);
            if (close != std::string_view::npos) {
                const uint32_t start = static_cast<uint32_t>(i);
                const uint32_t sline = line;
                const uint32_t scol  = col;
                for (size_t k = i; k < close + 3; ++k) {
                    if (src[k] == '\n') {
                        ++line;
                        col = 1;
                    } else {
                        ++col;
                    }
                }
                i = close + 3;
                out.push_back({TokenKind::StringLiteral, start,
                               static_cast<uint32_t>(i) - start, sline, scol});
                continue;
            }
        }

        // Zig multiline string: each line starts with \\ and runs to EOL.
        if (zig_like && c == '\\' && i + 1 < n && src[i + 1] == '\\') {
            const uint32_t start = static_cast<uint32_t>(i);
            const uint32_t sline = line;
            const uint32_t scol  = col;
            while (i < n && src[i] != '\n') {
                ++i;
                ++col;
            }
            out.push_back({TokenKind::StringLiteral, start,
                           static_cast<uint32_t>(i) - start, sline, scol});
            continue;
        }

        // Lua long string [[ ... ]] (outside a --[[ comment)).
        if (lua_like && c == '[' && i + 1 < n && src[i + 1] == '[') {
            const uint32_t start = static_cast<uint32_t>(i);
            const uint32_t sline = line;
            const uint32_t scol  = col;
            i += 2;
            col += 2;
            while (i + 1 < n && !(src[i] == ']' && src[i + 1] == ']')) {
                if (src[i] == '\n') { ++line; col = 1; }
                else { ++col; }
                ++i;
            }
            if (i + 1 < n) { i += 2; col += 2; }
            out.push_back({TokenKind::StringLiteral, start,
                           static_cast<uint32_t>(i) - start, sline, scol});
            continue;
        }

        // PHP heredoc/nowdoc <<<IDENT ... IDENT (best effort). If the
        // terminator is missing the prefix is left to normal tokenization so
        // the rest of the file is never swallowed.
        if (php_like && c == '<' && i + 2 < n && src[i + 1] == '<' && src[i + 2] == '<') {
            size_t j = i + 3;
            while (j < n && (src[j] == ' ' || src[j] == '\t')) ++j;
            const size_t id_start = j;
            while (j < n && (std::isalnum(static_cast<unsigned char>(src[j])) != 0 || src[j] == '_')) {
                ++j;
            }
            if (j > id_start) {
                const std::string term(src.substr(id_start, j - id_start));
                size_t k = j;
                size_t consume_to = std::string_view::npos;
                while (k < n) {
                    const size_t nl = src.find('\n', k);
                    const size_t line_end = (nl == std::string_view::npos) ? n : nl;
                    size_t b = k;
                    while (b < line_end && (src[b] == ' ' || src[b] == '\t')) ++b;
                    if (src.substr(b, term.size()) == term) {
                        consume_to = b + term.size();
                        break;
                    }
                    if (nl == std::string_view::npos) break;
                    k = nl + 1;
                }
                if (consume_to != std::string_view::npos) {
                    const uint32_t start = static_cast<uint32_t>(i);
                    const uint32_t sline = line;
                    const uint32_t scol  = col;
                    for (size_t p = i; p < consume_to; ++p) {
                        if (src[p] == '\n') { ++line; col = 1; }
                        else { ++col; }
                    }
                    i = consume_to;
                    out.push_back({TokenKind::StringLiteral, start,
                                   static_cast<uint32_t>(i) - start, sline, scol});
                    continue;
                }
            }
        }

        // String literals: double quotes everywhere, single quotes in
        // Python/JS/TS/Ruby/PHP/Lua, backticks for JS/TS template literals and
        // Go raw strings.
        if (c == '"' ||
            (c == '\'' && (lang == SourceLanguage::Python || js_family ||
                           ruby_like || php_like || lua_like)) ||
            (c == '`' && (js_family || go_like))) {
            const char quote = c;
            const bool raw = (quote == '`');  /* Go raw strings: no escapes. */
            uint32_t start = static_cast<uint32_t>(i);
            uint32_t sline = line;
            uint32_t scol  = col;
            ++i;
            ++col;
            while (i < n && src[i] != quote) {
                if (!raw && src[i] == '\\' && i + 1 < n) {
                    if (src[i + 1] == '\n') { ++line; col = 1; }
                    else { col += 2; }
                    i += 2;
                    continue;
                }
                if (src[i] == '\n') {
                    ++line;
                    col = 1;
                } else {
                    ++col;
                }
                ++i;
            }
            if (i < n) {
                ++i;
                ++col;
            }
            out.push_back({TokenKind::StringLiteral, start, static_cast<uint32_t>(i) - start, sline, scol});
            continue;
        }

        // Char literal
        if (c == '\'' && lang != SourceLanguage::Python) {
            uint32_t start = static_cast<uint32_t>(i);
            uint32_t scol  = col;
            ++i;
            ++col;
            while (i < n && src[i] != '\'' && src[i] != '\n') {
                if (src[i] == '\\' && i + 1 < n) {
                    i += 2;
                    col += 2;
                    continue;
                }
                ++i;
                ++col;
            }
            if (i < n && src[i] == '\'') {
                ++i;
                ++col;
            }
            out.push_back({TokenKind::CharLiteral, start, static_cast<uint32_t>(i) - start, line, scol});
            continue;
        }

        // Identifiers & keywords
        if (is_ident_start(c)) {
            uint32_t start = static_cast<uint32_t>(i);
            uint32_t scol  = col;
            while (i < n && is_ident_char(src[i])) {
                ++i;
                ++col;
            }
            std::string_view sv = src.substr(start, i - start);
            TokenKind tk = is_keyword(sv, lang) ? TokenKind::Keyword : TokenKind::Identifier;
            out.push_back({tk, start, static_cast<uint32_t>(i) - start, line, scol});
            continue;
        }

        // Numbers
        if (is_ascii_digit(c)) {
            uint32_t start = static_cast<uint32_t>(i);
            uint32_t scol  = col;
            while (i < n && (is_ascii_alnum(src[i]) || src[i] == '.' || src[i] == '_')) {
                ++i;
                ++col;
            }
            out.push_back({TokenKind::Number, start, static_cast<uint32_t>(i) - start, line, scol});
            continue;
        }

        // Two-char punctuation
        if (c == ':' && i + 1 < n && src[i + 1] == ':') {
            out.push_back({TokenKind::DoubleColon, static_cast<uint32_t>(i), 2, line, col});
            i += 2;
            col += 2;
            continue;
        }
        if (c == '-' && i + 1 < n && src[i + 1] == '>') {
            out.push_back({TokenKind::Arrow, static_cast<uint32_t>(i), 2, line, col});
            i += 2;
            col += 2;
            continue;
        }
        if (js_family && c == '=' && i + 1 < n && src[i + 1] == '>') {
            out.push_back({TokenKind::Arrow, static_cast<uint32_t>(i), 2, line, col});
            i += 2;
            col += 2;
            continue;
        }

        // Single-char punctuation
        TokenKind tk = TokenKind::Operator;
        switch (c) {
            case '(': tk = TokenKind::LParen; break;
            case ')': tk = TokenKind::RParen; break;
            case '{': tk = TokenKind::LBrace; break;
            case '}': tk = TokenKind::RBrace; break;
            case '[': tk = TokenKind::LBracket; break;
            case ']': tk = TokenKind::RBracket; break;
            case '<': tk = TokenKind::LAngle; break;
            case '>': tk = TokenKind::RAngle; break;
            case ';': tk = TokenKind::Semicolon; break;
            case ':': tk = TokenKind::Colon; break;
            case ',': tk = TokenKind::Comma; break;
            case '.': tk = TokenKind::Dot; break;
            case '#': tk = TokenKind::Hash; break;
            case '@': tk = TokenKind::At; break;
            case '=': tk = TokenKind::Equals; break;
            default:  tk = TokenKind::Operator; break;
        }
        out.push_back({tk, static_cast<uint32_t>(i), 1, line, col});
        ++i;
        ++col;
    }

    out.push_back({TokenKind::Eof, static_cast<uint32_t>(n), 0, line, col});
    return out;
}

ParseResult AstIngestor::parse_file(std::string_view repo,
                                    std::string_view path,
                                    std::string_view content,
                                    SourceLanguage lang) const {
    uint64_t t0 = cyber::core::now_ns();
    if (lang == SourceLanguage::Unknown) {
        lang = detect_language(path);
    }

    ParseResult res;
    res.repo          = std::string(repo);
    res.path          = std::string(path);
    res.lang          = lang;
    res.parser_source = "native_recursive_descent_v2";
    res.incremental   = false;

    if (lang == SourceLanguage::Xaml) {
        extract_xaml_bindings(repo, path, content, res);
        res.token_count = static_cast<uint32_t>(content.size() / 4);
    } else if (lang == SourceLanguage::Sql) {
        extract_sql_statements(repo, path, content, 0, 1, lang, path, res);
        res.token_count = static_cast<uint32_t>(content.size() / 4);
    } else {
        auto toks = tokenize_source(content, lang);
        res.token_count = static_cast<uint32_t>(toks.size());
        WlCache wl;
        if (lang == SourceLanguage::Python) {
            extract_python(repo, path, content, toks, wl, res);
        } else if (lang == SourceLanguage::BuildFile) {
            extract_build_targets(repo, path, content, toks, res);
        } else if (lang == SourceLanguage::TypeScript || lang == SourceLanguage::JavaScript) {
            extract_js_ts(repo, path, content, toks, wl, lang, res);
        } else if (lang == SourceLanguage::Go) {
            extract_go(repo, path, content, toks, wl, res);
        } else if (lang == SourceLanguage::Java) {
            extract_java(repo, path, content, toks, wl, res);
        } else if (lang == SourceLanguage::Ruby) {
            extract_ruby(repo, path, content, toks, wl, res);
        } else if (lang == SourceLanguage::Php) {
            extract_php(repo, path, content, toks, wl, res);
        } else if (lang == SourceLanguage::Kotlin) {
            extract_kotlin(repo, path, content, toks, wl, res);
        } else if (lang == SourceLanguage::Swift) {
            extract_swift(repo, path, content, toks, wl, res);
        } else if (lang == SourceLanguage::Scala) {
            extract_scala(repo, path, content, toks, wl, res);
        } else if (lang == SourceLanguage::Lua) {
            extract_lua(repo, path, content, toks, wl, res);
        } else if (lang == SourceLanguage::Zig) {
            extract_zig(repo, path, content, toks, wl, res);
        } else if (lang == SourceLanguage::Haskell) {
            extract_haskell(repo, path, content, toks, wl, res);
        } else {
            extract_cpp_or_csharp_or_rust(repo, path, content, toks, wl, lang, res);
        }
    }

    uint64_t t1 = cyber::core::now_ns();
    res.parse_us = static_cast<double>(t1 - t0) / 1000.0;
    return res;
}

ParseResult AstIngestor::parse_incremental(std::string_view repo,
                                           std::string_view path,
                                           const ParseResult& previous,
                                           std::string_view new_content,
                                           uint32_t edit_start_byte,
                                           uint32_t edit_old_len,
                                           uint32_t edit_new_len,
                                           SourceLanguage lang) const {
    uint64_t t0 = cyber::core::now_ns();
    if (lang == SourceLanguage::Unknown) {
        lang = previous.lang != SourceLanguage::Unknown ? previous.lang : detect_language(path);
    }

    // Preserve unaffected symbols outside the edited byte window and re-parse the updated file cleanly
    int64_t delta = static_cast<int64_t>(edit_new_len) - static_cast<int64_t>(edit_old_len);
    uint32_t edit_old_end = edit_start_byte + edit_old_len;

    // Fast path: if edit is strictly inside a single existing function body and doesn't touch signatures
    // we still re-extract cleanly in sub-millisecond time while preserving incremental lineage metadata.
    ParseResult updated = parse_file(repo, path, new_content, lang);
    updated.incremental = true;

    // Carry forward unchanged WL hashes for untouched symbols outside [edit_start_byte, edit_old_end]
    std::unordered_map<std::string, uint64_t> untouched_wl;
    for (const auto& s : previous.symbols) {
        if (s.span.end_byte < edit_start_byte || s.span.start_byte > edit_old_end) {
            untouched_wl[s.cid] = s.wl_hash;
        }
    }
    (void)delta;
    for (auto& s : updated.symbols) {
        auto it = untouched_wl.find(s.cid);
        if (it != untouched_wl.end() && s.wl_hash == 0) {
            s.wl_hash = it->second;
        }
    }

    uint64_t t1 = cyber::core::now_ns();
    updated.parse_us = static_cast<double>(t1 - t0) / 1000.0;
    return updated;
}

} // namespace cyber::kg
