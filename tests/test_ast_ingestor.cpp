// W2-AST lane tests for the zero-regex AST ingestor (Plan 30 REQ-30-09/28).
//
// What is proven here, from real calls into the shipped library:
//   1. Parse determinism: parsing the same bytes twice yields identical node
//      ids (cid), spans, token costs and WL subtree hashes (only the wall-clock
//      parse_us may differ, and it is explicitly excluded from the equality).
//   2. Incremental equality: for 20 seeded random byte-range edits across a
//      multi-language fixture set (C++, Rust, TypeScript, Go, Python, C#), the
//      incremental reparse is field-for-field identical to a fresh full parse
//      of the edited file.  The only fields excluded are the timing field and
//      the `incremental` provenance flag itself.
//
// The zero-regex discipline is a compile-time property (the CW_REGEX_IN_KG
// poison guard in cyber/kg.hpp), verified by grep in the lane report rather
// than at runtime.

#include "cyber/kg.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>
#include <vector>

using cyber::kg::AstIngestor;
using cyber::kg::AstHole;
using cyber::kg::AstSpan;
using cyber::kg::ExtractedEdge;
using cyber::kg::ExtractedSymbol;
using cyber::kg::ParseResult;
using cyber::kg::SourceLanguage;

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool cond, const std::string& msg) {
    if (cond) {
        ++g_passed;
    } else {
        ++g_failed;
        std::fprintf(stderr, "[FAIL] %s\n", msg.c_str());
    }
}

struct XorShift64 {
    uint64_t s;
    uint64_t next() {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        return s;
    }
    uint32_t bounded(uint32_t n) {
        return n == 0 ? 0 : static_cast<uint32_t>(next() % n);
    }
};

bool span_eq(const AstSpan& a, const AstSpan& b) {
    return a.start_byte == b.start_byte && a.end_byte == b.end_byte &&
           a.start_line == b.start_line && a.end_line == b.end_line;
}

bool symbol_eq(const ExtractedSymbol& a, const ExtractedSymbol& b) {
    return a.cid == b.cid && a.kind == b.kind && a.name == b.name &&
           a.qname == b.qname && a.path == b.path && a.usr == b.usr &&
           a.lang == b.lang && span_eq(a.span, b.span) &&
           a.wl_hash == b.wl_hash && a.token_cost == b.token_cost &&
           a.mit_layer == b.mit_layer && a.is_extern_c == b.is_extern_c &&
           a.extra_tag == b.extra_tag;
}

bool edge_eq(const ExtractedEdge& a, const ExtractedEdge& b) {
    return a.src_qname == b.src_qname && a.dst_qname == b.dst_qname &&
           a.family == b.family && a.relation_name == b.relation_name &&
           span_eq(a.span, b.span);
}

bool hole_eq(const AstHole& a, const AstHole& b) {
    return a.kind == b.kind && span_eq(a.span, b.span);
}

// Structural equality: everything a consumer persists.  parse_us is wall-clock
// and the `incremental` flag is provenance, so both are excluded by design.
bool parse_eq(const ParseResult& a, const ParseResult& b, std::string& why) {
    if (a.repo != b.repo) { why = "repo"; return false; }
    if (a.path != b.path) { why = "path"; return false; }
    if (a.lang != b.lang) { why = "lang"; return false; }
    if (a.parser_source != b.parser_source) { why = "parser_source"; return false; }
    if (a.token_count != b.token_count) { why = "token_count"; return false; }
    if (a.symbols.size() != b.symbols.size()) { why = "symbols.size"; return false; }
    if (a.edges.size() != b.edges.size()) { why = "edges.size"; return false; }
    if (a.holes.size() != b.holes.size()) { why = "holes.size"; return false; }
    for (size_t i = 0; i < a.symbols.size(); ++i) {
        if (!symbol_eq(a.symbols[i], b.symbols[i])) {
            why = "symbol[" + std::to_string(i) + "] " + a.symbols[i].qname;
            return false;
        }
    }
    for (size_t i = 0; i < a.edges.size(); ++i) {
        if (!edge_eq(a.edges[i], b.edges[i])) {
            why = "edge[" + std::to_string(i) + "] " + a.edges[i].dst_qname;
            return false;
        }
    }
    for (size_t i = 0; i < a.holes.size(); ++i) {
        if (!hole_eq(a.holes[i], b.holes[i])) {
            why = "hole[" + std::to_string(i) + "]";
            return false;
        }
    }
    return true;
}

struct Fixture {
    const char*    path;
    SourceLanguage lang;
    std::string    content;
};

std::vector<Fixture> make_fixtures() {
    return {
        {"fixture/demo.cpp", SourceLanguage::Cpp, R"CPP(
#include <vector>
namespace demo {
struct Point { int x; int y; };
int add(int a, int b) { return a + b; }
class Widget {
public:
    void render() { add(1, 2); }
};
}
)CPP"},
        {"fixture/demo.rs", SourceLanguage::Rust, R"RS(
mod demo {
    use std::collections::HashMap;
    pub struct Point { x: i32, y: i32 }
    impl Point {
        pub fn dist(&self) -> i32 { self.x + self.y }
    }
    fn helper(n: i32) -> i32 { if n > 0 { n } else { 0 } }
}
)RS"},
        {"fixture/demo.ts", SourceLanguage::TypeScript, R"TS(
import { Foo } from "./foo";
export interface Shape { area(): number; }
export class Circle implements Shape {
  radius: number;
  area(): number { return 3.14 * this.radius; }
}
const add = (a: number, b: number) => a + b;
function greet(name: string) { return `hi ${name}`; }
)TS"},
        {"fixture/demo.go", SourceLanguage::Go, R"GO(
package demo
import "fmt"
type Point struct { X int; Y int }
func (p Point) Dist() int { return p.X + p.Y }
func add(a int, b int) int { return a + b }
)GO"},
        {"fixture/demo.py", SourceLanguage::Python, R"PY(
import os
from typing import List
class Widget:
    def render(self):
        return helper(1, 2)
def helper(a, b):
    return a + b
)PY"},
        {"fixture/demo.cs", SourceLanguage::CSharp, R"CS(
using System;
namespace Demo {
    public class Widget {
        public int Count { get; set; }
        public void Render() { Helper(1, 2); }
        private int Helper(int a, int b) { return a + b; }
    }
}
)CS"},
    };
}

// Seeded real byte-range edits: keep the file mostly intact, splice in a mix of
// identifiers, punctuation, whitespace and comment text.
std::string apply_random_edit(const std::string& in, XorShift64& rng,
                              uint32_t& start, uint32_t& old_len, uint32_t& new_len) {
    static const char* kInsert[] = {
        "alpha", "beta", "42", "(", ")", "{", "}", ";", "::", "->",
        "\n", "  ", "\"str\"", "// note\n", "x + y", "struct S { int a; };\n"
    };
    const uint32_t n = static_cast<uint32_t>(in.size());
    start = rng.bounded(n + 1);
    const uint32_t max_del = (n > start) ? (n - start) : 0;
    old_len = rng.bounded(std::min<uint32_t>(max_del, 12) + 1);
    const char* ins = kInsert[rng.bounded(sizeof(kInsert) / sizeof(kInsert[0]))];
    new_len = static_cast<uint32_t>(std::char_traits<char>::length(ins));
    std::string out;
    out.reserve(in.size() - old_len + new_len);
    out.append(in, 0, start);
    out.append(ins, new_len);
    out.append(in, start + old_len, std::string::npos);
    return out;
}

void test_determinism() {
    std::printf("--- Test 1: parse determinism (ids/spans/hashes) ---\n");
    const AstIngestor ing;
    auto fixtures = make_fixtures();
    int fixtures_checked = 0;
    size_t symbols_total = 0;
    size_t edges_total = 0;
    for (const auto& f : fixtures) {
        ParseResult a = ing.parse_file("w2_ast", f.path, f.content, f.lang);
        ParseResult b = ing.parse_file("w2_ast", f.path, f.content, f.lang);
        std::string why;
        check(parse_eq(a, b, why), std::string(f.path) + " parses identically twice (" + why + ")");
        check(a.parse_us >= 0.0, std::string(f.path) + " parse_us is a real non-negative time");
        symbols_total += a.symbols.size();
        edges_total += a.edges.size();
        ++fixtures_checked;
    }
    check(fixtures_checked == 6, "all six language fixtures were parsed");
    check(symbols_total > 0 && edges_total > 0, "fixtures produced real symbols and edges");
    std::printf("    fixtures=%d symbols=%zu edges=%zu\n", fixtures_checked, symbols_total, edges_total);
}

void test_incremental_equality() {
    std::printf("--- Test 2: 20 random edits, incremental == fresh full parse ---\n");
    const AstIngestor ing;
    auto fixtures = make_fixtures();
    XorShift64 rng{0x9E3779B97F4A7C15ULL};

    constexpr int kEdits = 20;
    int edits_applied = 0;
    int edits_changing_result = 0;
    size_t symbols_total = 0;

    for (int e = 0; e < kEdits; ++e) {
        // Cycle the fixture set so every language sees edits.
        const Fixture& f = fixtures[static_cast<size_t>(e) % fixtures.size()];
        std::string current = f.content;

        // Establish the previous parse the incremental call is handed.
        ParseResult previous = ing.parse_file("w2_ast", f.path, current, f.lang);

        uint32_t start = 0, old_len = 0, new_len = 0;
        std::string edited = apply_random_edit(current, rng, start, old_len, new_len);
        check(edited != current, "edit really changed the bytes");
        ++edits_applied;

        ParseResult incremental = ing.parse_incremental(
            "w2_ast", f.path, previous, edited, start, old_len, new_len, f.lang);
        ParseResult fresh = ing.parse_file("w2_ast", f.path, edited, f.lang);

        check(incremental.incremental, "incremental reparse is marked incremental");
        check(!fresh.incremental, "fresh full parse is not marked incremental");

        std::string why;
        const bool equal = parse_eq(incremental, fresh, why);
        if (!equal) {
            std::fprintf(stderr, "    edit %d on %s at %u (del %u, ins %u): %s\n",
                         e, f.path, start, old_len, new_len, why.c_str());
        }
        check(equal, std::string("edit ") + std::to_string(e) + " on " + f.path +
                         " incremental == fresh (" + why + ")");

        std::string why_det;
        ParseResult fresh_again = ing.parse_file("w2_ast", f.path, edited, f.lang);
        check(parse_eq(fresh, fresh_again, why_det),
              std::string("edit ") + std::to_string(e) + " fresh parse is deterministic");
        std::string why_prev;
        if (!parse_eq(previous, incremental, why_prev)) {
            ++edits_changing_result;
        }
        symbols_total += incremental.symbols.size();
    }
    check(edits_applied == kEdits, "20 seeded edits were exercised");
    check(edits_changing_result > 0, "at least one edit changed the extracted structure");
    std::printf("    edits=%d languages=6 symbols_reparsed=%zu\n", edits_applied, symbols_total);
}

} // namespace

int main() {
    test_determinism();
    test_incremental_equality();
    std::printf("\n=== test_ast_ingestor summary: %d passed, %d failed ===\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
