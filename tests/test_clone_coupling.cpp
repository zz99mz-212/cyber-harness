// Plan 31 Wave 9 lane L9.2: P3 git change-coupling + P4 clone engine.
// Reference oracles live here (exact binomial sum, naive suffix array, hand
// coupling arithmetic) so the engine is judged by an independent producer.

#include "cyber/clone_engine.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <initializer_list>
#include <numeric>
#include <string>
#include <utility>
#include <vector>

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool condition, const std::string& message) {
    if (condition) {
        ++g_passed;
    } else {
        ++g_failed;
        std::printf("[FAIL] %s\n", message.c_str());
    }
}

bool close(double a, double b, double tol = 1e-12) {
    return std::fabs(a - b) <= tol * std::max(1.0, std::max(std::fabs(a), std::fabs(b)));
}

struct Rng {
    uint64_t state{0x243F6A8885A308D3ULL};

    uint64_t next_u64() noexcept {
        uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }
    uint32_t next_u32() noexcept { return static_cast<uint32_t>(next_u64() >> 32); }
};

using cyber::uscwm::Ast;
using cyber::uscwm::AstNode;
using cyber::uscwm::ClonePair;
using cyber::uscwm::CloneType;
using cyber::uscwm::NodeRole;

/* ---------------------------- AST fixtures ---------------------------- */

enum Kind : uint32_t {
    kProgram  = 1,
    kFunction = 2,
    kParam    = 3,
    kBlock    = 4,
    kIf       = 5,
    kIdent    = 6,
    kReturn   = 7,
    kBinOp    = 8,
    kLiteral  = 9,
    kWhile    = 10,
    kCall     = 11,
};

uint32_t add(Ast& ast, uint32_t kind, uint32_t label, NodeRole role,
             std::vector<uint32_t> children = {}) {
    ast.nodes.push_back(AstNode{kind, label, role, std::move(children)});
    return static_cast<uint32_t>(ast.nodes.size() - 1);
}

// Function f(a, b) { if (a) { return a + b; } return b - <literal>; }
Ast make_function(uint32_t id_a, uint32_t id_b, uint32_t literal) {
    Ast ast;
    ast.nodes.push_back(AstNode{kFunction, 1000, NodeRole::Structural, {}});
    const uint32_t pa          = add(ast, kParam, id_a, NodeRole::Identifier);
    const uint32_t pb          = add(ast, kParam, id_b, NodeRole::Identifier);
    const uint32_t block       = add(ast, kBlock, 0, NodeRole::Structural);
    const uint32_t cond        = add(ast, kIdent, id_a, NodeRole::Identifier);
    const uint32_t inner_block = add(ast, kBlock, 0, NodeRole::Structural);
    const uint32_t ret1        = add(ast, kReturn, 0, NodeRole::Structural);
    const uint32_t plus        = add(ast, kBinOp, 1, NodeRole::Structural);
    const uint32_t a1          = add(ast, kIdent, id_a, NodeRole::Identifier);
    const uint32_t b1          = add(ast, kIdent, id_b, NodeRole::Identifier);
    const uint32_t ret2        = add(ast, kReturn, 0, NodeRole::Structural);
    const uint32_t minus       = add(ast, kBinOp, 2, NodeRole::Structural);
    const uint32_t b2          = add(ast, kIdent, id_b, NodeRole::Identifier);
    const uint32_t lit         = add(ast, kLiteral, literal, NodeRole::Literal);
    const uint32_t if_node     = add(ast, kIf, 0, NodeRole::Structural);

    ast.nodes[plus].children        = {a1, b1};
    ast.nodes[minus].children       = {b2, lit};
    ast.nodes[ret1].children        = {plus};
    ast.nodes[ret2].children        = {minus};
    ast.nodes[inner_block].children = {ret1};
    ast.nodes[if_node].children     = {cond, inner_block};
    ast.nodes[block].children       = {if_node, ret2};
    ast.nodes[0].children           = {pa, pb, block};
    return ast;
}

// Deliberately different shape: while (x) { print(11, 12); print(x); }
Ast make_dissimilar() {
    Ast ast;
    ast.nodes.push_back(AstNode{kFunction, 2000, NodeRole::Structural, {}});
    const uint32_t param  = add(ast, kParam, 7, NodeRole::Identifier);
    const uint32_t block  = add(ast, kBlock, 0, NodeRole::Structural);
    const uint32_t loop   = add(ast, kWhile, 0, NodeRole::Structural);
    const uint32_t cond   = add(ast, kIdent, 7, NodeRole::Identifier);
    const uint32_t body   = add(ast, kBlock, 0, NodeRole::Structural);
    const uint32_t call1  = add(ast, kCall, 0, NodeRole::Structural);
    const uint32_t callee = add(ast, kIdent, 8, NodeRole::Identifier);
    const uint32_t lit1   = add(ast, kLiteral, 11, NodeRole::Literal);
    const uint32_t lit2   = add(ast, kLiteral, 12, NodeRole::Literal);
    const uint32_t call2  = add(ast, kCall, 0, NodeRole::Structural);
    const uint32_t callee2 = add(ast, kIdent, 8, NodeRole::Identifier);
    const uint32_t arg    = add(ast, kIdent, 7, NodeRole::Identifier);

    ast.nodes[call1].children = {callee, lit1, lit2};
    ast.nodes[call2].children = {callee2, arg};
    ast.nodes[body].children  = {call1, call2};
    ast.nodes[loop].children  = {cond, body};
    ast.nodes[block].children = {loop};
    ast.nodes[0].children     = {param, block};
    return ast;
}

struct Combined {
    Ast                   ast;
    std::vector<uint32_t> roots;
};

Combined combine(std::initializer_list<Ast> parts) {
    Combined out;
    out.ast.nodes.push_back(AstNode{kProgram, 0, NodeRole::Structural, {}});
    for (const Ast& part : parts) {
        const uint32_t offset = static_cast<uint32_t>(out.ast.nodes.size());
        for (AstNode node : part.nodes) {
            for (uint32_t& child : node.children) child += offset;
            out.ast.nodes.push_back(std::move(node));
        }
        out.roots.push_back(offset);
        out.ast.nodes[0].children.push_back(offset);
    }
    return out;
}

const ClonePair* find_pair(const std::vector<ClonePair>& pairs, uint32_t a, uint32_t b) {
    const uint32_t lo = std::min(a, b);
    const uint32_t hi = std::max(a, b);
    for (const ClonePair& pair : pairs) {
        if (pair.a == lo && pair.b == hi) return &pair;
    }
    return nullptr;
}

/* ------------------------- P4 clone engine --------------------------- */

void test_clone_types() {
    {
        const Combined c = combine({make_function(1, 2, 1), make_function(1, 2, 1)});
        const std::vector<ClonePair> pairs = cyber::uscwm::detect_clones(c.ast);
        const ClonePair* pair = find_pair(pairs, c.roots[0], c.roots[1]);
        check(pair != nullptr && pair->type == CloneType::Type1,
              "identical functions were not detected as Type 1");
    }
    {
        const Combined c = combine({make_function(1, 2, 1), make_function(11, 12, 1)});
        const std::vector<ClonePair> pairs = cyber::uscwm::detect_clones(c.ast);
        const ClonePair* pair = find_pair(pairs, c.roots[0], c.roots[1]);
        check(pair != nullptr && pair->type == CloneType::Type2,
              "identifier-renamed functions were not detected as Type 2");
    }
    {
        const Combined c = combine({make_function(1, 2, 1), make_function(1, 2, 42)});
        const std::vector<ClonePair> pairs = cyber::uscwm::detect_clones(c.ast);
        const ClonePair* pair = find_pair(pairs, c.roots[0], c.roots[1]);
        check(pair != nullptr && pair->type == CloneType::Type3,
              "literal-changed functions were not detected as Type 3");
    }
    {
        const Combined c = combine({make_function(1, 2, 1), make_dissimilar()});
        const std::vector<ClonePair> pairs = cyber::uscwm::detect_clones(c.ast);
        const ClonePair* pair = find_pair(pairs, c.roots[0], c.roots[1]);
        check(pair == nullptr, "dissimilar functions were reported as a clone");
    }
}

void test_determinism() {
    const Combined c = combine({make_function(1, 2, 1), make_function(11, 12, 1),
                                make_function(1, 2, 42), make_dissimilar(),
                                make_function(1, 2, 1)});
    const std::vector<ClonePair> first  = cyber::uscwm::detect_clones(c.ast);
    const std::vector<ClonePair> second = cyber::uscwm::detect_clones(c.ast);
    bool same = first.size() == second.size();
    if (same) {
        for (size_t i = 0; i < first.size(); ++i) {
            same = same && first[i].a == second[i].a && first[i].b == second[i].b &&
                   first[i].type == second[i].type && first[i].jaccard == second[i].jaccard &&
                   first[i].ted == second[i].ted && first[i].lcp_tokens == second[i].lcp_tokens;
        }
    }
    check(same, "detect_clones is not deterministic across runs");
}

void test_minhash_avx2_parity() {
    Rng rng;
    for (int trial = 0; trial < 8; ++trial) {
        const size_t n = static_cast<size_t>(rng.next_u32() % 200);
        std::vector<uint32_t> tokens(n);
        for (uint32_t& token : tokens) token = rng.next_u32();
        uint32_t scalar[64];
        uint32_t avx2[64];
        cyber::uscwm::minhash64_scalar(tokens.data(), tokens.size(), scalar);
        cyber::uscwm::minhash64_avx2(tokens.data(), tokens.size(), avx2);
        bool equal = true;
        for (int i = 0; i < 64; ++i) equal = equal && scalar[i] == avx2[i];
        check(equal, "MinHash AVX2 signature != scalar signature (trial " +
                         std::to_string(trial) + ")");
    }
    {
        uint32_t scalar[64];
        uint32_t avx2[64];
        cyber::uscwm::minhash64_scalar(nullptr, 0, scalar);
        cyber::uscwm::minhash64_avx2(nullptr, 0, avx2);
        bool equal = true;
        for (int i = 0; i < 64; ++i) equal = equal && scalar[i] == avx2[i];
        check(equal, "MinHash AVX2 parity failed on the empty token sequence");
    }
}

std::vector<uint32_t> naive_suffix_array(const std::vector<uint32_t>& s) {
    std::vector<uint32_t> sa(s.size());
    std::iota(sa.begin(), sa.end(), 0u);
    std::sort(sa.begin(), sa.end(), [&](uint32_t x, uint32_t y) {
        while (x < s.size() && y < s.size()) {
            if (s[x] != s[y]) return s[x] < s[y];
            ++x;
            ++y;
        }
        return x == s.size() && y != s.size();
    });
    return sa;
}

void test_suffix_array_and_lcp() {
    Rng rng;
    for (int trial = 0; trial < 60; ++trial) {
        const size_t n = static_cast<size_t>(rng.next_u32() % 48);
        const uint32_t alphabet = 2 + rng.next_u32() % 5;
        std::vector<uint32_t> s(n);
        for (uint32_t& value : s) value = rng.next_u32() % alphabet;

        const std::vector<uint32_t> sa   = cyber::uscwm::sais_suffix_array(s);
        const std::vector<uint32_t> want = naive_suffix_array(s);
        check(sa == want, "SA-IS suffix array != naive reference (trial " +
                              std::to_string(trial) + ")");

        const std::vector<uint32_t> lcp = cyber::uscwm::kasai_lcp(s, sa);
        bool lcp_ok = lcp.size() == n;
        if (lcp_ok) {
            for (size_t i = 1; i < n; ++i) {
                uint32_t common = 0;
                uint32_t x = sa[i - 1], y = sa[i];
                while (x < n && y < n && s[x] == s[y]) {
                    ++common;
                    ++x;
                    ++y;
                }
                lcp_ok = lcp_ok && lcp[i] == common;
            }
        }
        check(lcp_ok, "Kasai LCP != naive reference (trial " + std::to_string(trial) + ")");
    }
    {
        const std::vector<uint32_t> a{1, 2, 3, 4};
        const std::vector<uint32_t> b{9, 2, 3, 5};
        check(cyber::uscwm::longest_common_substring(a, b) == 2,
              "longest common substring was not 2");
    }
}

void test_ted() {
    const Ast base = make_function(1, 2, 1);
    check(cyber::uscwm::zhang_shasha_ted(base, 0, base, 0) == 0.0,
          "TED of an identical tree is not 0");
    const double renamed = cyber::uscwm::zhang_shasha_ted(base, 0, make_function(11, 12, 1), 0);
    const double dissimilar =
        cyber::uscwm::zhang_shasha_ted(base, 0, make_dissimilar(), 0);
    check(renamed > 0.0 && renamed < dissimilar,
          "TED ordering wrong: renamed should be closer than dissimilar");
}

/* ----------------------- P3 change coupling -------------------------- */

// Independent exact reference: long-double pmf sum (no lgamma shortcut reuse).
long double exact_binomial_upper(uint32_t k, uint32_t n, double p) {
    if (k == 0) return 1.0L;
    if (k > n) return 0.0L;
    const long double pp = p;
    const long double qq = 1.0L - pp;
    const long double log_n = std::lgamma(static_cast<long double>(n) + 1.0L);
    long double sum = 0.0L;
    for (uint32_t i = k; i <= n; ++i) {
        const long double log_comb = log_n - std::lgamma(static_cast<long double>(i) + 1.0L) -
                                    std::lgamma(static_cast<long double>(n - i) + 1.0L);
        sum += std::exp(log_comb + static_cast<long double>(i) * std::log(pp) +
                        static_cast<long double>(n - i) * std::log(qq));
    }
    return sum;
}

void test_binomial_p_value() {
    // Hand value: P(X >= 7 | n=10, p=1/2) = (120 + 45 + 10 + 1) / 1024.
    check(close(cyber::uscwm::binomial_upper_tail_p(7, 10, 0.5), 176.0 / 1024.0),
          "binomial upper tail != the hand-computed 176/1024");
    check(cyber::uscwm::binomial_upper_tail_p(0, 37, 0.4) == 1.0,
          "P(X >= 0) is not 1");
    check(cyber::uscwm::binomial_upper_tail_p(11, 10, 0.5) == 0.0,
          "P(X > n) is not 0");

    // Exact branch (n <= 100) against the long-double reference.
    for (const auto& [k, n, p] : std::array<std::array<double, 3>, 5>{
             std::array<double, 3>{30, 100, 0.2}, std::array<double, 3>{50, 100, 0.5},
             std::array<double, 3>{1, 64, 0.01}, std::array<double, 3>{99, 100, 0.9},
             std::array<double, 3>{12, 40, 0.3}}) {
        const double got  = cyber::uscwm::binomial_upper_tail_p(
            static_cast<uint32_t>(k), static_cast<uint32_t>(n), p);
        const double want = static_cast<double>(exact_binomial_upper(
            static_cast<uint32_t>(k), static_cast<uint32_t>(n), p));
        check(close(got, want, 1e-9), "exact binomial tail mismatch for k=" +
                                         std::to_string(k) + " n=" + std::to_string(n));
    }

    // erf branch (n > 100) must stay close to the exact tail.
    const double normal = cyber::uscwm::binomial_upper_tail_p(60, 101, 0.5);
    const double exact  = static_cast<double>(exact_binomial_upper(60, 101, 0.5));
    check(std::fabs(normal - exact) < 0.02,
          "continuity-corrected erf tail drifted from the exact tail");
    check(normal < cyber::uscwm::binomial_upper_tail_p(40, 101, 0.5),
          "erf tail is not monotone decreasing in k");
}

const char* kGitLog =
    "commit aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
    "Author: A <a@example.com>\n"
    "Date:   Mon Jan 1 00:00:00 2026 +0000\n"
    "\n"
    "    first commit\n"
    "\n"
    "10\t2\tsrc/a.cpp\n"
    "3\t0\tsrc/b.cpp\n"
    "\n"
    "commit bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n"
    "Merge: 1111111 2222222\n"
    "Author: A <a@example.com>\n"
    "Date:   Tue Jan 2 00:00:00 2026 +0000\n"
    "\n"
    "    merge a branch\n"
    "\n"
    "1\t1\tsrc/a.cpp\n"
    "-\t-\tassets/logo.bin\n"
    "1\t0\tsrc/c.cpp\n"
    "\n"
    "commit cccccccccccccccccccccccccccccccccccccccc\n"
    "Author: A <a@example.com>\n"
    "Date:   Wed Jan 3 00:00:00 2026 +0000\n"
    "\n"
    "    empty commit\n";

void test_git_log_parser() {
    cyber::uscwm::GitLogParser parser;
    const std::string text = kGitLog;
    for (size_t i = 0; i < text.size(); i += 7) parser.feed(std::string_view(text).substr(i, 7));
    parser.finish();
    const std::vector<cyber::uscwm::GitCommit> commits = parser.take_commits();
    check(commits.size() == 3, "git log parser did not return 3 commits");
    if (commits.size() == 3) {
        check(commits[0].commit == "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
              "first commit id wrong");
        check(!commits[0].merge && commits[0].files.size() == 2,
              "first commit should be a non-merge with 2 files");
        check(commits[0].files[0].added == 10 && commits[0].files[0].deleted == 2 &&
                  commits[0].files[0].path == "src/a.cpp",
              "first numstat row wrong");
        check(commits[1].merge, "merge commit not flagged");
        check(commits[1].files.size() == 3, "merge commit file count wrong");
        check(commits[1].files[1].binary && commits[1].files[1].path == "assets/logo.bin",
              "binary numstat row not flagged");
        check(commits[2].commit.starts_with("cccc") && commits[2].files.empty(),
              "empty commit not preserved");
    }

    cyber::uscwm::GitLogParser capped(2);
    capped.feed(
        "commit dddd\n"
        "Merge: 1 2\n"
        "\n"
        "1\t0\tz.cpp\n"
        "1\t0\ta.cpp\n"
        "1\t0\tm.cpp\n");
    capped.finish();
    const auto capped_commits = capped.take_commits();
    check(capped.merge_capped_commits() == 1, "merge cap counter not incremented");
    check(capped_commits.size() == 1 && capped_commits[0].files.size() == 2,
          "merge commit was not capped to 2 files");
    if (capped_commits.size() == 1 && capped_commits[0].files.size() == 2) {
        check(capped_commits[0].files[0].path == "a.cpp" &&
                  capped_commits[0].files[1].path == "m.cpp",
              "merge cap did not keep the first sorted paths");
    }
}

cyber::uscwm::GitCommit commit_of(std::string id, bool merge,
                                  std::vector<std::string> paths) {
    cyber::uscwm::GitCommit commit;
    commit.commit = std::move(id);
    commit.merge  = merge;
    for (std::string& path : paths) {
        commit.files.push_back(cyber::uscwm::NumstatFile{.path = std::move(path)});
    }
    return commit;
}

void test_change_coupling() {
    const std::vector<cyber::uscwm::GitCommit> commits{
        commit_of("c1", false, {"src/a.cpp", "src/b.cpp"}),
        commit_of("c2", false, {"src/a.cpp", "src/b.cpp", "lib/c.cpp"}),
        commit_of("c3", false, {"src/a.cpp"}),
    };
    const cyber::uscwm::CouplingGraph graph =
        cyber::uscwm::build_change_coupling(commits);
    check(graph.paths.size() == 3 && graph.commits == 3,
          "coupling graph did not intern 3 paths over 3 commits");
    check(graph.change_count.size() == 3 && graph.change_count[0] == 3 &&
              graph.change_count[1] == 2 && graph.change_count[2] == 1,
          "per-file change counts wrong");

    const std::vector<cyber::uscwm::CouplingEdge> edges = graph.edges();
    check(edges.size() == 3, "expected 3 undirected co-change edges");
    if (edges.size() == 3) {
        check(edges[0].file_a == 0 && edges[0].file_b == 1 && edges[0].co_changes == 2,
              "a-b co-change count wrong");
        check(close(edges[0].coupling, 2.0 / 3.0), "a-b coupling != co / max(c_a, c_b)");
        check(edges[1].file_a == 0 && edges[1].file_b == 2 && edges[1].co_changes == 1,
              "a-c co-change count wrong");
        check(close(edges[1].coupling, 1.0 / 3.0), "a-c coupling wrong");
        check(close(edges[2].coupling, 1.0 / 2.0), "b-c coupling wrong");
        // Symmetry of the CSR and the p-value across both directions.
        const auto& csr = graph.coupling;
        bool symmetric = true;
        for (uint32_t i = 0; i < csr.rows(); ++i) {
            for (uint32_t e = csr.row_ptr[i]; e < csr.row_ptr[i + 1]; ++e) {
                const uint32_t j = csr.col_idx[e];
                bool found = false;
                for (uint32_t f = csr.row_ptr[j]; f < csr.row_ptr[j + 1]; ++f) {
                    if (csr.col_idx[f] == i) {
                        found = true;
                        symmetric = symmetric && csr.values[f] == csr.values[e] &&
                                    graph.p_value[f] == graph.p_value[e];
                    }
                }
                symmetric = symmetric && found;
            }
        }
        check(symmetric, "co-change CSR is not symmetric");
        check(edges[0].p_value < 1.0 && edges[0].p_value >= 0.0,
              "co-change p-value out of range");
    }

    const std::vector<cyber::uscwm::DirectoryCoupling> dirs =
        cyber::uscwm::aggregate_directory_coupling(graph);
    check(dirs.size() == 1, "expected one cross-directory coupling pair");
    if (dirs.size() == 1) {
        check(dirs[0].dir_a == "lib" && dirs[0].dir_b == "src",
              "directory pair not canonical (lib, src)");
        check(dirs[0].co_changes == 2, "directory co-change sum wrong");
        check(close(dirs[0].coupling, 2.0 / 5.0), "directory coupling != 2 / max(5, 1)");
    }
}

void test_hotspots() {
    const std::vector<cyber::uscwm::HotspotMetric> metrics{
        {"a.cpp", 10.0, 2.0},
        {"b.cpp", 0.0, 10.0},
        {"c.cpp", 5.0, 6.0},
    };
    const std::vector<cyber::uscwm::HotspotScore> scores =
        cyber::uscwm::rank_hotspots(metrics);
    check(scores.size() == 3, "hotspot ranking lost a file");
    if (scores.size() == 3) {
        check(scores[0].path == "c.cpp", "hotspot top should be c.cpp");
        check(close(scores[0].score, 0.25), "hotspot score != norm(churn) * norm(cc)");
        check(close(scores[1].score, 0.0) && close(scores[2].score, 0.0),
              "hotspot zero scores wrong");
    }
}

} // namespace

int main() {
    test_binomial_p_value();
    test_git_log_parser();
    test_change_coupling();
    test_hotspots();
    test_clone_types();
    test_minhash_avx2_parity();
    test_suffix_array_and_lcp();
    test_ted();
    test_determinism();

    std::printf("test_clone_coupling: passed=%d failed=%d\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
