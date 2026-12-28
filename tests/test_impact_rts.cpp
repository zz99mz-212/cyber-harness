// tests/test_impact_rts.cpp - Plan 30 U13 (L4.5): semantic impact-radius test selection.
//
// compute_impact_radius() is exercised over the three dependency sources it
// fuses (MAG, LSP edges, GCC -MMD rules):
//   1. 20 planted regressions select exactly their owning test: 0 false-negative
//      escapes and rts_escape == 0;
//   2. a shared header reaches every TU that includes it, a source change only
//      its own TU, and a real read-only -MMD file parses;
//   3. an LSP cross-TU reference edge is a real dependency;
//   4. a unit with no provable owning test is audited (rts_escape + detail),
//      never silently dropped; an unknown changed file escapes and falls back
//      to Tier-0 unless conservative_on_unknown is cleared;
//   5. serialization is deterministic;
//   6. a MAG header dependency selects the test behind it;
//   7. 20 planted regressions that only reach their test transitively (MAG +
//      LSP + .d mixed) are all selected: 0 false negatives, 0 escapes, and a
//      deliberately cut chain surfaces escapes instead of silently passing.
//
// CW_30_22 is the named cut-wire case `zero_escape_and_cached_honeypot_pch`.
// Every case also runs when the binary is invoked with no arguments.

#include "cyber/core.hpp"
#include "cyber/fortress.hpp"
#include "cyber/impact_rts.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/obj_cache.hpp"

#include "harness_root.hpp"

#include <unistd.h>

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <string>
#include <vector>

using namespace cyber::metrology;
namespace arch = cyber::arch;
namespace fs = std::filesystem;

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool condition, const std::string& message) {
    if (condition) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << message << '\n';
    }
}

template <typename A, typename B>
void check_eq(const A& a, const B& b, const std::string& message) {
    if (a == b) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << message << " (" << a << " vs " << b << ")\n";
    }
}

bool contains(const std::vector<std::string>& v, const std::string& s) {
    return std::find(v.begin(), v.end(), s) != v.end();
}

// Fixtures live in tests/fixtures; $CYBER_FIXTURE_DIR overrides the directory
// so the cut-wire's non-vacuity can be proved with a violating fixture.
std::string fixture_dir() {
    if (const char* env = std::getenv("CYBER_FIXTURE_DIR"); env != nullptr && *env != '\0') {
        return env;
    }
    return test_support::harness_root() + "/tests/fixtures";
}

bool read_fixture_json(const std::string& name, cyber::json::Value* out) {
    const fs::path path = fs::path(fixture_dir()) / name;
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        std::cerr << "[FAIL] cannot open fixture " << path << '\n';
        return false;
    }
    const std::string text((std::istreambuf_iterator<char>(in)),
                           std::istreambuf_iterator<char>());
    const cyber::json::ParseResult parsed = cyber::json::parse(text);
    if (!parsed.ok) {
        std::cerr << "[FAIL] fixture " << path
                  << " is not valid JSON: " << cyber::json::parse_error_name(parsed.error)
                  << '\n';
        return false;
    }
    *out = parsed.value;
    return true;
}

// SHA-256 over sorted (relative path, '\0', bytes, '\0'): equal digests mean
// byte-identical trees, so a memo keyed by it can never serve another corpus.
std::string tree_sha256(const std::map<std::string, std::string>& files) {
    std::string blob;
    for (const auto& [path, bytes] : files) {
        blob += path;
        blob.push_back('\0');
        blob += bytes;
        blob.push_back('\0');
    }
    return cyber::core::sha256_hex(blob);
}

std::string json_tree_sha256(const cyber::json::Value& tree) {
    std::map<std::string, std::string> files;
    for (const auto& [path, value] : tree.fields) {
        if (value.kind == cyber::json::Value::Kind::String) files[path] = value.text;
    }
    return tree_sha256(files);
}

std::string directory_tree_sha256(const fs::path& root) {
    std::map<std::string, std::string> files;
    std::error_code ec;
    std::vector<fs::path> paths;
    fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied, ec);
    const fs::recursive_directory_iterator end;
    while (!ec && it != end) {
        if (it->is_regular_file(ec)) paths.push_back(it->path());
        it.increment(ec);
    }
    std::sort(paths.begin(), paths.end());
    for (const fs::path& p : paths) {
        const std::string rel = fs::relative(p, root, ec).generic_string();
        std::ifstream in(p, std::ios::binary);
        if (!in) return {};
        files[rel] = std::string((std::istreambuf_iterator<char>(in)),
                                std::istreambuf_iterator<char>());
    }
    return tree_sha256(files);
}

void add_node(arch::MacroArchGraph& mag, const std::string& id, arch::NodeKind kind,
              const std::string& rel_path = {}) {
    arch::Node n;
    n.id = id;
    n.name = id;
    n.kind = kind;
    n.evidence = arch::EvidenceState::Observed;
    if (!rel_path.empty()) n.attrs["rel_path"] = rel_path;
    std::string err;
    check(mag.add_node(std::move(n), &err), "add_node " + id + ": " + err);
}

void add_edge(arch::MacroArchGraph& mag, const std::string& from, const std::string& to,
              arch::EdgeKind kind) {
    arch::Edge e;
    e.from = from;
    e.to = to;
    e.kind = kind;
    std::string err;
    check(mag.add_edge(std::move(e), &err), "add_edge " + from + " -> " + to + ": " + err);
}

// A real .d file from a build tree, read-only. $CYBER_BUILD_DIR wins, then the
// shared build/, then any per-lane build directory (sorted for determinism).
fs::path real_dependency_file() {
    const fs::path root = test_support::harness_root();
    std::error_code ec;
    if (const char* env = std::getenv("CYBER_BUILD_DIR"); env != nullptr && env[0] != '\0') {
        const fs::path p = fs::path(env) / "accounting.d";
        if (fs::exists(p, ec)) return p;
    }
    const fs::path shared = root / "build" / "accounting.d";
    if (fs::exists(shared, ec)) return shared;

    std::vector<fs::path> nested;
    const fs::path build = root / "build";
    if (fs::is_directory(build, ec)) {
        for (const auto& entry : fs::directory_iterator(build, ec)) {
            const fs::path candidate = entry.path() / "accounting.d";
            if (entry.is_directory(ec) && fs::exists(candidate, ec)) nested.push_back(candidate);
        }
    }
    std::sort(nested.begin(), nested.end());
    return nested.empty() ? fs::path{} : nested.front();
}

/* ---- 1. 20 planted regressions, 0 false-negative escapes ---------------- */
void test_twenty_planted_regressions_zero_escape() {
    cyber::json::Value doc;
    check(read_fixture_json("planted_20_regressions.json", &doc), "regression fixture loads");
    const cyber::json::Value* units = doc.find("units");
    check(units != nullptr && units->kind == cyber::json::Value::Kind::Array,
          "fixture declares units");
    if (units == nullptr || units->kind != cyber::json::Value::Kind::Array) return;
    check_eq(units->items.size(), std::size_t{20}, "fixture has 20 planted regressions");

    struct Unit {
        std::string source;
        std::string test;
    };
    std::vector<Unit> parsed;
    arch::MacroArchGraph mag;
    for (const cyber::json::Value& item : units->items) {
        Unit u;
        const bool ok = cyber::json::read_string(item, "source", &u.source) &&
                        cyber::json::read_string(item, "test", &u.test);
        check(ok, "planted regression is well formed");
        if (!ok) continue;
        parsed.push_back(u);
        add_node(mag, u.source, arch::NodeKind::SourceUnit, u.source);
        add_node(mag, u.test, arch::NodeKind::Test, u.test);
        add_edge(mag, u.test, u.source, arch::EdgeKind::Tests);
    }

    int false_negatives = 0;
    std::uint64_t total_escapes = 0;
    for (const Unit& u : parsed) {
        const RtsSelection sel = compute_impact_radius(mag, {}, {}, {u.source});
        if (!contains(sel.selected_tests, u.test)) {
            ++false_negatives;
        }
        /* No unrelated test may be dragged in for a leaf source change. */
        check_eq(sel.selected_tests.size(), std::size_t{1},
                 "leaf source selects exactly its owning test: " + u.source);
        total_escapes += sel.rts_escape;
    }
    check_eq(false_negatives, 0, "no planted regression escaped");
    check_eq(total_escapes, std::uint64_t{0}, "no RTS escape for owned units");
}

/* ---- 2. .d parsing + transitive header closure across TUs ---------------- */
void test_mmd_transitive_header_closure() {
    const std::string text =
        "build/a.o: src/a.cpp include/common.hpp \\\n"
        " include/deep/one.hpp include/deep/two.hpp\n"
        "include/common.hpp:\n"
        "include/deep/one.hpp:\n";
    const std::vector<DepRule> rules = parse_dependency_text_all(text);
    check_eq(rules.size(), std::size_t{1}, "one real rule (empty -MP targets dropped)");
    if (!rules.empty()) {
        check_eq(rules[0].object, std::string("build/a.o"), "rule target");
        check_eq(rules[0].prerequisites.size(), std::size_t{4}, "continuation joined");
        check_eq(rules[0].prerequisites[0], std::string("src/a.cpp"), "source first");
        check_eq(rules[0].prerequisites[1], std::string("include/common.hpp"), "first header");
    }

    /* Two TUs share common.hpp; changing it must select both tests. */
    std::vector<DepRule> deps;
    deps.push_back({"build/test_a.o", {"tests/test_a.cpp", "src/a.cpp", "include/common.hpp"}});
    deps.push_back({"build/test_b.o", {"tests/test_b.cpp", "src/b.cpp", "include/common.hpp"}});
    deps.push_back({"build/c.o", {"src/c.cpp", "include/only_c.hpp"}});
    arch::MacroArchGraph empty;

    RtsSelection sel = compute_impact_radius(empty, {}, deps, {"include/common.hpp"});
    check(contains(sel.selected_tests, "tests/test_a.cpp"), "shared header -> test_a");
    check(contains(sel.selected_tests, "tests/test_b.cpp"), "shared header -> test_b");
    check(!contains(sel.selected_tests, "tests/test_c.cpp"), "shared header does not reach c");
    check_eq(sel.rts_escape, std::uint64_t{0}, "no escape for a covered header");

    /* A source change only reaches its own TU. */
    sel = compute_impact_radius(empty, {}, deps, {"src/a.cpp"});
    check(contains(sel.selected_tests, "tests/test_a.cpp"), "source change -> own TU");
    check(!contains(sel.selected_tests, "tests/test_b.cpp"), "source change does not reach b");

    /* Real -MMD data from a build tree (read-only). */
    const fs::path real = real_dependency_file();
    if (!real.empty()) {
        std::vector<std::string> nodata;
        const std::vector<DepRule> parsed = parse_dependency_files({real}, &nodata);
        check(!parsed.empty(), "real .d parsed to at least one rule");
        check(nodata.empty(), "real .d had no unreadable input");
        if (!parsed.empty()) {
            check(parsed[0].object.find("accounting") != std::string::npos,
                  "real .d target is the accounting object");
            bool has_src = false;
            for (const auto& p : parsed[0].prerequisites) {
                if (p.find("src/control/accounting.cpp") != std::string::npos) has_src = true;
            }
            check(has_src, "real .d lists src/control/accounting.cpp");
        }
    } else {
        std::cout << "[skip] no build accounting.d present\n";
    }
}

/* ---- 3. LSP cross-TU reference edge -------------------------------------- */
void test_lsp_cross_tu_reference() {
    arch::MacroArchGraph mag;
    add_node(mag, "tests/test_b.cpp", arch::NodeKind::Test, "tests/test_b.cpp");
    add_node(mag, "src/b.cpp", arch::NodeKind::SourceUnit, "src/b.cpp");
    add_edge(mag, "tests/test_b.cpp", "src/b.cpp", arch::EdgeKind::Tests);

    std::vector<LspImpactEdge> lsp;
    lsp.push_back({"src/b.cpp", "src/a.cpp", "cyber::a::f", "reference"});
    const RtsSelection sel = compute_impact_radius(mag, lsp, {}, {"src/a.cpp"});
    check(contains(sel.selected_tests, "tests/test_b.cpp"),
          "LSP reference edge selects the referencing TU's test");
    check_eq(sel.rts_escape, std::uint64_t{0}, "LSP-covered change has no escape");
}

/* ---- 4. Escapes are audited, never hidden -------------------------------- */
void test_tier1_escape_audited_not_hidden() {
    arch::MacroArchGraph mag;
    add_node(mag, "src/orphan.cpp", arch::NodeKind::SourceUnit, "src/orphan.cpp");
    add_node(mag, "tests/test_ok.cpp", arch::NodeKind::Test, "tests/test_ok.cpp");
    add_node(mag, "src/ok.cpp", arch::NodeKind::SourceUnit, "src/ok.cpp");
    add_edge(mag, "tests/test_ok.cpp", "src/ok.cpp", arch::EdgeKind::Tests);

    RtsSelection sel = compute_impact_radius(mag, {}, {}, {"src/orphan.cpp"});
    check_eq(sel.rts_escape, std::uint64_t{1}, "untested unit counts exactly one escape");
    check_eq(sel.escape_details.size(), std::size_t{1}, "escape is surfaced as a detail");
    if (!sel.escape_details.empty()) {
        check(sel.escape_details[0].find("no-owning-test") != std::string::npos,
              "escape detail names no-owning-test");
    }

    sel = compute_impact_radius(mag, {}, {}, {"src/never_seen.cpp"});
    check_eq(sel.rts_escape, std::uint64_t{1}, "unknown changed file escapes");
    check(sel.tier0_fallback, "unknown changed file falls back to Tier-0");
    check(contains(sel.selected_tests, "tests/test_ok.cpp"), "Tier-0 selects every test");
    if (!sel.escape_details.empty()) {
        check(sel.escape_details[0].find("unknown-to-graph") != std::string::npos,
              "escape detail names unknown-to-graph");
    }

    RtsOptions no_fallback;
    no_fallback.conservative_on_unknown = false;
    sel = compute_impact_radius(mag, {}, {}, {"src/never_seen.cpp"}, no_fallback);
    check(!sel.tier0_fallback, "conservative_on_unknown=false keeps Tier-1 selection");
    check_eq(sel.rts_escape, std::uint64_t{1}, "escape is still audited without fallback");
}

/* ---- 5. Deterministic serialization -------------------------------------- */
void test_deterministic_json() {
    arch::MacroArchGraph mag;
    add_node(mag, "src/z.cpp", arch::NodeKind::SourceUnit, "src/z.cpp");
    add_node(mag, "src/a.cpp", arch::NodeKind::SourceUnit, "src/a.cpp");
    add_node(mag, "tests/test_z.cpp", arch::NodeKind::Test, "tests/test_z.cpp");
    add_edge(mag, "tests/test_z.cpp", "src/z.cpp", arch::EdgeKind::Tests);
    add_edge(mag, "src/z.cpp", "src/a.cpp", arch::EdgeKind::DependsOn);

    const RtsSelection a = compute_impact_radius(mag, {}, {}, {"src/a.cpp"});
    const RtsSelection b = compute_impact_radius(mag, {}, {}, {"src/a.cpp"});
    check_eq(a.to_json(), b.to_json(), "equal inputs serialize byte-identically");
    check(a.to_json().find("\"rts_escape\":0") != std::string::npos, "JSON carries rts_escape");
}

/* ---- 6. MAG symbol collapse + header dependency -------------------------- */
void test_mag_header_dependency() {
    arch::MacroArchGraph mag;
    add_node(mag, "include/cyber/x.hpp", arch::NodeKind::SourceUnit, "include/cyber/x.hpp");
    add_node(mag, "src/x.cpp", arch::NodeKind::SourceUnit, "src/x.cpp");
    add_node(mag, "tests/test_x.cpp", arch::NodeKind::Test, "tests/test_x.cpp");
    add_edge(mag, "src/x.cpp", "include/cyber/x.hpp", arch::EdgeKind::DependsOn);
    add_edge(mag, "tests/test_x.cpp", "src/x.cpp", arch::EdgeKind::Tests);

    const RtsSelection sel = compute_impact_radius(mag, {}, {}, {"include/cyber/x.hpp"});
    check(contains(sel.selected_tests, "tests/test_x.cpp"), "header -> source -> test closure");
    check_eq(sel.rts_escape, std::uint64_t{0}, "covered header has no escape");
}

/* ---- 7. 20 planted transitive regressions: 0 false-negative escapes ------ */
//
// Each chain only reaches its test through intermediate edges spread over the
// three dependency sources:
//
//   changed header <--(.d include)-- mid.cpp <--(MAG DependsOn)-- top.cpp
//                  <--(LSP reference)                         <--(MAG Tests)-- test
//
// so a selector that only looks at direct test->source edges would miss every
// one of them. A miss is a false negative; the escape audit must never hide it.
void test_twenty_transitive_planted_regressions_zero_escape() {
    struct Chain {
        std::string deep;
        std::string mid;
        std::string top;
        std::string test;
    };
    constexpr int kChains = 20;
    std::vector<Chain> chains;
    arch::MacroArchGraph mag;
    std::vector<LspImpactEdge> lsp;
    std::vector<DepRule> deps;

    for (int i = 0; i < kChains; ++i) {
        const std::string n = std::to_string(i);
        Chain c;
        c.deep = "include/chain_" + n + "/deep.hpp";
        c.mid = "src/chain_" + n + "/mid.cpp";
        c.top = "src/chain_" + n + "/top.cpp";
        c.test = "tests/chain_" + n + "/test_regression.cpp";
        chains.push_back(c);

        add_node(mag, c.mid, arch::NodeKind::SourceUnit, c.mid);
        add_node(mag, c.top, arch::NodeKind::SourceUnit, c.top);
        add_node(mag, c.test, arch::NodeKind::Test, c.test);
        add_edge(mag, c.test, c.top, arch::EdgeKind::Tests);
        add_edge(mag, c.top, c.mid, arch::EdgeKind::DependsOn);

        lsp.push_back({c.mid, c.deep, "cyber::chain_" + n + "::symbol", "reference"});
        deps.push_back({"build/chain_" + n + "/mid.o", {c.mid, c.deep}});
    }

    int false_negatives = 0;
    int over_selected = 0;
    std::uint64_t total_escapes = 0;
    for (const Chain& c : chains) {
        const RtsSelection sel = compute_impact_radius(mag, lsp, deps, {c.deep});
        if (!contains(sel.selected_tests, c.test)) ++false_negatives;
        if (sel.selected_tests.size() != 1) ++over_selected;
        total_escapes += sel.rts_escape;
    }
    std::cout << "transitive planted regressions: chains=" << kChains
              << " false_negatives=" << false_negatives
              << " over_selected=" << over_selected << " escapes=" << total_escapes << "\n";
    check_eq(false_negatives, 0, "every transitive chain selects its covering test");
    check_eq(over_selected, 0, "no cross-chain over-selection");
    check_eq(total_escapes, std::uint64_t{0}, "no RTS escape across 20 transitive chains");

    /* Non-vacuity (cut wire): remove the top->mid edge. The test can no longer
     * reach the changed header, so it must be unselected AND the uncovered
     * units must be surfaced as escapes - never a silent empty selection. */
    arch::MacroArchGraph cut;
    add_node(cut, "src/cut/top.cpp", arch::NodeKind::SourceUnit, "src/cut/top.cpp");
    add_node(cut, "tests/cut/test_cut.cpp", arch::NodeKind::Test, "tests/cut/test_cut.cpp");
    add_edge(cut, "tests/cut/test_cut.cpp", "src/cut/top.cpp", arch::EdgeKind::Tests);
    const std::vector<LspImpactEdge> cut_lsp{
        {"src/cut/mid.cpp", "include/cut/deep.hpp", "cyber::cut::symbol", "reference"}};
    const std::vector<DepRule> cut_deps{
        {"build/cut/mid.o", {"src/cut/mid.cpp", "include/cut/deep.hpp"}}};
    const RtsSelection broken =
        compute_impact_radius(cut, cut_lsp, cut_deps, {"include/cut/deep.hpp"});
    check(!contains(broken.selected_tests, "tests/cut/test_cut.cpp"),
          "a broken chain does not select the test");
    check(broken.rts_escape >= 2,
          "a broken chain surfaces escapes instead of silently passing (got " +
              std::to_string(broken.rts_escape) + ")");
}

/* ---- 8. Honeypot receipt keyed by the exact tree + PCH object cache ------- */
void test_cached_honeypot_and_pch() {
    /* The honeypot corpus is keyed by the exact tree SHA, so the same tree must
     * reproduce a byte-identical receipt. (The in-process memo counters are
     * private to the pipeline; the observable contract is tree SHA -> receipt.)
     */
    const fs::path oracles = fs::path(test_support::harness_root()) / "oracles";
    std::error_code ec;
    check(fs::is_directory(oracles, ec), "the honeypot corpus is present");
    if (fs::is_directory(oracles, ec)) {
        const std::string sha_a = directory_tree_sha256(oracles);
        const std::string sha_b = directory_tree_sha256(oracles);
        check(!sha_a.empty() && sha_a == sha_b, "the corpus tree SHA is stable");

        const cyber::fortress::HoneypotResult run_a =
            cyber::fortress::run_honeypot_suite(oracles.string());
        const cyber::fortress::HoneypotResult run_b =
            cyber::fortress::run_honeypot_suite(oracles.string());
        check(run_a.total_positive > 0, "the corpus has positive honeypots");
        check(run_a.caught_positive == run_a.total_positive && run_a.false_positives == 0,
              "the corpus is clean: caught=" + std::to_string(run_a.caught_positive) + "/" +
                  std::to_string(run_a.total_positive) + " fp=" +
                  std::to_string(run_a.false_positives));
        check(run_a.total_positive == run_b.total_positive &&
                  run_a.caught_positive == run_b.caught_positive &&
                  run_a.total_negative == run_b.total_negative &&
                  run_a.false_positives == run_b.false_positives &&
                  run_a.total_inverse == run_b.total_inverse &&
                  run_a.inverse_handled == run_b.inverse_handled &&
                  run_a.missed_vectors == run_b.missed_vectors &&
                  run_a.fp_fixtures == run_b.fp_fixtures,
              "the same exact tree SHA reproduces the honeypot receipt");
    }

    /* PCH / ABI object cache: content-addressed by the exact tree bytes, one
     * entry per tree, and a hit returns bit-identical payload bytes. */
    cyber::json::Value doc;
    check(read_fixture_json("planted_20_regressions.json", &doc), "cache fixture loads");
    const cyber::json::Value* cache_doc = doc.find("object_cache");
    check(cache_doc != nullptr && cache_doc->kind == cyber::json::Value::Kind::Object,
          "fixture declares object_cache");
    if (cache_doc == nullptr || cache_doc->kind != cyber::json::Value::Kind::Object) return;

    std::string compiler;
    std::string flags;
    check(cyber::json::read_string(*cache_doc, "compiler_identity", &compiler),
          "fixture declares compiler_identity");
    check(cyber::json::read_string(*cache_doc, "flags", &flags), "fixture declares flags");
    const cyber::json::Value* tree = cache_doc->find("tree");
    const cyber::json::Value* mutated = cache_doc->find("mutated_tree");
    check(tree != nullptr && tree->kind == cyber::json::Value::Kind::Object,
          "fixture declares the cached tree");
    check(mutated != nullptr && mutated->kind == cyber::json::Value::Kind::Object,
          "fixture declares the mutated tree");
    if (tree == nullptr || mutated == nullptr) return;

    const std::string tree_sha = json_tree_sha256(*tree);
    const std::string mutated_sha = json_tree_sha256(*mutated);
    check(!tree_sha.empty(), "the cached tree has a SHA");
    check(tree_sha != mutated_sha, "one changed byte is a different tree SHA");

    cyber::control::CacheKey key_in;
    key_in.compiler_identity = compiler;
    key_in.flags = flags;
    key_in.preprocessed_tu = tree_sha;
    const std::string key = cyber::control::object_cache_key(key_in);
    const std::string key_again = cyber::control::object_cache_key(key_in);
    check(key == key_again, "the same exact tree SHA yields one cache key");

    cyber::control::ObjCacheConfig config;
    config.root = fs::temp_directory_path() /
                  ("p30cwe_objcache_" + std::to_string(::getpid()));
    config.byte_budget = 1ull << 20;
    cyber::control::ObjCache cache(config);
    cache.clear();
    const auto kind = cyber::control::ObjectKind::PrecompiledHeader;
    const std::string payload = "PCH-BYTES:" + tree_sha;
    const auto stored = cache.store(kind, key, payload, "fixture-pch");
    check(stored.has_value(), "the PCH stores under the tree key");
    const auto hit_a = cache.lookup_bytes(kind, key);
    check(hit_a.has_value() && *hit_a == payload, "the cached PCH is bit-identical");
    const auto hit_b = cache.lookup_bytes(kind, key);
    check(hit_b.has_value() && *hit_b == payload, "a second lookup returns the same bytes");
    check(cache.stats().hits == 2, "one entry serves both lookups");
    check(cache.entries().size() == 1, "the exact tree occupies exactly one entry");

    key_in.preprocessed_tu = mutated_sha;
    const std::string mutated_key = cyber::control::object_cache_key(key_in);
    check(mutated_key != key, "a changed tree is a different cache key");
    check(!cache.lookup_bytes(kind, mutated_key).has_value(),
          "a changed tree is a cache miss");
    fs::remove_all(config.root, ec);
}

/* ---- CW_30_22 cut-wire case ---------------------------------------------- */
void test_cutwire_zero_escape_and_cached_honeypot_pch() {
    test_twenty_planted_regressions_zero_escape();
    test_mmd_transitive_header_closure();
    test_lsp_cross_tu_reference();
    test_tier1_escape_audited_not_hidden();
    test_deterministic_json();
    test_mag_header_dependency();
    test_twenty_transitive_planted_regressions_zero_escape();
    test_cached_honeypot_and_pch();
}

struct NamedTest {
    const char* name;
    void (*run)();
};

const NamedTest kTests[] = {
    {"twenty_planted_regressions_zero_escape", test_twenty_planted_regressions_zero_escape},
    {"mmd_transitive_header_closure", test_mmd_transitive_header_closure},
    {"lsp_cross_tu_reference", test_lsp_cross_tu_reference},
    {"tier1_escape_audited_not_hidden", test_tier1_escape_audited_not_hidden},
    {"deterministic_json", test_deterministic_json},
    {"mag_header_dependency", test_mag_header_dependency},
    {"twenty_transitive_planted_regressions_zero_escape",
     test_twenty_transitive_planted_regressions_zero_escape},
    {"cached_honeypot_and_pch", test_cached_honeypot_and_pch},
    {"zero_escape_and_cached_honeypot_pch", test_cutwire_zero_escape_and_cached_honeypot_pch},
};

} // namespace

int main(int argc, char** argv) {
    std::vector<std::string> requested;
    bool list = false;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--case") {
            if (i + 1 >= argc) {
                std::cerr << "test_impact_rts: --case requires a name\n";
                return 2;
            }
            requested.emplace_back(argv[++i]);
        } else if (arg == "--list") {
            list = true;
        } else {
            std::cerr << "test_impact_rts: unknown argument '" << arg << "'\n";
            return 2;
        }
    }
    if (list) {
        for (const NamedTest& t : kTests) std::cout << t.name << '\n';
        return 0;
    }
    if (requested.empty()) {
        for (const NamedTest& t : kTests) t.run();
    } else {
        for (const std::string& name : requested) {
            const NamedTest* found = nullptr;
            for (const NamedTest& t : kTests) {
                if (name == t.name) {
                    found = &t;
                    break;
                }
            }
            if (found == nullptr) {
                std::cerr << "test_impact_rts: unknown case '" << name << "'\n";
                return 2;
            }
            const int before = g_failed;
            found->run();
            if (g_failed == before) {
                std::cout << "PASS:" << name << '\n';
            } else {
                std::cerr << "RED:rts:false-negative-escape-or-duplicate-honeypot\n";
            }
        }
    }
    std::cout << "impact_rts: " << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
