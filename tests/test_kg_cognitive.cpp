#include "cyber/cognitive.hpp"
#include "cyber/core.hpp"
#include "cyber/kg.hpp"
#include "cyber/storage.hpp"

#include "harness_root.hpp"

#include <algorithm>
#include <array>
#include <cassert>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <numeric>
#include <random>
#include <sstream>
#include <string>
#include <vector>

#include <unistd.h>

namespace fs = std::filesystem;

namespace {

int g_tests_passed = 0;
int g_tests_failed = 0;

#define CHECK(cond, msg)                                                                        \
    do {                                                                                        \
        if (!(cond)) {                                                                          \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " -> " << (msg) << "\n";  \
            ++g_tests_failed;                                                                   \
            return false;                                                                       \
        }                                                                                       \
    } while (0)

/* Wall-clock budgets are calibrated for the optimized build. ASan+UBSan and
 * TSan at -O1 instrument every load/store in the tokenizer and
 * recursive-descent parser, so a fixed 2 ms parse budget measures the
 * instrumentation, not the product. The native bound stays exactly 2 ms; a
 * sanitizer lane scales it by the measured instrumentation factor.
 * CYBER_TEST_LATENCY_SCALE overrides the factor on a host slower than this one.
 *
 * Measured on the same ~300-line input (best of 9, this host):
 *   native 0.311-0.388 ms, ASan+UBSan 5.18-21.13 ms  ->  factor 13x-68x.
 *   native 0.344 ms,       TSan 2.393-8.332 ms       ->  factor  7x-24x.
 * Each sanitizer budget uses the next power of two above its worst observed
 * ratio (ASan 128x, TSan 64x) so a preempted run does not turn a real latency
 * bound into a flaky failure; a genuine parse regression multiplies the
 * instrumented cost and still trips the bound. */
#if defined(__SANITIZE_ADDRESS__)
constexpr bool kAddressSanitized = true;
constexpr bool kThreadSanitized  = false;
#elif defined(__SANITIZE_THREAD__)
constexpr bool kAddressSanitized = false;
constexpr bool kThreadSanitized  = true;
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(undefined_behavior_sanitizer)
constexpr bool kAddressSanitized = true;
constexpr bool kThreadSanitized  = false;
#elif __has_feature(thread_sanitizer)
constexpr bool kAddressSanitized = false;
constexpr bool kThreadSanitized  = true;
#else
constexpr bool kAddressSanitized = false;
constexpr bool kThreadSanitized  = false;
#endif
#else
constexpr bool kAddressSanitized = false;
constexpr bool kThreadSanitized  = false;
#endif

double latency_scale() {
    if (const char* raw = std::getenv("CYBER_TEST_LATENCY_SCALE")) {
        const double parsed = std::atof(raw);
        if (parsed > 0.0) return parsed;
    }
    if (kThreadSanitized) return 64.0;
    if (kAddressSanitized) return 128.0;
    return 1.0;
}

double incremental_parse_budget_ms() { return 2.0 * latency_scale(); }

// Resolve the harness root for repo-relative fixtures. test_support::harness_root()
// handles $CYBER_HARNESS_ROOT and a cwd inside the tree; when the binary is run
// from outside the tree (e.g. /tmp) fall back to walking up from the executable,
// which lives under <root>/build/... so the check works from any cwd.
fs::path test_harness_root() {
    const fs::path from_helper = test_support::harness_root();
    std::error_code ec;
    if (fs::exists(from_helper / "include" / "cyber" / "kg.hpp", ec)) return from_helper;
    fs::path dir = fs::read_symlink("/proc/self/exe", ec).parent_path();
    for (; !ec && !dir.empty(); dir = dir.parent_path()) {
        if (fs::exists(dir / "include" / "cyber" / "kg.hpp", ec)) return dir;
        if (dir.parent_path() == dir) break;
    }
    return from_helper;
}

bool test_cw_regex_in_kg() {
    // Scan include/cyber/kg.hpp and src/kg/*.cpp for forbidden regex includes/symbols.
    // Resolve from the harness root so the check runs from any working directory.
    const fs::path root = test_harness_root();
    std::vector<fs::path> files = {
        root / "include/cyber/kg.hpp",
        root / "src/kg/ast_ingestor.cpp",
        root / "src/kg/hyper_kg.cpp",
        root / "src/kg/refactor_actuator.cpp"
    };
    const std::string tok_inc = std::string("<reg") + "ex>";
    const std::string tok_std = std::string("std::reg") + "ex";

    for (const auto& p : files) {
        std::ifstream ifs(p);
        CHECK(ifs.good(), "Failed to open " + p.string());
        std::ostringstream oss;
        oss << ifs.rdbuf();
        std::string content = oss.str();
        CHECK(content.find(tok_inc) == std::string::npos, "CW_REGEX_IN_KG violated in " + p.string());
        CHECK(content.find(tok_std) == std::string::npos, "CW_REGEX_IN_KG std::regex violated in " + p.string());
    }
    return true;
}

bool test_zero_regex_ingestor_and_wl_clones() {
    using namespace cyber::kg;
    AstIngestor ingestor;

    // Verify all 15 canonical lowercase relation families
    for (size_t i = 0; i < kCanonicalRelationFamilies.size(); ++i) {
        CHECK(is_canonical_relation_family(kCanonicalRelationFamilies[i]), "Canonical family check failed");
    }
    CHECK(!is_canonical_relation_family("STRUCTURAL"), "Uppercase family must be rejected");

    // C++ with two structurally identical functions (renamed vars) for WL clone detection
    const std::string cpp_src = R"(
#include "cyber/core.hpp"
namespace engine {
extern "C" struct TelemetryPacket {
    uint64_t seq;
    uint32_t kind;
};
int alpha_compute(int a, int b) {
    int c = a + b;
    return c * 2;
}
int beta_compute(int x, int y) {
    int z = x + y;
    return z * 2;
}
int caller_fn(int v) {
    return alpha_compute(v, 1);
}
}
)";
    auto res = ingestor.parse_file("harness", "src/engine.cpp", cpp_src, SourceLanguage::Cpp);
    CHECK(res.parser_source.find("regex") == std::string::npos, "parser_source must not contain regex");
    CHECK(res.symbols.size() >= 4, "Expected >= 4 C++ symbols");
    CHECK(!res.edges.empty(), "Expected C++ include/call edges");
    CHECK(!res.holes.empty(), "Expected AST function body holes");

    // Check deterministic CID & WL clone match
    uint64_t wl_alpha = 0, wl_beta = 0;
    std::string cid_alpha;
    for (const auto& s : res.symbols) {
        CHECK(s.cid.size() == 16, "CID must be 16 hex chars");
        if (s.name == "alpha_compute") {
            wl_alpha = s.wl_hash;
            cid_alpha = s.cid;
        }
        if (s.name == "beta_compute") wl_beta = s.wl_hash;
    }
    CHECK(wl_alpha != 0 && wl_alpha == wl_beta, "WL subtree clone hash must match structurally identical functions");
    auto res2 = ingestor.parse_file("harness", "src/engine.cpp", cpp_src, SourceLanguage::Cpp);
    std::string cid_alpha2;
    for (const auto& s : res2.symbols) {
        if (s.name == "alpha_compute") cid_alpha2 = s.cid;
    }
    CHECK(cid_alpha == cid_alpha2, "Symbol CID must be deterministic");

    // Python, Rust, C# quick ingestion checks
    auto py_res = ingestor.parse_file("harness", "scripts/worker.py",
        "import os\ndef fetch_rows():\n    q = \"SELECT id FROM telemetry_events\"\n    return execute(q)\n");
    CHECK(!py_res.symbols.empty(), "Expected Python symbol");
    CHECK(!py_res.edges.empty(), "Expected Python import/SQL edges");

    auto rs_res = ingestor.parse_file("harness", "rust/src/lib.rs",
        "use std::mem;\nextern \"C\" fn verify_frame(x: u32) -> u32 { x + 1 }\n");
    CHECK(!rs_res.symbols.empty(), "Expected Rust symbol");

    auto cs_res = ingestor.parse_file("harness", "ui/NativeBridge.cs",
        "using System.Runtime.InteropServices;\nnamespace Ui {\n"
        "[LibraryImport(\"libcyber\")]\npublic static partial int TelemetryPacket();\n"
        "public string StatusLabel { get; set; }\n}\n");
    CHECK(cs_res.symbols.size() >= 2, "Expected C# LibraryImport and property symbols");

    return true;
}

bool test_cw_toy_hub_fixture() {
    using namespace cyber::kg;
    HyperKG kg;

    KgNode toy1;
    toy1.name = "producer_a";
    toy1.qname = "producer_a";
    toy1.kind = "function";
    CHECK(kg.add_node(toy1) == std::numeric_limits<uint32_t>::max(), "producer_a must be rejected");

    KgNode toy2;
    toy2.name = "n1";
    toy2.qname = "n1";
    toy2.kind = "function";
    CHECK(kg.add_node(toy2) == std::numeric_limits<uint32_t>::max(), "n1 must be rejected");

    AstIngestor ingestor;
    auto parsed = ingestor.parse_file("harness", "src/clean.cpp",
        "int producer_a() { return 1; }\nint n1() { return 2; }\nint real_scheduler() { return 3; }\n");
    kg.ingest_parse_result(parsed);
    CHECK(kg.count_toy_fixture_nodes() == 0, "CW_TOY_HUB_FIXTURE: 0 toy nodes allowed in live graph");
    CHECK(kg.find_by_qname("real_scheduler").has_value(), "Real symbol must exist");
    return true;
}

bool test_hyper_kg_contracts_antibodies_and_packet() {
    using namespace cyber::kg;
    AstIngestor ingestor;
    HyperKG kg;

    // 1. C++ extern "C" ABI + C# [LibraryImport]
    auto cpp_abi = ingestor.parse_file("harness", "include/abi.hpp",
        "extern \"C\" int cyber_dispatch(int x);\n");
    auto cs_abi = ingestor.parse_file("harness", "ui/Bridge.cs",
        "[LibraryImport(\"cyber\")]\npublic static partial int cyber_dispatch(int x);\n"
        "public int ActiveCycles { get; set; }\n");
    // 2. SQLite DDL + Python SQL query
    auto ddl = ingestor.parse_file("harness", "schema.sql",
        "CREATE TABLE IF NOT EXISTS cycle_metrics (id INTEGER PRIMARY KEY, val REAL);\n");
    auto py_sql = ingestor.parse_file("harness", "analytics.py",
        "def load_metrics():\n    sql = \"SELECT val FROM cycle_metrics\"\n    return run(sql)\n");
    // 3. XAML {Binding}
    auto xaml = ingestor.parse_file("harness", "ui/MainView.axaml",
        "<TextBlock Text=\"{Binding ActiveCycles}\" />\n");
    // 4. Build target <-> Test oracle
    auto cmake = ingestor.parse_file("harness", "CMakeLists.txt",
        "add_library(cyber_core src/core.cpp)\nadd_test(test_cyber_core test_core)\n");

    kg.ingest_parse_result(cpp_abi);
    kg.ingest_parse_result(cs_abi);
    kg.ingest_parse_result(ddl);
    kg.ingest_parse_result(py_sql);
    kg.ingest_parse_result(xaml);
    kg.ingest_parse_result(cmake);

    size_t linked = kg.link_cross_language_contracts();
    CHECK(linked >= 4, "Expected all 4 cross-language contract hyperedge kinds to be linked");
    CHECK(kg.hyperedge_count() >= 4, "Expected >= 4 hyperedges in HyperKG");

    auto opt_c = kg.find_by_qname("cyber_dispatch");
    CHECK(opt_c.has_value(), "cyber_dispatch symbol not found");
    auto br = kg.counterfactual_blast_radius_avx2(*opt_c, 3);
    auto br_sc = kg.counterfactual_blast_radius_scalar(*opt_c, 3);
    CHECK(br.impacted_nodes == br_sc.impacted_nodes, "AVX2 vs scalar blast radius mismatch");
    CHECK(!br.impacted_hyperedges.empty(), "Blast radius must traverse cross-language hyperedges");

    // Test MIT 8-layer lower-triangular axiomatic check (V49)
    KgNode low_layer;
    low_layer.name = "kernel_low";
    low_layer.qname = "kernel_low";
    low_layer.kind = "function";
    low_layer.mit_layer = 1;
    KgNode high_layer;
    high_layer.name = "ui_high";
    high_layer.qname = "ui_high";
    high_layer.kind = "function";
    high_layer.mit_layer = 6;
    uint32_t lid = kg.add_node(low_layer);
    uint32_t hid = kg.add_node(high_layer);
    kg.add_edge(lid, hid, RelationFamily::Structural, "depends_on");
    auto br_v49 = kg.counterfactual_blast_radius_avx2(lid, 2);
    CHECK(!br_v49.v49_ok && !br_v49.axiomatic_violations.empty(), "V49 must flag lower->higher layer violation");

    // Test Crash-Antibody memory & CognitivePacket
    std::string target_cid = kg.node(*opt_c).cid;
    std::string ab_id = kg.record_crash_antibody(target_cid, "z3_counterexample",
        "signed_overflow_on_neg_input", "clamp input >= 0 before shift");
    CHECK(!ab_id.empty(), "Antibody ID must be non-empty");
    auto pkt = kg.compile_cognitive_packet(target_cid, 128);
    CHECK(pkt.sha256_pin.size() == 64, "CognitivePacket must be SHA-256 pinned");
    CHECK(!pkt.ranked_nodes.empty(), "CognitivePacket must include ranked nodes");
    CHECK(pkt.antibodies.size() == 1, "CognitivePacket must inject relevant crash antibodies");

    return true;
}

std::string read_text_file(const fs::path& p) {
    std::ifstream ifs(p, std::ios::binary);
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

std::string file_sha256(const fs::path& p) {
    return cyber::core::sha256_hex(read_text_file(p));
}

fs::path make_refactor_fixture(const std::string& name) {
    const fs::path dir = fs::path("/tmp/opencode") / ("cyber_refactor_" + name);
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir / "include", ec);
    fs::create_directories(dir / "src", ec);
    auto w = [&](const std::string& rel, const std::string& s) {
        std::ofstream ofs(dir / rel, std::ios::binary | std::ios::trunc);
        ofs << s;
    };
    w("include/math_ops.hpp", "#pragma once\nint compute_norm(int a, int b);\n");
    w("src/math_ops.cpp",
      "#include \"math_ops.hpp\"\n"
      "int compute_norm(int a, int b) { return a * a + b * b; }\n");
    w("src/caller.cpp",
      "#include \"math_ops.hpp\"\n"
      "// compute_norm in a comment is not an identifier\n"
      "const char* label() { return \"compute_norm\"; }\n"
      "int call(int x) { return compute_norm(x, 3); }\n");
    w("src/main.cpp",
      "#include \"math_ops.hpp\"\n"
      "#include <cassert>\n"
      "int call(int x);\n"
      "int main() { assert(call(4) == 25); return 0; }\n");
    return dir;
}

std::map<std::string, std::string> fixture_shas(const fs::path& dir) {
    std::map<std::string, std::string> out;
    for (const char* rel : {"include/math_ops.hpp", "src/math_ops.cpp", "src/caller.cpp",
                            "src/main.cpp"}) {
        out[rel] = file_sha256(dir / rel);
    }
    return out;
}

bool test_refactor_rename_all_references() {
    using namespace cyber::kg;
    const fs::path dir = make_refactor_fixture("rename");
    const auto before = fixture_shas(dir);

    RefactorPlan plan;
    plan.workspace_root  = dir.string();
    plan.compile_command = "g++ -std=c++23 -fsyntax-only -I{root}/include {files}";
    RefactorOp op;
    op.kind       = RefactorOpKind::RenameSymbol;
    op.old_symbol = "compute_norm";
    op.new_symbol = "compute_norm_v2";
    plan.ops.push_back(op);

    RefactorActuator actuator;
    const RefactorReport rep = actuator.execute(plan);
    CHECK(rep.success, "rename failed: " + rep.error_message);
    CHECK(rep.llm_calls_made == 0, "actuator must make zero LLM calls");
    CHECK(rep.receipt.compile_ok, "scratch compile gate must pass");
    CHECK(rep.receipt.plan_sha256.size() == 64, "plan must be SHA-256 pinned");
    CHECK(rep.rollback != nullptr, "successful apply must expose a rollback capability");
    CHECK(!rep.edits.empty(), "plan must contain structured edits");

    const std::string caller = read_text_file(dir / "src/caller.cpp");
    CHECK(caller.find("compute_norm_v2(x, 3)") != std::string::npos,
          "call site must be renamed");
    CHECK(caller.find("\"compute_norm\"") != std::string::npos,
          "string literal must not be renamed by default");
    CHECK(caller.find("// compute_norm in a comment") != std::string::npos,
          "comment must not be renamed by default");
    CHECK(read_text_file(dir / "include/math_ops.hpp").find("compute_norm_v2") !=
              std::string::npos,
          "header declaration must be renamed");

    std::cout << "  refactor before/after SHA-256:\n";
    for (const auto& fr : rep.receipt.files) {
        const std::string now = file_sha256(dir / fr.path);
        CHECK(fr.before_sha256 == before.at(fr.path), "receipt before-SHA mismatch");
        CHECK(fr.after_sha256 == now, "receipt after-SHA mismatch");
        std::cout << "    " << fr.path << "\n      " << fr.before_sha256 << "\n      "
                  << fr.after_sha256 << "\n";
    }
    return true;
}

bool test_refactor_collision_refused() {
    using namespace cyber::kg;
    const fs::path dir = make_refactor_fixture("collision");
    {
        std::ofstream ofs(dir / "include/math_ops.hpp", std::ios::app);
        ofs << "int compute_norm_v2(int a, int b);\n";
    }
    const auto before = fixture_shas(dir);

    RefactorPlan plan;
    plan.workspace_root = dir.string();
    RefactorOp op;
    op.kind       = RefactorOpKind::RenameSymbol;
    op.old_symbol = "compute_norm";
    op.new_symbol = "compute_norm_v2";
    plan.ops.push_back(op);

    RefactorActuator actuator;
    const RefactorReport rep = actuator.execute(plan);
    CHECK(!rep.success, "collision must be refused");
    CHECK(rep.refusal == RefactorRefusal::NameCollision, "collision must be a typed refusal");
    CHECK(rep.rollback == nullptr, "refused plan must not expose a write rollback");
    for (const auto& [rel, sha] : before) {
        CHECK(file_sha256(dir / rel) == sha, "refused plan must not change " + rel);
    }
    return true;
}

bool test_refactor_compile_failure_is_noop() {
    using namespace cyber::kg;
    const fs::path dir = make_refactor_fixture("compile_fail");
    const auto before = fixture_shas(dir);

    RefactorPlan plan;
    plan.workspace_root  = dir.string();
    plan.compile_command = "g++ -std=c++23 -fsyntax-only -I{root}/include {files}";
    RefactorOp op;
    op.kind          = RefactorOpKind::ChangeSignature;
    op.old_symbol    = "compute_norm";
    op.old_signature = "(int a, int b)";
    op.new_signature = "(MissingType a, int b)"; // undeclared type: scratch compile must fail
    plan.ops.push_back(op);

    RefactorActuator actuator;
    const RefactorReport rep = actuator.execute(plan);
    CHECK(!rep.success, "compile failure must not be reported as success");
    CHECK(rep.refusal == RefactorRefusal::CompileFailed, "compile failure must be typed");
    CHECK(rep.receipt.compile_requested && !rep.receipt.compile_ok,
          "compile gate must have run and failed");
    CHECK(rep.rollback == nullptr, "nothing was written, so no rollback is needed");
    for (const auto& [rel, sha] : before) {
        CHECK(file_sha256(dir / rel) == sha,
              "compile failure must leave the tree byte-identical: " + rel);
    }
    return true;
}

bool test_refactor_rollback_restores_sha() {
    using namespace cyber::kg;
    const fs::path dir = make_refactor_fixture("rollback");
    const auto before = fixture_shas(dir);

    RefactorPlan plan;
    plan.workspace_root  = dir.string();
    plan.compile_command = "g++ -std=c++23 -fsyntax-only -I{root}/include {files}";
    RefactorOp op;
    op.kind       = RefactorOpKind::RenameSymbol;
    op.old_symbol = "compute_norm";
    op.new_symbol = "compute_norm_v2";
    plan.ops.push_back(op);

    RefactorActuator actuator;
    const RefactorReport rep = actuator.execute(plan);
    CHECK(rep.success, "rename failed: " + rep.error_message);
    CHECK(rep.rollback != nullptr, "rollback capability missing");
    CHECK(file_sha256(dir / "src/caller.cpp") != before.at("src/caller.cpp"),
          "apply must have changed caller.cpp");

    const bool restored = rep.rollback();
    CHECK(restored, "rollback must succeed");
    for (const auto& [rel, sha] : before) {
        CHECK(file_sha256(dir / rel) == sha, "rollback must restore exact bytes: " + rel);
    }
    std::cout << "  rollback restored exact SHA-256 for " << before.size() << " files\n";
    return true;
}

bool test_refactor_string_literal_opt_in() {
    using namespace cyber::kg;
    const fs::path dir = make_refactor_fixture("strings");

    RefactorPlan plan;
    plan.workspace_root = dir.string();
    RefactorOp op;
    op.kind                          = RefactorOpKind::RenameSymbol;
    op.old_symbol                    = "compute_norm";
    op.new_symbol                    = "compute_norm_v2";
    op.rename_in_strings_and_comments = true;
    plan.ops.push_back(op);

    RefactorActuator actuator;
    const RefactorReport rep = actuator.execute(plan);
    CHECK(rep.success, "opt-in rename failed: " + rep.error_message);
    const std::string caller = read_text_file(dir / "src/caller.cpp");
    CHECK(caller.find("\"compute_norm_v2\"") != std::string::npos,
          "string literal must be renamed when requested");
    CHECK(caller.find("// compute_norm_v2 in a comment") != std::string::npos,
          "comment must be renamed when requested");
    return true;
}

bool test_refactor_determinism() {
    using namespace cyber::kg;
    const fs::path dir = make_refactor_fixture("determinism");
    const auto before = fixture_shas(dir);

    RefactorPlan plan;
    plan.workspace_root = dir.string();
    RefactorOp op;
    op.kind       = RefactorOpKind::RenameSymbol;
    op.old_symbol = "compute_norm";
    op.new_symbol = "compute_norm_v2";
    plan.ops.push_back(op);

    RefactorActuator actuator;
    const RefactorReport a = actuator.build_plan(plan);
    const RefactorReport b = actuator.build_plan(plan);
    CHECK(a.success && b.success, "planning must succeed");
    CHECK(a.receipt.plan_sha256 == b.receipt.plan_sha256, "plan SHA must be deterministic");
    CHECK(a.edits.size() == b.edits.size(), "edit count must be deterministic");
    for (size_t i = 0; i < a.edits.size() && i < b.edits.size(); ++i) {
        CHECK(a.edits[i].file == b.edits[i].file && a.edits[i].start == b.edits[i].start &&
                  a.edits[i].length == b.edits[i].length &&
                  a.edits[i].replacement == b.edits[i].replacement,
              "edits must be byte-identical across runs");
    }
    for (const auto& [rel, sha] : before) {
        CHECK(file_sha256(dir / rel) == sha, "build_plan must never write: " + rel);
    }
    return true;
}

bool test_gnn_stack_all_8_networks() {
    using namespace cyber::cognitive;

    // Build a 12-node test DAG + triangle + cycle graph
    CsrGraphView g;
    g.num_nodes = 12;
    std::vector<std::vector<uint32_t>> adj(12);
    adj[0] = {1, 2, 3};
    adj[1] = {4, 5};
    adj[2] = {5, 6};
    adj[3] = {6, 7};
    adj[4] = {8};
    adj[5] = {8, 9};
    adj[6] = {9, 10};
    adj[7] = {10};
    adj[8] = {11};
    adj[9] = {11};
    adj[10] = {11};
    adj[0].push_back(4); // triangle (0->1->4 and 0->4)

    g.row_offsets.assign(13, 0);
    for (uint32_t u = 0; u < 12; ++u) {
        g.row_offsets[u + 1] = g.row_offsets[u] + static_cast<uint32_t>(adj[u].size());
        for (uint32_t v : adj[u]) {
            g.col_indices.push_back(v);
            g.edge_family.push_back(static_cast<uint8_t>((u + v) % kNumFamilies));
            g.edge_dir.push_back(static_cast<uint8_t>(u & 1u));
        }
    }

    // 1. MetaGNN (3-hop Q16, 5 heads, integer BPTT with L2 >>12, rank_displacement > 0)
    std::vector<std::array<int32_t, kLatentDim>> feats(12);
    for (uint32_t u = 0; u < 12; ++u) {
        for (uint32_t d = 0; d < kLatentDim; ++d) {
            feats[u][d] = static_cast<int32_t>(((u * 7 + d * 13) % 19) - 9) * 2048;
        }
    }
    MetaGNN m_avx(42), m_sca(42);
    auto out_avx = m_avx.forward_avx2(g, feats);
    auto out_sca = m_sca.forward_scalar(g, feats);
    CHECK(out_avx.rank_displacement > 0.0, "MetaGNN must have rank_displacement > 0 vs degree baseline");
    for (uint32_t u = 0; u < 12; ++u) {
        CHECK(out_avx.embeddings[u] == out_sca.embeddings[u], "MetaGNN embedding AVX2 vs scalar drift");
        CHECK(out_avx.heads[u].p_seal_q16 == out_sca.heads[u].p_seal_q16, "MetaGNN p_seal drift");
        CHECK(out_avx.heads[u].blast_risk_q16 == out_sca.heads[u].blast_risk_q16, "MetaGNN blast_risk drift");
        CHECK(out_avx.heads[u].frontier_roi_q16 == out_sca.heads[u].frontier_roi_q16, "MetaGNN frontier_roi drift");
        CHECK(out_avx.heads[u].sabotage_hotspot_q16 == out_sca.heads[u].sabotage_hotspot_q16, "MetaGNN sabotage drift");
        CHECK(out_avx.heads[u].root_cause_rank_q16 == out_sca.heads[u].root_cause_rank_q16, "MetaGNN root_cause drift");
    }
    std::vector<int32_t> targets(12, kOneQ16 / 2);
    int64_t loss_avx = m_avx.train_step_avx2(g, feats, targets, 6);
    int64_t loss_sca = m_sca.train_step_scalar(g, feats, targets, 6);
    CHECK(loss_avx == loss_sca, "MetaGNN integer BPTT loss drift");
    CHECK(m_avx.w_heads() == m_sca.w_heads(), "MetaGNN integer BPTT weights drift");

    // 2. ControlFlowMPNN
    ControlFlowMPNN cf;
    std::vector<int32_t> sal(12);
    for (uint32_t u = 0; u < 12; ++u) sal[u] = out_avx.heads[u].frontier_roi_q16;
    auto cf_avx = cf.run_avx2(g, sal, 4);
    auto cf_sca = cf.run_scalar(g, sal, 4);
    CHECK(!cf_avx.has_cycle && cf_avx.topo_order.size() == 12, "ControlFlowMPNN DAG topo sort failed");
    CHECK(cf_avx.topo_order == cf_sca.topo_order && cf_avx.bar_movers == cf_sca.bar_movers, "ControlFlowMPNN drift");

    // 3. QualifierGatedMPNN (NODATA -> GREEN trap)
    QualifierGatedMPNN qg;
    std::vector<EvidenceState> states(12, EvidenceState::Green);
    states[1] = EvidenceState::NoData; // neighbor of 0
    auto qg_avx = qg.run_avx2(g, states);
    auto qg_sca = qg.run_scalar(g, states);
    CHECK(qg_avx.any_blind_facade && qg_avx.any_poison_leak, "QualifierGatedMPNN must flag NODATA->GREEN facade");
    CHECK(qg_avx.blind_facade_flag[0] && qg_avx.poison_leak_flag[0], "Node 0 must raise blind_facade & poison_leak");
    CHECK(qg_avx.guarded_acc_q16 == qg_sca.guarded_acc_q16, "QualifierGatedMPNN drift");

    // 4. CacheLadderTopologyMPNN (real sysfs geometry)
    CacheLadderTopologyMPNN cl;
    std::vector<uint64_t> ws = {
        4096ULL,                                // L1D
        256ULL * 1024ULL,                       // L2
        8ULL * 1024ULL * 1024ULL,               // L3
        512ULL * 1024ULL * 1024ULL,             // DRAM
        32ULL * 1024ULL * 1024ULL * 1024ULL,    // STORAGE
        1024ULL, 1024ULL, 1024ULL, 1024ULL, 1024ULL, 1024ULL, 1024ULL
    };
    auto cl_avx = cl.run_avx2(g, ws);
    auto cl_sca = cl.run_scalar(g, ws);
    CHECK(cl_avx.geometry.from_sysfs, "CacheLadderTopologyMPNN must read real /sys/devices/system/cpu/cpu0/cache");
    CHECK(cl_avx.node_tiers[0] == CacheTier::L1D, "Expected L1D tier");
    CHECK(cl_avx.node_tiers[1] == CacheTier::L2, "Expected L2 tier");
    CHECK(cl_avx.node_tiers[2] == CacheTier::L3, "Expected L3 tier");
    CHECK(cl_avx.node_tiers[3] == CacheTier::DRAM, "Expected DRAM tier");
    CHECK(cl_avx.node_tiers[4] == CacheTier::STORAGE, "Expected STORAGE tier");
    CHECK(cl_avx.node_tiers == cl_sca.node_tiers, "CacheLadderTopologyMPNN drift");

    // 5. TemporalStalenessMPNN
    TemporalStalenessMPNN ts;
    std::vector<int32_t> ages(12, 0);
    ages[0] = kOneQ16 * 3;
    auto ts_avx = ts.run_avx2(g, ages);
    auto ts_sca = ts.run_scalar(g, ages);
    CHECK(ts_avx.stale_flag[0] && ts_avx.stale_flag[1], "Staleness must propagate to neighbors");
    CHECK(ts_avx.propagated_age_q16 == ts_sca.propagated_age_q16, "TemporalStalenessMPNN drift");

    // 6. Simplicial2SimplexMPNN (contradictory triangle 0->1 (+1), 1->4 (+1), 0->4 (-1))
    Simplicial2SimplexMPNN simp;
    std::vector<int32_t> pol(g.col_indices.size(), kOneQ16);
    // Edge 0->4 is the last outgoing edge of node 0
    pol[g.row_offsets[1] - 1] = -kOneQ16;
    auto simp_avx = simp.run_avx2(g, pol);
    auto simp_sca = simp.run_scalar(g, pol);
    CHECK(simp_avx.contradiction_count >= 1, "Simplicial2SimplexMPNN must detect triangle contradiction");
    CHECK(simp_avx.coherence_q16 == simp_sca.coherence_q16, "Simplicial2SimplexMPNN drift");

    // 7. SettlementFixpointMPNN (16 steps)
    SettlementFixpointMPNN settle;
    std::vector<int32_t> init_v(12, kOneQ16);
    init_v[0] = 0;
    auto st_avx = settle.run_avx2(g, init_v, 16, 32768);
    auto st_sca = settle.run_scalar(g, init_v, 16, 32768);
    CHECK(st_avx.converged, "SettlementFixpointMPNN must converge in 16 steps");
    CHECK(st_avx.settled_q16 == st_sca.settled_q16, "SettlementFixpointMPNN drift");

    // 8. FWHTDebyeFieldMPNN
    std::array<int32_t, kFwhtLanes> sig{};
    for (uint32_t i = 0; i < kFwhtLanes; ++i) sig[i] = static_cast<int32_t>(i * 17 - 1024);
    std::array<int32_t, 8> taps = {65536, 32768, 16384, 8192, 4096, 2048, 1024, 512};
    auto fw_avx = FWHTDebyeFieldMPNN::run_avx2(sig, taps);
    auto fw_sca = FWHTDebyeFieldMPNN::run_scalar(sig, taps);
    CHECK(fw_avx.involution_exact && fw_sca.involution_exact, "FWHT involution H(H(x))/256 == x must be exact");
    CHECK(fw_avx.transformed == fw_sca.transformed, "FWHT transform AVX2 vs scalar drift");
    CHECK(fw_avx.potential_q16 == fw_sca.potential_q16, "Debye potential AVX2 vs scalar drift");

    return true;
}

// ---------------------------------------------------------------------------
// Independent reference oracles for CW_SCALAR_AVX2_DRIFT.
//
// These intentionally use a different algorithm / order of operations from the
// library kernels (wide accumulation, sign-matrix FWHT, pull-form PPR, linear
// scan topological order) so that a bug shared by the scalar and AVX2 twins
// cannot cancel out and go unnoticed.
// ---------------------------------------------------------------------------

constexpr int64_t kOracleQ16Clamp = 16LL * 65536;

int32_t oracle_clamp_q16(int64_t v) noexcept {
    if (v > kOracleQ16Clamp) return static_cast<int32_t>(kOracleQ16Clamp);
    if (v < -kOracleQ16Clamp) return static_cast<int32_t>(-kOracleQ16Clamp);
    return static_cast<int32_t>(v);
}

int32_t oracle_mul_q16(int32_t a, int32_t b) noexcept {
    __int128 p = static_cast<__int128>(a) * static_cast<__int128>(b);
    p >>= 16;
    return static_cast<int32_t>(p);
}

void oracle_propagate_width(const int32_t* x_in, const int32_t* weights, int32_t* y_out,
                            uint32_t num_rows, uint32_t width) noexcept {
    for (uint32_t r = 0; r < num_rows; ++r) {
        __int128 acc = 0;
        for (uint32_t c = 0; c < width; ++c) {
            __int128 p = static_cast<__int128>(x_in[r * width + c]) * weights[r * width + c];
            acc += (p >> 16);
        }
        y_out[r] = oracle_clamp_q16(static_cast<int64_t>(acc));
    }
}

// Deliberately wrong scalar reference (>> 15 instead of >> 16). The oracle must
// reject it; this proves the drift test is sensitive to a semantic mutation.
void buggy_propagate_width(const int32_t* x_in, const int32_t* weights, int32_t* y_out,
                           uint32_t num_rows, uint32_t width) noexcept {
    for (uint32_t r = 0; r < num_rows; ++r) {
        __int128 acc = 0;
        for (uint32_t c = 0; c < width; ++c) {
            __int128 p = static_cast<__int128>(x_in[r * width + c]) * weights[r * width + c];
            acc += (p >> 15);
        }
        y_out[r] = oracle_clamp_q16(static_cast<int64_t>(acc));
    }
}

// O(n^2) sign-matrix Hadamard transform: out[i] = sum_j (-1)^popcount(i&j) in[j].
void oracle_fwht256(const int32_t* in, int32_t* out) noexcept {
    for (uint32_t i = 0; i < cyber::cognitive::kFwhtLanes; ++i) {
        int64_t acc = 0;
        for (uint32_t j = 0; j < cyber::cognitive::kFwhtLanes; ++j) {
            const int64_t x = in[j];
            acc += ((__builtin_popcount(i & j) & 1) ? -x : x);
        }
        out[i] = static_cast<int32_t>(acc);
    }
}

// Pull-form PPR: aggregate each node's inflow from its predecessor list in
// int64, instead of pushing shares out of each source in int32.
void oracle_ppr_batch(const cyber::cognitive::CsrGraphView& graph, const uint32_t* seeds,
                      uint32_t width, uint32_t iterations, int32_t alpha_q16,
                      int32_t* out_ranks) {
    using cyber::cognitive::kOneQ16;
    const uint32_t n = graph.num_nodes;
    const size_t total = static_cast<size_t>(n) * width;

    std::vector<std::vector<uint32_t>> incoming(n);
    for (uint32_t u = 0; u < n; ++u) {
        for (uint32_t e = graph.row_offsets[u]; e < graph.row_offsets[u + 1]; ++e) {
            uint32_t v = graph.col_indices[e];
            if (v < n) incoming[v].push_back(u);
        }
    }

    std::vector<int64_t> rank(total, 0);
    for (uint32_t w = 0; w < width; ++w) {
        if (seeds[w] < n) rank[static_cast<size_t>(seeds[w]) * width + w] = kOneQ16;
    }
    const int32_t damp_q16 = kOneQ16 - alpha_q16;
    std::vector<int64_t> next(total, 0);
    std::vector<int64_t> share(total, 0);

    for (uint32_t it = 0; it < iterations; ++it) {
        std::fill(next.begin(), next.end(), 0);
        std::fill(share.begin(), share.end(), 0);
        for (uint32_t w = 0; w < width; ++w) {
            if (seeds[w] < n) next[static_cast<size_t>(seeds[w]) * width + w] = alpha_q16;
        }
        for (uint32_t u = 0; u < n; ++u) {
            const uint32_t deg = graph.row_offsets[u + 1] - graph.row_offsets[u];
            for (uint32_t w = 0; w < width; ++w) {
                int64_t r = rank[static_cast<size_t>(u) * width + w];
                if (r == 0) continue;
                if (deg == 0) {
                    if (seeds[w] < n) {
                        next[static_cast<size_t>(seeds[w]) * width + w] += (r * damp_q16) >> 16;
                    }
                } else {
                    share[static_cast<size_t>(u) * width + w] =
                        (r * damp_q16) / (static_cast<int64_t>(deg) << 16);
                }
            }
        }
        for (uint32_t v = 0; v < n; ++v) {
            for (uint32_t u : incoming[v]) {
                for (uint32_t w = 0; w < width; ++w) {
                    next[static_cast<size_t>(v) * width + w] +=
                        share[static_cast<size_t>(u) * width + w];
                }
            }
        }
        rank.swap(next);
    }
    for (size_t i = 0; i < total; ++i) out_ranks[i] = static_cast<int32_t>(rank[i]);
}

// Linear-scan Kahn topological order (the library uses a priority_queue).
cyber::cognitive::ControlFlowResult oracle_control_flow(
    const cyber::cognitive::CsrGraphView& graph, const std::vector<int32_t>& salience_q16,
    uint32_t top_k_movers) {
    using namespace cyber::cognitive;
    const uint32_t n = graph.num_nodes;
    ControlFlowResult res;
    res.control_rank_q16.assign(n, 0);
    if (n == 0) return res;

    std::vector<uint32_t> indeg(n, 0);
    for (uint32_t u = 0; u < n; ++u) {
        for (uint32_t e = graph.row_offsets[u]; e < graph.row_offsets[u + 1]; ++e) {
            uint32_t v = graph.col_indices[e];
            if (v < n) ++indeg[v];
        }
    }

    std::vector<bool> emitted(n, false);
    for (uint32_t step = 0; step < n; ++step) {
        uint32_t best = n;
        int32_t best_sal = 0;
        for (uint32_t u = 0; u < n; ++u) {
            if (emitted[u] || indeg[u] != 0) continue;
            int32_t s = (u < salience_q16.size()) ? salience_q16[u] : 0;
            if (best == n || s > best_sal || (s == best_sal && u < best)) {
                best = u;
                best_sal = s;
            }
        }
        if (best == n) break;
        emitted[best] = true;
        res.topo_order.push_back(best);
        res.control_rank_q16[best] = best_sal + static_cast<int32_t>((n - step) * 256u);
        for (uint32_t e = graph.row_offsets[best]; e < graph.row_offsets[best + 1]; ++e) {
            uint32_t v = graph.col_indices[e];
            if (v < n) --indeg[v];
        }
    }

    res.has_cycle = (res.topo_order.size() < n);
    std::vector<uint32_t> sorted_nodes(n);
    std::iota(sorted_nodes.begin(), sorted_nodes.end(), 0u);
    std::sort(sorted_nodes.begin(), sorted_nodes.end(), [&](uint32_t a, uint32_t b) {
        if (res.control_rank_q16[a] != res.control_rank_q16[b]) {
            return res.control_rank_q16[a] > res.control_rank_q16[b];
        }
        return a < b;
    });
    uint32_t k = std::min<uint32_t>(top_k_movers, n);
    res.bar_movers.assign(sorted_nodes.begin(), sorted_nodes.begin() + k);
    return res;
}

cyber::cognitive::SettlementResult oracle_settle(
    const cyber::cognitive::CsrGraphView& graph, const std::vector<int32_t>& init_q16,
    uint32_t steps, int32_t damping_q16) {
    using namespace cyber::cognitive;
    const uint32_t n = graph.num_nodes;
    SettlementResult res;
    res.settled_q16 = init_q16;
    res.settled_q16.resize(n, 0);
    res.residuals_q16.assign(n, 0);

    std::vector<int32_t> x0 = res.settled_q16;
    std::vector<int32_t> next(n, 0);
    const int32_t one_minus_d = kOneQ16 - damping_q16;

    for (uint32_t s = 0; s < steps; ++s) {
        for (uint32_t u = 0; u < n; ++u) {
            const uint32_t beg = graph.row_offsets[u];
            const uint32_t end = graph.row_offsets[u + 1];
            const uint32_t deg = end - beg;
            int64_t nbr_avg = 0;
            if (deg > 0) {
                int64_t sum = 0;
                for (uint32_t e = beg; e < end; ++e) {
                    sum += res.settled_q16[graph.col_indices[e]];
                }
                nbr_avg = sum / static_cast<int64_t>(deg);
            } else {
                nbr_avg = res.settled_q16[u];
            }
            int32_t updated = oracle_mul_q16(static_cast<int32_t>(nbr_avg), damping_q16) +
                              oracle_mul_q16(x0[u], one_minus_d);
            next[u] = updated;
            res.residuals_q16[u] = std::abs(updated - res.settled_q16[u]);
        }
        res.settled_q16.swap(next);
    }

    int32_t max_r = 0;
    for (int32_t r : res.residuals_q16) {
        if (r > max_r) max_r = r;
    }
    res.max_residual_q16 = max_r;
    res.converged = (max_r <= 256);
    return res;
}

bool test_cw_scalar_avx2_drift() {
    using namespace cyber::cognitive;
    std::mt19937 rng(0x20261130u);
    std::uniform_int_distribution<int32_t> dist_q16(-32768, 32768);
    std::uniform_int_distribution<int32_t> dist_fwht(-50000, 50000);

    const std::array<uint32_t, 5> widths = {1, 2, 4, 8, 16};
    MetaGNN meta(99);

    CHECK(avx2_attested(), "AVX2 must be attested at runtime (CPUID7.EBX[5] + XCR0 YMM)");

    // Build a small random graph for batch PPR fuzzing
    CsrGraphView g;
    g.num_nodes = 64;
    g.row_offsets.assign(65, 0);
    for (uint32_t u = 0; u < 64; ++u) {
        g.row_offsets[u + 1] = g.row_offsets[u] + 4;
        for (uint32_t k = 0; k < 4; ++k) {
            g.col_indices.push_back((u * 5 + k * 7 + 3) % 64);
        }
    }

    for (uint32_t W : widths) {
        // 1. MetaGNN width-W propagation fuzz against an independent oracle.
        const uint32_t rows = 32;
        std::vector<int32_t> x(rows * W), wt(rows * W);
        std::vector<int32_t> y_avx(rows), y_sca(rows), y_or(rows), y_bug(rows);
        for (auto& v : x) v = dist_q16(rng);
        for (auto& v : wt) v = dist_q16(rng);
        meta.propagate_width_avx2(x.data(), wt.data(), y_avx.data(), rows, W);
        meta.propagate_width_scalar(x.data(), wt.data(), y_sca.data(), rows, W);
        oracle_propagate_width(x.data(), wt.data(), y_or.data(), rows, W);
        CHECK(y_avx == y_sca, "CW_SCALAR_AVX2_DRIFT: MetaGNN drift at W=" + std::to_string(W));
        CHECK(y_sca == y_or, "CW_SCALAR_AVX2_DRIFT: MetaGNN scalar vs independent oracle at W=" +
                                 std::to_string(W));
        CHECK(y_avx == y_or, "CW_SCALAR_AVX2_DRIFT: MetaGNN AVX2 vs independent oracle at W=" +
                                 std::to_string(W));

        // Mutation test: the oracle must reject a semantically wrong scalar
        // reference (>> 15 instead of >> 16).
        buggy_propagate_width(x.data(), wt.data(), y_bug.data(), rows, W);
        CHECK(y_bug != y_or, "CW_SCALAR_AVX2_DRIFT: independent oracle failed to detect injected "
                             "scalar semantic bug at W=" + std::to_string(W));

        // 2. FWHT width-W batch fuzz + exact involution H(H(x))/256 == x,
        //    cross-checked against the O(n^2) sign-matrix oracle.
        std::vector<int32_t> orig(W * kFwhtLanes);
        for (auto& v : orig) v = dist_fwht(rng);
        std::vector<int32_t> fa = orig, fs = orig, fo(W * kFwhtLanes);
        FWHTDebyeFieldMPNN::fwht256_batch_avx2(fa.data(), W);
        FWHTDebyeFieldMPNN::fwht256_batch_scalar(fs.data(), W);
        for (uint32_t w = 0; w < W; ++w) {
            oracle_fwht256(orig.data() + w * kFwhtLanes, fo.data() + w * kFwhtLanes);
        }
        CHECK(fa == fs, "CW_SCALAR_AVX2_DRIFT: FWHT drift at W=" + std::to_string(W));
        CHECK(fa == fo, "CW_SCALAR_AVX2_DRIFT: FWHT AVX2 vs independent oracle at W=" +
                            std::to_string(W));
        CHECK(fs == fo, "CW_SCALAR_AVX2_DRIFT: FWHT scalar vs independent oracle at W=" +
                            std::to_string(W));

        // Exact involution check on AVX2 result
        FWHTDebyeFieldMPNN::fwht256_batch_avx2(fa.data(), W);
        for (size_t i = 0; i < orig.size(); ++i) {
            CHECK((fa[i] / 256) == orig[i], "FWHT involution failed at W=" + std::to_string(W));
        }

        // 3. Batch PPR width-W fuzz against the pull-form oracle.
        std::vector<uint32_t> seeds(W);
        for (uint32_t w = 0; w < W; ++w) seeds[w] = (w * 3 + 1) % g.num_nodes;
        std::vector<int32_t> p_avx(g.num_nodes * W), p_sca(g.num_nodes * W), p_or(g.num_nodes * W);
        ppr_batch_q16_avx2(g, seeds.data(), W, 10, 9830, p_avx.data());
        ppr_batch_q16_scalar(g, seeds.data(), W, 10, 9830, p_sca.data());
        oracle_ppr_batch(g, seeds.data(), W, 10, 9830, p_or.data());
        CHECK(p_avx == p_sca, "CW_SCALAR_AVX2_DRIFT: PPR drift at W=" + std::to_string(W));
        CHECK(p_avx == p_or, "CW_SCALAR_AVX2_DRIFT: PPR AVX2 vs independent oracle at W=" +
                                 std::to_string(W));
    }

    // 4. ControlFlowMPNN: heap Kahn vs linear-scan Kahn oracle.
    ControlFlowMPNN cf;
    std::vector<int32_t> sal(g.num_nodes);
    for (auto& s : sal) s = dist_q16(rng);
    auto cf_avx = cf.run_avx2(g, sal, 7);
    auto cf_sca = cf.run_scalar(g, sal, 7);
    auto cf_or  = oracle_control_flow(g, sal, 7);
    CHECK(cf_sca.topo_order == cf_or.topo_order && cf_sca.control_rank_q16 == cf_or.control_rank_q16 &&
              cf_sca.bar_movers == cf_or.bar_movers,
          "CW_SCALAR_AVX2_DRIFT: ControlFlowMPNN scalar vs independent oracle");
    CHECK(cf_avx.topo_order == cf_or.topo_order && cf_avx.bar_movers == cf_or.bar_movers,
          "CW_SCALAR_AVX2_DRIFT: ControlFlowMPNN AVX2 vs independent oracle");

    // 5. TemporalStalenessMPNN: genuine AVX2 decay must match scalar.
    TemporalStalenessMPNN ts;
    std::vector<int32_t> ages(g.num_nodes);
    for (uint32_t u = 0; u < g.num_nodes; ++u) {
        ages[u] = static_cast<int32_t>((u * 3571u) % (kOneQ16 * 2));
    }
    auto ts_avx = ts.run_avx2(g, ages);
    auto ts_sca = ts.run_scalar(g, ages);
    CHECK(ts_avx.propagated_age_q16 == ts_sca.propagated_age_q16 &&
              ts_avx.stale_flag == ts_sca.stale_flag,
          "CW_SCALAR_AVX2_DRIFT: TemporalStaleness drift");

    // 6. SettlementFixpointMPNN: scalar twin vs independent oracle.
    SettlementFixpointMPNN settle;
    std::vector<int32_t> init_v(g.num_nodes);
    for (uint32_t u = 0; u < g.num_nodes; ++u) {
        init_v[u] = static_cast<int32_t>((u * 1237u) % kOneQ16) - (kOneQ16 / 2);
    }
    auto st_avx = settle.run_avx2(g, init_v, 16, 32768);
    auto st_sca = settle.run_scalar(g, init_v, 16, 32768);
    auto st_or  = oracle_settle(g, init_v, 16, 32768);
    CHECK(st_sca.settled_q16 == st_or.settled_q16 && st_sca.residuals_q16 == st_or.residuals_q16,
          "CW_SCALAR_AVX2_DRIFT: Settlement scalar vs independent oracle");
    CHECK(st_avx.settled_q16 == st_or.settled_q16 && st_avx.converged == st_or.converged,
          "CW_SCALAR_AVX2_DRIFT: Settlement AVX2 vs independent oracle");

    // 7. Dispatch accounting: a fallback must never be reported as AVX2.
    reset_dispatch_counters();
    {
        auto c = dispatch_counters();
        CHECK(c.scalar_calls == 0 && c.avx2_calls == 0 && c.avx2_fallback_calls == 0,
              "reset_dispatch_counters must zero every counter");
    }

    CHECK(is_scalar_authoritative("ControlFlowMPNN::run_avx2"),
          "ControlFlowMPNN must be declared scalar-authoritative");
    (void)cf.run_avx2(g, sal, 4);
    auto c1 = dispatch_counters();
    CHECK(c1.avx2_calls == 0 && c1.avx2_fallback_calls == 1 && c1.scalar_calls == 1,
          "ControlFlowMPNN::run_avx2 must report a fallback, not AVX2");

    QualifierGatedMPNN qg;
    std::vector<EvidenceState> states(g.num_nodes, EvidenceState::Green);
    CHECK(is_scalar_authoritative("QualifierGatedMPNN::run_avx2"),
          "QualifierGatedMPNN must be declared scalar-authoritative");
    (void)qg.run_avx2(g, states);
    auto c2 = dispatch_counters();
    CHECK(c2.avx2_calls == 0 && c2.avx2_fallback_calls == 2 && c2.scalar_calls == 2,
          "QualifierGatedMPNN::run_avx2 must report a fallback, not AVX2");

    CacheLadderTopologyMPNN cl;
    std::vector<uint64_t> ws(g.num_nodes, 1024ULL);
    CHECK(is_scalar_authoritative("CacheLadderTopologyMPNN::run_avx2"),
          "CacheLadderTopologyMPNN must be declared scalar-authoritative");
    (void)cl.run_avx2(g, ws);
    auto c3 = dispatch_counters();
    CHECK(c3.avx2_calls == 0 && c3.avx2_fallback_calls == 3 && c3.scalar_calls == 3,
          "CacheLadderTopologyMPNN::run_avx2 must report a fallback, not AVX2");

    CHECK(!is_scalar_authoritative("TemporalStalenessMPNN::run_avx2"),
          "TemporalStalenessMPNN is a genuine AVX2 kernel");
    (void)ts.run_avx2(g, ages);
    auto c4 = dispatch_counters();
    CHECK(c4.avx2_calls == 1 && c4.avx2_fallback_calls == 3 && c4.scalar_calls == 3,
          "TemporalStalenessMPNN::run_avx2 must count as genuine AVX2");

    Simplicial2SimplexMPNN simp;
    std::vector<int32_t> pol(g.col_indices.size(), kOneQ16);
    CHECK(is_scalar_authoritative("Simplicial2SimplexMPNN::run_avx2"),
          "Simplicial2SimplexMPNN must be declared scalar-authoritative");
    (void)simp.run_avx2(g, pol);
    auto c5 = dispatch_counters();
    CHECK(c5.avx2_calls == 1 && c5.avx2_fallback_calls == 4 && c5.scalar_calls == 4,
          "Simplicial2SimplexMPNN::run_avx2 must report a fallback, not AVX2");

    CHECK(is_scalar_authoritative("SettlementFixpointMPNN::run_avx2"),
          "SettlementFixpointMPNN must be declared scalar-authoritative");
    (void)settle.run_avx2(g, init_v, 8, 32768);
    auto c6 = dispatch_counters();
    CHECK(c6.avx2_calls == 1 && c6.avx2_fallback_calls == 5 && c6.scalar_calls == 5,
          "SettlementFixpointMPNN::run_avx2 must report a fallback, not AVX2");

    std::array<int32_t, kFwhtLanes> sig{};
    for (uint32_t i = 0; i < kFwhtLanes; ++i) sig[i] = static_cast<int32_t>(i * 13 - 700);
    std::array<int32_t, 8> taps = {65536, 32768, 16384, 8192, 4096, 2048, 1024, 512};
    CHECK(!is_scalar_authoritative("FWHTDebyeFieldMPNN::run_avx2"),
          "FWHTDebyeFieldMPNN is a genuine AVX2 kernel");
    (void)FWHTDebyeFieldMPNN::run_avx2(sig, taps);
    auto c7 = dispatch_counters();
    CHECK(c7.avx2_calls == 2 && c7.avx2_fallback_calls == 5 && c7.scalar_calls == 5,
          "dispatch accounting mismatch: expected 2 genuine AVX2 and 5 declared fallbacks");

    reset_dispatch_counters();
    {
        auto c = dispatch_counters();
        CHECK(c.scalar_calls == 0 && c.avx2_calls == 0 && c.avx2_fallback_calls == 0,
              "reset_dispatch_counters must zero every counter after use");
    }

    return true;
}

bool test_relation_algebra_139_and_engines() {
    using namespace cyber::cognitive;
    RelationAlgebra139 alg;

    CHECK(alg.relation_count() == 139, "Expected 139 relations");
    CHECK(alg.hpc_control_count() == 10, "Expected 10 HPC-control relations");
    CHECK(alg.find_relation("steers").has_value(), "steers relation missing");
    CHECK(alg.find_relation("ratchets").has_value(), "ratchets relation missing");
    CHECK(alg.find_relation("bounds").has_value(), "bounds relation missing");

    // Non-CoT guard
    std::string bad_key;
    CHECK(!validate_non_cot_payload("{\"chain_of_thought\":\"step 1\"}", &bad_key) && bad_key == "chain_of_thought",
          "Must reject chain_of_thought");
    CHECK(!validate_non_cot_payload("{\"tokens\":128}", &bad_key) && bad_key == "tokens",
          "Must reject tokens");
    CHECK(!validate_non_cot_payload("{\"completion\":\"ok\"}", &bad_key) && bad_key == "completion",
          "Must reject completion");
    CHECK(validate_non_cot_payload("{\"proof_mode\":\"DEDUCE\",\"sha\":\"abc\"}"),
          "Valid non-CoT payload must pass");

    // 8 Certified Reasoning Modes
    uint16_t r_dep = *alg.find_relation("depends_on");
    uint16_t r_cal = *alg.find_relation("calls");
    uint16_t r_cau = *alg.find_relation("causes");
    uint16_t r_ste = *alg.find_relation("steers");

    auto p1 = alg.reason_intervene(2, 4, {{1, 2, r_cau}, {2, 3, r_cau}, {3, 4, r_cau}});
    CHECK(p1.valid && p1.mode == ReasoningMode::INTERVENE, "INTERVENE failed");

    auto p2 = alg.reason_counterfactual(2, 10, 5, 3);
    CHECK(p2.valid && p2.proof_steps[1] == "counterfactual_y=19", "COUNTERFACTUAL failed");

    auto p3 = alg.reason_abduct({{10, 20}, {20, 30}, {20, 40}});
    CHECK(p3.valid && p3.proof_steps[0] == "min_hitting_set=[20]", "ABDUCT failed");

    auto p4 = alg.reason_analogy(r_dep, *alg.find_relation("includes"), 1);
    auto p4_drift = alg.reason_analogy(r_dep, *alg.find_relation("includes"), 4);
    CHECK(p4.valid && !p4_drift.valid, "ANALOGY drift guard failed");

    auto p5 = alg.reason_inherit({"Derived", "Base"}, {{"Base.abi", "cdecl"}}, "abi");
    CHECK(p5.valid && p5.proof_steps[0] == "inherited_from=Base:cdecl", "INHERIT failed");

    auto p6 = alg.reason_cross_family(r_ste, r_cau);
    CHECK(p6.valid && p6.derived_relations.test(r_ste), "CROSS_FAMILY failed");

    Bitboard139 bb1{}, bb2{};
    bb1.set(r_dep);
    bb2.set(r_cal);
    auto p7 = alg.reason_deduce(bb1, bb2);
    CHECK(p7.valid && p7.derived_relations.test(r_dep), "DEDUCE failed");

    auto p8 = alg.reason_temporal(ALLEN_BEFORE, ALLEN_MEETS);
    CHECK(p8.valid && p8.derived_relations.test(*alg.find_relation("precedes")), "TEMPORAL failed");

    // Engine 1: Allen Interval Algebra
    CHECK(AllenIntervalAlgebra::classify(0, 5, 10, 15) == ALLEN_BEFORE, "Allen classify BEFORE failed");
    CHECK(AllenIntervalAlgebra::compose(ALLEN_BEFORE, ALLEN_BEFORE) == ALLEN_BEFORE, "Allen compose failed");
    CHECK(AllenIntervalAlgebra::inverse(ALLEN_MEETS) == ALLEN_MET_BY, "Allen inverse failed");

    // Engine 2: Exact Rational Unit Algebra
    SiDimension meters{0, 1, 0, 0, 0};
    SiDimension secs{0, 0, 1, 0, 0};
    RationalQuantity d1(100, 3, meters);
    RationalQuantity d2(50, 3, meters);
    auto d_sum = d1.add(d2);
    CHECK(d_sum.has_value() && d_sum->num() == 50 && d_sum->den() == 1, "Rational add failed");
    RationalQuantity t(5, 1, secs);
    CHECK(!d1.add(t).has_value(), "Mismatched SI dimensions must be rejected");
    auto vel = d_sum->div(t);
    CHECK(vel.has_value() && vel->num() == 10 && vel->dim().length == 1 && vel->dim().time == -1, "Rational div failed");

    // Engine 3: Truth Maintenance System
    TruthMaintenanceSystem tms;
    uint32_t a = tms.add_node("premise_a", true);
    uint32_t b = tms.add_node("exception_b", false);
    uint32_t c = tms.add_node("conclusion_c", false);
    tms.add_justification(c, {a}, {b});
    tms.propagate();
    CHECK(tms.is_in(c) && !tms.has_contradiction(), "JTMS default conclusion must be IN");
    tms.set_premise(b, true);
    tms.propagate();
    CHECK(!tms.is_in(c), "JTMS non-monotonic defeat must retract c");

    // Engine 4: Conformal Calibration
    ConformalCalibrator cal(0.1);
    std::vector<double> scores;
    for (int i = 1; i <= 99; ++i) scores.push_back(static_cast<double>(i) * 0.01);
    cal.calibrate(scores);
    CHECK(std::abs(cal.quantile() - 0.90) < 1e-6, "Conformal finite-sample quantile mismatch");
    auto iv = cal.predict(10.0);
    CHECK(std::abs(iv.lower - 9.10) < 1e-6 && std::abs(iv.upper - 10.90) < 1e-6, "Conformal interval mismatch");

    return true;
}

bool test_benchmark_100k_bfs_and_incremental_parse(double& out_bfs_ms, double& out_parse_ms) {
    using namespace cyber::kg;

    // 1. 100,000-node, 500,000-edge graph -> 3-hop AVX2 bitset BFS (< 5 ms)
    HyperKG kg;
    const uint32_t N = 100000;
    for (uint32_t i = 0; i < N; ++i) {
        KgNode n;
        n.cid       = "sym" + std::to_string(i);
        n.kind      = "function";
        n.name      = "fn_" + std::to_string(i);
        n.qname     = "mod::fn_" + std::to_string(i);
        n.mit_layer = static_cast<uint8_t>(7u - (i % 8u));
        kg.add_node(n);
    }
    for (uint32_t i = 0; i < N; ++i) {
        for (uint32_t k = 1; k <= 5; ++k) {
            uint32_t dst = (i * 17u + k * 997u) % N;
            kg.add_edge(i, dst, RelationFamily::Functional, "calls");
        }
    }
    kg.rebuild_csr();

    // Warm-up + measured run
    auto br_warm = kg.counterfactual_blast_radius_avx2(0, 3);
    auto br_avx  = kg.counterfactual_blast_radius_avx2(42, 3);
    auto br_sca  = kg.counterfactual_blast_radius_scalar(42, 3);
    (void)br_warm;

    out_bfs_ms = br_avx.elapsed_us / 1000.0;
    CHECK(br_avx.impacted_nodes == br_sca.impacted_nodes, "100k BFS AVX2 vs scalar mismatch");
    CHECK(br_avx.impacted_nodes.size() > 50, "Expected non-trivial 3-hop fanout on 100k graph");
    CHECK(out_bfs_ms < 5.0, "100k 3-hop BFS exceeded 5 ms budget");

    // 2. Incremental parse benchmark on realistic ~300-line C++ file (< 2 ms)
    std::ostringstream big_cpp;
    big_cpp << "#include \"cyber/core.hpp\"\nnamespace bench {\n";
    for (int i = 0; i < 60; ++i) {
        big_cpp << "int kernel_fn_" << i << "(int x, int y) {\n"
                << "    int acc = x * " << (i + 1) << " + y;\n"
                << "    return acc ^ (x >> 1);\n"
                << "}\n";
    }
    big_cpp << "}\n";
    std::string base_src = big_cpp.str();
    std::string edit_src = base_src;
    size_t pos = edit_src.find("acc ^ (x >> 1)");
    edit_src.replace(pos, 14, "acc + (y << 1)");

    AstIngestor ingestor;
    auto prev = ingestor.parse_file("bench", "src/bench_kernels.cpp", base_src, SourceLanguage::Cpp);
    /* One wall-clock sample is preemption-sensitive (measured 0.42/0.50/4.15 ms
     * on identical input). Use the minimum of 9 trials - the standard robust
     * estimator for a latency bound - against the same 2 ms budget. */
    uint64_t best_parse_us = UINT64_MAX;
    bool incremental_ok = false;
    size_t inc_symbols = 0;
    for (int trial = 0; trial < 9; ++trial) {
        auto inc = ingestor.parse_incremental("bench", "src/bench_kernels.cpp", prev, edit_src,
                                              static_cast<uint32_t>(pos), 14, 14, SourceLanguage::Cpp);
        if (inc.parse_us < best_parse_us) best_parse_us = inc.parse_us;
        incremental_ok = inc.incremental;
        inc_symbols    = inc.symbols.size();
    }
    out_parse_ms = best_parse_us / 1000.0;
    const double parse_budget_ms = incremental_parse_budget_ms();
    CHECK(incremental_ok && inc_symbols == 60, "Incremental parse symbol count mismatch");
    std::ostringstream parse_budget_msg;
    parse_budget_msg << "Incremental parse exceeded " << std::fixed << std::setprecision(3)
                     << parse_budget_ms << " ms budget";
    CHECK(out_parse_ms < parse_budget_ms, parse_budget_msg.str());

    return true;
}

// ---------------------------------------------------------------------------
// PcsrGraph incremental updates (Plan 03 §2, R36):
// free-list reuse, generation/epoch stamping, stable CIDs, matched-control
// equivalence, in-place compaction and bounded memory across 10k churn ops.
// ---------------------------------------------------------------------------

std::vector<uint32_t> pcsr_bfs_sorted(const cyber::storage::PcsrGraph& g, uint32_t root,
                                     uint32_t hops, uint32_t cap) {
    cyber::core::BumpArena arena(4u * 1024u * 1024u);
    std::vector<uint32_t> out(cap);
    uint32_t n = g.bfs_k_hops(root, hops, arena, out.data(), cap);
    out.resize(n);
    std::sort(out.begin(), out.end());
    return out;
}

bool test_pcsr_incremental_updates() {
    using namespace cyber::storage;
    // Scratch lives outside the source tree and is unique per process so
    // concurrent test runs cannot share (and corrupt) one PCSR directory.
    const fs::path dir = fs::path("/tmp/opencode") /
                         ("kgcog_pcsr_" + std::to_string(static_cast<long>(::getpid())));
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);

    constexpr uint32_t N = 512;
    constexpr uint32_t CAP = N * 4u;
    const fs::path live_path = dir / "kg_live.pcsr";

    PcsrGraph g;
    CHECK(g.create(live_path.string(), N, CAP), "PcsrGraph::create failed");

    // 1. Add edges: every add stamps a new generation/epoch.
    for (uint32_t i = 0; i < 200; ++i) {
        const uint64_t before = g.graph_epoch();
        CHECK(g.insert_edge(i, (i * 7u + 3u) % N, 1, 0, 200), "insert_edge failed");
        CHECK(g.graph_epoch() > before, "graph epoch must increase on edge insert");
        CHECK(g.insert_edge(i, (i * 11u + 5u) % N, 2, 1, 180), "insert_edge failed");
    }

    // 2. Remove a node: external CIDs stay stable, generation advances.
    const uint64_t epoch_before_tomb = g.graph_epoch();
    CHECK(g.tombstone_node(100), "tombstone_node failed");
    CHECK(g.graph_epoch() > epoch_before_tomb, "graph epoch must increase on node removal");
    CHECK(g.is_tombstoned(100), "node 100 must be tombstoned");
    CHECK(!g.is_tombstoned(101), "node 101 must remain live");
    CHECK(g.node_count() == N, "node_count must not change (dense CIDs are stable)");
    CHECK(!g.insert_edge(100, 1), "tombstoned node must reject new edges");

    // 3. Matched control: rebuild from the surviving edge set and compare BFS.
    auto compare_control = [&](const PcsrGraph& src, const fs::path& ctl_path) -> bool {
        PcsrGraph ctl;
        if (!ctl.create(ctl_path.string(), N, CAP * 2u)) return false;
        for (uint32_t u = 0; u < N; ++u) {
            if (src.is_tombstoned(u)) continue;
            const uint32_t* offs = src.offsets();
            const CyberPcsrEdge* eds = src.edges();
            for (uint32_t s = offs[u]; s < offs[u + 1u]; ++s) {
                if (eds[s].dst_cid == kPcsrGapSentinel) continue;
                if (src.is_tombstoned(eds[s].dst_cid)) continue;
                if (!ctl.insert_edge(u, eds[s].dst_cid, eds[s].rel_id, eds[s].family_id,
                                     eds[s].confidence_q8)) {
                    return false;
                }
            }
        }
        if (ctl.edge_live_count() != src.edge_live_count()) return false;
        const std::array<uint32_t, 6> roots = {0, 1, 2, 50, 101, 200};
        for (uint32_t r : roots) {
            if (src.is_tombstoned(r)) continue;
            if (pcsr_bfs_sorted(src, r, 3, N) != pcsr_bfs_sorted(ctl, r, 3, N)) return false;
        }
        return true;
    };
    CHECK(compare_control(g, dir / "ctl1.pcsr"),
          "incremental graph != rebuilt control after add/remove");

    // 4. In-place compaction: a hot node forces span overflow while global free
    //    slots exist, so capacity must not grow and results must be preserved.
    for (uint32_t d = 2; d < 102; ++d) {
        if (g.is_tombstoned(d)) continue;
        CHECK(g.insert_edge(0, d, static_cast<uint16_t>(100 + (d % 30)), 2, 200),
              "hot-node fanout insert failed");
    }
    CHECK(g.edge_capacity() == CAP,
          "in-place compaction must avoid capacity growth while free slots exist");
    CHECK(compare_control(g, dir / "ctl2.pcsr"), "compaction changed query results");

    // 5. Bounded memory across 10k churn ops (inserts + removals reusing slots).
    const uint32_t cap_before_churn = g.edge_capacity();
    uint32_t cap_mid_churn = 0;
    for (uint32_t i = 0; i < 10000; ++i) {
        if (i % 4u == 0) {
            (void)g.tombstone_node(256u + (i / 4u) % 256u);
        } else {
            CHECK(g.insert_edge(i % 256u, (i * 13u) % 256u,
                                static_cast<uint16_t>((i % 5u) + 1u),
                                static_cast<uint8_t>(i % 15u), 128),
                  "churn insert failed");
        }
        if (i == 5000) cap_mid_churn = g.edge_capacity();
    }
    const uint32_t cap_after_churn = g.edge_capacity();
    CHECK(cap_after_churn <= CAP * 4u, "capacity grew unboundedly across churn");
    CHECK(cap_after_churn <= cap_mid_churn + N,
          "capacity kept growing after warm-up instead of reusing free slots");
    CHECK(g.edge_live_count() <= g.edge_capacity(), "live count exceeded capacity");
    CHECK(compare_control(g, dir / "ctl3.pcsr"), "churn changed query results");

    // 6. Determinism: identical op sequence -> identical layout and queries.
    PcsrGraph d1, d2;
    CHECK(d1.create((dir / "det1.pcsr").string(), 64, 256), "det create 1 failed");
    CHECK(d2.create((dir / "det2.pcsr").string(), 64, 256), "det create 2 failed");
    for (uint32_t i = 0; i < 128; ++i) {
        CHECK(d1.insert_edge(i % 32u, (i * 9u + 1u) % 32u, 3, 1, 200), "det insert 1");
        CHECK(d2.insert_edge(i % 32u, (i * 9u + 1u) % 32u, 3, 1, 200), "det insert 2");
        if (i % 32u == 31u) {
            CHECK(d1.tombstone_node(32u + i / 32u), "det tombstone 1");
            CHECK(d2.tombstone_node(32u + i / 32u), "det tombstone 2");
        }
    }
    CHECK(d1.graph_epoch() == d2.graph_epoch(), "deterministic epoch mismatch");
    CHECK(d1.edge_live_count() == d2.edge_live_count(), "deterministic live count mismatch");
    CHECK(std::memcmp(d1.offsets(), d2.offsets(), (64 + 1u) * sizeof(uint32_t)) == 0,
          "deterministic offsets mismatch");
    for (uint32_t r = 0; r < 8; ++r) {
        CHECK(pcsr_bfs_sorted(d1, r, 3, 64) == pcsr_bfs_sorted(d2, r, 3, 64),
              "deterministic BFS mismatch");
    }

    // 7. Save/reopen preserves epoch, CIDs, tombstones and query results.
    const uint64_t saved_epoch = g.graph_epoch();
    const uint32_t saved_live = g.edge_live_count();
    CHECK(g.save(), "PcsrGraph::save failed");
    PcsrGraph g2;
    CHECK(g2.open(live_path.string(), false), "PcsrGraph::open reload failed");
    CHECK(g2.graph_epoch() == saved_epoch, "epoch must survive save/reopen");
    CHECK(g2.edge_live_count() == saved_live, "live count must survive save/reopen");
    CHECK(g2.is_tombstoned(100), "tombstone must survive save/reopen");
    CHECK(g2.node_count() == N, "node_count must survive save/reopen");
    for (uint32_t r : {0u, 1u, 2u, 50u}) {
        CHECK(pcsr_bfs_sorted(g2, r, 3, N) == pcsr_bfs_sorted(g, r, 3, N),
              "BFS changed across save/reopen");
    }
    PcsrGraph ro;
    CHECK(ro.open(live_path.string(), true), "read-only open failed");
    CHECK(pcsr_bfs_sorted(ro, 0, 3, N) == pcsr_bfs_sorted(g, 0, 3, N),
          "read-only BFS mismatch");

    std::cout << std::fixed << std::setprecision(3);
    std::cout << "[INFO] PCSR churn: cap_before=" << cap_before_churn
              << " cap_mid=" << cap_mid_churn << " cap_after=" << cap_after_churn
              << " live=" << g.edge_live_count()
              << " file_bytes=" << fs::file_size(live_path) << "\n";
    return true;
}

// Next-generation workspace languages: each fixture carries a comment, a
// string containing a brace/quote, and at least two symbols, plus a trailing
// symbol after the tricky string to prove the lexer never swallows the file.
bool test_next_gen_languages() {
    using namespace cyber::kg;
    AstIngestor ingestor;

    auto names_of = [](const ParseResult& r) {
        std::vector<std::string> v;
        for (const auto& s : r.symbols) v.push_back(s.name);
        std::sort(v.begin(), v.end());
        return v;
    };
    auto expected = [](std::vector<std::string> got, std::vector<std::string> want) {
        std::sort(want.begin(), want.end());
        return got == want;
    };

    // detect_language extension coverage
    CHECK(detect_language("lib/a.rb") == SourceLanguage::Ruby, "detect .rb");
    CHECK(detect_language("Rakefile.rake") == SourceLanguage::Ruby, "detect .rake");
    CHECK(detect_language("a.php") == SourceLanguage::Php, "detect .php");
    CHECK(detect_language("a.kt") == SourceLanguage::Kotlin, "detect .kt");
    CHECK(detect_language("a.kts") == SourceLanguage::Kotlin, "detect .kts");
    CHECK(detect_language("a.swift") == SourceLanguage::Swift, "detect .swift");
    CHECK(detect_language("a.scala") == SourceLanguage::Scala, "detect .scala");
    CHECK(detect_language("a.sc") == SourceLanguage::Scala, "detect .sc");
    CHECK(detect_language("a.lua") == SourceLanguage::Lua, "detect .lua");
    CHECK(detect_language("a.zig") == SourceLanguage::Zig, "detect .zig");
    CHECK(detect_language("a.hs") == SourceLanguage::Haskell, "detect .hs");
    CHECK(detect_language("a.lhs") == SourceLanguage::Haskell, "detect .lhs");

    {
        const std::string src = R"RB(
# line comment { brace
=begin
block comment { brace
=end
module Widgets
  class Gadget
    def render(text)
      marker = "brace { and quote \" inside"
      text
    end
  end
end
def flush
end
)RB";
        auto res = ingestor.parse_file("harness", "lib/sample.rb", src);
        CHECK(res.lang == SourceLanguage::Ruby, "ruby lang");
        CHECK(res.token_count > 0, "ruby tokens");
        CHECK(expected(names_of(res), {"Gadget", "Widgets", "flush", "render"}), "ruby symbols");
    }
    {
        const std::string src = R"PHP(
<?php
# hash comment
// line comment { brace
class Widget {
    public function render(string $text): string {
        $marker = <<<EOT
brace { and quote " inside
EOT;
        return $text;
    }
}
function flush_buffer() { return 1; }
)PHP";
        auto res = ingestor.parse_file("harness", "app/sample.php", src);
        CHECK(res.lang == SourceLanguage::Php, "php lang");
        CHECK(res.token_count > 0, "php tokens");
        CHECK(expected(names_of(res), {"Widget", "flush_buffer", "render"}), "php symbols");
    }
    {
        const std::string src = R"KT(
// line comment { brace
class Widget {
    fun render(text: String): String {
        val marker = """brace { and quote " inside"""
        return text
    }
}
fun flush() {}
)KT";
        auto res = ingestor.parse_file("harness", "app/sample.kt", src);
        CHECK(res.lang == SourceLanguage::Kotlin, "kotlin lang");
        CHECK(res.token_count > 0, "kotlin tokens");
        CHECK(expected(names_of(res), {"Widget", "flush", "render"}), "kotlin symbols");
    }
    {
        const std::string src = R"SW(
// line comment { brace
struct Widget {
    func render(text: String) -> String {
        let marker = """brace { and quote " inside"""
        return text
    }
}
func flush() {}
)SW";
        auto res = ingestor.parse_file("harness", "app/sample.swift", src);
        CHECK(res.lang == SourceLanguage::Swift, "swift lang");
        CHECK(res.token_count > 0, "swift tokens");
        CHECK(expected(names_of(res), {"Widget", "flush", "render"}), "swift symbols");
    }
    {
        const std::string src = R"SC(
// line comment { brace
object Widget {
  def render(text: String): String = {
    val marker = """brace { and quote " inside"""
    text
  }
}
def flush(): Unit = {}
)SC";
        auto res = ingestor.parse_file("harness", "app/sample.scala", src);
        CHECK(res.lang == SourceLanguage::Scala, "scala lang");
        CHECK(res.token_count > 0, "scala tokens");
        CHECK(expected(names_of(res), {"Widget", "flush", "render"}), "scala symbols");
    }
    {
        const std::string src = R"LU(
-- line comment { brace
--[[ block comment { brace ]]
local Widget = {}
function Widget.render(text)
  local marker = "brace { and quote \" inside"
  return text
end
function flush() end
)LU";
        auto res = ingestor.parse_file("harness", "scripts/sample.lua", src);
        CHECK(res.lang == SourceLanguage::Lua, "lua lang");
        CHECK(res.token_count > 0, "lua tokens");
        CHECK(expected(names_of(res), {"Widget", "flush", "render"}), "lua symbols");
    }
    {
        const std::string src = R"ZG(
// line comment { brace
const Widget = struct {
    fn render(text: []const u8) []const u8 {
        const marker = "brace { and quote \" inside";
        const banner =
            \\raw { brace " quote
        ;
        return text;
    }
};
fn flush() void {}
)ZG";
        auto res = ingestor.parse_file("harness", "src/sample.zig", src);
        CHECK(res.lang == SourceLanguage::Zig, "zig lang");
        CHECK(res.token_count > 0, "zig tokens");
        CHECK(expected(names_of(res), {"Widget", "flush", "render"}), "zig symbols");
    }
    {
        const std::string src = R"HS(
{- block comment { brace -}
-- line comment { brace
module Widget where
data Gadget = Gadget { field :: String }
render :: String -> String
render text = "brace { and quote \" inside"
flush :: Int -> Int
)HS";
        auto res = ingestor.parse_file("harness", "src/Sample.hs", src);
        CHECK(res.lang == SourceLanguage::Haskell, "haskell lang");
        CHECK(res.token_count > 0, "haskell tokens");
        CHECK(expected(names_of(res), {"Gadget", "Widget", "flush", "render"}), "haskell symbols");
    }

    return true;
}

} // namespace

int main() {
    auto run = [](const char* name, auto fn) {
        if (fn()) {
            std::cout << "[PASS] " << name << "\n";
            ++g_tests_passed;
        } else {
            std::cerr << "[FAIL] " << name << "\n";
        }
    };

    double bfs_ms = 0.0;
    double parse_ms = 0.0;

    run("CW_REGEX_IN_KG", test_cw_regex_in_kg);
    run("ZeroRegexIngestor_WLClones", test_zero_regex_ingestor_and_wl_clones);
    run("NextGenLanguages", test_next_gen_languages);
    run("CW_TOY_HUB_FIXTURE", test_cw_toy_hub_fixture);
    run("HyperKG_Contracts_Antibodies_Packet", test_hyper_kg_contracts_antibodies_and_packet);
    run("CW_REFACTOR_RENAME_ALL_REFS", test_refactor_rename_all_references);
    run("CW_REFACTOR_COLLISION_REFUSED", test_refactor_collision_refused);
    run("CW_REFACTOR_COMPILE_FAIL_NOOP", test_refactor_compile_failure_is_noop);
    run("CW_REFACTOR_ROLLBACK_SHA", test_refactor_rollback_restores_sha);
    run("CW_REFACTOR_STRING_OPT_IN", test_refactor_string_literal_opt_in);
    run("CW_REFACTOR_DETERMINISM", test_refactor_determinism);
    run("GNNStack_All8Networks", test_gnn_stack_all_8_networks);
    run("CW_SCALAR_AVX2_DRIFT", test_cw_scalar_avx2_drift);
    run("RelationAlgebra139_Engines", test_relation_algebra_139_and_engines);
    run("Benchmark_100kBFS_IncrementalParse", [&]() {
        return test_benchmark_100k_bfs_and_incremental_parse(bfs_ms, parse_ms);
    });
    run("PcsrGraph_IncrementalUpdates", test_pcsr_incremental_updates);

    std::cout << std::fixed << std::setprecision(3);
    std::cout << "\n=== Phase 1C Summary ===\n";
    std::cout << "Passed: " << g_tests_passed << ", Failed: " << g_tests_failed << "\n";
    std::cout << "100k-node 3-hop AVX2 BFS latency: " << bfs_ms << " ms (limit < 5.000 ms)\n";
    std::cout << "Incremental C++ parse latency:    " << parse_ms << " ms (limit < "
              << incremental_parse_budget_ms() << " ms)\n";
    if (kAddressSanitized || kThreadSanitized) {
        std::cout << "  (sanitizer build: parse budget scaled x" << latency_scale()
                  << " for " << (kThreadSanitized ? "TSan" : "ASan+UBSan")
                  << " instrumentation)\n";
    }

    return (g_tests_failed == 0) ? 0 : 1;
}
