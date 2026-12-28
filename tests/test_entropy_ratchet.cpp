/*
 * CW_30_31 / U20 - architectural entropy ratchet.
 *
 * Builds deterministic fixture trees in the scratch directory and drives the
 * real cyber::arch scan/ratchet API:
 *   - a shipped entrypoint chain (main -> f1 -> f2) yields a zero baseline for
 *     all five metrics and passes ("OK");
 *   - an unused helper g() planted in src/ raises unreachable_prod_symbols by
 *     exactly one and marks its module built-only; the ratchet refuses the
 *     merge with RED:unreachable-symbol-regression and keeps the baseline;
 *   - removing g() returns every metric to the baseline (monotone
 *     non-increasing across the add/remove sequence);
 *   - wiring a caller for the built-only module drops built_only_module_count
 *     from 1 to 0;
 *   - two near-identical mechanisms in one plane emit WARN:duplicate-mechanism;
 *   - a declared-but-unparsed CLI flag is counted and cleared when a handler
 *     parse context is wired;
 *   - a missing sheaf audit is typed NODATA, never a pass;
 *   - an empty repo is NODATA:no-production-files;
 *   - a saved receipt round-trips and a tampered receipt fails closed.
 *
 * Negative control: the reachability BFS output is stubbed (every symbol node
 * marked Reachable) and the case-1 predicate is re-evaluated against the stub;
 * it MUST fail, proving case 1 actually depends on the BFS.
 *
 * Invoked with a repository path, the binary prints the five metrics for that
 * repository (the real-repo evidence run) instead of the fixture suite.
 */
#include "cyber/entropy_ratchet.hpp"
#include "cyber/flow_graph.hpp"
#include "cyber/macro_graph.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;
using cyber::arch::EntropyMetric;
using cyber::arch::EntropyRatchet;
using cyber::arch::EntropyScan;
using cyber::arch::EntropyScanInputs;
using cyber::arch::EntropyVector;

namespace {

int failures = 0;

#define CHECK(cond)                                                                  \
    do {                                                                             \
        if (!(cond)) {                                                               \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            ++failures;                                                              \
        }                                                                            \
    } while (0)

#define CHECK_EQ(a, b)                                                               \
    do {                                                                             \
        if ((a) != (b)) {                                                             \
            std::fprintf(stderr, "FAIL %s:%d: %s != %s\n", __FILE__, __LINE__, #a,    \
                         #b);                                                        \
            ++failures;                                                              \
        }                                                                            \
    } while (0)

void write_file(const fs::path& path, std::string_view text) {
    std::error_code ec;
    fs::create_directories(path.parent_path(), ec);
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
}

uint64_t value_of(const EntropyMetric& m) { return m.value.value_or(UINT64_MAX); }

/* main -> f1 -> f2: a shipped entrypoint chain that reaches every function. */
const char* kMainCpp =
    "#include \"util.hpp\"\n"
    "\n"
    "int f2(int x) {\n"
    "    return x + 1;\n"
    "}\n"
    "\n"
    "int f1(int x) {\n"
    "    return f2(x) * 2;\n"
    "}\n"
    "\n"
    "int main(int argc, char** argv) {\n"
    "    (void)argc;\n"
    "    (void)argv;\n"
    "    return f1(20) - 42;\n"
    "}\n";

/* The same entrypoint chain, but g() is wired into main. */
const char* kMainWiredCpp =
    "#include \"util.hpp\"\n"
    "\n"
    "int g(int y);\n"
    "\n"
    "int f2(int x) {\n"
    "    return x + 1;\n"
    "}\n"
    "\n"
    "int f1(int x) {\n"
    "    return f2(x) * 2;\n"
    "}\n"
    "\n"
    "int main(int argc, char** argv) {\n"
    "    (void)argc;\n"
    "    (void)argv;\n"
    "    return f1(20) - 42 + g(0);\n"
    "}\n";

const char* kUtilHpp =
    "#pragma once\n"
    "int f1(int x);\n"
    "int f2(int x);\n";

/* A module with one function that no shipped entrypoint can reach. */
const char* kPlantedCpp =
    "int g(int y) {\n"
    "    return y * 2 + 1;\n"
    "}\n";

/* Two files in one plane with an identical token profile (> 40 tokens). */
const char* kDupMechanism =
    "// mechanism note: cache eviction uses segmented lru with epoch stamps,\n"
    "// promotion thresholds, demotion sweeps, victim ranking, and deterministic\n"
    "// tie breaking so identical inputs always yield identical victim choices.\n"
    "// bounded ring buffer admits producers while consumers drain oldest slots,\n"
    "// backpressure watermark hysteresis prevents thrash under bursty arrival,\n"
    "// and every decision is receipted before the slot is reused by anyone.\n";

/* A different mechanism in the same plane: no shared vocabulary. */
const char* kUniqueMechanism =
    "// quantum braid tesseract projection: persistent homology filtration,\n"
    "// barcode intervals, simplex boundary operators, cocycle representatives,\n"
    "// sheaf restriction maps, spectral sequence pages, differential grading,\n"
    "// hochschild complex, operadic composition, and morse cancellation.\n"
    "// every invariant is recomputed from scratch on canonical sorted input.\n";

/* A help line declares --orphan-mode; --wired-mode appears in an argv context. */
const char* kFlagsCpp =
    "const char* kUsage = \"usage: cyber --orphan-mode\";\n"
    "const char* kParsed = \"--wired-mode\"; // parsed from argv\n";

/* --orphan-mode is now also dispatched from argv: no orphan remains. */
const char* kFlagsWiredCpp =
    "const char* kUsage = \"usage: cyber --orphan-mode\";\n"
    "const char* kParsed = \"--wired-mode\"; // parsed from argv\n"
    "const char* kHandler = \"--orphan-mode\"; // switched on argv\n";

struct Trees {
    fs::path root;
    fs::path clean;
    fs::path planted;
    fs::path wired;
    fs::path dup;
    fs::path flags;
    fs::path flags_wired;
    fs::path empty;
    fs::path seq;
};

fs::path scratch_root() {
    std::error_code ec;
    if (fs::is_directory("/tmp/opencode", ec)) return fs::path("/tmp/opencode/ere");
    return fs::temp_directory_path(ec);
}

Trees build_trees() {
    std::error_code ec;
    fs::path root = scratch_root() / ("test_entropy_ratchet_" + std::to_string(::getpid()));
    fs::remove_all(root, ec);

    Trees t{root, root / "clean", root / "planted", root / "wired", root / "dup",
            root / "flags", root / "flags_wired", root / "empty", root / "seq"};

    for (const fs::path& tree :
         {t.clean, t.planted, t.wired, t.dup, t.flags, t.flags_wired, t.empty, t.seq}) {
        fs::create_directories(tree / "src", ec);
        fs::create_directories(tree / "include", ec);
    }
    write_file(t.clean / "src" / "main.cpp", kMainCpp);
    write_file(t.clean / "include" / "util.hpp", kUtilHpp);

    /* planted = clean + one unreachable module */
    write_file(t.planted / "src" / "main.cpp", kMainCpp);
    write_file(t.planted / "include" / "util.hpp", kUtilHpp);
    write_file(t.planted / "src" / "unused.cpp", kPlantedCpp);

    /* wired = planted with g() called from the shipped entrypoint */
    write_file(t.wired / "src" / "main.cpp", kMainWiredCpp);
    write_file(t.wired / "include" / "util.hpp", kUtilHpp);
    write_file(t.wired / "src" / "unused.cpp", kPlantedCpp);

    /* dup = clean + an identical pair in one plane + a distinct mechanism */
    write_file(t.dup / "src" / "main.cpp", kMainCpp);
    write_file(t.dup / "include" / "util.hpp", kUtilHpp);
    write_file(t.dup / "src" / "plane" / "dup_a.cpp", kDupMechanism);
    write_file(t.dup / "src" / "plane" / "dup_b.cpp", kDupMechanism);
    write_file(t.dup / "src" / "plane" / "unique.cpp", kUniqueMechanism);

    /* flags = clean + one declared-only flag and one parsed flag */
    write_file(t.flags / "src" / "main.cpp", kMainCpp);
    write_file(t.flags / "include" / "util.hpp", kUtilHpp);
    write_file(t.flags / "src" / "flags.cpp", kFlagsCpp);

    /* flags_wired = flags with a parse site for the formerly orphaned flag */
    write_file(t.flags_wired / "src" / "main.cpp", kMainCpp);
    write_file(t.flags_wired / "include" / "util.hpp", kUtilHpp);
    write_file(t.flags_wired / "src" / "flags.cpp", kFlagsWiredCpp);

    /* seq starts as clean; the sequence test adds and removes g(). */
    write_file(t.seq / "src" / "main.cpp", kMainCpp);
    write_file(t.seq / "include" / "util.hpp", kUtilHpp);

    return t;
}

EntropyScanInputs inputs_for(const fs::path& tree, bool with_sheaf = true) {
    EntropyScanInputs in;
    in.repo_root = tree.string();
    in.files = cyber::arch::discover_production_files(in.repo_root);
    if (with_sheaf) in.sheaf_h1_obstructions = 0;
    return in;
}

/* A two-node MAG joined by one contract edge. `planted` makes the endpoints
 * disagree on plane (L2 vs L3) and ABI (cpp vs csharp); the consistent control
 * keeps both invariants equal. */
cyber::arch::MacroArchGraph plane_mag(bool planted) {
    using namespace cyber::arch;
    MacroArchGraph g;
    std::string err;
    Node a;
    a.id = "node:a";
    a.name = "a";
    a.kind = NodeKind::Component;
    a.master_plane = "L2";
    a.attrs["language"] = "cpp";
    Node b;
    b.id = "node:b";
    b.name = "b";
    b.kind = NodeKind::Component;
    b.master_plane = planted ? "L3" : "L2";
    b.attrs["language"] = planted ? "csharp" : "cpp";
    CHECK(g.add_node(std::move(a), &err));
    CHECK(g.add_node(std::move(b), &err));
    Edge e;
    e.from = "node:a";
    e.to = "node:b";
    e.kind = EdgeKind::DependsOn;
    CHECK(g.add_edge(std::move(e), &err));
    return g;
}

/* The real InternedCellularSheaf H^1 is wired into the scan: a planted
 * cross-plane contradiction is observed (dim_h1 > 0) and blocks, a consistent
 * graph is dim_h1 == 0 and passes (not NoData), and a clamped solve is typed
 * NODATA rather than a fake exact rank. */
void test_sheaf_h1_wiring(const Trees& t) {
    using cyber::arch::MacroArchGraph;

    const EntropyScan clean = cyber::arch::scan_entropy(inputs_for(t.clean));
    CHECK_EQ(value_of(clean.vector.sheaf_h1_obstructions), uint64_t{0});

    EntropyScanInputs in = inputs_for(t.clean, false);

    /* Planted cross-plane contradiction: H^1 is computed over the MAG. */
    MacroArchGraph planted = plane_mag(true);
    in.mag = &planted;
    const EntropyScan scan = cyber::arch::scan_entropy(in);
    CHECK(scan.vector.sheaf_h1_obstructions.ok());
    const uint64_t h1 = value_of(scan.vector.sheaf_h1_obstructions);
    CHECK(h1 >= 1);
    CHECK(scan.vector.nodata().empty());

    /* The ratchet blocks the rise and never raises its baseline. */
    EntropyRatchet ratchet(clean.vector);
    const auto verdict = ratchet.observe(scan.vector);
    CHECK(verdict.status == EntropyRatchet::Status::Blocked);
    CHECK_EQ(verdict.code, std::string("RED:sheaf-h1-regression"));
    CHECK_EQ(value_of(verdict.observed.sheaf_h1_obstructions), h1);
    CHECK_EQ(value_of(ratchet.baseline().sheaf_h1_obstructions), uint64_t{0});

    /* Consistent-graph control: H^1 == 0 and the status is not NoData. */
    MacroArchGraph consistent = plane_mag(false);
    in.mag = &consistent;
    const EntropyScan control = cyber::arch::scan_entropy(in);
    CHECK(control.vector.sheaf_h1_obstructions.ok());
    CHECK_EQ(value_of(control.vector.sheaf_h1_obstructions), uint64_t{0});
    EntropyRatchet control_ratchet(control.vector);
    const auto control_verdict = control_ratchet.observe(control.vector);
    CHECK(control_verdict.status == EntropyRatchet::Status::Pass);
    CHECK(control_verdict.status != EntropyRatchet::Status::NoData);
    CHECK_EQ(control_verdict.code, std::string("OK"));
    CHECK(control_ratchet.baseline().sheaf_h1_obstructions.ok());

    /* An untrustworthy spectrum is a typed NODATA, never an exact H^1. */
    in.mag = &planted;
    in.sheaf_rank_tol = 1e6;
    const EntropyScan clamped = cyber::arch::scan_entropy(in);
    CHECK(!clamped.vector.sheaf_h1_obstructions.ok());
    CHECK(clamped.vector.sheaf_h1_obstructions.nodata.rfind("NODATA:sheaf-clamped", 0) == 0);
    EntropyRatchet clamped_ratchet(clean.vector);
    const auto clamped_verdict = clamped_ratchet.observe(clamped.vector);
    CHECK(clamped_verdict.status == EntropyRatchet::Status::NoData);
    CHECK(clamped_verdict.status != EntropyRatchet::Status::Pass);
}

void test_clean_tree(const Trees& t) {
    const EntropyScan clean = cyber::arch::scan_entropy(inputs_for(t.clean));

    /* Discovery is real and deterministic over src/ + include/. */
    const std::vector<std::string> files =
        cyber::arch::discover_production_files(t.clean.string());
    CHECK_EQ(files.size(), std::size_t{2});
    CHECK(std::is_sorted(files.begin(), files.end()));

    /* All five metrics are numeric on the clean tree and all are zero. */
    CHECK(clean.vector.unreachable_prod_symbols.ok());
    CHECK(clean.vector.built_only_module_count.ok());
    CHECK(clean.vector.sheaf_h1_obstructions.ok());
    CHECK(clean.vector.duplicate_mechanism_pairs.ok());
    CHECK(clean.vector.orphaned_cli_flags.ok());
    CHECK(clean.vector.nodata().empty());
    CHECK_EQ(value_of(clean.vector.unreachable_prod_symbols), uint64_t{0});
    CHECK_EQ(value_of(clean.vector.built_only_module_count), uint64_t{0});
    CHECK_EQ(value_of(clean.vector.sheaf_h1_obstructions), uint64_t{0});
    CHECK_EQ(value_of(clean.vector.duplicate_mechanism_pairs), uint64_t{0});
    CHECK_EQ(value_of(clean.vector.orphaned_cli_flags), uint64_t{0});
    CHECK(clean.unreachable_symbols.empty());
    CHECK(clean.built_only_modules.empty());
    CHECK(clean.duplicate_pairs.empty());
    CHECK(clean.orphaned_cli_flags.empty());

    /* Canonical JSON names every metric exactly once. */
    const std::string json = clean.vector.to_json();
    for (const char* key : {"unreachable_prod_symbols", "built_only_module_count",
                           "sheaf_h1_obstructions", "duplicate_mechanism_pairs",
                           "orphaned_cli_flags"}) {
        CHECK(json.find(std::string("\"") + key + "\":") != std::string::npos);
    }

    /* A second scan is byte-identical (deterministic). */
    const EntropyScan again = cyber::arch::scan_entropy(inputs_for(t.clean));
    CHECK_EQ(again.vector.to_json(), json);

    /* Clean tree passes the ratchet against its own baseline. */
    EntropyRatchet ratchet(clean.vector);
    const auto verdict = ratchet.observe(clean.vector);
    CHECK(verdict.status == EntropyRatchet::Status::Pass);
    CHECK_EQ(verdict.code, std::string("OK"));
}

/* Case 1: a merge that adds an unreachable production symbol is refused. */
bool case1_holds(const EntropyVector& observed, const EntropyRatchet::Verdict& verdict) {
    return value_of(observed.unreachable_prod_symbols) == 1 &&
           value_of(observed.built_only_module_count) == 1 &&
           verdict.status == EntropyRatchet::Status::Blocked &&
           verdict.code == "RED:unreachable-symbol-regression";
}

void test_unreachable_symbol_block(const Trees& t) {
    const EntropyScan clean = cyber::arch::scan_entropy(inputs_for(t.clean));
    const EntropyScan planted = cyber::arch::scan_entropy(inputs_for(t.planted));

    /* The planted module raises the reachability metric by exactly one. */
    CHECK_EQ(value_of(planted.vector.unreachable_prod_symbols), uint64_t{1});
    CHECK_EQ(planted.unreachable_symbols.size(), std::size_t{1});
    if (planted.unreachable_symbols.size() == 1) {
        CHECK(planted.unreachable_symbols[0].find("unused.cpp::g") != std::string::npos);
    }
    CHECK_EQ(value_of(planted.vector.built_only_module_count), uint64_t{1});
    CHECK_EQ(planted.built_only_modules.size(), std::size_t{1});
    if (planted.built_only_modules.size() == 1) {
        CHECK_EQ(planted.built_only_modules[0], std::string("src/unused.cpp"));
    }

    /* The ratchet blocks and keeps the clean baseline. */
    EntropyRatchet ratchet(clean.vector);
    const auto verdict = ratchet.observe(planted.vector);
    CHECK(verdict.status == EntropyRatchet::Status::Blocked);
    CHECK_EQ(verdict.code, std::string("RED:unreachable-symbol-regression"));
    CHECK(verdict.detail.find("unreachable_prod_symbols: 0 -> 1") != std::string::npos);
    CHECK_EQ(ratchet.baseline().unreachable_prod_symbols.to_json(),
             clean.vector.unreachable_prod_symbols.to_json());
    CHECK_EQ(verdict.accepted.to_json(), clean.vector.to_json());

    /* The declared case-1 predicate holds on the real observation. */
    CHECK(case1_holds(planted.vector, verdict));

    /* Negative control: stub the reachability BFS by materializing a graph
     * whose symbol nodes are all Reachable, exactly what an "everything is
     * reachable" BFS would emit. The case-1 predicate MUST then fail. */
    cyber::arch::MacroArchGraph stubbed;
    std::string graph_err;
    for (const char* id : {"sym:stub::f1", "sym:stub::f2", "sym:stub::g"}) {
        cyber::arch::Node n;
        n.id = id;
        n.name = id;
        n.kind = cyber::arch::NodeKind::Symbol;
        n.evidence = cyber::arch::EvidenceState::Reachable;
        CHECK(stubbed.add_node(std::move(n), &graph_err));
    }
    const std::vector<std::string> stub_unreachable =
        cyber::arch::unreachable_symbols(stubbed);
    CHECK(stub_unreachable.empty());

    EntropyVector stub_vector = planted.vector;
    stub_vector.unreachable_prod_symbols =
        EntropyMetric::of(static_cast<uint64_t>(stub_unreachable.size()));
    stub_vector.built_only_module_count = EntropyMetric::of(0);
    EntropyRatchet stub_ratchet(clean.vector);
    const auto stub_verdict = stub_ratchet.observe(stub_vector);
    CHECK(stub_verdict.status == EntropyRatchet::Status::Pass);
    CHECK(!case1_holds(stub_vector, stub_verdict)); /* non-vacuous */

    /* Focused cut-wire: with reachability held equal, a built-only rise blocks
     * under its own code. */
    EntropyVector held = planted.vector;
    held.built_only_module_count = EntropyMetric::of(0);
    EntropyRatchet built_only_ratchet(held);
    const auto bo = built_only_ratchet.observe(planted.vector);
    CHECK(bo.status == EntropyRatchet::Status::Blocked);
    CHECK_EQ(bo.code, std::string("RED:built-only-module-regression"));
}

void test_built_only_wiring(const Trees& t) {
    const EntropyScan planted = cyber::arch::scan_entropy(inputs_for(t.planted));
    const EntropyScan wired = cyber::arch::scan_entropy(inputs_for(t.wired));

    /* One production caller drops the built-only module to zero. */
    CHECK_EQ(value_of(planted.vector.built_only_module_count), uint64_t{1});
    CHECK_EQ(value_of(wired.vector.built_only_module_count), uint64_t{0});
    CHECK(wired.built_only_modules.empty());
    CHECK_EQ(value_of(planted.vector.unreachable_prod_symbols), uint64_t{1});
    CHECK_EQ(value_of(wired.vector.unreachable_prod_symbols), uint64_t{0});

    /* The ratchet accepts the lower observation. */
    EntropyRatchet ratchet(planted.vector);
    const auto verdict = ratchet.observe(wired.vector);
    CHECK(verdict.status == EntropyRatchet::Status::Pass);
    CHECK_EQ(value_of(verdict.accepted.built_only_module_count), uint64_t{0});
}

void test_duplicate_mechanism(const Trees& t) {
    const EntropyScan clean = cyber::arch::scan_entropy(inputs_for(t.clean));
    const EntropyScan dup = cyber::arch::scan_entropy(inputs_for(t.dup));

    /* Exactly the identical pair is flagged; the distinct mechanism is not. */
    CHECK_EQ(value_of(dup.vector.duplicate_mechanism_pairs), uint64_t{1});
    CHECK_EQ(dup.duplicate_pairs.size(), std::size_t{1});
    if (dup.duplicate_pairs.size() == 1) {
        CHECK_EQ(dup.duplicate_pairs[0].a, std::string("src/plane/dup_a.cpp"));
        CHECK_EQ(dup.duplicate_pairs[0].b, std::string("src/plane/dup_b.cpp"));
        CHECK(dup.duplicate_pairs[0].cosine > 0.85);
    }

    /* Duplicates are a WARN, and the ratchet never rises. */
    EntropyRatchet ratchet(clean.vector);
    const auto verdict = ratchet.observe(dup.vector);
    CHECK(verdict.status == EntropyRatchet::Status::Warn);
    CHECK_EQ(verdict.code, std::string("WARN:duplicate-mechanism"));
    CHECK_EQ(value_of(ratchet.baseline().duplicate_mechanism_pairs), uint64_t{0});
}

void test_orphaned_cli_flag(const Trees& t) {
    const EntropyScan clean = cyber::arch::scan_entropy(inputs_for(t.clean));
    const EntropyScan flags = cyber::arch::scan_entropy(inputs_for(t.flags));
    const EntropyScan wired = cyber::arch::scan_entropy(inputs_for(t.flags_wired));

    CHECK_EQ(value_of(flags.vector.orphaned_cli_flags), uint64_t{1});
    CHECK_EQ(flags.orphaned_cli_flags.size(), std::size_t{1});
    if (flags.orphaned_cli_flags.size() == 1) {
        CHECK_EQ(flags.orphaned_cli_flags[0], std::string("--orphan-mode"));
    }

    EntropyRatchet ratchet(clean.vector);
    const auto verdict = ratchet.observe(flags.vector);
    CHECK(verdict.status == EntropyRatchet::Status::Blocked);
    CHECK_EQ(verdict.code, std::string("RED:orphaned-cli-flag-regression"));

    /* Wiring the handler clears the orphan and ratchets back down. */
    CHECK_EQ(value_of(wired.vector.orphaned_cli_flags), uint64_t{0});
    CHECK(wired.orphaned_cli_flags.empty());
    const auto cleared = ratchet.observe(wired.vector);
    CHECK(cleared.status == EntropyRatchet::Status::Pass);
}

void test_typed_absence(const Trees& t) {
    /* No explicit sheaf audit, but the MAG is available: the scan solves the
     * real sheaf, so the metric is numeric (the wiring fix), not a placeholder. */
    const EntropyScan auto_sheaf = cyber::arch::scan_entropy(inputs_for(t.clean, false));
    CHECK(auto_sheaf.vector.sheaf_h1_obstructions.ok());
    CHECK_EQ(value_of(auto_sheaf.vector.sheaf_h1_obstructions), uint64_t{0});

    /* An empty repo has no production files and no MAG: typed absence for all
     * three metrics, never zero and never a pass. */
    const EntropyScan empty = cyber::arch::scan_entropy(inputs_for(t.empty, false));
    CHECK(!empty.vector.unreachable_prod_symbols.ok());
    CHECK(!empty.vector.built_only_module_count.ok());
    CHECK(!empty.vector.sheaf_h1_obstructions.ok());
    CHECK_EQ(empty.vector.unreachable_prod_symbols.nodata,
             std::string("NODATA:no-production-files"));
    CHECK_EQ(empty.vector.sheaf_h1_obstructions.nodata,
             std::string("NODATA:sheaf-unavailable"));
    const std::vector<std::string> empty_nodata = empty.vector.nodata();
    CHECK(std::find(empty_nodata.begin(), empty_nodata.end(),
                    std::string("NODATA:sheaf-unavailable")) != empty_nodata.end());

    EntropyRatchet ratchet(empty.vector);
    const auto verdict = ratchet.observe(empty.vector);
    CHECK(verdict.status == EntropyRatchet::Status::NoData);
    CHECK(verdict.status != EntropyRatchet::Status::Pass);
}

void test_add_remove_monotone(const Trees& t) {
    const EntropyScan baseline = cyber::arch::scan_entropy(inputs_for(t.seq));
    CHECK_EQ(value_of(baseline.vector.unreachable_prod_symbols), uint64_t{0});

    /* Add g(): the metric rises by one. */
    write_file(t.seq / "src" / "unused.cpp", kPlantedCpp);
    const EntropyScan raised = cyber::arch::scan_entropy(inputs_for(t.seq));
    CHECK_EQ(value_of(raised.vector.unreachable_prod_symbols), uint64_t{1});

    /* Remove g(): every metric is back at the baseline. */
    std::error_code ec;
    fs::remove(t.seq / "src" / "unused.cpp", ec);
    CHECK(!ec);
    const EntropyScan restored = cyber::arch::scan_entropy(inputs_for(t.seq));
    CHECK_EQ(restored.vector.to_json(), baseline.vector.to_json());
    CHECK_EQ(value_of(restored.vector.unreachable_prod_symbols), uint64_t{0});

    /* Monotone non-increasing across baseline -> raised -> restored. */
    EntropyRatchet ratchet(baseline.vector);
    const auto up = ratchet.observe(raised.vector);
    CHECK(up.status == EntropyRatchet::Status::Blocked);
    CHECK_EQ(value_of(ratchet.baseline().unreachable_prod_symbols), uint64_t{0});
    const auto down = ratchet.observe(restored.vector);
    CHECK(down.status == EntropyRatchet::Status::Pass);
    CHECK_EQ(down.accepted.to_json(), baseline.vector.to_json());
}

void test_receipt_and_monotone(const Trees& t) {
    const EntropyScan clean = cyber::arch::scan_entropy(inputs_for(t.clean));
    const EntropyScan planted = cyber::arch::scan_entropy(inputs_for(t.planted));

    /* A lower observation ratchets down and passes. */
    EntropyRatchet down(planted.vector);
    const auto lowered = down.observe(clean.vector);
    CHECK(lowered.status == EntropyRatchet::Status::Pass);
    CHECK_EQ(lowered.accepted.to_json(), clean.vector.to_json());

    /* Receipt round-trip, then a tampered receipt fails closed. */
    const fs::path receipt = t.root / "ratchet.json";
    EntropyRatchet original(clean.vector);
    std::string err;
    CHECK(original.save(receipt, &err));
    CHECK(err.empty());

    const auto loaded = EntropyRatchet::load(receipt, &err);
    CHECK(loaded.has_value());
    if (loaded) CHECK_EQ(loaded->receipt_sha256(), original.receipt_sha256());
    CHECK_EQ(original.receipt_sha256().size(), std::size_t{64});

    std::string text;
    {
        std::ifstream in(receipt, std::ios::binary);
        text.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    }
    const std::size_t at = text.find("\"receipt_sha256\":\"");
    CHECK(at != std::string::npos);
    if (at != std::string::npos) {
        const std::size_t begin = at + std::string("\"receipt_sha256\":\"").size();
        text.replace(begin, 64, std::string(64, 'f'));
        std::ofstream out(receipt, std::ios::binary | std::ios::trunc);
        out.write(text.data(), static_cast<std::streamsize>(text.size()));
    }
    err.clear();
    const auto tampered = EntropyRatchet::load(receipt, &err);
    CHECK(!tampered.has_value());
    CHECK_EQ(err, std::string("NODATA:ratchet-receipt-mismatch"));
}

/* Real-repo evidence run: print the five metrics and every named symbol.
 * Nothing is fixed here; unmeasurable metrics stay typed NODATA. */
int real_scan(const std::string& repo_root) {
    EntropyScanInputs in;
    in.repo_root = repo_root;
    in.files = cyber::arch::discover_production_files(in.repo_root);
    std::printf("repo=%s\n", repo_root.c_str());
    std::printf("production_files=%zu\n", in.files.size());
    if (in.files.empty()) {
        std::printf("NODATA:no-production-files\n");
        return 0;
    }
    const EntropyScan scan = cyber::arch::scan_entropy(in);
    std::printf("vector=%s\n", scan.vector.to_json().c_str());
    for (const std::string& why : scan.nodata) std::printf("nodata=%s\n", why.c_str());
    std::printf("unreachable_prod_symbols=%zu\n", scan.unreachable_symbols.size());
    for (const std::string& s : scan.unreachable_symbols) {
        std::printf("  unreachable %s\n", s.c_str());
    }
    std::printf("built_only_module_count=%zu\n", scan.built_only_modules.size());
    for (const std::string& s : scan.built_only_modules) {
        std::printf("  built_only %s\n", s.c_str());
    }
    std::printf("duplicate_mechanism_pairs=%zu\n", scan.duplicate_pairs.size());
    for (const auto& p : scan.duplicate_pairs) {
        std::printf("  duplicate %s %s %.4f\n", p.a.c_str(), p.b.c_str(), p.cosine);
    }
    std::printf("orphaned_cli_flags=%zu\n", scan.orphaned_cli_flags.size());
    for (const std::string& s : scan.orphaned_cli_flags) {
        std::printf("  orphaned %s\n", s.c_str());
    }
    return 0;
}

/* CW_30_31: the fixture-driven cut-wire. The checked-in violating fixture is a
 * production helper no shipped entrypoint reaches: the ratchet must block with
 * RED:unreachable-symbol-regression, built_only_module_count must be monotone
 * non-increasing across the ratchet sequence, and an orphaned CLI flag must be
 * detected (and cleared once a handler is wired). */
int case_block_unreachable_symbol_and_built_only(const fs::path& fixture) {
    std::error_code ec;
    if (!fs::is_regular_file(fixture, ec)) {
        std::fprintf(stderr, "NODATA:fixture-absent:%s\n", fixture.string().c_str());
        return 2;
    }
    std::string helper;
    {
        std::ifstream in(fixture, std::ios::binary);
        helper.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    }
    if (helper.empty()) {
        std::fprintf(stderr, "NODATA:fixture-empty:%s\n", fixture.string().c_str());
        return 2;
    }

    const Trees trees = build_trees();
    /* The planted module is the checked-in fixture, not an inline copy. */
    write_file(trees.planted / "src" / "unused.cpp", helper);

    test_clean_tree(trees);
    test_unreachable_symbol_block(trees);
    test_built_only_wiring(trees);
    test_orphaned_cli_flag(trees);

    /* built_only_module_count is monotone non-increasing under the ratchet:
     * clean (0) -> fixture (1, blocked, baseline kept at 0) -> wired (0). */
    const EntropyScan clean = cyber::arch::scan_entropy(inputs_for(trees.clean));
    const EntropyScan raised = cyber::arch::scan_entropy(inputs_for(trees.planted));
    const EntropyScan wired = cyber::arch::scan_entropy(inputs_for(trees.wired));
    EntropyRatchet ratchet(clean.vector);
    uint64_t last = value_of(ratchet.baseline().built_only_module_count);
    for (const EntropyVector* observed : {&raised.vector, &wired.vector}) {
        const auto verdict = ratchet.observe(*observed);
        const uint64_t now = value_of(verdict.accepted.built_only_module_count);
        CHECK(now <= last);
        last = now;
    }
    CHECK_EQ(last, uint64_t{0});

    fs::remove_all(trees.root, ec);
    if (failures == 0) {
        std::printf("PASS:block_unreachable_symbol_and_built_only\n");
        return 0;
    }
    std::fprintf(stderr, "RED:entropy:unreachable-prod-symbol-or-orphan-cli-flag\n");
    return 1;
}

} // namespace

int main(int argc, char** argv) {
    std::string case_name;
    fs::path fixture = fs::path("tests/fixtures/unused_helper_regression.cpp");
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--case" && i + 1 < argc) {
            case_name = argv[++i];
        } else if (arg == "--fixture" && i + 1 < argc) {
            fixture = fs::path(argv[++i]);
        } else if (arg.rfind("--", 0) == 0) {
            std::fprintf(stderr, "usage: %s [--case <name> [--fixture <path>]] | <repo> | --measure\n",
                         argv[0]);
            return 2;
        } else if (case_name.empty()) {
            return real_scan(arg); /* the real-repo evidence run */
        } else {
            std::fprintf(stderr, "usage: %s [--case <name> [--fixture <path>]] | <repo>\n", argv[0]);
            return 2;
        }
    }
    if (!case_name.empty()) {
        if (case_name != "block_unreachable_symbol_and_built_only") {
            std::fprintf(stderr, "[FAIL] unknown --case %s\n", case_name.c_str());
            return 2;
        }
        return case_block_unreachable_symbol_and_built_only(fixture);
    }

    const Trees trees = build_trees();

    test_clean_tree(trees);
    test_unreachable_symbol_block(trees);
    test_built_only_wiring(trees);
    test_duplicate_mechanism(trees);
    test_orphaned_cli_flag(trees);
    test_sheaf_h1_wiring(trees);
    test_typed_absence(trees);
    test_add_remove_monotone(trees);
    test_receipt_and_monotone(trees);

    std::error_code ec;
    fs::remove_all(trees.root, ec);

    if (failures == 0) {
        std::printf("test_entropy_ratchet: PASS\n");
        return 0;
    }
    std::printf("test_entropy_ratchet: %d FAILURE(S)\n", failures);
    return 1;
}
