#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

#include "cyber/context_manager.hpp"
#include "cyber/metrology.hpp"
#include "cyber/model_tuning.hpp"
#include "cyber/session_dag.hpp"
#include "cyber/tunables.hpp"
#include "cyber/workspace_index.hpp"

using cyber::tune::Tunable;
using cyber::tune::TunableRegistry;
using cyber::tune::TuneSource;

namespace {

int failures = 0;

void check(bool ok, const std::string& what) {
    if (ok) {
        std::printf("ok   %s\n", what.c_str());
    } else {
        std::printf("FAIL %s\n", what.c_str());
        ++failures;
    }
}

std::string scratch(const std::string& tag) {
    return "/tmp/opencode/tunables_" + tag + "_" + std::to_string(static_cast<long long>(::getpid()));
}

size_t count_lines(const std::string& text) {
    size_t n = 0;
    for (const char c : text)
        if (c == '\n') ++n;
    return n;
}

bool contains(const std::string& hay, const std::string& needle) {
    return hay.find(needle) != std::string::npos;
}

Tunable make(const std::string& name, double value, double lo, double hi) {
    Tunable t;
    t.name          = name;
    t.group         = "test";
    t.unit          = "u";
    t.description   = "test tunable";
    t.value         = value;
    t.default_value = value;
    t.min_value     = lo;
    t.max_value     = hi;
    return t;
}

/* The harness knob contract, by name.  The registry itself is the source of
 * truth for how many knobs exist, so a future declaration does not break this
 * test; dropping or renaming a contracted knob still does. */
const char* const kHarnessKnobNames[] = {
    "context.default_window_tokens",
    "context.default_reserve_tokens",
    "context.high_water_fraction",
    "retry.max_attempts",
    "tournament.max_parallel",
    "hnsw.ef_search",
    "conductor.max_parallel",
    "conductor.max_nodes",
    "oracle.search_width",
    "seal.repair_rounds",
    "seal.allow_unsealed",
    "mutation.min_kill_rate",
    "tost.mde_factor",
};

void check_harness_contract(const TunableRegistry& reg, const std::string& tag) {
    bool present = true;
    for (const char* name : kHarnessKnobNames) present = present && reg.get(name).has_value();
    check(present, tag + " declares every contracted harness knob");
    const auto all = reg.all();
    check(all.size() == reg.size() && all.size() >= std::size(kHarnessKnobNames),
          tag + " size() agrees with all() and covers the contract");
}

void test_declare_get_all() {
    TunableRegistry reg;
    cyber::tune::declare_harness_tunables(reg);
    check_harness_contract(reg, "harness registry");

    const auto got = reg.get("hnsw.ef_search");
    check(got.has_value() && got->value == 82.0, "get returns hnsw.ef_search = 82");
    check(!reg.get("no.such.knob").has_value(), "get of an unknown knob is nullopt");

    const auto all = reg.all();
    bool sorted = true;
    for (size_t i = 1; i < all.size(); ++i)
        if (all[i - 1].name >= all[i].name) sorted = false;
    check(sorted, "all() is deterministically ordered by name");
    check(all.size() == reg.size(), "all() reports every declared knob");

    std::string err = "x";
    check(reg.declare(make("test.a", 1.0, 0.0, 10.0), &err) && err.empty(),
          "declare a fresh tunable");
    check(reg.get("test.a").has_value(), "the declared tunable is retrievable");
}

void test_declare_rejections() {
    TunableRegistry reg;
    std::string     err;
    check(reg.declare(make("dup", 1.0, 0.0, 10.0), &err), "first declaration of dup accepted");
    check(!reg.declare(make("dup", 2.0, 0.0, 10.0), &err), "duplicate declaration rejected");
    check(contains(err, "duplicate"), "duplicate error is typed");

    check(!reg.declare(make("bad.bounds", 1.0, 10.0, 5.0), &err),
          "min > max rejected");
    check(contains(err, "bounds"), "bounds error is typed");

    Tunable bad_default = make("bad.default", 100.0, 0.0, 10.0);
    check(!reg.declare(bad_default, &err), "default outside bounds rejected");
    check(contains(err, "default-out-of-bounds"), "default error is typed");

    Tunable bad_value = make("bad.value", 100.0, 0.0, 10.0);
    bad_value.default_value = 1.0;
    check(!reg.declare(bad_value, &err), "value outside bounds rejected");
    check(contains(err, "value-out-of-bounds"), "value error is typed");

    check(!reg.declare(make("bad name", 1.0, 0.0, 10.0), &err),
          "invalid name rejected");
}

void test_set_bounds() {
    TunableRegistry reg;
    cyber::tune::declare_harness_tunables(reg);
    std::string err;

    check(reg.set("hnsw.ef_search", 128.0, TuneSource::Operator, "widen beam", &err),
          "in-bounds set accepted");
    check(reg.get("hnsw.ef_search")->value == 128.0, "in-bounds value stored");
    check(reg.get("hnsw.ef_search")->revision == 1, "accepted set bumps revision");
    check(reg.get("hnsw.ef_search")->source == TuneSource::Operator, "source recorded");

    check(!reg.set("hnsw.ef_search", 1e9, TuneSource::Operator, "too wide", &err),
          "out-of-bounds set refused");
    check(contains(err, "min=1") && contains(err, "max=4096"),
          "refusal names the exact bounds");
    check(reg.get("hnsw.ef_search")->value == 128.0,
          "refused set leaves the value untouched");

    check(reg.set("hnsw.ef_search", 4096.0, TuneSource::Operator, "max", &err),
          "a value exactly at the bound is accepted");
    check(!reg.set("hnsw.ef_search", std::nan(""), TuneSource::Operator, "nan", &err),
          "non-finite set refused");
    check(!reg.set("no.such.knob", 1.0, TuneSource::Operator, "x", &err),
          "set of an unknown knob refused");
}

void test_frontier_dials() {
    TunableRegistry reg;
    cyber::tune::declare_harness_tunables(reg);
    std::string err;

    const auto max_nodes = reg.get("conductor.max_nodes");
    check(max_nodes.has_value() && max_nodes->default_value == 64.0 &&
              max_nodes->value == 64.0 && max_nodes->min_value == 4.0 &&
              max_nodes->max_value == 256.0,
          "conductor.max_nodes defaults to 64 within [4,256]");
    check(reg.set("conductor.max_nodes", 256.0, TuneSource::Operator, "ceiling", &err),
          "conductor.max_nodes accepts its ceiling 256");
    check(!reg.set("conductor.max_nodes", 257.0, TuneSource::Operator, "above", &err),
          "conductor.max_nodes refuses a value above 256");
    check(contains(err, "min=4") && contains(err, "max=256"),
          "conductor.max_nodes refusal names the exact bounds");
    check(!reg.set("conductor.max_nodes", 3.0, TuneSource::Operator, "below", &err),
          "conductor.max_nodes refuses a value below 4");
    check(reg.get("conductor.max_nodes")->value == 256.0,
          "a refused conductor.max_nodes set leaves the value untouched");

    const auto search_width = reg.get("oracle.search_width");
    check(search_width.has_value() && search_width->default_value == 64.0 &&
              search_width->value == 64.0 && search_width->min_value == 8.0 &&
              search_width->max_value == 256.0,
          "oracle.search_width defaults to 64 within [8,256]");
    check(reg.set("oracle.search_width", 8.0, TuneSource::Operator, "floor", &err),
          "oracle.search_width accepts its floor 8");
    check(!reg.set("oracle.search_width", 257.0, TuneSource::Operator, "above", &err),
          "oracle.search_width refuses a value above 256");
    check(contains(err, "min=8") && contains(err, "max=256"),
          "oracle.search_width refusal names the exact bounds");
    check(!reg.set("oracle.search_width", 7.0, TuneSource::Operator, "below", &err),
          "oracle.search_width refuses a value below 8");
    check(reg.get("oracle.search_width")->value == 8.0,
          "a refused oracle.search_width set leaves the value untouched");
}

void test_policy_bounds() {
    TunableRegistry reg;
    cyber::tune::declare_harness_tunables(reg);
    std::string err;
    check(!reg.set("mutation.min_kill_rate", 0.5, TuneSource::Operator, "below floor", &err),
          "mutation floor refuses a value below 0.85");
    check(!reg.set("tost.mde_factor", 0.5, TuneSource::Operator, "below floor", &err),
          "MDE factor refuses a value below 1");
    check(!reg.set("tost.mde_factor", 10.5, TuneSource::Operator, "above ceiling", &err),
          "MDE factor refuses a value above 10");
    check(reg.set("mutation.min_kill_rate", 1.0, TuneSource::Operator, "ceiling", &err),
          "mutation floor accepts its ceiling");
    check(reg.set("tost.mde_factor", 10.0, TuneSource::Operator, "ceiling", &err),
          "MDE factor accepts its ceiling");
}

void test_ledger() {
    TunableRegistry reg;
    cyber::tune::declare_harness_tunables(reg);
    check(reg.ledger().empty(), "ledger starts empty");

    std::string err;
    (void)reg.set("retry.max_attempts", 5.0, TuneSource::Operator, "more tries", &err);
    (void)reg.set("retry.max_attempts", 4.0, TuneSource::ConfigFile, "config", &err);
    (void)reg.set("retry.max_attempts", 1e9, TuneSource::Operator, "refused", &err);

    const std::string led = reg.ledger();
    check(count_lines(led) == 2, "ledger records accepted changes only");
    check(contains(led, "\"name\":\"retry.max_attempts\""), "ledger names the knob");
    check(contains(led, "\"old\":5") && contains(led, "\"new\":4"),
          "ledger records old and new");
    check(contains(led, "\"source\":\"config\""), "ledger records the source");
    check(contains(led, "\"reason\":\"config\""), "ledger records the reason");
    check(contains(led, "\"revision\":2"), "ledger records the revision");
    check(contains(led, "\"sha\":\""), "ledger records the sha");
}

void test_save_load_roundtrip() {
    const std::string path = scratch("roundtrip");

    TunableRegistry a;
    cyber::tune::declare_harness_tunables(a);
    std::string err;
    (void)a.set("tournament.max_parallel", 7.0, TuneSource::Operator, "more workers", &err);
    (void)a.set("tost.mde_factor", 2.5, TuneSource::Learned, "learned tau", &err);
    check(a.save(path, &err), "save writes the registry");

    TunableRegistry b;
    cyber::tune::declare_harness_tunables(b);
    check(b.load(path, &err), "load reads it back");
    const auto aa = a.all();
    const auto bb = b.all();
    bool equal = aa.size() == bb.size();
    for (size_t i = 0; equal && i < aa.size(); ++i) {
        equal = aa[i].name == bb[i].name && aa[i].value == bb[i].value &&
                aa[i].source == bb[i].source && aa[i].revision == bb[i].revision &&
                aa[i].sha256 == bb[i].sha256;
    }
    check(equal, "save/load round-trips value, source, revision and sha");

    TunableRegistry c;
    cyber::tune::declare_harness_tunables(c);
    c.set("tournament.max_parallel", 3.0, TuneSource::Operator, "local", &err);
    check(!c.load(path, &err) || c.get("tournament.max_parallel")->value == 7.0,
          "load applies the saved value");

    std::remove(path.c_str());
}

void test_reload_if_changed() {
    const std::string path = scratch("reload");

    TunableRegistry live;
    cyber::tune::declare_harness_tunables(live);
    std::string err;
    check(live.save(path, &err), "initial save for reload");

    check(!live.reload_if_changed(path, &err), "reload is a no-op when unchanged");

    TunableRegistry edit;
    cyber::tune::declare_harness_tunables(edit);
    (void)edit.set("conductor.max_parallel", 9.0, TuneSource::Operator, "edited", &err);
    check(edit.save(path, &err), "external edit saved");

    check(live.reload_if_changed(path, &err), "reload picks up the edit");
    check(live.get("conductor.max_parallel")->value == 9.0, "edited value applied");
    check(!live.reload_if_changed(path, &err), "second reload is a no-op");

    std::remove(path.c_str());
}

void test_measurement_proposal() {
    TunableRegistry reg;
    cyber::tune::declare_harness_tunables(reg);
    std::string err;

    check(!reg.propose_from_measurement("hnsw.ef_search", 100.0, 0.5, "weak signal", &err),
          "proposal below the confidence threshold refused");
    check(contains(err, "low-confidence"), "low-confidence error is typed");
    check(reg.get("hnsw.ef_search")->value == 82.0,
          "refused proposal leaves the value untouched");

    check(reg.propose_from_measurement("hnsw.ef_search", 100.0, 0.95, "recall sweep", &err),
          "proposal above the threshold accepted");
    check(reg.get("hnsw.ef_search")->value == 100.0, "proposed value applied");
    check(reg.get("hnsw.ef_search")->source == TuneSource::Measured,
          "proposal records measured provenance");
    check(contains(reg.ledger(), "MODEL:confidence="), "ledger records MODEL provenance");

    check(reg.propose_from_measurement("hnsw.ef_search", 1e9, 0.99, "huge", &err),
          "over-large proposal accepted");
    check(reg.get("hnsw.ef_search")->value == 4096.0,
          "proposal is clamped to the declared max");

    check(!reg.propose_from_measurement("hnsw.ef_search", 100.0, 1.5, "bad", &err),
          "confidence outside [0,1] refused");
}

void test_determinism() {
    TunableRegistry a;
    TunableRegistry b;
    cyber::tune::declare_harness_tunables(a);
    cyber::tune::declare_harness_tunables(b);
    check(a.get("retry.max_attempts")->sha256 == b.get("retry.max_attempts")->sha256,
          "equal tunables hash identically");

    const std::string before = a.get("retry.max_attempts")->sha256;
    std::string err;
    (void)a.set("retry.max_attempts", 4.0, TuneSource::Operator, "x", &err);
    check(a.get("retry.max_attempts")->sha256 != before,
          "a value/revision change changes the sha");
    check(a.get("retry.max_attempts")->sha256 ==
              cyber::tune::tunable_sha256(*a.get("retry.max_attempts")),
          "stored sha equals tunable_sha256()");
}

void test_thread_safety() {
    TunableRegistry reg;
    cyber::tune::declare_harness_tunables(reg);
    const int rounds = 500;
    std::thread t1([&] {
        std::string err;
        for (int i = 0; i < rounds; ++i)
            (void)reg.set("retry.max_attempts", 1.0 + (i % 8), TuneSource::Operator, "t1", &err);
    });
    std::thread t2([&] {
        std::string err;
        for (int i = 0; i < rounds; ++i)
            (void)reg.set("tournament.max_parallel", 1.0 + (i % 8), TuneSource::Operator, "t2", &err);
    });
    t1.join();
    t2.join();

    const auto retry = reg.get("retry.max_attempts");
    const auto tour  = reg.get("tournament.max_parallel");
    check(retry.has_value() && tour.has_value() &&
              retry->revision == static_cast<uint64_t>(rounds) &&
              tour->revision == static_cast<uint64_t>(rounds),
          "concurrent sets on distinct knobs both applied every revision");
    check(count_lines(reg.ledger()) == static_cast<size_t>(2 * rounds),
          "concurrent sets produced one ledger row each");
}

/* ---- process-wide registry and owner read-through ---- */

void reset_harness_tunables() {
    auto& reg = cyber::tune::harness_tunables();
    for (const auto& t : reg.all()) {
        if (t.value != t.default_value) {
            (void)reg.set(t.name, t.default_value, TuneSource::CodeDefault, "test-reset", nullptr);
        }
    }
}

void test_harness_registry_singleton() {
    reset_harness_tunables();
    auto& a = cyber::tune::harness_tunables();
    auto& b = cyber::tune::harness_tunables();
    check(&a == &b, "harness_tunables returns one process-wide registry");
    check_harness_contract(a, "the process-wide registry");
    check(a.get("hnsw.ef_search").has_value() &&
              a.get("hnsw.ef_search")->value == 82.0,
          "the process-wide registry carries the documented defaults");
}

void test_context_read_through() {
    reset_harness_tunables();
    {
        cyber::ctxm::LimitRegistry reg;
        const auto cfg = reg.config();
        check(cfg.default_window_tokens == 131'072 &&
                  cfg.default_reserve_tokens == 8'192 &&
                  cfg.high_water_fraction == 0.75,
              "context defaults are unchanged");
        const auto row = reg.limit("unknown-provider", "model");
        check(row.window_tokens == 131'072 && row.reserve_tokens == 8'192,
              "an unknown provider resolves to the unchanged policy defaults");
    }

    auto& reg = cyber::tune::harness_tunables();
    std::string err;
    (void)reg.set("context.default_window_tokens", 4096.0, TuneSource::Operator, "t", &err);
    (void)reg.set("context.default_reserve_tokens", 1024.0, TuneSource::Operator, "t", &err);
    (void)reg.set("context.high_water_fraction", 0.5, TuneSource::Operator, "t", &err);
    {
        cyber::ctxm::LimitRegistry live;
        const auto cfg = live.config();
        check(cfg.default_window_tokens == 4096 &&
                  cfg.default_reserve_tokens == 1024 &&
                  cfg.high_water_fraction == 0.5,
              "context knobs govern the next LimitRegistry construction");
        const auto row = live.limit("unknown-provider", "model");
        check(row.window_tokens == 4096 && row.reserve_tokens == 1024 &&
                  row.high_water_tokens == static_cast<uint64_t>((4096 - 1024) * 0.5),
              "a constructed registry resolves limits from the tuned config");
    }
    {
        cyber::ctxm::LimitsConfig explicit_cfg;
        explicit_cfg.default_window_tokens = 2048;
        explicit_cfg.default_reserve_tokens = 512;
        explicit_cfg.high_water_fraction = 0.25;
        cyber::ctxm::LimitRegistry live(explicit_cfg);
        const auto cfg = live.config();
        check(cfg.default_window_tokens == 2048 &&
                  cfg.default_reserve_tokens == 512 &&
                  cfg.high_water_fraction == 0.25,
              "an explicitly supplied LimitsConfig is never overridden by a knob");
    }
    reset_harness_tunables();
}

void test_tost_read_through() {
    reset_harness_tunables();
    cyber::metrology::AxisSamples ax;
    ax.axis_name = "latency_ns";
    ax.baseline = {100.0, 101.0, 99.0, 100.5, 100.2, 99.8};
    ax.candidate = {100.2, 100.8, 99.4, 100.3, 100.1, 99.7};
    ax.higher_is_better = false;
    ax.is_target_axis = true;
    /* mde deliberately left at the AxisSamples default. */

    const auto base = cyber::metrology::evaluate_tost_dial(
        {ax}, 1.0, 0.05, 42, 500, true, cyber::metrology::GoalKind::Correctness);
    cyber::metrology::AxisSamples explicit_default = ax;
    explicit_default.mde = 0.05;
    const auto explicit_default_decision = cyber::metrology::evaluate_tost_dial(
        {explicit_default}, 1.0, 0.05, 42, 500, true,
        cyber::metrology::GoalKind::Correctness);
    check(base.axes.size() == 1 &&
              base.axes[0].p_tost == explicit_default_decision.axes[0].p_tost,
          "the default tost margin is unchanged at factor 1");

    auto& reg = cyber::tune::harness_tunables();
    std::string err;
    (void)reg.set("tost.mde_factor", 2.0, TuneSource::Operator, "t", &err);
    const auto scaled = cyber::metrology::evaluate_tost_dial(
        {ax}, 1.0, 0.05, 42, 500, true, cyber::metrology::GoalKind::Correctness);
    cyber::metrology::AxisSamples explicit_mde = ax;
    explicit_mde.mde = 0.10; /* 0.05 * factor(2) */
    const auto explicit_decision = cyber::metrology::evaluate_tost_dial(
        {explicit_mde}, 1.0, 0.05, 42, 500, true,
        cyber::metrology::GoalKind::Correctness);
    check(scaled.axes[0].p_tost == explicit_decision.axes[0].p_tost &&
              scaled.axes[0].moved_beyond_mde == explicit_decision.axes[0].moved_beyond_mde,
          "tost.mde_factor scales an unset latency margin on the next evaluation");
    reset_harness_tunables();
}

void write_text_file(const std::filesystem::path& p, const std::string& text) {
    std::filesystem::create_directories(p.parent_path());
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
}

/* Reads the ef_search field the HNSW persistence format stores in its header
 * (after magic, version, dim, metric, M, Mmax0, ef_construction). */
bool read_hnsw_ef_search(const std::string& path, uint64_t& ef_search) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    uint32_t magic = 0, version = 0;
    uint64_t dim = 0, m = 0, mmax0 = 0, efc = 0, efs = 0;
    uint8_t  metric = 0;
    auto read = [&in](void* dst, std::size_t n) {
        return static_cast<bool>(in.read(static_cast<char*>(dst),
                                         static_cast<std::streamsize>(n)));
    };
    if (!read(&magic, sizeof(magic)) || !read(&version, sizeof(version)) ||
        !read(&dim, sizeof(dim)) || !read(&metric, sizeof(metric)) ||
        !read(&m, sizeof(m)) || !read(&mmax0, sizeof(mmax0)) ||
        !read(&efc, sizeof(efc)) || !read(&efs, sizeof(efs))) {
        return false;
    }
    ef_search = efs;
    return true;
}

void test_workspace_read_through() {
    namespace fs = std::filesystem;
    reset_harness_tunables();
    const fs::path root = fs::path("/tmp/opencode") /
                          ("tun_ws_" + std::to_string(static_cast<long long>(::getpid())));
    fs::remove_all(root);
    write_text_file(root / "CMakeLists.txt", "project(tun)\n");
    for (int i = 0; i < 6; ++i) {
        std::string src;
        for (int j = 0; j < 6; ++j) {
            src += "int module" + std::to_string(i) + "_function" + std::to_string(j) +
                   "() { return " + std::to_string(i * 6 + j) + "; }\n";
        }
        write_text_file(root / "src" / ("mod" + std::to_string(i) + ".cpp"), src);
    }
    const fs::path db = root / "ws.db";
    {
        cyber::workspace::WorkspaceIndexer idx(db);
        const cyber::workspace::IndexResult r = idx.index(root);
        check(!r.truncated && r.symbols > 0, "workspace fixture indexed");
        check(idx.build_semantic_index(), "workspace semantic build succeeded");
        uint64_t ef = 0;
        check(read_hnsw_ef_search(db.string() + ".semantic.hnsw", ef) && ef == 82,
              "workspace build keeps the ef_search default 82");
    }

    auto& reg = cyber::tune::harness_tunables();
    std::string err;
    (void)reg.set("hnsw.ef_search", 37.0, TuneSource::Operator, "t", &err);
    {
        cyber::workspace::WorkspaceIndexer idx(db);
        check(idx.build_semantic_index(), "workspace semantic rebuild succeeded");
        uint64_t ef = 0;
        check(read_hnsw_ef_search(db.string() + ".semantic.hnsw", ef) && ef == 37,
              "hnsw.ef_search governs the next workspace build path");
    }
    fs::remove_all(root);
    reset_harness_tunables();
}

uint32_t run_dag_attempts(const std::string& tag, uint32_t node_max_attempts) {
    const std::string db = "/tmp/opencode/tun_dag_" + tag + "_" +
                           std::to_string(static_cast<long long>(::getpid())) + ".db";
    auto cleanup = [&db] {
        std::remove(db.c_str());
        std::remove((db + "-wal").c_str());
        std::remove((db + "-shm").c_str());
    };
    cleanup();

    cyber::dag::DagSpec spec;
    spec.name = "tun-" + tag;
    spec.max_parallel = 1;
    cyber::dag::DagNode node;
    node.id = "a";
    node.kind = "fake";
    node.prompt = "do a";
    if (node_max_attempts != 0) node.max_attempts = node_max_attempts;
    spec.nodes = {node};

    std::atomic<int> runs{0};
    cyber::dag::Executor executor =
        [&runs](const cyber::dag::DagNode&, const std::vector<cyber::dag::NodeArtifact>&) {
            const int n = ++runs;
            cyber::dag::NodeResult res;
            res.ok = false;
            res.nodata = "boom-" + std::to_string(n);
            return res;
        };

    cyber::dag::SessionDag dag(spec, executor, db);
    std::string err;
    (void)dag.run(&err);
    cleanup();
    return static_cast<uint32_t>(runs.load());
}

void test_session_dag_read_through() {
    reset_harness_tunables();
    auto& reg = cyber::tune::harness_tunables();
    std::string err;

    check(run_dag_attempts("default", 0) == 3,
          "a default node still runs 3 attempts with the default knob");

    (void)reg.set("retry.max_attempts", 5.0, TuneSource::Operator, "t", &err);
    check(run_dag_attempts("five", 0) == 5,
          "retry.max_attempts governs a node left at the default ceiling");
    check(run_dag_attempts("explicit", 2) == 2,
          "an explicit node max_attempts is never overridden by the knob");

    (void)reg.set("retry.max_attempts", 2.0, TuneSource::Operator, "t", &err);
    check(run_dag_attempts("two", 0) == 2,
          "a knob change is picked up by the next DAG run");
    reset_harness_tunables();
}

void test_honesty_floor_enforcement() {
    TunableRegistry reg;
    cyber::tune::declare_harness_tunables(reg);
    std::string err;

    check(reg.get("mutation.min_kill_rate")->value == 0.85,
          "mutation.min_kill_rate starts at its honesty floor 0.85");
    check(!reg.set("mutation.min_kill_rate", 0.50, TuneSource::Operator, "buy speed", &err),
          "direct set below the honesty floor is refused");
    check(contains(err, "RED:honesty-floor-breach"),
          "direct-set refusal carries RED:honesty-floor-breach");
    check(reg.get("mutation.min_kill_rate")->value == 0.85,
          "direct-set refusal retains the previous value");
    check(reg.get("mutation.min_kill_rate")->revision == 0,
          "direct-set refusal does not bump the revision");

    check(!reg.propose_from_measurement("mutation.min_kill_rate", 0.50, 0.95,
                                        "measured lower", &err),
          "a high-confidence proposal below the honesty floor is refused");
    check(contains(err, "RED:honesty-floor-breach"),
          "proposal refusal carries RED:honesty-floor-breach");
    check(reg.get("mutation.min_kill_rate")->value == 0.85,
          "proposal refusal retains the previous value");

    const std::string path = scratch("floor") + ".tsv";
    write_text_file(path,
                    "cyber-tunables\t1\n"
                    "mutation.min_kill_rate\t0.50\toperator\t99\n");
    check(!reg.load(path, &err), "loading a TSV that lowers the floor is refused");
    check(contains(err, "RED:honesty-floor-breach"),
          "load refusal carries RED:honesty-floor-breach");
    check(reg.get("mutation.min_kill_rate")->value == 0.85,
          "load refusal retains the previous value");
    std::remove(path.c_str());

    check(reg.set("mutation.min_kill_rate", 0.90, TuneSource::Operator, "tighten", &err),
          "raising the floor is allowed");
    check(!reg.set("mutation.min_kill_rate", 0.84, TuneSource::Operator, "lower", &err),
          "a later lower set is still refused");
    check(reg.get("mutation.min_kill_rate")->value == 0.90,
          "the raised value is retained after the refused lower set");
    check(reg.propose_from_measurement("mutation.min_kill_rate", 1e9, 0.95, "huge", &err),
          "an over-large proposal above the floor is accepted");
    check(reg.get("mutation.min_kill_rate")->value == 1.0,
          "an over-large proposal is clamped to max");
}

void test_measurement_gate_and_clamp() {
    TunableRegistry reg;
    cyber::tune::declare_harness_tunables(reg);
    std::string err;

    check(!reg.propose_from_measurement("hnsw.ef_search", 128.0, 0.89, "just below", &err),
          "a 0.89-confidence proposal is refused (threshold is strictly > 0.90)");
    check(contains(err, "low-confidence"), "the 0.89 refusal is typed low-confidence");
    check(reg.get("hnsw.ef_search")->value == 82.0,
          "the refused 0.89 proposal leaves the value untouched");

    check(reg.propose_from_measurement("hnsw.ef_search", 128.0, 0.95, "above", &err),
          "a 0.95-confidence proposal is accepted");
    check(reg.get("hnsw.ef_search")->value == 128.0, "the 0.95 proposal is applied");

    check(reg.propose_from_measurement("hnsw.ef_search", 1e9, 0.99, "huge", &err),
          "an over-large proposal is accepted");
    check(reg.get("hnsw.ef_search")->value == 4096.0,
          "a proposal is clamped to the declared max");
    check(reg.propose_from_measurement("hnsw.ef_search", 0.5, 0.99, "tiny", &err),
          "an under-small proposal is accepted");
    check(reg.get("hnsw.ef_search")->value == 1.0,
          "a proposal is clamped up to the declared min");
}

void test_declaration_authority() {
    TunableRegistry reg;
    cyber::tune::declare_harness_tunables(reg);
    std::string err;

    check(!reg.set("not.declared", 1.0, TuneSource::Operator, "x", &err),
          "setting an undeclared knob is refused");
    check(err == "NODATA:tunable-undeclared:not.declared",
          "the undeclared-set refusal is typed NODATA:tunable-undeclared:<name>");
    check(!reg.get("not.declared").has_value(), "the undeclared knob is not created");

    check(!reg.propose_from_measurement("not.declared", 1.0, 0.95, "x", &err),
          "proposing an undeclared knob is refused");
    check(contains(err, "NODATA:tunable-undeclared:not.declared"),
          "the undeclared-proposal refusal is typed");

    check(!reg.declare(make("test.inverted", 1.0, 10.0, 5.0), &err),
          "a min > max declaration is rejected");
    check(contains(err, "bounds"), "the min > max rejection is typed bounds");
    check(!reg.get("test.inverted").has_value(), "the rejected declaration is not stored");

    Tunable bad_floor = make("test.badfloor", 5.0, 0.0, 10.0);
    bad_floor.floor_value = 11.0;
    check(!reg.declare(bad_floor, &err), "a floor above max is rejected");
    check(contains(err, "floor"), "the bad-floor rejection is typed floor");

    const std::string path = scratch("undeclared") + ".tsv";
    write_text_file(path, "cyber-tunables\t1\nnot.declared\t1\toperator\t0\n");
    check(!reg.load(path, &err), "loading a TSV naming an undeclared knob is refused");
    check(contains(err, "NODATA:tunable-undeclared:not.declared"),
          "the undeclared-load refusal is typed");
    std::remove(path.c_str());
}

void test_model_tuner_declaration_validation() {
    {
        TunableRegistry reg;
        check(reg.declare(make("model_tuner.concurrency.min", 10.0, 0.0, 100.0)), "declare min");
        check(reg.declare(make("model_tuner.concurrency.max", 5.0, 0.0, 100.0)), "declare max");
        cyber::tune::ModelTuner tuner;
        std::string err;
        check(tuner.apply_tunable_bounds(reg, &err) == 0,
              "an inverted min > max model_tuner declaration applies nothing");
        check(contains(err, "NODATA:model-tuner-bounds-invalid"),
              "the inverted declaration is reported as bounds-invalid");
    }
    {
        TunableRegistry reg;
        check(reg.declare(make("model_tuner.batch_size.min", 1.0, 0.0, 100.0)),
              "declare min without max");
        cyber::tune::ModelTuner tuner;
        std::string err;
        check(tuner.apply_tunable_bounds(reg, &err) == 0,
              "a half-declared model_tuner bound applies nothing");
        check(contains(err, "NODATA:model-tuner-bounds-incomplete"),
              "the half declaration is reported as bounds-incomplete");
    }
}

void test_model_tuner_registration() {
    TunableRegistry reg;
    cyber::tune::declare_harness_tunables(reg);

    bool present = true;
    for (const char* knob : {"concurrency", "batch_size", "max_tokens"}) {
        for (const char* suffix : {"min", "max", "floor"}) {
            present = present &&
                      reg.get(std::string("model_tuner.") + knob + "." + suffix).has_value();
        }
    }
    check(present, "model_tuner.<knob>.{min,max,floor} are all declared");

    cyber::tune::ModelTuner tuner;
    std::string err;
    check(tuner.apply_tunable_bounds(reg, &err) == 3,
          "apply_tunable_bounds() applies all three model_tuner knobs");
    check(err.empty(), "apply_tunable_bounds() reports no NODATA");
    const auto kb = tuner.knob_bounds("concurrency");
    check(kb.declared && kb.min == 1.0 && kb.max == 32.0 && kb.floor == 1.0,
          "the declared concurrency bounds are read back by the tuner");
}

void test_load_determinism() {
    const std::string path = scratch("determinism") + ".tsv";
    write_text_file(path,
                    "cyber-tunables\t1\n"
                    "conductor.max_parallel\t4\toperator\t0\n"
                    "mutation.min_kill_rate\t0.9\tcode-default\t0\n"
                    "hnsw.ef_search\t100\tmeasured\t0\n");

    TunableRegistry reg;
    cyber::tune::declare_harness_tunables(reg);
    std::string err;
    check(reg.load(path, &err), "first load of the determinism TSV succeeds");
    const auto first = reg.all();
    check(reg.load(path, &err), "loading the same TSV a second time succeeds");
    const auto second = reg.all();

    bool identical = first.size() == second.size();
    for (size_t i = 0; identical && i < first.size(); ++i) {
        identical = first[i].name == second[i].name && first[i].value == second[i].value &&
                    first[i].source == second[i].source &&
                    first[i].revision == second[i].revision &&
                    first[i].sha256 == second[i].sha256;
    }
    check(identical, "loading the same TSV twice yields identical registry state");

    bool sorted = true;
    for (size_t i = 1; i < second.size(); ++i)
        if (second[i - 1].name >= second[i].name) sorted = false;
    check(sorted, "the iteration order is stable and name-sorted");
    std::remove(path.c_str());
}

/* ---- environment-knob registration guard ---- */

struct EnvironmentAllowlistEntry {
    const char* name;
    const char* reason;
};

/* Every entry here is a deliberate exception, never a silent skip: a name is
 * either a process/third-party variable, an ELF attribute macro, a dynamic
 * environment prefix, or a file-format magic.  A harness knob is registered in
 * the tunables registry instead (as env.<NAME>). */
const EnvironmentAllowlistEntry kEnvironmentAllowlist[] = {
    {"HOME", "process environment; not a harness knob"},
    {"PATH", "process environment; not a harness knob"},
    {"TMPDIR", "process environment; not a harness knob"},
    {"XDG_DATA_HOME", "process environment; not a harness knob"},
    {"CARGO_HOME", "third-party cargo toolchain location"},
    {"CXX", "build toolchain selection"},
    {"CMBEI_DECLARED_MODEL_IDS", "external provider model-discovery variable"},
    {"SUBQ_API_KEY", "provider credential; a secret is never a tunable"},
    {"OPENCODE_GO_API_KEY", "provider credential; a secret is never a tunable"},
    {"CYBER_API", "ELF visibility attribute name, not an environment knob"},
    {"CYBER_EXPORT", "ELF visibility attribute name, not an environment knob"},
    {"CYBER_HIDDEN", "ELF visibility attribute name, not an environment knob"},
    {"CYBER_LSP_ARGS_", "dynamic prefix: CYBER_LSP_ARGS_<server> is resolved per LSP"},
    {"CYBER_LSP_SERVER_", "dynamic prefix: CYBER_LSP_SERVER_<server> is resolved per LSP"},
    {"CYBER_SKILL_REGISTRY_V1", "skill-registry file magic, not an environment knob"},
};

bool name_start(const std::string& s, const char* prefix) {
    return s.rfind(prefix, 0) == 0;
}

bool name_char(char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') || c == '_';
}

/* A line is an environment-read line when it mentions getenv or one of the
 * typed environment helpers used across the harness. */
bool env_read_line(const std::string& line) {
    static const char* const kMarkers[] = {
        "getenv", "env_u64", "env_u32", "env_i64", "env_size", "env_limit",
        "env_flag", "env_truthy", "env_text", "env_value", "lsp_env_u64",
        "read_env_size", "row_cap_from_env", "as_size",
    };
    for (const char* marker : kMarkers)
        if (line.find(marker) != std::string::npos) return true;
    return false;
}

void collect_env_names(const std::string& line, const std::string& where,
                       std::map<std::string, std::string>& hits) {
    /* getenv("NAME") and std::getenv("NAME"). */
    size_t pos = 0;
    while ((pos = line.find("getenv(\"", pos)) != std::string::npos) {
        const size_t start = pos + 8; /* strlen("getenv(\"") */
        size_t       end   = start;
        while (end < line.size() && name_char(line[end])) ++end;
        if (end > start && end < line.size() && line[end] == '"')
            hits.emplace(line.substr(start, end - start), where);
        pos = end;
    }

    if (!env_read_line(line)) return;

    /* Every CYBER_/CYBERD_ string literal on an environment-read line.  This
     * catches helper calls such as env_u64("CYBER_WS_CACHE_MIB", 64) and the
     * dynamic getenv(("CYBER_LSP_ARGS_" + server).c_str()) prefix form. */
    pos = 0;
    while ((pos = line.find('"', pos)) != std::string::npos) {
        const size_t start = pos + 1;
        size_t       end   = start;
        while (end < line.size() && name_char(line[end])) ++end;
        if (end > start && end < line.size() && line[end] == '"') {
            const std::string name = line.substr(start, end - start);
            if (name_start(name, "CYBER_") || name_start(name, "CYBERD_"))
                hits.emplace(name, where);
        }
        pos = end + 1;
    }
}

std::vector<std::string> source_files(std::string& root_out) {
    namespace fs = std::filesystem;
    for (const char* root : {".", "..", "../.."}) {
        const fs::path base(root);
        if (!fs::is_directory(base / "src") || !fs::is_directory(base / "include"))
            continue;
        root_out = base.string();
        std::vector<std::string> files;
        for (const char* dir : {"src", "include"}) {
            for (auto it = fs::recursive_directory_iterator(base / dir);
                 it != fs::recursive_directory_iterator(); ++it) {
                if (!it->is_regular_file()) continue;
                const std::string ext = it->path().extension().string();
                if (ext == ".cpp" || ext == ".hpp" || ext == ".h" || ext == ".inc" ||
                    ext == ".cc")
                    files.push_back(it->path().string());
            }
        }
        std::sort(files.begin(), files.end());
        return files;
    }
    return {};
}

std::string registry_field(const std::string& description, const std::string& key) {
    const std::string needle = key + "=";
    const size_t      begin  = description.find(needle);
    if (begin == std::string::npos) return {};
    const size_t value_begin = begin + needle.size();
    const size_t end         = description.find(';', value_begin);
    return description.substr(value_begin, end == std::string::npos
                                              ? std::string::npos
                                              : end - value_begin);
}

bool numeric_unit(const std::string& unit) {
    static const char* const kNumeric[] = {
        "bool", "u64", "ms", "mib", "bytes", "tokens", "seconds", "count",
    };
    for (const char* numeric : kNumeric)
        if (unit == numeric) return true;
    return false;
}

bool parse_number(const std::string& text, double& out) {
    if (text.empty()) return false;
    char* end = nullptr;
    out       = std::strtod(text.c_str(), &end);
    return end != nullptr && *end == '\0';
}

/* ---- generated markdown documentation ---- */

std::string number_text(double v) {
    char       buf[64];
    const auto res = std::to_chars(buf, buf + sizeof(buf), v);
    if (res.ec != std::errc{}) return "0";
    return std::string(buf, res.ptr);
}

std::string trim_text(std::string s) {
    const size_t first = s.find_first_not_of(" \t");
    if (first == std::string::npos) return {};
    const size_t last = s.find_last_not_of(" \t");
    return s.substr(first, last - first + 1);
}

/* A markdown table cell: escape the column separator and flatten newlines. */
std::string md_cell(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (const char c : s) {
        if (c == '|') {
            out += "\\|";
        } else if (c == '\n' || c == '\r') {
            out += ' ';
        } else {
            out.push_back(c);
        }
    }
    return out;
}

/* The human half of an env.* description, after the machine-readable
 * `default=...; accepted=...; test-only=...;` prefix. */
std::string env_human_description(const std::string& description) {
    const std::string key = "test-only=";
    const size_t      at  = description.find(key);
    if (at == std::string::npos) return trim_text(description);
    const size_t semi = description.find(';', at);
    if (semi == std::string::npos) return {};
    return trim_text(description.substr(semi + 1));
}

std::string accepted_text(const Tunable& t) {
    if (name_start(t.name, "env.")) return registry_field(t.description, "accepted");
    std::string out = "[" + number_text(t.min_value) + ", " + number_text(t.max_value) + "]";
    if (t.floor_value) out += " (honesty floor " + number_text(*t.floor_value) + ")";
    return out;
}

std::string default_text(const Tunable& t) {
    if (name_start(t.name, "env.")) return registry_field(t.description, "default");
    return number_text(t.default_value);
}

std::string test_only_text(const Tunable& t) {
    if (name_start(t.name, "env.")) return registry_field(t.description, "test-only");
    return "no";
}

std::string row_description(const Tunable& t) {
    if (name_start(t.name, "env.")) return env_human_description(t.description);
    return t.description;
}

/* Renders the whole registry as markdown, grouped by subsystem.  Deterministic:
 * groups sort by name and entries keep the registry's name order, so the same
 * registry always renders byte-identical text.  This is the single generator
 * behind both `--list --md` and the docs/TUNABLES.md sync test. */
std::string render_markdown() {
    TunableRegistry reg;
    cyber::tune::declare_harness_tunables(reg);
    const auto all = reg.all();

    size_t env_entries = 0, unset = 0, code_default = 0, explicit_default = 0;
    std::map<std::string, std::vector<Tunable>> groups;
    for (const auto& t : all) {
        groups[t.group].push_back(t);
        if (!name_start(t.name, "env.")) continue;
        ++env_entries;
        const std::string d = registry_field(t.description, "default");
        if (d == "unset") {
            ++unset;
        } else if (d == "code-default") {
            ++code_default;
        } else {
            ++explicit_default;
        }
    }

    std::string out;
    out += "# Tunables\n\n";
    out += "<!-- GENERATED FILE - do not edit by hand. This page is rendered from the\n";
    out += "     tunables registry declared in src/control/tunables.cpp\n";
    out += "     (cyber::tune::declare_harness_tunables). Any hand edit will be rejected\n";
    out += "     by the docs/TUNABLES.md sync check in tests/test_tunables.cpp. -->\n\n";
    out += "Regenerate with:\n\n";
    out += "```sh\n";
    out += "test_tunables --list --md > docs/TUNABLES.md\n";
    out += "```\n\n";
    out += "**" + std::to_string(all.size()) + " knobs** across " +
           std::to_string(groups.size()) + " subsystems: " +
           std::to_string(env_entries) + " environment knobs (" +
           std::to_string(unset) + " `unset`, " +
           std::to_string(code_default) + " `code-default`, " +
           std::to_string(explicit_default) + " with an explicit default) and " +
           std::to_string(all.size() - env_entries) + " policy tunables.\n\n";
    out += "`unset` means the consumer has no compiled fallback and treats an absent\n";
    out += "variable as \"not configured\"; `code-default` means the consumer's compiled\n";
    out += "constant applies when the variable is absent. `Test-only` knobs are cut-wires\n";
    out += "and probes, not production tuning dials.\n\n";

    for (const auto& [group, entries] : groups) {
        out += "## " + group + "\n\n";
        out += "| Name | Type | Default | Accepted | Test-only | Description |\n";
        out += "|---|---|---|---|---|---|\n";
        for (const auto& t : entries) {
            out += "| `" + md_cell(t.name) + "` | " + md_cell(t.unit) + " | " +
                   md_cell(default_text(t)) + " | " + md_cell(accepted_text(t)) + " | " +
                   md_cell(test_only_text(t)) + " | " + md_cell(row_description(t)) + " |\n";
        }
        out += "\n";
    }
    return out;
}

void test_environment_knobs_registered() {
    std::string root;
    const std::vector<std::string> files = source_files(root);
    check(!files.empty(), "the source tree is reachable for the environment scan");

    std::map<std::string, std::string> hits; /* name -> first file:line */
    for (const std::string& file : files) {
        std::ifstream in(file);
        std::string   line;
        size_t        lineno = 0;
        while (std::getline(in, line)) {
            ++lineno;
            collect_env_names(line, file + ":" + std::to_string(lineno), hits);
        }
    }

    TunableRegistry reg;
    cyber::tune::declare_harness_tunables(reg);

    std::set<std::string> allowlisted;
    for (const auto& entry : kEnvironmentAllowlist) allowlisted.insert(entry.name);

    size_t registered = 0;
    size_t allowed    = 0;
    size_t unregistered = 0;
    for (const auto& [name, where] : hits) {
        if (reg.get("env." + name).has_value()) {
            ++registered;
        } else if (allowlisted.count(name) != 0) {
            ++allowed;
        } else {
            ++unregistered;
            std::printf("FAIL unregistered environment knob %s at %s\n",
                        name.c_str(), where.c_str());
        }
    }
    std::printf("env scan: %zu distinct names, %zu registered, %zu allowlisted, "
                "%zu unregistered\n",
                hits.size(), registered, allowed, unregistered);
    check(unregistered == 0,
          "every environment literal is registered in tunables or allowlisted");
    check(registered + allowed == hits.size(),
          "the environment scan classifies every name exactly once");

    /* The allowlist is an exception list, not a second registry: every entry
     * needs a reason, a unique name, and must not also be registered. */
    std::set<std::string> seen;
    bool allowlist_ok = true;
    for (const auto& entry : kEnvironmentAllowlist) {
        allowlist_ok = allowlist_ok && entry.reason != nullptr && entry.reason[0] != '\0';
        allowlist_ok = allowlist_ok && seen.insert(entry.name).second;
        allowlist_ok = allowlist_ok && !reg.get(std::string("env.") + entry.name).has_value();
    }
    check(allowlist_ok, "every allowlist entry is unique, reasoned and not registered");
    check(!allowlisted.empty(), "the allowlist is explicit");
}

void test_environment_metadata() {
    TunableRegistry reg;
    cyber::tune::declare_harness_tunables(reg);

    size_t env_entries  = 0;
    size_t bad          = 0;
    size_t bad_defaults = 0;
    for (const auto& t : reg.all()) {
        if (!std::isfinite(t.default_value) || t.default_value < t.min_value ||
            t.default_value > t.max_value || !std::isfinite(t.value) ||
            t.value < t.min_value || t.value > t.max_value)
            ++bad_defaults;
        if (!name_start(t.name, "env.")) continue;
        ++env_entries;
        const std::string default_text  = registry_field(t.description, "default");
        const std::string accepted_text = registry_field(t.description, "accepted");
        const std::string test_only     = registry_field(t.description, "test-only");
        if (t.group.empty() || t.unit.empty() || default_text.empty() ||
            accepted_text.empty() ||
            (test_only != "yes" && test_only != "no"))
            ++bad;

        if (numeric_unit(t.unit)) {
            if (default_text == "code-default") {
                if (t.default_value != 0.0) ++bad;
            } else {
                double parsed = 0.0;
                if (!parse_number(default_text, parsed) || !std::isfinite(parsed) ||
                    parsed != t.default_value || parsed < t.min_value ||
                    parsed > t.max_value)
                    ++bad;
            }
        } else if (default_text.empty()) {
            ++bad;
        }
    }
    std::printf("env registry: %zu entries, %zu metadata failures\n", env_entries, bad);
    check(env_entries >= 150, "the environment section registers the full knob inventory");
    check(bad == 0, "every env.* entry has a parsed default, bounds and typed metadata");
    check(bad_defaults == 0, "every registered default is finite and inside its bounds");
}

std::string self_executable() {
    char    buf[4096];
    const ssize_t n = ::readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n <= 0) return {};
    buf[n] = '\0';
    return buf;
}

void test_list_cli_matches_registry() {
    const std::string exe = self_executable();
    check(!exe.empty(), "the test can locate its own executable for --list");
    if (exe.empty()) return;

    const std::string command = "\"" + exe + "\" --list";
    FILE*             pipe    = ::popen(command.c_str(), "r");
    if (pipe == nullptr) {
        check(false, "test_tunables --list is runnable");
        return;
    }
    std::string output;
    char        buf[4096];
    size_t      n = 0;
    while ((n = std::fread(buf, 1, sizeof(buf), pipe)) > 0) output.append(buf, n);
    const int rc = ::pclose(pipe);
    check(rc == 0, "test_tunables --list exits 0");

    std::map<std::string, double> listed;
    std::istringstream           in(output);
    std::string                  line;
    while (std::getline(in, line)) {
        if (line.empty()) continue;
        const size_t tab = line.find('\t');
        if (tab == std::string::npos) continue;
        listed[line.substr(0, tab)] = std::strtod(line.c_str() + tab + 1, nullptr);
    }

    TunableRegistry reg;
    cyber::tune::declare_harness_tunables(reg);
    const auto all = reg.all();
    bool       same = listed.size() == all.size();
    for (const auto& t : all) {
        const auto it = listed.find(t.name);
        if (it == listed.end() || it->second != t.value) same = false;
    }
    check(same, "--list output matches the registry exactly");
}

/* The doc is generated from the registry, never hand-maintained: adding or
 * editing a knob without regenerating docs/TUNABLES.md fails here. */
void test_markdown_doc_in_sync() {
    std::string root;
    (void)source_files(root);
    const std::string path =
        (root.empty() ? std::string(".") : root) + "/docs/TUNABLES.md";

    std::ifstream in(path, std::ios::binary);
    if (!in) {
        check(false, "docs/TUNABLES.md exists (regenerate: test_tunables --list --md > docs/TUNABLES.md)");
        return;
    }
    const std::string on_disk((std::istreambuf_iterator<char>(in)),
                              std::istreambuf_iterator<char>());
    const std::string generated = render_markdown();

    if (on_disk != generated) {
        /* Point at the first mismatching line so the drift is actionable. */
        std::istringstream want(generated), have(on_disk);
        std::string        w, h;
        size_t             lineno = 1;
        while (std::getline(want, w) && std::getline(have, h) && w == h) ++lineno;
        std::printf("FAIL docs/TUNABLES.md is stale at line %zu\n"
                    "     regenerate with: test_tunables --list --md > docs/TUNABLES.md\n",
                    lineno);
    }
    check(on_disk == generated,
          "docs/TUNABLES.md is byte-identical to the registry render "
          "(regenerate: test_tunables --list --md > docs/TUNABLES.md)");
}

} // namespace

int main(int argc, char** argv) {
    if (argc >= 2 && std::string(argv[1]) == "--list") {
        if (argc == 3 && std::string(argv[2]) == "--md") {
            const std::string doc = render_markdown();
            std::fwrite(doc.data(), 1, doc.size(), stdout);
            return 0;
        }
        if (argc != 2) {
            std::fprintf(stderr, "usage: %s --list [--md]\n", argv[0]);
            return 2;
        }
        const auto& reg = cyber::tune::harness_tunables();
        for (const auto& t : reg.all())
            std::printf("%s\t%.17g\t%s\t%s\n", t.name.c_str(), t.value,
                        t.unit.c_str(), t.group.c_str());
        return 0;
    }
    std::printf("== declare/get/all ==\n");
    test_declare_get_all();
    std::printf("== declare rejections ==\n");
    test_declare_rejections();
    std::printf("== set bounds ==\n");
    test_set_bounds();
    std::printf("== frontier dials ==\n");
    test_frontier_dials();
    std::printf("== ledger ==\n");
    test_ledger();
    std::printf("== policy bounds ==\n");
    test_policy_bounds();
    std::printf("== save/load ==\n");
    test_save_load_roundtrip();
    std::printf("== reload_if_changed ==\n");
    test_reload_if_changed();
    std::printf("== measurement proposal ==\n");
    test_measurement_proposal();
    std::printf("== honesty floor enforcement ==\n");
    test_honesty_floor_enforcement();
    std::printf("== measurement gate and clamp ==\n");
    test_measurement_gate_and_clamp();
    std::printf("== declaration authority ==\n");
    test_declaration_authority();
    std::printf("== model tuner registration ==\n");
    test_model_tuner_registration();
    std::printf("== model tuner declaration validation ==\n");
    test_model_tuner_declaration_validation();
    std::printf("== load determinism ==\n");
    test_load_determinism();
    std::printf("== determinism ==\n");
    test_determinism();
    std::printf("== thread safety ==\n");
    test_thread_safety();
    std::printf("== harness registry ==\n");
    test_harness_registry_singleton();
    std::printf("== context read-through ==\n");
    test_context_read_through();
    std::printf("== tost read-through ==\n");
    test_tost_read_through();
    std::printf("== workspace read-through ==\n");
    test_workspace_read_through();
    std::printf("== session dag read-through ==\n");
    test_session_dag_read_through();
    std::printf("== environment knobs registered ==\n");
    test_environment_knobs_registered();
    std::printf("== environment metadata ==\n");
    test_environment_metadata();
    std::printf("== --list matches registry ==\n");
    test_list_cli_matches_registry();
    std::printf("== markdown doc in sync ==\n");
    test_markdown_doc_in_sync();

    std::printf("\n%s\n", failures == 0 ? "ALL TUNABLES CHECKS PASSED" : "TUNABLES CHECKS FAILED");
    return failures == 0 ? 0 : 1;
}
