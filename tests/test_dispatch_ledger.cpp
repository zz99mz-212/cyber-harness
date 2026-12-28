#include "cyber/dispatch_ledger.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <unistd.h>

#include <cmath>
#include <filesystem>
#include <iostream>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using namespace cyber::control;

namespace {

int g_tests_passed = 0;
int g_tests_failed = 0;

#define CHECK(cond, msg)                                                              \
    do {                                                                              \
        if (!(cond)) {                                                                \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << (msg)    \
                      << "\n";                                                        \
            ++g_tests_failed;                                                         \
            return false;                                                             \
        }                                                                             \
    } while (0)

fs::path scratch_dir() {
    static int counter = 0;
    std::error_code ec;
    fs::path base = "/tmp/opencode";
    if (!fs::is_directory(base, ec)) base = fs::temp_directory_path();
    const fs::path dir = base / ("cyber_dispatch_test_" + std::to_string(::getpid()) + "_" +
                                std::to_string(++counter));
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);
    return dir;
}

bool nearly(double a, double b) { return std::abs(a - b) < 1e-12; }

DispatchRecord mk(const std::string& provider, const std::string& model,
                  const std::string& task, const std::string& goal, uint64_t prompt,
                  uint64_t completion, uint64_t reasoning, double cost, uint64_t elapsed,
                  int exit_code, uint64_t cached = 0) {
    DispatchRecord r;
    r.provider          = provider;
    r.model             = model;
    r.task_class        = task;
    r.goal_id           = goal;
    r.prompt_tokens     = prompt;
    r.cached_tokens     = cached;
    r.completion_tokens = completion;
    r.reasoning_tokens  = reasoning;
    r.cost_estimate     = cost;
    r.elapsed_ms        = elapsed;
    r.exit_code         = exit_code;
    return r;
}

std::vector<std::string> ids(const std::vector<DispatchRecord>& rows) {
    std::vector<std::string> out;
    for (const auto& r : rows) out.push_back(r.id);
    return out;
}

/* ------------------------------------------------------------------------- */

bool test_record_dedupe_and_aggregates() {
    const fs::path  dir = scratch_dir();
    DispatchLedger  ledger;
    std::string     err;
    CHECK(ledger.open((dir / "ledger.db").string(), err), "ledger opens");
    CHECK(ledger.is_open() && !ledger.is_readonly(), "writable by default");

    const DispatchRecord r1 =
        mk("subq", "savant-1.4", "codegen", "goal:a", 100, 40, 10, 0.012, 120, 0);
    const std::string id1 = ledger.record(r1, err);
    CHECK(!id1.empty(), "record returns an id");
    CHECK(id1.rfind("dsp_", 0) == 0, "auto id is prefixed");
    CHECK(ledger.record(r1, err) == id1, "identical dispatch dedupes by computed sha");
    CHECK(ledger.size() == 1, "dedupe wrote nothing");

    DispatchRecord r2 =
        mk("lmstudio", "qwen", "review", "goal:b", 50, 20, 0, 0.0, 80, 1);
    r2.sha256          = std::string(64, 'b');
    const std::string id2 = ledger.record(r2, err);
    CHECK(!id2.empty(), "second record");
    const std::string id3 =
        ledger.record(mk("subq", "savant-1.4", "codegen", "goal:c", 200, 80, 5, 0.05, 300, 0),
                      err);
    CHECK(!id3.empty(), "third record");
    CHECK(ledger.size() == 3, "three rows");

    /* Explicit sha dedupes even when the payload differs. */
    DispatchRecord r2dup =
        mk("other", "other", "review", "goal:b", 1, 1, 1, 9.0, 1, 0);
    r2dup.sha256 = r2.sha256;
    CHECK(ledger.record(r2dup, err) == id2, "explicit sha dedupes");
    CHECK(ledger.size() == 3, "still three rows");

    const auto cost = ledger.cost_per_provider();
    CHECK(cost.size() == 2, "two providers");
    CHECK(nearly(cost.at("subq"), 0.062), "subq cost sums");
    CHECK(nearly(cost.at("lmstudio"), 0.0), "zero cost is kept, not dropped");

    const auto tokens = ledger.tokens_per_task_class();
    CHECK(tokens.size() == 2, "two task classes");
    CHECK(tokens.at("codegen") == 435, "codegen tokens sum prompt+completion+reasoning");
    CHECK(tokens.at("review") == 70, "review tokens sum");

    const auto recent = ledger.recent(2);
    CHECK(recent.size() == 2, "recent is limited");
    CHECK(recent[0].id == id3 && recent[1].id == id2, "recent is newest first");
    CHECK(recent[0].prompt_tokens == 200 && recent[0].completion_tokens == 80 &&
              recent[0].reasoning_tokens == 5,
          "token fields round-trip");
    CHECK(recent[0].provider == "subq" && recent[0].model == "savant-1.4",
          "provider/model round-trip");
    CHECK(recent[0].task_class == "codegen" && recent[0].goal_id == "goal:c",
          "task/goal round-trip");
    CHECK(nearly(recent[0].cost_estimate, 0.05) && recent[0].elapsed_ms == 300 &&
              recent[0].exit_code == 0,
          "cost/elapsed/exit round-trip");
    CHECK(recent[0].sha256.size() == 64, "sha stored");

    CHECK(ledger.recent(10).size() == 3 && ledger.recent(0).empty(), "recent bounds");
    ledger.close();
    CHECK(!ledger.is_open(), "close releases the handle");
    return true;
}

bool test_readonly_mode() {
    const fs::path dir = scratch_dir();
    const fs::path db  = dir / "ro.db";
    {
        DispatchLedger seed;
        std::string    err;
        CHECK(seed.open(db.string(), err), "seed opens");
        CHECK(!seed.record(mk("p", "m", "t", "g", 10, 5, 0, 0.25, 7, 0), err).empty(),
              "seed row");
        seed.close();
    }

    DispatchLedger ro;
    std::string    err;
    CHECK(ro.open_readonly(db.string(), err), "read-only open succeeds");
    CHECK(ro.is_readonly(), "mode is read-only");
    CHECK(ro.size() == 1, "rows are readable");
    CHECK(nearly(ro.cost_per_provider().at("p"), 0.25), "aggregation works read-only");
    CHECK(ro.recent(1).size() == 1, "recent works read-only");

    err.clear();
    CHECK(ro.record(mk("x", "y", "z", "w", 1, 1, 1, 1.0, 1, 0), err).empty(),
          "record is refused");
    CHECK(err.find("read-only") != std::string::npos, "refusal is typed");
    CHECK(ro.size() == 1, "refused write changed nothing");
    ro.close();

    DispatchLedger missing;
    err.clear();
    CHECK(!missing.open_readonly((dir / "absent.db").string(), err), "missing file fails");
    CHECK(!err.empty(), "failure is reported");
    return true;
}

bool test_persistence() {
    const fs::path dir  = scratch_dir();
    const fs::path db_a = dir / "a.db";
    const fs::path db_b = dir / "b.db";
    const fs::path snap = dir / "snapshot.db";

    DispatchLedger a;
    std::string    err;
    CHECK(a.open(db_a.string(), err), "A opens");
    CHECK(!a.record(mk("subq", "savant", "codegen", "g1", 10, 5, 2, 0.01, 30, 0), err).empty(),
          "row 1");
    CHECK(!a.record(mk("subq", "snap", "chat", "g2", 20, 8, 0, 0.02, 40, 0), err).empty(),
          "row 2");
    CHECK(!a.record(mk("local", "qwen", "codegen", "g3", 30, 9, 1, 0.0, 50, 1), err).empty(),
          "row 3");

    CHECK(a.save(snap.string(), err), ("snapshot saves: " + err).c_str());
    CHECK(a.save(snap.string(), err), ("second save is idempotent: " + err).c_str());

    DispatchLedger b;
    CHECK(b.open(db_b.string(), err), "B opens");
    CHECK(b.load(snap.string(), err), "B loads the snapshot");
    CHECK(b.size() == a.size(), "snapshot row count matches");
    CHECK(ids(b.recent(10)) == ids(a.recent(10)), "snapshot preserves order and ids");
    CHECK(b.cost_per_provider() == a.cost_per_provider(), "snapshot preserves cost view");
    CHECK(b.tokens_per_task_class() == a.tokens_per_task_class(),
          "snapshot preserves token view");

    /* Reopening the original keeps the rows; re-loading is a no-op. */
    a.close();
    CHECK(a.open(db_a.string(), err), "A reopens");
    CHECK(a.size() == 3, "rows survive reopen");
    CHECK(a.load(snap.string(), err), "re-load is accepted");
    CHECK(a.size() == 3, "re-load adds no duplicates");

    /* A load from a database without the schema is a typed failure. */
    const fs::path bogus = dir / "bogus.db";
    {
        sqlite3*    raw = nullptr;
        const auto& api = cyber::sqlite::Api::get();
        CHECK(api.open_v2(bogus.c_str(), &raw,
                          SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) == SQLITE_OK,
              "raw sqlite opens");
        CHECK(api.exec(raw, "CREATE TABLE unrelated(x INTEGER);", nullptr, nullptr,
                       nullptr) == SQLITE_OK,
              "schema-less table created");
        api.close_v2(raw);
    }
    err.clear();
    CHECK(!b.load(bogus.string(), err), "schema-less source fails");
    CHECK(err.find("schema-missing") != std::string::npos, "failure is typed");
    return true;
}

bool test_open_failures() {
    DispatchLedger l;
    std::string    err;
    CHECK(!l.open("/nonexistent-cyber-dir/ledger.db", err), "unwritable path fails");
    CHECK(!err.empty(), "open failure is reported");
    CHECK(!l.is_open(), "failed open leaves the ledger closed");
    return true;
}

/* Cached prompt tokens are a subset of the prompt: they are stored separately
 * and priced at the cached rate, so identical prompt tokens cost less when
 * more of them came from cache. */
bool test_cached_tokens_cost() {
    PriceSheet prices;
    prices.prompt_per_token        = 3e-6;
    prices.cached_prompt_per_token = 3e-7;
    prices.completion_per_token    = 1.5e-5;
    prices.reasoning_per_token     = 1.5e-5;

    DispatchRecord uncached = mk("subq", "savant-1.4", "codegen", "g", 100000, 2000, 0, 0.0, 1, 0);
    DispatchRecord cached   = uncached;
    cached.cached_tokens    = 80000;

    const double c_uncached = estimate_cost(uncached, prices);
    const double c_cached   = estimate_cost(cached, prices);
    CHECK(c_cached < c_uncached, "cached tokens are cheaper for the same prompt");
    CHECK(nearly(c_uncached - c_cached, 80000.0 * (3e-6 - 3e-7)),
          "the saving is exactly the cached part times the rate delta");

    /* cached > prompt is clamped: a malformed row cannot be billed twice. */
    DispatchRecord over = uncached;
    over.cached_tokens  = 200000;
    CHECK(nearly(estimate_cost(over, prices), 100000.0 * 3e-7 + 2000.0 * 1.5e-5),
          "cached_tokens above prompt_tokens is clamped");
    CHECK(over.uncached_prompt_tokens() == 0, "clamped accessor never underflows");

    /* Round-trip: cached_tokens survives storage and a reopen. */
    const fs::path dir = scratch_dir();
    const fs::path db  = dir / "cached.db";
    {
        DispatchLedger ledger;
        std::string    err;
        CHECK(ledger.open(db.string(), err), "ledger opens");
        CHECK(!ledger.record(cached, err).empty(), "cached row records");
        const auto rows = ledger.recent(1);
        CHECK(rows.size() == 1, "cached row reads back");
        CHECK(rows[0].cached_tokens == 80000 && rows[0].prompt_tokens == 100000,
              "cached is stored separately from prompt");
        CHECK(rows[0].uncached_prompt_tokens() == 20000, "uncached part is derived");
    }
    DispatchLedger reopened;
    std::string    err;
    CHECK(reopened.open(db.string(), err), "reopen");
    const auto rows = reopened.recent(1);
    CHECK(rows.size() == 1 && rows[0].cached_tokens == 80000, "cached survives reopen");
    return true;
}

/* A failed dispatch is its own row and its own counter: identical tokens/cost
 * with a failed exit code must not dedupe into the success row, and totals()
 * must keep success and failure apart while keeping the spent cost. */
bool test_failure_not_folded_into_success() {
    const fs::path dir = scratch_dir();
    DispatchLedger ledger;
    std::string    err;
    CHECK(ledger.open((dir / "failure.db").string(), err), "ledger opens");

    DispatchRecord ok  = mk("subq", "savant", "codegen", "g", 100, 20, 0, 0.01, 5, 0);
    DispatchRecord bad = ok;
    bad.exit_code      = 7;
    CHECK(ok.exit_code == 0 && ok.succeeded(), "success predicate");
    CHECK(!bad.succeeded(), "failure predicate");

    const std::string id_ok  = ledger.record(ok, err);
    const std::string id_bad = ledger.record(bad, err);
    CHECK(!id_ok.empty() && !id_bad.empty(), "both record");
    CHECK(id_ok != id_bad, "a failure does not dedupe into the success row");
    CHECK(ledger.size() == 2, "two rows, not one");

    const DispatchTotals t = ledger.totals();
    CHECK(t.calls == 2, "two calls");
    CHECK(t.succeeded == 1 && t.failed == 1, "success and failure are counted apart");
    CHECK(t.succeeded + t.failed == t.calls, "no call is lost or double counted");
    CHECK(t.prompt_tokens == 200 && t.completion_tokens == 40, "both rows' tokens count");
    CHECK(nearly(t.cost, 0.02), "the failed call's spent cost is kept");

    const auto rows = ledger.recent(2);
    CHECK(rows.size() == 2, "both rows survive");
    CHECK(rows[0].exit_code == 7 && rows[1].exit_code == 0, "newest first, exit codes intact");
    return true;
}

/* 100 mixed dispatches (3 providers, successes and failures, cached and
 * uncached) reconcile exactly: the ledger holds 100 distinct rows and every
 * aggregate equals the sum of what was actually submitted. */
bool test_mixed_100_call_reconcile() {
    const fs::path dir = scratch_dir();
    DispatchLedger ledger;
    std::string    err;
    CHECK(ledger.open((dir / "reconcile.db").string(), err), "ledger opens");

    const char* providers[] = {"subq", "lmstudio", "openai"};
    const char* models[]    = {"savant-1.4", "qwen", "gpt-x"};
    const char* tasks[]     = {"codegen", "review", "chat", "plan"};

    DispatchTotals                       expected;
    std::map<std::string, DispatchTotals> expected_by_provider;
    std::set<std::string>                 ids;

    for (int i = 0; i < 100; ++i) {
        const bool fail = (i % 7 == 3);
        DispatchRecord r =
            mk(providers[i % 3], models[i % 3], tasks[i % 4], "goal:" + std::to_string(i),
               100 + static_cast<uint64_t>(i) * 3, 10 + static_cast<uint64_t>(i),
               (i % 3 == 0) ? static_cast<uint64_t>(i % 11) : 0,
               0.0001 * static_cast<double>(i % 17) + 0.001 * static_cast<double>(i % 3),
               5 + static_cast<uint64_t>(i), fail ? 1 + (i % 4) : 0,
               (i % 5 == 0) ? (100 + static_cast<uint64_t>(i) * 3) / 2 : 0);
        const std::string id = ledger.record(r, err);
        CHECK(!id.empty(), "every dispatch records");
        CHECK(ids.insert(id).second, "no duplicate row id");

        expected.calls += 1;
        expected.succeeded += fail ? 0 : 1;
        expected.failed += fail ? 1 : 0;
        expected.prompt_tokens += r.prompt_tokens;
        expected.cached_tokens += r.cached_tokens;
        expected.completion_tokens += r.completion_tokens;
        expected.reasoning_tokens += r.reasoning_tokens;
        expected.cost += r.cost_estimate;

        DispatchTotals& p = expected_by_provider[r.provider];
        p.calls += 1;
        p.succeeded += fail ? 0 : 1;
        p.failed += fail ? 1 : 0;
        p.prompt_tokens += r.prompt_tokens;
        p.cached_tokens += r.cached_tokens;
        p.completion_tokens += r.completion_tokens;
        p.reasoning_tokens += r.reasoning_tokens;
        p.cost += r.cost_estimate;
    }

    CHECK(ledger.size() == 100, "exactly 100 rows for 100 dispatches");

    const DispatchTotals got = ledger.totals();
    CHECK(got.calls == 100, "100 calls");
    CHECK(got.calls == expected.calls, "call count reconciles");
    CHECK(got.succeeded == expected.succeeded, "success count reconciles");
    CHECK(got.failed == expected.failed, "failure count reconciles");
    CHECK(got.succeeded + got.failed == got.calls, "every call has one outcome");
    CHECK(got.prompt_tokens == expected.prompt_tokens, "prompt tokens reconcile");
    CHECK(got.cached_tokens == expected.cached_tokens, "cached tokens reconcile separately");
    CHECK(got.cached_tokens <= got.prompt_tokens, "cached is a subset of prompt");
    CHECK(got.completion_tokens == expected.completion_tokens, "completion tokens reconcile");
    CHECK(got.reasoning_tokens == expected.reasoning_tokens, "reasoning tokens reconcile");
    CHECK(std::abs(got.cost - expected.cost) <= 1e-9, "cost reconciles");

    /* Row view and aggregate view must agree, so nothing is double counted in
     * one place and lost in the other. */
    uint64_t row_prompt = 0, row_cached = 0, row_completion = 0, row_reasoning = 0;
    uint64_t row_success = 0, row_fail = 0;
    double   row_cost = 0.0;
    for (const DispatchRecord& r : ledger.recent(200)) {
        row_prompt += r.prompt_tokens;
        row_cached += r.cached_tokens;
        row_completion += r.completion_tokens;
        row_reasoning += r.reasoning_tokens;
        row_cost += r.cost_estimate;
        row_success += r.succeeded() ? 1 : 0;
        row_fail += r.succeeded() ? 0 : 1;
    }
    CHECK(row_prompt == got.prompt_tokens && row_cached == got.cached_tokens &&
              row_completion == got.completion_tokens &&
              row_reasoning == got.reasoning_tokens,
          "row sums equal the aggregate");
    CHECK(row_success == got.succeeded && row_fail == got.failed, "outcome counts agree");
    CHECK(std::abs(row_cost - got.cost) <= 1e-9, "cost agrees between row and aggregate views");

    const auto by_provider = ledger.totals_per_provider();
    CHECK(by_provider.size() == 3, "three providers");
    for (const auto& [provider, want] : expected_by_provider) {
        CHECK(by_provider.count(provider) == 1, "provider present");
        const DispatchTotals& have = by_provider.at(provider);
        CHECK(have.calls == want.calls, "per-provider calls reconcile");
        CHECK(have.succeeded == want.succeeded && have.failed == want.failed,
              "per-provider outcomes reconcile");
        CHECK(have.cached_tokens == want.cached_tokens, "per-provider cached reconciles");
        CHECK(std::abs(have.cost - want.cost) <= 1e-9, "per-provider cost reconciles");
    }

    uint64_t class_tokens = 0;
    for (const auto& [cls, tokens] : ledger.tokens_per_task_class()) {
        (void)cls;
        class_tokens += tokens;
    }
    CHECK(class_tokens == got.prompt_tokens + got.completion_tokens + got.reasoning_tokens,
          "task-class token view reconciles with totals");

    double provider_cost = 0.0;
    for (const auto& [provider, cost] : ledger.cost_per_provider()) {
        (void)provider;
        provider_cost += cost;
    }
    CHECK(std::abs(provider_cost - got.cost) <= 1e-9, "provider cost view reconciles");
    std::cout << "reconcile: calls=" << got.calls << " succeeded=" << got.succeeded
              << " failed=" << got.failed << " prompt=" << got.prompt_tokens
              << " cached=" << got.cached_tokens << " completion=" << got.completion_tokens
              << " reasoning=" << got.reasoning_tokens << " cost=" << got.cost << "\n";
    return true;
}

/* A ledger written before cached_tokens existed opens and keeps its rows; the
 * column is added with a zero default instead of failing every insert. */
bool test_schema_migration() {
    const fs::path dir = scratch_dir();
    const fs::path db  = dir / "old.db";
    {
        sqlite3*    raw = nullptr;
        const auto& api = cyber::sqlite::Api::get();
        CHECK(api.open_v2(db.c_str(), &raw,
                          SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) == SQLITE_OK,
              "raw sqlite opens");
        CHECK(api.exec(raw,
                       "CREATE TABLE dispatch_ledger(id TEXT PRIMARY KEY,"
                       " provider TEXT NOT NULL, model TEXT NOT NULL, task_class TEXT NOT NULL,"
                       " goal_id TEXT NOT NULL, prompt_tokens INTEGER NOT NULL,"
                       " completion_tokens INTEGER NOT NULL, reasoning_tokens INTEGER NOT NULL,"
                       " cost_estimate REAL NOT NULL, elapsed_ms INTEGER NOT NULL,"
                       " exit_code INTEGER NOT NULL, sha256 TEXT NOT NULL,"
                       " seq INTEGER NOT NULL, created_ns INTEGER NOT NULL);"
                       "INSERT INTO dispatch_ledger VALUES('old','p','m','t','g',10,5,0,"
                       "0.5,7,0,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',"
                       "1,123);",
                       nullptr, nullptr, nullptr) == SQLITE_OK,
              "old schema with a row is created");
        api.close_v2(raw);
    }

    DispatchLedger ledger;
    std::string    err;
    CHECK(ledger.open(db.string(), err), ("old ledger opens: " + err).c_str());
    CHECK(ledger.size() == 1, "the old row survives");
    const auto old_rows = ledger.recent(1);
    CHECK(old_rows.size() == 1 && old_rows[0].cached_tokens == 0,
          "the added column defaults to zero");

    CHECK(!ledger.record(mk("p", "m", "t", "g2", 20, 6, 0, 0.25, 9, 0, 7), err).empty(),
          "a cached row records after migration");
    const auto rows = ledger.recent(2);
    CHECK(rows.size() == 2 && rows[0].cached_tokens == 7, "new row keeps its cached count");
    const DispatchTotals t = ledger.totals();
    CHECK(t.calls == 2 && t.prompt_tokens == 30 && t.cached_tokens == 7, "totals span old and new");
    CHECK(nearly(t.cost, 0.75), "old cost is preserved");
    return true;
}

void print_cost_table() {
    const fs::path dir = scratch_dir();
    DispatchLedger ledger;
    std::string    err;
    if (!ledger.open((dir / "report.db").string(), err)) return;
    ledger.record(mk("subq", "savant-1.4", "codegen", "g", 100, 40, 10, 0.012, 120, 0), err);
    ledger.record(mk("subq", "savant-1.4", "review", "g", 50, 20, 0, 0.004, 80, 0), err);
    ledger.record(mk("lmstudio", "qwen", "codegen", "g", 80, 30, 0, 0.0, 90, 1), err);
    std::cout << "\nCOST PER PROVIDER\n";
    std::cout << "| provider | cost_estimate |\n|---|---|\n";
    for (const auto& [provider, cost] : ledger.cost_per_provider()) {
        std::cout << "| " << provider << " | " << cost << " |\n";
    }
}

} // namespace

int main() {
    struct Case {
        const char* name;
        bool (*fn)();
    };
    const Case cases[] = {
        {"record_dedupe_and_aggregates", test_record_dedupe_and_aggregates},
        {"readonly_mode", test_readonly_mode},
        {"persistence", test_persistence},
        {"open_failures", test_open_failures},
        {"cached_tokens_cost", test_cached_tokens_cost},
        {"failure_not_folded_into_success", test_failure_not_folded_into_success},
        {"mixed_100_call_reconcile", test_mixed_100_call_reconcile},
        {"schema_migration", test_schema_migration},
    };

    for (const auto& c : cases) {
        const bool ok = c.fn();
        std::cout << (ok ? "[PASS] " : "[FAIL] ") << c.name << "\n";
        if (ok) ++g_tests_passed;
    }
    print_cost_table();
    std::cout << "tests_passed=" << g_tests_passed << " tests_failed=" << g_tests_failed << "\n";
    return g_tests_failed == 0 ? 0 : 1;
}
