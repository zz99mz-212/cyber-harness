#include <sqlite3.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include "cyber/native_gaps.hpp"

#include "scratch_root.hpp"

namespace fs = std::filesystem;
using cyber::gaps::GapCursor;
using cyber::gaps::GapDisposition;
using cyber::gaps::GapInputs;
using cyber::gaps::GapLedger;
using cyber::gaps::GapReport;
using cyber::gaps::GapSource;
using cyber::gaps::NativeGap;

namespace {

test_support::ScratchRoot g_scratch;

int failures = 0;

void check(bool ok, const std::string& what) {
    if (ok) {
        std::printf("ok   %s\n", what.c_str());
    } else {
        std::printf("FAIL %s\n", what.c_str());
        ++failures;
    }
}

void write_file(const fs::path& path, std::string_view text) {
    fs::create_directories(path.parent_path());
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
}

std::string read_file(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

void exec_sql(const fs::path& db, const std::string& sql) {
    sqlite3* raw = nullptr;
    if (sqlite3_open(db.string().c_str(), &raw) != SQLITE_OK) {
        std::printf("FAIL sqlite open %s\n", db.string().c_str());
        ++failures;
        if (raw != nullptr) sqlite3_close(raw);
        return;
    }
    char* message = nullptr;
    if (sqlite3_exec(raw, sql.c_str(), nullptr, nullptr, &message) != SQLITE_OK) {
        std::printf("FAIL sql exec: %s\n", message != nullptr ? message : "?");
        ++failures;
        if (message != nullptr) sqlite3_free(message);
    }
    sqlite3_close(raw);
}

bool has_nodata(const GapReport& report, const std::string& needle) {
    for (const auto& n : report.nodata) {
        if (n.find(needle) != std::string::npos) return true;
    }
    return false;
}

const NativeGap* find_gap(const GapReport& report, const std::string& needle) {
    for (const auto& g : report.gaps) {
        if (g.capability.find(needle) != std::string::npos) return &g;
    }
    return nullptr;
}

std::size_t count_gaps(const GapReport& report, const std::string& needle) {
    std::size_t n = 0;
    for (const auto& g : report.gaps) {
        if (g.capability.find(needle) != std::string::npos) ++n;
    }
    return n;
}

void print_table(const fs::path& md) {
    std::ifstream in(md);
    std::string line;
    while (std::getline(in, line)) {
        if (line.rfind("| ", 0) == 0) std::printf("%s\n", line.c_str());
    }
}

std::size_t count_lines(const fs::path& path, const std::string& needle) {
    std::ifstream in(path);
    std::string line;
    std::size_t n = 0;
    while (std::getline(in, line)) {
        if (line.find(needle) != std::string::npos) ++n;
    }
    return n;
}

std::vector<unsigned long long> backoff_sequence(const fs::path& path, const std::string& id) {
    std::vector<unsigned long long> out;
    std::ifstream in(path);
    std::string line;
    const std::string needle = "\"id\":\"" + id + "\"";
    while (std::getline(in, line)) {
        if (line.find("\"op\":\"baseline\"") == std::string::npos) continue;
        if (line.find(needle) == std::string::npos) continue;
        const auto pos = line.find("\"backoff_ms\":");
        if (pos == std::string::npos) continue;
        const std::string rest = line.substr(pos + std::string("\"backoff_ms\":").size());
        out.push_back(std::stoull(rest));
    }
    return out;
}

fs::path build_fixtures() {
    const fs::path base = g_scratch / "native_gaps_fixture";
    std::error_code ec;
    fs::remove_all(base, ec);
    fs::create_directories(base);

    // Two harness roots: local is the reference, foreign has one extra feature
    // both as a manifest entry and as a header.
    write_file(base / "local" / "capabilities.manifest", "telemetry\ncore\n");
    write_file(base / "local" / "include" / "cyber" / "core.hpp", "#pragma once\n");
    write_file(base / "local" / "include" / "cyber" / "telemetry.hpp", "#pragma once\n");
    write_file(base / "foreign" / "capabilities.manifest",
               "telemetry\ncore\nquantum-router\n");
    write_file(base / "foreign" / "include" / "cyber" / "core.hpp", "#pragma once\n");
    write_file(base / "foreign" / "include" / "cyber" / "telemetry.hpp", "#pragma once\n");
    write_file(base / "foreign" / "include" / "cyber" / "quantum_router.hpp", "#pragma once\n");

    exec_sql(base / "ws.db",
             "CREATE TABLE repos(repo_uid TEXT PRIMARY KEY, root_path TEXT NOT NULL);"
             "CREATE TABLE symbols(symbol_uid TEXT PRIMARY KEY, repo_uid TEXT NOT NULL,"
             " qname TEXT NOT NULL);"
             "INSERT INTO repos VALUES('r1','/work/foreign_app');"
             "INSERT INTO symbols VALUES('s1','r1','foreignmod::alpha');"
             "INSERT INTO symbols VALUES('s2','r1','foreignmod::beta');"
             "INSERT INTO symbols VALUES('s3','r1','core::thing');");

    exec_sql(base / "bus.db",
             "CREATE TABLE bus_findings(id TEXT PRIMARY KEY, session TEXT NOT NULL,"
             " project TEXT NOT NULL, topic TEXT NOT NULL, text TEXT NOT NULL,"
             " evidence TEXT NOT NULL, kind INTEGER NOT NULL, created_ns INTEGER NOT NULL,"
             " tags TEXT NOT NULL, supersedes TEXT NOT NULL DEFAULT '');"
             "INSERT INTO bus_findings VALUES('f1','s1','/work/alpha','telemetry',"
             "'the telemetry ring dropped events','e1',2,1000,'', '');"
             "INSERT INTO bus_findings VALUES('f2','s2','/work/beta','telemetry',"
             "'wrong, telemetry ring must retry','e2',3,2000,'', '');"
             "INSERT INTO bus_findings VALUES('f3','s3','/work/beta','notes',"
             "'a discovery, not a gap','e3',0,3000,'', '');");
    return base;
}

GapInputs full_inputs(const fs::path& base) {
    GapInputs in;
    in.project_memory_md = {
        "# Project: /work/alpha\n\n## 2026-01-01 [user] opencode/s1\n\n"
        "no, the handles must be RAII\n",
        "# Project: /work/beta\n\n## 2026-01-01 [user] opencode/s2\n\n"
        "wrong, handles must be RAII instead\n",
        "# Project: /work/gamma\n\n## 2026-01-01 [assistant] opencode/s3\n\nok\n\n"
        "## 2026-01-02 [user] opencode/s3\n\n"
        "missing telemetry ring, i had to write it manually\n",
    };
    in.workspace_db = (base / "ws.db").string();
    in.session_bus_db = (base / "bus.db").string();
    in.harness_roots = {(base / "local").string(), (base / "foreign").string()};
    return in;
}

// Private fixture for the cursor tests so mtime touches never leak into the
// shared fixture used by the other cases.
fs::path build_incremental_fixture(const fs::path& base) {
    const fs::path dir = base / "inc_ca";
    std::error_code ec;
    fs::remove_all(dir, ec);
    write_file(dir / "local" / "capabilities.manifest", "core\n");
    write_file(dir / "local" / "include" / "cyber" / "core.hpp", "#pragma once\n");
    write_file(dir / "foreign" / "capabilities.manifest", "core\nquantum-router\n");
    write_file(dir / "foreign" / "include" / "cyber" / "core.hpp", "#pragma once\n");
    exec_sql(dir / "ws.db",
             "CREATE TABLE repos(repo_uid TEXT PRIMARY KEY, root_path TEXT NOT NULL);"
             "CREATE TABLE symbols(symbol_uid TEXT PRIMARY KEY, repo_uid TEXT NOT NULL,"
             " qname TEXT NOT NULL);"
             "INSERT INTO repos VALUES('r1','/work/foreign_app');"
             "INSERT INTO symbols VALUES('s1','r1','foreignmod::alpha');");
    return dir;
}

// 12 foreign capabilities spanning several subsystems (campaign kinds).
fs::path build_routing_fixture(const fs::path& base) {
    const fs::path dir = base / "routing";
    std::error_code ec;
    fs::remove_all(dir, ec);
    write_file(dir / "local" / "capabilities.manifest", "core\n");
    write_file(dir / "local" / "include" / "cyber" / "core.hpp", "#pragma once\n");
    write_file(dir / "foreign" / "capabilities.manifest",
               "core\n"
               "kernel-driver\nkernel-wal\n"
               "memory-ring\nmemory-cache\n"
               "verification-oracle\nverification-canary\n"
               "discovery-index\ndiscovery-graph\n"
               "simulation-model\narchitecture-surface\n"
               "audit-fortress\nfrontier-braid\n");
    write_file(dir / "foreign" / "include" / "cyber" / "core.hpp", "#pragma once\n");
    return dir;
}

void test_transcript_clustering() {
    std::string err;
    GapInputs two;
    two.project_memory_md = {
        "# Project: /work/alpha\n\n## t [user] opencode/s1\n\nno, the handles must be RAII\n",
        "# Project: /work/beta\n\n## t [user] opencode/s2\n\n"
        "wrong, handles must be RAII instead\n",
    };
    GapReport report = cyber::gaps::analyze(two, &err);
    check(count_gaps(report, "handles") == 1, "paraphrased corrections cluster into one gap");
    const NativeGap* gap = find_gap(report, "handles");
    check(gap != nullptr && gap->severity > 0.4, "two-project correction is high severity");

    GapInputs one;
    one.project_memory_md = {two.project_memory_md.front()};
    const GapReport single = cyber::gaps::analyze(one, &err);
    const NativeGap* single_gap = find_gap(single, "handles");
    check(single_gap != nullptr && gap != nullptr && gap->severity > single_gap->severity,
          "dedupe across projects raises severity");
    check(report.by_capability.at("handles-raii") == 2, "recurrence is counted");
}

void test_harness_and_workspace_and_bus(const fs::path& base) {
    std::string err;
    const GapInputs in = full_inputs(base);

    const std::string ws_before = read_file(base / "ws.db");
    const GapReport report = cyber::gaps::analyze(in, &err);
    const std::string ws_after = read_file(base / "ws.db");
    check(ws_before == ws_after, "source database is never written");

    const NativeGap* harness = find_gap(report, "quantum-router");
    check(harness != nullptr, "capability present in another harness root is a gap");
    check(harness != nullptr && harness->source == GapSource::HarnessCode,
          "harness gap carries the HarnessCode source");
    check(harness != nullptr && harness->source_path.find("foreign") != std::string::npos,
          "harness gap evidence points at the foreign manifest/header");

    const NativeGap* workspace = find_gap(report, "foreignmod");
    check(workspace != nullptr && workspace->source == GapSource::WorkspaceRepo,
          "workspace module without a local counterpart is a gap");
    check(workspace != nullptr && workspace->project == "foreign_app",
          "workspace gap is attributed to its repo");
    check(find_gap(report, "core") == nullptr, "workspace module with a local counterpart is not a gap");

    const NativeGap* bus = find_gap(report, "telemetry");
    check(bus != nullptr && bus->source == GapSource::AgentDatabase,
          "session bus failure/correction findings become gaps");

    check(has_nodata(report, "NODATA:session-bus:no-failure-or-correction-findings") == false,
          "bus findings were available");
}

void test_dispositions(const fs::path& base) {
    std::string err;
    const GapReport report = cyber::gaps::analyze(full_inputs(base), &err);
    const NativeGap* harness = find_gap(report, "quantum-router");
    const NativeGap* workspace = find_gap(report, "foreignmod");
    const NativeGap* handles = find_gap(report, "handles");
    check(harness != nullptr && harness->disposition == GapDisposition::UpgradeSelf,
          "harness capability gap tags UpgradeSelf");
    check(workspace != nullptr && workspace->disposition == GapDisposition::UpgradeSelf,
          "workspace module with no local counterpart tags UpgradeSelf");
    check(handles != nullptr && handles->disposition == GapDisposition::ProjectOnly,
          "ordinary operator correction tags ProjectOnly");

    GapInputs naming;
    naming.project_memory_md = {
        "# Project: /work/x\n\n## t [user] s\n\n"
        "no, the cyber harness must do this natively\n"};
    const GapReport named = cyber::gaps::analyze(naming, &err);
    check(!named.gaps.empty() && named.gaps.front().disposition == GapDisposition::UpgradeSelf,
          "correction naming the harness tags UpgradeSelf");
}

void test_missing_inputs() {
    std::string err;
    const GapInputs empty;
    const GapReport report = cyber::gaps::analyze(empty, &err);
    check(report.gaps.empty(), "no inputs yields no gaps");
    check(err == "NODATA:no-gaps", "no gaps is a typed error");
    check(has_nodata(report, "NODATA:transcripts:no-project-memory"),
          "missing transcripts are typed NODATA");
    check(has_nodata(report, "NODATA:harness:no-roots"), "missing harness roots are typed NODATA");
    check(has_nodata(report, "NODATA:workspace:no-db-path"),
          "missing workspace db is typed NODATA");
    check(has_nodata(report, "NODATA:session-bus:no-db-path"),
          "missing session bus db is typed NODATA");
    check(report.sha256.size() == 64, "empty report still has a defined sha");

    GapInputs bad;
    bad.harness_roots = {(g_scratch / "native_gaps_fixture" / "does-not-exist").string()};
    const GapReport bad_report = cyber::gaps::analyze(bad, &err);
    check(has_nodata(bad_report, "NODATA:harness:") &&
              has_nodata(bad_report, ":no-capability-manifest"),
          "unreadable harness root is typed NODATA, never a silent absence");
}

void test_determinism_and_truncation(const fs::path& base) {
    std::string err;
    const GapInputs in = full_inputs(base);
    const GapReport a = cyber::gaps::analyze(in, &err);
    GapInputs reversed = in;
    std::reverse(reversed.project_memory_md.begin(), reversed.project_memory_md.end());
    const GapReport b = cyber::gaps::analyze(reversed, &err);
    const GapReport c = cyber::gaps::analyze(in, &err);
    check(a.sha256 == b.sha256, "report sha is independent of transcript order");
    check(a.sha256 == c.sha256, "report sha is deterministic across runs");
    check(a.sha256.size() == 64, "report sha is a sha256 hex digest");

    GapInputs capped = in;
    capped.max_gaps = 2;
    const GapReport t = cyber::gaps::analyze(capped, &err);
    check(t.gaps.size() == 2, "max_gaps truncates the ranked list");
    check(t.dropped == a.gaps.size() - 2, "truncation is reported");
    check(t.by_capability.size() == a.gaps.size(), "by_capability covers the untruncated ledger");
}

void test_export(const fs::path& base) {
    std::string err;
    const GapReport report = cyber::gaps::analyze(full_inputs(base), &err);
    const fs::path jsonl = base / "export.jsonl";
    const fs::path md = base / "export.md";
    check(cyber::gaps::write_gap_ledger(report, jsonl.string(), md.string(), &err),
          "gap ledger export succeeds");

    std::size_t lines = 0;
    std::ifstream in(jsonl);
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty()) ++lines;
    }
    check(lines == report.gaps.size(), "one JSON object per gap");
    check(read_file(md).find("| rank | severity |") != std::string::npos,
          "markdown export has the ranked table");
    std::printf("--- ranked gap table (fixture) ---\n");
    print_table(md);
}

void test_ledger(const fs::path& base) {
    std::string err;
    const GapReport report = cyber::gaps::analyze(full_inputs(base), &err);
    const fs::path path = base / "ledger.jsonl";
    std::error_code ec;
    fs::remove(path, ec);

    GapLedger ledger;
    check(ledger.open(path.string(), err), "ledger opens on a new file");
    check(ledger.append(report, err), "ledger appends a report");
    check(ledger.count() == report.gaps.size(), "one row per distinct gap");
    const std::string top = report.gaps.front().id;
    const std::size_t occurrences_before = ledger.occurrences(top);
    check(ledger.append(report, err), "ledger appends the same report again");
    check(ledger.count() == report.gaps.size(), "a repeated gap adds no row");
    check(ledger.occurrences(top) == occurrences_before + 1, "a repeated gap increments occurrences");
    ledger.close();

    GapLedger reopened;
    check(reopened.open(path.string(), err), "ledger reopens and folds its file");
    check(reopened.count() == report.gaps.size(), "rows survive a reopen");
    check(reopened.occurrences(top) == occurrences_before + 1, "occurrences survive a reopen");
    check(reopened.promote(top, err), "promote succeeds");
    check(reopened.pending(0).size() == report.gaps.size() - 1, "promoted gap leaves pending");
    check(reopened.promote(top, err), "promote is idempotent");
    check(reopened.pending(1).size() == 1, "pending honours its limit");
    reopened.close();

    GapLedger third;
    check(third.open(path.string(), err), "ledger reopens after promote");
    check(third.pending(0).size() == report.gaps.size() - 1, "promotion survives a reopen");
    check(!third.promote("no-such-id", err), "promoting an unknown id fails");
    check(err.rfind("NODATA:ledger-unknown-id:", 0) == 0, "unknown id is typed NODATA");

    std::size_t occurrence_lines = 0;
    std::ifstream in(path);
    std::string line;
    while (std::getline(in, line)) {
        if (line.find("\"op\":\"occurrence\"") != std::string::npos) ++occurrence_lines;
    }
    check(occurrence_lines == report.gaps.size(), "occurrence records are appended, not rewrites");
}

void test_incremental(const fs::path& base) {
    std::string err;
    GapInputs in = full_inputs(base);
    const fs::path ledger_path = base / "incremental.jsonl";
    const fs::path cursor_path = base / "cursor.txt";
    std::error_code ec;
    fs::remove(ledger_path, ec);
    fs::remove(cursor_path, ec);

    GapLedger ledger;
    check(ledger.open(ledger_path.string(), err), "incremental ledger opens");
    GapCursor cursor;
    const GapReport first = cyber::gaps::run_incremental(in, ledger, &cursor, &err);
    check(!first.gaps.empty(), "first incremental run analyzes the inputs");
    check(err.empty(), "first incremental run succeeds");
    const std::size_t rows_after_first = ledger.count();

    const GapReport second = cyber::gaps::run_incremental(in, ledger, &cursor, &err);
    check(second.gaps.empty(), "second incremental run with unchanged inputs is empty");
    check(has_nodata(second, "NODATA:incremental:no-changes"),
          "second run reports no-changes");
    check(ledger.count() == rows_after_first, "second run does no ledger work");

    check(cursor.save(cursor_path.string(), &err), "cursor saves");
    GapCursor loaded = GapCursor::load(cursor_path.string(), &err);
    check(loaded.entries.size() == cursor.entries.size(), "cursor round-trips");
    const GapReport third = cyber::gaps::run_incremental(in, ledger, &loaded, &err);
    check(third.gaps.empty(), "reloaded cursor is still a no-op");

    in.project_memory_md[0] =
        "# Project: /work/alpha\n\n## t [user] opencode/s1\n\n"
        "no, the handles must be RAII and the ring must flush\n";
    const GapReport fourth = cyber::gaps::run_incremental(in, ledger, &cursor, &err);
    check(!fourth.gaps.empty(), "a changed transcript is re-read");
    check(ledger.count() > rows_after_first, "changed input adds a new ledger row");
}

void test_seed_mapping(const fs::path& base) {
    std::string err;
    const GapReport report = cyber::gaps::analyze(full_inputs(base), &err);
    const fs::path path = base / "seeds.jsonl";
    std::error_code ec;
    fs::remove(path, ec);
    GapLedger ledger;
    check(ledger.open(path.string(), err), "seed ledger opens");
    check(ledger.append(report, err), "seed ledger appends");

    const auto seeds = cyber::gaps::to_invention_seeds(ledger, 0);
    std::size_t upgrade = 0;
    for (const auto& g : ledger.pending(0)) {
        if (g.disposition == GapDisposition::UpgradeSelf) ++upgrade;
    }
    check(seeds.size() == upgrade, "seed mapping covers every UpgradeSelf gap and no others");
    check(!seeds.empty(), "a dev-mode cycle yields at least one seed");

    for (const auto& seed : seeds) {
        bool upgrade_source = false;
        for (const auto& g : ledger.pending(0)) {
            if (g.id == seed.id && g.disposition == GapDisposition::UpgradeSelf) upgrade_source = true;
        }
        check(upgrade_source, "seed " + seed.title + " comes from an UpgradeSelf gap");
        check(!seed.mechanism.empty() && !seed.evidence.empty(), "seed carries mechanism and evidence");
    }
    check(cyber::gaps::to_invention_seeds(ledger, 1).size() == 1, "seed mapping honours max");

    std::printf("--- seed mapping table ---\n");
    std::printf("| kind | title | source | evidence |\n");
    std::printf("|---|---|---|---:|\n");
    for (const auto& seed : seeds) {
        std::printf("| %s | %s | %s | %zu |\n",
                    cyber::invent::campaign_kind_name(seed.kind), seed.title.c_str(),
                    seed.source.c_str(), seed.evidence.size());
    }
}

void test_incremental_content_addressed(const fs::path& base) {
    std::string err;
    const fs::path dir = build_incremental_fixture(base);
    GapInputs in;
    in.project_memory_md = {
        "# Project: /work/alpha\n\n## t [user] s\n\nno, the handles must be RAII\n"};
    in.workspace_db = (dir / "ws.db").string();
    in.harness_roots = {(dir / "local").string(), (dir / "foreign").string()};
    const fs::path ledger_path = dir / "inc.jsonl";
    std::error_code ec;
    fs::remove(ledger_path, ec);

    GapLedger ledger;
    check(ledger.open(ledger_path.string(), err), "content cursor ledger opens");
    GapCursor cursor;

    cyber::gaps::GapScanStats first_stats;
    const GapReport first = cyber::gaps::run_incremental(in, ledger, &cursor, &err, &first_stats);
    check(!first.gaps.empty(), "first cursor run analyzes the inputs");
    check(first_stats.inputs == 4 && first_stats.scanned == 4 && first_stats.unchanged == 0,
          "first cursor run scans all four input units");
    const std::string ledger_sha = ledger.content_sha();
    const std::size_t rows_after_first = ledger.count();

    cyber::gaps::GapScanStats second_stats;
    const GapReport second = cyber::gaps::run_incremental(in, ledger, &cursor, &err, &second_stats);
    check(second.gaps.empty() && has_nodata(second, "NODATA:incremental:no-changes"),
          "unchanged rerun is a no-changes no-op");
    check(second_stats.scanned == 0 && second_stats.unchanged == second_stats.inputs,
          "unchanged rerun performs 0 scans");
    check(ledger.content_sha() == ledger_sha && ledger.count() == rows_after_first,
          "unchanged rerun leaves the ledger identical");

    // Touch only the mtime of the database: same bytes, same content SHA.
    fs::last_write_time(in.workspace_db,
                        fs::last_write_time(in.workspace_db) + std::chrono::seconds(5), ec);
    cyber::gaps::GapScanStats touch_stats;
    const GapReport touched = cyber::gaps::run_incremental(in, ledger, &cursor, &err, &touch_stats);
    check(touched.gaps.empty() && touch_stats.scanned == 0,
          "mtime-only touch of a file is 0 rescans (content-addressed)");
    check(ledger.content_sha() == ledger_sha, "mtime-only touch leaves the ledger identical");

    // Same for a harness header.
    const fs::path header = dir / "local" / "include" / "cyber" / "core.hpp";
    fs::last_write_time(header, fs::last_write_time(header) + std::chrono::seconds(5), ec);
    cyber::gaps::GapScanStats header_stats;
    const GapReport header_touch =
        cyber::gaps::run_incremental(in, ledger, &cursor, &err, &header_stats);
    check(header_touch.gaps.empty() && header_stats.scanned == 0,
          "mtime-only touch of a harness header is 0 rescans");

    // A real content change rescans exactly that one input.
    in.project_memory_md[0] =
        "# Project: /work/alpha\n\n## t [user] s\n\n"
        "no, the handles must be RAII and the ring must flush\n";
    cyber::gaps::GapScanStats change_stats;
    const GapReport changed = cyber::gaps::run_incremental(in, ledger, &cursor, &err, &change_stats);
    check(!changed.gaps.empty(), "content change is re-analyzed");
    check(change_stats.scanned == 1 && change_stats.unchanged == 3,
          "a real content change rescans exactly that input");

    check(cursor.save((dir / "cursor.txt").string(), &err), "content cursor saves");
    GapCursor reloaded = GapCursor::load((dir / "cursor.txt").string(), &err);
    cyber::gaps::GapScanStats reload_stats;
    const GapReport reload_run =
        cyber::gaps::run_incremental(in, ledger, &reloaded, &err, &reload_stats);
    check(reload_run.gaps.empty() && reload_stats.scanned == 0,
          "a reloaded content cursor is still a no-op");
}

void test_classify() {
    NativeGap g;
    g.source = GapSource::HarnessCode;
    g.source_path = "foreign/capabilities.manifest";
    g.target_module = "include/cyber";
    check(cyber::gaps::classify(g) == GapDisposition::UpgradeSelf,
          "classify: harness code with routing evidence is UpgradeSelf");

    g.source = GapSource::OperatorPrompt;
    g.evidence = "no, rename the local variable";
    check(cyber::gaps::classify(g) == GapDisposition::ProjectOnly,
          "classify: ordinary correction is ProjectOnly");

    g.evidence = "no, the cyber harness must do this natively";
    check(cyber::gaps::classify(g) == GapDisposition::UpgradeSelf,
          "classify: harness-naming correction is UpgradeSelf");

    g.target_module.clear();
    check(cyber::gaps::classify(g) == GapDisposition::Deferred,
          "classify: no routable target is Deferred");
    g.target_module = "src/control";
    g.source_path.clear();
    check(cyber::gaps::classify(g) == GapDisposition::Deferred,
          "classify: empty source path is Deferred");
}

void test_uncapped_routing(const fs::path& base) {
    /* The seed router classifies on the gap text, which carries the harness
     * root path. ScratchRoot's directory name contains the word "test", which
     * would match the Verification rule for every gap, so build the fixture
     * from a relative path inside the scratch root. */
    std::string err;
    const fs::path old_cwd = fs::current_path();
    fs::current_path(base);
    const fs::path dir = build_routing_fixture(".");
    GapInputs in;
    in.harness_roots = {(dir / "local").string(), (dir / "foreign").string()};
    const GapReport report = cyber::gaps::analyze(in, &err);
    check(report.gaps.size() == 12, "12 foreign capabilities yield 12 gaps");
    std::size_t upgrade = 0;
    for (const auto& g : report.gaps) {
        if (g.disposition == GapDisposition::UpgradeSelf) ++upgrade;
    }
    check(upgrade == 12, "all 12 harness gaps are UpgradeSelf");

    const GapReport again = cyber::gaps::analyze(in, &err);
    check(again.sha256 == report.sha256, "gap ids and dispositions are deterministic");

    const fs::path path = dir / "seeds.jsonl";
    std::error_code ec;
    fs::remove(path, ec);
    GapLedger ledger;
    check(ledger.open(path.string(), err), "routing ledger opens");
    check(ledger.append(report, err), "routing ledger appends");
    const auto seeds = cyber::gaps::to_invention_seeds(ledger, 0);
    check(seeds.size() == 12,
          "12 UpgradeSelf gaps produce 12 seeds (the 1-subsystem cap is gone)");
    std::map<std::string, std::size_t> per_kind;
    for (const auto& seed : seeds) ++per_kind[cyber::invent::campaign_kind_name(seed.kind)];
    check(per_kind.size() >= 8, "seeds are routed across many subsystems");
    check(per_kind["Kernel"] == 2,
          "two seeds share one subsystem (a per-subsystem cap would drop one)");
    std::printf("--- routing: %zu seeds across %zu subsystems ---\n", seeds.size(),
                per_kind.size());
    for (const auto& [kind, n] : per_kind) std::printf("| %s | %zu |\n", kind.c_str(), n);
    fs::current_path(old_cwd);
}

void test_promotion_idempotent(const fs::path& base) {
    std::string err;
    const fs::path dir = build_routing_fixture(base);
    GapInputs in;
    in.harness_roots = {(dir / "local").string(), (dir / "foreign").string()};
    const GapReport report = cyber::gaps::analyze(in, &err);
    const fs::path path = dir / "promote.jsonl";
    std::error_code ec;
    fs::remove(path, ec);

    GapLedger ledger;
    check(ledger.open(path.string(), err), "promotion ledger opens");
    check(ledger.append(report, err), "promotion ledger appends");
    const std::string sha_rows = ledger.content_sha();
    check(ledger.append(report, err), "the same report appends again");
    check(ledger.content_sha() == sha_rows, "content SHA is stable across re-appends");

    const std::string id = report.gaps.front().id;
    check(ledger.promote(id, err), "first promote succeeds");
    const std::string sha_promoted = ledger.content_sha();
    check(ledger.promote(id, err), "second promote is idempotent");
    check(ledger.content_sha() == sha_promoted, "content SHA is stable after a repeated promote");
    check(count_lines(path, "\"op\":\"promote\",\"id\":\"" + id + "\"") == 1,
          "promoting twice writes exactly one promote record");
    ledger.close();

    GapLedger reopened;
    check(reopened.open(path.string(), err), "promotion ledger reopens");
    check(reopened.content_sha() == sha_promoted, "content SHA survives a reopen");
    bool still_pending = false;
    for (const auto& g : reopened.pending(0)) still_pending = still_pending || g.id == id;
    check(!still_pending, "a promoted gap is not pending");

    const GapReport rerun = cyber::gaps::analyze(in, &err);
    check(rerun.sha256 == report.sha256, "the report SHA is stable across re-runs");
}

void test_upgrade_backoff(const fs::path& base) {
    std::string err;
    const fs::path dir = build_routing_fixture(base);
    GapInputs in;
    in.harness_roots = {(dir / "local").string(), (dir / "foreign").string()};
    const GapReport report = cyber::gaps::analyze(in, &err);
    const fs::path path = dir / "backoff.jsonl";
    std::error_code ec;
    fs::remove(path, ec);
    GapLedger ledger;
    check(ledger.open(path.string(), err), "backoff ledger opens");
    check(ledger.append(report, err), "backoff ledger appends");

    const std::string id = report.gaps.front().id;
    const std::string sha_before = ledger.content_sha();
    const std::size_t seeds_before = cyber::gaps::to_invention_seeds(ledger, 0).size();

    for (std::size_t attempt = 1; attempt <= 3; ++attempt) {
        check(ledger.record_upgrade_failure(id, "candidate failed the 4-leg gate", err),
              "failure " + std::to_string(attempt) + " is recorded");
        check(ledger.attempts(id) == attempt,
              "attempt counter is " + std::to_string(attempt));
        check(!ledger.parked(id) || attempt == 3,
              "gap parks only after the third failure");
        check(ledger.content_sha() == sha_before,
              "a failure leaves the ledger content SHA unchanged");
    }
    check(ledger.parked(id), "three failures park the gap");
    check(ledger.content_sha() == sha_before, "parking never promotes the gap");
    bool still_pending = false;
    for (const auto& g : ledger.pending(0)) still_pending = still_pending || g.id == id;
    check(still_pending, "a failed gap stays unpromoted");

    const std::vector<unsigned long long> sequence = backoff_sequence(path, id);
    check(sequence == std::vector<unsigned long long>({1000, 2000, 4000}),
          "backoff sequence for 3 failures is exactly 1000, 2000, 4000 ms");
    check(cyber::gaps::upgrade_backoff_ms(1) == 1000 &&
              cyber::gaps::upgrade_backoff_ms(2) == 2000 &&
              cyber::gaps::upgrade_backoff_ms(3) == 4000 &&
              cyber::gaps::upgrade_backoff_ms(4) == 0,
          "upgrade_backoff_ms grows exponentially then stops");
    std::printf("--- backoff sequence: ");
    for (std::size_t i = 0; i < sequence.size(); ++i) {
        std::printf("%s%llu", i == 0 ? "" : ", ", sequence[i]);
    }
    std::printf(" ms ---\n");

    check(!ledger.record_upgrade_failure(id, "fourth failure", err) &&
              err.rfind("NODATA:ledger-parked:", 0) == 0,
          "a parked gap refuses another attempt (no infinite immediate retry)");
    check(cyber::gaps::to_invention_seeds(ledger, 0).size() == seeds_before - 1,
          "a parked gap is not seeded again");
    check(count_lines(path, "\"op\":\"baseline\"") == 3,
          "exactly three baseline records were appended");
    ledger.close();

    GapLedger reopened;
    check(reopened.open(path.string(), err), "backoff ledger reopens");
    check(reopened.attempts(id) == 3 && reopened.parked(id),
          "attempt counter and park survive a reopen");
}

} // namespace

int main() {
    const fs::path base = build_fixtures();
    test_transcript_clustering();
    test_harness_and_workspace_and_bus(base);
    test_dispositions(base);
    test_missing_inputs();
    test_determinism_and_truncation(base);
    test_export(base);
    test_ledger(base);
    test_incremental(base);
    test_seed_mapping(base);
    test_incremental_content_addressed(base);
    test_classify();
    test_uncapped_routing(base);
    test_promotion_idempotent(base);
    test_upgrade_backoff(base);

    if (failures == 0) {
        std::printf("ALL TESTS PASSED\n");
        return 0;
    }
    std::printf("%d FAILURE(S)\n", failures);
    return 1;
}
