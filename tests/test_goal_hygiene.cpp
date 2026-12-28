/* Goal hygiene: the executable cut-wire for .cyber/goals.v2.tsv and the goals
 * SQLite store (Plan 30, CW_30_03).
 *
 * The goals file is the source of a goal's verification tooling. A placeholder
 * there is not a command: a `-fsyntax-only` compile, a test command that runs a
 * raw .cpp (exit 126) or a literal `NODATA:` string handed to /bin/sh all look
 * green while measuring nothing. This test parses the real TSV, re-imports it
 * through the production GoalStore and asserts the same invariants on the DB
 * rows, then feeds three deliberately dirty rows to the checker to prove it
 * actually rejects them (a checker that never fails is the defect it guards).
 *
 * Invariants (per goal row, TSV and DB alike):
 *   1. compile_cmd never contains -fsyntax-only;
 *   2. test_cmd never invokes a raw .cpp source under tests/;
 *   3. no shell field (compile/test/bench) stores a literal NODATA: string;
 *   4. a non-empty compile_cmd has a real -o output: either a path or the
 *      documented {BIN} placeholder (include/cyber/target_oracle.hpp);
 *   5. a non-empty test_cmd runs a binary under build/.
 *
 * The DB side additionally proves candidate_symbols was derived from the
 * current source (equal to a fresh derive_candidate_symbols() call) and is not
 * the stale 16-entry truncation that scripts/clean_goals_db.sh clears.
 */

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "cyber/meta_orchestrator.hpp"

#include "scratch_root.hpp"
#include "harness_root.hpp"

namespace fs = std::filesystem;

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

/* One goal as it exists in the TSV or in the goals table: the identity plus
 * the three shell fields and the candidate cache. */
struct GoalRow {
    std::string id;
    std::string target_file;
    std::string compile_cmd;
    std::string test_cmd;
    std::string bench_cmd;
    std::vector<std::string> candidate_symbols;
    std::string candidate_nodata;
};

struct Violation {
    std::string goal_id;
    std::string rule;
    std::string detail;
};

std::vector<std::string> split_tabs(const std::string& line) {
    std::vector<std::string> fields;
    std::string field;
    std::istringstream in(line);
    while (std::getline(in, field, '\t')) fields.push_back(field);
    return fields;
}

std::vector<std::string> split_ws(const std::string& text) {
    std::vector<std::string> out;
    std::istringstream in(text);
    std::string tok;
    while (in >> tok) out.push_back(tok);
    return out;
}

/* Mirrors GoalStore::import_tsv: blank lines and '#' comments are skipped, at
 * least six fields are mandatory, and 7/8/9 are compile/test/bench. */
std::vector<GoalRow> parse_tsv_text(const std::string& text, std::string* err) {
    std::vector<GoalRow> rows;
    std::istringstream in(text);
    std::string line;
    std::size_t lineno = 0;
    while (std::getline(in, line)) {
        ++lineno;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line[0] == '#') continue;
        const std::vector<std::string> f = split_tabs(line);
        if (f.size() < 6) {
            if (err != nullptr) *err = "malformed-line:" + std::to_string(lineno);
            return rows;
        }
        GoalRow r;
        r.id = f[0];
        r.target_file = f[3];
        if (f.size() > 6) r.compile_cmd = f[6];
        if (f.size() > 7) r.test_cmd = f[7];
        if (f.size() > 8) r.bench_cmd = f[8];
        rows.push_back(std::move(r));
    }
    return rows;
}

std::vector<GoalRow> parse_tsv_file(const fs::path& path, std::string* err) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        if (err != nullptr) *err = "unreadable:" + path.string();
        return {};
    }
    std::ostringstream buf;
    buf << in.rdbuf();
    return parse_tsv_text(buf.str(), err);
}

/* The only output placeholder target_oracle documents. */
bool documented_output_placeholder(const std::string& tok) { return tok == "{BIN}"; }

bool valid_output_token(const std::string& tok) {
    if (tok.empty() || tok[0] == '-') return false;
    if (tok[0] == '{') return documented_output_placeholder(tok);
    return true; /* a real path */
}

/* The invariant checker. It is fed both the real rows and the negative
 * controls, so every rule below is proven to fire at least once.
 *
 * `syntax_and_cpp_rules = false` is the CW_30_03 control: it reverts exactly
 * the two guarded rules (a -fsyntax-only compile and a raw tests/<name>.cpp
 * test command) so the fixture can be shown to be genuinely dirty rather than
 * rejected for some unrelated reason. */
std::vector<Violation> check_rows(const std::vector<GoalRow>& rows,
                                  bool syntax_and_cpp_rules = true) {
    std::vector<Violation> out;
    std::set<std::string> ids;
    for (const GoalRow& r : rows) {
        if (r.id.empty()) {
            out.push_back({"<empty>", "empty-id", ""});
        } else if (!ids.insert(r.id).second) {
            out.push_back({r.id, "duplicate-id", ""});
        }

        /* Rule 1: a syntax-only compile is not a build. */
        if (syntax_and_cpp_rules &&
            r.compile_cmd.find("-fsyntax-only") != std::string::npos) {
            out.push_back({r.id, "compile-syntax-only", r.compile_cmd});
        }

        /* Rule 2: a test command must run a binary, never a raw .cpp. */
        if (syntax_and_cpp_rules && !r.test_cmd.empty() &&
            (r.test_cmd.find("tests/") != std::string::npos ||
             r.test_cmd.find(".cpp") != std::string::npos)) {
            out.push_back({r.id, "test-raw-cpp", r.test_cmd});
        }

        /* Rule 3: typed absence is never an executable command. */
        const auto flag_nodata = [&out, &r](const char* field, const std::string& value) {
            if (value.find("NODATA:") != std::string::npos) {
                out.push_back({r.id, std::string("nodata-as-command:") + field, value});
            }
        };
        flag_nodata("compile_cmd", r.compile_cmd);
        flag_nodata("test_cmd", r.test_cmd);
        flag_nodata("bench_cmd", r.bench_cmd);

        /* Rule 4: a compile command needs a real output. */
        if (!r.compile_cmd.empty()) {
            const std::vector<std::string> toks = split_ws(r.compile_cmd);
            std::string output;
            bool has_output_flag = false;
            for (std::size_t i = 0; i + 1 < toks.size(); ++i) {
                if (toks[i] == "-o") {
                    has_output_flag = true;
                    output = toks[i + 1];
                    break;
                }
            }
            if (!has_output_flag) {
                out.push_back({r.id, "compile-no-output-flag", r.compile_cmd});
            } else if (!valid_output_token(output)) {
                out.push_back({r.id, "compile-bad-output-flag", output});
            }
        }

        /* Rule 5: the test binary lives under build/. */
        if (!r.test_cmd.empty()) {
            const std::vector<std::string> toks = split_ws(r.test_cmd);
            const std::string bin = toks.empty() ? std::string() : toks.front();
            if (bin.rfind("build/", 0) != 0) {
                out.push_back({r.id, "test-binary-not-under-build", bin});
            }
        }
    }
    return out;
}

void report_violations(const std::string& where, const std::vector<Violation>& violations) {
    for (const Violation& v : violations) {
        std::printf("     %s: %s [%s] %s\n", where.c_str(), v.goal_id.c_str(), v.rule.c_str(),
                    v.detail.c_str());
    }
}

/* The Makefile TEST_BINS list is the registry a goal's test_cmd must name. */
std::set<std::string> registered_test_bins(const fs::path& root) {
    std::set<std::string> out;
    std::ifstream in(root / "Makefile");
    std::string line;
    while (std::getline(in, line)) {
        const std::string needle = "$(BUILD_DIR)/";
        std::size_t pos = line.find(needle);
        while (pos != std::string::npos) {
            std::size_t start = pos + needle.size();
            std::size_t end = start;
            while (end < line.size() &&
                   (std::isalnum(static_cast<unsigned char>(line[end])) || line[end] == '_')) {
                ++end;
            }
            if (end > start) out.insert(line.substr(start, end - start));
            pos = line.find(needle, end);
        }
    }
    return out;
}

std::vector<GoalRow> run_real_tsv_checks(const fs::path& root) {
    const fs::path tsv = root / ".cyber" / "goals.v2.tsv";
    std::string err;
    const std::vector<GoalRow> rows = parse_tsv_file(tsv, &err);
    check(err.empty(), "goals.v2.tsv parses (" + (err.empty() ? std::string("ok") : err) + ")");
    check(rows.size() >= 44, "goals.v2.tsv keeps at least the 44 documented goals (rows=" +
                                std::to_string(rows.size()) + ")");
    if (rows.empty()) return rows;

    const std::vector<Violation> violations = check_rows(rows);
    report_violations("tsv", violations);
    check(violations.empty(), "goals.v2.tsv is free of placeholder tooling (violations=" +
                                  std::to_string(violations.size()) + ")");

    std::size_t compile_rows = 0;
    std::size_t test_rows = 0;
    std::size_t bench_rows = 0;
    std::size_t nodata_rows = 0;
    std::set<std::string> test_bins;
    for (const GoalRow& r : rows) {
        if (!r.compile_cmd.empty()) ++compile_rows;
        if (!r.test_cmd.empty()) ++test_rows;
        if (!r.bench_cmd.empty()) ++bench_rows;
        if (r.compile_cmd.find("NODATA:") != std::string::npos ||
            r.test_cmd.find("NODATA:") != std::string::npos ||
            r.bench_cmd.find("NODATA:") != std::string::npos) {
            ++nodata_rows;
        }
        if (!r.test_cmd.empty()) {
            const std::vector<std::string> toks = split_ws(r.test_cmd);
            if (!toks.empty()) test_bins.insert(toks.front());
        }
    }
    std::printf("counts: rows=%zu compile_cmd=%zu test_cmd=%zu bench_cmd=%zu nodata_rows=%zu\n",
                rows.size(), compile_rows, test_rows, bench_rows, nodata_rows);
    check(compile_rows == rows.size(), "every goal has a compile command");
    check(test_rows == rows.size(), "every goal has a test command");
    check(bench_rows == 0, "no goal stores a bench placeholder");
    check(nodata_rows == 0, "no goal stores NODATA: as a shell command");

    const std::set<std::string> registered = registered_test_bins(root);
    std::size_t unregistered = 0;
    std::size_t unsourced = 0;
    for (const std::string& bin : test_bins) {
        const std::string name = bin.substr(std::string("build/").size());
        if (registered.count(name) == 0) {
            std::printf("     test binary not in TEST_BINS: %s\n", bin.c_str());
            ++unregistered;
        }
        if (!fs::is_regular_file(root / "tests" / (name + ".cpp"))) {
            std::printf("     test binary has no tests/%s.cpp source\n", name.c_str());
            ++unsourced;
        }
    }
    check(unregistered == 0, "every referenced test binary is registered in TEST_BINS (unique=" +
                                std::to_string(test_bins.size()) + ")");
    check(unsourced == 0, "every referenced test binary is backed by a tests/*.cpp source");
    return rows;
}

std::vector<GoalRow> to_rows(const cyber::meta::WorldState& state) {
    std::vector<GoalRow> rows;
    rows.reserve(state.goals.size());
    for (const cyber::meta::Goal& g : state.goals) {
        GoalRow r;
        r.id = g.id;
        r.target_file = g.target_file;
        r.compile_cmd = g.compile_cmd;
        r.test_cmd = g.test_cmd;
        r.bench_cmd = g.bench_cmd;
        r.candidate_symbols = g.candidate_symbols;
        r.candidate_nodata = g.candidate_nodata;
        rows.push_back(std::move(r));
    }
    return rows;
}

void run_db_checks(const fs::path& root, const std::vector<GoalRow>& tsv_rows) {
    const fs::path dir = g_scratch / "gh";
    std::error_code ec;
    fs::create_directories(dir, ec);
    const fs::path db = dir / "goals_import.db";
    for (const char* suffix : {"", "-wal", "-shm"}) {
        fs::remove(fs::path(db.string() + suffix), ec);
    }

    cyber::meta::GoalStore store(db.string());
    std::string err;
    const bool opened = store.open(&err);
    check(opened, "GoalStore opens a fresh goals.db (" + (err.empty() ? std::string("ok") : err) + ")");
    if (!opened) return;
    const bool imported = store.import_tsv((root / ".cyber" / "goals.v2.tsv").string(), &err,
                                           root.string(), "");
    check(imported, "GoalStore imports goals.v2.tsv (" + (err.empty() ? std::string("ok") : err) + ")");
    if (!imported) return;

    cyber::meta::WorldState state;
    check(store.load(state, &err), "GoalStore loads the imported rows");
    check(state.goals.size() == tsv_rows.size(),
          "DB row count matches the TSV (db=" + std::to_string(state.goals.size()) +
              " tsv=" + std::to_string(tsv_rows.size()) + ")");

    const std::vector<GoalRow> db_rows = to_rows(state);
    const std::vector<Violation> violations = check_rows(db_rows);
    report_violations("db", violations);
    check(violations.empty(), "goals.db rows are free of placeholder tooling (violations=" +
                                  std::to_string(violations.size()) + ")");

    std::set<std::string> tsv_ids;
    for (const GoalRow& r : tsv_rows) tsv_ids.insert(r.id);
    std::set<std::string> db_ids;
    for (const GoalRow& r : db_rows) db_ids.insert(r.id);
    check(tsv_ids == db_ids, "DB goal ids equal the TSV goal ids");

    std::size_t with_candidates = 0;
    std::size_t max_candidates = 0;
    std::size_t mismatched = 0;
    std::size_t stale_sixteen = 0;
    for (const cyber::meta::Goal& g : state.goals) {
        if (g.target_file.empty() || !fs::is_regular_file(root / g.target_file)) continue;
        std::string why;
        const std::vector<std::string> fresh =
            cyber::meta::derive_candidate_symbols(g.target_file, root.string(), "", &why);
        if (fresh != g.candidate_symbols || why != g.candidate_nodata) {
            std::printf("     candidate cache differs from a fresh derive: %s (cached=%zu fresh=%zu)\n",
                        g.id.c_str(), g.candidate_symbols.size(), fresh.size());
            ++mismatched;
        }
        if (!g.candidate_symbols.empty()) ++with_candidates;
        max_candidates = std::max(max_candidates, g.candidate_symbols.size());
        /* The old truncation kept exactly 16 entries even when more existed. */
        if (g.candidate_symbols.size() == 16 && fresh.size() > 16) ++stale_sixteen;
    }
    check(mismatched == 0, "candidate_symbols equals a fresh derivation for every goal");
    check(stale_sixteen == 0, "no goal carries the stale 16-entry candidate truncation");
    check(max_candidates > 16, "candidate_symbols refresh past 16 (max=" +
                                   std::to_string(max_candidates) + ")");
    check(with_candidates == state.goals.size(),
          "every goal has candidate symbols (with=" + std::to_string(with_candidates) +
              " goals=" + std::to_string(state.goals.size()) + ")");

    std::printf("db: rows=%zu candidate_rows=%zu max_candidates=%zu\n", state.goals.size(),
                with_candidates, max_candidates);
}

void run_negative_controls() {
    const std::string good =
        "goal:control-good\tL5\t24\tsrc/core/core.cpp\tf\tstatement\t"
        "g++ -std=c++23 -O2 -Iinclude -o {BIN} {SRC}\tbuild/test_core\t\n";
    struct Case {
        const char* name;
        std::string row;
        std::string rule;
    };
    const std::vector<Case> cases = {
        {"syntax-only compile",
         "goal:neg-syntax-only\tL5\t24\tsrc/core/core.cpp\tf\tstatement\t"
         "g++ -std=c++23 -fsyntax-only -Iinclude -o {BIN} {SRC}\tbuild/test_core\t\n",
         "compile-syntax-only"},
        {"raw tests/*.cpp test command",
         "goal:neg-raw-test\tL5\t24\tsrc/core/core.cpp\tf\tstatement\t"
         "g++ -std=c++23 -O2 -Iinclude -o {BIN} {SRC}\ttests/x.cpp\t\n",
         "test-raw-cpp"},
        {"literal NODATA bench command",
         "goal:neg-nodata-bench\tL5\t24\tsrc/core/core.cpp\tf\tstatement\t"
         "g++ -std=c++23 -O2 -Iinclude -o {BIN} {SRC}\tbuild/test_core\tNODATA:no-bench-harness\n",
         "nodata-as-command:bench_cmd"},
    };
    for (const Case& c : cases) {
        std::string err;
        const std::vector<GoalRow> rows = parse_tsv_text(good + c.row, &err);
        check(err.empty(), std::string("negative control parses: ") + c.name);
        const std::vector<Violation> violations = check_rows(rows);
        const std::string expected_id = rows.size() >= 2 ? rows.back().id : std::string();
        const bool rejected = std::any_of(violations.begin(), violations.end(),
                                          [&](const Violation& v) {
                                              return v.goal_id == expected_id && v.rule == c.rule;
                                          });
        const bool control_clean = std::none_of(violations.begin(), violations.end(),
                                               [](const Violation& v) {
                                                   return v.goal_id == "goal:control-good";
                                               });
        check(rejected, std::string("negative control rejected ") + expected_id + " with rule " +
                            c.rule);
        check(control_clean, std::string("negative control leaves goal:control-good clean: ") + c.name);
    }
}

fs::path find_root(const fs::path& explicit_root) {
    if (!explicit_root.empty()) return explicit_root;
    const fs::path from_env = test_support::harness_root();
    if (fs::is_regular_file(from_env / ".cyber" / "goals.v2.tsv")) return from_env;
    fs::path dir = fs::current_path();
    for (int i = 0; i < 8; ++i) {
        if (fs::is_regular_file(dir / ".cyber" / "goals.v2.tsv")) return dir;
        const fs::path parent = dir.parent_path();
        if (parent.empty() || parent == dir) break;
        dir = parent;
    }
    return {};
}

/* The exact red token from src/metrology/contract_registry.cpp (CW_30_03). */
constexpr const char* kRedGoal = "RED:surface:buffered-log-or-syntax-only-goal";

/* CW_30_03: the negative-control fixture is rejected for exactly the two
 * guarded reasons while the documented {BIN} template and a real -o path are
 * accepted. */
int run_reject_syntax_only_case() {
    const fs::path fixture =
        fs::path(test_support::harness_root()) / "tests" / "fixtures" / "goals_syntax_only.tsv";
    check(fs::is_regular_file(fixture), "fixture exists: " + fixture.string());
    if (!fs::is_regular_file(fixture)) {
        std::printf("%s\n", kRedGoal);
        return 1;
    }
    std::string err;
    const std::vector<GoalRow> rows = parse_tsv_file(fixture, &err);
    check(err.empty(), "fixture parses (" + (err.empty() ? std::string("ok") : err) + ")");
    check(rows.size() == 4,
          "fixture holds 4 goal rows (rows=" + std::to_string(rows.size()) + ")");

    const std::vector<Violation> violations = check_rows(rows);
    report_violations("fixture", violations);
    const auto has_rule = [&violations](const std::string& id, const std::string& rule) {
        return std::any_of(violations.begin(), violations.end(), [&](const Violation& v) {
            return v.goal_id == id && v.rule == rule;
        });
    };
    const auto clean_id = [&violations](const std::string& id) {
        return std::none_of(violations.begin(), violations.end(),
                            [&](const Violation& v) { return v.goal_id == id; });
    };
    check(has_rule("goal:fixture-syntax-only", "compile-syntax-only"),
          "rejects a -fsyntax-only compile command");
    check(has_rule("goal:fixture-raw-cpp-test", "test-raw-cpp"),
          "rejects a raw tests/*.cpp test command");
    check(clean_id("goal:fixture-good-bin"), "accepts the documented {BIN} output template");
    check(clean_id("goal:fixture-good-path"), "accepts a real -o output path");
    check(documented_output_placeholder("{BIN}"), "{BIN} is the documented placeholder");

    /* Control: with rules 1 and 2 reverted the same rows are clean, so the
     * fixture is rejected by the guarded rules and nothing else. */
    const std::vector<Violation> legacy = check_rows(rows, false);
    check(legacy.empty(), "control: without rules 1-2 the fixture is clean (violations=" +
                              std::to_string(legacy.size()) + ")");

    if (failures == 0) {
        std::printf("PASS:reject-syntax-only-and-cpp-tests\n");
        return 0;
    }
    std::printf("%s\n", kRedGoal);
    return 1;
}

} // namespace

int main(int argc, char** argv) {
    bool reject_mode = false;
    fs::path explicit_root;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--reject-syntax-only-and-cpp-tests") {
            reject_mode = true;
        } else if (!arg.empty() && arg[0] == '-') {
            std::printf("FAIL unknown argument %s\n", arg.c_str());
            return 2;
        } else {
            explicit_root = fs::path(arg);
        }
    }
    /* The CW_30_03 invocation runs the fixture case only; no flag keeps the
     * full suite below intact. */
    if (reject_mode) return run_reject_syntax_only_case();

    const fs::path root = find_root(explicit_root);
    check(!root.empty(), "harness root with .cyber/goals.v2.tsv found");
    if (root.empty()) return 1;

    const std::vector<GoalRow> tsv_rows = run_real_tsv_checks(root);
    run_db_checks(root, tsv_rows);
    run_negative_controls();

    if (failures == 0) {
        std::printf("PASS test_goal_hygiene\n");
        return 0;
    }
    std::printf("FAIL test_goal_hygiene (%d failures)\n", failures);
    return 1;
}
