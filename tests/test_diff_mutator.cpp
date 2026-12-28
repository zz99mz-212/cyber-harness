// tests/test_diff_mutator.cpp - Plan 30 F02 / REQ-30-16 (U02/U37).
//
// Pins the DiffMutator contract:
//   (a) reachability: mutants on lines the baseline oracle never executes are
//       classified UNREACHABLE with typed evidence and dropped from the
//       adjusted denominator (a 30%-uncovered fixture reports raw != adjusted);
//   (b) determinism: the same source yields the same mutant ids and verdicts,
//       even when changed_lines is passed in a different order;
//   (b) equivalence: x+0 -> x-0 is reported as SUSPECTED_EQUIVALENT by corpus
//       differential testing, never silently counted as killed;
//   (c) kills: a real covered mutant is KILLED, a survivor is SURVIVED_COVERED
//       with its exact line;
//   (b2) the 0.85 bar accepts exactly 0.85 and refuses 0.849;
//   (d) the Clopper-Pearson 95% lower bound matches the reference table;
//   (e) gcov row semantics: '-' is no-code (excluded from BOTH covered and
//       unreachable, counted as no_code_lines, never zeroing the adjusted
//       denominator), '#####'/'=====' stays reachable-but-not-executed, a
//       changed line absent from the gcov file is NODATA:coverage-line-missing,
//       and a function whose rows are all '-' except the entry line is
//       NODATA:coverage-optimized instead of an adjusted denominator of zero.
//
// Self-contained: builds its own fixtures in /tmp/opencode with g++/gcov. The
// gcov-row fixtures seed a synthetic .gcov through the configurable coverage
// command, so they pin the parser instead of gcc's optimisation behaviour.

#include "cyber/core.hpp"
#include "cyber/diff_mutator.hpp"
#include "cyber/metrology.hpp"
#include "cyber/seal_policy.hpp"

#include "scratch_root.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <set>
#include <string>
#include <string_view>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;

/* Defined in src/metrology/diff_mutator.cpp. There is no public header slot
 * for them in this lane, so the test declares them directly. */
namespace cyber::metrology {
double adjusted_kill_rate_cp_lower_bound(int killed, int reachable, double confidence);
bool   mutation_rate_meets_bar(double adjusted_rate, double min_kill_rate);
std::string preserve_mutation_candidate(const MutationGateConfig& cfg,
                                        const MutationGateReport& report,
                                        std::string_view target_symbol,
                                        std::string_view candidate_source,
                                        std::string_view baseline_source,
                                        const std::string& destination_root);
} // namespace cyber::metrology

namespace {

test_support::ScratchRoot g_scratch;

int g_failed = 0;
int g_checks = 0;

void check(bool cond, const std::string& what) {
    ++g_checks;
    if (!cond) {
        ++g_failed;
        std::fprintf(stderr, "FAIL: %s\n", what.c_str());
    }
}

bool close_to(double got, double want, double tol) {
    return std::abs(got - want) <= tol;
}

void write_text(const fs::path& path, const std::string& text) {
    std::error_code ec;
    fs::create_directories(path.parent_path(), ec);
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out << text;
}

/* Redirects fd 2 into a file for the lifetime of the object and hands the
 * captured bytes back on stop(). Used to pin the debug trace, which must stay
 * on stderr and must never affect a verdict. */
class StderrCapture {
public:
    explicit StderrCapture(const fs::path& path) : path_(path) {
        std::fflush(stderr);
        const int fd = ::open(path.c_str(), O_CREAT | O_WRONLY | O_TRUNC, 0644);
        if (fd < 0) return;
        saved_ = ::dup(::fileno(stderr));
        if (saved_ < 0) {
            ::close(fd);
            return;
        }
        ::dup2(fd, ::fileno(stderr));
        ::close(fd);
    }
    ~StderrCapture() { (void)stop(); }
    StderrCapture(const StderrCapture&) = delete;
    StderrCapture& operator=(const StderrCapture&) = delete;

    std::string stop() {
        if (saved_ < 0) return {};
        std::fflush(stderr);
        ::dup2(saved_, ::fileno(stderr));
        ::close(saved_);
        saved_ = -1;
        std::ifstream in(path_, std::ios::binary);
        return std::string((std::istreambuf_iterator<char>(in)),
                           std::istreambuf_iterator<char>());
    }

private:
    fs::path path_;
    int      saved_ = -1;
};

int line_of(const std::string& source, const std::string& needle) {
    const size_t pos = source.find(needle);
    if (pos == std::string::npos) return 0;
    return static_cast<int>(std::count(source.begin(), source.begin() + pos, '\n')) + 1;
}

cyber::metrology::MutationGateConfig base_config(const fs::path& src, const fs::path& work) {
    cyber::metrology::MutationGateConfig cfg;
    cfg.source_file = src.string();
    cfg.work_dir = work.string();
    cfg.compile_cmd_template = "g++ -std=c++23 {SRC} -o {BIN}";
    cfg.coverage_compile_cmd_template = "g++ -std=c++23 --coverage {SRC} -o {BIN}";
    cfg.test_cmd_template = "{BIN}";
    cfg.coverage_test_cmd_template = "{BIN}";
    cfg.producer_plane = "engine_b_synth";
    cfg.judge_plane = "fortress_mull_verifier";
    cfg.min_kill_rate = 0.85;
    return cfg;
}

/* ------------------------------------------------------------------ */
/* (a) Reachability + raw vs adjusted denominator                      */
/* ------------------------------------------------------------------ */

void test_reachability_and_adjusted_denominator(const fs::path& base) {
    const fs::path dir = base / "reachability";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);

    /* 10 mutated lines, 3 of them inside functions main never calls: exactly
     * 30% uncovered lines. Every line yields 2 mutants (arithmetic + return),
     * so 20 mutants are generated; the 6 dead-line mutants are unreachable. */
    const std::string source =
        "#include <cstdint>\n"                                      // 1
        "\n"                                                       // 2
        "int live_a(int x) { return x + 1; }\n"                     // 3
        "int live_b(int x) { return x * 2; }\n"                     // 4
        "int live_c(int x) { return x - 3; }\n"                     // 5
        "int live_d(int x) { return x + 4; }\n"                     // 6
        "int live_e(int x) { return x * 5; }\n"                     // 7
        "int live_f(int x) { return x - 6; }\n"                     // 8
        "int live_g(int x) { return x + 7; }\n"                     // 9
        "int dead_a(int x) { return x + 8; }\n"                     // 10 (never called)
        "int dead_b(int x) { return x * 9; }\n"                     // 11 (never called)
        "int dead_c(int x) { return x - 10; }\n"                    // 12 (never called)
        "int main() {\n"                                           // 13
        "    if (live_a(5) != 6) return 1;\n"
        "    if (live_b(5) != 10) return 1;\n"
        "    if (live_c(5) != 2) return 1;\n"
        "    if (live_d(5) != 9) return 1;\n"
        "    if (live_e(5) != 25) return 1;\n"
        "    if (live_f(5) != -1) return 1;\n"
        "    if (live_g(5) != 12) return 1;\n"
        "    return 0;\n"
        "}\n";
    const fs::path src = dir / "reachable.cpp";
    write_text(src, source);

    const std::set<int> dead_lines = {line_of(source, "int dead_a"),
                                      line_of(source, "int dead_b"),
                                      line_of(source, "int dead_c")};
    std::vector<int> changed;
    for (int ln = line_of(source, "int live_a"); ln <= line_of(source, "int dead_c"); ++ln) {
        changed.push_back(ln);
    }

    cyber::metrology::MutationGateConfig cfg = base_config(src, dir / "work");
    cfg.changed_lines = changed;

    const cyber::metrology::MutationGateReport r =
        cyber::metrology::run_diff_scoped_mutation_gate(cfg);
    std::printf(
        "[a] coverage=%s changed_lines=%zu uncovered_lines=%zu total=%d compiled=%d killed=%d "
        "survived_covered=%d unreachable=%d raw=%.6f adjusted=%.6f verdict=%s\n",
        r.coverage_status.c_str(), changed.size(), dead_lines.size(), r.total_mutants,
        r.compiled_mutants, r.killed_mutants, r.survived_covered_mutants,
        r.unreachable_mutants, r.kill_rate, r.adjusted_kill_rate, r.verdict.c_str());

    check(r.coverage_status == "OK", "[a] gcov coverage is measured");
    check(changed.size() == 10 && dead_lines.size() == 3,
          "[a] fixture is exactly 10 mutated lines, 3 uncovered (30%)");
    check(r.total_mutants == 20, "[a] 20 mutants generated");
    check(r.compiled_mutants == 20, "[a] all 20 mutants compile");
    check(r.unreachable_mutants == 6, "[a] the 6 dead-line mutants are unreachable");
    check(r.excluded_mutants == r.unreachable_mutants,
          "[a] excluded_mutants counts exactly the unreachable set");
    check(r.killed_mutants == 14, "[a] the 14 live-line mutants are killed");

    /* Raw = killed / compiled; adjusted = killed / reachable. The fixture is
     * built so the two are exact, different rationals. */
    check(close_to(r.kill_rate, 14.0 / 20.0, 1e-12), "[a] raw kill rate is exactly 14/20 = 0.7");
    check(close_to(r.adjusted_kill_rate, 14.0 / 14.0, 1e-12),
          "[a] adjusted rate is exactly 14/14 = 1.0");
    check(close_to(r.kill_rate, static_cast<double>(r.killed_mutants) /
                                   static_cast<double>(r.compiled_mutants), 1e-12),
          "[a] raw denominator is compiled mutants");
    check(close_to(r.adjusted_kill_rate,
                   static_cast<double>(r.killed_mutants) /
                       static_cast<double>(r.compiled_mutants - r.unreachable_mutants),
                   1e-12),
          "[a] adjusted denominator is exactly the reachable mutants");
    check(!close_to(r.kill_rate, r.adjusted_kill_rate, 1e-12),
          "[a] adjusted is NOT killed/compiled on a partly-uncovered fixture");
    check(r.passed && r.verdict == "GREEN", "[a] gate passes on the adjusted rate");

    std::set<int> unreachable_lines;
    bool typed = true;
    bool live_excluded = false;
    for (const auto& m : r.mutants) {
        if (m.classification != "UNREACHABLE") continue;
        unreachable_lines.insert(m.line_number);
        if (m.evidence != "NODATA:line-not-covered") typed = false;
        if (dead_lines.count(m.line_number) == 0) live_excluded = true;
    }
    check(typed, "[a] every unreachable mutant carries NODATA:line-not-covered");
    check(!live_excluded, "[a] no covered line is marked unreachable");
    check(unreachable_lines == dead_lines,
          "[a] unreachable lines are exactly the 3 never-executed lines");
}

/* ------------------------------------------------------------------ */
/* (b) Determinism, (b) equivalence, (c) kills and survivors           */
/* ------------------------------------------------------------------ */

void test_determinism_equivalence_and_kills(const fs::path& base) {
    const fs::path dir = base / "determinism";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);

    const std::string source =
        "#include <cstdint>\n"
        "#include <cstdio>\n"
        "\n"
        "int plus_zero(int x) { return x + 0; }\n"   // equivalent arithmetic mutant
        "int checked(int x) { return x + 1; }\n"     // killed
        "int unchecked(int x) { return x * 2; }\n"   // survives, but is observable
        "\n"
        "int main() {\n"
        "    if (plus_zero(5) != 5) return 1;\n"
        "    if (checked(5) != 6) return 1;\n"
        "    std::printf(\"%d\\n\", unchecked(5));\n"
        "    return 0;\n"
        "}\n";
    const fs::path src = dir / "equiv.cpp";
    write_text(src, source);

    cyber::metrology::MutationGateConfig cfg = base_config(src, dir / "work");
    cfg.changed_lines = {line_of(source, "int plus_zero"), line_of(source, "int checked"),
                         line_of(source, "int unchecked")};
    cfg.measure_coverage = false;
    cfg.corpus_inputs = {"1", "2"};

    const cyber::metrology::MutationGateReport r =
        cyber::metrology::run_diff_scoped_mutation_gate(cfg);
    std::printf(
        "[b/c] total=%d compiled=%d killed=%d survived=%d survived_covered=%d suspected_eq=%d "
        "raw=%.6f adjusted=%.6f verdict=%s\n",
        r.total_mutants, r.compiled_mutants, r.killed_mutants, r.survived_mutants,
        r.survived_covered_mutants, r.suspected_equivalent_mutants, r.kill_rate,
        r.adjusted_kill_rate, r.verdict.c_str());

    check(r.total_mutants == 6, "[b/c] the 3 changed lines yield 6 mutants");
    check(r.compiled_mutants == 6, "[b/c] all 6 compile");
    check(r.killed_mutants == 3, "[b/c] exactly the 3 observable mutants are killed");
    check(r.survived_covered_mutants == 3, "[b/c] the 3 survivors stay in the denominator");
    check(r.suspected_equivalent_mutants == 1,
          "[b] exactly one survivor is a suspected equivalent");

    const cyber::metrology::MutantResult* equiv = nullptr;
    const cyber::metrology::MutantResult* killed = nullptr;
    const cyber::metrology::MutantResult* survived = nullptr;
    for (const auto& m : r.mutants) {
        if (m.after_line.find("x - 0") != std::string::npos) equiv = &m;
        if (m.after_line.find("x - 1") != std::string::npos) killed = &m;
        if (m.after_line.find("x + 2") != std::string::npos) survived = &m;
    }
    check(equiv != nullptr && equiv->classification == "SUSPECTED_EQUIVALENT" &&
              equiv->suspected_equivalent && !equiv->killed,
          "[b] x+0 -> x-0 is reported SUSPECTED_EQUIVALENT, not killed");
    check(equiv != nullptr &&
              equiv->evidence.rfind("SUSPECTED_EQUIVALENT:", 0) == 0,
          "[b] equivalence evidence names the mechanism, never a silent kill");
    check(killed != nullptr && killed->killed && killed->classification == "KILLED",
          "[c] a real covered mutant is KILLED");
    check(survived != nullptr && !survived->killed &&
              survived->classification == "SURVIVED_COVERED" &&
              survived->line_number == line_of(source, "int unchecked"),
          "[c] an uncaught covered mutant is SURVIVED_COVERED at its exact line");

    /* (b) Same source, same ids and verdicts across runs... */
    const cyber::metrology::MutationGateReport again =
        cyber::metrology::run_diff_scoped_mutation_gate(cfg);
    bool identical = again.mutants.size() == r.mutants.size();
    if (identical) {
        for (size_t i = 0; i < r.mutants.size(); ++i) {
            const auto& a = r.mutants[i];
            const auto& b = again.mutants[i];
            if (a.mutant_id != b.mutant_id || a.line_number != b.line_number ||
                a.mutation_kind != b.mutation_kind || a.after_line != b.after_line ||
                a.classification != b.classification || a.killed != b.killed) {
                identical = false;
                break;
            }
        }
    }
    check(identical &&
              again.verdict == r.verdict &&
              close_to(again.adjusted_kill_rate, r.adjusted_kill_rate, 1e-12),
          "[b] a rerun yields the identical mutant set and verdicts");

    /* ...and independent of the order of changed_lines (ids come from the
     * source order, not from the caller's container). */
    cyber::metrology::MutationGateConfig reversed = cfg;
    std::reverse(reversed.changed_lines.begin(), reversed.changed_lines.end());
    const cyber::metrology::MutationGateReport permuted =
        cyber::metrology::run_diff_scoped_mutation_gate(reversed);
    bool same_ids = permuted.mutants.size() == r.mutants.size();
    if (same_ids) {
        for (size_t i = 0; i < r.mutants.size(); ++i) {
            if (permuted.mutants[i].mutant_id != r.mutants[i].mutant_id ||
                permuted.mutants[i].classification != r.mutants[i].classification) {
                same_ids = false;
                break;
            }
        }
    }
    check(same_ids, "[b] mutant ids are stable when changed_lines is reordered");
}

/* ------------------------------------------------------------------ */
/* (b2) The 0.85 bar: accepts 0.85, refuses 0.849                      */
/* ------------------------------------------------------------------ */

/* End-to-end exact boundary: a fixture engineered to 20 reachable mutants
 * with exactly 17 killed, i.e. adjusted == 17/20 == 0.85, must be GREEN. */
void test_bar_boundary_report(const fs::path& base) {
    const fs::path dir = base / "bar";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);

    const std::string source =
        "#include <cstdint>\n"
        "int a1(int x) { return x + 1; }\n"
        "int a2(int x) { return x + 2; }\n"
        "int a3(int x) { return x + 3; }\n"
        "int a4(int x) { return x + 4; }\n"
        "int a5(int x) { return x + 5; }\n"
        "int a6(int x) { return x + 6; }\n"
        "int a7(int x) { return x + 7; }\n"
        "int a8(int x) { return x + 8; }\n"
        "int g_surv(int x) { return x + 1; }\n"
        "int h_eq(int x) {\n"
        "    int t = x + 0;\n"
        "    return t;\n"
        "}\n"
        "int q_kill(int x) {\n"
        "    x = x + 5;\n"
        "    return x;\n"
        "}\n"
        "int main() {\n"
        "    if (a1(5) != 6) return 1;\n"
        "    if (a2(5) != 7) return 1;\n"
        "    if (a3(5) != 8) return 1;\n"
        "    if (a4(5) != 9) return 1;\n"
        "    if (a5(5) != 10) return 1;\n"
        "    if (a6(5) != 11) return 1;\n"
        "    if (a7(5) != 12) return 1;\n"
        "    if (a8(5) != 13) return 1;\n"
        "    if (h_eq(5) != 5) return 1;\n"
        "    if (q_kill(1) != 6) return 1;\n"
        "    (void)g_surv(5);\n"
        "    return 0;\n"
        "}\n";
    const fs::path src = dir / "bar.cpp";
    write_text(src, source);

    std::vector<int> changed;
    for (const char* needle : {"int a1", "int a2", "int a3", "int a4", "int a5", "int a6",
                               "int a7", "int a8", "int g_surv", "int t = x + 0",
                               "x = x + 5"}) {
        changed.push_back(line_of(source, needle));
    }

    cyber::metrology::MutationGateConfig cfg = base_config(src, dir / "work");
    cfg.changed_lines = changed;
    cfg.measure_coverage = false;

    const cyber::metrology::MutationGateReport r =
        cyber::metrology::run_diff_scoped_mutation_gate(cfg);
    std::printf("[b2/report] total=%d compiled=%d killed=%d survived_covered=%d adjusted=%.6f "
                "verdict=%s\n",
                r.total_mutants, r.compiled_mutants, r.killed_mutants,
                r.survived_covered_mutants, r.adjusted_kill_rate, r.verdict.c_str());
    check(r.total_mutants == 20 && r.compiled_mutants == 20,
          "[b2] the boundary fixture has exactly 20 reachable mutants");
    check(r.killed_mutants == 17 && r.survived_covered_mutants == 3,
          "[b2] the boundary fixture is exactly 17 killed + 3 survivors");
    check(close_to(r.adjusted_kill_rate, 0.85, 1e-12),
          "[b2] the adjusted rate is exactly 17/20 = 0.85");
    check(r.passed && r.verdict == "GREEN",
          "[b2] the gate accepts exactly 0.85 [verdict=" + r.verdict + "]");
}

void test_kill_rate_bar() {
    check(cyber::metrology::mutation_rate_meets_bar(0.85, 0.85),
          "[b2] the 0.85 bar accepts exactly 0.85");
    check(!cyber::metrology::mutation_rate_meets_bar(0.849, 0.85),
          "[b2] the 0.85 bar refuses 0.849");
    check(cyber::metrology::mutation_rate_meets_bar(17.0 / 20.0, 0.85),
          "[b2] the exact 17/20 fixture is accepted");
    check(!cyber::metrology::mutation_rate_meets_bar(849.0 / 1000.0, 0.85),
          "[b2] the exact 849/1000 fixture is refused");
    std::printf("[b2] bar(0.85)=%d bar(0.849)=%d bar(17/20)=%d bar(849/1000)=%d\n",
                cyber::metrology::mutation_rate_meets_bar(0.85, 0.85) ? 1 : 0,
                cyber::metrology::mutation_rate_meets_bar(0.849, 0.85) ? 1 : 0,
                cyber::metrology::mutation_rate_meets_bar(17.0 / 20.0, 0.85) ? 1 : 0,
                cyber::metrology::mutation_rate_meets_bar(849.0 / 1000.0, 0.85) ? 1 : 0);
}

/* ------------------------------------------------------------------ */
/* (d) Clopper-Pearson 95% lower bound reference table                 */
/* ------------------------------------------------------------------ */

void test_cp95_lower_bound() {
    struct Row {
        int    killed;
        int    reachable;
        double want;
    };
    const Row table[] = {
        {6, 6, 0.606962}, {12, 12, 0.779078}, {19, 19, 0.854131},
    };
    for (const Row& row : table) {
        const double got = cyber::metrology::adjusted_kill_rate_cp_lower_bound(
            row.killed, row.reachable, 0.95);
        /* For k == n the exact bound is 0.05^(1/n); the published table is
         * stated to 6 decimals, so it is compared at that precision (rounded
         * value vs table, 1e-9) and the exact closed form at 1e-9. */
        const double exact = std::pow(0.05, 1.0 / static_cast<double>(row.reachable));
        const double rounded6 = std::round(got * 1e6) / 1e6;
        std::printf("[d] CP95_LB(%d/%d)=%.12f exact=%.12f table=%.6f\n", row.killed,
                    row.reachable, got, exact, row.want);
        check(close_to(rounded6, row.want, 1e-9),
              "[d] CP95 lower bound for " + std::to_string(row.killed) + "/" +
                  std::to_string(row.reachable) + " matches the reference table");
        check(close_to(got, exact, 1e-9),
              "[d] CP95 lower bound for " + std::to_string(row.killed) + "/" +
                  std::to_string(row.reachable) + " matches 0.05^(1/n) to 1e-9");
    }

    /* Cross-check the general (k < n) branch against the shipped seal-policy
     * implementation: two Code Mode implementations of the same exact bound. */
    for (const int k : {1, 5, 13, 17}) {
        const int n = 20;
        const double mine = cyber::metrology::adjusted_kill_rate_cp_lower_bound(k, n, 0.95);
        const double theirs = cyber::seal::clopper_pearson_lower_bound(
            static_cast<std::uint32_t>(k), static_cast<std::uint32_t>(n), 0.05);
        std::printf("[d] CP95_LB(%d/%d) mine=%.12f seal=%.12f\n", k, n, mine, theirs);
        check(close_to(mine, theirs, 1e-9),
              "[d] CP95 lower bound agrees with cyber::seal for " + std::to_string(k) + "/" +
                  std::to_string(n));
    }
    check(cyber::metrology::adjusted_kill_rate_cp_lower_bound(0, 0, 0.95) == 0.0,
          "[d] CP95 lower bound of an empty set is 0 (NODATA, never a pass)");
    check(cyber::metrology::adjusted_kill_rate_cp_lower_bound(5, 4, 0.95) == 0.0,
          "[d] CP95 lower bound refuses killed > reachable");
}

/* ------------------------------------------------------------------ */
/* (e) gcov row semantics: -, #####/=====, missing lines, optimized    */
/* ------------------------------------------------------------------ */

/* One gcov row: count field, line number, source text. */
std::string gcov_row(const std::string& count, int lineno, const std::string& text) {
    return count + ": " + std::to_string(lineno) + ":" + text + "\n";
}

/* Drives the REAL coverage probe with a synthetic .gcov file. The coverage
 * command is configurable by design, so the fixture makes it seed exactly the
 * artefacts the probe consumes: a bogus .gcda (gcov fails on it and leaves the
 * seeded .gcov untouched) and a baseline binary. Mutants are still built from
 * the real source with the real compiler; the fixture's main returns 1 so every
 * reachable mutant is killed. */
cyber::metrology::MutationGateReport run_synthetic_gcov_gate(
    const fs::path& dir, const std::string& source, const std::string& gcov_rows,
    const std::vector<int>& changed, fs::path& src_out) {
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);
    const fs::path src = dir / "synthetic.cpp";
    write_text(src, source);
    const fs::path seed = dir / "seed.gcov";
    write_text(seed, gcov_row("-", 0, "Source:" + src.string()) + gcov_rows);

    cyber::metrology::MutationGateConfig cfg = base_config(src, dir / "work");
    cfg.changed_lines = changed;
    /* The coverage build keeps the project cwd, so the fixture names its seed
     * absolutely and routes its artefacts into the coverage dir through the
     * absolute {BIN} (dirname {BIN} == <work>/coverage). */
    cfg.coverage_compile_cmd_template =
        "d=$(dirname {BIN}); cp " + seed.string() + " \"$d/synthetic.gcov\" && "
        "printf x > \"$d/synthetic.gcda\" && "
        "printf '#!/bin/sh\\nexit 1\\n' > {BIN} && chmod +x {BIN}";
    cfg.coverage_test_cmd_template = "{BIN}";
    src_out = src;
    return cyber::metrology::run_diff_scoped_mutation_gate(cfg);
}

void test_gcov_no_code_rows(const fs::path& base) {
    const std::string source =
        "#include <cstdint>\n"                // 1
        "\n"                                 // 2
        "int a(int x) { return x + 1; }\n"    // 3
        "int b(int x) { return x * 2; }\n"    // 4
        "int c(int x) { return x - 3; }\n"    // 5
        "int d(int x) { return x + 4; }\n"    // 6
        "int main() { return 1; }\n";         // 7
    const int la = line_of(source, "int a");
    const int lb = line_of(source, "int b");
    const int lc = line_of(source, "int c");
    const int ld = line_of(source, "int d");
    const std::string rows =
        gcov_row("        5", la, "int a(int x) { return x + 1; }") +
        gcov_row("        -", lb, "int b(int x) { return x * 2; }") +
        gcov_row("    #####", lc, "int c(int x) { return x - 3; }") +
        gcov_row("    =====", ld, "int d(int x) { return x + 4; }");

    fs::path src;
    const cyber::metrology::MutationGateReport r =
        run_synthetic_gcov_gate(base / "gcov_rows", source, rows, {la, lb, lc, ld}, src);
    std::printf(
        "[e/-] coverage=%s total=%d compiled=%d killed=%d unreachable=%d excluded=%d "
        "adjusted=%.6f verdict=%s\n",
        r.coverage_status.c_str(), r.total_mutants, r.compiled_mutants, r.killed_mutants,
        r.unreachable_mutants, r.excluded_mutants, r.adjusted_kill_rate, r.verdict.c_str());

    check(r.coverage_status == "OK:no-code-lines=1",
          "[e/-] exactly one changed '-' row is counted separately as no_code_lines");
    check(r.total_mutants == 8 && r.compiled_mutants == 8,
          "[e/-] the 4 changed lines yield 8 mutants");
    check(r.killed_mutants == 2, "[e/-] only the covered line's 2 mutants are killed");
    check(r.unreachable_mutants == 4,
          "[e/-] ##### and ===== still count as reachable-but-not-executed (unreachable)");
    check(r.excluded_mutants == 6,
          "[e/-] the '-' mutants are excluded in addition to (not as) the unreachable ones");
    check(close_to(r.adjusted_kill_rate, 1.0, 1e-12),
          "[e/-] a '-' row does NOT zero the adjusted denominator");
    check(r.passed && r.verdict == "GREEN", "[e/-] the gate still passes on the covered line");

    int no_code = 0;
    int no_code_unreachable = 0;
    bool no_code_typed = true;
    for (const auto& m : r.mutants) {
        if (m.line_number != lb) continue;
        ++no_code;
        if (m.classification == "UNREACHABLE") ++no_code_unreachable;
        if (m.classification != "NO_CODE" || m.evidence != "NODATA:no-code-attributed")
            no_code_typed = false;
    }
    check(no_code == 2 && no_code_unreachable == 0,
          "[e/-] the '-' line's mutants are excluded from the unreachable set");
    check(no_code_typed, "[e/-] the '-' line's mutants carry NO_CODE/NODATA:no-code-attributed");

    int exec_false = 0;
    bool exec_false_typed = true;
    for (const auto& m : r.mutants) {
        if (m.line_number != lc && m.line_number != ld) continue;
        ++exec_false;
        if (m.classification != "UNREACHABLE" || m.evidence != "NODATA:line-not-covered")
            exec_false_typed = false;
    }
    check(exec_false == 4,
          "[e/#####] ##### and ===== lines still yield unreachable mutants");
    check(exec_false_typed,
          "[e/#####] unreachable evidence stays NODATA:line-not-covered");
}

void test_gcov_missing_line(const fs::path& base) {
    const std::string source =
        "#include <cstdint>\n"                // 1
        "\n"                                 // 2
        "int a(int x) { return x + 1; }\n"    // 3
        "int b(int x) { return x * 2; }\n"    // 4 (absent from the gcov file)
        "int c(int x) { return x - 3; }\n"    // 5
        "int d(int x) { return x + 4; }\n"    // 6
        "int main() { return 1; }\n";         // 7
    const int la = line_of(source, "int a");
    const int lb = line_of(source, "int b");
    const int lc = line_of(source, "int c");
    const int ld = line_of(source, "int d");
    const std::string rows =
        gcov_row("        5", la, "int a(int x) { return x + 1; }") +
        gcov_row("    #####", lc, "int c(int x) { return x - 3; }") +
        gcov_row("    =====", ld, "int d(int x) { return x + 4; }");

    fs::path src;
    const cyber::metrology::MutationGateReport r =
        run_synthetic_gcov_gate(base / "gcov_missing", source, rows, {la, lb, lc, ld}, src);
    std::printf("[e/miss] coverage=%s killed=%d unreachable=%d excluded=%d adjusted=%.6f "
                "verdict=%s\n",
                r.coverage_status.c_str(), r.killed_mutants, r.unreachable_mutants,
                r.excluded_mutants, r.adjusted_kill_rate, r.verdict.c_str());

    check(r.coverage_status == "NODATA:coverage-line-missing:lines=" + std::to_string(lb),
          "[e/miss] a changed line absent from the gcov file is typed NODATA:coverage-line-missing");
    check(r.unreachable_mutants == 4,
          "[e/miss] the missing line is NOT counted as unreachable");
    check(r.excluded_mutants == 6, "[e/miss] the missing line's mutants are excluded");

    int missing = 0;
    bool typed = true;
    for (const auto& m : r.mutants) {
        if (m.line_number != lb) continue;
        ++missing;
        if (m.classification != "COVERAGE_MISSING" ||
            m.evidence != "NODATA:coverage-line-missing")
            typed = false;
    }
    check(missing == 2, "[e/miss] the missing line's mutants are present and excluded");
    check(typed,
          "[e/miss] their evidence is COVERAGE_MISSING/NODATA:coverage-line-missing, never line-not-covered");
}

void test_gcov_optimized_attribution(const fs::path& base) {
    const std::string source =
        "#include <cstdint>\n"          // 1
        "\n"                           // 2
        "int opt(int x) {\n"           // 3 (entry line, the only attributed row)
        "    int y = x * 2;\n"         // 4
        "    return y + 1;\n"          // 5
        "}\n"                          // 6
        "int main() { return 1; }\n";   // 7
    const int l3 = line_of(source, "int opt");
    const int l4 = line_of(source, "int y = x * 2");
    const int l5 = line_of(source, "return y + 1");
    const std::string rows =
        gcov_row("        1", l3, "int opt(int x) {") +
        gcov_row("        -", l4, "    int y = x * 2;") +
        gcov_row("        -", l5, "    return y + 1;") +
        gcov_row("        -", l3 + 3, "}");

    fs::path src;
    const cyber::metrology::MutationGateReport r = run_synthetic_gcov_gate(
        base / "gcov_optimized", source, rows, {l4, l5}, src);
    std::printf(
        "[e/opt] coverage=%s total=%d killed=%d survived_covered=%d unreachable=%d "
        "excluded=%d adjusted=%.6f verdict=%s\n",
        r.coverage_status.c_str(), r.total_mutants, r.killed_mutants,
        r.survived_covered_mutants, r.unreachable_mutants, r.excluded_mutants,
        r.adjusted_kill_rate, r.verdict.c_str());

    check(r.coverage_status == "NODATA:coverage-optimized",
          "[e/opt] all-'-'-except-entry is reported as NODATA:coverage-optimized");
    check(r.verdict == "NODATA:coverage-optimized" && !r.passed,
          "[e/opt] the verdict is the typed NODATA instead of an adjusted denominator of zero");
    check(r.unreachable_mutants == 0,
          "[e/opt] the collapsed body lines are never classified unreachable");
    check(r.killed_mutants == 0 && r.survived_covered_mutants == 0,
          "[e/opt] no mutant of the collapsed function enters the adjusted denominator");
    bool all_no_code = !r.mutants.empty();
    for (const auto& m : r.mutants) {
        if (m.classification != "NO_CODE") all_no_code = false;
    }
    check(all_no_code, "[e/opt] every mutant of the collapsed function is NO_CODE");
}

void test_gcov_normal_attribution_control(const fs::path& base) {
    /* Negative control: a normal multi-line function (entry AND body rows
     * attributed, closing brace '-') must NOT be mistaken for the optimized
     * pathology. */
    const std::string source =
        "#include <cstdint>\n"        // 1
        "\n"                         // 2
        "int nrm(int x) {\n"         // 3
        "    int y = x + 1;\n"       // 4
        "    return y;\n"           // 5
        "}\n"                        // 6
        "int main() { return 1; }\n"; // 7
    const int l3 = line_of(source, "int nrm");
    const int l4 = line_of(source, "int y = x + 1");
    const int l5 = line_of(source, "return y;");
    const std::string rows =
        gcov_row("        1", l3, "int nrm(int x) {") +
        gcov_row("        1", l4, "    int y = x + 1;") +
        gcov_row("        1", l5, "    return y;") +
        gcov_row("        -", l3 + 3, "}");

    fs::path src;
    const cyber::metrology::MutationGateReport r = run_synthetic_gcov_gate(
        base / "gcov_normal", source, rows, {l4}, src);
    std::printf("[e/ctl] coverage=%s killed=%d adjusted=%.6f verdict=%s\n",
                r.coverage_status.c_str(), r.killed_mutants, r.adjusted_kill_rate,
                r.verdict.c_str());
    check(r.coverage_status == "OK",
          "[e/ctl] normal attribution (entry + body rows) is not flagged optimized");
    check(r.killed_mutants == 1 && r.passed && r.verdict == "GREEN",
          "[e/ctl] the normally attributed changed line is judged and killed");
}

/* REQ-31-13: the corpus runner goes through run_capture(), a shell-mediated
 * spawn. Its child must not inherit a parent SKIP_* escape hatch, while a
 * control variable survives. The test command appends its environment to a
 * log, so every baseline/mutant invocation is observed. */
void test_corpus_spawn_is_sanitized(const fs::path& base) {
    const fs::path dir = base / "corpus_env";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);

    const std::string source =
        "int unchanged(int x) { return x + 0; }\n"
        "int main() { return unchanged(1) == 1 ? 0 : 1; }\n";
    const fs::path src = dir / "corpus_env.cpp";
    write_text(src, source);
    const fs::path log = dir / "child_env.txt";

    ::setenv("SKIP_FOO", "1", 1);
    ::setenv("W7_CONTROL", "present", 1);

    cyber::metrology::MutationGateConfig cfg = base_config(src, dir / "work");
    cfg.changed_lines = {line_of(source, "int unchanged")};
    cfg.measure_coverage = false;
    cfg.corpus_inputs = {"1"};
    cfg.test_cmd_template = "env >> '" + log.string() + "'; {BIN}";

    const cyber::metrology::MutationGateReport r =
        cyber::metrology::run_diff_scoped_mutation_gate(cfg);

    ::unsetenv("SKIP_FOO");
    ::unsetenv("W7_CONTROL");

    std::ifstream in(log);
    const std::string child_env((std::istreambuf_iterator<char>(in)),
                                std::istreambuf_iterator<char>());
    check(r.total_mutants > 0, "[env] the fixture produced mutants");
    check(!child_env.empty(), "[env] the corpus child ran");
    check(child_env.rfind("SKIP_FOO=", 0) != 0 &&
              child_env.find("\nSKIP_FOO=") == std::string::npos,
          "[env] the corpus child does not inherit SKIP_FOO");
    check(child_env.find("W7_CONTROL=present") != std::string::npos,
          "[env] the corpus child keeps the control variable");
}

/* ------------------------------------------------------------------ */
/* (f) Proven equivalence leaves the adjusted denominator              */
/* ------------------------------------------------------------------ */

void test_proven_equivalent_excluded(const fs::path& base) {
    const fs::path dir = base / "proven_equiv";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);

    /* `return false;` -> `return 0;` in a bool function is the same statement
     * ([conv.bool]: 0 is false), so no test can ever kill it. `return true;`
     * -> `return 0;` is NOT equivalent: it must stay in the denominator as a
     * survivor. The oracle ignores both results, so every mutant survives and
     * only a proof - never the oracle - can separate them. */
    const std::string source =
        "bool flag_off(int x) { (void)x; return false; }\n"
        "bool flag_on(int x) { (void)x; return true; }\n"
        "int main() { (void)flag_off(1); (void)flag_on(1); return 0; }\n";
    const fs::path src = dir / "proven.cpp";
    write_text(src, source);

    cyber::metrology::MutationGateConfig cfg = base_config(src, dir / "work");
    cfg.changed_lines = {line_of(source, "bool flag_off"), line_of(source, "bool flag_on")};
    cfg.measure_coverage = false;
    cfg.corpus_inputs = {"1"};

    const cyber::metrology::MutationGateReport r =
        cyber::metrology::run_diff_scoped_mutation_gate(cfg);
    std::printf("[f] total=%d compiled=%d killed=%d survived=%d survived_covered=%d "
                "proven_eq=%d suspected_eq=%d raw=%.6f adjusted=%.6f verdict=%s\n",
                r.total_mutants, r.compiled_mutants, r.killed_mutants, r.survived_mutants,
                r.survived_covered_mutants, r.proven_equivalent_mutants,
                r.suspected_equivalent_mutants, r.kill_rate, r.adjusted_kill_rate,
                r.verdict.c_str());

    check(r.total_mutants == 4 && r.compiled_mutants == 4,
          "[f] the 2 changed lines yield 4 mutants, all compiled");
    check(r.killed_mutants == 0, "[f] the oracle observes nothing, nothing is killed");
    check(r.proven_equivalent_mutants == 1,
          "[f] exactly the bool false -> 0 survivor is proven equivalent");
    check(r.survived_covered_mutants == 3,
          "[f] the unproven survivors stay in the adjusted denominator");
    check(close_to(r.adjusted_kill_rate, 0.0, 1e-12) && !r.passed &&
              r.verdict == "RED:MUTATION_BELOW_85PCT",
          "[f] excluding an equivalent mutant does not fabricate kills");

    const cyber::metrology::MutantResult* proven = nullptr;
    const cyber::metrology::MutantResult* unproven = nullptr;
    for (const auto& m : r.mutants) {
        if (m.mutation_kind != "return") continue;
        if (m.line_number == line_of(source, "bool flag_off")) proven = &m;
        if (m.line_number == line_of(source, "bool flag_on")) unproven = &m;
    }
    check(proven != nullptr && proven->proven_equivalent &&
              proven->classification == "PROVEN_EQUIVALENT" && !proven->killed &&
              proven->evidence.rfind("PROVEN_EQUIVALENT:bool-return:false==0", 0) == 0,
          "[f] return false -> 0 is PROVEN_EQUIVALENT with the argument in its evidence");
    check(unproven != nullptr && !unproven->proven_equivalent &&
              unproven->classification == "SUSPECTED_EQUIVALENT" &&
              unproven->suspected_equivalent && !unproven->killed,
          "[f] return true -> 0 is only suspected, never excluded");
}

/* ------------------------------------------------------------------ */
/* (h) Coverage commands keep the project cwd                          */
/* ------------------------------------------------------------------ */

/* The coverage build/test commands are the project's own commands. They must
 * run from the project cwd so every relative path in them (test source,
 * include dir, prebuilt test binary) resolves exactly as in a normal build;
 * only the probe's artefacts are redirected into the coverage dir. The fixture
 * puts its gcov rows under a relative name, so it can only be read from the
 * project directory. */
void test_coverage_commands_keep_project_cwd(const fs::path& base) {
    const fs::path dir = base / "coverage_cwd";
    const fs::path project = dir / "project";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(project, ec);

    const std::string source =
        "#include <cstdint>\n"
        "int covered(int x) { return x + 1; }\n"
        "int main() { return 1; }\n";
    const fs::path src = project / "unit.cpp";
    write_text(src, source);
    write_text(project / "seed.gcov",
               gcov_row("-", 0, "Source:" + src.string()) +
                   gcov_row("        5", line_of(source, "int covered"),
                            "int covered(int x) { return x + 1; }"));

    cyber::metrology::MutationGateConfig cfg = base_config(src, dir / "work");
    cfg.changed_lines = {line_of(source, "int covered")};
    cfg.coverage_compile_cmd_template =
        "d=$(dirname {BIN}); cp seed.gcov \"$d/synthetic.gcov\" && "
        "printf x > \"$d/synthetic.gcda\" && "
        "printf '#!/bin/sh\\nexit 1\\n' > {BIN} && chmod +x {BIN}";
    cfg.coverage_test_cmd_template = "{BIN}";

    const fs::path saved = fs::current_path(ec);
    fs::current_path(project, ec);
    const cyber::metrology::MutationGateReport r =
        cyber::metrology::run_diff_scoped_mutation_gate(cfg);
    fs::current_path(saved, ec);

    std::printf("[cwd] coverage=%s killed=%d adjusted=%.6f verdict=%s\n",
                r.coverage_status.c_str(), r.killed_mutants, r.adjusted_kill_rate,
                r.verdict.c_str());
    check(r.coverage_status == "OK",
          "[cwd] coverage is measured when the command uses a path relative to the project cwd");
    check(r.killed_mutants == 2 && r.passed && r.verdict == "GREEN",
          "[cwd] the covered line's mutants are judged and killed");
}

/* A gcov row belongs to the target only when its Source is the SAME path.
 * Matching the basename suffix accepts tests/test_core.cpp as the coverage of
 * src/core/core.cpp, and then the target's changed lines look absent (or, with
 * overlapping line numbers, falsely covered). The decoy here is test_unit.cpp
 * for a target unit.cpp. */
void test_gcov_source_matches_exact_path(const fs::path& base) {
    const fs::path dir = base / "gcov_exact";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);

    const std::string source =
        "int a(int x) { return x + 1; }\n"
        "int main() { return 1; }\n";
    const fs::path src = dir / "unit.cpp";
    write_text(src, source);

    const fs::path seed = dir / "seed.gcov";
    write_text(seed, gcov_row("-", 0, "Source:" + (dir / "test_unit.cpp").string()) +
                         gcov_row("        5", line_of(source, "int a"), "int a(int x) { return x + 1; }"));

    cyber::metrology::MutationGateConfig cfg = base_config(src, dir / "work");
    cfg.changed_lines = {line_of(source, "int a")};
    cfg.coverage_compile_cmd_template =
        "d=$(dirname {BIN}); cp " + seed.string() + " \"$d/synthetic.gcov\" && "
        "printf x > \"$d/synthetic.gcda\" && "
        "printf '#!/bin/sh\\nexit 1\\n' > {BIN} && chmod +x {BIN}";
    cfg.coverage_test_cmd_template = "{BIN}";

    const cyber::metrology::MutationGateReport r =
        cyber::metrology::run_diff_scoped_mutation_gate(cfg);
    std::printf("[e/exact] coverage=%s verdict=%s\n", r.coverage_status.c_str(),
                r.verdict.c_str());
    check(r.coverage_status == "NODATA:coverage-unmeasurable:no-gcov-for-source",
          "[e/exact] a gcov file whose basename merely matches is not the target's coverage");
}

/* A survivor with no differential corpus is not a suspected equivalent:
 * absence of a distinguishing test is typed NODATA, and the mutant stays in
 * the adjusted denominator. Only a corpus that actually ran and failed to
 * distinguish earns the SUSPECTED_EQUIVALENT label (pinned in [b]). */
void test_no_corpus_is_not_equivalent_evidence(const fs::path& base) {
    const fs::path dir = base / "no_corpus";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);

    const std::string source =
        "int unchecked(int x) { return x * 2; }\n"
        "int main() { (void)unchecked(3); return 0; }\n";
    const fs::path src = dir / "nocorpus.cpp";
    write_text(src, source);

    cyber::metrology::MutationGateConfig cfg = base_config(src, dir / "work");
    cfg.changed_lines = {line_of(source, "int unchecked")};
    cfg.measure_coverage = false;
    cfg.corpus_inputs = {};

    const cyber::metrology::MutationGateReport r =
        cyber::metrology::run_diff_scoped_mutation_gate(cfg);
    std::printf("[h] killed=%d survived_covered=%d suspected_eq=%d adjusted=%.6f verdict=%s\n",
                r.killed_mutants, r.survived_covered_mutants,
                r.suspected_equivalent_mutants, r.adjusted_kill_rate, r.verdict.c_str());

    check(r.killed_mutants == 0 && r.survived_covered_mutants == 2,
          "[h] both uncovered-by-oracle mutants stay in the adjusted denominator");
    check(r.suspected_equivalent_mutants == 0,
          "[h] no corpus means no equivalence suspicion");
    bool typed = true;
    for (const auto& m : r.mutants) {
        if (m.killed || !m.compiled) continue;
        if (m.suspected_equivalent || m.classification != "SURVIVED_COVERED" ||
            m.evidence.rfind("NODATA:", 0) != 0) {
            typed = false;
        }
    }
    check(typed, "[h] survivors are SURVIVED_COVERED with typed NODATA evidence");
}

void test_no_mutable_lines_scope(const fs::path& base) {
    const fs::path dir = base / "no_mutable_scope";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);

    /* A diff scope that lands only on a preprocessor line and a comment has
     * nothing to mutate. It must stay RED (never a pass) but say WHY, so a
     * non-substantive diff is not mistaken for a verifier failure. */
    const std::string source =
        "#include <cstdint>\n"
        "// a comment-only changed line\n"
        "int f(int x) { return x + 1; }\n";
    const fs::path src = dir / "scope.cpp";
    write_text(src, source);

    {
        cyber::metrology::MutationGateConfig cfg = base_config(src, dir / "work");
        cfg.measure_coverage = false;
        cfg.changed_lines = {line_of(source, "#include"), line_of(source, "// a comment")};
        const cyber::metrology::MutationGateReport r =
            cyber::metrology::run_diff_scoped_mutation_gate(cfg);
        std::printf("[g] no-mutable-lines scope_lines=%d mutable_lines=%d total=%d "
                    "compiled=%d verdict=%s\n",
                    r.scope_lines, r.mutable_lines, r.total_mutants, r.compiled_mutants,
                    r.verdict.c_str());
        check(r.scope_lines == 2 && r.mutable_lines == 0 && r.total_mutants == 0,
              "[g] a preprocessor/comment scope yields no mutant and is accounted");
        check(!r.passed && r.verdict == "RED:NO_MUTANTS:no-mutable-lines",
              "[g] no mutable line keeps RED and carries its typed cause");
    }

    /* Mutants that exist but cannot compile are a different RED: the scope was
     * mutable, the verifier/build was not usable. */
    {
        cyber::metrology::MutationGateConfig cfg = base_config(src, dir / "work_bad_compile");
        cfg.measure_coverage = false;
        cfg.changed_lines = {line_of(source, "int f")};
        cfg.compile_cmd_template = "false";
        const cyber::metrology::MutationGateReport r =
            cyber::metrology::run_diff_scoped_mutation_gate(cfg);
        std::printf("[g] no-compiled-mutants scope_lines=%d mutable_lines=%d total=%d "
                    "compiled=%d verdict=%s\n",
                    r.scope_lines, r.mutable_lines, r.total_mutants, r.compiled_mutants,
                    r.verdict.c_str());
        check(r.scope_lines == 1 && r.mutable_lines == 1 && r.total_mutants > 0,
              "[g] a mutable line generates mutants even when none compiles");
        check(!r.passed && r.verdict == "RED:NO_MUTANTS:no-compiled-mutants",
              "[g] generated-but-uncompilable mutants carry their own typed cause");
    }

    /* An unreadable source is typed absence, never NO_MUTANTS. */
    {
        cyber::metrology::MutationGateConfig cfg = base_config(dir / "absent.cpp", dir / "work_absent");
        cfg.measure_coverage = false;
        const cyber::metrology::MutationGateReport r =
            cyber::metrology::run_diff_scoped_mutation_gate(cfg);
        check(!r.passed && r.verdict.rfind("NODATA:source-unreadable:", 0) == 0,
              "[g] an unreadable source is NODATA:source-unreadable, not NO_MUTANTS");
    }
}

/* ------------------------------------------------------------------ */
/* (i) Debug trace: bounded source text + applied operator             */
/* ------------------------------------------------------------------ */

void test_debug_mutant_capture(const fs::path& base) {
    const fs::path dir = base / "debug_capture";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);

    const std::string source =
        "int checked(int x) { return x + 1; }\n"
        "int main() { return checked(5) == 6 ? 0 : 1; }\n";
    const fs::path src = dir / "debug.cpp";
    write_text(src, source);
    const int line = line_of(source, "int checked");

    cyber::metrology::MutationGateConfig cfg = base_config(src, dir / "work");
    cfg.changed_lines = {line};
    cfg.measure_coverage = false;

    std::string captured;
    ::setenv("CYBER_MUT_DEBUG", "1", 1);
    {
        StderrCapture cap(dir / "debug.stderr");
        (void)cyber::metrology::run_diff_scoped_mutation_gate(cfg);
        captured = cap.stop();
    }
    ::unsetenv("CYBER_MUT_DEBUG");

    std::printf("[debug] captured_bytes=%zu\n", captured.size());
    check(captured.find("line=" + std::to_string(line)) != std::string::npos,
          "[debug] the 1-based mutant line number is printed");
    check(captured.find("op=\"+ -> -\"") != std::string::npos,
          "[debug] the applied operator (+ -> -) is printed");
    check(captured.find("src=\"int checked(int x) { return x + 1; }\"") != std::string::npos,
          "[debug] the exact bounded source line text is printed");

    /* The trace is debug-only: without the env var stderr carries no [mut]. */
    std::string quiet;
    {
        StderrCapture cap(dir / "quiet.stderr");
        (void)cyber::metrology::run_diff_scoped_mutation_gate(cfg);
        quiet = cap.stop();
    }
    check(quiet.find("[mut]") == std::string::npos,
          "[debug] the mutation trace is debug-only (no [mut] without CYBER_MUT_DEBUG)");
}

/* ------------------------------------------------------------------ */
/* (k) Mull/LLVM-IR presence probe: CW_MULL_BINARY_PRESENT             */
/* ------------------------------------------------------------------ */

void make_executable(const fs::path& path, const std::string& text) {
    write_text(path, text);
    std::error_code ec;
    fs::permissions(path, fs::perms::owner_exec, fs::perm_options::add, ec);
}

std::string read_text_file(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)),
                       std::istreambuf_iterator<char>());
}

void test_mull_probe(const fs::path& base) {
    const fs::path dir = base / "mull_probe";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir / "bin", ec);

    const fs::path fake = dir / "bin" / "mull";
    make_executable(fake, "#!/bin/sh\necho 'mull 0.39.1-test'\n");

    /* Positive control: an explicit path is authoritative. */
    const auto direct = cyber::metrology::probe_mull_binary(fake.string());
    std::printf("[k] explicit found=%d status=%s version=%s sha=%s\n", direct.found ? 1 : 0,
                direct.status.c_str(), direct.version.c_str(), direct.binary_sha256.c_str());
    check(direct.found && direct.binary_path == fake.string(),
          "[k] an explicit Mull path is resolved");
    check(direct.status == "OK:mull-binary-present",
          "[k] a present binary is OK:mull-binary-present");
    check(direct.cutwire == "CW_MULL_BINARY_PRESENT", "[k] the probe answers its cut-wire");
    check(direct.version == "mull 0.39.1-test",
          "[k] the version line is the binary's own output");
    check(direct.binary_sha256 == cyber::core::sha256_hex(read_text_file(fake)),
          "[k] the receipt binds the binary bytes by SHA-256");
    check(direct.in_tree_mutator == "source-level",
          "[k] the in-tree mutator is labelled source-level, never mull");

    /* Deterministic: the same inputs yield the same row. */
    const auto again = cyber::metrology::probe_mull_binary(fake.string());
    check(again.status == direct.status && again.version == direct.version &&
              again.binary_sha256 == direct.binary_sha256,
          "[k] the probe is deterministic");

    /* Absent: the typed NODATA, never a pass and never a hash of nothing. */
    const auto absent = cyber::metrology::probe_mull_binary((dir / "missing" / "mull").string());
    check(!absent.found && absent.status == "NODATA:mull-not-installed",
          "[k] a missing binary is NODATA:mull-not-installed");
    check(absent.binary_path.empty() && absent.binary_sha256.empty() && absent.version.empty(),
          "[k] absence carries no path/version/hash");
    check(absent.in_tree_mutator == "source-level",
          "[k] absence still never relabels the source-level mutator as Mull");

    const char* old_path_env = std::getenv("PATH");
    const std::string saved_path = old_path_env != nullptr ? old_path_env : "";
    const bool had_path = old_path_env != nullptr;
    ::setenv("PATH", (dir / "bin").string().c_str(), 1);

    /* An explicit path is authoritative: a broken one never falls back to a
     * mull that PATH would have found. */
    const auto broken = cyber::metrology::probe_mull_binary((dir / "missing" / "mull").string());
    check(!broken.found && broken.status == "NODATA:mull-not-installed" &&
              broken.detail == "explicit-path-not-executable",
          "[k] a set-but-unusable explicit path never falls back to PATH");

    /* PATH scan: deterministic left-to-right; llvm-lit is auxiliary only. */
    const fs::path lit = dir / "bin" / "llvm-lit";
    make_executable(lit, "#!/bin/sh\necho 'llvm-lit 20.0.0-test'\n");
    const auto scanned = cyber::metrology::probe_mull_binary();
    check(scanned.found && scanned.binary_path == fake.string(),
          "[k] PATH scan finds mull");
    check(scanned.llvm_lit_path == lit.string(), "[k] PATH scan resolves llvm-lit too");

    fs::remove(fake, ec);
    const auto lit_only = cyber::metrology::probe_mull_binary();
    check(!lit_only.found && lit_only.status == "NODATA:mull-not-installed",
          "[k] llvm-lit alone is not Mull");
    check(lit_only.llvm_lit_path == lit.string(),
          "[k] llvm-lit is still reported as auxiliary");

    /* The env override is authoritative like an explicit path. */
    make_executable(fake, "#!/bin/sh\necho 'mull 0.39.1-test'\n");
    ::setenv("CYBER_MULL_BINARY", fake.string().c_str(), 1);
    ::unsetenv("PATH");
    const auto from_env = cyber::metrology::probe_mull_binary();
    check(from_env.found && from_env.binary_path == fake.string(),
          "[k] $CYBER_MULL_BINARY is authoritative without PATH");
    ::unsetenv("CYBER_MULL_BINARY");

    if (had_path) ::setenv("PATH", saved_path.c_str(), 1);
    else ::unsetenv("PATH");
}

/* ------------------------------------------------------------------ */
/* (j) Refused P5 candidate preservation + manifest                    */
/* ------------------------------------------------------------------ */

void test_candidate_preservation(const fs::path& base) {
    const fs::path dir = base / "preserve";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);

    const std::string candidate =
        "int unchecked(int x) { return x * 2; }\n"
        "int main() { (void)unchecked(3); return 0; }\n";
    const std::string baseline =
        "int unchecked(int x) { return x; }\n"
        "int main() { (void)unchecked(3); return 0; }\n";
    const fs::path src = dir / "candidate.cpp";
    write_text(src, candidate);
    const int line = line_of(candidate, "int unchecked");

    cyber::metrology::MutationGateConfig cfg = base_config(src, dir / "work");
    cfg.changed_lines = {line};
    cfg.measure_coverage = false;

    const cyber::metrology::MutationGateReport report =
        cyber::metrology::run_diff_scoped_mutation_gate(cfg);
    std::printf("[preserve] verdict=%s killed=%d survived_covered=%d passed=%d\n",
                report.verdict.c_str(), report.killed_mutants,
                report.survived_covered_mutants, report.passed ? 1 : 0);
    check(!report.passed && report.verdict == "RED:MUTATION_BELOW_85PCT",
          "[preserve] the fixture gate is refused");

    const std::string kept = cyber::metrology::preserve_mutation_candidate(
        cfg, report, "unchecked", candidate, baseline, (dir / "receipts").string());
    check(!kept.empty(), "[preserve] the refused candidate is preserved");
    const fs::path kept_dir(kept);
    check(fs::is_regular_file(kept_dir / "candidate.cpp"),
          "[preserve] the candidate copy exists");
    check(fs::is_regular_file(kept_dir / "baseline.cpp"),
          "[preserve] the baseline copy exists");
    check(kept_dir.string().find("/pipeline_cycle_mut/") != std::string::npos,
          "[preserve] the receipt shape is <root>/pipeline_cycle_mut/<run>");

    std::ifstream in(kept_dir / "candidate.cpp", std::ios::binary);
    const std::string saved((std::istreambuf_iterator<char>(in)),
                            std::istreambuf_iterator<char>());
    check(saved == candidate, "[preserve] the preserved candidate is byte-exact");

    std::ifstream min(kept_dir / "manifest.txt", std::ios::binary);
    const std::string manifest((std::istreambuf_iterator<char>(min)),
                               std::istreambuf_iterator<char>());
    const std::string sha = cyber::core::sha256_hex(candidate);
    check(manifest.find("candidate_sha256=" + sha) != std::string::npos,
          "[preserve] the manifest binds the candidate SHA-256");
    check(manifest.find("target_symbol=unchecked") != std::string::npos,
          "[preserve] the manifest records the target symbol");
    check(manifest.find("survivor_line=" + std::to_string(line)) != std::string::npos,
          "[preserve] the manifest lists the survivor line");
    size_t survivor_rows = 0;
    for (size_t pos = 0;
         (pos = manifest.find("survivor_line=", pos)) != std::string::npos;
         pos += std::string("survivor_line=").size()) {
        ++survivor_rows;
    }
    check(survivor_rows == 1, "[preserve] survivor lines are unique in the manifest");
    check(manifest.find("adjusted_kill_rate=0.000000") != std::string::npos,
          "[preserve] the manifest records the adjusted kill rate");
    check(manifest.find("mutation_engine=source-level") != std::string::npos,
          "[preserve] the receipt labels the mutation engine source-level");
    check(manifest.find("mutation_engine=mull") == std::string::npos,
          "[preserve] the receipt never claims Mull");
    check(manifest.find("status=PRESERVED") != std::string::npos,
          "[preserve] the manifest carries a PRESERVED status");

    /* The existing secret screen runs on the copy: a key never reaches disk. */
    const std::string with_secret = candidate + "// sk-abcdefghijklmnop\n";
    const std::string kept2 = cyber::metrology::preserve_mutation_candidate(
        cfg, report, "unchecked", with_secret, baseline, (dir / "receipts").string());
    check(!kept2.empty(), "[preserve] a secret-bearing candidate is still preserved");
    std::ifstream in2(fs::path(kept2) / "candidate.cpp", std::ios::binary);
    const std::string saved2((std::istreambuf_iterator<char>(in2)),
                             std::istreambuf_iterator<char>());
    check(saved2.find("sk-abcdefghijklmnop") == std::string::npos,
          "[preserve] the secret is never written to the preserved copy");
    check(saved2.find("[REDACTED:api_key]") != std::string::npos,
          "[preserve] the preserved copy carries the redaction marker");
}

/* ------------------------------------------------------------------ */
/* (l) LLVM-IR semantic mutation engine                                 */
/* ------------------------------------------------------------------ */

void test_ir_mutation_generation() {
    const std::string ir =
        "; ModuleID = 'fixture.c'\n"
        "declare i32 @external(i32)\n"
        "define i32 @f(i32 %x) {\n"
        "entry:\n"
        "  %c = icmp sgt i32 %x, 10\n"
        "  br i1 %c, label %a, label %b\n"
        "a:\n"
        "  %m = mul nsw i32 %x, 2\n"
        "  ret i32 %m\n"
        "b:\n"
        "  %s = add i32 %x, 3\n"
        "  ret i32 %s\n"
        "}\n"
        "!0 = !{i32 1}\n";

    const auto muts = cyber::metrology::generate_ir_mutations(ir);
    std::printf("[ir] generated=%zu\n", muts.size());
    check(!muts.empty(), "[ir] a real function body yields semantic mutants");
    bool ids_sequential = true;
    bool attributed = true;
    for (size_t i = 0; i < muts.size(); ++i) {
        ids_sequential = ids_sequential && muts[i].id == static_cast<int>(i) + 1;
        attributed = attributed && muts[i].function == "f";
        check(muts[i].before != muts[i].after, "[ir] every mutant actually changes its line");
        check(!muts[i].evidence.empty(), "[ir] every mutant carries typed evidence");
    }
    check(ids_sequential, "[ir] ids are assigned in line order from 1");
    check(attributed, "[ir] every mutant is attributed to its enclosing define");

    auto find_kind = [&muts](const std::string& kind) -> const cyber::metrology::IrMutation* {
        for (const auto& m : muts) {
            if (m.kind == kind) return &m;
        }
        return nullptr;
    };
    const auto* icmp = find_kind("icmp-predicate");
    check(icmp != nullptr && icmp->before.find("icmp sgt") != std::string::npos &&
              icmp->after.find("icmp sle") != std::string::npos,
          "[ir] icmp sgt is mutated to its logical inverse sle");
    check(icmp != nullptr && icmp->evidence == "sgt -> sle",
          "[ir] the icmp evidence names the predicate pair");

    const auto* br = find_kind("branch-swap");
    check(br != nullptr && br->before.find("label %a, label %b") != std::string::npos &&
              br->after.find("label %b, label %a") != std::string::npos,
          "[ir] a conditional branch exchanges its successors");

    int binary_ops = 0;
    bool mul_to_add = false;
    bool add_to_sub = false;
    for (const auto& m : muts) {
        if (m.kind != "binary-op") continue;
        ++binary_ops;
        mul_to_add = mul_to_add || (m.before.find(" mul ") != std::string::npos &&
                                    m.after.find(" add ") != std::string::npos);
        add_to_sub = add_to_sub || (m.before.find(" add ") != std::string::npos &&
                                    m.after.find(" sub ") != std::string::npos);
    }
    check(binary_ops == 2, "[ir] both binary operators are mutated exactly once");
    check(mul_to_add, "[ir] mul is replaced by a same-signature add");
    check(add_to_sub, "[ir] add is replaced by a same-signature sub");

    int return_zero = 0;
    for (const auto& m : muts) {
        if (m.kind != "return-zero") continue;
        ++return_zero;
        check(m.after.find("ret i32 0") != std::string::npos,
              "[ir] an integer return is mutated to zero");
    }
    check(return_zero == 2, "[ir] both integer returns are mutated");

    /* Declarations, metadata and already-zero returns are not mutation sites. */
    bool touched_outside = false;
    for (const auto& m : muts) {
        touched_outside = touched_outside || m.before.find("declare ") != std::string::npos ||
                          m.before.find("!0 =") != std::string::npos;
    }
    check(!touched_outside, "[ir] declarations and metadata are never mutated");

    /* Determinism: identical text, identical mutant list. */
    const auto again = cyber::metrology::generate_ir_mutations(ir);
    bool same = again.size() == muts.size();
    for (size_t i = 0; same && i < muts.size(); ++i) {
        same = again[i].id == muts[i].id && again[i].kind == muts[i].kind &&
               again[i].before == muts[i].before && again[i].after == muts[i].after;
    }
    check(same, "[ir] generation is deterministic");

    check(cyber::metrology::generate_ir_mutations("").empty(),
          "[ir] an empty module yields no mutants (typed NODATA downstream)");
}

void test_ir_toolchain_probe(const fs::path& base) {
    const fs::path dir = base / "ir_probe";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);

    /* An explicit path is authoritative: a missing one never falls back to a
     * clang that PATH would have found. */
    const std::string missing_clang = (dir / "missing" / "clang").string();
    const auto missing = cyber::metrology::probe_ir_toolchain(missing_clang);
    std::printf("[ir] probe missing status=%s\n", missing.status.c_str());
    check(!missing.available, "[ir] a missing explicit clang is not available");
    check(missing.clang_path == missing_clang,
          "[ir] the explicit path is recorded verbatim, no PATH fallback");
    check(missing.status.rfind("NODATA:llvm-tools-not-installed", 0) == 0,
          "[ir] missing tools are the typed NODATA, never a fake pass");

    const auto host = cyber::metrology::probe_ir_toolchain();
    std::printf("[ir] host status=%s clang=%s version=%s\n", host.status.c_str(),
                host.clang_path.c_str(), host.clang_version.c_str());
    if (host.available) {
        check(fs::exists(host.clang_path) && fs::exists(host.opt_path) &&
                  fs::exists(host.llc_path),
              "[ir] every resolved host tool exists");
        check(!host.clang_version.empty() && host.clang_version != "unknown",
              "[ir] the toolchain row carries the compiler's own version line");
    } else {
        check(host.status.rfind("NODATA:", 0) == 0,
              "[ir] an unavailable host is typed NODATA, not an error claim");
    }
}

void test_ir_mutation_gate(const fs::path& base) {
    const fs::path dir = base / "ir_gate";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);

    const fs::path unit = dir / "unit.c";
    write_text(unit,
               "int classify(int x) {\n"
               "    if (x > 10) return 1;\n"
               "    if (x == 0) return 2;\n"
               "    return x + 3;\n"
               "}\n"
               "int untested(int x) { return x * 2; }\n");
    const fs::path oracle = dir / "oracle.c";
    write_text(oracle,
               "int classify(int x);\n"
               "int untested(int x);\n"
               "int main(void) {\n"
               "    if (classify(20) != 1) return 1;\n"
               "    if (classify(0) != 2) return 1;\n"
               "    if (classify(5) != 8) return 1;\n"
               "    if (untested(4) != 8) return 1;\n"
               "    return 0;\n"
               "}\n");
    const fs::path weak_oracle = dir / "weak_oracle.c";
    write_text(weak_oracle, "int main(void) { return 0; }\n");

    cyber::metrology::IrMutationGateConfig cfg;
    cfg.source_file = unit.string();
    cfg.oracle_file = oracle.string();
    cfg.work_dir = (dir / "work").string();
    cfg.test_cmd_template = "{BIN}";
    cfg.producer_plane = "ir_mutation_generator";
    cfg.judge_plane = "oracle_runner";

    const auto host = cyber::metrology::probe_ir_toolchain();
    if (!host.available) {
        /* No LLVM toolchain: the gate must say so, not fake a measurement. */
        const auto report = cyber::metrology::run_ir_mutation_gate(cfg);
        check(report.verdict.rfind("NODATA:llvm-tools-not-installed", 0) == 0,
              "[ir] no toolchain -> typed NODATA verdict");
        check(report.mutants.empty() && report.receipt_sha256.empty(),
              "[ir] no toolchain -> no invented mutants or receipt");
        return;
    }

    const auto strong = cyber::metrology::run_ir_mutation_gate(cfg);
    std::printf("[ir] strong verdict=%s generated=%d total=%d valid=%d compiled=%d killed=%d "
                "survived=%d rate=%.4f ir_sha=%s receipt=%s\n",
                strong.verdict.c_str(), strong.generated_mutants, strong.total_mutants,
                strong.valid_mutants, strong.compiled_mutants, strong.killed_mutants,
                strong.survived_mutants, strong.kill_rate, strong.ir_sha256.c_str(),
                strong.receipt_sha256.c_str());
    check(strong.toolchain_status == "OK:llvm-toolchain",
          "[ir] the gate records the real toolchain status");
    check(strong.ir_sha256.size() == 64, "[ir] the baseline IR is bound by SHA-256");
    check(strong.source_sha256.size() == 64,
          "[ir] the fixture source is bound by SHA-256 independently of its path");
    check(strong.generated_mutants > 0, "[ir] the fixture yields semantic mutants");
    check(strong.total_mutants == strong.generated_mutants,
          "[ir] an unbounded run judges every generated mutant");
    check(strong.valid_mutants == strong.total_mutants,
          "[ir] every generated mutant is valid LLVM IR");
    check(strong.compiled_mutants == strong.total_mutants,
          "[ir] every valid mutant compiles and links against the oracle");
    check(strong.killed_mutants >= 4,
          "[ir] a real oracle kills real IR mutants (got " +
              std::to_string(strong.killed_mutants) + ")");
    check(strong.kill_rate > 0.0 && strong.receipt_sha256.size() == 64,
          "[ir] the report carries a non-zero rate and a SHA-bound receipt");

    /* Two-sided bite: the same mutants against a no-op oracle survive. */
    cyber::metrology::IrMutationGateConfig weak = cfg;
    weak.oracle_file = weak_oracle.string();
    const auto weak_report = cyber::metrology::run_ir_mutation_gate(weak);
    std::printf("[ir] weak verdict=%s killed=%d survived=%d rate=%.4f\n",
                weak_report.verdict.c_str(), weak_report.killed_mutants,
                weak_report.survived_mutants, weak_report.kill_rate);
    check(weak_report.total_mutants == strong.total_mutants,
          "[ir] the same source yields the same mutant set for both oracles");
    check(weak_report.killed_mutants == 0,
          "[ir] a no-op oracle kills nothing, so no kill is credited to the harness");
    check(weak_report.survived_mutants == weak_report.total_mutants,
          "[ir] every mutant survives a no-op oracle");
    check(weak_report.verdict == "RED:MUTATION_BELOW_85PCT",
          "[ir] a surviving mutant set is RED, never GREEN");
    check(strong.killed_mutants > weak_report.killed_mutants,
          "[ir] the strong oracle bites where the weak one cannot");

    /* Determinism of the whole gate: same source, same IR, same receipt. */
    const auto strong_again = cyber::metrology::run_ir_mutation_gate(cfg);
    check(strong_again.ir_sha256 == strong.ir_sha256,
          "[ir] re-running on the same source yields the same IR hash");
    check(strong_again.receipt_sha256 == strong.receipt_sha256,
          "[ir] re-running on the same source yields the same receipt");

    /* Path-hermetic IR: the same bytes in a different scratch tree yield the
     * same IR hash (the fixture directory is mapped away). */
    const fs::path copy_dir = dir / "copy";
    fs::create_directories(copy_dir, ec);
    write_text(copy_dir / "unit.c", read_text_file(unit));
    write_text(copy_dir / "oracle.c", read_text_file(oracle));
    cyber::metrology::IrMutationGateConfig copied = cfg;
    copied.source_file = (copy_dir / "unit.c").string();
    copied.oracle_file = (copy_dir / "oracle.c").string();
    copied.work_dir = (copy_dir / "work").string();
    copied.max_mutants = 1; // only the baseline IR hash matters here
    const auto copied_report = cyber::metrology::run_ir_mutation_gate(copied);
    check(copied_report.ir_sha256 == strong.ir_sha256,
          "[ir] the IR hash depends on the source content, not on its directory");

    /* A bounded run is never mistaken for the whole set. */
    cyber::metrology::IrMutationGateConfig bounded = cfg;
    bounded.max_mutants = 2;
    const auto bounded_report = cyber::metrology::run_ir_mutation_gate(bounded);
    check(bounded_report.total_mutants == 2 &&
              bounded_report.generated_mutants == strong.generated_mutants,
          "[ir] max_mutants truncates the run but keeps the generated count");

    /* Producer == judge is refused before any measurement. */
    cyber::metrology::IrMutationGateConfig self = cfg;
    self.judge_plane = self.producer_plane;
    const auto self_report = cyber::metrology::run_ir_mutation_gate(self);
    check(self_report.verdict == "RED:SELF_GRADING" && self_report.mutants.empty(),
          "[ir] producer == judge is RED:SELF_GRADING");

    /* Explicit missing tools: typed NODATA even though PATH has a toolchain. */
    cyber::metrology::IrMutationGateConfig no_tools = cfg;
    no_tools.clang_path = (dir / "missing" / "clang").string();
    const auto no_tools_report = cyber::metrology::run_ir_mutation_gate(no_tools);
    check(no_tools_report.verdict.rfind("NODATA:llvm-tools-not-installed", 0) == 0,
          "[ir] an unusable explicit toolchain is typed NODATA");
    check(no_tools_report.mutants.empty(),
          "[ir] no mutants are generated without the toolchain");
}

void test_mull_adapter(const fs::path& base) {
    const fs::path dir = base / "mull_adapter";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir / "bin", ec);

    cyber::metrology::MullAdapterConfig cfg;
    cfg.test_binary = (dir / "test.bin").string();
    cfg.report_dir = (dir / "report").string();
    cfg.mull_path = (dir / "missing" / "mull").string();

    const auto absent = cyber::metrology::plan_mull_mutation(cfg);
    check(!absent.available && absent.status == "NODATA:mull-not-installed",
          "[ir] the Mull adapter fails closed when Mull is absent");
    check(absent.argv.empty(), "[ir] an absent Mull yields no runnable argv");

    const fs::path fake = dir / "bin" / "mull";
    make_executable(fake, "#!/bin/sh\necho 'mull 0.39.1-test'\n");
    cfg.mull_path = fake.string();
    const auto plan = cyber::metrology::plan_mull_mutation(cfg);
    std::printf("[ir] mull plan status=%s argv0=%s\n", plan.status.c_str(),
                plan.argv.empty() ? "" : plan.argv.front().c_str());
    check(plan.available && plan.status == "OK:mull-plan",
          "[ir] a present Mull yields a plan");
    check(!plan.argv.empty() && plan.argv.front() == fake.string(),
          "[ir] the plan drives the resolved Mull binary");
    check(plan.argv.back() == cfg.test_binary,
          "[ir] the plan targets the instrumented test binary");
    check(plan.detail == "plan-only:not-an-execution-receipt",
          "[ir] the plan never claims to be an execution receipt");
    const auto again = cyber::metrology::plan_mull_mutation(cfg);
    check(again.argv == plan.argv && again.binary_sha256 == plan.binary_sha256,
          "[ir] the Mull plan is deterministic");
}

} // namespace

int main() {
    const fs::path base = g_scratch / "cyber_diff_mutator_w2";
    std::error_code ec;
    fs::create_directories(base, ec);

    test_reachability_and_adjusted_denominator(base);
    test_determinism_equivalence_and_kills(base);
    test_bar_boundary_report(base);
    test_kill_rate_bar();
    test_cp95_lower_bound();
    test_gcov_no_code_rows(base);
    test_gcov_missing_line(base);
    test_gcov_optimized_attribution(base);
    test_gcov_normal_attribution_control(base);
    test_corpus_spawn_is_sanitized(base);
    test_proven_equivalent_excluded(base);
    test_coverage_commands_keep_project_cwd(base);
    test_gcov_source_matches_exact_path(base);
    test_no_corpus_is_not_equivalent_evidence(base);
    test_no_mutable_lines_scope(base);
    test_debug_mutant_capture(base);
    test_mull_probe(base);
    test_candidate_preservation(base);
    test_ir_mutation_generation();
    test_ir_toolchain_probe(base);
    test_ir_mutation_gate(base);
    test_mull_adapter(base);

    std::printf("TEST_DIFF_MUTATOR checks=%d failed=%d\n", g_checks, g_failed);
    return g_failed == 0 ? 0 : 1;
}
