#include <cstdio>
#include <filesystem>
#include <fstream>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include "cyber/plan_gaps.hpp"

#include "scratch_root.hpp"
#include "harness_root.hpp"

namespace fs = std::filesystem;
using cyber::gaps::GoalCandidate;
using cyber::gaps::PlanGap;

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
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
}

std::string fixture_register(bool malformed) {
    std::string text =
        "# Fixture register\n"
        "\n"
        "## 3. Per-plan summary\n"
        "\n"
        "| Plan | Name | Total | IMPL | PART | TGT | ND | weighted % | strict % |\n"
        "|---|---|---|---|---|---|---|---|---|\n"
        "| 01 | FIXTURE | 4 | 1 | 1 | 1 | 1 | 50.0% | 25.0% |\n"
        "\n"
        "## 4. Per-plan register\n"
        "\n"
        "### Plan 01 — FIXTURE-PLAN\n"
        "\n"
        "| ID | Class | Evidence | Note |\n"
        "|---|---|---|---|\n"
        "| REQ-F-01 | IMPL | `src/control/plan_gaps.cpp:10` | implemented thing |\n"
        "| REQ-F-02 | PART | `src/control/plan_gaps.cpp` | partial thing |\n"
        "| REQ-F-03 | TGT | - | named mechanisms absent: FOO |\n"
        "| REQ-F-04 | ND | - | only generic prose terms matched |\n";
    if (malformed) {
        text += "| REQ-F-05 | BOGUS | - | not a register class |\n";
    }
    return text;
}

PlanGap make_gap(const std::string& id, const std::string& plan, const std::string& status,
                 const std::string& target_file = {}) {
    PlanGap gap;
    gap.id = id;
    gap.plan = plan;
    gap.req_id = id;
    gap.title = "title " + id;
    gap.status = status;
    gap.target_file = target_file;
    gap.severity = "none";
    return gap;
}

GoalCandidate make_candidate(const std::string& id, const std::string& file,
                             const std::string& symbol) {
    GoalCandidate c;
    c.goal_id = id;
    c.statement = "statement";
    c.master_plane = "NODATA:plane-unmapped";
    c.owning_plan = "02";
    c.target_file = file;
    c.target_symbol = symbol;
    c.compile_cmd = "NODATA:no-target";
    c.test_cmd = "NODATA:no-target";
    c.bench_cmd = "NODATA:no-target";
    c.source_gap = "R38:02:" + id;
    return c;
}

std::size_t count_columns(const std::string& line) {
    std::size_t columns = 1;
    for (const char c : line) {
        if (c == '\t') ++columns;
    }
    return columns;
}

} // namespace

int main() {
    const std::string root = test_support::harness_root();
    fs::current_path(root);
    const fs::path fixture_dir = g_scratch / "plan_gaps_fixture";
    std::error_code ec;
    fs::remove_all(fixture_dir, ec);
    fs::create_directories(fixture_dir, ec);

    // 1. Register parsing: all four statuses and evidence target extraction.
    {
        const fs::path path = fixture_dir / "R38-ok.md";
        write_file(path, fixture_register(false));
        std::vector<PlanGap> gaps;
        std::string err;
        const bool ok = cyber::gaps::parse_completion_register(path.string(), &gaps, &err);
        check(ok, "fixture register parses");
        check(gaps.size() == 4, "fixture register yields 4 gaps");
        if (gaps.size() == 4) {
            check(gaps[0].status == "IMPLEMENTED", "IMPL maps to IMPLEMENTED");
            check(gaps[1].status == "PARTIAL", "PART maps to PARTIAL");
            check(gaps[2].status == "TARGET", "TGT maps to TARGET");
            check(gaps[3].status == "NODATA", "ND maps to NODATA");
            check(gaps[0].target_file == "src/control/plan_gaps.cpp",
                  "evidence file:line becomes target_file");
            check(gaps[2].target_file.empty(), "dash evidence has no target_file");
            check(gaps[0].plan == "01", "plan number parsed from section header");
        }
    }

    // 2. A malformed row is a typed error, not a guess.
    {
        const fs::path path = fixture_dir / "R38-bad.md";
        write_file(path, fixture_register(true));
        std::vector<PlanGap> gaps;
        std::string err;
        const bool ok = cyber::gaps::parse_completion_register(path.string(), &gaps, &err);
        check(!ok, "malformed register row fails");
        check(err.rfind("NODATA:malformed-row:", 0) == 0, "malformed row is a typed NODATA error");
        check(gaps.empty(), "failed parse leaves output unchanged");
    }

    // 3. Ranking: status, then plan number, then touch count.
    {
        std::vector<PlanGap> gaps = {
            make_gap("A", "02", "TARGET", "b.cpp"),
            make_gap("B", "02", "TARGET", "a.cpp"),
            make_gap("C", "01", "NODATA"),
            make_gap("D", "00", "PARTIAL"),
            make_gap("E", "03", "IMPLEMENTED"),
        };
        std::map<std::string, uint32_t> touches;
        touches["a.cpp"] = 10;
        touches["b.cpp"] = 1;
        const std::vector<PlanGap> ranked = cyber::gaps::rank_gaps(gaps, touches);
        check(ranked.size() == 5, "ranking keeps every gap");
        if (ranked.size() == 5) {
            check(ranked[0].id == "B", "higher touch count ranks first within status+plan");
            check(ranked[1].id == "A", "lower touch count follows");
            check(ranked[2].id == "C", "NODATA ranks before PARTIAL");
            check(ranked[3].id == "D", "PARTIAL ranks before IMPLEMENTED");
            check(ranked[4].id == "E", "IMPLEMENTED ranks last");
        }
    }

    // 4. A TARGET gap with a real file becomes a tooled candidate.
    std::vector<GoalCandidate> tooled;
    {
        const std::vector<PlanGap> gaps = {
            make_gap("REQ-T-01", "02", "TARGET", "src/control/plan_gaps.cpp")};
        tooled = cyber::gaps::to_goal_candidates(gaps, 10);
        check(tooled.size() == 1, "real target yields one candidate");
        if (tooled.size() == 1) {
            const GoalCandidate& c = tooled[0];
            check(c.target_file == "src/control/plan_gaps.cpp", "candidate keeps target file");
            check(c.compile_cmd.rfind("g++ ", 0) == 0 &&
                      c.compile_cmd.find("-fsyntax-only") != std::string::npos,
                  "compile command is a project syntax check");
            check(c.test_cmd.rfind("build/test_", 0) == 0,
                  "test command is the nearest registered test");
            check(c.bench_cmd == "NODATA:no-registered-bench",
                  "bench is NODATA without a registered bench symbol");
            check(c.target_symbol == "NODATA:no-symbol", "absent symbol is typed NODATA");
            check(c.master_plane == "NODATA:plane-unmapped", "plane is not fabricated");
            check(!c.create_target, "an existing target is not marked create_target");
        }
    }

    // 5. A missing target file is a typed NODATA candidate, never dropped.
    {
        const std::vector<PlanGap> gaps = {
            make_gap("REQ-M-01", "02", "TARGET", "src/does_not_exist_plan_gaps.cpp")};
        const std::vector<GoalCandidate> candidates = cyber::gaps::to_goal_candidates(gaps, 10);
        check(candidates.size() == 1, "missing target still yields a candidate");
        if (candidates.size() == 1) {
            const GoalCandidate& c = candidates[0];
            check(c.compile_cmd.rfind("NODATA:target-missing:", 0) == 0,
                  "missing target carries the reason");
            check(c.test_cmd == c.compile_cmd && c.bench_cmd == c.compile_cmd,
                  "all commands carry the same typed reason");
            check(c.target_file == "src/does_not_exist_plan_gaps.cpp",
                  "candidate records the unresolved target");
            check(c.create_target,
                  "a missing target is marked create_target (the pipeline seeds a scaffold)");
        }
        const std::vector<GoalCandidate> none = cyber::gaps::to_goal_candidates(gaps, 0);
        check(none.empty(), "max_n bounds the candidate count");
    }

    // 5b. Transient scratch paths are excluded from goal mining.
    {
        check(cyber::gaps::is_transient_scratch_path(".cyber/mut_work/target.cpp"),
              ".cyber scratch path is transient");
        check(cyber::gaps::is_transient_scratch_path("src/mut_work/target.cpp"),
              "mutation work dir path is transient");
        check(!cyber::gaps::is_transient_scratch_path("src/control/plan_gaps.cpp"),
              "a real source path is not transient");
        const std::vector<PlanGap> gaps = {
            make_gap("REQ-X-01", "02", "TARGET", ".cyber/mut_work/target.cpp"),
            make_gap("REQ-X-02", "02", "TARGET", "mut_work/target.cpp"),
            make_gap("REQ-X-03", "02", "TARGET", "src/control/plan_gaps.cpp")};
        const std::vector<GoalCandidate> candidates = cyber::gaps::to_goal_candidates(gaps, 10);
        check(candidates.size() == 1 &&
                  candidates[0].target_file == "src/control/plan_gaps.cpp",
              "transient scratch gaps are excluded, the real source is kept");
    }

    // 6. Dedupe against an existing goals TSV by goal id or target signature.
    {
        const fs::path tsv = fixture_dir / "goals.tsv";
        write_file(tsv,
                   "goal:a\tL4\t02\tsrc/a.cpp\tsym\tstatement\t\t\t\n"
                   "# comment\n");
        const std::vector<GoalCandidate> in = {
            make_candidate("goal:a", "src/d.cpp", "sym2"),
            make_candidate("goal:b", "src/a.cpp", "sym"),
            make_candidate("goal:c", "src/c.cpp", "NODATA:no-symbol"),
        };
        std::vector<GoalCandidate> out;
        std::string err;
        const bool ok = cyber::gaps::dedupe_goal_candidates(in, tsv.string(), &out, &err);
        check(ok, "dedupe reads the existing TSV");
        check(out.size() == 1 && out[0].goal_id == "goal:c",
              "dedupe drops same goal_id and same target signature");
    }

    // 7. TSV column count and determinism.
    {
        std::vector<GoalCandidate> candidates = tooled;
        const std::vector<GoalCandidate> missing =
            cyber::gaps::to_goal_candidates({make_gap("REQ-M-02", "02", "TARGET")}, 10);
        candidates.insert(candidates.end(), missing.begin(), missing.end());
        const std::string tsv = cyber::gaps::to_tsv(candidates);
        check(tsv == cyber::gaps::to_tsv(candidates), "TSV serialization is deterministic");
        std::size_t lines = 0;
        std::size_t bad = 0;
        std::string line;
        for (std::size_t start = 0; start < tsv.size();) {
            const std::size_t end = tsv.find('\n', start);
            line = tsv.substr(start, end == std::string::npos ? std::string::npos : end - start);
            if (!line.empty()) {
                ++lines;
                if (count_columns(line) != 9) ++bad;
            }
            if (end == std::string::npos) break;
            start = end + 1;
        }
        check(lines == candidates.size(), "TSV emits one line per candidate");
        check(bad == 0, "every TSV row has the 9 goals.tsv columns");
    }

    // 8. Real register run.
    {
        std::vector<PlanGap> gaps;
        std::string err;
        const bool ok = cyber::gaps::parse_completion_register(
            (fs::path(root) / "plans/recon/R38-plan-completion-register.md").string(), &gaps,
            &err);
        check(ok, "real R38 register parses: " + err);
        check(!gaps.empty(), "real R38 register yields gaps");
        std::size_t target = 0, nodata = 0, partial = 0, implemented = 0;
        for (const PlanGap& gap : gaps) {
            if (gap.status == "TARGET") ++target;
            else if (gap.status == "NODATA") ++nodata;
            else if (gap.status == "PARTIAL") ++partial;
            else if (gap.status == "IMPLEMENTED") ++implemented;
        }
        const std::vector<PlanGap> ranked = cyber::gaps::rank_gaps(gaps, {});
        const std::vector<GoalCandidate> candidates =
            cyber::gaps::to_goal_candidates(ranked, static_cast<std::size_t>(-1));
        std::size_t tooled_n = 0, nodata_n = 0;
        for (const GoalCandidate& c : candidates) {
            if (c.compile_cmd.rfind("NODATA:", 0) == 0) ++nodata_n;
            else ++tooled_n;
        }
        std::vector<GoalCandidate> deduped;
        const bool dedupe_ok = cyber::gaps::dedupe_goal_candidates(
            candidates, (fs::path(root) / ".cyber/goals.tsv").string(), &deduped, &err);
        std::printf(
            "real register: %zu gaps (%zu TARGET, %zu NODATA, %zu PARTIAL, %zu IMPLEMENTED) "
            "-> %zu candidates (%zu tooled, %zu NODATA); after dedupe: %zu\n",
            gaps.size(), target, nodata, partial, implemented, candidates.size(), tooled_n,
            nodata_n, deduped.size());
        check(candidates.size() == gaps.size(), "every real gap becomes a candidate");
        check(dedupe_ok, "real candidates dedupe against .cyber/goals.tsv");
    }

    std::printf("%s (%d failure%s)\n", failures == 0 ? "PASS" : "FAIL", failures,
                failures == 1 ? "" : "s");
    return failures == 0 ? 0 : 1;
}
