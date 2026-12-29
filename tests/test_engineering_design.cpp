#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <map>
#include <string>
#include <string_view>
#include <system_error>
#include <unistd.h>
#include <vector>

#include "cyber/core.hpp"
#include "cyber/engineering_design.hpp"

#include "scratch_root.hpp"

namespace fs = std::filesystem;
using cyber::design::DesignEvidence;
using cyber::design::DesignGoal;
using cyber::design::DesignOptions;
using cyber::design::DesignPlan;
using cyber::design::EvidenceFact;

namespace {

int failures = 0;

void check(bool ok, const std::string& what) {
    std::printf("%s %s\n", ok ? "ok  " : "FAIL", what.c_str());
    if (!ok) ++failures;
}

bool write_text(const fs::path& path, const std::string& text) {
    std::error_code ec;
    fs::create_directories(path.parent_path(), ec);
    if (ec) return false;
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
    return static_cast<bool>(out);
}

std::string read_text(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

bool has_prefix(const std::vector<std::string>& entries, const std::string& prefix) {
    for (const std::string& entry : entries) {
        if (entry.rfind(prefix, 0) == 0) return true;
    }
    return false;
}

bool contains(const std::string& haystack, const std::string& needle) {
    return haystack.find(needle) != std::string::npos;
}

const EvidenceFact* find_fact(const DesignEvidence& ev, const std::string& path) {
    for (const EvidenceFact& fact : ev.facts) {
        if (fact.path == path) return &fact;
    }
    return nullptr;
}

std::size_t count_sections(const std::string& markdown) {
    std::size_t count = 0;
    std::size_t start = 0;
    while (start < markdown.size()) {
        std::size_t end = markdown.find('\n', start);
        if (end == std::string::npos) end = markdown.size();
        if (end - start >= 3 && markdown[start] == '#' && markdown[start + 1] == '#' &&
            markdown[start + 2] == ' ')
            ++count;
        if (end == markdown.size()) break;
        start = end + 1;
    }
    return count;
}

std::size_t count_rows_with_prefix(const std::string& markdown, const std::string& prefix) {
    std::size_t count = 0;
    std::size_t start = 0;
    while (start < markdown.size()) {
        std::size_t end = markdown.find('\n', start);
        if (end == std::string::npos) end = markdown.size();
        if (end - start >= prefix.size() &&
            markdown.compare(start, prefix.size(), prefix) == 0)
            ++count;
        if (end == markdown.size()) break;
        start = end + 1;
    }
    return count;
}

std::size_t count_lines(const std::string& text) {
    if (text.empty()) return 0;
    std::size_t lines = 0;
    for (char ch : text) {
        if (ch == '\n') ++lines;
    }
    if (text.back() != '\n') ++lines;
    return lines;
}

} // namespace

int main() {
    test_support::ScratchRoot scratch;
    const fs::path base = scratch.path();
    std::error_code ec;

    const fs::path repo = base / "repo";
    const std::string header_text =
        "#pragma once\n"
        "namespace widget {\n"
        "int widget_compute(int value);\n"
        "int widget_helper(int value);\n"
        "} // namespace widget\n";
    const std::string target_text =
        "#include \"cyber/widget.hpp\"\n"
        "\n"
        "// ignored_comment_call( must not be extracted\n"
        "/* block_comment_call( must not be extracted */\n"
        "#define WIDGET_MACRO(x) ((x) + 1)\n"
        "\n"
        "namespace widget {\n"
        "static int widget_helper(int value) {\n"
        "    if (value > 0) {\n"
        "        return value * 2;\n"
        "    }\n"
        "    for (int i = 0; i < 2; ++i) {\n"
        "        value += i;\n"
        "    }\n"
        "    return value;\n"
        "}\n"
        "\n"
        "int widget_compute(int value) {\n"
        "    const char* text = \"string_ignored_call(\";\n"
        "    (void)text;\n"
        "    return widget_helper(value) + 1;\n"
        "}\n"
        "} // namespace widget\n";
    const std::string test_text =
        "#include \"cyber/widget.hpp\"\n"
        "namespace {\n"
        "int widget_test_driver(int x) { return widget::widget_compute(x); }\n"
        "}\n"
        "int main() { return widget_test_driver(1); }\n";
    const std::string plan_text =
        "# Plan 42 - Widget Compute Stabilization\n"
        "\n"
        "Status: TARGET\n"
        "\n"
        "This plan covers widget_compute stabilization through bounded deterministic evidence,\n"
        "typed NODATA handling and widget_helper checks.\n";

    check(write_text(repo / "include" / "cyber" / "widget.hpp", header_text),
          "fixture writes header");
    check(write_text(repo / "src" / "target" / "widget.cpp", target_text),
          "fixture writes target source");
    check(write_text(repo / "tests" / "test_widget.cpp", test_text), "fixture writes test");
    check(write_text(repo / "plans" / "plans" / "42-widget-compute.md", plan_text),
          "fixture writes plan reference");
    check(write_text(repo / "build" / "should_not_scan.cpp",
                     "int secret_build_symbol(int x) { return x; }\n"),
          "fixture writes excluded build file");
    check(write_text(repo / ".cyber" / "ignored.cpp",
                     "int secret_cyber_symbol(int x) { return x; }\n"),
          "fixture writes excluded .cyber file");
    check(write_text(repo / ".env", "CYBER_API_KEY=do-not-export\n"),
          "fixture writes secret file outside source roots");
    const std::string head_ref = "refs/heads/main";
    const std::string head_sha = "0123456789abcdef0123456789abcdef01234567";
    check(write_text(repo / ".git" / "HEAD", "ref: " + head_ref + "\n"), "fixture writes git HEAD");
    check(write_text(repo / ".git" / head_ref, head_sha + "\n"), "fixture writes git loose ref");

    DesignGoal goal;
    goal.id = "widget-stabilization";
    goal.title = "Stabilize widget compute in the engineering design pipeline";
    goal.statement =
        "Make widget_compute deterministic and evidence-bound with bounded scans and typed NODATA.";
    goal.target_file = "src/target/widget.cpp";
    goal.target_symbol = "widget_compute";
    goal.master_plane = "L4";
    goal.owning_plan = "42";
    goal.compile_cmd = "g++ -std=c++23 -O2 -Wall -Wextra -Werror -Iinclude -fsyntax-only "
                       "src/target/widget.cpp";
    goal.test_cmd = "g++ -std=c++23 -O2 -Iinclude tests/test_widget.cpp";
    goal.bench_cmd = ""; // typed NODATA:not-supplied in the plan
    goal.success_criteria = {"zero ungrounded facts in the rendered plan",
                             "byte-identical markdown for equal goal and evidence",
                             "typed NODATA for every missing input"};

    const DesignEvidence evidence = cyber::design::gather_evidence(goal, repo.string());

    // 1. Evidence gathering: grounded, sorted, deduped, correctly sized and hashed.
    check(evidence.repo_root == repo.string(), "evidence records the repo root");
    check(evidence.facts.size() == 4, "four expected facts are gathered (source/test/header/plan)");
    const std::map<std::string, std::pair<std::string, std::string>> expected_facts = {
        {"include/cyber/widget.hpp", {"header", header_text}},
        {"src/target/widget.cpp", {"source", target_text}},
        {"tests/test_widget.cpp", {"test", test_text}},
        {"plans/plans/42-widget-compute.md", {"plan", plan_text}},
    };
    for (const auto& [path, spec] : expected_facts) {
        const EvidenceFact* fact = find_fact(evidence, path);
        check(fact != nullptr, "fact exists: " + path);
        if (fact == nullptr) continue;
        check(fact->kind == spec.first, "fact kind is correct: " + path);
        check(fact->bytes == spec.second.size(), "fact byte count is exact: " + path);
        check(fact->sha256 == cyber::core::sha256_hex(spec.second),
              "fact sha256 matches file bytes: " + path);
    }
    bool sorted = true;
    for (std::size_t i = 1; i < evidence.facts.size(); ++i) {
        const EvidenceFact& a = evidence.facts[i - 1];
        const EvidenceFact& b = evidence.facts[i];
        if (a.path > b.path || (a.path == b.path && a.kind > b.kind)) sorted = false;
    }
    check(sorted, "facts are sorted by (path, kind)");
    bool deduped = true;
    for (std::size_t i = 1; i < evidence.facts.size(); ++i) {
        if (evidence.facts[i - 1].path == evidence.facts[i].path &&
            evidence.facts[i - 1].kind == evidence.facts[i].kind)
            deduped = false;
    }
    check(deduped, "facts are deduped by (path, kind)");
    bool no_skipped_paths = true;
    for (const EvidenceFact& fact : evidence.facts) {
        if (fact.path.rfind("build/", 0) == 0 || fact.path.rfind(".cyber/", 0) == 0 ||
            fact.path.rfind(".git/", 0) == 0 || fact.path == ".env")
            no_skipped_paths = false;
    }
    check(no_skipped_paths, "skipped directories and secret file never become facts");

    check(evidence.plan_refs.size() == 1 &&
              evidence.plan_refs[0] == "plans/plans/42-widget-compute.md",
          "plan_refs contain the matching plan path");
    check(evidence.symbols.size() >= 2, "bounded symbols are extracted");
    auto has_symbol = [&](const std::string& sym) {
        return std::find(evidence.symbols.begin(), evidence.symbols.end(), sym) !=
               evidence.symbols.end();
    };
    check(has_symbol("widget_compute"), "function symbol widget_compute extracted");
    check(has_symbol("widget_helper"), "function symbol widget_helper extracted");
    check(!has_symbol("if") && !has_symbol("for"), "control keywords are skipped");
    check(!has_symbol("ignored_comment_call") && !has_symbol("block_comment_call"),
          "identifiers inside comments are skipped");
    check(!has_symbol("string_ignored_call"), "identifiers inside strings are skipped");
    check(!has_symbol("WIDGET_MACRO") && !has_symbol("widget_macro"),
          "macro names are skipped");
    check(evidence.git_head == head_sha, "git HEAD resolves the loose ref sha");
    check(evidence.evidence_sha256.size() == 64, "evidence sha256 is 64 hex characters");
    check(evidence.nodata.empty(), "complete fixture has no missing-input NODATA");

    // 1b. Typed NODATA for missing inputs.
    {
        DesignGoal missing = goal;
        missing.target_file = "src/target/missing.cpp";
        const DesignEvidence ev = cyber::design::gather_evidence(missing, repo.string());
        check(has_prefix(ev.nodata, "NODATA:target-file-absent:src/target/missing.cpp"),
              "absent target yields typed NODATA:target-file-absent");
    }
    {
        DesignGoal missing_symbol = goal;
        missing_symbol.target_symbol = "missing_symbol_xyz";
        const DesignEvidence ev = cyber::design::gather_evidence(missing_symbol, repo.string());
        check(has_prefix(ev.nodata, "NODATA:target-symbol-unobserved:missing_symbol_xyz"),
              "unobserved target symbol yields typed NODATA:target-symbol-unobserved");
    }
    {
        const DesignEvidence ev = cyber::design::gather_evidence(goal, (base / "no_such_repo").string());
        check(has_prefix(ev.nodata, "NODATA:repo-root-unreadable:"),
              "unreadable repo root yields typed NODATA:repo-root-unreadable");
        check(ev.facts.empty(), "unreadable repo root returns no facts");
    }
    {
        const fs::path repo_min = base / "repo_min";
        write_text(repo_min / "src" / "min.cpp", "int min_fn(int x) { return x; }\n");
        DesignGoal min_goal;
        min_goal.id = "min-plan";
        min_goal.title = "Minimal module without plans or tests";
        min_goal.statement = "min_fn stays bounded.";
        min_goal.target_file = "src/min.cpp";
        min_goal.target_symbol = "min_fn";
        const DesignEvidence ev = cyber::design::gather_evidence(min_goal, repo_min.string());
        check(has_prefix(ev.nodata, "NODATA:plans-unavailable"),
              "absent plans directory yields NODATA:plans-unavailable");
        check(has_prefix(ev.nodata, "NODATA:no-matching-tests"),
              "absent tests yields NODATA:no-matching-tests");
        check(!has_prefix(ev.nodata, "NODATA:no-source-evidence"),
              "present source does not produce NODATA:no-source-evidence");
        check(ev.git_head.empty(), "absent git HEAD is empty without failure claim");
        check(!has_prefix(ev.nodata, "NODATA:repo-root-unreadable:"),
              "absent git HEAD does not fail the repo scan");
        check(ev.nodata.size() == 2 && ev.symbols.size() >= 1,
              "minimal repo records only its two typed absences");
    }
    {
        const fs::path repo_empty = base / "repo_empty";
        fs::create_directories(repo_empty, ec);
        const DesignEvidence ev = cyber::design::gather_evidence(goal, repo_empty.string());
        check(has_prefix(ev.nodata, "NODATA:no-source-evidence"),
              "empty repo yields NODATA:no-source-evidence");
        check(has_prefix(ev.nodata, "NODATA:no-matching-tests"),
              "empty repo yields NODATA:no-matching-tests");
        check(has_prefix(ev.nodata, "NODATA:plans-unavailable"),
              "empty repo yields NODATA:plans-unavailable");
        check(has_prefix(ev.nodata, "NODATA:target-file-absent:src/target/widget.cpp"),
              "empty repo yields NODATA:target-file-absent for the goal target");
    }
    {
        const fs::path repo_plans = base / "repo_plans";
        write_text(repo_plans / "src" / "x.cpp", "int x_fn(int x) { return x; }\n");
        write_text(repo_plans / "plans" / "plans" / "99-other.md",
                   "# Plan 99 - Unrelated banana propulsion\n");
        DesignGoal g;
        g.id = "x-plan";
        g.title = "Stabilize x_fn";
        g.statement = "x_fn needs bounded evidence.";
        g.target_file = "src/x.cpp";
        g.target_symbol = "x_fn";
        const DesignEvidence ev = cyber::design::gather_evidence(g, repo_plans.string());
        check(has_prefix(ev.nodata, "NODATA:no-matching-plan-refs"),
              "existing plans with no matching ref yield NODATA:no-matching-plan-refs");
        check(ev.plan_refs.empty(), "unmatched plan is not cited");
    }

    // 1c. Skip directories when scanning a root that includes them.
    {
        DesignOptions opts;
        opts.source_roots = {"."};
        const DesignEvidence ev = cyber::design::gather_evidence(goal, repo.string(), opts);
        bool clean = true;
        for (const EvidenceFact& fact : ev.facts) {
            if (fact.path.rfind("build/", 0) == 0 || fact.path.rfind(".cyber/", 0) == 0 ||
                fact.path.rfind(".git/", 0) == 0)
                clean = false;
        }
        check(clean, "source root '.' still skips build/.cyber/.git");
        auto has_sym = [&](const std::string& sym) {
            return std::find(ev.symbols.begin(), ev.symbols.end(), sym) != ev.symbols.end();
        };
        check(!has_sym("secret_build_symbol") && !has_sym("secret_cyber_symbol"),
              "excluded directory symbols are never extracted");
    }

    // 1d. Truncation marker and caps.
    {
        DesignOptions opts;
        opts.max_file_bytes = 10;
        const DesignEvidence ev = cyber::design::gather_evidence(goal, repo.string(), opts);
        const EvidenceFact* fact = find_fact(ev, "src/target/widget.cpp");
        check(fact != nullptr, "truncated target fact is present");
        if (fact != nullptr) {
            check(fact->kind == "source:truncated", "oversized file kind is marked :truncated");
            check(fact->bytes == target_text.size(), "truncated fact keeps actual file bytes");
            check(fact->sha256 == cyber::core::sha256_hex(target_text.substr(0, 10)),
                  "truncated fact sha256 covers read bytes only");
        }
    }
    {
        const fs::path repo_cap = base / "repo_cap";
        const std::string a_text = "int a_fn(int x) { return x; }\n";
        const std::string z_text = "int z_fn(int x) { return x + 1; }\n";
        write_text(repo_cap / "src" / "a.cpp", a_text);
        write_text(repo_cap / "src" / "z.cpp", z_text);
        DesignGoal g;
        g.id = "cap-test";
        g.title = "Cap target priority";
        g.statement = "z_fn must be the selected target.";
        g.target_file = "src/z.cpp";
        g.target_symbol = "z_fn";
        DesignOptions opts;
        opts.source_roots = {"src"};
        opts.max_source_files = 1;
        const DesignEvidence ev = cyber::design::gather_evidence(g, repo_cap.string(), opts);
        std::size_t source_count = 0;
        for (const EvidenceFact& fact : ev.facts) {
            if (fact.kind == "source") ++source_count;
        }
        check(source_count == 1, "max_source_files caps source facts");
        check(find_fact(ev, "src/z.cpp") != nullptr && find_fact(ev, "src/a.cpp") == nullptr,
              "target-priority file is kept under a tight source cap");
    }

    // 2. Synthesis: complete, deterministic, DESIGN-ONLY, grounded.
    const DesignPlan plan = cyber::design::synthesize_design_plan(goal, evidence);
    check(plan.status == "DRAFT:DESIGN-ONLY", "plan status is DRAFT:DESIGN-ONLY");
    check(plan.plan_id == goal.id, "plan_id comes from the goal id");
    check(plan.title == goal.title, "plan title comes from the goal title");
    check(plan.sections >= 10, "plan has at least 10 sections");
    check(plan.requirements >= 10, "plan has at least 10 requirements");
    check(plan.cutwires >= 6, "plan has at least 6 cut-wires");
    check(plan.kill_gates >= 3, "plan has at least 3 kill gates");
    check(plan.lines >= 120, "plan has at least 120 lines");
    check(plan.sha256.size() == 64 && plan.sha256 == cyber::core::sha256_hex(plan.markdown),
          "plan sha256 is the sha256 of its markdown");
    check(plan.evidence.facts.size() == evidence.facts.size() &&
              plan.evidence.evidence_sha256 == evidence.evidence_sha256,
          "plan embeds a copy of the evidence");
    check(plan.sections == count_sections(plan.markdown),
          "reported section count matches markdown");
    check(plan.requirements == count_rows_with_prefix(plan.markdown, "| REQ-"),
          "reported requirement count matches markdown rows");
    check(plan.cutwires == count_rows_with_prefix(plan.markdown, "| CW_"),
          "reported cut-wire count matches markdown rows");
    check(plan.kill_gates == count_rows_with_prefix(plan.markdown, "| KG_"),
          "reported kill-gate count matches markdown rows");
    check(plan.lines == count_lines(plan.markdown), "reported line count matches markdown");

    const std::vector<std::string> required_phrases = {
        "## 1. Engineering thesis & measurable outcome",
        "## 2. Grounded current-state evidence",
        "## 3. Architecture design & system boundaries",
        "## 4. Interfaces & data contracts",
        "## 5. Mechanisms & implementation strategy",
        "## 6. Failure modes, cut-wires & refusal semantics",
        "## 7. R&D protocol",
        "## 8. Implementation phases P0-P6",
        "## 9. Verification & oracle plan",
        "## 10. Traceability & coverage",
    };
    for (const std::string& phrase : required_phrases) {
        check(contains(plan.markdown, phrase), "markdown contains section: " + phrase);
    }
    const std::vector<std::string> required_terms = {
        "Engineering thesis", "measurable outcome", "Grounded current-state evidence",
        "symbols", "plan references", "typed NODATA", "Architecture design & system boundaries",
        "Master plane", "Owning plan", "Production call path", "Integration points",
        "Interfaces & data contracts", "ABI", "schema", "receipt spine",
        "Mechanisms & implementation strategy", "Failure modes", "cut-wires",
        "refusal semantics", "R&D protocol", "hypothesis", "baseline", "matched control",
        "TOST", "McNemar", "kill gate", "Retire condition", "replication",
        "P0", "P1", "P2", "P3", "P4", "P5", "P6", "Verification & oracle plan",
        "mutation", "ABI", "fortress", "Traceability & coverage", "DRAFT:DESIGN-ONLY",
        "TARGET", "NODATA:not-supplied"};
    for (const std::string& term : required_terms) {
        check(contains(plan.markdown, term), "markdown covers term: " + term);
    }
    check(contains(plan.markdown, target_text.substr(0, 20)) == false,
          "markdown does not dump raw source bytes");
    const EvidenceFact* target_fact = find_fact(evidence, "src/target/widget.cpp");
    check(target_fact != nullptr &&
              contains(plan.markdown, target_fact->path) &&
              contains(plan.markdown, target_fact->sha256),
          "markdown contains grounded target path and full sha256");
    check(contains(plan.markdown, "src/target/widget.cpp") &&
              contains(plan.markdown, target_fact->sha256.substr(0, 12)),
          "markdown contains grounded path and sha prefix");
    check(contains(plan.markdown, "widget_compute"), "markdown names the target symbol");
    check(contains(plan.markdown, "NODATA"), "markdown contains typed NODATA");
    check(!contains(plan.markdown, "GREEN"), "markdown makes no GREEN assertion");
    check(!contains(plan.markdown, "EXECUTED"), "markdown makes no EXECUTED claim");
    check(!contains(plan.markdown, "ACHIEVED"), "markdown makes no ACHIEVED claim");
    check(!contains(plan.markdown, "green") && !contains(plan.markdown, "achieved") &&
              !contains(plan.markdown, "executed"),
          "markdown has no lowercase claim tokens either");

    // 3. Determinism and evidence_sha change on source change.
    const DesignPlan plan_again = cyber::design::synthesize_design_plan(goal, evidence);
    check(plan_again.markdown == plan.markdown && plan_again.sha256 == plan.sha256,
          "synthesize twice yields byte-identical markdown and sha");
    {
        DesignEvidence reversed = evidence;
        std::reverse(reversed.facts.begin(), reversed.facts.end());
        std::reverse(reversed.symbols.begin(), reversed.symbols.end());
        std::reverse(reversed.plan_refs.begin(), reversed.plan_refs.end());
        std::reverse(reversed.nodata.begin(), reversed.nodata.end());
        const DesignPlan plan_rev = cyber::design::synthesize_design_plan(goal, reversed);
        check(plan_rev.markdown == plan.markdown && plan_rev.sha256 == plan.sha256,
              "evidence order does not change the synthesized markdown");
    }
    {
        const std::string modified = target_text + "\nint widget_extra(int v) { return v; }\n";
        check(write_text(repo / "src" / "target" / "widget.cpp", modified),
              "fixture modifies source for digest change check");
        const DesignEvidence evidence2 = cyber::design::gather_evidence(goal, repo.string());
        check(evidence2.evidence_sha256 != evidence.evidence_sha256,
              "evidence_sha256 changes when source bytes change");
        const EvidenceFact* original_fact = find_fact(evidence, "src/target/widget.cpp");
        const EvidenceFact* modified_fact = find_fact(evidence2, "src/target/widget.cpp");
        check(original_fact != nullptr && modified_fact != nullptr &&
                  original_fact->sha256 != modified_fact->sha256,
              "target fact sha256 changes when source bytes change");
        const DesignPlan plan2 = cyber::design::synthesize_design_plan(goal, evidence2);
        check(plan2.sha256 != plan.sha256 && plan2.markdown != plan.markdown,
              "synthesized plan changes when evidence changes");
        check(contains(plan2.markdown, "widget_extra"),
              "new symbol from modified source is rendered");
    }

    // 4. slugify and filename contract.
    check(cyber::design::slugify("Hello, World!!") == "hello_world",
          "slugify lowercases and collapses separators");
    check(cyber::design::slugify("valid_name") == "valid_name",
          "slugify keeps underscores and alphanumerics");
    check(!cyber::design::slugify("!!!").empty(), "slugify never returns empty");
    check(cyber::design::slugify("abcdefghij", 5).size() <= 5 &&
              !cyber::design::slugify("abcdefghij", 5).empty(),
          "slugify respects max_len and stays non-empty");
    const std::string filename = cyber::design::design_plan_filename(plan);
    const std::string expected_filename = cyber::design::slugify(plan.plan_id) + "-" +
                                          cyber::core::sha256_hex(plan.plan_id).substr(0, 8) +
                                          ".md";
    check(filename == expected_filename, "design_plan_filename matches slug + sha prefix + .md");
    check(filename.find('/') == std::string::npos && filename.find("..") == std::string::npos,
          "design_plan_filename is path-safe");

    // 5. Atomic idempotent write under .cyber/design_plans.
    {
        std::string out_path;
        std::string err;
        const fs::path expected_path = repo / ".cyber" / "design_plans" / filename;
        check(cyber::design::write_design_plan(repo.string(), plan, &out_path, &err),
              "write_design_plan succeeds");
        check(err.empty(), "successful write leaves err empty");
        check(fs::path(out_path).lexically_normal() == expected_path.lexically_normal(),
              "write returns the joined .cyber/design_plans path");
        check(fs::exists(expected_path), "design plan file exists on disk");
        const std::string written = read_text(expected_path);
        check(written == plan.markdown, "persisted bytes equal plan.markdown");
        check(cyber::core::sha256_hex(written) == plan.sha256,
              "persisted file sha256 equals plan.sha256");
        check(out_path.rfind(repo.string(), 0) == 0,
              "returned path is anchored under the repository root");

        std::string out_path2;
        std::string err2;
        check(cyber::design::write_design_plan(repo.string(), plan, &out_path2, &err2),
              "second identical write is idempotent");
        check(out_path2 == out_path && err2.empty(), "idempotent rewrite returns same path");
        check(read_text(expected_path) == plan.markdown,
              "idempotent rewrite preserves exact bytes");
        bool only_one_file = true;
        for (const auto& entry : fs::directory_iterator(repo / ".cyber" / "design_plans")) {
            if (entry.path().filename().string() != filename) only_one_file = false;
        }
        check(only_one_file, "no temp files remain in .cyber/design_plans");
    }
    {
        std::string out_path;
        std::string err;
        check(!cyber::design::write_design_plan((base / "missing_root").string(), plan, &out_path,
                                                &err),
              "write_design_plan fails on missing repo root");
        check(has_prefix({err}, "NODATA:") && out_path.empty(),
              "write failure returns a typed error and no path");
        check(!cyber::design::write_design_plan("", plan, &out_path, &err),
              "write_design_plan fails on empty repo root");
        check(has_prefix({err}, "NODATA:"), "empty repo root failure is typed");
    }

    // 6. Plan for a missing-input fixture carries its typed NODATA into markdown.
    {
        const fs::path repo_empty = base / "repo_empty";
        const DesignEvidence empty_ev = cyber::design::gather_evidence(goal, repo_empty.string());
        const DesignPlan empty_plan = cyber::design::synthesize_design_plan(goal, empty_ev);
        check(contains(empty_plan.markdown, "NODATA:no-source-evidence") &&
                  contains(empty_plan.markdown, "NODATA:no-matching-tests") &&
                  contains(empty_plan.markdown, "NODATA:plans-unavailable"),
              "synthesized plan renders every typed NODATA reason");
        check(empty_plan.status == "DRAFT:DESIGN-ONLY" && empty_plan.lines >= 120,
              "empty-evidence plan remains DESIGN-ONLY and long-form");
    }

    // 7. Compact engineering brief extracts the actionable plan sections only.
    {
        const std::string brief =
            cyber::design::design_plan_engineering_brief(plan.markdown, 4096);
        check(!brief.empty() && brief.size() <= 4300,
              "engineering brief is bounded and non-empty");
        check(contains(brief, "Engineering thesis") &&
                  contains(brief, "Architecture design") &&
                  contains(brief, "Failure modes") &&
                  contains(brief, "Implementation phases") &&
                  contains(brief, "Verification & oracle plan"),
              "engineering brief carries the engineering/R&D sections");
        check(!contains(brief, "Grounded current-state evidence"),
              "engineering brief omits the bulk evidence table");
        check(cyber::design::design_plan_engineering_brief(plan.markdown, 4096) == brief,
              "engineering brief is deterministic");
        check(cyber::design::design_plan_engineering_brief("", 4096).empty(),
              "engineering brief is empty for empty markdown");
    }

    fs::remove_all(base, ec);
    if (failures != 0) {
        std::printf("\n%d failure(s)\n", failures);
        return 1;
    }
    std::printf("\nall engineering design checks passed\n");
    return 0;
}
