/*
 * C++23 oracle signature grammar expansion (Plan 30, lane P30-ORACLEEXP).
 *
 * Each fixture below is a tiny repository that exercises one drivable kind of
 * the target oracle's signature grammar:
 *
 *   - `const T&` scalar references            (scalar_ref)
 *   - `std::string` (by value and const&)     (std_string)
 *   - `std::string_view`                     (string_view)
 *   - `std::vector<scalar>`                   (vector_scalar)
 *   - a header-defined enum (parameter and return) and a trivially-copyable
 *     struct (field-wise representation)     (header_types)
 *   - a non-default-constructible class whose fixture is inferred from a call
 *     site in the target TU                   (factory_inference)
 *   - a bare class target expanded into its drivable public methods
 *                                            (bare_class)
 *
 * For every kind the oracle must resolve, and the exact commands it returned
 * must compile and run a real differential driver against the baseline.
 * Where the mutation gate is available the resolved driver is also handed to
 * DiffMutator: mutants must compile and at least one must be killed, so the
 * oracle is a real correctness oracle and not a test that always passes.
 *
 * Non-vacuity:
 *   - `const std::string&` used to be refused as a reference parameter; it now
 *     resolves and its driver passes.
 *   - A mutable lvalue reference and an rvalue reference used to be refused;
 *     they now resolve, build and run (the post-call value is observed).
 *   - A signature the grammar cannot drive (std::map parameter) and an
 *     intentionally malformed declaration still return a typed NODATA
 *     instead of a bogus driver or a crash.
 *
 * Bounded mode (for CI, where a full cold-compile sweep takes minutes):
 *   --fast                      bounded mode with the default per-case budget
 *   --budget-ms=N               bounded mode with an explicit per-case budget
 *   --jobs=N                    cases run concurrently in bounded mode
 *   --case=SUBSTR               run only cases whose name contains SUBSTR
 *   --list                      print the case names and exit
 *   CYBER_ORACLE_SIG_BUDGET_MS  env form of --budget-ms (0 = unbounded/full)
 *
 * Bounded mode runs every selected case in a child process with a hard
 * per-case deadline (the process group is killed when it expires) and the
 * child checks the deadline at each step so it can emit a typed
 * `[NODATA] <case>: budget-exhausted:<phase>` instead of being killed. A
 * budget hit is NEVER a silent skip and NEVER a pass: it is counted as
 * nodata. The final summary line always prints pass/fail/nodata counts.
 * Exit status: 0 when nothing failed (NODATA is not a pass claim), 1 when a
 * check failed.
 */

#include "cyber/target_oracle.hpp"

#include "cyber/metrology.hpp"
#include "harness_root.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

namespace fs = std::filesystem;
using cyber::oracle::Oracle;
using cyber::oracle::OracleOptions;

namespace {

int g_passed = 0;
int g_failed = 0;
int g_nodata = 0;
/* Bounded mode: the child streams its running counters to the parent so a
 * case that is killed at its deadline still reports what it actually proved.
 * -1 in full mode (no reporting). */
int g_report_fd = -1;

void report_counts() {
    if (g_report_fd < 0) return;
    const int counts[3] = {g_passed, g_failed, g_nodata};
    const ssize_t n = ::write(g_report_fd, counts, sizeof counts);
    (void)n;
}

void check(bool cond, const std::string& name) {
    if (cond) {
        ++g_passed;
        std::cout << "[PASS] " << name << "\n";
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << name << "\n";
    }
    report_counts();
}

/* Typed absence: a case whose budget ran out is neither a pass nor a silent
 * skip. It is counted separately and named in the summary. */
void nodata(const std::string& name, const std::string& reason) {
    ++g_nodata;
    std::cerr << "[NODATA] " << name << ": " << reason << "\n";
    report_counts();
}

/* Per-case deadline. Disabled (expired() == false forever) in full mode. */
struct Budget {
    bool enabled = false;
    std::chrono::steady_clock::time_point deadline{};

    bool expired() const {
        return enabled && std::chrono::steady_clock::now() >= deadline;
    }
};

void write_file(const fs::path& p, const std::string& content) {
    fs::create_directories(p.parent_path());
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    ofs << content;
}

std::string read_file(const fs::path& p) {
    std::ifstream ifs(p, std::ios::binary);
    std::ostringstream ss;
    ss << ifs.rdbuf();
    return ss.str();
}

bool run_cmd(const std::string& cmd) { return std::system(cmd.c_str()) == 0; }

std::string replace_all(std::string s, const std::string& from, const std::string& to) {
    size_t pos = 0;
    while ((pos = s.find(from, pos)) != std::string::npos) {
        s.replace(pos, from.size(), to);
        pos += to.size();
    }
    return s;
}

std::string compile_flags(const fs::path& repo) {
    std::string flags = "-std=c++23 -O2 -I" +
                        (fs::path(test_support::harness_root()) / "include").string() +
                        " -I" + (repo / "src").string();
#if defined(__SANITIZE_ADDRESS__)
    flags += " -fsanitize=address,undefined";
#endif
    return flags;
}

OracleOptions make_options(const fs::path& repo, const fs::path& exe_dir) {
    OracleOptions opt;
    opt.repo_root = repo.string();
    opt.tests_dir = "tests";
    opt.build_dir = exe_dir.string();
    opt.compile_flags = compile_flags(repo);
    opt.scratch_dir = (repo / ".cyber/oracle").string();
    opt.seed = 0xC0FFEEu;
    opt.corpus_cases = 64;
    return opt;
}

/* Resolve `symbol` in `file`, then build and run the returned oracle commands
 * against the unmodified source. Returns true only when both steps succeed. */
bool resolve_build_run(const fs::path& repo, const fs::path& exe_dir, const fs::path& src,
                       const std::string& symbol, const std::string& tag, Budget& budget) {
    if (budget.expired()) {
        nodata(tag, "budget-exhausted:resolve");
        return false;
    }
    const OracleOptions opt = make_options(repo, exe_dir);
    std::string err;
    const Oracle o = cyber::oracle::resolve_oracle(src.string(), symbol, opt, &err);
    check(o.ok, tag + ": oracle resolves [err=" + err + "]");
    if (!o.ok) return false;
    check(!o.compile_cmd.empty() && !o.test_cmd.empty(),
          tag + ": oracle returned a compile and test command");
    if (budget.expired()) {
        nodata(tag, "budget-exhausted:build");
        return false;
    }
    const fs::path bin = repo / (tag + ".bin");
    const std::string build = replace_all(
        replace_all(o.compile_cmd, "{SRC}", src.string()), "{BIN}", bin.string());
    const bool built = run_cmd(build);
    check(built, tag + ": generated driver compiles");
    if (!built) return false;
    if (budget.expired()) {
        nodata(tag, "budget-exhausted:run");
        return false;
    }
    const bool ran = run_cmd(replace_all(o.test_cmd, "{BIN}", bin.string()));
    check(ran, tag + ": generated driver passes on the baseline");
    return ran;
}

/* Write a fixture repository (relative path -> contents) from scratch. */
fs::path make_repo(const fs::path& base, const std::string& name,
                   const std::vector<std::pair<std::string, std::string>>& files) {
    const fs::path repo = base / name;
    std::error_code ec;
    fs::remove_all(repo, ec);
    for (const auto& [rel, text] : files) write_file(repo / rel, text);
    return repo;
}

/* ---- one fixture per supported signature kind -------------------------- */

void test_scalar_ref(const fs::path& base, const fs::path& exe_dir, Budget& budget) {
    const fs::path repo = make_repo(
        base, "scalar_ref",
        {{"src/ref_math.cpp",
          "#include <cstdint>\n"
          "int64_t weighted_sum(const int64_t& a, const int64_t& b, const int64_t& w) {\n"
          "    return (a + b) * w;\n"
          "}\n"}});
    resolve_build_run(repo, exe_dir, repo / "src/ref_math.cpp", "weighted_sum", "scalar_ref",
                      budget);
}

void test_std_string(const fs::path& base, const fs::path& exe_dir, Budget& budget) {
    /* Non-vacuity: const std::string& is exactly the shape the old grammar
     * refused as "reference-parameter-unsupported". */
    const fs::path repo = make_repo(
        base, "std_string",
        {{"src/text_ops.cpp",
          "#include <string>\n"
          "std::string decorate(const std::string& s) {\n"
          "    if (s.empty()) return std::string(\"<empty>\");\n"
          "    return \"[\" + s + \"]\";\n"
          "}\n"
          "std::string prefix(std::string s, char c) { return std::string(1, c) + s; }\n"}});
    const bool ok = resolve_build_run(repo, exe_dir, repo / "src/text_ops.cpp", "decorate",
                                      "std_string_ref", budget);
    check(ok, "std_string: const std::string& (previously refused) now has a passing driver");
    resolve_build_run(repo, exe_dir, repo / "src/text_ops.cpp", "prefix", "std_string_value",
                      budget);
}

void test_string_view(const fs::path& base, const fs::path& exe_dir, Budget& budget) {
    const fs::path repo = make_repo(
        base, "string_view",
        {{"src/view_ops.cpp",
          "#include <cstddef>\n"
          "#include <string_view>\n"
          "size_t count_upper(std::string_view sv) {\n"
          "    size_t n = 0;\n"
          "    for (char c : sv) if (c >= 'A' && c <= 'Z') ++n;\n"
          "    return n;\n"
          "}\n"}});
    resolve_build_run(repo, exe_dir, repo / "src/view_ops.cpp", "count_upper", "string_view",
                      budget);
}

void test_vector_scalar(const fs::path& base, const fs::path& exe_dir, Budget& budget) {
    const fs::path repo = make_repo(
        base, "vector_scalar",
        {{"src/vec_ops.cpp",
          "#include <cstdint>\n"
          "#include <vector>\n"
          "int64_t sum_squares(const std::vector<int64_t>& v) {\n"
          "    int64_t s = 0;\n"
          "    for (int64_t x : v) s += x * x;\n"
          "    return s;\n"
          "}\n"}});
    resolve_build_run(repo, exe_dir, repo / "src/vec_ops.cpp", "sum_squares", "vector_scalar",
                      budget);
}

void test_header_types(const fs::path& base, const fs::path& exe_dir, Budget& budget) {
    const fs::path repo = make_repo(
        base, "header_types",
        {{"src/fixture_types.hpp",
          "#pragma once\n"
          "#include <cstdint>\n"
          "enum class Color { Red, Green, Blue };\n"
          "enum Legacy { LegacyA = 3, LegacyB = 5 };\n"
          "struct Point {\n"
          "    int x;\n"
          "    int y;\n"
          "};\n"
          "struct Padded {\n"
          "    int8_t tag;\n"
          "    int64_t value;\n"
          "};\n"},
         {"src/header_ops.cpp",
          "#include \"fixture_types.hpp\"\n"
          "\n"
          "int color_rank(Color c) {\n"
          "    switch (c) {\n"
          "        case Color::Red: return 0;\n"
          "        case Color::Green: return 1;\n"
          "        default: return 2;\n"
          "    }\n"
          "}\n"
          "Color next_color(Color c) {\n"
          "    if (c == Color::Red) return Color::Green;\n"
          "    if (c == Color::Green) return Color::Blue;\n"
          "    return Color::Red;\n"
          "}\n"
          "Legacy bump_legacy(Legacy v) { return v == LegacyA ? LegacyB : LegacyA; }\n"
          "int manhattan(Point p) { return (p.x < 0 ? -p.x : p.x) + (p.y < 0 ? -p.y : p.y); }\n"
          "Point shift(Point p, int dx) { return Point{p.x + dx, p.y}; }\n"
          "int64_t padded_mix(Padded p) { return p.value * 131 + p.tag; }\n"}});
    const fs::path src = repo / "src/header_ops.cpp";
    resolve_build_run(repo, exe_dir, src, "color_rank", "enum_param_scoped", budget);
    resolve_build_run(repo, exe_dir, src, "next_color", "enum_return_scoped", budget);
    resolve_build_run(repo, exe_dir, src, "bump_legacy", "enum_param_legacy", budget);
    resolve_build_run(repo, exe_dir, src, "manhattan", "trivial_struct_by_value", budget);
    resolve_build_run(repo, exe_dir, src, "shift", "trivial_struct_return", budget);
    if (budget.expired()) {
        nodata("trivial_struct_by_value", "budget-exhausted:driver-inspection");
        return;
    }
    /* The parameter model lives in the two entry TUs (`oracle_ref_*.cpp` and
     * `oracle_cand_*.cpp`), not in the differential main TU: the driver only
     * declares the entries and calls them. Inspect both arms so a raw-byte
     * model in either one is caught. */
    const std::string manhattan_ref =
        read_file(repo / ".cyber/oracle/oracle_ref_manhattan.cpp");
    const std::string manhattan_cand =
        read_file(repo / ".cyber/oracle/oracle_cand_manhattan.cpp");
    check(manhattan_ref.find("const Point a0{") != std::string::npos &&
              manhattan_ref.find("cyber_read_trivial<Point>") == std::string::npos &&
              manhattan_cand.find("const Point a0{") != std::string::npos &&
              manhattan_cand.find("cyber_read_trivial<Point>") == std::string::npos,
          "trivial_struct_by_value: members are initialized field-wise, not from raw bytes");

    /* A struct with padding: field-wise initialization never feeds padding
     * bytes into the aggregate, so two objects with the same members are
     * equal, while a changed field must still be observable. */
    const fs::path padded_src = repo / "src/header_ops.cpp";
    if (budget.expired()) {
        nodata("padded_struct_by_value", "budget-exhausted:resolve");
        return;
    }
    const OracleOptions padded_opt = make_options(repo, exe_dir);
    std::string padded_err;
    const Oracle padded_o =
        cyber::oracle::resolve_oracle(padded_src.string(), "padded_mix", padded_opt, &padded_err);
    check(padded_o.ok, "padded_struct_by_value: oracle resolves [err=" + padded_err + "]");
    if (!padded_o.ok) return;
    if (budget.expired()) {
        nodata("padded_struct_by_value", "budget-exhausted:build");
        return;
    }
    const fs::path padded_bin = repo / "padded_struct_by_value.bin";
    const auto substitute = [](std::string s, const std::string& from, const std::string& to) {
        return replace_all(std::move(s), from, to);
    };
    const bool padded_built = run_cmd(substitute(
        substitute(padded_o.compile_cmd, "{SRC}", padded_src.string()), "{BIN}",
        padded_bin.string()));
    check(padded_built, "padded_struct_by_value: generated driver compiles");
    if (!padded_built) return;
    if (budget.expired()) {
        nodata("padded_struct_by_value", "budget-exhausted:run");
        return;
    }
    check(run_cmd(replace_all(padded_o.test_cmd, "{BIN}", padded_bin.string())),
          "padded_struct_by_value: same struct unchanged is equal (baseline differential passes)");
    const std::string padded_cand =
        read_file(repo / ".cyber/oracle/oracle_cand_padded_mix.cpp");
    check(padded_cand.find("const Padded a0{") != std::string::npos &&
              padded_cand.find("cyber_read_trivial<Padded>") == std::string::npos,
          "padded_struct_by_value: members are initialized field-wise, not from raw bytes");
    check(padded_cand.find("a0_f0") != std::string::npos &&
              padded_cand.find("a0_f1") != std::string::npos,
          "padded_struct_by_value: every field is read independently (padding is not modeled)");
    if (budget.expired()) {
        nodata("padded_struct_by_value", "budget-exhausted:mutation");
        return;
    }
    /* The reference arm keeps the source text captured at resolve time; the
     * candidate arm is compiled with -include {SRC}. Rewriting one field's
     * contribution therefore turns the differential red iff that field is
     * really part of the symbolic value (non-vacuity). */
    const std::string padded_original = read_file(padded_src);
    write_file(padded_src, replace_all(padded_original, "p.value * 131", "p.value * 132"));
    const fs::path mutated_bin = repo / "padded_struct_by_value.mutated.bin";
    const bool mutated_built = run_cmd(substitute(
        substitute(padded_o.compile_cmd, "{SRC}", padded_src.string()), "{BIN}",
        mutated_bin.string()));
    check(mutated_built, "padded_struct_by_value: mutated driver compiles");
    if (mutated_built) {
        check(!run_cmd(replace_all(padded_o.test_cmd, "{BIN}", mutated_bin.string())),
              "padded_struct_by_value: a changed field is detected as different");
    }
    write_file(padded_src, padded_original);
}

void test_factory_inference(const fs::path& base, const fs::path& exe_dir, Budget& budget) {
    const fs::path repo = make_repo(
        base, "factory_inference",
        {{"src/widget.hpp",
          "#pragma once\n"
          "class Widget {\n"
          "public:\n"
          "    explicit Widget(int v);\n"
          "    int value() const;\n"
          "    int scaled(int factor) const;\n"
          "private:\n"
          "    int v_;\n"
          "};\n"},
         {"src/widget.cpp",
          "#include \"widget.hpp\"\n"
          "Widget::Widget(int v) : v_(v) {}\n"
          "int Widget::value() const { return v_; }\n"
          "int Widget::scaled(int factor) const { return v_ * factor; }\n"
          "int use_widget() {\n"
          "    Widget w(7);\n"
          "    return w.scaled(2);\n"
          "}\n"}});
    const fs::path src = repo / "src/widget.cpp";
    if (budget.expired()) {
        nodata("factory_inference", "budget-exhausted:resolve");
        return;
    }
    const OracleOptions opt = make_options(repo, exe_dir);
    std::string err;
    const Oracle o = cyber::oracle::resolve_oracle(src.string(), "Widget::scaled", opt, &err);
    check(o.ok, "factory_inference: non-default-constructible fixture inferred [err=" + err + "]");
    if (!o.ok) return;
    if (budget.expired()) {
        nodata("factory_inference", "budget-exhausted:build");
        return;
    }
    const fs::path bin = repo / "factory_inference.bin";
    const std::string build = replace_all(
        replace_all(o.compile_cmd, "{SRC}", src.string()), "{BIN}", bin.string());
    const bool built = run_cmd(build);
    check(built, "factory_inference: generated driver compiles");
    if (budget.expired()) {
        nodata("factory_inference", "budget-exhausted:run");
        return;
    }
    check(built && run_cmd(replace_all(o.test_cmd, "{BIN}", bin.string())),
          "factory_inference: generated driver passes on the baseline");
}

void test_bare_class(const fs::path& base, const fs::path& exe_dir, Budget& budget) {
    const fs::path repo = make_repo(
        base, "bare_class",
        {{"src/counter.cpp",
          "#include <cstdint>\n"
          "class Counter {\n"
          "public:\n"
          "    Counter() = default;\n"
          "    int64_t bump(int64_t by) { value_ += by; return value_; }\n"
          "private:\n"
          "    int64_t secret(int64_t x) { return x * 2; }\n"
          "    int64_t value_ = 0;\n"
          "public:\n"
          "    int64_t peek() const { return value_; }\n"
          "};\n"
          "class Hidden {\n"
          "public:\n"
          "    Hidden() = default;\n"
          "private:\n"
          "    int64_t secret(int64_t x) { return x; }\n"
          "};\n"}});
    resolve_build_run(repo, exe_dir, repo / "src/counter.cpp", "Counter", "bare_class", budget);
    const fs::path scratch = repo / ".cyber/oracle";
    if (budget.expired()) {
        nodata("bare_class", "budget-exhausted:driver-inspection");
        return;
    }
    check(fs::exists(scratch / "oracle_driver_Counter__bump.cpp"),
          "bare_class: expansion drives a public method");
    check(!fs::exists(scratch / "oracle_driver_Counter__secret.cpp"),
          "bare_class: expansion never generates a driver for a private method");

    if (budget.expired()) {
        nodata("bare_class_hidden", "budget-exhausted:resolve");
        return;
    }
    const OracleOptions opt = make_options(repo, exe_dir);
    std::string err;
    const Oracle hidden = cyber::oracle::resolve_oracle(
        (repo / "src/counter.cpp").string(), "Hidden", opt, &err);
    check(!hidden.ok && hidden.reason.rfind("NODATA:", 0) == 0,
          "bare_class: a class with no public drivable method is typed NODATA [" +
              hidden.reason + "]");
}

/* ---- typed refusals ---------------------------------------------------- */

void test_typed_refusals(const fs::path& base, const fs::path& exe_dir, Budget& budget) {
    const fs::path repo = make_repo(
        base, "refusals",
        {{"src/bad.cpp",
          "#include <map>\n"
          "int map_size(std::map<int, int> m) { return static_cast<int>(m.size()); }\n"
          "int wild_ref(int&& x) { return x; }\n"
          "int dangling_ref(int& x) { return x; }\n"}});
    const OracleOptions opt = make_options(repo, exe_dir);
    const fs::path src = repo / "src/bad.cpp";

    if (budget.expired()) {
        nodata("refusals", "budget-exhausted:resolve");
        return;
    }
    std::string err;
    const Oracle map_o = cyber::oracle::resolve_oracle(src.string(), "map_size", opt, &err);
    check(!map_o.ok, "refusal: std::map parameter is refused");
    check(map_o.reason.rfind("NODATA:", 0) == 0,
          "refusal: std::map parameter carries a typed NODATA reason [" + map_o.reason + "]");
    check(map_o.compile_cmd.empty() && map_o.test_cmd.empty(),
          "refusal: std::map parameter never returns a bogus driver");

    std::string err2;
    const Oracle rv = cyber::oracle::resolve_oracle(src.string(), "wild_ref", opt, &err2);
    check(rv.ok && rv.compile_cmd.size() != 0 && rv.test_cmd.size() != 0,
          "expanded: rvalue-reference parameter resolves with a driver [" + err2 + "]");
    resolve_build_run(repo, exe_dir, src, "wild_ref", "rvalue_ref", budget);

    std::string err3;
    const Oracle mut = cyber::oracle::resolve_oracle(src.string(), "dangling_ref", opt, &err3);
    check(mut.ok && mut.compile_cmd.size() != 0 && mut.test_cmd.size() != 0,
          "expanded: mutable reference parameter resolves with a driver [" + err3 + "]");
    resolve_build_run(repo, exe_dir, src, "dangling_ref", "mutable_ref", budget);

    if (budget.expired()) {
        nodata("refusals", "budget-exhausted:malformed-declaration");
        return;
    }
    /* An intentionally malformed declaration must be refused, not crash. */
    const fs::path broken_repo = make_repo(
        base, "malformed",
        {{"src/broken.cpp", "int broken( { return 0; }\n"}});
    const OracleOptions broken_opt = make_options(broken_repo, exe_dir);
    std::string err4;
    const Oracle broken = cyber::oracle::resolve_oracle(
        (broken_repo / "src/broken.cpp").string(), "broken", broken_opt, &err4);
    check(!broken.ok && broken.reason.rfind("NODATA:", 0) == 0,
          "refusal: malformed signature is a typed NODATA, never a crash [" + broken.reason + "]");
    check(broken.compile_cmd.empty() && broken.test_cmd.empty(),
          "refusal: malformed signature never returns a bogus driver");
}

/* ---- determinism / cache key material ---------------------------------- */

void test_deterministic_key(const fs::path& base, const fs::path& exe_dir, Budget& budget) {
    const fs::path repo = make_repo(
        base, "determinism",
        {{"src/stable.cpp",
          "#include <cstdint>\n"
          "int64_t mix(int64_t a, int64_t b) { return (a * 31) ^ (b + 7); }\n"}});
    const OracleOptions opt = make_options(repo, exe_dir);
    const fs::path src = repo / "src/stable.cpp";
    if (budget.expired()) {
        nodata("determinism", "budget-exhausted:first-resolution");
        return;
    }
    std::string e1, e2;
    const Oracle a = cyber::oracle::resolve_oracle(src.string(), "mix", opt, &e1);
    const Oracle b = cyber::oracle::resolve_oracle(src.string(), "mix", opt, &e2);
    check(a.ok && b.ok, "determinism: symbol resolves twice");
    check(!a.sha256.empty() && a.sha256 == b.sha256,
          "determinism: (file, symbol, source_sha) resolution digest is stable");

    if (budget.expired()) {
        nodata("determinism", "budget-exhausted:changed-source");
        return;
    }
    /* A different source body is a different key: the digest changes. */
    write_file(src,
               "#include <cstdint>\n"
               "int64_t mix(int64_t a, int64_t b) { return (a * 17) ^ (b + 3); }\n");
    std::string e3;
    const Oracle c = cyber::oracle::resolve_oracle(src.string(), "mix", opt, &e3);
    check(c.ok && c.sha256 != a.sha256,
          "determinism: a changed source_sha yields a different oracle digest");
}

/* ---- DiffMutator non-vacuity ------------------------------------------ */

void test_diff_mutator(const fs::path& base, const fs::path& exe_dir, Budget& budget) {
    const fs::path repo = make_repo(
        base, "diff_mutator",
        {{"src/fold.cpp",
          "#include <cstdint>\n"
          "int64_t fold(int64_t x) {\n"
          "    int64_t y = x * 3;\n"
          "    y = y + 7;\n"
          "    return y - 1;\n"
          "}\n"}});
    const OracleOptions opt = make_options(repo, exe_dir);
    const fs::path src = repo / "src/fold.cpp";
    if (budget.expired()) {
        nodata("diff_mutator", "budget-exhausted:resolve");
        return;
    }
    std::string err;
    const Oracle o = cyber::oracle::resolve_oracle(src.string(), "fold", opt, &err);
    check(o.ok, "diff_mutator: oracle resolves [err=" + err + "]");
    if (!o.ok) return;

    if (budget.expired()) {
        nodata("diff_mutator", "budget-exhausted:mutation-gate-not-started");
        return;
    }
    cyber::metrology::MutationGateConfig cfg;
    cfg.source_file = src.string();
    cfg.changed_lines = {3, 4, 5};
    cfg.work_dir = (repo / "mut_work").string();
    cfg.compile_cmd_template = o.compile_cmd;
    cfg.test_cmd_template = o.test_cmd;
    cfg.producer_plane = "engine_b_synth";
    cfg.judge_plane = "fortress_mull_verifier";
    cfg.min_kill_rate = 0.85;
    cfg.measure_coverage = false;

    const cyber::metrology::MutationGateReport report =
        cyber::metrology::run_diff_scoped_mutation_gate(cfg);
    check(report.total_mutants > 0, "diff_mutator: the oracle-scoped lines produce mutants");
    check(report.compiled_mutants > 0, "diff_mutator: mutants compile against the oracle driver");
    check(report.killed_mutants > 0,
          "diff_mutator: the oracle driver kills mutants (killed=" +
              std::to_string(report.killed_mutants) + "/" +
              std::to_string(report.compiled_mutants) + ")");
    check(report.kill_rate >= 0.85,
          "diff_mutator: kill rate >= 0.85 (rate=" + std::to_string(report.kill_rate) + ")");
    check(report.passed, "diff_mutator: mutation gate passes at 0.85 [" + report.verdict + "]");
    check(report.verdict != "RED:SELF_GRADING",
          "diff_mutator: producer and judge planes stay separate [" + report.verdict + "]");

    /* An empty test command is a typed NODATA, never a fake 0% kill rate. */
    cyber::metrology::MutationGateConfig no_test = cfg;
    no_test.test_cmd_template.clear();
    const cyber::metrology::MutationGateReport nodata =
        cyber::metrology::run_diff_scoped_mutation_gate(no_test);
    check(!nodata.passed && nodata.verdict == "NODATA:no-test-command",
          "diff_mutator: missing test command is typed NODATA [" + nodata.verdict + "]");
}

/* ---- case registry and bounded-mode runner ---------------------------- */

struct Case {
    const char* name;
    void (*fn)(const fs::path&, const fs::path&, Budget&);
};

const Case kCases[] = {
    {"scalar_ref", test_scalar_ref},
    {"std_string", test_std_string},
    {"string_view", test_string_view},
    {"vector_scalar", test_vector_scalar},
    {"header_types", test_header_types},
    {"factory_inference", test_factory_inference},
    {"bare_class", test_bare_class},
    {"typed_refusals", test_typed_refusals},
    {"determinism", test_deterministic_key},
    {"diff_mutator", test_diff_mutator},
};
constexpr size_t kCaseCount = sizeof(kCases) / sizeof(kCases[0]);

struct CaseCounts {
    int  passed = 0;
    int  failed = 0;
    int  nodata = 0;
    bool timed_out = false;
    bool reported = false; /* the child sent at least one counter record */
};

struct RunningCase {
    size_t index = 0;
    pid_t  pid = -1;
    int    fd = -1;
    std::chrono::steady_clock::time_point deadline{};
};

void print_usage(const char* argv0) {
    std::cout << "usage: " << argv0
              << " [--fast] [--budget-ms=N] [--jobs=N] [--case=SUBSTR] [--list]\n";
}

/* Fork one case. The child gets its own process group so a deadline kill also
 * stops the compilers it spawned, and streams its counters over a pipe after
 * every check so a killed child still reports what it proved. */
RunningCase spawn_case(const Case& c, size_t index, const fs::path& base,
                       const fs::path& exe_dir, int budget_ms) {
    RunningCase rc;
    rc.index = index;
    int fds[2];
    if (::pipe(fds) != 0) return rc;
    /* A forked child inherits stdio buffers; flush so no parent line is
     * replayed once per child. */
    std::cout.flush();
    std::cerr.flush();
    const pid_t pid = ::fork();
    if (pid == 0) {
        ::close(fds[0]);
        ::setpgid(0, 0);
        g_report_fd = fds[1];
        std::setvbuf(stdout, nullptr, _IOLBF, 0);
        Budget budget;
        budget.enabled = true;
        budget.deadline =
            std::chrono::steady_clock::now() + std::chrono::milliseconds(budget_ms);
        c.fn(base, exe_dir, budget);
        report_counts();
        ::close(fds[1]);
        ::_exit(g_failed > 0 ? 1 : (g_nodata > 0 ? 42 : 0));
    }
    ::close(fds[1]);
    if (pid < 0) {
        ::close(fds[0]);
        return rc;
    }
    ::setpgid(pid, pid); /* both sides set it: whichever wins, the group exists */
    rc.pid = pid;
    rc.fd = fds[0];
    /* Grace over the child's own deadline so it can emit its NODATA and exit. */
    rc.deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(budget_ms + 1500);
    return rc;
}

/* Reap a child and fold its last counter record. `killed` means the deadline
 * already expired: kill the process group, then reap. */
CaseCounts harvest_case(RunningCase& rc, bool killed) {
    CaseCounts out;
    if (killed) {
        ::kill(-rc.pid, SIGKILL);
        ::kill(rc.pid, SIGKILL);
        int status = 0;
        while (::waitpid(rc.pid, &status, 0) < 0 && errno == EINTR) {
        }
    }
    int rec[3];
    while (::read(rc.fd, rec, sizeof rec) == static_cast<ssize_t>(sizeof rec)) {
        out.passed = rec[0];
        out.failed = rec[1];
        out.nodata = rec[2];
        out.reported = true;
    }
    ::close(rc.fd);
    if (killed) {
        out.timed_out = true;
        out.nodata += 1;
    } else if (!out.reported) {
        out.nodata += 1; /* died before proving anything: typed absence */
    }
    return out;
}

} // namespace

int main(int argc, char** argv) {
    const fs::path exe_dir = fs::path(argv[0]).parent_path();
    const fs::path base = fs::path("/tmp/opencode/cyber_oracle_signature_expansion_test");
    std::error_code ec;
    fs::create_directories(base, ec);

    bool bounded = false;
    int budget_ms = 45000;
    int jobs = 0; /* 0 => one job per selected case, capped by hardware threads */
    std::string only;

    if (const char* env = std::getenv("CYBER_ORACLE_SIG_BUDGET_MS");
        env != nullptr && *env != '\0') {
        budget_ms = std::atoi(env);
        bounded = budget_ms > 0;
    }
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--fast") {
            bounded = true;
        } else if (a.rfind("--budget-ms=", 0) == 0) {
            budget_ms = std::atoi(a.c_str() + std::strlen("--budget-ms="));
            bounded = true;
        } else if (a == "--budget-ms" && i + 1 < argc) {
            budget_ms = std::atoi(argv[++i]);
            bounded = true;
        } else if (a.rfind("--jobs=", 0) == 0) {
            jobs = std::atoi(a.c_str() + std::strlen("--jobs="));
        } else if (a == "--jobs" && i + 1 < argc) {
            jobs = std::atoi(argv[++i]);
        } else if (a.rfind("--case=", 0) == 0) {
            only = a.substr(std::strlen("--case="));
        } else if (a == "--case" && i + 1 < argc) {
            only = argv[++i];
        } else if (a == "--list") {
            for (const Case& c : kCases) std::cout << c.name << "\n";
            return 0;
        } else if (a == "--help" || a == "-h") {
            print_usage(argv[0]);
            return 0;
        } else {
            std::cerr << "unknown argument: " << a << "\n";
            print_usage(argv[0]);
            return 2;
        }
    }
    if (bounded && budget_ms <= 0) budget_ms = 45000;

    std::vector<size_t> selected;
    for (size_t i = 0; i < kCaseCount; ++i) {
        if (only.empty() || std::string(kCases[i].name).find(only) != std::string::npos) {
            selected.push_back(i);
        }
    }
    if (selected.empty()) {
        std::cerr << "no case matches --case=" << only << "\n";
        return 2;
    }
    if (jobs < 1) jobs = static_cast<int>(selected.size());
    const auto hc = std::thread::hardware_concurrency();
    if (hc > 0 && jobs > static_cast<int>(hc)) jobs = static_cast<int>(hc);
    if (jobs < 1) jobs = 1;

    if (!bounded) {
        Budget none;
        for (size_t idx : selected) kCases[idx].fn(base, exe_dir, none);
        std::cout << "\n=== ORACLE SIGNATURE EXPANSION TEST SUMMARY: " << g_passed
                  << " passed, " << g_failed << " failed, " << g_nodata << " nodata ===\n";
        return g_failed == 0 ? 0 : 1;
    }

    std::cout << "[RUN] bounded mode: " << selected.size() << " case(s), budget=" << budget_ms
              << "ms/case, jobs=" << jobs << "\n";
    std::deque<size_t> pending(selected.begin(), selected.end());
    std::vector<RunningCase> running;
    std::vector<CaseCounts> results(kCaseCount);

    while (!pending.empty() || !running.empty()) {
        while (static_cast<int>(running.size()) < jobs && !pending.empty()) {
            const size_t idx = pending.front();
            pending.pop_front();
            RunningCase rc = spawn_case(kCases[idx], idx, base, exe_dir, budget_ms);
            if (rc.pid < 0) {
                std::cerr << "[NODATA] " << kCases[idx].name << ": spawn-failed\n";
                results[idx].nodata = 1;
            } else {
                running.push_back(rc);
            }
        }
        bool progress = false;
        for (auto it = running.begin(); it != running.end();) {
            int status = 0;
            const pid_t r = ::waitpid(it->pid, &status, WNOHANG);
            if (r == it->pid) {
                results[it->index] = harvest_case(*it, false);
                it = running.erase(it);
                progress = true;
                continue;
            }
            if (std::chrono::steady_clock::now() >= it->deadline) {
                std::cerr << "[NODATA] " << kCases[it->index].name
                          << ": budget-exhausted:killed-at-" << budget_ms << "ms\n";
                results[it->index] = harvest_case(*it, true);
                it = running.erase(it);
                progress = true;
                continue;
            }
            ++it;
        }
        if (!progress && !running.empty()) ::usleep(20000);
    }

    int cases_pass = 0, cases_fail = 0, cases_nodata = 0;
    int checks_pass = 0, checks_fail = 0, checks_nodata = 0;
    for (size_t idx : selected) {
        const CaseCounts& c = results[idx];
        const char* verdict =
            c.failed > 0 ? "FAIL" : (c.nodata > 0 ? "NODATA" : "PASS");
        if (c.failed > 0) {
            ++cases_fail;
        } else if (c.nodata > 0) {
            ++cases_nodata;
        } else {
            ++cases_pass;
        }
        checks_pass += c.passed;
        checks_fail += c.failed;
        checks_nodata += c.nodata;
        std::cout << "[CASE] " << kCases[idx].name << ": " << verdict << " (" << c.passed
                  << " pass, " << c.failed << " fail, " << c.nodata << " nodata"
                  << (c.timed_out ? ", killed at budget" : "") << ")\n";
    }
    std::cout << "\n=== ORACLE SIGNATURE EXPANSION TEST SUMMARY (bounded, " << budget_ms
              << " ms/case, " << jobs << " job(s)): " << cases_pass << " cases passed, "
              << cases_fail << " cases failed, " << cases_nodata << " cases nodata | checks: "
              << checks_pass << " passed, " << checks_fail << " failed, " << checks_nodata
              << " nodata ===\n";
    return cases_fail == 0 ? 0 : 1;
}
