#include "cyber/target_oracle.hpp"

#include "scratch_root.hpp"

#include "harness_root.hpp"

#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <atomic>
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <thread>
#include <utility>
#include <vector>

namespace fs = std::filesystem;

namespace {

int g_passed = 0;
int g_failed = 0;

/* When the suite runs its independent cases on a worker pool each case keeps
 * its own tally and transcript, merged back in declaration order afterwards:
 * the assertions and the printed order are exactly the sequential ones. */
struct CaseLog {
    int         passed = 0;
    int         failed = 0;
    std::string text;
};
thread_local CaseLog* t_case = nullptr;

void check(bool cond, const std::string& name) {
    if (t_case != nullptr) {
        if (cond) {
            ++t_case->passed;
            t_case->text += "[PASS] " + name + "\n";
        } else {
            ++t_case->failed;
            t_case->text += "[FAIL] " + name + "\n";
        }
        return;
    }
    if (cond) {
        ++g_passed;
        std::cout << "[PASS] " << name << "\n";
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << name << "\n";
    }
}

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

/* -I directories a driver command carries, in order. */
std::vector<std::string> command_include_dirs(const std::string& cmd) {
    std::vector<std::string> out;
    std::istringstream is(cmd);
    std::string tok;
    while (is >> tok) {
        if (tok == "-I") {
            if (is >> tok) out.push_back(tok);
        } else if (tok.rfind("-I", 0) == 0 && tok.size() > 2) {
            out.push_back(tok.substr(2));
        }
    }
    return out;
}

/* True when one of the command's include dirs actually resolves the harness
 * header the generated driver includes. This is independent of the cwd. */
bool resolves_harness_verifier(const std::string& cmd) {
    std::error_code ec;
    for (const std::string& dir : command_include_dirs(cmd)) {
        if (fs::is_regular_file(fs::path(dir) / "cyber" / "verifier.hpp", ec)) return true;
    }
    return false;
}

std::string run_capture(const std::string& cmd) {
    std::string out;
    FILE* pipe = popen(cmd.c_str(), "r");
    if (!pipe) return out;
    char buf[4096];
    size_t n = 0;
    while ((n = fread(buf, 1, sizeof(buf), pipe)) > 0) out.append(buf, n);
    pclose(pipe);
    return out;
}

std::string replace_all(std::string s, const std::string& from, const std::string& to) {
    size_t pos = 0;
    while ((pos = s.find(from, pos)) != std::string::npos) {
        s.replace(pos, from.size(), to);
        pos += to.size();
    }
    return s;
}

std::string compile_flags() {
    std::string flags =
        "-std=c++23 -O2 -I" + (fs::path(test_support::harness_root()) / "include").string();
#if defined(__SANITIZE_ADDRESS__)
    /* The oracle's generated driver links the instrumented harness library, so
     * it must link the sanitizer runtime too; otherwise ASan aborts at startup
     * ("ASan runtime does not come first in initial library list") and the
     * baseline differential can never pass. */
    flags += " -fsanitize=address,undefined";
#endif
    return flags;
}

/* A fixture with a real test TU that references the symbol. */
void test_existing_covering_test(const fs::path& base, const fs::path& exe_dir) {
    const fs::path repo = base / "existing";
    std::error_code ec;
    fs::remove_all(repo, ec);
    write_file(repo / "src/math_ops.cpp",
               "#include <cstdint>\n"
               "int64_t add_two(int64_t a, int64_t b) { return a + b; }\n");
    write_file(repo / "tests/test_math_ops.cpp",
               "#include <cstdint>\n"
               "int64_t add_two(int64_t a, int64_t b);\n"
               "int main() { return add_two(2, 3) == 5 ? 0 : 1; }\n");

    cyber::oracle::OracleOptions opt;
    opt.repo_root = repo.string();
    opt.tests_dir = "tests";
    opt.build_dir = exe_dir.string();
    opt.compile_flags = compile_flags();
    opt.scratch_dir = (repo / ".cyber/oracle").string();

    std::string err;
    const cyber::oracle::Oracle o =
        cyber::oracle::resolve_oracle("src/math_ops.cpp", "add_two", opt, &err);
    check(o.ok, "existing test: oracle resolves");
    check(o.covering_tests.size() == 1 &&
              o.covering_tests[0].find("tests/test_math_ops.cpp") != std::string::npos,
          "existing test: covering TU recorded");
    check(o.test_cmd == "{BIN}", "existing test: test command runs the built binary");
    check(o.compile_cmd.find("test_math_ops.cpp") != std::string::npos,
          "existing test: compile command builds target with its test");

    const fs::path bin = repo / "existing.bin";
    const std::string build = replace_all(
        replace_all(o.compile_cmd, "{SRC}", (repo / "src/math_ops.cpp").string()), "{BIN}",
        bin.string());
    check(run_cmd(build), "existing test: oracle commands build");
    check(run_cmd(bin.string()), "existing test: oracle test passes on baseline");

    std::string err2;
    const cyber::oracle::Oracle o2 =
        cyber::oracle::resolve_oracle("src/math_ops.cpp", "add_two", opt, &err2);
    check(o.sha256 == o2.sha256 && !o.sha256.empty(),
          "existing test: oracle sha is deterministic");
}

/* No covering test: a generated differential driver against the baseline. */
void test_generated_differential(const fs::path& base, const fs::path& exe_dir) {
    const fs::path repo = base / "generated";
    std::error_code ec;
    fs::remove_all(repo, ec);
    const std::string baseline =
        "#include <cstdint>\n"
        "int clamp_add(int a, int b) {\n"
        "    const int s = a + b;\n"
        "    if (s > 100) return 100;\n"
        "    if (s < -100) return -100;\n"
        "    return s;\n"
        "}\n";
    write_file(repo / "src/clamp.cpp", baseline);

    cyber::oracle::OracleOptions opt;
    opt.repo_root = repo.string();
    opt.tests_dir = "tests";
    opt.build_dir = exe_dir.string();
    opt.compile_flags = compile_flags();
    opt.scratch_dir = (repo / ".cyber/oracle").string();
    opt.seed = 1234;
    opt.corpus_cases = 96;

    std::string err;
    const cyber::oracle::Oracle o =
        cyber::oracle::resolve_oracle("src/clamp.cpp", "clamp_add", opt, &err);
    check(o.ok, "generated: differential oracle resolves without a covering test");
    check(!o.covering_tests.empty() &&
              o.covering_tests[0].rfind("<generated:differential:", 0) == 0,
          "generated: covering test is the generated differential driver");
    check(o.compile_cmd.find("oracle_driver_clamp_add.cpp") != std::string::npos &&
              o.compile_cmd.find("__oracle_ref") != std::string::npos,
          "generated: compile command builds the driver and the renamed baseline");
    check(o.test_cmd == "{BIN}", "generated: test command runs the differential binary");

    auto build_and_run = [&](const fs::path& src, const fs::path& bin) {
        const std::string cmd = replace_all(
            replace_all(o.compile_cmd, "{SRC}", src.string()), "{BIN}", bin.string());
        return run_cmd(cmd) && run_cmd(bin.string());
    };

    const fs::path base_bin = repo / "baseline.bin";
    check(build_and_run(repo / "src/clamp.cpp", base_bin),
          "generated: baseline compiles and the differential passes");

    std::string mutant = baseline;
    mutant = replace_all(mutant, "const int s = a + b;", "const int s = a - b;");
    write_file(repo / "src/clamp_mutant.cpp", mutant);
    const fs::path mut_bin = repo / "mutant.bin";
    check(!build_and_run(repo / "src/clamp_mutant.cpp", mut_bin),
          "generated: arithmetic mutant is killed by the differential oracle");

    const cyber::oracle::Oracle o2 =
        cyber::oracle::resolve_oracle("src/clamp.cpp", "clamp_add", opt, &err);
    check(o.sha256 == o2.sha256 && !o.sha256.empty(),
          "generated: oracle sha is deterministic");
}

/* Neither a covering test nor a generatable signature. */
void test_unresolvable(const fs::path& base, const fs::path& exe_dir) {
    const fs::path repo = base / "unresolvable";
    std::error_code ec;
    fs::remove_all(repo, ec);
    write_file(repo / "src/other.cpp", "int other() { return 0; }\n");

    cyber::oracle::OracleOptions opt;
    opt.repo_root = repo.string();
    opt.tests_dir = "tests";
    opt.build_dir = exe_dir.string();
    opt.compile_flags = compile_flags();

    std::string err;
    const cyber::oracle::Oracle o =
        cyber::oracle::resolve_oracle("src/other.cpp", "missing_symbol", opt, &err);
    check(!o.ok, "unresolvable: oracle is not ok");
    check(o.reason == "NODATA:no-oracle:missing_symbol",
          "unresolvable: typed NODATA reason");
    check(o.test_cmd.empty() && o.compile_cmd.empty(),
          "unresolvable: no fabricated test or compile command");
}

/* A signature the bounded generator cannot drive is a typed NODATA. */
void test_unsupported_signature(const fs::path& base, const fs::path& exe_dir) {
    const fs::path repo = base / "unsupported";
    std::error_code ec;
    fs::remove_all(repo, ec);
    write_file(repo / "src/vec.cpp",
               "#include <cstdint>\n"
               "void deep_ptr(int*** p) { (void)p; }\n");

    cyber::oracle::OracleOptions opt;
    opt.repo_root = repo.string();
    opt.tests_dir = "tests";
    opt.build_dir = exe_dir.string();
    opt.compile_flags = compile_flags();

    std::string err;
    const cyber::oracle::Oracle o =
        cyber::oracle::resolve_oracle("src/vec.cpp", "deep_ptr", opt, &err);
    check(!o.ok && o.reason == "NODATA:no-oracle:deep_ptr",
          "unsupported: triple pointer is typed NODATA");
    check(!err.empty(), "unsupported: detail explains why");
}

/* Cut-wire: a target whose spliced source cannot compile is a typed NODATA
 * naming the compile refusal - never a silent pass and never a bogus driver. */
void test_uncompilable_target_is_typed_nodata(const fs::path& base, const fs::path& exe_dir) {
    const fs::path repo = base / "uncompilable";
    std::error_code ec;
    fs::remove_all(repo, ec);
    write_file(repo / "src/broken.cpp",
               "#include <cstdint>\n"
               "int64_t broken_add(int64_t a, int64_t b) {\n"
               "    return a + b + undeclared_identifier;\n"
               "}\n");

    cyber::oracle::OracleOptions opt;
    opt.repo_root = repo.string();
    opt.tests_dir = "tests";
    opt.build_dir = exe_dir.string();
    opt.compile_flags = compile_flags();
    opt.scratch_dir = (repo / ".cyber/oracle").string();

    std::string err;
    const cyber::oracle::Oracle o =
        cyber::oracle::resolve_oracle("src/broken.cpp", "broken_add", opt, &err);
    check(!o.ok, "uncompilable: oracle is not ok");
    check(o.reason == "NODATA:no-oracle:broken_add",
          "uncompilable: typed NODATA reason");
    check(err == "generated-driver-does-not-compile",
          "uncompilable: detail names the compile refusal [err=" + err + "]");
    check(o.compile_cmd.empty() && o.test_cmd.empty(),
          "uncompilable: no driver commands are claimed");
}

/* The generated driver is a harness consumer: it includes "cyber/verifier.hpp"
 * and links libcyber_harness.so. When the caller's flags cannot resolve that
 * header (cyberd derives -I from the target repo, which need not be the
 * harness), the include tree beside the harness library is used. This fixture
 * is exactly that shape: a plain repo with no include/ of its own. */
void test_harness_include_fallback(const fs::path& base, const fs::path& exe_dir) {
    const fs::path repo = base / "include_fallback";
    std::error_code ec;
    fs::remove_all(repo, ec);
    write_file(repo / "src/plain_ops.cpp",
               "#include <cstdint>\n"
               "int64_t plain_add(int64_t a, int64_t b) { return a + b; }\n");

    /* The fallback is defined for the shipped layout: the include tree sits at
     * or above the directory holding libcyber_harness.so. A private out-of-tree
     * build directory has no include/ above it, so the fixture owns the layout
     * instead of assuming the build dir is inside the source tree: a prefix
     * with lib/ (the library) and include/ (the real harness headers). */
    const fs::path prefix = base / "include_fallback_harness";
    fs::remove_all(prefix, ec);
    fs::create_directories(prefix / "lib", ec);
    fs::create_symlink(fs::absolute(fs::path(test_support::harness_root()) / "include", ec),
                      prefix / "include", ec);
    fs::create_symlink(fs::absolute(exe_dir / "libcyber_harness.so", ec),
                      prefix / "lib/libcyber_harness.so", ec);

    cyber::oracle::OracleOptions opt;
    opt.repo_root = repo.string();
    opt.tests_dir = "tests";
    opt.build_dir = (prefix / "lib").string();
    /* Deliberately no -I: the fixture has no include/cyber/verifier.hpp. */
    opt.compile_flags = "-std=c++23 -O2";
#if defined(__SANITIZE_ADDRESS__)
    /* The driver links the instrumented harness library; under a sanitizer it
     * must link the runtime too or ASan aborts before main ("ASan runtime does
     * not come first in initial library list") and the baseline differential
     * can never pass. No -I is added: the include fallback stays under test. */
    opt.compile_flags += " -fsanitize=address,undefined";
#endif
    opt.scratch_dir = (repo / ".cyber/oracle").string();
    opt.corpus_cases = 16;

    std::string err;
    const cyber::oracle::Oracle o =
        cyber::oracle::resolve_oracle("src/plain_ops.cpp", "plain_add", opt, &err);
    check(o.ok, "include fallback: oracle resolves without the caller's -I [" + err + "]");
    check(resolves_harness_verifier(o.compile_cmd),
          "include fallback: an include dir on the driver command resolves cyber/verifier.hpp");
    /* Resolving is not enough: the driver must build and the differential must
     * pass on the baseline, or the "oracle" would be a lie. */
    if (o.ok) {
        const fs::path bin = repo / "plain.bin";
        const std::string cmd = replace_all(
            replace_all(o.compile_cmd, "{SRC}", (repo / "src/plain_ops.cpp").string()),
            "{BIN}", bin.string());
        check(run_cmd(cmd), "include fallback: driver compiles");
        check(run_cmd(bin.string()), "include fallback: differential passes");

        /* Mutation sensitivity: the driver must really exercise plain_add.
         * A mutated baseline has to be killed by the differential, otherwise
         * the "passing" driver would be vacuous. */
        write_file(repo / "src/plain_ops.cpp",
                   "#include <cstdint>\n"
                   "int64_t plain_add(int64_t a, int64_t b) { return a - b; }\n");
        check(run_cmd(cmd), "include fallback: mutant driver compiles");
        check(!run_cmd(bin.string()),
              "include fallback: mutant is killed by the differential");
    }
}

/* Cut-wire for the fallback: when no include tree is reachable the driver
 * genuinely cannot compile, and the oracle says so as a typed NODATA. It never
 * degrades into a driver that trivially passes. */
void test_include_fallback_unreachable_is_typed_nodata(const fs::path& base,
                                                       const fs::path& exe_dir) {
    const fs::path repo = base / "include_unreachable";
    const fs::path isolated = base / "isolated_build";
    std::error_code ec;
    fs::remove_all(repo, ec);
    fs::remove_all(isolated, ec);
    fs::create_directories(isolated, ec);
    /* The library is present (so the verifier is "available") but no include
     * tree sits beside it; a symlink keeps that cheap. */
    fs::create_symlink(fs::absolute(exe_dir / "libcyber_harness.so", ec),
                       isolated / "libcyber_harness.so", ec);
    write_file(repo / "src/plain_ops.cpp",
               "#include <cstdint>\n"
               "int64_t plain_add(int64_t a, int64_t b) { return a + b; }\n");

    cyber::oracle::OracleOptions opt;
    opt.repo_root = repo.string();
    opt.tests_dir = "tests";
    opt.build_dir = isolated.string();
    opt.compile_flags = "-std=c++23 -O2";
    opt.scratch_dir = (repo / ".cyber/oracle").string();
    opt.corpus_cases = 16;

    std::string err;
    const cyber::oracle::Oracle o =
        cyber::oracle::resolve_oracle("src/plain_ops.cpp", "plain_add", opt, &err);
    check(!o.ok, "include cut-wire: oracle is not ok");
    check(o.reason == "NODATA:no-oracle:plain_add",
          "include cut-wire: typed NODATA reason");
    check(err == "generated-driver-does-not-compile",
          "include cut-wire: detail names the compile refusal [err=" + err + "]");
    check(o.compile_cmd.empty() && o.test_cmd.empty(),
          "include cut-wire: no driver commands are claimed");
}

/* A target TU that defines main() is spliced into the candidate entry TU; the
 * driver's main lives in its own TU, so the oracle still builds and runs. */
void test_target_with_main(const fs::path& base, const fs::path& exe_dir) {
    const fs::path repo = base / "with_main";
    std::error_code ec;
    fs::remove_all(repo, ec);
    const std::string source =
        "#include <cstdint>\n"
        "int64_t add_main(int64_t a, int64_t b) { return a + b; }\n"
        "int main() { return add_main(1, 2) == 3 ? 0 : 1; }\n";
    write_file(repo / "src/with_main.cpp", source);

    cyber::oracle::OracleOptions opt;
    opt.repo_root = repo.string();
    opt.tests_dir = "tests";
    opt.build_dir = exe_dir.string();
    opt.compile_flags = compile_flags();
    opt.scratch_dir = (repo / ".cyber/oracle").string();
    opt.seed = 11;
    opt.corpus_cases = 32;

    std::string err;
    const cyber::oracle::Oracle o =
        cyber::oracle::resolve_oracle("src/with_main.cpp", "add_main", opt, &err);
    check(o.ok, "main-bearing: oracle resolves [" + err + "]");

    const fs::path bin = repo / "with_main.bin";
    const std::string cmd = replace_all(
        replace_all(o.compile_cmd, "{SRC}", (repo / "src/with_main.cpp").string()),
        "{BIN}", bin.string());
    check(run_cmd(cmd), "main-bearing: driver compiles");
    check(run_cmd(bin.string()), "main-bearing: differential passes");
}


/* A member function target: fixture object + renamed baseline differential.
 * A seeded mutant of the member must be killed. */
void test_member_function(const fs::path& base, const fs::path& exe_dir) {
    const fs::path repo = base / "member";
    std::error_code ec;
    fs::remove_all(repo, ec);
    const std::string baseline =
        "#include <cstdint>\n"
        "struct Scm {\n"
        "    Scm() = default;\n"
        "    int add_edge(int a, int b);\n"
        "    int weight() const;\n"
        "};\n"
        "int Scm::add_edge(int a, int b) {\n"
        "    return a + b;\n"
        "}\n"
        "int Scm::weight() const { return 7; }\n";
    write_file(repo / "src/scm.cpp", baseline);

    cyber::oracle::OracleOptions opt;
    opt.repo_root = repo.string();
    opt.tests_dir = "tests";
    opt.build_dir = exe_dir.string();
    opt.compile_flags = compile_flags();
    opt.scratch_dir = (repo / ".cyber/oracle").string();
    opt.seed = 77;
    opt.corpus_cases = 80;

    std::string err;
    const cyber::oracle::Oracle o =
        cyber::oracle::resolve_oracle("src/scm.cpp", "Scm::add_edge", opt, &err);
    check(o.ok, "member: out-of-line member oracle resolves");
    check(!o.covering_tests.empty() &&
              o.covering_tests[0].rfind("<generated:differential:", 0) == 0,
          "member: generated differential driver recorded");
    check(o.compile_cmd.find("__oracle_ref") != std::string::npos &&
              o.compile_cmd.find("-include {SRC}") != std::string::npos,
          "member: baseline renamed and candidate driven from {SRC}");

    auto build_and_run = [&](const fs::path& src, const fs::path& bin) {
        const std::string cmd = replace_all(
            replace_all(o.compile_cmd, "{SRC}", src.string()), "{BIN}", bin.string());
        return run_cmd(cmd) && run_cmd(bin.string());
    };
    check(build_and_run(repo / "src/scm.cpp", repo / "member_base.bin"),
          "member: baseline compiles and differential passes");
    std::string mutant = baseline;
    mutant = replace_all(mutant, "return a + b;", "return a - b;");
    write_file(repo / "src/scm_mutant.cpp", mutant);
    check(!build_and_run(repo / "src/scm_mutant.cpp", repo / "member_mut.bin"),
          "member: seeded mutant is killed by the member oracle");

    std::string err2;
    const cyber::oracle::Oracle o2 =
        cyber::oracle::resolve_oracle("src/scm.cpp", "Scm::add_edge", opt, &err2);
    check(o.sha256 == o2.sha256 && !o.sha256.empty(),
          "member: oracle sha is deterministic");
}

/* A class without a default constructor is a typed no-oracle, not a guess. */
void test_non_default_constructible(const fs::path& base, const fs::path& exe_dir) {
    const fs::path repo = base / "nondefault";
    std::error_code ec;
    fs::remove_all(repo, ec);
    write_file(repo / "src/closed.cpp",
               "#include <cstdint>\n"
               "struct Closed {\n"
               "    explicit Closed(int v) : v_(v) {}\n"
               "    int get() const;\n"
               "    int v_;\n"
               "};\n"
               "int Closed::get() const { return v_; }\n");

    cyber::oracle::OracleOptions opt;
    opt.repo_root = repo.string();
    opt.tests_dir = "tests";
    opt.build_dir = exe_dir.string();
    opt.compile_flags = compile_flags();
    opt.scratch_dir = (repo / ".cyber/oracle").string();

    std::string err;
    const cyber::oracle::Oracle o =
        cyber::oracle::resolve_oracle("src/closed.cpp", "Closed::get", opt, &err);
    check(!o.ok, "non-default: oracle is not ok");
    check(o.reason == "NODATA:no-oracle:Closed::get",
          "non-default: typed NODATA reason");
    check(err.find("class-not-default-constructible") != std::string::npos,
          "non-default: detail names the default-constructor requirement");
    check(o.compile_cmd.empty() && o.test_cmd.empty(),
          "non-default: no fabricated compile or test command");
}

/* bool, void (effect check) and std::string returns are all covered. */
void test_common_returns(const fs::path& base, const fs::path& exe_dir) {
    const fs::path repo = base / "returns";
    std::error_code ec;
    fs::remove_all(repo, ec);
    write_file(repo / "src/bool_fn.cpp",
               "#include <cstdint>\n"
               "bool is_pos(int x) { return x > 0; }\n");
    write_file(repo / "src/void_fn.cpp",
               "void fill_bytes(char* buf, int n) {\n"
               "    for (int i = 0; i < n; ++i) buf[i] = static_cast<char>(i);\n"
               "}\n");
    write_file(repo / "src/str_fn.cpp",
               "#include <string>\n"
               "std::string label(int x) { return x > 0 ? \"pos\" : \"neg\"; }\n");

    cyber::oracle::OracleOptions opt;
    opt.repo_root = repo.string();
    opt.tests_dir = "tests";
    opt.build_dir = exe_dir.string();
    opt.compile_flags = compile_flags();
    opt.scratch_dir = (repo / ".cyber/oracle").string();
    opt.seed = 4242;
    opt.corpus_cases = 96;

    auto resolve_and_check = [&](const std::string& file, const std::string& symbol,
                                 const std::string& from, const std::string& to,
                                 const std::string& tag) {
        std::string err;
        const cyber::oracle::Oracle o =
            cyber::oracle::resolve_oracle(file, symbol, opt, &err);
        check(o.ok, tag + ": oracle resolves");
        if (!o.ok) return;
        auto build_and_run = [&](const fs::path& src, const fs::path& bin) {
            const std::string cmd = replace_all(
                replace_all(o.compile_cmd, "{SRC}", src.string()), "{BIN}", bin.string());
            return run_cmd(cmd) && run_cmd(bin.string());
        };
        check(build_and_run(repo / file, repo / (tag + "_base.bin")),
              tag + ": baseline passes");
        std::string mutant = read_file(repo / file);
        mutant = replace_all(mutant, from, to);
        write_file(repo / ("src/" + tag + "_mut.cpp"), mutant);
        check(!build_and_run(repo / ("src/" + tag + "_mut.cpp"), repo / (tag + "_mut.bin")),
              tag + ": mutant is killed");
    };

    resolve_and_check("src/bool_fn.cpp", "is_pos", "return x > 0;", "return x != 0;",
                      "bool");
    resolve_and_check("src/void_fn.cpp", "fill_bytes", "buf[i] = static_cast<char>(i);",
                      "buf[i] = static_cast<char>(i + 1);", "void");
    resolve_and_check("src/str_fn.cpp", "label", "x > 0 ? \"pos\" : \"neg\"",
                      "x > 0 ? \"neg\" : \"pos\"", "string");
}

/* suggest_target prefers a currently resolvable symbol, then a generatable
 * one, then an unresolvable one - deterministically. */
void test_suggest_target(const fs::path& base, const fs::path& exe_dir) {
    const fs::path repo = base / "rank";
    std::error_code ec;
    fs::remove_all(repo, ec);
    write_file(repo / "src/mixed.cpp",
               "#include <cstdint>\n"
               "int covered_fn(int x) { return x + 1; }\n"
               "int winnable(int x) { return x * 3; }\n"
               "struct Closed {\n"
               "    explicit Closed(int v) : v_(v) {}\n"
               "    int get();\n"
               "    int v_;\n"
               "};\n"
               "int Closed::get() { return v_; }\n");
    write_file(repo / "tests/test_covered.cpp",
               "#include <cstdint>\n"
               "int covered_fn(int x);\n"
               "int main() { return covered_fn(1) == 2 ? 0 : 1; }\n");

    cyber::oracle::OracleOptions opt;
    opt.repo_root = repo.string();
    opt.tests_dir = "tests";
    opt.build_dir = exe_dir.string();
    opt.compile_flags = compile_flags();
    opt.scratch_dir = (repo / ".cyber/oracle").string();

    const std::vector<std::string> symbols = {"winnable", "Closed::get", "covered_fn"};
    const auto scores = cyber::oracle::suggest_target(symbols, "src/mixed.cpp", opt);
    check(scores.size() == 3, "suggest: every symbol scored once");
    if (scores.size() == 3) {
        check(scores[0].symbol == "covered_fn" &&
                  scores[0].tier == cyber::oracle::OracleTier::Resolvable,
              "suggest: resolvable symbol ranks first");
        check(scores[1].symbol == "winnable" &&
                  scores[1].tier == cyber::oracle::OracleTier::Generatable,
              "suggest: generatable symbol ranks second");
        check(scores[2].symbol == "Closed::get" &&
                  scores[2].tier == cyber::oracle::OracleTier::NoOracle,
              "suggest: no-oracle symbol ranks last");
        check(scores[2].reason.find("class-not-default-constructible") != std::string::npos,
              "suggest: no-oracle carries the typed reason");
    }
    const auto scores2 = cyber::oracle::suggest_target(symbols, "src/mixed.cpp", opt);
    bool same = scores.size() == scores2.size();
    for (size_t i = 0; same && i < scores.size(); ++i) {
        same = scores[i].symbol == scores2[i].symbol && scores[i].tier == scores2[i].tier;
    }
    check(same, "suggest: ranking is deterministic");
}

/* A derived bench wraps the covering test binary with a monotonic timer and
 * produces a parseable metric. A test main that needs arguments has no
 * derivable workload and carries a typed reason instead. */
void test_derived_bench(const fs::path& base, const fs::path& exe_dir) {
    const fs::path repo = base / "derived_bench";
    std::error_code ec;
    fs::remove_all(repo, ec);
    write_file(repo / "src/work.cpp",
               "#include <cstdint>\n"
               "int64_t mix(int64_t x) {\n"
               "    /* Accumulate in unsigned arithmetic: signed overflow would be\n"
               "     * UB, and the covering test calls this with ordinary values. */\n"
               "    uint64_t s = 0;\n"
               "    for (int i = 0; i < 64; ++i) s = s * 31 + static_cast<uint64_t>(x ^ i);\n"
               "    return static_cast<int64_t>(s);\n"
               "}\n");
    write_file(repo / "tests/test_work.cpp",
               "#include <cstdint>\n"
               "int64_t mix(int64_t);\n"
               "int main() {\n"
               "    uint64_t s = 0;\n"
               "    for (int i = 0; i < 256; ++i) s += static_cast<uint64_t>(mix(i));\n"
               "    return s == 0 ? 1 : 0;\n"
               "}\n");

    cyber::oracle::OracleOptions opt;
    opt.repo_root = repo.string();
    opt.tests_dir = "tests";
    opt.build_dir = exe_dir.string();
    opt.compile_flags = compile_flags();
    opt.scratch_dir = (repo / ".cyber/oracle").string();

    std::string err;
    const cyber::oracle::Oracle o =
        cyber::oracle::resolve_oracle("src/work.cpp", "mix", opt, &err);
    check(o.ok, "derived bench: oracle resolves from a covering test");
    check(!o.bench_cmd.empty() && o.bench_cmd.find("{BIN}") != std::string::npos,
          "derived bench: command wraps the test binary");
    check(o.bench_reason.empty(), "derived bench: no typed reason when derived");

    const fs::path bin = repo / "work_test.bin";
    const std::string build = replace_all(
        replace_all(o.compile_cmd, "{SRC}", (repo / "src/work.cpp").string()), "{BIN}",
        bin.string());
    check(run_cmd(build), "derived bench: test binary builds");
    check(run_cmd(bin.string()), "derived bench: covering test passes");
    const std::string bench_out =
        run_capture(replace_all(o.bench_cmd, "{BIN}", bin.string()));
    const size_t at = bench_out.rfind("metric_ns=");
    double metric = -1.0;
    if (at != std::string::npos) metric = std::strtod(bench_out.c_str() + at + 10, nullptr);
    check(at != std::string::npos && std::isfinite(metric) && metric >= 0.0,
          "derived bench: output carries a parseable metric_ns");

    /* Parameterised test main: no timing workload is claimed. */
    const fs::path repo2 = base / "derived_bench_args";
    fs::remove_all(repo2, ec);
    write_file(repo2 / "src/work.cpp",
               "#include <cstdint>\n"
               "int64_t mix(int64_t x) { return x * 7 + 1; }\n");
    write_file(repo2 / "tests/test_work.cpp",
               "#include <cstdint>\n"
               "int64_t mix(int64_t);\n"
               "int main(int argc, char** argv) {\n"
               "    (void)argc; (void)argv;\n"
               "    return mix(3) == 22 ? 0 : 1;\n"
               "}\n");
    opt.repo_root = repo2.string();
    opt.scratch_dir = (repo2 / ".cyber/oracle").string();
    std::string err2;
    const cyber::oracle::Oracle o2 =
        cyber::oracle::resolve_oracle("src/work.cpp", "mix", opt, &err2);
    check(o2.ok, "derived bench: parameterised test still resolves an oracle");
    check(o2.bench_cmd.empty(), "derived bench: no bench command for a parameterised main");
    check(o2.bench_reason == "NODATA:bench-underivable:test-main-requires-args",
          "derived bench: typed reason when no timing workload can be established");
}

/* A static member is called through the class (no fixture object) and a
 * seeded mutant is killed by the differential oracle. */
void test_static_member(const fs::path& base, const fs::path& exe_dir) {
    const fs::path repo = base / "static_member";
    std::error_code ec;
    fs::remove_all(repo, ec);
    const std::string baseline =
        "#include <cstdint>\n"
        "struct Counter {\n"
        "    static int accumulate(int a, int b);\n"
        "};\n"
        "int Counter::accumulate(int a, int b) {\n"
        "    return a + b;\n"
        "}\n";
    write_file(repo / "src/counter.cpp", baseline);

    cyber::oracle::OracleOptions opt;
    opt.repo_root = repo.string();
    opt.tests_dir = "tests";
    opt.build_dir = exe_dir.string();
    opt.compile_flags = compile_flags();
    opt.scratch_dir = (repo / ".cyber/oracle").string();
    opt.seed = 21;
    opt.corpus_cases = 64;

    std::string err;
    const cyber::oracle::Oracle o =
        cyber::oracle::resolve_oracle("src/counter.cpp", "Counter::accumulate", opt, &err);
    check(o.ok, "static member: oracle resolves");
    auto build_and_run = [&](const fs::path& src, const fs::path& bin) {
        const std::string cmd = replace_all(
            replace_all(o.compile_cmd, "{SRC}", src.string()), "{BIN}", bin.string());
        return run_cmd(cmd) && run_cmd(bin.string());
    };
    check(build_and_run(repo / "src/counter.cpp", repo / "static_base.bin"),
          "static member: baseline differential passes");
    std::string mutant = baseline;
    mutant = replace_all(mutant, "return a + b;", "return a - b;");
    write_file(repo / "src/counter_mut.cpp", mutant);
    check(!build_and_run(repo / "src/counter_mut.cpp", repo / "static_mut.bin"),
          "static member: seeded mutant is killed");
}

/* A constructor is driven by constructing the object and comparing its
 * object representation; a seeded mutant is killed. */
void test_constructor(const fs::path& base, const fs::path& exe_dir) {
    const fs::path repo = base / "constructor";
    std::error_code ec;
    fs::remove_all(repo, ec);
    const std::string baseline =
        "#include <cstdint>\n"
        "struct Pair {\n"
        "    int a;\n"
        "    int b;\n"
        "    Pair(int x, int y);\n"
        "};\n"
        "Pair::Pair(int x, int y) : a(x + 1), b(y * 2) {}\n";
    write_file(repo / "src/pair.cpp", baseline);

    cyber::oracle::OracleOptions opt;
    opt.repo_root = repo.string();
    opt.tests_dir = "tests";
    opt.build_dir = exe_dir.string();
    opt.compile_flags = compile_flags();
    opt.scratch_dir = (repo / ".cyber/oracle").string();
    opt.seed = 33;
    opt.corpus_cases = 64;

    std::string err;
    const cyber::oracle::Oracle o =
        cyber::oracle::resolve_oracle("src/pair.cpp", "Pair::Pair", opt, &err);
    check(o.ok, "constructor: oracle resolves");
    auto build_and_run = [&](const fs::path& src, const fs::path& bin) {
        const std::string cmd = replace_all(
            replace_all(o.compile_cmd, "{SRC}", src.string()), "{BIN}", bin.string());
        return run_cmd(cmd) && run_cmd(bin.string());
    };
    check(build_and_run(repo / "src/pair.cpp", repo / "ctor_base.bin"),
          "constructor: baseline differential passes");
    std::string mutant = baseline;
    mutant = replace_all(mutant, "a(x + 1)", "a(x - 1)");
    write_file(repo / "src/pair_mut.cpp", mutant);
    check(!build_and_run(repo / "src/pair_mut.cpp", repo / "ctor_mut.bin"),
          "constructor: seeded mutant is killed");
}

/* A function template is instantiated at the concrete type found at its call
 * site; a seeded mutant is killed. */
void test_template_instantiation(const fs::path& base, const fs::path& exe_dir) {
    const fs::path repo = base / "template";
    std::error_code ec;
    fs::remove_all(repo, ec);
    const std::string baseline =
        "template <typename T>\n"
        "T triple(T x) { return x * 3; }\n"
        "int use_triple() { return triple(3); }\n";
    write_file(repo / "src/triple.cpp", baseline);

    cyber::oracle::OracleOptions opt;
    opt.repo_root = repo.string();
    opt.tests_dir = "tests";
    opt.build_dir = exe_dir.string();
    opt.compile_flags = compile_flags();
    opt.scratch_dir = (repo / ".cyber/oracle").string();
    opt.seed = 44;
    opt.corpus_cases = 64;

    std::string err;
    const cyber::oracle::Oracle o =
        cyber::oracle::resolve_oracle("src/triple.cpp", "triple", opt, &err);
    check(o.ok, "template: oracle resolves an instantiated function template [err=" + err + "]");
    auto build_and_run = [&](const fs::path& src, const fs::path& bin) {
        const std::string cmd = replace_all(
            replace_all(o.compile_cmd, "{SRC}", src.string()), "{BIN}", bin.string());
        return run_cmd(cmd) && run_cmd(bin.string());
    };
    check(build_and_run(repo / "src/triple.cpp", repo / "tpl_base.bin"),
          "template: baseline differential passes");
    std::string mutant = baseline;
    mutant = replace_all(mutant, "x * 3", "x * 2");
    write_file(repo / "src/triple_mut.cpp", mutant);
    check(!build_and_run(repo / "src/triple_mut.cpp", repo / "tpl_mut.bin"),
          "template: seeded mutant is killed");

    write_file(repo / "src/identity.cpp",
               "template <typename T>\n"
               "T identity(T x) { return x; }\n");
    std::string err2;
    const cyber::oracle::Oracle o2 =
        cyber::oracle::resolve_oracle("src/identity.cpp", "identity", opt, &err2);
    check(!o2.ok && o2.reason == "NODATA:no-oracle:identity",
          "template: uninstantiated template is a typed NODATA");
    check(err2.find("template-instantiation-not-found") != std::string::npos,
          "template: typed reason names the missing instantiation");

    write_file(repo / "src/guarded.cpp",
               "template <typename T>\n"
               "T pick_plus_one(T x) { return x + 1; }\n"
               "int value = 4;\n"
               "int my_value_marker = 9;\n"
               "int use_pick_plus_one() { return pick_plus_one(value); }\n");
    std::string err3;
    const cyber::oracle::Oracle o3 =
        cyber::oracle::resolve_oracle("src/guarded.cpp", "pick_plus_one", opt, &err3);
    check(o3.ok, "template: non-boundary earlier occurrence is skipped without hanging [err=" +
                     err3 + "]");
}

/* Qualified symbols resolve through their bare last component only when the
 * enclosing scopes match, and inline/constexpr functions are drivable. */
void test_qualified_and_inline(const fs::path& base, const fs::path& exe_dir) {
    const fs::path repo = base / "qualified";
    std::error_code ec;
    fs::remove_all(repo, ec);
    write_file(repo / "src/ns_ops.cpp",
               "#include <vector>\n"
               "namespace other {\n"
               "int pick(std::vector<int> v) { return static_cast<int>(v.size()); }\n"
               "}\n"
               "namespace cyber { namespace demo {\n"
               "// int pick(std::vector<int> v) { return 0; }\n"
               "int pick(int a) { return a * 2; }\n"
               "inline int inc_inline(int a) { return a + 1; }\n"
               "constexpr int twice(int a) { return a * 2; }\n"
               "consteval int imm(int a) { return a + 1; }\n"
               "} }\n");

    cyber::oracle::OracleOptions opt;
    opt.repo_root = repo.string();
    opt.tests_dir = "tests";
    opt.build_dir = exe_dir.string();
    opt.compile_flags = compile_flags();
    opt.scratch_dir = (repo / ".cyber/oracle").string();
    opt.seed = 7;
    opt.corpus_cases = 32;

    std::string err;
    const cyber::oracle::Oracle q =
        cyber::oracle::resolve_oracle("src/ns_ops.cpp", "cyber::demo::pick", opt, &err);
    check(q.ok, "qualified: namespaced symbol resolves via its bare component [err=" + err + "]");
    auto build_and_run = [&](const cyber::oracle::Oracle& o, const fs::path& src,
                             const fs::path& bin) {
        const std::string cmd = replace_all(
            replace_all(o.compile_cmd, "{SRC}", src.string()), "{BIN}", bin.string());
        return run_cmd(cmd) && run_cmd(bin.string());
    };
    check(build_and_run(q, repo / "src/ns_ops.cpp", repo / "ns_base.bin"),
          "qualified: baseline differential passes");
    std::string mutant = read_file(repo / "src/ns_ops.cpp");
    mutant = replace_all(mutant, "return a * 2;", "return a * 3;");
    write_file(repo / "src/ns_ops_mut.cpp", mutant);
    check(!build_and_run(q, repo / "src/ns_ops_mut.cpp", repo / "ns_mut.bin"),
          "qualified: mutant of the qualified target is killed");

    std::string err_inline;
    const cyber::oracle::Oracle inl =
        cyber::oracle::resolve_oracle("src/ns_ops.cpp", "inc_inline", opt, &err_inline);
    check(inl.ok, "inline: inline function resolves [err=" + err_inline + "]");

    std::string err_cx;
    const cyber::oracle::Oracle cx =
        cyber::oracle::resolve_oracle("src/ns_ops.cpp", "twice", opt, &err_cx);
    check(cx.ok, "constexpr: constexpr function resolves [err=" + err_cx + "]");

    std::string err_ce;
    const cyber::oracle::Oracle ce =
        cyber::oracle::resolve_oracle("src/ns_ops.cpp", "imm", opt, &err_ce);
    check(!ce.ok && err_ce.find("consteval") != std::string::npos,
          "consteval: an immediate-only function is a typed NODATA [err=" + err_ce + "]");
}

/* A CRC-shaped target: a u32 accumulator folded in a loop over a local
 * constexpr lookup table with a polynomial. The body is loop-heavy and holds a
 * local table, which the driver must ignore. The member variant is only
 * constructible through a zero-argument factory: the inferred fixture must be
 * `auto obj = make_crc();`, never `Crc obj();` (the most vexing parse, which
 * declares a function and then fails on `obj.fold(...)`). */
void test_crc_bit_fold_shape(const fs::path& base, const fs::path& exe_dir) {
    const fs::path repo = base / "crc_bit_fold";
    std::error_code ec;
    fs::remove_all(repo, ec);
    const std::string free_crc =
        "#include <cstddef>\n"
        "#include <cstdint>\n"
        "std::uint32_t crc32c_bytes(const std::uint8_t* p, std::size_t n) {\n"
        "    static constexpr std::uint32_t kTable[8] = {\n"
        "        0x00000000u, 0x82F63B78u, 0x8E95CFF5u, 0x0C732C8Du,\n"
        "        0x1E1C3C25u, 0x9CFADF5Du, 0x908938D0u, 0x127F13A8u,\n"
        "    };\n"
        "    std::uint32_t crc = 0xFFFFFFFFu;\n"
        "    for (std::size_t i = 0; i < n; ++i) {\n"
        "        crc = kTable[(crc ^ p[i]) & 7u] ^ (crc >> 8);\n"
        "    }\n"
        "    return ~crc;\n"
        "}\n";
    const std::string member_crc =
        "#include <cstddef>\n"
        "#include <cstdint>\n"
        "\n"
        "struct Crc32 {\n"
        "    explicit Crc32(std::uint32_t poly) : poly_(poly) {}\n"
        "    std::uint32_t fold(std::uint8_t byte);\n"
        "private:\n"
        "    std::uint32_t poly_;\n"
        "};\n"
        "\n"
        "std::uint32_t Crc32::fold(std::uint8_t byte) {\n"
        "    static constexpr std::uint32_t kTable[8] = {\n"
        "        0x00000000u, 0x82F63B78u, 0x8E95CFF5u, 0x0C732C8Du,\n"
        "        0x1E1C3C25u, 0x9CFADF5Du, 0x908938D0u, 0x127F13A8u,\n"
        "    };\n"
        "    std::uint32_t acc = byte ^ poly_;\n"
        "    for (int i = 0; i < 8; ++i) acc = kTable[acc & 7u] ^ (acc >> 8);\n"
        "    return acc;\n"
        "}\n"
        "\n"
        "Crc32 make_crc() { return Crc32(0x82F63B78u); }\n"
        "int use_crc() { return static_cast<int>(make_crc().fold(1u)); }\n";
    write_file(repo / "src/crc_free.cpp", free_crc);
    write_file(repo / "src/crc_member.cpp", member_crc);
    write_file(repo / "src/crc_array.cpp",
               "#include <cstdint>\n"
               "uint32_t crc_table(const uint32_t table[256], uint32_t acc) {\n"
               "    return table[acc & 0xFFu] ^ (acc >> 8);\n"
               "}\n");
    write_file(repo / "src/crc_broken.cpp",
               "#include <cstdint>\n"
               "uint32_t crc_broken(uint32_t x) { return x ^ undeclared_identifier; }\n");

    cyber::oracle::OracleOptions opt;
    opt.repo_root = repo.string();
    opt.tests_dir = "tests";
    opt.build_dir = exe_dir.string();
    opt.compile_flags = compile_flags();
    opt.scratch_dir = (repo / ".cyber/oracle").string();
    opt.seed = 0xC0FFEEu;
    opt.corpus_cases = 64;

    auto build_and_run = [&](const cyber::oracle::Oracle& o, const fs::path& src,
                             const fs::path& bin) {
        const std::string cmd = replace_all(
            replace_all(o.compile_cmd, "{SRC}", src.string()), "{BIN}", bin.string());
        return run_cmd(cmd) && run_cmd(bin.string());
    };

    {
        std::string err;
        const cyber::oracle::Oracle o =
            cyber::oracle::resolve_oracle("src/crc_free.cpp", "crc32c_bytes", opt, &err);
        check(o.ok, "crc bit-fold: free function with a local table resolves [err=" + err + "]");
        if (o.ok) {
            check(build_and_run(o, repo / "src/crc_free.cpp", repo / "crc_free_base.bin"),
                  "crc bit-fold: baseline driver compiles and passes");
            std::string mutant = free_crc;
            mutant = replace_all(mutant, "crc >> 8", "crc >> 7");
            write_file(repo / "src/crc_free_mut.cpp", mutant);
            check(!build_and_run(o, repo / "src/crc_free_mut.cpp", repo / "crc_free_mut.bin"),
                  "crc bit-fold: seeded mutant is killed");
        }
    }
    {
        std::string err;
        const cyber::oracle::Oracle o =
            cyber::oracle::resolve_oracle("src/crc_member.cpp", "Crc32::fold", opt, &err);
        check(o.ok, "crc bit-fold: member with a zero-arg factory fixture resolves [err=" + err +
                        "]");
        if (o.ok) {
            bool vexing = false;
            for (const auto& e : fs::directory_iterator(repo / ".cyber/oracle", ec)) {
                const std::string fname = e.path().filename().string();
                if (fname.rfind("oracle_ref_", 0) != 0 || e.path().extension() != ".cpp") continue;
                if (read_file(e.path()).find("Crc32 obj()") != std::string::npos) vexing = true;
            }
            check(!vexing, "crc bit-fold: the inferred fixture is an object, not `Crc32 obj()`");
            check(build_and_run(o, repo / "src/crc_member.cpp", repo / "crc_member_base.bin"),
                  "crc bit-fold: member baseline driver compiles and passes");
            std::string mutant = member_crc;
            mutant = replace_all(mutant, "acc >> 8", "acc >> 7");
            write_file(repo / "src/crc_member_mut.cpp", mutant);
            check(!build_and_run(o, repo / "src/crc_member_mut.cpp", repo / "crc_member_mut.bin"),
                  "crc bit-fold: member seeded mutant is killed");
        }
    }
    {
        std::string err;
        const cyber::oracle::Oracle o =
            cyber::oracle::resolve_oracle("src/crc_array.cpp", "crc_table", opt, &err);
        check(!o.ok && o.reason == "NODATA:no-oracle:crc_table",
              "crc bit-fold: an array parameter is a typed NODATA");
        check(err == "unsupported-parameter-type:array-parameter",
              "crc bit-fold: the typed NODATA names the array construct [err=" + err + "]");
        check(o.compile_cmd.empty() && o.test_cmd.empty(),
              "crc bit-fold: no driver commands are claimed for an unsupported construct");
    }
    {
        std::string err;
        const cyber::oracle::Oracle o =
            cyber::oracle::resolve_oracle("src/crc_broken.cpp", "crc_broken", opt, &err);
        check(!o.ok && o.reason == "NODATA:no-oracle:crc_broken",
              "crc bit-fold negative control: a driver that cannot compile is NODATA");
        check(err == "generated-driver-does-not-compile",
              "crc bit-fold negative control: the compile refusal is named, not skipped [err=" +
                  err + "]");
        check(o.compile_cmd.empty() && o.test_cmd.empty(),
              "crc bit-fold negative control: no broken driver is returned as an oracle");
    }
}

/* The C++23 signature grammar is proved end-to-end for every drivable shape:
 * the oracle resolves, its generated differential driver compiles and passes on
 * the baseline, and a seeded mutation of the function body is killed. A shape
 * that only parsed would fail the mutation step, so this is a real correctness
 * oracle and not a driver that always passes. */
void test_signature_grammar(const fs::path& base, const fs::path& exe_dir) {
    struct Case {
        std::string tag;
        std::string file;      /* target TU, relative to the fixture repo */
        std::string symbol;
        std::string from;      /* exact body text to mutate */
        std::string to;
        std::string header;    /* optional header, relative to the repo */
        std::string header_text;
    };
    const std::vector<Case> cases = {
        /* const T& parameter */
        {"const_ref", "src/ref_ops.cpp", "pick_rem", "a % 7", "a % 5", {}, {}},
        /* std::string by const& */
        {"std_string", "src/text_ops.cpp", "bracket", "\"[\" + s + \"]\"",
         "\"(\" + s + \")\"", {}, {}},
        /* std::string_view */
        {"string_view", "src/view_ops.cpp", "view_len", "sv.size()", "sv.size() + 1",
         {}, {}},
        /* std::vector<int> by const& */
        {"vector_int", "src/vec_ops.cpp", "pos_count", "return n;", "return n + 1;", {}, {}},
        /* header-defined enum parameter */
        {"header_enum", "src/enum_ops.cpp", "level_score", "return base + 1;",
         "return base + 2;", "src/grammar_types.hpp",
         "#pragma once\nenum class Level { Low, Mid, High };\n"},
        /* trivially-copyable struct return */
        {"trivial_struct_return", "src/span_ops.cpp", "widen", "x + 1", "x + 2", {}, {}},
        /* non-default-constructible class: fixture inferred from a call site */
        {"factory_inference", "src/meter.cpp", "Meter::scaled", "v_ + k", "v_ - k", {}, {}},
        /* non-const T& parameter: mutable local, post-call state observed */
        {"non_const_ref", "src/mut_ops.cpp", "bump", "x += 1;", "x += 2;", {}, {}},
        /* T&& parameter: passed with std::move, post-call state observed */
        {"rvalue_ref", "src/move_ops.cpp", "consume", "s += \"!\";", "s += \"!!\";", {}, {}},
        /* T** multi-level pointer: pointee observable after the call */
        {"multi_pointer", "src/ptr_ops.cpp", "set_through", "**p + 1", "**p + 2", {}, {}},
        /* T* to a non-byte pointee: allocate, pass the address, observe it */
        {"single_pointer", "src/ptr_ops.cpp", "inc_ptr", "*p + 1", "*p + 2", {}, {}},
        /* std::vector<non-scalar> (std::string elements) */
        {"vector_string", "src/vec_str.cpp", "total_len",
         "n += static_cast<int>(s.size());",
         "n += static_cast<int>(s.size()) + 1;", {}, {}},
        /* non-trivial class parameter: fixture inferred from a call site */
        {"class_param", "src/tag.cpp", "read_tag", "return t.v_;",
         "return t.v_ + 1;", {}, {}},
        /* non-trivially-copyable class return: field-wise observation */
        {"class_return", "src/report.cpp", "make_report", "std::to_string(x)",
         "std::to_string(x + 1)", {}, {}},
        /* std::vector<enum> element */
        {"vector_enum", "src/vec_enum.cpp", "count_green",
         "if (c == Color::Green) ++n;", "if (c != Color::Green) ++n;", {}, {}},
        /* non-trivially-copyable class return: std::hash observation */
        {"class_return_hash", "src/key.cpp", "make_key", "std::to_string(x)",
         "std::to_string(x + 1)", {}, {}},
        /* non-trivially-copyable class return: operator== observation */
        {"class_return_eq", "src/eq.cpp", "make_eq", "return Eq(0);", "return Eq(1);", {}, {}},
    };
    const std::vector<std::string> bodies = {
        "#include <cstdint>\n"
        "int64_t pick_rem(const int64_t& a) { return a % 7; }\n",
        "#include <string>\n"
        "std::string bracket(const std::string& s) { return \"[\" + s + \"]\"; }\n",
        "#include <cstddef>\n"
        "#include <string_view>\n"
        "std::size_t view_len(std::string_view sv) { return sv.size(); }\n",
        "#include <vector>\n"
        "int pos_count(const std::vector<int>& v) {\n"
        "    int n = 0;\n"
        "    for (int x : v) if (x > 0) ++n;\n"
        "    return n;\n"
        "}\n",
        "#include \"grammar_types.hpp\"\n"
        "int level_score(Level l) {\n"
        "    int base = 2;\n"
        "    if (l == Level::High) base = 4;\n"
        "    return base + 1;\n"
        "}\n",
        "struct Span { int lo; int hi; };\n"
        "Span widen(int x) { return Span{x - 1, x + 1}; }\n",
        "class Meter {\n"
        "public:\n"
        "    explicit Meter(int v) : v_(v) {}\n"
        "    int scaled(int k) const;\n"
        "private:\n"
        "    int v_;\n"
        "};\n"
        "int Meter::scaled(int k) const { return v_ + k; }\n"
        "int use_meter() {\n"
        "    Meter m(6);\n"
        "    return m.scaled(2);\n"
        "}\n",
        "#include <cstdint>\n"
        "void bump(int& x) { x += 1; }\n",
        "#include <string>\n"
        "int consume(std::string&& s) {\n"
        "    s += \"!\";\n"
        "    return static_cast<int>(s.size());\n"
        "}\n",
        "#include <cstdint>\n"
        "void set_through(int** p) { **p = **p + 1; }\n",
        "#include <cstdint>\n"
        "void inc_ptr(int* p) { *p = *p + 1; }\n",
        "#include <string>\n"
        "#include <vector>\n"
        "int total_len(const std::vector<std::string>& v) {\n"
        "    int n = 0;\n"
        "    for (const std::string& s : v) n += static_cast<int>(s.size());\n"
        "    return n;\n"
        "}\n",
        "#include <string>\n"
        "struct Tag {\n"
        "    explicit Tag(int v) : v_(v), s_(static_cast<size_t>(v), 'a') {}\n"
        "    int v_;\n"
        "    std::string s_;\n"
        "};\n"
        "int read_tag(Tag t) { return t.v_; }\n"
        "int use_tag() {\n"
        "    Tag g(3);\n"
        "    return read_tag(g);\n"
        "}\n",
        "#include <string>\n"
        "struct Report {\n"
        "    std::string name;\n"
        "    int count;\n"
        "};\n"
        "Report make_report(int x) { return Report{std::to_string(x), x}; }\n",
        "#include <vector>\n"
        "enum class Color { Red, Green, Blue };\n"
        "int count_green(const std::vector<Color>& v) {\n"
        "    int n = 0;\n"
        "    for (Color c : v) if (c == Color::Green) ++n;\n"
        "    return n;\n"
        "}\n",
        "#include <functional>\n"
        "#include <string>\n"
        "class Key {\n"
        "public:\n"
        "    explicit Key(std::string s) : s_(std::move(s)) {}\n"
        "    bool operator==(const Key& o) const { return s_ == o.s_; }\n"
        "    const std::string& str() const { return s_; }\n"
        "private:\n"
        "    std::string s_;\n"
        "};\n"
        "template <> struct std::hash<Key> {\n"
        "    size_t operator()(const Key& k) const { return std::hash<std::string>{}(k.str()); }\n"
        "};\n"
        "Key make_key(int x) { return Key(std::to_string(x)); }\n",
        "#include <cstdint>\n"
        "class Eq {\n"
        "public:\n"
        "    Eq() : v_(0) {}\n"
        "    explicit Eq(int v) : v_(v) {}\n"
        "    bool operator==(const Eq& o) const { return v_ == o.v_; }\n"
        "private:\n"
        "    int v_;\n"
        "};\n"
        "Eq make_eq(int x) {\n"
        "    (void)x;\n"
        "    return Eq(0);\n"
        "}\n",
    };

    for (size_t i = 0; i < cases.size(); ++i) {
        const Case& c = cases[i];
        const fs::path repo = base / ("grammar_" + c.tag);
        std::error_code ec;
        fs::remove_all(repo, ec);
        write_file(repo / c.file, bodies[i]);
        if (!c.header.empty()) write_file(repo / c.header, c.header_text);

        cyber::oracle::OracleOptions opt;
        opt.repo_root = repo.string();
        opt.tests_dir = "tests";
        opt.build_dir = exe_dir.string();
        opt.compile_flags = compile_flags() + " -I" + (repo / "src").string();
        opt.scratch_dir = (repo / ".cyber/oracle").string();
        opt.seed = 0xC0FFEEu;
        opt.corpus_cases = 64;

        std::string err;
        const cyber::oracle::Oracle o =
            cyber::oracle::resolve_oracle(c.file, c.symbol, opt, &err);
        check(o.ok, c.tag + ": oracle resolves [err=" + err + "]");
        if (!o.ok) continue;
        check(!o.compile_cmd.empty() && !o.test_cmd.empty(),
              c.tag + ": oracle returned a compile and test command");

        auto subst = [&](const std::string& tpl, const fs::path& src, const fs::path& bin) {
            return replace_all(replace_all(tpl, "{SRC}", src.string()), "{BIN}", bin.string());
        };
        const fs::path base_bin = repo / (c.tag + "_base.bin");
        check(run_cmd(subst(o.compile_cmd, repo / c.file, base_bin)),
              c.tag + ": generated driver compiles");
        check(run_cmd(base_bin.string()), c.tag + ": generated driver passes on the baseline");

        std::string mutant = read_file(repo / c.file);
        mutant = replace_all(mutant, c.from, c.to);
        check(mutant != read_file(repo / c.file), c.tag + ": seeded mutation applied");
        const fs::path mut_file = repo / ("src/" + c.tag + "_mut.cpp");
        write_file(mut_file, mutant);
        const fs::path mut_bin = repo / (c.tag + "_mut.bin");
        check(run_cmd(subst(o.compile_cmd, mut_file, mut_bin)),
              c.tag + ": mutant compiles");
        check(!run_cmd(mut_bin.string()),
              c.tag + ": mutant is killed by the differential oracle");
    }
}

/* REQ-31-13: every compiler invocation is a shell-mediated spawn. The child
 * must not inherit SKIP_FOO while a control variable survives. A fake compiler
 * appends its environment to a log and fails, so the oracle takes its typed
 * NODATA path but the spawn is still observed. */
void test_compiler_spawn_is_sanitized(const fs::path& base, const fs::path& exe_dir) {
    const fs::path repo = base / "compiler_env";
    std::error_code ec;
    fs::remove_all(repo, ec);
    write_file(repo / "src/env_probe.cpp", "int env_probe(int x) { return x + 1; }\n");
    const fs::path bin = repo / "bin";
    fs::create_directories(bin, ec);
    const fs::path log = repo / "child_env.txt";
    {
        std::ofstream out(bin / "fake_cc", std::ios::binary | std::ios::trunc);
        out << "#!/bin/sh\nenv >> '" << log.string() << "'\nexit 1\n";
    }
    check(::chmod((bin / "fake_cc").c_str(), 0755) == 0, "fake compiler is executable");

    ::setenv("SKIP_FOO", "1", 1);
    ::setenv("W7_CONTROL", "present", 1);
    cyber::oracle::OracleOptions opt;
    opt.repo_root = repo.string();
    opt.build_dir = exe_dir.string();
    opt.scratch_dir = (repo / ".cyber/oracle").string();
    opt.compiler = (bin / "fake_cc").string();
    opt.compile_flags = "";
    std::string err;
    (void)cyber::oracle::resolve_oracle("src/env_probe.cpp", "env_probe", opt, &err);
    ::unsetenv("SKIP_FOO");
    ::unsetenv("W7_CONTROL");

    std::ifstream in(log);
    const std::string child_env((std::istreambuf_iterator<char>(in)),
                                std::istreambuf_iterator<char>());
    check(!child_env.empty(), "the compiler child ran");
    check(child_env.rfind("SKIP_FOO=", 0) != 0 &&
              child_env.find("\nSKIP_FOO=") == std::string::npos,
          "the compiler child does not inherit SKIP_FOO");
    check(child_env.find("W7_CONTROL=present") != std::string::npos,
          "the compiler child keeps the control variable");
}

/* Exact scope names: shorthand namespaces (`namespace a::b`) and unnamed
 * namespaces must not collapse into `cyber::<sym>`. The reference TU names the
 * definition through its real scope chain, and a symbol that cannot be
 * referenced legally is a typed NODATA, never a broken TU. */
void test_exact_scope_names(const fs::path& base, const fs::path& exe_dir) {
    const fs::path repo = base / "exact_scope";
    std::error_code ec;
    fs::remove_all(repo, ec);
    write_file(repo / "src/scoped.cpp",
               "namespace outer::inner {\n"
               "namespace {\n"
               "int hidden(int a) { return a * 3; }\n"
               "}\n"
               "int visible(int a) { return a + 1; }\n"
               "} // namespace outer::inner\n"
               "namespace demo {\n"
               "class Sealed {\n"
               "    int secret(int x) { return x + 1; }\n"
               "};\n"
               "} // namespace demo\n");

    cyber::oracle::OracleOptions opt;
    opt.repo_root = repo.string();
    opt.tests_dir = "tests";
    opt.build_dir = exe_dir.string();
    opt.compile_flags = compile_flags();
    opt.scratch_dir = (repo / ".cyber/oracle").string();
    opt.seed = 11;
    opt.corpus_cases = 32;

    std::string err;
    const cyber::oracle::Oracle h =
        cyber::oracle::resolve_oracle("src/scoped.cpp", "hidden", opt, &err);
    check(h.ok, "exact scope: unnamed-namespace symbol resolves [err=" + err + "]");
    if (h.ok) {
        bool named = false;
        for (const auto& e : fs::directory_iterator(repo / ".cyber/oracle", ec)) {
            const std::string fname = e.path().filename().string();
            if (fname.rfind("oracle_ref_", 0) != 0 || e.path().extension() != ".cpp") continue;
            if (read_file(e.path()).find("outer::inner::hidden(") != std::string::npos) named = true;
        }
        check(named, "exact scope: reference names outer::inner::hidden, not outer::hidden");
        auto build_and_run = [&](const fs::path& src, const fs::path& bin) {
            const std::string cmd = replace_all(
                replace_all(h.compile_cmd, "{SRC}", src.string()), "{BIN}", bin.string());
            return run_cmd(cmd) && run_cmd(bin.string());
        };
        check(build_and_run(repo / "src/scoped.cpp", repo / "hidden_base.bin"),
              "exact scope: baseline differential passes");
        std::string mutant = read_file(repo / "src/scoped.cpp");
        mutant = replace_all(mutant, "a * 3", "a * 2");
        write_file(repo / "src/scoped_mut.cpp", mutant);
        check(!build_and_run(repo / "src/scoped_mut.cpp", repo / "hidden_mut.bin"),
              "exact scope: seeded mutant is killed");
    }

    std::string err_v;
    const cyber::oracle::Oracle v =
        cyber::oracle::resolve_oracle("src/scoped.cpp", "outer::inner::visible", opt, &err_v);
    check(v.ok, "exact scope: qualified symbol under namespace a::b resolves [err=" + err_v + "]");

    std::string err_s;
    const cyber::oracle::Oracle s =
        cyber::oracle::resolve_oracle("src/scoped.cpp", "demo::Sealed::secret", opt, &err_s);
    check(!s.ok && s.reason.rfind("NODATA:oracle-symbol-not-referenceable:", 0) == 0,
          "exact scope: inaccessible member is a typed NODATA [" + s.reason + "]");
    check(err_s.find("inaccessible-member") != std::string::npos,
          "exact scope: typed NODATA names the reason [" + err_s + "]");
}

/* Forms that still cannot be observed honestly keep their typed NODATA. */
void test_extended_signature_nodata(const fs::path& base, const fs::path& exe_dir) {
    const fs::path repo = base / "extended_nodata";
    std::error_code ec;
    fs::remove_all(repo, ec);
    write_file(repo / "src/opaque.cpp",
               "#include <cstddef>\n"
               "#include <cstdint>\n"
               "#include <string>\n"
               "class Opaque {\n"
               "public:\n"
               "    explicit Opaque(int v) : v_(v) {}\n"
               "    int get() const;\n"
               "private:\n"
               "    int v_;\n"
               "    std::string s_;\n"
               "};\n"
               "Opaque make_opaque(int x) { return Opaque(x); }\n"
               "void deep(int*** p) { (void)p; }\n"
               "void take_ref(const uint8_t*& p, size_t n) { (void)n; p += 1; }\n");

    cyber::oracle::OracleOptions opt;
    opt.repo_root = repo.string();
    opt.tests_dir = "tests";
    opt.build_dir = exe_dir.string();
    opt.compile_flags = compile_flags();
    opt.scratch_dir = (repo / ".cyber/oracle").string();
    opt.seed = 5;
    opt.corpus_cases = 32;

    std::string err;
    const cyber::oracle::Oracle o =
        cyber::oracle::resolve_oracle("src/opaque.cpp", "make_opaque", opt, &err);
    check(!o.ok && o.reason == "NODATA:no-oracle:make_opaque",
          "class return without an encoding: typed NODATA");
    check(err.find("unsupported-return-type") != std::string::npos,
          "class return without an encoding: detail names the refusal [" + err + "]");

    std::string err2;
    const cyber::oracle::Oracle o2 =
        cyber::oracle::resolve_oracle("src/opaque.cpp", "deep", opt, &err2);
    check(!o2.ok && o2.reason == "NODATA:no-oracle:deep",
          "triple pointer: typed NODATA");
    check(err2.find("multi-level-pointer-unsupported") != std::string::npos,
          "triple pointer: detail names the refusal [" + err2 + "]");

    std::string err3;
    const cyber::oracle::Oracle o3 =
        cyber::oracle::resolve_oracle("src/opaque.cpp", "take_ref", opt, &err3);
    check(!o3.ok && o3.reason == "NODATA:no-oracle:take_ref",
          "pointer lvalue reference: typed NODATA");
    check(err3 == "unsupported-parameter-type:pointer-reference",
          "pointer lvalue reference: detail names the refusal [" + err3 + "]");
    check(o3.compile_cmd.empty() && o3.test_cmd.empty(),
          "pointer lvalue reference: no uncompilable driver is claimed");
}

/* External repo build evidence: the oracle must adopt the target TU's real
 * include roots and defines from compile_commands.json. Without them the
 * reference TU cannot compile and the result is a generic no-oracle. */
void test_external_compdb_flags(const fs::path& base, const fs::path& exe_dir) {
    const fs::path repo = base / "external_compdb";
    std::error_code ec;
    fs::remove_all(repo, ec);
    write_file(repo / "generated/ext_config.h",
               "#pragma once\n"
               "#ifndef EXT_SCALE\n"
               "#error \"EXT_SCALE must come from the build\"\n"
               "#endif\n");
    write_file(repo / "src/ext_math.cpp",
               "#include \"ext_config.h\"\n"
               "int ext_scale(int x) { return x * EXT_SCALE; }\n");
    write_file(repo / "compile_commands.json",
               "[{\"directory\":\"" + repo.string() + "\","
               "\"file\":\"" + (repo / "src/ext_math.cpp").string() + "\","
               "\"command\":\"c++ -I" + (repo / "generated").string() +
               " -DEXT_SCALE=3 -O2 -o ext.o -c " +
               (repo / "src/ext_math.cpp").string() + "\"}]\n");

    cyber::oracle::OracleOptions opt;
    opt.repo_root = repo.string();
    opt.tests_dir = "tests";
    opt.build_dir = exe_dir.string();
    opt.compile_flags = compile_flags(); /* no -Igenerated, no -DEXT_SCALE */
    opt.scratch_dir = (repo / ".cyber/oracle").string();

    std::string err;
    const cyber::oracle::Oracle o =
        cyber::oracle::resolve_oracle("src/ext_math.cpp", "ext_scale", opt, &err);
    check(o.ok, "external compdb: oracle resolves with project build flags");
    check(o.compile_cmd.find("-DEXT_SCALE=3") != std::string::npos,
          "external compdb: project define adopted");
    check(o.compile_cmd.find((repo / "generated").string()) != std::string::npos,
          "external compdb: project include root adopted");
    if (o.ok) {
        const fs::path bin = repo / "ext_scale.bin";
        const std::string build = replace_all(
            replace_all(o.compile_cmd, "{SRC}", (repo / "src/ext_math.cpp").string()),
            "{BIN}", bin.string());
        check(run_cmd(build), "external compdb: generated oracle builds");
        check(run_cmd(bin.string()), "external compdb: generated oracle passes");
    }
}

/* A scratch MIRROR of a repo carries the original absolute compdb paths. The
 * oracle must remap them onto the mirror: the decoy header at the original
 * root fails on purpose, so a missed remap is a failed resolution. */
void test_external_compdb_mirror_remap(const fs::path& base, const fs::path& exe_dir) {
    const fs::path repo = base / "external_mirror";
    const fs::path origin = base / "external_origin";
    std::error_code ec;
    fs::remove_all(repo, ec);
    fs::remove_all(origin, ec);
    write_file(origin / "generated/ext_config.h",
               "#pragma once\n#error \"stale origin header\"\n");
    write_file(repo / "generated/ext_config.h", "#pragma once\n#define EXT_OK 1\n");
    write_file(repo / "src/ext2.cpp",
               "#include \"ext_config.h\"\n"
               "int ext2(int x) { return x + EXT_OK; }\n");
    write_file(repo / "compile_commands.json",
               "[{\"directory\":\"" + origin.string() + "\","
               "\"file\":\"" + (origin / "src/ext2.cpp").string() + "\","
               "\"command\":\"c++ -I" + (origin / "generated").string() +
               " -c " + (origin / "src/ext2.cpp").string() + "\"}]\n");

    cyber::oracle::OracleOptions opt;
    opt.repo_root = repo.string();
    opt.tests_dir = "tests";
    opt.build_dir = exe_dir.string();
    opt.compile_flags = compile_flags();
    opt.scratch_dir = (repo / ".cyber/oracle").string();

    std::string err;
    const cyber::oracle::Oracle o =
        cyber::oracle::resolve_oracle("src/ext2.cpp", "ext2", opt, &err);
    check(o.ok, "external mirror: compdb paths remapped onto the mirror");
    check(o.compile_cmd.find((repo / "generated").string()) != std::string::npos,
          "external mirror: remapped include root is the mirror's");
}

/* A non-C++ source cannot be driven by the C++ differential oracle: the
 * refusal names the language instead of a misleading C++ type error. */
void test_non_cpp_language_is_typed_nodata(const fs::path& base, const fs::path& exe_dir) {
    const fs::path repo = base / "non_cpp_lang";
    std::error_code ec;
    fs::remove_all(repo, ec);
    write_file(repo / "src/tool.py", "def tool(x):\n    return x\n");
    write_file(repo / "src/lib.rs", "pub fn tool(x: i64) -> i64 { x }\n");

    cyber::oracle::OracleOptions opt;
    opt.repo_root = repo.string();
    opt.tests_dir = "tests";
    opt.build_dir = exe_dir.string();
    opt.compile_flags = compile_flags();
    opt.scratch_dir = (repo / ".cyber/oracle").string();

    std::string err;
    const cyber::oracle::Oracle py =
        cyber::oracle::resolve_oracle("src/tool.py", "tool", opt, &err);
    check(!py.ok && py.reason == "NODATA:no-oracle:tool",
          "non-C++: python target is typed no-oracle");
    check(err == "unsupported-language:python", "non-C++: python language named");

    err.clear();
    const cyber::oracle::Oracle rs =
        cyber::oracle::resolve_oracle("src/lib.rs", "tool", opt, &err);
    check(!rs.ok && rs.reason == "NODATA:no-oracle:tool",
          "non-C++: rust target is typed no-oracle");
    check(err == "unsupported-language:rust", "non-C++: rust language named");
}

/* Covering-test selection requires a real call/use shape (not a member-field
 * spelling) and a baseline candidate TU that compiles and passes. */
void test_covering_test_reference_shape(const fs::path& base, const fs::path& exe_dir) {
    const fs::path repo = base / "cover_shape";
    std::error_code ec;
    fs::remove_all(repo, ec);
    write_file(repo / "src/compile_cmd.cpp",
               "#include <string>\n"
               "std::string compile_command(const std::string& file) {\n"
               "    return \"cmd:\" + file;\n"
               "}\n");

    cyber::oracle::OracleOptions opt;
    opt.repo_root = repo.string();
    opt.tests_dir = "tests";
    opt.build_dir = exe_dir.string();
    opt.compile_flags = compile_flags();
    opt.scratch_dir = (repo / ".cyber/oracle").string();
    opt.seed = 17;
    opt.corpus_cases = 32;

    auto reset_tests = [&]() {
        std::error_code e;
        fs::remove_all(repo / "tests", e);
    };
    auto resolve = [&]() {
        std::string err;
        return cyber::oracle::resolve_oracle("src/compile_cmd.cpp", "compile_command",
                                             opt, &err);
    };
    auto lists = [](const cyber::oracle::Oracle& o, const std::string& needle) {
        for (const std::string& c : o.covering_tests) {
            if (c.find(needle) != std::string::npos) return true;
        }
        return false;
    };

    {
        reset_tests();
        write_file(repo / "tests/test_member.cpp",
                   "#include <string>\n"
                   "struct Plan { std::string compile_command; };\n"
                   "int main() {\n"
                   "    Plan plan;\n"
                   "    plan.compile_command = \"g++ -fsyntax-only\";\n"
                   "    return plan.compile_command.empty() ? 1 : 0;\n"
                   "}\n");
        const cyber::oracle::Oracle o = resolve();
        check(o.ok, "reference shape: member-field-only fixture still resolves (generated)");
        check(!lists(o, "test_member.cpp"),
              "reference shape: plan.compile_command member field access is rejected");
        check(!o.covering_tests.empty() &&
                  o.covering_tests[0].rfind("<generated:", 0) == 0,
              "reference shape: member-field false positive falls back to generated oracle");
    }
    {
        reset_tests();
        write_file(repo / "tests/test_arrow.cpp",
                   "#include <string>\n"
                   "struct Plan { std::string compile_command; };\n"
                   "int main() {\n"
                   "    Plan p;\n"
                   "    Plan* plan = &p;\n"
                   "    plan->compile_command = \"g++ -fsyntax-only\";\n"
                   "    return plan->compile_command.empty() ? 1 : 0;\n"
                   "}\n");
        const cyber::oracle::Oracle o = resolve();
        check(o.ok, "reference shape: arrow member-field fixture still resolves (generated)");
        check(!lists(o, "test_arrow.cpp"),
              "reference shape: plan->compile_command member field access is rejected");
    }
    {
        reset_tests();
        write_file(repo / "tests/test_call.cpp",
                   "#include <string>\n"
                   "std::string compile_command(const std::string& file);\n"
                   "int main() {\n"
                   "    return compile_command(\"x.hpp\") == \"cmd:x.hpp\" ? 0 : 1;\n"
                   "}\n");
        const cyber::oracle::Oracle o = resolve();
        check(o.ok && lists(o, "test_call.cpp"),
              "reference shape: actual call compile_command(\"x.hpp\") is accepted");
        check(o.test_cmd == "{BIN}" &&
                  o.compile_cmd.find("test_call.cpp") != std::string::npos,
              "reference shape: accepted covering test provides its build/run commands");
    }
    {
        reset_tests();
        write_file(repo / "tests/test_addr.cpp",
                   "#include <string>\n"
                   "std::string compile_command(const std::string& file);\n"
                   "int main() {\n"
                   "    auto f = &compile_command;\n"
                   "    return f(\"x.hpp\") == \"cmd:x.hpp\" ? 0 : 1;\n"
                   "}\n");
        const cyber::oracle::Oracle o = resolve();
        check(o.ok && lists(o, "test_addr.cpp"),
              "reference shape: address-of function pointer use is accepted");
    }
    {
        reset_tests();
        write_file(repo / "tests/test_callback.cpp",
                   "#include <functional>\n"
                   "#include <string>\n"
                   "std::string compile_command(const std::string& file);\n"
                   "int main() {\n"
                   "    std::function<std::string(const std::string&)> f = compile_command;\n"
                   "    return f(\"x.hpp\") == \"cmd:x.hpp\" ? 0 : 1;\n"
                   "}\n");
        const cyber::oracle::Oracle o = resolve();
        check(o.ok && lists(o, "test_callback.cpp"),
              "reference shape: std::function callback reference is accepted");
    }
    {
        reset_tests();
        write_file(repo / "tests/test_failing.cpp",
                   "#include <string>\n"
                   "std::string compile_command(const std::string& file);\n"
                   "int main() {\n"
                   "    return compile_command(\"x.hpp\") == \"wrong\" ? 0 : 1;\n"
                   "}\n");
        const cyber::oracle::Oracle o = resolve();
        check(o.ok && !lists(o, "test_failing.cpp"),
              "reference shape: covering test that fails on the baseline is rejected");
        check(!o.covering_tests.empty() &&
                  o.covering_tests[0].rfind("<generated:", 0) == 0,
              "reference shape: failing baseline falls back to generated oracle");
    }
}

/* A default argument containing `{}` on a continuation line must not make the
 * signature start land after the function name (negative slice / whole-file
 * type probe). Resolution stays bounded and the probe files stay small. */
void test_default_arg_brace_signature_bounds(const fs::path& base, const fs::path& exe_dir) {
    const fs::path root = base / "default_arg_brace";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root / "src", ec);
    write_file(root / "src" / "brace.cpp",
               "#include <string>\n"
               "struct Payload {\n"
               "    int size_with(const std::string& first,\n"
               "                  const std::string& extra = {}) const {\n"
               "        return static_cast<int>(first.size() + extra.size()) + 1;\n"
               "    }\n"
               "};\n"
               "int trailing_fn(int x) { return x + 2; }\n");
    cyber::oracle::OracleOptions opt;
    opt.repo_root = root.string();
    opt.tests_dir = "tests";
    opt.build_dir = exe_dir.string();
    opt.compile_flags = compile_flags();
    opt.scratch_dir = (root / ".cyber" / "oracle").string();
    std::string err;
    const cyber::oracle::Oracle o =
        cyber::oracle::resolve_oracle("src/brace.cpp", "Payload::size_with", opt, &err);
    check(o.ok && o.reason.empty(),
          "a member with a default-argument brace initializer resolves normally [" +
              o.reason + ":" + err + "]");
    check(o.sha256.size() == 64, "the resolved oracle carries a sha256 digest");
    const fs::path probe = root / ".cyber" / "oracle" / "oracle_type_probe.cpp";
    if (fs::is_regular_file(probe, ec)) {
        check(fs::file_size(probe, ec) <= 8192,
              "type probe source stays bounded by the type spelling");
    }
    const fs::path probe_err = root / ".cyber" / "oracle" / "oracle_type_probe.err";
    if (fs::is_regular_file(probe_err, ec)) {
        check(fs::file_size(probe_err, ec) <= 262144,
              "type probe diagnostics stay bounded");
    }
    fs::remove_all(root, ec);
}

} // namespace

int main(int argc, char** argv) {
    (void)argc;
    const fs::path exe_dir = fs::path(argv[0]).parent_path();
    test_support::ScratchRoot scratch;
    const fs::path base = scratch.path() / "cyber_target_oracle_test";
    std::error_code ec;
    fs::create_directories(base, ec);

    /* The cases below own disjoint fixture trees and the oracle holds no
     * mutable global state, so they are independent. Run them on a bounded
     * pool: each worker compiles drivers, and the wall time was dominated by
     * waiting on one compiler at a time. Counts and transcript are merged in
     * declaration order, so the result is identical to a sequential run. */
    struct Job {
        const char* name;
        void (*fn)(const fs::path&, const fs::path&);
    };
    const Job jobs[] = {
        {"existing_covering_test", test_existing_covering_test},
        {"generated_differential", test_generated_differential},
        {"unresolvable", test_unresolvable},
        {"unsupported_signature", test_unsupported_signature},
        {"uncompilable_target", test_uncompilable_target_is_typed_nodata},
        {"harness_include_fallback", test_harness_include_fallback},
        {"include_fallback_unreachable", test_include_fallback_unreachable_is_typed_nodata},
        {"target_with_main", test_target_with_main},
        {"member_function", test_member_function},
        {"non_default_constructible", test_non_default_constructible},
        {"common_returns", test_common_returns},
        {"suggest_target", test_suggest_target},
        {"derived_bench", test_derived_bench},
        {"static_member", test_static_member},
        {"constructor", test_constructor},
        {"template_instantiation", test_template_instantiation},
        {"qualified_and_inline", test_qualified_and_inline},
        {"exact_scope_names", test_exact_scope_names},
        {"crc_bit_fold_shape", test_crc_bit_fold_shape},
        {"signature_grammar", test_signature_grammar},
        {"extended_signature_nodata", test_extended_signature_nodata},
        {"external_compdb_flags", test_external_compdb_flags},
        {"external_compdb_mirror_remap", test_external_compdb_mirror_remap},
        {"non_cpp_language", test_non_cpp_language_is_typed_nodata},
        {"covering_test_reference_shape", test_covering_test_reference_shape},
        {"default_arg_brace_signature_bounds", test_default_arg_brace_signature_bounds},
    };

    std::vector<CaseLog> logs(std::size(jobs));
    std::atomic<std::size_t> next{0};
    const unsigned hw = std::thread::hardware_concurrency();
    const std::size_t workers =
        std::min<std::size_t>(std::size(jobs), std::max(1u, hw == 0 ? 4u : hw));
    auto worker = [&] {
        for (;;) {
            const std::size_t i = next.fetch_add(1, std::memory_order_relaxed);
            if (i >= std::size(jobs)) return;
            t_case = &logs[i];
            jobs[i].fn(base, exe_dir);
            t_case = nullptr;
        }
    };
    std::vector<std::thread> pool;
    pool.reserve(workers);
    for (std::size_t i = 0; i < workers; ++i) pool.emplace_back(worker);
    for (std::thread& t : pool) t.join();
    for (const CaseLog& log : logs) {
        g_passed += log.passed;
        g_failed += log.failed;
        std::cout << log.text;
    }
    /* Mutates the process environment, so it stays off the pool. */
    test_compiler_spawn_is_sanitized(base, exe_dir);

    std::cout << "\n=== TARGET ORACLE TEST SUMMARY: " << g_passed << " passed, " << g_failed
              << " failed ===\n";
    return g_failed == 0 ? 0 : 1;
}
