// Plan 30 W2 actuator tests: all-or-nothing 3-site apply, post-state AST
// verification, idempotent re-apply.
//
// The stale-anchor case simulates a concurrent writer during the scratch
// compile gate: the compile command mutates the third file of the workspace,
// so by write time its AST anchor no longer matches the planned pre-image.

#include "cyber/core.hpp"
#include "cyber/kg.hpp"

#include "scratch_root.hpp"

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using namespace cyber::kg;

namespace {

test_support::ScratchRoot g_scratch;

int failures = 0;

#define CHECK(cond, msg)                                                                        \
    do {                                                                                        \
        if (!(cond)) {                                                                          \
            std::printf("FAIL %s:%d %s\n", __func__, __LINE__, std::string(msg).c_str());        \
            ++failures;                                                                         \
        }                                                                                       \
    } while (0)

std::string read_text(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    std::ostringstream oss;
    oss << in.rdbuf();
    return oss.str();
}

std::string file_sha(const fs::path& p) { return cyber::core::sha256_hex(read_text(p)); }

fs::path make_fixture(const std::string& name) {
    const fs::path dir = g_scratch / ("w2_actuator_" + name);
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir / "include", ec);
    fs::create_directories(dir / "src", ec);
    const auto w = [&](const std::string& rel, const std::string& text) {
        std::ofstream out(dir / rel, std::ios::binary | std::ios::trunc);
        out << text;
    };
    // The symbol occurs in exactly three files, in this sorted write order:
    //   include/math_ops.hpp, src/caller.cpp, src/math_ops.cpp
    w("include/math_ops.hpp", "#pragma once\nint compute_norm(int a, int b);\n");
    w("src/math_ops.cpp",
      "#include \"math_ops.hpp\"\n"
      "int compute_norm(int a, int b) { return a * a + b * b; }\n");
    w("src/caller.cpp",
      "#include \"math_ops.hpp\"\n"
      "int call(int x) { return compute_norm(x, 3); }\n");
    return dir;
}

fs::path make_extract_fixture(const std::string& name) {
    const fs::path dir = g_scratch / ("w2_actuator_" + name);
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir / "src", ec);
    std::ofstream out(dir / "src/calc.cpp", std::ios::binary | std::ios::trunc);
    out << "int use() {\n"
           "    int x = 40 + 2;\n"
           "    return x;\n"
           "}\n";
    return dir;
}

std::map<std::string, std::string> fixture_shas(const fs::path& dir) {
    std::map<std::string, std::string> out;
    for (const char* rel : {"include/math_ops.hpp", "src/math_ops.cpp", "src/caller.cpp"}) {
        out[rel] = file_sha(dir / rel);
    }
    return out;
}

RefactorPlan rename_plan(const fs::path& dir, const std::string& from, const std::string& to) {
    RefactorPlan plan;
    plan.workspace_root = dir.string();
    RefactorOp op;
    op.kind       = RefactorOpKind::RenameSymbol;
    op.old_symbol = from;
    op.new_symbol = to;
    plan.ops.push_back(op);
    return plan;
}

std::size_t count_occurrences(const std::string& haystack, const std::string& needle) {
    std::size_t n = 0;
    std::size_t pos = 0;
    while ((pos = haystack.find(needle, pos)) != std::string::npos) {
        ++n;
        pos += needle.size();
    }
    return n;
}

// (a) A 3-site refactor is all-or-nothing: the third site's anchor is stale,
// so the first two files are restored byte-identically (SHA compare) and the
// refusal names the stale site.
void test_three_site_stale_anchor() {
    const fs::path dir = make_fixture("stale");
    const auto before = fixture_shas(dir);

    RefactorPlan plan = rename_plan(dir, "compute_norm", "compute_norm_v2");
    // The compile gate is the window where a concurrent writer can change the
    // workspace. Mutate the third file (sorted order) and still compile clean.
    plan.compile_command = "sed -i 's/compute_norm/compute_norm_stale/' " +
                           (dir / "src/math_ops.cpp").string() +
                           " && g++ -std=c++23 -fsyntax-only -I{root}/include {files}";

    RefactorActuator actuator;
    const RefactorReport rep = actuator.execute(plan);

    CHECK(!rep.success, "stale anchor must not report success");
    CHECK(rep.refusal == RefactorRefusal::StaleAnchor, "stale anchor must be a typed refusal");
    CHECK(rep.error_message.find("src/math_ops.cpp") != std::string::npos,
          "refusal must name the stale site: " + rep.error_message);
    CHECK(rep.rolled_back, "the two written files must be rolled back");
    CHECK(rep.receipt.rolled_back, "receipt must record the rollback");
    CHECK(file_sha(dir / "include/math_ops.hpp") == before.at("include/math_ops.hpp"),
          "first written file restored byte-identically");
    CHECK(file_sha(dir / "src/caller.cpp") == before.at("src/caller.cpp"),
          "second written file restored byte-identically");
    CHECK(read_text(dir / "src/math_ops.cpp").find("compute_norm_stale") != std::string::npos,
          "the concurrent writer's bytes are never clobbered");
    for (const RefactorFileReceipt& fr : rep.receipt.files) {
        CHECK(fr.after_sha256 == fr.before_sha256, "rolled-back receipt keeps the before SHA: " +
                                                       fr.path);
    }
}

// (b) A successful apply is verified by re-parsing the written files: the AST
// digest moves, and only the intended structural change is present.
void test_post_state_verified() {
    const fs::path dir = make_fixture("verify");
    const RefactorPlan plan = rename_plan(dir, "compute_norm", "compute_norm_v2");

    RefactorActuator actuator;
    const RefactorReport rep = actuator.execute(plan);

    CHECK(rep.success, "rename must succeed: " + rep.error_message);
    CHECK(rep.receipt.post_state_verified, "post-state must be verified before success");
    CHECK(rep.receipt.ast_digest_before.size() == 64, "before digest is SHA-256");
    CHECK(rep.receipt.ast_digest_after.size() == 64, "after digest is SHA-256");
    CHECK(rep.receipt.ast_digest_before != rep.receipt.ast_digest_after,
          "the intended structural change moves the AST digest");
    CHECK(read_text(dir / "src/caller.cpp")
              .find("compute_norm_v2(x, 3)") != std::string::npos,
          "call site renamed");
    for (const RefactorFileReceipt& fr : rep.receipt.files) {
        CHECK(fr.after_sha256 == file_sha(dir / fr.path),
              "receipt after-SHA matches the written bytes: " + fr.path);
    }
}

// (c) Re-applying an already-applied refactor is a typed no-op, never a
// second edit.
void test_idempotent_reapply() {
    const fs::path dir = make_fixture("idem");
    const RefactorPlan plan = rename_plan(dir, "compute_norm", "compute_norm_v2");

    RefactorActuator actuator;
    const RefactorReport first = actuator.execute(plan);
    CHECK(first.success, "first apply succeeds: " + first.error_message);
    const auto after_first = fixture_shas(dir);

    const RefactorReport second = actuator.execute(plan);
    CHECK(!second.success, "re-apply is not a second successful apply");
    CHECK(second.refusal == RefactorRefusal::AlreadyApplied,
          "re-apply is a typed already-applied no-op");
    CHECK(second.receipt.idempotent_noop, "receipt marks the idempotent no-op");
    CHECK(second.touched_files.empty(), "no file is touched by a no-op");
    for (const auto& [rel, sha] : after_first) {
        CHECK(file_sha(dir / rel) == sha, "re-apply leaves bytes untouched: " + rel);
    }
    const std::string caller = read_text(dir / "src/caller.cpp");
    CHECK(count_occurrences(caller, "compute_norm_v2") == 1,
          "the symbol is renamed exactly once (no double edit)");
    CHECK(caller.find("compute_norm_v2_v2") == std::string::npos,
          "the no-op never renames the renamed symbol");

    // build_plan agrees: the post-state is already there.
    const RefactorReport planned = actuator.build_plan(plan);
    CHECK(planned.refusal == RefactorRefusal::AlreadyApplied,
          "build_plan reports the typed no-op too");
    CHECK(planned.receipt.idempotent_noop, "build_plan receipt marks the no-op");
}

// (b)+(c) A structural extraction is verified by re-parsing, and re-applying
// it is a typed no-op.
void test_extract_post_state_and_idempotence() {
    const fs::path dir = make_extract_fixture("extract");
    const std::string content = read_text(dir / "src/calc.cpp");
    const std::size_t at = content.find("40 + 2");
    CHECK(at != std::string::npos, "fixture selection exists");

    RefactorPlan plan;
    plan.workspace_root = dir.string();
    RefactorOp op;
    op.kind            = RefactorOpKind::ExtractFunction;
    op.new_symbol      = "make_x";
    op.file            = "src/calc.cpp";
    op.selection_start = static_cast<uint32_t>(at);
    op.selection_end   = static_cast<uint32_t>(at + 6);
    plan.ops.push_back(op);

    RefactorActuator actuator;
    const RefactorReport rep = actuator.execute(plan);
    CHECK(rep.success, "extract must succeed: " + rep.error_message);
    CHECK(rep.receipt.post_state_verified, "extract post-state is verified");
    CHECK(rep.receipt.ast_digest_before != rep.receipt.ast_digest_after,
          "extract adds a function to the AST");
    const std::string after = read_text(dir / "src/calc.cpp");
    CHECK(after.find("static auto make_x()") != std::string::npos, "wrapper defined");
    CHECK(after.find("make_x();") != std::string::npos, "selection replaced by the call");

    const RefactorReport again = actuator.execute(plan);
    CHECK(again.refusal == RefactorRefusal::AlreadyApplied, "re-extract is a typed no-op");
    CHECK(read_text(dir / "src/calc.cpp") == after, "re-extract changes nothing");
}

// (d) The compile gate is a shell-mediated spawn (REQ-31-13): its child must
// not inherit a parent SKIP_* escape hatch, while a control variable survives.
void test_compile_gate_env_is_sanitized() {
    const fs::path dir = make_fixture("compile_env");
    RefactorPlan plan = rename_plan(dir, "compute_norm", "compute_norm_v2");
    const fs::path log = dir / "child_env.txt";
    plan.compile_command = "env > '" + log.string() + "'; true";

    ::setenv("SKIP_FOO", "1", 1);
    ::setenv("W7_CONTROL", "present", 1);
    RefactorActuator actuator;
    const RefactorReport rep = actuator.execute(plan);
    ::unsetenv("SKIP_FOO");
    ::unsetenv("W7_CONTROL");

    CHECK(rep.success, "compile-gate fixture applies: " + rep.error_message);
    const std::string child_env = read_text(log);
    CHECK(!child_env.empty(), "the compile-gate child ran");
    CHECK(child_env.rfind("SKIP_FOO=", 0) != 0 &&
              child_env.find("\nSKIP_FOO=") == std::string::npos,
          "the compile-gate child does not inherit SKIP_FOO");
    CHECK(child_env.find("W7_CONTROL=present") != std::string::npos,
          "the compile-gate child keeps the control variable");
}

} // namespace

int main() {
    test_three_site_stale_anchor();
    test_post_state_verified();
    test_idempotent_reapply();
    test_extract_post_state_and_idempotence();
    test_compile_gate_env_is_sanitized();
    if (failures == 0) {
        std::printf("all refactor-actuator checks passed\n");
        return 0;
    }
    std::printf("%d refactor-actuator check(s) failed\n", failures);
    return 1;
}
