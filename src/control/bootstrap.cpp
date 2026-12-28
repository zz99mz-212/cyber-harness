#include "cyber/bootstrap.hpp"

#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <set>
#include <sstream>
#include <string_view>
#include <system_error>
#include <utility>

#include <sqlite3.h>

#include "cyber/core.hpp"
#include "cyber/dev_mode.hpp"
#include "cyber/hardware.hpp"
#include "cyber/harness_abi.h"
#include "cyber/json_lite.hpp"
#include "cyber/macro_graph.hpp"
#include "cyber/platform.hpp"
#include "cyber/upgrade.hpp"

namespace fs = std::filesystem;

/* Shared L5.2 primitives: defined once in src/control/dev_mode.cpp. Only
 * primitive/std types cross the TU boundary, so no header is required. */
namespace cyber::detail {
int run_process_group_bounded(const std::vector<std::string>& argv,
                              const std::string& cwd,
                              uint64_t timeout_ms,
                              bool* timed_out_sigkilled,
                              uint64_t* elapsed_ms,
                              std::string* stdout_tail,
                              std::string* stderr_tail,
                              const std::string& stdin_data);
std::string json_escape(std::string_view s);
bool json_raw_u64(std::string_view text, std::string_view key, uint64_t* out);
bool json_patch_bool(std::string_view text, std::string_view key, bool value, std::string* out);
bool atomic_write_file(const std::string& path, std::string_view data, std::string* err);
} // namespace cyber::detail

namespace cyber::boot {
namespace {

void set_err(std::string* err, std::string msg) {
    if (err != nullptr) *err = std::move(msg);
}

bool is_identifier(std::string_view s) {
    if (s.empty()) return false;
    const unsigned char first = static_cast<unsigned char>(s[0]);
    if (!(std::isalpha(first) != 0 || s[0] == '_')) return false;
    for (char ch : s) {
        const unsigned char u = static_cast<unsigned char>(ch);
        if (!(std::isalnum(u) != 0 || ch == '_')) return false;
    }
    return true;
}

/* Deterministic identifier for a seed component: non-alnum -> '_', a leading
 * digit gets a '_' prefix, an empty result becomes "component". */
std::string sanitize_component(std::string_view raw) {
    std::string out;
    out.reserve(raw.size());
    for (char ch : raw) {
        const unsigned char u = static_cast<unsigned char>(ch);
        out.push_back(std::isalnum(u) != 0 ? ch : '_');
    }
    if (out.empty()) out = "component";
    if (std::isdigit(static_cast<unsigned char>(out[0])) != 0) out.insert(out.begin(), '_');
    return out;
}

std::string one_line(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char ch : s) out.push_back((ch == '\n' || ch == '\r') ? ' ' : ch);
    return out;
}

std::string bullet_lines(const std::vector<std::string>& items, std::string_view empty) {
    if (items.empty()) return "- " + std::string(empty) + "\n";
    std::string out;
    for (const auto& item : items) out += "- " + item + "\n";
    return out;
}

std::string gen_gitignore() { return "build/\n.bootstrap-backup/\n"; }

std::string gen_agents(const ProjectSeed& seed, const std::vector<std::string>& comps) {
    std::ostringstream o;
    o << "# AGENTS.md - " << seed.name << "\n\n"
      << "This project was scaffolded by `cyber-harness` bootstrap from a mission\n"
      << "seed. It is the project contract: read it before changing anything.\n\n"
      << "## Mission\n\n"
      << seed.mission << "\n\n"
      << "## Constraints\n\n"
      << bullet_lines(seed.constraints, "(none declared)") << "\n"
      << "## Components\n\n";
    if (comps.empty()) {
        o << "- (none declared)\n";
    } else {
        for (const auto& c : comps)
            o << "- `" << c << "` - `include/" << seed.name << "/" << c << ".hpp`\n";
    }
    o << "\n## Layout\n\n"
      << "- `include/" << seed.name << "/` - public headers\n"
      << "- `src/` - implementation and the `main` entry point\n"
      << "- `tests/` - canary and regression tests\n"
      << "- `plans/PLAN-REGISTER.md` - the plan register\n"
      << "- `capabilities/manifest.json` - capability manifest (Reachable / NoData)\n\n"
      << "## Build and test\n\n"
      << "    make\n"
      << "    make test\n"
      << "    ./scripts/check.sh\n\n"
      << "## Invariants\n\n"
      << "1. No claim without a receipt: a capability is only Reachable when a test\n"
      << "   or artifact proves it; otherwise it is `NoData` with a typed reason.\n"
      << "2. Producer != judge: the code that produces a result does not grade it.\n"
      << "3. Typed absence: missing data is `NODATA:<reason>`, never a zero or a guess.\n"
      << "4. No secrets in the tree.\n\n"
      << "## Limitations\n\n"
      << "- Language: C++23 only (`cpp23`) for now.\n";
    if (seed.with_gui)
        o << "- GUI: `NODATA:offline-template-unavailable` - no GUI scaffold was emitted.\n";
    return o.str();
}

std::string gen_readme(const ProjectSeed& seed, const std::vector<std::string>& comps) {
    std::ostringstream o;
    o << "# " << seed.name << "\n\n" << seed.mission << "\n\n"
      << "## Quick start\n\n"
      << "    make\n"
      << "    make test\n\n"
      << "## Layout\n\n"
      << "- `include/" << seed.name << "/` - public headers\n"
      << "- `src/` - implementation and the `main` entry point\n"
      << "- `tests/` - canary test\n"
      << "- `plans/PLAN-REGISTER.md` - plan register\n"
      << "- `capabilities/manifest.json` - capability manifest\n\n"
      << "## Components\n\n"
      << bullet_lines(comps, "(none declared)") << "\n"
      << "Generated by `cyber-harness` bootstrap (`cyber::boot`).\n";
    return o.str();
}

std::string gen_makefile(const std::string& name) {
    std::string s;
    s += "CXX      ?= g++\n";
    s += "CXXFLAGS := -std=c++23 -O2 -g -Wall -Wextra -Werror -Iinclude\n";
    s += "BUILD_DIR := build\n\n";
    s += "LIB_SRCS := $(filter-out src/main.cpp,$(wildcard src/*.cpp))\n";
    s += "LIB_OBJS := $(patsubst src/%.cpp,$(BUILD_DIR)/%.o,$(LIB_SRCS))\n";
    s += "BIN      := $(BUILD_DIR)/" + name + "\n";
    s += "TEST_BIN := $(BUILD_DIR)/test_" + name + "\n\n";
    s += ".PHONY: all test check clean\n";
    s += "all: $(BIN)\n\n";
    s += "$(BIN): $(LIB_OBJS) $(BUILD_DIR)/main.o\n";
    s += "\t$(CXX) $(CXXFLAGS) $^ -o $@\n\n";
    s += "$(TEST_BIN): tests/test_" + name + ".cpp $(LIB_OBJS)\n";
    s += "\t$(CXX) $(CXXFLAGS) $^ -o $@\n\n";
    s += "$(BUILD_DIR)/%.o: src/%.cpp\n";
    s += "\t@mkdir -p $(BUILD_DIR)\n";
    s += "\t$(CXX) $(CXXFLAGS) -MMD -MP -c $< -o $@\n\n";
    s += "test: $(TEST_BIN)\n";
    s += "\t./$(TEST_BIN)\n\n";
    s += "check:\n";
    s += "\t./scripts/check.sh\n\n";
    s += "clean:\n";
    s += "\trm -rf $(BUILD_DIR)\n\n";
    s += "-include $(LIB_OBJS:.o=.d) $(BUILD_DIR)/main.d\n";
    return s;
}

std::string gen_umbrella(const ProjectSeed& seed, const std::vector<std::string>& comps) {
    std::ostringstream o;
    o << "#pragma once\n\n"
      << "// " << seed.name << " - generated by cyber-harness bootstrap.\n"
      << "// Mission: " << one_line(seed.mission) << "\n\n"
      << "#include <string_view>\n";
    for (const auto& c : comps) o << "#include \"" << seed.name << "/" << c << ".hpp\"\n";
    o << "\nnamespace " << seed.name << " {\n\n"
      << "// Semantic version of the project skeleton.\n"
      << "std::string_view version() noexcept;\n\n"
      << "}  // namespace " << seed.name << "\n";
    return o.str();
}

std::string gen_component_header(const std::string& name, const std::string& comp) {
    std::ostringstream o;
    o << "#pragma once\n\n"
      << "#include <string_view>\n\n"
      << "namespace " << name << " {\n\n"
      << "// Component \"" << comp << "\" declared by the mission seed.\n"
      << "inline constexpr std::string_view component_" << comp << " = \"" << comp << "\";\n\n"
      << "}  // namespace " << name << "\n";
    return o.str();
}

std::string gen_lib_src(const std::string& name) {
    std::ostringstream o;
    o << "#include \"" << name << "/" << name << ".hpp\"\n\n"
      << "namespace " << name << " {\n\n"
      << "std::string_view version() noexcept { return \"0.1.0\"; }\n\n"
      << "}  // namespace " << name << "\n";
    return o.str();
}

std::string gen_main(const std::string& name) {
    std::ostringstream o;
    o << "#include <cstdio>\n"
      << "#include <string>\n\n"
      << "#include \"" << name << "/" << name << ".hpp\"\n\n"
      << "int main() {\n"
      << "    std::printf(\"%s %s\\n\", \"" << name << "\", std::string(" << name
      << "::version()).c_str());\n"
      << "    return 0;\n"
      << "}\n";
    return o.str();
}

std::string gen_test(const ProjectSeed& seed, const std::vector<std::string>& comps) {
    std::ostringstream o;
    o << "#include <cstdio>\n"
      << "#include <string_view>\n\n"
      << "#include \"" << seed.name << "/" << seed.name << ".hpp\"\n\n"
      << "namespace {\n\n"
      << "int failures = 0;\n\n"
      << "void check(bool ok, std::string_view what) {\n"
      << "    if (ok) {\n"
      << "        std::printf(\"ok   %.*s\\n\", static_cast<int>(what.size()), what.data());\n"
      << "    } else {\n"
      << "        std::printf(\"FAIL %.*s\\n\", static_cast<int>(what.size()), what.data());\n"
      << "        ++failures;\n"
      << "    }\n"
      << "}\n\n"
      << "}  // namespace\n\n"
      << "int main() {\n"
      << "    check(!" << seed.name << "::version().empty(), \"version is non-empty\");\n";
    for (const auto& c : comps)
        o << "    check(!" << seed.name << "::component_" << c << ".empty(), \"" << c
          << " component is declared\");\n";
    o << "    if (failures != 0) {\n"
      << "        std::printf(\"%d failure(s)\\n\", failures);\n"
      << "        return 1;\n"
      << "    }\n"
      << "    std::printf(\"all checks passed\\n\");\n"
      << "    return 0;\n"
      << "}\n";
    return o.str();
}

std::string gen_plan_register(const ProjectSeed& seed) {
    std::ostringstream o;
    o << "# Plan register - " << seed.name << "\n\n"
      << "Mission: " << seed.mission << "\n\n"
      << "| Plan | Title | Status | Evidence |\n"
      << "|---|---|---|---|\n"
      << "| 00 | Bootstrap from the mission seed | IMPLEMENTED | `make test` canary |\n\n"
      << "## Plan 00 - Bootstrap from the mission seed\n\n"
      << "Goal: turn the mission into a buildable, testable project skeleton.\n\n"
      << "Requirements:\n\n"
      << "- REQ-00-01 - the project builds with `make`.\n"
      << "- REQ-00-02 - the canary test passes with `make test`.\n"
      << "- REQ-00-03 - `AGENTS.md` carries the mission and the constraints.\n\n"
      << "Status: IMPLEMENTED (canary). New plans are appended as work is admitted.\n";
    return o.str();
}

std::string gen_manifest(const ProjectSeed& seed) {
    std::ostringstream o;
    o << "{\n"
      << "  \"schema\": \"cyber.capability.manifest/v1\",\n"
      << "  \"project\": \"" << seed.name << "\",\n"
      << "  \"generated_by\": \"cyber-harness bootstrap\",\n"
      << "  \"capabilities\": [\n"
      << "    {\n"
      << "      \"id\": \"canary.version\",\n"
      << "      \"status\": \"Reachable\",\n"
      << "      \"evidence\": \"tests/test_" << seed.name << ".cpp\",\n"
      << "      \"reason\": \"\"\n"
      << "    }";
    if (seed.with_gui) {
        o << ",\n"
          << "    {\n"
          << "      \"id\": \"gui\",\n"
          << "      \"status\": \"NoData\",\n"
          << "      \"evidence\": \"\",\n"
          << "      \"reason\": \"NODATA:offline-template-unavailable\"\n"
          << "    }";
    }
    o << "\n  ]\n}\n";
    return o.str();
}

std::string gen_check_script() {
    return "#!/usr/bin/env sh\n"
           "set -eu\n"
           "make\n"
           "make test\n";
}

/* Length-prefixed canonical form: unambiguous, so two different plans cannot
 * collide by concatenation. Excludes the sha itself. */
std::string canonical(const BootstrapPlan& p) {
    std::string s;
    auto add = [&s](std::string_view v) {
        s += std::to_string(v.size());
        s.push_back(':');
        s.append(v);
        s.push_back(';');
    };
    add("bootstrap-plan/v1");
    for (const auto& f : p.files) {
        add(f.rel_path);
        add(f.executable ? "x" : "-");
        add(f.content);
    }
    for (const auto& phase : p.phases) add(phase);
    for (const auto& check : p.checks) add(check);
    return s;
}

std::atomic<unsigned long long> g_temp_seq{0};

/* Atomic write: O_EXCL temp file in the destination directory, write, fsync,
 * close, rename over the destination. The destination is never unlinked. */
bool atomic_write(const fs::path& dst, std::string_view data, std::string* why) {
    std::error_code ec;
    if (!dst.parent_path().empty()) fs::create_directories(dst.parent_path(), ec);
    if (ec) {
        *why = "mkdir:" + ec.message();
        return false;
    }
    const std::string tmp_name = "." + dst.filename().string() + ".tmp-" +
                                 std::to_string(static_cast<long long>(::getpid())) + "-" +
                                 std::to_string(g_temp_seq.fetch_add(1));
    const fs::path tmp = dst.parent_path() / tmp_name;
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (fd < 0) {
        *why = std::string("open-temp:") + std::strerror(errno);
        return false;
    }
    const char* p = data.data();
    std::size_t left = data.size();
    while (left > 0) {
        const ssize_t n = ::write(fd, p, left);
        if (n < 0) {
            if (errno == EINTR) continue;
            *why = std::string("write-temp:") + std::strerror(errno);
            ::close(fd);
            ::unlink(tmp.c_str());
            return false;
        }
        p += n;
        left -= static_cast<std::size_t>(n);
    }
    if (::fsync(fd) != 0) {
        *why = std::string("fsync-temp:") + std::strerror(errno);
        ::close(fd);
        ::unlink(tmp.c_str());
        return false;
    }
    ::close(fd);
    if (::rename(tmp.c_str(), dst.c_str()) != 0) {
        *why = std::string("rename:") + std::strerror(errno);
        ::unlink(tmp.c_str());
        return false;
    }
    return true;
}

bool safe_rel_path(const std::string& rel, std::string* why) {
    if (rel.empty()) {
        *why = "EINVAL:unsafe-path:";
        return false;
    }
    const fs::path p(rel);
    if (p.is_absolute()) {
        *why = "EINVAL:unsafe-path:" + rel;
        return false;
    }
    for (const auto& part : p) {
        if (part == ".." || part == "." || part.empty()) {
            *why = "EINVAL:unsafe-path:" + rel;
            return false;
        }
    }
    const std::string norm = p.lexically_normal().generic_string();
    if (norm.empty() || norm == "." || norm.rfind(".bootstrap-backup", 0) == 0) {
        *why = "EINVAL:reserved-path:" + rel;
        return false;
    }
    return true;
}

} // namespace

BootstrapPlan plan(const ProjectSeed& seed, std::string* err) {
    set_err(err, "");
    if (!is_identifier(seed.name)) {
        set_err(err, "EINVAL:invalid-name");
        return {};
    }
    if (seed.mission.empty()) {
        set_err(err, "EINVAL:mission-empty");
        return {};
    }
    if (seed.language.empty()) {
        set_err(err, "EINVAL:language-empty");
        return {};
    }
    if (seed.language != kSupportedLanguage) {
        set_err(err, "NODATA:language-unsupported:" + seed.language);
        return {};
    }

    std::vector<std::string> comps;
    std::set<std::string> seen;
    for (const auto& raw : seed.components) {
        const std::string c = sanitize_component(raw);
        if (c == seed.name) {
            set_err(err, "EINVAL:component-collides-with-project:" + c);
            return {};
        }
        if (seen.insert(c).second) comps.push_back(c);
    }

    BootstrapPlan out;
    auto add = [&out](std::string rel, std::string content, bool executable = false) {
        out.files.push_back(ScaffoldFile{std::move(rel), std::move(content), executable});
    };

    add(".gitignore", gen_gitignore());
    add("AGENTS.md", gen_agents(seed, comps));
    add("README.md", gen_readme(seed, comps));
    add("Makefile", gen_makefile(seed.name));
    add("include/" + seed.name + "/" + seed.name + ".hpp", gen_umbrella(seed, comps));
    for (const auto& c : comps)
        add("include/" + seed.name + "/" + c + ".hpp", gen_component_header(seed.name, c));
    add("src/" + seed.name + ".cpp", gen_lib_src(seed.name));
    add("src/main.cpp", gen_main(seed.name));
    add("tests/test_" + seed.name + ".cpp", gen_test(seed, comps));
    add("plans/PLAN-REGISTER.md", gen_plan_register(seed));
    add("capabilities/manifest.json", gen_manifest(seed));
    add("scripts/check.sh", gen_check_script(), true);

    out.phases = {"validate-seed", "emit-contract", "emit-build", "emit-source",
                  "emit-tests",    "emit-register", "verify-generated-project"};
    out.checks = {"make", "make test", "AGENTS.md contains the mission",
                  "plan register has at least one plan", "capability manifest present"};
    if (seed.with_gui) {
        out.phases.push_back("gui:NODATA:offline-template-unavailable");
        out.checks.push_back("gui:NODATA:offline-template-unavailable");
    }
    out.sha256 = cyber::core::sha256_hex(canonical(out));
    return out;
}

BootstrapResult apply(const BootstrapPlan& p, const ApplyOptions& opts, std::string* err) {
    set_err(err, "");
    BootstrapResult r;
    auto fail = [&r, err](std::string msg) {
        r.ok = false;
        r.err = std::move(msg);
        set_err(err, r.err);
        return r;
    };

    if (p.files.empty()) return fail("EINVAL:plan-empty");

    std::set<std::string> seen;
    for (const auto& f : p.files) {
        std::string why;
        if (!safe_rel_path(f.rel_path, &why)) return fail(why);
        if (!seen.insert(fs::path(f.rel_path).lexically_normal().generic_string()).second)
            return fail("EINVAL:duplicate-path:" + f.rel_path);
    }

    const fs::path root = opts.root.empty() ? fs::path(".") : fs::path(opts.root);
    {
        std::error_code ec;
        if (fs::exists(root, ec) && !fs::is_directory(root, ec))
            return fail("ENOTDIR:target-not-dir:" + root.string());
    }
    bool nonempty = false;
    {
        std::error_code ec;
        if (fs::is_directory(root, ec)) {
            for (fs::directory_iterator it(root, ec), end; !ec && it != end; it.increment(ec)) {
                nonempty = true;
                break;
            }
        }
    }
    if (nonempty && !opts.force) return fail("EEXIST:target-not-empty:" + root.string());

    if (opts.dry_run) {
        for (const auto& f : p.files) {
            std::error_code ec;
            if (fs::exists(root / f.rel_path, ec))
                r.skipped.push_back(f.rel_path);
            else
                r.created.push_back(f.rel_path);
        }
        r.ok = true;
        return r;
    }

    std::string backup_root;
    if (opts.force && nonempty) {
        int n = 1;
        std::error_code ec;
        while (fs::exists(root / ".bootstrap-backup" / std::to_string(n), ec)) ++n;
        backup_root = (root / ".bootstrap-backup" / std::to_string(n)).string();
    }

    for (const auto& f : p.files) {
        const fs::path dst = root / f.rel_path;
        std::error_code ec;
        const bool existed = fs::exists(dst, ec);
        if (existed && !backup_root.empty()) {
            const fs::path bak = fs::path(backup_root) / f.rel_path;
            fs::create_directories(bak.parent_path(), ec);
            if (ec) return fail("EIO:backup-failed:" + f.rel_path + ":" + ec.message());
            ec.clear();
            if (!fs::copy_file(dst, bak, fs::copy_options::none, ec))
                return fail("EIO:backup-failed:" + f.rel_path + ":" + ec.message());
            std::error_code pec;
            fs::permissions(bak, fs::status(dst, pec).permissions(), pec);
        }
        std::string why;
        if (!atomic_write(dst, f.content, &why))
            return fail("EIO:write-failed:" + f.rel_path + ":" + why);
        if (f.executable) {
            std::error_code pec;
            fs::permissions(dst,
                            fs::perms::owner_exec | fs::perms::group_exec |
                                fs::perms::others_exec,
                            fs::perm_options::add, pec);
        }
        if (existed)
            r.skipped.push_back(f.rel_path);
        else
            r.created.push_back(f.rel_path);
    }
    r.ok = true;
    return r;
}

BootstrapResult apply(const BootstrapPlan& p, bool dry_run, std::string* err) {
    ApplyOptions opts;
    opts.dry_run = dry_run;
    return apply(p, opts, err);
}

/* ==========================================================================
 * Cold-start boot sequence (Plan 30 §4.6 subsystem 22 `bootstrap`), the W12
 * handoff resume and the boot-canary gate. The earlier half of this TU is the
 * project-scaffold bootstrap; this half is the daemon cold-start path.
 * ========================================================================== */

namespace {

bool starts_with(std::string_view s, std::string_view prefix) {
    return s.size() >= prefix.size() && s.substr(0, prefix.size()) == prefix;
}

bool read_text_file(const fs::path& path, std::string* out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    *out = std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    return true;
}

std::string host_platform_name() {
    return cyber::platform::to_string(cyber::platform::current_os());
}

bool is_hex64(const std::string& s) {
    if (s.size() != 64) return false;
    for (const char ch : s) {
        if (std::isxdigit(static_cast<unsigned char>(ch)) == 0) return false;
    }
    return true;
}

/* Raw unsigned extraction: json_lite stores numbers as double, which cannot
 * hold a ns timestamp exactly. String contents are skipped so a parked node id
 * cannot impersonate a field. */
bool json_raw_u64(std::string_view text, std::string_view key, uint64_t* out) {
    const std::string needle = "\"" + std::string(key) + "\":";
    bool in_string = false;
    bool escaped = false;
    for (std::size_t i = 0; i < text.size(); ++i) {
        const char ch = text[i];
        if (in_string) {
            if (escaped) {
                escaped = false;
            } else if (ch == '\\') {
                escaped = true;
            } else if (ch == '"') {
                in_string = false;
            }
            continue;
        }
        if (ch != '"') continue;
        if (text.substr(i, needle.size()) == needle) {
            std::size_t p = i + needle.size();
            while (p < text.size() && (text[p] == ' ' || text[p] == '\t')) ++p;
            if (p >= text.size() || std::isdigit(static_cast<unsigned char>(text[p])) == 0) return false;
            uint64_t v = 0;
            while (p < text.size() && std::isdigit(static_cast<unsigned char>(text[p])) != 0) {
                v = v * 10 + static_cast<uint64_t>(text[p] - '0');
                ++p;
            }
            *out = v;
            return true;
        }
        in_string = true;
    }
    return false;
}

BootStageRecord make_record(BootStage stage, BootStageStatus status, std::string code,
                            std::string detail) {
    BootStageRecord r;
    r.stage = stage;
    r.name = boot_stage_name(stage);
    r.status = status;
    r.code = std::move(code);
    r.detail = std::move(detail);
    return r;
}

BootStageRecord stage_ok(BootStage stage, std::string detail) {
    return make_record(stage, BootStageStatus::Ok, "OK", std::move(detail));
}

BootStageRecord stage_nodata(BootStage stage, std::string reason, std::string detail = {}) {
    return make_record(stage, BootStageStatus::NoData, "NODATA:" + std::move(reason),
                       std::move(detail));
}

BootStageRecord stage_red(BootStage stage, std::string reason, std::string detail = {}) {
    return make_record(stage, BootStageStatus::Refused, "RED:" + std::move(reason),
                       std::move(detail));
}

/* Same documented bands as cyber::resources::MemoryBand (Plan 30 §7.2.2):
 * NORMAL <= 65 %, WARM <= 80 %, HOT <= 92 %, EMERGENCY above. */
std::string memory_band_name(uint64_t rss, uint64_t ceiling) {
    if (ceiling == 0) return "NODATA:ceiling-unmeasured";
    const double ratio = static_cast<double>(rss) / static_cast<double>(ceiling);
    if (ratio > 0.92) return "EMERGENCY";
    if (ratio > 0.80) return "HOT";
    if (ratio > 0.65) return "WARM";
    return "NORMAL";
}

bool sqlite_quick_check(const fs::path& db, std::string* detail) {
    sqlite3* h = nullptr;
    if (sqlite3_open_v2(db.c_str(), &h, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK) {
        if (h != nullptr) sqlite3_close(h);
        *detail = "open-failed";
        return false;
    }
    bool ok = false;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(h, "PRAGMA quick_check;", -1, &st, nullptr) == SQLITE_OK &&
        sqlite3_step(st) == SQLITE_ROW) {
        const unsigned char* txt = sqlite3_column_text(st, 0);
        ok = txt != nullptr && std::string(reinterpret_cast<const char*>(txt)) == "ok";
    }
    if (st != nullptr) sqlite3_finalize(st);
    sqlite3_close(h);
    *detail = ok ? "quick-check=ok" : "quick-check=failed";
    return ok;
}

BootStageRecord default_stage(BootStage stage, const BootContext& ctx) {
    switch (stage) {
        case BootStage::HardwareAttestation: {
            if (!ctx.hardware_rung.empty()) {
                return stage_ok(stage, "rung=" + ctx.hardware_rung + ";source=supplied");
            }
            const cyber::hardware::HardwareCaps caps = cyber::hardware::detect_hardware();
            const std::string rung =
                std::string(cyber::hardware::isa_rung_name(cyber::hardware::best_rung(caps)));
            std::size_t nodata = 0;
            for (const char flag : caps.nodata_fields) {
                if (flag != 0) ++nodata;
            }
            return stage_ok(stage, "rung=" + rung +
                                       ";nodata_fields=" + std::to_string(nodata));
        }
        case BootStage::DegradationRung: {
            if (ctx.rss_bytes == 0 || ctx.emergency_ceiling_bytes == 0) {
                return stage_nodata(stage, "memory-unmeasured");
            }
            return stage_ok(stage, "band=" +
                                       memory_band_name(ctx.rss_bytes,
                                                        ctx.emergency_ceiling_bytes));
        }
        case BootStage::MagLoad: {
            if (ctx.mag_json.empty()) return stage_nodata(stage, "mag-not-configured");
            std::string text;
            if (!read_text_file(ctx.mag_json, &text)) return stage_red(stage, "mag-read-failed");
            std::string err;
            const cyber::arch::MacroArchGraph g =
                cyber::arch::MacroArchGraph::from_json(text, &err);
            if (!err.empty()) return stage_red(stage, "mag-invalid:" + err);
            return stage_ok(stage, "nodes=" + std::to_string(g.node_count()) +
                                       ";edges=" + std::to_string(g.edge_count()));
        }
        case BootStage::CockpitBridge: {
            if (ctx.cockpit_db.empty()) return stage_nodata(stage, "cockpit-db-not-configured");
            std::error_code ec;
            if (!fs::is_regular_file(ctx.cockpit_db, ec)) return stage_red(stage, "cockpit-db-absent");
            std::string detail;
            if (!sqlite_quick_check(ctx.cockpit_db, &detail)) {
                return stage_red(stage, "cockpit-db-unreadable", detail);
            }
            return stage_ok(stage, detail);
        }
        case BootStage::SpscRing: {
            /* Shared memory is the one Linux-only route in this sequence: the
             * platform seam (cyber/platform.hpp) has no non-Linux backend, so
             * the honest answer there is a typed NODATA, never a silent no-op. */
            if (ctx.platform != "linux") {
                return stage_nodata(stage, "unsupported-platform:" + ctx.platform);
            }
            if (ctx.ring_path.empty()) return stage_nodata(stage, "ring-not-configured");
            void* ptr = nullptr;
            uint64_t bytes = 0;
            const int rc = cyber_shm_attach(ctx.ring_path.c_str(), &ptr, &bytes);
            if (rc != 0 || ptr == nullptr) {
                return stage_red(stage, "ring-attach-failed:" + std::to_string(rc));
            }
            const bool sized = bytes >= sizeof(CyberSpscRing);
            (void)cyber_shm_detach(ptr, bytes);
            if (!sized) return stage_red(stage, "ring-too-small:" + std::to_string(bytes));
            return stage_ok(stage, "bytes=" + std::to_string(bytes));
        }
        case BootStage::SessionDagHandoffResume: {
            if (ctx.upgrade_dir.empty()) return stage_nodata(stage, "handoff-dir-not-configured");
            const ResumeReport rep =
                resume_handoff(ctx.upgrade_dir, ctx.completed_node_ids, ctx.resume_executor);
            const std::string detail =
                "handoff=" +
                (rep.handoff_sha256.empty() ? std::string("-") : rep.handoff_sha256.substr(0, 16)) +
                ";executed=" + std::to_string(rep.executed_node_ids.size()) +
                ";skipped_completed=" + std::to_string(rep.skipped_completed.size()) +
                ";skipped_already_executed=" +
                std::to_string(rep.skipped_already_executed.size()) +
                ";cycles_used=" + std::to_string(rep.cycles_used) +
                ";sla_deadline_ns=" + std::to_string(rep.sla_deadline_ns) +
                (rep.per_node_reason.empty() ? std::string()
                                             : ";per_node=" + rep.per_node_reason);
            if (starts_with(rep.reason, "NODATA:")) {
                return stage_nodata(stage, rep.reason.substr(7), detail);
            }
            if (starts_with(rep.reason, "RED:")) return stage_red(stage, rep.reason.substr(4), detail);
            return stage_ok(stage, detail);
        }
        case BootStage::Count:
            break;
    }
    return stage_red(stage, "unknown-stage");
}

} // namespace

const char* boot_stage_name(BootStage stage) noexcept {
    switch (stage) {
        case BootStage::HardwareAttestation: return "hardware-attestation";
        case BootStage::DegradationRung: return "degradation-rung";
        case BootStage::MagLoad: return "mag-load";
        case BootStage::CockpitBridge: return "cockpit-bridge";
        case BootStage::SpscRing: return "spsc-ring";
        case BootStage::SessionDagHandoffResume: return "sessiondag-handoff-resume";
        case BootStage::Count: break;
    }
    return "unknown";
}

const char* boot_stage_status_name(BootStageStatus status) noexcept {
    switch (status) {
        case BootStageStatus::Ok: return "OK";
        case BootStageStatus::NoData: return "NODATA";
        case BootStageStatus::Refused: return "RED";
        case BootStageStatus::Skipped: return "SKIPPED";
    }
    return "UNKNOWN";
}

BootContext default_boot_context() {
    BootContext ctx;
    ctx.platform = host_platform_name();
    return ctx;
}

BootEnv default_boot_env() {
    BootEnv env;
    env.ctx = default_boot_context();
    return env;
}

std::string boot_trace_text(const BootSequenceResult& result) {
    std::string out;
    for (const BootStageRecord& rec : result.trace) {
        out += rec.name;
        out.push_back('|');
        out += boot_stage_status_name(rec.status);
        out.push_back('|');
        out += rec.code;
        out.push_back('|');
        out += rec.detail;
        out.push_back('\n');
    }
    return out;
}

BootSequenceResult run_boot_sequence(const BootEnv& env) {
    BootSequenceResult result;
    std::string refused_stage;
    for (uint32_t i = 0; i < static_cast<uint32_t>(BootStage::Count); ++i) {
        const BootStage stage = static_cast<BootStage>(i);
        if (!refused_stage.empty()) {
            result.trace.push_back(make_record(
                stage, BootStageStatus::Skipped, "SKIPPED:upstream-refused:" + refused_stage,
                "not attempted"));
            continue;
        }
        BootStageFn fn;
        if (i < env.overrides.size() && env.overrides[i]) fn = env.overrides[i];
        BootStageRecord rec = fn ? fn(stage, env.ctx) : default_stage(stage, env.ctx);
        rec.stage = stage;
        if (rec.name.empty()) rec.name = boot_stage_name(stage);
        /* The code is authoritative: a handler that only filled `code` is
         * classified from it, never defaulted to a pass. */
        if (starts_with(rec.code, "NODATA:")) {
            rec.status = BootStageStatus::NoData;
        } else if (starts_with(rec.code, "RED:")) {
            rec.status = BootStageStatus::Refused;
        } else if (rec.status != BootStageStatus::Refused) {
            rec.status = BootStageStatus::Ok;
        }
        if (rec.status == BootStageStatus::Refused) {
            if (!starts_with(rec.code, "RED:")) rec.code = "RED:" + rec.code;
            std::string reason = rec.code.substr(4);
            if (starts_with(reason, rec.name + ":")) reason = reason.substr(rec.name.size() + 1);
            refused_stage = rec.name;
            result.refusal = "RED:" + rec.name + ":" + reason;
        } else if (rec.status == BootStageStatus::NoData) {
            result.degraded = true;
        }
        result.trace.push_back(std::move(rec));
    }
    result.ok = result.refusal.empty();
    result.trace_sha256 = cyber::core::sha256_hex(boot_trace_text(result));
    return result;
}

namespace {

std::string json_string_array(const std::vector<std::string>& ids) {
    std::string out = "[";
    for (std::size_t i = 0; i < ids.size(); ++i) {
        if (i != 0) out.push_back(',');
        out += "\"" + cyber::detail::json_escape(ids[i]) + "\"";
    }
    out += "]";
    return out;
}

bool write_progress(const fs::path& file, const std::string& handoff_sha,
                    const std::vector<std::string>& executed) {
    const std::string text =
        "{\"schema\":\"cyber.boot.resume_progress.v1\",\"handoff_sha256\":\"" + handoff_sha +
        "\",\"executed\":" + json_string_array(executed) + "}";
    std::string err;
    return cyber::detail::atomic_write_file(file.string(), text, &err);
}

std::vector<std::string> read_progress(const fs::path& file, const std::string& handoff_sha) {
    std::string text;
    if (!read_text_file(file, &text)) return {};
    const cyber::json::ParseResult parsed = cyber::json::parse(text);
    if (!parsed.ok) return {};
    std::string sha;
    if (!cyber::json::read_string(parsed.value, "handoff_sha256", &sha) || sha != handoff_sha) {
        return {};
    }
    std::vector<std::string> ids;
    (void)cyber::json::read_strings(parsed.value, "executed", &ids);
    return ids;
}

/* Durable per-node consumption marker. Once a hash-bound `nodes` array has
 * been adopted, its handoff SHA is recorded with a monotonic resume epoch so a
 * second boot can never adopt the same nodes again. An unreadable/corrupt
 * marker is a typed refusal, never "assume absent" (that would re-adopt). */
struct ConsumedMarker {
    bool        exists = false;
    bool        valid = false;
    std::string handoff_sha256;
    uint64_t    epoch = 0;
};

ConsumedMarker read_consumed_marker(const fs::path& file) {
    ConsumedMarker m;
    std::string text;
    if (!read_text_file(file, &text)) return m;
    m.exists = true;
    const cyber::json::ParseResult parsed = cyber::json::parse(text);
    if (!parsed.ok) return m;
    std::string sha;
    if (!cyber::json::read_string(parsed.value, "handoff_sha256", &sha) || !is_hex64(sha)) {
        return m;
    }
    uint64_t epoch = 0;
    if (!cyber::detail::json_raw_u64(text, "epoch", &epoch)) return m;
    m.valid = true;
    m.handoff_sha256 = std::move(sha);
    m.epoch = epoch;
    return m;
}

bool write_consumed_marker(const fs::path& file, const std::string& handoff_sha, uint64_t epoch,
                           std::string* err) {
    const std::string body =
        "{\"schema\":\"cyber.boot.resume_consumed.v1\",\"handoff_sha256\":\"" + handoff_sha +
        "\",\"epoch\":" + std::to_string(epoch) +
        ",\"consumed_at_ns\":" + std::to_string(cyber::core::now_ns()) + "}";
    return cyber::detail::atomic_write_file(file.string(), body, err);
}

bool write_resume_receipt(const fs::path& upgrade_dir, const HandoffState& st,
                          const std::vector<std::string>& executed, std::string* err) {
    const std::string text =
        "{\"schema\":\"cyber.upgrade.resume.v1\",\"applied\":true,\"reason\":\"canary-pass\""
        ",\"handoff_sha256\":\"" + st.handoff_sha256 + "\"" +
        ",\"parked_node_ids\":" + json_string_array(st.parked_node_ids) +
        ",\"executed_node_ids\":" + json_string_array(executed) +
        ",\"sla_deadline_ns\":" + std::to_string(st.sla_deadline_ns) +
        ",\"cycles_used\":" + std::to_string(st.cycles_used) + "}";
    return cyber::detail::atomic_write_file((upgrade_dir / "resume_receipt.json").string(), text,
                                            err);
}

struct RestoreOutcome {
    bool        ok = false;
    std::size_t restored = 0;
    std::string reason;
};

RestoreOutcome restore_lkg_tree(const std::string& lkg_dir, const std::string& root) {
    RestoreOutcome r;
    std::error_code ec;
    const fs::path lkg(lkg_dir);
    if (lkg_dir.empty() || !fs::is_directory(lkg, ec)) {
        r.reason = "NODATA:lkg-absent";
        return r;
    }
    const fs::path target(root.empty() ? fs::path(".") : fs::path(root));
    for (fs::recursive_directory_iterator it(lkg, fs::directory_options::skip_permission_denied,
                                            ec),
         end;
         !ec && it != end; it.increment(ec)) {
        if (!it->is_regular_file(ec)) continue;
        const fs::path rel = it->path().lexically_relative(lkg);
        if (rel.empty() || rel.generic_string().rfind("..", 0) == 0) {
            r.reason = "EINVAL:lkg-path-escape";
            return r;
        }
        std::string bytes;
        if (!read_text_file(it->path(), &bytes)) {
            r.reason = "EIO:lkg-read:" + rel.generic_string();
            return r;
        }
        std::string err;
        if (!cyber::detail::atomic_write_file((target / rel).string(), bytes, &err)) {
            r.reason = "EIO:lkg-restore:" + rel.generic_string() + ":" + err;
            return r;
        }
        std::string restored;
        if (!read_text_file(target / rel, &restored) ||
            cyber::core::sha256_hex(restored) != cyber::core::sha256_hex(bytes)) {
            r.reason = "RED:lkg-restore-mismatch:" + rel.generic_string();
            return r;
        }
        ++r.restored;
    }
    if (ec) {
        r.reason = "EIO:lkg-walk:" + ec.message();
        return r;
    }
    if (r.restored == 0) {
        r.reason = "NODATA:lkg-empty";
        return r;
    }
    r.ok = true;
    r.reason = "lkg-restored";
    return r;
}

bool clear_pending_canary(const fs::path& state_file, const std::string& text) {
    std::string patched;
    if (!cyber::detail::json_patch_bool(text, "pending_canary", false, &patched)) return false;
    std::string err;
    return cyber::detail::atomic_write_file(state_file.string(), patched, &err);
}

std::string write_canary_receipt(const fs::path& upgrade_dir, std::string_view kind,
                                const std::string& candidate_sha, const std::string& lkg_dir,
                                bool restore_ok, std::size_t restored,
                                std::string_view reason) {
    std::ostringstream body;
    body << "{\"schema\":\"cyber.upgrade.receipt.v3\""
         << ",\"kind\":\"" << kind << "\""
         << ",\"candidate_sha256\":\"" << cyber::detail::json_escape(candidate_sha) << "\""
         << ",\"lkg_backup_dir\":\"" << cyber::detail::json_escape(lkg_dir) << "\""
         << ",\"restore_ok\":" << (restore_ok ? "true" : "false")
         << ",\"restored_files\":" << restored
         << ",\"reason\":\"" << cyber::detail::json_escape(reason) << "\""
         << ",\"ts_ns\":" << cyber::core::now_ns() << "}";
    const std::string b = body.str();
    const std::string sha = cyber::core::sha256_hex(b);
    const std::string text = b.substr(0, b.size() - 1) + ",\"sha256\":\"" + sha + "\"}";
    const fs::path path =
        upgrade_dir / "receipts" / (std::string(kind) + "-" + sha.substr(0, 16) + ".json");
    std::string err;
    if (!cyber::detail::atomic_write_file(path.string(), text, &err)) return {};
    return path.string();
}

} // namespace

HandoffRead read_handoff_json(const std::filesystem::path& upgrade_dir) {
    HandoffRead r;
    std::string text;
    if (!read_text_file(upgrade_dir / "handoff.json", &text)) {
        r.reason = "NODATA:no-handoff";
        return r;
    }
    constexpr const char* kKey = "\"handoff_sha256\":\"";
    const std::size_t pos = text.find(kKey);
    if (pos == std::string::npos) {
        r.reason = "NODATA:handoff-corrupt:hash-absent";
        return r;
    }
    const std::size_t begin = pos + std::char_traits<char>::length(kKey);
    if (text.size() < begin + 65 || text[begin + 64] != '"') {
        r.reason = "NODATA:handoff-corrupt:hash-malformed";
        return r;
    }
    const std::string sha = text.substr(begin, 64);
    if (!is_hex64(sha)) {
        r.reason = "NODATA:handoff-corrupt:hash-malformed";
        return r;
    }
    const std::size_t comma = text.find(',', begin + 65);
    if (comma == std::string::npos) {
        r.reason = "NODATA:handoff-corrupt:body-absent";
        return r;
    }
    if (cyber::core::sha256_hex("{" + text.substr(comma + 1)) != sha) {
        r.reason = "NODATA:handoff-corrupt:hash-mismatch";
        return r;
    }
    const cyber::json::ParseResult parsed = cyber::json::parse(text);
    if (!parsed.ok) {
        r.reason = "NODATA:handoff-corrupt:json:" +
                   std::string(cyber::json::parse_error_name(parsed.error));
        return r;
    }
    HandoffState st;
    st.handoff_sha256 = sha;
    if (!cyber::json::read_strings(parsed.value, "parked_node_ids", &st.parked_node_ids)) {
        r.reason = "NODATA:handoff-corrupt:parked-node-ids-absent";
        return r;
    }
    if (!json_raw_u64(text, "cycles_used", &st.cycles_used)) {
        r.reason = "NODATA:handoff-corrupt:cycles-used-absent";
        return r;
    }
    if (!json_raw_u64(text, "sla_deadline_ns", &st.sla_deadline_ns)) {
        r.reason = "NODATA:handoff-corrupt:sla-deadline-absent";
        return r;
    }
    r.ok = true;
    r.state = std::move(st);
    r.reason = "OK:handoff";
    return r;
}

bool write_handoff_json(const std::filesystem::path& upgrade_dir, const HandoffState& state,
                        std::string* err) {
    const std::string body =
        "{\"schema\":\"cyber.upgrade.handoff.v1\",\"parked_node_ids\":" +
        json_string_array(state.parked_node_ids) +
        ",\"sla_deadline_ns\":" + std::to_string(state.sla_deadline_ns) +
        ",\"cycles_used\":" + std::to_string(state.cycles_used) + "}";
    const std::string sha = cyber::core::sha256_hex(body);
    const std::string text = "{\"handoff_sha256\":\"" + sha + "\"," + body.substr(1);
    return cyber::detail::atomic_write_file((upgrade_dir / "handoff.json").string(), text, err);
}

ResumeReport resume_handoff(const std::filesystem::path& upgrade_dir,
                            const std::vector<std::string>& completed_node_ids,
                            const std::function<bool(const std::string&)>& execute,
                            const ResumeOptions& options) {
    ResumeReport rep;
    const HandoffRead hr = read_handoff_json(upgrade_dir);
    rep.handoff_sha256 = hr.state.handoff_sha256;
    rep.cycles_used = hr.state.cycles_used;
    rep.sla_deadline_ns = hr.state.sla_deadline_ns;
    if (!hr.ok) {
        /* Corrupt/torn/absent: a fresh start with a logged reason. Nothing was
         * executed and nothing was written. */
        rep.reason = hr.reason;
        return rep;
    }
    HandoffState st = hr.state;

    /* Exactly-once for the per-node array: a consumed marker for this handoff
     * SHA refuses a second adoption before anything is read or written. A
     * marker that exists but cannot be trusted is a typed refusal too - never
     * "assume absent", which would adopt the same nodes twice. */
    const fs::path consumed_file = upgrade_dir / "resume_consumed.json";
    const ConsumedMarker consumed = read_consumed_marker(consumed_file);
    if (consumed.exists && !consumed.valid) {
        rep.reason = "NODATA:handoff-consumed-marker-corrupt";
        return rep;
    }
    if (consumed.valid && consumed.handoff_sha256 == st.handoff_sha256) {
        rep.already_applied = true;
        rep.reason = "NODATA:handoff-already-consumed";
        return rep;
    }

    /* Exactly-once: a receipt for this handoff means it was already applied
     * (or tombstoned by a rollback) and is never applied twice. */
    std::string prev;
    if (read_text_file(upgrade_dir / "resume_receipt.json", &prev)) {
        const cyber::json::ParseResult parsed = cyber::json::parse(prev);
        std::string psha;
        bool papplied = false;
        if (parsed.ok) {
            (void)cyber::json::read_string(parsed.value, "handoff_sha256", &psha);
            (void)cyber::json::read_bool(parsed.value, "applied", &papplied);
        }
        if (psha == st.handoff_sha256) {
            rep.already_applied = papplied;
            /* A receipt written before a crash may have preceded the consumed
             * marker. Reconcile the marker instead of leaving the handoff
             * forever half-recorded; this never re-adopts a node. Only the
             * per-node handoff has a consumed marker. */
            if (papplied && !consumed.exists) {
                std::string handoff_text;
                const bool per_node =
                    read_text_file(upgrade_dir / "handoff.json", &handoff_text) &&
                    handoff_text.find("\"nodes\":") != std::string::npos;
                if (per_node) {
                    std::string merr;
                    if (!write_consumed_marker(consumed_file, st.handoff_sha256,
                                              consumed.epoch + 1, &merr)) {
                        rep.reason = "EIO:resume-consumed-marker-write:" + merr;
                        return rep;
                    }
                }
            }
            rep.reason = papplied ? "NODATA:already-resumed" : "NODATA:handoff-rejected";
            return rep;
        }
    }

    if (!execute) {
        rep.reason = "NODATA:resume-executor-not-configured";
        return rep;
    }

    const fs::path progress_file = upgrade_dir / "resume_progress.json";
    std::vector<std::string> executed = read_progress(progress_file, st.handoff_sha256);
    std::set<std::string> executed_set(executed.begin(), executed.end());
    const std::set<std::string> completed(completed_node_ids.begin(), completed_node_ids.end());

    /* Per-node adoption is authoritative when the handoff carries the
     * hash-bound `nodes` array. resume_handoff_nodes() validates every entry
     * before adopting any, so an invalid handoff adopts nothing. Only a
     * legacy handoff (no array) falls through to the project-wide loop below,
     * and it says so instead of pretending the per-node state existed. */
    bool per_node_adopted = false;
    {
        cyber::dev::ResumePolicy policy;
        policy.adopt_is_idempotent = options.adopt_idempotent;
        /* The completion receipt is durable before this mirror runs, so a
         * crash here is repaired from the receipt on the next boot. */
        policy.on_committed = [&](const cyber::dev::ParkedNode& n) {
            if (!completed.contains(n.node_id) &&
                executed_set.insert(n.node_id).second) {
                executed.push_back(n.node_id);
            }
            return write_progress(progress_file, st.handoff_sha256, executed);
        };
        const cyber::dev::ResumeNodesResult nr = cyber::dev::resume_handoff_nodes(
            upgrade_dir.string(),
            [&](const cyber::dev::ParkedNode& n) {
                if (completed.contains(n.node_id)) {
                    rep.skipped_completed.push_back(n.node_id);
                    return true;
                }
                if (executed_set.contains(n.node_id)) {
                    rep.skipped_already_executed.push_back(n.node_id);
                    return true;
                }
                if (!execute(n.node_id)) return false;
                executed.push_back(n.node_id);
                executed_set.insert(n.node_id);
                rep.executed_node_ids.push_back(n.node_id);
                return true;
            },
            policy);
        if (nr.ok) {
            per_node_adopted = true;
            rep.per_node_reason = "OK:per-node-resumed";
        } else if (nr.reason == "NODATA:handoff-nodes-absent") {
            rep.per_node_reason = "NODATA:per-node-state-absent";
        } else {
            /* Typed refusal from the per-node reader (or an uncertain node):
             * never fall back to the project-wide fields, never skip silently. */
            rep.uncertain_node_ids = nr.uncertain_node_ids;
            rep.reason = nr.reason;
            return rep;
        }
        for (const std::string& id : nr.already_adopted) {
            if (completed.contains(id) || executed_set.contains(id)) continue;
            rep.skipped_already_executed.push_back(id);
        }
    }

    if (!per_node_adopted) {
        for (const std::string& id : st.parked_node_ids) {
            if (completed.contains(id)) {
                rep.skipped_completed.push_back(id);
                continue;
            }
            if (executed_set.contains(id)) {
                rep.skipped_already_executed.push_back(id);
                continue;
            }
            if (!execute(id)) {
                rep.reason = "RED:resume-node-failed:" + id;
                return rep;
            }
            executed.push_back(id);
            executed_set.insert(id);
            rep.executed_node_ids.push_back(id);
            /* Persist before moving on: a crash after this point resumes without
             * re-running the node. */
            if (!write_progress(progress_file, st.handoff_sha256, executed)) {
                rep.reason = "EIO:resume-progress-write";
                return rep;
            }
        }
    }

    std::string err;
    if (!write_resume_receipt(upgrade_dir, st, executed, &err)) {
        rep.reason = "EIO:resume-receipt-write:" + err;
        return rep;
    }
    if (per_node_adopted) {
        /* Record the consumed epoch only after the whole adoption succeeded;
         * a partial/failed resume leaves no marker so its progress file can
         * still finish the job without re-running a node. */
        if (!write_consumed_marker(consumed_file, st.handoff_sha256, consumed.epoch + 1, &err)) {
            rep.reason = "EIO:resume-consumed-marker-write:" + err;
            return rep;
        }
    }
    rep.ok = true;
    rep.reason = per_node_adopted ? "OK:resumed"
                                  : "OK:resumed|NODATA:per-node-state-absent";
    return rep;
}

BootCanaryOutcome run_boot_canary_gate(const std::filesystem::path& upgrade_dir,
                                       const std::function<bool()>& canary) {
    BootCanaryOutcome out;
    const fs::path state_file = upgrade_dir / "state.json";
    std::string text;
    if (!read_text_file(state_file, &text)) {
        out.passed = true;
        out.reason = "NODATA:no-upgrade-state";
        return out;
    }
    const cyber::json::ParseResult parsed = cyber::json::parse(text);
    if (!parsed.ok) {
        out.reason = "RED:state-json-invalid:" +
                     std::string(cyber::json::parse_error_name(parsed.error));
        out.exit_code = 1;
        return out;
    }
    bool pending = false;
    (void)cyber::json::read_bool(parsed.value, "pending_canary", &pending);
    if (!pending) {
        out.passed = true;
        out.reason = "NODATA:no-pending-canary";
        return out;
    }
    if (!canary) {
        out.reason = "NODATA:canary-predicate-not-configured";
        out.exit_code = 1;
        return out;
    }
    std::string candidate_sha;
    std::string lkg_dir;
    std::string restore_root;
    (void)cyber::json::read_string(parsed.value, "candidate_sha256", &candidate_sha);
    (void)cyber::json::read_string(parsed.value, "lkg_backup_dir", &lkg_dir);
    (void)cyber::json::read_string(parsed.value, "restore_root", &restore_root);

    if (canary()) {
        out.pending_cleared = clear_pending_canary(state_file, text);
        out.receipt_path = write_canary_receipt(upgrade_dir, "UPGRADE_COMMITTED", candidate_sha,
                                               lkg_dir, true, 0, "boot-canary-pass");
        out.passed = true;
        out.exit_code = 0;
        out.reason = out.pending_cleared ? "OK:canary-pass"
                                        : "OK:canary-pass|EIO:pending-clear-failed";
        return out;
    }

    const RestoreOutcome restore = restore_lkg_tree(lkg_dir, restore_root);
    out.lkg_restored = restore.ok;
    /* Leave the pending flag set when the LKG could not be verified: the next
     * boot retries the canary instead of committing to a broken candidate. */
    if (restore.ok) out.pending_cleared = clear_pending_canary(state_file, text);
    out.receipt_path = write_canary_receipt(upgrade_dir, "UPGRADE_ROLLED_BACK", candidate_sha,
                                           lkg_dir, restore.ok, restore.restored,
                                           "boot-canary-failed|" + restore.reason);
    out.passed = false;
    out.exit_code = restore.ok ? cyber::upgrade::HARNESS_RESTART_RC : 1;
    out.reason = "RED:boot-canary-failed|" + restore.reason;
    return out;
}

} // namespace cyber::boot

/* ==========================================================================
 * Plan 30 §7.7 / §8.6 L5.2: 60-second boot canary with automatic,
 * byte-identical LKG rollback. The declaration belongs in
 * include/cyber/upgrade.hpp, which is outside this lane's ownership; the
 * symbol and its ABI live here so the parent can wire it.
 * ========================================================================== */
namespace cyber::upgrade {

/* U09 handoff resume, applied exactly once after a passing boot canary.
 * Lane-local ABI: include/cyber/upgrade.hpp is outside this lane, so the
 * struct is defined here and the daemon consumes it through this TU. */
struct HandoffResumeReport {
    bool                     applied{false};
    bool                     already_applied{false};
    std::string              reason;
    std::string              handoff_sha256;
    std::string              active_project_id;
    std::string              active_dag_id;
    std::vector<std::string> parked_node_ids;
    uint64_t                 sla_deadline_ns{0};
    uint64_t                 cycles_used{0};
};

namespace {

constexpr uint64_t kBootCanaryBudgetMs = 60000;

struct CanaryState {
    std::string              state_text;
    bool                     pending_canary = false;
    std::string              candidate_sha256;
    std::string              lkg_backup_dir;
    std::string              restore_root{"."};
    std::string              ring_path;
    std::string              control_db;
    std::vector<std::string> canary_argv;
    std::vector<std::string> self_check_argv;
    std::vector<std::string> mcp_argv;
    std::string              mcp_stdin;
    uint64_t                 canary_timeout_ms = 30000;
    uint64_t                 rss_ceiling_mib = 4096;
};

bool read_text_file(const std::string& path, std::string* out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    *out = std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    return true;
}

bool run_bounded_probe(const std::vector<std::string>& argv, const std::string& cwd,
                       const std::string& stdin_data, uint64_t remaining_ms, std::string* why) {
    bool killed = false;
    uint64_t ms = 0;
    std::string out;
    std::string err;
    const int rc = cyber::detail::run_process_group_bounded(
        argv, cwd, remaining_ms, &killed, &ms, &out, &err, stdin_data);
    if (killed) {
        *why = "timeout";
        return false;
    }
    if (rc != 0) {
        *why = "exit:" + std::to_string(rc);
        return false;
    }
    return true;
}

bool probe_ring(const std::string& ring_path) {
    if (ring_path.empty()) return false;
    void* ptr = nullptr;
    uint64_t bytes = 0;
    if (cyber_shm_attach(ring_path.c_str(), &ptr, &bytes) != 0 || ptr == nullptr) return false;
    const bool ok = bytes >= sizeof(CyberSpscRing);
    (void)cyber_shm_detach(ptr, bytes);
    return ok;
}

bool probe_db_schema(const std::string& db) {
    if (db.empty()) return false;
    sqlite3* h = nullptr;
    if (sqlite3_open_v2(db.c_str(), &h, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK) {
        if (h != nullptr) sqlite3_close(h);
        return false;
    }
    bool ok = false;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(h, "PRAGMA quick_check;", -1, &st, nullptr) == SQLITE_OK &&
        sqlite3_step(st) == SQLITE_ROW) {
        const unsigned char* txt = sqlite3_column_text(st, 0);
        ok = txt != nullptr && std::string(reinterpret_cast<const char*>(txt)) == "ok";
    }
    if (st != nullptr) sqlite3_finalize(st);
    sqlite3_close(h);
    return ok;
}

struct RestoreResult {
    bool        ok = false;
    std::size_t restored = 0;
    std::string reason;
};

RestoreResult restore_lkg_tree(const std::string& lkg_dir, const std::string& root) {
    RestoreResult r;
    std::error_code ec;
    const fs::path lkg(lkg_dir);
    if (lkg_dir.empty() || !fs::is_directory(lkg, ec)) {
        r.reason = "NODATA:lkg-absent";
        return r;
    }
    const fs::path target(root.empty() ? fs::path(".") : fs::path(root));
    for (fs::recursive_directory_iterator it(lkg, fs::directory_options::skip_permission_denied, ec),
         end;
         !ec && it != end; it.increment(ec)) {
        if (!it->is_regular_file(ec)) continue;
        const fs::path rel = it->path().lexically_relative(lkg);
        if (rel.empty() || rel.generic_string().rfind("..", 0) == 0) {
            r.reason = "EINVAL:lkg-path-escape";
            return r;
        }
        std::string bytes;
        if (!read_text_file(it->path().string(), &bytes)) {
            r.reason = "EIO:lkg-read:" + rel.generic_string();
            return r;
        }
        std::string err;
        if (!cyber::detail::atomic_write_file((target / rel).string(), bytes, &err)) {
            r.reason = "EIO:lkg-restore:" + rel.generic_string() + ":" + err;
            return r;
        }
        std::error_code pec;
        const fs::perms perms = fs::status(it->path(), pec).permissions();
        if (!pec) fs::permissions(target / rel, perms, fs::perm_options::replace, pec);
        std::string restored;
        if (!read_text_file((target / rel).string(), &restored) ||
            cyber::core::sha256_hex(restored) != cyber::core::sha256_hex(bytes)) {
            r.reason = "RED:lkg-restore-mismatch:" + rel.generic_string();
            return r;
        }
        ++r.restored;
    }
    if (ec) {
        r.reason = "EIO:lkg-walk:" + ec.message();
        return r;
    }
    if (r.restored == 0) {
        r.reason = "NODATA:lkg-empty";
        return r;
    }
    r.ok = true;
    r.reason = "lkg-restored";
    return r;
}

void blacklist_candidate(const fs::path& file, const std::string& sha) {
    if (sha.empty()) return;
    std::string text;
    (void)read_text_file(file.string(), &text);
    std::istringstream in(text);
    std::string line;
    while (std::getline(in, line)) {
        if (line == sha) return;
    }
    std::string out = text;
    if (!out.empty() && out.back() != '\n') out += '\n';
    out += sha + "\n";
    std::string err;
    (void)cyber::detail::atomic_write_file(file.string(), out, &err);
}

bool clear_pending_canary(const fs::path& state_file, const std::string& text) {
    std::string patched;
    if (!cyber::detail::json_patch_bool(text, "pending_canary", false, &patched)) return false;
    std::string err;
    return cyber::detail::atomic_write_file(state_file.string(), patched, &err);
}

/* ---- U09 handoff resume ------------------------------------------------- */

bool is_hex64(const std::string& s) {
    if (s.size() != 64) return false;
    for (const char ch : s) {
        if (std::isxdigit(static_cast<unsigned char>(ch)) == 0) return false;
    }
    return true;
}

struct HandoffView {
    std::string              handoff_sha256;
    std::string              active_project_id;
    std::string              active_dag_id;
    std::vector<std::string> parked_node_ids;
    uint64_t                 sla_deadline_ns = 0;
    uint64_t                 cycles_used      = 0;
    bool                     pending_canary  = false;
};

/* The handoff is `{"handoff_sha256":"<64hex>",<body>}` and the hash binds the
 * whole body. A handoff whose hash does not verify is never applied. */
bool parse_handoff_view(const std::string& text, HandoffView* out, std::string* why) {
    constexpr const char* kKey = "\"handoff_sha256\":\"";
    const std::size_t pos = text.find(kKey);
    if (pos == std::string::npos) {
        *why = "NODATA:handoff-hash-absent";
        return false;
    }
    const std::size_t begin = pos + std::char_traits<char>::length(kKey);
    if (text.size() < begin + 64) {
        *why = "NODATA:handoff-hash-truncated";
        return false;
    }
    const std::string sha = text.substr(begin, 64);
    if (!is_hex64(sha) || text[begin + 64] != '"') {
        *why = "RED:handoff-hash-malformed";
        return false;
    }
    const std::size_t comma = text.find(',', begin + 64);
    if (comma == std::string::npos) {
        *why = "NODATA:handoff-body-absent";
        return false;
    }
    if (cyber::core::sha256_hex("{" + text.substr(comma + 1)) != sha) {
        *why = "RED:handoff-hash-mismatch";
        return false;
    }
    const cyber::json::ParseResult parsed = cyber::json::parse(text);
    if (!parsed.ok) {
        *why = "RED:handoff-json-invalid:" +
               std::string(cyber::json::parse_error_name(parsed.error));
        return false;
    }
    const cyber::json::Value& root = parsed.value;
    out->handoff_sha256 = sha;
    (void)cyber::json::read_string(root, "active_project_id", &out->active_project_id);
    (void)cyber::json::read_string(root, "active_dag_id", &out->active_dag_id);
    (void)cyber::json::read_strings(root, "parked_node_ids", &out->parked_node_ids);
    (void)cyber::json::read_bool(root, "pending_canary", &out->pending_canary);
    (void)cyber::detail::json_raw_u64(text, "sla_deadline_ns", &out->sla_deadline_ns);
    (void)cyber::detail::json_raw_u64(text, "cycles_used", &out->cycles_used);
    return true;
}

/* One durable record per handoff. `applied:true` is the exactly-once marker;
 * `applied:false` tombstones a checkpoint whose candidate rolled back. */
bool write_resume_receipt(const fs::path& upgrade_dir, const HandoffView& hv, bool applied,
                          const std::string& reason) {
    std::ostringstream o;
    o << "{\"schema\":\"cyber.upgrade.resume.v1\""
      << ",\"applied\":" << (applied ? "true" : "false")
      << ",\"reason\":\"" << cyber::detail::json_escape(reason) << "\""
      << ",\"handoff_sha256\":\"" << hv.handoff_sha256 << "\""
      << ",\"active_project_id\":\"" << cyber::detail::json_escape(hv.active_project_id) << "\""
      << ",\"active_dag_id\":\"" << cyber::detail::json_escape(hv.active_dag_id) << "\""
      << ",\"parked_node_ids\":[";
    for (std::size_t i = 0; i < hv.parked_node_ids.size(); ++i) {
        if (i != 0) o << ",";
        o << "\"" << cyber::detail::json_escape(hv.parked_node_ids[i]) << "\"";
    }
    o << "]"
      << ",\"sla_deadline_ns\":" << hv.sla_deadline_ns
      << ",\"cycles_used\":" << hv.cycles_used
      << ",\"ts_ns\":" << cyber::core::now_ns() << "}";
    std::string err;
    return cyber::detail::atomic_write_file((upgrade_dir / "resume_receipt.json").string(),
                                            o.str(), &err);
}

/* Best effort after a rollback: never let a future boot resume a checkpoint
 * that belongs to the rejected candidate. An applied record is never
 * rewritten. */
void tombstone_handoff(const fs::path& upgrade_dir, const std::string& why) {
    std::string text;
    if (!read_text_file((upgrade_dir / "handoff.json").string(), &text)) return;
    HandoffView hv;
    std::string perr;
    if (!parse_handoff_view(text, &hv, &perr)) return;
    std::string prev;
    if (read_text_file((upgrade_dir / "resume_receipt.json").string(), &prev)) {
        const cyber::json::ParseResult parsed = cyber::json::parse(prev);
        std::string psha;
        bool papplied = false;
        if (parsed.ok) {
            (void)cyber::json::read_string(parsed.value, "handoff_sha256", &psha);
            (void)cyber::json::read_bool(parsed.value, "applied", &papplied);
        }
        if (psha == hv.handoff_sha256 && papplied) return;
    }
    (void)write_resume_receipt(upgrade_dir, hv, false, why);
}


std::string emit_receipt(const fs::path& upgrade_dir, std::string_view kind,
                         const CanaryState& st, std::string_view extra_fields,
                         std::string_view reason) {
    std::ostringstream body;
    body << "{\"schema\":\"cyber.upgrade.receipt.v3\""
         << ",\"kind\":\"" << kind << "\""
         << ",\"candidate_sha256\":\"" << cyber::detail::json_escape(st.candidate_sha256) << "\""
         << ",\"lkg_backup_dir\":\"" << cyber::detail::json_escape(st.lkg_backup_dir) << "\""
         << extra_fields
         << ",\"reason\":\"" << cyber::detail::json_escape(reason) << "\""
         << ",\"ts_ns\":" << cyber::core::now_ns() << "}";
    const std::string b = body.str();
    const std::string sha = cyber::core::sha256_hex(b);
    const std::string text = b.substr(0, b.size() - 1) + ",\"sha256\":\"" + sha + "\"}";
    const fs::path path = upgrade_dir / "receipts" /
                          (std::string(kind) + "-" + sha.substr(0, 16) + ".json");
    std::string err;
    if (!cyber::detail::atomic_write_file(path.string(), text, &err)) return {};
    return path.string();
}

} // namespace

HandoffResumeReport resume_from_handoff(const std::filesystem::path& upgrade_dir) {
    HandoffResumeReport rep;
    std::string text;
    if (!read_text_file((upgrade_dir / "handoff.json").string(), &text)) {
        rep.reason = "NODATA:no-handoff";
        return rep;
    }
    HandoffView hv;
    std::string why;
    if (!parse_handoff_view(text, &hv, &why)) {
        rep.reason = why;
        return rep;
    }
    rep.handoff_sha256    = hv.handoff_sha256;
    rep.active_project_id = hv.active_project_id;
    rep.active_dag_id     = hv.active_dag_id;
    rep.parked_node_ids   = hv.parked_node_ids;
    rep.sla_deadline_ns   = hv.sla_deadline_ns;
    rep.cycles_used       = hv.cycles_used;

    /* Exactly-once: the receipt records the handoff sha that was applied. A
     * second boot with the same handoff is a typed no-op, never a re-apply. */
    std::string prev;
    if (read_text_file((upgrade_dir / "resume_receipt.json").string(), &prev)) {
        const cyber::json::ParseResult parsed = cyber::json::parse(prev);
        std::string psha;
        bool papplied = false;
        if (parsed.ok) {
            (void)cyber::json::read_string(parsed.value, "handoff_sha256", &psha);
            (void)cyber::json::read_bool(parsed.value, "applied", &papplied);
        }
        if (psha == hv.handoff_sha256) {
            rep.already_applied = papplied;
            rep.reason          = papplied ? "NODATA:already-resumed" : "NODATA:handoff-rejected";
            return rep;
        }
    }

    if (!write_resume_receipt(upgrade_dir, hv, true, "canary-pass")) {
        rep.reason = "EIO:resume-receipt-write";
        return rep;
    }
    rep.applied = true;
    rep.reason  = "OK:resumed";
    return rep;
}

BootCanaryReport run_boot_canary_or_rollback(const std::filesystem::path& upgrade_dir) {
    BootCanaryReport rep{};
    const auto t0 = std::chrono::steady_clock::now();
    const auto elapsed = [&t0]() -> uint64_t {
        return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0)
                                        .count());
    };
    const auto remaining = [&elapsed]() -> uint64_t {
        const uint64_t used = elapsed();
        return used >= kBootCanaryBudgetMs ? 0 : kBootCanaryBudgetMs - used;
    };

    const fs::path state_file = upgrade_dir / "state.json";
    CanaryState st;
    if (!read_text_file(state_file.string(), &st.state_text)) {
        rep.passed = true;
        rep.failure_reason = "NODATA:no-upgrade-state";
        return rep;
    }
    const cyber::json::ParseResult parsed = cyber::json::parse(st.state_text);
    if (!parsed.ok) {
        rep.passed = false;
        rep.failure_reason =
            "RED:state-json-invalid:" + std::string(cyber::json::parse_error_name(parsed.error));
        return rep;
    }
    const cyber::json::Value& root = parsed.value;
    (void)cyber::json::read_bool(root, "pending_canary", &st.pending_canary);
    if (!st.pending_canary) {
        rep.passed = true;
        rep.failure_reason = "NODATA:no-pending-canary";
        return rep;
    }
    (void)cyber::json::read_string(root, "candidate_sha256", &st.candidate_sha256);
    (void)cyber::json::read_string(root, "lkg_backup_dir", &st.lkg_backup_dir);
    (void)cyber::json::read_string(root, "restore_root", &st.restore_root);
    (void)cyber::json::read_string(root, "ring_path", &st.ring_path);
    (void)cyber::json::read_string(root, "control_db", &st.control_db);
    (void)cyber::json::read_strings(root, "canary_argv", &st.canary_argv);
    (void)cyber::json::read_strings(root, "self_check_argv", &st.self_check_argv);
    (void)cyber::json::read_strings(root, "mcp_argv", &st.mcp_argv);
    (void)cyber::json::read_string(root, "mcp_stdin", &st.mcp_stdin);
    std::size_t sz = 0;
    if (cyber::json::read_size(root, "canary_timeout_ms", &sz) && sz > 0) {
        st.canary_timeout_ms = static_cast<uint64_t>(sz);
    }
    if (cyber::json::read_size(root, "rss_ceiling_mib", &sz) && sz > 0) {
        st.rss_ceiling_mib = static_cast<uint64_t>(sz);
    }
    if (st.canary_argv.empty()) {
        std::string binary;
        if (cyber::json::read_string(root, "canary_binary", &binary) && !binary.empty()) {
            st.canary_argv.push_back(binary);
            std::vector<std::string> args;
            if (cyber::json::read_strings(root, "canary_args", &args)) {
                st.canary_argv.insert(st.canary_argv.end(), args.begin(), args.end());
            }
        } else {
            const fs::path default_bin = fs::path(st.restore_root) / "build" / "cyberd";
            std::error_code ec;
            if (fs::is_regular_file(default_bin, ec)) {
                st.canary_argv = {default_bin.string(), "--version"};
            }
        }
    }

    std::string reason;
    bool ok = true;

    /* 1. The candidate itself must boot and exit cleanly inside the budget. */
    if (st.canary_argv.empty()) {
        ok = false;
        reason = "NODATA:canary-command-not-configured";
    } else if (remaining() == 0) {
        ok = false;
        reason = "RED:boot-canary-timeout";
    } else {
        uint64_t timeout = st.canary_timeout_ms;
        if (timeout == 0 || timeout > kBootCanaryBudgetMs) timeout = kBootCanaryBudgetMs;
        if (timeout > remaining()) timeout = remaining();
        std::string why;
        if (!run_bounded_probe(st.canary_argv, st.restore_root, std::string(), timeout, &why)) {
            ok = false;
            reason = why == "timeout" ? "RED:boot-canary-timeout"
                                      : "RED:boot-canary-exit:" + why;
        }
    }

    /* 2. Optional live probes. A configured probe must pass; an unconfigured
     *    one stays false (never a faked green). */
    if (!st.ring_path.empty()) {
        rep.ring_attached = remaining() != 0 && probe_ring(st.ring_path);
        if (!rep.ring_attached) {
            ok = false;
            if (reason.empty()) reason = "RED:boot-canary-ring";
        }
    }
    if (!st.control_db.empty()) {
        rep.db_schema_ok = remaining() != 0 && probe_db_schema(st.control_db);
        if (!rep.db_schema_ok) {
            ok = false;
            if (reason.empty()) reason = "RED:boot-canary-db-schema";
        }
    }
    if (!st.self_check_argv.empty()) {
        std::string why;
        if (remaining() == 0 ||
            !run_bounded_probe(st.self_check_argv, st.restore_root, std::string(), remaining(),
                               &why)) {
            ok = false;
            if (reason.empty()) reason = "RED:boot-canary-self-check:" + why;
        } else {
            rep.self_check_ok = true;
        }
    }
    if (!st.mcp_argv.empty()) {
        std::string stdin_data = st.mcp_stdin;
        if (stdin_data.empty()) {
            stdin_data =
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}\n"
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"harness_status\"}}\n";
        }
        std::string why;
        if (remaining() == 0 ||
            !run_bounded_probe(st.mcp_argv, st.restore_root, stdin_data, remaining(), &why)) {
            ok = false;
            if (reason.empty()) reason = "RED:boot-canary-mcp:" + why;
        } else {
            rep.mcp_roundtrip_ok = true;
        }
    }
    {
        const double rss = cyber::core::get_process_rss_mib();
        rep.rss_within_envelope =
            rss > 0.0 && rss <= static_cast<double>(st.rss_ceiling_mib);
        if (!rep.rss_within_envelope) {
            ok = false;
            if (reason.empty()) {
                reason = rss <= 0.0 ? "NODATA:rss-unavailable" : "RED:boot-canary-rss";
            }
        }
    }

    rep.elapsed_ms = elapsed();
    if (ok && rep.elapsed_ms <= kBootCanaryBudgetMs) {
        rep.passed = true;
        /* Resume the U09 checkpoint before clearing the pending flag: a crash
         * between the two is retried by the next boot's canary, and the resume
         * receipt turns that retry into a no-op (never a double apply). */
        const HandoffResumeReport resumed = resume_from_handoff(upgrade_dir);
        (void)clear_pending_canary(state_file, st.state_text);
        std::ostringstream extra;
        extra << ",\"resume\":\"" << cyber::detail::json_escape(resumed.reason) << "\""
              << ",\"resume_applied\":" << (resumed.applied ? "true" : "false")
              << ",\"resume_handoff_sha256\":\"" << resumed.handoff_sha256 << "\"";
        (void)emit_receipt(upgrade_dir, "UPGRADE_COMMITTED", st, extra.str(),
                           "boot-canary-pass");
        return rep;
    }

    if (reason.empty()) {
        reason = rep.elapsed_ms > kBootCanaryBudgetMs ? "RED:boot-canary-budget"
                                                     : "RED:boot-canary-failed";
    }
    rep.passed = false;
    rep.failure_reason = reason;

    /* 3. FAIL / CRASH / TIMEOUT: restore the LKG byte-identically, blacklist
     *    the candidate, persist the rollback receipt, then exit 42 so the
     *    supervisor relaunches the restored LKG. */
    const RestoreResult restore = restore_lkg_tree(st.lkg_backup_dir, st.restore_root);
    blacklist_candidate(upgrade_dir / "blacklist.txt", st.candidate_sha256);
    (void)clear_pending_canary(state_file, st.state_text);
    tombstone_handoff(upgrade_dir, "rolled-back:" + reason);
    (void)emit_receipt(upgrade_dir, "UPGRADE_ROLLED_BACK", st,
                       ",\"restore_ok\":" + std::string(restore.ok ? "true" : "false") +
                           ",\"restored_files\":" + std::to_string(restore.restored),
                       reason + "|" + restore.reason);
    if (restore.ok) {
        std::exit(HARNESS_RESTART_RC);
    }
    /* No verified LKG means a 42 would relaunch the same broken candidate in a
     * loop; report RED instead and let the supervisor stop. */
    rep.failure_reason = reason + "|" + restore.reason;
    return rep;
}

} // namespace cyber::upgrade
