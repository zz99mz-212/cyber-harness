/* Cut-wire: `--help`/`-h` is a pure help request for every cyber subcommand.
 *
 * The defect this pins down: `cyber upgrade stage --help` used to execute the
 * stage command (creating .cyber/upgrade/ with upgrade-state.txt and a NODATA
 * stage receipt) because the upgrade dispatcher parsed options from argv[3]
 * and never looked at --help. A help request must run nothing.
 *
 * Evidence asserted for EVERY subcommand listed by `cyber --help` (parsed from
 * the help text itself):
 *   - `cyber <sub> --help`, `cyber <sub> -h` and `cyber <sub> --dir X --help`
 *     exit 0 and print help;
 *   - a before/after snapshot of the temp HOME, CWD and TMPDIR shows ZERO
 *     files created, removed or modified (path, type, size, mtime).
 * Plus: bare `--help`/no arguments print help with no side effects, and an
 * unknown subcommand prints usage without creating files.
 *
 * Non-vacuity: with a pre-fix binary the upgrade cases fail the no-side-effect
 * assertion, e.g.
 *   CYBER_CLI_BIN=build/cyber ./build/w2_ch/test_cli_help_no_side_effects --only upgrade
 *
 * Standalone main, no build-file edit required:
 *   make BUILD_DIR=build/w2_ch -j1 build/w2_ch/test_cli_help_no_side_effects
 *   ./build/w2_ch/test_cli_help_no_side_effects [--only <prefix>]
 *
 * Env: CYBER_CLI_BIN (cyber binary), CYBER_CLI_TEST_SCRATCH (scratch root,
 * default /tmp/opencode/w2_ch).
 */

#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace fs = std::filesystem;

namespace {

/* ------------------------------------------------------------- check --- */

int g_checks = 0;
int g_failures = 0;

bool check(bool ok, const std::string& what, const std::string& detail = {}) {
    ++g_checks;
    if (!ok) {
        ++g_failures;
        std::fprintf(stderr, "[FAIL] %s%s%s\n", what.c_str(),
                     detail.empty() ? "" : " :: ", detail.c_str());
    }
    return ok;
}

/* ------------------------------------------------------------ scratch --- */

std::string make_temp_dir(const std::string& root, const std::string& prefix) {
    std::error_code ec;
    fs::create_directories(root, ec);
    std::string tmpl = root + "/" + prefix + "XXXXXX";
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');
    const char* made = ::mkdtemp(buf.data());
    return made == nullptr ? std::string() : std::string(made);
}

std::string read_text(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    std::ostringstream oss;
    oss << in.rdbuf();
    return oss.str();
}

/* ------------------------------------------------------------- binary --- */

std::string resolve_binary() {
    if (const char* v = std::getenv("CYBER_CLI_BIN"); v != nullptr && v[0] != '\0') {
        return v;
    }
    std::error_code ec;
    const fs::path self = fs::read_symlink("/proc/self/exe", ec);
    if (!ec) {
        const fs::path sibling = self.parent_path() / "cyber";
        if (::access(sibling.c_str(), X_OK) == 0) return sibling.string();
    }
    return {};
}

/* ------------------------------------------------------------- runner --- */

struct RunResult {
    bool ran = false;
    int exit_code = -1;
    std::string output;
};

RunResult run_cli(const std::string& bin, const std::vector<std::string>& args,
                  const fs::path& cwd, const fs::path& home, const fs::path& tmpdir,
                  const fs::path& log_path) {
    RunResult out;
    const pid_t pid = ::fork();
    if (pid < 0) return out;
    if (pid == 0) {
        ::alarm(120);
        if (::chdir(cwd.c_str()) != 0) ::_exit(126);
        ::setenv("HOME", home.c_str(), 1);
        ::setenv("TMPDIR", tmpdir.c_str(), 1);
        ::setenv("XDG_CONFIG_HOME", (home / ".config").c_str(), 1);
        ::setenv("XDG_DATA_HOME", (home / ".local" / "share").c_str(), 1);
        ::setenv("XDG_STATE_HOME", (home / ".local" / "state").c_str(), 1);
        ::setenv("XDG_CACHE_HOME", (home / ".cache").c_str(), 1);
        const int log = ::open(log_path.c_str(),
                               O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (log >= 0) {
            ::dup2(log, STDOUT_FILENO);
            ::dup2(log, STDERR_FILENO);
            ::close(log);
        }
        std::vector<std::string> store;
        store.push_back(bin);
        for (const std::string& a : args) store.push_back(a);
        std::vector<char*> argv;
        for (std::string& s : store) argv.push_back(s.data());
        argv.push_back(nullptr);
        ::execv(bin.c_str(), argv.data());
        ::_exit(127);
    }
    int status = 0;
    if (::waitpid(pid, &status, 0) < 0) return out;
    out.ran = true;
    out.exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
    out.output = read_text(log_path);
    return out;
}

/* ----------------------------------------------------------- snapshot --- */

std::vector<std::string> snapshot(const fs::path& root) {
    std::vector<std::string> out;
    std::error_code ec;
    if (!fs::exists(root, ec)) return out;
    auto add = [&out, &root](const fs::path& p) {
        struct stat st {};
        if (::lstat(p.c_str(), &st) != 0) return;
        const char* type = S_ISDIR(st.st_mode)   ? "d"
                           : S_ISREG(st.st_mode) ? "f"
                           : S_ISLNK(st.st_mode) ? "l"
                                                : "o";
        std::string rel = p.lexically_relative(root).string();
        if (rel.empty()) rel = ".";
        out.push_back(rel + "|" + type + "|" +
                      std::to_string(static_cast<long long>(st.st_size)) + "|" +
                      std::to_string(static_cast<long long>(st.st_mtim.tv_sec)) + "." +
                      std::to_string(static_cast<long long>(st.st_mtim.tv_nsec)));
    };
    add(root);
    for (fs::recursive_directory_iterator it(
             root, fs::directory_options::skip_permission_denied, ec);
         !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
        add(it->path());
    }
    std::sort(out.begin(), out.end());
    return out;
}

std::string snapshot_diff(const std::vector<std::string>& before,
                          const std::vector<std::string>& after) {
    std::ostringstream oss;
    int shown = 0;
    auto emit = [&oss, &shown](const char* tag, const std::string& e) {
        if (shown++ < 12) oss << "\n    " << tag << " " << e;
    };
    for (const std::string& e : after) {
        if (!std::binary_search(before.begin(), before.end(), e)) emit("+", e);
    }
    for (const std::string& e : before) {
        if (!std::binary_search(after.begin(), after.end(), e)) emit("-", e);
    }
    if (shown == 0) return "{}";
    if (shown > 12) oss << "\n    ... (" << (shown - 12) << " more)";
    return oss.str();
}

/* ----------------------------------------------------------- cases --- */

std::vector<std::string> split_words(const std::string& line) {
    std::istringstream in(line);
    std::vector<std::string> words;
    std::string w;
    while (in >> w) words.push_back(w);
    return words;
}

bool is_command_word(const std::string& s) {
    if (s.empty()) return false;
    for (const char c : s) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
        if (!ok) return false;
    }
    return true;
}

std::vector<std::string> split_alternatives(const std::string& s) {
    std::vector<std::string> out;
    std::string cur;
    for (const char c : s) {
        if (c == '|') {
            out.push_back(cur);
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    out.push_back(cur);
    return out;
}

/* Parse `cyber ...` usage lines into command paths. Only leading command
 * words are taken: placeholders, flags and bracketed groups stop the walk.
 * `status|replay|stage` expands into one case per alternative. */
std::vector<std::string> parse_subcommands(const std::string& help) {
    std::set<std::string> out;
    std::istringstream in(help);
    std::string line;
    while (std::getline(in, line)) {
        const std::size_t pos = line.find("cyber ");
        if (pos == std::string::npos) continue;
        bool lead_ok = true;
        for (std::size_t i = 0; i < pos; ++i) {
            if (!std::isspace(static_cast<unsigned char>(line[i]))) lead_ok = false;
        }
        if (!lead_ok) continue;
        const std::vector<std::string> words = split_words(line.substr(pos + 6));
        if (words.empty() || !is_command_word(words[0])) continue;
        out.insert(words[0]);
        if (words.size() < 2) continue;
        const std::vector<std::string> alts = split_alternatives(words[1]);
        bool all_words = true;
        for (const std::string& a : alts) {
            if (!is_command_word(a)) all_words = false;
        }
        if (!all_words) continue;
        for (const std::string& a : alts) out.insert(words[0] + " " + a);
    }
    return std::vector<std::string>(out.begin(), out.end());
}

/* Run one invocation in a fresh sandbox and assert no filesystem change. */
void run_case(const std::string& bin, const std::string& name,
              const std::vector<std::string>& args, const std::string& scratch,
              int expected_rc, bool expect_usage) {
    const std::string root = make_temp_dir(scratch, "help_");
    if (root.empty()) {
        check(false, name, "cannot create sandbox under " + scratch);
        return;
    }
    const fs::path home = fs::path(root) / "home";
    const fs::path cwd = fs::path(root) / "cwd";
    const fs::path tmpdir = fs::path(root) / "tmp";
    std::error_code ec;
    fs::create_directories(home, ec);
    fs::create_directories(cwd, ec);
    fs::create_directories(tmpdir, ec);
    const fs::path log = fs::path(root) / "output.log";

    /* @CWD@ keeps option values inside the snapshotted sandbox, so a command
     * that acts on --dir is caught by the CWD snapshot instead of writing to
     * a shared path outside it. */
    std::vector<std::string> real_args;
    std::string argv_line = "cyber";
    for (const std::string& a : args) {
        std::string v = a;
        const std::string marker = "@CWD@";
        const std::size_t at = v.find(marker);
        if (at != std::string::npos) v.replace(at, marker.size(), cwd.string());
        argv_line += " " + v;
        real_args.push_back(std::move(v));
    }

    const int failures_before = g_failures;
    const auto home_before = snapshot(home);
    const auto cwd_before = snapshot(cwd);
    const auto tmp_before = snapshot(tmpdir);
    const RunResult r = run_cli(bin, real_args, cwd, home, tmpdir, log);
    const auto home_after = snapshot(home);
    const auto cwd_after = snapshot(cwd);
    const auto tmp_after = snapshot(tmpdir);

    check(r.ran, name + ": process ran", argv_line);
    check(r.exit_code == expected_rc, name + ": exit code",
          argv_line + " rc=" + std::to_string(r.exit_code) +
              " expected=" + std::to_string(expected_rc));
    if (expect_usage) {
        const bool usage = r.output.find("Usage:") != std::string::npos ||
                           r.output.find("Commands:") != std::string::npos;
        check(usage, name + ": help text printed", argv_line + " output='" +
                                                       r.output.substr(0, 200) + "'");
    }
    check(home_before == home_after, name + ": HOME unchanged",
          argv_line + snapshot_diff(home_before, home_after));
    check(cwd_before == cwd_after, name + ": CWD unchanged",
          argv_line + snapshot_diff(cwd_before, cwd_after));
    check(tmp_before == tmp_after, name + ": TMPDIR unchanged",
          argv_line + snapshot_diff(tmp_before, tmp_after));

    if (g_failures == failures_before) fs::remove_all(root, ec);
}

} // namespace

int main(int argc, char** argv) {
    std::string only;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--only" && i + 1 < argc) {
            only = argv[++i];
        } else {
            std::fprintf(stderr, "unknown argument %s\n", a.c_str());
            return 2;
        }
    }

    const std::string bin = resolve_binary();
    if (bin.empty()) {
        std::fprintf(stderr, "NODATA:cyber-binary-not-found (set CYBER_CLI_BIN)\n");
        return 3;
    }

    const char* scratch_env = std::getenv("CYBER_CLI_TEST_SCRATCH");
    const std::string scratch =
        (scratch_env != nullptr && scratch_env[0] != '\0') ? scratch_env
                                                          : "/tmp/opencode/w2_ch";

    /* Discover the subcommands from the shipped help text itself. */
    const std::string help_root = make_temp_dir(scratch, "help_parse_");
    if (help_root.empty()) {
        std::fprintf(stderr, "NODATA:scratch-unavailable:%s\n", scratch.c_str());
        return 3;
    }
    std::error_code ec;
    const fs::path parse_home = fs::path(help_root) / "home";
    const fs::path parse_cwd = fs::path(help_root) / "cwd";
    const fs::path parse_tmp = fs::path(help_root) / "tmp";
    fs::create_directories(parse_home, ec);
    fs::create_directories(parse_cwd, ec);
    fs::create_directories(parse_tmp, ec);
    const RunResult help = run_cli(bin, {"--help"}, parse_cwd, parse_home, parse_tmp,
                                   fs::path(help_root) / "help.log");
    const std::vector<std::string> subs = parse_subcommands(help.output);
    fs::remove_all(help_root, ec);

    if (!check(help.ran && help.exit_code == 0, "cyber --help exits 0",
               "rc=" + std::to_string(help.exit_code)) ||
        !check(!subs.empty(), "cyber --help lists subcommands",
               "parsed=" + std::to_string(subs.size()))) {
        return 1;
    }
    check(help.output.find("cyber lattice repair") != std::string::npos,
          "cyber --help lists `lattice repair`");

    std::size_t cases = 0;
    auto matches = [&only](const std::string& name) {
        return only.empty() || name.rfind(only, 0) == 0;
    };

    /* Every documented subcommand, three argument orders. */
    for (const std::string& sub : subs) {
        const std::vector<std::string> words = split_words(sub);
        const std::string slug = [&words] {
            std::string s;
            for (const std::string& w : words) s += (s.empty() ? "" : "-") + w;
            return s;
        }();

        {
            const std::string name = slug + "--help";
            if (matches(name)) {
                std::vector<std::string> args = words;
                args.push_back("--help");
                run_case(bin, name, args, scratch, 0, true);
                ++cases;
            }
        }
        {
            const std::string name = slug + "-h";
            if (matches(name)) {
                std::vector<std::string> args = words;
                args.push_back("-h");
                run_case(bin, name, args, scratch, 0, true);
                ++cases;
            }
        }
        {
            const std::string name = slug + "-flags-then-help";
            if (matches(name)) {
                std::vector<std::string> args = words;
                args.push_back("--dir");
                args.push_back("@CWD@/upgrade-dir-not-created");
                args.push_back("--help");
                run_case(bin, name, args, scratch, 0, true);
                ++cases;
            }
        }
    }

    /* Top-level help and the unknown-subcommand path. */
    if (matches("bare--help")) {
        run_case(bin, "bare--help", {"--help"}, scratch, 0, true);
        ++cases;
    }
    if (matches("no-args")) {
        run_case(bin, "no-args", {}, scratch, 0, true);
        ++cases;
    }
    if (matches("unknown-subcommand")) {
        run_case(bin, "unknown-subcommand", {"definitely-not-a-command"}, scratch, 1, true);
        ++cases;
    }

    std::printf("cli_help_no_side_effects checks=%d failures=%d subcommands=%zu cases=%zu\n",
                g_checks, g_failures, subs.size(), cases);
    return g_failures == 0 ? 0 : 1;
}
