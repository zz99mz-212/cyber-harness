/* Cut-wire: the operator surface of `cyber` may not advertise a flag it never
 * parses, and it may not silently accept a flag it does not know.
 *
 * Evidence asserted:
 *   1. `cyber --help` exits 0 and advertises a non-vacuous flag inventory
 *      (>= 50 distinct --flags parsed out of the help text itself).
 *   2. Static wiring: every flag advertised by `cyber --help` occurs in a
 *      parse context (a string literal on a line that dispatches: argv, ==,
 *      find(), starts_with, strcmp, parse, option, flag) in the production
 *      sources under src/ and include/.  A flag that is only ever printed in
 *      help is an orphan and fails here.
 *   3. Behaviour: a curated table of advertised flags changes observable
 *      output when passed (`--json` switches four subcommands from text to
 *      JSON), and the text form does NOT contain the JSON marker - so the
 *      assertion cannot pass vacuously.
 *   4. Negative control: a deliberately unknown flag and a deliberately
 *      unknown subcommand are rejected (rc != 0, usage printed), never
 *      ignored.
 *   5. Negative control for the static checker: a synthetic flag that exists
 *      nowhere is classified as unparsed (the checker is not trivially true).
 *
 * This is the `cyber` CLI's own flag surface. External tool flags that happen
 * to appear in a string literal elsewhere (e.g. pytest `--collect-only` inside
 * the verifier's generic-argv list) are not advertised by `cyber --help` and
 * are therefore outside this cut-wire by construction.
 *
 * Standalone main, no build-file edit required:
 *   make BUILD_DIR=build/w3_of -j1 build/w3_of/test_cyber_cli
 *   ./build/w3_of/test_cyber_cli
 *
 * Env: CYBER_CLI_BIN (cyber binary), CYBER_REPO_ROOT (source root, default:
 * search upward from the working directory for src/surfaces/cyber_cli.cpp),
 * CYBER_CLI_TEST_SCRATCH (scratch root override, default: a per-process
 * ScratchRoot). A per-process mkdtemp directory is created under it, so
 * concurrent runs never share scratch state.
 */

#include "harness_bin.hpp"
#include "scratch_root.hpp"

#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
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

#include <cyber/agent_db_ingest.hpp>
#include <cyber/auth_sign.hpp>
#include <cyber/conversation.hpp>
#include <cyber/independent_verify.hpp>
#include <cyber/pipeline.hpp>
#include <cyber/sqlite_dyn.hpp>
#include <cyber/tesseract.hpp>

/* Journal entry points defined in src/kg/tesseract_root.cpp but not declared
 * in include/cyber/tesseract.hpp (the same contract src/kg/live_lattice.cpp
 * uses). The repair fixture is written through the production writer, never by
 * hand-rolling the record format. */
namespace cyber::tesseract {
bool journal_append(const std::string& path, const TesseractDelta& delta,
                    uint64_t committed_generation_id, const std::string& committed_sha256);
std::string snapshot_content_sha256(const TesseractUniverseRoot& root);
} // namespace cyber::tesseract

namespace fs = std::filesystem;

using SqliteApi = cyber::sqlite::Api;

namespace {

/* ------------------------------------------------------------- checks --- */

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

/* ------------------------------------------------------------- binary --- */

std::string g_bin_nodata;

std::string resolve_binary() {
    /* tests/harness_bin.hpp: $CYBER_CLI_BIN -> $CYBER_BIN_DIR -> this
     * executable's directory -> typed NODATA. Never ./build. run_cli()
     * chdir()s into a sandbox, so the resolved path is absolute. */
    const test_support::HarnessBin bin =
        test_support::find_harness_bin("cyber", "CYBER_CLI_BIN");
    g_bin_nodata = bin.nodata;
    return bin.path;
}

fs::path repo_root() {
    if (const char* v = std::getenv("CYBER_REPO_ROOT"); v != nullptr && v[0] != '\0') {
        return fs::path(v);
    }
    std::error_code ec;
    fs::path dir = fs::current_path(ec);
    while (!ec && !dir.empty()) {
        if (fs::exists(dir / "src" / "surfaces" / "cyber_cli.cpp", ec)) return dir;
        if (dir == dir.root_path()) break;
        dir = dir.parent_path();
    }
    return fs::current_path(ec);
}

/* ------------------------------------------------------------- runner --- */

struct RunResult {
    bool ran = false;
    int exit_code = -1;
    std::string output;
};

std::string read_text(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    std::ostringstream oss;
    oss << in.rdbuf();
    return oss.str();
}

/* Seed a SQLite fixture directly: the traceability reader is exercised
 * against the real on-disk schema, and no production writer is bypassed. */
bool seed_sqlite(const fs::path& path, const std::string& sql) {
    const auto& api = SqliteApi::get();
    sqlite3*    db  = nullptr;
    if (api.open_v2(path.string().c_str(), &db,
                    SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) != SQLITE_OK ||
        db == nullptr) {
        if (db != nullptr) api.close_v2(db);
        return false;
    }
    char* errmsg = nullptr;
    const int rc = api.exec(db, sql.c_str(), nullptr, nullptr, &errmsg);
    if (errmsg != nullptr) api.free(errmsg);
    api.close_v2(db);
    return rc == SQLITE_OK;
}

RunResult run_cli(const std::string& bin, const std::vector<std::string>& args,
                  const fs::path& cwd, const fs::path& home, const fs::path& log_path) {
    RunResult out;
    const pid_t pid = ::fork();
    if (pid < 0) return out;
    if (pid == 0) {
        /* Hang guard, not a correctness bound: one self-check already takes
         * ~75 s here, and concurrent lanes multiply that. A truly hung child
         * is still killed (the test then fails on its missing evidence). */
        ::alarm(600);
        if (::chdir(cwd.c_str()) != 0) ::_exit(126);
        ::setenv("HOME", home.c_str(), 1);
        const int log =
            ::open(log_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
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

/* ------------------------------------- loopback mock provider server --- */

/* A one-process HTTP mock on 127.0.0.1 only: the capability probe exercises
 * the REAL POST transport without ever touching the network. The child serves
 * a bounded number of requests and exits; the parent kills it if the CLI made
 * fewer. */
struct MockProviderServer {
    pid_t    pid  = -1;
    uint16_t port = 0;

    void stop() {
        if (pid > 0) {
            ::kill(pid, SIGTERM);
            int status = 0;
            (void)::waitpid(pid, &status, 0);
            pid = -1;
        }
    }
    ~MockProviderServer() { stop(); }
};

/* Reads one HTTP request: headers, then Content-Length bytes of body. */
std::string read_http_request(int fd) {
    std::string raw;
    char        buffer[4096];
    while (raw.find("\r\n\r\n") == std::string::npos) {
        const ssize_t n = ::recv(fd, buffer, sizeof(buffer), 0);
        if (n <= 0) return raw;
        raw.append(buffer, static_cast<std::size_t>(n));
        if (raw.size() > (1u << 20)) return raw;
    }
    const std::size_t head_end = raw.find("\r\n\r\n");
    std::size_t       length   = 0;
    const std::string head     = raw.substr(0, head_end);
    std::string       lower;
    for (const char c : head) lower.push_back(static_cast<char>(std::tolower(
                                          static_cast<unsigned char>(c))));
    if (const std::size_t at = lower.find("content-length:");
        at != std::string::npos) {
        for (std::size_t i = at + 15; i < lower.size() && lower[i] != '\r'; ++i) {
            if (lower[i] < '0' || lower[i] > '9') continue;
            length = length * 10 + static_cast<std::size_t>(lower[i] - '0');
        }
    }
    const std::size_t have = raw.size() - (head_end + 4);
    while (have < length) {
        const ssize_t n = ::recv(fd, buffer, sizeof(buffer), 0);
        if (n <= 0) break;
        raw.append(buffer, static_cast<std::size_t>(n));
        if (raw.size() > (1u << 20)) break;
    }
    return raw;
}

bool start_mock_provider(MockProviderServer& server, int responses) {
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return false;
    int one = 1;
    (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sockaddr_in addr{};
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port        = 0;
    if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        ::close(fd);
        return false;
    }
    socklen_t length = sizeof(addr);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &length) != 0 ||
        ::listen(fd, 8) != 0) {
        ::close(fd);
        return false;
    }
    server.port = ntohs(addr.sin_port);
    const pid_t pid = ::fork();
    if (pid < 0) {
        ::close(fd);
        return false;
    }
    if (pid == 0) {
        (void)::signal(SIGPIPE, SIG_IGN);
        for (int i = 0; i < responses; ++i) {
            const int client = ::accept(fd, nullptr, nullptr);
            if (client < 0) break;
            (void)read_http_request(client);
            const std::string body =
                "{\"id\":\"mock\",\"object\":\"chat.completion\","
                "\"choices\":[{\"index\":0,\"message\":{\"role\":\"assistant\","
                "\"content\":\"pong\"},\"finish_reason\":\"stop\"}]}";
            const std::string response =
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                "Content-Length: " + std::to_string(body.size()) +
                "\r\nConnection: close\r\n\r\n" + body;
            (void)::send(client, response.data(), response.size(), MSG_NOSIGNAL);
            ::close(client);
        }
        ::close(fd);
        ::_exit(0);
    }
    ::close(fd);
    server.pid = pid;
    return true;
}

/* --------------------------------------------------------- flag shapes --- */

bool flag_char(char c) {
    const unsigned char u = static_cast<unsigned char>(c);
    return std::isalnum(u) != 0 || c == '-' || c == '_' || c == '=' || c == '.';
}

bool flag_shape(std::string_view flag) {
    if (flag.size() < 3 || flag.rfind("--", 0) != 0) return false;
    bool has_alnum = false;
    for (char c : flag) {
        if (!flag_char(c)) return false;
        has_alnum = has_alnum || std::isalnum(static_cast<unsigned char>(c)) != 0;
    }
    return has_alnum;
}

/* Every --flag token in a free-form text (the help output). */
std::set<std::string> flags_in_text(const std::string& text) {
    std::set<std::string> out;
    std::size_t pos = 0;
    while ((pos = text.find("--", pos)) != std::string::npos) {
        std::size_t end = pos + 2;
        while (end < text.size() && flag_char(text[end])) ++end;
        const std::string flag = text.substr(pos, end - pos);
        if (flag_shape(flag)) out.insert(flag);
        pos = end;
    }
    return out;
}

/* A line "dispatches" when it compares, searches or parses an argument. */
bool parse_context(std::string_view line) {
    static constexpr std::string_view kMarkers[] = {
        "argv", "==", "rfind", "find(", "starts_with", "strcmp", "strncmp",
        "parse", "option", "flag"};
    for (std::string_view m : kMarkers) {
        if (line.find(m) != std::string_view::npos) return true;
    }
    return false;
}

/* Collect every flag-shaped token that sits inside a string literal on a
 * dispatching line of one source file. */
void collect_parsed_flags(const std::string& text, std::set<std::string>& parsed) {
    std::istringstream in(text);
    std::string line;
    while (std::getline(in, line)) {
        if (!parse_context(line)) continue;
        std::size_t pos = 0;
        while ((pos = line.find("--", pos)) != std::string::npos) {
            std::size_t end = pos + 2;
            while (end < line.size() && flag_char(line[end])) ++end;
            const std::string flag = line.substr(pos, end - pos);
            std::size_t quotes = 0;
            for (std::size_t i = 0; i < pos; ++i) {
                if (line[i] == '"') ++quotes;
            }
            if ((quotes % 2) == 1 && flag_shape(flag)) parsed.insert(flag);
            pos = end;
        }
    }
}

bool source_ext(const std::string& ext) {
    return ext == ".cpp" || ext == ".hpp" || ext == ".h" || ext == ".cc" || ext == ".hxx";
}

std::set<std::string> scan_parsed_flags(const fs::path& root) {
    std::set<std::string> parsed;
    std::error_code ec;
    for (const char* sub : {"src", "include"}) {
        const fs::path dir = root / sub;
        if (!fs::is_directory(dir, ec)) continue;
        for (fs::recursive_directory_iterator it(
                 dir, fs::directory_options::skip_permission_denied, ec), end;
             !ec && it != end; it.increment(ec)) {
            if (!it->is_regular_file(ec)) continue;
            if (!source_ext(it->path().extension().string())) continue;
            collect_parsed_flags(read_text(it->path()), parsed);
        }
    }
    return parsed;
}

/* --------------------------------------------------- lattice fixtures --- */

/* A real journal: each record is committed through the production root and
 * appended through the production writer, so the fixture is byte-identical to
 * what the daemon produces. */
bool write_valid_journal(const fs::path& path, int records) {
    cyber::tesseract::TesseractUniverseRoot root;
    for (int i = 0; i < records; ++i) {
        cyber::tesseract::TesseractDelta d;
        d.producer_plane = cyber::tesseract::AuthorityPlane::FACT;
        d.metrics.dq = 2.0;
        d.metrics.dc = 2.0;
        d.metrics.di = 1.0;
        d.upsert_entities.push_back(cyber::tesseract::TesseractEntity::make(
            cyber::tesseract::EntityKind::FUNCTION,
            "b103::entity_" + std::to_string(i),
            "entity " + std::to_string(i)));
        const auto commit = root.commit_delta(d);
        if (!commit.ok) return false;
        if (!cyber::tesseract::journal_append(path.string(), d, commit.generation_id,
                                             cyber::tesseract::snapshot_content_sha256(root))) {
            return false;
        }
    }
    return true;
}

/* Flip one payload byte of the SECOND record: its CRC no longer matches while a
 * later record still follows, which the library classifies as a typed
 * RED-CORRUPT-MIDDLE with a non-empty validated prefix. */
bool corrupt_second_record(const fs::path& path) {
    std::fstream f(path, std::ios::in | std::ios::out | std::ios::binary);
    if (!f) return false;
    auto u32_at = [&f](std::streamoff off) -> uint32_t {
        f.seekg(off);
        unsigned char b[4]{};
        f.read(reinterpret_cast<char*>(b), 4);
        return static_cast<uint32_t>(b[0]) | (static_cast<uint32_t>(b[1]) << 8) |
               static_cast<uint32_t>(b[2]) << 16 | static_cast<uint32_t>(b[3]) << 24;
    };
    const std::streamoff first_len = u32_at(4);
    const std::streamoff second = 80 + first_len + 4; /* header + payload + crc */
    const std::streamoff target = second + 80 + 1;    /* payload byte of record 2 */
    f.seekg(target);
    char c = 0;
    f.read(&c, 1);
    c = static_cast<char>(c ^ 0x5A);
    f.seekp(target);
    f.write(&c, 1);
    f.flush();
    return f.good();
}

/* Entries next to the journal that share its name and the divergent suffix. */
int quarantine_count(const fs::path& dir, const std::string& journal_name) {
    int n = 0;
    std::error_code ec;
    for (fs::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec)) {
        if (it->path().filename().string().rfind(journal_name + ".divergent-", 0) == 0) ++n;
    }
    return n;
}

std::vector<fs::path> quarantine_entries(const fs::path& dir, const std::string& journal_name) {
    std::vector<fs::path> out;
    std::error_code ec;
    for (fs::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec)) {
        if (it->path().filename().string().rfind(journal_name + ".divergent-", 0) == 0) {
            out.push_back(it->path());
        }
    }
    std::sort(out.begin(), out.end());
    return out;
}

/* Value after `key` in a report line, or 0 when absent. */
uint64_t report_u64(const std::string& text, const std::string& key) {
    const std::size_t at = text.find(key);
    if (at == std::string::npos) return 0;
    std::size_t pos = at + key.size();
    uint64_t value = 0;
    while (pos < text.size() && text[pos] >= '0' && text[pos] <= '9') {
        value = value * 10 + static_cast<uint64_t>(text[pos] - '0');
        ++pos;
    }
    return value;
}

/* --------------------------------------------------------------- main --- */

} // namespace

int main() {
    const std::string bin = resolve_binary();
    if (bin.empty()) {
        std::fprintf(stderr, "%s\n",
                     g_bin_nodata.empty() ? "NODATA:binary-missing:cyber" : g_bin_nodata.c_str());
        return 3;
    }

    const char* scratch_env = std::getenv("CYBER_CLI_TEST_SCRATCH");
    const test_support::ScratchRoot default_scratch;
    const fs::path scratch_root =
        (scratch_env != nullptr && scratch_env[0] != '\0') ? fs::path(scratch_env)
                                                          : default_scratch.path();
    std::error_code ec;
    fs::create_directories(scratch_root, ec);

    /* Per-process scratch directory. Concurrent instances (and other lanes)
     * must never share env_bin/, nm_child_env.txt, home/ or cwd/, so derive the
     * working scratch from a unique mkdtemp template and remove it at exit. */
    struct ScratchGuard {
        fs::path path;
        ~ScratchGuard() {
            if (!path.empty()) {
                std::error_code ignore;
                fs::remove_all(path, ignore);
            }
        }
    } scratch_guard;
    {
        std::string tmpl = (scratch_root / "w3_cli.XXXXXX").string();
        std::vector<char> buf(tmpl.begin(), tmpl.end());
        buf.push_back('\0');
        const char* made = ::mkdtemp(buf.data());
        if (made == nullptr) {
            std::fprintf(stderr, "NODATA:scratch-mkdtemp-failed:%s\n",
                         scratch_root.c_str());
            return 3;
        }
        scratch_guard.path = fs::path(made);
    }
    const fs::path& scratch = scratch_guard.path;
    const fs::path home = scratch / "home";
    const fs::path cwd = scratch / "cwd";
    fs::create_directories(home, ec);
    fs::create_directories(cwd, ec);
    const fs::path log = scratch / "output.log";

    auto run = [&](const std::vector<std::string>& args) {
        return run_cli(bin, args, cwd, home, log);
    };

    /* 1. Help is the flag inventory's source of truth. */
    const RunResult help = run({"--help"});
    check(help.ran && help.exit_code == 0, "cyber --help exits 0",
          "rc=" + std::to_string(help.exit_code));
    const std::set<std::string> help_flags = flags_in_text(help.output);
    check(help_flags.size() >= 50, "help advertises a non-vacuous flag inventory",
          "flags=" + std::to_string(help_flags.size()));

    /* 2. Static wiring: every advertised flag reaches a parser. */
    const fs::path root = repo_root();
    const std::set<std::string> parsed = scan_parsed_flags(root);
    check(!parsed.empty(), "production sources were scanned",
          "root=" + root.string() + " parsed=" + std::to_string(parsed.size()));
    std::vector<std::string> orphans;
    for (const std::string& flag : help_flags) {
        if (parsed.count(flag) == 0) orphans.push_back(flag);
    }
    std::string orphan_list;
    for (const std::string& f : orphans) orphan_list += " " + f;
    check(orphans.empty(), "every --help flag has a parse site", orphan_list);

    /* 3. Behaviour: --json is advertised and it actually switches the output. */
    struct JsonCase {
        std::vector<std::string> argv;
        const char* json_marker;
    };
    const JsonCase json_cases[] = {
        {{"iso", "probe"}, "\"sub\":\"probe\""},
        {{"frontier", "status"}, "\"sub\":\"status\""},
        {{"uscwm", "stats"}, "\"planes_ready\""},
        {{"provider", "stats"}, "\"llm_sites_via_provider_pool\""},
    };
    for (const JsonCase& c : json_cases) {
        std::vector<std::string> base = c.argv;
        const RunResult text = run(base);
        base.push_back("--json");
        const RunResult json = run(base);
        std::string name;
        for (const std::string& a : c.argv) name += (name.empty() ? "" : " ") + a;
        check(text.ran && json.ran, name + ": both forms ran");
        check(text.output.find(c.json_marker) == std::string::npos,
              name + ": text form lacks the JSON marker",
              c.json_marker);
        check(json.output.find(c.json_marker) != std::string::npos,
              name + ": --json changes the output to JSON", c.json_marker);
    }

    /* 3c. provider capabilities: matrix listing (declared + typed NODATA),
     * JSON shape, provider/model filter, --probe gating, and a bounded probe
     * through a loopback mock transport (never the real network). */
    {
        const fs::path caps_dir = scratch / "provider_caps";
        const fs::path help_dir = caps_dir / "help";
        fs::create_directories(caps_dir / "config", ec);
        fs::create_directories(help_dir, ec);
        const fs::path cfg = caps_dir / "config" / "providers.toml";
        const fs::path db  = caps_dir / "control.db";
        const fs::path persisted = caps_dir / "provider_capabilities.json";
        auto run_caps = [&](const std::vector<std::string>& args) {
            return run_cli(bin, args, caps_dir, home, log);
        };
        auto write_config = [&](bool probe_enabled, uint16_t port) {
            std::ofstream out(cfg, std::ios::binary | std::ios::trunc);
            out << "[routing]\n"
                << "probe_capabilities = " << (probe_enabled ? "true" : "false")
                << "\n\n"
                << "[[provider]]\n"
                << "name = \"mock-a\"\n"
                << "kind = \"openai_compatible\"\n"
                << "base_url = \"http://127.0.0.1:" << port << "/v1\"\n"
                << "api_key_env = \"CYBER_B266_MOCK_KEY\"\n"
                << "model_ids = [\"mock-a-1\", \"mock-a-2\"]\n"
                << "supports_tools = true\n"
                << "context_window_tokens = 8192\n\n"
                << "[[provider]]\n"
                << "name = \"mock-b\"\n"
                << "kind = \"openai_compatible\"\n"
                << "base_url = \"http://127.0.0.1:" << port << "/v1\"\n"
                << "api_key_env = \"CYBER_B266_MOCK_KEY\"\n"
                << "model_ids = [\"mock-b-1\"]\n";
        };
        ::unsetenv("CYBER_B266_MOCK_KEY");
        fs::remove(persisted, ec);
        write_config(false, 1);

        /* Listing: a declaration is true, an undeclared capability is typed
         * NODATA (never a fabricated false). */
        const RunResult list = run_caps({"provider", "capabilities", "--db", db.string()});
        check(list.ran && list.exit_code == 0, "provider capabilities exits 0",
              "rc=" + std::to_string(list.exit_code));
        check(list.output.find("provider=mock-a model=mock-a-1") != std::string::npos,
              "capabilities lists the declared (provider, model) row");
        check(list.output.find("tools=true") != std::string::npos,
              "capabilities honours the declared capability");
        check(list.output.find("streaming=NODATA:capability-unknown:streaming") !=
                  std::string::npos,
              "an unmeasured capability stays typed NODATA");

        /* --json is the persisted schema shape. */
        const RunResult json_caps =
            run_caps({"provider", "capabilities", "--json", "--db", db.string()});
        check(json_caps.output.find("\"schema\":\"cyber.provider_capabilities/1\"") !=
                  std::string::npos,
              "capabilities --json carries the schema id");
        check(json_caps.output.find("\"head\":{\"version\":") != std::string::npos,
              "capabilities --json carries the head/version");
        check(json_caps.output.find("\"models\":[") != std::string::npos,
              "capabilities --json carries the models array");

        /* Filters select exactly one provider or model. */
        const RunResult by_provider =
            run_caps({"provider", "capabilities", "--provider", "mock-b", "--db",
                      db.string()});
        check(by_provider.output.find("provider=mock-b model=mock-b-1") !=
                      std::string::npos &&
                  by_provider.output.find("provider=mock-a") == std::string::npos,
              "--provider filters to that provider", by_provider.output);
        const RunResult by_model =
            run_caps({"provider", "capabilities", "--model", "mock-a-2", "--db",
                      db.string()});
        check(by_model.output.find("model=mock-a-2") != std::string::npos &&
                  by_model.output.find("model=mock-a-1") == std::string::npos,
              "--model filters to that model", by_model.output);

        /* --probe is refused while [routing] probe_capabilities is false, and
         * the refusal writes nothing. */
        const RunResult refused =
            run_caps({"provider", "capabilities", "--probe", "--db", db.string()});
        check(refused.ran && refused.exit_code != 0,
              "--probe is refused when probe_capabilities is false",
              "rc=" + std::to_string(refused.exit_code));
        check(refused.output.find("probe_capabilities = false") != std::string::npos,
              "the refusal names the disabled switch");
        check(refused.output.find("--force") != std::string::npos,
              "the refusal names the explicit override");
        check(!fs::exists(persisted, ec), "a refused probe writes no matrix");

        /* --probe through the loopback mock: bounded, evidence recorded and the
         * updated matrix persisted beside the control DB. */
        MockProviderServer server;
        check(start_mock_provider(server, 16), "loopback mock provider started");
        write_config(true, server.port);
        const RunResult probed =
            run_caps({"provider", "capabilities", "--probe", "--provider", "mock-b",
                      "--model", "mock-b-1", "--db", db.string()});
        server.stop();
        check(probed.ran && probed.exit_code == 0, "--probe through the mock exits 0",
              "rc=" + std::to_string(probed.exit_code) + " " + probed.output);
        check(probed.output.find("probe provider=mock-b model=mock-b-1 capability=tools "
                                 "state=supported") != std::string::npos,
              "the probe records a supported verdict", probed.output);
        check(probed.output.find("evidence=http-200") != std::string::npos,
              "the probe records its evidence token", probed.output);
        check(fs::exists(persisted, ec),
              "the probe persists the matrix beside the control DB");
        const std::string persisted_text = read_text(persisted);
        check(persisted_text.find("\"json_mode\":\"http-200") != std::string::npos,
              "the persisted matrix carries the probe evidence", persisted_text);
        check(persisted_text.find("\"provider\":\"mock-a\"") != std::string::npos,
              "the persisted matrix keeps the untouched provider rows");

        /* Help is side-effect free: the global help scan answers before any
         * dispatcher or file write. */
        const fs::path help_db = help_dir / "control.db";
        const RunResult help_caps =
            run_cli(bin, {"provider", "capabilities", "--probe", "--db",
                          help_db.string(), "--help"},
                    caps_dir, home, log);
        check(help_caps.ran && help_caps.exit_code == 0, "capabilities --help exits 0",
              "rc=" + std::to_string(help_caps.exit_code));
        check(help_caps.output.find("provider capabilities") != std::string::npos,
              "the help text advertises provider capabilities");
        check(!fs::exists(help_dir / "provider_capabilities.json", ec),
              "help writes no capability matrix");
    }

    /* 3b. memory traceability: every status comes from seeded evidence, and
     * a missing receipt can never be reported as DONE. */
    {
        const fs::path dir = scratch / "trace";
        fs::create_directories(dir, ec);
        const fs::path store = dir / "agent_memory.db";
        check(seed_sqlite(store, R"SQL(
CREATE TABLE records(project_root TEXT, source TEXT, session_id TEXT, role TEXT,
                     kind TEXT, ts_ms INTEGER, text TEXT, sha256 TEXT,
                     metadata_json TEXT NOT NULL DEFAULT '{}');
INSERT INTO records VALUES
 ('/p','codex','s1','user','message',1000,'done','h1',
  '{"prompt_id":"p-done","receipt_id":"r1","receipt_status":"DONE"}'),
 ('/p','codex','s1','user','message',2000,'partial a','h2',
  '{"prompt_id":"p-partial","receipt_id":"r2"}'),
 ('/p','codex','s1','assistant','final_answer',2100,'partial b','h3',
  '{"prompt_id":"p-partial"}'),
 ('/p','codex','s1','user','message',3000,'none','h4',
  '{"prompt_id":"p-none"}'),
 ('/p','codex','s1','user','message',4000,'refuted a','h5',
  '{"prompt_id":"p-refuted","receipt_id":"r4a"}'),
 ('/p','codex','s1','user','message',4100,'refuted b','h6',
  '{"prompt_id":"p-refuted","receipt_id":"r4b"}'),
 ('/p','codex','s1','user','message',5000,'unverified','h7',
  '{"prompt_id":"p-unverified","receipt_id":"r5","receipt_verified":false}'),
 ('/p','codex','s1','user','message',6000,'no metadata','h8','{}');
)SQL"),
              "the traceability fixture is seeded");
        const std::string store_before = read_text(store);

        auto cluster_line = [](const std::string& output, const std::string& id) {
            const std::string needle = "CLUSTER " + id + " ";
            const std::size_t at     = output.find(needle);
            if (at == std::string::npos) return std::string();
            const std::size_t end = output.find('\n', at);
            return output.substr(at, end == std::string::npos ? std::string::npos : end - at);
        };

        const RunResult text = run({"memory", "traceability", "--db", store.string()});
        check(text.ran && text.exit_code == 0, "memory traceability exits 0",
              "rc=" + std::to_string(text.exit_code));
        check(read_text(store) == store_before,
              "memory traceability leaves the store byte-identical (read-only)");
        check(!fs::exists(store.string() + "-wal", ec) &&
                  !fs::exists(store.string() + "-shm", ec),
              "memory traceability creates no WAL side files");
        check(cluster_line(text.output, "p-done").find("status=DONE") != std::string::npos,
              "p-done is DONE", cluster_line(text.output, "p-done"));
        check(cluster_line(text.output, "p-partial").find("status=PARTIAL") != std::string::npos,
              "a prompt with only some receipts is PARTIAL",
              cluster_line(text.output, "p-partial"));
        check(cluster_line(text.output, "p-none").find("status=NOT_DONE") != std::string::npos,
              "a prompt with no receipt is NOT_DONE",
              cluster_line(text.output, "p-none"));
        check(cluster_line(text.output, "p-refuted").find("status=REFUTED") != std::string::npos,
              "two receipts for one prompt is REFUTED",
              cluster_line(text.output, "p-refuted"));
        check(cluster_line(text.output, "p-unverified").find("status=PARTIAL") !=
                  std::string::npos,
              "an explicitly unverified receipt is not DONE",
              cluster_line(text.output, "p-unverified"));

        /* Negative control: only the fully receipted cluster is DONE. */
        check(cluster_line(text.output, "p-none").find("status=DONE") == std::string::npos,
              "a missing receipt is never rendered as DONE");
        check(cluster_line(text.output, "p-partial").find("status=DONE") == std::string::npos,
              "a partial cluster is never rendered as DONE");

        const RunResult json =
            run({"memory", "traceability", "--db", store.string(), "--json"});
        check(json.ran && json.exit_code == 0, "memory traceability --json exits 0");
        check(json.output.find("\"schema\":\"cyber.memory.traceability.v1\"") !=
                  std::string::npos,
              "--json carries the traceability schema", json.output);
        check(json.output.find("\"cluster\":\"p-done\",\"status\":\"DONE\"") !=
                  std::string::npos,
              "--json reports the DONE cluster", json.output);
        check(json.output.find("\"cluster\":\"p-none\",\"status\":\"NOT_DONE\"") !=
                  std::string::npos,
              "--json reports the NOT_DONE cluster", json.output);
        check(json.output.find("\"receipts\":[\"r1\"]") != std::string::npos,
              "--json lists the receipts that reference the cluster");

        const RunResult one =
            run({"memory", "traceability", "--db", store.string(), "--cluster", "p-done"});
        check(one.ran && one.exit_code == 0, "--cluster <id> exits 0");
        check(one.output.find("CLUSTER p-done ") != std::string::npos,
              "--cluster <id> reports that cluster");
        check(one.output.find("CLUSTER p-partial ") == std::string::npos,
              "--cluster <id> filters the other clusters out");

        const RunResult absent =
            run({"memory", "traceability", "--db", store.string(), "--cluster", "p-absent"});
        check(absent.ran && absent.exit_code == 3, "an unknown cluster is refused, not DONE",
              "rc=" + std::to_string(absent.exit_code));
        check(absent.output.find("NODATA:no-trace-for-prompt:p-absent") != std::string::npos,
              "an unknown cluster is typed NODATA", absent.output);
        check(absent.output.find("status=DONE") == std::string::npos,
              "an unknown cluster never yields DONE");

        const RunResult missing =
            run({"memory", "traceability", "--db", (dir / "missing.db").string()});
        check(missing.ran && missing.exit_code == 3, "a missing store is refused",
              "rc=" + std::to_string(missing.exit_code));
        check(missing.output.find("NODATA:trace-store-unreadable:") != std::string::npos,
              "a missing store is typed NODATA", missing.output);
        check(missing.output.find("status=DONE") == std::string::npos,
              "a missing store never yields DONE");

        const fs::path legacy = dir / "legacy.db";
        check(seed_sqlite(legacy,
                          "CREATE TABLE records(ts_ms INTEGER, text TEXT, sha256 TEXT);"
                          "INSERT INTO records VALUES(1000,'old row','h1');"),
              "the legacy fixture is seeded");
        const RunResult no_meta =
            run({"memory", "traceability", "--db", legacy.string()});
        check(no_meta.ran && no_meta.exit_code == 3,
              "a records table without prompt metadata is refused",
              "rc=" + std::to_string(no_meta.exit_code));
        check(no_meta.output.find("NODATA:no-prompt-metadata:") != std::string::npos,
              "missing prompt metadata is typed NODATA", no_meta.output);
        check(no_meta.output.find("status=DONE") == std::string::npos,
              "missing prompt metadata never yields DONE");
    }

    /* 3c. signed receipt verification: a valid HMAC upgrades the evidence to
     * VERIFIED, a tampered one forces REFUTED, an absent key is typed NODATA,
     * and an unsigned receipt is never presented as verified. */
    {
        const fs::path dir = scratch / "trace_signed";
        fs::create_directories(dir, ec);
        const fs::path key_file = dir / "operator.key";
        {
            std::ofstream key(key_file, std::ios::binary);
            key << std::string(64, 'a'); /* 64 hex chars -> 32 key bytes */
        }
        ::chmod(key_file.c_str(), 0600);

        const char*       prev_key = std::getenv("CYBER_OPERATOR_KEY_FILE");
        const bool        had_key  = prev_key != nullptr;
        const std::string prev_val = had_key ? std::string(prev_key) : std::string();
        ::setenv("CYBER_OPERATOR_KEY_FILE", key_file.c_str(), 1);

        auto signed_meta = [&](const std::string& prompt, const std::string& receipt,
                               const std::string& status, bool tamper) {
            const std::string payload =
                cyber::ingest::canonical_trace_receipt_payload(prompt, receipt, status);
            const auto env = cyber::auth::sign_envelope(payload, 7);
            check(env.has_value(), "the operator key signs a trace receipt",
                  env.has_value() ? std::string() : env.error());
            std::string hmac = env.has_value() ? env->hmac_sha256_hex : std::string(64, '0');
            if (tamper) hmac[0] = (hmac[0] == '0') ? '1' : '0';
            std::ostringstream out;
            out << "{\"prompt_id\":\"" << prompt << "\",\"receipt_id\":\"" << receipt
                << "\",\"receipt_status\":\"" << status << "\",\"receipt_hmac\":\"" << hmac
                << "\",\"receipt_key_id\":\"" << (env.has_value() ? env->key_id : "") 
                << "\",\"receipt_hw_fingerprint\":\""
                << (env.has_value() ? env->hw_fingerprint : "")
                << "\",\"receipt_lamport_seq\":" << (env.has_value() ? env->lamport_seq : 0)
                << "}";
            return out.str();
        };

        const fs::path signed_store = dir / "signed.db";
        std::ostringstream seed;
        seed << "CREATE TABLE records(project_root TEXT, source TEXT, session_id TEXT, "
                "role TEXT, kind TEXT, ts_ms INTEGER, text TEXT, sha256 TEXT, "
                "metadata_json TEXT NOT NULL DEFAULT '{}');"
             << "INSERT INTO records VALUES"
             << "('/p','codex','s1','user','message',1000,'signed ok','h1','"
             << signed_meta("p-verified", "r-v", "DONE", false) << "'),"
             << "('/p','codex','s1','user','message',2000,'tampered','h2','"
             << signed_meta("p-tampered", "r-t", "DONE", true) << "'),"
             << "('/p','codex','s1','user','message',3000,'no key','h3','"
             << signed_meta("p-nokey", "r-k", "DONE", false) << "'),"
             << "('/p','codex','s1','user','message',4000,'unsigned','h4',"
                "'{\"prompt_id\":\"p-unsigned\",\"receipt_id\":\"r-u\","
                "\"receipt_status\":\"DONE\"}');";
        check(seed_sqlite(signed_store, seed.str()), "the signed receipt fixture is seeded");

        auto cluster_line = [](const std::string& output, const std::string& id) {
            const std::string needle = "CLUSTER " + id + " ";
            const std::size_t at     = output.find(needle);
            if (at == std::string::npos) return std::string();
            const std::size_t end = output.find('\n', at);
            return output.substr(at, end == std::string::npos ? std::string::npos : end - at);
        };

        const RunResult text =
            run({"memory", "traceability", "--db", signed_store.string()});
        check(text.ran && text.exit_code == 0, "signed traceability exits 0",
              "rc=" + std::to_string(text.exit_code));
        check(cluster_line(text.output, "p-verified").find("verified=VERIFIED") !=
                  std::string::npos,
              "a valid signed receipt is VERIFIED",
              cluster_line(text.output, "p-verified"));
        check(cluster_line(text.output, "p-tampered").find("status=REFUTED") !=
                  std::string::npos,
              "a tampered receipt is REFUTED",
              cluster_line(text.output, "p-tampered"));
        check(cluster_line(text.output, "p-tampered").find("verified=REFUTED") !=
                  std::string::npos,
              "a tampered receipt carries REFUTED verification evidence",
              cluster_line(text.output, "p-tampered"));
        check(cluster_line(text.output, "p-tampered").find("status=DONE") ==
                  std::string::npos,
              "structurally DONE but tampered is never reported DONE",
              cluster_line(text.output, "p-tampered"));
        check(cluster_line(text.output, "p-unsigned").find("verified=UNVERIFIED") !=
                  std::string::npos,
              "an unsigned receipt is UNVERIFIED, not VERIFIED",
              cluster_line(text.output, "p-unsigned"));
        check(cluster_line(text.output, "p-unsigned").find("verified=VERIFIED") ==
                  std::string::npos,
              "an unsigned receipt is never rendered as VERIFIED");

        const RunResult json =
            run({"memory", "traceability", "--db", signed_store.string(), "--json"});
        check(json.ran && json.exit_code == 0, "signed traceability --json exits 0");
        check(json.output.find("\"cluster\":\"p-verified\",\"status\":\"DONE\","
                               "\"verified\":\"VERIFIED\"") != std::string::npos,
              "--json reports the verified cluster", json.output);
        check(json.output.find("\"receipt_verified\":2") != std::string::npos,
              "--json counts two verified clusters", json.output);
        check(json.output.find("\"receipt_refuted\":1") != std::string::npos,
              "--json counts the refuted cluster", json.output);

        /* No key: a signed receipt is typed NODATA, never a silent pass. */
        ::unsetenv("CYBER_OPERATOR_KEY_FILE");
        const RunResult no_key =
            run({"memory", "traceability", "--db", signed_store.string()});
        if (had_key) ::setenv("CYBER_OPERATOR_KEY_FILE", prev_val.c_str(), 1);
        check(no_key.ran && no_key.exit_code == 0, "keyless traceability still reads");
        check(cluster_line(no_key.output, "p-nokey")
                      .find("verified=NODATA:receipt-verification-unavailable") !=
                  std::string::npos,
              "no operator key is typed NODATA, never VERIFIED",
              cluster_line(no_key.output, "p-nokey"));
        check(cluster_line(no_key.output, "p-nokey").find("verified=VERIFIED") ==
                  std::string::npos,
              "no key never yields VERIFIED");
        check(cluster_line(no_key.output, "p-unsigned").find("verified=UNVERIFIED") !=
                  std::string::npos,
              "an unsigned receipt stays UNVERIFIED even without a key");

        /* Ledger shape: when prompt_receipt carries the signature columns the
         * same verification runs; an older ledger without them still reads and
         * is honestly UNVERIFIED. */
        ::setenv("CYBER_OPERATOR_KEY_FILE", key_file.c_str(), 1);
        const std::string ledger_env =
            [&](const std::string& prompt, const std::string& receipt,
                const std::string& status) {
                const auto env = cyber::auth::sign_envelope(
                    cyber::ingest::canonical_trace_receipt_payload(prompt, receipt, status), 3);
                return env.has_value() ? env->hmac_sha256_hex : std::string(64, '0');
            }("p-ledger", "r-l", "DONE");
        const fs::path ledger_store = dir / "ledger.db";
        check(seed_sqlite(ledger_store,
                          "CREATE TABLE prompt_receipt(trace_id INTEGER, prompt_id TEXT, "
                          "receipt_id TEXT, status TEXT, receipt_status TEXT, "
                          "receipt_hmac TEXT, receipt_key_id TEXT, "
                          "receipt_hw_fingerprint TEXT, receipt_lamport_seq INTEGER, "
                          "receipt_payload TEXT);"
                          "INSERT INTO prompt_receipt VALUES(1,'p-ledger','r-l','DONE',"
                          "'DONE','" + ledger_env + "','op-hmac-v1','" +
                              cyber::auth::hardware_fingerprint() + "',3,'');"),
              "the signed ledger fixture is seeded");
        const RunResult ledger =
            run({"memory", "traceability", "--db", ledger_store.string()});
        check(cluster_line(ledger.output, "p-ledger").find("verified=VERIFIED") !=
                  std::string::npos,
              "a signed ledger receipt is VERIFIED", cluster_line(ledger.output, "p-ledger"));

        const fs::path old_ledger = dir / "old_ledger.db";
        check(seed_sqlite(old_ledger,
                          "CREATE TABLE prompt_receipt(trace_id INTEGER, prompt_id TEXT, "
                          "receipt_id TEXT, status TEXT);"
                          "INSERT INTO prompt_receipt VALUES(1,'p-old','r-o','DONE');"),
              "the legacy ledger fixture is seeded");
        const RunResult old =
            run({"memory", "traceability", "--db", old_ledger.string()});
        check(cluster_line(old.output, "p-old").find("verified=UNVERIFIED") !=
                  std::string::npos,
              "a ledger without signature columns is UNVERIFIED, never VERIFIED",
              cluster_line(old.output, "p-old"));
        check(cluster_line(old.output, "p-old").find("verified=VERIFIED") ==
                  std::string::npos,
              "an unsigned ledger is never rendered as VERIFIED");
    }

    /* 3d. chain replay: a valid HMAC is not enough.  When a receipt carries
     * chain material (stored envelope digest + chain_parent + Lamport seq) the
     * independent verifier replays it; a broken parent or a tampered digest is
     * REFUTED even though the HMAC is valid, and a receipt with no chain
     * material is never chain-verified. */
    {
        const fs::path dir = scratch / "trace_chain";
        fs::create_directories(dir, ec);
        const fs::path key_file = dir / "operator.key";
        {
            std::ofstream key(key_file, std::ios::binary);
            key << std::string(64, 'a');
        }
        ::chmod(key_file.c_str(), 0600);

        const char*       prev_key = std::getenv("CYBER_OPERATOR_KEY_FILE");
        const bool        had_key  = prev_key != nullptr;
        const std::string prev_val = had_key ? std::string(prev_key) : std::string();
        ::setenv("CYBER_OPERATOR_KEY_FILE", key_file.c_str(), 1);

        auto cluster_line = [](const std::string& output, const std::string& id) {
            const std::string needle = "CLUSTER " + id + " ";
            const std::size_t at     = output.find(needle);
            if (at == std::string::npos) return std::string();
            const std::size_t end = output.find('\n', at);
            return output.substr(at, end == std::string::npos ? std::string::npos : end - at);
        };

        /* One trace receipt as metadata JSON.  The HMAC is always real (signed
         * over the canonical trace payload); `sha_override` lets a case keep a
         * valid MAC while lying about the envelope digest. */
        auto chain_meta = [&](const std::string& prompt, const std::string& receipt,
                              const std::string& status, const std::string& parent,
                              uint64_t lamport, const std::string& sha_override,
                              bool include_chain, std::string* sha_out = nullptr,
                              bool include_lamport = true) {
            const std::string payload =
                cyber::ingest::canonical_trace_receipt_payload(prompt, receipt, status);
            const auto env = cyber::auth::sign_envelope(payload, lamport);
            check(env.has_value(), "the operator key signs the chain receipt",
                  env.has_value() ? std::string() : env.error());
            cyber::metrology::ReceiptEnvelope ce;
            ce.id           = receipt;
            ce.producer     = "trace-ingest";
            ce.payload      = payload;
            ce.chain_parent = parent;
            const std::string sha =
                sha_override.empty() ? cyber::metrology::receipt_sha256(ce) : sha_override;
            if (sha_out != nullptr) *sha_out = sha;
            std::ostringstream out;
            out << "{\"prompt_id\":\"" << prompt << "\",\"receipt_id\":\"" << receipt
                << "\",\"receipt_status\":\"" << status << "\",\"receipt_hmac\":\""
                << (env.has_value() ? env->hmac_sha256_hex : std::string(64, '0'))
                << "\",\"receipt_key_id\":\"" << (env.has_value() ? env->key_id : "")
                << "\",\"receipt_hw_fingerprint\":\""
                << (env.has_value() ? env->hw_fingerprint : "") << "\"";
            /* A case may omit the key entirely to model an absent Lamport
             * sequence (the ledger's migrated NULL): the HMAC is still signed
             * at 0, which is what the reader feeds the verifier when absent. */
            if (include_lamport) out << ",\"receipt_lamport_seq\":" << lamport;
            if (include_chain) {
                out << ",\"receipt_sha256\":\"" << sha << "\",\"receipt_chain_parent\":\""
                    << parent << "\"";
            }
            out << "}";
            return out.str();
        };

        auto seed_one = [&](const fs::path& store, const std::string& metadata) {
            return seed_sqlite(
                store,
                "CREATE TABLE records(project_root TEXT, source TEXT, session_id TEXT, "
                "role TEXT, kind TEXT, ts_ms INTEGER, text TEXT, sha256 TEXT, "
                "metadata_json TEXT NOT NULL DEFAULT '{}');"
                "INSERT INTO records VALUES('/p','codex','s1','user','message',1000,'x','h1','" +
                    metadata + "');");
        };

        /* Several records in one store, in the given order. */
        auto seed_many = [&](const fs::path& store,
                             const std::vector<std::string>& metadata) {
            std::ostringstream sql;
            sql << "CREATE TABLE records(project_root TEXT, source TEXT, session_id TEXT, "
                   "role TEXT, kind TEXT, ts_ms INTEGER, text TEXT, sha256 TEXT, "
                   "metadata_json TEXT NOT NULL DEFAULT '{}');";
            long long ts = 1000;
            for (const std::string& md : metadata) {
                sql << "INSERT INTO records VALUES('/p','codex','s1','user','message',"
                    << ts << ",'x','h" << ts << "','" << md << "');";
                ts += 1000;
            }
            return seed_sqlite(store, sql.str());
        };

        /* valid chain: genesis parent, digest recomputes -> VERIFIED, chain ok */
        const fs::path ok_store = dir / "chain_ok.db";
        check(seed_one(ok_store, chain_meta("p-chain-ok", "r-c1", "DONE", "", 1, "", true)),
              "the valid chain fixture is seeded");
        const RunResult ok =
            run({"memory", "traceability", "--db", ok_store.string()});
        check(cluster_line(ok.output, "p-chain-ok").find("verified=VERIFIED") !=
                  std::string::npos,
              "a valid chained receipt is VERIFIED", cluster_line(ok.output, "p-chain-ok"));
        check(cluster_line(ok.output, "p-chain-ok").find("chain=ok") != std::string::npos,
              "a valid chained receipt reports chain=ok",
              cluster_line(ok.output, "p-chain-ok"));
        const RunResult ok_json =
            run({"memory", "traceability", "--db", ok_store.string(), "--json"});
        check(ok_json.output.find("\"chain\":\"ok\"") != std::string::npos,
              "--json reports chain ok", ok_json.output);
        check(ok_json.output.find("\"receipt_chain_ok\":1") != std::string::npos,
              "--json counts one chain-verified cluster", ok_json.output);

        /* broken parent: the digest is self-consistent (recomputed over the
         * wrong parent) and the HMAC is valid, so only the parent link fails. */
        const fs::path broken_store = dir / "chain_broken.db";
        const std::string wrong_parent(64, 'b');
        std::ostringstream broken_seed;
        broken_seed
            << "CREATE TABLE records(project_root TEXT, source TEXT, session_id TEXT, "
               "role TEXT, kind TEXT, ts_ms INTEGER, text TEXT, sha256 TEXT, "
               "metadata_json TEXT NOT NULL DEFAULT '{}');"
            << "INSERT INTO records VALUES('/p','codex','s1','user','message',1000,'broken',"
               "'h1','"
            << chain_meta("p-chain-broken", "r-c2", "DONE", wrong_parent, 2, "", true)
            << "'),('/p','codex','s1','user','message',2000,'envelope only','h2','"
            << chain_meta("p-envelope-only", "r-c5", "DONE", wrong_parent, 3, "", false)
            << "');";
        check(seed_sqlite(broken_store, broken_seed.str()),
              "the broken chain fixture is seeded");
        const RunResult broken =
            run({"memory", "traceability", "--db", broken_store.string()});
        check(cluster_line(broken.output, "p-chain-broken").find("verified=REFUTED") !=
                  std::string::npos,
              "a valid HMAC with a broken chain parent is REFUTED",
              cluster_line(broken.output, "p-chain-broken"));
        check(cluster_line(broken.output, "p-chain-broken").find("chain=RED:chain-broken") !=
                  std::string::npos,
              "the broken parent is a typed chain RED",
              cluster_line(broken.output, "p-chain-broken"));
        check(cluster_line(broken.output, "p-chain-broken").find("status=REFUTED") !=
                  std::string::npos,
              "the structural status is forced to REFUTED by the chain",
              cluster_line(broken.output, "p-chain-broken"));
        /* Negative control: the same HMAC-bearing receipt without chain
         * material passes on the envelope alone, which proves the REFUTED
         * above comes from the chain replay and not from the MAC. */
        check(cluster_line(broken.output, "p-envelope-only").find("verified=VERIFIED") !=
                  std::string::npos,
              "negative control: the envelope-only twin is VERIFIED",
              cluster_line(broken.output, "p-envelope-only"));

        /* tampered digest: valid HMAC, genesis parent, wrong stored sha */
        const fs::path tampered_store = dir / "chain_tampered.db";
        check(seed_one(tampered_store,
                       chain_meta("p-chain-tampered", "r-c3", "DONE", "", 1,
                                  std::string(64, 'c'), true)),
              "the tampered digest fixture is seeded");
        const RunResult tampered =
            run({"memory", "traceability", "--db", tampered_store.string()});
        check(cluster_line(tampered.output, "p-chain-tampered").find("verified=REFUTED") !=
                  std::string::npos,
              "a valid HMAC with a tampered payload digest is REFUTED",
              cluster_line(tampered.output, "p-chain-tampered"));
        check(cluster_line(tampered.output, "p-chain-tampered")
                      .find("chain=RED:chain-digest-mismatch") != std::string::npos,
              "the tampered digest is a typed chain RED",
              cluster_line(tampered.output, "p-chain-tampered"));

        /* no chain material: the envelope result is kept, but the chain is
         * typed absent and is never reported ok/verified. */
        const fs::path absent_store = dir / "chain_absent.db";
        check(seed_one(absent_store,
                       chain_meta("p-chain-absent", "r-c4", "DONE", "", 4, "", false)),
              "the chain-absent fixture is seeded");
        const RunResult absent =
            run({"memory", "traceability", "--db", absent_store.string()});
        check(cluster_line(absent.output, "p-chain-absent")
                      .find("chain=NODATA:chain-absent") != std::string::npos,
              "no chain material is typed NODATA:chain-absent",
              cluster_line(absent.output, "p-chain-absent"));
        check(cluster_line(absent.output, "p-chain-absent").find("chain=ok") ==
                  std::string::npos,
              "no chain material is never chain-verified",
              cluster_line(absent.output, "p-chain-absent"));
        const RunResult absent_json =
            run({"memory", "traceability", "--db", absent_store.string(), "--json"});
        check(absent_json.output.find("\"receipt_chain_ok\":0") != std::string::npos,
              "--json counts no chain-verified cluster without chain material",
              absent_json.output);
        check(absent_json.output.find("\"receipt_chain_absent\":1") != std::string::npos,
              "--json counts the chain-absent cluster", absent_json.output);

        /* 3e. Lamport presence.  SQL NULL / a missing metadata key is typed
         * absence, never sequence 0; a real 0 stays 0. */
        {
            /* (a) forward chain 1 -> 2 replays in order and verifies ok.  Each
             * receipt is its own prompt cluster (one prompt -> one receipt);
             * the parent link still forces the global replay order. */
            const fs::path seq_store = dir / "chain_seq.db";
            std::string    sha_s1;
            const std::string s1 =
                chain_meta("p-seq-1", "r-s1", "DONE", "", 1, "", true, &sha_s1);
            const std::string s2 =
                chain_meta("p-seq-2", "r-s2", "DONE", sha_s1, 2, "", true);
            check(seed_many(seq_store, {s1, s2}), "the ordered chain fixture is seeded");
            const RunResult seq =
                run({"memory", "traceability", "--db", seq_store.string()});
            check(cluster_line(seq.output, "p-seq-1").find("chain=ok") != std::string::npos &&
                      cluster_line(seq.output, "p-seq-2").find("chain=ok") !=
                          std::string::npos,
                  "a 1,2 Lamport chain replays in order and reports chain=ok",
                  seq.output);
            check(cluster_line(seq.output, "p-seq-2").find("verified=VERIFIED") !=
                      std::string::npos,
                  "the ordered chain verifies", cluster_line(seq.output, "p-seq-2"));

            /* (b) gap: sequence 1, then a receipt with no Lamport, then a
             * chain-absent receipt at 3.  The replayed gap follows 1, so it is
             * typed NODATA:lamport-absent:prev=1 - never a pass on prev=0. */
            const fs::path gap_store = dir / "chain_gap.db";
            std::string    sha_g1;
            const std::string g1 =
                chain_meta("p-gap-1", "r-g1", "DONE", "", 1, "", true, &sha_g1);
            const std::string g2 =
                chain_meta("p-gap-2", "r-g2", "DONE", sha_g1, 0, "",
                           true, nullptr, /*include_lamport=*/false);
            const std::string g3 =
                chain_meta("p-gap-3", "r-g3", "DONE", "", 3, "", false);
            check(seed_many(gap_store, {g1, g2, g3}), "the Lamport-gap fixture is seeded");
            const RunResult gap =
                run({"memory", "traceability", "--db", gap_store.string()});
            check(gap.output.find("NODATA:lamport-absent:prev=1") != std::string::npos,
                  "a gap after sequence 1 is NODATA:lamport-absent:prev=1", gap.output);
            check(cluster_line(gap.output, "p-gap-2").find("verified=VERIFIED") ==
                      std::string::npos,
                  "a Lamport gap is never VERIFIED", cluster_line(gap.output, "p-gap-2"));

            /* (c) ledger NULL vs a real 0 render differently in JSON. */
            const fs::path null_ledger = dir / "lamport_null.db";
            check(seed_sqlite(null_ledger,
                              "CREATE TABLE prompt_receipt(trace_id INTEGER, prompt_id TEXT, "
                              "receipt_id TEXT, status TEXT, receipt_lamport_seq INTEGER);"
                              "INSERT INTO prompt_receipt VALUES(1,'p-null','r-null','DONE',NULL);"
                              "INSERT INTO prompt_receipt VALUES(2,'p-zero','r-zero','DONE',0);"),
                  "the NULL-vs-0 ledger fixture is seeded");
            const RunResult lj = run(
                {"memory", "traceability", "--db", null_ledger.string(), "--json"});
            check(lj.output.find("\"receipt_id\":\"r-null\",\"receipt_status\":\"DONE\","
                                 "\"receipt_lamport_seq\":null") != std::string::npos,
                  "SQL NULL renders as JSON null (absent), not 0", lj.output);
            check(lj.output.find("\"receipt_id\":\"r-zero\",\"receipt_status\":\"DONE\","
                                 "\"receipt_lamport_seq\":0") != std::string::npos,
                  "a real 0 still renders as 0", lj.output);

            /* (d) absent sorts LAST.  The absent receipt is first on disk and
             * its parent is the sequence-2 receipt, so only an absent-last
             * order keeps the parent link intact and reports prev=2. */
            const fs::path sort_store = dir / "chain_sort.db";
            std::string    sha_b;
            const std::string sb =
                chain_meta("p-sort-b", "r-b", "DONE", "", 2, "", true, &sha_b);
            const std::string sa = chain_meta("p-sort-a", "r-a", "DONE", sha_b, 0, "",
                                             true, nullptr, /*include_lamport=*/false);
            check(seed_many(sort_store, {sa, sb}),
                  "the absent-sort fixture is seeded with the absent receipt first");
            const RunResult sort =
                run({"memory", "traceability", "--db", sort_store.string()});
            check(sort.output.find("NODATA:lamport-absent:prev=2") != std::string::npos,
                  "absent sorts last: it is judged after sequence 2", sort.output);
            /* (e) Negative control: the old reader (strtoull("") == 0) would
             * have sorted the absent receipt first, mismatched its parent
             * against genesis and produced RED:chain-broken instead. */
            check(sort.output.find("RED:chain-broken") == std::string::npos,
                  "negative control: absent was not treated as 0 and sorted first",
                  sort.output);
        }

        if (had_key) {
            ::setenv("CYBER_OPERATOR_KEY_FILE", prev_val.c_str(), 1);
        } else {
            ::unsetenv("CYBER_OPERATOR_KEY_FILE");
        }
    }

    /* 4. Negative controls: unknown input is rejected, not ignored. */
    {
        const RunResult unknown_flag = run({"--w3-not-a-real-flag"});
        check(unknown_flag.ran && unknown_flag.exit_code != 0,
              "unknown flag is rejected",
              "rc=" + std::to_string(unknown_flag.exit_code));
        check(unknown_flag.output.find("Usage:") != std::string::npos,
              "unknown flag prints usage");

        const RunResult unknown_cmd = run({"w3-not-a-command"});
        check(unknown_cmd.ran && unknown_cmd.exit_code != 0,
              "unknown subcommand is rejected",
              "rc=" + std::to_string(unknown_cmd.exit_code));
        check(unknown_cmd.output.find("Usage:") != std::string::npos,
              "unknown subcommand prints usage");
    }

    /* 5. Negative control for the static checker itself. */
    check(parsed.count("--w3-synthetic-orphan-flag") == 0,
          "the static checker does not accept a flag that exists nowhere");

    /* 6. CLI chat turn: one logical turn -> exactly one persisted answer row.
     * The projection is the conversation ledger the CLI itself writes, read
     * back through the library (no shell, no text matching). */
    {
        auto chat_rows = [&](const fs::path& chat_cwd) {
            cyber::control::ConversationStore store(
                (chat_cwd / ".cyber" / "conversation.db").string());
            const auto conv = store.most_recent_conversation();
            if (!conv) return std::vector<cyber::control::Turn>{};
            return store.history(*conv);
        };

        /* 6a. No provider configured: the turn is a typed NODATA answer and
         * still exactly one COMPLETE row after the operator turn. */
        {
            const fs::path chat_cwd = scratch / "chat_nodata";
            fs::remove_all(chat_cwd, ec);
            fs::create_directories(chat_cwd, ec);
            const RunResult chat = run_cli(
                bin, {"chat", "--new", "--no-stream", "what", "is", "the", "ring", "buffer"},
                chat_cwd, home, log);
            check(chat.ran && chat.exit_code == 0, "chat (no provider) exits 0",
                  "rc=" + std::to_string(chat.exit_code));
            const auto rows = chat_rows(chat_cwd);
            check(rows.size() == 2, "chat (no provider): operator + exactly one answer",
                  "rows=" + std::to_string(rows.size()));
            if (rows.size() == 2) {
                check(rows[1].role == cyber::control::Role::Controller,
                      "chat (no provider): the second row is the answer");
                check(rows[1].parent_id == rows[0].id,
                      "chat (no provider): the answer hangs off the operator turn");
                check(rows[1].status == "COMPLETE",
                      "chat (no provider): typed absence is a final COMPLETE row",
                      rows[1].status);
                check(rows[1].text.rfind("NODATA:", 0) == 0,
                      "chat (no provider): the answer is typed absence", rows[1].text);
            }
        }

        /* 6b. Provider configured but its key is absent: the answer is an
         * ERROR row carrying the typed reason, still exactly one row. */
        {
            const fs::path chat_cwd = scratch / "chat_error";
            fs::remove_all(chat_cwd, ec);
            fs::create_directories(chat_cwd / "config", ec);
            fs::create_directories(chat_cwd / ".cyber", ec);
            {
                std::ofstream mag(chat_cwd / ".cyber" / "mag.json",
                                  std::ios::binary | std::ios::trunc);
                mag << "{\"schema\":\"cyber.mag.v1\",\"nodes\":[{\"id\":\"ring-buffer\","
                       "\"name\":\"Ring Buffer\",\"kind\":\"Component\"}],\"edges\":[]}";
            }
            {
                std::ofstream out(chat_cwd / "config" / "providers.toml",
                                  std::ios::binary | std::ios::trunc);
                out << "[[provider]]\n"
                    << "name = \"b67-no-key\"\n"
                    << "kind = \"openai_compatible\"\n"
                    << "base_url = \"http://127.0.0.1:9/v1\"\n"
                    << "api_key_env = \"CYBER_B67_DEFINITELY_UNSET\"\n"
                    << "model_ids = [\"mock-model\"]\n"
                    << "enabled = true\n";
            }
            ::unsetenv("CYBER_B67_DEFINITELY_UNSET");
            const RunResult chat = run_cli(
                bin, {"chat", "--new", "--no-stream", "what", "is", "the", "ring", "buffer"},
                chat_cwd, home, log);
            check(chat.ran && chat.exit_code == 0, "chat (no key) exits 0",
                  "rc=" + std::to_string(chat.exit_code));
            const auto rows = chat_rows(chat_cwd);
            check(rows.size() == 2, "chat (no key): operator + exactly one answer",
                  "rows=" + std::to_string(rows.size()));
            if (rows.size() == 2) {
                check(rows[1].status == "ERROR", "chat (no key): the answer row is ERROR",
                      rows[1].status);
                check(rows[1].text.find("NODATA:") == 0,
                      "chat (no key): the answer keeps its typed reason", rows[1].text);
            }
        }
    }

    /* 6. REQ-31-13: the shell-mediated probes inside self-check run through a
     * sanitized spawn. A fake `nm` records the environment of the child that
     * self-check's pipeline-wiring probe spawns: a parent SKIP_* must be gone,
     * a control variable must survive. */
    {
        const fs::path env_bin = scratch / "env_bin";
        fs::create_directories(env_bin, ec);
        const fs::path env_log = scratch / "nm_child_env.txt";
        fs::remove(env_log, ec);
        {
            std::ofstream out(env_bin / "nm", std::ios::binary | std::ios::trunc);
            out << "#!/bin/sh\n"
                << "env > '" << env_log.string() << "'\n"
                << "echo 'AutonomousPipeline::run_cycle'\n";
        }
        (void)::chmod((env_bin / "nm").c_str(), 0755);

        const char* old_path = std::getenv("PATH");
        const std::string saved_path = old_path != nullptr ? old_path : "";
        ::setenv("PATH", (env_bin.string() + ":" + saved_path).c_str(), 1);
        ::setenv("SKIP_FOO", "1", 1);
        ::setenv("W7_CONTROL", "present", 1);

        const RunResult self_check = run({"self-check", "--json"});

        ::unsetenv("SKIP_FOO");
        ::unsetenv("W7_CONTROL");
        ::setenv("PATH", saved_path.c_str(), 1);

        std::string child_env;
        {
            std::ifstream in(env_log, std::ios::binary);
            std::ostringstream oss;
            oss << in.rdbuf();
            child_env = oss.str();
        }
        check(self_check.ran, "self-check ran");
        check(!child_env.empty(), "the nm child of self-check ran");
        check(child_env.rfind("SKIP_FOO=", 0) != 0 &&
                  child_env.find("\nSKIP_FOO=") == std::string::npos,
              "the nm child does not inherit SKIP_FOO");
        check(child_env.find("W7_CONTROL=present") != std::string::npos,
              "the nm child keeps the control variable");
    }

    /* 7. cyber lattice repair: dry-run is a read-only diagnosis; --apply is the
     * daemon's quarantine + recovered-generation checkpoint. */
    {
        const fs::path dir = scratch / "lattice_repair";
        fs::remove_all(dir, ec);
        fs::create_directories(dir / ".cyber", ec);
        const fs::path journal = dir / ".cyber" / "lattice_journal.log";
        check(write_valid_journal(journal, 3), "lattice: fixture journal written");
        const auto valid_bytes = fs::file_size(journal, ec);

        /* A valid journal is a no-op in both modes. */
        const RunResult clean_dry = run({"lattice", "repair", "--repo", dir.string()});
        check(clean_dry.ran && clean_dry.exit_code == 0,
              "lattice repair (clean, dry-run) exits 0",
              "rc=" + std::to_string(clean_dry.exit_code) + " out=" + clean_dry.output);
        check(clean_dry.output.find("status=OK") != std::string::npos,
              "lattice repair (clean, dry-run) reports OK", clean_dry.output);
        check(quarantine_count(dir / ".cyber", journal.filename().string()) == 0,
              "lattice repair (clean, dry-run) quarantines nothing");
        check(fs::file_size(journal, ec) == valid_bytes,
              "lattice repair (clean, dry-run) keeps the journal byte count");

        const RunResult clean_apply =
            run({"lattice", "repair", "--repo", dir.string(), "--apply"});
        check(clean_apply.ran && clean_apply.exit_code == 0,
              "lattice repair (clean, --apply) exits 0",
              "rc=" + std::to_string(clean_apply.exit_code) + " out=" + clean_apply.output);
        check(quarantine_count(dir / ".cyber", journal.filename().string()) == 0,
              "lattice repair (clean, --apply) quarantines nothing");
        check(fs::file_size(journal, ec) == valid_bytes,
              "lattice repair (clean, --apply) keeps the journal byte count");

        /* A divergent COPY (never the live journal) is diagnosed read-only. */
        const fs::path copy = dir / "divergent_journal.log";
        fs::copy_file(journal, copy, fs::copy_options::overwrite_existing, ec);
        check(corrupt_second_record(copy), "lattice: divergent fixture corrupted");
        const auto divergent_bytes = fs::file_size(copy, ec);

        const RunResult div_dry = run({"lattice", "repair", "--journal", copy.string()});
        check(div_dry.ran && div_dry.exit_code == 3,
              "lattice repair (divergent, dry-run) exits 3",
              "rc=" + std::to_string(div_dry.exit_code) + " out=" + div_dry.output);
        check(div_dry.output.find("RED-CORRUPT-MIDDLE") != std::string::npos,
              "lattice repair (divergent, dry-run) reports the typed reason",
              div_dry.output);
        check(div_dry.output.find(".divergent-") != std::string::npos,
              "lattice repair (divergent, dry-run) reports the would-be quarantine path",
              div_dry.output);
        check(div_dry.output.find("quarantined=no") != std::string::npos,
              "lattice repair (divergent, dry-run) reports no quarantine", div_dry.output);
        check(report_u64(div_dry.output, "recovered-generation=") > 0,
              "lattice repair (divergent, dry-run) reports the recovered generation",
              div_dry.output);
        check(quarantine_count(dir, copy.filename().string()) == 0,
              "lattice repair (divergent, dry-run) quarantines nothing");
        check(fs::file_size(copy, ec) == divergent_bytes,
              "lattice repair (divergent, dry-run) preserves the journal bytes");

        const RunResult div_json =
            run({"lattice", "repair", "--journal", copy.string(), "--json"});
        check(div_json.ran && div_json.exit_code == 3 &&
                  div_json.output.find("\"status\":\"RED-CORRUPT-MIDDLE\"") !=
                      std::string::npos &&
                  div_json.output.find("\"quarantined\":false") != std::string::npos &&
                  div_json.output.find("\"quarantine_path\":\"") != std::string::npos,
              "lattice repair (divergent, --json) emits the typed machine report",
              div_json.output);

        /* --apply archives the journal intact and checkpoints the prefix. */
        const RunResult div_apply =
            run({"lattice", "repair", "--journal", copy.string(), "--apply"});
        check(div_apply.ran && div_apply.exit_code == 0,
              "lattice repair (divergent, --apply) recovers",
              "rc=" + std::to_string(div_apply.exit_code) + " out=" + div_apply.output);
        check(div_apply.output.find("quarantined=yes") != std::string::npos,
              "lattice repair (--apply) reports the quarantine", div_apply.output);
        check(report_u64(div_apply.output, "recovered-generation=") > 0,
              "lattice repair (--apply) reports the recovered generation",
              div_apply.output);
        check(!fs::exists(copy, ec),
              "lattice repair (--apply) retires the live journal path");
        const std::vector<fs::path> archived = quarantine_entries(dir, copy.filename().string());
        check(archived.size() == 1, "lattice repair (--apply) archives exactly one journal",
              "count=" + std::to_string(archived.size()));
        if (archived.size() == 1) {
            check(fs::file_size(archived[0], ec) == divergent_bytes,
                  "lattice repair (--apply) preserves every archived byte",
                  "archived=" + std::to_string(fs::file_size(archived[0], ec)) +
                      " original=" + std::to_string(divergent_bytes));
        }
    }

    /* 8. cyber contracts verify: probe executable gate + BUILD_DIR pass-through.
     *
     * Negative control for the gate: under the old `/bin/sh -c <probe>` spawn an
     * EMPTY file is a valid shell script that exits 0, so the old code returned
     * `PASS` (or `PASS:not-fingerprinted` with --require-fresh-sha) and the
     * trailing `touch` in the probe string ran.  The assertions below require
     * the typed refusal AND the absence of the marker file, so they cannot pass
     * under that fallback. */
    {
        const fs::path dir = scratch / "contracts_probe";
        fs::remove_all(dir, ec);
        fs::create_directories(dir / "build_private", ec);
        auto write = [](const fs::path& p, const std::string& text, bool executable) {
            {
                std::ofstream out(p, std::ios::binary);
                out << text;
            }
            if (executable) {
                std::error_code ignore;
                fs::permissions(p, fs::perms::owner_all, fs::perm_options::add, ignore);
            }
        };

        const fs::path marker = dir / "empty_was_spawned.marker";
        const fs::path empty_probe = dir / "empty_probe.sh";
        write(empty_probe, "", /*executable=*/true); // zero bytes, +x
        const std::string empty_argv = empty_probe.string() + " ; touch " + marker.string();
        const RunResult empty = run({"contracts", "verify", "--probe", empty_argv});
        check(empty.ran && empty.exit_code == 3,
              "contracts --probe: zero-byte probe is refused typed (exit 3)",
              "rc=" + std::to_string(empty.exit_code) + " out=" + empty.output);
        check(empty.output.find("NODATA:probe-artifact-invalid:") != std::string::npos &&
                  empty.output.find("zero-byte") != std::string::npos,
              "contracts --probe: zero-byte refusal names size=0", empty.output);
        check(empty.output.find("PASS") == std::string::npos,
              "contracts --probe: zero-byte probe is never PASS", empty.output);
        check(!fs::exists(marker, ec),
              "contracts --probe: zero-byte probe was never spawned");

        const fs::path valid_script = dir / "valid_probe.sh";
        const fs::path valid_marker = dir / "valid_ran.marker";
        write(valid_script, "#!/bin/sh\ntouch " + valid_marker.string() + "\nexit 0\n",
              /*executable=*/true);
        const RunResult valid =
            run({"contracts", "verify", "--probe", valid_script.string()});
        check(valid.ran && valid.exit_code == 0 &&
                  valid.output.find("outcome PASS") != std::string::npos,
              "contracts --probe: a valid non-empty script still runs",
              "rc=" + std::to_string(valid.exit_code) + " out=" + valid.output);
        check(fs::exists(valid_marker, ec),
              "contracts --probe: the valid script actually executed");

        const RunResult unfp = run({"contracts", "verify", "--require-fresh-sha",
                                    "--probe", valid_script.string()});
        check(unfp.ran && unfp.exit_code == 3 &&
                  unfp.output.find("NODATA:not-fingerprinted") != std::string::npos,
              "contracts --probe: un-fingerprinted probe is NODATA, never PASS",
              "rc=" + std::to_string(unfp.exit_code) + " out=" + unfp.output);

        /* Private BUILD_DIR: a valid runner in build_private without a depfile
         * is typed NODATA:depfile-missing, and the resolved dir is reported. */
        const fs::path private_build = dir / "build_private";
        write(private_build / "test_agent_db_ingest", "#!/bin/sh\nexit 0\n",
              /*executable=*/true);
        const RunResult private_audit = run({"contracts", "verify", "--require-fresh-sha",
                                             "--build-dir", private_build.string()});
        check(private_audit.ran,
              "contracts --require-fresh-sha --build-dir ran",
              "rc=" + std::to_string(private_audit.exit_code));
        check(private_audit.output.find("PROBE-BUILD-DIR " + private_build.string()) !=
                  std::string::npos,
              "contracts: the private BUILD_DIR is passed to the freshness audit",
              private_audit.output);
        check(private_audit.output.find("NODATA:depfile-missing:") != std::string::npos,
              "contracts: a missing depfile in BUILD_DIR is typed NODATA",
              private_audit.output);

        /* --exec gate: the same zero-byte runner at the DEFAULT <cwd>/build
         * path.  The old loop would spawn it through /bin/sh and read exit 0
         * as PASS for CW_30_01. */
        const fs::path exec_cwd = dir / "exec_cwd";
        fs::create_directories(exec_cwd / "build", ec);
        write(exec_cwd / "build" / "test_agent_db_ingest", "", /*executable=*/true);
        const RunResult exec_json = run_cli(
            bin, {"contracts", "verify", "--exec", "--json", "--timeout-ms", "300"},
            exec_cwd, home, log);
        check(exec_json.ran && exec_json.exit_code != 0,
              "contracts --exec: invalid probe binaries are a non-zero run",
              "rc=" + std::to_string(exec_json.exit_code));
        check(exec_json.output.find("CW_30_01:NODATA:probe-artifact-invalid") !=
                  std::string::npos,
              "contracts --exec: zero-byte canonical probe is refused typed",
              exec_json.output);
        check(exec_json.output.find("CW_30_01:PASS") == std::string::npos,
              "contracts --exec: zero-byte canonical probe is never PASS",
              exec_json.output);
    }

    /* 6. `research run --campaign`: an unknown campaign is typed NODATA and
     * starts nothing; --create persists the record and receipt; a rerun
     * resumes the campaign checkpoint. */
    {
        const fs::path dir = scratch / "research_campaign";
        fs::create_directories(dir / "plans", ec);
        {
            std::ofstream plan(dir / "plans" / "00-master.md");
            plan << "# Master architecture\n## L0 control plane\n";
        }
        const fs::path campaign = dir / ".cyber" / "research" / "campaigns" / "cli_campaign";

        const RunResult unknown = run({"research", "run", "--campaign", "cli_campaign",
                                       "--repo", dir.string(), "--json"});
        check(unknown.ran && unknown.exit_code == 3,
              "research run: an unknown campaign exits 3",
              "rc=" + std::to_string(unknown.exit_code) + " out=" + unknown.output);
        check(unknown.output.find("\"ok\":false") != std::string::npos &&
                  unknown.output.find("NODATA:unknown-campaign:cli_campaign") !=
                      std::string::npos,
              "research run: an unknown campaign is typed NODATA",
              unknown.output);
        check(!fs::exists(campaign / "dag.db", ec),
              "research run: an unknown campaign never starts a DAG");

        const RunResult created = run({"research", "run", "--campaign", "cli_campaign",
                                       "--focus", "architecture", "--create", "--repo",
                                       dir.string(), "--json"});
        check(created.ran && created.exit_code == 0,
              "research run --create exits 0",
              "rc=" + std::to_string(created.exit_code) + " out=" + created.output);
        check(created.output.find("\"campaign\":\"cli_campaign\"") != std::string::npos &&
                  created.output.find("\"dag_resumed\":false") != std::string::npos,
              "research run --json reports the campaign shape", created.output);
        check(created.output.find("NODATA:focus-not-consumed") != std::string::npos,
              "research run: an unconsumed focus is typed NODATA", created.output);
        check(fs::exists(campaign / "campaign.kv", ec),
              "research run --create writes the campaign record");
        check(fs::exists(campaign / "receipt.kv", ec),
              "research run --create writes the campaign receipt");

        const RunResult rerun = run({"research", "run", "--campaign", "cli_campaign",
                                     "--repo", dir.string(), "--json"});
        check(rerun.ran && rerun.exit_code == 0,
              "research run: a campaign rerun exits 0",
              "rc=" + std::to_string(rerun.exit_code) + " out=" + rerun.output);
        check(rerun.output.find("\"dag_resumed\":true") != std::string::npos,
              "research run: a campaign rerun resumes its checkpoint", rerun.output);
    }

    /* 7. Plan 32-38 CLI verbs: sheaf check, governor status, mathlab canary. */
    {
        const fs::path sheaf_dir = scratch / "sheaf_repo";
        fs::create_directories(sheaf_dir / "include", ec);
        fs::create_directories(sheaf_dir / "src", ec);
        {
            std::ofstream hdr(sheaf_dir / "include" / "api.hpp");
            hdr << "int compute(int x);\n";
            std::ofstream src(sheaf_dir / "src" / "api.cpp");
            src << "#include \"api.hpp\"\nint compute(int x) { return x + 1; }\n";
        }
        const RunResult sheaf_ok =
            run({"sheaf", "check", "--repo", sheaf_dir.string(), "--json"});
        check(sheaf_ok.ran && sheaf_ok.exit_code == 0,
              "sheaf check --json exits 0 on clean repo", sheaf_ok.output);
        check(sheaf_ok.output.find("\"dim_h0\":") != std::string::npos &&
                  sheaf_ok.output.find("\"dim_h1\":0") != std::string::npos &&
                  sheaf_ok.output.find("\"euler_verified\":true") != std::string::npos &&
                  sheaf_ok.output.find("\"receipt_sha256\":\"") != std::string::npos,
              "sheaf check --json reports cohomology, euler_verified, and sha256",
              sheaf_ok.output);

        const RunResult sheaf_missing =
            run({"sheaf", "check", "--repo", (scratch / "does_not_exist").string(), "--json"});
        check(sheaf_missing.ran && sheaf_missing.exit_code != 0 &&
                  sheaf_missing.output.find("NODATA:repo-missing") != std::string::npos,
              "sheaf check fails closed with NODATA:repo-missing", sheaf_missing.output);

        const RunResult gov = run({"governor", "status", "--json"});
        check(gov.ran && gov.exit_code == 0 &&
                  gov.output.find("\"measurement_gate\"") != std::string::npos &&
                  gov.output.find("\"tuning_enabled\":false") != std::string::npos &&
                  gov.output.find("\"missing_count\":4") != std::string::npos &&
                  gov.output.find("\"frozen_env\":false") != std::string::npos,
              "governor status --json reports config, freeze state, and gate", gov.output);

        ::setenv("CYBER_HOMEOSTASIS_FROZEN", "1", 1);
        const RunResult gov_frozen = run({"governor", "status", "--json"});
        ::unsetenv("CYBER_HOMEOSTASIS_FROZEN");
        check(gov_frozen.ran && gov_frozen.exit_code == 0 &&
                  gov_frozen.output.find("\"frozen_env\":true") != std::string::npos,
              "governor status reflects CYBER_HOMEOSTASIS_FROZEN=1", gov_frozen.output);

        const RunResult mathlab = run({"mathlab", "canary", "--json"});
        check(mathlab.ran && mathlab.exit_code == 0 &&
                  mathlab.output.find("\"ok\":true") != std::string::npos &&
                  mathlab.output.find("\"planner_canary\":true") != std::string::npos &&
                  mathlab.output.find("\"temper_ok\":true") != std::string::npos &&
                  mathlab.output.find("\"energy_parity_ok\":true") != std::string::npos &&
                  mathlab.output.find("\"temper_receipt_sha256\":\"") != std::string::npos,
              "mathlab canary --json passes planner, parity, and tempering", mathlab.output);
    }

    /* 8. Plan 42 LM Studio purge: retired setup/lmstudio CLI paths fail closed
     * typed NODATA:lmstudio-archived and write no active legacy configs, and
     * the autonomous pipeline refuses a legacy .cyber/lmstudio*.toml/json. */
    {
        const fs::path lm_dir = scratch / "plan42_lmstudio";
        fs::remove_all(lm_dir, ec);
        fs::create_directories(lm_dir, ec);

        const RunResult setup_lms = run_cli(
            bin,
            {"setup", "lmstudio", "--repo", lm_dir.string(), "--url",
             "http://127.0.0.1:4321/v1"},
            lm_dir, home, log);
        check(setup_lms.ran && setup_lms.exit_code == 3,
              "setup lmstudio fails closed with exit 3",
              "rc=" + std::to_string(setup_lms.exit_code) + " out=" + setup_lms.output);
        check(setup_lms.output.find("NODATA:lmstudio-archived") != std::string::npos,
              "setup lmstudio prints typed NODATA:lmstudio-archived", setup_lms.output);
        check(!fs::exists(lm_dir / ".cyber" / "lmstudio.toml", ec) &&
                  !fs::exists(lm_dir / ".cyber" / "lmstudio_mcp.json", ec) &&
                  !fs::exists(lm_dir / ".cyber" / "substrate.toml", ec),
              "setup lmstudio writes no active legacy config under .cyber");

        const RunResult setup_bad = run_cli(
            bin,
            {"setup", "lmstudio", "--repo", lm_dir.string(), "--url",
             "http://10.1.2.3:1234/v1"},
            lm_dir, home, log);
        check(setup_bad.ran && setup_bad.exit_code == 2 &&
                  setup_bad.output.find("EDENY_NON_LOOPBACK") != std::string::npos,
              "setup lmstudio still refuses non-loopback before any write",
              "rc=" + std::to_string(setup_bad.exit_code) + " out=" + setup_bad.output);
        check(!fs::exists(lm_dir / ".cyber" / "lmstudio.toml", ec),
              "non-loopback setup lmstudio writes no active legacy config");

        const RunResult lms_probe =
            run_cli(bin, {"lmstudio", "probe"}, lm_dir, home, log);
        check(lms_probe.ran && lms_probe.exit_code == 3 &&
                  lms_probe.output.find("NODATA:lmstudio-archived") != std::string::npos,
              "lmstudio probe fails closed typed without loading active config",
              "rc=" + std::to_string(lms_probe.exit_code) + " out=" + lms_probe.output);

        const RunResult lms_setup = run_cli(
            bin, {"lmstudio", "setup", "--repo", lm_dir.string()}, lm_dir, home, log);
        check(lms_setup.ran && lms_setup.exit_code == 3 &&
                  lms_setup.output.find("NODATA:lmstudio-archived") != std::string::npos,
              "lmstudio setup fails closed typed and writes no active legacy config",
              "rc=" + std::to_string(lms_setup.exit_code) + " out=" + lms_setup.output);
        check(!fs::exists(lm_dir / ".cyber" / "lmstudio.toml", ec) &&
                  !fs::exists(lm_dir / ".cyber" / "lmstudio_mcp.json", ec),
              "lmstudio commands leave active legacy config absent");
        check(help.output.find("NODATA:lmstudio-archived") != std::string::npos,
              "help advertises the retired LM Studio typed status", help.output);

        const fs::path pipe_dir = scratch / "plan42_pipeline_legacy";
        fs::remove_all(pipe_dir, ec);
        fs::create_directories(pipe_dir / ".cyber", ec);
        fs::create_directories(pipe_dir / "src", ec);
        const fs::path legacy = pipe_dir / ".cyber" / "lmstudio.toml";
        const std::string legacy_text =
            "[transport]\n"
            "route_kind = \"local-http\"\n"
            "base_url = \"http://127.0.0.1:1234/v1\"\n";
        {
            std::ofstream out(legacy, std::ios::binary | std::ios::trunc);
            out << legacy_text;
        }
        cyber::pipeline::PipelineConfig cfg;
        cfg.repo_root = pipe_dir.string();
        cfg.db_path = (pipe_dir / ".cyber" / "cyber.db").string();
        cfg.project_id = "plan42_legacy_config";
        cyber::pipeline::AutonomousPipeline pipeline(cfg);
        cyber::pipeline::CycleRequest req;
        req.plan_id = "PLAN-42";
        req.target_file = "src/missing.cpp";
        req.target_symbol = "target_fn";
        const cyber::pipeline::CycleResult res = pipeline.run_cycle(req);
        check(res.error_message == "NODATA:lmstudio-archived",
              "pipeline with legacy .cyber/lmstudio.toml returns typed NODATA",
              res.error_message);
        check(!res.sealed && !res.lmstudio_live_used,
              "pipeline legacy refusal is not sealed and never uses live LM Studio");
        check(std::find(res.nodata_reasons.begin(), res.nodata_reasons.end(),
                        "NODATA:lmstudio-archived") != res.nodata_reasons.end(),
              "pipeline legacy refusal records NODATA:lmstudio-archived");
        check(read_text(legacy) == legacy_text,
              "pipeline never reads or rewrites the archived-path legacy config");
        check(!fs::exists(pipe_dir / ".cyber" / "lmstudio_mcp.json", ec),
              "pipeline writes no active lmstudio_mcp.json");

        const fs::path mcp_dir = scratch / "plan42_pipeline_legacy_mcp";
        fs::remove_all(mcp_dir, ec);
        fs::create_directories(mcp_dir / ".cyber", ec);
        const fs::path legacy_mcp = mcp_dir / ".cyber" / "lmstudio_mcp.json";
        {
            std::ofstream out(legacy_mcp, std::ios::binary | std::ios::trunc);
            out << "{}";
        }
        cyber::pipeline::PipelineConfig mcp_cfg;
        mcp_cfg.repo_root = mcp_dir.string();
        mcp_cfg.db_path = (mcp_dir / ".cyber" / "cyber.db").string();
        mcp_cfg.project_id = "plan42_legacy_mcp";
        cyber::pipeline::AutonomousPipeline mcp_pipeline(mcp_cfg);
        const cyber::pipeline::CycleResult mcp_res = mcp_pipeline.run_cycle(req);
        check(mcp_res.error_message == "NODATA:lmstudio-archived" && !mcp_res.sealed,
              "pipeline with legacy .cyber/lmstudio_mcp.json fails closed typed",
              mcp_res.error_message);
    }

    std::printf("cyber_cli checks=%d failures=%d help_flags=%zu parsed_flags=%zu\n",
                g_checks, g_failures, help_flags.size(), parsed.size());
    return g_failures == 0 ? 0 : 1;
}
