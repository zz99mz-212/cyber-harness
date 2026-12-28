/* Plan 19 §17 / Plan 20 §2.8 LSP client + pool tests (standalone main; no
 * build-file edits).
 *
 * A mock LSP server runs in-process over socketpair() and speaks
 * initialize / initialized / didOpen / definition / references / shutdown.
 * It can answer a chosen method with malformed JSON, a delayed response, a
 * JSON-RPC error, or an oversized declared Content-Length.
 *
 * The unit paths use the mock.  One integration test additionally starts a real
 * clangd against a real compile database when both are present, and prints a
 * typed NODATA and skips otherwise (never hangs).
 */

#include "cyber/lsp_client.hpp"
#include "cyber/sandbox.hpp"

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <memory>
#include <signal.h>
#include <string>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

using cyber::kg::LspClient;
using cyber::kg::LspError;
using cyber::kg::LspLocation;
using cyber::kg::LspPool;

namespace {

/* A sanitizer runtime reserves a huge shadow address range (ASan ~16 TiB,
 * TSan even more), so a tight RLIMIT_AS kills the child before main.  The
 * address-space probe is therefore skipped under a sanitizer with a typed
 * NODATA, while the default build keeps exercising the real cap. */
#if defined(__SANITIZE_ADDRESS__)
#define CYBER_RLIMIT_AS_NODATA "NODATA:rlimit-as-incompatible-with-asan"
#elif defined(__SANITIZE_THREAD__)
#define CYBER_RLIMIT_AS_NODATA "NODATA:rlimit-as-incompatible-with-tsan"
#endif

int g_failures = 0;
int g_checks = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        ++g_checks;                                                              \
        if (!(cond)) {                                                           \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            ++g_failures;                                                        \
        }                                                                        \
    } while (0)

std::string extract_field(const std::string& body, const char* key) {
    const std::string needle = std::string("\"") + key + "\":";
    size_t p = body.find(needle);
    if (p == std::string::npos) return {};
    p += needle.size();
    while (p < body.size() && (body[p] == ' ' || body[p] == '\t')) ++p;
    if (p < body.size() && body[p] == '"') {
        const size_t start = ++p;
        while (p < body.size() && body[p] != '"') ++p;
        return body.substr(start, p - start);
    }
    const size_t start = p;
    while (p < body.size() && body[p] != ',' && body[p] != '}') ++p;
    return body.substr(start, p - start);
}

class MockLspServer {
public:
    enum class Mode { Normal, MalformedJson, Delayed, ErrorResponse, Oversized };

    explicit MockLspServer(Mode mode = Mode::Normal,
                           std::string bad_method = "textDocument/definition")
        : mode_(mode), bad_method_(std::move(bad_method)) {
        int sv[2] = {-1, -1};
        if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
            std::perror("socketpair");
            std::abort();
        }
        client_fd_ = sv[0];
        server_fd_ = sv[1];
        thread_    = std::thread([this] { run(); });
    }

    ~MockLspServer() { stop_and_join(); }

    MockLspServer(const MockLspServer&)            = delete;
    MockLspServer& operator=(const MockLspServer&) = delete;

    int release_client_fd() {
        const int fd = client_fd_;
        client_fd_   = -1;
        return fd;
    }

    void stop_and_join() {
        if (thread_.joinable()) {
            stop_.store(true);
            ::shutdown(server_fd_, SHUT_RDWR);
            thread_.join();
        }
        if (server_fd_ >= 0) {
            ::close(server_fd_);
            server_fd_ = -1;
        }
        if (client_fd_ >= 0) {
            ::close(client_fd_);
            client_fd_ = -1;
        }
    }

private:
    void run() {
        std::string buf;
        char        tmp[4096];
        while (!stop_.load()) {
            const ssize_t n = ::recv(server_fd_, tmp, sizeof tmp, 0);
            if (n <= 0) break;
            buf.append(tmp, static_cast<size_t>(n));
            for (;;) {
                const size_t header_end = buf.find("\r\n\r\n");
                if (header_end == std::string::npos) break;
                const size_t body_start = header_end + 4;
                size_t content_length = 0;
                const std::string header = buf.substr(0, header_end);
                const size_t p = header.find("Content-Length:");
                if (p != std::string::npos) {
                    content_length = static_cast<size_t>(
                        std::strtoul(header.c_str() + p + 15, nullptr, 10));
                }
                if (buf.size() < body_start + content_length) break;
                std::string body = buf.substr(body_start, content_length);
                buf.erase(0, body_start + content_length);
                if (!handle(body)) return;
            }
        }
    }

    bool send_all(const std::string& s) {
        size_t off = 0;
        while (off < s.size()) {
            const ssize_t n =
                ::send(server_fd_, s.data() + off, s.size() - off, MSG_NOSIGNAL);
            if (n <= 0) return false;
            off += static_cast<size_t>(n);
        }
        return true;
    }

    bool send_frame(const std::string& body) {
        return send_all("Content-Length: " + std::to_string(body.size()) +
                        "\r\n\r\n" + body);
    }

    std::string result(const std::string& id, const std::string& result_json) const {
        return "{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"result\":" + result_json + "}";
    }

    std::string error(const std::string& id, int code, const std::string& msg) const {
        return "{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"error\":{\"code\":" +
               std::to_string(code) + ",\"message\":\"" + msg + "\"}}";
    }

    std::string definition_result() const {
        return "[{\"uri\":\"file:///proj/a.cpp\",\"range\":{\"start\":{\"line\":10,"
               "\"character\":4},\"end\":{\"line\":10,\"character\":10}}}]";
    }

    std::string references_result() const {
        return "[{\"uri\":\"file:///proj/a.cpp\",\"range\":{\"start\":{\"line\":3,"
               "\"character\":1},\"end\":{\"line\":3,\"character\":5}}},"
               "{\"uri\":\"file:///proj/b.cpp\",\"range\":{\"start\":{\"line\":7,"
               "\"character\":2},\"end\":{\"line\":7,\"character\":9}}}]";
    }

    std::string hover_result() const {
        return "{\"contents\":{\"kind\":\"markdown\",\"value\":\"int add(int a, int b)\"},"
               "\"range\":{\"start\":{\"line\":0,\"character\":4},"
               "\"end\":{\"line\":0,\"character\":7}}}";
    }

    std::string document_symbols_result() const {
        return "["
               "{\"name\":\"Widget\",\"kind\":5,"
               "\"range\":{\"start\":{\"line\":0,\"character\":0},"
               "\"end\":{\"line\":20,\"character\":0}},"
               "\"selectionRange\":{\"start\":{\"line\":0,\"character\":6},"
               "\"end\":{\"line\":0,\"character\":12}},"
               "\"children\":["
               "{\"name\":\"run\",\"kind\":6,"
               "\"range\":{\"start\":{\"line\":4,\"character\":4},"
               "\"end\":{\"line\":9,\"character\":5}},"
               "\"selectionRange\":{\"start\":{\"line\":4,\"character\":9},"
               "\"end\":{\"line\":4,\"character\":12}}}]},"
               "{\"name\":\"free_fn\",\"kind\":12,"
               "\"range\":{\"start\":{\"line\":22,\"character\":0},"
               "\"end\":{\"line\":24,\"character\":1}},"
               "\"selectionRange\":{\"start\":{\"line\":22,\"character\":5},"
               "\"end\":{\"line\":22,\"character\":12}}}"
               "]";
    }

    bool handle(const std::string& body) {
        const std::string id     = extract_field(body, "id");
        const std::string method = extract_field(body, "method");

        if (method == "initialize") {
            send_frame(result(id,
                              "{\"capabilities\":{\"definitionProvider\":true,"
                              "\"referencesProvider\":true,"
                              "\"documentSymbolProvider\":true,\"hoverProvider\":true}}"));
            return true;
        }
        if (method == "initialized" || method == "textDocument/didOpen") return true;
        if (method == "exit") return false;
        if (method == "shutdown") {
            send_frame(result(id, "null"));
            return true;
        }

        if (method == bad_method_) {
            switch (mode_) {
                case Mode::MalformedJson:
                    send_frame("this is definitely not json");
                    return true;
                case Mode::Delayed:
                    std::this_thread::sleep_for(std::chrono::milliseconds(600));
                    send_frame(result(id, definition_result()));
                    return true;
                case Mode::ErrorResponse:
                    send_frame(error(id, -32601, "no definition"));
                    return true;
                case Mode::Oversized:
                    send_all("Content-Length: 10485760\r\n\r\n");
                    return true;
                case Mode::Normal: break;
            }
        }

        if (method == "textDocument/definition") {
            send_frame(result(id, definition_result()));
            return true;
        }
        if (method == "textDocument/references") {
            send_frame(result(id, references_result()));
            return true;
        }
        if (method == "textDocument/documentSymbol") {
            send_frame(result(id, document_symbols_result()));
            return true;
        }
        if (method == "textDocument/hover") {
            send_frame(result(id, hover_result()));
            return true;
        }
        if (!id.empty()) send_frame(error(id, -32601, "method not found"));
        return true;
    }

    Mode              mode_;
    std::string       bad_method_;
    int               client_fd_ = -1;
    int               server_fd_ = -1;
    std::atomic<bool> stop_{false};
    std::thread       thread_;
};

size_t count_fds() {
    DIR* d = ::opendir("/proc/self/fd");
    if (d == nullptr) return 0;
    size_t n = 0;
    while (::readdir(d) != nullptr) ++n;
    ::closedir(d);
    return n;
}

void test_handshake_definition_references() {
    MockLspServer mock;
    LspClient     client;
    std::string   err;

    CHECK(client.connected() == false);
    CHECK(client.connect_stream(mock.release_client_fd()));
    CHECK(client.connected());
    CHECK(client.initialize("file:///proj", &err));
    CHECK(err.empty());
    CHECK(client.last_error() == LspError::None);
    CHECK(client.did_open("file:///proj/a.cpp", "cpp", "int main() { return 0; }"));

    const std::vector<LspLocation> def = client.definition("file:///proj/a.cpp", 10, 4);
    CHECK(def.size() == 1);
    if (def.size() == 1) {
        CHECK(def[0].uri == "file:///proj/a.cpp");
        CHECK(def[0].line == 10);
        CHECK(def[0].character == 4);
    }

    const std::vector<LspLocation> refs = client.references("file:///proj/a.cpp", 10, 4);
    CHECK(refs.size() == 2);
    cyber::kg::LspHover hover;
    CHECK(client.hover("file:///proj/a.cpp", 0, 5, &hover));
    CHECK(client.last_error() == LspError::None);
    CHECK(hover.text.find("int add") != std::string::npos);
    CHECK(hover.has_range && hover.start_line == 0 && hover.start_character == 4);
    if (refs.size() == 2) {
        CHECK(refs[0].uri == "file:///proj/a.cpp");
        CHECK(refs[0].line == 3);
        CHECK(refs[0].character == 1);
        CHECK(refs[1].uri == "file:///proj/b.cpp");
        CHECK(refs[1].line == 7);
        CHECK(refs[1].character == 2);
    }

    CHECK(client.shutdown());
    CHECK(!client.connected());
    mock.stop_and_join();
}

void test_malformed_is_eprotocol() {
    MockLspServer mock(MockLspServer::Mode::MalformedJson);
    LspClient     client;
    std::string   err;
    CHECK(client.connect_stream(mock.release_client_fd()));
    CHECK(client.initialize("file:///proj", &err));

    const auto def = client.definition("file:///proj/a.cpp", 1, 1);
    CHECK(def.empty());
    CHECK(client.last_error() == LspError::Eprotocol);

    client.shutdown();
    mock.stop_and_join();
}

void test_delayed_is_etimeout() {
    MockLspServer mock(MockLspServer::Mode::Delayed);
    LspClient     client;
    std::string   err;
    client.set_timeout_ms(100);
    CHECK(client.timeout_ms() == 100);
    CHECK(client.connect_stream(mock.release_client_fd()));
    CHECK(client.initialize("file:///proj", &err));

    const auto def = client.definition("file:///proj/a.cpp", 1, 1);
    CHECK(def.empty());
    CHECK(client.last_error() == LspError::Etimeout);

    client.shutdown();
    mock.stop_and_join();
}

void test_error_is_eserver() {
    MockLspServer mock(MockLspServer::Mode::ErrorResponse);
    LspClient     client;
    std::string   err;
    CHECK(client.connect_stream(mock.release_client_fd()));
    CHECK(client.initialize("file:///proj", &err));

    const auto def = client.definition("file:///proj/a.cpp", 1, 1);
    CHECK(def.empty());
    CHECK(client.last_error() == LspError::Eserver);
    CHECK(client.last_error_message().find("no definition") != std::string::npos);

    client.shutdown();
    mock.stop_and_join();
}

void test_oversized_is_bounded() {
    MockLspServer mock(MockLspServer::Mode::Oversized);
    LspClient     client;
    std::string   err;
    client.set_max_message_bytes(1024);
    CHECK(client.max_message_bytes() == 1024);
    CHECK(client.connect_stream(mock.release_client_fd()));
    CHECK(client.initialize("file:///proj", &err));

    const auto def = client.definition("file:///proj/a.cpp", 1, 1);
    CHECK(def.empty());
    CHECK(client.last_error() == LspError::Eprotocol);
    CHECK(client.last_error_message().find("max_message_bytes") != std::string::npos);

    client.shutdown();
    mock.stop_and_join();
}

void test_stdio_fork_exec() {
    LspClient   client;
    std::string err;
    client.set_timeout_ms(500);
    /* /bin/true exits immediately: the fork/exec path is exercised without a
     * shell, and the failed handshake must be a typed transport error. */
    CHECK(client.connect_stdio("/bin/true", {}));
    CHECK(client.connected());
    CHECK(!client.initialize("file:///tmp", &err));
    CHECK(!err.empty());
    CHECK(client.last_error() == LspError::Etransport);
    CHECK(client.shutdown());
    CHECK(!client.connected());
}

void test_missing_program_is_transport() {
    LspClient   client;
    std::string err;
    client.set_timeout_ms(500);
    /* The child exec fails (exit 127); the handshake must fail typed, never
     * block forever, and shutdown must reap the child. */
    CHECK(client.connect_stdio("/nonexistent/cyber-lsp-server", {}));
    CHECK(client.connected());
    CHECK(!client.initialize("file:///tmp", &err));
    CHECK(!err.empty());
    CHECK(client.last_error() == LspError::Etransport);
    CHECK(client.shutdown());
    CHECK(!client.connected());
}

void test_requests_before_initialize_are_typed() {
    MockLspServer mock;
    LspClient     client;
    CHECK(client.connect_stream(mock.release_client_fd()));
    CHECK(client.definition("file:///proj/a.cpp", 1, 1).empty());
    CHECK(client.last_error() == LspError::Eprotocol);
    CHECK(client.document_symbols("file:///proj/a.cpp").empty());
    CHECK(client.last_error() == LspError::Eprotocol);
    CHECK(client.shutdown());
    mock.stop_and_join();
}

class PoolRig {
public:
    explicit PoolRig(size_t capacity) : pool(capacity) {
        pool.set_connector([this](const LspPool::ServerSpec&,
                                  std::string*) -> std::unique_ptr<LspClient> {
            int sv[2] = {-1, -1};
            if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return nullptr;
            peers.push_back(sv[1]);
            auto client = std::make_unique<LspClient>();
            if (!client->connect_stream(sv[0])) return nullptr;
            ++created;
            return client;
        });
    }

    ~PoolRig() {
        pool.clear();
        for (const int fd : peers) {
            if (fd >= 0) ::close(fd);
        }
    }

    LspPool           pool;
    std::vector<int>  peers;
    int               created = 0;
};

void test_pool_reuse_cap_and_eviction() {
    PoolRig rig(2);
    LspPool::ServerSpec spec;

    LspClient* a = rig.pool.acquire("a", spec);
    LspClient* b = rig.pool.acquire("b", spec);
    CHECK(a != nullptr);
    CHECK(b != nullptr);
    CHECK(rig.pool.size() == 2);
    CHECK(rig.pool.leased() == 2);

    /* Reuse leases the same client, it does not create another. */
    CHECK(rig.pool.acquire("a", spec) == a);
    CHECK(rig.pool.size() == 2);
    CHECK(rig.pool.leased() == 3);
    CHECK(rig.created == 2);

    rig.pool.release("a");
    rig.pool.release("a");
    rig.pool.release("b");
    CHECK(rig.pool.leased() == 0);

    /* Capacity is full: the least-recently-used unleased entry is evicted.
     * b was used before the second lease of a, so b is the victim. */
    LspClient* c = rig.pool.acquire("c", spec);
    CHECK(c != nullptr);
    CHECK(rig.pool.size() == 2);
    CHECK(!rig.pool.contains("b"));
    CHECK(rig.pool.contains("a"));
    CHECK(rig.pool.contains("c"));
    CHECK(rig.created == 3);

    /* Hard cap: with every entry leased a new key fails instead of growing. */
    CHECK(rig.pool.acquire("a", spec) != nullptr);
    CHECK(rig.pool.acquire("c", spec) != nullptr);
    std::string err;
    CHECK(rig.pool.acquire("d", spec, &err) == nullptr);
    CHECK(!err.empty());
    CHECK(rig.pool.size() == 2);
    CHECK(!rig.pool.evict("a")); /* leased sessions are not evictable */

    rig.pool.release("a");
    rig.pool.release("c");
    CHECK(rig.pool.evict("a"));
    CHECK(!rig.pool.contains("a"));
    CHECK(!rig.pool.evict("missing"));

    rig.pool.clear();
    CHECK(rig.pool.size() == 0);
}

void test_no_fd_leak_after_shutdown() {
    const size_t before = count_fds();
    {
        MockLspServer mock;
        LspClient     client;
        std::string   err;
        CHECK(client.connect_stream(mock.release_client_fd()));
        CHECK(client.initialize("file:///proj", &err));
        CHECK(client.did_open("file:///proj/a.cpp", "cpp", "x"));
        CHECK(client.definition("file:///proj/a.cpp", 0, 0).size() == 1);
        CHECK(client.shutdown());
        mock.stop_and_join();
    }
    const size_t after = count_fds();
    CHECK(before == after);
}

void test_document_symbols_flattened() {
    MockLspServer mock;
    LspClient     client;
    std::string   err;
    CHECK(client.connect_stream(mock.release_client_fd()));
    CHECK(client.initialize("file:///proj", &err));

    const auto syms = client.document_symbols("file:///proj/a.cpp");
    CHECK(client.last_error() == LspError::None);
    CHECK(syms.size() == 3);
    if (syms.size() == 3) {
        CHECK(syms[0].name == "Widget");
        CHECK(syms[0].kind == 5);
        CHECK(syms[0].selection_start_line == 0);
        CHECK(syms[0].selection_start_character == 6);
        CHECK(syms[0].end_line == 20);
        CHECK(syms[1].name == "run"); /* child flattened after its parent */
        CHECK(syms[1].kind == 6);
        CHECK(syms[1].start_line == 4);
        CHECK(syms[2].name == "free_fn");
        CHECK(syms[2].kind == 12);
        CHECK(syms[2].selection_start_line == 22);
    }

    CHECK(client.shutdown());
    mock.stop_and_join();
}

/* ------------------------------------------------- real clangd integration */

std::string find_clangd() {
    if (const char* env = std::getenv("CYBER_CLANGD"); env != nullptr && *env != '\0') {
        return env;
    }
    for (const char* candidate : {"/usr/lib/llvm-23/bin/clangd",
                                  "/home/linuxbrew/.linuxbrew/bin/clangd"}) {
        if (::access(candidate, X_OK) == 0) return candidate;
    }
    return {};
}

[[maybe_unused]] std::string find_compdb_dir() {
    if (const char* env = std::getenv("CYBER_COMPDB_DIR"); env != nullptr && *env != '\0') {
        return env;
    }
    return "/tmp/opencode/ccdb";
}

void write_file(const std::filesystem::path& p, const std::string& text) {
    std::error_code ec;
    std::filesystem::create_directories(p.parent_path(), ec);
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    out << text;
}

/* Real language server, real compile database, real definition/reference
 * round trip.  Skips with a typed NODATA (never hangs, never fails) when
 * clangd or the compile database is absent from this machine. */
void test_real_clangd_integration() {
    const std::string clangd = find_clangd();
    if (clangd.empty()) {
        std::printf("NODATA:lsp-unavailable clangd not found; skipping real-server test\n");
        return;
    }
    std::error_code ec;
    char tmpl[] = "/tmp/opencode/lsp_real_XXXXXX";
    if (::mkdtemp(tmpl) == nullptr) {
        std::printf("NODATA:lsp-fixture mkdtemp failed; skipping real-server test\n");
        return;
    }
    const std::filesystem::path dir(tmpl);
    const std::filesystem::path src = dir / "a.cpp";
    const std::string source =
        "int add(int a, int b) { return a + b; }\n"
        "int main() { return add(1, 2); }\n";
    write_file(src, source);
    write_file(dir / "compile_commands.json",
               "[\n{\"directory\":\"" + dir.generic_string() + "\",\"command\":\"c++ -std=c++17 -c "
               "a.cpp\",\"file\":\"" + src.generic_string() + "\"}\n]\n");

    {
        LspClient client;
        client.set_timeout_ms(20000);
        if (!client.connect_stdio(clangd, {"--compile-commands-dir=" + dir.generic_string(),
                                          "--log=error", "--background-index=0"})) {
            std::printf("NODATA:lsp-unavailable clangd spawn failed: %s\n",
                        client.last_error_message().c_str());
        } else {
            std::string err;
            if (!client.initialize("file://" + dir.generic_string(), &err)) {
                std::printf("NODATA:lsp-unavailable clangd initialize failed: %s\n", err.c_str());
            } else {
                const std::string uri = "file://" + src.generic_string();
                CHECK(client.did_open(uri, "cpp", source));
                const auto syms = client.document_symbols(uri);
                CHECK(client.last_error() == LspError::None);
                CHECK(syms.size() >= 2);
                const auto def = client.definition(uri, 0, 4); /* `add` declaration */
                CHECK(client.last_error() == LspError::None);
                CHECK(!def.empty());
                if (!def.empty()) {
                    const auto refs =
                        client.references(def[0].uri, def[0].line, def[0].character);
                    CHECK(client.last_error() == LspError::None);
                    CHECK(refs.size() >= 2); /* declaration + call in main */
                }
                cyber::kg::LspHover hover;
                const bool got_hover = client.hover(uri, 0, 4, &hover);
                CHECK(got_hover);
                CHECK(client.last_error() == LspError::None);
                if (got_hover) {
                    CHECK(hover.text.find("add") != std::string::npos);
                    std::printf("[clangd] hover=%s\n",
                                hover.text.substr(0, 80).c_str());
                }
                std::printf("[clangd] symbols=%zu definitions=%zu real_server=clangd\n",
                            syms.size(), def.size());
            }
            client.shutdown();
        }
    }
    std::filesystem::remove_all(dir, ec);
}

std::string self_exe_path() {
    char path[4096];
    const ssize_t n = ::readlink("/proc/self/exe", path, sizeof path - 1);
    if (n <= 0) return {};
    path[n] = '\0';
    return path;
}

std::string read_text_file(const std::string& p) {
    std::ifstream in(p);
    std::string out;
    std::string line;
    while (std::getline(in, line)) out += line + "\n";
    return out;
}

/* Probe modes re-executed as the "language server": they do not speak LSP, they
 * perform one syscall experiment and write the verdict into the writable
 * scratch dir, which is the only thing the jail lets them write. */
int run_jail_write_probe(const std::string& allowed, const std::string& denied,
                         const std::string& verdict) {
    std::string out;
    const int ok = ::open(allowed.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (ok >= 0) {
        ssize_t w = ::write(ok, "x", 1);
        (void)w;
        ::close(ok);
        out += "write-ok";
    } else {
        out += "write-fail:" + std::to_string(errno);
    }
    const int bad = ::open(denied.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (bad >= 0) {
        ::close(bad);
        out += " denied-ok";
    } else {
        out += " denied-errno:" + std::to_string(errno);
    }
    std::ofstream v(verdict, std::ios::trunc);
    v << out << "\n";
    return 0;
}

/* Re-executed probe for the LSP seccomp contract.  Reports, in one line:
 *   inet-...     socket(AF_INET)       (control must show inet-ok)
 *   netlink-...  socket(AF_NETLINK)    (only the stricter rule denies it)
 *   unix-...     socket(AF_UNIX)       (always allowed)
 *   bind-...     bind() on that AF_UNIX socket
 *   connect-...  connect() on that AF_UNIX socket
 * A confined child shows EPERM (1) for inet/netlink/bind/connect; the
 * unconfined control shows inet-ok, netlink-ok, bind-ok and a non-EPERM
 * connect (ENOENT for the absent path). */
int run_net_probe(const std::string& verdict) {
    std::string out;
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    out += fd < 0 ? "inet-errno:" + std::to_string(errno) : "inet-ok";
    if (fd >= 0) ::close(fd);

#ifdef AF_NETLINK
    fd = ::socket(AF_NETLINK, SOCK_RAW, 0);
    out += fd < 0 ? " netlink-errno:" + std::to_string(errno) : " netlink-ok";
    if (fd >= 0) ::close(fd);
#endif

    fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    out += fd < 0 ? " unix-errno:" + std::to_string(errno) : " unix-ok";
    if (fd >= 0) {
        const std::string path = verdict + ".sock";
        ::unlink(path.c_str());
        struct sockaddr_un addr {};
        addr.sun_family = AF_UNIX;
        std::snprintf(addr.sun_path, sizeof addr.sun_path, "%s", path.c_str());
        if (::bind(fd, reinterpret_cast<struct sockaddr*>(&addr),
                   static_cast<socklen_t>(sizeof addr)) == 0) {
            out += " bind-ok";
        } else {
            out += " bind-errno:" + std::to_string(errno);
        }
        struct sockaddr_un absent {};
        absent.sun_family = AF_UNIX;
        std::snprintf(absent.sun_path, sizeof absent.sun_path, "%s.absent", path.c_str());
        if (::connect(fd, reinterpret_cast<struct sockaddr*>(&absent),
                      static_cast<socklen_t>(sizeof absent)) == 0) {
            out += " connect-ok";
        } else {
            out += " connect-errno:" + std::to_string(errno);
        }
        ::close(fd);
        ::unlink(path.c_str());
    } else {
        out += " bind-skipped connect-skipped";
    }
    std::ofstream v(verdict, std::ios::trunc);
    v << out << "\n";
    return 0;
}

int run_as_probe(const std::string& verdict) {
    std::string out;
    constexpr size_t kBig   = 2ull << 30;
    constexpr size_t kSmall = 1ull << 20;
    void* big = ::mmap(nullptr, kBig, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    out += big == MAP_FAILED ? "big-failed" : "big-ok";
    if (big != MAP_FAILED) ::munmap(big, kBig);
    void* small = ::mmap(nullptr, kSmall, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    out += small == MAP_FAILED ? " small-failed" : " small-ok";
    if (small != MAP_FAILED) ::munmap(small, kSmall);
    std::ofstream v(verdict, std::ios::trunc);
    v << out << "\n";
    return 0;
}

/* ============================================== RLIMIT_CPU child-only ===== */

/* The "Max cpu time" line of /proc/self/limits: soft, hard and unit columns. */
std::string cpu_limit_line() {
    std::ifstream in("/proc/self/limits");
    std::string line;
    while (std::getline(in, line)) {
        if (line.rfind("Max cpu time", 0) == 0) {
            while (!line.empty() && (line.back() == ' ' || line.back() == '\t')) {
                line.pop_back();
            }
            return line;
        }
    }
    return "NODATA:no-max-cpu-time-line";
}

std::string rlimit_cpu_text() {
    struct rlimit lim {};
    if (::getrlimit(RLIMIT_CPU, &lim) != 0) {
        return "getrlimit-errno:" + std::to_string(errno);
    }
    return "soft:" + std::to_string(static_cast<unsigned long long>(lim.rlim_cur)) +
           " hard:" + std::to_string(static_cast<unsigned long long>(lim.rlim_max));
}

/* Re-executed probe: report the RLIMIT_CPU it inherited, then burn CPU until
 * that limit kills it (SIGXCPU at the soft limit, SIGKILL at the hard one). */
int run_cpu_probe(const std::string& verdict) {
    struct rlimit lim {};
    std::string out;
    if (::getrlimit(RLIMIT_CPU, &lim) != 0) {
        out = "cpu-getrlimit-errno:" + std::to_string(errno);
    } else {
        out = "cpu-soft:" + std::to_string(static_cast<unsigned long long>(lim.rlim_cur)) +
              " cpu-hard:" + std::to_string(static_cast<unsigned long long>(lim.rlim_max));
    }
    std::ofstream v(verdict, std::ios::trunc);
    v << out << "\n";
    v.close();
    volatile unsigned long long burn = 0;
    for (;;) burn = burn + 1;
}

#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
/* A sanitizer runtime burns CPU before main; the probe needs a budget it can
 * reach.  The parent-side assertions are unaffected. */
constexpr uint64_t kCpuProbeSeconds = 3;
#else
constexpr uint64_t kCpuProbeSeconds = 1;
#endif

/* A spawn must never change the CALLER's RLIMIT_CPU.  The old spawn path set
 * it process-wide around posix_spawnp and "restored" it unchecked; because it
 * had lowered the HARD limit, the restore needed CAP_SYS_RESOURCE and silently
 * failed, leaving the caller permanently throttled (a TSan run of
 * test_workspace_index died of SIGXCPU that way).  The CPU budget belongs to
 * the child only. */
void test_cpu_rlimit_is_child_only() {
    namespace fs = std::filesystem;
    const fs::path base = fs::temp_directory_path() /
                          ("lsp_cpu_" + std::to_string(::getpid()));
    std::error_code ec;
    fs::remove_all(base, ec);
    fs::create_directories(base, ec);
    const std::string exe = self_exe_path();
    CHECK(!exe.empty());

    struct rlimit original {};
    CHECK(::getrlimit(RLIMIT_CPU, &original) == 0);
    const std::string before_line = cpu_limit_line();
    const std::string before_text = rlimit_cpu_text();
    std::printf("[rlimit-cpu] parent before: %s | %s\n", before_line.c_str(),
                before_text.c_str());

    /* Give the PARENT a pre-existing tight soft limit (the hard limit is never
     * touched: lowering it is irreversible without CAP_SYS_RESOURCE).  The
     * spawn's 1 s child budget is far below it. */
    struct rusage usage {};
    CHECK(::getrusage(RUSAGE_SELF, &usage) == 0);
    const rlim_t used = static_cast<rlim_t>(usage.ru_utime.tv_sec + usage.ru_stime.tv_sec);
    struct rlimit tight = original;
    tight.rlim_cur = used + 10;
    if (original.rlim_cur != RLIM_INFINITY && original.rlim_cur < tight.rlim_cur) {
        tight.rlim_cur = original.rlim_cur;
    }
    CHECK(::setrlimit(RLIMIT_CPU, &tight) == 0);
    const std::string tight_line = cpu_limit_line();
    std::printf("[rlimit-cpu] parent tight: %s | %s\n", tight_line.c_str(),
                rlimit_cpu_text().c_str());

    int status = 0;
    {
        LspClient client;
        std::string err;
        client.set_timeout_ms(5000);
        cyber::kg::LspSpawnPolicy policy;
        policy.cpu_seconds = kCpuProbeSeconds;
        client.set_spawn_policy(policy);
        CHECK(client.connect_stdio(exe, {"cpu-probe", (base / "cpu.txt").string()}));
        const pid_t pid = client.child_pid();
        CHECK(pid > 0);
        if (pid > 0) {
            CHECK(::waitpid(pid, &status, 0) == pid);
        }
        CHECK(client.take_spawn_errno() == 0);
        client.shutdown();
    }

    const std::string after_line = cpu_limit_line();
    const std::string after_text = rlimit_cpu_text();
    std::printf("[rlimit-cpu] parent after:  %s | %s\n", after_line.c_str(),
                after_text.c_str());
    /* The caller's limit is untouched by the spawn. */
    CHECK(after_line == tight_line);
    CHECK(after_text.find("soft:" + std::to_string(static_cast<unsigned long long>(tight.rlim_cur))) !=
          std::string::npos);
    CHECK(after_text.find("hard:" + std::to_string(static_cast<unsigned long long>(tight.rlim_max))) !=
          std::string::npos);

    /* The CHILD did get the budget and died of it. */
    const bool signalled = WIFSIGNALED(status) != 0;
    const int  sig       = signalled ? WTERMSIG(status) : 0;
    std::printf("[rlimit-cpu] child: signalled=%d sig=%d (%s)\n", signalled ? 1 : 0, sig,
                sig == SIGXCPU ? "SIGXCPU" : sig == SIGKILL ? "SIGKILL" : "other");
    CHECK(signalled);
    CHECK(sig == SIGXCPU || sig == SIGKILL);
    const std::string verdict = read_text_file((base / "cpu.txt").string());
    std::printf("[rlimit-cpu] child limits: %s", verdict.c_str());
    CHECK(verdict.find("cpu-soft:" + std::to_string(kCpuProbeSeconds)) != std::string::npos);
    CHECK(verdict.find("cpu-hard:" + std::to_string(kCpuProbeSeconds + 1)) != std::string::npos);

    /* Restore the parent exactly; with the old code this raise would fail
     * (EPERM) because the spawn had lowered the hard limit. */
    CHECK(::setrlimit(RLIMIT_CPU, &original) == 0);
    CHECK(cpu_limit_line() == before_line);
    std::printf("[rlimit-cpu] parent restored: %s | %s\n", cpu_limit_line().c_str(),
                rlimit_cpu_text().c_str());
    fs::remove_all(base, ec);
}

/* U01/U02: the spawned child is jailed (writes only in scratch), cannot open
 * AF_INET sockets, and honours RLIMIT_AS.  Every experiment writes its verdict
 * to scratch; an unjailed child could write anywhere, so a missing denial is a
 * failure, not a skip. */
void test_spawn_sandbox_and_limits() {
    namespace fs = std::filesystem;
    if (cyber::sandbox::query_landlock_abi_version() < 1) {
        std::printf("NODATA:landlock-absent: spawn sandbox test skipped\n");
        return;
    }
    const fs::path base = fs::temp_directory_path() /
                          ("lsp_jail_" + std::to_string(::getpid()));
    std::error_code ec;
    fs::remove_all(base, ec);
    fs::create_directories(base / "scratch", ec);
    fs::create_directories(base / "protected", ec);
    const std::string exe = self_exe_path();
    CHECK(!exe.empty());
    const std::string exe_dir = fs::path(exe).parent_path().string();

    {
        LspClient client;
        std::string err;
        client.set_timeout_ms(5000);
        cyber::kg::LspSpawnPolicy policy;
        policy.sandbox = true;
        policy.read_only_paths = {exe_dir, (base / "protected").string(), "/usr", "/lib",
                                  "/lib64", "/etc", "/dev", "/proc", "/sys"};
        policy.read_write_paths = {(base / "scratch").string()};
        client.set_spawn_policy(policy);
        CHECK(client.connect_stdio(
            exe, {"jail-write-probe", (base / "scratch" / "ok.txt").string(),
                  (base / "protected" / "denied.txt").string(),
                  (base / "scratch" / "verdict.txt").string()}));
        CHECK(!client.initialize("file:///tmp", &err)); /* probe is not a server */
        CHECK(client.take_spawn_errno() == 0);
        CHECK(client.shutdown());
    }
    const std::string verdict = read_text_file((base / "scratch" / "verdict.txt").string());
    CHECK(verdict.find("write-ok") != std::string::npos);
    /* EACCES == 13: the write outside scratch was denied by Landlock. */
    CHECK(verdict.find("denied-errno:13") != std::string::npos);
    CHECK(!fs::exists(base / "protected" / "denied.txt", ec));

    {
        LspClient client;
        std::string err;
        client.set_timeout_ms(5000);
        cyber::kg::LspSpawnPolicy policy;
        policy.sandbox = true;
        policy.deny_inet_sockets = true;
        policy.read_only_paths = {exe_dir, "/usr", "/lib", "/lib64", "/etc", "/dev",
                                  "/proc", "/sys"};
        policy.read_write_paths = {(base / "scratch").string()};
        client.set_spawn_policy(policy);
        CHECK(client.connect_stdio(exe, {"net-probe",
                                         (base / "scratch" / "net.txt").string()}));
        CHECK(!client.initialize("file:///tmp", &err));
        CHECK(client.take_spawn_errno() == 0);
        CHECK(client.shutdown());
    }
    const std::string net = read_text_file((base / "scratch" / "net.txt").string());
    CHECK(net.find("inet-errno:1") != std::string::npos);    /* EPERM from seccomp */
    CHECK(net.find("netlink-errno:1") != std::string::npos); /* EPERM from seccomp */
    CHECK(net.find("unix-ok") != std::string::npos);
    CHECK(net.find("bind-errno:1") != std::string::npos);    /* EPERM from seccomp */
    CHECK(net.find("connect-errno:1") != std::string::npos); /* EPERM from seccomp */

    {
#if defined(CYBER_RLIMIT_AS_NODATA)
        /* The probe child is this same instrumented binary; a 512 MiB
         * address-space cap starves the sanitizer shadow reservation. */
        std::printf("%s address-space probe skipped: the sanitizer shadow "
                    "reservation does not fit 512 MiB\n",
                    CYBER_RLIMIT_AS_NODATA);
#else
        LspClient client;
        std::string err;
        client.set_timeout_ms(5000);
        cyber::kg::LspSpawnPolicy policy;
        policy.address_space_bytes = 512ull << 20;
        client.set_spawn_policy(policy);
        CHECK(client.connect_stdio(exe, {"as-probe",
                                         (base / "scratch" / "as.txt").string()}));
        CHECK(!client.initialize("file:///tmp", &err));
        CHECK(client.take_spawn_errno() == 0);
        CHECK(client.shutdown());
#endif
    }
#if !defined(CYBER_RLIMIT_AS_NODATA)
    {
        const std::string as = read_text_file((base / "scratch" / "as.txt").string());
        CHECK(as.find("big-failed") != std::string::npos);
        CHECK(as.find("small-ok") != std::string::npos);
    }
#endif

    {
        /* A jail that cannot be built must be reported as the child's errno,
         * never mistaken for a server that simply did not answer. */
        LspClient client;
        std::string err;
        client.set_timeout_ms(5000);
        cyber::kg::LspSpawnPolicy policy;
        policy.sandbox = true;
        policy.read_only_paths = {"/nonexistent-cyber-lsp-path"};
        client.set_spawn_policy(policy);
        CHECK(client.connect_stdio(exe, {"jail-write-probe",
                                         (base / "scratch" / "x.txt").string(),
                                         (base / "scratch" / "y.txt").string(),
                                         (base / "scratch" / "z.txt").string()}));
        CHECK(!client.initialize("file:///tmp", &err));
        CHECK(client.take_spawn_errno() == ENOENT);
        client.shutdown();
    }

    fs::remove_all(base, ec);
}

/* The LSP seccomp contract is independent of Landlock: spawn the probe both
 * confined (deny_inet_sockets) and unconfined (negative control).  This is the
 * matrix the sandbox subsystem tightened: AF_UNIX-only sockets, bind/connect
 * denied, and everything else (AF_INET, AF_NETLINK, ...) also denied. */
void test_seccomp_net_confinement() {
#if !defined(__linux__)
    std::printf("NODATA:unsupported-platform: LSP seccomp confinement test skipped\n");
#else
    namespace fs = std::filesystem;
    const fs::path base = fs::temp_directory_path() /
                          ("lsp_net_" + std::to_string(::getpid()));
    std::error_code ec;
    fs::remove_all(base, ec);
    fs::create_directories(base, ec);
    const std::string exe = self_exe_path();
    CHECK(!exe.empty());

    const auto probe = [&](bool deny, const char* tag) {
        const std::string verdict = (base / (std::string(tag) + ".txt")).string();
        LspClient client;
        std::string err;
        client.set_timeout_ms(5000);
        cyber::kg::LspSpawnPolicy policy;
        policy.deny_inet_sockets = deny;
        client.set_spawn_policy(policy);
        CHECK(client.connect_stdio(exe, {"net-probe", verdict}));
        CHECK(!client.initialize("file:///tmp", &err)); /* probe is not a server */
        CHECK(client.take_spawn_errno() == 0);
        client.shutdown();
        return read_text_file(verdict);
    };

    const std::string denied = probe(true, "denied");
    std::printf("[seccomp] denied: %s", denied.c_str());
    CHECK(denied.find("inet-errno:1") != std::string::npos);    /* EPERM */
#ifdef AF_NETLINK
    CHECK(denied.find("netlink-errno:1") != std::string::npos); /* EPERM */
#endif
    CHECK(denied.find("unix-ok") != std::string::npos);
    CHECK(denied.find("bind-errno:1") != std::string::npos);    /* EPERM */
    CHECK(denied.find("connect-errno:1") != std::string::npos); /* EPERM */

    const std::string control = probe(false, "control");
    std::printf("[seccomp] control: %s", control.c_str());
    CHECK(control.find("inet-ok") != std::string::npos);
#ifdef AF_NETLINK
    CHECK(control.find("netlink-ok") != std::string::npos);
#endif
    CHECK(control.find("unix-ok") != std::string::npos);
    CHECK(control.find("bind-ok") != std::string::npos);
    CHECK(control.find("connect-errno:1") == std::string::npos); /* not EPERM */

    fs::remove_all(base, ec);
#endif
}

} // namespace

int main(int argc, char** argv) {
    if (argc > 1 && std::string(argv[1]) == "jail-write-probe" && argc >= 5) {
        return run_jail_write_probe(argv[2], argv[3], argv[4]);
    }
    if (argc > 1 && std::string(argv[1]) == "net-probe" && argc >= 3) {
        return run_net_probe(argv[2]);
    }
    if (argc > 1 && std::string(argv[1]) == "as-probe" && argc >= 3) {
        return run_as_probe(argv[2]);
    }
    if (argc > 1 && std::string(argv[1]) == "cpu-probe" && argc >= 3) {
        return run_cpu_probe(argv[2]);
    }

    /* First: the RLIMIT_CPU leak check wants a caller with little CPU burned
     * so far, so a leak is observed as a changed limit, not as a late death. */
    test_cpu_rlimit_is_child_only();
    test_handshake_definition_references();
    test_malformed_is_eprotocol();
    test_delayed_is_etimeout();
    test_error_is_eserver();
    test_oversized_is_bounded();
    test_stdio_fork_exec();
    test_missing_program_is_transport();
    test_requests_before_initialize_are_typed();
    test_pool_reuse_cap_and_eviction();
    test_no_fd_leak_after_shutdown();
    test_document_symbols_flattened();
    test_seccomp_net_confinement();
    test_spawn_sandbox_and_limits();
    test_real_clangd_integration();

    std::printf("checks passed=%d failed=%d\n", g_checks - g_failures, g_failures);
    if (g_failures != 0) {
        std::fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    std::printf("all LSP client checks passed\n");
    return 0;
}
