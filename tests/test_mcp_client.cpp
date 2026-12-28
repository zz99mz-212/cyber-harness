/* Plan 23/30 MCP client tests (standalone main; no build-file edits).
 *
 * A mock MCP server runs in-process over a socketpair() and speaks
 * initialize / tools/list / tools/call.  It can also answer with a
 * malformed payload, a mis-correlated id, an oversized payload, after a
 * delay, or drop the first request entirely.
 *
 * Honesty: a malformed or mis-correlated reply must surface as a typed
 * error, never as an empty success.
 */

#include "cyber/mcp_client.hpp"

#include "cyber/agent_db_ingest.hpp"
#include "cyber/mcp_federation.hpp"
#include "cyber/mcp_transport.hpp"

#include "rss_budget.hpp"

#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <functional>
#include <mutex>
#include <netinet/in.h>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>
#include <vector>

using cyber::mcp_client::McpAuthorityRole;
using cyber::mcp_client::McpClient;
using cyber::mcp_client::McpError;
using cyber::mcp_client::McpResult;
using cyber::mcp_client::McpTool;
using cyber::mcp_client::McpTlsPolicy;

namespace {

int g_failures = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            ++g_failures;                                                    \
        }                                                                    \
    } while (0)

std::string extract_id(const std::string& line) {
    const std::string key = "\"id\":";
    size_t p = line.find(key);
    if (p == std::string::npos) return {};
    p += key.size();
    while (p < line.size() && (line[p] == ' ' || line[p] == '\t')) ++p;
    const size_t start = p;
    while (p < line.size() &&
           ((line[p] >= '0' && line[p] <= '9') || line[p] == '-')) {
        ++p;
    }
    return line.substr(start, p - start);
}

std::string normal_response(const std::string& line,
                            const std::string& session_id = {},
                            const std::string& authority_id = {}) {
    const std::string id = extract_id(line);
    if (id.empty()) return {}; /* notification: no response */

    if (line.find("\"method\":\"initialize\"") != std::string::npos) {
        std::string meta;
        if (!session_id.empty() || !authority_id.empty()) {
            meta = ",\"_meta\":{";
            bool comma = false;
            if (!session_id.empty()) {
                meta += "\"session_id\":\"" + session_id + "\"";
                comma = true;
            }
            if (!authority_id.empty()) {
                if (comma) meta += ",";
                meta += "\"authority\":{\"role\":\"authority\",\"id\":\"" +
                        authority_id + "\"}";
            }
            meta += "}";
        }
        return "{\"jsonrpc\":\"2.0\",\"id\":" + id +
               ",\"result\":{\"protocolVersion\":\"2025-11-25\","
               "\"serverInfo\":{\"name\":\"mock-mcp\",\"version\":\"1.0\"},"
               "\"capabilities\":{\"tools\":{}}" + meta + "}}\n";
    }
    if (line.find("\"method\":\"tools/list\"") != std::string::npos) {
        const std::string memory_tools =
            "{\"name\":\"" + std::string(cyber::ingest::kMcpMemoryIngestTool) +
            "\",\"description\":\"Ingest agent stores\"},"
            "{\"name\":\"" + std::string(cyber::ingest::kMcpMemoryStatsTool) +
            "\",\"description\":\"Project memory stats\"},"
            "{\"name\":\"" + std::string(cyber::ingest::kMcpMemoryQueryTool) +
            "\",\"description\":\"Query project memory\"}";
        return "{\"jsonrpc\":\"2.0\",\"id\":" + id +
               ",\"result\":{\"tools\":["
               "{\"name\":\"echo\",\"description\":\"Echo text\","
               "\"inputSchema\":{\"type\":\"object\",\"properties\":"
               "{\"text\":{\"type\":\"string\"}}}},"
               "{\"name\":\"fail\",\"description\":\"Always fails\"}," +
               memory_tools + "]}}\n";
    }
    if (line.find("\"method\":\"tools/call\"") != std::string::npos) {
        if (line.find("\"name\":\"fail\"") != std::string::npos) {
            return "{\"jsonrpc\":\"2.0\",\"id\":" + id +
                   ",\"error\":{\"code\":-32601,\"message\":\"tool not found: fail\"}}\n";
        }
        return "{\"jsonrpc\":\"2.0\",\"id\":" + id +
               ",\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"hello\"}],"
               "\"isError\":false}}\n";
    }
    return "{\"jsonrpc\":\"2.0\",\"id\":" + id +
           ",\"error\":{\"code\":-32601,\"message\":\"method not found\"}}\n";
}

class MockServer {
public:
    enum class Mode {
        Normal,
        Malformed,
        Oversized,
        Slow,
        MismatchedId,
        DropFirst,
        BigReply,
        Marker,
        Batch,
        Trailing
    };

    explicit MockServer(Mode mode = Mode::Normal, size_t param = 4096,
                        std::string marker = {}, std::string session_id = {},
                        std::string authority_id = {})
        : mode_(mode),
          param_(param),
          marker_(std::move(marker)),
          session_id_(std::move(session_id)),
          authority_id_(std::move(authority_id)) {
        int sv[2] = {-1, -1};
        if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
            std::perror("socketpair");
            std::abort();
        }
        client_fd_ = sv[0];
        server_fd_ = sv[1];
        thread_    = std::thread([this] { run(); });
    }

    ~MockServer() { stop_and_join(); }

    MockServer(const MockServer&)            = delete;
    MockServer& operator=(const MockServer&) = delete;

    int release_client_fd() {
        const int fd = client_fd_;
        client_fd_   = -1;
        return fd;
    }

    void set_slow_ms(int ms) { slow_ms_ = ms; }
    void enable_record() { record_ = true; }

    std::vector<std::string> received_lines() {
        std::lock_guard<std::mutex> lk(lines_mu_);
        return received_;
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
        char tmp[4096];
        while (!stop_.load()) {
            const ssize_t n = ::recv(server_fd_, tmp, sizeof tmp, 0);
            if (n <= 0) break;
            buf.append(tmp, static_cast<size_t>(n));
            size_t pos = 0;
            while ((pos = buf.find('\n')) != std::string::npos) {
                std::string line = buf.substr(0, pos);
                buf.erase(0, pos + 1);
                if (!line.empty() && line.back() == '\r') line.pop_back();
                handle(line);
            }
        }
    }

    void send_all(const std::string& s) {
        size_t off = 0;
        while (off < s.size()) {
            const ssize_t n =
                ::send(server_fd_, s.data() + off, s.size() - off, MSG_NOSIGNAL);
            if (n <= 0) return;
            off += static_cast<size_t>(n);
        }
    }

    std::string respond(const std::string& line) const {
        return normal_response(line, session_id_, authority_id_);
    }

    void handle(const std::string& line) {
        if (record_) {
            std::lock_guard<std::mutex> lk(lines_mu_);
            received_.push_back(line);
        }
        switch (mode_) {
            case Mode::Malformed:
                send_all("this is definitely not json\n");
                return;
            case Mode::Batch: {
                const std::string id = extract_id(line);
                if (id.empty()) return;
                send_all("[{\"jsonrpc\":\"2.0\",\"id\":" + id +
                         ",\"result\":{}}]\n");
                return;
            }
            case Mode::Trailing: {
                const std::string id = extract_id(line);
                if (id.empty()) return;
                send_all("{\"jsonrpc\":\"2.0\",\"id\":" + id +
                         ",\"result\":{}} trailing-bytes\n");
                return;
            }
            case Mode::Oversized: {
                std::string payload = "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"blob\":\"";
                payload.append(param_, 'x');
                payload += "\"}}\n";
                send_all(payload);
                return;
            }
            case Mode::Slow:
                std::this_thread::sleep_for(std::chrono::milliseconds(slow_ms_));
                send_all(respond(line));
                return;
            case Mode::MismatchedId: {
                const std::string id = extract_id(line);
                if (id.empty()) return;
                const long long wrong = std::atoll(id.c_str()) + 1000;
                send_all("{\"jsonrpc\":\"2.0\",\"id\":" + std::to_string(wrong) +
                         ",\"result\":{\"content\":[{\"type\":\"text\",\"text\":"
                         "\"wrong-id\"}],\"isError\":false}}\n");
                return;
            }
            case Mode::DropFirst:
                if (requests_++ == 0) return; /* never reply to request #1 */
                send_all(respond(line));
                return;
            case Mode::BigReply: {
                const std::string id = extract_id(line);
                if (id.empty()) return;
                std::string payload =
                    "{\"jsonrpc\":\"2.0\",\"id\":" + id +
                    ",\"result\":{\"blob\":\"";
                payload.append(param_, 'x');
                payload += "\",\"tail\":\"" + marker_ + "\"}}\n";
                send_all(payload);
                return;
            }
            case Mode::Marker: {
                const std::string id = extract_id(line);
                if (id.empty()) return;
                send_all("{\"jsonrpc\":\"2.0\",\"id\":" + id +
                         ",\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"" +
                         marker_ + "\"}],\"isError\":false}}\n");
                return;
            }
            case Mode::Normal:
                send_all(respond(line));
                return;
        }
    }

    Mode              mode_;
    size_t            param_;
    std::string       marker_;
    std::string       session_id_;
    std::string       authority_id_;
    int               slow_ms_ = 600;
    bool              record_  = false;
    std::mutex        lines_mu_;
    std::vector<std::string> received_;
    size_t            requests_ = 0;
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

/* Current resident set size in KiB, from /proc/self/statm. */
long rss_kib() {
    std::ifstream f("/proc/self/statm");
    long total = 0;
    long resident = 0;
    if (!(f >> total >> resident)) return -1;
    const long page_kib = static_cast<long>(::sysconf(_SC_PAGESIZE)) / 1024;
    return resident * page_kib;
}

/* The flat-RSS bound is a product bound: at most 8 MiB of growth over 10k
 * requests.  ASan keeps shadow, redzones and a freed-chunk quarantine, so its
 * measured delta is instrumentation, not growth.  Measured on this host, same
 * binary and fixture: native +64 KiB, ASan +26,536 KiB.  The 64 MiB ASan
 * allowance yields a finite 72 MiB ceiling - far above instrumentation and
 * far below a real per-request leak - and is never applied to the native run.
 * TSan measured +52 KiB (RSS 45,696 -> 45,748 KiB): its shadow is resident
 * before the 10k-request loop, so an 8 MiB allowance gives a finite 16 MiB
 * TSan ceiling - still far below a per-request leak over 10k requests. */
const test_support::RssBudget kFlatRssBudget{8 * test_support::kMib,
                                            64 * test_support::kMib,
                                            8 * test_support::kMib,
                                            "mcp 10k-request RSS delta"};

long long elapsed_ms(std::chrono::steady_clock::time_point start) {
    using namespace std::chrono;
    return duration_cast<milliseconds>(steady_clock::now() - start).count();
}

/* ---------------------------------------------------------------------------
 * (a) framing: round-trip, id correlation, malformed JSON.
 * ------------------------------------------------------------------------ */

void test_handshake_list_and_call() {
    MockServer mock(MockServer::Mode::Normal);
    McpClient client;
    std::string err;

    CHECK(client.connected() == false);
    CHECK(client.connect_stream(mock.release_client_fd()));
    CHECK(client.connected());

    CHECK(client.initialize(&err));
    CHECK(err.empty());
    CHECK(client.protocol_version() == "2025-11-25");
    CHECK(client.server_name() == "mock-mcp");
    CHECK(client.last_error() == McpError::None);

    const std::vector<McpTool> tools = client.list_tools(&err);
    CHECK(tools.size() == 5);
    if (tools.size() == 5) {
        CHECK(tools[0].name == "echo");
        CHECK(tools[0].description == "Echo text");
        CHECK(tools[0].input_schema_json.find("\"type\":\"object\"") != std::string::npos);
        CHECK(tools[1].name == "fail");
        CHECK(tools[1].input_schema_json == "{}");
        /* The memory surface names come from the same header the server
         * dispatches on, so client and server cannot drift. */
        CHECK(tools[2].name == cyber::ingest::kMcpMemoryIngestTool);
        CHECK(tools[3].name == cyber::ingest::kMcpMemoryStatsTool);
        CHECK(tools[4].name == cyber::ingest::kMcpMemoryQueryTool);
    }

    const McpResult ok = client.call_tool("echo", "{\"text\":\"hi\"}");
    CHECK(ok.ok);
    CHECK(ok.error_code.empty());
    CHECK(ok.content_json.find("\"content\"") != std::string::npos);
    CHECK(ok.content_json.find("hello") != std::string::npos);

    const McpResult bad = client.call_tool("fail", "{}");
    CHECK(!bad.ok);
    CHECK(bad.error_code == "-32601");
    CHECK(bad.error_message.find("fail") != std::string::npos);
    CHECK(client.last_error() == McpError::Etool);

    client.shutdown();
    CHECK(!client.connected());
    mock.stop_and_join();
}

/* The reply carries the request id and the payload; a marker payload proves
 * the reply body is passed through intact. */
void test_roundtrip_id_and_payload() {
    MockServer mock(MockServer::Mode::Marker, 0, "payload-marker-42");
    McpClient client;
    CHECK(client.connect_stream(mock.release_client_fd()));

    const McpResult r = client.call_tool("echo", "{}");
    CHECK(r.ok);
    CHECK(r.content_json.find("payload-marker-42") != std::string::npos);

    client.shutdown();
    mock.stop_and_join();
}

void test_mismatched_id_is_eprotocol() {
    MockServer mock(MockServer::Mode::MismatchedId);
    McpClient client;
    CHECK(client.connect_stream(mock.release_client_fd()));

    const McpResult r = client.call_tool("echo", "{}");
    CHECK(!r.ok);
    CHECK(r.error_code == "Eprotocol");
    CHECK(r.error_message.find("id mismatch") != std::string::npos);
    CHECK(client.last_error() == McpError::Eprotocol);

    client.shutdown();
    mock.stop_and_join();
}

void test_malformed_is_eprotocol() {
    MockServer mock(MockServer::Mode::Malformed);
    McpClient client;
    CHECK(client.connect_stream(mock.release_client_fd()));

    const McpResult r = client.call_tool("echo", "{}");
    CHECK(!r.ok);                       /* never an empty success */
    CHECK(r.content_json.empty());
    CHECK(r.error_code == "Eprotocol");  /* typed parse error */
    CHECK(!r.error_message.empty());
    CHECK(client.last_error() == McpError::Eprotocol);

    client.shutdown();
    mock.stop_and_join();
}

/* ---------------------------------------------------------------------------
 * (b) timeout: bounded, and the client is reusable afterwards.
 * ------------------------------------------------------------------------ */

void test_timeout_is_etimeout() {
    MockServer mock(MockServer::Mode::Slow);
    McpClient client;
    client.set_timeout_ms(100);
    CHECK(client.timeout_ms() == 100);
    CHECK(client.connect_stream(mock.release_client_fd()));

    const McpResult r = client.call_tool("echo", "{}");
    CHECK(!r.ok);
    CHECK(r.error_code == "Etimeout");
    CHECK(client.last_error() == McpError::Etimeout);

    client.shutdown();
    mock.stop_and_join();
}

void test_timeout_bounded_and_client_reusable() {
    MockServer mock(MockServer::Mode::DropFirst);
    McpClient client;
    const uint32_t timeout = 100;
    client.set_timeout_ms(timeout);
    CHECK(client.connect_stream(mock.release_client_fd()));

    const auto t0 = std::chrono::steady_clock::now();
    const McpResult first = client.call_tool("echo", "{}");
    const long long waited = elapsed_ms(t0);

    CHECK(!first.ok);
    CHECK(first.error_code == "Etimeout");
    CHECK(waited >= static_cast<long long>(timeout) / 2);
    CHECK(waited <= static_cast<long long>(timeout) + 500); /* bounded + slack */
    std::printf("timeout fired after %lld ms (timeout %u ms)\n", waited, timeout);

    /* The server never answered request #1; the client must still work. */
    const McpResult second = client.call_tool("echo", "{}");
    CHECK(second.ok);
    CHECK(second.content_json.find("hello") != std::string::npos);
    CHECK(client.last_error() == McpError::None);

    client.shutdown();
    mock.stop_and_join();
}

/* ---------------------------------------------------------------------------
 * (c) isolation: two clients, two servers, distinct markers, concurrent.
 * ------------------------------------------------------------------------ */

void test_two_clients_isolated() {
    constexpr int kCalls = 300;
    MockServer mock_a(MockServer::Mode::Marker, 0, "MARKER-ALPHA");
    MockServer mock_b(MockServer::Mode::Marker, 0, "MARKER-BETA");

    McpClient a;
    McpClient b;
    CHECK(a.connect_stream(mock_a.release_client_fd()));
    CHECK(b.connect_stream(mock_b.release_client_fd()));

    std::atomic<int> bad{0};
    std::atomic<int> good{0};

    auto worker = [&](McpClient& c, const char* own, const char* other) {
        for (int i = 0; i < kCalls; ++i) {
            const McpResult r = c.call_tool("echo", "{}");
            if (!r.ok || r.content_json.find(own) == std::string::npos ||
                r.content_json.find(other) != std::string::npos) {
                ++bad;
            } else {
                ++good;
            }
        }
    };

    std::thread ta(worker, std::ref(a), "MARKER-ALPHA", "MARKER-BETA");
    std::thread tb(worker, std::ref(b), "MARKER-BETA", "MARKER-ALPHA");
    ta.join();
    tb.join();

    CHECK(bad.load() == 0);
    CHECK(good.load() == 2 * kCalls);
    std::printf("isolation: %d/%d responses carried only their own marker\n",
                good.load(), 2 * kCalls);

    a.shutdown();
    b.shutdown();
    mock_a.stop_and_join();
    mock_b.stop_and_join();
}

/* ---------------------------------------------------------------------------
 * (d) bounded memory.
 *
 * Policy: a reply is ACCEPTED only while it fits the configured
 * max_response_bytes cap (default 16 MiB); it is REFUSED with a typed
 * Ebudget error otherwise.  Both directions are proven below.
 * ------------------------------------------------------------------------ */

void test_one_mib_reply_bounded() {
    constexpr size_t kBig = 1024 * 1024; /* 1 MiB */
    {
        MockServer mock(MockServer::Mode::BigReply, kBig, "TAIL-MARKER");
        McpClient client;
        CHECK(client.max_response_bytes() == 16u * 1024u * 1024u);
        CHECK(client.connect_stream(mock.release_client_fd()));

        const McpResult r = client.call_tool("echo", "{}");
        CHECK(r.ok);
        /* Explicit size check: the whole 1 MiB blob plus the tail marker. */
        CHECK(r.content_json.size() >= kBig);
        CHECK(r.content_json.find("TAIL-MARKER") != std::string::npos);
        std::printf("1 MiB reply accepted, content_json = %zu bytes (cap %zu)\n",
                    r.content_json.size(), client.max_response_bytes());

        client.shutdown();
        mock.stop_and_join();
    }
    {
        /* Same server payload, but the cap is far below it: typed refusal. */
        MockServer mock(MockServer::Mode::BigReply, kBig, "TAIL-MARKER");
        McpClient client;
        client.set_max_response_bytes(64 * 1024);
        CHECK(client.connect_stream(mock.release_client_fd()));

        const McpResult r = client.call_tool("echo", "{}");
        CHECK(!r.ok);
        CHECK(r.content_json.empty());
        CHECK(r.error_code == "Ebudget");
        CHECK(client.last_error() == McpError::Ebudget);
        std::printf("1 MiB reply refused with %s under cap %zu\n",
                    r.error_code.c_str(), client.max_response_bytes());

        client.shutdown();
        mock.stop_and_join();
    }
}

void test_10k_requests_flat_rss() {
    constexpr int kRequests = 10000;
    MockServer mock(MockServer::Mode::Normal);
    McpClient client;
    CHECK(client.connect_stream(mock.release_client_fd()));

    /* Warm up so the allocator reaches steady state before measuring. */
    for (int i = 0; i < 64; ++i) {
        const McpResult r = client.call_tool("echo", "{}");
        CHECK(r.ok);
    }
    const long before = rss_kib();
    int ok = 0;
    for (int i = 0; i < kRequests; ++i) {
        const McpResult r = client.call_tool("echo", "{}");
        if (r.ok) ++ok;
    }
    const long after = rss_kib();
    const long delta = after - before;

    CHECK(ok == kRequests);
    kFlatRssBudget.report();
    const long long delta_kib = delta > 0 ? delta : 0;
    CHECK(static_cast<unsigned long long>(delta_kib) <=
          kFlatRssBudget.ceiling_bytes() / 1024); /* <= 8 MiB native, 72 MiB ASan */
    std::printf("%d/%d sequential requests ok; RSS %ld -> %ld KiB (delta %+ld KiB)\n",
                ok, kRequests, before, after, delta);

    client.shutdown();
    mock.stop_and_join();
}

void test_egress_allowlist() {
    McpClient client;

    /* Empty allowlist denies before any DNS or socket work. */
    CHECK(!client.connect_http("evil.example.com", 80));
    CHECK(client.last_error() == McpError::Eegress);
    CHECK(!client.connected());

    client.allow_host("Allowed.Example.com");
    CHECK(client.host_allowed("allowed.example.com"));
    CHECK(client.host_allowed("ALLOWED.EXAMPLE.COM"));
    CHECK(!client.host_allowed("evil.example.com"));

    /* A different host is still rejected by the allowlist. */
    CHECK(!client.connect_http("other.example.com", 80));
    CHECK(client.last_error() == McpError::Eegress);
}

void test_no_fd_leak_after_shutdown() {
    const size_t before = count_fds();
    {
        MockServer mock(MockServer::Mode::Normal);
        McpClient client;
        CHECK(client.connect_stream(mock.release_client_fd()));
        std::string err;
        CHECK(client.initialize(&err));
        client.shutdown();
        mock.stop_and_join();
    }
    const size_t after = count_fds();
    CHECK(before == after);
}

/* ---------------------------------------------------------------------------
 * Plan 23 transport hardening (R63): UDS, TLS/auth fail-closed, framing,
 * authority/session binding, cancellation, backpressure.
 * ------------------------------------------------------------------------ */

std::string make_temp_dir(const char* tag) {
    char tmpl[160];
    std::snprintf(tmpl, sizeof tmpl, "/tmp/opencode/%s_XXXXXX", tag);
    char* d = ::mkdtemp(tmpl);
    if (d == nullptr) {
        std::snprintf(tmpl, sizeof tmpl, "/tmp/%s_XXXXXX", tag);
        d = ::mkdtemp(tmpl);
    }
    return d != nullptr ? std::string(d) : std::string();
}

class UdsMockServer {
public:
    UdsMockServer(const std::string& dir, std::string session_id,
                  std::string authority_id = {})
        : path_(dir + "/mcp.sock"),
          session_id_(std::move(session_id)),
          authority_id_(std::move(authority_id)) {
        ::unlink(path_.c_str());
        listen_fd_ = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (listen_fd_ < 0) return;
        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        if (path_.size() >= sizeof(addr.sun_path)) return;
        std::memcpy(addr.sun_path, path_.c_str(), path_.size() + 1);
        if (::bind(listen_fd_, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
            return;
        }
        (void)::chmod(path_.c_str(), 0600);
        if (::listen(listen_fd_, 2) != 0) return;
        thread_ = std::thread([this] { run(); });
    }

    ~UdsMockServer() { stop(); }

    bool ok() const { return listen_fd_ >= 0; }
    const std::string& path() const { return path_; }

    void stop() {
        if (stop_.exchange(true)) return;
        if (listen_fd_ >= 0) ::shutdown(listen_fd_, SHUT_RDWR);
        if (server_fd_ >= 0) ::shutdown(server_fd_, SHUT_RDWR);
        if (thread_.joinable()) thread_.join();
        if (server_fd_ >= 0) {
            ::close(server_fd_);
            server_fd_ = -1;
        }
        if (listen_fd_ >= 0) {
            ::close(listen_fd_);
            listen_fd_ = -1;
        }
        if (!path_.empty()) ::unlink(path_.c_str());
    }

    std::vector<std::string> received_lines() {
        std::lock_guard<std::mutex> lk(mu_);
        return lines_;
    }

private:
    void handle(const std::string& line) {
        {
            std::lock_guard<std::mutex> lk(mu_);
            lines_.push_back(line);
        }
        const std::string reply = normal_response(line, session_id_, authority_id_);
        if (reply.empty()) return;
        size_t off = 0;
        while (off < reply.size()) {
            const ssize_t n =
                ::send(server_fd_, reply.data() + off, reply.size() - off, MSG_NOSIGNAL);
            if (n <= 0) return;
            off += static_cast<size_t>(n);
        }
    }

    void run() {
        while (!stop_.load()) {
            pollfd p{listen_fd_, POLLIN, 0};
            const int rc = ::poll(&p, 1, 50);
            if (rc <= 0) continue;
            const int conn = ::accept(listen_fd_, nullptr, nullptr);
            if (conn < 0) continue;
            server_fd_ = conn;
            break;
        }
        if (server_fd_ < 0) return;
        std::string buf;
        char tmp[4096];
        while (!stop_.load()) {
            pollfd p{server_fd_, POLLIN, 0};
            const int rc = ::poll(&p, 1, 50);
            if (rc <= 0) continue;
            const ssize_t n = ::recv(server_fd_, tmp, sizeof tmp, 0);
            if (n <= 0) break;
            buf.append(tmp, static_cast<size_t>(n));
            size_t pos = 0;
            while ((pos = buf.find('\n')) != std::string::npos) {
                std::string line = buf.substr(0, pos);
                buf.erase(0, pos + 1);
                if (!line.empty() && line.back() == '\r') line.pop_back();
                handle(line);
            }
        }
    }

    std::string       path_;
    std::string       session_id_;
    std::string       authority_id_;
    int               listen_fd_ = -1;
    int               server_fd_ = -1;
    std::atomic<bool> stop_{false};
    std::thread       thread_;
    std::mutex        mu_;
    std::vector<std::string> lines_;
};

void test_uds_roundtrip_and_permissions() {
    const std::string dir = make_temp_dir("r63_uds");
    CHECK(!dir.empty());
    if (dir.empty()) return;

    {
        const size_t before = count_fds();
        UdsMockServer server(dir, "hns_uds_session_000000000001");
        CHECK(server.ok());
        if (!server.ok()) {
            ::rmdir(dir.c_str());
            return;
        }
        McpClient client;
        std::string err;
        CHECK(client.connect_uds(server.path(), &err));
        CHECK(err.empty());
        CHECK(client.connected());
        CHECK(client.transport() == McpClient::Transport::Uds);
        CHECK(client.initialize(&err));
        CHECK(err.empty());
        CHECK(client.session_id() == "hns_uds_session_000000000001");
        const McpResult r = client.call_tool("echo", "{\"text\":\"uds\"}");
        CHECK(r.ok);
        CHECK(r.content_json.find("hello") != std::string::npos);
        const auto lines = server.received_lines();
        CHECK(lines.size() >= 3); /* initialize, initialized, tools/call */
        client.shutdown();
        CHECK(!client.connected());
        server.stop();
        const size_t after = count_fds();
        CHECK(before == after);
    }

    /* A group/world-writable socket path is refused before connect. */
    {
        const std::string path = dir + "/wide.sock";
        ::unlink(path.c_str());
        const int s = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        CHECK(s >= 0);
        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);
        CHECK(::bind(s, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0);
        (void)::chmod(path.c_str(), 0666);
        ::close(s);
        McpClient client;
        std::string err;
        CHECK(!client.connect_uds(path, &err));
        CHECK(client.last_error() == McpError::Eegress);
        CHECK(err.find("group/world writable") != std::string::npos);
        CHECK(!client.connected());
        ::unlink(path.c_str());
    }

    /* Non-socket path is refused typed, not treated as a stream. */
    {
        const std::string path = dir + "/not_a_socket";
        ::close(::open(path.c_str(), O_CREAT | O_WRONLY | O_TRUNC, 0600));
        McpClient client;
        std::string err;
        CHECK(!client.connect_uds(path, &err));
        CHECK(client.last_error() == McpError::Etransport);
        ::unlink(path.c_str());
    }
    ::rmdir(dir.c_str());
}

void test_tls_and_auth_fail_closed() {
    CHECK(std::string(cyber::mcp_client::mcp_error_name(McpError::Enodata)) == "Enodata");
    CHECK(std::string(cyber::mcp_client::mcp_error_name(McpError::Eauth)) == "Eauth");
    CHECK(std::string(cyber::mcp_client::mcp_error_name(McpError::Eauthority)) == "Eauthority");
    CHECK(std::string(cyber::mcp_client::mcp_error_name(McpError::Ecancelled)) == "Ecancelled");

    /* Plain HTTP to a TLS-required host refuses before DNS/socket work. */
    {
        McpClient client;
        client.allow_host("api.example.invalid");
        client.require_tls_for_host("API.Example.Invalid");
        CHECK(client.host_requires_tls("api.example.invalid"));
        CHECK(!client.connect_http("api.example.invalid", 443));
        CHECK(client.last_error() == McpError::Enodata);
        CHECK(client.last_error_message().find("NODATA:tls-required-no-plaintext-downgrade") !=
              std::string::npos);
        CHECK(client.last_error_message().find("CW_A23_TLS_DOWNGRADE") != std::string::npos);
        CHECK(!client.connected());
    }

    /* HTTPS without credentials is typed NODATA:tls-credentials-missing. */
    {
        McpClient client;
        client.allow_host("secure.example.invalid");
        CHECK(!client.connect_https("secure.example.invalid", 443));
        CHECK(client.last_error() == McpError::Enodata);
        CHECK(client.last_error_message().find("NODATA:tls-credentials-missing") !=
              std::string::npos);
        CHECK(client.last_error_message().find("CW_A23_TLS_DOWNGRADE") != std::string::npos);
        CHECK(!client.connected());

        /* Configured but unreadable material is classified, not guessed. */
        McpTlsPolicy policy;
        policy.ca_file = "/nonexistent/ca.pem";
        policy.client_cert_file = "/nonexistent/client.crt";
        policy.client_key_file = "/nonexistent/client.key";
        CHECK(policy.configured());
        client.set_tls_policy(policy);
        CHECK(client.tls_configured());
        CHECK(!client.connect_https("secure.example.invalid", 443));
        CHECK(client.last_error() == McpError::Enodata);
        CHECK(client.last_error_message().find("NODATA:tls-certificate-unreadable") !=
              std::string::npos);
        CHECK(client.last_error_message().find("CW_A23_TLS_DOWNGRADE") !=
              std::string::npos);
        CHECK(!client.connected());
    }

    /* Even complete, well-formed material fails closed: TLS is not
     * implemented. No plaintext socket is opened and the claim stays NODATA. */
    {
        const std::string dir = make_temp_dir("r63_tls");
        const std::string ca    = dir + "/ca.pem";
        const std::string cert  = dir + "/client.crt";
        const std::string key   = dir + "/client.key";
        const auto write_file = [](const std::string& path, const char* text) {
            std::ofstream out(path, std::ios::binary);
            out << text;
        };
        write_file(ca, "-----BEGIN CERTIFICATE-----\nca\n-----END CERTIFICATE-----\n");
        write_file(cert, "-----BEGIN CERTIFICATE-----\nclient\n-----END CERTIFICATE-----\n");
        write_file(key, "-----BEGIN PRIVATE KEY-----\nkey\n-----END PRIVATE KEY-----\n");

        McpClient client;
        client.allow_host("secure.example.invalid");
        McpTlsPolicy policy;
        policy.ca_file = ca;
        policy.client_cert_file = cert;
        policy.client_key_file = key;
        client.set_tls_policy(policy);
        CHECK(!client.connect_https("secure.example.invalid", 443));
        CHECK(client.last_error() == McpError::Enodata);
        CHECK(client.last_error_message().find("NODATA:tls-not-implemented") !=
              std::string::npos);
        CHECK(!client.connected());

        /* A malformed cert is distinguished from a missing TLS stack. */
        write_file(cert, "not a certificate\n");
        CHECK(!client.connect_https("secure.example.invalid", 443));
        CHECK(client.last_error_message().find("NODATA:tls-certificate-malformed") !=
              std::string::npos);
    }

    /* Non-loopback plaintext without auth is NODATA; with bearer it is a
     * downgrade refusal (bearer must not cross plaintext). */
    {
        McpClient client;
        client.allow_host("remote.example.invalid");
        CHECK(!client.connect_http("remote.example.invalid", 8080));
        CHECK(client.last_error() == McpError::Enodata);
        CHECK(client.last_error_message().find("NODATA:auth-not-configured") !=
              std::string::npos);

        CHECK(client.set_auth_token("token-123"));
        CHECK(client.auth_configured());
        CHECK(!client.set_auth_token("bad token"));
        CHECK(!client.set_auth_token("bad\r\ntoken"));
        CHECK(!client.connect_http("remote.example.invalid", 8080));
        CHECK(client.last_error() == McpError::Enodata);
        CHECK(client.last_error_message().find("NODATA:tls-required-for-bearer") !=
              std::string::npos);
        CHECK(client.last_error_message().find("CW_A23_TLS_DOWNGRADE") !=
              std::string::npos);
        CHECK(!client.connected());
    }

    /* Allowlist order is preserved ahead of TLS/auth policy. */
    {
        McpClient client;
        client.require_tls_for_host("denied.example.invalid");
        CHECK(!client.connect_http("denied.example.invalid", 80));
        CHECK(client.last_error() == McpError::Eegress);
    }
}

class HttpMockServer {
public:
    HttpMockServer(std::string session_id, std::string rotated_session = {})
        : session_id_(std::move(session_id)),
          rotated_session_(std::move(rotated_session)) {
        listen_fd_ = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (listen_fd_ < 0) return;
        int one = 1;
        (void)::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (::bind(listen_fd_, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
            return;
        }
        socklen_t len = sizeof(addr);
        if (::getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&addr), &len) != 0) return;
        port_ = ntohs(addr.sin_port);
        if (::listen(listen_fd_, 8) != 0) return;
        thread_ = std::thread([this] { run(); });
    }

    ~HttpMockServer() { stop(); }

    bool ok() const { return listen_fd_ >= 0 && port_ != 0; }
    uint16_t port() const { return port_; }

    void stop() {
        if (stop_.exchange(true)) return;
        if (listen_fd_ >= 0) ::shutdown(listen_fd_, SHUT_RDWR);
        if (thread_.joinable()) thread_.join();
        if (listen_fd_ >= 0) {
            ::close(listen_fd_);
            listen_fd_ = -1;
        }
    }

    std::vector<std::string> requests() {
        std::lock_guard<std::mutex> lk(mu_);
        return requests_;
    }

private:
    void respond(int fd, int status, const std::string& reason, const std::string& body,
                 const std::string& session) {
        std::string out = "HTTP/1.1 " + std::to_string(status) + " " + reason + "\r\n";
        out += "Content-Type: application/json\r\n";
        out += "Content-Length: " + std::to_string(body.size()) + "\r\n";
        out += "Mcp-Session-Id: " + session + "\r\n";
        out += "Connection: close\r\n\r\n";
        out += body;
        size_t off = 0;
        while (off < out.size()) {
            const ssize_t n = ::send(fd, out.data() + off, out.size() - off, MSG_NOSIGNAL);
            if (n <= 0) return;
            off += static_cast<size_t>(n);
        }
    }

    void serve(int fd) {
        std::string buf;
        char tmp[4096];
        size_t hdr_end = std::string::npos;
        while (hdr_end == std::string::npos) {
            const ssize_t n = ::recv(fd, tmp, sizeof tmp, 0);
            if (n <= 0) return;
            buf.append(tmp, static_cast<size_t>(n));
            hdr_end = buf.find("\r\n\r\n");
            if (buf.size() > 1024 * 1024) return;
        }
        const std::string head = buf.substr(0, hdr_end);
        size_t content_length = 0;
        const std::string key = "Content-Length:";
        const size_t cp = head.find(key);
        if (cp != std::string::npos) {
            content_length = static_cast<size_t>(std::strtoull(head.c_str() + cp + key.size(),
                                                               nullptr, 10));
        }
        std::string body = buf.substr(hdr_end + 4);
        while (body.size() < content_length) {
            const ssize_t n = ::recv(fd, tmp, sizeof tmp, 0);
            if (n <= 0) return;
            body.append(tmp, static_cast<size_t>(n));
        }
        {
            std::lock_guard<std::mutex> lk(mu_);
            requests_.push_back(head + "\r\n\r\n" + body);
        }
        const bool is_init = body.find("\"method\":\"initialize\"") != std::string::npos;
        const bool is_note =
            body.find("\"method\":\"notifications/initialized\"") != std::string::npos;
        std::string session = session_id_;
        if (!is_init && !is_note && !rotated_session_.empty()) {
            session = rotated_session_;
        }
        const std::string reply = normal_response(body, session, {});
        if (reply.empty()) {
            respond(fd, 202, "Accepted", "", session);
        } else {
            respond(fd, 200, "OK", reply, session);
        }
    }

    void run() {
        while (!stop_.load()) {
            pollfd p{listen_fd_, POLLIN, 0};
            const int rc = ::poll(&p, 1, 50);
            if (rc <= 0) continue;
            const int conn = ::accept(listen_fd_, nullptr, nullptr);
            if (conn < 0) continue;
            serve(conn);
            ::close(conn);
        }
    }

    std::string       session_id_;
    std::string       rotated_session_;
    int               listen_fd_ = -1;
    uint16_t          port_ = 0;
    std::atomic<bool> stop_{false};
    std::thread       thread_;
    std::mutex        mu_;
    std::vector<std::string> requests_;
};

void test_http_bearer_and_session_rotation() {
    {
        HttpMockServer server("hns_http_session_00000000001");
        CHECK(server.ok());
        if (!server.ok()) return;
        McpClient client;
        CHECK(client.set_auth_token("s3cr3t-bearer-token"));
        client.allow_host("127.0.0.1");
        CHECK(client.connect_http("127.0.0.1", server.port()));
        std::string err;
        CHECK(client.initialize(&err));
        CHECK(err.empty());
        CHECK(client.session_id() == "hns_http_session_00000000001");
        const McpResult r = client.call_tool("echo", "{\"text\":\"http\"}");
        CHECK(r.ok);
        CHECK(r.content_json.find("hello") != std::string::npos);
        const auto reqs = server.requests();
        CHECK(reqs.size() >= 3);
        bool saw_auth = false;
        bool saw_session_after_init = false;
        for (const auto& req : reqs) {
            if (req.find("Authorization: Bearer s3cr3t-bearer-token") != std::string::npos) {
                saw_auth = true;
            }
            if (req.find("\"method\":\"tools/call\"") != std::string::npos &&
                req.find("Mcp-Session-Id: hns_http_session_00000000001") !=
                    std::string::npos) {
                saw_session_after_init = true;
            }
        }
        CHECK(saw_auth);
        CHECK(saw_session_after_init);
        client.shutdown();
        server.stop();
    }

    /* Mid-connection session-id rotation is an authority failure. */
    {
        HttpMockServer server("hns_http_session_00000000001",
                              "hns_other_session_00000000002");
        CHECK(server.ok());
        if (!server.ok()) return;
        McpClient client;
        client.allow_host("127.0.0.1");
        CHECK(client.connect_http("127.0.0.1", server.port()));
        std::string err;
        CHECK(client.initialize(&err));
        const McpResult r = client.call_tool("echo", "{}");
        CHECK(!r.ok);
        CHECK(r.error_code == "Eauthority");
        CHECK(r.error_message.find("session id changed") != std::string::npos);
        CHECK(client.last_error() == McpError::Eauthority);
        client.shutdown();
        server.stop();
    }
}

void test_batch_trailing_and_request_bounds() {
    {
        MockServer mock(MockServer::Mode::Batch);
        McpClient client;
        CHECK(client.connect_stream(mock.release_client_fd()));
        const McpResult r = client.call_tool("echo", "{}");
        CHECK(!r.ok);
        CHECK(r.content_json.empty());
        CHECK(r.error_code == "Eprotocol");
        CHECK(r.error_message.find("batch") != std::string::npos);
        CHECK(client.last_error() == McpError::Eprotocol);
        client.shutdown();
        mock.stop_and_join();
    }
    {
        MockServer mock(MockServer::Mode::Trailing);
        McpClient client;
        CHECK(client.connect_stream(mock.release_client_fd()));
        const McpResult r = client.call_tool("echo", "{}");
        CHECK(!r.ok);
        CHECK(r.error_code == "Eprotocol");
        CHECK(r.error_message.find("trailing") != std::string::npos);
        client.shutdown();
        mock.stop_and_join();
    }
    {
        MockServer mock(MockServer::Mode::Normal);
        McpClient client;
        CHECK(client.connect_stream(mock.release_client_fd()));
        CHECK(client.max_request_bytes() == 4u * 1024u * 1024u);
        client.set_max_request_bytes(128);
        CHECK(client.max_request_bytes() == 128);
        const McpResult too_big = client.call_tool("echo", "{\"text\":\"" + std::string(200, 'x') + "\"}");
        CHECK(!too_big.ok);
        CHECK(too_big.error_code == "Ebudget");
        CHECK(client.last_error() == McpError::Ebudget);
        /* Invalid arguments object is rejected locally, never sent. */
        const McpResult bad_args = client.call_tool("echo", "[1,2,3]");
        CHECK(!bad_args.ok);
        CHECK(bad_args.error_code == "Eprotocol");
        client.set_max_request_bytes(4u * 1024u * 1024u);
        const McpResult ok = client.call_tool("echo", "{}");
        CHECK(ok.ok);
        client.shutdown();
        mock.stop_and_join();
    }
}

void test_tool_name_json_escaping() {
    MockServer mock(MockServer::Mode::Marker, 0, "ESCAPE-OK");
    mock.enable_record();
    McpClient client;
    CHECK(client.connect_stream(mock.release_client_fd()));
    const McpResult r =
        client.call_tool("bad\",\"method\":\"tools/list\",\"x\":\"line\nbreak", "{}");
    CHECK(r.ok);
    CHECK(r.content_json.find("ESCAPE-OK") != std::string::npos);
    const auto lines = mock.received_lines();
    CHECK(!lines.empty());
    if (!lines.empty()) {
        const std::string& line = lines.back();
        CHECK(line.find('\n') == std::string::npos);
        CHECK(line.find("\"method\":\"tools/call\"") != std::string::npos);
        /* The injected method text is escaped inside the name string. */
        CHECK(line.find("\\\"method\\\":\\\"tools/list\\\"") != std::string::npos);
        CHECK(line.find("\"method\":\"tools/list\"") == std::string::npos);
    }
    client.shutdown();
    mock.stop_and_join();
}

void test_cancellation_propagation() {
    MockServer mock(MockServer::Mode::Slow);
    mock.set_slow_ms(350);
    mock.enable_record();
    McpClient client;
    client.set_timeout_ms(5000);
    CHECK(client.connect_stream(mock.release_client_fd()));

    std::atomic<bool> call_done{false};
    McpResult cancelled;
    std::thread caller([&] {
        cancelled = client.call_tool("echo", "{}");
        call_done.store(true);
    });
    const auto t0 = std::chrono::steady_clock::now();
    /* Wait for the request id to be assigned, then cancel from this thread. */
    for (int i = 0; i < 100; ++i) {
        if (client.last_request_id() != 0) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    const uint64_t inflight = client.last_request_id();
    CHECK(inflight != 0);
    CHECK(client.cancel_request(inflight, "test-abort"));
    caller.join();
    const long long waited = elapsed_ms(t0);
    CHECK(call_done.load());
    CHECK(!cancelled.ok);
    CHECK(cancelled.error_code == "Ecancelled");
    CHECK(cancelled.content_json.empty());
    CHECK(client.last_error() == McpError::Ecancelled);
    CHECK(waited < 300); /* observed well before the 350 ms server delay */
    std::printf("cancel fired after %lld ms\n", waited);

    /* Let the slow server wake, send its late response, and consume the
     * cancellation notification; the next call skips the stale id. */
    std::this_thread::sleep_for(std::chrono::milliseconds(450));
    const McpResult second = client.call_tool("echo", "{}");
    CHECK(second.ok);
    CHECK(second.content_json.find("hello") != std::string::npos);
    bool saw_cancel = false;
    for (const auto& line : mock.received_lines()) {
        if (line.find("\"method\":\"notifications/cancelled\"") != std::string::npos &&
            line.find("\"requestId\":" + std::to_string(inflight)) != std::string::npos) {
            saw_cancel = true;
        }
    }
    CHECK(saw_cancel);
    client.shutdown();
    mock.stop_and_join();
}

void test_authority_and_session_binding() {
    /* Matching expected session + declared authority succeeds; calls carry the
     * bound session id and authority in params._meta. */
    {
        MockServer mock(MockServer::Mode::Normal, 4096, {},
                        "hns_01TEST000000000000000001", "authority-A");
        mock.enable_record();
        McpClient client;
        client.set_client_name("plan23-client-a");
        client.set_expected_session("hns_01TEST000000000000000001");
        client.set_authority("authority-A");
        client.set_expected_authority("authority-A");
        client.set_require_session_bound(true);
        CHECK(client.connect_stream(mock.release_client_fd()));
        std::string err;
        CHECK(client.initialize(&err));
        CHECK(err.empty());
        CHECK(client.session_id() == "hns_01TEST000000000000000001");
        CHECK(client.server_authority_id() == "authority-A");
        CHECK(client.server_authority_role() == "authority");
        const McpResult ok = client.call_tool("echo", "{}");
        CHECK(ok.ok);
        bool saw_meta = false;
        bool saw_init_authority = false;
        for (const auto& line : mock.received_lines()) {
            if (line.find("\"method\":\"tools/call\"") != std::string::npos &&
                line.find("\"session_id\":\"hns_01TEST000000000000000001\"") !=
                    std::string::npos &&
                line.find("\"authority\":\"authority-A\"") != std::string::npos) {
                saw_meta = true;
            }
            if (line.find("\"method\":\"initialize\"") != std::string::npos &&
                line.find("\"authority\":\"authority-A\"") != std::string::npos &&
                line.find("\"name\":\"plan23-client-a\"") != std::string::npos) {
                saw_init_authority = true;
            }
        }
        CHECK(saw_meta);
        CHECK(saw_init_authority);
        client.shutdown();
        mock.stop_and_join();
    }

    /* Wrong expected session is refused at initialize (Eauthority). */
    {
        MockServer mock(MockServer::Mode::Normal, 4096, {},
                        "hns_01TEST000000000000000001");
        McpClient client;
        client.set_expected_session("hns_01TEST000000000000000099");
        CHECK(client.connect_stream(mock.release_client_fd()));
        std::string err;
        CHECK(!client.initialize(&err));
        CHECK(client.last_error() == McpError::Eauthority);
        CHECK(err.find("session id mismatch") != std::string::npos);
        client.shutdown();
        mock.stop_and_join();
    }

    /* A different declared authority is refused client-side as a second
     * authority even if the peer answers with a success result. */
    {
        MockServer mock(MockServer::Mode::Normal, 4096, {},
                        "hns_01TEST000000000000000001", "authority-A");
        McpClient client;
        client.set_authority("authority-B", McpAuthorityRole::Authority);
        CHECK(client.connect_stream(mock.release_client_fd()));
        std::string err;
        CHECK(!client.initialize(&err));
        CHECK(client.last_error() == McpError::Eauthority);
        CHECK(err.find("second authority refused") != std::string::npos);
        client.shutdown();
        mock.stop_and_join();
    }

    /* Requiring a bound session rejects calls when the peer is sessionless. */
    {
        MockServer mock(MockServer::Mode::Normal);
        McpClient client;
        client.set_require_session_bound(true);
        CHECK(client.connect_stream(mock.release_client_fd()));
        std::string err;
        CHECK(client.initialize(&err)); /* initialize itself did not bind */
        CHECK(client.session_id().empty());
        const McpResult r = client.call_tool("echo", "{}");
        CHECK(!r.ok);
        CHECK(r.error_code == "Eauthority");
        CHECK(r.error_message.find("session not bound") != std::string::npos);
        client.shutdown();
        mock.stop_and_join();
    }

    /* Authority role name helper is stable. */
    CHECK(std::string(cyber::mcp_client::mcp_authority_role_name(
              McpAuthorityRole::Authority)) == "authority");
    CHECK(std::string(cyber::mcp_client::mcp_authority_role_name(
              McpAuthorityRole::Subordinate)) == "subordinate");
}

void test_write_backpressure_timeout_bounded() {
    int sv[2] = {-1, -1};
    CHECK(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    if (sv[0] < 0) return;
    /* Shrink the send buffer and never read on the peer side. */
    int small = 4096;
    (void)::setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &small, sizeof small);
    McpClient client;
    client.set_timeout_ms(100);
    CHECK(client.connect_stream(sv[0]));
    const std::string big_args = "{\"text\":\"" + std::string(2 * 1024 * 1024, 'x') + "\"}";
    const auto t0 = std::chrono::steady_clock::now();
    const McpResult r = client.call_tool("echo", big_args);
    const long long waited = elapsed_ms(t0);
    CHECK(!r.ok);
    CHECK(r.error_code == "Etimeout");
    CHECK(client.last_error() == McpError::Etimeout);
    CHECK(waited >= 50);
    CHECK(waited <= 1500);
    std::printf("write backpressure timeout fired after %lld ms\n", waited);
    client.shutdown();
    ::close(sv[1]);
}

} // namespace

/* Plan 23 §2/§5 federation registry: exactly one authority, no subordinate
 * self-promotion, and single-use monotonic lease epochs. The EpochGuard is the
 * subordinate-side half of the cut-wire: it refuses a replayed epoch. */
void test_federation_registry_authority_and_lease_epoch() {
    using namespace cyber::mcp_federation;

    FederationRegistry fed("authority-A");
    CHECK(fed.authority_id() == "authority-A");
    CHECK(fed.session_count() == 0);

    /* --- authority declaration ----------------------------------------- */
    const Declaration first = fed.declare("hns_a1", Role::Authority, "authority-A");
    CHECK(first.ok());
    CHECK(fed.is_authority("hns_a1"));
    CHECK(std::string(role_name(first.role)) == "authority");

    /* Idempotent re-declaration keeps the same epoch. */
    const Declaration again = fed.declare("hns_a1", Role::Authority, "authority-A");
    CHECK(again.ok());
    CHECK(again.epoch == first.epoch);

    /* A second session claiming the same authority is the duplicate. */
    const Declaration duplicate = fed.declare("hns_a2", Role::Authority, "authority-A");
    CHECK(duplicate.code == DeclarationCode::DuplicateAuthority);
    CHECK(std::string(declaration_token(duplicate.code)) == "RED:duplicate-authority");
    CHECK(!fed.is_authority("hns_a2"));

    /* A different authority id is unknown to this server, not accepted. */
    const Declaration unknown = fed.declare("hns_a3", Role::Authority, "authority-B");
    CHECK(unknown.code == DeclarationCode::AuthorityUnknown);

    /* --- subordinate declaration and self-promotion --------------------- */
    const Declaration sub = fed.declare("hns_s1", Role::Subordinate, "authority-A");
    CHECK(sub.ok());
    CHECK(fed.is_subordinate("hns_s1"));
    const Declaration promote = fed.declare("hns_s1", Role::Authority, "authority-A");
    CHECK(promote.code == DeclarationCode::SelfPromotion);
    CHECK(fed.is_subordinate("hns_s1"));

    /* --- lease admission: expiry, replay, epoch, subject, authority ----- */
    Lease lease;
    lease.id         = "lease-1";
    lease.epoch      = 1;
    lease.expires_ns = 1000;
    const LeaseDecision ok = fed.admit_lease("hns_a1", lease, 10);
    CHECK(ok.ok());
    CHECK(ok.epoch == 1);

    /* Exact replay of the consumed request is refused. */
    const LeaseDecision replay = fed.admit_lease("hns_a1", lease, 10);
    CHECK(replay.code == LeaseCode::Replayed);
    CHECK(std::string(lease_token(replay.code)) == "RED:lease-replayed");

    /* Same epoch, different lease id: stale epoch, not a fresh admission. */
    Lease stale = lease;
    stale.id    = "lease-0";
    CHECK(fed.admit_lease("hns_a1", stale, 10).code == LeaseCode::EpochStale);

    /* Expired wins over other field errors: an expired lease is never used. */
    Lease expired = lease;
    expired.id         = "lease-2";
    expired.epoch      = 2;
    expired.expires_ns = 5;
    CHECK(fed.admit_lease("hns_a1", expired, 10).code == LeaseCode::Expired);

    /* Missing id/epoch/expiry is malformed, never "never expires". */
    Lease malformed;
    CHECK(fed.admit_lease("hns_a1", malformed, 10).code == LeaseCode::Malformed);

    /* Subject and authority binding. */
    Lease wrong_subject = lease;
    wrong_subject.id      = "lease-3";
    wrong_subject.epoch   = 2;
    wrong_subject.subject = "hns_other";
    CHECK(fed.admit_lease("hns_a1", wrong_subject, 10).code ==
          LeaseCode::SubjectMismatch);
    Lease wrong_authority = wrong_subject;
    wrong_authority.subject   = "hns_a1";
    wrong_authority.authority = "authority-B";
    CHECK(fed.admit_lease("hns_a1", wrong_authority, 10).code ==
          LeaseCode::AuthorityMismatch);

    /* A strictly newer epoch is admitted. */
    Lease next = lease;
    next.id    = "lease-4";
    next.epoch = 2;
    CHECK(fed.admit_lease("hns_a1", next, 10).ok());

    /* --- two-sided cut-wire -------------------------------------------- */
    /* Authority side: cut revokes everything through the last epoch. */
    CHECK(fed.cut("hns_a1"));
    CHECK(!fed.cut("hns_absent"));
    CHECK(fed.revoked_through("hns_a1") == 2);
    /* Re-presenting an epoch consumed before the cut is revoked, and that
     * verdict wins over the ordinary replay verdict. */
    Lease after_cut = next;
    after_cut.id    = "lease-5";
    after_cut.epoch = 2;
    CHECK(fed.admit_lease("hns_a1", after_cut, 10).code == LeaseCode::Revoked);
    /* A genuinely newer epoch is a fresh lease after the cut... */
    after_cut.epoch = 3;
    CHECK(fed.admit_lease("hns_a1", after_cut, 10).ok());
    /* ...and still monotonic. */
    after_cut.epoch = 4;
    CHECK(fed.admit_lease("hns_a1", after_cut, 10).ok());

    /* Subordinate side: an authority epoch is accepted once and forward only,
     * so a response captured before the cut cannot be replayed. */
    EpochGuard guard;
    CHECK(!guard.accept(0));
    CHECK(guard.accept(1));
    CHECK(!guard.accept(1));
    CHECK(!guard.accept(0));
    CHECK(guard.accept(4));
    CHECK(!guard.accept(3));
    CHECK(guard.last() == 4);

    /* A subordinate can never consume a mutation lease. */
    Lease sub_lease;
    sub_lease.id         = "lease-sub";
    sub_lease.epoch      = 1;
    sub_lease.expires_ns = 1000;
    CHECK(fed.admit_lease("hns_s1", sub_lease, 10).code ==
          LeaseCode::SubordinateDenied);
    CHECK(fed.admit_lease("hns_absent", sub_lease, 10).code ==
          LeaseCode::NotDeclared);

    /* Snapshot is deterministic and carries the registry truth. */
    const std::string snap1 = fed.snapshot_json();
    const std::string snap2 = fed.snapshot_json();
    CHECK(snap1 == snap2);
    CHECK(snap1.find("\"role\":\"authority\"") != std::string::npos);
    CHECK(snap1.find("\"role\":\"subordinate\"") != std::string::npos);
    CHECK(snap1.find("\"lease_epoch\":4") != std::string::npos);

    CHECK(fed.release("hns_a1"));
    CHECK(!fed.release("hns_a1"));
    CHECK(fed.admit_lease("hns_a1", sub_lease, 10).code == LeaseCode::NotDeclared);
}

/* Plan 23 §3/§8 transport state helpers: loopback Origin only, printable bearer
 * tokens only, and TLS material classified without ever claiming TLS works. */
void test_transport_state_helpers() {
    using namespace cyber::mcp_transport;
    CHECK(origin_allowed(""));
    CHECK(origin_allowed("http://127.0.0.1:8765"));
    CHECK(origin_allowed("http://localhost"));
    CHECK(origin_allowed("http://[::1]:9000"));
    CHECK(!origin_allowed("http://evil.example.com"));
    CHECK(!origin_allowed("null"));
    CHECK(!origin_allowed("http://127.0.0.1@evil.example.com"));

    CHECK(auth_token_syntactically_valid("s3cret-token"));
    CHECK(!auth_token_syntactically_valid(""));
    CHECK(!auth_token_syntactically_valid("bad token"));
    CHECK(!auth_token_syntactically_valid("bad\r\ntoken"));

    CHECK(tls_material_state("", "") == "tls-credentials-missing");
    CHECK(tls_material_state("/nonexistent.crt", "/nonexistent.key") ==
          "tls-certificate-unreadable");
    CHECK(tls_ca_state("") == "");
}

int main() {
    test_handshake_list_and_call();
    test_roundtrip_id_and_payload();
    test_mismatched_id_is_eprotocol();
    test_malformed_is_eprotocol();
    test_timeout_is_etimeout();
    test_timeout_bounded_and_client_reusable();
    test_two_clients_isolated();
    test_one_mib_reply_bounded();
    test_10k_requests_flat_rss();
    test_egress_allowlist();
    test_no_fd_leak_after_shutdown();
    test_uds_roundtrip_and_permissions();
    test_tls_and_auth_fail_closed();
    test_http_bearer_and_session_rotation();
    test_batch_trailing_and_request_bounds();
    test_tool_name_json_escaping();
    test_cancellation_propagation();
    test_authority_and_session_binding();
    test_federation_registry_authority_and_lease_epoch();
    test_transport_state_helpers();
    test_write_backpressure_timeout_bounded();

    if (g_failures != 0) {
        std::fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    std::printf("all MCP client checks passed\n");
    return 0;
}
