/* Unit proof for the LM Studio client's residency / sleep-zone / thermal
 * surfaces against a real loopback HTTP server (no external CLI, no real GPU).
 *
 *   - /api/v0/models is the only surface that reports what is LOADED, so the
 *     probe's resident count is measured from it (discovery alone is not
 *     residency).
 *   - ensure_resident() leaves strictly ONE resident model.
 *   - the 21:00-09:00 sleep zone and the 76 C thermal ceiling are refused
 *     LOCALLY: every entry point returns a typed NODATA and the mock server
 *     observes ZERO accepted connections (no socket work at all).
 *   - with an injected daytime hour the probe proceeds and only then reports
 *     connection-refused against an absent server.
 *   - the boundary hours are exact: 20 awake, 21 quiet, 8 quiet, 9 awake.
 *
 * Every check is an observation of the mock server's state / accept count or
 * request log, never a counter the client merely echoes back.
 */

#include "cyber/lmstudio.hpp"
#include "cyber/load_profile.hpp"

#include "harness_root.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

int g_fail = 0;

#define CHECK(cond)                                                  \
    do {                                                             \
        if (!(cond)) {                                               \
            std::cerr << "FAIL line " << __LINE__ << ": " #cond "\n"; \
            ++g_fail;                                                \
        }                                                            \
    } while (0)

namespace fs = std::filesystem;
using cyber::fleet::ChatCompletionRequest;
using cyber::fleet::GpuVramLock;
using cyber::fleet::LmStudioClient;
using cyber::fleet::LmStudioConfig;
using cyber::fleet::LmStudioStatus;

fs::path scratch_dir() {
    static std::atomic<unsigned> counter{0};
    std::error_code ec;
    fs::path base = "/tmp/opencode";
    if (!fs::is_directory(base, ec)) base = fs::temp_directory_path();
    const fs::path dir = base / ("cyber_lmstudio_client_" + std::to_string(::getpid()) + "_" +
                                 std::to_string(counter.fetch_add(1)));
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);
    return dir;
}

/* Mirrors the library's dwell key normalization so a hand-written legacy file
 * uses exactly the keys the reader looks up. */
std::string normalized_key(const std::string& lock_path) {
    std::error_code ec;
    const auto      abs = fs::absolute(lock_path, ec);
    if (ec) return lock_path;
    return abs.lexically_normal().string();
}

std::string lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

/* Plan 42 INV-42-1 / LT-02 config-boundary guard (matches
 * test_config_integrity.cpp): active LM Studio config paths are absent and a
 * legacy request is refused as typed NODATA:lmstudio-archived. */
std::string legacy_lmstudio_refusal(const std::string& request) {
    const fs::path root = test_support::harness_root();
    const fs::path config = root / "config";
    const fs::path archive = config / "archive";
    const bool legacy = request == "lmstudio" || request == "lmstudio.toml" ||
                        request == "lmstudio_mcp.json" ||
                        request.rfind("config/lmstudio", 0) == 0 ||
                        request.rfind("config/archive/lmstudio", 0) == 0 ||
                        request.find(":1234") != std::string::npos;
    if (!legacy) return {};
    if (fs::exists(config / "lmstudio.toml") ||
        fs::exists(config / "lmstudio_mcp.json")) {
        return "RED:active-lmstudio-config-present";
    }
    if (!fs::exists(archive / "lmstudio.toml.archived-20261222") ||
        !fs::exists(archive / "lmstudio_mcp.json.archived-20261222")) {
        return "NODATA:lmstudio-archive-missing";
    }
    return "NODATA:lmstudio-archived";
}

/* Copy the frozen archive into a scratch fixture directory so client/config
 * behavior is exercised against an explicit file, never an active repo path. */
fs::path archived_lmstudio_fixture(const fs::path& dir) {
    const fs::path root = test_support::harness_root();
    const fs::path archived = root / "config" / "archive" / "lmstudio.toml.archived-20261222";
    const fs::path fixture = dir / "lmstudio_archived_fixture.toml";
    std::error_code ec;
    if (!fs::exists(archived, ec)) return {};
    fs::copy_file(archived, fixture, fs::copy_options::overwrite_existing, ec);
    return ec ? fs::path{} : fixture;
}

/* First string value of "key" in a flat JSON body. */
std::string json_field(const std::string& body, const std::string& key) {
    const std::string pattern = "\"" + key + "\"";
    const size_t pos = body.find(pattern);
    if (pos == std::string::npos) return {};
    size_t p = body.find(':', pos + pattern.size());
    if (p == std::string::npos) return {};
    ++p;
    while (p < body.size() && std::isspace(static_cast<unsigned char>(body[p]))) ++p;
    if (p >= body.size() || body[p] != '"') return {};
    ++p;
    std::string out;
    while (p < body.size() && body[p] != '"') {
        if (body[p] == '\\' && p + 1 < body.size()) ++p;
        out.push_back(body[p++]);
    }
    return out;
}

/* Minimal LM Studio stand-in: tracks the loaded set and the request log, and
 * answers the endpoints the client actually uses. */
class MockLmStudioServer {
public:
    ~MockLmStudioServer() { stop(); }

    bool start() {
        listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        if (listen_fd_ < 0) return false;
        int opt = 1;
        ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(0);
        ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
        if (::bind(listen_fd_, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) < 0) {
            return false;
        }
        socklen_t len = sizeof(addr);
        if (::getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&addr), &len) < 0) return false;
        port_ = ntohs(addr.sin_port);
        if (::listen(listen_fd_, 8) < 0) return false;

        running_.store(true);
        thread_ = std::thread([this] { serve(); });
        return true;
    }

    void stop() {
        if (!running_.exchange(false)) return;
        if (thread_.joinable()) thread_.join();
        if (listen_fd_ >= 0) {
            ::close(listen_fd_);
            listen_fd_ = -1;
        }
    }

    std::string base_url() const {
        return "http://127.0.0.1:" + std::to_string(port_) + "/v1";
    }

    void set_loaded(std::vector<std::string> models) {
        std::lock_guard<std::mutex> lock(m_);
        loaded_ = std::move(models);
    }
    /* When > 0 the native payload reports loaded_context_length for resident
     * models (the actually loaded window), distinct from max_context_length. */
    void set_loaded_window(uint64_t window) {
        std::lock_guard<std::mutex> lock(m_);
        loaded_window_ = window;
    }
    std::vector<std::string> loaded() {
        std::lock_guard<std::mutex> lock(m_);
        return loaded_;
    }
    void clear_requests() {
        std::lock_guard<std::mutex> lock(m_);
        requests_.clear();
    }
    size_t count_requests(const std::string& method, const std::string& path_prefix) {
        std::lock_guard<std::mutex> lock(m_);
        size_t n = 0;
        for (const auto& r : requests_) {
            if (r.first == method && r.second.rfind(path_prefix, 0) == 0) ++n;
        }
        return n;
    }
    void fail_native(bool on) {
        std::lock_guard<std::mutex> lock(m_);
        fail_native_ = on;
    }
    /* The SSE body the chat endpoint streams back. Tests drive the decoder
     * FSM with it; the default is the minimal well-formed reply. */
    void set_chat_sse(std::string sse) {
        std::lock_guard<std::mutex> lock(m_);
        chat_sse_ = std::move(sse);
    }
    /* Accepted TCP connections.  A refusal that happens before any socket
     * work leaves this at zero - that is the observation, not a client flag. */
    size_t connections() const { return accepts_.load(); }
    void   reset_connections() { accepts_.store(0); }

private:
    void serve() {
        while (running_.load()) {
            pollfd p{listen_fd_, POLLIN, 0};
            if (::poll(&p, 1, 50) <= 0) continue;
            const int fd = ::accept(listen_fd_, nullptr, nullptr);
            if (fd < 0) continue;
            accepts_.fetch_add(1);
            handle(fd);
            ::close(fd);
        }
    }

    void handle(int fd) {
        std::string raw;
        char        buf[4096];
        size_t      hdr_end        = std::string::npos;
        size_t      content_length = 0;
        for (;;) {
            const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
            if (n <= 0) break;
            raw.append(buf, static_cast<size_t>(n));
            if (hdr_end == std::string::npos) {
                hdr_end = raw.find("\r\n\r\n");
                if (hdr_end != std::string::npos) {
                    const std::string headers = lower(raw.substr(0, hdr_end));
                    const size_t      cl      = headers.find("content-length:");
                    if (cl != std::string::npos) {
                        content_length = static_cast<size_t>(std::strtoul(
                            headers.c_str() + cl + std::strlen("content-length:"), nullptr, 10));
                    }
                }
            }
            if (hdr_end != std::string::npos &&
                raw.size() >= hdr_end + 4 + content_length) {
                break;
            }
        }
        if (hdr_end == std::string::npos) return;

        const std::string head = raw.substr(0, hdr_end);
        const std::string body = raw.substr(hdr_end + 4);

        std::string method;
        std::string path;
        {
            std::istringstream line(head);
            line >> method >> path;
        }

        std::string status = "200 OK";
        std::string content_type = "application/json";
        std::string payload;

        {
            std::lock_guard<std::mutex> lock(m_);
            requests_.emplace_back(method, path);

            if (method == "GET" && path.rfind("/api/v0/models", 0) == 0) {
                if (fail_native_) {
                    status  = "500 Internal Server Error";
                    payload = "{}";
                } else {
                    std::ostringstream j;
                    j << "{\"data\":[";
                    bool first = true;
                    for (const std::string& id : loaded_) {
                        if (!first) j << ',';
                        first = false;
                        j << "{\"id\":\"" << id
                          << "\",\"type\":\"llm\",\"state\":\"loaded\","
                             "\"max_context_length\":8192";
                        if (loaded_window_ > 0) {
                            j << ",\"loaded_context_length\":" << loaded_window_;
                        }
                        j << "}";
                    }
                    if (!first) j << ',';
                    j << "{\"id\":\"idle-model\",\"type\":\"llm\",\"state\":\"not-loaded\","
                         "\"max_context_length\":4096}]}";
                    payload = j.str();
                }
            } else if (method == "POST" && path.rfind("/api/v1/models/unload", 0) == 0) {
                const std::string id = json_field(body, "instance_id");
                loaded_.erase(std::remove(loaded_.begin(), loaded_.end(), id), loaded_.end());
                payload = "{\"status\":\"ok\"}";
            } else if (method == "POST" && path.rfind("/api/v1/models/load", 0) == 0) {
                const std::string id = json_field(body, "model");
                if (std::find(loaded_.begin(), loaded_.end(), id) == loaded_.end()) {
                    loaded_.push_back(id);
                }
                payload = "{\"status\":\"ok\"}";
            } else if (method == "GET" && path.rfind("/v1/models", 0) == 0) {
                payload =
                    "{\"data\":[{\"id\":\"qwen3.5-4b\"},{\"id\":\"gemma-4-e4b\"},"
                    "{\"id\":\"idle-model\"}]}";
            } else if (method == "POST" && path.rfind("/v1/chat/completions", 0) == 0) {
                content_type = "text/event-stream";
                payload = chat_sse_;
            } else {
                status  = "404 Not Found";
                payload = "{}";
            }
        }

        std::ostringstream resp;
        resp << "HTTP/1.1 " << status << "\r\n"
             << "Content-Type: " << content_type << "\r\n"
             << "Content-Length: " << payload.size() << "\r\n"
             << "Connection: close\r\n\r\n"
             << payload;
        const std::string out = resp.str();
        size_t            sent = 0;
        while (sent < out.size()) {
            const ssize_t n = ::send(fd, out.data() + sent, out.size() - sent, MSG_NOSIGNAL);
            if (n <= 0) break;
            sent += static_cast<size_t>(n);
        }
    }

    int                             listen_fd_ = -1;
    uint16_t                        port_       = 0;
    std::atomic<bool>               running_{false};
    std::atomic<size_t>             accepts_{0};
    std::thread                     thread_;
    std::mutex                      m_;
    std::vector<std::string>         loaded_;
    uint64_t                        loaded_window_ = 0;
    std::vector<std::pair<std::string, std::string>> requests_;
    bool                            fail_native_ = false;
    std::string                     chat_sse_ =
        "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\n"
        "data: [DONE]\n\n";
};

LmStudioConfig config_for(const MockLmStudioServer& srv, const fs::path& dir,
                          const std::string& tag = "gpu") {
    LmStudioConfig cfg;
    cfg.base_url         = srv.base_url();
    cfg.vram_lock_path   = (dir / (tag + ".lock")).string();
    cfg.dwell_state_path = (dir / (tag + "_dwell.json")).string();
    return cfg;
}

/* The exact wire string the contract requires, pinned here independently of
 * the library helper so a rename in the library fails this test. */
std::string expected_sleep(int hour) {
    return "NODATA:lmstudio:sleep-zone:hour=" + std::to_string(hour);
}

/* A bound-but-not-listening loopback socket: connect() is refused
 * deterministically while the fd stays open, so the port cannot be reused by
 * another process during the test. */
class RefusingLoopbackPort {
public:
    RefusingLoopbackPort() {
        fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd_ < 0) return;
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port   = htons(0);
        ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
        if (::bind(fd_, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) < 0) {
            ::close(fd_);
            fd_ = -1;
            return;
        }
        socklen_t len = sizeof(addr);
        if (::getsockname(fd_, reinterpret_cast<sockaddr*>(&addr), &len) < 0) {
            ::close(fd_);
            fd_ = -1;
            return;
        }
        port_ = ntohs(addr.sin_port);
    }
    ~RefusingLoopbackPort() {
        if (fd_ >= 0) ::close(fd_);
    }
    RefusingLoopbackPort(const RefusingLoopbackPort&) = delete;
    RefusingLoopbackPort& operator=(const RefusingLoopbackPort&) = delete;

    bool valid() const { return fd_ >= 0; }
    std::string base_url() const {
        return "http://127.0.0.1:" + std::to_string(port_) + "/v1";
    }

private:
    int      fd_   = -1;
    uint16_t port_ = 0;
};

/* (b0) Read-only status is allowed in the sleep zone: /api/v0/models is
 * queried, residency is measured from the server's state=="loaded" entries,
 * and NO load/unload request is issued.  The sleep zone is reported, not
 * hidden. */
void test_status_query_allowed_in_sleep_zone() {
    MockLmStudioServer srv;
    CHECK(srv.start());
    srv.set_loaded({"qwen3.5-4b", "gemma-4-e4b"});
    const fs::path       dir = scratch_dir();
    const LmStudioConfig cfg = config_for(srv, dir, "status_quiet");
    LmStudioClient       client(cfg);

    const auto s = client.status_snapshot(0, 55.0);
    CHECK(s.status == LmStudioStatus::OK);
    CHECK(s.server_up);
    CHECK(s.sleep_zone);
    CHECK(s.local_hour_24 == 0);
    CHECK(s.models_available == 3); /* 2 loaded + idle-model */
    CHECK(s.resident_count == 2);
    CHECK(s.resident_models.size() == 2);
    CHECK(s.residency_nodata.empty());
    CHECK(srv.count_requests("GET", "/api/v0/models") == 1);
    CHECK(srv.count_requests("POST", "/api/v1/models/load") == 0);
    CHECK(srv.count_requests("POST", "/api/v1/models/unload") == 0);

    std::cout << "status in sleep zone: models=" << s.models_available
              << " resident=" << s.resident_count << " sleep_zone=" << (s.sleep_zone ? 1 : 0)
              << " server=" << (s.server_up ? "up" : "down") << "\n";
}

/* (b0b) Negative control: the SAME sleep-zone hour still refuses a LOAD and
 * touches no socket.  Splitting status out did not weaken the load policy. */
void test_sleep_zone_still_refuses_load() {
    MockLmStudioServer srv;
    CHECK(srv.start());
    srv.set_loaded({"qwen3.5-4b"});
    const fs::path       dir = scratch_dir();
    const LmStudioConfig cfg = config_for(srv, dir, "status_quiet_load");
    LmStudioClient       client(cfg);

    srv.reset_connections();
    const auto r = client.ensure_resident("gemma-4-e4b", cfg.vram_lock_path, true, 0,
                                         (dir / "profiles.tsv").string(), 55.0);
    CHECK(r.status == LmStudioStatus::EDENY_QUIET_OR_HOT);
    CHECK(r.quiet_hours_blocked);
    CHECK(r.error_code == expected_sleep(0));
    CHECK(srv.connections() == 0);
    CHECK(srv.loaded().size() == 1);

    std::cout << "load in sleep zone: status="
              << cyber::fleet::lmstudio_status_code(r.status)
              << " connections=" << srv.connections() << " resident=" << srv.loaded().size()
              << "\n";
}

/* (b0c) Absent server: the status query is a typed NODATA, never a crash and
 * never a fabricated zero-with-no-reason.  The sleep zone alone did not stop
 * the attempt (a connection was tried and refused). */
void test_status_absent_server_is_typed_nodata() {
    RefusingLoopbackPort port;
    CHECK(port.valid());
    const fs::path dir = scratch_dir();
    LmStudioConfig cfg;
    cfg.base_url       = port.base_url();
    cfg.vram_lock_path = (dir / "absent.lock").string();
    LmStudioClient client(cfg);

    const auto s = client.status_snapshot(0, 55.0);
    CHECK(s.status != LmStudioStatus::OK);
    CHECK(!s.server_up);
    CHECK(s.sleep_zone);
    CHECK(s.resident_count == 0);
    CHECK(s.resident_models.empty());
    CHECK(s.residency_nodata.rfind("NODATA:", 0) == 0);

    std::cout << "status absent server: status="
              << cyber::fleet::lmstudio_status_code(s.status)
              << " nodata=" << s.residency_nodata << "\n";
}

/* (b0d) Residency above the <=1 invariant is reported as-is, never clamped. */
void test_status_residency_not_clamped() {
    MockLmStudioServer srv;
    CHECK(srv.start());
    srv.set_loaded({"a", "b", "c"});
    const fs::path       dir = scratch_dir();
    const LmStudioConfig cfg = config_for(srv, dir, "status_multi");
    LmStudioClient       client(cfg);

    const auto s = client.status_snapshot(14, 55.0);
    CHECK(s.status == LmStudioStatus::OK);
    CHECK(!s.sleep_zone);
    CHECK(s.resident_count == 3);
    CHECK(s.resident_models.size() == 3);

    std::cout << "status multi-resident: resident=" << s.resident_count
              << " (not clamped)\n";
}

/* (b1) The probe reports the RESIDENT count from /api/v0/models - 2 loaded
 * models out of 3 listed - and the injected local safety state. */
void test_probe_reports_resident_count() {
    MockLmStudioServer srv;
    CHECK(srv.start());
    srv.set_loaded({"qwen3.5-4b", "gemma-4-e4b"});
    const fs::path  dir = scratch_dir();
    const LmStudioConfig cfg = config_for(srv, dir);
    LmStudioClient  client(cfg);

    const auto probe = client.probe_models(14, 55.0);
    CHECK(probe.status == LmStudioStatus::OK);
    CHECK(probe.models.size() == 3); /* discovery: 3 available */
    CHECK(probe.resident_count == 2); /* residency: 2 loaded */
    CHECK(probe.resident_models.size() == 2);
    CHECK(std::find(probe.resident_models.begin(), probe.resident_models.end(), "gemma-4-e4b") !=
          probe.resident_models.end());
    CHECK(probe.local_hour_24 == 14);
    CHECK(!probe.quiet_hours);
    CHECK(probe.gpu_temp_celsius == 55.0);
    CHECK(!probe.thermal_lockout);
    CHECK(probe.residency_nodata.empty());
    CHECK(probe.socket_opened);
    CHECK(srv.count_requests("GET", "/api/v0/models") == 1);

    std::cout << "probe: available=" << probe.models.size()
              << " resident=" << probe.resident_count << " hour=" << probe.local_hour_24
              << " quiet=" << (probe.quiet_hours ? 1 : 0) << " temp_c=" << probe.gpu_temp_celsius
              << "\n";
}

/* (b2) Two loaded models -> ensure_resident leaves EXACTLY the target. */
void test_ensure_resident_leaves_exactly_one() {
    MockLmStudioServer srv;
    CHECK(srv.start());
    srv.set_loaded({"qwen3.5-4b", "gemma-4-e4b"});
    const fs::path  dir = scratch_dir();
    const LmStudioConfig cfg = config_for(srv, dir);
    LmStudioClient  client(cfg);

    const auto r = client.ensure_resident("gemma-4-e4b", cfg.vram_lock_path, true, 14,
                                         (dir / "profiles.tsv").string(), 55.0);
    CHECK(r.status == LmStudioStatus::OK);
    CHECK(r.already_resident);
    CHECK(r.unloaded_models.size() == 1);
    CHECK(r.unloaded_models[0] == "qwen3.5-4b");

    const std::vector<std::string> remaining = srv.loaded();
    CHECK(remaining.size() == 1);
    CHECK(remaining[0] == "gemma-4-e4b");
    CHECK(srv.count_requests("POST", "/api/v1/models/unload") == 1);
    CHECK(srv.count_requests("POST", "/api/v1/models/load") == 0);

    std::cout << "ensure_resident: 2 loaded -> " << remaining.size()
              << " resident (" << (remaining.empty() ? "" : remaining[0]) << "), unloads="
              << r.unloaded_models.size() << ", loads="
              << srv.count_requests("POST", "/api/v1/models/load") << "\n";
}

/* (b3) Sleep zone 21:00-09:00 is refused LOCALLY before any socket work.
 * Every local-model entry point (probe, discovery, context window,
 * ensure_resident, chat) returns the typed NODATA and the mock server accepts
 * ZERO connections.  The quiet-unload seam still fires so a daemon can pause;
 * nothing is unloaded over the wire because no wire is touched. */
void test_sleep_zone_refuses_before_connect() {
    MockLmStudioServer srv;
    CHECK(srv.start());
    srv.set_loaded({"qwen3.5-4b"});
    const fs::path  dir = scratch_dir();
    const LmStudioConfig cfg = config_for(srv, dir, "quiet");
    LmStudioClient  client(cfg);

    int fired = 0;
    client.set_quiet_unload_callback([&](std::string_view) { ++fired; });

    for (const int hour : {21, 22, 0, 8}) {
        srv.reset_connections();

        const auto probe = client.probe_models(hour, 55.0);
        CHECK(probe.status == LmStudioStatus::EDENY_QUIET_OR_HOT);
        CHECK(probe.error_code == expected_sleep(hour));
        CHECK(probe.quiet_hours);
        CHECK(!probe.thermal_lockout);
        CHECK(!probe.socket_opened);
        CHECK(srv.connections() == 0);

        const auto disc = client.discover_models(nullptr, hour, 55.0);
        CHECK(disc.status == LmStudioStatus::EDENY_QUIET_OR_HOT);
        CHECK(disc.error_code == expected_sleep(hour));
        CHECK(disc.quiet_hours);
        CHECK(!disc.socket_opened);
        CHECK(srv.connections() == 0);

        const int fired_before = fired;
        const auto r = client.ensure_resident("gemma-4-e4b", cfg.vram_lock_path, true, hour,
                                             (dir / "profiles.tsv").string(), 55.0);
        CHECK(r.status == LmStudioStatus::EDENY_QUIET_OR_HOT);
        CHECK(r.quiet_hours_blocked);
        CHECK(r.error_code == expected_sleep(hour));
        CHECK(r.local_hour_24 == hour);
        CHECK(fired == fired_before + 1);
        CHECK(srv.connections() == 0);

        ChatCompletionRequest req;
        req.model            = "gemma-4-e4b";
        req.user_prompt      = "sleep zone must never open a socket";
        req.local_hour_24    = hour;
        req.gpu_temp_celsius = 55.0;
        const auto chat = client.chat_completion_stream(req);
        CHECK(chat.status == LmStudioStatus::EDENY_QUIET_OR_HOT);
        CHECK(chat.quiet_or_hot_blocked);
        CHECK(chat.error_code == expected_sleep(hour));
        CHECK(!chat.socket_opened);
        CHECK(srv.connections() == 0);
    }

    /* probe_context_window resolves its hour ONCE: the documented test-only
     * override drives the sentinel, exactly like the other entry points. */
    ::setenv(cyber::fleet::kLocalHourOverrideEnv, "21", 1);
    srv.reset_connections();
    const auto window = client.probe_context_window();
    CHECK(window.nodata_reason == expected_sleep(21));
    CHECK(srv.connections() == 0);
    ::unsetenv(cyber::fleet::kLocalHourOverrideEnv);

    /* No unload and no load happened: the resident set is untouched. */
    const std::vector<std::string> remaining = srv.loaded();
    CHECK(remaining.size() == 1);
    CHECK(remaining[0] == "qwen3.5-4b");
    CHECK(srv.count_requests("POST", "/api/v1/models/unload") == 0);
    CHECK(srv.count_requests("POST", "/api/v1/models/load") == 0);

    std::cout << "sleep zone: connections=" << srv.connections()
              << " loads=" << srv.count_requests("POST", "/api/v1/models/load")
              << " unloads=" << srv.count_requests("POST", "/api/v1/models/unload")
              << " resident_after=" << remaining.size() << " seam_fired=" << fired << "\n";
}

/* (b3b) With an injected DAYTIME hour the probe proceeds to the socket and
 * only then reports connection-refused when no server is running.  The same
 * probe at a sleep-zone hour refuses locally instead. */
void test_daytime_forwards_to_connect_absent_server() {
    const RefusingLoopbackPort port;
    CHECK(port.valid());
    LmStudioConfig cfg;
    cfg.base_url = port.base_url();
    LmStudioClient client(cfg);

    const auto night = client.probe_models(21, 55.0);
    CHECK(night.status == LmStudioStatus::EDENY_QUIET_OR_HOT);
    CHECK(night.error_code == expected_sleep(21));
    CHECK(!night.socket_opened);

    const auto day = client.probe_models(14, 55.0);
    CHECK(day.status == LmStudioStatus::ENET_CONNECT);
    CHECK(day.error_code == "ENET_CONNECT");
    CHECK(!day.socket_opened);

    std::cout << "absent server: hour=21 -> " << night.error_code
              << " ; hour=14 -> " << day.error_code << "\n";
}

/* (b3c) Exact boundary hours, hour-granular (20:59 is hour 20, 08:59 is hour
 * 8): 20 awake, 21 quiet, 8 quiet, 9 awake.  The awake probes are the ones
 * that reach the mock server. */
void test_sleep_zone_boundaries() {
    struct Fixture { int hour; bool quiet; const char* label; };
    const Fixture fixtures[] = {
        {20, false, "20:59"},
        {21, true,  "21:00"},
        {8,  true,  "08:59"},
        {9,  false, "09:00"},
    };

    MockLmStudioServer srv;
    CHECK(srv.start());
    srv.set_loaded({});
    const fs::path  dir = scratch_dir();
    const LmStudioConfig cfg = config_for(srv, dir, "boundary");
    LmStudioClient  client(cfg);

    srv.reset_connections();
    size_t awake_probes = 0;
    for (const Fixture& f : fixtures) {
        CHECK(cyber::fleet::quiet_hours_at(f.hour) == f.quiet);
        const auto probe = client.probe_models(f.hour, 55.0);
        if (f.quiet) {
            CHECK(probe.status == LmStudioStatus::EDENY_QUIET_OR_HOT);
            CHECK(probe.error_code == expected_sleep(f.hour));
            CHECK(!probe.socket_opened);
        } else {
            ++awake_probes;
            CHECK(probe.status == LmStudioStatus::OK);
            CHECK(probe.socket_opened);
        }
    }
    /* Each awake probe opens two sockets: /v1/models and /api/v0/models. */
    CHECK(srv.connections() == awake_probes * 2);

    std::cout << "boundaries:";
    for (const Fixture& f : fixtures) {
        std::cout << " " << f.label << "=" << (f.quiet ? "quiet" : "awake");
    }
    std::cout << " connections=" << srv.connections() << "\n";
}

/* (b3d) Hour precedence: explicit > CYBER_LMSTUDIO_HOUR > clock, and an
 * unparsable override is ignored rather than guessed. */
void test_local_hour_resolution() {
    ::setenv(cyber::fleet::kLocalHourOverrideEnv, "3", 1);
    CHECK(cyber::fleet::resolve_lmstudio_local_hour() == 3);
    CHECK(cyber::fleet::resolve_lmstudio_local_hour(14) == 14);

    ::setenv(cyber::fleet::kLocalHourOverrideEnv, "99", 1);
    const int invalid_falls_back = cyber::fleet::resolve_lmstudio_local_hour();
    CHECK(invalid_falls_back >= 0 && invalid_falls_back <= 23);

    ::unsetenv(cyber::fleet::kLocalHourOverrideEnv);
    const int clock_hour = cyber::fleet::resolve_lmstudio_local_hour();
    CHECK(clock_hour >= 0 && clock_hour <= 23);

    std::cout << "hour resolution: env=3 -> 3, explicit=14 -> 14, env=99 -> clock("
              << invalid_falls_back << ")\n";
}

/* (b3e) probe_context_window takes the same injectable hour as every other
 * local entry point and reads the clock at most ONCE: an injected 14 proceeds
 * even when the real wall clock is in the sleep zone, and an injected 22
 * refuses with the typed NODATA without opening a socket.  This is the
 * non-vacuity canary for the clock leak: a probe that ignored its argument
 * and re-read the wall clock fails the daytime half whenever the suite runs
 * at night. */
void test_context_window_probe_uses_injected_hour() {
    MockLmStudioServer srv;
    CHECK(srv.start());
    srv.set_loaded({"qwen3.5-4b"});
    const fs::path  dir = scratch_dir();
    const LmStudioConfig cfg = config_for(srv, dir, "probeclock");
    LmStudioClient  client(cfg);

    ::unsetenv(cyber::fleet::kLocalHourOverrideEnv);

    srv.reset_connections();
    const auto day = client.probe_context_window(14);
    CHECK(day.discovered);
    CHECK(day.window_tokens == 8192);
    CHECK(day.model == "qwen3.5-4b");
    CHECK(srv.connections() == 1);

    srv.reset_connections();
    const auto night = client.probe_context_window(22);
    CHECK(!night.discovered);
    CHECK(night.nodata_reason == expected_sleep(22));
    CHECK(srv.connections() == 0);
    CHECK(srv.count_requests("GET", "/api/v0/models") == 1); /* only the daytime GET */

    std::cout << "probe clock: injected 14 -> discovered=" << (day.discovered ? 1 : 0)
              << " window=" << day.window_tokens << " accepts=" << 1
              << " ; injected 22 -> " << night.nodata_reason
              << " accepts=0 (real hour ignored)\n";
}

/* (b4) GPU >= 76 C is a hard lockout that refuses BEFORE any socket in every
 * entry point; just below the ceiling the probe proceeds and 72 < t < 76
 * steps down instead of locking out. */
void test_thermal_lockout_at_76c() {
    MockLmStudioServer srv;
    CHECK(srv.start());
    srv.set_loaded({});
    const fs::path  dir = scratch_dir();
    LmStudioConfig  cfg = config_for(srv, dir, "hot");
    cfg.vram_budget_mib         = 1'000'000.0;
    cfg.vram_safety_reserve_mib = 0.0;
    LmStudioClient client(cfg);

    srv.reset_connections();

    const auto probe = client.probe_models(14, 76.0);
    CHECK(probe.status == LmStudioStatus::EDENY_QUIET_OR_HOT);
    CHECK(probe.thermal_lockout);
    CHECK(probe.error_code.rfind("NODATA:lmstudio:thermal-lockout:temp_c=76", 0) == 0);
    CHECK(!probe.socket_opened);
    CHECK(srv.connections() == 0);

    const auto disc = client.discover_models(nullptr, 14, 76.0);
    CHECK(disc.status == LmStudioStatus::EDENY_QUIET_OR_HOT);
    CHECK(disc.thermal_lockout);
    CHECK(disc.error_code.rfind("NODATA:lmstudio:thermal-lockout:", 0) == 0);
    CHECK(!disc.socket_opened);
    CHECK(srv.connections() == 0);

    const auto r = client.ensure_resident("gemma-4-e4b", cfg.vram_lock_path, true, 14,
                                         (dir / "profiles.tsv").string(), 76.0);
    CHECK(r.status == LmStudioStatus::EDENY_QUIET_OR_HOT);
    CHECK(r.error_code.rfind("NODATA:lmstudio:thermal-lockout:", 0) == 0);
    CHECK(srv.connections() == 0);
    CHECK(srv.count_requests("POST", "/api/v1/models/load") == 0);

    ChatCompletionRequest req;
    req.model            = "gemma-4-e4b";
    req.user_prompt      = "76 C must never run";
    req.local_hour_24    = 14;
    req.gpu_temp_celsius = 76.0;
    req.require_gpu      = true;
    const auto chat = client.chat_completion_stream(req);
    CHECK(chat.status == LmStudioStatus::EDENY_QUIET_OR_HOT);
    CHECK(chat.quiet_or_hot_blocked);
    CHECK(chat.error_code.rfind("NODATA:lmstudio:thermal-lockout:", 0) == 0);
    CHECK(!chat.socket_opened);
    CHECK(srv.connections() == 0);
    CHECK(srv.count_requests("POST", "/v1/chat/completions") == 0);

    /* Below the ceiling the probe is allowed to reach the server. */
    const size_t at_76c = srv.connections();
    CHECK(at_76c == 0);
    srv.reset_connections();
    const auto below = client.probe_models(14, 75.9);
    CHECK(below.status == LmStudioStatus::OK);
    CHECK(!below.thermal_lockout);
    CHECK(srv.connections() == 2);

    const auto step = client.probe_models(14, 72.5);
    CHECK(step.status == LmStudioStatus::OK);
    CHECK(step.thermal_stepdown);
    CHECK(!step.thermal_lockout);

    std::cout << "thermal: 76 C -> probe=" << cyber::fleet::lmstudio_status_code(probe.status)
              << " connections=" << at_76c
              << " ; 75.9 C -> " << cyber::fleet::lmstudio_status_code(below.status)
              << " ; 72.5 C stepdown=" << (step.thermal_stepdown ? 1 : 0) << "\n";
}

/* (b5) Discovery carries the same measured residency and safety state; the
 * sleep-zone / thermal refusals are proven separately in (b3)/(b4). */
void test_discovery_reports_residency_and_state() {
    MockLmStudioServer srv;
    CHECK(srv.start());
    srv.set_loaded({"qwen3.5-4b", "gemma-4-e4b"});
    const fs::path  dir = scratch_dir();
    const LmStudioConfig cfg = config_for(srv, dir);
    LmStudioClient  client(cfg);

    const auto d = client.discover_models(nullptr, 14, 55.0);
    CHECK(d.status == LmStudioStatus::OK);
    CHECK(d.models.size() == 3);
    CHECK(d.resident_count == 2);
    CHECK(!d.quiet_hours);
    CHECK(!d.thermal_lockout);
    CHECK(!d.thermal_stepdown);
    CHECK(d.socket_opened);

    std::cout << "discovery: models=" << d.models.size() << " resident=" << d.resident_count
              << " quiet=" << (d.quiet_hours ? 1 : 0)
              << " lockout=" << (d.thermal_lockout ? 1 : 0) << "\n";
}

/* (b6) The native surface failing is typed absence, not a fabricated zero. */
void test_residency_nodata_is_typed() {
    MockLmStudioServer srv;
    CHECK(srv.start());
    srv.set_loaded({"qwen3.5-4b"});
    srv.fail_native(true);
    const fs::path  dir = scratch_dir();
    const LmStudioConfig cfg = config_for(srv, dir);
    LmStudioClient  client(cfg);

    const auto probe = client.probe_models(14, 55.0);
    CHECK(probe.status == LmStudioStatus::OK); /* /v1/models still enumerated */
    CHECK(probe.resident_count == 0);
    CHECK(probe.residency_nodata.rfind("NODATA:", 0) == 0);

    /* Missing key: the probe refuses with a typed status, never a fake OK. */
    ::unsetenv(cyber::fleet::kLmStudioApiKeyEnv);
    const auto no_key = client.probe_models(14, 55.0);
    CHECK(no_key.status == LmStudioStatus::ENODATA_NO_API_KEY);
    ::setenv(cyber::fleet::kLmStudioApiKeyEnv, "test-key", 1);

    std::cout << "nodata: native-failure=\"" << probe.residency_nodata
              << "\" missing-key=" << cyber::fleet::lmstudio_status_code(no_key.status) << "\n";
}

/* Judge one VRAM budget against the RX 6600 PreparedContract: at or below the
 * 7,680 MiB slab ceiling it is accepted, one MiB above it is the exact RED. */
std::string contract_verdict(double vram_budget_mib) {
    cyber::fleet::rx6600::PreparedContract contract;
    contract.vram_slab_bytes =
        static_cast<uint64_t>(vram_budget_mib * static_cast<double>(cyber::fleet::kMibBytes));
    std::string reason;
    if (contract.validate_fail_closed(&reason)) return "OK:vram-contract";
    return reason;
}

/* (b7) The source default, the generated config and the shipped config agree,
 * and that value is exactly the PreparedContract boundary: 7,680 accepted,
 * 7,681 rejected. */
void test_generated_config_matches_prepared_contract() {
    const double kContractCeilingMib =
        static_cast<double>(cyber::fleet::rx6600::PreparedContract::kVramSlabMaxBytes) /
        static_cast<double>(cyber::fleet::kMibBytes);
    CHECK(kContractCeilingMib == 7680.0);

    /* The source default is the contract ceiling, not the card's 8 GiB. */
    const LmStudioConfig defaults;
    CHECK(defaults.vram_budget_mib == 7680.0);

    /* Plan 42: the active config/lmstudio.toml was archived; a legacy request
     * for it fails closed with typed NODATA:lmstudio-archived, never falling
     * back to a live endpoint. Behavior is checked via a scratch fixture copy
     * of the frozen historical archive. */
    const fs::path root = test_support::harness_root();
    CHECK(!fs::exists(root / "config" / "lmstudio.toml"));
    CHECK(legacy_lmstudio_refusal("config/lmstudio.toml") == "NODATA:lmstudio-archived");
    {
        LmStudioConfig active_cfg;
        std::string    active_err;
        CHECK(!cyber::fleet::load_lmstudio_config_toml(
            (root / "config" / "lmstudio.toml").string(), active_cfg, &active_err));
        CHECK(active_err == "NODATA:lmstudio-archived");
    }
    {
        LmStudioConfig active_cfg;
        std::string    active_err;
        CHECK(!cyber::fleet::load_lmstudio_config_toml(
            (root / "config" / "lmstudio_mcp.json").string(), active_cfg, &active_err));
        CHECK(active_err == "NODATA:lmstudio-archived");
    }
    {
        LmStudioConfig active_cfg;
        std::string    active_err;
        CHECK(!cyber::fleet::load_lmstudio_config_toml(
            (scratch_dir() / ".cyber" / "lmstudio.toml").string(), active_cfg, &active_err));
        CHECK(active_err == "NODATA:lmstudio-archived");
    }

    const fs::path dir = scratch_dir();
    const fs::path fixture = archived_lmstudio_fixture(dir);
    CHECK(!fixture.empty());
    LmStudioConfig shipped;
    std::string    err;
    CHECK(cyber::fleet::load_lmstudio_config_toml(fixture.string(), shipped, &err));
    CHECK(shipped.vram_budget_mib == defaults.vram_budget_mib);

    /* Plan 42: setup writing is retired; write_lmstudio_setup fails closed
     * typed and never creates active legacy config files. */
    const auto written = cyber::fleet::write_lmstudio_setup(dir.string(), LmStudioConfig{});
    CHECK(written.status == LmStudioStatus::ENODATA_ARCHIVED);
    CHECK(written.error_code == "NODATA:lmstudio-archived");
    CHECK(written.diagnostic == "NODATA:lmstudio-archived");
    CHECK(!fs::exists(dir / ".cyber" / "lmstudio.toml"));
    CHECK(!fs::exists(dir / ".cyber" / "substrate.toml"));
    CHECK(!fs::exists(dir / ".cyber" / "lmstudio_mcp.json"));
    CHECK(shipped.max_resident_models == 1);

    /* The contract boundary, judged by the real fail-closed validator. */
    CHECK(contract_verdict(shipped.vram_budget_mib) == "OK:vram-contract");
    CHECK(contract_verdict(7680.0) == "OK:vram-contract");
    CHECK(contract_verdict(7681.0) == "RED:vram-contract-exceeded");
    /* The pre-fix default was over the slab ceiling. */
    CHECK(contract_verdict(8192.0) == "RED:vram-contract-exceeded");

    std::cout << "vram contract: source_default=" << defaults.vram_budget_mib
              << " archived_fixture=" << shipped.vram_budget_mib
              << " setup=" << written.error_code
              << " 7680=" << contract_verdict(7680.0)
              << " 7681=" << contract_verdict(7681.0) << "\n";
}

/* The thinking-stage bound is DERIVED from the selected model's window and
 * reasoning ratio, not a fixed 512: differential across an 8k 4B-class
 * profile, a 32k profile and a 4M Savant profile. The shipped config must
 * mean "derive" so the pin cannot override it in production. */
void test_think_cap_derives_from_window() {
    CHECK(LmStudioConfig{}.max_think_tokens == 0);
    CHECK(ChatCompletionRequest{}.max_think_tokens == 0);

    const size_t small = cyber::fleet::derive_max_think_tokens(8192);
    const size_t mid   = cyber::fleet::derive_max_think_tokens(32768);
    const size_t big   = cyber::fleet::derive_max_think_tokens(4000000);
    CHECK(small > 512);   /* strictly above the retired fixed cap */
    CHECK(small <= 8192); /* never above its own window */
    CHECK(small < mid);   /* grows with the window (8k -> 32k) */
    CHECK(mid < big);     /* grows with the window (32k -> 4M) */
    CHECK(cyber::fleet::derive_max_think_tokens(0) > 512);

    /* Finding (3): the archived historical config pins 0 = derive, not 512.
     * Active config/lmstudio.toml is absent (Plan 42) and a legacy request
     * fails closed typed; load only an explicit scratch fixture copy. */
    const fs::path root = test_support::harness_root();
    CHECK(legacy_lmstudio_refusal("lmstudio.toml") == "NODATA:lmstudio-archived");
    {
        LmStudioConfig active_cfg;
        std::string    active_err;
        CHECK(!cyber::fleet::load_lmstudio_config_toml(
            (root / "config" / "lmstudio.toml").string(), active_cfg, &active_err));
        CHECK(active_err == "NODATA:lmstudio-archived");
    }
    const fs::path fixture = archived_lmstudio_fixture(scratch_dir());
    CHECK(!fixture.empty());
    LmStudioConfig shipped;
    std::string    err;
    CHECK(cyber::fleet::load_lmstudio_config_toml(fixture.string(), shipped, &err));
    CHECK(shipped.max_think_tokens == 0);
}

/* max_resident_models is emitted by the template and must round-trip: it is
 * parsed, but the 8 GB host class can only hold one model, so 2 is clamped to
 * 1 (with a logged note) and an absent key keeps the documented default. */
void test_max_resident_models_clamped() {
    const fs::path dir = scratch_dir();
    const fs::path path = dir / "lmstudio_max_resident.toml";
    {
        std::ofstream out(path, std::ios::trunc);
        out << "[residency]\nmax_resident_models = 2\n";
    }
    LmStudioConfig cfg;
    std::string    err;
    CHECK(cyber::fleet::load_lmstudio_config_toml(path.string(), cfg, &err));
    CHECK(cfg.max_resident_models == 1);

    const fs::path empty_path = dir / "lmstudio_empty_residency.toml";
    {
        std::ofstream out(empty_path, std::ios::trunc);
        out << "[residency]\n";
    }
    LmStudioConfig defaults;
    CHECK(cyber::fleet::load_lmstudio_config_toml(empty_path.string(), defaults, &err));
    CHECK(defaults.max_resident_models == 1);
    CHECK(LmStudioConfig{}.max_resident_models == 1);

    std::cout << "max_resident_models: toml=2 -> " << cfg.max_resident_models
              << " (clamped), absent -> " << defaults.max_resident_models << "\n";
}

/* The client registers/ranks the LOADED window of a resident model; the model
 * maximum is only the fallback when the server reports no loaded length. */
void test_discovery_prefers_loaded_window() {
    MockLmStudioServer srv;
    CHECK(srv.start());
    srv.set_loaded({"qwen3.5-4b"});
    srv.set_loaded_window(4096); /* max_context_length stays 8192 */
    const fs::path        dir = scratch_dir();
    const LmStudioConfig  cfg = config_for(srv, dir);
    LmStudioClient        client(cfg);

    const auto d = client.discover_models(nullptr, 14, 55.0);
    CHECK(d.status == LmStudioStatus::OK);
    bool saw_model = false;
    for (const auto& m : d.models) {
        if (m.id != "qwen3.5-4b") continue;
        saw_model = true;
        CHECK(m.max_context_length == 8192);
        CHECK(m.loaded_context_length == 4096);
    }
    CHECK(saw_model);
    bool saw_ranked = false;
    for (const auto& r : d.ranking) {
        if (r.id != "qwen3.5-4b") continue;
        saw_ranked = true;
        CHECK(r.window_tokens == 4096); /* loaded, never the 8192 maximum */
    }
    CHECK(saw_ranked);
}

/* (b8) Quiet-hours drain: at 22:00 with one resident chat model the unload
 * path issues exactly ONE unload and the mock's resident set becomes empty -
 * observed on the server, not echoed from the result. */
void test_quiet_unload_at_22() {
    MockLmStudioServer srv;
    CHECK(srv.start());
    srv.set_loaded({"qwen3.5-4b"});
    const fs::path  dir = scratch_dir();
    const LmStudioConfig cfg = config_for(srv, dir, "quietunload");
    LmStudioClient  client(cfg);

    const auto r = client.unload_resident_model("unit:quiet", cfg.vram_lock_path, 22, 55.0);
    CHECK(r.status == LmStudioStatus::OK);
    CHECK(r.quiet_hours);
    CHECK(!r.thermal_lockout);
    CHECK(r.vram_lock_acquired);
    CHECK(r.unloaded_count == 1);
    CHECK(r.unloaded_models.size() == 1 && r.unloaded_models[0] == "qwen3.5-4b");
    CHECK(r.residency_verified_empty);
    CHECK(r.remaining_resident == 0);
    CHECK(srv.loaded().empty());
    CHECK(srv.count_requests("POST", "/api/v1/models/unload") == 1);
    CHECK(srv.count_requests("POST", "/api/v1/models/load") == 0);

    std::cout << "quiet unload: hour=22 unloaded=" << r.unloaded_count
              << " resident_after=" << srv.loaded().size() << "\n";
}

/* (b9) Daytime does NOT drain: at 14:00 with a cool GPU the unload path is a
 * typed refusal that opens no socket and leaves the resident set intact.  The
 * thermal half is the positive control: the same 14:00 hour at 76 C DOES
 * drain (an unload lowers heat; the thermal lockout still applies to loads). */
void test_unload_only_when_quiet_or_hot() {
    MockLmStudioServer srv;
    CHECK(srv.start());
    srv.set_loaded({"qwen3.5-4b"});
    const fs::path  dir = scratch_dir();
    const LmStudioConfig cfg = config_for(srv, dir, "dayunload");
    LmStudioClient  client(cfg);

    srv.reset_connections();
    const auto day = client.unload_resident_model("unit:day", cfg.vram_lock_path, 14, 55.0);
    CHECK(day.status == LmStudioStatus::EDENY_QUIET_OR_HOT);
    CHECK(day.nodata_reason.rfind("NODATA:lmstudio:unload-not-quiet-or-hot", 0) == 0);
    CHECK(!day.vram_lock_acquired);
    CHECK(srv.connections() == 0);
    CHECK(srv.loaded().size() == 1);
    CHECK(srv.count_requests("POST", "/api/v1/models/unload") == 0);

    const auto hot = client.unload_resident_model("unit:hot", cfg.vram_lock_path, 14, 76.0);
    CHECK(hot.status == LmStudioStatus::OK);
    CHECK(hot.thermal_lockout);
    CHECK(!hot.quiet_hours);
    CHECK(hot.unloaded_count == 1);
    CHECK(srv.loaded().empty());

    std::cout << "unload gate: 14:00/55C -> " << day.nodata_reason
              << " ; 14:00/76C -> unloaded=" << hot.unloaded_count << "\n";
}

/* (b10) A second quiet entry with nothing resident is a successful no-op: no
 * redundant unload request is sent. */
void test_second_quiet_entry_is_noop() {
    MockLmStudioServer srv;
    CHECK(srv.start());
    srv.set_loaded({"qwen3.5-4b"});
    const fs::path  dir = scratch_dir();
    const LmStudioConfig cfg = config_for(srv, dir, "noopunload");
    LmStudioClient  client(cfg);

    const auto first = client.unload_resident_model("unit:first", cfg.vram_lock_path, 22, 55.0);
    CHECK(first.status == LmStudioStatus::OK);
    CHECK(first.unloaded_count == 1);
    CHECK(srv.count_requests("POST", "/api/v1/models/unload") == 1);

    const auto second = client.unload_resident_model("unit:second", cfg.vram_lock_path, 22, 55.0);
    CHECK(second.status == LmStudioStatus::OK);
    CHECK(second.already_empty);
    CHECK(second.unloaded_count == 0);
    CHECK(second.residency_verified_empty);
    CHECK(srv.count_requests("POST", "/api/v1/models/unload") == 1);

    std::cout << "quiet re-entry: unloads_total="
              << srv.count_requests("POST", "/api/v1/models/unload")
              << " second_already_empty=" << (second.already_empty ? 1 : 0) << "\n";
}

/* (b11) The unload path refuses while a load holds the VRAM lock: ensure_resident
 * keeps the lock for the following stream, so an unload in that window is a
 * typed ELOCK_BUSY with NO unload request on the wire. */
void test_unload_refuses_while_load_lock_held() {
    MockLmStudioServer srv;
    CHECK(srv.start());
    srv.set_loaded({});
    const fs::path  dir = scratch_dir();
    const LmStudioConfig cfg = config_for(srv, dir, "heldlock");
    LmStudioClient  client(cfg);

    const auto loaded = client.ensure_resident("gemma-4-e4b", cfg.vram_lock_path, true, 14,
                                               (dir / "profiles.tsv").string(), 55.0);
    CHECK(loaded.status == LmStudioStatus::OK);
    CHECK(srv.count_requests("POST", "/api/v1/models/load") == 1);

    const auto refused = client.unload_resident_model("unit:held", cfg.vram_lock_path, 22, 55.0);
    CHECK(refused.status == LmStudioStatus::ELOCK_BUSY);
    CHECK(refused.nodata_reason == "NODATA:lmstudio:unload-refused-load-in-flight");
    CHECK(!refused.vram_lock_acquired);
    CHECK(srv.count_requests("POST", "/api/v1/models/unload") == 0);
    CHECK(srv.loaded().size() == 1);

    std::cout << "held lock: unload refused \"" << refused.nodata_reason
              << "\" unloads_on_wire=" << srv.count_requests("POST", "/api/v1/models/unload")
              << "\n";
}

/* (b12) The unload path must see a load lock held by a DIFFERENT client in the
 * same process.  fcntl locks are per-process, so the old held_lock_-only check
 * would have found this client's own lock empty and issued an unload POST that
 * raced the load.  The process-wide registry refuses with the typed reason and
 * zero unload requests; once the loader is gone the same client drains. */
void test_unload_refuses_cross_client_same_path() {
    MockLmStudioServer srv;
    CHECK(srv.start());
    srv.set_loaded({});
    const fs::path  dir = scratch_dir();
    const LmStudioConfig cfg = config_for(srv, dir, "crossclient");

    {
        LmStudioClient loader(cfg);
        const auto loaded = loader.ensure_resident("gemma-4-e4b", cfg.vram_lock_path, true, 14,
                                                   (dir / "profiles.tsv").string(), 55.0);
        CHECK(loaded.status == LmStudioStatus::OK);

        /* This client never loaded, so its own held_lock_ is empty: only the
         * process-wide registry can know the loader owns the path. */
        LmStudioClient drain(cfg);
        const size_t connections_before = srv.connections();
        const auto refused =
            drain.unload_resident_model("unit:cross", cfg.vram_lock_path, 22, 55.0);
        CHECK(refused.status == LmStudioStatus::ELOCK_BUSY);
        CHECK(refused.nodata_reason == "NODATA:lmstudio:unload-refused-load-in-flight");
        CHECK(!refused.vram_lock_acquired);
        CHECK(srv.count_requests("POST", "/api/v1/models/unload") == 0);
        CHECK(srv.loaded().size() == 1);
        CHECK(srv.connections() == connections_before);
    }

    /* The loader (and its held lock) is gone: the same drain now succeeds. */
    LmStudioClient drain(cfg);
    const auto ok = drain.unload_resident_model("unit:cross", cfg.vram_lock_path, 22, 55.0);
    CHECK(ok.status == LmStudioStatus::OK);
    CHECK(ok.residency_verified_empty);
    CHECK(ok.unloaded_count == 1);
    CHECK(srv.count_requests("POST", "/api/v1/models/unload") == 1);

    std::cout << "cross-client unload: refused while A held, drained after A released\n";
}

/* (b13) The registry is keyed by lock path: a load on one path never blocks an
 * unload on another. */
void test_unload_other_lock_path_not_blocked() {
    MockLmStudioServer srv;
    CHECK(srv.start());
    srv.set_loaded({});
    const fs::path  dir = scratch_dir();
    const LmStudioConfig cfg = config_for(srv, dir, "patha");

    LmStudioClient loader(cfg);
    const auto loaded = loader.ensure_resident("gemma-4-e4b", cfg.vram_lock_path, true, 14,
                                               (dir / "profiles.tsv").string(), 55.0);
    CHECK(loaded.status == LmStudioStatus::OK);

    LmStudioClient drain(cfg);
    const std::string other_lock = (dir / "other_gpu.lock").string();
    const auto ok = drain.unload_resident_model("unit:other", other_lock, 22, 55.0);
    CHECK(ok.status == LmStudioStatus::OK);
    CHECK(ok.unloaded_count == 1);
    CHECK(srv.count_requests("POST", "/api/v1/models/unload") == 1);

    std::cout << "independent lock paths: unload on " << other_lock
              << " while another client held " << cfg.vram_lock_path << "\n";
}

/* (b14) Negative control: the owner is a bare GpuVramLock, not any client's
 * held_lock_.  The old check (held_lock_ only) would report free here; the
 * registry reports the real owner. */
void test_unload_refuses_lock_not_owned_by_client() {
    MockLmStudioServer srv;
    CHECK(srv.start());
    srv.set_loaded({"qwen3.5-4b"});
    const fs::path  dir = scratch_dir();
    const LmStudioConfig cfg = config_for(srv, dir, "barelock");

    GpuVramLock manual(cfg.vram_lock_path);
    CHECK(manual.acquire(false));

    LmStudioClient drain(cfg);
    const auto refused = drain.unload_resident_model("unit:bare", cfg.vram_lock_path, 22, 55.0);
    CHECK(refused.status == LmStudioStatus::ELOCK_BUSY);
    CHECK(refused.nodata_reason == "NODATA:lmstudio:unload-refused-load-in-flight");
    CHECK(srv.count_requests("POST", "/api/v1/models/unload") == 0);

    manual.release();
    const auto ok = drain.unload_resident_model("unit:bare", cfg.vram_lock_path, 22, 55.0);
    CHECK(ok.status == LmStudioStatus::OK);
    CHECK(ok.unloaded_count == 1);

    std::cout << "bare-lock owner: unload refused without any client held_lock_\n";
}

/* (d1) Persisted dwell writes are merge-safe: two threads writing different
 * keys concurrently never lose an entry.  Repeat deterministically N times;
 * the on-disk map ends with exactly 2*N keys. */
void test_dwell_concurrent_writers_lose_no_entries() {
    const fs::path    dir = scratch_dir();
    const std::string dwell = (dir / "dwell.json").string();
    constexpr int     kRounds = 25;
    for (int r = 0; r < kRounds; ++r) {
        const std::string lock_a = (dir / ("a" + std::to_string(r) + ".lock")).string();
        const std::string lock_b = (dir / ("b" + std::to_string(r) + ".lock")).string();
        const uint64_t    ns_a = 1000 + static_cast<uint64_t>(r) * 2;
        const uint64_t    ns_b = 1001 + static_cast<uint64_t>(r) * 2;
        std::atomic<int>  ready{0};
        std::atomic<bool> go{false};
        auto writer = [&](const std::string& lock_path, uint64_t ns) {
            ready.fetch_add(1);
            while (!go.load()) std::this_thread::yield();
            const auto w = cyber::fleet::write_shared_dwell(dwell, lock_path, ns);
            CHECK(w.persisted);
            CHECK(w.lock_acquired);
        };
        std::thread t1(writer, lock_a, ns_a);
        std::thread t2(writer, lock_b, ns_b);
        while (ready.load() != 2) std::this_thread::yield();
        go.store(true);
        t1.join();
        t2.join();
        CHECK(cyber::fleet::read_shared_dwell(dwell, lock_a).ns == ns_a);
        CHECK(cyber::fleet::read_shared_dwell(dwell, lock_b).ns == ns_b);
    }
    std::ifstream ifs(dwell);
    const std::string body((std::istreambuf_iterator<char>(ifs)),
                           std::istreambuf_iterator<char>());
    size_t entries = 0;
    for (size_t pos = 0; (pos = body.find("\":", pos)) != std::string::npos; ++pos) ++entries;
    CHECK(entries == static_cast<size_t>(kRounds) * 2);
    std::cout << "dwell concurrency: " << kRounds << " rounds, on-disk entries=" << entries
              << " (expected " << kRounds * 2 << ")\n";
}

/* (d2) Negative control: the OLD read-modify-write sequence (read outside any
 * lock, then truncate-write a snapshot) loses an entry under the same
 * interleaving.  This is what the flock+merge rewrite fixes. */
void test_dwell_legacy_rmw_loses_entry_negative_control() {
    const fs::path    dir  = scratch_dir();
    const std::string path = (dir / "legacy.json").string();
    {
        std::ofstream ofs(path, std::ios::trunc);
        ofs << "{\"base\":1}\n";
    }
    std::atomic<int>  ready{0};
    std::atomic<bool> go{false};
    auto old_writer = [&](const std::string& key, uint64_t ns) {
        /* Old sequence step 1: read the whole map with no lock. */
        std::string snapshot;
        {
            std::ifstream ifs(path);
            std::ostringstream ss;
            ss << ifs.rdbuf();
            snapshot = ss.str();
        }
        CHECK(snapshot.find("base") != std::string::npos);
        ready.fetch_add(1);
        while (!go.load()) std::this_thread::yield();
        /* Old sequence step 2: write our snapshot + our key over the target. */
        std::ostringstream out;
        out << "{\"base\":1,\"" << key << "\":" << ns << "}\n";
        std::ofstream ofs(path, std::ios::trunc);
        ofs << out.str();
    };
    std::thread t1(old_writer, "alpha", 11);
    std::thread t2(old_writer, "beta", 22);
    while (ready.load() != 2) std::this_thread::yield();
    go.store(true);
    t1.join();
    t2.join();

    std::ifstream ifs(path);
    const std::string body((std::istreambuf_iterator<char>(ifs)),
                           std::istreambuf_iterator<char>());
    const bool has_alpha = body.find("alpha") != std::string::npos;
    const bool has_beta  = body.find("beta") != std::string::npos;
    CHECK(has_alpha != has_beta); /* exactly one survived: one entry was lost */
    CHECK(!(has_alpha && has_beta)); /* the merge-safe path never does this */
    std::cout << "dwell negative control: legacy RMW kept alpha=" << has_alpha
              << " beta=" << has_beta << " (exactly one lost)\n";
}

/* (d3) A malformed / truncated legacy file is typed NODATA, never a crash,
 * and the valid entries are preserved by the next merge-safe write. */
void test_dwell_malformed_legacy_is_typed_nodata() {
    const fs::path    dir  = scratch_dir();
    const std::string path = (dir / "dwell.json").string();
    const std::string lock_a = (dir / "a.lock").string();
    const std::string lock_b = (dir / "b.lock").string();
    const std::string key_a  = normalized_key(lock_a);
    const std::string key_b  = normalized_key(lock_b);
    {
        std::ofstream ofs(path, std::ios::trunc);
        /* "broken" has a non-numeric value; the tail is torn (no closing). */
        ofs << "{\"" << key_a << "\":111,\"broken\":oops,\"" << key_b << "\":222";
    }
    const auto r = cyber::fleet::read_shared_dwell(path, lock_a);
    CHECK(r.ns == 111);
    CHECK(r.diagnostics.file_present);
    CHECK(r.diagnostics.valid_entries == 2);
    CHECK(r.diagnostics.malformed_entries == 1);
    CHECK(r.diagnostics.nodata == "NODATA:dwell-file-malformed:1");

    /* The merge-safe rewrite keeps both valid keys, drops the broken one. */
    const auto w = cyber::fleet::write_shared_dwell(path, (dir / "c.lock").string(), 333);
    CHECK(w.persisted);
    CHECK(w.nodata == "NODATA:dwell-file-malformed:1"); /* repaired, reported */
    CHECK(cyber::fleet::read_shared_dwell(path, lock_a).ns == 111);
    CHECK(cyber::fleet::read_shared_dwell(path, lock_b).ns == 222);
    const auto c = cyber::fleet::read_shared_dwell(path, (dir / "c.lock").string());
    CHECK(c.ns == 333);
    CHECK(c.diagnostics.malformed_entries == 0);
    CHECK(c.diagnostics.nodata.empty());

    /* Max timestamp per key wins, never last-writer-wins. */
    CHECK(cyber::fleet::write_shared_dwell(path, lock_a, 100).persisted);
    CHECK(cyber::fleet::read_shared_dwell(path, lock_a).ns == 111);
    std::cout << "dwell malformed: ns=" << r.ns << " valid=" << r.diagnostics.valid_entries
              << " malformed=" << r.diagnostics.malformed_entries
              << " nodata=" << r.diagnostics.nodata << "\n";
}

/* (d4) rename atomicity: a torn temp file left by a crashed writer is never
 * visible to a reader, and a successful write leaves no temp of its own. */
void test_dwell_torn_temp_never_visible() {
    const fs::path    dir  = scratch_dir();
    const std::string path = (dir / "dwell.json").string();
    const std::string lock = (dir / "a.lock").string();
    CHECK(cyber::fleet::write_shared_dwell(path, lock, 500).persisted);
    {
        /* Simulate a crash mid-write: torn JSON sitting in a temp file. */
        std::ofstream ofs(path + ".tmp.999999.0", std::ios::trunc);
        ofs << "{\"" << normalized_key(lock) << "\":";
    }
    const auto r = cyber::fleet::read_shared_dwell(path, lock);
    CHECK(r.ns == 500); /* the committed file, never the torn temp */
    CHECK(r.diagnostics.malformed_entries == 0);

    CHECK(cyber::fleet::write_shared_dwell(path, (dir / "b.lock").string(), 600).persisted);
    size_t temps = 0;
    for (const auto& e : fs::directory_iterator(dir)) {
        if (e.path().filename().string().find(".tmp.") != std::string::npos) ++temps;
    }
    CHECK(temps == 1); /* only the deliberately planted torn temp remains */
    CHECK(cyber::fleet::read_shared_dwell(path, lock).ns == 500);
    std::cout << "dwell temp: visible ns=" << r.ns << " leftover temps=" << temps
              << " (planted torn temp ignored)\n";
}

/* (d5) Typed lock-scope caveat + unconfigured path diagnostics. */
void test_dwell_lock_scope_and_unconfigured() {
    CHECK(std::string(cyber::fleet::kDwellLockAdvisoryOnly) ==
          "NODATA:dwell-lock:advisory-cooperative-only");
    const fs::path dir = scratch_dir();
    const auto     r = cyber::fleet::read_shared_dwell("", (dir / "a.lock").string());
    CHECK(r.ns == 0);
    CHECK(r.diagnostics.nodata == "NODATA:dwell-file-unconfigured");
    const auto w = cyber::fleet::write_shared_dwell("", (dir / "a.lock").string(), 7);
    CHECK(!w.persisted);
    CHECK(!w.lock_acquired);
    CHECK(w.nodata == "NODATA:dwell-file-unconfigured");
    std::cout << "dwell scope: advisory=" << cyber::fleet::kDwellLockAdvisoryOnly
              << " ; unconfigured write=" << w.nodata << "\n";
}

/* (d1) An inline think block that never closes is a typed absence from the
 * decoder FSM: the status is ENODATA_DECODER with the exact reason, never the
 * generic EDECODER_ABORT. */
void test_unterminated_think_block_is_typed_nodata() {
    MockLmStudioServer srv;
    CHECK(srv.start());
    srv.set_chat_sse(
        "data: {\"choices\":[{\"delta\":{\"content\":\"<think>step one, no close tag\"}}]}\n\n"
        "data: [DONE]\n\n");
    const fs::path dir = scratch_dir();
    LmStudioClient client(config_for(srv, dir, "decoder_nodata"));

    ChatCompletionRequest req;
    req.model             = "gemma-4-e4b";
    req.user_prompt       = "unterminated think block";
    req.expect_think_tags = true;
    req.require_gpu       = false;
    req.local_hour_24     = 14;
    req.gpu_temp_celsius  = 55.0;

    const auto res = client.chat_completion_stream(req);
    CHECK(res.status == LmStudioStatus::ENODATA_DECODER);
    CHECK(res.status != LmStudioStatus::EDECODER_ABORT);
    CHECK(res.error_code == "NODATA:unterminated-think-block");
    CHECK(res.diagnostic == "NODATA:unterminated-think-block");
    CHECK(!res.ast_hole_valid);
    /* The FSM deliberately leaves the stage in 3A: there was no answer stage
     * to validate, and no abort was proven. */
    CHECK(res.final_decoder_stage ==
          cyber::fleet::DecoderStage::STAGE_3A_UNCONSTRAINED_THINK);
    std::cout << "decoder NODATA: status=" << cyber::fleet::lmstudio_status_code(res.status)
              << " reason=" << res.diagnostic << " think_tokens=" << res.think_tokens
              << " stage=" << static_cast<int>(res.final_decoder_stage) << "\n";
}

/* (d2) A genuinely invalid hole (closed think block, unbalanced answer body)
 * is still a hard abort, not a NODATA. */
void test_invalid_ast_hole_still_aborts() {
    MockLmStudioServer srv;
    CHECK(srv.start());
    srv.set_chat_sse(
        "data: {\"choices\":[{\"delta\":{\"content\":\"<think>brief</think>int main( {\"}}]}\n\n"
        "data: [DONE]\n\n");
    const fs::path dir = scratch_dir();
    LmStudioClient client(config_for(srv, dir, "decoder_abort"));

    ChatCompletionRequest req;
    req.model             = "gemma-4-e4b";
    req.user_prompt       = "bad splice";
    req.expect_think_tags = true;
    req.require_gpu       = false;
    req.local_hour_24     = 14;
    req.gpu_temp_celsius  = 55.0;

    const auto res = client.chat_completion_stream(req);
    CHECK(res.status == LmStudioStatus::EDECODER_ABORT);
    CHECK(res.status != LmStudioStatus::ENODATA_DECODER);
    CHECK(res.diagnostic.rfind("AST-hole CFG grammar validation failed", 0) == 0);
    CHECK(!res.ast_hole_valid);
    CHECK(res.final_decoder_stage == cyber::fleet::DecoderStage::ERROR_ABORT);
    std::cout << "decoder abort: status=" << cyber::fleet::lmstudio_status_code(res.status)
              << " reason=" << res.diagnostic << "\n";
}

/* (d3) A non-reasoning channel never waits for a think tag: a plain answer
 * with no think markup succeeds. */
void test_non_reasoning_reply_succeeds() {
    MockLmStudioServer srv;
    CHECK(srv.start());
    srv.set_chat_sse(
        "data: {\"choices\":[{\"delta\":{\"content\":\"int x = 0;\"}}]}\n\n"
        "data: [DONE]\n\n");
    const fs::path dir = scratch_dir();
    LmStudioClient client(config_for(srv, dir, "decoder_plain"));

    ChatCompletionRequest req;
    req.model             = "gemma-4-e4b";
    req.user_prompt       = "plain answer";
    req.expect_think_tags = false;
    req.require_gpu       = false;
    req.local_hour_24     = 14;
    req.gpu_temp_celsius  = 55.0;

    const auto res = client.chat_completion_stream(req);
    CHECK(res.status == LmStudioStatus::OK);
    CHECK(res.ast_hole_valid);
    CHECK(res.code_text == "int x = 0;");
    CHECK(res.final_decoder_stage == cyber::fleet::DecoderStage::COMPLETED);
    std::cout << "decoder plain: status=" << cyber::fleet::lmstudio_status_code(res.status)
              << " code=" << res.code_text << "\n";
}

} // namespace

int main() {
    ::setenv(cyber::fleet::kLmStudioApiKeyEnv, "test-key", 1);
    /* No global hour override: every safety test injects its hour explicitly,
     * so the suite is independent of the wall clock and the timezone it runs
     * in.  A test that needs the sentinel path sets CYBER_LMSTUDIO_HOUR for
     * exactly that scope and clears it again. */
    ::unsetenv(cyber::fleet::kLocalHourOverrideEnv);

    test_probe_reports_resident_count();
    test_status_query_allowed_in_sleep_zone();
    test_sleep_zone_still_refuses_load();
    test_status_absent_server_is_typed_nodata();
    test_status_residency_not_clamped();
    test_ensure_resident_leaves_exactly_one();
    test_sleep_zone_refuses_before_connect();
    test_daytime_forwards_to_connect_absent_server();
    test_sleep_zone_boundaries();
    test_local_hour_resolution();
    test_context_window_probe_uses_injected_hour();
    test_thermal_lockout_at_76c();
    test_discovery_reports_residency_and_state();
    test_residency_nodata_is_typed();
    test_generated_config_matches_prepared_contract();
    test_max_resident_models_clamped();
    test_think_cap_derives_from_window();
    test_discovery_prefers_loaded_window();
    test_quiet_unload_at_22();
    test_unload_only_when_quiet_or_hot();
    test_second_quiet_entry_is_noop();
    test_unload_refuses_while_load_lock_held();
    test_unload_refuses_cross_client_same_path();
    test_unload_other_lock_path_not_blocked();
    test_unload_refuses_lock_not_owned_by_client();
    test_dwell_concurrent_writers_lose_no_entries();
    test_dwell_legacy_rmw_loses_entry_negative_control();
    test_dwell_malformed_legacy_is_typed_nodata();
    test_dwell_torn_temp_never_visible();
    test_dwell_lock_scope_and_unconfigured();

    test_unterminated_think_block_is_typed_nodata();
    test_invalid_ast_hole_still_aborts();
    test_non_reasoning_reply_succeeds();

    if (g_fail != 0) {
        std::cerr << "\n" << g_fail << " lmstudio-client check(s) failed\n";
        return 1;
    }
    std::cout << "\nALL LMSTUDIO CLIENT TESTS PASSED\n";
    return 0;
}
