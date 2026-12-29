#include "cyber/lmstudio.hpp"
#include "cyber/context_manager.hpp"
#include "cyber/core.hpp"
#include "cyber/fleet.hpp"
#include "cyber/fog_context.hpp"
#include "cyber/hardware.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/load_profile.hpp"
#include "cyber/pipeline.hpp"
#include "cyber/runtime.hpp"

#include "scratch_root.hpp"
#include "harness_root.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {

test_support::ScratchRoot g_scratch;

int g_passed = 0;
int g_failed = 0;

#define EXPECT_TRUE(cond, msg)                                                           \
    do {                                                                                 \
        if (!(cond)) {                                                                   \
            std::cerr << "  [FAIL] " << (msg) << " (line " << __LINE__ << ")\n";         \
            ++g_failed;                                                                  \
            return false;                                                                \
        }                                                                                \
    } while (0)

enum class MockStreamMode : int {
    NORMAL = 0,
    CHUNKED_SPLIT = 1,
    REASONING_AND_LOGPROBS = 2,
    REPETITION_LOOP = 3,
};

class MockLmStudioServer {
public:
    MockLmStudioServer() = default;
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
            ::close(listen_fd_);
            listen_fd_ = -1;
            return false;
        }
        socklen_t len = sizeof(addr);
        if (::getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&addr), &len) < 0) {
            ::close(listen_fd_);
            listen_fd_ = -1;
            return false;
        }
        port_ = ntohs(addr.sin_port);

        if (::listen(listen_fd_, 16) < 0) {
            ::close(listen_fd_);
            listen_fd_ = -1;
            return false;
        }

        stop_.store(false);
        worker_ = std::thread([this]() { serve_loop(); });
        return true;
    }

    void stop() {
        stop_.store(true);
        if (worker_.joinable()) worker_.join();
        if (listen_fd_ >= 0) {
            ::close(listen_fd_);
            listen_fd_ = -1;
        }
    }

    uint16_t port() const noexcept { return port_; }
    std::string base_url() const {
        return "http://127.0.0.1:" + std::to_string(port_) + "/v1";
    }
    int accepted_connections() const noexcept { return accepted_connections_.load(); }
    void reset_connections() noexcept { accepted_connections_.store(0); }

    /* Every request this mock actually received, in arrival order.  The guard
     * tests assert on these counters so "0 local dispatch" is a measurement of
     * the wire, not of the caller's narration. */
    struct RecordedRequest {
        std::string method;
        std::string path;
        std::string body;
    };
    std::vector<RecordedRequest> recorded_requests() const {
        std::lock_guard<std::mutex> lk(mu_);
        return requests_;
    }
    size_t count_requests(std::string_view method, std::string_view path_prefix) const {
        std::lock_guard<std::mutex> lk(mu_);
        size_t n = 0;
        for (const auto& r : requests_) {
            if (r.method == method && r.path.rfind(path_prefix, 0) == 0) ++n;
        }
        return n;
    }
    void clear_requests() {
        std::lock_guard<std::mutex> lk(mu_);
        requests_.clear();
    }
    void set_force_429(bool v) noexcept { force_429_.store(v); }
    void set_stream_mode(MockStreamMode m) noexcept { stream_mode_.store(static_cast<int>(m)); }
    void set_loaded_model(const std::string& m) {
        std::lock_guard<std::mutex> lk(mu_);
        loaded_models_.assign(1, m);
    }
    void set_loaded_models(std::vector<std::string> models) {
        std::lock_guard<std::mutex> lk(mu_);
        loaded_models_ = std::move(models);
    }
    std::vector<std::string> loaded_models() const {
        std::lock_guard<std::mutex> lk(mu_);
        return loaded_models_;
    }
    void set_loaded_context_length(uint64_t v) {
        std::lock_guard<std::mutex> lk(mu_);
        loaded_context_length_ = v;
    }
    std::string last_request_body() const {
        std::lock_guard<std::mutex> lk(mu_);
        return last_req_body_;
    }
    std::string last_load_body() const {
        std::lock_guard<std::mutex> lk(mu_);
        return last_load_body_;
    }
    std::string last_auth_header() const {
        std::lock_guard<std::mutex> lk(mu_);
        return last_auth_header_;
    }
    void set_v0_models_body(const std::string& body) {
        std::lock_guard<std::mutex> lk(mu_);
        v0_models_body_ = body;
    }
    void set_force_auth_status(int code) noexcept { force_auth_status_.store(code); }

private:
    static void send_all(int fd, std::string_view data) {
        size_t off = 0;
        while (off < data.size()) {
            ssize_t n = ::send(fd, data.data() + off, data.size() - off, MSG_NOSIGNAL);
            if (n <= 0) break;
            off += static_cast<size_t>(n);
        }
    }

    static void send_chunk(int fd, std::string_view payload) {
        std::ostringstream oss;
        oss << std::hex << payload.size() << "\r\n";
        send_all(fd, oss.str());
        if (!payload.empty()) {
            send_all(fd, payload);
        }
        send_all(fd, "\r\n");
    }

    static std::string extract_model_from_json(std::string_view body) {
        size_t pos = body.find("\"model\"");
        if (pos == std::string_view::npos) return {};
        size_t col = body.find(':', pos + 7);
        if (col == std::string_view::npos) return {};
        size_t q1 = body.find('"', col + 1);
        if (q1 == std::string_view::npos) return {};
        size_t q2 = body.find('"', q1 + 1);
        if (q2 == std::string_view::npos) return {};
        return std::string(body.substr(q1 + 1, q2 - q1 - 1));
    }

    static std::string extract_json_field(std::string_view body, std::string_view key) {
        const std::string pattern = "\"" + std::string(key) + "\"";
        const size_t pos = body.find(pattern);
        if (pos == std::string_view::npos) return {};
        const size_t col = body.find(':', pos + pattern.size());
        if (col == std::string_view::npos) return {};
        const size_t q1 = body.find('"', col + 1);
        if (q1 == std::string_view::npos) return {};
        const size_t q2 = body.find('"', q1 + 1);
        if (q2 == std::string_view::npos) return {};
        return std::string(body.substr(q1 + 1, q2 - q1 - 1));
    }

    void handle_client(int cfd) {
        accepted_connections_.fetch_add(1);
        std::string req;
        char buf[4096];
        size_t hdr_end = std::string::npos;
        size_t content_len = 0;

        for (int iter = 0; iter < 50; ++iter) {
            pollfd pfd{cfd, POLLIN, 0};
            int prc = ::poll(&pfd, 1, 200);
            if (prc <= 0) break;
            ssize_t n = ::recv(cfd, buf, sizeof(buf), 0);
            if (n <= 0) break;
            req.append(buf, static_cast<size_t>(n));
            if (hdr_end == std::string::npos) {
                hdr_end = req.find("\r\n\r\n");
                if (hdr_end != std::string::npos) {
                    size_t cl = req.find("Content-Length:");
                    if (cl != std::string::npos && cl < hdr_end) {
                        size_t vstart = cl + 15;
                        size_t vend = req.find("\r\n", vstart);
                        try {
                            content_len = std::stoull(req.substr(vstart, vend - vstart));
                        } catch (...) {
                            content_len = 0;
                        }
                    }
                }
            }
            if (hdr_end != std::string::npos && req.size() >= hdr_end + 4 + content_len) {
                break;
            }
        }

        std::string req_body = (hdr_end != std::string::npos && req.size() > hdr_end + 4)
                                   ? req.substr(hdr_end + 4)
                                   : std::string{};
        std::string req_method;
        std::string req_path;
        {
            const size_t sp1 = req.find(' ');
            if (sp1 != std::string::npos) {
                req_method = req.substr(0, sp1);
                const size_t sp2 = req.find(' ', sp1 + 1);
                if (sp2 != std::string::npos) req_path = req.substr(sp1 + 1, sp2 - sp1 - 1);
            }
        }
        {
            std::lock_guard<std::mutex> lk(mu_);
            requests_.push_back(RecordedRequest{req_method, req_path, req_body});
            last_req_body_ = req_body;
            if (hdr_end != std::string::npos) {
                const size_t a = req.find("Authorization:");
                if (a != std::string::npos && a < hdr_end) {
                    const size_t e = req.find("\r\n", a);
                    last_auth_header_ =
                        req.substr(a, e == std::string::npos ? std::string::npos : e - a);
                }
            }
        }

        const int forced_auth = force_auth_status_.load();
        if (forced_auth != 0) {
            const std::string body = "{\"error\":\"unauthorized\"}";
            std::ostringstream resp;
            resp << "HTTP/1.1 " << forced_auth << " Unauthorized\r\n"
                 << "Content-Type: application/json\r\n"
                 << "Connection: close\r\n"
                 << "Content-Length: " << body.size() << "\r\n\r\n"
                 << body;
            send_all(cfd, resp.str());
        } else if (req.rfind("GET /v1/models", 0) == 0) {
            const std::string body =
                "{\"object\":\"list\",\"data\":["
                "{\"id\":\"gemma-4-e4b\",\"object\":\"model\"},"
                "{\"id\":\"lfm2.5-2.6b\",\"object\":\"model\"},"
                "{\"id\":\"qwen3.5-4b\",\"object\":\"model\"},"
                "{\"id\":\"qwen3.5-9b\",\"object\":\"model\"},"
                "{\"id\":\"gemma-4-e2b\",\"object\":\"model\"},"
                "{\"id\":\"ornith-1.5-9b\",\"object\":\"model\"},"
                "{\"id\":\"mellum2.1-12b-a2.5b-instruct\",\"object\":\"model\"},"
                "{\"id\":\"lfm2.5-1.2b\",\"object\":\"model\"}"
                "]}";
            std::ostringstream resp;
            resp << "HTTP/1.1 200 OK\r\n"
                 << "Content-Type: application/json\r\n"
                 << "Connection: close\r\n"
                 << "Content-Length: " << body.size() << "\r\n\r\n"
                 << body;
            send_all(cfd, resp.str());
        } else if (req.rfind("GET /api/v0/models", 0) == 0) {
            std::vector<std::string> loaded;
            uint64_t ctx_len = 0;
            std::string injected;
            {
                std::lock_guard<std::mutex> lk(mu_);
                loaded = loaded_models_;
                ctx_len = loaded_context_length_;
                injected = v0_models_body_;
            }
            std::ostringstream b;
            if (!injected.empty()) {
                b << injected;
            } else {
                b << "{\"data\":[";
                if (!loaded.empty()) {
                    for (size_t i = 0; i < loaded.size(); ++i) {
                        if (i > 0) b << ",";
                        b << "{\"id\":\"" << loaded[i] << "\",\"state\":\"loaded\"";
                        if (ctx_len > 0) b << ",\"max_context_length\":" << ctx_len;
                        b << "}";
                    }
                } else {
                    b << "{\"id\":\"gemma-4-e4b\",\"state\":\"not-loaded\"}";
                }
                b << "]}";
            }
            std::string body = b.str();
            std::ostringstream resp;
            resp << "HTTP/1.1 200 OK\r\n"
                 << "Content-Type: application/json\r\n"
                 << "Connection: close\r\n"
                 << "Content-Length: " << body.size() << "\r\n\r\n"
                 << body;
            send_all(cfd, resp.str());
        } else if (req.rfind("POST /api/v1/models/unload", 0) == 0) {
            std::string instance = extract_json_field(req_body, "instance_id");
            {
                std::lock_guard<std::mutex> lk(mu_);
                if (instance.empty()) {
                    loaded_models_.clear();
                } else {
                    std::erase(loaded_models_, instance);
                }
            }
            const std::string body = "{\"status\":\"unloaded\"}";
            std::ostringstream resp;
            resp << "HTTP/1.1 200 OK\r\n"
                 << "Content-Type: application/json\r\n"
                 << "Connection: close\r\n"
                 << "Content-Length: " << body.size() << "\r\n\r\n"
                 << body;
            send_all(cfd, resp.str());
        } else if (req.rfind("POST /api/v1/models/load", 0) == 0) {
            std::string target = extract_model_from_json(req_body);
            {
                std::lock_guard<std::mutex> lk(mu_);
                last_load_body_ = req_body;
                loaded_models_.assign(1, target);
            }
            const std::string body = "{\"status\":\"loaded\",\"model\":\"" + target + "\"}";
            std::ostringstream resp;
            resp << "HTTP/1.1 200 OK\r\n"
                 << "Content-Type: application/json\r\n"
                 << "Connection: close\r\n"
                 << "Content-Length: " << body.size() << "\r\n\r\n"
                 << body;
            send_all(cfd, resp.str());
        } else if (req.rfind("POST /v1/chat/completions", 0) == 0) {
            if (force_429_.load()) {
                const std::string body = "{\"error\":{\"message\":\"rate limit exceeded\",\"code\":429}}";
                std::ostringstream resp;
                resp << "HTTP/1.1 429 Too Many Requests\r\n"
                     << "Content-Type: application/json\r\n"
                     << "Retry-After: 1\r\n"
                     << "Connection: close\r\n"
                     << "Content-Length: " << body.size() << "\r\n\r\n"
                     << body;
                send_all(cfd, resp.str());
            } else {
                const auto mode = static_cast<MockStreamMode>(stream_mode_.load());
                if (mode == MockStreamMode::CHUNKED_SPLIT) {
                    const std::string hdr =
                        "HTTP/1.1 200 OK\r\n"
                        "Content-Type: text/event-stream\r\n"
                        "Transfer-Encoding: chunked\r\n"
                        "Connection: close\r\n\r\n";
                    send_all(cfd, hdr);

                    std::string full_sse =
                        "data: {\"choices\":[{\"delta\":{\"content\":\"<think>Chunked frame reasoning.</think>\"}}]}\n\n"
                        "data: {\"choices\":[{\"delta\":{\"content\":\"int x = 42;\\n\"}}]}\n\n"
                        "data: {\"choices\":[{\"delta\":{\"content\":\"return x;\\n\"}}]}\n\n"
                        "data: [DONE]\n\n";
                    // Deliberately split across tiny 11-byte HTTP chunks right inside JSON tokens!
                    for (size_t off = 0; off < full_sse.size(); off += 11) {
                        size_t len = std::min<size_t>(11, full_sse.size() - off);
                        send_chunk(cfd, std::string_view(full_sse).substr(off, len));
                    }
                    send_all(cfd, "0\r\n\r\n");
                } else if (mode == MockStreamMode::REASONING_AND_LOGPROBS) {
                    const std::string hdr =
                        "HTTP/1.1 200 OK\r\n"
                        "Content-Type: text/event-stream\r\n"
                        "Connection: close\r\n\r\n";
                    send_all(cfd, hdr);

                    // Qwen3.5 reasoning_content followed by content with high-entropy top_logprobs
                    const std::vector<std::string> frames = {
                        "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"Deriving bounds invariant.\"}}]}\n\n",
                        "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\" Verified safe.\"}}]}\n\n",
                        "data: {\"choices\":[{\"delta\":{\"content\":\"int res = a + b;\\n\"},"
                        "\"logprobs\":{\"content\":[{\"token\":\"int\",\"logprob\":-1.38,"
                        "\"top_logprobs\":[{\"token\":\"int\",\"logprob\":-1.38},"
                        "{\"token\":\"auto\",\"logprob\":-1.39},"
                        "{\"token\":\"long\",\"logprob\":-1.40},"
                        "{\"token\":\"size_t\",\"logprob\":-1.41}]}]}}]}\n\n",
                        "data: {\"choices\":[{\"delta\":{\"content\":\"return res;\\n\"}}]}\n\n",
                        "data: [DONE]\n\n"
                    };
                    for (const auto& f : frames) {
                        std::this_thread::sleep_for(std::chrono::milliseconds(1));
                        send_all(cfd, f);
                    }
                } else if (mode == MockStreamMode::REPETITION_LOOP) {
                    const std::string hdr =
                        "HTTP/1.1 200 OK\r\n"
                        "Content-Type: text/event-stream\r\n"
                        "Connection: close\r\n\r\n";
                    send_all(cfd, hdr);

                    send_all(cfd, "data: {\"choices\":[{\"delta\":{\"content\":\"<think>\"}}]}\n\n");
                    for (int i = 0; i < 12; ++i) {
                        std::string f =
                            "data: {\"choices\":[{\"delta\":{\"content\":\"repeating_loop_segment_xyz \"}}]}\n\n";
                        send_all(cfd, f);
                    }
                    send_all(cfd, "data: [DONE]\n\n");
                } else {
                    const std::string hdr =
                        "HTTP/1.1 200 OK\r\n"
                        "Content-Type: text/event-stream\r\n"
                        "Cache-Control: no-cache\r\n"
                        "Connection: close\r\n\r\n";
                    send_all(cfd, hdr);

                    const std::vector<std::string> chunks = {
                        "<think>",
                        "Check clamp invariants: ensure value stays within [0, max_val]. ",
                        "Emit balanced C++ AST-hole statements.",
                        "</think>",
                        "int clamped = (val < 0) ? 0 : val;\\n",
                        "if (clamped > max_val) { clamped = max_val; }\\n",
                        "return clamped;\\n"
                    };

                    for (const auto& tok : chunks) {
                        std::this_thread::sleep_for(std::chrono::milliseconds(1));
                        std::string frame =
                            "data: {\"id\":\"chatcmpl-local-1\",\"object\":\"chat.completion.chunk\","
                            "\"choices\":[{\"index\":0,\"delta\":{\"content\":\"" + tok + "\"}}]}\n\n";
                        send_all(cfd, frame);
                    }
                    send_all(cfd, "data: [DONE]\n\n");
                }
            }
        } else {
            const std::string body = "{\"error\":\"not_found\"}";
            std::ostringstream resp;
            resp << "HTTP/1.1 404 Not Found\r\n"
                 << "Content-Type: application/json\r\n"
                 << "Connection: close\r\n"
                 << "Content-Length: " << body.size() << "\r\n\r\n"
                 << body;
            send_all(cfd, resp.str());
        }
        ::close(cfd);
    }

    void serve_loop() {
        while (!stop_.load()) {
            pollfd pfd{listen_fd_, POLLIN, 0};
            int prc = ::poll(&pfd, 1, 50);
            if (prc <= 0) continue;
            int cfd = ::accept(listen_fd_, nullptr, nullptr);
            if (cfd >= 0) {
                handle_client(cfd);
            }
        }
    }

    int                listen_fd_ = -1;
    uint16_t           port_ = 0;
    std::atomic<bool>  stop_{false};
    std::atomic<bool>  force_429_{false};
    std::atomic<int>   stream_mode_{0};
    std::atomic<int>   force_auth_status_{0};
    std::atomic<int>   accepted_connections_{0};
    mutable std::mutex mu_;
    std::vector<std::string> loaded_models_ = {"qwen3.5-4b"};
    uint64_t           loaded_context_length_ = 0;
    std::string        last_req_body_;
    std::string        last_load_body_;
    std::string        last_auth_header_;
    std::string        v0_models_body_;
    std::vector<RecordedRequest> requests_;
    std::thread        worker_;
};

std::string read_file_text(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

/* Plan 42 INV-42-1 / LT-02 config-boundary guard: legacy LM Studio requests
 * fail closed typed NODATA:lmstudio-archived while active paths are absent. */
std::string legacy_lmstudio_refusal(const std::string& request) {
    namespace fs = std::filesystem;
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

bool test_1_probe_models_and_2026_fleet(MockLmStudioServer& srv) {
    cyber::fleet::LmStudioConfig cfg;
    cfg.base_url = srv.base_url();
    EXPECT_TRUE(cfg.kv_quant == "q8_0", "Default LmStudioConfig kv_quant is q8_0");
    EXPECT_TRUE(cfg.prefill_timeout_ms == 180000 && cfg.token_stall_timeout_ms == 30000,
                "Default prefill_timeout_ms=180000 and token_stall_timeout_ms=30000");

    cyber::fleet::LmStudioClient client(cfg);
    /* Explicit daytime hour: this test is about the fleet classification and
     * the transport, not the sleep zone, so it must not read the wall clock. */
    auto res = client.probe_models(14);
    EXPECT_TRUE(res.status == cyber::fleet::LmStudioStatus::OK, "probe_models returned OK");
    EXPECT_TRUE(res.http_status == 200, "probe_models HTTP 200");
    EXPECT_TRUE(res.socket_opened, "probe_models opened real loopback socket");
    EXPECT_TRUE(res.models.size() == 8, "probe_models parsed all 8 models");
    EXPECT_TRUE(res.retired_models.size() == 1 && res.retired_models[0] == "lfm2.5-1.2b",
                "probe_models flagged retired lfm2.5-1.2b");

    bool saw_gemma4_e4b = false, saw_lfm26b = false, saw_qwen4b = false, saw_qwen9b = false;
    bool saw_gemma4_e2b = false, saw_ornith = false, saw_mellum = false, saw_retired = false;
    for (const auto& m : res.models) {
        if (m.id == "gemma-4-e4b" && m.model_class == cyber::fleet::LocalModelClass::PRIMARY_SURGICAL_WORKHORSE)
            saw_gemma4_e4b = true;
        if (m.id == "lfm2.5-2.6b" && m.model_class == cyber::fleet::LocalModelClass::CPU_NATIVE_DRAFTER)
            saw_lfm26b = true;
        if (m.id == "qwen3.5-4b" && m.model_class == cyber::fleet::LocalModelClass::DEEP_REASONING_4B)
            saw_qwen4b = true;
        if (m.id == "qwen3.5-9b" && m.model_class == cyber::fleet::LocalModelClass::DEEP_REASONING_9B)
            saw_qwen9b = true;
        if (m.id == "gemma-4-e2b" && m.model_class == cyber::fleet::LocalModelClass::BOILERPLATE_VISION_CRITIC)
            saw_gemma4_e2b = true;
        if (m.id == "ornith-1.5-9b" && m.model_class == cyber::fleet::LocalModelClass::ORNITH_SURGICAL_9B)
            saw_ornith = true;
        if (m.id == "mellum2.1-12b-a2.5b-instruct" && m.model_class == cyber::fleet::LocalModelClass::MELLUM_MOE_12B)
            saw_mellum = true;
        if (m.id == "lfm2.5-1.2b" &&
            m.model_class == cyber::fleet::LocalModelClass::RETIRED_FOR_CODEGEN &&
            m.retired_for_codegen)
            saw_retired = true;
    }
    EXPECT_TRUE(saw_gemma4_e4b && saw_lfm26b && saw_qwen4b && saw_qwen9b &&
                saw_gemma4_e2b && saw_ornith && saw_mellum && saw_retired,
                "All 2026 fleet models (including Ornith 1.5 9B & Mellum2.1-12B-A2.5B-Instruct) classified");
    return true;
}

bool test_2_chat_completion_sse_fsm_and_avx2_receipt(MockLmStudioServer& srv) {
    srv.set_force_429(false);
    srv.set_stream_mode(MockStreamMode::NORMAL);
    cyber::fleet::LmStudioConfig cfg;
    cfg.base_url = srv.base_url();
    cyber::fleet::LmStudioClient client(cfg);

    cyber::fleet::NativeSession session(32768);
    cyber::fleet::AimdGovernor aimd(8, 64);

    cyber::fleet::ChatCompletionRequest req;
    req.model = "gemma-4-e4b";
    req.system_prompt = "Fill the C++ AST hole after </think>.";
    req.user_prompt = "Clamp val into [0, max_val].";
    req.max_think_tokens = 512;
    req.local_hour_24 = 14;
    req.gpu_temp_celsius = 60.0;

    bool observed_stage_3a_unconstrained = false;
    bool observed_stage_3b_locked = false;

    auto res = client.chat_completion_stream(
        req, &session, &aimd,
        [&](std::string_view, const cyber::fleet::DecoderTransitionResult& tr) {
            if (tr.stage == cyber::fleet::DecoderStage::STAGE_3A_UNCONSTRAINED_THINK && !tr.grammar_mask_active) {
                observed_stage_3a_unconstrained = true;
            }
            if (tr.stage == cyber::fleet::DecoderStage::STAGE_3B_CFG_LOCKED && tr.grammar_mask_active) {
                observed_stage_3b_locked = true;
            }
        });

    EXPECT_TRUE(res.status == cyber::fleet::LmStudioStatus::OK, "chat_completion_stream returned OK");
    EXPECT_TRUE(res.http_status == 200, "chat_completion_stream HTTP 200");
    EXPECT_TRUE(res.socket_opened, "chat_completion_stream opened loopback socket");
    EXPECT_TRUE(res.cli_subprocesses_spawned == 0 && client.cli_subprocesses_spawned() == 0,
                "Zero CLI subprocesses spawned");
    EXPECT_TRUE(observed_stage_3a_unconstrained && res.stage_3a_unconstrained_proven,
                "Stage 3A unconstrained <think> proven");
    EXPECT_TRUE(observed_stage_3b_locked && res.stage_3b_cfg_locked && res.ast_hole_valid,
                "Stage 3B CFG lock activated and AST hole validated");
    EXPECT_TRUE(res.final_decoder_stage == cyber::fleet::DecoderStage::COMPLETED,
                "Decoder FSM reached COMPLETED");
    EXPECT_TRUE(res.code_text.find("return clamped;") != std::string::npos,
                "Code buffer captured streamed C++ AST-hole body");
    EXPECT_TRUE(res.receipt_recorded && res.receipt_chain_avx2_verified,
                "SHA-256 NetCallReceipt + AVX2 parity verified");
    return true;
}

bool test_3_http_429_aimd_halving(MockLmStudioServer& srv) {
    srv.set_stream_mode(MockStreamMode::NORMAL);
    srv.set_force_429(true);
    cyber::fleet::LmStudioConfig cfg;
    cfg.base_url = srv.base_url();
    cyber::fleet::LmStudioClient client(cfg);

    cyber::fleet::AimdGovernor aimd(8, 64);
    cyber::fleet::ChatCompletionRequest req;
    req.model = "gemma-4-e4b";
    req.user_prompt = "Trigger 429";
    req.local_hour_24 = 14;
    req.gpu_temp_celsius = 60.0;

    auto res = client.chat_completion_stream(req, nullptr, &aimd);
    srv.set_force_429(false);

    EXPECT_TRUE(res.status == cyber::fleet::LmStudioStatus::EHTTP_RATE_LIMIT_429, "HTTP 429 returned");
    EXPECT_TRUE(aimd.concurrency() == 4, "AimdGovernor halved concurrency 8 -> 4");

    for (int i = 0; i < 4; ++i) {
        auto ok_res = client.chat_completion_stream(req, nullptr, &aimd);
        EXPECT_TRUE(ok_res.status == cyber::fleet::LmStudioStatus::OK, "Subsequent HTTP 200 succeeded");
    }
    EXPECT_TRUE(aimd.concurrency() == 6, "AimdGovernor incremented concurrency 4 -> 6");
    return true;
}

bool test_4_non_loopback_rejected(MockLmStudioServer& srv) {
    const int before = srv.accepted_connections();
    cyber::fleet::LmStudioConfig cfg;
    cfg.base_url = "http://evil.example.com:1234/v1";
    cyber::fleet::LmStudioClient client(cfg);

    auto probe_res = client.probe_models(14);
    EXPECT_TRUE(probe_res.status == cyber::fleet::LmStudioStatus::EDENY_NON_LOOPBACK && !probe_res.socket_opened,
                "probe_models rejected non-loopback");

    cyber::fleet::ChatCompletionRequest req;
    req.model = "gemma-4-e4b";
    req.user_prompt = "Should fail closed";
    req.local_hour_24 = 14;
    auto chat_res = client.chat_completion_stream(req);
    EXPECT_TRUE(chat_res.status == cyber::fleet::LmStudioStatus::EDENY_NON_LOOPBACK && !chat_res.socket_opened,
                "chat_completion_stream rejected non-loopback");
    EXPECT_TRUE(srv.accepted_connections() == before, "Server saw 0 connections");
    return true;
}

bool test_5_write_and_load_lmstudio_config_toml() {
    namespace fs = std::filesystem;
    const fs::path repo_root = test_support::harness_root();
    EXPECT_TRUE(!fs::exists(repo_root / "config" / "lmstudio.toml"),
                "Active config/lmstudio.toml is absent (Plan 42 archived)");
    EXPECT_TRUE(!fs::exists(repo_root / "config" / "lmstudio_mcp.json"),
                "Active config/lmstudio_mcp.json is absent (Plan 42 archived)");
    EXPECT_TRUE(fs::exists(repo_root / "config" / "archive" / "lmstudio.toml.archived-20261222"),
                "Archived lmstudio.toml historical copy exists");
    EXPECT_TRUE(legacy_lmstudio_refusal("config/lmstudio.toml") == "NODATA:lmstudio-archived",
                "Legacy config/lmstudio.toml request fails closed typed NODATA:lmstudio-archived");

    /* Scratch temp repo, never the source repo's active config path.
     * Plan 42: write_lmstudio_setup is retired and writes no active legacy
     * runtime files; the archived fixture remains read-only parseable. */
    fs::path tmp_repo = g_scratch.path() / "test_lmstudio_setup_repo";
    std::error_code ec;
    fs::remove_all(tmp_repo, ec);

    cyber::fleet::LmStudioConfig cfg;
    cfg.base_url = "http://127.0.0.1:1234/v1";
    cfg.prefill_timeout_ms = 180000;
    cfg.token_stall_timeout_ms = 30000;
    auto res = cyber::fleet::write_lmstudio_setup(tmp_repo.string(), cfg);

    EXPECT_TRUE(res.status == cyber::fleet::LmStudioStatus::ENODATA_ARCHIVED,
                "write_lmstudio_setup fails closed typed NODATA:lmstudio-archived");
    EXPECT_TRUE(res.error_code == "NODATA:lmstudio-archived",
                "write_lmstudio_setup error_code is typed NODATA:lmstudio-archived");
    EXPECT_TRUE(!fs::exists(tmp_repo / ".cyber" / "lmstudio.toml"),
                ".cyber/lmstudio.toml was not written");
    EXPECT_TRUE(!fs::exists(tmp_repo / ".cyber" / "substrate.toml"),
                ".cyber/substrate.toml was not written");
    EXPECT_TRUE(!fs::exists(tmp_repo / ".cyber" / "lmstudio_mcp.json"),
                ".cyber/lmstudio_mcp.json was not written");

    // Parse an explicit scratch fixture copied from the frozen archive (never
    // the removed active repo path).
    const fs::path archived_fixture = tmp_repo / "lmstudio_archived_fixture.toml";
    fs::create_directories(tmp_repo, ec);
    fs::copy_file(repo_root / "config" / "archive" / "lmstudio.toml.archived-20261222",
                  archived_fixture, fs::copy_options::overwrite_existing, ec);
    EXPECT_TRUE(!ec, "Copied archived lmstudio.toml to scratch fixture");
    cyber::fleet::LmStudioConfig archived;
    archived.kv_quant = "wrong";
    archived.prefill_timeout_ms = 1;
    std::string err;
    EXPECT_TRUE(cyber::fleet::load_lmstudio_config_toml(archived_fixture.string(), archived, &err),
                "load_lmstudio_config_toml parsed explicit archived scratch fixture");
    EXPECT_TRUE(archived.kv_quant == "q8_0", "Archived fixture parses kv_quant == q8_0");
    EXPECT_TRUE(archived.vram_budget_mib == 7680.0,
                "Archived fixture parses 7680 MiB VRAM budget");
    EXPECT_TRUE(archived.prefill_timeout_ms == 180000 && archived.token_stall_timeout_ms == 30000,
                "Archived fixture parses prefill_timeout_ms=180000 & token_stall_timeout_ms=30000");
    EXPECT_TRUE(archived.ornith_model == "ornith-1.5-9b" &&
                archived.mellum_model == "mellum2.1-12b-a2.5b-instruct",
                "Archived fixture parses Ornith & Mellum2.1 models from TOML");

    fs::remove_all(tmp_repo, ec);
    return true;
}

bool test_6_vram_kv_cliff_and_quiet_hours_preflight(MockLmStudioServer& srv) {
    const int before = srv.accepted_connections();
    cyber::fleet::LmStudioConfig cfg;
    cfg.base_url = srv.base_url();
    cyber::fleet::LmStudioClient client(cfg);

    cyber::fleet::ChatCompletionRequest req;
    req.model = "qwen3.5-9b";
    req.user_prompt = "Oversized VRAM test";
    req.local_hour_24 = 14;
    req.gpu_temp_celsius = 60.0;
    req.vram_req.weights_mib = 7600.0;
    req.vram_req.kv_cache_mib = 1024.0;
    req.vram_req.overhead_mib = 256.0;

    auto res = client.chat_completion_stream(req);
    EXPECT_TRUE(res.status == cyber::fleet::LmStudioStatus::EDENY_VRAM_KV_CLIFF && !res.socket_opened,
                "VramKvCliffGuard blocked oversized allocation before socket");

    cyber::fleet::ChatCompletionRequest qreq;
    qreq.model = "gemma-4-e4b";
    qreq.user_prompt = "Quiet hours block";
    qreq.require_gpu = true;
    qreq.local_hour_24 = 23;
    qreq.gpu_temp_celsius = 55.0;
    auto qres = client.chat_completion_stream(qreq);
    EXPECT_TRUE(qres.status == cyber::fleet::LmStudioStatus::EDENY_QUIET_OR_HOT &&
                qres.quiet_or_hot_blocked && !qres.socket_opened,
                "Quiet-hours guard blocked GPU route at 23:00");
    EXPECT_TRUE(srv.accepted_connections() == before, "Server saw 0 connections");
    return true;
}

bool test_7_chunked_sse_split_json_frames(MockLmStudioServer& srv) {
    srv.set_force_429(false);
    srv.set_stream_mode(MockStreamMode::CHUNKED_SPLIT);
    cyber::fleet::LmStudioConfig cfg;
    cfg.base_url = srv.base_url();
    cyber::fleet::LmStudioClient client(cfg);

    cyber::fleet::ChatCompletionRequest req;
    req.model = "gemma-4-e4b";
    req.user_prompt = "Test chunked SSE decoding";
    req.local_hour_24 = 14;
    req.gpu_temp_celsius = 58.0;

    auto res = client.chat_completion_stream(req);
    EXPECT_TRUE(res.status == cyber::fleet::LmStudioStatus::OK, "Chunked SSE stream succeeded");
    EXPECT_TRUE(res.chunked_transfer_decoded, "StreamingChunkedDecoder activated on Transfer-Encoding: chunked");
    EXPECT_TRUE(res.ast_hole_valid, "Split-frame chunked AST hole validated cleanly");
    EXPECT_TRUE(res.code_text.find("int x = 42;") != std::string::npos &&
                res.code_text.find("return x;") != std::string::npos,
                "Zero tokens dropped across 11-byte split HTTP chunks");
    return true;
}

bool test_8_reasoning_content_logprobs_eden_and_multiturn(MockLmStudioServer& srv) {
    srv.set_force_429(false);
    srv.set_stream_mode(MockStreamMode::REASONING_AND_LOGPROBS);
    cyber::fleet::LmStudioConfig cfg;
    cfg.base_url = srv.base_url();
    cyber::fleet::LmStudioClient client(cfg);

    cyber::fleet::ChatCompletionRequest req;
    req.model = "qwen3.5-4b";
    req.system_prompt = "System instructions";
    req.messages = {
        {"user", "First turn prompt"},
        {"assistant", "First turn reply"},
        {"user", "Second turn repair prompt"}
    };
    req.request_logprobs = true;
    req.top_logprobs = 4;
    req.eden_b_max = 4;
    req.local_hour_24 = 14;
    req.gpu_temp_celsius = 58.0;

    auto res = client.chat_completion_stream(req);
    EXPECT_TRUE(res.status == cyber::fleet::LmStudioStatus::OK, "Qwen3.5 reasoning_content + logprobs succeeded");
    EXPECT_TRUE(res.reasoning_content_seen && res.reasoning_tokens == 2,
                "Extracted reasoning_content tokens into Stage 3A");
    EXPECT_TRUE(res.stage_3a_unconstrained_proven && res.stage_3b_cfg_locked && res.ast_hole_valid,
                "Auto-transitioned reasoning_content -> Stage 3B CFG lock cleanly");
    EXPECT_TRUE(res.logprobs_seen && res.logprob_fork_triggered,
                "Extracted top_logprobs and triggered LogprobPhaseTrap");
    EXPECT_TRUE(res.max_entropy_bits > 1.9 && res.eden_branch_width == 3 && cyber::fleet::eden_branch_width(1.0, 4) == 4,
                "EDEN adaptive branching computed B_t = max(1, floor(B_max * H_t))");

    std::string sent_json = srv.last_request_body();
    EXPECT_TRUE(sent_json.find("First turn prompt") != std::string::npos &&
                sent_json.find("First turn reply") != std::string::npos &&
                sent_json.find("Second turn repair prompt") != std::string::npos,
                "Multi-turn messages[] serialized in request JSON");
    return true;
}

bool test_9_entropy_loop_guard_early_abort(MockLmStudioServer& srv) {
    srv.set_force_429(false);
    srv.set_stream_mode(MockStreamMode::REPETITION_LOOP);
    cyber::fleet::LmStudioConfig cfg;
    cfg.base_url = srv.base_url();
    cyber::fleet::LmStudioClient client(cfg);

    cyber::fleet::ChatCompletionRequest req;
    req.model = "gemma-4-e4b";
    req.user_prompt = "Trigger repetition loop";
    req.local_hour_24 = 14;
    req.gpu_temp_celsius = 58.0;

    auto res = client.chat_completion_stream(req);
    EXPECT_TRUE(res.status == cyber::fleet::LmStudioStatus::EDECODER_ABORT,
                "EntropyLoopGuard aborted stream with EDECODER_ABORT");
    EXPECT_TRUE(res.repetition_loop_aborted && !res.repetition_pattern.empty(),
                "repetition_loop_aborted flag and repeated_pattern populated");
    return true;
}

bool test_10_cw_token_cap_ban_validator(MockLmStudioServer& srv) {
    const int before = srv.accepted_connections();

    auto r1 = cyber::fleet::validate_completion_payload("{\"model\":\"gemma-4-e4b\",\"max_tokens\":512}");
    EXPECT_TRUE(!r1.valid && r1.verdict == "RED:CW_TOKEN_CAP_BAN" && r1.forbidden_key == "max_tokens",
                "Rejected max_tokens with RED:CW_TOKEN_CAP_BAN");

    auto r2 = cyber::fleet::validate_completion_payload("{\"model\":\"gemma-4-e4b\",\"max_completion_tokens\":256}");
    EXPECT_TRUE(!r2.valid && r2.verdict == "RED:CW_TOKEN_CAP_BAN" && r2.forbidden_key == "max_completion_tokens",
                "Rejected max_completion_tokens with RED:CW_TOKEN_CAP_BAN");

    auto r3 = cyber::fleet::validate_completion_payload("{\"model\":\"gemma-4-e4b\",\"max_output_tokens\":128}");
    EXPECT_TRUE(!r3.valid && r3.verdict == "RED:CW_TOKEN_CAP_BAN" && r3.forbidden_key == "max_output_tokens",
                "Rejected max_output_tokens with RED:CW_TOKEN_CAP_BAN");

    // Prose mentioning max_tokens inside a string value must NOT false-positive
    auto r_ok = cyber::fleet::validate_completion_payload(
        "{\"model\":\"gemma-4-e4b\",\"messages\":[{\"role\":\"user\",\"content\":\"never set max_tokens\"}]}");
    EXPECT_TRUE(r_ok.valid, "Allowed clean payload without token cap keys");

    // Verify chat_completion_stream fails closed BEFORE opening a socket
    cyber::fleet::LmStudioConfig cfg;
    cfg.base_url = srv.base_url();
    cyber::fleet::LmStudioClient client(cfg);
    cyber::fleet::ChatCompletionRequest req;
    req.model = "gemma-4-e4b";
    req.user_prompt = "test";
    req.extra_json_fields = "\"max_tokens\":256";
    req.local_hour_24 = 14;
    req.gpu_temp_celsius = 58.0;

    auto sres = client.chat_completion_stream(req);
    EXPECT_TRUE(sres.status == cyber::fleet::LmStudioStatus::EDENY_TOKEN_CAP_BAN &&
                sres.error_code == "RED:CW_TOKEN_CAP_BAN" && !sres.socket_opened,
                "chat_completion_stream enforced CW_TOKEN_CAP_BAN before socket open");
    EXPECT_TRUE(srv.accepted_connections() == before, "Server saw 0 connections on CW_TOKEN_CAP_BAN");
    return true;
}

bool test_11_ensure_resident_and_hardware_readers(MockLmStudioServer& srv) {
    namespace fs = std::filesystem;
    srv.set_loaded_model("qwen3.5-4b");

    cyber::fleet::LmStudioConfig cfg;
    cfg.base_url = srv.base_url();
    cfg.vram_lock_path = "build/tmp_lms_check/locks/gpu_vram.lock";
    cyber::fleet::LmStudioClient client(cfg);
    const std::string profile_path = "build/tmp_lms_check/load_profiles.tsv";

    // 1. Atomic swap qwen3.5-4b -> ornith-1.5-9b
    auto r1 = client.ensure_resident("ornith-1.5-9b", cfg.vram_lock_path, false, 14, profile_path);
    EXPECT_TRUE(r1.status == cyber::fleet::LmStudioStatus::OK, "ensure_resident atomic swap succeeded");
    EXPECT_TRUE(r1.unloaded_previous && r1.vram_freed_verified && r1.post_load_verified,
                "Verified unload -> verify_vram_freed -> load -> verify_post_load");
    EXPECT_TRUE(r1.resident_model == "ornith-1.5-9b", "Resident model is ornith-1.5-9b");
    EXPECT_TRUE(fs::exists(cfg.vram_lock_path), "POSIX fcntl lock file created");

    // 2. Immediate re-call for same model -> already_resident
    auto r2 = client.ensure_resident("ornith-1.5-9b", cfg.vram_lock_path, false, 14, profile_path);
    EXPECT_TRUE(r2.status == cyber::fleet::LmStudioStatus::OK && r2.already_resident,
                "Second ensure_resident for same model detected already_resident");

    // 3. Immediate swap to different model -> blocked by MIN_RESIDENCY_DWELL_NS (120s)
    auto r3 = client.ensure_resident("mellum2.1-12b-a2.5b-instruct", cfg.vram_lock_path, false, 14,
                                     profile_path);
    EXPECT_TRUE(r3.status == cyber::fleet::LmStudioStatus::EDENY_RESIDENCY_DWELL && r3.dwell_guard_blocked,
                "MIN_RESIDENCY_DWELL_NS (120s) blocked premature VRAM thrashing swap");

    // 4. Synthetic sysfs/hwmon/proc verification
    fs::path fake_sys = fs::path("build") / "tmp_lms_check" / "fake_sys";
    std::error_code ec;
    fs::remove_all(fake_sys, ec);
    fs::create_directories(fake_sys / "card0/device/hwmon/hwmon0");
    {
        std::ofstream f(fake_sys / "card0/device/mem_info_vram_used");
        f << (2048ULL * 1024ULL * 1024ULL); // 2048 MiB
    }
    {
        std::ofstream f(fake_sys / "card0/device/hwmon/hwmon0/temp1_input");
        f << 63500; // 63.5 C
    }
    auto vram = cyber::fleet::read_sysfs_vram_mib(fake_sys.string());
    auto temp = cyber::fleet::read_hwmon_gpu_temp_c(fake_sys.string());
    int hr = cyber::fleet::current_local_hour_24();
    EXPECT_TRUE(vram.has_value() && *vram > 2047.0 && *vram < 2049.0, "read_sysfs_vram_mib parsed 2048 MiB");
    EXPECT_TRUE(temp.has_value() && *temp > 63.4 && *temp < 63.6, "read_hwmon_gpu_temp_c parsed 63.5 C");
    /* Labelled AMDGPU sensors: the control ceiling is an edge ceiling, not
     * the junction sensor (which runs ~20 C hotter under load). */
    fs::path fake_edge = fs::path("build") / "tmp_lms_check" / "fake_sys_edge";
    fs::create_directories(fake_edge / "card1/device/hwmon/hwmon5");
    {
        std::ofstream(fake_edge / "card1/device/hwmon/hwmon5/temp1_label") << "edge\n";
        std::ofstream(fake_edge / "card1/device/hwmon/hwmon5/temp1_input") << 70000;
        std::ofstream(fake_edge / "card1/device/hwmon/hwmon5/temp2_label") << "junction\n";
        std::ofstream(fake_edge / "card1/device/hwmon/hwmon5/temp2_input") << 93000;
        std::ofstream(fake_edge / "card1/device/hwmon/hwmon5/temp3_label") << "mem\n";
        std::ofstream(fake_edge / "card1/device/hwmon/hwmon5/temp3_input") << 64000;
    }
    const auto edge_temp = cyber::fleet::read_hwmon_gpu_temp_c(fake_edge.string());
    EXPECT_TRUE(edge_temp.has_value() && *edge_temp > 69.9 && *edge_temp < 70.1,
                "read_hwmon_gpu_temp_c prefers labelled edge sensor (70 C) over junction (93 C)");
    fs::remove_all(fake_edge, ec);
    EXPECT_TRUE(hr >= 0 && hr <= 23, "current_local_hour_24 returned valid hour [0..23]");

    // Synthetic /proc/<pid>/cmdline check
    fs::path fake_proc = fs::path("build") / "tmp_lms_check" / "fake_proc";
    fs::create_directories(fake_proc / "4242");
    {
        std::ofstream f(fake_proc / "4242/cmdline", std::ios::binary);
        std::string cmd = std::string("llama-server") + '\0' + "-ctk" + '\0' + "q8_0" + '\0' + "-ctv" + '\0' + "q8_0" + '\0';
        f.write(cmd.data(), static_cast<std::streamsize>(cmd.size()));
    }
    auto audit = cyber::fleet::verify_llama_cmdline_kv_quant(4242, "q8_0", fake_proc.string());
    EXPECT_TRUE(audit.verified && audit.kv_k == "q8_0" && audit.kv_v == "q8_0",
                "verify_llama_cmdline_kv_quant verified -ctk q8_0");

    fs::remove_all(fake_sys, ec);
    fs::remove_all(fake_proc, ec);
    return true;
}

bool test_12_context_budget_layered_compaction() {
    using cyber::fleet::ContextAccounting;
    using cyber::fleet::ContextBudget;
    using cyber::fleet::ContextMessage;
    using cyber::fleet::ContextRole;

    std::vector<ContextMessage> msgs;
    ContextMessage sys;
    sys.id = "sys";
    sys.role = ContextRole::SYSTEM;
    sys.pinned = true;
    sys.pinned_reason = "system prompt";
    sys.content = "SYSTEM PROMPT: obey operator constraints and never export quarantined material.";
    msgs.push_back(sys);

    for (int i = 1; i <= 60; ++i) {
        ContextMessage m;
        m.id = "m" + std::to_string(1000 + i);
        m.role = (i % 2 == 0) ? ContextRole::ASSISTANT : ContextRole::USER;
        m.content = "message " + std::to_string(i) + " payload " + std::string(180, 'x');
        msgs.push_back(m);
    }
    ContextMessage approval;
    approval.id = "approval-7";
    approval.role = ContextRole::TOOL;
    approval.pinned = true;
    approval.pinned_reason = "open approval";
    approval.content = "APPROVAL #7 pending operator decision";
    msgs.push_back(approval);

    const size_t before_count = msgs.size();
    ContextBudget budget(1024);
    auto a = budget.assemble(msgs);

    EXPECT_TRUE(a.ok(), "context assembly succeeded under a 1024-token budget");
    EXPECT_TRUE(a.accounting.tokens_after_estimate <= 1024, "hard budget never exceeded");
    EXPECT_TRUE(a.messages.size() < before_count, "message vector actually shrank");
    EXPECT_TRUE(a.accounting.tokens_after_estimate < a.accounting.tokens_in_estimate,
                "token estimate actually shrank");
    EXPECT_TRUE(a.accounting.summarized > 0 && a.accounting.compacted,
                "compaction reported only with a measured shrink");

    bool sys_preserved = false;
    bool approval_preserved = false;
    for (const auto& m : a.messages) {
        if (m.id == "sys" && m.pinned && m.content == sys.content) sys_preserved = true;
        if (m.id == "approval-7" && m.pinned && m.content == approval.content) approval_preserved = true;
    }
    EXPECT_TRUE(sys_preserved && approval_preserved, "pinned messages preserved exactly");

    const ContextMessage* digest = nullptr;
    for (const auto& m : a.messages) {
        if (m.role == ContextRole::DIGEST) digest = &m;
    }
    EXPECT_TRUE(digest != nullptr, "one digest message emitted");
    EXPECT_TRUE(digest->depth >= 1 && digest->depth <= ContextBudget::kMaxCompactionDepth,
                "digest depth bounded by kMaxCompactionDepth");
    EXPECT_TRUE(digest->replaced_count > 0, "digest carries a replaced count");
    EXPECT_TRUE(digest->content.find("ids=" + digest->replaced_first_id) != std::string::npos &&
                    digest->content.find(digest->replaced_last_id) != std::string::npos,
                "digest carries the provenance id range");
    EXPECT_TRUE(digest->content.find("n=" + std::to_string(digest->replaced_count)) != std::string::npos &&
                    digest->content.find("tok=" + std::to_string(digest->replaced_tokens)) != std::string::npos,
                "digest carries count and original token total");

    // Determinism: identical input -> identical assembly.
    auto b = budget.assemble(msgs);
    bool deterministic = b.messages.size() == a.messages.size() &&
                         b.accounting.tokens_after_estimate == a.accounting.tokens_after_estimate &&
                         b.accounting.summarized == a.accounting.summarized &&
                         b.accounting.max_depth == a.accounting.max_depth;
    for (size_t i = 0; deterministic && i < a.messages.size(); ++i) {
        deterministic = b.messages[i].id == a.messages[i].id &&
                        b.messages[i].content == a.messages[i].content &&
                        b.messages[i].depth == a.messages[i].depth;
    }
    EXPECT_TRUE(deterministic, "assembly is deterministic");

    // No-op: under budget nothing is summarized and success is not claimed.
    ContextBudget ample(1u << 20);
    auto noop = ample.assemble(msgs);
    EXPECT_TRUE(noop.ok() && noop.accounting.summarized == 0 && !noop.accounting.compacted &&
                    noop.messages.size() == before_count,
                "no-op compaction cannot claim success");

    // Pinned alone exceeds the budget: typed refusal, no request assembled.
    ContextBudget tiny(10);
    auto refused = tiny.assemble(msgs);
    EXPECT_TRUE(!refused.ok() &&
                    refused.accounting.nodata_reason == "NODATA:budget-too-small-for-pinned" &&
                    refused.messages.empty() && !refused.accounting.compacted,
                "pinned overflow is NODATA:budget-too-small-for-pinned");
    return true;
}

bool test_13_context_200_turn_plateau() {
    using cyber::fleet::ContextBudget;
    using cyber::fleet::ContextMessage;
    using cyber::fleet::ContextRole;

    constexpr uint64_t kBudget = 2048;
    ContextBudget ctx(kBudget);

    std::vector<ContextMessage> naive;   // unbounded growth, no management
    std::vector<ContextMessage> managed; // assembled under the hard budget each turn

    struct Row {
        int      turn;
        size_t   before_messages;
        uint64_t before_tokens;
        size_t   after_messages;
        uint64_t after_tokens;
    };
    std::vector<Row> rows;

    auto token_sum = [](const std::vector<ContextMessage>& v) {
        uint64_t sum = 0;
        for (const auto& m : v) sum += cyber::context::estimate_tokens(m.content);
        return sum;
    };

    for (int t = 1; t <= 200; ++t) {
        ContextMessage m;
        m.id = "t" + std::to_string(t);
        m.role = (t % 2 == 0) ? ContextRole::ASSISTANT : ContextRole::USER;
        m.content = "turn " + std::to_string(t) + " " +
                    std::string(24 + static_cast<size_t>(t) * 8, static_cast<char>('a' + (t % 26)));
        naive.push_back(m);
        managed.push_back(m);

        auto a = ctx.assemble(managed);
        if (!a.ok()) return false;
        if (a.accounting.tokens_after_estimate > kBudget) return false;
        managed = a.messages;

        if (t == 10 || t == 50 || t == 100 || t == 200) {
            rows.push_back({t, naive.size(), token_sum(naive), managed.size(),
                            a.accounting.tokens_after_estimate});
        }
    }

    std::cout << "  200-turn context table (budget=" << kBudget << " tokens)\n";
    std::cout << "  " << std::left << std::setw(6) << "turn" << std::right << std::setw(10)
              << "before_m" << std::setw(12) << "before_tok" << std::setw(10) << "after_m"
              << std::setw(12) << "after_tok" << "\n";
    for (const auto& r : rows) {
        std::cout << "  " << std::left << std::setw(6) << r.turn << std::right << std::setw(10)
                  << r.before_messages << std::setw(12) << r.before_tokens << std::setw(10)
                  << r.after_messages << std::setw(12) << r.after_tokens << "\n";
    }

    EXPECT_TRUE(rows.size() == 4 && rows[3].before_messages == 200, "200 turns measured");
    EXPECT_TRUE(rows[0].before_tokens < rows[1].before_tokens &&
                    rows[1].before_tokens < rows[2].before_tokens &&
                    rows[2].before_tokens < rows[3].before_tokens,
                "unmanaged context grows monotonically");
    EXPECT_TRUE(rows[3].after_tokens <= kBudget, "managed context stays under the budget at 200 turns");
    EXPECT_TRUE(rows[3].after_tokens >= kBudget / 2, "managed context plateaus near the budget");
    EXPECT_TRUE(rows[3].after_messages < rows[3].before_messages, "managed vector is bounded");
    return true;
}

bool test_14_context_budgeted_wire_long_session(MockLmStudioServer& srv) {
    srv.set_force_429(false);
    srv.set_stream_mode(MockStreamMode::NORMAL);
    cyber::fleet::LmStudioConfig cfg;
    cfg.base_url = srv.base_url();
    cyber::fleet::LmStudioClient client(cfg);

    // The session owns the effective window; ContextBudget is 75% of it.
    cyber::fleet::NativeSession session(1024);

    cyber::fleet::ChatCompletionRequest req;
    req.model = "gemma-4-e4b";
    req.system_prompt = "SYSTEM: obey pinned invariants.";
    for (int i = 0; i < 80; ++i) {
        cyber::fleet::ChatMessage m;
        m.role = (i % 2 == 0) ? "user" : "assistant";
        m.content = "history " + std::to_string(i) + " " + std::string(120, 'h');
        req.messages.push_back(std::move(m));
    }
    req.messages.push_back({"user", "current task: clamp value"});
    /* Context assembly is not the sleep guard: pin a daytime hour so the
     * suite does not silently change behaviour after 21:00 local. */
    req.local_hour_24 = 14;
    req.gpu_temp_celsius = 58.0;

    auto res = client.chat_completion_stream(req, &session);
    EXPECT_TRUE(res.status == cyber::fleet::LmStudioStatus::OK, "long session chat succeeded");
    const std::string wire = srv.last_request_body();
    EXPECT_TRUE(wire.find("[CTX-DIGEST") != std::string::npos,
                "digest anchor present in wire JSON");
    const uint64_t wire_tokens = cyber::context::estimate_tokens(wire);
    EXPECT_TRUE(wire_tokens <= session.context_budget(),
                "serialized wire payload within the hard budget");
    EXPECT_TRUE(res.diagnostic.find("CTX-ACCT") != std::string::npos &&
                    res.diagnostic.find("summarized=") != std::string::npos &&
                    res.diagnostic.find("max_depth=") != std::string::npos,
                "context accounting observable in call result");
    EXPECT_TRUE(res.diagnostic.find("compacted=1") != std::string::npos,
                "long session actually compacted");
    std::cout << "  wire_tokens=" << wire_tokens
              << " budget=" << session.context_budget() << "\n  " << res.diagnostic << "\n";
    return true;
}

bool test_15_pinned_messages_verbatim_in_wire(MockLmStudioServer& srv) {
    srv.set_force_429(false);
    srv.set_stream_mode(MockStreamMode::NORMAL);
    cyber::fleet::LmStudioConfig cfg;
    cfg.base_url = srv.base_url();
    cyber::fleet::LmStudioClient client(cfg);

    cyber::fleet::ChatCompletionRequest req;
    req.model = "gemma-4-e4b";
    req.system_prompt = "PINNED-SYSTEM-MARKER obey operator constraints";
    req.user_prompt = "PINNED-TASK-MARKER clamp value";
    req.owned_symbols = {"generate_ulid"};
    req.caller_chains = {"caller_a"};
    req.active_traces = {"trace-9"};
    req.local_hour_24 = 14;
    req.gpu_temp_celsius = 58.0;

    auto res = client.chat_completion_stream(req);
    EXPECT_TRUE(res.status == cyber::fleet::LmStudioStatus::OK, "pinned request succeeded");
    const std::string wire = srv.last_request_body();
    EXPECT_TRUE(wire.find("PINNED-SYSTEM-MARKER") != std::string::npos,
                "system prompt appears verbatim in wire JSON");
    EXPECT_TRUE(wire.find("[PLAN]") != std::string::npos &&
                    wire.find("symbols=generate_ulid") != std::string::npos &&
                    wire.find("callers=caller_a") != std::string::npos &&
                    wire.find("traces=trace-9") != std::string::npos,
                "plan digest with KG anchors appears verbatim in wire JSON");
    EXPECT_TRUE(wire.find("[OPERATOR-CONSTRAINTS]") != std::string::npos,
                "operator constraints appear verbatim in wire JSON");
    EXPECT_TRUE(wire.find("PINNED-TASK-MARKER") != std::string::npos,
                "current task appears verbatim in wire JSON");
    return true;
}

bool test_16_pinned_overflow_sends_nothing(MockLmStudioServer& srv) {
    srv.set_force_429(false);
    srv.set_stream_mode(MockStreamMode::NORMAL);
    const int before = srv.accepted_connections();

    cyber::fleet::LmStudioConfig cfg;
    cfg.base_url = srv.base_url();
    cyber::fleet::LmStudioClient client(cfg);
    cyber::fleet::NativeSession session(16); // ContextBudget = 12 tokens

    cyber::fleet::ChatCompletionRequest req;
    req.model = "gemma-4-e4b";
    req.system_prompt = std::string(200, 's');
    req.user_prompt = "task";
    req.local_hour_24 = 14;
    req.gpu_temp_celsius = 58.0;

    auto res = client.chat_completion_stream(req, &session);
    EXPECT_TRUE(res.error_code == "NODATA:budget-too-small-for-pinned",
                "pinned overflow is a typed NODATA refusal");
    EXPECT_TRUE(!res.socket_opened, "no socket opened on pinned overflow");
    EXPECT_TRUE(srv.accepted_connections() == before, "server saw nothing on pinned overflow");
    return true;
}

bool test_17_noop_assembly_not_reported_as_compaction(MockLmStudioServer& srv) {
    srv.set_force_429(false);
    srv.set_stream_mode(MockStreamMode::NORMAL);
    cyber::fleet::LmStudioConfig cfg;
    cfg.base_url = srv.base_url();
    cyber::fleet::LmStudioClient client(cfg);

    cyber::fleet::ChatCompletionRequest req;
    req.model = "gemma-4-e4b";
    req.system_prompt = "short system";
    req.user_prompt = "short task";
    req.local_hour_24 = 14;
    req.gpu_temp_celsius = 58.0;

    auto res = client.chat_completion_stream(req);
    EXPECT_TRUE(res.status == cyber::fleet::LmStudioStatus::OK, "short request succeeded");
    EXPECT_TRUE(res.diagnostic.find("compacted=0") != std::string::npos &&
                    res.diagnostic.find("summarized=0") != std::string::npos,
                "no-op assembly is not reported as compaction");
    return true;
}

bool test_18_wire_determinism(MockLmStudioServer& srv) {
    srv.set_force_429(false);
    srv.set_stream_mode(MockStreamMode::NORMAL);
    cyber::fleet::LmStudioConfig cfg;
    cfg.base_url = srv.base_url();
    cyber::fleet::LmStudioClient client(cfg);

    cyber::fleet::ChatCompletionRequest req;
    req.model = "gemma-4-e4b";
    req.system_prompt = "determinism system";
    req.user_prompt = "determinism task";
    req.messages = {
        {"user", "first turn"},
        {"assistant", "first reply"},
        {"user", "second turn"},
    };
    req.local_hour_24 = 14;
    req.gpu_temp_celsius = 58.0;

    auto r1 = client.chat_completion_stream(req);
    const std::string wire1 = srv.last_request_body();
    auto r2 = client.chat_completion_stream(req);
    const std::string wire2 = srv.last_request_body();

    EXPECT_TRUE(r1.status == cyber::fleet::LmStudioStatus::OK &&
                    r2.status == cyber::fleet::LmStudioStatus::OK,
                "both determinism calls succeeded");
    EXPECT_TRUE(!wire1.empty() && wire1 == wire2,
                "same input -> same wire bytes");
    return true;
}

bool test_19_provider_context_discovery(MockLmStudioServer& srv) {
    srv.set_loaded_model("qwen3.5-4b");
    srv.set_loaded_context_length(65536);

    cyber::fleet::LmStudioConfig cfg;
    cfg.base_url = srv.base_url();
    cyber::fleet::LmStudioClient client(cfg);

    std::string nodata;
    EXPECT_TRUE(client.context_budget_tokens(&nodata) == 4608,
                "before discovery: documented 8k default budget");
    EXPECT_TRUE(nodata == "NODATA:window-unknown", "before discovery: typed NODATA");

    const auto probe = client.probe_context_window(14);
    EXPECT_TRUE(probe.discovered && probe.window_tokens == 65536 && probe.model == "qwen3.5-4b",
                "probe_context_window discovered the loaded model's window");
    EXPECT_TRUE(probe.source == "server:/api/v0/models", "discovery source recorded");
    EXPECT_TRUE(client.context_window().known, "discovered window is known");
    EXPECT_TRUE(client.context_budget_tokens() == (65536 - 2048) * 3 / 4,
                "discovered window uses the shared budget formula");

    cyber::fleet::ChatCompletionRequest req;
    req.model = "qwen3.5-4b";
    req.user_prompt = "use the discovered window";
    req.local_hour_24 = 14;
    req.gpu_temp_celsius = 58.0;
    const auto res = client.chat_completion_stream(req);
    EXPECT_TRUE(res.status == cyber::fleet::LmStudioStatus::OK, "chat with discovered window succeeded");
    EXPECT_TRUE(res.diagnostic.find("source=server:/api/v0/models") != std::string::npos,
                "chat diagnostic names the discovered source");
    EXPECT_TRUE(res.diagnostic.find("budget=" + std::to_string((65536 - 2048) * 3 / 4)) !=
                    std::string::npos,
                "chat assembly used the discovered provider budget");

    cyber::fleet::LmStudioConfig override_cfg;
    override_cfg.base_url = srv.base_url();
    override_cfg.context_window_tokens = 131072;
    cyber::fleet::LmStudioClient override_client(override_cfg);
    EXPECT_TRUE(override_client.context_window().spec.source == "config",
                "explicit window is labelled config");
    EXPECT_TRUE(override_client.context_budget_tokens() == (131072 - 2048) * 3 / 4,
                "explicit window overrides discovery");

    srv.set_loaded_context_length(0);
    return true;
}

bool test_20_no_global_context_constant() {
    cyber::fleet::LmStudioClient lm;
    cyber::fleet::SubqClient subq;
    EXPECT_TRUE(lm.context_budget_tokens() == 4608, "LM Studio asks its own row");
    EXPECT_TRUE(subq.context_budget_tokens() == 2975424, "SubQ asks its own row");
    EXPECT_TRUE(lm.context_budget_tokens() != subq.context_budget_tokens(),
                "providers never share one global context constant");
    return true;
}

bool test_21_discovery_and_ranking(MockLmStudioServer& srv) {
    const std::string key = "sk-fake-test-key-0123456789";
    srv.set_force_auth_status(0);
    srv.set_v0_models_body(
        "{\"data\":["
        "{\"id\":\"chat-small\",\"type\":\"llm\",\"state\":\"not-loaded\","
        "\"max_context_length\":8192,\"quantization\":\"Q4_K_M\",\"params\":\"2B\"},"
        "{\"id\":\"chat-big\",\"type\":\"llm\",\"state\":\"loaded\","
        "\"max_context_length\":32768,\"quantization\":\"Q8_0\",\"params\":\"9B\"},"
        "{\"id\":\"embed-1\",\"type\":\"embeddings\",\"state\":\"not-loaded\","
        "\"max_context_length\":512,\"quantization\":\"F16\",\"params\":\"0.1B\"}"
        "]}");

    cyber::fleet::LmStudioConfig cfg;
    cfg.base_url = srv.base_url();
    cyber::fleet::LmStudioClient client(cfg);
    cyber::ctxm::LimitRegistry limits;

    const auto r = client.discover_models(&limits, 14);
    EXPECT_TRUE(r.status == cyber::fleet::LmStudioStatus::OK && r.http_status == 200,
                "discover_models() returned OK over the native /api/v0/models surface");
    EXPECT_TRUE(r.socket_opened, "discover_models() opened a real loopback socket");
    EXPECT_TRUE(r.models.size() == 3, "all three models parsed (two chat, one embedding)");

    const std::string auth = srv.last_auth_header();
    EXPECT_TRUE(auth == "Authorization: Bearer " + key,
                "Authorization: Bearer <LMSTUDIO_API_KEY> sent on discovery");
    EXPECT_TRUE(r.diagnostic.find(key) == std::string::npos &&
                    r.error_code.find(key) == std::string::npos,
                "the key never appears in the result diagnostic/error_code");

    const auto small = limits.limit("lmstudio", "chat-small");
    const auto big = limits.limit("lmstudio", "chat-big");
    EXPECT_TRUE(small.window_tokens == 8192 && big.window_tokens == 32768,
                "each chat model's context window is registered in the LimitRegistry");
    EXPECT_TRUE(small.window_tokens != big.window_tokens,
                "the two chat models get different limits");
    EXPECT_TRUE(limits.limit("lmstudio", "embed-1").window_tokens == 512,
                "the embedding model's window is registered too");
    EXPECT_TRUE(r.registered_limits.size() == 3, "all three windows reported as registered");

    EXPECT_TRUE(r.chat_routable == 2, "embedding model is excluded from chat routing");
    int embed_rank = -1;
    std::string embed_role;
    for (const auto& m : r.ranking) {
        if (m.id == "embed-1") {
            embed_rank = m.rank;
            embed_role = m.role;
        }
    }
    EXPECT_TRUE(embed_rank == 0 && embed_role == "embedding",
                "embedding is ranked 0 / role embedding and never routed to chat");
    EXPECT_TRUE(r.ranking[0].id == "chat-big",
                "loaded, larger-context chat model ranks first");

    const auto r2 = client.discover_models(&limits, 14);
    bool same_ranking = r.ranking.size() == r2.ranking.size();
    for (size_t i = 0; same_ranking && i < r.ranking.size(); ++i) {
        same_ranking = r.ranking[i].id == r2.ranking[i].id &&
                       r.ranking[i].rank == r2.ranking[i].rank &&
                       r.ranking[i].score == r2.ranking[i].score;
    }
    EXPECT_TRUE(same_ranking, "ranking is deterministic across calls");

    EXPECT_TRUE(client.discovered_models().size() == 3 &&
                    client.model_ranking().size() == 3,
                "newly discovered models are live on the same client instance (no restart)");

    std::cout << "  " << std::left << std::setw(14) << "id" << std::setw(11) << "role"
              << std::right << std::setw(8) << "window" << std::setw(9) << "ctx_pts"
              << std::setw(9) << "size_pts" << std::setw(9) << "load_pts"
              << std::setw(10) << "score" << std::setw(6) << "rank" << "\n";
    for (const auto& m : r.ranking) {
        std::cout << "  " << std::left << std::setw(14) << m.id << std::setw(11)
                  << m.role << std::right << std::setw(8) << m.window_tokens
                  << std::setw(9) << std::fixed << std::setprecision(2)
                  << m.context_points << std::setw(9) << m.size_points
                  << std::setw(9) << m.loaded_points << std::setw(10) << m.score
                  << std::setw(6) << m.rank << "\n";
    }
    srv.set_v0_models_body("");
    return true;
}

bool test_22_auth_nodata(MockLmStudioServer& srv) {
    const std::string key = "sk-fake-test-key-0123456789";
    ::unsetenv("LMSTUDIO_API_KEY");

    cyber::fleet::LmStudioConfig cfg;
    cfg.base_url = srv.base_url();
    cyber::fleet::LmStudioClient client(cfg);

    const auto p = client.probe_models(14);
    EXPECT_TRUE(p.status == cyber::fleet::LmStudioStatus::ENODATA_NO_API_KEY &&
                    p.error_code == "NODATA:lmstudio-no-api-key",
                "absent key is a typed NODATA:lmstudio-no-api-key");
    EXPECT_TRUE(!p.socket_opened, "no socket opens without a key");

    cyber::fleet::ChatCompletionRequest req;
    req.model = "gemma-4-e4b";
    req.user_prompt = "no key";
    req.local_hour_24 = 14;
    const auto c = client.chat_completion_stream(req);
    EXPECT_TRUE(c.status == cyber::fleet::LmStudioStatus::ENODATA_NO_API_KEY &&
                    c.error_code == "NODATA:lmstudio-no-api-key",
                "chat also refuses with NODATA:lmstudio-no-api-key");

    ::setenv("LMSTUDIO_API_KEY", key.c_str(), 1);
    srv.set_force_auth_status(401);
    const auto rejected = client.probe_models(14);
    srv.set_force_auth_status(0);
    EXPECT_TRUE(rejected.status == cyber::fleet::LmStudioStatus::EAUTH_REJECTED &&
                    rejected.error_code == "NODATA:lmstudio-auth-rejected",
                "HTTP 401 maps to NODATA:lmstudio-auth-rejected");
    return true;
}

bool test_23_quiet_window_constants_and_sentinels() {
    using cyber::fleet::quiet_hours_at;
    EXPECT_TRUE(!quiet_hours_at(20), "20:00 is awake");
    EXPECT_TRUE(quiet_hours_at(21), "21:00 enters the quiet zone");
    EXPECT_TRUE(quiet_hours_at(0), "00:00 is quiet");
    EXPECT_TRUE(quiet_hours_at(8), "08:59 is quiet");
    EXPECT_TRUE(!quiet_hours_at(9), "09:00 ends the quiet zone");
    EXPECT_TRUE(!quiet_hours_at(14), "14:00 is awake");
    EXPECT_TRUE(!quiet_hours_at(-1), "an unreadable hour is never claimed quiet");

    cyber::fleet::LmStudioConfig cfg;
    EXPECT_TRUE(cfg.quiet_hours_start == 21 && cfg.quiet_hours_end == 9,
                "LmStudioConfig quiet window defaults to 21:00-09:00");

    cyber::fleet::ChatCompletionRequest req;
    EXPECT_TRUE(req.local_hour_24 == cyber::fleet::kNodataLocalHour &&
                    req.gpu_temp_celsius == cyber::fleet::kNodataGpuTempC,
                "request defaults are NODATA sentinels, not a fake 14:00 / 62 C");
    return true;
}

bool test_24_quiet_hours_blocks_without_wire(MockLmStudioServer& srv) {
    namespace fs = std::filesystem;
    const std::string dir = "build/tmp_lms_quiet";
    std::error_code ec;
    fs::remove_all(dir, ec);

    srv.set_loaded_model("qwen3.5-4b");
    srv.clear_requests();
    srv.reset_connections();
    cyber::fleet::LmStudioConfig cfg;
    cfg.base_url = srv.base_url();
    cfg.vram_lock_path = dir + "/gpu.lock";
    cyber::fleet::LmStudioClient client(cfg);

    int fired = 0;
    std::string reason;
    client.set_quiet_unload_callback([&](std::string_view r) {
        ++fired;
        reason = std::string(r);
    });

    const auto quiet = client.ensure_resident("gemma-4-e4b", cfg.vram_lock_path, true, 21,
                                              dir + "/profiles.tsv");
    EXPECT_TRUE(quiet.status == cyber::fleet::LmStudioStatus::EDENY_QUIET_OR_HOT &&
                    quiet.quiet_hours_blocked,
                "21:30 local is quiet and refuses the load");
    EXPECT_TRUE(quiet.error_code == "NODATA:lmstudio:sleep-zone:hour=21",
                "the refusal is the documented typed NODATA, not a bare window string");
    EXPECT_TRUE(quiet.unloaded_models.empty(),
                "the sleep zone refuses socket-free: nothing is unloaded over the wire");
    const auto resident = srv.loaded_models();
    EXPECT_TRUE(resident.size() == 1 && resident[0] == "qwen3.5-4b",
                "the resident model is untouched; the daemon owns the unload via the seam");
    EXPECT_TRUE(srv.accepted_connections() == 0,
                "the sleep zone opened ZERO loopback connections");
    EXPECT_TRUE(srv.count_requests("POST", "/api/v1/models/unload") == 0 &&
                    srv.count_requests("POST", "/api/v1/models/load") == 0,
                "neither a load nor an unload reached the mock");
    EXPECT_TRUE(fired == 1 && reason == "NODATA:lmstudio:sleep-zone:hour=21",
                "quiet-unload seam fired exactly once with the typed refusal");

    const auto day = client.ensure_resident("gemma-4-e4b", cfg.vram_lock_path, true, 20,
                                           dir + "/profiles.tsv");
    EXPECT_TRUE(day.status == cyber::fleet::LmStudioStatus::OK,
                "20:00 is outside quiet hours and loads");

    /* Boundary hours, injected through CYBER_LMSTUDIO_HOUR (the entry point
     * gets the NODATA sentinel): 20:59 awake, 21:00 quiet, 08:59 quiet,
     * 09:00 awake.  The quiet hours never touch the mock; the awake ones do. */
    struct Boundary { int hour; bool quiet; const char* label; };
    const Boundary boundaries[] = {
        {20, false, "20:59"}, {21, true, "21:00"}, {8, true, "08:59"}, {9, false, "09:00"}};
    for (const Boundary& b : boundaries) {
        srv.set_loaded_model("qwen3.5-4b");
        srv.clear_requests();
        srv.reset_connections();
        ::setenv(cyber::fleet::kLocalHourOverrideEnv, std::to_string(b.hour).c_str(), 1);

        cyber::fleet::LmStudioClient boundary_client(cfg);
        int seam = 0;
        std::string seam_reason;
        boundary_client.set_quiet_unload_callback([&](std::string_view r) {
            ++seam;
            seam_reason = std::string(r);
        });
        const auto r = boundary_client.ensure_resident(
            "gemma-4-e4b", cfg.vram_lock_path, true, cyber::fleet::kNodataLocalHour,
            dir + "/profiles.tsv");
        const std::string label = std::string(b.label) + " (env CYBER_LMSTUDIO_HOUR=" +
                                  std::to_string(b.hour) + ")";
        EXPECT_TRUE(r.local_hour_24 == b.hour, label + " resolves the injected hour");
        if (b.quiet) {
            const std::string expected =
                "NODATA:lmstudio:sleep-zone:hour=" + std::to_string(b.hour);
            EXPECT_TRUE(r.status == cyber::fleet::LmStudioStatus::EDENY_QUIET_OR_HOT &&
                            r.quiet_hours_blocked,
                        label + " is quiet and refuses");
            EXPECT_TRUE(r.error_code == expected, label + " carries the typed refusal");
            EXPECT_TRUE(seam == 1 && seam_reason == expected,
                        label + " fires the seam once with the typed refusal");
            EXPECT_TRUE(r.unloaded_models.empty(), label + " unloads nothing over the wire");
            EXPECT_TRUE(srv.accepted_connections() == 0, label + " opens zero sockets");
        } else {
            EXPECT_TRUE(r.status == cyber::fleet::LmStudioStatus::OK, label + " is awake and loads");
            EXPECT_TRUE(srv.accepted_connections() > 0, label + " reaches the mock");
        }
    }
    ::unsetenv(cyber::fleet::kLocalHourOverrideEnv);
    return true;
}

bool test_25_strictly_one_resident_model(MockLmStudioServer& srv) {
    namespace fs = std::filesystem;
    const std::string dir = "build/tmp_lms_single";
    std::error_code ec;
    fs::remove_all(dir, ec);

    srv.set_loaded_models({"gemma-4-e4b", "qwen3.5-4b"});
    cyber::fleet::LmStudioConfig cfg;
    cfg.base_url = srv.base_url();
    cfg.vram_lock_path = dir + "/gpu.lock";
    cyber::fleet::LmStudioClient client(cfg);

    const auto r = client.ensure_resident("gemma-4-e4b", cfg.vram_lock_path, true, 14,
                                         dir + "/profiles.tsv");
    EXPECT_TRUE(r.status == cyber::fleet::LmStudioStatus::OK,
                "target already resident among two still succeeds");
    EXPECT_TRUE(r.already_resident, "reported already resident");
    EXPECT_TRUE(r.unloaded_models.size() == 1 && r.unloaded_models[0] == "qwen3.5-4b",
                "the non-target model was unloaded");
    const auto resident = srv.loaded_models();
    EXPECT_TRUE(resident.size() == 1 && resident[0] == "gemma-4-e4b",
                "exactly one model remains resident");
    return true;
}

bool test_26_dwell_guard_shared_across_clients(MockLmStudioServer& srv) {
    namespace fs = std::filesystem;
    const std::string dir = "build/tmp_lms_dwell";
    std::error_code ec;
    fs::remove_all(dir, ec);

    srv.set_loaded_model("");
    cyber::fleet::LmStudioConfig cfg;
    cfg.base_url = srv.base_url();
    cfg.vram_lock_path = dir + "/gpu.lock";

    cyber::fleet::LmStudioClient first(cfg);
    const auto a = first.ensure_resident("gemma-4-e4b", cfg.vram_lock_path, true, 14,
                                        dir + "/profiles.tsv");
    EXPECT_TRUE(a.status == cyber::fleet::LmStudioStatus::OK, "first client loads the model");

    cyber::fleet::LmStudioClient second(cfg);
    const auto b = second.ensure_resident("qwen3.5-4b", cfg.vram_lock_path, false, 14,
                                         dir + "/profiles.tsv");
    EXPECT_TRUE(b.status == cyber::fleet::LmStudioStatus::EDENY_RESIDENCY_DWELL &&
                    b.dwell_guard_blocked,
                "a fresh client still sees the shared 120 s dwell window");
    return true;
}

bool test_27_load_profile_wired(MockLmStudioServer& srv) {
    namespace fs = std::filesystem;
    const std::string dir = "build/tmp_lms_profile";
    std::error_code ec;
    fs::remove_all(dir, ec);

    srv.set_loaded_model("");
    cyber::fleet::LmStudioConfig cfg;
    cfg.base_url = srv.base_url();
    cfg.vram_lock_path = dir + "/gpu.lock";
    cyber::fleet::LmStudioClient client(cfg);
    const std::string path = dir + "/load_profiles.tsv";

    const auto r = client.ensure_resident("gemma-4-e4b", cfg.vram_lock_path, true, 14, path);
    EXPECT_TRUE(r.status == cyber::fleet::LmStudioStatus::OK, "load with a hardware profile succeeds");
    EXPECT_TRUE(r.load_profile_persisted, "chosen profile persisted to the load-profile TSV");

    std::string err;
    const auto saved = cyber::fleet::load_load_profile(path, "gemma-4-e4b", &err);
    EXPECT_TRUE(saved.has_value(), "persisted profile loads back: " + err);
    if (saved) {
        const auto& p = *saved;
        EXPECT_TRUE(p.context_length > 0 && p.batch_size > 0 && p.threads > 0,
                    "profile carries derived context / batch / threads");
        EXPECT_TRUE(!p.kv_cache_type.empty(), "profile carries a KV type");
        const std::string body = srv.last_load_body();
        EXPECT_TRUE(body.find("\"context_length\":" + std::to_string(p.context_length)) !=
                        std::string::npos,
                    "load request carries the profile context_length");
        EXPECT_TRUE(body.find("\"eval_batch_size\":" + std::to_string(p.batch_size)) !=
                        std::string::npos,
                    "load request carries the profile eval_batch_size");
        if (p.flash_attention) {
            EXPECT_TRUE(body.find("\"flash_attention\":true") != std::string::npos,
                        "load request carries flash_attention when enabled");
        }
        if (p.offload_kv) {
            EXPECT_TRUE(body.find("\"offload_kv_cache_to_gpu\":true") != std::string::npos,
                        "load request carries offload_kv when enabled");
        }
        EXPECT_TRUE(r.applied_context_length == p.context_length,
                    "accepted load recorded the applied context_length");
    }

    cyber::fleet::VramKvCliffGuard guard(8192.0, 384.0);
    cyber::fleet::VramAllocationRequest vreq;
    vreq.weights_mib = 2350.0;
    vreq.kv_cache_mib = 512.0;
    vreq.overhead_mib = 256.0;
    vreq.gpu_layers_requested = 24;
    vreq.gpu_layers_total = 32;
    const auto dec = cyber::fleet::check_vram_load_plan(guard, vreq, true);
    EXPECT_TRUE(dec.allowed &&
                    dec.verdict == "NODATA:kv-cliff-not-guarded-partial-offload",
                "partial offload never claims the KV cliff is guarded");
    vreq.gpu_layers_requested = 32;
    const auto full = cyber::fleet::check_vram_load_plan(guard, vreq, false);
    EXPECT_TRUE(full.allowed && full.verdict == "GREEN:RESIDENT",
                "full residency keeps the GREEN verdict");
    return true;
}

bool test_28_live_hour_and_temp_resolution(MockLmStudioServer& srv) {
    srv.set_force_429(false);
    srv.set_stream_mode(MockStreamMode::NORMAL);
    cyber::fleet::LmStudioConfig cfg;
    cfg.base_url = srv.base_url();
    cyber::fleet::LmStudioClient client(cfg);

    cyber::fleet::ChatCompletionRequest req;
    req.model = "gemma-4-e4b";
    req.user_prompt = "resolve hour and temperature live";
    const auto res = client.chat_completion_stream(req);
    EXPECT_TRUE(res.resolved_local_hour_24 >= 0 && res.resolved_local_hour_24 <= 23,
                "the real local hour was populated, not a hardcoded 14");
    if (res.resolved_gpu_temp_celsius < 0) {
        EXPECT_TRUE(res.gpu_temp_nodata.find("NODATA:gpu-temp-unreadable") != std::string::npos,
                    "an unreadable temperature is a typed NODATA");
    } else {
        EXPECT_TRUE(res.gpu_temp_nodata.empty(), "a measured temperature carries no NODATA");
    }
    return true;
}

/* A deterministic wall clock for the provider-preference oracle: the given
 * local hour on 2026-12-14 in the operator's zone. */
std::chrono::system_clock::time_point local_time_point(int hour,
                                                      std::string_view tz = "America/Boise") {
    const std::chrono::time_zone* zone = std::chrono::locate_zone(std::string(tz));
    const auto local = std::chrono::local_days{std::chrono::year{2026} / std::chrono::December / 14} +
                       std::chrono::hours{hour};
    return std::chrono::zoned_time{zone, local}.get_sys_time();
}

/* Sleep zone at 22:00 and 23:00: no load and no chat reaches the mock, the
 * quiet-unload seam fires once per call, and the provider/ladder oracle picks
 * the cloud lane and drains the local GPU. */
bool test_29_sleep_zone_blocks_local_and_selects_cloud(MockLmStudioServer& srv) {
    namespace fs = std::filesystem;
    const std::string dir = (g_scratch.path() / "lge" / "quiet").string();
    std::error_code ec;
    fs::remove_all(dir, ec);

    int total_fired = 0;
    for (const int hour : {22, 23}) {
        srv.set_loaded_model("qwen3.5-4b");
        srv.clear_requests();
        srv.reset_connections();

        cyber::fleet::LmStudioConfig cfg;
        cfg.base_url = srv.base_url();
        cfg.vram_lock_path = dir + "/gpu_" + std::to_string(hour) + ".lock";
        cfg.dwell_state_path = dir + "/dwell.json";
        cyber::fleet::LmStudioClient client(cfg);

        int fired = 0;
        std::string reason;
        client.set_quiet_unload_callback([&](std::string_view r) {
            ++fired;
            reason = std::string(r);
        });

        const auto quiet = client.ensure_resident("gemma-4-e4b", cfg.vram_lock_path, false, hour,
                                                 dir + "/profiles.tsv");
        const std::string expected =
            "NODATA:lmstudio:sleep-zone:hour=" + std::to_string(hour);
        EXPECT_TRUE(quiet.status == cyber::fleet::LmStudioStatus::EDENY_QUIET_OR_HOT &&
                        quiet.quiet_hours_blocked,
                    "hour " + std::to_string(hour) + " is quiet and refuses the load");
        EXPECT_TRUE(quiet.error_code == expected,
                    "hour " + std::to_string(hour) + " carries the typed refusal");
        EXPECT_TRUE(fired == 1 && reason == expected,
                    "quiet-unload seam fired exactly once with the typed refusal");
        EXPECT_TRUE(quiet.unloaded_models.empty(),
                    "quiet entry unloads nothing over the wire at hour " + std::to_string(hour));
        const auto resident = srv.loaded_models();
        EXPECT_TRUE(resident.size() == 1 && resident[0] == "qwen3.5-4b",
                    "the resident model is untouched at hour " + std::to_string(hour));
        EXPECT_TRUE(srv.accepted_connections() == 0,
                    "zero sockets reached the mock at hour " + std::to_string(hour));
        EXPECT_TRUE(srv.count_requests("POST", "/api/v1/models/load") == 0 &&
                        srv.count_requests("POST", "/api/v1/models/unload") == 0,
                    "0 load and 0 unload requests reached the mock at hour " +
                        std::to_string(hour));

        cyber::fleet::ChatCompletionRequest req;
        req.model = "gemma-4-e4b";
        req.user_prompt = "must never run in the sleep zone";
        req.local_hour_24 = hour;
        req.gpu_temp_celsius = 55.0;
        const auto chat = client.chat_completion_stream(req);
        EXPECT_TRUE(chat.status == cyber::fleet::LmStudioStatus::EDENY_QUIET_OR_HOT &&
                        chat.quiet_or_hot_blocked,
                    "chat at hour " + std::to_string(hour) + " is refused by the sleep guard");
        EXPECT_TRUE(srv.count_requests("POST", "/v1/chat/completions") == 0,
                    "0 chat requests reached the mock at hour " + std::to_string(hour));
        EXPECT_TRUE(chat.resolved_local_hour_24 == hour,
                    "the resolved hour is the injected one, not a hardcoded 14");
        total_fired += fired;
    }
    EXPECT_TRUE(total_fired == 2, "quiet-unload callback fired once for each sleep-zone hour");

    /* Provider preference chain: at 22:00 the cloud lane is selected even when
     * a local model was requested, and the local refusal is typed. */
    const auto night = cyber::runtime::resolve_provider(
        local_time_point(22), /*has_subq_key=*/true, /*has_free_provider=*/true,
        /*lmstudio_reachable=*/true, /*local_model_requested=*/true, 21, 9, "America/Boise");
    EXPECT_TRUE(night.provider == cyber::runtime::ProviderKind::SubqSavant,
                "cloud (SubQ Savant) is what the provider chain selects at 22:00");
    EXPECT_TRUE(night.quiet_hours && !night.local_model_allowed,
                "local model is not allowed in the sleep zone");
    EXPECT_TRUE(night.local_refusal_reason == "NODATA:local-model-forbidden-quiet-hours",
                "local refusal is a typed NODATA reason");

    const auto day = cyber::runtime::resolve_provider(
        local_time_point(14), /*has_subq_key=*/false, /*has_free_provider=*/false,
        /*lmstudio_reachable=*/true, /*local_model_requested=*/true, 21, 9, "America/Boise");
    EXPECT_TRUE(day.provider == cyber::runtime::ProviderKind::LmStudioLocal &&
                    day.local_model_allowed && !day.quiet_hours,
                "daytime (14:00) selects the local LM Studio lane when no cloud key is present");

    /* U17 ladder: quiet hours + cloud reachable = Rung1 CloudSleepMode, which
     * permits LLM dispatch but drains the local GPU via lmstudio.unload_local. */
    const auto in = cyber::control::probe_degradation_inputs(/*cloud_ok=*/true, 22,
                                                            /*thermal_lockout=*/false);
    const auto plan = cyber::control::evaluate_degradation_rung(in);
    EXPECT_TRUE(plan.rung == cyber::control::DegradationRung::Rung1_CloudSleepMode,
                "22:00 lands on Rung1 CloudSleepMode");
    EXPECT_TRUE(plan.llm_dispatch_allowed && !plan.local_gpu_allowed,
                "Rung1 keeps cloud dispatch and forbids the local GPU");
    bool unload_task = false;
    for (const auto& t : plan.deterministic_tasks) {
        if (t == "lmstudio.unload_local") unload_task = true;
    }
    EXPECT_TRUE(unload_task, "Rung1 carries the lmstudio.unload_local task");
    return true;
}

/* Negative control for the sleep zone: with the quiet window disabled the
 * same hour MUST reach the mock.  If it does not, the guard test above would
 * be proving nothing and this control fails the suite. */
bool test_30_sleep_zone_negative_control(MockLmStudioServer& srv) {
    namespace fs = std::filesystem;
    const std::string dir = (g_scratch.path() / "lge" / "quiet_control").string();
    std::error_code ec;
    fs::remove_all(dir, ec);

    srv.set_loaded_model("");
    srv.clear_requests();

    cyber::fleet::LmStudioConfig cfg;
    cfg.base_url = srv.base_url();
    cfg.vram_lock_path = dir + "/gpu.lock";
    cfg.quiet_hours_start = 22; /* start == end: the clock guard is disabled */
    cfg.quiet_hours_end = 22;
    cyber::fleet::LmStudioClient client(cfg);

    const auto r = client.ensure_resident("gemma-4-e4b", cfg.vram_lock_path, true, 22,
                                         dir + "/profiles.tsv");
    EXPECT_TRUE(r.status == cyber::fleet::LmStudioStatus::OK,
                "hour 22 with the guard disabled loads");
    EXPECT_TRUE(srv.count_requests("POST", "/api/v1/models/load") == 1,
                "hour 22 with the guard disabled MUST hit the mock");

    cyber::fleet::ChatCompletionRequest req;
    req.model = "gemma-4-e4b";
    req.user_prompt = "control: guard disabled at 22";
    req.local_hour_24 = 22;
    req.gpu_temp_celsius = 55.0;
    const auto chat = client.chat_completion_stream(req);
    EXPECT_TRUE(chat.status == cyber::fleet::LmStudioStatus::OK,
                "hour 22 chat with the guard disabled succeeds");
    EXPECT_TRUE(srv.count_requests("POST", "/v1/chat/completions") == 1,
                "hour 22 chat with the guard disabled MUST hit the mock");
    return true;
}

/* Daytime 14:00: two models loaded, target among them -> exactly one (the
 * target) remains and the unload request for the other is on the wire. */
bool test_31_daytime_two_loaded_becomes_one(MockLmStudioServer& srv) {
    namespace fs = std::filesystem;
    const std::string dir = (g_scratch.path() / "lge" / "daytime").string();
    std::error_code ec;
    fs::remove_all(dir, ec);

    srv.set_loaded_models({"qwen3.5-4b", "gemma-4-e4b"});
    srv.clear_requests();

    cyber::fleet::LmStudioConfig cfg;
    cfg.base_url = srv.base_url();
    cfg.vram_lock_path = dir + "/gpu.lock";
    cyber::fleet::LmStudioClient client(cfg);

    const auto r = client.ensure_resident("gemma-4-e4b", cfg.vram_lock_path, true, 14,
                                         dir + "/profiles.tsv");
    EXPECT_TRUE(r.status == cyber::fleet::LmStudioStatus::OK,
                "14:00 is allowed and the cleanup succeeds");
    EXPECT_TRUE(r.already_resident, "the target was already resident");
    EXPECT_TRUE(r.unloaded_models.size() == 1 && r.unloaded_models[0] == "qwen3.5-4b",
                "the non-target model was unloaded");
    const auto resident = srv.loaded_models();
    EXPECT_TRUE(resident.size() == 1 && resident[0] == "gemma-4-e4b",
                "exactly one model remains and it is the target");

    EXPECT_TRUE(srv.count_requests("POST", "/api/v1/models/unload") == 1,
                "exactly one unload request was recorded");
    EXPECT_TRUE(srv.count_requests("POST", "/api/v1/models/load") == 0,
                "no load request when the target is already resident");
    bool unload_named_other = false;
    for (const auto& rec : srv.recorded_requests()) {
        if (rec.method == "POST" && rec.path.rfind("/api/v1/models/unload", 0) == 0 &&
            rec.body.find("qwen3.5-4b") != std::string::npos) {
            unload_named_other = true;
        }
    }
    EXPECT_TRUE(unload_named_other, "the recorded unload body names the extra model");
    return true;
}

/* RX 6600 PreparedContract: the captured load body carries the full lever set
 * (gpu_layers / context / eval_batch / threads / q4_0 KV / flash attention), an
 * oversized request is refused RED before any request, and the post-load
 * contract's MALL tier stays a typed absence - it is never claimed GREEN. */
bool test_32_prepared_contract_load_body_and_red_fence(MockLmStudioServer& srv) {
    namespace fs = std::filesystem;
    const std::string dir = (g_scratch.path() / "lge" / "contract").string();
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);

    srv.set_loaded_model("");
    srv.clear_requests();

    cyber::fleet::LmStudioConfig cfg;
    cfg.base_url = srv.base_url();
    cfg.vram_lock_path = dir + "/gpu.lock";
    const std::string profile_path = dir + "/profiles.tsv";

    cyber::fleet::LoadProfile plan;
    plan.model = "gemma-4-e4b";
    plan.gpu_layers = 32; /* all layers: a partial offload is a RED guard verdict */
    plan.context_length = 8192;
    plan.batch_size = 256;
    plan.threads = 8;
    plan.parallel_slots = 1;
    plan.kv_cache_type = "q4_0";
    plan.flash_attention = true;
    plan.offload_kv = true;
    std::string perr;
    EXPECT_TRUE(cyber::fleet::save_load_profile(profile_path, plan, &perr),
                "seeded a persisted load profile: " + perr);

    cyber::fleet::LmStudioClient client(cfg);
    const auto r = client.ensure_resident("gemma-4-e4b", cfg.vram_lock_path, true, 14,
                                         profile_path);
    EXPECT_TRUE(r.status == cyber::fleet::LmStudioStatus::OK,
                "load with the prepared profile succeeded: " + r.diagnostic);

    const std::string body = srv.last_load_body();
    EXPECT_TRUE(body.find("\"gpu_layers\":32") != std::string::npos,
                "load body carries gpu_layers");
    EXPECT_TRUE(body.find("\"context_length\":8192") != std::string::npos,
                "load body carries context_length");
    EXPECT_TRUE(body.find("\"eval_batch_size\":256") != std::string::npos,
                "load body carries eval_batch_size");
    EXPECT_TRUE(body.find("\"threads\":8") != std::string::npos,
                "load body carries threads");
    EXPECT_TRUE(body.find("\"kv_cache_quant_k\":\"q4_0\"") != std::string::npos &&
                    body.find("\"kv_cache_quant_v\":\"q4_0\"") != std::string::npos,
                "load body requests q4_0 KV on both K and V");
    EXPECT_TRUE(body.find("\"flash_attention\":true") != std::string::npos,
                "load body requests flash attention");
    EXPECT_TRUE(srv.count_requests("POST", "/api/v1/models/load") == 1,
                "exactly one load request was accepted");

    const size_t contract_pos = r.vram_verdict.find("prepared_contract[");
    const std::string contract =
        contract_pos == std::string::npos ? std::string{} : r.vram_verdict.substr(contract_pos);
    EXPECT_TRUE(!contract.empty() &&
                    contract.find("NODATA:mall-unmeasurable") != std::string::npos &&
                    contract.find("GREEN") == std::string::npos,
                "MALL tier is typed NODATA; the contract is never claimed GREEN");

    /* Oversized request: refused RED before any socket/load request. */
    srv.clear_requests();
    cyber::fleet::ChatCompletionRequest oversized;
    oversized.model = "qwen3.5-9b";
    oversized.user_prompt = "oversized slab";
    oversized.local_hour_24 = 14;
    oversized.gpu_temp_celsius = 55.0;
    oversized.vram_req.weights_mib = 7600.0;
    oversized.vram_req.kv_cache_mib = 1024.0;
    oversized.vram_req.overhead_mib = 256.0;
    const auto red = client.chat_completion_stream(oversized);
    EXPECT_TRUE(red.status == cyber::fleet::LmStudioStatus::EDENY_VRAM_KV_CLIFF &&
                    !red.socket_opened,
                "oversized profile is refused RED before any request");
    EXPECT_TRUE(red.vram_decision.total_required_mib > 7680.0,
                "the refused plan exceeds the 7,680 MiB slab ceiling");
    EXPECT_TRUE(red.vram_decision.verdict.rfind("RED", 0) == 0,
                "the guard verdict is RED");
    EXPECT_TRUE(srv.count_requests("POST", "/v1/chat/completions") == 0 &&
                    srv.count_requests("POST", "/api/v1/models/load") == 0,
                "the mock saw no load/chat request for the refused plan");
    return true;
}

/* U14: 74 C (or a rising slope) steps down BEFORE 76 C; 76 C is a hard
 * lockout that drains the local GPU; an unreadable sensor is NODATA, never a
 * measured 0.0 C. */
bool test_33_u14_thermal_stepdown_lockout_and_nodata(MockLmStudioServer& srv) {
    using cyber::hardware::ThermalEnergyInputs;
    using cyber::hardware::ThermalEnergySample;

    ThermalEnergyInputs hot;
    hot.gpu_temp_c = 74.0;
    hot.prev_gpu_temp_c = 72.2;
    hot.dt_ns = 1'000'000'000; /* +1.8 C/s */
    const auto s74 = cyber::hardware::evaluate_thermal_energy(hot);
    EXPECT_TRUE(s74.gpu_temp_c.has_value() && *s74.gpu_temp_c == 74.0,
                "74 C is measured");
    EXPECT_TRUE(s74.proactive_stepdown, "74 C proactively steps down");
    EXPECT_TRUE(!cyber::hardware::thermal_lockout(s74), "74 C is not a hard lockout");
    EXPECT_TRUE(s74.gpu_dt_c_per_s.has_value() && *s74.gpu_dt_c_per_s > 1.5,
                "the rising slope is measured and above +1.5 C/s");

    ThermalEnergyInputs slope;
    slope.gpu_temp_c = 71.0; /* below the 72 C line */
    slope.prev_gpu_temp_c = 68.0;
    slope.dt_ns = 1'000'000'000; /* +3 C/s */
    const auto s_slope = cyber::hardware::evaluate_thermal_energy(slope);
    EXPECT_TRUE(s_slope.proactive_stepdown,
                "a fast rise steps down even below 72 C");

    ThermalEnergyInputs lock;
    lock.gpu_temp_c = 76.0;
    const auto s76 = cyber::hardware::evaluate_thermal_energy(lock);
    EXPECT_TRUE(s76.hard_thermal_lockout, "76 C is a hard lockout");
    EXPECT_TRUE(cyber::hardware::thermal_lockout(s76), "thermal_lockout(76 C) is true");
    EXPECT_TRUE(s76.reason.find("thermal-lockout") != std::string::npos,
                "the lockout reason is recorded");

    const auto missing = cyber::hardware::evaluate_thermal_energy(ThermalEnergyInputs{});
    EXPECT_TRUE(!missing.gpu_temp_c.has_value() &&
                    missing.temp_state == "NODATA:thermal-unreadable",
                "a missing sensor is NODATA:thermal-unreadable, never a measured 0.0 C");
    EXPECT_TRUE(!cyber::fleet::read_hwmon_gpu_temp_c((g_scratch.path() / "lge" / "no-such-sysfs").string())
                    .has_value(),
                "the sysfs reader returns no value for a missing tree");

    /* The LM Studio client's own gate: 74 C is allowed through, 76 C is a
     * lockout that opens no socket. */
    cyber::fleet::LmStudioConfig cfg;
    cfg.base_url = srv.base_url();
    cyber::fleet::LmStudioClient client(cfg);
    srv.set_force_429(false);
    srv.set_stream_mode(MockStreamMode::NORMAL);
    srv.clear_requests();

    cyber::fleet::ChatCompletionRequest warm;
    warm.model = "gemma-4-e4b";
    warm.user_prompt = "74 C is stepdown, not lockout";
    warm.local_hour_24 = 14;
    warm.gpu_temp_celsius = 74.0;
    const auto warm_res = client.chat_completion_stream(warm);
    EXPECT_TRUE(warm_res.status == cyber::fleet::LmStudioStatus::OK,
                "74 C still dispatches (stepdown, not lockout)");
    EXPECT_TRUE(srv.count_requests("POST", "/v1/chat/completions") == 1,
                "74 C reached the mock");

    srv.clear_requests();
    cyber::fleet::ChatCompletionRequest hot_req;
    hot_req.model = "gemma-4-e4b";
    hot_req.user_prompt = "76 C must never run";
    hot_req.local_hour_24 = 14;
    hot_req.gpu_temp_celsius = 76.0;
    const auto hot_res = client.chat_completion_stream(hot_req);
    EXPECT_TRUE(hot_res.status == cyber::fleet::LmStudioStatus::EDENY_QUIET_OR_HOT &&
                    hot_res.quiet_or_hot_blocked && !hot_res.socket_opened,
                "76 C is a hard lockout before any socket");
    EXPECT_TRUE(srv.count_requests("POST", "/v1/chat/completions") == 0,
                "76 C reached the mock zero times");

    /* U17 ladder at 76 C: local GPU drained, cloud lane kept. */
    const auto hot_in = cyber::control::probe_degradation_inputs(
        /*cloud_ok=*/true, 14, /*thermal_lockout=*/true);
    const auto hot_plan = cyber::control::evaluate_degradation_rung(hot_in);
    EXPECT_TRUE(hot_plan.rung == cyber::control::DegradationRung::Rung1_CloudSleepMode &&
                    !hot_plan.local_gpu_allowed,
                "76 C drains the local GPU into the cloud lane");
    const auto cool_in = cyber::control::probe_degradation_inputs(true, 14, false);
    const auto cool_plan = cyber::control::evaluate_degradation_rung(cool_in);
    EXPECT_TRUE(cool_plan.rung == cyber::control::DegradationRung::Rung0_FullFrontier,
                "below the ceiling stays Rung0 FullFrontier");
    return true;
}

/* The persisted 120 s dwell window is shared by fresh client instances: the
 * second client's swap is refused, and force_swap_ignore_dwell is the only way
 * through. */
bool test_34_dwell_persisted_across_fresh_clients(MockLmStudioServer& srv) {
    namespace fs = std::filesystem;
    const std::string dir = (g_scratch.path() / "lge" / "dwell").string();
    std::error_code ec;
    fs::remove_all(dir, ec);

    srv.set_loaded_model("");
    srv.clear_requests();

    cyber::fleet::LmStudioConfig cfg;
    cfg.base_url = srv.base_url();
    cfg.vram_lock_path = dir + "/gpu.lock";
    cfg.dwell_state_path = dir + "/dwell.json";
    const std::string profile_path = dir + "/profiles.tsv";

    {
        cyber::fleet::LmStudioClient first(cfg);
        const auto a = first.ensure_resident("gemma-4-e4b", cfg.vram_lock_path, false, 14,
                                            profile_path);
        EXPECT_TRUE(a.status == cyber::fleet::LmStudioStatus::OK,
                    "first fresh client loads the model");
    }
    EXPECT_TRUE(fs::exists(cfg.dwell_state_path),
                "the dwell timestamp was persisted to dwell_state_path");
    EXPECT_TRUE(cyber::fleet::read_shared_dwell_ns(cfg.dwell_state_path, cfg.vram_lock_path) > 0,
                "the persisted dwell timestamp is readable");

    cyber::fleet::LmStudioClient second(cfg);
    const auto b = second.ensure_resident("qwen3.5-4b", cfg.vram_lock_path, false, 14,
                                         profile_path);
    EXPECT_TRUE(b.status == cyber::fleet::LmStudioStatus::EDENY_RESIDENCY_DWELL &&
                    b.dwell_guard_blocked,
                "a second fresh client is refused by the shared 120 s dwell window");
    EXPECT_TRUE(b.diagnostic.find("dwell") != std::string::npos,
                "the refusal names the dwell guard");

    const auto c = second.ensure_resident("qwen3.5-4b", cfg.vram_lock_path, true, 14,
                                         profile_path);
    EXPECT_TRUE(c.status == cyber::fleet::LmStudioStatus::OK,
                "force_swap_ignore_dwell is the only way through");
    return true;
}

/* ===================== Plan 30 cut-wires CW_30_06 / CW_30_07 ==============
 * The fixture under tests/fixtures/ drives every guarded input; each failure
 * line carries the contract registry's exact red token so a red run is
 * attributable without reading the source. */

cyber::json::Value load_fixture_json(const std::string& path, bool& ok) {
    const std::string text = read_file_text(path);
    const cyber::json::ParseResult parsed = cyber::json::parse(text);
    ok = parsed.ok;
    if (!ok) {
        std::cerr << "  [FAIL] fixture " << path << ": "
                  << cyber::json::parse_error_name(parsed.error) << " @ " << parsed.offset
                  << "\n";
    }
    return parsed.value;
}

bool read_int_array(const cyber::json::Value& obj, std::string_view key,
                    std::vector<int>& out) {
    const cyber::json::Value* arr = obj.find(key);
    if (arr == nullptr || arr->kind != cyber::json::Value::Kind::Array) return false;
    out.clear();
    for (const cyber::json::Value& v : arr->items) {
        if (v.kind != cyber::json::Value::Kind::Number) return false;
        out.push_back(static_cast<int>(v.number));
    }
    return true;
}

const char* thermal_action_name(const cyber::hardware::ThermalEnergySample& sample) {
    if (sample.hard_thermal_lockout) return "HardLockout";
    if (sample.proactive_stepdown) return "StepDown";
    return "Normal";
}

/* CW_30_06 - RED:lmstudio:sleep-zone-21-09-or-thermal-76c-breach.
 * Fixture: tests/fixtures/lmstudio_hour21_and_76c.json
 * Invariant: local hours 21-23 and 0-8 dispatch zero LM Studio loads/runs;
 * GPU >= 76 C is a hard lockout that drains the local GPU; the 72 C line and a
 * +1.5 C/s slope are predictive stepdowns, not lockouts. */
bool test_35_cw30_06_sleep_zone_and_thermal(MockLmStudioServer& srv) {
    namespace fs = std::filesystem;
    const std::string kRed = "RED:lmstudio:sleep-zone-21-09-or-thermal-76c-breach";

    bool fixture_ok = false;
    const cyber::json::Value fx =
        load_fixture_json("tests/fixtures/lmstudio_hour21_and_76c.json", fixture_ok);
    EXPECT_TRUE(fixture_ok, kRed + ": CW_30_06 fixture parses");

    const cyber::json::Value* quiet = fx.find("quiet_hours");
    EXPECT_TRUE(quiet != nullptr, kRed + ": fixture declares quiet_hours");
    std::string fixture_red;
    EXPECT_TRUE(cyber::json::read_string(fx, "red_token", &fixture_red) && fixture_red == kRed,
                kRed + ": fixture names this exact red token");
    std::vector<int> blocked;
    std::vector<int> allowed;
    EXPECT_TRUE(read_int_array(*quiet, "blocked_hours", blocked),
                kRed + ": fixture declares blocked_hours");
    EXPECT_TRUE(read_int_array(*quiet, "allowed_hours", allowed),
                kRed + ": fixture declares allowed_hours");
    double start = 0.0;
    double end = 0.0;
    EXPECT_TRUE(cyber::json::read_number(*quiet, "start", &start) &&
                    cyber::json::read_number(*quiet, "end", &end),
                kRed + ": fixture declares the quiet window");
    EXPECT_TRUE(static_cast<int>(start) == cyber::fleet::kQuietHoursStartLocal &&
                    static_cast<int>(end) == cyber::fleet::kQuietHoursEndLocal,
                kRed + ": quiet window is 21:00-09:00");
    EXPECT_TRUE(blocked.size() == 12, kRed + ": fixture really covers 21-23 and 0-8");
    for (const int hour : blocked) {
        EXPECT_TRUE(cyber::fleet::quiet_hours_at(hour),
                    kRed + ": hour " + std::to_string(hour) + " is inside the sleep zone");
    }
    for (const int hour : allowed) {
        EXPECT_TRUE(!cyber::fleet::quiet_hours_at(hour),
                    kRed + ": hour " + std::to_string(hour) + " is outside the sleep zone");
    }

    const std::string dir = (g_scratch.path() / "p30cwb_lge" / "cw06").string();
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);
    srv.set_force_429(false);
    srv.set_stream_mode(MockStreamMode::NORMAL);

    /* Every blocked hour: no load and no chat may reach the mock. */
    for (const int hour : blocked) {
        srv.set_loaded_model("qwen3.5-4b");
        srv.clear_requests();
        srv.reset_connections();

        cyber::fleet::LmStudioConfig cfg;
        cfg.base_url = srv.base_url();
        cfg.vram_lock_path = dir + "/gpu_" + std::to_string(hour) + ".lock";
        cfg.dwell_state_path = dir + "/dwell_" + std::to_string(hour) + ".json";
        cyber::fleet::LmStudioClient client(cfg);

        int fired = 0;
        client.set_quiet_unload_callback([&](std::string_view) { ++fired; });
        const auto resident = client.ensure_resident(
            "gemma-4-e4b", cfg.vram_lock_path, false, hour, dir + "/profiles.tsv");
        EXPECT_TRUE(resident.status == cyber::fleet::LmStudioStatus::EDENY_QUIET_OR_HOT &&
                        resident.quiet_hours_blocked,
                    kRed + ": hour " + std::to_string(hour) +
                        " refuses the load (rc=" + std::to_string(fired) + ")");
        EXPECT_TRUE(resident.error_code ==
                        "NODATA:lmstudio:sleep-zone:hour=" + std::to_string(hour),
                    kRed + ": hour " + std::to_string(hour) + " carries the typed refusal");
        EXPECT_TRUE(fired == 1, kRed + ": quiet-unload seam fired once at hour " +
                                    std::to_string(hour));
        EXPECT_TRUE(resident.unloaded_models.empty(),
                    kRed + ": no unload over the wire at hour " + std::to_string(hour));
        const auto remaining = srv.loaded_models();
        EXPECT_TRUE(remaining.size() == 1 && remaining[0] == "qwen3.5-4b",
                    kRed + ": resident model untouched at hour " + std::to_string(hour));
        EXPECT_TRUE(srv.count_requests("POST", "/api/v1/models/load") == 0,
                    kRed + ": zero loads reached the mock at hour " + std::to_string(hour));

        cyber::fleet::ChatCompletionRequest req;
        req.model = "gemma-4-e4b";
        req.user_prompt = "must never run in the sleep zone";
        req.local_hour_24 = hour;
        req.gpu_temp_celsius = 55.0;
        req.require_gpu = true;
        const auto chat = client.chat_completion_stream(req);
        EXPECT_TRUE(chat.status == cyber::fleet::LmStudioStatus::EDENY_QUIET_OR_HOT &&
                        chat.quiet_or_hot_blocked && !chat.socket_opened,
                    kRed + ": chat refused at hour " + std::to_string(hour));
        EXPECT_TRUE(srv.count_requests("POST", "/v1/chat/completions") == 0,
                    kRed + ": zero chat runs reached the mock at hour " + std::to_string(hour));
        EXPECT_TRUE(chat.resolved_local_hour_24 == hour,
                    kRed + ": the resolved hour is the injected one");
        EXPECT_TRUE(srv.accepted_connections() == 0,
                    kRed + ": zero sockets reached the mock at hour " + std::to_string(hour));
    }

    /* Negative control: outside the sleep zone the same call MUST dispatch. */
    for (const int hour : allowed) {
        srv.clear_requests();
        cyber::fleet::LmStudioConfig cfg;
        cfg.base_url = srv.base_url();
        cyber::fleet::LmStudioClient client(cfg);
        cyber::fleet::ChatCompletionRequest req;
        req.model = "gemma-4-e4b";
        req.user_prompt = "daytime control";
        req.local_hour_24 = hour;
        req.gpu_temp_celsius = 55.0;
        req.require_gpu = true;
        const auto chat = client.chat_completion_stream(req);
        EXPECT_TRUE(chat.status == cyber::fleet::LmStudioStatus::OK,
                    kRed + ": hour " + std::to_string(hour) + " must dispatch (control)");
        EXPECT_TRUE(srv.count_requests("POST", "/v1/chat/completions") == 1,
                    kRed + ": hour " + std::to_string(hour) + " reached the mock (control)");
    }

    /* U14 thermal samples from the fixture. */
    const cyber::json::Value* thermal = fx.find("thermal");
    EXPECT_TRUE(thermal != nullptr, kRed + ": fixture declares thermal");
    double lockout_c = 0.0;
    double stepdown_c = 0.0;
    double slope_c = 0.0;
    EXPECT_TRUE(cyber::json::read_number(*thermal, "lockout_at_or_above_c", &lockout_c) &&
                    cyber::json::read_number(*thermal, "stepdown_above_c", &stepdown_c) &&
                    cyber::json::read_number(*thermal, "slope_stepdown_above_c_per_s", &slope_c),
                kRed + ": fixture declares the thermal lines");
    EXPECT_TRUE(lockout_c == cyber::fleet::kGpuThermalCeilingC,
                kRed + ": 76 C is the client thermal ceiling");
    EXPECT_TRUE(stepdown_c < lockout_c && slope_c > 0.0,
                kRed + ": stepdown precedes lockout");

    const cyber::json::Value* samples = thermal->find("samples");
    EXPECT_TRUE(samples != nullptr && samples->kind == cyber::json::Value::Kind::Array,
                kRed + ": fixture declares thermal samples");
    int hard_lockouts = 0;
    int stepdowns = 0;
    for (const cyber::json::Value& s : samples->items) {
        std::string expected;
        double temp = 0.0;
        EXPECT_TRUE(cyber::json::read_string(s, "expected", &expected) &&
                        cyber::json::read_number(s, "gpu_temp_c", &temp),
                    kRed + ": thermal sample is complete");

        cyber::hardware::ThermalEnergyInputs in;
        in.gpu_temp_c = temp;
        double prev = 0.0;
        double dt_ns = 0.0;
        if (cyber::json::read_number(s, "prev_gpu_temp_c", &prev) &&
            cyber::json::read_number(s, "dt_ns", &dt_ns)) {
            in.prev_gpu_temp_c = prev;
            in.dt_ns = static_cast<uint64_t>(dt_ns);
        }
        const auto sample = cyber::hardware::evaluate_thermal_energy(in);
        EXPECT_TRUE(expected == thermal_action_name(sample),
                    kRed + ": sample " + std::to_string(temp) + "C expected " + expected +
                        " got " + thermal_action_name(sample));
        if (expected == "HardLockout") {
            ++hard_lockouts;
            EXPECT_TRUE(cyber::hardware::thermal_lockout(sample),
                        kRed + ": " + std::to_string(temp) + "C is a hard lockout");
            EXPECT_TRUE(sample.reason.find("thermal-lockout") != std::string::npos,
                        kRed + ": lockout reason is recorded");
        } else if (expected == "StepDown") {
            ++stepdowns;
            EXPECT_TRUE(!cyber::hardware::thermal_lockout(sample),
                        kRed + ": stepdown is not a hard lockout");
        }
    }
    EXPECT_TRUE(hard_lockouts == 1 && stepdowns == 2,
                kRed + ": fixture exercises both lockout and stepdown (72 C line + slope)");

    /* The client gate: 76 C opens no socket, just above the 72 C line runs. */
    cyber::fleet::LmStudioConfig cfg;
    cfg.base_url = srv.base_url();
    cyber::fleet::LmStudioClient client(cfg);
    srv.clear_requests();

    cyber::fleet::ChatCompletionRequest hot_req;
    hot_req.model = "gemma-4-e4b";
    hot_req.user_prompt = "76 C must never run";
    hot_req.local_hour_24 = 14;
    hot_req.gpu_temp_celsius = lockout_c;
    hot_req.require_gpu = true;
    const auto hot = client.chat_completion_stream(hot_req);
    EXPECT_TRUE(hot.status == cyber::fleet::LmStudioStatus::EDENY_QUIET_OR_HOT &&
                    hot.quiet_or_hot_blocked && !hot.socket_opened,
                kRed + ": 76 C is a hard lockout before any socket");
    EXPECT_TRUE(srv.count_requests("POST", "/v1/chat/completions") == 0,
                kRed + ": 76 C reached the mock zero times");

    cyber::fleet::ChatCompletionRequest step_req;
    step_req.model = "gemma-4-e4b";
    step_req.user_prompt = "just past the 72 C line still runs";
    step_req.local_hour_24 = 14;
    step_req.gpu_temp_celsius = stepdown_c + 0.5;
    step_req.require_gpu = true;
    const auto stepped = client.chat_completion_stream(step_req);
    EXPECT_TRUE(stepped.status == cyber::fleet::LmStudioStatus::OK,
                kRed + ": " + std::to_string(stepdown_c + 0.5) + " C steps down, it does not block");
    EXPECT_TRUE(srv.count_requests("POST", "/v1/chat/completions") == 1,
                kRed + ": the stepdown temperature reached the mock");

    /* Lockout drains the local GPU through the degradation ladder. */
    const auto hot_in = cyber::control::probe_degradation_inputs(
        /*cloud_ok=*/true, 14, /*thermal_lockout=*/true);
    const auto hot_plan = cyber::control::evaluate_degradation_rung(hot_in);
    EXPECT_TRUE(hot_plan.rung == cyber::control::DegradationRung::Rung1_CloudSleepMode &&
                    !hot_plan.local_gpu_allowed,
                kRed + ": 76 C forbids the local GPU");
    bool unload_task = false;
    for (const auto& task : hot_plan.deterministic_tasks) {
        if (task == "lmstudio.unload_local") unload_task = true;
    }
    EXPECT_TRUE(unload_task, kRed + ": 76 C carries the lmstudio.unload_local task");
    return true;
}

/* CW_30_07 - RED:lmstudio:multi-resident-model-or-vram-contract.
 * Fixture: tests/fixtures/lmstudio_two_loaded_models.json
 * Invariant: with two models reported loaded, ensure_resident leaves strictly
 * one (the target) resident; the PreparedContract slab is <= 7,680 MiB and the
 * MALL tier (<= 24 MiB) is never claimed measured. */
bool test_36_cw30_07_multi_resident_and_prepared_contract(MockLmStudioServer& srv) {
    namespace fs = std::filesystem;
    const std::string kRed = "RED:lmstudio:multi-resident-model-or-vram-contract";

    bool fixture_ok = false;
    const cyber::json::Value fx =
        load_fixture_json("tests/fixtures/lmstudio_two_loaded_models.json", fixture_ok);
    EXPECT_TRUE(fixture_ok, kRed + ": CW_30_07 fixture parses");

    std::string fixture_red;
    std::string target;
    std::vector<std::string> loaded;
    std::vector<std::string> expected;
    EXPECT_TRUE(cyber::json::read_string(fx, "red_token", &fixture_red) && fixture_red == kRed,
                kRed + ": fixture names this exact red token");
    EXPECT_TRUE(cyber::json::read_string(fx, "target_model", &target),
                kRed + ": fixture declares target_model");
    EXPECT_TRUE(cyber::json::read_strings(fx, "loaded_models", &loaded),
                kRed + ": fixture declares loaded_models");
    EXPECT_TRUE(cyber::json::read_strings(fx, "expected_resident", &expected),
                kRed + ": fixture declares expected_resident");
    EXPECT_TRUE(loaded.size() == 2, kRed + ": fixture really reports two loaded models");
    EXPECT_TRUE(expected.size() == 1 && expected[0] == target,
                kRed + ": the only acceptable resident set is the target");

    const cyber::json::Value* contract_fx = fx.find("prepared_contract");
    EXPECT_TRUE(contract_fx != nullptr, kRed + ": fixture declares prepared_contract");
    double vram_ceiling = 0.0;
    double mall_ceiling = 0.0;
    EXPECT_TRUE(cyber::json::read_number(*contract_fx, "vram_slab_ceiling_mib", &vram_ceiling) &&
                    cyber::json::read_number(*contract_fx, "mall_hot_ceiling_mib", &mall_ceiling),
                kRed + ": fixture declares the VRAM/MALL ceilings");
    EXPECT_TRUE(vram_ceiling == 7680.0 && mall_ceiling == 24.0,
                kRed + ": PreparedContract ceilings are 7,680 MiB VRAM / 24 MiB MALL");

    const std::string dir = (g_scratch.path() / "p30cwb_lge" / "cw07").string();
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);

    /* Two loaded models -> unload every non-target, keep strictly the target. */
    srv.set_loaded_models(loaded);
    srv.clear_requests();

    cyber::fleet::LmStudioConfig cfg;
    cfg.base_url = srv.base_url();
    cfg.vram_lock_path = dir + "/gpu.lock";
    cfg.dwell_state_path = dir + "/dwell.json";
    cyber::fleet::LmStudioClient client(cfg);

    const auto r = client.ensure_resident(target, cfg.vram_lock_path, true, 14,
                                         dir + "/profiles.tsv");
    EXPECT_TRUE(r.status == cyber::fleet::LmStudioStatus::OK,
                kRed + ": ensure_resident over two loaded models: " + r.diagnostic);
    EXPECT_TRUE(r.already_resident, kRed + ": the target was already resident");
    EXPECT_TRUE(r.unloaded_models.size() == loaded.size() - 1,
                kRed + ": exactly the non-target models were unloaded");
    for (const std::string& unloaded : r.unloaded_models) {
        EXPECT_TRUE(unloaded != target, kRed + ": never unloads the target " + unloaded);
    }
    const std::vector<std::string> resident = srv.loaded_models();
    EXPECT_TRUE(resident.size() == 1 && resident[0] == target,
                kRed + ": strictly one model remains resident");
    EXPECT_TRUE(srv.count_requests("POST", "/api/v1/models/unload") == 1,
                kRed + ": exactly one unload request is on the wire");
    EXPECT_TRUE(srv.count_requests("POST", "/api/v1/models/load") == 0,
                kRed + ": no load when the target is already resident");

    /* PreparedContract on a fresh load: slab <= 7,680 MiB, MALL typed NODATA. */
    srv.set_loaded_model("");
    srv.clear_requests();
    cyber::fleet::LmStudioConfig load_cfg;
    load_cfg.base_url = srv.base_url();
    load_cfg.vram_lock_path = dir + "/gpu_load.lock";
    load_cfg.dwell_state_path = dir + "/dwell_load.json";
    cyber::fleet::LmStudioClient loader(load_cfg);
    const auto lr = loader.ensure_resident(target, load_cfg.vram_lock_path, true, 14,
                                          dir + "/profiles_load.tsv");
    EXPECT_TRUE(lr.status == cyber::fleet::LmStudioStatus::OK,
                kRed + ": prepared load: " + lr.diagnostic);
    EXPECT_TRUE(lr.vram_used_mib < 0.0 || lr.vram_used_mib <= vram_ceiling,
                kRed + ": measured VRAM slab stays at or below 7,680 MiB");
    EXPECT_TRUE(lr.vram_verdict.rfind("RED", 0) != 0,
                kRed + ": the accepted load's verdict is never RED: " + lr.vram_verdict);
    const std::size_t contract_pos = lr.vram_verdict.find("prepared_contract[");
    EXPECT_TRUE(contract_pos != std::string::npos,
                kRed + ": the load records the PreparedContract");
    const std::string contract =
        contract_pos == std::string::npos ? std::string{} : lr.vram_verdict.substr(contract_pos);
    EXPECT_TRUE(contract.find("GREEN") == std::string::npos,
                kRed + ": MALL (<= 24 MiB) is never claimed GREEN");
    EXPECT_TRUE(contract.find("RED:VRAM_SLAB_EXCEEDED") == std::string::npos,
                kRed + ": no slab breach on the accepted load");
    EXPECT_TRUE(contract.find("NODATA:") != std::string::npos,
                kRed + ": the unmeasurable tier is a typed absence");

    const std::string body = srv.last_load_body();
    EXPECT_TRUE(body.find("\"context_length\":") != std::string::npos,
                kRed + ": the load body carries context_length");
    EXPECT_TRUE(body.find("\"kv_cache_quant_k\":") != std::string::npos &&
                    body.find("\"kv_cache_quant_v\":") != std::string::npos,
                kRed + ": the load body carries both KV quant levers");

    /* The 7,680 MiB fence really fences: an oversized plan is refused RED. */
    srv.clear_requests();
    cyber::fleet::ChatCompletionRequest oversized;
    oversized.model = "qwen3.5-9b";
    oversized.user_prompt = "oversized slab";
    oversized.local_hour_24 = 14;
    oversized.gpu_temp_celsius = 55.0;
    oversized.vram_req.weights_mib = 7600.0;
    oversized.vram_req.kv_cache_mib = 1024.0;
    oversized.vram_req.overhead_mib = 256.0;
    const auto red = loader.chat_completion_stream(oversized);
    EXPECT_TRUE(red.status == cyber::fleet::LmStudioStatus::EDENY_VRAM_KV_CLIFF &&
                    !red.socket_opened,
                kRed + ": an oversized plan is refused before any socket");
    EXPECT_TRUE(red.vram_decision.total_required_mib > vram_ceiling,
                kRed + ": the refused plan exceeds 7,680 MiB");
    EXPECT_TRUE(srv.count_requests("POST", "/v1/chat/completions") == 0,
                kRed + ": the refused plan reaches the mock zero times");
    return true;
}

void run_test(const char* name, bool ok) {
    if (ok) {
        ++g_passed;
        std::cout << "[PASS] " << name << "\n";
    } else {
        std::cout << "[FAIL] " << name << "\n";
    }
}

} // namespace

int main() {
    /* Fake test key only: the operator's real key lives in .env and is never
     * read, printed or written by the tests. */
    ::setenv("LMSTUDIO_API_KEY", "sk-fake-test-key-0123456789", 1);

    MockLmStudioServer srv;
    if (!srv.start()) {
        std::cerr << "Failed to start in-process mock LM Studio POSIX server\n";
        return 1;
    }
    std::cout << "Mock LM Studio POSIX HTTP/1.1 + SSE server listening on " << srv.base_url() << "\n";

    run_test("1. probe_models() + 2026 fleet (Ornith 1.5 9B, Mellum2.1-12B, q8_0 KV default)",
             test_1_probe_models_and_2026_fleet(srv));
    run_test("2. chat_completion_stream() SSE -> TwoStageDecoderFSM + TTFT/tok_s + hns AVX2 parity",
             test_2_chat_completion_sse_fsm_and_avx2_receipt(srv));
    run_test("3. HTTP 429 -> AimdGovernor concurrency halving + 200 recovery",
             test_3_http_429_aimd_halving(srv));
    run_test("4. Non-loopback host fail-closed EDENY_NON_LOOPBACK",
             test_4_non_loopback_rejected(srv));
    run_test("5. write_lmstudio_setup() + load_lmstudio_config_toml() runtime parser",
             test_5_write_and_load_lmstudio_config_toml());
    run_test("6. VramKvCliffGuard + Quiet-Hours pre-flight block before socket open",
             test_6_vram_kv_cliff_and_quiet_hours_preflight(srv));
    run_test("7. Streaming HTTP Transfer-Encoding: chunked decoder on split JSON frames",
             test_7_chunked_sse_split_json_frames(srv));
    run_test("8. reasoning_content + top_logprobs -> EDEN branching + multi-turn messages[]",
             test_8_reasoning_content_logprobs_eden_and_multiturn(srv));
    run_test("9. EntropyLoopGuard early abort on repetition loop",
             test_9_entropy_loop_guard_early_abort(srv));
    run_test("10. CW_TOKEN_CAP_BAN payload validator (RED:CW_TOKEN_CAP_BAN)",
             test_10_cw_token_cap_ban_validator(srv));
    run_test("11. ensure_resident() atomic swap + GpuVramLock + dwell guard + sysfs/hwmon/proc",
             test_11_ensure_resident_and_hardware_readers(srv));
    run_test("12. context budget: layered compaction, pinned preserved, digest anchors, NODATA refusal",
             test_12_context_budget_layered_compaction());
    run_test("13. 200-turn context plateau at the hard budget (measured before/after table)",
             test_13_context_200_turn_plateau());
    run_test("14. budgeted wire payload: long session compacted, digest anchor, within budget",
             test_14_context_budgeted_wire_long_session(srv));
    run_test("15. pinned system/task/plan/constraints appear verbatim in wire JSON",
             test_15_pinned_messages_verbatim_in_wire(srv));
    run_test("16. pinned overflow -> NODATA:budget-too-small-for-pinned, nothing sent",
             test_16_pinned_overflow_sends_nothing(srv));
    run_test("17. no-op assembly is not reported as compaction",
             test_17_noop_assembly_not_reported_as_compaction(srv));
    run_test("18. wire determinism: same input -> same wire bytes",
             test_18_wire_determinism(srv));
    run_test("19. provider context discovery (/api/v0/models) + config override + NODATA default",
             test_19_provider_context_discovery(srv));
    run_test("20. per-provider context budget: no global constant",
             test_20_no_global_context_constant());
    run_test("21. /api/v0/models discovery: auth header, 3 models parsed, embedding excluded, per-model limits, deterministic ranking",
             test_21_discovery_and_ranking(srv));
    run_test("22. auth typed NODATA: missing key and HTTP 401",
             test_22_auth_nodata(srv));
    run_test("23. quiet window is 21:00-09:00 and hour/temp defaults are NODATA sentinels",
             test_23_quiet_window_constants_and_sentinels());
    run_test("24. 21:30 local -> quiet block, zero sockets, resident untouched, seam fires",
             test_24_quiet_hours_blocks_without_wire(srv));
    run_test("25. strictly one resident model: two loaded -> exactly one remains",
             test_25_strictly_one_resident_model(srv));
    run_test("26. 120 s dwell guard shared across LmStudioClient instances",
             test_26_dwell_guard_shared_across_clients(srv));
    run_test("27. hardware LoadProfile wired into ensure_resident + persisted + partial-offload KV verdict",
             test_27_load_profile_wired(srv));
    run_test("28. live local hour and GPU temperature resolved, unreadable = NODATA",
             test_28_live_hour_and_temp_resolution(srv));
    run_test("29. sleep zone 22/23: 0 load/chat to mock, quiet-unload seam, cloud lane selected",
             test_29_sleep_zone_blocks_local_and_selects_cloud(srv));
    run_test("30. sleep-zone negative control: guard disabled at 22 MUST hit the mock",
             test_30_sleep_zone_negative_control(srv));
    run_test("31. daytime 14:00 two loaded -> exactly one (target) + recorded unload",
             test_31_daytime_two_loaded_becomes_one(srv));
    run_test("32. PreparedContract load body levers + oversized RED fence + MALL NODATA",
             test_32_prepared_contract_load_body_and_red_fence(srv));
    run_test("33. U14 thermal: 74 C/slope stepdown before 76 C, 76 C lockout, missing=NODATA",
             test_33_u14_thermal_stepdown_lockout_and_nodata(srv));
    run_test("34. persisted 120 s dwell shared across fresh client instances",
             test_34_dwell_persisted_across_fresh_clients(srv));
    run_test("35. CW_30_06 sleep zone 21-23/0-8 = 0 loads/runs, 76 C lockout, 72 C/slope stepdown",
             test_35_cw30_06_sleep_zone_and_thermal(srv));
    run_test("36. CW_30_07 two loaded -> strictly one resident, PreparedContract 7680 MiB / MALL NODATA",
             test_36_cw30_07_multi_resident_and_prepared_contract(srv));

    srv.stop();
    std::cout << "Summary: " << g_passed << " passed, " << g_failed << " failed\n";
    return (g_failed == 0) ? 0 : 1;
}
